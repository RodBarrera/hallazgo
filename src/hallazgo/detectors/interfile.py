"""Análisis entre archivos.

Semgrep Community analiza cada archivo y cada función por separado. Este detector agrega dos técnicas:

A) Unir archivos incluidos (PHP). En PHP, un archivo incluido con include/require comparte las variables
   del archivo que lo incluye. Se arma una "unidad virtual" con cada include reemplazado por el contenido
   del archivo incluido, se analiza con las reglas normales y cada resultado se traduce al archivo y la
   línea originales mediante un mapa de líneas.

B) Resúmenes de funciones (PHP, Python, JavaScript). A partir de cada regla de flujo se genera una regla
   de "resumen" cuyo origen son los parámetros de las funciones: así se descubren las funciones que llevan
   un parámetro hasta algo peligroso (echo, consulta SQL, comando…). Luego se genera una regla derivada
   cuyo destino son las llamadas a esas funciones, y se busca en todo el proyecto (y en las unidades
   virtuales) dónde se las llama con datos del usuario. Se repite un segundo nivel para funciones que
   llaman a funciones peligrosas.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

import yaml

from ..models import Confidence, Finding, Location, Severity
from . import read_snippet
from .semgrep_detector import CONFIDENCE_MAP, HEAVY_DIRS, IGNORE_FLAG, SEVERITY_MAP, _cwes, rules_dir

SKIP_DIRS = {"node_modules", "vendor", ".git", ".venv", "venv", "dist", "build", "bower_components"}
EXTS = {"php": {".php", ".inc", ".phtml"}, "python": {".py"}, "javascript": {".js", ".mjs", ".cjs", ".ts"},
        "go": {".go"}, "java": {".java"}}
LANG_OF_EXT = {e: lang for lang, exts in EXTS.items() for e in exts}

# --- A) includes de PHP
INCLUDE_RX = re.compile(r"^(?P<indent>\s*)(?P<kw>include|include_once|require|require_once)\b\s*\(?\s*(?P<expr>[^;]+?)\s*\)?\s*;",
                        re.M)
PHP_SOURCE_RX = re.compile(r"\$_(GET|POST|REQUEST|COOKIE)\b")  # las mismas fuentes que las reglas
PHP_SINK_RX = re.compile(r"\b(echo|print|printf|include|require|eval|system|exec|shell_exec|passthru|popen|"
                         r"mysqli_query|mysql_query|pg_query|unserialize)\b|->(query|exec)\s*\(")
MAX_INCLUDE_LINES = 1500
MAX_CANDIDATES = 6
MAX_VARIANTS = 8

# --- B) resúmenes de funciones
FUNC_RX = {
    "php": re.compile(r"function\s+&?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    "python": re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M),
    "javascript": re.compile(r"(?:function\s+([A-Za-z_$][\w$]*)\s*\(|([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?"
                             r"(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)|^\s*(?:async\s+)?"
                             r"([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{)", re.M),
    "go": re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*[\[(]", re.M),
    "java": re.compile(r"^[ \t]*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|protected|static|final|synchronized|"
                       r"abstract|default|native)\s+)*(?:<[^>]+>\s+)?(?!(?:else|return|new|throw|case)\b)"
                       r"[A-Za-z_$][\w$.<>\[\],?]*(?:<[^>]*>)?(?:\[\])*\s+"
                       r"(?!(?:if|while|for|switch|catch|synchronized|try)\b)([A-Za-z_$][\w$]*)\s*\([^;{]*?\)"
                       r"\s*(?:throws\s+[\w$., ]+)?\s*\{", re.M),
}
GENERIC_NAMES = {"get", "set", "run", "exec", "query", "execute", "render", "send", "write", "read", "load",
                 "save", "open", "call", "apply", "handle", "process", "main", "init", "__init__", "constructor",
                 "test", "echo", "display", "show", "print", "log", "update", "delete", "insert", "find", "fetch",
                 "do", "go", "if", "for", "while", "switch", "catch", "function", "return"}
PARAM_SOURCE = {
    "php": ["function $FUNC(..., $PARAM, ...) { ... }"],
    "python": ["def $FUNC(..., $PARAM, ...):\n  ..."],
    "javascript": ["function $FUNC(..., $PARAM, ...) { ... }", "$FUNC = (..., $PARAM, ...) => $BODY",
                   "$FUNC(..., $PARAM, ...) { ... }"],
    "go": ["func $FUNC(..., $PARAM $T, ...) { ... }", "func ($RECV $RT) $FUNC(..., $PARAM $T, ...) { ... }",
           "func $FUNC(..., $PARAM $T, ...) $RET { ... }", "func ($RECV $RT) $FUNC(..., $PARAM $T, ...) $RET { ... }"],
    "java": ["$RET $FUNC(..., $T $PARAM, ...) { ... }"],
}


# ===================================================================== utilidades

def _semgrep_exe() -> str:
    local = Path(sys.executable).parent / "semgrep"
    exe = str(local) if local.exists() else shutil.which("semgrep")
    if not exe:
        raise RuntimeError("semgrep no está instalado (pipx install semgrep)")
    return exe


def _run_semgrep(config: Path, targets: Path | list[Path], timeout: int) -> list[dict]:
    targets = [targets] if isinstance(targets, Path) else list(targets)
    base = [_semgrep_exe(), "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
            "--config", str(config)]
    heavy = [x for pat in HEAVY_DIRS for x in ("--exclude", pat)]
    results: list[dict] = []
    for i in range(0, len(targets), 400):
        chunk = [str(t) for t in targets[i:i + 400]]
        proc = subprocess.run([*base, IGNORE_FLAG, *heavy, *chunk], capture_output=True, text=True, timeout=timeout)
        if proc.returncode > 1 and IGNORE_FLAG in proc.stderr:
            proc = subprocess.run([*base, *heavy, *chunk], capture_output=True, text=True, timeout=timeout)
        if proc.returncode > 1 and not proc.stdout:
            raise RuntimeError(f"semgrep falló: {proc.stderr.strip()[:300]}")
        results += json.loads(proc.stdout or "{}").get("results", [])
    return results


def _files(root: Path, lang: str):
    for p in root.rglob("*"):
        if p.suffix.lower() in EXTS[lang] and p.is_file() and not SKIP_DIRS.intersection(p.relative_to(root).parts):
            yield p


def _read(p: Path) -> str:
    try:
        return p.read_text(errors="replace")
    except OSError:
        return ""


def _taint_rules() -> list[dict]:
    rules = []
    for f in sorted(rules_dir().glob("*.yml")):
        for r in (yaml.safe_load(f.read_text()) or {}).get("rules", []):
            if r.get("mode") == "taint":
                rules.append(r)
    return rules


def _lang(rule: dict) -> str | None:
    langs = rule.get("languages", [])
    if "php" in langs:
        return "php"
    if "python" in langs:
        return "python"
    if "javascript" in langs or "typescript" in langs:
        return "javascript"
    if "go" in langs:
        return "go"
    if "java" in langs:
        return "java"
    return None


# ===================================================================== A) unidades virtuales PHP

@dataclass
class Unit:
    name: str
    text: str
    linemap: list[tuple[str, int]]          # línea virtual (1-based) → (archivo relativo, línea original)
    sources: list[tuple[str, int]] = field(default_factory=list)  # dónde se lee la entrada


def _include_pattern(expr: str, includer: PurePosixPath) -> str | None:
    """Convierte la expresión de un include en un patrón de ruta. None si es totalmente dinámica."""
    expr = expr.strip()
    expr = re.sub(r"dirname\s*\(\s*__FILE__\s*\)|__DIR__", "'" + includer.parent.as_posix() + "'", expr)
    parts = []
    for m in re.finditer(r"'([^']*)'|\"([^\"]*)\"|([^.'\"]+)", expr):
        if m.group(1) is not None:
            parts.append(m.group(1))
        elif m.group(2) is not None:
            parts.append(re.sub(r"\{\$[^}]+\}|\$[A-Za-z_][\w\[\]'\"-]*", "*", m.group(2)))
        elif m.group(3).strip():
            parts.append("*")
    pat = re.sub(r"\*+", "*", "".join(parts)).lstrip("./") if parts else ""
    literal = pat.replace("*", "")
    if not literal or ("/" not in literal and "." not in literal):
        return None
    if not pat.startswith("*") and not pat.startswith(includer.parent.as_posix()):
        pat = "*" + pat if pat.startswith("/") else pat
    return pat


def _resolve(pattern: str, includer: PurePosixPath, all_files: list[str]) -> list[str]:
    rel_to_dir = (includer.parent / pattern).as_posix() if not pattern.startswith("*") else None
    out = []
    for f in all_files:
        if f == includer.as_posix():
            continue
        if fnmatch(f, pattern) or fnmatch(f, "*/" + pattern.lstrip("*/")) or (rel_to_dir and fnmatch(f, rel_to_dir)):
            out.append(f)
    return out


def build_units(root: Path) -> list[Unit]:
    files = {p.relative_to(root).as_posix(): p for p in _files(root, "php")}
    names = sorted(files)
    texts: dict[str, str] = {}

    def text(rel: str) -> str:
        if rel not in texts:
            texts[rel] = _read(files[rel])
        return texts[rel]

    units: list[Unit] = []
    for rel in names:
        src = text(rel)
        incs = list(INCLUDE_RX.finditer(src))
        if not incs:
            continue
        includer_has_source = bool(PHP_SOURCE_RX.search(src))
        plans: list[tuple[int, int, list[str]]] = []   # (línea inicio, línea fin, candidatos)
        for m in incs:
            pat = _include_pattern(m.group("expr"), PurePosixPath(rel))
            if not pat:
                continue
            cands = [c for c in _resolve(pat, PurePosixPath(rel), names)
                     if text(c).count("\n") <= MAX_INCLUDE_LINES
                     and (PHP_SOURCE_RX.search(text(c)) or (includer_has_source and PHP_SINK_RX.search(text(c))))]
            if not cands or len(cands) > MAX_CANDIDATES:
                continue
            l0 = src.count("\n", 0, m.start("kw")) + 1
            l1 = src.count("\n", 0, m.end()) + 1
            plans.append((l0, l1, cands))
        if not plans:
            continue
        # variantes: el include con varias opciones se combina con la primera opción de los demás
        variants = [[p[2][0] for p in plans]]
        for i, p in enumerate(plans):
            for alt in p[2][1:]:
                v = list(variants[0])
                v[i] = alt
                variants.append(v)
        lines = src.splitlines()
        for vi, choice in enumerate(variants[:MAX_VARIANTS]):
            out, lmap = [], []
            by_line = {p[0]: (p[1], c) for p, c in zip(plans, choice)}
            n = 1
            while n <= len(lines):
                if n in by_line:
                    end, inc = by_line[n]
                    out.append("?>")
                    lmap.append((rel, n))
                    for j, l in enumerate(text(inc).splitlines(), 1):
                        out.append(l)
                        lmap.append((inc, j))
                    out.append("<?php")
                    lmap.append((rel, end))
                    n = end + 1
                    continue
                out.append(lines[n - 1])
                lmap.append((rel, n))
                n += 1
            unit_text = "\n".join(out) + "\n"
            srcs = [lmap[i] for i, l in enumerate(out) if PHP_SOURCE_RX.search(l)]
            units.append(Unit(name=f"u{len(units):05d}.php", text=unit_text, linemap=lmap, sources=srcs))
    return units


def _function_body_lines(text: str) -> set[int]:
    """Índices (0-based) de las líneas que están dentro del cuerpo de una función PHP."""
    inside: set[int] = set()
    for m in re.finditer(r"\bfunction\b[^{;]*\{", text):
        depth, i = 1, m.end()
        while i < len(text) and depth:
            c = text[i]
            if c in "'\"":                      # saltar strings simples
                q, i = c, i + 1
                while i < len(text) and text[i] != q:
                    i += 2 if text[i] == "\\" else 1
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            i += 1
        first, last = text.count("\n", 0, m.start()), text.count("\n", 0, i)
        inside.update(range(first + 1, last + 1))
    return inside


# ===================================================================== B) resúmenes de funciones

def _enclosing_function(lines: list[str], line: int, lang: str) -> str | None:
    rx = FUNC_RX[lang]
    for i in range(line - 1, -1, -1):
        m = rx.search(lines[i])
        if m:
            return next(g for g in m.groups() if g)
    return None


def _summary_rule(rule: dict, lang: str) -> dict:
    srcs = [{"pattern-inside": p} for p in PARAM_SOURCE[lang]]
    new = {k: v for k, v in rule.items() if k not in ("pattern-sources", "metadata", "id", "message")}
    new.update(id=f"{rule['id']}__resumen", message="resumen", metadata={},
               **{"pattern-sources": [{"patterns": [{"pattern-either": srcs} if len(srcs) > 1 else srcs[0],
                                                    {"pattern": "$PARAM"}]}]})
    return new


def _call_sinks(lang: str, names: list[str], classes: dict[str, str] | None = None) -> list[dict]:
    rx = "^(" + "|".join(re.escape(n) for n in sorted(names)) + ")$"
    if lang == "java":
        # En Java el nombre de un método propio suele coincidir con métodos de la biblioteca
        # (response.setHeader, url.openStream…): solo cuentan las llamadas sin receptor, con this,
        # con el nombre de la clase o sobre una variable declarada de esa clase.
        out = []
        for n in sorted(names):
            cls = (classes or {}).get(n)
            pats = [f"{n}(...)", f"this.{n}(...)"]
            if cls:
                pats += [f"{cls}.{n}(...)", f"({cls} $OBJ).{n}(...)"]
            out.append({"pattern-either": [{"pattern": p} for p in pats]})
        return [{"pattern-either": out}] if len(out) > 1 else out
    if lang == "php":
        pats = ["$FN(...)", "$OBJ->$FN(...)", "$CLS::$FN(...)"]
    else:
        pats = ["$FN(...)", "$OBJ.$FN(...)"]
    return [{"patterns": [{"pattern-either": [{"pattern": p} for p in pats]},
                          {"metavariable-regex": {"metavariable": "$FN", "regex": rx}}]}]


def _derived_rule(rule: dict, lang: str, names: list[str], level: int,
                  classes: dict[str, str] | None = None) -> dict:
    new = {k: v for k, v in rule.items() if k not in ("pattern-sinks", "id")}
    new["id"] = f"{rule['id']}__via{level}"
    new["pattern-sinks"] = _call_sinks(lang, names, classes)
    return new


def _declaring_class(root: Path, rel: str, line: int) -> str | None:
    """Clase Java que contiene la línea (la declaración de clase más cercana hacia arriba)."""
    lines = _read(root / rel).splitlines()[:line]
    for l in reversed(lines):
        m = re.search(r"\b(?:class|enum|record|interface)\s+([A-Z][\w$]*)", l)
        if m:
            return m.group(1)
    return None


# ===================================================================== detector

class InterfileDetector:
    name = "entre-archivos"

    def __init__(self, timeout: int = 1800, levels: int = 2):
        self.timeout = timeout
        self.levels = levels

    def scan(self, root: Path) -> list[Finding]:
        root = root.resolve()
        base = [r for r in _taint_rules() if _lang(r)]
        by_id = {r["id"]: r for r in base}
        langs = {_lang(r) for r in base}
        # inventario: textos y cuántas veces se define cada nombre de función
        files = {lang: list(_files(root, lang)) for lang in langs}
        texts = {p: _read(p) for ps in files.values() for p in ps}
        defs: dict[str, dict[str, int]] = {lang: {} for lang in langs}
        for lang, ps in files.items():
            for p in ps:
                for m in FUNC_RX[lang].finditer(texts[p]):
                    n = next(g for g in m.groups() if g)
                    defs[lang][n] = defs[lang].get(n, 0) + 1

        tmp = Path(tempfile.mkdtemp(prefix="hallazgo-entre-"))
        try:
            units = build_units(root)
            udir = tmp / "unidades"
            udir.mkdir()
            for u in units:
                (udir / u.name).write_text(u.text)
            umap = {u.name: u for u in units}
            findings: list[Finding] = []

            # Nivel 0: resumen de funciones en todo el proyecto (+ reglas normales en las unidades PHP)
            cfg = tmp / "nivel0.yml"
            cfg.write_text(yaml.safe_dump({"rules": [_summary_rule(r, _lang(r)) for r in base]}, allow_unicode=True))
            results = _run_semgrep(cfg, root, self.timeout)
            if units:
                cfg_u = tmp / "unidades.yml"
                cfg_u.write_text(yaml.safe_dump({"rules": [r for r in base if _lang(r) == "php"]}, allow_unicode=True))
                for r in _run_semgrep(cfg_u, udir, self.timeout):
                    findings += self._from_unit(r, umap, by_id, root, via=None)

            known: dict[str, dict[str, tuple[str, int]]] = {}
            for level in range(1, self.levels + 1):
                wrappers = self._wrappers(results, root, defs, known)
                if not wrappers:
                    break
                for rid, fns in wrappers.items():
                    known.setdefault(rid, {}).update(fns)
                derived = {rid: _derived_rule(by_id[rid], _lang(by_id[rid]), list(fns), level,
                                              {fn: _declaring_class(root, *loc) for fn, loc in fns.items()}
                                              if _lang(by_id[rid]) == "java" else None)
                           for rid, fns in wrappers.items()}
                rules = list(derived.values())
                if level < self.levels:        # en la misma pasada, el resumen del nivel siguiente
                    for rid, d in derived.items():
                        nxt = _summary_rule({**d, "id": rid}, _lang(d))
                        rules.append(nxt)
                cfg = tmp / f"nivel{level}.yml"
                cfg.write_text(yaml.safe_dump({"rules": rules}, allow_unicode=True))
                # solo los archivos que llaman a alguna de las funciones encontradas
                names = {fn for fns in wrappers.values() for fn in fns}
                call_rx = re.compile(r"\b(" + "|".join(re.escape(n) for n in names) + r")\s*\(")
                targets = [p for p, t in texts.items() if call_rx.search(t)]
                if units and any(_lang(by_id[rid]) == "php" for rid in wrappers):
                    targets.append(udir)
                results = _run_semgrep(cfg, targets, self.timeout) if targets else []
                for r in results:
                    if "__via" not in r["check_id"]:
                        continue
                    if Path(r["path"]).parent == udir or Path(r["path"]).resolve().parent == udir.resolve():
                        findings += self._from_unit(r, umap, by_id, root, via=known)
                    else:
                        findings += self._from_file(r, by_id, root, known)
                results = [r for r in results if "__resumen" in r["check_id"]]
            return findings
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _wrappers(self, results, root, defs, known) -> dict[str, dict[str, tuple[str, int]]]:
        """Funciones (de nombre único en el proyecto) cuyo parámetro llega a una operación peligrosa."""
        out: dict[str, dict[str, tuple[str, int]]] = {}
        lines_cache: dict[str, list[str]] = {}
        for r in results:
            rid = r["check_id"].split(".")[-1].split("__")[0]
            p = Path(r["path"])
            p = p if p.is_absolute() else (Path.cwd() / p)
            lang = LANG_OF_EXT.get(p.suffix.lower())
            if not lang:
                continue
            rel = p.resolve().relative_to(root).as_posix()
            lines = lines_cache.setdefault(rel, _read(p).splitlines())
            fn = _enclosing_function(lines, r["start"]["line"], lang)
            if (not fn or fn.lower() in GENERIC_NAMES or len(fn) < 4
                    or defs.get(lang, {}).get(fn, 0) != 1 or fn in known.get(rid, {})):
                continue
            out.setdefault(rid, {}).setdefault(fn, (rel, r["start"]["line"]))
        return out

    # ------------------------------------------------------------- conversión de resultados
    def _base_finding(self, rule: dict, rel: str, line: int, end: int, root: Path) -> Finding:
        meta = rule.get("metadata", {})
        return Finding(
            detector="semgrep",
            rule_id=rule["id"],
            title=meta.get("title") or rule["id"],
            description=str(rule.get("message", "")).strip(),
            cwe=_cwes(meta),
            severity=SEVERITY_MAP.get(rule.get("severity", "WARNING"), Severity.medium),
            confidence=CONFIDENCE_MAP.get(str(meta.get("confidence", "MEDIUM")).upper(), Confidence.media),
            location=Location(path=rel, start_line=line, end_line=end, snippet=read_snippet(root / rel, line, end)),
            remediation=meta.get("remediation", ""),
            references=list(meta.get("references", [])),
        )

    def _via_note(self, rid: str, call_text: str, wrappers) -> tuple[str, str] | None:
        for fn, (frel, fline) in (wrappers or {}).get(rid, {}).items():
            if re.search(rf"\b{re.escape(fn)}\s*\(", call_text):
                return fn, f"{frel}:{fline}"
        return None

    def _from_file(self, r: dict, by_id: dict, root: Path, wrappers) -> list[Finding]:
        rid = r["check_id"].split(".")[-1].split("__")[0]
        p = Path(r["path"])
        p = p if p.is_absolute() else (Path.cwd() / p)
        rel = p.resolve().relative_to(root).as_posix()
        f = self._base_finding(by_id[rid], rel, r["start"]["line"], r["end"]["line"], root)
        via = self._via_note(rid, f.location.snippet, wrappers)
        if via:
            f.triage_notes.append(f"Flujo entre funciones: la función {via[0]} ({via[1]}) lleva el dato hasta "
                                  f"una operación peligrosa.")
            f.description += f" El dato llega a través de la función {via[0]}, definida en {via[1]}."
        f.triage_notes.append("Detectado por el análisis entre archivos.")
        return [f]

    def _from_unit(self, r: dict, umap: dict, by_id: dict, root: Path, via) -> list[Finding]:
        u = umap.get(Path(r["path"]).name)
        if u is None:
            return []
        rid = r["check_id"].split(".")[-1].split("__")[0]
        s, e = r["start"]["line"], r["end"]["line"]
        if not (1 <= s <= len(u.linemap)):
            return []
        rel, line = u.linemap[s - 1]
        rel_e, line_e = u.linemap[min(e, len(u.linemap)) - 1]
        end = line_e if rel_e == rel else line
        f = self._base_finding(by_id[rid], rel, line, end, root)
        # origen: preferir la línea que asigna una variable usada en la línea de destino
        sink_vars = set(re.findall(r"\$[A-Za-z_]\w*", f.location.snippet))
        unit_lines = u.text.splitlines()
        in_functions = _function_body_lines(u.text)
        others = [(i, sf, sl) for i, (sf, sl) in enumerate(u.linemap)
                  if sf != rel and i not in in_functions and PHP_SOURCE_RX.search(unit_lines[i])]
        assign_rx = re.compile(r"\s*(\$[A-Za-z_]\w*)(\s*\[[^\]]*\])*\s*[.]?=(?!=)")

        def rank(item):
            i, sf, sl = item
            m = assign_rx.match(unit_lines[i])
            return (0 if m and m.group(1) in sink_vars else 1 if m else 2, i)
        origin = min(others, key=rank)[1:] if others else None
        if origin is None and not via:
            return []   # mismo archivo y sin función intermedia: ya lo reporta el análisis normal
        if origin:
            f.triage_notes.append(f"Flujo entre archivos: la entrada se lee en {origin[0]}:{origin[1]} "
                                  f"y llega aquí a través de un include.")
            f.description += f" La entrada se lee en {origin[0]} (línea {origin[1]}), un archivo incluido."
        v = self._via_note(rid, f.location.snippet, via)
        if v:
            f.triage_notes.append(f"Flujo entre funciones: la función {v[0]} ({v[1]}) lleva el dato hasta "
                                  f"una operación peligrosa.")
            f.description += f" El dato llega a través de la función {v[0]}, definida en {v[1]}."
        f.triage_notes.append("Detectado por el análisis entre archivos.")
        return [f]
