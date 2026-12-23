"""Alcanzabilidad: ¿desde qué entrada pública se llega a cada hallazgo, y con o sin iniciar sesión?

1. Reconoce las entradas del proyecto: archivos PHP que se abren directo desde el navegador y rutas
   HTTP de Flask, FastAPI, Django, Express y Odoo.
2. Determina si cada entrada exige autenticación (decoradores, middleware, llamadas de verificación).
3. Construye un grafo de llamadas entre funciones (solo nombres únicos en el proyecto) y lo recorre
   desde cada entrada.
4. Anota cada hallazgo con: estado (publica | autenticada | sin_entrada | desconocido), la entrada y el
   camino de funciones.

Es un análisis heurístico: las entradas que no reconoce (otros frameworks, rutas definidas por
configuración) dejan el hallazgo como "sin_entrada", que significa "no encontré cómo se llega", no
"es inalcanzable".
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .detectors.interfile import FUNC_RX, SKIP_DIRS, _include_pattern, _resolve
from .models import Finding, Reach

LANG_EXT = {".php": "php", ".inc": "php", ".phtml": "php", ".py": "python",
            ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "javascript"}
PHP_LIB_DIRS = {"src", "lib", "libs", "vendor", "inc", "includes", "include", "classes", "class", "tests", "test",
                "templates", "template", "node_modules", "migrations", "install", "locale", "locales", "config",
                "bin", "cli", "scripts", "tools"}     # scripts de consola: no se abren por HTTP
CLI_ONLY_RX = re.compile(r"PHP_SAPI\s*!==?\s*['\"]cli|php_sapi_name\(\)\s*!==?\s*['\"]cli|"
                         r"(?:PHP_SAPI|php_sapi_name\(\))\s*===?\s*['\"]cli['\"]\s*\)?\s*\|\|\s*die|"
                         r"if\s*\(\s*(?:PHP_SAPI|php_sapi_name\(\))\s*!=")
MAX_DEPTH = 6
PUBLIC, AUTH, NONE, UNKNOWN = "publica", "autenticada", "sin_entrada", "desconocido"

AUTH_PHP_RX = re.compile(
    r"\b(?:(Session::check\w+|require_login|require_admin|require_capability|require_sesskey|is_user_logged_in|"
    r"current_user_can|auth_redirect|"
    r"(?:check|require|ensure|verify|must)_?(?:login|logged|auth|session|user|admin|permission|right)\w*)\s*\(|"
    r"(dvwaPageStartup)\s*\(\s*array\s*\(\s*['\"]authenticated)",
    re.I)
AUTH_PY_DECORATOR_RX = re.compile(r"@[\w.]*\b(\w*(login|auth|jwt|token|permission|roles?|admin|staff|superuser)"
                                  r"\w*(_required|_accepted)?|user_passes_test)\b", re.I)
AUTH_PY_DEPENDS_RX = re.compile(r"Depends\(\s*[\w.]*(user|auth|token|login|admin|secur|verify|current)\w*", re.I)
AUTH_PY_MIXIN_RX = re.compile(r"\b(LoginRequiredMixin|PermissionRequiredMixin|UserPassesTestMixin|\w*Auth\w*Mixin|"
                              r"IsAuthenticated)\b")
AUTH_JS_RX = re.compile(r"auth|login|logged|session|jwt|token|passport|guard|admin|role|permission|ensure|"
                        r"protect|verif", re.I)
FLASK_RX = re.compile(r"^\s*@[\w.]+\.(route|get|post|put|delete|patch|api_route)\(\s*(?:\[\s*)?['\"]([^'\"]*)['\"]"
                      r"(.*)$")
ODOO_RX = re.compile(r"^\s*@route\(\s*(?:\[\s*)?['\"]([^'\"]*)['\"](.*)$")
DJANGO_RX = re.compile(r"\b(?:path|re_path|url)\(\s*r?['\"]([^'\"]*)['\"]\s*,\s*(login_required\()?\s*([\w.]+)")
EXPRESS_RX = re.compile(r"\b(\w+)\.(get|post|put|delete|patch|all)\(\s*(['\"`])([^'\"`]+)\3\s*,")
KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "array", "isset", "empty", "echo",
            "print", "elif", "and", "or", "not", "def", "class", "new", "list", "dict", "set", "str", "int",
            "len", "super", "self", "this", "require", "include", "typeof", "await", "async"}
CALL_RX = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")


@dataclass
class Func:
    name: str
    file: str
    start: int            # 1-based, línea de la definición
    end: int              # 1-based, última línea del cuerpo
    lang: str
    decorators: list[str] = field(default_factory=list)
    cls: str | None = None
    cls_bases: str = ""


@dataclass
class Entry:
    label: str
    auth: str             # publica | autenticada
    evidence: str
    file: str
    funcs: list[str] = field(default_factory=list)       # funciones manejadoras
    region: tuple[int, int] | None = None                 # líneas del manejador en línea
    php_toplevel: bool = False                            # el archivo completo (fuera de funciones) es la entrada


# ===================================================================== análisis de código

def _brace_end(text: str, i: int) -> int:
    """Índice del '}' que cierra la '{' en la posición i (salta strings simples)."""
    depth = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c in "'\"`":
            q = c
            i += 1
            while i < n and text[i] != q:
                i += 2 if text[i] == "\\" else 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def _functions(text: str, rel: str, lang: str) -> list[Func]:
    out: list[Func] = []
    lines = text.splitlines()
    if lang == "python":
        cls_stack: list[tuple[int, str, str]] = []
        for i, line in enumerate(lines):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            ind = len(line) - len(line.lstrip())
            while cls_stack and ind <= cls_stack[-1][0]:
                cls_stack.pop()
            mc = re.match(r"\s*class\s+(\w+)\s*(\(([^)]*)\))?", line)
            if mc:
                cls_stack.append((ind, mc.group(1), mc.group(3) or ""))
                continue
            m = re.match(r"\s*(?:async\s+)?def\s+(\w+)\s*\(", line)
            if not m:
                continue
            end = len(lines)
            for j in range(i + 1, len(lines)):
                lj = lines[j]
                if lj.strip() and not lj.lstrip().startswith("#") and len(lj) - len(lj.lstrip()) <= ind:
                    end = j
                    break
            decos, k = [], i - 1
            while k >= 0 and lines[k].strip().startswith("@"):
                decos.insert(0, lines[k].strip())
                k -= 1
            # parámetros (pueden ocupar varias líneas) quedan en la "firma" para detectar Depends(...)
            sig_end = i
            while sig_end < len(lines) - 1 and not lines[sig_end].rstrip().endswith(":"):
                sig_end += 1
            decos.append("firma: " + " ".join(l.strip() for l in lines[i:sig_end + 1]))
            cls = cls_stack[-1] if cls_stack else None
            out.append(Func(m.group(1), rel, i + 1, end, lang, decos, cls[1] if cls else None, cls[2] if cls else ""))
        return out
    for m in FUNC_RX[lang].finditer(text):
        name = next(g for g in m.groups() if g)
        if name in KEYWORDS:
            continue
        brace = text.find("{", m.end() - 1)
        semi = text.find(";", m.end() - 1)
        if brace == -1 or (semi != -1 and semi < brace and lang == "php"):
            continue    # método abstracto o declaración sin cuerpo
        end = _brace_end(text, brace)
        out.append(Func(name, rel, _line_of(text, m.start()), _line_of(text, end), lang))
    return out


def _php_toplevel(text: str, funcs: list[Func]) -> tuple[bool, str]:
    """(¿tiene código ejecutable fuera de funciones y clases?, texto de nivel superior)."""
    lines = text.splitlines()
    inside = set()
    for f in funcs:
        inside.update(range(f.start, f.end + 1))
    for m in re.finditer(r"\b(class|trait|interface|enum)\s+\w+[^{;]*\{", text):
        end = _brace_end(text, text.find("{", m.start()))
        inside.update(range(_line_of(text, m.start()), _line_of(text, end) + 1))
    top = [l for n, l in enumerate(lines, 1) if n not in inside]
    code = [l.strip() for l in top
            if l.strip() and not re.match(r"(<\?php|\?>|//|#|/\*|\*|namespace\b|use\b|declare\b|"
                                          r"(include|require)(_once)?\b|defined\b|\})", l.strip())]
    return bool(code), "\n".join(top)


def _calls(text_lines: list[str], f: Func) -> set[str]:
    body = "\n".join(text_lines[f.start:f.end])   # desde la línea siguiente a la definición
    return {n for n in CALL_RX.findall(body) if n not in KEYWORDS and n != f.name}


# ===================================================================== índice del proyecto

@dataclass
class CentralAuth:
    """Política de acceso aplicada por el framework antes de ejecutar cada script (front controller/firewall)."""

    name: str
    public_prefixes: list[str]
    evidence: str

    def strategy(self, rel: str) -> tuple[str, str]:
        path = "/" + rel
        if any(path.startswith(p) for p in self.public_prefixes):
            return PUBLIC, f"{self.name}: ruta marcada sin verificación (no_check)"
        return AUTH, self.evidence


def _central_auth(texts: dict[str, str]) -> CentralAuth | None:
    """GLPI ≥ 11: src/Glpi/Http/Firewall.php exige sesión a todo script heredado salvo una lista explícita."""
    for rel, t in texts.items():
        if rel.endswith("Http/Firewall.php") and "FALLBACK_STRATEGY_FOR_LEGACY_SCRIPTS" in t:
            prefixes = re.findall(r"['\"](/[\w./-]+)['\"]\s*\]?\s*=>?\s*self::STRATEGY_NO_CHECK", t)
            prefixes += re.findall(r"\$paths\[['\"](/[\w./-]+)['\"]\]\s*=\s*self::STRATEGY_NO_CHECK", t)
            return CentralAuth("Firewall de GLPI", sorted(set(prefixes)),
                               "Firewall de GLPI: exige sesión por defecto (FALLBACK_STRATEGY_FOR_LEGACY_SCRIPTS)")
    return None


SECURITY_STRATEGY_RX = re.compile(r"\$SECURITY_STRATEGY\s*=\s*['\"](\w+)['\"]")


class ProjectIndex:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.texts: dict[str, str] = {}
        self.lang: dict[str, str] = {}
        for p in self.root.rglob("*"):
            if not p.is_file() or p.suffix.lower() not in LANG_EXT:
                continue
            rel = p.relative_to(self.root).as_posix()
            if SKIP_DIRS.intersection(PurePosixPath(rel).parts):
                continue
            try:
                self.texts[rel] = p.read_text(errors="replace")
            except OSError:
                continue
            self.lang[rel] = LANG_EXT[p.suffix.lower()]
        self.funcs: dict[str, list[Func]] = {rel: _functions(t, rel, self.lang[rel]) for rel, t in self.texts.items()}
        self.by_name: dict[tuple[str, str], list[Func]] = {}
        for fs in self.funcs.values():
            for f in fs:
                self.by_name.setdefault((f.lang, f.name), []).append(f)
        self.entries: list[Entry] = []
        self.central = _central_auth(self.texts)
        self.includers = self._include_graph()
        self._find_entries()

    def unique(self, lang: str, name: str) -> Func | None:
        fs = self.by_name.get((lang, name), [])
        return fs[0] if len(fs) == 1 else None

    def enclosing(self, rel: str, line: int) -> Func | None:
        best = None
        for f in self.funcs.get(rel, []):
            if f.start <= line <= f.end and (best is None or f.start >= best.start):
                best = f
        return best

    # ------------------------------------------------------------- entradas
    def _find_entries(self) -> None:
        for rel, text in self.texts.items():
            lang = self.lang[rel]
            if lang == "php":
                self._php_entry(rel, text)
            elif lang == "python":
                self._python_entries(rel, text)
            else:
                self._express_entries(rel, text)
        for rel, text in self.texts.items():
            if self.lang[rel] == "python" and PurePosixPath(rel).name == "urls.py":
                self._django_entries(rel, text)

    def _php_entry(self, rel: str, text: str) -> None:
        if PHP_LIB_DIRS.intersection(p.lower() for p in PurePosixPath(rel).parts[:-1]):
            return
        if rel in self.includers:      # fragmento que otros archivos incluyen: hereda la entrada de quien lo incluye
            return
        executable, top = _php_toplevel(text, self.funcs[rel])
        if not executable or CLI_ONLY_RX.search(top):
            return
        m = AUTH_PHP_RX.search(top)
        strat = SECURITY_STRATEGY_RX.search(top)
        if m:
            auth, ev = AUTH, (m.group(1) or m.group(2)) + "()"
        elif strat and strat.group(1) == "no_check":
            auth, ev = PUBLIC, "$SECURITY_STRATEGY = 'no_check'"
        elif self.central:
            auth, ev = self.central.strategy(rel)
        else:
            auth, ev = PUBLIC, "no se encontró verificación de sesión en el archivo"
        self.entries.append(Entry(label=rel, auth=auth, evidence=ev, file=rel, php_toplevel=True))

    def _python_entries(self, rel: str, text: str) -> None:
        lines = text.splitlines()
        for f in self.funcs[rel]:
            decos = [d for d in f.decorators if not d.startswith("firma: ")]
            sig = next((d[7:] for d in f.decorators if d.startswith("firma: ")), "")
            route = None
            is_odoo = bool(re.search(r"^\s*(from|import)\s+odoo\b", text, re.M))
            for d in decos:
                m = ODOO_RX.match(d.replace("@http.route", "@route", 1)) if is_odoo else None
                if m:
                    am = re.search(r"auth\s*=\s*['\"](\w+)", m.group(2))
                    odoo_auth = am.group(1) if am else "user"
                    route = (f"{m.group(1)} (Odoo, auth='{odoo_auth}')",
                             PUBLIC if odoo_auth in ("public", "none") else AUTH)
                    break
                m = FLASK_RX.match(d)
                if m:
                    verb = m.group(1).upper()
                    if verb in ("ROUTE", "API_ROUTE"):
                        mm = re.search(r"methods\s*=\s*\[\s*['\"](\w+)", m.group(3))
                        verb = mm.group(1).upper() if mm else "GET"
                    route = (f"{verb} {m.group(2)}", None)
                    break
            if not route:
                continue
            label, forced = route
            if forced:
                auth, ev = forced, label.split("(")[-1].rstrip(")")
            else:
                deco = next((AUTH_PY_DECORATOR_RX.search(d) for d in decos if AUTH_PY_DECORATOR_RX.search(d)), None)
                dep = AUTH_PY_DEPENDS_RX.search(sig)
                if deco:
                    auth, ev = AUTH, "@" + deco.group(1)
                elif dep:
                    auth, ev = AUTH, dep.group(0) + ")"
                else:
                    auth, ev = PUBLIC, "sin decorador de autenticación"
            self.entries.append(Entry(label=f"{label} ({rel}:{f.start})", auth=auth, evidence=ev, file=rel,
                                      funcs=[f.name]))

    def _django_entries(self, rel: str, text: str) -> None:
        for m in DJANGO_RX.finditer(text):
            route, wrapped, target = m.group(1), m.group(2), m.group(3)
            parts = target.split(".")
            name = parts[-2] if parts[-1] == "as_view" and len(parts) > 1 else parts[-1]
            handlers: list[Func] = []
            cls_funcs = [f for fs in self.funcs.values() for f in fs if f.lang == "python" and f.cls == name]
            if cls_funcs:
                handlers = [f for f in cls_funcs if f.name in ("get", "post", "put", "patch", "delete", "dispatch")]
            else:
                f = self.unique("python", name)
                handlers = [f] if f else []
            for f in handlers:
                decos = [d for d in f.decorators if not d.startswith("firma: ")]
                deco = next((AUTH_PY_DECORATOR_RX.search(d) for d in decos if AUTH_PY_DECORATOR_RX.search(d)), None)
                mixin = AUTH_PY_MIXIN_RX.search(f.cls_bases or "")
                if wrapped:
                    auth, ev = AUTH, "login_required(...) en urls.py"
                elif deco:
                    auth, ev = AUTH, "@" + deco.group(1)
                elif mixin:
                    auth, ev = AUTH, mixin.group(1)
                else:
                    auth, ev = PUBLIC, "sin decorador ni mixin de autenticación"
                self.entries.append(Entry(label=f"/{route.lstrip('^/')} (Django, {f.file}:{f.start})", auth=auth,
                                          evidence=ev, file=f.file, funcs=[f.name] if not f.cls else [],
                                          region=(f.start, f.end) if f.cls else None))

    def _express_entries(self, rel: str, text: str) -> None:
        for m in EXPRESS_RX.finditer(text):
            if m.group(1) in ("res", "req", "map", "cache", "headers", "params", "query"):
                continue
            open_paren = text.find("(", m.start(2))
            close = _paren_end(text, open_paren)
            args = _split_args(text[open_paren + 1:close])[1:]
            if not args:
                continue
            handler, middlewares = args[-1], args[:-1]
            mw = next((a for a in middlewares if AUTH_JS_RX.search(a)), None)
            auth, ev = (AUTH, mw.strip()) if mw else (PUBLIC, "sin middleware de autenticación")
            label = f"{m.group(2).upper()} {m.group(4)} ({rel}:{_line_of(text, m.start())})"
            if "=>" in handler or re.match(r"\s*(async\s+)?function\b", handler):
                start = _line_of(text, open_paren + 1 + text[open_paren + 1:close].rfind(handler.strip()[:20]))
                self.entries.append(Entry(label=label, auth=auth, evidence=ev, file=rel,
                                          region=(start, _line_of(text, close))))
            else:
                name = handler.strip().split(".")[-1]
                if re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                    self.entries.append(Entry(label=label, auth=auth, evidence=ev, file=rel, funcs=[name]))

    # ------------------------------------------------------------- includes de PHP
    def _include_graph(self) -> dict[str, list[str]]:
        """archivo incluido → archivos que lo incluyen."""
        php = sorted(r for r, l in self.lang.items() if l == "php")
        out: dict[str, list[str]] = {}
        rx = re.compile(r"\b(?:include|include_once|require|require_once)\b\s*\(?\s*([^;]+?)\s*\)?\s*;")
        for rel in php:
            for m in rx.finditer(self.texts[rel]):
                pat = _include_pattern(m.group(1), PurePosixPath(rel))
                if not pat:
                    continue
                cands = _resolve(pat, PurePosixPath(rel), php)
                if len(cands) > 6:      # include dinámico que calza con medio proyecto: no informa nada
                    continue
                for c in cands:
                    if rel not in out.setdefault(c, []):
                        out[c].append(rel)
        return out


def _paren_end(text: str, i: int) -> int:
    depth, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "'\"`":
            q = c
            i += 1
            while i < n and text[i] != q:
                i += 2 if text[i] == "\\" else 1
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _split_args(s: str) -> list[str]:
    out, depth, cur, i = [], 0, "", 0
    while i < len(s):
        c = s[i]
        if c in "'\"`":
            q, j = c, i + 1
            while j < len(s) and s[j] != q:
                j += 2 if s[j] == "\\" else 1
            cur += s[i:j + 1]
            i = j + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    if cur.strip():
        out.append(cur)
    return out


# ===================================================================== recorrido y anotación

def _rank(auth: str) -> int:
    return 0 if auth == PUBLIC else 1


def reachable(idx: ProjectIndex) -> dict[tuple[str, str], tuple[Entry, list[str]]]:
    """(lenguaje, función) → (mejor entrada que la alcanza, camino de funciones)."""
    best: dict[tuple[str, str], tuple[Entry, list[str]]] = {}
    queue: deque[tuple[tuple[str, str], Entry, list[str], int]] = deque()
    for e in idx.entries:
        lang = idx.lang[e.file]
        starts: set[str] = set(e.funcs)
        lines = idx.texts[e.file].splitlines()
        if e.php_toplevel:
            _, top = _php_toplevel(idx.texts[e.file], idx.funcs[e.file])
            starts |= {n for n in CALL_RX.findall(top) if n not in KEYWORDS}
        if e.region:
            starts |= {n for n in CALL_RX.findall("\n".join(lines[e.region[0] - 1:e.region[1]])) if n not in KEYWORDS}
        for n in starts:
            f = idx.unique(lang, n)
            if f is None and n in e.funcs:
                f = next((x for x in idx.funcs[e.file] if x.name == n), None)   # manejador del mismo archivo
            if f:
                queue.append(((lang, f.name), e, [n], 0))
    while queue:
        key, entry, path, depth = queue.popleft()
        prev = best.get(key)
        if prev and _rank(prev[0].auth) <= _rank(entry.auth):
            continue
        best[key] = (entry, path)
        if depth >= MAX_DEPTH:
            continue
        f = next((x for x in idx.by_name.get(key, [])), None)
        if not f:
            continue
        lines = idx.texts[f.file].splitlines()
        for n in _calls(lines, f):
            g = idx.unique(f.lang, n)
            if g:
                queue.append(((g.lang, g.name), entry, path + [n], depth + 1))
    return best


def annotate(findings: list[Finding], root: Path, idx: ProjectIndex | None = None) -> dict[str, int]:
    idx = idx or ProjectIndex(root)
    reach = reachable(idx)
    langs_with_entries = {idx.lang[e.file] for e in idx.entries}
    stats: dict[str, int] = {}
    for f in findings:
        if f.known_vulnerability or f.detector == "secretos":
            continue
        rel = f.location.path
        lang = idx.lang.get(rel)
        if not lang or not f.location.start_line:
            continue
        f.reach = _locate(idx, reach, rel, f.location.start_line, lang, langs_with_entries)
        stats[f.reach.estado] = stats.get(f.reach.estado, 0) + 1
    return stats


def _as_reach(e: Entry, path: list[str]) -> Reach:
    return Reach(estado=e.auth, entrada=e.label, cadena=path, evidencia=e.evidence)


def _locate(idx: ProjectIndex, reach, rel: str, line: int, lang: str, langs_with_entries: set[str]) -> Reach:
    fn = idx.enclosing(rel, line)
    # 1) dentro de un manejador en línea (Express) o de una clase manejadora (Django)
    hits = [e for e in idx.entries if e.file == rel and e.region and e.region[0] <= line <= e.region[1]]
    # 2) código de nivel superior de un archivo PHP que es entrada
    if fn is None:
        hits += [e for e in idx.entries if e.file == rel and e.php_toplevel]
    # 3) la función manejadora misma
    if fn is not None:
        hits += [e for e in idx.entries if e.file == rel and fn.name in e.funcs]
    if hits:
        e = min(hits, key=lambda x: _rank(x.auth))
        return _as_reach(e, [fn.name] if fn and fn.name in e.funcs else [])
    # 4) función alcanzable desde alguna entrada
    if fn is not None and (lang, fn.name) in reach:
        e, path = reach[(lang, fn.name)]
        return _as_reach(e, path)
    # 5) archivo PHP incluido por una entrada (comparte su ejecución)
    if lang == "php" and fn is None:
        seen, frontier = {rel}, [rel]
        for _ in range(3):
            nxt = []
            for r in frontier:
                for inc in idx.includers.get(r, []):
                    if inc in seen:
                        continue
                    seen.add(inc)
                    es = [e for e in idx.entries if e.file == inc and e.php_toplevel]
                    if es:
                        e = min(es, key=lambda x: _rank(x.auth))
                        return Reach(estado=e.auth, entrada=e.label, cadena=[f"incluido por {inc}"],
                                     evidencia=e.evidence)
                    nxt.append(inc)
            frontier = nxt
    if lang not in langs_with_entries:
        return Reach(estado=UNKNOWN, entrada="", cadena=[],
                     evidencia="no se reconocieron entradas HTTP en este proyecto (¿es una biblioteca?)")
    return Reach(estado=NONE, entrada="", cadena=[],
                 evidencia="ninguna entrada reconocida llega a este código")
