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
            ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "javascript",
            ".go": "go", ".java": "java"}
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

# --- Go
GO_ROUTE_RX = re.compile(r"\b(\w+)\.(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|Any|Get|Post|Put|"
                         r"Delete|Patch|Head|Options|Match)\(\s*\"((?:[A-Z]+\s+)?/[^\"]*)\"\s*,")
GO_AUTH_RX = re.compile(r"auth|login|logged|session|jwt|bearer|guard|admin|role|permission|protect|verif|"
                        r"require(d)?user|apikey|api_key", re.I)
# --- Java
JAVA_MAPPING_RX = re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\b(?:\s*\((.*?)\))?", re.S)
JAVA_JAXRS_RX = re.compile(r"@(GET|POST|PUT|DELETE|PATCH|HEAD)\b")
JAVA_PATH_RX = re.compile(r"@Path\s*\(\s*(?:value\s*=\s*)?\"([^\"]*)\"")
JAVA_AUTH_ANN_RX = re.compile(r"@(PreAuthorize|PostAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\b(?:\s*\((.*?)\)\s*$)?",
                              re.S | re.M)
JAVA_SERVLET_AUTH_RX = re.compile(r"\.(getUserPrincipal|getRemoteUser|isUserInRole|authenticate)\s*\(")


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


def _ant_to_regex(pattern: str) -> re.Pattern:
    """Patrón de rutas de Spring (/api/**, /user/*, /item/{id}) → expresión regular."""
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("/**", i):
            out += "(?:/.*)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "{":
            j = pattern.find("}", i)
            out += "[^/]+"
            i = j + 1 if j != -1 else len(pattern)
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile(out + "/?$")


@dataclass
class SpringSecurity:
    """Reglas de acceso de Spring Security (anyRequest().authenticated(), requestMatchers(...).permitAll())."""

    default: str                    # publica | autenticada
    public: list[str]               # patrones permitAll
    evidence: str
    dynamic: bool = False           # hay rutas públicas que vienen de la configuración (variables)

    def strategy(self, path: str) -> tuple[str, str]:
        for pat in self.public:
            if _ant_to_regex(pat).match(path):
                return PUBLIC, f"Spring Security: {pat} con permitAll()"
        ev = self.evidence
        if self.default == AUTH and self.dynamic:
            ev += " (hay rutas públicas definidas fuera del código: revisa la configuración)"
        return self.default, ev


def _spring_security(texts: dict[str, str], root: Path) -> SpringSecurity | None:
    public, default, ev, dynamic = [], None, "", False
    for rel, t in texts.items():
        if not rel.endswith(".java") or "anyRequest" not in t and "Matchers" not in t:
            continue
        for m in re.finditer(r"\.(?:antMatchers|requestMatchers|mvcMatchers|regexMatchers|pathMatchers|securityMatchers)"
                             r"\s*\(([^;]*?)\)\s*\.permitAll\(\)", t, re.S):
            lits = re.findall(r"\"([^\"]*)\"", m.group(1))
            public += [x for x in lits if x.startswith("/")]
            if re.search(r"(?<![\"\w.])[a-z_]\w*(?![\w\"(])", re.sub(r"\"[^\"]*\"|HttpMethod\.\w+", "", m.group(1))):
                dynamic = True
        for m in re.finditer(r"\.ignoring\(\)\s*\.\w*Matchers\s*\(([^;]*?)\)", t, re.S):
            public += [x for x in re.findall(r"\"([^\"]*)\"", m.group(1)) if x.startswith("/")]
        m = re.search(r"anyRequest\(\)\s*\.\s*(authenticated|fullyAuthenticated|hasRole|hasAnyRole|hasAuthority|"
                      r"hasAnyAuthority|access|permitAll|denyAll)\b", t)
        if m:
            default = PUBLIC if m.group(1) == "permitAll" else AUTH
            ev = f"Spring Security: anyRequest().{m.group(1)}() en {rel}"
    if default is None:
        build = ""
        for name in ("pom.xml", "build.gradle", "build.gradle.kts"):
            try:
                build += (root / name).read_text(errors="replace")
            except OSError:
                pass
        if "spring-boot-starter-security" in build:
            default, ev = AUTH, "Spring Security sin configuración propia: exige sesión en todas las rutas"
    if default is None:
        return None
    return SpringSecurity(default, sorted(set(public)), ev, dynamic)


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
        self.spring = _spring_security(self.texts, self.root)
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
            elif lang == "go":
                self._go_entries(rel, text)
            elif lang == "java":
                self._java_entries(rel, text)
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

    # ------------------------------------------------------------- Go
    def _go_entries(self, rel: str, text: str) -> None:
        # routers con middleware de autenticación: r.Use(Auth()), admin := r.Group("/admin", Auth())
        auth_vars: dict[str, str] = {}
        prefixes: dict[str, str] = {}

        def auth_arg(args_text: str) -> str | None:
            return next((a.strip().split("(")[0] for a in _split_args(args_text)
                         if GO_AUTH_RX.search(a) and not a.strip().startswith(('"', '`'))), None)

        for m in re.finditer(r"\b(\w+)\.Use\(", text):
            close = _paren_end(text, m.end() - 1)
            hit = auth_arg(text[m.end():close])
            if hit:
                auth_vars[m.group(1)] = hit
        for m in re.finditer(r"\b(\w+)\s*:?=\s*(\w+)\.(?:Group|Route|PathPrefix)\(", text):
            close = _paren_end(text, m.end() - 1)
            inner = text[m.end():close]
            lit = re.match(r"\s*\"([^\"]*)\"", inner)
            prefixes[m.group(1)] = prefixes.get(m.group(2), "") + (lit.group(1) if lit else "")
            hit = auth_arg(inner)
            if hit:
                auth_vars[m.group(1)] = hit
            elif m.group(2) in auth_vars:
                auth_vars[m.group(1)] = auth_vars[m.group(2)]
        for m in GO_ROUTE_RX.finditer(text):
            router, verb, path = m.group(1), m.group(2).upper(), m.group(3)
            if router in ("http",) and verb in ("GET", "POST", "HEAD") and m.group(2) != m.group(2).upper():
                continue                       # http.Get("…") es un cliente, no una ruta
            open_paren = text.find("(", m.start(2))
            close = _paren_end(text, open_paren)
            args = _split_args(text[open_paren + 1:close])[1:]
            if not args:
                continue
            mp = re.match(r"([A-Z]+)\s+(/.*)", path)
            if mp:
                verb, path = mp.group(1), mp.group(2)
            elif verb in ("HANDLEFUNC", "HANDLE", "ANY", "MATCH"):
                verb = "*"
            # el manejador: una función literal, o el identificador más interno de los middleware que lo envuelven
            handler, wrappers = None, []
            for a in args:
                a = a.strip()
                if re.match(r"func\s*\(", a):
                    handler = a
                    break
            if handler is None:
                for a in reversed(args):
                    a = a.strip()
                    while True:
                        mc = re.match(r"([\w.]+)\s*\((.*)\)$", a, re.S)
                        if not mc:
                            break
                        inner = _split_args(mc.group(2))
                        wrappers.append(mc.group(1))
                        if not inner:
                            break
                        a = inner[-1].strip()
                    if re.fullmatch(r"[\w.&]+", a):
                        handler = a
                        break
                wrappers += [x.strip() for x in args if x.strip() != handler]
            if not handler:
                continue
            mw = next((w for w in wrappers if GO_AUTH_RX.search(w)), None)
            if mw:
                auth, ev = AUTH, f"middleware {mw.split('(')[0]}"
            elif router in auth_vars:
                auth, ev = AUTH, f"middleware del router {router}: {auth_vars[router]}"
            else:
                auth, ev = PUBLIC, "sin middleware de autenticación"
            label = f"{verb} {prefixes.get(router, '')}{path} ({rel}:{_line_of(text, m.start())})"
            if handler.startswith("func"):
                start = text.find(handler[:20], open_paren)
                self.entries.append(Entry(label=label, auth=auth, evidence=ev, file=rel,
                                          region=(_line_of(text, start), _line_of(text, close))))
            else:
                name = handler.split(".")[-1].lstrip("&")
                self.entries.append(Entry(label=label, auth=auth, evidence=ev, file=rel, funcs=[name]))

    # ------------------------------------------------------------- Java
    def _java_entries(self, rel: str, text: str) -> None:
        lines = text.splitlines()
        classes = []
        for m in re.finditer(r"\b(?:class|interface)\s+([A-Z][\w$]*)([^{;]*)\{", text):
            end = _brace_end(text, m.end() - 1)
            line = _line_of(text, m.start())
            classes.append((line, _line_of(text, end), m.group(1), m.group(2), _java_annotations(lines, line)))
        for f in self.funcs[rel]:
            cls = max((c for c in classes if c[0] <= f.start <= c[1]), key=lambda c: c[0], default=None)
            if cls is None:
                continue
            ann = _java_annotations(lines, f.start)
            cls_ann = cls[4]
            label, path = None, None
            mm = JAVA_MAPPING_RX.search(ann)
            if mm and re.search(r"@(Rest)?Controller\b", cls_ann + ann) is not None or mm and "Mapping" in cls_ann:
                verb = mm.group(1).upper()
                if verb == "REQUEST":
                    mv = re.search(r"RequestMethod\.(\w+)", mm.group(2) or "")
                    verb = mv.group(1) if mv else "*"
                prefix = JAVA_MAPPING_RX.search(cls_ann)
                path = _join_paths(_first_literal(prefix.group(2) if prefix else ""), _first_literal(mm.group(2) or ""))
                label = f"{verb} {path} ({rel}:{f.start})"
            elif JAVA_JAXRS_RX.search(ann) and (JAVA_PATH_RX.search(ann) or JAVA_PATH_RX.search(cls_ann)):
                pc, pm = JAVA_PATH_RX.search(cls_ann), JAVA_PATH_RX.search(ann)
                path = _join_paths(pc.group(1) if pc else "", pm.group(1) if pm else "")
                label = f"{JAVA_JAXRS_RX.search(ann).group(1)} {path} ({rel}:{f.start})"
            elif f.name in ("doGet", "doPost", "doPut", "doDelete", "doPatch", "service") and \
                    re.search(r"extends\s+(Http)?Servlet\b", cls[3]):
                ws = re.search(r"@WebServlet\s*\((?:[^)]*?(?:value|urlPatterns)\s*=\s*\{?)?\s*\"([^\"]*)\"", cls_ann)
                path = ws.group(1) if ws else f"/{cls[2]}"
                verb = {"doGet": "GET", "doPost": "POST", "doPut": "PUT", "doDelete": "DELETE", "doPatch": "PATCH"}.get(f.name, "*")
                label = f"{verb} {path} ({cls[2]}.{f.name}, {rel}:{f.start})"
            elif f.name in ("doFilter", "doFilterInternal") and \
                    re.search(r"(implements\s+[\w., ]*\bFilter\b|extends\s+(OncePerRequestFilter|GenericFilterBean|HttpFilter))",
                              cls[3]):
                label = f"filtro de cada petición ({cls[2]}.{f.name}, {rel}:{f.start})"
                self.entries.append(Entry(label=label, auth=PUBLIC, file=rel, funcs=[f.name], region=(f.start, f.end),
                                          evidence="filtro: se ejecuta en cada petición, posiblemente antes de la "
                                                   "autenticación (revisa su orden)"))
                continue
            if not label:
                continue
            body = "\n".join(lines[f.start - 1:f.end])
            aa = JAVA_AUTH_ANN_RX.search(ann) or JAVA_AUTH_ANN_RX.search(cls_ann)
            if aa:
                expr = aa.group(2) or ""
                if aa.group(1) == "PermitAll" or "permitAll" in expr:
                    auth, ev = PUBLIC, f"@{aa.group(1)}{'(' + expr.strip() + ')' if expr else ''}"
                else:
                    auth, ev = AUTH, f"@{aa.group(1)}{'(' + expr.strip()[:50] + ')' if expr else ''}"
            elif JAVA_SERVLET_AUTH_RX.search(body):
                auth, ev = AUTH, JAVA_SERVLET_AUTH_RX.search(body).group(1) + "() en el método"
            elif self.spring:
                auth, ev = self.spring.strategy(path or "/")
            else:
                auth, ev = PUBLIC, "sin anotación de seguridad ni configuración de Spring Security"
            self.entries.append(Entry(label=label, auth=auth, evidence=ev, file=rel, funcs=[f.name],
                                      region=(f.start, f.end)))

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


def _java_annotations(lines: list[str], line: int) -> str:
    """Texto de las anotaciones justo encima de la línea (1-based) de una declaración Java, y de la propia línea."""
    out, k, depth = [lines[line - 1]], line - 2, 0
    while k >= 0:
        l = lines[k].strip()
        depth += l.count(")") - l.count("(")
        if l.startswith("@") or depth > 0 or (out and out[0].lstrip().startswith(("@", ")", "\"", ",")) and
                                              l and not l.endswith((";", "{", "}"))):
            out.insert(0, lines[k])
            k -= 1
            if depth <= 0 and l.startswith("@"):
                depth = 0
            continue
        if not l or l.startswith(("//", "*", "/*")):
            k -= 1
            continue
        break
    return "\n".join(out)


def _first_literal(s: str) -> str:
    m = re.search(r"(?:value|path)\s*=\s*\{?\s*\"([^\"]*)\"", s) or re.search(r"^\s*\{?\s*\"([^\"]*)\"", s)
    return m.group(1) if m else ""


def _join_paths(a: str, b: str) -> str:
    p = "/" + "/".join(x.strip("/") for x in (a, b) if x.strip("/"))
    return p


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
