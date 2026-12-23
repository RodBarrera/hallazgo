"""Reconoce validaciones de la entrada antes de una operación peligrosa.

Un candidato del análisis de flujo (Semgrep) se descarta cuando **todos** los datos que llegan a la operación
peligrosa quedaron validados antes, con una validación que garantiza un valor inofensivo:

- dentro del bloque de un `if` cuya condición los valida (`if (is_numeric($id)) { … }`), sin `||`;
- después de una guardia que corta la ejecución si no son válidos
  (`if (!ctype_digit($n)) { exit; }`, `if not x.isdigit(): abort(400)`, `if (!OK.includes(m)) return …`);
- o calculados a partir de datos ya validados (`$ip = $octeto[0] . '.' . $octeto[1]`).

Se anula si la variable se vuelve a asignar entre la validación y el uso. Se descartan con evidencia
(`Finding.validacion`) para que el usuario pueda revisarlos con `hallazgo hallazgos --validados`.

Solo cuentan validaciones que dejan un valor sin caracteres especiales: tipos numéricos, listas permitidas,
nombres de clase existentes, expresiones regulares ancladas sin comodines, `filter_var` de enteros o IP.
`filter_var(FILTER_VALIDATE_EMAIL)` o `FILTER_VALIDATE_URL` no cuentan: permiten comillas o `javascript:`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .models import Finding

LANG_EXT = {".php": "php", ".inc": "php", ".phtml": "php", ".py": "python",
            ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "javascript",
            ".go": "go", ".java": "java"}
MAX_DERIVE = 3

# ----------------------------------------------------------------------------- validadores

PHP_ARG0 = {"is_numeric", "is_int", "is_integer", "is_long", "is_float", "is_double", "is_bool",
            "ctype_digit", "ctype_alnum", "ctype_alpha", "ctype_xdigit", "ctype_upper", "ctype_lower",
            "class_exists", "interface_exists", "enum_exists", "trait_exists", "function_exists",
            "is_a", "is_subclass_of", "checkdate"}
PHP_ARG1 = {"method_exists", "property_exists"}
FILTER_OK = re.compile(r"FILTER_VALIDATE_(INT|FLOAT|BOOL|BOOLEAN|IP|MAC)\b")
PY_METHODS = {"isdigit", "isdecimal", "isnumeric", "isalnum", "isalpha", "isidentifier"}
PY_SAFE_TYPES = {"int", "float", "bool", "uuid.UUID", "UUID", "Decimal", "datetime", "date", "datetime.date",
                 "datetime.datetime"}
JS_FUNCS = {"Number.isInteger", "Number.isSafeInteger", "Number.isFinite", "validator.isInt",
            "validator.isNumeric", "validator.isUUID", "validator.isAlphanumeric", "validator.isIP",
            "validator.isMongoId", "validator.isBoolean", "validator.isHexadecimal", "validator.isDecimal"}
TERMINATORS = {
    "php": re.compile(r"^\s*(exit|die|return|throw|continue|break)\b"),
    "javascript": re.compile(r"^\s*(return|throw|continue|break|process\.exit)\b"),
    "python": re.compile(r"^\s*(return|raise|continue|break|abort\s*\(|sys\.exit\s*\(|flask\.abort\s*\()"),
    "go": re.compile(r"^\s*(return|panic\s*\(|continue|break|os\.Exit\s*\(|log\.Fatal\w*\s*\(|log\.Panic\w*\s*\()"),
    "java": re.compile(r"^\s*(return|throw|continue|break|System\.exit\s*\()"),
}
# Java: métodos que validan el formato completo del texto
JAVA_FUNCS = {"StringUtils.isNumeric", "StringUtils.isAlphanumeric", "StringUtils.isAlpha", "NumberUtils.isDigits",
              "NumberUtils.isParsable", "NumberUtils.isCreatable", "NumberUtils.isNumber", "InetAddresses.isInetAddress",
              "InetAddresses.isUriInetAddress"}
# Go: funciones que devuelven error si el texto no tiene el formato (n, err := strconv.Atoi(x))
GO_PARSERS = re.compile(r"(?:strconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)|uuid\.Parse|netip\.ParseAddr|"
                        r"netip\.ParseAddrPort|mail\.ParseAddress)\s*\(\s*([\w.\[\]]+)")
# accesos directos a la petición: si aparecen en la operación peligrosa, el dato no pasó por una variable validada
DIRECT_REQUEST = {
    "go": re.compile(r"\.(FormValue|PostFormValue|URL|Query|DefaultQuery|Param|Params|PostForm|DefaultPostForm|"
                     r"Header|GetHeader|Cookie|Body|QueryParam|PathValue)\b"),
    "java": re.compile(r"\.(getParameter|getParameterValues|getHeader|getQueryString|getCookies|getInputStream|"
                       r"getReader|getPathInfo|getRequestURI)\b"),
}
REQUEST_ROOTS = {"request", "req", "flask", "self"}
KEYWORDS = {"if", "else", "elif", "for", "while", "return", "and", "or", "not", "in", "is", "None", "True",
            "False", "true", "false", "null", "undefined", "new", "typeof", "await", "async", "this", "const",
            "let", "var", "function", "lambda", "def", "class", "import", "from", "as", "with", "yield"}


@dataclass
class IfStmt:
    pos: int                       # posición del "if"
    cond: str
    init: str = ""                 # Go: sentencia inicial (if n, err := strconv.Atoi(x); err != nil)
    then: tuple[int, int] = (0, 0)          # rango del bloque "entonces"
    els: tuple[int, int] | None = None      # rango del "else" (sin else if)
    parent: tuple[int, int] = (0, 0)        # bloque que contiene al if


# ----------------------------------------------------------------------------- texto

def _mask(text: str, lang: str, strings: bool) -> str:
    """Reemplaza comentarios (y, si strings=True, el contenido de los strings) por espacios, sin mover posiciones."""
    out = list(text)
    i, n = 0, len(text)

    def blank(a: int, b: int) -> None:
        for k in range(a, min(b, n)):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if lang == "python" and text.startswith(('"""', "'''"), i):
            q = text[i:i + 3]
            j = text.find(q, i + 3)
            j = n if j == -1 else j + 3
            blank(i + 3, j - 3)          # siempre: docstrings no son código
            i = j
        elif c in "'\"" or (c == "`" and lang in ("javascript", "go")):
            j = i + 1
            while j < n and text[j] != c and not (text[j] == "\n" and c != "`"):
                j += 2 if text[j] == "\\" else 1
            if strings:
                blank(i + 1, j)
            i = j + 1
        elif (c == "#" and lang in ("php", "python") and not text.startswith("#[", i)) or \
                (text.startswith("//", i) and lang != "python"):
            j = text.find("\n", i)
            j = n if j == -1 else j
            blank(i, j)
            i = j
        elif text.startswith("/*", i) and lang != "python":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            blank(i, j)
            i = j
        else:
            i += 1
    return "".join(out)


def _match(text: str, i: int, open_c: str, close_c: str) -> int:
    depth = 0
    for k in range(i, len(text)):
        if text[k] == open_c:
            depth += 1
        elif text[k] == close_c:
            depth -= 1
            if depth == 0:
                return k
    return len(text) - 1


def _split_top(expr: str, seps: tuple[str, ...]) -> list[str]:
    parts, depth, cur, i = [], 0, "", 0
    while i < len(expr):
        c = expr[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if depth == 0:
            sep = next((s for s in seps if expr.startswith(s, i)
                        and (not s[0].isalpha() or (i == 0 or not expr[i - 1].isalnum()))
                        and (not s[-1].isalpha() or not expr[i + len(s):i + len(s) + 1].isalnum())), None)
            if sep:
                parts.append(cur)
                cur = ""
                i += len(sep)
                continue
        cur += c
        i += 1
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def _strip_parens(e: str) -> str:
    e = e.strip()
    while e.startswith("(") and _match(e, 0, "(", ")") == len(e) - 1:
        e = e[1:-1].strip()
    return e


def _call(atom: str) -> tuple[str, list[str]] | None:
    m = re.match(r"([\w\\.$>:-]+?)\s*\(", atom)
    if not m:
        return None
    start = m.end() - 1
    end = _match(atom, start, "(", ")")
    if atom[end + 1:].strip():
        return None
    return m.group(1).lstrip("\\"), _split_top(atom[start + 1:end], (",",))


# ----------------------------------------------------------------------------- análisis de un archivo

class FileAnalysis:
    def __init__(self, text: str, lang: str):
        self.text = text
        self.lang = lang
        self.code = _mask(text, lang, strings=False)     # sin comentarios
        self.struct = _mask(text, lang, strings=True)    # sin comentarios ni contenido de strings
        self.line_starts = [0] + [m.end() for m in re.finditer(r"\n", text)]
        self.ifs = (self._python_ifs() if lang == "python" else self._go_ifs() if lang == "go"
                    else self._brace_ifs())

    def pos(self, line: int) -> int:
        return self.line_starts[max(0, min(line - 1, len(self.line_starts) - 1))]

    def line_of(self, pos: int) -> int:
        lo, hi = 0, len(self.line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.line_starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    # ------------------------------------------------------------- bloques
    def parent_block(self, pos: int) -> tuple[int, int]:
        if self.lang == "python":
            return self._py_parent(pos)
        depth, k = 0, pos - 1
        s = self.struct
        while k >= 0:
            if s[k] == "}":
                depth += 1
            elif s[k] == "{":
                if depth == 0:
                    return k, _match(s, k, "{", "}")
                depth -= 1
            k -= 1
        return 0, len(s)

    def _indent(self, line: int) -> int:
        t = self.struct[self.pos(line):self.pos(line + 1)] if line < len(self.line_starts) else self.struct[self.pos(line):]
        return len(t) - len(t.lstrip(" \t")) if t.strip() else -1

    def _py_block_end(self, line: int, indent: int) -> int:
        """Última línea del bloque que empieza después de `line` con sangría mayor que `indent`."""
        last = line
        for ln in range(line + 1, len(self.line_starts) + 1):
            ind = self._indent(ln)
            if ind == -1:
                continue
            if ind <= indent:
                break
            last = ln
        return last

    def _py_parent(self, pos: int) -> tuple[int, int]:
        line = self.line_of(pos)
        ind = self._indent(line)
        for ln in range(line - 1, 0, -1):
            i2 = self._indent(ln)
            if i2 != -1 and i2 < ind and self.struct[self.pos(ln):self.pos(ln + 1)].rstrip().endswith(":"):
                end = self._py_block_end(ln, i2)
                return self.pos(ln + 1), self.pos(end + 1) - 1
        return 0, len(self.text)

    def _stmt_range(self, k: int) -> tuple[int, int]:
        """Bloque {…} o sentencia simple que empieza en k (tras saltar espacios)."""
        s = self.struct
        while k < len(s) and s[k].isspace():
            k += 1
        if k < len(s) and s[k] == "{":
            return k, _match(s, k, "{", "}")
        depth, j = 0, k
        while j < len(s):
            if s[j] in "([{":
                depth += 1
            elif s[j] in ")]}":
                depth -= 1
            elif s[j] == ";" and depth == 0:
                return k, j
            j += 1
        return k, len(s) - 1

    def _brace_ifs(self) -> list[IfStmt]:
        out = []
        s = self.struct
        for m in re.finditer(r"\b(elseif|else\s+if|if)\s*\(", s):
            paren = m.end() - 1
            close = _match(s, paren, "(", ")")
            cond = self.code[paren + 1:close]
            after = close + 1
            while after < len(s) and s[after].isspace():
                after += 1
            if after < len(s) and s[after] == ":":
                continue        # sintaxis alternativa de PHP (if: … endif;): no se analiza
            then = self._stmt_range(after)
            els = None
            k = then[1] + 1
            while k < len(s) and s[k].isspace():
                k += 1
            if re.match(r"else\b(?!\s*if\b)", s[k:k + 12]):
                els = self._stmt_range(k + 4)
            out.append(IfStmt(m.start(), cond, "", then, els, self.parent_block(m.start())))
        return out

    def _go_ifs(self) -> list[IfStmt]:
        """if [inicio;] condición { … } [else { … }]  (Go no usa paréntesis)."""
        out = []
        s = self.struct
        for m in re.finditer(r"\bif\s+", s):
            depth, j = 0, m.end()
            while j < len(s):
                c = s[j]
                if c in "([":
                    depth += 1
                elif c in ")]":
                    depth -= 1
                elif c == "{" and depth == 0:
                    break
                elif c == "\n" and depth == 0:
                    j = -1
                    break
                j += 1
            if j <= 0 or j >= len(s):
                continue
            head = self.code[m.end():j]
            parts = _split_top(head, (";",))
            init, cond = (parts[0], parts[-1]) if len(parts) > 1 else ("", head)
            then = (j, _match(s, j, "{", "}"))
            els = None
            k = then[1] + 1
            while k < len(s) and s[k] in " \t":
                k += 1
            if re.match(r"else\s*\{", s[k:k + 12]):
                b = s.find("{", k)
                els = (b, _match(s, b, "{", "}"))
            out.append(IfStmt(m.start(), cond, init, then, els, self.parent_block(m.start())))
        return out

    def _python_ifs(self) -> list[IfStmt]:
        out = []
        s = self.struct
        for m in re.finditer(r"(?m)^([ \t]*)(if|elif)\b", s):
            indent = len(m.group(1))
            # condición hasta ":" de nivel 0
            depth, j = 0, m.end()
            while j < len(s):
                c = s[j]
                if c in "([{":
                    depth += 1
                elif c in ")]}":
                    depth -= 1
                elif c == ":" and depth == 0:
                    break
                j += 1
            cond = self.code[m.end():j]
            line = self.line_of(j)
            rest = s[j + 1:self.pos(line + 1)].strip()
            if rest:                                       # if x: return  (en la misma línea)
                then = (j + 1, self.pos(line + 1) - 1)
                end_line = line
            else:
                end_line = self._py_block_end(line, indent)
                then = (self.pos(line + 1), self.pos(end_line + 1) - 1)
            els = None
            nxt = end_line + 1
            while nxt <= len(self.line_starts) and self._indent(nxt) == -1:
                nxt += 1
            if nxt <= len(self.line_starts) and self._indent(nxt) == indent and \
                    re.match(r"\s*else\s*:", s[self.pos(nxt):self.pos(nxt + 1)]):
                e_end = self._py_block_end(nxt, indent)
                els = (self.pos(nxt + 1), self.pos(e_end + 1) - 1)
            out.append(IfStmt(m.start(), cond, "", then, els, self._py_parent(m.start() + indent)))
        return out

    def terminates(self, block: tuple[int, int]) -> bool:
        """¿El bloque corta la ejecución en su nivel superior (exit/return/throw…)?"""
        a, b = block
        body = self.struct[a:b + 1]
        if self.lang != "python":
            if body.startswith("{"):
                body = body[1:-1]
            depth, top = 0, []
            for c in body:
                if c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                elif depth == 0:
                    top.append(c)
            stmts = re.split(r"[;\n]", "".join(top))
        else:
            lines = [l for l in body.splitlines() if l.strip()]
            if not lines:
                return False
            ind = len(lines[0]) - len(lines[0].lstrip())
            stmts = [l for l in lines if len(l) - len(l.lstrip()) == ind] if "\n" in body.strip() else [body]
        return any(TERMINATORS[self.lang].match(st) for st in stmts)

    # ------------------------------------------------------------- caminos (variables) y asignaciones
    def paths(self, expr: str) -> tuple[list[str], bool]:
        """(caminos de datos usados en expr, ¿usa directamente un objeto de la petición?)."""
        if self.lang == "php":
            e = re.sub(r"(?<!\[)(?<!\[ )'(?:[^'\\]|\\.)*'", "''", expr)   # strings simples no interpolan (salvo índices)
            ps = re.findall(r"\$\w+(?:\s*(?:\[\s*(?:'[^']*'|\"[^\"]*\"|\d+)\s*\]|->\w+))*", e)
            ps = [re.sub(r"\s+", "", p) for p in ps if p != "$this"]
            return ps, False
        e = expr
        if self.lang == "python":
            keep = []
            for m in re.finditer(r"\b[fF][rR]?(['\"])(.*?)(?<!\\)\1", e):
                keep += re.findall(r"\{([^{}]*)\}", m.group(2))
            e = re.sub(r"[rbuRBUfF]{0,2}(['\"])(?:[^'\"\\]|\\.)*?\1", "''", e) + " " + " ".join(keep)
        elif self.lang == "javascript":
            keep = re.findall(r"\$\{([^}]*)\}", e)
            e = re.sub(r"(['\"`])(?:[^\\]|\\.)*?\1", "''", e) + " " + " ".join(keep)
        else:
            e = re.sub(r"(['\"`])(?:[^\\]|\\.)*?\1", "''", e)
        ps, direct = [], False
        if self.lang in DIRECT_REQUEST and DIRECT_REQUEST[self.lang].search(e):
            direct = True
        for m in re.finditer(r"(?<![\w.$])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*|\[\s*(?:'[^']*'|\"[^\"]*\"|\d+)\s*\])*)(\s*\()?", e):
            p = re.sub(r"\s+", "", m.group(1))
            root = re.split(r"[.\[]", p)[0]
            if root in KEYWORDS:
                continue
            if m.group(2):                       # llamada
                if root in REQUEST_ROOTS:
                    direct = True
                continue
            if root in REQUEST_ROOTS:
                direct = True
            ps.append(p)
        return ps, direct

    def assignments(self, root: str, before: int) -> list[tuple[int, str]]:
        """Asignaciones a la variable raíz antes de `before`: (posición, expresión asignada)."""
        if self.lang == "php":
            rx = re.compile(rf"{re.escape(root)}(?:\s*\[[^\]]*\])*\s*(\.=|\+=|=)(?![=>])")
        elif self.lang == "python":
            rx = re.compile(rf"(?m)^[ \t]*{re.escape(root)}\s*(\+=|=)(?!=)")
        elif self.lang == "go":
            rx = re.compile(rf"(?<![\w.]){re.escape(root)}(?:\s*,\s*\w+)*\s*(\+=|:=|=)(?!=)|"
                            rf"(?<![\w.])\w+\s*,\s*{re.escape(root)}\s*(:=|=)(?!=)")
        else:
            rx = re.compile(rf"(?:\b(?:const|let|var)\s+)?(?<![\w.$]){re.escape(root)}\s*(\+=|=)(?![=>])")
        out = []
        for m in rx.finditer(self.code, 0, before):
            end = self._stmt_end(m.end())
            rhs = self.code[m.end():end]
            op = m.group(1) or (m.group(2) if m.lastindex and m.lastindex >= 2 else "")
            if op in (".=", "+="):
                rhs = root + " . " + rhs
            out.append((m.start(), rhs))
        return out

    def _stmt_end(self, k: int) -> int:
        s = self.struct
        depth = 0
        while k < len(s):
            c = s[k]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    return k
            elif depth == 0 and (c == ";" or (c == "\n" and self.lang in ("python", "go"))):
                return k
            k += 1
        return k


# ----------------------------------------------------------------------------- condiciones

def _go_err_origin(name: str, st: "IfStmt | None", fa: FileAnalysis) -> list[str]:
    """Go: camino validado por la función que asignó `name` (err u ok) en el inicio del if o justo antes."""
    srcs = []
    if st is not None and st.init:
        srcs.append(st.init)
    if st is not None:
        cands = fa.assignments(name, st.pos)
        if cands:
            pos, rhs = cands[-1]
            srcs.append(fa.code[pos:pos + len(name) + 60] + rhs)
    for src in srcs:
        if not re.search(rf"(?<![\w.]){re.escape(name)}\b[^=]*:?=", src):
            continue
        m = GO_PARSERS.search(src)
        if m and name != "ok":
            return _norm_arg(m.group(1), "go", fa)
        mm = re.search(r"=\s*(\w+)\[([\w.]+)\]\s*$", src.strip())     # _, ok := permitidos[x]
        if mm and name == "ok" and _go_literal(mm.group(1), fa):
            return _norm_arg(mm.group(2), "go", fa)
    return []


def _go_literal(name: str, fa: FileAnalysis) -> bool:
    """¿La variable es una lista o un mapa literal del código (no viene de la petición)?"""
    return bool(re.search(rf"(?<![\w.]){re.escape(name)}\s*(?:=|:=)\s*(?:\[\]\w+|map\[\w+\]\w+)\s*\{{", fa.code))


def _atom_validates(atom: str, lang: str, fa: FileAnalysis, st: "IfStmt | None" = None) -> tuple[bool, list[str]]:
    """(¿negada?, caminos que valida un átomo de la condición)."""
    a = _strip_parens(atom)
    neg = False
    if lang == "go":
        m = re.fullmatch(r"(\w+)\s*(!=|==)\s*nil", a)
        if m:                                   # err != nil  → verdadero cuando NO es válido
            return m.group(2) == "!=", _go_err_origin(m.group(1), st, fa)
        m = re.fullmatch(r"(!?)\s*ok", a)
        if m:
            return bool(m.group(1)), _go_err_origin("ok", st, fa)
    while True:
        if lang == "python" and a.startswith("not "):
            neg, a = not neg, _strip_parens(a[4:])
        elif lang != "python" and a.startswith("!") and not a.startswith("!="):
            neg, a = not neg, _strip_parens(a[1:])
        else:
            break
    m = re.match(r"(.+?)\s*(===|!==|==|!=)\s*(false|true|0|1|FALSE|TRUE|null|NULL)$", a)
    if m and lang != "python":
        a, op, val = _strip_parens(m.group(1)), m.group(2), m.group(3).lower()
        truthy = val in ("true", "1")
        if op in ("!==", "!="):
            truthy = not truthy
        if not truthy:
            neg = not neg
    if lang == "python":
        m = re.match(r"(.+?)\s+(not\s+in|in)\s+(.+)$", a)
        if m and _py_allowlist(m.group(3)):
            return neg ^ m.group(2).startswith("not"), _norm_arg(m.group(1), lang, fa)
    return neg, _validated_by(a, lang, fa)


def _py_allowlist(c: str) -> bool:
    c = c.strip()
    return bool(re.fullmatch(r"[A-Z][A-Z0-9_]*|[\w.]+\.keys\(\)|[\[({].*[\])}]", c, re.S))


def _norm_arg(arg: str, lang: str, fa: FileAnalysis) -> list[str]:
    """Camino de datos de un argumento; acepta envolturas inofensivas (casts, trim, str…)."""
    a = _strip_parens(arg)
    for _ in range(3):
        if lang == "php":
            a = re.sub(r"^\(\s*(string|int|float)\s*\)\s*", "", a)
            c = _call(a)
            if c and c[0] in ("trim", "strval", "strtolower", "strtoupper") and c[1]:
                a = c[1][0]
                continue
        elif lang == "python":
            a = re.sub(r"\.(strip|lower|upper)\(\)$", "", a)
            c = _call(a)
            if c and c[0] in ("str",) and c[1]:
                a = c[1][0]
                continue
        else:
            a = re.sub(r"\.(trim|toLowerCase|toUpperCase)\(\)$", "", a)
            c = _call(a)
            if c and c[0] in ("Number", "String", "String.valueOf", "strings.TrimSpace", "strings.ToLower",
                              "strings.ToUpper") and c[1]:
                a = c[1][0]
                continue
        break
    ps, direct = fa.paths(a)
    if direct or len(ps) != 1 or re.sub(r"\s+", "", a) != ps[0]:
        return []
    return ps


def _anchored(rx: str) -> bool:
    body = rx.strip()
    if not (body.startswith("^") or body.startswith("\\A")):
        return False
    if not (body.endswith("$") or body.endswith("\\z") or body.endswith("\\Z")):
        return False
    # sin comodines que acepten cualquier carácter
    return not re.search(r"(?<!\\)\.|\[\^|\\S|\\W|\\D", body.strip("^$"))


def _php_regex(lit: str) -> str | None:
    m = re.fullmatch(r"\s*(['\"])(.)(.*)\2([imsxuADSUXJ]*)\1\s*", lit, re.S)
    if not m or "x" in m.group(4) or "m" in m.group(4):
        return None
    return m.group(3)


def _validated_by(a: str, lang: str, fa: FileAnalysis) -> list[str]:
    if lang == "javascript":
        m = re.fullmatch(r"typeof\s+(.+?)\s*===?\s*['\"](number|boolean)['\"]", a)
        if m:
            return _norm_arg(m.group(1), lang, fa)
        m = re.fullmatch(r"/(.+)/([gimsuy]*)\.test\((.+)\)", a, re.S)
        if m and "m" not in m.group(2) and _anchored(m.group(1)):
            return _norm_arg(m.group(3), lang, fa)
    if lang == "java":                                   # PATRON.matcher(x).matches()
        m = re.fullmatch(r"([A-Za-z_]\w*)\.matcher\((.+)\)\.matches\(\)", a, re.S)
        if m:
            return _java_validated_by(f"{m.group(1)}.matcher({m.group(2)}).matches", [], fa)
    c = _call(a)
    if not c:
        return []
    name, args = c
    if lang == "php":
        if name in PHP_ARG0 and args:
            return _norm_arg(args[0], lang, fa)
        if name in PHP_ARG1 and len(args) > 1:
            return _norm_arg(args[1], lang, fa)
        if name == "filter_var" and len(args) > 1 and FILTER_OK.search(args[1]):
            return _norm_arg(args[0], lang, fa)
        if name in ("in_array", "array_key_exists") and len(args) > 1 and not re.search(r"\$_(GET|POST|REQUEST|COOKIE)", args[1]):
            return _norm_arg(args[0], lang, fa)
        if name == "preg_match" and len(args) == 2:
            rx = _php_regex(args[0])
            if rx is not None and _anchored(rx):
                return _norm_arg(args[1], lang, fa)
        return []
    if lang == "python":
        meth = re.fullmatch(r"(.+)\.(\w+)", name)
        if meth and meth.group(2) in PY_METHODS and not args:
            return _norm_arg(meth.group(1), lang, fa)
        if name == "isinstance" and len(args) == 2:
            types = {t.strip() for t in args[1].strip("()").split(",") if t.strip()}
            if types and types <= PY_SAFE_TYPES:
                return _norm_arg(args[0], lang, fa)
        if name in ("re.fullmatch", "re.match") and len(args) >= 2:
            lit = re.fullmatch(r"\s*[rbu]*(['\"])(.*)\1\s*", args[0], re.S)
            if lit and _anchored(("^" + lit.group(2) + "$") if name == "re.fullmatch" else ("^" + lit.group(2))):
                return _norm_arg(args[1], lang, fa)
        if meth and meth.group(2) == "fullmatch" and len(args) == 1 and re.fullmatch(r"[A-Z][A-Z0-9_]*", meth.group(1)):
            return _norm_arg(args[0], lang, fa)
        return []
    if lang == "java":
        return _java_validated_by(name, args, fa)
    if lang == "go":
        return _go_validated_by(name, args, fa)
    # javascript
    if name in JS_FUNCS and args:
        return _norm_arg(args[0], lang, fa)
    meth = re.fullmatch(r"(.+)\.(includes|has)", name)
    if meth and len(args) == 1 and re.fullmatch(r"[A-Z][A-Z0-9_]*|\[.*\]", meth.group(1).strip(), re.S):
        return _norm_arg(args[0], lang, fa)
    return []


def _java_string(lit: str) -> str | None:
    m = re.fullmatch(r'\s*"((?:[^"\\]|\\.)*)"\s*', lit)
    return m.group(1).replace("\\\\", "\\") if m else None


def _java_validated_by(name: str, args: list[str], fa: FileAnalysis) -> list[str]:
    if name in JAVA_FUNCS and args:
        return _norm_arg(args[0], "java", fa)
    meth = re.fullmatch(r"(.+)\.(\w+)", name)
    if meth and meth.group(2) == "matches" and len(args) == 1:
        rx = _java_string(args[0])
        target = meth.group(1)
        if rx is not None and _anchored("^" + rx + "$"):          # String.matches exige calce completo
            return _norm_arg(target, "java", fa)
    if meth and meth.group(2) == "matches" and not args:           # PATRON.matcher(x).matches()
        mm = re.fullmatch(r"([A-Za-z_]\w*)\.matcher\((.+)\)", meth.group(1))
        if mm:
            comp = re.search(rf"\b{re.escape(mm.group(1))}\s*=\s*Pattern\.compile\(\s*(\"(?:[^\"\\]|\\.)*\")", fa.code)
            rx = _java_string(comp.group(1)) if comp else None
            if rx is not None and _anchored("^" + rx + "$"):
                return _norm_arg(mm.group(2), "java", fa)
    if name == "Pattern.matches" and len(args) == 2:
        rx = _java_string(args[0])
        if rx is not None and _anchored("^" + rx + "$"):
            return _norm_arg(args[1], "java", fa)
    if meth and meth.group(2) in ("contains", "containsKey") and len(args) == 1:
        col = meth.group(1).strip()
        if re.fullmatch(r"[A-Z][A-Z0-9_]*|(?:Set|List|Map)\.of\(.*\)|Arrays\.asList\(.*\)", col, re.S):
            return _norm_arg(args[0], "java", fa)
    if meth and meth.group(2) == "allMatch" and args and re.fullmatch(r"\s*Character::is(Digit|LetterOrDigit|Letter)\s*",
                                                                        args[0]):
        mm = re.fullmatch(r"(.+)\.chars\(\)", meth.group(1))
        if mm:
            return _norm_arg(mm.group(1), "java", fa)
    return []


def _go_regex(lit: str) -> str | None:
    m = re.fullmatch(r'\s*`([^`]*)`\s*', lit) or re.fullmatch(r'\s*"((?:[^"\\]|\\.)*)"\s*', lit)
    if not m:
        return None
    return m.group(1) if lit.strip().startswith("`") else m.group(1).replace("\\\\", "\\")


def _go_validated_by(name: str, args: list[str], fa: FileAnalysis) -> list[str]:
    meth = re.fullmatch(r"(.+)\.(MatchString|Match)", name)
    if meth and len(args) == 1:
        target = meth.group(1).strip()
        inline = re.fullmatch(r"regexp\.MustCompile\((.+)\)", target, re.S)
        lit = inline.group(1) if inline else None
        if lit is None and re.fullmatch(r"\w+", target):
            comp = re.search(rf"\b{re.escape(target)}\s*:?=\s*regexp\.MustCompile\(\s*(`[^`]*`|\"(?:[^\"\\]|\\.)*\")", fa.code)
            lit = comp.group(1) if comp else None
        rx = _go_regex(lit) if lit else None
        if rx is not None and _anchored(rx):
            return _norm_arg(args[0], "go", fa)
    if name == "regexp.MatchString" and len(args) == 2:
        rx = _go_regex(args[0])
        if rx is not None and _anchored(rx):
            return _norm_arg(args[1], "go", fa)
    if name in ("slices.Contains", "slices.Index") and len(args) == 2 and re.fullmatch(r"\w+", args[0].strip()) \
            and _go_literal(args[0].strip(), fa):
        return _norm_arg(args[1], "go", fa)
    return []


def _positives(cond: str, lang: str, fa: FileAnalysis, st: "IfStmt | None" = None) -> list[str]:
    """Caminos garantizados válidos cuando la condición es verdadera (solo conjunciones)."""
    cond = _strip_parens(cond)
    ors = ("||", " or ") if lang == "python" else ("||", " or ")
    if len(_split_top(cond, ors)) > 1:
        return []
    out = []
    for atom in _split_top(cond, ("&&", " and ")):
        neg, ps = _atom_validates(atom, lang, fa, st)
        if not neg:
            out += ps
    return out


def _negatives(cond: str, lang: str, fa: FileAnalysis, st: "IfStmt | None" = None) -> list[str]:
    """Caminos garantizados válidos cuando la condición es FALSA (disyunción de negaciones)."""
    cond = _strip_parens(cond)
    if len(_split_top(cond, ("&&", " and "))) > 1:
        return []
    out = []
    for atom in _split_top(cond, ("||", " or ")):
        neg, ps = _atom_validates(atom, lang, fa, st)
        if neg:
            out += ps
    return out


# ----------------------------------------------------------------------------- decisión

def _inside(pos: int, rng: tuple[int, int] | None) -> bool:
    return rng is not None and rng[0] <= pos <= rng[1]


def _root(p: str) -> str:
    return re.split(r"\[|->|\.", p)[0]


class Checker:
    def __init__(self, fa: FileAnalysis):
        self.fa = fa

    def validation(self, path: str, at: int, depth: int = 0) -> str | None:
        """Evidencia de que `path` está validado en la posición `at`, o None."""
        fa = self.fa
        direct = self._direct(path, at)
        last = self._last_assignment(path, at)
        if direct and (last is None or last[0] < direct[0]):
            return direct[1]
        if last is not None and last[1] is not None and depth < MAX_DERIVE:
            pos, rhs = last
            ps, req = fa.paths(rhs)
            if not req and not ps and not re.search(r"\w\s*\(", rhs):
                return "valor literal"
            if req or not ps or re.search(r"\$_(GET|POST|REQUEST|COOKIE)", rhs):
                return None
            if re.search(r"(?<![\w$])\w+\s*\(", re.sub(r"\.\s*['\"]", "", rhs)) and fa.lang == "php":
                return None        # pasa por una función desconocida
            evs = []
            for p in ps:
                ev = self.validation(p, pos, depth + 1)
                if not ev:
                    return None
                evs.append(ev)
            return f"calculado desde datos validados ({'; '.join(dict.fromkeys(evs))})"
        return None

    def _direct(self, path: str, at: int) -> tuple[int, str] | None:
        fa = self.fa
        best = None
        for st in fa.ifs:
            if st.pos > at:
                continue
            ev = None
            line = fa.line_of(st.pos)
            cond = re.sub(r"\s+", " ", st.cond.strip())
            head = (st.init.strip() + "; " if st.init.strip() else "") + cond
            shown = f"if {cond}:" if fa.lang == "python" else f"if {head} {{…}}" if fa.lang == "go" else f"if ({cond})"
            if _inside(at, st.then) and path in _positives(st.cond, fa.lang, fa, st):
                ev = (st.pos, f"{shown} en la línea {line}")
            elif _inside(at, st.els) and path in _negatives(st.cond, fa.lang, fa, st):
                ev = (st.pos, f"else de {shown} en la línea {line}")
            elif st.then[1] < at and _inside(at, st.parent) and fa.terminates(st.then) \
                    and path in _negatives(st.cond, fa.lang, fa, st):
                ev = (st.then[1], f"guardia {shown} que corta la ejecución, línea {line}")
            if ev and (best is None or ev[0] > best[0]):
                best = ev
        return best

    def _last_assignment(self, path: str, at: int) -> tuple[int, str | None] | None:
        """Última asignación a la variable antes de `at`. rhs=None si está en un bloque ya cerrado (if, otra
        función): no se sabe si se ejecutó, así que anula validaciones anteriores pero no sirve para validar."""
        fa = self.fa
        cands = fa.assignments(_root(path), at)
        if not cands:
            return None
        pos, rhs = cands[-1]
        return (pos, rhs) if _inside(at, fa.parent_block(pos)) else (pos, None)


def _sink_text(fa: FileAnalysis, f: Finding) -> tuple[str, int]:
    a = fa.pos(f.location.start_line)
    b = fa.pos(max(f.location.end_line, f.location.start_line) + 1)
    seg = fa.code[a:b]
    # no cuenta la variable que recibe el resultado: $salida = shell_exec(...)
    m = re.match(r"\s*(?:(?:const|let|var|final)\s+)?(?:[\w$.]+(?:<[^=;()]*>)?(?:\[\])*\s+(?=[\w$]+\s*=[^=]))?"
                 r"[\w$]+(?:\[[^\]]*\]|->\w+|\.\w+)*(?:\s*,\s*[\w$]+)*\s*:?(?<![=!<>])=(?![=>])", seg)
    if m:
        seg = seg[m.end():]
    return seg, a + (m.end() if m else 0)


def _blank_call_args(seg: str) -> str:
    """Quita los argumentos de las llamadas anidadas (salvo echo/print, que son la operación misma). Para reglas
    con taint_assume_safe_functions, el resultado de una función no lleva la marca de sus argumentos."""
    out = list(seg)
    for m in re.finditer(r"([\w$\]]|::\w+|->\w+)\s*\(", seg):
        name = re.search(r"(\w+)\s*\($", seg[:m.end()])
        if name and name.group(1).lower() in ("print", "printf", "echo"):
            continue
        a = m.end() - 1
        b = _match(seg, a, "(", ")")
        for k in range(a + 1, b):
            if out[k] != "\n":
                out[k] = " "
    return "".join(out)


def check(f: Finding, fa: FileAnalysis, assume_safe_functions: bool = False) -> str | None:
    seg, at = _sink_text(fa, f)
    if assume_safe_functions:
        seg = _blank_call_args(seg)
    ps, direct = fa.paths(seg)
    if direct or not ps:
        return None
    checker = Checker(fa)
    evidence = []
    for p in dict.fromkeys(ps):
        if fa.lang == "php" and re.match(r"\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b", p):
            ev = checker._direct(p, at)
            if not ev:
                return None
            evidence.append(f"{p}: {ev[1]}")
            continue
        ev = checker.validation(p, at)
        if not ev:
            return None
        if ev != "valor literal":
            evidence.append(f"{p}: {ev}")
    return "; ".join(evidence) if evidence else None


def taint_rules() -> dict[str, bool]:
    """id de cada regla de flujo → ¿asume que las funciones devuelven valores limpios?"""
    from .detectors.interfile import _taint_rules
    return {r["id"]: bool((r.get("options") or {}).get("taint_assume_safe_functions")) for r in _taint_rules()}


def apply(findings: list[Finding], root: Path, taint_rules: dict[str, bool] | None = None
          ) -> tuple[list[Finding], list[Finding]]:
    """Separa los candidatos cuya entrada quedó validada. Devuelve (se mantienen, validados)."""
    taint_rules = taint_rules if taint_rules is not None else globals()["taint_rules"]()
    cache: dict[str, FileAnalysis | None] = {}
    kept, validated = [], []
    for f in findings:
        lang = LANG_EXT.get(Path(f.location.path).suffix.lower())
        if not lang or f.rule_id.split("__")[0] not in taint_rules or not f.location.start_line:
            kept.append(f)
            continue
        rel = f.location.path
        if rel not in cache:
            try:
                cache[rel] = FileAnalysis((root / rel).read_text(errors="replace"), lang)
            except OSError:
                cache[rel] = None
        fa = cache[rel]
        ev = check(f, fa, taint_rules[f.rule_id.split("__")[0]]) if fa else None
        if ev:
            f.validacion = ev
            validated.append(f)
        else:
            kept.append(f)
    return kept, validated
