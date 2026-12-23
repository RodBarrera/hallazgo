"""Validaciones reconocidas: en tests/fixtures_validaciones, cada línea VULN debe seguir como candidato y cada
línea SEGURO debe descartarse por una validación (o por un sanitizador de la regla)."""

import re
from pathlib import Path

import pytest

from hallazgo import triage, validation
from hallazgo.models import Finding, Location

ROOT = Path(__file__).resolve().parent / "fixtures_validaciones"
RULE = {".php": "php-command-injection", ".py": "py-command-injection", ".js": "js-command-injection",
        ".go": "go-command-injection", ".java": "java-command-injection"}


def marked():
    for p in sorted(ROOT.iterdir()):
        for n, line in enumerate(p.read_text().splitlines(), 1):
            m = re.search(r"(#|//)\s*(VULN|SEGURO)\b(.*)", line)
            if m:
                yield p.name, n, m.group(2), "lo cubre la regla" in m.group(3), line


CASES = list(marked())


def _finding(rel: str, n: int, line: str) -> Finding:
    rule = "php-reflected-xss" if line.lstrip().startswith("echo") else RULE[Path(rel).suffix]
    return Finding(detector="semgrep", rule_id=rule, title="t",
                   location=Location(path=rel, start_line=n, end_line=n, snippet=line))


@pytest.mark.parametrize("rel,line_no,expected,by_rule,line", CASES, ids=[f"{c[0]}:{c[1]}" for c in CASES])
def test_validacion_por_linea(rel, line_no, expected, by_rule, line):
    """Sin Semgrep: un candidato en cada línea marcada; la validación decide."""
    f = _finding(rel, line_no, line)
    kept, validated = validation.apply([f], ROOT)
    if expected == "VULN" or by_rule:
        assert kept and not validated, f.validacion
    else:
        assert validated and validated[0].validacion


def test_evidencia_legible():
    f = _finding("validaciones.php", 42, "")
    _, validated = validation.apply([f], ROOT)
    assert "calculado desde datos validados" in validated[0].validacion
    assert "is_numeric($octeto[0])" in validated[0].validacion


def test_solo_reglas_de_flujo():
    """Reglas que no son de flujo (configuración, secretos) nunca se descartan por validación."""
    f = Finding(detector="semgrep", rule_id="py-flask-debug-enabled", title="t",
                location=Location(path="validaciones.py", start_line=14, end_line=14))
    kept, validated = validation.apply([f], ROOT)
    assert kept and not validated


def test_mismo_codigo_en_dos_lineas_no_se_pierde():
    """Dos líneas idénticas del mismo archivo son dos hallazgos (antes el triage dejaba solo una)."""
    a = _finding("trampas.py", 12, 'os.system("sleep " + n)')
    b = _finding("trampas.py", 21, 'os.system("sleep " + n)')
    kept, _ = triage.run([a, b], [])
    assert len(kept) == 2 and kept[0].fingerprint != kept[1].fingerprint


def test_con_semgrep():
    """De punta a punta con los detectores reales (se salta si Semgrep no está instalado)."""
    from hallazgo.detectors.interfile import InterfileDetector
    from hallazgo.detectors.semgrep_detector import SemgrepDetector
    try:
        raw = SemgrepDetector().scan(ROOT) + InterfileDetector().scan(ROOT)
    except RuntimeError as e:
        pytest.skip(str(e))
    found, _ = triage.run(raw, [])
    kept, _ = validation.apply(found, ROOT)
    got = {(f.location.path, f.location.start_line) for f in kept}
    for rel, n, expected, _, _ in CASES:
        assert ((rel, n) in got) == (expected == "VULN"), f"{rel}:{n} {expected}"
