"""Compara lo que detectan las reglas con las marcas '# VULN' / '// VULN' de los fixtures.

Cada línea marcada VULN debe detectarse, y ninguna línea marcada SEGURO debe aparecer.
Ejecuta: pytest -q
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
CODE = [p for p in FIXTURES.rglob("*") if p.is_file() and p.name != "settings.py" and (
    p.suffix in {".py", ".php", ".js", ".go", ".java", ".xml"}
    or p.name.startswith("Dockerfile") or (p.suffix in {".yml", ".yaml"} and "iac" in p.parts))]


def marks(path: Path, word: str) -> set[int]:
    """Líneas marcadas. Una marca sola en su línea ("# VULN") se aplica a la siguiente línea con código,
    para formatos sin comentarios al final de la línea, como Dockerfile."""
    lines = path.read_text().splitlines()
    out = set()
    for i, line in enumerate(lines, 1):
        if re.match(rf"\s*(#|//)\s*{word}\b", line):
            k = i
            while k < len(lines) and (not lines[k].strip() or lines[k].lstrip().startswith("#")):
                k += 1
            out.add(k + 1)
        elif re.search(rf"(#|//|<!--)\s*{word}\b", line):
            out.add(i)
    return out


@pytest.fixture(scope="module")
def detected() -> dict[str, set[int]]:
    """Ejecuta el detector real de Hallazgo (el mismo que usa `hallazgo scan`)."""
    from hallazgo.detectors.interfile import InterfileDetector
    from hallazgo.detectors.semgrep_detector import SemgrepDetector
    try:
        findings = SemgrepDetector().scan(FIXTURES) + InterfileDetector().scan(FIXTURES)
    except RuntimeError as e:
        pytest.skip(str(e))
    res: dict[str, set[int]] = {}
    for f in findings:
        res.setdefault(str((FIXTURES / f.location.path).resolve()), set()).add(f.location.start_line)
    return res


@pytest.mark.parametrize("path", CODE, ids=lambda p: p.name)
def test_detecta_todas_las_vulnerabilidades(path, detected):
    missing = marks(path, "VULN") - detected.get(str(path.resolve()), set())
    assert not missing, f"Fallas no detectadas en {path.name}, líneas {sorted(missing)}"


@pytest.mark.parametrize("path", CODE, ids=lambda p: p.name)
def test_no_marca_codigo_seguro(path, detected):
    fps = marks(path, "SEGURO") & detected.get(str(path.resolve()), set())
    assert not fps, f"Falsos positivos en {path.name}, líneas {sorted(fps)}"


def test_secretos_ignora_marcadores():
    from hallazgo.detectors.secrets_detector import SecretsDetector
    found = SecretsDetector().scan(FIXTURES / "vuln_flask")
    rules = {f.rule_id for f in found}
    assert "aws-access-key" in rules
    assert all("changeme" not in f.location.snippet for f in found)
    assert all("AKIAZ7QK3PL9MX2TB4WE" not in f.location.snippet for f in found), "el secreto debe ir enmascarado"
