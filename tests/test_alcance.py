"""Alcanzabilidad: cada línea marcada 'ALCANCE: <estado>' en tests/fixtures_alcance debe obtener ese estado."""

import re
from pathlib import Path

import pytest

from hallazgo.models import Finding, Location
from hallazgo.reach import ProjectIndex, annotate

ROOT = Path(__file__).resolve().parent / "fixtures_alcance"


def marked():
    for p in sorted(ROOT.rglob("*")):
        if p.is_file():
            for n, line in enumerate(p.read_text().splitlines(), 1):
                m = re.search(r"ALCANCE: (\w+)", line)
                if m:
                    yield p.relative_to(ROOT).as_posix(), n, m.group(1)


CASES = list(marked())


@pytest.fixture(scope="module")
def annotated():
    findings = {(rel, n): Finding(detector="semgrep", rule_id="x", title="t",
                                  location=Location(path=rel, start_line=n, end_line=n)) for rel, n, _ in CASES}
    annotate(list(findings.values()), ROOT, ProjectIndex(ROOT))
    return findings


@pytest.mark.parametrize("rel,line,expected", CASES, ids=[f"{r}:{n}" for r, n, _ in CASES])
def test_estado(rel, line, expected, annotated):
    f = annotated[(rel, line)]
    assert f.reach is not None and f.reach.estado == expected, f.reach


def test_cadena_indirecta(annotated):
    r = annotated[("flask/app.py", 21)].reach
    assert r.entrada.startswith("GET /indirecto") and r.cadena == ["indirecto", "procesar"]


def test_fragmento_php_hereda_entrada(annotated):
    r = annotated[("php/source/low.php", 2)].reach
    assert r.entrada == "php/privado.php" and r.evidencia.startswith("require_login")


def test_biblioteca_sin_entradas(tmp_path):
    (tmp_path / "lib.py").write_text("import os\ndef f(x):\n    os.system(x)\n")
    f = Finding(detector="semgrep", rule_id="x", title="t", location=Location(path="lib.py", start_line=3, end_line=3))
    annotate([f], tmp_path)
    assert f.reach.estado == "desconocido"


def _scan_one(root: Path, rel: str, line: int):
    f = Finding(detector="semgrep", rule_id="x", title="t", location=Location(path=rel, start_line=line, end_line=line))
    annotate([f], root)
    return f.reach


def test_firewall_central_glpi(tmp_path):
    """Un firewall que exige sesión por defecto vuelve 'autenticada' una página sin verificación propia."""
    (tmp_path / "src/Glpi/Http").mkdir(parents=True)
    (tmp_path / "src/Glpi/Http/Firewall.php").write_text(
        "<?php\nclass Firewall {\n  private const FALLBACK_STRATEGY_FOR_LEGACY_SCRIPTS = 'authenticated';\n"
        "  function f() { $paths = ['/front/css.php' => self::STRATEGY_NO_CHECK]; }\n}\n")
    (tmp_path / "front").mkdir()
    (tmp_path / "front/ticket.php").write_text("<?php\necho $_GET['id'];\n")
    (tmp_path / "front/css.php").write_text("<?php\necho $_GET['c'];\n")
    assert _scan_one(tmp_path, "front/ticket.php", 2).estado == "autenticada"
    assert _scan_one(tmp_path, "front/css.php", 2).estado == "publica"


def test_script_de_consola_no_es_entrada(tmp_path):
    (tmp_path / "web.php").write_text("<?php\necho 1;\n")
    (tmp_path / "cron.php").write_text("<?php\nif (PHP_SAPI !== 'cli') { exit; }\nsystem($argv[1]);\n")
    assert _scan_one(tmp_path, "cron.php", 3).estado == "sin_entrada"
