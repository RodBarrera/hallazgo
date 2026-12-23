"""Interfaz de triage (Textual), probada sin terminal con el piloto de Textual."""

import asyncio
from datetime import datetime

import pytest

pytest.importorskip("textual")

from hallazgo.config import load_config  # noqa: E402
from hallazgo.models import (Confidence, Finding, Location, ProjectInfo, Reach, ScanResult,  # noqa: E402
                             Severity)
from hallazgo.store import Store  # noqa: E402
from hallazgo.tui import TriageApp  # noqa: E402


def _finding(n: int, conf=Confidence.alta, sev=Severity.high, reach=None, cat="codigo") -> Finding:
    f = Finding(detector="semgrep", rule_id=f"regla-{n}", title=f"Falla {n}", description="desc",
                severity=sev, confidence=conf, cwe=["CWE-78"], categoria=cat,
                location=Location(path=f"app{n}.py", start_line=n, end_line=n, snippet=f"os.system(x{n})"),
                reach=Reach(estado=reach) if reach else None)
    f.compute_fingerprint()
    return f


@pytest.fixture
def entorno(tmp_path):
    (tmp_path / "proyecto").mkdir()
    for n in range(1, 5):
        (tmp_path / "proyecto" / f"app{n}.py").write_text("\n".join(f"linea {i}" for i in range(1, 20)))
    cfg = load_config(tmp_path)
    store = Store(cfg)
    scan = ScanResult(project=ProjectInfo(name="demo", source=str(tmp_path / "proyecto")),
                      started=datetime.now(), finished=datetime.now(), detectors=["semgrep"],
                      findings=[_finding(1, reach="autenticada"), _finding(2, reach="publica"),
                                _finding(3, conf=Confidence.baja), _finding(4, cat="iac", sev=Severity.info)])
    return cfg, store, scan


def run(coro):
    return asyncio.run(coro)


def test_orden_y_filtros(entorno):
    cfg, store, scan = entorno

    async def go():
        app = TriageApp(store, cfg, scan)
        async with app.run_test(size=(160, 40)) as pilot:
            await pilot.pause()
            visibles = [f.rule_id for f in app.visible()]
            assert visibles == ["regla-2", "regla-1", "regla-4"]      # pública primero; IaC al final; sin la baja
            await pilot.press("t")                                    # mostrar confianza baja
            assert "regla-3" in [f.rule_id for f in app.visible()]
            await pilot.press("i")                                    # ocultar IaC
            assert "regla-4" not in [f.rule_id for f in app.visible()]
    run(go())


def test_confirmar_descartar_y_deshacer(entorno):
    cfg, store, scan = entorno

    async def go():
        app = TriageApp(store, cfg, scan)
        async with app.run_test(size=(160, 40)) as pilot:
            await pilot.pause()
            primero = app.current_fp()
            await pilot.press("c")                                    # confirma regla-2 y pasa a la siguiente
            await pilot.pause()
            assert len(store.all_cases()) == 1
            assert app.states[primero][0] == "confirmado"
            segundo = app.current_fp()
            assert segundo != primero
            await pilot.press("d")
            await pilot.pause()
            await pilot.press(*"falso positivo")
            await pilot.press("enter")
            await pilot.pause()
            assert segundo in store.discarded()
            assert "falso positivo" in (cfg.data_dir / "descartados.txt").read_text()
            await pilot.press("u")                                    # deshace el descarte
            await pilot.pause()
            assert segundo not in store.discarded()
            await pilot.press("u")                                    # deshace la confirmación
            await pilot.pause()
            assert store.all_cases() == []
            assert all(st == "pendiente" for st, _ in app.states.values())
    run(go())


def test_buscar_y_cancelar(entorno):
    cfg, store, scan = entorno

    async def go():
        app = TriageApp(store, cfg, scan, todos=True)
        async with app.run_test(size=(160, 40)) as pilot:
            await pilot.pause()
            await pilot.press("slash")
            await pilot.press(*"app3")
            await pilot.press("enter")
            await pilot.pause()
            assert [f.rule_id for f in app.visible()] == ["regla-3"]
            await pilot.press("d")
            await pilot.press("escape")                               # cancelar no descarta
            await pilot.pause()
            assert store.discarded() == set()
    run(go())


def test_resueltos_de_sesiones_anteriores_ocultos(entorno):
    cfg, store, scan = entorno
    store.discard(scan.findings[1].fingerprint, "antes")

    async def go():
        app = TriageApp(store, cfg, scan)
        async with app.run_test(size=(160, 40)) as pilot:
            await pilot.pause()
            assert "regla-2" not in [f.rule_id for f in app.visible()]
            await pilot.press("r")
            assert "regla-2" in [f.rule_id for f in app.visible()]
    run(go())
