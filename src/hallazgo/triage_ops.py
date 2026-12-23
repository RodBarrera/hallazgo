"""Operaciones del triage, compartidas por la interfaz de terminal (Textual) y el modo clásico con preguntas."""

from __future__ import annotations

from .config import Config
from .models import Case, Finding, ScanResult
from .store import Store
from .triage import CONF_ORDER, SEVERITY_ORDER

REACH_ORDER = {"publica": 0, "autenticada": 1, "desconocido": 2, "sin_entrada": 3}


def sort_key(f: Finding) -> tuple:
    """Primero el código (no IaC), sin antecedentes publicados, alcanzable sin login, más severo y más seguro."""
    return (f.categoria == "iac", bool(f.known_matches), any(m.level == "probable" for m in f.known_matches),
            REACH_ORDER.get(f.reach.estado if f.reach else "", 4), SEVERITY_ORDER[f.severity],
            CONF_ORDER[f.confidence])


def candidates(scan: ScanResult) -> list[Finding]:
    """Candidatos que se pueden triar: todo menos las dependencias con CVE ya publicado."""
    return sorted((f for f in scan.findings if not f.known_vulnerability), key=sort_key)


def state(store: Store, f: Finding, discarded: set[str] | None = None) -> tuple[str, str]:
    """("pendiente" | "confirmado" | "descartado", id del caso)."""
    discarded = store.discarded() if discarded is None else discarded
    if f.fingerprint in discarded:
        return "descartado", ""
    case_id = store.has_case_for(f.fingerprint)
    return ("confirmado", case_id) if case_id else ("pendiente", "")


def confirm(store: Store, cfg: Config, scan: ScanResult, f: Finding) -> Case:
    case = Case(id=store.next_case_id(), finding=f, project=scan.project,
                disclosure_days=cfg.plazo_divulgacion, credits=[cfg.credito] if cfg.credito else [])
    case.log("Hallazgo confirmado por el investigador")
    store.save_case(case)
    return case


def discard(store: Store, f: Finding, motivo: str = "") -> None:
    store.discard(f.fingerprint, f"{f.rule_id} {f.location.path}:{f.location.start_line} {motivo}".strip())
