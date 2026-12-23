"""Triage automático: exclusiones, deduplicación y ajuste de confianza.

El triage solo propone. Ningún hallazgo se convierte en caso sin confirmación humana.
"""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import PurePosixPath

from .models import Confidence, Finding, Severity

TEST_HINTS = ("test", "spec", "mock", "fixture", "example", "sample", "demo")
SEVERITY_ORDER = {s: i for i, s in enumerate([Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info])}
CONF_ORDER = {Confidence.alta: 0, Confidence.media: 1, Confidence.baja: 2}


def _excluded(path: str, patterns: list[str]) -> bool:
    p = PurePosixPath(path).as_posix()
    return any(fnmatch(p, pat) or fnmatch("/" + p, pat) for pat in patterns)


def _lower(conf: Confidence) -> Confidence:
    return {Confidence.alta: Confidence.media, Confidence.media: Confidence.baja}.get(conf, Confidence.baja)


def run(findings: list[Finding], exclude: list[str]) -> tuple[list[Finding], int]:
    """Devuelve (hallazgos_filtrados, cantidad_descartada)."""
    kept: dict[str, Finding] = {}
    discarded = 0
    for f in sorted(findings, key=lambda x: (x.location.path, x.location.start_line)):
        if f.location.path and _excluded(f.location.path, exclude):
            discarded += 1
            continue
        name = PurePosixPath(f.location.path).name.lower()
        if any(h in name for h in TEST_HINTS):
            f.confidence = _lower(f.confidence)
            f.triage_notes.append("El archivo parece de pruebas o ejemplo: confianza reducida.")
        fp = f.compute_fingerprint()
        occurrence = 1
        # El mismo código repetido en otra línea del archivo es otro hallazgo, no un duplicado
        while fp in kept and f.location.start_line and kept[fp].location.start_line != f.location.start_line:
            occurrence += 1
            fp = f.compute_fingerprint(occurrence)
        if fp in kept:
            discarded += 1
            continue
        # Misma línea marcada por dos reglas distintas: quedarse con la más severa
        loc_key = f"{f.location.path}:{f.location.start_line}:{','.join(f.cwe)}"
        dup = next((k for k, v in kept.items()
                    if f"{v.location.path}:{v.location.start_line}:{','.join(v.cwe)}" == loc_key
                    and v.detector == f.detector and f.location.start_line), None)
        if dup:
            better = (SEVERITY_ORDER[f.severity], CONF_ORDER[f.confidence]) < \
                     (SEVERITY_ORDER[kept[dup].severity], CONF_ORDER[kept[dup].confidence])
            if better:
                kept.pop(dup)
                kept[fp] = f
            discarded += 1
            continue
        kept[fp] = f
    ordered = sorted(kept.values(), key=lambda x: (x.known_vulnerability, SEVERITY_ORDER[x.severity],
                                                   CONF_ORDER[x.confidence], x.location.path, x.location.start_line))
    return ordered, discarded
