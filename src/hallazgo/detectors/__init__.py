"""Detectores: cada uno recibe una carpeta y devuelve hallazgos crudos."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from ..models import Finding


class Detector(Protocol):
    name: str

    def scan(self, root: Path) -> list[Finding]: ...


def read_snippet(path: Path, start: int, end: int, context: int = 0) -> str:
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return ""
    lo = max(start - 1 - context, 0)
    hi = min(end + context, len(lines))
    return "\n".join(lines[lo:hi])
