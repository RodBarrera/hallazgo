"""Busca el canal de reporte de seguridad de un proyecto, leyendo solo archivos del repo."""

from __future__ import annotations

import re
from pathlib import Path

CANDIDATES = ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md", "SECURITY.rst", "SECURITY.txt",
              ".well-known/security.txt", "security.txt", "public/.well-known/security.txt"]
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL = re.compile(r"https?://[^\s)>\]\"']+")
GITHUB = re.compile(r"github\.com[/:]([^/]+)/([^/.]+)")


def find(root: Path, source: str = "") -> dict:
    found: dict = {"archivos": [], "correos": [], "enlaces": [], "github_advisory": None}
    for rel in CANDIDATES:
        p = root / rel
        if p.is_file():
            text = p.read_text(errors="replace")
            found["archivos"].append(rel)
            found["correos"] += [e for e in EMAIL.findall(text) if not e.endswith((".png", ".jpg"))]
            found["enlaces"] += [u for u in URL.findall(text)
                                 if any(k in u.lower() for k in ("security", "advisor", "hackerone", "bugcrowd", "vulnerab", "report"))]
    m = GITHUB.search(source)
    if m:
        found["github_advisory"] = f"https://github.com/{m.group(1)}/{m.group(2)}/security/advisories/new"
    found["correos"] = list(dict.fromkeys(found["correos"]))
    found["enlaces"] = list(dict.fromkeys(found["enlaces"]))
    return found
