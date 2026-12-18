"""Detector SCA: lee lockfiles y consulta vulnerabilidades conocidas en OSV.dev.

Estos hallazgos son vulnerabilidades YA PUBLICADAS en dependencias. Sirven para
el informe interno o para avisar al mantenedor, pero no son material de un CVE nuevo.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx

from ..models import Confidence, Finding, Location, PackageInfo, Severity

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
SKIP_DIRS = {"node_modules", "vendor", ".git", ".venv", "venv"}


def _walk(root: Path, name: str):
    for p in root.rglob(name):
        if not SKIP_DIRS.intersection(p.relative_to(root).parts[:-1]):
            yield p


def parse_requirements(path: Path) -> list[tuple[str, str]]:
    out = []
    for line in path.read_text(errors="replace").splitlines():
        line = line.split("#")[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)(\[.*\])?\s*==\s*([A-Za-z0-9_.\-+]+)", line)
        if m:
            out.append((m.group(1), m.group(3)))
    return out


def parse_package_lock(path: Path) -> list[tuple[str, str]]:
    data = json.loads(path.read_text(errors="replace") or "{}")
    out = []
    for key, info in (data.get("packages") or {}).items():
        if key and "version" in info:
            out.append((key.split("node_modules/")[-1], info["version"]))
    if not out:  # lockfileVersion 1
        def rec(deps):
            for name, info in (deps or {}).items():
                if "version" in info:
                    out.append((name, info["version"]))
                rec(info.get("dependencies"))
        rec(data.get("dependencies"))
    return out


def parse_composer_lock(path: Path) -> list[tuple[str, str]]:
    data = json.loads(path.read_text(errors="replace") or "{}")
    return [(p["name"], p["version"].lstrip("v"))
            for p in data.get("packages", []) + data.get("packages-dev", [])
            if "name" in p and "version" in p]


LOCKFILES = {
    "requirements*.txt": ("PyPI", parse_requirements),
    "package-lock.json": ("npm", parse_package_lock),
    "composer.lock": ("Packagist", parse_composer_lock),
}


class OSVDetector:
    name = "osv"

    def __init__(self, timeout: float = 30.0):
        self.timeout = timeout

    def collect(self, root: Path) -> list[tuple[str, str, str, str]]:
        """(ecosistema, nombre, versión, archivo relativo)"""
        pkgs = []
        for pattern, (eco, parser) in LOCKFILES.items():
            for f in _walk(root, pattern):
                try:
                    for name, ver in parser(f):
                        pkgs.append((eco, name, ver, str(f.relative_to(root))))
                except (ValueError, OSError):
                    continue
        return list(dict.fromkeys(pkgs))

    def scan(self, root: Path) -> list[Finding]:
        pkgs = self.collect(root)
        if not pkgs:
            return []
        findings: list[Finding] = []
        with httpx.Client(timeout=self.timeout) as client:
            for i in range(0, len(pkgs), 500):
                chunk = pkgs[i:i + 500]
                body = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v, _ in chunk]}
                resp = client.post(OSV_BATCH, json=body)
                resp.raise_for_status()
                for (eco, name, ver, src), res in zip(chunk, resp.json().get("results", [])):
                    for vuln in res.get("vulns", []) or []:
                        vid = vuln["id"]
                        findings.append(Finding(
                            detector=self.name,
                            rule_id=vid,
                            title=f"Dependencia vulnerable: {name} {ver} ({vid})",
                            description=f"{name} {ver} ({eco}) tiene la vulnerabilidad publicada {vid}. "
                                        f"Detalle: https://osv.dev/vulnerability/{vid}",
                            severity=Severity.medium,
                            confidence=Confidence.alta,
                            location=Location(path=src),
                            remediation=f"Actualiza {name} a una versión corregida.",
                            references=[f"https://osv.dev/vulnerability/{vid}"],
                            package=PackageInfo(ecosystem=eco, name=name, version=ver, advisory_ids=[vid]),
                            known_vulnerability=True,
                        ))
        return findings
