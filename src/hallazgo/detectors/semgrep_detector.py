"""Detector SAST: ejecuta Semgrep con las reglas propias de Hallazgo."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from importlib import resources
from pathlib import Path

from ..models import Confidence, Finding, Location, Severity
from . import read_snippet

SEVERITY_MAP = {"ERROR": Severity.high, "WARNING": Severity.medium, "INFO": Severity.info}
CONFIDENCE_MAP = {"HIGH": Confidence.alta, "MEDIUM": Confidence.media, "LOW": Confidence.baja}


IGNORE_FLAG = "--x-ignore-semgrepignore-files"
IAC_NOTE = ("Configuración de despliegue (IaC): solo es material para un CVE si es la configuración oficial que el "
            "proyecto publica (su imagen, chart de Helm o manifiesto de instalación) y deja expuesto a quien la usa tal "
            "cual. En ejemplos o entornos de desarrollo, repórtalo como mejora, no como vulnerabilidad.")
HEAVY_DIRS = ["node_modules", "bower_components", ".venv", "venv", ".git", "*.min.js"]


def rules_dir() -> Path:
    return Path(str(resources.files("hallazgo") / "rules"))


def _cwes(meta: dict) -> list[str]:
    raw = meta.get("cwe", [])
    if isinstance(raw, str):
        raw = [raw]
    out = []
    for c in raw:
        cid = str(c).split(":")[0].strip()
        if cid.upper().startswith("CWE-"):
            out.append(cid.upper())
    return out


class SemgrepDetector:
    name = "semgrep"

    def __init__(self, extra_configs: list[str] | None = None, timeout: int = 1800):
        self.extra = extra_configs or []
        self.timeout = timeout

    def scan(self, root: Path) -> list[Finding]:
        # Preferir el semgrep instalado junto a hallazgo (mismo venv/pipx), luego el del PATH
        local = Path(sys.executable).parent / "semgrep"
        exe = str(local) if local.exists() else shutil.which("semgrep")
        if not exe:
            raise RuntimeError("semgrep no está instalado (pipx install semgrep)")
        base = [exe, "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
                "--config", str(rules_dir())]
        for c in self.extra:
            base += ["--config", c]
        # Dentro de un repo git, Semgrep aplica su .semgrepignore por defecto, que omite carpetas
        # como tests/ aunque sean justo lo que se pidió analizar. Hallazgo hace sus propias
        # exclusiones (hallazgo.toml → triage), así que se desactiva y se excluye solo lo pesado.
        heavy = []
        for pat in HEAVY_DIRS:
            heavy += ["--exclude", pat]
        proc = subprocess.run([*base, IGNORE_FLAG, *heavy, str(root)],
                              capture_output=True, text=True, timeout=self.timeout)
        if proc.returncode > 1 and IGNORE_FLAG in proc.stderr:
            # Versión de Semgrep sin esa opción experimental: repetir sin ella
            proc = subprocess.run([*base, *heavy, str(root)], capture_output=True, text=True, timeout=self.timeout)
        # Semgrep devuelve 1 cuando hay hallazgos; >1 es error real
        if proc.returncode > 1 and not proc.stdout:
            raise RuntimeError(f"semgrep falló: {proc.stderr.strip()[:500]}")
        data = json.loads(proc.stdout or "{}")

        findings: list[Finding] = []
        for r in data.get("results", []):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {})
            abs_path = Path(r["path"])
            start, end = r["start"]["line"], r["end"]["line"]
            rel = str(abs_path.resolve().relative_to(root.resolve())) if abs_path.is_absolute() or abs_path.exists() else r["path"]
            findings.append(Finding(
                detector=self.name,
                rule_id=r["check_id"].split(".")[-1],
                title=meta.get("title") or extra.get("message", r["check_id"]).split(".")[0],
                description=extra.get("message", ""),
                cwe=_cwes(meta),
                severity=SEVERITY_MAP.get(extra.get("severity", "WARNING"), Severity.medium),
                confidence=CONFIDENCE_MAP.get(str(meta.get("confidence", "MEDIUM")).upper(), Confidence.media),
                location=Location(path=rel, start_line=start, end_line=end,
                                  snippet=read_snippet(abs_path, start, end)),
                remediation=meta.get("remediation", ""),
                references=list(meta.get("references", [])),
                categoria="iac" if meta.get("category") == "iac" else "codigo",
                triage_notes=[IAC_NOTE] if meta.get("category") == "iac" else [],
            ))
        return findings
