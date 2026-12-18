"""Detector de secretos expuestos. Siempre enmascara el valor encontrado."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from ..models import Confidence, Finding, Location, Severity

TEXT_EXT = {".py", ".js", ".ts", ".php", ".rb", ".go", ".java", ".env", ".yml", ".yaml",
            ".json", ".toml", ".ini", ".cfg", ".conf", ".xml", ".properties", ".sh", ""}
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", ".hallazgo"}
MAX_BYTES = 1_000_000

PATTERNS = [
    ("aws-access-key", "Llave de acceso AWS", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), Confidence.alta),
    ("github-token", "Token de GitHub", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), Confidence.alta),
    ("slack-token", "Token de Slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), Confidence.alta),
    ("private-key", "Llave privada", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), Confidence.alta),
    ("generic-secret", "Posible secreto en asignación",
     re.compile(r"""(?i)\b(api[_-]?key|secret|passwd|password|token)\b\s*[:=]\s*["']([^"'\s]{12,})["']"""),
     Confidence.baja),
]
PLACEHOLDERS = re.compile(r"(?i)(changeme|example|dummy|placeholder|your[_-]|xxxx|<|\$\{|%s|test)")


def entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def mask(s: str) -> str:
    return s[:4] + "…" + "*" * 6 if len(s) > 8 else "*" * len(s)


class SecretsDetector:
    name = "secretos"

    def scan(self, root: Path) -> list[Finding]:
        findings: list[Finding] = []
        for f in root.rglob("*"):
            rel = f.relative_to(root)
            if not f.is_file() or SKIP_DIRS.intersection(rel.parts) or f.suffix.lower() not in TEXT_EXT:
                continue
            try:
                if f.stat().st_size > MAX_BYTES:
                    continue
                lines = f.read_text(errors="replace").splitlines()
            except OSError:
                continue
            for n, line in enumerate(lines, 1):
                for rid, title, rx, conf in PATTERNS:
                    m = rx.search(line)
                    if not m:
                        continue
                    value = m.group(m.lastindex or 0)
                    if rid == "generic-secret" and (PLACEHOLDERS.search(value) or entropy(value) < 3.5):
                        continue
                    findings.append(Finding(
                        detector=self.name,
                        rule_id=rid,
                        title=title,
                        description=f"Se encontró un posible secreto ({title}) en el código. Valor: {mask(value)}",
                        cwe=["CWE-798"],
                        severity=Severity.high if conf == Confidence.alta else Severity.medium,
                        confidence=conf,
                        location=Location(path=str(rel), start_line=n, end_line=n,
                                          snippet=line.replace(value, mask(value)).strip()[:200]),
                        remediation="Revoca la credencial, elimínala del historial de git y cárgala desde variables de entorno o un gestor de secretos.",
                    ))
                    break
        return findings
