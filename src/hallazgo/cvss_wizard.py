"""Asistente interactivo para armar un vector CVSS 4.0 (métricas base)."""

from __future__ import annotations

from cvss import CVSS4
from rich.console import Console
from rich.prompt import Prompt

METRICS = [
    ("AV", "Vector de ataque", {"N": "Red", "A": "Red adyacente", "L": "Local", "P": "Físico"}),
    ("AC", "Complejidad del ataque", {"L": "Baja", "H": "Alta"}),
    ("AT", "Requisitos del ataque (condiciones externas)", {"N": "Ninguno", "P": "Presentes"}),
    ("PR", "Privilegios requeridos", {"N": "Ninguno", "L": "Bajos", "H": "Altos"}),
    ("UI", "Interacción del usuario", {"N": "Ninguna", "P": "Pasiva", "A": "Activa"}),
    ("VC", "Confidencialidad del sistema vulnerable", {"H": "Alta", "L": "Baja", "N": "Ninguna"}),
    ("VI", "Integridad del sistema vulnerable", {"H": "Alta", "L": "Baja", "N": "Ninguna"}),
    ("VA", "Disponibilidad del sistema vulnerable", {"H": "Alta", "L": "Baja", "N": "Ninguna"}),
    ("SC", "Confidencialidad de sistemas posteriores", {"H": "Alta", "L": "Baja", "N": "Ninguna"}),
    ("SI", "Integridad de sistemas posteriores", {"H": "Alta", "L": "Baja", "N": "Ninguna"}),
    ("SA", "Disponibilidad de sistemas posteriores", {"H": "Alta", "L": "Baja", "N": "Ninguna"}),
]


def score(vector: str) -> tuple[float, str]:
    c = CVSS4(vector)
    return float(c.base_score), str(c.severity)


def ask(console: Console, current: str | None = None, defaults: dict | None = None) -> tuple[str, float, str]:
    console.print("[bold]Asistente CVSS 4.0[/bold] — responde según el impacto real en un despliegue típico.\n")
    prev = dict(defaults or {})
    if current and current.startswith("CVSS:4.0/"):
        prev = dict(p.split(":") for p in current.split("/")[1:] if ":" in p)
    parts = []
    for key, label, opts in METRICS:
        choices = list(opts)
        hint = "  ".join(f"[cyan]{k}[/cyan]={v}" for k, v in opts.items())
        console.print(f"{label}: {hint}")
        val = Prompt.ask(f"  {key}", choices=choices, default=prev.get(key, choices[0]), console=console)
        parts.append(f"{key}:{val}")
    vector = "CVSS:4.0/" + "/".join(parts)
    s, sev = score(vector)
    console.print(f"\nVector: [bold]{vector}[/bold]\nPuntaje: [bold]{s}[/bold] ({sev})")
    return vector, s, sev
