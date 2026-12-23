"""Configuración por proyecto de trabajo (hallazgo.toml) y rutas del almacén local."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_CONFIG = """\
# Configuración de Hallazgo
[general]
idioma = "es"            # es | en
plazo_divulgacion = 90   # días entre el reporte y la publicación
credito = ""             # cómo quieres aparecer en advisories, ej. "Nombre Apellido (Universidad Mayor)"

[triage]
# Rutas que se descartan (glob). Agrega las tuyas.
excluir = [
  "**/test/**", "**/tests/**", "**/__tests__/**", "**/spec/**",
  "**/node_modules/**", "**/vendor/**", "**/dist/**", "**/build/**",
  "**/examples/**", "**/docs/**", "**/*.min.js",
]

[detectores]
semgrep = true
osv = true
secretos = true
# Análisis entre archivos: variables compartidas por include/require (PHP) y funciones peligrosas
# definidas en otro archivo (PHP, Python, JavaScript). Hace el escaneo unas 3 a 5 veces más lento.
entre_archivos = true
# Alcanzabilidad: desde qué ruta HTTP o archivo público se llega a cada hallazgo, y si exige iniciar sesión.
alcance = true
# Validaciones: descartar flujos donde el código valida la entrada antes de usarla (is_numeric, listas
# permitidas, expresiones regulares ancladas…). Los descartados se ven con: hallazgo hallazgos --validados
validaciones = true
# Cruzar los hallazgos con vulnerabilidades ya publicadas del proyecto (GitHub, OSV, NVD).
# Opcional: exporta GITHUB_TOKEN y NVD_API_KEY para evitar los límites de las APIs.
cruzar_conocidas = true
# Descargar el historial de git (sin el contenido de los archivos) para encontrar los commits que
# corrigieron cada aviso. Se guarda en .hallazgo/cache/git/ y se reutiliza.
historial_git = true
# Configs Semgrep extra además de las reglas propias (requieren internet), ej. ["p/owasp-top-ten"]
semgrep_extra = []
"""

ACCEPTANCE_TEXT = (
    "Hallazgo es una herramienta defensiva de análisis estático.\n\n"
    "Al usarla te comprometes a:\n"
    "  1. Analizar solo código que tienes derecho a revisar (open source o propio).\n"
    "  2. No usar sus resultados para atacar sistemas de terceros.\n"
    "  3. Reportar las fallas confirmadas al mantenedor mediante divulgación coordinada.\n\n"
    "En Chile, probar una falla contra un sistema en producción sin autorización puede "
    "constituir acceso ilícito (Ley 21.459, modificada por la Ley 21.663). Hallazgo no "
    "interactúa con sistemas desplegados: solo lee código en tu máquina."
)


@dataclass
class Config:
    root: Path
    idioma: str = "es"
    plazo_divulgacion: int = 90
    credito: str = ""
    excluir: list[str] = field(default_factory=list)
    semgrep: bool = True
    osv: bool = True
    secretos: bool = True
    entre_archivos: bool = True
    alcance: bool = True
    validaciones: bool = True
    cruzar_conocidas: bool = True
    historial_git: bool = True
    semgrep_extra: list[str] = field(default_factory=list)

    @property
    def data_dir(self) -> Path:
        return self.root / ".hallazgo"

    @property
    def cases_dir(self) -> Path:
        return self.data_dir / "cases"

    @property
    def scans_dir(self) -> Path:
        return self.data_dir / "scans"

    @property
    def accepted_flag(self) -> Path:
        return self.data_dir / "aceptado"


def find_root(start: Path | None = None) -> Path:
    """Busca hacia arriba un hallazgo.toml; si no hay, usa el directorio actual."""
    cur = (start or Path.cwd()).resolve()
    for p in [cur, *cur.parents]:
        if (p / "hallazgo.toml").exists():
            return p
    return cur


def load_config(root: Path | None = None) -> Config:
    root = root or find_root()
    path = root / "hallazgo.toml"
    data = tomllib.loads(path.read_text() if path.exists() else DEFAULT_CONFIG)
    g, t, d = data.get("general", {}), data.get("triage", {}), data.get("detectores", {})
    return Config(
        root=root,
        idioma=g.get("idioma", "es"),
        plazo_divulgacion=int(g.get("plazo_divulgacion", 90)),
        credito=g.get("credito", ""),
        excluir=list(t.get("excluir", [])),
        semgrep=bool(d.get("semgrep", True)),
        osv=bool(d.get("osv", True)),
        secretos=bool(d.get("secretos", True)),
        entre_archivos=bool(d.get("entre_archivos", True)),
        alcance=bool(d.get("alcance", True)),
        validaciones=bool(d.get("validaciones", True)),
        cruzar_conocidas=bool(d.get("cruzar_conocidas", True)),
        historial_git=bool(d.get("historial_git", True)),
        semgrep_extra=list(d.get("semgrep_extra", [])),
    )
