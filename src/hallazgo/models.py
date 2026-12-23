"""Modelo de datos central. Todos los exportadores son vistas de estos objetos."""

from __future__ import annotations

import hashlib
from datetime import date, datetime, timedelta
from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Confidence(str, Enum):
    baja = "baja"
    media = "media"
    alta = "alta"


class CaseStatus(str, Enum):
    confirmed = "confirmed"        # el investigador confirmó la falla
    reported = "reported"          # enviado al mantenedor
    acknowledged = "acknowledged"  # el mantenedor acusó recibo
    fixed = "fixed"                # parche publicado
    cve_assigned = "cve_assigned"  # el CNA asignó un ID
    published = "published"        # advisory público
    no_response = "no_response"
    rejected = "rejected"


class Location(BaseModel):
    path: str
    start_line: int = 0
    end_line: int = 0
    snippet: str = ""


class PackageInfo(BaseModel):
    ecosystem: str
    name: str
    version: str
    fixed_versions: list[str] = Field(default_factory=list)
    advisory_ids: list[str] = Field(default_factory=list)


class KnownAdvisory(BaseModel):
    """Vulnerabilidad ya publicada del propio proyecto (no de sus dependencias)."""

    id: str                                   # GHSA-…, CVE-…, PYSEC-…
    aliases: list[str] = Field(default_factory=list)
    source: str                               # github | osv | nvd
    summary: str = ""
    details: str = ""
    cwe: list[str] = Field(default_factory=list)
    published: str = ""
    url: str = ""
    fix_commits: list[str] = Field(default_factory=list)
    fix_evidence: list[str] = Field(default_factory=list)   # de dónde salió el commit: aviso | historial
    fixed_files: list[str] = Field(default_factory=list)
    affects_analyzed: bool = False            # True = afecta al commit analizado (sin corregir en esa versión)

    @property
    def cve(self) -> str | None:
        return next((a for a in [self.id, *self.aliases] if a.startswith("CVE-")), None)


class KnownMatch(BaseModel):
    advisory_id: str
    cve: str | None = None
    level: str                                # probable | posible
    reasons: list[str] = Field(default_factory=list)
    url: str = ""
    affects_analyzed: bool = False


class Reach(BaseModel):
    """Alcanzabilidad del hallazgo desde una entrada pública (ruta HTTP, controlador, archivo PHP)."""

    estado: str                      # publica | autenticada | sin_entrada | desconocido
    entrada: str = ""                # ej. "GET /ping (app.py:9)" o "front/ticket.php"
    cadena: list[str] = Field(default_factory=list)   # funciones por las que pasa
    evidencia: str = ""              # ej. "@login_required" o "Session::checkLoginUser()"


class Finding(BaseModel):
    """Un hallazgo crudo o filtrado, todavía sin confirmar por un humano."""

    fingerprint: str = ""
    detector: str
    rule_id: str
    title: str
    description: str = ""
    cwe: list[str] = Field(default_factory=list)
    severity: Severity = Severity.medium
    confidence: Confidence = Confidence.media
    location: Location
    remediation: str = ""
    references: list[str] = Field(default_factory=list)
    package: PackageInfo | None = None
    known_vulnerability: bool = False  # True = ya tiene CVE/OSV: no es material para CVD nuevo
    triage_notes: list[str] = Field(default_factory=list)
    known_matches: list[KnownMatch] = Field(default_factory=list)  # coincidencias con avisos publicados
    reach: Reach | None = None                                     # alcanzabilidad desde entradas públicas
    validacion: str | None = None                                  # validación reconocida que hace seguro el flujo
    categoria: str = "codigo"                                      # codigo | iac (configuración de despliegue)

    def compute_fingerprint(self, occurrence: int = 1) -> str:
        """Huella estable aunque cambien los números de línea. Si el mismo código aparece varias veces en el
        archivo, `occurrence` (2, 3…) distingue cada aparición."""
        snippet = " ".join(self.location.snippet.split())
        raw = f"{self.rule_id}|{self.location.path}|{snippet}"
        if occurrence > 1:
            raw += f"|#{occurrence}"
        if self.package:
            raw += f"|{self.package.ecosystem}|{self.package.name}|{self.package.version}"
        self.fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:16]
        return self.fingerprint


class ProjectInfo(BaseModel):
    name: str
    source: str                 # ruta local o URL de git
    ref: str | None = None      # tag o rama analizada
    commit: str | None = None   # hash exacto analizado
    vendor: str | None = None


class TimelineEvent(BaseModel):
    when: datetime = Field(default_factory=lambda: datetime.now().replace(microsecond=0))
    event: str
    note: str = ""


class Case(BaseModel):
    """Un hallazgo confirmado por el investigador y su proceso de divulgación."""

    id: str
    finding: Finding
    project: ProjectInfo
    status: CaseStatus = CaseStatus.confirmed
    cvss_vector: str | None = None
    cvss_score: float | None = None
    cvss_severity: str | None = None
    versions_affected: str = ""
    version_fixed: str = ""
    impact: str = ""
    reproduction: str = ""
    reported_via: str = ""
    reported_on: date | None = None
    disclosure_days: int = 90
    cve_id: str | None = None
    credits: list[str] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)

    @property
    def disclosure_date(self) -> date | None:
        if not self.reported_on:
            return None
        return self.reported_on + timedelta(days=self.disclosure_days)

    def days_left(self, today: date | None = None) -> int | None:
        d = self.disclosure_date
        if d is None:
            return None
        return (d - (today or date.today())).days

    def log(self, event: str, note: str = "") -> None:
        self.timeline.append(TimelineEvent(event=event, note=note))


class ScanResult(BaseModel):
    project: ProjectInfo
    started: datetime
    finished: datetime
    detectors: list[str]
    findings: list[Finding]
    discarded: int = 0
    errors: list[str] = Field(default_factory=list)
    known_checked: bool = False                # se cruzó con vulnerabilidades conocidas
    known_advisories: int = 0                  # cuántos avisos del proyecto se encontraron
    known_failed: list[str] = Field(default_factory=list)  # fuentes que no respondieron
    known_note: str | None = None              # aviso informativo sobre el cruce
    known_notes: list[str] = Field(default_factory=list)
    latest_commit: str | None = None           # HEAD remoto, para advertir versiones antiguas
    validated: list[Finding] = Field(default_factory=list)  # descartados por validación reconocida
