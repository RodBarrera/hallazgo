"""Almacén local en .hallazgo/: escaneos en JSON y casos en YAML (versionables con git)."""

from __future__ import annotations

import json
import re
from datetime import date, datetime
from pathlib import Path

import yaml

from .config import Config
from .models import Case, ScanResult


def _yaml_safe(obj):
    if isinstance(obj, dict):
        return {k: _yaml_safe(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_yaml_safe(v) for v in obj]
    return obj


class Store:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        cfg.cases_dir.mkdir(parents=True, exist_ok=True)
        cfg.scans_dir.mkdir(parents=True, exist_ok=True)

    # --- escaneos ---
    def save_scan(self, scan: ScanResult) -> Path:
        stamp = scan.finished.strftime("%Y%m%d-%H%M%S")
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", scan.project.name)
        path = self.cfg.scans_dir / f"{stamp}-{safe}.json"
        path.write_text(scan.model_dump_json(indent=2))
        (self.cfg.scans_dir / "ultimo.json").write_text(scan.model_dump_json(indent=2))
        return path

    def last_scan(self) -> ScanResult | None:
        p = self.cfg.scans_dir / "ultimo.json"
        return ScanResult.model_validate_json(p.read_text()) if p.exists() else None

    # --- casos ---
    def next_case_id(self) -> str:
        year = date.today().year
        nums = [int(m.group(1)) for p in self.cfg.cases_dir.glob(f"HLZ-{year}-*.yaml")
                if (m := re.search(r"-(\d{4})\.yaml$", p.name))]
        return f"HLZ-{year}-{(max(nums) + 1) if nums else 1:04d}"

    def case_path(self, case_id: str) -> Path:
        return self.cfg.cases_dir / f"{case_id}.yaml"

    def save_case(self, case: Case) -> Path:
        path = self.case_path(case.id)
        data = _yaml_safe(json.loads(case.model_dump_json()))
        path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False))
        return path

    def load_case(self, case_id: str) -> Case:
        path = self.case_path(case_id)
        if not path.exists():
            raise FileNotFoundError(f"No existe el caso {case_id}")
        return Case.model_validate(yaml.safe_load(path.read_text()))

    def all_cases(self) -> list[Case]:
        return [Case.model_validate(yaml.safe_load(p.read_text()))
                for p in sorted(self.cfg.cases_dir.glob("HLZ-*.yaml"))]

    # --- descartes del triage (para no volver a preguntar) ---
    @property
    def _discard_file(self) -> Path:
        return self.cfg.data_dir / "descartados.txt"

    def discarded(self) -> set[str]:
        p = self._discard_file
        return {l.split()[0] for l in p.read_text().splitlines() if l.strip()} if p.exists() else set()

    def discard(self, fingerprint: str, note: str = "") -> None:
        with self._discard_file.open("a") as fh:
            fh.write(f"{fingerprint} {datetime.now():%Y-%m-%d} {note}\n")

    def undiscard(self, fingerprint: str) -> None:
        """Quita un descarte (deshacer en el triage)."""
        p = self._discard_file
        if p.exists():
            lines = [l for l in p.read_text().splitlines() if l.strip() and l.split()[0] != fingerprint]
            p.write_text("".join(f"{l}\n" for l in lines))

    def delete_case(self, case_id: str) -> None:
        """Borra un caso recién creado (deshacer una confirmación en el triage)."""
        self.case_path(case_id).unlink(missing_ok=True)

    def has_case_for(self, fingerprint: str) -> str | None:
        for c in self.all_cases():
            if c.finding.fingerprint == fingerprint:
                return c.id
        return None
