"""Borrador de registro CVE en formato CVE JSON 5.1 (contenedor CNA).

Hallazgo no envía nada al CVE Program: el investigador entrega este borrador al CNA
que corresponda (el del fabricante, o el CNA de último recurso de MITRE).
"""

from __future__ import annotations

from ..models import Case


def _cwe_problem_types(case: Case) -> list[dict]:
    descs = [{"lang": "en", "type": "CWE", "cweId": c, "description": c} for c in case.finding.cwe]
    return [{"descriptions": descs}] if descs else []


def _affected(case: Case) -> list[dict]:
    vendor = case.project.vendor or case.project.name
    entry: dict = {"vendor": vendor, "product": case.project.name, "defaultStatus": "unaffected"}
    if case.project.source.startswith("http"):
        entry["repo"] = case.project.source
    versions = []
    if case.versions_affected:
        v = {"version": case.versions_affected, "status": "affected"}
        if case.version_fixed:
            v = {"version": "0", "lessThan": case.version_fixed, "status": "affected", "versionType": "semver"}
        versions.append(v)
    elif case.project.commit:
        versions.append({"version": case.project.commit, "status": "affected", "versionType": "git"})
    entry["versions"] = versions or [{"version": "unspecified", "status": "affected"}]
    return [entry]


def build(case: Case) -> dict:
    description = case.finding.description
    if case.impact:
        description += " " + case.impact
    cna: dict = {
        "title": case.finding.title,
        "descriptions": [{"lang": "en", "value": description.strip()}],
        "affected": _affected(case),
        "problemTypes": _cwe_problem_types(case),
        "references": [{"url": r} for r in case.finding.references if r.startswith("http")],
    }
    if case.cvss_vector:
        cna["metrics"] = [{"cvssV4_0": {"version": "4.0", "vectorString": case.cvss_vector,
                                        "baseScore": case.cvss_score,
                                        "baseSeverity": (case.cvss_severity or "").upper()}}]
    if case.credits:
        cna["credits"] = [{"lang": "en", "value": c, "type": "finder"} for c in case.credits]
    if case.timeline:
        cna["timeline"] = [{"time": e.when.isoformat(), "lang": "en", "value": e.event} for e in case.timeline]
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": {"cveId": case.cve_id or "CVE-YYYY-NNNN", "state": "PUBLISHED"},
        "containers": {"cna": cna},
        "x_hallazgo": {"caseId": case.id, "draft": True,
                       "note": "Borrador generado por Hallazgo. Revisar y completar antes de enviar al CNA."},
    }
