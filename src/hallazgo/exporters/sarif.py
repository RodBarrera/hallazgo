"""SARIF 2.1.0 para GitHub Code Scanning y pipelines de CI."""

from __future__ import annotations

from .. import __version__
from ..models import Finding, ScanResult, Severity

LEVEL = {Severity.critical: "error", Severity.high: "error", Severity.medium: "warning",
         Severity.low: "note", Severity.info: "note"}
SCORE = {Severity.critical: "9.5", Severity.high: "8.0", Severity.medium: "5.5",
         Severity.low: "3.0", Severity.info: "0.0"}


def _rule(f: Finding) -> dict:
    tags = ["security", *[c.lower() for c in f.cwe]]
    return {
        "id": f.rule_id,
        "name": f.rule_id,
        "shortDescription": {"text": f.title[:200]},
        "fullDescription": {"text": f.description[:1000] or f.title},
        "help": {"text": f.remediation or f.title},
        "properties": {"tags": tags, "security-severity": SCORE[f.severity]},
    }


def build(scan: ScanResult) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in scan.findings:
        rules.setdefault(f.rule_id, _rule(f))
        region = {}
        if f.location.start_line:
            region = {"startLine": f.location.start_line, "endLine": max(f.location.end_line, f.location.start_line)}
        results.append({
            "ruleId": f.rule_id,
            "level": LEVEL[f.severity],
            "message": {"text": f.description or f.title},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.location.path},
                **({"region": region} if region else {}),
            }}],
            "partialFingerprints": {"hallazgo/v1": f.fingerprint},
            "properties": {"confidence": f.confidence.value, "detector": f.detector,
                           "knownMatches": [{"id": m.cve or m.advisory_id, "level": m.level, "url": m.url}
                                            for m in f.known_matches],
                           **({"reach": f.reach.model_dump()} if f.reach else {})},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Hallazgo", "version": __version__,
                                "rules": list(rules.values())}},
            "versionControlProvenance": ([{"repositoryUri": scan.project.source,
                                           "revisionId": scan.project.commit}]
                                         if scan.project.commit and scan.project.source.startswith("http") else []),
            "results": results,
        }],
    }
