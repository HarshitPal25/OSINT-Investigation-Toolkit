"""Machine-readable JSON report builder and writer."""

from __future__ import annotations

import hashlib
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from osint_toolkit import __version__
from osint_toolkit.models import (
    Entity,
    Finding,
    Investigation,
    ModuleResult,
    ModuleStatus,
    NotableFinding,
    Relationship,
    Severity,
    Source,
    Target,
)

REPORT_SCHEMA_VERSION = "1.0"


class JsonReport(BaseModel):
    """Validated JSON report schema compatible with Investigation loading."""

    schema_version: str = REPORT_SCHEMA_VERSION
    tool_version: str = __version__
    id: int | None = None
    target: Target
    flags: dict[str, Any] = Field(default_factory=dict)
    started_at: datetime
    finished_at: datetime | None = None
    run_metadata: dict[str, Any] = Field(default_factory=dict)
    summary: dict[str, Any] = Field(default_factory=dict)
    notable_findings: list[NotableFinding] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    findings_by_module: dict[str, list[Finding]] = Field(default_factory=dict)
    entities: list[Entity] = Field(default_factory=list)
    relationships: list[Relationship] = Field(default_factory=list)
    sources: list[Source] = Field(default_factory=list)
    results: list[ModuleResult] = Field(default_factory=list)


def get_effective_findings(investigation: Investigation) -> list[Finding]:
    """Return merged findings, falling back to module results if not yet merged."""
    if investigation.findings:
        return list(investigation.findings)
    return [finding for res in investigation.results for finding in res.findings]


def get_effective_entities(investigation: Investigation) -> list[Entity]:
    """Return merged entities, falling back to module results if not yet merged."""
    if investigation.entities:
        return list(investigation.entities)
    return [entity for res in investigation.results for entity in res.entities]


def get_effective_relationships(investigation: Investigation) -> list[Relationship]:
    """Return merged relationships, falling back to module results if not yet merged."""
    if investigation.relationships:
        return list(investigation.relationships)
    return [rel for res in investigation.results for rel in res.relationships]


def group_findings_by_module(findings: list[Finding]) -> dict[str, list[Finding]]:
    """Group findings by module name preserving insertion order."""
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.module, []).append(finding)
    return grouped


def collect_all_sources(
    investigation: Investigation,
    *,
    findings: list[Finding] | None = None,
    entities: list[Entity] | None = None,
) -> list[Source]:
    """Return a deduplicated list of all Source entries used across the investigation."""
    eff_findings = findings if findings is not None else get_effective_findings(investigation)
    eff_entities = entities if entities is not None else get_effective_entities(investigation)

    merged: list[Source] = []
    seen: set[tuple[str, str | None]] = set()

    def _add(src: Source) -> None:
        key = (src.name, src.url)
        if key not in seen:
            seen.add(key)
            merged.append(src)

    for finding in eff_findings:
        for src in finding.sources:
            _add(src)
    for notable in investigation.notable_findings:
        for src in notable.sources:
            _add(src)
    for entity in eff_entities:
        for src in entity.sources:
            _add(src)
    for res in investigation.results:
        for finding in res.findings:
            for src in finding.sources:
                _add(src)

    return merged


def build_json_report(investigation: Investigation) -> JsonReport:
    """Build a validated JsonReport model from an Investigation."""
    findings = get_effective_findings(investigation)
    entities = get_effective_entities(investigation)
    relationships = get_effective_relationships(investigation)
    grouped_findings = group_findings_by_module(findings)
    sources = collect_all_sources(investigation, findings=findings, entities=entities)

    notable_counts = Counter(item.severity.value for item in investigation.notable_findings)
    notable_by_severity = {sev.value: notable_counts.get(sev.value, 0) for sev in Severity}

    module_counts = Counter(res.status.value for res in investigation.results)
    mode = "passive-only" if investigation.flags.get("passive_only") else "standard"

    run_metadata = {
        "mode": mode,
        "flags": dict(investigation.flags),
        "started_at": investigation.started_at.isoformat(),
        "finished_at": (
            investigation.finished_at.isoformat() if investigation.finished_at else None
        ),
    }

    summary = {
        "modules_run": len(investigation.results),
        "modules_ok": module_counts.get(ModuleStatus.OK.value, 0),
        "modules_partial": module_counts.get(ModuleStatus.PARTIAL.value, 0),
        "modules_error": module_counts.get(ModuleStatus.ERROR.value, 0),
        "total_findings": len(findings),
        "notable_total": len(investigation.notable_findings),
        "notable_by_severity": notable_by_severity,
        "total_entities": len(entities),
        "total_relationships": len(relationships),
        "total_sources": len(sources),
    }

    return JsonReport(
        schema_version=REPORT_SCHEMA_VERSION,
        tool_version=__version__,
        id=investigation.id,
        target=investigation.target,
        flags=dict(investigation.flags),
        started_at=investigation.started_at,
        finished_at=investigation.finished_at,
        run_metadata=run_metadata,
        summary=summary,
        notable_findings=list(investigation.notable_findings),
        findings=findings,
        findings_by_module=grouped_findings,
        entities=entities,
        relationships=relationships,
        sources=sources,
        results=list(investigation.results),
    )


def render_json_report(investigation: Investigation) -> str:
    """Serialize an Investigation into formatted JSON adhering to JsonReport."""
    return build_json_report(investigation).model_dump_json(indent=2)


def compute_json_report_sha256(json_text: str) -> str:
    """Return the SHA-256 hex digest of a rendered JSON report."""
    return hashlib.sha256(json_text.encode("utf-8")).hexdigest()


def write_json_report(investigation: Investigation, output_path: Path) -> tuple[Path, str]:
    """Write the JSON report to `output_path` and return `(path, sha256_hex)`."""
    json_text = render_json_report(investigation)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json_text, encoding="utf-8")
    return output_path, compute_json_report_sha256(json_text)
