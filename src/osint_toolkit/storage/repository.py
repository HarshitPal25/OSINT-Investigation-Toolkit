"""Parameterized SQLite repository for saving and loading investigations."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from osint_toolkit.config import get_settings
from osint_toolkit.engine.normalize import compute_finding_fingerprint
from osint_toolkit.models import (
    Entity,
    EntityType,
    Finding,
    Investigation,
    ModuleResult,
    NotableFinding,
    Relationship,
    Severity,
    Source,
    Target,
    TargetType,
)
from osint_toolkit.storage.db import open_connection

_INSERT_INVESTIGATION_SQL = """
INSERT INTO investigations (
    target_type,
    target_value,
    flags_json,
    started_at,
    finished_at,
    results_json,
    notable_findings_json,
    finding_count,
    notable_count
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_INSERT_FINDING_SQL = """
INSERT INTO findings (
    investigation_id,
    fingerprint,
    module,
    category,
    title,
    data_json,
    severity,
    sources_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
"""

_INSERT_ENTITY_SQL = """
INSERT INTO entities (
    investigation_id,
    type,
    value,
    attributes_json,
    sources_json
) VALUES (?, ?, ?, ?, ?)
"""

_INSERT_RELATIONSHIP_SQL = """
INSERT INTO relationships (
    investigation_id,
    source_type,
    source_value,
    source_attributes_json,
    source_sources_json,
    destination_type,
    destination_value,
    destination_attributes_json,
    destination_sources_json,
    kind
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""

_SELECT_INVESTIGATION_BY_ID_SQL = """
SELECT
    id,
    target_type,
    target_value,
    flags_json,
    started_at,
    finished_at,
    results_json,
    notable_findings_json,
    finding_count,
    notable_count
FROM investigations
WHERE id = ?
"""

_SELECT_FINDINGS_BY_INVESTIGATION_SQL = """
SELECT
    fingerprint,
    module,
    category,
    title,
    data_json,
    severity,
    sources_json
FROM findings
WHERE investigation_id = ?
ORDER BY id ASC
"""

_SELECT_ENTITIES_BY_INVESTIGATION_SQL = """
SELECT
    type,
    value,
    attributes_json,
    sources_json
FROM entities
WHERE investigation_id = ?
ORDER BY id ASC
"""

_SELECT_RELATIONSHIPS_BY_INVESTIGATION_SQL = """
SELECT
    source_type,
    source_value,
    source_attributes_json,
    source_sources_json,
    destination_type,
    destination_value,
    destination_attributes_json,
    destination_sources_json,
    kind
FROM relationships
WHERE investigation_id = ?
ORDER BY id ASC
"""

_LIST_INVESTIGATIONS_SQL = """
SELECT
    id,
    target_type,
    target_value,
    started_at,
    finished_at,
    finding_count,
    notable_count
FROM investigations
ORDER BY id DESC
LIMIT ?
"""


@dataclass(slots=True)
class InvestigationSummary:
    """Lightweight summary row returned by `list_history`."""

    id: int
    target_type: TargetType
    target_value: str
    started_at: datetime
    finished_at: datetime | None
    finding_count: int
    notable_count: int


def _dump_sources(sources: list[Source]) -> str:
    return json.dumps([src.model_dump(mode="json") for src in sources])


def _load_sources(raw: str) -> list[Source]:
    items = json.loads(raw)
    return [Source.model_validate(item) for item in items]


class InvestigationRepository:
    """Persistence layer for OSINT investigations in SQLite."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path if db_path is not None else get_settings().db_path

    def save(self, investigation: Investigation) -> Investigation:
        """Persist an investigation and its findings, entities, and relationships."""
        finding_count = len(investigation.findings)
        notable_count = len(investigation.notable_findings)
        results_json = json.dumps(
            [res.model_dump(mode="json") for res in investigation.results]
        )
        notable_json = json.dumps(
            [nf.model_dump(mode="json") for nf in investigation.notable_findings]
        )

        conn = open_connection(self.db_path)
        try:
            with conn:
                cursor = conn.execute(
                    _INSERT_INVESTIGATION_SQL,
                    (
                        investigation.target.type.value,
                        investigation.target.value,
                        json.dumps(investigation.flags),
                        investigation.started_at.isoformat(),
                        investigation.finished_at.isoformat()
                        if investigation.finished_at
                        else None,
                        results_json,
                        notable_json,
                        finding_count,
                        notable_count,
                    ),
                )
                inv_id = int(cursor.lastrowid or 0)

                if investigation.findings:
                    conn.executemany(
                        _INSERT_FINDING_SQL,
                        [
                            (
                                inv_id,
                                finding.fingerprint or compute_finding_fingerprint(finding),
                                finding.module,
                                finding.category,
                                finding.title,
                                json.dumps(finding.data),
                                finding.severity.value,
                                _dump_sources(finding.sources),
                            )
                            for finding in investigation.findings
                        ],
                    )

                if investigation.entities:
                    conn.executemany(
                        _INSERT_ENTITY_SQL,
                        [
                            (
                                inv_id,
                                entity.type.value,
                                entity.value,
                                json.dumps(entity.attributes),
                                _dump_sources(entity.sources),
                            )
                            for entity in investigation.entities
                        ],
                    )

                if investigation.relationships:
                    conn.executemany(
                        _INSERT_RELATIONSHIP_SQL,
                        [
                            (
                                inv_id,
                                rel.source.type.value,
                                rel.source.value,
                                json.dumps(rel.source.attributes),
                                _dump_sources(rel.source.sources),
                                rel.destination.type.value,
                                rel.destination.value,
                                json.dumps(rel.destination.attributes),
                                _dump_sources(rel.destination.sources),
                                rel.kind,
                            )
                            for rel in investigation.relationships
                        ],
                    )
        finally:
            conn.close()

        return investigation.model_copy(update={"id": inv_id})

    def get(self, investigation_id: int) -> Investigation | None:
        """Load a complete Investigation by ID, or return None if not found."""
        conn = open_connection(self.db_path)
        try:
            inv_row = conn.execute(
                _SELECT_INVESTIGATION_BY_ID_SQL,
                (investigation_id,),
            ).fetchone()
            if inv_row is None:
                return None

            finding_rows = conn.execute(
                _SELECT_FINDINGS_BY_INVESTIGATION_SQL,
                (investigation_id,),
            ).fetchall()
            entity_rows = conn.execute(
                _SELECT_ENTITIES_BY_INVESTIGATION_SQL,
                (investigation_id,),
            ).fetchall()
            rel_rows = conn.execute(
                _SELECT_RELATIONSHIPS_BY_INVESTIGATION_SQL,
                (investigation_id,),
            ).fetchall()
        finally:
            conn.close()

        findings = [
            Finding(
                module=row["module"],
                category=row["category"],
                title=row["title"],
                data=json.loads(row["data_json"]),
                severity=Severity(row["severity"]),
                sources=_load_sources(row["sources_json"]),
                fingerprint=row["fingerprint"],
            )
            for row in finding_rows
        ]
        entities = [
            Entity(
                type=EntityType(row["type"]),
                value=row["value"],
                attributes=json.loads(row["attributes_json"]),
                sources=_load_sources(row["sources_json"]),
            )
            for row in entity_rows
        ]
        relationships = [
            Relationship(
                source=Entity(
                    type=EntityType(row["source_type"]),
                    value=row["source_value"],
                    attributes=json.loads(row["source_attributes_json"]),
                    sources=_load_sources(row["source_sources_json"]),
                ),
                destination=Entity(
                    type=EntityType(row["destination_type"]),
                    value=row["destination_value"],
                    attributes=json.loads(row["destination_attributes_json"]),
                    sources=_load_sources(row["destination_sources_json"]),
                ),
                kind=row["kind"],
            )
            for row in rel_rows
        ]

        results = [
            ModuleResult.model_validate(item)
            for item in json.loads(inv_row["results_json"])
        ]
        notable = [
            NotableFinding.model_validate(item)
            for item in json.loads(inv_row["notable_findings_json"])
        ]

        return Investigation(
            id=int(inv_row["id"]),
            target=Target(
                type=TargetType(inv_row["target_type"]),
                value=inv_row["target_value"],
            ),
            flags=json.loads(inv_row["flags_json"]),
            started_at=datetime.fromisoformat(inv_row["started_at"]),
            finished_at=(
                datetime.fromisoformat(inv_row["finished_at"])
                if inv_row["finished_at"]
                else None
            ),
            results=results,
            findings=findings,
            entities=entities,
            relationships=relationships,
            notable_findings=notable,
        )

    def list_history(self, limit: int = 50) -> list[InvestigationSummary]:
        """List saved investigations ordered newest-first."""
        conn = open_connection(self.db_path)
        try:
            rows = conn.execute(_LIST_INVESTIGATIONS_SQL, (limit,)).fetchall()
        finally:
            conn.close()

        return [
            InvestigationSummary(
                id=int(row["id"]),
                target_type=TargetType(row["target_type"]),
                target_value=row["target_value"],
                started_at=datetime.fromisoformat(row["started_at"]),
                finished_at=(
                    datetime.fromisoformat(row["finished_at"])
                    if row["finished_at"]
                    else None
                ),
                finding_count=int(row["finding_count"]),
                notable_count=int(row["notable_count"]),
            )
            for row in rows
        ]
