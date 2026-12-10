"""Finding deduplication, value canonicalization, and entity/relationship merging."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from osint_toolkit.models import (
    Entity,
    EntityType,
    Finding,
    ModuleResult,
    Relationship,
    Severity,
    Source,
)

_DOMAIN_LIKE_RE = re.compile(
    r"^(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\.?$"
)
_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
}


@dataclass(slots=True)
class NormalizedBundle:
    """Merged findings, entities, and relationships produced from module results."""

    findings: list[Finding]
    entities: list[Entity]
    relationships: list[Relationship]


def canonicalize_string(raw: str) -> str:
    """Canonicalize IPv6/IPv4 literals and domain-like strings."""
    stripped = raw.strip()
    if not stripped:
        return ""

    if "://" not in stripped and "/" not in stripped and "@" not in stripped:
        try:
            ip_obj = ipaddress.ip_address(stripped)
            return ip_obj.compressed
        except ValueError:
            pass

        if _DOMAIN_LIKE_RE.match(stripped):
            return stripped.rstrip(".").lower()

    return raw


def canonicalize_value(value: Any) -> Any:
    """Recursively canonicalize values for stable fingerprinting."""
    if isinstance(value, str):
        return canonicalize_string(value)
    if isinstance(value, dict):
        return {str(k): canonicalize_value(value[k]) for k in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [canonicalize_value(item) for item in value]
    return value


def canonicalize_title(title: str) -> str:
    """Canonicalize whitespace-delimited tokens in a finding title."""
    return " ".join(canonicalize_string(tok).lower() for tok in title.split())


def compute_finding_fingerprint(finding: Finding) -> str:
    """Return a stable SHA-256 hex digest over module, category, and canonical value."""
    payload = {
        "module": finding.module.strip().lower(),
        "category": finding.category.strip().lower(),
        "title": canonicalize_title(finding.title),
        "data": canonicalize_value(finding.data),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def merge_sources(existing: Sequence[Source], incoming: Sequence[Source]) -> list[Source]:
    """Return the deduplicated union of Source records preserving order."""
    merged: list[Source] = []
    seen: set[tuple[str, str | None]] = set()
    for src in (*existing, *incoming):
        key = (src.name, src.url)
        if key not in seen:
            seen.add(key)
            merged.append(src)
    return merged


def normalize_entity_value(entity: Entity) -> str:
    """Canonicalize an Entity's display/storage value according to its type."""
    raw = entity.value.strip()
    if entity.type in {EntityType.DOMAIN, EntityType.HOSTNAME}:
        return raw.rstrip(".").lower()
    if entity.type == EntityType.IP:
        try:
            return ipaddress.ip_address(raw).compressed
        except ValueError:
            return raw.lower()
    if entity.type == EntityType.ASN:
        return raw.upper()
    return " ".join(raw.split())


def canonical_entity_key(entity: Entity) -> tuple[EntityType, str]:
    """Return the deduplication key for an Entity."""
    norm = normalize_entity_value(entity)
    if entity.type in {EntityType.DOMAIN, EntityType.HOSTNAME, EntityType.IP, EntityType.ASN}:
        return (entity.type, norm)
    return (entity.type, norm.casefold())


def _merge_attributes(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = dict(existing)
    for key, val in incoming.items():
        if val is None:
            continue
        if key not in merged or merged[key] is None:
            merged[key] = val
    return merged


def normalize_results(
    results: Sequence[ModuleResult],
    *,
    extra_relationships: Sequence[Relationship] = (),
) -> NormalizedBundle:
    """Deduplicate findings, merge duplicate entities with union of sources, and dedupe rels."""
    findings_by_fp: dict[str, Finding] = {}
    entities_by_key: dict[tuple[EntityType, str], Entity] = {}
    raw_relationships: list[tuple[Relationship, list[Source]]] = []

    for result in results:
        result_sources = merge_sources(
            [],
            [src for finding in result.findings for src in finding.sources],
        )

        for finding in result.findings:
            fp = compute_finding_fingerprint(finding)
            existing = findings_by_fp.get(fp)
            if existing is None:
                findings_by_fp[fp] = finding.model_copy(
                    update={
                        "fingerprint": fp,
                        "sources": merge_sources([], finding.sources),
                    }
                )
            else:
                best_sev = (
                    finding.severity
                    if _SEVERITY_RANK[finding.severity] > _SEVERITY_RANK[existing.severity]
                    else existing.severity
                )
                findings_by_fp[fp] = existing.model_copy(
                    update={
                        "severity": best_sev,
                        "sources": merge_sources(existing.sources, finding.sources),
                    }
                )

        for entity in result.entities:
            entity_sources = entity.sources or result_sources
            _upsert_entity(entities_by_key, entity, entity_sources)

        for rel in result.relationships:
            raw_relationships.append((rel, result_sources))

    for rel in extra_relationships:
        raw_relationships.append((rel, []))

    deduped_rels: list[Relationship] = []
    seen_rels: set[tuple[EntityType, str, str, EntityType, str]] = set()
    for rel, fallback_sources in raw_relationships:
        src_ent = _upsert_entity(
            entities_by_key,
            rel.source,
            rel.source.sources or fallback_sources,
        )
        dst_ent = _upsert_entity(
            entities_by_key,
            rel.destination,
            rel.destination.sources or fallback_sources,
        )
        src_key = canonical_entity_key(src_ent)
        dst_key = canonical_entity_key(dst_ent)
        rel_key = (src_key[0], src_key[1], rel.kind, dst_key[0], dst_key[1])
        if rel_key not in seen_rels:
            seen_rels.add(rel_key)
            deduped_rels.append(
                Relationship(source=src_ent, destination=dst_ent, kind=rel.kind)
            )

    return NormalizedBundle(
        findings=list(findings_by_fp.values()),
        entities=list(entities_by_key.values()),
        relationships=deduped_rels,
    )


def _upsert_entity(
    registry_map: dict[tuple[EntityType, str], Entity],
    entity: Entity,
    sources: Sequence[Source],
) -> Entity:
    key = canonical_entity_key(entity)
    norm_val = normalize_entity_value(entity)
    existing = registry_map.get(key)
    if existing is None:
        created = entity.model_copy(
            update={
                "value": norm_val,
                "sources": merge_sources([], sources),
            }
        )
        registry_map[key] = created
        return created

    updated = existing.model_copy(
        update={
            "attributes": _merge_attributes(existing.attributes, entity.attributes),
            "sources": merge_sources(existing.sources, sources),
        }
    )
    registry_map[key] = updated
    return updated
