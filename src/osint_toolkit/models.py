"""Pydantic v2 data models shared across all OSINT modules and the engine."""

import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator


def utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(UTC)


def _normalize_utc(dt: datetime) -> datetime:
    """Ensure a datetime is timezone-aware in UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class TargetType(StrEnum):
    """Supported investigation target categories."""

    DOMAIN = "domain"
    IP = "ip"
    FILE = "file"


class Severity(StrEnum):
    """Severity levels for findings and notable insights."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class EntityType(StrEnum):
    """Normalized entity types extracted from findings."""

    DOMAIN = "domain"
    IP = "ip"
    ASN = "asn"
    ORG = "org"
    HOSTNAME = "hostname"
    PERSON = "person"
    SOFTWARE = "software"
    DEVICE = "device"
    LOCATION = "location"


class ModuleStatus(StrEnum):
    """Execution outcome for a single OSINT module."""

    OK = "ok"
    PARTIAL = "partial"
    ERROR = "error"


class Target(BaseModel):
    """An investigation target with its normalized value."""

    type: TargetType
    value: str = Field(min_length=1)

    @field_validator("value")
    @classmethod
    def _normalize_value(cls, value: str, info: Any) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Target value must not be empty.")

        target_type = info.data.get("type")
        if target_type == TargetType.DOMAIN:
            cleaned = cleaned.rstrip(".").lower()
            if not cleaned:
                raise ValueError("Domain target must not be empty.")
        elif target_type == TargetType.IP:
            cleaned = ipaddress.ip_address(cleaned).compressed
        return cleaned


class Source(BaseModel):
    """Provenance metadata for a collected piece of evidence."""

    name: str = Field(min_length=1)
    url: str | None = None
    retrieved_at: datetime = Field(default_factory=utc_now)

    @field_validator("retrieved_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        return _normalize_utc(value)


class Finding(BaseModel):
    """A single structured observation produced by a module."""

    module: str = Field(min_length=1)
    category: str = Field(min_length=1)
    title: str = Field(min_length=1)
    data: dict[str, Any] = Field(default_factory=dict)
    severity: Severity = Severity.INFO
    sources: list[Source] = Field(default_factory=list)
    fingerprint: str | None = None


class NotableFinding(BaseModel):
    """A high-signal insight derived from merged findings."""

    rule_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    explanation: str = Field(min_length=1)
    severity: Severity
    sources: list[Source] = Field(default_factory=list)


class Entity(BaseModel):
    """A normalized object or actor extracted during investigation."""

    type: EntityType
    value: str = Field(min_length=1)
    attributes: dict[str, Any] = Field(default_factory=dict)
    sources: list[Source] = Field(default_factory=list)


class Relationship(BaseModel):
    """A directed relationship connecting two entities."""

    source: Entity
    destination: Entity
    kind: str = Field(min_length=1)


class ModuleResult(BaseModel):
    """Uniform output envelope returned by every OSINT module."""

    module: str = Field(min_length=1)
    status: ModuleStatus = ModuleStatus.OK
    findings: list[Finding] = Field(default_factory=list)
    entities: list[Entity] = Field(default_factory=list)
    relationships: list[Relationship] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=utc_now)
    finished_at: datetime | None = None

    @field_validator("started_at")
    @classmethod
    def _ensure_started_utc(cls, value: datetime) -> datetime:
        return _normalize_utc(value)

    @field_validator("finished_at")
    @classmethod
    def _ensure_finished_utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _normalize_utc(value)


class Investigation(BaseModel):
    """Top-level investigation record combining target, flags, and module results."""

    id: int | None = None
    target: Target
    flags: dict[str, Any] = Field(default_factory=dict)
    started_at: datetime = Field(default_factory=utc_now)
    finished_at: datetime | None = None
    results: list[ModuleResult] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    entities: list[Entity] = Field(default_factory=list)
    relationships: list[Relationship] = Field(default_factory=list)
    notable_findings: list[NotableFinding] = Field(default_factory=list)

    @field_validator("started_at")
    @classmethod
    def _ensure_started_utc(cls, value: datetime) -> datetime:
        return _normalize_utc(value)

    @field_validator("finished_at")
    @classmethod
    def _ensure_finished_utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _normalize_utc(value)
