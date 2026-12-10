"""Tests for Pydantic v2 OSINT data models."""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from osint_toolkit.models import (
    Entity,
    EntityType,
    Finding,
    Investigation,
    ModuleResult,
    ModuleStatus,
    Relationship,
    Severity,
    Source,
    Target,
    TargetType,
)


def test_target_normalization() -> None:
    """Target normalizes domains and IPs while preserving file paths."""
    domain_target = Target(type=TargetType.DOMAIN, value="  Example.COM. ")
    assert domain_target.type == TargetType.DOMAIN
    assert domain_target.value == "example.com"

    ipv6_target = Target(type=TargetType.IP, value="2001:0db8:0000:0000:0000:0000:0000:0001")
    assert ipv6_target.value == "2001:db8::1"

    file_target = Target(type=TargetType.FILE, value="  ./Report.PDF  ")
    assert file_target.value == "./Report.PDF"


def test_target_rejects_invalid_values() -> None:
    """Empty targets and invalid IP addresses fail validation."""
    with pytest.raises(ValidationError):
        Target(type=TargetType.DOMAIN, value="   ")

    with pytest.raises(ValidationError):
        Target(type=TargetType.IP, value="not-an-ip")


def test_source_normalizes_timestamps_to_utc() -> None:
    """Source converts naive and offset datetimes to UTC."""
    naive_dt = datetime(2026, 12, 10, 12, 0, 0)
    src_naive = Source(
        name="RDAP",
        url="https://rdap.org/domain/example.com",
        retrieved_at=naive_dt,
    )
    assert src_naive.retrieved_at.tzinfo == UTC
    assert src_naive.retrieved_at == datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)

    ist = timezone(timedelta(hours=5, minutes=30))
    offset_dt = datetime(2026, 12, 10, 17, 30, 0, tzinfo=ist)
    src_offset = Source(name="crt.sh", retrieved_at=offset_dt)
    assert src_offset.retrieved_at == datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)


def test_module_result_json_round_trip() -> None:
    """ModuleResult survives JSON serialization and deserialization unchanged."""
    started = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
    finished = datetime(2026, 12, 10, 12, 0, 2, tzinfo=UTC)
    source = Source(
        name="crt.sh",
        url="https://crt.sh/?q=%25.example.com&output=json",
        retrieved_at=started,
    )
    domain_entity = Entity(
        type=EntityType.DOMAIN,
        value="example.com",
        attributes={"source_count": 1},
    )
    ip_entity = Entity(
        type=EntityType.IP,
        value="93.184.216.34",
        attributes={"version": 4},
    )
    relationship = Relationship(
        source=domain_entity,
        destination=ip_entity,
        kind="resolves_to",
    )
    finding = Finding(
        module="domain.dns",
        category="dns_a",
        title="A record resolved",
        data={"records": ["93.184.216.34"]},
        severity=Severity.INFO,
        sources=[source],
    )
    result = ModuleResult(
        module="domain.dns",
        status=ModuleStatus.PARTIAL,
        findings=[finding],
        entities=[domain_entity, ip_entity],
        relationships=[relationship],
        errors=["AAAA lookup timed out"],
        started_at=started,
        finished_at=finished,
    )

    payload = result.model_dump_json()
    restored = ModuleResult.model_validate_json(payload)
    assert restored == result


def test_investigation_json_round_trip() -> None:
    """Investigation serializes and validates back with nested ModuleResult data."""
    started = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
    investigation = Investigation(
        target=Target(type=TargetType.DOMAIN, value="example.com"),
        flags={"passive_only": True, "depth": 1},
        started_at=started,
        finished_at=started,
        results=[
            ModuleResult(
                module="dummy",
                status=ModuleStatus.OK,
                started_at=started,
                finished_at=started,
            )
        ],
    )

    restored = Investigation.model_validate_json(investigation.model_dump_json())
    assert restored == investigation
