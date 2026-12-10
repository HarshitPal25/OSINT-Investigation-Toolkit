"""Wayback Machine capture history module."""

from __future__ import annotations

import logging
from collections import Counter
from datetime import UTC, datetime
from typing import Any

import httpx

from osint_toolkit.http import HttpClientError
from osint_toolkit.models import (
    Entity,
    EntityType,
    Finding,
    ModuleResult,
    ModuleStatus,
    Severity,
    Source,
    Target,
    TargetType,
    utc_now,
)
from osint_toolkit.modules.base import BaseModule, ModuleContext, register_module

logger = logging.getLogger(__name__)


def _parse_cdx_timestamp(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    digits = raw.strip()
    if len(digits) < 4 or not digits.isdigit():
        return None
    if len(digits) >= 14:
        try:
            return datetime.strptime(digits[:14], "%Y%m%d%H%M%S").replace(tzinfo=UTC)
        except ValueError:
            return None
    if len(digits) >= 8:
        try:
            return datetime.strptime(digits[:8], "%Y%m%d").replace(tzinfo=UTC)
        except ValueError:
            return None
    try:
        return datetime(int(digits[:4]), 1, 1, tzinfo=UTC)
    except ValueError:
        return None


def _parse_cdx_payload(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, list):
        raise ValueError("Wayback CDX response must be a JSON array.")

    if not payload:
        return {
            "total_captures": 0,
            "first_capture": None,
            "latest_capture": None,
            "captures_per_year": {},
        }

    header = payload[0]
    if not isinstance(header, list) or "timestamp" not in header:
        raise ValueError("Wayback CDX response missing header row with 'timestamp' column.")

    ts_idx = header.index("timestamp")
    timestamps: list[datetime] = []
    year_counts: Counter[str] = Counter()

    for row in payload[1:]:
        if not isinstance(row, list) or ts_idx >= len(row):
            continue
        dt = _parse_cdx_timestamp(row[ts_idx])
        if dt is None:
            continue
        timestamps.append(dt)
        year_counts[str(dt.year)] += 1

    if not timestamps:
        return {
            "total_captures": 0,
            "first_capture": None,
            "latest_capture": None,
            "captures_per_year": {},
        }

    timestamps.sort()
    sorted_years = {year: year_counts[year] for year in sorted(year_counts)}
    return {
        "total_captures": len(timestamps),
        "first_capture": timestamps[0].isoformat(),
        "latest_capture": timestamps[-1].isoformat(),
        "captures_per_year": sorted_years,
    }


@register_module
class DomainWaybackModule(BaseModule):
    """Query Wayback Machine CDX API for historical captures of a domain."""

    name = "domain.wayback"
    supported_targets = (TargetType.DOMAIN,)

    def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
        domain = target.value
        started_at = utc_now()
        url = (
            f"https://web.archive.org/cdx/search/cdx"
            f"?url={domain}&output=json&collapse=timestamp:6"
        )
        source = Source(name="Wayback Machine", url=url, retrieved_at=utc_now())

        try:
            response = ctx.http_client.get(url, check_ssrf=False)
            if response.status_code >= 400:
                raise ValueError(f"Wayback CDX returned HTTP {response.status_code}")
            payload = response.json()
            history_data = _parse_cdx_payload(payload)
        except (httpx.HTTPError, HttpClientError, ValueError, TypeError) as exc:
            logger.warning("Wayback CDX lookup failed for %s: %s", domain, exc)
            return ModuleResult(
                module=self.name,
                status=ModuleStatus.ERROR,
                errors=[f"Wayback lookup failed: {exc}"],
                started_at=started_at,
                finished_at=utc_now(),
            )

        finding = Finding(
            module=self.name,
            category="wayback_history",
            title=f"Wayback Machine history for {domain}",
            data=history_data,
            severity=Severity.INFO,
            sources=[source],
        )

        return ModuleResult(
            module=self.name,
            status=ModuleStatus.OK,
            findings=[finding],
            entities=[Entity(type=EntityType.DOMAIN, value=domain)],
            started_at=started_at,
            finished_at=utc_now(),
        )
