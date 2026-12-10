"""Subdomain discovery from certificate transparency logs (crt.sh) with optional DNS resolution."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

import dns.exception
import dns.resolver
import httpx

from osint_toolkit.http import HttpClientError
from osint_toolkit.models import (
    Entity,
    EntityType,
    Finding,
    ModuleResult,
    ModuleStatus,
    Relationship,
    Severity,
    Source,
    Target,
    TargetType,
    utc_now,
)
from osint_toolkit.modules.base import BaseModule, ModuleContext, register_module

logger = logging.getLogger(__name__)

CRT_SH_TIMEOUT = 30.0
CRT_SH_MAX_RETRIES = 3
MAX_RESOLVE_SUBDOMAINS = 100


def _parse_ct_timestamp(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _extract_names(entry: dict[str, Any], apex: str) -> set[str]:
    candidates: list[str] = []
    name_value = entry.get("name_value")
    if isinstance(name_value, str):
        candidates.extend(name_value.splitlines())
    common_name = entry.get("common_name")
    if isinstance(common_name, str):
        candidates.append(common_name)

    suffix = f".{apex}"
    cleaned: set[str] = set()
    for raw in candidates:
        name = raw.strip().rstrip(".").lower()
        if not name or "*" in name:
            continue
        if name.endswith(suffix) and name != apex:
            cleaned.add(name)
    return cleaned


def _resolve_subdomain_ips(hostname: str, timeout: float) -> list[str]:
    ips: list[str] = []
    seen: set[str] = set()
    for rdtype in ("A", "AAAA"):
        try:
            answer = dns.resolver.resolve(hostname, rdtype, lifetime=timeout)
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException):
            continue
        for rdata in answer:
            addr = str(rdata.address)
            if addr not in seen:
                seen.add(addr)
                ips.append(addr)
    return ips


@register_module
class DomainSubdomainsModule(BaseModule):
    """Discover subdomains passively via crt.sh certificate transparency logs."""

    name = "domain.subdomains"
    supported_targets = (TargetType.DOMAIN,)

    def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
        domain = target.value
        started_at = utc_now()
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        source = Source(name="crt.sh", url=url, retrieved_at=utc_now())

        try:
            response = ctx.http_client.get(
                url,
                timeout=CRT_SH_TIMEOUT,
                max_retries=CRT_SH_MAX_RETRIES,
                check_ssrf=False,
            )
            if response.status_code >= 400:
                raise ValueError(f"crt.sh returned HTTP {response.status_code}")
            payload = response.json()
            if not isinstance(payload, list):
                raise ValueError("crt.sh returned a non-list JSON payload.")
        except (httpx.HTTPError, HttpClientError, ValueError, TypeError) as exc:
            warning = f"crt.sh query failed ({exc}); skipping certificate transparency subdomains."
            logger.warning(warning)
            return ModuleResult(
                module=self.name,
                status=ModuleStatus.ERROR,
                errors=[warning],
                started_at=started_at,
                finished_at=utc_now(),
            )

        seen_dates: dict[str, tuple[datetime | None, datetime | None]] = {}
        for item in payload:
            if not isinstance(item, dict):
                continue
            ts = _parse_ct_timestamp(item.get("entry_timestamp")) or _parse_ct_timestamp(
                item.get("not_before")
            )
            for sub in _extract_names(item, domain):
                first, last = seen_dates.get(sub, (None, None))
                if ts is not None:
                    first = ts if first is None or ts < first else first
                    last = ts if last is None or ts > last else last
                seen_dates[sub] = (first, last)

        sorted_names = sorted(seen_dates)
        domain_entity = Entity(type=EntityType.DOMAIN, value=domain)
        entities: list[Entity] = [domain_entity]
        relationships: list[Relationship] = []
        subdomain_rows: list[dict[str, Any]] = []

        for idx, sub in enumerate(sorted_names):
            first_dt, last_dt = seen_dates[sub]
            first_iso = first_dt.isoformat() if first_dt else None
            last_iso = last_dt.isoformat() if last_dt else None

            resolved_ips: list[str] = []
            if ctx.resolve_subdomains and idx < MAX_RESOLVE_SUBDOMAINS:
                resolved_ips = _resolve_subdomain_ips(sub, ctx.settings.http_timeout)

            row: dict[str, Any] = {
                "name": sub,
                "first_seen": first_iso,
                "last_seen": last_iso,
            }
            if ctx.resolve_subdomains:
                row["ips"] = resolved_ips
            subdomain_rows.append(row)

            sub_entity = Entity(
                type=EntityType.HOSTNAME,
                value=sub,
                attributes={
                    "role": "subdomain",
                    "first_seen": first_iso,
                    "last_seen": last_iso,
                },
            )
            entities.append(sub_entity)
            relationships.append(
                Relationship(source=domain_entity, destination=sub_entity, kind="has_subdomain")
            )

            for ip_addr in resolved_ips:
                ip_entity = Entity(type=EntityType.IP, value=ip_addr)
                entities.append(ip_entity)
                relationships.append(
                    Relationship(source=sub_entity, destination=ip_entity, kind="resolves_to")
                )

        finding = Finding(
            module=self.name,
            category="subdomains",
            title=f"Discovered {len(subdomain_rows)} subdomain(s) in CT logs",
            data={
                "count": len(subdomain_rows),
                "subdomains": subdomain_rows,
                "resolved": ctx.resolve_subdomains,
            },
            severity=Severity.INFO,
            sources=[source],
        )

        return ModuleResult(
            module=self.name,
            status=ModuleStatus.OK,
            findings=[finding],
            entities=entities,
            relationships=relationships,
            started_at=started_at,
            finished_at=utc_now(),
        )
