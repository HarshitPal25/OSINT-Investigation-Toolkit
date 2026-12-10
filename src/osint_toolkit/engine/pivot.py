"""One-level domain -> IP pivoting with strict depth and IP count bounds."""

from __future__ import annotations

import concurrent.futures
import logging
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor

from osint_toolkit.models import (
    Entity,
    EntityType,
    ModuleResult,
    ModuleStatus,
    Relationship,
    Target,
    TargetType,
    utc_now,
)
from osint_toolkit.modules.base import ModuleContext
from osint_toolkit.modules.ip import IpModule, IpValidationError, normalize_public_ip

logger = logging.getLogger(__name__)

MAX_PIVOT_IPS = 10
MAX_PIVOT_DEPTH = 1
MAX_PIVOT_WORKERS = 4


def extract_pivot_ips(
    domain_results: Sequence[ModuleResult],
    *,
    max_ips: int = MAX_PIVOT_IPS,
) -> list[str]:
    """Extract up to `max_ips` unique public A/AAAA addresses from domain results."""
    candidates: list[str] = []
    for result in domain_results:
        for finding in result.findings:
            if finding.category == "dns_records":
                records = finding.data.get("records") or {}
                for rdtype in ("A", "AAAA"):
                    for addr in records.get(rdtype) or []:
                        if isinstance(addr, str):
                            candidates.append(addr)

    if not candidates:
        for result in domain_results:
            for rel in result.relationships:
                if rel.kind == "resolves_to" and rel.destination.type == EntityType.IP:
                    candidates.append(rel.destination.value)

    selected: list[str] = []
    seen: set[str] = set()
    for raw_ip in candidates:
        try:
            normalized = normalize_public_ip(raw_ip)
        except IpValidationError as exc:
            logger.debug("Skipping non-public or invalid pivot IP %r: %s", raw_ip, exc)
            continue
        if normalized not in seen:
            seen.add(normalized)
            selected.append(normalized)
            if len(selected) >= max_ips:
                break

    return selected


def pivot_domain_to_ips(
    domain: str,
    domain_results: Sequence[ModuleResult],
    ctx: ModuleContext,
    *,
    depth: int = 1,
    max_ips: int = MAX_PIVOT_IPS,
    overall_timeout: float = 60.0,
) -> tuple[list[ModuleResult], list[Relationship]]:
    """Pivot from domain A/AAAA records to IpModule (depth capped at 1)."""
    if depth <= 0:
        return [], []

    effective_depth = min(depth, MAX_PIVOT_DEPTH)
    if effective_depth <= 0:
        return [], []

    ips = extract_pivot_ips(domain_results, max_ips=max_ips)
    if not ips:
        return [], []

    domain_entity = Entity(type=EntityType.DOMAIN, value=domain)
    relationships = [
        Relationship(
            source=domain_entity,
            destination=Entity(type=EntityType.IP, value=ip_addr),
            kind="resolves_to",
        )
        for ip_addr in ips
    ]

    workers = min(MAX_PIVOT_WORKERS, len(ips))
    results_by_ip: dict[str, ModuleResult] = {}
    started_at = utc_now()

    def _run_ip(ip_addr: str) -> ModuleResult:
        ip_target = Target(type=TargetType.IP, value=ip_addr)
        return IpModule().execute(ip_target, ctx)

    executor = ThreadPoolExecutor(max_workers=workers)
    not_done: set[concurrent.futures.Future[ModuleResult]] = set()
    try:
        future_map = {executor.submit(_run_ip, ip_addr): ip_addr for ip_addr in ips}
        done, not_done = concurrent.futures.wait(future_map.keys(), timeout=overall_timeout)
        for fut in done:
            ip_addr = future_map[fut]
            try:
                results_by_ip[ip_addr] = fut.result()
            except Exception as exc:  # pragma: no cover - execute() already catches errors
                results_by_ip[ip_addr] = ModuleResult(
                    module="ip",
                    status=ModuleStatus.ERROR,
                    errors=[f"IP pivot failed for {ip_addr}: {exc}"],
                    started_at=started_at,
                    finished_at=utc_now(),
                )
        for fut in not_done:
            fut.cancel()
            ip_addr = future_map[fut]
            results_by_ip[ip_addr] = ModuleResult(
                module="ip",
                status=ModuleStatus.ERROR,
                errors=[f"IP pivot for {ip_addr} exceeded timeout ({overall_timeout}s)."],
                started_at=started_at,
                finished_at=utc_now(),
            )
    finally:
        executor.shutdown(wait=len(not_done) == 0, cancel_futures=True)

    ordered_results = [results_by_ip[ip_addr] for ip_addr in ips]
    return ordered_results, relationships
