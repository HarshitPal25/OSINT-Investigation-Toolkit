"""Investigation runner: target detection, bounded concurrent module execution, and pipeline."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import logging
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from osint_toolkit.engine.insights import evaluate_insights
from osint_toolkit.engine.normalize import normalize_results
from osint_toolkit.engine.pivot import pivot_domain_to_ips
from osint_toolkit.models import (
    Investigation,
    ModuleResult,
    ModuleStatus,
    Target,
    TargetType,
    utc_now,
)
from osint_toolkit.modules.base import BaseModule, ModuleContext, ModuleRegistry, registry
from osint_toolkit.modules.domain.validation import normalize_domain
from osint_toolkit.modules.ip import normalize_public_ip
from osint_toolkit.modules.metadata import validate_file_path

logger = logging.getLogger(__name__)

MAX_CONCURRENT_WORKERS = 4
DEFAULT_OVERALL_TIMEOUT = 60.0


def ensure_modules_loaded() -> None:
    """Import built-in module packages so they register with the global registry."""
    import osint_toolkit.modules.domain  # noqa: F401
    import osint_toolkit.modules.ip  # noqa: F401
    import osint_toolkit.modules.metadata  # noqa: F401


def detect_target(raw: str) -> Target:
    """Detect target type (ip, file, or domain) and return a normalized Target."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Target cannot be empty.")

    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        pass
    else:
        return Target(type=TargetType.IP, value=normalize_public_ip(cleaned))

    has_scheme = "://" in cleaned
    looks_like_path = (
        not has_scheme
        and (
            cleaned.startswith(("./", "../", "/", "\\", "~"))
            or (len(cleaned) >= 2 and cleaned[1] == ":" and cleaned[0].isalpha())
            or Path(cleaned).exists()
        )
    )
    if looks_like_path:
        resolved = validate_file_path(cleaned)
        return Target(type=TargetType.FILE, value=str(resolved))

    return Target(type=TargetType.DOMAIN, value=normalize_domain(cleaned))


def run_modules_concurrently(
    target: Target,
    ctx: ModuleContext,
    *,
    target_registry: ModuleRegistry | None = None,
    module_names: Sequence[str] | None = None,
    modules: Sequence[BaseModule] | None = None,
    max_workers: int = MAX_CONCURRENT_WORKERS,
    overall_timeout: float = DEFAULT_OVERALL_TIMEOUT,
) -> list[ModuleResult]:
    """Run all matching modules concurrently (<= 4 workers) under an overall timeout."""
    if modules is not None:
        instances = [mod for mod in modules if mod.supports(target.type)]
    else:
        active_registry = target_registry or registry
        if target_registry is None:
            ensure_modules_loaded()

        mod_classes: list[type[BaseModule]] = active_registry.for_target(target.type)
        if module_names is not None:
            by_name = {cls.name: cls for cls in mod_classes}
            mod_classes = [by_name[name] for name in module_names if name in by_name]
        instances = [cls() for cls in mod_classes]

    if not instances:
        return []

    worker_count = min(MAX_CONCURRENT_WORKERS, max(1, max_workers), len(instances))
    started_at = utc_now()
    results_by_name: dict[str, ModuleResult] = {}

    executor = ThreadPoolExecutor(max_workers=worker_count)
    not_done: set[concurrent.futures.Future[ModuleResult]] = set()
    try:
        future_map = {executor.submit(mod.execute, target, ctx): mod.name for mod in instances}
        done, not_done = concurrent.futures.wait(future_map.keys(), timeout=overall_timeout)
        for fut in done:
            mod_name = future_map[fut]
            try:
                results_by_name[mod_name] = fut.result()
            except Exception as exc:  # pragma: no cover - execute() isolates exceptions
                logger.exception("Unhandled error in module '%s'", mod_name)
                results_by_name[mod_name] = ModuleResult(
                    module=mod_name,
                    status=ModuleStatus.ERROR,
                    errors=[f"{type(exc).__name__}: {exc}"],
                    started_at=started_at,
                    finished_at=utc_now(),
                )
        for fut in not_done:
            fut.cancel()
            mod_name = future_map[fut]
            results_by_name[mod_name] = ModuleResult(
                module=mod_name,
                status=ModuleStatus.ERROR,
                errors=[f"Module '{mod_name}' exceeded overall timeout ({overall_timeout}s)."],
                started_at=started_at,
                finished_at=utc_now(),
            )
    finally:
        executor.shutdown(wait=len(not_done) == 0, cancel_futures=True)

    return [results_by_name[mod.name] for mod in instances]


def run_investigation(
    target: Target,
    ctx: ModuleContext,
    *,
    depth: int = 1,
    flags: dict[str, Any] | None = None,
    module_names: Sequence[str] | None = None,
    modules: Sequence[BaseModule] | None = None,
    max_workers: int = MAX_CONCURRENT_WORKERS,
    overall_timeout: float = DEFAULT_OVERALL_TIMEOUT,
    target_registry: ModuleRegistry | None = None,
    db_path: Path | None = None,
    save: bool = True,
) -> Investigation:
    """Execute modules, pivot (when applicable), normalize, evaluate insights, and persist."""
    started_at = utc_now()
    primary_results = run_modules_concurrently(
        target,
        ctx,
        target_registry=target_registry,
        module_names=module_names,
        modules=modules,
        max_workers=max_workers,
        overall_timeout=overall_timeout,
    )

    pivot_results: list[ModuleResult] = []
    pivot_relationships = []
    if target.type == TargetType.DOMAIN and depth > 0:
        pivot_results, pivot_relationships = pivot_domain_to_ips(
            target.value,
            primary_results,
            ctx,
            depth=depth,
            overall_timeout=overall_timeout,
        )

    all_results = [*primary_results, *pivot_results]
    bundle = normalize_results(all_results, extra_relationships=pivot_relationships)
    notable = evaluate_insights(bundle.findings)

    investigation = Investigation(
        target=target,
        flags=dict(flags or {}),
        started_at=started_at,
        finished_at=utc_now(),
        results=all_results,
        findings=bundle.findings,
        entities=bundle.entities,
        relationships=bundle.relationships,
        notable_findings=notable,
    )

    if save:
        from osint_toolkit.storage.repository import InvestigationRepository

        repo = InvestigationRepository(db_path=db_path or ctx.settings.db_path)
        investigation = repo.save(investigation)

    return investigation
