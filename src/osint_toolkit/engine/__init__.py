"""Investigation engine: concurrency, normalization, pivoting, and notable insights."""

from osint_toolkit.engine.insights import STARTER_RULES, evaluate_insights
from osint_toolkit.engine.normalize import (
    NormalizedBundle,
    compute_finding_fingerprint,
    normalize_results,
)
from osint_toolkit.engine.pivot import extract_pivot_ips, pivot_domain_to_ips
from osint_toolkit.engine.runner import (
    detect_target,
    ensure_modules_loaded,
    run_investigation,
    run_modules_concurrently,
)

__all__ = [
    "NormalizedBundle",
    "STARTER_RULES",
    "compute_finding_fingerprint",
    "detect_target",
    "ensure_modules_loaded",
    "evaluate_insights",
    "extract_pivot_ips",
    "normalize_results",
    "pivot_domain_to_ips",
    "run_investigation",
    "run_modules_concurrently",
]
