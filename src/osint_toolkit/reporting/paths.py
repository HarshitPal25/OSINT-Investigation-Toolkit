"""Filename sanitization and default report path helpers."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

from osint_toolkit.models import Target, TargetType, utc_now

_UNSAFE_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")


def sanitize_target_for_filename(target: Target) -> str:
    """Convert a Target value into a safe cross-platform filename component."""
    raw = Path(target.value).name if target.type == TargetType.FILE else target.value
    cleaned = _UNSAFE_CHARS_RE.sub("_", raw.strip())
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned).strip("._-")
    if not cleaned or cleaned in {".", ".."}:
        cleaned = "target"
    return cleaned[:100]


def format_utc_filename_timestamp(dt: datetime | None = None) -> str:
    """Format a UTC timestamp suitable for report filenames (YYYYMMDDTHHMMSSZ)."""
    ts = (dt or utc_now()).astimezone(UTC)
    return ts.strftime("%Y%m%dT%H%M%SZ")


def default_report_path(
    target: Target,
    ext: str,
    *,
    reports_dir: Path = Path("reports"),
    timestamp: datetime | None = None,
) -> Path:
    """Build the default `reports/<target>-<UTC timestamp>.<ext>` output path."""
    clean_ext = ext.lstrip(".").lower()
    safe_target = sanitize_target_for_filename(target)
    stamp = format_utc_filename_timestamp(timestamp)
    return reports_dir / f"{safe_target}-{stamp}.{clean_ext}"


def resolve_report_output_path(
    requested: Path | None,
    target: Target,
    ext: str,
    *,
    reports_dir: Path = Path("reports"),
    timestamp: datetime | None = None,
) -> Path:
    """Resolve an explicit file/directory path or fall back to the default report path."""
    default_path = default_report_path(
        target,
        ext,
        reports_dir=reports_dir,
        timestamp=timestamp,
    )
    if requested is None:
        return default_path
    if requested.exists() and requested.is_dir():
        return requested / default_path.name
    return requested
