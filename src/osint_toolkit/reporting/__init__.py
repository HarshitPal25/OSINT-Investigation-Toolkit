"""JSON and self-contained HTML investigation report exporters."""

from osint_toolkit.reporting.html_report import (
    AUTHORIZATION_NOTICE,
    is_safe_http_url,
    render_html_report,
    write_html_report,
)
from osint_toolkit.reporting.json_report import (
    REPORT_SCHEMA_VERSION,
    JsonReport,
    build_json_report,
    collect_all_sources,
    compute_json_report_sha256,
    render_json_report,
    write_json_report,
)
from osint_toolkit.reporting.paths import (
    default_report_path,
    resolve_report_output_path,
    sanitize_target_for_filename,
)

__all__ = [
    "AUTHORIZATION_NOTICE",
    "JsonReport",
    "REPORT_SCHEMA_VERSION",
    "build_json_report",
    "collect_all_sources",
    "compute_json_report_sha256",
    "default_report_path",
    "is_safe_http_url",
    "render_html_report",
    "render_json_report",
    "resolve_report_output_path",
    "sanitize_target_for_filename",
    "write_html_report",
    "write_json_report",
]
