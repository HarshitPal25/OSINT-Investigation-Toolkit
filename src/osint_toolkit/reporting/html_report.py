"""Self-contained HTML report renderer using Jinja2 with autoescape enabled."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jinja2 import Environment, PackageLoader, select_autoescape

from osint_toolkit.models import Investigation, Severity, Source
from osint_toolkit.reporting.json_report import (
    build_json_report,
    compute_json_report_sha256,
    render_json_report,
)

AUTHORIZATION_NOTICE = (
    "Use this toolkit only against targets you own or have explicit written permission "
    "to assess. Passive OSINT evidence is provided for authorized reconnaissance and defense."
)

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.HIGH: 0,
    Severity.MEDIUM: 1,
    Severity.LOW: 2,
    Severity.INFO: 3,
}


def is_safe_http_url(url: str | None) -> bool:
    """Allow clickable links only for http/https URLs with a hostname."""
    if not url:
        return False
    parsed = urlsplit(url.strip())
    return parsed.scheme.lower() in {"http", "https"} and bool(parsed.netloc)


def _format_source(src: Source) -> dict[str, Any]:
    return {
        "name": src.name,
        "url": src.url,
        "is_http": is_safe_http_url(src.url),
        "retrieved_at": src.retrieved_at.isoformat(),
    }


def _pretty_json(data: dict[str, Any]) -> str:
    if not data:
        return ""
    return json.dumps(data, indent=2, default=str)


def _create_jinja_env() -> Environment:
    return Environment(
        loader=PackageLoader("osint_toolkit.reporting", "templates"),
        autoescape=select_autoescape(
            enabled_extensions=("html", "j2", "xml"),
            default_for_string=True,
            default=True,
        ),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render_html_report(
    investigation: Investigation,
    *,
    json_sha256: str | None = None,
) -> str:
    """Render a self-contained, autoescaped HTML report for an Investigation."""
    report = build_json_report(investigation)
    if json_sha256 is None:
        json_sha256 = compute_json_report_sha256(render_json_report(investigation))

    sorted_notable = sorted(
        report.notable_findings,
        key=lambda item: _SEVERITY_ORDER[item.severity],
    )
    notable_rows = [
        {
            "severity": item.severity.value,
            "title": item.title,
            "explanation": item.explanation,
            "sources": [_format_source(src) for src in item.sources],
        }
        for item in sorted_notable
    ]

    result_meta_by_module: dict[str, dict[str, Any]] = {}
    for res in report.results:
        entry = result_meta_by_module.setdefault(
            res.module,
            {"statuses": [], "errors": []},
        )
        entry["statuses"].append(res.status.value)
        entry["errors"].extend(res.errors)

    module_names: list[str] = []
    for res in report.results:
        if res.module not in module_names:
            module_names.append(res.module)
    for mod_name in report.findings_by_module:
        if mod_name not in module_names:
            module_names.append(mod_name)

    module_sections: list[dict[str, Any]] = []
    for mod_name in module_names:
        mod_meta = result_meta_by_module.get(mod_name, {"statuses": ["ok"], "errors": []})
        statuses = mod_meta["statuses"]
        if "error" in statuses and "ok" not in statuses and "partial" not in statuses:
            agg_status = "error"
        elif "error" in statuses or "partial" in statuses:
            agg_status = "partial"
        else:
            agg_status = "ok"

        mod_findings = [
            {
                "category": f.category,
                "title": f.title,
                "severity": f.severity.value,
                "data_pretty": _pretty_json(f.data),
                "sources": [_format_source(src) for src in f.sources],
            }
            for f in report.findings_by_module.get(mod_name, [])
        ]
        module_sections.append(
            {
                "name": mod_name,
                "status": agg_status,
                "errors": mod_meta["errors"],
                "findings": mod_findings,
            }
        )

    entity_groups: dict[str, list[dict[str, Any]]] = {}
    for ent in report.entities:
        entity_groups.setdefault(ent.type.value, []).append(
            {
                "value": ent.value,
                "attributes_pretty": _pretty_json(ent.attributes),
                "source_names": ", ".join(src.name for src in ent.sources) or "-",
            }
        )

    sources_rows = [_format_source(src) for src in report.sources]

    env = _create_jinja_env()
    template = env.get_template("report.html.j2")
    return template.render(
        report=report,
        mode=report.run_metadata["mode"],
        started_utc=report.started_at.isoformat(),
        finished_utc=report.finished_at.isoformat() if report.finished_at else None,
        notable_rows=notable_rows,
        module_sections=module_sections,
        entity_groups=entity_groups,
        sources_rows=sources_rows,
        authorization_notice=AUTHORIZATION_NOTICE,
        json_sha256=json_sha256,
    )


def write_html_report(
    investigation: Investigation,
    output_path: Path,
    *,
    json_sha256: str | None = None,
) -> Path:
    """Write the rendered HTML report to `output_path` and return the path."""
    html_text = render_html_report(investigation, json_sha256=json_sha256)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_text, encoding="utf-8")
    return output_path
