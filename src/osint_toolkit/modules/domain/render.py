"""Rich terminal summary rendering for domain investigation results."""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.table import Table

from osint_toolkit.models import Finding, ModuleResult

MODULE_ORDER = (
    "domain.rdap",
    "domain.dns",
    "domain.subdomains",
    "domain.tls",
    "domain.web",
    "domain.wayback",
)


def _find_category(result: ModuleResult | None, category: str) -> Finding | None:
    if result is None:
        return None
    for finding in result.findings:
        if finding.category == category:
            return finding
    return None


def _kv_table(title: str, rows: list[tuple[str, str]]) -> Table:
    table = Table(title=title, show_header=True, header_style="bold cyan")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    for key, val in rows:
        table.add_row(key, val)
    return table


def _render_rdap_table(result: ModuleResult | None) -> Table:
    finding = _find_category(result, "registration")
    if finding is None:
        err = "; ".join(result.errors) if result and result.errors else "No data"
        return _kv_table("1. Registration (RDAP / WHOIS)", [("Status", err)])

    data = finding.data
    rows = [
        ("Registrar", str(data.get("registrar") or "-")),
        ("Created", str(data.get("created") or "-")),
        ("Updated", str(data.get("updated") or "-")),
        ("Expires", str(data.get("expires") or "-")),
        (
            "Age (days)",
            str(data["domain_age_days"]) if data.get("domain_age_days") is not None else "-",
        ),
        ("Status Flags", ", ".join(data.get("status") or []) or "-"),
        ("Nameservers", ", ".join(data.get("nameservers") or []) or "-"),
    ]
    registrant = data.get("registrant")
    if isinstance(registrant, dict) and registrant:
        formatted = ", ".join(f"{k}={v}" for k, v in registrant.items())
        rows.append(("Registrant", formatted))
    return _kv_table("1. Registration (RDAP / WHOIS)", rows)


def _render_dns_table(result: ModuleResult | None) -> Table:
    dns_finding = _find_category(result, "dns_records")
    spf_finding = _find_category(result, "spf")
    dmarc_finding = _find_category(result, "dmarc")

    if dns_finding is None:
        err = "; ".join(result.errors) if result and result.errors else "No data"
        return _kv_table("2. DNS Records", [("Status", err)])

    records: dict[str, list[Any]] = dns_finding.data.get("records") or {}
    mx_items = [
        f"{item['preference']} {item['exchange']}"
        for item in (records.get("MX") or [])
        if isinstance(item, dict)
    ]
    soa_items = [
        f"{item.get('mname')} (serial {item.get('serial')})"
        for item in (records.get("SOA") or [])
        if isinstance(item, dict)
    ]
    caa_items = [
        f"{item.get('flags')} {item.get('tag')} {item.get('value')}"
        for item in (records.get("CAA") or [])
        if isinstance(item, dict)
    ]

    spf_data = spf_finding.data if spf_finding else {}
    spf_str = (
        f"{spf_data['records'][0]} (all={spf_data.get('all_mechanism') or 'none'})"
        if spf_data.get("present") and spf_data.get("records")
        else "Missing"
    )
    dmarc_data = dmarc_finding.data if dmarc_finding else {}
    dmarc_str = (
        f"{dmarc_data['records'][0]} (p={dmarc_data.get('policy') or 'unspecified'})"
        if dmarc_data.get("present") and dmarc_data.get("records")
        else "Missing"
    )

    rows = [
        ("A", ", ".join(records.get("A") or []) or "-"),
        ("AAAA", ", ".join(records.get("AAAA") or []) or "-"),
        ("MX", ", ".join(mx_items) or "-"),
        ("NS", ", ".join(records.get("NS") or []) or "-"),
        ("TXT", "; ".join(records.get("TXT") or []) or "-"),
        ("SOA", ", ".join(soa_items) or "-"),
        ("CNAME", ", ".join(records.get("CNAME") or []) or "-"),
        ("CAA", ", ".join(caa_items) or "-"),
        ("SPF", spf_str),
        ("DMARC", dmarc_str),
    ]
    return _kv_table("2. DNS Records", rows)


def _render_subdomains_table(
    sub_result: ModuleResult | None,
    tls_result: ModuleResult | None,
) -> Table:
    table = Table(
        title="3. Subdomains (crt.sh & TLS SANs)",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Subdomain", style="bold")
    table.add_column("Source")
    table.add_column("First Seen")
    table.add_column("Last Seen")
    table.add_column("Resolved IPs")

    rows_by_name: dict[str, dict[str, Any]] = {}
    sub_finding = _find_category(sub_result, "subdomains")
    if sub_finding is not None:
        for item in sub_finding.data.get("subdomains") or []:
            rows_by_name[item["name"]] = {
                "sources": ["crt.sh"],
                "first_seen": item.get("first_seen") or "-",
                "last_seen": item.get("last_seen") or "-",
                "ips": ", ".join(item.get("ips") or []) or "-",
            }

    tls_finding = _find_category(tls_result, "tls_certificate")
    if tls_finding is not None:
        for sub in tls_finding.data.get("san_subdomains") or []:
            if sub in rows_by_name:
                if "TLS SAN" not in rows_by_name[sub]["sources"]:
                    rows_by_name[sub]["sources"].append("TLS SAN")
            else:
                rows_by_name[sub] = {
                    "sources": ["TLS SAN"],
                    "first_seen": "-",
                    "last_seen": "-",
                    "ips": "-",
                }

    if not rows_by_name:
        msg = (
            "; ".join(sub_result.errors)
            if sub_result and sub_result.errors
            else "No subdomains found"
        )
        table.add_row(msg, "-", "-", "-", "-")
        return table

    for name in sorted(rows_by_name)[:25]:
        entry = rows_by_name[name]
        table.add_row(
            name,
            ", ".join(entry["sources"]),
            entry["first_seen"],
            entry["last_seen"],
            entry["ips"],
        )
    if len(rows_by_name) > 25:
        table.add_row(f"... and {len(rows_by_name) - 25} more", "", "", "", "")
    return table


def _render_tls_table(result: ModuleResult | None) -> Table:
    skipped = _find_category(result, "tls_skipped")
    if skipped is not None:
        return _kv_table("4. TLS Certificate", [("Status", "Skipped (--passive-only)")])

    finding = _find_category(result, "tls_certificate")
    if finding is None:
        err = "; ".join(result.errors) if result and result.errors else "No data"
        return _kv_table("4. TLS Certificate", [("Status", err)])

    data = finding.data
    rows = [
        ("Subject", str(data.get("subject_rfc4514") or "-")),
        ("Issuer", str(data.get("issuer_rfc4514") or "-")),
        ("Valid From", str(data.get("not_before") or "-")),
        ("Valid Until", str(data.get("not_after") or "-")),
        ("Days Until Expiry", str(data.get("days_until_expiry"))),
        ("Signature Algorithm", str(data.get("signature_algorithm") or "-")),
        ("Public Key", f"{data.get('key_type')} ({data.get('key_size')}-bit)"),
        ("SANs", ", ".join(data.get("san") or []) or "-"),
    ]
    return _kv_table("4. TLS Certificate", rows)


def _render_web_table(result: ModuleResult | None) -> Table:
    skipped = _find_category(result, "web_skipped")
    if skipped is not None:
        return _kv_table("5. Web Fingerprint", [("Status", "Skipped (--passive-only)")])

    finding = _find_category(result, "web_fingerprint")
    if finding is None:
        err = "; ".join(result.errors) if result and result.errors else "No data"
        return _kv_table("5. Web Fingerprint", [("Status", err)])

    data = finding.data
    sec_finding = _find_category(result, "security_headers")
    robots_finding = _find_category(result, "robots_txt")
    security_finding = _find_category(result, "security_txt")

    techs = [
        f"{t['name']} {t['version']}".strip() if t.get("version") else t["name"]
        for t in (data.get("technologies") or [])
    ]
    sec_headers = (sec_finding.data.get("headers") or {}) if sec_finding else {}
    present_sec = [name for name, info in sec_headers.items() if info.get("present")]
    missing_sec = (sec_finding.data.get("missing") or []) if sec_finding else []

    robots_present = robots_finding.data.get("present") if robots_finding else False
    security_present = security_finding.data.get("present") if security_finding else False

    rows = [
        ("URL", f"{data.get('url')} (HTTP {data.get('status_code')})"),
        ("Title", str(data.get("title") or "-")),
        ("Server", str(data.get("server") or "-")),
        ("X-Powered-By", str(data.get("x_powered_by") or "-")),
        ("Cookies", ", ".join(data.get("cookies") or []) or "-"),
        ("Meta Generator", str(data.get("meta_generator") or "-")),
        ("Technologies", ", ".join(techs) or "-"),
        ("Security Headers Present", ", ".join(present_sec) or "-"),
        ("Security Headers Missing", ", ".join(missing_sec) or "-"),
        ("robots.txt", "Present" if robots_present else "Not found"),
        ("security.txt", "Present" if security_present else "Not found"),
    ]
    return _kv_table("5. Web Fingerprint", rows)


def _render_wayback_table(result: ModuleResult | None) -> Table:
    finding = _find_category(result, "wayback_history")
    if finding is None:
        err = "; ".join(result.errors) if result and result.errors else "No data"
        return _kv_table("6. Wayback Machine History", [("Status", err)])

    data = finding.data
    per_year = data.get("captures_per_year") or {}
    year_summary = ", ".join(f"{year}: {count}" for year, count in per_year.items()) or "-"
    rows = [
        ("Total Captures", str(data.get("total_captures", 0))),
        ("First Capture", str(data.get("first_capture") or "-")),
        ("Latest Capture", str(data.get("latest_capture") or "-")),
        ("Captures Per Year", year_summary),
    ]
    return _kv_table("6. Wayback Machine History", rows)


def render_domain_summary(console: Console, domain: str, results: list[ModuleResult]) -> None:
    """Print one Rich summary table per domain investigation sub-step."""
    by_name = {res.module: res for res in results}
    console.print(f"\n[bold]Domain Investigation:[/bold] {domain}")

    tables = [
        _render_rdap_table(by_name.get("domain.rdap")),
        _render_dns_table(by_name.get("domain.dns")),
        _render_subdomains_table(by_name.get("domain.subdomains"), by_name.get("domain.tls")),
        _render_tls_table(by_name.get("domain.tls")),
        _render_web_table(by_name.get("domain.web")),
        _render_wayback_table(by_name.get("domain.wayback")),
    ]
    for table in tables:
        console.print(table)

    all_errors = [
        f"[{res.module}] {err}"
        for mod_name in MODULE_ORDER
        if (res := by_name.get(mod_name)) is not None
        for err in res.errors
    ]
    if all_errors:
        console.print("\n[yellow]Warnings / Errors:[/yellow]")
        for msg in all_errors:
            console.print(f"  - {msg}")
