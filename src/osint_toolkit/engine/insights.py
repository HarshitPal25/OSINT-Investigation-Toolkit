"""Rule-based notable findings evaluator over merged investigation findings."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from osint_toolkit.models import Finding, NotableFinding, Severity, Source

SUSPICIOUS_SUBDOMAIN_KEYWORDS = (
    "dev",
    "staging",
    "test",
    "admin",
    "vpn",
    "internal",
    "jenkins",
)
_SUBDOMAIN_KEYWORD_RE = re.compile(
    r"(?:^|[.\-_])(?:dev|staging|test|admin|vpn|internal|jenkins)\d*(?:$|[.\-_])",
    re.IGNORECASE,
)
_SERVER_VERSION_RE = re.compile(r"(?:/|\s)v?\d+(?:\.\d+)+")
_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.HIGH: 0,
    Severity.MEDIUM: 1,
    Severity.LOW: 2,
    Severity.INFO: 3,
}


def _collect_sources(findings: Sequence[Finding]) -> list[Source]:
    merged: list[Source] = []
    seen: set[tuple[str, str | None]] = set()
    for finding in findings:
        for src in finding.sources:
            key = (src.name, src.url)
            if key not in seen:
                seen.add(key)
                merged.append(src)
    return merged


def check_spf_policy(findings: Sequence[Finding]) -> NotableFinding | None:
    """Flag missing SPF records (medium) or permissive `+all` SPF records (high)."""
    spf_findings = [f for f in findings if f.category == "spf"]
    if not spf_findings:
        return None

    for finding in spf_findings:
        if finding.data.get("present") is True and finding.data.get("all_mechanism") == "+all":
            return NotableFinding(
                rule_id="spf_plus_all",
                title="Permissive SPF record (+all)",
                explanation=(
                    "SPF record ends with '+all', allowing any host to send mail for the domain."
                ),
                severity=Severity.HIGH,
                sources=list(finding.sources),
            )

    missing = [f for f in spf_findings if f.data.get("present") is False]
    if missing and len(missing) == len(spf_findings):
        return NotableFinding(
            rule_id="spf_missing",
            title="No SPF record published",
            explanation="No SPF (v=spf1) TXT record is published, increasing email spoofing risk.",
            severity=Severity.MEDIUM,
            sources=_collect_sources(missing),
        )
    return None


def check_dmarc_missing(findings: Sequence[Finding]) -> NotableFinding | None:
    """Flag domains without a published DMARC record (medium)."""
    dmarc_findings = [f for f in findings if f.category == "dmarc"]
    if not dmarc_findings:
        return None

    if all(f.data.get("present") is False for f in dmarc_findings):
        return NotableFinding(
            rule_id="dmarc_missing",
            title="No DMARC record published",
            explanation="No DMARC record was found at _dmarc, leaving spoofed mail unpoliced.",
            severity=Severity.MEDIUM,
            sources=_collect_sources(dmarc_findings),
        )
    return None


def check_dmarc_none(findings: Sequence[Finding]) -> NotableFinding | None:
    """Flag DMARC policies configured as `p=none` (low)."""
    for finding in findings:
        if finding.category != "dmarc":
            continue
        if (
            finding.data.get("present") is True
            and str(finding.data.get("policy") or "").lower() == "none"
        ):
            return NotableFinding(
                rule_id="dmarc_none",
                title="DMARC policy is p=none",
                explanation=(
                    "DMARC is set to p=none (monitoring only) "
                    "and does not quarantine or reject spoofing."
                ),
                severity=Severity.LOW,
                sources=list(finding.sources),
            )
    return None


def check_recent_domain_registration(findings: Sequence[Finding]) -> NotableFinding | None:
    """Flag domains registered less than 30 days ago (medium)."""
    for finding in findings:
        if finding.category != "registration":
            continue
        age_days = finding.data.get("domain_age_days")
        if isinstance(age_days, int) and age_days < 30:
            return NotableFinding(
                rule_id="domain_recent",
                title="Newly registered domain (< 30 days)",
                explanation=f"Domain was registered {age_days} day(s) ago (less than 30 days).",
                severity=Severity.MEDIUM,
                sources=list(finding.sources),
            )
    return None


def check_tls_expired(findings: Sequence[Finding]) -> NotableFinding | None:
    """Flag TLS certificates that have already expired (high)."""
    for finding in findings:
        if finding.category != "tls_certificate":
            continue
        days = finding.data.get("days_until_expiry")
        if finding.data.get("is_expired") is True or (isinstance(days, int) and days < 0):
            return NotableFinding(
                rule_id="tls_expired",
                title="TLS certificate expired",
                explanation="The TLS certificate presented on port 443 has already expired.",
                severity=Severity.HIGH,
                sources=list(finding.sources),
            )
    return None


def check_tls_expiring_soon(findings: Sequence[Finding]) -> NotableFinding | None:
    """Flag non-expired TLS certificates expiring within 30 days (low)."""
    for finding in findings:
        if finding.category != "tls_certificate":
            continue
        days = finding.data.get("days_until_expiry")
        if not finding.data.get("is_expired") and isinstance(days, int) and 0 <= days <= 30:
            return NotableFinding(
                rule_id="tls_expiring_soon",
                title=f"TLS certificate expires in {days} day(s)",
                explanation=f"The TLS certificate expires within {days} day(s) (<= 30 days).",
                severity=Severity.LOW,
                sources=list(finding.sources),
            )
    return None


def check_interesting_subdomains(findings: Sequence[Finding]) -> NotableFinding | None:
    """Flag subdomains containing dev, staging, test, admin, vpn, internal, or jenkins (low)."""
    matched: list[str] = []
    seen: set[str] = set()
    matched_findings: list[Finding] = []

    for finding in findings:
        names: list[str] = []
        if finding.category == "subdomains":
            names = [
                str(item.get("name", ""))
                for item in (finding.data.get("subdomains") or [])
                if isinstance(item, dict)
            ]
        elif finding.category == "tls_certificate":
            names = [str(name) for name in (finding.data.get("san_subdomains") or [])]

        hit_in_finding = False
        for name in names:
            cleaned = name.strip().lower()
            if cleaned and _SUBDOMAIN_KEYWORD_RE.search(cleaned):
                hit_in_finding = True
                if cleaned not in seen:
                    seen.add(cleaned)
                    matched.append(cleaned)
        if hit_in_finding:
            matched_findings.append(finding)

    if not matched:
        return None

    preview = ", ".join(matched[:5])
    suffix = f" (+{len(matched) - 5} more)" if len(matched) > 5 else ""
    return NotableFinding(
        rule_id="suspicious_subdomain",
        title=f"{len(matched)} subdomain(s) use internal/dev naming",
        explanation=f"Subdomain(s) match sensitive/non-prod keywords: {preview}{suffix}.",
        severity=Severity.LOW,
        sources=_collect_sources(matched_findings),
    )


def check_missing_security_headers(findings: Sequence[Finding]) -> NotableFinding | None:
    """Flag missing Strict-Transport-Security or Content-Security-Policy headers (low)."""
    for finding in findings:
        if finding.category != "security_headers":
            continue
        missing = finding.data.get("missing") or []
        critical_missing = [
            header
            for header in ("Strict-Transport-Security", "Content-Security-Policy")
            if header in missing
        ]
        if critical_missing:
            return NotableFinding(
                rule_id="missing_security_headers",
                title="HSTS or CSP header missing",
                explanation=f"Missing HTTP security header(s): {', '.join(critical_missing)}.",
                severity=Severity.LOW,
                sources=list(finding.sources),
            )
    return None


def check_server_version_exposed(findings: Sequence[Finding]) -> NotableFinding | None:
    """Flag HTTP Server headers that disclose a software version number (low)."""
    for finding in findings:
        if finding.category != "web_fingerprint":
            continue
        server = finding.data.get("server")
        if isinstance(server, str) and server.strip() and _SERVER_VERSION_RE.search(server):
            return NotableFinding(
                rule_id="server_version_exposed",
                title="Server header exposes software version",
                explanation=f"HTTP Server header '{server.strip()}' exposes a software version.",
                severity=Severity.LOW,
                sources=list(finding.sources),
            )
    return None


def check_security_txt_missing(findings: Sequence[Finding]) -> NotableFinding | None:
    """Note when /.well-known/security.txt is not published (info)."""
    for finding in findings:
        if finding.category != "security_txt":
            continue
        if finding.data.get("present") is False:
            return NotableFinding(
                rule_id="security_txt_missing",
                title="security.txt not published",
                explanation=(
                    "No /.well-known/security.txt vulnerability disclosure policy was found."
                ),
                severity=Severity.INFO,
                sources=list(finding.sources),
            )
    return None


def check_ip_cves(findings: Sequence[Finding]) -> NotableFinding | None:
    """Flag public IP addresses with CVEs observed in Shodan InternetDB (medium)."""
    all_vulns: list[str] = []
    seen: set[str] = set()
    matched_findings: list[Finding] = []

    for finding in findings:
        if finding.category != "internetdb":
            continue
        vulns = finding.data.get("vulns") or []
        if vulns:
            matched_findings.append(finding)
            for cve in vulns:
                cve_str = str(cve).strip()
                if cve_str and cve_str not in seen:
                    seen.add(cve_str)
                    all_vulns.append(cve_str)

    if not all_vulns:
        return None

    preview = ", ".join(all_vulns[:5])
    suffix = f" (+{len(all_vulns) - 5} more)" if len(all_vulns) > 5 else ""
    return NotableFinding(
        rule_id="ip_cves",
        title=f"{len(all_vulns)} CVE(s) observed in Shodan InternetDB",
        explanation=f"InternetDB lists CVE ID(s) on investigated IP(s): {preview}{suffix}.",
        severity=Severity.MEDIUM,
        sources=_collect_sources(matched_findings),
    )


def check_image_gps(findings: Sequence[Finding]) -> NotableFinding | None:
    """Flag images containing embedded EXIF GPS coordinates (medium)."""
    for finding in findings:
        if finding.category != "image_metadata":
            continue
        gps = finding.data.get("gps")
        if (
            isinstance(gps, dict)
            and gps.get("latitude") is not None
            and gps.get("longitude") is not None
        ):
            lat = float(gps["latitude"])
            lon = float(gps["longitude"])
            return NotableFinding(
                rule_id="image_gps",
                title="Image contains GPS coordinates",
                explanation=f"Image EXIF metadata exposes GPS coordinates ({lat:.6f}, {lon:.6f}).",
                severity=Severity.MEDIUM,
                sources=list(finding.sources),
            )
    return None


def check_document_author(findings: Sequence[Finding]) -> NotableFinding | None:
    """Note documents exposing author or last-modified-by names (info)."""
    exposed: list[str] = []
    matched_findings: list[Finding] = []

    for finding in findings:
        local_hits: list[str] = []
        if finding.category == "pdf_metadata":
            author = finding.data.get("author")
            if isinstance(author, str) and author.strip():
                local_hits.append(f"author={author.strip()}")
        elif finding.category == "office_metadata":
            for field_name in ("creator", "last_modified_by"):
                val = finding.data.get(field_name)
                if isinstance(val, str) and val.strip():
                    local_hits.append(f"{field_name}={val.strip()}")
        if local_hits:
            exposed.extend(local_hits)
            matched_findings.append(finding)

    if not exposed:
        return None

    return NotableFinding(
        rule_id="document_author",
        title="Document metadata exposes author details",
        explanation=f"Document metadata includes {', '.join(exposed)}.",
        severity=Severity.INFO,
        sources=_collect_sources(matched_findings),
    )


InsightRule = Callable[[Sequence[Finding]], NotableFinding | None]

STARTER_RULES: tuple[InsightRule, ...] = (
    check_spf_policy,
    check_dmarc_missing,
    check_dmarc_none,
    check_recent_domain_registration,
    check_tls_expired,
    check_tls_expiring_soon,
    check_interesting_subdomains,
    check_missing_security_headers,
    check_server_version_exposed,
    check_security_txt_missing,
    check_ip_cves,
    check_image_gps,
    check_document_author,
)


def evaluate_insights(
    findings: Sequence[Finding],
    *,
    rules: Sequence[InsightRule] = STARTER_RULES,
) -> list[NotableFinding]:
    """Run all notable finding rules and return results ordered from high to info."""
    notable: list[NotableFinding] = []
    for rule in rules:
        hit = rule(findings)
        if hit is not None:
            notable.append(hit)
    notable.sort(key=lambda item: _SEVERITY_ORDER[item.severity])
    return notable
