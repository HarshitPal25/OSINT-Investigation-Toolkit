"""Offline unit tests for Phase 5 engine: runner, normalization, pivoting, and insights."""

from __future__ import annotations

import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import dns.resolver
import httpx
import pytest
import respx

from osint_toolkit.config import Settings
from osint_toolkit.engine import (
    compute_finding_fingerprint,
    detect_target,
    evaluate_insights,
    extract_pivot_ips,
    normalize_results,
    pivot_domain_to_ips,
    run_investigation,
    run_modules_concurrently,
)
from osint_toolkit.engine.insights import (
    check_dmarc_missing,
    check_dmarc_none,
    check_document_author,
    check_image_gps,
    check_interesting_subdomains,
    check_ip_cves,
    check_missing_security_headers,
    check_recent_domain_registration,
    check_security_txt_missing,
    check_server_version_exposed,
    check_spf_policy,
    check_tls_expired,
    check_tls_expiring_soon,
)
from osint_toolkit.http import HttpClient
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
)
from osint_toolkit.modules.base import BaseModule, ModuleContext, ModuleRegistry


def _make_ctx() -> ModuleContext:
    settings = Settings(_env_file=None)
    return ModuleContext(
        settings=settings,
        http_client=HttpClient(settings=settings, min_interval=0.0, sleep_fn=lambda _: None),
        passive_only=True,
    )


# --- Target detection & concurrent runner ---


def test_detect_target_identifies_ip_file_and_domain(tmp_path: Path) -> None:
    """detect_target classifies IPs, existing files, and domains accurately."""
    sample = tmp_path / "doc.pdf"
    sample.write_bytes(b"%PDF-1.4")

    ip_target = detect_target("1.1.1.1")
    assert ip_target.type == TargetType.IP
    assert ip_target.value == "1.1.1.1"

    file_target = detect_target(str(sample))
    assert file_target.type == TargetType.FILE
    assert file_target.value == str(sample.resolve())

    domain_target = detect_target("https://Example.COM/path")
    assert domain_target.type == TargetType.DOMAIN
    assert domain_target.value == "example.com"


def test_runner_executes_concurrently_isolates_failures_and_caps_workers() -> None:
    """Runner runs <=4 concurrent workers and isolates failing modules."""
    test_reg = ModuleRegistry()
    lock = threading.Lock()
    active_count = 0
    max_observed = 0

    def _make_worker(mod_name: str, *, fail: bool = False) -> type[BaseModule]:
        class _Worker(BaseModule):
            name = mod_name
            supported_targets = (TargetType.DOMAIN,)

            def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
                nonlocal active_count, max_observed
                with lock:
                    active_count += 1
                    max_observed = max(max_observed, active_count)
                time.sleep(0.05)
                try:
                    if fail:
                        raise RuntimeError(f"{mod_name} crashed")
                    return ModuleResult(
                        module=self.name,
                        status=ModuleStatus.OK,
                        findings=[
                            Finding(
                                module=self.name,
                                category="test",
                                title=f"OK from {self.name}",
                            )
                        ],
                    )
                finally:
                    with lock:
                        active_count -= 1

        return _Worker

    for idx in range(5):
        test_reg.register(_make_worker(f"worker.{idx}", fail=(idx == 2)))

    ctx = _make_ctx()
    try:
        results = run_modules_concurrently(
            Target(type=TargetType.DOMAIN, value="example.com"),
            ctx,
            target_registry=test_reg,
            max_workers=10,  # should be capped at 4
            overall_timeout=5.0,
        )
    finally:
        ctx.http_client.close()

    assert len(results) == 5
    assert 2 <= max_observed <= 4
    assert [r.status for r in results] == [
        ModuleStatus.OK,
        ModuleStatus.OK,
        ModuleStatus.ERROR,
        ModuleStatus.OK,
        ModuleStatus.OK,
    ]


def test_runner_enforces_overall_timeout_without_crashing() -> None:
    """Slow modules exceeding overall_timeout produce ERROR results cleanly."""
    test_reg = ModuleRegistry()

    @test_reg.register
    class FastMod(BaseModule):
        name = "fast"
        supported_targets = (TargetType.DOMAIN,)

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            return ModuleResult(module=self.name, status=ModuleStatus.OK)

    @test_reg.register
    class SlowMod(BaseModule):
        name = "slow"
        supported_targets = (TargetType.DOMAIN,)

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            time.sleep(1.5)
            return ModuleResult(module=self.name, status=ModuleStatus.OK)

    ctx = _make_ctx()
    try:
        results = run_modules_concurrently(
            Target(type=TargetType.DOMAIN, value="example.com"),
            ctx,
            target_registry=test_reg,
            overall_timeout=0.1,
        )
    finally:
        ctx.http_client.close()

    by_name = {r.module: r for r in results}
    assert by_name["fast"].status == ModuleStatus.OK
    assert by_name["slow"].status == ModuleStatus.ERROR
    assert "timeout" in by_name["slow"].errors[0].lower()


# --- Normalization, fingerprint stability, and entity merging ---


def test_fingerprint_stability_across_domain_and_ipv6_forms() -> None:
    """Canonicalization produces identical SHA-256 fingerprints for equivalent inputs."""
    f1 = Finding(
        module="domain.dns",
        category="dns_records",
        title="DNS for Example.COM.",
        data={"domain": "Example.COM.", "aaaa": "2001:0db8:0000:0000:0000:0000:0000:0001"},
    )
    f2 = Finding(
        module="domain.dns",
        category="dns_records",
        title="DNS for example.com",
        data={"aaaa": "2001:db8::1", "domain": "example.com"},
    )
    f3 = Finding(
        module="domain.dns",
        category="dns_records",
        title="DNS for other.com",
        data={"domain": "other.com"},
    )

    fp1 = compute_finding_fingerprint(f1)
    fp2 = compute_finding_fingerprint(f2)
    fp3 = compute_finding_fingerprint(f3)
    assert fp1 == fp2
    assert len(fp1) == 64
    assert fp1 != fp3


def test_normalize_dedupes_findings_and_merges_entity_sources() -> None:
    """Duplicate findings and entities (e.g. subdomain in crt.sh & TLS) merge with union sources."""
    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
    crt_source = Source(name="crt.sh", url="https://crt.sh/?q=%25.example.com", retrieved_at=t0)
    tls_source = Source(name="TLS Certificate", url="tls://example.com:443", retrieved_at=t0)

    res_crt = ModuleResult(
        module="domain.subdomains",
        status=ModuleStatus.OK,
        findings=[
            Finding(
                module="shared",
                category="subdomain",
                title="portal.example.com",
                data={"host": "PORTAL.EXAMPLE.COM."},
                severity=Severity.INFO,
                sources=[crt_source],
            )
        ],
        entities=[
            Entity(
                type=EntityType.HOSTNAME,
                value="PORTAL.EXAMPLE.COM.",
                attributes={"role": "subdomain", "first_seen": "2024-01-01"},
            ),
            Entity(type=EntityType.IP, value="2001:0db8:0000::1"),
        ],
    )
    res_tls = ModuleResult(
        module="domain.tls",
        status=ModuleStatus.OK,
        findings=[
            Finding(
                module="shared",
                category="subdomain",
                title="portal.example.com",
                data={"host": "portal.example.com"},
                severity=Severity.LOW,
                sources=[tls_source],
            )
        ],
        entities=[
            Entity(
                type=EntityType.HOSTNAME,
                value="portal.example.com",
                attributes={"role": "subdomain"},
            ),
            Entity(type=EntityType.IP, value="2001:db8::1"),
        ],
        relationships=[
            Relationship(
                source=Entity(type=EntityType.DOMAIN, value="Example.COM."),
                destination=Entity(type=EntityType.HOSTNAME, value="portal.example.com"),
                kind="has_subdomain",
            ),
            Relationship(
                source=Entity(type=EntityType.DOMAIN, value="example.com"),
                destination=Entity(type=EntityType.HOSTNAME, value="PORTAL.EXAMPLE.COM"),
                kind="has_subdomain",
            ),
        ],
    )

    bundle = normalize_results([res_crt, res_tls])

    assert len(bundle.findings) == 1
    merged_finding = bundle.findings[0]
    assert merged_finding.severity == Severity.LOW
    assert {s.name for s in merged_finding.sources} == {"crt.sh", "TLS Certificate"}

    hostnames = [e for e in bundle.entities if e.type == EntityType.HOSTNAME]
    assert len(hostnames) == 1
    assert hostnames[0].value == "portal.example.com"
    assert hostnames[0].attributes["first_seen"] == "2024-01-01"
    assert {s.name for s in hostnames[0].sources} == {"crt.sh", "TLS Certificate"}

    ips = [e for e in bundle.entities if e.type == EntityType.IP]
    assert len(ips) == 1
    assert ips[0].value == "2001:db8::1"

    assert len(bundle.relationships) == 1


# --- Pivoting ---


def test_pivot_extracts_at_most_10_public_ips_and_skips_private() -> None:
    """extract_pivot_ips skips private/loopback IPs and caps at 10 unique public IPs."""
    a_records = ["192.168.1.1", "127.0.0.1", *(f"1.1.1.{i}" for i in range(1, 14))]
    domain_res = [
        ModuleResult(
            module="domain.dns",
            findings=[
                Finding(
                    module="domain.dns",
                    category="dns_records",
                    title="DNS records",
                    data={"records": {"A": a_records, "AAAA": ["2606:4700:4700::1111"]}},
                )
            ],
        )
    ]

    ips = extract_pivot_ips(domain_res)
    assert len(ips) == 10
    assert "192.168.1.1" not in ips
    assert "127.0.0.1" not in ips


def test_pivot_respects_depth_0_and_stops_at_depth_1(monkeypatch: pytest.MonkeyPatch) -> None:
    """depth=0 disables pivoting; depth>=1 runs IpModule once per IP and links resolves_to."""
    domain_res = [
        ModuleResult(
            module="domain.dns",
            findings=[
                Finding(
                    module="domain.dns",
                    category="dns_records",
                    title="DNS records",
                    data={"records": {"A": ["1.1.1.1"], "AAAA": []}},
                )
            ],
        )
    ]

    ctx = _make_ctx()
    try:
        off_results, off_rels = pivot_domain_to_ips("example.com", domain_res, ctx, depth=0)
        assert off_results == []
        assert off_rels == []

        monkeypatch.setattr(
            dns.resolver,
            "resolve",
            lambda qname, rdtype, lifetime=10.0: (
                [SimpleNamespace(target="one.one.one.one.")]
                if rdtype == "PTR"
                else (_ for _ in ()).throw(dns.resolver.NoAnswer())
            ),
        )
        with respx.mock(assert_all_called=True) as mock:
            mock.get("https://rdap.org/ip/1.1.1.1").mock(
                return_value=httpx.Response(200, json={"name": "APNIC-LABS", "entities": []})
            )
            mock.get(
                "http://ip-api.com/json/1.1.1.1"
                "?fields=status,message,country,countryCode,regionName,city,isp,org"
            ).mock(
                return_value=httpx.Response(
                    200,
                    json={"status": "success", "country": "AU", "regionName": "QLD", "city": "BNE"},
                )
            )
            mock.get("https://internetdb.shodan.io/1.1.1.1").mock(return_value=httpx.Response(404))

            # Even with depth=5, pivoting must clamp at depth 1 and not crawl further.
            pivoted, rels = pivot_domain_to_ips("example.com", domain_res, ctx, depth=5)
    finally:
        ctx.http_client.close()

    assert len(pivoted) == 1
    assert pivoted[0].module == "ip"
    assert len(rels) == 1
    assert rels[0].kind == "resolves_to"
    assert rels[0].source.value == "example.com"
    assert rels[0].destination.value == "1.1.1.1"


# --- Insights (passing and failing case for all 13 starter rules) ---


def _f(category: str, data: dict[str, object], module: str = "d") -> Finding:
    return Finding(module=module, category=category, title="t", data=data)


def test_insight_rule_spf_policy() -> None:
    """SPF rule passes on -all and flags missing (medium) and +all (high)."""
    assert check_spf_policy([_f("spf", {"present": True, "all_mechanism": "-all"})]) is None

    missing = check_spf_policy([_f("spf", {"present": False})])
    assert missing is not None and missing.severity == Severity.MEDIUM

    plus_all = check_spf_policy([_f("spf", {"present": True, "all_mechanism": "+all"})])
    assert plus_all is not None and plus_all.severity == Severity.HIGH


def test_insight_rule_dmarc_missing() -> None:
    """DMARC missing rule passes when present and flags medium when absent."""
    assert check_dmarc_missing([_f("dmarc", {"present": True, "policy": "reject"})]) is None
    hit = check_dmarc_missing([_f("dmarc", {"present": False})])
    assert hit is not None and hit.severity == Severity.MEDIUM


def test_insight_rule_dmarc_none() -> None:
    """DMARC p=none rule passes on reject/quarantine and flags p=none (low)."""
    assert check_dmarc_none([_f("dmarc", {"present": True, "policy": "quarantine"})]) is None
    hit = check_dmarc_none([_f("dmarc", {"present": True, "policy": "none"})])
    assert hit is not None and hit.severity == Severity.LOW


def test_insight_rule_recent_domain_registration() -> None:
    """Recent registration rule passes at >=30 days and flags <30 days (medium)."""
    assert check_recent_domain_registration([_f("registration", {"domain_age_days": 365})]) is None
    hit = check_recent_domain_registration([_f("registration", {"domain_age_days": 7})])
    assert hit is not None and hit.severity == Severity.MEDIUM


def test_insight_rule_tls_expired() -> None:
    """TLS expired rule passes on valid certs and flags expired certs (high)."""
    valid = _f("tls_certificate", {"is_expired": False, "days_until_expiry": 60})
    expired = _f("tls_certificate", {"is_expired": True, "days_until_expiry": -2})
    assert check_tls_expired([valid]) is None
    hit = check_tls_expired([expired])
    assert hit is not None and hit.severity == Severity.HIGH


def test_insight_rule_tls_expiring_soon() -> None:
    """TLS expiring soon rule passes >30 days or already expired, and flags 0..30 days (low)."""
    ok = _f("tls_certificate", {"is_expired": False, "days_until_expiry": 45})
    expired = _f("tls_certificate", {"is_expired": True, "days_until_expiry": -1})
    soon = _f("tls_certificate", {"is_expired": False, "days_until_expiry": 14})
    assert check_tls_expiring_soon([ok]) is None
    assert check_tls_expiring_soon([expired]) is None
    hit = check_tls_expiring_soon([soon])
    assert hit is not None and hit.severity == Severity.LOW


def test_insight_rule_interesting_subdomains() -> None:
    """Interesting subdomain rule ignores benign names and flags sensitive keywords (low)."""
    benign = [
        _f(
            "subdomains",
            {"subdomains": [{"name": "www.example.com"}, {"name": "latest.example.com"}]},
        )
    ]
    assert check_interesting_subdomains(benign) is None

    risky = [
        _f(
            "subdomains",
            {
                "subdomains": [
                    {"name": "dev.example.com"},
                    {"name": "staging-api.example.com"},
                    {"name": "jenkins.example.com"},
                ]
            },
        )
    ]
    hit = check_interesting_subdomains(risky)
    assert hit is not None and hit.severity == Severity.LOW
    assert "dev.example.com" in hit.explanation


def test_insight_rule_missing_security_headers() -> None:
    """Security headers rule passes when HSTS+CSP exist and flags either missing (low)."""
    passing = [_f("security_headers", {"missing": ["Permissions-Policy"]})]
    failing = [_f("security_headers", {"missing": ["Content-Security-Policy"]})]
    assert check_missing_security_headers(passing) is None
    hit = check_missing_security_headers(failing)
    assert hit is not None and hit.severity == Severity.LOW


def test_insight_rule_server_version_exposed() -> None:
    """Server version rule passes without version numbers and flags exposed versions (low)."""
    assert check_server_version_exposed([_f("web_fingerprint", {"server": "cloudflare"})]) is None
    hit = check_server_version_exposed([_f("web_fingerprint", {"server": "nginx/1.24.0"})])
    assert hit is not None and hit.severity == Severity.LOW


def test_insight_rule_security_txt_missing() -> None:
    """security.txt rule passes when present and notes absence (info)."""
    assert check_security_txt_missing([_f("security_txt", {"present": True})]) is None
    hit = check_security_txt_missing([_f("security_txt", {"present": False})])
    assert hit is not None and hit.severity == Severity.INFO


def test_insight_rule_ip_cves() -> None:
    """InternetDB CVE rule passes when vulns is empty and flags CVEs (medium)."""
    assert check_ip_cves([_f("internetdb", {"vulns": []}, module="ip")]) is None
    hit = check_ip_cves([_f("internetdb", {"vulns": ["CVE-2024-0001"]}, module="ip")])
    assert hit is not None and hit.severity == Severity.MEDIUM


def test_insight_rule_image_gps() -> None:
    """Image GPS rule passes without GPS and flags coordinates (medium)."""
    assert check_image_gps([_f("image_metadata", {"gps": None}, module="m")]) is None
    gps_finding = _f(
        "image_metadata",
        {"gps": {"latitude": 37.7749, "longitude": -122.4194}},
        module="m",
    )
    hit = check_image_gps([gps_finding])
    assert hit is not None and hit.severity == Severity.MEDIUM


def test_insight_rule_document_author() -> None:
    """Document author rule passes without author/modifier and notes exposed names (info)."""
    assert check_document_author([_f("pdf_metadata", {"author": None}, module="m")]) is None
    hit = check_document_author([_f("office_metadata", {"last_modified_by": "Carol"}, module="m")])
    assert hit is not None and hit.severity == Severity.INFO
    assert "Carol" in hit.explanation


def test_evaluate_insights_orders_high_to_info() -> None:
    """evaluate_insights sorts notable findings from highest severity to info."""
    findings = [
        _f("security_txt", {"present": False}),
        _f("dmarc", {"present": True, "policy": "none"}),
        _f("spf", {"present": True, "all_mechanism": "+all"}),
        _f("internetdb", {"vulns": ["CVE-2024-1"]}, module="ip"),
    ]
    notable = evaluate_insights(findings)
    assert [n.severity for n in notable] == [
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]


def test_run_investigation_end_to_end_without_saving() -> None:
    """run_investigation combines module execution, normalization, and insights."""
    test_reg = ModuleRegistry()

    @test_reg.register
    class DummyDomain(BaseModule):
        name = "dummy.domain"
        supported_targets = (TargetType.DOMAIN,)

        def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
            return ModuleResult(
                module=self.name,
                findings=[
                    Finding(
                        module=self.name,
                        category="dmarc",
                        title="DMARC missing",
                        data={"present": False},
                    )
                ],
            )

    ctx = _make_ctx()
    try:
        inv = run_investigation(
            Target(type=TargetType.DOMAIN, value="example.com"),
            ctx,
            depth=0,
            target_registry=test_reg,
            save=False,
        )
    finally:
        ctx.http_client.close()

    assert inv.id is None
    assert len(inv.findings) == 1
    assert inv.findings[0].fingerprint is not None
    assert len(inv.notable_findings) == 1
    assert inv.notable_findings[0].rule_id == "dmarc_missing"
