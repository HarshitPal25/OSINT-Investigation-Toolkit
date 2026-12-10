"""Offline fixture-based tests for Phase 2 domain intelligence modules and CLI."""

from __future__ import annotations

import datetime as dt
import json
import socket
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import dns.exception
import dns.resolver
import httpx
import pytest
import respx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

from osint_toolkit.cli import app
from osint_toolkit.config import Settings
from osint_toolkit.http import HttpClient
from osint_toolkit.models import EntityType, ModuleStatus, Target, TargetType
from osint_toolkit.modules.base import ModuleContext
from osint_toolkit.modules.domain import (
    DomainDnsModule,
    DomainRdapModule,
    DomainSubdomainsModule,
    DomainTlsModule,
    DomainValidationError,
    DomainWaybackModule,
    DomainWebModule,
    normalize_domain,
)
from osint_toolkit.modules.domain import rdap as rdap_mod
from osint_toolkit.modules.domain import tls as tls_mod
from osint_toolkit.modules.domain.web import load_signatures

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


def _load_fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _load_fixture_json(name: str) -> Any:
    return json.loads(_load_fixture_text(name))


def _make_ctx(
    *,
    passive_only: bool = False,
    resolve_subdomains: bool = False,
    allow_private: bool = False,
) -> ModuleContext:
    settings = Settings(_env_file=None)
    client = HttpClient(
        settings=settings,
        min_interval=0.0,
        allow_private=allow_private,
        resolver=lambda host, port: ["93.184.216.34"],
        sleep_fn=lambda _: None,
    )
    return ModuleContext(
        settings=settings,
        http_client=client,
        passive_only=passive_only,
        allow_private=allow_private,
        resolve_subdomains=resolve_subdomains,
    )


def _build_test_cert_der(
    *,
    common_name: str = "example.com",
    sans: list[str] | None = None,
    days_valid: int = 90,
    expired: bool = False,
) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.UTC)
    if expired:
        not_before = now - dt.timedelta(days=100)
        not_after = now - dt.timedelta(days=10)
    else:
        not_before = now - dt.timedelta(days=10)
        not_after = now + dt.timedelta(days=days_valid)

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Org"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Example CA R1"),
        ]
    )

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    san_list = [x509.DNSName(name) for name in (sans or ["example.com", "portal.example.com"])]
    builder = builder.add_extension(x509.SubjectAlternativeName(san_list), critical=False)
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def _mock_dns_resolver_from_fixture(
    fixture_data: dict[str, Any],
) -> Any:
    def fake_resolve(qname: str, rdtype: str, lifetime: float = 10.0) -> list[Any]:
        if qname == "_dmarc.example.com" and rdtype == "TXT":
            vals = fixture_data.get("DMARC", [])
            if not vals:
                raise dns.resolver.NoAnswer()
            return [SimpleNamespace(strings=[v.encode("utf-8")]) for v in vals]

        if qname != "example.com":
            raise dns.resolver.NXDOMAIN()

        items = fixture_data.get(rdtype, [])
        if not items:
            raise dns.resolver.NoAnswer()

        if rdtype in {"A", "AAAA"}:
            return [SimpleNamespace(address=ip) for ip in items]
        if rdtype == "MX":
            return [
                SimpleNamespace(preference=m["preference"], exchange=m["exchange"])
                for m in items
            ]
        if rdtype in {"NS", "CNAME"}:
            return [SimpleNamespace(target=val) for val in items]
        if rdtype == "TXT":
            return [SimpleNamespace(strings=[val.encode("utf-8")]) for val in items]
        if rdtype == "SOA":
            return [SimpleNamespace(**soa) for soa in items]
        if rdtype == "CAA":
            return [
                SimpleNamespace(
                    flags=c["flags"],
                    tag=c["tag"],
                    value=c["value"].encode("utf-8"),
                )
                for c in items
            ]
        raise dns.resolver.NoAnswer()

    return fake_resolve


# --- Sub-step 1: Input handling ---


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Example.COM.", "example.com"),
        ("https://Sub.Example.COM/path/to/page?q=1#frag", "sub.example.com"),
        ("http://user@Example.COM:8443/login", "example.com"),
        ("example.com/only/path", "example.com"),
        ("münchen.de", "xn--mnchen-3ya.de"),
    ],
)
def test_normalize_domain_valid_inputs(raw: str, expected: str) -> None:
    """Valid domains are stripped, lowercased, and converted to punycode."""
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   ",
        "192.168.1.1",
        "2001:db8::1",
        "http://[::1]/",
        "localhost",
        "singlelabel",
        "bad domain.com",
        "-bad.example.com",
        "bad_label.example.com",
        "example..com",
        "123.456",
    ],
)
def test_normalize_domain_rejects_ips_and_invalid_names(bad_input: str) -> None:
    """IP addresses and invalid domain names raise DomainValidationError."""
    with pytest.raises(DomainValidationError):
        normalize_domain(bad_input)


# --- Sub-step 2: Registration (RDAP + WHOIS fallback) ---


def test_rdap_module_parses_fixture_and_omits_redacted_registrant() -> None:
    """DomainRdapModule extracts registration fields, age, and entities from RDAP."""
    fixture = _load_fixture_json("rdap_domain.json")
    ctx = _make_ctx()
    target = Target(type=TargetType.DOMAIN, value="example.com")

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/domain/example.com").mock(
            return_value=httpx.Response(200, json=fixture)
        )
        try:
            result = DomainRdapModule().execute(target, ctx)
        finally:
            ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    data = result.findings[0].data
    assert data["registrar"] == "Example Registrar, Inc."
    assert data["created"] == "1995-08-14T04:00:00+00:00"
    assert data["expires"] == "2027-08-13T04:00:00+00:00"
    assert data["domain_age_days"] > 1000
    assert data["nameservers"] == ["a.iana-servers.net", "b.iana-servers.net"]
    assert data["registrant"] is None
    assert result.findings[0].sources[0].name == "RDAP"
    entity_types = {e.type for e in result.entities}
    assert EntityType.ORG in entity_types
    assert EntityType.HOSTNAME in entity_types


def test_rdap_falls_back_to_whois_on_timeout_and_malformed_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RDAP timeout or malformed JSON falls back to python-whois cleanly."""
    fake_whois = SimpleNamespace(
        registrar="Fallback Registrar LLC",
        creation_date=dt.datetime(2020, 1, 1, 0, 0, 0),
        updated_date=[dt.datetime(2024, 1, 1, 0, 0, 0)],
        expiration_date=dt.datetime(2028, 1, 1, 0, 0, 0),
        status=["clientTransferProhibited"],
        name_servers=["NS1.EXAMPLE.COM", "NS2.EXAMPLE.COM"],
        name="Alice Example",
        org="Example Corp",
        country="US",
    )
    monkeypatch.setattr(rdap_mod.whois, "whois", lambda domain: fake_whois)

    target = Target(type=TargetType.DOMAIN, value="example.com")

    # Timeout case
    ctx = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/domain/example.com").mock(
            side_effect=httpx.ReadTimeout("rdap timed out")
        )
        try:
            timeout_res = DomainRdapModule().execute(target, ctx)
        finally:
            ctx.http_client.close()

    assert timeout_res.status == ModuleStatus.PARTIAL
    assert timeout_res.findings[0].data["registrar"] == "Fallback Registrar LLC"
    assert timeout_res.findings[0].data["registrant"]["org"] == "Example Corp"
    assert timeout_res.findings[0].sources[0].name == "WHOIS"

    # Malformed JSON case
    ctx2 = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/domain/example.com").mock(
            return_value=httpx.Response(200, text="not-json{{{")
        )
        try:
            bad_json_res = DomainRdapModule().execute(target, ctx2)
        finally:
            ctx2.http_client.close()

    assert bad_json_res.status == ModuleStatus.PARTIAL
    assert bad_json_res.findings[0].data["nameservers"] == ["ns1.example.com", "ns2.example.com"]


# --- Sub-step 3: DNS records ---


def test_dns_module_parses_records_spf_and_dmarc(monkeypatch: pytest.MonkeyPatch) -> None:
    """DomainDnsModule parses all DNS record types, SPF, DMARC, and entities."""
    fixture = _load_fixture_json("dns_answers.json")
    monkeypatch.setattr(dns.resolver, "resolve", _mock_dns_resolver_from_fixture(fixture))

    ctx = _make_ctx()
    try:
        result = DomainDnsModule().execute(
            Target(type=TargetType.DOMAIN, value="example.com"),
            ctx,
        )
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    by_cat = {f.category: f for f in result.findings}
    assert by_cat["dns_records"].data["records"]["A"] == ["93.184.216.34"]
    assert by_cat["dns_records"].data["records"]["CAA"][0]["value"] == "letsencrypt.org"
    assert by_cat["spf"].data["present"] is True
    assert by_cat["spf"].data["all_mechanism"] == "~all"
    assert by_cat["spf"].data["includes"] == ["_spf.example.com"]
    assert by_cat["dmarc"].data["present"] is True
    assert by_cat["dmarc"].data["policy"] == "reject"
    assert by_cat["dmarc"].data["subdomain_policy"] == "quarantine"
    assert any(e.type == EntityType.IP and e.value == "93.184.216.34" for e in result.entities)


def test_dns_module_handles_timeout_and_malformed_answers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Timeouts degrade cleanly to PARTIAL/ERROR and malformed answers do not crash."""

    def broken_resolve(qname: str, rdtype: str, lifetime: float = 10.0) -> list[Any]:
        if rdtype == "A":
            return [SimpleNamespace(address="93.184.216.34")]
        if rdtype == "MX":
            return [SimpleNamespace(unexpected_field=True)]  # malformed
        raise dns.exception.Timeout("dns timeout")

    monkeypatch.setattr(dns.resolver, "resolve", broken_resolve)

    ctx = _make_ctx()
    try:
        result = DomainDnsModule().execute(
            Target(type=TargetType.DOMAIN, value="example.com"),
            ctx,
        )
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.PARTIAL
    assert len(result.errors) >= 2
    assert any("MX" in err for err in result.errors)


# --- Sub-step 4: Subdomains (crt.sh) ---


def test_subdomains_dedupes_removes_wildcards_and_tracks_dates() -> None:
    """DomainSubdomainsModule removes wildcards/duplicates and keeps first/last seen."""
    fixture = _load_fixture_json("crt_sh.json")
    url = "https://crt.sh/?q=%25.example.com&output=json"
    ctx = _make_ctx()

    with respx.mock(assert_all_called=True) as mock:
        mock.get(url).mock(return_value=httpx.Response(200, json=fixture))
        try:
            result = DomainSubdomainsModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx,
            )
        finally:
            ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    subs = {item["name"]: item for item in result.findings[0].data["subdomains"]}
    assert list(subs) == ["api.example.com", "dev.example.com", "www.example.com"]
    assert subs["www.example.com"]["first_seen"] == "2024-01-15T10:00:00+00:00"
    assert subs["www.example.com"]["last_seen"] == "2025-06-20T12:30:00+00:00"


def test_subdomains_resolve_caps_at_100(monkeypatch: pytest.MonkeyPatch) -> None:
    """--resolve-subdomains resolves at most 100 discovered subdomains."""
    payload = [
        {
            "name_value": f"sub{i:03d}.example.com",
            "entry_timestamp": "2025-01-01T00:00:00",
        }
        for i in range(105)
    ]
    resolved_queries: list[str] = []

    def fake_resolve(qname: str, rdtype: str, lifetime: float = 10.0) -> list[Any]:
        if rdtype == "A":
            resolved_queries.append(qname)
            return [SimpleNamespace(address="93.184.216.34")]
        raise dns.resolver.NoAnswer()

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)
    ctx = _make_ctx(resolve_subdomains=True)

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://crt.sh/?q=%25.example.com&output=json").mock(
            return_value=httpx.Response(200, json=payload)
        )
        try:
            result = DomainSubdomainsModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx,
            )
        finally:
            ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    assert len(resolved_queries) == 100
    assert result.findings[0].data["count"] == 105


def test_subdomains_timeout_and_malformed_fail_soft() -> None:
    """crt.sh timeouts and malformed JSON fail soft with a warning."""
    url = "https://crt.sh/?q=%25.example.com&output=json"

    ctx_timeout = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get(url).mock(side_effect=httpx.ReadTimeout("crt.sh timeout"))
        try:
            res_timeout = DomainSubdomainsModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx_timeout,
            )
        finally:
            ctx_timeout.http_client.close()

    assert route.call_count == 4  # 1 initial + 3 retries
    assert res_timeout.status == ModuleStatus.ERROR
    assert "crt.sh query failed" in res_timeout.errors[0]

    ctx_bad = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get(url).mock(return_value=httpx.Response(200, json={"unexpected": "dict"}))
        try:
            res_bad = DomainSubdomainsModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx_bad,
            )
        finally:
            ctx_bad.http_client.close()

    assert res_bad.status == ModuleStatus.ERROR
    assert "non-list" in res_bad.errors[0]


# --- Sub-step 5: TLS certificate ---


def test_tls_module_parses_certificate_and_extracts_san_subdomains(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DomainTlsModule parses DER cert metadata, key info, and SAN subdomains."""
    der_bytes = _build_test_cert_der(
        common_name="example.com",
        sans=["example.com", "portal.example.com", "*.wildcard.example.com"],
        days_valid=45,
    )
    monkeypatch.setattr(tls_mod, "fetch_peer_certificate_der", lambda domain, timeout: der_bytes)

    ctx = _make_ctx(passive_only=False)
    try:
        result = DomainTlsModule().execute(
            Target(type=TargetType.DOMAIN, value="example.com"),
            ctx,
        )
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    data = result.findings[0].data
    assert data["subject"]["organization"] == "Example Org"
    assert data["issuer"]["organization"] == "Example CA"
    assert data["key_type"] == "RSA"
    assert data["key_size"] == 2048
    assert data["is_expired"] is False
    assert 43 <= data["days_until_expiry"] <= 45
    assert data["san_subdomains"] == ["portal.example.com"]
    assert any(
        e.type == EntityType.HOSTNAME and e.value == "portal.example.com"
        for e in result.entities
    )
    assert any(e.type == EntityType.ORG and e.value == "Example Org" for e in result.entities)


def test_tls_module_inspects_expired_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    """Expired certificates can still be inspected and report negative days_until_expiry."""
    der_bytes = _build_test_cert_der(expired=True)
    monkeypatch.setattr(tls_mod, "fetch_peer_certificate_der", lambda domain, timeout: der_bytes)

    ctx = _make_ctx(passive_only=False)
    try:
        result = DomainTlsModule().execute(
            Target(type=TargetType.DOMAIN, value="example.com"),
            ctx,
        )
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    data = result.findings[0].data
    assert data["is_expired"] is True
    assert data["days_until_expiry"] < 0


def test_tls_module_handles_timeout_and_malformed_cert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TLS timeouts and corrupted DER bytes return ModuleStatus.ERROR safely."""
    ctx = _make_ctx()
    monkeypatch.setattr(
        tls_mod,
        "fetch_peer_certificate_der",
        lambda domain, timeout: (_ for _ in ()).throw(TimeoutError("connect timed out")),
    )
    try:
        timeout_res = DomainTlsModule().execute(
            Target(type=TargetType.DOMAIN, value="example.com"),
            ctx,
        )
    finally:
        ctx.http_client.close()
    assert timeout_res.status == ModuleStatus.ERROR

    ctx2 = _make_ctx()
    monkeypatch.setattr(tls_mod, "fetch_peer_certificate_der", lambda domain, timeout: b"not-der")
    try:
        bad_res = DomainTlsModule().execute(
            Target(type=TargetType.DOMAIN, value="example.com"),
            ctx2,
        )
    finally:
        ctx2.http_client.close()
    assert bad_res.status == ModuleStatus.ERROR


# --- Sub-step 6: Web fingerprint ---


def test_bundled_signatures_contains_about_30_technologies() -> None:
    """Bundled signatures.json provides ~30 technology definitions."""
    sigs = load_signatures()
    assert len(sigs) >= 30
    names = {item["name"] for item in sigs}
    assert {"nginx", "Apache", "Cloudflare", "WordPress", "React"}.issubset(names)


def test_web_module_fingerprints_technologies_headers_and_auxiliary_files() -> None:
    """DomainWebModule extracts HTML details, security headers, cookies, and tech matches."""
    html = _load_fixture_text("homepage.html")
    ctx = _make_ctx(passive_only=False)

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://example.com/").mock(
            return_value=httpx.Response(
                200,
                headers=[
                    ("Server", "nginx/1.24.0"),
                    ("X-Powered-By", "PHP/8.3.0"),
                    ("CF-Ray", "1234567890-SJC"),
                    ("Strict-Transport-Security", "max-age=31536000"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Set-Cookie", "__cf_bm=abc; Path=/; HttpOnly"),
                    ("Set-Cookie", "wordpress_logged_in_1=xyz; Path=/"),
                ],
                text=html,
            )
        )
        mock.get("https://example.com/robots.txt").mock(
            return_value=httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                text="User-agent: *\nDisallow: /wp-admin/\n",
            )
        )
        mock.get("https://example.com/.well-known/security.txt").mock(
            return_value=httpx.Response(404, text="Not Found")
        )
        try:
            result = DomainWebModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx,
            )
        finally:
            ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    by_cat = {f.category: f for f in result.findings}
    fp = by_cat["web_fingerprint"].data
    assert fp["title"] == "Example Portal — Welcome"
    assert fp["server"] == "nginx/1.24.0"
    assert fp["x_powered_by"] == "PHP/8.3.0"
    assert fp["meta_generator"] == "WordPress 6.5.2"
    assert set(fp["cookies"]) == {"__cf_bm", "wordpress_logged_in_1"}
    tech_names = {t["name"] for t in fp["technologies"]}
    assert {"nginx", "Cloudflare", "WordPress", "React", "Bootstrap", "jQuery", "PHP"}.issubset(
        tech_names
    )
    assert "Content-Security-Policy" in by_cat["security_headers"].data["missing"]
    assert by_cat["robots_txt"].data["present"] is True
    assert by_cat["security_txt"].data["present"] is False
    assert any(e.type == EntityType.SOFTWARE and e.value == "WordPress" for e in result.entities)


def test_web_module_handles_timeout_and_malformed_html() -> None:
    """Homepage timeouts return ERROR and odd HTML parses without crashing."""
    ctx_timeout = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://example.com/").mock(side_effect=httpx.ReadTimeout("web timeout"))
        try:
            timeout_res = DomainWebModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx_timeout,
            )
        finally:
            ctx_timeout.http_client.close()
    assert timeout_res.status == ModuleStatus.ERROR

    ctx_weird = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://example.com/").mock(
            return_value=httpx.Response(200, content=b"<html><title>Unclosed\x00\xff")
        )
        mock.get("https://example.com/robots.txt").mock(return_value=httpx.Response(404))
        mock.get("https://example.com/.well-known/security.txt").mock(
            return_value=httpx.Response(404)
        )
        try:
            weird_res = DomainWebModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx_weird,
            )
        finally:
            ctx_weird.http_client.close()
    assert weird_res.status == ModuleStatus.OK


# --- Sub-step 7: Wayback history ---


def test_wayback_module_parses_cdx_fixture() -> None:
    """DomainWaybackModule extracts first/latest capture and per-year counts."""
    fixture = _load_fixture_json("wayback_cdx.json")
    url = "https://web.archive.org/cdx/search/cdx?url=example.com&output=json&collapse=timestamp:6"
    ctx = _make_ctx()

    with respx.mock(assert_all_called=True) as mock:
        mock.get(url).mock(return_value=httpx.Response(200, json=fixture))
        try:
            result = DomainWaybackModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx,
            )
        finally:
            ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    data = result.findings[0].data
    assert data["total_captures"] == 4
    assert data["first_capture"] == "2020-03-10T12:00:00+00:00"
    assert data["latest_capture"] == "2024-11-20T18:15:30+00:00"
    assert data["captures_per_year"] == {"2020": 2, "2022": 1, "2024": 1}


def test_wayback_module_handles_timeout_and_malformed_response() -> None:
    """Wayback timeout and malformed CDX responses degrade cleanly to ERROR."""
    url = "https://web.archive.org/cdx/search/cdx?url=example.com&output=json&collapse=timestamp:6"

    ctx_timeout = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get(url).mock(side_effect=httpx.ReadTimeout("wayback timeout"))
        try:
            res_timeout = DomainWaybackModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx_timeout,
            )
        finally:
            ctx_timeout.http_client.close()
    assert res_timeout.status == ModuleStatus.ERROR

    ctx_bad = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get(url).mock(return_value=httpx.Response(200, json=[["wrong_col"], ["2024"]]))
        try:
            res_bad = DomainWaybackModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx_bad,
            )
        finally:
            ctx_bad.http_client.close()
    assert res_bad.status == ModuleStatus.ERROR


# --- CLI integration & --passive-only guarantees ---


def test_cli_domain_prints_rich_tables_and_passive_only_blocks_direct_contact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """--passive-only makes zero requests to the target web server and zero connections to 443."""
    rdap_fixture = _load_fixture_json("rdap_domain.json")
    crt_fixture = _load_fixture_json("crt_sh.json")
    wayback_fixture = _load_fixture_json("wayback_cdx.json")
    dns_fixture = _load_fixture_json("dns_answers.json")

    monkeypatch.setattr(dns.resolver, "resolve", _mock_dns_resolver_from_fixture(dns_fixture))

    def forbid_socket(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Port 443 connection must not be opened when --passive-only is set")

    monkeypatch.setattr(socket, "create_connection", forbid_socket)
    monkeypatch.setattr(
        tls_mod,
        "fetch_peer_certificate_der",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("TLS fetch must not run under --passive-only")
        ),
    )

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/domain/example.com").mock(
            return_value=httpx.Response(200, json=rdap_fixture)
        )
        mock.get("https://crt.sh/?q=%25.example.com&output=json").mock(
            return_value=httpx.Response(200, json=crt_fixture)
        )
        mock.get(
            "https://web.archive.org/cdx/search/cdx?url=example.com&output=json&collapse=timestamp:6"
        ).mock(return_value=httpx.Response(200, json=wayback_fixture))

        result = runner.invoke(
            app,
            ["domain", "https://Example.COM/login", "--passive-only", "--depth", "0"],
        )

    assert result.exit_code == 0
    for heading in (
        "1. Registration (RDAP / WHOIS)",
        "2. DNS Records",
        "3. Subdomains (crt.sh & TLS SANs)",
        "4. TLS Certificate",
        "5. Web Fingerprint",
        "6. Wayback Machine History",
    ):
        assert heading in result.stdout
    assert "Skipped (--passive-only)" in result.stdout


def test_cli_domain_full_run_with_all_substeps(monkeypatch: pytest.MonkeyPatch) -> None:
    """Standard `osint domain` runs all 6 sub-steps and exits 0."""
    rdap_fixture = _load_fixture_json("rdap_domain.json")
    crt_fixture = _load_fixture_json("crt_sh.json")
    wayback_fixture = _load_fixture_json("wayback_cdx.json")
    dns_fixture = _load_fixture_json("dns_answers.json")
    html_fixture = _load_fixture_text("homepage.html")
    der_bytes = _build_test_cert_der()

    monkeypatch.setattr(dns.resolver, "resolve", _mock_dns_resolver_from_fixture(dns_fixture))
    monkeypatch.setattr(tls_mod, "fetch_peer_certificate_der", lambda d, timeout: der_bytes)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/domain/example.com").mock(
            return_value=httpx.Response(200, json=rdap_fixture)
        )
        mock.get("https://crt.sh/?q=%25.example.com&output=json").mock(
            return_value=httpx.Response(200, json=crt_fixture)
        )
        mock.get("https://example.com/").mock(
            return_value=httpx.Response(
                200,
                headers={"Server": "nginx/1.24.0"},
                text=html_fixture,
            )
        )
        mock.get("https://example.com/robots.txt").mock(return_value=httpx.Response(404))
        mock.get("https://example.com/.well-known/security.txt").mock(
            return_value=httpx.Response(404)
        )
        mock.get(
            "https://web.archive.org/cdx/search/cdx?url=example.com&output=json&collapse=timestamp:6"
        ).mock(return_value=httpx.Response(200, json=wayback_fixture))

        result = runner.invoke(app, ["domain", "example.com", "--depth", "0"])

    assert result.exit_code == 0
    assert "Example Registrar, Inc." in result.stdout
    assert "portal.example.com" in result.stdout
    assert "WordPress" in result.stdout


def test_cli_domain_rejects_ip_with_exit_code_2() -> None:
    """Passing an IP address to `osint domain` exits with code 2 and a clear error."""
    result = runner.invoke(app, ["domain", "192.168.1.1"])
    assert result.exit_code == 2
    assert "Invalid domain" in result.stdout
