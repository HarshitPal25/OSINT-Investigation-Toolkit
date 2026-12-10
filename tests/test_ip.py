"""Offline fixture-based tests for Phase 3 IP intelligence module and CLI."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import dns.exception
import dns.resolver
import httpx
import pytest
import respx
from typer.testing import CliRunner

from osint_toolkit.cli import app
from osint_toolkit.config import Settings
from osint_toolkit.http import HttpClient
from osint_toolkit.models import EntityType, ModuleStatus, Target, TargetType
from osint_toolkit.modules.base import ModuleContext, registry
from osint_toolkit.modules.ip import (
    GEO_APPROXIMATION_NOTE,
    GeoLocationProvider,
    IpModule,
    IpValidationError,
    IpWhoIsProvider,
    normalize_public_ip,
)

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


def _load_fixture_json(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _make_ctx(*, abuseipdb_api_key: str | None = None) -> ModuleContext:
    settings = Settings(_env_file=None, abuseipdb_api_key=abuseipdb_api_key)
    client = HttpClient(
        settings=settings,
        min_interval=0.0,
        sleep_fn=lambda _: None,
    )
    return ModuleContext(
        settings=settings,
        http_client=client,
        passive_only=True,
    )


# --- Validation ---


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (" 1.1.1.1 ", "1.1.1.1"),
        ("2606:4700:4700:0000:0000:0000:0000:1111", "2606:4700:4700::1111"),
    ],
)
def test_normalize_public_ip_accepts_public_addresses(raw: str, expected: str) -> None:
    """Public IPv4 and IPv6 addresses are normalized cleanly."""
    assert normalize_public_ip(raw) == expected


@pytest.mark.parametrize(
    "bad_ip",
    [
        "",
        "   ",
        "not-an-ip",
        "192.168.1.1",
        "10.0.0.5",
        "172.16.0.1",
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "fe80::1",
        "240.0.0.1",
        "224.0.0.1",
        "0.0.0.0",  # noqa: S104
        "::",
        "::ffff:192.168.1.1",
    ],
)
def test_normalize_public_ip_rejects_private_loopback_reserved_and_invalid(bad_ip: str) -> None:
    """Private, loopback, link-local, reserved, and malformed inputs raise IpValidationError."""
    with pytest.raises(IpValidationError):
        normalize_public_ip(bad_ip)


# --- Full IPv4 investigation ---


def test_ip_module_collects_all_ipv4_sources_with_fixtures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IpModule gathers PTR, Cymru ASN, RDAP, Geo, InternetDB, and AbuseIPDB findings."""
    rdap_fixture = _load_fixture_json("rdap_ip.json")
    geo_fixture = _load_fixture_json("ip_api.json")
    idb_fixture = _load_fixture_json("internetdb.json")
    abuse_fixture = _load_fixture_json("abuseipdb.json")

    def fake_resolve(qname: str, rdtype: str, lifetime: float = 10.0) -> list[Any]:
        if qname == "1.1.1.1.in-addr.arpa." and rdtype == "PTR":
            return [SimpleNamespace(target="one.one.one.one.")]
        if qname == "1.1.1.1.origin.asn.cymru.com" and rdtype == "TXT":
            return [SimpleNamespace(strings=[b"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"])]
        if qname == "AS13335.asn.cymru.com" and rdtype == "TXT":
            return [
                SimpleNamespace(strings=[b"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"])
            ]
        raise AssertionError(f"Unexpected DNS query: {qname} {rdtype}")

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)

    ctx = _make_ctx(abuseipdb_api_key="test-abuse-key")
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/ip/1.1.1.1").mock(
            return_value=httpx.Response(200, json=rdap_fixture)
        )
        mock.get(
            "http://ip-api.com/json/1.1.1.1"
            "?fields=status,message,country,countryCode,regionName,city,isp,org"
        ).mock(return_value=httpx.Response(200, json=geo_fixture))
        mock.get("https://internetdb.shodan.io/1.1.1.1").mock(
            return_value=httpx.Response(200, json=idb_fixture)
        )
        abuse_route = mock.get("https://api.abuseipdb.com/api/v2/check").mock(
            return_value=httpx.Response(200, json=abuse_fixture)
        )
        try:
            result = registry.run("ip", Target(type=TargetType.IP, value="1.1.1.1"), ctx)
        finally:
            ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    assert abuse_route.calls[0].request.headers["key"] == "test-abuse-key"

    by_cat = {f.category: f for f in result.findings}
    assert by_cat["ptr"].data["hostnames"] == ["one.one.one.one"]
    assert by_cat["asn"].data["asn_label"] == "AS13335"
    assert by_cat["asn"].data["prefix"] == "1.1.1.0/24"
    assert by_cat["asn"].data["as_name"] == "CLOUDFLARENET, US"
    assert by_cat["rdap"].data["network_name"] == "APNIC-LABS"
    assert by_cat["rdap"].data["cidrs"] == ["1.1.1.0/24"]
    assert by_cat["rdap"].data["abuse_contact"] == "helpdesk@apnic.net"
    assert by_cat["geolocation"].data["city"] == "South Brisbane"
    assert by_cat["geolocation"].data["note"] == GEO_APPROXIMATION_NOTE
    assert by_cat["internetdb"].data["ports"] == [53, 80, 443]
    assert by_cat["internetdb"].data["vulns"] == ["CVE-2024-0001"]
    assert by_cat["reputation"].data["abuse_confidence_score"] == 0
    assert by_cat["reputation"].data["total_reports"] == 2

    rel_kinds = {(r.source.type, r.kind, r.destination.type) for r in result.relationships}
    assert (EntityType.IP, "announced_by", EntityType.ASN) in rel_kinds
    assert (EntityType.IP, "owned_by", EntityType.ORG) in rel_kinds
    assert (EntityType.IP, "located_in", EntityType.LOCATION) in rel_kinds


def test_ip_module_without_abuseipdb_key_skips_reputation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing ABUSEIPDB_API_KEY skips AbuseIPDB with an informational note."""
    rdap_fixture = _load_fixture_json("rdap_ip.json")
    geo_fixture = _load_fixture_json("ip_api.json")

    def fake_resolve(qname: str, rdtype: str, lifetime: float = 10.0) -> list[Any]:
        if rdtype == "PTR":
            raise dns.resolver.NoAnswer()
        if qname.endswith(".origin.asn.cymru.com"):
            return [SimpleNamespace(strings=[b"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"])]
        if qname == "AS13335.asn.cymru.com":
            return [
                SimpleNamespace(strings=[b"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"])
            ]
        raise dns.resolver.NoAnswer()

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)

    ctx = _make_ctx(abuseipdb_api_key=None)
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/ip/1.1.1.1").mock(
            return_value=httpx.Response(200, json=rdap_fixture)
        )
        mock.get(
            "http://ip-api.com/json/1.1.1.1"
            "?fields=status,message,country,countryCode,regionName,city,isp,org"
        ).mock(return_value=httpx.Response(200, json=geo_fixture))
        mock.get("https://internetdb.shodan.io/1.1.1.1").mock(
            return_value=httpx.Response(404, json={"detail": "No information available"})
        )
        try:
            result = IpModule().execute(Target(type=TargetType.IP, value="1.1.1.1"), ctx)
        finally:
            ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    by_cat = {f.category: f for f in result.findings}
    assert by_cat["internetdb"].data["found"] is False
    assert by_cat["reputation"].data["skipped"] is True
    assert "ABUSEIPDB_API_KEY" in by_cat["reputation"].data["reason"]


# --- IPv6 support (skips InternetDB) ---


def test_ip_module_handles_ipv6_and_skips_internetdb(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IPv6 queries origin6.asn.cymru.com and skips Shodan InternetDB."""
    ipv6 = "2606:4700:4700::1111"
    expected_origin6 = (
        "1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2.origin6.asn.cymru.com"
    )
    rdap_v6 = {
        "name": "CLOUDFLARE-V6",
        "handle": "2606:4700::/32",
        "startAddress": "2606:4700::",
        "endAddress": "2606:4700:ffff:ffff:ffff:ffff:ffff:ffff",
        "country": "US",
        "entities": [],
    }
    geo_v6 = _load_fixture_json("ip_api.json")

    def fake_resolve(qname: str, rdtype: str, lifetime: float = 10.0) -> list[Any]:
        if qname.endswith(".ip6.arpa.") and rdtype == "PTR":
            return [SimpleNamespace(target="one.one.one.one.")]
        if qname == expected_origin6 and rdtype == "TXT":
            return [
                SimpleNamespace(
                    strings=[b"13335 | 2606:4700:4700::/48 | US | arin | 2018-03-31"]
                )
            ]
        if qname == "AS13335.asn.cymru.com" and rdtype == "TXT":
            return [
                SimpleNamespace(strings=[b"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"])
            ]
        raise AssertionError(f"Unexpected DNS query: {qname} {rdtype}")

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)

    ctx = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get(f"https://rdap.org/ip/{ipv6}").mock(
            return_value=httpx.Response(200, json=rdap_v6)
        )
        mock.get(
            f"http://ip-api.com/json/{ipv6}"
            "?fields=status,message,country,countryCode,regionName,city,isp,org"
        ).mock(return_value=httpx.Response(200, json=geo_v6))
        try:
            result = IpModule().execute(Target(type=TargetType.IP, value=ipv6), ctx)
        finally:
            ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    by_cat = {f.category: f for f in result.findings}
    assert by_cat["asn"].data["prefix"] == "2606:4700:4700::/48"
    assert by_cat["rdap"].data["cidrs"] == ["2606:4700::/32"]
    assert by_cat["internetdb"].data["skipped"] is True


# --- Swappable geolocation provider ---


def test_geolocation_provider_can_be_swapped(monkeypatch: pytest.MonkeyPatch) -> None:
    """IpWhoIsProvider and custom GeoLocationProvider implementations swap cleanly."""
    ipwho_fixture = _load_fixture_json("ipwho_is.json")
    rdap_fixture = _load_fixture_json("rdap_ip.json")

    monkeypatch.setattr(
        dns.resolver,
        "resolve",
        lambda qname, rdtype, lifetime=10.0: (_ for _ in ()).throw(dns.resolver.NoAnswer()),
    )

    ctx = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/ip/1.1.1.1").mock(
            return_value=httpx.Response(200, json=rdap_fixture)
        )
        mock.get("https://ipwho.is/1.1.1.1").mock(
            return_value=httpx.Response(200, json=ipwho_fixture)
        )
        mock.get("https://internetdb.shodan.io/1.1.1.1").mock(
            return_value=httpx.Response(404)
        )
        try:
            result = IpModule(geo_provider=IpWhoIsProvider()).execute(
                Target(type=TargetType.IP, value="1.1.1.1"),
                ctx,
            )
        finally:
            ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    geo = next(f for f in result.findings if f.category == "geolocation")
    assert geo.data["provider"] == "ipwho.is"
    assert geo.data["city"] == "Brisbane"
    assert geo.data["note"] == GEO_APPROXIMATION_NOTE

    class CustomGeo(GeoLocationProvider):
        name = "custom-geo"

        def build_url(self, ip: str) -> str:
            return f"https://geo.example.test/{ip}"

        def parse_response(self, payload: Any) -> dict[str, Any]:
            return {
                "country": payload["c"],
                "country_code": "US",
                "region": "CA",
                "city": "SF",
                "isp": None,
                "org": None,
            }

    ctx2 = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://geo.example.test/1.1.1.1").mock(
            return_value=httpx.Response(200, json={"c": "United States"})
        )
        try:
            parsed, _ = CustomGeo().lookup("1.1.1.1", ctx2.http_client)
        finally:
            ctx2.http_client.close()
    assert parsed["city"] == "SF"
    assert parsed["note"] == GEO_APPROXIMATION_NOTE


# --- Graceful degradation on timeouts and malformed payloads ---


def test_ip_module_degrades_gracefully_when_sources_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unreachable or malformed sources record errors while reachable sources still succeed."""
    geo_fixture = _load_fixture_json("ip_api.json")

    def failing_dns(qname: str, rdtype: str, lifetime: float = 10.0) -> list[Any]:
        raise dns.exception.Timeout("dns timeout")

    monkeypatch.setattr(dns.resolver, "resolve", failing_dns)

    ctx = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/ip/1.1.1.1").mock(
            side_effect=httpx.ReadTimeout("rdap timed out")
        )
        mock.get(
            "http://ip-api.com/json/1.1.1.1"
            "?fields=status,message,country,countryCode,regionName,city,isp,org"
        ).mock(return_value=httpx.Response(200, json=geo_fixture))
        mock.get("https://internetdb.shodan.io/1.1.1.1").mock(
            return_value=httpx.Response(200, text="not-valid-json")
        )
        try:
            result = IpModule().execute(Target(type=TargetType.IP, value="1.1.1.1"), ctx)
        finally:
            ctx.http_client.close()

    assert result.status == ModuleStatus.PARTIAL
    assert len(result.errors) == 4  # PTR, Cymru, RDAP, InternetDB
    cats = {f.category for f in result.findings}
    assert {"geolocation", "reputation"}.issubset(cats)


def test_ip_module_returns_error_when_all_sources_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When every attempted source fails, status is ERROR."""

    def raise_timeout(qname: str, rdtype: str, lifetime: float = 10.0) -> list[Any]:
        raise dns.exception.Timeout("timeout")

    monkeypatch.setattr(dns.resolver, "resolve", raise_timeout)

    ctx = _make_ctx(abuseipdb_api_key="test-key")
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/ip/1.1.1.1").mock(side_effect=httpx.ReadTimeout("timeout"))
        mock.get(
            "http://ip-api.com/json/1.1.1.1"
            "?fields=status,message,country,countryCode,regionName,city,isp,org"
        ).mock(return_value=httpx.Response(500))
        mock.get("https://internetdb.shodan.io/1.1.1.1").mock(return_value=httpx.Response(503))
        mock.get("https://api.abuseipdb.com/api/v2/check").mock(
            return_value=httpx.Response(200, json={"unexpected": True})
        )
        try:
            result = IpModule().execute(Target(type=TargetType.IP, value="1.1.1.1"), ctx)
        finally:
            ctx.http_client.close()

    assert result.status == ModuleStatus.ERROR
    assert len(result.errors) == 6


# --- CLI integration ---


def test_cli_ip_renders_tables_and_skips_abuseipdb_without_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`osint ip 1.1.1.1` prints all 6 summary tables and exits 0 without AbuseIPDB key."""
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    rdap_fixture = _load_fixture_json("rdap_ip.json")
    geo_fixture = _load_fixture_json("ip_api.json")
    idb_fixture = _load_fixture_json("internetdb.json")

    def fake_resolve(qname: str, rdtype: str, lifetime: float = 10.0) -> list[Any]:
        if rdtype == "PTR":
            return [SimpleNamespace(target="one.one.one.one.")]
        if qname.endswith(".origin.asn.cymru.com"):
            return [SimpleNamespace(strings=[b"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"])]
        if qname == "AS13335.asn.cymru.com":
            return [
                SimpleNamespace(strings=[b"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"])
            ]
        raise dns.resolver.NoAnswer()

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)

    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/ip/1.1.1.1").mock(
            return_value=httpx.Response(200, json=rdap_fixture)
        )
        mock.get(
            "http://ip-api.com/json/1.1.1.1"
            "?fields=status,message,country,countryCode,regionName,city,isp,org"
        ).mock(return_value=httpx.Response(200, json=geo_fixture))
        mock.get("https://internetdb.shodan.io/1.1.1.1").mock(
            return_value=httpx.Response(200, json=idb_fixture)
        )

        result = runner.invoke(app, ["ip", "1.1.1.1"])

    assert result.exit_code == 0
    for heading in (
        "1. Reverse DNS (PTR)",
        "2. ASN & BGP Prefix (Team Cymru)",
        "3. Network Ownership (RDAP)",
        "4. Approximate Geolocation",
        "5. Public Exposure (Shodan InternetDB)",
        "6. Reputation (AbuseIPDB)",
    ):
        assert heading in result.stdout
    assert "approximate: reflects the ISP or registration location" in result.stdout
    assert "ABUSEIPDB_API_KEY is not set" in result.stdout


def test_cli_ip_refuses_private_address_with_exit_code_2() -> None:
    """`osint ip 192.168.1.1` refuses the private IP with a clear explanation."""
    result = runner.invoke(app, ["ip", "192.168.1.1"])
    assert result.exit_code == 2
    assert "Invalid IP address" in result.stdout
    assert "private" in result.stdout.lower()
