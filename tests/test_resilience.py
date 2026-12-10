"""Offline resilience tests: timeout, HTTP 429, HTTP 500, malformed JSON, and edge parsers."""

from __future__ import annotations

import datetime as dt
import zipfile
from pathlib import Path
from typing import Any

import dns.resolver
import httpx
import pytest
import respx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
from PIL import ExifTags, Image, TiffImagePlugin

from osint_toolkit.config import Settings
from osint_toolkit.http import HttpClient
from osint_toolkit.models import ModuleStatus, Target, TargetType
from osint_toolkit.modules.base import ModuleContext
from osint_toolkit.modules.domain import (
    DomainRdapModule,
    DomainSubdomainsModule,
    DomainTlsModule,
    DomainWaybackModule,
    DomainWebModule,
)
from osint_toolkit.modules.domain import rdap as rdap_mod
from osint_toolkit.modules.domain import tls as tls_mod
from osint_toolkit.modules.ip import IpModule, IpWhoIsProvider
from osint_toolkit.modules.metadata import MetadataModule


def _make_ctx(*, abuseipdb_api_key: str | None = None) -> ModuleContext:
    settings = Settings(_env_file=None, abuseipdb_api_key=abuseipdb_api_key)
    client = HttpClient(
        settings=settings,
        min_interval=0.0,
        resolver=lambda host, port: ["93.184.216.34"],
        sleep_fn=lambda _: None,
    )
    return ModuleContext(settings=settings, http_client=client, passive_only=False)


# --- Parametrized HTTP 429, HTTP 500, Timeout, Malformed JSON across HTTP modules ---


@pytest.mark.parametrize(
    "response_effect",
    [
        httpx.ReadTimeout("timed out"),
        httpx.Response(429, headers={"Retry-After": "0"}),
        httpx.Response(500, text="internal server error"),
        httpx.Response(200, text="not-valid-json{{{", headers={"Content-Type": "application/json"}),
    ],
)
def test_domain_rdap_handles_timeout_429_500_and_malformed_json(
    monkeypatch: pytest.MonkeyPatch,
    response_effect: Any,
) -> None:
    """DomainRdapModule handles timeout, 429, 500, and malformed JSON when WHOIS also fails."""
    monkeypatch.setattr(
        rdap_mod.whois,
        "whois",
        lambda domain: (_ for _ in ()).throw(RuntimeError("whois unavailable")),
    )
    ctx = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get("https://rdap.org/domain/example.com")
        if isinstance(response_effect, Exception):
            route.mock(side_effect=response_effect)
        else:
            route.mock(return_value=response_effect)
        try:
            res = DomainRdapModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx,
            )
        finally:
            ctx.http_client.close()

    assert res.status == ModuleStatus.ERROR
    assert len(res.errors) == 2


@pytest.mark.parametrize(
    "response_effect",
    [
        httpx.ReadTimeout("timed out"),
        httpx.Response(429),
        httpx.Response(500),
        httpx.Response(200, text="{malformed json"),
    ],
)
def test_domain_subdomains_handles_timeout_429_500_and_malformed_json(
    response_effect: Any,
) -> None:
    """DomainSubdomainsModule fails soft on timeout, 429, 500, and malformed JSON."""
    ctx = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get("https://crt.sh/?q=%25.example.com&output=json")
        if isinstance(response_effect, Exception):
            route.mock(side_effect=response_effect)
        else:
            route.mock(return_value=response_effect)
        try:
            res = DomainSubdomainsModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx,
            )
        finally:
            ctx.http_client.close()

    assert res.status == ModuleStatus.ERROR
    assert "crt.sh query failed" in res.errors[0]


@pytest.mark.parametrize(
    "response_effect",
    [
        httpx.ReadTimeout("timed out"),
        httpx.Response(429),
        httpx.Response(500),
    ],
)
def test_domain_web_handles_timeout_429_and_500(response_effect: Any) -> None:
    """DomainWebModule isolates timeout, 429, and 500 errors cleanly."""
    ctx = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get("https://example.com/")
        if isinstance(response_effect, Exception):
            route.mock(side_effect=response_effect)
        else:
            route.mock(return_value=response_effect)
        try:
            res = DomainWebModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx,
            )
        finally:
            ctx.http_client.close()

    assert res.status == ModuleStatus.ERROR
    assert "Homepage fetch failed" in res.errors[0]


def test_domain_web_degrades_to_partial_when_auxiliary_files_fail() -> None:
    """robots.txt and security.txt 500/timeout degrade DomainWebModule to PARTIAL."""
    ctx = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://example.com/").mock(
            return_value=httpx.Response(200, text="<html><title>OK</title></html>")
        )
        mock.get("https://example.com/robots.txt").mock(return_value=httpx.Response(500))
        mock.get("https://example.com/.well-known/security.txt").mock(
            side_effect=httpx.ReadTimeout("timeout")
        )
        try:
            res = DomainWebModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx,
            )
        finally:
            ctx.http_client.close()

    assert res.status == ModuleStatus.PARTIAL
    assert len(res.errors) == 2


@pytest.mark.parametrize(
    "response_effect",
    [
        httpx.ReadTimeout("timed out"),
        httpx.Response(429),
        httpx.Response(500),
        httpx.Response(200, text="{malformed json"),
        httpx.Response(200, json={"unexpected": "dict"}),
    ],
)
def test_domain_wayback_handles_timeout_429_500_and_malformed_json(
    response_effect: Any,
) -> None:
    """DomainWaybackModule degrades cleanly on timeout, 429, 500, and malformed JSON."""
    ctx = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        route = mock.get(
            "https://web.archive.org/cdx/search/cdx?url=example.com&output=json&collapse=timestamp:6"
        )
        if isinstance(response_effect, Exception):
            route.mock(side_effect=response_effect)
        else:
            route.mock(return_value=response_effect)
        try:
            res = DomainWaybackModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx,
            )
        finally:
            ctx.http_client.close()

    assert res.status == ModuleStatus.ERROR
    assert "Wayback lookup failed" in res.errors[0]


def test_domain_wayback_handles_empty_and_short_timestamps() -> None:
    """Wayback handles empty [] and 8-digit/4-digit CDX timestamps cleanly."""
    url = "https://web.archive.org/cdx/search/cdx?url=example.com&output=json&collapse=timestamp:6"
    ctx = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get(url).mock(return_value=httpx.Response(200, json=[]))
        empty_res = DomainWaybackModule().execute(
            Target(type=TargetType.DOMAIN, value="example.com"),
            ctx,
        )
    assert empty_res.status == ModuleStatus.OK
    assert empty_res.findings[0].data["total_captures"] == 0

    with respx.mock(assert_all_called=True) as mock:
        mock.get(url).mock(
            return_value=httpx.Response(
                200,
                json=[
                    ["urlkey", "timestamp"],
                    ["a", "20210501"],
                    ["b", "2023"],
                    ["c", "bad-ts"],
                ],
            )
        )
        try:
            short_res = DomainWaybackModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx,
            )
        finally:
            ctx.http_client.close()
    assert short_res.status == ModuleStatus.OK
    assert short_res.findings[0].data["total_captures"] == 2
    assert short_res.findings[0].data["captures_per_year"] == {"2021": 1, "2023": 1}


@pytest.mark.parametrize("status_or_exc", [httpx.ReadTimeout("timeout"), 429, 500, "malformed"])
def test_ip_module_handles_timeout_429_500_and_malformed_json_across_all_http_sources(
    monkeypatch: pytest.MonkeyPatch,
    status_or_exc: Any,
) -> None:
    """IpModule isolates timeout, 429, 500, and malformed JSON across all HTTP APIs."""
    monkeypatch.setattr(
        dns.resolver,
        "resolve",
        lambda qname, rdtype, lifetime=10.0: (_ for _ in ()).throw(dns.resolver.NoAnswer()),
    )

    def _mock_resp() -> httpx.Response:
        if status_or_exc == "malformed":
            return httpx.Response(200, text="not-json{{{")
        return httpx.Response(int(status_or_exc))

    ctx = _make_ctx(abuseipdb_api_key="test-key")
    with respx.mock(assert_all_called=True) as mock:
        for route in (
            mock.get("https://rdap.org/ip/1.1.1.1"),
            mock.get(
                "http://ip-api.com/json/1.1.1.1"
                "?fields=status,message,country,countryCode,regionName,city,isp,org"
            ),
            mock.get("https://internetdb.shodan.io/1.1.1.1"),
            mock.get("https://api.abuseipdb.com/api/v2/check"),
        ):
            if isinstance(status_or_exc, Exception):
                route.mock(side_effect=status_or_exc)
            else:
                route.mock(return_value=_mock_resp())
        try:
            res = IpModule().execute(Target(type=TargetType.IP, value="1.1.1.1"), ctx)
        finally:
            ctx.http_client.close()

    assert res.status == ModuleStatus.PARTIAL  # PTR & Cymru returned NoAnswer cleanly
    assert len(res.errors) == 4


def test_ip_module_ipwho_is_handles_malformed_and_failure_payloads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IpWhoIsProvider rejects non-object JSON and success=false payloads cleanly."""
    monkeypatch.setattr(
        dns.resolver,
        "resolve",
        lambda qname, rdtype, lifetime=10.0: (_ for _ in ()).throw(dns.resolver.NoAnswer()),
    )
    ctx = _make_ctx()
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/ip/1.1.1.1").mock(return_value=httpx.Response(404))
        mock.get("https://ipwho.is/1.1.1.1").mock(
            return_value=httpx.Response(200, json={"success": False, "message": "reserved"})
        )
        mock.get("https://internetdb.shodan.io/1.1.1.1").mock(return_value=httpx.Response(404))
        try:
            res = IpModule(geo_provider=IpWhoIsProvider()).execute(
                Target(type=TargetType.IP, value="1.1.1.1"),
                ctx,
            )
        finally:
            ctx.http_client.close()

    assert res.status == ModuleStatus.PARTIAL
    assert any("ipwho.is" in err for err in res.errors)


# --- Additional TLS and Metadata edge cases ---


def test_tls_parses_ec_and_ed25519_certs_without_san(monkeypatch: pytest.MonkeyPatch) -> None:
    """DomainTlsModule extracts key metadata for EC and Ed25519 certs lacking SANs."""
    now = dt.datetime.now(dt.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])

    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ec_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=20))
        .sign(ec_key, hashes.SHA256())
    )

    ed_key = ed25519.Ed25519PrivateKey.generate()
    ed_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ed_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=20))
        .sign(ed_key, None)
    )

    for cert_bytes, expected_key in (
        (ec_cert.public_bytes(serialization.Encoding.DER), "EC (secp256r1)"),
        (ed_cert.public_bytes(serialization.Encoding.DER), "Ed25519"),
    ):
        monkeypatch.setattr(
            tls_mod,
            "fetch_peer_certificate_der",
            lambda domain, timeout, b=cert_bytes: b,
        )
        ctx = _make_ctx()
        try:
            res = DomainTlsModule().execute(
                Target(type=TargetType.DOMAIN, value="example.com"),
                ctx,
            )
        finally:
            ctx.http_client.close()
        assert res.status == ModuleStatus.OK
        assert res.findings[0].data["key_type"] == expected_key
        assert res.findings[0].data["san"] == []


@pytest.mark.parametrize(
    ("ext", "inner_dir", "expected_type"),
    [
        ("xlsx", "xl/workbook.xml", "xlsx"),
        ("pptx", "ppt/presentation.xml", "pptx"),
    ],
)
def test_metadata_extracts_xlsx_and_pptx_office_files(
    tmp_path: Path,
    ext: str,
    inner_dir: str,
    expected_type: str,
) -> None:
    """MetadataModule detects and parses .xlsx and .pptx OOXML archives."""
    office_file = tmp_path / f"sample.{ext}"
    with zipfile.ZipFile(office_file, "w") as zf:
        zf.writestr(inner_dir, "<root/>")
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0"?>'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/'
            'package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<dc:creator>Analyst</dc:creator>"
            "<cp:lastModifiedBy>Editor</cp:lastModifiedBy>"
            "</cp:coreProperties>",
        )
        zf.writestr(
            "docProps/app.xml",
            '<?xml version="1.0"?>'
            '<Properties xmlns="http://schemas.openxmlformats.org/'
            'officeDocument/2006/extended-properties">'
            "<Application>LibreOffice Calc</Application>"
            "<Company>Example Corp</Company>"
            "</Properties>",
        )

    ctx = _make_ctx()
    try:
        res = MetadataModule().execute(Target(type=TargetType.FILE, value=str(office_file)), ctx)
    finally:
        ctx.http_client.close()

    assert res.status == ModuleStatus.OK
    cats = {f.category: f for f in res.findings}
    assert cats["file_info"].data["detected_type"] == expected_type
    assert cats["office_metadata"].data["last_modified_by"] == "Editor"
    assert cats["office_metadata"].data["company"] == "Example Corp"


def test_metadata_handles_corrupt_gps_rational_in_tiff(tmp_path: Path) -> None:
    """A zero-denominator GPS rational in TIFF EXIF produces metadata_error, not a crash."""
    tiff_path = tmp_path / "bad_gps.tif"
    img = Image.new("RGB", (16, 16), color=(10, 20, 30))
    exif = Image.Exif()
    gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
    gps_ifd[ExifTags.GPS.GPSLatitudeRef] = "N"
    gps_ifd[ExifTags.GPS.GPSLatitude] = (
        TiffImagePlugin.IFDRational(10, 1),
        TiffImagePlugin.IFDRational(0, 1),
        TiffImagePlugin.IFDRational(0, 1),
    )
    gps_ifd[ExifTags.GPS.GPSLongitudeRef] = "E"
    gps_ifd[ExifTags.GPS.GPSLongitude] = (
        TiffImagePlugin.IFDRational(200, 1),  # out of range (-180..180)
        TiffImagePlugin.IFDRational(0, 1),
        TiffImagePlugin.IFDRational(0, 1),
    )
    img.save(tiff_path, format="TIFF", exif=exif.tobytes())

    ctx = _make_ctx()
    try:
        res = MetadataModule().execute(Target(type=TargetType.FILE, value=str(tiff_path)), ctx)
    finally:
        ctx.http_client.close()

    assert res.status == ModuleStatus.PARTIAL
    cats = {f.category: f for f in res.findings}
    assert cats["file_info"].data["detected_type"] == "tiff"
    assert "metadata_error" in cats
