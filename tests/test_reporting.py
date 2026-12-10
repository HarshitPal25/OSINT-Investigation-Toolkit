"""Offline tests for Phase 6 JSON/HTML reporting, XSS escaping, paths, and CLI."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import dns.resolver
import httpx
import pytest
import respx
from typer.testing import CliRunner

from osint_toolkit import __version__
from osint_toolkit.cli import app
from osint_toolkit.models import (
    Entity,
    EntityType,
    Finding,
    Investigation,
    ModuleResult,
    ModuleStatus,
    NotableFinding,
    Relationship,
    Severity,
    Source,
    Target,
    TargetType,
)
from osint_toolkit.reporting import (
    AUTHORIZATION_NOTICE,
    REPORT_SCHEMA_VERSION,
    JsonReport,
    compute_json_report_sha256,
    default_report_path,
    render_html_report,
    render_json_report,
    sanitize_target_for_filename,
)
from osint_toolkit.storage import InvestigationRepository

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


def _fixture_investigation(*, passive_only: bool = False) -> Investigation:
    t0 = datetime(2026, 12, 10, 7, 15, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 10, 7, 15, 5, tzinfo=UTC)
    src_rdap = Source(name="RDAP", url="https://rdap.org/domain/example.com", retrieved_at=t0)
    src_dns = Source(name="DNS", url="dns://_dmarc.example.com", retrieved_at=t0)

    dom_ent = Entity(type=EntityType.DOMAIN, value="example.com", sources=[src_rdap])
    ip_ent = Entity(
        type=EntityType.IP,
        value="1.1.1.1",
        attributes={"version": 4},
        sources=[src_dns],
    )
    sw_ent = Entity(type=EntityType.SOFTWARE, value="nginx", attributes={"version": "1.24.0"})

    findings = [
        Finding(
            module="domain.rdap",
            category="registration",
            title="Registration data",
            data={"registrar": "Example Registrar", "domain_age_days": 500},
            severity=Severity.INFO,
            sources=[src_rdap],
            fingerprint="1" * 64,
        ),
        Finding(
            module="domain.dns",
            category="dmarc",
            title="DMARC missing",
            data={"present": False},
            severity=Severity.MEDIUM,
            sources=[src_dns],
            fingerprint="2" * 64,
        ),
    ]
    notable = [
        NotableFinding(
            rule_id="dmarc_missing",
            title="No DMARC record published",
            explanation="No DMARC record was found at _dmarc.",
            severity=Severity.MEDIUM,
            sources=[src_dns],
        ),
        NotableFinding(
            rule_id="tls_expired",
            title="TLS certificate expired",
            explanation="Certificate expired 2 days ago.",
            severity=Severity.HIGH,
            sources=[src_rdap],
        ),
    ]
    results = [
        ModuleResult(
            module="domain.rdap",
            status=ModuleStatus.OK,
            findings=[findings[0]],
            entities=[dom_ent, sw_ent],
            started_at=t0,
            finished_at=t1,
        ),
        ModuleResult(
            module="domain.dns",
            status=ModuleStatus.PARTIAL,
            findings=[findings[1]],
            entities=[ip_ent],
            errors=["AAAA lookup timed out"],
            started_at=t0,
            finished_at=t1,
        ),
    ]
    return Investigation(
        id=7,
        target=Target(type=TargetType.DOMAIN, value="example.com"),
        flags={"passive_only": passive_only, "depth": 1},
        started_at=t0,
        finished_at=t1,
        results=results,
        findings=findings,
        entities=[dom_ent, ip_ent, sw_ent],
        relationships=[Relationship(source=dom_ent, destination=ip_ent, kind="resolves_to")],
        notable_findings=notable,
    )


# --- JSON report ---


def test_json_report_contains_required_metadata_and_validates_against_models() -> None:
    """JSON report contains schema/tool/run metadata and validates as JsonReport & Investigation."""
    inv = _fixture_investigation(passive_only=True)
    json_text = render_json_report(inv)

    report = JsonReport.model_validate_json(json_text)
    assert report.schema_version == REPORT_SCHEMA_VERSION
    assert report.tool_version == __version__
    assert report.run_metadata["mode"] == "passive-only"
    assert report.summary["modules_run"] == 2
    assert report.summary["total_findings"] == 2
    assert report.summary["notable_by_severity"]["high"] == 1
    assert report.summary["notable_by_severity"]["medium"] == 1
    assert set(report.findings_by_module) == {"domain.rdap", "domain.dns"}
    assert len(report.sources) == 2

    loaded_inv = Investigation.model_validate_json(json_text)
    assert loaded_inv.target == inv.target
    assert len(loaded_inv.findings) == 2
    assert len(loaded_inv.notable_findings) == 2
    assert len(loaded_inv.entities) == 3
    assert len(loaded_inv.relationships) == 1


# --- HTML report & XSS protection ---


def test_html_report_is_self_contained_and_includes_all_sections() -> None:
    """HTML report is offline self-contained with inline/print CSS, sections, and JSON SHA-256."""
    inv = _fixture_investigation(passive_only=False)
    json_text = render_json_report(inv)
    expected_sha = compute_json_report_sha256(json_text)
    html = render_html_report(inv, json_sha256=expected_sha)

    # No external scripts, stylesheets, or images.
    assert "<script" not in html.lower()
    assert "<link " not in html.lower()
    assert "<img " not in html.lower()
    assert "@media print" in html

    # Header, mode, summary, notable sorted high before medium, modules, entities, sources, footer.
    assert "OSINT Report: example.com" in html
    assert f"osint-toolkit {__version__}" in html
    assert "standard" in html
    assert html.index("TLS certificate expired") < html.index("No DMARC record published")
    assert "Module: domain.rdap" in html
    assert "Module: domain.dns" in html
    assert "AAAA lookup timed out" in html
    assert "Entities by Type" in html
    assert "Sources Appendix" in html
    assert AUTHORIZATION_NOTICE in html
    assert expected_sha in html


def test_html_report_escapes_script_tags_and_blocks_javascript_urls() -> None:
    """Untrusted `<script>alert(1)</script>` and `javascript:` URLs are safely neutralized."""
    xss = "<script>alert(1)</script>"
    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
    evil_source = Source(name=xss, url="javascript:alert(1)", retrieved_at=t0)
    inv = Investigation(
        target=Target(type=TargetType.DOMAIN, value="example.com"),
        started_at=t0,
        finished_at=t0,
        results=[
            ModuleResult(
                module="domain.web",
                findings=[
                    Finding(
                        module="domain.web",
                        category="web_fingerprint",
                        title=f"Title {xss}",
                        data={"title": xss, "server": "nginx"},
                        sources=[evil_source],
                    )
                ],
                entities=[Entity(type=EntityType.SOFTWARE, value=xss, sources=[evil_source])],
            )
        ],
        notable_findings=[
            NotableFinding(
                rule_id="xss_test",
                title=xss,
                explanation=f"Observed {xss} in page title",
                severity=Severity.LOW,
                sources=[evil_source],
            )
        ],
    )

    html = render_html_report(inv)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert 'href="javascript:' not in html.lower()


# --- Filename sanitization ---


def test_filename_sanitization_and_default_path() -> None:
    """Target names are sanitized safely for cross-platform report filenames."""
    ts = datetime(2026, 12, 10, 7, 15, 0, tzinfo=UTC)

    domain_path = default_report_path(
        Target(type=TargetType.DOMAIN, value="example.com"),
        "html",
        timestamp=ts,
    )
    assert domain_path == Path("reports/example.com-20261210T071500Z.html")

    ipv6_name = sanitize_target_for_filename(
        Target(type=TargetType.IP, value="2606:4700:4700::1111")
    )
    assert ":" not in ipv6_name
    assert ipv6_name == "2606_4700_4700_1111"

    file_name = sanitize_target_for_filename(
        Target(type=TargetType.FILE, value=r"C:\Users\alice\..\secret report.pdf")
    )
    assert "/" not in file_name and "\\" not in file_name and ".." not in file_name
    assert file_name == "secret_report.pdf"


# --- CLI integration ---


def test_cli_domain_writes_html_and_json_and_report_command_exports_from_db(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`osint domain --html --json` and `osint report <id>` export valid reports."""
    db_file = tmp_path / "reports_test.db"
    monkeypatch.setenv("OSINT_DB_PATH", str(db_file))
    monkeypatch.chdir(tmp_path)

    rdap_domain = json.loads((FIXTURES / "rdap_domain.json").read_text(encoding="utf-8"))
    crt_sh = json.loads((FIXTURES / "crt_sh.json").read_text(encoding="utf-8"))
    wayback = json.loads((FIXTURES / "wayback_cdx.json").read_text(encoding="utf-8"))
    dns_answers = json.loads((FIXTURES / "dns_answers.json").read_text(encoding="utf-8"))

    def fake_resolve(qname: str, rdtype: str, lifetime: float = 10.0) -> list[Any]:
        if qname == "_dmarc.example.com" and rdtype == "TXT":
            return [SimpleNamespace(strings=[v.encode()]) for v in dns_answers["DMARC"]]
        if qname == "example.com":
            vals = dns_answers.get(rdtype, [])
            if not vals:
                raise dns.resolver.NoAnswer()
            if rdtype in {"A", "AAAA"}:
                return [SimpleNamespace(address=ip) for ip in vals]
            if rdtype == "MX":
                return [
                    SimpleNamespace(preference=m["preference"], exchange=m["exchange"])
                    for m in vals
                ]
            if rdtype in {"NS", "CNAME"}:
                return [SimpleNamespace(target=v) for v in vals]
            if rdtype == "TXT":
                return [SimpleNamespace(strings=[v.encode()]) for v in vals]
            if rdtype == "SOA":
                return [SimpleNamespace(**s) for s in vals]
            if rdtype == "CAA":
                return [
                    SimpleNamespace(flags=c["flags"], tag=c["tag"], value=c["value"].encode())
                    for c in vals
                ]
        raise dns.resolver.NoAnswer()

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)

    html_out = tmp_path / "out.html"
    json_out = tmp_path / "out.json"
    with respx.mock(assert_all_called=True) as mock:
        mock.get("https://rdap.org/domain/example.com").mock(
            return_value=httpx.Response(200, json=rdap_domain)
        )
        mock.get("https://crt.sh/?q=%25.example.com&output=json").mock(
            return_value=httpx.Response(200, json=crt_sh)
        )
        mock.get(
            "https://web.archive.org/cdx/search/cdx?url=example.com&output=json&collapse=timestamp:6"
        ).mock(return_value=httpx.Response(200, json=wayback))

        res = runner.invoke(
            app,
            [
                "domain",
                "example.com",
                "--passive-only",
                "--depth",
                "0",
                "--html",
                str(html_out),
                "--json",
                str(json_out),
            ],
        )

    assert res.exit_code == 0
    assert html_out.exists()
    assert json_out.exists()

    json_text = json_out.read_text(encoding="utf-8")
    html_text = html_out.read_text(encoding="utf-8")
    expected_sha = hashlib.sha256(json_text.encode("utf-8")).hexdigest()
    assert expected_sha in html_text
    assert Investigation.model_validate_json(json_text).target.value == "example.com"

    # Export from stored investigation #1 using `osint report`
    explicit_html = tmp_path / "stored.html"
    rep_html = runner.invoke(app, ["report", "1", "--format", "html", "-o", str(explicit_html)])
    assert rep_html.exit_code == 0
    assert explicit_html.exists()

    # Default path `reports/<target>-<UTC timestamp>.json`
    rep_json_default = runner.invoke(app, ["report", "1", "--format", "json"])
    assert rep_json_default.exit_code == 0
    generated_jsons = list((tmp_path / "reports").glob("example.com-*.json"))
    assert len(generated_jsons) == 1
    assert re.match(r"^example\.com-\d{8}T\d{6}Z\.json$", generated_jsons[0].name)

    # Missing ID exits 2
    missing = runner.invoke(app, ["report", "999"])
    assert missing.exit_code == 2


def test_report_round_trip_from_repository_matches_investigation(tmp_path: Path) -> None:
    """Stored Investigation loaded from repository exports cleanly to JSON and HTML."""
    repo = InvestigationRepository(db_path=tmp_path / "db.sqlite")
    saved = repo.save(_fixture_investigation())
    assert saved.id is not None
    loaded = repo.get(saved.id)
    assert loaded is not None

    json_text = render_json_report(loaded)
    assert Investigation.model_validate_json(json_text).id == saved.id
    html = render_html_report(loaded)
    assert "OSINT Report: example.com" in html
