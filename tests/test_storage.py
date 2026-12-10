"""Offline tests for Phase 5 SQLite migrations, repository round-trip, and CLI history/show."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import dns.resolver
import httpx
import pytest
import respx
from typer.testing import CliRunner

from osint_toolkit.cli import app
from osint_toolkit.config import get_settings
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
from osint_toolkit.storage import CURRENT_SCHEMA_VERSION, InvestigationRepository, open_connection
from osint_toolkit.storage.db import get_schema_version

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


def _sample_investigation() -> Investigation:
    t0 = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 10, 12, 0, 3, tzinfo=UTC)
    src_rdap = Source(name="RDAP", url="https://rdap.org/domain/example.com", retrieved_at=t0)
    src_crt = Source(name="crt.sh", url="https://crt.sh/?q=%25.example.com", retrieved_at=t0)

    dom_ent = Entity(type=EntityType.DOMAIN, value="example.com", sources=[src_rdap])
    ip_ent = Entity(
        type=EntityType.IP,
        value="1.1.1.1",
        attributes={"version": 4},
        sources=[src_rdap],
    )
    rel = Relationship(source=dom_ent, destination=ip_ent, kind="resolves_to")
    finding = Finding(
        module="domain.rdap",
        category="registration",
        title="Registration data",
        data={"registrar": "Example Registrar"},
        severity=Severity.INFO,
        sources=[src_rdap],
        fingerprint="a" * 64,
    )
    notable = NotableFinding(
        rule_id="dmarc_missing",
        title="No DMARC record published",
        explanation="No DMARC record was found at _dmarc.",
        severity=Severity.MEDIUM,
        sources=[src_crt],
    )
    mod_res = ModuleResult(
        module="domain.rdap",
        status=ModuleStatus.OK,
        findings=[finding],
        entities=[dom_ent, ip_ent],
        relationships=[rel],
        started_at=t0,
        finished_at=t1,
    )
    return Investigation(
        target=Target(type=TargetType.DOMAIN, value="example.com"),
        flags={"passive_only": True, "depth": 1},
        started_at=t0,
        finished_at=t1,
        results=[mod_res],
        findings=[finding],
        entities=[dom_ent, ip_ent],
        relationships=[rel],
        notable_findings=[notable],
    )


def test_db_migrations_create_tables_and_set_user_version(tmp_path: Path) -> None:
    """open_connection creates schema tables and tracks PRAGMA user_version."""
    db_file = tmp_path / "nested" / "osint.db"
    conn = open_connection(db_file)
    try:
        assert get_schema_version(conn) == CURRENT_SCHEMA_VERSION
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        assert {"investigations", "findings", "entities", "relationships"}.issubset(tables)
    finally:
        conn.close()

    # Re-opening is idempotent.
    conn2 = open_connection(db_file)
    try:
        assert get_schema_version(conn2) == CURRENT_SCHEMA_VERSION
    finally:
        conn2.close()


def test_db_path_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """OSINT_DB_PATH environment variable overrides the SQLite path."""
    custom_db = tmp_path / "custom.db"
    monkeypatch.setenv("OSINT_DB_PATH", str(custom_db))
    assert get_settings().db_path == custom_db


def test_repository_save_and_load_round_trip(tmp_path: Path) -> None:
    """InvestigationRepository.save() and get() preserve the full Investigation model."""
    repo = InvestigationRepository(db_path=tmp_path / "repo.db")
    inv = _sample_investigation()

    saved = repo.save(inv)
    assert saved.id == 1

    loaded = repo.get(1)
    assert loaded == saved
    assert repo.get(999) is None


def test_repository_stores_multiple_runs_for_same_target(tmp_path: Path) -> None:
    """Saving the same target twice creates two investigations listed newest-first."""
    repo = InvestigationRepository(db_path=tmp_path / "multi.db")
    inv1 = repo.save(_sample_investigation())
    inv2 = repo.save(_sample_investigation())

    assert inv1.id == 1
    assert inv2.id == 2

    history_rows = repo.list_history()
    assert [row.id for row in history_rows] == [2, 1]
    assert history_rows[0].finding_count == 1
    assert history_rows[0].notable_count == 1


def test_cli_domain_runs_twice_persists_and_history_show_work(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Running `osint domain` twice stores two runs; `history` and `show` display them."""
    db_file = tmp_path / "cli_history.db"
    monkeypatch.setenv("OSINT_DB_PATH", str(db_file))

    rdap_domain = json.loads((FIXTURES / "rdap_domain.json").read_text(encoding="utf-8"))
    crt_sh = json.loads((FIXTURES / "crt_sh.json").read_text(encoding="utf-8"))
    wayback = json.loads((FIXTURES / "wayback_cdx.json").read_text(encoding="utf-8"))
    dns_answers = json.loads((FIXTURES / "dns_answers.json").read_text(encoding="utf-8"))
    rdap_ip = json.loads((FIXTURES / "rdap_ip.json").read_text(encoding="utf-8"))
    ip_api = json.loads((FIXTURES / "ip_api.json").read_text(encoding="utf-8"))
    internetdb = json.loads((FIXTURES / "internetdb.json").read_text(encoding="utf-8"))

    # Use one public IPv4 A record so pivoting runs cleanly in offline test.
    dns_answers["AAAA"] = []
    dns_answers["A"] = ["1.1.1.1"]

    def fake_resolve(qname: str, rdtype: str, lifetime: float = 10.0) -> list[Any]:
        if qname == "_dmarc.example.com" and rdtype == "TXT":
            return [SimpleNamespace(strings=[v.encode()]) for v in dns_answers["DMARC"]]
        if qname == "example.com":
            vals = dns_answers.get(rdtype, [])
            if not vals:
                raise dns.resolver.NoAnswer()
            if rdtype == "A":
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
        if qname == "1.1.1.1.in-addr.arpa." and rdtype == "PTR":
            return [SimpleNamespace(target="one.one.one.one.")]
        if qname == "1.1.1.1.origin.asn.cymru.com" and rdtype == "TXT":
            return [SimpleNamespace(strings=[b"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"])]
        if qname == "AS13335.asn.cymru.com" and rdtype == "TXT":
            return [
                SimpleNamespace(strings=[b"13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"])
            ]
        raise dns.resolver.NoAnswer()

    monkeypatch.setattr(dns.resolver, "resolve", fake_resolve)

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
        mock.get("https://rdap.org/ip/1.1.1.1").mock(
            return_value=httpx.Response(200, json=rdap_ip)
        )
        mock.get(
            "http://ip-api.com/json/1.1.1.1"
            "?fields=status,message,country,countryCode,regionName,city,isp,org"
        ).mock(return_value=httpx.Response(200, json=ip_api))
        mock.get("https://internetdb.shodan.io/1.1.1.1").mock(
            return_value=httpx.Response(200, json=internetdb)
        )

        run1 = runner.invoke(app, ["domain", "example.com", "--passive-only"])
        run2 = runner.invoke(app, ["domain", "example.com", "--passive-only"])

    assert run1.exit_code == 0
    assert run2.exit_code == 0
    assert "Saved as investigation #1" in run1.stdout
    assert "Saved as investigation #2" in run2.stdout
    assert "Notable Findings" in run1.stdout
    assert "CVE-2024-0001" in run1.stdout

    hist = runner.invoke(app, ["history"])
    assert hist.exit_code == 0
    assert "Investigation History" in hist.stdout
    assert "example.com" in hist.stdout

    conn = sqlite3.connect(str(db_file))
    try:
        count = conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
        assert count == 2
    finally:
        conn.close()

    shown = runner.invoke(app, ["show", "1"])
    assert shown.exit_code == 0
    assert "Investigation #1" in shown.stdout
    assert "Merged Entities" in shown.stdout
    assert "Relationships" in shown.stdout
    assert "resolves_to" in shown.stdout

    missing = runner.invoke(app, ["show", "999"])
    assert missing.exit_code == 2
    assert "not found" in missing.stdout
