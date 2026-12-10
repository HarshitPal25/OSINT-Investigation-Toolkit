"""Shared pytest fixtures isolating local state such as SQLite storage."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_database_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Route tests to a per-test SQLite database unless explicitly overridden."""
    monkeypatch.setenv("OSINT_DB_PATH", str(tmp_path / "test_osint.db"))
