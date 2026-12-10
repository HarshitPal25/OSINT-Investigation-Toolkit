"""Tests for application configuration and .env loading."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from osint_toolkit.config import Settings, get_settings


def test_settings_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """Default configuration provides safe timeout, User-Agent, and no API key."""
    for var in ("ABUSEIPDB_API_KEY", "USER_AGENT", "HTTP_TIMEOUT"):
        monkeypatch.delenv(var, raising=False)

    settings = Settings(_env_file=None)
    assert settings.abuseipdb_api_key is None
    assert "osint-toolkit" in settings.user_agent
    assert "https://" in settings.user_agent
    assert settings.http_timeout == 10.0


def test_settings_reads_env_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings loads values from an explicit .env file."""
    for var in ("ABUSEIPDB_API_KEY", "USER_AGENT", "HTTP_TIMEOUT"):
        monkeypatch.delenv(var, raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text(
        "ABUSEIPDB_API_KEY=test-secret-key\n"
        "USER_AGENT=custom-agent/1.0 (+https://example.test)\n"
        "HTTP_TIMEOUT=25\n",
        encoding="utf-8",
    )

    settings = Settings(_env_file=env_file)
    assert settings.abuseipdb_api_key == "test-secret-key"
    assert settings.user_agent == "custom-agent/1.0 (+https://example.test)"
    assert settings.http_timeout == 25.0


def test_blank_api_key_normalizes_to_none(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty ABUSEIPDB_API_KEY in .env behaves as unset (None)."""
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("ABUSEIPDB_API_KEY=   \n", encoding="utf-8")

    settings = Settings(_env_file=env_file)
    assert settings.abuseipdb_api_key is None


def test_invalid_timeout_raises_validation_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Non-positive HTTP_TIMEOUT is rejected by validation."""
    monkeypatch.setenv("HTTP_TIMEOUT", "0")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_get_settings_reads_process_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """get_settings() reflects environment variables."""
    monkeypatch.setenv("HTTP_TIMEOUT", "15")
    settings = get_settings()
    assert settings.http_timeout == 15.0
