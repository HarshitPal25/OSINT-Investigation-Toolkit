"""Application configuration loaded from environment variables and .env."""

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from osint_toolkit import __version__

DEFAULT_USER_AGENT = f"osint-toolkit/{__version__} (+https://github.com/Harshit/osint-toolkit)"


class Settings(BaseSettings):
    """Runtime settings for the OSINT toolkit."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    abuseipdb_api_key: str | None = Field(
        default=None,
        description="Optional AbuseIPDB API key for IP reputation checks.",
    )
    user_agent: str = Field(
        default=DEFAULT_USER_AGENT,
        min_length=1,
        description="User-Agent header sent on outbound HTTP requests.",
    )
    http_timeout: float = Field(
        default=10.0,
        gt=0,
        description="Default timeout in seconds for outbound HTTP requests.",
    )

    @field_validator("abuseipdb_api_key", mode="before")
    @classmethod
    def _empty_key_to_none(cls, value: str | None) -> str | None:
        if isinstance(value, str) and not value.strip():
            return None
        return value


def get_settings() -> Settings:
    """Return a freshly loaded Settings instance."""
    return Settings()
