"""Domain input normalization, punycode conversion, and validation."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class DomainValidationError(ValueError):
    """Raised when a user-supplied domain target is invalid or an IP address."""


def _extract_host(raw: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        raise DomainValidationError("Domain name cannot be empty.")

    if any(ch.isspace() for ch in cleaned):
        raise DomainValidationError(f"Invalid domain name {raw!r}: whitespace is not allowed.")

    # Reject bare IP literals (including IPv6 with colons) before treating ':' as a port.
    stripped_brackets = cleaned.strip("[]")
    try:
        ipaddress.ip_address(stripped_brackets)
    except ValueError:
        pass
    else:
        raise DomainValidationError(
            f"Expected a domain name, got an IP address: {raw!r}."
        )

    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        host = parsed.hostname
    else:
        # Strip any path/query/fragment/port when the user omits a scheme.
        parsed = urlsplit(f"//{cleaned}")
        host = parsed.hostname

    if not host:
        raise DomainValidationError(f"Invalid domain name {raw!r}: could not extract host.")

    return host.strip().rstrip(".").lower()


def normalize_domain(raw: str) -> str:
    """Normalize a domain (strip scheme/path, lowercase, punycode) or raise."""
    host = _extract_host(raw)
    if not host:
        raise DomainValidationError(f"Invalid domain name {raw!r}: host is empty.")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise DomainValidationError(
            f"Expected a domain name, got an IP address: {raw!r}."
        )

    if ".." in host:
        raise DomainValidationError(f"Invalid domain name {raw!r}: empty DNS label.")

    try:
        ascii_domain = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise DomainValidationError(f"Invalid internationalized domain {raw!r}: {exc}") from exc

    if not ascii_domain or len(ascii_domain) > 253:
        raise DomainValidationError(f"Invalid domain name {raw!r}: invalid length.")

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise DomainValidationError(
            f"Invalid domain name {raw!r}: must include a top-level domain (e.g. example.com)."
        )

    for label in labels:
        if not _LABEL_RE.match(label):
            raise DomainValidationError(
                f"Invalid domain name {raw!r}: bad label {label!r}."
            )

    if labels[-1].isdigit():
        raise DomainValidationError(
            f"Invalid domain name {raw!r}: top-level label cannot be numeric."
        )

    return ascii_domain
