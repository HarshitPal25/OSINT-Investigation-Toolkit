"""PDF metadata and external link extraction using PyMuPDF."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pymupdf

_PDF_DATE_RE = re.compile(
    r"^(?:D:)?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?"
    r"(Z|[+-]\d{2}'?\d{2}'?)?$"
)


def parse_pdf_date(raw: str | None) -> str | None:
    """Parse PDF `D:YYYYMMDDHHmmSS...` timestamps into UTC ISO-8601 strings."""
    if not raw or not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None

    match = _PDF_DATE_RE.match(cleaned)
    if not match:
        return cleaned

    year = int(match.group(1))
    month = int(match.group(2) or 1)
    day = int(match.group(3) or 1)
    hour = int(match.group(4) or 0)
    minute = int(match.group(5) or 0)
    second = int(match.group(6) or 0)
    tz_raw = match.group(7)

    tz_info: timezone = UTC
    if tz_raw and tz_raw != "Z":
        digits = tz_raw.replace("'", "")
        sign = 1 if digits[0] == "+" else -1
        tz_hours = int(digits[1:3])
        tz_mins = int(digits[3:5])
        tz_info = timezone(sign * timedelta(hours=tz_hours, minutes=tz_mins))

    try:
        dt = datetime(year, month, day, hour, minute, second, tzinfo=tz_info)
    except ValueError:
        return cleaned
    return dt.astimezone(UTC).isoformat()


def _clean_meta(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def extract_pdf_metadata(path: Path) -> dict[str, Any]:
    """Extract PDF document properties, encryption, embedded file count, and external links."""
    with pymupdf.open(str(path), filetype="pdf") as doc:
        meta = doc.metadata or {}
        is_encrypted = bool(doc.is_encrypted)
        needs_pass = bool(doc.needs_pass)
        page_count = int(doc.page_count)

        embedded_file_count = 0
        external_urls: list[str] = []
        seen_urls: set[str] = set()

        if not needs_pass:
            embedded_file_count = int(doc.embfile_count())
            for page in doc:
                for link in page.get_links():
                    uri = link.get("uri")
                    if isinstance(uri, str):
                        cleaned_uri = uri.strip()
                        if "://" in cleaned_uri and cleaned_uri not in seen_urls:
                            seen_urls.add(cleaned_uri)
                            external_urls.append(cleaned_uri)

        return {
            "title": _clean_meta(meta.get("title")),
            "author": _clean_meta(meta.get("author")),
            "creator": _clean_meta(meta.get("creator")),
            "producer": _clean_meta(meta.get("producer")),
            "creation_date": parse_pdf_date(_clean_meta(meta.get("creationDate"))),
            "modification_date": parse_pdf_date(_clean_meta(meta.get("modDate"))),
            "page_count": page_count,
            "is_encrypted": is_encrypted,
            "requires_password": needs_pass,
            "embedded_file_count": embedded_file_count,
            "external_urls": external_urls,
        }
