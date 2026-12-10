"""Office document (.docx, .xlsx, .pptx) metadata extraction via zipfile and defusedxml."""

from __future__ import annotations

import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from defusedxml import ElementTree as DefusedET

MAX_XML_BYTES = 2 * 1024 * 1024  # 2 MB cap per XML property file inside archive.


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _normalize_iso_date(raw: str | None) -> str | None:
    if not raw or not raw.strip():
        return None
    text = raw.strip()
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.isoformat()


def _read_zip_xml(zf: zipfile.ZipFile, member: str) -> dict[str, str]:
    info = zf.getinfo(member)
    if info.file_size > MAX_XML_BYTES:
        raise ValueError(f"Archive entry {member!r} exceeds maximum allowed XML size.")

    with zf.open(info, "r") as handle:
        raw = handle.read(MAX_XML_BYTES + 1)
    if len(raw) > MAX_XML_BYTES:
        raise ValueError(f"Archive entry {member!r} exceeded maximum allowed XML size.")

    root = DefusedET.fromstring(raw)
    fields: dict[str, str] = {}
    for child in root:
        name = _local_name(child.tag)
        text = (child.text or "").strip()
        if text:
            fields[name] = text
    return fields


def extract_office_metadata(path: Path) -> dict[str, Any]:
    """Read `docProps/core.xml` and `docProps/app.xml` safely without extracting macros."""
    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())
        core: dict[str, str] = {}
        app: dict[str, str] = {}

        if "docProps/core.xml" in names:
            core = _read_zip_xml(zf, "docProps/core.xml")
        if "docProps/app.xml" in names:
            app = _read_zip_xml(zf, "docProps/app.xml")

    if not core and not app:
        raise ValueError("Office archive does not contain docProps/core.xml or docProps/app.xml.")

    return {
        "creator": core.get("creator"),
        "last_modified_by": core.get("lastModifiedBy"),
        "created": _normalize_iso_date(core.get("created")),
        "modified": _normalize_iso_date(core.get("modified")),
        "revision": core.get("revision"),
        "title": core.get("title"),
        "subject": core.get("subject"),
        "application": app.get("Application"),
        "app_version": app.get("AppVersion"),
        "company": app.get("Company"),
    }
