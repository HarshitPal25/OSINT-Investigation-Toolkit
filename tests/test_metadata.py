"""Offline tests for Phase 4 metadata intelligence module and CLI."""

from __future__ import annotations

import hashlib
import os
import shutil
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pymupdf
import pytest
from PIL import Image, PngImagePlugin
from typer.testing import CliRunner

from osint_toolkit.cli import app
from osint_toolkit.config import Settings
from osint_toolkit.http import HttpClient
from osint_toolkit.models import EntityType, ModuleStatus, Target, TargetType
from osint_toolkit.modules.base import ModuleContext, registry
from osint_toolkit.modules.metadata import (
    MAX_FILE_SIZE_BYTES,
    FileValidationError,
    MetadataModule,
    validate_file_path,
)
from osint_toolkit.modules.metadata.pdf import parse_pdf_date

FIXTURES = Path(__file__).parent / "fixtures"
runner = CliRunner()


def _make_ctx() -> ModuleContext:
    settings = Settings(_env_file=None)
    return ModuleContext(
        settings=settings,
        http_client=HttpClient(settings=settings),
        passive_only=True,
    )


# --- Image (JPEG with EXIF + GPS, plus PNG) ---


def test_jpeg_fixture_extracts_exact_exif_gps_and_hashes() -> None:
    """sample_exif_gps.jpg yields exact hashes, EXIF fields, GPS decimal degrees, and OSM URL."""
    sample = FIXTURES / "sample_exif_gps.jpg"
    raw_bytes = sample.read_bytes()
    ctx = _make_ctx()
    try:
        result = registry.run("metadata", Target(type=TargetType.FILE, value=str(sample)), ctx)
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    cats = {f.category: f for f in result.findings}

    file_info = cats["file_info"].data
    assert file_info["detected_type"] == "jpeg"
    assert file_info["extension_mismatch"] is False
    assert file_info["md5"] == hashlib.md5(raw_bytes, usedforsecurity=False).hexdigest()
    assert file_info["sha1"] == hashlib.sha1(raw_bytes, usedforsecurity=False).hexdigest()
    assert file_info["sha256"] == hashlib.sha256(raw_bytes).hexdigest()

    img = cats["image_metadata"].data
    assert img["width"] == 64
    assert img["height"] == 48
    assert img["camera_make"] == "Canon"
    assert img["camera_model"] == "Canon EOS R5"
    assert img["lens"] == "RF 24-70mm F2.8 L"
    assert img["software"] == "Adobe Lightroom Classic 13.1"
    assert img["capture_time"] == "2025:06:15 14:30:45"
    assert img["orientation"] == "Rotate 90 CW"
    assert img["gps"]["latitude"] == pytest.approx(37.7749, abs=1e-5)
    assert img["gps"]["longitude"] == pytest.approx(-122.4194, abs=1e-5)
    assert img["gps"]["altitude"] == pytest.approx(15.0)
    assert img["gps"]["openstreetmap_url"].startswith(
        "https://www.openstreetmap.org/?mlat=37.774900&mlon=-122.419400"
    )

    entities_by_type = {(e.type, e.value) for e in result.entities}
    assert (EntityType.DEVICE, "Canon EOS R5") in entities_by_type
    assert (EntityType.SOFTWARE, "Adobe Lightroom Classic 13.1") in entities_by_type
    assert (EntityType.LOCATION, "37.774900, -122.419400") in entities_by_type


def test_png_text_metadata_extraction(tmp_path: Path) -> None:
    """PNG text metadata (Software, Author) is extracted alongside dimensions."""
    png_path = tmp_path / "sample.png"
    meta = PngImagePlugin.PngInfo()
    meta.add_text("Software", "GIMP 2.10")
    meta.add_text("Author", "PNG Creator")
    Image.new("RGB", (32, 16), color=(0, 200, 100)).save(png_path, format="PNG", pnginfo=meta)

    ctx = _make_ctx()
    try:
        result = MetadataModule().execute(Target(type=TargetType.FILE, value=str(png_path)), ctx)
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    cats = {f.category: f for f in result.findings}
    assert cats["file_info"].data["detected_type"] == "png"
    assert cats["image_metadata"].data["software"] == "GIMP 2.10"
    assert cats["image_metadata"].data["artist"] == "PNG Creator"


# --- PDF ---


def test_pdf_fixture_extracts_exact_metadata_and_links() -> None:
    """sample_doc.pdf yields title, author, creator, producer, UTC dates, embfiles, and URLs."""
    sample = FIXTURES / "sample_doc.pdf"
    ctx = _make_ctx()
    try:
        result = MetadataModule().execute(Target(type=TargetType.FILE, value=str(sample)), ctx)
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    cats = {f.category: f for f in result.findings}
    assert cats["file_info"].data["detected_type"] == "pdf"

    pdf = cats["pdf_metadata"].data
    assert pdf["title"] == "OSINT Investigation Report"
    assert pdf["author"] == "Alice Researcher"
    assert pdf["creator"] == "LibreOffice Writer 24.2"
    assert pdf["producer"] == "PyMuPDF Generator"
    assert pdf["creation_date"] == "2025-04-01T08:15:30+00:00"
    assert pdf["modification_date"] == "2025-04-02T08:00:00+00:00"
    assert pdf["page_count"] == 2
    assert pdf["is_encrypted"] is False
    assert pdf["embedded_file_count"] == 1
    assert pdf["external_urls"] == ["https://example.org/evidence"]

    entities_by_type = {(e.type, e.value) for e in result.entities}
    assert (EntityType.PERSON, "Alice Researcher") in entities_by_type
    assert (EntityType.SOFTWARE, "LibreOffice Writer 24.2") in entities_by_type
    assert (EntityType.SOFTWARE, "PyMuPDF Generator") in entities_by_type


def test_pdf_date_parser_variants() -> None:
    """parse_pdf_date handles full, partial, and timezone-offset PDF timestamps."""
    assert parse_pdf_date("D:20250115123045Z") == "2025-01-15T12:30:45+00:00"
    assert parse_pdf_date("D:20250115123045-05'00'") == "2025-01-15T17:30:45+00:00"
    assert parse_pdf_date("D:20250115") == "2025-01-15T00:00:00+00:00"
    assert parse_pdf_date("") is None


def test_encrypted_pdf_reports_encryption_without_crashing(tmp_path: Path) -> None:
    """Password-protected PDF reports is_encrypted=True cleanly."""
    enc_path = tmp_path / "secret.pdf"
    doc = pymupdf.open()
    doc.new_page().insert_text((72, 72), "Protected")
    doc.save(
        str(enc_path),
        encryption=pymupdf.PDF_ENCRYPT_AES_256,
        owner_pw="ownerpass",
        user_pw="userpass",
    )
    doc.close()

    ctx = _make_ctx()
    try:
        result = MetadataModule().execute(Target(type=TargetType.FILE, value=str(enc_path)), ctx)
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    cats = {f.category: f for f in result.findings}
    assert cats["pdf_metadata"].data["is_encrypted"] is True
    assert cats["pdf_metadata"].data["requires_password"] is True


# --- Office (.docx, .xlsx, .pptx) ---


def test_docx_fixture_extracts_exact_core_and_app_metadata() -> None:
    """sample_doc.docx extracts creator, last_modified_by, dates, app, and company."""
    sample = FIXTURES / "sample_doc.docx"
    ctx = _make_ctx()
    try:
        result = MetadataModule().execute(Target(type=TargetType.FILE, value=str(sample)), ctx)
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    cats = {f.category: f for f in result.findings}
    assert cats["file_info"].data["detected_type"] == "docx"

    office = cats["office_metadata"].data
    assert office["creator"] == "Bob Author"
    assert office["last_modified_by"] == "Carol Reviewer"
    assert office["created"] == "2025-05-10T09:00:00+00:00"
    assert office["modified"] == "2025-05-12T16:45:00+00:00"
    assert office["revision"] == "4"
    assert office["application"] == "Microsoft Office Word"
    assert office["app_version"] == "16.0000"
    assert office["company"] == "Acme Security Ltd."

    entities_by_type = {(e.type, e.value) for e in result.entities}
    assert (EntityType.PERSON, "Bob Author") in entities_by_type
    assert (EntityType.PERSON, "Carol Reviewer") in entities_by_type
    assert (EntityType.SOFTWARE, "Microsoft Office Word") in entities_by_type
    assert (EntityType.ORG, "Acme Security Ltd.") in entities_by_type


def test_defusedxml_blocks_xxe_in_office_core_xml(tmp_path: Path) -> None:
    """Malicious XML DTD/ENTITY declarations in Office docProps fail safely via defusedxml."""
    bad_docx = tmp_path / "xxe.docx"
    with zipfile.ZipFile(bad_docx, "w") as zf:
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo [<!ENTITY xxe "evil">]>'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/'
            'package/2006/metadata/core-properties">'
            "<cp:lastModifiedBy>&xxe;</cp:lastModifiedBy>"
            "</cp:coreProperties>",
        )

    ctx = _make_ctx()
    try:
        result = MetadataModule().execute(Target(type=TargetType.FILE, value=str(bad_docx)), ctx)
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.PARTIAL
    cats = {f.category: f for f in result.findings}
    assert "metadata_error" in cats


# --- Magic-byte detection, size limits, and corruption handling ---


def test_renamed_pdf_as_jpg_is_identified_by_real_type(tmp_path: Path) -> None:
    """A PDF saved with a .jpg extension is detected as PDF and parsed as PDF."""
    renamed = tmp_path / "disguised.jpg"
    shutil.copyfile(FIXTURES / "sample_doc.pdf", renamed)

    ctx = _make_ctx()
    try:
        result = MetadataModule().execute(Target(type=TargetType.FILE, value=str(renamed)), ctx)
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    cats = {f.category: f for f in result.findings}
    assert cats["file_info"].data["claimed_extension"] == ".jpg"
    assert cats["file_info"].data["detected_type"] == "pdf"
    assert cats["file_info"].data["extension_mismatch"] is True
    assert cats["pdf_metadata"].data["author"] == "Alice Researcher"


def test_renamed_docx_as_png_is_identified_by_real_type(tmp_path: Path) -> None:
    """A DOCX saved with a .png extension is identified as DOCX via magic bytes."""
    renamed = tmp_path / "disguised.png"
    shutil.copyfile(FIXTURES / "sample_doc.docx", renamed)

    ctx = _make_ctx()
    try:
        result = MetadataModule().execute(Target(type=TargetType.FILE, value=str(renamed)), ctx)
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.OK
    cats = {f.category: f for f in result.findings}
    assert cats["file_info"].data["detected_type"] == "docx"
    assert cats["file_info"].data["extension_mismatch"] is True
    assert cats["office_metadata"].data["last_modified_by"] == "Carol Reviewer"


@pytest.mark.parametrize(
    ("filename", "content"),
    [
        ("truncated.jpg", (FIXTURES / "sample_exif_gps.jpg").read_bytes()[:24]),
        ("truncated.pdf", b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\ntruncated-garbage"),
        ("corrupt.docx", b"PK\x03\x04corrupted-zip-archive"),
        ("garbage.bin", b"\x00\x01\x02\x03not-a-known-header"),
    ],
)
def test_corrupted_or_truncated_file_produces_error_finding_not_crash(
    tmp_path: Path,
    filename: str,
    content: bytes,
) -> None:
    """Corrupted or truncated files emit a metadata_error finding cleanly."""
    bad_file = tmp_path / filename
    bad_file.write_bytes(content)

    ctx = _make_ctx()
    try:
        result = MetadataModule().execute(Target(type=TargetType.FILE, value=str(bad_file)), ctx)
    finally:
        ctx.http_client.close()

    assert result.status == ModuleStatus.PARTIAL
    cats = {f.category: f for f in result.findings}
    assert "file_info" in cats
    assert "metadata_error" in cats
    assert result.errors


def test_file_over_50mb_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Files larger than 50 MB are rejected by validate_file_path."""
    big_file = tmp_path / "huge.pdf"
    big_file.write_bytes(b"%PDF-1.4")

    real_stat = os.stat

    def fake_stat(self: Path, *args: object, **kwargs: object) -> os.stat_result | SimpleNamespace:
        if self == big_file:
            return SimpleNamespace(st_mode=0o100644, st_size=MAX_FILE_SIZE_BYTES + 1)
        return real_stat(self)

    monkeypatch.setattr(Path, "stat", fake_stat)
    with pytest.raises(FileValidationError, match="50 MB"):
        validate_file_path(big_file)


# --- CLI integration ---


@pytest.mark.parametrize(
    ("fixture_name", "expected_strings"),
    [
        (
            "sample_exif_gps.jpg",
            ["1. File Fingerprint & Hashes", "2. Image EXIF & GPS Metadata", "Canon EOS R5"],
        ),
        (
            "sample_doc.pdf",
            ["1. File Fingerprint & Hashes", "2. PDF Metadata", "Alice Researcher"],
        ),
        (
            "sample_doc.docx",
            ["1. File Fingerprint & Hashes", "2. Office Document Metadata", "Carol Reviewer"],
        ),
    ],
)
def test_cli_file_prints_rich_tables_for_fixtures(
    fixture_name: str,
    expected_strings: list[str],
) -> None:
    """`osint file` renders Rich tables with extracted values for JPEG, PDF, and DOCX."""
    result = runner.invoke(app, ["file", str(FIXTURES / fixture_name)])
    assert result.exit_code == 0
    for text in expected_strings:
        assert text in result.stdout


def test_cli_file_missing_path_exits_with_code_2(tmp_path: Path) -> None:
    """Missing target file exits with code 2 and a clear error."""
    result = runner.invoke(app, ["file", str(tmp_path / "does_not_exist.pdf")])
    assert result.exit_code == 2
    assert "Invalid file" in result.stdout


def test_cli_file_corrupted_exits_with_code_1(tmp_path: Path) -> None:
    """Corrupted file prints error finding table and exits with code 1."""
    bad = tmp_path / "broken.jpg"
    bad.write_bytes((FIXTURES / "sample_exif_gps.jpg").read_bytes()[:20])
    result = runner.invoke(app, ["file", str(bad)])
    assert result.exit_code == 1
    assert "2. Metadata Error" in result.stdout
