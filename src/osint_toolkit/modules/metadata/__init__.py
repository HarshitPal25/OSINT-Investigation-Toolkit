"""Offline file metadata intelligence module (hashes, EXIF, PDF, Office)."""

from __future__ import annotations

import logging
import zipfile
from pathlib import Path
from typing import Any

import filetype
from rich.console import Console
from rich.table import Table

from osint_toolkit.models import (
    Entity,
    EntityType,
    Finding,
    ModuleResult,
    ModuleStatus,
    Severity,
    Source,
    Target,
    TargetType,
    utc_now,
)
from osint_toolkit.modules.base import BaseModule, ModuleContext, register_module
from osint_toolkit.modules.metadata.exif import extract_image_metadata
from osint_toolkit.modules.metadata.hashes import compute_file_hashes
from osint_toolkit.modules.metadata.office import extract_office_metadata
from osint_toolkit.modules.metadata.pdf import extract_pdf_metadata

logger = logging.getLogger(__name__)

MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB
MAGIC_READ_BYTES = 8192

_MIME_TO_TYPE: dict[str, tuple[str, str]] = {
    "image/jpeg": ("image", "jpeg"),
    "image/png": ("image", "png"),
    "image/tiff": ("image", "tiff"),
    "application/pdf": ("pdf", "pdf"),
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ("office", "docx"),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ("office", "xlsx"),
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ("office", "pptx"),
}


class FileValidationError(ValueError):
    """Raised when a file path is missing, unreadable, not a file, or over 50 MB."""


def validate_file_path(raw_path: str | Path) -> Path:
    """Validate that a target file exists, is a regular file, and is within 50 MB."""
    path = Path(raw_path)
    if not path.exists():
        raise FileValidationError(f"File not found: {raw_path}")
    if not path.is_file():
        raise FileValidationError(f"Path is not a regular file: {raw_path}")

    size_bytes = path.stat().st_size
    if size_bytes > MAX_FILE_SIZE_BYTES:
        raise FileValidationError(
            f"File {path.name!r} is {size_bytes} bytes, exceeding the 50 MB limit."
        )
    return path.resolve()


def _inspect_zip_ooxml(path: Path) -> tuple[str, str, str]:
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
    except zipfile.BadZipFile:
        return "corrupt_zip", "zip", "application/zip"

    name_set = set(names)
    if "word/document.xml" in name_set or any(n.startswith("word/") for n in names):
        return (
            "office",
            "docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )
    if "xl/workbook.xml" in name_set or any(n.startswith("xl/") for n in names):
        return (
            "office",
            "xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    if "ppt/presentation.xml" in name_set or any(n.startswith("ppt/") for n in names):
        return (
            "office",
            "pptx",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        )
    if "docProps/core.xml" in name_set or "docProps/app.xml" in name_set:
        return "office", "ooxml", "application/zip"
    return "unsupported", "zip", "application/zip"


def detect_file_type(path: Path) -> tuple[str, str, str]:
    """Detect real file category and type from leading magic bytes, ignoring extension."""
    with path.open("rb") as fh:
        header = fh.read(MAGIC_READ_BYTES)

    if not header:
        return "empty", "empty", "application/x-empty"

    kind = filetype.guess(header)
    if kind is None:
        return "unknown", "unknown", "application/octet-stream"

    if kind.mime in _MIME_TO_TYPE:
        group, short_type = _MIME_TO_TYPE[kind.mime]
        return group, short_type, kind.mime

    if kind.mime in {"application/zip", "application/x-zip-compressed"}:
        return _inspect_zip_ooxml(path)

    return "unsupported", kind.extension, kind.mime


def _build_device_name(make: str | None, model: str | None) -> str | None:
    if make and model:
        if model.lower().startswith(make.lower()):
            return model
        return f"{make} {model}"
    return model or make


def _entities_for_image(meta: dict[str, Any]) -> list[Entity]:
    entities: list[Entity] = []
    device = _build_device_name(meta.get("camera_make"), meta.get("camera_model"))
    if device:
        entities.append(
            Entity(
                type=EntityType.DEVICE,
                value=device,
                attributes={
                    "make": meta.get("camera_make"),
                    "model": meta.get("camera_model"),
                },
            )
        )
    if meta.get("software"):
        entities.append(
            Entity(
                type=EntityType.SOFTWARE,
                value=str(meta["software"]),
                attributes={"role": "image_software"},
            )
        )
    if meta.get("artist"):
        entities.append(
            Entity(
                type=EntityType.PERSON,
                value=str(meta["artist"]),
                attributes={"role": "artist"},
            )
        )
    gps = meta.get("gps")
    if isinstance(gps, dict) and gps.get("latitude") is not None:
        lat = gps["latitude"]
        lon = gps["longitude"]
        entities.append(
            Entity(
                type=EntityType.LOCATION,
                value=f"{lat:.6f}, {lon:.6f}",
                attributes=gps,
            )
        )
    return entities


def _entities_for_pdf(meta: dict[str, Any]) -> list[Entity]:
    entities: list[Entity] = []
    if meta.get("author"):
        entities.append(
            Entity(
                type=EntityType.PERSON,
                value=str(meta["author"]),
                attributes={"role": "author"},
            )
        )
    if meta.get("creator"):
        entities.append(
            Entity(
                type=EntityType.SOFTWARE,
                value=str(meta["creator"]),
                attributes={"role": "creator"},
            )
        )
    if meta.get("producer"):
        entities.append(
            Entity(
                type=EntityType.SOFTWARE,
                value=str(meta["producer"]),
                attributes={"role": "producer"},
            )
        )
    return entities


def _entities_for_office(meta: dict[str, Any]) -> list[Entity]:
    entities: list[Entity] = []
    if meta.get("creator"):
        entities.append(
            Entity(
                type=EntityType.PERSON,
                value=str(meta["creator"]),
                attributes={"role": "creator"},
            )
        )
    if meta.get("last_modified_by"):
        entities.append(
            Entity(
                type=EntityType.PERSON,
                value=str(meta["last_modified_by"]),
                attributes={"role": "last_modified_by"},
            )
        )
    if meta.get("application"):
        entities.append(
            Entity(
                type=EntityType.SOFTWARE,
                value=str(meta["application"]),
                attributes={
                    "role": "application",
                    "version": meta.get("app_version"),
                },
            )
        )
    if meta.get("company"):
        entities.append(
            Entity(
                type=EntityType.ORG,
                value=str(meta["company"]),
                attributes={"role": "company"},
            )
        )
    return entities


@register_module
class MetadataModule(BaseModule):
    """Extract forensic hashes and embedded metadata from images, PDFs, and Office files."""

    name = "metadata"
    supported_targets = (TargetType.FILE,)

    def run(self, target: Target, ctx: ModuleContext) -> ModuleResult:
        started_at = utc_now()
        try:
            path = validate_file_path(target.value)
        except (FileValidationError, OSError) as exc:
            return ModuleResult(
                module=self.name,
                status=ModuleStatus.ERROR,
                errors=[str(exc)],
                started_at=started_at,
                finished_at=utc_now(),
            )

        source = Source(name="Local File", url=path.as_uri(), retrieved_at=utc_now())

        try:
            hashes = compute_file_hashes(path)
            group, detected_type, detected_mime = detect_file_type(path)
        except OSError as exc:
            return ModuleResult(
                module=self.name,
                status=ModuleStatus.ERROR,
                errors=[f"Failed to read file: {exc}"],
                started_at=started_at,
                finished_at=utc_now(),
            )

        claimed_ext = path.suffix.lower()
        normalized_ext = claimed_ext.lstrip(".")
        ext_aliases = {"jpg": "jpeg", "tif": "tiff"}
        canonical_claimed = ext_aliases.get(normalized_ext, normalized_ext)
        extension_mismatch = bool(
            canonical_claimed
            and detected_type not in {"unknown", "empty"}
            and canonical_claimed != detected_type
        )

        file_info_data = {
            "filename": path.name,
            "path": str(path),
            "claimed_extension": claimed_ext or None,
            "detected_group": group,
            "detected_type": detected_type,
            "detected_mime": detected_mime,
            "extension_mismatch": extension_mismatch,
            **hashes,
        }
        findings: list[Finding] = [
            Finding(
                module=self.name,
                category="file_info",
                title=f"File fingerprint for {path.name}",
                data=file_info_data,
                severity=Severity.INFO,
                sources=[source],
            )
        ]
        entities: list[Entity] = []
        errors: list[str] = []

        if group == "image":
            try:
                img_meta = extract_image_metadata(path)
                findings.append(
                    Finding(
                        module=self.name,
                        category="image_metadata",
                        title=f"Image EXIF metadata for {path.name}",
                        data=img_meta,
                        severity=Severity.INFO,
                        sources=[source],
                    )
                )
                entities.extend(_entities_for_image(img_meta))
            except Exception as exc:
                msg = f"Failed to parse image metadata ({type(exc).__name__}): {exc}"
                logger.warning("%s for %s", msg, path)
                errors.append(msg)
                findings.append(
                    Finding(
                        module=self.name,
                        category="metadata_error",
                        title=f"Corrupted or unreadable image file: {path.name}",
                        data={"detected_type": detected_type, "error": msg},
                        severity=Severity.LOW,
                        sources=[source],
                    )
                )
        elif group == "pdf":
            try:
                pdf_meta = extract_pdf_metadata(path)
                findings.append(
                    Finding(
                        module=self.name,
                        category="pdf_metadata",
                        title=f"PDF metadata for {path.name}",
                        data=pdf_meta,
                        severity=Severity.INFO,
                        sources=[source],
                    )
                )
                entities.extend(_entities_for_pdf(pdf_meta))
            except Exception as exc:
                msg = f"Failed to parse PDF metadata ({type(exc).__name__}): {exc}"
                logger.warning("%s for %s", msg, path)
                errors.append(msg)
                findings.append(
                    Finding(
                        module=self.name,
                        category="metadata_error",
                        title=f"Corrupted or unreadable PDF file: {path.name}",
                        data={"detected_type": detected_type, "error": msg},
                        severity=Severity.LOW,
                        sources=[source],
                    )
                )
        elif group == "office":
            try:
                office_meta = extract_office_metadata(path)
                findings.append(
                    Finding(
                        module=self.name,
                        category="office_metadata",
                        title=f"Office metadata for {path.name}",
                        data=office_meta,
                        severity=Severity.INFO,
                        sources=[source],
                    )
                )
                entities.extend(_entities_for_office(office_meta))
            except Exception as exc:
                msg = f"Failed to parse Office metadata ({type(exc).__name__}): {exc}"
                logger.warning("%s for %s", msg, path)
                errors.append(msg)
                findings.append(
                    Finding(
                        module=self.name,
                        category="metadata_error",
                        title=f"Corrupted or unreadable Office file: {path.name}",
                        data={"detected_type": detected_type, "error": msg},
                        severity=Severity.LOW,
                        sources=[source],
                    )
                )
        else:
            msg = (
                f"Unsupported or corrupted file content "
                f"(detected type: {detected_type}, mime: {detected_mime})."
            )
            errors.append(msg)
            findings.append(
                Finding(
                    module=self.name,
                    category="metadata_error",
                    title=f"Unreadable or unsupported file: {path.name}",
                    data={"detected_type": detected_type, "error": msg},
                    severity=Severity.LOW,
                    sources=[source],
                )
            )

        status = ModuleStatus.PARTIAL if errors else ModuleStatus.OK
        return ModuleResult(
            module=self.name,
            status=status,
            findings=findings,
            entities=entities,
            errors=errors,
            started_at=started_at,
            finished_at=utc_now(),
        )


def _kv_table(title: str, rows: list[tuple[str, str]]) -> Table:
    table = Table(title=title, show_header=True, header_style="bold cyan")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    for key, val in rows:
        table.add_row(key, val)
    return table


def _find_category(result: ModuleResult, category: str) -> Finding | None:
    for finding in result.findings:
        if finding.category == category:
            return finding
    return None


def render_file_summary(console: Console, path: Path, result: ModuleResult) -> None:
    """Render Rich summary tables for file fingerprint and extracted metadata."""
    console.print(f"\n[bold]File Metadata Investigation:[/bold] {path}")

    info_f = _find_category(result, "file_info")
    if info_f is not None:
        d = info_f.data
        mismatch = (
            "Yes (extension does not match magic bytes)"
            if d.get("extension_mismatch")
            else "No"
        )
        info_rows = [
            ("File Name", str(d.get("filename") or "-")),
            ("Size (bytes)", str(d.get("size_bytes", "-"))),
            ("Claimed Extension", str(d.get("claimed_extension") or "-")),
            ("Real Type (Magic)", f"{d.get('detected_type')} ({d.get('detected_mime')})"),
            ("Extension Mismatch", mismatch),
            ("MD5", str(d.get("md5") or "-")),
            ("SHA-1", str(d.get("sha1") or "-")),
            ("SHA-256", str(d.get("sha256") or "-")),
        ]
        console.print(_kv_table("1. File Fingerprint & Hashes", info_rows))

    img_f = _find_category(result, "image_metadata")
    if img_f is not None:
        d = img_f.data
        gps = d.get("gps")
        gps_str = (
            f"{gps['latitude']:.6f}, {gps['longitude']:.6f} ({gps['openstreetmap_url']})"
            if isinstance(gps, dict)
            else "-"
        )
        rows = [
            ("Format", str(d.get("format") or "-")),
            ("Dimensions", f"{d.get('width')} x {d.get('height')}"),
            ("Camera Make", str(d.get("camera_make") or "-")),
            ("Camera Model", str(d.get("camera_model") or "-")),
            ("Lens", str(d.get("lens") or "-")),
            ("Software", str(d.get("software") or "-")),
            ("Capture Time", str(d.get("capture_time") or "-")),
            ("Orientation", str(d.get("orientation") or "-")),
            ("GPS", gps_str),
        ]
        console.print(_kv_table("2. Image EXIF & GPS Metadata", rows))

    pdf_f = _find_category(result, "pdf_metadata")
    if pdf_f is not None:
        d = pdf_f.data
        rows = [
            ("Title", str(d.get("title") or "-")),
            ("Author", str(d.get("author") or "-")),
            ("Creator", str(d.get("creator") or "-")),
            ("Producer", str(d.get("producer") or "-")),
            ("Created", str(d.get("creation_date") or "-")),
            ("Modified", str(d.get("modification_date") or "-")),
            ("Pages", str(d.get("page_count", "-"))),
            ("Encrypted", str(d.get("is_encrypted"))),
            ("Embedded Files", str(d.get("embedded_file_count", 0))),
            ("External URLs", ", ".join(d.get("external_urls") or []) or "-"),
        ]
        console.print(_kv_table("2. PDF Metadata", rows))

    office_f = _find_category(result, "office_metadata")
    if office_f is not None:
        d = office_f.data
        rows = [
            ("Creator", str(d.get("creator") or "-")),
            ("Last Modified By", str(d.get("last_modified_by") or "-")),
            ("Created", str(d.get("created") or "-")),
            ("Modified", str(d.get("modified") or "-")),
            ("Revision", str(d.get("revision") or "-")),
            ("Application", str(d.get("application") or "-")),
            ("App Version", str(d.get("app_version") or "-")),
            ("Company", str(d.get("company") or "-")),
        ]
        console.print(_kv_table("2. Office Document Metadata", rows))

    err_f = _find_category(result, "metadata_error")
    if err_f is not None:
        console.print(
            _kv_table(
                "2. Metadata Error",
                [
                    ("Detected Type", str(err_f.data.get("detected_type") or "-")),
                    ("Error", str(err_f.data.get("error") or "-")),
                ],
            )
        )

    if result.errors:
        console.print("\n[yellow]Warnings / Errors:[/yellow]")
        for err in result.errors:
            console.print(f"  - {err}")


__all__ = [
    "FileValidationError",
    "MAX_FILE_SIZE_BYTES",
    "MetadataModule",
    "detect_file_type",
    "render_file_summary",
    "validate_file_path",
]
