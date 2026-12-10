"""Image EXIF and GPS metadata extraction using Pillow."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

from PIL import ExifTags, Image

ORIENTATION_LABELS: dict[int, str] = {
    1: "Horizontal (normal)",
    2: "Mirror horizontal",
    3: "Rotate 180",
    4: "Mirror vertical",
    5: "Mirror horizontal and rotate 270 CW",
    6: "Rotate 90 CW",
    7: "Mirror horizontal and rotate 90 CW",
    8: "Rotate 270 CW",
}


def _clean_str(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace").strip("\x00 ").strip()
    else:
        text = str(value).strip("\x00 ").strip()
    return text or None


def _rational_to_float(value: Any) -> float:
    if isinstance(value, tuple) and len(value) == 2:
        num, den = value
        if float(den) == 0.0:
            raise ValueError("Zero denominator in EXIF rational value.")
        result = float(num) / float(den)
    else:
        result = float(value)
    if not math.isfinite(result):
        raise ValueError("Non-finite EXIF numeric value.")
    return result


def _dms_to_decimal(dms: Any, ref: Any) -> float | None:
    if not isinstance(dms, (list, tuple)) or len(dms) != 3:
        return None
    degrees = _rational_to_float(dms[0])
    minutes = _rational_to_float(dms[1])
    seconds = _rational_to_float(dms[2])
    decimal = degrees + (minutes / 60.0) + (seconds / 3600.0)
    ref_str = (_clean_str(ref) or "").upper()
    if ref_str in {"S", "W"}:
        decimal = -abs(decimal)
    return round(decimal, 6)


def _extract_gps(gps_ifd: dict[Any, Any]) -> dict[str, Any] | None:
    if not gps_ifd:
        return None
    named = {ExifTags.GPSTAGS.get(tag, tag): value for tag, value in gps_ifd.items()}

    lat = _dms_to_decimal(named.get("GPSLatitude"), named.get("GPSLatitudeRef"))
    lon = _dms_to_decimal(named.get("GPSLongitude"), named.get("GPSLongitudeRef"))
    if lat is None or lon is None:
        return None
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        raise ValueError(f"Out-of-range GPS coordinates: ({lat}, {lon})")

    altitude: float | None = None
    if "GPSAltitude" in named:
        try:
            altitude = round(_rational_to_float(named["GPSAltitude"]), 2)
            if named.get("GPSAltitudeRef") in (1, b"\x01"):
                altitude = -abs(altitude)
        except (ValueError, TypeError):
            altitude = None

    return {
        "latitude": lat,
        "longitude": lon,
        "altitude": altitude,
        "openstreetmap_url": (
            f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}"
            f"#map=15/{lat:.6f}/{lon:.6f}"
        ),
    }


def extract_image_metadata(path: Path) -> dict[str, Any]:
    """Extract camera, capture time, dimensions, orientation, and GPS metadata read-only."""
    with path.open("rb") as fh, Image.open(fh) as img:
        width, height = img.size
        image_format = img.format
        exif = img.getexif()

        base_tags = {ExifTags.TAGS.get(tag, tag): value for tag, value in exif.items()}
        exif_ifd_id = getattr(ExifTags.IFD, "Exif", 0x8769)
        gps_ifd_id = getattr(ExifTags.IFD, "GPSInfo", 0x8825)
        exif_sub = {
            ExifTags.TAGS.get(tag, tag): value for tag, value in exif.get_ifd(exif_ifd_id).items()
        }
        gps_raw = exif.get_ifd(gps_ifd_id)

        # PNG text chunks may carry software/author/creation metadata outside EXIF.
        png_info = {
            str(k): _clean_str(v)
            for k, v in (img.info or {}).items()
            if isinstance(v, (str, bytes))
        }

    camera_make = _clean_str(base_tags.get("Make"))
    camera_model = _clean_str(base_tags.get("Model"))
    lens = _clean_str(exif_sub.get("LensModel") or exif_sub.get("LensSpecification"))
    software = _clean_str(base_tags.get("Software") or png_info.get("Software"))
    capture_time = _clean_str(
        exif_sub.get("DateTimeOriginal")
        or exif_sub.get("DateTimeDigitized")
        or base_tags.get("DateTime")
        or png_info.get("Creation Time")
    )
    artist = _clean_str(base_tags.get("Artist") or png_info.get("Author"))

    raw_orientation = base_tags.get("Orientation")
    orientation_code = int(raw_orientation) if isinstance(raw_orientation, int) else None
    orientation_label = (
        ORIENTATION_LABELS.get(orientation_code, f"Unknown ({orientation_code})")
        if orientation_code is not None
        else None
    )

    gps_data = _extract_gps(gps_raw) if gps_raw else None

    return {
        "format": image_format,
        "width": width,
        "height": height,
        "camera_make": camera_make,
        "camera_model": camera_model,
        "lens": lens,
        "software": software,
        "artist": artist,
        "capture_time": capture_time,
        "orientation_code": orientation_code,
        "orientation": orientation_label,
        "gps": gps_data,
    }
