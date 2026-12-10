"""Cryptographic file hashing utilities (MD5, SHA-1, SHA-256) for forensic evidence."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

CHUNK_SIZE = 65536


def compute_file_hashes(path: Path) -> dict[str, Any]:
    """Compute MD5, SHA-1, and SHA-256 digests and byte size in read-only mode."""
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    total_bytes = 0

    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK_SIZE):
            total_bytes += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "size_bytes": total_bytes,
    }
