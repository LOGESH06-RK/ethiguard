from __future__ import annotations

import os
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import List

from app.core.config import settings

ZIP_MAGIC_PREFIXES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


class UnsafeArchiveError(ValueError):
    """Raised when an uploaded ZIP archive fails security validation."""


@dataclass
class ExtractionSummary:
    archive_size_bytes: int
    extracted_files: List[str]
    skipped_entries: List[str]
    total_uncompressed_bytes: int


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode)


def _validate_member_path(filename: str) -> PurePosixPath:
    if "\x00" in filename:
        raise UnsafeArchiveError("Archive contains filename with null byte.")
    normalized = filename.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        raise UnsafeArchiveError(f"Archive contains unsafe absolute path: '{filename}'.")
    parts = PurePosixPath(normalized).parts
    if any(part == ".." for part in parts):
        raise UnsafeArchiveError(f"Archive contains path traversal entry (zip-slip): '{filename}'.")
    return PurePosixPath(normalized)


def validate_and_extract_zip(zip_path: Path, dest_dir: Path) -> ExtractionSummary:
    """Safely validates and extracts a ZIP archive into an isolated directory."""
    if not zip_path.exists():
        raise UnsafeArchiveError("Uploaded ZIP file could not be located.")

    archive_size = zip_path.stat().st_size
    if archive_size == 0:
        raise UnsafeArchiveError("Uploaded ZIP archive is empty.")
    if archive_size > settings.MAX_ZIP_BYTES:
        max_mb = settings.MAX_ZIP_BYTES // (1024 * 1024)
        raise UnsafeArchiveError(f"ZIP archive exceeds maximum allowed size ({max_mb} MB).")

    with zip_path.open("rb") as fh:
        magic = fh.read(4)
    if not any(magic.startswith(prefix) for prefix in ZIP_MAGIC_PREFIXES):
        raise UnsafeArchiveError("Uploaded file is not a valid ZIP archive (invalid file signature).")

    try:
        zf = zipfile.ZipFile(zip_path, mode="r")
    except zipfile.BadZipFile as exc:
        raise UnsafeArchiveError("Corrupted or invalid ZIP archive.") from exc

    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)

    extracted_files: List[str] = []
    skipped_entries: List[str] = []
    total_uncompressed = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > settings.MAX_ZIP_FILES:
            raise UnsafeArchiveError(
                f"Archive contains too many entries ({len(infos)} > limit {settings.MAX_ZIP_FILES})."
            )

        declared_total = 0
        for info in infos:
            _validate_member_path(info.filename)
            if _is_symlink(info):
                raise UnsafeArchiveError(f"Archive contains forbidden symlink entry: '{info.filename}'.")
            if info.flag_bits & 0x1:
                raise UnsafeArchiveError("Password-protected/encrypted ZIP archives are not supported.")
            if not info.is_dir():
                declared_total += max(0, info.file_size)
                if info.file_size > 1024 and info.compress_size > 0:
                    ratio = info.file_size / info.compress_size
                    if ratio > settings.MAX_ZIP_RATIO:
                        raise UnsafeArchiveError(
                            f"Potential decompression bomb detected in '{info.filename}' (ratio {ratio:.1f}x)."
                        )
                elif info.file_size > 1024 * 1024 and info.compress_size == 0:
                    raise UnsafeArchiveError(f"Suspicious uncompressed metadata in '{info.filename}'.")

        if declared_total > settings.MAX_UNCOMPRESSED_BYTES:
            max_mb = settings.MAX_UNCOMPRESSED_BYTES // (1024 * 1024)
            raise UnsafeArchiveError(
                f"Archive exceeds maximum allowed uncompressed size ({max_mb} MB)."
            )

        for info in infos:
            rel_posix = _validate_member_path(info.filename)
            if str(rel_posix) in ("", "."):
                continue
            target_path = (dest_root / os.path.join(*rel_posix.parts)).resolve()
            if not target_path.is_relative_to(dest_root):
                raise UnsafeArchiveError(f"Resolved extraction path escaped sandbox directory: '{info.filename}'.")

            if info.is_dir():
                target_path.mkdir(parents=True, exist_ok=True)
                continue

            # Skip common huge binary dependency caches safely
            lower_parts = {p.lower() for p in rel_posix.parts}
            if ".git" in lower_parts:
                skipped_entries.append(str(rel_posix))
                continue

            target_path.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with zf.open(info, mode="r") as src, target_path.open("wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    total_uncompressed += len(chunk)
                    if total_uncompressed > settings.MAX_UNCOMPRESSED_BYTES:
                        raise UnsafeArchiveError("Actual extracted size exceeded uncompressed safety limit.")
                    if info.file_size > 1024 and info.compress_size > 0 and written > info.compress_size * settings.MAX_ZIP_RATIO + 4096:
                        raise UnsafeArchiveError("Decompression ratio exceeded safety limit during extraction.")
                    dst.write(chunk)

            extracted_files.append(str(rel_posix))

    return ExtractionSummary(
        archive_size_bytes=archive_size,
        extracted_files=extracted_files,
        skipped_entries=skipped_entries,
        total_uncompressed_bytes=total_uncompressed,
    )
