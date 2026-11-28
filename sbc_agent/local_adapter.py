"""Bounded local source adapter for the SBC agent."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from . import config
from .consent import canonicalize_local_root
from .errors import SourceAdapterError
from .preflight import _flag, analyze_bytes, classify
from .util import sha256_bytes

_MAX_WALK_ENTRIES = 500


def _file_id(relative_path: str, digest: str | None, size: int) -> str:
    seed = f"{relative_path}:{digest or 'no-hash'}:{size}".encode("utf-8")
    return "f_" + sha256_bytes(seed)[:12]


def _blocked_record(relative_path: str, size: int, token_class: str, digest: str | None = None) -> dict:
    flag = _flag("PF-001", "info", token_class, None)
    return {
        "file_id": _file_id(relative_path, digest, size),
        "relative_path": relative_path,
        "sha256": digest,
        "bytes": size,
        "vendor_hint": "unknown",
        "classification": "blocked",
        "flags": [flag],
        "default_selected": False,
        "content": None,
    }


def _should_skip_name(name: str) -> bool:
    lower = name.lower()
    return lower.startswith(config.SKIP_FILE_PREFIXES) or lower.endswith(config.SKIP_FILE_SUFFIXES)


def scan_tree(
    base: Path,
    *,
    consent: dict | None = None,
    known_hashes: set[str] | None = None,
) -> list[dict]:
    """Walk one already-authorized directory and return screened file records.

    The caller is responsible for proving that ``base`` is inside the consented
    source root. Sensitive files and unsupported extensions are omitted; path
    escapes, non-regular files and oversize files become blocked records so the
    operator can see why they were not offered for transfer.
    """
    scope = (consent or {}).get("scope") or {}
    max_files = scope.get("max_files", config.MAX_FILES)
    max_bytes = scope.get("max_bytes", config.MAX_SCAN_BYTES)
    if not isinstance(max_files, int) or not isinstance(max_bytes, int):
        raise SourceAdapterError("consent caps are invalid")

    records: list[dict] = []
    total_files = 0
    total_bytes = 0
    walked = 0

    for dirpath, dirnames, filenames in os.walk(base, followlinks=False, topdown=True):
        dirnames[:] = sorted(
            name for name in dirnames if name.lower() not in config.SKIP_DIR_NAMES
        )
        for name in sorted(filenames):
            walked += 1
            if walked > _MAX_WALK_ENTRIES:
                break
            path = Path(dirpath) / name
            try:
                relative_path = path.relative_to(base).as_posix()
            except ValueError:
                records.append(_blocked_record(name, 0, "PATH_ESCAPE"))
                continue

            if _should_skip_name(name) or Path(name).suffix.lower() not in config.ALLOWED_EXTENSIONS:
                continue

            if path.is_symlink():
                try:
                    target = path.resolve(strict=True)
                    inside = target == base or target.is_relative_to(base)
                except OSError:
                    inside = False
                if not inside or not target.is_file():
                    records.append(_blocked_record(relative_path, 0, "SYMLINK_ESCAPE"))
                    continue

            try:
                stat_result = path.stat()
            except OSError:
                records.append(_blocked_record(relative_path, 0, "UNREADABLE_FILE"))
                continue
            if not path.is_file():
                records.append(_blocked_record(relative_path, 0, "NON_REGULAR_FILE"))
                continue

            size = stat_result.st_size
            total_files += 1
            total_bytes += size
            if size > config.MAX_FILE_BYTES:
                digest = None
                data = b""
            else:
                try:
                    data = path.read_bytes()
                    digest = sha256_bytes(data)
                except OSError:
                    records.append(_blocked_record(relative_path, size, "UNREADABLE_FILE"))
                    continue
            analysis = analyze_bytes(
                relative_path,
                data,
                size_bytes=size,
                known_hashes=known_hashes,
                scan_total_files=total_files,
                scan_total_bytes=total_bytes,
            )
            record = {
                "file_id": _file_id(relative_path, digest, size),
                "relative_path": relative_path,
                "sha256": analysis["sha256"] or digest,
                "bytes": analysis["bytes"],
                "vendor_hint": analysis["vendor_hint"],
                "classification": analysis["classification"],
                "flags": analysis["flags"],
                "default_selected": analysis["classification"] in {"flagged", "review"},
                "content": data if analysis["classification"] != "blocked" else None,
            }
            records.append(record)
        if walked > _MAX_WALK_ENTRIES:
            break

    return records


def scan_local_root(
    root: Path | str,
    *,
    roots_file: Path | str | None = None,
    consent: dict | None = None,
    known_hashes: set[str] | None = None,
) -> list[dict]:
    """Walk exactly one canonical root inside the SBC-side allowlist."""
    canonical_root = canonicalize_local_root(root, roots_file)
    return scan_tree(Path(canonical_root), consent=consent, known_hashes=known_hashes)
