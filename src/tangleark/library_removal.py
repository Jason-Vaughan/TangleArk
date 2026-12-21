"""Reversible whole-library moves between the reader and a private trash inventory."""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tangleark.library import LibraryError, _active_link, _fsync_directory, _safe_root, inventory


def trash_root(root: Path) -> Path:
    """Return the dedicated trash namespace without following symlinks."""
    directory = _safe_root(root)
    for part in (".trash", "libraries"):
        directory /= part
        if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
            raise LibraryError("unsafe library trash directory")
    return directory


def _regular_readonly(path: Path) -> bool:
    """Reject mutable archives, directories and symlinks."""
    if not path.exists() or path.is_symlink():
        return False
    mode = path.lstat().st_mode
    return stat.S_ISREG(mode) and not mode & 0o222


def _describe(
    root: Path, key: str, snapshots: list[dict[str, Any]], reference: Path
) -> dict[str, Any] | None:
    """Match validated snapshots or a read-only deployment pin, never a filename alone."""
    active = _active_link(root, key)
    if not _regular_readonly(active):
        return None
    directory = root / key
    if directory.is_symlink():
        return None
    if snapshots:
        if not directory.is_dir() or not any(s["active"] for s in snapshots):
            return None
        if {p.name for p in directory.iterdir()} != {s["version"] for s in snapshots}:
            return None
        size = sum(s["size_bytes"] for s in snapshots)
    else:
        pin = reference / active.name
        if directory.exists() or not _regular_readonly(pin) or not active.samefile(pin):
            return None
        size = active.stat().st_size
    identity = [key, str(size)]
    for path in [active, *(directory / s["version"] for s in snapshots)]:
        info = path.lstat()
        identity.append(f"{path.name}:{info.st_dev}:{info.st_ino}:{info.st_ctime_ns}")
    return {
        "key": key,
        "revision": hashlib.sha256("|".join(sorted(identity)).encode()).hexdigest(),
        "size_bytes": size,
        "shared": not snapshots,
    }


def describe_libraries(root: Path, rows: list[dict[str, Any]], reference: Path) -> None:
    """Annotate the authenticated catalog with safe library and restore actions."""
    trash = trash_root(root)
    saved = inventory(trash)
    active_ids = set()
    for row in rows:
        if not row["enabled"] or row["install_status"] != "cleared":
            continue
        keys = {row["id"], row["identity"]}
        live = row["installed"]
        archived = [s for s in saved if s.collection_id in keys]
        candidates = [
            key
            for key in keys
            if any(os.path.lexists(_active_link(base, key)) for base in (root, trash))
        ]
        if len(candidates) != 1:
            continue
        key = candidates[0]
        if any(s["collection_id"] != key for s in live) or any(
            s.collection_id != key for s in archived
        ):
            continue
        removed = os.path.lexists(_active_link(trash, key))
        source, destination = (trash, root) if removed else (root, trash)
        if any(
            os.path.lexists(path) for path in (destination / key, _active_link(destination, key))
        ):
            continue
        snapshots = (
            [
                {"active": s.active, "version": s.version, "size_bytes": s.size_bytes}
                for s in archived
            ]
            if removed
            else live
        )
        details = _describe(source, key, snapshots, reference)
        if details:
            row["lifecycle"] = {**details, "removed": removed}
            if not removed:
                active_ids.add(key)
    for row in rows:
        details = row.get("lifecycle")
        if details:
            details["can_remove"] = not details["removed"] and len(active_ids) > 1


def relocate_library(root: Path, key: str, *, restore: bool, reload: Callable[[], None]) -> None:
    """Move the active link and all versions under the caller's lease, undoing failed reloads."""
    trash = trash_root(root)
    trash.mkdir(mode=0o700, parents=True, exist_ok=True)
    source, destination = (trash, root) if restore else (root, trash)
    names = [_active_link(source, key).name]
    if (source / key).is_dir():
        names.append(key)
    if restore:
        names.reverse()
    moved: list[str] = []
    try:
        for name in names:
            if os.path.lexists(destination / name) or (source / name).is_symlink():
                raise LibraryError("library paths changed; refresh and retry")
            os.rename(source / name, destination / name)
            moved.append(name)
        _fsync_directory(source)
        _fsync_directory(destination)
        reload()
    except Exception as error:
        if moved:
            try:
                for name in reversed(moved):
                    if os.path.lexists(source / name):
                        raise LibraryError("cannot overwrite library during rollback")
                    os.rename(destination / name, source / name)
                _fsync_directory(source)
                _fsync_directory(destination)
                reload()
            except Exception as recovery:
                raise LibraryError("library rollback needs operator verification") from recovery
        raise LibraryError("library change failed; previous state preserved") from error
