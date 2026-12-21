"""Reversible whole-library moves between the reader and a private trash inventory."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tangleark.library import (
    LibraryError,
    _active_link,
    _fsync_directory,
    _safe_root,
    inventory,
    mutation_lease,
)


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


def _file_id(path: Path) -> list[int]:
    """Bind each recovery step to its original inode, rejecting symlinks."""
    info = path.lstat()
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        raise LibraryError("unsafe library move source")
    return [info.st_dev, info.st_ino]


def _move(source: Path, destination: Path, files: dict[str, list[int]]) -> None:
    """Apply trusted basenames in order, tolerating an already completed prefix."""
    for name, identity in files.items():
        old, new = source / name, destination / name
        if os.path.lexists(new):
            if os.path.lexists(old) or _file_id(new) != identity:
                raise LibraryError("unexpected file at library destination")
            continue
        if _file_id(old) != identity:
            raise LibraryError("library identity changed during move")
        os.rename(old, new)
    _fsync_directory(source)
    _fsync_directory(destination)


def _rollback(root: Path, reload: Callable[[], None], allowed: set[str]) -> None:
    """Reverse an interrupted move before accepting new archive operations."""
    trash = trash_root(root)
    journal = trash / ".pending"
    if not _regular_readonly(journal) or journal.stat().st_size > 4096:
        raise LibraryError("unsafe library recovery record")
    record = json.loads(journal.read_bytes())
    key, restore, files = record["key"], record["restore"], record["files"]
    if key not in allowed or not isinstance(restore, bool):
        raise LibraryError("unrecognized library recovery record")
    active = _active_link(root, key).name
    if set(files) not in ({active}, {active, key}):
        raise LibraryError("invalid library recovery paths")
    source, destination = (root, trash) if restore else (trash, root)
    _move(source, destination, dict(reversed(files.items())))
    reload()
    journal.unlink()
    _fsync_directory(trash)


def recover_library_move(root: Path, allowed: set[str], reload: Callable[[], None]) -> None:
    """Reconcile a durable move journal on startup while holding the acquisition lease."""
    if root.exists() and os.path.lexists(trash_root(root) / ".pending"):
        with mutation_lease(root):
            _rollback(root, reload, allowed)


def relocate_library(root: Path, key: str, *, restore: bool, reload: Callable[[], None]) -> None:
    """Move an entire library under the caller's lease, retaining a durable undo record."""
    trash = trash_root(root)
    trash.mkdir(mode=0o700, parents=True, exist_ok=True)
    _fsync_directory(root)
    _fsync_directory(trash.parent)
    journal = trash / ".pending"
    if os.path.lexists(journal):
        raise LibraryError("pending library recovery requires a manager restart")
    source, destination = (trash, root) if restore else (root, trash)
    names = [_active_link(source, key).name]
    if (source / key).is_dir():
        names.append(key)
    if restore:
        names.reverse()
    files = {name: _file_id(source / name) for name in names}
    with tempfile.NamedTemporaryFile(dir=trash, mode="w", delete=False) as stream:
        json.dump({"key": key, "restore": restore, "files": files}, stream)
        stream.flush()
        os.fchmod(stream.fileno(), 0o400)
        os.fsync(stream.fileno())
    os.replace(stream.name, journal)
    _fsync_directory(trash)
    try:
        _move(source, destination, files)
        reload()
    except Exception as error:
        try:
            _rollback(root, reload, {key})
        except Exception as recovery:
            raise LibraryError("library rollback needs operator verification") from recovery
        raise LibraryError("library change failed; previous state preserved") from error
    journal.unlink()
    _fsync_directory(trash)
