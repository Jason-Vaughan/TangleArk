"""Installed-library inventory and recoverable lifecycle operations."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tangleark.registry import (
    load_and_validate_registry,
    normalize_collection_identity,
    structured_version,
)

_IDENTITY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_MANIFEST_BYTES = 1_048_576
_MAX_VALIDATION_REPORT_BYTES = 16_777_216
_SERVING_DIRECTORY_MODE = 0o755
_IMMUTABLE_EVIDENCE_MODE = 0o444


class LibraryError(RuntimeError):
    """Raised when a library lifecycle operation is unsafe."""


@dataclass(frozen=True)
class InstalledSnapshot:
    """One validated archive snapshot on local storage."""

    collection_id: str
    version: str
    path: Path
    size_bytes: int
    active: bool


@dataclass(frozen=True)
class _ValidatedSnapshotHandle:
    """Descriptors binding one complete evidence set through activation."""

    snapshot: InstalledSnapshot
    digest: str
    collection_descriptor: int
    directory_descriptor: int
    manifest_descriptor: int
    manifest_size: int
    manifest_digest: str
    report_descriptor: int
    report_size: int
    report_digest: str
    archive_descriptor: int


def adopt_snapshot(
    archive_root: Path,
    source_directory: Path,
    collection_id: str,
    version: str,
    *,
    activate: bool = False,
    replace_active_path: Path | None = None,
    before_commit: Callable[[], None] | None = None,
) -> InstalledSnapshot:
    """Adopt a previously verified snapshot under the archive-wide mutation lease."""
    with mutation_lease(archive_root):
        return _adopt_snapshot_locked(
            archive_root,
            source_directory,
            collection_id,
            version,
            activate=activate,
            replace_active_path=replace_active_path,
            before_commit=before_commit,
        )


def _adopt_snapshot_locked(
    archive_root: Path,
    source_directory: Path,
    collection_id: str,
    version: str,
    *,
    activate: bool = False,
    replace_active_path: Path | None = None,
    cancel_requested: Callable[[], bool] | None = None,
    before_commit: Callable[[], None] | None = None,
) -> InstalledSnapshot:
    """Adopt a previously verified snapshot into a new, read-only inode.

    The source manifest and zimcheck report remain the integrity evidence. Adoption validates
    that bounded evidence while streaming a digest-bound local copy. It does not download or
    re-run zimcheck over the archive.
    """
    _validate_identity(collection_id)
    _validate_identity(version)
    root = _safe_root(archive_root)
    source = source_directory
    if not source.is_dir() or source.is_symlink():
        raise LibraryError(f"source snapshot must be a real directory: {source}")
    source = source.resolve()
    manifest_path = source / "manifest.json"
    report_path = source / "zimcheck-report.json"
    manifest_bytes = _bounded_regular_file(manifest_path, _MAX_MANIFEST_BYTES, "manifest")
    report_bytes = _bounded_regular_file(
        report_path, _MAX_VALIDATION_REPORT_BYTES, "zimcheck report"
    )
    try:
        manifest = json.loads(manifest_bytes)
    except (UnicodeDecodeError, ValueError) as error:
        raise LibraryError("source manifest is not valid UTF-8 JSON") from error
    if not isinstance(manifest, dict):
        raise LibraryError("source manifest must be a JSON object")
    if manifest.get("collection_id") != collection_id or manifest.get("version") != version:
        raise LibraryError("source manifest identity does not match the requested snapshot")
    filename = manifest.get("filename")
    size_bytes = manifest.get("size_bytes")
    digest = manifest.get("sha256")
    zimcheck = manifest.get("zimcheck")
    if (
        manifest.get("schema_version") != 1
        or manifest.get("zimcheck_version") != "3.8.0"
        or not isinstance(filename, str)
        or Path(filename).name != filename
        or not filename.endswith(".zim")
        or not isinstance(size_bytes, int)
        or isinstance(size_bytes, bool)
        or size_bytes < 1
        or not isinstance(digest, str)
        or not _SHA256.fullmatch(digest)
        or not isinstance(zimcheck, dict)
        or zimcheck.get("policy") != "tangleark-official-zim-v1"
        or zimcheck.get("hard_gate_passed") is not True
        or zimcheck.get("report_filename") != report_path.name
        or zimcheck.get("report_sha256") != hashlib.sha256(report_bytes).hexdigest()
    ):
        raise LibraryError("source manifest lacks complete verified snapshot evidence")
    archive = source / filename
    if not archive.is_file() or archive.is_symlink() or archive.stat().st_size != size_bytes:
        raise LibraryError("source ZIM does not match the verified manifest size")
    candidates = [path for path in source.glob("*.zim") if path.is_file()]
    if len(candidates) != 1 or candidates[0] != archive:
        raise LibraryError("source snapshot must contain exactly one manifest-bound ZIM")
    source_stat = archive.stat()
    if source_stat.st_dev != root.stat().st_dev:
        raise LibraryError("source and archive root must be on the same filesystem")
    if replace_active_path is not None and not activate:
        raise LibraryError("--replace-active-path requires --activate")
    legacy: Path | None = None
    if replace_active_path is not None:
        legacy = replace_active_path
        if legacy.parent.resolve() != root or legacy.is_symlink() or not legacy.is_file():
            raise LibraryError("replaced active path must be a real file in the archive root")
        if not os.path.samefile(archive, legacy):
            raise LibraryError("replaced active path does not expose the adopted ZIM inode")
        active = _active_link(root, collection_id)
        if active.exists():
            raise LibraryError(f"active path already exists: {active}")

    collection_root = root / collection_id
    if collection_root.exists() and (collection_root.is_symlink() or not collection_root.is_dir()):
        raise LibraryError(f"collection path is unsafe: {collection_root}")
    collection_root.mkdir(exist_ok=True)
    os.chmod(collection_root, _SERVING_DIRECTORY_MODE)
    target = collection_root / version
    if target.exists():
        raise LibraryError(f"refusing to replace existing snapshot: {target}")
    required_free = size_bytes + len(manifest_bytes) + len(report_bytes) + 16_777_216
    if shutil.disk_usage(root).free < required_free:
        raise LibraryError(
            f"insufficient free space for safe adoption: {required_free} bytes required"
        )
    temporary: Path | None = None
    try:
        temporary = Path(tempfile.mkdtemp(prefix=f".{version}.adopt-", dir=collection_root))
        adopted_archive = temporary / filename
        _copy_verified_zim(
            archive,
            adopted_archive,
            digest,
            cancel_requested=cancel_requested,
        )
        adopted_manifest = temporary / manifest_path.name
        adopted_report = temporary / report_path.name
        adopted_manifest.write_bytes(manifest_bytes)
        adopted_report.write_bytes(report_bytes)
        os.chmod(adopted_manifest, _IMMUTABLE_EVIDENCE_MODE)
        os.chmod(adopted_report, _IMMUTABLE_EVIDENCE_MODE)
        for path in temporary.iterdir():
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
        # tempfile.mkdtemp deliberately creates private 0700 staging. Only after every
        # immutable byte is complete and durable may the directory become Kiwix-readable.
        os.chmod(temporary, _SERVING_DIRECTORY_MODE)
        _fsync_directory(temporary)
        if cancel_requested is not None and cancel_requested():
            raise LibraryError("snapshot adoption cancelled")
        if before_commit is not None:
            before_commit()
        os.replace(temporary, target)
        _fsync_directory(collection_root)
    except (OSError, LibraryError) as error:
        if temporary is not None:
            shutil.rmtree(temporary, ignore_errors=True)
        raise LibraryError(f"cannot adopt verified snapshot: {error}") from error
    except Exception:
        if temporary is not None:
            shutil.rmtree(temporary, ignore_errors=True)
        raise

    try:
        if activate:
            activate_snapshot(root, collection_id, version)
    except (OSError, LibraryError) as error:
        raise LibraryError(
            "snapshot was adopted but activation did not complete cleanly; inspect the active "
            f"link before retrying: {error}"
        ) from error
    return _snapshot(root, collection_id, version)


def catalog(registry_path: Path, archive_root: Path) -> list[dict[str, Any]]:
    """Combine offered collections with locally installed immutable snapshots."""
    registry = load_and_validate_registry(registry_path)
    installed = inventory(archive_root)
    categories = {category["id"]: category for category in registry["categories"]}
    by_collection: dict[str, list[InstalledSnapshot]] = {}
    for snapshot in installed:
        identity = normalize_collection_identity(snapshot.collection_id)
        by_collection.setdefault(identity, []).append(snapshot)
    result = []
    for collection in registry["collections"]:
        identities = {
            normalize_collection_identity(collection["identity"]),
            normalize_collection_identity(collection["id"]),
        }
        snapshots = sorted(
            [snapshot for identity in identities for snapshot in by_collection.get(identity, [])],
            key=lambda item: structured_version(item.version),
            reverse=True,
        )
        newest_installed = structured_version(snapshots[0].version) if snapshots else None
        result.append(
            {
                **collection,
                "category": categories[collection["category_id"]],
                "installed": [
                    {
                        "collection_id": item.collection_id,
                        "version": item.version,
                        "size_bytes": item.size_bytes,
                        "active": item.active,
                    }
                    for item in snapshots
                ],
                "active_version": next((item.version for item in snapshots if item.active), None),
                "update_available": newest_installed is not None
                and structured_version(collection["version"]) > newest_installed,
            }
        )
    return result


def inventory(archive_root: Path) -> list[InstalledSnapshot]:
    """Read only snapshots whose immutable bytes still match all stored evidence."""
    if not archive_root.exists():
        return []
    root = _safe_root(archive_root)
    snapshots: list[InstalledSnapshot] = []
    for manifest in root.glob("*/*/manifest.json"):
        collection_directory = manifest.parent.parent
        version_directory = manifest.parent
        if (
            collection_directory.name.startswith(".")
            or version_directory.name.startswith(".")
            or manifest.is_symlink()
            or version_directory.is_symlink()
            or collection_directory.is_symlink()
        ):
            continue
        try:
            snapshots.append(
                _validate_installed_snapshot(
                    root, collection_directory.name, version_directory.name
                )
            )
        except (LibraryError, OSError, ValueError, TypeError):
            continue
    return snapshots


def activate_snapshot(archive_root: Path, collection_id: str, version: str) -> str | None:
    """Atomically point Kiwix's root-level active file at an immutable snapshot."""
    root = _safe_root(archive_root)
    link = _active_link(root, collection_id)
    previous = active_version(root, collection_id)
    temporary = root / f".{link.name}.tmp"
    temporary.unlink(missing_ok=True)
    handle = _open_validated_snapshot(root, collection_id, version)
    try:
        before = os.fstat(handle.archive_descriptor)
        os.link(handle.snapshot.path, temporary, follow_symlinks=False)
        linked = temporary.stat(follow_symlinks=False)
        if (before.st_dev, before.st_ino) != (linked.st_dev, linked.st_ino):
            raise LibraryError("snapshot identity changed during activation")
        _verify_archive_descriptor(
            handle.archive_descriptor,
            expected_size=handle.snapshot.size_bytes,
            expected_digest=handle.digest,
            require_read_only=True,
        )
        _verify_evidence_descriptor(
            handle.manifest_descriptor,
            expected_size=handle.manifest_size,
            expected_digest=handle.manifest_digest,
            label="manifest",
        )
        _verify_evidence_descriptor(
            handle.report_descriptor,
            expected_size=handle.report_size,
            expected_digest=handle.report_digest,
            label="zimcheck report",
        )
        os.replace(temporary, link)
    finally:
        _close_validated_snapshot(handle)
        temporary.unlink(missing_ok=True)
    _fsync_directory(root)
    return previous


def deactivate_snapshot(archive_root: Path, collection_id: str, version: str) -> None:
    """Remove a collection from the active Kiwix root without deleting its snapshot."""
    root = _safe_root(archive_root)
    snapshot = _snapshot(root, collection_id, version)
    link = _active_link(root, collection_id)
    if not link.is_file() or link.is_symlink() or not os.path.samefile(snapshot.path, link):
        raise LibraryError("snapshot is not active")
    link.unlink()
    _fsync_directory(root)


def active_version(archive_root: Path, collection_id: str) -> str | None:
    """Return the version whose inode is exposed at the active root link."""
    root = _safe_root(archive_root)
    link = _active_link(root, collection_id)
    if not link.exists():
        return None
    if link.is_symlink() or not link.is_file():
        raise LibraryError(f"active path is unsafe: {link}")
    for snapshot in inventory(root):
        if snapshot.collection_id == collection_id and os.path.samefile(snapshot.path, link):
            return snapshot.version
    raise LibraryError(f"active file does not match an installed snapshot: {link}")


def move_to_trash(archive_root: Path, collection_id: str, version: str) -> Path:
    """Move an inactive snapshot into recoverable trash outside inventory discovery."""
    root = _safe_root(archive_root)
    snapshot = _snapshot(root, collection_id, version)
    if snapshot.active:
        raise LibraryError("refusing to remove the active snapshot; activate another version first")
    source = snapshot.path.parent
    trash = root / ".trash"
    if trash.exists() and (trash.is_symlink() or not trash.is_dir()):
        raise LibraryError(f"trash path is unsafe: {trash}")
    trash.mkdir(exist_ok=True)
    destination = (
        trash / f"{collection_id}_{version}_{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}"
    )
    if destination.exists():
        raise LibraryError(f"trash destination already exists: {destination}")
    os.replace(source, destination)
    _fsync_directory(trash)
    return destination


@contextmanager
def mutation_lease(archive_root: Path) -> Iterator[None]:
    """Acquire the same archive-wide lease used by acquisition, without waiting."""
    root = _safe_root(archive_root)
    lock_path = root / ".tangleark-acquire.lock"
    try:
        with lock_path.open("a+b") as stream:
            try:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise LibraryError("another archive mutation is already running") from error
            try:
                yield
            finally:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
    except OSError as error:
        raise LibraryError(f"cannot acquire archive mutation lease: {error}") from error


def _snapshot(root: Path, collection_id: str, version: str) -> InstalledSnapshot:
    matches = [
        item
        for item in inventory(root)
        if item.collection_id == collection_id and item.version == version
    ]
    if len(matches) != 1:
        raise LibraryError(f"snapshot does not exist uniquely: {collection_id} {version}")
    return matches[0]


def _validate_installed_snapshot(root: Path, collection_id: str, version: str) -> InstalledSnapshot:
    """Revalidate identity, evidence, bytes, and mode for one installed snapshot."""
    handle = _open_validated_snapshot(root, collection_id, version)
    try:
        return handle.snapshot
    finally:
        _close_validated_snapshot(handle)


def _open_validated_snapshot(
    root: Path, collection_id: str, version: str
) -> _ValidatedSnapshotHandle:
    """Open and validate one snapshot without dropping its directory or archive identity."""
    _validate_identity(collection_id)
    _validate_identity(version)
    collection = root / collection_id
    directory = root / collection_id / version
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    collection_descriptor = -1
    directory_descriptor = -1
    manifest_descriptor = -1
    report_descriptor = -1
    archive_descriptor = -1
    try:
        collection_descriptor = os.open(collection, directory_flags)
        collection_before = os.fstat(collection_descriptor)
        directory_descriptor = os.open(version, directory_flags, dir_fd=collection_descriptor)
        directory_before = os.fstat(directory_descriptor)
        manifest_bytes, manifest_descriptor = _open_bounded_regular_file_at(
            directory_descriptor, "manifest.json", _MAX_MANIFEST_BYTES, "manifest"
        )
        report_bytes, report_descriptor = _open_bounded_regular_file_at(
            directory_descriptor,
            "zimcheck-report.json",
            _MAX_VALIDATION_REPORT_BYTES,
            "zimcheck report",
        )
        try:
            manifest = json.loads(manifest_bytes)
        except (UnicodeDecodeError, ValueError) as error:
            raise LibraryError("installed manifest is not valid UTF-8 JSON") from error
        if not isinstance(manifest, dict):
            raise LibraryError("installed manifest must be a JSON object")
        filename = manifest.get("filename")
        size_bytes = manifest.get("size_bytes")
        digest = manifest.get("sha256")
        zimcheck = manifest.get("zimcheck")
        if (
            manifest.get("schema_version") != 1
            or manifest.get("collection_id") != collection_id
            or manifest.get("version") != version
            or manifest.get("zimcheck_version") != "3.8.0"
            or not isinstance(filename, str)
            or Path(filename).name != filename
            or not filename.endswith(".zim")
            or not isinstance(size_bytes, int)
            or isinstance(size_bytes, bool)
            or size_bytes < 1
            or not isinstance(digest, str)
            or not _SHA256.fullmatch(digest)
            or not isinstance(zimcheck, dict)
            or zimcheck.get("policy") != "tangleark-official-zim-v1"
            or zimcheck.get("hard_gate_passed") is not True
            or zimcheck.get("report_filename") != "zimcheck-report.json"
            or zimcheck.get("report_sha256") != hashlib.sha256(report_bytes).hexdigest()
        ):
            raise LibraryError("installed snapshot lacks complete verified evidence")
        candidates = [name for name in os.listdir(directory_descriptor) if name.endswith(".zim")]
        if candidates != [filename]:
            raise LibraryError("installed snapshot must contain exactly one manifest-bound ZIM")
        archive = directory / filename
        archive_descriptor = os.open(
            filename,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=directory_descriptor,
        )
        _verify_archive_descriptor(
            archive_descriptor,
            expected_size=size_bytes,
            expected_digest=digest,
            require_read_only=True,
        )
        collection_after = os.fstat(collection_descriptor)
        directory_after = os.fstat(directory_descriptor)
        collection_path = os.stat(collection, follow_symlinks=False)
        directory_path = os.stat(directory, follow_symlinks=False)
        if (
            _file_identity(collection_before) != _file_identity(collection_after)
            or _file_identity(directory_before) != _file_identity(directory_after)
            or (collection_after.st_dev, collection_after.st_ino)
            != (collection_path.st_dev, collection_path.st_ino)
            or (directory_after.st_dev, directory_after.st_ino)
            != (directory_path.st_dev, directory_path.st_ino)
        ):
            raise LibraryError("installed snapshot directory changed during validation")
        archive_stat = os.fstat(archive_descriptor)
        link = _active_link(root, collection_id)
        try:
            link_stat = os.stat(link, follow_symlinks=False)
            active = stat.S_ISREG(link_stat.st_mode) and (
                link_stat.st_dev,
                link_stat.st_ino,
            ) == (archive_stat.st_dev, archive_stat.st_ino)
        except FileNotFoundError:
            active = False
        snapshot = InstalledSnapshot(
            collection_id=collection_id,
            version=version,
            path=archive,
            size_bytes=size_bytes,
            active=active,
        )
        return _ValidatedSnapshotHandle(
            snapshot=snapshot,
            digest=digest,
            collection_descriptor=collection_descriptor,
            directory_descriptor=directory_descriptor,
            manifest_descriptor=manifest_descriptor,
            manifest_size=len(manifest_bytes),
            manifest_digest=hashlib.sha256(manifest_bytes).hexdigest(),
            report_descriptor=report_descriptor,
            report_size=len(report_bytes),
            report_digest=hashlib.sha256(report_bytes).hexdigest(),
            archive_descriptor=archive_descriptor,
        )
    except OSError as error:
        if archive_descriptor >= 0:
            os.close(archive_descriptor)
        if report_descriptor >= 0:
            os.close(report_descriptor)
        if manifest_descriptor >= 0:
            os.close(manifest_descriptor)
        if directory_descriptor >= 0:
            os.close(directory_descriptor)
        if collection_descriptor >= 0:
            os.close(collection_descriptor)
        raise LibraryError(f"cannot validate installed snapshot: {error}") from error
    except Exception:
        if archive_descriptor >= 0:
            os.close(archive_descriptor)
        if report_descriptor >= 0:
            os.close(report_descriptor)
        if manifest_descriptor >= 0:
            os.close(manifest_descriptor)
        if directory_descriptor >= 0:
            os.close(directory_descriptor)
        if collection_descriptor >= 0:
            os.close(collection_descriptor)
        raise


def _close_validated_snapshot(handle: _ValidatedSnapshotHandle) -> None:
    """Close every descriptor retained to bind a validated snapshot."""
    os.close(handle.archive_descriptor)
    os.close(handle.report_descriptor)
    os.close(handle.manifest_descriptor)
    os.close(handle.directory_descriptor)
    os.close(handle.collection_descriptor)


def _verify_archive_descriptor(
    descriptor: int,
    *,
    expected_size: int,
    expected_digest: str,
    require_read_only: bool,
) -> None:
    """Hash one exact descriptor and reject concurrent mutation or writable mode."""
    before = os.fstat(descriptor)
    if not stat.S_ISREG(before.st_mode):
        raise LibraryError("installed ZIM must be a regular file")
    if require_read_only and before.st_mode & 0o222:
        raise LibraryError("installed ZIM must be read-only")
    digest = hashlib.sha256()
    os.lseek(descriptor, 0, os.SEEK_SET)
    while chunk := os.read(descriptor, 1024 * 1024):
        digest.update(chunk)
    after = os.fstat(descriptor)
    if _file_identity(before) != _file_identity(after):
        raise LibraryError("installed ZIM changed during integrity validation")
    if after.st_size != expected_size:
        raise LibraryError("installed ZIM size does not match the verified manifest")
    if digest.hexdigest() != expected_digest:
        raise LibraryError("installed ZIM SHA-256 does not match the verified manifest")


def _verify_evidence_descriptor(
    descriptor: int, *, expected_size: int, expected_digest: str, label: str
) -> None:
    """Revalidate the exact evidence inode retained through activation."""
    before = os.fstat(descriptor)
    digest = hashlib.sha256()
    os.lseek(descriptor, 0, os.SEEK_SET)
    while chunk := os.read(descriptor, 1024 * 1024):
        digest.update(chunk)
    after = os.fstat(descriptor)
    if (
        not stat.S_ISREG(after.st_mode)
        or _file_identity(before) != _file_identity(after)
        or after.st_size != expected_size
        or digest.hexdigest() != expected_digest
    ):
        raise LibraryError(f"installed {label} changed during activation")


def _active_link(root: Path, collection_id: str) -> Path:
    _validate_identity(collection_id)
    return root / f"active-{collection_id}.zim"


def _safe_root(path: Path) -> Path:
    if not path.is_dir() or path.is_symlink():
        raise LibraryError(f"archive root must be a real directory: {path}")
    return path.resolve()


def _bounded_regular_file(path: Path, limit: int, label: str) -> bytes:
    """Read one stable no-follow evidence descriptor with a strict size bound."""
    descriptor = -1
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise LibraryError(f"source {label} must be a real file")
        if before.st_size > limit:
            raise LibraryError(f"source {label} exceeds the {limit}-byte limit")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            payload = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
    except OSError as error:
        raise LibraryError(f"cannot read source {label}: {error}") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if len(payload) > limit:
        raise LibraryError(f"source {label} exceeds the {limit}-byte limit")
    if _file_identity(before) != _file_identity(after) or len(payload) != before.st_size:
        raise LibraryError(f"source {label} changed during validation")
    return payload


def _open_bounded_regular_file_at(
    directory_descriptor: int, name: str, limit: int, label: str
) -> tuple[bytes, int]:
    """Read and retain stable bounded evidence from a validated directory."""
    descriptor = -1
    try:
        descriptor = os.open(
            name,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=directory_descriptor,
        )
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise LibraryError(f"installed {label} must be a real file")
        if before.st_size > limit:
            raise LibraryError(f"installed {label} exceeds the {limit}-byte limit")
        payload = os.read(descriptor, limit + 1)
        after = os.fstat(descriptor)
        if len(payload) > limit:
            raise LibraryError(f"installed {label} exceeds the {limit}-byte limit")
        if _file_identity(before) != _file_identity(after) or len(payload) != before.st_size:
            raise LibraryError(f"installed {label} changed during validation")
        return payload, descriptor
    except OSError as error:
        if descriptor >= 0:
            os.close(descriptor)
        raise LibraryError(f"cannot read installed {label}: {error}") from error
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        raise


def _copy_verified_zim(
    source: Path,
    destination: Path,
    expected_digest: str,
    *,
    cancel_requested: Callable[[], bool] | None = None,
) -> None:
    """Copy and hash a stable source into a new read-only inode."""
    digest = hashlib.sha256()
    source_descriptor = -1
    destination_descriptor = -1
    try:
        source_descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        destination_descriptor = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        before = os.fstat(source_descriptor)
        with (
            os.fdopen(source_descriptor, "rb") as source_stream,
            os.fdopen(destination_descriptor, "wb") as destination_stream,
        ):
            source_descriptor = -1
            destination_descriptor = -1
            copied = 0
            for chunk in iter(lambda: source_stream.read(1024 * 1024), b""):
                if cancel_requested is not None and cancel_requested():
                    raise LibraryError("snapshot adoption cancelled")
                digest.update(chunk)
                destination_stream.write(chunk)
                copied += len(chunk)
            destination_stream.flush()
            after = os.fstat(source_stream.fileno())
            destination_stat = os.fstat(destination_stream.fileno())
            if _file_identity(before) != _file_identity(after):
                raise LibraryError("source ZIM changed during verified copy")
            if copied != before.st_size or destination_stat.st_size != before.st_size:
                raise LibraryError("verified ZIM copy has an unexpected size")
            if digest.hexdigest() != expected_digest:
                raise LibraryError("source ZIM SHA-256 does not match the verified manifest")
            os.fchmod(destination_stream.fileno(), 0o444)
            os.fsync(destination_stream.fileno())
    except OSError as error:
        raise LibraryError(f"cannot copy source ZIM: {error}") from error
    finally:
        if source_descriptor >= 0:
            os.close(source_descriptor)
        if destination_descriptor >= 0:
            os.close(destination_descriptor)


def _file_identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    """Return inode and mutation-sensitive metadata used across adoption checks."""
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _validate_identity(value: str) -> None:
    if not _IDENTITY.fullmatch(value) or value in {".", ".."}:
        raise LibraryError("invalid snapshot identity")


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
