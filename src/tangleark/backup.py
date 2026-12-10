"""Safe backup planning, target validation, execution, and resilience reporting."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import secrets
import stat
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Callable, Sequence
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class BackupError(RuntimeError):
    """Raised when backup configuration or execution fails closed."""


@dataclass(frozen=True)
class BackupConfig:
    """Describe archive and state backups without containing credentials."""

    archive_source: Path
    target_mount: Path
    restic_repository: Path
    restic_sources: tuple[Path, ...]
    restic_excludes: Path
    source_physical_device: str = "source-device"
    target_physical_device: str = "target-device"
    restic_source_physical_devices: tuple[str, ...] = ()

    @property
    def archive_destination(self) -> Path:
        """Return the immutable-archive destination below the target mount."""
        return self.target_mount / "archives"

    @property
    def receipt_path(self) -> Path:
        """Return the successful-backup receipt stored on the target."""
        return self.target_mount / ".tangleark" / "backup-receipt.json"


@dataclass(frozen=True)
class BackupPlan:
    """Hold argv-safe rsync and restic commands for one backup attempt."""

    rsync: tuple[str, ...]
    restic: tuple[str, ...]
    dry_run: bool


@dataclass(frozen=True)
class ResilienceStatus:
    """Represent machine-readable backup resilience state."""

    state: str
    resilient_to_source_disk_failure: bool
    target_verified: bool
    backup_successful: bool
    restore_tested: bool
    reasons: tuple[str, ...]
    completed_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable status mapping."""
        data = asdict(self)
        data["reasons"] = list(self.reasons)
        return data

    def human(self) -> str:
        """Return an operator-facing status with no resilience ambiguity."""
        if self.state == "single_copy":
            return "SINGLE COPY — not resilient to source-disk failure. " + "; ".join(self.reasons)
        return (
            "BACKUP PRESENT — independent target and successful backup verified; "
            "restore exercise still pending."
        )


MountChecker = Callable[[Path], bool]
DeviceGetter = Callable[[Path], int]
PhysicalDeviceGetter = Callable[[Path], str]
Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class TargetAnchor:
    """Hold an open target root and its stable identity."""

    descriptor: int
    identity: tuple[int, int]
    path: Path


@dataclass(frozen=True)
class StorageAnchor:
    """Hold one no-follow directory below the target root."""

    descriptor: int
    path: Path


def _paths_overlap(first: Path, second: Path) -> bool:
    """Return whether two resolved paths contain one another."""
    first = first.resolve()
    second = second.resolve()
    return first == second or first in second.parents or second in first.parents


def _configuration_digest(config: BackupConfig) -> str:
    """Bind a receipt to the exact canonical backup definition."""
    document = {
        "archive_source": str(config.archive_source.resolve()),
        "target_mount": str(config.target_mount.resolve()),
        "restic_repository": str(config.restic_repository.resolve()),
        "restic_sources": sorted(str(path.resolve()) for path in config.restic_sources),
        "restic_excludes": str(config.restic_excludes.resolve()),
        "restic_excludes_sha256": _file_sha256(config.restic_excludes),
        "source_physical_device": config.source_physical_device,
        "target_physical_device": config.target_physical_device,
        "restic_source_physical_devices": list(config.restic_source_physical_devices),
    }
    payload = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def _file_sha256(path: Path) -> str:
    """Hash one file without loading large archives into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(8 * 1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _descriptor_sha256(descriptor: int) -> str:
    """Hash an already opened regular file descriptor."""
    digest = hashlib.sha256()
    while chunk := os.read(descriptor, 8 * 1024 * 1024):
        digest.update(chunk)
    return digest.hexdigest()


def _archive_inventory_from_descriptor(descriptor: int) -> list[dict[str, object]]:
    """Describe a directory tree without reopening its mutable root pathname."""
    root_stat = os.fstat(descriptor)
    root_device = root_stat.st_dev
    inventory: list[dict[str, object]] = [
        {
            "path": ".",
            "type": "directory",
            "mode": stat.S_IMODE(root_stat.st_mode),
            "uid": root_stat.st_uid,
            "gid": root_stat.st_gid,
        }
    ]
    hardlinks: dict[tuple[int, int], list[dict[str, object]]] = {}
    for current, directory_names, file_names, current_descriptor in os.fwalk(
        ".", follow_symlinks=False, dir_fd=descriptor
    ):
        current_path = Path(current)
        retained_directories: list[str] = []
        for name in sorted(directory_names):
            relative = (current_path / name).as_posix().removeprefix("./")
            path_stat = os.stat(name, dir_fd=current_descriptor, follow_symlinks=False)
            if stat.S_ISLNK(path_stat.st_mode):
                inventory.append(
                    {
                        "path": relative,
                        "type": "symlink",
                        "target": os.readlink(name, dir_fd=current_descriptor),
                        "mode": stat.S_IMODE(path_stat.st_mode),
                        "uid": path_stat.st_uid,
                        "gid": path_stat.st_gid,
                    }
                )
            elif path_stat.st_dev != root_device:
                continue
            else:
                inventory.append(
                    {
                        "path": relative,
                        "type": "directory",
                        "mode": stat.S_IMODE(path_stat.st_mode),
                        "uid": path_stat.st_uid,
                        "gid": path_stat.st_gid,
                    }
                )
                retained_directories.append(name)
        directory_names[:] = retained_directories
        for name in sorted(file_names):
            relative = (current_path / name).as_posix().removeprefix("./")
            path_stat = os.stat(name, dir_fd=current_descriptor, follow_symlinks=False)
            if stat.S_ISLNK(path_stat.st_mode):
                inventory.append(
                    {
                        "path": relative,
                        "type": "symlink",
                        "target": os.readlink(name, dir_fd=current_descriptor),
                        "mode": stat.S_IMODE(path_stat.st_mode),
                        "uid": path_stat.st_uid,
                        "gid": path_stat.st_gid,
                    }
                )
            elif path_stat.st_dev != root_device:
                continue
            elif stat.S_ISREG(path_stat.st_mode):
                file_descriptor = os.open(
                    name,
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=current_descriptor,
                )
                try:
                    content_sha256 = _descriptor_sha256(file_descriptor)
                finally:
                    os.close(file_descriptor)
                entry = {
                    "path": relative,
                    "type": "file",
                    "size": path_stat.st_size,
                    "mtime_s": path_stat.st_mtime_ns // 1_000_000_000,
                    "sha256": content_sha256,
                    "mode": stat.S_IMODE(path_stat.st_mode),
                    "uid": path_stat.st_uid,
                    "gid": path_stat.st_gid,
                }
                inventory.append(entry)
                hardlinks.setdefault((path_stat.st_dev, path_stat.st_ino), []).append(entry)
            else:
                raise BackupError(
                    f"backup source contains an unsupported filesystem object: {relative}"
                )
    for entries in hardlinks.values():
        if len(entries) > 1:
            group = min(str(entry["path"]) for entry in entries)
            for entry in entries:
                entry["hardlink_group"] = group
    return inventory


def _archive_inventory(root: Path) -> list[dict[str, object]]:
    """Describe one filesystem's content and portable POSIX metadata evidence."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(root, flags)
    try:
        return _archive_inventory_from_descriptor(descriptor)
    finally:
        os.close(descriptor)


def _source_inventories(sources: Sequence[Path]) -> list[dict[str, object]]:
    """Bind restic's configured source contents to the successful receipt."""
    inventories: list[dict[str, object]] = []
    for configured_source in sorted(sources, key=lambda path: str(path.resolve())):
        if configured_source.is_symlink():
            raise BackupError(
                f"configured restic source must not be a symlink: {configured_source}"
            )
        source = configured_source.resolve()
        if source.is_dir():
            inventory = _archive_inventory(source)
        elif source.is_file():
            source_stat = source.stat()
            inventory = [
                {
                    "path": ".",
                    "type": "file",
                    "size": source_stat.st_size,
                    "mtime_s": source_stat.st_mtime_ns // 1_000_000_000,
                    "sha256": _file_sha256(source),
                    "mode": stat.S_IMODE(source_stat.st_mode),
                    "uid": source_stat.st_uid,
                    "gid": source_stat.st_gid,
                }
            ]
        else:
            raise BackupError(f"restic source is missing or unsafe: {source}")
        inventories.append({"source": str(source), "inventory": inventory})
    return inventories


def _snapshot_id(stdout: str) -> str:
    """Extract the snapshot identifier from restic's JSON event stream."""
    for line in reversed(stdout.splitlines()):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and isinstance(event.get("snapshot_id"), str):
            snapshot_id = event["snapshot_id"].strip()
            if snapshot_id:
                return snapshot_id
    raise BackupError("restic backup succeeded without reporting a snapshot identifier")


def _expand_path(value: object, *, field: str, base: Path) -> Path:
    """Validate and expand one configured path relative to the config file."""
    if not isinstance(value, str) or not value.strip():
        raise BackupError(f"{field} must be a non-empty path string")
    expanded = os.path.expandvars(os.path.expanduser(value))
    if "$" in expanded:
        raise BackupError(f"{field} contains an unresolved environment variable: {value}")
    path = Path(expanded)
    return path.resolve() if path.is_absolute() else (base / path).resolve()


def load_backup_config(path: Path) -> BackupConfig:
    """Load a credential-free TOML backup definition from *path*."""
    try:
        with path.open("rb") as stream:
            document = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise BackupError(f"cannot load backup configuration {path}: {error}") from error

    backup = document.get("backup")
    if not isinstance(backup, dict):
        raise BackupError("backup configuration must contain a [backup] table")
    allowed = {
        "archive_source",
        "target_mount",
        "restic_repository",
        "restic_sources",
        "restic_excludes",
        "source_physical_device",
        "target_physical_device",
        "restic_source_physical_devices",
    }
    unknown = sorted(set(backup) - allowed)
    if unknown:
        raise BackupError(f"unknown backup configuration field(s): {', '.join(unknown)}")

    sources = backup.get("restic_sources")
    if not isinstance(sources, list) or not sources:
        raise BackupError("restic_sources must be a non-empty array of paths")
    source_devices = backup.get("restic_source_physical_devices")
    if (
        not isinstance(source_devices, list)
        or len(source_devices) != len(sources)
        or not all(isinstance(value, str) and value.strip() for value in source_devices)
    ):
        raise BackupError(
            "restic_source_physical_devices must name one device for each restic source"
        )
    base = path.resolve().parent
    return BackupConfig(
        archive_source=_expand_path(
            backup.get("archive_source"), field="archive_source", base=base
        ),
        target_mount=_expand_path(backup.get("target_mount"), field="target_mount", base=base),
        restic_repository=_expand_path(
            backup.get("restic_repository"), field="restic_repository", base=base
        ),
        restic_sources=tuple(
            _expand_path(value, field="restic_sources", base=base) for value in sources
        ),
        restic_excludes=_expand_path(
            backup.get("restic_excludes"), field="restic_excludes", base=base
        ),
        source_physical_device=str(backup.get("source_physical_device", "")).strip(),
        target_physical_device=str(backup.get("target_physical_device", "")).strip(),
        restic_source_physical_devices=tuple(value.strip() for value in source_devices),
    )


def build_backup_plan(config: BackupConfig, *, dry_run: bool = True) -> BackupPlan:
    """Build shell-free rsync and restic argv with non-destructive defaults."""
    rsync = [
        "rsync",
        "--archive",
        "--hard-links",
        "--checksum",
        "--one-file-system",
        "--one-file-system",
        "--itemize-changes",
        "--human-readable",
    ]
    restic = [
        "restic",
        "--repo",
        str(config.restic_repository.resolve()),
    ]
    if dry_run:
        restic.extend(["--no-lock", "--no-cache"])
    restic.extend(
        [
            "backup",
            "--json",
            "--one-file-system",
            "--exclude-file",
            str(config.restic_excludes.resolve()),
        ]
    )
    if dry_run:
        rsync.append("--dry-run")
        restic.append("--dry-run")
    rsync.extend(
        [
            f"{config.archive_source.resolve()}{os.sep}",
            f"{config.archive_destination.resolve()}{os.sep}",
        ]
    )
    restic.extend(str(source.resolve()) for source in config.restic_sources)
    return BackupPlan(tuple(rsync), tuple(restic), dry_run)


def build_restic_init_command(config: BackupConfig) -> tuple[str, ...]:
    """Build the explicit repository-initialization command."""
    return ("restic", "--repo", str(config.restic_repository.resolve()), "init")


_APPROVED_TOOL_DIRECTORIES = (
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
)
_APPROVED_TOOL_REALPATH_ROOTS = (
    "/opt/homebrew/Cellar",
    "/usr/local/Cellar",
)
_RESTIC_CACHE_PARENT = Path("/tmp")


def _canonical_tool_path(candidate: Path, info: os.stat_result) -> str:
    """Return a real executable under an approved native or versioned install root."""
    try:
        resolved = candidate.resolve(strict=True)
        resolved_info = resolved.stat()
    except OSError as error:
        raise BackupError(f"approved executable is unavailable: {candidate.name}") from error
    if not stat.S_ISREG(resolved_info.st_mode) or not os.access(resolved, os.X_OK):
        raise BackupError(f"approved executable is unavailable: {candidate.name}")
    if stat.S_ISLNK(info.st_mode):
        roots = (Path(root).resolve() for root in _APPROVED_TOOL_REALPATH_ROOTS)
        if not any(resolved.is_relative_to(root) for root in roots):
            raise BackupError(
                f"approved executable symlink leaves versioned install roots: {candidate.name}"
            )
    elif str(resolved.parent) not in _APPROVED_TOOL_DIRECTORIES:
        raise BackupError("backup executable is outside the approved directories")
    return str(resolved)


def _approved_executable(name: str) -> str:
    """Resolve a named executable inside an approved directory without following links."""
    if not name or "/" in name or name.startswith("-"):
        raise BackupError(f"backup tool name is not approved: {name}")
    rejected_symlink: BackupError | None = None
    for directory in _APPROVED_TOOL_DIRECTORIES:
        candidate = Path(directory) / name
        try:
            info = candidate.lstat()
        except OSError:
            continue
        if not stat.S_ISLNK(info.st_mode) and not stat.S_ISREG(info.st_mode):
            continue
        try:
            return _canonical_tool_path(candidate, info)
        except BackupError as error:
            if stat.S_ISLNK(info.st_mode):
                rejected_symlink = error
                continue
            raise
    if rejected_symlink is not None:
        raise rejected_symlink
    raise BackupError(f"approved executable is unavailable: {name}")


def _require_approved_absolute(path: str) -> str:
    candidate = Path(path)
    if not candidate.is_absolute():
        raise BackupError("backup executable is outside the approved directories")
    try:
        info = candidate.lstat()
    except OSError as error:
        raise BackupError(f"approved executable is unavailable: {candidate.name}") from error
    if not stat.S_ISLNK(info.st_mode) and not stat.S_ISREG(info.st_mode):
        raise BackupError(f"approved executable is unavailable: {candidate.name}")
    return _canonical_tool_path(candidate, info)


def _open_password_descriptor() -> int:
    raw = os.environ.get("RESTIC_PASSWORD_FILE", "")
    if not raw or "\x00" in raw:
        raise BackupError("RESTIC_PASSWORD_FILE must name a regular password file")
    try:
        descriptor = os.open(raw, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as error:
        raise BackupError(
            "restic password file must be a regular file owned by the current user"
        ) from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise BackupError("restic password file must be a regular file")
        if info.st_uid != os.geteuid():
            raise BackupError("restic password file must be owned by the current user")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise BackupError("restic password file must not be readable by group or others")
    except BackupError:
        os.close(descriptor)
        raise
    return descriptor


def _validated_password_file() -> str:
    descriptor = _open_password_descriptor()
    os.close(descriptor)
    return os.environ["RESTIC_PASSWORD_FILE"]


def _validated_cache_directory(path: Path) -> int:
    """Open a private cache directory and prove pathname/descriptor identity."""
    if not path.is_absolute():
        raise BackupError("restic cache directory must be absolute")
    try:
        path_info = path.lstat()
        descriptor = os.open(
            path,
            os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as error:
        raise BackupError("restic cache directory must be a private regular directory") from error
    try:
        _require_cache_identity(path, descriptor, path_info=path_info)
        return descriptor
    except BackupError:
        os.close(descriptor)
        raise


def _require_cache_identity(
    path: Path, descriptor: int, *, path_info: os.stat_result | None = None
) -> None:
    """Require a cache pathname to still name the private held directory."""
    try:
        current = path_info or path.lstat()
        opened = os.fstat(descriptor)
    except OSError as error:
        raise BackupError("restic cache directory identity changed") from error
    if (
        stat.S_ISLNK(current.st_mode)
        or not stat.S_ISDIR(current.st_mode)
        or not stat.S_ISDIR(opened.st_mode)
        or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)
        or opened.st_uid != os.geteuid()
        or stat.S_IMODE(opened.st_mode) & 0o077
    ):
        raise BackupError("restic cache directory identity changed or is not private")


def _clear_cache_directory(descriptor: int, *, depth: int = 0, budget: list[int]) -> None:
    """Remove cache children through held descriptors without following links."""
    if depth > 64:
        raise BackupError("restic cache cleanup exceeded its depth limit")
    for name in os.listdir(descriptor):
        budget[0] -= 1
        if budget[0] < 0:
            raise BackupError("restic cache cleanup exceeded its entry limit")
        info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child = os.open(
                name,
                os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=descriptor,
            )
            try:
                _clear_cache_directory(child, depth=depth + 1, budget=budget)
            finally:
                os.close(child)
            os.rmdir(name, dir_fd=descriptor)
        else:
            os.unlink(name, dir_fd=descriptor)


@contextmanager
def _private_restic_cache():
    """Yield one create-only cache and clean only its held directory identity."""
    parent_path = _RESTIC_CACHE_PARENT.resolve(strict=True)
    parent = os.open(parent_path, os.O_RDONLY | os.O_DIRECTORY)
    name = ""
    descriptor: int | None = None
    try:
        for _attempt in range(128):
            candidate = f"tangleark-restic-cache-{secrets.token_hex(16)}"
            try:
                os.mkdir(candidate, mode=0o700, dir_fd=parent)
            except FileExistsError:
                continue
            name = candidate
            break
        if not name:
            raise BackupError("could not create a private restic cache directory")
        path = parent_path / name
        descriptor = _validated_cache_directory(path)
        try:
            yield path, descriptor
        finally:
            _clear_cache_directory(descriptor, budget=[100_000])
            try:
                _require_cache_identity(path, descriptor)
            except BackupError:
                raise
            else:
                os.rmdir(name, dir_fd=parent)
    except OSError as error:
        raise BackupError(f"restic cache lifecycle failed: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent)


def _run_approved(
    argv: tuple[str, ...], *, text: bool = False
) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]:
    command = (_approved_executable(argv[0]), *argv[1:])
    return subprocess.run(
        command,
        check=True,
        capture_output=True,
        text=text,
        env={},
    )


def _default_device(path: Path) -> int:
    """Return the device containing *path*."""
    return path.stat().st_dev


def _default_physical_device(path: Path) -> str:
    """Resolve a path to its OS-reported whole physical device, failing closed."""
    resolved = path.resolve()
    try:
        if sys.platform == "darwin":

            def physical_stores(identifier: str, seen: set[str]) -> set[str]:
                if identifier in seen:
                    raise BackupError(f"diskutil reported a device cycle for {resolved}")
                seen.add(identifier)
                result = _run_approved(
                    ("diskutil", "info", "-plist", identifier),
                )
                information = plistlib.loads(result.stdout)
                stores = information.get("APFSPhysicalStores")
                if isinstance(stores, list) and stores:
                    resolved_stores: set[str] = set()
                    for store in stores:
                        if not isinstance(store, dict):
                            raise BackupError(
                                f"diskutil returned invalid APFS stores for {resolved}"
                            )
                        store_identifier = (
                            store.get("APFSPhysicalStore")
                            or store.get("DeviceIdentifier")
                            or store.get("DeviceNode")
                        )
                        if not isinstance(store_identifier, str) or not store_identifier:
                            raise BackupError(f"diskutil omitted an APFS store for {resolved}")
                        resolved_stores.update(physical_stores(store_identifier, seen.copy()))
                    return resolved_stores
                device = information.get("DeviceIdentifier")
                parent = information.get("ParentWholeDisk")
                if isinstance(parent, str) and parent and parent != device:
                    return physical_stores(parent, seen)
                if isinstance(device, str) and device:
                    return {device}
                raise BackupError(f"diskutil omitted a device identifier for {resolved}")

            stores = physical_stores(str(resolved), set())
            if len(stores) == 1:
                return stores.pop()
            raise BackupError(f"storage for {resolved} spans multiple physical devices")
        elif sys.platform.startswith("linux"):
            mounted = _run_approved(
                ("findmnt", "--noheadings", "--output", "SOURCE", "--target", str(resolved)),
                text=True,
            ).stdout.strip()
            if mounted.startswith("/dev/"):
                current = os.path.realpath(mounted.split("[")[0])
                topology_result = _run_approved(
                    ("lsblk", "--json", "--paths", "--output", "NAME,TYPE,PKNAME"),
                    text=True,
                )
                topology = json.loads(topology_result.stdout)
                devices = topology.get("blockdevices") if isinstance(topology, dict) else None
                if not isinstance(devices, list):
                    raise BackupError(f"lsblk returned invalid topology for {resolved}")
                parents: dict[str, set[str]] = {}
                types: dict[str, str] = {}

                def device_path(value: object) -> str | None:
                    if not isinstance(value, str) or not value:
                        return None
                    path = value if value.startswith("/dev/") else f"/dev/{value}"
                    return os.path.realpath(path)

                def record(nodes: list[object], tree_parent: str | None = None) -> None:
                    for node in nodes:
                        if not isinstance(node, dict):
                            raise BackupError(f"lsblk returned invalid topology for {resolved}")
                        name = device_path(node.get("name"))
                        device_type = node.get("type")
                        if name is None or not isinstance(device_type, str):
                            raise BackupError(f"lsblk omitted device metadata for {resolved}")
                        types[name] = device_type
                        parents.setdefault(name, set())
                        explicit_parent = device_path(node.get("pkname"))
                        if explicit_parent is not None:
                            parents[name].add(explicit_parent)
                        if tree_parent is not None:
                            parents[name].add(tree_parent)
                        children = node.get("children", [])
                        if not isinstance(children, list):
                            raise BackupError(f"lsblk returned invalid children for {resolved}")
                        record(children, name)

                record(devices)

                def physical_roots(device: str, seen: set[str]) -> set[str]:
                    if device in seen:
                        raise BackupError(f"lsblk reported a device cycle for {resolved}")
                    if device not in types:
                        raise BackupError(f"lsblk omitted mounted device {device}")
                    ancestors = parents.get(device, set())
                    if not ancestors:
                        if types[device] != "disk":
                            raise BackupError(
                                f"lsblk could not resolve {device} to a physical disk"
                            )
                        return {device}
                    roots: set[str] = set()
                    for parent in ancestors:
                        roots.update(physical_roots(parent, seen | {device}))
                    return roots

                roots = physical_roots(current, set())
                if len(roots) == 1:
                    return roots.pop()
                raise BackupError(f"storage for {resolved} spans multiple physical devices")
    except (
        OSError,
        ValueError,
        subprocess.CalledProcessError,
    ) as error:
        raise BackupError(f"cannot resolve physical device for {resolved}: {error}") from error
    raise BackupError(f"cannot resolve a whole physical device for {resolved}")


def _device_for_storage_path(path: Path, device_getter: DeviceGetter) -> int:
    """Resolve a not-yet-created storage path to its nearest existing ancestor's device."""
    candidate = path.resolve()
    while not candidate.exists():
        if candidate == candidate.parent:
            raise BackupError(f"no existing ancestor for backup storage path: {path}")
        candidate = candidate.parent
    return device_getter(candidate)


def _validate_excludes_file(path: Path) -> None:
    """Reject active restic patterns until selection can be independently proven."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise BackupError(f"cannot read restic excludes file: {error}") from error
    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            raise BackupError(
                f"active restic exclusions are not supported by this release ({path}:{line_number})"
            )


@contextmanager
def _hold_target_mount(target: Path):
    """Hold the verified mount open and expose its stable filesystem-root identity."""
    resolved = target.resolve()
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        descriptor = os.open(resolved, flags)
    except OSError as error:
        raise BackupError(f"cannot hold backup target mount open: {error}") from error
    try:
        opened = os.fstat(descriptor)
        current = resolved.stat()
        identity = (opened.st_dev, opened.st_ino)
        if identity != (current.st_dev, current.st_ino):
            raise BackupError("backup target identity changed while it was being anchored")
        yield TargetAnchor(descriptor, identity, resolved)
    finally:
        os.close(descriptor)


def _storage_relative_to_target(path: Path, target: Path) -> Path:
    """Return a lexical descendant path without resolving attacker-controlled symlinks."""
    absolute = Path(os.path.abspath(path))
    try:
        relative = absolute.relative_to(Path(os.path.abspath(target)))
    except ValueError as error:
        raise BackupError(f"backup storage path is outside the target mount: {path}") from error
    if not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
        raise BackupError(f"backup storage path is not a safe target descendant: {path}")
    return relative


@contextmanager
def _hold_storage_directory(target: TargetAnchor, relative: Path, *, create: bool):
    """Open a target descendant component-by-component without following symlinks."""
    descriptor = os.dup(target.descriptor)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        for component in relative.parts:
            if create:
                with suppress(FileExistsError):
                    os.mkdir(component, mode=0o700, dir_fd=descriptor)
            next_descriptor = os.open(component, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
            current = os.fstat(descriptor)
            if current.st_dev != target.identity[0]:
                raise BackupError(f"backup storage crossed a filesystem boundary: {relative}")
        yield StorageAnchor(descriptor, target.path.joinpath(relative))
    except OSError as error:
        raise BackupError(f"cannot anchor backup storage {relative}: {error}") from error
    finally:
        os.close(descriptor)


def _revalidate_target(
    config: BackupConfig,
    *,
    expected_device: int,
    target: TargetAnchor,
    mount_checker: MountChecker,
    device_getter: DeviceGetter,
    physical_device_getter: PhysicalDeviceGetter | None,
) -> None:
    """Require the anchored target to remain mounted and unchanged before a write stage."""
    current_device = preflight_backup_target(
        config,
        mount_checker=mount_checker,
        device_getter=device_getter,
        physical_device_getter=physical_device_getter,
    )
    target_stat = config.target_mount.resolve().stat()
    if (
        current_device != expected_device
        or (target_stat.st_dev, target_stat.st_ino) != target.identity
    ):
        raise BackupError("backup target identity changed before a write stage")


def preflight_backup_target(
    config: BackupConfig,
    *,
    mount_checker: MountChecker = os.path.ismount,
    device_getter: DeviceGetter = _default_device,
    physical_device_getter: PhysicalDeviceGetter | None = None,
) -> int:
    """Verify that the target is mounted, independent, non-overlapping, and safe."""
    source = config.archive_source.resolve()
    configured_target = config.target_mount
    if configured_target.is_symlink():
        raise BackupError(f"backup target must not be a symbolic link: {configured_target}")
    target = configured_target.resolve()
    if not source.is_dir():
        raise BackupError(f"archive source is missing or not a directory: {source}")
    if not target.exists():
        raise BackupError(f"backup target is missing: {target}")
    if not target.is_dir():
        raise BackupError(f"backup target must be a directory: {target}")
    if target == Path(target.anchor):
        raise BackupError("filesystem root is not a safe backup target")
    if not mount_checker(target):
        raise BackupError(f"backup target is not a mounted filesystem: {target}")
    if _paths_overlap(source, target):
        raise BackupError("backup source and target must not overlap")
    source_device = device_getter(source)
    target_device = device_getter(target)
    if source_device == target_device:
        raise BackupError(
            "backup target is on the source filesystem; deployment still has one disk copy"
        )
    if not config.source_physical_device or not config.target_physical_device:
        raise BackupError("source and target physical-device attestations are required")
    physical_device_lookup = physical_device_getter or _default_physical_device
    detected_source_device = physical_device_lookup(source)
    detected_target_device = physical_device_lookup(target)
    if config.source_physical_device != detected_source_device:
        raise BackupError("source physical-device attestation does not match the operating system")
    if config.target_physical_device != detected_target_device:
        raise BackupError("target physical-device attestation does not match the operating system")
    if detected_source_device == detected_target_device:
        raise BackupError("source and target are on the same physical device")
    if len(config.restic_source_physical_devices) != len(config.restic_sources):
        raise BackupError("every restic source requires a physical-device attestation")

    repository = config.restic_repository.resolve()
    if target not in repository.parents:
        raise BackupError("restic repository must be located below the verified target mount")
    destination = config.archive_destination.resolve()
    if target not in destination.parents:
        raise BackupError("archive destination must be located below the verified target mount")
    if _paths_overlap(repository, destination):
        raise BackupError("restic repository and archive destination must not overlap")
    receipt_parent = config.receipt_path.parent
    if receipt_parent.is_symlink():
        raise BackupError(f"backup receipt directory must not be a symbolic link: {receipt_parent}")
    for label, storage_path in (
        ("restic repository", repository),
        ("archive destination", destination),
        ("receipt directory", receipt_parent),
    ):
        if _device_for_storage_path(storage_path, device_getter) != target_device:
            raise BackupError(f"{label} is not on the verified target filesystem: {storage_path}")
    resolved_receipt = config.receipt_path.resolve()
    if target not in resolved_receipt.parents:
        raise BackupError("backup receipt must remain below the verified target mount")
    if _paths_overlap(repository, resolved_receipt) or _paths_overlap(
        destination, resolved_receipt
    ):
        raise BackupError("backup receipt must not overlap archive or restic storage")
    for restic_source, physical_device in zip(
        config.restic_sources, config.restic_source_physical_devices, strict=True
    ):
        if not physical_device:
            raise BackupError("every restic source requires a physical-device attestation")
        if physical_device == config.target_physical_device:
            raise BackupError(
                f"restic source is attested on the target physical device: {restic_source}"
            )
        if restic_source.is_symlink():
            raise BackupError(f"configured restic source must not be a symlink: {restic_source}")
        resolved_source = restic_source.resolve()
        if _paths_overlap(resolved_source, target):
            raise BackupError(
                f"restic source must not overlap the backup target: {resolved_source}"
            )
        if not resolved_source.exists():
            raise BackupError(f"restic source is missing: {resolved_source}")
        if physical_device_lookup(resolved_source) != physical_device:
            raise BackupError(
                "restic source physical-device attestation does not match the operating system"
            )
        if device_getter(resolved_source) == target_device:
            raise BackupError(
                f"restic source is on the backup target filesystem: {resolved_source}"
            )
    if not config.restic_excludes.is_file():
        raise BackupError(f"restic excludes file is missing: {config.restic_excludes}")
    _validate_excludes_file(config.restic_excludes)
    return target_device


def _subprocess_runner(
    argv: Sequence[str], *, pass_fds: Sequence[int] = (), cwd_fd: int | None = None
) -> subprocess.CompletedProcess[str]:
    """Run an approved backup executable with a minimal per-tool environment."""
    command = [str(item) for item in argv]
    tool_name = Path(command[0]).name
    command[0] = (
        _require_approved_absolute(command[0])
        if Path(command[0]).is_absolute()
        else _approved_executable(tool_name)
    )
    inherited = tuple(pass_fds)
    environment: dict[str, str] = {}
    switch_directory = None if cwd_fd is None else lambda: os.fchdir(cwd_fd)
    with ExitStack() as resources:
        if tool_name == "restic":
            password_fd = _open_password_descriptor()
            resources.callback(os.close, password_fd)
            cache, cache_descriptor = resources.enter_context(_private_restic_cache())
            _require_cache_identity(cache, cache_descriptor)
            inherited = (*inherited, password_fd)
            environment = {
                "RESTIC_PASSWORD_FILE": f"/dev/fd/{password_fd}",
                "RESTIC_CACHE_DIR": str(cache),
            }
        return subprocess.run(
            command,
            check=False,
            text=True,
            capture_output=True,
            pass_fds=inherited,
            preexec_fn=switch_directory,
            env=environment,
        )


def _run_backup_command(
    name: str, command: Sequence[str], runner: Runner
) -> subprocess.CompletedProcess[str]:
    """Run an external backup tool and translate launch failures consistently."""
    try:
        result = runner(command)
    except OSError as error:
        raise BackupError(f"cannot run {name}: {error}") from error
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or "no command output"
        raise BackupError(f"{name} failed with exit {result.returncode}: {detail}")
    return result


def _restored_source_path(target: Path, source: Path) -> Path:
    """Map an absolute restic source path into a restore target."""
    resolved = source.resolve()
    return target.joinpath(*resolved.parts[1:])


def _inventory_restored_sources(target: Path, sources: Sequence[Path]) -> list[dict[str, object]]:
    """Inventory restored paths while retaining their original source identities."""
    inventories: list[dict[str, object]] = []
    for source in sorted((path.resolve() for path in sources), key=str):
        restored = _restored_source_path(target, source)
        if source.is_dir():
            if not restored.is_dir():
                raise BackupError(f"restored snapshot is missing source directory: {source}")
            inventory = _archive_inventory(restored)
        elif source.is_file():
            if not restored.is_file() or restored.is_symlink():
                raise BackupError(f"restored snapshot is missing source file: {source}")
            restored_stat = restored.stat()
            inventory = [
                {
                    "path": ".",
                    "type": "file",
                    "size": restored_stat.st_size,
                    "mtime_s": restored_stat.st_mtime_ns // 1_000_000_000,
                    "sha256": _file_sha256(restored),
                    "mode": stat.S_IMODE(restored_stat.st_mode),
                    "uid": restored_stat.st_uid,
                    "gid": restored_stat.st_gid,
                }
            ]
        else:
            raise BackupError(f"cannot verify unsupported restic source: {source}")
        inventories.append({"source": str(source), "inventory": inventory})
    return inventories


def _verify_restic_snapshot(
    config: BackupConfig,
    snapshot_id: str,
    expected: list[dict[str, object]],
    repository: Path,
    runner: Runner,
) -> None:
    """Restore and content-verify the new snapshot against every configured source."""
    with tempfile.TemporaryDirectory(prefix="tangleark-restore-check-") as temporary:
        target = Path(temporary)
        command = (
            "restic",
            "--repo",
            str(repository),
            "restore",
            snapshot_id,
            "--target",
            str(target),
            "--verify",
        )
        _run_backup_command("restic restore verification", command, runner)
        restored = _inventory_restored_sources(target, config.restic_sources)
        if restored != expected:
            raise BackupError("restored snapshot content does not match protected sources")


def _write_receipt_atomic(
    target: TargetAnchor,
    parent_path: Path,
    receipt: dict[str, object],
    *,
    expected_device: int,
    device_getter: DeviceGetter,
) -> None:
    """Publish the receipt relative to the anchored target without following symlinks."""
    with _hold_storage_directory(target, Path(".tangleark"), create=True) as parent:
        if device_getter(parent_path) != expected_device:
            raise BackupError(
                f"backup receipt directory is not on the verified target filesystem: {parent_path}"
            )
        temporary = f".backup-receipt-{secrets.token_hex(16)}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor: int | None = None
        try:
            descriptor = os.open(temporary, flags, 0o600, dir_fd=parent.descriptor)
            opened = os.fstat(descriptor)
            if opened.st_dev != target.identity[0]:
                raise BackupError("temporary backup receipt crossed the target filesystem")
            with os.fdopen(descriptor, "w", encoding="utf-8", closefd=False) as stream:
                stream.write(json.dumps(receipt, indent=2) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(
                temporary,
                "backup-receipt.json",
                src_dir_fd=parent.descriptor,
                dst_dir_fd=parent.descriptor,
            )
            os.fsync(parent.descriptor)
        finally:
            if descriptor is not None:
                os.close(descriptor)
            with suppress(FileNotFoundError):
                os.unlink(temporary, dir_fd=parent.descriptor)


def _read_receipt(parent: StorageAnchor) -> object:
    """Read the receipt without reopening its mutable target pathname."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open("backup-receipt.json", flags, dir_fd=parent.descriptor)
    try:
        if os.fstat(descriptor).st_size > 16 * 1024 * 1024:
            raise BackupError("successful-backup receipt exceeds the 16 MiB safety limit")
        with os.fdopen(descriptor, "r", encoding="utf-8", closefd=False) as stream:
            return json.load(stream)
    finally:
        os.close(descriptor)


def _snapshot_listing_contains(stdout: str, snapshot_id: str) -> bool:
    """Require restic's JSON listing to contain the exact recorded snapshot."""
    try:
        snapshots = json.loads(stdout)
    except json.JSONDecodeError:
        return False
    if not isinstance(snapshots, list):
        return False
    return any(
        isinstance(snapshot, dict)
        and (snapshot.get("id") == snapshot_id or snapshot.get("short_id") == snapshot_id)
        for snapshot in snapshots
    )


def _runner_with_anchors(
    runner: Runner, *, archive: StorageAnchor | None, repository: StorageAnchor
) -> Runner:
    """Run target writes relative to inherited, descriptor-anchored directories."""
    if runner is not _subprocess_runner:
        return runner

    def anchored_runner(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        if command[0] == "rsync":
            if archive is None:
                return _subprocess_runner(command)
            command[-1] = f".{os.sep}"
            working = archive.descriptor
        else:
            command[command.index("--repo") + 1] = "."
            working = repository.descriptor
        return _subprocess_runner(command, pass_fds=(working,), cwd_fd=working)

    return anchored_runner


def _anchored_backup_plan(
    plan: BackupPlan, archive: StorageAnchor, repository: StorageAnchor
) -> BackupPlan:
    """Build commands whose target paths correspond to held storage anchors."""
    rsync = list(plan.rsync)
    rsync[-1] = f"{archive.path}{os.sep}"
    restic = list(plan.restic)
    restic[restic.index("--repo") + 1] = str(repository.path)
    return BackupPlan(tuple(rsync), tuple(restic), plan.dry_run)


def initialize_restic_repository(
    config: BackupConfig,
    *,
    execute: bool = False,
    mount_checker: MountChecker = os.path.ismount,
    device_getter: DeviceGetter = _default_device,
    physical_device_getter: PhysicalDeviceGetter | None = None,
    runner: Runner = _subprocess_runner,
) -> tuple[str, ...]:
    """Validate the target and initialize restic only at an explicit execute boundary."""
    target_device = preflight_backup_target(
        config,
        mount_checker=mount_checker,
        device_getter=device_getter,
        physical_device_getter=physical_device_getter,
    )
    command = build_restic_init_command(config)
    if execute:
        with _hold_target_mount(config.target_mount) as target:
            _revalidate_target(
                config,
                expected_device=target_device,
                target=target,
                mount_checker=mount_checker,
                device_getter=device_getter,
                physical_device_getter=physical_device_getter,
            )
            relative = _storage_relative_to_target(config.restic_repository, config.target_mount)
            with _hold_storage_directory(target, relative, create=True) as repository:
                anchored_command = list(command)
                anchored_command[anchored_command.index("--repo") + 1] = str(repository.path)
                anchored_runner = _runner_with_anchors(runner, archive=None, repository=repository)
                _run_backup_command("restic init", anchored_command, anchored_runner)
                _revalidate_target(
                    config,
                    expected_device=target_device,
                    target=target,
                    mount_checker=mount_checker,
                    device_getter=device_getter,
                    physical_device_getter=physical_device_getter,
                )
    return command


def run_backup(
    config: BackupConfig,
    *,
    execute: bool = False,
    mount_checker: MountChecker = os.path.ismount,
    device_getter: DeviceGetter = _default_device,
    physical_device_getter: PhysicalDeviceGetter | None = None,
    runner: Runner = _subprocess_runner,
) -> BackupPlan:
    """Run a dry-run by default and record success only for an executed backup."""
    target_device = preflight_backup_target(
        config,
        mount_checker=mount_checker,
        device_getter=device_getter,
        physical_device_getter=physical_device_getter,
    )
    plan = build_backup_plan(config, dry_run=not execute)
    if not execute:
        with (
            _hold_target_mount(config.target_mount) as target,
            _hold_storage_directory(
                target,
                _storage_relative_to_target(config.restic_repository, config.target_mount),
                create=False,
            ) as repository,
        ):
            _revalidate_target(
                config,
                expected_device=target_device,
                target=target,
                mount_checker=mount_checker,
                device_getter=device_getter,
                physical_device_getter=physical_device_getter,
            )
            if runner is _subprocess_runner:
                rsync = list(plan.rsync)
                rsync[-1] = f"archives{os.sep}"
                rsync_result = _subprocess_runner(
                    rsync, pass_fds=(target.descriptor,), cwd_fd=target.descriptor
                )
                if rsync_result.returncode != 0:
                    detail = (
                        rsync_result.stderr.strip()
                        or rsync_result.stdout.strip()
                        or "no command output"
                    )
                    raise BackupError(
                        f"rsync backup failed with exit {rsync_result.returncode}: {detail}"
                    )
            else:
                _run_backup_command("rsync backup", plan.rsync, runner)
            _revalidate_target(
                config,
                expected_device=target_device,
                target=target,
                mount_checker=mount_checker,
                device_getter=device_getter,
                physical_device_getter=physical_device_getter,
            )
            dry_runner = _runner_with_anchors(runner, archive=None, repository=repository)
            _run_backup_command("restic backup", plan.restic, dry_runner)
        return plan

    with _hold_target_mount(config.target_mount) as target, ExitStack() as stack:
        try:
            before_configuration = _configuration_digest(config)
            before_archive = _archive_inventory(config.archive_source.resolve())
            before_restic_sources = _source_inventories(config.restic_sources)
        except OSError as error:
            raise BackupError(f"cannot inventory backup inputs: {error}") from error
        _revalidate_target(
            config,
            expected_device=target_device,
            target=target,
            mount_checker=mount_checker,
            device_getter=device_getter,
            physical_device_getter=physical_device_getter,
        )
        archive = stack.enter_context(
            _hold_storage_directory(target, Path("archives"), create=True)
        )
        repository = stack.enter_context(
            _hold_storage_directory(
                target,
                _storage_relative_to_target(config.restic_repository, config.target_mount),
                create=False,
            )
        )
        anchored_plan = _anchored_backup_plan(plan, archive, repository)
        anchored_runner = _runner_with_anchors(runner, archive=archive, repository=repository)
        results: dict[str, subprocess.CompletedProcess[str]] = {}
        for name, command in (("rsync", anchored_plan.rsync), ("restic", anchored_plan.restic)):
            _revalidate_target(
                config,
                expected_device=target_device,
                target=target,
                mount_checker=mount_checker,
                device_getter=device_getter,
                physical_device_getter=physical_device_getter,
            )
            results[name] = _run_backup_command(f"{name} backup", command, anchored_runner)

        snapshot_id = _snapshot_id(results["restic"].stdout)
        try:
            _revalidate_target(
                config,
                expected_device=target_device,
                target=target,
                mount_checker=mount_checker,
                device_getter=device_getter,
                physical_device_getter=physical_device_getter,
            )
            _verify_restic_snapshot(
                config,
                snapshot_id,
                before_restic_sources,
                repository.path,
                anchored_runner,
            )
            after_configuration = _configuration_digest(config)
            after_archive = _archive_inventory(config.archive_source.resolve())
            after_restic_sources = _source_inventories(config.restic_sources)
            destination_inventory = _archive_inventory_from_descriptor(archive.descriptor)
            if (
                before_configuration != after_configuration
                or before_archive != after_archive
                or before_restic_sources != after_restic_sources
            ):
                raise BackupError("backup inputs changed while the backup was running")
            if after_archive != destination_inventory:
                raise BackupError("copied archive content does not match the source inventory")
            _revalidate_target(
                config,
                expected_device=target_device,
                target=target,
                mount_checker=mount_checker,
                device_getter=device_getter,
                physical_device_getter=physical_device_getter,
            )
            receipt = {
                "schema": 6,
                "success": True,
                "completed_at": datetime.now(UTC).isoformat(),
                "target_device": target_device,
                "configuration_sha256": after_configuration,
                "archive_inventory": after_archive,
                "restic_source_inventories": after_restic_sources,
                "restic_snapshot_id": snapshot_id,
                "stages": {"rsync": "success", "restic": "success"},
                "restore_tested": False,
            }
            _write_receipt_atomic(
                target,
                config.receipt_path.parent,
                receipt,
                expected_device=target_device,
                device_getter=device_getter,
            )
            _revalidate_target(
                config,
                expected_device=target_device,
                target=target,
                mount_checker=mount_checker,
                device_getter=device_getter,
                physical_device_getter=physical_device_getter,
            )
        except OSError as error:
            raise BackupError(f"cannot record successful-backup evidence: {error}") from error
    return plan


def assess_resilience(
    config: BackupConfig,
    *,
    mount_checker: MountChecker = os.path.ismount,
    device_getter: DeviceGetter = _default_device,
    physical_device_getter: PhysicalDeviceGetter | None = None,
    runner: Runner = _subprocess_runner,
) -> ResilienceStatus:
    """Report single-copy state until target preflight and a success receipt both pass."""
    try:
        target_device = preflight_backup_target(
            config,
            mount_checker=mount_checker,
            device_getter=device_getter,
            physical_device_getter=physical_device_getter,
        )
    except BackupError as error:
        return ResilienceStatus("single_copy", False, False, False, False, (str(error),))

    stack = ExitStack()
    try:
        target = stack.enter_context(_hold_target_mount(config.target_mount))
        _revalidate_target(
            config,
            expected_device=target_device,
            target=target,
            mount_checker=mount_checker,
            device_getter=device_getter,
            physical_device_getter=physical_device_getter,
        )
        archive = stack.enter_context(
            _hold_storage_directory(target, Path("archives"), create=False)
        )
        repository = stack.enter_context(
            _hold_storage_directory(
                target,
                _storage_relative_to_target(config.restic_repository, config.target_mount),
                create=False,
            )
        )
        receipt_parent = stack.enter_context(
            _hold_storage_directory(target, Path(".tangleark"), create=False)
        )
        receipt = _read_receipt(receipt_parent)
        configuration_digest = _configuration_digest(config)
        source_inventory = _archive_inventory(config.archive_source.resolve())
        destination_inventory = _archive_inventory_from_descriptor(archive.descriptor)
        restic_source_inventories = _source_inventories(config.restic_sources)
    except (BackupError, OSError, UnicodeDecodeError, ValueError, RecursionError) as error:
        stack.close()
        return ResilienceStatus(
            "single_copy",
            False,
            True,
            False,
            False,
            (f"cannot verify current backup inputs and artifacts: {error}",),
        )

    if not isinstance(receipt, dict):
        stack.close()
        return ResilienceStatus(
            "single_copy",
            False,
            True,
            False,
            False,
            ("successful-backup receipt must be a JSON object",),
        )

    stages = receipt.get("stages")
    success = (
        receipt.get("schema") == 6
        and receipt.get("success") is True
        and receipt.get("target_device") == target_device
        and receipt.get("configuration_sha256") == configuration_digest
        and receipt.get("restore_tested") is False
        and stages == {"rsync": "success", "restic": "success"}
    )
    if not success:
        stack.close()
        return ResilienceStatus(
            "single_copy",
            False,
            True,
            False,
            False,
            ("backup receipt does not match this verified target and both stages",),
        )

    expected_inventory = receipt.get("archive_inventory")
    if expected_inventory != source_inventory or expected_inventory != destination_inventory:
        stack.close()
        return ResilienceStatus(
            "single_copy",
            False,
            True,
            False,
            False,
            ("archive source or copied inventory changed since the successful backup",),
        )
    if receipt.get("restic_source_inventories") != restic_source_inventories:
        stack.close()
        return ResilienceStatus(
            "single_copy",
            False,
            True,
            False,
            False,
            ("restic source content changed since the successful backup",),
        )

    snapshot_id = receipt.get("restic_snapshot_id")
    if not isinstance(snapshot_id, str) or not snapshot_id:
        snapshot_ok = False
    else:
        anchored_runner = _runner_with_anchors(runner, archive=archive, repository=repository)
        try:
            _revalidate_target(
                config,
                expected_device=target_device,
                target=target,
                mount_checker=mount_checker,
                device_getter=device_getter,
                physical_device_getter=physical_device_getter,
            )
            _verify_restic_snapshot(
                config,
                snapshot_id,
                restic_source_inventories,
                repository.path,
                anchored_runner,
            )
            snapshot_result = anchored_runner(
                (
                    "restic",
                    "--repo",
                    str(repository.path),
                    "snapshots",
                    "--json",
                    snapshot_id,
                )
            )
            integrity_result = anchored_runner(
                (
                    "restic",
                    "--repo",
                    str(repository.path),
                    "check",
                    "--read-data",
                )
            )
        except (BackupError, OSError):
            snapshot_ok = False
        else:
            snapshot_ok = (
                snapshot_result.returncode == 0
                and _snapshot_listing_contains(snapshot_result.stdout, snapshot_id)
                and integrity_result.returncode == 0
            )
    if not snapshot_ok:
        stack.close()
        return ResilienceStatus(
            "single_copy",
            False,
            True,
            False,
            False,
            ("recorded restic snapshot is no longer verifiable",),
        )
    try:
        _revalidate_target(
            config,
            expected_device=target_device,
            target=target,
            mount_checker=mount_checker,
            device_getter=device_getter,
            physical_device_getter=physical_device_getter,
        )
        final_receipt = _read_receipt(receipt_parent)
        final_configuration_digest = _configuration_digest(config)
        final_source_inventory = _archive_inventory(config.archive_source.resolve())
        final_destination_inventory = _archive_inventory_from_descriptor(archive.descriptor)
        final_restic_source_inventories = _source_inventories(config.restic_sources)
        _revalidate_target(
            config,
            expected_device=target_device,
            target=target,
            mount_checker=mount_checker,
            device_getter=device_getter,
            physical_device_getter=physical_device_getter,
        )
    except (
        BackupError,
        OSError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as error:
        stack.close()
        return ResilienceStatus(
            "single_copy",
            False,
            True,
            False,
            False,
            (f"cannot re-verify backup inputs after integrity checks: {error}",),
        )
    if (
        final_receipt != receipt
        or final_configuration_digest != configuration_digest
        or final_source_inventory != source_inventory
        or final_destination_inventory != destination_inventory
        or final_restic_source_inventories != restic_source_inventories
    ):
        stack.close()
        return ResilienceStatus(
            "single_copy",
            False,
            True,
            False,
            False,
            ("backup inputs or artifacts changed during status verification",),
        )
    completed_at = receipt.get("completed_at")
    stack.close()
    return ResilienceStatus(
        "backup_present",
        True,
        True,
        True,
        False,
        ("independent target and successful rsync/restic stages verified",),
        completed_at if isinstance(completed_at, str) else None,
    )
