"""Operator API on a listener separate from untrusted archive pages."""

# ruff: noqa: E501 -- embedded CSS/JavaScript remains legible as source assets.

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import selectors
import shlex
import shutil
import socket
import socketserver
import stat
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from contextlib import suppress
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from tangleark.fetch import (
    AcquisitionCancelled,
    AcquisitionError,
    AcquisitionPolicyError,
    acquire_collection,
    validate_with_zimcheck,
)
from tangleark.library import (
    LibraryError,
    _adopt_snapshot_locked,
    activate_snapshot,
    active_version,
    catalog,
    deactivate_snapshot,
    inventory,
    move_to_trash,
    mutation_lease,
)
from tangleark.library_removal import (
    describe_libraries,
    recover_library_move,
    relocate_library,
    trash_root,
)
from tangleark.registry import (
    RegistryError,
    load_and_validate_registry,
    normalize_collection_identity,
    structured_version,
)
from tangleark.roadmap import Roadmap
from tangleark.software_update import SoftwareUpdateControl, SoftwareUpdateError
from tangleark.updates import UpdateCandidate, UpdateDiscoveryError, discover_updates

_MAX_KIWIX_CATALOG_BYTES = 1_048_576
_MAX_KIWIX_CATALOG_ENTRIES = 2_048
_CHILD_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR")
_FORBIDDEN_XML_MARKERS = ("<!DOCTYPE", "<!ENTITY")
_IMPORT_BUFFER_BYTES = 1024 * 1024
_IMPORT_RESERVE_BYTES = 16 * 1024 * 1024
_MAX_ZIMCHECK_OUTPUT_BYTES = 16 * 1024 * 1024
_OPERATION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


class ManagerError(RuntimeError):
    """Raised for invalid manager configuration."""


class LibraryUnavailable(ManagerError):
    """An existing pinned or trashed library cannot be acquired again."""


class OperationConflict(ManagerError):
    """Raised when cancellation does not name the current running operation."""


@dataclass(frozen=True)
class CorpusSecurityBoundary:
    """Non-negotiable capabilities denied to untrusted corpus text in future AI/RAG."""

    may_authorize_tools: bool = False
    may_access_secrets_or_bearers: bool = False
    may_trigger_retrieval_urls_or_files: bool = False


UNTRUSTED_CORPUS_BOUNDARY = CorpusSecurityBoundary()


def _new_operation_id() -> str:
    """Return a fixed-length opaque identifier with enough entropy for operation binding."""
    return secrets.token_urlsafe(32)


@dataclass(frozen=True)
class ManagerConfig:
    """Paths and security settings for the operator listener."""

    registry_path: Path
    archive_root: Path
    staging_root: Path
    status_path: Path
    audit_path: Path
    archive_origin: str = "http://127.0.0.1:8080"
    manager_origin: str = "http://127.0.0.1:8081"
    budget_bytes: int = 900_000_000_000
    offline_mode: bool = False
    deploy_root: Path = Path("deploy")
    archive_host_header: str = "localhost"
    reload_callback: Callable[[], bytes] | None = None
    browser_manager_url: str | None = None
    zimcheck_executable: str = "zimcheck"
    reload_command: tuple[str, ...] = (
        "docker",
        "compose",
        "restart",
        "--no-deps",
        "kiwix",
    )
    project_root: Path = Path(".")
    release_tag: str = "Unknown"
    release_commit: str = ""
    release_installed_at: str = "Unknown"
    preview_label: str | None = None
    reload_socket: Path | None = None
    reference_root: Path = Path("/opt/tangleark-reference")


def parse_reload_command(value: str) -> tuple[str, ...]:
    """Parse the exact no-shell manager reload command from trusted configuration."""
    try:
        command = tuple(shlex.split(value))
    except ValueError as error:
        raise ManagerError(f"invalid TANGLEARK_MANAGER_RELOAD_COMMAND: {error}") from error
    if not command or command[0].startswith("-") or any(not item for item in command):
        raise ManagerError("TANGLEARK_MANAGER_RELOAD_COMMAND must name an executable command")
    docker_index = 0
    if Path(command[0]).name == "sudo":
        if len(command) < 3 or command[1] != "-n":
            raise ManagerError("manager sudo reload must use the non-interactive -n option")
        docker_index = 2
    expected_suffix = ("compose", "restart", "--no-deps", "kiwix")
    if (
        len(command) != docker_index + 1 + len(expected_suffix)
        or Path(command[docker_index]).name != "docker"
        or command[docker_index + 1 :] != expected_suffix
    ):
        raise ManagerError(
            "TANGLEARK_MANAGER_RELOAD_COMMAND must be the exact Docker Compose "
            "restart --no-deps kiwix command"
        )
    return command


@dataclass
class Operation:
    """Durable-enough current mutation status for UI polling."""

    operation_id: str | None = None
    request_id: str | None = None
    state: str = "idle"
    cancellable: bool = False
    action: str | None = None
    collection_id: str | None = None
    version: str | None = None
    phase: str | None = None
    expected_bytes: int | None = None
    received_bytes: int = 0
    detail: str | None = None
    error_code: str | None = None
    retryable: bool = False
    started_at: str | None = None
    finished_at: str | None = None


class ManagerState:
    """Serialize library mutations for the operator API."""

    def __init__(self, config: ManagerConfig) -> None:
        self.config = config
        self.roadmap = Roadmap(
            config.status_path.with_name("coming-soon.json"), offline=config.offline_mode
        )
        self.operation_path = config.status_path.with_name("operation.json")
        self.operation, recovered_interruption = self._load_operation()
        self.lock = threading.Lock()
        self.audit_lock = threading.Lock()
        self.cancel_requested = threading.Event()
        self.available_updates: dict[str, UpdateCandidate] = {}
        self.content_checked_at: str | None = None
        self._check_generation = 0
        self.software = SoftwareUpdateControl(
            status_root=config.status_path.parent,
            offline=config.offline_mode,
            current_version=config.release_tag,
            current_commit=config.release_commit,
            current_release_date=config.release_installed_at,
        )
        if config.archive_root.exists() and os.path.lexists(
            trash_root(config.archive_root) / ".pending"
        ):
            reviewed = load_and_validate_registry(config.registry_path)["collections"]
            keys = {key for row in reviewed for key in (row["id"], row["identity"])}
            recover_library_move(config.archive_root, keys, self._reload_inventory)
            self._audit("library_move_recovered")
        if recovered_interruption:
            self._remove_stale_imports()
            self._publish_operation()
            self._audit(
                "library_install_interrupted",
                collection_id=self.operation.collection_id,
                detail=self.operation.detail,
            )
        else:
            self._remove_stale_imports()
        self._publish_public_libraries()

    def _remove_stale_imports(self) -> None:
        """Remove only manager-owned private import directories left by interruption."""
        root = self.config.staging_root
        if not root.exists():
            return
        if root.is_symlink() or not root.is_dir():
            raise ManagerError("library staging root is unsafe")
        os.chmod(root, 0o700)
        if not shutil.rmtree.avoids_symlink_attacks:
            raise ManagerError("safe orphan cleanup is unavailable on this platform")
        for candidate in root.iterdir():
            try:
                info = candidate.lstat()
            except OSError:
                continue
            if not candidate.name.startswith(".local-import-") or not stat.S_ISDIR(info.st_mode):
                continue
            shutil.rmtree(candidate)
            self._audit("library_import_orphan_removed")

    def _publish_public_libraries(self) -> None:
        """Atomically publish reviewed non-private catalog metadata for the reader UI."""
        registry = load_and_validate_registry(self.config.registry_path)
        categories = {item["id"]: item for item in registry["categories"]}
        try:
            settings_url, _prefix = _validate_browser_publication(self.config)
            settings_path = urlsplit(settings_url).path or "/"
            settings_available = True
        except ManagerError:
            settings_path = None
            settings_available = False
        libraries: list[dict[str, Any]] = []
        for item in registry["collections"]:
            if item.get("enabled") is not True or item.get("install_status") != "cleared":
                continue
            category = categories[item["category_id"]]
            license_value = item.get("license")
            libraries.append(
                {
                    "id": item["id"],
                    "identity": item["identity"],
                    "version": item["version"],
                    "name": item["name"],
                    "description": item["description"],
                    "size_bytes": item["size_bytes"],
                    "category": {"id": category["id"], "name": category["name"]},
                    "update_frequency": item.get("update_frequency"),
                    "license": (
                        license_value.get("name") if isinstance(license_value, dict) else None
                    ),
                    "attribution": item.get("attribution"),
                }
            )
        enabled = settings_available
        payload = {
            "schema": 1,
            "generated_at": datetime.now(UTC).isoformat(),
            "settings": {"available": settings_available, "url": settings_path},
            "capabilities": {
                "catalog": True,
                "install": enabled and not self.config.offline_mode,
                "update": enabled and not self.config.offline_mode,
                "remove": enabled,
                "activate": enabled,
                "cancel": enabled,
                "local_library_import": {"contract_version": 1, "enabled": enabled},
            },
            "libraries": libraries,
        }
        path = self.config.status_path.with_name("libraries.json")
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(".libraries.json.tmp")
        try:
            temporary.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
            os.chmod(temporary, 0o644)
            with temporary.open("rb") as stream:
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            _fsync_directory(path.parent)
        except OSError as error:
            raise ManagerError(f"cannot publish public library catalog: {error}") from error

    def check_updates(self) -> list[dict[str, Any]]:
        """Query the official catalog and cache exact installable update identities."""
        self._require_online()
        with self.lock:
            self._check_generation += 1
            check_generation = self._check_generation
            self.available_updates.clear()
            self.content_checked_at = datetime.now(UTC).isoformat()
        try:
            candidates = discover_updates(
                self.config.registry_path,
                archive_root=self.config.archive_root,
            )
        except UpdateDiscoveryError as error:
            raise ManagerError(str(error)) from error
        with self.lock:
            candidates = [
                item
                for item in candidates
                if self._is_strictly_newer_install(item.collection_id, item.version)
            ]
            if check_generation == self._check_generation:
                self.available_updates = {item.collection_id: item for item in candidates}
        self._audit("library_updates_checked", updates=len(candidates))
        return [asdict(item) for item in candidates]

    def start_fetch(
        self,
        collection_id: str,
        *,
        target_version: str | None = None,
        target_size_bytes: int | None = None,
    ) -> None:
        """Start one verified acquisition in a background thread."""
        self._require_online()
        with self.lock:
            if self.operation.state == "running":
                raise ManagerError("another library mutation is already running")
            if (target_version is None) != (target_size_bytes is None):
                raise ManagerError("update target version and size must be provided together")
            if target_version is not None and target_size_bytes is not None:
                candidate = self.available_updates.get(collection_id)
                if candidate is None or (
                    candidate.version != target_version or candidate.size_bytes != target_size_bytes
                ):
                    raise ManagerError("check online again before installing this update")
            self._require_strictly_newer_install(collection_id, target_version)
            self._audit("library_install_requested", collection_id=collection_id)
            self.cancel_requested.clear()
            previous_operation = self.operation
            self.operation = Operation(
                operation_id=_new_operation_id(),
                state="running",
                cancellable=True,
                action="install",
                collection_id=collection_id,
                started_at=datetime.now(UTC).isoformat(),
            )
            try:
                self._publish_operation()
                self._audit("library_install_started", collection_id=collection_id)
            except ManagerError:
                self.operation = previous_operation
                self._publish_operation()
                raise
            if target_version is not None:
                self.available_updates.pop(collection_id, None)
        thread = threading.Thread(
            target=self._fetch,
            args=(collection_id, target_version, target_size_bytes),
            daemon=True,
        )
        thread.start()

    def import_spec(self, collection_id: str, version: str, length: int) -> dict[str, Any]:
        """Validate immutable reviewed metadata and resource bounds before reading a body."""
        registry = load_and_validate_registry(self.config.registry_path)
        collection = next(
            (item for item in registry["collections"] if item["id"] == collection_id), None
        )
        if (
            collection is None
            or collection.get("enabled") is not True
            or collection.get("install_status") != "cleared"
        ):
            raise ManagerError("local import requires an enabled reviewed registry entry")
        if version != collection["version"]:
            raise ManagerError("local import version does not match the reviewed registry")
        if length != collection["size_bytes"]:
            raise ManagerError("local import size does not match the reviewed registry")
        if length < 1 or length > self.config.budget_bytes:
            raise ManagerError("local import exceeds the configured request limit")
        identity = collection["identity"]
        if self._newest_installed_version(collection_id) is not None:
            raise ManagerError("the reviewed library already has an installed snapshot")
        staging_root = self.config.staging_root
        staging_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if staging_root.is_symlink() or not staging_root.is_dir():
            raise ManagerError("library staging root is unsafe")
        os.chmod(staging_root, 0o700)
        archive_root = self.config.archive_root
        archive_root.mkdir(parents=True, exist_ok=True)
        if staging_root.stat().st_dev != archive_root.stat().st_dev:
            raise ManagerError("staging and archive roots must share one filesystem")
        self._require_import_space(length, length)
        return {"collection": collection, "identity": identity, "length": length}

    def begin_import(self, spec: dict[str, Any], request_id: str) -> Path:
        """Reserve the mutation state and create one private opaque staging directory."""
        if not isinstance(request_id, str) or not _OPERATION_ID_RE.fullmatch(request_id):
            raise ManagerError("local import requires a valid request id")
        collection = spec["collection"]
        directory = Path(tempfile.mkdtemp(prefix=".local-import-", dir=self.config.staging_root))
        os.chmod(directory, 0o700)
        try:
            with self.lock:
                if self.operation.state == "running":
                    raise OperationConflict("another library mutation is already running")
                self.cancel_requested.clear()
                self.operation = Operation(
                    operation_id=_new_operation_id(),
                    request_id=request_id,
                    state="running",
                    cancellable=True,
                    action="import",
                    collection_id=collection["id"],
                    version=collection["version"],
                    phase="receiving",
                    expected_bytes=spec["length"],
                    started_at=datetime.now(UTC).isoformat(),
                )
                self._publish_operation()
                self._audit(
                    "library_import_started",
                    collection_id=collection["id"],
                    version=collection["version"],
                    expected_bytes=spec["length"],
                )
        except Exception:
            self._cleanup_import(directory)
            raise
        return directory

    def cancel_operation(self, operation_id: object) -> Operation:
        """Cancel only the exact current operation, atomically rejecting stale tabs."""
        if not isinstance(operation_id, str) or not _OPERATION_ID_RE.fullmatch(operation_id):
            raise ManagerError("a valid operation_id is required")
        with self.lock:
            current_id = self.operation.operation_id
            if (
                self.operation.state != "running"
                or not self.operation.cancellable
                or current_id is None
                or not hmac.compare_digest(operation_id, current_id)
            ):
                raise OperationConflict("operation_id is not the current running operation")
            self.cancel_requested.set()
            return self.operation

    def _begin_commit(self) -> None:
        """Atomically close cancellation before activation's irreversible boundary."""
        with self.lock:
            if self.operation.state != "running":
                raise ManagerError("library operation is no longer running")
            if self.cancel_requested.is_set():
                raise AcquisitionCancelled("library operation cancelled before commit")
            previous_phase = self.operation.phase
            self.operation.cancellable = False
            self.operation.phase = "committing"
            try:
                self._publish_operation()
            except ManagerError:
                self.operation.cancellable = True
                self.operation.phase = previous_phase
                raise

    def _mark_activating(self) -> None:
        """Publish activation after commit without reopening cancellation."""
        with self.lock:
            if self.operation.state != "running" or self.operation.cancellable:
                raise ManagerError("library operation did not enter the commit phase")
            self.operation.phase = "activating"
            self._publish_operation()

    def receive_import(self, spec: dict[str, Any], stream: Any, directory: Path) -> None:
        """Stream an exact-size request into a stable private inode without buffering it."""
        length = spec["length"]
        path = directory / "upload.zim"
        descriptor = -1
        digest = hashlib.sha256()
        received = 0
        last_published = 0
        try:
            descriptor = os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise ManagerError("local import staging inode is not a regular file")
            with os.fdopen(descriptor, "wb") as destination:
                descriptor = -1
                while received < length:
                    if self.cancel_requested.is_set():
                        raise AcquisitionCancelled("local import cancelled by operator")
                    self._require_import_space(length, length - received)
                    chunk = stream.read(min(_IMPORT_BUFFER_BYTES, length - received))
                    if not chunk:
                        raise ManagerError("local import body ended before Content-Length")
                    destination.write(chunk)
                    digest.update(chunk)
                    received += len(chunk)
                    with self.lock:
                        self.operation.received_bytes = received
                        if received == length or received - last_published >= 64 * 1024 * 1024:
                            self._publish_operation()
                            last_published = received
                destination.flush()
                os.fsync(destination.fileno())
                info = os.fstat(destination.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size != length:
                    raise ManagerError("local import staged size is inconsistent")
                os.fchmod(destination.fileno(), 0o400)
            with self.lock:
                self.operation.phase = "validating"
                self.operation.detail = "upload received; validating offline"
                self._publish_operation()
            thread = threading.Thread(
                target=self._validate_import,
                args=(spec, directory, path, digest.hexdigest()),
                daemon=True,
            )
            thread.start()
        except Exception:
            self._cleanup_import(directory)
            raise
        finally:
            if descriptor >= 0:
                os.close(descriptor)

    def abort_import(self, directory: Path | None, error: Exception) -> None:
        """Record an interrupted/cancelled upload and remove only its owned staging tree."""
        if directory is not None:
            self._cleanup_import(directory)
        if isinstance(error, AcquisitionCancelled):
            self._finish(
                "cancelled", "local import cancelled", error_code="cancelled", retryable=True
            )
        else:
            self._finish(
                "failed",
                "local import was interrupted before validation",
                error_code="upload_interrupted",
                retryable=True,
            )

    def _validate_import(
        self, spec: dict[str, Any], directory: Path, archive: Path, digest: str
    ) -> None:
        """Validate, evidence, atomically adopt, activate, and prove one local import."""
        collection = spec["collection"]
        identity = spec["identity"]
        version = collection["version"]
        filename = f"{identity}_{version}.zim"
        try:
            if self.cancel_requested.is_set():
                raise AcquisitionCancelled("local import cancelled by operator")
            before = archive.lstat()
            if archive.is_symlink() or not stat.S_ISREG(before.st_mode):
                raise ManagerError("local import staging inode is unsafe")
            validation = validate_with_zimcheck(
                archive,
                executable=self.config.zimcheck_executable,
                runner=lambda args, **kwargs: _bounded_process_runner(
                    args,
                    timeout=float(kwargs["timeout"]),
                    env=kwargs.get("env"),
                    cancel_requested=self.cancel_requested.is_set,
                ),
            )
            if self.cancel_requested.is_set():
                raise AcquisitionCancelled("local import cancelled by operator")
            after = archive.lstat()
            if _file_identity(before) != _file_identity(after):
                raise ManagerError("local import staging inode changed during validation")
            report = directory / "zimcheck-report.json"
            report.write_text(validation.report_json, encoding="utf-8")
            os.chmod(report, 0o444)
            manifest = {
                "schema_version": 1,
                "collection_id": identity,
                "collection_identity": identity,
                "version": version,
                "filename": filename,
                "sha256": digest,
                "size_bytes": spec["length"],
                "source_url": "local-import",
                "checksum_url": "local-import",
                "source_metadata": {"type": "reviewed-local-import"},
                "license": collection.get("license"),
                "attribution": collection.get("attribution", ""),
                "disclaimers": collection.get("disclaimers", []),
                "zimcheck_version": validation.version,
                "zimcheck": {
                    "policy": "tangleark-official-zim-v1",
                    "hard_gate_passed": True,
                    "all_checks_status": validation.all_checks_status,
                    "checks": list(validation.checks),
                    "content_warnings": {
                        "url_internal_entries": validation.internal_link_entries,
                        "url_internal_links": validation.internal_links,
                        "url_internal_articles": validation.internal_link_articles,
                        "redundant_entries": validation.redundant_entries,
                    },
                    "report_filename": report.name,
                    "report_sha256": validation.report_sha256,
                },
                "acquired_at": datetime.now(UTC).isoformat(),
                "integrity_note": "SHA-256 detects corruption but does not prove provenance.",
            }
            manifest_path = directory / "manifest.json"
            manifest_path.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            os.chmod(manifest_path, 0o444)
            destination = directory / filename
            os.replace(archive, destination)
            os.chmod(destination, 0o400)
            for evidence in (destination, manifest_path, report):
                with evidence.open("rb") as stream:
                    os.fsync(stream.fileno())
            _fsync_directory(directory)
            with self.lock:
                self.operation.phase = "promoting"
                self._publish_operation()
            with mutation_lease(self.config.archive_root):
                _adopt_snapshot_locked(
                    self.config.archive_root,
                    directory,
                    identity,
                    version,
                    cancel_requested=self.cancel_requested.is_set,
                    before_commit=self._begin_commit,
                )
                self._mark_activating()
                self._activate(identity, version, lease_held=True)
            self._cleanup_import(directory)
            self._finish("succeeded", "verified, promoted, activated, and catalog-proven")
        except AcquisitionCancelled:
            self._cleanup_import(directory)
            self._finish(
                "cancelled", "local import cancelled", error_code="cancelled", retryable=True
            )
        except (AcquisitionError, LibraryError, ManagerError, OSError) as error:
            self._cleanup_import(directory)
            if self.cancel_requested.is_set():
                self._finish(
                    "cancelled", "local import cancelled", error_code="cancelled", retryable=True
                )
            else:
                self._finish(
                    "failed",
                    _sanitized_import_error(error),
                    error_code="import_validation_failed",
                    retryable=True,
                )
        except Exception:
            self._cleanup_import(directory)
            self._finish(
                "failed",
                "local import failed safely",
                error_code="import_failed",
                retryable=True,
            )

    def _cleanup_import(self, directory: Path) -> None:
        """Delete one opaque import directory only when it remains under the staging root."""
        try:
            if directory.parent != self.config.staging_root or not directory.name.startswith(
                ".local-import-"
            ):
                raise ManagerError("refusing unsafe import cleanup target")
            if directory.is_symlink():
                raise ManagerError("refusing symlinked import cleanup target")
            shutil.rmtree(directory, ignore_errors=False)
        except FileNotFoundError:
            return

    def _require_import_space(self, total: int, remaining_upload: int) -> None:
        """Reserve staging remainder, a full promotion copy, evidence, and safety headroom."""
        required = remaining_upload + total + _IMPORT_RESERVE_BYTES
        if (
            required > self.config.budget_bytes
            or shutil.disk_usage(self.config.archive_root).free < required
        ):
            raise ManagerError("insufficient free space for safe local import")

    def _require_strictly_newer_install(
        self, collection_id: str, target_version: str | None
    ) -> None:
        """Reject a reinstall or downgrade immediately before acquisition starts."""
        newest = self._newest_installed_version(collection_id)
        if newest is None:
            return
        requested = target_version or self._registry_collection_version(collection_id)
        if structured_version(requested) <= structured_version(newest):
            raise ManagerError(
                f"requested version {requested} is not newer than installed version {newest}"
            )

    def _is_strictly_newer_install(self, collection_id: str, target_version: str | None) -> bool:
        """Return whether a requested version advances the newest installed snapshot."""
        try:
            newest = self._newest_installed_version(collection_id)
        except LibraryUnavailable:
            return False
        if newest is None:
            return True
        requested = target_version or self._registry_collection_version(collection_id)
        return structured_version(requested) > structured_version(newest)

    def _registry_collection_version(self, collection_id: str) -> str:
        """Return one reviewed registry version, leaving unknown ids to acquisition validation."""
        registry = load_and_validate_registry(self.config.registry_path)
        collection = next(
            (item for item in registry["collections"] if item["id"] == collection_id),
            None,
        )
        return collection["version"] if collection is not None else "0000-01"

    def _newest_installed_version(self, collection_id: str) -> str | None:
        """Return the structurally newest verified snapshot for a registry identity."""
        try:
            registry = load_and_validate_registry(self.config.registry_path)
            collection = next(
                (item for item in registry["collections"] if item["id"] == collection_id),
                None,
            )
            if collection is None:
                return None
            root = self.config.archive_root
            if root.exists():
                for key in (collection["id"], collection["identity"]):
                    if os.path.lexists(trash_root(root) / f"active-{key}.zim"):
                        raise LibraryUnavailable(
                            "Restore the library from Trash before installing updates."
                        )
                    active_path = root / f"active-{key}.zim"
                    if active_path.exists() and not (root / key).exists():
                        raise LibraryUnavailable("This shared library is already installed.")
            aliases = {
                normalize_collection_identity(collection["id"]),
                normalize_collection_identity(collection["identity"]),
            }
            versions = [
                snapshot.version
                for snapshot in inventory(self.config.archive_root)
                if normalize_collection_identity(snapshot.collection_id) in aliases
            ]
        except (LibraryError, RegistryError) as error:
            raise ManagerError(str(error)) from error
        if not versions:
            return None
        return max(versions, key=structured_version)

    def _fetch(
        self,
        collection_id: str,
        target_version: str | None = None,
        target_size_bytes: int | None = None,
    ) -> None:
        try:
            self._require_online()
            result = acquire_collection(
                self.config.registry_path,
                collection_id,
                archive_root=self.config.archive_root,
                staging_root=self.config.staging_root,
                budget_bytes=self.config.budget_bytes,
                status_path=self.config.status_path,
                cancel_requested=self.cancel_requested.is_set,
                zimcheck_executable=self.config.zimcheck_executable,
                target_version=target_version,
                target_size_bytes=target_size_bytes,
                before_commit=self._begin_commit,
            )
        except AcquisitionCancelled as error:
            self._finish("cancelled", str(error))
        except AcquisitionPolicyError as error:
            if error.rejected_host is not None:
                self._audit(
                    "library_redirect_refused",
                    rejected_host=error.rejected_host,
                    reason=error.reason,
                )
            self._finish("failed", str(error))
        except (AcquisitionError, ManagerError, RegistryError, OSError) as error:
            self._finish("failed", str(error))
        except Exception as error:
            self._finish("failed", f"unexpected acquisition failure: {error}")
        else:
            try:
                with mutation_lease(self.config.archive_root):
                    self._mark_activating()
                    self._activate(result.collection_id, result.version, lease_held=True)
            except AcquisitionCancelled as error:
                self._finish("cancelled", str(error), error_code="cancelled", retryable=True)
            except (LibraryError, ManagerError, OSError) as error:
                self._finish("failed", f"promoted but activation failed: {error}")
            else:
                self._finish("succeeded", "verified, promoted, and activated")

    def _require_online(self) -> None:
        """Fail closed before any content-discovery or acquisition network path."""
        if self.config.offline_mode:
            raise ManagerError("online content checks and installs are disabled in offline mode")

    def set_active(self, collection_id: str, version: str, *, active: bool) -> None:
        """Activate/roll back or take one collection offline under the shared mutation lease."""
        self._require_idle()
        self._audit(
            "library_activation_requested",
            collection_id=collection_id,
            version=version,
            active=active,
        )
        with mutation_lease(self.config.archive_root):
            if active:
                self._activate(collection_id, version, lease_held=True)
            else:
                deactivate_snapshot(self.config.archive_root, collection_id, version)
                try:
                    self._reload_browser(collection_id, None)
                except ManagerError as error:
                    activate_snapshot(self.config.archive_root, collection_id, version)
                    try:
                        self._reload_browser(collection_id, version)
                    except ManagerError as rollback_error:
                        raise ManagerError(
                            f"take-offline failed ({error}); snapshot was restored on disk but "
                            f"browser recovery failed ({rollback_error})"
                        ) from rollback_error
                    raise ManagerError(
                        f"take-offline failed and snapshot {version} was restored"
                    ) from error
        self._audit(
            "library_activation_changed",
            collection_id=collection_id,
            version=version,
            active=active,
        )

    def remove(self, collection_id: str, version: str) -> Path:
        """Move an inactive snapshot to trash while no other archive mutation runs."""
        self._require_idle()
        snapshots = [
            item
            for item in inventory(self.config.archive_root)
            if normalize_collection_identity(item.collection_id)
            == normalize_collection_identity(collection_id)
        ]
        target = next((item for item in snapshots if item.version == version), None)
        if target is None:
            raise ManagerError("requested installed snapshot is unavailable")
        if target.active:
            raise ManagerError("active snapshot cannot be removed")
        if not any(item.active for item in snapshots):
            raise ManagerError(
                "cannot remove the only usable snapshot without an active replacement"
            )
        self._audit(
            "library_removal_requested",
            collection_id=collection_id,
            version=version,
        )
        with mutation_lease(self.config.archive_root):
            destination = move_to_trash(self.config.archive_root, collection_id, version)
        self._audit(
            "library_moved_to_trash",
            collection_id=collection_id,
            version=version,
            destination=str(destination),
        )
        return destination

    def change_library(self, collection_id: str, revision: str, *, restore: bool) -> None:
        """Apply one confirmed whole-library operation under the shared archive lease."""
        root = self.config.archive_root
        with self.lock, mutation_lease(root):
            if self.operation.state == "running":
                raise ManagerError("another library mutation is already running")
            row = next((r for r in self.private_catalog() if r["id"] == collection_id), None)
            info = row and row.get("lifecycle")
            if not info or info["revision"] != revision or info["removed"] != restore:
                raise ManagerError("Library changed. Refresh Libraries before trying again.")
            if not restore and not info["can_remove"]:
                raise ManagerError("Keep at least one library online. Install another first.")
            key = info["key"]
            self._audit("library_change_requested", collection_id=collection_id, restore=restore)

            relocate_library(root, key, restore=restore, reload=self._reload_inventory)
            self.available_updates.pop(collection_id, None)
            self._audit(
                "library_restored" if restore else "library_trashed", collection_id=collection_id
            )

    def _reload_inventory(self) -> None:
        """Check every surviving active file, including the unchanged fallback."""
        root = self.config.archive_root
        expected = {p.stem for p in root.glob("active-*.zim")}
        if not expected:
            raise ManagerError("No remaining library to serve")
        self._reload_browser("library inventory", None, expected_books=expected)

    def _activate(self, collection_id: str, version: str, *, lease_held: bool = False) -> None:
        def transition() -> None:
            previous = active_version(self.config.archive_root, collection_id)
            activate_snapshot(self.config.archive_root, collection_id, version)
            try:
                self._reload_browser(collection_id, version)
            except ManagerError as error:
                if previous is None:
                    deactivate_snapshot(self.config.archive_root, collection_id, version)
                else:
                    activate_snapshot(self.config.archive_root, collection_id, previous)
                try:
                    self._reload_browser(collection_id, previous)
                except ManagerError as rollback_error:
                    raise ManagerError(
                        f"activation failed ({error}); prior snapshot was restored on disk but "
                        f"browser recovery failed ({rollback_error})"
                    ) from rollback_error
                raise ManagerError(
                    f"activation failed and prior snapshot {previous or 'offline'} was restored"
                ) from error

        if lease_held:
            transition()
        else:
            with mutation_lease(self.config.archive_root):
                transition()

    def _restart_kiwix(self) -> None:
        """Use the fixed-target preview broker or the existing trusted Compose command."""
        if self.config.reload_socket is not None:
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                    client.settimeout(60)
                    client.connect(str(self.config.reload_socket))
                    client.sendall(b"RELOAD\n")
                    client.shutdown(socket.SHUT_WR)
                    if client.recv(3, socket.MSG_WAITALL) != b"OK\n":
                        raise ManagerError("Kiwix reload was rejected")
            except OSError as error:
                raise ManagerError("Kiwix reload service unavailable") from error
            return
        command = list(self.config.reload_command)
        if not command or command[0].startswith("-"):
            raise ManagerError("configured Compose command is invalid")
        executable = command[0] if Path(command[0]).is_absolute() else shutil.which(command[0])
        if not executable:
            raise ManagerError(f"Compose command executable is unavailable: {command[0]}")
        command[0] = executable
        try:
            subprocess.run(
                command,
                cwd=self.config.deploy_root,
                check=True,
                timeout=60,
                env=_minimal_child_environment(),
            )
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise ManagerError(f"cannot reload Kiwix: {error}") from error

    def _reload_browser(
        self, collection_id: str, version: str | None, *, expected_books: set[str] | None = None
    ) -> None:
        """Normalize filesystem and catalog proof failures for activation rollback."""
        try:
            self._restart_and_verify(collection_id, version, expected_books)
        except (LibraryError, OSError) as error:
            raise ManagerError("Cannot verify the active archive after reload") from error

    def _restart_and_verify(
        self, collection_id: str, version: str | None, expected_books: set[str] | None
    ) -> None:
        """Restart Kiwix and prove the browser catalog reflects the requested state."""

        def verify(body: bytes) -> None:
            """Check whole-library changes against all remaining active links."""
            books = _catalog_book_ids(body)
            root = self.config.archive_root
            if expected_books is not None:
                missing = expected_books - books
                alternatives = set()
                for name in missing:
                    key = name.removeprefix("active-")
                    installed = active_version(root, key)
                    if installed is None:
                        raise ManagerError("Kiwix is missing an active library")
                    alternatives.add(f"{key}_{installed}")
                if books != (expected_books - missing) | alternatives:
                    raise ManagerError("Kiwix did not load the expected set of libraries")
            elif version is not None and f"active-{collection_id}" in books:
                # Kiwix uses the hardlink basename on appliances. It has no version
                # suffix, so bind it to the validated snapshot inode after restart.
                if active_version(root, collection_id) != version or any(
                    name.startswith(f"{collection_id}_") for name in books
                ):
                    raise ManagerError("Kiwix active link does not prove the requested version")
            else:
                _verify_catalog_snapshot(body, collection_id, version)

        if self.config.reload_callback is not None:
            catalog_body = self.config.reload_callback()
            if not isinstance(catalog_body, bytes):
                raise ManagerError("reload callback must return Kiwix catalog bytes")
            verify(catalog_body)
            return
        self._restart_kiwix()
        request = Request(
            self.config.archive_origin + "/catalog/v2/entries?count=-1",
            headers={
                "Accept": "application/atom+xml",
                "Host": self.config.archive_host_header,
            },
        )
        deadline = time.monotonic() + 60
        last_error = "Kiwix catalog did not answer"
        while time.monotonic() < deadline:
            try:
                with urlopen(request, timeout=3) as response:
                    if response.status == 200:
                        body = response.read(_MAX_KIWIX_CATALOG_BYTES + 1)
                        verify(body)
                        return
            except (OSError, ManagerError) as error:
                last_error = str(error)
            time.sleep(1)
        expected = version or "offline"
        raise ManagerError(
            f"Kiwix did not load {collection_id} {expected} after reload: {last_error}"
        )

    def _require_idle(self) -> None:
        with self.lock:
            if self.operation.state == "running":
                raise ManagerError("another library mutation is already running")

    def transfer_status(self) -> dict[str, Any] | None:
        """Return bounded acquisition progress without trusting it as HTML."""
        try:
            if self.config.status_path.stat().st_size > 65_536:
                return None
            payload = json.loads(self.config.status_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return payload if isinstance(payload, dict) else None

    def capacity_status(self) -> dict[str, int]:
        """Report live filesystem headroom for pre-install disclosure."""
        path = self.config.archive_root
        while not path.exists() and path != path.parent:
            path = path.parent
        usage = shutil.disk_usage(path)
        return {
            "free_bytes": usage.free,
            "total_bytes": usage.total,
            "budget_bytes": self.config.budget_bytes,
            "configured_budget_bytes": self.config.budget_bytes,
        }

    def capabilities(self, route_prefix: str) -> dict[str, Any]:
        """Return action limits; these never replace server-side validation."""
        path = f"{route_prefix}/api/libraries/import" if route_prefix else "/api/libraries/import"
        return {
            "contract_version": 1,
            "library_actions": {
                "install": not self.config.offline_mode,
                "update": not self.config.offline_mode,
                "remove": True,
                "activate": True,
                "cancel": True,
            },
            "local_library_import": {
                "contract_version": 1,
                "enabled": True,
                "path": path,
                "method": "POST",
                "content_type": "application/octet-stream",
                "requires_content_length": True,
                "max_request_bytes": max(
                    0, (self.config.budget_bytes - _IMPORT_RESERVE_BYTES) // 2
                ),
                "stream_buffer_bytes": _IMPORT_BUFFER_BYTES,
            },
        }

    def private_catalog(self) -> list[dict[str, Any]]:
        """Add server-authoritative removal state to the validated catalog."""
        result = catalog(self.config.registry_path, self.config.archive_root)
        if self.config.archive_root.exists():
            describe_libraries(self.config.archive_root, result, self.config.reference_root)
        for library in result:
            active = library.get("active_version")
            for snapshot in library["installed"]:
                removable = not snapshot["active"] and active is not None
                snapshot["removable"] = removable
                snapshot["remove_block_reason"] = (
                    None
                    if removable
                    else "active snapshot"
                    if snapshot["active"]
                    else "activate a validated replacement before removal"
                )
        return result

    def _finish(
        self,
        state: str,
        detail: str,
        *,
        error_code: str | None = None,
        retryable: bool = False,
    ) -> None:
        with self.lock:
            self.operation.state = state
            self.operation.cancellable = False
            self.operation.detail = detail[:500]
            self.operation.error_code = error_code
            self.operation.retryable = retryable
            if state == "succeeded":
                self.operation.phase = "catalog-proof"
            self.operation.finished_at = datetime.now(UTC).isoformat()
            self._publish_operation()
            try:
                self._audit(
                    f"library_{self.operation.action or 'mutation'}_{state}",
                    collection_id=self.operation.collection_id,
                    detail=self.operation.detail,
                )
            except ManagerError as error:
                self.operation.state = f"{state}_audit_failed"
                self.operation.detail = f"{self.operation.detail}; {error}"[:500]
                self._publish_operation()

    def _load_operation(self) -> tuple[Operation, bool]:
        try:
            payload = json.loads(self.operation_path.read_text(encoding="utf-8"))
            operation = Operation(**payload)
        except (OSError, ValueError, TypeError):
            return Operation(), False
        if operation.state != "idle" and (
            not isinstance(operation.operation_id, str)
            or not _OPERATION_ID_RE.fullmatch(operation.operation_id)
        ):
            operation.operation_id = _new_operation_id()
        if operation.request_id is not None and (
            not isinstance(operation.request_id, str)
            or not _OPERATION_ID_RE.fullmatch(operation.request_id)
        ):
            operation.request_id = None
        if operation.state == "running":
            operation.state = "failed"
            operation.cancellable = False
            operation.detail = "manager restarted while the operation was running"
            operation.error_code = "interrupted"
            operation.retryable = True
            operation.finished_at = datetime.now(UTC).isoformat()
            return operation, True
        return operation, False

    def _publish_operation(self) -> None:
        try:
            self.operation_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.operation_path.with_name(".operation.json.tmp")
            temporary.write_text(
                json.dumps(asdict(self.operation), sort_keys=True) + "\n", encoding="utf-8"
            )
            with temporary.open("r+b") as stream:
                os.fsync(stream.fileno())
            temporary.replace(self.operation_path)
            _fsync_directory(self.operation_path.parent)
        except OSError as error:
            raise ManagerError(f"cannot durably publish manager operation: {error}") from error

    def _audit(self, event: str, **details: object) -> None:
        try:
            self.config.audit_path.parent.mkdir(parents=True, exist_ok=True)
            record = {"at": datetime.now(UTC).isoformat(), "event": event, **details}
            descriptor = os.open(
                self.config.audit_path,
                os.O_APPEND | os.O_CREAT | os.O_WRONLY,
                0o600,
            )
            os.chmod(self.config.audit_path, 0o600)
            with self.audit_lock, os.fdopen(descriptor, "a", encoding="utf-8") as stream:
                stream.write(json.dumps(record, sort_keys=True) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
        except OSError as error:
            raise ManagerError(f"cannot durably record manager audit: {error}") from error


class _ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve(
    config: ManagerConfig,
    host: str = "127.0.0.1",
    port: int = 8081,
    *,
    unix_socket: Path | None = None,
) -> None:
    """Serve the operator UI until interrupted."""
    if host not in {"127.0.0.1", "::1"}:
        raise ManagerError("manager listener must bind to loopback")
    same_browser_origin = _origin_identity(config.archive_origin) == _origin_identity(
        config.manager_origin
    )
    same_direct_endpoint = _normalized_network_endpoint(
        config.archive_origin
    ) == _normalized_network_endpoint(config.manager_origin)
    if same_browser_origin or (unix_socket is None and same_direct_endpoint):
        raise ManagerError("archive origin must not target the manager listener")
    manager_scheme = urlsplit(config.manager_origin).scheme
    manager_host, _manager_port = _manager_authority(config.manager_origin)
    try:
        manager_address = ipaddress.ip_address(
            "127.0.0.1" if manager_host == "localhost" else manager_host
        )
        loopback_http = manager_scheme == "http" and manager_address.is_loopback
    except ValueError:
        loopback_http = False
    if manager_scheme == "http" and not loopback_http:
        raise ManagerError("HTTP manager origin is allowed only for explicit loopback development")
    if manager_scheme == "https":
        _validate_browser_publication(config)
    _publish_browser_manager_config(config)
    state = ManagerState(config)
    handler = _handler(state)
    if unix_socket is None:
        server = ThreadingHTTPServer((host, port), handler)
    else:
        unix_socket.parent.mkdir(parents=True, exist_ok=True)
        with suppress(FileNotFoundError):
            unix_socket.unlink()
        server = _ThreadingUnixHTTPServer(str(unix_socket), handler)
        os.chmod(unix_socket, 0o666)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        if unix_socket is not None:
            with suppress(FileNotFoundError):
                unix_socket.unlink()


def _normalized_network_endpoint(origin: str) -> tuple[str, str, int]:
    """Collapse equivalent loopback spellings for direct-listener self-target checks."""
    scheme, host, port = _origin_identity(origin)
    normalized_host = host.rstrip(".")
    if normalized_host == "localhost":
        normalized_host = "loopback"
    else:
        try:
            address = ipaddress.ip_address(normalized_host)
        except ValueError:
            pass
        else:
            normalized_host = "loopback" if address.is_loopback else address.compressed
    return scheme, normalized_host, port


def _manager_authority(origin: str) -> tuple[str, int]:
    """Return the normalized credential-free host and effective port for an origin."""
    parsed = urlsplit(origin)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ManagerError("manager origin must be a credential-free HTTP(S) origin")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as error:
        raise ManagerError("manager origin contains an invalid port") from error
    return parsed.hostname.lower().rstrip("."), port


def _origin_identity(value: str) -> tuple[str, str, int]:
    """Return a normalized scheme, DNS host, and effective port for an HTTP(S) URL."""
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ManagerError("browser origin must be HTTP(S) with a host")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as error:
        raise ManagerError("browser origin contains an invalid port") from error
    return parsed.scheme, parsed.hostname.lower(), port


def validate_browser_manager_route(manager_url: str | None, manager_origin: str) -> tuple[str, str]:
    """Validate the one browser-visible Settings route and return its URL and path prefix."""
    if not isinstance(manager_url, str) or not manager_url or manager_url != manager_url.strip():
        raise ManagerError("TANGLEARK_BROWSER_MANAGER_URL is required for HTTPS readiness")
    if any(ord(character) <= 0x1F or ord(character) == 0x7F for character in manager_url):
        raise ManagerError("TANGLEARK_BROWSER_MANAGER_URL contains unsafe characters")
    try:
        parsed = urlsplit(manager_url)
        origin = urlsplit(manager_origin)
        browser_identity = _origin_identity(manager_url)
        manager_identity = _origin_identity(manager_origin)
    except (TypeError, ValueError) as error:
        raise ManagerError("browser manager URL or manager origin is invalid") from error
    browser_origin = f"{parsed.scheme}://{parsed.netloc}"
    try:
        ipaddress.ip_address(parsed.hostname or "")
        external_dns_name = False
    except ValueError:
        external_dns_name = parsed.hostname not in {None, "localhost"}
    loopback_http = parsed.scheme == "http" and parsed.hostname in {
        "127.0.0.1",
        "::1",
        "localhost",
    }
    external_https = parsed.scheme == "https" and external_dns_name and parsed.path == "/settings/"
    if (
        origin.scheme not in {"http", "https"}
        or origin.hostname is None
        or origin.username is not None
        or origin.password is not None
        or origin.path not in {"", "/"}
        or origin.query
        or origin.fragment
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or browser_identity != manager_identity
        or not (external_https or (loopback_http and parsed.path in {"", "/", "/settings/"}))
    ):
        raise ManagerError(
            "browser manager URL must be the matching non-loopback HTTPS /settings/ route "
            "or an exact loopback HTTP root or /settings/ route"
        )
    prefixed = parsed.path == "/settings/"
    canonical_url = manager_url if prefixed else browser_origin + "/"
    return canonical_url, "/settings" if prefixed else ""


def _validate_browser_publication(config: ManagerConfig) -> tuple[str, str]:
    """Validate trusted Settings against the separately hosted archive-content origin."""
    settings_url, prefix = validate_browser_manager_route(
        config.browser_manager_url, config.manager_origin
    )
    if urlsplit(settings_url).scheme == "https":
        content_url = _browser_content_url(config)
        if _origin_identity(settings_url) == _origin_identity(content_url):
            raise ManagerError(
                "remote Settings must use an HTTPS origin distinct from archive content"
            )
    return settings_url, prefix


def _normalize_host_header(value: str, manager_origin: str) -> tuple[str, int]:
    """Parse one Host header without accepting credentials, paths, or ambiguous ports."""
    if not value or any(character.isspace() for character in value):
        raise ManagerError("Host header is invalid")
    parsed = urlsplit(f"//{value}")
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise ManagerError("Host header is invalid")
    try:
        origin_scheme = urlsplit(manager_origin).scheme
        port = parsed.port or (443 if origin_scheme == "https" else 80)
    except ValueError as error:
        raise ManagerError("Host header contains an invalid port") from error
    return parsed.hostname.lower().rstrip("."), port


def _minimal_child_environment() -> dict[str, str]:
    """Return only execution essentials, excluding manager and unrelated credentials."""
    return {key: os.environ[key] for key in _CHILD_ENV_KEYS if key in os.environ}


def _handler(state: ManagerState) -> type[BaseHTTPRequestHandler]:
    try:
        _settings_url, route_prefix = validate_browser_manager_route(
            state.config.browser_manager_url, state.config.manager_origin
        )
    except ManagerError:
        route_prefix = ""

    class Handler(BaseHTTPRequestHandler):
        server_version = "TangleArkManager"
        sys_version = ""

        def do_GET(self) -> None:
            if not self._host_valid():
                self._json(HTTPStatus.MISDIRECTED_REQUEST, {"error": "host rejected"})
                return
            path = self._route_path()
            if path == "/":
                self._send_asset(_manager_html(state.config), "text/html; charset=utf-8", html=True)
                return
            if path == "/manager.css":
                self._send_asset(_MANAGER_CSS, "text/css; charset=utf-8")
                return
            if path == "/manager.js":
                self._send_asset(_manager_js(state.config), "text/javascript; charset=utf-8")
                return
            if path == "/api/coming-soon":
                self._json(HTTPStatus.OK, state.roadmap.read())
                return
            if path == "/api/onboarding":
                try:
                    self._json(HTTPStatus.OK, _public_onboarding(state))
                except (LibraryError, RegistryError, OSError) as error:
                    self._json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
                return
            try:
                if path == "/api/status":
                    self._json(
                        HTTPStatus.OK,
                        {
                            "capabilities": state.capabilities(route_prefix),
                            "operation": asdict(state.operation),
                            "transfer": state.transfer_status(),
                            "capacity": state.capacity_status(),
                            "offline_mode": state.config.offline_mode,
                            "content_checked_at": state.content_checked_at,
                            "archive_origin": state.config.archive_origin,
                            "software_update": state.software.public_status(),
                            "release": {
                                "version": state.config.release_tag,
                                "commit": state.config.release_commit,
                            },
                        },
                    )
                elif path == "/api/libraries":
                    self._json(
                        HTTPStatus.OK,
                        {"libraries": state.private_catalog()},
                    )
                else:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except (SoftwareUpdateError, LibraryError, RegistryError, OSError) as error:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(error)})

        def do_POST(self) -> None:
            if not self._host_valid():
                self._json(HTTPStatus.MISDIRECTED_REQUEST, {"error": "host rejected"})
                return
            path = self._route_path()
            if not self._origin_valid():
                self._json(HTTPStatus.FORBIDDEN, {"error": "origin rejected"})
                return
            if path == "/api/libraries/import":
                self._handle_import()
                return
            try:
                payload = self._read_json()
                if path == "/api/libraries/check-updates":
                    self._json(HTTPStatus.OK, {"updates": state.check_updates()})
                elif path == "/api/software-updates/preference":
                    state.software.set_automatic(payload.get("automatic"))
                    self._json(HTTPStatus.OK, {"software_update": state.software.public_status()})
                elif path == "/api/software-updates/check":
                    self._json(
                        HTTPStatus.ACCEPTED, {"software_update": state.software.request("check")}
                    )
                elif path == "/api/software-updates/install":
                    self._json(
                        HTTPStatus.ACCEPTED,
                        {"software_update": state.software.request("install")},
                    )
                elif path == "/api/software-updates/rollback":
                    self._json(
                        HTTPStatus.ACCEPTED,
                        {"software_update": state.software.request("rollback")},
                    )
                elif path == "/api/libraries/install":
                    state.start_fetch(
                        _required(payload, "collection_id"),
                        target_version=payload.get("target_version"),
                        target_size_bytes=payload.get("target_size_bytes"),
                    )
                    self._json(HTTPStatus.ACCEPTED, {"operation": asdict(state.operation)})
                elif path in {"/api/libraries/active", "/api/libraries/online"}:
                    state.set_active(
                        _required(payload, "collection_id"),
                        _required(payload, "version"),
                        active=payload.get("online") is True,
                    )
                    self._json(HTTPStatus.OK, {"ok": True})
                elif path == "/api/libraries/cancel":
                    operation = state.cancel_operation(payload.get("operation_id"))
                    self._json(HTTPStatus.ACCEPTED, {"operation": asdict(operation)})
                elif path in {"/api/libraries/uninstall", "/api/libraries/restore"}:
                    state.change_library(
                        _required(payload, "collection_id"),
                        _required(payload, "revision"),
                        restore=path.endswith("/restore"),
                    )
                    self._json(HTTPStatus.OK, {"ok": True})
                elif path == "/api/libraries/remove":
                    destination = state.remove(
                        _required(payload, "collection_id"),
                        _required(payload, "version"),
                    )
                    self._json(HTTPStatus.OK, {"ok": True, "trash_path": str(destination)})
                else:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except OperationConflict as error:
                self._json(
                    HTTPStatus.CONFLICT,
                    {"error": str(error), "operation": asdict(state.operation)},
                )
            except (
                ManagerError,
                SoftwareUpdateError,
                LibraryError,
                RegistryError,
                ValueError,
            ) as error:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(error)})

        def _host_valid(self) -> bool:
            """Accept exactly one normalized Host matching the configured manager origin."""
            values = self.headers.get_all("Host", failobj=[])
            if len(values) != 1:
                return False
            try:
                supplied = _normalize_host_header(values[0], state.config.manager_origin)
                expected = _manager_authority(state.config.manager_origin)
            except ManagerError:
                return False
            return supplied == expected

        def _origin_valid(self) -> bool:
            values = self.headers.get_all("Origin", failobj=[])
            return len(values) == 1 and values[0] == state.config.manager_origin

        def _handle_import(self) -> None:
            directory: Path | None = None
            begun = False
            try:
                if self.headers.get_all("Transfer-Encoding", failobj=[]):
                    raise ManagerError("Transfer-Encoding is not accepted for local import")
                content_types = self.headers.get_all("Content-Type", failobj=[])
                lengths = self.headers.get_all("Content-Length", failobj=[])
                collections = self.headers.get_all("X-TangleArk-Collection-Id", failobj=[])
                versions = self.headers.get_all("X-TangleArk-Version", failobj=[])
                request_ids = self.headers.get_all("X-TangleArk-Request-Id", failobj=[])
                if content_types != ["application/octet-stream"]:
                    raise ManagerError("local import requires application/octet-stream")
                if len(lengths) != 1 or not lengths[0].isdigit():
                    raise ManagerError("local import requires one valid Content-Length")
                if len(collections) != 1 or len(versions) != 1:
                    raise ManagerError("local import registry identity headers are required")
                if len(request_ids) != 1 or not _OPERATION_ID_RE.fullmatch(request_ids[0]):
                    raise ManagerError("local import requires one valid request id")
                length = int(lengths[0])
                spec = state.import_spec(collections[0], versions[0], length)
                directory = state.begin_import(spec, request_ids[0])
                begun = True
                self.connection.settimeout(30)
                state.receive_import(spec, self.rfile, directory)
            except OperationConflict as error:
                self.close_connection = True
                with suppress(BrokenPipeError, ConnectionResetError):
                    self._json(
                        HTTPStatus.CONFLICT,
                        {"error": str(error), "operation": asdict(state.operation)},
                    )
                return
            except (
                TimeoutError,
                AcquisitionCancelled,
                ManagerError,
                RegistryError,
                LibraryError,
                OSError,
            ) as error:
                if begun:
                    state.abort_import(directory, error)
                self.close_connection = True
                with suppress(BrokenPipeError, ConnectionResetError):
                    self._json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "error": _sanitized_import_error(error),
                            "error_code": (
                                "upload_rejected" if not begun else "upload_interrupted"
                            ),
                            "retryable": begun,
                            "operation": asdict(state.operation) if begun else None,
                        },
                    )
                return
            self.close_connection = True
            # A completed upload is server-owned once validation starts. Losing the
            # response transport must not cancel validation/promotion; an exact-ID
            # cancellation request remains available on a separate connection.
            with suppress(BrokenPipeError, ConnectionResetError):
                self._json(HTTPStatus.ACCEPTED, {"operation": asdict(state.operation)})

        def _route_path(self) -> str:
            """Map the validated external Settings prefix onto the loopback handler routes."""
            path = urlsplit(self.path).path
            if not route_prefix:
                return path
            if path in {route_prefix, route_prefix + "/"}:
                return "/"
            if path.startswith(route_prefix + "/"):
                return path[len(route_prefix) :]
            return path

        def _read_json(self) -> dict[str, Any]:
            if self.headers.get_all("Transfer-Encoding", failobj=[]):
                raise ManagerError("Transfer-Encoding is not accepted")
            content_types = self.headers.get_all("Content-Type", failobj=[])
            lengths = self.headers.get_all("Content-Length", failobj=[])
            if content_types != ["application/json"]:
                raise ManagerError("JSON requests require application/json")
            if len(lengths) != 1:
                raise ManagerError("exactly one Content-Length is required")
            try:
                length = int(lengths[0])
            except ValueError as error:
                raise ManagerError("invalid content length") from error
            if not 0 < length <= 65_536:
                raise ManagerError("JSON body is required and must be at most 64 KiB")
            try:
                value = json.loads(self.rfile.read(length))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise ManagerError("invalid JSON body") from error
            if not isinstance(value, dict):
                raise ManagerError("JSON body must be an object")
            return value

        def _json(
            self,
            status: HTTPStatus,
            payload: dict[str, Any],
            *,
            extra_headers: tuple[tuple[str, str], ...] = (),
        ) -> None:
            body = json.dumps(payload, sort_keys=True).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for name, value in extra_headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _send_asset(self, body: str, content_type: str, *, html: bool = False) -> None:
            payload = body.encode()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            if html:
                policy = (
                    "default-src 'none'; style-src 'self'; script-src 'self'; "
                    "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
                    "form-action 'none'"
                )
                self.send_header("Content-Security-Policy", policy)
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:
            return

    return Handler


def _bounded_process_runner(
    args: list[str],
    *,
    timeout: float,
    env: dict[str, str] | None,
    cancel_requested: Callable[[], bool],
) -> subprocess.CompletedProcess[str]:
    """Run zimcheck with bounded pipe capture, timeout, cancellation, and process-group kill."""
    started = time.monotonic()
    try:
        process = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            start_new_session=True,
        )
    except OSError:
        raise
    assert process.stdout is not None and process.stderr is not None
    stdout_descriptor = process.stdout.fileno()
    stderr_descriptor = process.stderr.fileno()
    selector = selectors.DefaultSelector()
    buffers: dict[int, bytearray] = {
        stdout_descriptor: bytearray(),
        stderr_descriptor: bytearray(),
    }
    streams = {stdout_descriptor: process.stdout, stderr_descriptor: process.stderr}
    for descriptor in streams:
        os.set_blocking(descriptor, False)
        selector.register(descriptor, selectors.EVENT_READ)

    def stop() -> None:
        try:
            os.killpg(process.pid, 9)
        except (OSError, ProcessLookupError):
            process.kill()

    def append_output(descriptor: int, chunk: bytes) -> None:
        buffers[descriptor].extend(chunk)
        if sum(len(value) for value in buffers.values()) > _MAX_ZIMCHECK_OUTPUT_BYTES:
            stop()
            raise AcquisitionError("zimcheck output exceeded the validation limit")

    try:
        while selector.get_map():
            if cancel_requested():
                stop()
                raise AcquisitionCancelled("local import cancelled by operator")
            if time.monotonic() - started > timeout:
                stop()
                raise AcquisitionError("zimcheck exceeded its validation timeout")
            for key, _events in selector.select(0.1):
                descriptor = key.fd
                try:
                    chunk = os.read(descriptor, 65_536)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(descriptor)
                    continue
                append_output(descriptor, chunk)
            if process.poll() is not None:
                for descriptor in list(selector.get_map()):
                    try:
                        chunk = os.read(descriptor, 65_536)
                    except BlockingIOError:
                        continue
                    if chunk:
                        append_output(descriptor, chunk)
                    else:
                        selector.unregister(descriptor)
        returncode = process.wait(timeout=1)
    finally:
        selector.close()
        process.stdout.close()
        process.stderr.close()
        if process.poll() is None:
            stop()
            process.wait()
    stdout = bytes(buffers[stdout_descriptor]).decode("utf-8", errors="replace")
    stderr = bytes(buffers[stderr_descriptor]).decode("utf-8", errors="replace")
    return subprocess.CompletedProcess(args, returncode, stdout, stderr)


def _sanitized_import_error(error: Exception) -> str:
    """Map local-import failures to bounded messages that reveal no paths or tool output."""
    message = str(error).lower()
    if isinstance(error, AcquisitionCancelled):
        return "local import was cancelled"
    if "free space" in message or "budget" in message or "no space" in message:
        return "insufficient free space for safe local import"
    if "content-length" in message or "body ended" in message or "interrupted" in message:
        return "local import upload was incomplete"
    if "registry" in message or "version" in message or "size does not match" in message:
        return "local import does not match the reviewed catalog entry"
    if "already" in message or "replace existing" in message:
        return "this library version is already installed"
    return "local library validation failed"


def _file_identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    """Bind a staged inode across validation using mutation-sensitive metadata."""
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _required(payload: dict[str, Any], field: str) -> str:
    value = payload.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ManagerError(f"{field} is required")
    return value.strip()


def _publish_browser_manager_config(config: ManagerConfig) -> None:
    """Publish only a validated, explicitly configured manager settings origin."""
    try:
        settings_url, _prefix = _validate_browser_publication(config)
    except ManagerError:
        settings_url = None
    path = config.status_path.with_name("manager.json")
    release_version = (
        config.release_tag
        if re.fullmatch(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)", config.release_tag)
        else None
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(
        json.dumps(
            {
                "schema": 3,
                "available": settings_url is not None,
                "settings_url": settings_url,
                "release_version": release_version,
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)


def _catalog_book_ids(body: bytes) -> set[str]:
    """Read book IDs from a bounded local Kiwix Atom catalog."""
    if len(body) > _MAX_KIWIX_CATALOG_BYTES:
        raise ManagerError("Kiwix catalog exceeds the 1 MiB verification limit")
    text = _decode_catalog_xml(body)
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError) as error:
        raise ManagerError("Kiwix returned an invalid catalog") from error

    book_ids: set[str] = set()
    entries = 0
    for element in root.iter():
        if _xml_local_name(element.tag) != "entry":
            continue
        entries += 1
        if entries > _MAX_KIWIX_CATALOG_ENTRIES:
            raise ManagerError("Kiwix catalog has too many entries to verify safely")
        for child in element:
            if _xml_local_name(child.tag) != "link" or child.get("type") != "text/html":
                continue
            href = child.get("href", "")
            if href.startswith("/content/"):
                book_id = href.removeprefix("/content/").removesuffix("/")
                if book_id and "/" not in book_id:
                    book_ids.add(book_id)

    return book_ids


def _verify_catalog_snapshot(body: bytes, collection_id: str, version: str | None) -> None:
    """Require one exact snapshot in a bounded local Kiwix Atom catalog."""
    book_ids = _catalog_book_ids(body)
    if f"active-{collection_id}" in book_ids and version is None:
        raise ManagerError("Kiwix still exposes the active library")
    prefix = f"{collection_id}_"
    loaded_versions = sorted(
        book_id.removeprefix(prefix) for book_id in book_ids if book_id.startswith(prefix)
    )
    if version is None:
        if loaded_versions:
            raise ManagerError(
                f"Kiwix still exposes {collection_id} versions: {', '.join(loaded_versions)}"
            )
        return
    expected = f"{collection_id}_{version}"
    if expected not in book_ids or loaded_versions != [version]:
        found = ", ".join(loaded_versions) if loaded_versions else "none"
        raise ManagerError(
            f"Kiwix catalog must contain only {expected}; loaded versions for collection: {found}"
        )


def _decode_catalog_xml(body: bytes) -> str:
    """Decode only UTF-8/UTF-16 catalogs and reject DTD syntax before parsing."""
    if body.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    elif body.startswith(b"\x00<"):
        encoding = "utf-16-be"
    elif body.startswith(b"<\x00"):
        encoding = "utf-16-le"
    else:
        encoding = "utf-8-sig"
    try:
        text = body.decode(encoding)
    except UnicodeDecodeError as error:
        raise ManagerError("Kiwix catalog has an unsupported encoding") from error
    upper = text.upper()
    if any(marker in upper for marker in _FORBIDDEN_XML_MARKERS):
        raise ManagerError("Kiwix catalog must not contain DTD or entity declarations")
    return text


def _xml_local_name(tag: str) -> str:
    """Return an XML tag's namespace-independent local name."""
    return tag.rsplit("}", 1)[-1]


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _public_onboarding(state: ManagerState) -> dict[str, Any]:
    """Return registry metadata only; never inspect large archives for onboarding."""
    libraries = load_and_validate_registry(state.config.registry_path)["collections"]
    if not libraries:
        return {"demo_available": True, "library": None}
    library = min(libraries, key=lambda item: item["priority"])
    return {
        "demo_available": True,
        "library": {
            "id": library["id"],
            "name": library["name"],
            "description": library["description"],
            "version": library["version"],
            "size_bytes": library["size_bytes"],
        },
    }


_LIBRARY_URL_MARKER = "__TANGLEARK_LIBRARY_URL__"
_PREVIEW_MARKER = "__TANGLEARK_PREVIEW_MARKER__"
_MANAGER_BASE_MARKER = "__TANGLEARK_MANAGER_BASE__"


# Inline the same local artwork as the reader without opening a network asset route.
_HORIZON = Path(__file__).with_name("horizon.html").read_text(encoding="utf-8").strip()
_MANAGER_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#f5f7f6">
<title>TangleArk Settings</title><link rel="stylesheet" href="__TANGLEARK_MANAGER_BASE__/manager.css">
<script src="__TANGLEARK_MANAGER_BASE__/manager.js" defer></script></head><body>
__TANGLEARK_PREVIEW_MARKER__
<nav class="app-header" aria-label="Primary navigation">
<div class="brand-block">
<a class="brand" href="__TANGLEARK_LIBRARY_URL__" aria-label="Back to TangleArk home">
__TANGLEARK_HORIZON__<span class="brand-version" id="settings-brand-version" hidden></span>
</a>
<span class="creator-credit">Brought to you by <a href="https://visualworksllc.com/"
target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">Visual Works, LLC</a></span>
</div>
<div class="library-controls">
<a class="brand-library" id="settings-brand-library" href="__TANGLEARK_LIBRARY_URL__" hidden></a>
<a class="nav-pill libraries-link" href="__TANGLEARK_LIBRARY_URL__#libraries"
   title="Select, install, or remove libraries">Libraries</a>
</div>
<div class="app-nav">
<span class="nav-pill is-active" aria-current="page"><span aria-hidden="true">⚙</span> Settings</span>
<a class="nav-pill" href="__TANGLEARK_LIBRARY_URL__#help-content">Help</a>
<button class="nav-pill theme-toggle" id="theme-toggle" type="button" aria-label="Change color theme">Theme: System</button>
</div>
</nav>
<header class="settings-intro"><p class="eyebrow">TangleArk</p><h1>Settings</h1>
<p>Manage TangleArk software updates. Library work stays in the Libraries drawer.</p></header>
<main>
<section class="card" id="software-updates"><div class="section-title"><h2>Software updates</h2>
<button id="software-check" class="secondary" type="button">Check now</button></div>
<label class="row"><input id="software-automatic" type="checkbox" checked> Automatic software updates (On by default)</label>
<p id="software-status" class="notice">Loading software update status…</p>
<button id="software-install" type="button" hidden>Install authenticated update</button>
<button id="software-rollback" class="secondary" type="button" hidden>Restore authenticated previous release</button>
<p class="meta">Offline-update bundles in v0.1 require amd64/x86_64. Online installation
continues to support amd64 and arm64; authenticated arm64 offline bundles are coming soon
(tracked in GitHub issue #18). Offline import requires the unchanged attested payload plus its
separately published signed-tag evidence.</p>
</section>
</main>
</body></html>"""

_MANAGER_CSS = """
:root{color-scheme:light;--bg:#f5f7f6;--panel:#fff;--panel-strong:#e9efec;--line:#ccd8d2;
--ink:#16332d;--muted:#53635d;--accent:#177b55;--action-text:#fff;--accent-soft:rgba(23,123,85,.08)}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){color-scheme:dark;--bg:#11151d;
--panel:#181d28;--panel-strong:#222935;--line:#384253;--ink:#f2f5f8;--muted:#aab4c4;
--accent:#69d19d;--action-text:#11151d;--accent-soft:rgba(105,209,157,.17)}}
:root[data-theme="dark"]{color-scheme:dark;--bg:#11151d;--panel:#181d28;--panel-strong:#222935;
--line:#384253;--ink:#f2f5f8;--muted:#aab4c4;--accent:#69d19d;--action-text:#11151d;
--accent-soft:rgba(105,209,157,.17)}
:root[data-theme="light"]{color-scheme:light;--bg:#f5f7f6;--panel:#fff;--panel-strong:#e9efec;
--line:#ccd8d2;--ink:#16332d;--muted:#53635d;--accent:#177b55;--action-text:#fff;
--accent-soft:rgba(23,123,85,.08)}
*{box-sizing:border-box}body{font:16px/1.45 Inter,system-ui,sans-serif;max-width:1500px;margin:0 auto;
padding:0 20px 40px;background:var(--bg);color:var(--ink)}
.app-header{max-width:1080px;margin-inline:auto;position:sticky;z-index:20;top:0;display:flex;align-items:center;flex-wrap:wrap;
justify-content:space-between;gap:12px;padding:10px 0;background:color-mix(in srgb,var(--bg) 92%,transparent);
backdrop-filter:blur(18px)}.brand{display:inline-flex;flex:0 0 auto;align-items:center;gap:7px;
color:var(--ink);text-decoration:none;white-space:nowrap}
.brand-mark svg{display:block;width:192px;height:auto}
.brand-mark svg:last-child,:root[data-theme="dark"] .brand-mark svg:first-child{display:none}
:root[data-theme="dark"] .brand-mark svg:last-child{display:block}
@media(prefers-color-scheme:dark){
:root:not([data-theme="light"]) .brand-mark svg:first-child{display:none}
:root:not([data-theme="light"]) .brand-mark svg:last-child{display:block}}
.brand-version{color:var(--muted);font-size:.66rem;font-weight:650}
.brand-library{border-radius:999px;padding:4px 8px;background:var(--accent-soft);color:var(--accent);
font-family:"Linux Libertine",Georgia,"Times New Roman",serif;font-variant-caps:small-caps;font-size:1rem;letter-spacing:-.025em;min-width:0;
overflow-wrap:anywhere;text-decoration:none}
.brand-library:hover,.brand-library:focus-visible{text-decoration:underline}
.library-controls{display:flex;align-items:center;gap:8px;max-width:100%;margin-right:auto}
.app-nav{display:flex;flex:0 0 auto;align-items:center;justify-content:flex-end;gap:6px;flex-wrap:nowrap}
.nav-pill{display:inline-flex;min-height:42px;flex:0 0 auto;align-items:center;gap:6px;padding:8px 11px;
border:1px solid var(--line);border-radius:999px;background:var(--panel);color:var(--ink);
font-size:.86rem;font-weight:650;text-decoration:none;white-space:nowrap}.nav-pill:hover{background:var(--panel-strong)}
.nav-pill.is-active{border-color:color-mix(in srgb,var(--accent) 48%,var(--line));
background:var(--accent-soft);color:var(--accent)}
.theme-toggle{font:inherit;font-size:.86rem;cursor:pointer}.settings-intro,main{width:min(960px,100%);margin-right:auto;
margin-left:auto}.settings-intro{margin-top:46px;margin-bottom:28px}.eyebrow{color:var(--accent);
font-weight:800;letter-spacing:.12em;text-transform:uppercase}h1,h2{font-family:Merriweather,Georgia,serif}h1{font-size:clamp(2rem,6vw,4rem);
margin:.1em 0}h2,h3{margin-top:0}.card{background:var(--panel);border:1px solid var(--line);
padding:20px;border-radius:14px;margin:14px 0}.row,.section-title{display:flex;gap:10px;
align-items:center;flex-wrap:wrap}.section-title{justify-content:space-between}
[hidden]{display:none!important}.preview-watermark{position:fixed;z-index:10;top:18px;right:18px;
padding:7px 12px;border:1px solid var(--accent);border-radius:999px;background:var(--panel);
color:var(--accent);font-size:.78rem;font-weight:850;letter-spacing:.08em;text-transform:uppercase}
.brand-block{display:grid;justify-items:start}
.creator-credit{width:192px;color:var(--muted);font-size:.65625rem;line-height:1.4;text-align:center}
.creator-credit a{color:var(--accent);font-weight:700}
input{accent-color:var(--accent)}label{color:var(--muted)}button,input{font:inherit;padding:10px 12px;border-radius:8px}
button{background:var(--accent);color:var(--action-text);border:0;font-weight:750;cursor:pointer}
button.secondary{background:transparent;color:var(--ink);border:1px solid var(--line)}
button:disabled{opacity:.5;cursor:not-allowed}input{background:var(--panel);color:var(--ink);border:1px solid var(--line)}
.meta,.notice{color:var(--muted)}
@media(max-width:1120px){.app-nav{width:100%;justify-content:flex-start;
flex-wrap:wrap}.settings-intro{margin-top:28px}}
@media(max-width:560px){body{padding-right:11px;padding-left:11px}.app-header{padding:6px 0}
.app-nav{gap:6px}.nav-pill{min-height:38px;padding:7px 10px}.settings-intro{margin-top:22px}}
"""


def _manager_html(config: ManagerConfig) -> str:
    """Render a safe, explicit route from Settings back to the public library."""
    preview = ""
    if config.preview_label:
        preview = f'<div class="preview-watermark">{escape(config.preview_label)}</div>'
    return (
        _MANAGER_HTML.replace(_LIBRARY_URL_MARKER, escape(_browser_library_url(config), quote=True))
        .replace("__TANGLEARK_HORIZON__", _HORIZON)
        .replace(_PREVIEW_MARKER, preview)
        .replace(_MANAGER_BASE_MARKER, _browser_manager_prefix(config))
    )


def _browser_manager_prefix(config: ManagerConfig) -> str:
    """Return the validated Settings path prefix, or root for loopback-only use."""
    try:
        _url, prefix = validate_browser_manager_route(
            config.browser_manager_url, config.manager_origin
        )
    except ManagerError:
        return ""
    return prefix


def _manager_js(config: ManagerConfig) -> str:
    """Bind every Settings API request to the validated same-origin path prefix."""
    prefix = _browser_manager_prefix(config)
    return _MANAGER_JS.replace("'/api/", f"'{prefix}/api/")


def _browser_library_url(config: ManagerConfig) -> str:
    """Return the browser-visible trusted app-shell URL."""
    manager_url = config.browser_manager_url
    if manager_url:
        parsed_manager = urlsplit(manager_url)
        if parsed_manager.scheme == "https":
            return f"{parsed_manager.scheme}://{parsed_manager.netloc}/"
    parsed_archive = urlsplit(config.archive_origin)
    if (
        parsed_archive.scheme not in {"http", "https"}
        or not parsed_archive.hostname
        or parsed_archive.username is not None
        or parsed_archive.password is not None
        or parsed_archive.path not in {"", "/"}
        or parsed_archive.query
        or parsed_archive.fragment
    ):
        raise ManagerError("archive origin must be a credential-free HTTP(S) origin")
    return config.archive_origin.rstrip("/") + "/"


def _browser_content_url(config: ManagerConfig) -> str:
    """Return the browser-visible untrusted archive-content origin."""
    if config.browser_manager_url and urlsplit(config.browser_manager_url).scheme == "https":
        parsed_host = urlsplit(f"//{config.archive_host_header}")
        try:
            port = parsed_host.port
        except ValueError as error:
            raise ManagerError("archive Host header contains an invalid port") from error
        if (
            not parsed_host.hostname
            or parsed_host.username is not None
            or parsed_host.password is not None
            or parsed_host.path
            or parsed_host.query
            or parsed_host.fragment
        ):
            raise ManagerError("archive Host header is invalid")
        host = parsed_host.hostname
        authority = f"[{host}]" if ":" in host else host
        if port is not None:
            authority += f":{port}"
        return f"https://{authority}/"
    return config.archive_origin.rstrip("/") + "/"


_MANAGER_JS = r"""
'use strict';
const byId=(id)=>document.getElementById(id);
const softwareCheck=byId('software-check'),softwareAutomatic=byId('software-automatic');
const softwareStatus=byId('software-status'),softwareInstall=byId('software-install');
const softwareRollback=byId('software-rollback');
const themeButton=byId('theme-toggle'),themeColor=document.querySelector('meta[name="theme-color"]');
const brandVersion=byId('settings-brand-version'),darkMedia=matchMedia('(prefers-color-scheme: dark)');
const brandLibrary=byId('settings-brand-library');
const themeKey='tangleark-theme',libraryLabelKey='tangleark-library-label';
const themeChoices=['system','dark','light'];
let offlineMode=false;
function storedTheme(){try{const value=localStorage.getItem(themeKey);
  return themeChoices.includes(value)?value:'system'}catch(_error){return 'system'}}
function applyTheme(choice){if(choice==='system')document.documentElement.removeAttribute('data-theme');
  else document.documentElement.dataset.theme=choice;
  const dark=choice==='dark'||(choice==='system'&&darkMedia.matches);
  themeColor.content=dark?'#11151d':'#f5f7f6';
  themeButton.textContent=`Theme: ${choice[0].toUpperCase()}${choice.slice(1)}`;
  themeButton.dataset.theme=choice}
function storedLibraryLabel(){try{const value=localStorage.getItem(libraryLabelKey);
  return typeof value==='string'&&value===value.trim()&&value.length>0&&value.length<=120
    &&!/\p{C}/u.test(value)?value:''}catch(_error){return ''}}
const selectedLibraryLabel=storedLibraryLabel();
if(selectedLibraryLabel){brandLibrary.textContent=selectedLibraryLabel;brandLibrary.hidden=false}
applyTheme(storedTheme());
themeButton.addEventListener('click',()=>{const current=themeButton.dataset.theme||'system';
  const next=themeChoices[(themeChoices.indexOf(current)+1)%themeChoices.length];
  try{localStorage.setItem(themeKey,next)}catch(_error){}applyTheme(next)});
darkMedia.addEventListener('change',()=>{if((themeButton.dataset.theme||'system')==='system')applyTheme('system')});
const headers=()=>({'Content-Type':'application/json'});
async function api(path,options={}){options.headers={...headers(),...(options.headers||{})};const response=await fetch(path,options);
  const body=await response.json();if(!response.ok)throw Error(body.error||response.status);return body}
function renderSoftware(status){const update=status.software_update;softwareAutomatic.checked=update.automatic;
  brandVersion.textContent=update.current_version;brandVersion.hidden=false;
  softwareAutomatic.disabled=false;softwareCheck.disabled=update.offline;
  softwareStatus.textContent=`State: ${update.state}. ${update.message} `+
    `Current installed release: ${update.current_version} (${update.current_sha}). `+
    `Installed release date: ${update.current_release_date}. `+
    `Available version: ${update.available_version||'None'}. `+
    `Last checked: ${update.checked_at||'Not yet checked'}. Last result: ${update.last_result}`+
    (update.error?` Error: ${update.error}.`:'')+
    (update.rollback?` Rollback outcome: ${update.rollback}`:'')+
    (update.offline?` Offline mode overrides the saved Automatic ${update.automatic?'On':'Off'} preference; it remains editable.`:'');
  softwareInstall.hidden=update.state!=='available';
  softwareRollback.hidden=!update.rollback_available;
  softwareInstall.disabled=update.offline}
async function refresh(){try{const status=await api('/api/status');
  offlineMode=status.offline_mode===true;renderSoftware(status)}
  catch(error){softwareStatus.textContent=error.message}}
softwareAutomatic.addEventListener('change',async()=>{try{await api('/api/software-updates/preference',
  {method:'POST',body:JSON.stringify({automatic:softwareAutomatic.checked})});await refresh()}
  catch(error){softwareStatus.textContent=error.message}});
softwareCheck.addEventListener('click',async()=>{softwareCheck.disabled=true;softwareStatus.textContent='Checking now…';
  try{const result=await api('/api/software-updates/check',{method:'POST',body:'{}'});
    softwareStatus.textContent=result.software_update.message;await refresh()}
  catch(error){softwareStatus.textContent=error.message}finally{softwareCheck.disabled=offlineMode}});
softwareInstall.addEventListener('click',async()=>{softwareInstall.disabled=true;softwareStatus.textContent='Installing update…';
  try{await api('/api/software-updates/install',{method:'POST',body:'{}'});await refresh()}
  catch(error){softwareStatus.textContent=error.message}finally{softwareInstall.disabled=false}});
softwareRollback.addEventListener('click',async()=>{softwareRollback.disabled=true;
  softwareStatus.textContent='Authenticating and restoring the previous release…';
  try{await api('/api/software-updates/rollback',{method:'POST',body:'{}'});await refresh()}
  catch(error){softwareStatus.textContent=error.message}finally{softwareRollback.disabled=false}});
refresh();
window.setInterval(refresh,2000);
"""
