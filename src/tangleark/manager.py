"""Authenticated operator API on a listener separate from untrusted archive pages."""

# ruff: noqa: E501 -- embedded CSS/JavaScript remains legible as source assets.

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from tangleark.fetch import (
    AcquisitionCancelled,
    AcquisitionError,
    acquire_collection,
    promote_archive,
    validate_with_zimcheck,
)
from tangleark.library import (
    LibraryError,
    activate_snapshot,
    active_version,
    catalog,
    deactivate_snapshot,
    move_to_trash,
    mutation_lease,
)
from tangleark.registry import RegistryError, load_and_validate_registry
from tangleark.storage import StorageBudgetError, enforce_storage_budget
from tangleark.updates import UpdateCandidate, UpdateDiscoveryError, discover_updates

_MAX_KIWIX_CATALOG_BYTES = 1_048_576
_MAX_KIWIX_CATALOG_ENTRIES = 2_048
_CHILD_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR")
_FORBIDDEN_XML_MARKERS = ("<!DOCTYPE", "<!ENTITY")
_VERSION = re.compile(r"^[0-9]{4}-(?:0[1-9]|1[0-2])$")
_UPLOAD_CHUNK_BYTES = 1024 * 1024


class ManagerError(RuntimeError):
    """Raised for invalid manager configuration."""


@dataclass(frozen=True)
class CorpusSecurityBoundary:
    """Non-negotiable capabilities denied to untrusted corpus text in future AI/RAG."""

    may_authorize_tools: bool = False
    may_access_secrets_or_bearers: bool = False
    may_trigger_retrieval_urls_or_files: bool = False


UNTRUSTED_CORPUS_BOUNDARY = CorpusSecurityBoundary()


@dataclass(frozen=True)
class ManagerConfig:
    """Paths and security settings for the operator listener."""

    registry_path: Path
    archive_root: Path
    staging_root: Path
    status_path: Path
    audit_path: Path
    token: str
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

    state: str = "idle"
    action: str | None = None
    collection_id: str | None = None
    detail: str | None = None
    started_at: str | None = None
    finished_at: str | None = None


class ManagerState:
    """Serialize library mutations for the authenticated operator API."""

    def __init__(self, config: ManagerConfig) -> None:
        self.config = config
        self.operation_path = config.status_path.with_name("operation.json")
        self.operation, recovered_interruption = self._load_operation()
        self.lock = threading.Lock()
        self.audit_lock = threading.Lock()
        self.cancel_requested = threading.Event()
        self.available_updates: dict[str, UpdateCandidate] = {}
        if recovered_interruption:
            self._publish_operation()
            self._audit(
                "library_install_interrupted",
                collection_id=self.operation.collection_id,
                detail=self.operation.detail,
            )

    def check_updates(self) -> list[dict[str, Any]]:
        """Query the official catalog and cache exact installable update identities."""
        if self.config.offline_mode:
            raise ManagerError("online update checks are disabled in offline mode")
        try:
            candidates = discover_updates(self.config.registry_path)
        except UpdateDiscoveryError as error:
            raise ManagerError(str(error)) from error
        with self.lock:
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
            self._audit("library_install_requested", collection_id=collection_id)
            self.cancel_requested.clear()
            previous_operation = self.operation
            self.operation = Operation(
                state="running",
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
        thread = threading.Thread(
            target=self._fetch,
            args=(collection_id, target_version, target_size_bytes),
            daemon=True,
        )
        thread.start()

    def _fetch(
        self,
        collection_id: str,
        target_version: str | None = None,
        target_size_bytes: int | None = None,
    ) -> None:
        try:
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
            )
        except AcquisitionCancelled as error:
            self._finish("cancelled", str(error))
        except (AcquisitionError, RegistryError, OSError) as error:
            self._finish("failed", str(error))
        except Exception as error:
            self._finish("failed", f"unexpected acquisition failure: {error}")
        else:
            try:
                self._activate(result.collection_id, result.version)
            except (LibraryError, ManagerError, OSError) as error:
                self._finish("failed", f"promoted but activation failed: {error}")
            else:
                self._finish("succeeded", "verified, promoted, and activated")

    def import_upload(
        self,
        collection_id: str,
        version: str,
        filename: str,
        stream: BinaryIO,
        size_bytes: int,
    ) -> None:
        """Stream, validate, promote, and activate one operator-supplied ZIM."""
        registry = load_and_validate_registry(self.config.registry_path)
        collection = next(
            (item for item in registry["collections"] if item["id"] == collection_id), None
        )
        if collection is None or not collection["enabled"]:
            raise ManagerError("the selected library is not enabled in the registry")
        if not _VERSION.fullmatch(version):
            raise ManagerError("archive version must use YYYY-MM")
        expected_filename = f"{collection_id}_{version}.zim"
        if filename != expected_filename:
            raise ManagerError(f"archive filename must be {expected_filename}")
        if size_bytes < 1 or size_bytes > self.config.budget_bytes:
            raise ManagerError("archive size is outside the configured storage budget")

        with self.lock:
            if self.operation.state == "running":
                raise ManagerError("another library mutation is already running")
            self._audit(
                "library_import_requested",
                collection_id=collection_id,
                version=version,
                size_bytes=size_bytes,
            )
            self.operation = Operation(
                state="running",
                action="import",
                collection_id=collection_id,
                detail="receiving local archive",
                started_at=datetime.now(UTC).isoformat(),
            )
            self._publish_operation()

        self.config.archive_root.mkdir(parents=True, exist_ok=True)
        self.config.staging_root.mkdir(parents=True, exist_ok=True)
        part_path = self.config.staging_root / f".{filename}.upload.part"
        try:
            if part_path.exists() or part_path.is_symlink():
                raise ManagerError(
                    "a prior local import is still staged; remove it before retrying"
                )
            enforce_storage_budget(
                self.config.archive_root,
                self.config.staging_root,
                incoming_bytes=size_bytes,
                already_staged_bytes=0,
                overhead_bytes=size_bytes + 16_777_216,
                budget_bytes=self.config.budget_bytes,
            )
            digest = hashlib.sha256()
            received = 0
            with part_path.open("xb") as output:
                while received < size_bytes:
                    chunk = stream.read(min(_UPLOAD_CHUNK_BYTES, size_bytes - received))
                    if not chunk:
                        raise ManagerError("local archive upload ended before Content-Length")
                    output.write(chunk)
                    digest.update(chunk)
                    received += len(chunk)
                output.flush()
                os.fsync(output.fileno())
            self.operation.detail = "validating local archive"
            self._publish_operation()
            validation = validate_with_zimcheck(
                part_path, executable=self.config.zimcheck_executable
            )
            acquired_at = datetime.now(UTC).isoformat()
            report_bytes = validation.report_json.encode("utf-8")
            manifest = {
                "schema_version": 1,
                "collection_id": collection_id,
                "version": version,
                "filename": filename,
                "source_url": "local-upload",
                "checksum_url": None,
                "sha256": digest.hexdigest(),
                "size_bytes": size_bytes,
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
                    "report_filename": "zimcheck-report.json",
                    "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
                },
                "acquired_at": acquired_at,
                "integrity_note": (
                    "This local upload was structurally validated and digest-bound during "
                    "ingest; no publisher checksum was supplied."
                ),
            }
            self.operation.detail = "promoting local archive"
            self._publish_operation()
            promote_archive(
                part_path,
                archive_root=self.config.archive_root,
                collection_id=collection_id,
                version=version,
                filename=filename,
                manifest=manifest,
                validation_report=validation.report_json,
                expected_size=size_bytes,
                expected_digest=digest.hexdigest(),
            )
            self._activate(collection_id, version)
        except (AcquisitionError, LibraryError, ManagerError, OSError, StorageBudgetError) as error:
            part_path.unlink(missing_ok=True)
            self._finish("failed", str(error))
            raise ManagerError(str(error)) from error
        else:
            self._audit(
                "library_import_succeeded",
                collection_id=collection_id,
                version=version,
                size_bytes=size_bytes,
                sha256=digest.hexdigest(),
            )
            self._finish("succeeded", "local archive validated, promoted, and activated")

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

    def _reload_browser(self, collection_id: str, version: str | None) -> None:
        """Restart Kiwix and prove its catalog reflects the requested snapshot state."""
        if self.config.reload_callback is not None:
            catalog_body = self.config.reload_callback()
            if not isinstance(catalog_body, bytes):
                raise ManagerError("reload callback must return Kiwix catalog bytes")
            _verify_catalog_snapshot(catalog_body, collection_id, version)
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
                        _verify_catalog_snapshot(body, collection_id, version)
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
            "configured_budget_bytes": self.config.budget_bytes,
        }

    def _finish(self, state: str, detail: str) -> None:
        with self.lock:
            self.operation.state = state
            self.operation.detail = detail[:500]
            self.operation.finished_at = datetime.now(UTC).isoformat()
            self._publish_operation()
            try:
                self._audit(
                    f"library_install_{state}",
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
        if operation.state == "running":
            operation.state = "interrupted"
            operation.detail = "manager restarted while the operation was running"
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


def serve(config: ManagerConfig, host: str = "127.0.0.1", port: int = 8081) -> None:
    """Serve the authenticated operator UI until interrupted."""
    if len(config.token) < 32:
        raise ManagerError("manager token must contain at least 32 characters")
    if host not in {"127.0.0.1", "::1"}:
        raise ManagerError("manager listener must bind to loopback")
    if _normalized_endpoint(config.archive_origin) == _normalized_endpoint(config.manager_origin):
        raise ManagerError("archive origin must not target the authenticated manager listener")
    _publish_browser_manager_config(config)
    state = ManagerState(config)
    handler = _handler(state)
    server = ThreadingHTTPServer((host, port), handler)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def _normalized_endpoint(origin: str) -> tuple[str | None, str | None, int | None]:
    """Return a comparable loopback endpoint without trusting URL spelling aliases."""
    parsed = urlsplit(origin)
    host = "127.0.0.1" if parsed.hostname == "localhost" else parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        port = None
    return parsed.scheme, host, port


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
    class Handler(BaseHTTPRequestHandler):
        server_version = "TangleArkManager"
        sys_version = ""

        def do_GET(self) -> None:
            if not self._host_valid():
                self._json(HTTPStatus.MISDIRECTED_REQUEST, {"error": "host rejected"})
                return
            path = urlsplit(self.path).path
            if path == "/":
                self._send_asset(_MANAGER_HTML, "text/html; charset=utf-8", html=True)
                return
            if path == "/manager.css":
                self._send_asset(_MANAGER_CSS, "text/css; charset=utf-8")
                return
            if path == "/manager.js":
                self._send_asset(_MANAGER_JS, "text/javascript; charset=utf-8")
                return
            if not self._authenticated():
                self._json(HTTPStatus.UNAUTHORIZED, {"error": "authentication required"})
                return
            try:
                if path == "/api/status":
                    self._json(
                        HTTPStatus.OK,
                        {
                            "operation": asdict(state.operation),
                            "transfer": state.transfer_status(),
                            "capacity": state.capacity_status(),
                            "offline_mode": state.config.offline_mode,
                            "archive_origin": state.config.archive_origin,
                        },
                    )
                elif path == "/api/libraries":
                    self._json(
                        HTTPStatus.OK,
                        {
                            "libraries": catalog(
                                state.config.registry_path, state.config.archive_root
                            )
                        },
                    )
                else:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except (LibraryError, RegistryError, OSError) as error:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(error)})

        def do_POST(self) -> None:
            if not self._host_valid():
                self._json(HTTPStatus.MISDIRECTED_REQUEST, {"error": "host rejected"})
                return
            if not self._authenticated() or not self._csrf_valid():
                self._json(HTTPStatus.FORBIDDEN, {"error": "authentication or origin rejected"})
                return
            try:
                path = urlsplit(self.path).path
                if path == "/api/libraries/import":
                    length = self._content_length()
                    state.import_upload(
                        self.headers.get("X-TangleArk-Collection", ""),
                        self.headers.get("X-TangleArk-Version", ""),
                        self.headers.get("X-TangleArk-Filename", ""),
                        self.rfile,
                        length,
                    )
                    self._json(HTTPStatus.CREATED, {"ok": True})
                    return

                payload = self._read_json()
                if path == "/api/libraries/check-updates":
                    self._json(HTTPStatus.OK, {"updates": state.check_updates()})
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
                    if state.operation.state != "running":
                        raise ManagerError("no cancellable download is running")
                    state.cancel_requested.set()
                    self._json(HTTPStatus.ACCEPTED, {"ok": True})
                elif path == "/api/libraries/remove":
                    destination = state.remove(
                        _required(payload, "collection_id"),
                        _required(payload, "version"),
                    )
                    self._json(HTTPStatus.OK, {"ok": True, "trash_path": str(destination)})
                else:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            except (ManagerError, LibraryError, RegistryError, ValueError) as error:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(error)})

        def _content_length(self) -> int:
            values = self.headers.get_all("Content-Length", failobj=[])
            if len(values) != 1:
                raise ManagerError("one Content-Length header is required")
            try:
                length = int(values[0])
            except ValueError as error:
                raise ManagerError("invalid content length") from error
            if length < 1:
                raise ManagerError("uploaded archive must not be empty")
            return length

        def _authenticated(self) -> bool:
            supplied = self.headers.get("Authorization", "").removeprefix("Bearer ")
            return hmac.compare_digest(supplied, state.config.token)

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

        def _csrf_valid(self) -> bool:
            origin = self.headers.get("Origin", "")
            csrf = self.headers.get("X-TangleArk-CSRF", "")
            return origin == state.config.manager_origin and hmac.compare_digest(
                csrf, state.config.token
            )

        def _read_json(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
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

        def _json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, sort_keys=True).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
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


def _required(payload: dict[str, Any], field: str) -> str:
    value = payload.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ManagerError(f"{field} is required")
    return value.strip()


def _publish_browser_manager_config(config: ManagerConfig) -> None:
    """Publish a credential-free settings link when the operator explicitly configured one."""
    manager_url = config.browser_manager_url
    if manager_url is not None:
        parsed = urlsplit(manager_url)
        loopback_http = parsed.scheme == "http" and parsed.hostname in {
            "127.0.0.1",
            "::1",
            "localhost",
        }
        if not (
            (parsed.scheme == "https" or loopback_http)
            and parsed.hostname
            and parsed.username is None
            and parsed.password is None
            and parsed.path in {"", "/"}
            and not parsed.query
            and not parsed.fragment
        ):
            raise ManagerError("browser manager URL must be a credential-free HTTPS origin")
        manager_origin = f"{parsed.scheme}://{parsed.netloc}"
        if manager_origin != config.manager_origin.rstrip("/"):
            raise ManagerError("browser manager URL origin must match the manager CSRF origin")
        manager_url = manager_origin + "/"
    path = config.status_path.with_name("manager.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(
        json.dumps(
            {"schema": 2, "available": manager_url is not None, "url": manager_url},
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)


def _verify_catalog_snapshot(body: bytes, collection_id: str, version: str | None) -> None:
    """Require one exact snapshot in a bounded local Kiwix Atom catalog."""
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


_MANAGER_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TangleArk Settings</title><link rel="stylesheet" href="/manager.css">
<script src="/manager.js" defer></script></head><body>
<header><p class="eyebrow">TangleArk</p><h1>Settings</h1>
<p>Manage the Wikipedia library stored on this TangleArk.</p></header>
<main>
<section class="card connect"><div><label for="token">Settings access code</label>
<p class="meta">This code protects library changes from other devices on your network.</p></div>
<input id="token" type="password" autocomplete="current-password" placeholder="Paste access code">
<button id="connect" type="button">Unlock settings</button></section>
<section class="card"><div class="section-title"><div><h2>Wikipedia library</h2>
<p class="meta">Check online and download an update, or import a local archive file.</p></div>
<button id="check-updates" class="secondary" type="button">Check online</button>
<button id="cancel" class="secondary" type="button" hidden>Cancel download</button></div>
<div id="operation" class="notice">Connect to view local status.</div>
<div class="import-box"><div><h3>Import from this computer</h3>
<p class="meta">Choose a <code>collection_YYYY-MM.zim</code> file. TangleArk validates it fully before activation.</p></div>
<input id="import-file" type="file" accept=".zim,application/x-zim">
<button id="import" class="secondary" type="button">Upload and install</button>
<progress id="import-progress" max="100" value="0" hidden></progress></div>
<div id="libraries"></div></section>
</main></body></html>"""

_MANAGER_CSS = """
:root{color-scheme:dark;--bg:#0c1210;--panel:#17211c;--line:#2b3d33;--ink:#edf5ef;
--muted:#a7b8ae;--accent:#70d69c;--danger:#ff9f92}*{box-sizing:border-box}
body{font:16px/1.45 system-ui,sans-serif;max-width:960px;margin:0 auto;padding:40px 20px;
background:var(--bg);color:var(--ink)}header{margin-bottom:28px}.eyebrow{color:var(--accent);
font-weight:800;letter-spacing:.12em;text-transform:uppercase}h1{font-size:clamp(2rem,4vw,3rem);
margin:.1em 0}h2,h3{margin-top:0}.card,.library{background:var(--panel);border:1px solid var(--line);
padding:20px;border-radius:14px;margin:14px 0}.library{background:#111a16}.row,.connect,.section-title,
.snapshot,.import-box{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.section-title{justify-content:space-between}
.import-box{margin:18px 0;padding:16px;border:1px solid var(--line);border-radius:12px}.import-box div{flex:1 1 320px}
.import-box h3,.import-box p{margin:.2rem 0}.import-box progress{width:100%;accent-color:var(--accent)}
label{color:var(--muted)}button,input{font:inherit;padding:10px 12px;border-radius:8px}
button{background:var(--accent);color:#07110b;border:0;font-weight:750;cursor:pointer}
button.secondary{background:transparent;color:var(--ink);border:1px solid var(--line)}button.danger{color:var(--danger)}
button:disabled{opacity:.5;cursor:not-allowed}input{background:#0a100d;color:var(--ink);border:1px solid var(--line)}
.meta,.license,.notice{color:var(--muted)}.snapshot{border-top:1px solid var(--line);padding:12px 0}
.snapshot span:first-child{flex:1}.pill{font-size:.78rem;padding:3px 8px;border-radius:999px;
background:#254231;color:var(--accent)}pre{white-space:pre-wrap;color:var(--muted)}
"""

_MANAGER_JS = r"""
'use strict';
const byId=(id)=>document.getElementById(id);
const token=byId('token'),libraries=byId('libraries'),operation=byId('operation');
const cancel=byId('cancel'),importFile=byId('import-file'),importProgress=byId('import-progress');
let availableUpdates=new Map(),lastCheckMessage='';
const headers=()=>({'Authorization':'Bearer '+token.value,
  'X-TangleArk-CSRF':token.value,'Content-Type':'application/json'});
async function api(path,options={}){options.headers=headers();const response=await fetch(path,options);
  const body=await response.json();if(!response.ok)throw Error(body.error||response.status);return body}
const element=(tag,text,className)=>{const node=document.createElement(tag);if(text!==undefined)node.textContent=text;
  if(className)node.className=className;return node};
function action(label,handler,className){const button=element('button',label,className);button.type='button';
  button.addEventListener('click',async()=>{button.disabled=true;lastCheckMessage='';try{await handler();await refresh()}
  catch(error){operation.textContent=error.message}finally{button.disabled=false}});return button}
function duration(hours){if(hours<1)return `${Math.max(1,Math.ceil(hours*60))} minutes`;
  return `${hours.toFixed(hours<10?1:0)} hours`}
function renderLibraries(items,status){libraries.replaceChildren();for(const library of items){
  const update=availableUpdates.get(library.id);
  const card=element('article',undefined,'library');card.append(element('h3',library.name));
  card.append(element('p',library.description,'meta'));
  card.append(element('p',`Available ${library.version} · ${(library.size_bytes/1e9).toFixed(1)} GB · ${library.update_frequency}`,'meta'));
  if(update)card.append(element('p',`Online update ${update.version} available`,'pill'));
  card.append(element('p',`License: ${library.license.name} (${library.license.spdx})`,'license'));
  card.append(action(update?`Download ${update.version}`:(library.installed.length?'Reinstall current':'Install'),async()=>{
    const installSize=update?update.size_bytes:library.size_bytes;
    const size=(installSize/1e9).toFixed(1),free=(status.capacity.free_bytes/1e9).toFixed(1);
    const fastest=installSize*8/100e6/3600,slowest=installSize*8/25e6/3600;
    const message=`Download ${size} GB of ${library.name}. ${free} GB is currently free. `+
      `Transfer alone is roughly ${duration(slowest)} at 25 Mbps or ${duration(fastest)} at 100 Mbps; `+
      `verification takes additional time. License: ${library.license.spdx}. Continue?`;
    if(!window.confirm(message))return;const payload={collection_id:library.id};
    if(update){payload.target_version=update.version;payload.target_size_bytes=update.size_bytes}
    await api('/api/libraries/install',{method:'POST',body:JSON.stringify(payload)})}));
  for(const snapshot of library.installed){const row=element('div',undefined,'snapshot');
    row.append(element('span',`${snapshot.version} · ${(snapshot.size_bytes/1e9).toFixed(1)} GB`));
    if(snapshot.active){row.append(element('span','Active','pill'));
      row.append(action('Take offline',()=>api('/api/libraries/active',
        {method:'POST',body:JSON.stringify({collection_id:library.id,version:snapshot.version,online:false})}),'secondary'))}
    else{row.append(action('Activate / roll back',()=>api('/api/libraries/active',
      {method:'POST',body:JSON.stringify({collection_id:library.id,version:snapshot.version,online:true})}),'secondary'));
      row.append(action('Remove',()=>api('/api/libraries/remove',
        {method:'POST',body:JSON.stringify({collection_id:library.id,version:snapshot.version})}),'secondary danger'))}
    card.append(row)}libraries.append(card)}}
function renderStatus(status){const running=status.operation.state==='running';cancel.hidden=!running;
  const transfer=status.transfer||{};let text=`${status.operation.action||'Library'}: ${status.operation.state}`;
  if(status.operation.detail)text+=` — ${status.operation.detail}`;
  if(typeof transfer.progress_percent==='number')text+=` — ${transfer.progress_percent}%`;
  operation.textContent=!running&&lastCheckMessage?lastCheckMessage:text}
async function refresh(){try{const [catalog,status]=await Promise.all([api('/api/libraries'),api('/api/status')]);
  renderLibraries(catalog.libraries,status);renderStatus(status)}catch(error){operation.textContent=error.message}}
byId('connect').addEventListener('click',refresh);
byId('check-updates').addEventListener('click',async(event)=>{const button=event.currentTarget;
  button.disabled=true;operation.textContent='Checking the official Kiwix catalog…';
  try{const result=await api('/api/libraries/check-updates',{method:'POST',body:'{}'});
    availableUpdates=new Map(result.updates.map(item=>[item.collection_id,item]));
    lastCheckMessage=result.updates.length
      ?`${result.updates.length} online update${result.updates.length===1?'':'s'} available.`
      :'You are up to date. No newer Wikipedia snapshot was found.';await refresh()}
  catch(error){lastCheckMessage='';operation.textContent=`Online check failed: ${error.message}`}
  finally{button.disabled=false}});
byId('import').addEventListener('click',()=>{const file=importFile.files[0];
  if(!file){operation.textContent='Choose a .zim file first.';return}
  const match=file.name.match(/^(.+)_(\d{4}-(?:0[1-9]|1[0-2]))\.zim$/);
  if(!match){operation.textContent='Filename must end in _YYYY-MM.zim.';return}
  if(!token.value){operation.textContent='Unlock settings before importing.';return}
  const request=new XMLHttpRequest();request.open('POST','/api/libraries/import');
  request.setRequestHeader('Authorization','Bearer '+token.value);
  request.setRequestHeader('X-TangleArk-CSRF',token.value);
  request.setRequestHeader('X-TangleArk-Collection',match[1]);
  request.setRequestHeader('X-TangleArk-Version',match[2]);
  request.setRequestHeader('X-TangleArk-Filename',file.name);
  importProgress.hidden=false;importProgress.value=0;operation.textContent='Uploading local archive…';
  request.upload.addEventListener('progress',(event)=>{if(event.lengthComputable){
    importProgress.value=Math.round(event.loaded/event.total*100);operation.textContent=`Uploading local archive — ${importProgress.value}%`}});
  request.addEventListener('load',async()=>{let body={};try{body=JSON.parse(request.responseText)}catch(_error){}
    if(request.status>=200&&request.status<300){operation.textContent='Upload validated and installed.';importFile.value='';await refresh()}
    else operation.textContent=body.error||`Import failed (HTTP ${request.status})`});
  request.addEventListener('error',()=>{operation.textContent='Upload connection failed.'});
  request.addEventListener('loadend',()=>{importProgress.hidden=true});request.send(file)});
cancel.addEventListener('click',async()=>{try{await api('/api/libraries/cancel',{method:'POST',body:'{}'});await refresh()}
  catch(error){operation.textContent=error.message}});
window.setInterval(()=>{if(token.value)refresh()},2000);
"""
