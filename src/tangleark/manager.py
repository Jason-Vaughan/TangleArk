"""Authenticated operator API on a listener separate from untrusted archive pages."""

# ruff: noqa: E501 -- embedded CSS/JavaScript remains legible as source assets.

from __future__ import annotations

import ipaddress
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
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from tangleark.auth import AuthError, SettingsAuth
from tangleark.fetch import (
    AcquisitionCancelled,
    AcquisitionError,
    AcquisitionPolicyError,
    acquire_collection,
)
from tangleark.library import (
    LibraryError,
    activate_snapshot,
    active_version,
    catalog,
    deactivate_snapshot,
    inventory,
    move_to_trash,
    mutation_lease,
)
from tangleark.registry import (
    RegistryError,
    load_and_validate_registry,
    normalize_collection_identity,
    structured_version,
)
from tangleark.software_update import SoftwareUpdateControl, SoftwareUpdateError
from tangleark.updates import UpdateCandidate, UpdateDiscoveryError, discover_updates

_MAX_KIWIX_CATALOG_BYTES = 1_048_576
_MAX_KIWIX_CATALOG_ENTRIES = 2_048
_CHILD_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR")
_FORBIDDEN_XML_MARKERS = ("<!DOCTYPE", "<!ENTITY")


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
    project_root: Path = Path(".")
    release_tag: str = "Unknown"
    release_commit: str = ""
    release_installed_at: str = "Unknown"
    auth_path: Path | None = None
    preview_label: str | None = None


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
        self.content_checked_at: str | None = None
        self._check_generation = 0
        try:
            self.auth = SettingsAuth(config.auth_path, config.token)
        except AuthError as error:
            raise ManagerError(str(error)) from error
        self.software = SoftwareUpdateControl(
            status_root=config.status_path.parent,
            offline=config.offline_mode,
            current_version=config.release_tag,
            current_commit=config.release_commit,
            current_release_date=config.release_installed_at,
        )
        if recovered_interruption:
            self._publish_operation()
            self._audit(
                "library_install_interrupted",
                collection_id=self.operation.collection_id,
                detail=self.operation.detail,
            )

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
            if target_version is not None:
                self.available_updates.pop(collection_id, None)
        thread = threading.Thread(
            target=self._fetch,
            args=(collection_id, target_version, target_size_bytes),
            daemon=True,
        )
        thread.start()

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
        newest = self._newest_installed_version(collection_id)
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
                self._activate(result.collection_id, result.version)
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
        raise ManagerError("internal Settings secret must contain at least 32 characters")
    if host not in {"127.0.0.1", "::1"}:
        raise ManagerError("manager listener must bind to loopback")
    if _normalized_endpoint(config.archive_origin) == _normalized_endpoint(config.manager_origin):
        raise ManagerError("archive origin must not target the authenticated manager listener")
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
    """Validate Settings against both the manager listener and public reader origin."""
    settings_url, prefix = validate_browser_manager_route(
        config.browser_manager_url, config.manager_origin
    )
    if urlsplit(settings_url).scheme == "https":
        reader_url = _browser_library_url(config)
        if _origin_identity(settings_url) != _origin_identity(reader_url):
            raise ManagerError("remote reader and Settings routes must use the same HTTPS origin")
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
            if path == "/api/auth/state":
                try:
                    self._json(HTTPStatus.OK, state.auth.public_state())
                except AuthError as error:
                    self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(error)})
                return
            if path == "/api/onboarding":
                try:
                    self._json(HTTPStatus.OK, _public_onboarding(state))
                except (LibraryError, RegistryError, OSError) as error:
                    self._json(HTTPStatus.BAD_REQUEST, {"error": str(error)})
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
                        {
                            "libraries": catalog(
                                state.config.registry_path, state.config.archive_root
                            )
                        },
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
            if path in {"/api/auth/login", "/api/auth/setup"}:
                self._handle_auth(path)
                return
            if not self._authenticated() or not self._csrf_valid():
                self._json(HTTPStatus.FORBIDDEN, {"error": "authentication or origin rejected"})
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
            except (
                ManagerError,
                SoftwareUpdateError,
                LibraryError,
                RegistryError,
                ValueError,
                AuthError,
            ) as error:
                self._json(HTTPStatus.BAD_REQUEST, {"error": str(error)})

        def _authenticated(self) -> bool:
            try:
                return state.auth.authenticate(self._bearer()) is not None
            except AuthError:
                return False

        def _bearer(self) -> str:
            values = self.headers.get_all("Authorization", failobj=[])
            if len(values) != 1 or not values[0].startswith("Bearer "):
                return ""
            return values[0][len("Bearer ") :]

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
            csrf_values = self.headers.get_all("X-TangleArk-CSRF", failobj=[])
            if len(csrf_values) != 1:
                return False
            try:
                return self._origin_valid() and state.auth.csrf_valid(
                    self._bearer(), csrf_values[0]
                )
            except AuthError:
                return False

        def _handle_auth(self, path: str) -> None:
            if not self._origin_valid():
                self._json(HTTPStatus.FORBIDDEN, {"error": "authentication origin rejected"})
                return
            try:
                payload = self._read_json()
                if path == "/api/auth/login":
                    session = state.auth.login(_auth_required(payload, "password"))
                    event = "settings_signed_in"
                else:
                    mode = state.auth.public_state()["mode"]
                    if mode == "setup" and not _initial_setup_allowed(
                        state.config, self.client_address[0]
                    ):
                        raise AuthError("First-time Settings setup is not enabled for this address")
                    access_code = payload.get("access_code")
                    if access_code is not None and not isinstance(access_code, str):
                        raise AuthError("Existing Settings access code must be text")
                    session = state.auth.create_password(
                        _auth_required(payload, "password"),
                        _auth_required(payload, "confirmation"),
                        legacy_access_code=access_code,
                    )
                    event = "settings_password_created"
                state._audit(event)
                self._json(
                    HTTPStatus.OK,
                    {"bearer": session.bearer, "csrf": session.csrf},
                )
            except (AuthError, ManagerError) as error:
                state._audit("settings_authentication_rejected")
                self._json(HTTPStatus.UNAUTHORIZED, {"error": str(error)})

        def _origin_valid(self) -> bool:
            values = self.headers.get_all("Origin", failobj=[])
            return len(values) == 1 and values[0] == state.config.manager_origin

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


def _initial_setup_allowed(config: ManagerConfig, peer_address: str) -> bool:
    """Allow first setup locally or through an explicitly configured HTTPS UI."""
    peer = None
    try:
        peer = ipaddress.ip_address(peer_address)
        origin = urlsplit(config.manager_origin)
        origin_host = origin.hostname
        local_origin = (
            origin_host is not None
            and ipaddress.ip_address(
                "127.0.0.1" if origin_host == "localhost" else origin_host
            ).is_loopback
        )
    except ValueError:
        local_origin = False
    if peer is not None and peer.is_loopback and local_origin:
        return True

    try:
        _validate_browser_publication(config)
    except ManagerError:
        return False
    return True


def _required(payload: dict[str, Any], field: str) -> str:
    value = payload.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ManagerError(f"{field} is required")
    return value.strip()


def _auth_required(payload: dict[str, Any], field: str) -> str:
    """Return credential text exactly as entered without normalization."""
    value = payload.get(field)
    if not isinstance(value, str) or not value:
        raise ManagerError(f"{field} is required")
    return value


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


def _public_onboarding(state: ManagerState) -> dict[str, Any]:
    """Return registry metadata only; never inspect large archives without authentication."""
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


_MANAGER_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TangleArk Manager</title><link rel="stylesheet" href="__TANGLEARK_MANAGER_BASE__/manager.css">
<script src="__TANGLEARK_MANAGER_BASE__/manager.js" defer></script></head><body>
<header>__TANGLEARK_PREVIEW_MARKER__<a class="back-link" href="__TANGLEARK_LIBRARY_URL__">← Back to TangleArk</a>
<a class="back-link" href="__TANGLEARK_LIBRARY_URL__#help-content">Help &amp; installed catalog</a>
<p class="eyebrow">TangleArk</p><h1>Library Manager</h1>
<p>Install, activate, and roll back local knowledge packs.</p></header>
<main>
<section class="card" id="settings-auth"><h2>Settings access</h2>
<p id="auth-status" class="notice">Checking Settings protection…</p>
<div id="legacy-row" class="auth-field" hidden><label for="access-code">Existing Settings access code</label>
<input id="access-code" type="password" autocomplete="current-password"></div>
<div id="password-row" class="auth-field"><label id="password-label" for="settings-password">Settings password</label>
<input id="settings-password" type="password" autocomplete="current-password"></div>
<div id="confirm-row" class="auth-field" hidden><label for="settings-confirmation">Confirm password</label>
<input id="settings-confirmation" type="password" autocomplete="new-password"></div>
<p id="password-help" class="meta">Use 10-256 characters and enter the same password twice.</p>
<button id="auth-submit" type="button">Sign in</button></section>
<section class="card first-library" id="first-library"><p class="eyebrow">Start here</p>
<h2>Install your first offline library</h2>
<p id="first-library-summary" class="notice">Checking your library…</p>
<p id="first-library-details" class="meta">The small built-in demo works immediately and does not require a download.</p>
<button id="first-library-action" type="button" disabled>Loading…</button></section>
<div id="protected-settings" hidden>
<section class="card"><div class="section-title"><h2>Libraries</h2>
<button id="check-updates" class="secondary" type="button">Check for updates</button>
<button id="cancel" class="secondary" type="button" hidden>Cancel download</button></div>
<div id="operation" class="notice">Connect to view local status.</div>
<div id="libraries"></div></section></div>
<section class="card settings-locked" id="software-updates" aria-disabled="true"
aria-describedby="software-unlock-hint"><div class="section-title"><h2>Software updates</h2>
<span class="check-control" id="software-check-control" tabindex="0"
data-locked-message="Create or enter your Settings password to unlock Check now.">
<button id="software-check" class="secondary" type="button" disabled
title="Create or enter your Settings password to unlock Check now."
aria-describedby="software-unlock-hint">Check now</button></span></div>
<p class="locked-callout" id="software-unlock-hint">🔒 Create or enter your Settings password above to unlock Software Updates and Check now.</p>
<label class="row"><input id="software-automatic" type="checkbox" checked disabled> Automatic software updates (On by default)</label>
<p id="software-status" class="notice">Automatic updates are On by default. Create or enter your Settings password above to confirm live status or use Check now.</p>
<button id="software-install" type="button" hidden>Install authenticated update</button>
<button id="software-rollback" class="secondary" type="button" hidden>Restore authenticated previous release</button>
<p class="meta">Offline-update bundles in v0.1 require amd64/x86_64. Online installation
continues to support amd64 and arm64; authenticated arm64 offline bundles are coming soon
(tracked in GitHub issue #18). Offline import requires the unchanged attested payload plus its
separately published signed-tag evidence.</p>
</section>
</main>
<footer class="creator-credit">Brought to you by <a href="https://visualworksllc.com/"
target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">Visual Works, LLC</a></footer>
</body></html>"""

_MANAGER_CSS = """
:root{color-scheme:dark;--bg:#0c1210;--panel:#17211c;--line:#2b3d33;--ink:#edf5ef;
--muted:#a7b8ae;--accent:#70d69c;--danger:#ff9f92}*{box-sizing:border-box}
body{font:16px/1.45 system-ui,sans-serif;max-width:960px;margin:0 auto;padding:40px 20px;
background:var(--bg);color:var(--ink)}header{margin-bottom:28px}.eyebrow{color:var(--accent);
font-weight:800;letter-spacing:.12em;text-transform:uppercase}h1{font-size:clamp(2rem,6vw,4rem);
margin:.1em 0}h2,h3{margin-top:0}.card,.library{background:var(--panel);border:1px solid var(--line);
padding:20px;border-radius:14px;margin:14px 0}.library{background:#111a16}.row,.section-title,
.snapshot{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.section-title{justify-content:space-between}
.back-link{display:inline-block;margin-bottom:14px;color:var(--accent);font-weight:750;
text-decoration:none}.back-link:hover{text-decoration:underline}.back-link:focus-visible{outline:3px solid var(--accent);
outline-offset:4px;border-radius:3px}
[hidden]{display:none!important}.preview-watermark{position:fixed;z-index:10;top:18px;right:18px;
padding:7px 12px;border:1px solid var(--accent);border-radius:999px;background:#17211cee;
color:var(--accent);font-size:.78rem;font-weight:850;letter-spacing:.08em;text-transform:uppercase}
.creator-credit{margin:32px 0 8px;color:var(--muted);font-size:.82rem;text-align:center}
.creator-credit a{color:var(--accent);font-weight:700}
.auth-field{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:10px 0}
.first-library{border-color:#3f7555;background:linear-gradient(135deg,#17211c,#142a1d)}
.first-library .eyebrow{margin:0 0 4px}.first-library h2{margin-bottom:8px}
.catalog-category{margin:24px 0}.catalog-category>h3{margin-bottom:4px}
.catalog-category>.meta{margin-top:0}.library h4{font-size:1.15rem;margin:0 0 8px}
.catalog-state{display:flex;gap:7px;flex-wrap:wrap;margin:10px 0}.disclaimer{color:#ffd7a3}
.pill.pending{background:#4b3a24;color:#ffd7a3}.pill.offline{background:#353a38;color:#d7dfda}
.settings-locked{background:#101612;border-color:#536159}.settings-locked>:not(.locked-callout){opacity:.46}
.locked-callout{padding:10px 12px;border:1px solid #59675f;border-radius:8px;background:#1c2420;
color:var(--ink);font-weight:700}.check-control{position:relative;display:inline-block}
.settings-locked .check-control:hover::after,.settings-locked .check-control:focus-visible::after{
position:absolute;z-index:20;right:0;bottom:calc(100% + 8px);width:max-content;max-width:min(320px,80vw);
padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:#050806;color:var(--ink);
content:attr(data-locked-message);font-size:.82rem;font-weight:650;line-height:1.3;opacity:1}
label{color:var(--muted)}button,input{font:inherit;padding:10px 12px;border-radius:8px}
button{background:var(--accent);color:#07110b;border:0;font-weight:750;cursor:pointer}
button.secondary{background:transparent;color:var(--ink);border:1px solid var(--line)}button.danger{color:var(--danger)}
button:disabled{opacity:.5;cursor:not-allowed}input{background:#0a100d;color:var(--ink);border:1px solid var(--line)}
.meta,.license,.notice{color:var(--muted)}.snapshot{border-top:1px solid var(--line);padding:12px 0}
.snapshot span:first-child{flex:1}.pill{font-size:.78rem;padding:3px 8px;border-radius:999px;
background:#254231;color:var(--accent)}pre{white-space:pre-wrap;color:var(--muted)}
"""


def _manager_html(config: ManagerConfig) -> str:
    """Render a safe, explicit route from Settings back to the public library."""
    preview = ""
    if config.preview_label:
        preview = f'<div class="preview-watermark">{escape(config.preview_label)}</div>'
    return (
        _MANAGER_HTML.replace(_LIBRARY_URL_MARKER, escape(_browser_library_url(config), quote=True))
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
    """Return the browser-visible reader URL for local or HTTPS deployments."""
    manager_url = config.browser_manager_url
    if manager_url:
        parsed_manager = urlsplit(manager_url)
        if parsed_manager.scheme == "https":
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


_MANAGER_JS = r"""
'use strict';
const byId=(id)=>document.getElementById(id);
const password=byId('settings-password'),confirmation=byId('settings-confirmation');
const accessCode=byId('access-code'),authStatus=byId('auth-status'),authSubmit=byId('auth-submit');
const libraries=byId('libraries'),operation=byId('operation');
const cancel=byId('cancel'),checkUpdates=byId('check-updates');
const softwareCheck=byId('software-check'),softwareAutomatic=byId('software-automatic');
const softwareStatus=byId('software-status'),softwareInstall=byId('software-install');
const softwareRollback=byId('software-rollback');
const softwareSection=byId('software-updates'),softwareUnlock=byId('software-unlock-hint');
const softwareCheckControl=byId('software-check-control');
const protectedSettings=byId('protected-settings');
const firstLibrarySummary=byId('first-library-summary'),firstLibraryDetails=byId('first-library-details');
const firstLibraryAction=byId('first-library-action'),settingsAuth=byId('settings-auth');
let availableUpdates=new Map(),lastCheckMessage='',offlineMode=false,authMode='password';
let onboardingLibrary=null;
let sessionBearer='',sessionCsrf='';
const headers=()=>({'Authorization':'Bearer '+sessionBearer,
  'X-TangleArk-CSRF':sessionCsrf,'Content-Type':'application/json'});
async function api(path,options={}){options.headers=headers();const response=await fetch(path,options);
  const body=await response.json();if(!response.ok)throw Error(body.error||response.status);return body}
function clearAuthFields(){password.value='';confirmation.value='';accessCode.value=''}
function renderOnboarding(){if(!onboardingLibrary)return;
  const size=(onboardingLibrary.size_bytes/1e9).toFixed(1),peak=(onboardingLibrary.size_bytes*2/1e9).toFixed(1);
  if(onboardingLibrary.installed){firstLibrarySummary.textContent=`${onboardingLibrary.name} is already installed${onboardingLibrary.active?' and ready to browse.':'.'}`;
    firstLibraryDetails.textContent=`Installed library version: ${onboardingLibrary.installed_version}. The built-in demo remains available for testing.`}
  else{firstLibrarySummary.textContent=`The built-in demo is ready. ${onboardingLibrary.name} is available as your first offline library.`;
    firstLibraryDetails.textContent=`Available version: ${onboardingLibrary.version}. Download size: ${size} GB. Plan for about ${peak} GB free during installation while TangleArk verifies and promotes the download. The large library is optional and is not bundled with TangleArk.`}
  firstLibraryAction.disabled=false;
  firstLibraryAction.textContent=authMode==='signed-in'?'View library options':authMode==='setup'?'Create password to install':'Sign in to install'}
function renderAuth(mode){authMode=mode;clearAuthFields();
  const setup=mode==='setup',legacy=mode==='legacy',signedIn=mode==='signed-in';
  byId('password-row').hidden=signedIn;byId('legacy-row').hidden=signedIn||!legacy;
  byId('confirm-row').hidden=signedIn||!(setup||legacy);authSubmit.hidden=signedIn;
  byId('password-help').hidden=signedIn||!(setup||legacy);
  protectedSettings.hidden=!signedIn;
  softwareSection.classList.toggle('settings-locked',!signedIn);
  softwareSection.setAttribute('aria-disabled',String(!signedIn));softwareUnlock.hidden=signedIn;
  if(signedIn)softwareCheckControl.removeAttribute('tabindex');else softwareCheckControl.tabIndex=0;
  softwareCheck.disabled=!signedIn;softwareAutomatic.disabled=!signedIn;
  if(!signedIn){softwareInstall.hidden=true;softwareRollback.hidden=true;
    softwareUnlock.textContent=setup
      ?'🔒 Create your Settings password above to unlock Software Updates and Check now.'
      :'🔒 Enter your Settings password above to unlock Software Updates and Check now.';
    softwareStatus.textContent=setup
      ?'Automatic updates are On by default. Create your Settings password above to confirm live status or use Check now.'
      :'Automatic updates are On by default. Enter your Settings password above to confirm live status or use Check now.'}
  if(signedIn){authStatus.textContent='Signed in to Settings for this browser session.';renderOnboarding();return}
  byId('password-label').textContent=setup||legacy?'Create Settings password':'Settings password';
  password.autocomplete=setup||legacy?'new-password':'current-password';
  authSubmit.textContent=setup?'Create password':legacy?'Replace access code with password':'Sign in';
  authStatus.textContent=setup
    ?'Create your Settings password. This is the only credential you will use here; reading your library never needs it.'
    :legacy?'Enter your existing Settings access code, then create a password. No credential is exposed or sent to the archive site.'
    :'Enter your Settings password to make protected changes.';renderOnboarding()}
async function initializeOnboarding(){try{const response=await fetch('/api/onboarding');const body=await response.json();
  if(!response.ok)throw Error(body.error||response.status);onboardingLibrary=body.library;
  if(!onboardingLibrary){firstLibrarySummary.textContent='No offline libraries are currently offered.';
    firstLibraryDetails.textContent='The built-in demo is ready to browse.';return}renderOnboarding()}
  catch(error){firstLibrarySummary.textContent=`Library status unavailable: ${error.message}`;
    firstLibraryDetails.textContent='The built-in demo is still available.'}}
async function fetchAuthMode(){const response=await fetch('/api/auth/state');const body=await response.json();
  if(!response.ok)throw Error(body.error||response.status);return body.mode}
async function initializeAuth(){try{renderAuth(await fetchAuthMode())}
  catch(error){authStatus.textContent=error.message;authSubmit.disabled=true}}
authSubmit.addEventListener('click',async()=>{authSubmit.disabled=true;try{let result;
  const liveMode=await fetchAuthMode();if(liveMode!==authMode){renderAuth(liveMode);
    authStatus.textContent='Settings protection changed while this page was open. The form is refreshed; please enter your password again.';return}
  if(authMode==='password')result=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({password:password.value})});
  else{const payload={password:password.value,confirmation:confirmation.value};
    if(authMode==='legacy')payload.access_code=accessCode.value;
    result=await fetch('/api/auth/setup',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)})}
  const body=await result.json();if(!result.ok)throw Error(body.error||result.status);
  sessionBearer=body.bearer;sessionCsrf=body.csrf;renderAuth('signed-in');await refresh()}
  catch(error){await initializeAuth();authStatus.textContent=error.message}finally{authSubmit.disabled=false}});
firstLibraryAction.addEventListener('click',()=>{if(authMode==='signed-in'){
  protectedSettings.scrollIntoView({behavior:'smooth',block:'start'});return}
  settingsAuth.scrollIntoView({behavior:'smooth',block:'start'});password.focus()});
const element=(tag,text,className)=>{const node=document.createElement(tag);if(text!==undefined)node.textContent=text;
  if(className)node.className=className;return node};
function action(label,handler,className){const button=element('button',label,className);button.type='button';
  button.addEventListener('click',async()=>{button.disabled=true;lastCheckMessage='';try{await handler();await refresh()}
  catch(error){operation.textContent=error.message}finally{button.disabled=false}});return button}
function duration(hours){if(hours<1)return `${Math.max(1,Math.ceil(hours*60))} minutes`;
  return `${hours.toFixed(hours<10?1:0)} hours`}
function formatSize(bytes){if(bytes>=1e9)return `${(bytes/1e9).toFixed(1)} GB (${(bytes/1073741824).toFixed(1)} GiB)`;
  return `${(bytes/1e6).toFixed(1)} MB (${(bytes/1048576).toFixed(1)} MiB)`}
const normalizeIdentity=(value)=>value.toLowerCase().replace(/[^a-z0-9]+/g,'_').replace(/^_|_$/g,'');
function operationFor(library,status){const current=status.operation.collection_id;if(!current)return false;
  return [library.id,library.identity].map(normalizeIdentity).includes(normalizeIdentity(current))}
function renderLibraries(items,status){libraries.replaceChildren();const grouped=new Map();
  for(const library of items){const category=library.category;
    if(!grouped.has(category.id))grouped.set(category.id,{category,items:[]});grouped.get(category.id).items.push(library)}
  const groups=[...grouped.values()].sort((a,b)=>a.category.priority-b.category.priority);
  for(const group of groups){const section=element('section',undefined,'catalog-category');
    section.append(element('h3',group.category.name));section.append(element('p',group.category.description,'meta'));
    group.items.sort((a,b)=>a.priority-b.priority);for(const library of group.items){
  const update=availableUpdates.get(library.id),installed=library.installed||[];
  const isRunning=status.operation.state==='running'&&operationFor(library,status);
  const card=element('article',undefined,'library');card.append(element('h4',library.name));
  card.append(element('p',library.description,'meta'));
  card.append(element('p',`Catalog release ${library.version} · ${formatSize(library.size_bytes)}`,'meta'));
  card.append(element('p',`Observed update pattern: ${library.update_pattern}. Last catalog release: ${library.last_catalog_release}.`,'meta'));
  const states=element('div',undefined,'catalog-state');let stateText='Not installed',stateClass='pill';
  if(library.install_status==='review_pending'){stateText='Review pending';stateClass='pill pending'}
  else if(isRunning){const phase=(status.transfer&&status.transfer.phase)||'downloading';
    stateText=phase==='verifying'||phase==='validating'?'Verifying':phase==='promoting'?'Promoting':'Downloading'}
  else if(library.active_version!==null)stateText='Active';
  else if(installed.length&&(update||library.update_available))stateText='Installed · update available';
  else if(installed.length)stateText='Installed · current';states.append(element('span',stateText,stateClass));
  if(status.offline_mode)states.append(element('span','Offline','pill offline'));card.append(states);
  if(update)card.append(element('p',`Online update ${update.version} available`,'pill'));
  else if(library.update_available)card.append(element('p','Update available in reviewed registry','pill'));
  card.append(element('p',`Last update check: ${status.content_checked_at||'Not yet checked'}.`,'meta'));
  if(library.source){const directSource=library.source.url_pattern.replace('{version}',library.version);
    const checksum=library.source.checksum_url_pattern.replace('{version}',library.version);
    card.append(element('p',`Direct source: ${directSource}. Checksum: ${checksum}.`,'meta'))}
  if(library.license)card.append(element('p',`License: ${library.license.name} (${library.license.spdx})`,'license'));
  else card.append(element('p','License/redistribution evidence: review pending.','license'));
  if(library.attribution)card.append(element('p',`Attribution: ${library.attribution}`,'license'));
  for(const warning of library.disclaimers||[])card.append(element('p',warning,'disclaimer'));
  let install;if(library.install_status==='review_pending'){
    install=element('button','Install disabled — review pending');install.type='button';install.disabled=true;
    card.append(element('p',library.review_note,'meta'))}
  else if(installed.length&&!update&&!library.update_available){install=element('button','Installed · current');install.type='button';install.disabled=true}
  else install=action(update?`Download ${update.version}`:(installed.length?`Download ${library.version}`:'Install'),async()=>{
    const installSize=update?update.size_bytes:library.size_bytes;
    const size=(installSize/1e9).toFixed(1),peak=(installSize*2/1e9).toFixed(1),free=(status.capacity.free_bytes/1e9).toFixed(1);
    const fastest=installSize*8/100e6/3600,slowest=installSize*8/25e6/3600;
    const message=`Download ${size} GB of ${library.name}. Plan for about ${peak} GB free at peak; ${free} GB is currently free. `+
      `Transfer alone is roughly ${duration(slowest)} at 25 Mbps or ${duration(fastest)} at 100 Mbps; `+
      `verification takes additional time. License: ${library.license.spdx}. Continue?`;
    if(!window.confirm(message))return;const payload={collection_id:library.id};
    if(update){payload.target_version=update.version;payload.target_size_bytes=update.size_bytes}
    await api('/api/libraries/install',{method:'POST',body:JSON.stringify(payload)})});
  install.disabled=install.disabled||status.offline_mode===true||isRunning;card.append(install);
  for(const snapshot of installed){const row=element('div',undefined,'snapshot');
    row.append(element('span',`${snapshot.version} · ${formatSize(snapshot.size_bytes)}`));
    if(snapshot.active){row.append(element('span','Active','pill'));
      row.append(action('Take offline',()=>api('/api/libraries/active',
        {method:'POST',body:JSON.stringify({collection_id:snapshot.collection_id||library.id,version:snapshot.version,online:false})}),'secondary'))}
    else{row.append(action('Activate / roll back',()=>api('/api/libraries/active',
      {method:'POST',body:JSON.stringify({collection_id:snapshot.collection_id||library.id,version:snapshot.version,online:true})}),'secondary'));
      row.append(action('Remove',()=>api('/api/libraries/remove',
        {method:'POST',body:JSON.stringify({collection_id:snapshot.collection_id||library.id,version:snapshot.version})}),'secondary danger'))}
    card.append(row)}section.append(card)}libraries.append(section)}updateOnboardingFromCatalog(items)}
function updateOnboardingFromCatalog(items){if(!onboardingLibrary)return;
  const library=items.find(item=>item.id===onboardingLibrary.id);if(!library)return;
  const installed=library.installed||[];onboardingLibrary.installed=installed.length>0;
  onboardingLibrary.active=library.active_version!==null;
  onboardingLibrary.installed_version=library.active_version||(installed[0]&&installed[0].version)||null;
  renderOnboarding()}
function renderStatus(status){const running=status.operation.state==='running';cancel.hidden=!running;
  const transfer=status.transfer||{};let text=`${status.operation.action||'Library'}: ${status.operation.state}`;
  if(status.operation.detail)text+=` — ${status.operation.detail}`;
  if(typeof transfer.progress_percent==='number')text+=` — ${transfer.progress_percent}%`;
  if(!running&&status.offline_mode)text='Offline mode — online checks and installs are disabled.';
  else if(!running&&lastCheckMessage)text=lastCheckMessage;
  operation.textContent=text}
function renderSoftware(status){const update=status.software_update;softwareAutomatic.checked=update.automatic;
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
async function refresh(){try{const [catalog,status]=await Promise.all([api('/api/libraries'),api('/api/status')]);
  offlineMode=status.offline_mode===true;checkUpdates.disabled=offlineMode;
  renderLibraries(catalog.libraries,status);renderStatus(status);renderSoftware(status)}catch(error){operation.textContent=error.message}}
checkUpdates.addEventListener('click',async()=>{checkUpdates.disabled=true;availableUpdates.clear();
  lastCheckMessage='';operation.textContent='Checking the official Kiwix catalog…';
  try{if(offlineMode)throw Error('Online checks are disabled in offline mode.');
    const result=await api('/api/libraries/check-updates',{method:'POST',body:'{}'});
    availableUpdates=new Map(result.updates.map(item=>[item.collection_id,item]));
    lastCheckMessage=result.updates.length
      ?`${result.updates.length} online update${result.updates.length===1?'':'s'} available.`
      :'You are up to date. No newer snapshot was found.';await refresh()}
  catch(error){availableUpdates.clear();lastCheckMessage='';operation.textContent=`Online check failed: ${error.message}`}
  finally{checkUpdates.disabled=offlineMode}});
cancel.addEventListener('click',async()=>{try{await api('/api/libraries/cancel',{method:'POST',body:'{}'});await refresh()}
  catch(error){operation.textContent=error.message}});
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
initializeAuth();initializeOnboarding();
window.setInterval(()=>{if(sessionBearer)refresh()},2000);
"""
