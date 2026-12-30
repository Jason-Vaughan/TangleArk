"""Read-only uninstall preview reporting over two independent, normalized observations.

No service discovery or execution. A collector must supply positive evidence for each proof,
including safe reads and complete enumeration. Missing evidence is never absence.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import stat
import sys
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import PurePosixPath
from typing import TextIO

from tangleark.setup import (
    _RELEASE_COMPOSE_SHA256,
    _RELEASE_OFFLINE_COMPOSE_SHA256,
    SetupError,
    _validated_bind,
)

MANAGER = "tangleark-manager.service"
HELPER = "tangleark-software-update.service"
TIMER = "tangleark-software-update.timer"
_IMAGES = {
    "kiwix": (
        "ghcr.io/kiwix/kiwix-serve:3.8.2@sha256:"
        "e478554a9920412eeb5ce1d73f24e4b28445ebed233187cdd03c623c32be46a5",
        "sha256:53480067dff613f07b9ee0ced8c663092ed6f612c015f0830936f6aa058b17d7",
    ),
    "caddy": (
        "docker.io/library/caddy:2.11.9-alpine@sha256:"
        "003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0",
        "sha256:5813f7eb9b94fac4970f9f576695fe1ed1d53d41586fd3eaa350caf7c4627d9c",
    ),
}
RETAIN = (
    "checkout, installed software, images, containers, networks and volumes",
    "unit sources and links, settings and trust material",
    "archive, collection trash, active hard links and rollback snapshots",
    "staging, partial downloads, status, logs, journals, backups and update evidence",
)


@dataclass(frozen=True)
class Target:
    root: str
    uid: int
    config_root: str


@dataclass(frozen=True)
class Installation:
    target: Target
    # Digest covers pinned file identities AND contents, including the selected root.
    fingerprint: str
    safe_paths: bool
    unique_complete_settings: bool
    project: str
    installed_at: str
    mode: str
    archive: str
    staging: str
    status: str
    address: str
    port: int
    interpreter: str
    version: str
    commit: str
    overlay_selected: bool
    compose_digests: tuple[str, ...]
    # Pinned by the settings read, independently of the storage walk.
    checkout_object: tuple[str, int, int] | None = field(default=None, repr=False)
    settings_object: tuple[str, int, int] | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Endpoint:
    owner: str
    is_local: bool
    running: bool
    exclusive: bool
    activation_excluded: bool


@dataclass(frozen=True)
class Container:
    service: str
    identifier: str
    state: str
    project: str
    directory: str
    configs: tuple[str, ...]
    image: str
    one_off: bool
    # All bind mounts, ordered by destination. Other mount types checked by collector.
    binds: tuple[tuple[str, str, bool], ...]  # source, destination, read-only
    other_mounts_verified: bool
    networks: tuple[str, ...]
    configured: tuple[tuple[str, str, int], ...]
    effective: tuple[tuple[str, str, int], ...]

    def __post_init__(self) -> None:
        # Network membership is unordered. Keep duplicates so they fail validation.
        if type(self.networks) is tuple and all(type(n) is str for n in self.networks):
            object.__setattr__(self, "networks", tuple(sorted(self.networks)))


@dataclass(frozen=True)
class Unit:
    name: str
    state: str
    enabled: bool
    direct_link_target: str
    fragment: str
    reviewed_source: bool
    effective_matches_source: bool
    enablement_matches_links: bool
    no_overrides: bool
    no_pending_jobs: bool
    # Normalized template-specific identity fields, never raw command lines.
    bindings: tuple[str, ...]


@dataclass(frozen=True, repr=False)
class StorageBinding:
    """Identity and coverage of one bounded storage observation."""

    target: Target
    checkout: str
    settings: str
    fingerprint: str
    project: str
    release: tuple[str, str]
    endpoints: tuple[str, str, str]
    namespace: str
    before: str
    after: str
    coverage: frozenset[str]


@dataclass(frozen=True, repr=False)
class StorageObject:
    """Pinned filesystem object with all accounted names in its backing space."""

    key: str
    space: str  # Stable filesystem and subvolume identity
    inode: int
    generation: int
    kind: str
    uid: int
    mode: int
    writers: frozenset[int]
    change: str
    links: int
    locations: frozenset[str]  # Paths within space, including original bind sources


@dataclass(frozen=True, repr=False)
class Mount:
    """Namespace-local mount and its filesystem-relative origin."""

    namespace: str
    key: str
    parent: str | None
    point: str
    space: str
    origin: str
    access: str
    propagation: str


@dataclass(frozen=True, repr=False)
class StorageRole:
    """Pinned walk and recheck for a protected path or its existing parent."""

    name: str
    path: str
    walk: tuple[tuple[str, str], ...]  # Object and mount from / through leaf or parent
    recheck: tuple[tuple[str, str], ...]
    absent_name: str | None = None  # Only a positive ENOENT under this pinned parent


@dataclass(frozen=True, repr=False)
class Consumer:
    """Retained binding and optional active mount view of a resource."""

    resource: str
    state: str
    role: str
    destination: str
    access: str
    source: str
    # Namespace and covering mount for an active view, positively inactive otherwise.
    view: tuple[str, str] | None


@dataclass(frozen=True, repr=False)
class StorageEvidence:
    """Synthetic storage graph for one preview read."""

    binding: StorageBinding
    objects: tuple[StorageObject, ...]
    mounts: tuple[Mount, ...]
    roles: tuple[StorageRole, ...]
    consumers: tuple[Consumer, ...]


@dataclass(frozen=True)
class Inventory:
    installation: Installation | None
    docker: Endpoint | None
    user_bus: Endpoint | None
    systemd: Endpoint | None
    containers: tuple[Container, ...]
    units: tuple[Unit, ...]
    enumeration_complete: bool
    no_conflicting_consumers: bool
    no_legacy_or_backup_links: bool
    transactions_idle: bool
    storage: StorageEvidence | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Preview:
    observed: tuple[tuple[str, str], ...]
    blockers: tuple[str, ...]
    candidates: tuple[str, ...]
    warnings: tuple[str, ...]
    retry: str
    retained: tuple[str, ...] = RETAIN

    @property
    def exit_code(self) -> int:
        return int(bool(self.blockers))


def _path(value: str) -> bool:
    return (
        value.isprintable()
        and value.startswith("/")
        and not value.startswith("//")
        and value != "/"
        and ".." not in value.split("/")
        and str(PurePosixPath(value)) == value
    )


_SETTINGS_LIMIT = 64 * 1024


@dataclass(frozen=True)
class SettingsEvidence:
    """Private file evidence for later parsing. Never include this in preview output."""

    fingerprint: str
    contents: bytes = field(repr=False)
    root: str = field(repr=False)


def _identity(info: os.stat_result) -> tuple[int, ...]:
    """Track metadata that must stay stable while reading the private file."""
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_uid,
        info.st_gid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _trusted_directory(info: os.stat_result, uid: int, *, selected: bool) -> bool:
    """Only root or the selected user may control a path component."""
    if not stat.S_ISDIR(info.st_mode):
        return False
    if selected:
        return info.st_uid == uid and not info.st_mode & 0o022
    # A root-owned sticky directory (e.g. /tmp) protects an existing
    # trusted child from replacement. Check that child's owner in turn.
    if info.st_mode & 0o022:
        return info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
    return info.st_uid in (0, uid)


@dataclass(frozen=True, repr=False)
class _AnchorSample:
    """Fixture metadata only. Provides neither storage coverage nor installation pins."""

    checkout: tuple[int, ...]
    deploy: tuple[int, ...]
    settings: tuple[int, ...]


def _fixture_supported(fd: int, uid: int) -> bool:
    """Require an unprivileged Linux caller and descriptor-relative no-follow operations."""
    return (
        sys.platform == "linux"
        and type(fd) is int
        and fd >= 0
        and type(uid) is int
        and uid > 0
        and uid == os.getuid() == os.geteuid()
        and os.open in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
        and all((os.O_PATH, os.O_NOFOLLOW, os.O_CLOEXEC, os.O_DIRECTORY))
    )


def _fixture_directory(info: os.stat_result, uid: int) -> bool:
    """Require selected user ownership and owner read/search permission."""
    return _trusted_directory(info, uid, selected=True) and info.st_mode & 0o500 == 0o500


def _sample_named_checkout(parent_fd: int, uid: int) -> _AnchorSample | None:
    """Borrow a pinned parent in a private, mount-free disposable Linux fixture.

    Only the literal checkout entry is sampled. The caller keeps the parent stable.
    Matching observations give no guarantee about later use or intervening changes.
    """
    close_failed = False

    def close_once(fd: int) -> None:
        """Reject uncertain cleanup without retrying a possibly recycled descriptor."""
        nonlocal close_failed
        try:
            os.close(fd)
        except OSError:
            close_failed = True

    try:
        if not _fixture_supported(parent_fd, uid):
            return None
        with ExitStack() as stack:
            parent = os.dup(parent_fd)
            stack.callback(close_once, parent)
            base = os.fstat(parent)
            if not _fixture_directory(base, uid):
                return None
            named = os.stat("checkout", dir_fd=parent, follow_symlinks=False)
            if (
                not _fixture_directory(named, uid)
                or named.st_dev != base.st_dev
                or named.st_ino == base.st_ino
            ):
                return None
            expected = _identity(named)
            flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            checkout = os.open("checkout", flags, dir_fd=parent)
            stack.callback(close_once, checkout)

            def matches() -> bool:
                """Compare the current name and retained descriptor to the first observation."""
                current = os.stat("checkout", dir_fd=parent, follow_symlinks=False)
                return _identity(current) == expected and _identity(os.fstat(checkout)) == expected

            if not matches():
                return None
            sample = _sample_anchors(checkout, uid)
            if sample is None or sample.checkout != expected or not matches():
                return None
            if _identity(os.fstat(parent)) != _identity(base):
                return None
        return None if close_failed else sample
    except (AttributeError, NotImplementedError, OSError, OverflowError, TypeError, ValueError):
        return None


def _sample_anchors(checkout_fd: int, uid: int) -> _AnchorSample | None:
    """Borrow a stable checkout fd in a private, mount-free Linux fixture."""
    close_failed = False

    def close_once(fd: int) -> None:
        nonlocal close_failed
        try:
            os.close(fd)
        except OSError:
            close_failed = True

    try:
        if not _fixture_supported(checkout_fd, uid):
            return None
        flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
        with ExitStack() as stack:
            root = os.dup(checkout_fd)
            stack.callback(close_once, root)
            checkout = os.fstat(root)
            if not _fixture_directory(checkout, uid):
                return None

            deploy = os.stat("deploy", dir_fd=root, follow_symlinks=False)
            if (
                not _fixture_directory(deploy, uid)
                or deploy.st_dev != checkout.st_dev
                or deploy.st_ino == checkout.st_ino
            ):
                return None
            parent = os.open("deploy", flags | os.O_DIRECTORY, dir_fd=root)
            stack.callback(close_once, parent)
            if _identity(os.fstat(parent)) != _identity(deploy):
                return None

            settings = os.stat(".env", dir_fd=parent, follow_symlinks=False)
            if (
                not stat.S_ISREG(settings.st_mode)
                or stat.S_IMODE(settings.st_mode) != 0o600
                or settings.st_uid != uid
                or settings.st_nlink != 1
                or not 0 < settings.st_size <= _SETTINGS_LIMIT
                or settings.st_dev != checkout.st_dev
                or settings.st_ino in (checkout.st_ino, deploy.st_ino)
            ):
                return None
            leaf = os.open(".env", flags, dir_fd=parent)
            stack.callback(close_once, leaf)
            sample = _AnchorSample(_identity(checkout), _identity(deploy), _identity(settings))
            if _identity(os.fstat(leaf)) != sample.settings:
                return None

            for name, base, fd, expected in (
                (".env", parent, leaf, sample.settings),
                ("deploy", root, parent, sample.deploy),
            ):
                named = os.stat(name, dir_fd=base, follow_symlinks=False)
                if _identity(named) != expected or _identity(os.fstat(fd)) != expected:
                    return None
            if _identity(os.fstat(root)) != sample.checkout:
                return None
        return None if close_failed else sample
    except (AttributeError, NotImplementedError, OSError, OverflowError, TypeError, ValueError):
        return None


def _read_settings(target: Target) -> SettingsEvidence:
    """Pin the absolute path and verify every named entry again after the read."""
    if (
        type(target) is not Target
        or type(target.uid) is not int
        or target.uid != os.getuid()
        or target.uid != os.geteuid()
        or type(target.root) is not str
        or len(target.root) > 4096
        or not _path(target.root)
    ):
        raise ValueError
    close_failed = False

    def close_once(descriptor: int) -> None:
        """Defer close errors so cleanup cannot mask a pending interruption."""
        nonlocal close_failed
        try:
            os.close(descriptor)
        except OSError:
            close_failed = True

    flags = os.O_RDONLY | os.O_NOFOLLOW
    with ExitStack() as stack:
        parent = os.open("/", flags | os.O_DIRECTORY)
        stack.callback(close_once, parent)
        root = os.fstat(parent)
        if not _trusted_directory(root, target.uid, selected=False):
            raise ValueError
        entries = [(parent, ".", root)]
        components = (*PurePosixPath(target.root).parts[1:], "deploy")
        if len(components) > 128:
            raise ValueError
        for index, name in enumerate(components):
            child = os.open(name, flags | os.O_DIRECTORY, dir_fd=parent)
            stack.callback(close_once, child)
            info = os.fstat(child)
            selected = index >= len(components) - 2
            if not _trusted_directory(info, target.uid, selected=selected):
                raise ValueError
            entries.append((parent, name, info))
            parent = child

        before = os.stat(".env", dir_fd=parent, follow_symlinks=False)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != target.uid
            or before.st_nlink != 1
            or stat.S_IMODE(before.st_mode) != 0o600
            or not 0 < before.st_size <= _SETTINGS_LIMIT
        ):
            raise ValueError
        fd = os.open(".env", flags | os.O_NONBLOCK | os.O_NOCTTY, dir_fd=parent)
        stack.callback(close_once, fd)
        if _identity(os.fstat(fd)) != _identity(before):
            raise ValueError
        contents = os.read(fd, before.st_size + 1)
        if len(contents) != before.st_size or _identity(os.fstat(fd)) != _identity(before):
            raise ValueError
        if _identity(os.stat(".env", dir_fd=parent, follow_symlinks=False)) != _identity(before):
            raise ValueError
        # Ancestors such as /tmp can change independently of this installation.
        # Check the path binding without hashing unrelated directory timestamps.
        chain = []
        for directory, name, original in reversed(entries):
            current = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if (
                not os.path.samestat(current, original)
                or current.st_mode != original.st_mode
                or current.st_uid != original.st_uid
            ):
                raise ValueError
            chain.append((original.st_dev, original.st_ino, original.st_uid, original.st_mode))
        digest = hashlib.sha256(repr((target.root, chain, _identity(before))).encode())
        digest.update(contents)
    if close_failed:
        raise ValueError
    return SettingsEvidence(digest.hexdigest(), contents, target.root)


def read_settings_evidence(target: Target) -> SettingsEvidence | None:
    """Read only deploy/.env. Refuse unsafe or incomplete reads without diagnostics.

    The caller must still validate the settings, other authorities and a fresh
    second inventory. This fingerprint covers only the settings and path binding.
    """
    try:
        return _read_settings(target)
    except (OSError, ValueError, OverflowError):
        return None


_REQUIRED = {
    "COMPOSE_PROJECT",
    "RELEASE_INSTALLED_AT",
    "RUNTIME_MODE",
    "ARCHIVE_PATH",
    "STAGING_PATH",
    "STATUS_PATH",
    "DANGEROUS_BIND_ADDRESS_OVERRIDE",
    "PORT",
}
# These setup fields never confer authority and must not reach the report.
_OPTIONAL = {
    "HOSTNAME",
    "COMPOSE_COMMAND",
    "BROWSER_CONTENT_ORIGIN",
    "BROWSER_MANAGER_URL",
    "CONTENT_HOSTNAME",
    "MANAGER_ORIGIN",
    "MANAGER_RELOAD_COMMAND",
}


@dataclass(frozen=True, repr=False)
class DeploymentSettings:
    """Private authorities only. The fingerprint binds them to the original read."""

    fingerprint: str
    project: str
    installed_at: str
    mode: str
    archive: str
    staging: str
    status: str
    address: str
    port: int


def _settings_fields(data: bytes) -> dict[str, str]:
    if type(data) is not bytes or len(data) > _SETTINGS_LIMIT:
        raise ValueError("Invalid settings size or type")
    text = data.decode("utf-8")
    values = {}
    for line in text.split("\n"):
        if len(line) > 4096 or not line.isprintable() or "\ufffd" in line:
            raise ValueError("Invalid settings encoding or line")
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition("=")
        if not separator:
            raise ValueError("Missing settings separator")
        key = name.removeprefix("TANGLEARK_")
        if not name.startswith("TANGLEARK_") or key not in _REQUIRED | _OPTIONAL or key in values:
            raise ValueError("Unexpected or duplicate deployment field")
        quoted = len(value) >= 2 and value.startswith('"') and value.endswith('"')
        if quoted:
            value = value[1:-1]
        elif " " in value or "#" in value or "'" in value:
            raise ValueError("Ambiguous unquoted value")
        if not value or value.strip() != value or any(c in value for c in '"\\$`;&|<>'):
            raise ValueError("Invalid deployment value")
        # Setup wraps paths containing literal apostrophes in double quotes.
        # For ignored commands accept only whole tokens as encoded by shlex.join.
        if "'" in value and key not in {"ARCHIVE_PATH", "STAGING_PATH", "STATUS_PATH"}:
            if key not in {"COMPOSE_COMMAND", "MANAGER_RELOAD_COMMAND"}:
                raise ValueError("Unexpected apostrophe")
            tokens = shlex.split(value)
            if not all(tokens) or shlex.join(tokens) != value:
                raise ValueError("Ambiguous command quoting")
        values[key] = value
    if not _REQUIRED.issubset(values):
        raise ValueError("Incomplete deployment settings")
    return values


def _software_root(status: str) -> str:
    return str(PurePosixPath(status).parent / "software")


def _storage_paths_valid(root: str, archive: str, staging: str, status: str) -> bool:
    """Reject lexical overlap. Physical identity still requires independent evidence."""
    if type(root) is not str or not _path(root):
        return False
    # Setup puts status, software and trust below deploy. Reserve individual
    # inputs so their siblings remain usable, even with an external status path.
    project = PurePosixPath(root)
    deploy = project / "deploy"
    trust = PurePosixPath(status).parent / "trust"
    seen = [
        project / ".github/release-signing-key.asc",
        project / "collections.yaml",
        deploy / ".env",
        deploy / "compose.yaml",
        deploy / "compose.offline.yaml",
        deploy / "Caddyfile",
        deploy / "ui/index.html",
    ]
    if trust != deploy / "trust":
        seen.append(deploy / "trust")
    for raw in (archive, staging, status, _software_root(status), str(trust)):
        if not _path(raw) or len(raw.encode()) >= 4096:
            return False
        path = PurePosixPath(raw)
        if any(part.strip() != part or len(part.encode()) > 255 for part in path.parts):
            return False
        if any(path.is_relative_to(other) or other.is_relative_to(path) for other in seen):
            return False
        seen.append(path)
    return True


def parse_settings_evidence(evidence: SettingsEvidence) -> DeploymentSettings | None:
    """Parse a bounded setup file as data. Never infer defaults or expose diagnostics.

    The caller still needs independent filesystem, Compose and service checks.
    Commands and browser settings are never returned or interpreted.
    """
    if (
        type(evidence) is not SettingsEvidence
        or type(evidence.fingerprint) is not str
        or not re.fullmatch("[a-f0-9]{64}", evidence.fingerprint)
    ):
        return None
    try:
        values = _settings_fields(evidence.contents)
        project = values["COMPOSE_PROJECT"]
        mode = values["RUNTIME_MODE"]
        stamp = values["RELEASE_INSTALLED_AT"]
        address = values["DANGEROUS_BIND_ADDRESS_OVERRIDE"]
        port = values["PORT"]
        paths = (values["ARCHIVE_PATH"], values["STAGING_PATH"], values["STATUS_PATH"])
        if (
            not re.fullmatch("[a-z0-9][a-z0-9_-]{0,62}", project)
            or mode not in ("online", "offline")
            or not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])",
                stamp,
            )
            or datetime.fromisoformat(stamp).tzinfo is None
            or not _storage_paths_valid(evidence.root, *paths)
            or "%" in address
            # Observe existing publications only. No permission to bind is implied.
            or _validated_bind(address, dangerous_bind_override=True) != address
            or not re.fullmatch("[1-9][0-9]{0,4}", port)
            or int(port) > 65535
        ):
            return None
    except (ValueError, SetupError):
        return None
    return DeploymentSettings(
        evidence.fingerprint, project, stamp, mode, *paths, address, int(port)
    )


def _installation_errors(target: Target, item: Installation) -> list[str]:
    errors = []
    paths = (
        target.root,
        target.config_root,
        item.archive,
        item.staging,
        item.status,
        item.interpreter,
    )
    if (
        item.target != target
        or type(target.uid) is not int
        or target.uid < 0
        or type(item.target.uid) is not int
        or not all(map(_path, paths))
        or not _storage_paths_valid(target.root, item.archive, item.staging, item.status)
        or item.safe_paths is not True
        or not re.fullmatch("[a-f0-9]{64}", item.fingerprint)
    ):
        errors.append("Unsafe or mismatched installation paths, owner or file identity")
    if (
        item.unique_complete_settings is not True
        or not re.fullmatch("[a-z0-9][a-z0-9_-]{0,62}", item.project)
        or item.mode not in ("online", "offline")
        or len(item.version) > 64
        or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", item.version)
        or not re.fullmatch("[0-9a-f]{40}", item.commit)
    ):
        errors.append("Incomplete or invalid deployment settings or release identity")
    try:
        timestamp = datetime.fromisoformat(item.installed_at)
        if timestamp.tzinfo is None:
            errors.append("Missing installation time zone")
        elif not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
            r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})",
            item.installed_at,
        ):
            errors.append("Invalid installation timestamp")
    except ValueError:
        errors.append("Invalid installation timestamp")
    try:
        address = _validated_bind(item.address, dangerous_bind_override=True)
    except SetupError:
        address = None
    if (
        type(item.port) is not int
        or not 1 <= item.port <= 65535
        or "%" in item.address
        or address != item.address
    ):
        errors.append("Invalid listener address or port")
    expected = (_RELEASE_COMPOSE_SHA256,)
    if item.overlay_selected is True:
        expected += (_RELEASE_OFFLINE_COMPOSE_SHA256,)
    if type(item.overlay_selected) is not bool or item.compose_digests != expected:
        errors.append("Unverified Compose selection or digest")
    return errors


def _endpoint_ok(endpoint: Endpoint | None) -> bool:
    return (
        isinstance(endpoint, Endpoint)
        and isinstance(endpoint.owner, str)
        and bool(endpoint.owner.strip())
        and endpoint.owner.isprintable()
        and endpoint.is_local is True
        and endpoint.running is True
        and endpoint.exclusive is True
        and endpoint.activation_excluded is True
    )


def _container_errors(item: Installation, container: Container) -> list[str]:
    service = container.service
    deploy = item.target.root + "/deploy"
    configs = (deploy + "/compose.yaml",)
    if item.overlay_selected:
        configs += (deploy + "/compose.offline.yaml",)
    networks = (item.project + "_archive",)
    ports = ()
    if service == "kiwix":
        binds = ((item.archive, "/data", True), (deploy + "/ui/index.html", "/ui/index.html", True))
    else:
        binds = (
            (deploy + "/Caddyfile", "/etc/caddy/Caddyfile", True),
            (item.status, "/srv/status", True),
        )
        networks += (item.project + "_edge",)
        ports = (("8080/tcp", item.address, item.port),)
    errors = []
    if (
        not re.fullmatch("[0-9a-f]{64}", container.identifier)
        or container.project != item.project
        or container.directory != deploy
        or container.configs != configs
        or container.one_off is not False
        or type(item.overlay_selected) is not bool
        or container.image != _IMAGES[service][item.overlay_selected]
    ):
        errors.append(f"{service} identity, image or Compose labels mismatch")
    if (
        container.other_mounts_verified is not True
        or container.binds != binds
        or any(b[2] is not True for b in container.binds)
        or container.networks != networks
    ):
        errors.append(f"{service} bind mounts or networks mismatch")
    if (
        container.configured != ports
        or container.effective != (ports if container.state == "running" else ())
        or any(type(p[2]) is not int for p in container.configured + container.effective)
    ):
        errors.append(f"{service} port publication mismatch")
    return errors


def _bindings(item: Installation, name: str) -> tuple[str, ...]:
    root = item.target.root
    if name == TIMER:
        return (HELPER,)
    common = (
        root,
        root + "/deploy/.env",
        item.interpreter,
        item.version,
        item.commit,
        item.installed_at,
    )
    if name == MANAGER:
        return (
            *common,
            root + "/collections.yaml",
            item.archive,
            item.staging,
            item.status,
            item.mode,
        )
    return (*common, item.status, _software_root(item.status), _role_paths(item)["key"])


def _unit_source(item: Installation, name: str) -> str:
    return item.target.config_root + "/tangleark-managed/" + name


def _unit_errors(item: Installation, unit: Unit) -> list[str]:
    source = _unit_source(item, unit.name)
    errors = []
    if unit.direct_link_target != source or unit.fragment != source:
        errors.append(f"{unit.name} link or loaded fragment mismatch")
    if (
        unit.reviewed_source is not True
        or unit.effective_matches_source is not True
        or unit.no_overrides is not True
        or unit.bindings != _bindings(item, unit.name)
    ):
        errors.append(f"{unit.name} foreign, stale or overridden definition")
    if (
        type(unit.enabled) is not bool
        or unit.enablement_matches_links is not True
        or (unit.name == HELPER and unit.enabled)
    ):
        errors.append(f"{unit.name} inconsistent enablement")
    if unit.no_pending_jobs is not True or (unit.name == HELPER and unit.state == "active"):
        errors.append(f"{unit.name} busy or pending")
    return errors


def _classify(target: Target, first: Inventory):
    errors = []
    facts = []
    candidates = []
    warnings = []
    item = first.installation
    if item is None:
        errors.append("Missing installation settings")
    elif not isinstance(item, Installation) or not isinstance(item.target, Target):
        raise TypeError
    else:
        errors.extend(_installation_errors(target, item))
    for name, endpoint in (
        ("Docker", first.docker),
        ("session bus", first.user_bus),
        ("user systemd", first.systemd),
    ):
        if not _endpoint_ok(endpoint):
            errors.append(f"{name} ownership or non-activating access unverified")
    if _endpoint_ok(first.systemd) and not re.fullmatch(r":[0-9]+\.[0-9]+", first.systemd.owner):
        errors.append("Missing unique user systemd bus owner")
    if first.enumeration_complete is not True:
        errors.append("Incomplete enumeration")
    if first.no_conflicting_consumers is not True:
        errors.append("Conflicting or unknown path or network consumers")
    if first.no_legacy_or_backup_links is not True:
        errors.append("Legacy or backup unit links unresolved")
    if first.transactions_idle is not True:
        errors.append("Update or library transaction busy or unknown")

    if type(first.units) is not tuple or type(first.containers) is not tuple:
        raise TypeError
    if any(not isinstance(u, Unit) for u in first.units) or any(
        not isinstance(c, Container) for c in first.containers
    ):
        raise TypeError
    ids = set()
    for name in (TIMER, HELPER, MANAGER, "kiwix", "caddy"):
        is_unit = name not in _IMAGES
        matches = (
            [u for u in first.units if u.name == name]
            if is_unit
            else [c for c in first.containers if c.service == name]
        )
        if len(matches) != 1:
            errors.append(f"{name} missing" if not matches else f"Multiple {name} claims")
            continue
        entry = matches[0]
        states = ("active", "inactive") if is_unit else ("running", "exited", "created")
        if entry.state not in states:
            errors.append(f"{name} unstable or unknown state")
            continue
        facts.append((name, entry.state))
        if item is None:
            continue
        if is_unit:
            errors.extend(_unit_errors(item, entry))
            if name == TIMER and entry.state == "active":
                warnings.append("Active timer can trigger software updates")
            if entry.enabled:
                warnings.append(f"{name} enabled, automatic activation possible")
            if entry.state == "active" and name != HELPER:
                candidates.append(name)
        else:
            errors.extend(_container_errors(item, entry))
            if entry.identifier in ids:
                errors.append("Conflicting container IDs")
            ids.add(entry.identifier)
            if entry.state == "running":
                candidates.append(entry.identifier)
                warnings.append(f"{name} may restart automatically")
    if any(u.name not in (TIMER, HELPER, MANAGER) for u in first.units) or any(
        c.service not in _IMAGES for c in first.containers
    ):
        errors.append("Unexpected unit or Compose service")
    storage = None
    try:
        storage = _storage_snapshot(first)
    except (AttributeError, IndexError, KeyError, StopIteration, TypeError, ValueError):
        errors.append("Physical storage or consumer evidence unverified")
    return Preview(
        tuple(facts),
        tuple(errors),
        () if errors else tuple(candidates),
        tuple(warnings),
        "Verify root, local context and unit links, then repeat both inventory reads when stable."
        if errors
        else "",
    ), storage


def classify_preview(target: Target, first: Inventory | None, last: Inventory | None) -> Preview:
    """Return an all-or-nothing preview. Never expose exception text or partial targets."""
    if not isinstance(first, Inventory) or not isinstance(target, Target):
        return Preview((), ("Incomplete observation",), (), (), "Repeat both inventory reads.")
    try:
        initial, before = _classify(target, first)
        # Validate both snapshots even when equal. Python equates True and 1.
        if isinstance(last, Inventory):
            checked, after = _classify(target, last)
            if (
                checked == initial
                and before == after
                and replace(first, storage=None) == replace(last, storage=None)
            ):
                return initial
        return Preview(
            initial.observed,
            (*initial.blockers, "Recheck missing or inventory changed"),
            (),
            initial.warnings,
            "Wait for stable state and repeat both inventory reads.",
        )
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return Preview((), ("Malformed observation",), (), (), "Verify evidence and retry.")


_COMPLETE = "Preview complete. Nothing changed."


def _report(target: Target, first: Inventory | None, result: Preview) -> str:
    """Render only selected identity fields and classifier-owned messages."""
    lines = [
        "Preview only. Nothing changed.",
        "Discard partial output. Use only a report with a final completion line and exit code 0.",
        f"Selected root: {target.root!a}",
    ]
    if not result.blockers:
        # Only two matching, validated inventories can reach this branch.
        assert first is not None and first.installation is not None
        item = first.installation
        lines.extend(
            [
                f"Installation: {item.project} {item.version} ({item.commit})",
                f"Installed: {item.installed_at} | Mode: {item.mode}",
                "Verified matching settings, service definitions and container ownership "
                "on both reads.",
            ]
        )
    if result.observed:
        lines.append("Observed states:")
        lines.extend(f"  {name}: {state}" for name, state in result.observed)
    lines.extend(f"Warning: {warning}" for warning in result.warnings)
    if result.blockers:
        lines.append("Ownership or state could not be confirmed. No stops proposed.")
        lines.extend(f"  {reason}" for reason in result.blockers)
    elif result.candidates:
        lines.append("A future stop could affect:")
        assert first is not None
        services = {c.identifier: c.service for c in first.containers}
        for candidate in result.candidates:
            label = services.get(candidate)
            lines.append(f"  {label} container {candidate}" if label else f"  {candidate}")
    else:
        lines.append("Already inactive. No stops proposed.")
    lines.append("Always retained:")
    lines.extend(f"  {group}" for group in result.retained)
    lines.append("Next: " + (result.retry or "Review the inventory. No action is scheduled."))
    return "\n".join(lines) + "\n"


def write_preview(
    target: Target, observe: Callable[[Target], Inventory | None], output: TextIO
) -> int:
    """Read twice and publish one preview. The caller supplies a bounded read-only collector.

    The collector owns its resources and must release them even on interruption.
    Never retry a partial write or copy diagnostic text from the collector.
    """
    try:
        if type(target.root) is not str or len(target.root) > 4096 or not _path(target.root):
            return 2
        first = last = None
        try:
            first = observe(target)
            if first is not None:
                last = observe(target)
        except Exception:
            # Collector diagnostics may contain secrets. Discard all ordinary
            # failures, leaving the missing read to block any proposed stops.
            pass
        result = classify_preview(target, first, last)
        report = _report(target, first, result)
        if output.write(report) != len(report):
            return 1
        if not result.blockers:
            marker = _COMPLETE + "\n"
            if output.write(marker) != len(marker):
                return 1
        output.flush()
        return result.exit_code
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError):
        return 1


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError


def _token(value: str) -> bool:
    return (
        type(value) is str and 0 < len(value) <= 256 and value.isprintable() and bool(value.strip())
    )


def _physical_path(value: str) -> PurePosixPath:
    _require(type(value) is str and len(value) < 4096 and (value == "/" or _path(value)))
    path = PurePosixPath(value)
    _require(len(path.parts) <= 129 and all(len(p.encode()) <= 255 for p in path.parts))
    return path


def _role_paths(item: Installation) -> dict[str, str]:
    root = item.target.root
    deploy = root + "/deploy"
    trust = str(PurePosixPath(item.status).parent / "trust")
    paths = {
        "checkout": root,
        "deploy": deploy,
        "settings": deploy + "/.env",
        "archive": item.archive,
        "staging": item.staging,
        "status": item.status,
        "software": _software_root(item.status),
        "trust": trust,
        "key": trust + "/release-signing-key.asc",
        "signing": root + "/.github/release-signing-key.asc",
        "collections": root + "/collections.yaml",
        "compose": deploy + "/compose.yaml",
        "overlay": deploy + "/compose.offline.yaml",
        "caddy": deploy + "/Caddyfile",
        "ui": deploy + "/ui/index.html",
    }
    if trust != deploy + "/trust":
        paths["deploy-trust"] = deploy + "/trust"
    return paths


_MUTABLE = {"archive", "staging", "status", "software"}
_TREES = _MUTABLE | {"trust", "deploy-trust"}
_ANCHORS = {"checkout", "deploy"}


def _objects(rows, uid):
    locations = {}
    keys = set()
    inodes = set()
    for obj in rows:
        _require(type(obj) is StorageObject)
        _require(all(_token(v) for v in (obj.key, obj.space, obj.change)))
        _require(
            all(
                type(v) is int and 0 <= v < 2**64
                for v in (obj.uid, obj.mode, obj.inode, obj.generation, obj.links)
            )
        )
        _require(obj.uid in (0, uid) and obj.mode <= 0o7777 and obj.inode > 0)
        _require(
            type(obj.writers) is frozenset
            and len(obj.writers) <= 2
            and all(type(w) is int and w in (0, uid) for w in obj.writers)
        )
        _require(type(obj.locations) is frozenset and 0 < len(obj.locations) <= 64)
        _require(obj.key not in keys and (obj.space, obj.inode) not in inodes)
        keys.add(obj.key)
        inodes.add((obj.space, obj.inode))
        if obj.kind == "directory":
            _require(len(obj.locations) == 1 and obj.links > 0)
            _require(not obj.mode & 0o022 or (obj.uid == 0 and bool(obj.mode & stat.S_ISVTX)))
        else:
            _require(
                obj.kind == "file" and obj.links == len(obj.locations) and not obj.mode & 0o022
            )
        _require(len(locations) + len(obj.locations) <= 1024)
        for location in obj.locations:
            origin = obj.space, _physical_path(location)
            _require(origin not in locations)
            locations[origin] = obj
    # Link names can add locations outside the explicit role walks. Check
    # after indexing so a later row cannot hide a file above an earlier one.
    for space, path in locations:
        for parent in path.parents:
            ancestor = locations.get((space, parent))
            _require(ancestor is None or ancestor.kind == "directory")
    return locations


def _require_access(obj: StorageObject, uid: int, required: int) -> None:
    # No group membership evidence. For root-owned inputs require the
    # requested bits in both possible non-owner classes.
    mask = required << 6 if obj.uid == uid else (required << 3) | required
    _require(obj.mode & mask == mask)
    if required & 0o2:
        _require(uid in obj.writers)


def _cover(mounts, path):
    return next(mounts[p] for p in (path, *path.parents) if p in mounts)


def _project(mount, path):
    return mount.space, PurePosixPath(mount.origin) / path.relative_to(mount.point)


def _mount_graph(rows, host, paths):
    # Host mounts form one tree. Other namespaces contain only the exact
    # effective bind roots (complete subtree coverage required separately).
    mounts = {}
    host_mounts = {}
    roots = {}
    for m in rows:
        _require(type(m) is Mount and all(_token(v) for v in (m.namespace, m.key, m.space)))
        _require(m.propagation == "private" and m.access in ("ro", "rw"))
        point = _physical_path(m.point)
        _physical_path(m.origin)
        identity = m.namespace, m.key
        _require(identity not in mounts)
        mounts[identity] = m
        if m.namespace != host:
            _require(m.parent is None)
            continue
        _require(point not in host_mounts)
        host_mounts[point] = m
        if m.origin == "/":
            _require(m.space not in roots)
            roots[m.space] = point
    root = host_mounts[PurePosixPath("/")]
    _require(root.parent is None and root.origin == "/")
    checkout = PurePosixPath(paths["checkout"])
    tree_roots = {PurePosixPath(paths[n]) for n in _TREES & paths.keys()}
    for point, m in host_mounts.items():
        if m == root:
            continue
        _require(m.parent == _cover(host_mounts, point.parent).key)
        # No nested, file or unaccounted mounts. Dedicated filesystems may
        # cover a shared ancestor. Bind sources must remain directly visible.
        _require(any(PurePosixPath(p).is_relative_to(point) for p in paths.values()))
        if checkout in point.parents:
            _require(point in tree_roots)
        for name, path in paths.items():
            if name not in _ANCHORS and point.is_relative_to(path):
                _require(name in _TREES and point == PurePosixPath(path))
        if m.origin != "/":
            _require(point in tree_roots)
            source = roots[m.space] / m.origin[1:]
            _require(_cover(host_mounts, source).point == str(roots[m.space]))
            _require(not any(p.is_relative_to(source) for p in host_mounts))
    return mounts, host_mounts


def _matches_pin(obj: StorageObject, pin: tuple[str, int, int] | None) -> bool:
    return (
        type(pin) is tuple
        and len(pin) == 3
        and type(pin[1]) is int
        and type(pin[2]) is int
        and pin == (obj.space, obj.inode, obj.generation)
    )


def _walk_roles(rows, item, paths, host_mounts, locations, binding):
    leaves = {}
    used = set()
    optional = {"deploy-trust"}
    if not item.overlay_selected:
        optional.add("overlay")
    for role in rows:
        _require(type(role) is StorageRole and role.name not in leaves)
        _require(role.path == paths[role.name])
        path = _physical_path(role.path)
        absent = role.absent_name is not None
        if absent:
            _require(
                role.name in optional and role.absent_name == path.name and path not in host_mounts
            )
            _require(_project(_cover(host_mounts, path), path) not in locations)
            path = path.parent
        _require(type(role.walk) is tuple and len(role.walk) == len(path.parts))
        _require(type(role.recheck) is tuple and role.walk == role.recheck)
        for current, ref in zip((*reversed(path.parents), path), role.walk, strict=True):
            mount = _cover(host_mounts, current)
            origin = _project(mount, current)
            obj = locations[origin]
            _require(ref == (obj.key, mount.key))
            used.add(origin)
            if current != path or absent or role.name in _TREES | _ANCHORS:
                _require(obj.kind == "directory")
                # _read_settings opens every directory from / through deploy read-only.
                required = 0o5 if role.name == "settings" else 0o1
                _require_access(obj, item.target.uid, required)
            else:
                _require(obj.kind == "file" and obj.links == 1)
                _require_access(obj, item.target.uid, 0o4)
            # Include hidden backing ancestry above the root of a bind.
            if current == PurePosixPath(mount.point):
                for parent in origin[1].parents:
                    ancestor = origin[0], parent
                    _require(locations[ancestor].kind == "directory")
                    _require_access(locations[ancestor], item.target.uid, 0o1)
                    used.add(ancestor)
        _require(not obj.mode & 0o022)
        if role.name in _TREES | _ANCHORS | {"settings"}:
            _require(obj.uid == item.target.uid)
        if role.name in _ANCHORS:
            _require_access(obj, item.target.uid, 0o5)
        if role.name in _MUTABLE:
            _require(mount.access == "rw")
            _require_access(obj, item.target.uid, 0o7)
        if role.name == "settings":
            _require(
                obj.mode == 0o600
                and obj.key == binding.settings
                and _matches_pin(obj, item.settings_object)
            )
        if role.name == "checkout":
            _require(obj.key == binding.checkout and _matches_pin(obj, item.checkout_object))
        leaves[role.name] = _project(mount, PurePosixPath(role.path))
    _require(leaves.keys() == paths.keys())
    _require(leaves["archive"][0] == leaves["staging"][0])
    trust_space, trust_path = leaves["trust"]
    _require(leaves["key"] == (trust_space, trust_path / "release-signing-key.asc"))
    for name, (space, path) in leaves.items():
        if name in _ANCHORS:
            continue
        for other, (other_space, other_path) in leaves.items():
            if name == other or space != other_space:
                continue
            if name == "trust" and other == "key":
                continue
            _require(not other_path.is_relative_to(path))
    # Only fully accounted archive-internal hard links may supplement the walks.
    space, archive = leaves["archive"]
    for origin in locations.keys() - used:
        obj = locations[origin]
        _require(
            obj.kind == "file"
            and obj.links > 1
            and origin[0] == space
            and origin[1].is_relative_to(archive)
        )
        _require(all(PurePosixPath(p).is_relative_to(archive) for p in obj.locations))
    return leaves


def _check_installation_files(item, units, paths, leaves, host_mounts):
    # Reserve the link entries themselves without following them to their sources.
    user = item.target.config_root + "/systemd/user/"
    wants = {MANAGER: "default.target.wants", TIMER: "timers.target.wants"}
    _require(len(units) == 3)
    files = [_physical_path(item.interpreter)]
    for unit in units:
        files.append(_physical_path(_unit_source(item, unit.name)))
        files.append(_physical_path(user + unit.name))
        if unit.enabled and unit.name in wants:
            files.append(_physical_path(user + wants[unit.name] + "/" + unit.name))
    host_roles = {name: (None, PurePosixPath(path)) for name, path in paths.items()}
    for roles, required in (
        (host_roles, [(None, path) for path in files]),
        (leaves, [_project(_cover(host_mounts, path), path) for path in files]),
    ):
        # A bind can hide a host conflict or introduce a backing conflict.
        # Checkout and deploy can contain files but must remain directories.
        occupied = list(roles.items())
        for space, path in required:
            for name, (other_space, other) in occupied:
                if space == other_space:
                    _require(not other.is_relative_to(path))
                    if name not in _ANCHORS:
                        _require(not path.is_relative_to(other))
            occupied.append(("installation-file", (space, path)))


def _check_consumers(snapshot, rows, leaves, paths, locations, mounts, host_mounts, host):
    expected = {}
    for container in snapshot.containers:
        names = ("archive", "ui") if container.service == "kiwix" else ("caddy", "status")
        for name, (source, dest, readonly) in zip(names, container.binds, strict=True):
            _require(source == paths[name] and readonly is True)
            expected[container.identifier, name] = container.state, dest, "ro"
    for unit in snapshot.units:
        if unit.name == TIMER:
            continue
        names = ("checkout", "settings", "status")
        names += (
            ("collections", "archive", "staging") if unit.name == MANAGER else ("software", "key")
        )
        for name in names:
            access = "rw" if name in _MUTABLE else "ro"
            expected[unit.name, name] = unit.state, paths[name], access

    namespaces = {}
    unused = {key for key in mounts if key[0] != host}
    for row in rows:
        _require(type(row) is Consumer)
        state, dest, access = expected.pop((row.resource, row.role))
        _require((row.state, row.destination, row.access) == (state, dest, access))
        origin = leaves[row.role]
        _require(row.source == locations[origin].key)
        if state in ("inactive", "exited", "created"):
            _require(row.view is None)
            continue
        _require(type(row.view) is tuple and len(row.view) == 2)
        mount = mounts[row.view]
        _require(namespaces.setdefault(row.resource, mount.namespace) == mount.namespace)
        if mount.namespace == host:
            # A unit can share the host view. Containers always need their
            # own exact read-only binds, even for a read-only host source.
            _require(state == "active" and row.resource == MANAGER)
            _require(mount == _cover(host_mounts, PurePosixPath(dest)))
            _require(access == "ro" or mount.access == "rw")
        else:
            unused.remove(row.view)
            _require(mount.access == access and mount.point == dest)
            _require((mount.space, PurePosixPath(mount.origin)) == origin)
    _require(not unused and not expected and len(set(namespaces.values())) == len(namespaces))


def _storage_snapshot(snapshot: Inventory):
    """Validate one bounded observation before discarding enumeration order."""
    evidence = snapshot.storage
    item = snapshot.installation
    _require(type(evidence) is StorageEvidence and item is not None)
    b = evidence.binding
    _require(type(b) is StorageBinding and type(b.target) is Target and type(b.target.uid) is int)
    _require(
        b.target == item.target and b.project == item.project and b.fingerprint == item.fingerprint
    )
    _require(b.release == (item.version, item.commit))
    _require(
        b.endpoints == (snapshot.docker.owner, snapshot.user_bus.owner, snapshot.systemd.owner)
    )
    _require(_token(b.namespace) and _token(b.before) and b.before == b.after)
    _require(
        type(b.coverage) is frozenset
        and b.coverage
        == {"walks", "mounts", "aliases", "links", "consumers", "subtrees", "budget", "pins"}
    )
    tables = (evidence.objects, evidence.mounts, evidence.roles, evidence.consumers)
    for rows, limit in zip(tables, (512, 128, 32, 64), strict=True):
        _require(type(rows) is tuple and 0 < len(rows) <= limit)
    paths = _role_paths(item)
    locations = _objects(evidence.objects, item.target.uid)
    mounts, host_mounts = _mount_graph(evidence.mounts, b.namespace, paths)
    leaves = _walk_roles(evidence.roles, item, paths, host_mounts, locations, b)
    _check_installation_files(item, snapshot.units, paths, leaves, host_mounts)
    _check_consumers(
        snapshot, evidence.consumers, leaves, paths, locations, mounts, host_mounts, b.namespace
    )
    return b, tuple(frozenset(rows) for rows in tables)
