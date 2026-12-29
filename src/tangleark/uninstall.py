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
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field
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
    return (*common, item.status, _software_root(item.status))


def _unit_errors(item: Installation, unit: Unit) -> list[str]:
    source = item.target.config_root + "/tangleark-managed/" + unit.name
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


def _classify(target: Target, first: Inventory) -> Preview:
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
    return Preview(
        tuple(facts),
        tuple(errors),
        () if errors else tuple(candidates),
        tuple(warnings),
        "Verify root, local context and unit links, then repeat the full inventory when stable."
        if errors
        else "",
    )


def classify_preview(target: Target, first: Inventory | None, last: Inventory | None) -> Preview:
    """Return an all-or-nothing preview. Never expose exception text or partial targets."""
    if not isinstance(first, Inventory) or not isinstance(target, Target):
        return Preview((), ("Incomplete observation",), (), (), "Repeat both inventory reads.")
    try:
        initial = _classify(target, first)
        # Validate both snapshots even when equal. Python equates True and 1.
        if isinstance(last, Inventory) and first == last:
            checked = _classify(target, last)
            if checked == initial:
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
