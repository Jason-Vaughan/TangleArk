"""Read-only uninstall preview reporting over two independent, normalized observations.

No discovery or execution. A collector must supply positive evidence for each proof,
including safe reads and complete enumeration. Missing evidence is never absence.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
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
    return (*common, item.status, str(PurePosixPath(item.status).parent / "software"))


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
