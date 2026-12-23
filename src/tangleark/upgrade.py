"""Authenticated release upgrades with coherent configuration and unit rollback."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import yaml

from tangleark.manager import ManagerError, validate_browser_manager_route
from tangleark.setup import (
    _HOSTNAME,
    _ROLLBACK_COMPOSE_SHA256,
    SetupError,
    SetupPlan,
    _assert_compose_identity_available,
    _legacy_user_systemd_unit_paths,
    _link_user_units,
    _open_directory_at,
    _open_nofollow_directory,
    _require_real_directory_if_present,
    atomic_write,
    compose_invocation,
    install_manager_service,
    user_systemd_unit,
    validate_compose_files,
)

_RELEASE_TAG = re.compile(r"^v\d+\.\d+\.\d+(?:-rc\.\d+)?$")
_VERSION = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$")
_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
_SERVICE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_V012_COMMIT = "d9b20f528496476ad84b0c60fe62be98e5dd1ef2"
_CANONICAL_REPOSITORY = "Jason-Vaughan/TangleArk"
_CANONICAL_FETCH_URL = "https://github.com/Jason-Vaughan/TangleArk.git"
_ORIGIN_PATTERNS = (
    re.compile(r"^https://github\.com/Jason-Vaughan/TangleArk(?:\.git)?$"),
    re.compile(r"^git@github\.com:Jason-Vaughan/TangleArk(?:\.git)?$"),
    re.compile(r"^ssh://git@github\.com/Jason-Vaughan/TangleArk(?:\.git)?$"),
)
_GIT_ALIASES = (
    "archive",
    "bundle",
    "cat-file",
    "fetch",
    "init",
    "remote",
    "rev-parse",
    "status",
    "switch",
    "tag",
    "update-ref",
    "verify-tag",
)
_APPROVED_GIT_PATH = os.pathsep.join(
    (
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/opt/homebrew/sbin",
        "/usr/local/sbin",
        "/usr/sbin",
        "/sbin",
    )
)


class UpgradeError(RuntimeError):
    """Raised when a release upgrade cannot be completed or rolled back safely."""


@dataclass(frozen=True)
class UpgradeResult:
    """Evidence from a successful release transition."""

    previous_commit: str
    target_commit: str
    target_tag: str
    backup_path: Path


@dataclass(frozen=True)
class SignatureEvidence:
    """Verified properties of one pinned tag object."""

    annotated: bool
    verified: bool
    fingerprint: str | None
    peeled_commit: str
    tag_object: str = ""


@dataclass(frozen=True)
class _Transition:
    previous_commit: str
    previous_tag: str
    previous_fingerprint: str
    target_commit: str
    target_fingerprint: str


@dataclass(frozen=True)
class _RetainedImage:
    """One authenticated OCI archive retained for offline recovery."""

    service: str
    identity: str
    image_id: str
    path: Path
    sha256: str
    size: int


def authenticate_remote_tag(tag: str, expected_commit: str, trusted: set[str]) -> str:
    """Authenticate one exact canonical remote tag without mutating an installation."""
    if not _RELEASE_TAG.fullmatch(tag) or not _FULL_SHA.fullmatch(expected_commit) or not trusted:
        raise UpgradeError("remote release authentication inputs are invalid")
    git = shutil.which("git")
    if not git:
        raise UpgradeError("git is required to authenticate a software release")
    with tempfile.TemporaryDirectory(prefix="tangleark-tag-") as temporary:
        bare = Path(temporary) / "repo.git"
        _git_check(git, Path(temporary), ["init", "--bare", str(bare)])
        _git_check(
            git,
            bare,
            ["fetch", "--no-tags", _CANONICAL_FETCH_URL, f"refs/tags/{tag}:refs/tags/{tag}"],
        )
        return _validate_evidence(_read_signature(git, bare, tag), expected_commit, trusted)


def authenticate_release_archive(
    tag: str,
    archive: Path,
    public_key: Path,
    trusted: set[str],
    *,
    source: str = _CANONICAL_FETCH_URL,
    evidence_output: Path | None = None,
    offline_manifest_sha256: str | None = None,
) -> tuple[str, str]:
    """Bind an archive to a signed canonical tag using an isolated public-key keyring."""
    if not _RELEASE_TAG.fullmatch(tag) or not trusted:
        raise UpgradeError("release authentication inputs are invalid")
    if source != _CANONICAL_FETCH_URL:
        local_source = Path(source)
        if not local_source.is_absolute() or not (local_source.is_dir() or local_source.is_file()):
            raise UpgradeError(
                "offline release source must be an absolute local Git repository or bundle"
            )
    git, gpg = shutil.which("git"), shutil.which("gpg")
    if not git or not gpg:
        raise UpgradeError("git and gpg are required to authenticate a software release")
    key_bytes = _read_regular(public_key, "release public key")
    with tempfile.TemporaryDirectory(prefix="tangleark-auth-") as temporary:
        root = Path(temporary)
        keyring = root / "gnupg"
        keyring.mkdir(mode=0o700)
        key_file = root / "release-key.asc"
        key_file.write_bytes(key_bytes)
        environment = {
            "PATH": _APPROVED_GIT_PATH,
            "HOME": str(root),
            "GNUPGHOME": str(keyring),
            "LC_ALL": "C",
        }
        imported = subprocess.run(
            [gpg, "--batch", "--homedir", str(keyring), "--import", str(key_file)],
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )
        if imported.returncode != 0:
            raise UpgradeError("release public key could not be imported")
        fingerprints = subprocess.run(
            [gpg, "--batch", "--homedir", str(keyring), "--with-colons", "--fingerprint"],
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )
        present = {
            line.split(":")[9]
            for line in fingerprints.stdout.splitlines()
            if line.startswith("fpr:") and len(line.split(":")) > 9
        }
        if not present.intersection(trusted):
            raise UpgradeError("isolated keyring does not contain the pinned release signer")
        bare = root / "repo.git"
        _git_check(git, root, ["init", "--bare", str(bare)])
        _git_check(
            git,
            bare,
            ["fetch", "--no-tags", source, f"refs/tags/{tag}:refs/tags/{tag}"],
        )
        evidence = _read_signature(git, bare, tag, gnupg_home=keyring)
        commit = str(getattr(evidence, "peeled_commit", ""))
        fingerprint = _validate_evidence(evidence, commit, trusted)
        if offline_manifest_sha256 is not None:
            if not re.fullmatch(r"[0-9a-f]{64}", offline_manifest_sha256):
                raise UpgradeError("offline bundle manifest digest is invalid")
            annotation = _git_text(git, bare, ["tag", "-l", "--format=%(contents)", tag])
            marker = f"TangleArk-Offline-Manifest-SHA256: {offline_manifest_sha256}"
            if annotation.splitlines().count(marker) != 1:
                raise UpgradeError("signed release tag does not bind the offline bundle manifest")
        rebuilt = root / "authenticated.tar.gz"
        hooks = root / "hooks"
        hooks.mkdir()
        (root / "xdg").mkdir()
        with rebuilt.open("wb") as output:
            result = subprocess.run(
                _git_argv(
                    git,
                    hooks,
                    [
                        "archive",
                        "--format=tar.gz",
                        f"--prefix=tangleark-{tag}/",
                        commit,
                        "--",
                        ".",
                        ":(exclude).tangleclaw",
                    ],
                ),
                cwd=bare,
                env=_git_environment(root, gpg=False),
                stdout=output,
                stderr=subprocess.PIPE,
                check=False,
            )
        if result.returncode != 0 or _file_sha256(rebuilt) != _file_sha256(archive):
            raise UpgradeError("release archive is not the authenticated signed-tag content")
        if evidence_output is not None:
            evidence_output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            _git_check(
                git,
                bare,
                ["bundle", "create", str(evidence_output), f"refs/tags/{tag}"],
            )
        return commit, fingerprint


def upgrade_archive(
    previous_root: Path,
    archive: Path,
    target_tag: str,
    target_commit: str,
    *,
    release_root: Path,
    offline: bool = False,
    previous_version: str = "Unknown",
    previous_commit: str = "Unknown",
    previous_installed_at: str = "Unknown",
    evidence_bundle: Path | None = None,
    offline_wheelhouse: Path | None = None,
    offline_requirements: Path | None = None,
    offline_manifest: bytes | None = None,
    offline_image_archives: tuple[Path, ...] = (),
    offline_image_plan: dict[str, str] | None = None,
    installed_at: str | None = None,
) -> Path:
    """Activate an authenticated immutable SHA slot and restore the prior slot on failure."""
    previous = previous_root.resolve()
    target_installed_at = installed_at or datetime.now(UTC).isoformat()
    if not _RELEASE_TAG.fullmatch(target_tag) or not _FULL_SHA.fullmatch(target_commit):
        raise UpgradeError("authenticated archive identity is invalid")
    if offline:
        if (
            offline_manifest is None
            or not offline_image_archives
            or not offline_image_plan
            or offline_image_plan
            != {
                image.service: image.image_id
                for image in _offline_manifest_images(offline_manifest, tag=target_tag)
            }
        ):
            raise UpgradeError("offline activation evidence is incomplete")
    elif offline_manifest is not None or offline_image_archives or offline_image_plan is not None:
        raise UpgradeError("online activation cannot accept offline OCI evidence")
    release_input = (
        release_root if release_root.is_absolute() else Path(os.path.abspath(release_root))
    )
    if release_input.is_symlink():
        raise UpgradeError("software release root must not be a symlink")
    release_base = release_input.resolve()
    release_base.mkdir(parents=True, exist_ok=True, mode=0o700)
    slots = release_base / "releases"
    slots.mkdir(mode=0o700, exist_ok=True)
    destination = slots / target_commit
    current = release_base / "current"
    journal = release_base / "transaction.json"
    unit_backup = release_base / "unit-backup"
    rollback_anchor = release_base / "rollback-root.json"
    config_path = release_base / "config" / "deploy.env"
    docker, uv, systemctl = _upgrade_tools()
    if journal.exists():
        _recover_archive_transaction(
            journal, current, unit_backup, docker, uv, systemctl, expected_initial_root=previous
        )
    elif (
        os.path.lexists(unit_backup) or os.path.lexists(rollback_anchor)
    ) and not _retire_archive_transaction(journal, unit_backup, rollback_anchor):
        raise UpgradeError("software update retirement cleanup is still pending")
    try:
        if (
            current.is_symlink()
            and current.resolve() == destination.resolve()
            and destination.is_dir()
        ):
            return destination
    except FileNotFoundError:
        pass
    if destination.exists():
        raise UpgradeError("inactive immutable release slot already exists")
    if not config_path.exists():
        _write_regular(config_path, _read_regular(previous / "deploy" / ".env", "deploy/.env"))
    unit_path = user_systemd_unit()
    timer_enabled = _unit_state(
        systemctl, "is-enabled", "tangleark-software-update.timer", previous
    )
    timer_active = _unit_state(systemctl, "is-active", "tangleark-software-update.timer", previous)
    temporary = Path(tempfile.mkdtemp(prefix=".staged-", dir=slots))
    unit_presence = _snapshot_unit_set(unit_path, unit_backup)
    previous_current = os.readlink(current) if current.is_symlink() else None
    previous_record = _read_release_record(release_base, previous_current)
    previous_images = (
        _retained_offline_images(release_base, previous_record)
        if previous_record is not None
        and previous_record["schema"] == "tangleark.authenticated-release/2"
        else ()
    )
    if previous_record is not None:
        previous_version = previous_record["tag"]
        previous_commit = previous_record["commit"]
        previous_installed_at = previous_record["installed_at"]
    elif not _FULL_SHA.fullmatch(previous_commit) or previous_installed_at in {"", "Unknown"}:
        raise UpgradeError(
            "first-migration recovery requires exact prior commit and installed release date"
        )
    atomic_write(
        rollback_anchor,
        (json.dumps({"previous_root": str(previous)}, sort_keys=True) + "\n").encode(),
        mode=0o600,
    )
    _write_journal(
        journal,
        phase="preparing",
        previous_root=str(previous),
        previous_current=previous_current,
        target=str(destination),
        unit_presence=unit_presence,
        timer_enabled=timer_enabled,
        timer_active=timer_active,
        previous_version=previous_version,
        previous_commit=previous_commit,
        previous_installed_at=previous_installed_at,
    )
    try:
        if not destination.exists():
            _safe_extract(archive, temporary)
            entries = list(temporary.iterdir())
            if len(entries) != 1 or not entries[0].is_dir() or entries[0].is_symlink():
                raise UpgradeError("release archive must contain one top-level directory")
            staged = entries[0]
            os.replace(staged, destination)
            _fsync_directory(slots)
        _write_journal(
            journal,
            phase="staged",
            previous_root=str(previous),
            previous_current=previous_current,
            target=str(destination),
            unit_presence=unit_presence,
            timer_enabled=timer_enabled,
            timer_active=timer_active,
            previous_version=previous_version,
            previous_commit=previous_commit,
            previous_installed_at=previous_installed_at,
        )
        if offline_image_plan is not None:
            _validate_offline_compose_plan(destination, offline_image_plan)
            if any(
                not _inspect_local_image(docker, image_id)
                for image_id in offline_image_plan.values()
            ):
                raise UpgradeError("authenticated offline target image is missing")
        _replace_symlink(current, destination)
        _write_journal(
            journal,
            phase="switched",
            previous_root=str(previous),
            previous_current=previous_current,
            target=str(destination),
            unit_presence=unit_presence,
            timer_enabled=timer_enabled,
            timer_active=timer_active,
            previous_version=previous_version,
            previous_commit=previous_commit,
            previous_installed_at=previous_installed_at,
        )
        _install_archive_unit(
            destination,
            target_commit,
            target_tag,
            config_path=config_path,
            installed_at=target_installed_at,
        )
        _record_unit_set_ownership(unit_path, unit_backup)
        _deploy(
            destination,
            docker,
            uv,
            systemctl,
            env_path=config_path,
            allow_pull=not offline,
            install_offline=offline,
            offline_wheelhouse=offline_wheelhouse,
            offline_requirements=offline_requirements,
            offline_image_plan=offline_image_plan,
            allowed_roots={destination, previous},
        )
        _health_check_release(destination, target_tag, target_commit, env_path=config_path)
        _run(
            [systemctl, "--user", "enable", "--now", "tangleark-software-update.timer"],
            cwd=destination,
        )
        _write_journal(
            journal,
            phase="healthy",
            previous_root=str(previous),
            previous_current=previous_current,
            target=str(destination),
            unit_presence=unit_presence,
            timer_enabled=timer_enabled,
            timer_active=timer_active,
            previous_version=previous_version,
            previous_commit=previous_commit,
            previous_installed_at=previous_installed_at,
        )
        _store_release_evidence(
            release_base,
            target_tag,
            target_commit,
            archive,
            evidence_bundle,
            target_installed_at,
            offline_manifest=offline_manifest,
            offline_image_archives=offline_image_archives,
        )
        if previous_record is not None:
            _write_regular(
                release_base / "last-known-good.json",
                (json.dumps(previous_record, sort_keys=True) + "\n").encode(),
            )
        _remove_release_stage(temporary, slots)
        _fsync_directory(slots)
        _retire_archive_transaction(journal, unit_backup, rollback_anchor)
    except (UpgradeError, SetupError, OSError) as error:
        try:
            previous_plan = _ensure_offline_images(docker, previous_images)
            rollback_commit = _legacy_compose_rollback_commit(previous_commit)
            if previous_plan:
                _validate_offline_compose_plan(
                    previous,
                    previous_plan,
                    authenticated_rollback_commit=rollback_commit,
                )
            _restore_unit_set(unit_path, unit_backup, unit_presence, enforce_ownership=True)
            _restore_current(current, previous_current)
            _deploy(
                previous,
                docker,
                uv,
                systemctl,
                env_path=config_path,
                allow_pull=False,
                offline_image_plan=previous_plan or None,
                allowed_roots={previous, destination},
                authenticated_rollback_commit=rollback_commit,
            )
            if rollback_commit == _V012_COMMIT:
                _health_check_release(previous, "v0.1.2", previous_commit, env_path=config_path)
            _restore_timer_state(
                systemctl,
                enabled=timer_enabled,
                active=timer_active,
                unit_present=unit_presence["tangleark-software-update.timer"],
                cwd=previous,
            )
            if destination.exists():
                shutil.rmtree(destination)
            _remove_release_stage(temporary, slots)
            _fsync_directory(slots)
            artifacts = release_base / "artifacts"
            target_artifact = artifacts / target_commit
            if os.path.lexists(target_artifact):
                _remove_published_artifact(target_artifact, artifacts, target_commit)
                _fsync_directory(artifacts)
            _retire_archive_transaction(journal, unit_backup, rollback_anchor)
        except (UpgradeError, SetupError, OSError) as rollback_error:
            raise UpgradeError(
                f"archive upgrade failed ({error}); rollback also failed ({rollback_error})"
            ) from rollback_error
        raise UpgradeError(
            f"archive upgrade failed and previous release was restored: {error}"
        ) from error
    finally:
        shutil.rmtree(temporary, ignore_errors=True)
    return destination


def _write_journal(path: Path, **record: object) -> None:
    atomic_write(
        path,
        (json.dumps({"schema": 1, **record}, sort_keys=True) + "\n").encode(),
        mode=0o600,
    )


def _retire_archive_transaction(journal: Path, unit_backup: Path, rollback_anchor: Path) -> bool:
    """Durably retire the journal before removing recovery prerequisites."""
    root = journal.parent
    if unit_backup.parent != root or rollback_anchor.parent != root:
        raise UpgradeError("software update recovery paths are unsafe")
    journal.unlink(missing_ok=True)
    _fsync_directory(root)
    try:
        if os.path.lexists(unit_backup):
            info = unit_backup.lstat()
            if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                raise UpgradeError("software update unit backup path is unsafe")
            shutil.rmtree(unit_backup)
        rollback_anchor.unlink(missing_ok=True)
        _fsync_directory(root)
    except (OSError, UpgradeError):
        # The journal retirement is already durable. Cleanup is retryable and
        # must not reverse or misreport the committed transaction outcome.
        return False
    return True


def _remove_release_stage(stage: Path, slots: Path) -> None:
    """Remove only this transaction's private release stage before journal retirement."""
    if stage.parent != slots or not stage.name.startswith(".staged-"):
        raise UpgradeError("refusing unsafe release staging cleanup")
    try:
        info = stage.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise UpgradeError("release staging path is unsafe")
    shutil.rmtree(stage)


def _replace_symlink(current: Path, target: Path) -> None:
    temporary = current.with_name(f".{current.name}.{secrets.token_hex(8)}")
    os.symlink(target, temporary)
    os.replace(temporary, current)
    _fsync_directory(current.parent)


def _restore_current(current: Path, previous_target: str | None) -> None:
    if previous_target is None:
        current.unlink(missing_ok=True)
        _fsync_directory(current.parent)
    else:
        _replace_symlink(current, Path(previous_target))


_TRANSACTION_UNIT_NAMES = (
    "tangleark-manager.service",
    "tangleark-software-update.service",
    "tangleark-software-update.timer",
)


def _snapshot_unit_set(manager_path: Path, backup: Path) -> dict[str, bool]:
    backup.mkdir(parents=True, exist_ok=False, mode=0o700)
    presence: dict[str, bool] = {}
    layouts: dict[str, dict[str, str]] = {}
    for name in _TRANSACTION_UNIT_NAMES:
        path = manager_path.parent / name
        content, layout = _snapshot_unit_topology(path)
        presence[name] = content is not None
        layouts[name] = layout
        if content is not None:
            _write_regular(backup / name, content)
    _write_regular(
        backup / "unit-layout.json",
        (json.dumps(layouts, sort_keys=True) + "\n").encode(),
    )
    _write_regular(backup / "unit-owned.json", b'{"state":"pending"}\n')
    _fsync_directory(backup)
    _fsync_directory(backup.parent)
    return presence


def _restore_unit_set(
    manager_path: Path,
    backup: Path,
    presence: dict[str, bool],
    *,
    enforce_ownership: bool = False,
) -> None:
    if set(presence) != set(_TRANSACTION_UNIT_NAMES) or any(
        type(value) is not bool for value in presence.values()
    ):
        raise UpgradeError("software update journal has invalid unit presence state")
    layout_path = backup / "unit-layout.json"
    if layout_path.exists():
        try:
            layouts = json.loads(
                _read_regular(layout_path, "unit layout"),
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except (json.JSONDecodeError, ValueError) as error:
            raise UpgradeError("software update unit layout is invalid") from error
        if not isinstance(layouts, dict) or set(layouts) != set(_TRANSACTION_UNIT_NAMES):
            raise UpgradeError("software update unit layout is invalid")
        ownership = _read_unit_ownership(backup, manager_path)
        for name in _TRANSACTION_UNIT_NAMES:
            content = _read_regular(backup / name, f"previous {name}") if presence[name] else None
            owned = ownership.get(name) if ownership.get("state") == "owned" else None
            _restore_unit_topology(
                manager_path.parent / name,
                content,
                layouts[name],
                owned=owned,
                enforce_ownership=enforce_ownership and bool(ownership),
            )
    else:
        for name in _TRANSACTION_UNIT_NAMES:
            content = _read_regular(backup / name, f"previous {name}") if presence[name] else None
            _restore_unit(manager_path.parent / name, content)
    try:
        parent_info = manager_path.parent.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(parent_info.st_mode):
        raise UpgradeError("manager unit source directory is unsafe")
    _fsync_directory(manager_path.parent)


def _record_unit_set_ownership(manager_path: Path, backup: Path) -> None:
    """Seal the exact post-install unit state that rollback is allowed to remove."""
    units: dict[str, object] = {"state": "owned"}
    for name in _TRANSACTION_UNIT_NAMES:
        path = manager_path.parent / name
        content, layout = _snapshot_unit_topology_with(path, _snapshot_unit_actual)
        if _legacy_user_systemd_unit_paths(path) and (
            content is None or layout["source"] != "corrected" or layout["direct"] != "symlink"
        ):
            raise UpgradeError("installed manager unit topology is unsafe")
        units[name] = {
            "layout": layout,
            "sha256": hashlib.sha256(content).hexdigest() if content is not None else None,
            "identities": _unit_candidate_identities(path),
        }
    _write_regular(
        backup / "unit-owned.json",
        (json.dumps(units, sort_keys=True) + "\n").encode(),
    )
    _fsync_directory(backup)


def _read_unit_ownership(backup: Path, manager_path: Path) -> dict[str, object]:
    path = backup / "unit-owned.json"
    try:
        raw = _read_regular(path, "unit ownership")
    except UpgradeError as error:
        if isinstance(error.__cause__, FileNotFoundError):
            return {}
        raise
    try:
        value = json.loads(raw, object_pairs_hook=_reject_duplicate_json_keys)
    except (json.JSONDecodeError, ValueError) as error:
        raise UpgradeError("software update unit ownership is invalid") from error
    if not isinstance(value, dict) or value.get("state") not in {"pending", "owned"}:
        raise UpgradeError("software update unit ownership is invalid")
    if value["state"] == "pending" and set(value) != {"state"}:
        raise UpgradeError("software update unit ownership is invalid")
    if value["state"] == "owned" and set(value) != {"state", *_TRANSACTION_UNIT_NAMES}:
        raise UpgradeError("software update unit ownership is invalid")
    if value["state"] == "owned":
        for name in _TRANSACTION_UNIT_NAMES:
            _validate_owned_unit_entry(manager_path.parent / name, value[name])
    return value


def _unit_state(systemctl: str, verb: str, unit: str, cwd: Path) -> bool:
    try:
        result = subprocess.run(
            [systemctl, "--user", verb, unit],
            cwd=cwd,
            check=False,
            text=True,
            capture_output=True,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise UpgradeError(f"could not query timer state with systemctl {verb}") from error
    token = result.stdout.strip()
    true_states = {
        "is-enabled": {"enabled", "enabled-runtime", "linked", "linked-runtime", "alias"},
        "is-active": {"active"},
    }
    false_states = {
        "is-enabled": {
            "disabled",
            "static",
            "indirect",
            "generated",
            "transient",
            "not-found",
            "masked",
            "masked-runtime",
        },
        "is-active": {"inactive", "failed", "unknown"},
    }
    if verb not in true_states:
        raise UpgradeError("unsupported systemctl state query")
    if token in true_states[verb] and result.returncode == 0:
        return True
    if token in false_states[verb] and result.returncode != 0:
        return False
    diagnostic = result.stderr.strip() or token or f"exit {result.returncode}"
    raise UpgradeError(f"systemctl {verb} state query failed: {diagnostic}")


def _restore_timer_state(
    systemctl: str,
    *,
    enabled: bool,
    active: bool,
    unit_present: bool,
    cwd: Path,
) -> None:
    if not unit_present:
        if enabled or active:
            raise UpgradeError("absent previous timer cannot have enabled or active state")
        if _unit_state(systemctl, "is-enabled", "tangleark-software-update.timer", cwd):
            raise UpgradeError("absent previous timer remains enabled after rollback")
        if _unit_state(systemctl, "is-active", "tangleark-software-update.timer", cwd):
            raise UpgradeError("absent previous timer remains active after rollback")
        return
    for desired, positive, negative in (
        (enabled, "enable", "disable"),
        (active, "start", "stop"),
    ):
        _run(
            [
                systemctl,
                "--user",
                positive if desired else negative,
                "tangleark-software-update.timer",
            ],
            cwd=cwd,
        )
    if _unit_state(systemctl, "is-enabled", "tangleark-software-update.timer", cwd) != enabled:
        raise UpgradeError("timer enabled state was not restored")
    if _unit_state(systemctl, "is-active", "tangleark-software-update.timer", cwd) != active:
        raise UpgradeError("timer active state was not restored")


def _recover_archive_transaction(
    journal: Path,
    current: Path,
    unit_backup: Path,
    docker: str,
    uv: str,
    systemctl: str,
    *,
    expected_initial_root: Path | None,
) -> dict[str, str]:
    """Deterministically restore the recorded prior release after interruption."""
    try:
        record = json.loads(_read_regular(journal, "software update journal"))
        previous = Path(record["previous_root"])
        previous_current = record.get("previous_current")
        target = Path(record["target"])
        unit_presence = record["unit_presence"]
        timer_enabled = record["timer_enabled"]
        timer_active = record["timer_active"]
        previous_version = record["previous_version"]
        previous_commit = record["previous_commit"]
        previous_installed_at = record["previous_installed_at"]
        if previous_current is not None and not isinstance(previous_current, str):
            raise ValueError
        if (
            not isinstance(unit_presence, dict)
            or type(timer_enabled) is not bool
            or type(timer_active) is not bool
            or not isinstance(previous_version, str)
            or not isinstance(previous_commit, str)
            or not isinstance(previous_installed_at, str)
            or not _FULL_SHA.fullmatch(previous_commit)
            or previous_installed_at in {"", "Unknown"}
        ):
            raise ValueError
        _validate_recovery_paths(
            journal,
            current,
            unit_backup,
            previous,
            previous_current,
            target,
            expected_initial_root,
        )
        if previous_current is not None:
            durable = _read_release_record(journal.parent, previous_current)
            if durable is None or (
                previous_version,
                previous_commit,
                previous_installed_at,
            ) != (durable["tag"], durable["commit"], durable["installed_at"]):
                raise ValueError
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
        raise UpgradeError("software update journal is invalid; refusing activation") from error
    previous_images = (
        _retained_offline_images(journal.parent, durable)
        if previous_current is not None
        and durable is not None
        and durable["schema"] == "tangleark.authenticated-release/2"
        else ()
    )
    previous_plan = _ensure_offline_images(docker, previous_images)
    rollback_commit = _legacy_compose_rollback_commit(previous_commit)
    if previous_plan:
        _validate_offline_compose_plan(
            previous,
            previous_plan,
            authenticated_rollback_commit=rollback_commit,
        )
    _restore_unit_set(user_systemd_unit(), unit_backup, unit_presence, enforce_ownership=True)
    _restore_current(current, previous_current)
    _deploy(
        previous,
        docker,
        uv,
        systemctl,
        env_path=journal.parent / "config" / "deploy.env",
        allow_pull=False,
        offline_image_plan=previous_plan or None,
        allowed_roots={previous, target},
        authenticated_rollback_commit=rollback_commit,
    )
    if rollback_commit == _V012_COMMIT:
        _health_check_release(
            previous, "v0.1.2", previous_commit, env_path=journal.parent / "config" / "deploy.env"
        )
    _restore_timer_state(
        systemctl,
        enabled=timer_enabled,
        active=timer_active,
        unit_present=unit_presence["tangleark-software-update.timer"],
        cwd=previous,
    )
    slots = journal.parent / "releases"
    if target.exists() and (previous_current is None or target != Path(previous_current)):
        shutil.rmtree(target)
    target_artifact = journal.parent / "artifacts" / target.name
    if os.path.lexists(target_artifact):
        info = target_artifact.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise UpgradeError("interrupted target evidence path is unsafe")
        shutil.rmtree(target_artifact)
        _fsync_directory(target_artifact.parent)
    if slots.is_dir():
        for staged in slots.glob(".staged-*"):
            if staged.is_dir() and not staged.is_symlink():
                shutil.rmtree(staged)
    _fsync_directory(slots)
    _retire_archive_transaction(journal, unit_backup, journal.parent / "rollback-root.json")
    return {
        "version": previous_version,
        "commit": previous_commit,
        "installed_at": previous_installed_at,
    }


def _validate_recovery_paths(
    journal: Path,
    current: Path,
    unit_backup: Path,
    previous: Path,
    previous_current: str | None,
    target: Path,
    expected_initial_root: Path | None,
) -> None:
    root = journal.parent.resolve()
    slots = root / "releases"
    if current != root / "current" or unit_backup != root / "unit-backup":
        raise ValueError("recovery control paths are outside the software root")
    if (
        not previous.is_absolute()
        or not target.is_absolute()
        or target.parent != slots
        or not _FULL_SHA.fullmatch(target.name)
        or target.is_symlink()
    ):
        raise ValueError("journal release paths are invalid")
    anchor = json.loads(_read_regular(root / "rollback-root.json", "software rollback root anchor"))
    if not isinstance(anchor, dict) or anchor.get("previous_root") != str(previous):
        raise ValueError("journal previous root does not match its rollback anchor")
    if previous_current is not None:
        prior = Path(previous_current)
        if (
            not prior.is_absolute()
            or prior.parent != slots
            or not _FULL_SHA.fullmatch(prior.name)
            or prior != previous
        ):
            raise ValueError("journal previous slot is invalid")
    else:
        if expected_initial_root is None or previous != expected_initial_root.resolve():
            raise ValueError("journal initial installation root is invalid")


def _upgrade_tools() -> tuple[str, str, str]:
    docker, uv, systemctl = shutil.which("docker"), shutil.which("uv"), shutil.which("systemctl")
    if not docker or not uv or not systemctl:
        raise UpgradeError("uv, Docker Compose, and systemctl are required for archive upgrades")
    return docker, uv, systemctl


def recover_archive_upgrade(
    release_root: Path, initial_root: Path | None = None
) -> dict[str, str] | None:
    """Recover a journaled interrupted activation without release-network access."""
    release_input = (
        release_root if release_root.is_absolute() else Path(os.path.abspath(release_root))
    )
    if release_input.is_symlink():
        raise UpgradeError("software release root must not be a symlink")
    root = release_input.resolve()
    journal = root / "transaction.json"
    if not journal.exists():
        unit_backup = root / "unit-backup"
        rollback_anchor = root / "rollback-root.json"
        if (
            os.path.lexists(unit_backup) or os.path.lexists(rollback_anchor)
        ) and not _retire_archive_transaction(journal, unit_backup, rollback_anchor):
            raise UpgradeError("software update retirement cleanup is still pending")
        return None
    docker, uv, systemctl = _upgrade_tools()
    return _recover_archive_transaction(
        journal,
        root / "current",
        root / "unit-backup",
        docker,
        uv,
        systemctl,
        expected_initial_root=initial_root,
    )


def _read_release_record(root: Path, current_target: str | None) -> dict[str, str] | None:
    if current_target is None:
        return None
    target = Path(current_target)
    slots = root / "releases"
    if not target.is_absolute() or target.parent != slots or not _FULL_SHA.fullmatch(target.name):
        return None
    record_path = root / "artifacts" / target.name / "release.json"
    archive_path = record_path.parent / "release.tar.gz"
    bundle_path = record_path.parent / "signed-tag.bundle"
    try:
        value = json.loads(_read_regular(record_path, "authenticated release record"))
        if (
            archive_path.is_symlink()
            or bundle_path.is_symlink()
            or not archive_path.is_file()
            or not bundle_path.is_file()
        ):
            raise OSError("authenticated evidence path is unsafe")
        archive_digest = _file_sha256(archive_path)
    except (OSError, UpgradeError, json.JSONDecodeError):
        return None
    if not isinstance(value, dict):
        return None
    schema = value.get("schema")
    fields = {"schema", "tag", "commit", "archive_sha256", "installed_at"}
    if schema == "tangleark.authenticated-release/2":
        fields.add("offline_manifest_sha256")
    if (
        set(value) != fields
        or schema not in {"tangleark.authenticated-release/1", "tangleark.authenticated-release/2"}
        or value.get("commit") != target.name
        or not _RELEASE_TAG.fullmatch(str(value.get("tag", "")))
        or not re.fullmatch(r"[0-9a-f]{64}", str(value.get("archive_sha256", "")))
        or not isinstance(value.get("installed_at"), str)
        or not value["installed_at"]
        or value.get("archive_sha256") != archive_digest
        or (
            schema == "tangleark.authenticated-release/2"
            and not re.fullmatch(r"[0-9a-f]{64}", str(value.get("offline_manifest_sha256", "")))
        )
    ):
        return None
    record = {key: str(value[key]) for key in value}
    if schema == "tangleark.authenticated-release/2":
        try:
            _retained_offline_images(root, record)
        except UpgradeError:
            return None
    return record


def _store_release_evidence(
    root: Path,
    tag: str,
    commit: str,
    archive: Path,
    evidence_bundle: Path | None,
    installed_at: str,
    *,
    offline_manifest: bytes | None = None,
    offline_image_archives: tuple[Path, ...] = (),
) -> None:
    if evidence_bundle is None or not evidence_bundle.is_file():
        raise UpgradeError("authenticated release tag evidence was not retained")
    artifacts = root / "artifacts"
    artifacts.mkdir(parents=True, exist_ok=True, mode=0o700)
    _fsync_directory(root)
    artifact = artifacts / commit
    if os.path.lexists(artifact):
        raise UpgradeError("authenticated release evidence already exists")
    _clean_artifact_stages(artifacts, commit)
    staging = Path(tempfile.mkdtemp(prefix=f".staged-{commit}-", dir=artifacts))
    os.chmod(staging, 0o700)
    _fsync_directory(artifacts)
    renamed = False
    published = False
    try:
        archive_digest, _archive_size = _durable_copy_regular(archive, staging / "release.tar.gz")
        _durable_copy_regular(evidence_bundle, staging / "signed-tag.bundle")
        record: dict[str, str] = {
            "schema": "tangleark.authenticated-release/1",
            "tag": tag,
            "commit": commit,
            "archive_sha256": archive_digest,
            "installed_at": installed_at,
        }
        if offline_manifest is not None:
            retained = staging / "offline"
            retained.mkdir(mode=0o700)
            manifest_path = retained / "offline-bundle.manifest.json"
            _write_regular(manifest_path, offline_manifest)
            entries = _offline_manifest_images(offline_manifest, tag=tag)
            supplied = {path.name: path for path in offline_image_archives}
            expected = {entry.path.name for entry in entries}
            if set(supplied) != expected or len(supplied) != len(offline_image_archives):
                raise UpgradeError("offline OCI evidence set changed before retention")
            images = retained / "images"
            images.mkdir(mode=0o700)
            for entry in entries:
                copied_digest, copied_size = _durable_copy_regular(
                    supplied[entry.path.name],
                    images / entry.path.name,
                    expected_size=entry.size,
                    expected_sha256=entry.sha256,
                )
                if copied_size != entry.size or copied_digest != entry.sha256:
                    raise UpgradeError("offline OCI evidence changed before retention")
            _fsync_directory(images)
            _fsync_directory(retained)
            record = {
                **record,
                "schema": "tangleark.authenticated-release/2",
                "offline_manifest_sha256": hashlib.sha256(offline_manifest).hexdigest(),
            }
        elif offline_image_archives:
            raise UpgradeError("offline OCI archives require an authenticated manifest")
        # The record is the commit marker and must be persisted only after all
        # evidence bytes and nested directory entries are durable.
        _write_regular(
            staging / "release.json",
            (json.dumps(record, sort_keys=True) + "\n").encode(),
        )
        _fsync_directory(staging)
        os.rename(staging, artifact)
        renamed = True
        _fsync_directory(artifacts)
        published = True
    finally:
        if not published:
            if renamed:
                _remove_published_artifact(artifact, artifacts, commit)
            else:
                _remove_artifact_stage(staging, artifacts, commit)
            _fsync_directory(artifacts)


def _durable_copy_regular(
    source: Path,
    destination: Path,
    *,
    expected_size: int | None = None,
    expected_sha256: str | None = None,
) -> tuple[str, int]:
    """Boundedly copy and fsync a nofollow regular evidence file."""
    source_descriptor: int | None = None
    destination_descriptor: int | None = None
    try:
        source_descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        source_info = os.fstat(source_descriptor)
        limit = source_info.st_size if expected_size is None else expected_size
        if not stat.S_ISREG(source_info.st_mode) or limit < 1 or source_info.st_size != limit:
            raise UpgradeError("authenticated release evidence source changed")
        destination_descriptor = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        os.fchmod(destination_descriptor, 0o600)
        digest = hashlib.sha256()
        copied = 0
        while chunk := os.read(source_descriptor, min(1024 * 1024, limit + 1 - copied)):
            copied += len(chunk)
            if copied > limit:
                raise UpgradeError("authenticated release evidence source changed")
            digest.update(chunk)
            view = memoryview(chunk)
            written = 0
            while written < len(view):
                count = os.write(destination_descriptor, view[written:])
                if count <= 0:
                    raise OSError("durable evidence write did not complete")
                written += count
        value = digest.hexdigest()
        if copied != limit or (expected_sha256 is not None and value != expected_sha256):
            raise UpgradeError("authenticated release evidence source changed")
        os.fsync(destination_descriptor)
        return value, copied
    except OSError as error:
        raise UpgradeError("authenticated release evidence could not be copied safely") from error
    finally:
        if source_descriptor is not None:
            os.close(source_descriptor)
        if destination_descriptor is not None:
            os.close(destination_descriptor)


def _clean_artifact_stages(artifacts: Path, commit: str) -> None:
    prefix = f".staged-{commit}-"
    changed = False
    for candidate in artifacts.iterdir():
        if candidate.name.startswith(prefix):
            _remove_artifact_stage(candidate, artifacts, commit)
            changed = True
    if changed:
        _fsync_directory(artifacts)


def _remove_artifact_stage(stage: Path, artifacts: Path, commit: str) -> None:
    if stage.parent != artifacts or not stage.name.startswith(f".staged-{commit}-"):
        raise UpgradeError("refusing unsafe authenticated evidence staging cleanup")
    try:
        info = stage.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
        shutil.rmtree(stage)
    else:
        stage.unlink()


def _remove_published_artifact(artifact: Path, artifacts: Path, commit: str) -> None:
    """Remove only the exact final evidence entry without following a replacement symlink."""
    if artifact.parent != artifacts or artifact.name != commit or not _FULL_SHA.fullmatch(commit):
        raise UpgradeError("refusing unsafe authenticated evidence cleanup")
    try:
        info = artifact.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode):
        shutil.rmtree(artifact)
    else:
        artifact.unlink()


def _offline_manifest_images(
    manifest_bytes: bytes, root: Path | None = None, *, tag: str | None = None
) -> tuple[_RetainedImage, ...]:
    try:
        manifest = json.loads(manifest_bytes)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise UpgradeError("retained offline manifest is invalid") from error
    if (
        not isinstance(manifest, dict)
        or set(manifest) != {"schema", "tag", "architecture", "files"}
        or manifest.get("schema") != "tangleark.offline-update-bundle/2"
        or not _RELEASE_TAG.fullmatch(str(manifest.get("tag", "")))
        or (tag is not None and manifest.get("tag") != tag)
        or manifest.get("architecture") != "amd64"
        or not isinstance(manifest.get("files"), list)
    ):
        raise UpgradeError("retained offline manifest is invalid")
    images: list[_RetainedImage] = []
    services: set[str] = set()
    names: set[str] = set()
    for value in manifest["files"]:
        if not isinstance(value, dict) or value.get("role") != "image":
            continue
        path = value.get("path")
        service = value.get("service")
        identity = value.get("identity")
        image_id = value.get("image_id")
        digest = value.get("sha256")
        size = value.get("size")
        if (
            set(value) != {"path", "role", "service", "identity", "image_id", "sha256", "size"}
            or value.get("role") != "image"
            or not isinstance(path, str)
            or not re.fullmatch(r"images/[A-Za-z0-9._+-]+\.tar", path)
            or not isinstance(service, str)
            or not _SERVICE_NAME.fullmatch(service)
            or not isinstance(identity, str)
            or not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", identity)
            or not isinstance(image_id, str)
            or not _IMAGE_ID.fullmatch(image_id)
            or not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not isinstance(size, int)
            or size < 1
            or service in services
            or path in names
        ):
            raise UpgradeError("retained offline image metadata is invalid")
        services.add(service)
        names.add(path)
        images.append(
            _RetainedImage(
                service,
                identity,
                image_id,
                (root / path if root is not None else Path(path)),
                digest,
                size,
            )
        )
    if not images:
        raise UpgradeError("retained offline manifest has no OCI images")
    return tuple(sorted(images, key=lambda image: image.service))


def _retained_offline_images(root: Path, record: dict[str, str]) -> tuple[_RetainedImage, ...]:
    artifact = root / "artifacts" / record["commit"] / "offline"
    manifest_path = artifact / "offline-bundle.manifest.json"
    manifest_bytes = _read_regular(manifest_path, "retained offline manifest")
    if hashlib.sha256(manifest_bytes).hexdigest() != record.get("offline_manifest_sha256"):
        raise UpgradeError("retained offline manifest authentication changed")
    images = _offline_manifest_images(manifest_bytes, artifact, tag=record["tag"])
    expected = {
        "offline-bundle.manifest.json",
        *(image.path.relative_to(artifact).as_posix() for image in images),
    }
    actual: set[str] = set()
    for path in artifact.rglob("*"):
        if path.is_symlink():
            raise UpgradeError("retained offline OCI evidence path is unsafe")
        if path.is_file():
            actual.add(path.relative_to(artifact).as_posix())
        elif not path.is_dir():
            raise UpgradeError("retained offline OCI evidence path is unsafe")
    if actual != expected:
        raise UpgradeError("retained offline OCI evidence is incomplete or contains extras")
    for image in images:
        if (
            image.path.is_symlink()
            or not image.path.is_file()
            or image.path.stat().st_size != image.size
            or _file_sha256(image.path) != image.sha256
        ):
            raise UpgradeError("retained offline OCI evidence changed")
    slot_images = _signed_compose_images(root / "releases" / record["commit"])
    if {image.service: image.identity for image in images} != slot_images:
        raise UpgradeError("retained offline OCI mapping changed from the signed release")
    return images


def _signed_compose_images(slot: Path) -> dict[str, str]:
    """Read the immutable release's exact service-to-digest image mapping."""
    try:
        compose = yaml.safe_load(
            _read_regular(slot / "deploy" / "compose.yaml", "deploy/compose.yaml")
        )
        services = compose["services"]
    except (KeyError, TypeError, yaml.YAMLError) as error:
        raise UpgradeError("signed release Compose image mapping is invalid") from error
    if not isinstance(compose, dict) or not isinstance(services, dict):
        raise UpgradeError("signed release Compose image mapping is invalid")
    images: dict[str, str] = {}
    for service, definition in services.items():
        if not isinstance(service, str) or not _SERVICE_NAME.fullmatch(service):
            raise UpgradeError("signed release Compose service name is invalid")
        if not isinstance(definition, dict):
            raise UpgradeError("signed release Compose service is invalid")
        identity = definition.get("image")
        if identity is None:
            continue
        if not isinstance(identity, str) or not re.fullmatch(
            r"[^\s@]+@sha256:[0-9a-f]{64}", identity
        ):
            raise UpgradeError("signed release Compose image identity is invalid")
        images[service] = identity
    if not images:
        raise UpgradeError("signed release Compose has no digest-pinned images")
    return images


def rollback_archive_release(
    release_root: Path,
    trust_key: Path,
    trusted_fingerprints: set[str],
) -> tuple[str, str, str]:
    """Authenticate and activate the durable last-known-good release."""
    root = release_root.resolve()
    record = json.loads(_read_regular(root / "last-known-good.json", "last-known-good release"))
    if not isinstance(record, dict):
        raise UpgradeError("last-known-good release record is invalid")
    schema = record.get("schema")
    fields = {"schema", "tag", "commit", "archive_sha256", "installed_at"}
    if schema == "tangleark.authenticated-release/2":
        fields.add("offline_manifest_sha256")
    if set(record) != fields:
        raise UpgradeError("last-known-good release record is invalid")
    tag, commit, installed_at = (
        record.get("tag"),
        record.get("commit"),
        record.get("installed_at"),
    )
    if (
        schema not in {"tangleark.authenticated-release/1", "tangleark.authenticated-release/2"}
        or not isinstance(tag, str)
        or not isinstance(commit, str)
        or not isinstance(installed_at, str)
        or not installed_at
    ):
        raise UpgradeError("last-known-good release identity is invalid")
    target = root / "releases" / commit
    artifact = root / "artifacts" / commit
    archive = artifact / "release.tar.gz"
    bundle = artifact / "signed-tag.bundle"
    if (
        not _RELEASE_TAG.fullmatch(tag)
        or not _FULL_SHA.fullmatch(commit)
        or target.is_symlink()
        or not target.is_dir()
        or record.get("archive_sha256") != _file_sha256(archive)
    ):
        raise UpgradeError("last-known-good release is not confined or intact")
    authenticated, _fingerprint = authenticate_release_archive(
        tag,
        archive,
        trust_key,
        trusted_fingerprints,
        source=str(bundle),
        offline_manifest_sha256=(
            str(record["offline_manifest_sha256"])
            if schema == "tangleark.authenticated-release/2"
            else None
        ),
    )
    if authenticated != commit:
        raise UpgradeError("last-known-good release authentication changed")
    current = root / "current"
    old_target = os.readlink(current) if current.is_symlink() else None
    old_record = _read_release_record(root, old_target)
    if old_record is None:
        raise UpgradeError("current release is not a confined authenticated release")
    config_path = root / "config" / "deploy.env"
    docker, uv, systemctl = _upgrade_tools()
    unit_path = user_systemd_unit()
    unit_backup = root / "rollback-unit-backup"
    if unit_backup.exists():
        shutil.rmtree(unit_backup)
    unit_presence = _snapshot_unit_set(unit_path, unit_backup)
    target_images = (
        _retained_offline_images(root, {key: str(value) for key, value in record.items()})
        if schema == "tangleark.authenticated-release/2"
        else ()
    )
    target_plan = _ensure_offline_images(docker, target_images)
    old_images = (
        _retained_offline_images(root, old_record)
        if old_record["schema"] == "tangleark.authenticated-release/2"
        else ()
    )
    old_plan = _ensure_offline_images(docker, old_images)
    target_rollback_commit = _legacy_compose_rollback_commit(commit)
    old_rollback_commit = _legacy_compose_rollback_commit(old_record["commit"])
    if target_plan:
        _validate_offline_compose_plan(
            target,
            target_plan,
            authenticated_rollback_commit=target_rollback_commit,
        )
    if old_plan:
        _validate_offline_compose_plan(
            Path(old_target),
            old_plan,
            authenticated_rollback_commit=old_rollback_commit,
        )
    try:
        _replace_symlink(current, target)
        _install_archive_unit(
            target, commit, tag, config_path=config_path, installed_at=installed_at
        )
        _record_unit_set_ownership(unit_path, unit_backup)
        _deploy(
            target,
            docker,
            uv,
            systemctl,
            env_path=config_path,
            allow_pull=False,
            offline_image_plan=target_plan or None,
            allowed_roots={target, Path(old_target)},
            authenticated_rollback_commit=target_rollback_commit,
        )
        _health_check_release(target, tag, commit, env_path=config_path)
    except (OSError, SetupError, UpgradeError) as error:
        # The old image plan was verified before changing the durable selection.
        _restore_current(current, old_target)
        _restore_unit_set(unit_path, unit_backup, unit_presence, enforce_ownership=True)
        _deploy(
            Path(old_target),
            docker,
            uv,
            systemctl,
            env_path=config_path,
            allow_pull=False,
            offline_image_plan=old_plan or None,
            allowed_roots={Path(old_target), target},
            authenticated_rollback_commit=old_rollback_commit,
        )
        shutil.rmtree(unit_backup, ignore_errors=True)
        raise UpgradeError(f"authenticated rollback failed: {error}") from error
    shutil.rmtree(unit_backup, ignore_errors=True)
    _write_regular(
        root / "last-known-good.json",
        (json.dumps(old_record, sort_keys=True) + "\n").encode(),
    )
    return tag, commit, installed_at


def _v012_manager_status(env: dict[str, str]) -> dict:
    """Use the signed v0.1.2 manager's fixed loopback listener without proxies or redirects."""
    token = env.get("TANGLEARK_MANAGER_TOKEN", "")
    if len(token) < 32 or not token.isascii() or not token.isprintable():
        raise UpgradeError("v0.1.2 manager credential is unavailable for health checking")
    origin = env.get("TANGLEARK_MANAGER_ORIGIN", "http://127.0.0.1:8081")
    authority = urlsplit(origin).netloc
    if not authority or "@" in authority or not authority.isascii() or not authority.isprintable():
        raise UpgradeError("invalid v0.1.2 manager authority")
    with contextlib.closing(HTTPConnection("127.0.0.1", 8081, timeout=2)) as connection:
        connection.request(
            "GET", "/api/status", headers={"Host": authority, "Authorization": f"Bearer {token}"}
        )
        response = connection.getresponse()
        if response.status != 200:
            raise UpgradeError("v0.1.2 manager status unavailable")
        return json.loads(response.read(256 * 1024))


def _health_check_release(
    root: Path, tag: str, commit: str, *, env_path: Path | None = None
) -> None:
    """Require exact manager identity and unchanged local Wikipedia search health."""
    env = _read_env(env_path or root / "deploy" / ".env")
    try:
        archive_port = int(env.get("TANGLEARK_PORT", "8080"))
    except ValueError as error:
        raise UpgradeError("deploy/.env contains an invalid TANGLEARK_PORT") from error
    archive_host = env.get("TANGLEARK_HOSTNAME", "localhost")
    if not _HOSTNAME.fullmatch(archive_host):
        raise UpgradeError("deploy/.env contains an invalid TANGLEARK_HOSTNAME")
    if commit == _V012_COMMIT:
        if tag != "v0.1.2":
            raise UpgradeError("v0.1.2 rollback identity mismatch")
    else:
        manager_origin = env.get(
            "TANGLEARK_MANAGER_ORIGIN", f"http://{archive_host}:{archive_port}"
        )
        manager_url = env.get(
            "TANGLEARK_BROWSER_MANAGER_URL", f"http://{archive_host}:{archive_port}/settings/"
        )
        try:
            validated_manager_url, _route_prefix = validate_browser_manager_route(
                manager_url, manager_origin
            )
        except ManagerError as error:
            raise UpgradeError(f"deploy/.env contains an invalid manager route: {error}") from error
        manager_status_url = f"{validated_manager_url.rstrip('/')}/api/status"
    last_error = "manager did not become healthy"
    for _attempt in range(30):
        try:
            if commit == _V012_COMMIT:
                status = _v012_manager_status(env)
            else:
                request = Request(manager_status_url)
                with urlopen(request, timeout=2) as response:
                    status = json.loads(response.read(256 * 1024))
            release = status.get("release") if isinstance(status, dict) else None
            if not isinstance(release, dict):
                raise UpgradeError("manager health identity missing")
            if release.get("version") != tag or release.get("commit") != commit:
                raise UpgradeError("manager health identity does not match the activated release")
            archive_request = Request(
                f"http://127.0.0.1:{archive_port}/search?pattern=Wikipedia",
                headers={"Host": archive_host},
            )
            with urlopen(archive_request, timeout=2) as response:
                body = response.read(1024 * 1024)
                if response.status != 200 or b"wikipedia" not in body.lower():
                    raise UpgradeError("local Wikipedia browser/search health check failed")
            return
        except (OSError, ValueError, HTTPException, UpgradeError) as error:
            last_error = str(error)
            time.sleep(1)
    raise UpgradeError(f"activated release failed health checks: {last_error}")


def _install_archive_unit(
    root: Path,
    commit: str,
    tag: str | None = None,
    *,
    config_path: Path | None = None,
    installed_at: str | None = None,
) -> None:
    env = _read_env(config_path or root / "deploy" / ".env")
    try:
        port = int(env.get("TANGLEARK_PORT", "8080"))
    except ValueError as error:
        raise UpgradeError("deploy/.env contains an invalid TANGLEARK_PORT") from error
    plan = SetupPlan(
        project_root=root,
        archive_root=_env_path(root, env, "TANGLEARK_ARCHIVE_PATH", root / "archive"),
        staging_root=_env_path(root, env, "TANGLEARK_STAGING_PATH", root / "staging"),
        status_root=_env_path(root, env, "TANGLEARK_STATUS_PATH", root / "deploy" / "status"),
        bind_address="127.0.0.1",
        port=port,
        architecture="x86_64",
        free_bytes=0,
        docker="docker",
        systemctl="systemctl",
    )
    installer = _target_installer(root)
    python = root / ".venv" / "bin" / "python"
    try:
        installer(
            plan,
            release_commit=commit,
            release_tag=tag,
            python_executable=python,
            config_path=config_path,
            release_installed_at=installed_at,
        )
        manager_unit = user_systemd_unit()
        _link_user_units(manager_unit, "systemctl", root, _run)
    except (SetupError, TypeError) as error:
        raise UpgradeError(f"target manager unit could not be installed: {error}") from error


def _safe_extract(archive: Path, destination: Path) -> None:
    try:
        with tarfile.open(archive, "r:gz") as bundle:
            members = bundle.getmembers()
            if len(members) > 20_000:
                raise UpgradeError("release archive contains too many entries")
            total_size = 0
            seen: set[tuple[str, ...]] = set()
            for member in members:
                path = Path(member.name)
                total_size += member.size
                if (
                    path.is_absolute()
                    or ".." in path.parts
                    or not path.parts
                    or len(member.name) > 1024
                    or path.parts in seen
                    or member.issym()
                    or member.islnk()
                    or member.isdev()
                    or not (member.isfile() or member.isdir())
                    or member.mode & 0o7000
                ):
                    raise UpgradeError("release archive contains an unsafe entry")
                seen.add(path.parts)
            if total_size > 256 * 1024 * 1024:
                raise UpgradeError("release archive expands beyond the safe size limit")
            bundle.extractall(destination, members=members, filter="data")
    except (tarfile.TarError, OSError) as error:
        raise UpgradeError(f"release archive cannot be safely extracted: {error}") from error


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def upgrade(
    project_root: Path,
    target_tag: str,
    *,
    backup_root: Path | None = None,
    execute: bool = False,
    expected_commit: str | None = None,
    trusted_fingerprints: set[str] | None = None,
    previous_tag: str | None = None,
    previous_commit: str | None = None,
    reader: Callable[[Path, str], object] | None = None,
) -> UpgradeResult:
    """Authenticate a target and its rollback release before changing the checkout."""
    root = project_root.resolve()
    if not _RELEASE_TAG.fullmatch(target_tag):
        raise UpgradeError("target must be a version tag such as v0.1.0")
    trusted = {fingerprint for fingerprint in (trusted_fingerprints or set()) if fingerprint}
    if not expected_commit or not _FULL_SHA.fullmatch(expected_commit):
        raise UpgradeError("expected commit must be a full 40-character SHA")
    if not trusted:
        raise UpgradeError("authenticated upgrade requires a trusted signer fingerprint")
    if (
        not previous_tag
        or not _RELEASE_TAG.fullmatch(previous_tag)
        or not previous_commit
        or not _FULL_SHA.fullmatch(previous_commit)
    ):
        raise UpgradeError("rollback requires an authenticated previous release")

    git = shutil.which("git")
    docker = shutil.which("docker")
    uv = shutil.which("uv")
    systemctl = shutil.which("systemctl")
    if not git or not docker or not uv or not systemctl:
        raise UpgradeError("git, uv, Docker Compose, and systemctl are required for upgrades")
    _validate_checkout(root, git)
    _check_clean(root, git)
    transition = _authenticate_transition(
        root,
        git,
        target_tag,
        expected_commit,
        trusted,
        previous_tag,
        previous_commit,
        reader,
    )

    backup_base = (backup_root or root.parent / ".tangleark-upgrade-backups").resolve()
    backup_base.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(backup_base, 0o700)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    backup = Path(
        tempfile.mkdtemp(prefix=f"{stamp}-{transition.previous_commit[:12]}-", dir=backup_base)
    )
    os.chmod(backup, 0o700)
    env_path = root / "deploy" / ".env"
    env_bytes = _read_regular(env_path, "deploy/.env")
    _write_regular(backup / "deploy.env", env_bytes)
    atomic_write(
        backup / "receipt.json",
        (
            json.dumps(
                {
                    "created_at": datetime.now(UTC).isoformat(),
                    "previous_commit": transition.previous_commit,
                    "previous_fingerprint": transition.previous_fingerprint,
                    "previous_tag": transition.previous_tag,
                    "target_commit": transition.target_commit,
                    "target_fingerprint": transition.target_fingerprint,
                    "target_tag": target_tag,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n"
        ).encode(),
        mode=0o600,
    )
    if not execute:
        return UpgradeResult(
            transition.previous_commit, transition.target_commit, target_tag, backup
        )

    unit_path = user_systemd_unit()
    unit_presence = _snapshot_unit_set(unit_path, backup / "units")
    try:
        _run([git, "switch", "--detach", transition.target_commit], cwd=root)
        _write_regular(env_path, env_bytes)
        _install_target_unit(root, git, transition.target_commit)
        _record_unit_set_ownership(unit_path, backup / "units")
        _deploy(root, docker, uv, systemctl)
    except (UpgradeError, SetupError, OSError) as error:
        try:
            if not unit_presence["tangleark-manager.service"]:
                _deactivate_target_unit(unit_path, systemctl, root)
            _run([git, "switch", "--detach", transition.previous_commit], cwd=root)
            _write_regular(env_path, env_bytes)
            _restore_unit_set(
                unit_path,
                backup / "units",
                unit_presence,
                enforce_ownership=True,
            )
            if not unit_presence["tangleark-manager.service"]:
                _run([systemctl, "--user", "daemon-reload"], cwd=root)
            _deploy(
                root,
                docker,
                uv,
                systemctl,
                authenticated_rollback_commit=_legacy_compose_rollback_commit(
                    transition.previous_commit
                ),
            )
        except (UpgradeError, SetupError, OSError) as rollback_error:
            raise UpgradeError(
                f"upgrade failed ({error}); rollback also failed ({rollback_error})"
            ) from rollback_error
        raise UpgradeError(f"upgrade failed and previous release was restored: {error}") from error
    return UpgradeResult(transition.previous_commit, transition.target_commit, target_tag, backup)


def _authenticate_transition(
    root: Path,
    git: str,
    target_tag: str,
    expected_commit: str,
    trusted: set[str],
    previous_tag: str,
    previous_commit: str,
    reader: Callable[[Path, str], object] | None,
) -> _Transition:
    head = _git_text(git, root, ["rev-parse", "--verify", "HEAD"])
    if head != previous_commit:
        raise UpgradeError("current HEAD is not the authenticated rollback commit")
    previous_fingerprint = _require_authenticated(
        git, root, previous_tag, previous_commit, trusted, reader
    )
    if _version_key(target_tag) < _version_key(previous_tag):
        raise UpgradeError(f"downgrade from {previous_tag} to {target_tag} is refused")
    target_fingerprint = _import_target(root, git, target_tag, expected_commit, trusted, reader)
    return _Transition(
        previous_commit,
        previous_tag,
        previous_fingerprint,
        expected_commit,
        target_fingerprint,
    )


def _import_target(
    root: Path,
    git: str,
    tag: str,
    expected_commit: str,
    trusted: set[str],
    reader: Callable[[Path, str], object] | None,
) -> str:
    """Fetch in an isolated repository, verify, then import one pinned tag object."""
    with tempfile.TemporaryDirectory(prefix="tangleark-fetch-") as temporary:
        temporary_root = Path(temporary)
        bare = temporary_root / "repo.git"
        _git_check(git, temporary_root, ["init", "--bare", str(bare)])
        _git_check(
            git,
            bare,
            [
                "fetch",
                "--no-tags",
                _CANONICAL_FETCH_URL,
                f"refs/tags/{tag}:refs/tags/{tag}",
            ],
        )
        evidence = _signature_evidence(git, bare, tag, reader)
        fingerprint = _validate_evidence(evidence, expected_commit, trusted)
        tag_object = str(getattr(evidence, "tag_object", ""))
        if not _FULL_SHA.fullmatch(tag_object):
            tag_object = _git_text(git, bare, ["rev-parse", "--verify", f"refs/tags/{tag}^{{tag}}"])
        local = _git_optional(git, root, ["rev-parse", "--verify", f"refs/tags/{tag}"])
        if local is not None and local != tag_object:
            raise UpgradeError("local tag conflicts with origin; refusing to replace it")

        private_ref = "refs/tangleark-authenticated/release"
        created = _git_raw(
            git,
            bare,
            ["update-ref", "--stdin", "--no-deref"],
            input_text=f"create {private_ref} {tag_object}\n",
        )
        if created.returncode != 0:
            raise UpgradeError("could not pin the authenticated tag object")
        bundle = temporary_root / "release.bundle"
        _git_check(git, bare, ["bundle", "create", str(bundle), private_ref])
        imported = _bundle_object(
            _git_text(git, root, ["bundle", "unbundle", str(bundle)]), private_ref
        )
        if imported != tag_object:
            raise UpgradeError("imported tag object does not match the authenticated tag")
        if _git_text(git, root, ["cat-file", "-t", expected_commit]) != "commit":
            raise UpgradeError("authenticated commit was not imported")
        if local is None:
            installed = _git_raw(
                git,
                root,
                ["update-ref", "--stdin", "--no-deref"],
                input_text=f"create refs/tags/{tag} {tag_object}\n",
            )
            if installed.returncode != 0:
                raise UpgradeError("local tag conflicts with origin; refusing to replace it")
        return fingerprint


def _signature_evidence(
    git: str,
    repo: Path,
    tag: str,
    reader: Callable[[Path, str], object] | None,
) -> object:
    return _read_signature(git, repo, tag) if reader is None else reader(repo, tag)


def _require_authenticated(
    git: str,
    repo: Path,
    tag: str,
    expected_commit: str,
    trusted: set[str],
    reader: Callable[[Path, str], object] | None,
) -> str:
    return _validate_evidence(_signature_evidence(git, repo, tag, reader), expected_commit, trusted)


def _validate_evidence(evidence: object, expected_commit: str, trusted: set[str]) -> str:
    if not bool(getattr(evidence, "annotated", False)):
        raise UpgradeError("tag is lightweight or missing; refusing unsigned release")
    if getattr(evidence, "peeled_commit", "") != expected_commit:
        raise UpgradeError("tag commit does not equal the expected full SHA")
    fingerprint = getattr(evidence, "fingerprint", None)
    if not bool(getattr(evidence, "verified", False)) or not fingerprint:
        raise UpgradeError("tag signature did not verify")
    if fingerprint not in trusted:
        raise UpgradeError("signer fingerprint is not trusted")
    return str(fingerprint)


def _read_signature(
    git: str, repo: Path, tag: str, *, gnupg_home: Path | None = None
) -> SignatureEvidence:
    """Pin a tag object, then peel and verify only that object ID."""
    ref = f"refs/tags/{tag}"
    pinned = _git_raw(
        git, repo, ["rev-parse", "--verify", f"{ref}^{{tag}}"], gpg=True, gnupg_home=gnupg_home
    )
    tag_object = pinned.stdout.strip()
    if pinned.returncode != 0 or not _FULL_SHA.fullmatch(tag_object):
        resolved = _git_raw(
            git, repo, ["rev-parse", "--verify", ref], gpg=True, gnupg_home=gnupg_home
        )
        resolved_id = resolved.stdout.strip()
        if resolved.returncode != 0 or not _FULL_SHA.fullmatch(resolved_id):
            return SignatureEvidence(False, False, None, "")
        kind = _git_raw(git, repo, ["cat-file", "-t", resolved_id], gpg=True, gnupg_home=gnupg_home)
        peeled = resolved_id if kind.returncode == 0 and kind.stdout.strip() == "commit" else ""
        return SignatureEvidence(False, False, None, peeled)

    kind = _git_raw(git, repo, ["cat-file", "-t", tag_object], gpg=True, gnupg_home=gnupg_home)
    peeled_result = _git_raw(
        git,
        repo,
        ["rev-parse", "--verify", f"{tag_object}^{{commit}}"],
        gpg=True,
        gnupg_home=gnupg_home,
    )
    peeled = peeled_result.stdout.strip()
    if (
        kind.returncode != 0
        or kind.stdout.strip() != "tag"
        or peeled_result.returncode != 0
        or not _FULL_SHA.fullmatch(peeled)
    ):
        return SignatureEvidence(False, False, None, "", tag_object)
    verified = _git_raw(
        git, repo, ["verify-tag", "--raw", tag_object], gpg=True, gnupg_home=gnupg_home
    )
    fingerprint = _validsig_fingerprint(f"{verified.stdout}\n{verified.stderr}")
    return SignatureEvidence(
        True,
        verified.returncode == 0 and fingerprint is not None,
        fingerprint,
        peeled,
        tag_object,
    )


def _validsig_fingerprint(status: str) -> str | None:
    for line in status.splitlines():
        parts = line.split()
        if "VALIDSIG" in parts:
            index = parts.index("VALIDSIG")
            if index + 1 < len(parts):
                return parts[index + 1]
    return None


def _version_key(tag: str) -> tuple[int, int, int, int, int]:
    match = _VERSION.fullmatch(tag)
    if match is None:
        raise UpgradeError("target must be a version tag such as v0.1.0")
    major, minor, patch, rc = match.groups()
    suffix = (1, 0) if rc is None else (0, int(rc))
    return (int(major), int(minor), int(patch), *suffix)


def _install_target_unit(root: Path, git: str, commit: str) -> None:
    if _git_text(git, root, ["rev-parse", "--verify", "HEAD"]) != commit:
        raise UpgradeError("checked out commit does not match the authenticated target")
    installer = _target_installer(root)
    env = _read_env(root / "deploy" / ".env")
    try:
        port = int(env.get("TANGLEARK_PORT", "8080"))
    except ValueError as error:
        raise UpgradeError("deploy/.env contains an invalid TANGLEARK_PORT") from error
    plan = SetupPlan(
        project_root=root,
        archive_root=_env_path(root, env, "TANGLEARK_ARCHIVE_PATH", root / "archive"),
        staging_root=_env_path(root, env, "TANGLEARK_STAGING_PATH", root / "staging"),
        status_root=_env_path(root, env, "TANGLEARK_STATUS_PATH", root / "deploy" / "status"),
        bind_address="127.0.0.1",
        port=port,
        architecture="x86_64",
        free_bytes=0,
        docker="docker",
        systemctl="systemctl",
    )
    try:
        manager_unit = installer(plan, release_commit=commit)
        if isinstance(manager_unit, Path):
            _link_user_units(manager_unit, "systemctl", root, _run)
    except SetupError as error:
        raise UpgradeError(str(error)) from error


def _target_installer(root: Path) -> Callable[..., Path]:
    path = root / "src" / "tangleark" / "setup.py"
    if not path.is_file() or path.is_symlink():
        return install_manager_service
    name = f"tangleark_target_setup_{secrets.token_hex(8)}"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise UpgradeError("target release is missing its setup installer")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except Exception as error:
        raise UpgradeError("target release setup installer could not be loaded") from error
    finally:
        sys.modules.pop(name, None)
    installer = getattr(module, "install_manager_service", None)
    if not callable(installer):
        raise UpgradeError("target release does not provide a manager unit installer")
    return installer


def _inspect_local_image(docker: str, image_id: str) -> bool:
    try:
        result = subprocess.run(
            [docker, "image", "inspect", "--format", "{{.Id}} {{.Architecture}}", image_id],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise UpgradeError("could not inspect an offline OCI image") from error
    if result.returncode != 0:
        return False
    if result.stdout.strip() != f"{image_id} amd64":
        raise UpgradeError("offline OCI image ID or architecture changed")
    return True


def _ensure_offline_images(docker: str, images: tuple[_RetainedImage, ...]) -> dict[str, str]:
    plan: dict[str, str] = {}
    for image in images:
        if not _inspect_local_image(docker, image.image_id):
            _run([docker, "load", "--input", str(image.path.resolve())], cwd=image.path.parent)
            if not _inspect_local_image(docker, image.image_id):
                raise UpgradeError("retained OCI archive did not restore its signed image ID")
        plan[image.service] = image.image_id
    return plan


def _legacy_compose_rollback_commit(commit: str) -> str | None:
    return commit if commit in _ROLLBACK_COMPOSE_SHA256 else None


def _validate_offline_compose_plan(
    root: Path,
    plan: dict[str, str] | None,
    *,
    authenticated_rollback_commit: str | None = None,
) -> None:
    if plan is None:
        return
    if (
        not plan
        or any(not _SERVICE_NAME.fullmatch(service) for service in plan)
        or any(not _IMAGE_ID.fullmatch(image_id) for image_id in plan.values())
    ):
        raise UpgradeError("offline Compose image plan is invalid")
    try:
        validate_compose_files(
            root,
            offline_amd64=True,
            authenticated_rollback_commit=authenticated_rollback_commit,
        )
        compose = yaml.safe_load(
            _read_regular(root / "deploy" / "compose.offline.yaml", "offline Compose override")
        )
    except (SetupError, yaml.YAMLError) as error:
        raise UpgradeError("offline Compose services are invalid") from error
    services = compose.get("services") if isinstance(compose, dict) else None
    configured = (
        {
            str(service): str(value["image"])
            for service, value in services.items()
            if isinstance(service, str)
            and isinstance(value, dict)
            and isinstance(value.get("image"), str)
            and set(value) == {"image"}
        }
        if isinstance(services, dict)
        else {}
    )
    if configured != plan or len(configured) != len(services or {}):
        raise UpgradeError("offline Compose override does not match authenticated image IDs")


def _env_path(root: Path, env: dict[str, str], key: str, default: Path) -> Path:
    raw = env.get(key, "")
    if not raw:
        return default
    path = Path(raw)
    return path if path.is_absolute() else (root / path).resolve()


def _read_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in _read_regular(path, "deploy/.env").decode().splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key] = value.strip().strip('"')
    return values


def _validate_checkout(root: Path, git: str) -> None:
    try:
        inside = _git_text(git, root, ["rev-parse", "--is-inside-work-tree"])
        checkout = Path(_git_text(git, root, ["rev-parse", "--show-toplevel"])).resolve()
        origin = _git_text(git, root, ["remote", "get-url", "origin"])
    except UpgradeError as error:
        raise UpgradeError(
            "project root is not a Git checkout or has no trustworthy origin"
        ) from error
    if inside != "true" or checkout != root:
        raise UpgradeError("project root must be the root of a Git checkout")
    if not origin or origin.startswith("-"):
        raise UpgradeError("Git checkout has no trustworthy origin remote")
    normalized = origin.rstrip("/")
    if not any(pattern.fullmatch(normalized) for pattern in _ORIGIN_PATTERNS):
        raise UpgradeError("Git origin is not the canonical TangleArk repository")


def _check_clean(root: Path, git: str) -> None:
    if _git_text(git, root, ["status", "--porcelain", "--untracked-files=no"]):
        raise UpgradeError("tracked project files are modified; refusing release upgrade")


def _deploy(
    root: Path,
    docker: str,
    uv: str,
    systemctl: str,
    *,
    env_path: Path | None = None,
    allow_pull: bool = True,
    install_offline: bool = False,
    offline_wheelhouse: Path | None = None,
    offline_requirements: Path | None = None,
    offline_image_plan: dict[str, str] | None = None,
    allowed_roots: set[Path] | None = None,
    authenticated_rollback_commit: str | None = None,
) -> None:
    deploy = root / "deploy"
    try:
        selected_env = env_path or deploy / ".env"
        prefix = _compose_command(selected_env, docker)
        _validate_offline_compose_plan(
            root,
            offline_image_plan,
            authenticated_rollback_commit=authenticated_rollback_commit,
        )
        compose = (
            compose_invocation(
                root,
                prefix,
                env_path=selected_env,
                offline_amd64=offline_image_plan is not None,
                authenticated_rollback_commit=authenticated_rollback_commit,
            )
            if env_path is not None
            else compose_invocation(
                root,
                prefix,
                offline_amd64=offline_image_plan is not None,
                authenticated_rollback_commit=authenticated_rollback_commit,
            )
        )
        allowed_configs = {
            candidate.resolve() / "deploy" / "compose.yaml"
            for candidate in (allowed_roots or {root})
        }
        if offline_image_plan is not None:
            allowed_configs.update(
                candidate.resolve() / "deploy" / "compose.offline.yaml"
                for candidate in (allowed_roots or {root})
            )
        _assert_compose_identity_available(
            root,
            prefix,
            env_path=selected_env,
            allowed_config_paths=allowed_configs,
        )
    except SetupError as error:
        raise UpgradeError(str(error)) from error
    if allow_pull:
        _run([uv, "sync", "--locked"], cwd=root)
    elif install_offline:
        if (
            offline_wheelhouse is None
            or offline_wheelhouse.is_symlink()
            or not offline_wheelhouse.is_dir()
        ):
            raise UpgradeError("offline bundle wheelhouse is missing")
        if (
            offline_requirements is None
            or offline_requirements.is_symlink()
            or not offline_requirements.is_file()
        ):
            raise UpgradeError("offline bundle requirements are missing")
        environment = root / ".venv"
        if os.path.lexists(environment):
            raise UpgradeError("offline target virtual environment must be new")
        interpreter = Path(sys.executable).resolve()
        environment_python = environment / "bin" / "python"
        wheelhouse = offline_wheelhouse.resolve()
        requirements = offline_requirements.resolve()
        _run(
            [
                uv,
                "venv",
                "--python",
                str(interpreter),
                "--no-python-downloads",
                "--offline",
                "--no-cache",
                "--no-index",
                str(environment),
            ],
            cwd=root,
        )
        _run(
            [
                uv,
                "pip",
                "install",
                "--python",
                str(environment_python),
                "--no-python-downloads",
                "--require-hashes",
                "--strict",
                "--only-binary",
                ":all:",
                "--offline",
                "--no-cache",
                "--no-index",
                "--find-links",
                str(wheelhouse),
                "--requirements",
                str(requirements),
            ],
            cwd=root,
        )
        _run(
            [
                uv,
                "pip",
                "install",
                "--python",
                str(environment_python),
                "--no-python-downloads",
                "--strict",
                "--offline",
                "--no-cache",
                "--no-index",
                "--find-links",
                str(wheelhouse),
                "--no-deps",
                "--no-build-isolation",
                str(root.resolve()),
            ],
            cwd=root,
        )
        _run(
            [
                uv,
                "pip",
                "check",
                "--python",
                str(environment_python),
                "--no-python-downloads",
                "--offline",
                "--no-cache",
            ],
            cwd=root,
        )
        try:
            expected_version = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))[
                "project"
            ]["version"]
        except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError) as error:
            raise UpgradeError("offline target project version is invalid") from error
        if not isinstance(expected_version, str) or not expected_version:
            raise UpgradeError("offline target project version is invalid")
        _run(
            [
                str(environment_python),
                "-c",
                (
                    "import importlib.metadata, tangleark, sys; "
                    "raise SystemExit(0 if importlib.metadata.version('tangleark') == sys.argv[1] "
                    "else 1)"
                ),
                expected_version,
            ],
            cwd=root,
        )
    _run([*compose, "config", "--quiet"], cwd=deploy)
    if offline_image_plan is not None:
        for image_id in offline_image_plan.values():
            if not _inspect_local_image(docker, image_id):
                raise UpgradeError("offline Compose image is missing")
        configured = sorted(
            filter(None, _output([*compose, "config", "--images"], cwd=deploy).splitlines())
        )
        if configured != sorted(offline_image_plan.values()):
            raise UpgradeError("offline Compose did not resolve the exact authenticated image IDs")
    if allow_pull:
        _run([*compose, "pull"], cwd=deploy)
    _run([*compose, "up", "-d", "--wait", "--pull", "never"], cwd=deploy)
    if _manager_unit_installed():
        _run([systemctl, "--user", "daemon-reload"], cwd=root)
        _run([systemctl, "--user", "restart", "tangleark-manager.service"], cwd=root)
        _run(
            [systemctl, "--user", "is-active", "--quiet", "tangleark-manager.service"],
            cwd=root,
        )


def _manager_unit_installed() -> bool:
    try:
        content, layout = _snapshot_unit_topology(user_systemd_unit())
    except SetupError as error:
        raise UpgradeError("manager unit topology could not be inspected") from error
    return content is not None and (
        (layout["source"] == "direct" and layout["direct"] == "regular")
        or (layout["source"] in {"corrected", "prior-grouped"} and layout["direct"] == "symlink")
    )


def _snapshot_unit(path: Path) -> bytes | None:
    try:
        return _read_regular(path, "manager unit")
    except UpgradeError as error:
        if isinstance(error.__cause__, FileNotFoundError):
            return None
        raise


def _snapshot_migratable_unit(path: Path) -> bytes | None:
    """Snapshot the corrected source or one unambiguous legacy source."""
    return _snapshot_unit_topology(path)[0]


def _snapshot_unit_topology(path: Path) -> tuple[bytes | None, dict[str, str]]:
    """Snapshot one unit and its validated corrected/legacy source topology."""
    return _snapshot_unit_topology_with(path, _snapshot_unit)


def _snapshot_unit_topology_with(
    path: Path, snapshotter: Callable[[Path], bytes | None]
) -> tuple[bytes | None, dict[str, str]]:
    """Inspect unit topology with an explicit regular-file reader."""
    _preflight_corrected_unit_hierarchy(path)
    corrected = snapshotter(path)
    legacy_paths = _legacy_user_systemd_unit_paths(path)
    if not legacy_paths:
        source = "corrected" if corrected is not None else "absent"
        return corrected, {"source": source, "direct": "absent", "target": ""}
    previous_source, direct_unit = legacy_paths
    _preflight_legacy_unit_hierarchy(previous_source, direct_unit)
    previous = snapshotter(previous_source)
    if corrected is not None and previous is not None:
        raise UpgradeError("legacy manager unit sources are ambiguous")
    try:
        direct_info = direct_unit.lstat()
    except FileNotFoundError:
        direct_kind = "absent"
        direct_target = ""
        direct = None
    else:
        if stat.S_ISLNK(direct_info.st_mode):
            direct_kind = "symlink"
            direct_target = os.readlink(direct_unit)
            direct = None
        elif stat.S_ISREG(direct_info.st_mode):
            direct_kind = "regular"
            direct_target = ""
            direct = snapshotter(direct_unit)
        else:
            raise UpgradeError("legacy manager unit entry is unsafe")
    source_path = (
        path if corrected is not None else previous_source if previous is not None else None
    )
    content = corrected if corrected is not None else previous
    source = (
        "corrected"
        if corrected is not None
        else "prior-grouped"
        if previous is not None
        else "absent"
    )
    if direct_kind == "regular":
        if content is not None:
            raise UpgradeError("legacy manager unit sources are ambiguous")
        content = direct
        source = "direct"
        source_path = direct_unit
    if direct_kind == "symlink":
        try:
            linked_source = direct_unit.resolve(strict=True)
            expected_source = source_path.resolve(strict=True) if source_path is not None else None
        except OSError as error:
            raise UpgradeError("legacy manager unit link is unsafe") from error
        if expected_source is None or linked_source != expected_source:
            raise UpgradeError("legacy manager unit link is unsafe")
    return content, {"source": source, "direct": direct_kind, "target": direct_target}


def _restore_unit_topology(
    path: Path,
    content: bytes | None,
    layout: object,
    *,
    owned: object = None,
    enforce_ownership: bool = False,
) -> None:
    """Restore one previously validated unit source topology exactly."""
    validated = _validate_unit_layout(path, content is not None, layout)
    if validated is None:
        raise UpgradeError("software update unit layout is invalid")
    source, direct_kind, target, previous_source, direct_unit = validated
    _preflight_corrected_unit_hierarchy(path)
    if previous_source is not None and direct_unit is not None:
        _preflight_legacy_unit_hierarchy(previous_source, direct_unit)
    current_content, current_layout = _snapshot_unit_topology_with(path, _snapshot_unit_actual)
    if current_content == content and current_layout == layout:
        return
    current_identities = _unit_candidate_identities(path)
    if enforce_ownership and not _matches_owned_unit(
        owned, current_content, current_layout, current_identities
    ):
        raise UpgradeError("manager unit restore found an unexpected replacement")
    _replace_unit_topology_at(
        path,
        previous_source,
        direct_unit,
        content,
        source,
        direct_kind,
        target,
        current_identities,
    )


def _matches_owned_unit(
    owned: object,
    content: bytes | None,
    layout: dict[str, str],
    identities: dict[str, object],
) -> bool:
    """Return whether current state is exactly the sealed target-owned state."""
    return bool(
        isinstance(owned, dict)
        and set(owned) == {"layout", "sha256", "identities"}
        and owned["layout"] == layout
        and owned["identities"] == identities
        and (
            (content is None and owned["sha256"] is None)
            or (
                content is not None
                and isinstance(owned["sha256"], str)
                and hashlib.sha256(content).hexdigest() == owned["sha256"]
            )
        )
    )


def _validate_unit_layout(
    path: Path, content_present: bool, layout: object
) -> tuple[str, str, str, Path | None, Path | None] | None:
    """Validate exactly the topology states emitted by the snapshotter."""
    if not isinstance(layout, dict) or set(layout) != {"source", "direct", "target"}:
        return None
    source = layout["source"]
    direct_kind = layout["direct"]
    target = layout["target"]
    if not all(isinstance(value, str) for value in (source, direct_kind, target)):
        return None
    legacy = _legacy_user_systemd_unit_paths(path)
    previous, direct = legacy if legacy else (None, None)
    if (source, direct_kind, bool(target)) not in {
        ("absent", "absent", False),
        ("corrected", "absent", False),
        ("corrected", "symlink", True),
        ("prior-grouped", "absent", False),
        ("prior-grouped", "symlink", True),
        ("direct", "regular", False),
    } or (source != "absent") != content_present:
        return None
    if not legacy and source not in {"absent", "corrected"}:
        return None
    if direct_kind == "symlink":
        selected = path if source == "corrected" else previous
        if direct is None or selected is None:
            return None
        linked = Path(target)
        linked = linked if linked.is_absolute() else direct.parent / linked
        if Path(os.path.abspath(linked)) != selected:
            return None
    return source, direct_kind, target, previous, direct


def _validate_owned_unit_entry(path: Path, entry: object) -> None:
    """Reject malformed ownership receipts before rollback considers mutation."""
    invalid = "software update unit ownership is invalid"
    if not isinstance(entry, dict) or set(entry) != {"layout", "sha256", "identities"}:
        raise UpgradeError(invalid)
    digest = entry["sha256"]
    if digest is not None and (
        not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None
    ):
        raise UpgradeError(invalid)
    validated = _validate_unit_layout(path, digest is not None, entry["layout"])
    identities = entry["identities"]
    if (
        validated is None
        or not isinstance(identities, dict)
        or set(identities)
        != {
            "corrected",
            "prior-grouped",
            "direct",
        }
    ):
        raise UpgradeError(invalid)
    for identity in identities.values():
        _validate_unit_identity(identity)
    source, direct_kind, target, _previous, _direct = validated
    selected_key = {
        "absent": None,
        "corrected": "corrected",
        "prior-grouped": "prior-grouped",
        "direct": "direct",
    }[source]
    for key in ("corrected", "prior-grouped"):
        identity = identities[key]
        should_exist = key == selected_key
        if should_exist != bool(isinstance(identity, dict) and stat.S_ISREG(identity["mode"])):
            raise UpgradeError(invalid)
    direct_identity = identities["direct"]
    if direct_kind == "absent" and direct_identity is not None:
        raise UpgradeError(invalid)
    if direct_kind == "regular" and not (
        isinstance(direct_identity, dict) and stat.S_ISREG(direct_identity["mode"])
    ):
        raise UpgradeError(invalid)
    if direct_kind == "symlink" and not (
        isinstance(direct_identity, dict)
        and stat.S_ISLNK(direct_identity["mode"])
        and direct_identity.get("target") == target
    ):
        raise UpgradeError(invalid)


def _validate_unit_identity(identity: object) -> None:
    invalid = "software update unit ownership is invalid"
    if identity is None:
        return
    if not isinstance(identity, dict) or set(identity) not in (
        {"device", "inode", "mode"},
        {"device", "inode", "mode", "target"},
    ):
        raise UpgradeError(invalid)
    for field in ("device", "inode", "mode"):
        if type(identity[field]) is not int or identity[field] < 0:
            raise UpgradeError(invalid)
    is_link = stat.S_ISLNK(identity["mode"])
    if is_link != ("target" in identity) or (is_link and not isinstance(identity["target"], str)):
        raise UpgradeError(invalid)
    if not (stat.S_ISREG(identity["mode"]) or is_link):
        raise UpgradeError(invalid)


def _unit_candidate_identities(path: Path) -> dict[str, object]:
    """Capture no-follow identities for corrected, grouped, and direct entries."""
    legacy = _legacy_user_systemd_unit_paths(path)
    previous, direct = legacy if legacy else (None, None)
    return {
        "corrected": _path_identity(path),
        "prior-grouped": _path_identity(previous) if previous is not None else None,
        "direct": _path_identity(direct) if direct is not None else None,
    }


def _path_identity(path: Path) -> dict[str, object] | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    identity: dict[str, object] = {
        "device": info.st_dev,
        "inode": info.st_ino,
        "mode": info.st_mode,
    }
    if stat.S_ISLNK(info.st_mode):
        identity["target"] = os.readlink(path)
    return identity


def _snapshot_unit_actual(path: Path) -> bytes | None:
    """Read current rollback state without test/backup snapshot indirection."""
    try:
        return _read_regular(path, "manager unit")
    except UpgradeError as error:
        if isinstance(error.__cause__, FileNotFoundError):
            return None
        raise


def _replace_unit_topology_at(
    path: Path,
    previous_source: Path | None,
    direct_unit: Path | None,
    content: bytes | None,
    source: str,
    direct_kind: str,
    target: str,
    expected_identities: dict[str, object],
) -> None:
    """Restore topology through held no-follow directory descriptors."""
    config_fd = source_fd = systemd_fd = hierarchy_fd = prior_fd = None
    try:
        try:
            config_fd = _open_nofollow_directory(path.parent.parent, create=True)
            source_fd = _open_optional_directory_at(config_fd, path.parent.name)
            systemd_fd = _open_optional_directory_at(config_fd, "systemd")
            if systemd_fd is not None:
                hierarchy_fd = _open_optional_directory_at(systemd_fd, "user")
            if hierarchy_fd is not None:
                prior_fd = _open_optional_directory_at(hierarchy_fd, "tangleark-managed")
        except (OSError, SetupError) as error:
            raise UpgradeError("manager unit restore hierarchy is unsafe") from error
        actual = {
            "corrected": _identity_at(source_fd, path.name),
            "prior-grouped": _identity_at(prior_fd, path.name),
            "direct": _identity_at(hierarchy_fd, path.name),
        }
        if actual != expected_identities:
            raise UpgradeError("manager unit restore found an unexpected replacement")
        for descriptor, name in (
            (source_fd, path.name),
            (prior_fd, path.name),
            (hierarchy_fd, path.name),
        ):
            if descriptor is not None and _identity_at(descriptor, name) is not None:
                os.unlink(name, dir_fd=descriptor)
                os.fsync(descriptor)
        if content is not None:
            if source == "corrected":
                source_fd = source_fd or _create_directory_at(config_fd, path.parent.name)
                destination_fd = source_fd
            elif source == "prior-grouped":
                systemd_fd = systemd_fd or _create_directory_at(config_fd, "systemd")
                hierarchy_fd = hierarchy_fd or _create_directory_at(systemd_fd, "user")
                prior_fd = prior_fd or _create_directory_at(hierarchy_fd, "tangleark-managed")
                destination_fd = prior_fd
            elif source == "direct":
                systemd_fd = systemd_fd or _create_directory_at(config_fd, "systemd")
                hierarchy_fd = hierarchy_fd or _create_directory_at(systemd_fd, "user")
                destination_fd = hierarchy_fd
            else:
                raise UpgradeError("software update unit layout is invalid")
            _write_regular_at(destination_fd, path.name, content)
        if direct_kind == "symlink":
            systemd_fd = systemd_fd or _create_directory_at(config_fd, "systemd")
            hierarchy_fd = hierarchy_fd or _create_directory_at(systemd_fd, "user")
            os.symlink(target, path.name, dir_fd=hierarchy_fd)
            os.fsync(hierarchy_fd)
        if prior_fd is not None and source != "prior-grouped":
            os.close(prior_fd)
            prior_fd = None
            try:
                os.rmdir("tangleark-managed", dir_fd=hierarchy_fd)
            except OSError:
                pass
            else:
                os.fsync(hierarchy_fd)
    finally:
        for descriptor in (prior_fd, hierarchy_fd, systemd_fd, source_fd, config_fd):
            if descriptor is not None:
                os.close(descriptor)


def _open_optional_directory_at(parent: int, name: str) -> int | None:
    try:
        return _open_directory_at(parent, name)
    except FileNotFoundError:
        return None


def _create_directory_at(parent: int, name: str) -> int:
    with contextlib.suppress(FileExistsError):
        os.mkdir(name, mode=0o700, dir_fd=parent)
    try:
        return _open_directory_at(parent, name)
    except OSError as error:
        raise UpgradeError("manager unit restore hierarchy is unsafe") from error


def _identity_at(directory: int | None, name: str) -> dict[str, object] | None:
    if directory is None:
        return None
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None
    identity: dict[str, object] = {
        "device": info.st_dev,
        "inode": info.st_ino,
        "mode": info.st_mode,
    }
    if stat.S_ISLNK(info.st_mode):
        identity["target"] = os.readlink(name, dir_fd=directory)
    return identity


def _write_regular_at(directory: int, name: str, content: bytes) -> None:
    """Atomically write one mode-0600 file relative to a trusted directory."""
    temporary = f".{name}.restore-{secrets.token_hex(16)}"
    descriptor = None
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
            dir_fd=directory,
        )
        view = memoryview(content)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise UpgradeError("manager unit restore write made no progress")
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=directory)


def _preflight_legacy_unit_hierarchy(previous_source: Path, direct_unit: Path) -> None:
    """Reject unsafe legacy parents before reading or mutating their children."""
    hierarchy = direct_unit.parent
    try:
        _require_real_directory_if_present(hierarchy.parent, "systemd configuration directory")
        _require_real_directory_if_present(hierarchy, "user unit hierarchy")
        _require_real_directory_if_present(previous_source.parent, "legacy grouped unit directory")
    except SetupError as error:
        raise UpgradeError(str(error)) from error


def _preflight_corrected_unit_hierarchy(path: Path) -> None:
    """Reject unsafe corrected-source parents before accessing the unit."""
    try:
        _require_real_directory_if_present(path.parent.parent, "user configuration directory")
        _require_real_directory_if_present(path.parent, "manager unit source directory")
    except SetupError as error:
        raise UpgradeError(str(error)) from error


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build a JSON object while rejecting every duplicate member name."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _restore_unit(path: Path, previous: bytes | None) -> None:
    if previous is None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return
        if stat.S_ISDIR(info.st_mode):
            raise UpgradeError("manager unit path is not a regular file")
        path.unlink()
        return
    _write_regular(path, previous)


def _deactivate_target_unit(path: Path, systemctl: str, root: Path) -> None:
    """Stop and disable a newly introduced unit before restoring prior absence."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode):
        raise UpgradeError("manager unit path is not a regular file")
    _run(
        [systemctl, "--user", "disable", "--now", "tangleark-manager.service"],
        cwd=root,
    )


def _compose_command(env_path: Path, docker: str) -> tuple[str, ...]:
    value = ""
    for line in _read_regular(env_path, "deploy/.env").decode().splitlines():
        if line.startswith("TANGLEARK_COMPOSE_COMMAND="):
            value = line.split("=", 1)[1].strip().strip('"')
            break
    if not value:
        return (docker, "compose")
    try:
        command = tuple(shlex.split(value))
    except ValueError as error:
        raise UpgradeError(f"invalid TANGLEARK_COMPOSE_COMMAND: {error}") from error
    if not command or command[0].startswith("-") or any(not item for item in command):
        raise UpgradeError("TANGLEARK_COMPOSE_COMMAND must name an executable command")
    executable = command[0] if Path(command[0]).is_absolute() else shutil.which(command[0])
    if not executable:
        raise UpgradeError(f"Compose command executable is unavailable: {command[0]}")
    return (executable, *command[1:])


def _read_regular(path: Path, description: str) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise UpgradeError(f"{description} must be a regular file") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise UpgradeError(f"{description} must be a regular file")
        chunks: list[bytes] = []
        while chunk := os.read(descriptor, 1024 * 1024):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _write_regular(path: Path, data: bytes) -> None:
    try:
        atomic_write(path, data, mode=0o600)
    except SetupError as error:
        raise UpgradeError(str(error)) from error


def _bundle_object(text: str, ref: str) -> str:
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == ref and _FULL_SHA.fullmatch(parts[0]):
            return parts[0]
    raise UpgradeError("authenticated tag was not imported")


def _git_text(git: str, repo: Path, args: list[str]) -> str:
    result = _git_raw(git, repo, args)
    if result.returncode != 0:
        raise UpgradeError(f"command failed: {_public_git(args)}")
    return result.stdout.strip()


def _git_optional(git: str, repo: Path, args: list[str]) -> str | None:
    result = _git_raw(git, repo, args)
    value = result.stdout.strip()
    return value if result.returncode == 0 and _FULL_SHA.fullmatch(value) else None


def _git_check(git: str, repo: Path, args: list[str]) -> None:
    result = _git_raw(git, repo, args)
    if result.returncode != 0:
        raise UpgradeError(f"command failed: {_public_git(args)}")


def _git_raw(
    git: str,
    repo: Path,
    args: list[str],
    *,
    input_text: str | None = None,
    gpg: bool = False,
    gnupg_home: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(prefix="tangleark-git-") as temporary:
        home = Path(temporary)
        hooks = home / "hooks"
        hooks.mkdir()
        (home / "xdg").mkdir()
        return subprocess.run(
            _git_argv(git, hooks, args),
            cwd=repo,
            env=_git_environment(home, gpg=gpg, gnupg_home=gnupg_home),
            input=input_text,
            text=True,
            capture_output=True,
            check=False,
        )


def _git_argv(git: str, hooks: Path, args: list[str]) -> list[str]:
    command = [
        git,
        "-c",
        f"core.hooksPath={hooks}",
        "-c",
        "core.fsmonitor=",
        "-c",
        "core.sshCommand=",
        "-c",
        "gpg.program=gpg",
        "-c",
        "fetch.recurseSubmodules=no",
        "-c",
        "submodule.recurse=false",
    ]
    for name in _GIT_ALIASES:
        command.extend(("-c", f"alias.{name}="))
    command.extend(args)
    return command


def _git_environment(home: Path, *, gpg: bool, gnupg_home: Path | None = None) -> dict[str, str]:
    env = {
        "PATH": _APPROVED_GIT_PATH,
        "HOME": str(home),
        "XDG_CONFIG_HOME": str(home / "xdg"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_COUNT": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "LC_ALL": "C",
    }
    if gpg:
        if gnupg_home is not None:
            env["GNUPGHOME"] = str(gnupg_home)
        else:
            env["HOME"] = os.environ.get("HOME", "/")
            if gnupg := os.environ.get("GNUPGHOME"):
                env["GNUPGHOME"] = gnupg
    return env


def _public_git(args: list[str]) -> str:
    visible = ["<origin>" if _remote_argument(arg) else arg for arg in args]
    return "git " + " ".join(visible)


def _remote_argument(value: str) -> bool:
    return value.startswith(("https://", "ssh://", "git@", "file:")) or value.startswith("/")


def _run(argv: list[str], *, cwd: Path) -> None:
    command = list(argv)
    environment = None
    temporary: tempfile.TemporaryDirectory[str] | None = None
    if Path(command[0]).name == "git":
        temporary = tempfile.TemporaryDirectory(prefix="tangleark-git-")
        home = Path(temporary.name)
        hooks = home / "hooks"
        hooks.mkdir()
        (home / "xdg").mkdir()
        environment = _git_environment(home, gpg=False)
        command = _git_argv(command[0], hooks, command[1:])
    try:
        subprocess.run(command, cwd=cwd, env=environment, check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise UpgradeError(f"command failed: {' '.join(argv)}: {error}") from error
    finally:
        if temporary is not None:
            temporary.cleanup()


def _output(argv: list[str], *, cwd: Path) -> str:
    """Compatibility helper retained for callers that need checked command output."""
    try:
        result = subprocess.run(argv, cwd=cwd, check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise UpgradeError(f"command failed: {' '.join(argv)}: {error}") from error
    return result.stdout.strip()
