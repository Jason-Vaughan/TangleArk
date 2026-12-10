"""Authenticated release upgrades with coherent configuration and unit rollback."""

from __future__ import annotations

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
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from tangleark.setup import (
    SetupError,
    SetupPlan,
    atomic_write,
    compose_invocation,
    install_manager_service,
    user_systemd_unit,
)

_RELEASE_TAG = re.compile(r"^v\d+\.\d+\.\d+(?:-rc\.\d+)?$")
_VERSION = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:-rc\.(\d+))?$")
_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
_CANONICAL_REPOSITORY = "Jason-Vaughan/TangleArk"
_CANONICAL_FETCH_URL = "https://github.com/Jason-Vaughan/TangleArk.git"
_ORIGIN_PATTERNS = (
    re.compile(r"^https://github\.com/Jason-Vaughan/TangleArk(?:\.git)?$"),
    re.compile(r"^git@github\.com:Jason-Vaughan/TangleArk(?:\.git)?$"),
    re.compile(r"^ssh://git@github\.com/Jason-Vaughan/TangleArk(?:\.git)?$"),
)
_GIT_ALIASES = (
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
    previous_unit = _snapshot_unit(unit_path)
    try:
        _run([git, "switch", "--detach", transition.target_commit], cwd=root)
        _write_regular(env_path, env_bytes)
        _install_target_unit(root, git, transition.target_commit)
        _deploy(root, docker, uv, systemctl)
    except (UpgradeError, SetupError, OSError) as error:
        try:
            if previous_unit is None:
                _deactivate_target_unit(unit_path, systemctl, root)
            _run([git, "switch", "--detach", transition.previous_commit], cwd=root)
            _write_regular(env_path, env_bytes)
            _restore_unit(unit_path, previous_unit)
            if previous_unit is None:
                _run([systemctl, "--user", "daemon-reload"], cwd=root)
            _deploy(root, docker, uv, systemctl)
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


def _read_signature(git: str, repo: Path, tag: str) -> SignatureEvidence:
    """Pin a tag object, then peel and verify only that object ID."""
    ref = f"refs/tags/{tag}"
    pinned = _git_raw(git, repo, ["rev-parse", "--verify", f"{ref}^{{tag}}"], gpg=True)
    tag_object = pinned.stdout.strip()
    if pinned.returncode != 0 or not _FULL_SHA.fullmatch(tag_object):
        resolved = _git_raw(git, repo, ["rev-parse", "--verify", ref], gpg=True)
        resolved_id = resolved.stdout.strip()
        if resolved.returncode != 0 or not _FULL_SHA.fullmatch(resolved_id):
            return SignatureEvidence(False, False, None, "")
        kind = _git_raw(git, repo, ["cat-file", "-t", resolved_id], gpg=True)
        peeled = resolved_id if kind.returncode == 0 and kind.stdout.strip() == "commit" else ""
        return SignatureEvidence(False, False, None, peeled)

    kind = _git_raw(git, repo, ["cat-file", "-t", tag_object], gpg=True)
    peeled_result = _git_raw(
        git, repo, ["rev-parse", "--verify", f"{tag_object}^{{commit}}"], gpg=True
    )
    peeled = peeled_result.stdout.strip()
    if (
        kind.returncode != 0
        or kind.stdout.strip() != "tag"
        or peeled_result.returncode != 0
        or not _FULL_SHA.fullmatch(peeled)
    ):
        return SignatureEvidence(False, False, None, "", tag_object)
    verified = _git_raw(git, repo, ["verify-tag", "--raw", tag_object], gpg=True)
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
        installer(plan, release_commit=commit)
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


def _deploy(root: Path, docker: str, uv: str, systemctl: str) -> None:
    deploy = root / "deploy"
    try:
        compose = compose_invocation(root, _compose_command(deploy / ".env", docker))
    except SetupError as error:
        raise UpgradeError(str(error)) from error
    _run([uv, "sync", "--locked"], cwd=root)
    _run([*compose, "config", "--quiet"], cwd=deploy)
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
        info = user_systemd_unit().lstat()
    except (OSError, SetupError):
        return False
    return stat.S_ISREG(info.st_mode)


def _snapshot_unit(path: Path) -> bytes | None:
    try:
        return _read_regular(path, "manager unit")
    except UpgradeError as error:
        if isinstance(error.__cause__, FileNotFoundError):
            return None
        raise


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
) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory(prefix="tangleark-git-") as temporary:
        home = Path(temporary)
        hooks = home / "hooks"
        hooks.mkdir()
        (home / "xdg").mkdir()
        return subprocess.run(
            _git_argv(git, hooks, args),
            cwd=repo,
            env=_git_environment(home, gpg=gpg),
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


def _git_environment(home: Path, *, gpg: bool) -> dict[str, str]:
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
