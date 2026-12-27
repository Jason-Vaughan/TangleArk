"""Host preflight and idempotent deployment configuration."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import ipaddress
import json
import os
import platform
import re
import secrets
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from urllib.parse import urlsplit

from tangleark.manager import ManagerError, parse_reload_command, validate_browser_manager_route


class SetupError(RuntimeError):
    """Raised when a host cannot safely run TangleArk."""


_HOSTNAME = re.compile(r"^(?:localhost|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$")
_ZIMCHECK_VERSION = re.compile(r"(?<!\S)zim-tools\s+3\.8\.0(?=\s|$)")
_DEFAULT_MINIMUM_FREE_BYTES = 2_000_000_000
_FIXTURE_NAME = "tangleark_fixture.zim"
_FIXTURE_SHA256 = "a36bd6cbca9227b8f2428aa542b0c3f5e5c919d797d0bdcd346287a4bbe70b4c"
_RELEASE_COMPOSE_SHA256 = "6a3427a51455af00e4996cf1ddc52b6d0e3ec571d349125f126966521c644989"
_RELEASE_OFFLINE_COMPOSE_SHA256 = "57aad1b5b64616f5db06dd0f330ec9136f153d081ecc9e2fe419c0c60d64d3f8"
_ROLLBACK_COMPOSE_SHA256 = {
    "d9b20f528496476ad84b0c60fe62be98e5dd1ef2": (
        "cf64e59f7acf3c160071d57f3aa669cdde38da3dbb19a95fd1c0775aa4e47486"
    ),
    "2e6a3d02e6a6eccee27697989ae1c762647b3060": (
        "916f09fd8b0b08499f3017903a3653e2a83add9139ca64f8313b06c9d9f39c90"
    ),
}
_COMPOSE_PROJECT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_MANAGED_USER_UNIT_NAMES = (
    "tangleark-manager.service",
    "tangleark-software-update.service",
    "tangleark-software-update.timer",
)


@dataclass(frozen=True)
class SetupPlan:
    """Resolved paths and host capabilities for a deployment."""

    project_root: Path
    archive_root: Path
    staging_root: Path
    status_root: Path
    bind_address: str
    port: int
    architecture: str
    free_bytes: int
    docker: str
    systemctl: str
    zimcheck: str = "zimcheck"
    compose_command: tuple[str, ...] = ()
    compose_command_explicit: bool = False
    minimum_free_bytes: int = _DEFAULT_MINIMUM_FREE_BYTES


def _setup_probe(argv: list[str], root: Path) -> None:
    """Run a bounded prerequisite check without echoing host configuration."""
    try:
        subprocess.run(
            argv,
            cwd=root,
            check=True,
            timeout=10,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise SetupError(f"prerequisite check failed for {argv[0]}") from error


def _storage_parent(path: Path) -> Path:
    """Find the filesystem for a planned directory without creating it."""
    for candidate in (path, *path.parents):
        try:
            mode = candidate.stat().st_mode
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(mode):
            raise SetupError(f"expected a directory at {candidate}")
        if not os.access(candidate, os.W_OK | os.X_OK):
            raise SetupError(f"directory is not writable: {candidate}")
        return candidate
    raise SetupError(f"cannot locate storage for {path}")


def _docker_query(plan: SetupPlan, *args: str) -> str:
    """Read local Docker metadata without running a command from the saved environment."""
    prefix = plan.compose_command[:-1]
    if args[0] != "context":
        prefix = (*prefix, "--host", "unix:///var/run/docker.sock")
    try:
        return subprocess.run(
            [*prefix, *args],
            cwd=plan.project_root,
            check=True,
            timeout=10,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError) as error:
        raise SetupError("cannot verify existing browser listener") from error


def _owns_listener(plan: SetupPlan) -> bool:
    """Require a unique local Compose pair with this config, archive and TCP publication."""
    deploy = plan.project_root / "deploy"
    if deploy.is_symlink() or not plan.archive_root.is_dir():
        return False
    env_path = deploy / ".env"
    _require_regular_file(env_path, "deploy/.env")
    env = _read_env(env_path, unique=True)
    project = env.get("TANGLEARK_COMPOSE_PROJECT", "")
    expected = {
        "TANGLEARK_ARCHIVE_PATH": str(plan.archive_root),
        "TANGLEARK_STAGING_PATH": str(plan.staging_root),
        "TANGLEARK_STATUS_PATH": str(plan.status_root),
        "TANGLEARK_DANGEROUS_BIND_ADDRESS_OVERRIDE": plan.bind_address,
        "TANGLEARK_PORT": str(plan.port),
        "TANGLEARK_COMPOSE_COMMAND": shlex.join(plan.compose_command),
    }
    if not _COMPOSE_PROJECT.fullmatch(project) or not expected.items() <= env.items():
        return False
    config = deploy / "compose.yaml"
    _require_regular_file(config, "deploy/compose.yaml")
    if hashlib.sha256(_read_regular_bytes(config)).hexdigest() != _RELEASE_COMPOSE_SHA256:
        return False

    # Remote daemons and arbitrary wrappers cannot establish local port ownership.
    command = plan.compose_command
    if command != (plan.docker, "compose") and not (
        len(command) == 4
        and Path(command[0]).name == "sudo"
        and command[1:] == ("-n", plan.docker, "compose")
    ):
        return False
    if os.environ.get("DOCKER_HOST") or os.environ.get("DOCKER_CONTEXT"):
        return False
    endpoint = _docker_query(plan, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
    if endpoint != "unix:///var/run/docker.sock":
        return False
    ids = _docker_query(
        plan,
        "ps",
        "--all",
        "--quiet",
        "--no-trunc",
        "--filter",
        f"label=com.docker.compose.project={project}",
    ).splitlines()
    if len(set(ids)) != 2 or len(ids) != 2 or not all(re.fullmatch("[0-9a-f]{64}", x) for x in ids):
        return False
    return _matches_running_pair(plan, project, config, ids)


def _matches_running_pair(plan: SetupPlan, project: str, config: Path, ids: list[str]) -> bool:
    """Inspect only ownership fields, never the containers' environment."""
    fields = (
        ".State.Status",
        'index .Config.Labels "com.docker.compose.project"',
        'index .Config.Labels "com.docker.compose.project.config_files"',
        'index .Config.Labels "com.docker.compose.service"',
        ".NetworkSettings.Ports",
        ".Mounts",
    )
    template = "[" + ",".join("{{json (" + field + ")}}" for field in fields) + "]"
    rows = _docker_query(plan, "container", "inspect", "--format", template, *ids).splitlines()
    if len(rows) != 2:
        return False
    seen = set()
    for row in rows:
        try:
            values = json.loads(row)
        except ValueError:
            return False
        if not isinstance(values, list) or len(values) != 6:
            return False
        status, owner, path, service, ports, mounts = values
        if (status, owner, path) != ("running", project, str(config)):
            return False
        if service not in ("caddy", "kiwix") or not isinstance(mounts, list):
            return False
        if service == "caddy":
            source, destination = config.parent / "Caddyfile", "/etc/caddy/Caddyfile"
            if not isinstance(ports, dict) or ports.get("8080/tcp") != [
                {"HostIp": plan.bind_address, "HostPort": str(plan.port)}
            ]:
                return False
        else:
            source, destination = plan.archive_root, "/data"
        data = [m for m in mounts if isinstance(m, dict) and m.get("Destination") == destination]
        if len(data) != 1 or data[0].get("Type") != "bind" or data[0].get("RW") is not False:
            return False
        if data[0].get("Source") != str(source):
            return False
        seen.add(service)
    return seen == {"caddy", "kiwix"}


def _check_listener(plan: SetupPlan) -> None:
    """Check availability without listening, connecting or taking over another service."""
    address, port = plan.bind_address, plan.port
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.bind((address, port))
    except OSError as error:
        if error.errno == errno.EADDRINUSE and _owns_listener(plan):
            return
        raise SetupError(f"browser listener unavailable at {address} port {port}") from error


def preflight(
    project_root: Path,
    archive_root: Path,
    *,
    bind_address: str = "127.0.0.1",
    port: int = 8080,
    minimum_free_bytes: int = _DEFAULT_MINIMUM_FREE_BYTES,
    zimcheck_executable: str = "zimcheck",
    compose_command: str | None = None,
    dangerous_bind_override: bool = False,
) -> SetupPlan:
    """Validate a Linux host and return an immutable setup plan."""
    root = project_root.resolve()
    archive = archive_root.resolve()
    if platform.system() != "Linux":
        raise SetupError("turnkey setup currently supports Linux hosts only")
    architecture = platform.machine().lower()
    if architecture not in {"x86_64", "amd64", "aarch64", "arm64"}:
        raise SetupError(f"unsupported host architecture: {architecture}")
    if sys.version_info < (3, 11):  # noqa: UP036 - explicit installer prerequisite
        raise SetupError("Python 3.11 or later is required")
    uv = shutil.which("uv")
    if not uv:
        raise SetupError("uv is required for turnkey setup")
    docker = shutil.which("docker")
    if not docker:
        raise SetupError("Docker with the Compose plugin is required")
    compose = _parse_compose_command(compose_command) if compose_command else (docker, "compose")
    executable = compose[0] if Path(compose[0]).is_absolute() else shutil.which(compose[0])
    if not executable:
        raise SetupError(f"Compose command executable is unavailable: {compose[0]}")
    compose = (executable, *compose[1:])
    systemctl = shutil.which("systemctl")
    if not systemctl:
        raise SetupError("systemd with systemctl is required for the durable manager service")
    zimcheck = shutil.which(zimcheck_executable)
    if not zimcheck:
        raise SetupError("pinned zimcheck 3.8.0 is required for verified library installs")
    try:
        version = subprocess.run(
            [zimcheck, "--version"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise SetupError(f"cannot inspect zimcheck: {error}") from error
    if not _ZIMCHECK_VERSION.search(version.stdout + "\n" + version.stderr):
        raise SetupError("zimcheck must report pinned zim-tools 3.8.0")
    if not 1 <= port <= 65535:
        raise SetupError("port must be between 1 and 65535")
    validated_bind = _validated_bind(bind_address, dangerous_bind_override=dangerous_bind_override)

    _setup_probe([systemctl, "--user", "show", "--property=Version"], root)
    _setup_probe([uv, "--version"], root)
    _setup_probe([*compose, "version"], root)
    staging = archive.parent / "staging"
    try:
        if staging.is_symlink() or staging == archive:
            raise SetupError("staging must be a separate, non-symlink directory")
        storage = _storage_parent(archive)
        stage_storage = _storage_parent(staging)
        if storage.stat().st_dev != stage_storage.stat().st_dev:
            raise SetupError("archive and staging must share a filesystem")
        free_bytes = shutil.disk_usage(storage).free
    except OSError as error:
        raise SetupError(f"cannot inspect archive or staging storage: {error}") from error
    if free_bytes < minimum_free_bytes:
        raise SetupError(
            f"insufficient free space: {free_bytes} bytes available, {minimum_free_bytes} required"
        )
    plan = SetupPlan(
        project_root=root,
        archive_root=archive,
        staging_root=staging,
        status_root=root / "deploy" / "status",
        bind_address=validated_bind,
        port=port,
        architecture=architecture,
        free_bytes=free_bytes,
        minimum_free_bytes=minimum_free_bytes,
        docker=docker,
        systemctl=systemctl,
        zimcheck=zimcheck,
        compose_command=compose,
        compose_command_explicit=compose_command is not None,
    )
    _check_listener(plan)
    return plan


def preview_setup(plan: SetupPlan, *, execute: bool = False, hostname: str = "localhost") -> str:
    """Describe intended changes before configure, without probing or applying them.

    Use only displayable fields, never the command prefix or existing environment.
    Conditional writes remain conditional until setup checks the destination.
    """
    if not _HOSTNAME.fullmatch(hostname):
        raise SetupError("hostname must be localhost or a valid DNS host name")
    deploy = plan.project_root / "deploy"
    fixture = plan.archive_root / _FIXTURE_NAME
    lines = [
        "Setup preview - configure and start" if execute else "Setup preview - configure only",
        f"Project: {str(plan.project_root)!a}",
        f"Hostname: {hostname}, bind address: {plan.bind_address!a}, TCP port: {plan.port}",
        f"Archive: {str(plan.archive_root)!a}",
        f"Staging: {str(plan.staging_root)!a}",
        f"Status: {str(plan.status_root)!a}",
        "Archive and staging share one filesystem.",
        f"Minimum free space required: {plan.minimum_free_bytes} bytes. "
        f"Available at preflight: {plan.free_bytes} bytes.",
        "This minimum is a preflight check. Future archive and staging sizes are unknown.",
        "Create missing archive, staging and status directories and parents "
        "(0777 subject to umask). Leave existing directory permissions unchanged.",
        f"Create or replace {str(deploy / '.env')!a} (0600, owner read/write).",
        f"Install {str(fixture)!a} (0644) only if no *.zim exists in the archive tree. "
        "Keep an existing verified demo and reject a damaged one.",
    ]
    if not execute:
        lines.append("No image pulls, container starts or systemd changes.")
        return "\n".join(lines)

    unit_root = user_systemd_unit().parent
    hierarchy = unit_root.parent / "systemd" / "user"
    key = plan.status_root.parent / "trust" / "release-signing-key.asc"
    if not ipaddress.ip_address(plan.bind_address).is_loopback:
        lines.append("The bind address may expose HTTP beyond this host.")
    if Path((plan.compose_command or (plan.docker,))[0]).name == "sudo":
        lines.append("Compose will run through sudo.")
    units = ", ".join(_MANAGED_USER_UNIT_NAMES)
    lines.extend(
        [
            "Use Docker Compose to pull pinned images (download size unknown) and "
            "start or update Kiwix and Caddy. Publish HTTP on the configured address and port.",
            f"Install the public signing key {str(key)!a} (0644) if missing.",
            f"Write user units (0600) in {str(unit_root)!a}: {units}",
            f"Replace legacy entries and link these units in {str(hierarchy)!a}. "
            "Create missing unit, link and trust directories with mode 0700 subject to umask.",
            "Reload user systemd. Enable and start tangleark-manager.service and "
            "tangleark-software-update.timer. The timer runs the update service.",
            "The manager can write archive, staging and status data. "
            f"The updater can write status, {str(plan.status_root.parent / 'software')!a} "
            "and the managed unit directory.",
            "If the existing manager reload command uses sudo, even when Compose does not, "
            "the manager unit allows writes to /run/sudo and permits privilege elevation "
            "for reloads (NoNewPrivileges=false, RestrictSUIDSGID=false). "
            "It limits capabilities to CAP_DAC_OVERRIDE, CAP_SETGID and CAP_SETUID.",
        ]
    )
    return "\n".join(lines)


def configure(plan: SetupPlan, *, hostname: str = "localhost") -> Path:
    """Write a host-specific environment file while preserving installation preferences."""
    if not _HOSTNAME.fullmatch(hostname):
        raise SetupError("hostname must be localhost or a valid DNS host name")
    deploy_root = plan.project_root / "deploy"
    if not (deploy_root / "compose.yaml").is_file():
        raise SetupError(f"missing deployment definition: {deploy_root / 'compose.yaml'}")
    # Reject existing corruption before creating directories or replacing .env.
    _check_installed_fixture(plan.archive_root / _FIXTURE_NAME)
    plan.archive_root.mkdir(parents=True, exist_ok=True)
    plan.staging_root.mkdir(parents=True, exist_ok=True)
    plan.status_root.mkdir(parents=True, exist_ok=True)
    env_path = deploy_root / ".env"
    default_runtime_mode = "offline" if env_path.exists() else "online"
    default_compose_project = (
        "tangleark" if env_path.exists() else f"tangleark-{secrets.token_hex(6)}"
    )
    previous = _read_env(env_path)
    resolved_compose = shlex.join(plan.compose_command or (plan.docker, "compose"))
    configured_compose = (
        resolved_compose
        if plan.compose_command_explicit
        else previous.get("TANGLEARK_COMPOSE_COMMAND", resolved_compose)
    )
    values = {
        "TANGLEARK_ARCHIVE_PATH": str(plan.archive_root),
        "TANGLEARK_DANGEROUS_BIND_ADDRESS_OVERRIDE": plan.bind_address,
        "TANGLEARK_HOSTNAME": hostname,
        "TANGLEARK_PORT": str(plan.port),
        "TANGLEARK_STAGING_PATH": str(plan.staging_root),
        "TANGLEARK_STATUS_PATH": str(plan.status_root),
        "TANGLEARK_COMPOSE_COMMAND": configured_compose,
        # Existing installations used Compose's historical `tangleark`
        # identity.  Preserve it during migration; fresh installations get a
        # collision-resistant identity that remains external to release slots.
        "TANGLEARK_COMPOSE_PROJECT": previous.get(
            "TANGLEARK_COMPOSE_PROJECT", default_compose_project
        ),
        # This operator-owned installation value is the authority used by both
        # the manager and the restart-independent updater.  Absence is Online
        # only for a freshly generated file; readers otherwise fail closed.
        "TANGLEARK_RUNTIME_MODE": previous.get("TANGLEARK_RUNTIME_MODE", default_runtime_mode),
        "TANGLEARK_RELEASE_INSTALLED_AT": previous.get(
            "TANGLEARK_RELEASE_INSTALLED_AT", datetime.now(UTC).isoformat()
        ),
    }
    if values["TANGLEARK_RUNTIME_MODE"] not in {"online", "offline"}:
        raise SetupError("TANGLEARK_RUNTIME_MODE must be online or offline")
    if not _COMPOSE_PROJECT.fullmatch(values["TANGLEARK_COMPOSE_PROJECT"]):
        raise SetupError("TANGLEARK_COMPOSE_PROJECT is invalid")
    for optional in (
        "TANGLEARK_BROWSER_CONTENT_ORIGIN",
        "TANGLEARK_BROWSER_MANAGER_URL",
        "TANGLEARK_CONTENT_HOSTNAME",
        "TANGLEARK_MANAGER_ORIGIN",
        "TANGLEARK_MANAGER_RELOAD_COMMAND",
    ):
        if previous.get(optional):
            values[optional] = previous[optional]
    if hostname == "localhost":
        values.setdefault(
            "TANGLEARK_BROWSER_CONTENT_ORIGIN", f"http://content.localhost:{plan.port}"
        )
        values.setdefault(
            "TANGLEARK_BROWSER_MANAGER_URL", f"http://localhost:{plan.port}/settings/"
        )
        values.setdefault("TANGLEARK_CONTENT_HOSTNAME", "content.localhost")
        values.setdefault("TANGLEARK_MANAGER_ORIGIN", f"http://localhost:{plan.port}")
    atomic_write(
        env_path,
        "".join(f"{key}={_env_value(value)}\n" for key, value in sorted(values.items())).encode(),
        mode=0o600,
    )
    install_fixture(plan)
    return env_path


def _check_installed_fixture(destination: Path) -> bool:
    """Return False for a missing fixture and reject an invalid installed copy."""
    existing = _read_regular_optional(destination)
    if existing is None:
        return False
    if hashlib.sha256(existing).hexdigest() != _FIXTURE_SHA256:
        raise SetupError("installed fixture digest does not match this release")
    return True


def install_fixture(plan: SetupPlan) -> Path:
    """Install the tiny redistributable browser fixture when no archive exists yet."""
    destination = plan.archive_root / _FIXTURE_NAME
    # Recheck in case the fixture changed since configuration began.
    if _check_installed_fixture(destination):
        return destination
    source = plan.project_root / "tests" / "fixtures" / _FIXTURE_NAME
    try:
        fixture = _read_regular_bytes(source)
    except SetupError as error:
        raise SetupError(f"release is missing the serving fixture: {source}") from error
    if hashlib.sha256(fixture).hexdigest() != _FIXTURE_SHA256:
        raise SetupError("release fixture digest does not match the reviewed artifact")
    if any(plan.archive_root.rglob("*.zim")):
        return destination
    atomic_write(destination, fixture, mode=0o644)
    return destination


def start(plan: SetupPlan) -> None:
    """Validate, pull pinned images, and start the browser and durable manager."""
    release_commit = _checkout_release_commit(plan.project_root)
    deploy = plan.project_root / "deploy"
    compose = compose_invocation(
        plan.project_root, plan.compose_command or (plan.docker, "compose")
    )
    _assert_compose_identity_available(
        plan.project_root, plan.compose_command or (plan.docker, "compose")
    )
    _run([*compose, "config", "--quiet"], cwd=deploy)
    _run([*compose, "pull"], cwd=deploy)
    _run([*compose, "up", "-d", "--wait", "--pull", "never"], cwd=deploy)
    manager_unit = install_manager_service(plan, release_commit=release_commit)
    _link_user_units(manager_unit, plan.systemctl, plan.project_root, _run)
    _run([plan.systemctl, "--user", "daemon-reload"], cwd=plan.project_root)
    _run(
        [plan.systemctl, "--user", "enable", "--now", "tangleark-manager.service"],
        cwd=plan.project_root,
    )
    _run(
        [plan.systemctl, "--user", "enable", "--now", "tangleark-software-update.timer"],
        cwd=plan.project_root,
    )
    _run(
        [plan.systemctl, "--user", "is-active", "--quiet", "tangleark-manager.service"],
        cwd=plan.project_root,
    )


def _checkout_release_commit(project_root: Path) -> str:
    """Resolve the exact commit installed by turnkey setup without inventing identity."""
    git = shutil.which("git")
    if not git:
        raise SetupError("Git is required to identify the exact release commit during setup")
    try:
        result = subprocess.run(
            [git, "-C", str(project_root), "rev-parse", "--verify", "HEAD^{commit}"],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise SetupError(
            "cannot identify the exact release commit from the tagged checkout"
        ) from error
    commit = result.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or commit == "0" * 40:
        raise SetupError("checkout did not report a valid nonzero release commit")
    return commit


def install_manager_service(
    plan: SetupPlan,
    *,
    user_config_root: Path | None = None,
    python_executable: Path | None = None,
    release_commit: str | None = None,
    release_tag: str | None = None,
    release_installed_at: str | None = None,
    config_path: Path | None = None,
) -> Path:
    """Atomically install a hardened user service for the loopback-only manager."""
    if release_commit is not None and not re.fullmatch(r"[0-9a-f]{40}", release_commit):
        raise SetupError("manager unit release commit must be a full SHA")
    if release_tag is not None and not re.fullmatch(r"v\d+\.\d+\.\d+", release_tag):
        raise SetupError("manager unit release tag must be a stable version")
    service_path = user_systemd_unit(user_config_root)
    python = python_executable or Path(sys.executable)
    if not python.is_absolute():
        raise SetupError("manager Python executable must be absolute")
    python = Path(os.path.abspath(python))
    root = plan.project_root
    env_path = (config_path or root / "deploy" / ".env").resolve()
    if _read_regular_optional(env_path) is None:
        raise SetupError("deploy/.env is missing; configure the deployment first")
    environment = _ensure_deployment_authorities(env_path)
    runtime_mode = environment.get("TANGLEARK_RUNTIME_MODE", "offline")
    if runtime_mode not in {"online", "offline"}:
        raise SetupError("deploy/.env must define TANGLEARK_RUNTIME_MODE as online or offline")
    hostname = environment.get("TANGLEARK_HOSTNAME", "localhost")
    if not _HOSTNAME.fullmatch(hostname):
        raise SetupError("deploy/.env contains an invalid TANGLEARK_HOSTNAME")
    content_hostname = environment.get("TANGLEARK_CONTENT_HOSTNAME", "content.localhost")
    if not _HOSTNAME.fullmatch(content_hostname):
        raise SetupError("deploy/.env contains an invalid TANGLEARK_CONTENT_HOSTNAME")
    reload_command = environment.get("TANGLEARK_MANAGER_RELOAD_COMMAND")
    if reload_command:
        try:
            manager_command = parse_reload_command(reload_command)
        except ManagerError as error:
            raise SetupError(str(error)) from error
    else:
        manager_command = ("docker", "compose", "restart", "--no-deps", "kiwix")
    uses_sudo = Path(manager_command[0]).name == "sudo"
    no_new_privileges = "false" if uses_sudo else "true"
    restrict_suid_sgid = "false" if uses_sudo else "true"
    capability_line = (
        "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_SETGID CAP_SETUID\n" if uses_sudo else ""
    )
    arguments = [
        str(python),
        "-m",
        "tangleark",
        "manager",
        "serve",
        "--registry",
        str(root / "collections.yaml"),
        "--archive-root",
        str(plan.archive_root),
        "--staging-root",
        str(plan.staging_root),
        "--status-json",
        str(plan.status_root / "update.json"),
        "--audit-log",
        str(plan.status_root / "audit.jsonl"),
        "--unix-socket",
        str(plan.status_root / "manager.sock"),
        "--archive-origin",
        f"http://127.0.0.1:{plan.port}",
        "--archive-host-header",
        content_hostname,
        "--deploy-root",
        str(root / "deploy"),
        "--zimcheck",
        plan.zimcheck,
        "--project-root",
        str(root),
    ]
    if runtime_mode == "offline":
        arguments.append("--offline")
    writable_paths = [
        plan.archive_root,
        plan.staging_root,
        plan.status_root,
    ]
    if uses_sudo:
        writable_paths.append(Path("/run/sudo"))
    writable = " ".join(_systemd_quote(str(path)) for path in writable_paths)
    release_line = (
        f"Environment=TANGLEARK_RELEASE_COMMIT={release_commit}\n" if release_commit else ""
    )
    if release_tag:
        release_line += f"Environment=TANGLEARK_RELEASE_TAG={release_tag}\n"
    installed_at = release_installed_at or environment["TANGLEARK_RELEASE_INSTALLED_AT"]
    release_line += f"Environment=TANGLEARK_RELEASE_INSTALLED_AT={installed_at}\n"
    content = f"""[Unit]
Description=TangleArk library manager
After=network.target

[Service]
Type=simple
WorkingDirectory={_systemd_quote(str(root))}
EnvironmentFile={_systemd_quote(str(env_path))}
{release_line}ExecStart={" ".join(_systemd_quote(argument) for argument in arguments)}
Restart=on-failure
RestartSec=5
NoNewPrivileges={no_new_privileges}
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={writable}
{capability_line}RestrictSUIDSGID={restrict_suid_sgid}
LockPersonality=true

[Install]
WantedBy=default.target
"""
    atomic_write(service_path, content.encode(), mode=0o600)
    _install_software_update_units(
        plan,
        python=python,
        release_tag=release_tag or _installed_release_tag(),
        release_commit=release_commit or ("0" * 40),
        unit_root=service_path.parent,
        config_path=env_path,
        runtime_mode=runtime_mode,
        current_installed_at=installed_at,
    )
    return service_path


def _installed_release_tag() -> str:
    try:
        return f"v{version('tangleark')}"
    except PackageNotFoundError:
        return "v0.0.0"


def _install_software_update_units(
    plan: SetupPlan,
    *,
    python: Path,
    release_tag: str,
    release_commit: str,
    unit_root: Path,
    config_path: Path,
    runtime_mode: str,
    current_installed_at: str,
) -> None:
    """Install a separate restart-independent updater service and timer."""
    software_root = plan.status_root.parent / "software"
    trust_root = plan.status_root.parent / "trust"
    trust_key = trust_root / "release-signing-key.asc"
    if not trust_key.exists():
        key = _read_regular_optional(plan.project_root / ".github" / "release-signing-key.asc")
        if key is None:
            key = _read_regular_optional(
                Path(__file__).resolve().parents[2] / ".github" / "release-signing-key.asc"
            )
        if key is None:
            raise SetupError("release signing public key is missing")
        atomic_write(trust_key, key, mode=0o644)
    elif _read_regular_optional(trust_key) is None:
        raise SetupError("external release signing public key is not a regular file")
    arguments = [
        str(python),
        "-m",
        "tangleark",
        "software-update-helper",
        "--project-root",
        str(plan.project_root),
        "--status-root",
        str(plan.status_root),
        "--release-root",
        str(software_root),
        "--current-version",
        release_tag,
        "--current-commit",
        release_commit,
        "--current-installed-at",
        current_installed_at,
        "--trust-key",
        str(trust_key),
        "--config-path",
        str(config_path),
    ]
    writable_paths = (
        plan.status_root,
        software_root,
        # Atomic sibling-temp publication requires write access to the
        # containing directory.  This directory is dedicated to TangleArk's
        # three units, so the updater gains no authority over unrelated units.
        unit_root,
    )
    writable = " ".join(_systemd_quote(str(path)) for path in writable_paths)
    network_isolation = (
        "IPAddressDeny=any\nIPAddressAllow=localhost\n" if runtime_mode == "offline" else ""
    )
    service = f"""[Unit]
Description=TangleArk authenticated software updater
After=network-online.target

[Service]
Type=oneshot
WorkingDirectory={_systemd_quote(str(plan.project_root))}
ExecStart={" ".join(_systemd_quote(argument) for argument in arguments)}
NoNewPrivileges=true
PrivateTmp=true
{network_isolation}ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths={writable}
RestrictSUIDSGID=true
LockPersonality=true
"""
    timer = """[Unit]
Description=Check for authenticated TangleArk software releases

[Timer]
OnBootSec=5m
OnUnitActiveSec=24h
Persistent=true
Unit=tangleark-software-update.service

[Install]
WantedBy=timers.target
"""
    atomic_write(unit_root / "tangleark-software-update.service", service.encode(), mode=0o600)
    atomic_write(unit_root / "tangleark-software-update.timer", timer.encode(), mode=0o600)


def user_systemd_unit(user_config_root: Path | None = None) -> Path:
    """Return the grouped unit source outside systemd's user load hierarchy."""
    if user_config_root is not None:
        root = user_config_root
    else:
        configured = os.environ.get("XDG_CONFIG_HOME")
        root = Path(configured) if configured else Path.home() / ".config"
    if not root.is_absolute():
        raise SetupError("XDG_CONFIG_HOME must be absolute")
    if root.is_symlink():
        raise SetupError("XDG_CONFIG_HOME must not be a symlink")
    return root / "tangleark-managed" / "tangleark-manager.service"


def _legacy_user_systemd_unit_paths(unit_path: Path) -> tuple[Path, ...]:
    """Return the prior grouped source and legacy direct path for one unit."""
    if unit_path.parent.name != "tangleark-managed":
        return ()
    hierarchy = unit_path.parent.parent / "systemd" / "user"
    return hierarchy / "tangleark-managed" / unit_path.name, hierarchy / unit_path.name


def _link_user_units(manager_unit: Path, systemctl: str, cwd: Path, runner) -> None:
    """Transactionally replace legacy direct entries with grouped-source links."""
    del systemctl, cwd, runner
    if (
        not manager_unit.is_absolute()
        or manager_unit.name != "tangleark-manager.service"
        or manager_unit.parent.name != "tangleark-managed"
        or any(
            ancestor.name == "user" and ancestor.parent.name == "systemd"
            for ancestor in manager_unit.parents
        )
    ):
        raise SetupError("manager unit source path is unsafe")
    hierarchy = manager_unit.parent.parent / "systemd" / "user"
    backup_name = f".link-backup-{secrets.token_hex(16)}"
    source_fd = hierarchy_fd = prior_fd = backup_fd = None
    moved: list[tuple[int, str, str]] = []
    created: list[str] = []

    def move_existing(
        directory_fd: int | None, name: str, prefix: str, *, allow_symlink: bool
    ) -> None:
        nonlocal backup_fd
        if directory_fd is None:
            return
        try:
            info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        allowed = stat.S_ISREG(info.st_mode) or (allow_symlink and stat.S_ISLNK(info.st_mode))
        if not allowed:
            raise SetupError("legacy user unit entry is unsafe")
        if not moved:
            os.mkdir(backup_name, mode=0o700, dir_fd=source_fd)
            backup_fd = _open_directory_at(source_fd, backup_name)
        saved = f"{prefix}-{name}"
        os.rename(name, saved, src_dir_fd=directory_fd, dst_dir_fd=backup_fd)
        moved.append((directory_fd, name, saved))

    try:
        source_fd = _open_nofollow_directory(manager_unit.parent, create=False)
        for name in _MANAGED_USER_UNIT_NAMES:
            try:
                info = os.stat(name, dir_fd=source_fd, follow_symlinks=False)
            except OSError as error:
                raise SetupError("manager unit source set is incomplete") from error
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
                raise SetupError("manager unit source set is unsafe")
        hierarchy_fd = _open_nofollow_directory(hierarchy, create=True)
        try:
            prior_fd = _open_directory_at(hierarchy_fd, "tangleark-managed")
        except FileNotFoundError:
            prior_fd = None
        except OSError as error:
            raise SetupError("legacy grouped unit directory is unsafe") from error
        for name in _MANAGED_USER_UNIT_NAMES:
            _require_same_open_directory(
                manager_unit.parent, source_fd, "manager unit source directory"
            )
            _require_same_open_directory(hierarchy, hierarchy_fd, "user unit hierarchy")
            move_existing(prior_fd, name, "grouped", allow_symlink=False)
            move_existing(hierarchy_fd, name, "direct", allow_symlink=True)
        if moved:
            os.fsync(hierarchy_fd)
            os.fsync(backup_fd)
        for name in _MANAGED_USER_UNIT_NAMES:
            _require_same_open_directory(
                manager_unit.parent, source_fd, "manager unit source directory"
            )
            _require_same_open_directory(hierarchy, hierarchy_fd, "user unit hierarchy")
            source = manager_unit.parent / name
            os.symlink(str(source), name, dir_fd=hierarchy_fd)
            if not _is_expected_unit_link_at(hierarchy_fd, name, source):
                raise SetupError("systemctl did not create the expected user unit link")
            created.append(name)
        _require_same_open_directory(
            manager_unit.parent, source_fd, "manager unit source directory"
        )
        _require_same_open_directory(hierarchy, hierarchy_fd, "user unit hierarchy")
        os.fsync(hierarchy_fd)
    except Exception:
        rollback_failed = False
        try:
            if hierarchy_fd is not None:
                for name in reversed(created):
                    source = manager_unit.parent / name
                    if _is_expected_unit_link_at(hierarchy_fd, name, source):
                        os.unlink(name, dir_fd=hierarchy_fd)
                    else:
                        rollback_failed = True
            for destination_fd, name, saved in reversed(moved):
                try:
                    os.stat(name, dir_fd=destination_fd, follow_symlinks=False)
                except FileNotFoundError:
                    os.rename(
                        saved,
                        name,
                        src_dir_fd=backup_fd,
                        dst_dir_fd=destination_fd,
                    )
                else:
                    rollback_failed = True
            if moved:
                os.fsync(hierarchy_fd)
                os.fsync(backup_fd)
            if backup_fd is not None and not os.listdir(backup_fd):
                os.close(backup_fd)
                backup_fd = None
                os.rmdir(backup_name, dir_fd=source_fd)
                os.fsync(source_fd)
            if rollback_failed:
                raise SetupError("user unit link rollback found an unexpected replacement")
        except (OSError, SetupError) as rollback_error:
            raise SetupError("legacy user unit link rollback failed") from rollback_error
        raise
    else:
        for _destination_fd, _name, saved in moved:
            os.unlink(saved, dir_fd=backup_fd)
        if backup_fd is not None:
            os.fsync(backup_fd)
            os.close(backup_fd)
            backup_fd = None
            os.rmdir(backup_name, dir_fd=source_fd)
            os.fsync(source_fd)
        if prior_fd is not None:
            os.close(prior_fd)
            prior_fd = None
            try:
                os.rmdir("tangleark-managed", dir_fd=hierarchy_fd)
            except OSError as error:
                if error.errno not in {errno.ENOENT, errno.ENOTEMPTY}:
                    raise SetupError("legacy grouped unit directory is unsafe") from error
            else:
                os.fsync(hierarchy_fd)
    finally:
        for descriptor in (backup_fd, prior_fd, hierarchy_fd, source_fd):
            if descriptor is not None:
                os.close(descriptor)


def _is_expected_unit_link(destination: Path, source: Path) -> bool:
    """Return whether destination is exactly a symlink to the external source."""
    try:
        info = destination.lstat()
        target = Path(os.readlink(destination))
    except (OSError, ValueError):
        return False
    if not stat.S_ISLNK(info.st_mode):
        return False
    linked = target if target.is_absolute() else destination.parent / target
    return Path(os.path.abspath(linked)) == source


def _is_expected_unit_link_at(directory: int, name: str, source: Path) -> bool:
    """Check one link through an already trusted parent descriptor."""
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
        target = Path(os.readlink(name, dir_fd=directory))
    except (OSError, ValueError):
        return False
    if not stat.S_ISLNK(info.st_mode) or not target.is_absolute():
        return False
    return Path(os.path.abspath(target)) == source


def _open_directory_at(parent: int, name: str) -> int:
    """Open a child directory without following its final component."""
    return os.open(
        name,
        os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0),
        dir_fd=parent,
    )


def _require_same_open_directory(path: Path, descriptor: int, description: str) -> None:
    """Require a path to still identify the directory held by a descriptor."""
    reopened = None
    try:
        reopened = _open_nofollow_directory(path, create=False)
        held = os.fstat(descriptor)
        current = os.fstat(reopened)
        if (held.st_dev, held.st_ino) != (current.st_dev, current.st_ino):
            raise SetupError(f"{description} changed during unit linking")
    except OSError as error:
        raise SetupError(f"{description} changed during unit linking") from error
    finally:
        if reopened is not None:
            os.close(reopened)


def _require_real_directory_if_present(path: Path, description: str) -> None:
    """Reject a present non-directory or symlink before any child traversal."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    except OSError as error:
        raise SetupError(f"{description} is unsafe") from error
    if not stat.S_ISDIR(info.st_mode):
        raise SetupError(f"{description} is unsafe")


def _fsync_directory_nofollow(path: Path) -> None:
    """Durably sync one trusted directory without following a final symlink."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SetupError(f"unit directory is unsafe: {path}") from error
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write(destination: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Atomically publish bytes beside a destination without following symlinks."""
    target = destination if destination.is_absolute() else Path(os.path.abspath(destination))
    directory = _open_nofollow_directory(target.parent, create=True)
    temporary = f".{target.name}.{secrets.token_hex(16)}.tmp"
    descriptor: int | None = None
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(temporary, flags, mode, dir_fd=directory)
        os.fchmod(descriptor, mode)
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            written = os.write(descriptor, view[offset:])
            if written <= 0:
                raise SetupError(f"atomic write did not complete for {target.name}")
            offset += written
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        os.replace(temporary, target.name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    except OSError as error:
        raise SetupError(f"atomic write failed for {target.name}: {error}") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=directory)
        os.close(directory)


def _ensure_deployment_authorities(env_path: Path) -> dict[str, str]:
    """Persist fail-closed migration defaults before any service uses them."""
    environment = _read_env(env_path)
    changed = False
    if "TANGLEARK_RUNTIME_MODE" not in environment:
        environment["TANGLEARK_RUNTIME_MODE"] = "offline"
        changed = True
    if "TANGLEARK_COMPOSE_PROJECT" not in environment:
        environment["TANGLEARK_COMPOSE_PROJECT"] = "tangleark"
        changed = True
    if "TANGLEARK_RELEASE_INSTALLED_AT" not in environment:
        environment["TANGLEARK_RELEASE_INSTALLED_AT"] = datetime.now(UTC).isoformat()
        changed = True
    if environment["TANGLEARK_RUNTIME_MODE"] not in {"online", "offline"}:
        raise SetupError("TANGLEARK_RUNTIME_MODE must be online or offline")
    if not _COMPOSE_PROJECT.fullmatch(environment["TANGLEARK_COMPOSE_PROJECT"]):
        raise SetupError("TANGLEARK_COMPOSE_PROJECT is invalid")
    if not environment["TANGLEARK_RELEASE_INSTALLED_AT"]:
        raise SetupError("TANGLEARK_RELEASE_INSTALLED_AT is invalid")
    hostname = environment.get("TANGLEARK_HOSTNAME", "localhost").lower().rstrip(".")
    if hostname == "localhost":
        port = environment.get("TANGLEARK_PORT", "8080")
        local_defaults = {
            "TANGLEARK_BROWSER_CONTENT_ORIGIN": f"http://content.localhost:{port}",
            "TANGLEARK_BROWSER_MANAGER_URL": f"http://localhost:{port}/settings/",
            "TANGLEARK_CONTENT_HOSTNAME": "content.localhost",
            "TANGLEARK_MANAGER_ORIGIN": f"http://localhost:{port}",
        }
        for key, value in local_defaults.items():
            if key not in environment:
                environment[key] = value
                changed = True
    content_hostname = environment.get("TANGLEARK_CONTENT_HOSTNAME")
    content_origin = environment.get("TANGLEARK_BROWSER_CONTENT_ORIGIN")
    manager_url = environment.get("TANGLEARK_BROWSER_MANAGER_URL")
    manager_origin = environment.get("TANGLEARK_MANAGER_ORIGIN")
    remote_browser = hostname != "localhost"
    if remote_browser or manager_url is not None or manager_origin is not None:
        if not manager_origin:
            raise SetupError(
                "remote readiness requires TANGLEARK_MANAGER_ORIGIN for the trusted app origin"
            )
        if not content_hostname:
            raise SetupError(
                "readiness requires TANGLEARK_CONTENT_HOSTNAME for untrusted archive content"
            )
        if not _HOSTNAME.fullmatch(content_hostname):
            raise SetupError("readiness requires a valid TANGLEARK_CONTENT_HOSTNAME")
        if not content_origin:
            raise SetupError("readiness requires TANGLEARK_BROWSER_CONTENT_ORIGIN")
        try:
            validated_url, _prefix = validate_browser_manager_route(manager_url, manager_origin)
        except ManagerError as error:
            raise SetupError(f"remote Settings readiness failed: {error}") from error
        parsed = urlsplit(validated_url)
        parsed_content = urlsplit(content_origin)
        try:
            settings_port = parsed.port or (443 if parsed.scheme == "https" else 80)
            content_port = parsed_content.port or (443 if parsed_content.scheme == "https" else 80)
        except ValueError as error:
            raise SetupError("remote Settings readiness failed: invalid port") from error
        if (
            parsed_content.scheme not in {"http", "https"}
            or parsed_content.hostname is None
            or parsed_content.hostname.lower().rstrip(".") != content_hostname.lower().rstrip(".")
            or parsed_content.username is not None
            or parsed_content.password is not None
            or parsed_content.path not in {"", "/"}
            or parsed_content.query
            or parsed_content.fragment
            or content_port != settings_port
            or (
                parsed_content.scheme,
                parsed_content.hostname.lower().rstrip("."),
                content_port,
            )
            == (parsed.scheme, parsed.hostname.lower().rstrip("."), settings_port)
        ):
            raise SetupError(
                "readiness requires a trusted app/Settings origin distinct from archive content"
            )
        if remote_browser and (
            parsed.scheme != "https"
            or parsed.hostname is None
            or parsed.hostname.lower() != hostname
            or settings_port != 443
            or parsed_content.scheme != "https"
        ):
            raise SetupError(
                "remote readiness requires a trusted app/Settings origin "
                "distinct from archive content"
            )
    if changed:
        atomic_write(
            env_path,
            "".join(
                f"{key}={_env_value(value)}\n" for key, value in sorted(environment.items())
            ).encode(),
            mode=0o600,
        )
    return environment


def compose_invocation(
    project_root: Path,
    prefix: tuple[str, ...],
    *,
    env_path: Path | None = None,
    offline_amd64: bool = False,
    authenticated_rollback_commit: str | None = None,
) -> tuple[str, ...]:
    """Return a Compose prefix bound to the tracked file and explicit environment."""
    root = project_root.resolve()
    deploy = root / "deploy"
    env_file = (env_path or deploy / ".env").resolve()
    _require_regular_file(env_file, "deploy/.env")
    compose_files = validate_compose_files(
        root,
        offline_amd64=offline_amd64,
        authenticated_rollback_commit=authenticated_rollback_commit,
    )
    _reject_compose_injection(prefix)
    environment = _ensure_deployment_authorities(env_file)
    project_name = environment.get("TANGLEARK_COMPOSE_PROJECT")
    if not isinstance(project_name, str) or not _COMPOSE_PROJECT.fullmatch(project_name):
        raise SetupError("deploy/.env has no valid durable Compose project identity")
    command = (
        *prefix,
        "--project-name",
        project_name,
        "--env-file",
        str(env_file.resolve()),
    )
    for compose_file in compose_files:
        command = (*command, "--file", str(compose_file))
    return (
        *command,
        "--project-directory",
        str(deploy.resolve()),
    )


def validate_compose_files(
    project_root: Path,
    *,
    offline_amd64: bool = False,
    authenticated_rollback_commit: str | None = None,
) -> tuple[Path, ...]:
    """Authenticate the exact tracked or compiled Compose files selected for deployment."""
    root = project_root.resolve()
    deploy = root / "deploy"
    if deploy.is_symlink():
        raise SetupError("deploy directory must not be a symlink")
    if authenticated_rollback_commit is None:
        compose_digest = _RELEASE_COMPOSE_SHA256
    else:
        try:
            compose_digest = _ROLLBACK_COMPOSE_SHA256[authenticated_rollback_commit]
        except KeyError as error:
            raise SetupError("authenticated rollback commit is not Compose-compatible") from error
    selected = [(deploy / "compose.yaml", "deploy/compose.yaml", compose_digest)]
    if offline_amd64:
        selected.append(
            (
                deploy / "compose.offline.yaml",
                "deploy/compose.offline.yaml",
                _RELEASE_OFFLINE_COMPOSE_SHA256,
            )
        )
    for path, relative, digest in selected:
        _require_regular_file(path, relative)
        _require_reviewed_compose(root, path, relative, digest)
    return tuple(path.resolve() for path, _relative, _digest in selected)


def _assert_compose_identity_available(
    project_root: Path,
    prefix: tuple[str, ...],
    *,
    env_path: Path | None = None,
    allowed_config_paths: set[Path] | None = None,
) -> None:
    """Reject a durable Compose identity already owned by another config."""
    selected_env = (env_path or project_root / "deploy" / ".env").resolve()
    environment = _ensure_deployment_authorities(selected_env)
    identity = environment.get("TANGLEARK_COMPOSE_PROJECT")
    if not isinstance(identity, str) or not _COMPOSE_PROJECT.fullmatch(identity):
        raise SetupError("deploy/.env has no valid durable Compose project identity")
    _reject_compose_injection(prefix)
    try:
        result = subprocess.run(
            [*prefix, "ls", "--all", "--format", "json"],
            cwd=project_root,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        projects = json.loads(result.stdout or "[]")
    except (
        OSError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        json.JSONDecodeError,
    ) as error:
        raise SetupError("could not preflight durable Compose project identity") from error
    if not isinstance(projects, list):
        raise SetupError("Docker Compose project inventory is invalid")
    expected = (project_root / "deploy" / "compose.yaml").resolve()
    allowed = {path.resolve() for path in (allowed_config_paths or {expected})}
    if expected not in allowed:
        raise SetupError("active Compose config is outside the installation allowlist")
    allowed_sets: set[frozenset[Path]] = set()
    for base in (path for path in allowed if path.name == "compose.yaml"):
        allowed_sets.add(frozenset({base}))
        offline = base.with_name("compose.offline.yaml")
        if offline in allowed:
            allowed_sets.add(frozenset({base, offline}))
    for project in projects:
        if not isinstance(project, dict) or project.get("Name") != identity:
            continue
        configs = project.get("ConfigFiles", "")
        configured = (
            {Path(item.strip()).resolve() for item in configs.split(",") if item.strip()}
            if isinstance(configs, str)
            else set()
        )
        if frozenset(configured) not in allowed_sets:
            raise SetupError(
                f"Compose project identity {identity!r} belongs to another installation"
            )


def _validated_bind(address: str, *, dangerous_bind_override: bool) -> str:
    """Accept local unicast; wildcards and global addresses require explicit opt-in."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError as error:
        raise SetupError("bind address must be a concrete IP address") from error
    if getattr(parsed, "ipv4_mapped", None) is not None:
        raise SetupError("bind address must be loopback or a concrete unicast address")
    if parsed.is_loopback:
        return str(parsed)
    if parsed.is_unspecified:
        if dangerous_bind_override:
            return str(parsed)
        raise SetupError("wildcard bind requires the dangerous bind override")
    if parsed.is_multicast or parsed.is_reserved:
        raise SetupError("bind address must be loopback or a concrete unicast address")
    if parsed.is_global:
        if dangerous_bind_override:
            return str(parsed)
        raise SetupError("globally routable bind requires the dangerous bind override")
    if parsed.is_private or parsed.is_link_local:
        return str(parsed)
    raise SetupError("bind address must be loopback or a concrete unicast address")


def _require_regular_file(path: Path, description: str) -> None:
    try:
        info = path.lstat()
    except OSError as error:
        raise SetupError(f"{description} must be a regular file") from error
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise SetupError(f"{description} must be a regular file")


def _require_reviewed_compose(
    root: Path, compose_file: Path, relative: str, release_digest: str
) -> None:
    """Accept only tracked-clean or release-digest-bound Compose bytes."""
    git = shutil.which("git")
    if git:
        try:
            top = subprocess.run(
                [git, "rev-parse", "--show-toplevel"],
                cwd=root,
                check=False,
                capture_output=True,
                text=True,
            )
        except OSError as error:
            raise SetupError("could not determine Compose provenance") from error
        if top.returncode == 0:
            if Path(top.stdout.strip()).resolve() != root:
                raise SetupError("release project root must not be nested in another Git checkout")
            _require_tracked_compose(root, relative)
            return
    if _has_git_control_path(root):
        raise SetupError("release project root has ambiguous Git control metadata")
    if not re.fullmatch(r"[0-9a-f]{64}", release_digest):
        raise SetupError("release Compose digest is missing or invalid")
    digest = hashlib.sha256(_read_regular_bytes(compose_file)).hexdigest()
    if not secrets.compare_digest(digest, release_digest):
        raise SetupError(f"release {relative} does not match the authenticated release")


def _has_git_control_path(root: Path) -> bool:
    """Detect checkout metadata at the project root or any parent without following it."""
    for directory in (root, *root.parents):
        try:
            (directory / ".git").lstat()
        except FileNotFoundError:
            continue
        except OSError as error:
            raise SetupError("could not inspect Git control metadata") from error
        return True
    return False


def _require_tracked_compose(root: Path, relative: str) -> None:
    git = shutil.which("git")
    if not git:
        raise SetupError("git is required to verify the tracked Compose file")
    try:
        top = subprocess.run(
            [git, "rev-parse", "--show-toplevel"],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        tracked = subprocess.run(
            [git, "ls-files", "--error-unmatch", "--full-name", "--", relative],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
        )
        unchanged = subprocess.run(
            [
                git,
                "-c",
                "core.fsmonitor=",
                "-c",
                "diff.external=",
                "diff",
                "--quiet",
                "--no-ext-diff",
                "HEAD",
                "--",
                relative,
            ],
            cwd=root,
            check=False,
            capture_output=True,
        )
    except OSError as error:
        raise SetupError(f"{relative} must be a tracked Compose file") from error
    if (
        Path(top).resolve() != root
        or tracked.returncode != 0
        or tracked.stdout.strip() != relative
        or unchanged.returncode != 0
    ):
        raise SetupError(f"{relative} must be a tracked Compose file")


def _reject_compose_injection(prefix: tuple[str, ...]) -> None:
    if not prefix or prefix.count("compose") != 1:
        raise SetupError("Compose command must include exactly one compose marker")
    marker = prefix.index("compose")
    if prefix[marker + 1 :]:
        raise SetupError("Compose command must not include tokens after compose")
    for token in prefix:
        if _compose_token_injects(token):
            raise SetupError("Compose command must not set a file, env file, or project")


def _compose_token_injects(token: str) -> bool:
    long_names = ("file", "env-file", "project-directory", "project-name")
    if token in {"-f", "--file", "--env-file", "--project-directory", "--project-name"}:
        return True
    if token.startswith("-f") and token != "-f":
        return True
    return any(token.startswith(f"--{name}=") for name in long_names)


def _read_env(path: Path, *, unique: bool = False) -> dict[str, str]:
    try:
        text = _read_regular_bytes(path).decode("utf-8")
    except SetupError as error:
        if isinstance(error.__cause__, FileNotFoundError):
            return {}
        raise
    values: dict[str, str] = {}
    for line in text.splitlines():
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            if unique and (key in values or key != key.strip() or key.startswith("export ")):
                raise SetupError("ambiguous deployment settings")
            raw = value.strip()
            if raw.startswith('"') and raw.endswith('"'):
                try:
                    parsed = shlex.split(raw)
                except ValueError:
                    parsed = []
                values[key] = parsed[0] if len(parsed) == 1 else raw.strip('"')
            else:
                values[key] = raw
    return values


def _read_regular_optional(path: Path) -> bytes | None:
    try:
        return _read_regular_bytes(path)
    except SetupError as error:
        if isinstance(error.__cause__, FileNotFoundError):
            return None
        raise


def _read_regular_bytes(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SetupError(f"{path.name} must be a regular file") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise SetupError(f"{path.name} must be a regular file")
        chunks: list[bytes] = []
        while chunk := os.read(descriptor, 1024 * 1024):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _open_nofollow_directory(path: Path, *, create: bool) -> int:
    """Open each directory component by descriptor, refusing every symlink."""
    if not path.is_absolute():
        raise SetupError("atomic write directory must be absolute")
    normalized = Path(os.path.abspath(path))
    directory = os.open(normalized.anchor, os.O_RDONLY | os.O_DIRECTORY)
    try:
        flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
        for component in normalized.parts[1:]:
            try:
                opened = os.open(component, flags, dir_fd=directory)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(component, mode=0o700, dir_fd=directory)
                opened = os.open(component, flags, dir_fd=directory)
            os.close(directory)
            directory = opened
        return directory
    except (OSError, SetupError) as error:
        os.close(directory)
        if isinstance(error, SetupError):
            raise
        raise SetupError(f"atomic write directory is unsafe: {path.name}") from error


def _parse_compose_command(value: str) -> tuple[str, ...]:
    """Parse a Compose prefix without invoking a shell."""
    try:
        command = tuple(shlex.split(value))
    except ValueError as error:
        raise SetupError(f"invalid Compose command: {error}") from error
    if not command or command[0].startswith("-") or any(not item for item in command):
        raise SetupError("Compose command must name an executable command")
    return command


def _env_value(value: str) -> str:
    if any(character in value for character in " \t\n\r#\"'"):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def _systemd_quote(value: str) -> str:
    if any(unicodedata.category(character) == "Cc" for character in value):
        raise SetupError("systemd unit values must not contain control characters")
    if "$" in value:
        raise SetupError("systemd unit values must not contain U+0024 dollar signs")
    escaped = value.replace("%", "%%")
    if not escaped or any(character.isspace() or character in '\\"' for character in escaped):
        return '"' + escaped.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return escaped


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run(argv: list[str], *, cwd: Path) -> None:
    try:
        subprocess.run(argv, cwd=cwd, check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise SetupError(f"command failed: {' '.join(argv)}: {error}") from error
