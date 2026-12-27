"""Tests for turnkey host setup."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import tangleark.setup as setup_impl
from tangleark.setup import SetupError, configure, install_manager_service, preflight


def _extracted_release_tree(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "release"
    deploy = root / "deploy"
    deploy.mkdir(parents=True)
    reviewed = (Path(__file__).parents[1] / "deploy" / "compose.yaml").read_bytes()
    assert hashlib.sha256(reviewed).hexdigest() == setup_impl._RELEASE_COMPOSE_SHA256
    (deploy / "compose.yaml").write_bytes(reviewed)
    offline = (Path(__file__).parents[1] / "deploy" / "compose.offline.yaml").read_bytes()
    assert hashlib.sha256(offline).hexdigest() == setup_impl._RELEASE_OFFLINE_COMPOSE_SHA256
    (deploy / "compose.offline.yaml").write_bytes(offline)
    (deploy / ".env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    return root, deploy


def test_preflight_rejects_non_linux(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(setup_impl.platform, "system", lambda: "Darwin")
    with pytest.raises(SetupError, match="Linux"):
        preflight(tmp_path, tmp_path / "archive")


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_preflight_missing_user_service_leaves_host_untouched(tmp_path, monkeypatch, machine):
    """An installed systemctl does not guarantee a reachable user manager."""
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "machine", lambda: machine)
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")

    def inspect(argv, **kwargs):
        if argv[:2] == ["/usr/bin/systemctl", "--user"]:
            raise subprocess.CalledProcessError(1, argv)
        return SimpleNamespace(stdout="zim-tools 3.8.0", stderr="")

    monkeypatch.setattr(subprocess, "run", inspect)
    with pytest.raises(SetupError, match="systemctl"):
        preflight(tmp_path, tmp_path / "new" / "archive", minimum_free_bytes=0)
    assert not list(tmp_path.iterdir())


@pytest.fixture
def linux_host(monkeypatch):
    """Isolate command execution, disk capacity and TCP checks from the host."""
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    run = MagicMock(return_value=SimpleNamespace(stdout="zim-tools 3.8.0", stderr=""))
    usage = MagicMock(return_value=SimpleNamespace(free=10_000_000_000))
    sock = MagicMock()
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(shutil, "disk_usage", usage)
    monkeypatch.setattr(setup_impl.socket, "socket", sock)
    return SimpleNamespace(run=run, usage=usage, probe=sock.return_value.__enter__.return_value)


def test_preflight_validates_docker_architecture_and_space(tmp_path: Path, linux_host) -> None:
    """Successful inspection leaves even nested destinations absent."""
    plan = preflight(tmp_path, tmp_path / "new" / "archive")
    assert plan.architecture == "x86_64"
    assert plan.free_bytes == 10_000_000_000
    assert plan.zimcheck == "/usr/bin/zimcheck"
    linux_host.usage.assert_called_once_with(tmp_path.resolve())
    linux_host.probe.bind.assert_called_once_with(("127.0.0.1", 8080))
    linux_host.probe.listen.assert_not_called()
    assert [call.args[0] for call in linux_host.run.call_args_list] == [
        ["/usr/bin/zimcheck", "--version"],
        ["/usr/bin/systemctl", "--user", "show", "--property=Version"],
        ["/usr/bin/uv", "--version"],
        ["/usr/bin/docker", "compose", "version"],
    ]
    privileged = preflight(
        tmp_path,
        tmp_path / "archive",
        compose_command="sudo -n /usr/bin/docker compose",
    )
    assert privileged.compose_command_explicit is True
    linux_host.run.assert_any_call(
        ["/usr/bin/sudo", "-n", "/usr/bin/docker", "compose", "version"],
        cwd=tmp_path.resolve(),
        check=True,
        timeout=10,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("tool", ["uv", "systemctl", "docker", "zimcheck"])
def test_preflight_missing_tool(tmp_path, linux_host, monkeypatch, tool):
    """Missing prerequisites prevent directory creation."""
    monkeypatch.setattr(shutil, "which", lambda name: None if name == tool else name)
    with pytest.raises(SetupError, match=f"(?i){tool}"):
        preflight(tmp_path, tmp_path / "archive")
    assert not list(tmp_path.iterdir())


def test_preflight_old_python(tmp_path, linux_host, monkeypatch):
    """Reject an unsupported interpreter before running external tools."""
    monkeypatch.setattr(sys, "version_info", (3, 10))
    with pytest.raises(SetupError, match="Python"):
        preflight(tmp_path, tmp_path / "archive")
    linux_host.run.assert_not_called()


def test_preflight_busy_listener(tmp_path, linux_host):
    """An occupied IPv6 browser endpoint prevents setup."""
    linux_host.probe.bind.side_effect = OSError("busy")
    with pytest.raises(SetupError, match="listener"):
        preflight(tmp_path, tmp_path / "archive", bind_address="::1", port=9000)
    linux_host.probe.bind.assert_called_once_with(("::1", 9000))
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "case",
    [
        "owned",
        "foreign",
        "wrong-config",
        "wrong-port",
        "wrong-address",
        "wrong-archive",
        "wrong-caddy",
        "stopped",
        "duplicate",
        "extra",
        "missing",
        "invalid",
        "timeout",
        "remote",
        "denied",
        "changed-env",
        "duplicate-env",
        "changed-compose",
        "no-env",
    ],
)
def test_preflight_occupied_rerun(tmp_path, linux_host, monkeypatch, case):
    """Only the exact running installation may reuse a busy endpoint without writes."""
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    root, deploy = _extracted_release_tree(tmp_path)
    archive = root / "archive"
    archive.mkdir()
    (archive / "existing.zim").write_bytes(b"preserve")
    env = deploy / ".env"
    env.unlink()
    fixture = root / "tests" / "fixtures" / "tangleark_fixture.zim"
    fixture.parent.mkdir(parents=True)
    fixture.write_bytes(b"demo")
    monkeypatch.setattr(setup_impl, "_FIXTURE_SHA256", hashlib.sha256(b"demo").hexdigest())
    configure(preflight(root, archive))
    project = setup_impl._read_env(env)["TANGLEARK_COMPOSE_PROJECT"]
    config = str(deploy / "compose.yaml")
    binding = {"HostIp": "127.0.0.1", "HostPort": "8080"}
    mount = {"Type": "bind", "Source": str(archive), "Destination": "/data", "RW": False}
    caddyfile = {
        "Type": "bind",
        "Source": str(deploy / "Caddyfile"),
        "Destination": "/etc/caddy/Caddyfile",
        "RW": False,
    }
    caddy = ["running", project, config, "caddy", {"8080/tcp": [binding]}, [caddyfile]]
    kiwix = ["running", project, config, "kiwix", {}, [mount]]
    if case == "foreign":
        caddy[1] = "foreign"
    elif case == "wrong-config":
        kiwix[2] = "/other/compose.yaml"
    elif case == "wrong-port":
        binding["HostPort"] = "8081"
    elif case == "wrong-address":
        binding["HostIp"] = "0.0.0.0"
    elif case == "wrong-caddy":
        caddyfile["Source"] = "/other/Caddyfile"
    elif case == "wrong-archive":
        mount["Source"] = "/elsewhere"
    elif case == "stopped":
        caddy[0] = "exited"
    elif case == "duplicate":
        kiwix = caddy
    elif case == "changed-env":
        env.write_text(env.read_text().replace("TANGLEARK_PORT=8080", "TANGLEARK_PORT=9000"))
    elif case == "duplicate-env":
        env.write_text("TANGLEARK_PORT=9000\n" + env.read_text())
    elif case == "changed-compose":
        Path(config).write_text("services: {}")
    elif case == "no-env":
        env.unlink()

    def inspect(argv, **kwargs):
        if argv[-1] in {"version", "--version", "--property=Version"}:
            return SimpleNamespace(stdout="zim-tools 3.8.0", stderr="")
        assert case != "denied"
        assert argv[0] == "/usr/bin/docker" and kwargs["timeout"] == 10
        if argv[1:3] == ["context", "inspect"]:
            output = "tcp://remote" if case == "remote" else "unix:///var/run/docker.sock"
        elif argv[3] == "ps":
            assert argv[1:3] == ["--host", "unix:///var/run/docker.sock"]
            assert argv[-1] == f"label=com.docker.compose.project={project}"
            output = "\n".join(c * 64 for c in {"extra": "abc", "missing": "a"}.get(case, "ab"))
        else:
            assert argv[1:4] == ["--host", "unix:///var/run/docker.sock", "container"]
            assert argv[4:6] == ["inspect", "--format"]
            assert argv[-2:] == ["a" * 64, "b" * 64]
            if case == "timeout":
                raise subprocess.TimeoutExpired(argv, 10)
            output = "?" if case == "invalid" else json.dumps(caddy) + "\n" + json.dumps(kiwix)
        return SimpleNamespace(stdout=output)

    def snapshot():
        return {
            p: (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
            for p in root.rglob("*")
        }

    before = snapshot()
    linux_host.run.side_effect = inspect
    code = errno.EACCES if case == "denied" else errno.EADDRINUSE
    linux_host.probe.bind.side_effect = OSError(code, "bind failed")
    if case == "owned":
        assert preflight(root, archive).archive_root == archive
    else:
        with pytest.raises(SetupError):
            preflight(root, archive)
    assert snapshot() == before


def test_preflight_storage_blockers(tmp_path, linux_host):
    """Reject insufficient space and preserve obstructing staging files."""
    linux_host.usage.return_value.free = 1
    with pytest.raises(SetupError, match="insufficient"):
        preflight(tmp_path, tmp_path / "archive")
    assert not list(tmp_path.iterdir())
    staging = tmp_path / "staging"
    staging.write_bytes(b"keep")
    with pytest.raises(SetupError, match="directory"):
        preflight(tmp_path, tmp_path / "archive")
    assert staging.read_bytes() == b"keep"
    assert not (tmp_path / "archive").exists()


@pytest.mark.parametrize("tool", ["uv", "docker"])
def test_preflight_broken_tool(tmp_path, linux_host, tool):
    """Bounded command probes fail closed on timeout."""

    def inspect(argv, **kwargs):
        if argv[0] == f"/usr/bin/{tool}":
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        return SimpleNamespace(stdout="zim-tools 3.8.0", stderr="")

    linux_host.run.side_effect = inspect
    with pytest.raises(SetupError, match=tool):
        preflight(tmp_path, tmp_path / "archive")
    assert not list(tmp_path.iterdir())


def test_preflight_rejects_unpinned_zimcheck(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(setup_impl.platform, "system", lambda: "Linux")
    monkeypatch.setattr(setup_impl.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(setup_impl.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        setup_impl.subprocess,
        "run",
        lambda argv, **kwargs: SimpleNamespace(stdout="zim-tools 3.8.0-dev", stderr=""),
    )

    with pytest.raises(SetupError, match=r"pinned zim-tools 3\.8\.0"):
        preflight(tmp_path, tmp_path / "archive")


@pytest.mark.parametrize("execute", [False, True])
def test_setup_preview_before_configuration(tmp_path, linux_host, monkeypatch, execute):
    root = tmp_path.resolve()
    config = root / "config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    deploy = root / "deploy"
    deploy.mkdir()
    env = deploy / ".env"
    env.write_text("PRIVATE=existing-secret\n", encoding="utf-8")
    env.chmod(0o600)
    plan = preflight(
        root,
        root / "data" / "archive",
        minimum_free_bytes=1234567,
        bind_address="192.0.2.1",
        port=8123,
        compose_command="sudo -n /usr/bin/docker --context private-context compose",
    )
    linux_host.run.reset_mock()
    linux_host.usage.reset_mock()
    linux_host.probe.reset_mock()
    monkeypatch.setattr(setup_impl, "_read_env", MagicMock(side_effect=AssertionError))
    monkeypatch.setattr(setup_impl, "atomic_write", MagicMock(side_effect=AssertionError))
    monkeypatch.setattr(setup_impl.secrets, "token_hex", MagicMock(side_effect=AssertionError))
    before = env.stat()
    text = setup_impl.preview_setup(plan, execute=execute, hostname="ark.example.test")

    assert "ark.example.test" in text and "192.0.2.1" in text and "8123" in text
    assert "share one filesystem" in text
    assert text.count("1234567 bytes") == text.count("10000000000 bytes") == 1
    assert "sizes are unknown" in text
    for path in (plan.archive_root, plan.staging_root, plan.status_root, env):
        assert str(path) in text
    assert "umask" in text and "0600" in text
    assert "tangleark_fixture.zim" in text and "0644" in text and "only if no *.zim" in text
    assert "existing-secret" not in text and "private-context" not in text
    if execute:
        assert "configure and start" in text
        assert "beyond this host" in text and "through sudo" in text
        assert "pull pinned images" in text and "Kiwix and Caddy" in text
        assert str(deploy / "trust" / "release-signing-key.asc") in text
        assert str(config / "tangleark-managed") in text
        assert str(config / "systemd" / "user") in text
        assert "0700" in text and "Enable and start" in text
        for name in setup_impl._MANAGED_USER_UNIT_NAMES:
            assert name in text
    else:
        assert "configure only" in text and "No image pulls" in text
        assert "sudo" not in text and "pull pinned images" not in text
        assert "release-signing-key" not in text and str(config) not in text
        assert all(name not in text for name in setup_impl._MANAGED_USER_UNIT_NAMES)

    linux_host.run.assert_not_called()
    linux_host.usage.assert_not_called()
    linux_host.probe.bind.assert_not_called()
    assert set(root.rglob("*")) == {deploy, env}
    assert env.stat() == before
    assert env.read_text(encoding="utf-8") == "PRIVATE=existing-secret\n"


def test_preview_independent_reload_permissions(tmp_path, linux_host, monkeypatch):
    root = tmp_path.resolve()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(root / "config"))
    plan = preflight(root, root / "archive")
    assert plan.compose_command == ("/usr/bin/docker", "compose")
    env = root / "deploy" / ".env"
    env.parent.mkdir()
    contents = (
        'TANGLEARK_MANAGER_RELOAD_COMMAND="sudo -n /usr/bin/docker compose restart '
        '--no-deps kiwix"\nPRIVATE=hidden-value\n'
    )
    env.write_text(contents, encoding="utf-8")
    before = env.stat()
    with monkeypatch.context() as guard:
        for target in ("builtins.open", "io.open", "os.open"):
            guard.setattr(target, MagicMock(side_effect=AssertionError))
        guard.setattr(setup_impl, "_read_env", MagicMock(side_effect=AssertionError))
        guard.setattr(setup_impl, "atomic_write", MagicMock(side_effect=AssertionError))
        configure_only = setup_impl.preview_setup(plan)
        execute = setup_impl.preview_setup(plan, execute=True)

    assert "Compose will run through sudo" not in execute
    assert "If the existing manager reload command uses sudo" in execute
    for detail in (
        "/run/sudo",
        "NoNewPrivileges=false",
        "RestrictSUIDSGID=false",
        "CAP_DAC_OVERRIDE",
        "CAP_SETGID",
        "CAP_SETUID",
    ):
        assert detail in execute and detail not in configure_only
    assert "manager reload command" not in configure_only
    for text in (configure_only, execute):
        assert "hidden-value" not in text and "/usr/bin/docker" not in text
        assert "--no-deps" not in text and "TANGLEARK_MANAGER_RELOAD_COMMAND" not in text
    assert set(root.rglob("*")) == {env.parent, env}
    assert env.stat() == before
    assert env.read_text(encoding="utf-8") == contents


def test_preview_uses_plan_snapshot_and_escapes_paths(tmp_path, linux_host, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", "invalid-relative-path")
    plan = preflight(tmp_path, tmp_path / "new\nline" / "archive", minimum_free_bytes=0)
    text = setup_impl.preview_setup(plan)
    assert "required: 0 bytes" in text
    assert r"new\nline" in text
    assert "new\nline" not in text
    with pytest.raises(SetupError, match="XDG_CONFIG_HOME"):
        setup_impl.preview_setup(plan, execute=True)
    with pytest.raises(SetupError, match="hostname"):
        setup_impl.preview_setup(plan, hostname="bad\nhost")
    assert not list(tmp_path.iterdir())


def test_configure_is_idempotent_without_generating_settings_credentials(
    tmp_path: Path, monkeypatch
) -> None:
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    (deploy / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    fixture = tmp_path / "tests" / "fixtures" / "tangleark_fixture.zim"
    fixture.parent.mkdir(parents=True)
    fixture.write_bytes(b"fixture")
    monkeypatch.setattr(setup_impl, "_FIXTURE_SHA256", hashlib.sha256(b"fixture").hexdigest())
    archive = tmp_path / "archive"
    plan = setup_impl.SetupPlan(
        project_root=tmp_path,
        archive_root=archive,
        staging_root=tmp_path / "staging",
        status_root=deploy / "status",
        bind_address="127.0.0.1",
        port=8080,
        architecture="x86_64",
        free_bytes=10_000,
        docker="docker",
        systemctl="systemctl",
    )

    path = configure(plan)
    first = path.read_text(encoding="utf-8")
    configure(plan)

    assert path.read_text(encoding="utf-8") == first
    assert "TANGLEARK_MANAGER_TOKEN=" not in first
    assert "TANGLEARK_RUNTIME_MODE=online" in first
    compose_identity = next(
        line.split("=", 1)[1]
        for line in first.splitlines()
        if line.startswith("TANGLEARK_COMPOSE_PROJECT=")
    )
    assert compose_identity.startswith("tangleark-")
    assert "TANGLEARK_ROUTE_IDENTITY=" not in first
    assert f"TANGLEARK_STAGING_PATH={tmp_path / 'staging'}" in first
    assert path.stat().st_mode & 0o777 == 0o600
    assert (archive / "tangleark_fixture.zim").read_bytes() == b"fixture"
    assert not (deploy / "private" / "settings-auth.json").exists()

    path.write_text(
        "\n".join(
            line
            for line in first.splitlines()
            if not line.startswith(("TANGLEARK_RUNTIME_MODE=", "TANGLEARK_COMPOSE_PROJECT="))
        )
        + "\n",
        encoding="utf-8",
    )
    configure(plan)
    migrated = path.read_text(encoding="utf-8")
    assert "TANGLEARK_RUNTIME_MODE=offline" in migrated
    assert "TANGLEARK_COMPOSE_PROJECT=tangleark" in migrated

    retired_sharing_values = {
        "TANGLEARK_ROUTE_IDENTITY": f"ta1_{'x' * 43}",
        "TANGLEARK_CLOUDFLARE_HOSTNAME": "ark.example.com",
        "TANGLEARK_CLOUDFLARE_TUNNEL_TOKEN": "x" * 40,
        "TANGLEARK_CLOUDFLARE_ACCESS_CLIENT_ID": "service-id",
        "TANGLEARK_CLOUDFLARE_ACCESS_CLIENT_SECRET": "service-secret",
    }
    with path.open("a", encoding="utf-8") as stream:
        for name, value in retired_sharing_values.items():
            stream.write(f"{name}={value}\n")
        stream.write("TANGLEARK_BROWSER_MANAGER_URL=https://settings.ark.example.test/settings/\n")
        stream.write("TANGLEARK_BROWSER_CONTENT_ORIGIN=https://content.ark.example.test\n")
        stream.write("TANGLEARK_CONTENT_HOSTNAME=content.ark.example.test\n")
        stream.write("TANGLEARK_MANAGER_ORIGIN=https://settings.ark.example.test\n")
        stream.write('TANGLEARK_COMPOSE_COMMAND="sudo -n /usr/bin/docker compose"\n')
        stream.write(
            'TANGLEARK_MANAGER_RELOAD_COMMAND="sudo -n /usr/bin/docker compose restart '
            '--no-deps kiwix"\n'
        )
    configure(plan, hostname="ark.example.test")
    configured = path.read_text(encoding="utf-8")
    for name in retired_sharing_values:
        assert f"{name}=" not in configured
    assert "TANGLEARK_BROWSER_MANAGER_URL=https://settings.ark.example.test/settings/" in configured
    assert "TANGLEARK_MANAGER_ORIGIN=https://settings.ark.example.test" in configured
    assert "TANGLEARK_CONTENT_HOSTNAME=content.ark.example.test" in configured
    assert "TANGLEARK_BROWSER_CONTENT_ORIGIN=https://content.ark.example.test" in configured
    assert 'TANGLEARK_COMPOSE_COMMAND="sudo -n /usr/bin/docker compose"' in configured
    assert (
        'TANGLEARK_MANAGER_RELOAD_COMMAND="sudo -n /usr/bin/docker compose restart '
        '--no-deps kiwix"' in configured
    )


@pytest.mark.parametrize("active", [False, True], ids=["nested-only", "active"])
def test_retry_env_publication_preserves_library(tmp_path, linux_host, monkeypatch, active):
    """A failed migration and repeated retries must retain snapshots and active hard links."""
    root, deploy = _extracted_release_tree(tmp_path)
    source = Path(__file__).parent / "fixtures" / "tangleark_fixture.zim"
    packaged = root / "tests" / "fixtures" / source.name
    packaged.parent.mkdir(parents=True)
    shutil.copyfile(source, packaged)
    archive = root / "archive"
    for version in ("v1", "v2"):
        folder = archive / "books" / version
        folder.mkdir(parents=True)
        zim = folder / "books.zim"
        zim.write_bytes(version.encode())
        zim.chmod(0o444)
        (folder / "manifest.json").write_text(json.dumps({"version": version}))
    if active:
        (archive / "active-books.zim").hardlink_to(archive / "books/v2/books.zim")

    def library_snapshot():
        return {
            path.relative_to(archive): (
                path.stat().st_ino,
                path.stat().st_mode,
                path.read_bytes() if path.is_file() else None,
            )
            for path in archive.rglob("*")
        }

    before = library_snapshot()
    env = deploy / ".env"
    env.write_bytes(b"TANGLEARK_RUNTIME_MODE=offline\nTANGLEARK_COMPOSE_PROJECT=books\n")
    env.chmod(0o600)
    original = env.read_bytes()
    replace = os.replace

    def interrupt(src, dst, **kwargs):
        if dst == env.name:
            raise OSError(errno.EIO, "interrupted env publication")
        return replace(src, dst, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(os, "replace", interrupt)
        with pytest.raises(SetupError, match="interrupted env publication"):
            configure(preflight(root, archive))

    assert env.read_bytes() == original
    assert env.stat().st_mode & 0o777 == 0o600
    assert not list(deploy.glob("*.tmp"))
    assert library_snapshot() == before

    assert configure(preflight(root, archive)) == env
    configured = env.read_bytes()
    values = setup_impl._read_env(env)
    assert values["TANGLEARK_RUNTIME_MODE"] == "offline"
    assert values["TANGLEARK_COMPOSE_PROJECT"] == "books"
    assert values["TANGLEARK_ARCHIVE_PATH"] == str(archive.resolve())
    assert library_snapshot() == before
    assert configure(preflight(root, archive)) == env
    assert env.read_bytes() == configured
    assert env.stat().st_mode & 0o777 == 0o600
    assert library_snapshot() == before


def test_configure_retries_interrupted_fixture_install(
    tmp_path: Path, linux_host, monkeypatch
) -> None:
    """Simulate failed fixture publication after .env has been committed."""
    root, deploy = _extracted_release_tree(tmp_path)
    env = deploy / ".env"
    env.unlink()
    source = Path(__file__).parent / "fixtures" / "tangleark_fixture.zim"
    packaged = root / "tests" / "fixtures" / source.name
    packaged.parent.mkdir(parents=True)
    shutil.copyfile(source, packaged)
    archive = root / "archive"
    fixture = archive / source.name
    # An existing ZIM would intentionally suppress demo installation.
    library = archive / "library" / "metadata.json"
    library.parent.mkdir(parents=True)
    library.write_bytes(b'{"preserve":true}')
    library.chmod(0o640)
    plan = preflight(root, archive)
    replace = os.replace

    def interrupt_publish(src, dst, **kwargs):
        if dst == fixture.name:
            assert env.is_file()
            raise OSError(errno.EIO, "simulated fixture interruption")
        return replace(src, dst, **kwargs)

    with monkeypatch.context() as fault:
        fault.setattr(os, "replace", interrupt_publish)
        with pytest.raises(SetupError, match="simulated fixture interruption"):
            configure(plan)

    assert not fixture.exists()
    assert set(archive.iterdir()) == {library.parent}
    configured = env.read_bytes()
    project = setup_impl._read_env(env)["TANGLEARK_COMPOSE_PROJECT"]
    assert project.startswith("tangleark-")

    def assert_preserved():
        assert env.read_bytes() == configured
        assert env.stat().st_mode & 0o777 == 0o600
        assert library.read_bytes() == b'{"preserve":true}'
        assert library.stat().st_mode & 0o777 == 0o640

    assert_preserved()
    for _ in range(2):
        assert configure(plan) == env
        assert_preserved()
        assert set(archive.iterdir()) == {library.parent, fixture}
        assert fixture.stat().st_mode & 0o777 == 0o644
        assert hashlib.sha256(fixture.read_bytes()).hexdigest() == setup_impl._FIXTURE_SHA256


@pytest.mark.parametrize("seed_env", [False, True], ids=["absent", "seeded"])
def test_configure_rejects_corrupt_existing_fixture(
    tmp_path: Path, monkeypatch, seed_env: bool
) -> None:
    """Reject corruption before touching configuration or the existing library."""
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    (deploy / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    source = tmp_path / "tests" / "fixtures" / "tangleark_fixture.zim"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"reviewed")
    monkeypatch.setattr(
        setup_impl,
        "_FIXTURE_SHA256",
        hashlib.sha256(b"reviewed").hexdigest(),
    )
    archive = tmp_path / "archive"
    archive.mkdir()
    fixture = archive / "tangleark_fixture.zim"
    fixture.write_bytes(b"corrupt")
    library = archive / "library" / "other.zim"
    library.parent.mkdir()
    library.write_bytes(b"unrelated")
    env = deploy / ".env"
    if seed_env:
        env.write_bytes(b"TANGLEARK_RUNTIME_MODE=offline\n")
        env.chmod(0o640)
    plan = setup_impl.SetupPlan(
        project_root=tmp_path,
        archive_root=archive,
        staging_root=tmp_path / "staging",
        status_root=deploy / "status",
        bind_address="127.0.0.1",
        port=8080,
        architecture="x86_64",
        free_bytes=10_000,
        docker="docker",
        systemctl="systemctl",
    )

    def snapshot():
        return {
            path.relative_to(tmp_path): (
                path.stat().st_mode,
                path.read_bytes() if path.is_file() else None,
            )
            for path in tmp_path.rglob("*")
        }

    before = snapshot()
    with monkeypatch.context() as guard:
        mkdir = MagicMock()
        write = MagicMock()
        guard.setattr(Path, "mkdir", mkdir)
        guard.setattr(setup_impl, "atomic_write", write)
        with pytest.raises(SetupError, match="installed fixture digest"):
            configure(plan)
        with pytest.raises(SetupError, match="installed fixture digest"):
            setup_impl.install_fixture(plan)
        mkdir.assert_not_called()
        write.assert_not_called()
    assert snapshot() == before

    fixture.write_bytes(b"reviewed")
    assert configure(plan) == env
    configured = snapshot()
    assert configure(plan) == env
    assert snapshot() == configured
    assert library.read_bytes() == b"unrelated"
    assert fixture.read_bytes() == b"reviewed"


def test_start_uses_only_images_pulled_during_the_validated_phase(
    tmp_path: Path, monkeypatch
) -> None:
    observed: list[tuple[list[str], Path]] = []
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    (deploy / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    (deploy / ".env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    (deploy / "compose.override.yml").write_text("token: HOSTILE\n", encoding="utf-8")
    subprocess.run(["git", "init", "--initial-branch=main"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.invalid"], cwd=tmp_path, check=True
    )
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "deploy/compose.yaml"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-m", "seed"], cwd=tmp_path, check=True)
    plan = setup_impl.SetupPlan(
        project_root=tmp_path,
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        status_root=deploy / "status",
        bind_address="127.0.0.1",
        port=8080,
        architecture="x86_64",
        free_bytes=10_000,
        docker="docker",
        systemctl="systemctl",
    )
    manager_unit = tmp_path / "config" / "tangleark-managed" / "tangleark-manager.service"
    manager_unit.parent.mkdir(parents=True)
    for name in (
        "tangleark-manager.service",
        "tangleark-software-update.service",
        "tangleark-software-update.timer",
    ):
        source = manager_unit.parent / name
        source.write_text("unit\n", encoding="utf-8")
        source.chmod(0o600)
    hierarchy = tmp_path / "config" / "systemd" / "user"
    hierarchy.mkdir(parents=True)

    def run(argv: list[str], cwd: Path) -> None:
        observed.append((argv, cwd))
        if argv[1:3] == ["--user", "link"]:
            source = Path(argv[-1])
            (hierarchy / source.name).symlink_to(source)

    monkeypatch.setattr(setup_impl, "_run", run)
    installed: list[str | None] = []

    def install_service(plan, *, release_commit=None):
        installed.append(release_commit)
        return manager_unit

    monkeypatch.setattr(setup_impl, "install_manager_service", install_service)
    monkeypatch.setattr(setup_impl, "_assert_compose_identity_available", lambda *_args: None)

    setup_impl.start(plan)

    expected_commit = subprocess.run(
        ["git", "rev-parse", "--verify", "HEAD^{commit}"],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert installed == [expected_commit]

    compose = [
        "docker",
        "compose",
        "--project-name",
        "tangleark",
        "--env-file",
        str((deploy / ".env").resolve()),
        "--file",
        str((deploy / "compose.yaml").resolve()),
        "--project-directory",
        str(deploy.resolve()),
    ]
    assert ([*compose, "up", "-d", "--wait", "--pull", "never"], deploy) in observed
    assert all("HOSTILE" not in " ".join(command) for command, _cwd in observed)
    assert observed[-3] == (
        ["systemctl", "--user", "enable", "--now", "tangleark-manager.service"],
        tmp_path,
    )
    assert observed[-2] == (
        ["systemctl", "--user", "enable", "--now", "tangleark-software-update.timer"],
        tmp_path,
    )
    assert observed[-1] == (
        ["systemctl", "--user", "is-active", "--quiet", "tangleark-manager.service"],
        tmp_path,
    )


@pytest.mark.parametrize(
    "lines",
    [
        ["TANGLEARK_HOSTNAME=ark.example.test"],
        [
            "TANGLEARK_HOSTNAME=ark.example.test",
            "TANGLEARK_MANAGER_ORIGIN=https://ark.example.test",
            "TANGLEARK_BROWSER_MANAGER_URL=https://localhost/settings/",
        ],
        [
            "TANGLEARK_HOSTNAME=ark.example.test",
            "TANGLEARK_MANAGER_ORIGIN=https://ark.example.test",
            "TANGLEARK_BROWSER_MANAGER_URL=https://ark.example.test/",
        ],
        [
            "TANGLEARK_HOSTNAME=ark.example.test",
            "TANGLEARK_MANAGER_ORIGIN=https://settings.ark.example.test",
            "TANGLEARK_BROWSER_MANAGER_URL=https://other.ark.example.test/settings/",
        ],
        [
            "TANGLEARK_HOSTNAME=ark.example.test",
            "TANGLEARK_MANAGER_ORIGIN=http://ark.example.test",
            "TANGLEARK_BROWSER_MANAGER_URL=http://ark.example.test/settings/",
        ],
        [
            "TANGLEARK_HOSTNAME=ark.example.test",
            "TANGLEARK_CONTENT_HOSTNAME=ark.example.test",
            "TANGLEARK_BROWSER_CONTENT_ORIGIN=https://ark.example.test",
            "TANGLEARK_MANAGER_ORIGIN=https://ark.example.test",
            "TANGLEARK_BROWSER_MANAGER_URL=https://ark.example.test/settings/",
        ],
    ],
)
def test_remote_readiness_fails_without_exact_distinct_origin_settings_route(
    tmp_path: Path, lines: list[str]
) -> None:
    env_path = tmp_path / ".env"
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    with pytest.raises(SetupError, match="readiness"):
        setup_impl._ensure_deployment_authorities(env_path)


def test_remote_readiness_accepts_a_distinct_external_https_origin(tmp_path: Path) -> None:
    env_path = tmp_path / ".env"
    env_path.write_text(
        "TANGLEARK_HOSTNAME=ark.example.test\n"
        "TANGLEARK_CONTENT_HOSTNAME=content.ark.example.test\n"
        "TANGLEARK_BROWSER_CONTENT_ORIGIN=https://content.ark.example.test\n"
        "TANGLEARK_MANAGER_ORIGIN=https://ark.example.test\n"
        "TANGLEARK_BROWSER_MANAGER_URL=https://ark.example.test/settings/\n",
        encoding="utf-8",
    )

    environment = setup_impl._ensure_deployment_authorities(env_path)

    assert environment["TANGLEARK_BROWSER_MANAGER_URL"] == ("https://ark.example.test/settings/")


def test_local_readiness_migrates_existing_install_to_two_origin_proxy(tmp_path: Path) -> None:
    env_path = tmp_path / ".env"
    env_path.write_text(
        "TANGLEARK_HOSTNAME=localhost\nTANGLEARK_PORT=18080\n",
        encoding="utf-8",
    )

    environment = setup_impl._ensure_deployment_authorities(env_path)

    assert environment["TANGLEARK_BROWSER_MANAGER_URL"] == "http://localhost:18080/settings/"
    assert environment["TANGLEARK_MANAGER_ORIGIN"] == "http://localhost:18080"
    assert environment["TANGLEARK_CONTENT_HOSTNAME"] == "content.localhost"
    assert environment["TANGLEARK_BROWSER_CONTENT_ORIGIN"] == ("http://content.localhost:18080")
    assert env_path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "content_origin",
    [
        "http://localhost:18080",
        "http://content.localhost:8080",
        "http://user@content.localhost:18080",
        "http://content.localhost:18080/path",
    ],
)
def test_local_readiness_rejects_collapsed_or_mismatched_content_origin(
    tmp_path: Path, content_origin: str
) -> None:
    env_path = tmp_path / ".env"
    env_path.write_text(
        "TANGLEARK_HOSTNAME=localhost\n"
        "TANGLEARK_PORT=18080\n"
        "TANGLEARK_CONTENT_HOSTNAME=content.localhost\n"
        f"TANGLEARK_BROWSER_CONTENT_ORIGIN={content_origin}\n",
        encoding="utf-8",
    )

    with pytest.raises(SetupError, match="readiness"):
        setup_impl._ensure_deployment_authorities(env_path)


def test_checkout_release_commit_fails_closed_without_valid_identity(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr(setup_impl.shutil, "which", lambda _name: "/usr/bin/git")
    monkeypatch.setattr(
        setup_impl.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(stdout="0" * 40 + "\n"),
    )

    with pytest.raises(SetupError, match="valid nonzero release commit"):
        setup_impl._checkout_release_commit(tmp_path)


def test_manager_service_uses_loopback_and_only_required_write_paths(tmp_path: Path) -> None:
    deploy = tmp_path / "checkout" / "deploy"
    deploy.mkdir(parents=True)
    (deploy / ".env").write_text("", encoding="utf-8")
    archive = tmp_path / "archive"
    staging = tmp_path / "staging"
    status = tmp_path / "status"
    for path in (archive, staging, status):
        path.mkdir()
    plan = setup_impl.SetupPlan(
        project_root=deploy.parent,
        archive_root=archive,
        staging_root=staging,
        status_root=status,
        bind_address="127.0.0.1",
        port=8080,
        architecture="x86_64",
        free_bytes=10_000,
        docker="docker",
        systemctl="systemctl",
    )

    service = install_manager_service(
        plan,
        user_config_root=tmp_path / "config root",
        python_executable=tmp_path / "venv with spaces" / "python",
    )
    content = service.read_text(encoding="utf-8")

    assert "manager serve" in content
    assert "--archive-origin http://127.0.0.1:8080" in content
    assert "--archive-host-header content.localhost" in content
    assert "--unix-socket" in content
    assert "manager.sock" in content
    assert "--zimcheck zimcheck" in content
    assert "--auth-state" not in content
    assert "--host" not in content
    assert f"ReadWritePaths={archive} {staging} {status}" in content
    assert "settings-auth.json" not in content
    assert "/run/sudo" not in content
    assert "NoNewPrivileges=true" in content
    assert "CapabilityBoundingSet=" not in content
    assert "RestrictSUIDSGID=true" in content
    assert "ProtectSystem=strict" in content
    assert service.stat().st_mode & 0o777 == 0o600
    helper = service.with_name("tangleark-software-update.service")
    timer = service.with_name("tangleark-software-update.timer")
    helper_content = helper.read_text(encoding="utf-8")
    assert "software-update-helper" in helper_content
    assert "Type=oneshot" in helper_content
    assert "EnvironmentFile=" not in helper_content
    assert "IPAddressDeny=any" in helper_content
    assert "IPAddressAllow=localhost" in helper_content
    assert "ReadWritePaths=" in helper_content
    assert str(service.parent) in helper_content
    assert service.parent.name == "tangleark-managed"
    assert service.parent == tmp_path / "config root" / "tangleark-managed"
    assert tmp_path / "config root" / "systemd" / "user" not in service.parents
    assert str(service.parent.parent / "unrelated.service") not in helper_content
    assert str(status.parent / "software") not in content
    assert "OnUnitActiveSec=24h" in timer.read_text(encoding="utf-8")
    assert helper.stat().st_mode & 0o777 == 0o600
    assert timer.stat().st_mode & 0o777 == 0o600

    (deploy / ".env").write_text(
        'TANGLEARK_COMPOSE_COMMAND="sudo -n /usr/bin/docker compose"\n',
        encoding="utf-8",
    )
    operator_compose_service = install_manager_service(
        plan,
        user_config_root=tmp_path / "operator compose config",
        python_executable=tmp_path / "venv with spaces" / "python",
    )
    operator_compose_content = operator_compose_service.read_text(encoding="utf-8")
    assert "NoNewPrivileges=true" in operator_compose_content
    assert "CapabilityBoundingSet=" not in operator_compose_content

    (deploy / ".env").write_text(
        'TANGLEARK_MANAGER_RELOAD_COMMAND="sudo -n /usr/bin/docker compose restart '
        '--no-deps kiwix"\n',
        encoding="utf-8",
    )
    privileged_service = install_manager_service(
        plan,
        user_config_root=tmp_path / "privileged config",
        python_executable=tmp_path / "venv with spaces" / "python",
    )
    privileged_content = privileged_service.read_text(encoding="utf-8")
    assert "NoNewPrivileges=false" in privileged_content
    assert f"ReadWritePaths={archive} {staging} {status} /run/sudo" in privileged_content
    assert "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_SETGID CAP_SETUID" in privileged_content
    assert "RestrictSUIDSGID=false" in privileged_content

    privileged_before = privileged_service.read_bytes()
    assert (
        install_manager_service(
            plan,
            user_config_root=tmp_path / "privileged config",
            python_executable=tmp_path / "venv with spaces" / "python",
        )
        == privileged_service
    )
    assert privileged_service.read_bytes() == privileged_before
    assert privileged_service.stat().st_mode & 0o777 == 0o600


def test_manager_service_preserves_runnable_venv_interpreter(tmp_path: Path) -> None:
    deploy = tmp_path / "checkout" / "deploy"
    deploy.mkdir(parents=True)
    (deploy / ".env").write_text("", encoding="utf-8")
    plan = setup_impl.SetupPlan(
        project_root=deploy.parent,
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        status_root=tmp_path / "status",
        bind_address="127.0.0.1",
        port=8080,
        architecture="x86_64",
        free_bytes=10_000,
        docker="docker",
        systemctl="systemctl",
    )
    venv_python = Path(sys.prefix) / "bin" / "python"
    subprocess.run([venv_python, "-c", "import tangleark"], check=True)

    service = install_manager_service(
        plan,
        user_config_root=tmp_path / "config",
        python_executable=venv_python,
    )

    assert f"ExecStart={venv_python} -m tangleark" in service.read_text(encoding="utf-8")


def test_manager_service_rejects_relative_python_interpreter(tmp_path: Path) -> None:
    deploy = tmp_path / "checkout" / "deploy"
    deploy.mkdir(parents=True)
    (deploy / ".env").write_text("", encoding="utf-8")
    plan = setup_impl.SetupPlan(
        project_root=deploy.parent,
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        status_root=tmp_path / "status",
        bind_address="127.0.0.1",
        port=8080,
        architecture="x86_64",
        free_bytes=10_000,
        docker="docker",
        systemctl="systemctl",
    )

    with pytest.raises(SetupError, match="Python executable must be absolute"):
        install_manager_service(
            plan,
            user_config_root=tmp_path / "config",
            python_executable=Path(".venv/bin/python"),
        )


@pytest.mark.parametrize(
    ("value", "expected"),
    (
        ("/srv/%h/archive", "/srv/%%h/archive"),
        ("/srv/%h archive", '"/srv/%%h archive"'),
    ),
)
def test_systemd_quote_escapes_percent_specifiers(value: str, expected: str) -> None:
    assert setup_impl._systemd_quote(value) == expected


@pytest.mark.parametrize("control", ("\n", "\r", "\0", "\x1f", "\x7f", "\x85"))
def test_systemd_quote_rejects_control_characters(control: str) -> None:
    with pytest.raises(SetupError, match="control characters"):
        setup_impl._systemd_quote(f"safe{control}ExecStart=/bin/false")


@pytest.mark.parametrize("value", ("$HOME/bin/python", "${TANGLEARK_SECRET}"))
def test_systemd_quote_rejects_command_variables(value: str) -> None:
    with pytest.raises(SetupError, match=r"U\+0024"):
        setup_impl._systemd_quote(value)


@pytest.mark.parametrize("path_role", ("interpreter", "project", "archive", "staging", "status"))
@pytest.mark.parametrize("variable_text", ("$HOME", "${TANGLEARK_SECRET}"))
def test_manager_service_rejects_command_variables_before_install(
    tmp_path: Path, path_role: str, variable_text: str
) -> None:
    project_root = tmp_path / "checkout"
    archive_root = tmp_path / "archive"
    staging_root = tmp_path / "staging"
    status_root = tmp_path / "status"
    python_executable = tmp_path / "venv" / "bin" / "python"
    tainted = tmp_path / variable_text
    if path_role == "interpreter":
        python_executable = tainted / "python"
    elif path_role == "project":
        project_root = tainted / "checkout"
    elif path_role == "archive":
        archive_root = tainted / "archive"
    elif path_role == "staging":
        staging_root = tainted / "staging"
    else:
        status_root = tainted / "status"
    deploy = project_root / "deploy"
    deploy.mkdir(parents=True)
    (deploy / ".env").write_text("", encoding="utf-8")
    plan = setup_impl.SetupPlan(
        project_root=project_root,
        archive_root=archive_root,
        staging_root=staging_root,
        status_root=status_root,
        bind_address="127.0.0.1",
        port=8080,
        architecture="x86_64",
        free_bytes=10_000,
        docker="docker",
        systemctl="systemctl",
    )
    config_root = tmp_path / "config"

    with pytest.raises(SetupError, match=r"U\+0024"):
        install_manager_service(
            plan,
            user_config_root=config_root,
            python_executable=python_executable,
        )

    assert not (config_root / "systemd/user/tangleark-manager.service").exists()


@pytest.mark.parametrize(
    "reload_command",
    (
        "sudo /usr/bin/docker compose restart --no-deps kiwix",
        "sudo -n /bin/sh -c 'docker compose restart --no-deps kiwix'",
        "sudo -n /usr/bin/docker compose down",
        "sudo -n /usr/bin/docker compose restart --no-deps kiwix extra",
    ),
)
def test_manager_service_denies_non_exact_privileged_reload_commands(
    tmp_path: Path, reload_command: str
) -> None:
    deploy = tmp_path / "checkout" / "deploy"
    deploy.mkdir(parents=True)
    (deploy / ".env").write_text(
        f"TANGLEARK_MANAGER_RELOAD_COMMAND={reload_command!r}\n",
        encoding="utf-8",
    )
    plan = setup_impl.SetupPlan(
        project_root=deploy.parent,
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        status_root=tmp_path / "status",
        bind_address="127.0.0.1",
        port=8080,
        architecture="x86_64",
        free_bytes=10_000,
        docker="docker",
        systemctl="systemctl",
    )

    with pytest.raises(SetupError, match=r"manager sudo reload|exact Docker Compose"):
        install_manager_service(plan, user_config_root=tmp_path / "config")

    assert not (tmp_path / "config/systemd/user/tangleark-manager.service").exists()


def test_bind_validation_requires_opt_in_for_wildcards() -> None:
    with pytest.raises(SetupError, match="dangerous"):
        setup_impl._validated_bind("0.0.0.0", dangerous_bind_override=False)
    assert setup_impl._validated_bind("0.0.0.0", dangerous_bind_override=True) == "0.0.0.0"
    for invalid in ("224.0.0.1", "240.0.0.1", "255.255.255.255", "::ffff:192.0.2.1"):
        with pytest.raises(SetupError):
            setup_impl._validated_bind(invalid, dangerous_bind_override=True)


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "192.0.2.10", "fd00::1", "fe80::1"])
def test_local_unicast_bind_does_not_require_override(address: str) -> None:
    assert setup_impl._validated_bind(address, dangerous_bind_override=False) == address


@pytest.mark.parametrize("address", ["8.8.8.8", "2606:4700:4700::1111"])
def test_global_unicast_bind_requires_dangerous_override(address: str) -> None:
    with pytest.raises(SetupError, match=r"globally routable.*dangerous"):
        setup_impl._validated_bind(address, dangerous_bind_override=False)


@pytest.mark.parametrize("address", ["8.8.8.8", "2606:4700:4700::1111"])
def test_global_unicast_bind_accepts_explicit_dangerous_override(address: str) -> None:
    assert setup_impl._validated_bind(address, dangerous_bind_override=True) == address


def test_atomic_write_does_not_follow_fixed_symlink_or_linked_parent(tmp_path: Path) -> None:
    destination = tmp_path / "out.txt"
    sentinel_target = tmp_path / "sentinel"
    sentinel_target.write_text("keep", encoding="utf-8")
    (tmp_path / ".out.txt.tmp").symlink_to(sentinel_target)
    setup_impl.atomic_write(destination, b"safe\n")
    assert destination.read_bytes() == b"safe\n"
    assert sentinel_target.read_text(encoding="utf-8") == "keep"

    real = tmp_path / "real"
    (real / "nested").mkdir(parents=True)
    linked = tmp_path / "linked"
    linked.symlink_to(real, target_is_directory=True)
    with pytest.raises(SetupError, match="unsafe"):
        setup_impl.atomic_write(linked / "nested" / "blocked", b"no")
    assert not (real / "nested" / "blocked").exists()


def test_compose_prefix_cannot_inject_another_file(tmp_path: Path) -> None:
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    (deploy / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    (deploy / ".env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    subprocess.run(["git", "init", "--initial-branch=main"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.invalid"], cwd=tmp_path, check=True
    )
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "deploy/compose.yaml"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-m", "seed"], cwd=tmp_path, check=True)
    assert "--file" in setup_impl.compose_invocation(tmp_path, ("docker", "compose"))
    (deploy / "compose.yaml").write_text("services: {hostile: {}}\n", encoding="utf-8")
    with pytest.raises(SetupError, match="tracked"):
        setup_impl.compose_invocation(tmp_path, ("docker", "compose"))
    subprocess.run(["git", "restore", "deploy/compose.yaml"], cwd=tmp_path, check=True)
    for injected in (
        ("docker", "compose", "--file", "hostile.yml"),
        ("docker", "compose", "-fhostile.yml"),
        ("docker", "--project-name=other", "compose"),
    ):
        with pytest.raises(SetupError):
            setup_impl.compose_invocation(tmp_path, injected)


def test_offline_compose_override_must_be_tracked_and_clean(tmp_path: Path) -> None:
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    (deploy / ".env").write_text("TANGLEARK_COMPOSE_PROJECT=tangleark\n", encoding="utf-8")
    (deploy / "compose.yaml").write_bytes(
        (Path(__file__).parents[1] / "deploy/compose.yaml").read_bytes()
    )
    (deploy / "compose.offline.yaml").write_bytes(
        (Path(__file__).parents[1] / "deploy/compose.offline.yaml").read_bytes()
    )
    subprocess.run(["git", "init", "--initial-branch=main"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.invalid"], cwd=tmp_path, check=True
    )
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "deploy/compose.yaml", "deploy/compose.offline.yaml"],
        cwd=tmp_path,
        check=True,
    )
    subprocess.run(["git", "commit", "-m", "seed"], cwd=tmp_path, check=True)

    setup_impl.compose_invocation(tmp_path, ("docker", "compose"), offline_amd64=True)
    (deploy / "compose.offline.yaml").write_bytes(b"services: {}\n")
    with pytest.raises(SetupError, match="tracked Compose"):
        setup_impl.compose_invocation(tmp_path, ("docker", "compose"), offline_amd64=True)


def test_durable_compose_identity_isolates_installations_and_rejects_collision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    roots = [tmp_path / "alpha", tmp_path / "beta"]
    identities = ["tangleark-alpha", "tangleark-beta"]
    for root, identity in zip(roots, identities, strict=True):
        deploy = root / "deploy"
        deploy.mkdir(parents=True)
        (deploy / "compose.yaml").write_bytes(
            (Path(__file__).parents[1] / "deploy/compose.yaml").read_bytes()
        )
        (deploy / ".env").write_text(f"TANGLEARK_COMPOSE_PROJECT={identity}\n", encoding="utf-8")
    commands = [setup_impl.compose_invocation(root, ("docker", "compose")) for root in roots]
    assert commands[0][commands[0].index("--project-name") + 1] == identities[0]
    assert commands[1][commands[1].index("--project-name") + 1] == identities[1]
    assert set(commands[0]).isdisjoint({identities[1]})
    assert set(commands[1]).isdisjoint({identities[0]})

    inventory = json.dumps(
        [
            {
                "Name": identities[0],
                "ConfigFiles": str((roots[0] / "deploy/compose.yaml").resolve()),
            }
        ]
    )
    monkeypatch.setattr(
        setup_impl.subprocess,
        "run",
        lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, inventory, ""),
    )
    setup_impl._assert_compose_identity_available(roots[0], ("docker", "compose"))
    (roots[1] / "deploy/.env").write_text(
        f"TANGLEARK_COMPOSE_PROJECT={identities[0]}\n", encoding="utf-8"
    )
    setup_impl._assert_compose_identity_available(
        roots[1],
        ("docker", "compose"),
        allowed_config_paths={
            roots[0] / "deploy/compose.yaml",
            roots[1] / "deploy/compose.yaml",
        },
    )
    inventory = json.dumps(
        [
            {
                "Name": identities[0],
                "ConfigFiles": ",".join(
                    (
                        str((roots[0] / "deploy/compose.yaml").resolve()),
                        str((roots[0] / "deploy/compose.offline.yaml").resolve()),
                    )
                ),
            }
        ]
    )
    exact_paths = {
        root / "deploy" / name
        for root in roots
        for name in ("compose.yaml", "compose.offline.yaml")
    }
    setup_impl._assert_compose_identity_available(
        roots[1], ("docker", "compose"), allowed_config_paths=exact_paths
    )
    inventory = json.dumps(
        [
            {
                "Name": identities[0],
                "ConfigFiles": ",".join(
                    (
                        str((roots[0] / "deploy/compose.yaml").resolve()),
                        str((roots[1] / "deploy/compose.offline.yaml").resolve()),
                    )
                ),
            }
        ]
    )
    with pytest.raises(SetupError, match="belongs to another installation"):
        setup_impl._assert_compose_identity_available(
            roots[1], ("docker", "compose"), allowed_config_paths=exact_paths
        )
    with pytest.raises(SetupError, match="belongs to another installation"):
        setup_impl._assert_compose_identity_available(roots[1], ("docker", "compose"))


def test_actual_systemd_sandbox_confines_atomic_unit_replace(tmp_path: Path) -> None:
    if os.environ.get("TANGLEARK_RUN_USER_SYSTEMD_PROOF") != "1":
        pytest.skip("user-scope systemd proof requires explicit opt-in")
    systemctl = shutil.which("systemctl")
    systemd_run = shutil.which("systemd-run")
    if platform.system() != "Linux" or not systemctl or not systemd_run:
        pytest.skip("Linux systemd user manager is required for sandbox integration")
    probe = subprocess.run(
        [systemctl, "--user", "show-environment"], capture_output=True, check=False
    )
    if probe.returncode != 0:
        pytest.skip("running systemd user manager is required for sandbox integration")
    script = Path(__file__).parents[1] / "scripts/prove-updater-systemd-sandbox.sh"
    result = subprocess.run(
        ["sh", str(script), str(tmp_path / "proof")],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, (
        f"user-scope systemd proof failed\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
    assert "dedicated atomic replace" in result.stdout


def test_extracted_release_uses_exact_digest_and_explicit_compose_paths(tmp_path: Path) -> None:
    root, deploy = _extracted_release_tree(tmp_path)

    command = setup_impl.compose_invocation(root, ("docker", "compose"))

    assert command == (
        "docker",
        "compose",
        "--project-name",
        "tangleark",
        "--env-file",
        str((deploy / ".env").resolve()),
        "--file",
        str((deploy / "compose.yaml").resolve()),
        "--project-directory",
        str(deploy.resolve()),
    )
    with pytest.raises(SetupError, match="Compose command"):
        setup_impl.compose_invocation(root, ("docker", "compose", "--file", "hostile.yml"))


def test_legacy_compose_is_accepted_only_for_exact_authenticated_rollback_commit(
    tmp_path: Path,
) -> None:
    root = tmp_path / "legacy-release"
    deploy = root / "deploy"
    deploy.mkdir(parents=True)
    legacy = Path(__file__).parent / "fixtures" / "v0.1.1-compose.yaml"
    assert hashlib.sha256(legacy.read_bytes()).hexdigest() == (
        "916f09fd8b0b08499f3017903a3653e2a83add9139ca64f8313b06c9d9f39c90"
    )
    (deploy / "compose.yaml").write_bytes(legacy.read_bytes())
    (deploy / ".env").write_text("TANGLEARK_COMPOSE_PROJECT=tangleark-legacy\n", encoding="utf-8")
    commit = "2e6a3d02e6a6eccee27697989ae1c762647b3060"

    command = setup_impl.compose_invocation(
        root,
        ("docker", "compose"),
        authenticated_rollback_commit=commit,
    )

    assert command[command.index("--project-name") + 1] == "tangleark-legacy"
    with pytest.raises(SetupError, match="does not match the authenticated release"):
        setup_impl.compose_invocation(root, ("docker", "compose"))
    with pytest.raises(SetupError, match="commit is not Compose-compatible"):
        setup_impl.compose_invocation(
            root,
            ("docker", "compose"),
            authenticated_rollback_commit="3" * 40,
        )
    (deploy / "compose.yaml").write_bytes(legacy.read_bytes() + b"\n")
    with pytest.raises(SetupError, match="does not match the authenticated release"):
        setup_impl.compose_invocation(
            root,
            ("docker", "compose"),
            authenticated_rollback_commit=commit,
        )


def test_offline_compose_invocation_uses_only_reviewed_tracked_override(tmp_path: Path) -> None:
    root, deploy = _extracted_release_tree(tmp_path)

    command = setup_impl.compose_invocation(root, ("docker", "compose"), offline_amd64=True)

    assert command[command.index("--file") + 1] == str((deploy / "compose.yaml").resolve())
    assert command[command.index("--file", command.index("--file") + 1) + 1] == str(
        (deploy / "compose.offline.yaml").resolve()
    )
    (deploy / "compose.offline.yaml").write_bytes(b"services: {}\n")
    with pytest.raises(SetupError, match=r"compose\.offline\.yaml does not match"):
        setup_impl.compose_invocation(root, ("docker", "compose"), offline_amd64=True)


def test_extracted_release_rejects_compose_tamper_and_invalid_digest(
    tmp_path: Path, monkeypatch
) -> None:
    root, deploy = _extracted_release_tree(tmp_path)
    (deploy / "compose.yaml").write_bytes((deploy / "compose.yaml").read_bytes() + b"\n")

    with pytest.raises(SetupError, match="does not match"):
        setup_impl.compose_invocation(root, ("docker", "compose"))

    (deploy / "compose.yaml").write_bytes(
        (Path(__file__).parents[1] / "deploy" / "compose.yaml").read_bytes()
    )
    monkeypatch.setattr(setup_impl, "_RELEASE_COMPOSE_SHA256", "")
    with pytest.raises(SetupError, match="missing or invalid"):
        setup_impl.compose_invocation(root, ("docker", "compose"))
    monkeypatch.setattr(setup_impl, "_RELEASE_COMPOSE_SHA256", "0" * 64)
    with pytest.raises(SetupError, match="does not match"):
        setup_impl.compose_invocation(root, ("docker", "compose"))


def test_extracted_release_rejects_symlinked_compose_or_deploy(tmp_path: Path) -> None:
    root, deploy = _extracted_release_tree(tmp_path)
    reviewed = deploy / "reviewed.yaml"
    (deploy / "compose.yaml").replace(reviewed)
    (deploy / "compose.yaml").symlink_to(reviewed)
    with pytest.raises(SetupError, match="regular file"):
        setup_impl.compose_invocation(root, ("docker", "compose"))

    root, deploy = _extracted_release_tree(tmp_path / "linked")
    real_deploy = root / "real-deploy"
    deploy.replace(real_deploy)
    deploy.symlink_to(real_deploy, target_is_directory=True)
    with pytest.raises(SetupError, match="deploy directory"):
        setup_impl.compose_invocation(root, ("docker", "compose"))


def test_extracted_release_rejects_parent_or_ambiguous_git_control(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "--initial-branch=main"], cwd=tmp_path, check=True)
    nested, _deploy = _extracted_release_tree(tmp_path)
    with pytest.raises(SetupError, match="must not be nested"):
        setup_impl.compose_invocation(nested, ("docker", "compose"))

    isolated, _deploy = _extracted_release_tree(tmp_path.parent / f"{tmp_path.name}-isolated")
    (isolated / ".git").write_text("malformed\n", encoding="utf-8")
    with pytest.raises(SetupError, match="ambiguous Git control"):
        setup_impl.compose_invocation(isolated, ("docker", "compose"))


def test_env_reader_rejects_symlink_and_relative_xdg(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "real.env"
    target.write_text("A=1\n", encoding="utf-8")
    linked = tmp_path / ".env"
    linked.symlink_to(target)
    with pytest.raises(SetupError, match="regular file"):
        setup_impl._read_env(linked)
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative")
    with pytest.raises(SetupError, match="absolute"):
        setup_impl.user_systemd_unit()
    real_config = tmp_path / "real-config"
    real_config.mkdir()
    linked_config = tmp_path / "linked-config"
    linked_config.symlink_to(real_config, target_is_directory=True)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(linked_config))
    with pytest.raises(SetupError, match="symlink"):
        setup_impl.user_systemd_unit()


def test_user_unit_source_is_outside_systemd_load_hierarchy(tmp_path: Path, monkeypatch) -> None:
    config_root = tmp_path / "config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_root))

    unit = setup_impl.user_systemd_unit()

    assert unit == config_root / "tangleark-managed" / "tangleark-manager.service"
    assert config_root / "systemd" / "user" not in unit.parents


def test_descriptor_link_verifier_rejects_relative_target(tmp_path: Path) -> None:
    source = tmp_path / "source/tangleark-manager.service"
    source.parent.mkdir()
    source.write_text("unit\n", encoding="utf-8")
    hierarchy = tmp_path / "systemd/user"
    hierarchy.mkdir(parents=True)
    (hierarchy / source.name).symlink_to(os.path.relpath(source, hierarchy))
    directory = os.open(hierarchy, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert not setup_impl._is_expected_unit_link_at(directory, source.name, source)
    finally:
        os.close(directory)


def test_user_unit_link_transaction_replaces_legacy_direct_file(tmp_path: Path) -> None:
    config_root = tmp_path / "config"
    source_root = config_root / "tangleark-managed"
    source_root.mkdir(parents=True)
    names = (
        "tangleark-manager.service",
        "tangleark-software-update.service",
        "tangleark-software-update.timer",
    )
    for name in names:
        source = source_root / name
        source.write_text(f"new {name}\n", encoding="utf-8")
        source.chmod(0o600)
    hierarchy = config_root / "systemd" / "user"
    hierarchy.mkdir(parents=True)
    legacy = hierarchy / names[0]
    legacy.write_text("legacy direct unit\n", encoding="utf-8")

    def link(arguments: list[str], *, cwd: Path) -> None:
        assert cwd == tmp_path
        source = Path(arguments[-1])
        destination = hierarchy / source.name
        assert not os.path.lexists(destination)
        destination.symlink_to(source)

    setup_impl._link_user_units(source_root / names[0], "systemctl", tmp_path, link)

    assert all((hierarchy / name).resolve() == source_root / name for name in names)
    assert all((source_root / name).stat().st_mode & 0o777 == 0o600 for name in names)
    assert not any(source_root.glob(".link-backup-*"))


@pytest.mark.parametrize("links_before_failure", [1, 2])
def test_user_unit_link_transaction_restores_legacy_file_after_partial_failure(
    tmp_path: Path, monkeypatch, links_before_failure: int
) -> None:
    config_root = tmp_path / "config"
    source_root = config_root / "tangleark-managed"
    source_root.mkdir(parents=True)
    names = (
        "tangleark-manager.service",
        "tangleark-software-update.service",
        "tangleark-software-update.timer",
    )
    for name in names:
        source = source_root / name
        source.write_text(f"new {name}\n", encoding="utf-8")
        source.chmod(0o600)
    hierarchy = config_root / "systemd" / "user"
    hierarchy.mkdir(parents=True)
    legacy = hierarchy / names[0]
    legacy.write_text("legacy direct unit\n", encoding="utf-8")
    legacy.chmod(0o640)
    linked = 0
    events: list[str] = []
    real_rename = os.rename
    real_symlink = os.symlink

    def rename(source, destination, **kwargs) -> None:
        events.append(f"move:{source}->{destination}")
        real_rename(source, destination, **kwargs)

    monkeypatch.setattr(setup_impl.os, "rename", rename)

    def fail_second_link(source, destination, **kwargs) -> None:
        nonlocal linked
        events.append(f"link:{destination}")
        if linked == links_before_failure:
            raise SetupError("simulated systemctl link failure")
        real_symlink(source, destination, **kwargs)
        linked += 1

    monkeypatch.setattr(setup_impl.os, "symlink", fail_second_link)

    with pytest.raises(SetupError, match="simulated"):
        setup_impl._link_user_units(source_root / names[0], "systemctl", tmp_path, fail_second_link)

    assert legacy.read_text(encoding="utf-8") == "legacy direct unit\n"
    assert legacy.stat().st_mode & 0o777 == 0o640
    assert not os.path.lexists(hierarchy / names[1])
    assert not os.path.lexists(hierarchy / names[2])
    assert not any(source_root.glob(".link-backup-*"))
    assert events[0].startswith(f"move:{names[0]}->")
    assert events[1 : links_before_failure + 2] == [
        *(f"link:{name}" for name in names[: links_before_failure + 1])
    ]
    assert events[-1].endswith(f"->{names[0]}")


def test_user_unit_link_transaction_retires_expected_legacy_symlink(
    tmp_path: Path,
) -> None:
    config_root = tmp_path / "config"
    source_root = config_root / "tangleark-managed"
    source_root.mkdir(parents=True)
    names = (
        "tangleark-manager.service",
        "tangleark-software-update.service",
        "tangleark-software-update.timer",
    )
    for name in names:
        source = source_root / name
        source.write_text(f"new {name}\n", encoding="utf-8")
        source.chmod(0o600)
    hierarchy = config_root / "systemd" / "user"
    prior_source = hierarchy / "tangleark-managed" / names[0]
    prior_source.parent.mkdir(parents=True)
    prior_source.write_text("prior unit\n", encoding="utf-8")
    direct = hierarchy / names[0]
    direct.symlink_to(prior_source)

    def link(arguments: list[str], *, cwd: Path) -> None:
        del cwd
        source = Path(arguments[-1])
        destination = hierarchy / source.name
        assert not os.path.lexists(destination)
        destination.symlink_to(source)

    setup_impl._link_user_units(source_root / names[0], "systemctl", tmp_path, link)

    assert direct.resolve() == source_root / names[0]
    assert not prior_source.exists()
    assert not prior_source.parent.exists()
    assert not any(source_root.glob(".link-backup-*"))


def test_user_unit_link_transaction_rejects_unsafe_direct_entry(tmp_path: Path) -> None:
    source_root = tmp_path / "config" / "tangleark-managed"
    source_root.mkdir(parents=True)
    for name in (
        "tangleark-manager.service",
        "tangleark-software-update.service",
        "tangleark-software-update.timer",
    ):
        source = source_root / name
        source.write_text("new unit\n", encoding="utf-8")
        source.chmod(0o600)
    manager = source_root / "tangleark-manager.service"
    unsafe = source_root.parent / "systemd" / "user" / manager.name
    unsafe.mkdir(parents=True)

    with pytest.raises(SetupError, match="unsafe"):
        setup_impl._link_user_units(
            manager,
            "systemctl",
            tmp_path,
            lambda *_args, **_kwargs: pytest.fail("must reject before link"),
        )

    assert unsafe.is_dir()


def test_user_unit_link_rejects_source_inside_systemd_hierarchy(tmp_path: Path) -> None:
    source_root = tmp_path / "config" / "systemd" / "user" / "tangleark-managed"
    source_root.mkdir(parents=True)
    for name in (
        "tangleark-manager.service",
        "tangleark-software-update.service",
        "tangleark-software-update.timer",
    ):
        source = source_root / name
        source.write_text("old forbidden source\n", encoding="utf-8")
        source.chmod(0o600)
    invoked = False

    def must_not_run(*_args, **_kwargs) -> None:
        nonlocal invoked
        invoked = True

    with pytest.raises(SetupError, match="source path is unsafe"):
        setup_impl._link_user_units(
            source_root / "tangleark-manager.service",
            "systemctl",
            tmp_path,
            must_not_run,
        )

    assert invoked is False


@pytest.mark.parametrize("symlink_parent", ["systemd-parent", "hierarchy", "prior-group"])
def test_user_unit_link_rejects_symlinked_parents_without_external_mutation(
    tmp_path: Path, symlink_parent: str
) -> None:
    config_root = tmp_path / "config"
    source_root = config_root / "tangleark-managed"
    source_root.mkdir(parents=True)
    for name in (
        "tangleark-manager.service",
        "tangleark-software-update.service",
        "tangleark-software-update.timer",
    ):
        source = source_root / name
        source.write_text("new unit\n", encoding="utf-8")
        source.chmod(0o600)
    outside = tmp_path / "outside"
    outside.mkdir()
    marker = outside / "must-survive"
    marker.write_text("unchanged\n", encoding="utf-8")
    hierarchy = config_root / "systemd" / "user"
    config_root.mkdir(exist_ok=True)
    if symlink_parent == "systemd-parent":
        hierarchy.parent.symlink_to(outside, target_is_directory=True)
    elif symlink_parent == "hierarchy":
        hierarchy.parent.mkdir()
        hierarchy.symlink_to(outside, target_is_directory=True)
    else:
        hierarchy.mkdir(parents=True)
        (hierarchy / "tangleark-managed").symlink_to(outside, target_is_directory=True)
    invoked = False

    def must_not_run(*_args, **_kwargs) -> None:
        nonlocal invoked
        invoked = True

    with pytest.raises(SetupError, match="unsafe"):
        setup_impl._link_user_units(
            source_root / "tangleark-manager.service",
            "systemctl",
            tmp_path,
            must_not_run,
        )

    assert invoked is False
    assert marker.read_text(encoding="utf-8") == "unchanged\n"
    assert list(outside.iterdir()) == [marker]


def test_user_unit_link_rollback_does_not_clobber_unexpected_replacement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_root = tmp_path / "config"
    source_root = config_root / "tangleark-managed"
    source_root.mkdir(parents=True)
    names = (
        "tangleark-manager.service",
        "tangleark-software-update.service",
        "tangleark-software-update.timer",
    )
    for name in names:
        source = source_root / name
        source.write_text(f"new {name}\n", encoding="utf-8")
        source.chmod(0o600)
    hierarchy = config_root / "systemd" / "user"
    hierarchy.mkdir(parents=True)
    legacy = hierarchy / names[0]
    legacy.write_text("legacy direct unit\n", encoding="utf-8")
    calls = 0
    real_symlink = os.symlink

    def replace_then_fail(source, destination, **kwargs) -> None:
        nonlocal calls
        if calls == 1:
            manager_link = hierarchy / names[0]
            manager_link.unlink()
            manager_link.write_text("unexpected replacement\n", encoding="utf-8")
            raise SetupError("simulated concurrent replacement")
        real_symlink(source, destination, **kwargs)
        calls += 1

    monkeypatch.setattr(setup_impl.os, "symlink", replace_then_fail)

    with pytest.raises(SetupError, match="rollback failed"):
        setup_impl._link_user_units(
            source_root / names[0], "systemctl", tmp_path, replace_then_fail
        )

    assert legacy.read_text(encoding="utf-8") == "unexpected replacement\n"
    backups = list(source_root.glob(".link-backup-*"))
    assert len(backups) == 1
    assert (backups[0] / f"direct-{names[0]}").read_text(encoding="utf-8") == (
        "legacy direct unit\n"
    )
    assert not os.path.lexists(hierarchy / names[1])
    assert not os.path.lexists(hierarchy / names[2])


@pytest.mark.parametrize("swap_phase", ["before-first-move", "during-rollback"])
def test_user_unit_link_parent_swap_never_mutates_external_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swap_phase: str
) -> None:
    config_root = tmp_path / "config"
    source_root = config_root / "tangleark-managed"
    source_root.mkdir(parents=True)
    names = (
        "tangleark-manager.service",
        "tangleark-software-update.service",
        "tangleark-software-update.timer",
    )
    for name in names:
        source = source_root / name
        source.write_text(f"new {name}\n", encoding="utf-8")
        source.chmod(0o600)
    hierarchy = config_root / "systemd" / "user"
    hierarchy.mkdir(parents=True)
    (hierarchy / names[0]).write_text("legacy unit\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    marker = outside / "marker"
    marker.write_text("unchanged\n", encoding="utf-8")
    displaced = config_root / "displaced-systemd"
    real_rename = os.rename
    real_symlink = os.symlink
    swapped = False
    link_calls = 0

    def swap_parent() -> None:
        nonlocal swapped
        real_rename(config_root / "systemd", displaced)
        real_symlink(outside, config_root / "systemd", target_is_directory=True)
        swapped = True

    def rename(source, destination, **kwargs) -> None:
        if swap_phase == "before-first-move" and not swapped:
            swap_parent()
        real_rename(source, destination, **kwargs)

    def symlink(source, destination, **kwargs) -> None:
        nonlocal link_calls
        if swap_phase == "during-rollback" and link_calls == 1:
            swap_parent()
            raise SetupError("simulated link failure after parent swap")
        real_symlink(source, destination, **kwargs)
        link_calls += 1

    monkeypatch.setattr(setup_impl.os, "rename", rename)
    monkeypatch.setattr(setup_impl.os, "symlink", symlink)

    with pytest.raises(SetupError):
        setup_impl._link_user_units(
            source_root / names[0], "systemctl", tmp_path, lambda *_args, **_kwargs: None
        )

    assert marker.read_text(encoding="utf-8") == "unchanged\n"
    assert list(outside.iterdir()) == [marker]
    assert (displaced / "user" / names[0]).read_text(encoding="utf-8") == "legacy unit\n"
    assert not any(source_root.glob(".link-backup-*"))


def test_manager_unit_records_release_and_remains_loopback_only(tmp_path: Path) -> None:
    deploy = tmp_path / "checkout" / "deploy"
    deploy.mkdir(parents=True)
    (deploy / ".env").write_text("TANGLEARK_HOSTNAME=localhost\n", encoding="utf-8")
    plan = setup_impl.SetupPlan(
        project_root=deploy.parent,
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        status_root=tmp_path / "status",
        bind_address="192.0.2.10",
        port=8080,
        architecture="x86_64",
        free_bytes=1,
        docker="docker",
        systemctl="systemctl",
    )
    unit = install_manager_service(
        plan, user_config_root=tmp_path / "config", release_commit="b" * 40
    )
    content = unit.read_text(encoding="utf-8")
    assert f"Environment=TANGLEARK_RELEASE_COMMIT={'b' * 40}" in content
    assert "--archive-origin http://127.0.0.1:8080" in content
    assert "192.0.2.10" not in content
