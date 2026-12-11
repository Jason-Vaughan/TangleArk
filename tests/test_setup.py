"""Tests for turnkey host setup."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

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


def test_preflight_validates_docker_architecture_and_space(tmp_path: Path, monkeypatch) -> None:
    observed = []
    monkeypatch.setattr(setup_impl.platform, "system", lambda: "Linux")
    monkeypatch.setattr(setup_impl.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(setup_impl.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        setup_impl.subprocess,
        "run",
        lambda argv, **kwargs: SimpleNamespace(stdout="zim-tools 3.8.0", stderr=""),
    )
    monkeypatch.setattr(
        setup_impl.shutil,
        "disk_usage",
        lambda path: SimpleNamespace(free=10_000_000_000),
    )
    monkeypatch.setattr(setup_impl, "_run", lambda argv, cwd: observed.append((argv, cwd)))

    plan = preflight(tmp_path, tmp_path / "archive")

    assert plan.architecture == "x86_64"
    assert plan.free_bytes == 10_000_000_000
    assert plan.zimcheck == "/usr/bin/zimcheck"
    assert observed == [
        (["/usr/bin/docker", "compose", "version"], tmp_path.resolve()),
        (["/usr/bin/systemctl", "--user", "show-environment"], tmp_path.resolve()),
    ]

    observed.clear()
    privileged = preflight(
        tmp_path,
        tmp_path / "archive",
        compose_command="sudo -n /usr/bin/docker compose",
    )
    assert privileged.compose_command_explicit is True
    assert observed[0] == (
        ["/usr/bin/sudo", "-n", "/usr/bin/docker", "compose", "version"],
        tmp_path.resolve(),
    )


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


def test_configure_is_idempotent_and_preserves_generated_secret(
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
    archive.mkdir()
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
    assert "TANGLEARK_MANAGER_TOKEN=" in first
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
    auth_state = deploy / "private" / "settings-auth.json"
    assert json.loads(auth_state.read_text(encoding="utf-8"))["legacy_enabled"] is False
    assert auth_state.stat().st_mode & 0o777 == 0o600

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
        stream.write("TANGLEARK_BROWSER_MANAGER_URL=https://manager.example.com/\n")
        stream.write("TANGLEARK_MANAGER_ORIGIN=https://manager.example.com\n")
        stream.write('TANGLEARK_COMPOSE_COMMAND="sudo -n /usr/bin/docker compose"\n')
        stream.write(
            'TANGLEARK_MANAGER_RELOAD_COMMAND="sudo -n /usr/bin/docker compose restart '
            '--no-deps kiwix"\n'
        )
    configure(plan)
    configured = path.read_text(encoding="utf-8")
    for name in retired_sharing_values:
        assert f"{name}=" not in configured
    assert "TANGLEARK_BROWSER_MANAGER_URL=https://manager.example.com/" in configured
    assert "TANGLEARK_MANAGER_ORIGIN=https://manager.example.com" in configured
    assert 'TANGLEARK_COMPOSE_COMMAND="sudo -n /usr/bin/docker compose"' in configured
    assert (
        'TANGLEARK_MANAGER_RELOAD_COMMAND="sudo -n /usr/bin/docker compose restart '
        '--no-deps kiwix"' in configured
    )


def test_configure_rejects_corrupt_existing_fixture(tmp_path: Path, monkeypatch) -> None:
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
    (archive / "tangleark_fixture.zim").write_bytes(b"corrupt")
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

    with pytest.raises(SetupError, match="installed fixture digest"):
        configure(plan)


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
    monkeypatch.setattr(setup_impl, "_run", lambda argv, cwd: observed.append((argv, cwd)))
    monkeypatch.setattr(setup_impl, "install_manager_service", lambda plan: tmp_path / "unit")
    monkeypatch.setattr(setup_impl, "_assert_compose_identity_available", lambda *_args: None)

    setup_impl.start(plan)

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


def test_manager_service_uses_loopback_and_only_required_write_paths(tmp_path: Path) -> None:
    deploy = tmp_path / "checkout" / "deploy"
    deploy.mkdir(parents=True)
    (deploy / ".env").write_text("TANGLEARK_MANAGER_TOKEN=secret\n", encoding="utf-8")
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
    assert "--archive-host-header localhost" in content
    assert "--zimcheck zimcheck" in content
    auth_state = status.parent / "private" / "settings-auth.json"
    assert f"--auth-state {auth_state}" in content
    assert "--host" not in content
    assert f"ReadWritePaths={archive} {staging} {status}" in content
    assert str(auth_state.parent) in content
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
    assert str(service.parent.parent / "unrelated.service") not in helper_content
    assert str(status.parent / "software") not in content
    assert "OnUnitActiveSec=24h" in timer.read_text(encoding="utf-8")
    assert helper.stat().st_mode & 0o777 == 0o600
    assert timer.stat().st_mode & 0o777 == 0o600

    (deploy / ".env").write_text(
        "TANGLEARK_MANAGER_TOKEN=secret\n"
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
        "TANGLEARK_MANAGER_TOKEN=secret\n"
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
    assert (
        f"ReadWritePaths={archive} {staging} {status} {auth_state.parent} /run/sudo"
        in privileged_content
    )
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
    (deploy / ".env").write_text("TANGLEARK_MANAGER_TOKEN=secret\n", encoding="utf-8")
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
    (deploy / ".env").write_text("TANGLEARK_MANAGER_TOKEN=secret\n", encoding="utf-8")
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


@pytest.mark.parametrize("value", ("$HOME/bin/python", "${TANGLEARK_MANAGER_TOKEN}"))
def test_systemd_quote_rejects_command_variables(value: str) -> None:
    with pytest.raises(SetupError, match=r"U\+0024"):
        setup_impl._systemd_quote(value)


@pytest.mark.parametrize("path_role", ("interpreter", "project", "archive", "staging", "status"))
@pytest.mark.parametrize("variable_text", ("$HOME", "${TANGLEARK_MANAGER_TOKEN}"))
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
    (deploy / ".env").write_text("TANGLEARK_MANAGER_TOKEN=secret\n", encoding="utf-8")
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
