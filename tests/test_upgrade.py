"""Transactional release-upgrade tests."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

import tangleark.upgrade as upgrade_impl
from tangleark.upgrade import UpgradeError, upgrade

_REAL_GIT = upgrade_impl.shutil.which("git")
_PREVIOUS = "a" * 40
_TARGET = "b" * 40
_TRUSTED = {"A1B2C3"}


def _upgrade(root: Path, *, execute: bool = False, backup_root: Path | None = None):
    return upgrade(
        root,
        "v0.2.0",
        backup_root=backup_root,
        execute=execute,
        expected_commit=_TARGET,
        trusted_fingerprints=_TRUSTED,
        previous_tag="v0.1.0",
        previous_commit=_PREVIOUS,
    )


def _checkout(tmp_path: Path) -> Path:
    deploy = tmp_path / "deploy"
    deploy.mkdir(parents=True)
    (deploy / ".env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    return tmp_path


def _outputs(argv: list[str], *, cwd: Path) -> str:
    del cwd
    if argv[-1] == "--is-inside-work-tree":
        return "true"
    if argv[-1] == "--show-toplevel":
        return "/checkout"
    if argv[-2:] == ["get-url", "origin"]:
        return "git@example.invalid:tangleark.git"
    if argv[1:3] == ["status", "--porcelain"]:
        return ""
    if argv[-1] == "HEAD":
        return "a" * 40
    if argv[-1] == "refs/tags/v0.2.0^{commit}":
        return "b" * 40
    raise AssertionError(argv)


def _tools(monkeypatch, observed: list[tuple[list[str], Path]]) -> None:
    monkeypatch.setattr(upgrade_impl.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(upgrade_impl, "_check_clean", lambda root, git: None)
    monkeypatch.setattr(
        upgrade_impl,
        "_authenticate_transition",
        lambda *_args, **_kwargs: upgrade_impl._Transition(
            _PREVIOUS, "v0.1.0", "A1B2C3", _TARGET, "A1B2C3"
        ),
    )
    monkeypatch.setattr(upgrade_impl, "_manager_unit_installed", lambda: False)
    monkeypatch.setattr(upgrade_impl, "_install_target_unit", lambda *_args: None)
    monkeypatch.setattr(upgrade_impl, "_snapshot_unit", lambda _path: None)
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: Path("/tmp/unit"))
    monkeypatch.setattr(upgrade_impl, "compose_invocation", lambda _root, prefix: prefix)
    monkeypatch.setattr(
        upgrade_impl,
        "_run",
        lambda argv, cwd: observed.append((list(argv), cwd)),
    )
    monkeypatch.setattr(upgrade_impl, "_validate_checkout", lambda root, git: None)


def test_upgrade_validates_tag_and_creates_private_configuration_backup(
    tmp_path: Path, monkeypatch
) -> None:
    observed: list[tuple[list[str], Path]] = []
    root = _checkout(tmp_path / "checkout")
    backup_root = tmp_path / "backups"
    _tools(monkeypatch, observed)

    result = _upgrade(root, backup_root=backup_root)

    assert result.previous_commit == "a" * 40
    assert result.target_commit == "b" * 40
    assert (result.backup_path / "deploy.env").read_text() == "TANGLEARK_PORT=8080\n"
    assert stat.S_IMODE((result.backup_path / "deploy.env").stat().st_mode) == 0o600
    assert not any("switch" in command for command, _cwd in observed)


def test_upgrade_deploys_exact_tag_with_pulled_pinned_images(tmp_path: Path, monkeypatch) -> None:
    observed: list[tuple[list[str], Path]] = []
    root = _checkout(tmp_path / "checkout")
    _tools(monkeypatch, observed)

    _upgrade(root, backup_root=tmp_path / "backups", execute=True)

    commands = [command for command, _cwd in observed]
    assert ["/usr/bin/git", "switch", "--detach", "b" * 40] in commands
    assert ["/usr/bin/uv", "sync", "--locked"] in commands
    assert ["/usr/bin/docker", "compose", "pull"] in commands
    assert [
        "/usr/bin/docker",
        "compose",
        "up",
        "-d",
        "--wait",
        "--pull",
        "never",
    ] in commands


def test_failed_upgrade_redeploys_previous_exact_commit(tmp_path: Path, monkeypatch) -> None:
    observed: list[tuple[list[str], Path]] = []
    root = _checkout(tmp_path / "checkout")
    monkeypatch.setattr(upgrade_impl.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(upgrade_impl, "_check_clean", lambda root, git: None)
    monkeypatch.setattr(
        upgrade_impl,
        "_authenticate_transition",
        lambda *_args, **_kwargs: upgrade_impl._Transition(
            _PREVIOUS, "v0.1.0", "A1B2C3", _TARGET, "A1B2C3"
        ),
    )
    monkeypatch.setattr(upgrade_impl, "_manager_unit_installed", lambda: False)
    monkeypatch.setattr(upgrade_impl, "_validate_checkout", lambda root, git: None)
    monkeypatch.setattr(upgrade_impl, "_install_target_unit", lambda *_args: None)
    monkeypatch.setattr(upgrade_impl, "_snapshot_unit", lambda _path: None)
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: Path("/tmp/unit"))
    monkeypatch.setattr(upgrade_impl, "_restore_unit", lambda *_args: None)
    monkeypatch.setattr(upgrade_impl, "compose_invocation", lambda _root, prefix: prefix)
    failed_once = False

    def run(argv: list[str], *, cwd: Path) -> None:
        nonlocal failed_once
        observed.append((list(argv), cwd))
        if argv[1:4] == ["compose", "up", "-d"] and not failed_once:
            failed_once = True
            raise UpgradeError("simulated target health failure")

    monkeypatch.setattr(upgrade_impl, "_run", run)

    with pytest.raises(UpgradeError, match="previous release was restored"):
        _upgrade(root, backup_root=tmp_path / "backups", execute=True)

    commands = [command for command, _cwd in observed]
    assert ["/usr/bin/git", "switch", "--detach", "a" * 40] in commands
    assert (
        commands.count(["/usr/bin/docker", "compose", "up", "-d", "--wait", "--pull", "never"]) == 2
    )


def test_failed_target_restores_a_previously_absent_manager_unit(
    tmp_path: Path, monkeypatch
) -> None:
    observed: list[tuple[list[str], Path]] = []
    root = _checkout(tmp_path / "checkout")
    unit = tmp_path / "config" / "systemd" / "user" / "tangleark-manager.service"
    _tools(monkeypatch, observed)
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: unit)
    monkeypatch.setattr(upgrade_impl, "_manager_unit_installed", unit.is_file)

    def install_target(*_args) -> None:
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_text("target-unit\n", encoding="utf-8")

    failed = False

    def run(argv: list[str], *, cwd: Path) -> None:
        nonlocal failed
        observed.append((list(argv), cwd))
        if argv[1:4] == ["--user", "is-active", "--quiet"] and not failed:
            failed = True
            raise UpgradeError("late target manager health failure")

    monkeypatch.setattr(upgrade_impl, "_install_target_unit", install_target)
    monkeypatch.setattr(upgrade_impl, "_run", run)

    with pytest.raises(UpgradeError, match="previous release was restored"):
        _upgrade(root, backup_root=tmp_path / "backups", execute=True)

    commands = [command for command, _cwd in observed]
    assert [
        "/usr/bin/systemctl",
        "--user",
        "disable",
        "--now",
        "tangleark-manager.service",
    ] in commands
    assert commands.count(["/usr/bin/systemctl", "--user", "daemon-reload"]) == 2
    assert (
        commands.count(["/usr/bin/systemctl", "--user", "restart", "tangleark-manager.service"])
        == 1
    )
    assert not unit.exists()


@pytest.mark.parametrize("previous_unit", [None, b"previous-unit\n"])
@pytest.mark.parametrize(
    "failure_boundary",
    [
        "switch",
        "install",
        "uv-sync",
        "compose-config",
        "compose-pull",
        "compose-up",
        "daemon-reload",
        "manager-restart",
        "manager-health",
    ],
)
def test_rollback_keeps_code_config_and_unit_coherent_at_each_boundary(
    tmp_path: Path, monkeypatch, previous_unit: bytes | None, failure_boundary: str
) -> None:
    observed: list[tuple[list[str], Path]] = []
    root = _checkout(tmp_path / "checkout")
    original_env = (root / "deploy" / ".env").read_bytes()
    unit = tmp_path / "config" / "systemd" / "user" / "tangleark-manager.service"
    if previous_unit is not None:
        unit.parent.mkdir(parents=True)
        unit.write_bytes(previous_unit)
    _tools(monkeypatch, observed)
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: unit)
    monkeypatch.setattr(upgrade_impl, "_snapshot_unit", lambda _path: previous_unit)
    monkeypatch.setattr(upgrade_impl, "_manager_unit_installed", unit.is_file)
    state = {"commit": _PREVIOUS, "failed": False}

    def install_target(*_args) -> None:
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_bytes(b"target-unit\n")
        if failure_boundary == "install" and not state["failed"]:
            state["failed"] = True
            raise UpgradeError("injected install failure")

    def matches_boundary(argv: list[str]) -> bool:
        executable = Path(argv[0]).name
        return {
            "uv-sync": executable == "uv",
            "compose-config": "config" in argv,
            "compose-pull": "pull" in argv,
            "compose-up": "up" in argv,
            "daemon-reload": "daemon-reload" in argv,
            "manager-restart": "restart" in argv,
            "manager-health": "is-active" in argv,
        }.get(failure_boundary, False)

    def run(argv: list[str], *, cwd: Path) -> None:
        observed.append((list(argv), cwd))
        if argv[1:3] == ["switch", "--detach"]:
            commit = argv[-1]
            if failure_boundary == "switch" and commit == _TARGET and not state["failed"]:
                state["failed"] = True
                raise UpgradeError("injected switch failure")
            state["commit"] = commit
            return
        if state["commit"] == _TARGET and not state["failed"] and matches_boundary(argv):
            state["failed"] = True
            raise UpgradeError(f"injected {failure_boundary} failure")

    monkeypatch.setattr(upgrade_impl, "_install_target_unit", install_target)
    monkeypatch.setattr(upgrade_impl, "_run", run)

    with pytest.raises(UpgradeError, match="previous release was restored"):
        _upgrade(root, backup_root=tmp_path / "backups", execute=True)

    commands = [command for command, _cwd in observed]
    assert state == {"commit": _PREVIOUS, "failed": True}
    assert (root / "deploy" / ".env").read_bytes() == original_env
    assert any("daemon-reload" in command for command in commands)
    if previous_unit is None:
        assert not unit.exists()
        if failure_boundary == "switch":
            assert not any("disable" in command for command in commands)
        else:
            assert any("disable" in command and "--now" in command for command in commands)
    else:
        assert unit.read_bytes() == previous_unit
        assert not any("disable" in command for command in commands)


def test_upgrade_rejects_unversioned_target(tmp_path: Path) -> None:
    with pytest.raises(UpgradeError, match="version tag"):
        upgrade(tmp_path, "main")


def test_upgrade_restarts_and_health_checks_installed_manager(tmp_path: Path, monkeypatch) -> None:
    observed: list[tuple[list[str], Path]] = []
    root = _checkout(tmp_path / "checkout")
    _tools(monkeypatch, observed)
    monkeypatch.setattr(upgrade_impl, "_manager_unit_installed", lambda: True)

    _upgrade(root, backup_root=tmp_path / "backups", execute=True)

    commands = [command for command, _cwd in observed]
    assert [
        "/usr/bin/systemctl",
        "--user",
        "restart",
        "tangleark-manager.service",
    ] in commands
    assert [
        "/usr/bin/systemctl",
        "--user",
        "is-active",
        "--quiet",
        "tangleark-manager.service",
    ] in commands


def test_upgrade_rejects_directory_outside_git_checkout(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        upgrade_impl.shutil,
        "which",
        lambda name: shutil_which(name) or f"/missing/{name}",
    )

    with pytest.raises(UpgradeError, match="not a Git checkout"):
        _upgrade(tmp_path)


def test_upgrade_rejects_checkout_without_origin(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "checkout"
    root.mkdir()
    _git(root, "init", "--initial-branch=main")
    monkeypatch.setattr(
        upgrade_impl.shutil,
        "which",
        lambda name: shutil_which(name) or f"/missing/{name}",
    )

    with pytest.raises(UpgradeError, match="no trustworthy origin"):
        _upgrade(root)


def test_clean_host_upgrade_executes_exact_origin_tag_and_systemd(
    tmp_path: Path, monkeypatch
) -> None:
    checkout, origin, previous, target = _release_checkout(tmp_path)
    command_log = tmp_path / "commands.log"
    tool_root = _fake_deployment_tools(tmp_path)
    config_root = tmp_path / "config"
    unit = config_root / "systemd" / "user" / "tangleark-manager.service"
    unit.parent.mkdir(parents=True)
    unit.write_text("[Service]\n", encoding="utf-8")
    monkeypatch.setenv("PATH", f"{tool_root}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_root))
    monkeypatch.setenv("TANGLEARK_TEST_COMMAND_LOG", str(command_log))
    monkeypatch.setattr(upgrade_impl, "_validate_checkout", lambda _root, _git: None)
    monkeypatch.setattr(upgrade_impl, "_CANONICAL_FETCH_URL", str(origin))

    def reader(repo: Path, tag: str):
        del repo
        commit = previous if tag == "v0.1.0" else target
        return upgrade_impl.SignatureEvidence(True, True, "A1B2C3", commit)

    result = upgrade(
        checkout,
        "v0.2.0",
        backup_root=tmp_path / "backups",
        execute=True,
        expected_commit=target,
        trusted_fingerprints={"A1B2C3"},
        previous_tag="v0.1.0",
        previous_commit=previous,
        reader=reader,
    )

    assert result.previous_commit == previous
    assert result.target_commit == target
    assert _git(checkout, "rev-parse", "HEAD") == target
    assert (checkout / "release.txt").read_text(encoding="utf-8") == "target\n"
    commands = command_log.read_text(encoding="utf-8")
    assert "uv sync --locked" in commands
    assert "--file" in commands
    assert "up -d --wait --pull never" in commands
    assert "systemctl --user daemon-reload" in commands
    assert "systemctl --user restart tangleark-manager.service" in commands
    assert "systemctl --user is-active --quiet tangleark-manager.service" in commands
    assert f"Environment=TANGLEARK_RELEASE_COMMIT={target}" in unit.read_text(encoding="utf-8")


def test_clean_host_failed_target_automatically_restores_previous_commit(
    tmp_path: Path, monkeypatch
) -> None:
    checkout, origin, previous, target = _release_checkout(tmp_path)
    command_log = tmp_path / "commands.log"
    tool_root = _fake_deployment_tools(tmp_path)
    config_root = tmp_path / "config"
    unit = config_root / "systemd" / "user" / "tangleark-manager.service"
    unit.parent.mkdir(parents=True)
    unit.write_text("previous-unit\n", encoding="utf-8")
    monkeypatch.setenv("PATH", f"{tool_root}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config_root))
    monkeypatch.setenv("TANGLEARK_TEST_COMMAND_LOG", str(command_log))
    monkeypatch.setenv("TANGLEARK_TEST_FAIL_TARGET_ONCE", str(tmp_path / "failed-once"))
    monkeypatch.setattr(upgrade_impl, "_validate_checkout", lambda _root, _git: None)
    monkeypatch.setattr(upgrade_impl, "_CANONICAL_FETCH_URL", str(origin))

    def reader(repo: Path, tag: str):
        del repo
        commit = previous if tag == "v0.1.0" else target
        return upgrade_impl.SignatureEvidence(True, True, "A1B2C3", commit)

    with pytest.raises(UpgradeError, match="previous release was restored"):
        upgrade(
            checkout,
            "v0.2.0",
            backup_root=tmp_path / "backups",
            execute=True,
            expected_commit=target,
            trusted_fingerprints={"A1B2C3"},
            previous_tag="v0.1.0",
            previous_commit=previous,
            reader=reader,
        )

    assert target != previous
    assert _git(checkout, "rev-parse", "HEAD") == previous
    assert (checkout / "release.txt").read_text(encoding="utf-8") == "previous\n"
    assert unit.read_text(encoding="utf-8") == "previous-unit\n"
    assert command_log.read_text(encoding="utf-8").count("up -d --wait --pull never") == 2


def shutil_which(name: str) -> str | None:
    """Return a real executable for Git and deterministic placeholders otherwise."""
    if name == "git":
        return _REAL_GIT
    return None


def test_upgrade_reads_no_shell_compose_prefix(tmp_path: Path, monkeypatch) -> None:
    env_path = tmp_path / ".env"
    env_path.write_text(
        'TANGLEARK_COMPOSE_COMMAND="sudo -n /usr/bin/docker compose"\n', encoding="utf-8"
    )
    monkeypatch.setattr(upgrade_impl.shutil, "which", lambda name: "/usr/bin/sudo")

    assert upgrade_impl._compose_command(env_path, "/usr/bin/docker") == (
        "/usr/bin/sudo",
        "-n",
        "/usr/bin/docker",
        "compose",
    )


@pytest.mark.parametrize(
    "origin",
    [
        "https://github.com/Jason-Vaughan/TangleArk",
        "https://github.com/Jason-Vaughan/TangleArk.git",
        "git@github.com:Jason-Vaughan/TangleArk.git",
        "ssh://git@github.com/Jason-Vaughan/TangleArk",
    ],
)
def test_checkout_accepts_only_canonical_origin_forms(
    tmp_path: Path, monkeypatch, origin: str
) -> None:
    def output(_git: str, _root: Path, args: list[str]) -> str:
        if args[-1] == "--is-inside-work-tree":
            return "true"
        if args[-1] == "--show-toplevel":
            return str(tmp_path)
        return origin

    monkeypatch.setattr(upgrade_impl, "_git_text", output)
    upgrade_impl._validate_checkout(tmp_path, "/usr/bin/git")

    for hostile in (
        "https://github.com/attacker/TangleArk.git",
        "https://github.com/Jason-Vaughan/TangleArk.git@evil.invalid/repo",
        "git@evil.invalid:Jason-Vaughan/TangleArk.git",
        "file:///tmp/TangleArk.git",
    ):
        monkeypatch.setattr(
            upgrade_impl,
            "_git_text",
            lambda _git, _root, args, value=hostile: (
                "true"
                if args[-1] == "--is-inside-work-tree"
                else str(tmp_path)
                if args[-1] == "--show-toplevel"
                else value
            ),
        )
        with pytest.raises(UpgradeError, match="canonical"):
            upgrade_impl._validate_checkout(tmp_path, "/usr/bin/git")


@pytest.mark.parametrize(
    ("evidence", "message"),
    [
        (upgrade_impl.SignatureEvidence(False, False, None, "b" * 40), "lightweight"),
        (upgrade_impl.SignatureEvidence(True, False, None, "b" * 40), "did not verify"),
        (upgrade_impl.SignatureEvidence(True, True, "OTHER", "b" * 40), "not trusted"),
        (upgrade_impl.SignatureEvidence(True, True, "A1B2C3", "c" * 40), "expected full SHA"),
    ],
)
def test_release_evidence_fails_closed(evidence, message: str) -> None:
    with pytest.raises(UpgradeError, match=message):
        upgrade_impl._validate_evidence(evidence, "b" * 40, {"A1B2C3"})


def test_downgrade_is_rejected_before_target_import(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(upgrade_impl, "_git_text", lambda *_args, **_kwargs: "a" * 40)
    monkeypatch.setattr(upgrade_impl, "_require_authenticated", lambda *_args: "A1B2C3")
    imported = False

    def import_target(*_args):
        nonlocal imported
        imported = True
        return "A1B2C3"

    monkeypatch.setattr(upgrade_impl, "_import_target", import_target)
    with pytest.raises(UpgradeError, match="downgrade"):
        upgrade_impl._authenticate_transition(
            tmp_path,
            "/usr/bin/git",
            "v0.9.0",
            "b" * 40,
            {"A1B2C3"},
            "v1.0.0",
            "a" * 40,
            None,
        )
    assert imported is False


def test_conflicting_local_tag_is_never_replaced(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(upgrade_impl, "_git_check", lambda *_args: None)
    monkeypatch.setattr(
        upgrade_impl,
        "_signature_evidence",
        lambda *_args: upgrade_impl.SignatureEvidence(True, True, "A1B2C3", "b" * 40, "c" * 40),
    )
    monkeypatch.setattr(upgrade_impl, "_git_optional", lambda *_args: "d" * 40)
    with pytest.raises(UpgradeError, match="conflicts"):
        upgrade_impl._import_target(
            tmp_path,
            "/usr/bin/git",
            "v0.2.0",
            "b" * 40,
            {"A1B2C3"},
            None,
        )


def _git(root: Path, *arguments: str) -> str:
    """Run Git in a temporary repository and return stripped stdout."""
    result = subprocess.run(
        ["git", *arguments],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _release_checkout(tmp_path: Path) -> tuple[Path, Path, str, str]:
    """Create a clean clone whose origin owns an exact annotated release tag."""
    origin = tmp_path / "origin.git"
    origin.mkdir()
    _git(origin, "init", "--bare", "--initial-branch=main")
    seed = tmp_path / "seed"
    seed.mkdir()
    _git(seed, "init", "--initial-branch=main")
    _git(seed, "config", "user.name", "TangleArk Test")
    _git(seed, "config", "user.email", "tangleark@example.invalid")
    (seed / "deploy").mkdir()
    (seed / "deploy" / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    (seed / ".gitignore").write_text("deploy/.env\n", encoding="utf-8")
    (seed / "release.txt").write_text("previous\n", encoding="utf-8")
    (seed / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    _git(seed, "add", ".")
    _git(seed, "commit", "-m", "previous release")
    previous = _git(seed, "rev-parse", "HEAD")
    _git(seed, "tag", "-a", "v0.1.0", "-m", "v0.1.0")
    _git(seed, "remote", "add", "origin", str(origin))
    _git(seed, "push", "-u", "origin", "main", "refs/tags/v0.1.0")
    (seed / "release.txt").write_text("target\n", encoding="utf-8")
    _git(seed, "add", "release.txt")
    _git(seed, "commit", "-m", "target release")
    target = _git(seed, "rev-parse", "HEAD")
    _git(seed, "tag", "-a", "v0.2.0", "-m", "v0.2.0")
    _git(seed, "push", "origin", "main", "refs/tags/v0.2.0")
    checkout = tmp_path / "checkout"
    subprocess.run(
        ["git", "clone", str(origin), str(checkout)],
        check=True,
        capture_output=True,
        text=True,
    )
    _git(checkout, "switch", "--detach", previous)
    (checkout / "deploy" / ".env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    return checkout, origin, previous, target


def _fake_deployment_tools(tmp_path: Path) -> Path:
    """Create non-deploying uv, Docker, and systemctl command recorders."""
    tool_root = tmp_path / "tools"
    tool_root.mkdir()
    script = """#!/bin/sh
set -eu
printf '%s' "$(basename "$0")" >> "$TANGLEARK_TEST_COMMAND_LOG"
printf ' %s' "$@" >> "$TANGLEARK_TEST_COMMAND_LOG"
printf '\\n' >> "$TANGLEARK_TEST_COMMAND_LOG"
if [ "$(basename "$0")" = docker ]; then
 case " $* " in *" up "*)
  marker="${TANGLEARK_TEST_FAIL_TARGET_ONCE-}"
  if [ -n "$marker" ] && [ "$(cat ../release.txt)" = target ] && [ ! -e "$marker" ]; then
    : > "$marker"
    exit 1
  fi;;
 esac
fi
"""
    for name in ("uv", "docker", "systemctl"):
        executable = tool_root / name
        executable.write_text(script, encoding="utf-8")
        executable.chmod(0o755)
    return tool_root
