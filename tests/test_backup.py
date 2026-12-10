"""Tests for safe backup definitions and honest resilience reporting."""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

import tangleark.backup as backup_module
from tangleark.backup import (
    BackupConfig,
    BackupError,
    assess_resilience,
    build_backup_plan,
    build_restic_init_command,
    initialize_restic_repository,
    load_backup_config,
    preflight_backup_target,
    run_backup,
)

_REAL_PHYSICAL_DEVICE = backup_module._default_physical_device


def make_config(tmp_path: Path) -> BackupConfig:
    """Create a credential-free fixture configuration."""
    source = tmp_path / "source" / "archive"
    target = tmp_path / "target"
    config = tmp_path / "source" / "config"
    manifests = tmp_path / "source" / "manifests"
    for path in (source, target, target / "restic", config, manifests):
        path.mkdir(parents=True, exist_ok=True)
    excludes = tmp_path / "restic-excludes.txt"
    excludes.write_text("# Active exclusions are intentionally unsupported.\n", encoding="utf-8")
    return BackupConfig(
        archive_source=source,
        target_mount=target,
        restic_repository=target / "restic",
        restic_sources=(config, manifests),
        restic_excludes=excludes,
        restic_source_physical_devices=("source-device", "source-device"),
    )


def independent_device(path: Path) -> int:
    """Return distinct fake device identifiers for source and target fixtures."""
    return 2 if "target" in path.parts else 1


def independent_physical_device(path: Path) -> str:
    """Return distinct fake whole-device identifiers for source and target fixtures."""
    return "target-device" if "target" in path.parts else "source-device"


@pytest.fixture(autouse=True)
def fake_physical_devices(monkeypatch) -> None:
    """Keep unit fixtures independent of the host's real storage layout."""
    monkeypatch.setattr(backup_module, "_default_physical_device", independent_physical_device)


def test_macos_physical_device_traverses_apfs_container(tmp_path: Path, monkeypatch) -> None:
    """An APFS synthesized container resolves through its store to the whole disk."""
    resolved = str(tmp_path.resolve())
    information = {
        resolved: {"DeviceIdentifier": "disk3s1", "ParentWholeDisk": "disk3"},
        "disk3": {
            "DeviceIdentifier": "disk3",
            "APFSPhysicalStores": [{"APFSPhysicalStore": "disk0s2"}],
        },
        "disk0s2": {"DeviceIdentifier": "disk0s2", "ParentWholeDisk": "disk0"},
        "disk0": {"DeviceIdentifier": "disk0"},
    }

    def diskutil(argv, **_kwargs) -> subprocess.CompletedProcess[bytes]:
        payload = plistlib.dumps(information[argv[-1]])
        return subprocess.CompletedProcess(argv, 0, payload, b"")

    monkeypatch.setattr(backup_module.sys, "platform", "darwin")
    monkeypatch.setattr(backup_module, "_approved_executable", lambda name: name)
    monkeypatch.setattr(backup_module.subprocess, "run", diskutil)

    assert _REAL_PHYSICAL_DEVICE(tmp_path) == "disk0"


def test_linux_physical_device_traverses_partition_parent(tmp_path: Path, monkeypatch) -> None:
    """A Linux partition resolves through lsblk to its whole block device."""

    def block_tools(argv, **_kwargs) -> subprocess.CompletedProcess[str]:
        if argv[0] == "findmnt":
            output = "/dev/nvme0n1p2\n"
        else:
            output = json.dumps(
                {
                    "blockdevices": [
                        {
                            "name": "/dev/nvme0n1",
                            "type": "disk",
                            "pkname": None,
                            "children": [
                                {
                                    "name": "/dev/nvme0n1p2",
                                    "type": "part",
                                    "pkname": "/dev/nvme0n1",
                                }
                            ],
                        }
                    ]
                }
            )
        return subprocess.CompletedProcess(argv, 0, output, "")

    monkeypatch.setattr(backup_module.sys, "platform", "linux")
    monkeypatch.setattr(backup_module, "_approved_executable", lambda name: name)
    monkeypatch.setattr(backup_module.subprocess, "run", block_tools)

    assert _REAL_PHYSICAL_DEVICE(tmp_path) == "/dev/nvme0n1"


def test_linux_physical_device_traverses_device_mapper(tmp_path: Path, monkeypatch) -> None:
    """A mapped volume resolves through its partition to the underlying physical disk."""

    def block_tools(argv, **_kwargs) -> subprocess.CompletedProcess[str]:
        if argv[0] == "findmnt":
            output = "/dev/dm-0\n"
        else:
            output = json.dumps(
                {
                    "blockdevices": [
                        {
                            "name": "/dev/sda",
                            "type": "disk",
                            "children": [
                                {
                                    "name": "/dev/sda2",
                                    "type": "part",
                                    "pkname": "/dev/sda",
                                    "children": [
                                        {
                                            "name": "/dev/dm-0",
                                            "type": "crypt",
                                            "pkname": "/dev/sda2",
                                        }
                                    ],
                                }
                            ],
                        }
                    ]
                }
            )
        return subprocess.CompletedProcess(argv, 0, output, "")

    monkeypatch.setattr(backup_module.sys, "platform", "linux")
    monkeypatch.setattr(backup_module, "_approved_executable", lambda name: name)
    monkeypatch.setattr(backup_module.subprocess, "run", block_tools)

    assert _REAL_PHYSICAL_DEVICE(tmp_path) == "/dev/sda"


_BACKUP_SOURCES: dict[str, tuple[Path, ...]] = {}


def success_runner(argv) -> subprocess.CompletedProcess[str]:
    """Return a successful subprocess result without executing external tools."""
    arguments = list(argv)
    repository = arguments[arguments.index("--repo") + 1] if "--repo" in arguments else ""
    if arguments[0] == "rsync":
        source = Path(arguments[-2].rstrip(os.sep))
        destination = Path(arguments[-1].rstrip(os.sep))
        if "--dry-run" not in arguments:
            shutil.copytree(source, destination, symlinks=True, dirs_exist_ok=True)
        stdout = "ok"
    elif "backup" in arguments:
        Path(repository).mkdir(parents=True, exist_ok=True)
        source_start = arguments.index("--exclude-file") + 2
        sources = tuple(Path(value) for value in arguments[source_start:] if value != "--dry-run")
        _BACKUP_SOURCES[repository] = sources
        stdout = '{"message_type":"summary","snapshot_id":"abc123"}\n'
    elif "restore" in arguments:
        target = Path(arguments[arguments.index("--target") + 1])
        for source in _BACKUP_SOURCES[repository]:
            restored = target.joinpath(*source.resolve().parts[1:])
            if source.is_dir():
                shutil.copytree(source, restored, symlinks=True)
            else:
                restored.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, restored, follow_symlinks=False)
        stdout = "verified"
    elif "snapshots" in arguments:
        stdout = '[{"id":"abc123","short_id":"abc123"}]'
    else:
        stdout = "ok"
    return subprocess.CompletedProcess(argv, 0, stdout, "")


def test_plan_defaults_to_non_destructive_dry_run(tmp_path: Path) -> None:
    """Both commands dry-run by default and rsync never deletes target content."""
    plan = build_backup_plan(make_config(tmp_path))
    assert "--dry-run" in plan.rsync
    assert "--dry-run" in plan.restic
    assert "--delete" not in plan.rsync
    assert "--hard-links" in plan.rsync
    assert plan.rsync.count("--one-file-system") == 2
    assert "--one-file-system" in plan.restic
    assert "--no-lock" in plan.restic
    assert "--no-cache" in plan.restic
    assert plan.rsync[-2].endswith("source/archive/")
    assert plan.rsync[-1].endswith("target/archives/")


def test_restic_plan_carries_excludes_and_state_sources(tmp_path: Path) -> None:
    """Restic receives the excludes definition and every configured state path."""
    config = make_config(tmp_path)
    command = build_backup_plan(config).restic
    assert command[command.index("--exclude-file") + 1] == str(config.restic_excludes)
    assert str(config.restic_sources[0].resolve()) in command
    assert str(config.restic_sources[1].resolve()) in command


def test_restic_init_requires_explicit_execute(tmp_path: Path) -> None:
    """Repository initialization is safety-checked and inert by default."""
    config = make_config(tmp_path)
    calls: list[tuple[str, ...]] = []

    def runner(argv) -> subprocess.CompletedProcess[str]:
        calls.append(tuple(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    command = initialize_restic_repository(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=runner,
    )
    assert command == build_restic_init_command(config)
    assert calls == []

    initialize_restic_repository(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=runner,
    )
    assert len(calls) == 1
    assert calls == [command]


def test_production_init_runs_relative_to_anchored_repository(tmp_path: Path, monkeypatch) -> None:
    """The real subprocess boundary uses the held repository as its working directory."""
    config = make_config(tmp_path)
    calls: list[tuple[tuple[str, ...], dict[str, object]]] = []

    def run(argv, **kwargs) -> subprocess.CompletedProcess[str]:
        cache = Path(kwargs["env"]["RESTIC_CACHE_DIR"])
        assert cache.is_dir() and not cache.is_symlink()
        assert stat.S_IMODE(cache.stat().st_mode) == 0o700
        calls.append((tuple(argv), kwargs))
        return subprocess.CompletedProcess(argv, 0, "", "")

    password = tmp_path / "password"
    password.write_text("secret\n", encoding="utf-8")
    password.chmod(0o600)
    monkeypatch.setenv("RESTIC_PASSWORD_FILE", str(password))
    monkeypatch.setattr(backup_module, "_approved_executable", lambda name: name)
    monkeypatch.setattr(backup_module.subprocess, "run", run)
    initialize_restic_repository(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
    )

    assert len(calls) == 1
    command, options = calls[0]
    assert command == ("restic", "--repo", ".", "init")
    assert options["preexec_fn"] is not None
    assert len(options["pass_fds"]) == 2
    assert options["env"]["RESTIC_PASSWORD_FILE"].startswith("/dev/fd/")
    assert not Path(options["env"]["RESTIC_CACHE_DIR"]).exists()


def test_production_runner_enters_held_directory(tmp_path: Path, monkeypatch) -> None:
    """The real POSIX subprocess path executes from the descriptor, not its pathname."""
    held = tmp_path / "held"
    held.mkdir()
    approved = tmp_path / "approved"
    approved.mkdir()
    executable = approved / "print-working-directory"
    executable.write_text("#!/bin/sh\npwd\n", encoding="utf-8")
    executable.chmod(0o755)
    monkeypatch.setattr(backup_module, "_APPROVED_TOOL_DIRECTORIES", (str(approved),))
    descriptor = os.open(held, os.O_RDONLY)
    try:
        result = backup_module._subprocess_runner(
            ("print-working-directory",),
            pass_fds=(descriptor,),
            cwd_fd=descriptor,
        )
    finally:
        os.close(descriptor)

    assert result.returncode == 0
    assert Path(result.stdout.strip()).resolve() == held.resolve()


def test_runner_ignores_path_and_limits_restic_credential(tmp_path: Path, monkeypatch) -> None:
    approved = tmp_path / "approved"
    hostile = tmp_path / "hostile"
    approved.mkdir()
    hostile.mkdir()
    for name in ("rsync", "restic"):
        executable = approved / name
        executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        decoy = hostile / name
        decoy.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
        decoy.chmod(0o755)
    password = tmp_path / "password"
    password.write_text("secret\n", encoding="utf-8")
    password.chmod(0o600)
    monkeypatch.setattr(backup_module, "_APPROVED_TOOL_DIRECTORIES", (str(approved),))
    monkeypatch.setenv("PATH", str(hostile))
    monkeypatch.setenv("RESTIC_PASSWORD_FILE", str(password))
    monkeypatch.setenv("RESTIC_PASSWORD", "must-not-leak")
    monkeypatch.setenv("RESTIC_CACHE_DIR", str(hostile))
    monkeypatch.setenv("TMPDIR", str(hostile))
    calls: list[tuple[tuple[str, ...], dict[str, str]]] = []

    def run(argv, **kwargs) -> subprocess.CompletedProcess[str]:
        environment = dict(kwargs["env"])
        if "RESTIC_PASSWORD_FILE" in environment:
            descriptor = int(environment["RESTIC_PASSWORD_FILE"].rsplit("/", 1)[-1])
            assert os.read(descriptor, 100) == b"secret\n"
            cache = Path(environment["RESTIC_CACHE_DIR"])
            assert cache.is_dir() and not cache.is_symlink()
            assert cache != hostile
            assert cache.parent.resolve() == backup_module._RESTIC_CACHE_PARENT.resolve()
            info = cache.stat()
            assert info.st_uid == os.geteuid()
            assert stat.S_IMODE(info.st_mode) == 0o700
        calls.append((tuple(argv), environment))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(backup_module.subprocess, "run", run)
    backup_module._subprocess_runner(("rsync", "--version"))
    backup_module._subprocess_runner(("restic", "version"))

    assert calls[0] == ((str(approved / "rsync"), "--version"), {})
    assert calls[1][0][0] == str(approved / "restic")
    assert set(calls[1][1]) == {"RESTIC_PASSWORD_FILE", "RESTIC_CACHE_DIR"}
    assert str(password) not in calls[1][1].values()
    assert not Path(calls[1][1]["RESTIC_CACHE_DIR"]).exists()


def test_password_file_and_symlinked_tool_fail_closed(tmp_path: Path, monkeypatch) -> None:
    real = tmp_path / "real-password"
    real.write_text("secret\n", encoding="utf-8")
    real.chmod(0o600)
    linked = tmp_path / "password"
    linked.symlink_to(real)
    monkeypatch.setenv("RESTIC_PASSWORD_FILE", str(linked))
    with pytest.raises(BackupError, match="regular file"):
        backup_module._validated_password_file()

    loose = tmp_path / "loose"
    loose.write_text("secret\n", encoding="utf-8")
    loose.chmod(0o644)
    monkeypatch.setenv("RESTIC_PASSWORD_FILE", str(loose))
    with pytest.raises(BackupError, match="group or others"):
        backup_module._validated_password_file()

    approved = tmp_path / "approved"
    approved.mkdir()
    outside_tool = tmp_path / "outside-rsync"
    outside_tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    outside_tool.chmod(0o755)
    (approved / "rsync").symlink_to(outside_tool)
    monkeypatch.setattr(backup_module, "_APPROVED_TOOL_DIRECTORIES", (str(approved),))
    with pytest.raises(BackupError, match="symlink"):
        backup_module._approved_executable("rsync")


def test_restic_cache_rejects_symlink_and_non_private_directory(tmp_path: Path) -> None:
    private = tmp_path / "private-cache"
    private.mkdir(mode=0o700)
    linked = tmp_path / "linked-cache"
    linked.symlink_to(private, target_is_directory=True)
    with pytest.raises(BackupError, match="private regular directory"):
        backup_module._validated_cache_directory(linked)

    loose = tmp_path / "loose-cache"
    loose.mkdir(mode=0o755)
    with pytest.raises(BackupError, match="not private"):
        backup_module._validated_cache_directory(loose)


def test_restic_cache_cleanup_does_not_remove_replacement() -> None:
    replacement: Path | None = None
    moved: Path | None = None
    try:
        with (
            pytest.raises(BackupError, match="identity changed"),
            backup_module._private_restic_cache() as (cache, descriptor),
        ):
            moved = cache.with_name(f"{cache.name}-moved")
            cache.rename(moved)
            cache.mkdir(mode=0o700)
            replacement = cache
            (replacement / "attacker-sentinel").write_text("keep", encoding="utf-8")
            with pytest.raises(BackupError, match="identity changed"):
                backup_module._require_cache_identity(cache, descriptor)
        assert replacement is not None
        assert (replacement / "attacker-sentinel").read_text(encoding="utf-8") == "keep"
    finally:
        if replacement is not None:
            shutil.rmtree(replacement, ignore_errors=True)
        if moved is not None:
            shutil.rmtree(moved, ignore_errors=True)


def test_restic_cache_cleanup_does_not_follow_substituted_symlink(tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.mkdir()
    sentinel = victim / "sentinel"
    sentinel.write_text("keep", encoding="utf-8")
    linked: Path | None = None
    moved: Path | None = None
    try:
        with (
            pytest.raises(BackupError, match="identity changed"),
            backup_module._private_restic_cache() as (cache, _descriptor),
        ):
            moved = cache.with_name(f"{cache.name}-moved")
            cache.rename(moved)
            cache.symlink_to(victim, target_is_directory=True)
            linked = cache
        assert sentinel.read_text(encoding="utf-8") == "keep"
        assert linked is not None and linked.is_symlink()
    finally:
        if linked is not None:
            linked.unlink(missing_ok=True)
        if moved is not None:
            shutil.rmtree(moved, ignore_errors=True)


def test_versioned_package_manager_symlink_resolves_to_canonical_binary(
    tmp_path: Path, monkeypatch
) -> None:
    approved = tmp_path / "bin"
    cellar = tmp_path / "Cellar"
    real = cellar / "restic" / "1.2.3" / "bin" / "restic"
    approved.mkdir()
    real.parent.mkdir(parents=True)
    real.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    real.chmod(0o755)
    linked = approved / "restic"
    linked.symlink_to(real)
    monkeypatch.setattr(backup_module, "_APPROVED_TOOL_DIRECTORIES", (str(approved),))
    monkeypatch.setattr(backup_module, "_APPROVED_TOOL_REALPATH_ROOTS", (str(cellar),))

    assert backup_module._approved_executable("restic") == str(real)
    assert backup_module._require_approved_absolute(str(linked)) == str(real)


@pytest.mark.skipif(
    shutil.which("restic") is None or shutil.which("rsync") is None,
    reason="restic and rsync are required for real backup integration",
)
def test_real_tools_preserve_anchored_metadata_and_hardlinks(tmp_path: Path, monkeypatch) -> None:
    """Real rsync/restic execution satisfies the portable evidence contract."""
    for tool in ("restic", "rsync"):
        try:
            backup_module._approved_executable(tool)
        except BackupError as error:
            pytest.skip(f"{tool} is installed only through a rejected path: {error}")
    fixture = make_config(tmp_path)
    fixture.restic_repository.rmdir()
    config_path = tmp_path / "backup.toml"
    config_path.write_text(
        """[backup]
archive_source = "source/archive"
target_mount = "target"
restic_repository = "target/restic"
restic_sources = ["source/config", "source/manifests"]
restic_excludes = "restic-excludes.txt"
source_physical_device = "source-device"
target_physical_device = "target-device"
restic_source_physical_devices = ["source-device", "source-device"]
""",
        encoding="utf-8",
    )
    config = load_backup_config(config_path)
    archive_first = config.archive_source / "fixture.zim"
    archive_second = config.archive_source / "fixture-copy.zim"
    archive_first.write_bytes(b"archive")
    os.link(archive_first, archive_second)
    first = config.restic_sources[0] / "first.db"
    second = config.restic_sources[0] / "second.db"
    first.write_bytes(b"shared")
    first.chmod(0o640)
    os.link(first, second)
    password = tmp_path / "restic-password"
    password.write_text("tangleark-integration-only\n", encoding="utf-8")
    password.chmod(0o600)
    monkeypatch.setenv("RESTIC_PASSWORD_FILE", str(password))

    initialize_restic_repository(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
    )
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
    )
    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
    )

    assert status.state == "backup_present"
    assert status.restore_tested is False


def test_restic_init_revalidates_target_before_command(tmp_path: Path) -> None:
    """A target lost after initial preflight cannot receive repository writes."""
    config = make_config(tmp_path)
    checks = 0
    calls: list[tuple[str, ...]] = []

    def mounted(_path: Path) -> bool:
        nonlocal checks
        checks += 1
        return checks == 1

    def runner(argv) -> subprocess.CompletedProcess[str]:
        calls.append(tuple(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    with pytest.raises(BackupError, match="not a mounted filesystem"):
        initialize_restic_repository(
            config,
            execute=True,
            mount_checker=mounted,
            device_getter=independent_device,
            runner=runner,
        )
    assert calls == []


def test_restic_init_rechecks_created_repository_device(tmp_path: Path) -> None:
    """Repository creation cannot cross onto an unexpected nested filesystem."""
    config = make_config(tmp_path)
    config.restic_repository.rmdir()

    def runner(argv) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 0, "", "")

    def devices(path: Path) -> int:
        if path.resolve() == config.restic_repository.resolve():
            return 1
        return independent_device(path)

    with pytest.raises(BackupError, match="repository is not on the verified target filesystem"):
        initialize_restic_repository(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=devices,
            runner=runner,
        )


def test_preflight_rejects_missing_target(tmp_path: Path) -> None:
    """A missing target cannot silently become a directory on the source disk."""
    config = make_config(tmp_path)
    config.restic_repository.rmdir()
    config.target_mount.rmdir()
    with pytest.raises(BackupError, match="target is missing"):
        preflight_backup_target(config)


def test_preflight_rejects_unmounted_target(tmp_path: Path) -> None:
    """An ordinary directory is not accepted as a backup filesystem."""
    config = make_config(tmp_path)
    with pytest.raises(BackupError, match="not a mounted filesystem"):
        preflight_backup_target(config, mount_checker=lambda _path: False)


def test_preflight_rejects_symlink_target(tmp_path: Path) -> None:
    """A symlink cannot redirect a configured target to an unsafe directory."""
    config = make_config(tmp_path)
    real_target = config.target_mount
    link = tmp_path / "target-link"
    link.symlink_to(real_target, target_is_directory=True)
    linked_config = BackupConfig(
        archive_source=config.archive_source,
        target_mount=link,
        restic_repository=link / "restic",
        restic_sources=config.restic_sources,
        restic_excludes=config.restic_excludes,
        restic_source_physical_devices=config.restic_source_physical_devices,
    )
    with pytest.raises(BackupError, match="symbolic link"):
        preflight_backup_target(linked_config, mount_checker=lambda _path: True)


def test_preflight_rejects_same_filesystem_target(tmp_path: Path) -> None:
    """A mounted path on the source device still represents only one disk copy."""
    config = make_config(tmp_path)
    with pytest.raises(BackupError, match="one disk copy"):
        preflight_backup_target(
            config, mount_checker=lambda _path: True, device_getter=lambda _path: 7
        )


def test_preflight_requires_distinct_physical_device_attestations(tmp_path: Path) -> None:
    """Different filesystem IDs alone cannot prove physical disk independence."""
    config = make_config(tmp_path)
    same_disk = BackupConfig(
        archive_source=config.archive_source,
        target_mount=config.target_mount,
        restic_repository=config.restic_repository,
        restic_sources=config.restic_sources,
        restic_excludes=config.restic_excludes,
        source_physical_device="disk0",
        target_physical_device="disk0",
        restic_source_physical_devices=config.restic_source_physical_devices,
    )
    with pytest.raises(BackupError, match="same physical device"):
        preflight_backup_target(
            same_disk,
            mount_checker=lambda _path: True,
            device_getter=independent_device,
            physical_device_getter=lambda _path: "disk0",
        )


def test_preflight_rejects_forged_physical_device_attestation(tmp_path: Path) -> None:
    """Operator labels cannot override the whole devices reported by the operating system."""
    config = make_config(tmp_path)
    forged = BackupConfig(
        archive_source=config.archive_source,
        target_mount=config.target_mount,
        restic_repository=config.restic_repository,
        restic_sources=config.restic_sources,
        restic_excludes=config.restic_excludes,
        source_physical_device="forged-device",
        target_physical_device=config.target_physical_device,
        restic_source_physical_devices=config.restic_source_physical_devices,
    )
    with pytest.raises(BackupError, match="does not match the operating system"):
        preflight_backup_target(
            forged, mount_checker=lambda _path: True, device_getter=independent_device
        )


def test_preflight_checks_every_restic_source_device(tmp_path: Path) -> None:
    """State sources cannot reside on the same filesystem as their repository."""
    config = make_config(tmp_path)

    def source_devices(path: Path) -> int:
        return 1 if path.resolve() == config.archive_source.resolve() else 2

    with pytest.raises(BackupError, match="restic source is on the backup target"):
        preflight_backup_target(
            config, mount_checker=lambda _path: True, device_getter=source_devices
        )


def test_preflight_checks_every_restic_source_physical_device(tmp_path: Path) -> None:
    """A source partition on the target disk cannot claim physical independence."""
    config = make_config(tmp_path)
    unsafe = BackupConfig(
        archive_source=config.archive_source,
        target_mount=config.target_mount,
        restic_repository=config.restic_repository,
        restic_sources=config.restic_sources,
        restic_excludes=config.restic_excludes,
        source_physical_device=config.source_physical_device,
        target_physical_device=config.target_physical_device,
        restic_source_physical_devices=(config.target_physical_device, "source-device"),
    )
    with pytest.raises(BackupError, match="attested on the target physical device"):
        preflight_backup_target(
            unsafe, mount_checker=lambda _path: True, device_getter=independent_device
        )


@pytest.mark.parametrize("storage", ["repository", "archives", "receipt"])
def test_preflight_rejects_storage_mounted_from_source_device(tmp_path: Path, storage: str) -> None:
    """Nested storage mounts must remain on the verified target filesystem."""
    config = make_config(tmp_path)
    paths = {
        "repository": config.restic_repository,
        "archives": config.archive_destination,
        "receipt": config.receipt_path.parent,
    }
    unsafe_path = paths[storage]
    unsafe_path.mkdir(parents=True, exist_ok=True)

    def devices(path: Path) -> int:
        resolved = path.resolve()
        if resolved == unsafe_path.resolve():
            return 1
        return 2 if "target" in resolved.parts else 1

    with pytest.raises(BackupError, match="not on the verified target filesystem"):
        preflight_backup_target(config, mount_checker=lambda _path: True, device_getter=devices)


def test_preflight_rejects_repository_archive_collision(tmp_path: Path) -> None:
    """Restic metadata cannot be nested inside the rsync archive destination."""
    config = make_config(tmp_path)
    colliding = BackupConfig(
        archive_source=config.archive_source,
        target_mount=config.target_mount,
        restic_repository=config.archive_destination / "restic",
        restic_sources=config.restic_sources,
        restic_excludes=config.restic_excludes,
        restic_source_physical_devices=config.restic_source_physical_devices,
    )
    with pytest.raises(BackupError, match="repository and archive destination"):
        preflight_backup_target(
            colliding, mount_checker=lambda _path: True, device_getter=independent_device
        )


def test_preflight_rejects_restic_source_on_target(tmp_path: Path) -> None:
    """Restic cannot recursively back up its own repository or target."""
    config = make_config(tmp_path)
    colliding = BackupConfig(
        archive_source=config.archive_source,
        target_mount=config.target_mount,
        restic_repository=config.restic_repository,
        restic_sources=(config.target_mount / "state",),
        restic_excludes=config.restic_excludes,
        restic_source_physical_devices=(config.source_physical_device,),
    )
    with pytest.raises(BackupError, match="restic source must not overlap"):
        preflight_backup_target(
            colliding, mount_checker=lambda _path: True, device_getter=independent_device
        )


def test_preflight_rejects_receipt_repository_collision(tmp_path: Path) -> None:
    """The success receipt cannot be written inside restic's repository."""
    config = make_config(tmp_path)
    colliding = BackupConfig(
        archive_source=config.archive_source,
        target_mount=config.target_mount,
        restic_repository=config.target_mount / ".tangleark",
        restic_sources=config.restic_sources,
        restic_excludes=config.restic_excludes,
        restic_source_physical_devices=config.restic_source_physical_devices,
    )
    with pytest.raises(BackupError, match="receipt must not overlap"):
        preflight_backup_target(
            colliding, mount_checker=lambda _path: True, device_getter=independent_device
        )


def test_preflight_rejects_symlinked_receipt_directory(tmp_path: Path) -> None:
    """A symlink cannot redirect the receipt outside the verified target."""
    config = make_config(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    config.receipt_path.parent.symlink_to(outside, target_is_directory=True)
    with pytest.raises(BackupError, match="receipt directory must not be a symbolic link"):
        preflight_backup_target(
            config, mount_checker=lambda _path: True, device_getter=independent_device
        )


def test_receipt_write_does_not_follow_fixed_temp_symlink(tmp_path: Path) -> None:
    """Receipt publication uses an exclusive randomized file instead of a predictable target."""
    config = make_config(tmp_path)
    config.receipt_path.parent.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("preserve", encoding="utf-8")
    fixed_temporary = config.receipt_path.with_suffix(".tmp")
    fixed_temporary.symlink_to(outside)
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert outside.read_text(encoding="utf-8") == "preserve"
    assert fixed_temporary.is_symlink()
    assert config.receipt_path.is_file()


def test_receipt_write_rechecks_created_directory_device(tmp_path: Path) -> None:
    """Receipt publication fails if its newly created directory lands off-target."""
    config = make_config(tmp_path)

    def devices(path: Path) -> int:
        if path.resolve() == config.receipt_path.parent.resolve():
            return 1
        return independent_device(path)

    with pytest.raises(BackupError, match="receipt directory is not on the verified target"):
        run_backup(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=devices,
            runner=success_runner,
        )
    assert not config.receipt_path.exists()


def test_dry_run_does_not_claim_backup_success(tmp_path: Path) -> None:
    """Successful dry-run commands leave resilience in explicit single-copy state."""
    config = make_config(tmp_path)
    run_backup(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert status.state == "single_copy"
    assert status.target_verified is True
    assert status.backup_successful is False
    assert status.resilient_to_source_disk_failure is False
    assert not config.archive_destination.exists()


def test_dry_run_compares_the_configured_archive_destination(tmp_path: Path) -> None:
    """The rsync preview describes changes against the real external destination."""
    config = make_config(tmp_path)
    calls: list[tuple[str, ...]] = []

    def recording_runner(argv) -> subprocess.CompletedProcess[str]:
        calls.append(tuple(argv))
        return success_runner(argv)

    plan = run_backup(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=recording_runner,
    )

    assert calls[0][-1] == plan.rsync[-1]
    assert calls[0][-1] == f"{config.archive_destination.resolve()}{os.sep}"
    assert not config.archive_destination.exists()


@pytest.mark.parametrize("pattern", ["*.part", ".staging/", "*"])
def test_active_exclusions_fail_before_tools_run(tmp_path: Path, pattern: str) -> None:
    """C4 refuses under-proven omissions before either backup stage can write."""
    config = make_config(tmp_path)
    config.restic_excludes.write_text(f"# comment\n{pattern}\n", encoding="utf-8")
    calls: list[tuple[str, ...]] = []

    def runner(argv) -> subprocess.CompletedProcess[str]:
        calls.append(tuple(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    with pytest.raises(BackupError, match="active restic exclusions are not supported"):
        run_backup(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=independent_device,
            runner=runner,
        )
    assert calls == []


def test_execute_rejects_source_mutation_during_backup(tmp_path: Path) -> None:
    """The receipt cannot bind post-backup bytes to a snapshot of earlier bytes."""
    config = make_config(tmp_path)
    state = config.restic_sources[0] / "settings.json"
    state.write_text('{"version": 1}\n', encoding="utf-8")

    def mutating_runner(argv) -> subprocess.CompletedProcess[str]:
        if argv[0] == "restic":
            state.write_text('{"version": 2}\n', encoding="utf-8")
        return success_runner(argv)

    with pytest.raises(BackupError, match="snapshot content does not match"):
        run_backup(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=independent_device,
            runner=mutating_runner,
        )


def test_execute_rejects_source_mode_mutation_during_backup(tmp_path: Path) -> None:
    """A permission change during capture cannot receive success evidence."""
    config = make_config(tmp_path)
    state = config.restic_sources[0] / "settings.json"
    state.write_text('{"version": 1}\n', encoding="utf-8")
    state.chmod(0o600)

    def mutating_runner(argv) -> subprocess.CompletedProcess[str]:
        if argv[0] == "restic" and "backup" in argv:
            state.chmod(0o644)
        return success_runner(argv)

    with pytest.raises(BackupError, match="snapshot content does not match"):
        run_backup(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=independent_device,
            runner=mutating_runner,
        )


def test_execute_rejects_restored_mode_mismatch(tmp_path: Path) -> None:
    """Snapshot verification includes portable POSIX permission metadata."""
    config = make_config(tmp_path)
    state = config.restic_sources[0] / "settings.json"
    state.write_text('{"version": 1}\n', encoding="utf-8")
    state.chmod(0o600)

    def corrupting_runner(argv) -> subprocess.CompletedProcess[str]:
        result = success_runner(argv)
        if "restore" in argv:
            target = Path(argv[argv.index("--target") + 1])
            target.joinpath(*state.resolve().parts[1:]).chmod(0o644)
        return result

    with pytest.raises(BackupError, match="snapshot content does not match"):
        run_backup(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=independent_device,
            runner=corrupting_runner,
        )


def test_execute_rejects_restored_hardlink_topology_mismatch(tmp_path: Path) -> None:
    """Separate restored files cannot stand in for a protected hardlink pair."""
    config = make_config(tmp_path)
    first = config.restic_sources[0] / "first.db"
    second = config.restic_sources[0] / "second.db"
    first.write_bytes(b"shared")
    os.link(first, second)

    with pytest.raises(BackupError, match="snapshot content does not match"):
        run_backup(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=independent_device,
            runner=success_runner,
        )


def test_execute_rejects_snapshot_content_mismatch(tmp_path: Path) -> None:
    """The receipt is gated by restic's verification of the exact new snapshot."""
    config = make_config(tmp_path)
    state = config.restic_sources[0] / "settings.json"
    state.write_text('{"version": 1}\n', encoding="utf-8")

    def corrupting_restore(argv) -> subprocess.CompletedProcess[str]:
        result = success_runner(argv)
        if "restore" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "verification failed")
        return result

    with pytest.raises(BackupError, match="restic restore verification failed"):
        run_backup(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=independent_device,
            runner=corrupting_restore,
        )


def test_inventory_includes_same_device_nested_content(tmp_path: Path) -> None:
    """Same-filesystem nested content remains within the one-filesystem contract."""
    config = make_config(tmp_path)
    nested = config.archive_source / "bound"
    nested.mkdir()
    (nested / "included.txt").write_text("included\n", encoding="utf-8")

    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert (config.archive_destination / "bound" / "included.txt").read_text() == "included\n"


def test_execute_rejects_target_identity_change(tmp_path: Path) -> None:
    """A mount swap during execution cannot inherit the preflight evidence."""
    config = make_config(tmp_path)
    changed = False

    def devices(path: Path) -> int:
        if "target" in path.parts:
            return 3 if changed else 2
        return 1

    def swapping_runner(argv) -> subprocess.CompletedProcess[str]:
        nonlocal changed
        result = success_runner(argv)
        if argv[0] == "restic" and "backup" in argv:
            changed = True
        return result

    with pytest.raises(BackupError, match="target identity changed"):
        run_backup(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=devices,
            runner=swapping_runner,
        )


def test_execute_revalidates_target_before_rsync(tmp_path: Path) -> None:
    """A target lost after initial preflight cannot receive rsync writes."""
    config = make_config(tmp_path)
    checks = 0
    calls: list[tuple[str, ...]] = []

    def mounted(_path: Path) -> bool:
        nonlocal checks
        checks += 1
        return checks == 1

    def runner(argv) -> subprocess.CompletedProcess[str]:
        calls.append(tuple(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    with pytest.raises(BackupError, match="not a mounted filesystem"):
        run_backup(
            config,
            execute=True,
            mount_checker=mounted,
            device_getter=independent_device,
            runner=runner,
        )
    assert calls == []


def test_execute_revalidates_target_between_stages(tmp_path: Path) -> None:
    """A target lost after rsync prevents restic from starting."""
    config = make_config(tmp_path)
    changed = False
    calls: list[str] = []

    def mounted(_path: Path) -> bool:
        return not changed

    def runner(argv) -> subprocess.CompletedProcess[str]:
        nonlocal changed
        calls.append(argv[0])
        result = success_runner(argv)
        if argv[0] == "rsync":
            changed = True
        return result

    with pytest.raises(BackupError, match="not a mounted filesystem"):
        run_backup(
            config,
            execute=True,
            mount_checker=mounted,
            device_getter=independent_device,
            runner=runner,
        )
    assert calls == ["rsync"]


def test_execute_rejects_repository_symlink_swap_between_stages(tmp_path: Path) -> None:
    """A repository redirect after rsync is caught before restic writes."""
    config = make_config(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    calls: list[str] = []

    def runner(argv) -> subprocess.CompletedProcess[str]:
        calls.append(argv[0])
        result = success_runner(argv)
        if argv[0] == "rsync":
            config.restic_repository.rename(config.target_mount / "restic-original")
            config.restic_repository.symlink_to(outside, target_is_directory=True)
        return result

    with pytest.raises(BackupError, match="repository must be located below"):
        run_backup(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=independent_device,
            runner=runner,
        )
    assert calls == ["rsync"]


def test_executed_success_transitions_status_but_not_restore_evidence(tmp_path: Path) -> None:
    """Both successful stages produce backup-present status without claiming a restore test."""
    config = make_config(tmp_path)
    plan = run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert "--dry-run" not in plan.rsync
    assert "--dry-run" not in plan.restic
    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert status.state == "backup_present"
    assert status.resilient_to_source_disk_failure is True
    assert status.restore_tested is False
    assert "restore exercise still pending" in status.human()


def test_status_rejects_inputs_changed_during_integrity_verification(tmp_path: Path) -> None:
    """A long restic verification cannot return success from stale source evidence."""
    config = make_config(tmp_path)
    archive = config.archive_source / "fixture.zim"
    archive.write_bytes(b"before")
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )

    def mutating_check(argv) -> subprocess.CompletedProcess[str]:
        result = success_runner(argv)
        if "check" in argv:
            archive.write_bytes(b"after")
        return result

    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=mutating_check,
    )

    assert status.state == "single_copy"
    assert status.backup_successful is False
    assert "changed during status verification" in status.reasons[0]


@pytest.mark.parametrize("evidence", ["excludes", "receipt"])
def test_status_rejects_evidence_changed_during_integrity_verification(
    tmp_path: Path, evidence: str
) -> None:
    """Configuration and receipt evidence are re-read after long restic checks."""
    config = make_config(tmp_path)
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )

    def mutating_check(argv) -> subprocess.CompletedProcess[str]:
        result = success_runner(argv)
        if "check" in argv:
            if evidence == "excludes":
                config.restic_excludes.write_text("# changed\n", encoding="utf-8")
            else:
                receipt = json.loads(config.receipt_path.read_text(encoding="utf-8"))
                receipt["completed_at"] = "changed"
                config.receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        return result

    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=mutating_check,
    )

    assert status.state == "single_copy"
    assert "changed during status verification" in status.reasons[0]


def test_status_rechecks_target_after_final_evidence_reads(tmp_path: Path, monkeypatch) -> None:
    """A target lost during final evidence reads cannot yield backup-present status."""
    config = make_config(tmp_path)
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    mounted = True
    reads = 0
    original_read = backup_module._read_receipt

    def changing_read(parent):
        nonlocal mounted, reads
        receipt = original_read(parent)
        reads += 1
        if reads == 2:
            mounted = False
        return receipt

    monkeypatch.setattr(backup_module, "_read_receipt", changing_read)
    status = assess_resilience(
        config,
        mount_checker=lambda _path: mounted,
        device_getter=independent_device,
        runner=success_runner,
    )

    assert status.state == "single_copy"
    assert "not a mounted filesystem" in status.reasons[0]


def test_execute_rechecks_target_after_receipt_publication(tmp_path: Path, monkeypatch) -> None:
    """Receipt publication cannot hide a target loss at the end of execution."""
    config = make_config(tmp_path)
    mounted = True
    original_write = backup_module._write_receipt_atomic

    def changing_write(*args, **kwargs) -> None:
        nonlocal mounted
        original_write(*args, **kwargs)
        mounted = False

    monkeypatch.setattr(backup_module, "_write_receipt_atomic", changing_write)
    with pytest.raises(BackupError, match="not a mounted filesystem"):
        run_backup(
            config,
            execute=True,
            mount_checker=lambda _path: mounted,
            device_getter=independent_device,
            runner=success_runner,
        )


def test_incomplete_receipt_remains_single_copy(tmp_path: Path) -> None:
    """A partial receipt cannot overstate resilience."""
    config = make_config(tmp_path)
    config.receipt_path.parent.mkdir(parents=True)
    config.receipt_path.write_text(
        json.dumps(
            {
                "schema": 1,
                "success": True,
                "target_device": 2,
                "stages": {"rsync": "success", "restic": "failed"},
            }
        ),
        encoding="utf-8",
    )
    status = assess_resilience(
        config, mount_checker=lambda _path: True, device_getter=independent_device
    )
    assert status.state == "single_copy"
    assert status.backup_successful is False


def test_receipt_cannot_self_assert_restore_tested(tmp_path: Path) -> None:
    """C4 receipts fail closed if edited to claim an unsupported restore exercise."""
    config = make_config(tmp_path)
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    receipt = json.loads(config.receipt_path.read_text(encoding="utf-8"))
    receipt["restore_tested"] = True
    config.receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert status.state == "single_copy"
    assert status.restore_tested is False


@pytest.mark.parametrize(
    "payload",
    [
        b"\xff\xfe",
        b'{"integer":' + (b"9" * 5000) + b"}",
        (b"[" * 2000) + b"0" + (b"]" * 2000),
    ],
)
def test_malformed_receipt_fails_closed(tmp_path: Path, payload: bytes) -> None:
    """Hostile receipt encodings and structures report single-copy state without leaking."""
    config = make_config(tmp_path)
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    config.receipt_path.write_bytes(payload)

    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert status.state == "single_copy"
    assert status.backup_successful is False


def test_forged_receipt_cannot_bind_live_sources_to_unrelated_snapshot(tmp_path: Path) -> None:
    """Status re-restores the receipt snapshot instead of trusting rewritten inventory JSON."""
    config = make_config(tmp_path)
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    (config.restic_sources[0] / "new-state.json").write_text("{}\n", encoding="utf-8")
    receipt = json.loads(config.receipt_path.read_text(encoding="utf-8"))
    receipt["restic_source_inventories"] = backup_module._source_inventories(config.restic_sources)
    config.receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

    def unrelated_snapshot(argv) -> subprocess.CompletedProcess[str]:
        if "restore" in argv:
            target = Path(argv[argv.index("--target") + 1])
            for source in config.restic_sources:
                target.joinpath(*source.resolve().parts[1:]).mkdir(parents=True)
            return subprocess.CompletedProcess(argv, 0, "verified", "")
        return success_runner(argv)

    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=unrelated_snapshot,
    )
    assert status.state == "single_copy"
    assert status.backup_successful is False


@pytest.mark.parametrize("receipt", [None, [], "success", 42])
def test_non_object_receipt_fails_closed(tmp_path: Path, receipt: object) -> None:
    """Valid JSON of the wrong shape must not crash or claim resilience."""
    config = make_config(tmp_path)
    config.receipt_path.parent.mkdir(parents=True)
    config.receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
    status = assess_resilience(
        config, mount_checker=lambda _path: True, device_getter=independent_device
    )
    assert status.state == "single_copy"
    assert status.backup_successful is False


def test_changed_configuration_invalidates_receipt(tmp_path: Path) -> None:
    """A receipt cannot authorize a later, different backup definition."""
    config = make_config(tmp_path)
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    extra = tmp_path / "source" / "extra-state"
    extra.mkdir()
    changed = BackupConfig(
        archive_source=config.archive_source,
        target_mount=config.target_mount,
        restic_repository=config.restic_repository,
        restic_sources=(*config.restic_sources, extra),
        restic_excludes=config.restic_excludes,
        restic_source_physical_devices=(*config.restic_source_physical_devices, "source-device"),
    )
    status = assess_resilience(
        changed,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert status.state == "single_copy"


def test_changed_excludes_contents_invalidates_receipt(tmp_path: Path) -> None:
    """Exclusion-policy edits cannot reuse a receipt for an older policy."""
    config = make_config(tmp_path)
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    config.restic_excludes.write_text("*\n", encoding="utf-8")
    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert status.state == "single_copy"


def test_changed_restic_source_content_invalidates_receipt(tmp_path: Path) -> None:
    """New state cannot remain covered by a snapshot that predates it."""
    config = make_config(tmp_path)
    state_file = config.restic_sources[0] / "settings.toml"
    state_file.write_text("version = 1\n", encoding="utf-8")
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    state_file.write_text("version = 2\n", encoding="utf-8")
    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert status.state == "single_copy"
    assert "restic source content changed" in status.reasons[0]


def test_symlink_and_empty_directory_changes_invalidate_receipt(tmp_path: Path) -> None:
    """Non-file objects preserved by restic remain part of resilience evidence."""
    config = make_config(tmp_path)
    state_root = config.restic_sources[0]
    empty = state_root / "empty"
    empty.mkdir()
    first = state_root / "first"
    second = state_root / "second"
    first.write_text("first", encoding="utf-8")
    second.write_text("second", encoding="utf-8")
    link = state_root / "current"
    link.symlink_to(first.name)
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    link.unlink()
    link.symlink_to(second.name)
    empty.rmdir()
    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert status.state == "single_copy"


def test_archive_change_or_missing_copy_invalidates_receipt(tmp_path: Path) -> None:
    """Status verifies both the current source inventory and copied archive artifacts."""
    config = make_config(tmp_path)
    source_file = config.archive_source / "fixture.zim"
    source_file.write_bytes(b"fixture")
    config.archive_destination.mkdir()
    copied_file = config.archive_destination / "fixture.zim"
    copied_file.write_bytes(b"fixture")
    os.utime(copied_file, ns=(source_file.stat().st_atime_ns, source_file.stat().st_mtime_ns))
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    copied_file.unlink()
    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert status.state == "single_copy"
    assert "inventory changed" in status.reasons[0]


def test_same_size_archive_corruption_invalidates_receipt(tmp_path: Path) -> None:
    """Preserved size and timestamps cannot hide copied-content corruption."""
    config = make_config(tmp_path)
    source_file = config.archive_source / "fixture.zim"
    source_file.write_bytes(b"original")
    config.archive_destination.mkdir()
    copied_file = config.archive_destination / "fixture.zim"
    copied_file.write_bytes(b"original")
    source_stat = source_file.stat()
    os.utime(copied_file, ns=(source_stat.st_atime_ns, source_stat.st_mtime_ns))
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    copied_file.write_bytes(b"corrupt!")
    os.utime(copied_file, ns=(source_stat.st_atime_ns, source_stat.st_mtime_ns))
    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )
    assert status.state == "single_copy"


def test_missing_restic_snapshot_invalidates_receipt(tmp_path: Path) -> None:
    """A recorded stage exit code is insufficient when the snapshot disappeared."""
    config = make_config(tmp_path)
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )

    def missing_snapshot(argv) -> subprocess.CompletedProcess[str]:
        if "snapshots" in argv:
            return subprocess.CompletedProcess(argv, 0, "[]", "")
        return success_runner(argv)

    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=missing_snapshot,
    )
    assert status.state == "single_copy"
    assert "snapshot" in status.reasons[0]


def test_failed_restic_integrity_check_invalidates_receipt(tmp_path: Path) -> None:
    """A listed snapshot is insufficient when restic data packs fail verification."""
    config = make_config(tmp_path)
    run_backup(
        config,
        execute=True,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=success_runner,
    )

    def corrupt_repository(argv) -> subprocess.CompletedProcess[str]:
        if "check" in argv:
            return subprocess.CompletedProcess(argv, 1, "", "corrupt")
        return success_runner(argv)

    status = assess_resilience(
        config,
        mount_checker=lambda _path: True,
        device_getter=independent_device,
        runner=corrupt_repository,
    )
    assert status.state == "single_copy"
    assert "snapshot" in status.reasons[0]


def test_failed_stage_never_writes_success_receipt(tmp_path: Path) -> None:
    """A failed rsync or restic stage prevents a success receipt."""
    config = make_config(tmp_path)

    def fail_restic(argv) -> subprocess.CompletedProcess[str]:
        code = 1 if argv[0] == "restic" else 0
        return subprocess.CompletedProcess(argv, code, "", "failure")

    with pytest.raises(BackupError, match="restic backup failed"):
        run_backup(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=independent_device,
            runner=fail_restic,
        )
    assert not config.receipt_path.exists()


def test_missing_backup_tools_raise_clean_backup_error(tmp_path: Path) -> None:
    """Missing executables produce actionable CLI-catchable errors, not tracebacks."""
    config = make_config(tmp_path)

    def missing_tool(argv):
        raise FileNotFoundError(argv[0])

    with pytest.raises(BackupError, match="cannot run rsync backup"):
        run_backup(
            config,
            mount_checker=lambda _path: True,
            device_getter=independent_device,
            runner=missing_tool,
        )
    with pytest.raises(BackupError, match="cannot run restic init"):
        initialize_restic_repository(
            config,
            execute=True,
            mount_checker=lambda _path: True,
            device_getter=independent_device,
            runner=missing_tool,
        )
