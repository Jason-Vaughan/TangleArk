"""Transactional release-upgrade tests."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest

import tangleark.upgrade as upgrade_impl
from tangleark.upgrade import UpgradeError, upgrade

_REAL_GIT = upgrade_impl.shutil.which("git")
_PREVIOUS = "a" * 40
_TARGET = "b" * 40
_TRUSTED = {"A1B2C3"}
_LEGACY_COMPOSE_COMMIT = "2e6a3d02e6a6eccee27697989ae1c762647b3060"
_V012_COMMIT = "d9b20f528496476ad84b0c60fe62be98e5dd1ef2"
_V012_COMPOSE = Path(__file__).parent / "fixtures" / "v0.1.2-compose.yaml"
_LEGACY_COMPOSE = Path(__file__).parent / "fixtures" / "v0.1.1-compose.yaml"


def test_release_health_probe_uses_validated_archive_host_for_search(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "release"
    (root / "deploy").mkdir(parents=True)
    (root / "deploy/.env").write_text(
        "TANGLEARK_HOSTNAME=localhost\n"
        "TANGLEARK_PORT=8080\n"
        "TANGLEARK_MANAGER_ORIGIN=http://localhost:8080\n"
        "TANGLEARK_BROWSER_MANAGER_URL=http://localhost:8080/settings/\n",
        encoding="utf-8",
    )
    observed: list[tuple[str, str | None]] = []

    class Response:
        status = 200

        def __init__(self, body: bytes) -> None:
            self.body = body

        def __enter__(self):
            return self

        def __exit__(self, *_args) -> None:
            return None

        def read(self, _limit: int) -> bytes:
            return self.body

    def open_request(request, *, timeout: int):
        assert timeout == 2
        url = request.full_url
        host = request.get_header("Host")
        observed.append((url, host))
        if url.endswith("/api/status"):
            return Response(
                json.dumps({"release": {"version": "v0.1.2", "commit": "4" * 40}}).encode()
            )
        return Response(b"Wikipedia search result" if host == "localhost" else b"")

    monkeypatch.setattr(upgrade_impl, "urlopen", open_request)

    upgrade_impl._health_check_release(root, "v0.1.2", "4" * 40)

    assert observed[0] == ("http://localhost:8080/settings/api/status", None)
    assert observed[-1] == (
        "http://127.0.0.1:8080/search?pattern=Wikipedia",
        "localhost",
    )


def test_release_health_probe_rejects_host_header_injection_before_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "release"
    (root / "deploy").mkdir(parents=True)
    (root / "deploy/.env").write_text(
        "TANGLEARK_HOSTNAME=localhost%0d%0aX-Injected:yes\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        upgrade_impl,
        "urlopen",
        lambda *_args, **_kwargs: pytest.fail("invalid Host must fail before network access"),
    )

    with pytest.raises(UpgradeError, match="invalid TANGLEARK_HOSTNAME"):
        upgrade_impl._health_check_release(root, "v0.1.2", "4" * 40)


def test_archive_success_uses_full_sha_slot_and_external_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    previous = tmp_path / "previous"
    (previous / "deploy").mkdir(parents=True)
    env_bytes = b"TANGLEARK_PORT=8080\n"
    (previous / "deploy" / ".env").write_bytes(env_bytes)
    source = tmp_path / "source" / "tangleark-v0.1.2"
    (source / "deploy").mkdir(parents=True)
    (source / "deploy" / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    archive = tmp_path / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        bundle.add(source, arcname=source.name)
    unit = tmp_path / "tangleark-manager.service"
    unit.write_bytes(b"old unit")
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: unit)
    monkeypatch.setattr(upgrade_impl, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    monkeypatch.setattr(upgrade_impl, "_unit_state", lambda *_args: False)
    monkeypatch.setattr(upgrade_impl, "_install_archive_unit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(upgrade_impl, "_deploy", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(upgrade_impl, "_health_check_release", lambda *_args, **_kwargs: None)
    commands: list[list[str]] = []
    monkeypatch.setattr(upgrade_impl, "_run", lambda arguments, *, cwd: commands.append(arguments))
    commit = "5" * 40
    release_root = tmp_path / "software"
    evidence = tmp_path / "signed-tag.bundle"
    evidence.write_bytes(b"retained signed tag")
    original_fsync_directory = upgrade_impl._fsync_directory
    artifact_parent_order: list[tuple[bool, bool]] = []
    success_slot_order: list[tuple[bool, bool]] = []
    retirement_fsyncs = 0
    post_barrier_failure_seen = False
    retirement_active = False
    original_retire = upgrade_impl._retire_archive_transaction

    def observe_retirement(*args) -> None:
        nonlocal retirement_active
        retirement_active = True
        try:
            original_retire(*args)
        finally:
            retirement_active = False

    monkeypatch.setattr(upgrade_impl, "_retire_archive_transaction", observe_retirement)

    def observe_fsync(path: Path) -> None:
        nonlocal retirement_fsyncs, post_barrier_failure_seen
        if path == release_root and (release_root / "artifacts").is_dir():
            artifact_parent_order.append(
                (
                    (release_root / "transaction.json").exists(),
                    (release_root / "artifacts" / commit).exists(),
                )
            )
        if path == release_root / "releases":
            success_slot_order.append(
                (
                    not list(path.glob(".staged-*")),
                    (release_root / "transaction.json").exists(),
                )
            )
        if retirement_active and path == release_root:
            retirement_fsyncs += 1
            if retirement_fsyncs == 2:
                post_barrier_failure_seen = True
                raise OSError("simulated post-barrier success cleanup fsync failure")
        original_fsync_directory(path)

    monkeypatch.setattr(upgrade_impl, "_fsync_directory", observe_fsync)

    result = upgrade_impl.upgrade_archive(
        previous,
        archive,
        "v0.1.2",
        commit,
        release_root=release_root,
        evidence_bundle=evidence,
        previous_commit="1" * 40,
        previous_installed_at="2026-12-01T00:00:00+00:00",
    )

    assert result == release_root / "releases" / commit
    assert (release_root / "current").resolve() == result
    assert (release_root / "config" / "deploy.env").read_bytes() == env_bytes
    assert not (result / "deploy" / ".env").exists()
    assert not (release_root / "transaction.json").exists()
    assert (True, False) in artifact_parent_order
    assert (True, True) in success_slot_order
    assert post_barrier_failure_seen
    assert ["systemctl", "--user", "enable", "--now", "tangleark-software-update.timer"] in commands


@pytest.mark.parametrize("flow", ["success", "ordinary-rollback", "recovery"])
def test_journal_retirement_barrier_preserves_prerequisites_until_durable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flow: str
) -> None:
    root = tmp_path / flow
    root.mkdir()
    journal = root / "transaction.json"
    journal.write_bytes(b"journal")
    unit_backup = root / "unit-backup"
    unit_backup.mkdir()
    (unit_backup / "unit").write_bytes(b"backup")
    rollback_anchor = root / "rollback-root.json"
    rollback_anchor.write_bytes(b"anchor")
    original_fsync_directory = upgrade_impl._fsync_directory
    barriers: list[tuple[bool, bool, bool]] = []
    fail_first = True

    def fail_first_retirement_barrier(path: Path) -> None:
        nonlocal fail_first
        if path == root:
            barriers.append((journal.exists(), unit_backup.exists(), rollback_anchor.exists()))
            if fail_first:
                fail_first = False
                raise OSError("simulated journal retirement fsync failure")
        original_fsync_directory(path)

    monkeypatch.setattr(upgrade_impl, "_fsync_directory", fail_first_retirement_barrier)
    with pytest.raises(OSError, match="retirement fsync failure"):
        upgrade_impl._retire_archive_transaction(journal, unit_backup, rollback_anchor)

    assert not journal.exists()
    assert unit_backup.is_dir()
    assert rollback_anchor.is_file()
    assert barriers == [(False, True, True)]

    # Model a crash that preserved the uncommitted journal deletion, then retry.
    journal.write_bytes(b"journal")
    upgrade_impl._retire_archive_transaction(journal, unit_backup, rollback_anchor)

    assert barriers[-2:] == [(False, True, True), (False, False, False)]
    assert not journal.exists()
    assert not unit_backup.exists()
    assert not rollback_anchor.exists()


def test_public_recovery_finishes_pending_retirement_without_a_live_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "software"
    root.mkdir()
    unit_backup = root / "unit-backup"
    unit_backup.mkdir()
    (unit_backup / "unit").write_bytes(b"backup")
    rollback_anchor = root / "rollback-root.json"
    rollback_anchor.write_bytes(b"anchor")
    original_fsync_directory = upgrade_impl._fsync_directory
    barriers: list[tuple[bool, bool, bool]] = []

    def observe_retirement(path: Path) -> None:
        if path == root:
            barriers.append(
                (
                    (root / "transaction.json").exists(),
                    unit_backup.exists(),
                    rollback_anchor.exists(),
                )
            )
        original_fsync_directory(path)

    monkeypatch.setattr(upgrade_impl, "_fsync_directory", observe_retirement)

    assert upgrade_impl.recover_archive_upgrade(root) is None
    assert barriers == [(False, True, True), (False, False, False)]
    assert not unit_backup.exists()
    assert not rollback_anchor.exists()


def test_upgrade_preflight_refuses_new_transaction_when_retirement_cleanup_persists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "software"
    root.mkdir()
    unit_backup = root / "unit-backup"
    unit_backup.write_bytes(b"unsafe non-directory backup")
    rollback_anchor = root / "rollback-root.json"
    rollback_anchor.write_bytes(b"anchor")
    deploy_calls: list[Path] = []
    monkeypatch.setattr(upgrade_impl, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    monkeypatch.setattr(
        upgrade_impl,
        "_deploy",
        lambda path, *_args, **_kwargs: deploy_calls.append(path),
    )

    with pytest.raises(UpgradeError, match="retirement cleanup is still pending"):
        upgrade_impl.upgrade_archive(
            tmp_path / "previous",
            tmp_path / "unused.tar.gz",
            "v0.1.2",
            "d" * 40,
            release_root=root,
        )

    assert unit_backup.is_file()
    assert rollback_anchor.is_file()
    assert not (root / "transaction.json").exists()
    assert not list((root / "releases").glob(".staged-*"))
    assert deploy_calls == []


def test_v2_release_retains_hash_bound_oci_and_reloads_a_pruned_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "software"
    commit = "5" * 40
    slot = root / "releases" / commit
    slot.mkdir(parents=True)
    (slot / "deploy").mkdir()
    (slot / "deploy/compose.yaml").write_text(
        f"services:\n  app:\n    image: example.invalid/app@sha256:{'6' * 64}\n",
        encoding="utf-8",
    )
    archive = tmp_path / "release.tar.gz"
    archive.write_bytes(b"authenticated release")
    evidence = tmp_path / "signed-tag.bundle"
    evidence.write_bytes(b"signed tag")
    image_archive = tmp_path / "image-1.tar"
    image_archive.write_bytes(b"oci image")
    image_id = "sha256:" + "7" * 64
    manifest = json.dumps(
        {
            "schema": "tangleark.offline-update-bundle/2",
            "tag": "v0.1.2",
            "architecture": "amd64",
            "files": [
                {
                    "path": "images/image-1.tar",
                    "role": "image",
                    "service": "app",
                    "identity": "example.invalid/app@sha256:" + "6" * 64,
                    "image_id": image_id,
                    "sha256": hashlib.sha256(image_archive.read_bytes()).hexdigest(),
                    "size": image_archive.stat().st_size,
                }
            ],
        },
        sort_keys=True,
    ).encode()

    upgrade_impl._store_release_evidence(
        root,
        "v0.1.2",
        commit,
        archive,
        evidence,
        "2026-12-01T00:00:00+00:00",
        offline_manifest=manifest,
        offline_image_archives=(image_archive,),
    )

    record = upgrade_impl._read_release_record(root, str(slot))
    assert record is not None
    assert record["schema"] == "tangleark.authenticated-release/2"
    retained = upgrade_impl._retained_offline_images(root, record)
    inspections = iter((False, True))
    monkeypatch.setattr(upgrade_impl, "_inspect_local_image", lambda *_args: next(inspections))
    commands: list[list[str]] = []
    monkeypatch.setattr(
        upgrade_impl, "_run", lambda arguments, *, cwd: commands.append(list(arguments))
    )

    assert upgrade_impl._ensure_offline_images("docker", retained) == {"app": image_id}
    assert commands == [
        [
            "docker",
            "load",
            "--input",
            str((root / "artifacts" / commit / "offline/images/image-1.tar").resolve()),
        ]
    ]

    retained[0].path.write_bytes(b"tampered")
    assert upgrade_impl._read_release_record(root, str(slot)) is None


def test_release_evidence_fault_is_unpublished_and_retry_cleans_stale_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "software"
    commit = "a" * 40
    archive = tmp_path / "release.tar.gz"
    archive.write_bytes(b"authenticated release")
    evidence = tmp_path / "signed-tag.bundle"
    evidence.write_bytes(b"signed tag")
    image_archive = tmp_path / "image-1.tar"
    image_archive.write_bytes(b"authenticated OCI image")
    image_id = "sha256:" + "7" * 64
    manifest = json.dumps(
        {
            "schema": "tangleark.offline-update-bundle/2",
            "tag": "v0.1.2",
            "architecture": "amd64",
            "files": [
                {
                    "path": "images/image-1.tar",
                    "role": "image",
                    "service": "app",
                    "identity": "example.invalid/app@sha256:" + "6" * 64,
                    "image_id": image_id,
                    "sha256": hashlib.sha256(image_archive.read_bytes()).hexdigest(),
                    "size": image_archive.stat().st_size,
                }
            ],
        },
        sort_keys=True,
    ).encode()
    artifacts = root / "artifacts"
    stale = artifacts / f".staged-{commit}-interrupted"
    stale.mkdir(parents=True)
    (stale / "partial").write_bytes(b"partial")
    external = tmp_path / "must-survive"
    external.mkdir()
    (external / "sentinel").write_bytes(b"keep")
    (artifacts / f".staged-{commit}-symlink").symlink_to(external, target_is_directory=True)
    original_copy = upgrade_impl._durable_copy_regular

    def fail_on_image(source: Path, destination: Path, **kwargs):
        if source == image_archive:
            raise UpgradeError("simulated retention interruption")
        return original_copy(source, destination, **kwargs)

    monkeypatch.setattr(upgrade_impl, "_durable_copy_regular", fail_on_image)
    with pytest.raises(UpgradeError, match="simulated retention interruption"):
        upgrade_impl._store_release_evidence(
            root,
            "v0.1.2",
            commit,
            archive,
            evidence,
            "2026-12-01T00:00:00+00:00",
            offline_manifest=manifest,
            offline_image_archives=(image_archive,),
        )

    assert not (artifacts / commit).exists()
    assert not list(artifacts.glob(f".staged-{commit}-*"))
    assert (external / "sentinel").read_bytes() == b"keep"

    monkeypatch.setattr(upgrade_impl, "_durable_copy_regular", original_copy)
    original_write = upgrade_impl._write_regular
    marker_observed: list[Path] = []

    def observe_marker(path: Path, data: bytes) -> None:
        if path.name == "release.json":
            marker_observed.append(path)
            assert not (artifacts / commit).exists()
            assert (path.parent / "release.tar.gz").is_file()
            assert (path.parent / "signed-tag.bundle").is_file()
            assert (path.parent / "offline/offline-bundle.manifest.json").is_file()
            assert (path.parent / "offline/images/image-1.tar").is_file()
        original_write(path, data)

    monkeypatch.setattr(upgrade_impl, "_write_regular", observe_marker)
    upgrade_impl._store_release_evidence(
        root,
        "v0.1.2",
        commit,
        archive,
        evidence,
        "2026-12-01T00:00:00+00:00",
        offline_manifest=manifest,
        offline_image_archives=(image_archive,),
    )

    assert len(marker_observed) == 1
    assert (artifacts / commit / "release.json").is_file()
    assert not list(artifacts.glob(f".staged-{commit}-*"))


def test_post_rename_fsync_failure_removes_final_evidence_and_retry_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "software"
    commit = "c" * 40
    archive = tmp_path / "release.tar.gz"
    archive.write_bytes(b"authenticated release")
    evidence = tmp_path / "signed-tag.bundle"
    evidence.write_bytes(b"signed tag")
    artifacts = root / "artifacts"
    original_fsync_directory = upgrade_impl._fsync_directory
    artifact_fsyncs = 0

    def fail_post_rename_fsync(path: Path) -> None:
        nonlocal artifact_fsyncs
        if path == artifacts:
            artifact_fsyncs += 1
            if artifact_fsyncs == 2:
                raise OSError("simulated post-rename artifacts fsync failure")
        original_fsync_directory(path)

    monkeypatch.setattr(upgrade_impl, "_fsync_directory", fail_post_rename_fsync)
    with pytest.raises(OSError, match="post-rename artifacts fsync failure"):
        upgrade_impl._store_release_evidence(
            root,
            "v0.1.2",
            commit,
            archive,
            evidence,
            "2026-12-01T00:00:00+00:00",
        )

    assert not (artifacts / commit).exists()
    assert not list(artifacts.glob(f".staged-{commit}-*"))

    monkeypatch.setattr(upgrade_impl, "_fsync_directory", original_fsync_directory)
    upgrade_impl._store_release_evidence(
        root,
        "v0.1.2",
        commit,
        archive,
        evidence,
        "2026-12-01T00:00:00+00:00",
    )
    assert (artifacts / commit / "release.json").is_file()


@pytest.mark.parametrize(
    "prior,fixture",
    [
        (_LEGACY_COMPOSE_COMMIT, _LEGACY_COMPOSE),
        (_V012_COMMIT, _V012_COMPOSE),
    ],
)
def test_archive_upgrade_forced_health_failure_restores_previous_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prior: str, fixture: Path
) -> None:
    previous = tmp_path / "previous"
    (previous / "deploy").mkdir(parents=True)
    (previous / "deploy" / ".env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    (previous / "deploy" / "compose.yaml").write_bytes(fixture.read_bytes())
    source = tmp_path / "source" / "tangleark-v0.1.2"
    (source / "deploy").mkdir(parents=True)
    (source / "src" / "tangleark").mkdir(parents=True)
    archive = tmp_path / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        bundle.add(source, arcname=source.name)

    unit = tmp_path / "tangleark-manager.service"
    unit.write_bytes(b"old unit")
    helper_unit = unit.with_name("tangleark-software-update.service")
    timer_unit = unit.with_name("tangleark-software-update.timer")
    helper_unit.write_bytes(b"old helper --current-version v0.1.1")
    timer_unit.write_bytes(b"old timer")
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: unit)
    monkeypatch.setattr(upgrade_impl, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    monkeypatch.setattr(upgrade_impl.shutil, "which", lambda name: name)
    monkeypatch.setattr(upgrade_impl, "_unit_state", lambda *_args: True)
    restored_timer: list[tuple[bool, bool]] = []
    monkeypatch.setattr(
        upgrade_impl,
        "_restore_timer_state",
        lambda _systemctl, *, enabled, active, unit_present, cwd: restored_timer.append(
            (enabled, active)
        ),
    )

    def install_target(_root: Path, _commit: str, _tag: str, **_kwargs) -> None:
        unit.write_bytes(b"new unit")
        helper_unit.write_bytes(b"new helper --current-version v0.1.2")
        timer_unit.write_bytes(b"new timer")

    deployments: list[Path] = []
    compose_commands: list[list[str]] = []
    real_deploy = upgrade_impl._deploy

    def deploy(root: Path, _docker: str, _uv: str, _systemctl: str, **_kwargs) -> None:
        deployments.append(root)
        if root == previous:
            real_deploy(root, _docker, _uv, _systemctl, **_kwargs)

    monkeypatch.setattr(upgrade_impl, "_install_archive_unit", install_target)
    monkeypatch.setattr(upgrade_impl, "_deploy", deploy)
    monkeypatch.setattr(
        upgrade_impl, "_assert_compose_identity_available", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(upgrade_impl, "_manager_unit_installed", lambda: False)
    monkeypatch.setattr(
        upgrade_impl,
        "_run",
        lambda arguments, *, cwd: compose_commands.append(arguments),
    )
    checked = []

    def check_health(slot, tag, commit, **kwargs):
        if slot != previous:
            raise UpgradeError("forced manager health-check failure")
        checked.append((tag, commit))

    monkeypatch.setattr(upgrade_impl, "_health_check_release", check_health)
    release_root = tmp_path / "status" / "software-releases"
    destination = release_root / "releases" / ("3" * 40)
    original_fsync_directory = upgrade_impl._fsync_directory
    rollback_slot_order: list[tuple[bool, bool, bool]] = []
    rollback_fsync_failed = False

    def observe_rollback_slot_fsync(path: Path) -> None:
        nonlocal rollback_fsync_failed
        if path == release_root / "releases":
            state = (
                destination.exists(),
                bool(list(path.glob(".staged-*"))),
                (release_root / "transaction.json").exists(),
            )
            rollback_slot_order.append(state)
            if state == (False, False, True) and not rollback_fsync_failed:
                rollback_fsync_failed = True
                raise OSError("simulated ordinary rollback releases fsync failure")
        original_fsync_directory(path)

    monkeypatch.setattr(upgrade_impl, "_fsync_directory", observe_rollback_slot_fsync)

    with pytest.raises(UpgradeError, match="rollback also failed"):
        upgrade_impl.upgrade_archive(
            previous,
            archive,
            "v0.1.2",
            "3" * 40,
            release_root=release_root,
            previous_commit=prior,
            previous_installed_at="2026-12-01T00:00:00+00:00",
        )

    assert (release_root / "transaction.json").is_file()
    recovered = upgrade_impl.recover_archive_upgrade(release_root, initial_root=previous)

    assert unit.read_bytes() == b"old unit"
    assert helper_unit.read_bytes() == b"old helper --current-version v0.1.1"
    assert timer_unit.read_bytes() == b"old timer"
    assert restored_timer == [(True, True), (True, True)]
    assert deployments[-1] == previous
    assert not destination.exists()
    assert not (release_root / "current").exists()
    assert not (release_root / "transaction.json").exists()
    assert recovered["commit"] == prior
    if prior == _V012_COMMIT:
        assert checked == [("v0.1.2", prior)] * 2
    assert any("--project-name" in command for command in compose_commands)
    assert rollback_slot_order.count((False, False, True)) == 2


def test_archive_rollback_preserves_unexpected_unit_replacement_and_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    previous = tmp_path / "previous"
    (previous / "deploy").mkdir(parents=True)
    (previous / "deploy/.env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    source = tmp_path / "source/tangleark-v0.1.2"
    (source / "deploy").mkdir(parents=True)
    archive = tmp_path / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        bundle.add(source, arcname=source.name)
    unit = tmp_path / "tangleark-manager.service"
    for name in upgrade_impl._TRANSACTION_UNIT_NAMES:
        unit.with_name(name).write_bytes(f"old {name}\n".encode())
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: unit)
    monkeypatch.setattr(upgrade_impl, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    monkeypatch.setattr(upgrade_impl, "_unit_state", lambda *_args: False)
    monkeypatch.setattr(upgrade_impl, "_deploy", lambda *_args, **_kwargs: None)

    def install_target(*_args, **_kwargs) -> None:
        for name in upgrade_impl._TRANSACTION_UNIT_NAMES:
            unit.with_name(name).write_bytes(f"target {name}\n".encode())

    def replace_then_fail(*_args, **_kwargs) -> None:
        unit.write_bytes(b"unexpected replacement\n")
        raise UpgradeError("forced health failure")

    monkeypatch.setattr(upgrade_impl, "_install_archive_unit", install_target)
    monkeypatch.setattr(upgrade_impl, "_health_check_release", replace_then_fail)
    monkeypatch.setattr(upgrade_impl, "_restore_timer_state", lambda *_args, **_kwargs: None)
    release_root = tmp_path / "software"

    with pytest.raises(UpgradeError, match="rollback also failed"):
        upgrade_impl.upgrade_archive(
            previous,
            archive,
            "v0.1.2",
            "3" * 40,
            release_root=release_root,
            previous_commit="1" * 40,
            previous_installed_at="2026-12-01T00:00:00+00:00",
        )

    assert unit.read_bytes() == b"unexpected replacement\n"
    assert (release_root / "unit-backup/unit-owned.json").is_file()
    assert (release_root / "transaction.json").is_file()


def test_archive_offline_install_failure_restores_prior_slot_without_reinstall(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    previous = tmp_path / "previous"
    (previous / "deploy").mkdir(parents=True)
    (previous / "deploy/.env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    source = tmp_path / "source/tangleark-v0.1.2"
    (source / "deploy").mkdir(parents=True)
    image_id = "sha256:" + "9" * 64
    (source / "deploy/compose.offline.yaml").write_text(
        f"services:\n  app:\n    image: {image_id}\n", encoding="utf-8"
    )
    archive = tmp_path / "release.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        bundle.add(source, arcname=source.name)
    unit = tmp_path / "tangleark-manager.service"
    unit.write_bytes(b"old unit")
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: unit)
    monkeypatch.setattr(upgrade_impl, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    monkeypatch.setattr(upgrade_impl, "_unit_state", lambda *_args: False)
    monkeypatch.setattr(upgrade_impl, "_inspect_local_image", lambda *_args: True)
    monkeypatch.setattr(upgrade_impl, "validate_compose_files", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(upgrade_impl, "_install_archive_unit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(upgrade_impl, "_restore_timer_state", lambda *_args, **_kwargs: None)
    deployments: list[tuple[Path, dict[str, object]]] = []

    def deploy(root: Path, _docker: str, _uv: str, _systemctl: str, **kwargs) -> None:
        deployments.append((root, kwargs))
        if kwargs.get("install_offline"):
            raise UpgradeError("forced offline dependency install failure")

    monkeypatch.setattr(upgrade_impl, "_deploy", deploy)
    release_root = tmp_path / "software"
    original_fsync_directory = upgrade_impl._fsync_directory
    rollback_retirement_fsyncs = 0
    rollback_post_barrier_failure_seen = False
    rollback_retirement_active = False
    original_retire = upgrade_impl._retire_archive_transaction

    def observe_rollback_retirement(*args) -> None:
        nonlocal rollback_retirement_active
        rollback_retirement_active = True
        try:
            original_retire(*args)
        finally:
            rollback_retirement_active = False

    monkeypatch.setattr(upgrade_impl, "_retire_archive_transaction", observe_rollback_retirement)

    def fail_rollback_cleanup_fsync(path: Path) -> None:
        nonlocal rollback_retirement_fsyncs, rollback_post_barrier_failure_seen
        if rollback_retirement_active and path == release_root:
            rollback_retirement_fsyncs += 1
            if rollback_retirement_fsyncs == 2:
                rollback_post_barrier_failure_seen = True
                raise OSError("simulated post-barrier rollback cleanup fsync failure")
        original_fsync_directory(path)

    monkeypatch.setattr(upgrade_impl, "_fsync_directory", fail_rollback_cleanup_fsync)
    image_archive = tmp_path / "image.tar"
    image_archive.write_bytes(b"oci")
    manifest = json.dumps(
        {
            "schema": "tangleark.offline-update-bundle/2",
            "tag": "v0.1.2",
            "architecture": "amd64",
            "files": [
                {
                    "path": "images/image.tar",
                    "role": "image",
                    "service": "app",
                    "identity": "example.invalid/app@sha256:" + "8" * 64,
                    "image_id": image_id,
                    "sha256": hashlib.sha256(image_archive.read_bytes()).hexdigest(),
                    "size": image_archive.stat().st_size,
                }
            ],
        }
    ).encode()

    with pytest.raises(UpgradeError, match="previous release was restored"):
        upgrade_impl.upgrade_archive(
            previous,
            archive,
            "v0.1.2",
            "7" * 40,
            release_root=release_root,
            offline=True,
            offline_wheelhouse=tmp_path / "bundle/wheels",
            offline_requirements=tmp_path / "bundle/requirements.lock",
            offline_manifest=manifest,
            offline_image_archives=(image_archive,),
            offline_image_plan={"app": image_id},
            previous_commit="1" * 40,
            previous_installed_at="2026-12-01T00:00:00+00:00",
        )

    assert deployments[0][1]["install_offline"] is True
    assert deployments[1][0] == previous
    assert deployments[1][1]["allow_pull"] is False
    assert "install_offline" not in deployments[1][1]
    assert not (release_root / "releases" / ("7" * 40)).exists()
    assert not (release_root / "current").exists()
    assert rollback_post_barrier_failure_seen


def test_archive_upgrade_is_idempotent_for_the_current_full_sha_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commit = "4" * 40
    release_root = tmp_path / "software"
    slot = release_root / "releases" / commit
    slot.mkdir(parents=True)
    (release_root / "current").symlink_to(slot)
    monkeypatch.setattr(upgrade_impl, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    monkeypatch.setattr(
        upgrade_impl,
        "_deploy",
        lambda *_args: pytest.fail("idempotent activation must not redeploy"),
    )

    result = upgrade_impl.upgrade_archive(
        tmp_path / "unused", tmp_path / "unused.tar.gz", "v0.1.2", commit, release_root=release_root
    )

    assert result == slot


def test_interrupted_archive_transaction_recovers_prior_pointer_and_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release_root = tmp_path / "software"
    old_slot = release_root / "releases" / ("1" * 40)
    bad_slot = release_root / "releases" / ("2" * 40)
    old_slot.mkdir(parents=True)
    (old_slot / "deploy").mkdir()
    (old_slot / "deploy/compose.yaml").write_text(
        f"services:\n  app:\n    image: example.invalid/app@sha256:{'6' * 64}\n",
        encoding="utf-8",
    )
    bad_slot.mkdir()
    interrupted_stage = release_root / "releases/.staged-interrupted"
    interrupted_stage.mkdir()
    current = release_root / "current"
    current.symlink_to(bad_slot)
    old_artifact = release_root / "artifacts" / old_slot.name
    old_artifact.mkdir(parents=True)
    old_archive = old_artifact / "release.tar.gz"
    old_archive.write_bytes(b"authenticated old release")
    (old_artifact / "signed-tag.bundle").write_bytes(b"signed tag")
    retained_images = old_artifact / "offline/images"
    retained_images.mkdir(parents=True)
    retained_image = retained_images / "image-1.tar"
    retained_image.write_bytes(b"retained image")
    image_id = "sha256:" + "7" * 64
    (old_slot / "deploy/compose.offline.yaml").write_text(
        f"services:\n  app:\n    image: {image_id}\n", encoding="utf-8"
    )
    manifest_bytes = json.dumps(
        {
            "schema": "tangleark.offline-update-bundle/2",
            "tag": "v0.1.1",
            "architecture": "amd64",
            "files": [
                {
                    "path": "images/image-1.tar",
                    "role": "image",
                    "service": "app",
                    "identity": "example.invalid/app@sha256:" + "6" * 64,
                    "image_id": image_id,
                    "sha256": hashlib.sha256(retained_image.read_bytes()).hexdigest(),
                    "size": retained_image.stat().st_size,
                }
            ],
        }
    ).encode()
    (old_artifact / "offline/offline-bundle.manifest.json").write_bytes(manifest_bytes)
    (old_artifact / "release.json").write_text(
        json.dumps(
            {
                "schema": "tangleark.authenticated-release/2",
                "tag": "v0.1.1",
                "commit": old_slot.name,
                "archive_sha256": hashlib.sha256(old_archive.read_bytes()).hexdigest(),
                "installed_at": "2026-12-01T00:00:00+00:00",
                "offline_manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            }
        ),
        encoding="utf-8",
    )
    journal = release_root / "transaction.json"
    journal.write_text(
        json.dumps(
            {
                "schema": 1,
                "phase": "switched",
                "previous_root": str(old_slot),
                "previous_current": str(old_slot),
                "target": str(bad_slot),
                "unit_presence": {
                    "tangleark-manager.service": True,
                    "tangleark-software-update.service": True,
                    "tangleark-software-update.timer": True,
                },
                "timer_enabled": True,
                "timer_active": False,
                "previous_version": "v0.1.1",
                "previous_commit": "1" * 40,
                "previous_installed_at": "2026-12-01T00:00:00+00:00",
            }
        ),
        encoding="utf-8",
    )
    backup = release_root / "unit-backup"
    backup.mkdir()
    unit = tmp_path / "tangleark-manager.service"
    unit.write_bytes(b"new unit")
    for name, content in (
        ("tangleark-manager.service", b"old unit"),
        ("tangleark-software-update.service", b"old helper --current-version v0.1.1"),
        ("tangleark-software-update.timer", b"old timer"),
    ):
        (backup / name).write_bytes(content)
        if name != "tangleark-manager.service":
            unit.with_name(name).write_bytes(b"new " + name.encode())
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: unit)
    monkeypatch.setattr(upgrade_impl, "validate_compose_files", lambda *_args, **_kwargs: ())
    (release_root / "rollback-root.json").write_text(
        json.dumps({"previous_root": str(old_slot)}), encoding="utf-8"
    )
    deployments: list[tuple[Path, dict[str, object]]] = []
    recovered_images: list[tuple[upgrade_impl._RetainedImage, ...]] = []
    monkeypatch.setattr(
        upgrade_impl,
        "_ensure_offline_images",
        lambda _docker, images: recovered_images.append(images) or {"app": image_id},
    )
    monkeypatch.setattr(
        upgrade_impl,
        "_deploy",
        lambda root, _docker, _uv, _systemctl, **kwargs: deployments.append((root, kwargs)),
    )
    restored_timer: list[tuple[bool, bool]] = []
    monkeypatch.setattr(
        upgrade_impl,
        "_restore_timer_state",
        lambda _systemctl, *, enabled, active, unit_present, cwd: restored_timer.append(
            (enabled, active)
        ),
    )
    original_fsync_directory = upgrade_impl._fsync_directory
    recovery_slot_order: list[tuple[bool, bool, bool, bool]] = []
    recovery_fsync_failed = False
    recovery_retirement_fsyncs = 0
    recovery_post_barrier_failure_seen = False
    recovery_retirement_active = False
    original_retire = upgrade_impl._retire_archive_transaction

    def observe_recovery_retirement(*args) -> None:
        nonlocal recovery_retirement_active
        recovery_retirement_active = True
        try:
            original_retire(*args)
        finally:
            recovery_retirement_active = False

    monkeypatch.setattr(upgrade_impl, "_retire_archive_transaction", observe_recovery_retirement)

    def observe_recovery_slot_fsync(path: Path) -> None:
        nonlocal recovery_fsync_failed
        nonlocal recovery_retirement_fsyncs
        nonlocal recovery_post_barrier_failure_seen
        if path == release_root / "releases":
            state = (
                bad_slot.exists(),
                interrupted_stage.exists(),
                journal.exists(),
                (release_root / "rollback-root.json").exists(),
            )
            recovery_slot_order.append(state)
            if not recovery_fsync_failed:
                recovery_fsync_failed = True
                raise OSError("simulated interrupted recovery releases fsync failure")
        if recovery_retirement_active and path == release_root:
            recovery_retirement_fsyncs += 1
            if recovery_retirement_fsyncs == 2:
                recovery_post_barrier_failure_seen = True
                raise OSError("simulated post-barrier recovery cleanup fsync failure")
        original_fsync_directory(path)

    monkeypatch.setattr(upgrade_impl, "_fsync_directory", observe_recovery_slot_fsync)

    monkeypatch.setattr(upgrade_impl, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    with pytest.raises(OSError, match="recovery releases fsync failure"):
        upgrade_impl.recover_archive_upgrade(release_root)

    assert journal.is_file()
    assert (release_root / "rollback-root.json").is_file()
    assert not bad_slot.exists()
    assert not interrupted_stage.exists()

    recovered = upgrade_impl.recover_archive_upgrade(release_root)

    assert current.resolve() == old_slot
    assert unit.read_bytes() == b"old unit"
    assert (
        unit.with_name("tangleark-software-update.service").read_bytes()
        == b"old helper --current-version v0.1.1"
    )
    assert unit.with_name("tangleark-software-update.timer").read_bytes() == b"old timer"
    assert restored_timer == [(True, False), (True, False)]
    assert deployments[0][0] == old_slot
    assert deployments[0][1]["offline_image_plan"] == {"app": image_id}
    assert recovered_images and recovered_images[0][0].path == retained_image
    assert recovered == {
        "version": "v0.1.1",
        "commit": "1" * 40,
        "installed_at": "2026-12-01T00:00:00+00:00",
    }
    assert not journal.exists()
    assert not bad_slot.exists()
    assert not interrupted_stage.exists()
    assert recovery_slot_order.count((False, False, True, True)) == 2
    assert recovery_post_barrier_failure_seen


def test_corrupt_recovery_journal_cannot_delete_outside_release_slots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release_root = tmp_path / "software"
    (release_root / "releases").mkdir(parents=True)
    outside = tmp_path / "must-survive"
    outside.mkdir()
    journal = release_root / "transaction.json"
    journal.write_text(
        json.dumps(
            {
                "schema": 1,
                "phase": "switched",
                "previous_root": str(tmp_path / "previous"),
                "previous_current": None,
                "target": str(outside),
                "unit_presence": {
                    "tangleark-manager.service": False,
                    "tangleark-software-update.service": False,
                    "tangleark-software-update.timer": False,
                },
                "timer_enabled": False,
                "timer_active": False,
                "previous_version": "v0.1.1",
            }
        ),
        encoding="utf-8",
    )
    (release_root / "rollback-root.json").write_text(
        json.dumps({"previous_root": str(tmp_path / "previous")}), encoding="utf-8"
    )
    monkeypatch.setattr(upgrade_impl, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    monkeypatch.setattr(
        upgrade_impl, "_deploy", lambda *_args, **_kwargs: pytest.fail("must fail before deploy")
    )

    with pytest.raises(UpgradeError, match="journal is invalid"):
        upgrade_impl.recover_archive_upgrade(release_root)

    assert outside.is_dir()
    assert journal.exists()


def test_first_migration_recovery_rejects_anchor_backed_arbitrary_previous_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    release_root = tmp_path / "software"
    slots = release_root / "releases"
    slots.mkdir(parents=True)
    target = slots / ("2" * 40)
    target.mkdir()
    legitimate = tmp_path / "installed"
    legitimate.mkdir()
    attacker = tmp_path / "attacker-controlled"
    attacker.mkdir()
    record = {
        "schema": 1,
        "phase": "switched",
        "previous_root": str(attacker),
        "previous_current": None,
        "target": str(target),
        "unit_presence": {
            "tangleark-manager.service": False,
            "tangleark-software-update.service": False,
            "tangleark-software-update.timer": False,
        },
        "timer_enabled": False,
        "timer_active": False,
        "previous_version": "v0.1.1",
    }
    (release_root / "transaction.json").write_text(json.dumps(record), encoding="utf-8")
    (release_root / "rollback-root.json").write_text(
        json.dumps({"previous_root": str(attacker)}), encoding="utf-8"
    )
    monkeypatch.setattr(upgrade_impl, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    monkeypatch.setattr(
        upgrade_impl, "_deploy", lambda *_args, **_kwargs: pytest.fail("must fail before deploy")
    )

    with pytest.raises(UpgradeError, match="journal is invalid"):
        upgrade_impl.recover_archive_upgrade(release_root, legitimate)

    assert attacker.is_dir()
    assert target.is_dir()


@pytest.mark.parametrize("previous_commit", ["3" * 40, _V012_COMMIT])
def test_explicit_rollback_reauthenticates_lkg_and_swaps_durable_selection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, previous_commit: str
) -> None:
    root = tmp_path / "software"
    current_commit = "4" * 40
    current_slot = root / "releases" / current_commit
    previous_slot = root / "releases" / previous_commit
    current_slot.mkdir(parents=True)
    previous_slot.mkdir()
    (previous_slot / "deploy").mkdir()
    (previous_slot / "deploy/compose.yaml").write_text(
        f"services:\n  app:\n    image: example.invalid/app@sha256:{'8' * 64}\n",
        encoding="utf-8",
    )
    if previous_commit == _V012_COMMIT:
        (previous_slot / "deploy/compose.yaml").write_bytes(_V012_COMPOSE.read_bytes())
    (root / "current").symlink_to(current_slot)
    previous_manifest_sha = None
    previous_image_id = "sha256:" + "9" * 64
    for commit, tag in ((current_commit, "v0.2.0"), (previous_commit, "v0.1.2")):
        artifact = root / "artifacts" / commit
        artifact.mkdir(parents=True)
        archive = artifact / "release.tar.gz"
        archive.write_bytes(commit.encode())
        (artifact / "signed-tag.bundle").write_bytes(b"signed tag")
        record = {
            "schema": "tangleark.authenticated-release/1",
            "tag": tag,
            "commit": commit,
            "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            "installed_at": "2026-12-01T00:00:00+00:00",
        }
        if commit == previous_commit and previous_commit != _V012_COMMIT:
            retained = artifact / "offline/images"
            retained.mkdir(parents=True)
            image_archive = retained / "image-1.tar"
            image_archive.write_bytes(b"rollback image")
            manifest = json.dumps(
                {
                    "schema": "tangleark.offline-update-bundle/2",
                    "tag": "v0.1.2",
                    "architecture": "amd64",
                    "files": [
                        {
                            "path": "images/image-1.tar",
                            "role": "image",
                            "service": "app",
                            "identity": "example.invalid/app@sha256:" + "8" * 64,
                            "image_id": previous_image_id,
                            "sha256": hashlib.sha256(image_archive.read_bytes()).hexdigest(),
                            "size": image_archive.stat().st_size,
                        }
                    ],
                }
            ).encode()
            (artifact / "offline/offline-bundle.manifest.json").write_bytes(manifest)
            previous_manifest_sha = hashlib.sha256(manifest).hexdigest()
            (previous_slot / "deploy/compose.offline.yaml").write_text(
                f"services:\n  app:\n    image: {previous_image_id}\n", encoding="utf-8"
            )
            record.update(
                schema="tangleark.authenticated-release/2",
                offline_manifest_sha256=previous_manifest_sha,
            )
        (artifact / "release.json").write_text(json.dumps(record), encoding="utf-8")
    (root / "last-known-good.json").write_bytes(
        (root / "artifacts" / previous_commit / "release.json").read_bytes()
    )
    (root / "config").mkdir()
    (root / "config/deploy.env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    unit = tmp_path / "units/tangleark-manager.service"
    unit.parent.mkdir()
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: unit)
    monkeypatch.setattr(upgrade_impl, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    authenticated: list[tuple[str, str | None]] = []

    def authenticate(tag, archive, key, trusted, **kwargs):
        del archive, key, trusted
        authenticated.append((tag, kwargs.get("offline_manifest_sha256")))
        return previous_commit, "A1B2C3"

    monkeypatch.setattr(upgrade_impl, "authenticate_release_archive", authenticate)
    monkeypatch.setattr(upgrade_impl, "_install_archive_unit", lambda *_args, **_kwargs: None)
    if previous_commit != _V012_COMMIT:
        monkeypatch.setattr(upgrade_impl, "validate_compose_files", lambda *_args, **_kwargs: ())
    monkeypatch.setattr(
        upgrade_impl, "_assert_compose_identity_available", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(upgrade_impl, "_manager_unit_installed", lambda: False)
    monkeypatch.setattr(upgrade_impl, "_run", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        upgrade_impl,
        "_ensure_offline_images",
        lambda _docker, images: {"app": previous_image_id} if images else {},
    )
    deployments: list[dict[str, object]] = []
    real_deploy = upgrade_impl._deploy

    def deploy(*args, **kwargs):
        deployments.append(kwargs)
        if previous_commit == _V012_COMMIT:
            real_deploy(*args, **kwargs)

    monkeypatch.setattr(upgrade_impl, "_deploy", deploy)
    monkeypatch.setattr(upgrade_impl, "_health_check_release", lambda *_args, **_kwargs: None)

    tag, commit, installed_at = upgrade_impl.rollback_archive_release(
        root, tmp_path / "trust.asc", {"A1B2C3"}
    )

    assert (tag, commit, installed_at) == (
        "v0.1.2",
        previous_commit,
        "2026-12-01T00:00:00+00:00",
    )
    assert authenticated == [("v0.1.2", previous_manifest_sha)]
    if previous_commit == _V012_COMMIT:
        assert deployments[0]["authenticated_rollback_commit"] == previous_commit
        assert deployments[0]["offline_image_plan"] is None
    else:
        assert deployments[0]["offline_image_plan"] == {"app": previous_image_id}
    assert (root / "current").resolve() == previous_slot
    next_lkg = json.loads((root / "last-known-good.json").read_text(encoding="utf-8"))
    assert next_lkg["commit"] == current_commit


def test_offline_deploy_uses_only_bundle_wheelhouse_and_forbids_pull(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "release"
    deploy = root / "deploy"
    deploy.mkdir(parents=True)
    (deploy / "compose.yaml").write_bytes(
        (Path(__file__).parents[1] / "deploy/compose.yaml").read_bytes()
    )
    (deploy / "compose.offline.yaml").write_bytes(
        (Path(__file__).parents[1] / "deploy/compose.offline.yaml").read_bytes()
    )
    env = tmp_path / "deploy.env"
    env.write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    wheelhouse = tmp_path / "bundle/wheels"
    wheelhouse.mkdir(parents=True)
    (wheelhouse / "locked.whl").write_bytes(b"locked wheel")
    requirements = tmp_path / "bundle/requirements.lock"
    requirements.write_text("locked==1 --hash=sha256:abc\n", encoding="utf-8")
    (root / "pyproject.toml").write_text(
        '[project]\nname = "tangleark"\nversion = "0.1.2"\n', encoding="utf-8"
    )
    commands: list[list[str]] = []
    image_plan = {
        "kiwix": "sha256:53480067dff613f07b9ee0ced8c663092ed6f612c015f0830936f6aa058b17d7",
        "caddy": "sha256:5813f7eb9b94fac4970f9f576695fe1ed1d53d41586fd3eaa350caf7c4627d9c",
    }
    monkeypatch.setattr(upgrade_impl, "_run", lambda arguments, *, cwd: commands.append(arguments))
    monkeypatch.setattr(upgrade_impl, "_inspect_local_image", lambda *_args: True)
    monkeypatch.setattr(
        upgrade_impl, "_output", lambda *_args, **_kwargs: "\n".join(image_plan.values())
    )
    monkeypatch.setattr(upgrade_impl, "_assert_compose_identity_available", lambda *_a, **_k: None)
    monkeypatch.setattr(upgrade_impl, "_manager_unit_installed", lambda: False)
    monkeypatch.setattr(upgrade_impl.sys, "executable", str(tmp_path / "trusted-python"))

    upgrade_impl._deploy(
        root,
        "docker",
        "uv",
        "systemctl",
        env_path=env,
        allow_pull=False,
        install_offline=True,
        offline_wheelhouse=wheelhouse,
        offline_requirements=requirements,
        offline_image_plan=image_plan,
    )

    environment_python = str(root / ".venv/bin/python")
    assert commands[0] == [
        "uv",
        "venv",
        "--python",
        str((tmp_path / "trusted-python").resolve()),
        "--no-python-downloads",
        "--offline",
        "--no-cache",
        "--no-index",
        str(root / ".venv"),
    ]
    assert commands[1][:6] == [
        "uv",
        "pip",
        "install",
        "--python",
        environment_python,
        "--no-python-downloads",
    ]
    assert "--require-hashes" in commands[1]
    assert commands[1][commands[1].index("--only-binary") + 1] == ":all:"
    assert commands[1][-2:] == ["--requirements", str(requirements.resolve())]
    assert "--no-deps" in commands[2]
    assert "--no-build-isolation" in commands[2]
    assert commands[3][:3] == ["uv", "pip", "check"]
    assert commands[4][0] == environment_python
    assert all("--offline" in command for command in commands[:4])
    assert all("--no-cache" in command for command in commands[:4])
    assert not any(command[:2] == ["uv", "sync"] for command in commands)
    assert not any(command[-1] == "pull" for command in commands)
    assert commands[-1][-4:] == ["-d", "--wait", "--pull", "never"]
    override = deploy / "compose.offline.yaml"
    assert all(str(override) in command for command in commands[-2:])
    assert not (deploy / ".tangleark-offline-images.json").exists()


def test_online_deploy_keeps_locked_sync_and_compose_pull(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "release"
    deploy = root / "deploy"
    deploy.mkdir(parents=True)
    (deploy / "compose.yaml").write_bytes(
        (Path(__file__).parents[1] / "deploy/compose.yaml").read_bytes()
    )
    env = tmp_path / "deploy.env"
    env.write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    commands: list[list[str]] = []
    monkeypatch.setattr(upgrade_impl, "_run", lambda arguments, *, cwd: commands.append(arguments))
    monkeypatch.setattr(upgrade_impl, "_assert_compose_identity_available", lambda *_a, **_k: None)
    monkeypatch.setattr(upgrade_impl, "_manager_unit_installed", lambda: False)

    upgrade_impl._deploy(root, "docker", "uv", "systemctl", env_path=env)

    assert commands[0] == ["uv", "sync", "--locked"]
    assert any(command[-1] == "pull" for command in commands)
    assert commands[-1][-4:] == ["-d", "--wait", "--pull", "never"]


@pytest.mark.parametrize("failed_verb", ["disable", "stop"])
def test_timer_rollback_fails_closed_when_disable_or_stop_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failed_verb: str
) -> None:
    def run(arguments: list[str], *, cwd: Path) -> None:
        if failed_verb in arguments:
            raise UpgradeError(f"forced {failed_verb} failure")

    monkeypatch.setattr(upgrade_impl, "_run", run)

    with pytest.raises(UpgradeError, match=f"forced {failed_verb} failure"):
        upgrade_impl._restore_timer_state(
            "systemctl",
            enabled=False,
            active=False,
            unit_present=True,
            cwd=tmp_path,
        )


def test_timer_query_dbus_failure_aborts_before_journal_or_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    previous = tmp_path / "previous"
    (previous / "deploy").mkdir(parents=True)
    (previous / "deploy" / ".env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    release_root = tmp_path / "software"
    unit = tmp_path / "tangleark-manager.service"
    unit.write_bytes(b"old manager")
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: unit)
    monkeypatch.setattr(upgrade_impl, "_upgrade_tools", lambda: ("docker", "uv", "systemctl"))
    monkeypatch.setattr(
        upgrade_impl.subprocess,
        "run",
        lambda *_args, **_kwargs: subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="Failed to connect to bus"
        ),
    )

    with pytest.raises(UpgradeError, match="Failed to connect to bus"):
        upgrade_impl.upgrade_archive(
            previous,
            tmp_path / "unused.tar.gz",
            "v0.1.2",
            "6" * 40,
            release_root=release_root,
            previous_commit="1" * 40,
            previous_installed_at="2026-12-01T00:00:00+00:00",
        )

    assert not (release_root / "transaction.json").exists()
    assert not (release_root / "current").exists()
    assert not (release_root / "releases" / ("6" * 40)).exists()
    assert not (release_root / "unit-backup").exists()
    assert not (release_root / "rollback-root.json").exists()
    assert not list((release_root / "releases").glob(".staged-*"))


def test_offline_recovery_deploy_never_syncs_or_pulls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    env = deploy / ".env"
    env.write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    observed: list[list[str]] = []
    monkeypatch.setattr(upgrade_impl, "compose_invocation", lambda _root, prefix, **_kwargs: prefix)
    monkeypatch.setattr(
        upgrade_impl, "_assert_compose_identity_available", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(upgrade_impl, "_manager_unit_installed", lambda: False)
    monkeypatch.setattr(upgrade_impl, "_run", lambda arguments, *, cwd: observed.append(arguments))

    upgrade_impl._deploy(tmp_path, "docker", "uv", "systemctl", env_path=None, allow_pull=False)

    assert not any(Path(command[0]).name == "uv" for command in observed)
    assert not any("pull" in command and "--pull" not in command for command in observed)
    assert any("--pull" in command and "never" in command for command in observed)


def test_restored_legacy_direct_units_reload_and_restart_previous_manager(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config_root = tmp_path / "config"
    grouped_manager = upgrade_impl.user_systemd_unit(config_root)
    direct_root = config_root / "systemd" / "user"
    direct_root.mkdir(parents=True)
    legacy_units = {
        name: f"[Service]\nExecStart=/legacy-slot/{name}\n".encode()
        for name in upgrade_impl._TRANSACTION_UNIT_NAMES
    }
    for name, content in legacy_units.items():
        (direct_root / name).write_bytes(content)
    backup = tmp_path / "unit-backup"
    presence = upgrade_impl._snapshot_unit_set(grouped_manager, backup)

    grouped_manager.parent.mkdir(parents=True)
    for name in upgrade_impl._TRANSACTION_UNIT_NAMES:
        direct = direct_root / name
        direct.unlink()
        grouped = grouped_manager.with_name(name)
        grouped.write_text(f"[Service]\nExecStart=/target-slot/{name}\n", encoding="utf-8")
        direct.symlink_to(grouped)
    upgrade_impl._record_unit_set_ownership(grouped_manager, backup)
    upgrade_impl._restore_unit_set(
        grouped_manager,
        backup,
        presence,
        enforce_ownership=True,
    )

    previous = tmp_path / "previous"
    (previous / "deploy").mkdir(parents=True)
    (previous / "deploy/.env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    commands: list[list[str]] = []
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: grouped_manager)
    monkeypatch.setattr(upgrade_impl, "compose_invocation", lambda _root, prefix, **_kwargs: prefix)
    monkeypatch.setattr(
        upgrade_impl, "_assert_compose_identity_available", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(upgrade_impl, "_run", lambda arguments, *, cwd: commands.append(arguments))

    upgrade_impl._deploy(previous, "docker", "uv", "systemctl", allow_pull=False)

    for name, content in legacy_units.items():
        assert not grouped_manager.with_name(name).exists()
        direct = direct_root / name
        assert direct.is_file() and not direct.is_symlink()
        assert direct.read_bytes() == content
        assert b"target-slot" not in direct.read_bytes()
    assert ["systemctl", "--user", "daemon-reload"] in commands
    assert ["systemctl", "--user", "restart", "tangleark-manager.service"] in commands
    assert [
        "systemctl",
        "--user",
        "is-active",
        "--quiet",
        "tangleark-manager.service",
    ] in commands


@pytest.mark.parametrize(
    ("source", "linked"),
    [
        pytest.param("corrected", False, id="disconnected-corrected"),
        pytest.param("prior-grouped", False, id="disconnected-prior-grouped"),
        pytest.param("corrected", True, id="linked-corrected"),
        pytest.param("prior-grouped", True, id="linked-prior-grouped"),
    ],
)
def test_deploy_restarts_only_validated_linked_grouped_manager_unit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    linked: bool,
) -> None:
    config_root = tmp_path / "config"
    grouped_manager = upgrade_impl.user_systemd_unit(config_root)
    direct_root = config_root / "systemd" / "user"
    prior_grouped = direct_root / "tangleark-managed" / grouped_manager.name
    selected = grouped_manager if source == "corrected" else prior_grouped
    selected.parent.mkdir(parents=True)
    selected.write_text("[Service]\nExecStart=/authenticated-slot/manager\n", encoding="utf-8")
    direct_root.mkdir(parents=True, exist_ok=True)
    if linked:
        (direct_root / grouped_manager.name).symlink_to(selected)

    root = tmp_path / "release"
    (root / "deploy").mkdir(parents=True)
    (root / "deploy/.env").write_text("TANGLEARK_PORT=8080\n", encoding="utf-8")
    commands: list[list[str]] = []
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: grouped_manager)
    monkeypatch.setattr(upgrade_impl, "compose_invocation", lambda _root, prefix, **_kwargs: prefix)
    monkeypatch.setattr(
        upgrade_impl, "_assert_compose_identity_available", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(upgrade_impl, "_run", lambda arguments, *, cwd: commands.append(arguments))

    upgrade_impl._deploy(root, "docker", "uv", "systemctl", allow_pull=False)

    reload_command = ["systemctl", "--user", "daemon-reload"]
    restart_command = ["systemctl", "--user", "restart", "tangleark-manager.service"]
    active_command = [
        "systemctl",
        "--user",
        "is-active",
        "--quiet",
        "tangleark-manager.service",
    ]
    assert (reload_command in commands) is linked
    assert (restart_command in commands) is linked
    assert (active_command in commands) is linked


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
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: Path("/private/tmp/unit"))
    monkeypatch.setattr(upgrade_impl, "compose_invocation", lambda _root, prefix, **_kwargs: prefix)
    monkeypatch.setattr(
        upgrade_impl, "_assert_compose_identity_available", lambda *_args, **_kwargs: None
    )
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
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: tmp_path / "unit")
    monkeypatch.setattr(upgrade_impl, "_restore_unit", lambda *_args: None)
    monkeypatch.setattr(upgrade_impl, "compose_invocation", lambda _root, prefix, **_kwargs: prefix)
    monkeypatch.setattr(
        upgrade_impl, "_assert_compose_identity_available", lambda *_args, **_kwargs: None
    )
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


def test_standard_upgrade_rollback_preserves_unexpected_unit_replacement_and_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    observed: list[tuple[list[str], Path]] = []
    root = _checkout(tmp_path / "checkout")
    unit = tmp_path / "unit-root" / "tangleark-manager.service"
    unit.parent.mkdir()
    for name in upgrade_impl._TRANSACTION_UNIT_NAMES:
        unit.with_name(name).write_bytes(f"old {name}\n".encode())
    _tools(monkeypatch, observed)
    monkeypatch.setattr(upgrade_impl, "user_systemd_unit", lambda: unit)

    def install_target(*_args) -> None:
        for name in upgrade_impl._TRANSACTION_UNIT_NAMES:
            unit.with_name(name).write_bytes(f"target {name}\n".encode())

    failed = False

    def run(argv: list[str], *, cwd: Path) -> None:
        nonlocal failed
        observed.append((list(argv), cwd))
        if Path(argv[0]).name == "uv" and not failed:
            failed = True
            unit.write_bytes(b"unexpected replacement\n")
            raise UpgradeError("forced deployment failure")

    monkeypatch.setattr(upgrade_impl, "_install_target_unit", install_target)
    monkeypatch.setattr(upgrade_impl, "_run", run)
    backup_root = tmp_path / "backups"

    with pytest.raises(UpgradeError, match="rollback also failed"):
        _upgrade(root, backup_root=backup_root, execute=True)

    assert unit.read_bytes() == b"unexpected replacement\n"
    backups = list(backup_root.iterdir())
    assert len(backups) == 1
    assert (backups[0] / "units/unit-owned.json").is_file()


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
    monkeypatch.setattr(
        upgrade_impl,
        "_snapshot_unit",
        lambda path: previous_unit if path.name == unit.name else None,
    )
    monkeypatch.setattr(upgrade_impl, "_manager_unit_installed", unit.is_file)
    state = {"commit": _PREVIOUS, "failed": False}

    def install_target(*_args) -> None:
        if failure_boundary == "install" and not state["failed"]:
            state["failed"] = True
            raise UpgradeError("injected install failure")
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_bytes(b"target-unit\n")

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
        if failure_boundary in {"switch", "install"}:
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
    managed_unit = config_root / "tangleark-managed" / unit.name
    assert f"Environment=TANGLEARK_RELEASE_COMMIT={target}" in managed_unit.read_text(
        encoding="utf-8"
    )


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
    migrated_unit = config_root / "tangleark-managed" / unit.name
    assert not migrated_unit.exists()
    assert not migrated_unit.with_name("tangleark-software-update.service").exists()
    assert not migrated_unit.with_name("tangleark-software-update.timer").exists()
    assert command_log.read_text(encoding="utf-8").count("up -d --wait --pull never") == 2


def test_unit_snapshot_migrates_legacy_direct_source(tmp_path: Path) -> None:
    config_root = tmp_path / "config"
    corrected = config_root / "tangleark-managed" / "tangleark-manager.service"
    legacy = config_root / "systemd" / "user" / corrected.name
    legacy.parent.mkdir(parents=True)
    legacy.write_bytes(b"legacy direct unit\n")

    assert upgrade_impl._snapshot_migratable_unit(corrected) == b"legacy direct unit\n"


def test_unit_snapshot_accepts_expected_prior_grouped_link_and_rejects_ambiguity(
    tmp_path: Path,
) -> None:
    config_root = tmp_path / "config"
    corrected = config_root / "tangleark-managed" / "tangleark-manager.service"
    hierarchy = config_root / "systemd" / "user"
    previous = hierarchy / "tangleark-managed" / corrected.name
    direct = hierarchy / corrected.name
    previous.parent.mkdir(parents=True)
    previous.write_bytes(b"prior grouped unit\n")
    direct.symlink_to(previous)

    assert upgrade_impl._snapshot_migratable_unit(corrected) == b"prior grouped unit\n"

    direct.unlink()
    direct.write_bytes(b"conflicting direct unit\n")
    with pytest.raises(UpgradeError, match="ambiguous"):
        upgrade_impl._snapshot_migratable_unit(corrected)


def _install_unsafe_legacy_parent(
    config_root: Path, outside: Path, parent_kind: str, unit_name: str
) -> Path:
    """Install one symlinked legacy parent and return its external unit trap."""
    hierarchy = config_root / "systemd" / "user"
    if parent_kind == "systemd-parent":
        outside_hierarchy = outside / "user"
        outside_hierarchy.mkdir(parents=True)
        (config_root / "systemd").symlink_to(outside, target_is_directory=True)
        trap = outside_hierarchy / "tangleark-managed" / unit_name
    elif parent_kind == "hierarchy":
        (config_root / "systemd").mkdir()
        hierarchy.symlink_to(outside, target_is_directory=True)
        trap = outside / "tangleark-managed" / unit_name
    else:
        hierarchy.mkdir(parents=True)
        (hierarchy / "tangleark-managed").symlink_to(outside, target_is_directory=True)
        trap = outside / unit_name
    trap.parent.mkdir(parents=True, exist_ok=True)
    trap.write_bytes(b"external trap\n")
    return trap


@pytest.mark.parametrize("parent_kind", ["systemd-parent", "hierarchy", "prior-group"])
def test_unit_snapshot_rejects_symlinked_legacy_parent_before_external_read(
    tmp_path: Path, parent_kind: str
) -> None:
    config_root = tmp_path / "config"
    corrected = config_root / "tangleark-managed" / "tangleark-manager.service"
    corrected.parent.mkdir(parents=True)
    corrected.write_bytes(b"corrected unit\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    trap = _install_unsafe_legacy_parent(config_root, outside, parent_kind, corrected.name)

    with pytest.raises(UpgradeError, match="unsafe"):
        upgrade_impl._snapshot_unit_topology(corrected)

    assert corrected.read_bytes() == b"corrected unit\n"
    assert trap.read_bytes() == b"external trap\n"


@pytest.mark.parametrize("parent_kind", ["systemd-parent", "hierarchy", "prior-group"])
def test_unit_restore_rejects_symlinked_legacy_parent_before_any_mutation(
    tmp_path: Path, parent_kind: str
) -> None:
    config_root = tmp_path / "config"
    corrected = config_root / "tangleark-managed" / "tangleark-manager.service"
    corrected.parent.mkdir(parents=True)
    corrected.write_bytes(b"current unit\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    trap = _install_unsafe_legacy_parent(config_root, outside, parent_kind, corrected.name)

    with pytest.raises(UpgradeError, match="unsafe"):
        upgrade_impl._restore_unit_topology(
            corrected,
            b"previous unit\n",
            {"source": "corrected", "direct": "absent", "target": ""},
        )

    assert corrected.read_bytes() == b"current unit\n"
    assert trap.read_bytes() == b"external trap\n"


def test_unit_snapshot_corrected_source_works_without_legacy_directories(
    tmp_path: Path,
) -> None:
    corrected = tmp_path / "config" / "tangleark-managed" / "tangleark-manager.service"
    corrected.parent.mkdir(parents=True)
    corrected.write_bytes(b"corrected unit\n")

    assert upgrade_impl._snapshot_unit_topology(corrected) == (
        b"corrected unit\n",
        {"source": "corrected", "direct": "absent", "target": ""},
    )


@pytest.mark.parametrize("unsafe_parent", ["config-root", "source-directory"])
@pytest.mark.parametrize("operation", ["snapshot", "restore"])
def test_unit_topology_rejects_symlinked_corrected_parent_without_external_access(
    tmp_path: Path, unsafe_parent: str, operation: str
) -> None:
    config_root = tmp_path / "config"
    outside = tmp_path / "outside"
    outside.mkdir()
    if unsafe_parent == "config-root":
        config_root.symlink_to(outside, target_is_directory=True)
        external_source = outside / "tangleark-managed"
    else:
        config_root.mkdir()
        (config_root / "tangleark-managed").symlink_to(outside, target_is_directory=True)
        external_source = outside
    external_source.mkdir(exist_ok=True)
    trap = external_source / "tangleark-manager.service"
    trap.write_bytes(b"external trap\n")
    corrected = config_root / "tangleark-managed" / trap.name

    with pytest.raises(UpgradeError, match="unsafe"):
        if operation == "snapshot":
            upgrade_impl._snapshot_unit_topology(corrected)
        else:
            upgrade_impl._restore_unit_topology(
                corrected,
                b"previous unit\n",
                {"source": "corrected", "direct": "absent", "target": ""},
            )

    assert trap.read_bytes() == b"external trap\n"


@pytest.mark.parametrize(
    "layout",
    [
        {"source": "absent", "direct": "symlink", "target": "elsewhere"},
        {"source": "corrected", "direct": "regular", "target": ""},
        {"source": "direct", "direct": "absent", "target": ""},
        {"source": "corrected", "direct": "symlink", "target": "wrong-unit"},
        {"source": "prior-grouped", "direct": "symlink", "target": "/tmp/wrong"},
    ],
)
def test_unit_restore_rejects_unemittable_layout_before_mutation(
    tmp_path: Path, layout: dict[str, str]
) -> None:
    corrected = tmp_path / "config" / "tangleark-managed" / "tangleark-manager.service"
    corrected.parent.mkdir(parents=True)
    corrected.write_bytes(b"current unit\n")

    with pytest.raises(UpgradeError, match="layout is invalid"):
        upgrade_impl._restore_unit_topology(corrected, b"previous unit\n", layout)

    assert corrected.read_bytes() == b"current unit\n"


def test_unit_set_restore_rejects_duplicate_layout_key_before_mutation(
    tmp_path: Path,
) -> None:
    corrected = tmp_path / "config" / "tangleark-managed" / "tangleark-manager.service"
    corrected.parent.mkdir(parents=True)
    corrected.write_bytes(b"current unit\n")
    backup = tmp_path / "unit-backup"
    backup.mkdir()
    (backup / "unit-layout.json").write_text(
        '{"tangleark-manager.service":{},"tangleark-manager.service":{},'
        '"tangleark-software-update.service":{},'
        '"tangleark-software-update.timer":{}}',
        encoding="utf-8",
    )

    with pytest.raises(UpgradeError, match="layout is invalid"):
        upgrade_impl._restore_unit_set(
            corrected,
            backup,
            {name: False for name in upgrade_impl._TRANSACTION_UNIT_NAMES},
        )

    assert corrected.read_bytes() == b"current unit\n"


@pytest.mark.parametrize("corruption", ["digest", "layout", "identity"])
def test_unit_set_restore_rejects_malformed_ownership_before_mutation(
    tmp_path: Path, corruption: str
) -> None:
    manager = tmp_path / "unit-root" / "tangleark-manager.service"
    manager.parent.mkdir()
    for name in upgrade_impl._TRANSACTION_UNIT_NAMES:
        manager.with_name(name).write_bytes(f"previous {name}\n".encode())
    backup = tmp_path / "unit-backup"
    presence = upgrade_impl._snapshot_unit_set(manager, backup)
    for name in upgrade_impl._TRANSACTION_UNIT_NAMES:
        manager.with_name(name).write_bytes(f"target {name}\n".encode())
    upgrade_impl._record_unit_set_ownership(manager, backup)
    ownership_path = backup / "unit-owned.json"
    ownership = json.loads(ownership_path.read_text(encoding="utf-8"))
    entry = ownership[manager.name]
    if corruption == "digest":
        entry["sha256"] = "not-a-sha"
    elif corruption == "layout":
        entry["layout"] = {"source": "absent", "direct": "symlink", "target": "x"}
    else:
        entry["identities"]["corrected"]["device"] = True
    ownership_path.write_text(json.dumps(ownership), encoding="utf-8")

    with pytest.raises(UpgradeError, match="ownership is invalid"):
        upgrade_impl._restore_unit_set(manager, backup, presence, enforce_ownership=True)

    for name in upgrade_impl._TRANSACTION_UNIT_NAMES:
        assert manager.with_name(name).read_bytes() == f"target {name}\n".encode()


def test_descriptor_restore_write_rejects_zero_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    monkeypatch.setattr(upgrade_impl.os, "write", lambda *_args: 0)
    try:
        with pytest.raises(UpgradeError, match="no progress"):
            upgrade_impl._write_regular_at(directory, "unit.service", b"content")
    finally:
        os.close(directory)

    assert not (tmp_path / "unit.service").exists()
    assert list(tmp_path.iterdir()) == []


def test_unit_set_restore_recovers_exact_prior_grouped_link_topology(
    tmp_path: Path,
) -> None:
    config_root = tmp_path / "config"
    corrected = config_root / "tangleark-managed" / "tangleark-manager.service"
    hierarchy = config_root / "systemd" / "user"
    previous = hierarchy / "tangleark-managed" / corrected.name
    direct = hierarchy / corrected.name
    previous.parent.mkdir(parents=True)
    previous.write_bytes(b"prior grouped unit\n")
    relative_target = Path("tangleark-managed") / corrected.name
    direct.symlink_to(relative_target)
    backup = tmp_path / "unit-backup"

    presence = upgrade_impl._snapshot_unit_set(corrected, backup)
    previous.unlink()
    direct.unlink()
    corrected.parent.mkdir(parents=True)
    corrected.write_bytes(b"target unit\n")
    direct.symlink_to(corrected)

    upgrade_impl._restore_unit_set(corrected, backup, presence)

    assert not corrected.exists()
    assert previous.read_bytes() == b"prior grouped unit\n"
    assert os.readlink(direct) == str(relative_target)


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
if [ "$(basename "$0")" = systemctl ] && [ "${1-}" = --user ] && [ "${2-}" = link ]; then
 mkdir -p "$XDG_CONFIG_HOME/systemd/user"
 ln -sfn "$4" "$XDG_CONFIG_HOME/systemd/user/$(basename "$4")"
fi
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


def test_v012_rollback_pins_both_compose_files(tmp_path: Path) -> None:
    deploy = tmp_path / "deploy"
    deploy.mkdir()
    original = _V012_COMPOSE.read_bytes()
    assert hashlib.sha256(original).hexdigest() == (
        "cf64e59f7acf3c160071d57f3aa669cdde38da3dbb19a95fd1c0775aa4e47486"
    )
    (deploy / "compose.yaml").write_bytes(original)
    (deploy / "compose.offline.yaml").write_bytes(
        (Path(__file__).parents[1] / "deploy/compose.offline.yaml").read_bytes()
    )
    upgrade_impl.validate_compose_files(
        tmp_path, offline_amd64=True, authenticated_rollback_commit=_V012_COMMIT
    )
    for commit in (None, _LEGACY_COMPOSE_COMMIT, "0" * 40):
        with pytest.raises(upgrade_impl.SetupError):
            upgrade_impl.validate_compose_files(
                tmp_path, offline_amd64=False, authenticated_rollback_commit=commit
            )
    (deploy / "compose.yaml").write_bytes(original + b"\n")
    with pytest.raises(upgrade_impl.SetupError):
        upgrade_impl.validate_compose_files(
            tmp_path, offline_amd64=False, authenticated_rollback_commit=_V012_COMMIT
        )


def test_v012_health_preserves_credential_boundary(tmp_path: Path, monkeypatch) -> None:
    config = tmp_path / "deploy.env"
    config.write_text("TANGLEARK_MANAGER_TOKEN=" + "x" * 40 + "\n")
    identity = {"version": "v0.1.2", "commit": _V012_COMMIT}
    status = 200
    searches = []

    class Connection:
        def __init__(self, host, port, timeout):
            assert (host, port, timeout) == ("127.0.0.1", 8081, 2)

        def request(self, method, path, headers):
            assert (method, path) == ("GET", "/api/status")
            assert headers == {"Host": "127.0.0.1:8081", "Authorization": "Bearer " + "x" * 40}

        def getresponse(self):
            self.status = status
            return self

        def read(self, limit):
            return json.dumps({"release": identity}).encode()

        def close(self):
            pass

    class Search:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            pass

        def read(self, limit):
            return b"Wikipedia"

    def search(request, timeout):
        assert request.get_header("Authorization") is None
        searches.append(request.full_url)
        return Search()

    monkeypatch.setattr(upgrade_impl, "HTTPConnection", Connection)
    monkeypatch.setattr(upgrade_impl, "urlopen", search)
    monkeypatch.setattr(upgrade_impl.time, "sleep", lambda _: None)

    def check():
        upgrade_impl._health_check_release(tmp_path, "v0.1.2", _V012_COMMIT, env_path=config)

    check()
    status = 302
    with pytest.raises(UpgradeError, match="status unavailable"):
        check()
    status = 200
    identity["commit"] = "4" * 40
    with pytest.raises(UpgradeError, match="identity does not match"):
        check()
    config.write_text("")
    with pytest.raises(UpgradeError, match="credential is unavailable"):
        check()
    assert searches == ["http://127.0.0.1:8080/search?pattern=Wikipedia"]
