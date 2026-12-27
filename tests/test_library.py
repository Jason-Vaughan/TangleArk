"""Tests for installed library inventory and recoverable lifecycle actions."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

import tangleark.fetch as fetch_module
import tangleark.library as library_module
from tangleark.library import (
    LibraryError,
    activate_snapshot,
    active_version,
    adopt_snapshot,
    catalog,
    deactivate_snapshot,
    inventory,
    move_to_trash,
    mutation_lease,
)

ROOT = Path(__file__).parents[1]


def _snapshot(root: Path, collection_id: str = "fixture", version: str = "2026-01") -> Path:
    directory = root / collection_id / version
    directory.mkdir(parents=True)
    archive = directory / f"{collection_id}_{version}.zim"
    archive.write_bytes(b"zim")
    report = b'{"status":"verified"}\n'
    (directory / "zimcheck-report.json").write_bytes(report)
    (directory / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "collection_id": collection_id,
                "version": version,
                "filename": archive.name,
                "size_bytes": archive.stat().st_size,
                "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                "zimcheck_version": "3.8.0",
                "zimcheck": {
                    "policy": "tangleark-official-zim-v1",
                    "hard_gate_passed": True,
                    "report_filename": "zimcheck-report.json",
                    "report_sha256": hashlib.sha256(report).hexdigest(),
                },
            }
        ),
        encoding="utf-8",
    )
    archive.chmod(0o444)
    return archive


def _adoption_source(root: Path) -> tuple[Path, Path, bytes]:
    source = root / "acquired" / "fixture" / "2026-01"
    source.mkdir(parents=True)
    zim = source / "fixture_2026-01.zim"
    zim.write_bytes(b"already verified zim")
    report = b'{"status":"verified"}\n'
    (source / "zimcheck-report.json").write_bytes(report)
    (source / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "collection_id": "fixture",
                "version": "2026-01",
                "filename": zim.name,
                "size_bytes": zim.stat().st_size,
                "sha256": hashlib.sha256(zim.read_bytes()).hexdigest(),
                "zimcheck_version": "3.8.0",
                "zimcheck": {
                    "policy": "tangleark-official-zim-v1",
                    "hard_gate_passed": True,
                    "report_filename": "zimcheck-report.json",
                    "report_sha256": hashlib.sha256(report).hexdigest(),
                },
            }
        ),
        encoding="utf-8",
    )
    return source, zim, report


def test_inventory_and_atomic_active_snapshot_toggle(tmp_path: Path) -> None:
    archive = _snapshot(tmp_path)
    assert inventory(tmp_path)[0].active is False

    assert activate_snapshot(tmp_path, "fixture", "2026-01") is None
    active = tmp_path / "active-fixture.zim"
    assert active_version(tmp_path, "fixture") == "2026-01"
    assert os.path.samefile(archive, active)
    assert inventory(tmp_path)[0].active is True

    deactivate_snapshot(tmp_path, "fixture", "2026-01")
    assert not active.exists()
    assert archive.exists()


def test_activate_snapshot_swap_is_atomic_and_leaves_prior_inode_untouched(tmp_path: Path) -> None:
    """The active link's inode moves atomically to the target snapshot; the prior
    snapshot's own inode and bytes -- the only thing an explicit rollback can fall back
    on -- survive the swap completely untouched, and are reconstructible from disk alone
    with no reload involved."""
    first = _snapshot(tmp_path, version="2026-01")
    second = _snapshot(tmp_path, version="2026-02")
    activate_snapshot(tmp_path, "fixture", "2026-01")
    active = tmp_path / "active-fixture.zim"
    assert active_version(tmp_path, "fixture") == "2026-01"

    prior_descriptor = os.open(first, os.O_RDONLY)
    try:
        prior_bytes = first.read_bytes()

        activate_snapshot(tmp_path, "fixture", "2026-02")
        assert active_version(tmp_path, "fixture") == "2026-02"
        assert os.path.samefile(second, active)
        assert os.path.samefile(first, prior_descriptor)
        assert first.read_bytes() == prior_bytes

        activate_snapshot(tmp_path, "fixture", "2026-01")
        assert active_version(tmp_path, "fixture") == "2026-01"
        assert os.path.samefile(active, prior_descriptor)
        assert first.read_bytes() == prior_bytes
    finally:
        os.close(prior_descriptor)


def test_catalog_matches_normalized_manifest_identity_and_compares_versions_structurally(
    tmp_path: Path,
) -> None:
    older_root = tmp_path / "older"
    newer_root = tmp_path / "newer"
    _snapshot(older_root, "wikipedia-en-all-maxi", "2026-01")
    _snapshot(newer_root, "Wikipedia.En.All.Maxi", "2026-09")

    older = next(
        item
        for item in catalog(ROOT / "collections.yaml", older_root)
        if item["id"] == "wikipedia_en_all_maxi"
    )
    newer = next(
        item
        for item in catalog(ROOT / "collections.yaml", newer_root)
        if item["id"] == "wikipedia_en_all_maxi"
    )

    assert [item["collection_id"] for item in older["installed"]] == ["wikipedia-en-all-maxi"]
    assert older["update_available"] is True
    assert newer["update_available"] is False


def test_catalog_listing_reflects_activation_then_explicit_rollback_from_disk_alone(
    tmp_path: Path,
) -> None:
    """catalog() and inventory() own no process state to lose -- every call reads the
    registry and archive_root fresh, so there is no separate 'reconstruction' step to
    model here the way a stateful object would need one; calling them again already is
    the fresh-instance proof. This does not model an actual process or power-loss
    interruption inside activate_snapshot itself (see test_manager.py's restart tests
    for that, at specific interruption points); it only proves the reader-facing
    listing for a real registered collection tracks the active snapshot correctly
    through activation and a later, distinct explicit rollback."""
    _snapshot(tmp_path, "wikipedia-en-all-maxi", "2026-01")
    _snapshot(tmp_path, "wikipedia-en-all-maxi", "2026-02")
    activate_snapshot(tmp_path, "wikipedia-en-all-maxi", "2026-01")

    def listing() -> dict[str, bool]:
        entry = next(
            item
            for item in catalog(ROOT / "collections.yaml", tmp_path)
            if item["id"] == "wikipedia_en_all_maxi"
        )
        return {row["version"]: row["active"] for row in entry["installed"]}

    assert listing() == {"2026-01": True, "2026-02": False}

    activate_snapshot(tmp_path, "wikipedia-en-all-maxi", "2026-02")
    assert listing() == {"2026-01": False, "2026-02": True}

    # Explicit rollback: a distinct, deliberate re-selection of the prior version,
    # not anything activate_snapshot or catalog() does automatically.
    activate_snapshot(tmp_path, "wikipedia-en-all-maxi", "2026-01")
    assert listing() == {"2026-01": True, "2026-02": False}


def test_remove_moves_snapshot_to_recoverable_trash(tmp_path: Path) -> None:
    archive = _snapshot(tmp_path)
    destination = move_to_trash(tmp_path, "fixture", "2026-01")

    assert not archive.exists()
    assert (destination / "fixture_2026-01.zim").read_bytes() == b"zim"
    assert inventory(tmp_path) == []


def test_remove_refuses_active_snapshot(tmp_path: Path) -> None:
    _snapshot(tmp_path)
    activate_snapshot(tmp_path, "fixture", "2026-01")

    with pytest.raises(LibraryError, match="active snapshot"):
        move_to_trash(tmp_path, "fixture", "2026-01")


def test_inventory_rejects_symlinked_snapshot_ancestor(tmp_path: Path) -> None:
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    _snapshot(outside)
    (tmp_path / "fixture").symlink_to(outside / "fixture", target_is_directory=True)

    assert inventory(tmp_path) == []


def test_lifecycle_and_acquisition_share_one_exclusive_lease(tmp_path: Path) -> None:
    tmp_path.mkdir(exist_ok=True)

    with (
        fetch_module._acquisition_lock(tmp_path),
        pytest.raises(LibraryError, match="another archive mutation"),
        mutation_lease(tmp_path),
    ):
        pytest.fail("lifecycle mutation acquired the active acquisition lease")

    with (
        mutation_lease(tmp_path),
        pytest.raises(fetch_module.AcquisitionError, match="another archive acquisition"),
        fetch_module._acquisition_lock(tmp_path),
    ):
        pytest.fail("acquisition acquired the active lifecycle lease")


def test_adopt_verified_snapshot_replaces_legacy_active_link_with_isolated_inode(
    tmp_path: Path,
) -> None:
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    source, zim, report = _adoption_source(tmp_path)
    legacy = archive_root / "fixture_2026-01.zim"
    os.link(zim, legacy)

    with pytest.raises(LibraryError, match="requires --activate"):
        adopt_snapshot(
            archive_root,
            source,
            "fixture",
            "2026-01",
            replace_active_path=legacy,
        )
    assert not (archive_root / "fixture" / "2026-01").exists()

    old_descriptor = os.open(zim, os.O_WRONLY)
    old_inode = os.fstat(old_descriptor).st_ino
    try:
        adopted = adopt_snapshot(
            archive_root,
            source,
            "fixture",
            "2026-01",
            activate=True,
            replace_active_path=legacy,
        )
        os.lseek(old_descriptor, 0, os.SEEK_SET)
        os.write(old_descriptor, b"changed through old descriptor")
    finally:
        os.close(old_descriptor)

    assert adopted.active is True
    assert legacy.exists()
    assert zim.exists()
    assert adopted.path.stat().st_ino != old_inode
    assert adopted.path.read_bytes() == b"already verified zim"
    assert os.path.samefile(adopted.path, archive_root / "active-fixture.zim")
    assert (adopted.path.parent / "zimcheck-report.json").read_bytes() == report
    assert adopted.path.stat().st_mode & 0o222 == 0
    assert zim.read_bytes().startswith(b"changed through old descriptor")
    assert os.path.samefile(zim, legacy)
    assert adopted.path.read_bytes() == b"already verified zim"


def test_adopt_publishes_traversable_snapshot_under_restrictive_umask(tmp_path: Path) -> None:
    """Completed adoption fixes mkdtemp's 0700 mode without exposing incomplete bytes."""
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    source, _, _ = _adoption_source(tmp_path)
    previous_umask = os.umask(0o077)
    try:
        adopted = adopt_snapshot(archive_root, source, "fixture", "2026-01")
    finally:
        os.umask(previous_umask)

    snapshot = adopted.path.parent
    assert snapshot.stat().st_mode & 0o777 == 0o755
    assert snapshot.parent.stat().st_mode & 0o777 == 0o755
    assert adopted.path.stat().st_mode & 0o777 == 0o444
    assert (snapshot / "manifest.json").stat().st_mode & 0o777 == 0o444
    assert (snapshot / "zimcheck-report.json").stat().st_mode & 0o777 == 0o444


def test_adopt_rechecks_cancel_after_copy_before_atomic_replace(tmp_path: Path) -> None:
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    source, _, _ = _adoption_source(tmp_path)
    observations = 0
    commit_called = False

    def cancel_after_copy() -> bool:
        nonlocal observations
        observations += 1
        return observations >= 2

    def before_commit() -> None:
        nonlocal commit_called
        commit_called = True

    with pytest.raises(LibraryError, match="adoption cancelled"):
        library_module._adopt_snapshot_locked(
            archive_root,
            source,
            "fixture",
            "2026-01",
            cancel_requested=cancel_after_copy,
            before_commit=before_commit,
        )

    assert observations == 2
    assert commit_called is False
    assert not (archive_root / "fixture" / "2026-01").exists()
    assert not list((archive_root / "fixture").glob(".2026-01.adopt-*"))


def test_adopt_commit_callback_failure_cleans_private_copy(tmp_path: Path) -> None:
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    source, _, _ = _adoption_source(tmp_path)

    def reject_commit() -> None:
        raise RuntimeError("accepted cancel wins")

    with pytest.raises(RuntimeError, match="accepted cancel wins"):
        library_module._adopt_snapshot_locked(
            archive_root,
            source,
            "fixture",
            "2026-01",
            before_commit=reject_commit,
        )

    assert not (archive_root / "fixture" / "2026-01").exists()
    assert not list((archive_root / "fixture").glob(".2026-01.adopt-*"))


def test_adopt_rejects_tampered_validation_report(tmp_path: Path) -> None:
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    source = tmp_path / "source"
    source.mkdir()
    zim = source / "fixture.zim"
    zim.write_bytes(b"zim")
    (source / "zimcheck-report.json").write_bytes(b"tampered")
    (source / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "collection_id": "fixture",
                "version": "2026-01",
                "filename": zim.name,
                "size_bytes": 3,
                "sha256": "a" * 64,
                "zimcheck_version": "3.8.0",
                "zimcheck": {
                    "policy": "tangleark-official-zim-v1",
                    "hard_gate_passed": True,
                    "report_filename": "zimcheck-report.json",
                    "report_sha256": "b" * 64,
                },
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(LibraryError, match="complete verified snapshot evidence"):
        adopt_snapshot(archive_root, source, "fixture", "2026-01")


def test_adopt_rejects_zim_digest_mismatch_before_changing_mode(tmp_path: Path) -> None:
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    source, zim, _ = _adoption_source(tmp_path)
    manifest_path = source / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    original_mode = zim.stat().st_mode & 0o777

    with pytest.raises(LibraryError, match="SHA-256"):
        adopt_snapshot(archive_root, source, "fixture", "2026-01")

    assert zim.stat().st_mode & 0o777 == original_mode
    assert not (archive_root / "fixture" / "2026-01").exists()


def test_adopt_requires_temporary_capacity_before_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    source, zim, _ = _adoption_source(tmp_path)
    monkeypatch.setattr(
        library_module.shutil,
        "disk_usage",
        lambda path: type("Usage", (), {"free": 0})(),
    )

    with pytest.raises(LibraryError, match="insufficient free space"):
        adopt_snapshot(archive_root, source, "fixture", "2026-01")

    assert zim.read_bytes() == b"already verified zim"
    assert not (archive_root / "fixture" / "2026-01").exists()


def test_legacy_path_swap_is_retained_and_cannot_publish_unverified_active_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    source, zim, _ = _adoption_source(tmp_path)
    legacy = archive_root / "fixture_2026-01.zim"
    os.link(zim, legacy)
    evil = tmp_path / "evil.zim"
    evil.write_bytes(b"unverified replacement")
    original_replace = library_module.os.replace

    def swap_before_active_publish(source_path, destination_path) -> None:
        destination = Path(destination_path)
        if destination.name == "active-fixture.zim":
            legacy.unlink()
            os.link(evil, legacy)
        original_replace(source_path, destination_path)

    monkeypatch.setattr(library_module.os, "replace", swap_before_active_publish)

    adopted = adopt_snapshot(
        archive_root,
        source,
        "fixture",
        "2026-01",
        activate=True,
        replace_active_path=legacy,
    )

    active = archive_root / "active-fixture.zim"
    assert adopted.active is True
    assert active.read_bytes() == b"already verified zim"
    assert os.path.samefile(active, archive_root / "fixture" / "2026-01" / zim.name)
    assert legacy.read_bytes() == b"unverified replacement"


@pytest.mark.parametrize("tamper", ["archive", "manifest", "report", "mode"])
def test_activation_revalidates_all_snapshot_evidence(tamper: str, tmp_path: Path) -> None:
    """Every stored integrity input is rechecked before an active inode is published."""
    archive = _snapshot(tmp_path)
    if tamper == "archive":
        archive.chmod(0o644)
        archive.write_bytes(b"bad")
        archive.chmod(0o444)
    elif tamper == "manifest":
        manifest = json.loads((archive.parent / "manifest.json").read_text())
        manifest["sha256"] = "0" * 64
        (archive.parent / "manifest.json").write_text(json.dumps(manifest))
    elif tamper == "report":
        (archive.parent / "zimcheck-report.json").write_text("tampered")
    else:
        archive.chmod(0o644)

    with pytest.raises(LibraryError):
        activate_snapshot(tmp_path, "fixture", "2026-01")

    assert not (tmp_path / "active-fixture.zim").exists()


def test_activation_rejects_path_swap_between_validation_and_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The active hard link must name the exact descriptor that passed validation."""
    archive = _snapshot(tmp_path)
    hostile = tmp_path / "hostile.zim"
    hostile.write_bytes(b"bad")
    hostile.chmod(0o444)
    real_link = library_module.os.link

    def swap_then_link(source, destination, **kwargs):
        archive.unlink()
        hostile.replace(archive)
        return real_link(source, destination, **kwargs)

    monkeypatch.setattr(library_module.os, "link", swap_then_link)
    with pytest.raises(LibraryError, match="identity changed"):
        activate_snapshot(tmp_path, "fixture", "2026-01")

    assert not (tmp_path / "active-fixture.zim").exists()


def test_activation_rejects_whole_snapshot_directory_swap_after_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The published inode must belong to the complete evidence set held open."""
    archive = _snapshot(tmp_path)
    directory = archive.parent
    replacement = tmp_path / "replacement"
    replacement.mkdir()
    hostile_archive = replacement / archive.name
    hostile_archive.write_bytes(b"different but internally consistent zim")
    hostile_archive.chmod(0o444)
    report = (directory / "zimcheck-report.json").read_bytes()
    (replacement / "zimcheck-report.json").write_bytes(report)
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    manifest["size_bytes"] = hostile_archive.stat().st_size
    manifest["sha256"] = hashlib.sha256(hostile_archive.read_bytes()).hexdigest()
    (replacement / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    displaced = tmp_path / "validated-original"
    real_link = library_module.os.link

    def swap_directory_then_link(source, destination, **kwargs):
        directory.rename(displaced)
        replacement.rename(directory)
        return real_link(source, destination, **kwargs)

    monkeypatch.setattr(library_module.os, "link", swap_directory_then_link)
    with pytest.raises(LibraryError, match="identity changed"):
        activate_snapshot(tmp_path, "fixture", "2026-01")

    assert not (tmp_path / "active-fixture.zim").exists()
