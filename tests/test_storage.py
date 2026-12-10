"""Tests for archive storage accounting and budget enforcement."""

from __future__ import annotations

from pathlib import Path

import pytest

import tangleark.storage as storage_module
from tangleark.storage import StorageBudgetError, enforce_storage_budget, project_storage


def test_projection_counts_archive_staging_and_remaining_incoming(tmp_path: Path) -> None:
    """A resumed part is counted once while its remaining bytes are reserved."""
    archive = tmp_path / "archive"
    staging = tmp_path / "staging"
    archive.mkdir()
    staging.mkdir()
    (archive / "existing.zim").write_bytes(b"a" * 7)
    (staging / "incoming.part").write_bytes(b"b" * 3)

    projection = project_storage(
        archive,
        staging,
        incoming_bytes=10,
        already_staged_bytes=3,
        budget_bytes=20,
    )

    assert projection.archive_bytes == 7
    assert projection.staging_bytes == 3
    assert projection.additional_bytes == 7
    assert projection.projected_bytes == 17


def test_budget_rejects_projected_peak() -> None:
    """An acquisition over budget is rejected with its accounting breakdown."""
    with pytest.raises(StorageBudgetError, match="projected=10, budget=9"):
        enforce_storage_budget(
            Path("missing-archive"),
            Path("missing-staging"),
            incoming_bytes=10,
            budget_bytes=9,
        )


def test_budget_allows_projection_exactly_at_limit() -> None:
    """The configured budget is inclusive rather than wasting the final usable byte."""
    projection = enforce_storage_budget(
        Path("missing-archive"),
        Path("missing-staging"),
        incoming_bytes=10,
        budget_bytes=10,
    )
    assert projection.projected_bytes == 10


def test_projection_reserves_transfer_metadata_overhead() -> None:
    """Preflight can reserve bounded sidecar bytes not yet present in staging."""
    projection = project_storage(
        Path("missing-archive"),
        Path("missing-staging"),
        incoming_bytes=10,
        overhead_bytes=4,
        budget_bytes=14,
    )
    assert projection.additional_bytes == 14


def test_symbolic_links_are_not_counted_outside_storage_root(tmp_path: Path) -> None:
    """Accounting fails closed instead of following a storage-tree symbolic link."""
    archive = tmp_path / "archive"
    staging = tmp_path / "staging"
    outside = tmp_path / "outside"
    archive.mkdir()
    staging.mkdir()
    outside.write_bytes(b"outside")
    (archive / "link").symlink_to(outside)

    with pytest.raises(StorageBudgetError, match="symbolic link"):
        project_storage(
            archive,
            staging,
            incoming_bytes=1,
            budget_bytes=100,
        )


def test_physical_free_space_rejects_required_allocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Configured budget cannot authorize bytes the filesystem cannot hold."""
    archive = tmp_path / "archive"
    staging = tmp_path / "staging"
    archive.mkdir()
    staging.mkdir()
    monkeypatch.setattr(
        storage_module.shutil,
        "disk_usage",
        lambda path: type("Usage", (), {"free": 9})(),
    )

    with pytest.raises(StorageBudgetError, match=r"physical free space.*additional=10, free=9"):
        enforce_storage_budget(
            archive,
            staging,
            incoming_bytes=10,
            budget_bytes=100,
        )
