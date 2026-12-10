"""Storage accounting and budget enforcement for archive acquisition."""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path


class StorageBudgetError(RuntimeError):
    """Raised when acquisition would exceed the configured storage budget."""


@dataclass(frozen=True)
class StorageProjection:
    """Describe current storage use and the projected acquisition peak."""

    archive_bytes: int
    staging_bytes: int
    additional_bytes: int
    budget_bytes: int
    free_bytes: int | None = None

    @property
    def projected_bytes(self) -> int:
        """Return total bytes expected at the acquisition peak."""
        return self.archive_bytes + self.staging_bytes + self.additional_bytes


def directory_usage(path: Path) -> int:
    """Return regular-file bytes below *path* without following symbolic links."""
    if not path.exists():
        return 0
    if path.is_symlink():
        raise StorageBudgetError(f"storage path must not be a symbolic link: {path}")
    if not path.is_dir():
        raise StorageBudgetError(f"storage path must be a directory: {path}")

    try:
        total = 0
        for child in path.rglob("*"):
            if child.is_symlink():
                raise StorageBudgetError(f"storage tree contains a symbolic link: {child}")
            if child.is_file():
                total += child.stat().st_size
        return total
    except OSError as error:
        raise StorageBudgetError(f"cannot inspect storage tree {path}: {error}") from error


def project_storage(
    archive_root: Path,
    staging_root: Path,
    *,
    incoming_bytes: int,
    already_staged_bytes: int = 0,
    overhead_bytes: int = 0,
    budget_bytes: int,
) -> StorageProjection:
    """Calculate peak usage for an acquisition without mutating either storage tree."""
    if budget_bytes <= 0:
        raise StorageBudgetError("storage budget must be positive")
    if incoming_bytes <= 0:
        raise StorageBudgetError("incoming archive size must be positive")
    if already_staged_bytes < 0 or already_staged_bytes > incoming_bytes:
        raise StorageBudgetError("staged byte count must be between zero and incoming size")
    if overhead_bytes < 0:
        raise StorageBudgetError("storage overhead must not be negative")

    return StorageProjection(
        archive_bytes=directory_usage(archive_root),
        staging_bytes=directory_usage(staging_root),
        additional_bytes=incoming_bytes - already_staged_bytes + overhead_bytes,
        budget_bytes=budget_bytes,
    )


def enforce_storage_budget(
    archive_root: Path,
    staging_root: Path,
    *,
    incoming_bytes: int,
    already_staged_bytes: int = 0,
    overhead_bytes: int = 0,
    budget_bytes: int,
) -> StorageProjection:
    """Reject configured-budget or physical-free-space exhaustion before allocation."""
    projection = project_storage(
        archive_root,
        staging_root,
        incoming_bytes=incoming_bytes,
        already_staged_bytes=already_staged_bytes,
        overhead_bytes=overhead_bytes,
        budget_bytes=budget_bytes,
    )
    if projection.projected_bytes > projection.budget_bytes:
        raise StorageBudgetError(
            "archive acquisition exceeds storage budget: "
            f"archive={projection.archive_bytes}, staging={projection.staging_bytes}, "
            f"additional={projection.additional_bytes}, "
            f"projected={projection.projected_bytes}, budget={projection.budget_bytes}"
        )
    storage_path = archive_root
    while not storage_path.exists() and storage_path != storage_path.parent:
        storage_path = storage_path.parent
    try:
        free_bytes = shutil.disk_usage(storage_path).free
    except OSError as error:
        raise StorageBudgetError(
            f"cannot inspect physical free space at {storage_path}: {error}"
        ) from error
    if free_bytes < projection.additional_bytes:
        raise StorageBudgetError(
            "archive acquisition exceeds physical free space: "
            f"additional={projection.additional_bytes}, free={free_bytes}"
        )
    return StorageProjection(
        archive_bytes=projection.archive_bytes,
        staging_bytes=projection.staging_bytes,
        additional_bytes=projection.additional_bytes,
        budget_bytes=projection.budget_bytes,
        free_bytes=free_bytes,
    )
