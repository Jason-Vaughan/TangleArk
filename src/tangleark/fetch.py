"""Resumable, verified, budget-aware acquisition of configured ZIM archives."""

from __future__ import annotations

import fcntl
import hashlib
import json
import logging
import os
import random
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from http.client import IncompleteRead
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from tangleark.network import (
    KIWIX_ARCHIVE_ORIGINS,
    NetworkPolicyError,
    open_reviewed_url,
    validate_reviewed_url,
)
from tangleark.registry import (
    RegistryError,
    load_and_validate_registry,
    structured_version,
    validate_registry,
)
from tangleark.storage import StorageBudgetError, enforce_storage_budget

DEFAULT_BUDGET_BYTES = 900_000_000_000
DEFAULT_ZIMCHECK_VERSION = "3.8.0"
DEFAULT_ZIMCHECK_TIMEOUT_SECONDS = 86_400.0
_BUFFER_SIZE = 1024 * 1024
_MAX_CHECKSUM_BYTES = 1024 * 1024
_TRANSFER_METADATA_RESERVE_BYTES = 16 * 1024
_DEFAULT_TRANSFER_ATTEMPTS = 1
_ACQUISITION_TRANSFER_ATTEMPTS = 5
_DEFAULT_RETRY_BASE_DELAY_SECONDS = 1.0
_MAX_RETRY_DELAY_SECONDS = 30.0
_PROGRESS_WRITE_INTERVAL_SECONDS = 1.0
# Exact public update.json state enum; authenticated operation.json retains richer detail.
_PUBLIC_PROGRESS_STATES = frozenset(
    {"preparing", "downloading", "verifying", "validating", "promoting", "ready", "failed"}
)
_CHILD_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR")
_CONTENT_RANGE = re.compile(r"^bytes (\d+)-(\d+)/(\d+)$")
_SHA256_LINE = re.compile(r"^([0-9A-Fa-f]{64})[ \t]+[ *]?([^\r\n]+)$")
_ZIMCHECK_POLICY = "tangleark-official-zim-v1"
_ZIMCHECK_THREADS = 8
_ZIMCHECK_CHECKS = frozenset(
    {
        "checksum",
        "integrity",
        "empty",
        "metadata",
        "favicon",
        "main_page",
        "redundant",
        "url_internal",
        "url_external",
        "url_empty",
        "redirect",
    }
)
_MAX_INTERNAL_LINK_WARNINGS = 10_000
_MAX_INTERNAL_LINK_ARTICLES = 5_000
_MAX_REDUNDANT_WARNINGS = 10_000
LOGGER = logging.getLogger(__name__)
_SERVING_DIRECTORY_MODE = 0o755


class AcquisitionError(RuntimeError):
    """Raised when an archive cannot be safely acquired or promoted."""


class AcquisitionCancelled(AcquisitionError):
    """Raised when an operator cancels an in-progress download."""


class AcquisitionPolicyError(AcquisitionError):
    """Carry bounded redirect-refusal metadata into the durable manager audit."""

    def __init__(self, message: str, *, rejected_host: str | None, reason: str) -> None:
        super().__init__(message)
        self.rejected_host = rejected_host
        self.reason = reason


class _TransientAcquisitionError(AcquisitionError):
    """Raised when a transfer may be retried without changing object identity."""


@dataclass(frozen=True)
class _ZimcheckValidation:
    """Validated full zimcheck report and bounded content-quality warning summary."""

    version: str
    report_json: str
    report_sha256: str
    checks: tuple[str, ...]
    all_checks_status: bool
    internal_link_entries: int
    internal_links: int
    internal_link_articles: int
    redundant_entries: int


@dataclass(frozen=True)
class AcquisitionResult:
    """Describe a successfully verified and promoted archive."""

    collection_id: str
    version: str
    archive_path: Path
    manifest_path: Path
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class _TransferMetadata:
    """Persist the remote identity needed to decide whether a partial file is resumable."""

    source_url: str
    requested_url: str
    effective_url: str
    expected_size: int
    etag: str | None
    last_modified: str | None

    @property
    def validator(self) -> str | None:
        """Return the strongest available HTTP validator for an If-Range request."""
        if self.etag and not self.etag.startswith("W/"):
            return self.etag
        return self.last_modified


@dataclass
class _ArchiveProgress:
    """Atomically publish bounded acquisition progress for the local web UI."""

    path: Path
    collection_id: str
    version: str
    expected_size: int
    last_write: float = 0.0
    disabled: bool = False

    def update(
        self,
        state: str,
        downloaded_bytes: int,
        *,
        force: bool = False,
        detail: str | None = None,
    ) -> None:
        """Write the exact non-sensitive public status projection."""
        if self.disabled:
            return
        now = time.monotonic()
        if not force and now - self.last_write < _PROGRESS_WRITE_INTERVAL_SECONDS:
            return
        if state not in _PUBLIC_PROGRESS_STATES:
            raise AcquisitionError(f"invalid public acquisition state: {state}")
        bounded_bytes = max(0, min(downloaded_bytes, self.expected_size))
        payload = {
            "schema": 1,
            "state": state,
            "progress_percent": min(100, bounded_bytes * 100 // self.expected_size),
        }

        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_name(f".{self.path.name}.tmp")
            with temporary.open("w", encoding="utf-8") as stream:
                json.dump(payload, stream, sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            _fsync_directory(self.path.parent)
        except OSError as error:
            self.disabled = True
            LOGGER.warning(
                "Disabling acquisition status updates after write failure at %s: %s",
                self.path,
                error,
            )
            return
        self.last_write = now


def acquire_collection(
    registry_path: Path,
    collection_id: str,
    *,
    archive_root: Path,
    staging_root: Path,
    budget_bytes: int = DEFAULT_BUDGET_BYTES,
    zimcheck_executable: str = "zimcheck",
    required_zimcheck_version: str = DEFAULT_ZIMCHECK_VERSION,
    timeout: float = 30.0,
    zimcheck_timeout: float = DEFAULT_ZIMCHECK_TIMEOUT_SECONDS,
    status_path: Path | None = None,
    cancel_requested: Callable[[], bool] | None = None,
    target_version: str | None = None,
    target_size_bytes: int | None = None,
    before_commit: Callable[[], None] | None = None,
) -> AcquisitionResult:
    """Acquire, verify, validate, and atomically promote one registry collection."""
    registry = load_and_validate_registry(registry_path)
    collection = _find_collection(registry["collections"], collection_id)
    if collection.get("install_status", "cleared") != "cleared":
        raise AcquisitionError(
            collection.get("review_note", "collection install review is pending")
        )
    if not collection["enabled"]:
        raise AcquisitionError(f"collection {collection_id!r} is disabled in the registry")
    if (target_version is None) != (target_size_bytes is None):
        raise AcquisitionError("update target version and size must be provided together")
    if target_version is not None and target_size_bytes is not None:
        try:
            if structured_version(target_version) <= structured_version(collection["version"]):
                raise AcquisitionError(
                    "update target must be newer than the bundled registry version"
                )
        except RegistryError as error:
            raise AcquisitionError(f"invalid discovered update target: {error}") from error
        collection["version"] = target_version
        collection["size_bytes"] = target_size_bytes
        try:
            validate_registry(registry)
        except RegistryError as error:
            raise AcquisitionError(f"invalid discovered update target: {error}") from error

    version = collection["version"]
    expected_size = collection["size_bytes"]
    artifact_identity = collection.get("identity", collection_id)
    filename = f"{artifact_identity}_{version}.zim"
    part_path = staging_root / f"{filename}.part"
    progress = (
        _ArchiveProgress(status_path, collection_id, version, expected_size)
        if status_path is not None
        else None
    )
    if progress:
        staged_bytes = part_path.stat().st_size if part_path.is_file() else 0
        progress.update("preparing", staged_bytes, force=True)

    archive_root.mkdir(parents=True, exist_ok=True)
    _set_serving_directory_mode(archive_root)
    staging_root.mkdir(parents=True, exist_ok=True)
    _require_same_filesystem(archive_root, staging_root)

    _require_disjoint_storage_roots(archive_root, staging_root)
    try:
        with _acquisition_lock(archive_root):
            return _acquire_collection_locked(
                collection=collection,
                collection_id=collection_id,
                archive_root=archive_root,
                staging_root=staging_root,
                budget_bytes=budget_bytes,
                zimcheck_executable=zimcheck_executable,
                required_zimcheck_version=required_zimcheck_version,
                timeout=timeout,
                zimcheck_timeout=zimcheck_timeout,
                progress=progress,
                cancel_requested=cancel_requested,
                before_commit=before_commit,
            )
    except Exception as error:
        if progress:
            staged_bytes = part_path.stat().st_size if part_path.is_file() else 0
            progress.update("failed", staged_bytes, force=True, detail=str(error))
        raise


def _acquire_collection_locked(
    *,
    collection: dict[str, Any],
    collection_id: str,
    archive_root: Path,
    staging_root: Path,
    budget_bytes: int,
    zimcheck_executable: str,
    required_zimcheck_version: str,
    timeout: float,
    zimcheck_timeout: float,
    progress: _ArchiveProgress | None,
    cancel_requested: Callable[[], bool] | None,
    before_commit: Callable[[], None] | None,
) -> AcquisitionResult:
    """Run one acquisition while the archive-wide mutation lock is held."""
    version = collection["version"]
    expected_size = collection["size_bytes"]
    artifact_identity = collection.get("identity", collection_id)
    filename = f"{artifact_identity}_{version}.zim"
    source_url = collection["source"]["url_pattern"].format(version=version)
    checksum_url = collection["source"]["checksum_url_pattern"].format(version=version)

    part_path = staging_root / f"{filename}.part"
    _recover_incomplete_promotion(
        archive_root=archive_root,
        part_path=part_path,
        collection_id=collection_id,
        version=version,
        filename=filename,
        source_url=source_url,
        expected_size=expected_size,
    )
    final_directory = archive_root / collection_id / version
    if final_directory.exists():
        raise AcquisitionError(f"refusing to replace existing promoted version: {final_directory}")

    staged_bytes = part_path.stat().st_size if part_path.is_file() else 0
    metadata_path = _transfer_metadata_path(part_path)
    metadata_bytes = metadata_path.stat().st_size if metadata_path.is_file() else 0
    try:
        enforce_storage_budget(
            archive_root,
            staging_root,
            incoming_bytes=expected_size,
            already_staged_bytes=min(staged_bytes, expected_size),
            overhead_bytes=max(0, _TRANSFER_METADATA_RESERVE_BYTES - metadata_bytes),
            budget_bytes=budget_bytes,
        )
    except StorageBudgetError as error:
        raise AcquisitionError(str(error)) from error

    checksum_provenance: dict[str, str] = {}
    expected_digest = fetch_expected_checksum(
        checksum_url,
        expected_filename=filename,
        timeout=timeout,
        provenance=checksum_provenance,
    )
    reused_partial = part_path.is_file() and part_path.stat().st_size > 0
    if progress:
        staged_bytes = part_path.stat().st_size if part_path.is_file() else 0
        progress.update("downloading", staged_bytes, force=True)

    def report_progress(downloaded: int, _expected: int) -> None:
        if cancel_requested is not None and cancel_requested():
            raise AcquisitionCancelled("archive download cancelled by operator")
        if progress:
            progress.update("downloading", downloaded)

    effective_source_url = download_with_resume(
        source_url,
        part_path,
        expected_size=expected_size,
        timeout=timeout,
        transfer_attempts=_ACQUISITION_TRANSFER_ATTEMPTS,
        progress=report_progress,
    )
    if cancel_requested is not None and cancel_requested():
        raise AcquisitionCancelled("archive download cancelled by operator")

    if progress:
        progress.update("verifying", expected_size, force=True)
    actual_digest = sha256_file(part_path)
    if actual_digest != expected_digest and reused_partial:
        _discard_partial(part_path, metadata_path)
        effective_source_url = download_with_resume(
            source_url,
            part_path,
            expected_size=expected_size,
            timeout=timeout,
            transfer_attempts=_ACQUISITION_TRANSFER_ATTEMPTS,
            progress=report_progress,
        )
        actual_digest = sha256_file(part_path)
    if actual_digest != expected_digest:
        raise AcquisitionError(
            f"SHA-256 mismatch for {filename}: expected {expected_digest}, got {actual_digest}"
        )

    if progress:
        progress.update("validating", expected_size, force=True)
    zimcheck = validate_with_zimcheck(
        part_path,
        executable=zimcheck_executable,
        required_version=required_zimcheck_version,
        timeout=zimcheck_timeout,
    )

    try:
        enforce_storage_budget(
            archive_root,
            staging_root,
            incoming_bytes=expected_size,
            already_staged_bytes=expected_size,
            # Promotion copies into a new private inode so the verified staging inode can never
            # be swapped into the published snapshot. Reserve that full copy plus evidence.
            overhead_bytes=expected_size + len(zimcheck.report_json.encode("utf-8")),
            budget_bytes=budget_bytes,
        )
    except StorageBudgetError as error:
        raise AcquisitionError(
            f"storage budget recheck failed before promotion: {error}"
        ) from error

    acquired_at = datetime.now(UTC).isoformat()
    manifest = {
        "schema_version": 1,
        "collection_id": collection_id,
        "collection_identity": artifact_identity,
        "version": version,
        "filename": filename,
        "source_url": source_url,
        "checksum_url": checksum_url,
        "sha256": actual_digest,
        "size_bytes": expected_size,
        "artifact_binding": {
            "filename": filename,
            "version": version,
            "content_length": expected_size,
            "sha256": actual_digest,
            "source_url": source_url,
            "checksum_url": checksum_url,
            "requested_source_url": source_url,
            "effective_source_url": effective_source_url,
            "requested_checksum_url": checksum_provenance["requested_url"],
            "effective_checksum_url": checksum_provenance["effective_url"],
        },
        "source_metadata": collection["source"],
        "license": collection.get("license"),
        "attribution": collection.get("attribution", ""),
        "disclaimers": collection.get("disclaimers", []),
        "zimcheck_version": zimcheck.version,
        "zimcheck": {
            "policy": _ZIMCHECK_POLICY,
            "hard_gate_passed": True,
            "all_checks_status": zimcheck.all_checks_status,
            "checks": list(zimcheck.checks),
            "content_warnings": {
                "url_internal_entries": zimcheck.internal_link_entries,
                "url_internal_links": zimcheck.internal_links,
                "url_internal_articles": zimcheck.internal_link_articles,
                "redundant_entries": zimcheck.redundant_entries,
            },
            "report_filename": "zimcheck-report.json",
            "report_sha256": zimcheck.report_sha256,
        },
        "acquired_at": acquired_at,
        "integrity_note": (
            "The publisher-provided checksum detects corruption but is not a cryptographic "
            "signature and does not independently prove publisher authenticity."
        ),
    }
    if progress:
        progress.update("promoting", expected_size, force=True)
    archive_path, manifest_path = promote_archive(
        part_path,
        archive_root=archive_root,
        collection_id=collection_id,
        version=version,
        filename=filename,
        manifest=manifest,
        validation_report=zimcheck.report_json,
        expected_size=expected_size,
        expected_digest=actual_digest,
        before_commit=before_commit,
    )
    metadata_path.unlink(missing_ok=True)
    if progress:
        progress.update("ready", expected_size, force=True)
    return AcquisitionResult(
        collection_id=collection_id,
        version=version,
        archive_path=archive_path,
        manifest_path=manifest_path,
        sha256=actual_digest,
        size_bytes=expected_size,
    )


def fetch_expected_checksum(
    checksum_url: str,
    *,
    expected_filename: str,
    timeout: float = 30.0,
    provenance: dict[str, str] | None = None,
) -> str:
    """Fetch and parse a bounded sibling checksum file for *expected_filename*."""
    request = Request(checksum_url, headers={"User-Agent": "TangleArk/0.1"})
    try:
        with _open_archive_request(request, source_url=checksum_url, timeout=timeout) as response:
            _reject_https_downgrade(checksum_url, response.geturl())
            effective_url = response.geturl()
            content_length = response.headers.get("Content-Length")
            if content_length and int(content_length) > _MAX_CHECKSUM_BYTES:
                raise AcquisitionError("checksum response is unexpectedly large")
            payload = response.read(_MAX_CHECKSUM_BYTES + 1)
    except (HTTPError, URLError, IncompleteRead, OSError, ValueError) as error:
        if isinstance(error, AcquisitionError):
            raise
        raise AcquisitionError(f"cannot fetch checksum {checksum_url}: {error}") from error

    if len(payload) > _MAX_CHECKSUM_BYTES:
        raise AcquisitionError("checksum response is unexpectedly large")
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as error:
        raise AcquisitionError("checksum response is not valid UTF-8") from error
    if provenance is not None:
        provenance.update(requested_url=checksum_url, effective_url=effective_url)
    return parse_checksum(text, expected_filename=expected_filename)


def parse_checksum(text: str, *, expected_filename: str) -> str:
    """Return the sole SHA-256 bound to *expected_filename* in checksum text."""
    matches: list[str] = []
    unexpected: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        match = _SHA256_LINE.fullmatch(line.strip())
        if not match:
            raise AcquisitionError("checksum file contains a malformed non-empty line")
        digest, filename = match.groups()
        if filename == expected_filename:
            matches.append(digest.lower())
        else:
            unexpected.append(filename)

    if len(matches) != 1:
        raise AcquisitionError(
            f"checksum file must contain exactly one entry for {expected_filename!r}"
        )
    if unexpected:
        raise AcquisitionError(
            "checksum file contains entries for unexpected filename(s): "
            + ", ".join(sorted(unexpected))
        )
    return matches[0]


def download_with_resume(
    source_url: str,
    destination: Path,
    *,
    expected_size: int,
    timeout: float = 30.0,
    transfer_attempts: int = _DEFAULT_TRANSFER_ATTEMPTS,
    retry_base_delay: float = _DEFAULT_RETRY_BASE_DELAY_SECONDS,
    progress: Callable[[int, int], None] | None = None,
) -> str:
    """Download to *destination*, retrying only validator-bound compatible ranges."""
    if expected_size <= 0:
        raise AcquisitionError("expected download size must be positive")
    if transfer_attempts <= 0:
        raise AcquisitionError("transfer attempts must be positive")
    if retry_base_delay < 0:
        raise AcquisitionError("retry base delay must not be negative")

    for attempt in range(transfer_attempts):
        try:
            return _download_with_resume_once(
                source_url,
                destination,
                expected_size=expected_size,
                timeout=timeout,
                progress=progress,
            )
        except _TransientAcquisitionError:
            if attempt == transfer_attempts - 1:
                raise
            delay = min(
                _MAX_RETRY_DELAY_SECONDS,
                retry_base_delay * (2**attempt),
            )
            if delay:
                time.sleep(random.uniform(delay / 2, delay))


def _download_with_resume_once(
    source_url: str,
    destination: Path,
    *,
    expected_size: int,
    timeout: float,
    progress: Callable[[int, int], None] | None,
) -> str:
    """Run one transfer attempt while preserving validated partial progress."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    metadata_path = _transfer_metadata_path(destination)
    metadata = _load_transfer_metadata(metadata_path)

    if destination.exists():
        current_size = destination.stat().st_size
        if (
            metadata is None
            or metadata.source_url != source_url
            or metadata.requested_url != source_url
            or metadata.expected_size != expected_size
            or current_size > expected_size
        ):
            _discard_partial(destination, metadata_path)
        elif current_size == expected_size:
            # No request will run the redirect policy before this URL enters the manifest.
            if urlsplit(source_url).scheme == "https":
                try:
                    if not isinstance(metadata.effective_url, str):
                        raise NetworkPolicyError("network destination URL is invalid")
                    validate_reviewed_url(metadata.effective_url, KIWIX_ARCHIVE_ORIGINS)
                except NetworkPolicyError as error:
                    # Leave the bytes intact until an explicit retry starts a clean transfer.
                    try:
                        metadata_path.unlink(missing_ok=True)
                    except OSError:
                        LOGGER.warning("Could not remove rejected transfer metadata", exc_info=True)
                    raise AcquisitionPolicyError(
                        str(error), rejected_host=error.rejected_host, reason=error.reason
                    ) from error
            return metadata.effective_url
        elif current_size > 0 and metadata.validator:
            resumed_url = _resume_from_effective_or_source(
                destination,
                metadata,
                timeout=timeout,
                progress=progress,
            )
            if resumed_url is not None:
                return resumed_url
            _discard_partial(destination, metadata_path)
        elif current_size > 0:
            _discard_partial(destination, metadata_path)

    return _download_fresh(
        source_url,
        destination,
        metadata_path=metadata_path,
        expected_size=expected_size,
        timeout=timeout,
        progress=progress,
    )


def sha256_file(path: Path) -> str:
    """Return the lowercase SHA-256 digest of *path*."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(_BUFFER_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_with_zimcheck(
    path: Path,
    *,
    executable: str = "zimcheck",
    required_version: str = DEFAULT_ZIMCHECK_VERSION,
    timeout: float = DEFAULT_ZIMCHECK_TIMEOUT_SECONDS,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> _ZimcheckValidation:
    """Run every pinned zimcheck test and enforce the bounded official-ZIM policy."""
    if timeout <= 0:
        raise AcquisitionError("zimcheck timeout must be positive")
    child_env = _minimal_child_environment()
    try:
        version_result = runner(
            [executable, "--version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            env=child_env,
        )
    except subprocess.TimeoutExpired as error:
        raise AcquisitionError(f"zimcheck version check timed out after {timeout:g}s") from error
    except OSError as error:
        raise AcquisitionError(f"cannot execute zimcheck: {error}") from error

    version_output = f"{version_result.stdout}\n{version_result.stderr}"
    version_pattern = re.compile(rf"(?<!\S)zim-tools\s+{re.escape(required_version)}(?=\s|$)")
    if version_result.returncode != 0 or not version_pattern.search(version_output):
        raise AcquisitionError(
            f"zimcheck must report zim-tools {required_version}; got {version_output.strip()!r}"
        )

    try:
        check_result = runner(
            [executable, "-A", "-J", "-W", str(_ZIMCHECK_THREADS), str(path)],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            env=child_env,
        )
    except subprocess.TimeoutExpired as error:
        raise AcquisitionError(f"zimcheck timed out after {timeout:g}s for {path.name}") from error
    except OSError as error:
        raise AcquisitionError(f"cannot execute zimcheck: {error}") from error

    if check_result.stderr.strip():
        raise AcquisitionError(
            f"zimcheck emitted unexpected stderr for {path.name}: {check_result.stderr.strip()}"
        )
    return _validate_zimcheck_report(
        check_result.stdout,
        returncode=check_result.returncode,
        required_version=required_version,
        filename=path.name,
    )


def _validate_zimcheck_report(
    output: str,
    *,
    returncode: int,
    required_version: str,
    filename: str,
) -> _ZimcheckValidation:
    """Validate an uncapped all-check JSON report and classify bounded content warnings."""
    try:
        report = json.loads(output)
    except (json.JSONDecodeError, TypeError) as error:
        raise AcquisitionError("zimcheck did not emit a valid JSON report") from error
    if not isinstance(report, dict):
        raise AcquisitionError("zimcheck JSON report must be an object")
    if report.get("zimcheck_version") != required_version:
        raise AcquisitionError(
            "zimcheck JSON version does not match the pinned executable: "
            f"{report.get('zimcheck_version')!r}"
        )

    checks = report.get("checks")
    if (
        not isinstance(checks, list)
        or not all(isinstance(check, str) for check in checks)
        or len(checks) != len(set(checks))
        or set(checks) != _ZIMCHECK_CHECKS
    ):
        raise AcquisitionError("zimcheck JSON does not prove the exact all-check test set ran")
    logs = report.get("logs")
    if not isinstance(logs, list):
        raise AcquisitionError("zimcheck JSON logs must be an array")
    if not isinstance(report.get("status"), bool):
        raise AcquisitionError("zimcheck JSON status must be boolean")

    internal_entries = 0
    internal_links = 0
    internal_articles: set[str] = set()
    redundant_entries = 0
    hard_failures: dict[str, int] = {}
    for entry in logs:
        if not isinstance(entry, dict):
            raise AcquisitionError("zimcheck JSON contains a malformed log entry")
        check = entry.get("check")
        level = entry.get("level")
        if check not in _ZIMCHECK_CHECKS or level not in {"ERROR", "WARNING"}:
            raise AcquisitionError("zimcheck JSON contains an unknown check or severity")
        if check == "url_internal" and level == "ERROR":
            links = entry.get("links")
            path = entry.get("path")
            if not isinstance(links, list) or not all(isinstance(link, str) for link in links):
                raise AcquisitionError("zimcheck url_internal entry has malformed links")
            if not isinstance(path, str) or not path:
                raise AcquisitionError("zimcheck url_internal entry has a malformed article path")
            internal_entries += 1
            internal_links += len(links)
            internal_articles.add(path)
        elif check == "redundant" and level == "WARNING":
            redundant_entries += 1
        else:
            key = f"{check}:{level}"
            hard_failures[key] = hard_failures.get(key, 0) + 1

    if hard_failures:
        summary = ", ".join(f"{key}={value}" for key, value in sorted(hard_failures.items()))
        raise AcquisitionError(f"zimcheck hard-gate failure(s) for {filename}: {summary}")
    if internal_links > _MAX_INTERNAL_LINK_WARNINGS:
        raise AcquisitionError(
            f"zimcheck internal-link warning bound exceeded: {internal_links} > "
            f"{_MAX_INTERNAL_LINK_WARNINGS}"
        )
    if len(internal_articles) > _MAX_INTERNAL_LINK_ARTICLES:
        raise AcquisitionError(
            f"zimcheck affected-article warning bound exceeded: {len(internal_articles)} > "
            f"{_MAX_INTERNAL_LINK_ARTICLES}"
        )
    if redundant_entries > _MAX_REDUNDANT_WARNINGS:
        raise AcquisitionError(
            f"zimcheck redundant-entry warning bound exceeded: {redundant_entries} > "
            f"{_MAX_REDUNDANT_WARNINGS}"
        )

    expected_status = internal_entries == 0
    if report["status"] is not expected_status:
        raise AcquisitionError("zimcheck JSON status is inconsistent with its classified errors")
    expected_returncode = 0 if expected_status else 1
    if returncode != expected_returncode:
        raise AcquisitionError(
            f"zimcheck exit {returncode} is inconsistent with JSON status {report['status']}"
        )

    normalized_report = json.dumps(report, indent=2, sort_keys=True) + "\n"
    return _ZimcheckValidation(
        version=required_version,
        report_json=normalized_report,
        report_sha256=hashlib.sha256(normalized_report.encode("utf-8")).hexdigest(),
        checks=tuple(checks),
        all_checks_status=report["status"],
        internal_link_entries=internal_entries,
        internal_links=internal_links,
        internal_link_articles=len(internal_articles),
        redundant_entries=redundant_entries,
    )


def promote_archive(
    part_path: Path,
    *,
    archive_root: Path,
    collection_id: str,
    version: str,
    filename: str,
    manifest: Mapping[str, Any],
    validation_report: str | None = None,
    expected_size: int | None = None,
    expected_digest: str | None = None,
    before_commit: Callable[[], None] | None = None,
) -> tuple[Path, Path]:
    """Copy verified bytes into a new immutable inode and atomically publish it."""
    collection_root = archive_root / collection_id
    collection_root.mkdir(parents=True, exist_ok=True)
    _set_serving_directory_mode(collection_root)
    final_directory = collection_root / version
    if final_directory.exists():
        raise AcquisitionError(f"refusing to replace existing promoted version: {final_directory}")
    _require_same_filesystem(part_path.parent, collection_root)

    temporary_directory = Path(tempfile.mkdtemp(prefix=f".{version}.promote-", dir=collection_root))
    temporary_archive = temporary_directory / filename
    temporary_manifest = temporary_directory / "manifest.json"
    temporary_validation_report = temporary_directory / "zimcheck-report.json"
    size = expected_size if expected_size is not None else part_path.stat().st_size
    digest = expected_digest if expected_digest is not None else sha256_file(part_path)
    try:
        _copy_verified_archive(part_path, temporary_archive, size, digest)
        with temporary_manifest.open("w", encoding="utf-8") as stream:
            json.dump(dict(manifest), stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary_manifest, 0o444)
        if validation_report is not None:
            with temporary_validation_report.open("w", encoding="utf-8") as stream:
                stream.write(validation_report)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary_validation_report, 0o444)
        # mkdtemp keeps the incomplete snapshot private. Only completed immutable evidence
        # is made traversable/readable by the separate Kiwix serving container.
        _set_serving_directory_mode(temporary_directory)
        _fsync_directory(temporary_directory)
        if before_commit is not None:
            before_commit()
        os.replace(temporary_directory, final_directory)
        _fsync_directory(collection_root)
        try:
            part_path.unlink()
            _fsync_directory(part_path.parent)
        except OSError as error:
            LOGGER.warning("promoted archive but could not remove verified staging copy: %s", error)
    except Exception:
        shutil.rmtree(temporary_directory, ignore_errors=True)
        raise

    return final_directory / filename, final_directory / "manifest.json"


def _copy_verified_archive(
    source: Path, destination: Path, expected_size: int, expected_digest: str
) -> None:
    """Copy one stable no-follow source into the exact read-only inode later published."""
    source_descriptor = -1
    destination_descriptor = -1
    try:
        source_descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        destination_descriptor = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        before = os.fstat(source_descriptor)
        digest = hashlib.sha256()
        with (
            os.fdopen(source_descriptor, "rb") as source_stream,
            os.fdopen(destination_descriptor, "wb") as destination_stream,
        ):
            source_descriptor = -1
            destination_descriptor = -1
            copied = 0
            for chunk in iter(lambda: source_stream.read(_BUFFER_SIZE), b""):
                digest.update(chunk)
                destination_stream.write(chunk)
                copied += len(chunk)
            destination_stream.flush()
            after = os.fstat(source_stream.fileno())
            published = os.fstat(destination_stream.fileno())
            if _file_identity(before) != _file_identity(after):
                raise AcquisitionError("staged archive changed during promotion copy")
            if copied != expected_size or published.st_size != expected_size:
                raise AcquisitionError("staged archive size changed before promotion")
            if digest.hexdigest() != expected_digest:
                raise AcquisitionError("staged archive digest changed before promotion")
            os.fchmod(destination_stream.fileno(), 0o444)
            os.fsync(destination_stream.fileno())
    except OSError as error:
        raise AcquisitionError(f"cannot copy verified archive for promotion: {error}") from error
    finally:
        if source_descriptor >= 0:
            os.close(source_descriptor)
        if destination_descriptor >= 0:
            os.close(destination_descriptor)


def _file_identity(value: os.stat_result) -> tuple[int, int, int, int, int]:
    """Return mutation-sensitive identity for a validated file descriptor."""
    return (
        value.st_dev,
        value.st_ino,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _set_serving_directory_mode(path: Path) -> None:
    """Make one real directory traversable/readable without following a replaced path."""
    descriptor = -1
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        os.fchmod(descriptor, _SERVING_DIRECTORY_MODE)
    except OSError as error:
        raise AcquisitionError(f"cannot publish serving directory {path}: {error}") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def _minimal_child_environment() -> dict[str, str]:
    """Return a small environment that cannot forward manager or unrelated credentials."""
    return {key: os.environ[key] for key in _CHILD_ENV_KEYS if key in os.environ}


def _find_collection(collections: Sequence[dict[str, Any]], collection_id: str) -> dict[str, Any]:
    """Return one validated registry collection by identifier."""
    matches = [collection for collection in collections if collection["id"] == collection_id]
    if not matches:
        raise AcquisitionError(f"collection {collection_id!r} is not in the registry")
    return matches[0]


def _download_fresh(
    source_url: str,
    destination: Path,
    *,
    metadata_path: Path,
    expected_size: int,
    timeout: float,
    progress: Callable[[int, int], None] | None,
) -> str:
    """Start a fresh full-object transfer after validating response size."""
    request = Request(source_url, headers={"User-Agent": "TangleArk/0.1"})
    try:
        with _open_archive_request(request, source_url=source_url, timeout=timeout) as response:
            _reject_https_downgrade(source_url, response.geturl())
            status = getattr(response, "status", response.getcode())
            if status != 200:
                raise AcquisitionError(f"fresh download returned HTTP {status}, expected 200")
            content_length = _required_content_length(response.headers)
            if content_length != expected_size:
                raise AcquisitionError(
                    f"remote size changed: registry={expected_size}, response={content_length}"
                )
            metadata = _metadata_from_headers(
                source_url,
                response.geturl(),
                expected_size,
                response.headers,
            )
            _write_transfer_metadata(metadata_path, metadata)
            _stream_response(
                response,
                destination,
                mode="wb",
                expected_size=expected_size,
                progress=progress,
            )
            return response.geturl()
    except HTTPError as error:
        if error.code in {408, 429} or 500 <= error.code < 600:
            raise _TransientAcquisitionError(
                f"cannot download {source_url}: HTTP {error.code}"
            ) from error
        raise AcquisitionError(f"cannot download {source_url}: HTTP {error.code}") from error
    except (URLError, OSError) as error:
        raise _TransientAcquisitionError(f"cannot download {source_url}: {error}") from error
    except ValueError as error:
        raise AcquisitionError(f"cannot download {source_url}: {error}") from error


def _try_resume(
    request_url: str,
    source_url: str,
    destination: Path,
    metadata: _TransferMetadata,
    *,
    offset: int,
    timeout: float,
    progress: Callable[[int, int], None] | None,
) -> str | None:
    """Append a compatible range and return its effective URL, or none to restart."""
    headers = {
        "User-Agent": "TangleArk/0.1",
        "Range": f"bytes={offset}-",
        "If-Range": metadata.validator or "",
    }
    request = Request(request_url, headers=headers)
    try:
        with _open_archive_request(request, source_url=source_url, timeout=timeout) as response:
            _reject_https_downgrade(source_url, response.geturl())
            status = getattr(response, "status", response.getcode())
            if status != 206 or not _resume_response_matches(
                response.headers,
                metadata,
                offset=offset,
            ):
                return None
            _stream_response(
                response,
                destination,
                mode="ab",
                expected_size=metadata.expected_size,
                progress=progress,
            )
            return response.geturl()
    except HTTPError as error:
        if error.code in {200, 412, 416}:
            return None
        if error.code in {408, 429} or 500 <= error.code < 600:
            raise _TransientAcquisitionError(
                f"range request failed with HTTP {error.code}"
            ) from error
        raise AcquisitionError(f"range request failed with HTTP {error.code}") from error
    except (URLError, OSError) as error:
        raise _TransientAcquisitionError(f"cannot resume {request_url}: {error}") from error
    except ValueError as error:
        raise AcquisitionError(f"cannot resume {request_url}: {error}") from error


def _resume_from_effective_or_source(
    destination: Path,
    metadata: _TransferMetadata,
    *,
    timeout: float,
    progress: Callable[[int, int], None] | None,
) -> str | None:
    """Resume from the recorded mirror, falling back to the registry URL if unreachable."""
    request_urls = [metadata.effective_url]
    if metadata.source_url != metadata.effective_url:
        request_urls.append(metadata.source_url)

    for index, request_url in enumerate(request_urls):
        attempt_offset = destination.stat().st_size
        try:
            return _try_resume(
                request_url,
                metadata.source_url,
                destination,
                metadata,
                offset=attempt_offset,
                timeout=timeout,
                progress=progress,
            )
        except _TransientAcquisitionError:
            if index == len(request_urls) - 1:
                raise
    return None


def _resume_response_matches(
    headers: Mapping[str, str],
    metadata: _TransferMetadata,
    *,
    offset: int,
) -> bool:
    """Return whether ranged response headers identify the same expected object."""
    content_range = headers.get("Content-Range", "")
    match = _CONTENT_RANGE.fullmatch(content_range)
    if not match:
        return False
    start, end, total = (int(value) for value in match.groups())
    if start != offset or end < start or total != metadata.expected_size:
        return False
    if int(headers.get("Content-Length", "-1")) != end - start + 1:
        return False

    response_etag = headers.get("ETag")
    response_last_modified = headers.get("Last-Modified")
    if metadata.etag and not metadata.etag.startswith("W/"):
        return response_etag == metadata.etag
    return bool(metadata.last_modified and response_last_modified == metadata.last_modified)


def _stream_response(
    response: Any,
    destination: Path,
    *,
    mode: str,
    expected_size: int,
    progress: Callable[[int, int], None] | None,
) -> None:
    """Stream a response to disk, fsync it, and require the exact final size."""
    try:
        with destination.open(mode) as stream:
            while True:
                chunk = response.read(_BUFFER_SIZE)
                if not chunk:
                    break
                stream.write(chunk)
                if progress:
                    progress(stream.tell(), expected_size)
            stream.flush()
            os.fsync(stream.fileno())
    except IncompleteRead as error:
        if error.partial:
            with destination.open("ab") as stream:
                stream.write(error.partial)
                stream.flush()
                os.fsync(stream.fileno())
            if progress:
                progress(destination.stat().st_size, expected_size)
        raise _TransientAcquisitionError(
            f"download ended at {destination.stat().st_size} bytes; expected {expected_size} bytes"
        ) from error
    actual_size = destination.stat().st_size
    if actual_size != expected_size:
        raise _TransientAcquisitionError(
            f"download ended at {actual_size} bytes; expected {expected_size} bytes"
        )


def _metadata_from_headers(
    source_url: str,
    effective_url: str,
    expected_size: int,
    headers: Mapping[str, str],
) -> _TransferMetadata:
    """Build bounded resume metadata from a full response."""
    return _TransferMetadata(
        source_url=source_url,
        requested_url=source_url,
        effective_url=effective_url,
        expected_size=expected_size,
        etag=headers.get("ETag"),
        last_modified=headers.get("Last-Modified"),
    )


def _required_content_length(headers: Mapping[str, str]) -> int:
    """Return a valid positive Content-Length or fail before body transfer."""
    value = headers.get("Content-Length")
    if value is None:
        raise AcquisitionError("archive response must include Content-Length")
    try:
        length = int(value)
    except ValueError as error:
        raise AcquisitionError("archive response has an invalid Content-Length") from error
    if length <= 0:
        raise AcquisitionError("archive response Content-Length must be positive")
    return length


def _transfer_metadata_path(destination: Path) -> Path:
    """Return the sidecar path for a partial transfer."""
    return destination.with_name(f"{destination.name}.json")


def _load_transfer_metadata(path: Path) -> _TransferMetadata | None:
    """Load resume metadata, returning none for missing or malformed state."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "requested_url" not in data and "source_url" in data:
            data["requested_url"] = data["source_url"]
        return _TransferMetadata(**data)
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        return None


def _write_transfer_metadata(path: Path, metadata: _TransferMetadata) -> None:
    """Persist resume metadata before streaming archive bytes."""
    temporary = path.with_name(f".{path.name}.tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(asdict(metadata), stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    _fsync_directory(path.parent)


def _discard_partial(destination: Path, metadata_path: Path) -> None:
    """Remove incompatible partial state before a clean restart."""
    destination.unlink(missing_ok=True)
    metadata_path.unlink(missing_ok=True)


@contextmanager
def _acquisition_lock(archive_root: Path) -> Iterator[None]:
    """Prevent concurrent acquisitions from racing budget, hash, or promotion gates."""
    lock_path = archive_root / ".tangleark-acquire.lock"
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise AcquisitionError(
                f"another archive acquisition holds the lock: {lock_path}"
            ) from error
        yield
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def _recover_incomplete_promotion(
    *,
    archive_root: Path,
    part_path: Path,
    collection_id: str,
    version: str,
    filename: str,
    source_url: str,
    expected_size: int,
) -> None:
    """Restore a crash-stranded promotion archive to staging for full revalidation."""
    collection_root = archive_root / collection_id
    collection_root.mkdir(parents=True, exist_ok=True)
    candidates = sorted(collection_root.glob(f".{version}.promote-*"))
    if not candidates:
        return
    if len(candidates) != 1:
        raise AcquisitionError(
            f"multiple incomplete promotions require manual inspection: {collection_root}"
        )

    candidate = candidates[0]
    if candidate.is_symlink() or not candidate.is_dir():
        raise AcquisitionError(f"invalid incomplete promotion path: {candidate}")
    children = {child.name for child in candidate.iterdir()}
    allowed = {filename, "manifest.json", "zimcheck-report.json"}
    if not children.issubset(allowed):
        raise AcquisitionError(f"incomplete promotion contains unexpected files: {candidate}")
    if not children:
        candidate.rmdir()
        _fsync_directory(collection_root)
        return

    stranded_archive = candidate / filename
    if not stranded_archive.is_file() or stranded_archive.is_symlink():
        raise AcquisitionError(f"incomplete promotion has no recoverable archive: {candidate}")
    if part_path.exists():
        # Copy-based promotion deliberately retains staging until the private inode is complete.
        # A crash before publication therefore leaves the authoritative staged file intact.
        shutil.rmtree(candidate)
        _fsync_directory(collection_root)
        return

    os.replace(stranded_archive, part_path)
    _write_transfer_metadata(
        _transfer_metadata_path(part_path),
        _TransferMetadata(
            source_url=source_url,
            requested_url=source_url,
            effective_url=source_url,
            expected_size=expected_size,
            etag=None,
            last_modified=None,
        ),
    )
    (candidate / "manifest.json").unlink(missing_ok=True)
    (candidate / "zimcheck-report.json").unlink(missing_ok=True)
    candidate.rmdir()
    _fsync_directory(part_path.parent)
    _fsync_directory(collection_root)


def _require_same_filesystem(first: Path, second: Path) -> None:
    """Reject promotion paths that cannot support an atomic rename."""
    if first.stat().st_dev != second.stat().st_dev:
        raise AcquisitionError(
            f"staging and archive paths must share a filesystem: {first} != {second}"
        )


def _require_disjoint_storage_roots(archive_root: Path, staging_root: Path) -> None:
    """Reject overlapping roots whose files would be double-counted by the budget."""
    archive = archive_root.resolve()
    staging = staging_root.resolve()
    if archive == staging or archive in staging.parents or staging in archive.parents:
        raise AcquisitionError(
            f"archive and staging roots must not overlap: {archive_root}, {staging_root}"
        )


def _reject_https_downgrade(source_url: str, effective_url: str) -> None:
    """Reject a redirect that turns an HTTPS registry source into cleartext HTTP."""
    if urlsplit(source_url).scheme == "https" and urlsplit(effective_url).scheme != "https":
        raise AcquisitionError(f"refusing HTTPS downgrade redirect to {effective_url}")


def _open_archive_request(request: Request, *, source_url: str, timeout: float) -> Any:
    """Apply the reviewed Kiwix policy to every HTTPS archive/checksum hop."""
    if urlsplit(source_url).scheme != "https":
        return urlopen(request, timeout=timeout)
    try:
        return open_reviewed_url(request, timeout=timeout, allowed_origins=KIWIX_ARCHIVE_ORIGINS)
    except NetworkPolicyError as error:
        # Derive the mirror path solely from the original registry object. Never use a
        # rejected Location, a saved resume URL, or a checksum as a fallback source.
        archive = re.fullmatch(
            r"https://download[.]kiwix[.]org(/zim/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+[.]zim)",
            source_url,
        )
        if error.reason == "origin_not_reviewed" and request.full_url == source_url and archive:
            mirror = "https://ftp.nluug.nl/pub/kiwix" + archive.group(1)
            LOGGER.info("Kiwix redirect refused, trying the reviewed NLUUG archive mirror")
            # urllib adds the original Host header during the first attempt.
            headers = {
                name: value
                for name, value in request.header_items()
                if name.lower() in {"user-agent", "range", "if-range"}
            }
            retry = Request(mirror, headers=headers)
            try:
                return open_reviewed_url(
                    retry, timeout=timeout, allowed_origins=KIWIX_ARCHIVE_ORIGINS
                )
            except NetworkPolicyError as rejected:
                raise AcquisitionPolicyError(
                    str(rejected), rejected_host=rejected.rejected_host, reason=rejected.reason
                ) from rejected
        raise AcquisitionPolicyError(
            str(error), rejected_host=error.rejected_host, reason=error.reason
        ) from error


def _fsync_directory(path: Path) -> None:
    """Flush directory entries where the platform permits it."""
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
