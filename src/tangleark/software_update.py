"""Fail-closed discovery and authentication for TangleArk software releases."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
from collections.abc import Callable
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

import yaml

_REPOSITORY = "Jason-Vaughan/TangleArk"
_RELEASE_API = f"https://api.github.com/repos/{_REPOSITORY}/releases/latest"
_STABLE_TAG = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
_DEFAULT_SIGNERS = frozenset({"FEA22F2ABAB00E7DB017556F139A02DEA33E9491"})
_MAX_METADATA = 256 * 1024
_MAX_ARCHIVE = 64 * 1024 * 1024


class SoftwareUpdateError(RuntimeError):
    """Raised when software update policy or authentication fails."""


@dataclass(frozen=True)
class ReleaseAsset:
    """One pinned GitHub release asset."""

    asset_id: int
    name: str
    api_url: str
    size: int
    digest: str


@dataclass(frozen=True)
class ReleaseCandidate:
    """Stable release and its exact required assets."""

    release_id: int
    tag: str
    published_at: str
    archive: ReleaseAsset
    checksum: ReleaseAsset
    provenance: ReleaseAsset


@dataclass(frozen=True)
class _OfflineImage:
    """One manifest-bound OCI archive and its exact Compose service identity."""

    path: Path
    service: str
    identity: str
    image_id: str
    sha256: str
    size: int


@dataclass(frozen=True)
class _OfflineBundle:
    """Validated offline payload metadata; validation itself never invokes Docker."""

    root: Path
    wheelhouse: Path
    requirements: Path
    images: tuple[_OfflineImage, ...]
    manifest_bytes: bytes
    manifest_sha256: str


@dataclass
class SoftwareUpdateStatus:
    """Persisted ordinary-language update state."""

    state: str = "idle"
    message: str = "Software updates are ready."
    current_version: str = "Unknown"
    current_sha: str = "Unknown"
    current_release_date: str = "Unknown"
    available_version: str | None = None
    published_at: str | None = None
    checked_at: str | None = None
    error: str | None = None
    rollback: str | None = None
    rollback_available: bool = False
    rollback_version: str | None = None
    last_result: str = "No software update has run yet."


Transport = Callable[[str, int], bytes]


class SoftwareUpdateControl:
    """Manager-side request/status projection with no network or install capability."""

    def __init__(
        self,
        *,
        status_root: Path,
        offline: bool,
        current_version: str,
        current_commit: str = "",
        current_release_date: str = "Unknown",
        trigger: Callable[[], None] | None = None,
    ) -> None:
        self.status_root = status_root.resolve()
        self.preference_path = self.status_root / "software-update-preference.json"
        self.request_path = self.status_root / "software-update-request.json"
        self.status_path = self.status_root / "software-update-status.json"
        self.offline = offline
        self.current_version = current_version
        self.current_commit = current_commit
        self.current_release_date = current_release_date
        self.trigger = trigger or _trigger_helper

    @property
    def automatic(self) -> bool:
        return _read_automatic(self.preference_path)

    def set_automatic(self, enabled: bool) -> None:
        if type(enabled) is not bool:
            raise SoftwareUpdateError("automatic software updates must be On or Off")
        _atomic_write(
            self.preference_path,
            (json.dumps({"automatic": enabled}, sort_keys=True) + "\n").encode(),
            mode=0o600,
        )

    def public_status(self) -> dict[str, Any]:
        status = _read_status(
            self.status_path,
            self.current_version,
            self.current_commit,
            self.current_release_date,
        )
        try:
            rollback = json.loads(
                (self.status_root.parent / "software" / "last-known-good.json").read_text(
                    encoding="utf-8"
                )
            )
            if isinstance(rollback, dict) and isinstance(rollback.get("tag"), str):
                status.rollback_available = True
                status.rollback_version = rollback["tag"]
        except (FileNotFoundError, OSError, json.JSONDecodeError):
            status.rollback_available = False
        return {"automatic": self.automatic, "offline": self.offline, **asdict(status)}

    def request(self, action: str) -> dict[str, Any]:
        if action not in {"check", "install", "rollback"}:
            raise SoftwareUpdateError("software update request is invalid")
        if self.offline and action != "rollback":
            raise SoftwareUpdateError("software update network access is disabled in offline mode")
        with _exclusive_update_lock(self.status_root):
            if (
                self.request_path.exists()
                or self.status_root.joinpath("software-update-processing.json").exists()
            ):
                raise SoftwareUpdateError("another software update request is already pending")
            _atomic_write(
                self.request_path,
                (
                    json.dumps(
                        {"action": action, "explicit": True, "requested_at": _now()},
                        sort_keys=True,
                    )
                    + "\n"
                ).encode(),
                mode=0o600,
            )
        self.trigger()
        return self.public_status()


class SoftwareUpdater:
    """Serialize software checks while enforcing one explicit network boundary."""

    def __init__(
        self,
        *,
        project_root: Path,
        status_root: Path,
        offline: bool,
        current_version: str,
        current_commit: str,
        current_release_date: str = "Unknown",
        trust_key: Path | None = None,
        release_root: Path | None = None,
        transport: Transport | None = None,
        trusted_fingerprints: frozenset[str] = _DEFAULT_SIGNERS,
    ) -> None:
        self.project_root = project_root.resolve()
        self.status_root = status_root.resolve()
        self.preference_path = self.status_root / "software-update-preference.json"
        self.status_path = self.status_root / "software-update-status.json"
        self.release_root = (release_root or self.status_root / "software-releases").resolve()
        self.offline = offline
        self.current_version = current_version
        self.current_commit = current_commit
        self.current_release_date = current_release_date
        self.trust_key = (
            trust_key or project_root / ".github" / "release-signing-key.asc"
        ).resolve()
        self.transport = transport or _download
        self.trusted_fingerprints = trusted_fingerprints
        self.lock = threading.Lock()
        self.status = self._load_status()

    @property
    def automatic(self) -> bool:
        """Return the durable preference; absence deliberately means On."""
        return _read_automatic(self.preference_path)

    def set_automatic(self, enabled: bool) -> None:
        """Atomically save the automatic-check preference."""
        if type(enabled) is not bool:
            raise SoftwareUpdateError("automatic software updates must be On or Off")
        try:
            _atomic_write(
                self.preference_path,
                (json.dumps({"automatic": enabled}, sort_keys=True) + "\n").encode(),
                mode=0o600,
            )
        except OSError as error:
            raise SoftwareUpdateError(str(error)) from error

    def public_status(self) -> dict[str, Any]:
        return {"automatic": self.automatic, "offline": self.offline, **asdict(self.status)}

    def check(self, *, explicit: bool = False, install: bool = False) -> dict[str, Any]:
        """Discover one update; only an explicit check may bypass saved Off."""
        self._allow_network(explicit=explicit)
        if not self.lock.acquire(blocking=False):
            raise SoftwareUpdateError("another software update operation is already running")
        try:
            self._set_status("checking", "Checking for a stable software release…", error=None)
            candidate = self._discover()
            if _version(candidate.tag) <= _version(self.current_version):
                self._set_status(
                    "current",
                    f"{self.current_version} is up to date.",
                    available_version=None,
                    published_at=candidate.published_at,
                    checked_at=_now(),
                    last_result=f"{self.current_version} is up to date.",
                )
                return self.public_status()
            self._set_status(
                "available",
                f"{candidate.tag} is available, published {candidate.published_at}.",
                available_version=candidate.tag,
                published_at=candidate.published_at,
                checked_at=_now(),
                last_result=f"{candidate.tag} is available.",
            )
            if install:
                self._install(candidate)
            return self.public_status()
        except (OSError, ValueError, json.JSONDecodeError, SoftwareUpdateError) as error:
            rollback = "The previous version was restored." if "restored" in str(error) else None
            self._set_status(
                "failed",
                "Software update failed. Your existing installation remains available.",
                error=str(error),
                rollback=rollback,
                checked_at=_now(),
                last_result="The software update failed.",
            )
            raise SoftwareUpdateError(str(error)) from error
        finally:
            self.lock.release()

    def automatic_check(self) -> dict[str, Any] | None:
        """Perform a saved-policy check, making no call when Off or offline."""
        if self.offline or not self.automatic:
            return None
        return self.check(explicit=False, install=True)

    def _allow_network(self, *, explicit: bool) -> None:
        if self.offline:
            raise SoftwareUpdateError("software update network access is disabled in offline mode")
        if not explicit and not self.automatic:
            raise SoftwareUpdateError("automatic software updates are Off")

    def _discover(self) -> ReleaseCandidate:
        raw = self.transport(_RELEASE_API, _MAX_METADATA)
        value = json.loads(raw)
        if (
            not isinstance(value, dict)
            or value.get("draft") is not False
            or value.get("prerelease") is not False
        ):
            raise SoftwareUpdateError("latest release is not a published stable release")
        tag = value.get("tag_name")
        release_id = value.get("id")
        published = value.get("published_at")
        if not isinstance(tag, str) or not _STABLE_TAG.fullmatch(tag):
            raise SoftwareUpdateError("latest release tag is not stable semantic versioning")
        if not isinstance(release_id, int) or release_id <= 0 or not isinstance(published, str):
            raise SoftwareUpdateError("latest release identity is incomplete")
        expected = {
            f"tangleark-{tag}.tar.gz": "archive",
            f"tangleark-{tag}.tar.gz.sha256": "checksum",
            f"tangleark-{tag}.provenance.json": "provenance",
        }
        pinned: dict[str, ReleaseAsset] = {}
        assets = value.get("assets")
        if not isinstance(assets, list):
            raise SoftwareUpdateError("latest release assets are missing")
        for item in assets:
            if not isinstance(item, dict) or item.get("name") not in expected:
                continue
            name = str(item["name"])
            digest = item.get("digest")
            asset_id = item.get("id")
            size = item.get("size")
            api_url = item.get("url")
            if name in pinned or not isinstance(digest, str) or not digest.startswith("sha256:"):
                raise SoftwareUpdateError("release contains ambiguous or unpinned required assets")
            sha = digest.removeprefix("sha256:")
            if (
                not _SHA256.fullmatch(sha)
                or not isinstance(asset_id, int)
                or asset_id <= 0
                or not isinstance(size, int)
                or size <= 0
                or not isinstance(api_url, str)
                or api_url
                != f"https://api.github.com/repos/{_REPOSITORY}/releases/assets/{asset_id}"
            ):
                raise SoftwareUpdateError("release asset identity is invalid")
            pinned[name] = ReleaseAsset(asset_id, name, api_url, size, sha)
        if set(pinned) != set(expected):
            raise SoftwareUpdateError(
                "release does not contain exactly one archive, checksum, and provenance"
            )
        return ReleaseCandidate(
            release_id,
            tag,
            published,
            pinned[f"tangleark-{tag}.tar.gz"],
            pinned[f"tangleark-{tag}.tar.gz.sha256"],
            pinned[f"tangleark-{tag}.provenance.json"],
        )

    def _install(self, candidate: ReleaseCandidate) -> None:
        from tangleark.upgrade import (
            UpgradeError,
            authenticate_release_archive,
            upgrade_archive,
        )

        installed_at = _now()
        self._set_status("downloading", f"Downloading and authenticating {candidate.tag}…")
        with tempfile.TemporaryDirectory(
            prefix="tangleark-software-", dir=self.status_root
        ) as temporary:
            staging = Path(temporary)
            archive = self._fetch_asset(candidate.archive, staging)
            checksum = self._fetch_asset(candidate.checksum, staging)
            provenance = self._fetch_asset(candidate.provenance, staging)
            tag_bundle = staging / "signed-tag.bundle"
            archive_sha = _sha256(archive)
            checksum_text = checksum.read_text(encoding="utf-8").strip()
            if checksum_text != f"{archive_sha}  {candidate.archive.name}":
                raise SoftwareUpdateError("release checksum does not match the exact archive")
            try:
                commit, fingerprint = authenticate_release_archive(
                    candidate.tag,
                    archive,
                    self.trust_key,
                    set(self.trusted_fingerprints),
                    evidence_output=tag_bundle,
                )
            except UpgradeError as error:
                raise SoftwareUpdateError(str(error)) from error
            metadata = json.loads(provenance.read_text(encoding="utf-8"))
            _verify_provenance(
                metadata,
                candidate,
                archive_sha,
                self.trusted_fingerprints,
                expected_commit=commit,
                expected_fingerprint=fingerprint,
            )
            self._set_status("installing", f"Installing authenticated {candidate.tag}…")
            try:
                upgrade_archive(
                    self.project_root,
                    archive,
                    candidate.tag,
                    commit,
                    release_root=self.release_root,
                    previous_version=self.current_version,
                    previous_commit=self.current_commit,
                    previous_installed_at=self.current_release_date,
                    evidence_bundle=tag_bundle,
                    installed_at=installed_at,
                )
            except UpgradeError as error:
                raise SoftwareUpdateError(str(error)) from error
        self.current_version = candidate.tag
        self.current_commit = commit
        self._set_status(
            "installed",
            f"{candidate.tag} was installed successfully.",
            current_version=candidate.tag,
            current_sha=commit,
            current_release_date=installed_at,
            available_version=None,
            error=None,
            rollback=None,
            last_result=f"{candidate.tag} was installed successfully.",
        )

    def _fetch_asset(self, asset: ReleaseAsset, staging: Path) -> Path:
        limit = _MAX_ARCHIVE if asset.name.endswith(".tar.gz") else _MAX_METADATA
        data = self.transport(asset.api_url, limit)
        if len(data) != asset.size or hashlib.sha256(data).hexdigest() != asset.digest:
            raise SoftwareUpdateError(f"downloaded {asset.name} changed after discovery")
        path = staging / asset.name
        path.write_bytes(data)
        return path

    def _load_status(self) -> SoftwareUpdateStatus:
        try:
            value = json.loads(self.status_path.read_text(encoding="utf-8"))
            allowed = SoftwareUpdateStatus.__dataclass_fields__
            if not isinstance(value, dict) or set(value) - set(allowed):
                raise ValueError("unexpected fields")
            status = SoftwareUpdateStatus(**value)
            if status.state in {"checking", "downloading", "installing"}:
                status.state = "interrupted"
                status.message = (
                    "The previous software update was interrupted; no activation was assumed."
                )
            status.current_version = self.current_version
            status.current_sha = self.current_commit or status.current_sha
            status.current_release_date = self.current_release_date
            return status
        except FileNotFoundError:
            return SoftwareUpdateStatus(
                current_version=self.current_version,
                current_sha=self.current_commit or "Unknown",
                current_release_date=self.current_release_date,
            )
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            return SoftwareUpdateStatus(
                state="failed",
                message="Saved software update status could not be read.",
                current_version=self.current_version,
                current_sha=self.current_commit or "Unknown",
                current_release_date=self.current_release_date,
                error="invalid saved status",
            )

    def _set_status(self, state: str, message: str, **changes: Any) -> None:
        self.status.state = state
        self.status.message = message
        for key, value in changes.items():
            setattr(self.status, key, value)
        try:
            _atomic_write(
                self.status_path,
                (json.dumps(asdict(self.status), sort_keys=True) + "\n").encode(),
                mode=0o600,
            )
        except OSError as error:
            raise SoftwareUpdateError(str(error)) from error


def _download(url: str, limit: int) -> bytes:
    accept = "application/vnd.github+json" if url == _RELEASE_API else "application/octet-stream"
    request = Request(url, headers={"Accept": accept, "User-Agent": "TangleArk"})
    with urlopen(request, timeout=30) as response:
        final = response.geturl()
        if not final.startswith(
            (
                "https://api.github.com/",
                "https://objects.githubusercontent.com/",
                "https://release-assets.githubusercontent.com/",
                "https://github.com/",
            )
        ):
            raise SoftwareUpdateError("release download redirected outside GitHub")
        data = response.read(limit + 1)
    if len(data) > limit:
        raise SoftwareUpdateError("release response exceeded its safe size limit")
    return data


def _atomic_write(path: Path, data: bytes, *, mode: int) -> None:
    """Atomically persist one private updater record beside its destination."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(name)
    try:
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        with suppress(OSError):
            os.close(descriptor)
        temporary.unlink(missing_ok=True)
        raise


def _fsync_parent(path: Path) -> None:
    descriptor = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _verify_provenance(
    metadata: Any,
    candidate: ReleaseCandidate,
    archive_sha: str,
    trusted: frozenset[str],
    *,
    expected_commit: str | None = None,
    expected_fingerprint: str | None = None,
    allow_manifest_bound_candidate: bool = False,
) -> str:
    if not isinstance(metadata, dict) or set(metadata) != {
        "schema",
        "repository",
        "tag",
        "commit",
        "tree",
        "bundle_sha256",
        "excluded_from_bundle",
        "integrity",
        "authentication",
    }:
        raise SoftwareUpdateError("release provenance schema is invalid")
    commit = metadata.get("commit")
    auth = metadata.get("authentication")
    integrity = metadata.get("integrity")
    verified_authentication = (
        isinstance(auth, dict)
        and auth.get("status") == "verified"
        and auth.get("fingerprint") in trusted
        and (expected_fingerprint is None or auth.get("fingerprint") == expected_fingerprint)
    )
    manifest_bound_candidate = (
        allow_manifest_bound_candidate
        and isinstance(auth, dict)
        and auth.get("status") == "absent"
        and auth.get("fingerprint") is None
        and expected_commit is not None
        and expected_fingerprint in trusted
    )
    if (
        metadata.get("schema") != "tangleark.release-provenance/1"
        or metadata.get("repository") != _REPOSITORY
        or metadata.get("tag") != candidate.tag
        or not isinstance(commit, str)
        or not _FULL_SHA.fullmatch(commit)
        or (expected_commit is not None and commit != expected_commit)
        or metadata.get("bundle_sha256") != archive_sha
        or not (verified_authentication or manifest_bound_candidate)
        or not isinstance(integrity, dict)
        or integrity.get("algorithm") != "sha256"
    ):
        raise SoftwareUpdateError("release provenance does not authenticate this exact archive")
    return commit


def run_update_helper(
    *,
    project_root: Path,
    status_root: Path,
    release_root: Path,
    current_version: str,
    current_commit: str,
    current_installed_at: str = "Unknown",
    trust_key: Path | None = None,
    config_path: Path | None = None,
) -> None:
    """Process one timer/request operation under a cross-process exclusive lock."""
    status_root = status_root.resolve()
    status_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = status_root / "software-update.lock"
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise SoftwareUpdateError(
                "another software update helper is already running"
            ) from error
        from tangleark.upgrade import UpgradeError, recover_archive_upgrade

        try:
            recovered_release = recover_archive_upgrade(release_root, project_root)
        except UpgradeError as error:
            raise SoftwareUpdateError(str(error)) from error
        if recovered_release is not None:
            recovered = SoftwareUpdateStatus(
                state="rolled_back",
                message=(
                    "An interrupted software update was recovered. "
                    f"{recovered_release['version']} remains active."
                ),
                current_version=recovered_release["version"],
                current_sha=recovered_release["commit"],
                current_release_date=recovered_release["installed_at"],
                checked_at=_now(),
                rollback="The previous authenticated release was restored.",
                last_result="An interrupted software update was rolled back.",
            )
            _atomic_write(
                status_root / "software-update-status.json",
                (json.dumps(asdict(recovered), sort_keys=True) + "\n").encode(),
                mode=0o600,
            )
            return
        # The helper never trusts manager liveness or manager-written cache.
        # A missing, unreadable, or invalid installation mode is Offline.
        offline = _read_runtime_mode(config_path) != "online"
        request_path = status_root / "software-update-request.json"
        processing_path = status_root / "software-update-processing.json"
        updater = SoftwareUpdater(
            project_root=project_root,
            status_root=status_root,
            offline=False,
            current_version=current_version,
            current_commit=current_commit,
            current_release_date=current_installed_at,
            trust_key=trust_key,
            release_root=release_root,
        )
        handled_explicit = False
        for _attempt in range(8):
            request: dict[str, Any] | None = None
            try:
                if not processing_path.exists():
                    os.replace(request_path, processing_path)
                    _fsync_parent(processing_path)
                value = json.loads(processing_path.read_text(encoding="utf-8"))
                if not isinstance(value, dict) or value.get("action") not in {
                    "check",
                    "install",
                    "rollback",
                }:
                    raise SoftwareUpdateError("saved software update request is invalid")
                request = value
            except FileNotFoundError:
                pass
            if request is None:
                if not handled_explicit and not offline:
                    updater.automatic_check()
                return
            if request["action"] == "rollback":
                _rollback_local_release_locked(
                    project_root=project_root,
                    status_root=status_root,
                    release_root=release_root,
                    trust_key=trust_key,
                    current_version=current_version,
                )
            elif offline:
                # Preserve the request for a later Online transition and make
                # no transport construction or network call.
                os.replace(processing_path, request_path)
                _fsync_parent(request_path)
                return
            else:
                updater.check(explicit=True, install=request["action"] == "install")
            handled_explicit = True
            processing_path.unlink(missing_ok=True)
            _fsync_parent(processing_path)
        raise SoftwareUpdateError("too many software update requests arrived concurrently")
    finally:
        os.close(descriptor)


def import_local_release(
    *,
    project_root: Path,
    status_root: Path,
    release_root: Path,
    archive: Path,
    checksum: Path,
    provenance: Path,
    source_repo: Path,
    trust_key: Path,
    tag: str,
    current_version: str = "Unknown",
    current_commit: str = "Unknown",
    current_installed_at: str = "Unknown",
    bundle_root: Path | None = None,
) -> None:
    """Serialize an authenticated local import with timer and manager requests."""
    with _exclusive_update_lock(status_root):
        _import_local_release_locked(
            project_root=project_root,
            status_root=status_root,
            release_root=release_root,
            archive=archive,
            checksum=checksum,
            provenance=provenance,
            source_repo=source_repo,
            trust_key=trust_key,
            tag=tag,
            current_version=current_version,
            current_commit=current_commit,
            current_installed_at=current_installed_at,
            bundle_root=bundle_root,
        )


def _import_local_release_locked(
    *,
    project_root: Path,
    status_root: Path,
    release_root: Path,
    archive: Path,
    checksum: Path,
    provenance: Path,
    source_repo: Path,
    trust_key: Path,
    tag: str,
    current_version: str,
    current_commit: str,
    current_installed_at: str,
    bundle_root: Path | None,
) -> None:
    """Authenticate and activate operator-supplied local evidence without network access."""
    from tangleark.upgrade import (
        UpgradeError,
        authenticate_release_archive,
        upgrade_archive,
    )

    if _version(tag) <= _version(current_version):
        raise SoftwareUpdateError("ordinary local import rejects replay or downgrade releases")
    if bundle_root is None:
        raise SoftwareUpdateError("a self-contained offline bundle is required")
    offline = _validate_offline_bundle(bundle_root, archive, checksum, provenance, tag)
    if source_repo.is_symlink() or not source_repo.is_file():
        raise SoftwareUpdateError("separate signed tag evidence must be a regular local file")
    try:
        source_repo.resolve().relative_to(bundle_root.resolve())
    except ValueError:
        pass
    else:
        raise SoftwareUpdateError("signed tag evidence must remain outside the offline payload")
    archive_sha = _sha256(archive)
    expected_name = f"tangleark-{tag}.tar.gz"
    if checksum.read_text(encoding="utf-8").strip() != f"{archive_sha}  {expected_name}":
        raise SoftwareUpdateError("local release checksum does not match the exact archive")
    candidate = ReleaseCandidate(
        1,
        tag,
        "local import",
        ReleaseAsset(1, expected_name, "local", archive.stat().st_size, archive_sha),
        ReleaseAsset(2, checksum.name, "local", checksum.stat().st_size, _sha256(checksum)),
        ReleaseAsset(3, provenance.name, "local", provenance.stat().st_size, _sha256(provenance)),
    )
    installed_at = _now()
    try:
        retained_bundle = status_root / ".authenticated-tag.bundle"
        commit, fingerprint = authenticate_release_archive(
            tag,
            archive,
            trust_key,
            set(_DEFAULT_SIGNERS),
            source=str(source_repo.resolve()),
            evidence_output=retained_bundle,
            offline_manifest_sha256=offline.manifest_sha256,
        )
        _verify_provenance(
            json.loads(provenance.read_text(encoding="utf-8")),
            candidate,
            archive_sha,
            _DEFAULT_SIGNERS,
            expected_commit=commit,
            expected_fingerprint=fingerprint,
            allow_manifest_bound_candidate=True,
        )
        # Only a complete private copy, reverified after all release
        # authentication, may cross any extraction, install, Docker, or
        # durable-retention boundary.
        with _staged_authenticated_bundle(status_root, offline, archive_sha) as staged:
            staged_archive = staged.root / archive.name
            image_plan = _load_offline_images(staged.images)
            upgrade_archive(
                project_root,
                staged_archive,
                tag,
                commit,
                release_root=release_root,
                offline=True,
                previous_version=current_version,
                previous_commit=current_commit,
                previous_installed_at=current_installed_at,
                evidence_bundle=retained_bundle,
                offline_wheelhouse=staged.wheelhouse,
                offline_requirements=staged.requirements,
                offline_manifest=staged.manifest_bytes,
                offline_image_archives=tuple(image.path for image in staged.images),
                offline_image_plan=image_plan,
                installed_at=installed_at,
            )
    except (OSError, json.JSONDecodeError, UpgradeError) as error:
        raise SoftwareUpdateError(str(error)) from error
    status = SoftwareUpdateStatus(
        state="installed",
        message=f"{tag} was installed from authenticated local evidence.",
        current_version=tag,
        current_sha=commit,
        current_release_date=installed_at,
        checked_at=_now(),
        last_result=f"{tag} was installed from a complete authenticated offline bundle.",
    )
    _atomic_write(
        status_root / "software-update-status.json",
        (json.dumps(asdict(status), sort_keys=True) + "\n").encode(),
        mode=0o600,
    )
    retained_bundle.unlink(missing_ok=True)


def _validate_offline_bundle(
    bundle_root: Path,
    archive: Path,
    checksum: Path,
    provenance: Path,
    tag: str,
) -> _OfflineBundle:
    root = bundle_root.resolve()
    if bundle_root.is_symlink() or not root.is_dir():
        raise SoftwareUpdateError("offline bundle root must be a local directory")
    wheelhouse = root / "wheels"
    requirements = root / "requirements.lock"
    images = root / "images"
    if wheelhouse.is_symlink() or not wheelhouse.is_dir():
        raise SoftwareUpdateError("offline bundle wheelhouse is missing")
    if requirements.is_symlink() or not requirements.is_file():
        raise SoftwareUpdateError("offline bundle requirements are missing")
    expected = root / f"tangleark-{tag}.tar.gz"
    if archive.resolve() != expected.resolve() or archive.is_symlink():
        raise SoftwareUpdateError("release archive must be the exact offline bundle member")
    expected_checksum = root / f"{expected.name}.sha256"
    expected_provenance = root / f"tangleark-{tag}.provenance.json"
    if checksum.resolve() != expected_checksum.resolve() or checksum.is_symlink():
        raise SoftwareUpdateError("release checksum must be the exact offline bundle member")
    if provenance.resolve() != expected_provenance.resolve() or provenance.is_symlink():
        raise SoftwareUpdateError("release provenance must be the exact offline bundle member")
    manifest_path = root / "offline-bundle.manifest.json"
    try:
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
    except (OSError, json.JSONDecodeError) as error:
        raise SoftwareUpdateError("offline bundle manifest cannot be read") from error
    if (
        not isinstance(manifest, dict)
        or set(manifest) != {"schema", "tag", "architecture", "files"}
        or manifest.get("schema") != "tangleark.offline-update-bundle/2"
        or manifest.get("tag") != tag
        or manifest.get("architecture") != "amd64"
        or not isinstance(manifest.get("files"), list)
    ):
        raise SoftwareUpdateError("offline bundle manifest schema is invalid")
    if platform.machine().lower() not in {"x86_64", "amd64"}:
        raise SoftwareUpdateError("this offline-update bundle requires an x86_64/amd64 host")
    declared: dict[str, dict[str, Any]] = {}
    for entry in manifest["files"]:
        if (
            not isinstance(entry, dict)
            or set(entry) - {"path", "sha256", "size", "role", "service", "identity", "image_id"}
            or set(entry) < {"path", "sha256", "size", "role"}
            or not isinstance(entry.get("path"), str)
            or not re.fullmatch(
                r"(?:wheels|images)/[A-Za-z0-9._+-]+|requirements\.lock|"
                r"tangleark-v[^/]+(?:\.tar\.gz(?:\.sha256)?|\.provenance\.json)",
                entry["path"],
            )
            or not _SHA256.fullmatch(str(entry.get("sha256", "")))
            or not isinstance(entry.get("size"), int)
            or entry["size"] < 1
            or entry.get("role")
            not in {"archive", "checksum", "provenance", "requirements", "wheel", "image"}
            or entry["path"] in declared
        ):
            raise SoftwareUpdateError("offline bundle manifest entry is invalid")
        relative = entry["path"]
        expected_role = (
            "wheel"
            if relative.startswith("wheels/")
            else "image"
            if relative.startswith("images/")
            else {
                requirements.name: "requirements",
                expected.name: "archive",
                expected_checksum.name: "checksum",
                expected_provenance.name: "provenance",
            }.get(relative)
        )
        image_metadata = {"service", "identity", "image_id"}
        if (
            entry["role"] != expected_role
            or (
                entry["role"] == "image"
                and (
                    set(entry).intersection(image_metadata) != image_metadata
                    or not isinstance(entry.get("service"), str)
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", entry["service"])
                    or not isinstance(entry.get("identity"), str)
                    or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(entry.get("image_id", "")))
                )
            )
            or (entry["role"] != "image" and set(entry).intersection(image_metadata))
        ):
            raise SoftwareUpdateError("offline bundle manifest role is invalid")
        declared[entry["path"]] = entry
    actual = {
        str(path.relative_to(root))
        for path in root.rglob("*")
        if path.is_file() and path.name != "offline-bundle.manifest.json"
    }
    if actual != set(declared):
        raise SoftwareUpdateError("offline bundle manifest is incomplete or contains extras")
    for relative, entry in declared.items():
        path = root / relative
        if path.is_symlink() or not path.is_file():
            raise SoftwareUpdateError("offline bundle contains an unsafe payload path")
        if path.stat().st_size != entry["size"] or _sha256(path) != entry["sha256"]:
            raise SoftwareUpdateError("offline bundle payload changed after manifest creation")
    expected_roles = {
        requirements.name: "requirements",
        expected.name: "archive",
        expected_checksum.name: "checksum",
        expected_provenance.name: "provenance",
    }
    if any(declared.get(path, {}).get("role") != role for path, role in expected_roles.items()):
        raise SoftwareUpdateError("offline bundle release evidence roles are incomplete")
    wheels = tuple(sorted(wheelhouse.iterdir()))
    if not wheels or any(
        declared[str(path.relative_to(root))]["role"] != "wheel" for path in wheels
    ):
        raise SoftwareUpdateError("offline bundle wheelhouse is incomplete")
    lock = _archive_member_bytes(archive, f"tangleark-{tag}/uv.lock", _MAX_ARCHIVE).decode()
    if any(_sha256(path) not in lock for path in wheels):
        raise SoftwareUpdateError("offline wheel is not hash-bound by the signed uv.lock")
    image_archives = tuple(sorted(images.glob("*.tar"))) if images.is_dir() else ()
    required_images = _required_oci_images(archive, tag)
    required_image_ids = _required_offline_image_ids(archive, tag)
    image_entries = [entry for entry in declared.values() if entry.get("role") == "image"]
    declared_images = {str(entry["service"]): str(entry["identity"]) for entry in image_entries}
    declared_image_ids = {str(entry["service"]): str(entry["image_id"]) for entry in image_entries}
    if (
        not image_archives
        or declared_images != required_images
        or declared_image_ids != required_image_ids
        or len(declared_images) != len(image_entries)
        or {relative for relative, entry in declared.items() if entry.get("role") == "image"}
        != {str(path.relative_to(root)) for path in image_archives}
        or any(declared[str(path.relative_to(root))]["role"] != "image" for path in image_archives)
    ):
        raise SoftwareUpdateError("offline bundle OCI payloads are incomplete")
    offline_images = tuple(
        _OfflineImage(
            path=root / str(entry["path"]),
            service=str(entry["service"]),
            identity=str(entry["identity"]),
            image_id=str(entry["image_id"]),
            sha256=str(entry["sha256"]),
            size=int(entry["size"]),
        )
        for entry in sorted(image_entries, key=lambda value: str(value["service"]))
    )
    return _OfflineBundle(
        root,
        wheelhouse,
        requirements,
        offline_images,
        manifest_bytes,
        hashlib.sha256(manifest_bytes).hexdigest(),
    )


def _archive_member_bytes(archive: Path, member_name: str, limit: int) -> bytes:
    try:
        with tarfile.open(archive, "r:gz") as bundle:
            member = bundle.getmember(member_name)
            if not member.isfile() or member.size > limit:
                raise SoftwareUpdateError("signed release member is invalid")
            stream = bundle.extractfile(member)
            if stream is None:
                raise SoftwareUpdateError("signed release member is missing")
            data = stream.read(limit + 1)
    except (KeyError, OSError, tarfile.TarError) as error:
        raise SoftwareUpdateError("signed release member cannot be read") from error
    if len(data) > limit:
        raise SoftwareUpdateError("signed release member exceeded its safe limit")
    return data


def _required_oci_images(archive: Path, tag: str) -> dict[str, str]:
    images = _archive_compose_images(archive, tag, "compose.yaml")
    if any(not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", image) for image in images.values()):
        raise SoftwareUpdateError("all offline OCI images must be digest pinned")
    return images


def _required_offline_image_ids(archive: Path, tag: str) -> dict[str, str]:
    images = _archive_compose_images(archive, tag, "compose.offline.yaml")
    if any(not re.fullmatch(r"sha256:[0-9a-f]{64}", image) for image in images.values()):
        raise SoftwareUpdateError("offline Compose images must be exact config IDs")
    return images


def _archive_compose_images(archive: Path, tag: str, filename: str) -> dict[str, str]:
    member_name = f"tangleark-{tag}/deploy/{filename}"
    try:
        with tarfile.open(archive, "r:gz") as bundle:
            member = bundle.getmember(member_name)
            if not member.isfile() or member.size > _MAX_METADATA:
                raise SoftwareUpdateError("signed release Compose definition is invalid")
            stream = bundle.extractfile(member)
            if stream is None:
                raise SoftwareUpdateError("signed release Compose definition is missing")
            value = yaml.safe_load(stream.read(_MAX_METADATA + 1))
    except (KeyError, OSError, tarfile.TarError, yaml.YAMLError) as error:
        raise SoftwareUpdateError("signed release Compose definition cannot be read") from error
    services = value.get("services") if isinstance(value, dict) else None
    if not isinstance(services, dict):
        raise SoftwareUpdateError("signed release Compose services are invalid")
    images = {
        str(name): str(service["image"])
        for name, service in services.items()
        if isinstance(name, str)
        and isinstance(service, dict)
        and isinstance(service.get("image"), str)
    }
    if len(images) != len(services) or not images:
        raise SoftwareUpdateError("all signed release Compose services must declare images")
    return images


def _load_offline_images(images: tuple[_OfflineImage, ...]) -> dict[str, str]:
    docker = shutil.which("docker")
    if not docker:
        raise SoftwareUpdateError("Docker is required to load the offline OCI bundle")
    try:
        for image in images:
            subprocess.run(
                [docker, "load", "--input", str(image.path.resolve())],
                check=True,
                timeout=600,
            )
            inspected = subprocess.run(
                [
                    docker,
                    "image",
                    "inspect",
                    "--format",
                    "{{.Id}} {{.Architecture}}",
                    image.image_id,
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if inspected.stdout.strip() != f"{image.image_id} amd64":
                raise SoftwareUpdateError("offline OCI image ID or architecture changed after load")
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise SoftwareUpdateError(
            "offline bundle does not contain every required OCI image"
        ) from error
    return {image.service: image.image_id for image in images}


@contextmanager
def _staged_authenticated_bundle(status_root: Path, bundle: _OfflineBundle, archive_sha: str):
    """Yield one complete private payload copy made after authentication."""
    status_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    staging = Path(tempfile.mkdtemp(prefix=".authenticated-bundle-", dir=status_root))
    os.chmod(staging, 0o700)
    try:
        manifest = json.loads(bundle.manifest_bytes)
        directories = {staging}
        copied: dict[str, tuple[int, str]] = {}
        for entry in sorted(manifest["files"], key=lambda value: str(value["path"])):
            relative = str(entry["path"])
            destination = staging / relative
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(destination.parent, 0o700)
            directories.add(destination.parent)
            copied[relative] = _copy_verified_regular(
                bundle.root / relative,
                destination,
                expected_size=int(entry["size"]),
                expected_sha256=str(entry["sha256"]),
            )
        archive_entries = [entry for entry in manifest["files"] if entry.get("role") == "archive"]
        if len(archive_entries) != 1 or copied[str(archive_entries[0]["path"])][1] != archive_sha:
            raise SoftwareUpdateError(
                "staged release archive does not match authenticated release evidence"
            )
        _atomic_write(staging / "offline-bundle.manifest.json", bundle.manifest_bytes, mode=0o600)
        for directory in sorted(directories, key=lambda path: len(path.parts), reverse=True):
            _fsync_directory(directory)
        staged_images = tuple(
            _OfflineImage(
                staging / image.path.relative_to(bundle.root),
                image.service,
                image.identity,
                image.image_id,
                image.sha256,
                image.size,
            )
            for image in bundle.images
        )
        yield _OfflineBundle(
            staging,
            staging / bundle.wheelhouse.relative_to(bundle.root),
            staging / bundle.requirements.relative_to(bundle.root),
            staged_images,
            bundle.manifest_bytes,
            bundle.manifest_sha256,
        )
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def _copy_verified_regular(
    source: Path,
    destination: Path,
    *,
    expected_size: int,
    expected_sha256: str,
) -> tuple[int, str]:
    """Copy one nofollow regular file, verifying bounded bytes before publication."""
    source_descriptor: int | None = None
    destination_descriptor: int | None = None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        source_descriptor = os.open(source, flags)
        source_info = os.fstat(source_descriptor)
        if not stat.S_ISREG(source_info.st_mode) or source_info.st_size != expected_size:
            raise SoftwareUpdateError("offline payload changed after authentication")
        destination_descriptor = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        os.fchmod(destination_descriptor, 0o600)
        digest = hashlib.sha256()
        copied = 0
        while chunk := os.read(source_descriptor, min(1024 * 1024, expected_size + 1 - copied)):
            copied += len(chunk)
            if copied > expected_size:
                raise SoftwareUpdateError("offline payload changed after authentication")
            digest.update(chunk)
            view = memoryview(chunk)
            written = 0
            while written < len(view):
                count = os.write(destination_descriptor, view[written:])
                if count <= 0:
                    raise OSError("authenticated bundle staging write did not complete")
                written += count
        if copied != expected_size or digest.hexdigest() != expected_sha256:
            raise SoftwareUpdateError("offline payload changed after authentication")
        os.fsync(destination_descriptor)
        return copied, digest.hexdigest()
    except OSError as error:
        raise SoftwareUpdateError("offline payload could not be staged safely") from error
    finally:
        if source_descriptor is not None:
            os.close(source_descriptor)
        if destination_descriptor is not None:
            os.close(destination_descriptor)


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def rollback_local_release(
    *,
    project_root: Path,
    status_root: Path,
    release_root: Path,
    trust_key: Path | None,
    current_version: str,
) -> None:
    """Activate the authenticated durable last-known-good selection."""
    with _exclusive_update_lock(status_root):
        _rollback_local_release_locked(
            project_root=project_root,
            status_root=status_root,
            release_root=release_root,
            trust_key=trust_key,
            current_version=current_version,
        )


def _rollback_local_release_locked(
    *,
    project_root: Path,
    status_root: Path,
    release_root: Path,
    trust_key: Path | None,
    current_version: str,
) -> None:
    del project_root
    from tangleark.upgrade import UpgradeError, rollback_archive_release

    if trust_key is None:
        raise SoftwareUpdateError("release signing key is required for rollback")
    try:
        tag, commit, installed_at = rollback_archive_release(
            release_root, trust_key, set(_DEFAULT_SIGNERS)
        )
    except (OSError, UpgradeError) as error:
        status = SoftwareUpdateStatus(
            state="rollback_failed",
            message="The authenticated rollback failed; the current release remains selected.",
            current_version=current_version,
            checked_at=_now(),
            rollback=str(error),
            last_result="Authenticated rollback failed.",
        )
        _atomic_write(
            status_root / "software-update-status.json",
            (json.dumps(asdict(status), sort_keys=True) + "\n").encode(),
            mode=0o600,
        )
        raise SoftwareUpdateError(str(error)) from error
    status = SoftwareUpdateStatus(
        state="rolled_back",
        message=f"Authenticated rollback restored {tag}.",
        current_version=tag,
        current_sha=commit,
        current_release_date=installed_at,
        checked_at=_now(),
        rollback=f"{tag} ({commit}) is now active.",
        last_result=f"Authenticated rollback restored {tag}.",
    )
    _atomic_write(
        status_root / "software-update-status.json",
        (json.dumps(asdict(status), sort_keys=True) + "\n").encode(),
        mode=0o600,
    )


@contextmanager
def _exclusive_update_lock(status_root: Path):
    status_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(status_root / "software-update.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise SoftwareUpdateError(
                "another software update helper is already running"
            ) from error
        yield
    finally:
        os.close(descriptor)


def _read_automatic(path: Path) -> bool:
    return _read_boolean(path, "automatic", True)


def _read_boolean(path: Path, key: str, default: bool) -> bool:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, json.JSONDecodeError) as error:
        raise SoftwareUpdateError(
            f"saved software update policy cannot be read: {error}"
        ) from error
    if not isinstance(value, dict) or type(value.get(key)) is not bool:
        raise SoftwareUpdateError("saved software update policy is invalid")
    return bool(value[key])


def _read_status(
    path: Path,
    current_version: str,
    current_commit: str = "",
    current_release_date: str = "Unknown",
) -> SoftwareUpdateStatus:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict) or set(value) - set(
            SoftwareUpdateStatus.__dataclass_fields__
        ):
            raise ValueError("unexpected fields")
        status = SoftwareUpdateStatus(**value)
        status.current_version = current_version
        status.current_sha = current_commit or status.current_sha
        status.current_release_date = current_release_date
        return status
    except FileNotFoundError:
        return SoftwareUpdateStatus(
            current_version=current_version,
            current_sha=current_commit or "Unknown",
            current_release_date=current_release_date,
        )
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        return SoftwareUpdateStatus(
            state="failed",
            message="Saved software update status could not be read.",
            current_version=current_version,
            current_sha=current_commit or "Unknown",
            current_release_date=current_release_date,
            error="invalid saved status",
        )


def _read_runtime_mode(config_path: Path | None) -> str:
    """Read the operator-owned authority; every failure is Offline."""
    if config_path is None:
        return "offline"
    try:
        from tangleark.setup import _read_env

        mode = _read_env(config_path).get("TANGLEARK_RUNTIME_MODE")
    except Exception:
        # This broad fail-closed boundary is intentional: no parse or storage
        # failure may turn network access on.
        return "offline"
    return mode if mode in {"online", "offline"} else "offline"


def _trigger_helper() -> None:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        raise SoftwareUpdateError("systemctl is required to request a software update")
    try:
        subprocess.run(
            [systemctl, "--user", "start", "--no-block", "tangleark-software-update.service"],
            check=True,
            timeout=15,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise SoftwareUpdateError("software update helper could not be started") from error


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _version(tag: str) -> tuple[int, int, int]:
    match = _STABLE_TAG.fullmatch(tag)
    return tuple(map(int, match.groups())) if match else (0, 0, 0)


def _now() -> str:
    return datetime.now(UTC).isoformat()
