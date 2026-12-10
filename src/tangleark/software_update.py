"""Fail-closed discovery and authentication for TangleArk software releases."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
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
        trigger: Callable[[], None] | None = None,
    ) -> None:
        self.status_root = status_root.resolve()
        self.preference_path = self.status_root / "software-update-preference.json"
        self.request_path = self.status_root / "software-update-request.json"
        self.status_path = self.status_root / "software-update-status.json"
        self.offline = offline
        self.current_version = current_version
        self.current_commit = current_commit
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
        status = _read_status(self.status_path, self.current_version, self.current_commit)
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
                    evidence_bundle=tag_bundle,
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
            current_release_date=candidate.published_at,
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
            return status
        except FileNotFoundError:
            return SoftwareUpdateStatus(
                current_version=self.current_version,
                current_sha=self.current_commit or "Unknown",
            )
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            return SoftwareUpdateStatus(
                state="failed",
                message="Saved software update status could not be read.",
                current_version=self.current_version,
                current_sha=self.current_commit or "Unknown",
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
    request = Request(
        url, headers={"Accept": "application/octet-stream", "User-Agent": "TangleArk"}
    )
    with urlopen(request, timeout=30) as response:
        final = response.geturl()
        if not final.startswith(
            (
                "https://api.github.com/",
                "https://objects.githubusercontent.com/",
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
    if (
        metadata.get("schema") != "tangleark.release-provenance/1"
        or metadata.get("repository") != _REPOSITORY
        or metadata.get("tag") != candidate.tag
        or not isinstance(commit, str)
        or not _FULL_SHA.fullmatch(commit)
        or (expected_commit is not None and commit != expected_commit)
        or metadata.get("bundle_sha256") != archive_sha
        or not isinstance(auth, dict)
        or auth.get("status") != "verified"
        or auth.get("fingerprint") not in trusted
        or (expected_fingerprint is not None and auth.get("fingerprint") != expected_fingerprint)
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
            recovered_version = recover_archive_upgrade(release_root, project_root)
        except UpgradeError as error:
            raise SoftwareUpdateError(str(error)) from error
        if recovered_version is not None:
            recovered = SoftwareUpdateStatus(
                state="rolled_back",
                message=(
                    "An interrupted software update was recovered. "
                    f"{recovered_version} remains active."
                ),
                current_version=recovered_version,
                current_sha="Unknown",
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
    wheelhouse, image_archives, tag_bundle = _validate_offline_bundle(
        bundle_root, archive, checksum, provenance, tag
    )
    if source_repo.resolve() != tag_bundle.resolve():
        raise SoftwareUpdateError("signed tag source must be the exact offline bundle member")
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
    try:
        retained_bundle = status_root / ".authenticated-tag.bundle"
        commit, fingerprint = authenticate_release_archive(
            tag,
            archive,
            trust_key,
            set(_DEFAULT_SIGNERS),
            source=str(source_repo.resolve()),
            evidence_output=retained_bundle,
        )
        _verify_provenance(
            json.loads(provenance.read_text(encoding="utf-8")),
            candidate,
            archive_sha,
            _DEFAULT_SIGNERS,
            expected_commit=commit,
            expected_fingerprint=fingerprint,
        )
        # Docker receives bytes only after the signed tag, exact archive, and
        # provenance have authenticated the Compose digest requirements.
        _load_offline_images(archive, tag, image_archives)
        upgrade_archive(
            project_root,
            archive,
            tag,
            commit,
            release_root=release_root,
            offline=True,
            previous_version=current_version,
            evidence_bundle=retained_bundle,
            offline_wheelhouse=wheelhouse,
        )
    except (OSError, json.JSONDecodeError, UpgradeError) as error:
        raise SoftwareUpdateError(str(error)) from error
    status = SoftwareUpdateStatus(
        state="installed",
        message=f"{tag} was installed from authenticated local evidence.",
        current_version=tag,
        current_sha=commit,
        current_release_date="Imported authenticated release",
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
) -> tuple[Path, tuple[Path, ...], Path]:
    root = bundle_root.resolve()
    if bundle_root.is_symlink() or not root.is_dir():
        raise SoftwareUpdateError("offline bundle root must be a local directory")
    wheelhouse = root / "wheels"
    images = root / "images"
    if wheelhouse.is_symlink() or not wheelhouse.is_dir():
        raise SoftwareUpdateError("offline bundle wheelhouse is missing")
    wheels = tuple(wheelhouse.iterdir())
    if not wheels or any(item.is_symlink() or not item.is_file() for item in wheels):
        raise SoftwareUpdateError("offline bundle wheelhouse is incomplete or unsafe")
    image_archives = tuple(sorted(images.glob("*.tar"))) if images.is_dir() else ()
    if not image_archives or any(
        item.is_symlink() or not item.is_file() for item in image_archives
    ):
        raise SoftwareUpdateError("offline bundle OCI image archives are missing or unsafe")
    expected = root / f"tangleark-{tag}.tar.gz"
    if archive.resolve() != expected.resolve() or archive.is_symlink():
        raise SoftwareUpdateError("release archive must be the exact offline bundle member")
    expected_checksum = root / f"{expected.name}.sha256"
    expected_provenance = root / f"tangleark-{tag}.provenance.json"
    if checksum.resolve() != expected_checksum.resolve() or checksum.is_symlink():
        raise SoftwareUpdateError("release checksum must be the exact offline bundle member")
    if provenance.resolve() != expected_provenance.resolve() or provenance.is_symlink():
        raise SoftwareUpdateError("release provenance must be the exact offline bundle member")
    tag_bundle = root / "signed-tag.bundle"
    if tag_bundle.is_symlink() or not tag_bundle.is_file():
        raise SoftwareUpdateError("offline bundle signed tag evidence is missing")
    return wheelhouse, image_archives, tag_bundle


def _required_oci_images(archive: Path, tag: str) -> tuple[str, ...]:
    member_name = f"tangleark-{tag}/deploy/compose.yaml"
    try:
        with tarfile.open(archive, "r:gz") as bundle:
            member = bundle.getmember(member_name)
            if not member.isfile() or member.size > _MAX_METADATA:
                raise SoftwareUpdateError("signed release compose definition is invalid")
            stream = bundle.extractfile(member)
            if stream is None:
                raise SoftwareUpdateError("signed release compose definition is missing")
            value = yaml.safe_load(stream.read(_MAX_METADATA + 1))
    except (KeyError, OSError, tarfile.TarError, yaml.YAMLError) as error:
        raise SoftwareUpdateError("signed release compose definition cannot be read") from error
    services = value.get("services") if isinstance(value, dict) else None
    if not isinstance(services, dict):
        raise SoftwareUpdateError("signed release compose services are invalid")
    images = tuple(
        service.get("image")
        for service in services.values()
        if isinstance(service, dict) and isinstance(service.get("image"), str)
    )
    if not images or any("@sha256:" not in image for image in images):
        raise SoftwareUpdateError("all offline OCI images must be digest pinned")
    return images


def _load_offline_images(archive: Path, tag: str, image_archives: tuple[Path, ...]) -> None:
    docker = shutil.which("docker")
    if not docker:
        raise SoftwareUpdateError("Docker is required to load the offline OCI bundle")
    try:
        for image_archive in image_archives:
            subprocess.run(
                [docker, "load", "--input", str(image_archive.resolve())],
                check=True,
                timeout=600,
            )
        for image in _required_oci_images(archive, tag):
            subprocess.run(
                [docker, "image", "inspect", image],
                check=True,
                stdout=subprocess.DEVNULL,
                timeout=30,
            )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise SoftwareUpdateError(
            "offline bundle does not contain every required OCI image"
        ) from error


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
        tag, commit = rollback_archive_release(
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
        checked_at=_now(),
        rollback=f"{tag} ({commit}) is now active.",
        last_result=f"Authenticated rollback restored {tag}.",
    )
    _atomic_write(
        status_root / "software-update-status.json",
        (json.dumps(asdict(status), sort_keys=True) + "\n").encode(),
        mode=0o600,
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
    path: Path, current_version: str, current_commit: str = ""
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
        return status
    except FileNotFoundError:
        return SoftwareUpdateStatus(
            current_version=current_version,
            current_sha=current_commit or "Unknown",
        )
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        return SoftwareUpdateStatus(
            state="failed",
            message="Saved software update status could not be read.",
            current_version=current_version,
            current_sha=current_commit or "Unknown",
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
