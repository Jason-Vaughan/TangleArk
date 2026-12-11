"""Software update policy and release authentication tests."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import tarfile
from pathlib import Path
from urllib.error import HTTPError

import pytest

import tangleark.software_update as software_module
import tangleark.upgrade as upgrade_module
from tangleark.software_update import (
    SoftwareUpdateControl,
    SoftwareUpdateError,
    SoftwareUpdater,
    import_local_release,
    run_update_helper,
)


def _updater(tmp_path: Path, transport, *, offline: bool = False) -> SoftwareUpdater:
    root = tmp_path / "installed"
    root.mkdir(parents=True)
    return SoftwareUpdater(
        project_root=root,
        status_root=tmp_path / "status",
        offline=offline,
        current_version="v0.1.1",
        current_commit="2" * 40,
        transport=transport,
    )


class _DownloadResponse:
    def __init__(self, url: str, body: bytes) -> None:
        self.url = url
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args) -> None:
        return None

    def geturl(self) -> str:
        return self.url

    def read(self, limit: int) -> bytes:
        return self.body[:limit]


def test_release_discovery_negotiates_json_instead_of_rejected_octet_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = b'{"tag_name":"v0.1.1"}'

    def github(request, *, timeout: int):
        assert timeout == 30
        if request.get_header("Accept") == "application/octet-stream":
            raise HTTPError(request.full_url, 415, "Unsupported Media Type", {}, None)
        assert request.get_header("Accept") == "application/vnd.github+json"
        assert request.get_header("User-agent") == "TangleArk"
        return _DownloadResponse(request.full_url, body)

    monkeypatch.setattr(software_module, "urlopen", github)

    assert software_module._download(software_module._RELEASE_API, 1024) == body


def test_release_asset_download_retains_octet_stream_negotiation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    url = "https://api.github.com/repos/Jason-Vaughan/TangleArk/releases/assets/123"
    final_url = "https://release-assets.githubusercontent.com/github-production-release-asset/123"
    body = b"authenticated release bytes"

    def github(request, *, timeout: int):
        assert timeout == 30
        assert request.get_header("Accept") == "application/octet-stream"
        return _DownloadResponse(final_url, body)

    monkeypatch.setattr(software_module, "urlopen", github)

    assert software_module._download(url, 1024) == body


def test_saved_off_and_offline_make_zero_software_update_egress(tmp_path: Path) -> None:
    calls: list[str] = []

    def transport(url: str, _limit: int) -> bytes:
        calls.append(url)
        raise AssertionError("transport must not be called")

    updater = _updater(tmp_path, transport)
    assert updater.automatic is True
    updater.set_automatic(False)
    assert stat.S_IMODE(updater.preference_path.stat().st_mode) == 0o600
    assert updater.automatic_check() is None
    assert calls == []
    offline = _updater(tmp_path / "offline", transport, offline=True)
    assert offline.automatic_check() is None
    with pytest.raises(SoftwareUpdateError, match="offline mode"):
        offline.check(explicit=True)
    assert calls == []


def test_missing_preference_means_on_for_fresh_and_migrated_installations(tmp_path: Path) -> None:
    fresh = SoftwareUpdateControl(
        status_root=tmp_path / "fresh",
        offline=False,
        current_version="v0.1.1",
        trigger=lambda: None,
    )
    migrated_root = tmp_path / "migrated"
    migrated_root.mkdir()
    (migrated_root / "software-update-status.json").write_text(
        json.dumps({"state": "idle", "message": "Migrated"}), encoding="utf-8"
    )
    migrated = SoftwareUpdateControl(
        status_root=migrated_root,
        offline=False,
        current_version="v0.1.1",
        trigger=lambda: None,
    )
    assert fresh.automatic is True
    assert migrated.automatic is True


def test_manager_control_only_persists_request_and_offline_denies_trigger(tmp_path: Path) -> None:
    triggers: list[bool] = []
    control = SoftwareUpdateControl(
        status_root=tmp_path / "online",
        offline=False,
        current_version="v0.1.1",
        trigger=lambda: triggers.append(True),
    )
    control.request("check")
    assert triggers == [True]
    assert json.loads(control.request_path.read_text())["action"] == "check"

    offline = SoftwareUpdateControl(
        status_root=tmp_path / "offline-control",
        offline=True,
        current_version="v0.1.1",
        trigger=lambda: triggers.append(False),
    )
    with pytest.raises(SoftwareUpdateError, match="offline mode"):
        offline.request("install")
    assert triggers == [True]

    with (
        software_module._exclusive_update_lock(control.status_root),
        pytest.raises(SoftwareUpdateError, match="already running"),
    ):
        control.request("install")
    assert triggers == [True]


def test_helper_claim_survives_offline_and_is_recovered_without_egress(
    tmp_path: Path, monkeypatch
) -> None:
    status_root = tmp_path / "status"
    status_root.mkdir()
    config = tmp_path / "deploy.env"
    config.write_text("TANGLEARK_RUNTIME_MODE=offline\n", encoding="utf-8")
    (status_root / "software-update-request.json").write_text(
        json.dumps({"action": "check", "explicit": True}), encoding="utf-8"
    )
    (status_root / "software-update-offline.json").write_text(
        json.dumps({"offline": True}), encoding="utf-8"
    )
    run_update_helper(
        project_root=tmp_path,
        status_root=status_root,
        release_root=tmp_path / "software",
        current_version="v0.1.1",
        current_commit="2" * 40,
        config_path=config,
    )
    assert (status_root / "software-update-request.json").exists()
    assert not (status_root / "software-update-processing.json").exists()

    config.write_text("TANGLEARK_RUNTIME_MODE=online\n", encoding="utf-8")
    calls: list[bool] = []
    monkeypatch.setattr(
        software_module.SoftwareUpdater,
        "check",
        lambda _self, *, explicit, install: calls.append(explicit and not install) or {},
    )
    run_update_helper(
        project_root=tmp_path,
        status_root=status_root,
        release_root=tmp_path / "software",
        current_version="v0.1.1",
        current_commit="2" * 40,
        config_path=config,
    )
    assert calls == [True]
    assert not (status_root / "software-update-processing.json").exists()


def test_helper_exits_immediately_after_recovery_with_target_arguments(
    tmp_path: Path, monkeypatch
) -> None:
    status_root = tmp_path / "status"
    status_root.mkdir()
    monkeypatch.setattr(
        upgrade_module,
        "recover_archive_upgrade",
        lambda _root, _initial: {
            "version": "v0.1.1",
            "commit": "2" * 40,
            "installed_at": "2026-12-01T00:00:00+00:00",
        },
    )
    monkeypatch.setattr(
        software_module,
        "SoftwareUpdater",
        lambda **_kwargs: pytest.fail("recovered helper must not construct a network updater"),
    )

    run_update_helper(
        project_root=tmp_path / "failed-v0.1.2-slot",
        status_root=status_root,
        release_root=tmp_path / "software",
        current_version="v0.1.2",
        current_commit="3" * 40,
    )

    status = json.loads((status_root / "software-update-status.json").read_text())
    assert status["state"] == "rolled_back"
    assert status["current_version"] == "v0.1.1"
    assert status["current_sha"] == "2" * 40
    assert status["current_release_date"] == "2026-12-01T00:00:00+00:00"


def test_helper_drains_request_written_while_processing(tmp_path: Path, monkeypatch) -> None:
    status_root = tmp_path / "status"
    status_root.mkdir()
    (status_root / "software-update-request.json").write_text(
        json.dumps({"action": "check", "explicit": True}), encoding="utf-8"
    )
    monkeypatch.setattr(upgrade_module, "recover_archive_upgrade", lambda _root, _initial: None)
    config = tmp_path / "deploy.env"
    config.write_text("TANGLEARK_RUNTIME_MODE=online\n", encoding="utf-8")
    actions: list[bool] = []

    def check(_self, *, explicit: bool, install: bool):
        actions.append(install)
        if len(actions) == 1:
            (status_root / "software-update-request.json").write_text(
                json.dumps({"action": "install", "explicit": True}), encoding="utf-8"
            )
        return {}

    monkeypatch.setattr(software_module.SoftwareUpdater, "check", check)
    monkeypatch.setattr(
        software_module.SoftwareUpdater,
        "automatic_check",
        lambda _self: pytest.fail("explicit drain must not run the timer action"),
    )

    run_update_helper(
        project_root=tmp_path,
        status_root=status_root,
        release_root=tmp_path / "software",
        current_version="v0.1.1",
        current_commit="2" * 40,
        config_path=config,
    )

    assert actions == [False, True]
    assert not (status_root / "software-update-request.json").exists()
    assert not (status_root / "software-update-processing.json").exists()


def test_explicit_check_bypasses_off_and_pins_exact_stable_assets(tmp_path: Path) -> None:
    tag = "v0.1.1"
    assets = []
    for asset_id, name in enumerate(
        (
            f"tangleark-{tag}.tar.gz",
            f"tangleark-{tag}.tar.gz.sha256",
            f"tangleark-{tag}.provenance.json",
        ),
        start=10,
    ):
        assets.append(
            {
                "id": asset_id,
                "name": name,
                "size": 1,
                "digest": "sha256:" + "a" * 64,
                "url": (
                    "https://api.github.com/repos/Jason-Vaughan/TangleArk/"
                    f"releases/assets/{asset_id}"
                ),
            }
        )
    release = {
        "id": 9,
        "tag_name": tag,
        "draft": False,
        "prerelease": False,
        "published_at": "2026-12-10T18:58:35Z",
        "assets": assets,
    }
    calls: list[str] = []

    def transport(url: str, _limit: int) -> bytes:
        calls.append(url)
        return json.dumps(release).encode()

    updater = _updater(tmp_path, transport)
    updater.set_automatic(False)
    status = updater.check(explicit=True)
    assert status["state"] == "current"
    assert status["published_at"] == release["published_at"]
    assert len(calls) == 1


def test_discovery_never_downgrades(tmp_path: Path) -> None:
    tag = "v0.1.1"
    names = (
        f"tangleark-{tag}.tar.gz",
        f"tangleark-{tag}.tar.gz.sha256",
        f"tangleark-{tag}.provenance.json",
    )
    release = {
        "id": 3,
        "tag_name": tag,
        "draft": False,
        "prerelease": False,
        "published_at": "2026-12-10T18:58:35Z",
        "assets": [
            {
                "id": index,
                "name": name,
                "size": 1,
                "digest": "sha256:" + "a" * 64,
                "url": f"https://api.github.com/repos/Jason-Vaughan/TangleArk/releases/assets/{index}",
            }
            for index, name in enumerate(names, start=4)
        ],
    }
    updater = SoftwareUpdater(
        project_root=tmp_path,
        status_root=tmp_path / "status",
        offline=False,
        current_version="v0.2.0",
        current_commit="2" * 40,
        transport=lambda _url, _limit: json.dumps(release).encode(),
    )
    status = updater.check(explicit=True, install=True)
    assert status["state"] == "current"
    assert status["current_version"] == "v0.2.0"


def test_install_authenticates_checksum_provenance_tag_and_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tag = "v0.1.2"
    commit = "3" * 40
    fingerprint = "FEA22F2ABAB00E7DB017556F139A02DEA33E9491"
    archive = b"authenticated archive bytes"
    archive_sha = hashlib.sha256(archive).hexdigest()
    checksum = f"{archive_sha}  tangleark-{tag}.tar.gz\n".encode()
    provenance = json.dumps(
        {
            "schema": "tangleark.release-provenance/1",
            "repository": "Jason-Vaughan/TangleArk",
            "tag": tag,
            "commit": commit,
            "tree": "4" * 40,
            "bundle_sha256": archive_sha,
            "excluded_from_bundle": [".tangleclaw"],
            "integrity": {"algorithm": "sha256", "verified": False},
            "authentication": {
                "status": "verified",
                "fingerprint": fingerprint,
                "reason": "signed tag verified",
            },
        }
    ).encode()
    bodies = {
        f"tangleark-{tag}.tar.gz": archive,
        f"tangleark-{tag}.tar.gz.sha256": checksum,
        f"tangleark-{tag}.provenance.json": provenance,
    }
    assets = []
    downloads: dict[str, bytes] = {}
    for asset_id, (name, body) in enumerate(bodies.items(), start=20):
        url = f"https://api.github.com/repos/Jason-Vaughan/TangleArk/releases/assets/{asset_id}"
        assets.append(
            {
                "id": asset_id,
                "name": name,
                "size": len(body),
                "digest": "sha256:" + hashlib.sha256(body).hexdigest(),
                "url": url,
            }
        )
        downloads[url] = body
    release = json.dumps(
        {
            "id": 19,
            "tag_name": tag,
            "draft": False,
            "prerelease": False,
            "published_at": "2026-12-11T00:00:00Z",
            "assets": assets,
        }
    ).encode()

    def transport(url: str, _limit: int) -> bytes:
        return downloads.get(url, release)

    monkeypatch.setattr(
        upgrade_module,
        "authenticate_release_archive",
        lambda *_args, **_kwargs: (commit, fingerprint),
    )
    activations: list[tuple[str, str]] = []
    monkeypatch.setattr(
        upgrade_module,
        "upgrade_archive",
        lambda _root, _archive, release_tag, release_commit, **_kwargs: activations.append(
            (release_tag, release_commit)
        ),
    )
    updater = _updater(tmp_path, transport)

    status = updater.check(explicit=True, install=True)

    assert status["state"] == "installed"
    assert activations == [(tag, commit)]


def test_authenticated_local_import_needs_no_network(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(software_module.platform, "machine", lambda: "x86_64")
    tag, commit = "v0.1.2", "3" * 40
    fingerprint = "FEA22F2ABAB00E7DB017556F139A02DEA33E9491"
    bundle_root = tmp_path / "bundle"
    bundle_root.mkdir()
    archive = bundle_root / f"tangleark-{tag}.tar.gz"
    wheel_bytes = b"wheel"
    wheel_sha = hashlib.sha256(wheel_bytes).hexdigest()
    image = "example.invalid/runtime@sha256:" + "a" * 64
    source = tmp_path / f"tangleark-{tag}"
    (source / "deploy").mkdir(parents=True)
    (source / "deploy/compose.yaml").write_text(
        f"services:\n  app:\n    image: {image}\n", encoding="utf-8"
    )
    image_id = "sha256:" + "b" * 64
    (source / "deploy/compose.offline.yaml").write_text(
        f"services:\n  app:\n    image: {image_id}\n", encoding="utf-8"
    )
    (source / "uv.lock").write_text(f"sha256:{wheel_sha}\n", encoding="utf-8")
    with tarfile.open(archive, "w:gz") as release_bundle:
        release_bundle.add(source, arcname=source.name)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    checksum = bundle_root / f"{archive.name}.sha256"
    checksum.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    provenance = bundle_root / f"tangleark-{tag}.provenance.json"
    provenance.write_text(
        json.dumps(
            {
                "schema": "tangleark.release-provenance/1",
                "repository": "Jason-Vaughan/TangleArk",
                "tag": tag,
                "commit": commit,
                "tree": "4" * 40,
                "bundle_sha256": digest,
                "excluded_from_bundle": [".tangleclaw"],
                "integrity": {"algorithm": "sha256", "verified": False},
                "authentication": {
                    "status": "verified",
                    "fingerprint": fingerprint,
                    "reason": "signed tag verified",
                },
            }
        ),
        encoding="utf-8",
    )
    events: list[str] = []

    def authenticate(*_args, **kwargs):
        assert re.fullmatch(r"[0-9a-f]{64}", kwargs["offline_manifest_sha256"])
        assert Path(kwargs["source"]) == source_repo.resolve()
        events.append("authenticated")
        return commit, fingerprint

    monkeypatch.setattr(upgrade_module, "authenticate_release_archive", authenticate)
    post_provenance_mutator = [None]

    def verify_provenance(*_args, **_kwargs) -> None:
        events.append("provenance")
        if post_provenance_mutator[0] is not None:
            post_provenance_mutator[0]()

    monkeypatch.setattr(software_module, "_verify_provenance", verify_provenance)
    activated: list[tuple[str, Path, Path, Path, dict[str, str]]] = []
    loaded_paths: tuple[Path, ...] = ()
    retained_paths: tuple[Path, ...] = ()

    def activate(_root, activated_archive, _tag, authenticated_commit, **kwargs) -> None:
        nonlocal retained_paths
        retained_paths = kwargs["offline_image_archives"]
        activated.append(
            (
                authenticated_commit,
                activated_archive,
                kwargs["offline_wheelhouse"],
                kwargs["offline_requirements"],
                kwargs["offline_image_plan"],
            )
        )

    monkeypatch.setattr(upgrade_module, "upgrade_archive", activate)
    source_repo = tmp_path / "signed-tag.bundle"
    source_repo.write_bytes(b"signed tag bundle")
    (bundle_root / "wheels").mkdir()
    (bundle_root / "wheels/dependency.whl").write_bytes(wheel_bytes)
    requirements = bundle_root / "requirements.lock"
    requirements_bytes = b"dependency==1 --hash=sha256:" + wheel_sha.encode() + b"\n"
    requirements.write_bytes(requirements_bytes)
    (bundle_root / "images").mkdir()
    (bundle_root / "images/runtime.tar").write_bytes(b"oci")
    roles = {
        archive.name: "archive",
        checksum.name: "checksum",
        provenance.name: "provenance",
        requirements.name: "requirements",
        "wheels/dependency.whl": "wheel",
        "images/runtime.tar": "image",
    }
    files = []
    for relative, role in roles.items():
        path = bundle_root / relative
        entry = {
            "path": relative,
            "role": role,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "size": path.stat().st_size,
        }
        if role == "image":
            entry.update(service="app", identity=image, image_id=image_id)
        files.append(entry)
    (bundle_root / "offline-bundle.manifest.json").write_text(
        json.dumps(
            {
                "schema": "tangleark.offline-update-bundle/2",
                "tag": tag,
                "architecture": "amd64",
                "files": files,
            }
        ),
        encoding="utf-8",
    )

    def load(images):
        nonlocal loaded_paths
        loaded_paths = tuple(image.path for image in images)
        events.append("images-loaded")
        return {"app": image_id}

    monkeypatch.setattr(software_module, "_load_offline_images", load)

    import_local_release(
        project_root=tmp_path,
        status_root=tmp_path / "status",
        release_root=tmp_path / "software",
        archive=archive,
        checksum=checksum,
        provenance=provenance,
        source_repo=source_repo,
        trust_key=tmp_path / "trust" / "release-signing-key.asc",
        tag=tag,
        bundle_root=bundle_root,
    )

    assert len(activated) == 1
    activated_commit, staged_archive, staged_wheels, staged_requirements, image_plan = activated[0]
    assert activated_commit == commit
    assert image_plan == {"app": image_id}
    staged_root = staged_archive.parent
    assert staged_root.name.startswith(".authenticated-bundle-")
    assert staged_root != bundle_root
    assert staged_wheels == staged_root / "wheels"
    assert staged_requirements == staged_root / "requirements.lock"
    assert events == ["authenticated", "provenance", "images-loaded"]
    assert retained_paths == loaded_paths
    assert loaded_paths
    assert all(path.parent == staged_root / "images" for path in loaded_paths)
    assert all(not path.exists() for path in loaded_paths)
    assert not staged_archive.exists()
    status = json.loads((tmp_path / "status/software-update-status.json").read_text())
    assert status["state"] == "installed"

    monkeypatch.setattr(
        software_module,
        "_load_offline_images",
        lambda _images: pytest.fail("changed external bytes must never reach Docker"),
    )
    monkeypatch.setattr(
        upgrade_module,
        "upgrade_archive",
        lambda *_args, **_kwargs: pytest.fail(
            "changed external bytes must never reach extraction, uv, or retention"
        ),
    )

    def reject_post_auth_mutation(mutator) -> None:
        post_provenance_mutator[0] = mutator
        with pytest.raises(SoftwareUpdateError, match="changed after authentication"):
            import_local_release(
                project_root=tmp_path,
                status_root=tmp_path / "status",
                release_root=tmp_path / "software",
                archive=archive,
                checksum=checksum,
                provenance=provenance,
                source_repo=source_repo,
                trust_key=tmp_path / "trust/release-signing-key.asc",
                tag=tag,
                bundle_root=bundle_root,
            )
        post_provenance_mutator[0] = None
        assert not list((tmp_path / "status").glob(".authenticated-bundle-*"))

    archive_bytes = archive.read_bytes()
    reject_post_auth_mutation(lambda: archive.write_bytes(b"x" * len(archive_bytes)))
    archive.write_bytes(archive_bytes)

    image_archive = bundle_root / "images/runtime.tar"
    reject_post_auth_mutation(lambda: image_archive.write_bytes(b"bad"))
    image_archive.write_bytes(b"oci")

    wheel = bundle_root / "wheels/dependency.whl"
    reject_post_auth_mutation(
        lambda: (
            requirements.write_bytes(b"x" * len(requirements_bytes)),
            wheel.write_bytes(b"x" * len(wheel_bytes)),
        )
    )
    requirements.write_bytes(requirements_bytes)
    wheel.write_bytes(wheel_bytes)

    reject_post_auth_mutation(lambda: wheel.write_bytes(b"x" * len(wheel_bytes)))
    wheel.write_bytes(wheel_bytes)

    manifest_path = bundle_root / "offline-bundle.manifest.json"
    manifest_bytes = manifest_path.read_bytes()

    requirements.write_bytes(b"changed after manifest creation")
    with pytest.raises(SoftwareUpdateError, match="payload changed"):
        software_module._validate_offline_bundle(bundle_root, archive, checksum, provenance, tag)
    requirements.write_bytes(requirements_bytes)

    manifest = json.loads(manifest_bytes)
    next(entry for entry in manifest["files"] if entry["path"] == requirements.name)["role"] = (
        "wheel"
    )
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(SoftwareUpdateError, match="role is invalid"):
        software_module._validate_offline_bundle(bundle_root, archive, checksum, provenance, tag)
    manifest_path.write_bytes(manifest_bytes)

    manifest = json.loads(manifest_bytes)
    next(entry for entry in manifest["files"] if entry["role"] == "image")["image_id"] = (
        "sha256:" + "c" * 64
    )
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(SoftwareUpdateError, match="OCI payloads are incomplete"):
        software_module._validate_offline_bundle(bundle_root, archive, checksum, provenance, tag)
    manifest_path.write_bytes(manifest_bytes)

    manifest = json.loads(manifest_bytes)
    image_entry = next(entry for entry in manifest["files"] if entry["role"] == "image")
    image_entry["image_id"] = "sha256:invalid"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(SoftwareUpdateError, match="role is invalid"):
        software_module._validate_offline_bundle(bundle_root, archive, checksum, provenance, tag)
    manifest_path.write_bytes(manifest_bytes)

    manifest = json.loads(manifest_bytes)
    next(entry for entry in manifest["files"] if entry["role"] == "image")["service"] = "other"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(SoftwareUpdateError, match="OCI payloads are incomplete"):
        software_module._validate_offline_bundle(bundle_root, archive, checksum, provenance, tag)
    manifest_path.write_bytes(manifest_bytes)

    requirements.unlink()
    with pytest.raises(SoftwareUpdateError, match="requirements are missing"):
        software_module._validate_offline_bundle(bundle_root, archive, checksum, provenance, tag)
    external_requirements = tmp_path / "external-requirements.lock"
    external_requirements.write_bytes(requirements_bytes)
    requirements.symlink_to(external_requirements)
    with pytest.raises(SoftwareUpdateError, match="requirements are missing"):
        software_module._validate_offline_bundle(bundle_root, archive, checksum, provenance, tag)
    requirements.unlink()
    requirements.write_bytes(requirements_bytes)

    with pytest.raises(SoftwareUpdateError, match="outside the offline payload"):
        import_local_release(
            project_root=tmp_path,
            status_root=tmp_path / "status",
            release_root=tmp_path / "software",
            archive=archive,
            checksum=checksum,
            provenance=provenance,
            source_repo=archive,
            trust_key=tmp_path / "trust" / "release-signing-key.asc",
            tag=tag,
            bundle_root=bundle_root,
        )
    inserted_tag = bundle_root / "signed-tag.bundle"
    inserted_tag.write_bytes(b"must remain a separate release asset")
    with pytest.raises(SoftwareUpdateError, match="extras"):
        software_module._validate_offline_bundle(bundle_root, archive, checksum, provenance, tag)
    inserted_tag.unlink()
    monkeypatch.setattr(software_module.platform, "machine", lambda: "aarch64")
    with pytest.raises(SoftwareUpdateError, match="requires an x86_64/amd64 host"):
        software_module._validate_offline_bundle(bundle_root, archive, checksum, provenance, tag)
    monkeypatch.setattr(software_module.platform, "machine", lambda: "x86_64")
    (bundle_root / "wheels/extra.whl").write_bytes(b"extra")
    with pytest.raises(SoftwareUpdateError, match="extras"):
        software_module._validate_offline_bundle(bundle_root, archive, checksum, provenance, tag)


def test_missing_or_invalid_runtime_mode_is_fail_closed_without_manager(
    tmp_path: Path, monkeypatch
) -> None:
    status = tmp_path / "status"
    status.mkdir()
    (status / "software-update-request.json").write_text(
        json.dumps({"action": "check", "explicit": True}), encoding="utf-8"
    )
    config = tmp_path / "deploy.env"
    config.write_text("TANGLEARK_RUNTIME_MODE=corrupt\n", encoding="utf-8")
    monkeypatch.setattr(
        software_module.SoftwareUpdater,
        "check",
        lambda *_args, **_kwargs: pytest.fail("fail-closed mode must make zero egress"),
    )

    run_update_helper(
        project_root=tmp_path,
        status_root=status,
        release_root=tmp_path / "software",
        current_version="v0.1.1",
        current_commit="2" * 40,
        config_path=config,
    )
    config.unlink()
    run_update_helper(
        project_root=tmp_path,
        status_root=status,
        release_root=tmp_path / "software",
        current_version="v0.1.1",
        current_commit="2" * 40,
        config_path=config,
    )
    assert (status / "software-update-request.json").exists()


def test_offline_control_allows_only_explicit_authenticated_rollback(tmp_path: Path) -> None:
    control = SoftwareUpdateControl(
        status_root=tmp_path / "status",
        offline=True,
        current_version="v0.2.0",
        current_commit="4" * 40,
        trigger=lambda: None,
    )
    control.request("rollback")
    request = json.loads(control.request_path.read_text(encoding="utf-8"))
    assert request["action"] == "rollback"
    with pytest.raises(SoftwareUpdateError, match="offline mode"):
        control.request("check")


def test_oci_bundle_load_and_digest_inspection_use_local_subprocess_only(
    tmp_path: Path, monkeypatch
) -> None:
    image = "example.invalid/runtime@sha256:" + "a" * 64
    image_id = "sha256:" + "b" * 64
    image_archive = tmp_path / "runtime.tar"
    image_archive.write_bytes(b"local OCI archive")
    tools = tmp_path / "tools"
    tools.mkdir()
    log = tmp_path / "commands.log"
    docker = tools / "docker"
    docker.write_text(
        '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$TANGLEARK_TEST_LOG"\n'
        'if [ "$1 $2" = "image inspect" ]; then printf \'%s amd64\\n\' "$5"; fi\n',
        encoding="utf-8",
    )
    docker.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("TANGLEARK_TEST_LOG", str(log))

    plan = software_module._load_offline_images(
        (
            software_module._OfflineImage(
                image_archive,
                "app",
                image,
                image_id,
                hashlib.sha256(image_archive.read_bytes()).hexdigest(),
                image_archive.stat().st_size,
            ),
        )
    )

    commands = log.read_text(encoding="utf-8")
    assert f"load --input {image_archive}" in commands
    assert f"image inspect --format {{{{.Id}}}} {{{{.Architecture}}}} {image_id}" in commands
    assert plan == {"app": image_id}


def test_oci_loader_rejects_a_loaded_id_or_architecture_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    image_archive = tmp_path / "runtime.tar"
    image_archive.write_bytes(b"local OCI archive")
    image_id = "sha256:" + "b" * 64
    image = software_module._OfflineImage(
        image_archive,
        "app",
        "example.invalid/runtime@sha256:" + "a" * 64,
        image_id,
        hashlib.sha256(image_archive.read_bytes()).hexdigest(),
        image_archive.stat().st_size,
    )
    monkeypatch.setattr(software_module.shutil, "which", lambda _name: "/usr/bin/docker")

    def run(arguments, **_kwargs):
        output = "" if "load" in arguments else f"{image_id} arm64\n"
        return subprocess.CompletedProcess(arguments, 0, stdout=output, stderr="")

    monkeypatch.setattr(software_module.subprocess, "run", run)

    with pytest.raises(SoftwareUpdateError, match="ID or architecture"):
        software_module._load_offline_images((image,))


def test_verified_copy_rejects_post_auth_mutation_before_consumers_receive_a_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    external = tmp_path / "bundle/images/runtime.tar"
    external.parent.mkdir(parents=True)
    authenticated = b"authenticated OCI bytes"
    external.write_bytes(authenticated)
    external.write_bytes(b"x" * len(authenticated))
    destination = tmp_path / "status/staged/runtime.tar"
    destination.parent.mkdir(parents=True)

    with pytest.raises(SoftwareUpdateError, match="changed after authentication"):
        software_module._copy_verified_regular(
            external,
            destination,
            expected_size=len(authenticated),
            expected_sha256=hashlib.sha256(authenticated).hexdigest(),
        )

    assert destination.exists()
    assert destination.read_bytes() != authenticated


@pytest.mark.parametrize("current", ["v0.1.2", "v0.2.0"])
def test_ordinary_import_rejects_replay_and_downgrade_before_artifact_use(
    tmp_path: Path, current: str
) -> None:
    with pytest.raises(SoftwareUpdateError, match="replay or downgrade"):
        import_local_release(
            project_root=tmp_path,
            status_root=tmp_path / "status",
            release_root=tmp_path / "software",
            archive=tmp_path / "missing.tar.gz",
            checksum=tmp_path / "missing.sha256",
            provenance=tmp_path / "missing.json",
            source_repo=tmp_path / "missing.bundle",
            trust_key=tmp_path / "missing.asc",
            tag="v0.1.2",
            current_version=current,
            bundle_root=tmp_path / "missing",
        )
