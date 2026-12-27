"""Security-boundary tests for the separate operator listener."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import sys
import threading
import time
from dataclasses import replace
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
import yaml

import tangleark.library as library_module
import tangleark.manager as manager_module
from tangleark.fetch import AcquisitionError, AcquisitionPolicyError, AcquisitionResult
from tangleark.library import active_version, inventory
from tangleark.manager import (
    UNTRUSTED_CORPUS_BOUNDARY,
    ManagerConfig,
    ManagerError,
    ManagerState,
    _handler,
    _manager_html,
    _normalize_host_header,
    _publish_browser_manager_config,
    _verify_catalog_snapshot,
    parse_reload_command,
    serve,
)

ROOT = Path(__file__).parents[1]
TOKEN = "a" * 32
REQUEST_ID = "b" * 43


def _tiny_registry(tmp_path: Path, payload: bytes = b"tiny approved zim") -> Path:
    """Create a reviewed registry entry whose declared size fits a unit fixture."""
    registry = yaml.safe_load((ROOT / "collections.yaml").read_text(encoding="utf-8"))
    collection = next(item for item in registry["collections"] if item["id"] == "practical_cooking")
    registry["collections"] = [collection]
    registry["categories"] = [
        item for item in registry["categories"] if item["id"] == collection["category_id"]
    ]
    collection["size_bytes"] = len(payload)
    path = tmp_path / "tiny-collections.yaml"
    path.write_text(yaml.safe_dump(registry, sort_keys=False), encoding="utf-8")
    return path


def _valid_zimcheck_result() -> SimpleNamespace:
    """Return bounded pinned-check evidence for local-import unit tests."""
    report = '{"checks":[],"status":true,"zimcheck_version":"3.8.0"}\n'
    return SimpleNamespace(
        version="3.8.0",
        report_json=report,
        report_sha256=hashlib.sha256(report.encode()).hexdigest(),
        checks=(),
        all_checks_status=True,
        internal_link_entries=0,
        internal_links=0,
        internal_link_articles=0,
        redundant_entries=0,
    )


def _manager_config(tmp_path: Path, **overrides) -> ManagerConfig:
    values = {
        "registry_path": ROOT / "collections.yaml",
        "archive_root": tmp_path / "archive",
        "staging_root": tmp_path / "staging",
        "status_path": tmp_path / "status" / "update.json",
        "audit_path": tmp_path / "status" / "audit.jsonl",
    }
    values.update(overrides)
    return ManagerConfig(**values)


def test_settings_explains_complete_software_update_and_rollback_status() -> None:
    assert "Restore authenticated previous release" in manager_module._MANAGER_HTML
    for phrase in (
        "State:",
        "Current installed release:",
        "Installed release date:",
        "Available version:",
        "Last checked:",
        "Last result:",
        "Rollback outcome:",
    ):
        assert phrase in manager_module._MANAGER_JS
    assert "/api/software-updates/rollback" in manager_module._MANAGER_JS
    assert "softwareAutomatic.disabled=false" in manager_module._MANAGER_JS
    assert "Offline mode overrides the saved Automatic" in manager_module._MANAGER_JS


def test_settings_keeps_only_immediately_usable_software_update_controls() -> None:
    html = manager_module._MANAGER_HTML
    script = manager_module._MANAGER_JS

    assert "<h1>Settings</h1>" in html
    assert 'id="settings-auth"' not in html
    assert 'id="software-updates"' in html
    assert 'type="password"' not in html
    assert "unlock" not in html.lower()
    assert "/api/auth/" not in script
    for removed_id in (
        "first-library",
        "protected-settings",
        "libraries",
        "check-updates",
        "cancel",
        "operation",
        "operation-progress",
    ):
        assert f'id="{removed_id}"' not in html
    assert "/api/libraries" not in script
    assert "/api/onboarding" not in script


def test_settings_credits_visual_works_with_a_safe_external_link() -> None:
    html = manager_module._MANAGER_HTML

    header = html.split("<nav ", 1)[1].split("</nav>", 1)[0]
    assert html.count("Brought to you by") == 1
    assert header.index('class="brand"') < header.index("Brought to you by")
    assert 'href="https://visualworksllc.com/"' in header
    assert 'href="https://visualworksllc.com/"' in html
    assert 'target="_blank"' in html
    assert 'rel="noopener noreferrer"' in html
    assert 'referrerpolicy="no-referrer"' in html


def test_settings_links_back_to_the_public_https_library(tmp_path: Path) -> None:
    config = _manager_config(
        tmp_path,
        manager_origin="https://ark.example.test:8443",
        browser_manager_url="https://ark.example.test:8443/settings/",
        archive_origin="http://127.0.0.1:8080",
        archive_host_header="content.ark.example.test:8443",
    )

    html = _manager_html(config)

    assert 'class="brand"' in html
    assert 'href="https://ark.example.test:8443/"' in html
    assert 'href="https://ark.example.test:8443/#help-content"' in html
    assert 'aria-label="Back to TangleArk home"' in html
    assert 'aria-current="page"' in html
    assert ">Help</a>" in html
    assert manager_module._LIBRARY_URL_MARKER not in html
    assert 'href="/settings/manager.css"' in html
    assert 'src="/settings/manager.js"' in html
    assert "'/settings/api/software-updates/check'" in manager_module._manager_js(config)


def test_settings_links_back_to_the_local_archive_origin(tmp_path: Path) -> None:
    config = _manager_config(
        tmp_path,
        archive_origin="http://127.0.0.1:8080",
        archive_host_header="localhost",
    )

    assert 'href="http://127.0.0.1:8080/"' in _manager_html(config)


def test_settings_preview_watermark_is_explicit_and_escaped(tmp_path: Path) -> None:
    config = _manager_config(tmp_path, preview_label="MVP Preview <candidate>")

    html = _manager_html(config)

    assert 'class="preview-watermark"' in html
    assert "MVP Preview &lt;candidate&gt;" in html
    assert "MVP Preview <candidate>" not in html
    assert manager_module._PREVIEW_MARKER not in html
    assert 'class="preview-watermark"' not in _manager_html(
        _manager_config(tmp_path, preview_label=None)
    )


def test_browser_manager_config_requires_an_explicit_matching_secure_origin(tmp_path: Path) -> None:
    config = _manager_config(
        tmp_path,
        manager_origin="https://manager.example.com:443",
        browser_manager_url="https://manager.example.com/settings/",
        archive_host_header="archive.example.com",
        release_tag="v0.1.2",
    )

    _publish_browser_manager_config(config)

    published = json.loads(config.status_path.with_name("manager.json").read_text(encoding="utf-8"))
    assert published == {
        "schema": 3,
        "available": True,
        "settings_url": "https://manager.example.com/settings/",
        "release_version": "v0.1.2",
    }
    serialized = config.status_path.with_name("manager.json").read_text()
    assert TOKEN not in serialized
    assert "csrf" not in serialized.lower()


def test_browser_manager_config_allows_a_distinct_reader_effective_port(
    tmp_path: Path,
) -> None:
    config = _manager_config(
        tmp_path,
        manager_origin="https://manager.example.com:8443",
        browser_manager_url="https://manager.example.com:8443/settings/",
        archive_host_header="manager.example.com",
    )

    _publish_browser_manager_config(config)

    assert json.loads(config.status_path.with_name("manager.json").read_text()) == {
        "schema": 3,
        "available": True,
        "settings_url": "https://manager.example.com:8443/settings/",
        "release_version": None,
    }


def test_browser_manager_config_rejects_reader_same_origin_publication(tmp_path: Path) -> None:
    config = _manager_config(
        tmp_path,
        manager_origin="https://manager.example.com",
        browser_manager_url="https://manager.example.com/settings/",
        archive_host_header="manager.example.com",
    )

    _publish_browser_manager_config(config)

    assert json.loads(config.status_path.with_name("manager.json").read_text()) == {
        "schema": 3,
        "available": False,
        "settings_url": None,
        "release_version": None,
    }


def test_browser_manager_config_allows_an_explicit_matching_loopback_http_origin(
    tmp_path: Path,
) -> None:
    config = _manager_config(
        tmp_path,
        manager_origin="http://127.0.0.1:8081",
        browser_manager_url="http://127.0.0.1:8081",
    )

    _publish_browser_manager_config(config)

    assert json.loads(config.status_path.with_name("manager.json").read_text()) == {
        "schema": 3,
        "available": True,
        "settings_url": "http://127.0.0.1:8081/",
        "release_version": None,
    }


@pytest.mark.parametrize(
    ("manager_origin", "browser_manager_url"),
    [
        ("http://manager.example.com", "http://manager.example.com/"),
        ("https://manager.example.com", "https://user:secret@manager.example.com/"),
        ("https://manager.example.com", "https://manager.example.com/settings"),
        ("https://manager.example.com", "https://manager.example.com/?token=secret"),
        ("https://manager.example.com", "https://manager.example.com/#private"),
        ("https://manager.example.com", "https://different.example.com/"),
        ("https://manager.example.com:bad", "https://manager.example.com:bad/"),
        ("https://manager.example.com", "https://[::1"),
    ],
)
def test_invalid_browser_manager_config_publishes_only_unavailable(
    manager_origin: str,
    browser_manager_url: str,
    tmp_path: Path,
) -> None:
    config = _manager_config(
        tmp_path,
        manager_origin=manager_origin,
        browser_manager_url=browser_manager_url,
    )

    _publish_browser_manager_config(config)

    assert json.loads(config.status_path.with_name("manager.json").read_text()) == {
        "schema": 3,
        "available": False,
        "settings_url": None,
        "release_version": None,
    }


@pytest.mark.parametrize(
    "browser_manager_url",
    [
        "",
        " https://manager.example.com/",
        "https://manager.example.com/ ",
        "\thttps://manager.example.com/",
        "https://manager.example.com/\n",
        "https://manager.example.com/\r",
        "https://manager.example.com/\x00",
        "https://manager.example.com/\x01",
        "https://manager.example.com/\x1f",
        "https://manager.example.com/\x7f",
    ],
)
def test_raw_invalid_browser_manager_url_fails_closed_before_parsing(
    browser_manager_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _manager_config(
        tmp_path,
        manager_origin="https://manager.example.com",
        browser_manager_url=browser_manager_url,
    )

    def unexpected_urlsplit(value: str):
        pytest.fail(f"raw invalid browser manager URL reached urlsplit: {value!r}")

    monkeypatch.setattr(manager_module, "urlsplit", unexpected_urlsplit)

    _publish_browser_manager_config(config)

    serialized = config.status_path.with_name("manager.json").read_text()
    assert json.loads(serialized) == {
        "schema": 3,
        "available": False,
        "settings_url": None,
        "release_version": None,
    }
    assert "manager.example.com" not in serialized


def test_public_manager_status_exposes_unavailable_without_a_configured_origin(
    tmp_path: Path,
) -> None:
    config = _manager_config(tmp_path)

    _publish_browser_manager_config(config)

    assert json.loads(config.status_path.with_name("manager.json").read_text()) == {
        "schema": 3,
        "available": False,
        "settings_url": None,
        "release_version": None,
    }


def _snapshot(root: Path, version: str, key: str = "fixture") -> Path:
    directory = root / key / version
    directory.mkdir(parents=True, exist_ok=True)
    archive = directory / f"fixture_{version}.zim"
    archive.write_bytes(version.encode())
    report = b'{"status":"verified"}\n'
    (directory / "zimcheck-report.json").write_bytes(report)
    (directory / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "collection_id": key,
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


def _state(tmp_path: Path, reload_callback) -> ManagerState:
    archive = tmp_path / "archive"
    archive.mkdir()
    return ManagerState(
        ManagerConfig(
            registry_path=ROOT / "collections.yaml",
            archive_root=archive,
            staging_root=tmp_path / "staging",
            status_path=tmp_path / "status.json",
            audit_path=tmp_path / "audit.jsonl",
            reload_callback=reload_callback,
        )
    )


def _kiwix_catalog(*book_ids: str) -> bytes:
    entries = "".join(
        f'<entry><title>{book_id}</title><link type="text/html" href="/content/{book_id}"/></entry>'
        for book_id in book_ids
    )
    return f'<feed xmlns="http://www.w3.org/2005/Atom">{entries}</feed>'.encode()


@pytest.fixture
def manager_server(tmp_path: Path):
    state = ManagerState(
        ManagerConfig(
            registry_path=ROOT / "collections.yaml",
            archive_root=tmp_path / "archive",
            staging_root=tmp_path / "staging",
            status_path=tmp_path / "status.json",
            audit_path=tmp_path / "audit.jsonl",
            manager_origin="http://127.0.0.1:8081",
        )
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    state.config = replace(state.config, manager_origin=f"http://127.0.0.1:{server.server_port}")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_manager_status_is_directly_readable_without_credentials(manager_server: str) -> None:
    with urlopen(f"{manager_server}/api/status") as response:
        assert json.load(response)["release"]["version"] == "Unknown"


def test_first_library_onboarding_is_public_and_strictly_bounded(
    manager_server: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def reject_archive_catalog(*_args: object, **_kwargs: object) -> list[dict[str, object]]:
        raise AssertionError("public onboarding must not inspect installed archives")

    monkeypatch.setattr(manager_module, "catalog", reject_archive_catalog)
    with urlopen(f"{manager_server}/api/onboarding") as response:
        payload = json.load(response)

    assert payload == {
        "demo_available": True,
        "library": {
            "id": "wikipedia_en_all_maxi",
            "name": "English Wikipedia (full, with images)",
            "description": (
                "Complete English Wikipedia with images for offline browsing and full-text search."
            ),
            "version": "2026-08",
            "size_bytes": 127_418_087_648,
        },
    }
    assert "source" not in payload["library"]
    assert "installed" not in payload["library"]


def test_catalog_is_directly_readable(manager_server: str) -> None:
    with urlopen(f"{manager_server}/api/libraries") as response:
        payload = json.load(response)
    assert payload["libraries"][0]["id"] == "wikipedia_en_all_maxi"
    assert payload["libraries"][0]["category"]["name"] == "Knowledge Archival"
    pending = [
        library for library in payload["libraries"] if library["install_status"] == "review_pending"
    ]
    assert len(pending) == 3
    assert all(not library["enabled"] for library in pending)
    cooking = next(
        library for library in payload["libraries"] if library["id"] == "practical_cooking"
    )
    assert cooking["enabled"] is True
    assert cooking["source"]["url_pattern"].startswith("https://download.kiwix.org/zim/zimit/")
    assert cooking["license"]["spdx"] == "Unlicense"
    assert cooking["attribution"]


def test_status_reports_local_capacity_without_sharing_controls(manager_server: str) -> None:
    with urlopen(f"{manager_server}/api/status") as response:
        raw = response.read().decode()
        payload = json.loads(raw)

    assert payload["capacity"]["free_bytes"] > 0
    assert payload["capacity"]["configured_budget_bytes"] == 900_000_000_000
    assert "share" not in payload
    assert "/api/share" not in raw


def test_public_library_projection_is_reviewed_bounded_and_contains_no_private_state(
    tmp_path: Path,
) -> None:
    payload = b"tiny approved zim"
    config = _manager_config(
        tmp_path,
        registry_path=_tiny_registry(tmp_path, payload),
        manager_origin="https://ark.example.test",
        browser_manager_url="https://ark.example.test/settings/",
        archive_host_header="content.ark.example.test",
    )
    ManagerState(config)

    projection = json.loads(
        config.status_path.with_name("libraries.json").read_text(encoding="utf-8")
    )

    assert projection["schema"] == 1
    assert projection["settings"] == {"available": True, "url": "/settings/"}
    assert projection["capabilities"]["local_library_import"] == {
        "contract_version": 1,
        "enabled": True,
    }
    assert projection["libraries"] == [
        {
            "id": "practical_cooking",
            "identity": "based.cooking_en_all",
            "version": "2026-11",
            "name": "Practical Cooking",
            "description": (
                "A compact recipe collection for practical meal planning and preparation."
            ),
            "size_bytes": len(payload),
            "category": {"id": "emergency_preparedness", "name": "Emergency Preparedness"},
            "update_frequency": "irregular",
            "license": "The Unlicense",
            "attribution": (
                "Based Cooking contributors; source content is released into the public domain "
                "under The Unlicense."
            ),
        }
    ]
    assert not {
        "source",
        "checksum",
        "installed",
        "active_version",
        "operation",
        "path",
    }.intersection(projection | projection["libraries"][0])


def test_local_import_streams_validates_adopts_activates_and_cleans_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"tiny approved zim"
    identity = "based.cooking_en_all"
    version = "2026-11"
    monkeypatch.setattr(
        manager_module,
        "validate_with_zimcheck",
        lambda *args, **kwargs: _valid_zimcheck_result(),
    )
    monkeypatch.setattr(
        manager_module,
        "urlopen",
        lambda *_args, **_kwargs: pytest.fail("local import must make no external request"),
    )
    state = ManagerState(
        _manager_config(
            tmp_path,
            registry_path=_tiny_registry(tmp_path, payload),
            reload_callback=lambda: _kiwix_catalog(f"{identity}_{version}"),
        )
    )
    spec = state.import_spec("practical_cooking", version, len(payload))
    directory = state.begin_import(spec, REQUEST_ID)

    state.receive_import(spec, io.BytesIO(payload), directory)
    deadline = time.monotonic() + 5
    while state.operation.state == "running" and time.monotonic() < deadline:
        time.sleep(0.01)

    assert state.operation.state == "succeeded"
    assert state.operation.received_bytes == len(payload)
    assert state.operation.phase == "catalog-proof"
    assert active_version(state.config.archive_root, identity) == version
    snapshot = state.config.archive_root / identity / version
    assert snapshot.stat().st_mode & 0o777 == 0o755
    assert next(snapshot.glob("*.zim")).read_bytes() == payload
    assert not list(state.config.staging_root.glob(".local-import-*"))
    with pytest.raises(ManagerError, match="already has an installed snapshot"):
        state.import_spec("practical_cooking", version, len(payload))


def test_local_import_rejects_short_body_and_removes_owned_staging(tmp_path: Path) -> None:
    payload = b"tiny approved zim"
    state = ManagerState(_manager_config(tmp_path, registry_path=_tiny_registry(tmp_path, payload)))
    spec = state.import_spec("practical_cooking", "2026-11", len(payload))
    directory = state.begin_import(spec, REQUEST_ID)

    with pytest.raises(ManagerError, match="ended before") as error:
        state.receive_import(spec, io.BytesIO(payload[:-1]), directory)
    state.abort_import(directory, error.value)

    assert state.operation.state == "failed"
    assert state.operation.error_code == "upload_interrupted"
    assert not directory.exists()


def test_local_import_invalid_archive_fails_without_publish_or_residue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"not a zim archive"
    monkeypatch.setattr(
        manager_module,
        "validate_with_zimcheck",
        lambda *args, **kwargs: (_ for _ in ()).throw(AcquisitionError("hostile output")),
    )
    state = ManagerState(_manager_config(tmp_path, registry_path=_tiny_registry(tmp_path, payload)))
    spec = state.import_spec("practical_cooking", "2026-11", len(payload))
    directory = state.begin_import(spec, REQUEST_ID)
    state.receive_import(spec, io.BytesIO(payload), directory)
    deadline = time.monotonic() + 5
    while state.operation.state == "running" and time.monotonic() < deadline:
        time.sleep(0.01)

    assert state.operation.state == "failed"
    assert state.operation.detail == "local library validation failed"
    assert state.operation.error_code == "import_validation_failed"
    assert not list(state.config.archive_root.glob("**/*.zim"))
    assert not list(state.config.staging_root.glob(".local-import-*"))


def test_local_import_cancel_during_receive_is_retryable_and_cleans(tmp_path: Path) -> None:
    payload = b"tiny approved zim"
    state = ManagerState(_manager_config(tmp_path, registry_path=_tiny_registry(tmp_path, payload)))
    spec = state.import_spec("practical_cooking", "2026-11", len(payload))
    directory = state.begin_import(spec, REQUEST_ID)
    state.cancel_requested.set()

    with pytest.raises(manager_module.AcquisitionCancelled) as error:
        state.receive_import(spec, io.BytesIO(payload), directory)
    state.abort_import(directory, error.value)

    assert state.operation.state == "cancelled"
    assert state.operation.retryable is True
    assert not directory.exists()


def test_cancel_requires_exact_current_operation_id_and_rejects_stale_tab(
    tmp_path: Path,
) -> None:
    payload = b"tiny approved zim"
    state = ManagerState(_manager_config(tmp_path, registry_path=_tiny_registry(tmp_path, payload)))
    spec = state.import_spec("practical_cooking", "2026-11", len(payload))
    first = state.begin_import(spec, "c" * 43)
    stale_id = state.operation.operation_id
    assert isinstance(stale_id, str) and len(stale_id) == 43
    state.abort_import(first, AcquisitionError("interrupted"))
    second = state.begin_import(spec, "d" * 43)
    current_id = state.operation.operation_id
    assert isinstance(current_id, str) and current_id != stale_id

    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    origin = f"http://127.0.0.1:{server.server_port}"
    state.config = replace(state.config, manager_origin=origin)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:

        def cancel(operation_id: object) -> tuple[int, dict[str, object]]:
            request = Request(
                f"{origin}/api/libraries/cancel",
                data=json.dumps({"operation_id": operation_id}).encode(),
                method="POST",
                headers={
                    "Authorization": f"Bearer {TOKEN}",
                    "Content-Type": "application/json",
                    "Origin": origin,
                    "X-TangleArk-CSRF": TOKEN,
                },
            )
            try:
                with urlopen(request) as response:
                    return response.status, json.load(response)
            except HTTPError as error:
                return error.code, json.load(error)

        status, body = cancel("invalid")
        assert status == 400
        assert body["error"] == "a valid operation_id is required"
        assert not state.cancel_requested.is_set()

        status, body = cancel(stale_id)
        assert status == 409
        assert body["operation"]["operation_id"] == current_id
        assert body["operation"]["state"] == "running"
        assert not state.cancel_requested.is_set()

        status, body = cancel(current_id)
        assert status == 202
        assert body["operation"]["operation_id"] == current_id
        assert state.cancel_requested.is_set()
    finally:
        state.abort_import(second, manager_module.AcquisitionCancelled("cancelled"))
        server.shutdown()
        server.server_close()
        thread.join()

    assert state.operation.operation_id == current_id
    assert state.operation.state == "cancelled"


def test_import_client_abort_after_receipt_does_not_cancel_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"tiny approved zim"
    identity = "based.cooking_en_all"
    version = "2026-11"
    validation_started = threading.Event()
    release_validation = threading.Event()

    def blocking_validation(*args, **kwargs):
        validation_started.set()
        assert release_validation.wait(timeout=5)
        return _valid_zimcheck_result()

    monkeypatch.setattr(manager_module, "validate_with_zimcheck", blocking_validation)
    state = ManagerState(
        _manager_config(
            tmp_path,
            registry_path=_tiny_registry(tmp_path, payload),
            reload_callback=lambda: _kiwix_catalog(f"{identity}_{version}"),
        )
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    origin = f"http://127.0.0.1:{server.server_port}"
    state.config = replace(state.config, manager_origin=origin)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port)
    try:
        connection.putrequest("POST", "/api/libraries/import")
        connection.putheader("Authorization", f"Bearer {TOKEN}")
        connection.putheader("Origin", origin)
        connection.putheader("X-TangleArk-CSRF", TOKEN)
        connection.putheader("Content-Type", "application/octet-stream")
        connection.putheader("Content-Length", str(len(payload)))
        connection.putheader("X-TangleArk-Collection-Id", "practical_cooking")
        connection.putheader("X-TangleArk-Version", version)
        connection.putheader("X-TangleArk-Request-Id", REQUEST_ID)
        connection.endheaders(payload)
        connection.close()

        assert validation_started.wait(timeout=5)
        status_request = Request(
            f"{origin}/api/status", headers={"Authorization": f"Bearer {TOKEN}"}
        )
        with urlopen(status_request) as response:
            operation = json.load(response)["operation"]
        operation_id = operation["operation_id"]
        assert operation["request_id"] == REQUEST_ID
        assert operation["state"] == "running"
        assert operation["phase"] == "validating"
        assert isinstance(operation_id, str) and len(operation_id) == 43
        assert not state.cancel_requested.is_set()

        cancel_request = Request(
            f"{origin}/api/libraries/cancel",
            data=json.dumps({"operation_id": operation_id}).encode(),
            method="POST",
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "Content-Type": "application/json",
                "Origin": origin,
                "X-TangleArk-CSRF": TOKEN,
            },
        )
        with urlopen(cancel_request) as response:
            assert response.status == 202
            assert json.load(response)["operation"]["operation_id"] == operation_id
        release_validation.set()

        deadline = time.monotonic() + 5
        while state.operation.state == "running" and time.monotonic() < deadline:
            time.sleep(0.01)
        assert state.operation.operation_id == operation_id
        assert state.operation.state == "cancelled"
        assert not list(state.config.archive_root.glob("**/*.zim"))
        assert not list(state.config.staging_root.glob(".local-import-*"))
    finally:
        release_validation.set()
        connection.close()
        server.shutdown()
        server.server_close()
        thread.join()


def test_exact_id_cancel_remains_effective_during_import_promotion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"tiny approved zim"
    promotion_started = threading.Event()
    monkeypatch.setattr(
        manager_module,
        "validate_with_zimcheck",
        lambda *args, **kwargs: _valid_zimcheck_result(),
    )

    def blocked_promotion(*args, cancel_requested, **kwargs):
        promotion_started.set()
        deadline = time.monotonic() + 5
        while not cancel_requested() and time.monotonic() < deadline:
            time.sleep(0.01)
        if cancel_requested():
            raise manager_module.AcquisitionCancelled("cancelled during promotion")
        pytest.fail("promotion did not observe cancellation")

    monkeypatch.setattr(manager_module, "_adopt_snapshot_locked", blocked_promotion)
    state = ManagerState(_manager_config(tmp_path, registry_path=_tiny_registry(tmp_path, payload)))
    spec = state.import_spec("practical_cooking", "2026-11", len(payload))
    directory = state.begin_import(spec, REQUEST_ID)
    operation_id = state.operation.operation_id
    state.receive_import(spec, io.BytesIO(payload), directory)
    assert promotion_started.wait(timeout=5)

    state.cancel_operation(operation_id)
    deadline = time.monotonic() + 5
    while state.operation.state == "running" and time.monotonic() < deadline:
        time.sleep(0.01)

    assert state.operation.operation_id == operation_id
    assert state.operation.state == "cancelled"
    assert not list(state.config.archive_root.glob("**/*.zim"))
    assert not list(state.config.staging_root.glob(".local-import-*"))


def test_cancel_after_import_adoption_is_rejected_after_commit_before_activation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"tiny approved zim"
    adopted = threading.Event()
    release_adoption = threading.Event()
    monkeypatch.setattr(
        manager_module,
        "validate_with_zimcheck",
        lambda *args, **kwargs: _valid_zimcheck_result(),
    )
    original_adopt = manager_module._adopt_snapshot_locked

    def adopt_then_pause(*args, **kwargs):
        result = original_adopt(*args, **kwargs)
        adopted.set()
        assert release_adoption.wait(timeout=5)
        return result

    monkeypatch.setattr(manager_module, "_adopt_snapshot_locked", adopt_then_pause)
    state = ManagerState(
        _manager_config(
            tmp_path,
            registry_path=_tiny_registry(tmp_path, payload),
            reload_callback=lambda: _kiwix_catalog("based.cooking_en_all_2026-11"),
        )
    )
    spec = state.import_spec("practical_cooking", "2026-11", len(payload))
    directory = state.begin_import(spec, REQUEST_ID)
    operation_id = state.operation.operation_id
    state.receive_import(spec, io.BytesIO(payload), directory)
    assert adopted.wait(timeout=5)

    assert state.operation.phase == "committing"
    assert state.operation.cancellable is False
    with pytest.raises(manager_module.OperationConflict, match="current running operation"):
        state.cancel_operation(operation_id)
    assert not state.cancel_requested.is_set()
    release_adoption.set()
    deadline = time.monotonic() + 5
    while state.operation.state == "running" and time.monotonic() < deadline:
        time.sleep(0.01)

    assert state.operation.operation_id == operation_id
    assert state.operation.state == "succeeded"
    assert state.operation.cancellable is False
    assert active_version(state.config.archive_root, "based.cooking_en_all") == "2026-11"


def test_cancel_during_activation_is_rejected_after_atomic_commit_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"tiny approved zim"
    identity = "based.cooking_en_all"
    version = "2026-11"
    activation_started = threading.Event()
    release_activation = threading.Event()
    monkeypatch.setattr(
        manager_module,
        "validate_with_zimcheck",
        lambda *args, **kwargs: _valid_zimcheck_result(),
    )

    def blocked_reload() -> bytes:
        activation_started.set()
        assert release_activation.wait(timeout=5)
        return _kiwix_catalog(f"{identity}_{version}")

    state = ManagerState(
        _manager_config(
            tmp_path,
            registry_path=_tiny_registry(tmp_path, payload),
            reload_callback=blocked_reload,
        )
    )
    spec = state.import_spec("practical_cooking", version, len(payload))
    directory = state.begin_import(spec, REQUEST_ID)
    operation_id = state.operation.operation_id
    state.receive_import(spec, io.BytesIO(payload), directory)
    assert activation_started.wait(timeout=5)
    assert state.operation.phase == "activating"
    assert state.operation.cancellable is False

    with pytest.raises(manager_module.OperationConflict, match="current running operation"):
        state.cancel_operation(operation_id)
    assert not state.cancel_requested.is_set()
    release_activation.set()
    deadline = time.monotonic() + 5
    while state.operation.state == "running" and time.monotonic() < deadline:
        time.sleep(0.01)

    assert state.operation.operation_id == operation_id
    assert state.operation.state == "succeeded"
    assert active_version(state.config.archive_root, identity) == version


def test_online_cancel_before_final_promotion_commit_prevents_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _state(tmp_path, lambda: pytest.fail("cancelled install must not activate"))
    acquired = threading.Event()
    release_acquisition = threading.Event()

    def acquire(*args, **kwargs):
        acquired.set()
        assert release_acquisition.wait(timeout=5)
        kwargs["before_commit"]()
        pytest.fail("accepted cancellation must prevent online promotion")

    monkeypatch.setattr(manager_module, "acquire_collection", acquire)
    state.start_fetch("fixture")
    operation_id = state.operation.operation_id
    assert acquired.wait(timeout=5)

    state.cancel_operation(operation_id)
    release_acquisition.set()
    deadline = time.monotonic() + 5
    while state.operation.state == "running" and time.monotonic() < deadline:
        time.sleep(0.01)

    assert state.operation.operation_id == operation_id
    assert state.operation.state == "cancelled"
    assert state.operation.cancellable is False
    assert active_version(state.config.archive_root, "fixture") is None
    assert not (state.config.archive_root / "fixture" / "2026-12").exists()


def test_two_tabs_with_same_import_metadata_keep_request_ownership_distinct(
    tmp_path: Path,
) -> None:
    payload = b"tiny approved zim"
    state = ManagerState(_manager_config(tmp_path, registry_path=_tiny_registry(tmp_path, payload)))
    spec = state.import_spec("practical_cooking", "2026-11", len(payload))
    first = state.begin_import(spec, REQUEST_ID)
    first_operation_id = state.operation.operation_id
    assert state.operation.request_id == REQUEST_ID

    with pytest.raises(ManagerError, match="another library mutation"):
        state.begin_import(spec, "c" * 43)

    assert state.operation.operation_id == first_operation_id
    assert state.operation.request_id == REQUEST_ID
    assert state.operation.request_id != "c" * 43
    assert list(state.config.staging_root.glob(".local-import-*")) == [first]

    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    origin = f"http://127.0.0.1:{server.server_port}"
    state.config = replace(state.config, manager_origin=origin)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        request = Request(
            f"{origin}/api/libraries/import",
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "Content-Type": "application/octet-stream",
                "Origin": origin,
                "X-TangleArk-CSRF": TOKEN,
                "X-TangleArk-Collection-Id": "practical_cooking",
                "X-TangleArk-Version": "2026-11",
                "X-TangleArk-Request-Id": "c" * 43,
            },
        )
        with pytest.raises(HTTPError) as error:
            urlopen(request)
        assert error.value.code == 409
        conflict = json.load(error.value)["operation"]
        assert conflict["operation_id"] == first_operation_id
        assert conflict["request_id"] == REQUEST_ID
        assert conflict["request_id"] != "c" * 43
    finally:
        state.abort_import(first, AcquisitionError("interrupted"))
        server.shutdown()
        server.server_close()
        thread.join()


def test_local_zimcheck_runner_bounds_output_and_honors_cancel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(manager_module, "_MAX_ZIMCHECK_OUTPUT_BYTES", 32)
    with pytest.raises(AcquisitionError, match="output exceeded"):
        manager_module._bounded_process_runner(
            [sys.executable, "-c", "print('x' * 1000)"],
            timeout=5,
            env={},
            cancel_requested=lambda: False,
        )
    with pytest.raises(manager_module.AcquisitionCancelled):
        manager_module._bounded_process_runner(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            timeout=5,
            env={},
            cancel_requested=lambda: True,
        )


def test_local_import_http_requires_exact_origin_and_unambiguous_framing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"tiny approved zim"
    identity = "based.cooking_en_all"
    version = "2026-11"
    monkeypatch.setattr(
        manager_module,
        "validate_with_zimcheck",
        lambda *args, **kwargs: _valid_zimcheck_result(),
    )
    state = ManagerState(
        _manager_config(
            tmp_path,
            registry_path=_tiny_registry(tmp_path, payload),
            manager_origin="http://127.0.0.1:8081",
            reload_callback=lambda: _kiwix_catalog(f"{identity}_{version}"),
        )
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    origin = f"http://127.0.0.1:{server.server_port}"
    state.config = replace(state.config, manager_origin=origin)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        request = Request(
            f"{origin}/api/libraries/import",
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/octet-stream",
                "X-TangleArk-Collection-Id": "practical_cooking",
                "X-TangleArk-Version": version,
                "X-TangleArk-Request-Id": REQUEST_ID,
            },
        )
        with pytest.raises(HTTPError) as error:
            urlopen(request)
        assert error.value.code == 403

        connection = http.client.HTTPConnection("127.0.0.1", server.server_port)
        connection.putrequest("POST", "/api/libraries/import", skip_host=True)
        connection.putheader("Host", f"127.0.0.1:{server.server_port}")
        connection.putheader("Authorization", f"Bearer {TOKEN}")
        connection.putheader("Origin", origin)
        connection.putheader("X-TangleArk-CSRF", TOKEN)
        connection.putheader("Content-Type", "application/octet-stream")
        connection.putheader("Content-Length", str(len(payload)))
        connection.putheader("Content-Length", str(len(payload)))
        connection.putheader("X-TangleArk-Collection-Id", "practical_cooking")
        connection.putheader("X-TangleArk-Version", version)
        connection.putheader("X-TangleArk-Request-Id", REQUEST_ID)
        connection.endheaders(payload)
        response = connection.getresponse()
        assert response.status == 400
        assert json.loads(response.read())["error_code"] == "upload_rejected"
        connection.close()

        connection = http.client.HTTPConnection("127.0.0.1", server.server_port)
        connection.putrequest("POST", "/api/libraries/import", skip_host=True)
        connection.putheader("Host", f"127.0.0.1:{server.server_port}")
        connection.putheader("Authorization", f"Bearer {TOKEN}")
        connection.putheader("Origin", origin)
        connection.putheader("X-TangleArk-CSRF", TOKEN)
        connection.putheader("Content-Type", "application/octet-stream")
        connection.putheader("Transfer-Encoding", "chunked")
        connection.putheader("X-TangleArk-Collection-Id", "practical_cooking")
        connection.putheader("X-TangleArk-Version", version)
        connection.putheader("X-TangleArk-Request-Id", REQUEST_ID)
        connection.endheaders(b"1\r\nx\r\n0\r\n\r\n")
        response = connection.getresponse()
        assert response.status == 400
        assert json.loads(response.read())["error_code"] == "upload_rejected"
        connection.close()

        for invalid_request_id in (None, "short"):
            headers = {
                "Authorization": f"Bearer {TOKEN}",
                "Content-Type": "application/octet-stream",
                "Origin": origin,
                "X-TangleArk-CSRF": TOKEN,
                "X-TangleArk-Collection-Id": "practical_cooking",
                "X-TangleArk-Version": version,
            }
            if invalid_request_id is not None:
                headers["X-TangleArk-Request-Id"] = invalid_request_id
            request = Request(
                f"{origin}/api/libraries/import",
                data=payload,
                method="POST",
                headers=headers,
            )
            with pytest.raises(HTTPError) as error:
                urlopen(request)
            assert error.value.code == 400
            assert json.load(error.value)["error_code"] == "upload_rejected"
            assert state.operation.state == "idle"

        connection = http.client.HTTPConnection("127.0.0.1", server.server_port)
        connection.putrequest("POST", "/api/libraries/import", skip_host=True)
        connection.putheader("Host", f"127.0.0.1:{server.server_port}")
        connection.putheader("Authorization", f"Bearer {TOKEN}")
        connection.putheader("Origin", origin)
        connection.putheader("X-TangleArk-CSRF", TOKEN)
        connection.putheader("Content-Type", "application/octet-stream")
        connection.putheader("Content-Length", str(len(payload)))
        connection.putheader("X-TangleArk-Collection-Id", "practical_cooking")
        connection.putheader("X-TangleArk-Version", version)
        connection.putheader("X-TangleArk-Request-Id", REQUEST_ID)
        connection.putheader("X-TangleArk-Request-Id", "c" * 43)
        connection.endheaders(payload)
        response = connection.getresponse()
        assert response.status == 400
        assert json.loads(response.read())["error_code"] == "upload_rejected"
        assert state.operation.state == "idle"
        connection.close()

        request = Request(
            f"{origin}/api/libraries/import",
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/octet-stream",
                "Origin": origin,
                "X-TangleArk-Collection-Id": "practical_cooking",
                "X-TangleArk-Version": version,
                "X-TangleArk-Request-Id": REQUEST_ID,
                "X-TangleArk-Filename": "../../outside.zim",
            },
        )
        with urlopen(request) as response:
            assert response.status == 202
            accepted = json.load(response)["operation"]
        assert accepted["request_id"] == REQUEST_ID
        assert accepted["operation_id"] == state.operation.operation_id
        deadline = time.monotonic() + 5
        while state.operation.state == "running" and time.monotonic() < deadline:
            time.sleep(0.01)
        assert state.operation.state == "succeeded"
        assert not (tmp_path / "outside.zim").exists()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_settings_prefix_capability_paths_are_directly_readable(tmp_path: Path) -> None:
    state = ManagerState(
        _manager_config(
            tmp_path,
            manager_origin="http://127.0.0.1:8081",
            browser_manager_url="http://127.0.0.1:8081/settings/",
        )
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    origin = f"http://127.0.0.1:{server.server_port}"
    state.config = replace(
        state.config,
        manager_origin=origin,
        browser_manager_url=f"{origin}/settings/",
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urlopen(f"{origin}/settings/api/status") as response:
            status = json.load(response)
        capability = status["capabilities"]["local_library_import"]
        assert capability["enabled"] is True
        assert capability["path"] == "/settings/api/libraries/import"
        assert capability["content_type"] == "application/octet-stream"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_local_import_preflight_rejects_low_disk_and_symlinked_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"tiny approved zim"
    registry = _tiny_registry(tmp_path, payload)
    state = ManagerState(_manager_config(tmp_path, registry_path=registry))
    monkeypatch.setattr(
        manager_module.shutil,
        "disk_usage",
        lambda _path: SimpleNamespace(free=0, total=1, used=1),
    )
    with pytest.raises(ManagerError, match="insufficient free space"):
        state.import_spec("practical_cooking", "2026-11", len(payload))

    other = tmp_path / "other-staging"
    other.mkdir()
    staging = tmp_path / "unsafe-staging"
    staging.symlink_to(other, target_is_directory=True)
    with pytest.raises(ManagerError, match="staging root is unsafe"):
        ManagerState(
            _manager_config(
                tmp_path / "unsafe-state",
                registry_path=registry,
                staging_root=staging,
            )
        )


def test_manager_startup_cleans_only_owned_stale_import_directories(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    stale = staging / ".local-import-stale"
    unrelated = staging / "operator-files"
    stale.mkdir(parents=True)
    unrelated.mkdir()
    (stale / "upload.zim").write_bytes(b"partial")
    (unrelated / "keep").write_text("keep", encoding="utf-8")

    ManagerState(_manager_config(tmp_path, staging_root=staging))

    assert not stale.exists()
    assert (unrelated / "keep").read_text(encoding="utf-8") == "keep"


def test_retired_public_share_routes_are_not_available(manager_server: str) -> None:
    request = Request(
        f"{manager_server}/api/share/qr.svg",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    with pytest.raises(HTTPError) as error:
        urlopen(request)
    assert error.value.code == 404

    for path in ("start", "stop"):
        request = Request(
            f"{manager_server}/api/share/{path}",
            data=b"{}",
            method="POST",
            headers={
                "Authorization": f"Bearer {TOKEN}",
                "Content-Type": "application/json",
                "Origin": manager_server,
                "X-TangleArk-CSRF": TOKEN,
            },
        )
        with pytest.raises(HTTPError) as error:
            urlopen(request)
        assert error.value.code == 404


def test_mutation_rejects_wrong_origin_even_with_token(manager_server: str) -> None:
    request = Request(
        f"{manager_server}/api/libraries/remove",
        data=b'{"collection_id":"fixture","version":"2026-01"}',
        method="POST",
        headers={
            "Authorization": f"Bearer {TOKEN}",
            "Content-Type": "application/json",
            "Origin": "http://127.0.0.1:8080",
            "X-TangleArk-CSRF": TOKEN,
        },
    )
    with pytest.raises(HTTPError) as error:
        urlopen(request)
    assert error.value.code == 403


@pytest.mark.parametrize(
    ("archive_origin", "manager_origin"),
    [
        ("http://localhost:8081/", "http://127.0.0.1:8081"),
        ("http://127.0.0.2:8081/", "http://localhost:8081"),
        ("http://[::1]:8081/", "http://127.0.0.1:8081"),
    ],
)
def test_direct_manager_refuses_loopback_alias_for_its_own_listener(
    tmp_path: Path, archive_origin: str, manager_origin: str
) -> None:
    config = ManagerConfig(
        registry_path=ROOT / "collections.yaml",
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        status_path=tmp_path / "status.json",
        audit_path=tmp_path / "audit.jsonl",
        archive_origin=archive_origin,
        manager_origin=manager_origin,
    )

    with pytest.raises(ManagerError, match="must not target"):
        serve(config)


def test_unix_socket_allows_distinct_loopback_browser_origins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []

    class OneShotUnixServer:
        def __init__(self, socket_path: str, _handler) -> None:
            events.append(f"constructed:{socket_path}")

        def serve_forever(self) -> None:
            events.append("served")

        def server_close(self) -> None:
            events.append("closed")

    socket_path = tmp_path / "status" / "manager.sock"
    monkeypatch.setattr(manager_module, "_ThreadingUnixHTTPServer", OneShotUnixServer)
    monkeypatch.setattr(manager_module.os, "chmod", lambda *_args: None)
    config = _manager_config(
        tmp_path,
        archive_origin="http://127.0.0.1:8080",
        manager_origin="http://localhost:8080",
        browser_manager_url="http://localhost:8080/settings/",
    )

    serve(config, unix_socket=socket_path)

    assert events == [f"constructed:{socket_path}", "served", "closed"]


def test_manager_refuses_non_loopback_http_before_server_construction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _manager_config(
        tmp_path,
        manager_origin="http://manager.example.test:8081",
    )

    def unexpected_server(*_args, **_kwargs):
        pytest.fail("non-loopback HTTP reached server construction")

    monkeypatch.setattr(manager_module, "ThreadingHTTPServer", unexpected_server)

    with pytest.raises(ManagerError, match="only for explicit loopback"):
        serve(config)


@pytest.mark.parametrize(
    "manager_origin",
    ["http://localhost:8081", "http://127.0.0.1:8081", "http://[::1]:8081"],
)
def test_manager_allows_explicit_loopback_http_development(
    manager_origin: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []

    class OneShotServer:
        def __init__(self, _address, _handler) -> None:
            events.append("constructed")

        def serve_forever(self) -> None:
            events.append("served")

        def server_close(self) -> None:
            events.append("closed")

    monkeypatch.setattr(manager_module, "ThreadingHTTPServer", OneShotServer)
    config = _manager_config(tmp_path, manager_origin=manager_origin)

    serve(config)

    assert events == ["constructed", "served", "closed"]


def test_manager_assets_use_strict_csp_and_no_html_injection_sink(manager_server: str) -> None:
    with urlopen(manager_server) as response:
        policy = response.headers["Content-Security-Policy"]
        html = response.read().decode()
    with urlopen(f"{manager_server}/manager.js") as response:
        script = response.read().decode()

    assert "'unsafe-inline'" not in policy
    assert "script-src 'self'" in policy
    assert "manager.js" in html
    assert "Temporary sharing" not in html
    assert 'id="software-check"' in html
    assert "/api/software-updates/check" in script
    assert "/api/libraries" not in script
    assert "/api/libraries/import" not in script
    assert "innerHTML" not in script
    assert "textContent" in script
    assert "/api/share/" not in script
    assert "Manager token" not in html
    assert "localStorage" in script
    assert "tangleark-theme" in script
    assert "tangleark-library-label" in script
    for forbidden_storage in ("token", "password", "authorization", "csrf"):
        assert f"localStorage.setItem('{forbidden_storage}" not in script.lower()
    assert "Authorization" not in script
    assert "sessionCsrf" not in script
    assert "/api/auth/" not in script
    assert 'type="password"' not in html
    assert "access code" not in html.lower()
    assert "unlock" not in html.lower()
    assert "<h1>Settings</h1>" in html
    assert "Library work stays in the Libraries drawer." in html
    assert 'title="Select, install, or remove libraries"' in html
    assert '#libraries"' in html
    assert "archive-pill" not in html
    assert 'id="first-library"' not in html
    assert 'id="protected-settings"' not in html
    assert "/api/onboarding" not in script
    assert "/api/libraries" not in script
    assert 'id="software-check" class="secondary" type="button"' in html
    assert 'id="software-automatic" type="checkbox" checked' in html
    assert "Automatic software updates (On by default)" in html
    assert "refresh();" in script
    assert "[hidden]{display:none!important}" in manager_module._MANAGER_CSS


def test_content_check_is_password_free_and_enforces_origin(
    manager_server: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(manager_module, "discover_updates", lambda path, **kwargs: [])
    headers = {
        "Content-Type": "application/json",
        "Origin": manager_server,
    }
    request = Request(
        f"{manager_server}/api/libraries/check-updates",
        data=b"{}",
        method="POST",
        headers=headers,
    )
    with urlopen(request) as response:
        assert json.load(response) == {"updates": []}

    for changed in ({"Origin": "http://127.0.0.1:8080"}, {"Origin": ""}):
        request = Request(
            f"{manager_server}/api/libraries/check-updates",
            data=b"{}",
            method="POST",
            headers={**headers, **changed},
        )
        with pytest.raises(HTTPError) as error:
            urlopen(request)
        assert error.value.code == 403


@pytest.mark.parametrize(
    "path",
    [
        "/api/libraries/import",
        "/api/libraries/install",
        "/api/libraries/remove",
        "/api/libraries/uninstall",
        "/api/libraries/restore",
        "/api/libraries/cancel",
        "/api/libraries/check-updates",
        "/api/libraries/active",
        "/api/libraries/online",
        "/api/software-updates/preference",
        "/api/software-updates/check",
        "/api/software-updates/install",
        "/api/software-updates/rollback",
    ],
)
def test_hostile_top_level_archive_origin_cannot_mutate_manager(
    manager_server: str, path: str
) -> None:
    """A top-level hostile archive keeps its reader Origin and is rejected before routing."""
    request = Request(
        f"{manager_server}{path}",
        data=b"{}",
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Origin": "https://content.ark.example.test",
        },
    )

    with pytest.raises(HTTPError) as error:
        urlopen(request)

    assert error.value.code == 403
    assert json.load(error.value) == {"error": "origin rejected"}


def test_manager_rejects_dns_rebinding_host_before_api_use(manager_server: str) -> None:
    """An attacker-controlled loopback-resolving hostname receives only a 421."""
    request = Request(
        f"{manager_server}/api/status",
        headers={"Host": "attacker.example"},
    )
    with pytest.raises(HTTPError) as error:
        urlopen(request)
    assert error.value.code == 421
    assert "host rejected" in error.value.read().decode()


@pytest.mark.parametrize(
    ("value", "origin", "expected"),
    [
        ("[::1]:8081", "http://[::1]:8081", ("::1", 8081)),
        ("LOCALHOST.:443", "https://localhost", ("localhost", 443)),
    ],
)
def test_manager_host_normalization_includes_ipv6_and_effective_port(
    value: str, origin: str, expected: tuple[str, int]
) -> None:
    assert _normalize_host_header(value, origin) == expected


@pytest.mark.parametrize("host", ["user@127.0.0.1:8081", "127.0.0.1:bad", "evil/path"])
def test_manager_rejects_ambiguous_host_headers(manager_server: str, host: str) -> None:
    request = Request(manager_server, headers={"Host": host})
    with pytest.raises(HTTPError) as error:
        urlopen(request)
    assert error.value.code == 421


def test_future_ai_rag_treats_corpus_as_untrusted_data() -> None:
    """Corpus text has no authority channel into tools, secrets, URLs, or files."""
    assert UNTRUSTED_CORPUS_BOUNDARY.may_authorize_tools is False
    assert UNTRUSTED_CORPUS_BOUNDARY.may_access_secrets_or_bearers is False
    assert UNTRUSTED_CORPUS_BOUNDARY.may_trigger_retrieval_urls_or_files is False


def test_activation_and_rollback_reloads_the_browser(tmp_path: Path) -> None:
    reloads = 0
    catalogs = iter((_kiwix_catalog("fixture_2026-01"), _kiwix_catalog("fixture_2026-02")))

    def reload_browser() -> bytes:
        nonlocal reloads
        reloads += 1
        return next(catalogs)

    state = _state(tmp_path, reload_browser)
    first = _snapshot(state.config.archive_root, "2026-01")
    second = _snapshot(state.config.archive_root, "2026-02")

    state.set_active("fixture", "2026-01", active=True)
    assert active_version(state.config.archive_root, "fixture") == "2026-01"
    assert os.path.samefile(first, state.config.archive_root / "active-fixture.zim")

    state.set_active("fixture", "2026-02", active=True)
    assert active_version(state.config.archive_root, "fixture") == "2026-02"
    assert os.path.samefile(second, state.config.archive_root / "active-fixture.zim")
    assert reloads == 2


def test_failed_browser_reload_restores_previous_active_snapshot(tmp_path: Path) -> None:
    reloads = 0

    def reload_browser() -> bytes:
        nonlocal reloads
        reloads += 1
        if reloads == 2:
            raise ManagerError("simulated Kiwix failure")
        return _kiwix_catalog("fixture_2026-01")

    state = _state(tmp_path, reload_browser)
    first = _snapshot(state.config.archive_root, "2026-01")
    _snapshot(state.config.archive_root, "2026-02")
    state.set_active("fixture", "2026-01", active=True)

    with pytest.raises(ManagerError, match="prior snapshot 2026-01 was restored"):
        state.set_active("fixture", "2026-02", active=True)

    assert active_version(state.config.archive_root, "fixture") == "2026-01"
    assert os.path.samefile(first, state.config.archive_root / "active-fixture.zim")
    assert reloads == 3


def test_unrelated_healthy_catalog_is_rejected_and_prior_version_is_verified(
    tmp_path: Path,
) -> None:
    catalogs = iter(
        (
            _kiwix_catalog("fixture_2026-01"),
            _kiwix_catalog("unrelated_2026-02"),
            _kiwix_catalog("fixture_2026-01"),
        )
    )
    state = _state(tmp_path, lambda: next(catalogs))
    first = _snapshot(state.config.archive_root, "2026-01")
    _snapshot(state.config.archive_root, "2026-02")
    state.set_active("fixture", "2026-01", active=True)

    with pytest.raises(ManagerError, match="prior snapshot 2026-01 was restored"):
        state.set_active("fixture", "2026-02", active=True)

    assert active_version(state.config.archive_root, "fixture") == "2026-01"
    assert os.path.samefile(first, state.config.archive_root / "active-fixture.zim")


def test_activation_reports_when_restored_version_is_not_loaded_by_kiwix(tmp_path: Path) -> None:
    catalogs = iter(
        (
            _kiwix_catalog("fixture_2026-01"),
            _kiwix_catalog("unrelated_2026-02"),
            _kiwix_catalog(),
        )
    )
    state = _state(tmp_path, lambda: next(catalogs))
    first = _snapshot(state.config.archive_root, "2026-01")
    _snapshot(state.config.archive_root, "2026-02")
    state.set_active("fixture", "2026-01", active=True)

    with pytest.raises(ManagerError, match=r"prior snapshot was restored on disk.*recovery failed"):
        state.set_active("fixture", "2026-02", active=True)

    assert active_version(state.config.archive_root, "fixture") == "2026-01"
    assert os.path.samefile(first, state.config.archive_root / "active-fixture.zim")


def test_restart_after_interrupted_activation_reconstructs_target_then_proves_explicit_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Models an in-process SystemExit raised right after os.replace renames the active
    link, but before activate_snapshot's own directory fsync runs -- an earlier, distinct
    point than the reviewed design's 'after activate_snapshot returns' (see the test
    below for that one). 'Restart' here is a recreated ManagerState in the same process,
    not a real OS-level restart. Even from this earlier point, the recreated state must
    reconstruct a completed activation from disk alone and find the TARGET inode already
    active, before ever considering the prior version. A later rollback is a distinct,
    deliberate operator action, proven against the prior snapshot's open file descriptor
    (not just its path), with a reload-call spy proving no reload at interruption and
    exactly one at rollback, and against a standalone settings sentinel and a standalone
    backup sentinel outside archive_root -- neither is a real settings store or backup
    mechanism, only proof that these two specific sentinel files survive unchanged --
    not a general proof that nothing else outside archive_root was touched. The fixed
    catalog callback proves only that the manager's reload step binds the requested
    version's book id -- it is not a real article fetch or search; that remains pending
    as separate evidence. The listing itself (inventory()'s per-version active flags,
    what a reader-facing catalog is built from) is also checked at each reconstruction
    and rollback point, disk-read fresh every time."""
    reload_calls: list[None] = []

    def reload_callback() -> bytes:
        reload_calls.append(None)
        return _kiwix_catalog("fixture_2026-01")

    state = _state(tmp_path, reload_callback)
    archive = state.config.archive_root
    first = _snapshot(archive, "2026-01")
    _snapshot(archive, "2026-02")
    state.set_active("fixture", "2026-01", active=True)
    assert active_version(archive, "fixture") == "2026-01"
    reload_calls.clear()

    settings = tmp_path / "private-settings.json"
    settings.write_text('{"reader_theme": "dark"}', encoding="utf-8")
    settings_bytes = settings.read_bytes()
    backup = tmp_path / "backup" / "fixture_2026-01.zim"
    backup.parent.mkdir()
    backup.write_bytes(first.read_bytes())
    backup_bytes = backup.read_bytes()

    prior_descriptor = os.open(first, os.O_RDONLY)
    try:
        real_replace = os.replace

        def crash_after_hardlink_swap(source, destination) -> None:
            """In-process SystemExit right after the real rename, before fsync."""
            real_replace(source, destination)
            raise SystemExit("in-process SystemExit right after the hardlink rename")

        with monkeypatch.context() as patch:
            patch.setattr(library_module.os, "replace", crash_after_hardlink_swap)
            with pytest.raises(SystemExit):
                state.set_active("fixture", "2026-02", active=True)

        active = archive / "active-fixture.zim"
        # The recreated state can see the renamed link. Durability after power loss is
        # unproven.
        assert active_version(archive, "fixture") == "2026-02"
        assert os.path.samefile(first, prior_descriptor)
        assert reload_calls == []

        # "Restart": a recreated ManagerState in the same process, with no memory of
        # the call above. Reconstructing from the link alone must already show the
        # target active -- link visibility, not rollback.
        restarted = ManagerState(state.config)
        assert active_version(archive, "fixture") == "2026-02"
        assert reload_calls == []
        # The listing a reader would see is reconstructed from disk alone too, not
        # carried over from the crashed call: the target is active, the prior version
        # is still installed and merely inactive.
        assert {snap.version: snap.active for snap in inventory(archive)} == {
            "2026-01": False,
            "2026-02": True,
        }

        # Now a distinct, deliberate rollback: the operator explicitly re-selects the
        # prior version under its own lease -- exactly one reload, naming the prior
        # version's catalog entry.
        restarted.set_active("fixture", "2026-01", active=True)
        assert active_version(archive, "fixture") == "2026-01"
        assert os.path.samefile(active, prior_descriptor)
        assert len(reload_calls) == 1
        assert {snap.version: snap.active for snap in inventory(archive)} == {
            "2026-01": True,
            "2026-02": False,
        }
    finally:
        os.close(prior_descriptor)

    assert settings.read_bytes() == settings_bytes
    assert backup.read_bytes() == backup_bytes


def test_restart_after_activate_snapshot_return_reconstructs_target_then_proves_explicit_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reviewed design's exact interruption point: activate_snapshot's hardlink swap
    AND its directory fsync both complete and the call RETURNS -- durably on disk -- but
    an in-process SystemExit is raised there, before _activate goes on to call
    _reload_browser. This exercises the real set_active/_activate workflow (not a direct
    library call that bypasses manager state): activate_snapshot, as seen from
    manager.py's own namespace, is wrapped to call the real implementation through to its
    normal return and only then raise, so the interruption lands exactly at that call
    site inside _activate. (The test above instead interrupts os.replace itself, before
    that fsync runs -- a distinct, earlier point, kept separately.) 'Restart' here is a
    recreated ManagerState in the same process, not a real OS-level restart; it must
    reconstruct the TARGET as already active from disk alone, distinct from rollback. A
    later explicit rollback is proven against the prior snapshot's open file descriptor
    (not just its path), with a reload-call spy proving no reload at interruption and
    exactly one at rollback, and against a standalone settings sentinel and a standalone
    backup sentinel outside archive_root -- neither is a real settings store or backup
    mechanism, only proof that these two specific sentinel files survive unchanged --
    not a general proof that nothing else outside archive_root was touched. The fixed
    catalog callback proves only that the manager's reload step binds the requested
    version's book id -- it is not a real article fetch or search; that remains pending
    as separate evidence. The listing itself (inventory()'s per-version active flags,
    what a reader-facing catalog is built from) is also checked at each reconstruction
    and rollback point, disk-read fresh every time."""
    reload_calls: list[None] = []

    def reload_callback() -> bytes:
        reload_calls.append(None)
        return _kiwix_catalog("fixture_2026-01")

    state = _state(tmp_path, reload_callback)
    archive = state.config.archive_root
    first = _snapshot(archive, "2026-01")
    second = _snapshot(archive, "2026-02")
    state.set_active("fixture", "2026-01", active=True)
    assert active_version(archive, "fixture") == "2026-01"
    reload_calls.clear()

    settings = tmp_path / "private-settings.json"
    settings.write_text('{"reader_theme": "dark"}', encoding="utf-8")
    settings_bytes = settings.read_bytes()
    backup = tmp_path / "backup" / "fixture_2026-01.zim"
    backup.parent.mkdir()
    backup.write_bytes(first.read_bytes())
    backup_bytes = backup.read_bytes()

    prior_descriptor = os.open(first, os.O_RDONLY)
    try:
        real_activate_snapshot = manager_module.activate_snapshot

        def activate_then_crash(root, collection_id, version) -> str | None:
            """Run the real hardlink swap and fsync to completion, then raise in-process."""
            result = real_activate_snapshot(root, collection_id, version)
            raise SystemExit("in-process SystemExit right after activate_snapshot returned")
            return result  # pragma: no cover - unreachable, kept for signature clarity

        with monkeypatch.context() as patch:
            patch.setattr(manager_module, "activate_snapshot", activate_then_crash)
            with pytest.raises(SystemExit):
                state.set_active("fixture", "2026-02", active=True)

        active = archive / "active-fixture.zim"
        # Durably on disk although the in-process call that triggered them never
        # returned to its caller.
        assert active_version(archive, "fixture") == "2026-02"
        assert os.path.samefile(second, active)
        assert os.path.samefile(first, prior_descriptor)
        assert reload_calls == []

        # "Restart": a recreated ManagerState in the same process, with no memory of
        # the call above. Reconstructing from disk alone must already show the target
        # active -- completed activation, not rollback.
        restarted = ManagerState(state.config)
        assert active_version(archive, "fixture") == "2026-02"
        assert os.path.samefile(second, active)
        assert reload_calls == []
        # The listing a reader would see is reconstructed from disk alone too, not
        # carried over from the crashed call: the target is active, the prior version
        # is still installed and merely inactive.
        assert {snap.version: snap.active for snap in inventory(archive)} == {
            "2026-01": False,
            "2026-02": True,
        }

        # Now a distinct, deliberate rollback: the operator explicitly re-selects the
        # prior version under its own lease -- exactly one reload, naming the prior
        # version's catalog entry.
        restarted.set_active("fixture", "2026-01", active=True)
        assert active_version(archive, "fixture") == "2026-01"
        assert os.path.samefile(active, prior_descriptor)
        assert len(reload_calls) == 1
        assert {snap.version: snap.active for snap in inventory(archive)} == {
            "2026-01": True,
            "2026-02": False,
        }
    finally:
        os.close(prior_descriptor)

    assert settings.read_bytes() == settings_bytes
    assert backup.read_bytes() == backup_bytes


def test_activation_catalog_parser_rejects_oversized_input() -> None:
    with pytest.raises(ManagerError, match="1 MiB verification limit"):
        _verify_catalog_snapshot(b"x" * 1_048_577, "fixture", "2026-01")


def test_activation_catalog_rejects_dtd_and_entity_declarations() -> None:
    body = b'<!DOCTYPE feed [<!ENTITY x "expanded">]><feed><entry>&x;</entry></feed>'
    with pytest.raises(ManagerError, match="DTD or entity"):
        _verify_catalog_snapshot(body, "fixture", "2026-01")


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_activation_catalog_rejects_utf16_dtd_and_bounded_entity_amplification(
    encoding: str,
) -> None:
    xml = """<!DOCTYPE feed [
<!ENTITY a "0123456789"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]><feed><entry>&c;</entry></feed>"""

    with pytest.raises(ManagerError, match="DTD or entity"):
        _verify_catalog_snapshot(xml.encode(encoding), "fixture", "2026-01")


def test_activation_catalog_rejects_requested_snapshot_alongside_stale_version() -> None:
    catalog = _kiwix_catalog("fixture_2026-02", "fixture_2026-01")

    with pytest.raises(ManagerError, match=r"only fixture_2026-02.*2026-01, 2026-02"):
        _verify_catalog_snapshot(catalog, "fixture", "2026-02")


def test_reload_callback_cannot_bypass_catalog_proof_with_none(tmp_path: Path) -> None:
    state = _state(tmp_path, lambda: None)  # type: ignore[arg-type,return-value]

    with pytest.raises(ManagerError, match="must return Kiwix catalog bytes"):
        state._reload_browser("fixture", "2026-01")


def test_reload_browser_uses_configured_no_shell_compose_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    observed: list[list[str]] = []
    child_environments: list[dict[str, str]] = []
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "do-not-forward")
    monkeypatch.setenv("TANGLEARK_PRIVATE_TOKEN", "do-not-forward")
    monkeypatch.setenv("UNRELATED_SERVICE_SECRET", "do-not-forward")

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args) -> None:
            return None

        def read(self, limit: int) -> bytes:
            return _kiwix_catalog("fixture_2026-01")

    archive = tmp_path / "archive"
    archive.mkdir()
    state = ManagerState(
        _manager_config(
            tmp_path,
            archive_root=archive,
            reload_command=(
                "sudo",
                "-n",
                "/usr/bin/docker",
                "compose",
                "restart",
                "--no-deps",
                "kiwix",
            ),
        )
    )
    monkeypatch.setattr(manager_module.shutil, "which", lambda name: "/usr/bin/sudo")
    monkeypatch.setattr(
        manager_module.subprocess,
        "run",
        lambda argv, **kwargs: (
            observed.append(argv),
            child_environments.append(kwargs["env"]),
        ),
    )
    monkeypatch.setattr(manager_module, "urlopen", lambda request, timeout: Response())

    state._reload_browser("fixture", "2026-01")

    assert observed == [
        ["/usr/bin/sudo", "-n", "/usr/bin/docker", "compose", "restart", "--no-deps", "kiwix"]
    ]
    assert "AWS_SECRET_ACCESS_KEY" not in child_environments[0]
    assert "TANGLEARK_PRIVATE_TOKEN" not in child_environments[0]
    assert "UNRELATED_SERVICE_SECRET" not in child_environments[0]


@pytest.mark.parametrize(
    "command",
    (
        "sudo /usr/bin/docker compose restart --no-deps kiwix",
        "sudo -n /bin/sh -c 'docker compose restart --no-deps kiwix'",
        "sudo -n /usr/bin/docker compose restart kiwix",
        "docker compose restart --no-deps kiwix extra",
    ),
)
def test_reload_command_parser_denies_privilege_or_argument_expansion(command: str) -> None:
    with pytest.raises(ManagerError):
        parse_reload_command(command)


def test_reload_command_parser_accepts_only_documented_direct_or_sudo_forms() -> None:
    assert parse_reload_command("/usr/bin/docker compose restart --no-deps kiwix") == (
        "/usr/bin/docker",
        "compose",
        "restart",
        "--no-deps",
        "kiwix",
    )
    assert parse_reload_command("sudo -n /usr/bin/docker compose restart --no-deps kiwix") == (
        "sudo",
        "-n",
        "/usr/bin/docker",
        "compose",
        "restart",
        "--no-deps",
        "kiwix",
    )


def test_take_offline_failure_restores_and_verifies_active_snapshot(tmp_path: Path) -> None:
    catalogs = iter(
        (
            _kiwix_catalog("fixture_2026-01"),
            _kiwix_catalog("fixture_2026-01"),
            _kiwix_catalog("fixture_2026-01"),
        )
    )
    state = _state(tmp_path, lambda: next(catalogs))
    first = _snapshot(state.config.archive_root, "2026-01")
    state.set_active("fixture", "2026-01", active=True)

    with pytest.raises(ManagerError, match=r"take-offline failed.*restored"):
        state.set_active("fixture", "2026-01", active=False)

    assert active_version(state.config.archive_root, "fixture") == "2026-01"
    assert os.path.samefile(first, state.config.archive_root / "active-fixture.zim")


def test_install_does_not_start_when_audit_intent_cannot_be_recorded(tmp_path: Path) -> None:
    state = _state(tmp_path, lambda: b"")
    blocked_parent = tmp_path / "blocked-audit-parent"
    blocked_parent.write_text("not a directory", encoding="utf-8")
    state.config = ManagerConfig(
        registry_path=state.config.registry_path,
        archive_root=state.config.archive_root,
        staging_root=state.config.staging_root,
        status_path=state.config.status_path,
        audit_path=blocked_parent / "audit.jsonl",
        reload_callback=lambda: b"",
    )

    with pytest.raises(ManagerError, match="durably record manager audit"):
        state.start_fetch("fixture")

    assert state.operation.state == "idle"


def test_unexpected_acquisition_failure_finishes_operation(tmp_path: Path, monkeypatch) -> None:
    state = _state(tmp_path, lambda: b"")
    state.operation.state = "running"
    state.operation.action = "install"
    state.operation.collection_id = "fixture"
    monkeypatch.setattr(
        manager_module,
        "acquire_collection",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("surprise")),
    )

    state._fetch("fixture")

    assert state.operation.state == "failed"
    assert "unexpected acquisition failure" in (state.operation.detail or "")
    assert state.config.audit_path.stat().st_mode & 0o777 == 0o600


def test_rejected_redirect_host_is_durably_audited(tmp_path: Path, monkeypatch) -> None:
    state = _state(tmp_path, lambda: b"")
    state.operation.state = "running"
    state.operation.action = "install"
    state.operation.collection_id = "practical_cooking"
    monkeypatch.setattr(
        manager_module,
        "acquire_collection",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AcquisitionPolicyError(
                "network destination origin is not reviewed",
                rejected_host="mirror-sites-ca.mblibrary.info",
                reason="origin_not_reviewed",
            )
        ),
    )

    state._fetch("practical_cooking")

    records = [json.loads(line) for line in state.config.audit_path.read_text().splitlines()]
    refusal = next(record for record in records if record["event"] == "library_redirect_refused")
    assert refusal == {
        "at": refusal["at"],
        "event": "library_redirect_refused",
        "rejected_host": "mirror-sites-ca.mblibrary.info",
        "reason": "origin_not_reviewed",
    }


def test_manager_install_promotes_and_activates_verified_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _state(tmp_path, lambda: _kiwix_catalog("fixture_2026-03"))
    archive = _snapshot(state.config.archive_root, "2026-03")
    manifest = archive.parent / "manifest.json"
    result = AcquisitionResult(
        collection_id="fixture",
        version="2026-03",
        archive_path=archive,
        manifest_path=manifest,
        sha256="0" * 64,
        size_bytes=archive.stat().st_size,
    )
    finished = threading.Event()

    def acquire(*args, **kwargs):
        kwargs["before_commit"]()
        return result

    monkeypatch.setattr(manager_module, "acquire_collection", acquire)
    original_finish = state._finish

    def finish(operation_state: str, detail: str) -> None:
        original_finish(operation_state, detail)
        finished.set()

    monkeypatch.setattr(state, "_finish", finish)

    state.start_fetch("fixture")

    assert finished.wait(timeout=3)
    assert state.operation.state == "succeeded"
    assert active_version(state.config.archive_root, "fixture") == "2026-03"
    audit = state.config.audit_path.read_text(encoding="utf-8")
    assert '"event": "library_install_requested"' in audit
    assert '"event": "library_install_succeeded"' in audit


def test_manager_check_updates_caches_exact_candidate_and_clears_it_after_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _state(tmp_path, lambda: b"")
    candidate = manager_module.UpdateCandidate(
        collection_id="fixture",
        version="2026-12",
        size_bytes=123_456,
        issued_at="2026-12-01",
    )
    responses = iter(
        ([candidate], manager_module.UpdateDiscoveryError("catalog temporarily unavailable"))
    )

    def discover(path: Path, **kwargs):
        del path, kwargs
        response = next(responses)
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(manager_module, "discover_updates", discover)

    assert state.check_updates() == [
        {
            "collection_id": "fixture",
            "version": "2026-12",
            "size_bytes": 123_456,
            "issued_at": "2026-12-01",
        }
    ]
    assert state.available_updates == {"fixture": candidate}
    first_checked_at = state.content_checked_at
    assert first_checked_at is not None
    assert '"event": "library_updates_checked"' in state.config.audit_path.read_text()

    with pytest.raises(ManagerError, match="temporarily unavailable"):
        state.check_updates()
    assert state.available_updates == {}
    assert state.content_checked_at is not None
    assert state.content_checked_at >= first_checked_at


def test_newer_failed_check_prevents_older_success_from_repopulating_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _state(tmp_path, lambda: b"")
    candidate = manager_module.UpdateCandidate(
        collection_id="fixture",
        version="2026-12",
        size_bytes=123_456,
        issued_at="2026-12-01",
    )
    older_started = threading.Event()
    release_older = threading.Event()
    calls_lock = threading.Lock()
    calls = 0

    def discover(path: Path, **kwargs):
        del path, kwargs
        nonlocal calls
        with calls_lock:
            calls += 1
            call = calls
        if call == 1:
            older_started.set()
            assert release_older.wait(timeout=3)
            return [candidate]
        raise manager_module.UpdateDiscoveryError("newer catalog check failed")

    monkeypatch.setattr(manager_module, "discover_updates", discover)
    older_result: list[list[dict[str, object]]] = []

    def run_older_check() -> None:
        older_result.append(state.check_updates())

    older = threading.Thread(target=run_older_check)
    older.start()
    assert older_started.wait(timeout=3)

    with pytest.raises(ManagerError, match="newer catalog check failed"):
        state.check_updates()
    release_older.set()
    older.join(timeout=3)

    assert not older.is_alive()
    assert older_result == [
        [
            {
                "collection_id": "fixture",
                "version": "2026-12",
                "size_bytes": 123_456,
                "issued_at": "2026-12-01",
            }
        ]
    ]
    assert state.available_updates == {}


@pytest.mark.parametrize(
    ("cached", "version", "size"),
    [
        (False, "2026-12", 123_456),
        (True, "2026-11", 123_456),
        (True, "2026-12", 654_321),
    ],
)
def test_manager_rejects_no_check_or_mismatched_update_identity(
    cached: bool, version: str, size: int, tmp_path: Path
) -> None:
    state = _state(tmp_path, lambda: b"")
    if cached:
        state.available_updates["fixture"] = manager_module.UpdateCandidate(
            collection_id="fixture",
            version="2026-12",
            size_bytes=123_456,
            issued_at="2026-12-01",
        )

    with pytest.raises(ManagerError, match="check online again"):
        state.start_fetch("fixture", target_version=version, target_size_bytes=size)
    assert state.operation.state == "idle"


@pytest.mark.parametrize(
    ("installed", "requested", "allowed"),
    [
        ("2026-11", "2026-10", False),
        ("2026-11", "2026-11", False),
        ("2026-11", "2026-11a", True),
        ("2026-11a", "2026-11", False),
        ("2026-11a", "2026-12", True),
    ],
)
def test_server_install_gate_uses_structured_newest_installed_version(
    installed: str,
    requested: str,
    allowed: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = _state(tmp_path, lambda: b"")
    monkeypatch.setattr(
        manager_module,
        "inventory",
        lambda root: [SimpleNamespace(collection_id="wikipedia_en_all_maxi", version=installed)],
    )

    if allowed:
        state._require_strictly_newer_install("wikipedia_en_all_maxi", requested)
    else:
        with pytest.raises(ManagerError, match="not newer than installed"):
            state._require_strictly_newer_install("wikipedia_en_all_maxi", requested)


def test_start_fetch_rechecks_cached_candidate_against_installed_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _state(tmp_path, lambda: b"")
    version = "2026-11a"
    state.available_updates["wikipedia_en_all_maxi"] = manager_module.UpdateCandidate(
        collection_id="wikipedia_en_all_maxi",
        version=version,
        size_bytes=123_456,
        issued_at="2026-11-01",
    )
    monkeypatch.setattr(
        manager_module,
        "inventory",
        lambda root: [SimpleNamespace(collection_id="wikipedia_en_all_maxi", version=version)],
    )

    with pytest.raises(ManagerError, match="not newer than installed"):
        state.start_fetch(
            "wikipedia_en_all_maxi",
            target_version=version,
            target_size_bytes=123_456,
        )
    assert state.operation.state == "idle"


def test_check_updates_does_not_cache_or_render_same_installed_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _state(tmp_path, lambda: b"")
    version = "2026-11a"
    candidate = manager_module.UpdateCandidate(
        collection_id="wikipedia_en_all_maxi",
        version=version,
        size_bytes=123_456,
        issued_at="2026-11-01",
    )
    monkeypatch.setattr(
        manager_module,
        "discover_updates",
        lambda path, **kwargs: [candidate],
    )
    monkeypatch.setattr(
        manager_module,
        "inventory",
        lambda root: [SimpleNamespace(collection_id="wikipedia_en_all_maxi", version=version)],
    )

    assert state.check_updates() == []
    assert state.available_updates == {}


def test_manager_forwards_discovered_target_to_verified_acquisition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _state(tmp_path, lambda: b"")
    archive = _snapshot(state.config.archive_root, "2026-12")
    result = AcquisitionResult(
        collection_id="fixture",
        version="2026-12",
        archive_path=archive,
        manifest_path=archive.parent / "manifest.json",
        sha256="0" * 64,
        size_bytes=archive.stat().st_size,
    )
    captured: dict[str, object] = {}

    def acquire(*args, **kwargs):
        captured.update(kwargs)
        kwargs["before_commit"]()
        return result

    monkeypatch.setattr(manager_module, "acquire_collection", acquire)
    monkeypatch.setattr(state, "_activate", lambda collection_id, version, **kwargs: None)
    finished = threading.Event()
    original_finish = state._finish

    def finish(operation_state: str, detail: str) -> None:
        original_finish(operation_state, detail)
        finished.set()

    monkeypatch.setattr(state, "_finish", finish)
    state.available_updates["fixture"] = manager_module.UpdateCandidate(
        collection_id="fixture",
        version="2026-12",
        size_bytes=123_456,
        issued_at="2026-12-01",
    )

    state.start_fetch("fixture", target_version="2026-12", target_size_bytes=123_456)

    assert finished.wait(timeout=3)
    assert captured["target_version"] == "2026-12"
    assert captured["target_size_bytes"] == 123_456
    assert state.available_updates == {}
    assert state.operation.state == "succeeded"


def test_offline_content_check_and_install_fail_before_network_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _state(tmp_path, lambda: b"")
    state.config = replace(state.config, offline_mode=True)
    calls: list[str] = []
    monkeypatch.setattr(
        manager_module,
        "discover_updates",
        lambda path: calls.append("discover"),
    )
    monkeypatch.setattr(
        manager_module,
        "acquire_collection",
        lambda *args, **kwargs: calls.append("acquire"),
    )

    with pytest.raises(ManagerError, match="disabled in offline mode"):
        state.check_updates()
    with pytest.raises(ManagerError, match="disabled in offline mode"):
        state.start_fetch("fixture")
    state._fetch("fixture")

    assert calls == []
    assert state.operation.state == "failed"
    assert "disabled in offline mode" in (state.operation.detail or "")


@pytest.mark.parametrize(
    "failure",
    [
        "SHA-256 mismatch",
        "zimcheck validation failed",
        "storage budget exceeded",
        "download interrupted",
    ],
)
def test_manager_install_failure_preserves_prior_active_snapshot(
    failure: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _state(tmp_path, lambda: _kiwix_catalog("fixture_2026-01"))
    prior = _snapshot(state.config.archive_root, "2026-01")
    state.set_active("fixture", "2026-01", active=True)
    finished = threading.Event()

    def acquire(*args, **kwargs):
        raise AcquisitionError(failure)

    monkeypatch.setattr(manager_module, "acquire_collection", acquire)
    original_finish = state._finish

    def finish(operation_state: str, detail: str) -> None:
        original_finish(operation_state, detail)
        finished.set()

    monkeypatch.setattr(state, "_finish", finish)

    state.start_fetch("fixture")

    assert finished.wait(timeout=3)
    assert state.operation.state == "failed"
    assert failure in (state.operation.detail or "")
    assert active_version(state.config.archive_root, "fixture") == "2026-01"
    assert os.path.samefile(prior, state.config.archive_root / "active-fixture.zim")


def test_manager_restart_durably_records_interrupted_install(tmp_path: Path) -> None:
    status_path = tmp_path / "status.json"
    operation_path = tmp_path / "operation.json"
    operation_path.write_text(
        json.dumps(
            {
                "state": "running",
                "action": "install",
                "collection_id": "fixture",
                "detail": None,
                "started_at": "2026-11-30T20:00:00+00:00",
                "finished_at": None,
            }
        ),
        encoding="utf-8",
    )
    archive_root = tmp_path / "archive"
    archive_root.mkdir()

    state = ManagerState(
        ManagerConfig(
            registry_path=ROOT / "collections.yaml",
            archive_root=archive_root,
            staging_root=tmp_path / "staging",
            status_path=status_path,
            audit_path=tmp_path / "audit.jsonl",
            reload_callback=lambda: b"",
        )
    )

    persisted = json.loads(operation_path.read_text(encoding="utf-8"))
    assert state.operation.state == "failed"
    assert state.operation.cancellable is False
    assert state.operation.error_code == "interrupted"
    assert state.operation.retryable is True
    assert persisted["state"] == "failed"
    assert persisted["finished_at"]
    assert '"event": "library_install_interrupted"' in state.config.audit_path.read_text(
        encoding="utf-8"
    )


def _removal_state(tmp_path: Path) -> ManagerState:
    """Model the preview with managed cooking versions and a pinned Wikipedia inode."""
    root = tmp_path / "archive"
    pin = tmp_path / "reference"
    pin.mkdir()
    _snapshot(root, "2026-10", "practical_cooking")
    cooking = _snapshot(root, "2026-11", "practical_cooking")
    os.link(cooking, root / "active-practical_cooking.zim")
    wiki = pin / "active-wikipedia_en_all_maxi.zim"
    wiki.write_bytes(b"do not delete")
    wiki.chmod(0o444)
    os.link(wiki, root / wiki.name)
    return ManagerState(
        _manager_config(
            tmp_path,
            reference_root=pin,
            reload_callback=lambda: _kiwix_catalog(*(p.stem for p in root.glob("active-*.zim"))),
        )
    )


def _life(state: ManagerState, key: str) -> dict:
    """Get the current server-side confirmation revision."""
    return next(row for row in state.private_catalog() if row["id"] == key)["lifecycle"]


@pytest.mark.parametrize("key", ["practical_cooking", "wikipedia_en_all_maxi"])
def test_whole_library_round_trip_and_last_library_guard(tmp_path: Path, key: str) -> None:
    """Trash and restore without copying, touching the pin, or losing an old version."""
    state = _removal_state(tmp_path)
    root = state.config.archive_root
    active = root / f"active-{key}.zim"
    pin = state.config.reference_root / "active-wikipedia_en_all_maxi.zim"
    before = {p.relative_to(root): p.stat().st_ino for p in root.rglob("*.zim")}
    details = _life(state, key)
    assert details["can_remove"] and not details["removed"]
    assert details["size_bytes"] == (pin.stat().st_size if key.startswith("wiki") else 14)
    state.change_library(key, details["revision"], restore=False)
    assert not active.exists() and not (root / key).exists()
    assert pin.read_bytes() == b"do not delete"
    other = "practical_cooking" if key.startswith("wiki") else "wikipedia_en_all_maxi"
    last = _life(state, other)
    assert not last["can_remove"]
    with pytest.raises(ManagerError, match="at least one"):
        state.change_library(other, last["revision"], restore=False)
    with pytest.raises(ManagerError, match="Restore"):
        state.start_fetch(key)
    removed = _life(state, key)
    assert removed["removed"]
    state.change_library(key, removed["revision"], restore=True)
    assert before == {p.relative_to(root): p.stat().st_ino for p in root.rglob("*.zim")}


def test_removal_rejects_stale_and_untrusted_targets(tmp_path: Path) -> None:
    """Fail closed on stale confirmation, path injection, and a lookalike archive."""
    state = _removal_state(tmp_path)
    key = "wikipedia_en_all_maxi"
    revision = _life(state, key)["revision"]
    with pytest.raises(ManagerError, match="changed"):
        state.change_library(key, "0" * 64, restore=False)
    with pytest.raises(ManagerError, match="changed"):
        state.change_library("../archive", revision, restore=False)
    with pytest.raises(ManagerError, match="already installed"):
        state.start_fetch(key)
    assert not state._is_strictly_newer_install(key, "2027-01")
    active = state.config.archive_root / f"active-{key}.zim"
    active.unlink()
    active.write_bytes(b"lookalike")
    active.chmod(0o444)
    with pytest.raises(ManagerError, match="changed"):
        state.change_library(key, revision, restore=False)


def test_bad_catalog_rolls_back_library_move(tmp_path: Path) -> None:
    """Removing the wrong collection or losing the remaining library restores the reader."""
    state = _removal_state(tmp_path)
    key = "practical_cooking"
    revision = _life(state, key)["revision"]
    catalogs = iter([_kiwix_catalog(), state.config.reload_callback()])
    state.config = replace(state.config, reload_callback=lambda: next(catalogs))
    with pytest.raises(manager_module.LibraryError, match="previous state preserved"):
        state.change_library(key, revision, restore=False)
    assert active_version(state.config.archive_root, key) == "2026-11"


def test_restore_refuses_corrupt_evidence_and_symlink(tmp_path: Path) -> None:
    """Restoring requires the same verified evidence and a real trash directory."""
    state = _removal_state(tmp_path)
    root = state.config.archive_root
    key = "practical_cooking"
    state.change_library(key, _life(state, key)["revision"], restore=False)
    revision = _life(state, key)["revision"]
    manifest = root / ".trash" / "libraries" / key / "2026-11" / "manifest.json"
    manifest.write_text("{}")
    with pytest.raises(ManagerError, match="changed"):
        state.change_library(key, revision, restore=True)
    assert not (root / f"active-{key}.zim").exists()
    (root / ".trash").rename(root / ".preserved")
    (root / ".trash").symlink_to(root / ".preserved")
    with pytest.raises(manager_module.LibraryError, match="unsafe"):
        state.change_library(key, revision, restore=True)


@pytest.mark.parametrize("versioned", [False, True])
def test_library_drawer_uninstall_and_restore_in_chrome(tmp_path: Path, versioned: bool) -> None:
    """Exercise the real manager and reader together against two disposable archives."""
    import shutil
    import subprocess

    chrome = next(
        (
            str(p)
            for p in (
                shutil.which("google-chrome"),
                shutil.which("chromium"),
                shutil.which("chromium-browser"),
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            )
            if p and Path(p).is_file()
        ),
        None,
    )
    if not chrome:
        pytest.skip("Chrome unavailable")
    state = _removal_state(tmp_path)
    if versioned:
        original_catalog = state.config.reload_callback
        state.config = replace(
            state.config,
            reload_callback=lambda: original_catalog().replace(
                b"active-practical_cooking", b"practical_cooking_2026-11"
            ),
        )
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    origin = f"http://127.0.0.1:{server.server_port}"
    state.config = replace(
        state.config, manager_origin=origin, browser_manager_url=origin + "/settings/"
    )
    state._publish_public_libraries()
    events = []
    probe = """<script>
      window.confirm = () => false;
      const wait = (condition, done) => condition() ? done()
        : setTimeout(() => wait(condition,done),50);
      const find = s => document.querySelector(s);
      const options = () => document.querySelectorAll("#library-picker button[data-book-id]");
      const remove = () => find('#library-picker .library-action:not(:disabled)');
      wait(() => remove() && options().length === 2, () => {
        const wiki = find('[data-library-id="wikipedia_en_all_maxi"]');
        document.body.dataset.wiki = Array.from(wiki.querySelectorAll("button")).some(
          button => ["Download", "Install"].includes(button.textContent))
          ? "duplicate" : "installed";
        const active = find('#library-picker button[aria-pressed="true"]').parentElement;
        document.body.dataset.selectedBook = active.querySelector("[data-book-id]").dataset.bookId;
        const uninstall = Array.from(document.querySelectorAll(".library-card-actions button"))
          .find(button => button.textContent === "Remove" && !button.disabled
            && button.closest(".library-card").dataset.libraryId === "practical_cooking");
        document.body.dataset.uninstall = String(Boolean(uninstall));
        active.querySelector(".library-action").click();
        window.confirm = () => true;
        if (document.body.dataset.selectedBook === "practical_cooking_2026-11") uninstall.click();
        else active.querySelector(".library-action").click();
        const restore = () => Array.from(document.querySelectorAll(".library-card-actions button"))
          .find(button => button.textContent === "Install" && !button.disabled
            && document.body.dataset.selectedBook.includes(
              button.closest(".library-card").dataset.libraryId));
        wait(() => restore() && options().length === 1, () => {
          const label = find('#brand-library').textContent;
          document.body.dataset.switched = String(label === options()[0].textContent);
          const card = restore().closest(".library-card");
          document.body.dataset.reinstall = String(card.innerText.includes("Available")
            && !card.innerText.includes("Trash") && !card.innerText.includes("Download"));
          restore().click();
          wait(() => remove() && options().length === 2,
            () => document.body.dataset.recovered = "yes");
        });
      });
    </script>"""
    reader = (ROOT / "deploy/ui/index.html").read_text().replace("</body>", probe + "</body>")

    if versioned:
        reader = reader.replace(
            "<head>",
            "<head><script>localStorage.setItem('tangleark-library',"
            "'practical_cooking_2026-11')</script>",
        )

    class Reader(_handler(state)):
        def do_GET(self) -> None:
            if self.path == "/":
                body, kind = reader.encode(), "text/html"
            elif self.path == "/status/libraries.json":
                body, kind = (
                    (state.config.status_path.parent / "libraries.json").read_bytes(),
                    "application/json",
                )
            elif self.path.startswith("/catalog/v2/entries"):
                body, kind = state.config.reload_callback(), "application/atom+xml"
            else:
                super().do_GET()
                return
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            events.append(self.path)
            super().do_POST()

    server.RequestHandlerClass = Reader
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = subprocess.run(
            [
                chrome,
                "--headless=new",
                "--disable-background-networking",
                "--disable-extensions",
                "--no-first-run",
                f"--user-data-dir={tmp_path / 'profile'}",
                "--virtual-time-budget=15000",
                "--dump-dom",
                origin + "/#libraries",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=35,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    assert result.returncode == 0, result.stderr[-2000:]
    assert events == ["/settings/api/libraries/uninstall", "/settings/api/libraries/restore"]
    if versioned:
        assert 'data-selected-book="practical_cooking_2026-11"' in result.stdout
    assert 'data-uninstall="true"' in result.stdout
    assert 'data-reinstall="true"' in result.stdout
    assert 'data-wiki="installed"' in result.stdout
    assert 'data-switched="true"' in result.stdout
    assert 'data-recovered="yes"' in result.stdout


@pytest.mark.parametrize("response", [b"OK\n", b"", b"NO\n"])
def test_fixed_kiwix_reload_socket(tmp_path: Path, response: bytes) -> None:
    """Only an explicit success receipt from the fixed restart broker is accepted."""
    import socket
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        path = Path(directory) / "reload.sock"
        state = ManagerState(_manager_config(tmp_path, reload_socket=path))
        received = []
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(path))
            listener.listen()
            listener.settimeout(3)

            def respond() -> None:
                """Record the entire request including the write shutdown."""
                peer, _ = listener.accept()
                with peer:
                    peer.settimeout(3)
                    with peer.makefile("rb") as stream:
                        received.append(stream.read())
                    peer.sendall(response)

            thread = threading.Thread(target=respond, daemon=True)
            thread.start()
            if response == b"OK\n":
                state._restart_kiwix()
            else:
                with pytest.raises(ManagerError, match="rejected"):
                    state._restart_kiwix()
            thread.join(timeout=4)
            assert received == [b"RELOAD\n"]


@pytest.mark.parametrize("restore", [True, False])
@pytest.mark.parametrize("interrupt_after", [1, 2])
def test_interrupted_library_move_reconciled_on_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, restore: bool, interrupt_after: int
) -> None:
    """Simulate process exit between renames or before reload in both directions."""
    state = _removal_state(tmp_path)
    key = "practical_cooking"
    root = state.config.archive_root
    if restore:
        state.change_library(key, _life(state, key)["revision"], restore=False)
    revision = _life(state, key)["revision"]
    rename = os.rename
    calls = 0

    def interrupt(source: Path, target: Path) -> None:
        """Stop after a durable namespace change without running Python compensation."""
        nonlocal calls
        rename(source, target)
        calls += 1
        if calls == interrupt_after:
            raise SystemExit

    with monkeypatch.context() as patch:
        patch.setattr(os, "rename", interrupt)
        with pytest.raises(SystemExit):
            state.change_library(key, revision, restore=restore)

    assert (root / ".trash/libraries/.pending").exists()
    restarted = ManagerState(state.config)
    assert _life(restarted, key)["removed"] is restore
    assert not (root / ".trash/libraries/.pending").exists()
    restarted.change_library(key, _life(restarted, key)["revision"], restore=restore)
    assert _life(restarted, key)["removed"] is not restore


def test_active_book_ids_verify_version_through_uninstall_and_restore(tmp_path: Path) -> None:
    """Use the same real-world Kiwix link IDs for activation, removal, and restoration."""
    state = _removal_state(tmp_path)
    key = "practical_cooking"
    state.set_active(key, "2026-10", active=True)
    assert active_version(state.config.archive_root, key) == "2026-10"
    with pytest.raises(ManagerError, match="requested version"):
        state._reload_browser(key, "2026-11")
    state.change_library(key, _life(state, key)["revision"], restore=False)
    state.change_library(key, _life(state, key)["revision"], restore=True)
    assert active_version(state.config.archive_root, key) == "2026-10"


def test_versioned_catalog_proof_requires_matching_active_file(tmp_path: Path) -> None:
    """Also accept old-style Kiwix IDs only for the version still linked on disk."""
    state = _removal_state(tmp_path)
    books = ["active-wikipedia_en_all_maxi", "practical_cooking_2026-11"]
    state.config = replace(state.config, reload_callback=lambda: _kiwix_catalog(*books))
    state._reload_inventory()
    books[1] = "practical_cooking_2026-10"
    with pytest.raises(ManagerError, match="expected set"):
        state._reload_inventory()


@pytest.mark.parametrize("fault", ["inventory", "callback"])
def test_active_proof_io_failure_restores_prior_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    """A failed post-reload proof must trigger rollback before returning an error."""
    import tangleark.library as library

    state = _removal_state(tmp_path)
    key = "practical_cooking"
    root = state.config.archive_root
    original = library._validate_installed_snapshot
    attempts = []

    def fail_once(directory, collection_id, version):
        """Simulate a validation read failure only on the newly activated inode."""
        if fault == "inventory" and version == "2026-10" and len(attempts) == 1:
            monkeypatch.setattr(library, "_validate_installed_snapshot", original)
            raise OSError("read failed")
        return original(directory, collection_id, version)

    def reload() -> bytes:
        """Report the version seen on each restart."""
        attempts.append((root / f"active-{key}.zim").read_bytes())
        if fault == "callback" and len(attempts) == 1:
            raise OSError("catalog unavailable")
        return _kiwix_catalog(f"active-{key}", "active-wikipedia_en_all_maxi")

    monkeypatch.setattr(library, "_validate_installed_snapshot", fail_once)
    state.config = replace(state.config, reload_callback=reload)
    with pytest.raises(ManagerError, match="prior snapshot 2026-11 was restored"):
        state.set_active(key, "2026-10", active=True)
    assert attempts == [b"2026-10", b"2026-11"]
    assert active_version(root, key) == "2026-11"


def test_coming_soon_projects_only_public_summary(manager_server: str, monkeypatch) -> None:
    monkeypatch.setattr(
        "tangleark.roadmap._issues",
        lambda: [
            {
                "number": 9,
                "state": "open",
                "author_association": "OWNER",
                "title": "Maps",
                "body": "## What\n\nDownload regional maps.\n\n## Internal\nDetails",
            }
        ],
    )
    with urlopen(f"{manager_server}/api/coming-soon") as response:
        assert json.load(response) == {
            "items": [{"number": 9, "title": "Maps", "summary": "Download regional maps."}]
        }
