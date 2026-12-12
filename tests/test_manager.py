"""Security-boundary tests for the separate operator listener."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import replace
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

import tangleark.manager as manager_module
from tangleark.auth import initialize_fresh_auth
from tangleark.fetch import AcquisitionError, AcquisitionPolicyError, AcquisitionResult
from tangleark.library import active_version
from tangleark.manager import (
    UNTRUSTED_CORPUS_BOUNDARY,
    ManagerConfig,
    ManagerError,
    ManagerState,
    _handler,
    _initial_setup_allowed,
    _manager_html,
    _normalize_host_header,
    _publish_browser_manager_config,
    _verify_catalog_snapshot,
    parse_reload_command,
    serve,
)

ROOT = Path(__file__).parents[1]
TOKEN = "a" * 32


def _manager_config(tmp_path: Path, **overrides) -> ManagerConfig:
    values = {
        "registry_path": ROOT / "collections.yaml",
        "archive_root": tmp_path / "archive",
        "staging_root": tmp_path / "staging",
        "status_path": tmp_path / "status" / "update.json",
        "audit_path": tmp_path / "status" / "audit.jsonl",
        "token": TOKEN,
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


def test_settings_credits_visual_works_with_a_safe_external_link() -> None:
    html = manager_module._MANAGER_HTML

    assert "Brought to you by" in html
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
        archive_host_header="ark.example.test:8443",
    )

    html = _manager_html(config)

    assert 'class="back-link"' in html
    assert 'href="https://ark.example.test:8443/"' in html
    assert 'href="https://ark.example.test:8443/#help-content"' in html
    assert "Help &amp; installed catalog" in html
    assert "← Back to TangleArk" in html
    assert manager_module._LIBRARY_URL_MARKER not in html
    assert 'href="/settings/manager.css"' in html
    assert 'src="/settings/manager.js"' in html
    assert "'/settings/api/libraries'" in manager_module._manager_js(config)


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


def test_first_setup_allows_local_or_exact_configured_https_browser(tmp_path: Path) -> None:
    local = _manager_config(tmp_path, manager_origin="http://127.0.0.1:8081")
    remote = _manager_config(
        tmp_path,
        manager_origin="https://manager.example.test:8443",
        browser_manager_url="https://manager.example.test:8443/settings/",
        archive_host_header="manager.example.test:8443",
    )

    assert _initial_setup_allowed(local, "127.0.0.1") is True
    assert _initial_setup_allowed(remote, "127.0.0.1") is True
    assert _initial_setup_allowed(remote, "192.0.2.10") is True


@pytest.mark.parametrize(
    ("manager_origin", "browser_manager_url"),
    [
        ("https://manager.example.test", None),
        ("https://manager.example.test", "http://manager.example.test/"),
        ("https://manager.example.test", "https://other.example.test/"),
        ("https://manager.example.test", "https://manager.example.test/path"),
        ("https://manager.example.test", "https://user:secret@manager.example.test/"),
        ("https://manager.example.test", " https://manager.example.test/"),
    ],
)
def test_first_setup_rejects_untrusted_remote_browser_configuration(
    manager_origin: str,
    browser_manager_url: str | None,
    tmp_path: Path,
) -> None:
    config = _manager_config(
        tmp_path,
        manager_origin=manager_origin,
        browser_manager_url=browser_manager_url,
    )

    assert _initial_setup_allowed(config, "192.0.2.10") is False


def test_browser_manager_config_requires_an_explicit_matching_secure_origin(tmp_path: Path) -> None:
    config = _manager_config(
        tmp_path,
        manager_origin="https://manager.example.com:443",
        browser_manager_url="https://manager.example.com/settings/",
        archive_host_header="manager.example.com",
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


def test_browser_manager_config_rejects_a_different_reader_effective_port(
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


def _snapshot(root: Path, version: str) -> Path:
    directory = root / "fixture" / version
    directory.mkdir(parents=True, exist_ok=True)
    archive = directory / f"fixture_{version}.zim"
    archive.write_bytes(version.encode())
    report = b'{"status":"verified"}\n'
    (directory / "zimcheck-report.json").write_bytes(report)
    (directory / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "collection_id": "fixture",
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
            token=TOKEN,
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
            token=TOKEN,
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


def test_archive_content_cannot_read_manager_api_without_token(manager_server: str) -> None:
    with pytest.raises(HTTPError) as error:
        urlopen(f"{manager_server}/api/status")
    assert error.value.code == 401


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


def test_authenticated_catalog_is_readable(manager_server: str) -> None:
    request = Request(
        f"{manager_server}/api/libraries",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    with urlopen(request) as response:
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
    request = Request(
        f"{manager_server}/api/status",
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    with urlopen(request) as response:
        raw = response.read().decode()
        payload = json.loads(raw)

    assert payload["capacity"]["free_bytes"] > 0
    assert payload["capacity"]["configured_budget_bytes"] == 900_000_000_000
    assert "share" not in payload
    assert "/api/share" not in raw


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


def test_manager_refuses_archive_origin_on_its_own_listener(tmp_path: Path) -> None:
    config = ManagerConfig(
        registry_path=ROOT / "collections.yaml",
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        status_path=tmp_path / "status.json",
        audit_path=tmp_path / "audit.jsonl",
        token=TOKEN,
        archive_origin="http://localhost:8081/",
        manager_origin="http://127.0.0.1:8081",
    )

    with pytest.raises(ManagerError, match="must not target"):
        serve(config)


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
    assert 'id="check-updates"' in html
    assert "/api/libraries/check-updates" in script
    assert "checkUpdates.disabled=offlineMode" in script
    assert "/api/libraries/import" not in script
    assert "innerHTML" not in script
    assert "textContent" in script
    assert "/api/share/" not in script
    assert "transfer.progress_percent" in script
    assert "transfer.downloaded_bytes" not in script
    assert "transfer.expected_bytes" not in script
    assert "Manager token" not in html
    assert "localStorage" not in script
    assert "sessionBearer" in script
    assert "sessionCsrf" in script
    assert "renderAuth('signed-in')" in script
    assert "const liveMode=await fetchAuthMode()" in script
    assert "if(liveMode!==authMode){renderAuth(liveMode)" in script
    assert "Settings protection changed while this page was open" in script
    assert "catch(error){await initializeAuth();authStatus.textContent=error.message}" in script
    assert "clearAuthFields()" in script
    assert "authSubmit.hidden=signedIn" in script
    assert 'id="password-row"' in html
    assert 'id="password-help"' in html
    assert "Use 10-256 characters" in html
    assert 'id="first-library"' in html
    assert "Install your first offline library" in html
    assert "/api/onboarding" in script
    assert "The built-in demo is ready." in script
    assert "available as your first offline library" in script
    assert "Plan for about ${peak} GB free during installation" in script
    assert "Plan for about ${peak} GB free at peak" in script
    assert "is not bundled with TangleArk" in script
    assert "Create password to install" in script
    assert "firstLibraryAction.addEventListener" in script
    assert "updateOnboardingFromCatalog(items)" in script
    assert "library.active_version||(installed[0]&&installed[0].version)" in script
    assert "Install disabled — review pending" in script
    assert "Observed update pattern:" in script
    assert "Last catalog release:" in script
    assert "Last update check:" in script
    assert "catalog-category" in manager_module._MANAGER_CSS
    assert "group.category.name" in script
    assert "formatSize(library.size_bytes)" in script
    assert "Direct source:" in script
    assert "Checksum:" in script
    assert "Attribution:" in script
    assert "Reinstall current" not in script
    assert "Installed · current" in script
    assert "Installed · update available" in script
    assert "Installed · current" in script
    assert "stateText='Active'" in script
    assert "stateText='Review pending'" in script
    assert "stateText=phase==='verifying'||phase==='validating'?'Verifying'" in script
    assert "states.append(element('span','Offline','pill offline'))" in script
    assert "snapshot.collection_id||library.id" in script
    assert 'id="protected-settings" hidden' in html
    assert '</section></div>\n<section class="card settings-locked" id="software-updates"' in html
    assert 'id="software-check" class="secondary" type="button" disabled' in html
    assert 'id="software-check-control" tabindex="0"' in html
    assert 'title="Create or enter your Settings password to unlock Check now."' in html
    assert 'id="software-unlock-hint"' in html
    assert "settings-locked" in manager_module._MANAGER_CSS
    assert "content:attr(data-locked-message)" in manager_module._MANAGER_CSS
    assert 'id="software-automatic" type="checkbox" checked disabled' in html
    assert "Automatic software updates (On by default)" in html
    assert "softwareCheck.disabled=!signedIn;softwareAutomatic.disabled=!signedIn" in script
    assert "softwareSection.classList.toggle('settings-locked',!signedIn)" in script
    assert "softwareUnlock.hidden=signedIn" in script
    assert "Automatic updates are On by default." in script
    assert "confirm live status or use Check now" in script
    assert "[hidden]{display:none!important}" in manager_module._MANAGER_CSS
    assert "protectedSettings.hidden=!signedIn" in script


def test_fresh_settings_password_onboarding_issues_ephemeral_session(tmp_path: Path) -> None:
    auth_path = tmp_path / "private" / "settings-auth.json"
    initialize_fresh_auth(auth_path)
    state = ManagerState(
        _manager_config(
            tmp_path,
            auth_path=auth_path,
            manager_origin="http://127.0.0.1:8081",
        )
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    origin = f"http://127.0.0.1:{server.server_port}"
    state.config = replace(state.config, manager_origin=origin)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urlopen(f"{origin}/api/auth/state") as response:
            assert json.load(response) == {"mode": "setup"}
        request = Request(
            f"{origin}/api/auth/setup",
            data=json.dumps(
                {
                    "password": "friendly settings password",
                    "confirmation": "friendly settings password",
                }
            ).encode(),
            method="POST",
            headers={"Content-Type": "application/json", "Origin": origin},
        )
        with urlopen(request) as response:
            session = json.load(response)
        assert session["bearer"] != session["csrf"]
        assert TOKEN not in session.values()
        audit = state.config.audit_path.read_text(encoding="utf-8")
        assert "friendly settings password" not in audit
        assert session["bearer"] not in audit
        assert session["csrf"] not in audit

        request = Request(
            f"{origin}/api/status",
            headers={"Authorization": f"Bearer {session['bearer']}"},
        )
        with urlopen(request) as response:
            assert json.load(response)["release"]["version"] == "Unknown"

        request = Request(
            f"{origin}/api/software-updates/check",
            data=b"{}",
            method="POST",
            headers={
                "Authorization": f"Bearer {session['bearer']}",
                "Content-Type": "application/json",
                "Origin": origin,
                "X-TangleArk-CSRF": "wrong",
            },
        )
        with pytest.raises(HTTPError) as error:
            urlopen(request)
        assert error.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_authenticated_content_check_enforces_origin_and_csrf(
    manager_server: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(manager_module, "discover_updates", lambda path, **kwargs: [])
    headers = {
        "Authorization": f"Bearer {TOKEN}",
        "Content-Type": "application/json",
        "Origin": manager_server,
        "X-TangleArk-CSRF": TOKEN,
    }
    request = Request(
        f"{manager_server}/api/libraries/check-updates",
        data=b"{}",
        method="POST",
        headers=headers,
    )
    with urlopen(request) as response:
        assert json.load(response) == {"updates": []}

    for changed in (
        {"Authorization": "Bearer wrong"},
        {"Origin": "http://127.0.0.1:8080"},
        {"X-TangleArk-CSRF": "wrong"},
    ):
        request = Request(
            f"{manager_server}/api/libraries/check-updates",
            data=b"{}",
            method="POST",
            headers={**headers, **changed},
        )
        with pytest.raises(HTTPError) as error:
            urlopen(request)
        assert error.value.code == 403


def test_manager_rejects_dns_rebinding_host_before_bearer_use(manager_server: str) -> None:
    """An attacker-controlled loopback-resolving hostname receives only a 421."""
    request = Request(
        f"{manager_server}/api/status",
        headers={"Host": "attacker.example", "Authorization": f"Bearer {TOKEN}"},
    )
    with pytest.raises(HTTPError) as error:
        urlopen(request)
    assert error.value.code == 421
    assert TOKEN not in error.value.read().decode()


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
    monkeypatch.setenv("TANGLEARK_MANAGER_TOKEN", "do-not-forward")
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
    assert "TANGLEARK_MANAGER_TOKEN" not in child_environments[0]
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
        token=TOKEN,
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
        return result

    monkeypatch.setattr(manager_module, "acquire_collection", acquire)
    monkeypatch.setattr(state, "_activate", lambda collection_id, version: None)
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
            token=TOKEN,
            reload_callback=lambda: b"",
        )
    )

    persisted = json.loads(operation_path.read_text(encoding="utf-8"))
    assert state.operation.state == "interrupted"
    assert persisted["state"] == "interrupted"
    assert persisted["finished_at"]
    assert '"event": "library_install_interrupted"' in state.config.audit_path.read_text(
        encoding="utf-8"
    )
