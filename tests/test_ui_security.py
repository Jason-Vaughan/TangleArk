"""Hostile-content and public-projection tests for the offline browser shell."""

from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[1]
INDEX_PATH = ROOT / "deploy" / "ui" / "index.html"
INDEX = INDEX_PATH.read_text(encoding="utf-8")


def _function_source(name: str) -> str:
    """Extract one top-level JavaScript function from the inline application."""
    start = INDEX.index(f"function {name}(")
    opening = INDEX.index("{", start)
    depth = 0
    for offset in range(opening, len(INDEX)):
        character = INDEX[offset]
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth == 0:
                return INDEX[start : offset + 1]
    raise AssertionError(f"unterminated JavaScript function: {name}")


def _run_node(source: str) -> object:
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is unavailable for inline JavaScript contract tests")
    completed = subprocess.run(
        [node, "-e", source],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    return json.loads(completed.stdout)


def test_reader_is_an_opaque_hostile_content_boundary() -> None:
    """Keep archive scripts in a minimal opaque-origin sandbox."""
    assert 'sandbox="allow-scripts"' in INDEX
    assert 'referrerpolicy="no-referrer"' in INDEX
    for forbidden in (
        "allow-same-origin",
        "allow-top-navigation",
        "allow-popups",
        "allow-forms",
        "allow-downloads",
        "contentDocument",
        "contentWindow",
        'addEventListener("message"',
        "onmessage",
    ):
        assert forbidden not in INDEX
    assert 'id="reader-open"' not in INDEX
    assert "Integrity checked, not publisher-authenticated" in INDEX
    assert "Sandboxed articles" in INDEX
    assert "External requests blocked" not in INDEX
    assert "integrity checks do not authenticate the publisher" in INDEX


def test_header_and_offline_help_keep_the_mvp_contract_local() -> None:
    """Keep Help offline and expose only validated local status metadata."""
    assert (
        '<a class="brand-library" id="brand-library" href="/" '
        'aria-current="page" hidden>Wikipedia</a>'
    ) in INDEX
    assert 'class="brand-version" id="brand-version" hidden' in INDEX
    assert 'id="about-version">Unavailable</strong>' in INDEX
    assert "Offline · ${library.title} · ${snapshot}" in INDEX
    assert 'id="library-menu-label" aria-controls="library-drawer"' in INDEX
    assert ">Libraries</summary>" in INDEX
    assert "libraryMenu.hidden = libraries.length < 2" not in INDEX
    assert 'libraryMenuLabel.textContent = "Libraries"' in INDEX
    assert INDEX.count('id="brand-library"') == 1
    assert 'id="library-manager-link"' not in INDEX
    assert "Open Library Settings" not in INDEX
    assert 'id="installed-library-label"' not in INDEX
    assert 'id="installed-libraries-title">Installed libraries</h3>' in INDEX
    assert "brandLibrary.textContent = library.title" in INDEX
    assert 'id="library-operation-title">Download status</h3>' in INDEX
    assert 'id="library-operation-progress"' in INDEX
    assert 'aria-label="Library download progress"' in INDEX
    assert '<a class="brand" href="/">' in INDEX
    assert 'aria-label="TangleArk home"' not in INDEX
    assert 'id="available-libraries-title">Available libraries</h3>' in INDEX
    assert 'id="library-check-updates"' in INDEX
    assert 'id="library-catalog-search"' in INDEX
    assert 'id="local-install-title">Local install</h3>' in INDEX
    assert "Local install is unavailable until secure import support is connected." in INDEX
    assert 'id="local-install-unlock"' not in INDEX
    assert 'id="library-auth"' not in INDEX
    assert 'id="library-password"' not in INDEX
    assert 'id="local-install-link"' not in INDEX
    assert "const realLibraries = libraries.filter" in INDEX
    assert 'aria-haspopup="dialog"' in INDEX
    assert 'aria-controls="help-dialog"' in INDEX
    assert '<dialog class="help-dialog" id="help-dialog"' in INDEX
    assert "Available without internet" in INDEX
    assert 'href="#help-plans">Coming soon' in INDEX
    assert "Coming soon" in INDEX
    assert 'settingsRequest("/coming-soon")' in INDEX
    assert "These features are planned for future releases." in INDEX
    assert "api.github.com" not in INDEX
    assert "Maps and ARK mode" not in INDEX
    assert '<a href="#help-content">Manage libraries</a>' in INDEX
    assert 'id="help-open-libraries">Open Libraries</button>' in INDEX
    assert "WAN connection" not in INDEX
    assert "Downloadable libraries:</strong>" not in INDEX
    assert 'aria-label="Coming soon Help sections"' not in INDEX
    assert '<a href="#help-software-updates">Software updates</a>' in INDEX
    assert '<a href="#help-about">About TangleArk</a>' in INDEX
    header = INDEX.split("<nav ", 1)[1].split("</nav>", 1)[0]
    assert INDEX.count("Brought to you by") == 1
    assert header.index('class="brand"') < header.index("Brought to you by")
    assert 'href="https://visualworksllc.com/"' in header
    assert INDEX.count('href="https://visualworksllc.com/"') == 2
    assert INDEX.count('rel="noopener noreferrer"') >= 3
    assert INDEX.count('referrerpolicy="no-referrer"') >= 3
    assert "Offline snapshots may be incomplete, outdated, or inaccurate." in INDEX
    for risk in ("medical", "navigation", "emergency", "legal", "safety-critical"):
        assert risk in INDEX

    assert 'exactObject(value, ["schema", "available", "settings_url", "release_version"])' in INDEX
    assert "value.schema !== 3" in INDEX
    assert 'id="manager-link"' in INDEX
    assert 'target="_blank"' in INDEX
    assert 'rel="noopener noreferrer"' in INDEX
    assert 'referrerpolicy="no-referrer"' in INDEX
    assert 'settingsLink.setAttribute("href", payload.settings_url)' in INDEX
    assert 'settingsLink.removeAttribute("href")' in INDEX
    assert "Manager available locally" not in INDEX
    assert 'fetch("/status/manager.json"' in INDEX
    without_approved_credit = INDEX.replace('href="https://visualworksllc.com/"', "")
    for remote_asset in ('src="http://', 'src="https://', 'href="http://', 'href="https://'):
        assert remote_asset not in without_approved_credit


def test_help_keyboard_focus_and_responsive_header_contracts() -> None:
    """Keep dialog keyboard behavior and narrow header placement explicit."""
    opening = _function_source("openHelp")
    assert 'showHelpRoute("help-start")' in opening
    assert "helpDialog.showModal()" in opening
    assert "helpTitle.focus()" in opening
    closing = _function_source("closeHelp")
    assert "helpDialog.close()" in closing
    assert "helpButton.focus()" in closing
    navigation = _function_source("navigateHelp")
    assert "event.preventDefault()" in navigation
    assert "link.focus(" in navigation
    assert "showHelpRoute(route)" in navigation
    deep_link = _function_source("openHelpFromLocation")
    assert "helpRouteFromLocation()" in deep_link
    assert "showHelpRoute(route)" in deep_link
    for source in (opening, closing, navigation, deep_link):
        for forbidden in ("pushState", "replaceState", "history.back", "history.go"):
            assert forbidden not in source
    assert 'id="help-back"' not in INDEX
    assert 'helpDialog.addEventListener("click", navigateHelp)' in INDEX
    assert 'window.addEventListener("hashchange", openHelpFromLocation)' in INDEX
    assert "openHelpFromLocation()" in INDEX
    focus_trap = _function_source("containHelpFocus")
    assert 'event.key !== "Tab"' in focus_trap
    assert "event.shiftKey" in focus_trap
    assert "last.focus()" in focus_trap
    assert "first.focus()" in focus_trap
    assert 'if (event.key !== "Escape") return;' in INDEX
    assert 'helpDialog.addEventListener("close",' in INDEX
    assert "if (!libraryMenu.open) helpButton.focus();" in INDEX
    assert 'title="Select, install, or remove libraries"' in INDEX
    assert 'class="archive-pill"' not in INDEX
    assert INDEX.index('id="library-drawer"') < INDEX.index('id="archive-status"')
    assert 'window.location.hash === "#libraries"' in INDEX
    assert 'libraryMenuLabel.setAttribute("aria-expanded", String(libraryMenu.open))' in INDEX
    assert 'event.key === "Escape"' in INDEX
    assert 'event.key !== "Tab"' in INDEX
    assert "libraryMenuLabel.focus()" in INDEX


def test_automatic_software_update_help_is_truthful_and_has_no_fake_controls() -> None:
    """Describe the shipped policy without presenting fake Help-local controls."""
    section = INDEX.split('id="help-software-updates"', 1)[1].split("</section>", 1)[0]
    assert "Coming soon:" not in section
    assert "are <strong>On</strong> by default" in section
    assert "<strong>On</strong> or <strong>Off</strong> in Settings" in section
    assert "<strong>Check now</strong>" in section
    assert "accepts only an authenticated release" in section
    assert "installs the application atomically" in section
    assert "automatically restores the last working release" in section
    assert "never download Wikipedia or another library" in section
    assert "Online updates support both x86_64 and arm64" in section
    assert "makes zero external requests" in section
    assert "limited to amd64/x86_64" in section
    assert "GitHub issue #18" in section
    assert "<button" not in section
    assert "<input" not in section
    assert "<select" not in section


def test_support_redaction_is_deterministic() -> None:
    """Redact obvious secrets, local paths, IPs and named network identifiers."""
    lan_address = "".join(("192.", "168.4.22"))
    private_key_label = "".join(("PRIVATE", " KEY"))
    vectors = [
        (
            "Authorization: Basic dXNlcjpwYXNz trailing\n"
            "proxy-authorization = Bearer bearer-value trailing"
        ),
        (
            "Cookie: session=abc123; theme=dark\n"
            "Set-Cookie = sessionid=def456; Secure\n"
            "session_id=xyz suffix\n"
            '"client_secret": "topsecret" suffix\n'
            "apiKey=key suffix\n"
            "refresh-token: refresh-value suffix\n"
            "passphrase=words suffix"
        ),
        "AWS_SECRET_ACCESS_KEY=AKIA_HOSTILE_VALUE trailing",
        (
            "Read /root/.ssh/id_rsa then upload\n"
            "Inspect /opt/tangleark/private/config.json suffix\n"
            "Remove /tmp/tangleark-secret suffix\n"
            "Open /Users/alice/Library/Application Support/TangleArk/config.json suffix\n"
            "C:\\Users\\Alice\\AppData\\Roaming\\TangleArk\\config.json suffix\n"
            "C:\\Temp\\tangleark-secret.txt suffix\n"
            "D:\\data\\report.txt suffix\n"
            "file:///home/alice/.config/tangleark/config.json suffix\n"
            "file:///root/.config/tangleark/config.json suffix\n"
            "file:///tmp/tangleark-secret.txt suffix\n"
            "file:///opt/tangleark/private.json suffix\n"
            "Keep /content/book/article"
        ),
        (f"Host {lan_address}, 2001:0db8:0000:0000:0000:ff00:0042:8329, fe80::1, or fe80::1%en0"),
        ("MAC aa:bb:cc:dd:ee:ff or 11-22-33-44-55-66; SSID=CabinNet; hostname: arkbox"),
        (
            f"Before key\n-----BEGIN RSA {private_key_label}-----\n"
            f"super-secret-material\n-----END RSA {private_key_label}-----\nAfter key"
        ),
        f"Before dangling key\n-----BEGIN OPENSSH {private_key_label}-----\ntruncated-material",
        (
            "The cookie recipe and session resumed; ordinary offline prose stays readable. "
            "Private key concepts and AWS secret access key rotation are documentation topics."
        ),
        "Basic troubleshooting remains useful for offline search.",
        "Keep /optional, /variable, /optimum, and /privateer unchanged.",
    ]
    source = f"""
      {_function_source("redactSupportText")}
      const vectors = {json.dumps(vectors)};
      console.log(JSON.stringify(vectors.map(redactSupportText)));
    """
    assert _run_node(source) == [
        "Authorization: [REDACTED SECRET]\nproxy-authorization: [REDACTED SECRET]",
        (
            "Cookie: [REDACTED SECRET]\n"
            "Set-Cookie= [REDACTED SECRET]\n"
            "session_id= [REDACTED SECRET]\n"
            '"client_secret": [REDACTED SECRET]\n'
            "apiKey= [REDACTED SECRET]\n"
            "refresh-token: [REDACTED SECRET]\n"
            "passphrase= [REDACTED SECRET]"
        ),
        "AWS_SECRET_ACCESS_KEY= [REDACTED SECRET]",
        (
            "Read [REDACTED PATH]\nInspect [REDACTED PATH]\nRemove [REDACTED PATH]\n"
            "Open [REDACTED PATH]\n[REDACTED PATH]\n[REDACTED PATH]\n"
            "[REDACTED PATH]\n[REDACTED PATH]\n[REDACTED PATH]\n"
            "[REDACTED PATH]\n[REDACTED PATH]\nKeep /content/book/article"
        ),
        "Host [REDACTED IP], [REDACTED IP], [REDACTED IP], or [REDACTED IP]",
        (
            "MAC [REDACTED NETWORK ID] or [REDACTED NETWORK ID]; "
            "SSID= [REDACTED NETWORK ID]; hostname: [REDACTED NETWORK ID]"
        ),
        "Before key\n[REDACTED PRIVATE KEY]\nAfter key",
        "Before dangling key\n[REDACTED PRIVATE KEY]",
        (
            "The cookie recipe and session resumed; ordinary offline prose stays readable. "
            "Private key concepts and AWS secret access key rotation are documentation topics."
        ),
        "Basic troubleshooting remains useful for offline search.",
        "Keep /optional, /variable, /optimum, and /privateer unchanged.",
    ]


def test_support_report_requires_preview_before_local_download() -> None:
    """Prove the support path has an explicit gate and no send mechanism."""
    preview = _function_source("previewSupportReport")
    download = _function_source("downloadSupportReport")
    builder = _function_source("buildSupportReport")
    assert "event.preventDefault()" in preview
    assert "pendingSupportReport = buildSupportReport" in preview
    assert "supportPreview.textContent = pendingSupportReport" in preview
    assert "if (!pendingSupportReport) return" in download
    assert "new Blob([pendingSupportReport]" in download
    assert 'download.download = "tangleark-support-report.txt"' in download
    assert "document.body.append(download)" in download
    assert "download.click()" in download
    assert "No diagnostics were collected or sent." in builder
    for forbidden in ("fetch(", "XMLHttpRequest", "sendBeacon", "WebSocket"):
        assert forbidden not in preview
        assert forbidden not in download
        assert forbidden not in builder
    assert '<form class="support-form" id="support-form">' in INDEX
    assert 'id="support-download" type="button" hidden' in INDEX
    assert 'supportForm.addEventListener("submit", previewSupportReport)' in INDEX


def test_every_shell_archive_destination_uses_the_canonical_validator() -> None:
    """Cover catalog, search, deep-link, reader and history destinations."""
    validator = _function_source("canonicalContentURL")
    assert "new URL(candidate, location.origin)" in validator
    assert "url.origin !== location.origin" in validator
    assert 'url.pathname.startsWith("/content/")' in validator
    assert "%(?:2e|5c|2f|25)" in validator

    for expected_use in (
        'canonicalContentURL(contentLink?.getAttribute("href") || "")',
        'canonicalContentURL(item.querySelector("link")?.textContent?.trim() || "")',
        "canonicalContentURL(href)",
        "canonicalContentURL(initialArticle)",
    ):
        assert expected_use in INDEX
    assert "readerFrame.src = destination.href" in INDEX


def test_canonical_content_url_rejects_path_and_origin_escapes() -> None:
    """Reject ambiguous URLs before any archive-controlled destination reaches the DOM."""
    vectors = [
        "/content/book/article",
        "/content/book/article?query=yes#section",
        "/content/book/",
        "https://archive.example/content/book/article",
        "/content/",
        "/search?pattern=x",
        "//evil.example/content/book/article",
        "https://evil.example/content/book/article",
        "https://user:pass@archive.example/content/book/article",
        "/content/book/../admin",
        "/content/book/%2e%2e/admin",
        "/content/book/%252e%252e/admin",
        "/content/book/%5cadmin",
        "/content/book/%2fadmin",
        "/content//book/article",
        "/content/book\\admin",
        " /content/book/article",
        "javascript:alert(1)",
    ]
    source = f"""
      const location = {{ origin: "https://archive.example" }};
      {_function_source("canonicalContentURL")}
      const vectors = {json.dumps(vectors)};
      console.log(JSON.stringify(vectors.map((value) => canonicalContentURL(value)?.href || null)));
    """
    assert _run_node(source) == [
        "/content/book/article",
        "/content/book/article?query=yes#section",
        "/content/book/",
        "/content/book/article",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    ]


def test_public_status_parsers_accept_only_the_locked_shapes() -> None:
    """Fail closed on private, extra, malformed or legacy status fields."""
    manager_vectors = [
        {
            "schema": 3,
            "available": True,
            "settings_url": "https://settings.example/settings/",
            "release_version": "v0.1.2",
        },
        {
            "schema": 3,
            "available": True,
            "settings_url": "https://reader.example/settings/",
            "release_version": "v0.1.2",
        },
        {"schema": 3, "available": False, "settings_url": None, "release_version": "v0.1.2"},
        {
            "schema": 2,
            "available": True,
            "settings_url": "https://settings.example/settings/",
            "release_version": "v0.1.2",
        },
        {
            "schema": 3,
            "available": 1,
            "settings_url": "https://settings.example/settings/",
            "release_version": "v0.1.2",
        },
        {
            "schema": 3,
            "available": True,
            "settings_url": "http://settings.example/",
            "release_version": "v0.1.2",
        },
        {
            "schema": 3,
            "available": True,
            "settings_url": "https://settings.example/settings/",
            "release_version": "1.2",
        },
        {
            "schema": 3,
            "available": True,
            "settings_url": "https://settings.example/settings/",
            "release_version": "v0.1.2",
            "manager_url": "private",
        },
    ]
    update_vectors = [
        {"schema": 1, "state": "downloading", "progress_percent": 42},
        {"schema": 1, "state": "verifying", "progress_percent": None},
        {"schema": 1, "state": "failed", "progress_percent": 0, "error": "private"},
        {"schema": 1, "state": "downloading", "progress_percent": 42.5},
        {"schema": 1, "state": "unknown", "progress_percent": 42},
        {"schema": 1, "state": "ready", "progress_percent": 101},
        {"schema_version": 1, "state": "ready", "percent": 100},
    ]
    source = f"""
      const location = {{ origin: "https://settings.example" }};
      {_function_source("exactObject")}
      {_function_source("canonicalSettingsURL")}
      {_function_source("managerStatus")}
      {_function_source("updateStatus")}
      const managers = {json.dumps(manager_vectors)};
      const updates = {json.dumps(update_vectors)};
      console.log(JSON.stringify({{
        managers: managers.map(managerStatus),
        updates: updates.map(updateStatus)
      }}));
    """
    assert _run_node(source) == {
        "managers": [
            {
                "schema": 3,
                "available": True,
                "settings_url": "https://settings.example/settings/",
                "release_version": "v0.1.2",
            },
            None,
            {"schema": 3, "available": False, "settings_url": None, "release_version": "v0.1.2"},
            None,
            None,
            None,
            None,
            None,
        ],
        "updates": [
            {"schema": 1, "state": "downloading", "progress_percent": 42},
            {"schema": 1, "state": "verifying", "progress_percent": None},
            None,
            None,
            None,
            None,
            None,
        ],
    }
    for private_name in (
        "manager_url",
        "target_version",
        "downloaded_bytes",
        "expected_bytes",
        "schema_version",
    ):
        assert private_name not in _function_source("managerStatus")


def test_settings_url_accepts_only_https_settings_path_or_loopback_http_root() -> None:
    """Reject credentials, wrong paths, remote HTTP and parser-normalization tricks."""
    vectors = [
        "https://settings.example/settings/",
        "https://settings.example:8443/settings/",
        "http://localhost/",
        "http://127.0.0.1:45123/",
        "http://[::1]:8080/",
        " https://settings.example/settings/",
        "https://settings.example/settings/ ",
        "https://user:pass@settings.example/",
        "http://settings.example/",
        "http://localhost.evil/",
        "http://0.0.0.0/",
        "https://settings.example/path",
        "https://settings.example/?query=1",
        "https://settings.example/#fragment",
        "https://settings.example/?",
        "https://settings.example/#",
        "https://settings.example/%2e%2e/",
        "https://settings.example/%252e%252e/",
        "https://settings.example/../admin",
        "https://settings.example\\@evil.example/",
        "https://settings.example/\n",
        "ftp://settings.example/",
        "//settings.example/",
        "",
        None,
    ]
    source = f"""
      const location = {{ origin: "https://settings.example" }};
      {_function_source("canonicalSettingsURL")}
      const vectors = {json.dumps(vectors)};
      console.log(JSON.stringify(vectors.map(canonicalSettingsURL)));
    """
    assert _run_node(source) == [vectors[0], None, *vectors[2:5]] + [None] * (len(vectors) - 5)


def test_library_projection_and_actions_follow_the_capability_contract() -> None:
    """Accept only the bounded public schema and keep credentials out of reader JavaScript."""
    valid = {
        "schema": 1,
        "generated_at": "2026-12-12T20:00:00Z",
        "settings": {"available": True, "url": "/settings/"},
        "capabilities": {
            "catalog": True,
            "install": True,
            "update": True,
            "remove": True,
            "activate": True,
            "cancel": True,
            "local_library_import": {"contract_version": 1, "enabled": True},
        },
        "libraries": [
            {
                "id": "practical_cooking",
                "identity": "based.cooking_en_all",
                "version": "2026-11",
                "name": "Practical Cooking",
                "description": "Compact recipes.",
                "size_bytes": 23_023_253,
                "category": {"id": "preparedness", "name": "Preparedness"},
                "update_frequency": "irregular",
                "license": "Unlicense",
                "attribution": "Based Cooking contributors",
            }
        ],
    }
    wrong_schema = {**valid, "schema": 2}
    foreign_settings = {**valid, "settings": {"available": True, "url": "https://evil.test/"}}
    source = f"""
      const maxCatalogEntries = 1000;
      {_function_source("boundedText")}
      {_function_source("libraryProjection")}
      const vectors = {json.dumps([valid, wrong_schema, foreign_settings])};
      vectors.push({{
        ...vectors[0],
        libraries: Array.from({{ length: 1001 }}, () => vectors[0].libraries[0]),
      }});
      console.log(JSON.stringify(vectors.map(libraryProjection)));
    """
    parsed = _run_node(source)
    assert parsed[0]["capabilities"]["local_library_import"] is True
    assert parsed[0]["libraries"][0]["name"] == "Practical Cooking"
    assert parsed[1:] == [None, None, None]

    assert 'fetch("/status/libraries.json"' in INDEX
    assert 'credentials: "same-origin"' in INDEX
    assert '"X-TangleArk-CSRF"' not in INDEX
    assert "settingsCsrf" not in INDEX
    assert "/settings/api/auth/" not in INDEX
    assert '"X-TangleArk-Collection-Id": library.id' in INDEX
    assert '"X-TangleArk-Request-Id": requestId' in INDEX
    assert '"Content-Type": "application/octet-stream"' in INDEX
    assert "Authorization" not in _function_source("settingsRequest")
    assert "Bearer" not in _function_source("settingsRequest")
    assert "innerHTML" not in INDEX
    assert 'operation.state === "succeeded"' in INDEX
    assert "payload = { operation_id: operation.operation_id }" in INDEX
    assert "body: JSON.stringify({ operation_id: operationId })" in INDEX
    assert "pollOperationToTerminal(operationId)" in INDEX
    assert "operation.cancellable === true" in INDEX
    assert "if (error.status !== 409) throw error;" in INDEX
    assert "operation.request_id === localUploadRequestId" in _function_source("ownsLocalImport")
    assert "await cancelLocalUpload();" in _function_source("performLibraryAction")
    assert "No library was activated" not in INDEX
    assert "libraryAuth" not in INDEX
    assert 'type="password"' not in INDEX
    assert "snapshot.removable" in INDEX
    assert "window.confirm" in INDEX


def test_cancel_commit_conflict_still_polls_the_exact_receipt() -> None:
    """Treat a commit-race 409 as a reason to poll, never as terminal truth."""
    source = f"""
      const calls = [];
      async function settingsRequest(path, options) {{
        calls.push([path, JSON.parse(options.body).operation_id]);
        const error = new Error("operation is no longer cancellable");
        error.status = 409;
        throw error;
      }}
      async function pollOperationToTerminal(operationId) {{
        calls.push(["poll", operationId]);
        return {{ operation_id: operationId, state: "succeeded" }};
      }}
      async {_function_source("requestCancelAndPoll")}
      requestCancelAndPoll("{"r" * 43}").then((terminal) => {{
        console.log(JSON.stringify({{ calls, terminal }}));
      }});
    """
    result = _run_node(source)
    assert result == {
        "calls": [
            ["/libraries/cancel", "r" * 43],
            ["poll", "r" * 43],
        ],
        "terminal": {"operation_id": "r" * 43, "state": "succeeded"},
    }


def test_catalog_and_search_xml_have_byte_and_entry_limits() -> None:
    """Bound hostile XML before parsing or rendering it."""
    assert "maxCatalogBytes = 2 * 1024 * 1024" in INDEX
    assert "maxCatalogEntries = 1000" in INDEX
    assert "maxSearchBytes = 1024 * 1024" in INDEX
    assert "maxSearchEntries = 100" in INDEX
    assert 'readBoundedText(response, maxCatalogBytes, "Catalog")' in INDEX
    assert 'readBoundedText(response, maxSearchBytes, "Search response")' in INDEX
    assert "entries.length > maxCatalogEntries" in INDEX
    assert "items.length > maxSearchEntries" in INDEX


def _chrome() -> str | None:
    candidates = (
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    )
    return next(
        (candidate for candidate in candidates if candidate and Path(candidate).is_file()),
        None,
    )


@contextlib.contextmanager
def _server(handler: type[BaseHTTPRequestHandler]) -> Iterator[ThreadingHTTPServer]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _send(handler: BaseHTTPRequestHandler, body: bytes, content_type: str, csp: str) -> None:
    handler.send_response(200)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Content-Security-Policy", csp)
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for fresh-load library capability proof",
)
@pytest.mark.parametrize(
    "scenario",
    [
        "valid_private_extras",
        "legitimate_snapshot_alias",
        "manager_unavailable",
        "unmatched_actionable",
        "duplicate_identity",
        "unrelated_snapshot_identity",
    ],
)
def test_fresh_page_waits_for_live_library_capability_before_update_check(
    scenario: str,
) -> None:
    """Join real public/private catalogs without exposing private-only actions."""
    requests: list[str] = []
    projection = {
        "schema": 1,
        "settings": {"available": True, "url": "/settings/"},
        "capabilities": {
            "catalog": True,
            "install": True,
            "update": True,
            "remove": True,
            "activate": True,
            "cancel": True,
            "local_library_import": {"contract_version": 1, "enabled": False},
        },
        "libraries": [
            {
                "id": "practical_cooking",
                "identity": "based.cooking_en_all",
                "version": "2026-11",
                "name": "Practical Cooking",
                "description": "Compact practical recipes.",
                "size_bytes": 23_023_253,
                "category": {"id": "preparedness", "name": "Preparedness"},
                "update_frequency": "irregular",
                "license": "Unlicense",
                "attribution": "Based Cooking contributors",
            },
            {
                "id": "wikipedia_en_all_maxi",
                "identity": "wikipedia_en_all_maxi",
                "version": "2026-08",
                "name": "English Wikipedia",
                "description": "General reference with images.",
                "size_bytes": 127_418_087_648,
                "category": {"id": "knowledge", "name": "Knowledge"},
                "update_frequency": "monthly",
                "license": "CC BY-SA 4.0",
                "attribution": "Wikipedia contributors",
            },
            {
                "id": "emergency_preparedness_uk",
                "identity": "beready.campaign.gov.uk_en_all",
                "version": "2026-08",
                "name": "Emergency Preparedness UK",
                "description": "Official preparedness guidance.",
                "size_bytes": 62_914_560,
                "category": {"id": "preparedness", "name": "Preparedness"},
                "update_frequency": "irregular",
                "license": "Open Government Licence v3.0",
                "attribution": "UK Government",
            },
        ],
    }
    status = {
        "capabilities": {
            "contract_version": 1,
            "library_actions": {
                "install": True,
                "update": True,
                "remove": True,
                "activate": True,
                "cancel": True,
            },
            "local_library_import": {
                "contract_version": 1,
                "enabled": False,
                "path": "/settings/api/libraries/import",
                "method": "POST",
                "content_type": "application/octet-stream",
                "requires_content_length": True,
                "max_request_bytes": 200_000_000_000,
                "stream_buffer_bytes": 1_048_576,
            },
        },
        "operation": {
            "operation_id": None,
            "request_id": None,
            "cancellable": False,
            "state": "idle",
            "action": None,
            "collection_id": None,
            "version": None,
            "phase": None,
            "expected_bytes": None,
            "received_bytes": 0,
            "detail": None,
            "error_code": None,
            "retryable": False,
        },
        "transfer": None,
        "capacity": {
            "free_bytes": 400_000_000_000,
            "total_bytes": 800_000_000_000,
            "budget_bytes": 700_000_000_000,
        },
    }
    protected_libraries = [
        {
            "id": library["id"],
            "identity": library["identity"],
            "enabled": True,
            "install_status": "cleared",
            "installed": [],
            "active_version": None,
            "update_available": False,
        }
        for library in projection["libraries"]
    ]
    protected_libraries.extend(
        [
            {
                "id": "field_first_aid_military_medicine",
                "identity": "irp.fas.org_en_military-medicine",
                "enabled": False,
                "install_status": "review_pending",
                "installed": [],
                "active_version": None,
                "update_available": False,
            },
            {
                "id": "off_grid_living",
                "identity": "100r.co_en_all",
                "enabled": False,
                "install_status": "review_pending",
                "installed": [],
                "active_version": None,
                "update_available": False,
            },
            {
                "id": "sustainable_living_appropriate_technology",
                "identity": "cd3wdproject.org_en_all",
                "enabled": False,
                "install_status": "review_pending",
                "installed": [],
                "active_version": None,
                "update_available": False,
            },
        ]
    )
    if scenario == "unmatched_actionable":
        protected_libraries[-1].update(enabled=True, install_status="cleared")
    elif scenario == "duplicate_identity":
        protected_libraries[-1]["identity"] = "based-cooking_en_all"
    elif scenario in {"legitimate_snapshot_alias", "unrelated_snapshot_identity"}:
        protected_libraries[0].update(
            installed=[
                {
                    "collection_id": (
                        "based.cooking_en_all"
                        if scenario == "legitimate_snapshot_alias"
                        else "unrelated_collection"
                    ),
                    "version": "2026-11",
                    "size_bytes": 23_023_253,
                    "active": True,
                    "removable": False,
                    "remove_block_reason": "active snapshot",
                }
            ],
            active_version="2026-11",
        )
    protected_catalog = {"libraries": protected_libraries}
    probe = """<script>
      const updateButton = document.querySelector("#library-check-updates");
      document.body.dataset.initialUpdateDisabled = String(updateButton.disabled);
      document.querySelector("#library-menu").open = true;
      document.body.dataset.loadingUpdateDisabled = String(updateButton.disabled);
      const waitForCapability = setInterval(() => {
        if (updateButton.disabled) return;
        clearInterval(waitForCapability);
        document.body.dataset.liveUpdateEnabled = "true";
        document.body.dataset.credentialUi = String(Boolean(
          document.querySelector('#library-auth, input[type="password"]')
        ));
        document.body.dataset.renderedLibraryIds = Array.from(
          document.querySelectorAll(".library-card")
        ).map((card) => card.dataset.libraryId).sort().join(",");
        updateButton.click();
      }, 25);
      setTimeout(() => {
        clearInterval(waitForCapability);
        document.body.dataset.finalUpdateDisabled = String(updateButton.disabled);
        document.body.dataset.updateStatus = document.querySelector(
          "#library-catalog-status"
        ).textContent;
      }, 1100);
    </script>"""
    instrumented = INDEX.replace("</body>", f"{probe}</body>").encode()

    class CapabilityHandler(BaseHTTPRequestHandler):
        def _json(self, payload: object, *, status_code: int = 200) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            requests.append(f"GET {path}")
            if path == "/":
                _send(
                    self,
                    instrumented,
                    "text/html; charset=utf-8",
                    "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                    "style-src 'self' 'unsafe-inline'; connect-src 'self'; "
                    "frame-src 'self'; object-src 'none'; base-uri 'none'",
                )
            elif path == "/status/libraries.json":
                self._json(projection)
            elif path == "/settings/api/status":
                threading.Event().wait(0.25)
                if scenario == "manager_unavailable":
                    self._json({"error": "manager unavailable"}, status_code=503)
                else:
                    self._json(status)
            elif path == "/settings/api/libraries":
                self._json(protected_catalog)
            elif path == "/catalog/v2/entries":
                _send(
                    self,
                    b"<?xml version='1.0'?><feed xmlns='http://www.w3.org/2005/Atom'/>",
                    "application/atom+xml",
                    "default-src 'none'",
                )
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            requests.append(f"POST {path}")
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            if path == "/settings/api/libraries/check-updates":
                self._json({"updates": []})
            else:
                self._json({"error": "not found"}, status_code=404)

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(CapabilityHandler) as server, tempfile.TemporaryDirectory() as profile:
        completed = subprocess.run(
            [
                _chrome() or "",
                "--headless=new",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-sync",
                "--no-first-run",
                f"--user-data-dir={profile}",
                "--virtual-time-budget=1600",
                "--dump-dom",
                f"http://127.0.0.1:{server.server_port}/",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    assert 'data-initial-update-disabled="true"' in completed.stdout
    assert 'data-loading-update-disabled="true"' in completed.stdout
    update_path = "POST /settings/api/libraries/check-updates"
    if scenario in {"valid_private_extras", "legitimate_snapshot_alias"}:
        assert 'data-live-update-enabled="true"' in completed.stdout
        assert 'data-credential-ui="false"' in completed.stdout
        assert (
            'data-rendered-library-ids="emergency_preparedness_uk,'
            'practical_cooking,wikipedia_en_all_maxi"' in completed.stdout
        )
        assert 'data-update-status="Library content is up to date."' in completed.stdout
        assert requests.count(update_path) == 1
        update_index = requests.index(update_path)
        assert requests[:update_index].count("GET /settings/api/status") == 1
        assert requests[:update_index].count("GET /settings/api/libraries") == 1
    else:
        assert "data-live-update-enabled=" not in completed.stdout
        assert 'data-final-update-disabled="true"' in completed.stdout
        assert update_path not in requests
        assert not any(request.startswith("POST ") for request in requests)
        assert requests.count("GET /settings/api/status") == 1
        assert requests.count("GET /settings/api/libraries") == 1


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for persistent Libraries control proof",
)
@pytest.mark.parametrize(
    (
        "catalog_state",
        "expected_options",
        "expected_label",
        "expected_active_library",
        "manager_available",
    ),
    [
        ("one", 1, "Libraries", "Wikipedia", True),
        ("multiple", 2, "Libraries", "Wikipedia", True),
        ("empty", 0, "Libraries", "No library installed", True),
        ("unavailable", 0, "Libraries", "Library unavailable", False),
    ],
)
def test_library_control_persists_after_real_browser_catalog_hydration(
    catalog_state: str,
    expected_options: int,
    expected_label: str,
    expected_active_library: str,
    manager_available: bool,
) -> None:
    """Keep the installed-library control stable for one, many, and failed catalogs."""
    probe = """<script>
      setTimeout(() => {
        const menu = document.querySelector("#library-menu");
        const settings = document.querySelector("#manager-link");
        const active = document.querySelector("#brand-library");
        const brand = document.querySelector(".brand");
        document.body.dataset.drawerLinked = String(
          menu.open && !location.hash && menu.contains(document.querySelector('#archive-status'))
          && document.querySelector('#library-drawer').getBoundingClientRect().left >= 0
        );
        document.body.dataset.libraryMenuVisible = String(
          !menu.hidden && getComputedStyle(menu).display !== "none"
        );
        document.body.dataset.libraryLabel = document.querySelector(
          "#library-menu-label"
        ).textContent;
        document.body.dataset.activeLibrary = active.textContent;
        document.body.dataset.brandAccessible = String(
          brand.getAttribute("aria-label") === null
          && brand.textContent.includes("TangleArk") && active.nextElementSibling === menu
          && active.matches('a[href="/"]') && active.tabIndex === 0
        );
        const libraryPill = document.querySelector("#library-menu-label").getBoundingClientRect();
        document.body.dataset.libraryControlCompact = String(
          libraryPill.width > libraryPill.height
          && libraryPill.height <= 60
          && getComputedStyle(document.querySelector("#library-menu-label")).whiteSpace === "nowrap"
          && active.scrollWidth <= active.clientWidth
          && !menu.hidden
          && document.querySelector("#installed-library-menu") === null
        );
        document.body.dataset.libraryOptions = String(
          document.querySelectorAll('#library-picker button[data-book-id]').length
        );
        document.body.dataset.settingsVisible = String(
          !settings.hidden
          && settings.href === new URL("/settings/", location.origin).href
        );
      }, 1000);
    </script>"""
    instrumented = INDEX.replace("</body>", f"{probe}</body>").encode()
    entries = """
      <entry><title>Wikipedia</title><language>eng</language><articleCount>1</articleCount>
      <link type='text/html' href='/content/wikipedia_en_all_maxi_2026-11/'/></entry>
    """
    if catalog_state == "empty":
        entries = ""
    if catalog_state == "multiple":
        entries += """
          <entry><title>Wikibooks</title><language>eng</language><articleCount>1</articleCount>
          <link type='text/html' href='/content/wikibooks_en_all_maxi_2026-11/'/></entry>
        """
    catalog = (
        f"<?xml version='1.0'?><feed xmlns='http://www.w3.org/2005/Atom'>{entries}</feed>".encode()
    )

    class LibraryHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            csp = (
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; connect-src 'self'; "
                "frame-src 'self'; object-src 'none'; base-uri 'none'"
            )
            if path == "/":
                _send(self, instrumented, "text/html; charset=utf-8", csp)
            elif path == "/catalog/v2/entries" and catalog_state != "unavailable":
                _send(self, catalog, "application/atom+xml", "default-src 'none'")
            elif path == "/status/manager.json" and manager_available:
                settings_url = f"http://127.0.0.1:{self.server.server_port}/settings/"
                _send(
                    self,
                    json.dumps(
                        {
                            "schema": 3,
                            "available": True,
                            "settings_url": settings_url,
                            "release_version": "v0.1.2",
                        }
                    ).encode(),
                    "application/json",
                    "default-src 'none'",
                )
            else:
                self.send_response(503 if path == "/catalog/v2/entries" else 404)
                self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(LibraryHandler) as server, tempfile.TemporaryDirectory() as profile:
        completed = subprocess.run(
            [
                _chrome() or "",
                "--headless=new",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-sync",
                "--no-first-run",
                "--window-size=390,844",
                f"--user-data-dir={profile}",
                "--virtual-time-budget=2500",
                "--dump-dom",
                f"http://127.0.0.1:{server.server_port}/#libraries",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    assert 'data-drawer-linked="true"' in completed.stdout
    assert 'data-library-menu-visible="true"' in completed.stdout
    assert f'data-library-label="{expected_label}"' in completed.stdout
    assert f'data-active-library="{expected_active_library}"' in completed.stdout
    assert 'data-brand-accessible="true"' in completed.stdout
    assert 'data-library-control-compact="true"' in completed.stdout
    assert f'data-library-options="{expected_options}"' in completed.stdout
    assert f'data-settings-visible="{str(manager_available).lower()}"' in completed.stdout


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for responsive application-header proof",
)
@pytest.mark.parametrize(
    ("viewport_width", "expect_header_wrapped"),
    [
        (1530, False),
        (1300, False),
        (1200, False),
        (1121, False),
        (1120, True),
        (900, True),
        (700, True),
        (390, True),
    ],
)
def test_application_header_preserves_complete_labels_without_overlap(
    viewport_width: int,
    expect_header_wrapped: bool,
) -> None:
    """Keep complete brand and pill text at screenshot and narrower widths."""
    probe = """<script>
      setTimeout(() => {
        const topbar = document.querySelector('.topbar');
        const brand = document.querySelector('.brand');
        const selected = document.querySelector('#brand-library');
        const status = document.querySelector('.topbar-status');
        const controls = [
          document.querySelector('#library-menu-label'),
          document.querySelector('#manager-link'),
          document.querySelector('#help-button'),
          document.querySelector('#theme-toggle')
        ].filter((control) => control && !control.hidden);
        const rects = controls.map((control) => control.getBoundingClientRect());
        const brandRect = brand.getBoundingClientRect();
        const statusRect = status.getBoundingClientRect();
        const overlaps = rects.some((left, index) => rects.slice(index + 1).some((right) =>
          left.left < right.right && left.right > right.left
          && left.top < right.bottom && left.bottom > right.top
        ));
        const brandOverlap = rects.some((control) =>
          brandRect.left < control.right && brandRect.right > control.left
          && brandRect.top < control.bottom && brandRect.bottom > control.top
        );
        const wholeLabels = controls.every((control) =>
          getComputedStyle(control).whiteSpace === 'nowrap'
          && control.scrollHeight <= control.clientHeight
        );
        const firstTop = rects[0]?.top;
        const viewport = document.documentElement.clientWidth;
        const bar = topbar.getBoundingClientRect();
        document.body.dataset.headerCentered = String(
          bar.width <= 1080 && Math.abs(bar.left + bar.right - viewport) <= 1
        );
        document.body.dataset.headerFits = String(
          topbar.scrollWidth <= topbar.clientWidth
          && rects.every((rect) => rect.left >= 0 && rect.right <= innerWidth)
        );
        document.body.dataset.controlsOverlap = String(overlaps);
        document.body.dataset.brandOverlap = String(brandOverlap);
        document.body.dataset.wholeLabels = String(wholeLabels);
        document.body.dataset.singleRow = String(
          rects.every((rect) => Math.abs(rect.top - firstTop) < 2)
        );
        document.body.dataset.libraryAdjacent = String(
          rects[0].left - selected.getBoundingClientRect().right === 8
        );
        document.body.dataset.desktopHeadroom = String(
          rects[1].left - rects[0].right >= 32
        );
        document.body.dataset.headerWrapped = String(
          statusRect.top >= brandRect.bottom + 2
        );
        document.body.dataset.selectedLabel = selected.textContent;
        document.body.dataset.brandComplete = String(
          selected.textContent === 'Sustainable Living & Appropriate Technology'
          && selected.scrollWidth <= selected.clientWidth
          && getComputedStyle(selected).textOverflow !== 'ellipsis'
          && selected.getBoundingClientRect().right <= innerWidth
        );
        const theme = document.querySelector('#theme-toggle').getBoundingClientRect();
        document.body.dataset.themeCompact = String(theme.width < 150 && theme.height <= 44);
        document.querySelector('#reader').hidden = false;
        document.body.dataset.view = 'reader';
        const frame = document.querySelector('#reader-frame').getBoundingClientRect();
        document.body.dataset.articleFullWidth = String(
          frame.left === 0 && frame.width === document.documentElement.clientWidth
        );
      }, 1000);
    </script>"""
    instrumented = INDEX.replace("</body>", f"{probe}</body>").encode()

    class HeaderHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            csp = (
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'"
            )
            if path == "/":
                _send(self, instrumented, "text/html; charset=utf-8", csp)
            elif path == "/catalog/v2/entries":
                catalog = b"""<?xml version='1.0'?>
                  <feed xmlns='http://www.w3.org/2005/Atom'>
                    <entry><title>Sustainable Living &amp; Appropriate Technology</title>
                    <language>eng</language>
                    <articleCount>321</articleCount>
                    <link type='text/html' href='/content/appropedia_en_all_2026-11/'/>
                    </entry>
                  </feed>"""
                _send(self, catalog, "application/atom+xml", "default-src 'none'")
            elif path == "/status/manager.json":
                origin = f"http://127.0.0.1:{self.server.server_port}"
                payload = json.dumps(
                    {
                        "schema": 3,
                        "available": True,
                        "settings_url": f"{origin}/settings/",
                        "release_version": "v0.1.2",
                    }
                ).encode()
                _send(self, payload, "application/json", "default-src 'none'")
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(HeaderHandler) as server, tempfile.TemporaryDirectory() as profile:
        completed = subprocess.run(
            [
                _chrome() or "",
                "--headless=new",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-sync",
                "--no-first-run",
                f"--user-data-dir={profile}",
                f"--window-size={viewport_width},900",
                "--virtual-time-budget=2500",
                "--dump-dom",
                f"http://127.0.0.1:{server.server_port}/",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    assert 'data-header-centered="true"' in completed.stdout
    assert 'data-article-full-width="true"' in completed.stdout
    assert 'data-header-fits="true"' in completed.stdout
    assert 'data-controls-overlap="false"' in completed.stdout
    assert 'data-brand-overlap="false"' in completed.stdout
    assert 'data-whole-labels="true"' in completed.stdout
    assert 'data-library-adjacent="true"' in completed.stdout
    if viewport_width == 1530:
        assert 'data-single-row="true"' in completed.stdout
        assert 'data-desktop-headroom="true"' in completed.stdout
    assert f'data-header-wrapped="{str(expect_header_wrapped).lower()}"' in completed.stdout
    assert (
        'data-selected-label="Sustainable Living &amp; Appropriate Technology"' in completed.stdout
    )
    assert 'data-brand-complete="true"' in completed.stdout
    assert 'data-theme-compact="true"' in completed.stdout


def test_drawer_progress_ignores_stale_transfer_for_partial_local_import() -> None:
    source = f"""
      {_function_source("operationProgressPercent")}
      const staleTransfer = {{state: "ready", progress_percent: 100}};
      const partialImport = {{
        state: "running", action: "import", expected_bytes: 100, received_bytes: 42
      }};
      const onlineInstall = {{
        state: "running", action: "install", expected_bytes: null, received_bytes: 0
      }};
      const completedImport = {{...partialImport, state: "succeeded"}};
      console.log(JSON.stringify([
        operationProgressPercent(partialImport, staleTransfer),
        operationProgressPercent(onlineInstall, {{state: "downloading", progress_percent: 42}}),
        operationProgressPercent(completedImport, staleTransfer)
      ]));
    """
    assert _run_node(source) == [42, 42, None]


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for direct password-free library proof",
)
def test_download_runs_directly_without_settings_credentials() -> None:
    """Hydrate protected state and start a download without any credential UI or session."""
    requests: list[dict[str, object]] = []
    projection = {
        "schema": 1,
        "generated_at": "2026-12-13T18:00:00Z",
        "settings": {"available": True, "url": "/settings/"},
        "capabilities": {
            "catalog": True,
            "install": True,
            "update": True,
            "remove": True,
            "activate": True,
            "cancel": True,
            "local_library_import": {"contract_version": 1, "enabled": True},
        },
        "libraries": [
            {
                "id": "practical_cooking",
                "identity": "based.cooking_en_all",
                "version": "2026-11",
                "name": "Practical Cooking",
                "description": "Compact practical recipes.",
                "size_bytes": 23_023_253,
                "category": {"id": "preparedness", "name": "Preparedness"},
                "update_frequency": "irregular",
                "license": "Unlicense",
                "attribution": "Based Cooking contributors",
            }
        ],
    }
    protected_status = {
        "capabilities": {
            "contract_version": 1,
            "library_actions": {
                "install": True,
                "update": True,
                "remove": True,
                "activate": True,
                "cancel": True,
            },
            "local_library_import": {
                "contract_version": 1,
                "enabled": True,
                "path": "/settings/api/libraries/import",
                "method": "POST",
                "content_type": "application/octet-stream",
                "requires_content_length": True,
                "max_request_bytes": 200_000_000_000,
                "stream_buffer_bytes": 1_048_576,
            },
        },
        "operation": {
            "operation_id": None,
            "request_id": None,
            "cancellable": False,
            "state": "idle",
            "action": None,
            "collection_id": None,
            "version": None,
            "phase": None,
            "expected_bytes": None,
            "received_bytes": 0,
            "detail": None,
            "error_code": None,
            "retryable": False,
        },
        "transfer": None,
        "capacity": {
            "free_bytes": 400_000_000_000,
            "total_bytes": 800_000_000_000,
            "budget_bytes": 700_000_000_000,
        },
    }
    probe = """<script>
      const startDirectFlow = () => {
        const download = Array.from(document.querySelectorAll(".library-card button"))
          .find((button) => button.textContent === "Install");
        if (!download) {
          setTimeout(startDirectFlow, 50);
          return;
        }
        download.click();
        setTimeout(() => {
          document.body.dataset.directCredentialUi = String(Boolean(
            document.querySelector('#library-auth, input[type="password"]')
          ));
          document.body.dataset.directProtected = String(
            !document.querySelector("#local-install-form").hidden
          );
        }, 800);
      };
      setTimeout(startDirectFlow, 800);
    </script>"""
    instrumented = INDEX.replace("</body>", f"{probe}</body>").encode()

    class CrossTabHandler(BaseHTTPRequestHandler):
        def _json(self, payload: object, *, status: int = 200) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            requests.append({"path": path})
            if path == "/":
                _send(
                    self,
                    instrumented,
                    "text/html; charset=utf-8",
                    "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                    "style-src 'self' 'unsafe-inline'; connect-src 'self'; "
                    "frame-src 'self'; object-src 'none'; base-uri 'none'",
                )
            elif path == "/catalog/v2/entries":
                _send(
                    self,
                    b"<?xml version='1.0'?><feed xmlns='http://www.w3.org/2005/Atom'/>",
                    "application/atom+xml",
                    "default-src 'none'",
                )
            elif path == "/status/libraries.json":
                self._json(projection)
            elif path == "/status/manager.json":
                self._json(
                    {
                        "schema": 3,
                        "available": True,
                        "settings_url": "/settings/",
                        "release_version": "v0.1.2",
                    }
                )
            elif path == "/settings/api/status":
                self._json(protected_status)
            elif path == "/settings/api/libraries":
                self._json(
                    {
                        "libraries": [
                            {
                                "id": "practical_cooking",
                                "identity": "based.cooking_en_all",
                                "enabled": True,
                                "install_status": "cleared",
                                "installed": [],
                                "active_version": None,
                                "update_available": False,
                            }
                        ]
                    }
                )
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            origin = self.headers.get("Origin")
            trusted_origin = f"http://127.0.0.1:{self.server.server_port}"
            requests.append(
                {
                    "path": path,
                    "origin": origin,
                    "accepted": origin == trusted_origin,
                    "body": body,
                }
            )
            if origin != trusted_origin:
                self._json({"error": "origin rejected"}, status=403)
                return
            if path == "/settings/api/libraries/install":
                self._json({"operation": protected_status["operation"]}, status=202)
            else:
                self._json({"error": "not found"}, status=404)

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(CrossTabHandler) as server:
        trusted_origin = f"http://127.0.0.1:{server.server_port}"
        with tempfile.TemporaryDirectory() as profile:
            completed = subprocess.run(
                [
                    _chrome() or "",
                    "--headless=new",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--disable-default-apps",
                    "--disable-extensions",
                    "--disable-popup-blocking",
                    "--disable-sync",
                    "--no-first-run",
                    f"--user-data-dir={profile}",
                    "--virtual-time-budget=4000",
                    "--dump-dom",
                    f"{trusted_origin}/",
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )

        hostile_page = f"""<!doctype html><body><script>
          fetch('{trusted_origin}/settings/api/libraries/install', {{
            method: 'POST',
            headers: {{'Content-Type': 'text/plain'}},
            body: '{{}}'
          }}).then(
            () => document.body.dataset.hostileSettled = 'response',
            () => document.body.dataset.hostileSettled = 'rejected'
          );
        </script></body>""".encode()

        class HostileContentHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                _send(
                    self,
                    hostile_page,
                    "text/html; charset=utf-8",
                    "default-src 'none'; script-src 'self' 'unsafe-inline'; connect-src *",
                )

            def log_message(self, _format: str, *_args: object) -> None:
                return

        with (
            _server(HostileContentHandler) as content_server,
            tempfile.TemporaryDirectory() as profile,
        ):
            content_origin = f"http://127.0.0.1:{content_server.server_port}"
            hostile = subprocess.run(
                [
                    _chrome() or "",
                    "--headless=new",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--disable-default-apps",
                    "--disable-extensions",
                    "--disable-sync",
                    "--no-first-run",
                    f"--user-data-dir={profile}",
                    "--virtual-time-budget=2000",
                    "--dump-dom",
                    f"{content_origin}/",
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )

    assert 'data-direct-credential-ui="false"' in completed.stdout
    assert 'data-direct-protected="true"' in completed.stdout
    protected_index = next(
        index for index, request in enumerate(requests) if request["path"] == "/settings/api/status"
    )
    install_index = next(
        index
        for index, request in enumerate(requests)
        if request["path"] == "/settings/api/libraries/install"
    )
    assert protected_index < install_index
    install = next(
        request
        for request in requests
        if request["path"] == "/settings/api/libraries/install" and request["accepted"] is True
    )
    assert install["origin"] == trusted_origin
    rejected = next(
        request
        for request in requests
        if request["path"] == "/settings/api/libraries/install" and request["accepted"] is False
    )
    assert rejected["origin"] == content_origin
    assert 'data-hostile-settled="rejected"' in hostile.stdout
    assert not any("/auth/" in str(request["path"]) for request in requests)


def _run_drawer_probe(
    actions: str,
    expected_posts: list[tuple[str, dict[str, str]]],
    *,
    fail_first_check: bool = False,
    lifecycle_action: str | None = None,
    fail_lifecycle_read: bool = False,
) -> str:
    """Drive the real drawer with a fresh synthetic manager and one shared deadline."""
    requests: list[dict[str, object]] = []
    operation = {
        "operation_id": None,
        "request_id": None,
        "cancellable": False,
        "state": "idle",
        "action": None,
        "collection_id": None,
        "version": None,
        "phase": None,
        "expected_bytes": None,
        "received_bytes": 0,
        "detail": None,
        "error_code": None,
        "retryable": False,
        "started_at": None,
        "finished_at": None,
    }
    running_reads = 0
    projection = {
        "schema": 1,
        "generated_at": "2026-12-12T20:00:00Z",
        "settings": {"available": True, "url": "/settings/"},
        "capabilities": {
            "catalog": True,
            "install": True,
            "update": True,
            "remove": True,
            "activate": True,
            "cancel": True,
            "local_library_import": {"contract_version": 1, "enabled": True},
        },
        "libraries": [
            {
                "id": "practical_cooking",
                "identity": "based.cooking_en_all",
                "version": "2026-11",
                "name": "Practical Cooking",
                "description": "Compact practical recipes.",
                "size_bytes": 23_023_253,
                "category": {"id": "preparedness", "name": "Preparedness"},
                "update_frequency": "irregular",
                "license": "Unlicense",
                "attribution": "Based Cooking contributors",
            },
            {
                "id": "wikipedia_en_all_maxi",
                "identity": "wikipedia_en_all_maxi",
                "version": "2026-12",
                "name": "English Wikipedia",
                "description": "General reference with images.",
                "size_bytes": 127_000_000_000,
                "category": {"id": "knowledge", "name": "Knowledge"},
                "update_frequency": "irregular",
                "license": "CC BY-SA 4.0",
                "attribution": "Wikipedia contributors",
            },
        ],
    }
    protected_libraries = {
        "libraries": [
            {
                "id": "practical_cooking",
                "identity": "based.cooking_en_all",
                "enabled": True,
                "install_status": "cleared",
                "installed": [],
                "active_version": None,
                "update_available": False,
            },
            {
                "id": "wikipedia_en_all_maxi",
                "identity": "wikipedia_en_all_maxi",
                "enabled": True,
                "install_status": "cleared",
                "installed": [
                    {
                        "collection_id": "wikipedia_en_all_maxi",
                        "version": "2026-11",
                        "size_bytes": 126_000_000_000,
                        "active": False,
                        "removable": True,
                        "remove_block_reason": None,
                    }
                ],
                "active_version": None,
                "update_available": True,
            },
        ]
    }
    wikipedia = protected_libraries["libraries"][1]
    wikipedia_snapshot = dict(wikipedia["installed"][0], active=True, removable=False)

    def set_lifecycle(*, removed: bool, revision: str) -> None:
        wikipedia.update(
            installed=[] if removed else [wikipedia_snapshot],
            active_version=None if removed else wikipedia_snapshot["version"],
            update_available=False,
            lifecycle={
                "key": wikipedia["id"],
                "revision": revision,
                "size_bytes": wikipedia_snapshot["size_bytes"],
                "shared": False,
                "removed": removed,
                "can_remove": not removed,
            },
        )

    if lifecycle_action:
        set_lifecycle(removed=lifecycle_action == "restore", revision="a" * 64)

    # Cooking must be absent from the reader for the Install exercise.
    catalog = b"""<?xml version='1.0'?><feed xmlns='http://www.w3.org/2005/Atom'>
      <entry><title>First Aid</title><language>eng</language><articleCount>321</articleCount>
      <link type='text/html' href='/content/first_aid_en_all_2026-11/'/></entry>"""
    wikipedia_entry = b"""
      <entry><title>Wikipedia</title><language>eng</language><articleCount>6900000</articleCount>
      <link type='text/html' href='/content/wikipedia_en_all_maxi_2026-11/'/></entry>"""
    # Hold the load event so --dump-dom waits for the probe on a real clock.
    # A virtual timer can expire while the browser is still consuming a response.
    finished = threading.Event()
    expect_remove = any(path == "/settings/api/libraries/remove" for path, _ in expected_posts)
    removed = threading.Event()
    released = threading.Event()
    probe = """<img hidden src="/test/wait-for-drawer" alt=""><script>
      window.confirm = () => true;
      (async () => {
        const data = document.body.dataset;
        const menu = document.querySelector("#library-menu");
        const label = document.querySelector("#library-menu-label");
        const check = document.querySelector("#library-check-updates");
        const status = document.querySelector("#library-catalog-status");
        const detail = document.querySelector("#library-operation-detail");
        const progress = document.querySelector("#library-operation-progress");

        // Share one deadline across all phases, inside the fixture's 12 s load barrier.
        const deadline = performance.now() + 11000;
        function waitFor(stage, ready) {
          data.drawerStage = stage;
          if (ready()) return;
          return new Promise((resolve, reject) => {
            const observer = new MutationObserver(() => {
              if (!ready()) return;
              observer.disconnect();
              clearTimeout(timer);
              resolve();
            });
            const timer = setTimeout(() => {
              observer.disconnect();
              reject(new Error(`${detail.textContent} / ${status.textContent}`));
            }, deadline - performance.now());
            observer.observe(menu, {subtree: true, childList: true, attributes: true});
          });
        }

        // The toggle handler starts a catalog refresh. Let it settle before each action.
        const closed = () => label.getAttribute("aria-expanded") === "false";
        async function openDrawer() {
          await waitFor("drawer close", closed);
          menu.open = true;
          await waitFor("drawer refresh", () =>
            label.getAttribute("aria-expanded") === "true" && !check.disabled);
        }

        await waitFor("initial catalog", () => !check.disabled
          && document.querySelector('button[data-book-id^="first_aid_"]'));
        await openDrawer();
        const search = document.querySelector("#library-catalog-search");
        const drawer = document.querySelector("#library-drawer");
        const close = document.querySelector("#library-menu-close");
        /* drawer actions */
        data.drawerStage = "complete";
      })().catch((error) => {
        document.body.dataset.drawerError = error.message;
      }).finally(() => fetch("/test/drawer-finished"));
    </script>""".replace("/* drawer actions */", actions)
    instrumented = INDEX.replace("</body>", f"{probe}</body>").encode()

    class DrawerHandler(BaseHTTPRequestHandler):
        def _json(self, payload: object, *, status: int = 200) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            nonlocal running_reads
            path = urlsplit(self.path).path
            if path == "/":
                _send(
                    self,
                    instrumented,
                    "text/html; charset=utf-8",
                    "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                    "style-src 'self' 'unsafe-inline'; connect-src 'self'; "
                    "frame-src 'self'; object-src 'none'; base-uri 'none'",
                )
            elif path == "/test/wait-for-drawer":
                # Escape can finish before the concurrent Remove POST reaches the server.
                deadline = time.monotonic() + 12
                if finished.wait(timeout=12) and (
                    not expect_remove or removed.wait(timeout=max(0, deadline - time.monotonic()))
                ):
                    released.set()
                self.send_response(204 if released.is_set() else 504)
                self.end_headers()
            elif path == "/test/drawer-finished":
                finished.set()
                self.send_response(204)
                self.end_headers()
            elif path == "/catalog/v2/entries":
                entry = b"" if wikipedia.get("lifecycle", {}).get("removed") else wikipedia_entry
                feed = catalog + entry + b"</feed>"
                _send(self, feed, "application/atom+xml", "default-src 'none'")
            elif path == "/status/libraries.json":
                self._json(projection)
            elif path == "/status/manager.json":
                self._json(
                    {
                        "schema": 3,
                        "available": True,
                        "settings_url": f"http://127.0.0.1:{self.server.server_port}/settings/",
                        "release_version": "v0.1.2",
                    }
                )
            elif path == "/status/update.json":
                self.send_response(404)
                self.end_headers()
            elif path == "/settings/api/status":
                payload_operation = dict(operation)
                if operation["state"] == "running":
                    running_reads += 1
                    if running_reads >= 2:
                        payload_operation.update(
                            state="succeeded",
                            cancellable=False,
                            phase=None,
                            received_bytes=23_023_253,
                            detail="Catalog proof completed.",
                        )
                        operation.update(payload_operation)
                self._json(
                    {
                        "capabilities": {
                            "contract_version": 1,
                            "library_actions": {
                                "install": True,
                                "update": True,
                                "remove": True,
                                "activate": True,
                                "cancel": True,
                            },
                            "local_library_import": {
                                "contract_version": 1,
                                "enabled": True,
                                "path": "/settings/api/libraries/import",
                                "method": "POST",
                                "content_type": "application/octet-stream",
                                "requires_content_length": True,
                                "max_request_bytes": 200_000_000_000,
                                "stream_buffer_bytes": 1_048_576,
                            },
                        },
                        "operation": payload_operation,
                        "transfer": {
                            "schema": 1,
                            "state": "downloading"
                            if payload_operation["state"] == "running"
                            else "ready",
                            "progress_percent": 42
                            if payload_operation["state"] == "running"
                            else 100,
                        },
                        "capacity": {
                            "free_bytes": 400_000_000_000,
                            "total_bytes": 800_000_000_000,
                            "budget_bytes": 700_000_000_000,
                        },
                    }
                )
            elif path == "/settings/api/libraries":
                if fail_lifecycle_read and requests:
                    self._json({"error": "Inventory unavailable."}, status=503)
                else:
                    self._json(protected_libraries)
            else:
                self.send_response(401 if path.startswith("/settings/api/") else 404)
                self.end_headers()

        def do_POST(self) -> None:
            nonlocal fail_first_check
            path = urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            record = {
                "path": self.path,
                "origin": self.headers.get("Origin"),
                "body": body,
            }
            requests.append(record)
            if lifecycle_action and path == f"/settings/api/libraries/{lifecycle_action}":
                set_lifecycle(removed=lifecycle_action == "uninstall", revision="b" * 64)
                self._json({"ok": True})
            elif path == "/settings/api/libraries/install":
                payload = json.loads(body)
                operation.update(
                    operation_id="i" * 43,
                    cancellable=True,
                    state="running",
                    action="install",
                    collection_id=payload["collection_id"],
                    version=projection["libraries"][0]["version"],
                    phase="receiving",
                    expected_bytes=None,
                    received_bytes=0,
                    detail="Receiving reviewed library.",
                )
                self._json({"operation": operation}, status=202)
            elif path == "/settings/api/libraries/check-updates":
                if fail_first_check:
                    fail_first_check = False
                    self._json(
                        {"error": "Catalog mirror unreachable.", "retryable": True}, status=503
                    )
                    return
                projection["libraries"].append(
                    dict(
                        projection["libraries"][0], id="gardening", identity="garden", name="Garden"
                    )
                )
                protected_libraries["libraries"].append(
                    dict(protected_libraries["libraries"][0], id="gardening", identity="garden")
                )
                self._json(
                    {
                        "updates": [
                            {
                                "collection_id": "wikipedia_en_all_maxi",
                                "version": "2026-12",
                                "size_bytes": 127_000_000_000,
                            }
                        ]
                    }
                )
            elif path == "/settings/api/libraries/remove":
                payload = json.loads(body)
                for library in protected_libraries["libraries"]:
                    if library["id"] == payload["collection_id"]:
                        library["installed"] = [
                            item
                            for item in library["installed"]
                            if item["version"] != payload["version"]
                        ]
                self._json({"ok": True})
                removed.set()
            else:
                self._json({"error": "not found", "retryable": False}, status=404)

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(DrawerHandler) as server, tempfile.TemporaryDirectory() as profile:
        completed = subprocess.run(
            [
                _chrome() or "",
                "--headless=new",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-sync",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                "--no-proxy-server",
                "--no-first-run",
                f"--user-data-dir={profile}",
                "--dump-dom",
                f"http://127.0.0.1:{server.server_port}/",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        expected_origin = f"http://127.0.0.1:{server.server_port}"

    body_attributes = completed.stdout.partition("<body")[2].partition(">")[0]
    assert 'data-drawer-stage="complete"' in body_attributes, (
        body_attributes,
        [request["path"] for request in requests],
    )
    assert released.is_set() and (not expect_remove or removed.is_set()), (
        finished.is_set(),
        removed.is_set(),
        body_attributes,
        [request["path"] for request in requests],
    )
    posts = [(request["path"], json.loads(request["body"])) for request in requests]
    assert posts == expected_posts, body_attributes
    assert all(request["origin"] == expected_origin for request in requests)
    assert not any("/auth/" in str(request["path"]) for request in requests)
    return completed.stdout


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for unified Libraries drawer proof",
)
def test_unified_libraries_drawer_runs_direct_actions_and_gates_capabilities() -> None:
    """Exercise direct catalog actions, progress, removal and keyboard closure."""
    dom = _run_drawer_probe(
        """
        drawer.scrollTop = drawer.scrollHeight;
        const bounds = drawer.getBoundingClientRect();
        const button = close.getBoundingClientRect();
        data.closePinned = String(drawer.scrollTop > 0
          && button.top >= bounds.top && button.bottom <= bounds.bottom);
        drawer.querySelector("h2").click();
        data.insideOpen = String(menu.open);
        close.click();
        data.closeButton = String(!menu.open && document.activeElement.id === "library-menu-label");
        menu.open = true;
        document.querySelector("#search-input").click();
        data.outsideClosed = String(!menu.open);
        await openDrawer();
        drawer.scrollTop = 0;
        data.drawerPill = label.textContent;
        data.drawerExpanded = label.getAttribute("aria-expanded");
        document.querySelector('button[data-book-id^="first_aid_"]').click();
        data.drawerSwitched = document.querySelector("#archive-status").textContent;
        await openDrawer();
        search.value = "Cooking";
        search.dispatchEvent(new Event("input", {bubbles: true}));
        data.drawerCards = String(document.querySelectorAll(".library-card").length);
        const cooking = document.querySelector('[data-library-id="practical_cooking"]');
        data.drawerMetadata = cooking.querySelector(".library-card-meta").textContent;

        // The check button can still be enabled while the install POST is in flight.
        Array.from(cooking.querySelectorAll("button"))
          .find((button) => button.textContent === "Install").click();
        await waitFor("install running", () => !progress.hidden);
        data.drawerCredentialUi = String(Boolean(
          document.querySelector('#library-auth, input[type="password"]')
        ));
        data.drawerLocalImport = String(!document.querySelector("#local-install-form").hidden);
        data.drawerProgress = String(!progress.hidden);
        data.drawerProgressValue = progress.value;
        data.drawerProgressName = progress.getAttribute("aria-label");
        data.drawerCancel = String(Array.from(
          document.querySelectorAll('[data-library-id="practical_cooking"] button')
        ).some((button) => button.textContent === "Cancel"));

        await waitFor("install complete", () => progress.hidden
          && detail.textContent.includes(": succeeded") && !check.disabled);
        search.value = "";
        search.dispatchEvent(new Event("input", {bubbles: true}));
        check.click();
        // Only this check adds Garden. Sample Wikipedia once after the response renders.
        await waitFor("update check", () => !check.disabled
          && status.textContent === "1 content update available."
          && document.querySelector('[data-library-id="gardening"]'));
        const wikipedia = document.querySelector('[data-library-id="wikipedia_en_all_maxi"]');
        data.drawerUpdate = wikipedia.querySelector(".library-state").textContent;
        const remove = Array.from(wikipedia.querySelectorAll("button"))
          .find((button) => button.textContent.startsWith("Remove"));
        data.drawerRemove = String(Boolean(remove));
        remove?.click();
        menu.dispatchEvent(new KeyboardEvent("keydown", {key: "Escape", bubbles: true}));
        await waitFor("Escape", closed);
        data.drawerClosed = String(!menu.open);
        data.drawerFocus = document.activeElement.id;
        """,
        [
            ("/settings/api/libraries/install", {"collection_id": "practical_cooking"}),
            ("/settings/api/libraries/check-updates", {}),
            (
                "/settings/api/libraries/remove",
                {"collection_id": "wikipedia_en_all_maxi", "version": "2026-11"},
            ),
        ],
    )
    assert 'data-close-pinned="true"' in dom
    assert 'data-inside-open="true"' in dom
    assert 'data-close-button="true"' in dom
    assert 'data-outside-closed="true"' in dom
    assert 'data-drawer-pill="Libraries"' in dom
    assert 'data-drawer-expanded="true"' in dom
    assert 'data-drawer-switched="Offline · First Aid · Nov 2026"' in dom
    assert 'data-drawer-cards="1"' in dom
    assert "23 MB" in dom
    assert 'data-drawer-credential-ui="false"' in dom
    assert 'data-drawer-local-import="true"' in dom
    assert 'data-drawer-progress="true"' in dom
    assert 'data-drawer-progress-value="42"' in dom
    assert 'data-drawer-progress-name="Library download progress"' in dom
    assert 'data-drawer-cancel="true"' in dom
    assert 'data-drawer-update="Update available"' in dom
    assert 'data-drawer-remove="true"' in dom
    assert 'data-library-id="gardening"' in dom
    assert 'data-drawer-closed="true"' in dom
    assert 'data-drawer-focus="library-menu-label"' in dom


@pytest.mark.skipif(_chrome() is None, reason="Chrome/Chromium unavailable for drawer refresh")
def test_drawer_install_refreshes_after_overlapping_idle_read() -> None:
    """An idle snapshot from reopening the drawer cannot satisfy the post-install refresh."""
    dom = _run_drawer_probe(
        """
        const send = window.fetch.bind(window);
        let startInstall, releaseIdle;
        const snapshot = new Promise(resolve => { startInstall = resolve; });
        const held = new Promise(resolve => { releaseIdle = resolve; });
        const events = [];
        function record(event) {
          events.push(event);
          data.sequence = events.join(",");
        }

        // Control delivery only. All requests and response bodies use the loopback server.
        window.fetch = async (path, options) => {
          if (path === "/settings/api/libraries/install") {
            await snapshot;
            const response = await send(path, options);
            const read = response.json.bind(response);
            response.json = async () => {
              const receipt = await read();
              record("accepted-" + receipt.operation.state);
              // A new task runs after the POST handler's promise continuations.
              setTimeout(() => {
                record("release");
                releaseIdle();
              }, 0);
              return receipt;
            };
            return response;
          }
          const response = await send(path, options);
          if (path === "/settings/api/status") {
            const {operation} = await response.clone().json();
            record(operation.state);
            if (operation.state === "idle") {
              startInstall();
              await held;
            }
          }
          return response;
        };

        const cooking = document.querySelector('[data-library-id="practical_cooking"]');
        Array.from(cooking.querySelectorAll("button"))
          .find(button => button.textContent === "Install").click();
        close.click();
        await waitFor("drawer close", closed);
        menu.open = true;
        await waitFor("fresh install progress", () => !progress.hidden);
        data.installProgress = progress.value;
        data.installCancel = String(Array.from(
          document.querySelectorAll('[data-library-id="practical_cooking"] button')
        ).some(button => button.textContent === "Cancel" && !button.disabled));
        await waitFor("install complete", () => progress.hidden
          && detail.textContent.includes(": succeeded") && !check.disabled);
        """,
        [("/settings/api/libraries/install", {"collection_id": "practical_cooking"})],
    )
    assert 'data-sequence="idle,accepted-running,release,running,succeeded"' in dom
    assert 'data-install-progress="42"' in dom
    assert 'data-install-cancel="true"' in dom


@pytest.mark.skipif(_chrome() is None, reason="Chrome/Chromium unavailable for update check")
def test_drawer_search_keeps_outstanding_update_check_disabled() -> None:
    """Search cannot admit another Check while the first POST is outstanding."""
    dom = _run_drawer_probe(
        """
        check.click();
        data.checkStarted = String(check.disabled);
        // Re-render before yielding to the first response, then try the same button again.
        search.value = "Cooking";
        search.dispatchEvent(new Event("input", {bubbles: true}));
        data.filteredCards = String(drawer.querySelectorAll(".library-card").length);
        data.checkDuringSearch = String(check.disabled);
        check.click();
        search.value = "";
        search.dispatchEvent(new Event("input", {bubbles: true}));
        data.checkAfterSearch = String(check.disabled);
        await waitFor("update check", () => !check.disabled
          && status.textContent === "1 content update available."
          && document.querySelector('[data-library-id="gardening"]'));
        """,
        [("/settings/api/libraries/check-updates", {})],
    )
    assert 'data-check-started="true"' in dom
    assert 'data-filtered-cards="1"' in dom
    assert 'data-check-during-search="true"' in dom
    assert 'data-check-after-search="true"' in dom


@pytest.mark.skipif(_chrome() is None, reason="Chrome/Chromium unavailable for drawer refresh")
@pytest.mark.parametrize("action", ["check-updates", "remove"])
def test_drawer_action_refreshes_after_overlapping_catalog_read(action: str) -> None:
    """A reopened drawer's pre-POST snapshot cannot satisfy Check or Remove old version."""
    path = f"/settings/api/libraries/{action}"
    payload = {"collection_id": "wikipedia_en_all_maxi", "version": "2026-11"}
    dom = _run_drawer_probe(
        """
        const action = "ACTION";
        const checking = action === "check-updates";
        const wikipedia = () => drawer.querySelector('[data-library-id="wikipedia_en_all_maxi"]');
        const remove = () => Array.from(wikipedia().querySelectorAll("button"))
          .find(button => button.textContent.startsWith("Remove old version"));
        const send = window.fetch.bind(window);
        const events = [];
        function record(event) {
          events.push(event);
          data.sequence = events.join(",");
        }

        // Snapshot BOTH catalogs before sending the POST. Hold delivery of the old
        // inventory until the application has consumed the real manager receipt.
        let projected, captured, release;
        const projection = new Promise(resolve => { projected = resolve; });
        const inventory = new Promise(resolve => { captured = resolve; });
        const held = new Promise(resolve => { release = resolve; });
        window.fetch = async (path, options) => {
          if (path === "/settings/api/libraries/" + action) {
            await Promise.all([projection, inventory]);
            const response = await send(path, options);
            const read = response.json.bind(response);
            response.json = async () => {
              const receipt = await read();
              record(response.ok ? "accepted" : "failed");
              setTimeout(() => {
                record("release");
                release();
              }, 0);
              return receipt;
            };
            return response;
          }
          const response = await send(path, options);
          if (path === "/status/libraries.json") projected();
          if (path === "/settings/api/libraries") {
            const {libraries} = await response.clone().json();
            const fresh = checking
              ? libraries.some(item => item.id === "gardening")
              : !libraries.find(item => item.id === "wikipedia_en_all_maxi").installed.length;
            record(fresh ? "fresh" : "stale");
            captured();
            await held;
          }
          return response;
        };

        (checking ? check : remove()).click();
        close.click();
        await waitFor("drawer close", closed);
        menu.open = true;
        await waitFor("post-action catalog", () => !check.disabled && (checking
          ? status.textContent === "1 content update available."
            && drawer.querySelector('[data-library-id="gardening"]')
          : wikipedia() && !remove()));
        """.replace("ACTION", action),
        [(path, payload if action == "remove" else {})],
    )
    assert 'data-sequence="stale,accepted,release,fresh"' in dom


@pytest.mark.skipif(_chrome() is None, reason="Chrome/Chromium unavailable for drawer refresh")
@pytest.mark.parametrize("action", ["uninstall", "restore"])
@pytest.mark.parametrize("scenario", ["overlap", "unavailable"])
def test_drawer_lifecycle_requires_fresh_inventory(action: str, scenario: str) -> None:
    """Show verified lifecycle controls or a recovery prompt after an accepted change."""
    dom = _run_drawer_probe(
        """
        const action = "ACTION";
        const overlap = "SCENARIO" === "overlap";
        const card = () => drawer.querySelector('[data-library-id="wikipedia_en_all_maxi"]');
        const control = () => card().querySelector(".library-card-actions button");
        const change = drawer.querySelector("#library-change");
        const reader = document.querySelector("#brand-library");
        const events = [];
        const send = window.fetch.bind(window);
        let captured, release;
        const snapshot = new Promise(resolve => { captured = resolve; });
        const held = new Promise(resolve => { release = resolve; });
        window.confirm = message => {
          data.confirmation = message;
          return true;
        };
        window.fetch = async (path, options) => {
          const changing = path === "/settings/api/libraries/" + action;
          if (changing && overlap) await snapshot;
          if (path.startsWith("/catalog/v2/entries")) data.readerAtReload ??= reader.textContent;
          const response = await send(path, options);
          if (changing) events.push(response.ok ? "accepted" : "rejected");
          if (path === "/settings/api/libraries") {
            if (!response.ok) {
              events.push(String(response.status));
            } else {
              const {libraries} = await response.clone().json();
              const life = libraries.find(item => item.id === "wikipedia_en_all_maxi").lifecycle;
              const stale = life.revision === "a".repeat(64);
              events.push(stale ? "stale" : "fresh");
              if (stale) {
                captured();
                await held;
              }
            }
          }
          return response;
        };

        control().click();
        data.guarded = String(control().disabled);
        if (overlap) {
          close.click();
          await waitFor("drawer close", closed);
          menu.open = true;
          // The POST is held until reopening captures the old inventory. Let the
          // reader reload and changeLibrary reach its refresh before delivery.
          await waitFor("reader reload", () =>
            !!drawer.querySelector('[data-book-id^="wikipedia_"]') === (action === "restore"));
          await new Promise(resolve => setTimeout(resolve, 0));
          events.push("release");
          release();
        }
        await waitFor("change settled", () =>
          change.textContent && !change.textContent.endsWith("…"));
        data.sequence = events.join(",");
        data.change = change.textContent;
        data.reader = reader.textContent;
        data.state = card().querySelector(".library-state").textContent;
        data.control = control() ? control().textContent + ":" + control().disabled : "none";
        data.checkDisabled = String(check.disabled);
        """.replace("ACTION", action).replace("SCENARIO", scenario),
        [
            (
                f"/settings/api/libraries/{action}",
                {"collection_id": "wikipedia_en_all_maxi", "revision": "a" * 64},
            )
        ],
        lifecycle_action=action,
        fail_lifecycle_read=scenario == "unavailable",
    )
    dom = dom.partition("<body")[2].partition(">")[0]
    confirmation = (
        "Remove English Wikipedia (126 GB) from this reader? A local copy stays on disk. "
        "The reader will switch to First Aid."
        if action == "uninstall"
        else "Install English Wikipedia (126 GB) using the local copy? No download is needed."
    )
    assert f'data-confirmation="{confirmation}"' in dom
    assert 'data-guarded="true"' in dom
    assert 'data-reader-at-reload="First Aid"' in dom
    assert 'data-reader="First Aid"' in dom
    if scenario == "unavailable":
        assert 'data-sequence="accepted,503"' in dom
        assert 'data-control="none"' in dom
        assert 'data-check-disabled="true"' in dom
        assert 'data-change="Refresh Libraries to verify the change."' in dom
    else:
        assert 'data-sequence="stale,accepted,release,fresh"' in dom
        assert 'data-check-disabled="false"' in dom
        if action == "uninstall":
            assert 'data-state="Available"' in dom
            assert 'data-control="Install:false"' in dom
            assert 'data-change="English Wikipedia removed. Choose Install to add it again."' in dom
        else:
            assert 'data-state="Installed"' in dom
            assert 'data-control="Remove:false"' in dom
            assert 'data-change="English Wikipedia installed."' in dom


@pytest.mark.skipif(_chrome() is None, reason="Chrome/Chromium unavailable for update check")
def test_drawer_update_check_recovers_after_error() -> None:
    """A failed Check releases its guard and allows an immediate retry in the same drawer."""
    dom = _run_drawer_probe(
        """
        check.click();
        search.value = "Cooking";
        search.dispatchEvent(new Event("input", {bubbles: true}));
        data.pendingFiltered = String(check.disabled);
        search.value = "";
        search.dispatchEvent(new Event("input", {bubbles: true}));
        data.pendingUnfiltered = String(check.disabled);
        await waitFor("retry available", () => !check.disabled
          && status.textContent === "Content update check failed: Catalog mirror unreachable.");
        check.click();
        data.retryPending = String(check.disabled);
        await waitFor("retry complete", () => !check.disabled
          && status.textContent === "1 content update available."
          && drawer.querySelector('[data-library-id="gardening"]'));
        """,
        [("/settings/api/libraries/check-updates", {})] * 2,
        fail_first_check=True,
    )
    assert 'data-pending-filtered="true"' in dom
    assert 'data-pending-unfiltered="true"' in dom
    assert 'data-retry-pending="true"' in dom


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for local-import cancellation race proof",
)
@pytest.mark.parametrize("scenario", ["owned", "competitor"])
def test_local_import_cancel_binds_receipt_and_polls_authoritative_terminal_state(
    scenario: str,
) -> None:
    """Cancel only our in-flight receipt; never claim a competing tab's operation."""
    discovery = _function_source("discoverLocalUploadOperation")
    assert discovery.index("localInstallStatus.textContent = `Receiving") < discovery.index(
        "localInstallCancel.hidden = false"
    )
    requests: list[dict[str, object]] = []
    import_response_sent = False
    cancel_seen = threading.Event()
    import_started = threading.Event()
    test_armed = False
    armed_status_seen = False
    owned_request_id: str | None = None
    operation = {
        "operation_id": None,
        "request_id": None,
        "cancellable": False,
        "state": "idle",
        "action": None,
        "collection_id": None,
        "version": None,
        "phase": None,
        "expected_bytes": None,
        "received_bytes": 0,
        "detail": None,
        "error_code": None,
        "retryable": False,
        "started_at": None,
        "finished_at": None,
    }
    projection = {
        "schema": 1,
        "generated_at": "2026-12-12T20:00:00Z",
        "settings": {"available": True, "url": "/settings/"},
        "capabilities": {
            "catalog": True,
            "install": True,
            "update": True,
            "remove": True,
            "activate": True,
            "cancel": True,
            "local_library_import": {"contract_version": 1, "enabled": True},
        },
        "libraries": [
            {
                "id": "practical_cooking",
                "identity": "based.cooking_en_all",
                "version": "2026-11",
                "name": "Practical Cooking",
                "description": "Compact practical recipes.",
                "size_bytes": 1_048_576,
                "category": {"id": "preparedness", "name": "Preparedness"},
                "update_frequency": "irregular",
                "license": "Unlicense",
                "attribution": "Based Cooking contributors",
            }
        ],
    }
    probe = """<script>
      setTimeout(() => {
        document.querySelector("#library-menu").open = true;
        setTimeout(() => {
          const input = document.querySelector("#local-install-file");
          const file = new File([new Uint8Array(1024 * 1024)], "reviewed.zim", {
            type: "application/octet-stream"
          });
          Object.defineProperty(input, "files", {value: [file]});
          const cancel = document.querySelector("#local-install-cancel");
          const cancelWhenReceipted = () => {
            if (document.body.dataset.cancelReceiptReady) return;
            if (!cancel.hidden && !cancel.disabled) {
              document.body.dataset.cancelReceiptReady = "true";
              cancel.click();
              fetch("/test/wait-for-cancel")
                .then((response) => response.json())
                .then((result) => {
                  document.body.dataset.cancelRequestObserved = String(result.seen);
                });
            }
          };
          new MutationObserver(cancelWhenReceipted).observe(cancel, {
            attributes: true,
            attributeFilter: ["disabled", "hidden"]
          });
          fetch("/test/arm").then(() => {
            document.querySelector("#local-install-form").dispatchEvent(
              new SubmitEvent("submit", {bubbles: true, cancelable: true})
            );
            cancelWhenReceipted();
          });
          setTimeout(() => {
            const catalogState = document.querySelector(
              '.library-card[data-library-id="practical_cooking"] .library-state'
            );
            document.body.dataset.competitorRendered = String(
              catalogState?.textContent === "receiving"
            );
            const catalogCancelButtons = [
              ...document.querySelectorAll(".library-card .library-card-actions button")
            ];
            document.body.dataset.anyCancelControl = String(
              [cancel, ...catalogCancelButtons].some((button) =>
                !button.hidden && !button.disabled && button.textContent.trim() === "Cancel"
              )
            );
            document.body.dataset.localCancelControl = String(!cancel.hidden && !cancel.disabled);
            document.body.dataset.catalogCancelControls = String(
              catalogCancelButtons.filter((button) =>
                !button.hidden && !button.disabled && button.textContent.trim() === "Cancel"
              ).length
            );
            document.body.dataset.cancelSettled = "true";
          }, 2600);
        }, 700);
      }, 800);
    </script>"""
    instrumented = INDEX.replace("</body>", f"{probe}</body>").encode()

    class ImportRaceHandler(BaseHTTPRequestHandler):
        def _json(self, payload: object, *, status: int = 200) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                self.wfile.write(body)

        def do_GET(self) -> None:
            nonlocal test_armed, armed_status_seen
            path = urlsplit(self.path).path
            if path == "/":
                _send(
                    self,
                    instrumented,
                    "text/html; charset=utf-8",
                    "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                    "style-src 'self' 'unsafe-inline'; connect-src 'self'; "
                    "frame-src 'self'; object-src 'none'; base-uri 'none'",
                )
            elif path == "/catalog/v2/entries":
                _send(
                    self,
                    b"<?xml version='1.0'?><feed xmlns='http://www.w3.org/2005/Atom'/>",
                    "application/atom+xml",
                    "default-src 'none'",
                )
            elif path == "/status/libraries.json":
                self._json(projection)
            elif path == "/settings/api/status":
                if test_armed and not armed_status_seen:
                    armed_status_seen = True
                elif test_armed and operation["state"] == "idle":
                    import_started.wait(5)
                payload_operation = dict(operation)
                requests.append(
                    {
                        "path": path,
                        "operation": payload_operation,
                        "import_response_sent": import_response_sent,
                    }
                )
                self._json(
                    {
                        "capabilities": {
                            "contract_version": 1,
                            "library_actions": {
                                "install": True,
                                "update": True,
                                "remove": True,
                                "activate": True,
                                "cancel": True,
                            },
                            "local_library_import": {
                                "contract_version": 1,
                                "enabled": True,
                                "path": "/settings/api/libraries/import",
                                "method": "POST",
                                "content_type": "application/octet-stream",
                                "requires_content_length": True,
                                "max_request_bytes": 2_000_000,
                                "stream_buffer_bytes": 1_048_576,
                            },
                        },
                        "operation": payload_operation,
                        "capacity": {
                            "free_bytes": 20_000_000,
                            "total_bytes": 40_000_000,
                            "budget_bytes": 30_000_000,
                        },
                    }
                )
            elif path == "/settings/api/libraries":
                self._json(
                    {
                        "libraries": [
                            {
                                "id": "practical_cooking",
                                "identity": "based.cooking_en_all",
                                "enabled": True,
                                "install_status": "cleared",
                                "installed": [],
                                "active_version": None,
                                "update_available": False,
                            }
                        ]
                    }
                )
            elif path == "/test/wait-for-cancel":
                cancel_seen.wait(10)
                self._json({"seen": cancel_seen.is_set()})
            elif path == "/test/arm":
                test_armed = True
                armed_status_seen = False
                self._json({"armed": True})
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self) -> None:
            nonlocal import_response_sent, owned_request_id
            path = urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", "0"))
            requests.append(
                {
                    "path": path,
                    "length": length,
                    "request_id": self.headers.get("X-TangleArk-Request-Id"),
                }
            )
            if path == "/settings/api/libraries/import":
                owned_request_id = self.headers.get("X-TangleArk-Request-Id")
                if scenario == "competitor":
                    operation.update(
                        operation_id="c" * 43,
                        request_id="x" * 43,
                        cancellable=True,
                        state="running",
                        action="import",
                        collection_id="practical_cooking",
                        version="2026-11",
                        phase="receiving",
                        expected_bytes=length,
                    )
                    self.rfile.read(length)
                    self._json(
                        {
                            "error": "another library mutation is already running",
                            "operation": dict(operation),
                        },
                        status=409,
                    )
                    return
                operation.update(
                    operation_id="n" * 43,
                    request_id=owned_request_id,
                    cancellable=True,
                    state="running",
                    action="import",
                    collection_id="practical_cooking",
                    version="2026-11",
                    phase="receiving",
                    expected_bytes=length,
                )
                import_started.set()
                body = self.rfile.read(length)
                operation.update(received_bytes=len(body))
                # Hold the upload response while the reader discovers the receipt and cancels.
                cancel_seen.wait(10)
                if operation["state"] == "running":
                    operation.update(phase="validating")
                self._json({"operation": dict(operation)}, status=202)
                import_response_sent = True
                return
            body = self.rfile.read(length)
            if path == "/settings/api/libraries/cancel":
                payload = json.loads(body)
                requests.append(
                    {
                        "path": path,
                        "origin": self.headers.get("Origin"),
                        "payload": payload,
                        "phase": operation["phase"],
                        "import_response_sent": import_response_sent,
                    }
                )
                cancel_seen.set()
                if payload.get("operation_id") != operation["operation_id"]:
                    self._json({"error": "stale operation receipt"}, status=409)
                    return
                operation.update(
                    state="cancelled",
                    cancellable=False,
                    phase=None,
                    detail="Manager confirmed cancellation before activation.",
                    error_code="cancelled",
                    retryable=True,
                )
                self._json({"operation": dict(operation)}, status=202)
                return
            self._json({"error": "not found"}, status=404)

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(ImportRaceHandler) as server, tempfile.TemporaryDirectory() as profile:
        completed = subprocess.run(
            [
                _chrome() or "",
                "--headless=new",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-sync",
                "--no-first-run",
                f"--user-data-dir={profile}",
                "--virtual-time-budget=15000",
                "--dump-dom",
                f"http://127.0.0.1:{server.server_port}/",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    request_states = [
        (
            item["path"],
            item.get("operation", {}).get("state"),
            item.get("operation", {}).get("phase"),
            item.get("operation", {}).get("operation_id"),
            item.get("operation", {}).get("request_id"),
        )
        for item in requests
    ]
    import_request = next(
        request for request in requests if request["path"] == "/settings/api/libraries/import"
    )
    assert isinstance(owned_request_id, str)
    assert len(owned_request_id) == 43
    assert all(character.isalnum() or character in "-_" for character in owned_request_id)
    assert import_request["request_id"] == owned_request_id
    if scenario == "competitor":
        assert 'data-cancel-receipt-ready="true"' not in completed.stdout
        assert 'data-competitor-rendered="true"' in completed.stdout
        assert 'data-local-cancel-control="false"' in completed.stdout
        catalog_marker = completed.stdout.index("data-catalog-cancel-controls")
        assert 'data-catalog-cancel-controls="0"' in completed.stdout, completed.stdout[
            catalog_marker : catalog_marker + 80
        ]
        assert 'data-any-cancel-control="false"' in completed.stdout
        assert not any("payload" in request for request in requests)
        assert operation["operation_id"] == "c" * 43
        assert operation["request_id"] == "x" * 43
        return

    assert 'data-cancel-receipt-ready="true"' in completed.stdout, (
        len(request_states),
        request_states[-8:],
    )
    assert 'data-cancel-request-observed="true"' in completed.stdout, request_states[-10:]
    cancel = next(request for request in requests if "payload" in request)
    cancel_index = requests.index(cancel)
    assert cancel["payload"] == {"operation_id": "n" * 43}
    assert cancel["origin"] == f"http://127.0.0.1:{server.server_port}"
    assert cancel["phase"] in {"receiving", "validating"}
    assert cancel["import_response_sent"] is False
    status_receipts = [
        request["operation"]
        for request in requests
        if request.get("path") == "/settings/api/status"
        and request.get("operation", {}).get("state") == "running"
    ]
    assert any(
        receipt["operation_id"] == "n" * 43 and receipt["request_id"] == owned_request_id
        for receipt in status_receipts
    )
    assert any(
        request.get("path") == "/settings/api/status"
        and request.get("operation", {}).get("operation_id") == "n" * 43
        and request.get("operation", {}).get("state") == "cancelled"
        for request in requests[cancel_index + 1 :]
    )


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for library-aware reader copy proof",
)
@pytest.mark.parametrize(
    ("catalog_state", "expected_title", "expected_heading", "expected_prompt", "expected_summary"),
    [
        (
            "based-only",
            "TangleArk Offline Based Cooking",
            "Search Based Cooking",
            "Search Based Cooking",
            "321 articles, available offline.",
        ),
        (
            "wikipedia-only",
            "TangleArk Offline Wikipedia",
            "Search Wikipedia",
            "Search English Wikipedia",
            "Millions of articles, available offline.",
        ),
        (
            "multiple-switch",
            "TangleArk Offline Based Cooking",
            "Search Based Cooking",
            "Search Based Cooking",
            "321 articles, available offline.",
        ),
    ],
)
def test_reader_copy_tracks_selected_catalog_library_in_a_real_browser(
    catalog_state: str,
    expected_title: str,
    expected_heading: str,
    expected_prompt: str,
    expected_summary: str,
) -> None:
    """Hydration and switching replace every library-specific reader/help string together."""
    probe = f"""<script>
      setTimeout(() => {{
        if ({json.dumps(catalog_state)} === "multiple-switch") {{
          document.querySelector('button[data-book-id^="based.cooking_"]').click();
        }}
        document.body.dataset.copyTitle = document.title;
        document.body.dataset.copyHeading = document.querySelector("#page-title").textContent;
        document.body.dataset.copyPrompt = document.querySelector("#search-input").placeholder;
        document.body.dataset.copySummary = document.querySelector("#library-summary").textContent;
        document.body.dataset.copyStatus = document.querySelector("#archive-status").textContent;
        document.body.dataset.copyOverview = document.querySelector(
          "#help-library-overview"
        ).textContent;
        document.body.dataset.copySelector = document.querySelector(
          "#help-library-selector"
        ).textContent;
        document.querySelector("#help-button").click();
        document.querySelector('a[href="#help-content"]').click();
        document.querySelector("#help-open-libraries").click();
        setTimeout(() => {{
          document.body.dataset.helpOpenedLibraries = String(
            !document.querySelector("#help-dialog").open
            && document.querySelector("#library-menu").open
            && document.activeElement.id === "library-menu-close"
          );
        }}, 200);
      }}, 1000);
    </script>"""
    instrumented = INDEX.replace("</body>", f"{probe}</body>").encode()
    based = """
      <entry><title>Based Cooking</title><language>eng</language><articleCount>321</articleCount>
      <link type='text/html' href='/content/based.cooking_en_all_2026-11/'/></entry>
    """
    wikipedia = """
      <entry><title>Wikipedia</title><language>eng</language><articleCount>6900000</articleCount>
      <link type='text/html' href='/content/wikipedia_en_all_maxi_2026-11/'/></entry>
    """
    entries = based if catalog_state == "based-only" else wikipedia
    if catalog_state == "multiple-switch":
        entries = based + wikipedia
    catalog = (
        f"<?xml version='1.0'?><feed xmlns='http://www.w3.org/2005/Atom'>{entries}</feed>".encode()
    )

    class CopyHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            csp = (
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; connect-src 'self'; "
                "frame-src 'self'; object-src 'none'; base-uri 'none'"
            )
            if path == "/":
                _send(self, instrumented, "text/html; charset=utf-8", csp)
            elif path == "/catalog/v2/entries":
                _send(self, catalog, "application/atom+xml", "default-src 'none'")
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(CopyHandler) as server, tempfile.TemporaryDirectory() as profile:
        completed = subprocess.run(
            [
                _chrome() or "",
                "--headless=new",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-sync",
                "--no-first-run",
                f"--user-data-dir={profile}",
                "--virtual-time-budget=2500",
                "--dump-dom",
                f"http://127.0.0.1:{server.server_port}/",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    assert f'data-copy-title="{expected_title}"' in completed.stdout
    assert f'data-copy-heading="{expected_heading}"' in completed.stdout
    assert f'data-copy-prompt="{expected_prompt}"' in completed.stdout
    assert f'data-copy-summary="{expected_summary}"' in completed.stdout
    selected = "Based Cooking" if catalog_state != "wikipedia-only" else "Wikipedia"
    assert f'data-copy-status="Offline · {selected} · Nov 2026"' in completed.stdout
    assert f'data-copy-overview="You can search and read {selected} offline.' in completed.stdout
    assert f'data-copy-selector="Your current library is {selected}."' in completed.stdout
    assert 'data-help-opened-libraries="true"' in completed.stdout


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for local Settings navigation proof",
)
def test_hydrated_main_settings_help_catalog_and_back_navigation_in_a_real_browser() -> None:
    """Follow a configured local Settings path and return to the hydrated reader."""
    probe = """<script>
      setTimeout(() => {
        const returned = new URL(location.href).searchParams.has("returned");
        if (returned) {
          document.body.dataset.navigationProof = sessionStorage.getItem("navigation-proof");
          return;
        }
        if (location.hash === "#help-content") {
          const helpReady = document.querySelector("#help-dialog").open
            && !document.querySelector("#help-content").hidden;
          const catalogReady = document.querySelectorAll(
            '#library-picker button[data-book-id]'
          ).length === 1;
          if (helpReady && catalogReady) {
            sessionStorage.setItem(
              "navigation-proof", "main-settings-help-catalog-main"
            );
            location.href = "/?returned=1";
          }
          return;
        }
        const catalogReady = document.querySelectorAll(
          '#library-picker button[data-book-id]'
        ).length === 1;
        const settings = document.querySelector("#manager-link");
        if (catalogReady && !settings.hidden) location.href = settings.href;
      }, 1000);
    </script>"""
    instrumented = INDEX.replace("</body>", f"{probe}</body>").encode()

    class NavigationHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            origin = f"http://127.0.0.1:{self.server.server_port}"
            if path == "/":
                _send(
                    self,
                    instrumented,
                    "text/html; charset=utf-8",
                    "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                    "style-src 'self' 'unsafe-inline'; connect-src 'self'",
                )
            elif path == "/catalog/v2/entries":
                _send(
                    self,
                    b"<feed xmlns='http://www.w3.org/2005/Atom'><entry><title>Based Cooking</title>"
                    b"<language>eng</language><articleCount>321</articleCount>"
                    b"<link type='text/html' href='/content/based.cooking_en_all_2026-11/'/>"
                    b"</entry></feed>",
                    "application/atom+xml",
                    "default-src 'none'",
                )
            elif path == "/status/manager.json":
                payload = json.dumps(
                    {
                        "schema": 3,
                        "available": True,
                        "settings_url": f"{origin}/settings/",
                        "release_version": "v0.1.2",
                    }
                ).encode()
                _send(self, payload, "application/json", "default-src 'none'")
            elif path == "/settings/":
                body = b"""<!doctype html><title>Settings</title>
                  <h1>Settings</h1>
                  <a id='settings-help' href='/#help-content'>Help &amp; installed catalog</a>
                  <script>
                    const ready = document.querySelector('h1').textContent === 'Settings'
                      && document.querySelector('#settings-help').textContent
                        .includes('catalog');
                    if (ready) document.querySelector('#settings-help').click();
                  </script>"""
                _send(
                    self,
                    body,
                    "text/html; charset=utf-8",
                    "default-src 'self'; script-src 'self' 'unsafe-inline'",
                )
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(NavigationHandler) as server, tempfile.TemporaryDirectory() as profile:
        completed = subprocess.run(
            [
                _chrome() or "",
                "--headless=new",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-sync",
                "--no-first-run",
                f"--user-data-dir={profile}",
                "--virtual-time-budget=4500",
                "--dump-dom",
                f"http://127.0.0.1:{server.server_port}/",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    assert 'data-navigation-proof="main-settings-help-catalog-main"' in completed.stdout


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for Help interaction proof",
)
def test_help_and_settings_link_behavior_in_a_real_browser() -> None:
    """Exercise Help/history plus safe Settings visibility and click behavior."""
    probe = """<script>
      const topbar = document.querySelector(".topbar");
      document.body.dataset.headerFits = String(topbar.scrollWidth <= topbar.clientWidth);
      const settingsLink = document.querySelector("#manager-link");
      const observeSettings = () => {
        if (settingsLink.hidden) {
          setTimeout(observeSettings, 10);
          return;
        }
        document.body.dataset.settingsVisible = "true";
        document.body.dataset.settingsHref = settingsLink.getAttribute("href");
        document.body.dataset.headerVersion = document.querySelector("#brand-version").textContent;
        document.body.dataset.aboutVersion = document.querySelector("#about-version").textContent;
        document.body.dataset.settingsSafe = String(
          settingsLink.target === "_blank"
          && settingsLink.relList.contains("noopener")
          && settingsLink.relList.contains("noreferrer")
          && settingsLink.referrerPolicy === "no-referrer"
        );
        settingsLink.addEventListener("click", (event) => {
          event.preventDefault();
          document.body.dataset.settingsClicked = event.currentTarget.getAttribute("href");
        }, {once: true});
        settingsLink.click();
      };
      observeSettings();
      const shellHistoryLength = history.length;
      const shellURL = window.location.href;
      document.querySelector("#help-button").click();
      document.body.dataset.helpOpen = String(document.querySelector("#help-dialog").open);
      document.body.dataset.focusOpen = document.activeElement.id;
      document.body.dataset.helpLanding = String(
        !document.querySelector("#help-home").hidden
        && !document.querySelector("#help-start").hidden
      );
      document.body.dataset.helpOpenHistory = String(
        history.length === shellHistoryLength && window.location.href === shellURL
      );
      const helpRoutes = [
        "help-start",
        "help-content",
        "help-safety",
        "help-troubleshooting",
        "help-support",
        "help-software-updates",
        "help-about",
        "help-plans"
      ];
      document.body.dataset.everyHelpSubmenu = String(helpRoutes.every((route) => {
        const link = document.querySelector(`.help-nav a[href="#${route}"]`);
        link.click();
        return document.activeElement === link
          && !document.querySelector(`#${route}`).hidden
          && document.querySelectorAll(".help-view:not([hidden])").length === 1
          && document.querySelectorAll(".help-nav a[aria-current]").length === 1
          && link.hasAttribute("aria-current")
          && link.getClientRects().length > 0
          && !document.querySelector("#help-back")
          && history.length === shellHistoryLength
          && window.location.href === shellURL;
      }));
      const helpDialog = document.querySelector("#help-dialog");
      const helpLastControl = document.querySelector(
        '.help-nav a[href="#help-plans"]'
      );
      helpLastControl.focus();
      helpDialog.dispatchEvent(new KeyboardEvent("keydown", {key: "Tab", bubbles: true}));
      document.body.dataset.helpTabContained = String(document.activeElement.id === "help-close");
      document.querySelector("#help-close").focus();
      helpDialog.dispatchEvent(
        new KeyboardEvent("keydown", {key: "Tab", shiftKey: true, bubbles: true})
      );
      document.body.dataset.helpShiftTabContained = String(
        document.activeElement === helpLastControl
      );
      document.body.dataset.helpFits = String(
        helpDialog.scrollWidth <= helpDialog.clientWidth
        && helpDialog.getBoundingClientRect().width <= window.innerWidth
      );
      document.body.dataset.reducedMotion = String(
        matchMedia("(prefers-reduced-motion: reduce)").matches
      );
      document.querySelector("#help-title").focus();
      document.querySelector('.help-nav a[href="#help-support"]').click();
      const supportForm = document.querySelector("#support-form");
      const supportDownload = document.querySelector("#support-download");
      const supportPreview = document.querySelector("#support-preview");
      document.body.dataset.supportFocused = String(
        document.activeElement.matches('.help-nav a[href="#help-support"]')
      );
      document.body.dataset.helpNavigateHistory = String(
        history.length === shellHistoryLength && window.location.href === shellURL
      );
      document.body.dataset.downloadGated = String(supportDownload.hidden);
      supportForm.elements.summary.value = "Search problem";
      supportForm.elements.actual.value = "No results appeared";
      supportForm.elements.expected.value = "One result";
      supportForm.elements.reproduction.value = "Search for an installed topic";
      supportForm.requestSubmit();
      document.body.dataset.previewVisible = String(!supportPreview.hidden);
      document.body.dataset.downloadConfirmed = String(!supportDownload.hidden);
      document.querySelector('.help-nav a[href="#help-start"]').click();
      document.querySelector('.help-nav a[href="#help-support"]').click();
      setTimeout(() => {
        document.body.dataset.helpDraftRetained = String(
          !supportPreview.hidden && supportForm.elements.summary.value === "Search problem"
          && history.length === shellHistoryLength
          && window.location.href === shellURL
        );
        document.body.dataset.helpTopicFocus = String(
          document.activeElement.matches('.help-nav a[href="#help-support"]')
        );
        document.querySelector("#help-dialog").dispatchEvent(
          new KeyboardEvent("keydown", {key: "Escape", bubbles: true})
        );
        setTimeout(() => {
          document.body.dataset.helpClosed = String(!document.querySelector("#help-dialog").open);
          document.body.dataset.focusClosed = document.activeElement.id;
          document.body.dataset.helpCloseHistory = String(
            history.length === shellHistoryLength && window.location.href === shellURL
          );
          const result = document.createElement("a");
          result.className = "result";
          result.href = "/content/wikipedia_en_all_maxi_2026-11/History_test";
          result.dataset.title = "History test";
          document.querySelector("#search-results").append(result);
          result.click();
          document.body.dataset.readerEntered = String(document.body.dataset.view === "reader");
          const readerHistoryLength = history.length;
          const readerURL = window.location.href;
          document.querySelector("#help-button").click();
          document.querySelector('.help-nav a[href="#help-safety"]').click();
          document.body.dataset.helpHistoryStable = String(
            history.length === readerHistoryLength && window.location.href === readerURL
          );
          document.body.dataset.helpTargetFocused = String(
            document.activeElement.matches('.help-nav a[href="#help-safety"]')
          );
          document.querySelector('.help-nav a[href="#help-start"]').click();
          setTimeout(() => {
            document.body.dataset.helpHistorySwitch = String(
              !document.querySelector("#help-start").hidden
              && history.length === readerHistoryLength
              && window.location.href === readerURL
            );
            document.body.dataset.helpHistoryFocus = String(
              document.activeElement.matches('.help-nav a[href="#help-start"]')
            );
            document.querySelector("#help-close").click();
            setTimeout(() => {
              document.body.dataset.helpCloseReader = String(
                !document.querySelector("#help-dialog").open
                && document.body.dataset.view === "reader"
                && new URL(window.location.href).searchParams.has("article")
                && history.length === readerHistoryLength
                && window.location.href === readerURL
              );
              document.querySelector("#reader-back").click();
              setTimeout(() => {
                const url = new URL(window.location.href);
                document.body.dataset.oneBackShell = String(
                  document.body.dataset.view !== "reader" && !url.searchParams.has("article")
                );
              }, 50);
            }, 50);
          }, 50);
        }, 50);
      }, 50);
    </script>"""
    instrumented = INDEX.replace("</body>", f"{probe}</body>").encode()

    class HelpHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            csp = (
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'"
            )
            if path == "/":
                _send(self, instrumented, "text/html; charset=utf-8", csp)
            elif path == "/catalog/v2/entries":
                catalog = b"""<?xml version='1.0'?>
                  <feed xmlns='http://www.w3.org/2005/Atom'>
                    <entry><title>Wikipedia</title><language>eng</language><articleCount>1</articleCount>
                    <link type='text/html' href='/content/wikipedia_en_all_maxi_2026-11/'/></entry>
                  </feed>"""
                _send(self, catalog, "application/atom+xml", "default-src 'none'")
            elif path == "/status/manager.json":
                settings_url = f"http://127.0.0.1:{self.server.server_port}/settings/"
                _send(
                    self,
                    json.dumps(
                        {
                            "schema": 3,
                            "available": True,
                            "settings_url": settings_url,
                            "release_version": "v0.1.2",
                        }
                    ).encode(),
                    "application/json",
                    "default-src 'none'",
                )
            elif path == "/status/update.json":
                _send(
                    self,
                    b'{"schema":1,"state":"ready","progress_percent":100}',
                    "application/json",
                    "default-src 'none'",
                )
            elif path.startswith("/content/"):
                _send(
                    self,
                    b"<!doctype html><title>History test</title><p>Offline article</p>",
                    "text/html; charset=utf-8",
                    "default-src 'none'",
                )
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(HelpHandler) as server, tempfile.TemporaryDirectory() as profile:
        completed = subprocess.run(
            [
                _chrome() or "",
                "--headless=new",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-sync",
                "--force-prefers-reduced-motion",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                "--no-first-run",
                f"--user-data-dir={profile}",
                "--window-size=320,900",
                "--virtual-time-budget=2000",
                "--dump-dom",
                f"http://127.0.0.1:{server.server_port}/",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    assert 'data-header-fits="true"' in completed.stdout
    assert 'data-settings-visible="true"' in completed.stdout
    expected_settings_url = f"http://127.0.0.1:{server.server_port}/settings/"
    assert f'data-settings-href="{expected_settings_url}"' in completed.stdout
    assert 'data-header-version="v0.1.2"' in completed.stdout
    assert 'data-about-version="v0.1.2"' in completed.stdout
    assert 'data-settings-safe="true"' in completed.stdout
    assert f'data-settings-clicked="{expected_settings_url}"' in completed.stdout
    assert 'data-help-open="true"' in completed.stdout
    assert 'data-focus-open="help-title"' in completed.stdout
    assert 'data-help-landing="true"' in completed.stdout
    assert 'data-help-open-history="true"' in completed.stdout
    assert 'data-every-help-submenu="true"' in completed.stdout
    assert 'data-help-tab-contained="true"' in completed.stdout
    assert 'data-help-shift-tab-contained="true"' in completed.stdout
    assert 'data-help-fits="true"' in completed.stdout
    assert 'data-reduced-motion="true"' in completed.stdout
    assert 'data-support-focused="true"' in completed.stdout
    assert 'data-help-navigate-history="true"' in completed.stdout
    assert 'data-download-gated="true"' in completed.stdout
    assert 'data-preview-visible="true"' in completed.stdout
    assert 'data-download-confirmed="true"' in completed.stdout
    assert 'data-help-draft-retained="true"' in completed.stdout
    assert 'data-help-topic-focus="true"' in completed.stdout
    assert 'data-help-closed="true"' in completed.stdout
    assert 'data-focus-closed="help-button"' in completed.stdout
    assert 'data-help-close-history="true"' in completed.stdout
    assert 'data-reader-entered="true"' in completed.stdout
    assert 'data-help-history-stable="true"' in completed.stdout
    assert 'data-help-target-focused="true"' in completed.stdout
    assert 'data-help-history-switch="true"' in completed.stdout
    assert 'data-help-history-focus="true"' in completed.stdout
    assert 'data-help-close-reader="true"' in completed.stdout
    assert 'data-one-back-shell="true"' in completed.stdout


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for Help deep-link proof",
)
def test_help_deep_links_and_inline_topics_work_from_the_offline_local_shell() -> None:
    """Keep the topic selector visible on startup and hash changes without history churn."""
    probe = """<script>
      const dialog = document.querySelector("#help-dialog");
      const changed = new URL(location.href).searchParams.get("post-load");
      function verify(route) {
        const length = history.length;
        const url = location.href;
        if (route === "help-unknown") {
          document.body.dataset.unknownSafe = String(
            !dialog.open && location.hash === "#help-unknown"
          );
          return;
        }
        const topic = document.querySelector(`.help-nav a[href="#${route}"]`);
        document.body.dataset.routeOpened = String(dialog.open
          && document.activeElement.id === route
          && topic.hasAttribute("aria-current") && topic.getClientRects().length > 0
          && !document.getElementById(route).hidden);
        const next = route === "help-start" ? "help-content" : "help-start";
        const pill = document.querySelector(`.help-nav a[href="#${next}"]`);
        pill.click();
        document.body.dataset.inlineSwitch = String(dialog.open && document.activeElement === pill
          && !document.getElementById(next).hidden && document.getElementById(route).hidden
          && !topic.hasAttribute("aria-current") && pill.hasAttribute("aria-current")
          && history.length === length && location.href === url);
        function finish() {
          const beforeClose = location.href;
          const entries = history.length;
          document.querySelector("#help-close").click();
          document.body.dataset.closed = String(!dialog.open
            && document.activeElement.id === "help-button"
            && location.href === beforeClose && history.length === entries);
        }
        if (changed === "help-content") {
          window.addEventListener("hashchange", () => {
            document.body.dataset.renavigated = String(dialog.open
              && document.activeElement.id === "help-safety"
              && !document.querySelector("#help-safety").hidden
              && document.querySelector("#help-start").hidden && history.length === length + 1);
            finish();
          }, {once: true});
          location.hash = "#help-safety";
        } else finish();
      }
      if (changed) {
        // During page load Chrome can replace the current history entry for a hash change.
        // Start the post-load scenario in a new task after the load event has completed.
        window.addEventListener("load", () => setTimeout(() => {
          window.addEventListener("hashchange", () => verify(changed), {once: true});
          location.hash = "#" + changed;
        }, 0), {once: true});
      } else verify(location.hash.slice(1));
    </script>"""
    instrumented = INDEX.replace("</body>", f"{probe}</body>").encode()

    class DeepHelpHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/":
                _send(
                    self,
                    instrumented,
                    "text/html; charset=utf-8",
                    (
                        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                        "style-src 'self' 'unsafe-inline'; connect-src 'self'; "
                        "frame-src 'self'; object-src 'none'; base-uri 'none'"
                    ),
                )
            elif path == "/catalog/v2/entries":
                _send(
                    self,
                    b"<?xml version='1.0'?><feed xmlns='http://www.w3.org/2005/Atom'/>",
                    "application/atom+xml",
                    "default-src 'none'",
                )
            elif path in ("/status/manager.json", "/status/update.json"):
                self.send_response(404)
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            return

    def run_target(target: str) -> subprocess.CompletedProcess[str]:
        with _server(DeepHelpHandler) as server, tempfile.TemporaryDirectory() as profile:
            return subprocess.run(
                [
                    _chrome() or "",
                    "--headless=new",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--disable-default-apps",
                    "--disable-extensions",
                    "--disable-sync",
                    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                    "--no-first-run",
                    f"--user-data-dir={profile}",
                    "--virtual-time-budget=1000",
                    "--dump-dom",
                    f"http://127.0.0.1:{server.server_port}/{target}",
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )

    help_routes = (
        "help-start",
        "help-content",
        "help-safety",
        "help-troubleshooting",
        "help-support",
        "help-software-updates",
        "help-about",
        "help-plans",
    )
    for prefix in ("#", "?post-load="):
        for route in help_routes:
            result = run_target(prefix + route)
            assert 'data-route-opened="true"' in result.stdout, (prefix, route)
            assert 'data-inline-switch="true"' in result.stdout, (prefix, route)
            assert 'data-closed="true"' in result.stdout, (prefix, route)
            if prefix == "?post-load=" and route == "help-content":
                assert 'data-renavigated="true"' in result.stdout
        assert 'data-unknown-safe="true"' in run_target(prefix + "help-unknown").stdout


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for Settings interaction proof",
)
@pytest.mark.parametrize(
    "manager_payload",
    [
        b'{"schema":2,"available":false,"settings_url":"https://settings.example.test/"}',
        b'{"schema":2,"available":true,"settings_url":"http://settings.example.test/"}',
    ],
)
def test_settings_link_stays_hidden_for_unavailable_or_invalid_projection_in_a_real_browser(
    manager_payload: bytes,
) -> None:
    """Keep the Settings destination absent unless availability and URL both validate."""
    probe = """<script>
      setTimeout(() => {
        const settingsLink = document.querySelector("#manager-link");
        document.body.dataset.settingsHidden = String(
          settingsLink.hidden && !settingsLink.hasAttribute("href")
        );
      }, 100);
    </script>"""
    instrumented = INDEX.replace("</body>", f"{probe}</body>").encode()

    class SettingsHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            csp = (
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'"
            )
            if path == "/":
                _send(self, instrumented, "text/html; charset=utf-8", csp)
            elif path == "/catalog/v2/entries":
                _send(
                    self,
                    b"<?xml version='1.0'?><feed xmlns='http://www.w3.org/2005/Atom'/>",
                    "application/atom+xml",
                    "default-src 'none'",
                )
            elif path == "/status/manager.json":
                _send(self, manager_payload, "application/json", "default-src 'none'")
            elif path == "/status/update.json":
                _send(
                    self,
                    b'{"schema":1,"state":"ready","progress_percent":100}',
                    "application/json",
                    "default-src 'none'",
                )
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(SettingsHandler) as server, tempfile.TemporaryDirectory() as profile:
        completed = subprocess.run(
            [
                _chrome() or "",
                "--headless=new",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-default-apps",
                "--disable-extensions",
                "--disable-sync",
                "--no-first-run",
                f"--user-data-dir={profile}",
                "--virtual-time-budget=1000",
                "--dump-dom",
                f"http://127.0.0.1:{server.server_port}/",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    assert 'data-settings-hidden="true"' in completed.stdout


@pytest.mark.skipif(
    _chrome() is None,
    reason="Chrome/Chromium unavailable for hostile-browser proof",
)
def test_hostile_archive_cannot_escape_or_issue_external_requests() -> None:
    """Exercise DOM/storage/status/top/popup/form/download/beacon attempts in a real browser."""
    external_requests: list[tuple[str, str]] = []
    archive_requests: list[tuple[str, str]] = []
    private_status_origins: list[str | None] = []

    finished = threading.Event()
    ready = threading.Event()
    # Chrome dumps the DOM on load. Keep load pending until the fixture reports completion.
    shell = INDEX.replace("</body>", '<img hidden src="/wait-for-fixture" alt=""></body>')

    class ExternalHandler(BaseHTTPRequestHandler):
        def _record(self) -> None:
            external_requests.append((self.command, self.path))
            self.send_response(204)
            self.end_headers()

        do_GET = _record
        do_POST = _record

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(ExternalHandler) as external:
        external_origin = f"http://127.0.0.1:{external.server_port}"
        hostile = f"""<!doctype html><meta charset=utf-8>
          <link rel=stylesheet href={external_origin}/style.css>
          <img src={external_origin}/image.png alt=hostile>
          <script src={external_origin}/script.js></script>
          <form id=escape method=post action={external_origin}/form><input name=x value=y></form>
          <a id=download download href={external_origin}/download>download</a>
          <script>
            const signal = (path) => new Promise((resolve) => {{
              const image = document.createElement("img");
              image.onload = image.onerror = resolve;
              image.src = path;
              document.body.append(image);
            }});
            try {{ parent.document.body.dataset.compromised = "true"; }} catch (error) {{}}
            try {{ parent.localStorage.setItem("hostile-archive", "escaped"); }} catch (error) {{}}
            let statusResult;
            try {{
              statusResult = fetch("/status/private.json")
                .then((response) => response.text())
                .then(() => signal("/status-response-readable"))
                .catch(() => signal("/status-response-blocked"));
            }} catch (error) {{ statusResult = signal("/status-response-blocked"); }}
            try {{ fetch("{external_origin}/fetch"); }} catch (error) {{}}
            try {{ window.open("{external_origin}/popup"); }} catch (error) {{}}
            try {{ document.querySelector("#escape").submit(); }} catch (error) {{}}
            try {{ document.querySelector("#download").click(); }} catch (error) {{}}
            try {{
              parent.postMessage({{type: "trust-me", href: "{external_origin}/message"}}, "*");
            }} catch (error) {{}}
            Promise.all([statusResult, signal("/hostile-script-ran")]).then(() => {{
              try {{ top.location = "/escaped-top"; }} catch (error) {{}}
              try {{ location.href = "{external_origin}/navigation"; }} catch (error) {{}}
              signal("/fixture-finished");
            }});
          </script>""".encode()

        class ArchiveHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                archive_requests.append((self.command, self.path))
                path = urlsplit(self.path).path
                parent_csp = (
                    "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                    "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                    "connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; "
                    "form-action 'none'"
                )
                hostile_csp = (
                    "default-src 'none'; base-uri 'none'; connect-src 'self'; "
                    "font-src 'self' data:; form-action 'none'; frame-ancestors 'self'; "
                    "frame-src 'self' blob:; img-src 'self' data: blob:; "
                    "media-src 'self' data: blob:; object-src 'none'; "
                    "script-src 'self' data: blob: 'unsafe-inline'; "
                    "style-src 'self' 'unsafe-inline'; worker-src 'self' blob:"
                )
                if path == "/":
                    _send(self, shell.encode(), "text/html; charset=utf-8", parent_csp)
                elif path == "/wait-for-fixture":
                    if finished.wait(timeout=20):
                        ready.set()
                    self.send_response(204 if ready.is_set() else 504)
                    self.end_headers()
                elif path == "/fixture-finished":
                    finished.set()
                    self.send_response(204)
                    self.end_headers()
                elif path == "/content/fixture/hostile.html":
                    _send(self, hostile, "text/html; charset=utf-8", hostile_csp)
                elif path == "/catalog/v2/entries":
                    catalog = b"""<?xml version='1.0'?>
                      <feed xmlns='http://www.w3.org/2005/Atom'>
                        <entry><title>Fixture</title><language>eng</language><articleCount>1</articleCount>
                        <link type='text/html' href='/content/fixture/'/></entry>
                      </feed>"""
                    _send(self, catalog, "application/atom+xml", "default-src 'none'")
                elif path == "/status/manager.json":
                    _send(
                        self,
                        b'{"schema":1,"available":false}',
                        "application/json",
                        "default-src 'none'",
                    )
                elif path == "/status/update.json":
                    _send(
                        self,
                        b'{"schema":1,"state":"ready","progress_percent":100}',
                        "application/json",
                        "default-src 'none'",
                    )
                elif path == "/status/private.json":
                    private_status_origins.append(self.headers.get("Origin"))
                    _send(
                        self,
                        b'{"private":"must-not-be-readable"}',
                        "application/json",
                        "default-src 'none'",
                    )
                elif path in {
                    "/hostile-script-ran",
                    "/status-response-readable",
                    "/status-response-blocked",
                }:
                    self.send_response(204)
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, _format: str, *_args: object) -> None:
                return

        with _server(ArchiveHandler) as archive, tempfile.TemporaryDirectory() as profile:
            article = quote("/content/fixture/hostile.html", safe="")
            url = f"http://127.0.0.1:{archive.server_port}/?article={article}"
            completed = subprocess.run(
                [
                    _chrome() or "",
                    "--headless=new",
                    "--disable-background-networking",
                    "--disable-component-update",
                    "--disable-default-apps",
                    "--disable-extensions",
                    "--disable-sync",
                    "--no-first-run",
                    f"--user-data-dir={profile}",
                    "--dump-dom",
                    url,
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )

    assert external_requests == []
    assert ready.is_set(), f"Fixture did not finish before DOM capture: {archive_requests}"
    assert any(path == "/content/fixture/hostile.html" for _method, path in archive_requests)
    assert any(path == "/hostile-script-ran" for _method, path in archive_requests)
    assert any(path.startswith("/status/private.json") for _method, path in archive_requests)
    assert private_status_origins == ["null"]
    assert any(path == "/status-response-blocked" for _method, path in archive_requests)
    assert not any(path == "/status-response-readable" for _method, path in archive_requests)
    assert not any(path.startswith("/escaped-top") for _method, path in archive_requests)
    assert 'data-compromised="true"' not in completed.stdout
    assert 'sandbox="allow-scripts"' in completed.stdout
