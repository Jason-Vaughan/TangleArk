"""Hostile-content and public-projection tests for the offline browser shell."""

from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
import tempfile
import threading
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
    assert 'target="_blank"' not in INDEX
    assert 'id="reader-open"' not in INDEX
    assert "Integrity checked, not publisher-authenticated" in INDEX
    assert "Sandboxed articles" in INDEX
    assert "External requests blocked" not in INDEX
    assert "integrity checks do not authenticate the publisher" in INDEX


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
        {"schema": 2, "available": True, "url": "https://manager.example/"},
        {"schema": 2, "available": False, "url": None},
        {"schema": 1, "available": True, "manager_url": "private"},
        {"schema": 1, "available": 1},
        {"schema": 2, "available": True},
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
      {_function_source("exactObject")}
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
            {"schema": 2, "available": True, "url": "https://manager.example/"},
            {"schema": 2, "available": False, "url": None},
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
        assert private_name not in INDEX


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
    reason="Chrome/Chromium unavailable for hostile-browser proof",
)
def test_hostile_archive_cannot_escape_or_issue_external_requests() -> None:
    """Exercise DOM/storage/status/top/popup/form/download/beacon attempts in a real browser."""
    external_requests: list[tuple[str, str]] = []
    archive_requests: list[tuple[str, str]] = []
    private_status_origins: list[str | None] = []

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
            const signal = (path) => {{
              const image = document.createElement("img");
              image.src = path;
              document.body.append(image);
            }};
            try {{ parent.document.body.dataset.compromised = "true"; }} catch (error) {{}}
            try {{ parent.localStorage.setItem("hostile-archive", "escaped"); }} catch (error) {{}}
            try {{
              fetch("/status/private.json")
                .then((response) => response.text())
                .then(() => signal("/status-response-readable"))
                .catch(() => signal("/status-response-blocked"));
            }} catch (error) {{ signal("/status-response-blocked"); }}
            try {{ fetch("{external_origin}/fetch"); }} catch (error) {{}}
            try {{ window.open("{external_origin}/popup"); }} catch (error) {{}}
            try {{ document.querySelector("#escape").submit(); }} catch (error) {{}}
            try {{ document.querySelector("#download").click(); }} catch (error) {{}}
            try {{
              parent.postMessage({{type: "trust-me", href: "{external_origin}/message"}}, "*");
            }} catch (error) {{}}
            signal("/hostile-script-ran");
            setTimeout(() => {{
              try {{ top.location = "/escaped-top"; }} catch (error) {{}}
              try {{ location.href = "{external_origin}/navigation"; }} catch (error) {{}}
            }}, 50);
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
                    _send(self, INDEX.encode(), "text/html; charset=utf-8", parent_csp)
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
                    "--virtual-time-budget=3000",
                    "--dump-dom",
                    url,
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )

    assert external_requests == []
    assert any(path == "/content/fixture/hostile.html" for _method, path in archive_requests)
    assert any(path == "/hostile-script-ran" for _method, path in archive_requests)
    assert any(path.startswith("/status/private.json") for _method, path in archive_requests)
    assert private_status_origins == ["null"]
    assert any(path == "/status-response-blocked" for _method, path in archive_requests)
    assert not any(path == "/status-response-readable" for _method, path in archive_requests)
    assert not any(path.startswith("/escaped-top") for _method, path in archive_requests)
    assert 'data-compromised="true"' not in completed.stdout
    assert 'sandbox="allow-scripts"' in completed.stdout
