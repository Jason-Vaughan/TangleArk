"""Real-browser proof for immediately usable password-free Settings controls."""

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
from typing import ClassVar
from urllib.parse import urlsplit

import pytest

import tangleark.manager as manager_module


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


def _send_json(handler: BaseHTTPRequestHandler, payload: object) -> None:
    body = json.dumps(payload).encode()
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def _software_status(*, automatic: bool = True) -> dict[str, object]:
    return {
        "automatic": automatic,
        "offline": False,
        "state": "current",
        "message": "Up to date.",
        "current_version": "v0.1.2",
        "current_sha": "a" * 40,
        "current_release_date": "2026-12-13",
        "available_version": None,
        "checked_at": "2026-12-13T19:00:00Z",
        "last_result": "current",
        "error": None,
        "rollback": None,
        "rollback_available": False,
    }


@pytest.mark.skipif(_chrome() is None, reason="Chrome/Chromium unavailable for Settings UX proof")
def test_settings_software_controls_are_immediately_usable_without_credentials() -> None:
    probe = """<script>
      window.addEventListener('DOMContentLoaded', () => {
        const waitFor = (condition, action) => condition()
          ? action()
          : setTimeout(() => waitFor(condition, action), 10);
        waitFor(
          () => document.querySelector('#software-status').textContent.includes('State:'),
          () => {
          document.body.dataset.credentialUi = String(Boolean(
            document.querySelector('#settings-auth, input[type="password"], #auth-submit')
          ));
          document.body.dataset.controlsReady = String(
            !document.querySelector('#software-check').disabled
            && !document.querySelector('#software-automatic').disabled
          );
          document.querySelector('#software-check').click();
          const automatic = document.querySelector('#software-automatic');
          automatic.checked = false;
          automatic.dispatchEvent(new Event('change', {bubbles: true}));
          },
        );
      });
    </script>"""
    html = (
        manager_module._MANAGER_HTML.replace(manager_module._MANAGER_BASE_MARKER, "")
        .replace("</body>", f"{probe}</body>")
        .encode()
    )

    class Handler(BaseHTTPRequestHandler):
        paths: ClassVar[list[str]] = []

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/":
                body, content_type = html, "text/html; charset=utf-8"
            elif path == "/manager.js":
                body, content_type = manager_module._MANAGER_JS.encode(), "text/javascript"
            elif path == "/manager.css":
                body, content_type = manager_module._MANAGER_CSS.encode(), "text/css"
            elif path == "/api/status":
                _send_json(
                    self,
                    {"offline_mode": False, "software_update": _software_status()},
                )
                return
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            Handler.paths.append(path)
            if path == "/api/software-updates/check":
                _send_json(self, {"software_update": _software_status()})
            elif path == "/api/software-updates/preference":
                _send_json(self, {"software_update": _software_status(automatic=False)})
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, _format: str, *_args: object) -> None:
            return

    with _server(Handler) as server, tempfile.TemporaryDirectory() as profile:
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

    assert 'data-credential-ui="false"' in completed.stdout
    assert 'data-controls-ready="true"' in completed.stdout
    assert "/api/software-updates/check" in Handler.paths
    assert "/api/software-updates/preference" in Handler.paths
    assert not any("/auth/" in path for path in Handler.paths)
