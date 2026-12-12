"""Real-browser proof for Settings password onboarding state transitions."""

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


def _send(handler: BaseHTTPRequestHandler, status: int, body: bytes, content_type: str) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


@pytest.mark.skipif(_chrome() is None, reason="Chrome/Chromium unavailable for Settings UX proof")
def test_settings_onboarding_clears_failures_and_hides_credentials_after_success() -> None:
    probe = """<script>
      window.addEventListener('DOMContentLoaded', () => {
        const waitFor = (condition, action) => condition()
          ? action()
          : setTimeout(() => waitFor(condition, action), 10);
        waitFor(() => !document.querySelector('#confirm-row').hidden, () => {
          document.querySelector('#settings-password').value = 'failed-password-value';
          document.querySelector('#settings-confirmation').value = 'failed-password-value';
          document.querySelector('#auth-submit').click();
          waitFor(() => document.querySelector('#auth-status').textContent === 'rejected', () => {
            document.body.dataset.failureCleared = String(
              !document.querySelector('#settings-password').value
              && !document.querySelector('#settings-confirmation').value
              && !document.querySelector('#access-code').value
            );
            document.querySelector('#settings-password').value = 'friendly settings password';
            document.querySelector('#settings-confirmation').value = 'friendly settings password';
            document.querySelector('#auth-submit').click();
            waitFor(
              () => document.querySelector('#auth-status').textContent.startsWith('Signed in'),
              () => {
                document.body.dataset.signedFieldsHidden = String(
                  document.querySelector('#password-row').hidden
                  && document.querySelector('#confirm-row').hidden
                  && document.querySelector('#legacy-row').hidden
                  && document.querySelector('#auth-submit').hidden
                );
                document.body.dataset.successCleared = String(
                  !document.querySelector('#settings-password').value
                  && !document.querySelector('#settings-confirmation').value
                  && !document.querySelector('#access-code').value
                    );
                    const firstAction = document.querySelector('#first-library-action');
                    const firstDetails = document.querySelector('#first-library-details');
                    waitFor(
                  () => firstAction.textContent === 'View library options'
                    && firstDetails.textContent.includes('2026-01'),
                  () => {
                    document.body.dataset.onboardingUnlocked = 'true';
                        document.body.dataset.installedVersionAccurate = String(
                          !firstDetails.textContent.includes('Installed library version: 2026-08')
                        );
                        const wikipediaCard = [...document.querySelectorAll('.library')].find(
                          card => card.querySelector('h4').textContent === 'English Wikipedia'
                        );
                        const libraryButton = wikipediaCard.querySelector('button');
                        document.body.dataset.libraryControlsExposed = String(
                      !document.querySelector('#protected-settings').hidden
                      && libraryButton.textContent === 'Download 2026-08'
                    );
                        const categoryNames = [...document.querySelectorAll('.catalog-category>h3')]
                          .map(node => node.textContent);
                        const pendingCard = [...document.querySelectorAll('.library')].find(
                          card => card.querySelector('h4').textContent === 'Practical Cooking'
                        );
                        document.body.dataset.metadataCategories = String(
                          categoryNames.includes('Emergency Preparedness')
                          && categoryNames.includes('Knowledge Archival')
                        );
                        document.body.dataset.reviewPendingDisabled = String(
                          pendingCard.querySelector('button').disabled
                          && pendingCard.textContent.includes('Install disabled — review pending')
                        );
                  }
                );
              }
            );
          });
        });
      });
    </script>"""
    html = (
        manager_module._MANAGER_HTML.replace(manager_module._MANAGER_BASE_MARKER, "")
        .replace("</body>", f"{probe}</body>")
        .encode()
    )

    class Handler(BaseHTTPRequestHandler):
        attempts = 0
        payloads: ClassVar[list[dict[str, object]]] = []

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/":
                _send(self, 200, html, "text/html; charset=utf-8")
            elif path == "/manager.js":
                _send(self, 200, manager_module._MANAGER_JS.encode(), "text/javascript")
            elif path == "/manager.css":
                _send(self, 200, manager_module._MANAGER_CSS.encode(), "text/css")
            elif path == "/api/auth/state":
                _send(self, 200, b'{"mode":"setup"}', "application/json")
            elif path == "/api/onboarding":
                onboarding = {
                    "demo_available": True,
                    "library": {
                        "id": "wikipedia_en_all_maxi",
                        "identity": "wikipedia_en_all_maxi",
                        "priority": 1,
                        "name": "English Wikipedia",
                        "description": "Offline encyclopedia.",
                        "version": "2026-08",
                        "size_bytes": 127_418_087_648,
                    },
                }
                _send(self, 200, json.dumps(onboarding).encode(), "application/json")
            elif path == "/api/libraries":
                catalog = {
                    "libraries": [
                        {
                            "id": "wikipedia_en_all_maxi",
                            "name": "English Wikipedia",
                            "description": "Offline encyclopedia.",
                            "version": "2026-08",
                            "size_bytes": 127_418_087_648,
                            "update_frequency": "monthly",
                            "update_pattern": (
                                "Monthly (source-dependent; observed pattern, not guaranteed)"
                            ),
                            "last_catalog_release": "2026-08",
                            "install_status": "cleared",
                            "category": {
                                "id": "knowledge_archival",
                                "name": "Knowledge Archival",
                                "description": "Durable general reference.",
                                "priority": 2,
                            },
                            "update_available": True,
                            "license": {"name": "CC BY-SA 4.0", "spdx": "CC-BY-SA-4.0"},
                            "installed": [
                                {
                                    "collection_id": "wikipedia_en_all_maxi",
                                    "version": "2026-01",
                                    "size_bytes": 120_000_000_000,
                                    "active": True,
                                }
                            ],
                            "active_version": "2026-01",
                        },
                        {
                            "id": "practical_cooking",
                            "identity": "based.cooking_en_all",
                            "priority": 2,
                            "name": "Practical Cooking",
                            "description": "Compact offline recipes.",
                            "version": "2026-11",
                            "size_bytes": 22_000_000,
                            "update_frequency": "irregular",
                            "update_pattern": (
                                "Observed roughly quarterly/irregular; not a promised schedule"
                            ),
                            "last_catalog_release": "2026-11-09",
                            "install_status": "review_pending",
                            "review_note": "Install review pending — evidence is not yet cleared.",
                            "category": {
                                "id": "emergency_preparedness",
                                "name": "Emergency Preparedness",
                                "description": "Compact practical references.",
                                "priority": 1,
                            },
                            "installed": [],
                            "active_version": None,
                            "update_available": False,
                        },
                    ]
                }
                _send(self, 200, json.dumps(catalog).encode(), "application/json")
            elif path == "/api/status":
                status = {
                    "operation": {
                        "state": "idle",
                        "action": None,
                        "collection_id": None,
                        "detail": None,
                    },
                    "transfer": {},
                    "capacity": {"free_bytes": 500_000_000_000},
                    "offline_mode": False,
                    "content_checked_at": "2026-12-12T04:00:00+00:00",
                    "software_update": {
                        "automatic": True,
                        "offline": False,
                        "state": "current",
                        "message": "Up to date.",
                        "current_version": "v0.1.1",
                        "current_sha": "a" * 40,
                        "current_release_date": "2026-12-10",
                        "available_version": None,
                        "checked_at": None,
                        "last_result": "current",
                        "error": None,
                        "rollback": None,
                        "rollback_available": False,
                    },
                }
                _send(self, 200, json.dumps(status).encode(), "application/json")
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self) -> None:
            if urlsplit(self.path).path != "/api/auth/setup":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            Handler.payloads.append(json.loads(self.rfile.read(length)))
            Handler.attempts += 1
            if Handler.attempts == 1:
                _send(self, 401, b'{"error":"rejected"}', "application/json")
            else:
                _send(
                    self,
                    200,
                    b'{"bearer":"ephemeral-browser-session","csrf":"independent-csrf"}',
                    "application/json",
                )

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
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                "--no-first-run",
                f"--user-data-dir={profile}",
                "--virtual-time-budget=2000",
                "--dump-dom",
                f"http://127.0.0.1:{server.server_port}/",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    assert 'data-failure-cleared="true"' in completed.stdout
    assert 'data-signed-fields-hidden="true"' in completed.stdout
    assert 'data-success-cleared="true"' in completed.stdout
    assert 'data-onboarding-unlocked="true"' in completed.stdout
    assert 'data-installed-version-accurate="true"' in completed.stdout
    assert 'data-library-controls-exposed="true"' in completed.stdout
    assert 'data-metadata-categories="true"' in completed.stdout
    assert 'data-review-pending-disabled="true"' in completed.stdout
    assert Handler.payloads[-1] == {
        "password": "friendly settings password",
        "confirmation": "friendly settings password",
    }
