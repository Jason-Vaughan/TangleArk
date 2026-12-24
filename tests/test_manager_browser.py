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


@pytest.mark.skipif(
    _chrome() is None, reason="Chrome/Chromium unavailable for Settings header proof"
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
def test_settings_keeps_the_responsive_application_header_and_active_state(
    viewport_width: int,
    expect_header_wrapped: bool,
) -> None:
    probe = """<script>
      localStorage.setItem(
        'tangleark-library-label',
        'Sustainable Living & Appropriate Technology'
      );
      window.addEventListener('DOMContentLoaded', () => {
        const waitFor = (condition, action) => condition()
          ? action()
          : setTimeout(() => waitFor(condition, action), 10);
        waitFor(
          () => !document.querySelector('#settings-brand-version').hidden,
          () => {
            const header = document.querySelector('.app-header');
            const brand = document.querySelector('.brand');
            const selected = document.querySelector('#settings-brand-library');
            const nav = document.querySelector('.app-nav');
            const controls = [header.querySelector('.libraries-link'), ...nav.children];
            const rects = controls.map((control) => control.getBoundingClientRect());
            const brandRect = brand.getBoundingClientRect();
            const overlaps = rects.some((left, index) => rects.slice(index + 1).some((right) =>
              left.left < right.right && left.right > right.left
              && left.top < right.bottom && left.bottom > right.top
            ));
            const brandOverlap = rects.some((control) =>
              brandRect.left < control.right && brandRect.right > control.left
              && brandRect.top < control.bottom && brandRect.bottom > control.top
            );
            const bar = header.getBoundingClientRect();
            document.body.dataset.headerCentered = String(
              bar.width <= 1080
              && Math.abs(bar.left + bar.right - document.documentElement.clientWidth) <= 1
            );
            document.body.dataset.headerFits = String(
              header.scrollWidth <= header.clientWidth
              && rects.every((rect) => rect.left >= 0 && rect.right <= innerWidth)
            );
            document.body.dataset.headerWrapped = String(
              nav.getBoundingClientRect().top >= brand.getBoundingClientRect().bottom - 1
            );
            document.body.dataset.controlsOverlap = String(overlaps);
            document.body.dataset.brandOverlap = String(brandOverlap);
            document.body.dataset.pillsWhole = String(controls.every((control) =>
              getComputedStyle(control).whiteSpace === 'nowrap'
              && control.scrollHeight <= control.clientHeight
            ));
            const active = document.querySelector('[aria-current="page"]');
            document.body.dataset.activeSection = active.textContent.trim();
            document.body.dataset.activeLit = String(
              getComputedStyle(active).backgroundColor
                !== getComputedStyle(document.querySelector('.nav-pill')).backgroundColor
            );
            document.body.dataset.activeLibraryRoute = selected.getAttribute('href');
            document.body.dataset.libraryRoute = header.querySelector(
              '.libraries-link'
            ).getAttribute('href');
            document.body.dataset.libraryAdjacent = String(
              rects[0].left - selected.getBoundingClientRect().right === 8
            );
            document.body.dataset.brandRoute = brand.getAttribute('href');
            document.body.dataset.selectedLabel = selected.textContent;
            document.body.dataset.brandComplete = String(
              selected.textContent === 'Sustainable Living & Appropriate Technology'
              && selected.scrollWidth <= selected.clientWidth
              && selected.getBoundingClientRect().right <= innerWidth
            );
            document.body.dataset.helpRoute = document.querySelector(
              '.app-nav a[href$="#help-content"]'
            ).getAttribute('href');
            const theme = document.querySelector('#theme-toggle');
            const before = theme.textContent;
            theme.click();
            document.body.dataset.themeChanged = String(theme.textContent !== before);
            document.body.dataset.themeWhole = String(
              getComputedStyle(theme).whiteSpace === 'nowrap'
            );
          },
        );
      });
    </script>"""
    html = (
        manager_module._MANAGER_HTML.replace(manager_module._MANAGER_BASE_MARKER, "")
        .replace(manager_module._PREVIEW_MARKER, "")
        .replace(manager_module._LIBRARY_URL_MARKER, "/home")
        .replace("</body>", f"{probe}</body>")
        .encode()
    )

    class Handler(BaseHTTPRequestHandler):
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
    assert 'data-header-fits="true"' in completed.stdout
    assert f'data-header-wrapped="{str(expect_header_wrapped).lower()}"' in completed.stdout
    assert 'data-controls-overlap="false"' in completed.stdout
    assert 'data-brand-overlap="false"' in completed.stdout
    assert 'data-pills-whole="true"' in completed.stdout
    assert 'data-active-section="⚙ Settings"' in completed.stdout
    assert 'data-active-lit="true"' in completed.stdout
    assert 'data-active-library-route="/home"' in completed.stdout
    assert 'data-library-route="/home#libraries"' in completed.stdout
    assert 'data-library-adjacent="true"' in completed.stdout
    assert 'data-brand-route="/home"' in completed.stdout
    assert (
        'data-selected-label="Sustainable Living &amp; Appropriate Technology"' in completed.stdout
    )
    assert 'data-brand-complete="true"' in completed.stdout
    assert 'data-help-route="/home#help-content"' in completed.stdout
    assert 'data-theme-changed="true"' in completed.stdout
    assert 'data-theme-whole="true"' in completed.stdout


@pytest.mark.skipif(
    _chrome() is None, reason="Chrome/Chromium unavailable for Settings navigation proof"
)
@pytest.mark.parametrize("selector", [".brand", "#settings-brand-library"])
def test_settings_brand_navigates_back_to_the_application_home(selector: str) -> None:
    """Both the product name and the selected library return to the reader."""
    probe = f"""<script>
      localStorage.setItem('tangleark-library-label', 'Wikipedia');
      window.addEventListener('DOMContentLoaded', () => {{
        const link = document.querySelector('{selector}');
        if (!link.getClientRects().length) return;
        sessionStorage.setItem('settings-home-proof', 'settings-brand-home');
        link.click();
      }});
    </script>"""
    html = (
        manager_module._MANAGER_HTML.replace(manager_module._MANAGER_BASE_MARKER, "")
        .replace(manager_module._PREVIEW_MARKER, "")
        .replace(manager_module._LIBRARY_URL_MARKER, "/home")
        .replace("</body>", f"{probe}</body>")
        .encode()
    )

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/":
                body, content_type = html, "text/html; charset=utf-8"
            elif path == "/manager.js":
                body, content_type = manager_module._MANAGER_JS.encode(), "text/javascript"
            elif path == "/manager.css":
                body, content_type = manager_module._MANAGER_CSS.encode(), "text/css"
            elif path == "/home":
                body = b"""<!doctype html><body><script>
                  document.body.dataset.navigationProof = sessionStorage.getItem(
                    'settings-home-proof'
                  );
                </script></body>"""
                content_type = "text/html; charset=utf-8"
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

    assert 'data-navigation-proof="settings-brand-home"' in completed.stdout
