"""Isolated reader proof. Run on a loopback-only POSIX runner with local Chromium.

The control serves the unmodified local index. Reader baselines use the exact fixture.
Only the explicitly synthetic scenarios install hooks. No DevTools TCP listener.

Point READER_CHROMIUM at a local Chromium executable (prefer chrome-headless-shell).
Opt in with READER_LOOPBACK_ONLY=1 to attest an externally isolated runner. For an explicitly
authorized functional run without that assurance, READER_SUPPLEMENTAL=1 still enforces
the rejecting proxy and strict ledgers. Neither proxy nor flags prove OS isolation.
READER_TEST_PORT and READER_DENY_PORT may specify reserved local ports, otherwise
the OS assigns temporary ports. Character parity is pinned to Python Unicode 15.0.0.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import itertools
import json
import os
import queue
import re
import select
import shutil
import signal
import sys
import tempfile
import threading
import time
import unicodedata
from collections import Counter, deque
from dataclasses import dataclass, field
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
READER = ROOT / "tests/fixtures/reader_startup.html"
LOCAL = ROOT / "deploy/ui/index.html"
INERT = b'<!doctype html><link rel="icon" href="data:,"><p id="away">Away</p>'
CATALOG = "/reader/v1/catalog"
ATOM = "/catalog/v2/entries?count=-1"
MANAGER = "/status/manager.json"
UPDATE = "/status/update.json"
PROJECTION = "/status/libraries.json"
STATUS = "/settings/api/status"
INVENTORY = "/settings/api/libraries"
PLANS = "/settings/api/coming-soon"
PROTECTED = [PROJECTION, STATUS, INVENTORY]
STARTUP = [ATOM, MANAGER, UPDATE, *PROTECTED]
TIMEOUT = 12
MAX_FRAME = 8 << 20


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _csp(html):
    def sources(tag):
        sections = re.findall(rb"<" + tag + rb">(.*?)</" + tag + rb">", html, re.S)
        return (
            " ".join(
                "'sha256-" + base64.b64encode(hashlib.sha256(s).digest()).decode() + "'"
                for s in sections
            )
            or "'none'"
        )

    return (
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; frame-src 'none'; "
        "form-action 'none'; worker-src 'none'; object-src 'none'; connect-src 'self'; "
        f"img-src data:; script-src {sources(b'script')}; style-src {sources(b'style')}"
    )


def _json(value):
    return json.dumps(value, separators=(",", ":")).encode()


def _rows(*labels):
    return _json([{"id": str(i), "label": label} for i, label in enumerate(labels)])


@dataclass
class _Reply:
    body: bytes
    status: int = 200
    mime: str = "application/json"
    hold: str = ""
    truncate: bool = False
    omit_length: bool = False
    reached: threading.Event = field(default_factory=threading.Event)
    release: threading.Event = field(default_factory=threading.Event)

    def barrier(self, stage):
        if self.hold == stage:
            self.reached.set()
            if not self.release.wait(TIMEOUT * 2):
                raise AssertionError(f"unreleased {stage} hold")


def _owner_responses(state="ready", running=False):
    """An empty, stable inventory with a separately unavailable manager projection."""
    actions = dict.fromkeys(("install", "update", "remove", "activate", "cancel"), True)
    operation = {
        "state": "running" if running else "idle",
        "operation_id": "A" * 43 if running else None,
        "action": "install" if running else None,
        "phase": "validating" if running else None,
        "cancellable": False,
        "request_id": None,
        "version": None,
        "collection_id": None,
        "expected_bytes": None,
        "received_bytes": 0,
        "detail": None,
        "error_code": None,
        "retryable": False,
    }
    return {
        ATOM: _Reply(b'<feed xmlns="http://www.w3.org/2005/Atom"/>', 200, "application/atom+xml"),
        MANAGER: _Reply(b"{}"),
        UPDATE: _Reply(_json({"schema": 1, "state": state, "progress_percent": None})),
        PROJECTION: _Reply(
            _json(
                {
                    "schema": 1,
                    "settings": {"available": False},
                    "capabilities": {"catalog": True, **actions},
                    "libraries": [],
                }
            )
        ),
        STATUS: _Reply(
            _json(
                {
                    "capabilities": {"contract_version": 1, "library_actions": actions},
                    "operation": operation,
                    "capacity": {"free_bytes": 10, "total_bytes": 20},
                }
            )
        ),
        INVENTORY: _Reply(b'{"libraries":[]}'),
        PLANS: _Reply(b'{"items":[]}'),
    }


class _Server(ThreadingHTTPServer):
    daemon_threads = False
    request_queue_size = 32

    def __init__(self, html, local):
        self.lock = threading.Lock()
        self.connections = itertools.count(1)
        self.ledger = []
        self.errors = []
        self.holds = []
        self.catalog = deque()
        self.action = "blank"
        self.close_plain = False
        self.routes = _owner_responses() if local else {"/away": _Reply(INERT, 200, "text/html")}
        self.routes["/"] = _Reply(html, 200, "text/html; charset=utf-8")
        self.routes["/favicon.ico"] = _Reply(b"", 204, "image/x-icon")
        port = int(os.getenv("READER_TEST_PORT", "0"))
        super().__init__(("127.0.0.1", port), _Handler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.origin = f"http://{self.authority}"

    def enqueue(self, *replies):
        with self.lock:
            self.catalog.extend(replies)
            self.holds.extend(reply for reply in replies if reply.hold)

    def handle_error(self, request, client_address):
        with self.lock:
            self.errors.append((client_address, repr(sys.exception())))

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(TIMEOUT)
        return sock, addr


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Commit short control responses in one flush. Prefix holds flush explicitly.
    wbufsize = 16384

    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        with self.server.lock:
            self.connection_id = next(self.server.connections)
        self.row = None

    def _disconnect(self, error):
        self.close_connection = True
        with self.server.lock:
            row = self.row
            detail = {
                "connection": self.connection_id,
                "stage": self.stage,
                "error": repr(error),
                "time": time.monotonic(),
            }
            if row is not None:
                row["disconnect"] = detail["time"]
                detail.update(
                    (key, row.get(key)) for key in ("ordinal", "action", "target", "cancel_id")
                )
            # Only a held response released after its own CDP cancellation may reset.
            # No generic exception for a negative test, a previous request or teardown.
            if not detail.get("cancel_id") or self.stage not in ("headers", "body", "close"):
                self.server.errors.append(detail)
            print("Server disconnect", detail)

    def handle_one_request(self):
        self.stage = "keep-alive read" if self.row is not None else "request line"
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError) as error:
            self._disconnect(error)

    def finish(self):
        # A failed buffered write can fail again when the stream closes.
        self.stage = "close"
        try:
            super().finish()
        except (BrokenPipeError, ConnectionResetError) as error:
            self._disconnect(error)
            self.rfile.close()

    def parse_request(self):
        self.stage = "request headers"
        self.row = None
        if not super().parse_request():
            self.server.errors.append("malformed HTTP request")
            return False
        server = self.server
        target = self.requestline.split()[1]
        with server.lock:
            self.row = row = {
                "ordinal": len(server.ledger),
                "connection": self.connection_id,
                "action": server.action,
                "target": target,
                "method": self.command,
                "arrival": time.monotonic(),
                "headers": {k.lower(): v for k, v in self.headers.items()},
            }
            server.ledger.append(row)
            reply = None
            if self.command == "GET" and self.headers.get_all("Host") == [server.authority]:
                if target == CATALOG and server.catalog:
                    reply = server.catalog.popleft()
                else:
                    reply = server.routes.get(target)
            if reply is None:
                server.errors.append(f"unexpected request {row}")
                reply = _Reply(b"{}", 403)
            row["bytes"] = len(reply.body)
            row["hold"] = reply.hold
            row["status"] = reply.status
            row["mime"] = reply.mime
            row["truncate"] = reply.truncate
            row["omit_length"] = reply.omit_length
            row["digest"] = _sha(reply.body)
            row["csp"] = _csp(reply.body) if reply.mime.startswith("text/html") else None
        try:
            self._serve(reply, row)
        except (BrokenPipeError, ConnectionResetError) as error:
            self._disconnect(error)
        finally:
            with server.lock:
                row["finish"] = time.monotonic()
        # Handle even unexpected methods here, before dispatch to do_<method>.
        return False

    def _serve(self, reply, row):
        # Retire only the real drawer's startup sockets. The open still uses normal HTTP/1.1.
        close = bool(reply.hold or reply.omit_length or reply.truncate) or (
            self.server.close_plain and row["action"] == "plain"
        )
        if close:
            self.close_connection = True
        reply.barrier("headers")
        self.stage = "headers"
        self.send_response(reply.status)
        if close:
            self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", reply.mime)
        if reply.mime.startswith("text/html"):
            self.send_header("Content-Security-Policy", _csp(reply.body))
        if reply.status == 302:
            self.send_header("Location", "/unexpected-redirect")
        if not reply.omit_length and reply.status != 204:
            self.send_header("Content-Length", str(len(reply.body)))
        self.end_headers()
        cut = len(reply.body) // 2 if reply.hold == "body" or reply.truncate else 0
        if cut:
            self.stage = "prefix"
            self.wfile.write(reply.body[:cut])
            self.wfile.flush()
            with self.server.lock:
                row["prefix"] = time.monotonic()
            reply.barrier("body")
        if not reply.truncate:
            self.stage = "body"
            self.wfile.write(reply.body[cut:])
            self.wfile.flush()
            with self.server.lock:
                row["flush"] = time.monotonic()


class _Deny(BaseHTTPRequestHandler):
    """Reject every proxy request locally, including CONNECT. Never resolve or relay."""

    def log_message(self, *args):
        pass

    def parse_request(self):
        if not super().parse_request():
            self.server.attempts.put(self.raw_requestline)
            return False
        self.server.attempts.put(self.raw_requestline)
        self.send_error(403)
        return False


class _Proxy(ThreadingHTTPServer):
    daemon_threads = False

    def __init__(self):
        self.attempts = queue.Queue()
        super().__init__(("127.0.0.1", int(os.getenv("READER_DENY_PORT", "0"))), _Deny)

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(TIMEOUT)
        return sock, addr

    def preflight(self):
        for method, target in (("GET", "http://127.0.0.1:1/"), ("CONNECT", "127.0.0.1:1")):
            with contextlib.closing(HTTPConnection(*self.server_address, timeout=TIMEOUT)) as c:
                c.request(method, target)
                assert c.getresponse().status == 403
                line = self.attempts.get(timeout=TIMEOUT)
                assert line.split()[:2] == [method.encode(), target.encode()]


def _browser_executable():
    """Require explicit opt-in before reading documents or allocating any runner resources."""
    if os.getenv("READER_LOOPBACK_ONLY") != "1":
        if os.getenv("READER_SUPPLEMENTAL") != "1":
            pytest.skip("requires explicit loopback isolation or supplemental functional opt-in")
        print("Supplemental functional run. OS network isolation unverified.")
    if sys.platform not in {"darwin", "linux"}:
        pytest.skip("requires POSIX Chromium pipes on macOS or Linux")
    candidates = (
        os.getenv("READER_CHROMIUM"),
        shutil.which("chrome-headless-shell"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        shutil.which("google-chrome"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    )
    browser = next((p for p in candidates if p and Path(p).is_file()), None)
    if not browser:
        pytest.skip("local Chromium unavailable, no reader browser evidence")
    return browser


def _browser_command(browser, profile, server, proxy):
    return [
        browser,
        "--headless",
        "--remote-debugging-pipe",
        f"--user-data-dir={profile}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-extensions",
        "--disable-sync",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-breakpad",
        "--disable-domain-reliability",
        "--password-store=basic",
        "--use-mock-keychain",
        "--disable-quic",
        "--disable-features=MediaRouter,OptimizationHints,AutofillServerCommunication,"
        "NetworkTimeServiceQuerying",
        "--disable-background-timer-throttling",
        "--disable-search-engine-choice-screen",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        f"--proxy-server=http://127.0.0.1:{proxy.server_port}",
        f"--proxy-bypass-list=<-loopback>;http://{server.authority}",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        "about:blank",
    ]


def _spawn(command, diagnostics):
    """Reserve non-overlapping descriptors even in a runner with fd 3 or 4 open."""
    import fcntl

    with contextlib.ExitStack() as stack:
        incoming, writer = os.pipe()
        reader, outgoing = os.pipe()
        try:
            copies = []
            for fd in (incoming, outgoing, diagnostics):
                copy = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 5)
                stack.callback(os.close, copy)
                copies.append(copy)
            actions = [
                (os.POSIX_SPAWN_DUP2, fd, dst) for fd, dst in zip(copies, (3, 4, 2), strict=True)
            ]
            actions.extend(
                (os.POSIX_SPAWN_CLOSE, fd)
                for fd in (*copies, incoming, outgoing, reader, writer)
                if fd > 4
            )
            env = {
                k: os.environ[k]
                for k in ("HOME", "LANG", "PATH", "TMPDIR", "XDG_RUNTIME_DIR")
                if k in os.environ
            }
            pid = os.posix_spawn(command[0], command, env, file_actions=actions, setpgroup=0)
        except BaseException:
            os.close(reader)
            os.close(writer)
            raise
        finally:
            os.close(incoming)
            os.close(outgoing)
    os.set_blocking(writer, False)
    return pid, reader, writer


class _Pipe:
    """Continuously drain CDP, preserving order between events and command replies."""

    def __init__(self, command, diagnostics):
        self.pid, self.reader, self.writer = _spawn(command, diagnostics)
        self.messages = queue.Queue()
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()
        self.serial = 0
        self.events = []
        self.arrivals = []
        self.session = None
        self.action = "blank"

    def _read(self):
        buf = bytearray()
        try:
            while block := os.read(self.reader, 65536):
                buf.extend(block)
                while (end := buf.find(0)) >= 0:
                    assert end <= MAX_FRAME
                    msg = json.loads(buf[:end])
                    msg["arrival"] = time.monotonic()
                    self.messages.put(msg)
                    del buf[: end + 1]
                assert len(buf) <= MAX_FRAME
            assert not buf, "truncated CDP frame"
        except BaseException as exc:
            self.messages.put(exc)
        finally:
            self.messages.put(None)

    def _next(self, deadline):
        try:
            msg = self.messages.get(timeout=max(0, deadline - time.monotonic()))
        except queue.Empty:
            raise AssertionError(f"CDP timeout on {self.action}") from None
        if isinstance(msg, BaseException):
            raise msg
        if msg is not None and "method" in msg:
            assert msg.get("sessionId") in (None, self.session)
            self.arrivals.append(msg["arrival"])
            self.events.append((self.action, msg["method"], msg.get("params", {})))
        return msg

    def call(self, method, *, root=False, **params):
        self.serial += 1
        msg = {"id": self.serial, "method": method, "params": params}
        if not root:
            msg["sessionId"] = self.session
        data = memoryview(_json(msg) + b"\0")
        assert len(data) <= MAX_FRAME
        deadline = time.monotonic() + TIMEOUT
        while data:
            assert select.select([], [self.writer], [], max(0, deadline - time.monotonic()))[1]
            data = data[os.write(self.writer, data) :]
        while True:
            answer = self._next(deadline)
            assert answer is not None, f"browser exited during {method}"
            if "id" in answer:
                assert answer["id"] == self.serial and "error" not in answer, (method, answer)
                return answer["result"]

    def shutdown(self):
        try:
            self.call("Browser.close", root=True)
        finally:
            os.close(self.writer)
            deadline = time.monotonic() + TIMEOUT
            try:
                while self._next(deadline) is not None:
                    pass
            finally:
                self.thread.join(TIMEOUT)
                os.close(self.reader)
                while time.monotonic() < deadline:
                    pid, status = os.waitpid(self.pid, os.WNOHANG)
                    if pid:
                        assert os.waitstatus_to_exitcode(status) == 0
                        break
                    threading.Event().wait(0.01)
                else:
                    if not os.waitpid(self.pid, os.WNOHANG)[0]:
                        os.kill(self.pid, signal.SIGKILL)
                        os.waitpid(self.pid, 0)
                    raise AssertionError("owned browser failed to exit")
                assert not self.thread.is_alive()
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(self.pid, 0)
                    raise AssertionError("unaccounted browser child")


# Synthetic only. The full reader is still loaded and fetched through the server.
# Interpose a deferred completion *after* real native fetch or body progress.
_RECORDER = r"""
(() => {
  const send = (event, data = {}) => window.observe(JSON.stringify({event, ...data}));
  const nativeFetch = window.fetch.bind(window);
  let number = 0;
  let unblock;
  let timeout;
  const mode = MODE;
  const pause = stage => new Promise((resolve, reject) => {
    unblock = fail => fail ? reject(Error("delayed failure")) : resolve();
    send("paused", {stage});
  });
  const schedule = window.setTimeout.bind(window);
  window.setTimeout = (fn, delay, ...args) => {
    if (delay === 5000 && !timeout) timeout = fn;
    return schedule(fn, delay, ...args);
  };
  window.probe = {
    attach(retire, allowed) { this.retire = retire; this.allowed = allowed; },
    release(fail) { unblock(fail); },
    expireOld() { timeout(); },
    check: () => pause("validated"),
    settled: id => queueMicrotask(() => send("settled", {id})),
    mark: (event, id) => send(event, {id})
  };
  window.addEventListener("securitypolicyviolation", e => send("blocked", {uri:e.blockedURI}));
  window.fetch = (input, options) => {
    try {
      const request = new Request(input, options);
      const id = ++number;
      const {method, credentials, cache, mode: scope, redirect, referrerPolicy, url} = request;
      send("fetch", {id, method, credentials, cache, scope, redirect, referrerPolicy, url,
        body: request.body !== null, headers: [...request.headers],
        signal: options.signal instanceof AbortSignal, aborted: request.signal.aborted});
      options.signal.addEventListener("abort", () => send("aborted", {id}), {once:true});
      if (id !== 1 || !["headers", "body"].includes(mode)) return nativeFetch(input, options);
      const transport = {...options, signal: new AbortController().signal};
      return nativeFetch(input, transport).then(async response => {
        if (mode === "headers") {
          probe.drain = () => response.arrayBuffer();
          await pause("headers");
        }
        else {
          const get = response.body.getReader.bind(response.body);
          response.body.getReader = () => {
            const reader = get();
            const read = reader.read.bind(reader);
            probe.drain = async () => {
              const remaining = get();
              try { while (!(await remaining.read()).done) {} }
              finally { remaining.releaseLock(); }
            };
            reader.read = async () => {
              const part = await read();
              await pause("body");
              return part;
            };
            return reader;
          };
        }
        return response;
      });
    } catch (error) {
      send("exception", {reason: String(error)});
      throw error;
    }
  };
  send("installed");
})();
"""


def _instrument(mode, source):
    """Produce an independently hashed synthetic variant, never a test route."""
    html = source.decode()
    changes = {
        'refresh.addEventListener("click", load);': (
            'probe.attach(retire, allowedCharacter);\n  refresh.addEventListener("click", load);'
        ),
        "pending = request;": "pending = request; request.id = ++probe.sequence;",
        "const activation =": "probe.sequence = 0; const activation =",
        "\n    } finally {": "\n    } finally {\n      probe.settled(request.id);",
        "if (done) break;": 'if (done) { probe.mark("eof", request.id); break; }',
        "const old = pending;": 'const old = pending; probe.mark("retire", old?.id);',
        "request.timer = setTimeout(() => {": (
            'request.timer = setTimeout(() => { probe.mark("deadline", request.id);'
        ),
    }
    if mode == "validated":
        marker = "const items = validate(JSON.parse(text));"
        changes[marker] = marker + " if (request.id === 1) await probe.check();"
    for before, after in changes.items():
        assert html.count(before) == 1
        html = html.replace(before, after)
    return html.encode(), _RECORDER.replace("MODE", json.dumps(mode))


# Read-only DOM snapshot. It includes disabled and hidden controls, not just visible text.
_VIEW = """
(() => {
  const button = document.getElementById("refresh");
  if (!button || !document.documentElement.dataset.count) return null;
  const controls = document.querySelectorAll(
    'button,input,select,textarea,a,area,form,iframe,object,embed,summary,[tabindex],'
    + '[contenteditable],[role=button],[role=link],[onclick]'
  );
  const list = document.getElementById("libraries");
  return {
    count: Number(document.documentElement.dataset.count),
    persisted: document.documentElement.dataset.persisted,
    status: document.getElementById("status").textContent,
    disabled: button.disabled,
    labels: [...list.children].map(x => x.textContent),
    safe: controls.length === 1 && controls[0] === button && button.type === "button"
      && button.textContent === "Refresh" && !button.hidden
      && [...list.children].every(x => x.tagName === "LI" && !x.children.length)
      && [...document.querySelectorAll("body *")].every(x =>
        ["MAIN","H1","P","UL","LI","BUTTON","SCRIPT"].includes(x.tagName))
  };
})()
"""


def _check_catalog_terminal(row, rid, statuses, received, failure, cancel_stage):
    """Check the single CDP terminal against what this catalog request actually served."""
    assert 0 <= received <= row["bytes"], (received, row)
    if failure is not None:
        assert failure["requestId"] == rid and not failure.get("blockedReason"), failure
        assert not failure.get("corsErrorStatus"), failure
    if cancel_stage:
        assert row["hold"] == cancel_stage and row.get("cancel_id") == rid, row
        assert statuses == ([] if cancel_stage == "headers" else [row["status"]]), statuses
        assert received == (0 if cancel_stage == "headers" else row["bytes"] // 2)
        assert failure and failure.get("canceled") is True, failure
        assert failure["errorText"] == "net::ERR_ABORTED", failure
        return

    assert "cancel_id" not in row, row
    if row["truncate"]:
        assert "prefix" in row and "flush" not in row
        assert statuses == [row["status"]] and received == row["bytes"] // 2
        assert failure and not failure.get("canceled"), failure
        assert failure["errorText"] == "net::ERR_CONTENT_LENGTH_MISMATCH", failure
        return

    assert "flush" in row, row
    if row["status"] == 302:
        # redirect:error fails before exposing the redirect response to fetch.
        assert not statuses and received == 0
        assert failure and not failure.get("canceled"), failure
        assert failure["errorText"] == "net::ERR_FAILED", failure
        return

    assert statuses == [row["status"]], (statuses, row)
    if failure is None:
        assert received == row["bytes"], (received, row)
        return

    # The reader can retire on a rejected header, or on reading byte 8193.
    # Decoding and JSON/schema validation require a complete, successful transport.
    rejected_headers = (
        row["status"] in (201, 403)
        or row["mime"] == "text/plain"
        or (not row["omit_length"] and row["bytes"] > 8192)
    )
    assert rejected_headers or (row["omit_length"] and received > 8192), failure
    assert failure.get("canceled") is True and failure["errorText"] == "net::ERR_ABORTED", failure


def _previous_ordinals(rows, row):
    return [
        r["ordinal"]
        for r in rows
        if r["connection"] == row["connection"] and r["ordinal"] < row["ordinal"]
    ]


def _check_drawer_open(events, rows, origin):
    """Require both CDP and the server ledger to show a fresh projection connection."""
    url = origin + PROJECTION
    [rid] = [
        p["requestId"]
        for a, m, p in events
        if a == "open" and m == "Network.requestWillBeSent" and p["request"]["url"] == url
    ]
    [row] = [r for r in rows if r["action"] == "open" and r["target"] == PROJECTION]
    previous = _previous_ordinals(rows, row)
    assert not previous, (rid, row, previous)
    same = [(method, p) for _, method, p in events if p.get("requestId") == rid]
    [response] = [p["response"] for method, p in same if method == "Network.responseReceived"]
    assert response["url"] == url and response["status"] == row["status"] == 200
    assert response["connectionId"] > 0 and response["connectionReused"] is False, response
    headers = {k.lower(): v for k, v in response["headers"].items()}
    assert "connection" not in headers and headers["content-length"] == "163", headers
    received = sum(p["dataLength"] for method, p in same if method == "Network.dataReceived")
    assert received == row["bytes"] == 163, (rid, received, row)
    ends = [m for m, _ in same if m in ("Network.loadingFinished", "Network.loadingFailed")]
    assert ends == ["Network.loadingFinished"], (rid, ends)


class _Page:
    def __init__(self, pipe, server, mode, script):
        self.pipe = pipe
        self.server = server
        self.mode = mode
        self.origin = server.origin
        self.is_local = mode == "local"
        self.instrumented = bool(script)
        self.expected = {}
        self.paused = False
        self.cancellations = {}
        self.activations = {}
        self.call = pipe.call
        version = self.call("Browser.getVersion", root=True)
        self.call("Target.setDiscoverTargets", root=True, discover=True)
        targets = self.call("Target.getTargets", root=True)["targetInfos"]
        [page] = [t for t in targets if t["type"] == "page"]
        assert page["url"] == "about:blank"
        self.target = page["targetId"]
        pipe.session = self.call(
            "Target.attachToTarget", root=True, targetId=self.target, flatten=True
        )["sessionId"]
        for domain in ("Page", "Runtime", "DOM", "Log", "Network"):
            self.call(f"{domain}.enable")
        self.frame = self.call("Page.getFrameTree")["frameTree"]["frame"]["id"]
        if script:
            self.call("Runtime.addBinding", name="observe")
            self.call("Page.addScriptToEvaluateOnNewDocument", source=script)
        print(
            mode,
            version["product"],
            version["protocolVersion"],
            self.target,
            "html",
            _sha(server.routes["/"].body),
            "instrument",
            _sha(script.encode()) if script else "-",
        )

    def events(self, method, action=None):
        return [
            p for a, m, p in self.pipe.events if method == m and (action is None or a == action)
        ]

    def reports(self, name):
        return [
            data
            for msg in self.events("Runtime.bindingCalled")
            if (data := json.loads(msg["payload"]))["event"] == name
        ]

    def evaluate(self, expression):
        result = self.call("Runtime.evaluate", expression=expression, returnByValue=True)
        assert "exceptionDetails" not in result, result
        return result["result"].get("value")

    def owner_snapshot(self):
        """Read the unmodified control before closing the browser, even on audit failure."""
        dom = self.evaluate("""({
            status: document.querySelector('#library-catalog-status')?.textContent,
            disabled: document.querySelector('#library-check-updates')?.disabled,
            searchHidden: document.querySelector('#library-catalog-search')?.hidden,
            open: document.querySelector('#library-menu')?.open
        })""")
        requests = {
            r["id"]: (r["url"].removeprefix(self.origin), r["result"])
            for r in self.trace()
            if r["action"] == self.pipe.action
        }
        print("Owner DOM", self.pipe.action, dom, requests)

    def wait(self, condition, label):
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            self.call("Page.getFrameTree")
            assert self.server.proxy.attempts.empty(), list(self.server.proxy.attempts.queue)
            assert not self.server.errors, self.server.errors
            assert not self.events("Runtime.exceptionThrown"), self.events(
                "Runtime.exceptionThrown"
            )
            if condition():
                return
        raise AssertionError(f"{self.pipe.action}: missing {label}")

    def begin(self, action, *targets, cancel=None):
        assert action not in self.expected
        self.expected[action] = list(targets)
        self.pipe.action = action
        with self.server.lock:
            self.server.action = action
        if cancel is not None:
            assert cancel.hold in ("headers", "body") and targets.count(CATALOG) == 1
            self.cancellations[action] = cancel

    def catalog_request_id(self):
        [request] = [
            p
            for p in self.events("Network.requestWillBeSent", self.pipe.action)
            if p["type"] == "Fetch" and p["request"]["url"] == self.origin + CATALOG
        ]
        return request["requestId"]

    def wait_for_prefix(self, held):
        """Observe the exact flushed prefix in Chromium before truncation or cancellation."""
        assert held.hold == "body" and held.reached.is_set() and not held.release.is_set()
        rid = self.catalog_request_id()
        size = len(held.body) // 2
        self.wait(
            lambda: (
                sum(
                    p["dataLength"]
                    for p in self.events("Network.dataReceived")
                    if p["requestId"] == rid
                )
                == size
            ),
            f"browser prefix {rid} ({size} bytes)",
        )
        print("Confirmed prefix", self.pipe.action, rid, size)

    def release_after_cancel(self, held):
        action = self.pipe.action
        assert self.cancellations[action] is held
        assert held.reached.is_set() and not held.release.is_set()
        rid = self.catalog_request_id()
        self.wait(
            lambda: any(
                p["requestId"] == rid and p.get("canceled") is True and not p.get("blockedReason")
                for p in self.events("Network.loadingFailed")
            ),
            f"native cancellation of {action} {rid}",
        )
        with self.server.lock:
            [row] = [
                r for r in self.server.ledger if r["action"] == action and r["target"] == CATALOG
            ]
            assert row["hold"] == held.hold and "finish" not in row
            row["cancel_id"] = rid
            print("Confirmed cancellation", action, rid, row["connection"], row["ordinal"])
        held.release.set()

    def navigate(self, path="/"):
        result = self.call("Page.navigate", url=self.origin + path)
        assert "errorText" not in result
        if "loaderId" in result:
            self.loaded()

    def loaded(self):
        if self.paused:
            self.advance(50)
        self.wait(lambda: self.events("Page.loadEventFired", self.pipe.action), "load event")

    def pause(self):
        self.call("Emulation.setVirtualTimePolicy", policy="pause")
        self.paused = True

    def advance(self, ms):
        # Keep the detector's network tasks and timer callbacks on separate
        # clock turns. Observe every budget barrier, including the final slice.
        while self.is_local and ms > 250:
            self._budget(250)
            ms -= 250
        self._budget(ms)

    def _budget(self, ms):
        before = len(self.events("Emulation.virtualTimeBudgetExpired"))
        policy = "pauseIfNetworkFetchesPending" if self.is_local else "advance"
        self.call("Emulation.setVirtualTimePolicy", policy=policy, budget=ms)
        self.wait(
            lambda: len(self.events("Emulation.virtualTimeBudgetExpired")) == before + 1,
            f"virtual budget {ms}",
        )

    def click(self, selector, count=1):
        node = self.call("DOM.getDocument", depth=0)["root"]["nodeId"]
        child = self.call("DOM.querySelector", nodeId=node, selector=selector)["nodeId"]
        quad = self.call("DOM.getBoxModel", nodeId=child)["model"]["content"]
        x, y = sum(quad[::2]) / 4, sum(quad[1::2]) / 4
        for i in range(1, count + 1):
            for kind in ("mousePressed", "mouseReleased"):
                self.call(
                    "Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=i
                )

    def state(self, labels=(), *, status=None, count=1, persisted=False):
        status_text = status or ("Shared libraries" if labels else "No shared libraries")
        expected = dict(
            status=status_text,
            labels=list(labels),
            count=count,
            disabled=status is not None,
            persisted=str(persisted).lower(),
            safe=True,
        )
        self.wait(lambda: self.evaluate(_VIEW) == expected, expected)
        self.activations[self.pipe.action] = count
        self.audit()

    def settle_requests(self):
        def complete():
            ends = self.events("Network.loadingFinished") + self.events("Network.loadingFailed")
            ids = {p["requestId"] for p in ends}
            with self.server.lock:
                rows = self.server.ledger.copy()
                finished = all("finish" in r for r in rows)
            return (
                finished
                and len(rows) >= sum(map(len, self.expected.values()))
                and all(p["requestId"] in ids for p in self.events("Network.requestWillBeSent"))
            )

        self.wait(complete, "all server and network completions")
        self.audit(final=True)

    def trace(self):
        """Project the append-only events by original action, including redirect hops."""
        history = []
        active = {}
        for sequence, (action, method, p) in enumerate(self.pipe.events):
            rid = p.get("requestId")
            if method == "Network.requestWillBeSent":
                previous = active.get(rid)
                if previous:
                    previous["result"] = p.get("redirectResponse", {}).get("status")
                entry = {
                    "sequence": sequence,
                    "scenario": self.mode,
                    "target": self.target,
                    "frame": p["frameId"],
                    "navigation": p["loaderId"],
                    "activation": self.activations.get(action),
                    "action": action,
                    "id": rid,
                    "hop": previous["hop"] + 1 if previous else 0,
                    "url": p["request"]["url"],
                    "method": p["request"]["method"],
                    "initiator": p["initiator"]["type"],
                    "type": p["type"],
                    "time": p["timestamp"],
                    "result": "pending",
                }
                history.append(entry)
                active[rid] = entry
            elif method == "Network.responseReceived":
                active[rid]["status"] = p["response"]["status"]
            elif method == "Network.loadingFailed":
                active[rid]["result"] = p["errorText"]
            elif method == "Network.loadingFinished":
                active[rid]["result"] = "finished"
        return history

    def _event_detail(self, index):
        action, method, event = self.pipe.events[index]
        detail = {
            "sequence": index,
            "arrival": self.pipe.arrivals[index],
            "action": action,
            "method": method,
        }
        for key in (
            "requestId",
            "type",
            "timestamp",
            "dataLength",
            "encodedDataLength",
            "errorText",
            "canceled",
            "blockedReason",
        ):
            if key in event:
                detail[key] = event[key]
        if method == "Network.responseReceived":
            response = event["response"]
            for key in ("status", "connectionId", "connectionReused", "encodedDataLength"):
                detail[key] = response.get(key)
        if method == "Runtime.bindingCalled":
            report = json.loads(event["payload"])
            detail.update(report=report["event"], id=report.get("id"))
        return detail

    def _terminal_details(self, rid, rows):
        """Compare host receipt order. A complete byte count alone cannot prove JS EOF."""
        [request] = [r for r in self.trace() if r["id"] == rid]
        path = request["url"].removeprefix(self.origin)
        matching = [r for r in rows if (r["action"], r["target"]) == (request["action"], path)]
        terminal = ("Network.loadingFinished", "Network.loadingFailed")
        [end] = [
            i
            for i, (_, method, event) in enumerate(self.pipe.events)
            if event.get("requestId") == rid and method in terminal
        ]
        arrival = self.pipe.arrivals[end]
        timeline = []
        received = 0
        for i, (action, method, event) in enumerate(self.pipe.events):
            same = event.get("requestId") == rid
            if same and method == "Network.dataReceived":
                received += event["dataLength"]
            milestone = method in (
                "Runtime.bindingCalled",
                "Page.frameStartedNavigating",
                "Page.frameNavigated",
                "Emulation.virtualTimeBudgetExpired",
            )
            sibling = action == request["action"] and method in terminal
            during = request["sequence"] <= i <= end
            if same or sibling or abs(i - end) <= 5 or (milestone and during):
                timeline.append(self._event_detail(i))
        return {
            "id": rid,
            "path": path,
            "action": request["action"],
            "received": received,
            "wire": [
                {
                    "ordinal": r["ordinal"],
                    "connection": r["connection"],
                    "previousOrdinals": _previous_ordinals(rows, r),
                    "bytes": r["bytes"],
                    "flushed_before_terminal": r.get("flush", float("inf")) <= arrival,
                    "finished_before_terminal": r.get("finish", float("inf")) <= arrival,
                }
                for r in matching
            ],
            "timeline": timeline,
        }

    def audit(self, final=False):
        """Compare individual actions and cumulative histories without clearing any observations."""
        with self.server.lock:
            rows = [dict(row) for row in self.server.ledger]
        assert not self.server.errors, self.server.errors
        assert not self.events("Runtime.exceptionThrown")
        assert not self.events("Inspector.detached")
        if self.pipe.thread.is_alive():
            assert not self.events("Target.detachedFromTarget")
        assert not self.events("Target.targetCrashed")
        assert not self.events("Network.requestServedFromCache")
        assert not self.events("Network.webSocketCreated")
        assert not self.events("Network.webTransportCreated")
        assert not self.reports("exception") and not self.reports("blocked")
        for p in self.events("Runtime.consoleAPICalled"):
            assert p["type"] != "error", p
        for p in self.events("Log.entryAdded"):
            entry = p["entry"]
            assert entry["source"] != "security" and (
                entry["level"] != "error" or entry["source"] == "network"
            ), entry
        for p in self.events("Target.targetCreated"):
            target = p["targetInfo"]
            if target["type"] == "browser_ui" and target["url"].startswith("chrome://"):
                continue
            assert target["targetId"] == self.target, target
        frames = {p["frameId"] for p in self.events("Page.frameAttached")}
        assert len(frames) <= int(self.is_local)
        for p in self.events("Page.frameNavigated"):
            frame = p["frame"]
            if frame["id"] != self.frame:
                assert self.is_local and frame["id"] in frames and frame["url"] == "about:blank", (
                    frame
                )
        if self.is_local:
            assert len(frames) == 1
        seen = {}
        catalog_ids = {}
        network = []
        for action, method, p in self.pipe.events:
            if method != "Network.requestWillBeSent":
                continue
            request, rid = p["request"], p["requestId"]
            assert rid not in seen and "redirectResponse" not in p, p
            seen[rid] = action
            assert p["frameId"] == self.frame and request["method"] == "GET"
            assert not request.get("hasPostData")
            url = request["url"]
            assert url.startswith(self.origin + "/"), url
            path = url[len(self.origin) :]
            if path == CATALOG:
                assert action not in catalog_ids
                catalog_ids[action] = rid
            if path == "/favicon.ico":
                assert p["type"] == "Other" and p["initiator"]["type"] == "other", p
            elif path in ("/", "/away") or path.startswith("/?"):
                assert p["type"] == "Document", p
            else:
                assert p["type"] == "Fetch" and p["initiator"]["type"] == "script", p
            network.append((action, path))
        for p in self.events("Network.responseReceived"):
            response = p["response"]
            assert p["requestId"] in seen
            if self.server.close_plain and seen[p["requestId"]] == "plain":
                headers = {k.lower(): v for k, v in response["headers"].items()}
                assert headers["connection"].lower() == "close", headers
            assert not any(
                response.get(k) for k in ("fromDiskCache", "fromServiceWorker", "fromPrefetchCache")
            )
            if p["type"] == "Document":
                path = response["url"][len(self.origin) :]
                [document] = [
                    row
                    for row in rows
                    if row["target"] == path and row["action"] == seen[p["requestId"]]
                ]
                headers = {k.lower(): v for k, v in response["headers"].items()}
                assert headers["content-security-policy"] == document["csp"]
                assert headers["cache-control"] == "no-store"
        for p in self.events("Network.loadingFailed"):
            rid = p["requestId"]
            if p.get("blockedReason") or rid not in catalog_ids.values():
                print("Terminal evidence", self._terminal_details(rid, rows))
            assert not p.get("blockedReason") and rid in catalog_ids.values(), p
        wire = []
        for row in rows:
            assert row["method"] == "GET"
            headers = row["headers"]
            assert headers["host"] == self.server.authority
            if row["target"] == CATALOG:
                assert not {
                    "cookie",
                    "authorization",
                    "referer",
                    "content-length",
                    "transfer-encoding",
                }.intersection(headers)
                assert headers["sec-fetch-mode"] == "same-origin"
            wire.append((row["action"], row["target"]))

        def icons(ledger):
            return [a for a, t in ledger if t == "/favicon.ico"]

        assert icons(network) == icons(wire)
        expected = [(a, t) for a, targets in self.expected.items() for t in targets]
        for ledger in (network, wire):
            actual = [(a, t) for a, t in ledger if t != "/favicon.ico"]
            if self.is_local:
                assert Counter(actual) == Counter(expected)
            else:
                assert actual == expected, (actual, expected)
        if self.instrumented:
            installed = set()
            attempts = []
            for action, method, event in self.pipe.events:
                if method != "Runtime.bindingCalled":
                    continue
                assert event["name"] == "observe"
                data = json.loads(event["payload"])
                context = event["executionContextId"]
                if data["event"] == "installed":
                    assert context not in installed
                    installed.add(context)
                else:
                    assert context in installed
                if data["event"] == "fetch":
                    attempts.append((action, data["url"]))
            assert attempts == [(a, self.origin + t) for a, t in expected if t == CATALOG]
            requests = self.reports("fetch")
            assert len(requests) == sum(t == CATALOG for a, t in expected)
            assert len(self.reports("installed")) == sum(t == "/" for a, t in expected)
            for r in requests:
                assert r == dict(
                    event="fetch",
                    id=r["id"],
                    method="GET",
                    scope="same-origin",
                    credentials="omit",
                    cache="no-store",
                    redirect="error",
                    referrerPolicy="no-referrer",
                    signal=True,
                    aborted=False,
                    url=self.origin + CATALOG,
                    headers=[],
                    body=False,
                )
        if final:
            ends = self.events("Network.loadingFinished") + self.events("Network.loadingFailed")
            assert Counter(p["requestId"] for p in ends) == Counter(seen.keys())
            assert all("finish" in row for row in rows)
            actual_status = Counter(
                (r["action"], r["url"], r.get("status"))
                for r in self.trace()
                if r["result"] == "finished"
            )
            served = Counter((r["action"], self.origin + r["target"], r["status"]) for r in rows)
            assert actual_status <= served
            if self.server.close_plain and "open" in self.expected:
                _check_drawer_open(self.pipe.events, rows, self.origin)
            failures = {p["requestId"]: p for p in self.events("Network.loadingFailed")}
            for row in rows:
                if row["target"] != CATALOG:
                    assert "flush" in row, row
                    continue
                action = row["action"]
                rid = catalog_ids[action]
                statuses = [
                    p["response"]["status"]
                    for p in self.events("Network.responseReceived")
                    if p["requestId"] == rid
                ]
                received = sum(
                    p["dataLength"]
                    for p in self.events("Network.dataReceived")
                    if p["requestId"] == rid
                )
                cancel = self.cancellations.get(action)
                try:
                    _check_catalog_terminal(
                        row,
                        rid,
                        statuses,
                        received,
                        failures.get(rid),
                        cancel.hold if cancel else "",
                    )
                except AssertionError:
                    print("Terminal evidence", self._terminal_details(rid, rows))
                    raise


@contextlib.contextmanager
def _serve(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(TIMEOUT)
            assert not thread.is_alive()


@contextlib.contextmanager
def _scenario(mode="baseline", *, unicode_parity=False):
    browser = _browser_executable()
    if unicode_parity:
        assert unicodedata.unidata_version == "15.0.0", unicodedata.unidata_version
    html, script = (LOCAL if mode == "local" else READER).read_bytes(), ""
    if mode == "local":
        assert hashlib.sha1(b"blob %d\0" % len(html) + html).hexdigest() == (
            "e8ec3aaec96822ab68a5f0efd9b5f3124785c359"
        )
    elif mode != "baseline":
        html, script = _instrument(mode, html)
    with (
        tempfile.TemporaryDirectory() as profile,
        tempfile.TemporaryFile() as diagnostics,
        _serve(_Proxy()) as proxy,
        _serve(_Server(html, mode == "local")) as server,
    ):
        server.proxy = proxy
        proxy.preflight()
        command = _browser_command(browser, profile, server, proxy)
        pipe = _Pipe(command, diagnostics.fileno())
        try:
            try:
                page = _Page(pipe, server, mode, script)
                assert proxy.attempts.empty(), list(proxy.attempts.queue)
                yield page
                page.settle_requests()
                assert not server.catalog
            except Exception as error:
                if mode == "local" and "page" in locals():
                    try:
                        page.owner_snapshot()
                    except Exception as diagnostic:
                        error.add_note(f"Owner DOM unavailable: {diagnostic!r}")
                raise
            finally:
                for reply in server.holds:
                    reply.release.set()
                pipe.shutdown()
                assert proxy.attempts.empty(), list(proxy.attempts.queue)
            assert not server.errors, server.errors
            page.audit(final=True)
        except Exception:
            diagnostics.seek(0)
            print("Browser diagnostics", diagnostics.read()[-1200:])
            print("Wire", [(r["action"], r["target"]) for r in server.ledger])
            if "page" in locals():
                print("Browser history", page.trace())
            print("Events", [(a, m, p.get("requestId")) for a, m, p in pipe.events[-20:]])
            raise
    # Both server_close calls have joined their non-daemon handlers. Only now are
    # the proxy queue, request ledger and any disconnect records immutable.
    assert proxy.attempts.empty(), ("late proxy request", list(proxy.attempts.queue))
    page.audit(final=True)


def test_no_browser_setup_without_opt_in(monkeypatch):
    """Even loopback-only Linux must skip before reading the UI or binding sockets."""
    monkeypatch.delenv("READER_SUPPLEMENTAL", raising=False)
    monkeypatch.delenv("READER_LOOPBACK_ONLY", raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "listdir", lambda path: ["lo"])
    monkeypatch.setattr(sys.modules[__name__], "LOCAL", None)
    monkeypatch.setattr(sys.modules[__name__], "_Proxy", lambda: pytest.fail("proxy setup"))
    with pytest.raises(pytest.skip.Exception, match="explicit loopback"), _scenario("local"):
        pytest.fail("browser setup")


@pytest.mark.parametrize("late", ["GET", "CONNECT", "wire"])
def test_reject_observation_at_last_join(monkeypatch, late):
    """Publish a synthetic observation only as the last server context exits."""
    serve = _serve

    @contextlib.contextmanager
    def with_late_observation(server):
        with serve(server):
            yield server
        if isinstance(server, _Proxy):
            if late == "wire":
                ledger = page.server.ledger
                ledger.append({**ledger[-1], "target": "/late-wire"})
            else:
                server.attempts.put(f"{late} 127.0.0.1:1 HTTP/1.1".encode())

    monkeypatch.setattr(sys.modules[__name__], "_serve", with_late_observation)
    reason = "late-wire" if late == "wire" else "late proxy request"
    with pytest.raises(AssertionError, match=reason), _scenario() as page:
        page.begin("seed", "/away")
        page.navigate("/away")


def test_startup_refresh_reload():
    """Use native fetch, a held real response, real double click and the same trace."""
    with _scenario() as page:
        held = _Reply(_rows("B"), hold="headers")
        page.server.enqueue(_Reply(_rows("A", "Second")), held, _Reply(_rows("C")))
        page.pause()
        page.begin("startup", "/", CATALOG)
        page.navigate()
        page.state(["A", "Second"])
        page.settle_requests()
        page.begin("refresh", CATALOG)
        page.click("#refresh", count=2)
        assert held.reached.wait(TIMEOUT)
        page.state(status="Loading")
        held.release.set()
        page.state(["B"])
        page.settle_requests()
        page.begin("reload", "/", CATALOG)
        page.pause()
        page.call("Page.reload")
        page.loaded()
        page.state(["C"])
        page.settle_requests()
        page.begin("idle")
        assert page.evaluate("!document.hidden")
        page.advance(61_000)
        page.state(["C"])


def test_drawer_open_requires_fresh_connection_and_own_terminal():
    """Neither sibling success nor a complete aborted response proves a fresh open."""
    origin = "http://127.0.0.1"
    url = origin + PROJECTION
    row = dict(action="open", target=PROJECTION, ordinal=1, connection=2, status=200, bytes=163)
    startup = dict(action="plain", target=PROJECTION, ordinal=0, connection=1)
    response = dict(
        url=url,
        status=200,
        connectionId=17,
        connectionReused=False,
        headers={"Content-Length": "163"},
    )

    def event(name, rid="open-id", **fields):
        return "open", "Network." + name, dict(requestId=rid, **fields)

    request = event("requestWillBeSent", request={"url": url})
    reply = event("responseReceived", response=response)
    data = event("dataReceived", dataLength=163)
    end = event("loadingFinished")
    abort = event("loadingFailed")
    rows = [startup, row]
    events = [request, reply, data, end]
    _check_drawer_open(events, rows, origin)
    with pytest.raises(AssertionError):
        _check_drawer_open(events, [startup, dict(row, connection=1)], origin)
    for change in ({"connectionReused": True}, {"status": 403}):
        changed = event("responseReceived", response={**response, **change})
        with pytest.raises(AssertionError):
            _check_drawer_open([request, changed, data, end], rows, origin)
    for tail in (
        [data, abort, event("loadingFinished", "sibling")],
        [data, end, abort],
        [event("dataReceived", "sibling", dataLength=163), end],
        [event("dataReceived", dataLength=162), end],
    ):
        with pytest.raises(AssertionError):
            _check_drawer_open([request, reply, *tail], rows, origin)


@pytest.mark.parametrize(
    "case", ["ready", "transition", "operation", "drawer", "drawer-real", "plans"]
)
def test_local_detector(case):
    """The known owner shell must trip the same monitor, even without the manager link."""
    with _scenario("local") as page:
        running = case == "operation"
        state = "preparing" if case == "transition" else "ready"
        page.server.routes.update(_owner_responses(state, running))
        # Keep the real-time arm off the virtual clock through the entire drawer fetch.
        real = case == "drawer-real"
        page.server.close_plain = real
        print("Detector case", case)
        if real:
            case = "drawer"
        else:
            page.pause()
        start = time.monotonic()
        page.begin("plain", "/", *STARTUP)
        page.navigate()

        def owner_ready():
            return page.evaluate(
                """
                !document.hidden && document.querySelector('#manager-link').hidden &&
                document.querySelector('#brand-library').textContent === 'No library installed' &&
                !document.querySelector('#help-dialog').open &&
                !document.querySelector('#library-menu').open &&
                document.querySelector('#reader-frame').getAttribute('src') === null &&
                document.querySelector('#update-panel').dataset.state === STATE &&
                (!document.querySelector('#library-check-updates').disabled ||
                 !document.querySelector('#library-operation').hidden)
            """.replace("STATE", json.dumps(state))
            )

        page.wait(owner_ready, "protected reads settled before menu input")
        page.settle_requests()
        if case == "operation":
            assert page.evaluate("!document.querySelector('#library-operation').hidden")
            page.begin("operation", *PROTECTED)
            page.advance(2000)
            page.settle_requests()
            assert owner_ready()
            return
        if case == "transition":
            page.server.routes[UPDATE] = _owner_responses()[UPDATE]
        if case == "drawer":
            page.begin("open", *PROTECTED)
            page.click("#library-menu-label")
            if not real:
                page.advance(50)
            page.wait(
                lambda: page.evaluate("document.querySelector('#library-menu').open"),
                "drawer opened",
            )
            page.settle_requests()
            page.wait(
                lambda: page.evaluate("!document.querySelector('#library-check-updates').disabled"),
                "idle inventory",
            )
            if real:
                page.pause()
                assert time.monotonic() - start < 5, "real-time arm crossed first poll boundary"
            page.owner_snapshot()
            [projection] = [
                r
                for r in page.trace()
                if r["action"] == "open" and r["url"] == page.origin + PROJECTION
            ]
            with page.server.lock:
                rows = [dict(row) for row in page.server.ledger]
            print("Drawer projection", page._terminal_details(projection["id"], rows))
        if case == "plans":
            page.begin("help", PLANS)
            page.navigate("/#help-plans")
            page.advance(50)
            page.wait(
                lambda: page.evaluate("""
                document.querySelector('#help-dialog').open &&
                !document.querySelector('#help-plans').hidden &&
                document.querySelector('#plans-status').textContent.includes('no upcoming')
            """),
                "visible plans",
            )
            page.settle_requests()

        end = {"drawer": 30, "plans": 60}.get(case, 5)
        for second in range(5, end + 1, 5):
            more = {
                ("transition", 5): [ATOM, *PROTECTED],
                ("drawer", 30): [PROJECTION, INVENTORY],
                ("plans", 60): [PLANS],
            }.get((case, second), [])
            page.begin(f"tick {second}", UPDATE, *more)
            page.advance(5000)
            page.settle_requests()
            page.wait(
                lambda: page.evaluate("""
                !document.hidden &&
                document.querySelector('#update-panel').dataset.state === 'ready'
                && !document.querySelector('#library-check-updates').disabled
            """),
                "stable ready projection",
            )


@pytest.mark.parametrize(
    "start, next_hash", [("#libraries", "#help-plans"), ("#help-plans", "#libraries")]
)
def test_empty_with_owner_preferences_and_fragments(start, next_hash):
    with _scenario() as page:
        page.server.enqueue(_Reply(b"[]"), _Reply(b"[]"), _Reply(b"[]"))
        page.begin("seed", "/away")
        page.navigate("/away")
        page.call("DOMStorage.enable")
        for key in ("tangleark-library", "tangleark-library-label", "tangleark-theme"):
            page.call(
                "DOMStorage.setDOMStorageItem",
                storageId={"securityOrigin": page.origin, "isLocalStorage": True},
                key=key,
                value="owner",
            )
        page.pause()
        page.begin("fragment", "/", CATALOG)
        page.navigate("/" + start)
        page.state()
        page.begin("refresh", CATALOG)
        page.click("#refresh")
        page.settle_requests()
        page.state()
        page.begin("reload", "/", CATALOG)
        page.call("Page.reload")
        page.loaded()
        page.state()
        page.begin("idle")
        page.advance(61_000)
        page.state()
        page.begin("hash")
        page.navigate("/" + next_hash)
        page.advance(50)
        entries = page.call("Page.getNavigationHistory")["entries"]
        assert entries[-2]["url"].endswith(start)
        assert entries[-1]["url"].endswith(next_hash)
        for action, index in [("back", -2), ("forward", -1)]:
            page.begin(action)
            page.call("Page.navigateToHistoryEntry", entryId=entries[index]["id"])
            page.advance(50)
            page.wait(
                lambda action=action: page.events("Page.navigatedWithinDocument", action), action
            )
            page.state()
        assert len(page.events("Page.navigatedWithinDocument")) == 3
        for _ in range(3):
            for kind in ("rawKeyDown", "keyUp"):
                page.call(
                    "Input.dispatchKeyEvent",
                    type=kind,
                    key="Tab",
                    code="Tab",
                    windowsVirtualKeyCode=9,
                )
            assert page.evaluate("['BODY','BUTTON'].includes(document.activeElement.tagName)")


@pytest.mark.parametrize("path", ["/", "/?article=private"])
def test_denied_document(path):
    with _scenario() as page:
        page.server.routes[path] = _Reply(
            b"<p>Denied</p><link rel=icon href='data:,'>", 403, "text/html"
        )
        page.begin("refused", path)
        page.navigate(path)
        assert page.evaluate("document.body.innerText.trim()") == "Denied"
        assert not page.evaluate("document.querySelector('button, a, form, script') !== null")


def test_unicode_and_fetch_contract():
    """Compare compact ranges for every code point, including unpaired surrogates."""
    with _scenario("observe", unicode_parity=True) as page:
        success = page.call("Network.setCookie", url=page.origin, name="sentinel", value="private")
        assert success["success"]
        page.server.enqueue(_Reply(_rows("Café")), _Reply(_rows("Café")))
        for i in range(2):
            page.begin(f"visit {i}", "/", CATALOG)
            if i:
                page.call("Page.reload")
                page.loaded()
            else:
                page.navigate()
            page.state(["Café"])
            page.settle_requests()
            assert page.server.ledger[2 * i]["headers"]["cookie"] == "sentinel=private"
        assert [p["event"] for p in page.reports("installed")] == ["installed"] * 2
        actual = page.evaluate("""
            (() => {
              const ranges = [];
              let last = false;
              for (let i = 0; i <= 0x10ffff; i++) {
                const allowed = probe.allowed(String.fromCodePoint(i));
                if (allowed !== last) ranges.push(i);
                last = allowed;
              }
              return ranges;
            })()
        """)
        expected = []
        for valid, codes in itertools.groupby(
            range(0x110000), lambda i: chr(i).isprintable() and chr(i) not in "<>/:\\"
        ):
            if valid:
                points = list(codes)
                expected.extend((points[0], points[-1] + 1))
        print("Python Unicode", unicodedata.unidata_version, "range boundaries", len(expected))
        assert actual == expected, (
            f"label contract differs from Unicode {unicodedata.unidata_version}"
        )


def test_valid_rows():
    labels = ["Café", "Cafe\u0301", ' " &amp; ', "é" * 64, "😀" * 32, "z" * 128]
    rows = [
        {"id": i, "label": label}
        for i, label in zip(["A", "a", "0", "x" * 32, "M", "N"], labels, strict=True)
    ]
    with _scenario() as page:
        page.server.enqueue(
            _Reply(json.dumps(rows, ensure_ascii=False).encode().ljust(8192)),
            _Reply(_rows(*["exact"] * 16)),
        )
        page.begin("unicode", "/", CATALOG)
        page.navigate()
        page.state(labels)
        page.begin("row limit", CATALOG)
        page.click("#refresh")
        page.state(["exact"] * 16)


def _invalid_cases():
    yield "denied", _Reply(b"{}", 403)
    yield "redirect", _Reply(b"", 302)
    yield "wrong status", _Reply(b"[]", 201)
    yield "truncated", _Reply(_rows("title"), hold="body", truncate=True)
    yield "media", _Reply(b"[]", mime="text/plain")
    yield "utf8", _Reply(b'[{"id":"1","label":"\xff"}]')
    yield "stream limit", _Reply(b"[]".ljust(8193), omit_length=True)
    yield "declared limit", _Reply(b"[]".ljust(8193))
    yield "syntax", _Reply(b"[")
    yield "shape", _Reply(b"{}")
    yield "row limit", _Reply(_rows(*["same"] * 17))
    first = {"id": "A", "label": "Never render"}
    for row in (first, None, {"id": "b"}, {"id": "b", "label": "a", "url": "/"}):
        yield f"schema {row}", _Reply(_json([first, row]))
    for i, bad in enumerate([None, 1, "", "a" * 33, "é", "a_", "x\n"]):
        yield f"id {i}", _Reply(_json([first, {"id": bad, "label": "b"}]))
    for i, bad in enumerate(
        [
            None,
            0,
            "",
            " ",
            "\u00a0",
            "\u202e",
            "\ud800",
            "\n",
            "\x7f",
            "é" * 65,
            "😀" * 33,
            "X" * 129,
            *"<>/:\\",
        ]
    ):
        yield f"label {i}", _Reply(_json([first, {"id": "b", "label": bad}]))


def test_complete_malformed_response_requires_successful_transport():
    """Even all the bytes and HTTP 200 cannot substitute for loadingFinished."""
    reply = dict(_invalid_cases())["id 0"]
    size = len(reply.body)
    row = dict(
        bytes=size, status=reply.status, mime=reply.mime, truncate=False, omit_length=False, flush=1
    )
    abort = dict(requestId="r", canceled=True, errorText="net::ERR_ABORTED")
    _check_catalog_terminal(row, "r", [200], size, None, "")
    for statuses, received, failure in (
        ([200], size, abort),
        ([200], 0, abort),
        ([403], size, None),
        ([], size, None),
        ([200], size - 1, None),
    ):
        with pytest.raises(AssertionError):
            _check_catalog_terminal(row, "r", statuses, received, failure, "")


def test_failures_must_match_their_catalog_case():
    """Reject unrelated network errors, premature size failures and borrowed cancellations."""
    row = dict(bytes=8193, status=200, mime="application/json", truncate=False, omit_length=True)
    abort = dict(requestId="r", canceled=True, errorText="net::ERR_ABORTED")
    reset = dict(requestId="r", canceled=False, errorText="net::ERR_CONNECTION_RESET")
    with pytest.raises(AssertionError):
        _check_catalog_terminal(dict(row, flush=1), "r", [200], 8192, abort, "")
    with pytest.raises(AssertionError):
        _check_catalog_terminal(dict(row, status=403, flush=1), "r", [403], 0, reset, "")
    with pytest.raises(AssertionError):
        _check_catalog_terminal(dict(row, truncate=True, prefix=1), "r", [200], 4096, reset, "")
    with pytest.raises(AssertionError):
        _check_catalog_terminal(dict(row, status=302, flush=1), "r", [], 0, abort, "")
    held = dict(row, hold="headers", cancel_id="other")
    with pytest.raises(AssertionError):
        _check_catalog_terminal(held, "r", [], 0, abort, "headers")


@pytest.mark.parametrize(
    ("case", "reply"), [pytest.param(case, reply, id=case) for case, reply in _invalid_cases()]
)
def test_reject_entire_payload(case, reply):
    """Each invalid refresh must retire an already populated view."""
    with _scenario() as page:
        page.server.enqueue(_Reply(_rows("Previous")), reply)
        page.begin("initial", "/", CATALOG)
        page.navigate()
        page.state(["Previous"])
        page.settle_requests()
        page.begin(case, CATALOG)
        page.click("#refresh")
        if reply.truncate:
            # Closing immediately can race CDP's dataReceived notification.
            assert reply.reached.wait(TIMEOUT)
            page.state(status="Loading")
            page.wait_for_prefix(reply)
            reply.release.set()
        page.state(status="Reader unavailable")
        page.settle_requests()
        rid = page.catalog_request_id()
        [request] = [r for r in page.trace() if r["id"] == rid]
        print("Invalid refresh", case, rid, request.get("status"), request["result"])
        page.click("#refresh")
        page.state(status="Reader unavailable")


@pytest.mark.parametrize("deny", [False, True])
def test_real_back_navigation(deny):
    """Score actual Back traversal without forcing cache state or injecting any script."""
    with _scenario() as page:
        page.server.enqueue(_Reply(_rows("A")))
        page.begin("initial", "/", CATALOG)
        page.navigate()
        page.state(["A"])
        page.settle_requests()
        history = page.call("Page.getNavigationHistory")
        initial = history["entries"][history["currentIndex"]]
        page.begin("away", "/away")
        page.navigate("/away")
        assert page.evaluate("document.getElementById('away').textContent") == "Away"
        page.settle_requests()

        held = _Reply(_rows("B"), 403 if deny else 200, hold="headers")
        page.server.enqueue(held)
        page.begin("back", CATALOG)
        page.call("Page.navigateToHistoryEntry", entryId=initial["id"])
        assert held.reached.wait(TIMEOUT)
        page.wait(lambda: page.events("Page.frameNavigated", "back"), "return navigation")
        view = page.evaluate(_VIEW)
        assert view and view["persisted"] in ("true", "false")
        restored = view["persisted"] == "true"
        print("real pageshow.persisted", restored, "denied", deny)
        if not restored:
            page.expected["back"].insert(0, "/")
        activation = {"count": 2 if restored else 1, "persisted": restored}
        page.state(status="Loading", **activation)
        held.release.set()
        if deny:
            page.state(status="Reader unavailable", **activation)
        else:
            page.state(["B"], **activation)


def _lifecycle(page, name):
    return page.evaluate(
        f"dispatchEvent(new PageTransitionEvent('{name}', {{persisted:true}}));" + _VIEW
    )


def test_synthetic_restoration():
    with _scenario("observe") as page:
        held = _Reply(_rows("B"), hold="headers")
        page.server.enqueue(_Reply(_rows("A")), held)
        page.begin("initial", "/", CATALOG)
        page.navigate()
        page.state(["A"])
        page.settle_requests()
        page.begin("synthetic departure")
        retired = _lifecycle(page, "pagehide")
        assert retired["disabled"] and not retired["labels"]
        page.state(status="Reader unavailable")
        page.begin("synthetic restore", CATALOG)
        _lifecycle(page, "pageshow")
        assert held.reached.wait(TIMEOUT)
        page.state(status="Loading", count=2, persisted=True)
        held.release.set()
        page.state(["B"], count=2, persisted=True)


@pytest.mark.parametrize("stage", ["headers", "body"])
def test_native_deadline(stage):
    """Accept a request and verify a native abort at a measured browser boundary."""
    with _scenario() as page:
        held = _Reply(_rows("Incomplete"), hold=stage)
        page.server.enqueue(held)
        page.pause()
        page.begin("deadline", "/", CATALOG, cancel=held)
        page.navigate()
        assert held.reached.wait(TIMEOUT)
        page.state(status="Loading")
        if stage == "body":
            page.wait_for_prefix(held)
        page.advance(5001)
        page.state(status="Reader unavailable")
        page.release_after_cancel(held)
        page.settle_requests()
        page.begin("no retry")
        page.advance(61_000)
        page.state(status="Reader unavailable")


def _report(page, event, **fields):
    page.wait(
        lambda: any(all(rec.get(k) == v for k, v in fields.items()) for rec in page.reports(event)),
        (event, fields),
    )


@pytest.mark.parametrize("stage", ["headers", "body", "validated"])
@pytest.mark.parametrize("fail", [False, True], ids=["success", "rejection"])
@pytest.mark.parametrize("order", ["retired", "before", "after"])
def test_late_completion(stage, fail, order):
    """Deliberately outlive the original signal and replay its queued deadline callback."""
    with _scenario(stage) as page:
        first = _Reply(_rows("A"), hold=stage if stage != "validated" else "")
        page.server.enqueue(first)
        page.begin("A", "/", CATALOG)
        page.navigate()
        if first.hold:
            assert first.reached.wait(TIMEOUT)
        if stage != "headers":
            _report(page, "paused", stage=stage)
        page.state(status="Loading")
        if order == "retired":
            page.evaluate("probe.retire()")
        else:
            _lifecycle(page, "pagehide")
        _report(page, "aborted", id=1)
        page.state(status="Reader unavailable")

        restored = {"count": 2, "persisted": True}
        if order != "retired":
            second = _Reply(_rows("B"), hold="headers")
            page.server.enqueue(second)
            page.begin("B", CATALOG)
            _lifecycle(page, "pageshow")
            assert second.reached.wait(TIMEOUT)
            page.state(status="Loading", **restored)
            if order == "after":
                second.release.set()
                _report(page, "settled", id=2)
                page.state(["B"], **restored)

        first.release.set()
        _report(page, "paused", stage=stage)
        page.evaluate(f"probe.expireOld(); probe.release({json.dumps(fail)})")
        _report(page, "settled", id=1)
        # The synthetic transport deliberately outlives abort. Drain its remaining
        # bytes only after the retired callback, so CDP can observe the final event.
        if stage != "validated":
            result = page.call("Runtime.evaluate", expression="probe.drain()", awaitPromise=True)
            assert "exceptionDetails" not in result
        if order == "retired":
            page.state(status="Reader unavailable")
        else:
            if order == "before":
                page.state(status="Loading", **restored)
                page.click("#refresh")
                page.state(status="Loading", **restored)
                second.release.set()
                _report(page, "settled", id=2)
            page.state(["B"], **restored)
        assert page.reports("aborted") == [{"event": "aborted", "id": 1}]


def test_stale_cleanup_preserves_new_deadline():
    """Prove B can still time out after A's error, timeout callback and finally run."""
    with _scenario("validated") as page:
        second = _Reply(_rows("B"), hold="headers")
        page.server.enqueue(_Reply(_rows("A")), second)
        page.pause()
        page.begin("A", "/", CATALOG)
        page.navigate()
        _report(page, "paused", stage="validated")
        _lifecycle(page, "pagehide")
        page.state(status="Reader unavailable")
        page.begin("B", CATALOG, cancel=second)
        _lifecycle(page, "pageshow")
        assert second.reached.wait(TIMEOUT)
        page.evaluate("probe.release(true)")
        _report(page, "settled", id=1)
        page.evaluate("probe.expireOld()")
        page.state(status="Loading", count=2, persisted=True)
        page.advance(5001)
        _report(page, "aborted", id=2)
        _report(page, "settled", id=2)
        page.state(status="Reader unavailable", count=2, persisted=True)
        page.release_after_cancel(second)
