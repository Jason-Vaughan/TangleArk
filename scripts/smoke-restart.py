"""Simulate a reader restart with injected adapters only. No live transport or processes."""

from __future__ import annotations

import hashlib
import re
import secrets
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Protocol
from urllib.parse import urlencode, urljoin, urlsplit

ARTICLE = "/content/tangleark_fixture/index.html"
TITLE = "TangleArk Offline Fixture"
VOID = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
}


@dataclass(frozen=True)
class Response:
    """One injected HTTP response without automatic redirect handling."""

    status: int
    body: bytes = b""
    content_type: str = ""
    location: str | None = None


@dataclass(frozen=True)
class Observation:
    """Metadata and body digest captured before checking a synthetic response."""

    phase: str
    timestamp: str
    url: str
    status: int
    location: str | None
    content_type: str
    sha256: str
    synthetic: bool = True


class ReaderError(ValueError):
    """A reader assertion failed. The caller retains observations through failure."""


class Page(HTMLParser):
    """Parse the synthetic fixture contract, including an explicit results list."""

    def __init__(self, response: Response):
        super().__init__()
        media = response.content_type.partition(";")[0].strip().lower()
        if response.status != 200 or media != "text/html":
            raise ReaderError("expected 200 text/html")
        self.stack: list[str] = []
        self.body_seen = False
        self.headings: list[str] = []
        self.paragraphs: list[str] = []
        self.links: list[tuple[str, str]] = []
        self.result_depth = 0
        self.result_seen = False
        self.items = 0
        self.unlisted_article = False
        self.href = ""
        self.capture = ""
        self.text: list[str] = []
        markup = response.body.decode("utf-8")
        try:
            self.feed(markup)
            self.close()
        except AssertionError:
            # HTMLParser can assert on malformed marked sections.
            raise ReaderError("malformed HTML") from None
        if self.stack or not self.body_seen:
            raise ReaderError("incomplete HTML body")

    def handle_startendtag(self, tag, attrs):
        if tag not in VOID:
            raise ReaderError("self-closing non-void element")
        self.handle_starttag(tag, attrs)

    def handle_starttag(self, tag, attrs):
        if self.result_depth and len(self.stack) == self.result_depth and tag != "li":
            raise ReaderError("invalid results child")
        if tag == "base":
            raise ReaderError("unexpected base URL")
        if tag in VOID:
            return
        self.stack.append(tag)
        if tag == "body":
            if self.body_seen or self.stack not in (["body"], ["html", "body"]):
                raise ReaderError("duplicate body")
            self.body_seen = True
        if "body" not in self.stack or "template" in self.stack:
            return
        # Preserve ambiguity as a failure rather than choosing a duplicate value.
        if len({name for name, _ in attrs}) != len(attrs):
            raise ReaderError("duplicate HTML attribute")
        attributes = dict(attrs)
        if tag == "a" and not self.result_depth and "content/" in (attributes.get("href") or ""):
            self.unlisted_article = True
        classes = (attributes.get("class") or "").split()
        if tag in ("ul", "ol") and "results" in classes:
            if self.result_seen:
                raise ReaderError("duplicate results list")
            self.result_seen = True
            self.result_depth = len(self.stack)
        if self.result_depth:
            if tag == "li":
                self.items += 1
            if tag == "a":
                href = attributes.get("href")
                if "li" not in self.stack[self.result_depth :] or not href:
                    raise ReaderError("invalid result anchor")
                self.href = href
        if tag in ("h1", "p") or (tag == "a" and self.result_depth):
            if self.capture:
                raise ReaderError("ambiguous nested text")
            self.capture = tag
            self.text = []

    def handle_data(self, data):
        if any(tag in self.stack for tag in ("script", "style", "template")):
            return
        if self.capture:
            self.text.append(data)
        elif self.result_depth and not self.items and data.strip():
            raise ReaderError("unexpected results text")

    def handle_endtag(self, tag):
        if not self.stack or self.stack[-1] != tag:
            raise ReaderError("unbalanced markup")
        if tag == self.capture and "template" not in self.stack:
            text = " ".join("".join(self.text).split())
            if tag == "a":
                self.links.append((text, self.href))
            elif tag == "h1":
                self.headings.append(text)
            else:
                self.paragraphs.append(text)
            self.capture = ""
        if len(self.stack) == self.result_depth:
            self.result_depth = 0
        self.stack.pop()


def result_url(search: str, href: str, content: str) -> str:
    """Resolve the fixture link only on the expected app or content origin."""
    # Check the raw fixture path before urljoin can collapse dot segments.
    # This fixed ASCII filename needs no escaped path characters.
    if (
        href.startswith("///")
        or not href.isascii()
        or any(ord(c) <= 32 or ord(c) == 127 or c in "\\#" for c in href)
    ):
        raise ReaderError("invalid href")
    raw = urlsplit(href)
    if raw.path not in (ARTICLE, ARTICLE.lstrip("/")) or (raw.scheme and not raw.netloc):
        raise ReaderError("unexpected result path")
    target = urljoin(search, href)
    parsed = urlsplit(target)
    if parsed.scheme != "http" or parsed.netloc not in (
        urlsplit(search).netloc,
        urlsplit(content).netloc,
    ):
        raise ReaderError("unexpected result origin")
    if parsed.path != ARTICLE:
        raise ReaderError("unexpected resolved path")
    return target


@dataclass(frozen=True)
class CapturedExchange:
    """A recorded request and its single-hop response at a UTC timestamp."""

    url: str
    response: Response
    timestamp: str


@dataclass(frozen=True)
class ReaderCapture:
    """Ordered exchanges and the independently recorded negative search term."""

    absent_term: str
    exchanges: tuple[CapturedExchange, ...]


def _check_port(port: int) -> None:
    if type(port) is not int or not 1 <= port <= 65535:
        raise ReaderError("invalid port")


def _validate_exchange(exchange: CapturedExchange, url: str) -> None:
    if type(exchange) is not CapturedExchange or type(exchange.url) is not str:
        raise ReaderError("invalid exchange")
    if exchange.url != url:
        raise ReaderError("unexpected request URL")
    response = exchange.response
    if (
        type(response) is not Response
        or type(response.status) is not int
        or type(response.body) is not bytes
        or type(response.content_type) is not str
        or (response.location is not None and type(response.location) is not str)
    ):
        raise ReaderError("invalid recorded response")
    stamp = exchange.timestamp
    if type(stamp) is not str or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.][0-9]+)?(?:Z|[+]00:00)",
        stamp,
    ):
        raise ReaderError("expected UTC timestamp")
    datetime.fromisoformat(stamp)  # Check calendar and time ranges.


def replay_reader(
    port: int, before: ReaderCapture, after: ReaderCapture, evidence: list[Observation]
) -> None:
    """Verify synthetic exchanges in order. Replay cannot establish a restart."""
    _check_port(port)
    _replay_phase(port, "before", before, evidence, None)
    _replay_phase(port, "after", after, evidence, before.absent_term)


def _replay_phase(
    port: int,
    phase: str,
    capture: ReaderCapture,
    evidence: list[Observation],
    previous_term: str | None,
) -> None:
    position = 0

    def request(url: str) -> Response:
        nonlocal position
        position += 1
        if position > len(capture.exchanges):
            raise ReaderError("missing exchange")
        exchange = capture.exchanges[position - 1]
        _validate_exchange(exchange, url)
        return exchange.response

    try:
        if type(capture) is not ReaderCapture or type(capture.exchanges) is not tuple:
            raise ReaderError("invalid capture")
        term = capture.absent_term
        if type(term) is not str or not re.fullmatch("[0-9a-f]{32}", term) or term == previous_term:
            raise ReaderError("invalid or reused negative search term")
        _verify_phase(
            port,
            phase,
            request,
            evidence,
            absent_term=term,
            timestamp=lambda: capture.exchanges[position - 1].timestamp,
        )
        if position != len(capture.exchanges):
            position += 1
            raise ReaderError("surplus exchange")
    except ReaderError as error:
        raise ReaderError(f"{phase}: exchange {position or 1}: {error}") from error
    except ValueError:
        # Parser diagnostics can quote captured data, including result URLs.
        raise ReaderError(f"{phase}: exchange {position or 1}: invalid capture data") from None


MAX_BODY_BYTES = 1024 * 1024
HOP_TIMEOUT = 5.0


class OfflineResponse(Protocol):
    """An in-memory HTTP response with the actual request URL and raw metadata."""

    url: str
    status: int
    content_type: str
    location: str | None

    def read(self, size: int) -> bytes:
        """Return up to size bytes, or empty bytes only at EOF."""
        ...

    def close(self) -> None:
        """Release the response."""
        ...


class OfflineTransport(Protocol):
    """Injected fixture GET adapter. Honor the timeout and never follow redirects."""

    def __call__(self, url: str, *, timeout: float, follow_redirects: bool) -> OfflineResponse:
        """Open one synthetic exchange."""
        ...


def _read_body(stream: OfflineResponse) -> bytes:
    body = bytearray()
    while True:
        # Probe one byte beyond the limit even after an exact-size read.
        remaining = MAX_BODY_BYTES - len(body)
        chunk = stream.read(remaining + 1)
        if type(chunk) is not bytes or len(chunk) > remaining:
            raise ReaderError("invalid or oversized response")
        if not chunk:
            return bytes(body)
        body.extend(chunk)


def capture_reader(
    port: int, phase: str, transport: OfflineTransport, evidence: list[Observation]
) -> ReaderCapture:
    """Verify and record one offline phase for replay. No restart is performed."""
    _check_port(port)
    if type(phase) is not str or phase not in ("before", "after"):
        raise ReaderError("invalid phase")
    term = secrets.token_hex(16)
    steps: list[CapturedExchange] = []

    def request(url: str) -> Response:
        # Only _verify_phase generates targets. It validates result links and
        # constructs the expected content URL independently of Location.
        try:
            with closing(transport(url, timeout=HOP_TIMEOUT, follow_redirects=False)) as stream:
                if type(stream.url) is not str or stream.url != url:
                    raise ReaderError("unexpected response URL")
                response = Response(
                    stream.status, _read_body(stream), stream.content_type, stream.location
                )
                step = CapturedExchange(url, response, datetime.now(UTC).isoformat())
                _validate_exchange(step, url)
        except Exception:
            # Even a ReaderError from an adapter can contain sensitive data.
            raise ReaderError("offline exchange failed") from None
        steps.append(step)
        return response

    try:
        _verify_phase(
            port,
            phase,
            request,
            evidence,
            absent_term=term,
            timestamp=lambda: steps[-1].timestamp,
        )
    except ReaderError as error:
        raise ReaderError(f"{phase}: {error}") from None
    except ValueError:
        raise ReaderError(f"{phase}: invalid capture data") from None
    return ReaderCapture(term, tuple(steps))


def verify_reader(
    port: int,
    before: Callable[[str], Response],
    after: Callable[[str], Response],
    evidence: list[Observation],
) -> None:
    """Run both injected phases. Success provides no evidence of process restart."""
    _check_port(port)
    for phase, request in (("before", before), ("after", after)):
        try:
            _verify_phase(port, phase, request, evidence)
        except ValueError as error:
            raise ReaderError(f"{phase}: {error}") from error


def _verify_phase(
    port: int,
    phase: str,
    request: Callable[[str], Response],
    evidence: list[Observation],
    *,
    absent_term: str | None = None,
    timestamp: Callable[[], str] = lambda: datetime.now(UTC).isoformat(),
) -> None:
    app = f"http://localhost:{port}"
    content = f"http://content.localhost:{port}"

    def get(url: str) -> Response:
        response = request(url)
        evidence.append(
            Observation(
                phase,
                timestamp(),
                url,
                response.status,
                response.location,
                response.content_type,
                hashlib.sha256(response.body).hexdigest(),
            )
        )
        return response

    def article(url: str) -> None:
        if url.startswith(app + "/"):
            redirect = get(url)
            url = content + url[len(app) :]
            if redirect.status != 307 or redirect.location != url:
                raise ReaderError("expected exact content redirect")
        page = Page(get(url))
        if TITLE not in page.headings or not any(
            "copper-orchid beacon" in p for p in page.paragraphs
        ):
            raise ReaderError("missing fixture article")

    def search(pattern: str) -> tuple[str, Page]:
        query = urlencode({"pattern": pattern, "books.name": "tangleark_fixture"})
        url = f"{app}/search?{query}"
        page = Page(get(url))
        if page.unlisted_article or not page.result_seen or page.items != len(page.links):
            raise ReaderError("invalid results list")
        return url, page

    article(app + ARTICLE)
    url, results = search("copper-orchid")
    if len(results.links) != 1 or results.links[0][0] != TITLE:
        raise ReaderError("missing unique fixture result")
    article(result_url(url, results.links[0][1], content))
    _, negative = search(secrets.token_hex(16) if absent_term is None else absent_term)
    if negative.links:
        raise ReaderError("unexpected negative search hit")


@dataclass(frozen=True)
class Serving:
    """Immutable simulated process identity and mounted archive fingerprint."""

    owner: str
    identity: str
    archive: str


class Simulation(Protocol):
    """In-memory lifecycle contract. Each call is one synchronous simulation step."""

    def archive(self) -> str:
        """Return a fingerprint covering archive identity and contents."""
        ...

    def start(self, owner: str, archive: str) -> None:
        """Create a serving instance tagged with the fresh ownership token."""
        ...

    def current(self) -> Serving | None:
        """Return the active instance, or None when fully stopped."""
        ...

    def ready(self, instance: Serving) -> bool:
        """Poll once without waiting."""
        ...

    def stop(self, instance: Serving) -> None:
        """Compare and stop only the exact owned instance or raise."""
        ...


def _nonblank(value: object) -> bool:
    return type(value) is str and bool(value.strip())


def _owned(value: object, owner: str) -> bool:
    return (
        type(value) is Serving
        and _nonblank(value.owner)
        and value.owner == owner
        and _nonblank(value.identity)
        and _nonblank(value.archive)
    )


def _archive_matches(process: Simulation, expected: str) -> bool:
    observed = process.archive()
    return _nonblank(observed) and observed == expected


def simulate_restart(
    port: int,
    process: Simulation,
    request: Callable[[Serving, str], Response],
    evidence: list[Observation],
    *,
    attempts: int = 120,
) -> None:
    """Verify both synthetic phases within a finite poll budget per start."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ReaderError("invalid port")
    if type(attempts) is not int or not 1 <= attempts <= 120:
        raise ReaderError("invalid poll budget")
    archive = process.archive()
    if not _nonblank(archive):
        raise ReaderError("missing archive")

    previous = None
    for phase in ("before", "after"):
        previous = _serve_phase(
            port, phase, process, request, evidence, attempts, archive, previous
        )


def _serve_phase(
    port: int,
    phase: str,
    process: Simulation,
    request: Callable[[Serving, str], Response],
    evidence: list[Observation],
    attempts: int,
    archive: str,
    previous: str | None,
) -> str:
    if process.current() is not None:
        raise ReaderError(f"{phase}: occupied service")
    owner = secrets.token_hex(16)
    instance = None
    try:
        process.start(owner, archive)
        instance = process.current()
        if not _owned(instance, owner):
            raise ReaderError("missing or unowned serving identity")
        if instance.identity == previous:
            raise ReaderError("serving identity reused")

        def check() -> None:
            current = process.current()
            if not _owned(current, owner) or current != instance:
                raise ReaderError("serving instance changed")
            if instance.archive != archive or not _archive_matches(process, archive):
                raise ReaderError("archive changed")

        for _ in range(attempts):
            check()
            if process.ready(instance) is True:
                break
        else:
            raise ReaderError("readiness exhausted")

        def get(url: str) -> Response:
            check()
            return request(instance, url)

        _verify_phase(port, phase, get, evidence)
        check()
    except Exception as error:
        raise ReaderError(f"{phase}: {error}") from error
    finally:
        # A failed start may still have created an instance under this token.
        current = process.current()
        if current is None and instance is not None:
            raise ReaderError(f"{phase}: instance disappeared before stop")
        if current is not None:
            if (
                not _owned(current, owner)
                or (instance is None and current.archive != archive)
                or (instance is not None and not _owned(instance, owner))
                or (instance is not None and current != instance)
            ):
                raise ReaderError(f"{phase}: refusing cleanup of unexpected instance")
            try:
                process.stop(current)
            except Exception as error:
                raise ReaderError(f"{phase}: stop failed: {error}") from error
            if process.current() is not None:
                raise ReaderError(f"{phase}: stop unconfirmed")
    if not _archive_matches(process, archive):
        raise ReaderError(f"{phase}: archive changed during stop")
    return instance.identity


if __name__ == "__main__":
    raise SystemExit("Injected responses required. This script cannot certify a restart.")
