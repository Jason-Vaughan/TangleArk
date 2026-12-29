"""Check two synthetic reader transcripts. No transport or restart is performed."""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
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
        self.feed(response.body.decode("utf-8"))
        self.close()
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


def verify_reader(
    port: int,
    before: Callable[[str], Response],
    after: Callable[[str], Response],
    evidence: list[Observation],
) -> None:
    """Run both injected phases. Success provides no evidence of process restart."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ReaderError("invalid port")
    for phase, request in (("before", before), ("after", after)):
        try:
            _verify_phase(port, phase, request, evidence)
        except ValueError as error:
            raise ReaderError(f"{phase}: {error}") from error


def _verify_phase(
    port: int, phase: str, request: Callable[[str], Response], evidence: list[Observation]
) -> None:
    app = f"http://localhost:{port}"
    content = f"http://content.localhost:{port}"

    def get(url: str) -> Response:
        response = request(url)
        evidence.append(
            Observation(
                phase,
                datetime.now(UTC).isoformat(),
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
    _, negative = search(secrets.token_hex(16))
    if negative.links:
        raise ReaderError("unexpected negative search hit")


if __name__ == "__main__":
    raise SystemExit("Injected responses required. This script cannot certify a restart.")
