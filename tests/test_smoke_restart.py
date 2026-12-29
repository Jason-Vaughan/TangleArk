"""Synthetic reader transcripts only. No live server or lifecycle operations."""

import hashlib
import re
import runpy
from pathlib import Path

import pytest

reader = runpy.run_path(str(Path(__file__).parents[1] / "scripts/smoke-restart.py"))
Response = reader["Response"]
ReaderError = reader["ReaderError"]
verify = reader["verify_reader"]
APP = "http://localhost:8844"
CONTENT = "http://content.localhost:8844"
PATH = "/content/tangleark_fixture/index.html"
SEARCH = APP + "/search?pattern=copper-orchid&books.name=tangleark_fixture"
TITLE = "TangleArk Offline Fixture"
QUERY = "?via=search&hit=1"


def html(markup):
    return Response(200, f"<html><body>{markup}</body></html>".encode(), "Text/HTML; charset=utf-8")


def results(href):
    return html(
        f'<ul class="results"><li><a href="{href}">'
        "TangleArk <strong>Offline</strong>  Fixture</a></li></ul>"
    )


ARTICLE = html(f"<h1>{TITLE}</h1><p>The copper-orchid beacon works.</p>")
EMPTY = html('<ul class="results"></ul>')


class Transcript:
    def __init__(self, origin=""):
        self.urls = []
        self.responses = {
            APP + PATH: Response(307, location=CONTENT + PATH),
            CONTENT + PATH: ARTICLE,
            SEARCH: results(origin + PATH + "?via=search&amp;hit=1"),
            APP + PATH + QUERY: Response(307, location=CONTENT + PATH + QUERY),
            CONTENT + PATH + QUERY: ARTICLE,
        }
        self.negative = EMPTY

    def __call__(self, url):
        self.urls.append(url)
        if url in self.responses:
            return self.responses[url]
        assert re.fullmatch(
            re.escape(APP) + r"/search\?pattern=[0-9a-f]{32}&books.name=tangleark_fixture", url
        )
        return self.negative


@pytest.mark.parametrize("origin", ["", APP, CONTENT])
def test_follows_actual_link_in_both_phases(origin):
    before, after = Transcript(origin), Transcript(origin)
    evidence = []
    verify(8844, before, after, evidence)
    expected = [APP + PATH, CONTENT + PATH, SEARCH]
    if origin != CONTENT:
        expected.append(APP + PATH + QUERY)
    expected.append(CONTENT + PATH + QUERY)
    assert before.urls[:-1] == after.urls[:-1] == expected
    assert before.urls[-1] != after.urls[-1]
    assert [event.url for event in evidence] == before.urls + after.urls
    assert all(event.synthetic and event.timestamp for event in evidence)
    assert [event.phase for event in evidence] == ["before"] * len(before.urls) + ["after"] * len(
        after.urls
    )
    assert evidence[0].status == 307
    assert evidence[0].location == CONTENT + PATH
    assert evidence[1].sha256 == hashlib.sha256(ARTICLE.body).hexdigest()


@pytest.mark.parametrize(
    "href",
    [
        "",
        "//evil.example" + PATH,
        "https://localhost:8844" + PATH,
        "http://user@localhost:8844" + PATH,
        "http://content.localhost:80" + PATH,
        "javascript:alert(1)",
        "///content/tangleark_fixture/index.html",
        "/content/other/index.html",
        PATH + ".bak",
        "/../" + PATH[1:],
        "/%2e%2e" + PATH,
        "/%252e%252e" + PATH,
        "/%5c" + PATH,
        "/x%2f.." + PATH,
        "/x/.." + PATH,
        "/\\evil" + PATH,
        PATH + "?x=\\bad",
        PATH + "#fragment",
        "http:" + PATH,
    ],
)
def test_rejects_unsafe_href_before_navigation(href):
    before, after = Transcript(), Transcript()
    before.responses[SEARCH] = results(href)
    with pytest.raises(ReaderError, match="before"):
        verify(8844, before, after, [])
    assert before.urls[-1] == SEARCH
    assert not after.urls


@pytest.mark.parametrize(
    ("url", "bad"),
    [
        (APP + PATH, Response(302, location=CONTENT + PATH)),
        (APP + PATH + QUERY, Response(307, location=CONTENT + PATH)),
        (APP + PATH, Response(307, location="http://evil.example" + PATH)),
        (CONTENT + PATH, Response(404, ARTICLE.body, "text/html")),
        (CONTENT + PATH + QUERY, Response(200, ARTICLE.body, "text/htmlx")),
        (CONTENT + PATH, html(f"<script><h1>{TITLE}</h1></script><p>copper-orchid beacon</p>")),
        (
            CONTENT + PATH + QUERY,
            html(f"<h1>{TITLE}</h1><p><style>copper-orchid beacon</style></p>"),
        ),
        (SEARCH, Response(200, results(PATH).body, "text/plain")),
        (SEARCH, html(f'<a href="{PATH}">{TITLE}</a><ul class="results"></ul>')),
        (SEARCH, html(f'<ul class="results"><li>{TITLE}</li></ul>')),
        (SEARCH, EMPTY),
    ],
)
def test_after_failure_keeps_evidence(url, bad):
    after = Transcript()
    after.responses[url] = bad
    evidence = []
    with pytest.raises(ReaderError, match="after"):
        verify(8844, Transcript(), after, evidence)
    assert evidence[-1].phase == "after"
    assert evidence[-1].url == url
    assert evidence[-1].sha256 == hashlib.sha256(bad.body).hexdigest()


@pytest.mark.parametrize(
    "bad",
    [
        results(PATH),
        html("No results"),
        html(f'<ul class="results"></ul><a href="{PATH}" href="/help">Stray hit</a>'),
        html('<ul class="other" class="results"></ul>'),
        html('<ol CLASS="results" class="results"></ol>'),
        html('<ul class="results"/>'),
        html('<ul class="results"><img src="x"></ul>'),
        html(f'<ul class="results"></ul><a href="{PATH}">Stray hit</a>'),
        html('<ul class="results"><li>broken</li></ul>'),
        html('<ul class="results"><div>error</div></ul>'),
        Response(200, b'<body><ul class="results">', "text/html"),
        Response(200, EMPTY.body, "application/xhtml+xml"),
        Response(500, EMPTY.body, "text/html"),
    ],
)
def test_negative_requires_well_formed_empty_results(bad):
    after = Transcript()
    after.negative = bad
    evidence = []
    with pytest.raises(ReaderError, match="after"):
        verify(8844, Transcript(), after, evidence)
    assert evidence[-1].phase == "after"
    assert evidence[-1].url == after.urls[-1]
    assert evidence[-1].sha256 == hashlib.sha256(bad.body).hexdigest()


@pytest.mark.parametrize("port", [True, 8844.0, "8844", None, 0, 65536])
def test_invalid_port_rejected_before_request(port):
    transcript = Transcript()
    with pytest.raises(ReaderError, match="invalid port"):
        verify(port, transcript, transcript, [])
    assert transcript.urls == []
