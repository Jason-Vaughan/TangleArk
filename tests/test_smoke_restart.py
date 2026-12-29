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


Serving = reader["Serving"]
simulate = reader["simulate_restart"]


class FakeProcess:
    def __init__(self):
        self.active = None
        self.fingerprint = "fixture-v1"
        self.identities = iter(["first", "second"])
        self.events = []
        self.polls = 0
        self.transcripts = {"first": Transcript(), "second": Transcript()}

    def archive(self):
        return self.fingerprint

    def current(self):
        return self.active

    def start(self, owner, archive):
        assert self.active is None
        self.active = Serving(owner, next(self.identities), archive)
        self.events.append(("start", self.active))
        self.polls = 0

    def ready(self, instance):
        assert instance == self.active
        self.polls += 1
        self.events.append(("poll", instance))
        return self.polls == 2

    def request(self, instance, url):
        assert self.active == instance and self.polls == 2
        self.events.append(("request", instance))
        return self.transcripts[instance.identity](url)

    def stop(self, instance):
        assert self.active == instance
        self.events.append(("stop", instance))
        self.active = None


def test_simulated_restart_sequence():
    process = FakeProcess()
    evidence = []
    simulate(8844, process, process.request, evidence, attempts=2)
    first, second = [instance for event, instance in process.events if event == "start"]
    assert first.owner != second.owner
    assert first.archive == second.archive == "fixture-v1"
    assert [first.identity, second.identity] == ["first", "second"]
    assert process.events == [
        (event, instance)
        for instance in (first, second)
        for event in ["start", "poll", "poll", *(["request"] * 6), "stop"]
    ]
    assert process.active is None
    assert [item.phase for item in evidence] == ["before"] * 6 + ["after"] * 6
    assert [item.url for item in evidence].count(SEARCH) == 2
    assert evidence[5].url != evidence[11].url


@pytest.mark.parametrize("budget", [0, -1, 121, True, 1.5])
def test_invalid_budget_never_starts(budget):
    process = FakeProcess()
    with pytest.raises(ReaderError, match="budget"):
        simulate(8844, process, process.request, [], attempts=budget)
    assert not process.events


def test_readiness_failure_stops_before_requests():
    process = FakeProcess()
    with pytest.raises(ReaderError, match="before: readiness"):
        simulate(8844, process, process.request, [], attempts=1)
    assert [event for event, _ in process.events] == ["start", "poll", "stop"]


@pytest.mark.parametrize(
    ("identity", "phase", "count"), [("first", "before", 3), ("second", "after", 9)]
)
def test_reader_failure_retains_evidence_and_stops(identity, phase, count):
    process = FakeProcess()
    process.transcripts[identity].responses[SEARCH] = EMPTY
    evidence = []
    with pytest.raises(ReaderError, match=f"{phase}: missing unique"):
        simulate(8844, process, process.request, evidence)
    assert len(evidence) == count
    assert evidence[-1].url == SEARCH
    assert process.events[-1][0] == "stop"
    assert process.active is None


def test_reused_identity_rejected_before_second_request():
    process = FakeProcess()
    process.identities = iter(["first", "first"])
    with pytest.raises(ReaderError, match="after: serving identity reused"):
        simulate(8844, process, process.request, [])
    assert len(process.transcripts["first"].urls) == 6
    assert process.active is None


@pytest.mark.parametrize("when", ["initial", "during"])
def test_never_stops_foreign_instance(when):
    process = FakeProcess()
    foreign = Serving("elsewhere", "first", "fixture-v1")
    if when == "initial":
        process.active = foreign

    def replace(instance, url):
        process.active = foreign
        return Response(500)

    with pytest.raises(ReaderError, match=r"occupied|refusing cleanup"):
        simulate(8844, process, replace, [])
    assert process.active == foreign
    assert not any(event == "stop" for event, _ in process.events)


@pytest.mark.parametrize("value", [bytearray(b"v1"), True, "", "  "])
def test_invalid_baseline_prevents_start(value):
    process = FakeProcess()
    process.fingerprint = value
    with pytest.raises(ReaderError, match="missing archive"):
        simulate(8844, process, process.request, [])
    assert not process.events


@pytest.mark.parametrize("partial", [False, True])
@pytest.mark.parametrize("identity", ["", "  ", True, bytearray(b"first")])
def test_invalid_identity_refuses_cleanup(identity, partial):
    process = FakeProcess()
    process.identities = iter([identity])
    start = process.start

    def launch(owner, archive):
        start(owner, archive)
        if partial:
            raise RuntimeError("partial start")

    process.start = launch
    with pytest.raises(ReaderError, match="before: refusing cleanup"):
        simulate(8844, process, process.request, [])
    assert [event for event, _ in process.events] == ["start"]
    assert process.active is not None


def test_partial_start_cleanup():
    process = FakeProcess()
    start = process.start

    def fail(owner, archive):
        start(owner, archive)
        raise RuntimeError("partial start")

    process.start = fail
    with pytest.raises(ReaderError, match="before: partial start"):
        simulate(8844, process, process.request, [])
    assert [event for event, _ in process.events] == ["start", "stop"]


class StringAlias(str):
    pass


@pytest.mark.parametrize("when", ["request", "stop"])
def test_equal_non_plain_fingerprint_rejected(when):
    process = FakeProcess()
    original = getattr(process, when)

    def replace(*args):
        process.fingerprint = StringAlias(process.fingerprint)
        return original(*args)

    setattr(process, when, replace)
    with pytest.raises(ReaderError, match="before: archive changed"):
        simulate(8844, process, process.request, [])
    assert process.active is None
    assert not process.transcripts["second"].urls


@pytest.mark.parametrize("field", ["owner", "identity", "archive"])
def test_equal_replacement_requires_valid_fields(field):
    process = FakeProcess()

    def replace(instance, url):
        values = vars(instance).copy()
        values[field] = StringAlias(values[field])
        process.active = Serving(**values)
        return process.request(instance, url)

    with pytest.raises(ReaderError, match="before: refusing cleanup"):
        simulate(8844, process, replace, [])
    assert len(process.transcripts["first"].urls) == 1
    assert not any(event == "stop" for event, _ in process.events)


@pytest.mark.parametrize("when", ["mount", "request", "stop"])
def test_archive_drift_blocks_restart(when):
    process = FakeProcess()
    if when == "mount":
        start = process.start
        process.start = lambda owner, archive: start(owner, "wrong")

    def request(instance, url):
        if when == "request":
            process.fingerprint = "changed"
        return process.request(instance, url)

    def stop(instance):
        process.active = None
        process.fingerprint = "changed"

    if when == "stop":
        process.stop = stop
    with pytest.raises(ReaderError, match="before: archive changed"):
        simulate(8844, process, request, [])
    assert process.active is None
    assert not process.transcripts["second"].urls


@pytest.mark.parametrize("identity", ["first", "second"])
def test_unconfirmed_stop_blocks_pass(identity):
    process = FakeProcess()
    stop = process.stop
    process.stop = lambda instance: None if instance.identity == identity else stop(instance)
    with pytest.raises(ReaderError, match="stop unconfirmed"):
        simulate(8844, process, process.request, [])
    assert process.active.identity == identity


def test_stop_error_preserves_reader_failure():
    process = FakeProcess()
    process.transcripts["first"].negative = results(PATH)

    def stop(instance):
        raise RuntimeError("adapter failure")

    process.stop = stop
    with pytest.raises(ReaderError, match="before: stop failed: adapter failure") as failure:
        simulate(8844, process, process.request, [])
    assert "negative search hit" in str(failure.value.__cause__.__context__)
    assert not process.transcripts["second"].urls


def test_second_start_has_independent_poll_limit():
    process = FakeProcess()
    ready = process.ready

    def poll(instance):
        return ready(instance) and instance.identity == "first"

    process.ready = poll
    with pytest.raises(ReaderError, match="after: readiness exhausted"):
        simulate(8844, process, process.request, [], attempts=3)
    assert process.polls == 3
    assert not process.transcripts["second"].urls
    assert process.active is None
