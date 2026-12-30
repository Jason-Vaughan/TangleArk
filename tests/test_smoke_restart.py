"""Synthetic reader transcripts only. No live server or lifecycle operations."""

import dataclasses
import hashlib
import re
import runpy
import traceback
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


Exchange = reader["CapturedExchange"]
Capture = reader["ReaderCapture"]
replay = reader["replay_reader"]
FIRST = "a" * 32
SECOND = "b" * 32
REVISIT = html(f"<h1>{TITLE}</h1><p>Another copper-orchid beacon.</p>")


def capture(term, *, direct=False):
    steps = [
        (APP + PATH, Response(307, location=CONTENT + PATH)),
        (CONTENT + PATH, ARTICLE),
    ]
    if direct:
        steps.extend([(SEARCH, results(CONTENT + PATH)), (CONTENT + PATH, REVISIT)])
    else:
        steps.extend(
            [
                (SEARCH, results(PATH[1:] + "?via=search&amp;hit=1")),
                (APP + PATH + QUERY, Response(307, location=CONTENT + PATH + QUERY)),
                (CONTENT + PATH + QUERY, REVISIT),
            ]
        )
    steps.append((APP + f"/search?pattern={term}&books.name=tangleark_fixture", EMPTY))
    offset = "Z" if direct else "+00:00"
    return Capture(
        term,
        tuple(
            Exchange(url, response, f"2026-12-29T12:00:0{i}{offset}")
            for i, (url, response) in enumerate(steps)
        ),
    )


def observations(phase, steps):
    return [
        reader["Observation"](
            phase,
            step.timestamp,
            step.url,
            step.response.status,
            step.response.location,
            step.response.content_type,
            hashlib.sha256(step.response.body).hexdigest(),
            synthetic=True,
        )
        for step in steps
    ]


def test_replay_repeats_ordered_evidence_without_randomness(monkeypatch):
    def unexpected(*args):
        pytest.fail("replay generated a token")

    monkeypatch.setattr(reader["secrets"], "token_hex", unexpected)
    before, after = capture(FIRST), capture(SECOND, direct=True)
    expected = observations("before", before.exchanges) + observations("after", after.exchanges)
    evidence = []
    for count in (1, 2):
        replay(8844, before, after, evidence)
        assert evidence == expected * count


@pytest.mark.parametrize("port", [True, 0, 65536, 8844.0])
def test_replay_invalid_port(port):
    with pytest.raises(ReaderError, match="invalid port"):
        replay(port, capture(FIRST), capture(SECOND), [])


def assert_failure(bad, position, prefix, *, phase="before"):
    before, after = (bad, capture(SECOND)) if phase == "before" else (capture(FIRST), bad)
    expected = [] if phase == "before" else observations("before", before.exchanges)
    evidence = []
    with pytest.raises(ReaderError, match=rf"^{phase}: exchange {position}:") as raised:
        replay(8844, before, after, evidence)
    assert evidence == expected + observations(phase, prefix)
    return raised.value


@pytest.mark.parametrize("term", [None, FIRST, "B" * 32, "g" * 32, "b" * 31, SECOND + "\n"])
def test_replay_invalid_after_term(term):
    assert_failure(Capture(term, capture(SECOND).exchanges), 1, (), phase="after")


def test_replay_sequence_and_capture_shape():
    steps = capture(FIRST).exchanges
    assert_failure(None, 1, ())
    assert_failure(Capture(FIRST, list(steps)), 1, ())
    assert_failure(Capture(FIRST, (None, *steps)), 1, ())
    assert_failure(Capture(FIRST, steps[1:]), 1, ())
    assert_failure(Capture(FIRST, steps[:1] + steps[2:3] + steps[1:2] + steps[3:]), 2, steps[:1])
    assert_failure(Capture(FIRST, steps[:2] + steps[1:]), 3, steps[:2])
    assert_failure(Capture(FIRST, steps[:-1]), 6, steps[:-1])
    assert_failure(Capture(FIRST, steps + steps[:1]), 7, steps)


@pytest.mark.parametrize(
    "fields",
    [
        {"timestamp": "2026-12-29T12:00:00"},
        {"timestamp": "2026-12-29T12:00:00+01:00"},
        {"timestamp": "2026-02-30T12:00:00Z"},
        {"timestamp": StringAlias("2026-12-29T12:00:00Z")},
        {"url": StringAlias(CONTENT + PATH)},
        {"response": None},
        {"response": Response(True)},
        {"response": Response(200, bytearray(ARTICLE.body), "text/html")},
        {"response": Response(200, ARTICLE.body, StringAlias("text/html"))},
        {"response": Response(200, ARTICLE.body, "text/html", StringAlias(""))},
    ],
)
def test_replay_malformed_exchange_excluded_from_evidence(fields):
    steps = capture(FIRST).exchanges
    bad = (steps[0], dataclasses.replace(steps[1], **fields), *steps[2:])
    assert_failure(Capture(FIRST, bad), 2, steps[:1])


@pytest.mark.parametrize(
    ("index", "url"),
    [
        (2, SEARCH.split("&")[0]),
        (2, SEARCH + "&books.name=tangleark_fixture"),
        (2, SEARCH + "x"),
        (2, SEARCH.replace("copper", "silver")),
        (3, APP + PATH),
        (4, CONTENT + PATH + "?hit=1&via=search"),
        (5, SEARCH.replace("copper-orchid", FIRST)),
    ],
)
def test_replay_requires_exact_recorded_request(index, url):
    steps = list(capture(SECOND).exchanges)
    steps[index] = dataclasses.replace(steps[index], url=url)
    assert_failure(Capture(SECOND, tuple(steps)), index + 1, steps[:index], phase="after")


@pytest.mark.parametrize(
    ("index", "response"),
    [
        (0, Response(302, location=CONTENT + PATH)),
        (0, Response(307)),
        (0, Response(307, location=APP + PATH)),
        (0, Response(307, location=CONTENT.replace("8844", "8845") + PATH)),
        (0, Response(307, location=CONTENT + PATH + "/other")),
        (0, ARTICLE),
        (1, Response(307, location=CONTENT + PATH)),
        (1, Response(404)),
        (1, Response(200, b"<![bogus]>", "text/html")),
        (1, Response(200, ARTICLE.body, "text/plain")),
        (1, Response(200, b"\xff", "text/html")),
        (1, html("<p>")),
        (1, html("<h1>Other</h1><p>copper-orchid beacon</p>")),
        (2, EMPTY),
        (2, html('<ul class="results">' + f'<li><a href="{PATH}">{TITLE}</a></li>' * 2 + "</ul>")),
        (2, html(f'<ul class="results"><li><a href="{PATH}">Other</a></li></ul>')),
        (2, results("http://example.invalid" + PATH)),
        (2, results("/x/.." + PATH)),
        (2, results(PATH + "#other")),
        (2, html('<base href="/"><ul class="results"></ul>')),
        (3, Response(307, location=CONTENT + PATH)),
        (4, html(f"<h1>{TITLE}</h1>")),
        (5, html("")),
        (5, html('<template><ul class="results"></ul></template>')),
        (5, html('<ul class="results"><li></ul>')),
        (5, html(f'<ul class="results"></ul><a href="{PATH}">stray</a>')),
        (5, results(PATH)),
    ],
)
def test_replay_keeps_failing_response(index, response):
    steps = list(capture(FIRST).exchanges)
    steps[index] = dataclasses.replace(steps[index], response=response)
    error = assert_failure(Capture(FIRST, tuple(steps)), index + 1, steps[: index + 1])
    if response.body == b"<![bogus]>":
        assert str(error) in {
            "before: exchange 2: malformed HTML",
            "before: exchange 2: incomplete HTML body",
        }
        assert "bogus" not in "".join(traceback.format_exception(error))


@pytest.mark.parametrize("method", ["feed", "close"])
def test_replay_redacts_parser_assertion(monkeypatch, method):
    def fail_parser(*args):
        raise AssertionError("private-parser-token")

    monkeypatch.setattr(reader["Page"], method, fail_parser)
    before = capture(FIRST)
    error = assert_failure(before, 2, before.exchanges[:2])
    assert str(error) == "before: exchange 2: malformed HTML"
    assert "private-parser-token" not in "".join(traceback.format_exception(error))


def test_replay_checks_second_response_for_repeated_url():
    steps = list(capture(SECOND, direct=True).exchanges)
    steps[3] = dataclasses.replace(steps[3], response=Response(404))
    assert_failure(Capture(SECOND, tuple(steps)), 4, steps[:4], phase="after")


def test_replay_redacts_invalid_result_url():
    steps = list(capture(FIRST).exchanges)
    href = "http://[private-body-token]/content/tangleark_fixture/index.html"
    steps[2] = dataclasses.replace(steps[2], response=results(href))
    error = assert_failure(Capture(FIRST, tuple(steps)), 3, steps[:3])
    assert str(error) == "before: exchange 3: invalid capture data"
    assert "private-body-token" not in str(error)
    assert "private-body-token" not in "".join(traceback.format_exception(error))


record = reader["capture_reader"]
LIMIT = reader["MAX_BODY_BYTES"]


class Stream:
    """In-memory short reads with explicit close accounting."""

    def __init__(self, url, response, fault=None):
        self.url = url
        self.status = response.status
        self.content_type = response.content_type
        self.location = response.location
        self.body = response.body
        self.fault = fault
        self.sizes = []
        self.closes = 0

    def read(self, size):
        self.sizes.append(size)
        if self.fault == "read":
            raise TimeoutError("private-token")
        if self.fault == "type":
            return bytearray()
        count = min(64 * 1024, size)
        data, self.body = self.body[:count], self.body[count:]
        return data

    def close(self):
        self.closes += 1
        if self.fault == "close":
            raise ReaderError("private-token")


class Transport:
    """Record every attempted hop, including unexpected requests."""

    def __init__(self, origin="", fault=None):
        self.transcript = Transcript(origin)
        self.fault = fault
        self.calls = []
        self.streams = []

    def __call__(self, url, *, timeout, follow_redirects):
        self.calls.append((url, timeout, follow_redirects))
        if self.fault == "open":
            raise OSError("private-token")
        stream = Stream(url, self.transcript(url), self.fault)
        if self.fault == "followed":
            stream.url = CONTENT + PATH
        self.streams.append(stream)
        return stream


def test_capture_reader_round_trip():
    evidence = []
    first = Transport()
    second = Transport(CONTENT)
    before = record(8844, "before", first, evidence)
    after = record(8844, "after", second, evidence)
    for transport, phase in ((first, before), (second, after)):
        assert transport.calls == [(step.url, 5.0, False) for step in phase.exchanges]
        assert all(stream.closes == 1 for stream in transport.streams)
    assert len(before.exchanges) == 6
    assert len(after.exchanges) == 5
    repeated = []
    replay(8844, before, after, repeated)
    assert repeated == evidence


@pytest.mark.parametrize("port, phase", [(True, "before"), (65536, "after"), (8844, "other")])
def test_capture_rejects_bad_inputs_before_open(port, phase):
    transport = Transport()
    with pytest.raises(ReaderError):
        record(port, phase, transport, [])
    assert not transport.calls


@pytest.mark.parametrize("fault", ["open", "read", "type", "close", "followed"])
def test_capture_transport_failure(fault):
    transport = Transport(fault=fault)
    evidence = []
    with pytest.raises(ReaderError, match=r"^after: offline exchange failed$") as caught:
        record(8844, "after", transport, evidence)
    assert "private-token" not in "".join(traceback.format_exception(caught.value))
    assert transport.calls == [(APP + PATH, 5.0, False)]
    assert [s.closes for s in transport.streams] == ([] if fault == "open" else [1])
    assert evidence == []


@pytest.mark.parametrize("extra", [0, 1])
def test_capture_byte_limit_on_redirect(extra):
    transport = Transport()
    transport.transcript.responses[APP + PATH] = Response(
        307, b"x" * (LIMIT + extra), location=CONTENT + PATH
    )
    evidence = []
    if extra:
        with pytest.raises(ReaderError, match="offline exchange failed"):
            record(8844, "before", transport, evidence)
        assert len(transport.calls) == 1
        assert evidence == []
    else:
        assert len(record(8844, "before", transport, evidence).exchanges[0].response.body) == LIMIT
    stream = transport.streams[0]
    assert stream.closes == 1
    assert stream.sizes[0] == LIMIT + 1
    assert stream.sizes[-1] == 1


@pytest.mark.parametrize(
    "response",
    [
        Response(302, location=CONTENT + PATH),
        Response(307, location=CONTENT + PATH + "?private-token"),
        Response(307, location="http://elsewhere.invalid" + PATH),
        Response(307, location=123),
    ],
)
def test_capture_never_follows_unverified_redirect(response):
    transport = Transport()
    transport.transcript.responses[APP + PATH] = response
    with pytest.raises(ReaderError) as caught:
        record(8844, "before", transport, [])
    assert "private-token" not in str(caught.value)
    assert transport.calls == [(APP + PATH, 5.0, False)]
    assert transport.streams[0].closes == 1


@pytest.mark.parametrize(
    "href",
    [
        "http://localhost:8845" + PATH,
        "http://user@localhost:8844" + PATH,
        "http://[private-token]" + PATH,
        CONTENT + "/other",
        APP + "/../" + PATH[1:],
    ],
)
def test_capture_rejects_result_before_next_request(href):
    transport = Transport()
    transport.transcript.responses[SEARCH] = results(href)
    evidence = []
    with pytest.raises(ReaderError) as caught:
        record(8844, "before", transport, evidence)
    assert "private-token" not in "".join(traceback.format_exception(caught.value))
    assert [call[0] for call in transport.calls] == [APP + PATH, CONTENT + PATH, SEARCH]
    assert len(evidence) == 3
    assert all(stream.closes == 1 for stream in transport.streams)
