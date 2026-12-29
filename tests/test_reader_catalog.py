"""Offline catalog proof with inert stages, fresh local signals and a manual clock."""

import json
from unittest.mock import Mock

import pytest

from tangleark import reader_catalog as catalog
from tangleark.reader_catalog import CatalogClient, CatalogRecord, CatalogRequest, Outcome
from tangleark.reader_lifecycle import Opening, ReaderLifecycle, State

GET = CatalogRequest("GET", "/reader/v1/catalog")
FORBIDDEN = CatalogRequest("GET", "/settings")
BOOK = CatalogRecord("A1", 'Café "Atlas"')
ROWS = (BOOK,)
DATA = b'[{"id":"A1","label":"Caf\xc3\xa9 \\"Atlas\\""}]'


class Rig:
    """Run one real lifecycle with synthetic inputs only."""

    def __init__(self):
        self.signals = dict(
            sharing_blocked=False,
            operation_interrupted=False,
            runtime_mode="online",
            setup_complete=True,
            local_ready=True,
            recovery_in_progress=False,
        )
        self.clock = Mock(return_value=1.0)
        self.supply = Mock(side_effect=self.signals.copy)
        self.owner = ReaderLifecycle(self.supply, self.clock)
        self.stages = [Mock() for _ in range(4)]
        for stage in self.stages:
            stage.close.return_value = True
        reserve, bind, timer, accept = self.stages
        self.plan = Opening("home", (reserve,), (bind,), timer, (accept,))
        self.generation = None

    def start(self):
        """Complete a fresh local confirmation."""
        self.generation = self.owner.start(self.plan, confirmed_interface="home")
        assert self.generation is not None

    def client(self, *, role="shell", records=ROWS):
        """Supply the role and fixture independently of the request."""
        return CatalogClient(self.owner, self.generation, role=role, records=records)


@pytest.fixture
def rig():
    """Start a confirmed generation."""
    harness = Rig()
    harness.start()
    return harness


def test_off_failed_confirmation_restart_and_stale_client():
    harness = Rig()
    owner = harness.owner
    off = harness.client()
    assert off.request(GET) is Outcome.NO_OUTPUT
    assert owner.start(harness.plan, confirmed_interface="other") is None
    assert harness.client().request(GET) is Outcome.NO_OUTPUT
    harness.supply.assert_not_called()
    harness.start()
    old = harness.client()
    owner.stop()
    assert old.request(GET) is Outcome.NO_OUTPUT
    harness.start()
    assert old.request(GET) is off.request(GET) is Outcome.NO_OUTPUT
    old.disconnect()
    assert old.output == off.output == ()
    assert harness.client().request(GET) is Outcome.COMPLETE


def test_register_prepare_emit_release_and_replay(rig, monkeypatch):
    events = []
    callbacks = []
    owner = rig.owner
    attach, send, finish = owner.attach, owner.send, owner.finish

    def observe_attach(generation, handle, *, response):
        events.append("attach")
        handle.activate = lambda: events.append("activate")
        close = handle.close
        handle.close = lambda: events.append("close") or close()
        return attach(generation, handle, response=response)

    def observe_send(generation, key, step):
        callbacks.append((generation, key, step))
        events.append(step.__name__)
        return send(generation, key, step)

    def observe_finish(generation, key):
        events.append("finish")
        return finish(generation, key)

    monkeypatch.setattr(owner, "attach", observe_attach)
    monkeypatch.setattr(owner, "send", observe_send)
    monkeypatch.setattr(owner, "finish", observe_finish)
    client = rig.client()
    for _ in range(2):
        assert client.request(GET) is Outcome.COMPLETE
    assert (
        events
        == ["attach", "activate"] + ["attach", "activate", "prepare", "emit", "finish", "close"] * 2
    )
    assert callbacks[0][1] is callbacks[1][1]
    assert callbacks[2][1] is callbacks[3][1]
    assert callbacks[0][1] is not callbacks[2][1]
    events.clear()
    client.disconnect()
    client.disconnect()
    assert events == ["finish", "close"]
    assert client.request(GET) is Outcome.NO_OUTPUT
    owner.stop()
    rig.start()
    for generation, key, step in callbacks:
        assert not send(generation, key, step)
        assert not finish(generation, key)
        step()
    assert client.output == (DATA, DATA)
    assert owner.state == State.ON


def test_disconnect_during_response_releases_response_before_idle(rig, monkeypatch):
    client = rig.client()
    idle = client._idle.key
    encode = catalog._encode
    finish = Mock(wraps=rig.owner.finish)

    def disconnect(records):
        client.disconnect()
        return encode(records)

    monkeypatch.setattr(catalog, "_encode", disconnect)
    monkeypatch.setattr(rig.owner, "finish", finish)
    assert client.request(GET) is Outcome.NO_OUTPUT
    response_call, idle_call = finish.call_args_list
    assert response_call.args[1] is not idle
    assert idle_call.args == (rig.generation, idle)
    assert client.request(GET) is Outcome.NO_OUTPUT
    assert finish.call_count == 2
    assert rig.owner.state == State.ON


def test_no_external_dependencies_even_for_empty_catalog_or_controls(rig, monkeypatch):
    trap = Mock(side_effect=AssertionError("unexpected I/O"))
    with monkeypatch.context() as patch:
        for name in ("socket.socket", "subprocess.Popen", "builtins.open", "io.open", "time.sleep"):
            patch.setattr(name, trap)
        client = rig.client(records=())
        result = client.request(GET)
        refused = client.request(FORBIDDEN)
    trap.assert_not_called()
    assert result is Outcome.COMPLETE
    assert refused is Outcome.NO_OUTPUT
    assert client.output == (b"[]",)


class Lookalike(str):
    """String subclasses are outside the closed fixture schema."""


@pytest.mark.parametrize(
    ("role", "request_data"),
    [
        ("content", GET),
        (None, GET),
        (Lookalike("shell"), GET),
        ("shell", None),
        ("shell", {"method": "GET", "target": GET.target, "body": b"x"}),
        ("shell", {"method": "GET", "target": GET.target, "authorization": "private"}),
        ("shell", CatalogRequest(Lookalike("GET"), GET.target)),
        ("shell", CatalogRequest("get", GET.target)),
        ("shell", CatalogRequest("POST", GET.target)),
        ("shell", CatalogRequest("GET", Lookalike(GET.target))),
        ("shell", CatalogRequest("GET", b"/reader/v1/catalog")),
        ("shell", CatalogRequest("GET", GET.target + "?")),
        ("shell", CatalogRequest("GET", GET.target + "/")),
        ("shell", CatalogRequest("GET", "/reader/v1/%63atalog")),
        ("shell", CatalogRequest("GET", "https://example.invalid" + GET.target)),
        ("shell", CatalogRequest("GET", "/reader/v1/status")),
        ("shell", FORBIDDEN),
    ],
)
def test_unrecognized_route_retires_only_that_client(rig, monkeypatch, role, request_data):
    trap = Mock(side_effect=AssertionError)
    monkeypatch.setattr(catalog, "_encode", trap)
    client = rig.client(role=role)
    assert client.request(request_data) is Outcome.NO_OUTPUT
    assert client.request(GET) is Outcome.NO_OUTPUT
    trap.assert_not_called()
    assert client.output == ()
    assert rig.owner.state == State.ON


@pytest.mark.parametrize(
    "records",
    [
        [BOOK],
        tuple(CatalogRecord(str(i), "Title") for i in range(17)),
        (BOOK, BOOK),
        (BOOK, {"id": "B", "label": "Title", "settings": "private"}),
        (BOOK, CatalogRecord("", "Title")),
        (BOOK, CatalogRecord("B" * 33, "Title")),
        (BOOK, CatalogRecord("B-1", "Title")),
        (BOOK, CatalogRecord("é", "Title")),
        (BOOK, CatalogRecord(Lookalike("B"), "Title")),
        (BOOK, CatalogRecord(3, "Title")),
        *[
            (BOOK, CatalogRecord("B", bad))
            for bad in (
                "",
                " ",
                "é" * 65,
                "a" * 129,
                "a\nb",
                "\x7f",
                "\ud800",
                "\u202e",
                "<b>",
                "/control",
                "https://example.invalid",
                None,
                Lookalike("Title"),
            )
        ],
    ],
)
def test_malformed_snapshot_stops_without_partial_output(rig, records):
    client = rig.client(records=records)
    assert client.request(GET) is Outcome.NO_OUTPUT
    assert client.output == ()
    assert rig.owner.state == State.OFF


def test_empty_and_maximum_snapshots_and_independent_encoded_cap(rig, monkeypatch):
    empty = rig.client(records=())
    assert empty.request(GET) is Outcome.COMPLETE
    assert empty.output == (b"[]",)
    records = tuple(CatalogRecord(str(i).zfill(32), "é" * 64) for i in range(16))
    client = rig.client(records=records)
    assert client.request(GET) is Outcome.COMPLETE
    (data,) = client.output
    assert len(data) <= 8192
    assert json.loads(data) == [{"id": row.id, "label": row.label} for row in records]
    monkeypatch.setattr(catalog, "_MAX_BYTES", len(data) - 1)
    assert client.request(GET) is Outcome.NO_OUTPUT
    assert client.output == (data,)
    assert rig.owner.state == State.OFF


@pytest.mark.parametrize("target", [GET, FORBIDDEN])
@pytest.mark.parametrize("omit", [True, False])
@pytest.mark.parametrize(
    ("signal", "unsafe"),
    [
        ("sharing_blocked", True),
        ("operation_interrupted", True),
        ("runtime_mode", "offline"),
        ("setup_complete", False),
        ("local_ready", False),
        ("recovery_in_progress", True),
    ],
)
def test_policy_precedes_dispatch_on_reuse(rig, target, omit, signal, unsafe):
    client, idle = rig.client(), rig.client()
    assert client.request(GET) is Outcome.COMPLETE
    if omit:
        del rig.signals[signal]
    else:
        rig.signals[signal] = unsafe
    assert client.request(target) is Outcome.NO_OUTPUT
    assert client.output == (DATA,)
    assert idle.request(GET) is Outcome.NO_OUTPUT
    assert rig.owner.state == State.OFF
    for stage in rig.stages:
        stage.close.assert_called_once()


@pytest.mark.parametrize("fault", ["stop", "denied", "supply", "disconnect", "nested"])
def test_changes_between_preparation_and_emit(rig, monkeypatch, fault):
    client = rig.client()
    send = rig.owner.send
    attempts = []

    def interrupt(generation, key, step):
        result = send(generation, key, step)
        if step.__name__ == "prepare":
            assert result and not client.output
            if fault == "stop":
                rig.owner.stop()
            elif fault == "denied":
                rig.signals["sharing_blocked"] = True
            elif fault == "supply":
                rig.supply.side_effect = OSError()
            elif fault == "disconnect":
                client.disconnect()
            else:
                attempts.append(client.request(GET))
        return result

    monkeypatch.setattr(rig.owner, "send", interrupt)
    if fault == "nested":
        assert client.request(GET) is Outcome.COMPLETE
        assert attempts == [Outcome.NO_OUTPUT]
        assert client.output == (DATA,)
    else:
        assert client.request(GET) is Outcome.NO_OUTPUT
        assert client.output == ()
        assert rig.owner.state == (State.ON if fault == "disconnect" else State.OFF)


@pytest.mark.parametrize("when", [3.001, 1.0, float("nan"), None, True])
def test_only_a_timely_tick_renews_the_deadline(rig, when):
    client = rig.client()
    rig.clock.return_value = 2.0
    assert rig.owner.tick(rig.generation)
    rig.clock.return_value = 3.0
    assert client.request(GET) is Outcome.COMPLETE
    rig.clock.return_value = when
    assert client.request(GET) is Outcome.NO_OUTPUT
    assert client.output == (DATA,)
    assert rig.owner.state == State.OFF


@pytest.mark.parametrize("phase", ["prepare", "emit", "appended", "postcheck", "stop"])
def test_write_failures_distinguish_observed_append_without_retry(rig, monkeypatch, phase):
    client = rig.client()

    class Sink(list):
        def append(self, payload):
            if phase == "emit":
                raise OSError("private")
            super().append(payload)
            if phase == "appended":
                raise OSError("after append")
            if phase == "postcheck":
                rig.signals.clear()
            else:
                rig.owner.stop()

    client._output = Sink()
    if phase == "prepare":
        monkeypatch.setattr(catalog, "_encode", Mock(side_effect=ValueError("private")))
    wrote = phase in ("appended", "postcheck", "stop")
    assert client.request(GET) is (Outcome.FAILED_AFTER_APPEND if wrote else Outcome.NO_OUTPUT)
    assert rig.owner.state == State.OFF
    assert client.request(GET) is Outcome.NO_OUTPUT
    assert client.output == ((DATA,) if wrote else ())


def test_failed_response_release_blocks_restart_and_retries_only_cleanup(rig, monkeypatch):
    events = []
    rig.stages[-1].close.side_effect = lambda: events.append("acceptor") or True
    client = rig.client()
    idle_close = client._idle.close
    client._idle.close = lambda: events.append("idle") or idle_close()
    results = iter([False, 1, True])

    def close_response(handle):
        events.append("response")
        return next(results)

    monkeypatch.setattr(catalog._Handle, "close", close_response)
    assert client.request(GET) is Outcome.FAILED_AFTER_APPEND
    assert events == ["response", "acceptor", "response", "idle"]
    assert rig.owner.state == State.UNCERTAIN
    assert rig.owner.start(rig.plan, confirmed_interface="home") is None
    assert client.request(GET) is Outcome.NO_OUTPUT
    rig.owner.stop()
    assert events == ["response", "acceptor", "response", "idle", "response"]
    assert rig.owner.state == State.OFF
    rig.start()
    assert client.request(GET) is Outcome.NO_OUTPUT
    assert client.output == (DATA,)
    assert rig.owner.state == State.ON
