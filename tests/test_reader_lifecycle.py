"""Deterministic reader events. No listeners, probes, sleeps or system clocks."""

from unittest.mock import Mock

import pytest

from tangleark.reader_lifecycle import Opening, ReaderLifecycle, State


def stage():
    """Create one inert handle that confirms release by default."""
    handle = Mock()
    handle.close.return_value = True
    return handle


@pytest.fixture
def rig():
    """Model separate article and shell origins on one selected interface."""
    signals = dict(
        sharing_blocked=False,
        operation_interrupted=False,
        runtime_mode="online",
        setup_complete=True,
        local_ready=True,
        recovery_in_progress=False,
    )
    clock = Mock(return_value=1.0)
    owner = ReaderLifecycle(signals.copy, clock)
    stages = [stage() for _ in range(7)]
    plan = Opening("home", tuple(stages[:2]), tuple(stages[2:4]), stages[4], tuple(stages[5:]))
    return owner, signals, clock, plan, stages


@pytest.mark.parametrize("consent", [None, "", "guest", True])
def test_no_activation_without_local_confirmation(rig, consent):
    owner, _, _, plan, stages = rig
    assert owner.state == State.OFF
    assert owner.start(plan, confirmed_interface=consent) is None
    assert not any(item.activate.called for item in stages)


@pytest.mark.parametrize(
    "change",
    [
        {"runtime_mode": "offline"},
        {"setup_complete": False},
        {"sharing_blocked": True},
        {"operation_interrupted": True},
        {"local_ready": False},
        {"recovery_in_progress": True},
        {"local_ready": 1},
        {"runtime_mode": None},
    ],
)
def test_policy_before_first_step_and_reused_connection(rig, change):
    owner, signals, _, plan, stages = rig
    original = signals.copy()
    signals.update(change)
    assert owner.start(plan, confirmed_interface="home") is None
    assert not any(item.activate.called for item in stages)
    signals.update(original)
    gen = owner.start(plan, confirmed_interface="home")
    idle = stage()
    assert owner.attach(gen, idle, response=False)
    signals.update(change)
    response = stage()
    assert owner.attach(gen, response, response=True) is None
    response.activate.assert_not_called()
    idle.close.assert_called_once()
    assert owner.state == State.OFF


@pytest.mark.parametrize("index", range(7))
@pytest.mark.parametrize("failure", ["stop", "throw", "signal"])
def test_partial_start_cleanup(rig, index, failure):
    owner, signals, _, plan, stages = rig
    stages[index].activate.side_effect = {
        "stop": owner.stop,
        "throw": OSError(),
        "signal": lambda: signals.clear(),
    }[failure]
    assert owner.start(plan, confirmed_interface="home") is None
    assert owner.state == State.OFF
    for i, item in enumerate(stages):
        assert item.activate.call_count == item.close.call_count == int(i <= index)


def test_failed_closes_block_restart_and_retry_only_outstanding(rig):
    owner, _, _, plan, stages = rig
    gen = owner.start(plan, confirmed_interface="home")
    idle, response = stage(), stage()
    assert owner.attach(gen, idle, response=False)
    assert owner.attach(gen, response, response=True)
    response.close.side_effect = [OSError(), True]
    stages[-1].close.side_effect = [False, True]
    owner.stop()
    assert owner.state == State.UNCERTAIN
    assert owner.start(plan, confirmed_interface="home") is None
    for item in [idle, response, *stages]:
        item.close.assert_called_once()
    owner.stop()
    owner.stop()
    assert owner.state == State.OFF
    assert stages[-1].close.call_count == response.close.call_count == 2
    assert all(item.close.call_count == 1 for item in [idle, *stages[:-1]])


def test_revoked_open_with_failed_cleanup_and_reentry(rig):
    owner, _, _, plan, stages = rig

    def interrupt():
        owner.stop()
        assert owner.state == State.STOPPING
        assert owner.start(plan, confirmed_interface="home") is None

    stages[3].activate.side_effect = interrupt
    stages[3].close.side_effect = [OSError(), True]
    assert owner.start(plan, confirmed_interface="home") is None
    assert owner.state == State.UNCERTAIN
    owner.stop()
    assert owner.state == State.OFF


@pytest.mark.parametrize("when", [2.001, 0, float("nan"), float("inf"), True, None, OSError()])
def test_late_or_invalid_clock_before_next_byte(rig, when):
    owner, _, clock, plan, _ = rig
    gen = owner.start(plan, confirmed_interface="home")
    response, write = stage(), Mock()
    key = owner.attach(gen, response, response=True)
    clock.return_value = 1.9
    assert owner.send(gen, key, write)
    if isinstance(when, Exception):
        clock.side_effect = when
    else:
        clock.return_value = when
    assert not owner.send(gen, key, write)
    write.assert_called_once()
    response.close.assert_called_once()
    assert owner.state == State.OFF


def test_idle_deadline_and_fresh_consent(rig):
    owner, _, clock, plan, stages = rig
    gen = owner.start(plan, confirmed_interface="home")
    clock.return_value = 2.0
    assert owner.tick(gen)
    clock.return_value = 3.01
    assert not owner.tick(gen)
    assert owner.state == State.OFF
    assert all(item.close.call_count == 1 for item in stages)
    assert not owner.tick(gen)
    assert owner.start(plan, confirmed_interface=None) is None
    fresh = owner.start(plan, confirmed_interface="home")
    assert fresh != gen
    assert not owner.tick(gen)
    assert not owner.attach(gen, stage(), response=True)
    assert owner.tick(fresh)
    owner.stop()
    assert ReaderLifecycle(dict, clock).state == State.OFF
    assert all(item.activate.call_count == 2 for item in stages)


def test_response_completion_and_stop_during_write(rig):
    owner, _, _, plan, _ = rig
    gen = owner.start(plan, confirmed_interface="home")
    old, active, write = stage(), stage(), Mock()
    key = owner.attach(gen, old, response=True)
    assert owner.finish(gen, key)
    assert not owner.send(gen, key, write)
    key = owner.attach(gen, active, response=True)
    assert not owner.send(gen, key, owner.stop)
    assert not owner.send(gen, key, write)
    write.assert_not_called()
    old.close.assert_called_once()
    active.close.assert_called_once()
    assert owner.state == State.OFF


def test_callback_from_previous_owner_has_no_authority(rig):
    owner, signals, clock, plan, _ = rig
    old = owner.start(plan, confirmed_interface="home")
    owner.stop()
    restarted = ReaderLifecycle(signals.copy, clock)
    current = restarted.start(plan, confirmed_interface="home")
    assert not restarted.tick(old)
    assert not restarted.attach(old, stage(), response=True)
    assert restarted.tick(current)
    restarted.stop()


def test_close_acceptors_before_clients_even_on_interrupt(rig):
    owner, _, _, plan, stages = rig
    gen = owner.start(plan, confirmed_interface="home")
    client = stage()
    assert owner.attach(gen, client, response=False)
    events = []

    def interrupt():
        events.append("acceptor")
        raise KeyboardInterrupt

    stages[-1].close.side_effect = interrupt
    client.close.side_effect = lambda: events.append("client") or True
    with pytest.raises(BaseExceptionGroup):
        owner.stop()
    assert events == ["acceptor", "client"]
    assert owner.state == State.UNCERTAIN
    stages[-1].close.side_effect = None
    owner.stop()
    assert owner.state == State.OFF


@pytest.mark.parametrize("address", ["*", "0.0.0.0", "::", "[::]"])
def test_no_wildcard_even_if_confirmed(rig, address):
    owner, _, _, plan, stages = rig
    wildcard = Opening(address, plan.reservations, plan.bindings, plan.timer, plan.acceptors)
    assert owner.start(wildcard, confirmed_interface=address) is None
    assert not any(item.activate.called for item in stages)


@pytest.mark.parametrize("event", ["tick", "send"])
def test_mixed_precision_cannot_hide_a_missed_deadline(rig, event):
    owner, _, clock, plan, stages = rig
    clock.return_value = float(2**54)
    gen = owner.start(plan, confirmed_interface="home")
    response, write = stage(), Mock()
    key = owner.attach(gen, response, response=True)
    assert key is not None
    clock.return_value = 2**54 + 2
    if event == "tick":
        assert not owner.tick(gen)
    assert not owner.send(gen, key, write)
    write.assert_not_called()
    assert owner.state == State.OFF
    for item in [*stages, response]:
        item.close.assert_called_once()
    assert owner.start(plan, confirmed_interface=None) is None
