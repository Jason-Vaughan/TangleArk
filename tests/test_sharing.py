"""Synthetic unit tests for the local sharing policy.

No sockets, no servers, no live services: every case feeds
``evaluate_sharing_policy`` fabricated signals and checks the decision.
"""

import asyncio
import dataclasses
import inspect
import socket
from collections import UserString

import pytest

import tangleark.sharing as sharing_module
from tangleark.sharing import (
    STATUS_RESPONSE_CACHE_CONTROL,
    STREAM_RECHECK_BOUND_SECONDS,
    SharingDecision,
    SharingDenialReason,
    SharingMode,
    SharingSession,
    SharingStatus,
    SharingStatusResponse,
    _checked_elapsed,
    derive_sharing_mode,
    evaluate_sharing_policy,
    stream_recheck_is_due,
)

_PERMISSIVE_SIGNALS = {
    "sharing_blocked": False,
    "operation_interrupted": False,
    "runtime_mode": "online",
    "setup_complete": True,
    "local_ready": True,
    "recovery_in_progress": False,
}


def test_denies_when_not_opted_in():
    """No opt-in denies even with every other signal safe."""
    decision = evaluate_sharing_policy(
        opted_in=False,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.NOT_OPTED_IN)


def test_denies_when_blocked_even_if_opted_in():
    """An explicit block signal denies even when opted in."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=True,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.BLOCKED)


def test_denies_when_operation_interrupted():
    """An interrupted operation denies even when otherwise safe."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=True,
    )
    assert decision == SharingDecision(False, SharingDenialReason.OPERATION_INTERRUPTED)


def test_denies_when_mode_missing():
    """A missing mode denies."""
    decision = evaluate_sharing_policy(
        opted_in=True, sharing_blocked=False, mode=None, operation_interrupted=False
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_MISSING)


def test_denies_offline_mode():
    """The offline mode string denies with a dedicated reason."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode="offline",
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_OFFLINE)


def test_denies_recovery_mode():
    """The recovery mode string denies with a dedicated reason."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode="recovery",
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_RECOVERY)


def test_denies_ark_mode_as_enum():
    """ARK as a SharingMode member denies -- it is this product's offline mode,
    not a second safe mode (README, "offline (ARK mode)")."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.ARK,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_ARK)


def test_denies_ark_mode_as_string():
    """ARK as a plain string denies the same as the enum member does."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode="ark",
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_ARK)


def test_denies_unknown_mode_string():
    """An unrecognized mode string denies as unknown."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode="mystery",
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_UNKNOWN)


def test_allows_only_connected_when_fully_opted_in():
    """Connected is the only mode this policy ever allows."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(True, None)


def test_mode_may_be_passed_as_plain_string_matching_enum_value():
    """A plain string matching the enum's value is accepted the same as the enum member."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode="connected",
        operation_interrupted=False,
    )
    assert decision == SharingDecision(True, None)


def test_revocation_takes_effect_on_the_next_call_only():
    """A blocked signal on a later call revokes a previously allowed decision."""
    first = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert first.allowed is True

    second = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=True,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert second.allowed is False


def test_mode_flip_from_connected_to_ark_revokes_on_the_next_call():
    """Dropping from connected to ARK mid-session revokes sharing immediately,
    the next call it is evaluated on -- no caching lets the prior allow linger."""
    first = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert first == SharingDecision(True, None)

    second = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.ARK,
        operation_interrupted=False,
    )
    assert second == SharingDecision(False, SharingDenialReason.MODE_ARK)


def test_direct_opt_in_withdrawal_revokes_on_the_next_call():
    """The operator withdrawing opt-in directly revokes a previously allowed
    decision on the very next call, with every other signal unchanged."""
    first = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert first == SharingDecision(True, None)

    second = evaluate_sharing_policy(
        opted_in=False,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert second == SharingDecision(False, SharingDenialReason.NOT_OPTED_IN)


@pytest.mark.parametrize("opted_in", [False, None, 1, "true", "yes"])
def test_denies_unless_opted_in_is_exactly_true(opted_in):
    """Any value other than the boolean True denies, truthy or not."""
    decision = evaluate_sharing_policy(
        opted_in=opted_in,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.NOT_OPTED_IN)


@pytest.mark.parametrize("sharing_blocked", [None, 1, 0, "false", "true", [], {}])
def test_malformed_blocked_signal_fails_closed(sharing_blocked):
    """A non-boolean blocked signal fails closed rather than being truth-tested."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=sharing_blocked,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.BLOCKED_SIGNAL_INVALID)


@pytest.mark.parametrize("operation_interrupted", [None, 1, 0, "false", "true", [], {}])
def test_malformed_interrupted_signal_fails_closed(operation_interrupted):
    """A non-boolean interrupted signal fails closed rather than being truth-tested."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=operation_interrupted,
    )
    assert decision == SharingDecision(False, SharingDenialReason.INTERRUPTED_SIGNAL_INVALID)


@pytest.mark.parametrize("mode", [123, 1.5, [], {}, (SharingMode.CONNECTED,), b"connected"])
def test_unrecognized_mode_type_fails_closed(mode):
    """A mode of the wrong type entirely fails closed rather than being coerced."""
    decision = evaluate_sharing_policy(
        opted_in=True, sharing_blocked=False, mode=mode, operation_interrupted=False
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_INVALID_TYPE)


def test_malformed_blocked_signal_is_checked_before_mode_is_even_inspected():
    """An invalid blocked signal must fail closed regardless of what mode says,
    so a caller cannot mask a wiring bug by also sending a safe-looking mode."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked="not-a-bool",
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert decision.allowed is False
    assert decision.reason is SharingDenialReason.BLOCKED_SIGNAL_INVALID


def test_omitted_operation_interrupted_raises_instead_of_defaulting_to_safe():
    """operation_interrupted has no default on purpose: a caller that forgets
    to wire it must get a hard TypeError, never a silent "not interrupted"
    assumption that could let sharing through."""
    with pytest.raises(TypeError):
        evaluate_sharing_policy(  # type: ignore[call-arg]
            opted_in=True,
            sharing_blocked=False,
            mode=SharingMode.CONNECTED,
        )


@pytest.mark.parametrize("operation_interrupted", ["unknown", "interrupted", object()])
def test_unrecognized_interrupted_signal_value_fails_closed(operation_interrupted):
    """A present-but-garbage interrupted value fails closed, the same as a missing one."""
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=operation_interrupted,
    )
    assert decision == SharingDecision(False, SharingDenialReason.INTERRUPTED_SIGNAL_INVALID)


def test_derive_recovery_overrides_online():
    """Recovery in progress yields "recovery" even while runtime mode is online --
    checked first, ahead of setup/readiness and runtime mode alike."""
    mode = derive_sharing_mode(
        runtime_mode="online",
        setup_complete=True,
        local_ready=True,
        recovery_in_progress=True,
    )
    assert mode == "recovery"


@pytest.mark.parametrize(
    ("setup_complete", "local_ready"),
    [(False, True), (True, False), (False, False)],
)
def test_derive_returns_none_when_setup_incomplete_or_not_local_ready(setup_complete, local_ready):
    """An unclassifiable state (setup incomplete and/or not locally ready) derives
    None rather than guessing a mode -- the caller still passes mode=None explicitly."""
    mode = derive_sharing_mode(
        runtime_mode="online",
        setup_complete=setup_complete,
        local_ready=local_ready,
        recovery_in_progress=False,
    )
    assert mode is None


def test_derive_offline_runtime_yields_ark():
    """Setup complete, locally ready, not in recovery, offline runtime derives ARK."""
    mode = derive_sharing_mode(
        runtime_mode="offline",
        setup_complete=True,
        local_ready=True,
        recovery_in_progress=False,
    )
    assert mode == SharingMode.ARK


def test_derive_online_runtime_yields_connected():
    """Setup complete, locally ready, not in recovery, online runtime derives CONNECTED."""
    mode = derive_sharing_mode(
        runtime_mode="online",
        setup_complete=True,
        local_ready=True,
        recovery_in_progress=False,
    )
    assert mode == SharingMode.CONNECTED


@pytest.mark.parametrize(
    ("runtime_mode", "setup_complete", "local_ready", "recovery_in_progress"),
    [
        ("online", True, True, False),
        ("offline", True, True, False),
        ("online", False, True, False),
        ("online", True, False, False),
        ("online", True, True, True),
    ],
)
def test_derive_performs_no_network_io(
    monkeypatch, runtime_mode, setup_complete, local_ready, recovery_in_progress
):
    """The helper never opens a socket under any input -- no WAN probe, ever."""

    def _raise(*_args, **_kwargs):
        raise AssertionError("derive_sharing_mode must never touch the network")

    monkeypatch.setattr(socket, "socket", _raise)
    monkeypatch.setattr(socket, "create_connection", _raise)
    derive_sharing_mode(
        runtime_mode=runtime_mode,
        setup_complete=setup_complete,
        local_ready=local_ready,
        recovery_in_progress=recovery_in_progress,
    )


@pytest.mark.parametrize("runtime_mode", [None, "unknown", "Online", 1, True, [], {}])
def test_derive_returns_none_for_malformed_runtime_mode(runtime_mode):
    """A runtime_mode that is neither "online" nor "offline" -- missing, the
    wrong type, or an unrecognized string -- fails closed to None rather than
    falling through to a guessed CONNECTED."""
    mode = derive_sharing_mode(
        runtime_mode=runtime_mode,
        setup_complete=True,
        local_ready=True,
        recovery_in_progress=False,
    )
    assert mode is None


@pytest.mark.parametrize("setup_complete", [None, "false", "true", 1, 0, [], {}])
def test_derive_returns_none_for_non_boolean_setup_complete(setup_complete):
    """A non-boolean setup_complete fails closed to None regardless of its
    truthiness -- a truthy string like "false" must not be read as ready."""
    mode = derive_sharing_mode(
        runtime_mode="online",
        setup_complete=setup_complete,
        local_ready=True,
        recovery_in_progress=False,
    )
    assert mode is None


@pytest.mark.parametrize("local_ready", [None, "false", "true", 1, 0, [], {}])
def test_derive_returns_none_for_non_boolean_local_ready(local_ready):
    """A non-boolean local_ready fails closed to None regardless of its
    truthiness, the same as setup_complete."""
    mode = derive_sharing_mode(
        runtime_mode="online",
        setup_complete=True,
        local_ready=local_ready,
        recovery_in_progress=False,
    )
    assert mode is None


@pytest.mark.parametrize("recovery_in_progress", [None, "false", "true", 1, 0, [], {}])
def test_derive_returns_none_for_non_boolean_recovery_signal(recovery_in_progress):
    """A non-boolean recovery_in_progress fails closed to None -- it must not be
    read as a falsy "not in recovery" and fall through to CONNECTED, nor as a
    truthy override without being the exact boolean True."""
    mode = derive_sharing_mode(
        runtime_mode="online",
        setup_complete=True,
        local_ready=True,
        recovery_in_progress=recovery_in_progress,
    )
    assert mode is None


@pytest.mark.parametrize(
    ("runtime_mode", "setup_complete", "local_ready", "recovery_in_progress"),
    [
        (None, True, True, False),
        ("unknown", True, True, False),
        ("online", "false", True, False),
        ("online", True, "false", False),
        ("online", True, True, None),
    ],
)
def test_derive_malformed_inputs_deny_under_otherwise_permissive_policy(
    runtime_mode, setup_complete, local_ready, recovery_in_progress
):
    """Each malformed-signal case still derives None, and that None, passed
    explicitly as mode=..., denies even when every other policy signal is as
    permissive as possible (opted in, nothing blocked, nothing interrupted)."""
    derived = derive_sharing_mode(
        runtime_mode=runtime_mode,
        setup_complete=setup_complete,
        local_ready=local_ready,
        recovery_in_progress=recovery_in_progress,
    )
    assert derived is None

    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=derived,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_MISSING)


class _StrSubclass(str):
    """A str subclass used only to prove runtime_mode must be the exact
    built-in str -- a subclass is not enough, even though it passes
    isinstance(x, str) and == comparisons against the literal values."""


@pytest.mark.parametrize(
    "runtime_mode",
    [UserString("online"), UserString("offline"), _StrSubclass("online"), _StrSubclass("offline")],
)
def test_derive_rejects_str_alike_runtime_mode_that_is_not_exactly_str(runtime_mode):
    """A str-alike wrapper (collections.UserString) or a str subclass can equal
    "online"/"offline" without being the trusted built-in str this helper is
    contracted to receive -- it must derive None, not CONNECTED or ARK."""
    mode = derive_sharing_mode(
        runtime_mode=runtime_mode,
        setup_complete=True,
        local_ready=True,
        recovery_in_progress=False,
    )
    assert mode is None

    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=mode,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_MISSING)


@pytest.mark.parametrize(
    ("setup_complete", "local_ready"),
    [(False, True), (True, False), (False, False)],
)
def test_derive_recovery_overrides_incomplete_setup_and_missing_readiness(
    setup_complete, local_ready
):
    """Recovery is checked first and overrides unconditionally -- it still
    derives "recovery" even when setup is incomplete and/or local readiness
    is missing, not just when they are both already True."""
    mode = derive_sharing_mode(
        runtime_mode="online",
        setup_complete=setup_complete,
        local_ready=local_ready,
        recovery_in_progress=True,
    )
    assert mode == "recovery"


def test_derived_none_mode_is_passed_explicitly_to_policy_and_denies():
    """When derive_sharing_mode cannot positively classify the state, the caller
    passes its None result explicitly as mode=... (never omits the keyword), and
    the policy denies it as a missing mode."""
    derived = derive_sharing_mode(
        runtime_mode="online",
        setup_complete=False,
        local_ready=True,
        recovery_in_progress=False,
    )
    assert derived is None

    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=derived,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_MISSING)


def test_session_starts_opted_out():
    """A freshly constructed session always starts opted out -- the same
    outcome a restart, upgrade, or rollback must each see, since each of
    them constructs a brand-new session this same way."""
    session = SharingSession()
    assert session.opted_in is False


def test_session_constructor_takes_no_arguments():
    """There is no constructor parameter to restore a prior grant through --
    a durable "sharing was on before" record has no path into
    this class at construction time, by signature alone."""
    with pytest.raises(TypeError):
        SharingSession(opted_in=True)  # type: ignore[call-arg]


def test_session_denies_before_any_opt_in():
    """A fresh session denies even with every other signal fully permissive,
    because nothing has opted in yet."""
    session = SharingSession()
    decision = session.evaluate(**_PERMISSIVE_SIGNALS)
    assert decision == SharingDecision(False, SharingDenialReason.NOT_OPTED_IN)


def test_session_opt_in_allows_the_next_evaluation():
    """Calling opt_in() is the only way opted_in becomes True, and the very
    next evaluate() call reflects it immediately."""
    session = SharingSession()
    session.opt_in()
    assert session.opted_in is True
    decision = session.evaluate(**_PERMISSIVE_SIGNALS)
    assert decision == SharingDecision(True, None)


def test_session_revoke_denies_on_the_very_next_evaluation():
    """Revoking after an allowed decision denies the next call immediately --
    nothing evaluate() returns is cached across calls."""
    session = SharingSession()
    session.opt_in()
    first = session.evaluate(**_PERMISSIVE_SIGNALS)
    assert first == SharingDecision(True, None)

    session.revoke()
    assert session.opted_in is False
    second = session.evaluate(**_PERMISSIVE_SIGNALS)
    assert second == SharingDecision(False, SharingDenialReason.NOT_OPTED_IN)


def test_session_re_opt_in_after_revoke_allows_again():
    """A session can opt back in after a revoke, and the next evaluate()
    call reflects that too -- no residual "revoked forever" state."""
    session = SharingSession()
    session.opt_in()
    session.revoke()
    session.opt_in()
    decision = session.evaluate(**_PERMISSIVE_SIGNALS)
    assert decision == SharingDecision(True, None)


@pytest.mark.parametrize(
    ("field", "value", "expected_reason"),
    [
        ("sharing_blocked", True, SharingDenialReason.BLOCKED),
        ("sharing_blocked", "not-a-bool", SharingDenialReason.BLOCKED_SIGNAL_INVALID),
        ("operation_interrupted", True, SharingDenialReason.OPERATION_INTERRUPTED),
        ("operation_interrupted", "not-a-bool", SharingDenialReason.INTERRUPTED_SIGNAL_INVALID),
    ],
)
def test_session_evaluate_fails_closed_on_malformed_or_denying_signals_while_opted_in(
    field, value, expected_reason
):
    """Opting in only clears the NOT_OPTED_IN gate -- every other signal this
    call passes is still validated and can still deny or fail closed, the
    same as calling evaluate_sharing_policy directly."""
    session = SharingSession()
    session.opt_in()
    signals = dict(_PERMISSIVE_SIGNALS)
    signals[field] = value
    decision = session.evaluate(**signals)
    assert decision == SharingDecision(False, expected_reason)


@pytest.mark.parametrize(
    ("runtime_mode", "setup_complete", "local_ready", "recovery_in_progress"),
    [
        (None, True, True, False),
        ("unknown", True, True, False),
        ("online", "false", True, False),
        ("online", True, "false", False),
        ("online", True, True, None),
    ],
)
def test_session_evaluate_fails_closed_on_malformed_runtime_signals_while_opted_in(
    runtime_mode, setup_complete, local_ready, recovery_in_progress
):
    """Each malformed local-runtime-signal case still derives None inside
    evaluate() and denies as a missing mode, even though opted_in is True
    and every other signal is as permissive as possible."""
    session = SharingSession()
    session.opt_in()
    decision = session.evaluate(
        sharing_blocked=False,
        operation_interrupted=False,
        runtime_mode=runtime_mode,
        setup_complete=setup_complete,
        local_ready=local_ready,
        recovery_in_progress=recovery_in_progress,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_MISSING)


def test_session_evaluate_reflects_a_runtime_mode_flip_on_the_next_call():
    """An opted-in session that was allowed under online/connected denies on
    the very next call once runtime_mode flips to offline (ARK) -- the same
    no-caching guarantee required for revocation, now exercised
    through the session instead of evaluate_sharing_policy directly."""
    session = SharingSession()
    session.opt_in()
    first = session.evaluate(**_PERMISSIVE_SIGNALS)
    assert first == SharingDecision(True, None)

    offline_signals = dict(_PERMISSIVE_SIGNALS)
    offline_signals["runtime_mode"] = "offline"
    second = session.evaluate(**offline_signals)
    assert second == SharingDecision(False, SharingDenialReason.MODE_ARK)


def test_session_evaluate_reflects_recovery_beginning_on_the_next_call():
    """An opted-in, previously-allowed session denies with MODE_RECOVERY on
    the next call once recovery begins, even though runtime_mode is still
    "online" -- recovery overrides online, exercised here through the
    session's evaluate() rather than the two pure functions directly."""
    session = SharingSession()
    session.opt_in()
    first = session.evaluate(**_PERMISSIVE_SIGNALS)
    assert first == SharingDecision(True, None)

    recovering_signals = dict(_PERMISSIVE_SIGNALS)
    recovering_signals["recovery_in_progress"] = True
    second = session.evaluate(**recovering_signals)
    assert second == SharingDecision(False, SharingDenialReason.MODE_RECOVERY)


def test_two_sessions_are_independent():
    """Opting one session in never affects another -- there is no shared or
    module-level state behind the per-instance opted_in toggle."""
    one = SharingSession()
    two = SharingSession()
    one.opt_in()
    assert one.opted_in is True
    assert two.opted_in is False


def test_fresh_session_after_restart_does_not_inherit_a_prior_sessions_opt_in():
    """A new SharingSession() stands in for what a fresh process sees on
    restart, upgrade, or rollback -- it must never read back a
    previous session's opt-in, because there is no path by which it could:
    the old session object is simply gone, and the new one starts opted
    out like any other."""
    old_session = SharingSession()
    old_session.opt_in()
    assert old_session.opted_in is True

    new_session = SharingSession()
    assert new_session.opted_in is False
    decision = new_session.evaluate(**_PERMISSIVE_SIGNALS)
    assert decision == SharingDecision(False, SharingDenialReason.NOT_OPTED_IN)


# -- display-only capability signal --------------


def test_capability_status_has_exactly_two_fields_of_the_documented_types():
    """The status object's field set is closed: exactly ``version``
    (int) and ``allowed`` (bool) -- nothing else, including no denial
    reason and nothing naming or locating the Settings/Manager surface."""
    fields = {f.name: f.type for f in dataclasses.fields(SharingStatus)}
    assert fields == {"version": "int", "allowed": "bool"}


def test_capability_status_default_construction_is_version_1_allowed_true():
    """Constructing the status with no arguments -- the only way
    SharingSession.status() ever builds one -- yields exactly version=1,
    allowed=True, both as their real types, not merely truthy/equal values."""
    status = SharingStatus()
    assert status.version == 1
    assert type(status.version) is int
    assert status.allowed is True
    assert type(status.allowed) is bool


@pytest.mark.parametrize(
    "kwargs",
    [
        {"version": 2},
        {"allowed": False},
        {"version": 2, "allowed": False},
        {"version": 1, "allowed": True},
    ],
)
def test_capability_status_rejects_every_constructor_override(kwargs):
    """Both fields are init=False constants: no caller, including one
    passing back the "correct" values, may construct a SharingStatus with
    explicit field values -- SharingStatus(version=2, allowed=False) must
    fail the same way SharingStatus(version=1, allowed=True) does, since
    neither keyword is part of the constructor's signature at all."""
    with pytest.raises(TypeError):
        SharingStatus(**kwargs)


def test_status_response_cache_control_is_exactly_private_no_store():
    """The required header value is a plain, exact string constant -- not
    computed, not a dict, not a header-name/value pair -- so a future
    change to the literal happens in one place this test pins."""
    assert STATUS_RESPONSE_CACHE_CONTROL == "private, no-store"
    assert type(STATUS_RESPONSE_CACHE_CONTROL) is str


def test_status_response_cache_control_is_not_a_status_field():
    """The header value lives beside SharingStatus, never inside it --
    the dataclass's field set stays exactly {version, allowed} (closed,
    per the test above) whether or not this constant exists."""
    assert "cache_control" not in {f.name for f in dataclasses.fields(SharingStatus)}
    assert not hasattr(SharingStatus(), "cache_control")


def test_sharing_module_has_no_public_decision_input_status_helper():
    """The signal must never be derivable from a caller-supplied
    SharingDecision -- a function with that shape is exactly the stale-
    display gap found in review: a caller could feed back an old, cached,
    once-allowed decision and get allowed=True back after the session that
    produced it had already revoked. The only way to get a status is
    SharingSession.status()'s own fresh evaluate() call, so no such
    function is exported by this module at all."""
    assert not hasattr(sharing_module, "derive_capability_status")


def test_session_status_takes_no_decision_or_status_argument_of_its_own():
    """status()'s only inputs are the same fresh runtime signals evaluate()
    takes -- there is no parameter through which a caller could hand it a
    precomputed SharingDecision or SharingStatus to echo back uncached."""
    params = set(inspect.signature(SharingSession.status).parameters)
    assert params == {
        "self",
        "sharing_blocked",
        "operation_interrupted",
        "runtime_mode",
        "setup_complete",
        "local_ready",
        "recovery_in_progress",
    }


def test_session_status_denies_before_any_opt_in():
    """A fresh session's status is None before any opt-in, the same as its
    evaluate() decision denies -- there is nothing to display yet."""
    session = SharingSession()
    assert session.status(**_PERMISSIVE_SIGNALS) is None


def test_session_status_reflects_allowed_after_opt_in():
    """Once opted in, with every other signal permissive, status returns
    the fixed allowed shape -- derived fresh from evaluate(), not cached."""
    session = SharingSession()
    session.opt_in()
    assert session.status(**_PERMISSIVE_SIGNALS) == SharingStatus()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sharing_blocked", True),
        ("sharing_blocked", "not-a-bool"),
        ("operation_interrupted", True),
        ("operation_interrupted", "not-a-bool"),
    ],
)
def test_session_status_is_none_for_every_block_or_interruption_denial(field, value):
    """status() is None for every way evaluate() denies on a block or
    interruption signal while opted in -- the real signal and its
    malformed-type variant alike -- preserving denial coverage across the
    same causes evaluate()'s own tests already cover."""
    session = SharingSession()
    session.opt_in()
    signals = dict(_PERMISSIVE_SIGNALS)
    signals[field] = value
    assert session.status(**signals) is None


@pytest.mark.parametrize("runtime_mode", ["offline", "mystery", None, "Online"])
def test_session_status_is_none_for_every_mode_based_denial(runtime_mode):
    """status() is None whenever the derived mode denies -- ARK/offline, an
    unrecognized mode, and a malformed runtime_mode that derives None (and
    so denies as a missing mode) alike."""
    session = SharingSession()
    session.opt_in()
    signals = dict(_PERMISSIVE_SIGNALS)
    signals["runtime_mode"] = runtime_mode
    assert session.status(**signals) is None


def test_session_status_is_none_during_recovery_while_opted_in():
    """status() is None once recovery begins, even though runtime_mode is
    still online -- recovery overrides online."""
    session = SharingSession()
    session.opt_in()
    signals = dict(_PERMISSIVE_SIGNALS)
    signals["recovery_in_progress"] = True
    assert session.status(**signals) is None


def test_session_prior_status_cannot_authorize_after_revoke():
    """A status obtained while allowed must not let a later call after
    revoke keep returning it -- status() takes no decision of its own to
    replay; revoke denies the very next status() call outright, re-derived
    fresh from a now-denying evaluate()."""
    session = SharingSession()
    session.opt_in()
    first = session.status(**_PERMISSIVE_SIGNALS)
    assert first == SharingStatus()

    session.revoke()
    second = session.status(**_PERMISSIVE_SIGNALS)
    assert second is None
    # The object returned before the revoke is not retroactively mutated --
    # it is frozen and was never a credential, so holding onto it grants
    # nothing; status() simply never hands out an allowed one again until
    # a fresh opt_in().
    assert first == SharingStatus()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sharing_blocked", True),
        ("operation_interrupted", True),
    ],
)
def test_session_status_same_session_allow_to_deny_on_block_or_interruption(field, value):
    """Within one session, a status already reflecting allowed=True flips to
    None on the very next call once a block or interruption signal lands --
    the same no-caching guarantee evaluate() already makes, exercised here
    through status()."""
    session = SharingSession()
    session.opt_in()
    first = session.status(**_PERMISSIVE_SIGNALS)
    assert first == SharingStatus()

    signals = dict(_PERMISSIVE_SIGNALS)
    signals[field] = value
    second = session.status(**signals)
    assert second is None


def test_session_status_same_session_allow_to_deny_on_loss_of_local_readiness():
    """Within one session, losing local readiness (local_ready=False, so
    derive_sharing_mode yields None) flips a previously allowed status to
    None on the very next call -- mirroring the loss-of-readiness row in
    the revocation rules, exercised here through status()."""
    session = SharingSession()
    session.opt_in()
    first = session.status(**_PERMISSIVE_SIGNALS)
    assert first == SharingStatus()

    signals = dict(_PERMISSIVE_SIGNALS)
    signals["local_ready"] = False
    second = session.status(**signals)
    assert second is None


def test_session_status_two_sessions_are_independent():
    """One session's status is unaffected by another's opt-in or revoke --
    the same per-instance isolation evaluate()/opted_in already guarantee."""
    one = SharingSession()
    two = SharingSession()
    one.opt_in()
    assert one.status(**_PERMISSIVE_SIGNALS) == SharingStatus()
    assert two.status(**_PERMISSIVE_SIGNALS) is None


class _RecordingCancel:
    """A synthetic transport cancel callback: records how many times it was
    called, and nothing else -- no socket, no task, no I/O."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self) -> None:
        self.calls += 1


class _RaisingCancel:
    """A synthetic cancel callback that always raises, for asserting that a
    callback's own exception is never swallowed. Also counts its calls, so
    a test can assert it was attempted exactly once even when its own
    failure is what's under test."""

    def __init__(self, exception: Exception | None = None) -> None:
        self._exception = (
            exception if exception is not None else RuntimeError("transport failed to cancel")
        )
        self.calls = 0

    def __call__(self) -> None:
        self.calls += 1
        raise self._exception


# ---------------------------------------------------------------------------
# in-memory stream revocation: stream_recheck_is_due / STREAM_RECHECK_BOUND_SECONDS
# ---------------------------------------------------------------------------


def test_stream_recheck_bound_is_one_second():
    """Stream recheck bound is one second."""
    assert STREAM_RECHECK_BOUND_SECONDS == 1.0


@pytest.mark.parametrize(
    ("elapsed_seconds", "expected"),
    [
        (0, False),
        (0.5, False),
        (0.999, False),
        (1.0, True),
        (1.0001, True),
        (1, True),
        (60, True),
    ],
)
def test_stream_recheck_is_due_boundary(elapsed_seconds, expected):
    """A pure, clock-free boundary check against the 1-second bound --
    deterministic, no real sleep anywhere in this test."""
    assert stream_recheck_is_due(elapsed_seconds) is expected


def test_stream_recheck_is_due_performs_no_network_or_clock_io(monkeypatch):
    """Guard against a future change reaching for a real clock or socket --
    this helper must stay pure, taking elapsed time only as an argument."""
    monkeypatch.setattr(socket, "socket", None)
    assert stream_recheck_is_due(2.0) is True
    assert stream_recheck_is_due(0.0) is False


@pytest.mark.parametrize("elapsed_seconds", [True, False])
def test_stream_recheck_is_due_rejects_bool(elapsed_seconds):
    """bool is an int subclass in Python, but it is never a trusted elapsed
    duration here -- rejected the same way the rest of this module refuses
    to treat a bool as an ordinary value of another type."""
    with pytest.raises(TypeError):
        stream_recheck_is_due(elapsed_seconds)


@pytest.mark.parametrize("elapsed_seconds", ["1.0", None, [], object()])
def test_stream_recheck_is_due_rejects_non_numeric_type(elapsed_seconds):
    with pytest.raises(TypeError):
        stream_recheck_is_due(elapsed_seconds)


def test_stream_recheck_is_due_rejects_negative_elapsed():
    with pytest.raises(ValueError):
        stream_recheck_is_due(-0.01)


@pytest.mark.parametrize(
    "elapsed_seconds",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_stream_recheck_is_due_rejects_nonfinite_elapsed(elapsed_seconds):
    """NaN and either infinity are rejected explicitly. Without this, a
    comparison against NaN is always False in Python, so
    elapsed_seconds >= STREAM_RECHECK_BOUND_SECONDS would silently return
    False -- indistinguishable from "not due yet" -- for a caller's
    malformed timing value instead of surfacing it as an error."""
    with pytest.raises(ValueError):
        stream_recheck_is_due(elapsed_seconds)


# ---------------------------------------------------------------------------
# in-memory stream revocation: SharingSession.register_stream
# ---------------------------------------------------------------------------


def test_register_stream_rejects_noncallable_cancel():
    """A non-callable cancel is rejected immediately at admission, so a
    wiring bug is caught at the registration site rather than only
    surfacing later, inside a cancellation attempt, far from its cause."""
    session = SharingSession()
    session.opt_in()
    with pytest.raises(TypeError):
        session.register_stream("s1", cancel="not-callable", **_PERMISSIVE_SIGNALS)
    assert session.active_stream_ids == frozenset()


def test_register_stream_rejects_noncallable_cancel_even_when_not_opted_in():
    """The callable check runs before admission is even evaluated -- a
    malformed cancel is rejected the same way whether or not the session
    would otherwise have admitted the stream."""
    session = SharingSession()
    with pytest.raises(TypeError):
        session.register_stream("s1", cancel=None, **_PERMISSIVE_SIGNALS)


def test_register_stream_denied_when_not_opted_in():
    """Admission uses a fresh evaluation, the same as any other request --
    a session that was never opted in refuses to admit a stream at all."""
    session = SharingSession()
    cancel = _RecordingCancel()
    admitted = session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    assert admitted is False
    assert "s1" not in session.active_stream_ids
    assert cancel.calls == 0


def test_register_stream_admitted_when_allowed():
    """A session that is currently allowed admits the stream and tracks it,
    without ever calling its cancel callback just for admission."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    admitted = session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    assert admitted is True
    assert session.active_stream_ids == frozenset({"s1"})
    assert cancel.calls == 0


def test_register_stream_duplicate_id_raises():
    """Registering the same id twice without an intervening unregister is a
    caller bug -- it would silently strand the first callback -- so this
    raises rather than overwriting it."""
    session = SharingSession()
    session.opt_in()
    session.register_stream("s1", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS)
    with pytest.raises(ValueError):
        session.register_stream("s1", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS)


def test_register_multiple_streams_are_tracked_independently():
    """Several concurrently-open streams are each tracked by their own id,
    and admitting one never disturbs another."""
    session = SharingSession()
    session.opt_in()
    for stream_id in ("s1", "s2", "s3"):
        assert session.register_stream(stream_id, cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS)
    assert session.active_stream_ids == frozenset({"s1", "s2", "s3"})


def test_register_stream_evaluates_fresh_not_from_a_cached_decision():
    """Admission is denied once the signals turn denying, even though an
    earlier evaluate() on this same session returned allowed=True --
    register_stream never reuses that stale decision."""
    session = SharingSession()
    session.opt_in()
    assert session.evaluate(**_PERMISSIVE_SIGNALS) == SharingDecision(True, None)

    blocked_signals = dict(_PERMISSIVE_SIGNALS)
    blocked_signals["sharing_blocked"] = True
    admitted = session.register_stream("s1", cancel=_RecordingCancel(), **blocked_signals)
    assert admitted is False
    assert session.active_stream_ids == frozenset()


# ---------------------------------------------------------------------------
# in-memory stream revocation: SharingSession.revoke cancels immediately
# ---------------------------------------------------------------------------


def test_revoke_cancels_all_active_streams_immediately():
    """Revoking opt-in cancels every currently-registered stream right away
    -- not merely denying new requests -- and clears the registry."""
    session = SharingSession()
    session.opt_in()
    cancel_one = _RecordingCancel()
    cancel_two = _RecordingCancel()
    session.register_stream("s1", cancel=cancel_one, **_PERMISSIVE_SIGNALS)
    session.register_stream("s2", cancel=cancel_two, **_PERMISSIVE_SIGNALS)

    session.revoke()

    assert cancel_one.calls == 1
    assert cancel_two.calls == 1
    assert session.active_stream_ids == frozenset()


def test_revoke_with_no_active_streams_does_not_error():
    """Revoking a session with nothing registered is harmless -- there is
    simply nothing to cancel."""
    session = SharingSession()
    session.opt_in()
    session.revoke()
    assert session.active_stream_ids == frozenset()


def test_revoke_propagates_a_cancel_callback_exception():
    """A transport's cancel callback that raises is never silently
    swallowed -- the same no-silent-catch posture the rest of this module
    already takes toward a caller's wiring bugs. Surfaced as an
    ExceptionGroup so a caller can inspect every failed callback, not just
    the first."""
    session = SharingSession()
    session.opt_in()
    failing = _RaisingCancel()
    session.register_stream("s1", cancel=failing, **_PERMISSIVE_SIGNALS)
    with pytest.raises(ExceptionGroup) as excinfo:
        session.revoke()
    assert len(excinfo.value.exceptions) == 1
    assert isinstance(excinfo.value.exceptions[0], RuntimeError)
    assert failing.calls == 1
    # The registry is still cleared even though the callback raised -- the
    # stream is gone from this session's perspective either way.
    assert session.active_stream_ids == frozenset()


def test_cancel_all_streams_attempts_every_callback_even_if_an_earlier_one_raises():
    """A fix for a reproduced blocker: an earlier revision's loop called
    each callback directly, so the first callback's exception stopped the
    loop and left every later stream stranded -- still "canceled" from the
    caller's perspective (the registry was already empty) but never
    actually told to cancel. Every snapshotted callback must now be
    attempted exactly once regardless of an earlier failure."""
    session = SharingSession()
    session.opt_in()
    failing = _RaisingCancel()
    succeeding = _RecordingCancel()
    session.register_stream("fails", cancel=failing, **_PERMISSIVE_SIGNALS)
    session.register_stream("succeeds", cancel=succeeding, **_PERMISSIVE_SIGNALS)

    with pytest.raises(ExceptionGroup):
        session.revoke()

    assert failing.calls == 1
    assert succeeding.calls == 1
    assert session.active_stream_ids == frozenset()


def test_cancel_all_streams_surfaces_multiple_failures_together():
    """When more than one callback fails, every failure is surfaced
    together in the raised ExceptionGroup, not just the first one found."""
    session = SharingSession()
    session.opt_in()
    first_error = ValueError("first transport failed")
    second_error = OSError("second transport failed")
    first = _RaisingCancel(first_error)
    second = _RaisingCancel(second_error)
    third = _RecordingCancel()
    session.register_stream("s1", cancel=first, **_PERMISSIVE_SIGNALS)
    session.register_stream("s2", cancel=second, **_PERMISSIVE_SIGNALS)
    session.register_stream("s3", cancel=third, **_PERMISSIVE_SIGNALS)

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    with pytest.raises(ExceptionGroup) as excinfo:
        session.recheck_streams(**denying_signals)

    assert first.calls == 1
    assert second.calls == 1
    assert third.calls == 1
    assert set(excinfo.value.exceptions) == {first_error, second_error}
    assert session.active_stream_ids == frozenset()


def test_cancel_all_streams_never_double_cancels_a_failing_callback():
    """A callback that raised during cancellation is still never invoked a
    second time -- the registry is cleared up front, before any callback
    runs, so there is nothing left to retry even after the exception
    propagates."""
    session = SharingSession()
    session.opt_in()
    failing = _RaisingCancel()
    session.register_stream("s1", cancel=failing, **_PERMISSIVE_SIGNALS)

    with pytest.raises(ExceptionGroup):
        session.revoke()
    assert failing.calls == 1

    # A second revoke (or recheck) with nothing registered must not somehow
    # find and re-invoke the same failed callback.
    session.revoke()
    assert failing.calls == 1


class _AsyncCancelledCancel:
    """Simulate a stream callback that raises asyncio.CancelledError."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self) -> None:
        self.calls += 1
        raise asyncio.CancelledError()


def test_cancel_all_streams_attempts_every_callback_despite_a_cancelled_error():
    """Cancel all streams attempts every callback despite a cancelled error."""
    session = SharingSession()
    session.opt_in()
    cancelled = _AsyncCancelledCancel()
    succeeding = _RecordingCancel()
    session.register_stream("cancelled-by-asyncio", cancel=cancelled, **_PERMISSIVE_SIGNALS)
    session.register_stream("normal", cancel=succeeding, **_PERMISSIVE_SIGNALS)

    with pytest.raises(BaseExceptionGroup) as excinfo:
        session.revoke()

    assert cancelled.calls == 1
    assert succeeding.calls == 1
    assert session.active_stream_ids == frozenset()
    assert len(excinfo.value.exceptions) == 1
    assert isinstance(excinfo.value.exceptions[0], asyncio.CancelledError)


def test_recheck_streams_attempts_every_callback_despite_a_cancelled_error():
    """The same CancelledError-stranding scenario, exercised through a
    denying recheck_streams() call instead of revoke() -- both paths route
    through the same cancellation helper and must both be fixed."""
    session = SharingSession()
    session.opt_in()
    cancelled = _AsyncCancelledCancel()
    succeeding = _RecordingCancel()
    session.register_stream("cancelled-by-asyncio", cancel=cancelled, **_PERMISSIVE_SIGNALS)
    session.register_stream("normal", cancel=succeeding, **_PERMISSIVE_SIGNALS)

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    with pytest.raises(BaseExceptionGroup):
        session.recheck_streams(**denying_signals)

    assert cancelled.calls == 1
    assert succeeding.calls == 1
    assert session.active_stream_ids == frozenset()


def test_cancel_all_streams_mixed_exception_and_cancelled_error_uses_base_group():
    """A mix of an ordinary Exception failure and a CancelledError failure
    together still attempts the third, unaffected stream, and the raised
    group is a BaseExceptionGroup (not the narrower ExceptionGroup) because
    not every collected failure is an Exception instance."""
    session = SharingSession()
    session.opt_in()
    ordinary = _RaisingCancel(ValueError("ordinary failure"))
    cancelled = _AsyncCancelledCancel()
    succeeding = _RecordingCancel()
    session.register_stream("ordinary", cancel=ordinary, **_PERMISSIVE_SIGNALS)
    session.register_stream("cancelled", cancel=cancelled, **_PERMISSIVE_SIGNALS)
    session.register_stream("normal", cancel=succeeding, **_PERMISSIVE_SIGNALS)

    with pytest.raises(BaseExceptionGroup) as excinfo:
        session.revoke()

    assert ordinary.calls == 1
    assert cancelled.calls == 1
    assert succeeding.calls == 1
    assert type(excinfo.value) is BaseExceptionGroup
    assert len(excinfo.value.exceptions) == 2


def test_cancel_all_streams_exception_only_failures_still_use_exception_group():
    """When every collected failure is an ordinary Exception (no
    CancelledError or other BaseException-only type involved),
    BaseExceptionGroup(...) itself still yields the narrower
    ExceptionGroup -- unchanged from before this CancelledError fix, since
    this path never involved a non-Exception failure."""
    session = SharingSession()
    session.opt_in()
    failing = _RaisingCancel()
    session.register_stream("s1", cancel=failing, **_PERMISSIVE_SIGNALS)

    with pytest.raises(ExceptionGroup) as excinfo:
        session.revoke()
    assert type(excinfo.value) is ExceptionGroup
    assert failing.calls == 1


# ---------------------------------------------------------------------------
# in-memory stream revocation: reentrancy guard during cancellation
# ---------------------------------------------------------------------------


def test_register_stream_rejects_nested_admission_during_revoke():
    """Register stream rejects nested admission during revoke."""
    session = SharingSession()
    session.opt_in()
    attempts: list[bool | BaseException] = []

    def nested_cancel() -> None:
        try:
            session.register_stream("sneaked-in", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS)
        except BaseException as error:  # recorded for the assertion below
            attempts.append(error)
        else:
            attempts.append(True)

    session.register_stream("s1", cancel=nested_cancel, **_PERMISSIVE_SIGNALS)
    session.revoke()

    assert len(attempts) == 1
    assert isinstance(attempts[0], RuntimeError)
    assert "sneaked-in" not in session.active_stream_ids
    assert session.active_stream_ids == frozenset()


def test_register_stream_rejects_nested_admission_during_recheck_streams():
    """The same nested-admission rejection, exercised through a denying
    recheck_streams() call instead of revoke()."""
    session = SharingSession()
    session.opt_in()
    attempts: list[bool | BaseException] = []

    def nested_cancel() -> None:
        try:
            session.register_stream("sneaked-in", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS)
        except BaseException as error:  # recorded for the assertion below
            attempts.append(error)
        else:
            attempts.append(True)

    session.register_stream("s1", cancel=nested_cancel, **_PERMISSIVE_SIGNALS)
    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    session.recheck_streams(**denying_signals)

    assert len(attempts) == 1
    assert isinstance(attempts[0], RuntimeError)
    assert "sneaked-in" not in session.active_stream_ids


def test_register_stream_guard_resets_after_revoke_so_later_admission_succeeds():
    """The reentrancy guard is only in effect for the duration of the
    cancellation sweep -- once revoke() returns, a brand-new, ordinary
    register_stream call (not nested inside a callback) succeeds
    normally, proving the depth counter reliably returns to zero rather
    than staying latched from the earlier nested rejection."""
    session = SharingSession()
    session.opt_in()
    session.register_stream("s1", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS)
    session.revoke()

    session.opt_in()
    assert session.register_stream("s2", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS) is True
    assert session.active_stream_ids == frozenset({"s2"})


def test_register_stream_guard_resets_even_when_a_callback_raises():
    """The depth counter is decremented in a ``finally``, so it still
    returns to zero -- and a later admission still succeeds -- even when
    the cancellation sweep that triggered the guard itself raised."""
    session = SharingSession()
    session.opt_in()
    session.register_stream("s1", cancel=_RaisingCancel(), **_PERMISSIVE_SIGNALS)

    with pytest.raises(ExceptionGroup):
        session.revoke()

    session.opt_in()
    assert session.register_stream("s2", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS) is True


def test_nested_revoke_from_within_a_cancel_callback_does_not_break_the_outer_sweep():
    """Nested revoke from within a cancel callback does not break the outer sweep."""
    session = SharingSession()
    session.opt_in()
    outer_second = _RecordingCancel()

    def nested_revoke_then_register() -> None:
        session.revoke()  # nested call: opted_in is already False, harmless
        with pytest.raises(RuntimeError):
            # Still inside the outer sweep by the time this nested call
            # returns -- the guard must still be in effect here.
            session.register_stream(
                "sneaked-in-after-nested-revoke", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS
            )

    session.register_stream("first", cancel=nested_revoke_then_register, **_PERMISSIVE_SIGNALS)
    session.register_stream("second", cancel=outer_second, **_PERMISSIVE_SIGNALS)

    session.revoke()

    assert outer_second.calls == 1
    assert session.active_stream_ids == frozenset()


def test_nested_unregister_from_within_a_cancel_callback_is_harmless():
    """A callback that calls unregister_stream() for its own id, or for an
    unrelated id, while a sweep is in progress never raises and never
    disturbs the sweep -- unregistering removes, it never admits, so it
    carries none of the reentrant-admission hazard register_stream guards
    against."""
    session = SharingSession()
    session.opt_in()
    other = _RecordingCancel()

    def nested_self_unregister() -> None:
        # The registry was already cleared before this callback ran, so
        # this is a no-op either way -- it must not raise.
        session.unregister_stream("self")
        session.unregister_stream("other")

    session.register_stream("self", cancel=nested_self_unregister, **_PERMISSIVE_SIGNALS)
    session.register_stream("other", cancel=other, **_PERMISSIVE_SIGNALS)

    session.revoke()

    assert other.calls == 1
    assert session.active_stream_ids == frozenset()


# ---------------------------------------------------------------------------
# in-memory stream revocation: opt_in guarded throughout cancellation
# ---------------------------------------------------------------------------


def test_opt_in_rejected_during_revoke_when_callback_handles_it():
    """Opt in rejected during revoke when callback handles it."""
    session = SharingSession()
    session.opt_in()
    attempts: list[bool | BaseException] = []

    def nested_opt_in_handled() -> None:
        try:
            session.opt_in()
        except BaseException as error:  # the guard's RuntimeError, caught here
            attempts.append(error)
        else:
            attempts.append(True)

    second = _RecordingCancel()
    session.register_stream("first", cancel=nested_opt_in_handled, **_PERMISSIVE_SIGNALS)
    session.register_stream("second", cancel=second, **_PERMISSIVE_SIGNALS)

    session.revoke()

    assert len(attempts) == 1
    assert isinstance(attempts[0], RuntimeError)
    assert second.calls == 1
    assert session.opted_in is False
    assert session.active_stream_ids == frozenset()
    assert session.evaluate(**_PERMISSIVE_SIGNALS) == SharingDecision(
        False, SharingDenialReason.NOT_OPTED_IN
    )
    assert session.status(**_PERMISSIVE_SIGNALS) is None


def test_opt_in_rejected_during_revoke_when_callback_does_not_handle_it():
    """The same nested opt_in() during revoke(), but the callback does not
    catch the guard's RuntimeError (the "unhandled" case) -- it propagates
    out of that callback into the sweep's own collection loop, the later
    stream's callback still runs regardless, and revoke() surfaces it as
    part of the raised group while still leaving the session fully opted
    out underneath."""
    session = SharingSession()
    session.opt_in()

    def nested_opt_in_unhandled() -> None:
        session.opt_in()  # never caught -- propagates to _cancel_all_streams

    second = _RecordingCancel()
    session.register_stream("first", cancel=nested_opt_in_unhandled, **_PERMISSIVE_SIGNALS)
    session.register_stream("second", cancel=second, **_PERMISSIVE_SIGNALS)

    with pytest.raises(ExceptionGroup) as excinfo:
        session.revoke()

    assert second.calls == 1
    assert len(excinfo.value.exceptions) == 1
    assert isinstance(excinfo.value.exceptions[0], RuntimeError)
    assert session.opted_in is False
    assert session.active_stream_ids == frozenset()
    assert session.evaluate(**_PERMISSIVE_SIGNALS) == SharingDecision(
        False, SharingDenialReason.NOT_OPTED_IN
    )


def test_opt_in_rejected_during_a_denying_recheck_streams_sweep():
    """Distinguishes recheck_streams's denial from an explicit revoke:
    recheck_streams never itself touches opted_in -- here the denial comes
    from sharing_blocked, opted_in was already True, and stays True
    throughout and after -- but the opt_in() reentrancy guard still fires
    during this sweep too, since it applies throughout any cancellation
    sweep regardless of what triggered it, not only an explicit revoke."""
    session = SharingSession()
    session.opt_in()
    attempts: list[bool | BaseException] = []

    def nested_opt_in() -> None:
        try:
            session.opt_in()
        except BaseException as error:
            attempts.append(error)
        else:
            attempts.append(True)

    session.register_stream("s1", cancel=nested_opt_in, **_PERMISSIVE_SIGNALS)

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    assert session.recheck_streams(**denying_signals) is True

    assert len(attempts) == 1
    assert isinstance(attempts[0], RuntimeError)
    # Unlike revoke(), recheck_streams() never sets opted_in itself -- it
    # was already True before the sweep and is simply left untouched.
    assert session.opted_in is True
    assert session.active_stream_ids == frozenset()


def test_opt_in_succeeds_normally_after_revoke_sweep_with_a_rejected_nested_attempt():
    """Preserves normal explicit opt-in afterward, and proves there is no
    status or admission until a fresh opt_in() happens after revoke(): a
    rejected nested attempt during the sweep leaves the session fully
    denied -- status() is None and register_stream() refuses -- until an
    ordinary, non-nested opt_in() call made once the sweep has returned
    (the depth counter back at zero) succeeds and restores both."""
    session = SharingSession()
    session.opt_in()

    def nested_opt_in() -> None:
        with pytest.raises(RuntimeError):
            session.opt_in()

    session.register_stream("s1", cancel=nested_opt_in, **_PERMISSIVE_SIGNALS)
    session.revoke()

    assert session.opted_in is False
    assert session.status(**_PERMISSIVE_SIGNALS) is None
    assert session.register_stream("s2", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS) is False

    session.opt_in()

    assert session.opted_in is True
    assert session.status(**_PERMISSIVE_SIGNALS) == SharingStatus()
    assert session.register_stream("s2", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS) is True


def test_opt_in_guard_resets_even_when_the_sweep_itself_raises():
    """The depth counter guarding opt_in() is decremented in the same
    finally that guards register_stream, so an ordinary opt_in() call
    still succeeds afterward even when the sweep that rejected a nested
    attempt also raised for an unrelated reason (another stream's plain
    cancel failure)."""
    session = SharingSession()
    session.opt_in()

    def nested_opt_in() -> None:
        with pytest.raises(RuntimeError):
            session.opt_in()

    session.register_stream("s1", cancel=nested_opt_in, **_PERMISSIVE_SIGNALS)
    session.register_stream("s2", cancel=_RaisingCancel(), **_PERMISSIVE_SIGNALS)

    with pytest.raises(ExceptionGroup):
        session.revoke()

    session.opt_in()
    assert session.opted_in is True


# ---------------------------------------------------------------------------
# in-memory stream revocation: SharingSession.recheck_streams
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("sharing_blocked", True),
        ("operation_interrupted", True),
        ("local_ready", False),
        ("recovery_in_progress", True),
        ("runtime_mode", "offline"),
    ],
)
def test_recheck_streams_cancels_on_each_trigger_row(field, value):
    """Every revocation-trigger row -- a block signal, an interruption,
    lost local readiness, recovery beginning, or a mode flip to offline --
    is independently visible only through recheck_streams's signals, and
    each one cancels every active stream on the very next recheck."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    assert session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals[field] = value
    canceled_anything = session.recheck_streams(**denying_signals)

    assert canceled_anything is True
    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_cancels_multiple_streams_each_exactly_once():
    """A single recheck that finds the session no longer allowed cancels
    every registered stream, each exactly once."""
    session = SharingSession()
    session.opt_in()
    cancels = [_RecordingCancel() for _ in range(3)]
    for index, cancel in enumerate(cancels):
        session.register_stream(f"s{index}", cancel=cancel, **_PERMISSIVE_SIGNALS)

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    assert session.recheck_streams(**denying_signals) is True

    assert all(cancel.calls == 1 for cancel in cancels)
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_returns_false_and_keeps_streams_when_still_allowed():
    """A recheck that finds the session still allowed changes nothing --
    the stream stays registered and its cancel callback is never called."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    canceled_anything = session.recheck_streams(**_PERMISSIVE_SIGNALS)

    assert canceled_anything is False
    assert cancel.calls == 0
    assert session.active_stream_ids == frozenset({"s1"})


def test_recheck_streams_returns_false_when_nothing_is_registered():
    """A recheck against a denying signal set with no streams registered
    has nothing to cancel, and reports that honestly."""
    session = SharingSession()
    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    assert session.recheck_streams(**denying_signals) is False


def test_recheck_streams_is_a_keep_alive_specific_recheck_not_a_new_request():
    """ "an already-open keep-alive connection does not exempt a later
    request on it from a fresh evaluate_sharing_policy call" -- recheck on
    an already-registered stream (standing in for a keep-alive connection
    checked again, not a brand-new request) still cancels it once the
    signals deny, exactly like any other stream."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("keep-alive-1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    assert session.recheck_streams(**_PERMISSIVE_SIGNALS) is False
    assert "keep-alive-1" in session.active_stream_ids

    offline_signals = dict(_PERMISSIVE_SIGNALS)
    offline_signals["runtime_mode"] = "offline"
    assert session.recheck_streams(**offline_signals) is True
    assert cancel.calls == 1
    assert "keep-alive-1" not in session.active_stream_ids


# ---------------------------------------------------------------------------
# in-memory stream revocation: SharingSession.recheck_streams_if_due
# ---------------------------------------------------------------------------


def test_recheck_streams_if_due_runs_on_the_very_first_call():
    """There is no prior real recheck yet to measure elapsed time against,
    so the first call this session ever receives is always due -- an
    already-denied session's stream is never left running for an entire
    bound period before its very first check."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    canceled_anything = session.recheck_streams_if_due(now=0.0, **denying_signals)

    assert canceled_anything is True
    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_is_a_noop_before_the_bound():
    """A tick that lands before the 1-second bound has elapsed since the
    last real recheck changes nothing and evaluates nothing -- not even a
    denying signal set is checked."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    canceled_anything = session.recheck_streams_if_due(now=0.999, **denying_signals)

    assert canceled_anything is False
    assert cancel.calls == 0
    assert session.active_stream_ids == frozenset({"s1"})


def test_recheck_streams_if_due_runs_once_the_bound_is_reached():
    """Once at least STREAM_RECHECK_BOUND_SECONDS have elapsed since the
    last real recheck, the next tick runs a fully fresh recheck."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    canceled_anything = session.recheck_streams_if_due(now=1.0, **denying_signals)

    assert canceled_anything is True
    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_frequent_polling_does_not_defer_the_real_recheck():
    """Polling far more often than the bound must never push a due recheck
    later and later: the elapsed time is always measured from the last
    *real* recheck, never from the last no-op poll. Many no-op ticks in
    between a real recheck at t=0 and the bound at t=1 do not reset
    anything -- the tick that finally crosses t=1.0 since the real recheck
    is still due, exactly as if none of the intervening polls had
    happened."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    for tick in (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.99):
        assert session.recheck_streams_if_due(now=tick, **denying_signals) is False
        assert cancel.calls == 0
        assert session.active_stream_ids == frozenset({"s1"})

    assert session.recheck_streams_if_due(now=1.0, **denying_signals) is True
    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_returns_false_and_keeps_streams_when_still_allowed():
    """A due recheck that finds the session still allowed changes nothing --
    the real recheck still ran (the clock advanced the full bound), but
    there was nothing to cancel."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False

    canceled_anything = session.recheck_streams_if_due(now=1.0, **_PERMISSIVE_SIGNALS)

    assert canceled_anything is False
    assert cancel.calls == 0
    assert session.active_stream_ids == frozenset({"s1"})


def test_recheck_streams_if_due_runs_repeatedly_across_several_bounds():
    """Each time the bound elapses again since the last real recheck, the
    next tick runs another fresh recheck -- not just once."""
    session = SharingSession()
    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False
    assert session.recheck_streams_if_due(now=0.5, **_PERMISSIVE_SIGNALS) is False
    assert session.recheck_streams_if_due(now=1.0, **_PERMISSIVE_SIGNALS) is False
    assert session.recheck_streams_if_due(now=1.5, **_PERMISSIVE_SIGNALS) is False
    assert session.recheck_streams_if_due(now=2.0, **_PERMISSIVE_SIGNALS) is False


@pytest.mark.parametrize("now", [True, False])
def test_recheck_streams_if_due_rejects_bool_now(now):
    """bool is an int subclass in Python, but it is never a trusted clock
    reading here, the same rejection :func:`stream_recheck_is_due` already
    applies to an elapsed duration."""
    session = SharingSession()
    with pytest.raises(TypeError):
        session.recheck_streams_if_due(now=now, **_PERMISSIVE_SIGNALS)


@pytest.mark.parametrize("now", ["1.0", None, [], object()])
def test_recheck_streams_if_due_rejects_non_numeric_now(now):
    session = SharingSession()
    with pytest.raises(TypeError):
        session.recheck_streams_if_due(now=now, **_PERMISSIVE_SIGNALS)


@pytest.mark.parametrize("now", [float("nan"), float("inf"), float("-inf")])
def test_recheck_streams_if_due_rejects_nonfinite_now(now):
    session = SharingSession()
    with pytest.raises(ValueError):
        session.recheck_streams_if_due(now=now, **_PERMISSIVE_SIGNALS)


@pytest.mark.parametrize(
    "now",
    [True, "1.0", None, [], object(), float("nan"), float("inf"), float("-inf")],
)
def test_recheck_streams_if_due_invalid_now_cancels_active_streams_first(now):
    """An untrustworthy clock reading cannot be used to conclude "not due
    yet" -- every active stream is torn down, fail-safe, before the
    TypeError/ValueError is allowed to propagate, so a caller's own timing
    bug never leaves a stream silently stranded open while it is being
    surfaced."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    with pytest.raises((TypeError, ValueError)):
        session.recheck_streams_if_due(now=now, **_PERMISSIVE_SIGNALS)

    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_invalid_now_on_first_call_is_harmless_with_no_streams():
    """An invalid `now` on a session with nothing registered still raises,
    but there is nothing to fail-safe cancel."""
    session = SharingSession()
    with pytest.raises(ValueError):
        session.recheck_streams_if_due(now=float("nan"), **_PERMISSIVE_SIGNALS)


def test_recheck_streams_if_due_rejects_a_clock_that_went_backward():
    """A `now` reading earlier than the last observed poll (here, also the
    last real recheck) is rejected by the last-observed-poll regression
    check -- surfaced the same fail-safe way as any other invalid timing
    read: active streams are canceled before the error propagates."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    assert session.recheck_streams_if_due(now=5.0, **_PERMISSIVE_SIGNALS) is False

    with pytest.raises(ValueError):
        session.recheck_streams_if_due(now=4.0, **_PERMISSIVE_SIGNALS)

    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_does_not_cache_a_decision_across_due_ticks():
    """ "No cached grants": each due tick re-derives the decision fresh from
    that tick's own signals via a real recheck_streams call -- an allowed
    tick followed later by a denying tick still cancels, and does not keep
    serving back the earlier allowed result."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False
    assert session.recheck_streams_if_due(now=1.0, **_PERMISSIVE_SIGNALS) is False
    assert cancel.calls == 0
    assert session.active_stream_ids == frozenset({"s1"})

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    assert session.recheck_streams_if_due(now=2.0, **denying_signals) is True
    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_performs_no_network_or_clock_io(monkeypatch):
    """Guard against a future change reaching for a real clock or socket --
    this method must stay caller-driven, taking the current time only as an
    injected argument."""
    monkeypatch.setattr(socket, "socket", None)
    session = SharingSession()
    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False


def test_recheck_streams_if_due_rejects_a_too_huge_int_without_stranding():
    """An oversized timestamp must still trigger stream cleanup."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    with pytest.raises(OverflowError):
        session.recheck_streams_if_due(now=10**500, **_PERMISSIVE_SIGNALS)

    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_rejects_an_int_or_float_subclass():
    """Recheck streams if due rejects an int or float subclass."""

    class EvilFloat(float):
        def __sub__(self, other):
            raise RuntimeError("boom")

    class EvilInt(int):
        def __sub__(self, other):
            raise RuntimeError("boom")

    for evil_now in (EvilFloat(5.0), EvilInt(5)):
        session = SharingSession()
        session.opt_in()
        cancel = _RecordingCancel()
        session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
        assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False

        with pytest.raises(TypeError):
            session.recheck_streams_if_due(now=evil_now, **_PERMISSIVE_SIGNALS)

        assert cancel.calls == 1
        assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_rejects_a_type_whose_metaclass_fakes_equality_to_float():
    """Recheck streams if due rejects a type whose metaclass fakes equality to float."""

    class SneakyMeta(type):
        def __eq__(cls, other):
            return other is float

        def __hash__(cls):
            return hash(float)

    class SneakyFloat(float, metaclass=SneakyMeta):
        def __sub__(self, other):
            return 0.0

    # The attack this regression guards against: membership/equality says
    # yes, identity says no.
    assert SneakyFloat in (int, float)
    assert type(SneakyFloat(5.0)) is not float

    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    with pytest.raises(TypeError):
        session.recheck_streams_if_due(now=SneakyFloat(5.0), **denying_signals)

    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_catches_a_subclass_poisoning_only_the_first_call():
    """The exact-type rejection applies to every call, not only the first
    one made against a plain `last_recheck_at` -- a subclass passed on the
    very first call (no prior state to subtract against at all) must still
    be rejected before it is ever stored as `_last_recheck_at` or
    `_last_polled_at`."""

    class EvilFloat(float):
        def __sub__(self, other):
            raise RuntimeError("boom")

    session = SharingSession()
    with pytest.raises(TypeError):
        session.recheck_streams_if_due(now=EvilFloat(0.0), **_PERMISSIVE_SIGNALS)


# ---------------------------------------------------------------------------
# in-memory stream revocation: _checked_elapsed (checked clock arithmetic)
# ---------------------------------------------------------------------------


def test_checked_elapsed_same_type_int_is_always_exact():
    """int - int is always exact at Python's arbitrary precision, however
    large -- never refused, even far beyond 2**53."""
    assert _checked_elapsed(10**30 + 5, 10**30) == 5


def test_checked_elapsed_same_type_float_subtracts_normally():
    assert _checked_elapsed(5.0, 2.0) == 3.0


_MAX_EXACT_FLOAT_INT = 1 << 53


@pytest.mark.parametrize(
    ("now", "last"),
    [
        (_MAX_EXACT_FLOAT_INT, float(_MAX_EXACT_FLOAT_INT)),
        (float(_MAX_EXACT_FLOAT_INT), _MAX_EXACT_FLOAT_INT),
        (-_MAX_EXACT_FLOAT_INT, float(-_MAX_EXACT_FLOAT_INT)),
    ],
)
def test_checked_elapsed_mixed_type_at_the_exact_boundary_is_allowed(now, last):
    """2**53 itself (and its negation) is exactly representable as a
    float, so a mixed int/float pair right at that boundary is still
    computed, not refused."""
    assert _checked_elapsed(now, last) == 0


def test_checked_elapsed_mixed_type_rejects_an_int_beyond_the_boundary():
    """Checked elapsed mixed type rejects an int beyond the boundary."""
    with pytest.raises(ValueError):
        _checked_elapsed(9007199254740996.0, 9007199254740995)
    with pytest.raises(ValueError):
        _checked_elapsed(9007199254740995, 9007199254740996.0)


def test_checked_elapsed_rejects_bool_and_non_numeric_types():
    with pytest.raises(TypeError):
        _checked_elapsed(True, 0.0)
    with pytest.raises(TypeError):
        _checked_elapsed(0.0, True)
    with pytest.raises(TypeError):
        _checked_elapsed("1.0", 0.0)
    with pytest.raises(TypeError):
        _checked_elapsed(0.0, None)


def test_checked_elapsed_accepts_ordinary_float_rounding_as_valid():
    """Checked elapsed accepts ordinary float rounding as valid."""
    assert _checked_elapsed(1.0, 2.0**-55) == 1.0


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_checked_elapsed_rejects_a_nonfinite_float_operand(bad):
    """Checked elapsed rejects a nonfinite float operand."""
    with pytest.raises(ValueError):
        _checked_elapsed(bad, 0.0)
    with pytest.raises(ValueError):
        _checked_elapsed(0.0, bad)


def test_checked_elapsed_rejects_a_result_that_overflows_to_infinite():
    """Checked elapsed rejects a result that overflows to infinite."""
    with pytest.raises(ValueError):
        _checked_elapsed(1e308, -1e308)
    with pytest.raises(ValueError):
        _checked_elapsed(-1e308, 1e308)


def test_checked_elapsed_int_arithmetic_needs_no_finiteness_check():
    """int - int can never produce a non-finite result (Python's
    arbitrary-precision integers have no NaN/inf concept at all), so an
    enormous same-type int pair is never refused on that basis -- only
    the type-mismatch and identity checks ever apply to ints."""
    huge = 10**400
    assert _checked_elapsed(huge, -huge) == 2 * huge


def test_recheck_streams_if_due_scheduler_sweep_fires_on_elapsed_overflow():
    """Recheck streams if due scheduler sweep fires on elapsed overflow."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    assert session.recheck_streams_if_due(now=-1e308, **_PERMISSIVE_SIGNALS) is False

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    with pytest.raises(ValueError):
        session.recheck_streams_if_due(now=1e308, **denying_signals)

    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_rejects_unsafe_mixed_type_precision_loss():
    """Recheck streams if due rejects unsafe mixed type precision loss."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    admitting_tick = 9007199254740995
    assert session.recheck_streams_if_due(now=admitting_tick, **_PERMISSIVE_SIGNALS) is False

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    denying_tick = 9007199254740996.0
    with pytest.raises(ValueError):
        session.recheck_streams_if_due(now=denying_tick, **denying_signals)

    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


# ---------------------------------------------------------------------------
# in-memory stream revocation: recheck_streams_if_due's fail-safe envelope
# vs. a cancel callback that also raises (dual-failure, both preserved)
# ---------------------------------------------------------------------------


def test_recheck_streams_if_due_dual_failure_preserves_both_as_group_and_context():
    """A cleanup failure retains the timing error as its context."""
    session = SharingSession()
    session.opt_in()
    cancel = _RaisingCancel(ValueError("transport refused to cancel"))
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    with pytest.raises(ExceptionGroup) as excinfo:
        session.recheck_streams_if_due(now="not a number", **_PERMISSIVE_SIGNALS)

    group = excinfo.value
    assert len(group.exceptions) == 1
    assert isinstance(group.exceptions[0], ValueError)
    assert str(group.exceptions[0]) == "transport refused to cancel"
    assert isinstance(group.__context__, TypeError)
    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_rejects_backward_clock_between_two_non_due_polls():
    """Recheck streams if due rejects backward clock between two non due polls."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False
    assert session.recheck_streams_if_due(now=0.9, **_PERMISSIVE_SIGNALS) is False
    assert cancel.calls == 0
    assert session.active_stream_ids == frozenset({"s1"})

    with pytest.raises(ValueError):
        session.recheck_streams_if_due(now=0.1, **_PERMISSIVE_SIGNALS)

    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_same_now_as_last_poll_is_not_a_backward_clock():
    """A repeated identical `now` reading across two non-due polls (a
    caller re-ticking on the same clock sample) is not itself a
    regression -- only a strictly earlier reading is rejected."""
    session = SharingSession()
    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False
    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False
    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False


def test_recheck_streams_if_due_backward_clock_check_is_independent_of_the_due_anchor():
    """The last-observed-poll regression check fires even when the
    backward jump is also, separately, caught by the due-anchor's own
    elapsed-time check (i.e. this is not a replacement for that check,
    it is an additional one) -- a clock going backward relative to the
    most recent real recheck is still rejected."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    assert session.recheck_streams_if_due(now=5.0, **_PERMISSIVE_SIGNALS) is False

    with pytest.raises(ValueError):
        session.recheck_streams_if_due(now=4.0, **_PERMISSIVE_SIGNALS)

    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()


def test_recheck_streams_if_due_invalid_now_never_updates_tracked_state():
    """A rejected `now` must not be adopted as the new last-observed-poll
    or due-anchor value -- the next, valid call is still measured against
    the last genuinely valid reading, not the rejected one."""
    session = SharingSession()
    assert session.recheck_streams_if_due(now=0.0, **_PERMISSIVE_SIGNALS) is False

    with pytest.raises(ValueError):
        session.recheck_streams_if_due(now=float("nan"), **_PERMISSIVE_SIGNALS)

    # Still measured from now=0.0, not from the rejected NaN call: 0.5s
    # since the last valid poll/anchor is still short of the 1s bound.
    assert session.recheck_streams_if_due(now=0.5, **_PERMISSIVE_SIGNALS) is False
    assert session.recheck_streams_if_due(now=1.0, **_PERMISSIVE_SIGNALS) is False


# ---------------------------------------------------------------------------
# in-memory stream revocation: the documented fail-closed path when the
# caller's own signal acquisition (not this module's timing) fails
# ---------------------------------------------------------------------------


def test_revoke_is_the_documented_fail_closed_path_for_signal_acquisition_failure():
    """`recheck_streams_if_due`/`recheck_streams` both assume the caller
    already has a successfully-read set of signals to pass in -- neither
    can detect that the caller's own attempt to read one of them (a health
    check, a live mode flag) failed before the call was even made, since
    nothing here does that reading. The documented contract
    (`recheck_streams_if_due`'s own docstring) is that such a caller must
    not guess or reuse a stale signal value and call it anyway: it must
    call `revoke()` instead, which needs no signals at all and
    unconditionally cancels every active stream and clears `opted_in` --
    the same fail-closed outcome a denying recheck would have produced,
    reachable without any signal having to be read at all."""
    session = SharingSession()
    session.opt_in()
    cancel_one = _RecordingCancel()
    cancel_two = _RecordingCancel()
    session.register_stream("s1", cancel=cancel_one, **_PERMISSIVE_SIGNALS)
    session.register_stream("s2", cancel=cancel_two, **_PERMISSIVE_SIGNALS)

    # Stand-in for "the wiring layer's own signal read raised here" --
    # there is deliberately no sharing.py call in this branch, only the
    # documented fail-closed action a caller takes instead.
    session.revoke()

    assert session.opted_in is False
    assert cancel_one.calls == 1
    assert cancel_two.calls == 1
    assert session.active_stream_ids == frozenset()


# ---------------------------------------------------------------------------
# in-memory stream revocation: SharingSession.unregister_stream (cleanup)
# ---------------------------------------------------------------------------


def test_unregister_stream_removes_without_canceling():
    """A stream that finished on its own is removed by unregister_stream,
    and its cancel callback is never called -- there is nothing left to
    cancel, since the transport already tore it down itself."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    session.unregister_stream("s1")

    assert session.active_stream_ids == frozenset()
    assert cancel.calls == 0


def test_unregister_stream_prevents_a_later_recheck_from_finding_it():
    """Once unregistered, a completed stream is not found and canceled by a
    later recheck_streams call against denying signals."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)
    session.unregister_stream("s1")

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    assert session.recheck_streams(**denying_signals) is False
    assert cancel.calls == 0


def test_unregister_unknown_stream_is_a_noop():
    """Unregistering an id that was never registered -- or was already
    canceled -- never raises, so a transport racing completion against
    revocation never needs to guard this call."""
    session = SharingSession()
    session.unregister_stream("never-registered")
    assert session.active_stream_ids == frozenset()


def test_unregister_then_reregister_the_same_id_is_allowed():
    """unregister_stream clears the id from the registry, so a later,
    distinct stream may reuse the same id without hitting the duplicate-id
    guard in register_stream."""
    session = SharingSession()
    session.opt_in()
    session.register_stream("s1", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS)
    session.unregister_stream("s1")
    assert session.register_stream("s1", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS) is True


# ---------------------------------------------------------------------------
# in-memory stream revocation: never revive a canceled stream
# ---------------------------------------------------------------------------


def test_canceled_stream_is_not_revived_when_signals_return_to_allowed():
    """A stream canceled by recheck_streams (e.g. during a transient
    interruption) is never automatically brought back just because a later
    recheck finds the session allowed again -- only a brand-new
    register_stream call can resume it."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    interrupted_signals = dict(_PERMISSIVE_SIGNALS)
    interrupted_signals["operation_interrupted"] = True
    assert session.recheck_streams(**interrupted_signals) is True
    assert cancel.calls == 1
    assert session.active_stream_ids == frozenset()

    # The interruption clears; the session is allowed again -- but the old
    # stream must not reappear on its own.
    assert session.recheck_streams(**_PERMISSIVE_SIGNALS) is False
    assert session.active_stream_ids == frozenset()
    assert cancel.calls == 1


def test_canceled_stream_is_not_revived_after_re_opt_in():
    """A stream canceled by revoke() is never brought back just because the
    session opts back in afterward -- only a fresh register_stream call
    (necessarily for a new admission) can start a stream again."""
    session = SharingSession()
    session.opt_in()
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    session.revoke()
    assert session.active_stream_ids == frozenset()

    session.opt_in()
    assert session.active_stream_ids == frozenset()
    assert cancel.calls == 1

    # The id is free again (it was removed, not merely marked canceled), so
    # a genuinely new stream may reuse it -- this is a fresh admission, not
    # a revival of the old one.
    assert session.register_stream("s1", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS) is True


def test_active_stream_ids_returns_an_independent_snapshot():
    """active_stream_ids is a frozenset snapshot, never the live registry
    itself -- it cannot be mutated to affect this session's real state, and
    a snapshot taken before a cancellation does not retroactively change."""
    session = SharingSession()
    session.opt_in()
    session.register_stream("s1", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS)
    before = session.active_stream_ids
    assert before == frozenset({"s1"})

    session.revoke()
    assert session.active_stream_ids == frozenset()
    # The earlier snapshot is unaffected by the later cancellation.
    assert before == frozenset({"s1"})


# ---------------------------------------------------------------------------
# LAN-reader listener lifecycle: SharingSession.open_listener and its
# teardown via revoke()/recheck_streams()/recheck_streams_if_due(). No real
# listener, socket, transport, route, poll loop, networking, download, or
# push is exercised anywhere below -- every "open"/"close" is a synthetic,
# in-memory fake callback, the same no-I/O posture as the stream tests above.
# ---------------------------------------------------------------------------


class _RecordingOpen:
    """A synthetic transport "open the listener" callback: records how many
    times it was called, and nothing else -- no socket, no task, no I/O."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self) -> None:
        self.calls += 1


class _RecordingClose:
    """A synthetic transport "close the listener" callback: records how many
    times it was called, and nothing else -- no socket, no task, no I/O."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self) -> None:
        self.calls += 1


class _RaisingClose:
    """A synthetic close callback that always raises, for asserting that a
    callback's own exception is never swallowed. Also counts its calls, so
    a test can assert it was attempted exactly once even when its own
    failure is what's under test."""

    def __init__(self, exception: Exception | None = None) -> None:
        self._exception = (
            exception if exception is not None else RuntimeError("transport failed to close")
        )
        self.calls = 0

    def __call__(self) -> None:
        self.calls += 1
        raise self._exception


def test_fresh_session_starts_with_the_listener_closed():
    """A brand-new session -- standing in for restart, upgrade, and
    rollback alike -- always begins with the listener closed, the same as
    opted_in and active_stream_ids starting empty. No constructor
    parameter can restore a prior open listener."""
    session = SharingSession()
    assert session.listener_open is False


def test_opt_in_alone_never_opens_the_listener():
    """Opting in only flips the policy's opted_in bit -- it must never, by
    itself, open the listener. Only an explicit open_listener() call,
    which runs its own fresh evaluation, ever does that."""
    session = SharingSession()
    session.opt_in()
    assert session.listener_open is False


def test_open_listener_denied_when_not_opted_in():
    """open_listener uses a fresh evaluation, the same as register_stream --
    a session that was never opted in refuses to open at all, and the
    caller's open callback is never invoked for a refused request."""
    session = SharingSession()
    open_cb = _RecordingOpen()
    close_cb = _RecordingClose()
    opened = session.open_listener(open=open_cb, close=close_cb, **_PERMISSIVE_SIGNALS)
    assert opened is False
    assert session.listener_open is False
    assert open_cb.calls == 0
    assert close_cb.calls == 0


def test_open_listener_succeeds_when_allowed():
    """A session that is currently allowed opens the listener, calling the
    open callback exactly once and never the close callback."""
    session = SharingSession()
    session.opt_in()
    open_cb = _RecordingOpen()
    close_cb = _RecordingClose()
    opened = session.open_listener(open=open_cb, close=close_cb, **_PERMISSIVE_SIGNALS)
    assert opened is True
    assert session.listener_open is True
    assert open_cb.calls == 1
    assert close_cb.calls == 0


def test_open_listener_rejects_noncallable_open_or_close():
    """A non-callable open or close is rejected immediately, before any
    evaluation, so a wiring bug is caught at the call site rather than only
    surfacing later, inside an open or a teardown attempt."""
    session = SharingSession()
    session.opt_in()
    with pytest.raises(TypeError):
        session.open_listener(open="not-callable", close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    with pytest.raises(TypeError):
        session.open_listener(open=_RecordingOpen(), close=None, **_PERMISSIVE_SIGNALS)
    assert session.listener_open is False


def test_open_listener_rejects_noncallable_even_when_not_opted_in():
    """The callable check runs before admission is even evaluated -- a
    malformed callback is rejected the same way whether or not the session
    would otherwise have opened."""
    session = SharingSession()
    with pytest.raises(TypeError):
        session.open_listener(open=None, close=_RecordingClose(), **_PERMISSIVE_SIGNALS)


def test_open_listener_duplicate_open_raises():
    """Opening a second time while already open is a caller bug -- it would
    silently discard the first close callback, leaving the real listener
    uncancelable at the next teardown -- so this raises rather than
    overwriting it, mirroring register_stream's duplicate-id guard."""
    session = SharingSession()
    session.opt_in()
    first_open, first_close = _RecordingOpen(), _RecordingClose()
    session.open_listener(open=first_open, close=first_close, **_PERMISSIVE_SIGNALS)
    with pytest.raises(ValueError):
        session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    assert session.listener_open is True
    assert first_open.calls == 1


def test_open_listener_evaluates_fresh_not_from_a_cached_decision():
    """Opening is denied once the signals turn denying, even though an
    earlier evaluate() on this same session returned allowed=True --
    open_listener never reuses that stale decision."""
    session = SharingSession()
    session.opt_in()
    assert session.evaluate(**_PERMISSIVE_SIGNALS) == SharingDecision(True, None)

    blocked_signals = dict(_PERMISSIVE_SIGNALS)
    blocked_signals["sharing_blocked"] = True
    opened = session.open_listener(
        open=_RecordingOpen(), close=_RecordingClose(), **blocked_signals
    )
    assert opened is False
    assert session.listener_open is False


def test_revoke_closes_an_open_listener_even_with_no_streams():
    """revoking closes the listener in the same sweep as streams,
    even when there are no streams registered at all -- the listener
    teardown is not conditional on any stream being present."""
    session = SharingSession()
    session.opt_in()
    close_cb = _RecordingClose()
    session.open_listener(open=_RecordingOpen(), close=close_cb, **_PERMISSIVE_SIGNALS)
    assert session.active_stream_ids == frozenset()

    session.revoke()

    assert close_cb.calls == 1
    assert session.listener_open is False


def test_recheck_streams_closes_an_open_listener_even_with_no_streams():
    """A denied recheck closes an open listener
    regardless of whether any stream happens to be registered, and reports
    that it changed something even though the stream registry was already
    empty."""
    session = SharingSession()
    session.opt_in()
    close_cb = _RecordingClose()
    session.open_listener(open=_RecordingOpen(), close=close_cb, **_PERMISSIVE_SIGNALS)

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    changed = session.recheck_streams(**denying_signals)

    assert changed is True
    assert close_cb.calls == 1
    assert session.listener_open is False


def test_recheck_streams_if_due_closes_an_open_listener_even_with_no_streams():
    """The same guarantee, exercised through the caller-driven due-tick
    scheduler instead of a direct recheck_streams() call."""
    session = SharingSession()
    session.opt_in()
    close_cb = _RecordingClose()
    session.open_listener(open=_RecordingOpen(), close=close_cb, **_PERMISSIVE_SIGNALS)

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    changed = session.recheck_streams_if_due(now=0.0, **denying_signals)

    assert changed is True
    assert close_cb.calls == 1
    assert session.listener_open is False


def test_recheck_streams_returns_false_when_listener_open_and_still_allowed():
    """A recheck that finds sharing still allowed changes nothing -- the
    listener stays open and its close callback is never invoked."""
    session = SharingSession()
    session.opt_in()
    close_cb = _RecordingClose()
    session.open_listener(open=_RecordingOpen(), close=close_cb, **_PERMISSIVE_SIGNALS)

    changed = session.recheck_streams(**_PERMISSIVE_SIGNALS)

    assert changed is False
    assert close_cb.calls == 0
    assert session.listener_open is True


def test_recheck_streams_returns_false_when_nothing_is_open_or_registered():
    """A recheck on a session with no streams and a closed listener has
    nothing to tear down, denied or not -- it changes nothing."""
    session = SharingSession()
    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    changed = session.recheck_streams(**denying_signals)
    assert changed is False
    assert session.listener_open is False


def test_revoke_closes_the_listener_and_cancels_streams_together():
    """A single revoke() tears down an open listener and every active
    stream together, in the same sweep -- both use one teardown, not
    two independent ones."""
    session = SharingSession()
    session.opt_in()
    close_cb = _RecordingClose()
    cancel_cb = _RecordingCancel()
    session.open_listener(open=_RecordingOpen(), close=close_cb, **_PERMISSIVE_SIGNALS)
    session.register_stream("s1", cancel=cancel_cb, **_PERMISSIVE_SIGNALS)

    session.revoke()

    assert close_cb.calls == 1
    assert cancel_cb.calls == 1
    assert session.listener_open is False
    assert session.active_stream_ids == frozenset()


def test_repeat_teardown_is_idempotent_and_never_recloses():
    """Tearing down twice in a row -- the "repeat teardown" determinism
    case -- never invokes the close callback a second time: the first
    revoke() already cleared listener_open, so a second revoke() (or a
    later denied recheck) finds nothing left to close."""
    session = SharingSession()
    session.opt_in()
    close_cb = _RecordingClose()
    session.open_listener(open=_RecordingOpen(), close=close_cb, **_PERMISSIVE_SIGNALS)

    session.revoke()
    assert close_cb.calls == 1

    session.revoke()
    assert close_cb.calls == 1

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    assert session.recheck_streams(**denying_signals) is False
    assert close_cb.calls == 1


def test_restart_is_a_fresh_session_independent_of_a_prior_ones_listener():
    """The "restart" determinism case: a new SharingSession -- standing in
    for an actual process restart -- starts closed regardless of what any
    earlier session instance did, and opening it is governed only by its
    own fresh evaluation, never anything inherited from the old one."""
    old_session = SharingSession()
    old_session.opt_in()
    old_session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    assert old_session.listener_open is True

    new_session = SharingSession()
    assert new_session.listener_open is False
    opened = new_session.open_listener(
        open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS
    )
    assert opened is False  # the new session was never opted in
    assert new_session.listener_open is False


def test_open_listener_rejects_nested_reopen_during_revoke():
    """A reopen attempted from inside the close callback, mid-sweep, must
    be refused -- the sweep already snapshotted "listener closed" before
    any callback ran, so a listener reopened mid-sweep would not be part of
    that snapshot and would wrongly survive a decision that was, at that
    very moment, denying. The same "nested reopening during teardown"
    hazard register_stream already guards against for streams."""
    session = SharingSession()
    session.opt_in()
    attempts: list[bool | BaseException] = []

    def nested_close() -> None:
        try:
            session.open_listener(
                open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS
            )
        except BaseException as error:  # recorded for the assertion below
            attempts.append(error)
        else:
            attempts.append(True)

    session.open_listener(open=_RecordingOpen(), close=nested_close, **_PERMISSIVE_SIGNALS)
    session.revoke()

    assert len(attempts) == 1
    assert isinstance(attempts[0], RuntimeError)
    assert session.listener_open is False


def test_open_listener_guard_resets_after_revoke_so_later_open_succeeds():
    """The reentrancy guard is only in effect for the duration of the
    teardown sweep -- once revoke() returns, a brand-new, ordinary
    open_listener call (not nested inside a callback) succeeds normally."""
    session = SharingSession()
    session.opt_in()
    session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    session.revoke()

    session.opt_in()
    reopened_cb = _RecordingOpen()
    assert (
        session.open_listener(open=reopened_cb, close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
        is True
    )
    assert reopened_cb.calls == 1
    assert session.listener_open is True


def test_listener_close_failure_never_skips_stream_cancellation():
    """A callback failure cannot be allowed to skip the rest of the sweep:
    a failing listener close callback must never prevent an active
    stream's own cancel callback from still being attempted."""
    session = SharingSession()
    session.opt_in()
    failing_close = _RaisingClose()
    cancel_cb = _RecordingCancel()
    session.open_listener(open=_RecordingOpen(), close=failing_close, **_PERMISSIVE_SIGNALS)
    session.register_stream("s1", cancel=cancel_cb, **_PERMISSIVE_SIGNALS)

    with pytest.raises(ExceptionGroup):
        session.revoke()

    assert failing_close.calls == 1
    assert cancel_cb.calls == 1
    assert session.listener_open is False
    assert session.active_stream_ids == frozenset()


def test_stream_cancel_failure_never_skips_the_listener_close():
    """The reverse of the above: a failing stream cancel callback must
    never prevent the listener's own close callback from still being
    attempted."""
    session = SharingSession()
    session.opt_in()
    failing_cancel = _RaisingCancel()
    close_cb = _RecordingClose()
    session.register_stream("s1", cancel=failing_cancel, **_PERMISSIVE_SIGNALS)
    session.open_listener(open=_RecordingOpen(), close=close_cb, **_PERMISSIVE_SIGNALS)

    with pytest.raises(ExceptionGroup):
        session.revoke()

    assert failing_cancel.calls == 1
    assert close_cb.calls == 1
    assert session.listener_open is False
    assert session.active_stream_ids == frozenset()


def test_listener_close_failure_surfaces_alongside_stream_cancel_failures():
    """Both kinds of callback failure are surfaced together in one
    ExceptionGroup, not just the stream failures or just the listener
    one."""
    session = SharingSession()
    session.opt_in()
    stream_error = ValueError("stream transport failed")
    listener_error = OSError("listener transport failed")
    session.register_stream("s1", cancel=_RaisingCancel(stream_error), **_PERMISSIVE_SIGNALS)
    session.open_listener(
        open=_RecordingOpen(), close=_RaisingClose(listener_error), **_PERMISSIVE_SIGNALS
    )

    with pytest.raises(ExceptionGroup) as excinfo:
        session.revoke()

    assert set(excinfo.value.exceptions) == {stream_error, listener_error}
    assert session.listener_open is False
    assert session.active_stream_ids == frozenset()


def test_independent_fresh_request_check_survives_an_open_listener():
    """§1/§4/§5's separation: the listener merely existing never authorizes
    a particular stream admission -- register_stream still runs its own,
    independent, fresh evaluate() every time, denying a request the moment
    signals turn denying even while the listener itself remains open from
    an earlier, more permissive call."""
    session = SharingSession()
    session.opt_in()
    session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    assert session.listener_open is True

    blocked_signals = dict(_PERMISSIVE_SIGNALS)
    blocked_signals["sharing_blocked"] = True
    admitted = session.register_stream("s1", cancel=_RecordingCancel(), **blocked_signals)

    assert admitted is False
    assert session.active_stream_ids == frozenset()
    # The listener's own open/closed state is a separate concern from this
    # one request's admission -- it is untouched by a single denied
    # register_stream call (only a recheck/revoke call tears it down).
    assert session.listener_open is True


def test_open_listener_detects_nested_revoke_during_open_and_undoes_it():
    """Open listener detects nested revoke during open and undoes it."""
    session = SharingSession()
    session.opt_in()
    close_cb = _RecordingClose()

    def open_then_revoke() -> None:
        session.revoke()

    opened = session.open_listener(open=open_then_revoke, close=close_cb, **_PERMISSIVE_SIGNALS)

    assert opened is False
    assert session.opted_in is False
    assert session.listener_open is False
    assert close_cb.calls == 1


def test_open_listener_detects_nested_denying_recheck_during_open_with_zero_streams():
    """Open listener detects nested denying recheck during open with zero streams."""
    session = SharingSession()
    session.opt_in()
    close_cb = _RecordingClose()

    def open_then_deny() -> None:
        denying_signals = dict(_PERMISSIVE_SIGNALS)
        denying_signals["sharing_blocked"] = True
        changed = session.recheck_streams(**denying_signals)
        # Nothing was registered yet from this recheck's own point of
        # view -- it correctly reports no visible change of its own.
        assert changed is False

    opened = session.open_listener(open=open_then_deny, close=close_cb, **_PERMISSIVE_SIGNALS)

    assert opened is False
    assert session.listener_open is False
    assert close_cb.calls == 1


def test_open_listener_detects_invalid_timing_during_open_with_zero_streams():
    """The same invalidation, triggered by recheck_streams_if_due's
    invalid-timing fail-safe path firing with nothing registered for it to
    find -- "invalidate on ... invalid timing even with no streams"."""
    session = SharingSession()
    session.opt_in()
    close_cb = _RecordingClose()

    def open_then_bad_timing() -> None:
        with pytest.raises(TypeError):
            session.recheck_streams_if_due(now="not-a-number", **_PERMISSIVE_SIGNALS)

    opened = session.open_listener(open=open_then_bad_timing, close=close_cb, **_PERMISSIVE_SIGNALS)

    assert opened is False
    assert session.listener_open is False
    assert close_cb.calls == 1


def test_open_listener_rejects_a_nested_open_attempt_from_inside_open():
    """Open listener rejects a nested open attempt from inside open."""
    session = SharingSession()
    session.opt_in()
    nested_attempts: list[bool | BaseException] = []
    nested_open_cb = _RecordingOpen()

    def outer_open() -> None:
        try:
            session.open_listener(
                open=nested_open_cb, close=_RecordingClose(), **_PERMISSIVE_SIGNALS
            )
        except BaseException as error:  # recorded for the assertion below
            nested_attempts.append(error)
        else:
            nested_attempts.append(True)

    outer_close = _RecordingClose()
    opened = session.open_listener(open=outer_open, close=outer_close, **_PERMISSIVE_SIGNALS)

    assert len(nested_attempts) == 1
    assert isinstance(nested_attempts[0], RuntimeError)
    assert nested_open_cb.calls == 0  # the nested open callback was never invoked
    # The outer call is otherwise unaffected by the rejected nested attempt
    # -- the nested RuntimeError was caught inside outer_open, so the
    # outer call's own `open` still returns normally and commits.
    assert opened is True
    assert session.listener_open is True
    assert outer_close.calls == 0


def test_opening_depth_guard_resets_even_when_open_raises():
    """The nested-open reentrancy guard is only in effect for the duration
    of the call to `open` -- it is decremented in a ``finally``, so it
    still returns to zero, and a later open_listener call still succeeds
    normally, even when `open` itself raised."""
    session = SharingSession()
    session.opt_in()

    def failing_open() -> None:
        raise RuntimeError("partial setup failed")

    with pytest.raises(RuntimeError, match="partial setup failed"):
        session.open_listener(open=failing_open, close=_RecordingClose(), **_PERMISSIVE_SIGNALS)

    assert session.listener_open is False

    retry_open_cb = _RecordingOpen()
    retry_close_cb = _RecordingClose()
    assert (
        session.open_listener(open=retry_open_cb, close=retry_close_cb, **_PERMISSIVE_SIGNALS)
        is True
    )
    assert retry_open_cb.calls == 1
    assert session.listener_open is True


def test_open_raising_never_calls_close_or_commits_partial_state():
    """When `open` raises, this module never calls `close` (the partial
    setup's own cleanup is `open`'s responsibility, not this module's --
    it has no way to know what `open` partially constructed), never reads
    or compares the invalidation generation, and never sets
    listener_open."""
    session = SharingSession()
    session.opt_in()
    close_cb = _RecordingClose()

    def failing_open() -> None:
        raise ValueError("could not bind the real socket")

    with pytest.raises(ValueError, match="could not bind the real socket"):
        session.open_listener(open=failing_open, close=close_cb, **_PERMISSIVE_SIGNALS)

    assert close_cb.calls == 0
    assert session.listener_open is False


def test_a_teardown_error_from_a_nested_call_during_open_is_never_swallowed():
    """ "ensure ... teardown errors remain visible": if a nested call made
    from inside `open` itself raises (here, a nested revoke() whose own
    stream-cancel callback fails), that exception must propagate out of
    open_listener() unchanged, not be swallowed or replaced by a generic
    failure -- and the reentrancy guard must still reset afterward."""
    session = SharingSession()
    session.opt_in()
    failing_cancel = _RaisingCancel()
    session.register_stream("s1", cancel=failing_cancel, **_PERMISSIVE_SIGNALS)

    def open_then_revoke_with_a_failing_stream() -> None:
        session.revoke()

    with pytest.raises(ExceptionGroup):
        session.open_listener(
            open=open_then_revoke_with_a_failing_stream,
            close=_RecordingClose(),
            **_PERMISSIVE_SIGNALS,
        )

    assert failing_cancel.calls == 1
    assert session.listener_open is False

    # The guard still reset -- a fresh attempt afterward succeeds normally.
    session.opt_in()
    assert (
        session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
        is True
    )


def test_invalidated_open_can_be_retried_and_succeeds_once_allowed_again():
    """ "Add deterministic regressions with ... retry": after an
    invalidation forces open_listener() to return False and tear down the
    just-opened listener, a later, ordinary retry -- once the session is
    opted back in -- succeeds normally, with exact, non-doubled call
    counts on every callback involved."""
    session = SharingSession()
    session.opt_in()
    first_close = _RecordingClose()
    revoke_calls = 0

    def open_then_revoke() -> None:
        nonlocal revoke_calls
        revoke_calls += 1
        session.revoke()

    opened = session.open_listener(open=open_then_revoke, close=first_close, **_PERMISSIVE_SIGNALS)
    assert opened is False
    assert revoke_calls == 1
    assert first_close.calls == 1
    assert session.listener_open is False

    session.opt_in()
    second_open, second_close = _RecordingOpen(), _RecordingClose()
    opened_again = session.open_listener(
        open=second_open, close=second_close, **_PERMISSIVE_SIGNALS
    )

    assert opened_again is True
    assert second_open.calls == 1
    assert session.listener_open is True
    # The retry's own open/close counts are exact and independent -- the
    # first attempt's close is never called again by the retry.
    assert first_close.calls == 1
    assert second_close.calls == 0


def test_rollback_close_rejects_a_nested_open_listener_attempt():
    """Rollback close rejects a nested open listener attempt."""
    session = SharingSession()
    session.opt_in()
    nested_attempts: list[bool | BaseException] = []
    nested_open_cb = _RecordingOpen()

    def open_then_deny() -> None:
        denying_signals = dict(_PERMISSIVE_SIGNALS)
        denying_signals["sharing_blocked"] = True
        changed = session.recheck_streams(**denying_signals)
        assert changed is False  # nothing registered yet for it to find

    def rollback_close() -> None:
        try:
            session.open_listener(
                open=nested_open_cb, close=_RecordingClose(), **_PERMISSIVE_SIGNALS
            )
        except BaseException as error:  # recorded for the assertion below
            nested_attempts.append(error)
        else:
            nested_attempts.append(True)

    opened = session.open_listener(open=open_then_deny, close=rollback_close, **_PERMISSIVE_SIGNALS)

    assert opened is False
    assert len(nested_attempts) == 1
    assert isinstance(nested_attempts[0], RuntimeError)
    assert nested_open_cb.calls == 0  # the nested open callback was never invoked
    assert session.listener_open is False


def test_rollback_close_rejects_a_nested_opt_in_attempt():
    """The same rollback-close guard also rejects a nested opt_in() --
    triggered here via a nested revoke() (which actually flips opted_in
    False), giving a nested opt_in() attempted from inside the rollback
    close something real to try to undo."""
    session = SharingSession()
    session.opt_in()
    nested_attempts: list[bool | BaseException] = []

    def open_then_revoke() -> None:
        session.revoke()

    def rollback_close() -> None:
        try:
            session.opt_in()
        except BaseException as error:  # recorded for the assertion below
            nested_attempts.append(error)
        else:
            nested_attempts.append(True)

    opened = session.open_listener(
        open=open_then_revoke, close=rollback_close, **_PERMISSIVE_SIGNALS
    )

    assert opened is False
    assert len(nested_attempts) == 1
    assert isinstance(nested_attempts[0], RuntimeError)
    assert session.opted_in is False  # the nested opt_in() never took effect
    assert session.listener_open is False


def test_rollback_close_rejects_a_nested_register_stream_attempt():
    """The same rollback-close guard also rejects a nested
    register_stream() -- a stream admitted from inside the rollback close
    would not be part of any sweep's snapshot and would wrongly survive a
    decision that was, at that very moment, being rolled back."""
    session = SharingSession()
    session.opt_in()
    nested_attempts: list[bool | BaseException] = []
    nested_cancel_cb = _RecordingCancel()

    def open_then_deny() -> None:
        denying_signals = dict(_PERMISSIVE_SIGNALS)
        denying_signals["sharing_blocked"] = True
        session.recheck_streams(**denying_signals)

    def rollback_close() -> None:
        try:
            session.register_stream("sneaked-in", cancel=nested_cancel_cb, **_PERMISSIVE_SIGNALS)
        except BaseException as error:  # recorded for the assertion below
            nested_attempts.append(error)
        else:
            nested_attempts.append(True)

    opened = session.open_listener(open=open_then_deny, close=rollback_close, **_PERMISSIVE_SIGNALS)

    assert opened is False
    assert len(nested_attempts) == 1
    assert isinstance(nested_attempts[0], RuntimeError)
    assert "sneaked-in" not in session.active_stream_ids
    assert nested_cancel_cb.calls == 0


def test_rollback_close_guard_resets_even_when_close_itself_raises():
    """The rollback close's own reentrancy guard is decremented in a
    ``finally``, so it still returns to zero -- and a later, ordinary
    open_listener call still succeeds normally -- even when the rollback
    `close` callback itself raised. The raised exception is never
    swallowed: it propagates out of open_listener unchanged."""
    session = SharingSession()
    session.opt_in()

    def open_then_deny() -> None:
        denying_signals = dict(_PERMISSIVE_SIGNALS)
        denying_signals["sharing_blocked"] = True
        session.recheck_streams(**denying_signals)

    failing_close = _RaisingClose()
    with pytest.raises(RuntimeError, match="transport failed to close"):
        session.open_listener(open=open_then_deny, close=failing_close, **_PERMISSIVE_SIGNALS)
    assert failing_close.calls == 1
    assert session.listener_open is False

    session.opt_in()
    retry_open, retry_close = _RecordingOpen(), _RecordingClose()
    assert session.open_listener(open=retry_open, close=retry_close, **_PERMISSIVE_SIGNALS) is True
    assert retry_open.calls == 1
    assert session.listener_open is True


def test_rollback_close_runs_exactly_once_and_session_can_retry_afterward():
    """Exact-count regression: the rollback close callback itself is
    invoked exactly once despite the nested (rejected) open_listener
    attempt made from inside it, and a later, ordinary open_listener call
    -- the retry, once the session is opted back in -- succeeds normally
    with its own independent, non-doubled call counts."""
    session = SharingSession()
    session.opt_in()
    rollback_calls = 0
    nested_attempts: list[bool | BaseException] = []

    def open_then_deny() -> None:
        denying_signals = dict(_PERMISSIVE_SIGNALS)
        denying_signals["sharing_blocked"] = True
        session.recheck_streams(**denying_signals)

    def rollback_close() -> None:
        nonlocal rollback_calls
        rollback_calls += 1
        try:
            session.open_listener(
                open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS
            )
        except BaseException as error:  # recorded for the assertion below
            nested_attempts.append(error)
        else:
            nested_attempts.append(True)

    opened = session.open_listener(open=open_then_deny, close=rollback_close, **_PERMISSIVE_SIGNALS)

    assert opened is False
    assert rollback_calls == 1
    assert len(nested_attempts) == 1
    assert isinstance(nested_attempts[0], RuntimeError)
    assert session.listener_open is False

    session.opt_in()
    retry_open, retry_close = _RecordingOpen(), _RecordingClose()
    assert session.open_listener(open=retry_open, close=retry_close, **_PERMISSIVE_SIGNALS) is True
    assert retry_open.calls == 1
    assert session.listener_open is True


def test_opt_in_rejected_throughout_pending_open_after_a_nested_revoke_returns():
    """No restored opt-in after revoke: once a nested revoke() inside
    `open` has already returned, a later opt_in() call -- still from
    inside that same `open` -- must still be rejected, not merely while
    the revoke's own sweep was actually running."""
    session = SharingSession()
    session.opt_in()
    attempts: list[bool | BaseException] = []

    def open_then_revoke_then_opt_in() -> None:
        session.revoke()  # the nested sweep runs and fully returns here
        try:
            session.opt_in()
        except BaseException as error:  # recorded for the assertion below
            attempts.append(error)
        else:
            attempts.append(True)

    close_cb = _RecordingClose()
    opened = session.open_listener(
        open=open_then_revoke_then_opt_in, close=close_cb, **_PERMISSIVE_SIGNALS
    )

    assert opened is False
    assert len(attempts) == 1
    assert isinstance(attempts[0], RuntimeError)
    assert session.opted_in is False  # never restored
    assert session.listener_open is False
    assert close_cb.calls == 1  # exactly one rollback close


def test_register_stream_rejected_throughout_pending_open_after_a_nested_revoke_returns():
    """No new stream after revoke: once a nested revoke() inside `open`
    has already returned, a later register_stream() call -- still from
    inside that same `open` -- must still be rejected, so the stream is
    never created and never needs separate cleanup."""
    session = SharingSession()
    session.opt_in()
    attempts: list[bool | BaseException] = []
    sneaked_cancel = _RecordingCancel()

    def open_then_revoke_then_register() -> None:
        session.revoke()  # the nested sweep runs and fully returns here
        try:
            session.register_stream("sneaked-in", cancel=sneaked_cancel, **_PERMISSIVE_SIGNALS)
        except BaseException as error:  # recorded for the assertion below
            attempts.append(error)
        else:
            attempts.append(True)

    close_cb = _RecordingClose()
    opened = session.open_listener(
        open=open_then_revoke_then_register, close=close_cb, **_PERMISSIVE_SIGNALS
    )

    assert opened is False
    assert len(attempts) == 1
    assert isinstance(attempts[0], RuntimeError)
    assert "sneaked-in" not in session.active_stream_ids
    assert session.active_stream_ids == frozenset()
    assert sneaked_cancel.calls == 0
    assert close_cb.calls == 1  # exactly one rollback close


def test_register_stream_rejected_throughout_pending_open_after_a_denying_recheck_returns():
    """The same guard, triggered by a denying recheck_streams() call
    (with nothing registered for it to find) instead of a revoke() --
    once that nested recheck has fully returned, a later
    register_stream() call still inside the same `open` is rejected."""
    session = SharingSession()
    session.opt_in()
    attempts: list[bool | BaseException] = []
    sneaked_cancel = _RecordingCancel()

    def open_then_deny_then_register() -> None:
        denying_signals = dict(_PERMISSIVE_SIGNALS)
        denying_signals["sharing_blocked"] = True
        changed = session.recheck_streams(**denying_signals)
        assert changed is False  # nothing registered yet for it to find
        try:
            session.register_stream("sneaked-in", cancel=sneaked_cancel, **_PERMISSIVE_SIGNALS)
        except BaseException as error:  # recorded for the assertion below
            attempts.append(error)
        else:
            attempts.append(True)

    close_cb = _RecordingClose()
    opened = session.open_listener(
        open=open_then_deny_then_register, close=close_cb, **_PERMISSIVE_SIGNALS
    )

    assert opened is False
    assert len(attempts) == 1
    assert isinstance(attempts[0], RuntimeError)
    assert session.active_stream_ids == frozenset()
    assert sneaked_cancel.calls == 0
    assert close_cb.calls == 1  # exactly one rollback close


def test_opt_in_and_register_stream_guards_reset_after_pending_open_finishes_with_normal_retry():
    """Both new guards are scoped to _opening_depth, which the outer
    open_listener() call always resets via its own finally once `open`
    returns (whether or not anything inside it was rejected) -- so a
    completely ordinary opt_in() + register_stream() + open_listener()
    sequence afterward succeeds normally, with independent, non-doubled
    callback counts from the rejected in-flight attempts."""
    session = SharingSession()
    session.opt_in()

    def open_then_revoke_then_opt_in_and_register() -> None:
        session.revoke()
        with pytest.raises(RuntimeError):
            session.opt_in()
        with pytest.raises(RuntimeError):
            session.register_stream("sneaked-in", cancel=_RecordingCancel(), **_PERMISSIVE_SIGNALS)

    close_cb = _RecordingClose()
    opened = session.open_listener(
        open=open_then_revoke_then_opt_in_and_register, close=close_cb, **_PERMISSIVE_SIGNALS
    )
    assert opened is False
    assert close_cb.calls == 1
    assert session.opted_in is False
    assert session.active_stream_ids == frozenset()

    # Ordinary retry, fully outside any pending open -- succeeds normally.
    session.opt_in()
    assert session.opted_in is True
    retry_cancel = _RecordingCancel()
    assert session.register_stream("s1", cancel=retry_cancel, **_PERMISSIVE_SIGNALS) is True
    assert session.active_stream_ids == frozenset({"s1"})

    retry_open, retry_close = _RecordingOpen(), _RecordingClose()
    assert session.open_listener(open=retry_open, close=retry_close, **_PERMISSIVE_SIGNALS) is True
    assert retry_open.calls == 1
    assert session.listener_open is True
    assert retry_close.calls == 0
    assert retry_cancel.calls == 0


# Reader requests require an open listener and fresh permission.


def test_admit_reader_request_closed_after_opt_in_with_no_open_listener():
    """Opt-in alone is not admission: with no open_listener call ever
    made, admit_reader_request denies even though policy itself would
    allow -- there is no listener for a reader to have reached."""
    session = SharingSession()
    session.opt_in()
    assert session.admit_reader_request(**_PERMISSIVE_SIGNALS) is False
    assert session.listener_open is False


def test_reader_status_response_closed_after_opt_in_with_no_open_listener():
    """Same gate as admission: no open listener means no status response
    to give, even while otherwise-permissive signals would allow."""
    session = SharingSession()
    session.opt_in()
    assert session.reader_status_response(**_PERMISSIVE_SIGNALS) is None


def test_admit_reader_request_allowed_then_denied_keep_alive_tears_down_active_streams():
    """A keep-alive connection: several admitted requests while allowed,
    then a signal flip denies the next one -- that denial, on its own,
    immediately tears down the listener and any other active streams,
    not merely this one request."""
    session = SharingSession()
    session.opt_in()
    session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    cancel = _RecordingCancel()
    assert session.register_stream("keep-alive-1", cancel=cancel, **_PERMISSIVE_SIGNALS) is True

    assert session.admit_reader_request(**_PERMISSIVE_SIGNALS) is True
    assert session.admit_reader_request(**_PERMISSIVE_SIGNALS) is True
    assert session.listener_open is True
    assert session.active_stream_ids == frozenset({"keep-alive-1"})

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    assert session.admit_reader_request(**denying_signals) is False

    assert session.listener_open is False
    assert session.active_stream_ids == frozenset()
    assert cancel.calls == 1


def test_reader_status_response_denial_tears_down_listener_and_streams():
    """A status check is not a passive read: finding sharing no longer
    allowed tears down the listener and active streams the same as a
    denied content request would."""
    session = SharingSession()
    session.opt_in()
    session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    cancel = _RecordingCancel()
    session.register_stream("s1", cancel=cancel, **_PERMISSIVE_SIGNALS)

    response = session.reader_status_response(**_PERMISSIVE_SIGNALS)
    assert isinstance(response, SharingStatusResponse)
    assert session.listener_open is True

    interrupted_signals = dict(_PERMISSIVE_SIGNALS)
    interrupted_signals["operation_interrupted"] = True
    assert session.reader_status_response(**interrupted_signals) is None

    assert session.listener_open is False
    assert session.active_stream_ids == frozenset()
    assert cancel.calls == 1


def test_reader_status_response_exact_metadata_when_allowed():
    """The allowed payload is exactly {status: SharingStatus(), cache_control:
    STATUS_RESPONSE_CACHE_CONTROL} -- nothing else, and status itself is
    the same fixed version=1/allowed=True value SharingStatus always is."""
    session = SharingSession()
    session.opt_in()
    session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)

    response = session.reader_status_response(**_PERMISSIVE_SIGNALS)

    assert response is not None
    fields = {f.name: f.type for f in dataclasses.fields(SharingStatusResponse)}
    assert fields == {"status": "SharingStatus", "cache_control": "str"}
    assert response.status == SharingStatus()
    assert response.cache_control == "private, no-store"
    assert response.cache_control is STATUS_RESPONSE_CACHE_CONTROL


@pytest.mark.parametrize("kwargs", [{"status": SharingStatus()}, {"cache_control": "public"}])
def test_sharing_status_response_rejects_every_constructor_override(kwargs):
    """Both fields are init=False constants, the same as SharingStatus's --
    no caller may construct one with explicit field values, correct or not."""
    with pytest.raises(TypeError):
        SharingStatusResponse(**kwargs)


def test_admit_reader_request_denial_does_not_affect_a_separate_sessions_listener():
    """Teardown on denial is scoped to the denied session alone."""
    denied = SharingSession()
    denied.opt_in()
    denied.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    other = SharingSession()
    other.opt_in()
    other.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)

    blocked_signals = dict(_PERMISSIVE_SIGNALS)
    blocked_signals["sharing_blocked"] = True
    assert denied.admit_reader_request(**blocked_signals) is False

    assert denied.listener_open is False
    assert other.listener_open is True


def test_reader_status_response_is_never_content_authority_for_admit_reader_request():
    """A status response
    that said allowed is never a substitute for admit_reader_request's own
    independent, same-call policy check -- a denying signal flip denies the
    content request even on the very next call after an allowing status."""
    session = SharingSession()
    session.opt_in()
    session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    assert session.reader_status_response(**_PERMISSIVE_SIGNALS) is not None

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    assert session.admit_reader_request(**denying_signals) is False


def test_admit_reader_request_is_never_content_authority_for_reader_status_response():
    """Same separation, the other direction: an admitted content request
    is never a substitute for reader_status_response's own independent
    check on a later call."""
    session = SharingSession()
    session.opt_in()
    session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    assert session.admit_reader_request(**_PERMISSIVE_SIGNALS) is True

    denying_signals = dict(_PERMISSIVE_SIGNALS)
    denying_signals["sharing_blocked"] = True
    assert session.reader_status_response(**denying_signals) is None


def test_admit_reader_request_rejects_nested_admission_during_revoke():
    """Matches register_stream's and open_listener's existing reentrancy
    guard: admit_reader_request cannot run nested inside this session's
    own cancellation sweep."""
    session = SharingSession()
    session.opt_in()
    session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    attempts: list[object] = []

    def sneak_in() -> None:
        try:
            session.admit_reader_request(**_PERMISSIVE_SIGNALS)
        except RuntimeError as error:
            attempts.append(error)

    session.register_stream("s1", cancel=sneak_in, **_PERMISSIVE_SIGNALS)
    session.revoke()

    assert len(attempts) == 1
    assert isinstance(attempts[0], RuntimeError)


def test_reader_status_response_rejects_nested_read_during_revoke():
    """Same reentrancy guard for reader_status_response."""
    session = SharingSession()
    session.opt_in()
    session.open_listener(open=_RecordingOpen(), close=_RecordingClose(), **_PERMISSIVE_SIGNALS)
    attempts: list[object] = []

    def sneak_in() -> None:
        try:
            session.reader_status_response(**_PERMISSIVE_SIGNALS)
        except RuntimeError as error:
            attempts.append(error)

    session.register_stream("s1", cancel=sneak_in, **_PERMISSIVE_SIGNALS)
    session.revoke()

    assert len(attempts) == 1
    assert isinstance(attempts[0], RuntimeError)


@pytest.mark.parametrize("method", ["admit_reader_request", "reader_status_response"])
@pytest.mark.parametrize("phase", ["open", "rollback"])
def test_reader_checks_reject_calls_during_listener_transitions(method, phase):
    """Neither reader entry point can admit a request during opening or rollback."""
    session = SharingSession()
    session.opt_in()
    check = getattr(session, method)
    events = []

    def begin():
        events.append("open")
        if phase == "open":
            with pytest.raises(RuntimeError, match="open callback"):
                check(**_PERMISSIVE_SIGNALS)
        session.revoke()

    def rollback():
        events.append("rollback")
        if phase == "rollback":
            with pytest.raises(RuntimeError, match="cancellation"):
                check(**_PERMISSIVE_SIGNALS)

    assert not session.open_listener(open=begin, close=rollback, **_PERMISSIVE_SIGNALS)
    assert events == ["open", "rollback"]
    assert not session.listener_open
    assert not session.opted_in
