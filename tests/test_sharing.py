"""Synthetic unit tests for the local sharing policy.

No sockets, no servers, no live services: every case feeds
``evaluate_sharing_policy`` fabricated signals and checks the decision.
"""

import pytest

from tangleark.sharing import (
    SharingDecision,
    SharingDenialReason,
    SharingMode,
    evaluate_sharing_policy,
)


def test_denies_when_not_opted_in():
    decision = evaluate_sharing_policy(
        opted_in=False,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.NOT_OPTED_IN)


def test_denies_when_blocked_even_if_opted_in():
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=True,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.BLOCKED)


def test_denies_when_operation_interrupted():
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=True,
    )
    assert decision == SharingDecision(False, SharingDenialReason.OPERATION_INTERRUPTED)


def test_denies_when_mode_missing():
    decision = evaluate_sharing_policy(
        opted_in=True, sharing_blocked=False, mode=None, operation_interrupted=False
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_MISSING)


def test_denies_offline_mode():
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode="offline",
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_OFFLINE)


def test_denies_recovery_mode():
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode="recovery",
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_RECOVERY)


def test_denies_unknown_mode_string():
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode="mystery",
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_UNKNOWN)


@pytest.mark.parametrize("mode", [SharingMode.CONNECTED, SharingMode.ARK])
def test_allows_only_known_safe_modes_when_fully_opted_in(mode):
    decision = evaluate_sharing_policy(
        opted_in=True, sharing_blocked=False, mode=mode, operation_interrupted=False
    )
    assert decision == SharingDecision(True, None)


def test_mode_may_be_passed_as_plain_string_matching_enum_value():
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode="connected",
        operation_interrupted=False,
    )
    assert decision == SharingDecision(True, None)


def test_revocation_takes_effect_on_the_next_call_only():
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


@pytest.mark.parametrize("opted_in", [False, None, 1, "true", "yes"])
def test_denies_unless_opted_in_is_exactly_true(opted_in):
    decision = evaluate_sharing_policy(
        opted_in=opted_in,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.NOT_OPTED_IN)


@pytest.mark.parametrize("sharing_blocked", [None, 1, 0, "false", "true", [], {}])
def test_malformed_blocked_signal_fails_closed(sharing_blocked):
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=sharing_blocked,
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert decision == SharingDecision(False, SharingDenialReason.BLOCKED_SIGNAL_INVALID)


@pytest.mark.parametrize("operation_interrupted", [None, 1, 0, "false", "true", [], {}])
def test_malformed_interrupted_signal_fails_closed(operation_interrupted):
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=operation_interrupted,
    )
    assert decision == SharingDecision(False, SharingDenialReason.INTERRUPTED_SIGNAL_INVALID)


@pytest.mark.parametrize("mode", [123, 1.5, [], {}, (SharingMode.CONNECTED,), b"connected"])
def test_unrecognized_mode_type_fails_closed(mode):
    decision = evaluate_sharing_policy(
        opted_in=True, sharing_blocked=False, mode=mode, operation_interrupted=False
    )
    assert decision == SharingDecision(False, SharingDenialReason.MODE_INVALID_TYPE)


def test_malformed_blocked_signal_is_checked_before_mode_is_even_inspected():
    # An invalid blocked signal must fail closed regardless of what mode says,
    # so a caller cannot mask a wiring bug by also sending a safe-looking mode.
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked="not-a-bool",
        mode=SharingMode.CONNECTED,
        operation_interrupted=False,
    )
    assert decision.allowed is False
    assert decision.reason is SharingDenialReason.BLOCKED_SIGNAL_INVALID


def test_omitted_operation_interrupted_raises_instead_of_defaulting_to_safe():
    # operation_interrupted has no default on purpose: a caller that forgets
    # to wire it must get a hard TypeError, never a silent "not interrupted"
    # assumption that could let sharing through.
    with pytest.raises(TypeError):
        evaluate_sharing_policy(  # type: ignore[call-arg]
            opted_in=True,
            sharing_blocked=False,
            mode=SharingMode.CONNECTED,
        )


@pytest.mark.parametrize("operation_interrupted", ["unknown", "interrupted", object()])
def test_unrecognized_interrupted_signal_value_fails_closed(operation_interrupted):
    decision = evaluate_sharing_policy(
        opted_in=True,
        sharing_blocked=False,
        mode=SharingMode.CONNECTED,
        operation_interrupted=operation_interrupted,
    )
    assert decision == SharingDecision(False, SharingDenialReason.INTERRUPTED_SIGNAL_INVALID)
