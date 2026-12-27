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
