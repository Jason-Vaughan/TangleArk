"""Local, pure sharing policy.

Decides whether a LAN-visible read-only request may proceed. This module
owns no socket, server, or credential and performs no I/O: it is evaluated
fresh on every call from signals the caller (PM-owned wiring) injects, so a
revoked opt-in, a blocked signal, or a mode change takes effect on the very
next call rather than needing any cache to be invalidated.

Default is deny. A request is allowed only when the operator has opted in,
nothing has blocked sharing, no operation is mid-interruption, and the
injected mode is explicitly ``connected``. A missing, unknown, offline,
recovery, or ARK mode all deny -- ARK is this product's offline mode by
another name (README, "offline (ARK mode)"), so it is never safe to share
in, the same as ``offline`` and ``recovery``.

Every signal is validated before it is trusted: ``opted_in`` must be the
boolean ``True`` itself, not merely truthy; ``sharing_blocked`` and
``operation_interrupted`` must be actual booleans; ``mode`` must be a
string or :class:`SharingMode`. Anything missing, malformed, or of an
unrecognized type fails closed rather than falling through to a default.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class SharingMode(StrEnum):
    """Modes a caller may report to the sharing policy.

    Only ``CONNECTED`` is ever allowed. ``ARK`` is recognized so it can be
    denied with a clear, dedicated reason rather than falling through to
    "unknown" -- it is this product's offline mode (README, "offline (ARK
    mode)"), not a second safe mode.
    """

    CONNECTED = "connected"
    ARK = "ark"


_ALLOWED_MODES = frozenset({SharingMode.CONNECTED})
_EXPLICIT_DENY_MODE_VALUES = frozenset({"offline", "recovery", "ark"})


class SharingDenialReason(StrEnum):
    """Why a sharing request was denied, for the caller to log or surface."""

    NOT_OPTED_IN = "not_opted_in"
    BLOCKED = "blocked"
    BLOCKED_SIGNAL_INVALID = "blocked_signal_invalid"
    OPERATION_INTERRUPTED = "operation_interrupted"
    INTERRUPTED_SIGNAL_INVALID = "interrupted_signal_invalid"
    MODE_MISSING = "mode_missing"
    MODE_INVALID_TYPE = "mode_invalid_type"
    MODE_OFFLINE = "mode_offline"
    MODE_RECOVERY = "mode_recovery"
    MODE_ARK = "mode_ark"
    MODE_UNKNOWN = "mode_unknown"


@dataclass(frozen=True)
class SharingDecision:
    """The outcome of one policy evaluation. Never cache this; re-evaluate per request."""

    allowed: bool
    reason: SharingDenialReason | None = None


def evaluate_sharing_policy(
    *,
    opted_in: bool,
    sharing_blocked: bool,
    mode: str | SharingMode | None,
    operation_interrupted: bool,
) -> SharingDecision:
    """Decide whether a LAN read-only sharing request may proceed right now.

    Every argument must reflect the current call only; the caller is
    responsible for re-evaluating this on each request rather than caching
    a prior decision. ``mode`` may be a :class:`SharingMode`, its string
    value, or any other string the caller observed (denied as unknown).
    Only ``connected`` is ever allowed; ``ark`` is this product's offline
    mode by another name and always denies, the same as ``offline`` and
    ``recovery``.

    Signals are validated, not just truth-tested: ``opted_in`` must be
    ``True`` itself, ``sharing_blocked`` and ``operation_interrupted`` must
    be real booleans, and ``mode`` must be a string or ``SharingMode``.
    A malformed or unrecognized-type signal fails closed, the same as an
    explicit deny.

    ``operation_interrupted`` has no default: a caller that omits it gets a
    ``TypeError`` instead of a silent "not interrupted" assumption, because
    a default here would let a wiring bug that forgets this argument default
    straight into allowing sharing.
    """
    if opted_in is not True:
        return SharingDecision(False, SharingDenialReason.NOT_OPTED_IN)
    if not isinstance(sharing_blocked, bool):
        return SharingDecision(False, SharingDenialReason.BLOCKED_SIGNAL_INVALID)
    if sharing_blocked:
        return SharingDecision(False, SharingDenialReason.BLOCKED)
    if not isinstance(operation_interrupted, bool):
        return SharingDecision(False, SharingDenialReason.INTERRUPTED_SIGNAL_INVALID)
    if operation_interrupted:
        return SharingDecision(False, SharingDenialReason.OPERATION_INTERRUPTED)
    if mode is None:
        return SharingDecision(False, SharingDenialReason.MODE_MISSING)
    if not isinstance(mode, str):
        # SharingMode subclasses str, so this also accepts SharingMode members
        # while rejecting ints, lists, bytes and any other unrecognized type.
        return SharingDecision(False, SharingDenialReason.MODE_INVALID_TYPE)

    mode_value = mode.value if isinstance(mode, SharingMode) else mode
    if mode_value in _EXPLICIT_DENY_MODE_VALUES:
        reason = {
            "offline": SharingDenialReason.MODE_OFFLINE,
            "recovery": SharingDenialReason.MODE_RECOVERY,
            "ark": SharingDenialReason.MODE_ARK,
        }[mode_value]
        return SharingDecision(False, reason)

    try:
        resolved_mode = SharingMode(mode_value)
    except ValueError:
        return SharingDecision(False, SharingDenialReason.MODE_UNKNOWN)

    if resolved_mode not in _ALLOWED_MODES:
        return SharingDecision(False, SharingDenialReason.MODE_UNKNOWN)

    return SharingDecision(True, None)
