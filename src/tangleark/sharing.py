"""Decide whether a read-only LAN request can proceed.

The caller supplies fresh local signals and owns all transport and timing.
Each session starts opted out. Check every request independently, including
requests on an existing connection. A status response conveys no authority.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Hashable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Literal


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


@dataclass(frozen=True)
class SharingStatus:
    """Display-only reader capability signal.

    Exists only while sharing is currently allowed -- there is no instance
    carrying a denial reason or any other value; a denial is represented by
    ``None`` itself, never an instance with ``allowed=False``, mirroring
    the fixed response schema. Not a credential: nothing here is presented
    back to gain access, so there is nothing to leak or replay, and a
    content request still goes through its own fresh policy check
    regardless of what this signal last said.

    Both fields are ``init=False`` constants: there is deliberately no
    constructor argument for either, so ``SharingStatus(version=2,
    allowed=False)`` is rejected at the signature level rather than merely
    "the wrong values" -- the fixed shape is the only shape this class can
    ever hold. The only place that ever builds one is
    :meth:`SharingSession.status`, and only by calling ``SharingStatus()``.
    """

    version: int = field(default=1, init=False)
    allowed: bool = field(default=True, init=False)


STATUS_RESPONSE_CACHE_CONTROL: str = "private, no-store"
"""Cache-Control value for the display-only reader status response."""


@dataclass(frozen=True)
class SharingStatusResponse:
    """Pair the fixed reader status payload with its cache policy."""

    status: SharingStatus = field(default=SharingStatus(), init=False)
    cache_control: str = field(default=STATUS_RESPONSE_CACHE_CONTROL, init=False)


def derive_sharing_mode(
    *,
    runtime_mode: Literal["online", "offline"],
    setup_complete: bool,
    local_ready: bool,
    recovery_in_progress: bool,
) -> str | None:
    """Pure derivation of evaluate_sharing_policy's `mode` argument from
    already-resolved local signals. No WAN probe and no dependency on live
    internet reachability -- every input here must already be a trusted
    local fact when this is called. Recovery overrides online. Returns
    None (not an omitted keyword) when the state cannot be positively
    classified -- including a malformed or unrecognized signal -- so the
    caller still passes mode=None explicitly rather than falling through
    to a guessed "connected"."""
    if not isinstance(recovery_in_progress, bool):
        return None
    if recovery_in_progress:
        return "recovery"
    if not isinstance(setup_complete, bool) or not isinstance(local_ready, bool):
        return None
    if setup_complete is not True or local_ready is not True:
        return None
    if type(runtime_mode) is not str:
        # Exact built-in str only -- a str subclass or str-alike (e.g.
        # collections.UserString) could satisfy == "online" without being
        # the trusted local value this helper is contracted to receive.
        return None
    if runtime_mode == "offline":
        return SharingMode.ARK
    if runtime_mode == "online":
        return SharingMode.CONNECTED
    return None


STREAM_RECHECK_BOUND_SECONDS: float = 1.0
"""Target interval for caller-driven checks, in seconds."""


def stream_recheck_is_due(elapsed_seconds: float) -> bool:
    """Pure helper: has at least :data:`STREAM_RECHECK_BOUND_SECONDS`
    elapsed since the wiring layer's last :meth:`SharingSession.
    recheck_streams` call?

    Takes the elapsed time as an explicit argument rather than reading any
    clock itself, so the 1-second bound is covered
    by a deterministic, clock-free test -- never a real sleep -- and the
    wiring layer remains the sole owner of actual timing.

    Rejects ``NaN`` and either infinity, not just a negative value: a
    comparison against ``NaN`` is always ``False`` in Python, so without
    this check ``stream_recheck_is_due(float("nan"))`` would silently
    return "not due" -- indistinguishable from a legitimate, small elapsed
    time -- instead of surfacing the caller's malformed timing value.
    """
    if isinstance(elapsed_seconds, bool) or not isinstance(elapsed_seconds, (int, float)):
        raise TypeError("elapsed_seconds must be an int or float, not bool")
    if not math.isfinite(elapsed_seconds):
        raise ValueError("elapsed_seconds must be finite, not NaN or infinite")
    if elapsed_seconds < 0:
        raise ValueError("elapsed_seconds must not be negative")
    return elapsed_seconds >= STREAM_RECHECK_BOUND_SECONDS


_MAX_EXACT_FLOAT_INT = 1 << 53
"""2**53: the boundary up to which *every* consecutive integer is exactly
representable as an IEEE-754 double. Beyond it, not every integer survives
conversion to float (though some larger ones, such as exact powers of two,
still do) -- see :func:`_checked_elapsed`, which treats this boundary as a
conservative cutoff for a type-mismatched pair, not a precise one."""


def _checked_elapsed(now: int | float, last: int | float) -> int | float:
    """Subtract finite clock readings with ordinary float rounding.

    Accept only built-in integers and floats. Integer subtraction stays exact.
    For mixed types, conservatively reject integer magnitudes above 2**53,
    where conversion can round distinct values to the same float. Reject
    nonfinite float inputs and overflow to infinity.
    """
    for value, name in ((now, "now"), (last, "last")):
        if type(value) is not int and type(value) is not float:
            raise TypeError(f"{name} must be exactly int or float")
        if type(value) is float and not math.isfinite(value):
            raise ValueError(f"{name} must be finite, not NaN or infinite")

    if type(now) is not type(last):
        unsafe_operand = now if type(now) is int else last
        if abs(unsafe_operand) > _MAX_EXACT_FLOAT_INT:
            raise ValueError(
                "elapsed time cannot be computed exactly: mixing an int and a "
                "float reading where the int's magnitude exceeds 2**53 risks "
                "silently losing precision in the implicit float conversion "
                "Python's subtraction would otherwise perform"
            )

    result = now - last
    if type(result) is float and not math.isfinite(result):
        raise ValueError("elapsed time overflowed to a non-finite value")
    return result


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


class SharingSession:
    """Track consent, stream callbacks, listener state and poll times in memory.

    New sessions start opted out. Only explicit opt-in grants consent.
    Each request still requires a fresh decision using current local signals.
    The caller owns transport resources and supplies callbacks for cleanup.
    """

    def __init__(self) -> None:
        """Start opted out, with no active streams and the listener closed.
        No parameter here can restore a prior grant, a prior stream, or a
        prior open listener -- a freshly constructed session (restart,
        upgrade, rollback alike) always begins from this same closed
        state."""
        self._opted_in = False
        self._active_streams: dict[Hashable, Callable[[], None]] = {}
        self._cancellation_depth = 0
        self._last_recheck_at: float | None = None
        self._last_polled_at: float | None = None
        self._listener_open = False
        self._listener_close: Callable[[], None] | None = None
        self._opening_depth = 0
        self._open_generation = 0

    @property
    def opted_in(self) -> bool:
        """The current opt-in state, set only by :meth:`opt_in`/:meth:`revoke`."""
        return self._opted_in

    @property
    def active_stream_ids(self) -> frozenset[Hashable]:
        """A snapshot of currently-registered stream ids. Always a fresh,
        independent ``frozenset`` -- mutating or holding onto the result can
        never affect this session's actual registry."""
        return frozenset(self._active_streams)

    @property
    def listener_open(self) -> bool:
        """Whether this session currently believes the LAN-reader listener
        is open, set only by a successful :meth:`open_listener` call and
        cleared only by the same teardown sweep that cancels streams
        (:meth:`revoke`, or a :meth:`recheck_streams`/
        :meth:`recheck_streams_if_due` call that finds sharing no longer
        allowed)."""
        return self._listener_open

    def opt_in(self) -> None:
        """Record explicit operator consent for this session without opening a listener.

        Reject calls during opening and teardown so callbacks cannot undo revocation.
        """
        if self._cancellation_depth > 0:
            raise RuntimeError(
                "cannot opt in while a cancellation sweep (revoke or recheck_streams) "
                "is in progress on this session"
            )
        if self._opening_depth > 0:
            raise RuntimeError(
                "cannot opt in while an open_listener call's open callback "
                "is in progress on this session"
            )
        self._opted_in = True

    def revoke(self) -> None:
        """Withdraw consent immediately and tear down the listener and all streams."""
        self._opted_in = False
        self._cancel_all_streams()

    def _invalidate_pending_opens(self) -> None:
        """Invalidate any pending open, even when no resources are registered."""
        self._open_generation += 1

    def _cancel_all_streams(self) -> None:
        """Detach all streams and the listener before running their cleanup callbacks.

        Prevent new admissions until the last callback finishes. Attempt every
        callback, then report failures together, including cancellation exceptions.
        """
        self._invalidate_pending_opens()
        self._cancellation_depth += 1
        try:
            streams = list(self._active_streams.items())
            self._active_streams.clear()
            listener_was_open = self._listener_open
            listener_close = self._listener_close
            self._listener_open = False
            self._listener_close = None

            errors: list[BaseException] = []
            for _stream_id, cancel in streams:
                try:
                    cancel()
                except BaseException as error:  # collected, not swallowed -- see below
                    errors.append(error)
            if listener_was_open:
                assert listener_close is not None
                try:
                    listener_close()
                except BaseException as error:  # collected, not swallowed -- see above
                    errors.append(error)
            if errors:
                raise BaseExceptionGroup(
                    "one or more stream cancel or listener close callbacks failed", errors
                )
        finally:
            self._cancellation_depth -= 1

    def evaluate(
        self,
        *,
        sharing_blocked: bool,
        operation_interrupted: bool,
        runtime_mode: Literal["online", "offline"],
        setup_complete: bool,
        local_ready: bool,
        recovery_in_progress: bool,
    ) -> SharingDecision:
        """Decide whether a request may proceed right now.

        Derives ``mode`` fresh from the four local runtime signals via
        :func:`derive_sharing_mode`, then checks it and every other signal,
        plus this session's current :attr:`opted_in`, via
        :func:`evaluate_sharing_policy`. Every argument must reflect the
        caller's current, live reading of that signal -- this method holds
        no cache of its own and re-runs both steps in full on every call.
        """
        mode = derive_sharing_mode(
            runtime_mode=runtime_mode,
            setup_complete=setup_complete,
            local_ready=local_ready,
            recovery_in_progress=recovery_in_progress,
        )
        return evaluate_sharing_policy(
            opted_in=self._opted_in,
            sharing_blocked=sharing_blocked,
            mode=mode,
            operation_interrupted=operation_interrupted,
        )

    def register_stream(
        self,
        stream_id: Hashable,
        *,
        cancel: Callable[[], None],
        sharing_blocked: bool,
        operation_interrupted: bool,
        runtime_mode: Literal["online", "offline"],
        setup_complete: bool,
        local_ready: bool,
        recovery_in_progress: bool,
    ) -> bool:
        """Register a unique stream and its cancellation callback if policy allows.

        Return False on denial. Reject duplicate IDs and non-callable callbacks.
        An open or teardown callback cannot admit streams, even after a nested
        revocation has finished. Unregister the stream on normal completion.
        """
        if self._cancellation_depth > 0:
            raise RuntimeError(
                "cannot register a stream while a cancellation sweep "
                "(revoke or recheck_streams) is in progress on this session"
            )
        if self._opening_depth > 0:
            raise RuntimeError(
                "cannot register a stream while an open_listener call's "
                "open callback is in progress on this session"
            )
        if not callable(cancel):
            raise TypeError("cancel must be callable")
        if stream_id in self._active_streams:
            raise ValueError(f"stream {stream_id!r} is already registered")
        decision = self.evaluate(
            sharing_blocked=sharing_blocked,
            operation_interrupted=operation_interrupted,
            runtime_mode=runtime_mode,
            setup_complete=setup_complete,
            local_ready=local_ready,
            recovery_in_progress=recovery_in_progress,
        )
        if decision.allowed is not True:
            return False
        self._active_streams[stream_id] = cancel
        return True

    def open_listener(
        self,
        *,
        open: Callable[[], None],
        close: Callable[[], None],
        sharing_blocked: bool,
        operation_interrupted: bool,
        runtime_mode: Literal["online", "offline"],
        setup_complete: bool,
        local_ready: bool,
        recovery_in_progress: bool,
    ) -> bool:
        """Open the reader listener only after a fresh policy check.

        Return False on denial. A successful open transfers cleanup to the session.
        If open raises, the caller must clean up any partially acquired resources.
        If a revoke, denial or timing error invalidates a pending open, close the
        new listener once and return False. Cleanup errors propagate to the caller.

        Reject duplicate opens and block new admissions during open and cleanup.
        The caller must still check each request independently.
        """
        if self._cancellation_depth > 0:
            raise RuntimeError(
                "cannot open the listener while a cancellation sweep "
                "(revoke or recheck_streams) is in progress on this session"
            )
        if self._opening_depth > 0:
            raise RuntimeError(
                "cannot open the listener while another open_listener call "
                "is already in progress on this session"
            )
        if not callable(open) or not callable(close):
            raise TypeError("open and close must both be callable")
        if self._listener_open:
            raise ValueError("the listener is already open on this session")
        decision = self.evaluate(
            sharing_blocked=sharing_blocked,
            operation_interrupted=operation_interrupted,
            runtime_mode=runtime_mode,
            setup_complete=setup_complete,
            local_ready=local_ready,
            recovery_in_progress=recovery_in_progress,
        )
        if decision.allowed is not True:
            return False

        generation_before = self._open_generation
        self._opening_depth += 1
        try:
            open()
        finally:
            self._opening_depth -= 1

        if self._open_generation != generation_before:
            self._cancellation_depth += 1
            try:
                close()
            finally:
                self._cancellation_depth -= 1
            return False

        self._listener_open = True
        self._listener_close = close
        return True

    def recheck_streams(
        self,
        *,
        sharing_blocked: bool,
        operation_interrupted: bool,
        runtime_mode: Literal["online", "offline"],
        setup_complete: bool,
        local_ready: bool,
        recovery_in_progress: bool,
    ) -> bool:
        """Reevaluate current signals and close the listener and streams on denial.

        Return True if resources were torn down. A denial also invalidates a
        pending open, even if there were no resources to close.
        """
        decision = self.evaluate(
            sharing_blocked=sharing_blocked,
            operation_interrupted=operation_interrupted,
            runtime_mode=runtime_mode,
            setup_complete=setup_complete,
            local_ready=local_ready,
            recovery_in_progress=recovery_in_progress,
        )
        if decision.allowed is True:
            return False
        self._invalidate_pending_opens()
        if not self._active_streams and not self._listener_open:
            return False
        self._cancel_all_streams()
        return True

    def recheck_streams_if_due(
        self,
        *,
        now: float,
        sharing_blocked: bool,
        operation_interrupted: bool,
        runtime_mode: Literal["online", "offline"],
        setup_complete: bool,
        local_ready: bool,
        recovery_in_progress: bool,
    ) -> bool:
        """Recheck immediately on the first poll and when the interval has elapsed.

        Supply fresh signals and a finite monotonic time in seconds. Call revoke
        if signal acquisition fails before this method can run. The caller owns
        the polling schedule and must check each request separately.

        Track the last poll to detect backward time. Only an actual scheduled
        recheck resets the interval. Invalid timing invalidates pending opens,
        tears down active resources and raises. If cleanup also fails, its error
        group retains the timing error as __context__.

        Return True only when a due recheck tore down active resources.
        """
        try:
            if type(now) is not int and type(now) is not float:
                raise TypeError(
                    "now must be exactly int or float -- bool, any int/float "
                    "subclass, and any other type are rejected too, since a "
                    "subclass can override arithmetic this method relies on"
                )
            if not math.isfinite(now):
                raise ValueError("now must be finite, not NaN or infinite")
            if self._last_polled_at is not None and now < self._last_polled_at:
                raise ValueError(
                    "now must not precede a previously observed poll on this "
                    "session -- the clock appears to have gone backward"
                )
            if self._last_recheck_at is None:
                due = True
            else:
                elapsed = _checked_elapsed(now, self._last_recheck_at)
                due = stream_recheck_is_due(elapsed)
        except Exception:
            self._invalidate_pending_opens()
            if self._active_streams or self._listener_open:
                self._cancel_all_streams()
            raise

        self._last_polled_at = now
        if not due:
            return False

        self._last_recheck_at = now
        return self.recheck_streams(
            sharing_blocked=sharing_blocked,
            operation_interrupted=operation_interrupted,
            runtime_mode=runtime_mode,
            setup_complete=setup_complete,
            local_ready=local_ready,
            recovery_in_progress=recovery_in_progress,
        )

    def unregister_stream(self, stream_id: Hashable) -> None:
        """Forget a completed stream without canceling it. Ignore absent IDs."""
        self._active_streams.pop(stream_id, None)

    def status(
        self,
        *,
        sharing_blocked: bool,
        operation_interrupted: bool,
        runtime_mode: Literal["online", "offline"],
        setup_complete: bool,
        local_ready: bool,
        recovery_in_progress: bool,
    ) -> SharingStatus | None:
        """The display-only reader capability signal for this session's
        current state, re-evaluated fresh every call via :meth:`evaluate` --
        nothing here is cached, so a caller that calls this again after a
        revocation, a block signal, an interruption, or a loss of local
        readiness gets ``None`` on the very next call, never a stale signal
        left over from an earlier, more permissive call. Carries no
        credential and no denial reason: a non-``None`` result never
        contains anything a reader could replay to skip the real
        per-request :meth:`evaluate` check a content request still needs.

        Deliberately takes no ``decision`` argument of its own and calls no
        helper that would -- the fixed result is derived here, from this
        call's own fresh :meth:`evaluate`, and nowhere else. A function
        taking an externally supplied :class:`SharingDecision` would let a
        caller feed back an old, cached decision and get a stale
        ``allowed=True`` after this session had already revoked; there is
        no such function in this module for that reason.
        """
        decision = self.evaluate(
            sharing_blocked=sharing_blocked,
            operation_interrupted=operation_interrupted,
            runtime_mode=runtime_mode,
            setup_complete=setup_complete,
            local_ready=local_ready,
            recovery_in_progress=recovery_in_progress,
        )
        if decision.allowed is not True:
            return None
        return SharingStatus()

    def _admit_gated_on_open_listener(
        self,
        *,
        sharing_blocked: bool,
        operation_interrupted: bool,
        runtime_mode: Literal["online", "offline"],
        setup_complete: bool,
        local_ready: bool,
        recovery_in_progress: bool,
    ) -> bool:
        """Shared gate for the transport-independent reader entry points.

        Unlike :meth:`evaluate` alone, admission here also requires the
        listener to currently be open -- a policy-allowed decision with no
        open listener is still a denial, because there is, by construction,
        no LAN-reachable endpoint for a reader to have reached. On any
        denial (policy or listener), tears down the listener and every
        active stream immediately, the same as :meth:`revoke` -- this gate
        is used by content admission and the status response alike, so
        neither one can deny this one caller while quietly leaving the
        listener or other streams running for the next.
        """
        decision = self.evaluate(
            sharing_blocked=sharing_blocked,
            operation_interrupted=operation_interrupted,
            runtime_mode=runtime_mode,
            setup_complete=setup_complete,
            local_ready=local_ready,
            recovery_in_progress=recovery_in_progress,
        )
        admitted = decision.allowed is True and self._listener_open
        if not admitted:
            self._invalidate_pending_opens()
            if self._active_streams or self._listener_open:
                self._cancel_all_streams()
        return admitted

    def admit_reader_request(
        self,
        *,
        sharing_blocked: bool,
        operation_interrupted: bool,
        runtime_mode: Literal["online", "offline"],
        setup_complete: bool,
        local_ready: bool,
        recovery_in_progress: bool,
    ) -> bool:
        """Check permission for one content request, including keep-alive requests.

        Require an open listener and fresh local signals. Denial closes the
        listener and cancels active streams. Opening and cleanup callbacks
        cannot admit new requests.
        """
        if self._cancellation_depth > 0:
            raise RuntimeError(
                "cannot admit a reader request while a cancellation sweep "
                "(revoke or recheck_streams) is in progress on this session"
            )
        if self._opening_depth > 0:
            raise RuntimeError(
                "cannot admit a reader request while an open_listener call's "
                "open callback is in progress on this session"
            )
        return self._admit_gated_on_open_listener(
            sharing_blocked=sharing_blocked,
            operation_interrupted=operation_interrupted,
            runtime_mode=runtime_mode,
            setup_complete=setup_complete,
            local_ready=local_ready,
            recovery_in_progress=recovery_in_progress,
        )

    def reader_status_response(
        self,
        *,
        sharing_blocked: bool,
        operation_interrupted: bool,
        runtime_mode: Literal["online", "offline"],
        setup_complete: bool,
        local_ready: bool,
        recovery_in_progress: bool,
    ) -> SharingStatusResponse | None:
        """Return display-only status and cache metadata when reading is allowed.

        A denial tears down active resources and returns None. Check subsequent
        content requests independently with admit_reader_request.
        """
        if self._cancellation_depth > 0:
            raise RuntimeError(
                "cannot read the reader status response while a cancellation "
                "sweep (revoke or recheck_streams) is in progress on this "
                "session"
            )
        if self._opening_depth > 0:
            raise RuntimeError(
                "cannot read the reader status response while an "
                "open_listener call's open callback is in progress on this "
                "session"
            )
        admitted = self._admit_gated_on_open_listener(
            sharing_blocked=sharing_blocked,
            operation_interrupted=operation_interrupted,
            runtime_mode=runtime_mode,
            setup_complete=setup_complete,
            local_ready=local_ready,
            recovery_in_progress=recovery_in_progress,
        )
        if not admitted:
            return None
        return SharingStatusResponse()
