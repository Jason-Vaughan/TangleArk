"""Serialized household reader lifecycle model. No network or authentication adapter."""

import math
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from tangleark.sharing import SharingSession, _checked_elapsed


class State(StrEnum):
    """Status for the local owner only."""

    OFF = "Off"
    STARTING = "Starting sharing"
    ON = "Sharing"
    STOPPING = "Stopping sharing"
    UNCERTAIN = "Could not confirm sharing stopped"


class Handle(Protocol):
    """An inert, exclusively owned stage. Close must also cover partial activation."""

    def activate(self) -> None:
        """Run one bounded step, raising on any failure."""
        ...

    def close(self) -> bool:
        """Return exactly True only when confirmed closed. Retry must be safe."""
        ...


@dataclass(frozen=True)
class Opening:
    """Inert stages for one explicitly selected interface, possibly multiple origins."""

    interface: str
    reservations: tuple[Handle, ...]
    bindings: tuple[Handle, ...]
    timer: Handle
    acceptors: tuple[Handle, ...]


class ReaderLifecycle:
    """Single event-loop owner. Only stop may interrupt a bounded callback.

    The caller supplies fresh local signals and an inert plan after authenticated
    local confirmation. No handle may be shared or activated outside this owner.
    The timer must deliver tick at least once per second, even when idle.
    """

    def __init__(self, signals: Callable[[], dict], clock: Callable[[], float]):
        self._signals = signals
        self._clock = clock
        self._state = State.OFF
        self._generation = object()
        self._session = SharingSession()
        self._busy = False
        self._owned: dict[object, Handle] = {}
        self._acceptors: set[object] = set()
        self._responses: set[object] = set()
        self._last: float | None = None
        self._tick: float | None = None

    @property
    def state(self) -> State:
        """Never indicate Off while an unconfirmed resource remains."""
        return self._state

    def stop(self) -> None:
        """Invalidate callbacks immediately. Finish cleanup after the current step."""
        if self._state in (State.OFF, State.STOPPING):
            return
        self._generation = object()
        self._state = State.STOPPING
        if not self._busy:
            self._drain()

    def _drain(self) -> None:
        """Detach session bookkeeping, then sweep even if individual closes fail."""
        interruptions = []
        self._session.revoke()
        self._responses.clear()
        # Stop accepting first, then unwind remaining stages in reverse order.
        order = sorted(reversed(self._owned), key=lambda key: key not in self._acceptors)
        for key in order:
            handle = self._owned[key]
            try:
                if handle.close() is True:
                    del self._owned[key]
                    self._acceptors.discard(key)
            except Exception:
                continue
            except BaseException as error:
                interruptions.append(error)
        self._acceptors.intersection_update(self._owned)
        self._state = State.UNCERTAIN if self._owned else State.OFF
        if interruptions:
            raise BaseExceptionGroup("cleanup interrupted", interruptions)

    def _run(self, generation: object, action: Callable[[], None]) -> bool:
        """Serialize steps and refuse stale work without disturbing a new owner."""
        if (
            generation is not self._generation
            or self._busy
            or self._state not in (State.STARTING, State.ON)
        ):
            return False
        self._busy = True
        success = False
        try:
            action()
            success = self._generation is generation
            return success
        except Exception:
            return False
        finally:
            if not success:
                self.stop()
            self._busy = False
            if self._state == State.STOPPING:
                self._drain()

    def _check(self) -> dict:
        """Validate clock continuity and fresh policy independently of timer delivery."""
        signals = self._signals()
        now = self._clock()
        if type(now) not in (float, int) or not math.isfinite(now) or now < 0:
            raise ValueError("invalid clock")
        if (
            self._last is not None
            and self._tick is not None
            and (_checked_elapsed(now, self._last) < 0 or _checked_elapsed(now, self._tick) > 1)
        ):
            raise ValueError("missed deadline")
        self._last = now
        if self._tick is None:
            self._tick = now
        if self._state not in (State.STARTING, State.ON):
            raise ValueError("revoked")
        if not self._session.evaluate(**signals).allowed:
            raise ValueError("sharing denied")
        return signals

    def _activate(self, key: object, handle: Handle) -> None:
        """Take ownership before activation and check after each callback."""
        self._check()
        if any(item is handle for item in self._owned.values()):
            raise ValueError("duplicate handle")
        self._owned[key] = handle
        handle.activate()
        self._check()

    def start(self, plan: Opening, *, confirmed_interface: str | None) -> object | None:
        """Return the generation for callbacks only after the entire plan succeeds."""
        if self._state != State.OFF or self._busy:
            return None
        if (
            type(confirmed_interface) is not str
            or not confirmed_interface.strip()
            or confirmed_interface.strip() in {"*", "0.0.0.0", "::", "[::]"}
            or confirmed_interface != plan.interface
            or not plan.bindings
            or len(plan.bindings) != len(plan.reservations)
            or len(plan.bindings) != len(plan.acceptors)
        ):
            return None
        self._generation = object()
        generation = self._generation
        self._state = State.STARTING
        self._session = SharingSession()
        self._last = self._tick = None

        def acquire():
            for stage in (*plan.reservations, *plan.bindings, plan.timer):
                self._activate(object(), stage)
            for stage in plan.acceptors:
                key = object()
                self._acceptors.add(key)
                self._activate(key, stage)

        def begin():
            self._session.opt_in()
            if not self._session.open_listener(open=acquire, close=self.stop, **self._check()):
                raise ValueError("opening refused")
            self._check()
            self._state = State.ON

        return generation if self._run(generation, begin) else None

    def tick(self, generation: object) -> bool:
        """Only a timely scheduled recheck renews the deadline."""

        def renew():
            self._check()
            self._tick = self._last

        return self._run(generation, renew)

    def attach(self, generation: object, handle: Handle, *, response: bool) -> object | None:
        """Track an idle client or admit a new response, including on reused connections."""
        key = object()

        def admit():
            if not self._session.admit_reader_request(**self._check()):
                raise ValueError("request refused")
            if response:
                if not self._session.register_stream(key, cancel=self.stop, **self._check()):
                    raise ValueError("stream refused")
                self._responses.add(key)
            self._activate(key, handle)

        return key if self._run(generation, admit) else None

    def send(self, generation: object, key: object, write: Callable[[], None]) -> bool:
        """Gate one bounded response step on current generation and policy."""
        if key not in self._responses:
            return False

        def step():
            self._check()
            write()
            self._check()

        return self._run(generation, step)

    def finish(self, generation: object, key: object) -> bool:
        """Release one client or response, retaining uncertain handles for cleanup."""
        if key not in self._owned:
            return False

        def release():
            if self._owned[key].close() is not True:
                raise ValueError("closure unconfirmed")
            del self._owned[key]
            self._responses.discard(key)
            self._session.unregister_stream(key)
            self._check()

        return self._run(generation, release)
