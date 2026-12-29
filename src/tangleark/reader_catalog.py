"""A serialized, synthetic household catalog. No transport or control-plane dependencies."""

import json
from dataclasses import dataclass
from enum import Enum, auto

from tangleark.reader_lifecycle import ReaderLifecycle

_MAX_BYTES = 8192


@dataclass(frozen=True, slots=True)
class CatalogRequest:
    """The entire request description. The harness supplies the role separately."""

    method: str
    target: str


@dataclass(frozen=True, slots=True)
class CatalogRecord:
    """One synthetic public record in an immutable snapshot."""

    id: str
    label: str


class Outcome(Enum):
    """Local observations only. Never replay a request, even after failed cleanup."""

    NO_OUTPUT = auto()
    COMPLETE = auto()
    FAILED_AFTER_APPEND = auto()


def _allowed(role: str, request: CatalogRequest) -> bool:
    return (
        type(role) is str
        and role == "shell"
        and type(request) is CatalogRequest
        and type(request.method) is str
        and request.method == "GET"
        and type(request.target) is str
        and request.target == "/reader/v1/catalog"
    )


def _encode(records: tuple[CatalogRecord, ...]) -> bytes:
    """Validate the complete fixture before releasing any bytes."""
    if type(records) is not tuple or len(records) > 16:
        raise ValueError("invalid snapshot")
    seen = set()
    rows = []
    for record in records:
        if type(record) is not CatalogRecord:
            raise ValueError("invalid record")
        item, label = record.id, record.label
        if (
            type(item) is not str
            or not 1 <= len(item) <= 32
            or not item.isascii()
            or not item.isalnum()
            or item in seen
        ):
            raise ValueError("invalid catalog id")
        if (
            type(label) is not str
            or not 1 <= len(label) <= 128
            or not label.isprintable()
            or not label.strip()
            or len(label.encode("utf-8")) > 128
            or any(char in label for char in "<>/:\\")
        ):
            raise ValueError("invalid display label")
        seen.add(item)
        rows.append({"id": item, "label": label})
    data = json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(data) > _MAX_BYTES:
        raise ValueError("catalog too large")
    return data


class _Handle:
    """An inert stage. Only the lifecycle can release its key."""

    key: object | None = None

    def activate(self) -> None:
        """Registration alone performs no work."""

    def close(self) -> bool:
        """Forget the binding on completion or generation teardown."""
        self.key = None
        return True


class CatalogClient:
    """One simulated client bound to a generation, trusted role and fixed fixture.

    The harness serializes requests. Only the lifecycle owns the handles, and
    only a scheduled lifecycle tick can renew the deadline.
    """

    def __init__(
        self,
        owner: ReaderLifecycle,
        generation: object,
        *,
        role: str,
        records: tuple[CatalogRecord, ...],
    ):
        self._owner = owner
        self._generation = generation
        self._role = role
        self._records = records
        self._output: list[bytes] = []
        self._retired = False
        self._response: _Handle | None = None
        self._idle = _Handle()
        self._idle.key = owner.attach(generation, self._idle, response=False)

    @property
    def output(self) -> tuple[bytes, ...]:
        """Return the fake sink history, including appends followed by failure."""
        return tuple(self._output)

    def disconnect(self) -> None:
        """Retire immediately, deferring idle release until any response finishes."""
        self._retired = True
        if self._response is None and self._idle.key is not None:
            self._owner.finish(self._generation, self._idle.key)

    def request(self, request: CatalogRequest) -> Outcome:
        """Admit before route inspection, even on a reused or malformed request."""
        if self._retired or self._idle.key is None or self._response is not None:
            return Outcome.NO_OUTPUT

        response = _Handle()
        self._response = response
        before = len(self._output)
        sent = finished = False
        key = None
        try:
            key = self._owner.attach(self._generation, response, response=True)
            response.key = key
            if key is not None and _allowed(self._role, request):
                sent = self._send(response, key)
        finally:
            try:
                if key is not None:
                    finished = self._owner.finish(self._generation, key)
            finally:
                self._response = None
                if self._retired or not (sent and finished):
                    self.disconnect()

        # A post-write policy check or close can fail after the atomic append.
        if len(self._output) == before:
            return Outcome.NO_OUTPUT
        if sent and finished and not self._retired:
            return Outcome.COMPLETE
        return Outcome.FAILED_AFTER_APPEND

    def _send(self, response: _Handle, key: object) -> bool:
        payload = None

        def current() -> bool:
            return not self._retired and self._response is response and response.key is key

        def prepare() -> None:
            nonlocal payload
            if current():
                payload = _encode(self._records)

        def emit() -> None:
            nonlocal payload
            if current() and payload is not None:
                self._output.append(payload)
                payload = None

        try:
            return (
                self._owner.send(self._generation, key, prepare)
                and current()
                and self._owner.send(self._generation, key, emit)
            )
        finally:
            payload = None
