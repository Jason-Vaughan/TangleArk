"""Tests for resumable, verified archive acquisition."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

import tangleark.fetch as fetch_module
import tangleark.storage as storage_module
from tangleark.fetch import (
    AcquisitionCancelled,
    AcquisitionError,
    acquire_collection,
    download_with_resume,
    parse_checksum,
    validate_with_zimcheck,
)
from tangleark.library import activate_snapshot


def test_operator_cancellation_preserves_partial_for_later_resume(
    archive_server, tmp_path: Path
) -> None:
    """A cancellation callback aborts safely without promoting or discarding progress."""
    base_url, state = archive_server
    destination = tmp_path / "fixture.zim.part"

    def cancel_after_first_chunk(downloaded: int, expected: int) -> None:
        if downloaded:
            raise AcquisitionCancelled("cancelled")

    with pytest.raises(AcquisitionCancelled, match="cancelled"):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
            progress=cancel_after_first_chunk,
        )
    assert destination.exists()


class _ArchiveHandler(BaseHTTPRequestHandler):
    """Serve a controllable archive and checksum to exercise HTTP restart semantics."""

    server: _ArchiveServer

    def do_GET(self) -> None:
        """Serve the requested test resource."""
        state = self.server.state
        state.request_paths.append(self.path)
        if self.path == "/fixture.zim.sha256":
            checksum_filename = getattr(state, "checksum_filename", "fixture_2026-01.zim")
            payload = f"{state.checksum}  {checksum_filename}\n".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if self.path == "/source.zim":
            self.send_response(302)
            self.send_header("Location", "/fixture.zim")
            self.end_headers()
            return
        if self.path not in {"/fixture.zim", "/mirror.zim"}:
            self.send_error(404)
            return

        state.body_requests += 1
        range_header = self.headers.get("Range")
        state.range_headers.append(range_header)
        if_range = self.headers.get("If-Range")
        payload = state.payload
        validator = (
            state.etag if state.etag and not state.etag.startswith("W/") else state.last_modified
        )
        if range_header and state.range_416:
            self.send_error(416)
            return
        if range_header and not state.ignore_range and (state.force_206 or if_range == validator):
            offset = int(range_header.removeprefix("bytes=").removesuffix("-"))
            body = payload[offset + state.range_body_offset_delta :]
            self.send_response(206)
            self.send_header("Content-Length", str(len(body) + state.range_length_delta))
            if not state.omit_content_range:
                content_range = state.content_range_override or (
                    "bytes "
                    f"{offset + state.range_start_delta}-{len(payload) - 1}/"
                    f"{len(payload) + state.range_total_delta}"
                )
                self.send_header("Content-Range", content_range)
            response_etag = state.etag if state.range_etag == "__state__" else state.range_etag
            response_modified = (
                state.last_modified
                if state.range_last_modified == "__state__"
                else state.range_last_modified
            )
        else:
            body = payload
            self.send_response(state.fresh_status)
            self.send_header("Content-Length", str(len(body) + state.fresh_length_delta))
            response_etag = state.etag
            response_modified = state.last_modified
        if response_etag is not None:
            self.send_header("ETag", response_etag)
        if response_modified is not None:
            self.send_header("Last-Modified", response_modified)
        self.end_headers()

        if state.interrupt_resume_count and range_header:
            state.interrupt_resume_count -= 1
            self.wfile.write(body[:100])
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return

        if state.interrupt_resume_once and range_header and self.path == "/mirror.zim":
            state.interrupt_resume_once = False
            self.wfile.write(body[:100])
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return

        if state.interrupt_once and not range_header:
            state.interrupt_once = False
            cutoff = len(body) // 2
            self.wfile.write(body[:cutoff])
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        """Keep test output quiet."""


class _ArchiveServer(ThreadingHTTPServer):
    """HTTP server carrying mutable fixture response state."""

    state: SimpleNamespace


@pytest.fixture
def archive_server():
    """Run a local fake archive server and return its URL and mutable state."""
    payload = b"test-generated-zim-payload" * 32
    state = SimpleNamespace(
        payload=payload,
        etag='"fixture-v1"',
        last_modified=None,
        checksum=hashlib.sha256(payload).hexdigest(),
        ignore_range=False,
        force_206=False,
        range_416=False,
        range_etag="__state__",
        range_last_modified="__state__",
        range_start_delta=0,
        range_body_offset_delta=0,
        range_total_delta=0,
        range_length_delta=0,
        omit_content_range=False,
        content_range_override=None,
        fresh_status=200,
        fresh_length_delta=0,
        interrupt_once=False,
        interrupt_resume_once=False,
        interrupt_resume_count=0,
        body_requests=0,
        range_headers=[],
        request_paths=[],
    )
    server = _ArchiveServer(("127.0.0.1", 0), _ArchiveHandler)
    server.state = state
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_interrupted_transfer_resumes_with_compatible_range(archive_server, tmp_path: Path) -> None:
    """A validator-bound 206 response appends exactly the missing suffix."""
    base_url, state = archive_server
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"

    with pytest.raises(AcquisitionError, match="download ended"):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )
    partial_size = destination.stat().st_size
    metadata = json.loads(destination.with_name(f"{destination.name}.json").read_text())
    assert metadata["requested_url"] == f"{base_url}/fixture.zim"
    assert metadata["effective_url"] == f"{base_url}/fixture.zim"

    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert f"bytes={partial_size}-" in state.range_headers


def test_resume_rejects_unreviewed_effective_redirect_before_request(tmp_path: Path) -> None:
    destination = tmp_path / "fixture.zim.part"
    destination.write_bytes(b"partial")
    source_url = "https://download.kiwix.org/zim/zimit/fixture.zim"
    metadata = {
        "source_url": source_url,
        "requested_url": source_url,
        "effective_url": "https://127.0.0.1/private/fixture.zim",
        "expected_size": 100,
        "etag": '"fixture-v1"',
        "last_modified": None,
    }
    destination.with_name(f"{destination.name}.json").write_text(json.dumps(metadata))

    with pytest.raises(AcquisitionError, match="unsafe address"):
        download_with_resume(source_url, destination, expected_size=100)


@pytest.mark.parametrize(
    ("effective_url", "reason"),
    [
        ("https://unreviewed.example/fixture.zim", "origin_not_reviewed"),
        ("http://download.kiwix.org/fixture.zim", "invalid_destination"),
        ("https://127.0.0.1/fixture.zim", "invalid_destination"),
        ("https://192.0.2.1/fixture.zim", "invalid_destination"),
        ("https://169.254.1.1/fixture.zim", "invalid_destination"),
        ("https://240.0.0.1/fixture.zim", "invalid_destination"),
        (None, "invalid_destination"),
        ("https://ftp.nluug.nl/pub/kiwix/fixture.zim", None),
    ],
)
def test_completed_partial_rechecks_saved_origin_offline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    effective_url: str | None,
    reason: str | None,
) -> None:
    """Only a reviewed URL can supply provenance for already downloaded bytes."""
    source_url = "https://download.kiwix.org/zim/zimit/fixture.zim"
    destination = tmp_path / "fixture.zim.part"
    destination.write_bytes(b"zim")
    metadata = {
        "source_url": source_url,
        "requested_url": source_url,
        "effective_url": effective_url,
        "expected_size": 3,
        "etag": '"fixture-v1"',
        "last_modified": None,
    }
    sidecar = destination.with_suffix(".part.json")
    sidecar.write_text(json.dumps(metadata))
    monkeypatch.setattr(
        fetch_module, "_open_archive_request", lambda *a, **kw: pytest.fail("unexpected request")
    )

    if reason is None:
        assert download_with_resume(source_url, destination, expected_size=3) == effective_url
    else:
        with pytest.raises(fetch_module.AcquisitionPolicyError) as caught:
            download_with_resume(source_url, destination, expected_size=3)
        assert caught.value.reason == reason
    assert destination.read_bytes() == b"zim"
    assert sidecar.exists() is (reason is None)


def test_completed_partial_explicit_retry_verifies_fresh_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from io import BytesIO
    from urllib.response import addinfourl

    base = "https://download.kiwix.org"
    source = f"{base}/fixture.zim"
    checksum = f"{source}.sha256"
    filename = "fixture_2026-01.zim"
    staging = tmp_path / "staging"
    staging.mkdir()
    part = staging / f"{filename}.part"
    part.write_bytes(b"old")
    sidecar = staging / f"{filename}.part.json"
    sidecar.write_text(
        json.dumps(
            {
                "source_url": source,
                "requested_url": source,
                "effective_url": "https://unreviewed.example/fixture.zim",
                "expected_size": 3,
                "etag": '"old"',
                "last_modified": None,
            }
        )
    )
    archive = tmp_path / "archive"
    existing = archive / "fixture" / "2025-12" / "previous.zim"
    existing.parent.mkdir(parents=True)
    existing.write_bytes(b"keep")
    payload = b"new"
    digest = hashlib.sha256(payload).hexdigest()
    requests = []

    def respond(request, **kwargs):
        requests.append(request.full_url)
        if request.full_url == checksum:
            data = f"{digest}  {filename}".encode()
        else:
            assert request.full_url == source
            assert not request.has_header("Range")
            assert not part.exists() and not sidecar.exists()
            data = payload
        return addinfourl(BytesIO(data), {"Content-Length": str(len(data))}, request.full_url, 200)

    def stop_before_promotion() -> None:
        raise AcquisitionCancelled("verified retry")

    monkeypatch.setattr(fetch_module, "_open_archive_request", respond)
    monkeypatch.setattr(
        fetch_module, "load_and_validate_registry", lambda _: _test_registry(base, payload)
    )
    zimcheck = _write_fake_zimcheck(tmp_path, passes=True)

    def acquire() -> None:
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=archive,
            staging_root=staging,
            budget_bytes=100_000,
            zimcheck_executable=str(zimcheck),
            before_commit=stop_before_promotion,
        )

    with pytest.raises(fetch_module.AcquisitionPolicyError):
        acquire()
    assert requests == [checksum]
    assert part.read_bytes() == b"old"
    assert not sidecar.exists()
    assert existing.read_bytes() == b"keep"

    with pytest.raises(AcquisitionCancelled, match="verified retry"):
        acquire()
    assert requests == [checksum, checksum, source]
    assert part.read_bytes() == payload
    assert json.loads(sidecar.read_text())["effective_url"] == source
    assert existing.read_bytes() == b"keep"
    assert not (archive / "fixture" / "2026-01").exists()


def test_ignored_range_restarts_instead_of_appending(archive_server, tmp_path: Path) -> None:
    """A server that answers a Range with 200 causes a clean full restart."""
    base_url, state = archive_server
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"
    with pytest.raises(AcquisitionError):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )

    state.ignore_range = True
    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.body_requests == 3


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("range_etag", None),
        ("range_etag", '"stale-etag"'),
        ("range_start_delta", 1),
        ("range_total_delta", 1),
        ("range_length_delta", 1),
        ("range_416", True),
    ],
)
def test_incompatible_range_identity_restarts_from_zero(
    archive_server,
    tmp_path: Path,
    field: str,
    value: object,
) -> None:
    """Every malformed or stale range identity forces a clean full-object restart."""
    base_url, state = archive_server
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"
    with pytest.raises(AcquisitionError):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )

    if field != "range_416":
        state.force_206 = True
    setattr(state, field, value)
    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.body_requests == 3


@pytest.mark.parametrize("content_range", [None, "definitely-not-a-content-range"])
def test_missing_or_malformed_content_range_restarts_from_zero(
    archive_server, tmp_path: Path, content_range: str | None
) -> None:
    """A 206 without a parseable Content-Range cannot authorize an append."""
    base_url, state = archive_server
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"
    with pytest.raises(AcquisitionError):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )

    state.force_206 = True
    state.omit_content_range = content_range is None
    state.content_range_override = content_range
    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.body_requests == 3


def test_shifted_range_start_restarts_even_when_length_is_consistent(
    archive_server, tmp_path: Path
) -> None:
    """The requested offset must match even when all other range arithmetic is valid."""
    base_url, state = archive_server
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"
    with pytest.raises(AcquisitionError):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )

    state.force_206 = True
    state.range_start_delta = 1
    state.range_body_offset_delta = 1
    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.body_requests == 3


def test_weak_etag_without_last_modified_restarts_instead_of_resuming(
    archive_server, tmp_path: Path
) -> None:
    """A weak ETag alone is not a safe byte-range identity validator."""
    base_url, state = archive_server
    state.etag = 'W/"fixture-v1"'
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"
    with pytest.raises(AcquisitionError):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )

    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.range_headers == [None, None]


def test_weak_etag_falls_back_to_matching_last_modified(archive_server, tmp_path: Path) -> None:
    """Last-Modified safely supports resume when the available ETag is weak."""
    base_url, state = archive_server
    state.etag = 'W/"fixture-v1"'
    state.last_modified = "Tue, 24 Nov 2026 12:00:00 GMT"
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"
    with pytest.raises(AcquisitionError):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )

    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.body_requests == 2


def test_weak_etag_cannot_override_stale_last_modified(archive_server, tmp_path: Path) -> None:
    """A repeated weak ETag does not authorize append when Last-Modified changed."""
    base_url, state = archive_server
    state.etag = 'W/"fixture-v1"'
    state.last_modified = "Tue, 24 Nov 2026 12:00:00 GMT"
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"
    with pytest.raises(AcquisitionError):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )

    state.force_206 = True
    state.range_last_modified = "Tue, 24 Nov 2026 13:00:00 GMT"
    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.body_requests == 3


def test_last_modified_only_resume_requires_exact_match(archive_server, tmp_path: Path) -> None:
    """Last-Modified can resume an object only when the ranged response repeats it exactly."""
    base_url, state = archive_server
    state.etag = None
    state.last_modified = "Tue, 24 Nov 2026 12:00:00 GMT"
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"
    with pytest.raises(AcquisitionError):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )

    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.body_requests == 2


def test_stale_last_modified_range_restarts_from_zero(archive_server, tmp_path: Path) -> None:
    """A 206 carrying a different Last-Modified value cannot be appended."""
    base_url, state = archive_server
    state.etag = None
    state.last_modified = "Tue, 24 Nov 2026 12:00:00 GMT"
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"
    with pytest.raises(AcquisitionError):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )

    state.force_206 = True
    state.range_last_modified = "Tue, 24 Nov 2026 13:00:00 GMT"
    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.body_requests == 3


def test_resume_uses_recorded_effective_url(archive_server, tmp_path: Path) -> None:
    """A redirected transfer resumes directly against its recorded HTTPS-equivalent mirror."""
    base_url, state = archive_server
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"
    source_url = f"{base_url}/source.zim"
    with pytest.raises(AcquisitionError):
        download_with_resume(source_url, destination, expected_size=len(state.payload))

    download_with_resume(source_url, destination, expected_size=len(state.payload))

    assert destination.read_bytes() == state.payload
    assert state.request_paths.count("/source.zim") == 1
    assert state.body_requests == 2


def test_unreachable_effective_url_falls_back_to_registry_source(
    archive_server, tmp_path: Path
) -> None:
    """A vanished mirror falls back to the stable registry URL for the same ranged object."""
    base_url, state = archive_server
    destination = tmp_path / "fixture.zim.part"
    partial_size = len(state.payload) // 2
    destination.write_bytes(state.payload[:partial_size])
    metadata = {
        "source_url": f"{base_url}/fixture.zim",
        "effective_url": "http://127.0.0.1:1/unreachable.zim",
        "expected_size": len(state.payload),
        "etag": state.etag,
        "last_modified": None,
    }
    destination.with_name(f"{destination.name}.json").write_text(json.dumps(metadata))

    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.body_requests == 1
    assert state.range_headers == [f"bytes={partial_size}-"]


def test_partial_mirror_failure_preserves_validated_bytes_before_source_fallback(
    archive_server, tmp_path: Path
) -> None:
    """Bytes from a validated mirror response survive failure and advance fallback offset."""
    base_url, state = archive_server
    destination = tmp_path / "fixture.zim.part"
    partial_size = len(state.payload) // 2
    destination.write_bytes(state.payload[:partial_size])
    metadata = {
        "source_url": f"{base_url}/fixture.zim",
        "effective_url": f"{base_url}/mirror.zim",
        "expected_size": len(state.payload),
        "etag": state.etag,
        "last_modified": None,
    }
    destination.with_name(f"{destination.name}.json").write_text(json.dumps(metadata))
    state.interrupt_resume_once = True

    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.body_requests == 2
    assert state.range_headers == [f"bytes={partial_size}-", f"bytes={partial_size + 100}-"]


def test_failed_resume_attempt_preserves_all_validated_progress(
    archive_server, tmp_path: Path
) -> None:
    """A fully failed mirror/source cycle leaves its contiguous validated bytes on disk."""
    base_url, state = archive_server
    destination = tmp_path / "fixture.zim.part"
    partial_size = len(state.payload) // 2
    destination.write_bytes(state.payload[:partial_size])
    metadata = {
        "source_url": f"{base_url}/fixture.zim",
        "effective_url": f"{base_url}/mirror.zim",
        "expected_size": len(state.payload),
        "etag": state.etag,
        "last_modified": None,
    }
    destination.with_name(f"{destination.name}.json").write_text(json.dumps(metadata))
    state.interrupt_resume_count = 2

    with pytest.raises(AcquisitionError, match="download ended"):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )

    assert destination.stat().st_size == partial_size + 200
    assert state.range_headers == [f"bytes={partial_size}-", f"bytes={partial_size + 100}-"]

    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )
    assert destination.read_bytes() == state.payload
    assert state.range_headers[-1] == f"bytes={partial_size + 200}-"


def test_transient_resume_failures_retry_with_advancing_offsets(
    archive_server, tmp_path: Path
) -> None:
    """Bounded in-process retries continue from every validator-bound byte received."""
    base_url, state = archive_server
    destination = tmp_path / "fixture.zim.part"
    partial_size = len(state.payload) // 2
    destination.write_bytes(state.payload[:partial_size])
    metadata = {
        "source_url": f"{base_url}/fixture.zim",
        "effective_url": f"{base_url}/mirror.zim",
        "expected_size": len(state.payload),
        "etag": state.etag,
        "last_modified": None,
    }
    destination.with_name(f"{destination.name}.json").write_text(json.dumps(metadata))
    state.interrupt_resume_count = 2

    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
        transfer_attempts=2,
        retry_base_delay=0,
    )

    assert destination.read_bytes() == state.payload
    assert state.range_headers == [
        f"bytes={partial_size}-",
        f"bytes={partial_size + 100}-",
        f"bytes={partial_size + 200}-",
    ]


def test_changed_remote_object_restarts_safely(archive_server, tmp_path: Path) -> None:
    """An If-Range validator mismatch discards bytes from the previous object."""
    base_url, state = archive_server
    state.interrupt_once = True
    destination = tmp_path / "fixture.zim.part"
    with pytest.raises(AcquisitionError):
        download_with_resume(
            f"{base_url}/fixture.zim",
            destination,
            expected_size=len(state.payload),
        )

    replacement = b"R" * len(state.payload)
    assert len(replacement) == len(state.payload)
    state.payload = replacement
    state.etag = '"fixture-v2"'
    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(replacement),
    )

    assert destination.read_bytes() == replacement


@pytest.mark.parametrize(
    ("field", "value", "expected"),
    [
        ("fresh_status", 201, "returned HTTP 201"),
        ("fresh_length_delta", 1, "remote size changed"),
    ],
)
def test_fresh_response_requires_status_and_exact_size(
    archive_server,
    tmp_path: Path,
    field: str,
    value: int,
    expected: str,
) -> None:
    """A fresh transfer rejects non-200 status or a size unlike the registry contract."""
    base_url, state = archive_server
    setattr(state, field, value)
    with pytest.raises(AcquisitionError, match=expected):
        download_with_resume(
            f"{base_url}/fixture.zim",
            tmp_path / "fixture.zim.part",
            expected_size=len(state.payload),
        )


@pytest.mark.parametrize("invalid_state", ["wrong-source", "wrong-size", "oversized"])
def test_invalid_partial_metadata_restarts_fresh(
    archive_server, tmp_path: Path, invalid_state: str
) -> None:
    """A stale source binding or oversized part is discarded before transfer."""
    base_url, state = archive_server
    destination = tmp_path / "fixture.zim.part"
    size = len(state.payload) + 1 if invalid_state == "oversized" else 10
    destination.write_bytes(b"x" * size)
    metadata = {
        "source_url": (
            "http://wrong.example/fixture.zim"
            if invalid_state == "wrong-source"
            else f"{base_url}/fixture.zim"
        ),
        "effective_url": f"{base_url}/fixture.zim",
        "expected_size": (
            len(state.payload) + 1 if invalid_state == "wrong-size" else len(state.payload)
        ),
        "etag": state.etag,
        "last_modified": None,
    }
    destination.with_name(f"{destination.name}.json").write_text(json.dumps(metadata))

    download_with_resume(
        f"{base_url}/fixture.zim",
        destination,
        expected_size=len(state.payload),
    )

    assert destination.read_bytes() == state.payload
    assert state.body_requests == 1


def test_https_downgrade_is_rejected() -> None:
    """A registry HTTPS source cannot redirect archive bytes onto cleartext HTTP."""
    with pytest.raises(AcquisitionError, match="HTTPS downgrade"):
        fetch_module._reject_https_downgrade(
            "https://download.example/fixture.zim",
            "http://mirror.example/fixture.zim",
        )


def test_cross_filesystem_promotion_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Atomic promotion requires staging and archive roots on one filesystem."""
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    real_stat = Path.stat

    def different_devices(path: Path):
        result = real_stat(path)
        if path == second:
            return SimpleNamespace(st_dev=result.st_dev + 1)
        return result

    with monkeypatch.context() as patch:
        patch.setattr(Path, "stat", different_devices)
        with pytest.raises(AcquisitionError, match="must share a filesystem"):
            fetch_module._require_same_filesystem(first, second)


def test_overlapping_storage_roots_are_rejected(tmp_path: Path) -> None:
    """Nested roots cannot double-count files or mix staging into active archives."""
    archive = tmp_path / "archive"
    staging = archive / "staging"
    staging.mkdir(parents=True)
    with pytest.raises(AcquisitionError, match="must not overlap"):
        fetch_module._require_disjoint_storage_roots(archive, staging)


def test_completed_stale_partial_restarts_after_checksum_change(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A completed part from an older object is refreshed instead of becoming a dead end."""
    base_url, state = archive_server
    staging = tmp_path / "staging"
    staging.mkdir()
    part = staging / "fixture_2026-01.zim.part"
    download_with_resume(
        f"{base_url}/fixture.zim",
        part,
        expected_size=len(state.payload),
    )

    replacement = b"N" * len(state.payload)
    state.payload = replacement
    state.etag = '"fixture-v2"'
    state.checksum = hashlib.sha256(replacement).hexdigest()
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, replacement),
    )
    zimcheck = _write_fake_zimcheck(tmp_path, passes=True)

    result = acquire_collection(
        tmp_path / "registry.yaml",
        "fixture",
        archive_root=tmp_path / "archive",
        staging_root=staging,
        budget_bytes=100_000,
        zimcheck_executable=str(zimcheck),
    )

    assert result.archive_path.read_bytes() == replacement


def test_checksum_requires_exact_expected_filename() -> None:
    """A valid digest for a different archive cannot authorize promotion."""
    digest = "a" * 64
    with pytest.raises(AcquisitionError, match="exactly one entry"):
        parse_checksum(f"{digest}  other.zim\n", expected_filename="fixture.zim")


def test_checksum_rejects_extra_entries() -> None:
    """The sibling checksum response must bind only the requested archive."""
    digest = "b" * 64
    text = f"{digest}  fixture.zim\n{digest}  other.zim\n"
    with pytest.raises(AcquisitionError, match="unexpected filename"):
        parse_checksum(text, expected_filename="fixture.zim")


def test_checksum_rejects_duplicate_expected_entries() -> None:
    """A repeated expected filename is ambiguous even when both digests agree."""
    digest = "c" * 64
    text = f"{digest}  fixture.zim\n{digest}  fixture.zim\n"
    with pytest.raises(AcquisitionError, match="exactly one entry"):
        parse_checksum(text, expected_filename="fixture.zim")


def test_zimcheck_requires_pinned_version_and_json_evidence(tmp_path: Path) -> None:
    """A zero exit without the complete JSON evidence is malformed and rejected."""
    archive = tmp_path / "fixture.zim"
    archive.write_bytes(b"fixture")
    calls = 0

    def runner(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return SimpleNamespace(returncode=0, stdout="zim-tools 3.8.0\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="looks fine\n", stderr="")

    with pytest.raises(AcquisitionError, match="valid JSON report"):
        validate_with_zimcheck(archive, runner=runner)


def test_zimcheck_rejects_missing_tool(tmp_path: Path) -> None:
    """A missing validator is a hard failure rather than a skipped gate."""
    archive = tmp_path / "fixture.zim"
    archive.write_bytes(b"fixture")
    with pytest.raises(AcquisitionError, match="cannot execute zimcheck"):
        validate_with_zimcheck(
            archive,
            executable=str(tmp_path / "does-not-exist"),
        )


def test_zimcheck_rejects_version_suffix(tmp_path: Path) -> None:
    """The configured tool version must match exactly, not merely by prefix."""
    archive = tmp_path / "fixture.zim"
    archive.write_bytes(b"fixture")

    def runner(*args, **kwargs):
        return SimpleNamespace(returncode=0, stdout="zim-tools 3.8.0-dev\n", stderr="")

    with pytest.raises(AcquisitionError, match=r"must report zim-tools 3\.8\.0"):
        validate_with_zimcheck(archive, runner=runner)


def test_zimcheck_rejects_non_allowlisted_error(tmp_path: Path) -> None:
    """A full report cannot hide a structural error behind content-warning policy."""
    archive = tmp_path / "fixture.zim"
    archive.write_bytes(b"fixture")
    calls = 0

    def runner(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return SimpleNamespace(returncode=0, stdout="zim-tools 3.8.0", stderr="")
        output = _zimcheck_json(
            logs=[{"check": "integrity", "level": "ERROR", "message": "bad"}],
            status=False,
        )
        return SimpleNamespace(returncode=1, stdout=output, stderr="")

    with pytest.raises(AcquisitionError, match="integrity:ERROR=1"):
        validate_with_zimcheck(archive, runner=runner)


def test_zimcheck_runs_uncapped_all_check_json_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The process invocation requests complete machine-readable evidence with fixed concurrency."""
    archive = tmp_path / "fixture.zim"
    archive.write_bytes(b"fixture")
    commands: list[list[str]] = []
    environments: list[dict[str, str]] = []
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "do-not-forward")
    monkeypatch.setenv("TANGLEARK_PRIVATE_TOKEN", "do-not-forward")
    monkeypatch.setenv("CF_ACCESS_CLIENT_SECRET", "do-not-forward")

    def runner(command, **kwargs):
        commands.append(command)
        environments.append(kwargs["env"])
        if "--version" in command:
            return SimpleNamespace(returncode=0, stdout="zim-tools 3.8.0\n", stderr="")
        return SimpleNamespace(returncode=0, stdout=_zimcheck_json(), stderr="")

    validate_with_zimcheck(archive, runner=runner)

    assert commands[1] == ["zimcheck", "-A", "-J", "-W", "8", str(archive)]
    assert all("AWS_SECRET_ACCESS_KEY" not in environment for environment in environments)
    assert all("TANGLEARK_PRIVATE_TOKEN" not in environment for environment in environments)
    assert all("CF_ACCESS_CLIENT_SECRET" not in environment for environment in environments)


def test_zimcheck_accepts_bounded_internal_and_redundant_content_warnings() -> None:
    """Known upstream content defects are counted while every structural gate remains strict."""
    report = _zimcheck_json(
        logs=[
            {
                "check": "url_internal",
                "level": "ERROR",
                "message": "dangling",
                "path": "First_article",
                "links": ["missing-one", "missing-two"],
            },
            {
                "check": "url_internal",
                "level": "ERROR",
                "message": "dangling",
                "path": "Second_article",
                "links": ["missing-three"],
            },
            {
                "check": "redundant",
                "level": "WARNING",
                "message": "duplicate",
                "path1": "one.png",
                "path2": "two.png",
            },
        ],
        status=False,
    )

    result = fetch_module._validate_zimcheck_report(
        report,
        returncode=1,
        required_version="3.8.0",
        filename="fixture.zim",
    )

    assert result.internal_link_entries == 2
    assert result.internal_links == 3
    assert result.internal_link_articles == 2
    assert result.redundant_entries == 1
    assert result.all_checks_status is False
    assert hashlib.sha256(result.report_json.encode()).hexdigest() == result.report_sha256


@pytest.mark.parametrize("check", ["empty", "metadata", "url_empty", "redirect"])
def test_zimcheck_every_other_check_remains_a_hard_gate(check: str) -> None:
    """Synthetic failures prove that only the two named content categories are allowlisted."""
    report = _zimcheck_json(
        logs=[{"check": check, "level": "ERROR", "message": "injected"}],
        status=False,
    )

    with pytest.raises(AcquisitionError, match=rf"{check}:ERROR=1"):
        fetch_module._validate_zimcheck_report(
            report,
            returncode=1,
            required_version="3.8.0",
            filename="fixture.zim",
        )


def test_zimcheck_content_warning_bounds_are_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unexpectedly broad upstream content defect reverts to a hard failure."""
    monkeypatch.setattr(fetch_module, "_MAX_INTERNAL_LINK_WARNINGS", 1)
    report = _zimcheck_json(
        logs=[
            {
                "check": "url_internal",
                "level": "ERROR",
                "message": "dangling",
                "path": "Article",
                "links": ["one", "two"],
            }
        ],
        status=False,
    )

    with pytest.raises(AcquisitionError, match="warning bound exceeded"):
        fetch_module._validate_zimcheck_report(
            report,
            returncode=1,
            required_version="3.8.0",
            filename="fixture.zim",
        )


def test_zimcheck_timeout_is_a_hard_failure(tmp_path: Path) -> None:
    """A hung validator is bounded by the configured timeout."""
    archive = tmp_path / "fixture.zim"
    archive.write_bytes(b"fixture")

    def runner(*args, **kwargs):
        raise fetch_module.subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    with pytest.raises(AcquisitionError, match="timed out after 7s"):
        validate_with_zimcheck(archive, runner=runner, timeout=7)


def test_zimcheck_validation_timeout_is_a_hard_failure(tmp_path: Path) -> None:
    """The long-running archive check uses the same explicit timeout as version probing."""
    archive = tmp_path / "fixture.zim"
    archive.write_bytes(b"fixture")
    calls = 0

    def runner(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return SimpleNamespace(returncode=0, stdout="zim-tools 3.8.0", stderr="")
        raise fetch_module.subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    with pytest.raises(AcquisitionError, match=r"timed out after 9s for fixture\.zim"):
        validate_with_zimcheck(archive, runner=runner, timeout=9)


def test_over_budget_refuses_before_archive_body(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Budget failure occurs before even the first archive body request."""
    base_url, state = archive_server
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )

    with pytest.raises(AcquisitionError, match="exceeds storage budget"):
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=tmp_path / "archive",
            staging_root=tmp_path / "staging",
            budget_bytes=len(state.payload) - 1,
        )

    assert state.body_requests == 0


def test_transfer_metadata_reserve_is_enforced_before_body(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A payload-only budget is rejected before the sidecar could push it over limit."""
    base_url, state = archive_server
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )

    with pytest.raises(AcquisitionError, match="exceeds storage budget"):
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=tmp_path / "archive",
            staging_root=tmp_path / "staging",
            budget_bytes=len(state.payload),
        )

    assert state.body_requests == 0


def test_physical_free_space_refuses_before_archive_body(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first free-space gate runs before checksum or archive response bodies are read."""
    base_url, state = archive_server
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )
    monkeypatch.setattr(
        storage_module.shutil,
        "disk_usage",
        lambda path: type("Usage", (), {"free": 0})(),
    )

    with pytest.raises(AcquisitionError, match="physical free space"):
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=tmp_path / "archive",
            staging_root=tmp_path / "staging",
            budget_bytes=100_000,
        )

    assert state.body_requests == 0


def test_disabled_collection_refuses_before_body(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A registry entry explicitly disabled by the operator cannot be fetched."""
    base_url, state = archive_server
    registry = _test_registry(base_url, state.payload)
    registry["collections"][0]["enabled"] = False
    monkeypatch.setattr(fetch_module, "load_and_validate_registry", lambda path: registry)

    with pytest.raises(AcquisitionError, match="disabled in the registry"):
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=tmp_path / "archive",
            staging_root=tmp_path / "staging",
            budget_bytes=100_000,
        )

    assert state.body_requests == 0


def test_discovered_update_target_reuses_reviewed_source_templates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A discovered version/size may vary, but its registry identity and URLs may not."""
    captured = {}

    def acquire_locked(**kwargs):
        captured.update(kwargs)
        return SimpleNamespace(version=kwargs["collection"]["version"])

    monkeypatch.setattr(fetch_module, "_acquire_collection_locked", acquire_locked)
    result = acquire_collection(
        Path(__file__).parents[1] / "collections.yaml",
        "wikipedia_en_all_maxi",
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        target_version="2026-11",
        target_size_bytes=128_000_000_000,
    )

    assert result.version == "2026-11"
    collection = captured["collection"]
    assert collection["size_bytes"] == 128_000_000_000
    assert collection["source"]["url_pattern"].startswith("https://download.kiwix.org/")


def test_discovered_update_target_requires_complete_newer_valid_metadata(tmp_path: Path) -> None:
    """Partial, stale, or malformed discovery input fails before any transfer."""
    registry = Path(__file__).parents[1] / "collections.yaml"
    common = {
        "archive_root": tmp_path / "archive",
        "staging_root": tmp_path / "staging",
    }
    with pytest.raises(AcquisitionError, match="provided together"):
        acquire_collection(
            registry,
            "wikipedia_en_all_maxi",
            target_version="2026-11",
            **common,
        )
    with pytest.raises(AcquisitionError, match="newer"):
        acquire_collection(
            registry,
            "wikipedia_en_all_maxi",
            target_version="2026-08",
            target_size_bytes=1,
            **common,
        )
    with pytest.raises(AcquisitionError, match="invalid discovered update"):
        acquire_collection(
            registry,
            "wikipedia_en_all_maxi",
            target_version="not-a-date",
            target_size_bytes=1,
            **common,
        )


def test_review_pending_catalog_entry_refuses_before_transfer(tmp_path: Path) -> None:
    registry = Path(__file__).parents[1] / "collections.yaml"

    with pytest.raises(AcquisitionError, match="Install review pending"):
        acquire_collection(
            registry,
            "field_first_aid_military_medicine",
            archive_root=tmp_path / "archive",
            staging_root=tmp_path / "staging",
        )


def test_existing_version_refuses_before_archive_body(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An already promoted version fails before checksum or archive transfer work."""
    base_url, state = archive_server
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )
    final_directory = tmp_path / "archive" / "fixture" / "2026-01"
    final_directory.mkdir(parents=True)

    with pytest.raises(AcquisitionError, match="refusing to replace existing"):
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=tmp_path / "archive",
            staging_root=tmp_path / "staging",
            budget_bytes=100_000,
        )

    assert state.body_requests == 0


def test_promote_time_budget_growth_refuses_without_promotion(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """New storage use between transfer and promotion is caught by the second budget gate."""
    base_url, state = archive_server
    archive_root = tmp_path / "archive"
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )

    def grow_storage(path: Path, **kwargs):
        (archive_root / "concurrent-growth.bin").write_bytes(b"x" * 25_000)
        return fetch_module._validate_zimcheck_report(
            _zimcheck_json(),
            returncode=0,
            required_version="3.8.0",
            filename=path.name,
        )

    monkeypatch.setattr(fetch_module, "validate_with_zimcheck", grow_storage)
    with pytest.raises(AcquisitionError, match="budget recheck failed before promotion"):
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=archive_root,
            staging_root=tmp_path / "staging",
            budget_bytes=20_000,
        )

    assert not (archive_root / "fixture" / "2026-01").exists()
    assert (tmp_path / "staging" / "fixture_2026-01.zim.part").exists()


def test_promote_time_free_space_consumption_fails_closed(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Intervening disk consumption is caught before the private promotion copy."""
    base_url, state = archive_server
    archive_root = tmp_path / "archive"
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )
    free_values = iter((1_000_000, 0))
    monkeypatch.setattr(
        storage_module.shutil,
        "disk_usage",
        lambda path: type("Usage", (), {"free": next(free_values)})(),
    )
    monkeypatch.setattr(
        fetch_module,
        "validate_with_zimcheck",
        lambda path, **kwargs: fetch_module._validate_zimcheck_report(
            _zimcheck_json(),
            returncode=0,
            required_version="3.8.0",
            filename=path.name,
        ),
    )

    with pytest.raises(AcquisitionError, match=r"recheck failed.*physical free space"):
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=archive_root,
            staging_root=tmp_path / "staging",
            budget_bytes=100_000,
        )

    assert not (archive_root / "fixture" / "2026-01").exists()
    assert (tmp_path / "staging" / "fixture_2026-01.zim.part").exists()


def test_archive_lock_refuses_concurrent_acquisition(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second process cannot race shared staging, budget, hash, or promotion state."""
    base_url, state = archive_server
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )

    with (
        fetch_module._acquisition_lock(archive_root),
        pytest.raises(AcquisitionError, match="another archive acquisition"),
    ):
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=archive_root,
            staging_root=tmp_path / "staging",
            budget_bytes=100_000,
        )

    assert state.body_requests == 0


def test_checksum_mismatch_never_promotes(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Corrupt or unexpected bytes remain staged and never become active."""
    base_url, state = archive_server
    state.checksum = "0" * 64
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )

    with pytest.raises(AcquisitionError, match="SHA-256 mismatch"):
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=tmp_path / "archive",
            staging_root=tmp_path / "staging",
            budget_bytes=100_000,
        )

    assert not (tmp_path / "archive" / "fixture" / "2026-01").exists()
    assert (tmp_path / "staging" / "fixture_2026-01.zim.part").exists()


def test_zimcheck_failure_preserves_prior_version(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A validation failure leaves an existing promoted version untouched."""
    base_url, state = archive_server
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )
    archive_root = tmp_path / "archive"
    prior = archive_root / "fixture" / "2025-12" / "old.zim"
    prior.parent.mkdir(parents=True)
    prior.write_bytes(b"prior")
    zimcheck = _write_fake_zimcheck(tmp_path, passes=False)

    with pytest.raises(AcquisitionError, match="integrity:ERROR=1"):
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=archive_root,
            staging_root=tmp_path / "staging",
            budget_bytes=100_000,
            zimcheck_executable=str(zimcheck),
        )

    assert prior.read_bytes() == b"prior"
    assert not (archive_root / "fixture" / "2026-01").exists()


def test_crash_stranded_promotion_is_revalidated_without_redownload(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A hidden promotion directory is restored to staging and passed through every gate."""
    base_url, state = archive_server
    archive_root = tmp_path / "archive"
    orphan = archive_root / "fixture" / ".2026-01.promote-crash"
    orphan.mkdir(parents=True)
    (orphan / "fixture_2026-01.zim").write_bytes(state.payload)
    (orphan / "manifest.json").write_text('{"partial": true}\n')
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )
    zimcheck = _write_fake_zimcheck(tmp_path, passes=True)

    result = acquire_collection(
        tmp_path / "registry.yaml",
        "fixture",
        archive_root=archive_root,
        staging_root=tmp_path / "staging",
        budget_bytes=100_000,
        zimcheck_executable=str(zimcheck),
    )

    assert result.archive_path.read_bytes() == state.payload
    assert not orphan.exists()
    assert state.body_requests == 0


def test_promotion_exception_restores_staged_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A manifest-write exception rolls verified bytes back to their resumable part path."""
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    part = tmp_path / "staging" / "fixture.zim.part"
    part.parent.mkdir()
    part.write_bytes(b"verified")

    def fail_manifest(*args, **kwargs):
        raise RuntimeError("injected manifest failure")

    monkeypatch.setattr(fetch_module.json, "dump", fail_manifest)
    with pytest.raises(RuntimeError, match="injected manifest failure"):
        fetch_module.promote_archive(
            part,
            archive_root=archive_root,
            collection_id="fixture",
            version="2026-01",
            filename="fixture.zim",
            manifest={"sha256": "example"},
        )

    assert part.read_bytes() == b"verified"
    assert not list((archive_root / "fixture").glob(".2026-01.promote-*"))


def test_promotion_commit_callback_runs_immediately_before_atomic_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    part = tmp_path / "staging" / "fixture.zim.part"
    part.parent.mkdir()
    part.write_bytes(b"verified")
    callback_ran = False
    real_replace = fetch_module.os.replace

    def before_commit() -> None:
        nonlocal callback_ran
        callback_ran = True
        assert not (archive_root / "fixture" / "2026-01").exists()

    def checked_replace(source, destination) -> None:
        if Path(destination) == archive_root / "fixture" / "2026-01":
            assert callback_ran
        real_replace(source, destination)

    monkeypatch.setattr(fetch_module.os, "replace", checked_replace)
    archive, _manifest = fetch_module.promote_archive(
        part,
        archive_root=archive_root,
        collection_id="fixture",
        version="2026-01",
        filename="fixture.zim",
        manifest={},
        before_commit=before_commit,
    )

    assert callback_ran
    assert archive.read_bytes() == b"verified"


def test_promotion_callback_failure_prevents_atomic_replace(tmp_path: Path) -> None:
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    part = tmp_path / "staging" / "fixture.zim.part"
    part.parent.mkdir()
    part.write_bytes(b"verified")

    def reject_commit() -> None:
        raise AcquisitionCancelled("accepted cancel wins")

    with pytest.raises(AcquisitionCancelled, match="accepted cancel wins"):
        fetch_module.promote_archive(
            part,
            archive_root=archive_root,
            collection_id="fixture",
            version="2026-01",
            filename="fixture.zim",
            manifest={},
            before_commit=reject_commit,
        )

    assert part.read_bytes() == b"verified"
    assert not (archive_root / "fixture" / "2026-01").exists()
    assert not list((archive_root / "fixture").glob(".2026-01.promote-*"))


def test_promotion_rejects_path_replacement_before_descriptor_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pathname swap after validation cannot select different bytes for publication."""
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    part = tmp_path / "staging" / "fixture.zim.part"
    part.parent.mkdir()
    verified = b"verified archive"
    part.write_bytes(verified)
    replacement = tmp_path / "replacement.zim"
    replacement.write_bytes(b"hostile replacement")
    real_open = fetch_module.os.open
    swapped = False

    def swap_then_open(path, flags, *args, **kwargs):
        nonlocal swapped
        if Path(path) == part and not swapped:
            swapped = True
            part.unlink()
            replacement.replace(part)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(fetch_module.os, "open", swap_then_open)
    with pytest.raises(AcquisitionError, match=r"archive .* changed"):
        fetch_module.promote_archive(
            part,
            archive_root=archive_root,
            collection_id="fixture",
            version="2026-01",
            filename="fixture.zim",
            manifest={},
            expected_size=len(verified),
            expected_digest=hashlib.sha256(verified).hexdigest(),
        )

    assert not (archive_root / "fixture" / "2026-01").exists()


def test_promotion_rejects_symlink_substitution(tmp_path: Path) -> None:
    """The staged path is opened no-follow before any bytes enter the private inode."""
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    staging = tmp_path / "staging"
    staging.mkdir()
    target = tmp_path / "target.zim"
    target.write_bytes(b"verified")
    part = staging / "fixture.zim.part"
    part.symlink_to(target)

    with pytest.raises(AcquisitionError, match="cannot copy verified archive"):
        fetch_module.promote_archive(
            part,
            archive_root=archive_root,
            collection_id="fixture",
            version="2026-01",
            filename="fixture.zim",
            manifest={},
            expected_size=8,
            expected_digest=hashlib.sha256(b"verified").hexdigest(),
        )

    assert not (archive_root / "fixture" / "2026-01").exists()


def test_promotion_rejects_mutation_through_retained_writer(tmp_path: Path) -> None:
    """A writer retained across validation cannot alter the new published inode."""
    archive_root = tmp_path / "archive"
    archive_root.mkdir()
    part = tmp_path / "staging" / "fixture.zim.part"
    part.parent.mkdir()
    verified = b"verified"
    part.write_bytes(verified)
    descriptor = os.open(part, os.O_WRONLY)
    try:
        os.pwrite(descriptor, b"hostile!", 0)
        with pytest.raises(AcquisitionError, match="digest changed"):
            fetch_module.promote_archive(
                part,
                archive_root=archive_root,
                collection_id="fixture",
                version="2026-01",
                filename="fixture.zim",
                manifest={},
                expected_size=len(verified),
                expected_digest=hashlib.sha256(verified).hexdigest(),
            )
    finally:
        os.close(descriptor)

    assert not (archive_root / "fixture" / "2026-01").exists()


def test_successful_acquisition_atomically_promotes_manifest(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verified bytes and acquisition metadata appear together in the final version path."""
    base_url, state = archive_server
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )
    zimcheck = _write_fake_zimcheck(tmp_path, passes=True)
    result = acquire_collection(
        tmp_path / "registry.yaml",
        "fixture",
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        budget_bytes=100_000,
        zimcheck_executable=str(zimcheck),
    )

    assert result.archive_path.read_bytes() == state.payload
    assert result.archive_path.stat().st_mode & 0o222 == 0
    manifest = json.loads(result.manifest_path.read_text())
    assert manifest["sha256"] == hashlib.sha256(state.payload).hexdigest()
    assert manifest["artifact_binding"] == {
        "filename": "fixture_2026-01.zim",
        "version": "2026-01",
        "content_length": len(state.payload),
        "sha256": hashlib.sha256(state.payload).hexdigest(),
        "source_url": f"{base_url}/fixture.zim",
        "checksum_url": f"{base_url}/fixture.zim.sha256",
        "requested_source_url": f"{base_url}/fixture.zim",
        "effective_source_url": f"{base_url}/fixture.zim",
        "requested_checksum_url": f"{base_url}/fixture.zim.sha256",
        "effective_checksum_url": f"{base_url}/fixture.zim.sha256",
    }
    assert (
        manifest["source_metadata"]
        == _test_registry(base_url, state.payload)["collections"][0]["source"]
    )
    assert manifest["license"] == {"name": "Fixture License", "spdx": "MIT"}
    assert manifest["attribution"] == "Fixture author"
    assert manifest["disclaimers"] == []
    assert manifest["zimcheck_version"] == "3.8.0"
    assert manifest["zimcheck"] == {
        "policy": "tangleark-official-zim-v1",
        "hard_gate_passed": True,
        "all_checks_status": True,
        "checks": [
            "checksum",
            "integrity",
            "empty",
            "metadata",
            "favicon",
            "main_page",
            "redundant",
            "url_internal",
            "url_external",
            "url_empty",
            "redirect",
        ],
        "content_warnings": {
            "url_internal_entries": 0,
            "url_internal_links": 0,
            "url_internal_articles": 0,
            "redundant_entries": 0,
        },
        "report_filename": "zimcheck-report.json",
        "report_sha256": manifest["zimcheck"]["report_sha256"],
    }
    report_path = result.manifest_path.with_name("zimcheck-report.json")
    report = report_path.read_text()
    assert result.manifest_path.stat().st_mode & 0o222 == 0
    assert report_path.stat().st_mode & 0o222 == 0
    assert hashlib.sha256(report.encode()).hexdigest() == manifest["zimcheck"]["report_sha256"]
    assert json.loads(report)["checks"] == manifest["zimcheck"]["checks"]
    assert "not a cryptographic signature" in manifest["integrity_note"]
    assert not (tmp_path / "staging" / "fixture_2026-01.zim.part").exists()


def test_clean_acquisition_promotion_activation_is_kiwix_discoverable(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Published paths stay private while incomplete and become readable to Kiwix at commit."""
    base_url, state = archive_server
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )
    zimcheck = _write_fake_zimcheck(tmp_path, passes=True)
    archive_root = tmp_path / "archive"
    staging_root = tmp_path / "staging"
    previous_umask = os.umask(0o077)
    try:
        result = acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=archive_root,
            staging_root=staging_root,
            budget_bytes=100_000,
            zimcheck_executable=str(zimcheck),
        )
    finally:
        os.umask(previous_umask)

    activate_snapshot(archive_root, "fixture", "2026-01")
    active = archive_root / "active-fixture.zim"

    assert archive_root.stat().st_mode & 0o777 == 0o755
    assert result.archive_path.parent.parent.stat().st_mode & 0o777 == 0o755
    assert result.archive_path.parent.stat().st_mode & 0o777 == 0o755
    assert staging_root.stat().st_mode & 0o077 == 0
    assert result.archive_path.stat().st_mode & 0o777 == 0o444
    assert active.stat().st_mode & 0o777 == 0o444
    assert os.path.samefile(active, result.archive_path)
    assert list(archive_root.glob("*.zim")) == [active]


def test_acquisition_binds_publisher_identity_filename_to_internal_collection(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base_url, state = archive_server
    registry = _test_registry(base_url, state.payload)
    registry["collections"][0]["identity"] = "publisher.fixture"
    state.checksum_filename = "publisher.fixture_2026-01.zim"
    monkeypatch.setattr(fetch_module, "load_and_validate_registry", lambda path: registry)
    zimcheck = _write_fake_zimcheck(tmp_path, passes=True)

    result = acquire_collection(
        tmp_path / "registry.yaml",
        "fixture",
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        budget_bytes=100_000,
        zimcheck_executable=str(zimcheck),
    )
    manifest = json.loads(result.manifest_path.read_text())

    assert result.archive_path.name == "publisher.fixture_2026-01.zim"
    assert manifest["collection_id"] == "fixture"
    assert manifest["collection_identity"] == "publisher.fixture"
    assert manifest["artifact_binding"]["filename"] == result.archive_path.name
    assert not (tmp_path / "staging" / result.archive_path.name).with_suffix(".zim.part").exists()


def test_acquisition_publishes_ready_status_for_local_ui(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A successful acquisition leaves a complete, machine-readable ready snapshot."""
    base_url, state = archive_server
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )
    zimcheck = _write_fake_zimcheck(tmp_path, passes=True)
    status_path = tmp_path / "status" / "update.json"

    acquire_collection(
        tmp_path / "registry.yaml",
        "fixture",
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        budget_bytes=100_000,
        zimcheck_executable=str(zimcheck),
        status_path=status_path,
    )

    status = json.loads(status_path.read_text())
    assert status == {
        "schema": 1,
        "state": "ready",
        "progress_percent": 100,
    }
    assert not status_path.with_name(".update.json.tmp").exists()


def test_acquisition_publishes_failure_without_losing_partial(
    archive_server, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed integrity gate reports failure while retaining staged bytes for diagnosis."""
    base_url, state = archive_server
    state.checksum = "0" * 64
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )
    status_path = tmp_path / "status" / "update.json"

    with pytest.raises(AcquisitionError, match="SHA-256 mismatch"):
        acquire_collection(
            tmp_path / "registry.yaml",
            "fixture",
            archive_root=tmp_path / "archive",
            staging_root=tmp_path / "staging",
            budget_bytes=100_000,
            status_path=status_path,
        )

    status = json.loads(status_path.read_text())
    assert status == {"schema": 1, "state": "failed", "progress_percent": 100}
    assert "SHA-256 mismatch" not in status_path.read_text()
    assert (tmp_path / "staging" / "fixture_2026-01.zim.part").is_file()


def test_status_write_failure_never_aborts_archive_acquisition(
    archive_server,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Optional UI telemetry disables itself rather than interrupting verified archive work."""
    base_url, state = archive_server
    monkeypatch.setattr(
        fetch_module,
        "load_and_validate_registry",
        lambda path: _test_registry(base_url, state.payload),
    )
    zimcheck = _write_fake_zimcheck(tmp_path, passes=True)
    status_path = tmp_path / "status" / "update.json"
    real_replace = fetch_module.os.replace

    def fail_status_replace(source, destination):
        if Path(destination) == status_path:
            raise OSError("injected status write failure")
        return real_replace(source, destination)

    monkeypatch.setattr(fetch_module.os, "replace", fail_status_replace)
    result = acquire_collection(
        tmp_path / "registry.yaml",
        "fixture",
        archive_root=tmp_path / "archive",
        staging_root=tmp_path / "staging",
        budget_bytes=100_000,
        zimcheck_executable=str(zimcheck),
        status_path=status_path,
    )

    assert result.archive_path.read_bytes() == state.payload
    assert "Disabling acquisition status updates" in caplog.text
    assert caplog.text.count("Disabling acquisition status updates") == 1


def _test_registry(base_url: str, payload: bytes) -> dict:
    """Return validated-shape registry data pointed at the local test server."""
    return {
        "schema_version": 1,
        "collections": [
            {
                "id": "fixture",
                "identity": "fixture",
                "version": "2026-01",
                "size_bytes": len(payload),
                "enabled": True,
                "source": {
                    "url_pattern": f"{base_url}/fixture.zim",
                    "checksum_url_pattern": f"{base_url}/fixture.zim.sha256",
                },
                "license": {"name": "Fixture License", "spdx": "MIT"},
                "attribution": "Fixture author",
            }
        ],
    }


def _write_fake_zimcheck(tmp_path: Path, *, passes: bool) -> Path:
    """Create a deterministic executable implementing the zimcheck calls under test."""
    executable = tmp_path / ("zimcheck-pass" if passes else "zimcheck-fail")
    logs = [] if passes else [{"check": "integrity", "level": "ERROR", "message": "injected"}]
    report = _zimcheck_json(logs=logs, status=passes)
    exit_code = 0 if passes else 1
    executable.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "if '--version' in sys.argv:\n"
        "    print('zim-tools 3.8.0')\n"
        "    raise SystemExit(0)\n"
        f"print({report!r})\n"
        f"raise SystemExit({exit_code})\n",
        encoding="utf-8",
    )
    executable.chmod(executable.stat().st_mode | 0o111)
    return executable


def _zimcheck_json(
    *,
    logs: list[dict] | None = None,
    status: bool = True,
    version: str = "3.8.0",
) -> str:
    """Return the complete machine-readable report emitted by pinned zimcheck."""
    return json.dumps(
        {
            "zimcheck_version": version,
            "checks": [
                "checksum",
                "integrity",
                "empty",
                "metadata",
                "favicon",
                "main_page",
                "redundant",
                "url_internal",
                "url_external",
                "url_empty",
                "redirect",
            ],
            "file_name": "fixture.zim",
            "file_uuid": "fixture-uuid",
            "logs": logs or [],
            "status": status,
        }
    )


def test_blocked_kiwix_redirect_uses_reviewed_archive_mirror(monkeypatch, tmp_path: Path) -> None:
    """Use the registry object on NLUUG and retain its effective URL after transfer."""
    from io import BytesIO

    source = "https://download.kiwix.org/zim/zimit/beready.campaign.gov.uk_en_all_2026-11a.zim"
    mirror = source.replace("download.kiwix.org", "ftp.nluug.nl/pub/kiwix")
    seen = []

    def reviewed(request, *, timeout, allowed_origins):
        seen.append(request.full_url)
        assert allowed_origins == fetch_module.KIWIX_ARCHIVE_ORIGINS
        if len(seen) == 1:
            request.add_unredirected_header("Host", "download.kiwix.org")
            raise fetch_module.NetworkPolicyError("blocked", reason="origin_not_reviewed")
        assert not request.has_header("Host")
        stream = BytesIO(b"test")
        stream.headers = {"Content-Length": "4", "ETag": '"v1"'}
        stream.getcode = lambda: 200
        stream.geturl = lambda: mirror
        return stream

    monkeypatch.setattr(fetch_module, "open_reviewed_url", reviewed)
    part = tmp_path / "test.zim.part"
    assert download_with_resume(source, part, expected_size=4) == mirror
    assert seen == [source, mirror]
    assert part.read_bytes() == b"test"


@pytest.mark.parametrize(
    ("suffix", "reason", "attempts"),
    [
        (".zim", "origin_not_reviewed", 2),
        (".zim.sha256", "origin_not_reviewed", 1),
        (".zim", "invalid_destination", 1),
        (".zim?override=1", "origin_not_reviewed", 1),
    ],
)
def test_mirror_policy_fails_closed(monkeypatch, suffix, reason, attempts) -> None:
    """Block an unreviewed second hop and never substitute checksums or unsafe URLs."""
    source = "https://download.kiwix.org/zim/zimit/fixture" + suffix
    requests = []

    def blocked(request, **kwargs):
        requests.append(request)
        raise fetch_module.NetworkPolicyError("blocked", reason=reason)

    monkeypatch.setattr(fetch_module, "open_reviewed_url", blocked)
    request = fetch_module.Request(source, headers={"Range": "bytes=8-", "If-Range": '"v1"'})
    with pytest.raises(fetch_module.AcquisitionPolicyError, match="blocked"):
        fetch_module._open_archive_request(request, source_url=source, timeout=1)
    assert len(requests) == attempts
    assert requests[-1].header_items() == request.header_items()
