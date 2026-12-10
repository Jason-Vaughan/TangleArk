"""Optional integration test using official zim-tools binaries when explicitly provided."""

from __future__ import annotations

import binascii
import os
import shlex
import struct
import subprocess
import zlib
from pathlib import Path

import pytest

from tangleark.fetch import validate_with_zimcheck

ZIMCHECK = os.environ.get("TANGLEARK_ZIMCHECK")
ZIMWRITERFS = os.environ.get("TANGLEARK_ZIMWRITERFS")
ZIM_TOOLS_IMAGE = os.environ.get("TANGLEARK_ZIM_TOOLS_IMAGE")
PINNED_ZIM_TOOLS_IMAGE = (
    "ghcr.io/openzim/zim-tools@"
    "sha256:0d14065583cf92694b06f54a2447d59b6a363365ad54135c5633a4db76b2b3c5"
)


@pytest.mark.skipif(
    (not ZIMCHECK or not ZIMWRITERFS) and not ZIM_TOOLS_IMAGE,
    reason=(
        "set TANGLEARK_ZIMCHECK and TANGLEARK_ZIMWRITERFS, or the pinned "
        "TANGLEARK_ZIM_TOOLS_IMAGE, for real-tool validation"
    ),
)
def test_generated_zim_passes_real_pinned_zimcheck(tmp_path: Path) -> None:
    """Generate a tiny local fixture and validate its `.zim.part` path for real."""
    zimcheck = ZIMCHECK
    zimwriterfs = ZIMWRITERFS
    if ZIM_TOOLS_IMAGE:
        assert ZIM_TOOLS_IMAGE == PINNED_ZIM_TOOLS_IMAGE
        assert tmp_path.is_relative_to("/tmp")
        zimcheck = str(_write_container_wrapper(tmp_path, "zimcheck"))
        zimwriterfs = str(_write_container_wrapper(tmp_path, "zimwriterfs"))
    assert zimcheck and zimwriterfs
    content = tmp_path / "content"
    content.mkdir()
    (content / "index.html").write_text(
        "<!doctype html><html lang='en'><title>Fixture</title>"
        "<body><h1>TangleArk fixture</h1></body></html>",
        encoding="utf-8",
    )
    _write_png(content / "illustration.png")
    archive = tmp_path / "fixture.zim.part"

    subprocess.run(
        [
            zimwriterfs,
            "--skip-libmagic-check",
            "--welcome=index.html",
            "--illustration=illustration.png",
            "--language=eng",
            "--name=tangleark_fixture",
            "--title=TangleArk fixture",
            "--description=Generated validation fixture",
            "--creator=TangleArk",
            "--publisher=TangleArk",
            "--withoutFTIndex",
            str(content),
            str(archive),
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )

    validation = validate_with_zimcheck(
        archive,
        executable=zimcheck,
        timeout=30,
    )
    assert validation.version == "3.8.0"
    assert len(validation.checks) == 11


def _write_container_wrapper(directory: Path, tool: str) -> Path:
    """Bind the test temp tree into the immutable, network-isolated tool image."""
    wrapper = directory / tool
    wrapper.write_text(
        "#!/bin/sh\n"
        "exec docker run --rm --network none --read-only --cap-drop ALL "
        '--security-opt no-new-privileges --user "$(id -u):$(id -g)" '
        f"--volume /tmp:/tmp --entrypoint /usr/local/bin/{shlex.quote(tool)} "
        f'{shlex.quote(PINNED_ZIM_TOOLS_IMAGE)} "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def _write_png(path: Path) -> None:
    """Write a generated 48x48 opaque PNG suitable as a ZIM illustration."""
    width = height = 48
    scanlines = b"".join(b"\x00" + b"\x33\x66\x99\xff" * width for _ in range(height))
    payload = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
        + _png_chunk(b"IDAT", zlib.compress(scanlines))
        + _png_chunk(b"IEND", b"")
    )
    path.write_bytes(payload)


def _png_chunk(kind: bytes, data: bytes) -> bytes:
    """Encode one PNG chunk with its length and CRC."""
    checksum = binascii.crc32(kind + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", checksum)
