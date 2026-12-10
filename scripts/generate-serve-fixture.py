#!/usr/bin/env python3
"""Generate the tiny redistributable ZIM used by the serving smoke test."""

from __future__ import annotations

import argparse
import binascii
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path


def main() -> int:
    """Parse arguments and generate a small fixture with a full-text index."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zimwriterfs", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="tangleark-zim-") as temporary_directory:
        content = Path(temporary_directory) / "content"
        content.mkdir()
        (content / "index.html").write_text(
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>TangleArk Offline Fixture</title></head><body>"
            "<h1>TangleArk Offline Fixture</h1>"
            "<p>The copper-orchid beacon proves full-text search works offline.</p>"
            "</body></html>",
            encoding="utf-8",
        )
        _write_png(content / "illustration.png")
        subprocess.run(
            [
                str(args.zimwriterfs),
                "--skip-libmagic-check",
                "--welcome=index.html",
                "--illustration=illustration.png",
                "--language=eng",
                "--name=tangleark_fixture",
                "--title=TangleArk Offline Fixture",
                "--description=Generated serving fixture",
                "--creator=TangleArk",
                "--publisher=TangleArk",
                str(content),
                str(args.output),
            ],
            check=True,
            timeout=60,
        )
    return 0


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


if __name__ == "__main__":
    raise SystemExit(main())
