"""Check the offline identity against the supplied artwork and theme tokens."""

import base64
import json
from pathlib import Path
from zipfile import ZipFile

from tangleark import manager

ROOT = Path(__file__).resolve().parents[1]
BRAND = ROOT / "docs/brand"
KIT = BRAND / "horizon"
READER = (ROOT / "deploy/ui/index.html").read_text(encoding="utf-8")


def test_brand_kit_matches_original_archive() -> None:
    """The browsable copies must match the original download byte for byte."""
    with ZipFile(BRAND / "TangleArk_Brand_Kit.zip") as archive:
        assert set(archive.namelist()) == {
            path.relative_to(KIT).as_posix() for path in KIT.rglob("*") if path.is_file()
        }
        for path in KIT.rglob("*"):
            if path.is_file():
                assert archive.read(path.relative_to(KIT).as_posix()) == path.read_bytes()


def test_offline_header_matches_horizon_artwork() -> None:
    """The standalone reader and Settings must carry the same two unmodified marks."""
    assert manager._HORIZON in READER
    assert '<span class="sr-only">TangleArk</span>' in READER
    for theme in ("light", "dark"):
        logo = KIT / "assets" / f"horizontal-{theme}.svg"
        # HTML supplies the SVG namespace for inline artwork.
        original = logo.read_text(encoding="utf-8").strip()
        assert original.replace(' xmlns="http://www.w3.org/2000/svg"', "") in manager._HORIZON
    icon = (KIT / "assets/favicon.svg").read_bytes().strip()
    assert "data:image/svg+xml;base64," + base64.b64encode(icon).decode("ascii") in READER


def test_reader_and_settings_follow_brand_colors() -> None:
    """Both themes carry the prescribed canvas, ink, accent and border colors."""
    tokens = json.loads((KIT / "brand-tokens.json").read_text(encoding="utf-8"))
    for theme in ("light", "dark"):
        for key in ("canvas", "text", "muted", "border", "action"):
            color = tokens[theme][key].lower()
            assert color in READER
            assert color in manager._MANAGER_CSS
