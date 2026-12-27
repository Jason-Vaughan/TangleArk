"""Stage only reviewed public website assets and Horizon Watch runtime files."""

import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def stage(destination: Path) -> None:
    """Create a new standalone Vercel project directory without application files."""
    destination.mkdir()
    site = ROOT / "website"
    for asset in (
        "index.html",
        "site.js",
        "site.css",
        "watch.json",
        "media/favicon.svg",
        "media/horizon.svg",
        "media/horizontal-dark.svg",
        "media/horizontal-light.svg",
    ):
        target = destination / "public" / asset
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(site / asset, target)
    (destination / "api").mkdir()
    shutil.copyfile(site / "api/watch.py", destination / "api/watch.py")
    shutil.copyfile(site / "vercel.json", destination / "vercel.json")
    helpers = destination / "scripts/horizon"
    helpers.mkdir(parents=True)
    for name in ("refresh.py", "editorial.json"):
        shutil.copyfile(Path(__file__).with_name(name), helpers / name)


if __name__ == "__main__":
    stage(Path(sys.argv[1]))
