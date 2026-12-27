"""Stage only reviewed public website assets and Horizon Watch runtime files."""

import hashlib
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


# Keep the production master outside the source repository.
FILM = {
    "mp4": "4d2e822235ca74971147cfcbbbe845d552e9c2552b1383cbfc62a329efce53f5",
    "jpg": "49c97968cb7771c7d651dc227197b6ac84cff2540f704770bfbf541f4f8d295d",
    "vtt": "13492ff8598c5f6da82727e4d249b7e1072cba4e6ed50be98d8e87e4591264dd",
}


def stage(destination: Path, film_directory: Path) -> None:
    """Create a new standalone Vercel project directory without application files."""
    destination.mkdir()
    site = ROOT / "website"
    for asset in (
        "index.html",
        "404.html",
        "site.js",
        "site.css",
        "watch.json",
        "favicon.ico",
        "apple-touch-icon.png",
        "site.webmanifest",
        "media/ark-192.png",
        "media/ark-512.png",
        "media/ark-maskable.png",
        "media/pinned-tab.svg",
        "media/favicon-16.png",
        "media/favicon-32.png",
        "media/favicon.svg",
        "media/tangleark-share-v1.jpg",
        "media/horizon.svg",
        "media/horizontal-dark.svg",
        "media/horizontal-light.svg",
    ):
        target = destination / "public" / asset
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(site / asset, target)
    for extension, expected in FILM.items():
        name = f"ark-v12.{extension}"
        target = destination / "public/media" / name
        shutil.copyfile(film_directory / name, target)
        with target.open("rb") as stream:
            digest = hashlib.sha256()
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        if digest.hexdigest() != expected:
            raise ValueError(f"Wrong film asset: {name}")
    (destination / "api").mkdir()
    shutil.copyfile(site / "api/watch.py", destination / "api/watch.py")
    shutil.copyfile(site / "vercel.json", destination / "vercel.json")
    helpers = destination / "scripts/horizon"
    helpers.mkdir(parents=True)
    for name in ("refresh.py", "editorial.json"):
        shutil.copyfile(Path(__file__).with_name(name), helpers / name)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: stage.py NEW_DESTINATION VERIFIED_FILM_DIRECTORY")
    stage(Path(sys.argv[1]), Path(sys.argv[2]))
