"""Read the public roadmap without granting the reader network access."""

from __future__ import annotations

import json
import re
import threading
import time
from contextlib import closing
from http.client import HTTPException, HTTPSConnection
from pathlib import Path

from tangleark.software_update import _REPOSITORY, _atomic_write

_REPO = f"/repos/{_REPOSITORY}"
_LABEL = "enhancement"
_MAX_BYTES = 2_000_000


def _issues() -> list[dict]:
    # Fixed origin, no redirects, credentials, browser data or archive details.
    with closing(HTTPSConnection("api.github.com", timeout=6)) as github:
        github.request(
            "GET",
            f"{_REPO}/issues?state=open&labels={_LABEL}&sort=created&direction=desc&per_page=100",
            headers={"User-Agent": "TangleArk-Roadmap", "Accept": "application/vnd.github+json"},
        )
        response = github.getresponse()
        if response.status != 200:
            raise ValueError("GitHub issues unavailable")
        data = response.read(_MAX_BYTES + 1)
        if len(data) > _MAX_BYTES:
            raise ValueError("GitHub response too large")
        rows = json.loads(data)
        if not isinstance(rows, list) or not all(
            isinstance(row, dict) and type(row.get("number")) is int and "state" in row
            for row in rows
        ):
            raise ValueError("Invalid GitHub response")
        return rows


def _plain(value: object, limit: int) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= limit
        and value.isprintable()
        and not re.search(r"https?://|[<>\[\]`*_]", value, re.I)
    )


def _cards(rows: list[dict]) -> list[dict]:
    cards = []
    for row in rows:
        if "pull_request" in row or row.get("state") != "open":
            continue
        number = row.get("number")
        # These umbrella issues track work already available in the MVP.
        if number in (2, 8) or row.get("author_association") not in (
            "OWNER",
            "MEMBER",
            "COLLABORATOR",
        ):
            continue
        body = row.get("body")
        if type(number) is not int or number <= 0 or not isinstance(body, str):
            continue
        text = body.replace("\r\n", "\n")
        section = re.search(r"^## Coming soon\n+([^\n]+)\n+([^\n]+)", text, re.M)
        if section:
            title, summary = (part.strip() for part in section.groups())
        else:
            title = row.get("title")
            what = re.search(r"^## (?:What|Goal)\n+([^\n]+)", text, re.M)
            if not isinstance(title, str) or not what:
                continue
            title = title.removeprefix("[feature]").strip()
            if title.startswith("Add "):
                title = title[4].upper() + title[5:]
            summary = re.split(r"(?<=\.)\s+", what[1].strip(), maxsplit=1)[0]
        if _plain(title, 80) and _plain(summary, 220):
            cards.append({"number": number, "title": title, "summary": summary})
    return cards[:20]


class Roadmap:
    """Refresh on demand at most once per fifteen minutes, independent of library operations."""

    def __init__(self, path: Path, *, offline: bool) -> None:
        self.path = path
        self.offline = offline
        self.lock = threading.Lock()
        self.next_check = 0.0
        self.items = None
        try:
            with path.open("rb") as stream:
                data = json.loads(stream.read(65536))
            if (
                isinstance(data, list)
                and len(data) <= 20
                and all(
                    isinstance(item, dict)
                    and item.keys() == {"number", "title", "summary"}
                    and type(item["number"]) is int
                    and _plain(item["title"], 80)
                    and _plain(item["summary"], 220)
                    for item in data
                )
            ):
                self.items = data
        except (OSError, ValueError, RecursionError):
            pass

    def read(self) -> dict:
        if not self.offline and self.lock.acquire(blocking=False):
            try:
                if time.monotonic() >= self.next_check:
                    self.next_check = time.monotonic() + 900
                    items = _cards(_issues())
                    self.items = items
                    _atomic_write(
                        self.path, json.dumps(items, ensure_ascii=False).encode(), mode=0o600
                    )
            except (OSError, ValueError, HTTPException, RecursionError):
                pass  # A failed refresh must never replace the previous snapshot.
            finally:
                self.lock.release()
        return {"items": self.items}
