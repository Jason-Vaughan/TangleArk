"""Collect link metadata for the public Horizon Watch preview. Python 3.11+."""

import argparse
import json
import os
import re
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[2]
FEEDS = {
    "USGS": "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/significant_month.atom",
    "GitHub Status": "https://www.githubstatus.com/history.rss",
    "FBI IC3": "https://www.ic3.gov/PSA/RSS",
    "Global News": "https://globalnews.ca/money/feed/",
    "ITPro": "https://www.itpro.com/feeds.xml",
    "The Record": "https://therecord.media/feed",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
}
# Only topic labels and links leave the parser. No article bodies, photos or feed HTML.
TOPICS = [
    (
        "bank|cash withdrawal|credit union|payment|financial|moneygram|investment platform",
        "Banking and payments",
    ),
    ("government|agencies|municipal|postal|USPS|city of|state of", "Public services"),
    ("hospital|health|medical", "Health services"),
    ("ransomware", "Ransomware"),
    ("data breach|customer data|stolen data", "Data privacy"),
    ("outage|disruption", "Service disruption"),
    ("fraud|scam|phishing", "Fraud warning"),
    ("cyberattack|cyber attack|cyber actors|hackers", "Cybersecurity"),
]


class DirectOnly(HTTPRedirectHandler):
    """Only fetch the configured endpoints."""

    def redirect_request(self, *args):
        """Reject redirects to other resources."""
        return None


def _label(source, title):
    if source == "USGS":
        match = re.fullmatch(r"M ([0-9.]+) - (.+)", title)
        if match:
            place = re.sub(r"^\d+ km [NESW]+ of ", "", match[2])
            return (
                "Emergencies",
                f"M{match[1]} · {place}",
                "Earthquake near " + match[2]
                if not match[2][0].isdigit()
                else f"Magnitude {match[1]} · {match[2]}",
            )
        return
    if source == "GitHub Status":
        area = next(
            (
                s
                for s in (
                    "Copilot",
                    "Actions",
                    "Webhooks",
                    "notifications",
                    "release downloads",
                    "code scanning",
                    "LFS",
                )
                if s.lower() in title.lower()
            ),
            "services",
        )
        return "Outages", "GitHub · " + area, "GitHub incident report · " + area
    if source == "FBI IC3":
        if "crypto" in title.lower():
            return "Cyber", "FBI · crypto alert", "FBI public advisory · cryptocurrency"
        if "government" in title.lower():
            return (
                "Cyber",
                "FBI · public sector alert",
                "FBI advisory on cyber threats to government and businesses",
            )
    if source != "FBI IC3" and not re.search(
        r"attack|hack|breach|outage|ransomware|cyber|shortage|disruption|fraud", title, re.I
    ):
        return
    topic = next((v for k, v in TOPICS if re.search(k, title, re.I)), None)
    if not topic:
        return
    group = "Emergencies" if "cash" in title.lower() and "short" in title.lower() else "Cyber"
    subject = re.match(
        r"^([\w &.\u2019'-]{2,32}?) "
        r"(?:says|warns|confirms|reports|discloses|agrees|resets|reveals|faces)\b",
        title,
    )
    name = subject[1] if subject else source
    return group, name + " · " + topic, name + " · " + topic


def _parse(source, data, now):
    if len(data) > 2_000_000 or b"<!doctype" in data.lower() or b"\x00" in data:
        raise ValueError("Unsafe or oversized feed")
    root = ElementTree.fromstring(data)
    if root.tag.split("}")[-1] not in ("rss", "feed"):
        raise ValueError("Expected RSS or Atom")
    rows = []
    for item in (root.findall(".//{*}item") or root.findall("{*}entry"))[:100]:
        try:
            link = item.find("{*}link")
            if link is None:
                continue
            url = (link.get("href") or link.text or "").strip()
            parts = urlsplit(url)
            if (
                parts.scheme != "https"
                or parts.netloc != urlsplit(FEEDS[source]).netloc
                or not parts.path.startswith("/")
                or len(url) > 600
            ):
                continue
            date = item.findtext("{*}pubDate")
            stamp = (
                parsedate_to_datetime(date)
                if date
                else datetime.fromisoformat(item.findtext("{*}updated") or "")
            )
            if source == "USGS":
                event = re.search(r"<dd>([0-9: -]+) UTC</dd>", item.findtext("{*}summary") or "")
                if not event:
                    continue
                stamp = datetime.fromisoformat(event[1]).replace(tzinfo=UTC)
            if stamp.tzinfo is None or stamp > now:
                continue
            label = _label(source, " ".join((item.findtext("{*}title") or "").split()))
            if label:
                group, short, text = label
                rows.append(
                    dict(
                        day=stamp.astimezone(UTC).date().isoformat(),
                        published=stamp.astimezone(UTC).isoformat(timespec="seconds"),
                        group=group,
                        short=short[:100],
                        title=text[:150],
                        source=source,
                        url=url,
                    )
                )
        except (TypeError, ValueError, OverflowError):
            continue
    return rows


def _fetch(source):
    try:
        request = Request(FEEDS[source], headers={"User-Agent": "TangleArk-HorizonWatch/1.0"})
        with build_opener(DirectOnly).open(request, timeout=5) as response:
            return _parse(source, response.read(2_000_001), datetime.now(UTC))
    except (OSError, ValueError, LookupError, HTTPException, ElementTree.ParseError) as exc:
        print(source, type(exc).__name__, flush=True)
        return None


def collect(path):
    """Combine trusted feed labels with published and curated records in memory."""
    seed = ROOT / "website/watch.json"
    records = {}
    for file in dict.fromkeys([seed, path]):
        if file.exists():
            for row in json.loads(file.read_text())["stories"]:
                records[row["url"]] = row
    with ThreadPoolExecutor(max_workers=len(FEEDS)) as pool:
        feeds = dict(zip(FEEDS, pool.map(_fetch, FEEDS), strict=True))
    if not any(feeds.values()):
        return None
    for rows in feeds.values():
        for row in rows or []:
            records[row["url"]] = row
    for day, group, short, title, source, url in json.loads(
        Path(__file__).with_name("editorial.json").read_text()
    ):
        records[url] = dict(
            day=day, group=group, short=short, title=title, source=source, url=url, curated=True
        )
    return dict(
        checked=datetime.now(UTC).isoformat(timespec="seconds"),
        unavailable=[k for k, v in feeds.items() if v is None],
        stories=sorted(
            records.values(),
            key=lambda r: (r["day"], r.get("published", ""), r.get("curated", False)),
            reverse=True,
        ),
    )


def refresh(path):
    """Write the combined snapshot atomically, retaining it on total failure."""
    result = collect(path)
    if result is None:
        return False
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    os.replace(stream.name, path)
    print(result["checked"], len(result["stories"]), "stories", result["unavailable"], flush=True)
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "website/watch.json")
    parser.add_argument(
        "--until",
        type=datetime.fromisoformat,
        help="Repeat every 30 minutes until this timezone-aware ISO date",
    )
    args = parser.parse_args()
    while not args.until or datetime.now(UTC) < args.until:
        ok = refresh(args.output)
        if not args.until:
            raise SystemExit(0 if ok else 1)
        time.sleep(max(0, min(1800, (args.until - datetime.now(UTC)).total_seconds())))
