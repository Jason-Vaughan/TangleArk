"""Offline checks of Horizon Watch parsing and archive retention."""

import json
import unittest
from datetime import UTC, datetime
from http.client import IncompleteRead
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import refresh

NOW = datetime(2026, 12, 26, tzinfo=UTC)


class ArchiveTest(unittest.TestCase):
    """Report metadata should age out of the rings without disappearing."""

    def test_dates_and_links(self):
        """Drop future records and unrelated links."""
        item = """<item><title>Incident with Actions</title>
        <pubDate>Wed, 23 Dec 2026 13:00:00 GMT</pubDate>
        <link>https://www.githubstatus.com/incidents/sample</link></item>"""
        data = (
            "<rss><channel>"
            + item
            + item.replace("2026", "2027")
            + item.replace("githubstatus.com", "example.org")
            + "</channel></rss>"
        ).encode()
        rows = refresh._parse("GitHub Status", data, NOW)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["day"], "2026-12-23")
        self.assertEqual(rows[0]["published"], "2026-12-23T13:00:00+00:00")

    def test_broken_feed_does_not_abort_collection(self):
        """Isolate incomplete transfers and unrecognized XML encodings."""
        with patch.object(refresh, "build_opener") as opener:
            response = opener.return_value.open.return_value.__enter__.return_value
            response.read.side_effect = [
                IncompleteRead(b"partial"),
                b'<?xml version="1.0" encoding="nonexistent"?><rss/>',
            ]
            for _ in range(2):
                self.assertIsNone(refresh._fetch("USGS"))

    def test_earthquake(self):
        """A revised event uses occurrence time rather than feed modification time."""
        data = b"""<feed xmlns="http://www.w3.org/2005/Atom"><entry>
        <title>M 4.5 - Sample</title><updated>2026-12-23T00:00:00Z</updated>
        <link href="https://earthquake.usgs.gov/earthquakes/eventpage/example"/>
        <summary><![CDATA[<dd>2026-12-12 12:00:00 UTC</dd>]]></summary></entry></feed>"""
        self.assertEqual(refresh._parse("USGS", data, NOW)[0]["day"], "2026-12-12")

    def test_preservation(self):
        """Keep old URLs, deduplicate repeats and leave bytes unchanged on full failure."""
        with TemporaryDirectory() as d:
            dest = Path(d) / "test.json"
            old = dict(day="2020-01-01", url="https://example.org/old")
            new = dict(day="2026-12-22", url="https://example.org/new")
            dest.write_text(json.dumps(dict(stories=[old])))
            with patch.object(refresh, "_fetch", return_value=[new, new]):
                self.assertTrue(refresh.refresh(dest))
            saved = dest.read_bytes()
            rows = json.loads(saved)["stories"]
            self.assertIn(old, rows)
            self.assertEqual(rows.count(new), 1)
            with patch.object(refresh, "_fetch", return_value=None):
                self.assertFalse(refresh.refresh(dest))
            self.assertEqual(dest.read_bytes(), saved)
