"""Serve the Horizon Watch feed from a shared four-minute cache."""

import json
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from scripts.horizon.refresh import collect


class handler(BaseHTTPRequestHandler):
    """Provide a public, read-only feed of report metadata."""

    def do_GET(self):
        """Merge current public feeds with the last published snapshot."""
        snapshot = Path(__file__).resolve().parents[1] / "public" / "watch.json"
        data = collect(snapshot)
        if data is None:
            body = json.dumps({**json.loads(snapshot.read_bytes()), "fallback": True}).encode()
            ttl = 120
        else:
            body = json.dumps(data, ensure_ascii=False).encode()
            ttl = 240
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "public, max-age=0, must-revalidate")
        self.send_header("Vercel-CDN-Cache-Control", f"public, s-maxage={ttl}")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
