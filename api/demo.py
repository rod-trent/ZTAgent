"""Vercel function for the demo.

The browser sends the audit log with each request. This function writes that
log to a temporary file, runs the same agents as the local page, and returns
the updated log. Nothing is kept on the server between calls.
"""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ztagent.webapp import run_demo


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self._reply(run_demo([], "snapshot", {}))

    def do_POST(self) -> None:
        body = self._read_json()
        events = body.get("events")
        result = run_demo(
            events if isinstance(events, list) else [],
            str(body.get("action") or "snapshot"),
            body,
        )
        self._reply(result, status=200 if result.get("ok", True) else 400)

    def log_message(self, fmt: str, *args) -> None:
        return

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            loaded = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            return {}
        return loaded if isinstance(loaded, dict) else {}

    def _reply(self, body: dict, status: int = 200) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
