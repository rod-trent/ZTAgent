"""Local web page that runs the Contoso agent simulation."""

from __future__ import annotations

import json
import shutil
import tempfile
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from ztagent.agents import (
    AGENT_TASK,
    AGENTS,
    MAP_ID,
    RANK_ID,
    is_map_request,
    AuthorizationError,
    authorize_task,
    deny_task,
    replay,
    sync_ledger,
    views,
)
from ztagent.auditlog import load_events
from ztagent.engine import assess
from ztagent.demo import contoso
from ztagent.estate import latest_graph

WEB_ROOT = Path(__file__).resolve().parents[1] / "public"
_MIME = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
}


class DemoSession:
    """One simulated run. The ledger is the same audit log the agents read."""

    def __init__(self, ledger: Path) -> None:
        self.ledger = ledger
        self._lock = threading.RLock()

    def snapshot(self) -> dict:
        with self._lock:
            events, state = sync_ledger(self.ledger)
            return payload(events, state)

    def authorize(self, target: str, *, full: bool, by: str, reason: str) -> dict:
        with self._lock:
            try:
                state = authorize_task(
                    self.ledger,
                    target,
                    full=full,
                    by=by,
                    reason=reason,
                )
            except AuthorizationError as exc:
                body = payload(*_loaded(self.ledger))
                body["ok"] = False
                body["error"] = str(exc)
                return body
            body = payload(load_events(self.ledger), state)
            body["ok"] = True
            return body

    def deny(self, request_id: str, *, by: str, reason: str) -> dict:
        with self._lock:
            try:
                state = deny_task(self.ledger, request_id, by=by, reason=reason)
            except AuthorizationError as exc:
                body = payload(*_loaded(self.ledger))
                body["ok"] = False
                body["error"] = str(exc)
                return body
            body = payload(load_events(self.ledger), state)
            body["ok"] = True
            return body

    def reset(self) -> dict:
        with self._lock:
            if self.ledger.exists():
                self.ledger.unlink()
            return self.snapshot()


def payload(events, state) -> dict:
    items = []
    counts = {agent: {"pending": 0, "authorized": 0, "denied": 0} for agent in AGENTS}
    for item in views(state):
        bucket = "pending" if item.status == "deferred" else item.status
        counts[item.agent][bucket] = counts[item.agent].get(bucket, 0) + 1
        items.append(
            {
                "id": item.id,
                "agent": item.agent,
                "task": item.task,
                "summary": item.summary,
                "action": item.action,
                "rollback": item.rollback,
                "recommendation": item.recommendation,
                "score": item.score,
                "status": item.status,
                "sources": list(item.sources),
                "related": list(item.related),
                "decided_by": item.decided_by,
                "via": item.via,
                "impact": _impact(state, item.id),
                "side_effects": item.side_effects,
                "assumption_note": item.assumption_note,
            }
        )
    map_data = _latest_map_data(events)
    rank_accepted = _accepted_data(events, RANK_ID) is not None
    clear = []
    if rank_accepted:
        clear = [
            {
                "grant_id": path.grant_id,
                "principal_name": path.principal_name,
                "resource_name": path.resource_name,
                "permission": path.permission,
                "standing": path.standing,
                "activation": path.activation,
            }
            for path in assess(latest_graph(events) or contoso()).clear_paths
        ]
    full = {
        agent: {"by": event.actor, "event_id": event.id}
        for agent, event in state.full_grants.items()
    }
    return {
        "estate": "Contoso demo",
        "hint": _hint(items, rank_accepted),
        "map": map_data,
        "agents": [
            {
                "id": agent,
                "task": AGENT_TASK[agent],
                "pending": counts[agent]["pending"],
                "authorized": counts[agent]["authorized"],
                "denied": counts[agent]["denied"],
                "full": full.get(agent),
            }
            for agent in AGENTS
        ],
        "requests": items,
        "events": [event.as_dict() for event in events],
        "clear_paths": clear,
    }


def _impact(state, request_id: str) -> str:
    record = state.records.get(request_id)
    if record is None:
        return ""
    return record.impact


def _latest_map_data(events) -> dict | None:
    for event in reversed(events):
        if event.kind == "task_accepted" and is_map_request(event.request_id):
            return event.data or {}
    return None


def _accepted_data(events, request_id: str) -> dict | None:
    for event in reversed(events):
        if event.kind == "task_accepted" and event.request_id == request_id:
            return event.data or {}
    return None


def _hint(items: list[dict], rank_accepted: bool) -> str:
    pending = {item["id"] for item in items if item["status"] == "pending"}
    if "cartographer:map" in pending:
        return "The cartographer is asking to map Contoso. The other agents wait until that map is in the log."
    if "assessor:rank" in pending:
        return "The map is recorded. The assessor is asking to rank every path and name the agent that owns each gap."
    if any(item["status"] == "deferred" for item in items):
        return (
            "A full-task grant is holding a fix that opens a new path. "
            "The other fixes for that agent run first, and the held fix is checked again."
        )
    if any(item["status"] == "pending" and item["agent"] in {"registrar", "enforcer"} for item in items):
        return (
            "The ranking is in the log. Authorize one gap, or authorize the registrar "
            "or the enforcer for their full task. A full grant covers only that agent."
        )
    if rank_accepted and any(item["status"] == "pending" and item["agent"] == "evidence" for item in items):
        return "The evidence agent is asking to record each decision so the other agents can read it later."
    if any(item["status"] == "pending" and is_map_request(item["id"]) and item["id"] != MAP_ID for item in items):
        return "The cartographer is asking to read the directory again. The earlier map stays in the log."
    if any(item["status"] == "pending" for item in items):
        return "A task is waiting for a person."
    return "Every current task has a decision. Reset the simulation to walk it again."


def run_demo(events: list, action: str, body: dict | None = None) -> dict:
    """Run one demo step from the event list the browser sent.

    Vercel does not keep a disk between requests, so the audit log travels
    with the call and comes back in the response. The local page uses the
    same function.
    """

    request = body or {}
    directory = Path(tempfile.mkdtemp(prefix="ztagent-req-"))
    ledger = directory / "audit.jsonl"
    try:
        if action != "reset":
            _write_events(ledger, events)
        if action == "authorize":
            return _decide(
                ledger,
                lambda: authorize_task(
                    ledger,
                    str(request.get("target", "")),
                    full=bool(request.get("full")),
                    by=str(request.get("by", "")),
                    reason=str(request.get("reason", "")),
                ),
            )
        if action == "deny":
            return _decide(
                ledger,
                lambda: deny_task(
                    ledger,
                    str(request.get("request_id", "")),
                    by=str(request.get("by", "")),
                    reason=str(request.get("reason", "")),
                ),
            )
        if action not in {"snapshot", "reset"}:
            result = payload(*_loaded(ledger))
            result["ok"] = False
            result["error"] = f"Unknown demo action {action}."
            return result
        synced, state = sync_ledger(ledger)
        result = payload(synced, state)
        result["ok"] = True
        return result
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def _decide(ledger: Path, operation) -> dict:
    try:
        state = operation()
    except AuthorizationError as exc:
        result = payload(*_loaded(ledger))
        result["ok"] = False
        result["error"] = str(exc)
        return result
    result = payload(load_events(ledger), state)
    result["ok"] = True
    return result


def _write_events(ledger: Path, events: list) -> None:
    lines: list[str] = []
    for event in events:
        required = ("id", "at", "agent", "kind", "message", "actor")
        if isinstance(event, dict) and all(key in event for key in required):
            lines.append(json.dumps(event, ensure_ascii=True, sort_keys=True))
    text = "\n".join(lines)
    if text:
        text += "\n"
    ledger.write_text(text, encoding="utf-8")


def _loaded(ledger: Path):
    events = load_events(ledger)
    return events, replay(events)


def make_handler(session: DemoSession, web_root: Path = WEB_ROOT):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/api/demo":
                self._send_json(session.snapshot())
                return
            name = "index.html" if path in {"/", "/index.html"} else path.lstrip("/")
            self._send_file(name)

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            body = self._read_json()
            if path == "/api/demo":
                events = body.get("events")
                result = run_demo(
                    events if isinstance(events, list) else [],
                    str(body.get("action") or "snapshot"),
                    body,
                )
                self._send_json(result, status=200 if result.get("ok", True) else 400)
                return
            if path == "/api/reset":
                self._send_json(session.reset())
                return
            if path == "/api/authorize":
                result = session.authorize(
                    str(body.get("target", "")),
                    full=bool(body.get("full")),
                    by=str(body.get("by", "")),
                    reason=str(body.get("reason", "")),
                )
                self._send_json(result, status=200 if result.get("ok", True) else 400)
                return
            if path == "/api/deny":
                result = session.deny(
                    str(body.get("request_id", "")),
                    by=str(body.get("by", "")),
                    reason=str(body.get("reason", "")),
                )
                self._send_json(result, status=200 if result.get("ok", True) else 400)
                return
            self.send_error(404)

        def log_message(self, fmt: str, *args) -> None:
            return

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b"{}"
            try:
                loaded = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                return {}
            return loaded if isinstance(loaded, dict) else {}

        def _send_json(self, body: dict, status: int = 200) -> None:
            data = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _send_file(self, name: str) -> None:
            candidate = (web_root / name).resolve()
            if web_root.resolve() not in candidate.parents and candidate != web_root.resolve():
                self.send_error(404)
                return
            if not candidate.is_file():
                self.send_error(404)
                return
            data = candidate.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", _MIME.get(candidate.suffix, "application/octet-stream"))
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Handler


def serve(
    ledger: Path | None = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
) -> None:
    if ledger is None:
        directory = Path(tempfile.mkdtemp(prefix="ztagent-demo-"))
        ledger = directory / "audit.jsonl"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    session = DemoSession(ledger)
    server = ThreadingHTTPServer((host, port), make_handler(session))
    url = f"http://{host}:{port}/"
    print(f"ZTAgent demo at {url}")
    print("This browser keeps the audit log. Reset clears it. The same page deploys on Vercel.")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()
