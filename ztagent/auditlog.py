"""Append-only audit log.

This file is the decision source. People read it as a narrative. Agents read
the same events to see new activity, to suggest the next task, and to cite an
earlier human decision.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AuditEvent:
    id: str
    at: str
    agent: str
    kind: str
    message: str
    actor: str
    request_id: str = ""
    sources: tuple[str, ...] = ()
    data: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "at": self.at,
            "agent": self.agent,
            "kind": self.kind,
            "message": self.message,
            "actor": self.actor,
            "request_id": self.request_id,
            "sources": list(self.sources),
        }
        if self.data:
            payload["data"] = self.data
        return payload


def load_events(path: Path) -> list[AuditEvent]:
    if not path.exists():
        return []
    events: list[AuditEvent] = []
    text = path.read_text(encoding="utf-8")
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        raw = json.loads(line)
        if not isinstance(raw, dict):
            raise ValueError(f"{path}:{line_number} is not an audit event")
        sources = tuple(str(item) for item in raw.get("sources", []))
        data = raw.get("data")
        events.append(
            AuditEvent(
                id=str(raw["id"]),
                at=str(raw["at"]),
                agent=str(raw["agent"]),
                kind=str(raw["kind"]),
                message=str(raw["message"]),
                actor=str(raw["actor"]),
                request_id=str(raw.get("request_id", "")),
                sources=sources,
                data=data if isinstance(data, dict) else None,
            )
        )
    return events


def append_events(path: Path, events: list[AuditEvent]) -> None:
    if not events:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        for event in events:
            handle.write(json.dumps(event.as_dict(), ensure_ascii=True, sort_keys=True))
            handle.write("\n")


def next_event_id(existing: int) -> str:
    return f"evt-{existing + 1:04d}"


def activity(
    events: list[AuditEvent],
    *,
    agent: str | None = None,
    after: str | None = None,
) -> list[AuditEvent]:
    """Events an agent has not seen yet.

    `after` is the last event id that agent already read. `agent` keeps events
    that agent produced, events whose request belongs to it, and events that
    name it as the owning agent in `data`.
    """

    selected = events
    if after:
        ids = [event.id for event in events]
        if after not in ids:
            raise ValueError(f"unknown audit event {after}")
        selected = events[ids.index(after) + 1 :]
    if not agent:
        return list(selected)
    return [event for event in selected if _concerns(event, agent)]


def related_decisions(
    events: list[AuditEvent],
    rule_id: str,
    *,
    exclude_request: str | None = None,
) -> list[AuditEvent]:
    """Human decisions on the same rule, for an agent about to suggest or act."""

    found: list[AuditEvent] = []
    for event in events:
        if event.kind not in {"authorization_granted", "authorization_denied"}:
            continue
        if exclude_request and event.request_id == exclude_request:
            continue
        data = event.data or {}
        if data.get("rule_id") == rule_id:
            found.append(event)
    return found


def render_audit(events: list[AuditEvent]) -> str:
    if not events:
        return "Audit log\nNo events yet.\n"
    lines = [
        "Audit log",
        "People read this narrative. Agents read the same events as JSON.",
        "",
    ]
    for event in events:
        lines.append(f"{event.id}  {event.at}  {event.agent}  {event.kind}")
        lines.append(f"  {event.message}")
        if event.request_id:
            lines.append(f"  Request: {event.request_id}")
        if event.actor and event.actor != event.agent:
            lines.append(f"  Actor: {event.actor}")
        if event.sources:
            lines.append(f"  Sources: {', '.join(event.sources)}")
        lines.append("")
    return "\n".join(lines)


def render_events_json(events: list[AuditEvent]) -> str:
    return json.dumps([event.as_dict() for event in events], indent=2) + "\n"


def _concerns(event: AuditEvent, agent: str) -> bool:
    if event.agent == agent:
        return True
    if event.request_id.startswith(f"{agent}:"):
        return True
    data = event.data or {}
    if data.get("owner") == agent or data.get("target_agent") == agent:
        return True
    return False
