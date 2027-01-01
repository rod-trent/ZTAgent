"""Five agents. Each one suggests its own tasks and waits for a person.

A person authorizes one request, or passes --full to authorize that agent's
whole task. The audit log is the only source for the next suggestion.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from ztagent.auditlog import (
    AuditEvent,
    append_events,
    load_events,
    next_event_id,
    related_decisions,
)
from ztagent.connectors import ConnectorError, read_estate
from ztagent.demo import contoso
from ztagent.engine import assess
from ztagent.estate import graph_from_dict, graph_to_dict, latest_graph
from ztagent.rules import UNREAD_RULES, map_read_gaps
from ztagent.models import DecisionPacket, TrustGraph
from ztagent.writeback import WriteBackError, apply_authorized

CARTOGRAPHER = "cartographer"
ASSESSOR = "assessor"
REGISTRAR = "registrar"
ENFORCER = "enforcer"
EVIDENCE = "evidence"

AGENTS = (CARTOGRAPHER, ASSESSOR, REGISTRAR, ENFORCER, EVIDENCE)

AGENT_TASK = {
    CARTOGRAPHER: "Map principals, resources, and grants into the trust graph.",
    ASSESSOR: "Rank every path and hand each gap to the agent that owns it.",
    REGISTRAR: "Admit AI agents as principals with their own identity, scoped tools, and a sponsor.",
    ENFORCER: "Change standing access, consents, credentials, exceptions, and attestation.",
    EVIDENCE: "Record each human decision so the other agents can read it.",
}

MAP_ID = "cartographer:map"
RANK_ID = "assessor:rank"


def is_map_request(request_id: str) -> bool:
    return request_id == MAP_ID or request_id.startswith(MAP_ID + "~")

Clock = Callable[[], str]


class AuthorizationError(Exception):
    """A person asked for a decision the log cannot accept."""


@dataclass
class TaskRecord:
    id: str
    agent: str
    task: str
    summary: str
    action: str
    rollback: str
    depends_on: tuple[str, ...]
    ready_when: str
    recommendation: str
    score: int | None
    packet_id: str
    rule_id: str
    sources: tuple[str, ...]
    impact: str
    side_effects: dict
    assumption_note: str = ""
    occurrence: int = 1


@dataclass
class LogState:
    records: dict[str, TaskRecord] = field(default_factory=dict)
    granted: dict[str, AuditEvent] = field(default_factory=dict)
    denied: dict[str, AuditEvent] = field(default_factory=dict)
    accepted: set[str] = field(default_factory=set)
    retired: set[str] = field(default_factory=set)
    requested: set[str] = field(default_factory=set)
    ended: set[str] = field(default_factory=set)
    full_grants: dict[str, AuditEvent] = field(default_factory=dict)
    events: list[AuditEvent] = field(default_factory=list)


@dataclass(frozen=True)
class TaskView:
    id: str
    agent: str
    task: str
    summary: str
    action: str
    rollback: str
    recommendation: str
    score: int | None
    status: str
    sources: tuple[str, ...]
    related: tuple[str, ...]
    decided_by: str
    via: str
    packet_id: str
    rule_id: str
    side_effects: dict
    assumption_note: str


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def default_ledger(path: Path | None) -> Path:
    if path is not None:
        return path
    return Path(".ztagent") / "audit.jsonl"


def _edge_count(graph: TrustGraph) -> int:
    return sum(
        1
        for principal in graph.principals.values()
        if principal.owner_id or principal.sponsor_id
    )


def owner_for(packet: DecisionPacket) -> str:
    """Registrar owns AI principals. The enforcer owns access changes."""

    if packet.rule_id in {"agent_as_human", "fresh_broad_agent_tool"}:
        return REGISTRAR
    if packet.rule_id == "unowned_principal" and packet.evidence.get("principal_kind") == "ai_agent":
        return REGISTRAR
    return ENFORCER


def sync_ledger(
    path: Path,
    graph: TrustGraph | None = None,
    clock: Clock = utc_now,
) -> tuple[list[AuditEvent], LogState]:
    """Append every derived step that the current log and estate now justify."""

    events = load_events(path)
    mapped = graph is None
    created: list[AuditEvent] = []
    current = events
    for _ in range(12):
        estate = latest_graph(current) or (graph if graph is not None else contoso())
        state = replay(current)
        batch = _due(estate, state, clock, len(current), read_directory=mapped)
        if not batch:
            break
        current = current + batch
        created.extend(batch)
    else:
        raise RuntimeError("audit log did not settle")
    append_events(path, created)
    return current, replay(current)


def views(state: LogState) -> tuple[TaskView, ...]:
    items: list[TaskView] = []
    current = _current_packets(state)
    for record in state.records.values():
        status = _status(record, state)
        decision = state.granted.get(record.id) or state.denied.get(record.id)
        via = ""
        decided_by = ""
        if decision is not None:
            decided_by = decision.actor
            via = str((decision.data or {}).get("via", ""))
        related = tuple(
            event.id
            for event in related_decisions(state.events, record.rule_id, exclude_request=record.id)
        ) if record.rule_id else ()
        summary = record.summary
        action = record.action
        rollback = record.rollback
        recommendation = record.recommendation
        score = record.score
        side_effects = record.side_effects
        assumption_note = ""
        packet = current.get(record.packet_id) if status in {"pending", "deferred"} else None
        if packet is not None:
            summary = packet.summary
            action = packet.action
            rollback = packet.rollback
            recommendation = packet.disposition.value
            score = packet.score
            side_effects = _side_effect_source(packet)
            assumption_note = _assumption_note(record, packet)
        elif status == "authorized":
            snapshot = _approver_snapshot(state, record.id)
            if snapshot:
                summary = str(snapshot.get("summary", summary))
                action = str(snapshot.get("action", action))
                rollback = str(snapshot.get("rollback", rollback))
                recommendation = str(snapshot.get("recommendation", recommendation))
                if "score" in snapshot:
                    score = _optional_int(snapshot.get("score"))
                if isinstance(snapshot.get("side_effects"), dict):
                    side_effects = snapshot["side_effects"]
                assumption_note = str(snapshot.get("assumption_note", ""))
        items.append(
            TaskView(
                id=record.id,
                agent=record.agent,
                task=record.task,
                summary=summary,
                action=action,
                rollback=rollback,
                recommendation=recommendation,
                score=score,
                status=status,
                sources=record.sources,
                related=related,
                decided_by=decided_by,
                via=via,
                packet_id=record.packet_id,
                rule_id=record.rule_id,
                side_effects=side_effects,
                assumption_note=assumption_note,
            )
        )
    items.sort(key=lambda item: (_agent_order(item.agent), -(item.score or 0), item.id))
    return tuple(items)


def authorize_task(
    path: Path,
    target: str,
    *,
    full: bool,
    by: str,
    reason: str = "",
    graph: TrustGraph | None = None,
    clock: Clock = utc_now,
) -> LogState:
    actor = _require_actor(by)
    sync_ledger(path, graph, clock)
    state = replay(load_events(path))
    if full:
        _authorize_full(path, state, target, actor, reason, clock)
    else:
        _authorize_one(path, state, target, actor, reason, clock)
    _, settled = sync_ledger(path, graph, clock)
    return settled


def deny_task(
    path: Path,
    request_id: str,
    *,
    by: str,
    reason: str,
    graph: TrustGraph | None = None,
    clock: Clock = utc_now,
) -> LogState:
    actor = _require_actor(by)
    if not reason.strip():
        raise AuthorizationError("A denial needs a reason. That reason is part of the audit log.")
    sync_ledger(path, graph, clock)
    state = replay(load_events(path))
    record = state.records.get(request_id)
    if record is None or _status(record, state) not in {"pending", "deferred"}:
        message = _decision_error(state, request_id)
        _write_rejection(path, state, actor, request_id, message, clock)
        raise AuthorizationError(message)
    _append_new(
        path,
        state,
        clock,
        agent=record.agent,
        kind="authorization_denied",
        message=f"Denied this task. {reason.strip()}",
        actor=actor,
        request_id=record.id,
        sources=record.sources,
        data={
            "via": "human",
            "reason": reason.strip(),
            "rule_id": record.rule_id,
            "recommendation": record.recommendation,
        },
    )
    sync_ledger(path, graph, clock)
    return replay(load_events(path))


def packet_authorization(state: LogState) -> dict[str, TaskView]:
    """Map a ranked packet id to the request for its current occurrence."""

    found: dict[str, TaskView] = {}
    records = state.records
    for item in views(state):
        if not item.packet_id:
            continue
        current = found.get(item.packet_id)
        if current is None or _occurrence_precedes(current, item, records):
            found[item.packet_id] = item
    current_packets = _current_packets(state)
    for packet_id, item in list(found.items()):
        if item.rule_id in UNREAD_RULES and packet_id in current_packets and item.status == "authorized":
            found[packet_id] = replace_status(item, "pending")
    return found


def replace_status(item: TaskView, status: str) -> TaskView:
    return TaskView(
        id=item.id,
        agent=item.agent,
        task=item.task,
        summary=item.summary,
        action=item.action,
        rollback=item.rollback,
        recommendation=item.recommendation,
        score=item.score,
        status=status,
        sources=item.sources,
        related=item.related,
        decided_by=item.decided_by,
        via=item.via,
        packet_id=item.packet_id,
        rule_id=item.rule_id,
        side_effects=item.side_effects,
        assumption_note=item.assumption_note,
    )


def _occurrence_precedes(earlier: TaskView, later: TaskView, records: dict[str, TaskRecord]) -> bool:
    """True when later is the occurrence assess should show for this packet."""

    earlier_open = earlier.status in {"pending", "deferred", "blocked"}
    later_open = later.status in {"pending", "deferred", "blocked"}
    if later_open != earlier_open:
        return later_open
    earlier_n = records[earlier.id].occurrence if earlier.id in records else 1
    later_n = records[later.id].occurrence if later.id in records else 1
    return later_n >= earlier_n


def replay(events: list[AuditEvent]) -> LogState:
    state = LogState(events=list(events))
    for event in events:
        data = event.data or {}
        if event.kind == "task_suggested":
            state.records[event.request_id] = TaskRecord(
                id=event.request_id,
                agent=event.agent,
                task=str(data.get("task", "")),
                summary=str(data.get("summary", "")),
                action=str(data.get("action", "")),
                rollback=str(data.get("rollback", "")),
                depends_on=tuple(str(item) for item in data.get("depends_on", [])),
                ready_when=str(data.get("ready_when", "accepted")),
                recommendation=str(data.get("recommendation", "")),
                score=_optional_int(data.get("score")),
                packet_id=str(data.get("packet_id", "")),
                rule_id=str(data.get("rule_id", "")),
                sources=event.sources,
                impact=str(data.get("impact", "")),
                side_effects=data.get("side_effects") if isinstance(data.get("side_effects"), dict) else {},
                occurrence=int(data.get("occurrence", 1) or 1),
            )
        elif event.kind == "authorization_requested":
            state.requested.add(event.request_id)
        elif event.kind == "authorization_granted":
            state.granted[event.request_id] = event
        elif event.kind == "authorization_denied":
            state.denied[event.request_id] = event
        elif event.kind == "full_task_authorized":
            target = str(data.get("target_agent", event.agent))
            state.full_grants[target] = event
        elif event.kind == "task_accepted":
            state.accepted.add(event.request_id)
        elif event.kind == "task_retired":
            state.retired.add(event.request_id)
        elif event.kind == "path_ended":
            state.ended.add(event.request_id)
    return state


def _authorize_one(
    path: Path,
    state: LogState,
    target: str,
    actor: str,
    reason: str,
    clock: Clock,
) -> None:
    if target in AGENTS:
        message = (
            f"{target} is an agent, not a single task. "
            f"Authorize one request id, or authorize the full task with --full."
        )
        _write_rejection(path, state, actor, target, message, clock)
        raise AuthorizationError(message)
    record = state.records.get(target)
    if record is None or _status(record, state) not in {"pending", "deferred"}:
        message = _decision_error(state, target)
        _write_rejection(path, state, actor, target, message, clock)
        raise AuthorizationError(message)
    current = _pending_packet(state, record)
    if record.rule_id and record.rule_id != "token_theft" and current is None and RANK_ID in state.accepted:
        message = (
            f"{record.id} is no longer on the mapped estate. "
            "The original ranking stays in the log."
        )
        _write_rejection(path, state, actor, target, message, clock)
        raise AuthorizationError(message)
    data = _decision_data(record, current, via="human")
    if reason.strip():
        data["reason"] = reason.strip()
    message = "Authorized this task."
    if current is not None and _assumption_note(record, current):
        message = f"Authorized this task. {_assumption_note(record, current)}"
    if reason.strip():
        message = f"{message} {reason.strip()}"
    _append_new(
        path,
        state,
        clock,
        agent=record.agent,
        kind="authorization_granted",
        message=message,
        actor=actor,
        request_id=record.id,
        sources=record.sources,
        data=data,
    )


def _authorize_full(
    path: Path,
    state: LogState,
    target: str,
    actor: str,
    reason: str,
    clock: Clock,
) -> None:
    if target not in AGENTS:
        message = (
            f"The full-task option applies to an agent: {', '.join(AGENTS)}. "
            f"Authorize one request without --full."
        )
        _write_rejection(path, state, actor, target, message, clock)
        raise AuthorizationError(message)
    if target in state.full_grants:
        previous = state.full_grants[target].id
        message = f"{target} already has a full-task authorization ({previous})."
        _write_rejection(path, state, actor, target, message, clock)
        raise AuthorizationError(message)
    data: dict[str, Any] = {"target_agent": target, "via": "full_task"}
    if reason.strip():
        data["reason"] = reason.strip()
    message = f"Authorized the full {target} task. Later {target} requests are covered by this decision."
    if reason.strip():
        message = f"{message} {reason.strip()}"
    _append_new(
        path,
        state,
        clock,
        agent=target,
        kind="full_task_authorized",
        message=message,
        actor=actor,
        request_id="",
        data=data,
    )


def _due(
    graph: TrustGraph,
    state: LogState,
    clock: Clock,
    existing: int,
    *,
    read_directory: bool = False,
) -> list[AuditEvent]:
    events: list[AuditEvent] = []
    cursor = existing
    retired = _retire_stale(graph, state, clock, cursor)
    events.extend(retired)
    cursor += len(retired)
    specs = _missing_suggestions(graph, replay(state.events + events))
    for spec in specs:
        events.append(_event(cursor, clock, **spec))
        cursor += 1
    imagined = replay(state.events + events)
    for record in _ordered_records(imagined):
        status = _status(record, imagined)
        if status == "pending" and record.id not in imagined.requested:
            events.append(
                _event(
                    cursor,
                    clock,
                    agent=record.agent,
                    kind="authorization_requested",
                    message="Waiting on a person. Authorize this request, or authorize the agent's full task.",
                    actor=record.agent,
                    request_id=record.id,
                    sources=record.sources,
                )
            )
            cursor += 1
            continue
        if (
            status == "authorized"
            and record.id not in imagined.granted
            and record.agent in imagined.full_grants
            and not record.rule_id
        ):
            grant = imagined.full_grants[record.agent]
            events.append(
                _event(
                    cursor,
                    clock,
                    agent=record.agent,
                    kind="authorization_granted",
                    message=f"Covered by the full-task authorization {grant.id} from {grant.actor}.",
                    actor=grant.actor,
                    request_id=record.id,
                    sources=record.sources + (grant.id,),
                    data={
                        "via": "full_task",
                        "full_grant_event": grant.id,
                        "rule_id": record.rule_id,
                        "recommendation": record.recommendation,
                    },
                )
            )
            cursor += 1
    accepted_state = replay(state.events + events)
    estate = graph
    for record in _ordered_records(accepted_state):
        if record.id in accepted_state.granted and record.id not in accepted_state.accepted:
            if record.id in accepted_state.denied:
                continue
            event = _acceptance(
                cursor,
                clock,
                estate,
                accepted_state,
                record,
                read_directory=read_directory,
            )
            events.append(event)
            cursor += 1
            raw = (event.data or {}).get("graph")
            if isinstance(raw, dict):
                estate = graph_from_dict(raw)
    accepted_state = replay(state.events + events)
    for record in _ordered_records(accepted_state):
        if not record.rule_id or record.agent not in accepted_state.full_grants:
            continue
        if record.occurrence > 1:
            continue
        if record.id in accepted_state.granted or record.id in accepted_state.accepted:
            continue
        if record.id in accepted_state.denied or record.id in accepted_state.retired:
            continue
        if not _deps_ready(record, accepted_state):
            continue
        current = None if record.rule_id == "token_theft" else _packet_on_estate(estate, record.packet_id)
        if record.rule_id != "token_theft" and current is None:
            continue
        if current is not None and _needs_person(current):
            continue
        grant = accepted_state.full_grants[record.agent]
        data = _decision_data(record, current, via="full_task")
        data["full_grant_event"] = grant.id
        events.append(
            _event(
                cursor,
                clock,
                agent=record.agent,
                kind="authorization_granted",
                message=f"Covered by the full-task authorization {grant.id} from {grant.actor}.",
                actor=grant.actor,
                request_id=record.id,
                sources=record.sources + (grant.id,),
                data=data,
            )
        )
        cursor += 1
        accepted_state = replay(state.events + events)
        event = _acceptance(
            cursor,
            clock,
            estate,
            accepted_state,
            record,
            read_directory=read_directory,
        )
        events.append(event)
        cursor += 1
        raw = (event.data or {}).get("graph")
        if isinstance(raw, dict):
            estate = graph_from_dict(raw)
    retired = _retire_stale(estate, replay(state.events + events), clock, cursor)
    events.extend(retired)
    ended = _path_ended(estate, replay(state.events + events), clock, cursor + len(retired))
    events.extend(ended)
    return events


def _missing_suggestions(graph: TrustGraph, state: LogState) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    if MAP_ID not in state.records:
        specs.append(_map_suggestion(graph))
    if MAP_ID in state.accepted and RANK_ID not in state.records:
        specs.append(_rank_suggestion(state))
    remap = _remap_suggestion(state)
    if remap is not None:
        specs.append(remap)
    specs.extend(_alert_suggestions(state))
    rank_accept = _accept_event(state, RANK_ID)
    if rank_accept is not None and RANK_ID in state.accepted:
        source_id = _latest_graph_event(state) or rank_accept.id
        for packet in assess(graph).packets:
            if _open_occurrence(state, packet.id):
                continue
            if packet.rule_id in UNREAD_RULES and _unread_still_acknowledged(state, packet.id):
                continue
            owner = owner_for(packet)
            request_id, occurrence = _next_gap_request(owner, packet.id, state)
            specs.append(
                _gap_suggestion(
                    _packet_source(packet),
                    source_id,
                    state,
                    request_id,
                    occurrence,
                )
            )
    for record in _ordered_records(state):
        if record.agent == EVIDENCE:
            continue
        if not _is_decided(record.id, state):
            continue
        evidence_request = f"evidence:{record.id}"
        if evidence_request in state.records:
            continue
        specs.append(_evidence_suggestion(record, state))
    return specs


def _remap_suggestion(state: LogState) -> dict[str, Any] | None:
    """Ask to read the directory again after the ranking, until a person denies that read."""

    if RANK_ID not in state.accepted:
        return None
    latest = _latest_map_record(state)
    if latest is None or latest.id not in state.accepted:
        return None
    if any(is_map_request(record.id) and record.id in state.denied for record in state.records.values()):
        return None
    request_id, occurrence = _next_map_request(state)
    if request_id in state.records:
        return None
    source = _accept_event(state, latest.id)
    source_id = "" if source is None else source.id
    return dict(
        agent=CARTOGRAPHER,
        kind="task_suggested",
        message="Suggest reading the directory again. The earlier map stays in the audit log.",
        actor=CARTOGRAPHER,
        request_id=request_id,
        sources=(source_id,) if source_id else (),
        data={
            "task": AGENT_TASK[CARTOGRAPHER],
            "summary": "Read the directory again and write the current map into the audit log.",
            "action": "Read the estate as it is now. A path that returned becomes a new decision.",
            "rollback": "The earlier map stays in the log. Later tasks use the latest authorized map.",
            "depends_on": [RANK_ID],
            "ready_when": "accepted",
            "recommendation": "required",
            "impact": "the current directory",
            "occurrence": occurrence,
        },
    )


def _latest_map_record(state: LogState) -> TaskRecord | None:
    found: TaskRecord | None = None
    for record in state.records.values():
        if not is_map_request(record.id):
            continue
        if found is None or record.occurrence >= found.occurrence:
            found = record
    return found


def _next_map_request(state: LogState) -> tuple[str, int]:
    if MAP_ID not in state.records:
        return MAP_ID, 1
    occurrence = 2
    while f"{MAP_ID}~{occurrence}" in state.records:
        occurrence += 1
    return f"{MAP_ID}~{occurrence}", occurrence


def _map_suggestion(graph: TrustGraph) -> dict[str, Any]:
    return dict(
        agent=CARTOGRAPHER,
        kind="task_suggested",
        message=f"Suggest mapping the {graph.name} estate. No earlier map is in the audit log.",
        actor=CARTOGRAPHER,
        request_id=MAP_ID,
        data={
            "task": AGENT_TASK[CARTOGRAPHER],
            "summary": f"Publish principals, resources, and grants for {graph.name}.",
            "action": f"Read the {graph.name} estate and write the map into the audit log.",
            "rollback": "The published map stays in the log. Later tasks do not run from a map that was not authorized.",
            "depends_on": [],
            "ready_when": "accepted",
            "recommendation": "required",
            "impact": graph.name,
        },
    )


def _rank_suggestion(state: LogState) -> dict[str, Any]:
    source = _accept_event(state, MAP_ID)
    source_id = "" if source is None else source.id
    return dict(
        agent=ASSESSOR,
        kind="task_suggested",
        message="Suggest ranking the mapped paths. The map acceptance is the source.",
        actor=ASSESSOR,
        request_id=RANK_ID,
        sources=(source_id,) if source_id else (),
        data={
            "task": AGENT_TASK[ASSESSOR],
            "summary": "Score every path and record which agent owns each gap.",
            "action": "Write the ranked gaps into the audit log for the registrar and the enforcer.",
            "rollback": "Leave the ranking in the log. Do not open gap tasks from a ranking that was not authorized.",
            "depends_on": [MAP_ID],
            "ready_when": "accepted",
            "recommendation": "required",
            "impact": "every path in the mapped estate",
        },
    )


def _gap_suggestion(
    packet: dict[str, Any],
    rank_event_id: str,
    state: LogState,
    request_id: str,
    occurrence: int,
) -> dict[str, Any]:
    rule_id = str(packet["rule_id"])
    prior = related_decisions(state.events, rule_id)
    earlier = _earlier_occurrence(state, str(packet["id"]))
    earlier_event = _occurrence_decision(state, earlier) if earlier is not None else None
    source_ids = [rank_event_id, *(event.id for event in prior)]
    if earlier_event is not None and earlier_event.id not in source_ids:
        source_ids.append(earlier_event.id)
    prior_note = ""
    if prior:
        cited = ", ".join(f"{event.id} {event.kind}" for event in prior)
        prior_note = f" Earlier decisions on {rule_id}: {cited}."
    if earlier is not None:
        prior_note += (
            f" This finding returned after {earlier.id} was decided. "
            "The earlier decision stays in the log."
        )
    owner = str(packet["owner"])
    return dict(
        agent=owner,
        kind="task_suggested",
        message=f"Suggest {packet['title']}.{prior_note}",
        actor=owner,
        request_id=request_id,
        sources=tuple(source_ids),
        data={
            "task": AGENT_TASK[owner],
            "summary": packet["summary"],
            "action": packet["action"],
            "rollback": packet["rollback"],
            "impact": packet["impact"],
            "depends_on": [RANK_ID],
            "ready_when": "accepted",
            "recommendation": packet["recommendation"],
            "score": packet["score"],
            "packet_id": packet["id"],
            "rule_id": rule_id,
            "side_effects": packet.get("side_effects") or {},
            "occurrence": occurrence,
        },
    )


def _unread_still_acknowledged(state: LogState, packet_id: str) -> bool:
    """True when a person already saw this unread map gap and it has not left."""

    latest = _earlier_occurrence(state, packet_id)
    return (
        latest is not None
        and latest.id in state.accepted
        and latest.id not in state.ended
        and latest.rule_id in UNREAD_RULES
    )


def _open_occurrence(state: LogState, packet_id: str) -> bool:
    """True when this packet has a request that is still waiting, or was denied and the path has not ended since."""

    for record in state.records.values():
        if record.packet_id != packet_id:
            continue
        if record.id in state.accepted or record.id in state.retired or record.id in state.ended:
            continue
        return True
    return False


def _next_gap_request(owner: str, packet_id: str, state: LogState) -> tuple[str, int]:
    base = f"{owner}:{packet_id}"
    if base not in state.records:
        return base, 1
    occurrence = 2
    while f"{base}~{occurrence}" in state.records:
        occurrence += 1
    return f"{base}~{occurrence}", occurrence


def _earlier_occurrence(state: LogState, packet_id: str) -> TaskRecord | None:
    found: TaskRecord | None = None
    for record in state.records.values():
        if record.packet_id != packet_id:
            continue
        if found is None or record.occurrence >= found.occurrence:
            found = record
    return found


def _occurrence_decision(state: LogState, record: TaskRecord) -> AuditEvent | None:
    decided = state.granted.get(record.id) or state.denied.get(record.id)
    if decided is not None:
        return decided
    for event in reversed(state.events):
        if event.request_id == record.id and event.kind in {"task_accepted", "task_retired"}:
            return event
    return None


def _evidence_suggestion(record: TaskRecord, state: LogState) -> dict[str, Any]:
    decision = state.denied.get(record.id) or state.granted.get(record.id)
    decision_id = "" if decision is None else decision.id
    outcome = "denied" if record.id in state.denied else "authorized"
    actor = "" if decision is None else decision.actor
    return dict(
        agent=EVIDENCE,
        kind="task_suggested",
        message=(
            f"Suggest recording that {record.id} was {outcome}"
            + (f" by {actor}" if actor else "")
            + "."
        ),
        actor=EVIDENCE,
        request_id=f"evidence:{record.id}",
        sources=(decision_id,) if decision_id else (),
        data={
            "task": AGENT_TASK[EVIDENCE],
            "summary": f"Record the {outcome} decision on {record.id} for later agents to read.",
            "action": (
                f"Write an audit record that {actor or 'a person'} {outcome} {record.id}. "
                f"Include the rollback: {record.rollback}"
            ),
            "rollback": f"The record stays in the log. Mark evidence:{record.id} as the retained copy.",
            "depends_on": [record.id],
            "ready_when": "decided",
            "recommendation": "required",
            "impact": record.id,
            "subject_request": record.id,
            "outcome": outcome,
        },
    )


def _acceptance(
    cursor: int,
    clock: Clock,
    graph: TrustGraph,
    state: LogState,
    record: TaskRecord,
    *,
    read_directory: bool = False,
) -> AuditEvent:
    data: dict[str, Any] = {"applied": False}
    if is_map_request(record.id):
        source = "provided"
        alerts: list[dict[str, Any]] = []
        if read_directory:
            mapped = read_estate()
            graph = mapped.graph
            source = mapped.source
            if record.id != MAP_ID and source == "contoso-fixture":
                graph = _replay_fixture_fixes(graph, state)
            alerts = [
                {
                    "id": alert.id,
                    "kind": alert.kind,
                    "principal_id": alert.principal_id,
                    "confirmed": alert.confirmed,
                    "summary": alert.summary,
                }
                for alert in mapped.alerts
            ]
        message = (
            f"Mapped {graph.name}: {len(graph.principals)} principals, "
            f"{len(graph.resources)} resources, {len(graph.grants)} paths, "
            f"{_edge_count(graph)} ownership and sponsor edges. Source: {source}."
        )
        gaps = map_read_gaps(graph)
        if gaps:
            message = f"{message} {' '.join(gaps)}"
        data.update(
            {
                "estate": graph.name,
                "principals": len(graph.principals),
                "resources": len(graph.resources),
                "paths": len(graph.grants),
                "accountability_edges": _edge_count(graph),
                "source": source,
                "alerts": alerts,
                "graph": graph_to_dict(graph),
            }
        )
    elif record.id == RANK_ID:
        packets = [_packet_source(packet) for packet in assess(graph).packets]
        top = packets[0]["title"] if packets else "no gaps"
        message = f"Ranked {len(packets)} gaps. The first is {top}."
        data["packets"] = packets
        data["graph"] = graph_to_dict(graph)
    elif record.rule_id:
        source = _map_source(state)
        current = None if record.rule_id == "token_theft" else _packet_on_estate(graph, record.packet_id)
        if record.rule_id in UNREAD_RULES and current is not None:
            message = (
                f"Accepted {record.id}. The map still has not read the Azure resource, "
                "the RBAC assignment, or who can get into the group. The finding stays on the ranking."
            )
            data.update(
                {
                    "applied": False,
                    "action": current.action,
                    "rollback": current.rollback,
                    "summary": current.summary,
                    "rule_id": record.rule_id,
                    "recommendation": current.disposition.value,
                    "score": current.score,
                    "side_effects": _side_effect_source(current),
                    "graph": graph_to_dict(graph),
                    "identity": record.agent,
                    "assumptions_hold": False,
                }
            )
        elif record.rule_id != "token_theft" and current is None:
            message = (
                f"Accepted {record.id}. The finding is no longer on the mapped estate. "
                "The change was not applied. The original ranking stays in the log."
            )
            data.update(
                {
                    "applied": False,
                    "action": record.action,
                    "rollback": record.rollback,
                    "rule_id": record.rule_id,
                    "recommendation": record.recommendation,
                    "graph": graph_to_dict(graph),
                    "identity": record.agent,
                    "assumptions_hold": False,
                }
            )
        else:
            packet = _stored_packet(state, record.packet_id) if current is None else _packet_source(current)
            principal_id = str((packet or {}).get("principal_id") or record.packet_id or "")
            try:
                updated, detail = apply_authorized(
                    graph,
                    agent=record.agent,
                    rule_id=record.rule_id,
                    packet=packet,
                    principal_id=principal_id,
                    authorized=record.id in state.granted,
                    source=source,
                )
            except KeyError:
                message = (
                    f"Accepted {record.id}. The finding is no longer on the mapped estate. "
                    "The change was not applied. The original ranking stays in the log."
                )
                data.update(
                    {
                        "applied": False,
                        "action": record.action,
                        "rollback": record.rollback,
                        "rule_id": record.rule_id,
                        "recommendation": record.recommendation,
                        "graph": graph_to_dict(graph),
                        "identity": record.agent,
                        "assumptions_hold": False,
                    }
                )
            except (WriteBackError, ConnectorError) as exc:
                raise AuthorizationError(str(exc)) from exc
            else:
                note = "" if current is None else _assumption_note(record, current)
                message = f"Accepted {record.id}. {detail}"
                if note:
                    message = f"{message} {note}"
                data.update(
                    {
                        "applied": True,
                        "action": record.action if current is None else current.action,
                        "rollback": record.rollback if current is None else current.rollback,
                        "summary": record.summary if current is None else current.summary,
                        "rule_id": record.rule_id,
                        "recommendation": record.recommendation if current is None else current.disposition.value,
                        "score": record.score if current is None else current.score,
                        "side_effects": record.side_effects if current is None else _side_effect_source(current),
                        "assumption_note": note,
                        "graph": graph_to_dict(updated),
                        "identity": record.agent,
                        "assumptions_hold": note == "",
                        "packet_id": record.packet_id,
                        "grant_id": None if packet is None else packet.get("grant_id"),
                        "principal_id": principal_id,
                        "resource_id": None if packet is None else packet.get("resource_id"),
                        "evidence": {} if packet is None else packet.get("evidence") or {},
                    }
                )
    else:
        message = f"Accepted {record.id}. The tenant was not changed."
        data.update(
            {
                "action": record.action,
                "rollback": record.rollback,
                "rule_id": record.rule_id,
                "recommendation": record.recommendation,
            }
        )
    return _event(
        cursor,
        clock,
        agent=record.agent,
        kind="task_accepted",
        message=message,
        actor=record.agent,
        request_id=record.id,
        sources=record.sources,
        data=data,
    )


def _alert_suggestions(state: LogState) -> list[dict[str, Any]]:
    mapped = _accept_event(state, MAP_ID)
    if mapped is None or MAP_ID not in state.accepted:
        return []
    specs: list[dict[str, Any]] = []
    recorded = {
        event.request_id
        for event in state.events
        if event.kind == "alert_recorded"
    }
    for alert in (mapped.data or {}).get("alerts", []):
        if not isinstance(alert, dict) or not alert.get("confirmed"):
            continue
        alert_request = f"alert:{alert['id']}"
        if alert_request not in recorded:
            specs.append(
                {
                    "agent": "enforcer",
                    "kind": "alert_recorded",
                    "message": str(alert.get("summary", "Confirmed alert.")),
                    "actor": "connector",
                    "request_id": alert_request,
                    "sources": (mapped.id,),
                    "data": alert,
                }
            )
            continue
        task_id = f"enforcer:token_theft:{alert['principal_id']}"
        if task_id in state.records or alert.get("kind") != "token_theft":
            continue
        alert_event = next(
            event
            for event in state.events
            if event.kind == "alert_recorded" and event.request_id == alert_request
        )
        specs.append(
            {
                "agent": "enforcer",
                "kind": "task_suggested",
                "message": f"Suggest containing {alert['principal_id']} after a confirmed token theft.",
                "actor": "enforcer",
                "request_id": task_id,
                "sources": (alert_event.id,),
                "data": {
                    "task": AGENT_TASK["enforcer"],
                    "summary": str(alert.get("summary", "")),
                    "action": (
                        f"Disable the credential on {alert['principal_id']} and remove its grants "
                        f"until the token theft is reviewed."
                    ),
                    "rollback": f"Restore the prior credential and grants for {alert['principal_id']}.",
                    "impact": str(alert.get("summary", "")),
                    "depends_on": [MAP_ID],
                    "ready_when": "accepted",
                    "recommendation": "approve",
                    "score": None,
                    "packet_id": str(alert["principal_id"]),
                    "rule_id": "token_theft",
                },
            }
        )
    return specs


def _retire_stale(
    graph: TrustGraph,
    state: LogState,
    clock: Clock,
    cursor: int,
) -> list[AuditEvent]:
    if RANK_ID not in state.accepted:
        return []
    current = {packet.id for packet in assess(graph).packets}
    events: list[AuditEvent] = []
    for record in _ordered_records(state):
        if record.id in state.retired or record.id in state.accepted or record.id in state.denied:
            continue
        if record.id in state.granted:
            continue
        if not record.rule_id or record.rule_id == "token_theft" or not record.packet_id:
            continue
        if record.packet_id in current:
            continue
        source = _latest_graph_event(state)
        events.append(
            _event(
                cursor + len(events),
                clock,
                agent=record.agent,
                kind="task_retired",
                message=(
                    f"Retired {record.id}. The finding is no longer on the mapped estate. "
                    "The original ranking stays in the log."
                ),
                actor=record.agent,
                request_id=record.id,
                sources=() if source is None else (source,),
                data={"packet_id": record.packet_id, "rule_id": record.rule_id},
            )
        )
    return events


def _current_packets(state: LogState) -> dict[str, DecisionPacket]:
    if RANK_ID not in state.accepted:
        return {}
    graph = latest_graph(state.events)
    if graph is None:
        return {}
    return {packet.id: packet for packet in assess(graph).packets}


def _pending_packet(state: LogState, record: TaskRecord) -> DecisionPacket | None:
    if not record.packet_id or record.rule_id == "token_theft":
        return None
    return _current_packets(state).get(record.packet_id)


def _packet_on_estate(graph: TrustGraph, packet_id: str) -> DecisionPacket | None:
    if not packet_id:
        return None
    for packet in assess(graph).packets:
        if packet.id == packet_id:
            return packet
    return None


def _opens_finding(packet: DecisionPacket) -> bool:
    return packet.side_effects is not None and bool(packet.side_effects.opens)


def _reaches_wider(packet: DecisionPacket) -> bool:
    return packet.side_effects is not None and bool(packet.side_effects.wider_scope)


def _needs_person(packet: DecisionPacket) -> bool:
    return _opens_finding(packet) or _reaches_wider(packet)


def _decision_data(record: TaskRecord, packet: DecisionPacket | None, *, via: str) -> dict[str, Any]:
    data: dict[str, Any] = {
        "via": via,
        "rule_id": record.rule_id,
        "recommendation": record.recommendation if packet is None else packet.disposition.value,
    }
    if packet is None:
        return data
    note = _assumption_note(record, packet)
    data.update(
        {
            "score": packet.score,
            "summary": packet.summary,
            "action": packet.action,
            "rollback": packet.rollback,
            "side_effects": _side_effect_source(packet),
            "assumption_note": note,
            "assumptions_hold": note == "",
        }
    )
    if note:
        data["ranked_score"] = record.score
        data["ranked_recommendation"] = record.recommendation
    return data


def _approver_snapshot(state: LogState, request_id: str) -> dict[str, Any]:
    grant = state.granted.get(request_id)
    if grant is not None and grant.data and "score" in grant.data:
        return grant.data
    accepted = _accept_event(state, request_id)
    if accepted is not None and accepted.data and "score" in accepted.data:
        return accepted.data
    return {}


def _assumption_note(record: TaskRecord, packet: DecisionPacket) -> str:
    current_summary = "" if packet.side_effects is None else packet.side_effects.summary
    ranked_summary = str(record.side_effects.get("summary", ""))
    if (
        record.score == packet.score
        and record.recommendation == packet.disposition.value
        and ranked_summary == current_summary
    ):
        return ""
    ranked_score = "none" if record.score is None else str(record.score)
    return (
        f"The ranking recorded {record.recommendation} at {ranked_score}. "
        f"The mapped estate now supports {packet.disposition.value} at {packet.score}."
    )


def _latest_graph_event(state: LogState) -> str | None:
    for event in reversed(state.events):
        data = event.data or {}
        if isinstance(data.get("graph"), dict):
            return event.id
    return None


def _stored_packet(state: LogState, packet_id: str) -> dict[str, Any] | None:
    for event in reversed(state.events):
        if event.kind != "task_accepted" or event.request_id != RANK_ID:
            continue
        for packet in (event.data or {}).get("packets", []):
            if isinstance(packet, dict) and packet.get("id") == packet_id:
                return packet
    return None


def _map_source(state: LogState) -> str:
    latest = _latest_map_record(state)
    mapped = None if latest is None else _accept_event(state, latest.id)
    if mapped is None or not mapped.data:
        mapped = _accept_event(state, MAP_ID)
    if mapped is None or not mapped.data:
        return "provided"
    return str(mapped.data.get("source", "provided"))


def _replay_fixture_fixes(graph: TrustGraph, state: LogState) -> TrustGraph:
    """Reapply authorized Contoso fixes after a fixture remap.

    A live tenant is the source of truth. The fixture is not, so a remap of the
    fixture keeps the changes a person already authorized in this log.
    """

    from ztagent.sideeffects import apply_fix
    from ztagent.writeback import _disable_stolen_credential, _packet

    updated = graph
    for event in state.events:
        if event.kind != "task_accepted":
            continue
        data = event.data or {}
        if not data.get("applied"):
            continue
        record = state.records.get(event.request_id)
        if record is None or not record.rule_id:
            continue
        if record.rule_id == "token_theft":
            principal_id = record.packet_id or str(data.get("principal_id") or "")
            if principal_id in updated.principals:
                updated = _disable_stolen_credential(updated, principal_id)
            continue
        raw = {
            "id": record.packet_id,
            "rule_id": record.rule_id,
            "recommendation": data.get("recommendation") or record.recommendation or "approve",
            "score": data.get("score") or record.score or 0,
            "summary": data.get("summary") or record.summary,
            "action": data.get("action") or record.action,
            "rollback": data.get("rollback") or record.rollback,
            "grant_id": data.get("grant_id"),
            "principal_id": data.get("principal_id") or "",
            "resource_id": data.get("resource_id"),
            "evidence": data.get("evidence") or {},
        }
        stored = _stored_packet(state, record.packet_id)
        if stored is not None:
            raw["grant_id"] = raw["grant_id"] or stored.get("grant_id")
            raw["principal_id"] = raw["principal_id"] or stored.get("principal_id") or ""
            raw["resource_id"] = raw["resource_id"] or stored.get("resource_id")
            raw["evidence"] = raw["evidence"] or stored.get("evidence") or {}
        try:
            updated = apply_fix(updated, _packet(raw))
        except (KeyError, ValueError):
            continue
    return updated


def _path_ended(
    graph: TrustGraph,
    state: LogState,
    clock: Clock,
    cursor: int,
) -> list[AuditEvent]:
    """Record the later event that ended a path a person had already decided."""

    if RANK_ID not in state.accepted:
        return []
    current = {packet.id for packet in assess(graph).packets}
    source = _latest_graph_event(state)
    events: list[AuditEvent] = []
    for record in _ordered_records(state):
        if not record.packet_id or record.packet_id in current:
            continue
        denied = state.denied.get(record.id)
        if denied is not None and record.rule_id == "token_theft":
            # An alert is not a ranked path, so its absence from the ranking does not mean it ended.
            continue
        if denied is None and record.id not in state.accepted and record.id not in state.granted:
            continue
        if record.id in state.ended:
            continue
        decision = denied or state.granted.get(record.id)
        accepted = _accept_event(state, record.id)
        ended_by = source or ("" if accepted is None else accepted.id)
        ended_at = clock()
        events.append(
            _event(
                cursor + len(events),
                lambda ended_at=ended_at: ended_at,
                agent=EVIDENCE,
                kind="path_ended",
                message=(
                    f"The path for {record.id} ended. "
                    f"The decision stays in the log. The path ended at {ended_at}."
                ),
                actor=EVIDENCE,
                request_id=record.id,
                sources=tuple(item for item in ((decision.id if decision else ""), ended_by) if item),
                data={
                    "packet_id": record.packet_id,
                    "rule_id": record.rule_id,
                    "decision_id": "" if decision is None else decision.id,
                    "ended_by": ended_by,
                    "ended_at": ended_at,
                },
            )
        )
    return events


def ended_paths(state: LogState) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for event in state.events:
        if event.kind != "path_ended" or not event.data:
            continue
        found.append(
            {
                "request_id": event.request_id,
                "packet_id": str(event.data.get("packet_id", "")),
                "decision_id": str(event.data.get("decision_id", "")),
                "ended_by": str(event.data.get("ended_by", "")),
                "ended_at": str(event.data.get("ended_at", event.at)),
            }
        )
    return found


def _packet_source(packet: DecisionPacket) -> dict[str, Any]:
    owner = owner_for(packet)
    return {
        "id": packet.id,
        "rule_id": packet.rule_id,
        "owner": owner,
        "title": packet.title,
        "summary": packet.summary,
        "action": packet.action,
        "rollback": packet.rollback,
        "impact": packet.impact,
        "recommendation": packet.disposition.value,
        "score": packet.score,
        "ai_reachable": packet.ai_reachable,
        "side_effects": _side_effect_source(packet),
        "grant_id": packet.grant_id,
        "principal_id": packet.principal_id,
        "resource_id": packet.resource_id,
        "evidence": packet.evidence,
    }


def _side_effect_source(packet: DecisionPacket) -> dict[str, Any]:
    effects = packet.side_effects
    if effects is None:
        return {}
    return {
        "closes": list(effects.closes),
        "opens": list(effects.opens),
        "score_deltas": [
            {
                "packet_id": item.packet_id,
                "before": item.before,
                "after": item.after,
                "delta": item.delta,
            }
            for item in effects.score_deltas
        ],
        "summary": effects.summary,
        "wider_scope": effects.wider_scope,
    }


def _status(record: TaskRecord, state: LogState) -> str:
    if record.id in state.denied:
        return "denied"
    if record.id in state.granted or record.id in state.accepted:
        return "authorized"
    if record.id in state.retired:
        return "retired"
    if not _deps_ready(record, state):
        return "blocked"
    if record.agent in state.full_grants and record.occurrence == 1:
        if record.rule_id and record.rule_id != "token_theft" and _pending_packet(state, record) is None:
            return "pending"
        if _held_by_full_task(record, state):
            packet = _pending_packet(state, record)
            if packet is not None and _reaches_wider(packet):
                return "pending"
            if _safe_sibling_open(record, state):
                return "deferred"
            return "pending"
        return "authorized"
    return "pending"


def _held_by_full_task(record: TaskRecord, state: LogState) -> bool:
    if not record.rule_id or record.rule_id == "token_theft":
        return False
    packet = _pending_packet(state, record)
    return packet is not None and _needs_person(packet)


def _safe_sibling_open(record: TaskRecord, state: LogState) -> bool:
    for other in state.records.values():
        if other.id == record.id or other.agent != record.agent or not other.rule_id:
            continue
        if other.id in state.granted or other.id in state.accepted or other.id in state.denied:
            continue
        if other.id in state.retired:
            continue
        if not _deps_ready(other, state):
            continue
        if other.rule_id == "token_theft":
            return True
        packet = _pending_packet(state, other)
        if packet is not None and not _needs_person(packet):
            return True
    return False


def _deps_ready(record: TaskRecord, state: LogState) -> bool:
    for dependency in record.depends_on:
        if record.ready_when == "decided":
            if not _is_decided(dependency, state):
                return False
        elif dependency not in state.accepted:
            return False
    return True


def _is_decided(request_id: str, state: LogState) -> bool:
    if request_id in state.denied:
        return True
    return request_id in state.accepted


def _accept_event(state: LogState, request_id: str) -> AuditEvent | None:
    for event in reversed(state.events):
        if event.kind == "task_accepted" and event.request_id == request_id:
            return event
    return None


def _ordered_records(state: LogState) -> list[TaskRecord]:
    return sorted(state.records.values(), key=lambda record: (_agent_order(record.agent), -(record.score or 0), record.id))


def _agent_order(agent: str) -> int:
    try:
        return AGENTS.index(agent)
    except ValueError:
        return len(AGENTS)


def _decision_error(state: LogState, request_id: str) -> str:
    record = state.records.get(request_id)
    if record is None:
        if request_id == RANK_ID:
            return "assessor:rank is not in the log yet. The assessor suggests it after the map is authorized."
        if request_id.startswith("registrar:") or request_id.startswith("enforcer:"):
            return (
                f"{request_id} is not in the log yet. "
                "That agent suggests it after the assessor is authorized to rank."
            )
        if request_id.startswith("evidence:"):
            return f"{request_id} is not in the log yet. Evidence suggests a record after the subject is decided."
        return f"{request_id} is not in the audit log."
    status = _status(record, state)
    if status == "authorized":
        return f"{request_id} is already authorized."
    if status == "denied":
        return f"{request_id} is already denied."
    if status == "retired":
        return (
            f"{request_id} is no longer on the mapped estate. "
            "The original ranking stays in the log."
        )
    if status == "blocked":
        waiting = ", ".join(record.depends_on)
        return f"{request_id} is blocked until {waiting} is recorded in the audit log."
    if status == "deferred":
        return (
            f"{request_id} is held by the full-task authorization. "
            "It opens a new finding, and other fixes for this agent are still open."
        )
    return f"{request_id} is not waiting for a decision."


def _write_rejection(
    path: Path,
    state: LogState,
    actor: str,
    request_id: str,
    message: str,
    clock: Clock,
) -> None:
    _append_new(
        path,
        state,
        clock,
        agent="human",
        kind="authorization_rejected",
        message=message,
        actor=actor,
        request_id=request_id,
    )


def _append_new(
    path: Path,
    state: LogState,
    clock: Clock,
    **kwargs: Any,
) -> AuditEvent:
    event = _event(len(state.events), clock, **kwargs)
    append_events(path, [event])
    state.events.append(event)
    return event


def _event(cursor: int, clock: Clock, **kwargs: Any) -> AuditEvent:
    sources = kwargs.pop("sources", ())
    data = kwargs.pop("data", None)
    return AuditEvent(
        id=next_event_id(cursor),
        at=clock(),
        sources=tuple(sources),
        data=data,
        **kwargs,
    )


def _require_actor(by: str) -> str:
    actor = by.strip()
    if not actor:
        raise AuthorizationError("Authorization needs the person's name in --by.")
    return actor


def render_queue(state: LogState, *, include_closed: bool = False) -> str:
    """Human view of the tasks that are waiting, grouped by agent."""

    chosen = [
        item
        for item in views(state)
        if include_closed or item.status in {"pending", "deferred"}
    ]
    lines = [
        "Authorization queue",
        "Each agent asks for its own tasks. A person authorizes one request,",
        "or authorizes that agent's full task with --full.",
        "Authorizing a gap applies that change to the mapped estate.",
        "",
    ]
    if not chosen:
        lines.append("No task is waiting for a person.")
        lines.append("")
        return "\n".join(lines)
    current_agent = ""
    for item in chosen:
        if item.agent != current_agent:
            current_agent = item.agent
            lines.append(f"{item.agent}")
            lines.append(f"  {AGENT_TASK[item.agent]}")
        score = "" if item.score is None else f"  score {item.score}"
        advice = "" if item.recommendation in {"", "required"} else f"  recommend {item.recommendation}"
        via = f"  via {item.via}" if item.via else ""
        lines.append(f"  {item.status}  {item.id}{advice}{score}{via}")
        lines.append(f"    {item.summary}")
        lines.append(f"    Action: {item.action}")
        lines.append(f"    Rollback: {item.rollback}")
        if item.sources:
            lines.append(f"    Sources: {', '.join(item.sources)}")
        if item.related:
            lines.append(f"    Earlier decisions on {item.rule_id}: {', '.join(item.related)}")
        summary = item.side_effects.get("summary") if item.side_effects else ""
        if summary:
            lines.append(f"    If applied: {summary}")
        if item.assumption_note:
            lines.append(f"    {item.assumption_note}")
        if item.decided_by:
            lines.append(f"    Decided by: {item.decided_by}")
        lines.append("")
    return "\n".join(lines)


def _optional_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    return int(value)
