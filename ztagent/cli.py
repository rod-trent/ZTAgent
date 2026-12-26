"""Commands for the multi-agent authorization queue and the audit log."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ztagent.agents import (
    RANK_ID,
    AuthorizationError,
    TaskView,
    authorize_task,
    default_ledger,
    deny_task,
    ended_paths,
    is_map_request,
    packet_authorization,
    render_queue,
    sync_ledger,
    views,
)
from ztagent.auditlog import activity, render_audit, render_events_json
from ztagent.engine import assess
from ztagent.estate import latest_graph
from ztagent.report import render, to_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ztagent",
        description="Zero Trust agents that ask a person before each task.",
    )
    parser.add_argument(
        "--ledger",
        type=Path,
        default=None,
        help="Audit log path. Defaults to .ztagent/audit.jsonl",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    requests = sub.add_parser("requests", help="Show tasks waiting for a person")
    requests.add_argument("--all", action="store_true", help="Include authorized and denied tasks")
    requests.add_argument("--json", action="store_true", help="Print the queue as JSON")

    authorize = sub.add_parser("authorize", help="Authorize one request, or an agent's full task")
    authorize.add_argument("target", help="Request id, or an agent name when --full is set")
    authorize.add_argument(
        "--full",
        action="store_true",
        help="Authorize every current and later request for this agent",
    )
    authorize.add_argument("--by", required=True, help="Name of the person authorizing")
    authorize.add_argument("--reason", default="", help="Why the person authorized it")

    deny = sub.add_parser("deny", help="Deny one request")
    deny.add_argument("request_id")
    deny.add_argument("--by", required=True, help="Name of the person denying")
    deny.add_argument("--reason", required=True, help="Why the person denied it")

    audit = sub.add_parser("audit", help="Read the audit log")
    audit.add_argument("--json", action="store_true", help="Print events as JSON for an agent")
    audit.add_argument("--agent", help="Keep events that agent should read")
    audit.add_argument("--after", help="Last event id the reader has already seen")

    assess_parser = sub.add_parser("assess", help="Show the ranked gaps after the assessor is authorized")
    assess_parser.add_argument("--json", action="store_true")
    sub.add_parser("graph", help="Show the map after the cartographer is authorized")
    demo = sub.add_parser("demo", help="Open the simulated agent demo in a browser")
    demo.add_argument("--port", type=int, default=8765)
    demo.add_argument("--no-browser", action="store_true", help="Serve the page without opening a browser")

    args = parser.parse_args(argv)
    ledger = default_ledger(args.ledger)
    try:
        if args.command == "requests":
            return _requests(ledger, include_closed=args.all, as_json=args.json)
        if args.command == "authorize":
            return _authorize(ledger, args.target, full=args.full, by=args.by, reason=args.reason)
        if args.command == "deny":
            return _deny(ledger, args.request_id, by=args.by, reason=args.reason)
        if args.command == "audit":
            return _audit(ledger, as_json=args.json, agent=args.agent, after=args.after)
        if args.command == "assess":
            return _assess(ledger, as_json=args.json)
        if args.command == "graph":
            return _graph(ledger)
        if args.command == "demo":
            from ztagent.webapp import serve

            serve(
                args.ledger,
                port=args.port,
                open_browser=not args.no_browser,
            )
            return 0
    except AuthorizationError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 2


def _requests(ledger: Path, *, include_closed: bool, as_json: bool) -> int:
    _events, state = sync_ledger(ledger)
    if as_json:
        chosen = [item for item in views(state) if include_closed or item.status in {"pending", "deferred"}]
        print(render_events_json_views(chosen), end="")
        return 0
    print(render_queue(state, include_closed=include_closed), end="")
    return 0


def _authorize(ledger: Path, target: str, *, full: bool, by: str, reason: str) -> int:
    state = authorize_task(ledger, target, full=full, by=by, reason=reason)
    scope = f"{target} full task" if full else target
    print(f"Authorized {scope}")
    print(f"by {by.strip()}")
    print()
    print(render_queue(state), end="")
    return 0


def _deny(ledger: Path, request_id: str, *, by: str, reason: str) -> int:
    state = deny_task(ledger, request_id, by=by, reason=reason)
    print(f"Denied {request_id}")
    print(f"by {by.strip()}")
    print(f"Reason: {reason}")
    print()
    print(render_queue(state), end="")
    return 0


def _audit(ledger: Path, *, as_json: bool, agent: str | None, after: str | None) -> int:
    events, _state = sync_ledger(ledger)
    selected = activity(events, agent=agent, after=after)
    print(render_events_json(selected) if as_json else render_audit(selected), end="")
    return 0


def _accepted(state_events: list, request_id: str) -> bool:
    return any(event.kind == "task_accepted" and event.request_id == request_id for event in state_events)


def _assess(ledger: Path, *, as_json: bool) -> int:
    _events, state = sync_ledger(ledger)
    if not _accepted(state.events, RANK_ID):
        print("The assessor is not authorized to rank paths.")
        print(render_queue(state), end="")
        return 1
    graph = latest_graph(state.events)
    if graph is None:
        print("The cartographer has not published a map.")
        return 1
    assessment = assess(graph)
    authorizations = {
        packet_id: {
            "agent": item.agent,
            "status": item.status,
            "request_id": item.id,
        }
        for packet_id, item in packet_authorization(state).items()
    }
    ended = ended_paths(state)
    print(
        to_json(assessment, authorizations, ended) if as_json else render(assessment, authorizations, ended),
        end="",
    )
    return 0


def _graph(ledger: Path) -> int:
    _events, state = sync_ledger(ledger)
    if not any(event.kind == "task_accepted" and is_map_request(event.request_id) for event in state.events):
        print("The cartographer is not authorized to publish the map.")
        print(render_queue(state), end="")
        return 1
    graph = latest_graph(state.events)
    if graph is None:
        print("The cartographer has not published a map.")
        return 1
    lines = [f"Estate: {graph.name}", "", "Principals"]
    for principal in graph.principals.values():
        flags = []
        if principal.attested:
            flags.append("attested")
        if principal.strong_auth:
            flags.append("strong-auth")
        if principal.uses_human_delegation:
            flags.append("delegated-user")
        if principal.sponsor_id:
            flags.append(f"sponsor:{principal.sponsor_id}")
        if principal.owner_id:
            flags.append(f"owner:{principal.owner_id}")
        if (
            principal.owner_id is None
            and principal.sponsor_id is None
            and principal.kind.value not in {"human", "guest"}
        ):
            flags.append("no-sponsor" if principal.kind.value == "ai_agent" else "no-owner")
        suffix = f"  {', '.join(flags)}" if flags else ""
        lines.append(f"  {principal.id}  {principal.name}  {principal.kind.value}{suffix}")
    lines.extend(["", "Resources"])
    for resource in graph.resources.values():
        lines.append(
            f"  {resource.id}  {resource.name}  {resource.kind.value}  {resource.sensitivity.value}"
        )
    lines.extend(["", "Grants"])
    for grant in graph.grants.values():
        principal = graph.principal(grant.principal_id)
        resource = graph.resource(grant.resource_id)
        posture = "standing" if grant.standing else "just-in-time"
        lines.append(
            f"  {grant.id}  {principal.name} -> {resource.name}  "
            f"{grant.permission}  {grant.mechanism.value}  {posture}"
        )
    lines.append("")
    print("\n".join(lines), end="")
    return 0


def render_events_json_views(items: list[TaskView]) -> str:
    payload = [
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
            "packet_id": item.packet_id,
            "rule_id": item.rule_id,
            "side_effects": item.side_effects,
            "assumption_note": item.assumption_note,
        }
        for item in items
    ]
    return json.dumps(payload, indent=2) + "\n"
