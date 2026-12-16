"""Command line for the demo estate."""

from __future__ import annotations

import argparse

from ztagent.demo import contoso
from ztagent.engine import assess
from ztagent.report import render, to_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ztagent",
        description="Rank AI-reachable Zero Trust paths and emit decision packets.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    assess_parser = sub.add_parser(
        "assess",
        help="Rank paths in the Contoso demo estate and print decision packets",
    )
    assess_parser.add_argument(
        "--json",
        action="store_true",
        help="Print the assessment as JSON",
    )
    sub.add_parser("graph", help="List principals, resources, and grants in the demo estate")

    args = parser.parse_args(argv)
    if args.command == "assess":
        assessment = assess(contoso())
        print(to_json(assessment) if args.json else render(assessment), end="")
        return 0
    if args.command == "graph":
        print(_graph(), end="")
        return 0
    return 2


def _graph() -> str:
    graph = contoso()
    lines = [f"Estate: {graph.name}", "", "Principals"]
    for principal in graph.principals.values():
        flags = []
        if principal.attested:
            flags.append("attested")
        if principal.strong_auth:
            flags.append("strong-auth")
        if principal.uses_human_delegation:
            flags.append("delegated-user")
        if principal.owner_id is None and principal.kind.value not in {"human", "guest"}:
            flags.append("no-owner")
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
    return "\n".join(lines)
