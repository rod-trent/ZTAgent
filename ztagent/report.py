"""Human and JSON renderings of an assessment."""

from __future__ import annotations

import json
from typing import Any

from ztagent.models import Assessment, DecisionPacket, Disposition
from ztagent.policy import COLD_DAYS, DRIFT_DAYS, OWNER_GRACE_DAYS, SECRET_MAX_DAYS
from ztagent.version import __version__


def render(
    assessment: Assessment,
    authorizations: dict[str, dict[str, str]] | None = None,
    ended: list[dict[str, str]] | None = None,
) -> str:
    lines = [
        assessment.estate,
        "Ranked after the assessor was authorized. Each packet is one agent's task.",
        "A person authorizes the task. Nothing was changed in a tenant.",
        "",
        f"Principals: {assessment.principals}",
        f"Resources: {assessment.resources}",
        f"Paths: {assessment.paths}",
        f"Packets: {len(assessment.packets)}",
        f"AI-reachable packets: {assessment.ai_reachable_packets}",
        "",
        "Ranked packets",
    ]
    if not assessment.packets:
        lines.append("  No gaps on this estate.")
    for rank, packet in enumerate(assessment.packets, start=1):
        lines.extend(_packet_lines(rank, packet, (authorizations or {}).get(packet.id)))
    lines.extend(["", "Recommended as safe to authorize"])
    lines.extend(_index(assessment, Disposition.AUTO))
    lines.extend(["", "Watch"])
    lines.extend(_index(assessment, Disposition.WATCH))
    lines.extend(["", "Paths that ended"])
    if not ended:
        lines.append("  None")
    else:
        for item in ended:
            lines.append(
                f"  {item.get('packet_id', '')}  ended {item.get('ended_at', '')}  "
                f"decision {item.get('decision_id', '')}"
            )
    lines.extend(["", "Clear paths"])
    if not assessment.clear_paths:
        lines.append("  None")
    for path in assessment.clear_paths:
        posture = "standing" if path.standing else "just-in-time"
        if path.activation:
            posture = f"{posture}, {path.activation}"
        lines.append(
            f"  {path.grant_id}  {path.principal_name} -> {path.resource_name}  "
            f"{path.permission}  {posture}"
        )
    lines.append("")
    return "\n".join(lines)


def to_json(
    assessment: Assessment,
    authorizations: dict[str, dict[str, str]] | None = None,
    ended: list[dict[str, str]] | None = None,
) -> str:
    payload = {
        "estate": assessment.estate,
        "mode": assessment.mode,
        "version": __version__,
        "charter": {
            "cold_days": COLD_DAYS,
            "owner_grace_days": OWNER_GRACE_DAYS,
            "secret_max_days": SECRET_MAX_DAYS,
            "drift_days": DRIFT_DAYS,
        },
        "counts": {
            "principals": assessment.principals,
            "resources": assessment.resources,
            "paths": assessment.paths,
            "packets": len(assessment.packets),
            "ai_reachable_packets": assessment.ai_reachable_packets,
            "clear_paths": len(assessment.clear_paths),
        },
        "packets": [
            _packet_dict(rank, packet, (authorizations or {}).get(packet.id))
            for rank, packet in enumerate(assessment.packets, start=1)
        ],
        "ended_paths": ended or [],
        "clear_paths": [
            {
                "grant_id": path.grant_id,
                "principal_name": path.principal_name,
                "resource_name": path.resource_name,
                "permission": path.permission,
                "standing": path.standing,
                "activation": path.activation,
            }
            for path in assessment.clear_paths
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def _packet_lines(
    rank: int,
    packet: DecisionPacket,
    authorization: dict[str, str] | None,
) -> list[str]:
    reach = "ai-reachable" if packet.ai_reachable else "session-bound"
    factors = "  ".join(f"{name}={points}" for name, points in packet.factors)
    evidence = "  ".join(f"{key}={value}" for key, value in packet.evidence.items())
    lines = [
        "",
        f"{rank}  {packet.disposition.value}  {packet.score}  {reach}",
        f"   {packet.id}",
        f"   {packet.title}",
        f"   {packet.impact}",
        f"   {packet.summary}",
        f"   Action: {packet.action}",
        f"   Rollback: {packet.rollback}",
        f"   Factors: {factors}",
        f"   Evidence: {evidence}",
    ]
    if packet.side_effects is not None:
        lines.append(f"   If applied: {packet.side_effects.summary}")
    if authorization:
        lines.append(
            f"   Agent: {authorization['agent']}  "
            f"Authorization: {authorization['status']}  {authorization['request_id']}"
        )
    return lines


def _index(assessment: Assessment, disposition: Disposition) -> list[str]:
    matched = [packet for packet in assessment.packets if packet.disposition == disposition]
    if not matched:
        return ["  None"]
    return [f"  {packet.id}  {packet.title}" for packet in matched]


def _side_effects(packet: DecisionPacket) -> dict[str, Any] | None:
    effects = packet.side_effects
    if effects is None:
        return None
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
    }


def _packet_dict(
    rank: int,
    packet: DecisionPacket,
    authorization: dict[str, str] | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "rank": rank,
        "id": packet.id,
        "rule_id": packet.rule_id,
        "disposition": packet.disposition.value,
        "score": packet.score,
        "score_factors": [{"name": name, "points": points} for name, points in packet.factors],
        "ai_reachable": packet.ai_reachable,
        "title": packet.title,
        "summary": packet.summary,
        "action": packet.action,
        "impact": packet.impact,
        "rollback": packet.rollback,
        "evidence": packet.evidence,
        "grant_id": packet.grant_id,
        "principal_id": packet.principal_id,
        "resource_id": packet.resource_id,
        "executed": packet.executed,
        "side_effects": _side_effects(packet),
    }
    if authorization:
        payload["agent"] = authorization["agent"]
        payload["authorization"] = authorization["status"]
        payload["request_id"] = authorization["request_id"]
    return payload
