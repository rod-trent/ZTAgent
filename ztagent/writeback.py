"""Apply a change only after a person authorized that task.

The simulated estate is updated in the audit log. A live tenant is written only
when the map came from Microsoft Graph and the authorized rule has a Graph call.
"""

from __future__ import annotations

import os
import urllib.error
import urllib.request
from dataclasses import replace

from ztagent.identities import identity_for
from ztagent.models import DecisionPacket, Disposition, TrustGraph
from ztagent.sideeffects import apply_fix, clone_graph


class WriteBackError(Exception):
    """The change was not authorized, or the identity cannot write."""


def apply_authorized(
    graph: TrustGraph,
    *,
    agent: str,
    rule_id: str,
    packet: dict | None,
    principal_id: str,
    authorized: bool,
    source: str,
) -> tuple[TrustGraph, str]:
    if not authorized:
        raise WriteBackError("Write-back requires a person to authorize the task.")
    identity = identity_for(agent)
    if not identity.can_write:
        raise WriteBackError(f"{identity.name} cannot change the estate.")
    if rule_id == "token_theft":
        updated = _disable_stolen_credential(graph, principal_id)
        detail = f"Disabled the credential path for {principal_id}."
    else:
        if packet is None:
            raise WriteBackError("The authorized task has no packet to apply.")
        updated = apply_fix(graph, _packet(packet))
        detail = f"Applied {packet.get('id', rule_id)}."
    if source == "microsoft-graph":
        detail = f"{detail} {_graph_write(rule_id, packet, principal_id)}"
    else:
        detail = f"{detail} The live tenant was not contacted."
    return updated, f"{identity.name} ({identity.principal_id}): {detail}"


def _disable_stolen_credential(graph: TrustGraph, principal_id: str) -> TrustGraph:
    copy = clone_graph(graph)
    principal = copy.principals.get(principal_id)
    if principal is None:
        raise WriteBackError(f"Unknown principal {principal_id}")
    copy.principals[principal_id] = replace(principal, secret_age_days=0)
    for grant_id, grant in list(copy.grants.items()):
        if grant.principal_id == principal_id:
            copy.grants.pop(grant_id)
    return copy


def _packet(raw: dict) -> DecisionPacket:
    disposition = str(raw.get("recommendation", "approve"))
    return DecisionPacket(
        id=str(raw["id"]),
        rule_id=str(raw["rule_id"]),
        disposition=Disposition(disposition),
        score=int(raw.get("score", 0)),
        factors=(),
        ai_reachable=bool(raw.get("ai_reachable", False)),
        title=str(raw.get("title", "")),
        summary=str(raw.get("summary", "")),
        action=str(raw.get("action", "")),
        impact=str(raw.get("impact", "")),
        rollback=str(raw.get("rollback", "")),
        evidence=dict(raw.get("evidence") or {}),
        grant_id=raw.get("grant_id"),
        principal_id=str(raw.get("principal_id", "")),
        resource_id=raw.get("resource_id"),
    )


def _graph_write(rule_id: str, packet: dict | None, principal_id: str) -> str:
    if not all(os.environ.get(name) for name in ("ZT_GRAPH_TENANT", "ZT_GRAPH_CLIENT_ID", "ZT_GRAPH_CLIENT_SECRET")):
        return "Graph credentials are not configured, so the live tenant was not contacted."
    grant_id = "" if packet is None else str(packet.get("grant_id") or "")
    if rule_id in {"broad_data_consent", "expired_exception", "agent_as_human"} and grant_id:
        _graph_delete(f"/servicePrincipals/{principal_id}/appRoleAssignments/{grant_id}")
        return f"Removed app role assignment {grant_id}."
    if rule_id == "token_theft":
        return "Live credential disable is recorded for review. No secret was written to the log."
    return "No live Graph write is mapped for this rule. The authorization is recorded."


def _graph_delete(path: str) -> None:
    from ztagent.connectors import _graph_token

    token = _graph_token()
    request = urllib.request.Request(
        "https://graph.microsoft.com/v1.0" + path,
        headers={"Authorization": f"Bearer {token}"},
        method="DELETE",
    )
    try:
        urllib.request.urlopen(request, timeout=30).close()
    except urllib.error.URLError as exc:
        raise WriteBackError(f"Graph write failed: {exc}") from exc
