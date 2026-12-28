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
from ztagent.sideeffects import PERMISSION_RULES, apply_fix, clone_graph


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
    if rule_id == "broad_data_consent" and str((packet or {}).get("recommendation") or "") != "auto":
        return (
            "The task narrows this permission, and Graph can only remove it. Grant the narrower permission in Entra, "
            "then remove this one. The live permission was not changed."
        )
    if rule_id in {"broad_data_consent", "expired_exception", "agent_as_human"} and grant_id:
        _graph_delete(f"/servicePrincipals/{principal_id}/appRoleAssignments/{grant_id}")
        return f"Removed app role assignment {grant_id}."
    if rule_id == "token_theft":
        return "Live credential disable is recorded for review. No secret was written to the log."
    if rule_id == "owner_can_add_credential":
        owner_id = "" if packet is None else str(packet.get("principal_id") or "")
        owned_id = "" if packet is None else str((packet.get("evidence") or {}).get("owned_id") or "")
        details = {} if packet is None else packet.get("evidence") or {}
        registration_id = str(details.get("registration_id") or "")
        if owner_id and owned_id:
            done = []
            if details.get("owner_of") != "registration":
                _graph_delete(f"/servicePrincipals/{owned_id}/owners/{owner_id}/$ref")
                done.append(f"Removed owner {owner_id} from {owned_id}.")
            if registration_id:
                _graph_delete(f"/applications/{registration_id}/owners/{owner_id}/$ref")
                done.append(f"Removed owner {owner_id} from the app registration {registration_id}.")
            return " ".join(done)
    if rule_id == "unowned_principal":
        person_id = "" if packet is None else str((packet.get("evidence") or {}).get("proposed_person_id") or "")
        owned_id = principal_id
        if person_id and owned_id:
            _graph_post(
                f"/servicePrincipals/{owned_id}/owners/$ref",
                {"@odata.id": f"https://graph.microsoft.com/v1.0/directoryObjects/{person_id}"},
            )
            return f"Assigned owner {person_id} to {owned_id}."
        return "The task names no person, so no owner was assigned in the live tenant."
    evidence = {} if packet is None else packet.get("evidence") or {}
    if evidence.get("fix_grant_ids") or evidence.get("fix_member_id"):
        # The packet's grant is the group's own assignment, which every member uses. The fix is on the group.
        return (
            "This path runs through a group. In Entra, change the group's PIM settings, owners, or members, "
            "or the permission or role that opens it, as the task says. The live group, its assignment, and "
            "the permission were not changed."
        )
    if rule_id in PERMISSION_RULES:
        return (
            "Change this permission or role in Entra, as the task says. Whatever depends on it can stop "
            "working, so the live permission or role was not changed."
        )
    if rule_id in {"unguarded_activation", "group_path_to_role"} or (
        rule_id in {"managed_identity_use", "managed_identity_attach"}
        and packet is not None
        and (packet.get("evidence") or {}).get("pim")
    ):
        return (
            "This access is held in PIM. Require approval or MFA for activation in the PIM role "
            "settings, or remove the eligibility there. The live settings were not changed."
        )
    if rule_id in {"managed_identity_use", "managed_identity_attach"} and grant_id:
        from ztagent.azure import azure_configured, delete_role_assignment

        if not azure_configured():
            return "Azure credentials are not configured, so the live assignment was not changed."
        if grant_id.startswith("/subscriptions/") or "/providers/Microsoft.Authorization/roleAssignments/" in grant_id:
            delete_role_assignment(grant_id)
            detail = f"Removed Azure role assignment {grant_id}."
            run_grant = "" if packet is None else str((packet.get("evidence") or {}).get("host_grant_id") or "")
            if rule_id == "managed_identity_attach" and run_grant and run_grant != grant_id:
                if run_grant.startswith("/subscriptions/") or "/roleAssignments/" in run_grant:
                    delete_role_assignment(run_grant)
                    detail = f"{detail} Removed Azure role assignment {run_grant}."
            return detail
        return "The Azure role assignment id was not on the map, so the live assignment was not changed."
    return "No live Graph write is mapped for this rule. The authorization is recorded."


def _graph_delete(path: str) -> None:
    _graph_write_request("DELETE", path)


def _graph_post(path: str, body: dict) -> None:
    _graph_write_request("POST", path, body)


def _graph_write_request(method: str, path: str, body: dict | None = None) -> None:
    import json

    from ztagent.connectors import _graph_token

    token = _graph_token()
    data = None if body is None else json.dumps(body).encode()
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        "https://graph.microsoft.com/v1.0" + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        urllib.request.urlopen(request, timeout=30).close()
    except urllib.error.URLError as exc:
        raise WriteBackError(f"Graph write failed: {exc}") from exc
