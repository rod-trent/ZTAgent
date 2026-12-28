"""Read-only connectors. The cartographer calls these only after a person authorizes the map.

The default source is the Contoso fixture. When ZT_GRAPH_TENANT, ZT_GRAPH_CLIENT_ID,
and ZT_GRAPH_CLIENT_SECRET are set, the cartographer identity reads Microsoft Graph,
including Entra roles, PIM, and the Conditional Access policies behind a PIM role.
When ZT_AZURE_CLIENT_ID and ZT_AZURE_CLIENT_SECRET are also set, the same map reads
Azure hosts and RBAC, including assignments inherited from a management group, subscription,
or resource group, deny assignments, PIM, and the members of groups that hold access.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, replace

from ztagent.demo import contoso
from ztagent.identities import add_agent_identities, charter_violations
from ztagent.models import Grant, Mechanism, Principal, PrincipalKind, Resource, ResourceKind, Sensitivity, TrustGraph


class ConnectorError(Exception):
    """The directory could not be read."""


@dataclass(frozen=True)
class Alert:
    id: str
    kind: str
    principal_id: str
    confirmed: bool
    summary: str


@dataclass(frozen=True)
class MappedEstate:
    graph: TrustGraph
    source: str
    alerts: tuple[Alert, ...]
    attestation: int
    labels: int


FIXTURE_ATTESTATION = {
    "p-ada": True,
    "p-chris": True,
    "p-guest": False,
    "p-etl": True,
}

FIXTURE_LABELS = {
    "r-finance": Sensitivity.CRITICAL,
    "r-mailbox": Sensitivity.HIGH,
    "r-sites": Sensitivity.HIGH,
    "r-directory": Sensitivity.HIGH,
    "r-payroll": Sensitivity.HIGH,
    "r-wiki": Sensitivity.LOW,
    "r-ledger": Sensitivity.MODERATE,
    "r-notes": Sensitivity.MODERATE,
}

FIXTURE_ALERTS = (
    Alert(
        id="alert-legacy-token",
        kind="token_theft",
        principal_id="p-legacy",
        confirmed=True,
        summary="Confirmed token theft for Legacy Sync.",
    ),
)


def read_estate() -> MappedEstate:
    """Read the directory, then apply attestation and sensitivity."""

    if _graph_configured():
        graph = _read_graph()
        source = "microsoft-graph"
        alerts: tuple[Alert, ...] = ()
        from ztagent.azure import azure_configured, read_azure

        from ztagent.entra import read_conditional_access, read_directory_roles

        token = _graph_token()
        read_directory_roles(graph, token)
        if azure_configured():
            read_azure(graph)
        read_group_members(graph, token)
        read_conditional_access(graph, token)
    else:
        graph = contoso()
        source = "contoso-fixture"
        alerts = FIXTURE_ALERTS
    add_agent_identities(graph)
    attested = apply_attestation(graph, FIXTURE_ATTESTATION if source == "contoso-fixture" else {})
    labels = apply_labels(graph, FIXTURE_LABELS if source == "contoso-fixture" else {})
    problems = charter_violations(graph)
    if problems:
        raise ConnectorError("; ".join(problems))
    return MappedEstate(graph, source, alerts, attested, labels)


def apply_attestation(graph: TrustGraph, records: dict[str, bool]) -> int:
    changed = 0
    for principal_id, attested in records.items():
        principal = graph.principals.get(principal_id)
        if principal is None or principal.attested == attested:
            continue
        graph.principals[principal_id] = replace(principal, attested=attested)
        changed += 1
    return changed


def apply_labels(graph: TrustGraph, labels: dict[str, Sensitivity]) -> int:
    changed = 0
    for resource_id, sensitivity in labels.items():
        resource = graph.resources.get(resource_id)
        if resource is None or resource.sensitivity == sensitivity:
            continue
        graph.resources[resource_id] = replace(resource, sensitivity=sensitivity)
        changed += 1
    return changed


def _graph_configured() -> bool:
    return all(os.environ.get(name) for name in ("ZT_GRAPH_TENANT", "ZT_GRAPH_CLIENT_ID", "ZT_GRAPH_CLIENT_SECRET"))


def _read_graph() -> TrustGraph:
    token = _graph_token()
    graph = TrustGraph("Microsoft Graph tenant")
    for user in _graph_list(token, "/users?$select=id,displayName,userType"):
        kind = PrincipalKind.GUEST if str(user.get("userType", "")).lower() == "guest" else PrincipalKind.HUMAN
        graph.add_principal(
            Principal(
                id=str(user["id"]),
                name=str(user.get("displayName") or user["id"]),
                kind=kind,
                created_days_ago=0,
            )
        )
    for item in _graph_list(
        token,
        "/servicePrincipals?$select=id,displayName,servicePrincipalType,alternativeNames",
    ):
        kind = (
            PrincipalKind.WORKLOAD
            if str(item.get("servicePrincipalType", "")) == "ManagedIdentity"
            else PrincipalKind.SERVICE_PRINCIPAL
        )
        principal_id = str(item["id"])
        scope, host_id = (None, None)
        identity_resource_id = None
        if kind == PrincipalKind.WORKLOAD:
            names = item.get("alternativeNames") or []
            scope, host_id = managed_identity_link(names)
            identity_resource_id = managed_identity_resource(names)
            if host_id and host_id not in graph.resources:
                graph.add_resource(
                    Resource(
                        host_id,
                        host_id.rsplit("/", 1)[-1] or host_id,
                        ResourceKind.APP,
                        Sensitivity.MODERATE,
                    )
                )
        graph.add_principal(
            Principal(
                id=principal_id,
                name=str(item.get("displayName") or principal_id),
                kind=kind,
                host_resource_id=host_id,
                host_resource_ids=(host_id,) if host_id else (),
                identity_scope=scope,
                identity_resource_id=identity_resource_id,
                rbac_read=kind != PrincipalKind.WORKLOAD,
            )
        )
        owner_ids: list[str] = []
        for owner in _graph_list(token, f"/servicePrincipals/{principal_id}/owners?$select=id"):
            owner_id = str(owner.get("id", ""))
            if owner_id in graph.principals and owner_id not in owner_ids:
                owner_ids.append(owner_id)
        if owner_ids:
            current = graph.principals[principal_id]
            graph.principals[principal_id] = replace(
                current,
                owner_id=owner_ids[0],
                owner_ids=tuple(owner_ids),
            )
    _read_app_roles(graph, token)
    return graph


def _read_app_roles(graph: TrustGraph, token: str) -> None:
    role_names: dict[str, dict[str, str]] = {}
    for principal in list(graph.principals.values()):
        if principal.kind not in {PrincipalKind.SERVICE_PRINCIPAL, PrincipalKind.WORKLOAD}:
            continue
        for assignment in _graph_list(token, f"/servicePrincipals/{principal.id}/appRoleAssignments"):
            resource_id = str(assignment.get("resourceId", ""))
            if resource_id not in graph.resources:
                graph.add_resource(
                    Resource(
                        resource_id,
                        str(assignment.get("resourceDisplayName") or resource_id),
                        ResourceKind.APP,
                        Sensitivity.MODERATE,
                    )
                )
            grant_id = str(assignment.get("id", ""))
            if not grant_id or grant_id in graph.grants:
                continue
            role_id = str(assignment.get("appRoleId") or "")
            permission = app_role_permission(role_id, _app_roles_for(token, resource_id, role_names))
            graph.add_grant(
                Grant(
                    grant_id,
                    principal.id,
                    resource_id,
                    permission,
                    Mechanism.OAUTH_CONSENT,
                    standing=True,
                )
            )


def read_group_members(graph: TrustGraph, token: str) -> None:
    """Read every member of each group that holds Azure access or an Entra role, including nested groups."""

    for group in list(graph.principals.values()):
        if group.kind != PrincipalKind.GROUP or group.members_read:
            continue
        try:
            details = _graph_get(token, f"/groups/{group.id}?$select=id,displayName")
            members = _graph_list(
                token,
                f"/groups/{group.id}/transitiveMembers?$select=id,displayName,userType",
            )
        except ConnectorError:
            continue
        apply_group_members(graph, group.id, str(details.get("displayName") or ""), members)


def apply_group_members(graph: TrustGraph, group_id: str, name: str, members: list[dict]) -> None:
    """Record a group's members. A user who is not on the map yet is added as a person."""

    member_ids: list[str] = []
    for member in members:
        member_id = str(member.get("id") or "")
        if not member_id:
            continue
        kind = str(member.get("@odata.type") or "").lower()
        if member_id not in graph.principals:
            if kind.endswith("group"):
                continue
            if not kind.endswith("user"):
                continue
            person_kind = (
                PrincipalKind.GUEST
                if str(member.get("userType") or "").lower() == "guest"
                else PrincipalKind.HUMAN
            )
            graph.add_principal(
                Principal(id=member_id, name=str(member.get("displayName") or member_id), kind=person_kind)
            )
        if member_id not in member_ids and graph.principals[member_id].kind != PrincipalKind.GROUP:
            member_ids.append(member_id)
    group = graph.principals[group_id]
    graph.principals[group_id] = replace(
        group,
        name=name or group.name,
        members_read=True,
        member_ids=tuple(member_ids),
    )


def app_role_permission(role_id: str, roles: dict[str, str]) -> str:
    """Return the app role value, such as Files.Read.Selected, when the map read it."""

    if role_id and role_id in roles and roles[role_id]:
        return roles[role_id]
    return role_id or "AppRole"


def _app_roles_for(token: str, resource_id: str, cache: dict[str, dict[str, str]]) -> dict[str, str]:
    if resource_id in cache:
        return cache[resource_id]
    found: dict[str, str] = {}
    try:
        payload = _graph_get(token, f"/servicePrincipals/{resource_id}?$select=appRoles")
    except ConnectorError:
        cache[resource_id] = found
        return found
    for role in payload.get("appRoles") or []:
        if isinstance(role, dict) and role.get("id"):
            found[str(role["id"])] = str(role.get("value") or role.get("displayName") or "")
    cache[resource_id] = found
    return found


def managed_identity_link(alternative_names: list) -> tuple[str | None, str | None]:
    """Return the identity scope and, for a system-assigned identity, its Azure resource.

    alternativeNames carries isExplicit=False and the host resource id for a
    system-assigned identity. A user-assigned identity carries isExplicit=True
    and its own resource id. That id is the identity, not the resources that use it.
    """

    names = [str(item) for item in alternative_names]
    explicit: bool | None = None
    resource_id = None
    for name in names:
        if name == "isExplicit=True":
            explicit = True
        elif name == "isExplicit=False":
            explicit = False
        elif name.startswith("/subscriptions/"):
            resource_id = name
    if explicit is True or (
        resource_id is not None and "/providers/Microsoft.ManagedIdentity/" in resource_id
    ):
        return "user", None
    if resource_id:
        return "system", resource_id
    if explicit is False:
        return "system", None
    return None, None


def managed_identity_resource(alternative_names: list) -> str | None:
    """Return the user-assigned identity resource id when alternativeNames names it."""

    for name in (str(item) for item in alternative_names):
        if "/providers/Microsoft.ManagedIdentity/" in name:
            return name
    return None


def _graph_token() -> str:
    tenant = os.environ["ZT_GRAPH_TENANT"]
    body = urllib.parse.urlencode(
        {
            "client_id": os.environ["ZT_GRAPH_CLIENT_ID"],
            "client_secret": os.environ["ZT_GRAPH_CLIENT_SECRET"],
            "grant_type": "client_credentials",
            "scope": "https://graph.microsoft.com/.default",
        }
    ).encode()
    request = urllib.request.Request(
        f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data=body,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = json.load(response)
    except urllib.error.URLError as exc:
        raise ConnectorError(f"Graph token request failed: {exc}") from exc
    token = payload.get("access_token")
    if not token:
        raise ConnectorError("Graph token response had no access token")
    return str(token)


def _graph_get(token: str, path: str) -> dict:
    request = urllib.request.Request(
        "https://graph.microsoft.com/v1.0" + path,
        headers={"Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = json.load(response)
    except urllib.error.URLError as exc:
        raise ConnectorError(f"Graph read failed for {path}: {exc}") from exc
    return payload if isinstance(payload, dict) else {}


def _graph_list(token: str, path: str) -> list[dict]:
    url = "https://graph.microsoft.com/v1.0" + path
    found: list[dict] = []
    while url:
        request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                payload = json.load(response)
        except urllib.error.URLError as exc:
            raise ConnectorError(f"Graph read failed for {path}: {exc}") from exc
        found.extend(item for item in payload.get("value", []) if isinstance(item, dict))
        url = str(payload.get("@odata.nextLink") or "")
    return found
