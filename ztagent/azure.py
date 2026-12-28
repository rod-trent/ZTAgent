"""Read Azure resources and RBAC for managed identities.

The cartographer calls this only after a person authorizes the map, and only
when Azure credentials are set. Credentials stay in the environment.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import replace

from ztagent.connectors import ConnectorError
from ztagent.models import Grant, Mechanism, Principal, PrincipalKind, Resource, ResourceKind, Sensitivity, TrustGraph

ARM = "https://management.azure.com"
MANAGEMENT_GROUPS = "/providers/Microsoft.Management/managementGroups/"
SUBSCRIPTIONS_QUERY = (
    "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' "
    "| project id, name, subscriptionId, properties"
)


def azure_configured() -> bool:
    tenant, client_id, secret = _azure_credentials()
    return bool(tenant and client_id and secret)


def read_azure(graph: TrustGraph) -> None:
    """Fill managed-identity hosts and the RBAC assignments that reach them."""

    token = _azure_token()
    subscriptions = _subscription_ids(token)
    resources = _resource_graph(token, subscriptions)
    try:
        link_management_groups(graph, _subscription_containers(token, subscriptions=subscriptions))
    except ConnectorError:
        pass
    by_id = {str(item.get("id", "")).lower(): item for item in resources if item.get("id")}
    role_names: dict[str, str] = {}
    for principal in list(graph.principals.values()):
        if principal.kind != PrincipalKind.WORKLOAD:
            continue
        hosts = list(graph.hosts_of(principal))
        if principal.identity_scope == "user" and principal.identity_resource_id:
            hosts = _hosts_for_user_identity(principal.identity_resource_id, resources)
            _ensure_resource(graph, principal.identity_resource_id, principal.name)
        for host_id in hosts:
            item = by_id.get(host_id.lower())
            name = str(item.get("name") or host_id.rsplit("/", 1)[-1]) if item else host_id.rsplit("/", 1)[-1]
            _ensure_resource(graph, host_id, name)
            _ensure_parents(graph, host_id)
        if hosts:
            graph.principals[principal.id] = replace(
                principal,
                host_resource_id=hosts[0],
                host_resource_ids=tuple(hosts),
            )
            principal = graph.principals[principal.id]
        scopes = list(hosts)
        if principal.identity_resource_id:
            scopes.append(principal.identity_resource_id)
        if not scopes:
            continue
        read_ok = True
        for scope in scopes:
            try:
                assignments = _role_assignments(token, scope)
            except ConnectorError:
                read_ok = False
                continue
            for assignment in assignments:
                _add_assignment(graph, token, assignment, role_names, applies_to=scope)
        current = graph.principals[principal.id]
        graph.principals[principal.id] = replace(current, rbac_read=read_ok and bool(hosts or principal.identity_scope != "user"))
    _read_management_groups(graph, token)


def is_management_group(scope: str) -> bool:
    return scope.lower().startswith(MANAGEMENT_GROUPS.lower())


def management_group_id(name: str) -> str:
    return MANAGEMENT_GROUPS + name


def canonical_scope(scope: str) -> str:
    """Use one spelling for a management group scope, so the map links it once."""

    if is_management_group(scope):
        return management_group_id(scope[len(MANAGEMENT_GROUPS):].strip("/"))
    return scope


def link_management_groups(graph: TrustGraph, containers: list[dict]) -> list[str]:
    """Link each subscription to its management groups, up to the root.

    `managementGroupAncestorsChain` lists the direct parent first.
    """

    linked: list[str] = []
    for item in containers:
        subscription = str(item.get("subscriptionId") or "")
        if not subscription:
            continue
        properties = item.get("properties") if isinstance(item.get("properties"), dict) else {}
        chain = properties.get("managementGroupAncestorsChain")
        if not isinstance(chain, list):
            chain = []
        subscription_id = "/subscriptions/" + subscription
        _ensure_resource(graph, subscription_id, str(item.get("name") or subscription))
        _rename_placeholder(graph, subscription_id, str(item.get("name") or ""))
        child = subscription_id
        for ancestor in chain:
            if not isinstance(ancestor, dict) or not ancestor.get("name"):
                break
            parent = management_group_id(str(ancestor["name"]))
            _ensure_resource(graph, parent, str(ancestor.get("displayName") or ancestor["name"]))
            _rename_placeholder(graph, parent, str(ancestor.get("displayName") or ""))
            current = graph.resources[child]
            if current.parent_id != parent:
                graph.resources[child] = replace(current, parent_id=parent)
            child = parent
        linked.append(subscription_id)
    return linked


def hosts_from_resource_graph(identity_resource_id: str, resources: list[dict]) -> list[str]:
    """Return Azure resource ids whose user-assigned identities include this identity."""

    return _hosts_for_user_identity(identity_resource_id, resources)


def assignment_principal_type(assignment: dict) -> str:
    """Return the Azure principal type, such as User, Group, or ServicePrincipal."""

    properties = assignment.get("properties") if isinstance(assignment.get("properties"), dict) else assignment
    return str(properties.get("principalType") or "")


def assignment_grant(assignment: dict, role_name: str) -> Grant | None:
    """Turn one ARM role assignment into a standing grant, or None if it is incomplete."""

    properties = assignment.get("properties") if isinstance(assignment.get("properties"), dict) else assignment
    principal_id = str(properties.get("principalId") or "")
    scope = canonical_scope(str(properties.get("scope") or assignment.get("scope") or ""))
    assignment_id = str(assignment.get("id") or properties.get("id") or "")
    if not principal_id or not scope or not assignment_id or not role_name:
        return None
    return Grant(
        assignment_id,
        principal_id,
        scope,
        role_name,
        Mechanism.GROUP,
        standing=True,
    )


def parent_scopes(resource_id: str) -> list[str]:
    """Subscription and resource group scopes above an Azure resource id."""

    parts = [part for part in resource_id.split("/") if part]
    found: list[str] = []
    if len(parts) >= 2 and parts[0].lower() == "subscriptions":
        found.append("/subscriptions/" + parts[1])
    if len(parts) >= 4 and parts[2].lower() == "resourcegroups":
        found.append("/subscriptions/" + parts[1] + "/resourceGroups/" + parts[3])
    return found


def delete_role_assignment(assignment_id: str) -> None:
    token = _azure_token()
    path = assignment_id if assignment_id.startswith("/") else "/" + assignment_id
    _arm(token, "DELETE", path + "?api-version=2022-04-01")


def _hosts_for_user_identity(identity_resource_id: str, resources: list[dict]) -> list[str]:
    wanted = identity_resource_id.lower()
    found: list[str] = []
    for item in resources:
        identity = item.get("identity") if isinstance(item.get("identity"), dict) else {}
        assigned = identity.get("userAssignedIdentities") if isinstance(identity, dict) else None
        if not isinstance(assigned, dict):
            continue
        if any(str(key).lower() == wanted for key in assigned):
            resource_id = str(item.get("id") or "")
            if resource_id:
                found.append(resource_id)
    return found


def _ensure_resource(graph: TrustGraph, resource_id: str, name: str) -> None:
    if resource_id in graph.resources:
        return
    graph.add_resource(
        Resource(
            resource_id,
            name or resource_id,
            ResourceKind.APP,
            Sensitivity.MODERATE,
            children_read=not is_management_group(resource_id),
        )
    )


def _rename_placeholder(graph: TrustGraph, resource_id: str, name: str) -> None:
    current = graph.resources[resource_id]
    if name and current.name == resource_id.rsplit("/", 1)[-1]:
        graph.resources[resource_id] = replace(current, name=name)


def _read_management_groups(graph: TrustGraph, token: str) -> None:
    """List the subscriptions under each management group that holds an assignment."""

    scopes = {grant.resource_id for grant in graph.grants.values() if is_management_group(grant.resource_id)}
    for scope in sorted(scopes):
        name = scope[len(MANAGEMENT_GROUPS):]
        try:
            containers = _subscription_containers(token, management_group=name)
        except ConnectorError:
            continue
        link_management_groups(graph, containers)
        graph.resources[scope] = replace(graph.resources[scope], children_read=True)


def _ensure_parents(graph: TrustGraph, resource_id: str) -> None:
    parents = parent_scopes(resource_id)
    child = resource_id
    for parent in reversed(parents):
        _ensure_resource(graph, parent, parent.rsplit("/", 1)[-1])
        current = graph.resources[child]
        if current.parent_id != parent:
            graph.resources[child] = replace(current, parent_id=parent)
        child = parent


def _add_assignment(
    graph: TrustGraph,
    token: str,
    assignment: dict,
    role_names: dict[str, str],
    *,
    applies_to: str = "",
) -> None:
    properties = assignment.get("properties") if isinstance(assignment.get("properties"), dict) else {}
    definition = str(properties.get("roleDefinitionId") or "")
    role_name = role_names.get(definition)
    if role_name is None and definition:
        role_name = _role_name(token, definition)
        role_names[definition] = role_name
    grant = assignment_grant(assignment, role_name or "")
    if grant is None:
        return
    if grant.principal_id not in graph.principals:
        principal_type = assignment_principal_type(assignment).lower()
        if principal_type not in {"group", "foreigngroup"}:
            return
        graph.add_principal(
            Principal(
                id=grant.principal_id,
                name=grant.principal_id,
                kind=PrincipalKind.GROUP,
                members_read=False,
            )
        )
    _ensure_resource(graph, grant.resource_id, grant.resource_id.rsplit("/", 1)[-1])
    _ensure_parents(graph, grant.resource_id)
    current = graph.grants.get(grant.id)
    if current is None:
        graph.add_grant(grant)
        current = grant
    if applies_to and applies_to != grant.resource_id and applies_to not in current.applies_to:
        graph.grants[grant.id] = replace(current, applies_to=current.applies_to + (applies_to,))


def _azure_credentials() -> tuple[str, str, str]:
    tenant = os.environ.get("ZT_AZURE_TENANT") or os.environ.get("ZT_GRAPH_TENANT") or ""
    client_id = os.environ.get("ZT_AZURE_CLIENT_ID") or ""
    secret = os.environ.get("ZT_AZURE_CLIENT_SECRET") or ""
    return tenant, client_id, secret


def _azure_token() -> str:
    tenant, client_id, secret = _azure_credentials()
    if not tenant or not client_id or not secret:
        raise ConnectorError("Azure credentials are not configured.")
    body = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "client_secret": secret,
            "grant_type": "client_credentials",
            "scope": "https://management.azure.com/.default",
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
        raise ConnectorError(f"Azure token request failed: {exc}") from exc
    token = payload.get("access_token")
    if not token:
        raise ConnectorError("Azure token response had no access token")
    return str(token)


def _subscription_ids(token: str) -> list[str]:
    configured = os.environ.get("ZT_AZURE_SUBSCRIPTION_ID", "").strip()
    if configured:
        return [configured]
    payload = _arm(token, "GET", "/subscriptions?api-version=2020-01-01")
    found = []
    for item in payload.get("value", []):
        if isinstance(item, dict) and item.get("subscriptionId"):
            found.append(str(item["subscriptionId"]))
    if not found:
        raise ConnectorError("Azure read found no subscriptions.")
    return found


def _resource_graph(token: str, subscriptions: list[str]) -> list[dict]:
    payload = _arm(
        token,
        "POST",
        "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01",
        {
            "subscriptions": subscriptions,
            "query": "Resources | where isnotempty(identity) | project id, name, type, identity",
        },
    )
    data = payload.get("data")
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return []


def _subscription_containers(
    token: str,
    *,
    subscriptions: list[str] | None = None,
    management_group: str = "",
) -> list[dict]:
    body: dict = {"query": SUBSCRIPTIONS_QUERY}
    if management_group:
        body["managementGroups"] = [management_group]
    else:
        body["subscriptions"] = subscriptions or []
    payload = _arm(
        token,
        "POST",
        "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01",
        body,
    )
    data = payload.get("data")
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return []


def _role_assignments(token: str, scope: str) -> list[dict]:
    path = (
        scope.rstrip("/")
        + "/providers/Microsoft.Authorization/roleAssignments"
        + "?api-version=2022-04-01&$filter=atScope()"
    )
    payload = _arm(token, "GET", path)
    return [item for item in payload.get("value", []) if isinstance(item, dict)]


def _role_name(token: str, definition_id: str) -> str:
    path = definition_id if definition_id.startswith("/") else "/" + definition_id
    if "api-version=" not in path:
        path = path + "?api-version=2022-04-01"
    payload = _arm(token, "GET", path)
    properties = payload.get("properties") if isinstance(payload.get("properties"), dict) else {}
    return str(properties.get("roleName") or definition_id.rsplit("/", 1)[-1])


def _arm(token: str, method: str, path: str, body: dict | None = None) -> dict:
    url = path if path.startswith("https://") else ARM + path
    data = None if body is None else json.dumps(body).encode()
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
    except urllib.error.URLError as exc:
        raise ConnectorError(f"Azure {method} failed for {path}: {exc}") from exc
    if not raw:
        return {}
    payload = json.loads(raw)
    return payload if isinstance(payload, dict) else {}
