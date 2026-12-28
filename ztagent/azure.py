"""Read Azure resources and RBAC for managed identities.

The cartographer calls this only after a person authorizes the map, and only
when Azure credentials are set. Credentials stay in the environment.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import replace

from ztagent.connectors import ConnectorError, days_since
from ztagent.models import (
    DenyRule,
    Grant,
    Mechanism,
    Principal,
    PrincipalKind,
    Resource,
    ResourceKind,
    RolePermissions,
    Sensitivity,
    TrustGraph,
)
from ztagent.rules import PIM_ELIGIBLE_UNREAD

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
    roles: dict[str, tuple[str, RolePermissions | None]] = {}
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
                _add_assignment(graph, token, assignment, roles, applies_to=scope)
            _read_pim_and_denies(graph, token, scope, roles)
        current = graph.principals[principal.id]
        graph.principals[principal.id] = replace(current, rbac_read=read_ok and bool(hosts or principal.identity_scope != "user"))
    _read_management_groups(graph, token)
    read_activation_policies(graph, token)


def read_activation_policies(graph: TrustGraph, token: str) -> None:
    """Read the PIM activation settings for each eligible or activated grant.

    A grant whose settings cannot be read keeps activation_read False, so it
    stays off the clear paths.
    """

    by_scope: dict[str, list[dict] | None] = {}
    policies: dict[str, list[dict] | None] = {}
    for grant in list(graph.grants.values()):
        if not grant.pim or grant.activation_read or not grant.role_definition_id:
            continue
        if grant.mechanism == Mechanism.DIRECTORY_ROLE:
            continue
        scope = grant.resource_id
        if scope not in by_scope:
            try:
                by_scope[scope] = _arm_values(
                    token,
                    scope.rstrip("/")
                    + "/providers/Microsoft.Authorization/roleManagementPolicyAssignments?api-version=2020-10-01",
                )
            except ConnectorError:
                by_scope[scope] = None
        assignments = by_scope[scope]
        if assignments is None:
            continue
        rules, policy_id = policy_rules(assignments, grant.role_definition_id)
        if rules is None and policy_id:
            if policy_id not in policies:
                try:
                    policy = _arm(token, "GET", f"{policy_id}?api-version=2020-10-01")
                    properties = policy.get("properties") if isinstance(policy.get("properties"), dict) else {}
                    policies[policy_id] = list(properties.get("effectiveRules") or properties.get("rules") or [])
                except ConnectorError:
                    policies[policy_id] = None
            rules = policies[policy_id]
        if rules is None:
            continue
        controls, maximum, context = activation_policy(rules)
        graph.grants[grant.id] = replace(
            grant,
            activation_controls=controls,
            activation_read=True,
            activation_max=maximum,
            activation_context=context,
        )


def _role_key(definition_id: str) -> str:
    return definition_id.rstrip("/").rsplit("/", 1)[-1].lower()


def policy_rules(assignments: list[dict], definition_id: str) -> tuple[list[dict] | None, str]:
    """The effective PIM rules for a role from roleManagementPolicyAssignments, and the policy id."""

    key = _role_key(definition_id)
    for assignment in assignments:
        properties = assignment.get("properties") if isinstance(assignment.get("properties"), dict) else assignment
        if _role_key(str(properties.get("roleDefinitionId") or "")) != key:
            continue
        rules = properties.get("effectiveRules")
        policy_id = str(properties.get("policyId") or "")
        return (list(rules) if rules else None), policy_id
    return None, ""


def activation_policy(rules: list[dict]) -> tuple[tuple[str, ...], str, str]:
    """What a person must do to activate the role, the longest activation, and the authentication context."""

    found: set[str] = set()
    maximum = ""
    context = ""
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rule_id = str(rule.get("id") or "").lower()
        if rule_id == "approval_enduser_assignment":
            setting = rule.get("setting") if isinstance(rule.get("setting"), dict) else {}
            if setting.get("isApprovalRequired"):
                found.add("approval")
        elif rule_id == "enablement_enduser_assignment":
            enabled = {str(value).lower() for value in rule.get("enabledRules") or ()}
            if "multifactorauthentication" in enabled:
                found.add("mfa")
            if "justification" in enabled:
                found.add("justification")
            if "ticketing" in enabled:
                found.add("ticket")
        elif rule_id == "authenticationcontext_enduser_assignment":
            if rule.get("isEnabled") and rule.get("claimValue"):
                found.add("authentication_context")
                context = str(rule["claimValue"])
        elif rule_id == "expiration_enduser_assignment":
            maximum = _duration(str(rule.get("maximumDuration") or ""))
    order = ("approval", "mfa", "authentication_context", "justification", "ticket")
    return tuple(item for item in order if item in found), maximum, context


def _duration(text: str) -> str:
    """Turn an ISO 8601 duration such as PT8H or P1D into words."""

    match = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?)?", text.strip().upper())
    if not match or not any(match.groups()):
        return text
    parts = []
    for value, unit in zip(match.groups(), ("day", "hour", "minute")):
        if value:
            count = int(value)
            parts.append(f"{count} {unit}{'' if count == 1 else 's'}")
    return " ".join(parts)


def _read_pim_and_denies(
    graph: TrustGraph,
    token: str,
    scope: str,
    roles: dict[str, tuple[str, RolePermissions | None]],
) -> None:
    unread: list[str] = []
    try:
        for instance in _arm_values(token, _at_scope(scope, "roleEligibilityScheduleInstances", "2020-10-01")):
            _add_assignment(graph, token, instance, roles, applies_to=scope, pim="eligible")
    except ConnectorError:
        unread.append(PIM_ELIGIBLE_UNREAD)
    try:
        mark_activations(graph, _arm_values(token, _at_scope(scope, "roleAssignmentScheduleInstances", "2020-10-01")))
    except ConnectorError:
        unread.append("PIM activations")
    try:
        denies = _arm_values(token, _at_scope(scope, "denyAssignments", "2022-04-01"))
    except ConnectorError:
        denies = []
        unread.append("deny assignments")
    resource = graph.resources.get(scope)
    if resource is None:
        return
    rules = tuple(rule for rule in (deny_rule(item, scope) for item in denies) if rule is not None)
    graph.resources[scope] = replace(
        resource,
        denies=rules,
        unread=tuple(dict.fromkeys(resource.unread + tuple(unread))),
    )


def deny_rule(assignment: dict, resource_id: str) -> DenyRule | None:
    """Turn an ARM deny assignment into a rule for the resource, or None if it does not apply there."""

    properties = assignment.get("properties") if isinstance(assignment.get("properties"), dict) else assignment
    scope = canonical_scope(str(properties.get("scope") or ""))
    if properties.get("doNotApplyToChildScopes") and scope.lower().rstrip("/") != resource_id.lower().rstrip("/"):
        return None
    deny_id = str(assignment.get("id") or properties.get("id") or "")
    if not deny_id:
        return None

    def ids(key: str) -> tuple[str, ...]:
        return tuple(
            str(item.get("id"))
            for item in properties.get(key) or ()
            if isinstance(item, dict) and item.get("id")
        )

    return DenyRule(
        id=deny_id,
        name=str(properties.get("denyAssignmentName") or deny_id.rsplit("/", 1)[-1]),
        permissions=role_permissions(properties),
        principal_ids=ids("principals"),
        exclude_ids=ids("excludePrincipals"),
    )


def mark_activations(graph: TrustGraph, instances: list[dict]) -> None:
    """Mark role assignments that PIM activated. They end on their own, like an Entra just-in-time role."""

    for instance in instances:
        properties = instance.get("properties") if isinstance(instance.get("properties"), dict) else instance
        if str(properties.get("assignmentType") or "").lower() != "activated":
            continue
        origin = str(properties.get("originRoleAssignmentId") or "")
        grant = next((item for item in graph.grants.values() if item.id.lower() == origin.lower()), None)
        if grant is None:
            continue
        graph.grants[grant.id] = replace(
            grant,
            standing=False,
            pim="activated",
            ends=str(properties.get("endDateTime") or ""),
        )


def _at_scope(scope: str, collection: str, version: str) -> str:
    return (
        scope.rstrip("/")
        + f"/providers/Microsoft.Authorization/{collection}"
        + f"?api-version={version}&$filter=atScope()"
    )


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


def assignment_grant(
    assignment: dict,
    role_name: str,
    role: RolePermissions | None = None,
) -> Grant | None:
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
        role=role,
        condition=str(properties.get("condition") or ""),
        role_definition_id=str(properties.get("roleDefinitionId") or ""),
        created_days_ago=days_since(properties.get("createdOn")),
    )


def role_permissions(definition: dict) -> RolePermissions:
    """Read actions and data actions from an ARM role definition."""

    properties = definition.get("properties") if isinstance(definition.get("properties"), dict) else definition
    blocks = properties.get("permissions") if isinstance(properties.get("permissions"), list) else []

    def collect(key: str) -> tuple[str, ...]:
        found: list[str] = []
        for block in blocks:
            if isinstance(block, dict):
                found.extend(str(value) for value in block.get(key) or () if value)
        return tuple(found)

    return RolePermissions(
        actions=collect("actions"),
        not_actions=collect("notActions"),
        data_actions=collect("dataActions"),
        not_data_actions=collect("notDataActions"),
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
    roles: dict[str, tuple[str, RolePermissions | None]],
    *,
    applies_to: str = "",
    pim: str = "",
) -> None:
    properties = assignment.get("properties") if isinstance(assignment.get("properties"), dict) else {}
    definition = str(properties.get("roleDefinitionId") or "")
    known = roles.get(definition)
    if known is None and definition:
        known = _role_definition(token, definition)
        roles[definition] = known
    role_name, role = known if known is not None else ("", None)
    grant = assignment_grant(assignment, role_name, role)
    if grant is None:
        return
    if pim:
        grant = replace(grant, standing=False, pim=pim, ends=str(properties.get("endDateTime") or ""))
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
    found = []
    for item in _arm_values(token, "/subscriptions?api-version=2020-01-01"):
        if item.get("subscriptionId"):
            found.append(str(item["subscriptionId"]))
    if not found:
        raise ConnectorError("Azure read found no subscriptions.")
    return found


def _resource_graph(token: str, subscriptions: list[str]) -> list[dict]:
    return _resource_graph_rows(
        token,
        {
            "subscriptions": subscriptions,
            "query": "Resources | where isnotempty(identity) | project id, name, type, identity",
        },
    )


def _resource_graph_rows(token: str, body: dict) -> list[dict]:
    """Run a Resource Graph query and follow $skipToken until every page is read."""

    rows: list[dict] = []
    request = dict(body)
    while True:
        payload = _arm(
            token,
            "POST",
            "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01",
            request,
        )
        data = payload.get("data")
        if isinstance(data, list):
            rows.extend(item for item in data if isinstance(item, dict))
        skip = payload.get("$skipToken")
        if not skip:
            return rows
        options = dict(request.get("options") or {})
        options["$skipToken"] = skip
        request = {**request, "options": options}


def _arm_values(token: str, path: str) -> list[dict]:
    """Read an ARM list and follow nextLink until every page is read."""

    values: list[dict] = []
    url = path
    while url:
        payload = _arm(token, "GET", url)
        values.extend(item for item in payload.get("value", []) if isinstance(item, dict))
        url = str(payload.get("nextLink") or "")
    return values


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
    return _resource_graph_rows(token, body)


def _role_assignments(token: str, scope: str) -> list[dict]:
    return _arm_values(token, _at_scope(scope, "roleAssignments", "2022-04-01"))


def _role_definition(token: str, definition_id: str) -> tuple[str, RolePermissions | None]:
    path = definition_id if definition_id.startswith("/") else "/" + definition_id
    if "api-version=" not in path:
        path = path + "?api-version=2022-04-01"
    payload = _arm(token, "GET", path)
    properties = payload.get("properties") if isinstance(payload.get("properties"), dict) else {}
    name = str(properties.get("roleName") or definition_id.rsplit("/", 1)[-1])
    if not isinstance(properties.get("permissions"), list):
        return name, None
    return name, role_permissions(payload)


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
