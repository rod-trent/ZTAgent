"""Read Entra role assignments, PIM for Entra roles, and Conditional Access from Graph.

The cartographer calls this only after a person authorizes the map. A read that
fails is recorded on the graph, so the map can say what it does not know.
"""

from __future__ import annotations

import urllib.parse
from dataclasses import replace

from ztagent import connectors
from ztagent.azure import activation_policy, policy_rules
from ztagent.conditional import ENTRA_ROLES_UNREAD, access_policy, entra_role_resource
from ztagent.connectors import ConnectorError
from ztagent.models import (
    Grant,
    Mechanism,
    Principal,
    PrincipalKind,
    Resource,
    ResourceKind,
    Sensitivity,
    TrustGraph,
)

ELIGIBLE_UNREAD = "Entra PIM eligible assignments"
ACTIVATIONS_UNREAD = "Entra PIM activations"

_ROLES = "/roleManagement/directory"
_ROLE_POLICIES = (
    "/policies/roleManagementPolicyAssignments?$filter="
    + urllib.parse.quote("scopeId eq '/' and scopeType eq 'DirectoryRole'")
    + "&$expand=policy($expand=rules)"
)


def read_directory_roles(graph: TrustGraph, token: str) -> None:
    """Add standing, eligible, and activated Entra roles, then the PIM settings for each role."""

    try:
        definitions = connectors._graph_list(token, f"{_ROLES}/roleDefinitions?$select=id,displayName")
    except ConnectorError:
        _unread(graph, ENTRA_ROLES_UNREAD, ELIGIBLE_UNREAD)
        return
    names = {str(item.get("id") or "").lower(): str(item.get("displayName") or "") for item in definitions}
    try:
        for item in connectors._graph_list(token, f"{_ROLES}/roleAssignments?$expand=principal"):
            _add_role(graph, item, names)
    except ConnectorError:
        _unread(graph, ENTRA_ROLES_UNREAD)
    try:
        for item in connectors._graph_list(token, f"{_ROLES}/roleEligibilityScheduleInstances?$expand=principal"):
            _add_role(graph, item, names, pim="eligible")
    except ConnectorError:
        _unread(graph, ELIGIBLE_UNREAD)
    try:
        mark_role_activations(
            graph, connectors._graph_list(token, f"{_ROLES}/roleAssignmentScheduleInstances")
        )
    except ConnectorError:
        _unread(graph, ACTIVATIONS_UNREAD)
    _read_role_settings(graph, token)


def mark_role_activations(graph: TrustGraph, instances: list[dict]) -> None:
    """Mark roles that PIM activated. A role that is also assigned stays standing."""

    def key(item: dict) -> tuple[str, str]:
        role = entra_role_resource(str(item.get("roleDefinitionId") or ""), str(item.get("directoryScopeId") or "/"))
        return str(item.get("principalId") or ""), role

    def kind(item: dict) -> str:
        return str(item.get("assignmentType") or "").lower()

    assigned = {key(item) for item in instances if kind(item) == "assigned"}
    ends = {
        key(item): str(item.get("endDateTime") or "")
        for item in instances
        if kind(item) == "activated" and key(item) not in assigned
    }
    for grant in list(graph.grants.values()):
        found = (grant.principal_id, grant.resource_id)
        if grant.mechanism == Mechanism.DIRECTORY_ROLE and grant.standing and found in ends:
            graph.grants[grant.id] = replace(grant, standing=False, pim="activated", ends=ends[found])


def read_conditional_access(graph: TrustGraph, token: str) -> None:
    """Read the policies behind each authentication context that a PIM role uses.

    Nothing is read when no role uses a context. If the read fails,
    access_policies stays None and the context does not count as a control.
    """

    grants = [grant for grant in graph.grants.values() if grant.pim and grant.activation_context]
    contexts = {grant.activation_context.lower() for grant in grants}
    if not contexts:
        return
    try:
        raw = connectors._graph_list(token, "/identity/conditionalAccess/policies")
    except ConnectorError:
        return
    policies = tuple(
        policy
        for policy in (access_policy(item) for item in raw)
        if policy is not None and contexts & {item.lower() for item in policy.contexts}
    )
    graph.access_policies = policies
    groups = {
        group.lower()
        for policy in policies
        if policy.state.lower() == "enabled"
        for group in policy.include_groups + policy.exclude_groups
    }
    if not groups:
        return
    people: set[str] = set()
    for grant in grants:
        holder = graph.principals[grant.principal_id]
        people.update(holder.member_ids if holder.kind == PrincipalKind.GROUP else (holder.id,))
    for person_id in sorted(people):
        person = graph.principals.get(person_id)
        if person is None or person.kind not in {PrincipalKind.HUMAN, PrincipalKind.GUEST}:
            continue
        try:
            rows = connectors._graph_list(token, f"/users/{person_id}/transitiveMemberOf?$select=id")
        except ConnectorError:
            continue
        held = {str(row.get("id") or "").lower() for row in rows}
        graph.memberships[person_id] = tuple(sorted(held & groups))


def _unread(graph: TrustGraph, *items: str) -> None:
    graph.unread = tuple(dict.fromkeys(graph.unread + items))


def _add_role(graph: TrustGraph, item: dict, names: dict[str, str], pim: str = "") -> None:
    grant_id = str(item.get("id") or "")
    role_id = str(item.get("roleDefinitionId") or "")
    principal_id = str(item.get("principalId") or "")
    if not grant_id or not role_id or not principal_id or grant_id in graph.grants:
        return
    if principal_id not in graph.principals and not _add_holder(graph, principal_id, item.get("principal")):
        return
    name = names.get(role_id.lower()) or role_id
    scope = str(item.get("directoryScopeId") or "/")
    resource_id = entra_role_resource(role_id, scope)
    if resource_id not in graph.resources:
        graph.add_resource(
            Resource(
                resource_id,
                name if scope == "/" else f"{name} (scoped to {scope})",
                ResourceKind.DIRECTORY_ROLE,
                Sensitivity.MODERATE,
            )
        )
    graph.add_grant(
        Grant(
            grant_id,
            principal_id,
            resource_id,
            name,
            Mechanism.DIRECTORY_ROLE,
            standing=not pim,
            pim=pim,
            ends=str(item.get("endDateTime") or "") if pim else "",
            role_definition_id=role_id,
        )
    )


def _add_holder(graph: TrustGraph, principal_id: str, raw: object) -> bool:
    """Add a group or a person who is not on the map yet."""

    details = raw if isinstance(raw, dict) else {}
    kind = str(details.get("@odata.type") or "").lower()
    name = str(details.get("displayName") or principal_id)
    if kind.endswith(".group"):
        graph.add_principal(Principal(id=principal_id, name=name, kind=PrincipalKind.GROUP, members_read=False))
        return True
    if kind.endswith(".user"):
        guest = str(details.get("userType") or "").lower() == "guest"
        graph.add_principal(
            Principal(id=principal_id, name=name, kind=PrincipalKind.GUEST if guest else PrincipalKind.HUMAN)
        )
        return True
    return False


def _read_role_settings(graph: TrustGraph, token: str) -> None:
    grants = [
        grant for grant in graph.grants.values() if grant.pim and grant.mechanism == Mechanism.DIRECTORY_ROLE
    ]
    if not grants:
        return
    try:
        rows = connectors._graph_list(token, _ROLE_POLICIES)
    except ConnectorError:
        return
    assignments = []
    for row in rows:
        policy = row.get("policy") if isinstance(row.get("policy"), dict) else {}
        assignments.append({"roleDefinitionId": row.get("roleDefinitionId"), "effectiveRules": policy.get("rules")})
    for grant in grants:
        rules, _ = policy_rules(assignments, grant.role_definition_id)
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
