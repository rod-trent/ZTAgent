"""Read Entra roles, the ways into a group, PIM for both, and Conditional Access from Graph.

The cartographer calls this only after a person authorizes the map. A read that
fails is recorded on the graph, so the map can say what it does not know.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import replace
from datetime import datetime, timedelta

from ztagent import connectors
from ztagent.azure import activation_policy, policy_rules
from ztagent.conditional import ENTRA_ROLES_UNREAD, access_policy, entra_role_resource, policy_groups
from ztagent.connectors import ConnectorError
from ztagent.groups import (
    APPS,
    MEMBER,
    OWNER,
    PEOPLE,
    group_resource,
    is_step,
    opens,
    role_scope,
    scope_unread,
    step_group,
    ways_into,
)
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
from ztagent.policy import (
    ASSIGNS_ANY_ROLE,
    CREDENTIAL_POWERS,
    GROUP_POWERS,
    RESETS_ANYONE,
    USER_POWERS,
    action_powers,
)

CATALOGS_UNREAD = "Entitlement management catalogs"
ELIGIBLE_UNREAD = "Entra PIM eligible assignments"
ACTIVATIONS_UNREAD = "Entra PIM activations"
ROLE_DATES_UNREAD = "The audit log entries that say when some Entra roles were assigned"
ROLE_ASSIGNERS_UNREAD = "The audit log entries that say who assigned some Entra roles through PIM"
# PIM logs the first one, and the directory logs the second even without PIM.
# A role limited to part of the directory and a custom role each have their own directory activity.
_UNIT = "scoped over Restricted Management Administrative Unit"
_ROLE_ADDED = (
    "Add member to role outside of PIM (permanent)",
    "Add member to role",
    "Add scoped member to role",
    f"Add member to role {_UNIT}",
    "Add role assignment to role definition",
)
# The directory logs a removal, and PIM logs one made there.
_ROLE_REMOVED = (
    "Remove member from role",
    "Remove scoped member from role",
    f"Remove member from role {_UNIT}",
    "Remove role assignment from role definition",
    "Remove member from role in PIM completed (permanent)",
)
_WIDE_ONLY = frozenset({"Add member to role", "Remove member from role"})
_SCOPED_ONLY = frozenset(
    {
        "Add scoped member to role",
        "Remove scoped member from role",
        f"Add member to role {_UNIT}",
        f"Remove member from role {_UNIT}",
    }
)
# How PIM signs what it does itself.
_PIM_NAMES = frozenset({"MS-PIM", "Azure AD PIM"})
# What PIM logs when someone assigns a role through it, by the kind of assignment.
_PIM_ADDED = {
    wanted: tuple(
        f"Add {words} to role in PIM {step} ({length})"
        for step in ("requested", "completed")
        for length in ("permanent", "timebound")
    )
    for wanted, words in (("", "member"), ("eligible", "eligible member"))
}
# The longest Microsoft keeps the audit log. A free tenant keeps 7 days.
LOG_DAYS = 30
# Julien Ly saw the PIM event within a minute of the assignment.
_SAME_CHANGE = timedelta(minutes=10)
GROUP_ELIGIBLE_UNREAD = "the eligible members and owners"
GROUP_OWNERS_UNREAD = "the owners"
GROUP_APP_MEMBERS_UNREAD = "the application members"
GROUP_APP_OWNERS_UNREAD = "the application owners"
GROUP_UNRESOLVED = "some eligible members and owners"

_ROLES = "/roleManagement/directory"
_GROUP_PIM = "/identityGovernance/privilegedAccess/group"
_ACCESS = {"member": MEMBER, "owner": OWNER}


def _settings_path(scope: str, kind: str) -> str:
    return (
        "/policies/roleManagementPolicyAssignments?$filter="
        + urllib.parse.quote(f"scopeId eq '{scope}' and scopeType eq '{kind}'")
        + "&$expand=policy($expand=rules)"
    )


def read_directory_roles(graph: TrustGraph, token: str) -> None:
    """Add standing, eligible, and activated Entra roles, then the PIM settings for each role."""

    try:
        definitions = connectors._graph_list(token, f"{_ROLES}/roleDefinitions?$select=id,displayName,rolePermissions")
    except ConnectorError:
        _unread(graph, ENTRA_ROLES_UNREAD, ELIGIBLE_UNREAD)
        return
    names = {str(item.get("id") or "").lower(): str(item.get("displayName") or "") for item in definitions}
    powers = {str(item.get("id") or "").lower(): role_powers(item) for item in definitions}
    try:
        for item in connectors._graph_list(token, f"{_ROLES}/roleAssignments?$expand=principal"):
            _add_role(graph, item, names, powers)
    except ConnectorError:
        _unread(graph, ENTRA_ROLES_UNREAD)
    try:
        for item in connectors._graph_list(token, f"{_ROLES}/roleEligibilityScheduleInstances?$expand=principal"):
            _add_role(graph, item, names, powers, pim="eligible")
    except ConnectorError:
        _unread(graph, ELIGIBLE_UNREAD)
    try:
        mark_role_activations(
            graph, connectors._graph_list(token, f"{_ROLES}/roleAssignmentScheduleInstances")
        )
    except ConnectorError:
        _unread(graph, ACTIVATIONS_UNREAD)
    _read_role_dates(graph, token)
    _read_pim_assigners(graph, token)
    _read_role_settings(graph, token)
    _read_role_scopes(graph, token)


def role_powers(definition: dict) -> tuple[str, ...] | None:
    """What a role definition lets its holder change, or None when Graph did not return its permissions.

    A permission with a condition, such as only for applications the person owns, is not counted.
    """

    rows = definition.get("rolePermissions")
    if not isinstance(rows, list) or not rows:
        return None
    name = definition.get("displayName")
    if name in ASSIGNS_ANY_ROLE:
        # Ranked for every role already.
        return ()
    actions = [
        str(action)
        for row in rows
        if isinstance(row, dict) and not row.get("condition")
        for action in row.get("allowedResourceActions") or []
    ]
    found = action_powers(actions)
    if name in RESETS_ANYONE and "passwords" in found:
        found = found - {"passwords"} | {"all_passwords"}
    return tuple(sorted(found))


def _read_role_scopes(graph: TrustGraph, token: str) -> None:
    """Read which groups, people, or applications a role covers when it is limited to part of the directory."""

    read: dict[tuple[str, frozenset[str]], tuple[str, ...] | None] = {}
    for grant in list(graph.grants.values()):
        scope, powers = role_scope(grant), opens(grant)
        if not scope or not powers:
            continue
        kinds = {"group": GROUP_POWERS, "user": USER_POWERS, "application": CREDENTIAL_POWERS | {"app_roles"}}
        key = (scope, frozenset(kind for kind, needs in kinds.items() if powers & needs))
        if key not in read:
            read[key] = _scope_ids(graph, token, *key)
        if read[key] is None:
            _unread(graph, scope_unread(graph.resources[grant.resource_id].name))
        else:
            graph.grants[grant.id] = replace(grant, applies_to=read[key])


def _scope_ids(graph: TrustGraph, token: str, scope: str, kinds: frozenset[str]) -> tuple[str, ...] | None:
    unit = "/administrativeunits/"
    try:
        if scope.lower().startswith(unit):
            # An administrative unit holds groups and people. It does not hold applications.
            path = f"/directory/administrativeUnits/{scope[len(unit):]}/members/microsoft.graph."
            return tuple(
                str(row.get("id") or "")
                for kind in sorted(kinds - {"application"})
                for row in connectors._graph_list(token, f"{path}{kind}?$select=id")
            )
        object_id = scope.strip("/")
        if object_id in graph.principals or "application" not in kinds:
            return (object_id,)
        # A role scoped to an app registration names the registration. The map has its service principal.
        app_id = str(connectors._graph_get(token, f"/applications/{object_id}?$select=appId").get("appId") or "")
        found = connectors._graph_get(token, f"/servicePrincipals(appId='{app_id}')?$select=id")
        return (object_id, str(found.get("id") or ""))
    except ConnectorError:
        return None


def read_catalogs(graph: TrustGraph, token: str) -> None:
    """Read what entitlement management can hand out, when something on the map can hand it out."""

    if not any("packages" in opens(grant) for grant in graph.grants.values()):
        return
    base = "/identityGovernance/entitlementManagement/catalogs"
    held: dict[str, str] = {}
    try:
        for catalog in connectors._graph_list(token, f"{base}?$select=id"):
            for row in connectors._graph_list(token, f"{base}/{catalog.get('id')}/resources"):
                origin = str(row.get("originId") or row.get("id") or "")
                if origin:
                    held[origin] = str(row.get("displayName") or origin)
    except ConnectorError:
        _unread(graph, CATALOGS_UNREAD)
        return
    graph.catalog = held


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
    # A role assignment has no date of its own. PIM lists when each assigned one started, except one made outside PIM.
    starts = {key(item): item for item in instances if kind(item) == "assigned"}
    for grant in list(graph.grants.values()):
        found = (grant.principal_id, grant.resource_id)
        if grant.mechanism != Mechanism.DIRECTORY_ROLE or not grant.standing:
            continue
        if found in ends:
            graph.grants[grant.id] = replace(grant, standing=False, pim="activated", ends=ends[found])
        elif (age := connectors.days_since(starts.get(found, {}).get("startDateTime"))) is not None:
            schedule_id = str(starts[found].get("roleAssignmentScheduleId") or "")
            graph.grants[grant.id] = replace(grant, created_days_ago=age, schedule_id=schedule_id)
        elif found in starts:
            graph.grants[grant.id] = replace(grant, outside_pim=True)


def _read_role_dates(graph: TrustGraph, token: str) -> None:
    """Find in the audit log when a role that has no date was assigned, and who assigned it.

    The log keeps 7 days on a free tenant and 30 on a paid one. A role it does not
    show was assigned before that, or minutes ago. If the log was not read, the role may be new.
    The same role can be given, removed, and given again, so only what follows the last removal counts.
    """

    undated: dict[tuple[str, str], list[Grant]] = {}
    for grant in graph.grants.values():
        if grant.mechanism == Mechanism.DIRECTORY_ROLE and grant.standing and grant.created_days_ago is None:
            undated.setdefault((grant.principal_id.lower(), grant.role_definition_id.lower()), []).append(grant)
    if not undated:
        return
    events, complete = _role_events(token, _ROLE_ADDED)
    removals, removals_read = _role_events(token, _ROLE_REMOVED)
    complete = complete and removals_read
    for (principal_id, role_id), grants in undated.items():
        for grant in grants:
            scoped = bool(role_scope(grant))
            others = [bool(role_scope(item)) for item in grants if item.id != grant.id]
            held = _scope_id(role_scope(grant))
            elsewhere = {_scope_id(role_scope(item)) for item in grants if item.id != grant.id} - {""}

            def mine(rows: list[dict]) -> list[tuple[datetime, dict]]:
                return [
                    (when, event)
                    for event in rows
                    if event.get("activityDisplayName") not in (_WIDE_ONLY if scoped else _SCOPED_ONLY)
                    and _in_scope(event, held, elsewhere)
                    and _adds_role(graph, event, principal_id, role_id, grant)
                    and (when := connectors.read_time(event.get("activityDateTime"))) is not None
                ]

            found, gone = mine(events), [when for when, _ in mine(removals)]
            if gone:
                found = [(when, event) for when, event in found if when > max(gone)]
            # An event that names this scope is about this assignment. Without one, two assignments of one role are
            # told apart only when one covers the whole directory and the activity says which kind it was.
            exact = [(when, event) for when, event in found if _names(event, held)]
            sure = exact or ([] if scoped in others else found)
            if others and not exact:
                sure = [(when, event) for when, event in sure if event.get("activityDisplayName") in _WIDE_ONLY | _SCOPED_ONLY]
            if sure and removals_read:
                latest = max(when for when, _ in sure)
                by_id, by_name = _assigner(graph, [event for when, event in sure if latest - when <= _SAME_CHANGE])
                graph.grants[grant.id] = replace(
                    grant,
                    created_days_ago=connectors.days_since(latest.isoformat()),
                    assigned_by_id=by_id,
                    assigned_by_name=by_name,
                    assigner_unread=not by_name,
                )
            elif found or gone or not complete:
                # A role held after its last removal was given again, and that event has not arrived.
                graph.grants[grant.id] = replace(grant, start_unread=True)
    if not complete:
        _unread(graph, ROLE_DATES_UNREAD)


def _assigner(graph: TrustGraph, events: list[dict]) -> tuple[str, str]:
    """Who made the change, as a map id and a name. PIM and the directory can each log the same change.

    The directory made the change, or someone asked PIM for it, so those events come first, starting with
    the latest. When a role starts later, PIM signs the completed event itself. PIM did not decide that.
    """

    named = ("", "")
    latest = sorted(events, key=lambda item: str(item.get("activityDateTime") or ""), reverse=True)
    for event in sorted(latest, key=lambda item: _is_reported(str(item.get("activityDisplayName") or ""))):
        if _by_pim(graph, event):
            continue
        starter = event.get("initiatedBy")
        found = _identity(graph, starter if isinstance(starter, dict) else {})
        if found[0]:
            return found
        named = named if named[1] else found
    return named


def _is_reported(activity: str) -> bool:
    return "outside of PIM" in activity or "in PIM completed" in activity


def _by_pim(graph: TrustGraph, event: dict) -> bool:
    """True when PIM itself made the change. Anyone can take PIM's name, and a deleted application keeps it in the log.

    MS-PIM is on the map as a Microsoft application, so its id has to match. "Azure AD PIM" is not on the map.
    PIM signs only completed events that way, in its own log.
    """

    starter = event.get("initiatedBy")
    found, name = _identity(graph, starter if isinstance(starter, dict) else {})
    if found:
        return graph.principal(found).microsoft and graph.principal(found).name in _PIM_NAMES
    return (
        name in _PIM_NAMES
        and str(event.get("loggedByService") or "") == "PIM"
        and "in PIM completed" in str(event.get("activityDisplayName") or "")
    )


def _identity(graph: TrustGraph, raw: dict) -> tuple[str, str]:
    """Match an identity to the map by id. Anyone can choose a display name, so a name alone is not a match."""

    user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
    app = raw.get("app") if isinstance(raw.get("app"), dict) else {}
    ids = {str(value).lower() for value in (user.get("id"), app.get("servicePrincipalId")) if value}
    app_ids = {str(value).lower() for value in (app.get("appId"),) if value}
    for principal in graph.principals.values():
        if principal.id.lower() in ids or (principal.app_id and principal.app_id in app_ids):
            return principal.id, principal.name
    names = (user.get("displayName"), user.get("userPrincipalName"), app.get("displayName"), user.get("id"), app.get("appId"))
    return "", next((str(name) for name in names if name), "")


def _read_pim_assigners(graph: TrustGraph, token: str) -> None:
    """Find in the audit log who assigned a role through PIM.

    PIM's own request lists would say it too. Reading them needs a write permission, and without it
    Graph returns an empty list instead of an error, so the map does not use them.

    Each event carries the id of the request, and PIM uses that id for the schedule it creates. So an earlier
    assignment of the same role, or the same role on another application, is not taken for this one.
    """

    complete = True
    for wanted, activities in _PIM_ADDED.items():
        # An older assignment has left the log, so there is nothing to look for.
        recent = [
            grant
            for grant in graph.grants.values()
            if grant.mechanism == Mechanism.DIRECTORY_ROLE
            and grant.pim == wanted
            and not grant.outside_pim
            and not grant.assigned_by_name
            and grant.created_days_ago is not None
            and grant.created_days_ago <= LOG_DAYS
        ]
        if not recent:
            continue
        events, read = _role_events(token, activities)
        complete = complete and read
        by_request: dict[str, list[dict]] = {}
        for event in events:
            if str(event.get("result") or "success").lower() == "success":
                by_request.setdefault(_request_id(event), []).append(event)
        for grant in recent:
            asked = by_request.get(grant.schedule_id.lower(), []) if grant.schedule_id else []
            by_id, by_name = _assigner(graph, asked)
            graph.grants[grant.id] = replace(
                grant, assigned_by_id=by_id, assigned_by_name=by_name, assigner_unread=not by_name
            )
    if not complete:
        _unread(graph, ROLE_ASSIGNERS_UNREAD)


def _request_id(event: dict) -> str:
    for item in event.get("additionalDetails") or []:
        if isinstance(item, dict) and str(item.get("key") or "").lower() == "roleassignmentrequestid":
            return str(item.get("value") or "").lower()
    return ""


def _role_events(token: str, activities: tuple[str, ...]) -> tuple[list[dict], bool]:
    """The audit log events for these activities, and whether all of them were read."""

    events: list[dict] = []
    complete = True
    for activity in activities:
        query = urllib.parse.quote(f"activityDisplayName eq '{activity}'")
        try:
            events += connectors._graph_list(token, f"/auditLogs/directoryAudits?$filter={query}")
        except ConnectorError:
            complete = False
    return events, complete


def _scope_id(scope: str) -> str:
    return scope.rstrip("/").rpartition("/")[2].lower()


def _event_scope(event: dict) -> tuple[str, str]:
    """What an event limits the role to: a kind and an id. Both are empty when it does not say.

    Entra writes this in three ways. An application is Application_<id>, or DirectoryObject_<id> on a removal.
    A custom role has [AuthorizationScope Type=Tenant, Id=<id>, ...]. The type says Tenant even for one
    application, so only the id counts, and it is empty for the whole tenant. An administrative unit is a target.
    """

    targets = [target for target in event.get("targetResources") or [] if isinstance(target, dict)]
    for target in targets:
        for change in target.get("modifiedProperties") or []:
            if not isinstance(change, dict) or change.get("displayName") != "RoleAssignment.Scope":
                continue
            value = _changed(change).lower()
            if "authorizationscope" in value:
                found = re.search(r"\bid=([^,\]]*)", value)
                if found is None:
                    continue
                return ("object", found[1].strip()) if found[1].strip() else ("tenant", "")
            kind, _, object_id = value.rpartition("_")
            if kind and object_id:
                return kind, object_id
    for target in targets:
        if str(target.get("type") or "").lower() == "administrativeunit" and target.get("id"):
            return "administrativeunit", str(target["id"]).lower()
    return "", ""


def _names(event: dict, held: str) -> bool:
    """True when an event says it is about exactly this scope."""

    kind, found = _event_scope(event)
    return found == held if held else kind == "tenant"


def _in_scope(event: dict, held: str, elsewhere: set[str]) -> bool:
    """False when an event names a scope other than the one held."""

    kind, found = _event_scope(event)
    if not kind:
        return True
    if held:
        return found == held
    # The role covers the whole directory. DirectoryObject is the one kind not known to rule that out.
    return kind == "tenant" or (kind == "directoryobject" and found not in elsewhere)


def _changed(change: dict) -> str:
    """The value an event set. A removal has only the old one."""

    return str(change.get("newValue") or "").strip('"') or str(change.get("oldValue") or "").strip('"')


def _adds_role(graph: TrustGraph, event: dict, principal_id: str, role_id: str, grant: Grant) -> bool:
    """True when an audit event gave this principal this role, or took it away."""

    if str(event.get("result") or "success").lower() != "success":
        return False
    if grant.outside_pim and _by_pim(graph, event):
        # PIM turned on an activation. That is not when the direct assignment was made.
        return False
    ids: set[str] = set()
    named: set[str] = set()
    for target in event.get("targetResources") or []:
        if not isinstance(target, dict):
            continue
        ids.add(str(target.get("id") or "").lower())
        if str(target.get("type") or "").lower() == "role":
            named.add(str(target.get("displayName") or ""))
        for change in target.get("modifiedProperties") or []:
            if isinstance(change, dict) and str(change.get("displayName") or "").startswith(("Role.", "RoleDefinition.")):
                value = _changed(change)
                named.add(value)
                ids.add(value.lower())
    return principal_id in ids and (role_id in ids or grant.permission in named)


def read_conditional_access(graph: TrustGraph, token: str) -> None:
    """Read the policies behind each authentication context that a PIM role uses.

    Nothing is read when no role uses a context. If the read fails,
    access_policies stays None and the context does not count as a control.

    A policy can include or exclude a group, so who can change that group is
    read too. That can add a PIM step with its own context, so this repeats
    until no new group appears.
    """

    if not any(grant.pim and grant.activation_context for grant in graph.grants.values()):
        return
    try:
        raw = connectors._graph_list(token, "/identity/conditionalAccess/policies")
    except ConnectorError:
        return
    targeting = [policy for policy in (access_policy(item) for item in raw) if policy is not None]
    while True:
        grants = [grant for grant in graph.grants.values() if grant.pim and grant.activation_context]
        contexts = {grant.activation_context.lower() for grant in grants}
        policies = tuple(policy for policy in targeting if contexts & {item.lower() for item in policy.contexts})
        graph.access_policies = policies
        named = policy_groups(policies)
        new = [group_id for group_id in named if group_id not in graph.principals]
        if not new:
            break
        known = {item.id for item in graph.principals.values() if item.kind == PrincipalKind.GROUP}
        for group_id in new:
            graph.add_principal(
                Principal(id=group_id, name=group_id, kind=PrincipalKind.GROUP, members_read=False)
            )
        read_groups(graph, token, known)
    groups = {group_id.lower() for group_id in named}
    if not groups:
        return
    people: set[str] = set()
    for grant in grants:
        holder = graph.principals[grant.principal_id]
        if holder.kind == PrincipalKind.GROUP:
            people.update(person.id for person, _ in ways_into(graph, holder.id))
        else:
            people.add(holder.id)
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


def read_groups(graph: TrustGraph, token: str, known: set[str] | frozenset[str] = frozenset()) -> None:
    """Read each group that holds access: its members, its owners, and who PIM lets join or own it.

    A group nested inside it, or eligible to join it, is another way in, so
    those groups are read until no new one appears. `known` groups were read before.
    """

    activated: dict[str, set[str]] = {}
    done: set[str] = set(known)
    while waiting := [
        item.id for item in graph.principals.values() if item.kind == PrincipalKind.GROUP and item.id not in done
    ]:
        connectors.read_group_members(graph, token)
        for group_id in waiting:
            done.add(group_id)
            if graph.principals[group_id].members_read:
                activated[group_id] = _read_group_access(graph, token, group_id)
    _drop_activated_members(graph, token, activated)
    for group_id in done - known:
        steps = [
            grant
            for grant in graph.grants.values()
            if grant.pim and is_step(grant) and step_group(grant) == group_id
        ]
        if steps:
            _apply_settings(graph, token, steps, _settings_path(group_id, "Group"))


def _read_group_access(graph: TrustGraph, token: str, group_id: str) -> set[str]:
    """Add the group's owners and PIM steps. Return the members who are in it only by activation."""

    group = graph.principals[group_id]
    if group.fixed_membership:
        # An owner cannot add a member here, and PIM for Groups does not support these groups.
        return set()
    unread: list[str] = []
    query = "?$filter=" + urllib.parse.quote(f"groupId eq '{group_id}'") + "&$expand=principal"
    try:
        eligible = connectors._graph_list(token, f"{_GROUP_PIM}/eligibilityScheduleInstances{query}")
    except ConnectorError:
        eligible = []
        unread.append(GROUP_ELIGIBLE_UNREAD)
    try:
        instances = connectors._graph_list(token, f"{_GROUP_PIM}/assignmentScheduleInstances{query}")
    except ConnectorError:
        instances = []
        _unread(graph, f"PIM activations for the group {group.name}")
    try:
        owners = connectors._graph_list(token, f"/groups/{group_id}/owners?$select=id,displayName,userType")
    except ConnectorError:
        owners = []
        unread.append(GROUP_OWNERS_UNREAD)
    apps = _read_applications(token, f"/groups/{group_id}/transitiveMembers")
    if apps is None:
        unread.append(GROUP_APP_MEMBERS_UNREAD)
    _add_application_members(graph, group_id, apps or [])
    app_owners = _read_applications(token, f"/groups/{group_id}/owners")
    if app_owners is None:
        unread.append(GROUP_APP_OWNERS_UNREAD)
    owners = owners + (app_owners or [])

    def key(item: dict) -> tuple[str, str]:
        return str(item.get("principalId") or ""), str(item.get("accessId") or "").lower()

    def kind(item: dict) -> str:
        return str(item.get("assignmentType") or "").lower()

    assigned = {key(item) for item in instances if kind(item) == "assigned"}
    active = {key(item): item for item in instances if kind(item) == "activated" and key(item) not in assigned}
    resolved = []
    for item in eligible:
        ends = str(item.get("endDateTime") or "")
        resolved.append(_add_step(graph, group_id, *key(item), item.get("principal"), "eligible", ends))
    for (person_id, access), item in active.items():
        ends = str(item.get("endDateTime") or "")
        resolved.append(_add_step(graph, group_id, person_id, access, item.get("principal"), "activated", ends))
    for item in owners:
        owner_id = str(item.get("id") or "")
        if (owner_id, "owner") not in active:
            resolved.append(_add_step(graph, group_id, owner_id, "owner", item))
    if not all(resolved):
        unread.append(GROUP_UNRESOLVED)
    graph.principals[group_id] = replace(graph.principals[group_id], access_unread=tuple(unread))
    return {person_id for person_id, access in active if access == "member"}


def _read_applications(token: str, path: str) -> list[dict] | None:
    """The applications in a group's member or owner list, or None when the read failed.

    Graph v1.0 leaves service principals out of both lists and does not say so.
    Microsoft's documented workaround is the beta endpoint.
    """

    try:
        rows = connectors._graph_list(token, f"{path}?$select=id,displayName", version="beta")
    except ConnectorError:
        return None
    kinds = (".serviceprincipal", ".agentidentity")
    return [row for row in rows if str(row.get("@odata.type") or "").lower().endswith(kinds)]


def _add_application_members(graph: TrustGraph, group_id: str, rows: list[dict]) -> None:
    found = [str(row.get("id") or "") for row in rows if _known_or_added(graph, row)]
    group = graph.principals[group_id]
    graph.principals[group_id] = replace(
        group, member_ids=tuple(dict.fromkeys((*group.member_ids, *found)))
    )


def _known_or_added(graph: TrustGraph, row: dict) -> bool:
    principal_id = str(row.get("id") or "")
    return bool(principal_id) and (principal_id in graph.principals or _add_holder(graph, principal_id, row))


def _add_step(
    graph: TrustGraph, group_id: str, principal_id: str, access: str, raw: object, pim: str = "", ends: str = ""
) -> bool:
    """Add one way into the group. False when the map cannot tell who holds it."""

    permission = _ACCESS.get(access)
    if permission is None or not principal_id:
        return False
    if principal_id not in graph.principals and not _add_holder(graph, principal_id, raw):
        kind = str(raw.get("@odata.type") or "").lower() if isinstance(raw, dict) else ""
        return kind.endswith(".device")
    if graph.principals[principal_id].kind not in PEOPLE | APPS | {PrincipalKind.GROUP}:
        return True
    grant_id = f"group-{pim or 'active'}-{access}/{group_id}/{principal_id}"
    if grant_id in graph.grants:
        return True
    resource_id = group_resource(group_id)
    if resource_id not in graph.resources:
        graph.add_resource(
            Resource(resource_id, graph.principals[group_id].name, ResourceKind.GROUP, Sensitivity.MODERATE)
        )
    graph.add_grant(
        Grant(
            grant_id,
            principal_id,
            resource_id,
            permission,
            Mechanism.GROUP,
            standing=not pim,
            pim=pim,
            ends=ends,
            role_definition_id=access,
        )
    )
    return True


def _drop_activated_members(graph: TrustGraph, token: str, activated: dict[str, set[str]]) -> None:
    """Take a person who is in a group only by activation off its active members.

    Graph lists them as members until the activation ends. A group above it
    lists them too, so its direct members decide whether they belong there anyway.
    """

    direct: dict[str, set[str]] = {}

    def members_of(group_id: str) -> set[str]:
        if group_id not in direct:
            rows = connectors._graph_list(token, f"/groups/{group_id}/members?$select=id")
            direct[group_id] = {str(row.get("id") or "") for row in rows}
        return direct[group_id]

    for group_id in activated:
        group = graph.principals[group_id]
        inside = (group_id, *group.nested_ids)
        gone = {person for item in inside for person in activated.get(item, ())} & set(group.member_ids)
        if not gone:
            continue
        keep: set[str] = set()
        if group.nested_ids:
            try:
                keep = {person for item in inside for person in members_of(item) - activated.get(item, set())}
            except ConnectorError:
                continue
        graph.principals[group_id] = replace(
            group, member_ids=tuple(item for item in group.member_ids if item not in gone or item in keep)
        )


def _unread(graph: TrustGraph, *items: str) -> None:
    graph.unread = tuple(dict.fromkeys(graph.unread + items))


def _add_role(
    graph: TrustGraph,
    item: dict,
    names: dict[str, str],
    powers: dict[str, tuple[str, ...] | None],
    pim: str = "",
) -> None:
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
            created_days_ago=connectors.days_since(item.get("startDateTime")),
            schedule_id=str(item.get("roleEligibilityScheduleId") or "") if pim else "",
            role_definition_id=role_id,
            powers=powers.get(role_id.lower()),
        )
    )


def _add_holder(graph: TrustGraph, principal_id: str, raw: object) -> bool:
    """Add a group, a person, or an application that is not on the map yet."""

    details = raw if isinstance(raw, dict) else {}
    kind = str(details.get("@odata.type") or "").lower()
    name = str(details.get("displayName") or principal_id)
    if kind.endswith(".group"):
        graph.add_principal(Principal(id=principal_id, name=name, kind=PrincipalKind.GROUP, members_read=False))
        return True
    if kind.endswith((".serviceprincipal", ".agentidentity")):
        graph.add_principal(Principal(id=principal_id, name=name, kind=PrincipalKind.SERVICE_PRINCIPAL))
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
    _apply_settings(graph, token, grants, _settings_path("/", "DirectoryRole"))


def _apply_settings(graph: TrustGraph, token: str, grants: list[Grant], path: str) -> None:
    """Set what PIM asks for on each grant. A failed read leaves activation_read False."""

    try:
        rows = connectors._graph_list(token, path)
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
