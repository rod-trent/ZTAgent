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
from datetime import datetime, timezone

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

        from ztagent.entra import read_catalogs, read_conditional_access, read_directory_roles, read_groups

        token = _graph_token()
        read_directory_roles(graph, token)
        read_catalogs(graph, token)
        if azure_configured():
            read_azure(graph)
        read_groups(graph, token)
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
    for user in _graph_list(token, "/users?$select=id,displayName,userType,isManagementRestricted"):
        kind = PrincipalKind.GUEST if str(user.get("userType", "")).lower() == "guest" else PrincipalKind.HUMAN
        graph.add_principal(
            Principal(
                id=str(user["id"]),
                name=str(user.get("displayName") or user["id"]),
                kind=kind,
                locks=("restricted",) if user.get("isManagementRestricted") else (),
            )
        )
    owners: dict[str, list[str]] = {}
    app_ids: dict[str, str] = {}
    for item in _graph_list(
        token,
        "/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,alternativeNames,appRoles,appOwnerOrganizationId",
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
                app_roles=_other_api_roles(item),
                microsoft=str(item.get("appOwnerOrganizationId") or "").lower() in _MICROSOFT_TENANTS,
                app_id=str(item.get("appId") or "").lower(),
            )
        )
        if kind == PrincipalKind.SERVICE_PRINCIPAL and item.get("appId"):
            app_ids[principal_id] = str(item["appId"]).lower()
        rows = _graph_list(token, f"/servicePrincipals/{principal_id}/owners?$select=id")
        owners[principal_id] = [str(owner.get("id", "")) for owner in rows]
    # An application can own one that Graph listed before it, so owners are matched once all are on the map.
    for principal_id, found in owners.items():
        owner_ids = tuple(dict.fromkeys(owner_id for owner_id in found if owner_id in graph.principals))
        if owner_ids:
            graph.principals[principal_id] = replace(
                graph.principals[principal_id], owner_id=owner_ids[0], owner_ids=owner_ids
            )
    _read_ages(graph, token)
    _read_registrations(graph, token, app_ids)
    _read_app_roles(graph, token)
    return graph


def _now() -> datetime:
    return datetime.now(timezone.utc)


def days_since(value: object) -> int | None:
    """Whole days since a Graph or Azure timestamp, or None when it is missing or not a real date."""

    found = read_time(value)
    return None if found is None else max((_now() - found).days, 0)


def read_time(value: object) -> datetime | None:
    try:
        found = datetime.fromisoformat(str(value or ""))
    except ValueError:
        return None
    if found.year < 2000:
        return None
    return found if found.tzinfo else found.replace(tzinfo=timezone.utc)


def _read_ages(graph: TrustGraph, token: str) -> None:
    """Read when each application was added to the tenant.

    Graph returns this date for a service principal and does not document it, so
    it is read on its own. A refusal leaves the age unknown and the rest of the map intact.
    """

    try:
        rows = _graph_list(token, "/servicePrincipals?$select=id,createdDateTime")
    except ConnectorError:
        rows = []
    for row in rows:
        principal = graph.principals.get(str(row.get("id") or ""))
        if principal is not None:
            graph.principals[principal.id] = replace(principal, created_days_ago=days_since(row.get("createdDateTime")))


def _secret_age(row: dict) -> int | None:
    """The age of the oldest client secret on an app registration that has not expired."""

    ages = []
    for item in row.get("passwordCredentials") or []:
        if not isinstance(item, dict):
            continue
        try:
            ends = datetime.fromisoformat(str(item.get("endDateTime") or ""))
        except ValueError:
            ends = None
        if ends is not None and (ends if ends.tzinfo else ends.replace(tzinfo=timezone.utc)) <= _now():
            continue
        ages.append(days_since(item.get("startDateTime")))
    return max((age for age in ages if age is not None), default=None)


# The tenants that Microsoft registers its own applications in, from its list of first-party applications.
_MICROSOFT_TENANTS = frozenset({"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"})
REGISTRATIONS_UNREAD = "App registrations and their owners"
AGENTS_UNREAD = "Agent identity blueprints"
REGISTRATION_OWNERS_UNREAD = "the owners of its app registration"
# Microsoft Graph, and the retired Azure AD Graph. Only a permission that is ranked on its own can assign their app roles.
_GRAPH_APP_IDS = frozenset({"00000003-0000-0000-c000-000000000000", "00000002-0000-0000-c000-000000000000"})


def _other_api_roles(item: dict) -> tuple[str, ...]:
    """The application permissions an API exposes, unless the API is Microsoft Graph."""

    if str(item.get("appId") or "").lower() in _GRAPH_APP_IDS:
        return ()
    return tuple(
        str(role.get("value"))
        for role in item.get("appRoles") or []
        if isinstance(role, dict)
        and role.get("value")
        and role.get("isEnabled") is not False
        and "Application" in (role.get("allowedMemberTypes") or [])
    )


def locks_credentials(raw: object) -> bool:
    """True when an app instance lock stops new sign-in credentials on the service principal."""

    lock = raw if isinstance(raw, dict) else {}
    return bool(lock.get("isEnabled")) and bool(lock.get("allProperties") or lock.get("credentialsWithUsageVerify"))


def _read_registrations(graph: TrustGraph, token: str, app_ids: dict[str, str]) -> None:
    """Match each service principal with its app registration, its owners, and its credential lock.

    An owner of the registration can add a credential to it, and the lock covers
    only the service principal. An agent identity has no credential of its own. It
    signs in with the credentials of its blueprint, which is a registration too.
    """

    if not app_ids:
        return
    blueprints: dict[str, str] = {}
    try:
        rows = _graph_list(token, "/servicePrincipals/microsoft.graph.agentIdentity?$select=id,agentIdentityBlueprintId")
        blueprints = {str(row.get("id") or ""): str(row.get("agentIdentityBlueprintId") or "").lower() for row in rows}
    except ConnectorError:
        graph.unread = (*graph.unread, AGENTS_UNREAD)
    try:
        rows = _graph_list(
            token,
            "/applications?$select=id,appId,displayName,createdDateTime,passwordCredentials,"
            "servicePrincipalLockConfiguration",
        )
    except ConnectorError:
        graph.unread = (*graph.unread, REGISTRATIONS_UNREAD)
        rows = None
    registered = {str(row.get("appId") or "").lower(): row for row in rows or []}
    owners: dict[str, tuple[str, ...] | None] = {}
    for principal_id, app_id in app_ids.items():
        agent = principal_id in blueprints
        locks = ["agent"] if agent else []
        row = registered.get(blueprints[principal_id] if agent else app_id)
        found: tuple[str, ...] | None = ()
        registration_id = ""
        if row is not None:
            registration_id = str(row.get("id") or "")
            if registration_id not in owners:
                owners[registration_id] = _registration_owners(graph, token, registration_id)
            found = owners[registration_id]
            if locks_credentials(row.get("servicePrincipalLockConfiguration")):
                locks.append("credentials")
        elif rows is not None:
            locks.append("elsewhere")
        principal = graph.principals[principal_id]
        created = principal.created_days_ago
        graph.principals[principal_id] = replace(
            principal,
            # Without its own date, an application is about as old as its registration here.
            created_days_ago=days_since((row or {}).get("createdDateTime")) if created is None and not agent else created,
            secret_age_days=_secret_age(row or {}),
            registration_id=registration_id,
            registration_owner_ids=found or (),
            access_unread=(REGISTRATION_OWNERS_UNREAD,) if found is None else (),
            locks=tuple(locks),
        )


def _registration_owners(graph: TrustGraph, token: str, registration_id: str) -> tuple[str, ...] | None:
    try:
        rows = _graph_list(token, f"/applications/{registration_id}/owners?$select=id")
    except ConnectorError:
        return None
    found = (str(row.get("id") or "") for row in rows)
    return tuple(dict.fromkeys(owner_id for owner_id in found if owner_id in graph.principals))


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
                    created_days_ago=days_since(assignment.get("createdDateTime")),
                )
            )


_GROUP_FIELDS = "id,displayName,groupTypes,onPremisesSyncEnabled,isAssignableToRole,isManagementRestricted"


def read_group_members(graph: TrustGraph, token: str) -> None:
    """Read every member of each group that holds Azure access or an Entra role, including nested groups."""

    for group in list(graph.principals.values()):
        if group.kind != PrincipalKind.GROUP or group.members_read:
            continue
        try:
            details = _graph_get(token, f"/groups/{group.id}?$select={_GROUP_FIELDS}")
            members = _graph_list(
                token,
                f"/groups/{group.id}/transitiveMembers?$select=id,displayName,userType",
            )
        except ConnectorError:
            continue
        apply_group_members(graph, group.id, str(details.get("displayName") or ""), members, locks=group_locks(details))


def group_locks(details: dict) -> tuple[str, ...]:
    """What limits who can change the group's members, from its Graph properties."""

    found = {
        "synced": details.get("onPremisesSyncEnabled"),
        "dynamic": "DynamicMembership" in (details.get("groupTypes") or []),
        "role_assignable": details.get("isAssignableToRole"),
        "restricted": details.get("isManagementRestricted"),
        "unified": "Unified" in (details.get("groupTypes") or []),
    }
    return tuple(name for name, value in found.items() if value)


def apply_group_members(
    graph: TrustGraph, group_id: str, name: str, members: list[dict], *, locks: tuple[str, ...] = ()
) -> None:
    """Record a group's members. A user who is not on the map yet is added as a person.

    A nested group goes on the map too, because a person can be eligible to join it.
    """

    member_ids: list[str] = []
    nested_ids: list[str] = []
    for member in members:
        member_id = str(member.get("id") or "")
        if not member_id:
            continue
        kind = str(member.get("@odata.type") or "").lower()
        if member_id not in graph.principals:
            if kind.endswith("group"):
                graph.add_principal(
                    Principal(
                        id=member_id,
                        name=str(member.get("displayName") or member_id),
                        kind=PrincipalKind.GROUP,
                        members_read=False,
                    )
                )
                nested_ids.append(member_id)
                continue
            if kind.endswith("serviceprincipal"):
                graph.add_principal(
                    Principal(
                        id=member_id,
                        name=str(member.get("displayName") or member_id),
                        kind=PrincipalKind.SERVICE_PRINCIPAL,
                    )
                )
                member_ids.append(member_id)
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
        found = nested_ids if graph.principals[member_id].kind == PrincipalKind.GROUP else member_ids
        if member_id not in found and member_id != group_id:
            found.append(member_id)
    group = graph.principals[group_id]
    graph.principals[group_id] = replace(
        group,
        name=name or group.name,
        members_read=True,
        member_ids=tuple(member_ids),
        nested_ids=tuple(nested_ids),
        fixed_membership=bool({"synced", "dynamic"} & set(locks)),
        locks=locks,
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


def _graph_list(token: str, path: str, version: str = "v1.0") -> list[dict]:
    url = f"https://graph.microsoft.com/{version}{path}"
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
