"""Gap rules for AI and non-human access.

Each rule returns a recommendation. Disposition comes from the charter in
policy.py: expired and cold paths are auto, live paths are approve, missing
owners inside the grace window are watch.
"""

from __future__ import annotations

import re
from typing import Callable

from ztagent.conditional import ContextCheck, context_check, policy_groups
from ztagent.groups import (
    APPS,
    CANNOT_ACTIVATE,
    OWNER,
    PEOPLE,
    Route,
    gets_through_group,
    guards_everyone,
    has_active_person,
    is_step,
    is_writer,
    joined_only_through_steps,
    opens,
    remembered,
    role_scope,
    routes,
    scope_unread,
    step_group,
    unchanged,
    unread_ways,
    ways_into,
)
from ztagent.models import (
    Disposition,
    Grant,
    Mechanism,
    Principal,
    PrincipalKind,
    Resource,
    ResourceKind,
    RuleHit,
    Sensitivity,
    TrustGraph,
)
from ztagent.policy import (
    COLD_DAYS,
    CREDENTIAL_POWERS,
    DATA_APP_ROLES,
    ELIGIBILITY_WRITER,
    OWNER_GRACE_DAYS,
    PRIVILEGED_ROLES,
    RESETS,
    ROLE_WRITERS,
    SECRET_MAX_DAYS,
    SETTING_POWERS,
    TIER_ZERO,
    USER_POWERS,
    DRIFT_DAYS,
    is_broad,
    is_cold,
    is_privileged,
)

SENSITIVE = frozenset({Sensitivity.HIGH, Sensitivity.CRITICAL})
NHI_KINDS = frozenset(
    {
        PrincipalKind.SERVICE_PRINCIPAL,
        PrincipalKind.WORKLOAD,
        PrincipalKind.AI_AGENT,
    }
)
ATTESTATION_KINDS = frozenset(
    {
        PrincipalKind.HUMAN,
        PrincipalKind.GUEST,
        PrincipalKind.DEVICE,
        PrincipalKind.WORKLOAD,
    }
)
BROAD_MECHANISMS = frozenset(
    {
        Mechanism.OAUTH_CONSENT,
        Mechanism.AGENT_TOOL,
        Mechanism.SHARE,
        Mechanism.DELEGATED_USER,
    }
)
CREDENTIAL_KINDS = frozenset(
    {
        PrincipalKind.SERVICE_PRINCIPAL,
        PrincipalKind.WORKLOAD,
        PrincipalKind.AI_AGENT,
    }
)
# A credential lets the caller act as the app. Delegated user grants do not.
APP_CREDENTIAL_MECHANISMS = frozenset(
    {
        Mechanism.OAUTH_CONSENT,
        Mechanism.AGENT_TOOL,
        Mechanism.DIRECTORY_ROLE,
    }
)

# A person accepts these. They stay on the ranking until a later map reads what is missing.
UNREAD_RULES = frozenset(
    {
        "managed_identity_host_unread",
        "managed_identity_rbac_unread",
        "managed_identity_group_unread",
        "role_group_unread",
    }
)


def evaluate(graph: TrustGraph) -> list[RuleHit]:
    with unchanged(graph):
        return _evaluate(graph)


def _evaluate(graph: TrustGraph) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for grant in graph.grants.values():
        principal = graph.principal(grant.principal_id)
        resource = graph.resource(grant.resource_id)
        delegation = _agent_as_human(principal, grant, resource)
        fresh = _fresh_broad_agent_tool(principal, grant, resource)
        if delegation is not None:
            hits.append(delegation)
        if fresh is not None:
            hits.append(fresh)
        # Delegation and a brand-new broad tool already name the grant.
        # So does a permission that hands out Entra roles. The broader consent rule covers the rest.
        assigns = _permission_to_role(principal, grant, resource)
        if assigns is not None:
            hits.append(assigns)
        if delegation is None and fresh is None and assigns is None:
            broad = _broad_data_consent(principal, grant, resource)
            if broad is not None:
                hits.append(broad)
        standing = _standing_privileged_role(graph, principal, grant, resource)
        if standing is not None:
            hits.append(standing)
        unguarded = _unguarded_activation(graph, principal, grant, resource)
        if unguarded is not None:
            hits.append(unguarded)
        hits.extend(_group_path_to_role(graph, principal, grant, resource))
        unknown = _role_group_unread(graph, principal, grant, resource)
        if unknown is not None:
            hits.append(unknown)
        expired = _expired_exception(principal, grant, resource)
        if expired is not None:
            hits.append(expired)
        unattested = _unattested_sensitive_access(principal, grant, resource)
        if unattested is not None:
            hits.append(unattested)

    for principal in graph.principals.values():
        stale = _stale_secret(graph, principal)
        if stale is not None:
            hits.append(stale)
        unowned = _unowned_principal(graph, principal)
        if unowned is not None:
            hits.append(unowned)
        hits.extend(_owner_can_add_credential(graph, principal))
        hits.extend(_managed_identity_use(graph, principal))
        hits.extend(_managed_identity_attach(graph, principal))
        hits.extend(_managed_identity_group_unread(graph, principal))
        unread = _managed_identity_unread(graph, principal)
        if unread is not None:
            hits.append(unread)
    return _with_group_permissions(graph, _with_takeovers(graph, hits))


def accountable(principal: Principal) -> bool:
    """True when a person is named for this non-human.

    An AI agent is accountable when it has a sponsor or an owner. A sponsor
    cannot add credentials. Other non-humans are accountable through an owner.
    Microsoft answers for the applications it publishes, such as Microsoft Graph.
    """

    if principal.microsoft:
        return True
    if principal.kind == PrincipalKind.AI_AGENT:
        return principal.sponsor_id is not None or bool(graph_owners(principal))
    return bool(graph_owners(principal))


def graph_owners(principal: Principal) -> tuple[str, ...]:
    """The owners of the service principal, then the owners of its app registration."""

    return tuple(dict.fromkeys((*_instance_owners(principal), *principal.registration_owner_ids)))


def _instance_owners(principal: Principal) -> tuple[str, ...]:
    return principal.owner_ids or ((principal.owner_id,) if principal.owner_id else ())


def credential_owners(principal: Principal) -> tuple[str, ...]:
    """The owners who can add a credential.

    An app instance lock protects the service principal, so an owner of only that
    cannot add one. An owner of the app registration still can. An agent identity
    signs in with its blueprint's credentials, so only the blueprint's owners count.
    """

    if {"credentials", "agent"} & set(principal.locks):
        return principal.registration_owner_ids
    return graph_owners(principal)


def graph_hosts(principal: Principal) -> tuple[str, ...]:
    if principal.host_resource_ids:
        return principal.host_resource_ids
    if principal.host_resource_id:
        return (principal.host_resource_id,)
    return ()


def proposed_person(graph: TrustGraph) -> Principal | None:
    """The human the estate already relies on for ownership or sponsorship, or None when it relies on nobody."""

    return remembered(graph, "proposed person", lambda: _find_proposed_person(graph))


def _find_proposed_person(graph: TrustGraph) -> Principal | None:
    named: dict[str, int] = {}
    for item in graph.principals.values():
        for person_id in {*graph_owners(item), item.sponsor_id} - {None}:
            named[person_id] = named.get(person_id, 0) + 1
    humans = [item for item in graph.principals.values() if item.kind == PrincipalKind.HUMAN and item.id in named]
    return max(humans, key=lambda person: (named[person.id], person.id), default=None)


def credential_grant(
    graph: TrustGraph, principal: Principal, beyond: tuple[Grant, ...] = (), deep: bool = True
) -> Grant | None:
    """The hottest grant a stolen app credential could exercise, held directly or through a group.

    `beyond` names grants someone already has, so what those give is left out.
    """

    hosts = graph_hosts(principal)
    return _hottest(
        graph,
        principal,
        [
            grant
            for grant in held_grants(graph, principal)
            if (
                grant.mechanism in APP_CREDENTIAL_MECHANISMS
                # An Azure role on the resource that runs the identity leads nowhere new.
                or (grant.mechanism == Mechanism.GROUP and grant.resource_id not in hosts)
            )
            and not any(_already_holds(graph, grant, item) for item in beyond)
        ],
        deep,
    )


def hottest_grant(graph: TrustGraph, principal: Principal) -> Grant | None:
    return _hottest(graph, principal, held_grants(graph, principal))


def _hottest(graph: TrustGraph, principal: Principal, grants: list[Grant], deep: bool = True) -> Grant | None:
    if not grants:
        return None

    def sort_key(grant: Grant) -> tuple[bool, int, int, bool, str]:
        capable = 1 if is_broad(grant.permission) or is_privileged(grant.permission) else 0
        # A permission that hands out any Entra role outranks what the application holds now.
        assigns = grant.permission in ROLE_WRITERS
        worth = reach(graph, grant, deep).weight
        return (assigns, worth, capable, grant.principal_id == principal.id, grant.id)

    return max(grants, key=sort_key)


def reach(graph: TrustGraph, grant: Grant, deep: bool = True) -> Sensitivity:
    """How sensitive the grant is once it is used to get more access.

    `deep` follows a grant that takes over other applications or people. It is
    off for those, so two of them cannot follow each other forever.
    """

    found = graph.resource(grant.resource_id).sensitivity
    if grant.permission in ROLE_WRITERS or _is_tier_zero(grant):
        return Sensitivity.CRITICAL
    powers = opens(grant)
    if powers == {"packages"} and _catalog_is_critical(graph):
        return Sensitivity.CRITICAL
    if deep and powers:
        worths = [reach(graph, held, deep=False) for _, held in _apps_opened(graph, grant)]
        worths += [worth for _, _, worth in _apis_opened(graph, grant)]
        worths += [reach(graph, held, deep=False) for _, held, _ in _people_opened(graph, grant)]
        worths += [reach(graph, held, deep=False) for _, held, _ in _guards_opened(graph, grant)]
        found = max([found, *worths], key=lambda item: item.weight)
    return found


def _is_tier_zero(grant: Grant) -> bool:
    return grant.mechanism == Mechanism.DIRECTORY_ROLE and grant.permission in TIER_ZERO


def _catalog_is_critical(graph: TrustGraph) -> bool:
    """True when a catalog can hand out something critical, or the map did not read what it holds."""

    if graph.catalog is None:
        return True
    critical = PRIVILEGED_ROLES | {"Microsoft Graph"}
    return any(
        name in critical
        or (item in graph.resources and graph.resources[item].sensitivity == Sensitivity.CRITICAL)
        for item, name in graph.catalog.items()
    )


def _apps_opened(graph: TrustGraph, grant: Grant) -> list[tuple[Principal, Grant]]:
    """The applications the grant can add a credential to, each with the strongest access it holds.

    Azure manages the credentials of a managed identity, so it is not one of them.
    """

    if not opens(grant) & CREDENTIAL_POWERS:
        return []
    return list(remembered(graph, ("apps", grant), lambda: _find_apps_opened(graph, grant)))


def _find_apps_opened(graph: TrustGraph, grant: Grant) -> list[tuple[Principal, Grant]]:
    held: dict[str, list[Grant]] = {}
    tied: set[str] = set()
    for item in graph.grants.values():
        if is_step(item) or is_writer(item):
            tied.add(item.principal_id)
        if not is_step(item) and item.mechanism in APP_CREDENTIAL_MECHANISMS | {Mechanism.GROUP}:
            held.setdefault(item.principal_id, []).append(item)
    for group in graph.principals.values():
        if group.kind == PrincipalKind.GROUP:
            tied.update(group.member_ids)
    scoped = bool(role_scope(grant))
    powers = opens(grant)
    found: list[tuple[Principal, Grant]] = []
    for app in graph.principals.values():
        if app.kind != PrincipalKind.SERVICE_PRINCIPAL or app.id == grant.principal_id:
            continue
        if (scoped and app.id not in grant.applies_to) or not _can_add_credential(powers, app):
            continue
        best = (
            credential_grant(graph, app, deep=False)
            if app.id in tied
            else _hottest(graph, app, held.get(app.id, []), deep=False)
        )
        if best is not None and _capable(best, graph.resource(best.resource_id)):
            found.append((app, best))
    return sorted(
        found,
        key=lambda pair: (
            pair[1].permission not in ROLE_WRITERS,
            -reach(graph, pair[1], deep=False).weight,
            pair[0].name,
        ),
    )


def _can_add_credential(powers: frozenset[str], app: Principal) -> bool:
    """True when the powers cover the app registration, or a service principal that no lock protects."""

    if "agent" in app.locks:
        return "agent_credentials" in powers and "elsewhere" not in app.locks
    if "credentials" in powers and "elsewhere" not in app.locks:
        return True
    return "instance_credentials" in powers and "credentials" not in app.locks


def _apis_opened(graph: TrustGraph, grant: Grant) -> list[tuple[str, str, Sensitivity]]:
    """The sensitive APIs, except Microsoft Graph, whose application permissions the grant can assign."""

    if "app_roles" not in opens(grant):
        return []
    return list(remembered(graph, ("apis", role_scope(grant), grant.applies_to), lambda: _find_apis(graph, grant)))


def _find_apis(graph: TrustGraph, grant: Grant) -> list[tuple[str, str, Sensitivity]]:
    found: dict[str, tuple[str, str, Sensitivity]] = {}

    def add(api_id: str, name: str, role: str, sensitivity: Sensitivity) -> None:
        if api_id not in found and (not role_scope(grant) or api_id in grant.applies_to):
            found[api_id] = (name, role, sensitivity)

    for api in graph.principals.values():
        if not api.app_roles:
            continue
        known = graph.resources.get(api.id)
        worth = known.sensitivity if known is not None else Sensitivity.MODERATE
        data = next((role for role in api.app_roles if role in DATA_APP_ROLES), "")
        if data and worth.weight < Sensitivity.HIGH.weight:
            worth = Sensitivity.HIGH
        if worth in SENSITIVE:
            add(api.id, api.name, data or api.app_roles[0], worth)
    for held in graph.grants.values():
        resource = graph.resource(held.resource_id)
        if (
            held.mechanism == Mechanism.OAUTH_CONSENT
            and resource.kind == ResourceKind.APP
            and resource.sensitivity in SENSITIVE
            and resource.name != "Microsoft Graph"
        ):
            add(resource.id, resource.name, held.permission, resource.sensitivity)
    return sorted(found.values(), key=lambda item: (-item[2].weight, item[0]))


def _usable(graph: TrustGraph, grant: Grant, person_id: str, mfa_opens: bool) -> bool:
    """live_grant, for someone who signs in as the person and may be able to answer MFA as them."""

    if live_grant(graph, grant, person_id):
        return True
    if not mfa_opens or not grant.pim or not grant.activation_read or "approval" in grant.activation_controls:
        return False
    check = _context(graph, grant, person_id)
    return "mfa" in grant.activation_controls if check is None else check.mfa_only


def _people_access(graph: TrustGraph, mfa_opens: bool) -> dict[str, list[tuple[Grant, str]]]:
    """What each person can use, and how: held, through a group, a managed identity, or an application they own."""

    return remembered(graph, ("people", mfa_opens), lambda: _find_people_access(graph, mfa_opens))


def _find_people_access(graph: TrustGraph, mfa_opens: bool) -> dict[str, list[tuple[Grant, str]]]:
    found: dict[str, list[tuple[Grant, str]]] = {}

    def add(person_id: str, held: Grant | None, how: str) -> None:
        if held is not None and _capable(held, graph.resource(held.resource_id)):
            found.setdefault(person_id, []).append((held, how))

    hosts = [
        (identity, host)
        for identity in graph.principals.values()
        if identity.kind == PrincipalKind.WORKLOAD
        for host in graph_hosts(identity)
        if host in graph.resources
    ]
    for held in graph.grants.values():
        if is_step(held):
            continue
        runs = [item for item in hosts if graph.reaches(held, item[1])] if azure_access(held, held.resource_id) else []
        if not runs and not _capable(held, graph.resource(held.resource_id)):
            continue
        for route in routes(graph, held):
            person = route.person
            if person.kind != PrincipalKind.HUMAN:
                continue
            if not all(_usable(graph, item, person.id, mfa_opens) for item in (*route.steps, held)):
                continue
            add(person.id, held, "" if route.group is None else f" through the group {route.group.name}")
            for identity, host in runs:
                if access_for(graph, held, host, person.id, route.joined):
                    data = credential_grant(graph, identity, (held,), deep=False)
                    add(person.id, data, f" through the managed identity {identity.name}")
    for app in graph.principals.values():
        if app.kind not in CREDENTIAL_KINDS or app.kind == PrincipalKind.WORKLOAD:
            continue
        for owner_id in credential_owners(app):
            owner = graph.principals.get(owner_id)
            if owner is not None and owner.kind == PrincipalKind.HUMAN:
                add(owner.id, credential_grant(graph, app, deep=False), f" as an owner of {app.name}")
    return found


def _protected_people(graph: TrustGraph) -> tuple[dict[str, set[str]], set[str]]:
    """The standing Entra roles of each person, and who is in or owns a group that can hold an Entra role.

    Only a few roles can reset those people. A role someone is only eligible for is not counted.
    """

    return remembered(graph, "protected", lambda: _find_protected_people(graph))


def _find_protected_people(graph: TrustGraph) -> tuple[dict[str, set[str]], set[str]]:
    held: dict[str, set[str]] = {}
    for grant in graph.grants.values():
        if grant.mechanism == Mechanism.DIRECTORY_ROLE and grant.standing:
            held.setdefault(grant.principal_id, set()).add(grant.permission)
    guarded = {
        group.id: group
        for group in graph.principals.values()
        if group.kind == PrincipalKind.GROUP and ("role_assignable" in group.locks or group.id in held)
    }
    inside = {member for group in guarded.values() for member in group.member_ids}
    inside |= {
        grant.principal_id
        for grant in graph.grants.values()
        if is_step(grant) and grant.standing and grant.permission == OWNER and step_group(grant) in guarded
    }
    return held, inside


def _can_sign_in_as(graph: TrustGraph, grant: Grant, person: Principal) -> bool:
    """True when the grant can reset how the person signs in. Follows Microsoft's "Who can reset passwords" table."""

    powers, scope = opens(grant), role_scope(grant)
    if "federation" in powers and not scope:
        return True
    if scope and person.id not in grant.applies_to:
        return False
    in_unit = scope.lower().startswith("/administrativeunits/")
    if "restricted" in person.locks and not in_unit:
        return False
    if "all_passwords" in powers:
        return True
    if "passwords" not in powers:
        return False
    allowed = RESETS.get(grant.permission, frozenset())
    if in_unit and grant.permission != "User Administrator":
        # Scoped to a unit, the other roles reset only people who hold no role.
        allowed = frozenset()
    held, inside = _protected_people(graph)
    return person.id not in inside and held.get(person.id, set()) <= allowed


def _people_opened(graph: TrustGraph, grant: Grant) -> list[tuple[Principal, Grant, str]]:
    """The people the grant can sign in as, each with the strongest access they have and how they have it."""

    if not opens(grant) & USER_POWERS:
        return []
    return list(remembered(graph, ("signs in as", grant), lambda: _find_people_opened(graph, grant)))


def _find_people_opened(graph: TrustGraph, grant: Grant) -> list[tuple[Principal, Grant, str]]:
    def strength(item: tuple[Grant, str]) -> tuple[bool, int, bool, str]:
        held, _ = item
        privileged = is_privileged(held.permission) or is_broad(held.permission)
        return held.permission in ROLE_WRITERS, reach(graph, held, deep=False).weight, privileged, held.id

    everyone = _people_access(graph, bool(opens(grant) & {"methods", "federation"}))
    holder = graph.principal(grant.principal_id)
    own = held_grants(graph, holder) if holder.kind in APPS else [held for held, _ in everyone.get(holder.id, [])]
    has = {(held.permission, held.resource_id) for held in (grant, *own)}
    found: list[tuple[Principal, Grant, str]] = []
    for person_id, access in everyone.items():
        person = graph.principal(person_id)
        # What the holder already has gives nothing new, whoever else holds it.
        access = [item for item in access if (item[0].permission, item[0].resource_id) not in has]
        if person_id == grant.principal_id or not access or not _can_sign_in_as(graph, grant, person):
            continue
        found.append((person, *max(access, key=strength)))
    return sorted(found, key=lambda item: (-strength(item[1:])[1], not strength(item[1:])[2], item[0].name))


def _guards_opened(graph: TrustGraph, grant: Grant) -> list[tuple[Grant, Grant, str]]:
    """The PIM grants whose approval or MFA the grant can switch off, each with the access behind it, in words too."""

    if not opens(grant) & SETTING_POWERS or role_scope(grant):
        return []
    return list(remembered(graph, ("guards", opens(grant)), lambda: _find_guards(graph, opens(grant))))


def _find_guards(graph: TrustGraph, powers: frozenset[str]) -> list[tuple[Grant, Grant, str]]:
    found: list[tuple[Grant, Grant, str]] = []
    for held in graph.grants.values():
        if not held.pim or live_grant(graph, held):
            continue
        by_context = "authentication_context" in held.activation_controls and not (
            {"approval", "mfa"} & set(held.activation_controls)
        )
        setting = (
            "group_settings"
            if is_step(held)
            else "role_settings"
            if held.mechanism == Mechanism.DIRECTORY_ROLE
            else ""
        )
        if setting not in powers and not (by_context and "access_policies" in powers):
            continue
        behind = [held]
        if is_step(held):
            group_id = step_group(held)
            behind = [
                item
                for item in graph.grants.values()
                if not is_step(item)
                and (
                    item.principal_id == group_id or group_id in graph.principal(item.principal_id).nested_ids
                )
            ]
        worth = [option for item in behind for option in _gives(graph, item)]
        if worth:
            best = max(
                worth,
                key=lambda option: (
                    _capable(option[0], graph.resource(option[0].resource_id)),
                    reach(graph, option[0], deep=False).weight,
                    option[0].id,
                ),
            )
            found.append((held, *best))
    return sorted(found, key=lambda item: (-reach(graph, item[1], deep=False).weight, item[0].id))


def _gives(graph: TrustGraph, grant: Grant) -> list[tuple[Grant, str]]:
    """What a grant is worth once it is active: itself, or a managed identity it can run or attach."""

    name = _access_name(graph, grant)
    found = [(grant, name)] if _capable(grant, graph.resource(grant.resource_id)) else []
    runs, assigns = bool(azure_access(grant, grant.resource_id)), can_assign_identity(grant)
    if not runs and not assigns:
        return found
    for identity in graph.principals.values():
        if identity.kind != PrincipalKind.WORKLOAD:
            continue
        hosts = [host for host in graph_hosts(identity) if host in graph.resources and graph.reaches(grant, host)]
        how = ""
        if any(access_for(graph, grant, host, grant.principal_id) for host in hosts):
            how = "which can use"
        elif _attaches(graph, grant, identity):
            how = "which helps attach"
        data = credential_grant(graph, identity, (grant,), deep=False) if how else None
        if data is not None:
            found.append((data, f"{name}, {how} {identity.name} ({_access_name(graph, data)})"))
    return found


def _attaches(graph: TrustGraph, grant: Grant, identity: Principal) -> bool:
    """True when the grant is one of the two someone needs to attach the identity to another resource."""

    if identity.identity_scope != "user" or not identity.rbac_read or not graph_hosts(identity):
        return False
    everyone = remembered(graph, "azure ways", lambda: _azure_ways(graph, live=False))
    for route in routes(graph, grant):
        ways = everyone.get(route.person.id, [])
        assign = _assign_way(graph, ways, identity.identity_resource_id)
        run = _run_way_elsewhere(graph, ways, set(graph_hosts(identity)))
        if assign is not None and run is not None and grant in (assign[0], run[0]):
            return True
    return False


def held_grants(graph: TrustGraph, principal: Principal) -> list[Grant]:
    """What the principal holds. For an application, that includes what its groups hold."""

    return list(remembered(graph, ("held", principal.id), lambda: _find_held(graph, principal)))


def _find_held(graph: TrustGraph, principal: Principal) -> list[Grant]:
    direct = [
        grant for grant in graph.grants.values() if grant.principal_id == principal.id and not is_step(grant)
    ]
    groups = _groups_open_to(graph, principal)
    if not groups:
        return direct
    written = {
        group_id
        for group_id in groups
        if any(
            holder.id == principal.id and any(is_writer(step) for step in steps)
            for holder, steps in ways_into(graph, group_id)
        )
    }
    return direct + [
        grant
        for grant in graph.grants.values()
        if grant.principal_id in groups
        and not is_step(grant)
        and (gets_through_group(principal, grant) or grant.principal_id in written)
        and live_grant(graph, grant, principal.id)
    ]


def _groups_open_to(graph: TrustGraph, principal: Principal) -> set[str]:
    """The groups an application is in, or can change as an owner or through a permission or role."""

    if principal.kind not in APPS:
        return set()
    tied = graph.groups_of(principal.id) or any(
        grant.principal_id == principal.id and (is_step(grant) or is_writer(grant))
        for grant in graph.grants.values()
    )
    if not tied:
        return set()
    return {
        group.id
        for group in graph.principals.values()
        if group.kind == PrincipalKind.GROUP
        and any(
            holder.id == principal.id and all(live_grant(graph, step, principal.id) for step in steps)
            for holder, steps in ways_into(graph, group.id)
        )
    }


def _through(graph: TrustGraph, principal: Principal, grant: Grant) -> str:
    """Name the group when the principal holds the grant through one."""

    return "" if grant.principal_id == principal.id else f" through the group {graph.principal(grant.principal_id).name}"


def _who(principal: Principal) -> str:
    return "Application" if principal.kind in APPS else "Person"


def reaches_sensitive(graph: TrustGraph, principal: Principal) -> bool:
    for grant in held_grants(graph, principal):
        if grant.permission in ROLE_WRITERS:
            return True
        resource = graph.resource(grant.resource_id)
        if resource.sensitivity in SENSITIVE:
            return True
        if _capable(grant, resource):
            return True
    return False


def _hit(
    *,
    rule_id: str,
    scope: str,
    disposition: Disposition,
    title: str,
    summary: str,
    action: str,
    impact: str,
    rollback: str,
    principal: Principal,
    grant: Grant | None = None,
    resource: Resource | None = None,
    evidence: dict[str, str] | None = None,
) -> RuleHit:
    return RuleHit(
        rule_id=rule_id,
        scope=scope,
        disposition=disposition,
        title=title,
        summary=summary,
        action=action,
        impact=impact,
        rollback=rollback,
        principal=principal,
        grant=grant,
        resource=resource,
        evidence=evidence or {},
    )


def _use_phrase(days: int | None) -> str:
    if days is None:
        return "and the map has no record of its last use"
    if days == 0:
        return "used today"
    if days == 1:
        return "last used 1 day ago"
    return f"last used {days} days ago"


def _assigner_name(grant: Grant) -> str:
    if grant.assigned_by_id == grant.principal_id:
        return "the same account that holds it"
    return grant.assigned_by_name if grant.assigned_by_id else f"{grant.assigned_by_name}, which is not on the map,"


def _check_assigner(graph: TrustGraph, grant: Grant) -> str:
    """What to ask first about a recent role that was assigned outside PIM."""

    why = "because a role assigned outside PIM can be a sign of an attack."
    maker = graph.principals.get(grant.assigned_by_id)
    if maker is None:
        if grant.assigned_by_name:
            return f"Find out who {grant.assigned_by_name} is, {why}"
        return f"Check who assigned it, {why}"
    if maker.id == grant.principal_id:
        return f"Check why {maker.name} assigned it to their own account, {why}"
    if maker.kind in PEOPLE:
        return f"Ask {maker.name} whether they assigned it, {why}"
    return f"Check whether {maker.name} was meant to assign it, {why} The log names the application, not who used it."


def _start_phrase(grant: Grant) -> str:
    """When a role was assigned, if that is missing or the role was assigned outside PIM."""

    where = " outside PIM" if grant.outside_pim else ""
    if grant.created_days_ago is not None:
        if not where and not grant.assigned_by_name and not grant.assigner_unread:
            return ""
        by = f" by {_assigner_name(grant)}" if grant.assigned_by_name else ""
        unknown = " The map could not tell who assigned it." if grant.assigner_unread else ""
        return f" It was assigned{where}{by} {_opened_phrase(grant.created_days_ago)}.{unknown}"
    if grant.start_unread:
        return f" It was assigned{where}, and the map could not tell when, so it is ranked as if it were new."
    if where:
        return " It was assigned outside PIM. The audit log has no entry for it, so it is older than the log or only minutes old."
    return " The map has no date for when it was assigned."


def _opened_phrase(days: int) -> str:
    if days == 0:
        return "today"
    if days == 1:
        return "1 day ago"
    return f"{days} days ago"


def _grant_impact(principal: Principal, grant: Grant, resource: Resource) -> str:
    return (
        f"{principal.name} -> {resource.name} ({resource.sensitivity.value}) "
        f"via {grant.permission}"
    )


def _principal_impact(graph: TrustGraph, principal: Principal) -> str:
    grants = sorted(held_grants(graph, principal), key=lambda grant: grant.id)
    if not grants:
        return f"{principal.name} has no grants"
    parts = []
    for grant in grants:
        resource = graph.resource(grant.resource_id)
        parts.append(f"{grant.permission} on {resource.name}{_through(graph, principal, grant)}")
    return f"{principal.name}: " + "; ".join(parts)


def _agent_as_human(principal: Principal, grant: Grant, resource: Resource) -> RuleHit | None:
    if principal.kind != PrincipalKind.AI_AGENT:
        return None
    delegated = principal.uses_human_delegation or grant.mechanism == Mechanism.DELEGATED_USER
    if not delegated:
        return None
    return _hit(
        rule_id="agent_as_human",
        scope="grant",
        disposition=Disposition.APPROVE,
        title="Agent is using a person's delegated access",
        summary=(
            f"{principal.name} holds {grant.permission} on {resource.name} through a "
            f"person's delegated session. A prompt injection or a stolen refresh token "
            f"can use that grant with the person's power."
        ),
        action=(
            f"Issue a workload identity for {principal.name}. Remove delegated grant "
            f"{grant.id} ({grant.permission} on {resource.name}) and replace it with a "
            f"tool permission scoped to that identity."
        ),
        impact=_grant_impact(principal, grant, resource),
        rollback=(
            f"Re-enable delegated grant {grant.id} ({grant.permission} on {resource.name}). "
            f"Disable the workload identity that replaced it."
        ),
        principal=principal,
        grant=grant,
        resource=resource,
    )


def _fresh_broad_agent_tool(
    principal: Principal, grant: Grant, resource: Resource
) -> RuleHit | None:
    if principal.kind != PrincipalKind.AI_AGENT:
        return None
    if grant.mechanism != Mechanism.AGENT_TOOL:
        return None
    if not is_broad(grant.permission):
        return None
    if grant.created_days_ago is None or grant.created_days_ago > DRIFT_DAYS:
        return None
    return _hit(
        rule_id="fresh_broad_agent_tool",
        scope="grant",
        disposition=Disposition.APPROVE,
        title="Broad agent tool opened this week",
        summary=(
            f"{principal.name} received {grant.permission} on {resource.name} "
            f"{_opened_phrase(grant.created_days_ago)}. The identity is separate from a "
            f"person, and the tool scope is broad."
        ),
        action=(
            f"Confirm the scope of grant {grant.id} with the "
            f"{'sponsor' if principal.sponsor_id else 'owner'} of {principal.name}. "
            f"Replace {grant.permission} on {resource.name} with the smallest tool "
            f"permission that still does the job."
        ),
        impact=_grant_impact(principal, grant, resource),
        rollback=(
            f"Re-enable grant {grant.id} at {grant.permission} on {resource.name}."
        ),
        principal=principal,
        grant=grant,
        resource=resource,
    )


def _broad_data_consent(
    principal: Principal, grant: Grant, resource: Resource
) -> RuleHit | None:
    if not is_broad(grant.permission):
        return None
    if resource.sensitivity not in SENSITIVE:
        return None
    if grant.mechanism not in BROAD_MECHANISMS:
        return None
    cold = is_cold(grant.last_used_days, grant.created_days_ago)
    if cold:
        disposition = Disposition.AUTO
        action = (
            f"Disable unused grant {grant.id} ({grant.permission} on {resource.name}) "
            f"for {principal.name}."
        )
        evidence = {"auto_because": "cold", "cold_days": str(COLD_DAYS)}
    else:
        disposition = Disposition.APPROVE
        action = (
            f"Narrow grant {grant.id} on {resource.name} from {grant.permission} to the "
            f"specific objects {principal.name} needs."
        )
        evidence = {}
    return _hit(
        rule_id="broad_data_consent",
        scope="grant",
        disposition=disposition,
        title="Broad consent on sensitive data",
        summary=(
            f"{principal.name} holds {grant.permission} on {resource.name} "
            f"({resource.sensitivity.value}), {_use_phrase(grant.last_used_days)}."
        ),
        action=action,
        impact=_grant_impact(principal, grant, resource),
        rollback=(
            f"Restore grant {grant.id} to {grant.permission} on {resource.name} for "
            f"{principal.name}."
        ),
        principal=principal,
        grant=grant,
        resource=resource,
        evidence=evidence,
    )


def _permission_to_role(principal: Principal, grant: Grant, resource: Resource) -> RuleHit | None:
    """Rank an application permission that lets the application give itself any Entra role."""

    power = ROLE_WRITERS.get(grant.permission)
    if power is None or principal.kind not in APPS or grant.mechanism not in APP_CREDENTIAL_MECHANISMS:
        return None
    title = "Application can give itself any Entra role"
    then = "It does not need a role or an activation first."
    if grant.permission == ELIGIBILITY_WRITER:
        title = "Application can make a user eligible for any Entra role"
        then = (
            "The user still has to activate the role, so approval or MFA in that role's PIM settings applies. "
            "The map reads those settings only for roles that someone already holds in PIM."
        )
    return _hit(
        rule_id="permission_to_role",
        scope="grant",
        disposition=Disposition.APPROVE,
        title=title,
        summary=(
            f"{principal.name} holds {grant.permission} on {resource.name}. "
            f"That permission lets it {power}. {then}"
        ),
        action=(
            f"Remove {grant.permission} from {principal.name}, and assign it only the Entra role "
            f"or the narrower permission that its work needs."
        ),
        impact=f"{principal.name} -> any Entra role via {grant.permission}",
        rollback=f"Restore grant {grant.id} ({grant.permission} on {resource.name}) for {principal.name}.",
        principal=principal,
        grant=grant,
        resource=resource,
    )


def _named(hits: list[RuleHit]) -> tuple[set[str], set[tuple[str, str]]]:
    """The grants the findings already name, and who each one is about."""

    named: set[str] = set()
    ranked: set[tuple[str, str]] = set()
    for hit in hits:
        ids = {"" if hit.grant is None else hit.grant.id, hit.evidence.get("host_grant_id", "")}
        for key in ("group_step_ids", "also_grant_ids"):
            ids.update(hit.evidence.get(key, "").split(","))
        named |= ids
        ranked |= {(hit.principal.id, grant_id) for grant_id in ids}
    return named, ranked


def _live_writers(graph: TrustGraph, power: Callable[[Grant], bool]) -> dict[str, Grant]:
    """The live permissions of applications, and the live Entra roles of anyone, that have the power."""

    kinds = PEOPLE | {PrincipalKind.GROUP}
    return {
        grant.id: grant
        for grant in graph.grants.values()
        if power(grant)
        and live_grant(graph, grant)
        and (
            graph.principal(grant.principal_id).kind in APPS
            or (grant.mechanism == Mechanism.DIRECTORY_ROLE and graph.principal(grant.principal_id).kind in kinds)
        )
    }


def _replace_broad_consent(hits: list[RuleHit], added: list[RuleHit]) -> list[RuleHit]:
    """A new finding says what the permission reaches, so the general consent finding would repeat it."""

    again = {hit.grant.id for hit in added if hit.grant is not None}
    kept = [
        hit
        for hit in hits
        if hit.rule_id != "broad_data_consent" or hit.grant is None or hit.grant.id not in again
    ]
    return kept + added


def _with_takeovers(graph: TrustGraph, hits: list[RuleHit]) -> list[RuleHit]:
    """Add the permissions and roles that take over applications or people, or weaken what guards a role."""

    writers = _live_writers(graph, lambda grant: bool(opens(grant)))
    # An owner or a stale secret names the application, not what this grant opens.
    named, _ = _named([hit for hit in hits if hit.scope == "grant"])
    consent = {hit.grant.id for hit in hits if hit.rule_id == "broad_data_consent" and hit.grant is not None}
    added: list[RuleHit] = []
    for grant in writers.values():
        powers = opens(grant)
        apps, apis = _apps_opened(graph, grant), _apis_opened(graph, grant)
        people, guards = _people_opened(graph, grant), _guards_opened(graph, grant)
        applications = bool(powers & CREDENTIAL_POWERS)
        found: list[RuleHit] = []
        if applications and (apps or apis):
            found.append(_permission_to_credentials(graph, grant, apps, apis))
        if people:
            found.append(_permission_to_users(graph, grant, people))
        if guards:
            found.append(_permission_to_settings(graph, grant, guards))
        if apis and not applications:
            found.append(_permission_to_app_roles(graph, grant, apis))
        if not found and not is_writer(grant) and (grant.id not in named or grant.id in consent):
            # Nothing on the map is reached. The grant is still a way to more, so it stays visible.
            if applications:
                found.append(_permission_to_credentials(graph, grant, [], []))
            elif powers & USER_POWERS:
                found.append(_permission_to_users(graph, grant, []))
            elif powers & SETTING_POWERS:
                found.append(_permission_to_settings(graph, grant, []))
        added.extend(found)
    # A directory-wide permission does more than this, so its consent finding stays beside the new one.
    whole = [hit for hit in added if hit.grant is not None and is_writer(hit.grant) and hit.grant.id in consent]
    return _replace_broad_consent(hits, [hit for hit in added if hit not in whole]) + whole


def _with_group_permissions(graph: TrustGraph, hits: list[RuleHit]) -> list[RuleHit]:
    """Add the permissions and roles that change who is in groups, for what no other finding names."""

    writers = _live_writers(graph, is_writer)
    if not writers:
        return hits
    named, ranked = _named(hits)
    reached: dict[str, list[Grant]] = {}
    for held in graph.grants.values():
        group = graph.principal(held.principal_id)
        if is_step(held) or group.kind != PrincipalKind.GROUP:
            continue
        if not _capable(held, graph.resource(held.resource_id)):
            continue
        for route in routes(graph, held):
            if route.writer is None:
                continue
            packages = opens(route.writer) == {"packages"}
            if (route.person.id, held.id) in ranked and not packages:
                continue
            if route.person.kind in PEOPLE and route.person.id in group.member_ids:
                # Changing the group gives an active member nothing new.
                continue
            found = reached.setdefault(route.writer.id, [])
            if held not in found and live_route(graph, held, route):
                found.append(held)
    added = []
    for writer_id, writer in writers.items():
        found = reached.get(writer_id, [])
        if opens(writer) == {"packages"}:
            added.append(_permission_to_packages(graph, writer, found))
        elif found or writer_id not in named:
            added.append(_permission_to_groups(graph, writer, found))
    return _replace_broad_consent(hits, added)


def _role_name(graph: TrustGraph, grant: Grant) -> str:
    """The permission, or the role with the part of the directory it is limited to."""

    held = graph.grants.get(grant.id, grant)
    if held.mechanism == Mechanism.DIRECTORY_ROLE:
        name = graph.resource(held.resource_id).name
        if name.startswith(held.permission):
            return name
    return held.permission


def _access_name(graph: TrustGraph, grant: Grant) -> str:
    """What a grant gives, and where."""

    if grant.mechanism == Mechanism.DIRECTORY_ROLE:
        return _role_name(graph, grant)
    return f"{grant.permission} on {graph.resource(grant.resource_id).name}"


def _has_role(graph: TrustGraph, grant: Grant) -> str:
    """The verb and the permission or role, such as "is eligible in PIM for Groups Administrator"."""

    name = _role_name(graph, grant)
    if grant.pim == "eligible":
        return f"is eligible in PIM for {name}"
    if grant.pim == "activated":
        return f"has activated {name}" + (f" until {grant.ends}" if grant.ends else "")
    return f"holds {name}"


def _pronouns(principal: Principal) -> tuple[str, str, str]:
    """Who acts, as an object, as a reflexive, and as the start of a sentence."""

    if principal.kind in APPS:
        return "it", "itself", "It does"
    if principal.kind == PrincipalKind.GROUP:
        return "its members", "themselves", "They do"
    return "them", "themselves", "They do"


def _held_text(graph: TrustGraph, grant: Grant) -> str:
    principal = graph.principal(grant.principal_id)
    where = "" if grant.mechanism == Mechanism.DIRECTORY_ROLE else f" on {graph.resource(grant.resource_id).name}"
    pim = " " + activation_sentence(graph, grant).strip() if grant.pim else ""
    return f"{principal.name} {_has_role(graph, grant)}{where}.{pim}"


def _scope_note(graph: TrustGraph, grant: Grant) -> str:
    """Say so when the map did not read what a scoped role covers."""

    name = graph.resource(grant.resource_id).name
    if role_scope(grant) and scope_unread(name) in graph.unread:
        return " The map did not read what that scope covers, so this can reach more than it shows."
    return ""


def _writer_fix(graph: TrustGraph, grant: Grant, instead: str, narrow: str) -> tuple[str, str]:
    """How to take the power away: remove it from an application, or make a person's role just-in-time."""

    principal = graph.principal(grant.principal_id)
    name = _role_name(graph, grant)
    if grant.mechanism != Mechanism.DIRECTORY_ROLE or principal.kind in APPS:
        return f"Remove {name} from {principal.name}. {instead}", f"Restore {name} for {principal.name}."
    if grant.pim:
        fix, also = _activation_fix(graph, grant, "", principal)
        return f"{fix}, or {narrow}.{also}", f"Restore the earlier PIM activation settings for {name}."
    return (
        f"Make {principal.name}'s standing {name} eligible in PIM, with approval to activate it, or {narrow}.",
        f"Restore standing {name} for {principal.name}.",
    )


_OWN_GROUPS = "If it only manages certain groups, make it an owner of those groups instead."


def _more(words: list[str], total: int) -> str:
    return _join(words + ([f"{total - len(words)} more"] if total > len(words) else []))


def _api_words(apis: list[tuple[str, str, Sensitivity]]) -> str:
    return _more([f"{role} on {name}" for name, role, _ in apis[:3]], len(apis))


def _permission_to_credentials(
    graph: TrustGraph,
    grant: Grant,
    reached: list[tuple[Principal, Grant]],
    apis: list[tuple[str, str, Sensitivity]],
) -> RuleHit:
    principal = graph.principal(grant.principal_id)
    them, itself, they_do = _pronouns(principal)
    powers = opens(grant)
    which = "any application this role is scoped to" if role_scope(grant) else "any other application in the tenant"
    signs_in = "sign in as it"
    if not powers & {"credentials", "instance_credentials"}:
        which, signs_in = "any agent identity blueprint", "sign in as its agent identities"
    note = _scope_note(graph, grant)
    summary = (
        f"{_held_text(graph, grant)} That lets {them} add a secret or certificate to {which} and {signs_in}. "
        f"{they_do} not need to own the application. "
    )
    evidence: dict[str, str] = {}
    name = _role_name(graph, grant)
    impact = f"{principal.name} -> credential on another application via {name}"
    if reached:
        evidence["reached_app_id"] = reached[0][0].id
        evidence["also_grant_ids"] = ",".join(held.id for _, held in reached)
        words = [f"{app.name} ({_access_name(graph, held)})" for app, held in reached[:3]]
        summary += f"On this map, that reaches {_more(words, len(reached))}."
        app, held = reached[0]
        impact = f"{principal.name} -> credential on {app.name} -> {_access_name(graph, held)}"
        foreign = [app.name for app, _ in reached[:3] if "elsewhere" in app.locks]
        if foreign:
            verb = "is" if len(foreign) == 1 else "are"
            summary += (
                f" {_join(foreign)} {verb} registered in another tenant, and the map cannot read whether the "
                "publisher locked the credentials."
            )
    else:
        summary += "No application on this map that it can change holds anything sensitive."
    if apis:
        evidence["reached_apis"] = ", ".join(api for api, _, _ in apis)
        summary += (
            f" It can also give {itself} an application permission on any API except Microsoft Graph, "
            f"such as {_api_words(apis)}."
        )
        if not reached:
            impact = f"{principal.name} -> {apis[0][1]} on {apis[0][0]} via {name}"
    if not reached and not apis and not note:
        evidence["watch_because"] = "no_mapped_application_access"
    action, rollback = _writer_fix(
        graph,
        grant,
        "If it only manages applications it creates, give it Application.ReadWrite.OwnedBy instead.",
        "scope it to the applications it is for",
    )
    return _hit(
        rule_id="permission_to_credentials",
        scope="grant",
        disposition=Disposition.APPROVE if reached or apis or note else Disposition.WATCH,
        title=f"{_who(principal)} can sign in as other applications",
        summary=summary + note,
        action=action,
        impact=impact,
        rollback=rollback,
        principal=principal,
        grant=grant,
        resource=graph.resource(grant.resource_id),
        evidence=evidence,
    )


def _permission_to_app_roles(
    graph: TrustGraph, grant: Grant, apis: list[tuple[str, str, Sensitivity]]
) -> RuleHit:
    """Rank a role that can assign application permissions but cannot add a credential."""

    principal = graph.principal(grant.principal_id)
    them, _, _ = _pronouns(principal)
    target = (
        "It can give one to itself."
        if principal.kind in APPS
        else "An application they own, or can sign in as, would do."
    )
    name = _role_name(graph, grant)
    action, rollback = _writer_fix(
        graph, grant, "Assign the application permissions it needs yourself.", "replace it with a narrower role"
    )
    return _hit(
        rule_id="permission_to_app_roles",
        scope="grant",
        disposition=Disposition.APPROVE,
        title=f"{_who(principal)} can hand out application permissions",
        summary=(
            f"{_held_text(graph, grant)} That lets {them} give an application an application permission on any API "
            f"except Microsoft Graph, such as {_api_words(apis)}. {target}"
            f"{_scope_note(graph, grant)}"
        ),
        action=action,
        impact=f"{principal.name} -> {apis[0][1]} on {apis[0][0]} via {name}",
        rollback=rollback,
        principal=principal,
        grant=grant,
        resource=graph.resource(grant.resource_id),
        evidence={"reached_apis": ", ".join(api for api, _, _ in apis)},
    )


def _permission_to_users(graph: TrustGraph, grant: Grant, reached: list[tuple[Principal, Grant, str]]) -> RuleHit:
    """Rank a permission or role that can reset how other people sign in, or vouch for them."""

    principal = graph.principal(grant.principal_id)
    them, _, _ = _pronouns(principal)
    powers, scope = opens(grant), role_scope(grant)
    ways: list[str] = []
    if powers & {"passwords", "all_passwords"}:
        who = "any user" if "all_passwords" in powers else "users who hold no protected role"
        if scope:
            who += " in the part of the directory this role is scoped to"
        what = "add a sign-in method for" if powers & {"methods"} else "reset the password of"
        ways.append(f"{what} {who} and sign in as them")
    if "federation" in powers:
        ways.append("change which identity provider a domain trusts, and then sign in as the users in that domain")
    summary = f"{_held_text(graph, grant)} That lets {them} {', or '.join(ways)}. "
    if powers & {"methods", "federation"}:
        summary += "MFA alone does not stop that. "
    else:
        summary += "The map does not read whether their sign-in also needs MFA. "
    if "federation" in powers:
        summary += "The map does not read which domain each user is in. "
    note = _scope_note(graph, grant)
    evidence: dict[str, str] = {}
    name = _role_name(graph, grant)
    impact = f"{principal.name} -> another user's sign-in via {name}"
    leaves_out = "the people who hold access"
    if reached:
        evidence["reached_person_id"] = reached[0][0].id
        evidence["reached_grant_id"] = reached[0][1].id
        evidence["also_grant_ids"] = ",".join(dict.fromkeys(held.id for _, held, _ in reached))
        words = [f"{person.name} ({_access_name(graph, held)}{how})" for person, held, how in reached[:3]]
        summary += f"On this map, that reaches {_more(words, len(reached))}."
        person, held, _ = reached[0]
        impact = f"{principal.name} -> sign in as {person.name} -> {_access_name(graph, held)}"
        leaves_out = person.name
    else:
        summary += "No one on this map that it can sign in as holds anything sensitive in Entra or Azure."
        if not note:
            evidence["watch_because"] = "no_mapped_user_access"
    narrow = f"scope it to an administrative unit that leaves out {leaves_out}"
    instead = (
        "If it only resets certain users, assign it Helpdesk Administrator scoped to an administrative unit "
        "that holds those users instead."
    )
    if "federation" in powers:
        # A domain setting belongs to the tenant, so a narrower scope does not help.
        narrow, instead = "remove it", "Change domain federation by hand when it is needed."
    action, rollback = _writer_fix(graph, grant, instead, narrow)
    return _hit(
        rule_id="permission_to_users",
        scope="grant",
        disposition=Disposition.APPROVE if reached or note else Disposition.WATCH,
        title=f"{_who(principal)} can sign in as other people",
        summary=summary + note,
        action=action,
        impact=impact,
        rollback=rollback,
        principal=principal,
        grant=grant,
        resource=graph.resource(grant.resource_id),
        evidence=evidence,
    )


def _permission_to_settings(
    graph: TrustGraph, grant: Grant, reached: list[tuple[Grant, Grant, str]]
) -> RuleHit:
    """Rank a permission or role that can switch off the approval or MFA the map relies on."""

    principal = graph.principal(grant.principal_id)
    them, _, they_do = _pronouns(principal)
    powers = opens(grant) & SETTING_POWERS
    what = {
        "role_settings": "change the PIM settings of any Entra role",
        "group_settings": "change the PIM settings of any group",
        "access_policies": "change the Conditional Access policies behind an authentication context",
    }
    ways = [text for power, text in what.items() if power in powers]
    only_policies = powers == {"access_policies"}
    check = "the MFA or other check" if only_policies else "the approval or MFA"
    summary = f"{_held_text(graph, grant)} That lets {them} {_join(ways)}, and so remove {check} that activation asks for. "
    holders = {route.person.id for route in routes(graph, grant)}
    own = [item for item in reached if holders & {route.person.id for route in routes(graph, item[0])}]
    reached = own + [item for item in reached if item not in own]
    evidence: dict[str, str] = {}
    name = _role_name(graph, grant)
    impact = f"{principal.name} -> activation settings via {name}"
    title = f"{_who(principal)} can weaken the settings that guard privileged access"
    if own:
        evidence["own_grant_ids"] = ",".join(held.id for held, _, _ in own)
        title = f"{_who(principal)} can weaken the check on their own access"
        who = f"Someone in {principal.name}" if principal.kind == PrincipalKind.GROUP else principal.name
        summary += f"{who} is also eligible for access that relies on it, so they can remove the check and then activate. "
    else:
        summary += f"{they_do} not get the access that way. Whoever is eligible can then activate it without that check. "
    capable = any(_capable(behind, graph.resource(behind.resource_id)) for _, behind, _ in reached)
    if reached:
        evidence["reached_grant_id"] = reached[0][1].id
        evidence["also_grant_ids"] = ",".join(held.id for held, _, _ in reached)
        words = []
        for held, _, access in reached[:3]:
            holder = graph.principal(held.principal_id).name
            through = f" through {graph.resource(held.resource_id).name}" if is_step(held) else ""
            words.append(f"{access}{through} for {holder}")
        summary += f"On this map, those settings guard {_more(words, len(reached))}."
        impact = f"{principal.name} -> activation settings -> {words[0]}"
        if not capable:
            evidence["watch_because"] = "narrow_guarded_access"
    else:
        evidence["watch_because"] = "no_mapped_guarded_access"
        summary += "No access on this map that ZTAgent ranks depends on those settings now."
    action, rollback = _writer_fix(graph, grant, "Change those settings by hand when it is needed.", "remove it")
    if reached and only_policies:
        them_all = "that access" if len(reached) == 1 else "each of those"
        action += f" Requiring approval in PIM to activate {them_all} also closes it, because a policy cannot remove approval."
    return _hit(
        rule_id="permission_to_settings",
        scope="grant",
        disposition=Disposition.APPROVE if capable else Disposition.WATCH,
        title=title,
        summary=summary,
        action=action,
        impact=impact,
        rollback=rollback,
        principal=principal,
        grant=grant,
        resource=graph.resource(grant.resource_id),
        evidence=evidence,
    )


def _reached_groups(graph: TrustGraph, reached: list[Grant], evidence: dict[str, str]) -> str:
    """Name what the groups hold, the most sensitive first, and record it."""

    reached.sort(key=lambda item: (-reach(graph, item).weight, item.id))
    evidence["reached_grant_id"] = reached[0].id
    evidence["also_grant_ids"] = ",".join(item.id for item in reached)
    words = [
        f"{_access_name(graph, item)} through the group {graph.principal(item.principal_id).name}"
        for item in reached[:3]
    ]
    return _more(words, len(reached))


def _permission_to_packages(graph: TrustGraph, grant: Grant, reached: list[Grant]) -> RuleHit:
    """Rank a permission that can hand out whatever an entitlement management catalog holds."""

    principal = graph.principal(grant.principal_id)
    summary = (
        f"{_held_text(graph, grant)} That lets it give itself, another application, or any user whatever an "
        f"entitlement management catalog holds. "
    )
    evidence: dict[str, str] = {}
    impact = f"{principal.name} -> anything in an access package catalog via {grant.permission}"
    if graph.catalog is None:
        evidence["catalogs"] = "unread"
        summary += (
            "The map did not read the catalogs. A catalog can hold Entra roles, application permissions, "
            "Azure roles, and groups."
        )
    elif not graph.catalog:
        evidence["watch_because"] = "empty_catalogs"
        summary += "The catalogs hold nothing now. A resource added later would be open to it."
    else:
        names = sorted(graph.catalog.values(), key=lambda name: (name not in PRIVILEGED_ROLES, name))
        summary += f"The catalogs hold {_more(names[:3], len(names))}."
        if reached:
            summary += f" On this map, that reaches {_reached_groups(graph, reached, evidence)}."
    return _hit(
        rule_id="permission_to_packages",
        scope="grant",
        disposition=Disposition.WATCH if graph.catalog == {} else Disposition.APPROVE,
        title="Application can hand out what access packages hold",
        summary=summary,
        action=(
            f"Remove {grant.permission} from {principal.name}. If it only assigns certain packages, make it an "
            f"access package assignment manager on their catalog instead."
        ),
        impact=impact,
        rollback=f"Restore {grant.permission} for {principal.name}.",
        principal=principal,
        grant=grant,
        resource=graph.resource(grant.resource_id),
        evidence=evidence,
    )


def _permission_to_groups(graph: TrustGraph, grant: Grant, reached: list[Grant]) -> RuleHit:
    principal = graph.principal(grant.principal_id)
    them, itself, they_do = _pronouns(principal)
    powers, scope = opens(grant), role_scope(grant)
    kinds = {power.partition("_")[0] for power in powers if power.endswith("_members")}
    if "pim_members" in powers:
        which = "any group in PIM for Groups, including one that can hold an Entra role"
    elif "role_groups" in powers:
        which = "a group that can hold an Entra role"
    else:
        kind = {frozenset({"security"}): "security ", frozenset({"m365"}): "Microsoft 365 "}.get(frozenset(kinds), "")
        which = f"any {kind}group that cannot hold an Entra role"
    if scope:
        which += " and is in the part of the directory this role is scoped to"
    in_unit = scope.lower().startswith("/administrativeunits/")
    protected = "Groups synced from on-premises" + ("" if in_unit else " or in a restricted management unit")
    other = "a user it picks" if principal.kind in APPS else "another user"
    note = _scope_note(graph, grant)
    summary = (
        f"{_held_text(graph, grant)} That lets {them} add {itself}, or {other}, to {which}. "
        f"{they_do} not need to own the group. {protected} are protected. "
    )
    evidence: dict[str, str] = {}
    name = _role_name(graph, grant)
    impact = f"{principal.name} -> members of any unprotected group via {name}"
    leaves_out = "the groups that hold access"
    if reached:
        summary += f"On this map, that reaches {_reached_groups(graph, reached, evidence)}."
        first = graph.principal(reached[0].principal_id).name
        leaves_out = first
        impact = f"{principal.name} -> {first} -> {_access_name(graph, reached[0])}"
    else:
        if not note:
            evidence["watch_because"] = "no_mapped_group_access"
        summary += (
            "No group on this map gives it anything sensitive. On a tenant, the map reads only the groups "
            "that hold an Entra role or Azure access it found, so other groups can hold more."
        )
    action, rollback = _writer_fix(
        graph, grant, _OWN_GROUPS, f"scope it to an administrative unit that leaves out {leaves_out}"
    )
    who = "Group members" if principal.kind == PrincipalKind.GROUP else _who(principal)
    return _hit(
        rule_id="permission_to_groups",
        scope="grant",
        disposition=Disposition.APPROVE if reached or note else Disposition.WATCH,
        title=f"{who} can change who is in groups",
        summary=summary + note,
        action=action,
        impact=impact,
        rollback=rollback,
        principal=principal,
        grant=grant,
        resource=graph.resource(grant.resource_id),
        evidence=evidence,
    )


_UNNAMED = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


def unnamed_permission(grant: Grant) -> bool:
    """True when the map has only the id of an app permission, so it cannot tell what it allows.

    An all-zero id is default access, which carries no permission.
    """

    return (
        grant.mechanism == Mechanism.OAUTH_CONSENT
        and _UNNAMED.fullmatch(grant.permission) is not None
        and set(grant.permission) != {"0", "-"}
    )


def _standing_privileged_role(
    graph: TrustGraph, principal: Principal, grant: Grant, resource: Resource
) -> RuleHit | None:
    if resource.kind != ResourceKind.DIRECTORY_ROLE:
        return None
    if not is_privileged(grant.permission):
        return None
    if not grant.standing:
        return None
    cold = is_cold(grant.last_used_days, grant.created_days_ago)
    if not cold and joined_only_through_steps(graph, principal):
        # Nobody holds the role until they get into the group, so each way in is judged instead.
        return None
    if cold:
        disposition = Disposition.AUTO
        action = (
            f"Remove the unused standing {grant.permission} assignment {grant.id} "
            f"from {principal.name}."
        )
        evidence = {"auto_because": "cold", "cold_days": str(COLD_DAYS)}
    else:
        disposition = Disposition.APPROVE
        action = (
            f"Convert {principal.name}'s standing {grant.permission} assignment "
            f"{grant.id} to just-in-time eligible access."
        )
        apps = [
            member.name
            for member in (graph.principals.get(member_id) for member_id in principal.member_ids)
            if member is not None and member.kind in CANNOT_ACTIVATE
        ]
        if principal.kind in CANNOT_ACTIVATE:
            action = (
                f"Replace {principal.name}'s standing {grant.permission} assignment {grant.id} with only "
                f"the permissions it needs. An application cannot activate a role in PIM."
            )
        elif apps:
            action += (
                f" An application cannot activate a role in PIM, so first give {_join(apps)} "
                f"only the permissions needed outside this group."
            )
        if grant.outside_pim and (
            grant.start_unread or (grant.created_days_ago is not None and grant.created_days_ago <= DRIFT_DAYS)
        ):
            action = f"{_check_assigner(graph, grant)} {action}"
        evidence = {}
    return _hit(
        rule_id="standing_privileged_role",
        scope="grant",
        disposition=disposition,
        title="Standing privileged role",
        summary=(
            f"{principal.name} has standing {grant.permission}, "
            f"{_use_phrase(grant.last_used_days)}.{_start_phrase(grant)}"
        ),
        action=action,
        impact=_grant_impact(principal, grant, resource),
        rollback=(
            f"Restore standing assignment {grant.id} ({grant.permission}) on {principal.name}."
        ),
        principal=principal,
        grant=grant,
        resource=resource,
        evidence=evidence,
    )


def _unguarded_activation(
    graph: TrustGraph, principal: Principal, grant: Grant, resource: Resource
) -> RuleHit | None:
    if resource.kind != ResourceKind.DIRECTORY_ROLE:
        return None
    if not is_privileged(grant.permission):
        return None
    if grant.standing or not live_grant(graph, grant):
        return None
    if principal.kind == PrincipalKind.GROUP and not has_active_person(graph, principal):
        # Nobody is in the group yet. Each person who can get in is judged on the whole way.
        if any(person.kind in PEOPLE for person, _ in ways_into(graph, principal.id)):
            return None
    state = activation_state(graph, grant)
    title = {
        "unread": "Privileged role activation settings were not read",
        "context_unread": "Conditional Access behind a privileged role was not read",
        "context_unevaluated": "Conditional Access behind a privileged role was not evaluated",
    }.get(state, "Privileged role can be activated without approval or MFA")
    fix, also = _activation_fix(graph, grant, "", principal)
    evidence = {"pim": grant.pim, "activation": state}
    _note_context(graph, evidence, grant)
    held = "is eligible in PIM for" if grant.pim == "eligible" else "has activated"
    return _hit(
        rule_id="unguarded_activation",
        scope="grant",
        disposition=Disposition.APPROVE,
        title=title,
        summary=f"{principal.name} {held} {grant.permission}. {activation_sentence(graph, grant)}".strip()
        + (_start_phrase(grant) if grant.assigned_by_name or grant.assigner_unread else ""),
        action=f"{fix}.{also}",
        impact=_grant_impact(principal, grant, resource),
        rollback=f"Restore the earlier PIM activation settings for {grant.permission}.",
        principal=principal,
        grant=grant,
        resource=resource,
        evidence=evidence,
    )


def _group_path_to_role(
    graph: TrustGraph, principal: Principal, grant: Grant, resource: Resource
) -> list[RuleHit]:
    """Rank each person who can get into a group that holds a privileged role, and each application in it."""

    if resource.kind != ResourceKind.DIRECTORY_ROLE or not is_privileged(grant.permission):
        return []
    if principal.kind != PrincipalKind.GROUP:
        return []
    found: dict[str, list[Route]] = {}
    for route in routes(graph, grant):
        # A person who is an active member already holds the role, and the group's own finding covers that.
        # Its advice is just-in-time access, which an application cannot use, so an application is ranked here.
        joins = route.steps and route.person.id not in principal.member_ids
        if (joins or route.person.kind in APPS) and live_route(graph, grant, route):
            found.setdefault(route.person.id, []).append(route)
    hits: list[RuleHit] = []
    for ways in found.values():
        route = ways[0]
        person = route.person
        evidence = {"person_id": person.id, "group_id": principal.id}
        _add_route_evidence(graph, evidence, grant, route)
        _add_other_ways(evidence, [(grant, way) for way in ways[1:]])
        pim = activation_sentence(graph, grant, route.activates) if grant.pim else ""
        title = f"{_who(person)} can get into a group that holds a privileged role"
        if not route.steps:
            title = "Application holds a privileged role through a group"
            action = f"Remove {person.name} from {principal.name}, and give it only the permissions it needs."
            if person.kind in CANNOT_ACTIVATE:
                action += " An application cannot activate a role in PIM."
            rollback = f"Add {person.name} back to {principal.name}."
            evidence["fix_member_id"] = person.id
        elif grant.pim and route.app_writer is None:
            fix, also = _activation_fix(graph, grant, "", person)
            action = f"{fix}, or remove {person.name}'s access to {principal.name}.{also}"
            rollback = f"Restore the earlier PIM activation settings for {grant.permission}."
        else:
            action, rollback, step = _step_fix(graph, route)
            evidence["fix_grant_ids"] = step.id
        hits.append(
            _hit(
                rule_id="group_path_to_role",
                scope="grant",
                disposition=Disposition.APPROVE,
                title=title,
                summary=f"{_way_text(graph, route)}{_group_holds(principal, grant, '')}{pim}".strip(),
                action=action,
                impact=f"{person.name} -> {principal.name} -> {resource.name} via {grant.permission}",
                rollback=rollback,
                principal=person,
                grant=grant,
                resource=resource,
                evidence=evidence,
            )
        )
    return hits


def _role_group_unread(
    graph: TrustGraph, principal: Principal, grant: Grant, resource: Resource
) -> RuleHit | None:
    """Keep a group's privileged role visible when the map did not read everyone who can get in."""

    if resource.kind != ResourceKind.DIRECTORY_ROLE or not (is_privileged(grant.permission) or opens(grant)):
        return None
    missing = group_unread(graph, grant)
    if not missing:
        return None
    return _hit(
        rule_id="role_group_unread",
        scope="grant",
        disposition=Disposition.APPROVE,
        title="Not everyone who can get into a privileged group was read",
        summary=(
            f"{_group_holds(principal, grant, '')}The map did not read {_join(list(missing))}, "
            f"so it cannot show everyone who can get {grant.permission}."
        ),
        action=f"Read {_join(list(missing))} before treating {grant.permission} on {principal.name} as clear.",
        impact=_grant_impact(principal, grant, resource),
        rollback="The finding stays until a later map reads who can get into the group.",
        principal=principal,
        grant=grant,
        resource=resource,
        evidence={"group_id": principal.id, "unread": "group_access_unread"},
    )


def group_unread(graph: TrustGraph, grant: Grant) -> tuple[str, ...]:
    """What was not read about who can use a grant that a group holds.

    Approval or MFA in PIM holds for everyone, so it settles the question. An
    authentication context depends on the person, so it does not.
    """

    holder = graph.principals.get(grant.principal_id)
    if holder is None or holder.kind != PrincipalKind.GROUP:
        return ()
    if not grant.standing and (not grant.pim or guards_everyone(grant)):
        return ()
    return unread_ways(graph, holder.id)


def live_route(graph: TrustGraph, grant: Grant, route: Route) -> bool:
    """True when nothing on the way asks this person for approval, MFA, or an equal control."""

    return all(live_grant(graph, item, route.activates) for item in (*route.steps, grant))


def _steps_text(graph: TrustGraph, route: Route) -> str:
    """Each step the person takes to get into the group, and what PIM asks for on the way."""

    person = route.person
    parts: list[str] = []
    inside = ""
    for step in route.steps:
        holder = graph.principal(step.principal_id)
        group = graph.principal(step_group(step)).name
        if holder.kind == PrincipalKind.GROUP:
            if not inside:
                parts.append(f"{person.name} is a member of {holder.name}.")
            elif inside != holder.id:
                parts.append(f"{graph.principal(inside).name} is inside {holder.name}.")
        until = f" until {step.ends}" if step.pim == "activated" and step.ends else ""
        if is_writer(step):
            them = _pronouns(holder)[0]
            parts.append(f"{holder.name} {_has_role(graph, step)}, which lets {them} change who is in {group}.")
        elif step.permission == OWNER:
            verb = {"eligible": "is eligible in PIM to own", "activated": "has activated ownership of"}
            parts.append(f"{holder.name} {verb.get(step.pim, 'owns')} {group}{until}, and an owner can add members.")
        else:
            verb = {"activated": "has activated membership of"}
            parts.append(f"{holder.name} {verb.get(step.pim, 'is eligible in PIM to join')} {group}{until}.")
        if step.pim:
            parts.append(activation_sentence(graph, step, route.activates).strip())
        inside = step_group(step)
    if inside and route.group is not None and inside != route.group.id:
        parts.append(f"{graph.principal(inside).name} is inside {route.group.name}.")
    return " ".join(parts) + " " if parts else ""


def _way_text(graph: TrustGraph, route: Route) -> str:
    """How someone is in a group, or gets into it."""

    if route.group is None:
        return ""
    return _steps_text(graph, route) or f"{route.person.name} is a member of {route.group.name}. "


def _group_holds(group: Principal, grant: Grant, where: str) -> str:
    if grant.pim == "eligible":
        return f"The group {group.name} is eligible in PIM for {grant.permission}{where}. "
    if grant.pim == "activated":
        until = f" until {grant.ends}" if grant.ends else ""
        return f"The group {group.name} has {grant.permission}{where}, activated in PIM{until}. "
    return f"The group {group.name} has standing {grant.permission}{where}. "


def _step_fix(graph: TrustGraph, route: Route) -> tuple[str, str, Grant]:
    """The change on the group that closes the route: a PIM setting when there is one, or an owner to remove."""

    person = route.person
    step = route.app_writer or next((item for item in route.steps if item.pim), None) or route.steps[0]
    group = graph.principal(step_group(step)).name
    if is_writer(step):
        action, rollback = _writer_fix(
            graph, step, _OWN_GROUPS, f"scope it to an administrative unit that leaves out {group}"
        )
        return action, rollback, step
    if not step.pim:
        return (
            f"Remove {person.name} as an owner of {group}. Entra keeps at least one owner on a group, "
            f"so add another first if {person.name} is the last.",
            f"Restore {person.name} as an owner of {group}.",
            step,
        )
    holder = graph.principal(step.principal_id)
    whose = holder.name if holder.kind != PrincipalKind.GROUP else f"the group {holder.name}"
    fix, also = _activation_fix(graph, step, "", person)
    what = "eligibility" if step.pim == "eligible" else "access"
    return (
        f"{fix}, or remove {whose}'s {what} there.{also}",
        f"Restore the earlier PIM activation settings for {_access_words(graph, step)}.",
        step,
    )


def _add_route_evidence(graph: TrustGraph, evidence: dict[str, str], grant: Grant, route: Route) -> None:
    """Record the PIM grant that decides the route, and every step on it."""

    if route.steps:
        evidence["group_step_ids"] = ",".join(step.id for step in route.steps)
    held = grant if grant.pim else next((step for step in route.steps if step.pim), None)
    if held is None:
        return
    evidence["pim"] = held.pim
    evidence["activation"] = activation_state(graph, held, route.activates)
    if held.activation_context:
        _note_context(graph, evidence, held, route.activates)


def _add_other_ways(evidence: dict[str, str], ways: list[tuple[Grant, Route]]) -> None:
    """Name the grants on the person's other live ways to the same access, so none is listed as clear."""

    ids = dict.fromkeys(item.id for grant, route in ways for item in (grant, *route.steps))
    if ids:
        evidence["also_grant_ids"] = ",".join(ids)


def _expired_exception(principal: Principal, grant: Grant, resource: Resource) -> RuleHit | None:
    exception = grant.exception
    if exception is None or not exception.expired:
        return None
    return _hit(
        rule_id="expired_exception",
        scope="grant",
        disposition=Disposition.AUTO,
        title="Expired exception still grants access",
        summary=(
            f"{principal.name} still has {grant.permission} on {resource.name} under "
            f"exception \"{exception.reason}\", which ended {exception.expires_on}."
        ),
        action=(
            f"Remove expired exception \"{exception.reason}\" and grant {grant.id} "
            f"({grant.permission} on {resource.name}) for {principal.name}. "
            f"The exception ended {exception.expires_on}."
        ),
        impact=_grant_impact(principal, grant, resource),
        rollback=(
            f"Restore grant {grant.id} and the exception \"{exception.reason}\" owned by "
            f"{exception.owner_id}. Set a new expiry if the access is still required."
        ),
        principal=principal,
        grant=grant,
        resource=resource,
        evidence={"auto_because": "expired_exception"},
    )


def _unattested_sensitive_access(
    principal: Principal, grant: Grant, resource: Resource
) -> RuleHit | None:
    if principal.kind not in ATTESTATION_KINDS:
        return None
    if principal.attested:
        return None
    if resource.sensitivity not in SENSITIVE:
        return None
    return _hit(
        rule_id="unattested_sensitive_access",
        scope="grant",
        disposition=Disposition.APPROVE,
        title="Sensitive access without attestation",
        summary=(
            f"{principal.name} ({principal.kind.value}) can reach {resource.name} "
            f"({resource.sensitivity.value}) without attestation."
        ),
        action=(
            f"Require attestation for {principal.name} before honoring grant {grant.id} "
            f"on {resource.name}, or remove the grant."
        ),
        impact=_grant_impact(principal, grant, resource),
        rollback=(
            f"Restore grant {grant.id} ({grant.permission} on {resource.name}) for "
            f"{principal.name}."
        ),
        principal=principal,
        grant=grant,
        resource=resource,
    )


def _stale_secret(graph: TrustGraph, principal: Principal) -> RuleHit | None:
    if principal.kind not in CREDENTIAL_KINDS:
        return None
    age = principal.secret_age_days
    if age is None or age <= SECRET_MAX_DAYS:
        return None
    cold = is_cold(principal.last_used_days, principal.created_days_ago)
    grant = hottest_grant(graph, principal)
    resource = graph.resource(grant.resource_id) if grant is not None else None
    if cold:
        disposition = Disposition.AUTO
        action = (
            f"Disable the credential on {principal.name}. It is {age} days old and "
            f"unused in the {COLD_DAYS}-day window."
        )
        evidence = {"auto_because": "cold", "cold_days": str(COLD_DAYS)}
        rollback = f"Re-enable the prior credential for {principal.name}."
    else:
        disposition = Disposition.APPROVE
        action = (
            f"Rotate the credential on {principal.name}. It is {age} days old and still in use."
            if principal.last_used_days is not None
            else f"Rotate the credential on {principal.name}. It is {age} days old. The map did not read when it "
            "was last used, so check that before you remove the old one."
        )
        evidence = {}
        rollback = (
            f"Restore the prior credential for {principal.name} and revoke the replacement "
            f"if one was issued."
        )
    return _hit(
        rule_id="stale_secret",
        scope="principal",
        disposition=disposition,
        title="Credential is past the rotation window",
        summary=(
            f"{principal.name} authenticates with a credential that is {age} days old, "
            f"{_use_phrase(principal.last_used_days)}."
        ),
        action=action,
        impact=_principal_impact(graph, principal),
        rollback=rollback,
        principal=principal,
        grant=grant,
        resource=resource,
        evidence=evidence,
    )


def _unowned_principal(graph: TrustGraph, principal: Principal) -> RuleHit | None:
    if principal.kind not in NHI_KINDS:
        return None
    if accountable(principal):
        return None
    created = principal.created_days_ago
    sensitive = reaches_sensitive(graph, principal)
    grant = hottest_grant(graph, principal)
    resource = graph.resource(grant.resource_id) if grant is not None else None
    person = proposed_person(graph)
    ai_agent = principal.kind == PrincipalKind.AI_AGENT
    role = "sponsor" if ai_agent else "owner"
    who = person.name if person is not None else "an accountable person"
    age = "The map did not read how old it is" if created is None else f"It is {created} days old"
    if created is not None and created < OWNER_GRACE_DAYS:
        disposition = Disposition.WATCH
        reach = "It can reach sensitive data." if sensitive else "It has no sensitive grant yet."
        action = (
            f"Assign {who} as {role} of {principal.name} before it is {OWNER_GRACE_DAYS} days old "
            f"({created} days old now). {reach}"
        )
        evidence = {"watch_because": "inside_owner_grace"}
    elif sensitive:
        disposition = Disposition.APPROVE
        action = (
            f"Assign {who} as {role} of {principal.name} or disable it. "
            f"{age}{', and it' if created is None else ' and'} can reach sensitive data."
        )
        evidence = {}
    else:
        disposition = Disposition.WATCH
        action = (
            f"Assign {who} as {role} of {principal.name} or remove it if it is abandoned. "
            f"{age}{', and it' if created is None else ' and'} has no sensitive grant."
        )
        evidence = {"watch_because": "no_sensitive_path"}
    if person is not None:
        evidence["proposed_person_id"] = person.id
    if ai_agent:
        evidence["accountability"] = "sponsor"
        title = "AI principal has no sponsor"
        summary = (
            f"{principal.name} has no sponsor. A sponsor answers for the agent and "
            f"does not manage its credentials."
        )
        rollback = f"Clear the sponsor on {principal.name} if that assignment was wrong."
    else:
        evidence["accountability"] = "owner"
        title = "Non-human principal has no owner"
        summary = f"{principal.name} ({principal.kind.value}) has no accountable owner."
        rollback = (
            f"Clear the owner on {principal.name} if that assignment was wrong, and "
            f"re-enable the principal if it was disabled."
        )
    return _hit(
        rule_id="unowned_principal",
        scope="principal",
        disposition=disposition,
        title=title,
        summary=summary,
        action=action,
        impact=_principal_impact(graph, principal),
        rollback=rollback,
        principal=principal,
        grant=grant,
        resource=resource,
        evidence=evidence,
    )


def _owner_can_add_credential(graph: TrustGraph, principal: Principal) -> list[RuleHit]:
    # A managed identity service principal cannot be modified directly.
    # Azure manages its credentials. An owner cannot add a secret to it.
    if principal.kind == PrincipalKind.WORKLOAD:
        return []
    if principal.kind not in CREDENTIAL_KINDS:
        return []
    grant = credential_grant(graph, principal)
    if grant is None:
        return []
    resource = graph.resource(grant.resource_id)
    capable = _capable(grant, resource)
    disposition = Disposition.APPROVE if capable else Disposition.WATCH
    hits: list[RuleHit] = []
    instance_locked = bool({"credentials", "agent"} & set(principal.locks))
    for owner_id in credential_owners(principal):
        owner = graph.principals.get(owner_id)
        if owner is None:
            continue
        if principal.kind == PrincipalKind.AI_AGENT:
            action = (
                f"Replace {owner.name} as owner of {principal.name} with a sponsor. "
                f"A sponsor answers for the agent and cannot add a credential. "
                f"Move {principal.name} to a managed identity or a federated credential."
            )
        else:
            action = (
                f"Remove {owner.name} as owner of {principal.name}, or require approval "
                f"before a credential is added. Prefer a managed identity or a federated "
                f"credential so ownership does not carry {grant.permission} on {resource.name}."
            )
        evidence = {
            "owner_id": owner.id,
            "owned_id": principal.id,
            "owned_name": principal.name,
            "credential_grant_id": grant.id,
        }
        thing = principal.name
        if owner_id in principal.registration_owner_ids:
            evidence["registration_id"] = principal.registration_id
            evidence["owner_of"] = "both"
            if instance_locked or owner_id not in _instance_owners(principal):
                evidence["owner_of"] = "registration"
                kind = "agent identity blueprint" if "agent" in principal.locks else "app registration"
                thing = f"the {kind} of {principal.name}"
        holds = "holds"
        if grant.principal_id != principal.id:
            evidence["group_id"] = grant.principal_id
            if principal.id not in graph.principal(grant.principal_id).member_ids:
                holds = "can reach"
        if not capable:
            evidence["watch_because"] = "narrow_owned_access"
        hits.append(
            _hit(
                rule_id="owner_can_add_credential",
                scope="principal",
                disposition=disposition,
                title="Owner can add a credential and sign in as the app",
                summary=(
                    f"{owner.name} owns {thing}. An owner can add a secret or certificate "
                    f"and authenticate as {principal.name}, which {holds} {grant.permission} on "
                    f"{resource.name}{_through(graph, principal, grant)}. That path does not require a directory role to be active."
                ),
                action=action,
                impact=(
                    f"{owner.name} -> credential on {principal.name} -> {resource.name} "
                    f"({resource.sensitivity.value}) via {grant.permission}"
                ),
                rollback=f"Restore {owner.name} as owner of {principal.name}.",
                principal=owner,
                grant=grant,
                resource=resource,
                evidence=evidence,
            )
        )
    return hits


def _managed_identity_use(graph: TrustGraph, identity: Principal) -> list[RuleHit]:
    """Rank who can use a managed identity through the Azure resource that runs it."""

    if identity.kind != PrincipalKind.WORKLOAD:
        return []
    hosts = [graph.resources[host_id] for host_id in graph_hosts(identity) if host_id in graph.resources]
    if not hosts:
        return []
    if credential_grant(graph, identity) is None:
        return []
    found: dict[str, list[tuple[Resource, Grant, Route, str, Grant]]] = {}
    for host in hosts:
        for grant in graph.grants.values():
            if not graph.reaches(grant, host.id):
                continue
            data_grant = credential_grant(graph, identity, (grant,))
            if data_grant is None:
                continue
            for route in routes(graph, grant):
                if route.person.id == identity.id or not live_route(graph, grant, route):
                    continue
                how = access_for(graph, grant, host.id, route.person.id, route.joined)
                if how:
                    found.setdefault(route.person.id, []).append((host, grant, route, how, data_grant))
    hits: list[RuleHit] = []
    for ways in found.values():
        ways.sort(key=lambda way: len(way[2].steps))
        hit = _use_hit(graph, identity, *ways[0])
        _add_other_ways(hit.evidence, [(way[1], way[2]) for way in ways[1:]])
        hits.append(hit)
    return hits


def _already_holds(graph: TrustGraph, data_grant: Grant, grant: Grant) -> bool:
    """True when the grant already gives what the identity's grant gives."""

    return data_grant.permission == grant.permission and graph.reaches(grant, data_grant.resource_id)


def _capable(grant: Grant, resource: Resource) -> bool:
    return (
        is_broad(grant.permission)
        or is_privileged(grant.permission)
        or resource.sensitivity in SENSITIVE
        or bool(opens(grant))
    )


def _use_hit(
    graph: TrustGraph,
    identity: Principal,
    host: Resource,
    grant: Grant,
    route: Route,
    how: str,
    data_grant: Grant,
) -> RuleHit:
    data_resource = graph.resource(data_grant.resource_id)
    capable = _capable(data_grant, data_resource)
    disposition = Disposition.APPROVE if capable else Disposition.WATCH
    person, group = route.person, route.group
    assigned = graph.resource(grant.resource_id)
    evidence = {
        "person_id": person.id,
        "identity_id": identity.id,
        "identity_name": identity.name,
        "host_resource_id": host.id,
        "host_grant_id": grant.id,
        "assignment_scope": assigned.id,
        "data_grant_id": data_grant.id,
        "data_permission": data_grant.permission,
    }
    if assigned.id != host.id:
        evidence["inherited"] = "true"
    if group is not None:
        evidence["group_id"] = group.id
    if how != "run":
        evidence["via"] = how
    if grant.condition:
        evidence["condition"] = "unevaluated"
    _add_route_evidence(graph, evidence, grant, route)
    if not capable:
        evidence["watch_because"] = "narrow_managed_identity_access"
    where = host.name if assigned.id == host.id else f"{assigned.name}, which reaches {host.name}"
    through = "" if group is None else f" through the group {group.name}"
    holder = person.name if group is None else f"the group {group.name}"
    if group is not None and route.steps:
        holds = _steps_text(graph, route) + _group_holds(group, grant, f" on {where}")
    elif grant.pim == "eligible":
        holds = f"{person.name} is eligible in PIM for {grant.permission} on {where}{through}. "
    elif grant.pim == "activated":
        until = f" until {grant.ends}" if grant.ends else ""
        holds = f"{person.name} has {grant.permission} on {where}{through}, activated in PIM{until}. "
    else:
        holds = f"{person.name} has standing {grant.permission} on {where}{through}. "
    pim = activation_sentence(graph, grant, route.activates) if grant.pim else ""
    itself = "itself" if person.kind in APPS else "themselves"
    actor = person.name
    if route.app_writer is not None:
        # The application can add a user, so the access goes to whoever it picks.
        actor, itself = "whoever it adds", "themselves"
    if how == "login":
        lets = (
            f"That role can sign in to {host.name}, and code there can request a token "
            f"for {identity.name}, a managed identity. "
        )
    elif how == "assign_roles":
        lets = (
            f"That role can write role assignments, so {actor} can give {itself} "
            f"a role that runs {host.name} and use {identity.name}, a managed identity. "
        )
    else:
        lets = f"That lets {actor} use {identity.name}, a managed identity. "
    data_through = _through(graph, identity, data_grant)
    condition = "The assignment has a condition. The map did not evaluate it. " if grant.condition else ""
    if grant.pim and route.app_writer is None:
        fix, also = _activation_fix(graph, grant, f" on {assigned.name}", person)
        leave = f"{person.name}'s eligibility" if group is None else f"{person.name} from {group.name}"
        if route.steps:
            leave = f"{person.name}'s access to {group.name}"
        action = f"{fix}, or remove {leave}.{also}"
        rollback = f"Restore the earlier PIM activation settings for {grant.permission} on {assigned.name}."
    elif route.steps:
        action, rollback, step = _step_fix(graph, route)
        evidence["fix_grant_ids"] = step.id
    else:
        action = (
            f"Remove {person.name}'s standing {grant.permission} on {assigned.name}, "
            f"or require approval before that Azure resource can use {identity.name}."
            if group is None
            else (
                f"Remove the group {group.name}'s standing {grant.permission} on {assigned.name}, "
                f"or remove {person.name} from {group.name}."
            )
        )
        rollback = f"Restore standing {grant.permission} on {assigned.name} for {holder}."
    return _hit(
        rule_id="managed_identity_use",
        scope="principal",
        disposition=disposition,
        title=f"{_who(person)} can use a managed identity through its Azure resource",
        summary=(
            f"{holds}{pim}{lets}{condition}"
            f"Azure manages the identity's credentials, and an owner cannot add a secret to it. "
            f"{identity.name} holds {data_grant.permission} on {data_resource.name}{data_through}."
        ),
        action=action,
        impact=(
            f"{person.name} -> {host.name} -> {identity.name} -> {data_resource.name} "
            f"({data_resource.sensitivity.value}) via {data_grant.permission}"
        ),
        rollback=rollback,
        principal=person,
        grant=grant,
        resource=data_resource,
        evidence=evidence,
    )


def can_assign_managed_identity(permission: str) -> bool:
    """True when the assignment can attach a user-assigned identity to a resource."""

    if permission in {"Owner", "Contributor", "Managed Identity Operator"}:
        return True
    if permission.endswith("Contributor"):
        return True
    lowered = permission.lower()
    return "userassignedidentities/assign" in lowered or lowered.endswith("/assign/action")


def _managed_identity_attach(graph: TrustGraph, identity: Principal) -> list[RuleHit]:
    """Rank who can attach a user-assigned identity to a resource where they can run code."""

    if identity.kind != PrincipalKind.WORKLOAD or identity.identity_scope != "user":
        return []
    if not identity.rbac_read or not graph_hosts(identity):
        return []
    if credential_grant(graph, identity) is None:
        return []
    identity_resource = identity.identity_resource_id
    current_hosts = set(graph_hosts(identity))
    hits: list[RuleHit] = []
    for held in _azure_ways(graph).values():
        assign = _assign_way(graph, held, identity_resource)
        run = _run_way_elsewhere(graph, held, current_hosts)
        if assign is None or run is None:
            continue
        assign_grant, assign_route = assign
        run_grant, run_route = run
        run_host = graph.resource(run_grant.resource_id)
        person = assign_route.person
        data_grant = credential_grant(graph, identity, (assign_grant, run_grant))
        if person.id == identity.id or data_grant is None:
            continue
        data_resource = graph.resource(data_grant.resource_id)
        capable = _capable(data_grant, data_resource)
        disposition = Disposition.APPROVE if capable else Disposition.WATCH
        evidence = {
            "person_id": person.id,
            "identity_id": identity.id,
            "identity_name": identity.name,
            "assign_grant_id": assign_grant.id,
            "host_grant_id": run_grant.id,
            "host_resource_id": run_host.id,
            "data_grant_id": data_grant.id,
            "data_permission": data_grant.permission,
        }
        if not capable:
            evidence["watch_because"] = "narrow_managed_identity_access"
        legs = [leg for leg in (assign, run) if leg[1].group is not None]
        steps = tuple(dict.fromkeys(step.id for _, route in legs for step in route.steps))
        if steps:
            evidence["group_step_ids"] = ",".join(steps)
        evidence["also_grant_ids"] = run_grant.id
        pim_grants = [grant for grant in (assign_grant, run_grant) if grant.pim]
        activates = next((leg[1].activates for leg in (assign, run) if leg[0].pim), person.id)
        if pim_grants:
            evidence["pim"] = pim_grants[0].pim
            evidence["activation"] = activation_state(graph, pim_grants[0], activates)
            _note_context(graph, evidence, pim_grants[0], activates)
        # The path needs both roles, so the task ends one. That is the right to assign the identity, because
        # the person may need the other one for their own work.
        assign_scope = graph.resource(assign_grant.resource_id).name
        gives = f"{person.name}'s standing {assign_grant.permission} on {assign_scope}"
        action = f"Remove {gives}, which allows assigning {identity.name}."
        if run_grant.id != assign_grant.id:
            action += (
                f" {run_grant.permission} on {run_host.name} stays. "
                f"To remove that one instead, deny this task and remove it in Azure."
            )
        rollback = f"Restore {gives}."
        written = next((leg for leg in legs if leg[1].app_writer is not None), None)
        stepped = written or next((leg for leg in legs if leg[1].steps), None)
        if pim_grants and written is None:
            role = pim_grants[0]
            scope = graph.resource(role.resource_id).name
            fix, also = _activation_fix(graph, role, f" on {scope}", graph.principal(activates))
            action = f"{fix}.{also}"
            rollback = f"Restore the earlier PIM activation settings for {role.permission} on {scope}."
            evidence["fix_role_id"] = role.id
        elif stepped is not None:
            action, rollback, step = _step_fix(graph, stepped[1])
            evidence["fix_grant_ids"] = step.id
            _add_route_evidence(graph, evidence, *stepped)
            evidence["group_step_ids"] = ",".join(steps)
        elif legs:
            grant, route = legs[0]
            where = graph.resource(grant.resource_id).name
            action = (
                f"Remove {person.name} from {route.group.name}, "
                f"or remove the group's standing {grant.permission} on {where}."
            )
            rollback = f"Restore standing {grant.permission} on {where} for the group {route.group.name}."
            evidence["fix_grant_ids"] = grant.id
        hits.append(
            _hit(
                rule_id="managed_identity_attach",
                scope="principal",
                disposition=disposition,
                title=(
                    "Application can attach a user-assigned identity where it can run code"
                    if person.kind in APPS
                    else "Person can attach a user-assigned identity where they can run code"
                ),
                summary=(
                    "".join(_leg_text(graph, grant, route) for grant, route in dict.fromkeys(legs))
                    + f"{person.name} can assign {identity.name} and has {_held(run_grant)} "
                    f"on {run_host.name}. "
                    + (activation_sentence(graph, pim_grants[0], activates) if pim_grants else "")
                    + f"A user-assigned identity can be attached to another resource. "
                    f"{identity.name} holds {data_grant.permission} on {data_resource.name}"
                    f"{_through(graph, identity, data_grant)}."
                ),
                action=action,
                impact=(
                    f"{person.name} -> attach {identity.name} on {run_host.name} -> {data_resource.name} "
                    f"({data_resource.sensitivity.value}) via {data_grant.permission}"
                ),
                rollback=rollback,
                principal=person,
                grant=assign_grant,
                resource=data_resource,
                evidence=evidence,
            )
        )
    return hits


def _held(grant: Grant) -> str:
    if grant.pim:
        return f"{grant.permission}, {grant.pim} in PIM,"
    return f"standing {grant.permission}"


def _leg_text(graph: TrustGraph, grant: Grant, route: Route) -> str:
    """How the person holds one Azure role through a group."""

    if route.group is None:
        return ""
    return _way_text(graph, route) + _group_holds(route.group, grant, f" on {graph.resource(grant.resource_id).name}")


def _azure_ways(graph: TrustGraph, live: bool = True) -> dict[str, list[tuple[Grant, Route]]]:
    """The live Azure roles each person can use, held directly first. Without `live`, the guarded ones too."""

    found: dict[str, list[tuple[Grant, Route]]] = {}
    for grant in graph.grants.values():
        if is_step(grant) or not (can_assign_identity(grant) or azure_access(grant, grant.resource_id)):
            continue
        for route in routes(graph, grant):
            if not live or live_route(graph, grant, route):
                found.setdefault(route.person.id, []).append((grant, route))
    for ways in found.values():
        ways.sort(key=lambda way: (len(way[1].steps), way[1].group is not None))
    return found


def _assign_way(
    graph: TrustGraph, held: list[tuple[Grant, Route]], identity_resource: str | None
) -> tuple[Grant, Route] | None:
    for grant, route in held:
        if not can_assign_identity(grant):
            continue
        if identity_resource and (
            grant.resource_id == identity_resource or graph.reaches(grant, identity_resource)
        ):
            return grant, route
        if identity_resource is None:
            return grant, route
    return None


def _run_way_elsewhere(
    graph: TrustGraph, held: list[tuple[Grant, Route]], current_hosts: set[str]
) -> tuple[Grant, Route] | None:
    for grant, route in held:
        if access_for(graph, grant, grant.resource_id, route.person.id, route.joined) not in {"run", "login"}:
            continue
        resource = graph.resources.get(grant.resource_id)
        if resource is None:
            continue
        if resource.id in current_hosts:
            continue
        if any(host_id in grant.applies_to for host_id in current_hosts):
            continue
        if any(graph.covers(resource.id, host_id) or graph.covers(host_id, resource.id) for host_id in current_hosts):
            # A grant on the current host, or on a parent that already reaches it,
            # is the use path. Attach is the path onto a different resource.
            if resource.id in current_hosts or any(graph.covers(grant.resource_id, host_id) for host_id in current_hosts):
                continue
        return grant, route
    return None


RUN_ROLES = frozenset(
    {
        "Owner",
        "Contributor",
        "Virtual Machine Contributor",
        "Website Contributor",
    }
)


def can_run_azure_resource(permission: str) -> bool:
    """True when the Azure assignment can change or run the resource.

    Reader is */read. It does not let a person change what runs on the resource,
    and it does not let that person use a managed identity hosted there.
    """

    if permission in RUN_ROLES or permission.endswith("Contributor"):
        return True
    if permission.endswith("/write") or "/write" in permission:
        return True
    if not permission.endswith("/action"):
        return False
    lowered = permission.lower()
    return any(token in lowered for token in ("/start/", "/restart/", "/runcommand/", "/redeploy/", "/poweroff/"))


ROLE_ADMIN_ROLES = frozenset({"User Access Administrator", "Role Based Access Control Administrator"})
LOGIN_ROLES = frozenset({"Virtual Machine Administrator Login", "Virtual Machine User Login"})
ROLE_ASSIGNMENT_WRITE = "Microsoft.Authorization/roleAssignments/write"
ASSIGN_IDENTITY = "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action"
RUN_OPERATIONS = (
    "write",
    "runCommand/action",
    "runCommands/write",
    "extensions/write",
    "start/action",
    "restart/action",
    "redeploy/action",
    "powerOff/action",
    "config/write",
    "publish/action",
)
LOGIN_OPERATIONS = ("login/action", "loginAsAdmin/action")
# Used when the map names a host without an ARM id, so its type is unknown.
DEFAULT_HOST_TYPES = (
    "Microsoft.Compute/virtualMachines",
    "Microsoft.Compute/virtualMachineScaleSets",
    "Microsoft.Web/sites",
    "Microsoft.App/containerApps",
    "Microsoft.ContainerInstance/containerGroups",
    "Microsoft.Logic/workflows",
    "Microsoft.Automation/automationAccounts",
)


def azure_resource_type(resource_id: str) -> str:
    """Return the ARM type of a resource id, such as Microsoft.Compute/virtualMachines."""

    parts = [part for part in resource_id.split("/") if part]
    lowered = [part.lower() for part in parts]
    if "providers" not in lowered:
        return ""
    tail = parts[lowered.index("providers") + 1 :]
    if len(tail) < 2:
        return ""
    return "/".join([tail[0], *tail[1::2]])


def azure_access(
    grant: Grant,
    resource_id: str,
    blocked: Callable[[str, bool], bool] | None = None,
) -> str:
    """How a standing Azure assignment lets a person use what runs on the resource.

    Returns "run", "login", "assign_roles", or "" when it does neither. The role's
    actions decide when the map read them. Otherwise the role name decides.
    `blocked(operation, data)` is true when a deny assignment stops that operation.
    """

    def open_(operation: str, data: bool = False) -> bool:
        return blocked is None or not blocked(operation, data)

    kind = azure_resource_type(resource_id)
    types = (kind,) if kind else DEFAULT_HOST_TYPES
    run_ops = [f"{item}/{operation}" for item in types for operation in RUN_OPERATIONS]
    login_ops = [f"{item}/{operation}" for item in types for operation in LOGIN_OPERATIONS]
    role = grant.role
    if role is None:
        if can_run_azure_resource(grant.permission):
            ops = [grant.permission] if "/" in grant.permission else run_ops
            if any(open_(op) for op in ops):
                return "run"
        if grant.permission in LOGIN_ROLES and any(open_(op, True) for op in login_ops):
            return "login"
        if grant.permission in ROLE_ADMIN_ROLES and open_(ROLE_ASSIGNMENT_WRITE):
            return "assign_roles"
        return ""
    if any(role.allows(op) and open_(op) for op in run_ops):
        return "run"
    if any(role.allows_data(op) and open_(op, True) for op in login_ops):
        return "login"
    if role.allows(ROLE_ASSIGNMENT_WRITE) and open_(ROLE_ASSIGNMENT_WRITE):
        return "assign_roles"
    return ""


def access_for(
    graph: TrustGraph, grant: Grant, resource_id: str, principal_id: str, joined: set[str] | frozenset[str] = frozenset()
) -> str:
    """azure_access, after the deny assignments on the resource for this principal and its groups."""

    return azure_access(
        grant,
        resource_id,
        lambda operation, data: graph.denied(resource_id, principal_id, operation, data, joined),
    )


def can_assign_identity(grant: Grant) -> bool:
    if grant.role is None:
        return can_assign_managed_identity(grant.permission)
    return grant.role.allows(ASSIGN_IDENTITY)


CONTROL_WORDS = {
    "approval": "approval",
    "mfa": "MFA",
    "authentication_context": "an authentication context",
    "justification": "a justification",
    "ticket": "a ticket number",
}
EARLIER_SIGN_IN = "PIM can accept a sign-in from earlier in the session"


def _context(graph: TrustGraph, grant: Grant, principal_id: str = "") -> ContextCheck | None:
    """What the grant's authentication context asks of the principal, or None without a context."""

    if "authentication_context" not in grant.activation_controls:
        return None
    return context_check(graph, grant.activation_context, principal_id or grant.principal_id)


def activation_guarded(graph: TrustGraph, grant: Grant, principal_id: str = "") -> bool:
    """True when the map can show that activation asks this principal for approval, MFA, or an equal control.

    An authentication context is only a label. It counts when Conditional
    Access enforces it for the principal, or when PIM falls back to MFA.
    """

    if not grant.activation_read:
        return False
    if {"approval", "mfa"} & set(grant.activation_controls):
        return True
    check = _context(graph, grant, principal_id)
    return check is not None and check.guards


def live_grant(graph: TrustGraph, grant: Grant, principal_id: str = "") -> bool:
    """Standing, or held in PIM where the principal can activate it without a control the map can show."""

    if grant.standing:
        return True
    return grant.pim in {"eligible", "activated"} and not activation_guarded(graph, grant, principal_id)


def activation_state(graph: TrustGraph, grant: Grant, principal_id: str = "") -> str:
    """Why a PIM grant counts as live, as evidence."""

    if not grant.activation_read:
        return "unread"
    check = _context(graph, grant, principal_id)
    return "unguarded" if check is None else f"context_{check.status}"


def _note_context(graph: TrustGraph, evidence: dict[str, str], grant: Grant, principal_id: str = "") -> None:
    """Record the context a PIM grant uses, and the grants that let the person step out of its policy."""

    if not grant.activation_context:
        return
    evidence["authentication_context"] = grant.activation_context
    check = _context(graph, grant, principal_id)
    if check is not None and check.way_out:
        evidence["way_out_ids"] = ",".join(check.way_out)


def _join(words: list[str]) -> str:
    if len(words) <= 1:
        return "".join(words)
    return ", ".join(words[:-1]) + " and " + words[-1]


def _control_words(grant: Grant, *names: str) -> list[str]:
    words = []
    for name in names or tuple(CONTROL_WORDS):
        if name not in grant.activation_controls:
            continue
        if name == "authentication_context" and grant.activation_context:
            words.append(f"authentication context {grant.activation_context}")
        else:
            words.append(CONTROL_WORDS[name])
    return words


def _context_detail(grant: Grant, check: ContextCheck) -> str:
    label = grant.activation_context or "that context"
    if check.status == "unread":
        return f"the Conditional Access policies behind {label} were not read"
    if check.status == "fallback":
        return f"no Conditional Access policy targets {label}, so PIM falls back to MFA"
    return check.detail


def _access_words(graph: TrustGraph, grant: Grant, where: str = "") -> str:
    """What a grant gives, as the thing a person activates."""

    if not is_step(grant):
        return f"{grant.permission}{where}"
    kind = "ownership" if grant.permission == OWNER else "membership"
    return f"{kind} of {graph.resource(grant.resource_id).name}"


def _setting_name(graph: TrustGraph, grant: Grant) -> str:
    return _access_words(graph, grant) if is_step(grant) else "this role"


def activation_phrase(graph: TrustGraph, grant: Grant) -> str:
    """How PIM activation is controlled for the grant, as a phrase."""

    if not grant.activation_read:
        return f"PIM activation settings for {_setting_name(graph, grant)} were not read"
    words = _control_words(grant)
    if not words:
        return "activation requires nothing"
    parts = ["activation requires " + _join(words)]
    check = _context(graph, grant)
    if check is not None:
        parts.append(_context_detail(grant, check))
    if "approval" not in grant.activation_controls and (
        "mfa" in grant.activation_controls or (check is not None and check.earlier_sign_in)
    ):
        parts.append(EARLIER_SIGN_IN)
    return "; ".join(parts)


def activation_sentence(graph: TrustGraph, grant: Grant, principal_id: str = "") -> str:
    """Why a PIM grant counts as live, as a sentence."""

    if not grant.activation_read:
        return (
            f"PIM activation settings for {_setting_name(graph, grant)} were not read, so the map cannot show "
            "that activation needs approval or MFA. "
        )
    others = _control_words(grant, "authentication_context", "justification", "ticket")
    check = _context(graph, grant, principal_id)
    text = "Activation needs no approval or MFA" if check is None else "PIM itself asks for no approval or MFA"
    if others:
        text += f", only {_join(others)}"
    text += "."
    if check is not None:
        label = grant.activation_context or "that context"
        detail = _context_detail(grant, check)
        text += f" {detail[:1].upper()}{detail[1:]}"
        if check.status == "not_enforced":
            text += f". PIM falls back to MFA only when no policy targets {label}."
        elif check.status == "avoidable":
            text += ". That change needs no approval or MFA."
        else:
            text += f", so the map cannot show what {label} asks for."
    if grant.activation_max:
        text += f" An activation lasts up to {grant.activation_max}."
    return text + " "


def _activation_fix(graph: TrustGraph, grant: Grant, where: str, principal: Principal) -> tuple[str, str]:
    """The PIM setting to change, and the Conditional Access change that would also close the path."""

    what = _access_words(graph, grant, where)
    if _context(graph, grant, principal.id) is None:
        return f"Require approval or MFA to activate {what} in PIM", ""
    check = _context(graph, grant, principal.id)
    if check is not None and check.status == "avoidable":
        return f"Require approval to activate {what} in PIM", f" Ending {principal.name}'s way around the policy also closes it."
    label = grant.activation_context or "its authentication context"
    return (
        f"Require approval to activate {what} in PIM",
        f" An enabled Conditional Access policy that targets {label}, applies to {principal.name}, "
        f"and asks for MFA also closes it.",
    )


def map_read_gaps(graph: TrustGraph) -> list[str]:
    """What the map still has not read for a managed identity that holds access."""

    notes: list[str] = []
    for principal in graph.principals.values():
        if principal.kind != PrincipalKind.WORKLOAD or credential_grant(graph, principal) is None:
            continue
        hosts = [graph.resources[host_id] for host_id in graph_hosts(principal) if host_id in graph.resources]
        if not hosts:
            if principal.identity_scope == "user":
                notes.append(
                    f"{principal.name}: the Azure resources that use this user-assigned identity were not read."
                )
            else:
                notes.append(f"{principal.name}: the Azure resource was not read.")
        elif not principal.rbac_read:
            notes.append(f"{principal.name}: Azure RBAC on {hosts[0].name} was not read.")
        for grant in graph.grants.values():
            holder = graph.principals.get(grant.principal_id)
            if holder is None or holder.kind != PrincipalKind.GROUP or holder.members_read:
                continue
            if not live_grant(graph, grant):
                continue
            if any(
                graph.reaches(grant, host.id) and access_for(graph, grant, host.id, holder.id) for host in hosts
            ):
                notes.append(
                    f"{principal.name}: {grant.permission} is assigned to a group. Membership was not checked."
                )
        for grant in graph.grants.values():
            if not live_grant(graph, grant):
                continue
            assigned = graph.resources.get(grant.resource_id)
            if assigned is None:
                continue
            for host in hosts:
                if not graph.reaches(grant, host.id) or not azure_access(grant, host.id):
                    continue
                if not graph.covers(grant.resource_id, host.id):
                    notes.append(
                        f"{principal.name}: {grant.permission} is assigned at {scope_label(assigned)}. "
                        f"Azure applies it to {host.name}, and the map did not link {host.name} to it."
                    )
                if not assigned.children_read:
                    notes.append(
                        f"{principal.name}: {grant.permission} is assigned at {scope_label(assigned)}. "
                        f"The subscriptions under it were not read."
                    )
                break
        for host in hosts:
            for item in host.unread:
                notes.append(f"{principal.name}: {item} on {host.name} were not read.")
    for grant in graph.grants.values():
        holder = graph.principals.get(grant.principal_id)
        if holder is not None and holder.members_read and not is_step(grant):
            missing = _join(list(group_unread(graph, grant)))
            if missing:
                notes.append(f"{holder.name}: {missing} were not read.")
    notes.extend(
        f"{app.name}: {item} were not read."
        for app in graph.principals.values()
        if app.kind == PrincipalKind.SERVICE_PRINCIPAL
        for item in app.access_unread
    )
    unnamed = {grant.resource_id for grant in graph.grants.values() if unnamed_permission(grant)}
    notes.extend(
        f"Some permission names on {graph.resource(item).name} were not read, "
        f"so the map cannot tell what those permissions allow."
        for item in sorted(unnamed)
    )
    undated = [
        app
        for app in graph.principals.values()
        if app.kind in NHI_KINDS and app.created_days_ago is None and not app.microsoft and held_grants(graph, app)
    ]
    if undated:
        names = _more([app.name for app in undated[:3]], len(undated))
        notes.append(f"The creation dates of {names} were not read.")
    notes.extend(f"{item} were not read." for item in graph.unread)
    behind = [item for group_id in policy_groups(graph.access_policies or ()) for item in unread_ways(graph, group_id)]
    if behind:
        notes.append(
            f"Conditional Access: {_join(list(dict.fromkeys(behind)))} were not read, "
            "so the map cannot tell who can change who those policies apply to."
        )
    if graph.access_policies is None:
        labels = sorted({grant.activation_context for grant in graph.grants.values() if grant.activation_context})
        if labels:
            notes.append(f"The Conditional Access policies behind {_join(labels)} were not read.")
    return notes


def scope_kind(resource_id: str) -> str:
    parts = [part.lower() for part in resource_id.split("/") if part]
    if len(parts) >= 4 and parts[:3] == ["providers", "microsoft.management", "managementgroups"]:
        return "management group"
    if len(parts) == 2 and parts[0] == "subscriptions":
        return "subscription"
    if len(parts) == 4 and parts[0] == "subscriptions" and parts[2] == "resourcegroups":
        return "resource group"
    return ""


def scope_label(resource: Resource) -> str:
    kind = scope_kind(resource.id)
    return f"{kind} {resource.name}" if kind else resource.name


PIM_ELIGIBLE_UNREAD = "PIM eligible assignments"


def _managed_identity_unread(graph: TrustGraph, identity: Principal) -> RuleHit | None:
    if identity.kind != PrincipalKind.WORKLOAD:
        return None
    data_grant = credential_grant(graph, identity)
    if data_grant is None:
        return None
    data_resource = graph.resource(data_grant.resource_id)
    hosts = [graph.resources[host_id] for host_id in graph_hosts(identity) if host_id in graph.resources]
    host = hosts[0] if hosts else None
    capable = (
        is_broad(data_grant.permission)
        or is_privileged(data_grant.permission)
        or data_resource.sensitivity in SENSITIVE
    )
    disposition = Disposition.APPROVE if capable else Disposition.WATCH
    evidence = {
        "identity_id": identity.id,
        "data_grant_id": data_grant.id,
        "data_permission": data_grant.permission,
    }
    if host is None:
        if identity.identity_scope == "user":
            summary = (
                f"{identity.name} is a user-assigned managed identity and holds "
                f"{data_grant.permission} on {data_resource.name}. The map did not read "
                f"which Azure resources use it, or who can attach it to a resource where they can run code."
            )
            action = (
                f"Read the Azure resources that use {identity.name}, and read who can assign "
                f"that identity to another resource."
            )
        else:
            summary = (
                f"{identity.name} is a managed identity and holds {data_grant.permission} on "
                f"{data_resource.name}. The map did not read the Azure resource that runs it."
            )
            action = f"Read the Azure resource that runs {identity.name}, and read who can write that resource."
        evidence["watch_because" if not capable else "unread"] = "azure_resource_unread"
        return _hit(
            rule_id="managed_identity_host_unread",
            scope="principal",
            disposition=disposition,
            title="Managed identity host was not read",
            summary=summary,
            action=action,
            impact=f"{identity.name} -> {data_resource.name} ({data_resource.sensitivity.value})",
            rollback="The finding stays until a later map reads the Azure resource.",
            principal=identity,
            grant=data_grant,
            resource=data_resource,
            evidence=evidence,
        )
    missing = next((item for item in hosts if PIM_ELIGIBLE_UNREAD in item.unread), None)
    if identity.rbac_read and missing is not None:
        evidence["host_resource_id"] = missing.id
        evidence["watch_because" if not capable else "unread"] = "pim_eligible_unread"
        return _hit(
            rule_id="managed_identity_rbac_unread",
            scope="principal",
            disposition=disposition,
            title="PIM eligibility for a managed identity's resource was not read",
            summary=(
                f"{identity.name} runs on {missing.name} and holds {data_grant.permission} on "
                f"{data_resource.name}. The map did not read who is eligible in PIM for a role on "
                f"{missing.name}, so it cannot show everyone who can write it."
            ),
            action=f"Read the PIM eligible assignments on {missing.name} before treating {identity.name} as clear.",
            impact=f"{missing.name} -> {identity.name} -> {data_resource.name} ({data_resource.sensitivity.value})",
            rollback="The finding stays until a later map reads the PIM eligible assignments.",
            principal=identity,
            grant=data_grant,
            resource=data_resource,
            evidence=evidence,
        )
    if identity.rbac_read:
        return None
    evidence["host_resource_id"] = host.id
    evidence["watch_because" if not capable else "unread"] = "azure_rbac_unread"
    return _hit(
        rule_id="managed_identity_rbac_unread",
        scope="principal",
        disposition=disposition,
        title="Azure RBAC for a managed identity was not read",
        summary=(
            f"{identity.name} runs on {host.name} and holds {data_grant.permission} on "
            f"{data_resource.name}. The map did not read who can write {host.name}."
        ),
        action=f"Read the Azure RBAC assignments on {host.name} before treating {identity.name} as clear.",
        impact=f"{host.name} -> {identity.name} -> {data_resource.name} ({data_resource.sensitivity.value})",
        rollback="The finding stays until a later map reads the Azure RBAC assignments.",
        principal=identity,
        grant=data_grant,
        resource=data_resource,
        evidence=evidence,
    )


def _managed_identity_group_unread(graph: TrustGraph, identity: Principal) -> list[RuleHit]:
    """Keep a group assignment visible when membership has not been read."""

    if identity.kind != PrincipalKind.WORKLOAD:
        return []
    hosts = [graph.resources[host_id] for host_id in graph_hosts(identity) if host_id in graph.resources]
    if not hosts:
        return []
    data_grant = credential_grant(graph, identity)
    if data_grant is None:
        return []
    data_resource = graph.resource(data_grant.resource_id)
    capable = (
        is_broad(data_grant.permission)
        or is_privileged(data_grant.permission)
        or data_resource.sensitivity in SENSITIVE
    )
    disposition = Disposition.APPROVE if capable else Disposition.WATCH
    hits: list[RuleHit] = []
    for grant in graph.grants.values():
        holder = graph.principals.get(grant.principal_id)
        missing = group_unread(graph, grant)
        if holder is None or not missing:
            continue
        host = next(
            (
                item
                for item in hosts
                if graph.reaches(grant, item.id) and access_for(graph, grant, item.id, holder.id)
            ),
            None,
        )
        if host is None:
            continue
        assigned = graph.resource(grant.resource_id)
        evidence = {
            "identity_id": identity.id,
            "identity_name": identity.name,
            "group_id": holder.id,
            "host_resource_id": host.id,
            "host_grant_id": grant.id,
            "data_grant_id": data_grant.id,
            "data_permission": data_grant.permission,
            "membership": "unchecked",
        }
        if not capable:
            evidence["watch_because"] = "group_membership_unchecked"
        else:
            evidence["unread"] = "group_membership_unchecked"
        title = "Azure access is assigned to a group, and membership was not checked"
        summary = (
            f"{grant.permission} on {assigned.name} is assigned to a group. "
            f"Membership was not checked. That assignment can reach {host.name}, "
            f"which runs {identity.name}. {identity.name} holds {data_grant.permission} on "
            f"{data_resource.name}. The assignment exists. Who benefits from it is not known yet."
        )
        action = (
            f"Read the members of the group that holds {grant.permission} on {assigned.name}, "
            f"before treating {identity.name} as clear."
        )
        if holder.members_read:
            for key in ("watch_because", "unread"):
                if key in evidence:
                    evidence[key] = "group_access_unread"
            evidence["membership"] = "read"
            title = "Azure access is assigned to a group, and not everyone who can get in was read"
            summary = (
                f"{_group_holds(holder, grant, f' on {assigned.name}')}The map did not read "
                f"{_join(list(missing))}, so it cannot show everyone who can use that role. "
                f"It can reach {host.name}, which runs {identity.name}. {identity.name} holds "
                f"{data_grant.permission} on {data_resource.name}."
            )
            action = f"Read {_join(list(missing))} before treating {identity.name} as clear."
        hits.append(
            _hit(
                rule_id="managed_identity_group_unread",
                scope="grant",
                disposition=disposition,
                title=title,
                summary=summary,
                action=action,
                impact=(
                    f"group {holder.id} -> {host.name} -> {identity.name} -> {data_resource.name} "
                    f"({data_resource.sensitivity.value}) via {data_grant.permission}"
                ),
                rollback="The finding stays until a later map reads who can get into the group.",
                principal=holder,
                grant=grant,
                resource=data_resource,
                evidence=evidence,
            )
        )
    return hits


def host_read_failed(graph: TrustGraph, grant: Grant) -> bool:
    """True when a managed identity holds the grant and a read on a resource that runs it failed."""

    return any(
        graph.resources[host].unread
        for route in routes(graph, grant)
        if route.person.kind == PrincipalKind.WORKLOAD
        for host in graph_hosts(route.person)
        if host in graph.resources
    )


def unread_host_hides_run_grant(graph: TrustGraph, grant: Grant) -> bool:
    """True when a standing Azure run grant must stay off the clear list.

    If a managed identity holds access and the map did not read its host, a
    Contributor grant can still be the path even though the link is missing.
    """

    if is_step(grant) or not azure_access(grant, grant.resource_id):
        return False
    if not any(live_route(graph, grant, route) for route in routes(graph, grant)):
        return False
    for principal in graph.principals.values():
        if principal.kind != PrincipalKind.WORKLOAD or credential_grant(graph, principal) is None:
            continue
        if not graph_hosts(principal):
            return True
    return False
