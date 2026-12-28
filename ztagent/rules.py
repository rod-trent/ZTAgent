"""Gap rules for AI and non-human access.

Each rule returns a recommendation. Disposition comes from the charter in
policy.py: expired and cold paths are auto, live paths are approve, missing
owners inside the grace window are watch.
"""

from __future__ import annotations

from typing import Callable

from ztagent.conditional import ContextCheck, context_check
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
    OWNER_GRACE_DAYS,
    SECRET_MAX_DAYS,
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


def evaluate(graph: TrustGraph) -> list[RuleHit]:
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
        # The broader consent rule covers the same edge once those two do not.
        if delegation is None and fresh is None:
            broad = _broad_data_consent(principal, grant, resource)
            if broad is not None:
                hits.append(broad)
        standing = _standing_privileged_role(principal, grant, resource)
        if standing is not None:
            hits.append(standing)
        unguarded = _unguarded_activation(graph, principal, grant, resource)
        if unguarded is not None:
            hits.append(unguarded)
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
    return hits


def accountable(principal: Principal) -> bool:
    """True when a person is named for this non-human.

    An AI agent is accountable when it has a sponsor or an owner. A sponsor
    cannot add credentials. Other non-humans are accountable through an owner.
    """

    if principal.kind == PrincipalKind.AI_AGENT:
        return principal.sponsor_id is not None or bool(graph_owners(principal))
    return bool(graph_owners(principal))


def graph_owners(principal: Principal) -> tuple[str, ...]:
    if principal.owner_ids:
        return principal.owner_ids
    if principal.owner_id:
        return (principal.owner_id,)
    return ()


def graph_hosts(principal: Principal) -> tuple[str, ...]:
    if principal.host_resource_ids:
        return principal.host_resource_ids
    if principal.host_resource_id:
        return (principal.host_resource_id,)
    return ()


def proposed_person(graph: TrustGraph) -> Principal | None:
    """The human the estate already relies on for ownership or sponsorship."""

    humans = [item for item in graph.principals.values() if item.kind == PrincipalKind.HUMAN]
    if not humans:
        return None

    def weight(person: Principal) -> tuple[int, str]:
        named = sum(
            1
            for item in graph.principals.values()
            if person.id in graph_owners(item) or item.sponsor_id == person.id
        )
        return (named, person.id)

    return max(humans, key=weight)


def credential_grant(graph: TrustGraph, principal: Principal) -> Grant | None:
    """The hottest grant a stolen app credential could exercise."""

    grants = [
        grant
        for grant in graph.grants.values()
        if grant.principal_id == principal.id and grant.mechanism in APP_CREDENTIAL_MECHANISMS
    ]
    if not grants:
        return None

    def sort_key(grant: Grant) -> tuple[int, int, str]:
        resource = graph.resource(grant.resource_id)
        capable = 1 if is_broad(grant.permission) or is_privileged(grant.permission) else 0
        return (resource.sensitivity.weight, capable, grant.id)

    return max(grants, key=sort_key)


def hottest_grant(graph: TrustGraph, principal: Principal) -> Grant | None:
    grants = [grant for grant in graph.grants.values() if grant.principal_id == principal.id]
    if not grants:
        return None

    def sort_key(grant: Grant) -> tuple[int, int, str]:
        resource = graph.resource(grant.resource_id)
        capable = 1 if is_broad(grant.permission) or is_privileged(grant.permission) else 0
        return (resource.sensitivity.weight, capable, grant.id)

    return max(grants, key=sort_key)


def reaches_sensitive(graph: TrustGraph, principal: Principal) -> bool:
    for grant in graph.grants.values():
        if grant.principal_id != principal.id:
            continue
        resource = graph.resource(grant.resource_id)
        if resource.sensitivity in SENSITIVE:
            return True
        if is_broad(grant.permission) or is_privileged(grant.permission):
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
        return "no recorded use"
    if days == 0:
        return "used today"
    if days == 1:
        return "last used 1 day ago"
    return f"last used {days} days ago"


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
    grants = sorted(
        (grant for grant in graph.grants.values() if grant.principal_id == principal.id),
        key=lambda grant: grant.id,
    )
    if not grants:
        return f"{principal.name} has no grants"
    parts = []
    for grant in grants:
        resource = graph.resource(grant.resource_id)
        parts.append(f"{grant.permission} on {resource.name}")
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
    if grant.created_days_ago > DRIFT_DAYS:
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


def _standing_privileged_role(
    principal: Principal, grant: Grant, resource: Resource
) -> RuleHit | None:
    if resource.kind != ResourceKind.DIRECTORY_ROLE:
        return None
    if not is_privileged(grant.permission):
        return None
    if not grant.standing:
        return None
    cold = is_cold(grant.last_used_days, grant.created_days_ago)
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
        evidence = {}
    return _hit(
        rule_id="standing_privileged_role",
        scope="grant",
        disposition=disposition,
        title="Standing privileged role",
        summary=(
            f"{principal.name} has standing {grant.permission}, "
            f"{_use_phrase(grant.last_used_days)}."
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
    state = activation_state(graph, grant)
    title = {
        "unread": "Privileged role activation settings were not read",
        "context_unread": "Conditional Access behind a privileged role was not read",
        "context_unevaluated": "Conditional Access behind a privileged role was not evaluated",
    }.get(state, "Privileged role can be activated without approval or MFA")
    fix, also = _activation_fix(graph, grant, "", principal)
    evidence = {"pim": grant.pim, "activation": state}
    if grant.activation_context:
        evidence["authentication_context"] = grant.activation_context
    held = "is eligible in PIM for" if grant.pim == "eligible" else "has activated"
    return _hit(
        rule_id="unguarded_activation",
        scope="grant",
        disposition=Disposition.APPROVE,
        title=title,
        summary=f"{principal.name} {held} {grant.permission}. {activation_sentence(graph, grant)}".strip(),
        action=f"{fix}.{also}",
        impact=_grant_impact(principal, grant, resource),
        rollback=f"Restore the earlier PIM activation settings for {grant.permission}.",
        principal=principal,
        grant=grant,
        resource=resource,
        evidence=evidence,
    )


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
    if created < OWNER_GRACE_DAYS:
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
            f"Assign {who} as {role} of {principal.name} or disable it. It is "
            f"{created} days old and can reach sensitive data."
        )
        evidence = {}
    else:
        disposition = Disposition.WATCH
        action = (
            f"Assign {who} as {role} of {principal.name} or remove it if it is abandoned. It is "
            f"{created} days old and has no sensitive grant."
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
    capable = (
        is_broad(grant.permission)
        or is_privileged(grant.permission)
        or resource.sensitivity in SENSITIVE
    )
    disposition = Disposition.APPROVE if capable else Disposition.WATCH
    hits: list[RuleHit] = []
    for owner_id in graph_owners(principal):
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
        if not capable:
            evidence["watch_because"] = "narrow_owned_access"
        hits.append(
            _hit(
                rule_id="owner_can_add_credential",
                scope="principal",
                disposition=disposition,
                title="Owner can add a credential and sign in as the app",
                summary=(
                    f"{owner.name} owns {principal.name}. An owner can add a secret or certificate "
                    f"and authenticate as {principal.name}, which holds {grant.permission} on "
                    f"{resource.name}. That path does not require a directory role to be active."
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
    seen: set[str] = set()
    for host in hosts:
        for grant in graph.grants.values():
            if not graph.reaches(grant, host.id):
                continue
            for person, group in _people_holding(graph, grant):
                if person.id in seen or not live_grant(graph, grant, person.id):
                    continue
                how = access_for(graph, grant, host.id, person.id)
                if not how:
                    continue
                seen.add(person.id)
                hits.append(
                    _use_hit(graph, identity, host, grant, person, group, how, data_grant, data_resource, capable, disposition)
                )
    return hits


def _people_holding(graph: TrustGraph, grant: Grant) -> list[tuple[Principal, Principal | None]]:
    """The people a grant reaches: its holder, or every member of a group whose members were read."""

    holder = graph.principals.get(grant.principal_id)
    if holder is None:
        return []
    if holder.kind in {PrincipalKind.HUMAN, PrincipalKind.GUEST}:
        return [(holder, None)]
    if holder.kind != PrincipalKind.GROUP or not holder.members_read:
        return []
    people = []
    for member_id in holder.member_ids:
        member = graph.principals.get(member_id)
        if member is not None and member.kind in {PrincipalKind.HUMAN, PrincipalKind.GUEST}:
            people.append((member, holder))
    return people


def _use_hit(
    graph: TrustGraph,
    identity: Principal,
    host: Resource,
    grant: Grant,
    person: Principal,
    group: Principal | None,
    how: str,
    data_grant: Grant,
    data_resource: Resource,
    capable: bool,
    disposition: Disposition,
) -> RuleHit:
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
    if grant.pim:
        evidence["pim"] = grant.pim
        evidence["activation"] = activation_state(graph, grant, person.id)
        if grant.activation_context:
            evidence["authentication_context"] = grant.activation_context
    if not capable:
        evidence["watch_because"] = "narrow_managed_identity_access"
    where = host.name if assigned.id == host.id else f"{assigned.name}, which reaches {host.name}"
    through = "" if group is None else f" through the group {group.name}"
    holder = person.name if group is None else f"the group {group.name}"
    if grant.pim == "eligible":
        holds = f"{person.name} is eligible in PIM for {grant.permission} on {where}{through}. "
    elif grant.pim == "activated":
        until = f" until {grant.ends}" if grant.ends else ""
        holds = f"{person.name} has {grant.permission} on {where}{through}, activated in PIM{until}. "
    else:
        holds = f"{person.name} has standing {grant.permission} on {where}{through}. "
    pim = activation_sentence(graph, grant, person.id) if grant.pim else ""
    if how == "login":
        lets = (
            f"That role can sign in to {host.name}, and code there can request a token "
            f"for {identity.name}, a managed identity. "
        )
    elif how == "assign_roles":
        lets = (
            f"That role can write role assignments, so {person.name} can give themselves "
            f"a role that runs {host.name} and use {identity.name}, a managed identity. "
        )
    else:
        lets = f"That lets {person.name} use {identity.name}, a managed identity. "
    condition = "The assignment has a condition. The map did not evaluate it. " if grant.condition else ""
    if grant.pim:
        fix, also = _activation_fix(graph, grant, f" on {assigned.name}", person)
        leave = f"{person.name}'s eligibility" if group is None else f"{person.name} from {group.name}"
        action = f"{fix}, or remove {leave}.{also}"
        rollback = f"Restore the earlier PIM activation settings for {grant.permission} on {assigned.name}."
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
        title="Person can use a managed identity through its Azure resource",
        summary=(
            f"{holds}{pim}{lets}{condition}"
            f"Azure manages the identity's credentials, and an owner cannot add a secret to it. "
            f"{identity.name} holds {data_grant.permission} on {data_resource.name}."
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
    data_grant = credential_grant(graph, identity)
    if data_grant is None:
        return []
    data_resource = graph.resource(data_grant.resource_id)
    identity_resource = identity.identity_resource_id
    capable = (
        is_broad(data_grant.permission)
        or is_privileged(data_grant.permission)
        or data_resource.sensitivity in SENSITIVE
    )
    disposition = Disposition.APPROVE if capable else Disposition.WATCH
    current_hosts = set(graph_hosts(identity))
    hits: list[RuleHit] = []
    people = [
        principal
        for principal in graph.principals.values()
        if principal.kind in {PrincipalKind.HUMAN, PrincipalKind.GUEST}
    ]
    for person in people:
        assign_grant = _assign_grant(graph, person.id, identity_resource)
        run_grant, run_host = _run_grant_elsewhere(graph, person.id, current_hosts)
        if assign_grant is None or run_grant is None or run_host is None:
            continue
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
        pim_grants = [grant for grant in (assign_grant, run_grant) if grant.pim]
        if pim_grants:
            evidence["pim"] = pim_grants[0].pim
            evidence["activation"] = activation_state(graph, pim_grants[0], person.id)
            if pim_grants[0].activation_context:
                evidence["authentication_context"] = pim_grants[0].activation_context
        hits.append(
            _hit(
                rule_id="managed_identity_attach",
                scope="principal",
                disposition=disposition,
                title="Person can attach a user-assigned identity where they can run code",
                summary=(
                    f"{person.name} can assign {identity.name} and has {_held(run_grant)} "
                    f"on {run_host.name}. "
                    + (activation_sentence(graph, pim_grants[0], person.id) if pim_grants else "")
                    + f"A user-assigned identity can be attached to another resource. "
                    f"{identity.name} holds {data_grant.permission} on {data_resource.name}."
                ),
                action=(
                    f"Remove {person.name}'s standing ability to assign {identity.name}, "
                    f"or remove standing {run_grant.permission} on {run_host.name}."
                    if not pim_grants
                    else f"Require approval in PIM to activate the roles that let {person.name} assign "
                    f"{identity.name} and run {run_host.name}, or remove one of them."
                ),
                impact=(
                    f"{person.name} -> attach {identity.name} on {run_host.name} -> {data_resource.name} "
                    f"({data_resource.sensitivity.value}) via {data_grant.permission}"
                ),
                rollback=(
                    f"Restore {person.name}'s assignment rights on {identity.name} and "
                    f"standing {run_grant.permission} on {run_host.name}."
                ),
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


def _assign_grant(graph: TrustGraph, person_id: str, identity_resource: str | None) -> Grant | None:
    for grant in graph.grants.values():
        if grant.principal_id != person_id or not live_grant(graph, grant):
            continue
        if not can_assign_identity(grant):
            continue
        if identity_resource and (
            grant.resource_id == identity_resource or graph.reaches(grant, identity_resource)
        ):
            return grant
        if identity_resource is None:
            return grant
    return None


def _run_grant_elsewhere(
    graph: TrustGraph, person_id: str, current_hosts: set[str]
) -> tuple[Grant | None, Resource | None]:
    for grant in graph.grants.values():
        if grant.principal_id != person_id or not live_grant(graph, grant):
            continue
        if access_for(graph, grant, grant.resource_id, person_id) not in {"run", "login"}:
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
        return grant, resource
    return None, None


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


def access_for(graph: TrustGraph, grant: Grant, resource_id: str, principal_id: str) -> str:
    """azure_access, after the deny assignments on the resource for this principal and its groups."""

    return azure_access(
        grant,
        resource_id,
        lambda operation, data: graph.denied(resource_id, principal_id, operation, data),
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


def activation_phrase(graph: TrustGraph, grant: Grant) -> str:
    """How PIM activation is controlled for the grant, as a phrase."""

    if not grant.activation_read:
        return "PIM activation settings for this role were not read"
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
            "PIM activation settings for this role were not read, so the map cannot show "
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
        else:
            text += f", so the map cannot show what {label} asks for."
    if grant.activation_max:
        text += f" An activation lasts up to {grant.activation_max}."
    return text + " "


def _activation_fix(graph: TrustGraph, grant: Grant, where: str, principal: Principal) -> tuple[str, str]:
    """The PIM setting to change, and the Conditional Access change that would also close the path."""

    if _context(graph, grant, principal.id) is None:
        return f"Require approval or MFA to activate {grant.permission}{where} in PIM", ""
    label = grant.activation_context or "its authentication context"
    return (
        f"Require approval to activate {grant.permission}{where} in PIM",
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
    notes.extend(f"{item} were not read." for item in graph.unread)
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
        if holder is None or holder.kind != PrincipalKind.GROUP or holder.members_read:
            continue
        if not live_grant(graph, grant):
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
        hits.append(
            _hit(
                rule_id="managed_identity_group_unread",
                scope="grant",
                disposition=disposition,
                title="Azure access is assigned to a group, and membership was not checked",
                summary=(
                    f"{grant.permission} on {assigned.name} is assigned to a group. "
                    f"Membership was not checked. That assignment can reach {host.name}, "
                    f"which runs {identity.name}. {identity.name} holds {data_grant.permission} on "
                    f"{data_resource.name}. The assignment exists. Who benefits from it is not known yet."
                ),
                action=(
                    f"Read the members of the group that holds {grant.permission} on {assigned.name}, "
                    f"before treating {identity.name} as clear."
                ),
                impact=(
                    f"group {holder.id} -> {host.name} -> {identity.name} -> {data_resource.name} "
                    f"({data_resource.sensitivity.value}) via {data_grant.permission}"
                ),
                rollback="The finding stays until a later map reads the group membership.",
                principal=holder,
                grant=grant,
                resource=data_resource,
                evidence=evidence,
            )
        )
    return hits


def host_read_failed(graph: TrustGraph, grant: Grant) -> bool:
    """True when a managed identity holds the grant and a read on a resource that runs it failed."""

    holder = graph.principals.get(grant.principal_id)
    if holder is None or holder.kind != PrincipalKind.WORKLOAD:
        return False
    return any(graph.resources[host].unread for host in graph_hosts(holder) if host in graph.resources)


def unread_host_hides_run_grant(graph: TrustGraph, grant: Grant) -> bool:
    """True when a standing Azure run grant must stay off the clear list.

    If a managed identity holds access and the map did not read its host, a
    Contributor grant can still be the path even though the link is missing.
    """

    if not live_grant(graph, grant) or not azure_access(grant, grant.resource_id):
        return False
    person = graph.principals.get(grant.principal_id)
    if person is None or person.kind not in {PrincipalKind.HUMAN, PrincipalKind.GUEST}:
        return False
    for principal in graph.principals.values():
        if principal.kind != PrincipalKind.WORKLOAD or credential_grant(graph, principal) is None:
            continue
        if not graph_hosts(principal):
            return True
    return False
