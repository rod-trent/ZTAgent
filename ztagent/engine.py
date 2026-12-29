"""Turn rule hits into ranked packets the owning agent can ask a person to authorize."""

from __future__ import annotations

from dataclasses import replace

from ztagent.models import (
    Assessment,
    ClearPath,
    DecisionPacket,
    Grant,
    Mechanism,
    Principal,
    PrincipalKind,
    Resource,
    RuleHit,
    Sensitivity,
    TrustGraph,
)
from ztagent.policy import is_privileged
from ztagent.groups import joined_only_through_steps, remembered, routes, unchanged
from ztagent.rules import (
    UNREAD_RULES,
    activation_phrase,
    evaluate,
    group_unread,
    host_read_failed,
    live_route,
    reach,
    unnamed_permission,
    unread_host_hides_run_grant,
)
from ztagent.score import score_managed_identity_use, score_owner_credential, score_path
from ztagent.sideeffects import PERMISSION_RULES, side_effects

MODE = "read-only"

# A stolen token or an agent can exercise the path without waiting on a slow control.
_REPLAYABLE_MECHANISMS = frozenset(
    {
        Mechanism.OAUTH_CONSENT,
        Mechanism.AGENT_TOOL,
        Mechanism.DELEGATED_USER,
    }
)
_SENSITIVE = frozenset({Sensitivity.HIGH, Sensitivity.CRITICAL})


def assess(graph: TrustGraph) -> Assessment:
    with unchanged(graph):
        return _assess(graph)


def _assess(graph: TrustGraph) -> Assessment:
    ranked = rank(graph)
    packets = tuple(
        replace(packet, side_effects=side_effects(graph, packet, rank)) for packet in ranked
    )
    flagged_grants = _flagged_grants(graph, packets)
    flagged_principals = {
        packet.evidence.get("owned_id", packet.principal_id)
        if packet.rule_id == "owner_can_add_credential"
        else packet.evidence["group_id"]
        if packet.rule_id == "group_path_to_role"
        else packet.evidence.get("identity_id", packet.principal_id)
        if packet.rule_id
        in {
            "managed_identity_use",
            "managed_identity_attach",
            "managed_identity_host_unread",
            "managed_identity_rbac_unread",
            "managed_identity_group_unread",
        }
        else packet.principal_id
        for packet in packets
    }
    clear: list[ClearPath] = []
    for grant in sorted(graph.grants.values(), key=lambda item: item.id):
        if grant.id in flagged_grants or grant.principal_id in flagged_principals:
            continue
        if unread_host_hides_run_grant(graph, grant) or host_read_failed(graph, grant):
            continue
        if group_unread(graph, grant) or unnamed_permission(grant):
            continue
        principal = graph.principal(grant.principal_id)
        resource = graph.resource(grant.resource_id)
        activation = activation_phrase(graph, grant) if grant.pim else ""
        if grant.standing and not principal.member_ids and joined_only_through_steps(graph, principal):
            activation = "held by a group with no active members"
        clear.append(
            ClearPath(
                grant_id=grant.id,
                principal_name=principal.name,
                resource_name=resource.name,
                permission=grant.permission,
                standing=grant.standing,
                activation=activation,
            )
        )
    return Assessment(
        estate=graph.name,
        mode=MODE,
        principals=len(graph.principals),
        resources=len(graph.resources),
        paths=len(graph.grants),
        packets=packets,
        clear_paths=tuple(clear),
    )


def _flagged_grants(graph: TrustGraph, packets: tuple[DecisionPacket, ...]) -> set[str]:
    """Every grant on a ranked path, including the steps that lead into a group on it."""

    found: set[str] = set()
    for packet in packets:
        if packet.grant_id:
            found.add(packet.grant_id)
        for name in ("group_step_ids", "also_grant_ids", "data_grant_id", "way_out_ids"):
            found.update(item for item in packet.evidence.get(name, "").split(",") if item)
    for grant_id in list(found):
        grant = graph.grants.get(grant_id)
        if grant is None:
            continue
        for route in routes(graph, grant):
            if route.steps and live_route(graph, grant, route):
                found.update(step.id for step in route.steps)
    return found


def _on_the_way(graph: TrustGraph, hit: RuleHit, grant: Grant) -> Grant:
    """The grant as the person holds it. A PIM step into the group means it is not standing for them."""

    steps = [graph.grants.get(item) for item in hit.evidence.get("group_step_ids", "").split(",")]
    return replace(grant, standing=False) if any(step is not None and step.pim for step in steps) else grant


def rank(graph: TrustGraph) -> tuple[DecisionPacket, ...]:
    """Rank packets without simulating each fix. Side effects call this."""

    with unchanged(graph):
        return remembered(
            graph, "rank", lambda: tuple(sorted((_packet(graph, hit) for hit in evaluate(graph)), key=_sort_key))
        )


def ai_reachable(principal: Principal, grant: Grant | None, resource: Resource | None) -> bool:
    """True when automation can exercise the path without a slow human control.

    Agents, delegated sessions, OAuth grants, agent tools, standing privileged
    roles, guest access to sensitive resources, and any non-human credential
    qualify. An ordinary group grant held by an attested person does not.
    """

    if principal.kind == PrincipalKind.AI_AGENT or principal.uses_human_delegation:
        return True
    if (
        principal.kind == PrincipalKind.GUEST
        and resource is not None
        and resource.sensitivity in _SENSITIVE
    ):
        return True
    if grant is not None and grant.mechanism in _REPLAYABLE_MECHANISMS:
        return True
    if grant is not None and grant.standing and is_privileged(grant.permission):
        return True
    if principal.secret_age_days is not None and principal.kind in {
        PrincipalKind.SERVICE_PRINCIPAL,
        PrincipalKind.WORKLOAD,
        PrincipalKind.AI_AGENT,
    }:
        return True
    return False


def _reach(graph: TrustGraph, grant: Grant, resource: Resource) -> Resource:
    """The resource as scored. A grant that leads to more access is worth what it leads to."""

    worth = reach(graph, grant)
    return replace(resource, sensitivity=worth) if worth.weight > resource.sensitivity.weight else resource


def _packet(graph: TrustGraph, hit: RuleHit) -> DecisionPacket:
    if hit.rule_id == "owner_can_add_credential":
        owned = graph.principal(hit.evidence["owned_id"])
        grant = _require_grant(hit)
        resource = hit.resource if hit.resource is not None else graph.resource(grant.resource_id)
        scored = score_owner_credential(hit.principal, owned, grant, _reach(graph, grant, resource))
        subject = f"{hit.principal.id}:{owned.id}"
    elif hit.rule_id in {"managed_identity_use", "managed_identity_attach"}:
        identity = graph.principal(hit.evidence["identity_id"])
        data_grant = graph.grants[hit.evidence["data_grant_id"]]
        host_grant = graph.grants.get(hit.evidence.get("host_grant_id", "")) or _require_grant(hit)
        resource = hit.resource if hit.resource is not None else graph.resource(data_grant.resource_id)
        scored = score_managed_identity_use(
            hit.principal, identity, data_grant, _reach(graph, data_grant, resource), _on_the_way(graph, hit, host_grant), hit.rule_id
        )
        subject = f"{hit.principal.id}:{identity.id}"
    elif hit.rule_id == "group_path_to_role":
        grant = _require_grant(hit)
        resource = hit.resource if hit.resource is not None else graph.resource(grant.resource_id)
        scored = score_path(hit.principal, _on_the_way(graph, hit, grant), _reach(graph, grant, resource), hit.rule_id)
        subject = f"{hit.principal.id}:{grant.id}"
    elif hit.rule_id == "managed_identity_group_unread":
        identity = graph.principal(hit.evidence["identity_id"])
        grant = _require_grant(hit)
        resource = hit.resource if hit.resource is not None else graph.resource(grant.resource_id)
        scored = score_path(hit.principal, grant, resource, hit.rule_id)
        subject = f"{grant.id}:{identity.id}"
    elif hit.rule_id == "permission_to_groups":
        # The permission is worth what the groups it opens hold.
        grant = _require_grant(hit)
        held = graph.grants.get(hit.evidence.get("reached_grant_id", ""))
        resource = hit.resource if held is None else _reach(graph, held, graph.resource(held.resource_id))
        scored = score_path(hit.principal, grant, resource, hit.rule_id)
        subject = grant.id
    elif hit.rule_id in PERMISSION_RULES:
        grant = _require_grant(hit)
        worth = _reach(graph, grant, graph.resource(grant.resource_id))
        held = graph.grants.get(hit.evidence.get("reached_grant_id", ""))
        if held is not None:
            worth = max(worth, graph.resource(held.resource_id), key=lambda item: item.sensitivity.weight)
        scored = score_path(hit.principal, grant, worth, hit.rule_id)
        subject = grant.id
    elif hit.rule_id in {"standing_privileged_role", "unguarded_activation"}:
        # A live read lists every role alike. The role is worth what its holder can do with it.
        grant = _require_grant(hit)
        resource = hit.resource if hit.resource is not None else graph.resource(grant.resource_id)
        scored = score_path(hit.principal, grant, _reach(graph, grant, resource), hit.rule_id)
        subject = grant.id
    else:
        scored = score_path(hit.principal, hit.grant, hit.resource, hit.rule_id)
        subject = hit.principal.id if hit.scope == "principal" else _require_grant(hit).id
    return DecisionPacket(
        id=f"{hit.rule_id}:{subject}",
        rule_id=hit.rule_id,
        disposition=hit.disposition,
        score=scored.total,
        factors=scored.factors,
        ai_reachable=(
            True
            if hit.rule_id in UNREAD_RULES
            or hit.rule_id
            in {
                "unguarded_activation",
                "group_path_to_role",
                "owner_can_add_credential",
                "managed_identity_use",
                "managed_identity_attach",
            }
            else ai_reachable(hit.principal, hit.grant, hit.resource)
        ),
        title=hit.title,
        summary=hit.summary,
        action=hit.action,
        impact=hit.impact,
        rollback=hit.rollback,
        evidence=_evidence(hit),
        grant_id=None if hit.grant is None else hit.grant.id,
        principal_id=hit.principal.id,
        resource_id=None if hit.resource is None else hit.resource.id,
        executed=False,
    )


def _require_grant(hit: RuleHit) -> Grant:
    if hit.grant is None:
        raise ValueError(f"{hit.rule_id} is grant-scoped and has no grant")
    return hit.grant


def _sort_key(packet: DecisionPacket) -> tuple[int, str, str, str, str]:
    return (-packet.score, packet.rule_id, packet.grant_id or "", packet.principal_id, packet.id)


def _evidence(hit: RuleHit) -> dict[str, str]:
    principal = hit.principal
    data: dict[str, str] = {
        "principal_kind": principal.kind.value,
        "strong_auth": str(principal.strong_auth).lower(),
        "attested": str(principal.attested).lower(),
        "uses_human_delegation": str(principal.uses_human_delegation).lower(),
    }
    if principal.created_days_ago is not None:
        data["principal_created_days_ago"] = str(principal.created_days_ago)
    if principal.owner_id is not None:
        data["owner_id"] = principal.owner_id
    if principal.sponsor_id is not None:
        data["sponsor_id"] = principal.sponsor_id
    if principal.secret_age_days is not None:
        data["secret_age_days"] = str(principal.secret_age_days)
    if principal.last_used_days is not None:
        data["principal_last_used_days"] = str(principal.last_used_days)
    if hit.grant is not None:
        grant = hit.grant
        data["permission"] = grant.permission
        data["mechanism"] = grant.mechanism.value
        data["standing"] = str(grant.standing).lower()
        if grant.created_days_ago is not None:
            data["created_days_ago"] = str(grant.created_days_ago)
        if grant.outside_pim:
            data["outside_pim"] = "true"
        if grant.start_unread:
            data["start_unread"] = "true"
        if grant.last_used_days is not None:
            data["last_used_days"] = str(grant.last_used_days)
        if grant.exception is not None:
            data["exception_reason"] = grant.exception.reason
            data["exception_owner_id"] = grant.exception.owner_id
            data["exception_expires_on"] = grant.exception.expires_on
            data["exception_expired"] = str(grant.exception.expired).lower()
    if hit.resource is not None:
        data["sensitivity"] = hit.resource.sensitivity.value
        data["resource_kind"] = hit.resource.kind.value
    data.update(hit.evidence)
    return data
