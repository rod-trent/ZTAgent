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
from ztagent.rules import activation_phrase, evaluate, host_read_failed, unread_host_hides_run_grant
from ztagent.score import score_managed_identity_use, score_owner_credential, score_path
from ztagent.sideeffects import side_effects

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
    ranked = rank(graph)
    packets = tuple(
        replace(packet, side_effects=side_effects(graph, packet, rank)) for packet in ranked
    )
    flagged_grants = {packet.grant_id for packet in packets if packet.grant_id}
    flagged_principals = {
        packet.evidence.get("owned_id", packet.principal_id)
        if packet.rule_id == "owner_can_add_credential"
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
        principal = graph.principal(grant.principal_id)
        resource = graph.resource(grant.resource_id)
        clear.append(
            ClearPath(
                grant_id=grant.id,
                principal_name=principal.name,
                resource_name=resource.name,
                permission=grant.permission,
                standing=grant.standing,
                activation=activation_phrase(graph, grant) if grant.pim else "",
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


def rank(graph: TrustGraph) -> tuple[DecisionPacket, ...]:
    """Rank packets without simulating each fix. Side effects call this."""

    return tuple(sorted((_packet(graph, hit) for hit in evaluate(graph)), key=_sort_key))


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


def _packet(graph: TrustGraph, hit: RuleHit) -> DecisionPacket:
    if hit.rule_id == "owner_can_add_credential":
        owned = graph.principal(hit.evidence["owned_id"])
        grant = _require_grant(hit)
        resource = hit.resource if hit.resource is not None else graph.resource(grant.resource_id)
        scored = score_owner_credential(hit.principal, owned, grant, resource)
        subject = f"{hit.principal.id}:{owned.id}"
    elif hit.rule_id in {"managed_identity_use", "managed_identity_attach"}:
        identity = graph.principal(hit.evidence["identity_id"])
        data_grant = graph.grants[hit.evidence["data_grant_id"]]
        host_grant = graph.grants.get(hit.evidence.get("host_grant_id", "")) or _require_grant(hit)
        resource = hit.resource if hit.resource is not None else graph.resource(data_grant.resource_id)
        scored = score_managed_identity_use(
            hit.principal, identity, data_grant, resource, host_grant, hit.rule_id
        )
        subject = f"{hit.principal.id}:{identity.id}"
    elif hit.rule_id == "managed_identity_group_unread":
        identity = graph.principal(hit.evidence["identity_id"])
        grant = _require_grant(hit)
        resource = hit.resource if hit.resource is not None else graph.resource(grant.resource_id)
        scored = score_path(hit.principal, grant, resource, hit.rule_id)
        subject = f"{grant.id}:{identity.id}"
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
            if hit.rule_id
            in {
                "unguarded_activation",
                "owner_can_add_credential",
                "managed_identity_use",
                "managed_identity_attach",
                "managed_identity_host_unread",
                "managed_identity_rbac_unread",
                "managed_identity_group_unread",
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
        "principal_created_days_ago": str(principal.created_days_ago),
    }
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
        data["created_days_ago"] = str(grant.created_days_ago)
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
