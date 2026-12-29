"""Ordinal blast-radius score.

Higher means an automated attacker or a compromised agent can do more with the
path, sooner. The number orders packets. It is not a probability and it is not
a maturity percentage.

Kind points are higher for principals automation can drive directly: an agent,
then a service principal with a replayable credential, then a guest. A person
with a standing role still scores through sensitivity and privilege.
"""

from __future__ import annotations

from dataclasses import dataclass

from ztagent.models import Grant, Principal, PrincipalKind, Resource, Sensitivity
from ztagent.rules import accountable
from ztagent.policy import (
    DRIFT_DAYS,
    LIVE_USE_DAYS,
    SECRET_MAX_DAYS,
    is_broad,
    is_cold,
    is_privileged,
)

SENSITIVITY_POINTS = {
    Sensitivity.LOW: 5,
    Sensitivity.MODERATE: 10,
    Sensitivity.HIGH: 25,
    Sensitivity.CRITICAL: 40,
}

KIND_POINTS = {
    PrincipalKind.AI_AGENT: 22,
    PrincipalKind.SERVICE_PRINCIPAL: 20,
    PrincipalKind.GUEST: 16,
    PrincipalKind.WORKLOAD: 12,
    PrincipalKind.DEVICE: 10,
    PrincipalKind.GROUP: 14,
    PrincipalKind.HUMAN: 8,
}

BROAD_OR_PRIVILEGED_POINTS = 25
STANDING_POINTS = 12
DELEGATION_POINTS = 10
UNATTESTED_POINTS = 8
WEAK_AUTH_POINTS = 6
UNOWNED_POINTS = 10
STALE_SECRET_POINTS = 8
DRIFT_POINTS = 14
LIVE_USE_POINTS = 10
COLD_POINTS = -10
EXPIRED_EXCEPTION_POINTS = 18
OWNER_CREDENTIAL_POINTS = 16

# Added on top of the path so two packets about the same grant still separate.
RULE_POINTS = {
    "agent_as_human": 12,
    "fresh_broad_agent_tool": 12,
    "broad_data_consent": 6,
    "standing_privileged_role": 8,
    "unguarded_activation": 6,
    "group_path_to_role": 6,
    "permission_to_groups": 6,
    "permission_to_role": 6,
    "permission_to_credentials": 6,
    "permission_to_packages": 6,
    "permission_to_users": 6,
    "permission_to_settings": 6,
    "permission_to_app_roles": 6,
    "role_group_unread": 6,
    "expired_exception": 6,
    "stale_secret": 4,
    "unowned_principal": 4,
    "unattested_sensitive_access": 6,
    "owner_can_add_credential": 10,
    "managed_identity_use": 6,
    "managed_identity_attach": 6,
    "managed_identity_host_unread": 6,
    "managed_identity_rbac_unread": 6,
    "managed_identity_group_unread": 6,
}

# Device health is a human, guest, device, and workload control.
# Agents are scored by kind and by the agent rules. Service principals are
# scored by their credential.
ATTESTATION_KINDS = frozenset(
    {
        PrincipalKind.HUMAN,
        PrincipalKind.GUEST,
        PrincipalKind.DEVICE,
        PrincipalKind.WORKLOAD,
    }
)

NHI_KINDS = frozenset(
    {
        PrincipalKind.SERVICE_PRINCIPAL,
        PrincipalKind.WORKLOAD,
        PrincipalKind.AI_AGENT,
    }
)


@dataclass(frozen=True)
class Score:
    total: int
    factors: tuple[tuple[str, int], ...]


def score_path(
    principal: Principal,
    grant: Grant | None,
    resource: Resource | None,
    rule_id: str,
) -> Score:
    factors: list[tuple[str, int]] = []

    def add(name: str, points: int) -> None:
        if points:
            factors.append((name, points))

    if resource is not None:
        add(f"sensitivity:{resource.sensitivity.value}", SENSITIVITY_POINTS[resource.sensitivity])

    if grant is not None and (is_broad(grant.permission) or is_privileged(grant.permission)):
        add("broad_or_privileged", BROAD_OR_PRIVILEGED_POINTS)

    add(f"kind:{principal.kind.value}", KIND_POINTS[principal.kind])

    if grant is not None and grant.standing:
        add("standing", STANDING_POINTS)

    if principal.uses_human_delegation:
        add("delegation", DELEGATION_POINTS)

    if principal.kind in ATTESTATION_KINDS and not principal.attested:
        add("unattested", UNATTESTED_POINTS)

    if principal.kind in {PrincipalKind.HUMAN, PrincipalKind.GUEST} and not principal.strong_auth:
        add("weak_auth", WEAK_AUTH_POINTS)

    if principal.kind in NHI_KINDS and not accountable(principal):
        add("unowned", UNOWNED_POINTS)

    if principal.secret_age_days is not None and principal.secret_age_days > SECRET_MAX_DAYS:
        add("stale_secret", STALE_SECRET_POINTS)

    created = grant.created_days_ago if grant is not None else principal.created_days_ago
    last_used = grant.last_used_days if grant is not None else principal.last_used_days
    sensitive = resource is not None and resource.sensitivity in {Sensitivity.HIGH, Sensitivity.CRITICAL}
    capable = grant is not None and (is_broad(grant.permission) or is_privileged(grant.permission))
    if created is not None and created <= DRIFT_DAYS and (sensitive or capable):
        add("drift", DRIFT_POINTS)
    elif created is None and grant is not None and grant.start_unread and (sensitive or capable):
        # A role assigned outside PIM can be an attack in progress, so a missing date must not lower it.
        add("start_unread", DRIFT_POINTS)

    if last_used is not None and last_used <= LIVE_USE_DAYS:
        add("live_use", LIVE_USE_POINTS)

    if is_cold(last_used, created):
        add("cold", COLD_POINTS)

    if grant is not None and grant.exception is not None and grant.exception.expired:
        add("expired_exception", EXPIRED_EXCEPTION_POINTS)

    add(f"rule:{rule_id}", RULE_POINTS.get(rule_id, 0))
    return Score(sum(points for _, points in factors), tuple(factors))


def score_owner_credential(
    owner: Principal,
    owned: Principal,
    grant: Grant,
    resource: Resource,
) -> Score:
    """Score the owner signing in as the app.

    Blast radius comes from the app's grant. The actor is the owner, and the
    ownership itself is standing even when the owner's directory role is not.
    """

    scored = score_path(owned, grant, resource, "owner_can_add_credential")
    factors = [
        (name, points)
        for name, points in scored.factors
        if not name.startswith("kind:") and name != "unowned" and name != "delegation"
    ]
    factors.append((f"kind:{owner.kind.value}", KIND_POINTS[owner.kind]))
    if owner.kind in ATTESTATION_KINDS and not owner.attested:
        factors.append(("unattested", UNATTESTED_POINTS))
    if owner.kind in {PrincipalKind.HUMAN, PrincipalKind.GUEST} and not owner.strong_auth:
        factors.append(("weak_auth", WEAK_AUTH_POINTS))
    factors.append(("owner_credential", OWNER_CREDENTIAL_POINTS))
    if not grant.standing:
        factors.append(("standing", STANDING_POINTS))
    return Score(sum(points for _, points in factors), tuple(factors))


def score_managed_identity_use(
    person: Principal,
    identity: Principal,
    data_grant: Grant,
    data_resource: Resource,
    host_grant: Grant,
    rule_id: str = "managed_identity_use",
) -> Score:
    """Score a person using a managed identity through its Azure resource.

    Blast radius comes from the identity's grant. The actor is the person who
    can write the Azure resource, and that write is standing when the host
    grant is standing.
    """

    scored = score_path(identity, data_grant, data_resource, rule_id)
    factors = [
        (name, points)
        for name, points in scored.factors
        if not name.startswith("kind:") and name != "unowned" and name != "delegation"
    ]
    factors.append((f"kind:{person.kind.value}", KIND_POINTS[person.kind]))
    if person.kind in ATTESTATION_KINDS and not person.attested:
        factors.append(("unattested", UNATTESTED_POINTS))
    if person.kind in {PrincipalKind.HUMAN, PrincipalKind.GUEST} and not person.strong_auth:
        factors.append(("weak_auth", WEAK_AUTH_POINTS))
    factors.append(("managed_identity_use", 10))
    if host_grant.standing and not data_grant.standing:
        factors.append(("standing", STANDING_POINTS))
    return Score(sum(points for _, points in factors), tuple(factors))
