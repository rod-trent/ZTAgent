"""Workload identities for the five agents.

Each agent has its own identity, a sponsor, and a narrow scope. None of them
holds a standing administrator role. A write happens only for a task a person
authorized, and the audit event names the identity that performed it.
"""

from __future__ import annotations

from dataclasses import dataclass

from ztagent.models import Grant, Mechanism, Principal, PrincipalKind, Resource, ResourceKind, Sensitivity, TrustGraph
from ztagent.policy import is_privileged


@dataclass(frozen=True)
class WorkloadIdentity:
    agent: str
    principal_id: str
    name: str
    scopes: tuple[str, ...]
    can_write: bool


IDENTITIES = {
    "cartographer": WorkloadIdentity(
        "cartographer",
        "p-wi-cartographer",
        "ZTAgent Cartographer",
        ("Directory.Read", "Device.Read", "Label.Read"),
        False,
    ),
    "assessor": WorkloadIdentity(
        "assessor",
        "p-wi-assessor",
        "ZTAgent Assessor",
        ("Audit.Read",),
        False,
    ),
    "registrar": WorkloadIdentity(
        "registrar",
        "p-wi-registrar",
        "ZTAgent Registrar",
        ("AgentIdentity.Write",),
        True,
    ),
    "enforcer": WorkloadIdentity(
        "enforcer",
        "p-wi-enforcer",
        "ZTAgent Enforcer",
        ("Grant.Write", "Credential.Write"),
        True,
    ),
    "evidence": WorkloadIdentity(
        "evidence",
        "p-wi-evidence",
        "ZTAgent Evidence",
        ("Audit.Write",),
        False,
    ),
}


def identity_for(agent: str) -> WorkloadIdentity:
    return IDENTITIES[agent]


def add_agent_identities(graph: TrustGraph, sponsor_id: str = "p-ada") -> None:
    """Place the five agent identities on the estate the cartographer maps."""

    if "r-agent-scope" not in graph.resources:
        graph.add_resource(
            Resource(
                "r-agent-scope",
                "ZTAgent scoped API",
                ResourceKind.APP,
                Sensitivity.LOW,
                sponsor_id,
            )
        )
    for identity in IDENTITIES.values():
        if identity.principal_id in graph.principals:
            continue
        graph.add_principal(
            Principal(
                id=identity.principal_id,
                name=identity.name,
                kind=PrincipalKind.WORKLOAD,
                owner_id=sponsor_id,
                sponsor_id=sponsor_id,
                strong_auth=True,
                attested=True,
                created_days_ago=1,
                last_used_days=0,
            )
        )
        graph.add_grant(
            Grant(
                id=f"g-{identity.principal_id}",
                principal_id=identity.principal_id,
                resource_id="r-agent-scope",
                permission=identity.scopes[0],
                mechanism=Mechanism.GROUP,
                standing=False,
                created_days_ago=1,
                last_used_days=0,
            )
        )


def charter_violations(graph: TrustGraph) -> list[str]:
    """Return agent identities that break the charter they enforce."""

    problems: list[str] = []
    for identity in IDENTITIES.values():
        principal = graph.principals.get(identity.principal_id)
        if principal is None:
            problems.append(f"{identity.name} is missing from the estate")
            continue
        if principal.sponsor_id is None and principal.owner_id is None:
            problems.append(f"{identity.name} has no sponsor")
        for grant in graph.grants.values():
            if grant.principal_id != principal.id:
                continue
            if grant.standing and is_privileged(grant.permission):
                problems.append(f"{identity.name} holds standing {grant.permission}")
    return problems
