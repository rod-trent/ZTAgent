"""Trust-graph types shared by the demo estate, later connectors, and the assessor."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from enum import Enum


class PrincipalKind(str, Enum):
    HUMAN = "human"
    GUEST = "guest"
    SERVICE_PRINCIPAL = "service_principal"
    WORKLOAD = "workload"
    AI_AGENT = "ai_agent"
    DEVICE = "device"
    GROUP = "group"


class ResourceKind(str, Enum):
    APP = "app"
    DATA = "data"
    DIRECTORY_ROLE = "directory_role"
    TOOL = "tool"
    GROUP = "group"


class Sensitivity(str, Enum):
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def weight(self) -> int:
        return {
            Sensitivity.LOW: 1,
            Sensitivity.MODERATE: 2,
            Sensitivity.HIGH: 4,
            Sensitivity.CRITICAL: 8,
        }[self]


class Mechanism(str, Enum):
    OAUTH_CONSENT = "oauth_consent"
    DIRECTORY_ROLE = "directory_role"
    GROUP = "group"
    DELEGATED_USER = "delegated_user"
    AGENT_TOOL = "agent_tool"
    SHARE = "share"


class Disposition(str, Enum):
    """The owning agent's recommendation. A person still authorizes the task.

    auto: the path is expired or cold, so the agent recommends authorizing it.
    approve: the path is live, so the agent asks the person to decide the change.
    watch: the agent asks the person to authorize an owner assignment or a wait.
    """

    AUTO = "auto"
    APPROVE = "approve"
    WATCH = "watch"


@dataclass(frozen=True)
class AccessException:
    """A temporary allowance recorded by a connector.

    `expired` is the control. The engine does not parse `expires_on`, so a
    connector owns the clock and the timezone. The date is evidence in the packet.
    """

    reason: str
    owner_id: str
    expires_on: str
    expired: bool


@dataclass(frozen=True)
class Principal:
    id: str
    name: str
    kind: PrincipalKind
    owner_id: str | None = None
    sponsor_id: str | None = None
    strong_auth: bool = False
    attested: bool = False
    uses_human_delegation: bool = False
    secret_age_days: int | None = None
    last_used_days: int | None = None
    # None when the map did not read it. An unread date is not today.
    created_days_ago: int | None = None
    host_resource_id: str | None = None
    identity_scope: str | None = None
    rbac_read: bool = True
    owner_ids: tuple[str, ...] = ()
    host_resource_ids: tuple[str, ...] = ()
    identity_resource_id: str | None = None
    members_read: bool = True
    member_ids: tuple[str, ...] = ()
    # For a group: the groups inside it, at any depth.
    nested_ids: tuple[str, ...] = ()
    # For a group: which ways in were not read, such as "the owners".
    access_unread: tuple[str, ...] = ()
    # For a group: a rule or an on-premises directory sets the members, so an owner cannot add one.
    fixed_membership: bool = False
    # For a group: what limits who can change its members. Any of synced, dynamic, role_assignable,
    # restricted, and unified for a Microsoft 365 group.
    # For a person: restricted. For an application: credentials when an app instance lock protects its
    # service principal, elsewhere when it is registered in another tenant, and agent for an agent identity.
    locks: tuple[str, ...] = ()
    # For an application: its app registration in this tenant, or the blueprint of an agent identity.
    registration_id: str = ""
    registration_owner_ids: tuple[str, ...] = ()
    # For an API: the application permissions it exposes. Microsoft Graph's are not kept.
    app_roles: tuple[str, ...] = ()
    # Microsoft publishes the application and answers for it, so it needs no owner in this tenant.
    microsoft: bool = False
    # For an application: the appId that its sign-ins and the audit log use.
    app_id: str = ""


@dataclass(frozen=True)
class Resource:
    id: str
    name: str
    kind: ResourceKind
    sensitivity: Sensitivity
    owner_id: str | None = None
    parent_id: str | None = None
    children_read: bool = True
    denies: tuple[DenyRule, ...] = ()
    unread: tuple[str, ...] = ()


@dataclass(frozen=True)
class RolePermissions:
    """What an Azure role definition allows. Wildcards follow Azure: `*` matches any text."""

    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    data_actions: tuple[str, ...] = ()
    not_data_actions: tuple[str, ...] = ()

    def allows(self, operation: str) -> bool:
        return _matches(operation, self.actions) and not _matches(operation, self.not_actions)

    def allows_data(self, operation: str) -> bool:
        return _matches(operation, self.data_actions) and not _matches(operation, self.not_data_actions)


def _matches(operation: str, patterns: tuple[str, ...]) -> bool:
    lowered = operation.lower()
    return any(fnmatch.fnmatchcase(lowered, pattern.lower()) for pattern in patterns)


EVERYONE = "00000000-0000-0000-0000-000000000000"


@dataclass(frozen=True)
class DenyRule:
    """An Azure deny assignment that applies to a resource."""

    id: str
    name: str
    permissions: RolePermissions
    principal_ids: tuple[str, ...]
    exclude_ids: tuple[str, ...] = ()

    def blocks(self, operation: str, data: bool, principal_ids: set[str]) -> bool:
        if principal_ids & set(self.exclude_ids):
            return False
        if EVERYONE not in self.principal_ids and not principal_ids & set(self.principal_ids):
            return False
        if data:
            return self.permissions.allows_data(operation)
        return self.permissions.allows(operation)


@dataclass(frozen=True)
class Grant:
    id: str
    principal_id: str
    resource_id: str
    permission: str
    mechanism: Mechanism
    standing: bool = True
    # None when the map did not read them. An unread date is not today, and unread use is not disuse.
    created_days_ago: int | None = None
    last_used_days: int | None = None
    exception: AccessException | None = None
    # Resources where Azure listed this assignment with atScope(), even when
    # the scope chain between them is not on the map. For an Entra role scoped to
    # part of the directory, the groups and applications inside that scope.
    applies_to: tuple[str, ...] = ()
    role: RolePermissions | None = None
    condition: str = ""
    # "eligible" or "activated" when Privileged Identity Management holds the assignment.
    pim: str = ""
    ends: str = ""
    # When PIM says an Entra role assignment started. The audit event for it carries the same time.
    starts: str = ""
    role_definition_id: str = ""
    # What PIM requires to activate: approval, mfa, authentication_context, justification, ticket.
    activation_controls: tuple[str, ...] = ()
    activation_read: bool = False
    activation_max: str = ""
    # The authentication context label, such as c1. Conditional Access decides what it asks for.
    activation_context: str = ""
    # For an Entra role: what its definition lets the holder change. None when that was not read.
    powers: tuple[str, ...] | None = None
    # PIM lists this Entra role assignment without a start date, because it was made outside PIM.
    outside_pim: bool = False
    # Neither PIM nor the audit log could say when the role was assigned, so it may be new.
    start_unread: bool = False
    # Who assigned the role, from the audit log. The id is empty when they are not on the map.
    assigned_by_id: str = ""
    assigned_by_name: str = ""
    # The role is recent enough to be in the audit log, and the map could not tell who assigned it.
    assigner_unread: bool = False


@dataclass(frozen=True)
class AccessPolicy:
    """A Conditional Access policy that targets an authentication context."""

    id: str
    name: str
    state: str
    contexts: tuple[str, ...]
    include_users: tuple[str, ...] = ()
    exclude_users: tuple[str, ...] = ()
    include_groups: tuple[str, ...] = ()
    exclude_groups: tuple[str, ...] = ()
    include_roles: tuple[str, ...] = ()
    exclude_roles: tuple[str, ...] = ()
    include_guests: tuple[str, ...] = ()
    exclude_guests: tuple[str, ...] = ()
    asks: str = ""
    # strong: MFA, a strength that satisfies MFA, a managed device, or a block.
    # weak: none of those is required. unknown: the map cannot tell.
    strength: str = "weak"
    every_time: bool = False
    # Conditions that narrow the policy and that the map does not evaluate.
    unevaluated: tuple[str, ...] = ()


@dataclass(frozen=True)
class RuleHit:
    """One charter rule matched. Scoring and ranking happen after this."""

    rule_id: str
    scope: str
    disposition: Disposition
    title: str
    summary: str
    action: str
    impact: str
    rollback: str
    principal: Principal
    grant: Grant | None = None
    resource: Resource | None = None
    evidence: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ScoreDelta:
    """How one packet's score moves if the proposed fix is applied."""

    packet_id: str
    before: int
    after: int

    @property
    def delta(self) -> int:
        return self.after - self.before


@dataclass(frozen=True)
class SideEffects:
    """What the proposed fix closes, and what it opens or changes."""

    closes: tuple[str, ...]
    opens: tuple[str, ...]
    score_deltas: tuple[ScoreDelta, ...]
    summary: str
    wider_scope: str = ""


@dataclass(frozen=True)
class DecisionPacket:
    """A recommendation. `executed` stays false until a later write-back slice."""

    id: str
    rule_id: str
    disposition: Disposition
    score: int
    factors: tuple[tuple[str, int], ...]
    ai_reachable: bool
    title: str
    summary: str
    action: str
    impact: str
    rollback: str
    evidence: dict[str, str]
    grant_id: str | None
    principal_id: str
    resource_id: str | None
    executed: bool = False
    side_effects: SideEffects | None = None


@dataclass(frozen=True)
class ClearPath:
    """A grant whose principal and grant produced no packet."""

    grant_id: str
    principal_name: str
    resource_name: str
    permission: str
    standing: bool
    activation: str = ""


@dataclass(frozen=True)
class Assessment:
    estate: str
    mode: str
    principals: int
    resources: int
    paths: int
    packets: tuple[DecisionPacket, ...]
    clear_paths: tuple[ClearPath, ...]

    @property
    def ai_reachable_packets(self) -> int:
        return sum(1 for packet in self.packets if packet.ai_reachable)


@dataclass
class TrustGraph:
    """Principals, resources, and the grants that connect them.

    Connectors build this object. Rules only read it.
    """

    name: str
    principals: dict[str, Principal] = field(default_factory=dict)
    resources: dict[str, Resource] = field(default_factory=dict)
    grants: dict[str, Grant] = field(default_factory=dict)
    # Tenant-wide reads that failed, such as "Entra role assignments".
    unread: tuple[str, ...] = ()
    # Policies that target an authentication context. None means they were not read.
    access_policies: tuple[AccessPolicy, ...] | None = None
    # The groups named by those policies that each person belongs to. A missing person was not read.
    memberships: dict[str, tuple[str, ...]] = field(default_factory=dict)
    # What entitlement management catalogs hold, by id. None means they were not read.
    catalog: dict[str, str] | None = None

    def add_principal(self, principal: Principal) -> None:
        if principal.id in self.principals:
            raise ValueError(f"duplicate principal {principal.id}")
        self.principals[principal.id] = principal

    def add_resource(self, resource: Resource) -> None:
        if resource.id in self.resources:
            raise ValueError(f"duplicate resource {resource.id}")
        self.resources[resource.id] = resource

    def add_grant(self, grant: Grant) -> None:
        if grant.id in self.grants:
            raise ValueError(f"duplicate grant {grant.id}")
        if grant.principal_id not in self.principals:
            raise KeyError(f"unknown principal {grant.principal_id}")
        if grant.resource_id not in self.resources:
            raise KeyError(f"unknown resource {grant.resource_id}")
        self.grants[grant.id] = grant

    def principal(self, principal_id: str) -> Principal:
        try:
            return self.principals[principal_id]
        except KeyError as exc:
            raise KeyError(f"unknown principal {principal_id}") from exc

    def owners_of(self, principal: Principal) -> tuple[str, ...]:
        held = principal.owner_ids or ((principal.owner_id,) if principal.owner_id else ())
        return tuple(dict.fromkeys((*held, *principal.registration_owner_ids)))

    def hosts_of(self, principal: Principal) -> tuple[str, ...]:
        if principal.host_resource_ids:
            return principal.host_resource_ids
        if principal.host_resource_id:
            return (principal.host_resource_id,)
        return ()

    def groups_of(self, principal_id: str) -> set[str]:
        return {
            group.id
            for group in self.principals.values()
            if group.kind == PrincipalKind.GROUP and principal_id in group.member_ids
        }

    def denied(
        self,
        resource_id: str,
        principal_id: str,
        operation: str,
        data: bool = False,
        joined: frozenset[str] | set[str] = frozenset(),
    ) -> bool:
        """True when a deny assignment on the resource blocks the operation for the principal.

        `joined` names groups the principal would be in by the time it acts.
        """

        resource = self.resources.get(resource_id)
        if resource is None or not resource.denies:
            return False
        ids = {principal_id} | self.groups_of(principal_id) | joined
        return any(rule.blocks(operation, data, ids) for rule in resource.denies)

    def reaches(self, grant: Grant, resource_id: str) -> bool:
        """True when the grant applies to the resource, by scope chain or by Azure's atScope() list."""

        return resource_id in grant.applies_to or self.covers(grant.resource_id, resource_id)

    def covers(self, grant_resource_id: str, host_id: str) -> bool:
        """True when a grant on grant_resource_id reaches the host, including inheritance."""

        if grant_resource_id == host_id:
            return True
        host = self.resources.get(host_id)
        grant_resource = self.resources.get(grant_resource_id)
        if host is not None and grant_resource is not None:
            current = host
            seen: set[str] = set()
            while current.parent_id and current.parent_id not in seen:
                if current.parent_id == grant_resource_id:
                    return True
                seen.add(current.parent_id)
                parent = self.resources.get(current.parent_id)
                if parent is None:
                    break
                current = parent
        host_key = host_id.lower().rstrip("/")
        grant_key = grant_resource_id.lower().rstrip("/")
        return bool(grant_key) and host_key.startswith(grant_key + "/")

    def resource(self, resource_id: str) -> Resource:
        try:
            return self.resources[resource_id]
        except KeyError as exc:
            raise KeyError(f"unknown resource {resource_id}") from exc
