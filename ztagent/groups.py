"""How people get into a group that holds access.

An active member is on the group. A step is a grant on the group itself: an
owner, or a person or group that PIM makes eligible to join or own it. An
application can be a member or an owner too. A person or an application can also
hold an Entra role or a Graph permission that changes who is in the group. This
module only reads the map.
"""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from typing import Any

from ztagent.models import Grant, Mechanism, Principal, PrincipalKind, TrustGraph
from ztagent.policy import GROUP_POWERS, PERMISSION_POWERS, ROLE_POWERS

MEMBER = "Group member"
OWNER = "Group owner"
PEOPLE = frozenset({PrincipalKind.HUMAN, PrincipalKind.GUEST})
APPS = frozenset({PrincipalKind.SERVICE_PRINCIPAL, PrincipalKind.WORKLOAD, PrincipalKind.AI_AGENT})
# Entra does not let these be eligible in PIM, so an eligible group does not give them its access.
CANNOT_ACTIVATE = frozenset({PrincipalKind.SERVICE_PRINCIPAL, PrincipalKind.WORKLOAD})
# Stands for a user nobody has picked yet, so a policy counts only when it applies to every user.
ANYONE = "*"

_PREFIX = "group/"
_APP_ONLY = frozenset({Mechanism.OAUTH_CONSENT, Mechanism.AGENT_TOOL})
_NOTHING: frozenset[str] = frozenset()
# The map being ranked, and what was already worked out about it.
_ranking: ContextVar[tuple[TrustGraph, dict[Hashable, Any]] | None] = ContextVar("ranking", default=None)


@contextmanager
def unchanged(graph: TrustGraph) -> Iterator[None]:
    """Remember answers about the map until the block ends. Nothing may change the map inside it."""

    current = _ranking.get()
    if current is not None and current[0] is graph:
        yield
        return
    token = _ranking.set((graph, {}))
    try:
        yield
    finally:
        _ranking.reset(token)


def remembered(graph: TrustGraph, key: Hashable, work: Callable[[], Any]) -> Any:
    """The answer from earlier in the same `unchanged` block. Outside one, it is always worked out again."""

    current = _ranking.get()
    if current is None or current[0] is not graph:
        return work()
    answers = current[1]
    if key not in answers:
        answers[key] = work()
    return answers[key]


@dataclass(frozen=True)
class Route:
    """One way to a grant, for a person or an application. Without a group, they hold it directly."""

    person: Principal
    group: Principal | None = None
    # In the order the person takes them. Empty for a direct grant or an active member.
    steps: tuple[Grant, ...] = ()

    @property
    def writer(self) -> Grant | None:
        """The permission or role that opens a group on the way."""

        return next((step for step in self.steps if is_writer(step)), None)

    @property
    def app_writer(self) -> Grant | None:
        """The same, when an application uses it. It can add a user, and a user can activate."""

        return self.writer if self.person.kind in APPS else None

    @property
    def activates(self) -> str:
        """Whose activation counts. An application that changes who is in a group can pick any user."""

        return ANYONE if self.app_writer is not None else self.person.id

    @property
    def joined(self) -> set[str]:
        """The groups the person is in once every step is taken."""

        found = {step_group(step) for step in self.steps}
        return found | {self.group.id} if self.group is not None and self.steps else found


def group_resource(group_id: str) -> str:
    """The map id for a group as something a person can join or own."""

    return _PREFIX + group_id


def step_group(step: Grant) -> str:
    return step.resource_id.removeprefix(_PREFIX)


def is_step(grant: Grant) -> bool:
    return grant.permission in {MEMBER, OWNER} and grant.resource_id.startswith(_PREFIX)


def guards_everyone(grant: Grant) -> bool:
    """True when PIM itself asks for approval or MFA, whoever activates the grant."""

    return bool(grant.pim) and grant.activation_read and bool({"approval", "mfa"} & set(grant.activation_controls))


def routes(graph: TrustGraph, grant: Grant) -> list[Route]:
    """Every person and application that can use the grant, the shortest way first."""

    holder = graph.principals.get(grant.principal_id)
    if holder is None:
        return []
    if holder.kind in PEOPLE | APPS:
        return [Route(holder)]
    if holder.kind != PrincipalKind.GROUP:
        return []
    found = [
        Route(person, holder, steps)
        for person, steps in ways_into(graph, holder.id)
        if gets_through_group(person, grant, steps)
    ]
    return sorted(found, key=lambda route: len(route.steps))


def gets_through_group(member: Principal, held: Grant, steps: tuple[Grant, ...] = ()) -> bool:
    """True when a member of the group can use what the group holds. An eligible grant has to be activated.

    An application that changes who is in the group can add a user, and a user can activate.
    """

    return held.pim != "eligible" or member.kind not in CANNOT_ACTIVATE or any(is_writer(step) for step in steps)


def opens(grant: Grant) -> frozenset[str]:
    """What the grant lets its holder change beyond the resource it names. See PERMISSION_POWERS."""

    if grant.mechanism in _APP_ONLY:
        return PERMISSION_POWERS.get(grant.permission, _NOTHING)
    if grant.mechanism == Mechanism.DIRECTORY_ROLE:
        if grant.powers is not None:
            return frozenset(grant.powers)
        return ROLE_POWERS.get(grant.permission, _NOTHING)
    return _NOTHING


def is_writer(grant: Grant) -> bool:
    """True for an application permission or an Entra role that changes who is in a group."""

    return bool(opens(grant) & GROUP_POWERS)


def role_scope(grant: Grant) -> str:
    """The part of the directory an Entra role is limited to, such as /administrativeUnits/x, or nothing."""

    if grant.mechanism != Mechanism.DIRECTORY_ROLE or not grant.resource_id.startswith("entra-role/"):
        return ""
    _, slash, scope = grant.resource_id.removeprefix("entra-role/").partition("/")
    return slash + scope


def scope_unread(role_name: str) -> str:
    """How the map records that it did not read what a scoped role covers."""

    return f"The objects covered by {role_name}"


def _writer_ways(
    graph: TrustGraph, group: Principal, seen: frozenset[str]
) -> list[tuple[Principal, tuple[Grant, ...]]]:
    """Who can change the members of the group with a permission or a role, as a step onto it.

    The step keeps the id of the grant, so a fix changes that grant. When a
    group holds the role, everyone in that group can use it.
    """

    writers = remembered(
        graph,
        "writers",
        lambda: [grant for grant in graph.grants.values() if (grant.standing or grant.pim) and is_writer(grant)],
    )
    if not writers:
        return []
    # Only a role-assignable group can hold an Entra role, even when that property was not read.
    holds_role = any(
        grant.principal_id == group.id and grant.mechanism == Mechanism.DIRECTORY_ROLE
        for grant in graph.grants.values()
    )
    locks = set(group.locks) | ({"role_assignable"} if holds_role else set())
    found: list[tuple[Principal, tuple[Grant, ...]]] = []
    for grant in writers:
        holder = graph.principals[grant.principal_id]
        role = grant.mechanism == Mechanism.DIRECTORY_ROLE
        if not _can_write(graph, grant, group, locks):
            continue
        step = replace(grant, resource_id=group_resource(group.id))
        if holder.kind in APPS or (role and holder.kind in PEOPLE):
            found.append((holder, (step,)))
        elif role and holder.kind == PrincipalKind.GROUP and holder.id not in seen:
            found.extend(
                (person, (*steps, step))
                for person, steps in ways_into(graph, holder.id, seen)
                if gets_through_group(person, step, steps)
            )
    return found


def _can_write(graph: TrustGraph, grant: Grant, group: Principal, locks: set[str]) -> bool:
    powers = opens(grant)
    if "packages" in powers and group.id in (graph.catalog or {}):
        return True
    scope = role_scope(grant)
    if scope and group.id not in grant.applies_to:
        return False
    if "synced" in locks:
        return False
    if "restricted" in locks and not scope.lower().startswith("/administrativeunits/"):
        return False
    if "pim_members" in powers and "dynamic" not in locks:
        return True
    if "role_assignable" in locks:
        return "role_groups" in powers
    kind = "m365" if "unified" in locks else "security"
    return f"{kind}_{'rules' if 'dynamic' in locks else 'members'}" in powers


def has_active_person(graph: TrustGraph, group: Principal) -> bool:
    members = (graph.principals.get(member_id) for member_id in group.member_ids)
    return any(member is not None and member.kind in PEOPLE for member in members)


def ways_into(
    graph: TrustGraph, group_id: str, seen: frozenset[str] = frozenset()
) -> list[tuple[Principal, tuple[Grant, ...]]]:
    """Everyone in the group, and everyone who can get in, with the steps each one takes."""

    return list(remembered(graph, ("ways", group_id, seen), lambda: _walk(graph, group_id, seen)))


def _walk(
    graph: TrustGraph, group_id: str, seen: frozenset[str]
) -> list[tuple[Principal, tuple[Grant, ...]]]:
    group = graph.principals.get(group_id)
    if group is None or group.kind != PrincipalKind.GROUP or not group.members_read:
        return []
    found: list[tuple[Principal, tuple[Grant, ...]]] = []
    for member_id in group.member_ids:
        member = graph.principals.get(member_id)
        if member is not None and member.kind in PEOPLE | APPS:
            found.append((member, ()))
    # Joining a nested group is enough, because it is already an active member of this one.
    targets = (group_id, *group.nested_ids)
    seen = seen | set(targets)
    for step in _steps_onto(graph, targets):
        holder = graph.principals.get(step.principal_id)
        if holder is None:
            continue
        if holder.kind in PEOPLE | APPS:
            found.append((holder, (step,)))
        elif holder.kind == PrincipalKind.GROUP and holder.id not in seen:
            # Each active member of an eligible group can activate for themselves.
            found.extend(
                (person, (*steps, step))
                for person, steps in ways_into(graph, holder.id, seen)
                if gets_through_group(person, step, steps)
            )
    for target in targets:
        inside = graph.principals.get(target)
        if inside is not None:
            found.extend(_writer_ways(graph, inside, seen))
    return found


def unread_ways(graph: TrustGraph, group_id: str, seen: frozenset[str] = frozenset()) -> tuple[str, ...]:
    """What was not read about who is in the group or can get in."""

    group = graph.principals.get(group_id)
    if group is None:
        return (f"the members of {group_id}",)
    if group.kind != PrincipalKind.GROUP:
        return ()
    if not group.members_read:
        return (f"the members of {group.name}",)
    found = [f"{item} of {group.name}" for item in group.access_unread]
    targets = (group_id, *group.nested_ids)
    seen = seen | {group_id}
    sources = list(group.nested_ids)
    # Approval or MFA on a step holds for everyone, so who is behind it does not matter.
    sources.extend(step.principal_id for step in _steps_onto(graph, targets) if not guards_everyone(step))
    for source in dict.fromkeys(sources):
        if source in seen:
            continue
        nested = graph.principals.get(source)
        if source in group.nested_ids and nested is not None and not nested.members_read:
            # Its members came with this group's. Who else can join it did not.
            found.append(f"the eligible members and owners of {nested.name}")
            continue
        found.extend(unread_ways(graph, source, seen))
    return tuple(dict.fromkeys(found))


def joined_only_through_steps(graph: TrustGraph, group: Principal) -> bool:
    """True when no person is an active member, the map read every way in, and there is at least one.

    An application in the group is ranked on its own, so it does not count as a person.
    A permission or role that opens the group is ranked on its own, so it does not count either.
    """

    if group.kind != PrincipalKind.GROUP or has_active_person(graph, group) or unread_ways(graph, group.id):
        return False
    return any(not any(is_writer(step) for step in steps) for _, steps in ways_into(graph, group.id))


def _steps_onto(graph: TrustGraph, group_ids: tuple[str, ...]) -> list[Grant]:
    targets = {group_resource(group_id) for group_id in group_ids}
    return [grant for grant in graph.grants.values() if grant.resource_id in targets and is_step(grant)]
