"""Simulate a packet's fix and record what that fix opens.

The engine stays read-only. The clone is discarded after the comparison.
"""

from __future__ import annotations

from dataclasses import replace

from ztagent.models import (
    DecisionPacket,
    Grant,
    Mechanism,
    Principal,
    PrincipalKind,
    ScoreDelta,
    SideEffects,
    TrustGraph,
)
from ztagent.groups import APPS, OWNER, is_step, is_writer, ways_into
from ztagent.rules import UNREAD_RULES, proposed_person, scope_label

# The same person can reach the same access another way, so the fix for one way can leave the finding.
_MANY_WAYS = frozenset(
    {"managed_identity_use", "managed_identity_attach", "group_path_to_role"}
)


# The fix takes a power away: a Graph permission, or an Entra role.
PERMISSION_RULES = frozenset(
    {
        "permission_to_role",
        "permission_to_groups",
        "permission_to_credentials",
        "permission_to_packages",
        "permission_to_users",
        "permission_to_settings",
        "permission_to_app_roles",
    }
)


def clone_graph(graph: TrustGraph) -> TrustGraph:
    copy = TrustGraph(graph.name)
    for principal in graph.principals.values():
        copy.add_principal(principal)
    for resource in graph.resources.values():
        copy.add_resource(resource)
    for grant in graph.grants.values():
        copy.add_grant(grant)
    copy.unread = graph.unread
    copy.access_policies = graph.access_policies
    copy.memberships = dict(graph.memberships)
    copy.catalog = graph.catalog
    return copy


def side_effects(graph: TrustGraph, packet: DecisionPacket, rank) -> SideEffects:
    """Compare the ranked estate with the estate after this packet's fix."""

    after = apply_fix(graph, packet)
    before = {item.id: item.score for item in rank(graph)}
    later = {item.id: item.score for item in rank(after)}
    closes = tuple(sorted(packet_id for packet_id in before if packet_id not in later))
    opens = tuple(sorted(packet_id for packet_id in later if packet_id not in before))
    if packet.rule_id in UNREAD_RULES and packet.id in later:
        return SideEffects(
            closes,
            opens,
            (),
            "The finding stays until the map reads the Azure resource, the RBAC assignment, or who can get into the group.",
        )
    deltas = tuple(
        ScoreDelta(packet_id, before[packet_id], later[packet_id])
        for packet_id in sorted(before)
        if packet_id in later and before[packet_id] != later[packet_id]
    )
    wider = wider_scope(graph, after, packet)
    summary = _summary(closes, opens, deltas)
    if packet.rule_id in _MANY_WAYS and packet.id in later:
        moved = summary if closes or opens or deltas else ""
        summary = f"This finding stays, because another path reaches the same access. {moved}".strip()
    if packet.rule_id == "unowned_principal" and packet.id in later and not (closes or opens or deltas):
        summary = (
            "The map proposes nobody, because no person on it owns or sponsors anything yet. "
            "Choose the person and assign them in Entra. Authorizing this task does not assign anyone."
        )
    if wider:
        summary = f"{summary} {wider}"
    return SideEffects(closes, opens, deltas, summary, wider)


def wider_scope(graph: TrustGraph, after: TrustGraph, packet: DecisionPacket) -> str:
    """Describe a changed Azure assignment whose scope sits above the resource on the path."""

    targets = [packet.evidence.get("host_resource_id", "")]
    identity = graph.principals.get(packet.evidence.get("identity_id", ""))
    if identity is not None and identity.identity_resource_id:
        targets.append(identity.identity_resource_id)
    targets = [target for target in targets if target]
    notes: list[str] = []
    policies: set[tuple[str, str]] = set()
    for grant in graph.grants.values():
        if after.grants.get(grant.id) == grant:
            continue
        holder = graph.principals.get(grant.principal_id)
        holder_name = holder.name if holder is not None else grant.principal_id
        if is_step(grant) and not grant.pim:
            continue
        if grant.pim and after.grants.get(grant.id) is not None:
            entra = grant.mechanism == Mechanism.DIRECTORY_ROLE
            key = (
                "" if entra else grant.resource_id,
                grant.role_definition_id.rsplit("/", 1)[-1].lower() or grant.permission,
            )
            if key in policies:
                continue
            policies.add(key)
            scope = graph.resources.get(grant.resource_id)
            scope_name = scope.name if scope is not None else grant.resource_id
            others = sorted(
                {
                    graph.principals[other.principal_id].name
                    for other in graph.grants.values()
                    if other.id != grant.id
                    and _same_setting(other, grant)
                    and other.principal_id != grant.principal_id
                    and other.principal_id in graph.principals
                }
            )
            if others:
                where = "" if entra else f" on {scope_name}"
                if is_step(grant):
                    kind = "owner" if grant.permission == OWNER else "member"
                    notes.append(
                        f"PIM settings for {scope_name} cover every eligible {kind}, not one person. "
                        f"Requiring approval also applies to {', '.join(others)}."
                    )
                    continue
                notes.append(
                    f"PIM settings apply to the role{'' if entra else ' at a scope'}, not to one person. "
                    f"Requiring approval to activate {grant.permission}{where} also applies to {', '.join(others)}."
                )
            continue
        if holder is not None and holder.kind == PrincipalKind.GROUP and any(
            graph.reaches(grant, target) for target in targets
        ):
            others = sorted(
                graph.principals[member_id].name
                for member_id in holder.member_ids
                if member_id in graph.principals and member_id != packet.principal_id
            )
            text = (
                f"This assignment is to the group {holder.name}. "
                f"Removing it ends {grant.permission} for every member"
            )
            text += f", including {', '.join(others)}." if others else "."
            joiners = sorted(
                {
                    person.name
                    for person, steps in ways_into(graph, holder.id)
                    if steps and person.id not in holder.member_ids and person.id != packet.principal_id
                }
            )
            if joiners:
                text += f" It also ends it for others who can get into the group: {', '.join(joiners)}."
            notes.append(text)
        target_id = next(
            (target for target in targets if target != grant.resource_id and graph.reaches(grant, target)),
            None,
        )
        scope = graph.resources.get(grant.resource_id)
        if target_id is None or scope is None:
            continue
        target = graph.resources.get(target_id)
        target_name = target.name if target is not None else target_id
        text = (
            f"This assignment is at {scope_label(scope)}, above {target_name}. "
            f"Removing it ends {grant.permission} for {holder_name} on everything under {scope.name}"
        )
        others = sorted(
            resource.name
            for resource in graph.resources.values()
            if resource.parent_id == scope.id
            and resource.id != target_id
            and not graph.covers(resource.id, target_id)
        )
        if others:
            text += ", including " + ", ".join(others)
        text += "."
        if not scope.children_read:
            text += f" The subscriptions under {scope.name} were not read, so the full reach is not known."
        notes.append(text)
    return " ".join(notes)


def apply_fix(graph: TrustGraph, packet: DecisionPacket) -> TrustGraph:
    copy = clone_graph(graph)
    rule = packet.rule_id
    if rule == "unowned_principal":
        _assign_accountability(copy, packet)
    elif rule == "owner_can_add_credential":
        owned_id = packet.evidence.get("owned_id", "")
        owned = copy.principals.get(owned_id)
        if owned is not None:
            sponsor = owned.sponsor_id
            if owned.kind == PrincipalKind.AI_AGENT and sponsor is None:
                sponsor = packet.principal_id
            remaining = tuple(
                owner_id
                for owner_id in (owned.owner_ids or ((owned.owner_id,) if owned.owner_id else ()))
                if owner_id != packet.principal_id
            )
            copy.principals[owned.id] = replace(
                owned,
                owner_id=remaining[0] if remaining else None,
                owner_ids=remaining,
                registration_owner_ids=tuple(
                    owner_id for owner_id in owned.registration_owner_ids if owner_id != packet.principal_id
                ),
                sponsor_id=sponsor,
            )
    elif rule in UNREAD_RULES:
        return copy
    elif packet.evidence.get("fix_member_id"):
        _remove_member(copy, packet.evidence["group_id"], packet.evidence["fix_member_id"])
    elif packet.evidence.get("fix_grant_ids"):
        for grant_id in packet.evidence["fix_grant_ids"].split(","):
            grant = copy.grants.get(grant_id)
            if grant is not None and is_writer(grant):
                _end_writer(copy, grant_id)
            elif grant is not None and is_step(grant) and not grant.pim:
                copy.grants.pop(grant_id)
            else:
                _end_live(copy, grant_id)
    elif rule in {"managed_identity_use", "managed_identity_attach"} and packet.grant_id:
        _end_live(copy, packet.grant_id)
        run_grant_id = packet.evidence.get("host_grant_id")
        if rule == "managed_identity_attach" and run_grant_id:
            _end_live(copy, run_grant_id)
    elif rule in PERMISSION_RULES and packet.grant_id:
        _end_writer(copy, packet.grant_id)
    elif rule in {"unguarded_activation", "group_path_to_role"} and packet.grant_id:
        _end_live(copy, packet.grant_id)
    elif rule == "stale_secret":
        principal = copy.principals[packet.principal_id]
        copy.principals[principal.id] = replace(principal, secret_age_days=0)
    elif rule == "broad_data_consent" and packet.grant_id:
        if packet.disposition.value == "auto":
            copy.grants.pop(packet.grant_id, None)
        else:
            _narrow(copy, packet.grant_id)
    elif rule == "fresh_broad_agent_tool" and packet.grant_id:
        _narrow(copy, packet.grant_id)
    elif rule == "agent_as_human" and packet.grant_id:
        copy.grants.pop(packet.grant_id, None)
        still_delegated = any(
            item.principal_id == packet.principal_id and item.mechanism == Mechanism.DELEGATED_USER
            for item in copy.grants.values()
        )
        if not still_delegated:
            principal = copy.principals[packet.principal_id]
            copy.principals[principal.id] = replace(principal, uses_human_delegation=False)
    elif rule == "standing_privileged_role" and packet.grant_id:
        grant = copy.grants[packet.grant_id]
        copy.grants[grant.id] = replace(grant, standing=False)
    elif rule == "expired_exception" and packet.grant_id:
        copy.grants.pop(packet.grant_id, None)
    elif rule == "unattested_sensitive_access":
        principal = copy.principals[packet.principal_id]
        copy.principals[principal.id] = replace(principal, attested=True)
    return copy


def _same_role(first: Grant, second: Grant) -> bool:
    if first.role_definition_id and second.role_definition_id:
        return first.role_definition_id.rsplit("/", 1)[-1].lower() == second.role_definition_id.rsplit("/", 1)[-1].lower()
    return first.permission == second.permission


def _same_setting(first: Grant, second: Grant) -> bool:
    """True when one PIM setting covers both. Entra sets it per role, and Azure per role and scope."""

    if not first.pim or not second.pim or first.mechanism != second.mechanism or not _same_role(first, second):
        return False
    return first.mechanism == Mechanism.DIRECTORY_ROLE or first.resource_id == second.resource_id


def _remove_member(graph: TrustGraph, group_id: str, member_id: str) -> None:
    """Take a member out of a group, including out of any group inside it."""

    for item in (group_id, *graph.principals[group_id].nested_ids):
        group = graph.principals.get(item)
        if group is not None:
            members = tuple(member for member in group.member_ids if member != member_id)
            graph.principals[item] = replace(group, member_ids=members)


def _end_writer(graph: TrustGraph, grant_id: str) -> None:
    """An application loses the permission or role. A person's role becomes just-in-time."""

    grant = graph.grants.get(grant_id)
    if grant is not None and graph.principals[grant.principal_id].kind in APPS:
        graph.grants.pop(grant_id)
    else:
        _end_live(graph, grant_id)


def _end_live(graph: TrustGraph, grant_id: str) -> None:
    """A standing grant stops being standing.

    A PIM grant gets approval required to activate. PIM settings belong to the
    role, at a scope in Azure, so every PIM grant they cover changes with it.
    """

    grant = graph.grants.get(grant_id)
    if grant is None:
        return
    if not grant.pim:
        graph.grants[grant.id] = replace(grant, standing=False)
        return
    for other in list(graph.grants.values()):
        if _same_setting(other, grant):
            controls = tuple(dict.fromkeys((*other.activation_controls, "approval")))
            graph.grants[other.id] = replace(other, activation_controls=controls, activation_read=True)


def _assign_accountability(graph: TrustGraph, packet: DecisionPacket) -> None:
    principal = graph.principals[packet.principal_id]
    person_id = packet.evidence.get("proposed_person_id")
    if not person_id:
        person = proposed_person(graph)
        person_id = None if person is None else person.id
    if not person_id:
        return
    if principal.kind == PrincipalKind.AI_AGENT:
        graph.principals[principal.id] = replace(principal, sponsor_id=person_id)
    else:
        graph.principals[principal.id] = replace(
            principal,
            owner_id=person_id,
            owner_ids=(person_id,),
        )


def _narrow(graph: TrustGraph, grant_id: str) -> None:
    grant = graph.grants[grant_id]
    graph.grants[grant_id] = replace(grant, permission="Files.Read.Selected")


def _summary(
    closes: tuple[str, ...],
    opens: tuple[str, ...],
    deltas: tuple[ScoreDelta, ...],
) -> str:
    parts = []
    if closes:
        parts.append("Closes " + ", ".join(closes) + ".")
    if opens:
        parts.append("Opens " + ", ".join(opens) + ".")
    if deltas:
        moved = ", ".join(f"{item.packet_id} {item.delta:+d}" for item in deltas)
        parts.append("Score changes: " + moved + ".")
    if not parts:
        return "The proposed fix closes this finding and opens no new path."
    return " ".join(parts)
