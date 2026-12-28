"""Decide what an authentication context asks of one person.

PIM stores only a label, such as c1. The requirement sits in the Conditional
Access policies that target the label. This module reads nothing itself.
"""

from __future__ import annotations

from dataclasses import dataclass

from ztagent.groups import ANYONE, APPS, PEOPLE, has_active_person, ways_into
from ztagent.models import AccessPolicy, Mechanism, Principal, PrincipalKind, TrustGraph

ENTRA_ROLES_UNREAD = "Entra role assignments"

_CONTROLS = {
    "block": ("a block", "strong"),
    "mfa": ("MFA", "strong"),
    "compliantdevice": ("a compliant device", "strong"),
    "domainjoineddevice": ("a hybrid joined device", "strong"),
    "approvedapplication": ("an approved app", "weak"),
    "compliantapplication": ("an app protection policy", "weak"),
    "passwordchange": ("a password change", "weak"),
}
_CONDITION_WORDS = {
    "clientAppTypes": "client app types",
    "platforms": "device platforms",
    "locations": "locations",
    "devices": "a device filter",
    "userRiskLevels": "user risk",
    "signInRiskLevels": "sign-in risk",
    "insiderRiskLevels": "insider risk",
    "servicePrincipalRiskLevels": "service principal risk",
    "clientApplications": "client applications",
    "authenticationFlows": "authentication flows",
}
_WORST_FIRST = ("not_enforced", "unread", "unevaluated", "fallback", "enforced")


@dataclass(frozen=True)
class ContextCheck:
    """What the map can show about an authentication context for one person.

    enforced: an enabled policy applies and asks for something strong.
    fallback: no policy targets the context, so PIM requires MFA.
    not_enforced: policies target it, and none of them asks the person for anything strong.
    unevaluated: a policy may apply, and the map cannot tell.
    unread: the policies were not read.
    """

    status: str
    detail: str = ""
    # True when a sign-in from earlier in the session can satisfy it.
    earlier_sign_in: bool = False
    # True when MFA is all it asks for, so someone who can add an MFA method for the person can pass it.
    mfa_only: bool = False

    @property
    def guards(self) -> bool:
        return self.status in {"enforced", "fallback"}


def entra_role_resource(role_id: str, scope: str = "/") -> str:
    """The map id for an Entra role. A role scoped to part of the directory is a separate resource."""

    return f"entra-role/{role_id.lower()}" + ("" if scope in {"", "/"} else scope)


def access_policy(raw: dict) -> AccessPolicy | None:
    """Read one Graph conditionalAccessPolicy, or None when it targets no authentication context."""

    conditions = _dict(raw.get("conditions"))
    contexts = _strings(_dict(conditions.get("applications")).get("includeAuthenticationContextClassReferences"))
    if not contexts:
        return None
    users = _dict(conditions.get("users"))
    asks, strength = _requirement(_dict(raw.get("grantControls")))
    frequency = _dict(_dict(raw.get("sessionControls")).get("signInFrequency"))
    policy_id = str(raw.get("id") or "")
    return AccessPolicy(
        id=policy_id,
        name=str(raw.get("displayName") or policy_id),
        state=str(raw.get("state") or ""),
        contexts=contexts,
        include_users=_strings(users.get("includeUsers")),
        exclude_users=_strings(users.get("excludeUsers")),
        include_groups=_strings(users.get("includeGroups")),
        exclude_groups=_strings(users.get("excludeGroups")),
        include_roles=_strings(users.get("includeRoles")),
        exclude_roles=_strings(users.get("excludeRoles")),
        include_guests=_guest_types(users.get("includeGuestsOrExternalUsers")),
        exclude_guests=_guest_types(users.get("excludeGuestsOrExternalUsers")),
        asks=asks,
        strength=strength,
        every_time=bool(frequency.get("isEnabled"))
        and str(frequency.get("frequencyInterval") or "").lower() == "everytime",
        unevaluated=_narrowing(conditions),
    )


def context_check(graph: TrustGraph, context: str, principal_id: str) -> ContextCheck:
    """What the context asks of a person. For a group, the weakest answer among its members, or among
    the people who can join when it has none.
    """

    if graph.access_policies is None or not context:
        return ContextCheck("unread")
    holder = graph.principals.get(principal_id)
    if holder is not None and holder.kind == PrincipalKind.GROUP and holder.members_read:
        active = has_active_person(graph, holder)
        people = {
            person.id: person
            for person, steps in ways_into(graph, holder.id)
            if person.kind in PEOPLE and (not steps or not active)
        }
        if people:
            checks = [_check(graph, context, person_id, person) for person_id, person in people.items()]
            return min(checks, key=lambda check: _WORST_FIRST.index(check.status))
    if holder is not None and holder.kind in APPS:
        return ContextCheck("unevaluated", f"{holder.name} is an application, and these policies are for people")
    return _check(graph, context, principal_id, holder)


def _check(graph: TrustGraph, context: str, principal_id: str, holder: Principal | None) -> ContextCheck:
    targeting = [
        policy
        for policy in graph.access_policies or ()
        if context.lower() in {item.lower() for item in policy.contexts}
    ]
    if not targeting:
        return ContextCheck("fallback", earlier_sign_in=True, mfa_only=True)
    who = "every user" if principal_id == ANYONE else holder.name if holder is not None else principal_id
    enforced: list[AccessPolicy] = []
    unsure: list[str] = []
    reasons: list[str] = []
    for policy in targeting:
        name = f'the policy "{policy.name}"'
        state = policy.state.lower()
        if state == "enabledforreportingbutnotenforced":
            reasons.append(f"{name} is in report-only mode")
            continue
        if state == "disabled":
            reasons.append(f"{name} is turned off")
            continue
        if state != "enabled":
            unsure.append(f"the state of {name} was not recognized")
            continue
        excluded = _matches(
            graph,
            principal_id,
            holder,
            policy.exclude_users,
            policy.exclude_groups,
            policy.exclude_roles,
            policy.exclude_guests,
            excluding=True,
        )
        included = _matches(
            graph,
            principal_id,
            holder,
            policy.include_users,
            policy.include_groups,
            policy.include_roles,
            policy.include_guests,
            excluding=False,
        )
        if excluded:
            reasons.append(f"{name} excludes {who}")
        elif included is False:
            reasons.append(f"{name} does not apply to {who}")
        elif policy.strength == "weak":
            reasons.append(
                f"{name} asks only for {policy.asks}" if policy.asks else f"{name} has no grant requirement"
            )
        elif excluded is None or included is None:
            unsure.append(f"the map cannot tell whether {name} applies to {who}")
        elif policy.unevaluated:
            unsure.append(f"{name} depends on {_join(list(policy.unevaluated))}")
        elif policy.strength != "strong":
            unsure.append(f"{name} asks for {policy.asks}, which the map does not evaluate")
        else:
            enforced.append(policy)
    if enforced:
        best = next((policy for policy in enforced if policy.every_time), enforced[0])
        detail = f'the policy "{best.name}" asks for {best.asks}'
        if best.every_time:
            detail += " and a new sign-in every time"
        only = all(policy.asks == "MFA" for policy in enforced)
        return ContextCheck("enforced", detail, not best.every_time and best.asks != "a block", only)
    if unsure:
        return ContextCheck("unevaluated", _join(unsure + reasons))
    return ContextCheck("not_enforced", _join(reasons))


def _matches(
    graph: TrustGraph,
    principal_id: str,
    holder: Principal | None,
    users: tuple[str, ...],
    groups: tuple[str, ...],
    roles: tuple[str, ...],
    guests: tuple[str, ...],
    *,
    excluding: bool,
) -> bool | None:
    """True, False, or None when the map cannot tell."""

    named = {item.lower() for item in users} - {"none"}
    if "all" in named or principal_id.lower() in named:
        return True
    group_holder = holder is None or holder.kind == PrincipalKind.GROUP
    guest = holder is not None and holder.kind == PrincipalKind.GUEST
    answers: list[bool | None] = []
    if "guestsorexternalusers" in named:
        if guest:
            return True
        named.discard("guestsorexternalusers")
        if group_holder:
            answers.append(None)
    if named and group_holder:
        answers.append(None)
    answers.extend(_in_group(graph, principal_id, group_holder, group) for group in groups)
    if roles:
        answers.append(_in_role(graph, principal_id, group_holder, roles, excluding))
    if guests:
        external_member = any("member" in item.lower() for item in guests)
        answers.append(None if guest or group_holder or external_member else False)
    if True in answers:
        return True
    return None if None in answers else False


def _in_group(graph: TrustGraph, principal_id: str, group_holder: bool, group_id: str) -> bool | None:
    if principal_id.lower() == group_id.lower():
        return True
    if group_holder:
        return None
    group = graph.principals.get(group_id)
    if group is not None and group.kind == PrincipalKind.GROUP and group.members_read:
        return principal_id in group.member_ids
    known = graph.memberships.get(principal_id)
    if known is None:
        return None
    return group_id.lower() in {item.lower() for item in known}


def _in_role(
    graph: TrustGraph, principal_id: str, group_holder: bool, roles: tuple[str, ...], excluding: bool
) -> bool | None:
    """Whether the person already holds one of the roles when they activate.

    The role being activated does not count, because the person does not hold it
    yet. An include counts only a standing role, and an exclude also counts an
    activated one.
    """

    wanted = {entra_role_resource(role) for role in roles}
    holders = {principal_id} | graph.groups_of(principal_id)
    unknown = group_holder or ENTRA_ROLES_UNREAD in graph.unread
    for grant in graph.grants.values():
        if grant.mechanism != Mechanism.DIRECTORY_ROLE or grant.resource_id not in wanted:
            continue
        if not grant.standing and not (excluding and grant.pim == "activated"):
            continue
        if grant.principal_id in holders:
            return True
        holder = graph.principals.get(grant.principal_id)
        if holder is not None and holder.kind == PrincipalKind.GROUP and not holder.members_read:
            unknown = True
    return None if unknown else False


def _requirement(controls: dict) -> tuple[str, str]:
    """The grant controls in words, and whether they are strong, weak, or unknown."""

    options: list[tuple[str, str]] = []
    for value in _strings(controls.get("builtInControls")):
        options.append(_CONTROLS.get(value.lower(), (value, "unknown")))
    strength = _dict(controls.get("authenticationStrength"))
    if strength:
        satisfied = strength.get("requirementsSatisfied")
        level = "unknown" if satisfied is None else "strong" if "mfa" in str(satisfied).lower() else "weak"
        options.append((f"authentication strength {strength.get('displayName') or strength.get('id')}", level))
    if controls.get("termsOfUse"):
        options.append(("terms of use", "weak"))
    if controls.get("customAuthenticationFactors"):
        options.append(("a custom control", "unknown"))
    if not options:
        return "", "weak"
    levels = {level for _, level in options}
    either = str(controls.get("operator") or "").upper() == "OR"
    # With OR, a person can pick the weakest option. With AND, one strong option is enough.
    order = ("weak", "unknown", "strong") if either else ("strong", "unknown", "weak")
    words = [word for word, _ in options]
    return _join(words, "or" if either else "and"), next(level for level in order if level in levels)


def _narrowing(conditions: dict) -> tuple[str, ...]:
    """Conditions that can stop the policy from applying to an activation."""

    found: list[str] = []
    for key, value in conditions.items():
        if key in {"applications", "users"} or key.startswith("@"):
            continue
        if key == "clientAppTypes":
            types = {item.lower() for item in _strings(value)}
            if not types or "all" in types or {"browser", "mobileappsanddesktopclients"} <= types:
                continue
        elif key in {"locations", "platforms"} and isinstance(value, dict):
            name = key.capitalize()
            included = {item.lower() for item in _strings(value.get(f"include{name}"))}
            if (not included or "all" in included) and not value.get(f"exclude{name}"):
                continue
        elif isinstance(value, dict):
            if not any(item for name, item in value.items() if not name.startswith("@")):
                continue
        elif not value:
            continue
        found.append(_CONDITION_WORDS.get(key, key))
    return tuple(found)


def _guest_types(value: object) -> tuple[str, ...]:
    if not isinstance(value, dict):
        return ()
    types = str(value.get("guestOrExternalUserTypes") or "unknown")
    return tuple(item.strip() for item in types.split(",") if item.strip() and item.strip().lower() != "none")


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _strings(value: object) -> tuple[str, ...]:
    return tuple(str(item) for item in value if item) if isinstance(value, (list, tuple)) else ()


def _join(words: list[str], last: str = "and") -> str:
    if len(words) <= 1:
        return "".join(words)
    return ", ".join(words[:-1]) + f" {last} " + words[-1]
