"""Serialize the trust graph into the audit log and read it back."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from ztagent.models import (
    AccessException,
    AccessPolicy,
    DenyRule,
    Grant,
    Mechanism,
    Principal,
    PrincipalKind,
    Resource,
    ResourceKind,
    RolePermissions,
    Sensitivity,
    TrustGraph,
)


def graph_to_dict(graph: TrustGraph) -> dict[str, Any]:
    return {
        "name": graph.name,
        "principals": [_principal(item) for item in graph.principals.values()],
        "resources": [_resource(item) for item in graph.resources.values()],
        "grants": [_grant(item) for item in graph.grants.values()],
        "unread": list(graph.unread),
        "access_policies": None
        if graph.access_policies is None
        else [
            {key: list(value) if isinstance(value, tuple) else value for key, value in asdict(policy).items()}
            for policy in graph.access_policies
        ],
        "memberships": {person: list(groups) for person, groups in graph.memberships.items()},
        "catalog": None if graph.catalog is None else dict(graph.catalog),
    }


def graph_from_dict(raw: dict[str, Any]) -> TrustGraph:
    graph = TrustGraph(str(raw.get("name", "estate")))
    graph.unread = tuple(str(value) for value in raw.get("unread") or ())
    policies = raw.get("access_policies")
    if isinstance(policies, list):
        graph.access_policies = tuple(
            AccessPolicy(**{key: tuple(value) if isinstance(value, list) else value for key, value in item.items()})
            for item in policies
            if isinstance(item, dict)
        )
    graph.memberships = {
        str(person): tuple(str(group) for group in groups)
        for person, groups in (raw.get("memberships") or {}).items()
    }
    catalog = raw.get("catalog")
    if isinstance(catalog, dict):
        graph.catalog = {str(key): str(value) for key, value in catalog.items()}
    for item in raw.get("principals", []):
        graph.add_principal(
            Principal(
                id=str(item["id"]),
                name=str(item["name"]),
                kind=PrincipalKind(str(item["kind"])),
                owner_id=item.get("owner_id"),
                sponsor_id=item.get("sponsor_id"),
                strong_auth=bool(item.get("strong_auth", False)),
                attested=bool(item.get("attested", False)),
                uses_human_delegation=bool(item.get("uses_human_delegation", False)),
                secret_age_days=item.get("secret_age_days"),
                last_used_days=item.get("last_used_days"),
                created_days_ago=item.get("created_days_ago"),
                host_resource_id=item.get("host_resource_id"),
                identity_scope=item.get("identity_scope"),
                rbac_read=bool(item.get("rbac_read", True)),
                owner_ids=tuple(str(owner) for owner in item.get("owner_ids") or ()),
                host_resource_ids=tuple(str(host) for host in item.get("host_resource_ids") or ()),
                identity_resource_id=item.get("identity_resource_id"),
                members_read=bool(item.get("members_read", True)),
                member_ids=tuple(str(member) for member in item.get("member_ids") or ()),
                nested_ids=tuple(str(group) for group in item.get("nested_ids") or ()),
                access_unread=tuple(str(value) for value in item.get("access_unread") or ()),
                fixed_membership=bool(item.get("fixed_membership", False)),
                locks=tuple(str(value) for value in item.get("locks") or ()),
                registration_id=str(item.get("registration_id") or ""),
                registration_owner_ids=tuple(str(owner) for owner in item.get("registration_owner_ids") or ()),
                app_roles=tuple(str(value) for value in item.get("app_roles") or ()),
                microsoft=bool(item.get("microsoft", False)),
                app_id=str(item.get("app_id") or ""),
            )
        )
    for item in raw.get("resources", []):
        graph.add_resource(
            Resource(
                id=str(item["id"]),
                name=str(item["name"]),
                kind=ResourceKind(str(item["kind"])),
                sensitivity=Sensitivity(str(item["sensitivity"])),
                owner_id=item.get("owner_id"),
                parent_id=item.get("parent_id"),
                children_read=bool(item.get("children_read", True)),
                denies=tuple(
                    DenyRule(
                        id=str(rule["id"]),
                        name=str(rule.get("name") or rule["id"]),
                        permissions=_role_from_dict(rule.get("permissions")) or RolePermissions(),
                        principal_ids=tuple(str(value) for value in rule.get("principal_ids") or ()),
                        exclude_ids=tuple(str(value) for value in rule.get("exclude_ids") or ()),
                    )
                    for rule in item.get("denies") or ()
                    if isinstance(rule, dict) and rule.get("id")
                ),
                unread=tuple(str(value) for value in item.get("unread") or ()),
            )
        )
    for item in raw.get("grants", []):
        exception = item.get("exception")
        graph.add_grant(
            Grant(
                id=str(item["id"]),
                principal_id=str(item["principal_id"]),
                resource_id=str(item["resource_id"]),
                permission=str(item["permission"]),
                mechanism=Mechanism(str(item["mechanism"])),
                standing=bool(item.get("standing", True)),
                created_days_ago=item.get("created_days_ago"),
                last_used_days=item.get("last_used_days"),
                exception=None
                if not isinstance(exception, dict)
                else AccessException(
                    reason=str(exception["reason"]),
                    owner_id=str(exception["owner_id"]),
                    expires_on=str(exception["expires_on"]),
                    expired=bool(exception["expired"]),
                ),
                applies_to=tuple(str(target) for target in item.get("applies_to") or ()),
                role=_role_from_dict(item.get("role")),
                condition=str(item.get("condition") or ""),
                pim=str(item.get("pim") or ""),
                ends=str(item.get("ends") or ""),
                schedule_id=str(item.get("schedule_id") or ""),
                role_definition_id=str(item.get("role_definition_id") or ""),
                activation_controls=tuple(str(value) for value in item.get("activation_controls") or ()),
                activation_read=bool(item.get("activation_read", False)),
                activation_max=str(item.get("activation_max") or ""),
                activation_context=str(item.get("activation_context") or ""),
                powers=None if item.get("powers") is None else tuple(str(value) for value in item["powers"]),
                outside_pim=bool(item.get("outside_pim", False)),
                start_unread=bool(item.get("start_unread", False)),
                assigned_by_id=str(item.get("assigned_by_id") or ""),
                assigned_by_name=str(item.get("assigned_by_name") or ""),
                assigner_unread=bool(item.get("assigner_unread", False)),
            )
        )
    return graph


def _role_to_dict(role: RolePermissions) -> dict[str, Any]:
    return {
        "actions": list(role.actions),
        "not_actions": list(role.not_actions),
        "data_actions": list(role.data_actions),
        "not_data_actions": list(role.not_data_actions),
    }


def _role_from_dict(raw: Any) -> RolePermissions | None:
    if not isinstance(raw, dict):
        return None
    return RolePermissions(
        actions=tuple(str(value) for value in raw.get("actions") or ()),
        not_actions=tuple(str(value) for value in raw.get("not_actions") or ()),
        data_actions=tuple(str(value) for value in raw.get("data_actions") or ()),
        not_data_actions=tuple(str(value) for value in raw.get("not_data_actions") or ()),
    )


def latest_graph(events: list) -> TrustGraph | None:
    for event in reversed(events):
        data = event.data or {}
        raw = data.get("graph")
        if isinstance(raw, dict):
            return graph_from_dict(raw)
    return None


def _principal(item: Principal) -> dict[str, Any]:
    return {
        "id": item.id,
        "name": item.name,
        "kind": item.kind.value,
        "owner_id": item.owner_id,
        "sponsor_id": item.sponsor_id,
        "strong_auth": item.strong_auth,
        "attested": item.attested,
        "uses_human_delegation": item.uses_human_delegation,
        "secret_age_days": item.secret_age_days,
        "last_used_days": item.last_used_days,
        "created_days_ago": item.created_days_ago,
        "microsoft": item.microsoft,
        "app_id": item.app_id,
        "host_resource_id": item.host_resource_id,
        "identity_scope": item.identity_scope,
        "rbac_read": item.rbac_read,
        "owner_ids": list(item.owner_ids),
        "host_resource_ids": list(item.host_resource_ids),
        "identity_resource_id": item.identity_resource_id,
        "members_read": item.members_read,
        "member_ids": list(item.member_ids),
        "nested_ids": list(item.nested_ids),
        "access_unread": list(item.access_unread),
        "fixed_membership": item.fixed_membership,
        "locks": list(item.locks),
        "registration_id": item.registration_id,
        "registration_owner_ids": list(item.registration_owner_ids),
        "app_roles": list(item.app_roles),
    }


def _resource(item: Resource) -> dict[str, Any]:
    return {
        "id": item.id,
        "name": item.name,
        "kind": item.kind.value,
        "sensitivity": item.sensitivity.value,
        "owner_id": item.owner_id,
        "parent_id": item.parent_id,
        "children_read": item.children_read,
        "denies": [
            {
                "id": rule.id,
                "name": rule.name,
                "permissions": _role_to_dict(rule.permissions),
                "principal_ids": list(rule.principal_ids),
                "exclude_ids": list(rule.exclude_ids),
            }
            for rule in item.denies
        ],
        "unread": list(item.unread),
    }


def _grant(item: Grant) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": item.id,
        "principal_id": item.principal_id,
        "resource_id": item.resource_id,
        "permission": item.permission,
        "mechanism": item.mechanism.value,
        "standing": item.standing,
        "created_days_ago": item.created_days_ago,
        "last_used_days": item.last_used_days,
        "applies_to": list(item.applies_to),
        "condition": item.condition,
        "pim": item.pim,
        "ends": item.ends,
        "schedule_id": item.schedule_id,
        "role_definition_id": item.role_definition_id,
        "activation_controls": list(item.activation_controls),
        "activation_read": item.activation_read,
        "activation_max": item.activation_max,
        "activation_context": item.activation_context,
        "outside_pim": item.outside_pim,
        "start_unread": item.start_unread,
        "assigned_by_id": item.assigned_by_id,
        "assigned_by_name": item.assigned_by_name,
        "assigner_unread": item.assigner_unread,
    }
    if item.powers is not None:
        payload["powers"] = list(item.powers)
    if item.role is not None:
        payload["role"] = _role_to_dict(item.role)
    if item.exception is not None:
        payload["exception"] = {
            "reason": item.exception.reason,
            "owner_id": item.exception.owner_id,
            "expires_on": item.exception.expires_on,
            "expired": item.exception.expired,
        }
    return payload
