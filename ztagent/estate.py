"""Serialize the trust graph into the audit log and read it back."""

from __future__ import annotations

from typing import Any

from ztagent.models import (
    AccessException,
    Grant,
    Mechanism,
    Principal,
    PrincipalKind,
    Resource,
    ResourceKind,
    Sensitivity,
    TrustGraph,
)


def graph_to_dict(graph: TrustGraph) -> dict[str, Any]:
    return {
        "name": graph.name,
        "principals": [_principal(item) for item in graph.principals.values()],
        "resources": [_resource(item) for item in graph.resources.values()],
        "grants": [_grant(item) for item in graph.grants.values()],
    }


def graph_from_dict(raw: dict[str, Any]) -> TrustGraph:
    graph = TrustGraph(str(raw.get("name", "estate")))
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
                created_days_ago=int(item.get("created_days_ago", 0)),
                host_resource_id=item.get("host_resource_id"),
                identity_scope=item.get("identity_scope"),
                rbac_read=bool(item.get("rbac_read", True)),
                owner_ids=tuple(str(owner) for owner in item.get("owner_ids") or ()),
                host_resource_ids=tuple(str(host) for host in item.get("host_resource_ids") or ()),
                identity_resource_id=item.get("identity_resource_id"),
                members_read=bool(item.get("members_read", True)),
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
                created_days_ago=int(item.get("created_days_ago", 0)),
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
            )
        )
    return graph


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
        "host_resource_id": item.host_resource_id,
        "identity_scope": item.identity_scope,
        "rbac_read": item.rbac_read,
        "owner_ids": list(item.owner_ids),
        "host_resource_ids": list(item.host_resource_ids),
        "identity_resource_id": item.identity_resource_id,
        "members_read": item.members_read,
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
    }
    if item.exception is not None:
        payload["exception"] = {
            "reason": item.exception.reason,
            "owner_id": item.exception.owner_id,
            "expires_on": item.exception.expires_on,
            "expired": item.exception.expired,
        }
    return payload
