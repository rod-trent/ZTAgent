"""Read-only connectors. The cartographer calls these only after a person authorizes the map.

The default source is the Contoso fixture. When ZT_GRAPH_TENANT, ZT_GRAPH_CLIENT_ID,
and ZT_GRAPH_CLIENT_SECRET are set, the cartographer identity reads Microsoft Graph.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, replace

from ztagent.demo import contoso
from ztagent.identities import add_agent_identities, charter_violations
from ztagent.models import Grant, Mechanism, Principal, PrincipalKind, Resource, ResourceKind, Sensitivity, TrustGraph


class ConnectorError(Exception):
    """The directory could not be read."""


@dataclass(frozen=True)
class Alert:
    id: str
    kind: str
    principal_id: str
    confirmed: bool
    summary: str


@dataclass(frozen=True)
class MappedEstate:
    graph: TrustGraph
    source: str
    alerts: tuple[Alert, ...]
    attestation: int
    labels: int


FIXTURE_ATTESTATION = {
    "p-ada": True,
    "p-chris": True,
    "p-guest": False,
    "p-etl": True,
}

FIXTURE_LABELS = {
    "r-finance": Sensitivity.CRITICAL,
    "r-mailbox": Sensitivity.HIGH,
    "r-sites": Sensitivity.HIGH,
    "r-directory": Sensitivity.HIGH,
    "r-payroll": Sensitivity.HIGH,
    "r-wiki": Sensitivity.LOW,
    "r-ledger": Sensitivity.MODERATE,
    "r-notes": Sensitivity.MODERATE,
}

FIXTURE_ALERTS = (
    Alert(
        id="alert-legacy-token",
        kind="token_theft",
        principal_id="p-legacy",
        confirmed=True,
        summary="Confirmed token theft for Legacy Sync.",
    ),
)


def read_estate() -> MappedEstate:
    """Read the directory, then apply attestation and sensitivity."""

    if _graph_configured():
        graph = _read_graph()
        source = "microsoft-graph"
        alerts: tuple[Alert, ...] = ()
    else:
        graph = contoso()
        source = "contoso-fixture"
        alerts = FIXTURE_ALERTS
    add_agent_identities(graph)
    attested = apply_attestation(graph, FIXTURE_ATTESTATION if source == "contoso-fixture" else {})
    labels = apply_labels(graph, FIXTURE_LABELS if source == "contoso-fixture" else {})
    problems = charter_violations(graph)
    if problems:
        raise ConnectorError("; ".join(problems))
    return MappedEstate(graph, source, alerts, attested, labels)


def apply_attestation(graph: TrustGraph, records: dict[str, bool]) -> int:
    changed = 0
    for principal_id, attested in records.items():
        principal = graph.principals.get(principal_id)
        if principal is None or principal.attested == attested:
            continue
        graph.principals[principal_id] = replace(principal, attested=attested)
        changed += 1
    return changed


def apply_labels(graph: TrustGraph, labels: dict[str, Sensitivity]) -> int:
    changed = 0
    for resource_id, sensitivity in labels.items():
        resource = graph.resources.get(resource_id)
        if resource is None or resource.sensitivity == sensitivity:
            continue
        graph.resources[resource_id] = replace(resource, sensitivity=sensitivity)
        changed += 1
    return changed


def _graph_configured() -> bool:
    return all(os.environ.get(name) for name in ("ZT_GRAPH_TENANT", "ZT_GRAPH_CLIENT_ID", "ZT_GRAPH_CLIENT_SECRET"))


def _read_graph() -> TrustGraph:
    token = _graph_token()
    graph = TrustGraph("Microsoft Graph tenant")
    for user in _graph_list(token, "/users?$select=id,displayName,userType"):
        kind = PrincipalKind.GUEST if str(user.get("userType", "")).lower() == "guest" else PrincipalKind.HUMAN
        graph.add_principal(
            Principal(
                id=str(user["id"]),
                name=str(user.get("displayName") or user["id"]),
                kind=kind,
                created_days_ago=0,
            )
        )
    for item in _graph_list(token, "/servicePrincipals?$select=id,displayName,servicePrincipalType"):
        kind = (
            PrincipalKind.WORKLOAD
            if str(item.get("servicePrincipalType", "")) == "ManagedIdentity"
            else PrincipalKind.SERVICE_PRINCIPAL
        )
        principal_id = str(item["id"])
        graph.add_principal(
            Principal(
                id=principal_id,
                name=str(item.get("displayName") or principal_id),
                kind=kind,
            )
        )
        for owner in _graph_list(token, f"/servicePrincipals/{principal_id}/owners?$select=id"):
            owner_id = str(owner.get("id", ""))
            if owner_id in graph.principals:
                current = graph.principals[principal_id]
                graph.principals[principal_id] = replace(current, owner_id=owner_id)
                break
    _read_app_roles(graph, token)
    return graph


def _read_app_roles(graph: TrustGraph, token: str) -> None:
    for principal in list(graph.principals.values()):
        if principal.kind not in {PrincipalKind.SERVICE_PRINCIPAL, PrincipalKind.WORKLOAD}:
            continue
        for assignment in _graph_list(token, f"/servicePrincipals/{principal.id}/appRoleAssignments"):
            resource_id = str(assignment.get("resourceId", ""))
            if resource_id not in graph.resources:
                graph.add_resource(
                    Resource(
                        resource_id,
                        str(assignment.get("resourceDisplayName") or resource_id),
                        ResourceKind.APP,
                        Sensitivity.MODERATE,
                    )
                )
            grant_id = str(assignment.get("id", ""))
            if not grant_id or grant_id in graph.grants:
                continue
            graph.add_grant(
                Grant(
                    grant_id,
                    principal.id,
                    resource_id,
                    str(assignment.get("appRoleId") or "AppRole"),
                    Mechanism.OAUTH_CONSENT,
                    standing=True,
                )
            )


def _graph_token() -> str:
    tenant = os.environ["ZT_GRAPH_TENANT"]
    body = urllib.parse.urlencode(
        {
            "client_id": os.environ["ZT_GRAPH_CLIENT_ID"],
            "client_secret": os.environ["ZT_GRAPH_CLIENT_SECRET"],
            "grant_type": "client_credentials",
            "scope": "https://graph.microsoft.com/.default",
        }
    ).encode()
    request = urllib.request.Request(
        f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data=body,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = json.load(response)
    except urllib.error.URLError as exc:
        raise ConnectorError(f"Graph token request failed: {exc}") from exc
    token = payload.get("access_token")
    if not token:
        raise ConnectorError("Graph token response had no access token")
    return str(token)


def _graph_list(token: str, path: str) -> list[dict]:
    url = "https://graph.microsoft.com/v1.0" + path
    found: list[dict] = []
    while url:
        request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                payload = json.load(response)
        except urllib.error.URLError as exc:
            raise ConnectorError(f"Graph read failed for {path}: {exc}") from exc
        found.extend(item for item in payload.get("value", []) if isinstance(item, dict))
        url = str(payload.get("@odata.nextLink") or "")
    return found
