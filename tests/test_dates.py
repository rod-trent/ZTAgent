"""Ages the map reads, and what it says when it did not read an age or a last use."""

from __future__ import annotations

import json
import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from test_groups import ranked

from ztagent import connectors, entra
from ztagent.azure import assignment_grant
from ztagent.connectors import ConnectorError, days_since
from ztagent.estate import graph_from_dict, graph_to_dict
from ztagent.models import Grant, Mechanism, Principal, PrincipalKind, Resource, ResourceKind, Sensitivity, TrustGraph
from ztagent.rules import map_read_gaps
from ztagent.writeback import _graph_write

MICROSOFT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
CREDENTIALS = {"ZT_GRAPH_TENANT": "t", "ZT_GRAPH_CLIENT_ID": "c", "ZT_GRAPH_CLIENT_SECRET": "s"}
OWNER = "unowned_principal:p-app"
DIRECTORY = entra.entra_role_resource("ga", "/")
ROLE = "standing_privileged_role:g-role"


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days, hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ada_role(**fields):
    graph = TrustGraph("tenant")
    graph.add_principal(Principal(id="u-ada", name="Ada", kind=PrincipalKind.HUMAN))
    graph.add_resource(Resource(DIRECTORY, "Directory", ResourceKind.DIRECTORY_ROLE, Sensitivity.CRITICAL))
    graph.add_grant(Grant("g-role", "u-ada", DIRECTORY, "Global Administrator", Mechanism.DIRECTORY_ROLE, True, **fields))
    return graph


def app(owns=False, **fields):
    graph = TrustGraph("tenant")
    graph.add_principal(Principal(id="u-ada", name="Ada", kind=PrincipalKind.HUMAN))
    graph.add_principal(Principal(id="p-app", name="Payroll", kind=PrincipalKind.SERVICE_PRINCIPAL, **fields))
    if owns:
        graph.add_principal(Principal(id="p-two", name="Two", kind=PrincipalKind.SERVICE_PRINCIPAL, owner_id="u-ada"))
    graph.add_resource(Resource("mail", "Mail", ResourceKind.DATA, Sensitivity.CRITICAL))
    graph.add_grant(Grant("g-mail", "p-app", "mail", "Mail.Read", Mechanism.OAUTH_CONSENT, True, fields.get("created_days_ago")))
    return graph


class UnknownUseTests(unittest.TestCase):
    def test_a_role_is_unused_only_when_the_last_use_was_read(self) -> None:
        for age, used, expected in (
            (89, None, "approve"),
            (90, None, "approve"),
            (4000, None, "approve"),
            (90, 1, "approve"),
            (None, 200, "approve"),
            (90, 90, "auto"),
        ):
            packet = ranked(ada_role(created_days_ago=age, last_used_days=used))[0][ROLE]
            self.assertEqual(packet.disposition.value, expected, (age, used))
        packet = ranked(ada_role(created_days_ago=90))[0][ROLE]
        self.assertIn("the map has no record of its last use", packet.summary)
        self.assertNotIn("unused", packet.action)

    def test_an_unread_age_is_not_this_week(self) -> None:
        def drift(age):
            factors = ranked(app(created_days_ago=age))[0]["broad_data_consent:g-mail"].factors
            return [name for name, _ in factors if "drift" in name or "week" in name or "opened" in name]

        self.assertTrue(drift(0))
        self.assertFalse(drift(None))

    def test_an_old_secret_does_not_claim_use_it_did_not_read(self) -> None:
        packet = ranked(app(created_days_ago=400, secret_age_days=200))[0]["stale_secret:p-app"]
        self.assertEqual(packet.disposition.value, "approve")
        self.assertIn("did not read when it was last used", packet.action)
        self.assertNotIn("still in use", packet.action)


class OwnerTests(unittest.TestCase):
    def test_the_fourteen_days_end_and_an_unread_age_does_not_get_them(self) -> None:
        for age, expected in ((0, "watch"), (13, "watch"), (14, "approve"), (None, "approve")):
            self.assertEqual(ranked(app(created_days_ago=age))[0][OWNER].disposition.value, expected, age)
        self.assertIn("The map did not read how old it is", ranked(app())[0][OWNER].action)
        self.assertIn("The creation dates of Payroll were not read.", map_read_gaps(app()))

    def test_microsoft_needs_no_owner_for_its_own_application(self) -> None:
        packet = ranked(app(microsoft=True))[0]["broad_data_consent:g-mail"]
        self.assertFalse([name for name, _ in packet.factors if "owned" in name])
        self.assertNotIn(OWNER, ranked(app(microsoft=True))[0])

    def test_an_owner_is_proposed_only_when_the_estate_relies_on_them(self) -> None:
        named = ranked(app(owns=True, created_days_ago=30))[0][OWNER]
        self.assertEqual(named.evidence["proposed_person_id"], "u-ada")
        packet = ranked(app(created_days_ago=30))[0][OWNER]
        self.assertNotIn("proposed_person_id", packet.evidence)
        self.assertIn("an accountable person", packet.action)
        self.assertIn("does not assign anyone", packet.side_effects.summary)
        with (
            mock.patch.dict(os.environ, CREDENTIALS),
            mock.patch("ztagent.writeback._graph_write_request") as request,
        ):
            detail = _graph_write("unowned_principal", {"evidence": packet.evidence}, "p-app")
        request.assert_not_called()
        self.assertIn("no owner was assigned", detail)

    def test_a_task_to_narrow_a_permission_does_not_delete_it(self) -> None:
        with (
            mock.patch.dict(os.environ, CREDENTIALS),
            mock.patch("ztagent.writeback._graph_write_request") as request,
        ):
            detail = _graph_write("broad_data_consent", {"grant_id": "g", "recommendation": "approve"}, "p-app")
            request.assert_not_called()
            self.assertIn("was not changed", detail)
            _graph_write("broad_data_consent", {"grant_id": "g", "recommendation": "auto"}, "p-app")
            request.assert_called_once()


class ReadTests(unittest.TestCase):
    def read(self, dates=None):
        sps = [
            {"id": "sp-graph", "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph", "appOwnerOrganizationId": MICROSOFT.upper()},
            {"id": "sp-1", "appId": "a-1", "displayName": "Payroll", "appOwnerOrganizationId": "ours"},
        ]
        if dates is None:
            dates = [{"id": "sp-graph", "createdDateTime": ago(900)}, {"id": "sp-1", "createdDateTime": ago(20)}]
        secrets = [
            {"startDateTime": ago(700), "endDateTime": ago(5)},
            {"startDateTime": ago(120), "endDateTime": ago(-60)},
            {"startDateTime": ago(10), "endDateTime": ago(-300)},
        ]
        rows = {
            "/servicePrincipals?$select=id,createdDateTime": dates,
            "/servicePrincipals?": sps,
            "/users?": [{"id": "u-ada", "displayName": "Ada"}],
            "/applications?": [{"id": "r-1", "appId": "a-1", "createdDateTime": ago(40), "passwordCredentials": secrets}],
        }

        def listed(_token, path, version="v1.0"):
            value = next((value for key, value in rows.items() if path.startswith(key)), [])
            if isinstance(value, Exception):
                raise value
            return value

        with (
            mock.patch.object(connectors, "_graph_token", return_value="t"),
            mock.patch.object(connectors, "_graph_list", side_effect=listed),
        ):
            return connectors._read_graph()

    def test_applications_and_secrets_get_their_dates(self) -> None:
        graph = self.read()
        payroll, microsoft = graph.principals["sp-1"], graph.principals["sp-graph"]
        self.assertEqual((payroll.created_days_ago, payroll.secret_age_days, payroll.microsoft), (20, 120, False))
        self.assertEqual((microsoft.created_days_ago, microsoft.microsoft), (900, True))
        self.assertNotIn("unowned_principal:sp-graph", ranked(graph)[0])
        self.assertIn("unowned_principal:sp-1", ranked(graph)[0])
        self.assertEqual(graph_from_dict(json.loads(json.dumps(graph_to_dict(graph)))), graph)

    def test_the_registration_date_stands_in(self) -> None:
        for dates in (ConnectorError("400"), [], [{"id": "sp-1"}]):
            graph = self.read(dates)
            self.assertEqual(graph.principals["sp-1"].created_days_ago, 40)
            self.assertIsNone(graph.principals["sp-graph"].created_days_ago)

    def test_an_entra_role_gets_its_date_from_pim(self) -> None:
        graph = ada_role()
        role = {"principalId": "u-ada", "roleDefinitionId": "ga", "directoryScopeId": "/", "assignmentType": "Assigned"}
        for start, expected in ((None, None), (ago(90), 90)):
            entra.mark_role_activations(graph, [{**role, "startDateTime": start}])
            self.assertEqual(graph.grants["g-role"].created_days_ago, expected)
        self.assertEqual(ranked(graph)[0][ROLE].disposition.value, "approve")

    def test_an_azure_assignment_and_odd_dates(self) -> None:
        raw = {"id": "/a", "properties": {"principalId": "p", "scope": "/subscriptions/s", "createdOn": ago(33)}}
        self.assertEqual(assignment_grant(raw, "Reader").created_days_ago, 33)
        self.assertEqual(days_since(ago(3).replace("Z", ".1234567Z")), 3)
        self.assertEqual(days_since(ago(-3)), 0)
        for value in (None, "", "soon", "0001-01-01T00:00:00Z"):
            self.assertIsNone(days_since(value))


if __name__ == "__main__":
    unittest.main()
