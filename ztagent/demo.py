"""Fictional Contoso estate used to exercise the charter before a tenant is connected.

The story the ranking should tell:

- Contoso Research Copilot acts as Ada Lopez and can write the finance workbook
  and read the executive mailbox.
- Fabric MCP Gateway has its own identity and, as of yesterday, write on every
  SharePoint site.
- Legacy Sync is ownerless, still used, and holds directory write with a 400-day secret.
  Assigning Ada as its owner closes that finding and opens a credential path.
- Contoso Research Copilot and Fabric MCP Gateway have Ada as sponsor. A sponsor
  answers for the agent and cannot add its credentials.
- Ada owns Vendor Payroll Connector, so she can add a credential and sign in as
  that app without activating Global Administrator.
- Nightly ETL is a managed identity. Ada cannot add a secret to it. She has
  standing write on the Azure resource that runs it, and that is the path.
- Abandoned Webhook has the same shape and has gone cold, so the charter marks
  the consent and the credential auto.
- Chris Berg holds standing Global Administrator and has not used it in 140 days.
- Ada Lopez holds the same role just-in-time. That path stays clear.
- A guest auditor reaches Payroll from an unattested device.
- Vendor Payroll Connector is still inside an exception that ended in November.
- Pilot Notes Agent is two days old, ownerless, and cannot reach sensitive data yet.
- Nightly ETL is an attested managed identity with a selected file scope.
"""

from __future__ import annotations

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


def contoso() -> TrustGraph:
    graph = TrustGraph("Contoso demo")

    graph.add_principal(
        Principal(
            id="p-ada",
            name="Ada Lopez",
            kind=PrincipalKind.HUMAN,
            strong_auth=True,
            attested=True,
            created_days_ago=2000,
            last_used_days=0,
        )
    )
    graph.add_principal(
        Principal(
            id="p-chris",
            name="Chris Berg",
            kind=PrincipalKind.HUMAN,
            strong_auth=True,
            attested=True,
            created_days_ago=900,
            last_used_days=140,
        )
    )
    graph.add_principal(
        Principal(
            id="p-guest",
            name="Northwind Auditor",
            kind=PrincipalKind.GUEST,
            strong_auth=False,
            attested=False,
            created_days_ago=40,
            last_used_days=1,
        )
    )
    graph.add_principal(
        Principal(
            id="p-copilot",
            name="Contoso Research Copilot",
            kind=PrincipalKind.AI_AGENT,
            sponsor_id="p-ada",
            uses_human_delegation=True,
            created_days_ago=3,
            last_used_days=0,
        )
    )
    graph.add_principal(
        Principal(
            id="p-mcp",
            name="Fabric MCP Gateway",
            kind=PrincipalKind.AI_AGENT,
            sponsor_id="p-ada",
            strong_auth=True,
            attested=True,
            created_days_ago=1,
            last_used_days=0,
        )
    )
    graph.add_principal(
        Principal(
            id="p-legacy",
            name="Legacy Sync",
            kind=PrincipalKind.SERVICE_PRINCIPAL,
            secret_age_days=400,
            created_days_ago=400,
            last_used_days=1,
        )
    )
    graph.add_principal(
        Principal(
            id="p-webhook",
            name="Abandoned Webhook",
            kind=PrincipalKind.SERVICE_PRINCIPAL,
            secret_age_days=220,
            created_days_ago=220,
            last_used_days=200,
        )
    )
    graph.add_principal(
        Principal(
            id="p-vendor",
            name="Vendor Payroll Connector",
            kind=PrincipalKind.SERVICE_PRINCIPAL,
            owner_id="p-ada",
            secret_age_days=30,
            created_days_ago=200,
            last_used_days=4,
        )
    )
    graph.add_principal(
        Principal(
            id="p-etl",
            name="Nightly ETL",
            kind=PrincipalKind.WORKLOAD,
            owner_id="p-ada",
            strong_auth=True,
            attested=True,
            created_days_ago=100,
            last_used_days=1,
            host_resource_id="r-etl-host",
            identity_scope="system",
            rbac_read=True,
        )
    )
    graph.add_principal(
        Principal(
            id="p-pilot",
            name="Pilot Notes Agent",
            kind=PrincipalKind.AI_AGENT,
            created_days_ago=2,
            last_used_days=0,
        )
    )

    graph.add_resource(
        Resource(
            "r-finance",
            "Finance close workbook",
            ResourceKind.DATA,
            Sensitivity.CRITICAL,
            "p-ada",
        )
    )
    graph.add_resource(
        Resource(
            "r-mailbox",
            "Executive mailbox",
            ResourceKind.DATA,
            Sensitivity.HIGH,
            "p-ada",
        )
    )
    graph.add_resource(
        Resource(
            "r-sites",
            "SharePoint all sites",
            ResourceKind.DATA,
            Sensitivity.HIGH,
            "p-ada",
        )
    )
    graph.add_resource(
        Resource(
            "r-directory",
            "Entra directory",
            ResourceKind.DATA,
            Sensitivity.HIGH,
            "p-ada",
        )
    )
    graph.add_resource(
        Resource(
            "r-ga",
            "Global Administrator",
            ResourceKind.DIRECTORY_ROLE,
            Sensitivity.CRITICAL,
            "p-ada",
        )
    )
    graph.add_resource(
        Resource("r-payroll", "Payroll", ResourceKind.APP, Sensitivity.HIGH, "p-ada")
    )
    graph.add_resource(
        Resource(
            "r-wiki",
            "Engineering wiki",
            ResourceKind.DATA,
            Sensitivity.LOW,
            "p-ada",
        )
    )
    graph.add_resource(
        Resource(
            "r-ledger",
            "General ledger extract",
            ResourceKind.DATA,
            Sensitivity.MODERATE,
            "p-ada",
        )
    )
    graph.add_resource(
        Resource("r-notes", "Team notes", ResourceKind.DATA, Sensitivity.MODERATE, "p-ada")
    )
    graph.add_resource(
        Resource(
            "r-etl-host",
            "Nightly ETL Azure resource",
            ResourceKind.APP,
            Sensitivity.MODERATE,
            "p-ada",
        )
    )

    graph.add_grant(
        Grant(
            "g-copilot-finance",
            "p-copilot",
            "r-finance",
            "Files.ReadWrite.All",
            Mechanism.DELEGATED_USER,
            standing=True,
            created_days_ago=3,
            last_used_days=0,
        )
    )
    graph.add_grant(
        Grant(
            "g-copilot-mail",
            "p-copilot",
            "r-mailbox",
            "Mail.Read",
            Mechanism.DELEGATED_USER,
            standing=True,
            created_days_ago=3,
            last_used_days=0,
        )
    )
    graph.add_grant(
        Grant(
            "g-mcp-sites",
            "p-mcp",
            "r-sites",
            "Sites.ReadWrite.All",
            Mechanism.AGENT_TOOL,
            standing=True,
            created_days_ago=1,
            last_used_days=0,
        )
    )
    graph.add_grant(
        Grant(
            "g-legacy-dir",
            "p-legacy",
            "r-directory",
            "Directory.ReadWrite.All",
            Mechanism.OAUTH_CONSENT,
            standing=True,
            created_days_ago=400,
            last_used_days=1,
        )
    )
    graph.add_grant(
        Grant(
            "g-webhook-mail",
            "p-webhook",
            "r-mailbox",
            "Mail.Read",
            Mechanism.OAUTH_CONSENT,
            standing=True,
            created_days_ago=220,
            last_used_days=200,
        )
    )
    graph.add_grant(
        Grant(
            "g-chris-ga",
            "p-chris",
            "r-ga",
            "Global Administrator",
            Mechanism.DIRECTORY_ROLE,
            standing=True,
            created_days_ago=800,
            last_used_days=140,
        )
    )
    graph.add_grant(
        Grant(
            "g-ada-ga",
            "p-ada",
            "r-ga",
            "Global Administrator",
            Mechanism.DIRECTORY_ROLE,
            standing=False,
            created_days_ago=100,
            last_used_days=2,
            pim="eligible",
            activation_controls=("approval", "mfa", "justification"),
            activation_read=True,
            activation_max="8 hours",
        )
    )
    graph.add_grant(
        Grant(
            "g-guest-payroll",
            "p-guest",
            "r-payroll",
            "User.Read",
            Mechanism.GROUP,
            standing=True,
            created_days_ago=40,
            last_used_days=1,
        )
    )
    graph.add_grant(
        Grant(
            "g-vendor-payroll",
            "p-vendor",
            "r-payroll",
            "Payroll.ReadWrite",
            Mechanism.OAUTH_CONSENT,
            standing=True,
            created_days_ago=200,
            last_used_days=4,
            exception=AccessException(
                reason="Temporary vendor close support",
                owner_id="p-ada",
                expires_on="2026-11-01",
                expired=True,
            ),
        )
    )
    graph.add_grant(
        Grant(
            "g-ada-wiki",
            "p-ada",
            "r-wiki",
            "Sites.Read.Selected",
            Mechanism.GROUP,
            standing=False,
            created_days_ago=100,
            last_used_days=1,
        )
    )
    graph.add_grant(
        Grant(
            "g-ada-etl-host",
            "p-ada",
            "r-etl-host",
            "Contributor",
            Mechanism.GROUP,
            standing=True,
            created_days_ago=100,
            last_used_days=1,
        )
    )
    graph.add_grant(
        Grant(
            "g-etl-ledger",
            "p-etl",
            "r-ledger",
            "Files.Read.Selected",
            Mechanism.OAUTH_CONSENT,
            standing=False,
            created_days_ago=20,
            last_used_days=1,
        )
    )
    graph.add_grant(
        Grant(
            "g-pilot-notes",
            "p-pilot",
            "r-notes",
            "Files.Read.Selected",
            Mechanism.AGENT_TOOL,
            standing=True,
            created_days_ago=2,
            last_used_days=0,
        )
    )
    return graph
