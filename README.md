# ZTAgent

ZTAgent is five agents that share one trust graph and one audit log. Each agent has one job. It suggests a task only when the log gives it a source, and it waits until a person authorizes that task.

A person authorizes one request at a time. Authorizing an agent's whole task is an option (`--full`), and it covers that agent only. A full grant applies a fix that opens no new finding. A fix that still opens a finding waits until the other fixes are done, and asks a person if that opening remains. The audit log is the narrative a person reads and the source the agents read when they suggest the next task or cite an earlier decision.

The hosted simulation is at [ztagent.vercel.app](https://ztagent.vercel.app/). The design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Thresholds live in `ztagent/policy.py`.

## Run

From the repository root, with Python 3.11 or newer:

```powershell
python -m ztagent demo
```

That opens a local page for the Contoso simulation. The cartographer asks first. After a person allows the map, the assessor asks to rank. Each gap then belongs to the registrar or the enforcer. Authorize one task, or authorize that agent's full task. The audit log on the page is the same source the agents read. The browser keeps that log for the page.

## Host on Vercel

The live demo is [https://ztagent.vercel.app/](https://ztagent.vercel.app/).

`public/` is the page and `api/demo.py` is the function. Each request carries the audit log, and the function returns the updated log. A Vercel function does not keep a file between calls, so two visitors never share one simulation.

In the Vercel project, set the framework preset to Other and leave the build command empty. A push to the branch that project tracks redeploys this page.

The command-line queue is the same simulation:

```powershell
python -m unittest discover -s tests -v
python -m ztagent requests
python -m ztagent authorize cartographer:map --by "Ada Lopez"
python -m ztagent authorize assessor:rank --by "Ada Lopez"
python -m ztagent authorize registrar:agent_as_human:g-copilot-finance --by "Ada Lopez"
python -m ztagent authorize enforcer --full --by "Ada Lopez" --reason "Cover the access changes in this review."
python -m ztagent audit
python -m ztagent audit --json --agent evidence --after evt-0004
python -m ztagent assess
```

The audit log is `.ztagent/audit.jsonl`. Pass `--ledger` to write it somewhere else. The cartographer reads the directory only after the map is authorized. Authorizing a gap applies that change to the mapped estate. Set `ZT_GRAPH_TENANT`, `ZT_GRAPH_CLIENT_ID`, and `ZT_GRAPH_CLIENT_SECRET` to read a Microsoft Graph tenant. That read includes Entra roles, PIM, PIM for Groups, and Conditional Access, and uses the application permissions `Directory.Read.All`, `RoleManagement.Read.Directory`, `Policy.Read.All`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`, and `RoleManagementPolicy.Read.AzureADGroup`. If an application can manage access packages, reading the catalogs also needs `EntitlementManagement.Read.All`. Finding who assigned a role, and when one was assigned outside PIM, reads the audit log, which needs `AuditLog.Read.All`. Every Graph permission listed here is read-only. If one of those reads is refused, the map says what was not read. The map reads how old applications, permissions, roles, and client secrets are. It does not read when they were last used, so on a tenant it never recommends removing one as unused. Set `ZT_AZURE_CLIENT_ID` and `ZT_AZURE_CLIENT_SECRET` to also read Azure hosts and RBAC, including Contributor inherited from a management group, subscription, or resource group. `ZT_AZURE_TENANT` defaults to the Graph tenant. `ZT_AZURE_SUBSCRIPTION_ID` limits the read to one subscription. Without Graph credentials, the map is the Contoso fixture. After the ranking, the cartographer asks to read the directory again. A path that comes back is a new decision. `ztagent assess --json` includes `ended_paths`, with the date a decided path left the estate.

## Agents

| Agent | Task |
| --- | --- |
| Cartographer | Map principals, resources, and grants |
| Assessor | Rank every path and hand each gap to the agent that owns it |
| Registrar | AI agents: own identity, scoped tools, and a sponsor |
| Enforcer | Consents, standing privilege, credentials, exceptions, attestation |
| Evidence | Record each human decision for the other agents to read |

The registrar owns gaps about AI principals. The enforcer owns access changes. Neither one appears in the queue until the assessor's ranking is in the log.

## What the demo ranks first

After the map and the ranking are authorized:

1. **Contoso Research Copilot** writing the finance workbook as Ada Lopez. The registrar asks for a workload identity. Authorizing that request does not authorize the same copilot's mailbox task.
2. **Fabric MCP Gateway**, which received write access to every SharePoint site yesterday.
3. **Legacy Sync**, an ownerless app with directory write and a 400-day secret. The enforcer recommends rotation because the path is still live. The packet also shows the other side of the fix: making Ada the owner closes the missing-owner finding, lowers the consent and secret scores by the unowned points, and opens a path where she can add a credential and sign in as the app. A confirmed token theft can be contained first. The original ranking stays in the log. The owner task then shows the current estate: watch, and no new credential path. The request to narrow the removed grant is retired. After that owner task is approved, the queue keeps the watch at 44 that the approver saw.

Ada sponsors the research copilot and the MCP gateway. A sponsor answers for the agent and cannot add its credentials. She owns the vendor connector, and that ownership edge is ranked as a standing path that does not require her Global Administrator role to be active. A second owner of the same app is ranked too. Nightly ETL is a managed identity. An owner cannot add a secret to it. The ranked path is Ada's standing Contributor assignment on the Azure resource that runs the identity, including Contributor inherited from the subscription or resource group. Reader on that resource does not produce the finding, and a read action does not either. If the map has not read the Azure resource, or has not read who can write it, the ranking says so, and a standing Contributor grant stays off the clear list. A user-assigned identity is ranked for who can attach it to another resource where they can run code, once Azure has been read. If Contributor is assigned to a group whose members could not be read, the ranking says the assignment exists and membership was not checked. Contributor on a management group above the subscription reaches the resource too. On a tenant, the ranking uses what each role definition allows, not its name. Key Vault Contributor on the resource group does not reach a virtual machine. A custom role with `runCommand`, a virtual machine login role, and a role that can write role assignments do. A deny assignment that blocks those actions closes the path. Group members are read, including nested groups, and each person is ranked. So is a person who can get into the group: an owner, someone PIM makes eligible to join or own it, and each member of a group that is eligible to join it. An application that is a member or an owner is ranked too, and so is a person who owns that application or can run code as that managed identity. An application cannot activate a role in PIM, so its fix is to leave the group, not just-in-time access. An application with a Graph permission such as `GroupMember.ReadWrite.All` does not need to own a group to change who is in it, so it is ranked for what those groups hold. The map reads which groups that permission cannot change: one that can hold an Entra role, one synced from on-premises, and one in a restricted management unit. A person or an application with a role such as Groups Administrator or User Administrator is ranked the same way, and approval or MFA on that role keeps it clear. An application with `RoleManagement.ReadWrite.Directory`, or another permission that hands out roles, is ranked as if it held Global Administrator. An application with `Application.ReadWrite.All` or `Directory.ReadWrite.All` can add a secret to another application and sign in as it, so it is ranked for the strongest access those applications hold. In the demo, Legacy Sync reaches the vendor connector's payroll access that way. `Application.ReadWrite.All` can also give itself an application permission on an API other than Microsoft Graph, such as Exchange Online. A person or an application that can reset passwords, add sign-in methods, or change domain federation is ranked for the people it can sign in as, following Microsoft's table of who can reset whom. One that can change PIM settings or Conditional Access is ranked for the roles those settings guard, and those roles leave the clear list. That includes a person who can change the check on their own activation, by editing the policy or by joining a group it excludes. An owner of an app registration is ranked like an owner of its service principal. An app instance lock stops only the owner of the service principal. `EntitlementManagement.ReadWrite.All` is ranked for what the access package catalogs hold. The whole way is judged for each person, so approval, MFA, or an enforced context on the group step or on the role keeps it clear. If the eligible members, the owners, or the applications were not read, the group's access stays off the clear list and the ranking says so. A PIM-eligible or activated Azure role stays clear when its PIM settings were read and activation requires approval or MFA. An authentication context such as `c1` is only a label, so the map reads the Conditional Access policies that target it and checks each person. An enabled policy that applies to them and asks for MFA, a strong authentication strength, or a managed device keeps the role clear. So does a context no policy targets, because PIM then falls back to MFA. If the only policies are off, in report-only mode, or leave the person out, the role is ranked. It is also ranked when the policies were not read or depend on a condition the map does not evaluate. If a read on the resource that runs an identity fails, that identity's own access stays off the clear list. If an assignment sits above the resource, the preview names that scope and the other subscriptions under it. A full-task grant leaves that removal for a person. A finding that goes away and comes back after its task was accepted or denied is a new request. The earlier decision stays in the log.

Cold and expired paths are recommended as safe to authorize. That recommendation still waits for a person, unless the person used `--full` for the enforcer. Ada Lopez's just-in-time Global Administrator stays clear because activation requires approval and MFA. A PIM role whose activation needs neither, or whose PIM settings were not read, is ranked. On a tenant, Entra roles are read the same way: standing, eligible, and activated. A group with a standing privileged role and no active members is judged by how people get into it.

## Charter

The recommendation is advice. The authorization is the decision.

| Recommendation | When the agent uses it |
| --- | --- |
| Auto | An exception is already expired, or a path is at least 90 days old and unused for 90 days. |
| Approve | The live version of those gaps, an agent using a person's grants, a new broad agent tool, unattested sensitive access, or an ownerless non-human past 14 days, or of unknown age, that can reach sensitive data. Microsoft's own applications need no owner. |
| Watch | An ownerless non-human still inside 14 days, or an older one that cannot reach sensitive data. |

## Layout

| Path | Role |
| --- | --- |
| `ztagent/agents.py` | The five agents, their suggestions, and authorization |
| `ztagent/auditlog.py` | Append-only decision source |
| `ztagent/models.py` | Principals, resources, grants, packets |
| `ztagent/policy.py` | Charter thresholds and what "broad" means |
| `ztagent/rules.py` | Gap rules |
| `ztagent/score.py` | Ordinal blast-radius score |
| `ztagent/engine.py` | Rank paths once the assessor is authorized |
| `ztagent/demo.py` | Contoso estate |
| `ztagent/webapp.py` | Page payload and the stateless demo step |
| `public/` | Demo page |
| `api/demo.py` | Vercel function for that page |
| `docs/ARCHITECTURE.md` | Why the agents share one log |
