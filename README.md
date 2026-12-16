# ZTAgent

ZTAgent ranks the access paths an automated attacker or a compromised agent would use first, and it writes a decision packet for each one. The packet says whether the charter would auto-close the gap, ask a person, or watch it, and it includes the rollback.

This repository is the read-only assessor. It runs on a fictional Contoso estate so the ranking can be judged before a directory is connected. Nothing in the tenant is changed, because there is no tenant connector yet.

The design of the control loop is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Thresholds live in `ztagent/policy.py`. The code is the authority when this page and the code disagree.

## Run

From the repository root, with Python 3.11 or newer:

```powershell
python -m unittest discover -s tests -v
python -m ztagent assess
python -m ztagent assess --json
python -m ztagent graph
```

A finding is a successful assessment. The process exits 0 when it can rank the estate.

## What the demo ranks first

1. **Contoso Research Copilot** writing the finance workbook and reading the executive mailbox as Ada Lopez. The packet says to give the agent its own workload identity and a scoped tool grant.
2. **Fabric MCP Gateway**, which has its own identity and received write access to every SharePoint site yesterday.
3. **Legacy Sync**, an ownerless app that was used yesterday, with directory write and a 400-day secret. The secret is rotated, not disabled, because the path is live.

Lower in the list, the charter marks colder work as auto: an unused standing Global Administrator, a cold mailbox consent, a cold credential, and a vendor exception that already ended. Ada Lopez holds the same Global Administrator role just-in-time, and that path stays clear. So does Nightly ETL, an attested managed identity with a selected file scope.

## Charter

| Packet | When it is used |
| --- | --- |
| Auto | An exception is already expired, or a path is at least 90 days old and unused for 90 days. That covers a standing privileged role, a broad consent on sensitive data, and a secret older than 90 days. |
| Approve | The live version of those gaps. Also an agent using a person's grants, a broad agent tool opened within 7 days, sensitive access without attestation, and an ownerless non-human that can reach sensitive data and is past 14 days. |
| Watch | An ownerless non-human still inside 14 days, or an older one that cannot reach sensitive data. |

Auto in this slice is a label. The report lists those packets under "Auto recommendations (not applied)." Write-back is a later slice, and it stays inside this charter.

## Layout

| Path | Role |
| --- | --- |
| `ztagent/models.py` | Principals, resources, grants, packets |
| `ztagent/policy.py` | Charter thresholds and what "broad" means |
| `ztagent/rules.py` | Gap rules |
| `ztagent/score.py` | Ordinal blast-radius score |
| `ztagent/engine.py` | Rank, mark AI-reachable paths, list clear grants |
| `ztagent/demo.py` | Contoso estate |
| `docs/ARCHITECTURE.md` | Why the loop is shaped this way |
