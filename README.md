# Microsoft Perception Operation Console

Collects the audit and logging evidence for Microsoft Perception agents and sessions into one evidence pack: who started each session, what the agents did, which tools and MCP servers they called, what they read through Microsoft Graph, which policies they changed, how they signed in, what was set up, and the work behind Perception consumption.

The tool is read-only by default: it changes nothing in the tenant. The one exception is the console's opt-in [Run mode](#run-mode), which can start Perception sessions from playbooks, and stop them, only when you launch it with `-AllowRun`.

What changed and when: [CHANGELOG.md](CHANGELOG.md).

## Contents

- [Features](#features)
- [Console](#console)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Permissions](#permissions)
- [Run mode](#run-mode)
- [Several tenants](#several-tenants)
- [The evidence pack](#the-evidence-pack)
- [Consumption and cost](#consumption-and-cost)
- [How it works](#how-it-works)
- [Parameter reference](#parameter-reference)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)
- [Disclaimer](#disclaimer)

## Features

| Mode | What it collects |
|---|---|
| `-Collect` | For the last 1 to 30 days: the Perception agents with their identities, risk indicators, owners, and sponsors; every session with who started it, its agents, tool, MCP, skill, and model calls; each tool call with its input; Graph requests and sign-ins by the agents; Conditional Access, directory, PIM, and Intune changes made by agents; agent setup and role changes from the audit log (up to 180 days); who set up Perception billing or changed Azure budgets; Perception API and MCP clients; and consumption per day and agent |
| `-Session <id>` | One session: its record, inputs, agent runs, and output files; its timeline across observability records, tool runs, Graph requests, and sign-ins; the tools it used; the policy changes agents made while it ran; and with `-Transcript`, every agent message, tool request with its arguments, and tool output, with the session summary |
| `-SignIn` | Signs in once with every permission the tool uses, for later runs to reuse |
| `-Gui` | Opens the desktop console; `Start-Console.cmd` does this from the extracted folder |

Every source that cannot be read (a missing permission, a workspace table that is not connected, a session older than Advanced Hunting keeps) is recorded in the pack with the reason, and the other sources still run.

## Console

Double-click `Start-Console.cmd` in the extracted folder. It unblocks the downloaded files, checks for PowerShell 7, and opens the console; arguments such as `-TenantId <tenant>` or `-DeviceCode` are passed on. The console signs in asking only for `ThreatHunting.Read.All`; whatever else has been consented for the sign-in is used where a page needs it, and the Coverage page shows what is available.

| Page | What it shows | What you can do |
|---|---|---|
| Home | Sessions, how many run now and how many a person started, open incidents with no agent, model and tool calls with failures, agents with active risk indicators, MCP and API clients, playbooks, changes made by agents, and the work per agent | Select a card to open the page behind it; choose the period at the top |
| Incidents | Defender incidents created in the period, highest severity first: what Perception agents did on each, the verdict and confidence in the agent's report, and the actions it suggests (see [Incidents](#incidents)) | Check now, filter to what needs attention, search, open in Defender, open its session, export; in Run mode, Investigate... |
| Sessions | Every session in the period, and those running now (see [Running sessions](#running-sessions)): start, the playbook it ran, how it was started, its status, its inputs, minutes, who started it, agents, tool, MCP, skill and model calls, failures, output messages | Search every column, filter to what is running now or by how it was started, Load playbooks for the playbook names and inputs only the Perception MCP server has, export, open a session, or open it in Defender |
| Session window | Summary, Timeline (every observability record, tool run with its input, Graph request and sign-in), Tools, Outputs, and Transcript (every agent message, tool request with its arguments, and tool output; choose Approvals for each approval request, the decision and the user id of the person who gave it) | Open in Defender, search, export the rows shown, save the session's evidence pack (with the transcript once it has been loaded) |
| Agents | Each Perception agent from the Agent 365 registry: coverage, active risk indicators, platform, lifecycle, agent user, events and tool calls, always for the last 30 days; the panel beside the list shows the selected agent's details, and after **Check access** what the agent can reach and what it is missing (see [Agent access](#agent-access)) | Check access, search, export, open the agent's activity, risks or sessions |
| Playbooks | Every Perception playbook, whether it can be run from the console and if not why, its agents and inputs, and how many sessions in the period ran it, started by a person or automatically; read from the Perception MCP server after a browser sign-in and from the Perception API, plus the playbooks only the Defender portal offers | Load playbooks, search, its sessions, open in Defender, export; in Run mode, Run playbook... |
| Approvals | Requests from agents that wait for a person, longest wait first, with the agent, playbook, session, how long it has waited and the request in full. Read from the Perception MCP server after a browser sign-in; the console does not answer requests | Check now, search, open in Defender to answer there, details, export |
| Activity | One view at a time: tool calls per agent, failed calls and why, what each agent worked on (incidents, alerts, devices, users and more, by name), objects touched through Microsoft Graph, Defender data tool calls with their inputs (last 2 days at most), risk indicators with their evidence, sign-ins, API calls, and MCP and API clients | Choose the view and an agent, search, export; in All tool calls per agent, double-click a row for each call and its session; in MCP and API clients, for each sign-in (address, place, device, Conditional Access and risk) and the sessions its user started within an hour |
| Changes | Whether each agent only read or also changed something; actions agents submitted or decided, and who approved them; changes in Entra, Conditional Access, PIM and Intune; agent setup and role changes; and Perception billing setup and Azure budgets | Choose the view and an agent, search, export |
| Coverage | Each permission and whether it is consented, whether Agent 365 records, tool runs, Graph requests and sign-ins arrive, whether the workspace tables are connected, whether the sessions and Entra APIs answer, and what no API exposes | Refresh |

**Tenants.** The console works in one tenant at a time, named in the title bar and under **Tenant** at the top. Choose another there, or **Add tenant...** to type a tenant id or domain: the console asks to confirm, closes, and opens again for that tenant, so data of two tenants is never shown together. Run mode and `-DeviceCode` carry over; `-ClientId` does not. `tenants.json` in the data folder keeps each tenant's id, name, default domain, account and last use, and no tokens.

**Lists.** Select a column header to sort, and again to reverse the order; an export keeps the order shown. Right-click a row for the page's actions on it, and to copy a value or the row. Text cut short is shown in full when you point at it.

**Masked values.** Session inputs that hold sign-in details or request headers (the Web App Pen Test Agent's `authentication` and `customHeader`), and any input value that reads like a credential, are shown and saved as `[masked]`.

**Light and dark.** The console follows Windows; the moon or sun button at the top changes it.

**Saved results.** The last results of Home, Sessions and Agents are kept for each tenant and period, in files Windows encrypts for your account on this computer. The console shows them when it opens, with **Saved results from** and the time, and replaces them as each query returns. `-NoSavedResults` keeps nothing and deletes what was kept.

**Evidence packs.** **Save evidence pack...** at the top builds the same pack as `-Collect` for the chosen period, and the session window's button the same as `-Session`.

The data folder is `%LOCALAPPDATA%\Perception-Operation-Console`. Its `logs` folder records each action with labels, counts and errors. Times of records are UTC; the time of the last update at the top is local.

## Requirements

- PowerShell 7 (`winget install Microsoft.PowerShell`). The console needs Windows; `-Collect` and `-Session` run anywhere PowerShell 7 does.
- The `Microsoft.Graph.Authentication` module. The tool installs version 2.39.0 for the current user when it is missing.
- A user with Defender Advanced Hunting access, and for the other sources the roles under [Permissions](#permissions).
- No app registration. The tool signs in as you through Microsoft Graph Command Line Tools.

## Quick start

Download the ZIP of `main`, extract it, and in that folder:

```powershell
# Sign in once (a window, or a device code where no window can be shown)
pwsh -File .\Perception-Operation-Console.ps1 -SignIn -TenantId <tenant id or domain>

# The last 7 days, with each session's output files, as a ZIP
pwsh -File .\Perception-Operation-Console.ps1 -Collect -Days 7 -DownloadOutputs -Zip -TenantId <tenant id or domain>

# One session: the id in the portal address /perception/session/<id>
pwsh -File .\Perception-Operation-Console.ps1 -Session <session id> -TenantId <tenant id or domain>
```

Packs are written under `%LOCALAPPDATA%\Perception-Operation-Console\packs` unless `-OutDir` is given. A pack holds tenant data: keep it where your evidence handling rules allow.

### Updates

The tool asks GitHub at most every four hours whether a newer version exists. It sends nothing about the tenant. The console shows a bar under its header when there is one; the command line prints a notice.

- **See what's new** in the bar, or the **Updates** button beside **Refresh**, downloads the latest version, lists what changed, and offers **Update and restart**. The console closes, replaces its files and opens again with the same parameters and sign-in.
- **Install updates automatically when the console starts**, in the same window, is off until you choose it.
- Only a version whose checks on GitHub passed is installed, and every file must match the id its commit gives it. This shows that the download is what the repository holds; it does not replace trust in the repository.
- The files an update replaces, including any you edited, are kept in `%LOCALAPPDATA%\Perception-Operation-Console\previous-version`. Files the tool does not ship, such as your rate card, stay.
- An update waits until the other consoles opened from the same folder are closed. A git checkout is not updated: use `git pull`. Collections and scheduled runs never update.
- `PERCEPTION_AUDIT_NO_UPDATE_CHECK=1` turns off the check and automatic updates.

A copy from before 24 December 2026 cannot update itself: download the ZIP once more.

## Permissions

Delegated Microsoft Graph permissions, requested only for the sources a run needs:

| Permission | Used for |
|---|---|
| `ThreatHunting.Read.All` | Every Advanced Hunting query |
| `Perception.Read.All` | Sessions, inputs, agent runs, outputs, agent outcomes |
| `Application.Read.All`, `User.Read.All` | Agent identities, agent users, owners, sponsors |
| `AuditLog.Read.All` | Entra sign-ins and directory audits |
| `AuditLogsQuery.Read.All` | The Purview audit search |
| `RoleManagement.Read.Defender` | **Check access** on the Agents page: the Defender roles each agent holds |
| `SecurityIncident.Read.All`, `SecurityAlert.Read.All` | The Incidents page: the incident list, and the alerts that tie a session to its incident |

The session transcript comes from the Perception MCP server, which takes a token for a different resource: `Perception.Operate.All` on the Security Copilot API (`https://api.securitycopilot.microsoft.com`). The tool gets it with a second sign-in in the browser, through the same app as the first. Whether this permission needs administrator approval depends on the tenant's consent policy; where it does and none has been given, the transcript is reported as not available and everything else still runs. The tool calls only the MCP server's read tools; only [Run mode](#run-mode) also calls the one that starts a session.

This sign-in, and the Azure sign-in for Run mode, is asked for once. It is then saved in `%LOCALAPPDATA%\Perception-Operation-Console\signin`, in a file Windows encrypts so that only your Windows account on this computer can read it, and later loads, transcripts and console restarts refresh it without a browser page until the tenant's sign-in policy ends it. `-SignIn` clears it, and so does deleting the folder.

Each Graph permission needs administrator consent once for Microsoft Graph Command Line Tools (or for your own app registration with `-ClientId`). When sign-in is refused because `Perception.Read.All`, `AuditLogsQuery.Read.All`, `RoleManagement.Read.Defender`, `SecurityIncident.Read.All` or `SecurityAlert.Read.All` is not consented, the tool signs in again without it and records the sources that need it as skipped. `-Skip Sessions` and `-Skip Audit` leave them out from the start.

The signed-in user also needs: Defender hunting access; Perception access to the agents (Security Reader); an audit role such as Audit Reader for the audit search; and Reports Reader or Security Reader for Entra logs. Queries marked as needing workspace tables (`AuditLogs`, `IntuneAuditLogs`, `MicrosoftGraphActivityLogs`) need those logs sent to the Microsoft Sentinel workspace connected to Defender. **Changes made by agents** also works without them: Entra changes, including Conditional Access and PIM, are then read from the Entra audit log in Microsoft Graph with `AuditLog.Read.All`, and Intune changes are not included.

### Agent access

**Check access** on the Agents page compares what each agent holds with what its page on Microsoft Learn asks for. It only reads: roles are changed in the Defender portal, groups and identities in Entra.

| Access | Meaning |
|---|---|
| OK | Its Defender role has every permission Microsoft Learn lists for the agent |
| Missing permissions | Its role lacks the permissions named under **Missing** |
| No role | No Defender role is assigned to the agent identity, its agent user or their groups |
| Blocked | The agent identity or agent user is disabled in Entra, so its sessions fail |
| Not found | The agent identity or agent user is no longer in Entra |
| Check by hand | Part of its access comes from an Entra role or could not be read; the note says which |
| No published list | It holds a role, but Microsoft publishes no permission list for this agent |
| Separate setup | Recon Agent and the web app agents: their access comes from their own setup, not from a Defender role |
| Not checked | The Defender roles, its agent user or its groups could not be read |

**Data sources** are the ones the role covers. **Device groups** names the security groups the agent is in; which device groups allow them is shown only in the Defender portal, under the device group settings. The check does not cover Microsoft Sentinel workspaces, Purview roles for data loss prevention alerts, or which data sources use Defender unified role-based access control.

### Running sessions

Agents, tool calls and model calls come from the Agent 365 activity records, which arrive some time after the work. The console therefore also reads the sessions from the Perception API, so a session is listed as soon as Perception reports it, with its status, playbook and inputs.

- Until its records arrive, a session shows no agents or counts, and the line above the list says how many are in that state.
- **Running now** in the filter shows only sessions in progress, including one that waits for a person (`running, waitingForInput`) and one that started before the period.
- While Home, Incidents or Sessions is open, the list of sessions is read again every minute if one is running and every five minutes otherwise. When a session starts or ends, the Incidents page is read again too.
- The Perception API returns the sessions the signed-in account may see. It needs `Perception.Read.All`; without it, only sessions with activity records are listed.

### Incidents

The Incidents page shows which Defender incidents Perception agents have worked on and what they concluded. A session belongs to an incident when its input was the incident or one of its alerts.

| Agent work | Meaning |
|---|---|
| No agent yet | No session in the period had this incident or one of its alerts as input |
| Working | An agent is at work on it now |
| Waiting for a person | The agent asked a question or for an approval: answer it in the Defender portal |
| Finished | The session ended, and its report has not been read yet or could not be read |
| Report ready | Its report has been read: see the verdict and the suggested actions beside the list |
| Did not finish | The session failed or was stopped, or Perception reports it as succeeded while its report says it could not do the work |
| No report | The session ended without a report the console can read; its transcript may hold the findings |
| Not known | The sessions could not be read |

- **Needs attention**, the view the page opens with, holds the open incidents with no agent, those where the agent got no result or waits for a person, and those with a verdict other than false positive or expected activity.
- The **verdict** and the **suggested actions** are read from the report the agents wrote. Reports have no fixed layout: a verdict is shown only when the report states one, otherwise **Not stated**. Check every action before you act. The console carries out none of them and changes nothing on the incident.
- When several sessions worked on an incident, the result of Investigate attack is preferred to a triaged alert, and a newer result to an older one.
- Reports are read when the page is opened, 40 at first and the others when you select their incident. They are kept in memory and not saved to disk.
- Without `SecurityIncident.Read.All` the page lists incidents as their alerts describe them, under the title of the latest alert.
- In [Run mode](#run-mode), **Investigate...** opens the Run window with Investigate attack and the incident filled in. Nothing starts until you confirm there.
- Triage can also run without the console: the Triage Agent triages new alerts by itself, and Investigate attack has an automation rule in the Defender portal.

## Run mode

The console can start a Perception session from a playbook, but only when you ask for it at launch:

```powershell
.\Start-Console.cmd -AllowRun -TenantId <tenant id or domain>
```

Without `-AllowRun` the console stays read-only and has no way to start anything. With it:

- The window title says **Run mode**, and the Playbooks page shows **Run playbook...**.
- The console also asks for `Perception.Manage.All`, delegated, and `ThreatIntelligence.Read.All` to list articles. An administrator consents to it once. When it is not consented, the console opens normally and Run playbook explains why it cannot start sessions.
- Playbooks can be started whose inputs are Defender incidents, Defender alerts (including alerts to triage), threat intelligence articles, keywords, Azure subscriptions, user-assigned managed identities or a web application domain, and playbooks that take no input. The Playbooks page says for each playbook whether it can be run from the console (**Run here**) and how, or why not.
- **Run web pen test** and **Protect web app** test a live web application, and the agent contacts it as soon as the session starts. They are started through the Perception MCP server, so select **Load playbooks** first. Give the domain, which must be verified in the Defender portal (**Agents** > **Web App Pen Test Agent** > **Approved targets**), and confirm that you are authorised to test it; Run web pen test also takes paths and subdomains to leave out and the security tests to run. The console always asks Perception to require approval for the test plan and for risky actions; answer the request in the portal. Sign-in details, request headers, code-scanning findings and autonomous mode are available only in the portal.
- A start is sent once and never repeated. When Perception does not confirm it, the console says so and starts nothing more from that window, because a session may have been created all the same: check **Sessions** in the Defender portal first.
- Some playbooks are not in the Perception API. Reduce credential phishing risk and Close identity attack paths used in your environment are started through the Perception MCP server, which lists them; the console must be signed in to that server, so select **Load playbooks** first. Both can propose Conditional Access policies, which an administrator approves or rejects. Emergency access accounts are not excluded automatically and cannot be chosen in the console; to exclude them, start the playbook in the Defender portal. The console says so before it starts either one.
- Hunt for a threat, Remediate incident (in preview: the portal does not list it in every tenant yet, even with the Incident Remediation Agent set up) and Reduce exposures risk are offered only by the Defender portal, with **Start in Defender** to open them there. When the MCP server starts to list one of these, the console starts it through the server, provided it can send every input the playbook needs. It calls the server's `start_session` tool only for playbooks it does not start through the Perception API, once per start, never retried.
- For the Azure playbooks (Identify attack paths, Assess identity risks), the console lists your Azure subscriptions and the user-assigned managed identities in the one you choose, from Azure Resource Manager, as the Defender portal does. This needs a browser sign-in of its own the first time, with the same account; it only lists, and no permission beyond your Azure access is asked for. A managed identity is sent with its subscription, as the portal sends them.
- Each input offers recent items to choose from, or an id can be typed: alerts from the last 30 days (Microsoft Graph with `SecurityAlert.Read.All`, otherwise Advanced Hunting), incidents (with `SecurityIncident.Read.All`, otherwise named after their latest alert), Microsoft threat intelligence articles (with `ThreatIntelligence.Read.All`, which Run mode also asks for; no separate licence is needed with Defender XDR), and the items of that kind used in recent sessions. A playbook that takes more than one kind, such as Investigate attack (incidents or alerts), lists each under **Input type**; the recent items of every kind load as soon as the playbook is chosen. Type in the search box above the list to narrow it to items whose title, id, severity or date match every word typed.
- The input is checked before anything is sent, and a confirmation names the playbook, the input, your account and the tenant. Nothing is sent until you select **Yes**.
- The session is created through the Perception API in Microsoft Graph (`POST /beta/security/agenticSecurity/sessions`). It runs as you, records you as its initiator, needs run access to every agent in the playbook, and is billed like any other session. Microsoft Graph logs the call with your account (`GraphAPIAuditEvents`, which `perception-api-activity` reads), and the console log records the playbook and the session id.
- **Stop session** ends a session that is still running: on the Sessions page, in the session window and in Runs, and on the row's right-click menu. A confirmation names the session; nothing is sent until you select **Yes**. The console reads the session's status first and leaves one that has finished as it is. It then asks Perception to stop it (`POST /beta/security/agenticSecurity/sessions/{id}/cancel`, with the same `Perception.Manage.All`). Perception stops it in the background, and it then shows as failed, stopped. A stop cannot be undone: the session cannot be resumed, and running the playbook again starts a new, billed session. What the session did before it stopped, and its records, stay.

`-Collect`, `-Session` and the session transcript never start or stop anything, in any mode.

### After a run

- **Runs** in the side menu lists the sessions started from it in this tenant in the last seven days, with each one's status and number of outputs. While the console is open it checks every running session every 30 seconds.
- When a session finishes, a Windows notification names the playbook, the outcome and the number of outputs. Click it, or **Open results** in Runs, to open the session window on its **Outputs** tab.
- **Outputs** lists the summary and files the session produced, saves them under `%LOCALAPPDATA%\Perception-Operation-Console\outputs\<session id>`, and shows text outputs in the window. **Open file** opens one in its usual app. The agents' full findings and every step are in the **Transcript** tab.
- Outputs can be read for any session from its window, with or without Run mode. Runs are kept for 30 days in `runs.json` in the same folder: ids, playbook, the input shown at the start and status, never output content. A run still going when the console closes is checked again when it opens.

## Several tenants

Perception works inside one tenant, and so does each evidence pack. For an organisation that runs several tenants, `tools/Invoke-MultiTenantCollect.ps1` collects from each tenant in turn and merges the packs into one view:

```powershell
.\tools\Invoke-MultiTenantCollect.ps1 -TenantList .\tenants.csv -Days 7
```

`tenants.csv` has a `TenantId` column (domain or GUID) and an optional `Name` column for the label in the merged files; lines whose TenantId starts with `#` are skipped. `-TenantId a.onmicrosoft.com, b.onmicrosoft.com` works too.

- Each tenant runs the console's `-Collect` with its own sign-in, which is saved per tenant and reused next time. Sign in when the tenant's name appears; add `-DeviceCode` where no window can be shown.
- The account needs the same roles and consent in every tenant as for a single collection: a guest (B2B) account in each tenant, or delegated admin (GDAP) roles for a partner.
- A tenant that fails does not stop the others. It is listed with the reason, and the script ends with exit code 1.
- The run is read-only in every tenant.

The output folder must be new or empty. It holds `packs/<number>-<tenant>/`, each tenant's pack unchanged, and `merged/`:

| File | Content |
|---|---|
| `tenants.csv` | One row per tenant: account, collection time, days, sources ok, partial, failed and skipped, sessions, agents, whether every file still matches its pack's SHA-256, and any error |
| `tenant-sources.csv` | Every tenant's `_summary.csv`, with the tenant |
| `<source>.csv` | Each source from every tenant in one file, with `Tenant` and `TenantId` as the first columns |
| `manifest.json` | The tenants, the SHA-256 of each pack's manifest, and the SHA-256 of every merged file |

Where each tenant's own team collects its pack, merge the packs centrally without signing in anywhere:

```powershell
.\tools\Invoke-MultiTenantCollect.ps1 -Pack .\contoso.zip, .\fabrikam -TenantList .\tenants.csv
```

`-Pack` takes pack folders or zip files; `-TenantList` is optional there and names each pack by the tenant GUID in its manifest. Add `-Zip` to zip the merged folder, and `-OutDir` to choose where it is written. Run mode stays per tenant: start the console with `-TenantId` for the tenant you want to run playbooks in.

## The evidence pack

| File | Content |
|---|---|
| `manifest.json` | Tool version, mode, account and tenant, parameters, every source with what was asked, row count, status (`ok`, `failed`, `skipped`, `partial`, `estimate`), duration and error, the SHA-256 of every file, and what no API exposes |
| `_summary.csv` | The sources table from the manifest |
| `hunting-<query>.csv` | One file per Advanced Hunting query, named after the query in `queries/` |
| `perception-sessions.csv`, `perception-agent-runs.csv`, `perception-session-outputs.csv` | Sessions from the Graph sessions API (`perception-session.csv` in session mode) |
| `session-outputs/<session id>/` | Output files, with `-DownloadOutputs` or in session mode |
| `entra-identities.csv`, `entra-signins.csv`, `entra-directory-audits.csv` | Entra records for each agent |
| `audit-setup-records.csv`, `audit-tool-runs.csv` | Purview audit records |
| `consumption-agent-outcomes.csv` | Agent outcomes per day, priced with `-RateCard` |
| `perception-transcript.csv`, `session-summary.md` | With `-Transcript`: every message of every agent run (time, agent, role, type, tool, content), and the session summary |
| `perception-approvals.csv` | With `-Transcript`: each approval request an agent made (time, agent, request, full text), the decision in the reply, when it was given, and the user id of the person who gave it |

Times are ISO 8601 UTC. Cells that start with `=`, `+`, `-`, or `@` are written with a leading apostrophe so they cannot run as formulas in Excel. To show a pack has not changed, compare each file's SHA-256 with the manifest.

## Consumption and cost

Perception is billed by agent outcome: an alert triaged, an investigation, a detection report, a threat intelligence report, a posture assessment, or a reconnaissance run. No public API returns the spend; the **Cost & usage** page in the Defender portal is the record of actual cost and needs Security Administrator.

The pack measures what drives it:

- `hunting-perception-consumption.csv`: per day and agent, sessions, invocations, model calls, tool and MCP tool calls, output messages, failures, and active minutes.
- `consumption-agent-outcomes.csv`: succeeded runs of the outcome agents per day, one outcome each. Microsoft's own outcome count is on the Cost & usage page.
- `-RateCard <file>`: your price per outcome, from the Perception cost estimator or your agreement, adds an estimated cost per row. Start from `rate-card.example.json`. The tool holds no prices of its own.

## How it works

| API | Used for |
|---|---|
| Graph `POST /v1.0/security/runHuntingQuery` | The queries in `queries/`, always with a 30-day timespan so lookups see the whole retention; each query's `window` sets the period of its results |
| Graph beta `/security/agenticSecurity/sessions` | Sessions, inputs, agent runs, outputs and their content. Without a date filter the API returns only sessions updated in the last 7 days, so the period is read in windows of at most 7 days by creation date |
| Graph beta `/servicePrincipals`, `/users` | Agent identities, agent users, owners, sponsors |
| Graph beta `/auditLogs/signIns`, v1.0 `/auditLogs/directoryAudits` | Sign-ins, changes to each agent, and changes made by each agent when the workspace has no audit tables |
| Graph `POST /v1.0/security/auditLog/queries` | Agent setup, trigger and role records, and optionally tool runs, up to 180 days |
| Perception MCP server `https://perception.microsoft.com/mcp` | The session transcript (`list_agent_runs`, `get_agent_run_messages`), summary, playbooks and waiting requests; in Run mode also `start_session` |
| GitHub `api.github.com`, and `github.com` for an update | Whether this copy is the latest, at most every four hours |

## Parameter reference

| Parameter | Mode | Meaning |
|---|---|---|
| `-Collect` | | Collect a period (default mode) |
| `-Session <id>` | | Collect one session |
| `-SignIn` | | Sign in once with every permission |
| `-Days <1-30>` | Collect | Period for hunting, sessions, and Entra logs (default 7) |
| `-AuditDays <1-180>` | Collect | Period for the audit search (default `-Days`) |
| `-AgentName <name>` | Collect | One agent, by its registry name |
| `-Skip <sources>` | Collect | Any of `Hunting`, `Sessions`, `Identities`, `SignIns`, `DirectoryAudits`, `Audit`, comma-separated |
| `-IncludeToolRunsFromAudit` | Collect | Add the agents' tool runs from the audit log, for periods older than 30 days |
| `-DownloadOutputs` | Collect | Save every session's output files |
| `-MaxSessions`, `-MaxSignInsPerAgent` | Collect | The most to read (500 and 2000). A source that reaches its limit is marked `partial` |
| `-RateCard <file>` | Collect | Price per agent outcome for an estimated cost |
| `-NoOutputs` | Session | Do not save the session's output files |
| `-Transcript` | Session | Add the transcript and summary from the Perception MCP server (a browser sign-in) |
| `-OutDir <folder>`, `-Zip` | Collect, Session | Where the pack goes (a new or empty folder), and whether to zip it |
| `-Gui` | | Open the desktop console (Windows, single-threaded apartment; `Start-Console.cmd` starts it that way) |
| `-AllowRun` | Gui | Run mode: the Playbooks page can start sessions from playbooks, and running sessions can be stopped; asks for `Perception.Manage.All` |
| `-NoSavedResults` | Gui | Keep no query results on this computer, and delete the ones kept |
| `-TenantId`, `-ClientId`, `-DeviceCode` | All | Tenant, your own app registration, and device code sign-in. `PERCEPTION_AUDIT_TENANT_ID` and `PERCEPTION_AUDIT_CLIENT_ID` set the first two for every run |

## Limitations

- Not collected, because no API exposes them: the Insights dashboards; changes to playbook automation rules; budgets set on the Cost & usage page (the Perception billing entitlement and Azure Cost Management budgets are collected); and an audit record of calls to the Perception MCP server tools. Agent messages, tool arguments and outputs come only from the MCP transcript, not from any audit log.
- The transcript reflects what the MCP server returns at collection time; it is not an immutable audit record. Collect it with the rest of the pack when a session matters.
- The sessions API is in beta and delegated only.
- Perception does not record how a session was started when it is started through its MCP server, and the user it names does not show that a person started it. The console counts the ones started from its own Run playbook window on this computer as **Manual**, and any other as **Not recorded**.
- The Perception MCP server lists only the sessions of the last 7 days. The console reads older ones, up to 30 days, from the sessions API, which needs `Perception.Read.All`.
- Advanced Hunting keeps 30 days. Use `-AuditDays` with `-IncludeToolRunsFromAudit` for older tool runs, or extend table retention in Microsoft Sentinel.
- Sessions older than 30 days get their session record and outputs, but no timeline.
- In a tenant where Perception was just set up, IdentityInfo can take up to a day to list the agent users. Until then the tool finds them from their sign-ins, so an agent that has not run yet shows no agent user, and the audit search for tool runs is skipped when no agent user is known.
- Setting up the agents may leave only Entra records (agent identity, agent user, sponsor) and Defender role assignments; agent management records (`CopilotAgentManagement`) can be missing or arrive later.
- The audit search runs in Purview and usually takes several minutes; the tool waits up to 30 minutes for each search, so a pack with `-IncludeToolRunsFromAudit` can take most of an hour.
- Some records name an agent by its internal name (`Global.Microsoft.Defender.TriageAgent`); the tool shows the agent's usual name instead. A tenant can list two agents with the same name, such as the Security Copilot Triage Agent and the Perception Triage Agent; the Platform column tells them apart.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Sign-in window closes as cancelled | The sign-in asked for administrator approval, or the window was closed. Run with `-DeviceCode`, or `-Skip Sessions` when `Perception.Read.All` is not consented |
| `The code expired before it was used` | Enter the device code within about two minutes; the reason Entra gave is shown in brackets |
| Every source returns 0 rows | The run signed in to another tenant (the tenant of the saved sign-in). Pass `-TenantId` |
| Moving to another tenant asks for a new sign-in | The saved sign-in belongs to one tenant. With `-TenantId` for another tenant, the tool keeps the saved sign-in beside it under its tenant id (`~/.mg/mg.authrecord.<tenant id>.json`) and puts it back when you return to that tenant, so each tenant asks for a sign-in only the first time |
| `Perception: sessions` refused with "does not have access to the selected workspace" | The account has no Perception access in that tenant |
| A hunting source says a table is not available | Send that log to the Microsoft Sentinel workspace connected to Defender |
| Agents show "Registry entry with no agent user matched by name" | The agent has not run yet, or Perception was set up within the last day and IdentityInfo does not list its agent user. Run the agent once, or check again the next day |

## Disclaimer

Provided as is, without warranty. Perception and several of the APIs it reads are in preview or beta and can change. See [LICENSE](LICENSE).
