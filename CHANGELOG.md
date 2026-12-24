# Changelog

What changed in the Microsoft Perception Operation Console, newest first. The tool has no version numbers: `main` is always the latest, and each entry is dated.

## 2026-12-24

### New features

- **The console says when a newer version is available, and can update itself.** A bar under the header stays until you dismiss it. **See what's new** lists the changes, and **Update and restart** installs them and opens the console again. Updates can also be installed automatically at the start; this is off until you choose it. Only a version that passed its checks on GitHub is installed, each file is compared with its commit, and the earlier files are kept.
- **Run playbook...** starts **Run web pen test** and **Protect web app**, through the Perception MCP server. Enter the verified domain, the paths or subdomains to leave out and the security tests to run, and confirm that you are authorised to test the application. The console always asks for approval of the test plan and of risky actions; sign-in details, request headers, code-scanning findings and autonomous mode stay in the Defender portal.
- A playbook that the Perception MCP server lists with an input that also needs a title, such as a threat intelligence article, can be started by choosing the item from the list.
- For a playbook only the Defender portal offers, **Start in Defender** opens that playbook there.
- **Check access** on the Agents page shows why an agent's sessions can fail: its identity or agent user is disabled or gone, it holds no Defender role, its role lacks a permission that Microsoft Learn says the agent needs, or it is in no security group and so cannot reach devices in device groups. It only reads. It needs one more permission, `RoleManagement.Read.Defender`; run `-SignIn` once to consent to it.
- **Incidents**, a new page, lists the Defender incidents of the period with what Perception agents did on each, the verdict and confidence in the agent's report, and the actions it suggests. It opens on what needs attention: incidents with no agent, sessions that got no result or wait for a person, and verdicts to act on. A session that Perception reports as succeeded although its report says it could not do the work is shown as **Did not finish**. In Run mode, **Investigate...** opens the Run window with the incident filled in. Home shows how many open incidents have no agent. The page uses `SecurityIncident.Read.All` and `SecurityAlert.Read.All`; run `-SignIn` once to consent to them.
- **Details...** in the MCP and API clients view, on the Activity page, opens each sign-in behind a row: result and reason, IP address, place, device, client software, Conditional Access and risk. A second tab lists the sessions the same user started within an hour, which can be opened from there.

### Changes

- A pack is written only to a new or empty folder, so it never lists files of an earlier run as its own.
- With several tenants, each pack folder starts with a number (`packs/01-contoso`), and `tenants.csv` counts partial sources in their own column.
- A source cut off by `-MaxSessions`, `-MaxSignInsPerAgent` or the 5,000 messages read per agent run is marked `partial`, and says which limit it reached.
- The Agents page always covers the last 30 days, whatever period is chosen.
- Exports of a session's timeline and transcript hold the rows shown, in that order.
- The confirmation before a run through the Perception MCP server names the account signed in there.
- Closing the console while a playbook is being started or an evidence pack is saved asks first.
- Opening a session or its results during a refresh no longer waits for the hunting queries to finish.

### Bug fixes

- **Sessions in progress were missing from the Sessions page and from Home**, because both read only the activity records, which arrive some time after the work. They are now also read from the Perception API, with their status, playbook and inputs, and read again every minute while one is running. **Running now** in the filter shows only those. The playbook, status and inputs of every session no longer need Load playbooks.
- **Two tenants whose names give the same folder name were collected into one folder**, which mixed their evidence.
- **Sign-in details and request headers of a session could be shown** in the inputs that the Sessions page reads from the Perception MCP server, and in an input's display name in an evidence pack. They are now masked there too.
- **Typing `[` in the search of a session window closed the console**, and so did losing the network while it checked a run. An error no longer closes it.
- **Run playbook... could be started twice** by changing the input while the first start was under way, and a session could be listed under the wrong playbook. The outcome of a start is now also shown when its window has been closed.
- The Perception MCP server could be read with another account that was signed in on the computer. It now follows the console's account.
- An evidence pack that took longer than a sign-in lasts could fail part of the way. The sign-in is now renewed while the console works.
- A transcript was left out of a session's evidence pack without a word when its sign-in had expired.
- With some Windows regional settings, dates were sent and saved in a form the services do not read.
- Identities and requests that could not be read were reported as none found.
- `-AgentName` did not filter the sources that name the agent in a column called Agent.
- The messages of a transcript with the same time were listed out of order, and **Reload transcript** kept the old rows.
- A list that is loading, or could not be read, now says so. Before, it looked empty.
- Playbook counts could stay from the period chosen before.
- **Details...** on the Approvals page failed for a session that is not in the Sessions list.
- After a failed sign-in to another tenant, the saved sign-in of the first tenant was not put back.
- **Update and restart** opens the same tenant again.
- The notice of a newer version was overwritten in the console's status line as soon as data loaded, and a change to a query alone was not noticed.
- When Perception did not confirm a start, the console said that no session was started and let you start it again. A session can have been created and billed all the same, so the console now says to check Sessions in the Defender portal first, and starts nothing more from that window.
- A start that failed because the Perception API was busy or did not answer was sent again, up to five times, and could create more than one session. It is now sent once.
- A session started from the console through the Perception MCP server was counted as **Not recorded** on the Playbooks and Sessions pages, because Perception does not record how it was started. It is now **Manual**. For this the console keeps its list of runs for 30 days instead of seven; the Runs window still shows the last seven.
- **Changes made by agents** failed with a query error in a tenant whose workspace has neither the `AuditLogs` nor the `IntuneAuditLogs` table. Entra changes, including Conditional Access and PIM, are now read from the Entra audit log in Microsoft Graph instead. Intune changes still need the workspace table, and the Home card and the page say so. A collection marks the source `partial`.

## 2026-12-23

### New features

- **The Playbooks page lists every playbook and says which can be run from the console.** The new **Run here** and **How to run** columns say whether **Run playbook...** can start it, or why it is started in the Defender portal. The page now joins the Perception MCP server, the Perception API and the playbooks only the portal offers, because none of them lists every playbook. New in the list: Hunt for a threat, Remediate incident, Detect emerging threats and Reduce exposures risk. A playbook that only a session names is listed too.
- **Run playbook...** opens on the playbook selected on the Playbooks page, marks the ones to start in the Defender portal, and opens that playbook's own page there.

### Changes

- Before it starts Reduce credential phishing risk or Close identity attack paths used in your environment, the console says that they can propose Conditional Access policies and that emergency access accounts are not excluded automatically.
- **Light and dark mode switch at once.** The button beside Refresh now offers **Light**, **Dark** and **Use Windows setting**, and the console and its open windows change on the spot. Before, the console closed and opened again.

### Bug fixes

- **Run playbook...** said that a playbook was not offered yet when the console was only not signed in to the Perception MCP server. It now says to select **Load playbooks** first.
- **Run playbook...** no longer shows an empty list of recent items for a playbook that takes no input.
- With **Last 30 days** chosen, the Playbooks page counted only the sessions of the last 7 days, because the Perception MCP server returns no older ones. The older sessions now come from the Perception API.
- For the same reason, the **Approvals** page left out requests that had waited longer than 7 days. It now goes back 30 days.
- Sessions of Hunt for a threat and Reduce exposures risk show the playbook's name instead of its id in words.
- In dark mode the right-click menu no longer shows a light strip and a light line, and the list of recent items in **Run playbook...** no longer turns white while it is unavailable.

## 2026-12-18

### New features

- **Approvals** page: the requests from agents that wait for a person, such as a shielding plan or a penetration test plan to approve, longest wait first, with the agent, playbook, session and how long each has waited, and the request in full. **Open in Defender** opens the session to answer it there. The page reads the Perception MCP server with its read tools only, when it opens and on **Check now**, and the menu shows how many requests wait.
- **Run playbook...** starts a playbook that only the Defender portal offered, such as Reduce exposures risk, as soon as the Perception MCP server lists it and the console can send every input it needs. It is started through that server, with the same confirmation as any other start. Until then it stays listed with **Open in Defender** and the reason.

## 2026-12-17

### New features

- **Saved results.** The console opens with the last results of Home, Sessions and Agents for the tenant and period, instead of empty pages, and refreshes them in the background. The top bar shows when the saved results are from until the new ones arrive. They are kept on this computer, encrypted for your Windows account; `-NoSavedResults` turns this off and deletes them.
- **Dark mode.** The console follows the Windows light or dark app setting, and the button beside Refresh switches it; the console opens again in the chosen theme with the saved results.
- **Right-click a row** for the page's actions on it, and to copy a value or the whole row.
- **Run playbook...** also lists the playbooks the Defender portal offers that the Perception API does not list yet (Reduce exposures risk, Reduce credential phishing risk, Close identity attack paths used in your environment), with **Open in Defender** to start them there.
- **Stop session** in Run mode ends a running session from the Sessions page, the session window or Runs, after a confirmation. A session that has already finished is left as it is.

### Changes

- Home cards have an icon and a colour that says what to look at: red when an agent has an active risk indicator, amber when calls failed, agents changed something or clients reach Perception from outside the portals, green when a check came back clean.
- The Agents page shows the selected agent in a panel beside the list: its identity, risk and activity, its actions, then every field.
- The session window shows the session's status, how it started, its playbook, length, agents and failed tool calls as labels under its title.
- Every page's toolbar has the same layout: search with a hint, filters, then actions, Export as an icon, and the main action last.

### Bug fixes

- Sessions of a playbook that is not in the playbook catalog, such as Reduce exposures risk, are named "Reduce exposures risk (not in the playbook catalog)", where they read "no longer listed", and show their input and the CVEs they name, where they showed ":".
- A page whose source cannot be read, such as Changes when the Entra and Intune audit tables are not connected, now explains why above an empty table, where it showed the reason as a row named Error.
- On Home, the agent policy changes source now says the Entra and Intune audit tables are not connected, where it showed a query error.
- The agent queries skip records that cannot belong to an agent user before reading their details, so they do less work.
- Results of a query started before the period changed no longer replace the results for the new period.
- Errors from queries the console runs in the background now give the reason the service returned, where they showed only the status code.

## 2026-12-16

### New features

- **Runs.** The console follows every session started from it: **Runs** in the side menu lists them with their status and outputs, each running session is checked every 30 seconds, and a Windows notification says when one finishes.
- **Outputs tab** in the session window: the summary and files a session produced, saved locally and shown in the window, for any session.

### Changes

- A cleaner window. The side menu is grouped into Overview, Investigate, Operate and Health, with an icon for each page, and **Runs** shows how many sessions are running. The top bar holds the tenant, a **Run mode** label when it is on, when the data was last updated, the period, Refresh and Save evidence pack, with a thin bar under it while work is in progress. Each page opens with one line about it; **About this page** shows the rest.
- Tables show readable column headers, status and risk as coloured labels, and long text cut short with the full text when you point at it.
- The tool is now the **Microsoft Perception Operation Console**, to fit the operations it supports beside auditing. The script is `Perception-Operation-Console.ps1`; `Start-Console.cmd` starts it as before.
- Saved tenants, logs and evidence packs move from `%LOCALAPPDATA%\Perception-Audit-Console` to `%LOCALAPPDATA%\Perception-Operation-Console` the first time the new copy runs.
- `Perception-Audit-Console.ps1` stays as a small file that starts the renamed script, so commands and shortcuts that use the old name keep working.
- The repository is now `Microsoft-Perception-Operation-Console`. GitHub sends the old address there, so existing links and update checks keep working.
- This changelog.

### Bug fixes

- The Perception MCP and Azure sign-ins no longer open a browser page each time playbooks or a transcript load. They are asked for once and saved, encrypted for your Windows account, and reused across loads and console restarts. `-SignIn` clears them.

## 2026-12-15

### New features

- **Tenant picker.** The console names its tenant in the title bar and in **Tenant** at the top. Choose another tenant signed in to on this computer, or **Add tenant...** to type a tenant id or domain; the console asks to confirm and opens again for that tenant, keeping Run mode and device code sign-in.
- **Azure playbooks in Run mode.** **Identify attack paths** and **Assess identity risks** can be started from the console. Azure subscriptions and user-assigned managed identities are listed from Azure Resource Manager after a browser sign-in, as the Defender portal lists them, and a managed identity is sent with its subscription.
- **Several tenants.** `tools/Invoke-MultiTenantCollect.ps1` collects an evidence pack in each tenant with its own sign-in and merges the packs into one view: one file per source with Tenant and TenantId columns, each tenant's status and pack integrity, and SHA-256 hashes. `-Pack` merges packs collected elsewhere without signing in.
- **Run mode.** Off by default and turned on with `-AllowRun`: start Perception sessions from blue team playbooks, with recent alerts, incidents and threat intelligence articles to choose from, every input checked, and a confirmation before each start. Collect, Session and the transcript stay read-only.

### Changes

- The Run window's lists are searchable, every input field is labelled, and every list loads as soon as the playbook is chosen.
- Incidents in the Run window are named "Incident <id>: <title>".
- Playbooks that test a web application show why they are started in the portal, with an **Open in Defender** button.
- The Run confirmation names the playbook, the inputs, the account and the tenant.

### Bug fixes

- A value typed for one playbook no longer carries over to the next, which kept playbooks with no input from starting.
- Threat intelligence articles list in full: the console asks for `ThreatIntelligence.Read.All`.

## 2026-12-10

### New features

- Works in any tenant and keeps the saved sign-in of each tenant beside the others.
- **Calls...** on All tool calls per agent, or a double-click on a row, lists each call behind it with its session.
- Perception billing setup and Azure budget changes, as a Changes view and an evidence pack file.

### Changes

- Agent users are found from their sign-ins until IdentityInfo lists them, internal agent names map to their usual names, and every agent on the Perception platform is included.
- The update check and the README point to the renamed repository.

### Bug fixes

- Sessions older than a week are no longer missed: they are read in windows of at most seven days.
- Moving to another tenant no longer fails every request after sign-in.
- The coverage check reads the session count correctly.
- The audit search for tool runs is skipped, not failed, when no agent user is known yet.

## 2026-12-06

### New features

- Web App Pen Test plan approvals in the action decisions view, and every approval request in the session window with the reply, the decision and who gave it.

## 2026-12-01

### Changes

- The Hunting page is removed; the query library has its own repository. The console keeps the queries its pages and the evidence pack use.

## 2026-11-30

### New features

- Action decisions and approvals view: actions agents reviewed, submitted or decided, the likely approver, who decided, and whether the decision went on to change Azure.

### Changes

- The Conditional Access view shows only changes made by agents.
- The README and query notes are tenant-neutral.

### Bug fixes

- One-item lists show without quotes, and people are no longer counted twice.
- Row counts have their own line, and a long account name no longer overlaps the header.

## 2026-11-27

### New features

- Agents, Activity and Changes pages, with every tool call per agent, failed tool calls with the object each was about, and every object each agent touched through Microsoft Graph.
- What each agent worked on: incidents, alerts, threat intelligence, devices, files, IP addresses, users, emails and directory objects, by name.
- Risk indicators per agent.
- Playbooks page: every Perception playbook with its agents, inputs and sessions in the period.
- Sort any grid by clicking a column header.

### Changes

- Session inputs that carry sign-in details, request headers or anything that reads like a credential are shown and saved as `[masked]`.

## 2026-11-26

### New features

- Read-only collector (`-Collect`, `-Session`, `-SignIn`) that builds an evidence pack: a CSV per source, a manifest with the status and SHA-256 of every file, and a summary.
- Consumption from observability records and agent outcomes, with an optional rate card for an estimated cost.
- Desktop console (`Start-Console.cmd`) with Home, Sessions and Coverage pages and a session window.
- Session transcript from the Perception MCP server, read-only, in the session window and the evidence pack.
- A log of every action and piece of work the console runs.
