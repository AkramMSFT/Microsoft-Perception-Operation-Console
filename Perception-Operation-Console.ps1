<#
.SYNOPSIS
  Collects the audit and logging evidence for Microsoft Perception agents and sessions into one evidence pack.

.DESCRIPTION
  Read-only, except the console's opt-in Run mode (-AllowRun), which can start a session from a playbook with
  POST /beta/security/agenticSecurity/sessions. Reads, through Microsoft Graph:
    POST /v1.0/security/runHuntingQuery                    the Perception queries in ./queries (Agent 365 observability, tool runs,
                                                           Graph requests, sign-ins, setup, policy and Intune changes)
    GET  /beta/security/agenticSecurity/sessions...        sessions, their inputs, agent runs and outputs (beta, delegated)
    GET  /beta/servicePrincipals, /beta/users              each agent's Entra identity, owners and sponsors, and its agent user
    GET  /beta/auditLogs/signIns                           sign-ins of each agent user and agent identity
    GET  /v1.0/auditLogs/directoryAudits                   changes to each agent identity and agent user
    POST /v1.0/security/auditLog/queries                   agent setup, trigger and role records from the Purview audit log
  Every pack holds a CSV per source, manifest.json (each source, what was asked, rows, status, errors, and a SHA-256 of
  every file) and _summary.csv. A source that is not available is recorded with the reason, and the others still run.

  Nothing in the tenant is changed. Sign-in is delegated: a Microsoft sign-in window, or a device code where no window can be
  shown. The saved sign-in is reused by later runs.

.PARAMETER Collect
  Collect every source for the last -Days days (the default mode).

.PARAMETER Session
  Collect one session by its id (the id in the portal address /perception/session/<id>): the session record, its agent runs
  and output files, its timeline, tools, and the agent policy changes made while it ran.

.PARAMETER RateCard
  Optional. A JSON file with your price per agent outcome, for example {"currency":"USD","Investigations":4.5}. The agent
  outcomes source then adds an estimated cost per row. Take the prices from the Perception cost estimator or your agreement;
  the tool has none of its own, and the Cost & usage page in the Defender portal stays the record of actual spend.

.PARAMETER Transcript
  With -Session: add the session's transcript (every agent message, tool request with its arguments, tool output, and
  permission request) and its summary, from the Perception MCP server. It opens a browser sign-in for the Security Copilot API
  (Perception.Operate.All).

.PARAMETER SignIn
  Sign in once with every permission the tool uses. Later runs reuse the saved sign-in.

.PARAMETER Gui
  Open the desktop console (Windows), with the same data by page: sessions, agents, playbooks, approvals, activity and changes.
  Start-Console.cmd opens it from the extracted folder.

.PARAMETER NoSavedResults
  With -Gui: do not keep the last results on this PC, and delete the ones kept. By default the console saves each query's last
  results per tenant and period, encrypted for your Windows account, and shows them as soon as it opens while it reads them again.

.PARAMETER TenantId
  Optional. The tenant to sign in to (GUID or domain). PERCEPTION_AUDIT_TENANT_ID sets it for every run.

.PARAMETER ClientId
  Optional. The application (client) id of an app registration of your own to sign in with, instead of Microsoft Graph Command
  Line Tools. Needs -TenantId. PERCEPTION_AUDIT_CLIENT_ID sets it for every run.

.EXAMPLE
  .\Perception-Operation-Console.ps1 -SignIn
  Sign in once with every permission the tool uses.

.EXAMPLE
  .\Perception-Operation-Console.ps1 -Collect -Days 7 -DownloadOutputs -Zip
  Collect the last 7 days into an evidence pack, with every session's output files, and zip it.

.EXAMPLE
  .\Perception-Operation-Console.ps1 -Session 00000000-0000-0000-0000-000000000000
  Collect everything about one session.

.EXAMPLE
  .\Perception-Operation-Console.ps1 -Collect -Days 30 -AuditDays 180 -AgentName 'Threat Intelligence Agent' -IncludeToolRunsFromAudit
  One agent, 30 days of hunting and Entra data, 180 days of audit records including its tool runs.

.NOTES
  Not collected, because no API exposes them: the Insights dashboards, changes to playbook automation rules, and budgets set on
  the Cost & usage page. Agent messages and approvals come only with -Transcript. See the README.
#>
[CmdletBinding(DefaultParameterSetName = 'Collect')]
param(
    [Parameter(ParameterSetName = 'Collect')]
    [switch]$Collect,

    [Parameter(ParameterSetName = 'Session', Mandatory)]
    [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [string]$Session,

    [Parameter(ParameterSetName = 'SignIn', Mandatory)]
    [switch]$SignIn,

    [Parameter(ParameterSetName = 'Gui', Mandatory)]
    [switch]$Gui,

    [Parameter(ParameterSetName = 'Collect')]
    [ValidateRange(1, 30)][int]$Days = 7,

    [Parameter(ParameterSetName = 'Collect')]
    [ValidateRange(1, 180)][int]$AuditDays,

    [Parameter(ParameterSetName = 'Collect')]
    [string]$AgentName,

    [Parameter(ParameterSetName = 'Collect')]
    [Parameter(ParameterSetName = 'Session')]
    [string[]]$Skip,

    [Parameter(ParameterSetName = 'Collect')]
    [switch]$IncludeToolRunsFromAudit,

    [Parameter(ParameterSetName = 'Collect')]
    [switch]$DownloadOutputs,

    [Parameter(ParameterSetName = 'Collect')]
    [ValidateRange(1, 5000)][int]$MaxSessions = 500,

    [Parameter(ParameterSetName = 'Collect')]
    [ValidateRange(1, 50000)][int]$MaxSignInsPerAgent = 2000,

    [Parameter(ParameterSetName = 'Collect')]
    [string]$RateCard,

    [Parameter(ParameterSetName = 'Session')]
    [switch]$NoOutputs,

    [Parameter(ParameterSetName = 'Session')]
    [switch]$Transcript,

    [Parameter(ParameterSetName = 'Collect')]
    [Parameter(ParameterSetName = 'Session')]
    [string]$OutDir,

    [Parameter(ParameterSetName = 'Collect')]
    [Parameter(ParameterSetName = 'Session')]
    [switch]$Zip,

    [Parameter(ParameterSetName = 'Gui')]
    [switch]$AllowRun,

    [Parameter(ParameterSetName = 'Gui')]
    [switch]$NoSavedResults,

    [string]$TenantId,
    [string]$ClientId,
    [switch]$DeviceCode
)

$ErrorActionPreference = 'Stop'
# Dates in filters and files must not follow the Windows region: some write the time with dots, or the year in another calendar.
[cultureinfo]::CurrentCulture = [cultureinfo]::InvariantCulture

# Dot-sourcing (. .\Perception-Operation-Console.ps1) loads the functions only: no sign-in, no collection. Used by the tests.
$script:LoadOnly = ($MyInvocation.InvocationName -eq '.')

$script:ToolName = 'Microsoft Perception Operation Console'
$script:QueryDir = Join-Path $PSScriptRoot 'queries'
$script:GraphV1 = 'https://graph.microsoft.com/v1.0'
$script:GraphBeta = 'https://graph.microsoft.com/beta'
$script:DataRoot = Join-Path $(if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME '.local/share' }) 'Perception-Operation-Console'
# Saved tenants, logs and packs from before the rename move to the new folder once.
$script:OldDataRoot = Join-Path (Split-Path -Parent $script:DataRoot) 'Perception-Audit-Console'
if ((Test-Path -LiteralPath $script:OldDataRoot) -and -not (Test-Path -LiteralPath $script:DataRoot)) {
    try { Move-Item -LiteralPath $script:OldDataRoot -Destination $script:DataRoot -ErrorAction Stop } catch { Write-Verbose $_.Exception.Message }
}
$script:LatestPage = 'https://github.com/AkramMSFT/Microsoft-Perception-Operation-Console#quick-start'
$script:LatestTree = 'https://api.github.com/repos/AkramMSFT/Microsoft-Perception-Operation-Console/git/trees/main'
$script:UpdateCheckFile = Join-Path $script:DataRoot 'update-check.json'
$script:RepoApi = 'https://api.github.com/repos/AkramMSFT/Microsoft-Perception-Operation-Console'
$script:RepoUrl = 'https://github.com/AkramMSFT/Microsoft-Perception-Operation-Console'
# The queries and Start-Console.cmd this script shipped with. The update check compares only this script, so this value makes a
# change to those files a change to the script too; a test fails until it is set to what Get-ShippedFingerprint returns.
$script:ShippedFingerprint = '43eb90793cf8740ea1e38f8d983ed83488225fc4079e65fce056b499a061731f'

# The Perception queries in the order they run. The inventory comes first: the identity, sign-in and directory sources need its agent ids.
$script:CollectQueries = @(
    'perception-agent-inventory', 'perception-agent-tool-spans', 'perception-agent-tool-failures', 'perception-agent-tool-activity', 'perception-agent-tool-calls',
    'perception-agent-actions-beyond-tools', 'perception-agent-signins', 'perception-agent-setup-and-role-changes',
    'perception-agent-graph-requests', 'perception-agent-objects-touched', 'perception-agent-work-items', 'perception-agent-reads-and-changes', 'perception-agent-action-decisions', 'perception-agent-risk-indicators', 'perception-agent-conditional-access-changes', 'perception-agent-policy-changes',
    'perception-api-activity', 'perception-mcp-clients', 'perception-sessions', 'perception-session-tools', 'perception-consumption', 'perception-billing-changes'
)
# Internal agent names (Global.Microsoft.Defender.<Name>) that do not read as the agent's name once split into words.
$script:InternalAgentNames = @{
    'InvestigationAgent'  = 'Attack Investigation Agent'
    'WebAppRedAgent'      = 'Web App Pen Test Agent'
    'DefenderActionAgent' = 'Web App Risk Reduction Agent'
    'IncidentPrioritizationAgent' = 'Incident Remediation Agent'
}
# Perception is billed by agent outcome. Each outcome-producing agent and the outcome one completed run of it counts as.
$script:OutcomeTypes = [ordered]@{
    'Triage Agent'                 = 'Alerts triaged'
    'Attack Investigation Agent'   = 'Investigations'
    'Detection Authoring Agent'    = 'Detection reports'
    'Threat Intelligence Agent'    = 'Threat intelligence reports'
    'Posture Prioritization Agent' = 'Posture assessments'
    'Recon Agent'                  = 'Reconnaissance runs'
}
# Queries that read tables from the connected workspace rather than Advanced Hunting's own.
$script:WorkspaceQueries = @{
    'perception-agent-conditional-access-changes' = 'AuditLogs'
    'perception-agent-policy-changes'             = 'AuditLogs and IntuneAuditLogs'
    'perception-agent-graph-requests-workspace'   = 'MicrosoftGraphActivityLogs'
}
# What Advanced Hunting answers when a table is not in the connected workspace. A union skips one missing table, but fails with
# the second message when it is left with none.
$script:MissingTablePattern = 'Failed to resolve table|source expression should be table or column'
$script:NoAuditTables = 'The AuditLogs and IntuneAuditLogs tables are not in the Microsoft Sentinel workspace connected to Defender'
# Audit operations that set up or change Perception agents.
$script:SetupOperations = @(
    'CreateCopilotAgent', 'UpdateCopilotAgent', 'DeleteCopilotAgent',
    'CreateCopilotforSecurityAgentTrigger', 'UpdateCopilotforSecurityAgentTrigger', 'DeleteCopilotforSecurityAgentTrigger',
    'CreateAssignment', 'UpdateAssignment', 'DeleteAssignment'
)
# What no API exposes, written into every manifest so a pack never implies more than it holds.
$script:NotCollected = @(
    'Session chat, task steps, and approvals: only through the Perception MCP server transcript (-Session -Transcript, or the Transcript tab in the console); the Perception portal shows them too.',
    'Prompt and response text: in no audit record; the MCP transcript holds the agents'' messages, tool requests with arguments, and tool outputs.',
    'Insights dashboards (Agent activity, AI estate and risk, Cost and usage): portal only.',
    'Changes to playbook automation rules, budgets set on the Cost & usage page, and calls to the Perception MCP server tools: no audit record found.'
)

# ---------------------------------------------------------------------------------------------
# Sign-in. The Microsoft sign-in window comes first; where it cannot be shown and a person is at the terminal, a device code.
# A failed or cancelled attempt must not cost the saved sign-in that later runs depend on.
# ---------------------------------------------------------------------------------------------
$script:SavedSignInPath = Join-Path $HOME '.mg/mg.authrecord.json'

function Get-RequiredScope {
    param([string]$Mode, [string[]]$Skip, [switch]$IncludeAudit, [switch]$AllowRun)
    $run = if ($AllowRun) { @($script:RunScope, $script:ThreatIntelScope) } else { @() }
    if ($Mode -eq 'SignIn') { return @('ThreatHunting.Read.All', 'Perception.Read.All', 'Application.Read.All', 'User.Read.All', 'AuditLog.Read.All', 'AuditLogsQuery.Read.All', $script:DefenderRolesScope, $script:IncidentScope, $script:AlertScope) + $run }
    $scopes = @('ThreatHunting.Read.All')
    # The console asks only for hunting, which every page needs; the token also carries whatever else has been consented, and the
    # Coverage page shows which sources that opens. Run mode also asks for the permission that starts sessions.
    if ($Mode -eq 'Gui') { return $scopes + $run }
    if ($Mode -eq 'Session') { return $(if ($Skip -contains 'Sessions') { $scopes } else { $scopes + 'Perception.Read.All' }) }
    if ($Skip -notcontains 'Sessions') { $scopes += 'Perception.Read.All' }
    if ($Skip -notcontains 'Identities') { $scopes += 'Application.Read.All', 'User.Read.All' }
    if ($Skip -notcontains 'SignIns' -or $Skip -notcontains 'DirectoryAudits') { $scopes += 'AuditLog.Read.All' }
    if ($IncludeAudit -and $Skip -notcontains 'Audit') { $scopes += 'AuditLogsQuery.Read.All' }
    @($scopes | Select-Object -Unique)
}

# Permissions a run can do without. When an administrator has not consented to one, sign-in is retried without it and the
# sources that need it are skipped with the reason, instead of the whole run failing.
$script:RunScope = 'Perception.Manage.All'
$script:ThreatIntelScope = 'ThreatIntelligence.Read.All'
$script:DefenderRolesScope = 'RoleManagement.Read.Defender'
$script:IncidentScope = 'SecurityIncident.Read.All'
$script:AlertScope = 'SecurityAlert.Read.All'
$script:OptionalScopes = @('Perception.Read.All', 'AuditLogsQuery.Read.All', $script:DefenderRolesScope, $script:IncidentScope, $script:AlertScope, $script:RunScope, $script:ThreatIntelScope)
$script:MissingScopes = @()

function Test-ConsentRefusal {
    param([string]$Message)
    [bool]($Message -match 'AADSTS65001|AADSTS65004|AADSTS90094|AADSTS90008|AADSTS90099|(?i)admin approval|need admin|has not consented')
}

# The requested permissions the signed-in session does not hold.
function Get-MissingScope {
    param([string[]]$Requested, [string[]]$Granted)
    @($Requested | Where-Object { $Granted -notcontains $_ })
}

# Why a source cannot run, from the permissions missing, or an empty string when it can.
function Get-ScopeSkipReason {
    param([string]$Scope)
    if ($script:MissingScopes -contains $Scope) { return "$Scope has not been consented for this sign-in. An administrator grants consent once; see Permissions in the README." }
    ''
}

# The sources to skip. pwsh -File passes "Sessions,Audit" as one word, so names are split on commas and semicolons.
function Resolve-SkipList {
    param([string[]]$Value)
    $known = @('Hunting', 'Sessions', 'Identities', 'SignIns', 'DirectoryAudits', 'Audit')
    $names = @($Value | ForEach-Object { $_ -split '\s*[,;]\s*' } | Where-Object { $_ })
    foreach ($n in $names) { if ($known -notcontains $n) { throw "-Skip takes $($known -join ', '). Got: $n" } }
    @($names | ForEach-Object { $n = $_; $known | Where-Object { $_ -eq $n } } | Select-Object -Unique)
}

function Get-SignInHelp {
    param([string]$Message)
    $first = $Message.Split("`n")[0].Trim()
    if ($Message -match '(?i)cancel') { return "Sign-in was cancelled before it finished. Run the command again and complete the Microsoft sign-in window, or add -DeviceCode. If the sign-in asked for administrator approval, a permission is not consented yet: run with -Skip Sessions, or ask an administrator to grant it. (Original error: $first)" }
    if ($Message -match 'window handle|InteractiveBrowserCredential|interactive') {
        return "There is no saved sign-in that covers the permissions this run needs, and this session cannot show a sign-in window. In a terminal on this PC, as the account that runs the tool, run: .\Perception-Operation-Console.ps1 -SignIn. (Original error: $first)"
    }
    if ($Message -match 'timed out') { return ($Message.Trim() + ' A device code must be entered within two minutes. Run .\Perception-Operation-Console.ps1 -SignIn in a terminal instead.') }
    $hint = switch -Regex ($Message) {
        'AADSTS700016' { 'The app registration named by -ClientId was not found in that tenant. Check the application (client) id and -TenantId.' }
        'AADSTS50194' { 'The app registration is single-tenant, so sign-in needs -TenantId.' }
        'AADSTS50011' { 'The app registration has no matching redirect URI. Add http://localhost under Authentication > Mobile and desktop applications.' }
        'AADSTS7000218|AADSTS70002\b' { 'Device code sign-in needs "Allow public client flows" turned on in the app registration (Authentication).' }
        'AADSTS65001|AADSTS90094|AADSTS90008' { 'A permission this run needs has not been consented to. An administrator grants consent once; see Permissions in the README.' }
    }
    if ($hint) { return "$hint (Original error: $first)" }
    $Message
}

function Get-NoWindowReason {
    if ($env:ACC_CLOUD -or "$env:AZUREPS_HOST_ENVIRONMENT" -like 'cloud-shell*') { return 'Azure Cloud Shell' }
    if ($env:SSH_CONNECTION -or $env:SSH_CLIENT -or $env:SSH_TTY) { return 'an SSH session' }
    if ($IsLinux -and -not $env:DISPLAY -and -not $env:WAYLAND_DISPLAY) { return 'a session with no desktop' }
    ''
}

function Test-SignInPromptPossible {
    [bool]([Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not ([Environment]::GetCommandLineArgs() | Where-Object { $_ -match '(?i)^-noni' }))
}

function Test-SavedSignIn { Test-Path -LiteralPath $script:SavedSignInPath }

function Resolve-TenantGuid {
    param([string]$Tenant)
    $guid = [guid]::Empty
    if ([guid]::TryParse($Tenant, [ref]$guid)) { return $guid.ToString() }
    if ($Tenant -notmatch '^[A-Za-z0-9.-]+$') { return '' }
    try {
        $issuer = (Invoke-RestMethod -Uri "https://login.microsoftonline.com/$Tenant/v2.0/.well-known/openid-configuration" -TimeoutSec 15).issuer
        if ($issuer -match '([0-9a-fA-F-]{36})') { return $Matches[1].ToLowerInvariant() }
    } catch { Write-Verbose $_.Exception.Message }
    ''
}

# The Graph module reuses the saved sign-in whatever tenant is asked for, and a saved sign-in for another tenant makes every
# request fail after the new sign-in. Before signing in to another tenant, the saved sign-in is kept beside it under its tenant
# id, and one kept earlier for the tenant asked for is put back, so moving between tenants needs no new sign-in each time.
function Select-SavedSignInForTenant {
    param([string]$Tenant)
    if (-not $Tenant -or -not (Test-SavedSignIn)) { return }
    try { $savedTenant = "$((Get-Content -LiteralPath $script:SavedSignInPath -Raw | ConvertFrom-Json).tenantId)".ToLowerInvariant() } catch { return }
    $wanted = Resolve-TenantGuid $Tenant
    if (-not $wanted -or -not $savedTenant -or $wanted -eq $savedTenant) { return }
    $folder = Split-Path -Parent $script:SavedSignInPath
    Move-Item -LiteralPath $script:SavedSignInPath -Destination (Join-Path $folder "mg.authrecord.$savedTenant.json") -Force
    $kept = Join-Path $folder "mg.authrecord.$wanted.json"
    if (Test-Path -LiteralPath $kept) { Move-Item -LiteralPath $kept -Destination $script:SavedSignInPath -Force }
    [pscustomobject]@{ From = $savedTenant; To = $wanted }
}

# After a failed sign-in to another tenant, the saved sign-ins go back to where they were.
function Undo-SavedSignInMove {
    param([object]$Move)
    if (-not $Move) { return }
    $folder = Split-Path -Parent $script:SavedSignInPath
    $earlier = Join-Path $folder "mg.authrecord.$($Move.From).json"
    if (-not (Test-Path -LiteralPath $earlier)) { return }
    if (Test-SavedSignIn) { Move-Item -LiteralPath $script:SavedSignInPath -Destination (Join-Path $folder "mg.authrecord.$($Move.To).json") -Force }
    Move-Item -LiteralPath $earlier -Destination $script:SavedSignInPath -Force
}

# A failed, cancelled or interrupted (Ctrl+C) attempt makes the Graph module delete the saved sign-in, so it is put back in finally,
# which also runs when the attempt is stopped.
function Invoke-KeepingSavedSignIn {
    param([scriptblock]$Connect)
    $saved = if (Test-Path -LiteralPath $script:SavedSignInPath) { [IO.File]::ReadAllBytes($script:SavedSignInPath) }
    try { & $Connect }
    finally {
        if ($saved -and -not (Test-Path -LiteralPath $script:SavedSignInPath)) { [IO.File]::WriteAllBytes($script:SavedSignInPath, $saved) }
    }
}

# The Graph module can reuse a saved sign-in only with the same kind of connection, so the kind is noted beside it.
function Get-SignInMethodPath { Join-Path $HOME '.mg/perception-audit.signin-method' }
function Get-SignInMethod {
    $f = Get-SignInMethodPath
    if (Test-Path -LiteralPath $f) { ([string](Get-Content -LiteralPath $f -Raw)).Trim() } else { '' }
}
function Set-SignInMethod {
    param([string]$Method)
    $f = Get-SignInMethodPath
    try {
        if ($Method -eq 'devicecode') { Set-Content -LiteralPath $f -Value 'devicecode' -Encoding ascii }
        else { Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue }
    } catch { Write-Verbose $_.Exception.Message }
}

# Entra refuses directory permissions at its common address, so a sign-in with no tenant goes to the saved session's tenant or any work account.
function Get-SignInTenant {
    param([switch]$Fresh)
    $tenant = ''
    if (-not $Fresh -and (Test-Path -LiteralPath $script:SavedSignInPath)) {
        try { $tenant = [string](Get-Content -Raw -LiteralPath $script:SavedSignInPath | ConvertFrom-Json).tenantId } catch { Write-Verbose $_.Exception.Message }
    }
    if ($tenant) { $tenant } else { 'organizations' }
}

function New-ConnectSettings {
    param([string[]]$Scopes, [string]$Tenant, [string]$Client, [switch]$SignIn)
    if ($Client -and $Client -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { throw "-ClientId must be the application (client) id of an app registration, a GUID. Got: $Client" }
    if ($Client -and -not $Tenant) { throw '-ClientId needs -TenantId: an app registration signs in through its own tenant.' }
    $connect = @{ NoWelcome = $true }
    if (-not ($Client -and $SignIn)) { $connect['Scopes'] = @($Scopes | Select-Object -Unique) }
    if ($Tenant) { $connect['TenantId'] = $Tenant }
    if ($Client) { $connect['ClientId'] = $Client }
    $connect
}

function Connect-GraphSession {
    param([hashtable]$Connect, [switch]$DeviceCode, [switch]$Fresh)
    if (-not $Connect.ContainsKey('TenantId')) { $Connect = $Connect + @{ TenantId = (Get-SignInTenant -Fresh:$Fresh) } }
    $move = Select-SavedSignInForTenant "$($Connect['TenantId'])"
    $done = $false
    try { Invoke-GraphSignIn -Connect $Connect -DeviceCode:$DeviceCode -Fresh:$Fresh; $done = $true }
    finally { if (-not $done) { Undo-SavedSignInMove $move } }
}

function Invoke-GraphSignIn {
    param([hashtable]$Connect, [switch]$DeviceCode, [switch]$Fresh)
    $person = Test-SignInPromptPossible
    $viaCode = {
        $c = $Connect.Clone(); $c['UseDeviceCode'] = $true
        if (-not (Test-SavedSignIn)) { Write-Host 'Signing in with a device code: open https://microsoft.com/devicelogin on any device and enter the code shown below. A code works for about two minutes.' -ForegroundColor Cyan }
        $tries = if ($person) { 3 } else { 1 }
        for ($try = 1; ; $try++) {
            try { Invoke-KeepingSavedSignIn { Connect-MgGraph @c }; Set-SignInMethod 'devicecode'; return }
            catch {
                $lapsed = $_.Exception.Message -match '(?i)timed out|expired|expire'
                if ($lapsed -and $try -ge $tries) { throw 'No code was entered in time. Run the command again and enter the code within two minutes, or run -SignIn where a sign-in window can open.' }
                if (-not $lapsed) { throw (Get-SignInHelp $_.Exception.Message) }
                Write-Host ('The code expired before it was used. Getting a new one... ({0})' -f $_.Exception.Message.Split("`n")[0].Trim()) -ForegroundColor Yellow
            }
        }
    }
    if ($DeviceCode) { & $viaCode; return }
    if (-not $Fresh -and (Get-SignInMethod) -eq 'devicecode' -and (-not $person -or (Get-NoWindowReason))) { & $viaCode; return }
    if ($person -and -not (Test-SavedSignIn)) { Write-Host 'Signing in: a Microsoft sign-in window should open. If nothing appears, press Ctrl+C and run again with -DeviceCode.' -ForegroundColor DarkGray }
    try { Invoke-KeepingSavedSignIn { Connect-MgGraph @Connect }; Set-SignInMethod 'window' }
    catch {
        $msg = $_.Exception.Message
        $windowProblem = $msg -match '(?i)window handle|InteractiveBrowserCredential|interactive|browser|DISPLAY|timed out|timeout'
        $declined = $msg -match '(?i)cancel|AADSTS|denied|declined'
        if ($person -and $windowProblem -and -not $declined) {
            Write-Host 'A sign-in window could not be shown here, so signing in with a device code instead.' -ForegroundColor Yellow
            & $viaCode; return
        }
        throw (Get-SignInHelp $msg)
    }
}

# ---------------------------------------------------------------------------------------------
# Is this copy the latest? GitHub is asked at most every four hours for the id of this script on main, and nothing about the tenant
# is sent. A git checkout, an unattended run, and PERCEPTION_AUDIT_NO_UPDATE_CHECK=1 skip it. The console then offers to update:
# it downloads the version main points at, checks it, and replaces its files after its window has closed.
# ---------------------------------------------------------------------------------------------
function Get-GitBlobId {
    param([string]$Path)
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $body = $latin1.GetBytes($latin1.GetString([IO.File]::ReadAllBytes($Path)).Replace("`r`n", "`n"))
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $hash = $sha.ComputeHash([byte[]]($latin1.GetBytes("blob $($body.Length)`0") + $body)) } finally { $sha.Dispose() }
    ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
}

function Get-LatestBlobId {
    param([string]$CopyId, [string]$CacheFile = $script:UpdateCheckFile)
    $idPattern = '^[0-9a-f]{40}$'
    $known = ''
    if (Test-Path -LiteralPath $CacheFile) {
        try {
            $cached = Get-Content -Raw -LiteralPath $CacheFile | ConvertFrom-Json
            if ([string]$cached.Copy -eq $CopyId) {
                if ([string]$cached.Latest -match $idPattern) { $known = [string]$cached.Latest }
                $hours = ((Get-Date).ToUniversalTime() - ([datetime]$cached.At).ToUniversalTime()).TotalHours
                if ($hours -ge 0 -and $hours -lt $(if ($known) { 4 } else { 1 })) { return $known }
            }
        } catch { Write-Verbose $_.Exception.Message }
    }
    $latest = $known
    try {
        $tree = Invoke-RestMethod -Uri $script:LatestTree -TimeoutSec 3 -Headers @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'Perception-Operation-Console' }
        $id = [string]@($tree.tree | Where-Object { $_.path -eq 'Perception-Operation-Console.ps1' })[0].sha
        if ($id -match $idPattern) { $latest = $id }
    } catch { Write-Verbose $_.Exception.Message }
    try {
        $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $CacheFile)
        @{ At = (Get-Date).ToUniversalTime().ToString('o'); Copy = $CopyId; Latest = $latest } | ConvertTo-Json | Set-Content -LiteralPath $CacheFile -Encoding utf8
    } catch { Write-Verbose $_.Exception.Message }
    $latest
}

function Test-UpdateAvailable {
    param([string]$ScriptPath = $PSCommandPath)
    try {
        if ($env:PERCEPTION_AUDIT_NO_UPDATE_CHECK -or -not $ScriptPath -or -not (Test-SignInPromptPossible)) { return $false }
        if (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $ScriptPath) '.git')) { return $false }
        $mine = Get-GitBlobId -Path $ScriptPath
        $latest = Get-LatestBlobId -CopyId $mine
        [bool]($latest -and $latest -ne $mine)
    } catch { Write-Verbose $_.Exception.Message; $false }
}

# Whether a file is the one with this id, whichever line endings it was saved with.
function Test-FileVersion {
    param([string]$Path, [string]$Id)
    if ((Get-GitBlobId -Path $Path) -eq $Id) { return $true }
    $bytes = [IO.File]::ReadAllBytes($Path)
    [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData([byte[]]([Text.Encoding]::ASCII.GetBytes("blob $($bytes.Length)`0") + $bytes))) -eq $Id
}

function Get-ShippedFingerprint {
    param([string]$Folder = $PSScriptRoot)
    $files = @(Get-ChildItem -LiteralPath (Join-Path $Folder 'queries') -Filter '*.kql' -File) + @(Get-Item -LiteralPath (Join-Path $Folder 'Start-Console.cmd'))
    $lines = [string[]]@($files | ForEach-Object { "$($_.Name.ToLowerInvariant()):$(Get-GitBlobId -Path $_.FullName)" })
    [Array]::Sort($lines, [StringComparer]::Ordinal)
    $hash = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($lines -join "`n")))
    [Convert]::ToHexString($hash).ToLowerInvariant()
}

# Why this copy cannot replace its own files. Empty when it can.
function Get-UpdateBlock {
    param([string]$ScriptPath = $script:ScriptPath)
    $folder = Split-Path -Parent $ScriptPath
    if (Test-Path -LiteralPath (Join-Path $folder '.git')) { return 'This copy is a git checkout. Update it with git pull.' }
    $probe = Join-Path $folder "update-$([guid]::NewGuid()).tmp"
    try { [IO.File]::WriteAllText($probe, ''); [IO.File]::Delete($probe) }
    catch { return "The folder $folder cannot be written to. Download the latest version from $script:LatestPage" }
    ''
}

# The version main points at: its commit and the id of every file in it. Only a version whose checks on GitHub all passed counts.
function Get-LatestVersion {
    $headers = @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'Perception-Operation-Console' }
    $commit = Invoke-RestMethod -Uri "$script:RepoApi/commits/main" -Headers $headers -TimeoutSec 20
    $sha = "$($commit.sha)"
    if ($sha -notmatch '^[0-9a-f]{40}$') { throw 'GitHub did not say which version is the latest.' }
    $checks = @((Invoke-RestMethod -Uri "$script:RepoApi/commits/$sha/check-runs" -Headers $headers -TimeoutSec 20).check_runs | Where-Object { $_.app.slug -eq 'github-actions' })
    if (-not $checks -or @($checks | Where-Object { $_.status -ne 'completed' })) { throw 'The latest version is still being checked on GitHub. Try again in a few minutes.' }
    if (@($checks | Where-Object { $_.conclusion -ne 'success' })) { throw 'The latest version did not pass its checks on GitHub, so it is not installed.' }
    $tree = Invoke-RestMethod -Uri "$script:RepoApi/git/trees/$sha`?recursive=1" -Headers $headers -TimeoutSec 20
    if ($tree.truncated) { throw 'GitHub did not list every file of the latest version.' }
    $files = @($tree.tree | Where-Object { $_.type -eq 'blob' })
    foreach ($f in $files) {
        if ("$($f.path)" -notmatch '^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$' -or "$($f.path)" -match '(^|/)\.\.?(/|$)|^\.git/' -or $f.mode -notin '100644', '100755' -or "$($f.sha)" -notmatch '^[0-9a-f]{40}$') { throw "The latest version holds a file that cannot be installed: $($f.path)" }
    }
    foreach ($name in 'Perception-Operation-Console.ps1', 'Start-Console.cmd', 'CHANGELOG.md') { if ($files.path -cnotcontains $name) { throw "The latest version has no $name." } }
    [pscustomobject]@{ Commit = $sha; Date = "$(ConvertTo-UtcText $commit.commit.committer.date)".Substring(0, 10); Files = @($files | ForEach-Object { [pscustomobject]@{ Path = "$($_.path)"; Id = "$($_.sha)" } }) }
}

# The bytes of each file of a version, from the ZIP of its commit. Each is checked against the id the commit gives it.
function Expand-VersionArchive {
    param([string]$Path, [object]$Version, [string]$Folder)
    $archive = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $entries = @{}
        foreach ($e in $archive.Entries) { $name = $e.FullName -replace '^[^/]+/', ''; if ($name -and -not $name.EndsWith('/')) { $entries[$name] = $e } }
        foreach ($f in $Version.Files) {
            $entry = $entries[$f.Path]
            if (-not $entry -or $entry.Length -gt 50MB) { throw "The download is not complete: $($f.Path)" }
            $memory = [IO.MemoryStream]::new(); $stream = $entry.Open()
            try { $stream.CopyTo($memory) } finally { $stream.Dispose() }
            $bytes = $memory.ToArray()
            $id = [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData([byte[]]([Text.Encoding]::ASCII.GetBytes("blob $($bytes.Length)`0") + $bytes))).ToLowerInvariant()
            if ($id -ne $f.Id) { throw "The download does not match the version on GitHub: $($f.Path)" }
            $target = Join-Path $Folder $f.Path
            $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target)
            [IO.File]::WriteAllBytes($target, $bytes)
        }
    } finally { $archive.Dispose() }
}

# What the new changelog says that this copy's does not, as plain text.
function Get-ChangelogNews {
    param([string]$Old, [string]$New)
    $known = [Collections.Generic.HashSet[string]]::new([string[]]@($Old -split '\r?\n' | ForEach-Object { $_.Trim() }))
    $date = ''; $section = ''; $shown = ''
    $lines = foreach ($line in @($New -split '\r?\n')) {
        if ($line -match '^## (.+)$') { $date = $Matches[1]; $section = '' }
        elseif ($line -match '^### (.+)$') { $section = $Matches[1] }
        elseif ($date -and $line -match '^- ' -and -not $known.Contains($line.Trim())) {
            $heading = (@($date, $section) | Where-Object { $_ }) -join ' - '
            if ($heading -ne $shown) { if ($shown) { '' }; $heading; $shown = $heading }
            $line -replace '\*\*|`', ''
        }
    }
    @($lines) -join "`n"
}

# Download and check the latest version. Nothing in the tool's folder changes here.
function Get-UpdatePackage {
    param([string]$ScriptPath = $script:ScriptPath)
    $version = Get-LatestVersion
    $toolFolder = Split-Path -Parent $ScriptPath
    $changed = @($version.Files | Where-Object { $mine = Join-Path $toolFolder $_.Path; -not (Test-Path -LiteralPath $mine) -or -not (Test-FileVersion -Path $mine -Id $_.Id) })
    $staging = Join-Path $script:DataRoot 'update'
    if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
    $folder = Join-Path $staging $version.Commit
    $null = New-Item -ItemType Directory -Force -Path $folder
    $zip = Join-Path $folder 'version.zip'
    Invoke-WebRequest -Uri "$script:RepoUrl/archive/$($version.Commit).zip" -OutFile $zip -TimeoutSec 60 -Headers @{ 'User-Agent' = 'Perception-Operation-Console' }
    $files = Join-Path $folder 'files'
    Expand-VersionArchive -Path $zip -Version $version -Folder $files
    Remove-Item -LiteralPath $zip
    $problems = $null
    $null = [Management.Automation.Language.Parser]::ParseFile((Join-Path $files 'Perception-Operation-Console.ps1'), [ref]$null, [ref]$problems)
    if ($problems) { throw 'The latest version cannot be read by PowerShell, so it is not installed.' }
    $log = Join-Path $toolFolder 'CHANGELOG.md'
    $news = Get-ChangelogNews -Old $(if (Test-Path -LiteralPath $log) { Get-Content -Raw -LiteralPath $log }) -New (Get-Content -Raw -LiteralPath (Join-Path $files 'CHANGELOG.md'))
    [pscustomobject]@{ Commit = $version.Commit; Date = $version.Date; Folder = $files; Changed = @($changed | ForEach-Object Path); News = $news }
}

# Put a checked version in place. The files it replaces are copied to previous-version in the data folder first, and are put back
# if any file cannot be written. Files the version does not have, such as a rate card, stay.
function Install-UpdatePackage {
    param([object]$Package, [string]$ScriptPath = $script:ScriptPath)
    $toolFolder = Split-Path -Parent $ScriptPath
    $backup = Join-Path $script:DataRoot 'previous-version'
    if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Recurse -Force }
    $null = New-Item -ItemType Directory -Force -Path $backup
    # The script goes last: until then this copy still counts as the older one.
    $paths = @($Package.Changed | Sort-Object { $_ -eq 'Perception-Operation-Console.ps1' })
    foreach ($path in $paths) {
        $mine = Join-Path $toolFolder $path
        if (-not (Test-Path -LiteralPath $mine)) { continue }
        $copy = Join-Path $backup $path
        $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $copy)
        Copy-Item -LiteralPath $mine -Destination $copy
    }
    $written = [Collections.Generic.List[string]]::new()
    try {
        foreach ($path in $paths) {
            $mine = Join-Path $toolFolder $path
            $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $mine)
            $written.Add($path)
            [IO.File]::Copy((Join-Path $Package.Folder $path), $mine, $true)
        }
    } catch {
        $reason = $_.Exception.Message
        $left = [Collections.Generic.List[string]]::new()
        foreach ($path in $written) {
            $mine = Join-Path $toolFolder $path; $copy = Join-Path $backup $path
            try { if (Test-Path -LiteralPath $copy) { [IO.File]::Copy($copy, $mine, $true) } elseif (Test-Path -LiteralPath $mine) { [IO.File]::Delete($mine) } }
            catch { if (-not (Test-Path -LiteralPath $copy) -or -not (Test-Path -LiteralPath $mine) -or (Get-FileHash -LiteralPath $copy).Hash -ne (Get-FileHash -LiteralPath $mine).Hash) { $left.Add($path) } }
        }
        if ($left.Count) { throw "The update could not be installed: $reason These files could not be put back; copy them from ${backup}: $($left -join ', ')" }
        throw "The update could not be installed, and the earlier files were put back: $reason"
    }
}

# Other consoles started from this folder. Each background task reads the script again, so replacing it under an open console
# would mix two versions. The processes this one was started from, such as the console before an update, do not count.
function Get-OtherConsole {
    param([string]$ScriptPath = $script:ScriptPath)
    $all = @(Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name, CommandLine)
    $byId = @{}; foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }
    $own = [Collections.Generic.HashSet[int]]::new(); $id = $PID
    while ($id -and $byId.ContainsKey([int]$id) -and $own.Add([int]$id)) { $id = $byId[[int]$id].ParentProcessId }
    # A console started with a relative path does not say which folder it runs from, so it counts.
    $name = [regex]::Escape((Split-Path -Leaf $ScriptPath))
    @($all | Where-Object {
            $line = "$($_.CommandLine)"
            $_.Name -eq 'pwsh.exe' -and $line -match '\s-Gui\b' -and -not $own.Contains([int]$_.ProcessId) -and
            ($line.IndexOf($ScriptPath, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $line -match "(?i)(^|[\s`"'])(\.{1,2}[\\/][^`"':]*)?$name")
        })
}

function Get-RestartArgument {
    param([Collections.IDictionary]$Parameters)
    foreach ($name in @($Parameters.Keys | Sort-Object)) {
        $value = $Parameters[$name]
        if ($value -is [switch] -or $value -is [bool]) { if ($value) { "-$name" } } elseif ("$value") { "-$name"; "$value" }
    }
}

# Install a checked version and open the console again in the same terminal, with the parameters it was started with.
function Complete-ConsoleUpdate {
    param([object]$Package, [Collections.IDictionary]$Parameters, [string]$ScriptPath = $script:ScriptPath)
    Install-UpdatePackage -Package $Package -ScriptPath $ScriptPath
    Remove-Item -LiteralPath (Join-Path $script:DataRoot 'update') -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Updated to the version of $($Package.Date). The files it replaced are in $(Join-Path $script:DataRoot 'previous-version')." -ForegroundColor Green
    $env:PERCEPTION_UPDATED = $Package.Date
    try { & (Get-Process -Id $PID).Path -NoProfile -STA -File $ScriptPath @(Get-RestartArgument $Parameters) | Out-Host }
    finally { $env:PERCEPTION_UPDATED = $null }
}

# With automatic updates chosen, update before signing in. A version that cannot be fetched or checked leaves this copy as it is.
function Invoke-AutomaticUpdate {
    param([Collections.IDictionary]$Parameters, [string]$ScriptPath = $script:ScriptPath)
    if (-not (Get-ConsoleSetting)['AutoUpdate'] -or $env:PERCEPTION_UPDATED -or (Get-UpdateBlock -ScriptPath $ScriptPath)) { return $false }
    try {
        if (@(Get-OtherConsole -ScriptPath $ScriptPath)) { throw 'Another console from this folder is open. Close it first.' }
        Write-Host 'Updating to the latest version...' -ForegroundColor Cyan
        $package = Get-UpdatePackage -ScriptPath $ScriptPath
        if (-not $package.Changed) { return $false }
    } catch { Write-Host "Not updated: $($_.Exception.Message)" -ForegroundColor Yellow; return $false }
    try { Complete-ConsoleUpdate -Package $package -Parameters $Parameters -ScriptPath $ScriptPath } catch { Write-Host $_.Exception.Message -ForegroundColor Yellow; return $false }
    $true
}

# ---------------------------------------------------------------------------------------------
# Graph
# ---------------------------------------------------------------------------------------------
function Wait-Responsive {
    param([double]$Seconds)
    Start-Sleep -Milliseconds ([int]($Seconds * 1000))
}

# The part of a failed Graph call worth reading: the service's own code and message, and the request.
function Format-GraphError {
    param([string]$Summary, [string]$Detail)
    $request = if ($Detail -match '^\s*(GET|POST|PATCH|PUT|DELETE)\s+https://graph\.microsoft\.com(\S+)') { "$($Matches[1]) $($Matches[2])" } else { '' }
    $service = ''
    $found = [regex]::Match($Detail, '\{\s*"error"')
    if ($found.Success) {
        try {
            $e = ($Detail.Substring($found.Index) | ConvertFrom-Json).error
            if ($e) { $service = (@($e.code, $e.message | Where-Object { $_ }) -join ': ') }
        } catch { Write-Verbose $_.Exception.Message }
    }
    $text = if ($service) { "$Summary | $service" } else { $Summary }
    if ($request) { $text += " [$request]" }
    $text
}

# A Graph call, retried on throttling (429) and transient 5xx with the service's delay. The console's background work has no
# Graph module session, so it is given the signed-in user's token and calls Graph directly.
# The console's background work gets its Graph token from the window, which renews it there while the work runs.
function Get-BackgroundToken { if ($script:TokenBox) { "$($script:TokenBox.Token)" } else { "$script:AccessToken" } }

function Invoke-Graph {
    param([string]$Method = 'GET', [string]$Uri, [object]$Body, [switch]$Once)
    $call = @{ Method = $Method; Uri = $Uri; OutputType = 'PSObject' }
    if ($null -ne $Body) { $call['Body'] = ($Body | ConvertTo-Json -Depth 8); $call['ContentType'] = 'application/json' }
    for ($attempt = 1; ; $attempt++) {
        try {
            $bearer = Get-BackgroundToken
            if ($bearer) {
                $rest = @{ Method = $Method; Uri = $Uri; Headers = @{ Authorization = "Bearer $bearer" }; TimeoutSec = 300 }
                if ($call.ContainsKey('Body')) { $rest['Body'] = $call['Body']; $rest['ContentType'] = 'application/json' }
                return Invoke-RestMethod @rest
            }
            return Invoke-MgGraphRequest @call
        }
        catch {
            $resp = $_.Exception.Response
            $code = if ($resp -and $resp.StatusCode) { [int]$resp.StatusCode } else { 0 }
            $detail = "$($_.ErrorDetails.Message)"
            if ($Once -or $code -notin 429, 502, 503, 504 -or $attempt -ge 5) {
                if ($detail) { throw (Format-GraphError -Summary $_.Exception.Message -Detail ($detail -replace '\r?\n', ' ').Trim()) }
                throw
            }
            $wait = [Math]::Pow(2, $attempt) * 5
            try { if ($resp.Headers.RetryAfter.Delta) { $wait = [Math]::Max($wait, $resp.Headers.RetryAfter.Delta.TotalSeconds) } } catch { Write-Verbose $_.Exception.Message }
            Write-Warning ("HTTP {0}; retrying in {1:N0}s (attempt {2}/5)." -f $code, $wait, $attempt)
            Wait-Responsive $wait
        }
    }
}

function Get-GraphAll {
    param([string]$Uri, [int]$Max = 0)
    $n = 0
    do {
        $page = Invoke-Graph -Uri $Uri
        foreach ($v in @($page.value)) { if ($null -ne $v) { $v; $n++ } }
        $Uri = if ($Max -and $n -ge $Max) { '' } else { [string]$page.'@odata.nextLink' }
    } while ($Uri)
}

# ---------------------------------------------------------------------------------------------
# Queries
# ---------------------------------------------------------------------------------------------
function Get-QueryText {
    param([string]$Name, [string]$Directory = $script:QueryDir)
    $path = Join-Path $Directory "$Name.kql"
    if (-not (Test-Path -LiteralPath $path)) { throw "The query $Name.kql is not in $Directory." }
    Get-Content -Raw -LiteralPath $path
}

# Set a query parameter: the value of its "let <name> = ...;" line. A string is quoted; a timespan such as 7d is written as is.
function Set-KqlParameter {
    param([string]$Text, [string]$Name, [object]$Value)
    $pattern = '(?m)^let ' + [regex]::Escape($Name) + ' = [^;\r\n]*;'
    if ($Text -notmatch $pattern) { return $Text }
    $literal = if ($Value -is [bool]) { $Value.ToString().ToLowerInvariant() }
               elseif ("$Value" -match '^\d+[dhm]$') { "$Value" }
               else { '"' + ("$Value" -replace '\\', '\\' -replace '"', '\"') + '"' }
    [regex]::Replace($Text, $pattern, { param($m) "let $Name = $literal;" }, 'None')
}

# The timespan given to the API caps every table the query reads, lookups included: a two-day timespan hides agent users whose
# last IdentityInfo snapshot is older. So the API always gets the 30 days Advanced Hunting keeps, and the query's own window
# parameter sets the period of the results.
function Invoke-HuntingQuery {
    param([string]$Text)
    $response = Invoke-Graph -Method POST -Uri "$script:GraphV1/security/runHuntingQuery" -Body @{ Query = $Text; Timespan = 'P30D' }
    @($response.results)
}

# A time as ISO 8601 UTC, so a pack reads the same in every culture. Graph times carry no zone once parsed, and they are UTC.
function ConvertTo-UtcText {
    param([object]$Value)
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture) }
    $t = [datetime]$Value
    if ($t.Kind -eq [DateTimeKind]::Unspecified) { $t = [datetime]::SpecifyKind($t, [DateTimeKind]::Utc) }
    $t.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
}

# Objects and lists in a row become JSON, and times ISO 8601 UTC, so every row fits a CSV.
function ConvertTo-FlatRow {
    param([object]$Row)
    $flat = [ordered]@{}
    foreach ($p in $Row.PSObject.Properties) {
        if ($p.Name -like '*@odata.type') { continue }
        $v = $p.Value
        $flat[$p.Name] = if ($null -eq $v) { '' } elseif ($v -is [datetime] -or $v -is [datetimeoffset]) { ConvertTo-UtcText $v } elseif ($v -is [string] -or $v -is [ValueType]) { $v } else { ConvertTo-Json -InputObject $v -Compress -Depth 12 }
    }
    [pscustomobject]$flat
}

function Get-HuntingFailureText {
    param([string]$Name, [string]$Message)
    if ($Message.StartsWith("$script:NoAuditTables, and")) { return $Message }
    if ($script:WorkspaceQueries.ContainsKey($Name) -and $Message -match 'AuditLogs|IntuneAuditLogs|MicrosoftGraphActivityLogs|Failed to resolve table|source expression should be table or column') {
        $tables = $script:WorkspaceQueries[$Name]
        if ($tables -match ' and ') { return "The $tables tables are not in the Microsoft Sentinel workspace connected to Defender. Send them there to see this source." }
        return "The $tables table is not in the Microsoft Sentinel workspace connected to Defender. Send it there to see this source."
    }
    $Message
}

# ---------------------------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------------------------
# A cell that starts with =, +, - or @ is written with a leading apostrophe, so tenant text cannot run as a formula in Excel.
function Protect-CsvCell {
    param([object]$Value)
    if ($Value -is [string] -and $Value -match '^[=+\-@\t\r]' -and $Value -notmatch '^-?\d+(\.\d+)?$' -and $Value -ne '-') { return "'$Value" }
    $Value
}

function ConvertTo-CsvRows {
    param([object[]]$Rows)
    $columns = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($r in $Rows) { foreach ($prop in $r.PSObject.Properties) { if ($seen.Add($prop.Name)) { $columns.Add($prop.Name) } } }
    foreach ($r in $Rows) {
        $o = [ordered]@{}
        foreach ($c in $columns) {
            $v = $r.$c
            $o[$c] = if ($v -is [datetime] -or $v -is [datetimeoffset]) { ConvertTo-UtcText $v } else { Protect-CsvCell $v }
        }
        [pscustomobject]$o
    }
}

function Export-Rows {
    param([object[]]$Rows, [string]$Path)
    if ($Path -match '\.json$') { ConvertTo-Json -InputObject @($Rows) -Depth 8 | Set-Content -LiteralPath $Path -Encoding utf8 }
    else { ConvertTo-CsvRows @($Rows) | Export-Csv -LiteralPath $Path -Encoding utf8 }
}

$script:Sources = New-Object 'System.Collections.Generic.List[object]'

# Record one source in the pack: write its rows, and note what was asked, how many rows came back, and why it failed or was skipped.
function Write-Source {
    param([string]$Source, [string]$File, [object[]]$Rows, [datetime]$Started, [string]$Request, [string]$ErrorText = '', [string]$Status = '')
    $list = @($Rows | Where-Object { $null -ne $_ })
    if ($File -and $list.Count -gt 0) { Export-Rows -Rows $list -Path (Join-Path $script:PackDir $File) }
    $state = if ($Status) { $Status } elseif ($ErrorText) { 'failed' } else { 'ok' }
    $script:Sources.Add([pscustomobject]@{
        Source  = $Source
        File    = if ($File -and $list.Count -gt 0) { $File } else { '' }
        Rows    = $list.Count
        Status  = $state
        Seconds = [int]((Get-Date) - $Started).TotalSeconds
        Request = $Request
        Error   = $ErrorText
    })
    $colour = switch ($state) { 'ok' { 'Gray' } 'failed' { 'Red' } default { 'Yellow' } }
    Write-Host ('{0,-54} {1,-8} {2,7} rows  {3}' -f $Source, $state, $list.Count, $ErrorText) -ForegroundColor $colour
}

$script:Extensions = @{ 'text/markdown' = '.md'; 'text/plain' = '.txt'; 'text/html' = '.html'; 'text/csv' = '.csv'; 'application/json' = '.json'; 'application/pdf' = '.pdf'; 'image/png' = '.png'; 'image/svg+xml' = '.svg' }

# Session output content can come back as application/octet-stream, so the bytes decide when the header does not.
function Get-OutputExtension {
    param([byte[]]$Bytes, [string]$Type)
    if ($script:Extensions.ContainsKey($Type)) { return $script:Extensions[$Type] }
    if ($Bytes.Length -ge 4) {
        $head = [Text.Encoding]::ASCII.GetString($Bytes, 0, 4)
        if ($head -eq '%PDF') { return '.pdf' }
        if ($head.StartsWith('PK')) { return '.zip' }
        if ($Bytes[0] -eq 0x89 -and $head.Substring(1, 3) -eq 'PNG') { return '.png' }
    }
    if ($Bytes -contains 0) { return '.bin' }
    try { $text = [Text.UTF8Encoding]::new($false, $true).GetString($Bytes).TrimStart([char]0xFEFF).Trim() } catch { return '.bin' }
    if ($text -match '^[\[{]') { try { $null = $text | ConvertFrom-Json -ErrorAction Stop; return '.json' } catch { Write-Verbose 'Not JSON.' } }
    if ($text -match '^<(!doctype html|html)') { return '.html' }
    if ($text -match '(?m)^(#{1,6} |\|.*\||```|[-*] )') { return '.md' }
    '.txt'
}

function Read-SessionOutput {
    param([string]$Uri)
    $bearer = Get-BackgroundToken
    if ($bearer) {
        $response = Invoke-WebRequest -Method GET -Uri $Uri -Headers @{ Authorization = "Bearer $bearer" } -TimeoutSec 300
        $type = ("$($response.Headers['Content-Type'])" -split ';')[0].Trim()
        $bytes = [byte[]]$response.RawContentStream.ToArray()
    } else {
        $response = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType HttpResponseMessage
        $type = "$($response.Content.Headers.ContentType.MediaType)"
        $bytes = [byte[]]$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
    }
    [pscustomobject]@{ ContentType = $type; Bytes = $bytes }
}

function Save-SessionOutput {
    param([string]$Uri, [string]$Folder, [string]$BaseName)
    $null = New-Item -ItemType Directory -Force -Path $Folder
    $content = Read-SessionOutput -Uri $Uri
    $path = Join-Path $Folder ($BaseName + (Get-OutputExtension -Bytes $content.Bytes -Type $content.ContentType))
    [IO.File]::WriteAllBytes($path, $content.Bytes)
    [pscustomobject]@{ Path = $path; ContentType = $content.ContentType; Bytes = $content.Bytes.Length }
}

# Every file in the pack with its SHA-256, so a reader can show the evidence has not changed since it was collected.
function Get-PackFiles {
    param([string]$Folder)
    $rootLength = (Resolve-Path -LiteralPath $Folder).Path.TrimEnd('\', '/').Length + 1
    Get-ChildItem -LiteralPath $Folder -Recurse -File | Where-Object { $_.Name -ne 'manifest.json' } | Sort-Object FullName | ForEach-Object {
        [pscustomobject]@{ Path = $_.FullName.Substring($rootLength).Replace('\', '/'); Bytes = $_.Length; Sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
    }
}

function New-Manifest {
    param([string]$Mode, [hashtable]$Parameters, [datetime]$Started, [object]$Context, [object[]]$Sources, [object[]]$Files)
    [ordered]@{
        tool         = $script:ToolName
        version      = if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) { (Get-GitBlobId -Path $PSCommandPath).Substring(0, 12) } else { '' }
        mode         = $Mode
        startedUtc   = $Started.ToUniversalTime().ToString('o')
        finishedUtc  = (Get-Date).ToUniversalTime().ToString('o')
        account      = if ($Context) { [string]$Context.Account } else { '' }
        tenantId     = if ($Context) { [string]$Context.TenantId } else { '' }
        parameters   = $Parameters
        sources      = @($Sources)
        files        = @($Files)
        notCollected = $script:NotCollected
    }
}

# ---------------------------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------------------------
function Invoke-HuntingSource {
    param([string]$Name, [int]$Days, [hashtable]$Parameters = @{}, [string]$File = "hunting-$Name.csv", [scriptblock]$Filter)
    $started = Get-Date
    try {
        if ($Name -eq 'perception-agent-policy-changes') {
            $rows = @(Invoke-PolicyChangeQuery -Name $Name -Parameters (@{ window = "${Days}d" } + $Parameters))
            if ($script:PolicyChangeNote) {
                if ($Filter) { $rows = @($rows | Where-Object $Filter) }
                Write-Source -Source "Hunting: $Name" -File $File -Rows $rows -Started $started -Request "GET /v1.0/auditLogs/directoryAudits by each agent, $Days days" -ErrorText $script:PolicyChangeNote -Status 'partial'
                return $rows
            }
        } else {
            $text = Get-QueryText $Name
            $text = Set-KqlParameter -Text $text -Name 'window' -Value "${Days}d"
            foreach ($k in $Parameters.Keys) { $text = Set-KqlParameter -Text $text -Name $k -Value $Parameters[$k] }
            $rows = Invoke-HuntingQuery -Text $text
        }
        if ($Filter) { $rows = @($rows | Where-Object $Filter) }
        Write-Source -Source "Hunting: $Name" -File $File -Rows @($rows | ForEach-Object { ConvertTo-FlatRow $_ }) -Started $started -Request "runHuntingQuery $Name.kql, $Days days"
        return $rows
    } catch {
        $message = "$($_.Exception.Message)"
        Write-Source -Source "Hunting: $Name" -File '' -Rows @() -Started $started -Request "runHuntingQuery $Name.kql, $Days days" -ErrorText (Get-HuntingFailureText -Name $Name -Message $message)
        return @()
    }
}

# Session inputs as text. The Web App Pen Test Agent takes sign-in details and custom request headers as inputs, so those kinds,
# and any value that reads like a credential, are masked: an evidence pack must not carry the application's secrets.
$script:MaskedInputKinds = @('authentication', 'customHeader')
$script:CredentialPattern = '(?i)(password|passwd|pwd|secret|token|api[-_ ]?key|authorization|bearer|cookie|session[-_ ]?id)\s*["'']?\s*[:=]|\bbearer\s+\S'

function Format-SessionInput {
    param([object[]]$Inputs)
    @($Inputs | Where-Object { $null -ne $_ } | ForEach-Object {
        # The display name can repeat the value, so it is left out as well.
        if ($script:MaskedInputKinds -contains "$($_.kind)" -or "$($_.displayName) $($_.value)" -match $script:CredentialPattern) { "$($_.kind)=[masked]" }
        elseif ($_.displayName) { "$($_.kind)=$($_.value) ($($_.displayName))" } else { "$($_.kind)=$($_.value)" }
    }) -join '; '
}

function ConvertTo-SessionRow {
    param([object]$SessionRecord, [object[]]$Runs, [object[]]$Inputs, [int]$OutputCount)
    $by = $SessionRecord.initiatedBy
    [pscustomobject]@{
        CreatedDateTime      = $SessionRecord.createdDateTime
        LastModifiedDateTime = $SessionRecord.lastModifiedDateTime
        SessionId            = $SessionRecord.id
        SessionName          = $SessionRecord.displayName
        Status               = $SessionRecord.status
        StatusDetail         = $SessionRecord.statusDetail
        InitiatedByUserId    = $by.user.id
        InitiatedByUser      = $by.user.displayName
        InitiatedByAppId     = $by.application.id
        InitiatedByApp       = $by.application.displayName
        InitiatedByAgentId   = $by.agent.id
        InitiatedByAgent     = Get-AgentDisplayName $by.agent.displayName
        Agents               = (@($Runs | ForEach-Object { Get-AgentDisplayName $_.agent.displayName } | Select-Object -Unique) -join '; ')
        Inputs               = Format-SessionInput $Inputs
        Outputs              = $OutputCount
        Tags                 = (@($SessionRecord.tags) -join '; ')
    }
}

function ConvertTo-AgentRunRow {
    param([string]$SessionId, [object]$Run)
    [pscustomobject]@{
        SessionId          = $SessionId
        RunId              = $Run.id
        AgentName          = Get-AgentDisplayName $Run.agent.displayName
        AgentApplicationId = $Run.agent.applicationId
        AgentDefinition    = $Run.agent.definitionName
        Status             = $Run.status
        StatusDetail       = $Run.statusDetail
        CreatedDateTime    = $Run.createdDateTime
        StartedDateTime    = $Run.startedDateTime
        CompletedDateTime  = $Run.completedDateTime
        DurationMs         = $Run.durationInMilliseconds
        InitiatedByUserId  = $Run.initiatedBy.user.id
        InitiatedByAppId   = $Run.initiatedBy.application.id
        InitiatedByAgentId = $Run.initiatedBy.agent.id
        FailureInfo        = if ($Run.failureInfo) { $Run.failureInfo | ConvertTo-Json -Compress -Depth 6 } else { '' }
    }
}

# One session's inputs, agent runs and outputs, with the output files saved when asked.
function Get-SessionDetail {
    param([object]$SessionRecord, [switch]$Download, [string]$Folder)
    $base = "$script:GraphBeta/security/agenticSecurity/sessions/$($SessionRecord.id)"
    $errors = @(); $runs = @(); $inputs = @(); $outputs = @()
    try { $runs = @(Get-GraphAll "$base/agentRuns") } catch { $errors += "agent runs: $($_.Exception.Message)" }
    try { $inputs = @(Get-GraphAll "$base/inputs") } catch { $errors += "inputs: $($_.Exception.Message)" }
    try { $outputs = @(Get-GraphAll "$base/outputs") } catch { $errors += "outputs: $($_.Exception.Message)" }
    $outputRows = @()
    $n = 0
    foreach ($o in $outputs) {
        $n++
        $saved = $null
        if ($Download) {
            try { $saved = Save-SessionOutput -Uri "$base/outputs/$($o.id)/content" -Folder (Join-Path $Folder $SessionRecord.id) -BaseName ('{0:D2}-{1}' -f $n, $o.kind) }
            catch { $errors += "output ${n}: $($_.Exception.Message)" }
        }
        $outputRows += [pscustomobject]@{
            SessionId   = $SessionRecord.id
            Number      = $n
            Kind        = $o.kind
            OutputId    = $o.id
            ContentType = if ($saved) { $saved.ContentType } else { '' }
            Bytes       = if ($saved) { $saved.Bytes } else { '' }
            SavedAs     = if ($saved) { Split-Path -Leaf $saved.Path } else { '' }
        }
    }
    [pscustomobject]@{
        Row     = ConvertTo-SessionRow -SessionRecord $SessionRecord -Runs $runs -Inputs $inputs -OutputCount $outputs.Count
        Runs    = @($runs | ForEach-Object { ConvertTo-AgentRunRow -SessionId $SessionRecord.id -Run $_ })
        RawRuns = $runs
        Outputs = $outputRows
        Errors  = $errors
    }
}

function Join-Names {
    param([object[]]$Objects)
    (@($Objects) | ForEach-Object { if ($_.userPrincipalName) { $_.userPrincipalName } else { $_.displayName } }) -join '; '
}

function Get-AgentIdentityRow {
    param([object]$Agent)
    $errors = @(); $sp = $null; $owners = ''; $spSponsors = ''; $user = $null; $userSponsors = ''
    if ($Agent.EntraAgentID) {
        try { $sp = Invoke-Graph -Uri "$script:GraphBeta/servicePrincipals(appId='$($Agent.EntraAgentID)')" }
        catch {
            try { $sp = Invoke-Graph -Uri "$script:GraphBeta/servicePrincipals/$($Agent.EntraAgentID)" } catch { $errors += "identity: $($_.Exception.Message)" }
        }
        if ($sp) {
            try { $owners = Join-Names @(Get-GraphAll "$script:GraphBeta/servicePrincipals/$($sp.id)/owners") } catch { $errors += "owners: $($_.Exception.Message)" }
            try { $spSponsors = Join-Names @(Get-GraphAll "$script:GraphBeta/servicePrincipals/$($sp.id)/microsoft.graph.agentIdentity/sponsors") } catch { $errors += "identity sponsors: $($_.Exception.Message)" }
        }
    }
    if ($Agent.AgentUserId) {
        try { $user = Invoke-Graph -Uri "$script:GraphBeta/users/$($Agent.AgentUserId)?`$select=id,displayName,userPrincipalName,accountEnabled,createdDateTime" } catch { $errors += "agent user: $($_.Exception.Message)" }
        try { $userSponsors = Join-Names @(Get-GraphAll "$script:GraphBeta/users/$($Agent.AgentUserId)/sponsors") } catch { $errors += "user sponsors: $($_.Exception.Message)" }
    }
    [pscustomobject]@{
        AgentName         = $Agent.AgentName
        PerceptionAgentId = $Agent.PerceptionAgentId
        EntraAgentID      = $Agent.EntraAgentID
        IdentityObjectId  = if ($sp) { $sp.id } else { '' }
        IdentityName      = if ($sp) { $sp.displayName } else { '' }
        IdentityType      = if ($sp) { $sp.servicePrincipalType } else { '' }
        IdentityEnabled   = if ($sp) { $sp.accountEnabled } else { '' }
        IdentityCreated   = if ($sp) { $sp.createdDateTime } else { '' }
        IdentityOwners    = $owners
        IdentitySponsors  = $spSponsors
        EntraBlueprintID  = $Agent.EntraBlueprintID
        AgentUserId       = $Agent.AgentUserId
        AgentUserUpn      = if ($user) { $user.userPrincipalName } else { '' }
        AgentUserName     = if ($user) { $user.displayName } else { '' }
        AgentUserEnabled  = if ($user) { $user.accountEnabled } else { '' }
        AgentUserCreated  = if ($user) { $user.createdDateTime } else { '' }
        AgentUserSponsors = $userSponsors
        Errors            = $errors -join ' | '
    }
}

function Get-AgentSignInRows {
    param([object]$Agent, [string]$Since, [int]$Max)
    $targets = @()
    if ($Agent.AgentUserId) { $targets += @{ Kind = 'Agent user'; Filter = "userId eq '$($Agent.AgentUserId)' and signInEventTypes/any(t: t eq 'nonInteractiveUser')" } }
    if ($Agent.EntraAgentID) { $targets += @{ Kind = 'Agent identity'; Filter = "appId eq '$($Agent.EntraAgentID)' and signInEventTypes/any(t: t eq 'servicePrincipal')" } }
    foreach ($t in $targets) {
        $filter = [uri]::EscapeDataString("createdDateTime ge $Since and $($t.Filter)")
        foreach ($s in (Get-GraphAll -Uri "$script:GraphBeta/auditLogs/signIns?`$filter=$filter&`$top=1000" -Max $Max)) {
            [pscustomobject]@{
                CreatedDateTime   = $s.createdDateTime
                AgentName         = $Agent.AgentName
                SignInAs          = $t.Kind
                Account           = if ($s.userPrincipalName) { $s.userPrincipalName } else { $s.servicePrincipalName }
                ClientApp         = $s.appDisplayName
                ClientAppId       = $s.appId
                Resource          = $s.resourceDisplayName
                ResourceId        = $s.resourceId
                IpAddress         = $s.ipAddress
                ErrorCode         = $s.status.errorCode
                FailureReason     = $s.status.failureReason
                ConditionalAccess = $s.conditionalAccessStatus
                EventTypes        = (@($s.signInEventTypes) -join ', ')
                CorrelationId     = $s.correlationId
                SignInId          = $s.id
            }
        }
    }
}

function Get-AgentDirectoryAuditRows {
    param([object]$Agent, [string]$Since)
    foreach ($id in @($Agent.EntraAgentID, $Agent.AgentUserId) | Where-Object { $_ }) {
        $filter = [uri]::EscapeDataString("activityDateTime ge $Since and targetResources/any(t: t/id eq '$id')")
        foreach ($e in (Get-GraphAll "$script:GraphV1/auditLogs/directoryAudits?`$filter=$filter")) {
            [pscustomobject]@{
                ActivityDateTime  = $e.activityDateTime
                AgentName         = $Agent.AgentName
                TargetId          = $id
                Activity          = $e.activityDisplayName
                Category          = $e.category
                Result            = $e.result
                InitiatedByUser   = $e.initiatedBy.user.userPrincipalName
                InitiatedByApp    = $e.initiatedBy.app.displayName
                TargetResources   = ($e.targetResources | ConvertTo-Json -Compress -Depth 8)
                AdditionalDetails = ($e.additionalDetails | ConvertTo-Json -Compress -Depth 6)
                AuditId           = $e.id
            }
        }
    }
}

function Get-AuditField {
    param([object]$Data, [string[]]$Names)
    if ($null -eq $Data) { return '' }
    foreach ($n in $Names) {
        $p = $Data.PSObject.Properties[$n]
        if ($p -and $null -ne $p.Value -and "$($p.Value)" -ne '') { return $p.Value }
    }
    ''
}

# A Purview audit search: create it, wait for it, read every record. Returns the rows and a note when the record limit was reached.
function Invoke-AuditSearch {
    param([datetime]$Start, [datetime]$End, [string[]]$Operations, [string[]]$UserPrincipalNames, [int]$TimeoutMinutes = 30, [int]$PollSeconds = 30)
    $base = "$script:GraphV1/security/auditLog/queries"
    $query = [ordered]@{
        displayName         = "Perception audit $($Start.ToString('yyyy-MM-dd')) to $($End.ToString('yyyy-MM-dd'))"
        filterStartDateTime = $Start.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        filterEndDateTime   = $End.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        operationFilters    = @($Operations)
    }
    if ($UserPrincipalNames) { $query['userPrincipalNameFilters'] = @($UserPrincipalNames) }
    $created = Invoke-Graph -Method POST -Uri $base -Body $query
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    do {
        Wait-Responsive $PollSeconds
        $state = Invoke-Graph -Uri "$base/$($created.id)"
        if ($state.status -in 'failed', 'cancelled') { throw "The audit search ended with status $($state.status)." }
        if ((Get-Date) -gt $deadline) { throw "The audit search was still $($state.status) after $TimeoutMinutes minutes. Its id is $($created.id)." }
    } while ($state.status -ne 'succeeded')
    $note = if ($state.isRecordCountLimitExceeded) { "The search reached the record limit of $($state.recordCountLimit); the results are incomplete. Narrow the date range." } else { '' }
    $rows = foreach ($r in (Get-GraphAll "$base/$($created.id)/records?`$top=1000")) {
        $d = $r.auditData
        [pscustomobject]@{
            CreatedDateTime   = $r.createdDateTime
            RecordType        = $r.auditLogRecordType
            Operation         = $r.operation
            Service           = $r.service
            UserPrincipalName = $r.userPrincipalName
            UserId            = $r.userId
            ClientIp          = $r.clientIp
            ObjectId          = $r.objectId
            AgentInstanceId   = Get-AuditField $d @('AgentInstanceID', 'AgentInstanceId')
            AgentName         = Get-AuditField $d @('AgentName', 'AgentDisplayName')
            ToolName          = Get-AuditField $d @('ToolName')
            InputParameters   = Get-AuditField $d @('InputParameters')
            FailureReason     = Get-AuditField $d @('FailureReason')
            RecordId          = $r.id
            AuditData         = ($d | ConvertTo-Json -Compress -Depth 10)
        }
    }
    [pscustomobject]@{ Rows = @($rows | Sort-Object CreatedDateTime); Note = $note }
}

# Without a date filter the sessions API returns only sessions updated in the last 7 days, and a filter that starts 30 days
# back can be refused, so the period is read in windows of at most 7 days on createdDateTime.
function Get-PerceptionSessionWindow {
    param([datetime]$Start, [datetime]$End, [int]$WindowDays = 7)
    $from = $Start.ToUniversalTime(); $last = $End.ToUniversalTime()
    while ($from -lt $last) {
        $to = if ($from.AddDays($WindowDays) -lt $last) { $from.AddDays($WindowDays) } else { $last }
        [pscustomobject]@{ Start = $from; End = $to }
        $from = $to
    }
}

function Get-PerceptionSessionList {
    param([datetime]$Start, [datetime]$End, [switch]$WithInputs)
    $seen = @{}
    foreach ($w in (Get-PerceptionSessionWindow -Start $Start -End $End)) {
        $iso = 'yyyy-MM-ddTHH:mm:ssZ'; $inv = [cultureinfo]::InvariantCulture
        $filter = [uri]::EscapeDataString("createdDateTime ge $($w.Start.ToString($iso, $inv)) and createdDateTime le $($w.End.ToString($iso, $inv))")
        foreach ($s in (Get-GraphAll "$script:GraphBeta/security/agenticSecurity/sessions?`$filter=$filter$(if ($WithInputs) { '&$expand=inputs' })&`$top=100")) {
            if ($s.id -and -not $seen.ContainsKey("$($s.id)")) { $seen["$($s.id)"] = $true; $s }
        }
    }
}

# The agent's name as people know it: some records carry the internal name Global.Microsoft.Defender.<Name> instead.
function Get-AgentDisplayName {
    param([string]$Name)
    if ($Name -notlike 'Global.Microsoft.Defender.*') { return $Name }
    $short = $Name.Substring(26)
    if ($script:InternalAgentNames.ContainsKey($short)) { return $script:InternalAgentNames[$short] }
    [regex]::Replace($short, '([a-z])([A-Z])', '$1 $2')
}

function Get-OutcomeType {
    param([string]$AgentName)
    foreach ($k in $script:OutcomeTypes.Keys) { if ($AgentName -eq $k) { return $script:OutcomeTypes[$k] } }
    ''
}

function Read-RateCard {
    param([string]$Path)
    if (-not $Path) { return $null }
    if (-not (Test-Path -LiteralPath $Path)) { throw "The rate card $Path was not found." }
    $raw = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
    $known = @($script:OutcomeTypes.Values)
    $rates = @{}
    foreach ($p in $raw.PSObject.Properties) {
        if ($p.Name -eq 'currency') { continue }
        if ($known -notcontains $p.Name) { throw "The rate card names '$($p.Name)', which is not an agent outcome. Use: $($known -join ', ')." }
        $value = 0.0
        if (-not [double]::TryParse("$($p.Value)", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$value) -or $value -lt 0) { throw "The rate for '$($p.Name)' must be a number of zero or more." }
        $rates[$p.Name] = $value
    }
    [pscustomobject]@{ Currency = if ($raw.PSObject.Properties['currency']) { [string]$raw.currency } else { '' }; Rates = $rates }
}

# Agent outcomes per day: the runs of the agents Perception bills by outcome, priced from the rate card when one is given. Each
# succeeded run counts as one outcome; Microsoft's own count, and the actual spend, are on the Cost & usage page.
function Get-OutcomeRows {
    param([object[]]$Runs, [object]$Card)
    $counted = foreach ($r in $Runs) {
        $type = Get-OutcomeType "$($r.AgentName)"
        if (-not $type) { continue }
        $when = if ($r.CompletedDateTime) { $r.CompletedDateTime } else { $r.CreatedDateTime }
        if (-not $when) { continue }
        [pscustomobject]@{ Day = ([datetime]$when).ToUniversalTime().ToString('yyyy-MM-dd'); Outcome = $type; Agent = "$($r.AgentName)"; Succeeded = ("$($r.Status)" -eq 'succeeded') }
    }
    foreach ($g in @($counted | Group-Object Day, Outcome | Sort-Object Name)) {
        $first = $g.Group[0]
        $done = @($g.Group | Where-Object Succeeded).Count
        $row = [ordered]@{ Day = $first.Day; Outcome = $first.Outcome; Agent = $first.Agent; CompletedOutcomes = $done; OtherRuns = $g.Count - $done }
        if ($Card) {
            $hasRate = $Card.Rates.ContainsKey($first.Outcome)
            $row['UnitPrice'] = if ($hasRate) { $Card.Rates[$first.Outcome] } else { '' }
            $row['EstimatedCost'] = if ($hasRate) { [Math]::Round($done * $Card.Rates[$first.Outcome], 2) } else { '' }
            $row['Currency'] = $Card.Currency
        }
        [pscustomobject]$row
    }
}

# The time a session covers, from its record and its agent runs, widened a little so records written at the edges are kept.
function Get-SessionWindow {
    param([object]$SessionRecord, [object[]]$Runs, [datetime]$Now = (Get-Date).ToUniversalTime(), [int]$MarginMinutes = 5)
    $starts = @(@($SessionRecord.createdDateTime) + @($Runs | ForEach-Object { $_.createdDateTime }) | Where-Object { $_ } | ForEach-Object { ([datetime]$_).ToUniversalTime() })
    $ends = @(@($SessionRecord.lastModifiedDateTime) + @($Runs | ForEach-Object { $_.completedDateTime }) | Where-Object { $_ } | ForEach-Object { ([datetime]$_).ToUniversalTime() })
    $start = if ($starts) { ($starts | Measure-Object -Minimum).Minimum } else { $Now.AddDays(-30) }
    $running = "$($SessionRecord.status)" -eq 'running'
    $end = if ($running -or -not $ends) { $Now } else { ($ends | Measure-Object -Maximum).Maximum }
    $days = [Math]::Min(30, [Math]::Max(1, [int][Math]::Ceiling(($Now - $start).TotalDays) + 1))
    [pscustomobject]@{ Start = $start.AddMinutes(-$MarginMinutes); End = $end.AddMinutes($MarginMinutes); Days = $days; OlderThanHunting = ($Now - $start).TotalDays -gt 30 }
}

function Test-InWindow {
    param([object]$Value, [datetime]$Start, [datetime]$End)
    if (-not $Value) { return $false }
    $t = ([datetime]$Value).ToUniversalTime()
    $t -ge $Start.ToUniversalTime() -and $t -le $End.ToUniversalTime()
}

# Whether a row is about this agent. A row that names no agent is kept.
function Test-RowOfAgent {
    param([object]$Row, [string]$Name)
    $column = @('AgentName', 'Agent' | Where-Object { $Row.PSObject.Properties[$_] }) | Select-Object -First 1
    -not $column -or "$($Row.$column)" -eq $Name
}

function New-PackFolder {
    param([string]$Requested, [string]$Name)
    $folder = if ($Requested) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Requested) } else { Join-Path (Join-Path $script:DataRoot 'packs') $Name }
    # Files of an earlier run would be hashed into this pack's manifest as if this run had collected them.
    if ((Test-Path -LiteralPath $folder) -and (Get-ChildItem -LiteralPath $folder -Force | Select-Object -First 1)) { throw "The folder $folder is not empty. Choose a new or empty folder, so the pack holds only what this run collects." }
    $null = New-Item -ItemType Directory -Force -Path $folder
    $folder
}

# ---------------------------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------------------------
function Invoke-Collect {
    $now = (Get-Date).ToUniversalTime()
    $card = Read-RateCard $RateCard
    $since = $now.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $agents = @()

    if ($Skip -notcontains 'Hunting') {
        $agentFilter = if ($AgentName) { { Test-RowOfAgent -Row $_ -Name $AgentName } } else { $null }
        foreach ($name in $script:CollectQueries) {
            $params = @{}
            if ($AgentName) { $params['agentName'] = $AgentName }
            $rows = Invoke-HuntingSource -Name $name -Days $Days -Parameters $params -Filter $agentFilter
            if ($name -eq 'perception-agent-inventory') { $agents = @($rows) }
        }
    } else {
        $agents = @(Invoke-HuntingSource -Name 'perception-agent-inventory' -Days $Days -Filter $(if ($AgentName) { { $_.AgentName -eq $AgentName } }))
    }
    $agents = @($agents | Where-Object { $_.PSObject.Properties['AgentName'] -and $_.AgentName -ne 'Unresolved agent user' })
    if (-not $agents) { Write-Warning 'No Perception agents found in Advanced Hunting; the identity, sign-in and directory sources are skipped.' }

    $sessionSkip = Get-ScopeSkipReason 'Perception.Read.All'
    if ($Skip -notcontains 'Sessions' -and $sessionSkip) {
        foreach ($name in 'Perception: sessions', 'Perception: agent runs', 'Perception: session outputs', 'Consumption: agent outcomes') {
            Write-Source -Source $name -File '' -Rows @() -Started (Get-Date) -Request 'GET /beta/security/agenticSecurity/sessions' -ErrorText $sessionSkip -Status 'skipped'
        }
    } elseif ($Skip -notcontains 'Sessions') {
        $started = Get-Date
        $listed = $false; $capNote = ''
        $errors = @(); $sessionRows = @(); $runRows = @(); $outputRows = @()
        $agentAppIds = @($agents | Where-Object { $_.EntraAgentID } | ForEach-Object { "$($_.EntraAgentID)" })
        try {
            $all = @(Get-PerceptionSessionList -Start $now.AddDays(-$Days) -End $now | Sort-Object { [datetime]$_.createdDateTime } -Descending)
            $sessions = @($all | Select-Object -First $MaxSessions)
            if ($all.Count -gt $sessions.Count) { $capNote = "The newest $($sessions.Count) of $($all.Count) sessions; -MaxSessions sets the limit." }
            $listed = $true
            foreach ($s in $sessions) {
                $detail = Get-SessionDetail -SessionRecord $s -Download:$DownloadOutputs -Folder (Join-Path $script:PackDir 'session-outputs')
                if ($AgentName -and -not ($detail.RawRuns | Where-Object { (Get-AgentDisplayName $_.agent.displayName) -eq $AgentName -or $agentAppIds -contains "$($_.agent.applicationId)" })) { continue }
                $sessionRows += $detail.Row; $runRows += $detail.Runs; $outputRows += $detail.Outputs
                $errors += @($detail.Errors | ForEach-Object { "$($s.id) $_" })
            }
        } catch { $errors += $_.Exception.Message }
        $request = 'GET /beta/security/agenticSecurity/sessions, agentRuns, inputs, outputs'
        Write-Source -Source 'Perception: sessions' -File 'perception-sessions.csv' -Rows $sessionRows -Started $started -Request $request -ErrorText ((@($errors) + $capNote | Where-Object { $_ }) -join ' | ') -Status $(if (-not $errors -and $capNote) { 'partial' })
        if (-not $listed) {
            foreach ($name in 'Perception: agent runs', 'Perception: session outputs', 'Consumption: agent outcomes') {
                Write-Source -Source $name -File '' -Rows @() -Started (Get-Date) -Request $request -ErrorText 'Needs the session list, which could not be read.' -Status 'skipped'
            }
        } else {
            Write-Source -Source 'Perception: agent runs' -File 'perception-agent-runs.csv' -Rows $runRows -Started $started -Request $request -ErrorText $capNote -Status $(if ($capNote) { 'partial' })
            Write-Source -Source 'Perception: session outputs' -File 'perception-session-outputs.csv' -Rows $outputRows -Started $started -Request $request -ErrorText $capNote -Status $(if ($capNote) { 'partial' })
            $started = Get-Date
            $request = 'Succeeded agent runs from the sessions API, one outcome each'
            try {
                $outcomes = @(Get-OutcomeRows -Runs $runRows -Card $card)
                $note = (@($capNote) + $(if ($card) { 'Estimated from your rate card; the Cost & usage page in the Defender portal is the record of actual spend.' }) | Where-Object { $_ }) -join ' '
                Write-Source -Source 'Consumption: agent outcomes' -File 'consumption-agent-outcomes.csv' -Rows $outcomes -Started $started -Request $request -ErrorText $note -Status $(if ($capNote) { 'partial' } elseif ($card) { 'estimate' })
            } catch { Write-Source -Source 'Consumption: agent outcomes' -File '' -Rows @() -Started $started -Request $request -ErrorText $_.Exception.Message }
        }
    }

    if ($Skip -notcontains 'Identities' -and $agents) {
        $started = Get-Date
        $rows = @($agents | ForEach-Object { Get-AgentIdentityRow $_ })
        $errors = @($rows | Where-Object Errors | ForEach-Object { "$($_.AgentName): $($_.Errors)" })
        $read = @($rows | Where-Object { $_.IdentityObjectId -or $_.AgentUserUpn }).Count
        Write-Source -Source 'Entra: identities' -File 'entra-identities.csv' -Rows $rows -Started $started -Request 'GET /beta/servicePrincipals, owners, sponsors; /beta/users, sponsors' -ErrorText ($errors -join ' | ') -Status $(if ($errors -and $read) { 'partial' })
    }

    if ($Skip -notcontains 'SignIns' -and $agents) {
        $started = Get-Date
        $errors = @(); $capped = @()
        $rows = [Collections.Generic.List[object]]::new()
        foreach ($a in $agents) {
            $before = $rows.Count
            # Added as they come, so a failed second read does not lose the first.
            try { Get-AgentSignInRows -Agent $a -Since $since -Max $MaxSignInsPerAgent | ForEach-Object { $rows.Add($_) } } catch { $errors += "$($a.AgentName): $($_.Exception.Message)" }
            if (@($rows | Select-Object -Skip $before | Group-Object SignInAs | Where-Object Count -GE $MaxSignInsPerAgent).Count) { $capped += $a.AgentName }
        }
        if ($capped) { $capped = "Only the newest sign-ins of $($capped -join ', ') were read; -MaxSignInsPerAgent sets the limit." }
        Write-Source -Source 'Entra: sign-ins' -File 'entra-signins.csv' -Rows @($rows | Sort-Object CreatedDateTime) -Started $started -Request "GET /beta/auditLogs/signIns since $since" -ErrorText ((@($errors) + $capped | Where-Object { $_ }) -join ' | ') -Status $(if (-not $errors -and $capped) { 'partial' })
    }

    if ($Skip -notcontains 'DirectoryAudits' -and $agents) {
        $started = Get-Date
        $errors = @(); $rows = @()
        foreach ($a in $agents) { try { $rows += @(Get-AgentDirectoryAuditRows -Agent $a -Since $since) } catch { $errors += "$($a.AgentName): $($_.Exception.Message)" } }
        Write-Source -Source 'Entra: directory audits' -File 'entra-directory-audits.csv' -Rows @($rows | Sort-Object ActivityDateTime) -Started $started -Request "GET /v1.0/auditLogs/directoryAudits since $since" -ErrorText ($errors -join ' | ')
    }

    $auditSkip = Get-ScopeSkipReason 'AuditLogsQuery.Read.All'
    if ($Skip -notcontains 'Audit' -and $auditSkip) {
        Write-Source -Source 'Audit: setup, triggers, roles' -File '' -Rows @() -Started (Get-Date) -Request 'POST /v1.0/security/auditLog/queries' -ErrorText $auditSkip -Status 'skipped'
    } elseif ($Skip -notcontains 'Audit') {
        $start = $now.AddDays(-$AuditDays)
        $keys = @($agents | ForEach-Object { $_.PerceptionAgentId, $_.EntraAgentID, $_.AgentUserId, $_.AgentUserUpn } | Where-Object { $_ })
        $started = Get-Date
        $request = "POST /v1.0/security/auditLog/queries, $AuditDays days, setup operations"
        try {
            Write-Host 'Searching the Purview audit log; this takes a few minutes...' -ForegroundColor DarkGray
            $result = Invoke-AuditSearch -Start $start -End $now -Operations $script:SetupOperations
            $rows = $result.Rows
            if ($AgentName -and $keys) { $rows = @($rows | Where-Object { $r = $_; $keys | Where-Object { $r.AuditData -match [regex]::Escape($_) } | Select-Object -First 1 }) }
            Write-Source -Source 'Audit: setup, triggers, roles' -File 'audit-setup-records.csv' -Rows $rows -Started $started -Request $request -ErrorText $result.Note -Status $(if ($result.Note) { 'partial' })
        } catch { Write-Source -Source 'Audit: setup, triggers, roles' -File '' -Rows @() -Started $started -Request $request -ErrorText $_.Exception.Message }
        if ($IncludeToolRunsFromAudit) {
            $started = Get-Date
            $request = "POST /v1.0/security/auditLog/queries, $AuditDays days, SentinelAIToolRunCompleted by agent users"
            $upns = @($agents | Where-Object { $_.AgentUserUpn } | ForEach-Object { $_.AgentUserUpn } | Select-Object -Unique)
            if (-not $upns) {
                Write-Source -Source 'Audit: tool runs' -File '' -Rows @() -Started $started -Request $request -Status 'skipped' -ErrorText 'No agent user is known yet: agent users appear once an agent has run, and in IdentityInfo up to a day after it is set up.'
            } else { try {
                $result = Invoke-AuditSearch -Start $start -End $now -Operations @('SentinelAIToolRunCompleted') -UserPrincipalNames $upns
                Write-Source -Source 'Audit: tool runs' -File 'audit-tool-runs.csv' -Rows $result.Rows -Started $started -Request $request -ErrorText $result.Note -Status $(if ($result.Note) { 'partial' })
            } catch { Write-Source -Source 'Audit: tool runs' -File '' -Rows @() -Started $started -Request $request -ErrorText $_.Exception.Message } }
        }
    }
    @($agents).Count
}

function Invoke-SessionCollect {
    param([string]$SessionId, [switch]$WithTranscript)
    $now = (Get-Date).ToUniversalTime()
    $started = Get-Date
    $request = "GET /beta/security/agenticSecurity/sessions/$SessionId, agentRuns, inputs, outputs"
    $record = $null; $runs = @()
    $skipReason = if ($Skip -contains 'Sessions') { 'Left out with -Skip Sessions.' } else { Get-ScopeSkipReason 'Perception.Read.All' }
    if ($skipReason) {
        Write-Source -Source 'Perception: session' -File '' -Rows @() -Started $started -Request $request -ErrorText "$skipReason The hunting sources below still run on the session id." -Status 'skipped'
    } else { try {
        $record = Invoke-Graph -Uri "$script:GraphBeta/security/agenticSecurity/sessions/$SessionId"
        $detail = Get-SessionDetail -SessionRecord $record -Download:(-not $NoOutputs) -Folder (Join-Path $script:PackDir 'session-outputs')
        $runs = @($detail.RawRuns)
        Write-Source -Source 'Perception: session' -File 'perception-session.csv' -Rows @($detail.Row) -Started $started -Request $request -ErrorText ($detail.Errors -join ' | ')
        Write-Source -Source 'Perception: agent runs' -File 'perception-agent-runs.csv' -Rows $detail.Runs -Started $started -Request $request
        Write-Source -Source 'Perception: session outputs' -File 'perception-session-outputs.csv' -Rows $detail.Outputs -Started $started -Request $request
    } catch {
        Write-Source -Source 'Perception: session' -File '' -Rows @() -Started $started -Request $request -ErrorText "$($_.Exception.Message) The hunting sources below still run on the session id."
    } }

    $window = if ($record) { Get-SessionWindow -SessionRecord $record -Runs $runs -Now $now } else { $null }
    if ($window -and $window.OlderThanHunting) {
        if ($WithTranscript) { Write-TranscriptSources -SessionId $SessionId }
        foreach ($name in 'perception-sessions', 'perception-session-trail', 'perception-session-tools', 'perception-agent-policy-changes') {
            Write-Source -Source "Hunting: $name" -File '' -Rows @() -Started (Get-Date) -Request "runHuntingQuery $name.kql" -ErrorText 'The session started more than 30 days ago, beyond what Advanced Hunting keeps.' -Status 'skipped'
        }
        return
    }
    if ($WithTranscript) { Write-TranscriptSources -SessionId $SessionId }
    $days = if ($window) { $window.Days } else { 30 }
    $null = Invoke-HuntingSource -Name 'perception-sessions' -Days $days -Parameters @{ sessionId = $SessionId }
    $trail = @(Invoke-HuntingSource -Name 'perception-session-trail' -Days 30 -Parameters @{ sessionId = $SessionId; window = "${days}d" })
    $null = Invoke-HuntingSource -Name 'perception-session-tools' -Days $days -Parameters @{ sessionId = $SessionId }
    # Without the session record, the trail's first and last records give the window for the policy changes.
    if (-not $window -and $trail) {
        $times = @($trail | Where-Object { $_.Timestamp } | ForEach-Object { ([datetime]$_.Timestamp).ToUniversalTime() })
        if ($times) { $window = [pscustomobject]@{ Start = ($times | Measure-Object -Minimum).Minimum.AddMinutes(-5); End = ($times | Measure-Object -Maximum).Maximum.AddMinutes(5); Days = $days } }
    }
    if ($window) {
        $null = Invoke-HuntingSource -Name 'perception-agent-policy-changes' -Days $days -Filter { Test-InWindow -Value $_.Timestamp -Start $window.Start -End $window.End }
    } else {
        Write-Source -Source 'Hunting: perception-agent-policy-changes' -File '' -Rows @() -Started (Get-Date) -Request 'runHuntingQuery perception-agent-policy-changes.kql' -ErrorText 'No session record or trail gave the time the session ran.' -Status 'skipped'
    }
}

function Complete-Pack {
    param([string]$Mode, [hashtable]$Parameters, [datetime]$Started, [string]$Note)
    $script:Sources | Export-Csv -LiteralPath (Join-Path $script:PackDir '_summary.csv') -Encoding utf8
    $context = if ($script:ContextInfo) { $script:ContextInfo } else { try { Get-MgContext } catch { $null } }
    $manifest = New-Manifest -Mode $Mode -Parameters $Parameters -Started $Started -Context $context -Sources $script:Sources.ToArray() -Files @(Get-PackFiles $script:PackDir)
    $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $script:PackDir 'manifest.json') -Encoding utf8
    $counts = $script:Sources | Group-Object Status | ForEach-Object { "$($_.Count) $($_.Name)" }
    Write-Host ''
    Write-Host ("Sources: {0}. {1}" -f ($counts -join ', '), $Note)
    $result = $script:PackDir
    if ($Zip) {
        $zipPath = "$($script:PackDir).zip"
        Compress-Archive -Path (Join-Path $script:PackDir '*') -DestinationPath $zipPath -Force
        $result = $zipPath
    }
    $script:LastPack = $result
    Write-Host "Evidence pack: $result" -ForegroundColor Cyan
    Write-Host 'The pack holds tenant data. Keep it where your evidence handling rules allow.' -ForegroundColor DarkGray
}

# ---------------------------------------------------------------------------------------------
# Perception MCP: the session transcript. The MCP server is the only documented source of what agents said and did inside a
# session: their messages, tool requests and outputs, and permission requests and answers. It takes a delegated token for the
# Security Copilot API, a different resource from Microsoft Graph, so it needs a sign-in of its own.
# Read-only: only the tools below can be called. The one exception is start_session, in Run mode, for a playbook that only this
# server offers (see Start-McpPlaybookSession).
# ---------------------------------------------------------------------------------------------
$script:McpEndpoint = 'https://perception.microsoft.com/mcp'
$script:McpScope = 'https://api.securitycopilot.microsoft.com/Perception.Operate.All'
$script:GraphCliClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
$script:McpReadTools = @('list_playbooks', 'list_sessions', 'get_session', 'list_agent_runs', 'get_agent_run', 'get_agent_run_messages', 'list_outputs', 'read_output', 'get_session_summary')
$script:McpRequestId = 0

# The sign-in library ships with the Graph module; it is loaded from there when the Graph module has not loaded it yet.
function Initialize-Msal {
    if ('Microsoft.Identity.Client.PublicClientApplicationBuilder' -as [type]) { return }
    $module = Get-Module Microsoft.Graph.Authentication
    if (-not $module) { $module = Get-Module -ListAvailable Microsoft.Graph.Authentication | Sort-Object Version -Descending | Select-Object -First 1 }
    if (-not $module) { throw 'The Microsoft.Graph.Authentication module is needed for the transcript sign-in.' }
    # MSAL needs Microsoft.IdentityModel.Abstractions loaded first; the module ships a newer version than MSAL names, which .NET accepts.
    if (-not ([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'Microsoft.IdentityModel.Abstractions' })) {
        Add-Type -Path (Join-Path $module.ModuleBase 'Dependencies/Microsoft.IdentityModel.Abstractions.dll')
    }
    Add-Type -Path (Join-Path $module.ModuleBase 'Dependencies/Core/Microsoft.Identity.Client.dll')
}

# The sign-ins for the MCP server and Azure are saved in a file that Windows encrypts for the signed-in Windows user, so they are
# asked for once and then refreshed without a browser page, across pieces of work and console restarts, until the refresh expires.
function Get-SignInCachePath {
    Join-Path $script:DataRoot 'signin'
}

function Register-SignInCache {
    param([object]$App)
    if (-not ('Microsoft.Identity.Client.Extensions.Msal.MsalCacheHelper' -as [type])) {
        $module = Get-Module Microsoft.Graph.Authentication
        if (-not $module) { $module = Get-Module -ListAvailable Microsoft.Graph.Authentication | Sort-Object Version -Descending | Select-Object -First 1 }
        $dll = Join-Path $module.ModuleBase 'Dependencies/Core/Microsoft.Identity.Client.Extensions.Msal.dll'
        if (-not (Test-Path -LiteralPath $dll)) { return $false }
        Add-Type -Path $dll
    }
    $folder = Get-SignInCachePath
    $null = New-Item -ItemType Directory -Force -Path $folder
    $properties = [Microsoft.Identity.Client.Extensions.Msal.StorageCreationPropertiesBuilder]::new('msal.cache', $folder).Build()
    $helper = [Microsoft.Identity.Client.Extensions.Msal.MsalCacheHelper]::CreateAsync($properties).GetAwaiter().GetResult()
    $helper.RegisterCache($App.UserTokenCache)
    $true
}

function Clear-SignInCache {
    $folder = Get-SignInCachePath
    if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
}

# The console keeps the last results of each query, per tenant and period, in files that Windows encrypts for the signed-in
# Windows user. They are shown as soon as the console opens while the queries run again. -NoSavedResults turns this off and
# deletes them.
function Get-SavedResultPath {
    param([string]$Tenant, [int]$Days, [string]$Name)
    $safe = ("$Tenant".ToLowerInvariant() -replace '[^a-z0-9.-]', '_')
    Join-Path (Join-Path (Join-Path $script:DataRoot 'saved') $safe) ("{0}d-{1}.dat" -f $Days, ($Name -replace '[^A-Za-z0-9-]', '_'))
}

function Save-ConsoleResult {
    param([string]$Tenant, [int]$Days, [string]$Name, [object[]]$Rows)
    if (-not $IsWindows -or -not $Tenant) { return }
    Add-Type -AssemblyName System.Security
    $path = Get-SavedResultPath -Tenant $Tenant -Days $Days -Name $Name
    $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path)
    $xml = [Management.Automation.PSSerializer]::Serialize([pscustomobject]@{ SavedUtc = [datetime]::UtcNow; Rows = @($Rows) }, 6)
    $bytes = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($xml), $null, 'CurrentUser')
    [IO.File]::WriteAllBytes("$path.tmp", $bytes)
    Move-Item -LiteralPath "$path.tmp" -Destination $path -Force
}

# The saved result, or nothing when there is none or it cannot be read (another Windows user, or a damaged file).
function Read-ConsoleResult {
    param([string]$Tenant, [int]$Days, [string]$Name)
    if (-not $IsWindows -or -not $Tenant) { return }
    $path = Get-SavedResultPath -Tenant $Tenant -Days $Days -Name $Name
    if (-not (Test-Path -LiteralPath $path)) { return }
    try {
        Add-Type -AssemblyName System.Security
        $bytes = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path), $null, 'CurrentUser')
        $saved = [Management.Automation.PSSerializer]::Deserialize([Text.Encoding]::UTF8.GetString($bytes))
        [pscustomobject]@{ SavedUtc = [datetime]$saved.SavedUtc; Rows = @($saved.Rows) }
    } catch { Write-Verbose "Saved result $Name not read: $($_.Exception.Message)" }
}

function Clear-ConsoleResult {
    $folder = Join-Path $script:DataRoot 'saved'
    if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
}

# A delegated token from MSAL for a resource other than Microsoft Graph: a silent refresh first, then the Microsoft sign-in page in the
# browser. The Graph module's sign-in cannot be reused for these: it holds Graph tokens only.
function Get-DelegatedToken {
    param([string]$Scope, [string]$Tenant = 'organizations', [string]$Client = $script:GraphCliClientId, [string]$LoginHint, [int]$TimeoutMinutes = 5)
    Initialize-Msal
    if (-not $script:MsalApps) { $script:MsalApps = @{} }
    $key = "$Client|$Tenant"
    if (-not $script:MsalApps.ContainsKey($key)) {
        $built = [Microsoft.Identity.Client.PublicClientApplicationBuilder]::Create($Client).WithAuthority("https://login.microsoftonline.com/$Tenant").WithRedirectUri('http://localhost').Build()
        try { $null = Register-SignInCache -App $built } catch { Write-Verbose "The sign-in is kept for this session only: $($_.Exception.Message)" }
        $script:MsalApps[$key] = $built
    }
    $app = $script:MsalApps[$key]
    $scopes = [string[]]@($Scope)
    $accounts = @($app.GetAccountsAsync().GetAwaiter().GetResult())
    $account = @($accounts | Where-Object { -not $LoginHint -or $_.Username -eq $LoginHint }) | Select-Object -First 1
    if ($account) {
        try { return $app.AcquireTokenSilent($scopes, $account).ExecuteAsync().GetAwaiter().GetResult() } catch { Write-Verbose $_.Exception.Message }
    }
    $builder = $app.AcquireTokenInteractive($scopes)
    if ($LoginHint) { $builder = $builder.WithLoginHint($LoginHint) }
    $cancel = [Threading.CancellationTokenSource]::new([TimeSpan]::FromMinutes($TimeoutMinutes))
    try { $builder.ExecuteAsync($cancel.Token).GetAwaiter().GetResult() } finally { $cancel.Dispose() }
}

# A token for the Perception MCP server. A token still valid for five minutes is reused.
function Get-PerceptionMcpToken {
    param([string]$Tenant = 'organizations', [string]$Client = $script:GraphCliClientId, [string]$LoginHint, [int]$TimeoutMinutes = 5)
    if ($script:McpAccessToken) { return $script:McpAccessToken }
    # A renewal in the middle of a run asks for the same tenant, app and account as the first sign-in.
    if ($PSBoundParameters.ContainsKey('Tenant')) { $script:McpSignIn = @{ Tenant = $Tenant; Client = $Client; LoginHint = $LoginHint } }
    elseif ($script:McpSignIn) { $Tenant = $script:McpSignIn.Tenant; $Client = $script:McpSignIn.Client; $LoginHint = $script:McpSignIn.LoginHint }
    if ($script:McpToken -and $script:McpToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { return $script:McpToken.AccessToken }
    try { $result = Get-DelegatedToken -Scope $script:McpScope -Tenant $Tenant -Client $Client -LoginHint $LoginHint -TimeoutMinutes $TimeoutMinutes }
    catch { throw (Get-McpSignInHelp "$($_.Exception.Message)") }
    $script:McpToken = [pscustomobject]@{ AccessToken = $result.AccessToken; ExpiresOn = $result.ExpiresOn.UtcDateTime; Account = "$($result.Account.Username)" }
    $result.AccessToken
}

# ---------------------------------------------------------------------------------------------
# Azure Resource Manager, for Run mode only: the subscriptions and user-assigned managed identities that the Azure playbooks take,
# listed as the Defender portal lists them. Read-only: it only lists. The token comes from a browser sign-in of its own.
# ---------------------------------------------------------------------------------------------
$script:ArmBase = 'https://management.azure.com'
$script:ArmScope = 'https://management.azure.com/user_impersonation'

function Get-ArmToken {
    param([string]$Tenant = 'organizations', [string]$LoginHint)
    if ($script:ArmAccessToken) { return $script:ArmAccessToken }
    if ($script:ArmToken -and $script:ArmToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { return $script:ArmToken.AccessToken }
    try { $result = Get-DelegatedToken -Scope $script:ArmScope -Tenant $Tenant -LoginHint $LoginHint }
    catch {
        $first = "$($_.Exception.Message)".Split("`n")[0].Trim()
        $hint = switch -Regex ($first) {
            '(?i)cancel|timed out|timeout' { 'The Azure sign-in was not completed.' }
            'AADSTS65001|AADSTS90094|(?i)admin' { 'Azure Resource Manager access has not been consented for Microsoft Graph Command Line Tools in this tenant.' }
            default { 'The Azure sign-in failed.' }
        }
        throw "$hint (Original error: $first)"
    }
    $script:ArmToken = [pscustomobject]@{ AccessToken = $result.AccessToken; ExpiresOn = $result.ExpiresOn.UtcDateTime; Account = "$($result.Account.Username)" }
    $result.AccessToken
}

function Get-ArmTokenInfo {
    param([string]$Tenant, [string]$LoginHint)
    $null = Get-ArmToken -Tenant $Tenant -LoginHint $LoginHint
    $script:ArmToken
}

# Every item of an Azure Resource Manager list, following nextLink only within Azure Resource Manager, 20 pages at most.
function Invoke-ArmList {
    param([string]$Path)
    $rows = [Collections.Generic.List[object]]::new()
    $uri = "$script:ArmBase$Path"
    for ($page = 0; $uri -and $page -lt 20; $page++) {
        $r = Invoke-RestMethod -Method GET -Uri $uri -Headers @{ Authorization = "Bearer $(Get-ArmToken)" } -TimeoutSec 60
        foreach ($v in @($r.value)) { if ($null -ne $v) { $rows.Add($v) } }
        $next = "$($r.nextLink)"
        $uri = if ($next.StartsWith("$script:ArmBase/", [StringComparison]::OrdinalIgnoreCase)) { $next } else { '' }
    }
    $rows.ToArray()
}

function Get-AzureChoices {
    param([string]$Kind, [string]$Subscription)
    if ($Kind -eq 'azureSubscriptionId') {
        $choices = @(Invoke-ArmList '/subscriptions?api-version=2022-12-01' | Where-Object { "$($_.state)" -ne 'Disabled' } |
                ForEach-Object { [pscustomobject]@{ Value = "$($_.subscriptionId)"; Label = "$($_.displayName) ($($_.subscriptionId))"; When = '' } } | Sort-Object Label)
        return [pscustomobject]@{ Kind = $Kind; Choices = $choices; Note = $(if (-not $choices) { 'Your account sees no Azure subscription in this tenant.' } else { '' }) }
    }
    if ($Kind -ne 'azureIdentityId') { throw "Not an Azure input: $Kind" }
    if ("$Subscription" -notmatch $script:GuidPattern) { throw 'Choose the Azure subscription first.' }
    $choices = @(Invoke-ArmList "/subscriptions/$Subscription/providers/Microsoft.ManagedIdentity/userAssignedIdentities?api-version=2023-01-31" | ForEach-Object {
            $group = if ("$($_.id)" -match '/resourceGroups/([^/]+)/') { $Matches[1] } else { '' }
            [pscustomobject]@{ Value = "$($_.id)"; Label = $(if ($group) { "$($_.name) ($group)" } else { "$($_.name)" }); When = '' }
        } | Sort-Object Label)
    [pscustomobject]@{ Kind = $Kind; Choices = $choices; Note = $(if (-not $choices) { 'This subscription has no user-assigned managed identities.' } else { '' }) }
}

function Get-McpSignInHelp {
    param([string]$Message)
    $first = $Message.Split("`n")[0].Trim()
    $hint = switch -Regex ($Message) {
        'AADSTS65001|AADSTS90094|AADSTS90008|admin' { 'Perception.Operate.All on the Security Copilot API has not been consented for this app. An administrator grants it once, for Microsoft Graph Command Line Tools or for your own app registration (-ClientId).' }
        'AADSTS650057|AADSTS500011|AADSTS650052' { 'The Security Copilot API does not accept this app. Sign in with an app registration of your own that has Perception.Operate.All (-ClientId).' }
        'AADSTS50011' { 'The app has no matching redirect URI. Add http://localhost under Authentication > Mobile and desktop applications.' }
        '(?i)cancel|timed out|timeout' { 'The transcript sign-in was not completed.' }
    }
    if ($hint) { "$hint (Original error: $first)" } else { $Message }
}

# An MCP message from a response body: plain JSON, or a server-sent event stream whose data lines hold JSON-RPC messages.
function ConvertFrom-McpPayload {
    param([string]$Text, [object]$Id)
    $trimmed = $Text.Trim()
    if ($trimmed.StartsWith('{') -or $trimmed.StartsWith('[')) { return ($trimmed | ConvertFrom-Json -Depth 64) }
    $messages = foreach ($line in $Text -split "`r?`n") {
        if ($line -match '^data:\s?(.*)$' -and $Matches[1].Trim()) { $Matches[1] | ConvertFrom-Json -Depth 64 }
    }
    $answer = @($messages | Where-Object { $_.PSObject.Properties['id'] -and "$($_.id)" -eq "$Id" }) | Select-Object -Last 1
    if ($answer) { return $answer }
    @($messages) | Select-Object -Last 1
}

function Invoke-McpRequest {
    param([string]$Method, [hashtable]$Params, [switch]$Notification)
    $body = [ordered]@{ jsonrpc = '2.0'; method = $Method }
    $id = $null
    if (-not $Notification) { $script:McpRequestId++; $id = $script:McpRequestId; $body['id'] = $id }
    if ($Params) { $body['params'] = $Params }
    $headers = @{ Authorization = "Bearer $(Get-PerceptionMcpToken)"; Accept = 'application/json, text/event-stream'; 'MCP-Protocol-Version' = '2025-06-18' }
    if ($script:McpSessionId) { $headers['Mcp-Session-Id'] = $script:McpSessionId }
    $response = Invoke-WebRequest -Method POST -Uri $script:McpEndpoint -Headers $headers -Body ($body | ConvertTo-Json -Depth 12 -Compress) -ContentType 'application/json' -TimeoutSec 180
    $session = @($response.Headers['Mcp-Session-Id']) | Select-Object -First 1
    if ($session) { $script:McpSessionId = "$session" }
    if ($Notification) { return }
    $text = if ($response.Content -is [byte[]]) { [Text.Encoding]::UTF8.GetString($response.Content) } else { "$($response.Content)" }
    $message = ConvertFrom-McpPayload -Text $text -Id $id
    if ($message.PSObject.Properties['error'] -and $message.error) { throw "MCP $Method failed: $($message.error.code) $($message.error.message)" }
    $message.result
}

function Connect-PerceptionMcp {
    if ($script:McpConnected) { return }
    $script:McpSessionId = $null
    $null = Invoke-McpRequest -Method 'initialize' -Params @{ protocolVersion = '2025-06-18'; capabilities = @{}; clientInfo = @{ name = 'Perception-Operation-Console'; version = '1.0' } }
    Invoke-McpRequest -Method 'notifications/initialized' -Notification
    $script:McpConnected = $true
}

# Call one read-only MCP tool and return its structured result, or its text parsed as JSON when it is JSON.
function Invoke-McpTool {
    param([string]$Name, [hashtable]$Arguments = @{})
    if ($script:McpReadTools -notcontains $Name) { throw "The MCP tool $Name is not one this read-only tool calls." }
    Connect-PerceptionMcp
    ConvertFrom-McpToolResult -Name $Name -Result (Invoke-McpRequest -Method 'tools/call' -Params @{ name = $Name; arguments = $Arguments })
}

# The structured result of an MCP tool call, or its text parsed as JSON when it is JSON.
function ConvertFrom-McpToolResult {
    param([string]$Name, [object]$Result)
    $result = $Result
    $text = (@($result.content) | Where-Object { $_.type -eq 'text' } | ForEach-Object { $_.text }) -join "`n"
    if ($result.PSObject.Properties['isError'] -and $result.isError) { throw "MCP tool $Name failed: $text" }
    if ($result.PSObject.Properties['structuredContent'] -and $null -ne $result.structuredContent) { return $result.structuredContent }
    if ($text -match '^\s*[\[{]') { try { return ($text | ConvertFrom-Json -Depth 64) } catch { Write-Verbose 'Not JSON.' } }
    [pscustomobject]@{ text = $text }
}

# Every item of a paged MCP tool, following continuationToken.
function Get-McpPaged {
    param([string]$Name, [hashtable]$Arguments = @{}, [int]$Max = 100000)
    $n = 0
    $token = $null
    do {
        $args2 = @{} + $Arguments
        if ($token) { $args2['continuationToken'] = $token }
        $page = Invoke-McpTool -Name $Name -Arguments $args2
        foreach ($v in @($page.value)) { if ($null -ne $v -and $n -lt $Max) { $v; $n++ } }
        $token = if ($page.PSObject.Properties['continuationToken']) { [string]$page.continuationToken } else { '' }
    } while ($token -and $n -lt $Max)
}

# Playbooks and the playbook each session ran. No hunting or audit record names the playbook. The Perception MCP server lists
# playbooks with their agents and inputs, and tags each session with its playbook and how it was started. Neither it nor the
# Perception API lists every playbook, so the Playbooks page joins both with the ones only the portal offers (Get-RunPlaybooks).
function ConvertTo-AgentDisplayName {
    param([string]$Id)
    $short = $Id -replace '^(Global\.)?Microsoft\.Defender\.', ''
    if ($script:InternalAgentNames.ContainsKey($short)) { return $script:InternalAgentNames[$short] }
    $short -creplace '([a-z])([A-Z])', '$1 $2'
}

# $Playbook is the MCP server's record and $Run the row Run playbook shows; either can be missing. $NotChecked says why the
# console could not find out what it can start.
function ConvertTo-PlaybookRow {
    param([object]$Playbook, [object]$Run, [string]$NotChecked)
    $inputs = foreach ($t in @($Playbook.triggers)) {
        foreach ($i in @($t.inputs)) {
            if (-not $i) { continue }
            '{0} ({1}{2})' -f $i.displayName, (@($i.acceptedInputTypes) -join ' or '), $(if ($i.required) { ', required' } else { ', optional' })
        }
    }
    $here, $how = if ($NotChecked) { 'Not checked', $NotChecked }
                  elseif (-not $Run) { '', '' }
                  elseif ($Run.CanRun) { 'Available', ('Run playbook... in Run mode' + $(if ($Run.Via -eq 'Mcp') { ', through the Perception MCP server' })) }
                  else { 'Portal only', $Run.Reason }
    [pscustomobject][ordered]@{
        Playbook    = if ($Playbook) { "$($Playbook.displayName)" } else { "$($Run.Playbook)" }
        RunHere     = $here
        HowToRun    = $how
        Description = if ("$($Run.Description)") { "$($Run.Description)" } else { "$($Playbook.description)" }
        Agents      = if ($Playbook) { @($Playbook.agents | ForEach-Object { ConvertTo-AgentDisplayName "$($_.id)" }) -join ', ' } else { "$($Run.Agents)" }
        Inputs      = if ($Playbook) { @($inputs) -join '; ' } else { "$($Run.Inputs)" -replace '^None$', '' }
        Sessions    = 0
        Manual      = 0
        Automated   = 0
        NotRecorded = 0
        LastRun     = ''
        PlaybookKey = if ($Playbook) { "$($Playbook.uniqueName)" } else { "$($Run.UniqueName)" }
        PlaybookId  = if ($Playbook) { "$($Playbook.id)" } else { "$($Run.Id)" }
        PortalLink  = if ("$($Playbook.webUrl)") { "$($Playbook.webUrl)" } else { "$($Run.WebUrl)" }
    }
}

# A playbook's name from its id: from the names given, else from the ones known to be in the portal, else the id in words.
function Get-PlaybookTitle {
    param([string]$Key, [hashtable]$Names = @{})
    if (-not $Key) { return '' }
    if ($Names[$Key]) { return $Names[$Key] }
    if ($Key -eq $script:InvestigateKey) { return 'Investigate attack' }
    $known = $script:PortalPlaybooks | Where-Object UniqueName -EQ $Key | Select-Object -First 1
    if ($known) { return $known.Playbook }
    $words = $Key -replace '-', ' '
    $words.Substring(0, 1).ToUpperInvariant() + $words.Substring(1)
}

# A time from the MCP server as UTC text. JSON parsing has already turned most of them into dates; the text of one has no zone.
function ConvertFrom-McpTime {
    param([object]$Value)
    if (-not "$Value") { return '' }
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) { return ConvertTo-UtcText $Value }
    try { ConvertTo-UtcText ([datetimeoffset]::Parse("$Value", [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal)) } catch { "$Value" }
}

function ConvertTo-McpSessionRow {
    param([object]$Session)
    $tags = @($Session.tags | ForEach-Object { "$_" })
    $playbook = @($tags | Where-Object { $_ -like 'playbookId=*' } | ForEach-Object { $_.Substring(11) }) | Select-Object -First 1
    $method = @($tags | Where-Object { $_ -like 'method:*' } | ForEach-Object { $_.Substring(7) }) | Select-Object -First 1
    [pscustomobject][ordered]@{
        SessionId   = "$($Session.id)"
        PlaybookKey = "$playbook"
        StartedHow  = if ($method) { "$method" } else { 'Not recorded' }
        Status      = (@("$($Session.status)", "$($Session.statusDetail)") | Where-Object { $_ }) -join ', '
        Inputs      = Format-McpSessionInput -Session $Session -Tags $tags
        Created     = ConvertFrom-McpTime $Session.createdAt
        SessionName = "$($Session.displayName)"
    }
}

# A session's inputs. Some playbooks, such as Reduce exposures risk, take an input that is not one of the API's input types:
# it is then only in an "input:" tag, and the CVEs it names only in the session's name.
function Format-McpSessionInput {
    param([object]$Session, [string[]]$Tags)
    $typed = @($Session.inputs | Where-Object { $_ } | ForEach-Object {
            if ($script:MaskedInputKinds -contains "$($_.type)" -or "$($_.displayName) $($_.value)" -match $script:CredentialPattern) { "$($_.type): [masked]" }
            elseif ("$($_.displayName)") { "$($_.displayName)" } elseif ("$($_.type)$($_.value)") { "$($_.type): $($_.value)" } })
    if ($typed) { return ($typed -join '; ') }
    $tagged = @($Tags | Where-Object { $_ -like 'input:*' } | ForEach-Object {
            $name, $value = $_.Substring(6) -split '=', 2
            $value = if ($script:MaskedInputKinds -contains ($name -replace '-') -or "$value" -match $script:CredentialPattern) { '[masked]' } else { "$value" -replace '^synthetic:', '' -replace '-', ' ' }
            '{0}: {1}' -f (($name -replace '-', ' ').Substring(0, 1).ToUpperInvariant() + ($name -replace '-', ' ').Substring(1)), $value
        })
    $cves = @([regex]::Matches("$($Session.displayName)", 'CVE-\d{4}-\d{4,}') | ForEach-Object Value | Select-Object -Unique)
    if ($cves) { $tagged += 'CVEs: ' + ($cves -join ', ') }
    $tagged -join '; '
}

# The MCP server returns only the sessions of the last 7 days and has no date filter (seen live; not documented). Older ones come
# from the Perception API in the MCP server's shape; that server still reads them by id. The API can refuse a filter that starts
# exactly 30 days back.
function Get-OlderSession {
    param([datetime]$Since, [string[]]$Known = @())
    $iso = { param($d) if ($d) { ([datetime]$d).ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture) } else { '' } }
    foreach ($s in @(Get-PerceptionSessionList -Start $Since.AddMinutes(10) -End (Get-Date).ToUniversalTime().AddDays(-6))) {
        if ("$($s.id)" -in $Known) { continue }
        [pscustomobject]@{ id = "$($s.id)"; status = $s.status; statusDetail = $s.statusDetail; displayName = $s.displayName; tags = $s.tags; inputs = $null; createdAt = & $iso $s.createdDateTime; updatedAt = & $iso $s.lastModifiedDateTime }
    }
}

# Every playbook with whether the console can start it, and every session created in the last $Days days with its playbook, start
# method, status and inputs. A playbook that only a session names is listed too, so a new one is never missed.
function Get-PlaybookData {
    param([int]$Days = 7)
    $offered = [pscustomobject]@{ Asked = $true; Playbooks = @((Invoke-McpTool -Name 'list_playbooks').value | Where-Object { $_ }) }
    $problem = ''
    try { $runs = @(Get-RunPlaybooks -Offered $offered) }
    catch {
        $problem = 'The Perception API could not be read: {0}' -f $_.Exception.Message.Split([Environment]::NewLine)[0]
        $runs = @(Join-PlaybookSources -Offered $offered)
    }
    $playbooks = [Collections.Generic.List[object]]::new()
    foreach ($r in @($runs | Sort-Object @{ Expression = { -not $_.CanRun } }, Playbook)) {
        $m = @($offered.Playbooks | Where-Object { "$($_.uniqueName)" -eq $r.UniqueName -or "$($_.displayName)" -eq $r.Playbook }) | Select-Object -First 1
        $playbooks.Add((ConvertTo-PlaybookRow -Playbook $m -Run $r -NotChecked $problem))
    }
    $since = (Get-Date).ToUniversalTime().AddDays(-$Days)
    $sessions = [Collections.Generic.List[object]]::new()
    $token = $null
    do {
        $arguments = @{ pageSize = 100 }
        if ($token) { $arguments['continuationToken'] = $token }
        $page = Invoke-McpTool -Name 'list_sessions' -Arguments $arguments
        $older = $false
        foreach ($s in @($page.value)) {
            if (-not $s) { continue }
            if ($s.createdAt -and ([datetime](ConvertFrom-McpTime $s.createdAt)).ToUniversalTime() -lt $since) { $older = $true; continue }
            $sessions.Add((ConvertTo-McpSessionRow $s))
        }
        $token = if ($page.PSObject.Properties['continuationToken']) { [string]$page.continuationToken } else { '' }
    } while ($token -and -not $older)
    $note = ''
    if ($Days -gt 7) {
        try { foreach ($s in @(Get-OlderSession -Since $since -Known @($sessions.SessionId))) { $sessions.Add((ConvertTo-McpSessionRow $s)) } }
        catch { $note = 'Sessions older than 7 days could not be read: {0}' -f $_.Exception.Message.Split([Environment]::NewLine)[0] }
    }
    # Perception records no start method for a session started through the MCP server, and the user it names does not show that
    # a person started it. The console knows the ones a person started from its own Run window.
    $mine = @(Read-RunList -Days $Days).SessionId
    $names = @{}; foreach ($p in $playbooks) { $names[$p.PlaybookKey] = $p.Playbook }
    foreach ($s in $sessions) {
        if ($s.StartedHow -eq 'Not recorded' -and $mine -contains $s.SessionId) { $s.StartedHow = 'Manual' }
        if ($s.PlaybookKey -and -not $names[$s.PlaybookKey]) {
            $names[$s.PlaybookKey] = "$(Get-PlaybookTitle $s.PlaybookKey) (not in the playbook catalog)"
            $playbooks.Add((ConvertTo-PlaybookRow -Run ([pscustomobject]@{ Playbook = $names[$s.PlaybookKey]; UniqueName = $s.PlaybookKey; CanRun = $false; WebUrl = Get-PlaybookLink $s.PlaybookKey
                            Reason = 'Only the sessions of this tenant name it: start it in the Defender portal' })))
        }
        $s | Add-Member -NotePropertyName Playbook -NotePropertyValue "$($names[$s.PlaybookKey])" -Force
    }
    foreach ($p in $playbooks) {
        $runs = @($sessions | Where-Object PlaybookKey -eq $p.PlaybookKey)
        $p.Sessions = $runs.Count
        $p.Manual = @($runs | Where-Object StartedHow -eq 'Manual').Count
        $p.NotRecorded = @($runs | Where-Object StartedHow -eq 'Not recorded').Count
        $p.Automated = $runs.Count - $p.Manual - $p.NotRecorded
        $p.LastRun = "$(@($runs | Sort-Object Created -Descending | Select-Object -First 1).Created)"
    }
    [pscustomobject]@{ Playbooks = $playbooks.ToArray(); Sessions = @($sessions); Note = $note }
}

# ---------------------------------------------------------------------------------------------
# Run mode. The console changes nothing unless it is started with -AllowRun. Then the Playbooks page can start a session from a
# playbook through the Perception API in Microsoft Graph, which logs every call with the person who made it. A playbook that the
# Perception API does not list is started through the Perception MCP server once that server lists it (Update-OfferedPlaybooks).
# The playbooks that test a live web application are started through that server too, because it describes their inputs
# (WebInputKinds). A playbook neither service offers can only be started in the Defender portal.
# ---------------------------------------------------------------------------------------------
$script:RunInputKinds = [ordered]@{
    defenderIncidentId           = 'Defender incident id'
    defenderAlertId              = 'Defender alert id'
    defenderTriageAlertId        = 'Alert to triage'
    defenderThreatIntelligenceId = 'Threat intelligence article id'
    azureSubscriptionId          = 'Azure subscription'
    azureIdentityId              = 'Managed identity'
    keyword                      = 'Keyword'
}

# Inputs of the playbooks that test a live web application, sent only through the MCP server.
$script:WebInputKinds = [ordered]@{
    target           = 'Web application domain'
    targetExclusions = 'Exclusions'
    attackCategory   = 'Security tests'
    actionApproval   = 'Approval setting'
}
$script:WebCaution = 'This tests a live web application, and the agent contacts it as soon as the session starts. Test only an application you own or are authorised to test, on a domain verified in the Defender portal. The agent asks for approval of its test plan there before active testing. To give sign-in details, request headers or code-scanning findings, start it in the portal.'

function Get-RunKindName {
    param([string]$Kind)
    if ($script:RunInputKinds.Contains($Kind)) { $script:RunInputKinds[$Kind] } elseif ($script:WebInputKinds.Contains($Kind)) { $script:WebInputKinds[$Kind] } else { $Kind }
}

# Inputs the Perception API is not sent, named as people know them.
$script:PortalInputKinds = [ordered]@{
    target = 'a web application target'
    targetExclusions = 'target exclusions'; authentication = 'sign-in details'; customHeader = 'request headers'; attackCategory = 'attack categories'
    actionApproval = 'action approval'; codeAnalysis = 'code analysis'; entraUserId = 'a user'; breakGlassExclusions = 'emergency access accounts to exclude'
}

# A playbook's page in the Defender portal.
function Get-PlaybookLink {
    param([string]$Key)
    'https://security.microsoft.com/perception/playbooks' + $(if ($Key -match '^[A-Za-z0-9-]{1,100}$') { "?playbookId=$Key" })
}

function ConvertTo-RunPlaybookRow {
    param([object]$Definition)
    $known = $script:PortalPlaybooks | Where-Object UniqueName -EQ "$($Definition.uniqueName)" | Select-Object -First 1
    $kinds = @($Definition.acceptedInputTypes | ForEach-Object { "$_" } | Where-Object { $_ })
    $blocked = @($kinds | Where-Object { -not $script:RunInputKinds.Contains($_) })
    # The target says enough; the other inputs of a web application test only refine it.
    if ($blocked -contains 'target') { $blocked = @('target') }
    [pscustomobject][ordered]@{
        Playbook    = "$($Definition.displayName)"
        Description = "$($Definition.description)"
        Inputs      = if ($kinds) { (@($kinds | ForEach-Object { Get-RunKindName $_ }) -join ', ') } else { 'None' }
        CanRun      = -not $blocked
        Reason      = if ($blocked) { 'It takes {0}, which the console does not start sessions with: start it in the Defender portal' -f ((@($blocked | ForEach-Object { if ($script:PortalInputKinds.Contains($_)) { $script:PortalInputKinds[$_] } else { $_ } }) | Select-Object -Unique) -join ' or ') } else { '' }
        Kinds       = $kinds
        WebUrl      = if ("$($Definition.webUrl)" -match '^https://security\.microsoft\.com/') { "$($Definition.webUrl)" } else { Get-PlaybookLink "$($Definition.uniqueName)" }
        Id          = "$($Definition.id)"
        UniqueName  = "$($Definition.uniqueName)"
        Via         = 'Graph'
        McpInputs   = @()
        Agents      = "$($known.Agents)"
        Caution     = if ($kinds -contains 'target') { $script:WebCaution } else { "$($known.Caution)" }
    }
}

# Playbooks the Defender portal offers that the Perception API, the MCP server or both do not list, by the id the portal and the
# session tags use. An entry is shown only while the API does not list the playbook, and is startable only once a service offers it.
$script:IdentityCaution = 'An administrator approves or rejects each policy it proposes. Emergency access accounts are not excluded automatically and cannot be chosen here: to exclude them, start it in the Defender portal.'
$script:PortalPlaybooks = @(
    [pscustomobject]@{ Playbook = 'Detect emerging threats'; UniqueName = 'detect-emerging-threats'; Inputs = 'Threat intelligence article'; Agents = 'Threat Intelligence Agent, Detection Authoring Agent'; Note = ''; Caution = ''; Description = 'Analyze a threat intelligence article and propose custom detection rules for the threats it describes.' }
    [pscustomobject]@{ Playbook = 'Hunt for a threat'; UniqueName = 'hunt-threat-activity'; Inputs = 'Threat intelligence article'; Agents = 'Threat Intelligence Agent, Threat Hunting Agent'; Note = ''; Caution = ''; Description = 'Hunt for signs of the threat a Microsoft threat intelligence article describes, and report whether there is evidence of impact in your environment.' }
    [pscustomobject]@{ Playbook = 'Remediate incident'; UniqueName = 'remediate-ai-driven-attack'; Inputs = 'Defender incident'; Agents = 'Incident Remediation Agent'; Note = 'It is in preview, and the portal does not list it in every tenant yet, even with the Incident Remediation Agent set up'; Caution = ''; Description = 'Investigate a Defender incident and propose remediation actions, each of which runs only after a person approves it.' }
    [pscustomobject]@{ Playbook = 'Reduce exposures risk'; UniqueName = 'reduce-exposures-risk'; Inputs = 'Exposure recommendations'; Agents = 'Risk Reduction Agent'; Note = ''; Caution = ''; Description = 'Build a risk reduction plan across devices and cloud environments for the exposure recommendations you choose, such as vulnerabilities with critical CVEs.' }
    [pscustomobject]@{ Playbook = 'Reduce credential phishing risk'; UniqueName = 'phishing-resistant-authentication'; Inputs = 'None'; Agents = 'Identity Risk Reduction Agent'; Note = ''; Caution = $script:IdentityCaution; Description = 'Check how ready administrators are for phishing-resistant authentication, and propose a Conditional Access policy that requires it.' }
    [pscustomobject]@{ Playbook = 'Close identity attack paths used in your environment'; UniqueName = 'threat-informed-posture-hardening'; Inputs = 'None'; Agents = 'Identity Risk Reduction Agent'; Note = ''; Caution = $script:IdentityCaution; Description = 'Find and address Conditional Access gaps for users targeted by identity-based attacks, such as device code phishing.' }
)

# The playbooks the MCP server lists. It is asked only when the console is already signed in to it, so this never opens a sign-in.
function Get-OfferedPlaybooks {
    $none = [pscustomobject]@{ Asked = $false; Playbooks = @() }
    if (-not $script:McpAccessToken) { return $none }
    try { [pscustomobject]@{ Asked = $true; Playbooks = @((Invoke-McpTool -Name 'list_playbooks').value | Where-Object { $_ }) } } catch { Write-Verbose $_.Exception.Message; $none }
}

# Every playbook once: those the Perception API lists, then those only the portal or the MCP server offers.
function Get-RunPlaybooks {
    param([object]$Offered)
    if (-not $Offered) { $Offered = Get-OfferedPlaybooks }
    $listed = @(Get-GraphAll -Uri "$script:GraphBeta/security/agenticSecurity/playbookDefinitions" | ForEach-Object { ConvertTo-RunPlaybookRow $_ })
    @(Join-PlaybookSources -Listed $listed -Offered $Offered | Sort-Object Playbook)
}

function Join-PlaybookSources {
    param([object[]]$Listed = @(), [object]$Offered)
    $rows = @($script:PortalPlaybooks | Where-Object { $_.Playbook -notin $Listed.Playbook -and $_.UniqueName -notin $Listed.UniqueName })
    $names = @($Listed) + $rows
    # A playbook the MCP server lists and nothing else does, such as one Microsoft has just added.
    $rows += @($Offered.Playbooks | Where-Object { "$($_.displayName)" -notin $names.Playbook -and "$($_.uniqueName)" -notin $names.UniqueName } | ForEach-Object {
            [pscustomobject]@{ Playbook = "$($_.displayName)"; UniqueName = "$($_.uniqueName)"; Inputs = 'None'; Agents = ''; Note = ''; Caution = ''; Description = "$($_.description)".Trim() }
        })
    $rows = @($rows | ForEach-Object {
            $reason = if ($Offered.Asked) { 'Only the Defender portal offers it so far, so start it there' } else { 'The Perception API does not offer it. The Perception MCP server may: select Load playbooks on the Playbooks page and try again, or start it in the Defender portal' }
            [pscustomobject][ordered]@{
                Playbook = $_.Playbook; Description = $_.Description; Inputs = $_.Inputs; CanRun = $false
                Reason = (@($reason, $_.Note) | Where-Object { $_ }) -join '. '
                Kinds = @(); WebUrl = Get-PlaybookLink $_.UniqueName; Id = ''; UniqueName = $_.UniqueName; Via = ''; McpInputs = @(); Agents = $_.Agents; Caution = $_.Caution
            }
        })
    # A listed playbook that tests a web application is started through the MCP server as well.
    $web = @($Listed | Where-Object { -not $_.CanRun })
    if (-not $Offered.Asked) { foreach ($w in @($web | Where-Object { $_.Kinds -contains 'target' })) { $w.Reason = 'It takes a web application target, which the console sends through the Perception MCP server: select Load playbooks on the Playbooks page and try again, or start it in the Defender portal' } }
    @($Listed | Where-Object CanRun) + @(Update-OfferedPlaybooks -Rows ($web + $rows) -Offered $Offered)
}

# A playbook the console does not start through the Perception API becomes one it starts as soon as the MCP server lists it,
# provided the console can send every input it needs; otherwise it stays one to start in the portal.
function Update-OfferedPlaybooks {
    param([object[]]$Rows, [object]$Offered)
    foreach ($row in @($Rows | Where-Object { $_ })) {
        $m = @($Offered.Playbooks | Where-Object { "$($_.uniqueName)" -eq $row.UniqueName -or "$($_.displayName)" -eq $row.Playbook }) | Select-Object -First 1
        if (-not $m -or "$($m.id)" -notmatch $script:GuidPattern) { continue }
        $defs = @($m.triggers | ForEach-Object { $_.inputs } | Where-Object { $_ })
        $known = { param($d) @($d.acceptedInputTypes | Where-Object { $script:RunInputKinds.Contains("$_") -or $script:WebInputKinds.Contains("$_") }) }
        $usable = @($defs | Where-Object { (& $known $_).Count })
        $unsent = @($defs | Where-Object { $_.required -and $_ -notin $usable })
        $required = @($defs | Where-Object { $_.required -and @($_.acceptedInputTypes) -notcontains 'azureSubscriptionId' })
        $row.Inputs = if ($defs) { (@($defs | ForEach-Object { "$($_.displayName)" }) -join ', ') } else { 'None' }
        if ($unsent.Count -or $required.Count -gt 1) {
            $what = if ($unsent.Count) { @($unsent | ForEach-Object { "$($_.displayName)".ToLowerInvariant() }) -join ' and ' } else { 'more than one input' }
            $row.Reason = "Perception now offers it to other tools, but it takes $what, which the console does not send yet: start it in the Defender portal"
            continue
        }
        $row.CanRun = $true
        $row.Reason = ''
        $row.Via = 'Mcp'
        $row.Id = "$($m.id)"
        $row.Kinds = @($usable | ForEach-Object { & $known $_ } | Select-Object -Unique)
        $row.McpInputs = @($usable | ForEach-Object { [pscustomobject]@{ Key = "$($_.key)"; Types = @(& $known $_); NameRequired = [bool]$_.displayNameRequired; Allowed = @($_.allowedValues | Where-Object { $_ }) } })
        if ($row.Kinds -contains 'target') { $row.Caution = $script:WebCaution }
        if ("$($m.webUrl)" -match '^https://security\.microsoft\.com/') { $row.WebUrl = "$($m.webUrl)" }
    }
    $Rows
}

# Why an input cannot be sent, or an empty string when it can.
$script:GuidPattern = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
$script:ManagedIdentityPattern = '^/subscriptions/[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/resourceGroups/[-\w.()]{1,90}/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/[A-Za-z0-9][A-Za-z0-9_-]{2,127}$'

$script:DomainPattern = '^(?=.{4,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})$'

# $Options holds what goes with the value: Name (the title of the chosen item), and for a web application Exclusions, Tests and
# Authorised.
function Test-RunInput {
    param([object]$Playbook, [string]$Kind, [string]$Value, [string]$Subscription, [hashtable]$Options = @{})
    if (-not $Playbook) { return 'Choose a playbook.' }
    if (-not $Playbook.CanRun) { return "$($Playbook.Playbook) cannot be started from the console: $($Playbook.Reason)." }
    $v = "$Value".Trim()
    if (-not @($Playbook.Kinds).Count) { return $(if ($v) { "$($Playbook.Playbook) takes no input; leave the value empty." } else { '' }) }
    if (@($Playbook.Kinds) -notcontains $Kind) { return "$($Playbook.Playbook) does not take $Kind." }
    if (-not $v) { return "Enter the $((Get-RunKindName $Kind).ToLowerInvariant())." }
    if ($v.Length -gt 400) { return 'The value is longer than 400 characters.' }
    if ($v -match '[\x00-\x1F]') { return 'The value contains a control character.' }
    switch ($Kind) {
        'defenderIncidentId' { if ($v -notmatch '^\d{1,12}$') { return 'An incident id is a number, as shown in the incident page address.' } }
        { $_ -in 'defenderAlertId', 'defenderTriageAlertId' } { if ($v -notmatch '^[A-Za-z0-9_\-]{6,100}$') { return 'An alert id holds letters, digits, dashes and underscores only.' } }
        'defenderThreatIntelligenceId' { if ($v -notmatch '^[A-Za-z0-9_\-]{6,100}$') { return 'An article id holds letters, digits, dashes and underscores only.' } }
        'azureSubscriptionId' { if ($v -notmatch $script:GuidPattern) { return 'An Azure subscription is given by its id, a GUID.' } }
        'azureIdentityId' {
            if ($v -notmatch $script:ManagedIdentityPattern) { return 'A managed identity is given by its Azure resource id: /subscriptions/<id>/resourceGroups/<group>/providers/Microsoft.ManagedIdentity/userAssignedIdentities/<name>.' }
            if (@($Playbook.Kinds) -contains 'azureSubscriptionId') {
                $sub = "$Subscription".Trim()
                if ($sub -notmatch $script:GuidPattern) { return 'Choose the Azure subscription.' }
                if (-not $v.StartsWith("/subscriptions/$sub/", [StringComparison]::OrdinalIgnoreCase)) { return 'The managed identity is not in the chosen subscription.' }
            }
        }
        'target' { return (Test-WebRunInput -Playbook $Playbook -Domain $v -Options $Options) }
    }
    $def = @($Playbook.McpInputs | Where-Object { @($_.Types) -contains $Kind }) | Select-Object -First 1
    if ($def.NameRequired -and -not "$($Options.Name)".Trim()) { return 'Choose the item from the list: this playbook also needs its title.' }
    ''
}

# Why a web application test cannot be started, or an empty string. Perception itself refuses a domain that is not verified.
function Test-WebRunInput {
    param([object]$Playbook, [string]$Domain, [hashtable]$Options)
    if ($Domain -notmatch $script:DomainPattern) { return 'Give the domain only, such as shop.contoso.com, without https:// or a path.' }
    foreach ($e in @($Options.Exclusions | Where-Object { $_ })) {
        if ($e.Length -gt 400 -or $e -match '[\s\x00-\x1F]') { return "An exclusion is one path or subdomain on each line, without spaces: $($e.Substring(0, [Math]::Min(60, $e.Length)))" }
        if ($e -match '^/.') { continue }
        $part = $e -split '/', 2
        if ($part[0] -notmatch $script:DomainPattern) { return "An exclusion is a path that starts with /, or a subdomain: $e" }
        if ($part[0] -eq $Domain) { if ($part.Count -lt 2 -or -not $part[1]) { return 'An exclusion covers the whole domain, so nothing would be tested.' } }
        elseif (-not $part[0].EndsWith(".$Domain", [StringComparison]::OrdinalIgnoreCase)) { return "An exclusion is not part of ${Domain}: $e" }
    }
    $allowed = @($Playbook.McpInputs | Where-Object { @($_.Types) -contains 'attackCategory' } | ForEach-Object { $_.Allowed } | Where-Object { $_ } | ForEach-Object { "$($_.value)" })
    if ($allowed) {
        if (-not @($Options.Tests).Count) { return 'Choose at least one security test.' }
        if (@($Options.Tests | Where-Object { $_ -notin $allowed }).Count) { return 'A chosen security test is not one the playbook offers.' }
    }
    if (-not $Options.Authorised) { return 'Confirm that you are authorised to test this application.' }
    ''
}

# What a web application test covers, for the confirmation and the list of runs.
function Get-WebRunLines {
    param([object]$Playbook, [hashtable]$Options)
    if (@($Playbook.Kinds) -contains 'targetExclusions') { "Exclusions: $(if (@($Options.Exclusions).Count) { @($Options.Exclusions) -join ', ' } else { 'none' })" }
    if (@($Playbook.Kinds) -contains 'attackCategory') {
        $all = @(@($Playbook.McpInputs | Where-Object { @($_.Types) -contains 'attackCategory' })[0].Allowed).Count
        "Security tests: $(if (@($Options.Tests).Count -eq $all) { 'all' } else { @($Options.Tests) -join ', ' })"
    }
    if (@($Playbook.Kinds) -contains 'actionApproval') { 'Approval: required for the test plan and for risky actions' }
}

# A managed identity goes with the subscription it is in, as the Defender portal sends them, when the playbook takes both.
function New-RunSessionBody {
    param([object]$Playbook, [string]$Kind, [string]$Value, [string]$Subscription)
    $inputs = [Collections.Generic.List[object]]::new()
    if ($Kind -eq 'azureIdentityId' -and @($Playbook.Kinds) -contains 'azureSubscriptionId') { $inputs.Add(@{ kind = 'azureSubscriptionId'; value = "$Subscription".Trim() }) }
    if (@($Playbook.Kinds).Count) { $inputs.Add(@{ kind = $Kind; value = "$Value".Trim() }) }
    @{ 'playbookDefinition@odata.bind' = "$script:GraphBeta/security/agenticSecurity/playbookDefinitions/$($Playbook.Id)"; inputs = $inputs.ToArray() }
}

# Recent values to choose from for one input kind, newest first, each with a readable label. Alerts and incidents come from
# Microsoft Graph, or from Advanced Hunting when Graph refuses; articles from Defender Threat Intelligence where it is licensed.
# Every kind also offers the values used in recent sessions. A source that cannot be read is named in Note.
function Get-RunInputChoices {
    param([string]$Kind, [int]$Days = 30)
    $since = (Get-Date).ToUniversalTime().AddDays(-$Days)
    $stamp = $since.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $choices = [Collections.Generic.List[object]]::new()
    $notes = [Collections.Generic.List[string]]::new()
    $add = { param($Value, $Label, $When) if ("$Value" -and -not @($choices | Where-Object Value -eq "$Value").Count) { $choices.Add([pscustomobject]@{ Value = "$Value"; Label = "$Label"; When = "$When" }) } }
    $day = { param($d) if ($d) { (ConvertTo-UtcText $d).Substring(0, 10) } else { '' } }
    if ($Kind -in 'defenderAlertId', 'defenderTriageAlertId', 'defenderIncidentId') {
        $alerts = @()
        try { $alerts = @(Get-GraphAll -Uri "$script:GraphV1/security/alerts_v2?`$filter=createdDateTime ge $stamp&`$orderby=createdDateTime desc&`$top=100&`$select=id,title,severity,createdDateTime,incidentId" -Max 300) }
        catch {
            $notes.Add('Microsoft Graph did not return alerts, so they come from Advanced Hunting.')
            try {
                $q = "AlertInfo | where Timestamp > ago({0}d) | summarize arg_max(Timestamp, Title, Severity) by AlertId | top 300 by Timestamp desc" -f $Days
                $alerts = @(Invoke-HuntingQuery -Text $q | ForEach-Object { [pscustomobject]@{ id = $_.AlertId; title = $_.Title; severity = $_.Severity; createdDateTime = $_.Timestamp; incidentId = '' } })
            } catch { $notes.Add("Alerts could not be read: $($_.Exception.Message)") }
        }
        if ($Kind -eq 'defenderIncidentId') {
            try {
                foreach ($i in @(Get-DefenderIncidents -Since $since -Max 300)) {
                    & $add $i.id ('Incident {0}: {1} ({2}, {3})' -f $i.id, $i.displayName, $i.severity, (& $day $i.createdDateTime)) (& $day $i.createdDateTime)
                }
            } catch {
                foreach ($a in @($alerts | Where-Object { "$($_.incidentId)" })) {
                    & $add $a.incidentId ('Incident {0}: {1} ({2}, {3})' -f $a.incidentId, $a.title, $a.severity, (& $day $a.createdDateTime)) (& $day $a.createdDateTime)
                }
                if (@($alerts).Count) { $notes.Add('Incidents are named after their latest alert, because the incident list needs SecurityIncident.Read.All.') }
            }
        } else {
            foreach ($a in $alerts) { & $add $a.id ('{0} ({1}, {2})' -f $a.title, $a.severity, (& $day $a.createdDateTime)) (& $day $a.createdDateTime) }
        }
    }
    if ($Kind -eq 'defenderThreatIntelligenceId') {
        try {
            foreach ($a in @(Get-GraphAll -Uri "$script:GraphV1/security/threatIntelligence/articles?`$orderby=createdDateTime desc&`$top=100&`$select=id,title,createdDateTime" -Max 200)) {
                & $add $a.id ('{0} ({1})' -f $a.title, (& $day $a.createdDateTime)) (& $day $a.createdDateTime)
            }
        } catch {
            $why = if ($script:MissingScopes -contains $script:ThreatIntelScope) { "the $($script:ThreatIntelScope) permission, which an administrator consents to once" } else { "a Defender XDR licence and at least Security Reader ($($_.Exception.Message.Split([Environment]::NewLine)[0]))" }
            $notes.Add("Microsoft threat intelligence articles need $why, so only articles used in recent sessions are listed; any other article id can be typed.")
        }
    }
    try {
        # The sessions API refuses a filter that starts exactly 30 days back, and reads best in windows of a few days.
        for ($start = (Get-Date).ToUniversalTime().AddDays(-[Math]::Min($Days, 28)); $start -lt (Get-Date).ToUniversalTime(); $start = $start.AddDays(7)) {
            $f = "createdDateTime ge {0:yyyy-MM-ddTHH:mm:ssZ} and createdDateTime le {1:yyyy-MM-ddTHH:mm:ssZ}" -f $start, $start.AddDays(7)
            foreach ($sess in @(Get-GraphAll -Uri "$script:GraphBeta/security/agenticSecurity/sessions?`$filter=$f&`$expand=inputs&`$top=100" -Max 500)) {
                foreach ($i in @($sess.inputs | Where-Object { "$($_.kind)" -eq $Kind })) {
                    & $add $i.value ('{0} (used in a session, {1})' -f $(if ($i.displayName) { $i.displayName } else { $i.value }), (& $day $sess.createdDateTime)) (& $day $sess.createdDateTime)
                }
            }
        }
    } catch { $notes.Add("Recent sessions could not be read: $($_.Exception.Message)") }
    [pscustomobject]@{ Kind = $Kind; Choices = @($choices | Sort-Object When -Descending); Note = ($notes -join ' ') }
}

# The start_session arguments for a playbook started through the MCP server: each input goes under the key the playbook names.
# A test of a web application always asks for approval: starting it in autonomous mode is left to the Defender portal.
function New-McpStartArguments {
    param([object]$Playbook, [string]$Kind, [string]$Value, [string]$Subscription, [hashtable]$Options = @{})
    $inputs = [Collections.Generic.List[object]]::new()
    $sent = $false
    foreach ($def in @($Playbook.McpInputs)) {
        if (-not $sent -and $Kind -and @($def.Types) -contains $Kind) {
            $in = @{ key = $def.Key; type = $Kind; values = @("$Value".Trim()) }
            if ($def.NameRequired) { $in['displayName'] = "$($Options.Name)".Trim() }
            $inputs.Add($in); $sent = $true
        }
        elseif (@($def.Types) -contains 'targetExclusions') { if (@($Options.Exclusions).Count) { $inputs.Add(@{ key = $def.Key; type = 'targetExclusions'; values = @($Options.Exclusions) }) } }
        elseif (@($def.Types) -contains 'attackCategory') { if (@($Options.Tests).Count -lt @($def.Allowed).Count) { $inputs.Add(@{ key = $def.Key; type = 'attackCategory'; values = @($Options.Tests) }) } }
        elseif (@($def.Types) -contains 'actionApproval') { $inputs.Add(@{ key = $def.Key; type = 'actionApproval'; values = @('required') }) }
        elseif (@($def.Types) -contains 'azureSubscriptionId' -and "$Subscription".Trim()) { $inputs.Add(@{ key = $def.Key; type = 'azureSubscriptionId'; values = @("$Subscription".Trim()) }) }
    }
    @{ playbookId = "$($Playbook.Id)"; inputs = $inputs.ToArray(); method = 'manual' }
}

# A start that failed or timed out can still have created a session, so the console never says that none was started.
$script:UnconfirmedStart = 'Perception did not confirm the start'
function Get-UnconfirmedStartText {
    param([string]$Why)
    '{0}: {1} A session may have been created all the same, and it would be billed. Check Sessions in the Defender portal first. To start again after that, close this window and open Run playbook again.' -f $script:UnconfirmedStart, ($Why.Trim().TrimEnd('.') + '.')
}

# Start a session through the MCP server. It is called once and never retried: a second call after a timeout can start a second
# session. It needs the MCP sign-in the console already holds, so it never opens one.
function Start-McpPlaybookSession {
    param([object]$Playbook, [string]$Kind, [string]$Value, [string]$Subscription, [hashtable]$Options = @{})
    if ($Playbook.Via -ne 'Mcp' -or "$($Playbook.Id)" -notmatch $script:GuidPattern) { throw "$($Playbook.Playbook) is not started through the Perception MCP server." }
    if (-not $script:McpAccessToken) { throw 'The sign-in to the Perception MCP server has expired. Sign in to it again, reopen Run playbook and start the session.' }
    Connect-PerceptionMcp
    $arguments = New-McpStartArguments -Playbook $Playbook -Kind $Kind -Value $Value -Subscription $Subscription -Options $Options
    try { ConvertFrom-McpToolResult -Name 'start_session' -Result (Invoke-McpRequest -Method 'tools/call' -Params @{ name = 'start_session'; arguments = $arguments }) }
    catch { throw (Get-UnconfirmedStartText $_.Exception.Message) }
}

# Start a session as the signed-in user. Perception starts it in the background; the session records the user as its initiator.
# The request is sent once, whichever service takes it.
function Start-PerceptionSession {
    param([object]$Playbook, [string]$Kind, [string]$Value, [string]$Subscription, [hashtable]$Options = @{})
    $problem = Test-RunInput -Playbook $Playbook -Kind $Kind -Value $Value -Subscription $Subscription -Options $Options
    if ($problem) { throw $problem }
    if ($Playbook.Via -eq 'Mcp') { $created = Start-McpPlaybookSession -Playbook $Playbook -Kind $Kind -Value $Value -Subscription $Subscription -Options $Options }
    else {
        $body = New-RunSessionBody -Playbook $Playbook -Kind $Kind -Value $Value -Subscription $Subscription
        try { $created = Invoke-Graph -Method 'POST' -Uri "$script:GraphBeta/security/agenticSecurity/sessions" -Body $body -Once } catch { throw (Get-UnconfirmedStartText $_.Exception.Message) }
    }
    if (-not "$($created.id)") { throw (Get-UnconfirmedStartText 'It returned no session id') }
    [pscustomobject]@{
        SessionId = "$($created.id)"
        Status    = (@("$($created.status)", "$($created.statusDetail)") | Where-Object { $_ }) -join ', '
        Link      = "https://security.microsoft.com/perception/session/$($created.id)"
    }
}

# Stop a session as the signed-in user. Its status is read first, so a session that already finished is left as it is. Perception
# accepts the request and stops the session in the background; a stopped session then reads failed, with the detail stopped.
# What it did before it stopped, and its records, stay.
function Stop-PerceptionSession {
    param([string]$SessionId)
    if ($SessionId -notmatch $script:GuidPattern) { throw "Not a session id: $SessionId" }
    $uri = "$script:GraphBeta/security/agenticSecurity/sessions/$SessionId"
    $before = Invoke-Graph -Uri "$uri`?`$select=id,status,statusDetail"
    if (Test-RunFinished $before.status) {
        return [pscustomobject]@{ SessionId = $SessionId; Requested = $false; Status = "$($before.status)"; Detail = "$($before.statusDetail)" }
    }
    $after = Invoke-Graph -Method 'POST' -Uri "$uri/cancel"
    [pscustomobject]@{ SessionId = $SessionId; Requested = $true; Status = "$($after.status)"; Detail = "$($after.statusDetail)" }
}

# What the console says after a stop request.
function Get-StopResultText {
    param([object]$Result)
    if (-not $Result.Requested) { return 'Session {0} had already finished ({1}), so nothing was changed.' -f $Result.SessionId, ((@($Result.Status, $Result.Detail) | Where-Object { $_ }) -join ', ') }
    'Stop requested for session {0}. Perception stops it in the background; it then shows as failed, stopped.' -f $Result.SessionId
}

# ---------------------------------------------------------------------------------------------
# Runs started from this console: each one's status is read every 30 seconds until it finishes, and a Windows notification
# says so. runs.json in the console's data folder holds them per tenant for 30 days: the Runs window shows the last seven, a run
# still going when the console closes is picked up when it opens again, and the Playbooks page counts them as started by a
# person. It holds ids, the playbook, the input shown at the start, and status; no output.
# ---------------------------------------------------------------------------------------------
$script:RunFinished = @('succeeded', 'failed', 'skipped', 'cancelled', 'canceled')

# A status can carry its detail after a comma, as in "succeeded, completed".
function Test-RunFinished { param([string]$Status) $script:RunFinished -contains "$Status".Split(',')[0].Trim().ToLowerInvariant() }

function Get-RunListPath { Join-Path $script:DataRoot 'runs.json' }

function Read-RunList {
    param([string]$TenantId, [int]$Days = 7)
    $path = Get-RunListPath
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    $since = (Get-Date).ToUniversalTime().AddDays(-$Days)
    try { $all = @(Get-Content -Raw -LiteralPath $path | ConvertFrom-Json | ForEach-Object { ConvertTo-RunRecord $_ }) } catch { Write-Verbose $_.Exception.Message; return @() }
    $when = [datetime]::MinValue
    @($all | Where-Object {
            $_.SessionId -match $script:GuidPattern -and (-not $TenantId -or $_.TenantId -eq $TenantId.ToLowerInvariant()) -and
            [datetime]::TryParse($_.StartedUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$when) -and $when -ge $since
        })
}

function ConvertTo-RunRecord {
    param([object]$Run)
    $time = { param($t) if ($t -is [datetime]) { $t.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { "$t" } }
    [pscustomobject]@{
        StartedUtc = (& $time $Run.StartedUtc); Playbook = "$($Run.Playbook)"; Input = "$($Run.Input)"; Status = "$($Run.Status)"; Detail = "$($Run.Detail)"
        Outputs = "$($Run.Outputs)"; FinishedUtc = (& $time $Run.FinishedUtc); SessionId = "$($Run.SessionId)".ToLowerInvariant(); TenantId = "$($Run.TenantId)".ToLowerInvariant()
    }
}

# Writes this tenant's runs, and keeps its earlier ones for 30 days and every other tenant's.
function Save-RunList {
    param([object[]]$Runs, [string]$TenantId)
    $path = Get-RunListPath
    $others = @()
    if (Test-Path -LiteralPath $path) {
        try { $others = @(Get-Content -Raw -LiteralPath $path | ConvertFrom-Json | Where-Object { "$($_.TenantId)" -ne $TenantId } | ForEach-Object { ConvertTo-RunRecord $_ }) } catch { Write-Verbose $_.Exception.Message }
    }
    $current = @($Runs | Where-Object { $_ } | Select-Object -First 50)
    $earlier = @(Read-RunList -TenantId $TenantId -Days 30 | Where-Object { $_.SessionId -notin $current.SessionId } | Select-Object -First 200)
    $null = New-Item -ItemType Directory -Force -Path $script:DataRoot
    $rows = @($others) + $current + $earlier
    ConvertTo-Json -InputObject @($rows) -Depth 3 | Set-Content -LiteralPath $path -Encoding utf8
}

# The status of each run, and for a finished one how many outputs it has.
function Get-RunStates {
    param([string[]]$SessionIds)
    foreach ($id in @($SessionIds | Where-Object { "$_" -match $script:GuidPattern })) {
        try {
            $r = Invoke-Graph -Uri "$script:GraphBeta/security/agenticSecurity/sessions/$id`?`$select=id,status,statusDetail,lastModifiedDateTime"
            $outputs = ''
            if (Test-RunFinished $r.status) { $outputs = @(Get-GraphAll "$script:GraphBeta/security/agenticSecurity/sessions/$id/outputs").Count }
            [pscustomobject]@{ SessionId = $id; Status = "$($r.status)"; Detail = "$($r.statusDetail)"; Outputs = "$outputs"; Error = '' }
        } catch { [pscustomobject]@{ SessionId = $id; Status = ''; Detail = ''; Outputs = ''; Error = "$($_.Exception.Message)" } }
    }
}

# The runs with the new states applied, and those that finished with this update.
function Merge-RunStates {
    param([object[]]$Runs, [object[]]$States)
    $byId = @{}; foreach ($st in @($States | Where-Object { $_ -and -not $_.Error })) { $byId["$($st.SessionId)".ToLowerInvariant()] = $st }
    $finished = [Collections.Generic.List[object]]::new()
    foreach ($r in @($Runs | Where-Object { $_ })) {
        $st = $byId[$r.SessionId]
        if (-not $st) { continue }
        $was = Test-RunFinished $r.Status
        $r.Status = $st.Status; $r.Detail = $st.Detail; $r.Outputs = $st.Outputs
        if (-not $was -and (Test-RunFinished $st.Status)) {
            $r.FinishedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            $finished.Add($r)
        }
    }
    [pscustomobject]@{ Runs = @($Runs); Finished = $finished.ToArray() }
}

function Get-RunNotice {
    param([object]$Run)
    $outputs = if ("$($Run.Outputs)" -eq '1') { '1 output' } elseif ("$($Run.Outputs)") { "$($Run.Outputs) outputs" } else { 'no outputs yet' }
    $title = if ("$($Run.Status)" -eq 'succeeded') { 'Perception session finished' } else { "Perception session $($Run.Status)" }
    $text = "$($Run.Playbook): $($Run.Status), $outputs."
    if ($Run.Detail -and $Run.Status -ne 'succeeded') { $text += " $($Run.Detail)" }
    [pscustomobject]@{ Title = $title; Text = "$text Click to see the results." }
}

# A session's outputs, saved under the console's data folder; text outputs are read back to show in the session window.
function Get-SessionOutputs {
    param([string]$SessionId, [string]$Folder)
    if ($SessionId -notmatch $script:GuidPattern) { throw "Not a session id: $SessionId" }
    $reason = Get-ScopeSkipReason 'Perception.Read.All'
    if ($reason) { throw $reason }
    if (-not $Folder) { $Folder = Join-Path (Join-Path $script:DataRoot 'outputs') $SessionId.ToLowerInvariant() }
    $base = "$script:GraphBeta/security/agenticSecurity/sessions/$SessionId"
    $n = 0
    foreach ($o in @(Get-GraphAll "$base/outputs")) {
        $n++
        $row = [ordered]@{ Number = $n; Kind = "$($o.kind)"; ContentType = ''; Size = ''; File = ''; Path = ''; Text = ''; Error = '' }
        try {
            $saved = Save-SessionOutput -Uri "$base/outputs/$($o.id)/content" -Folder $Folder -BaseName ('{0:D2}-{1}' -f $n, $o.kind)
            $row.ContentType = $saved.ContentType; $row.Size = '{0:N0} bytes' -f $saved.Bytes; $row.Path = $saved.Path; $row.File = Split-Path -Leaf $saved.Path
            $row.Text = Get-OutputText -Path $saved.Path
        } catch { $row.Error = "$($_.Exception.Message)"; $row.Text = "This output could not be read: $($row.Error)" }
        [pscustomobject]$row
    }
}

# The text to show for a saved output: text formats up to 2 MB; for anything else a pointer to the file.
function Get-OutputText {
    param([string]$Path)
    $ext = [IO.Path]::GetExtension($Path).ToLowerInvariant()
    $size = (Get-Item -LiteralPath $Path).Length
    if ($ext -notin '.md', '.txt', '.json', '.csv', '.html', '.svg') { return "A $ext file of $('{0:N0}' -f $size) bytes. Open file shows it." }
    if ($size -gt 2MB) { return "A $ext file of $('{0:N0}' -f $size) bytes, too large to show here. Open file shows it." }
    $text = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8).TrimStart([char]0xFEFF)
    if ($ext -eq '.json') { try { $text = $text | ConvertFrom-Json -Depth 50 | ConvertTo-Json -Depth 50 } catch { Write-Verbose 'Not JSON.' } }
    $text
}

# Session rows with the playbook, start method, status and inputs added where Perception returned the session.
function Merge-SessionPlaybook {
    param([object[]]$Rows, [object[]]$McpSessions)
    $byId = @{}; foreach ($m in @($McpSessions | Where-Object { $_ })) { $byId["$($m.SessionId)".ToLowerInvariant()] = $m }
    foreach ($r in @($Rows | Where-Object { $_ })) {
        $m = $byId["$($r.SessionId)".ToLowerInvariant()]
        $o = [ordered]@{ Started = $r.Started; Playbook = "$($m.Playbook)"; StartedHow = "$($m.StartedHow)"; Status = "$($m.Status)"; Inputs = "$($m.Inputs)" }
        foreach ($p in $r.PSObject.Properties) { if (-not $o.Contains($p.Name)) { $o[$p.Name] = $p.Value } }
        [pscustomobject]$o
    }
}

# Whether a session is still going on. A session waiting for a person's answer is running too. notStarted with the detail
# completed is what Perception reports when it has lost a session's state, so that is not counted.
function Test-SessionRunning { param([string]$Status) $Status -match '^(running|notStarted)\b' -and $Status -notmatch ',\s*completed$' }

function ConvertTo-LiveSessionRow {
    param([object]$Session, [string[]]$Mine)
    $inputs = @($Session.inputs | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ type = $_.kind; value = $_.value; displayName = $_.displayName } })
    $r = ConvertTo-McpSessionRow ([pscustomobject]@{ id = $Session.id; status = $Session.status; statusDetail = $Session.statusDetail; displayName = $Session.displayName; tags = $Session.tags; inputs = $inputs; createdAt = $Session.createdDateTime })
    if ($r.StartedHow -eq 'Not recorded' -and $Mine -contains $r.SessionId) { $r.StartedHow = 'Manual' }
    $minutes = $null
    if ("$($Session.createdDateTime)" -and "$($Session.lastModifiedDateTime)") { $minutes = [int][Math]::Max(0, ([datetime](ConvertFrom-McpTime $Session.lastModifiedDateTime) - [datetime]$r.Created).TotalMinutes) }
    # A session that did not record how it started can name a user although no person started it.
    $r | Add-Member -NotePropertyMembers ([ordered]@{ Playbook = Get-PlaybookTitle $r.PlaybookKey; Minutes = $minutes; StartedBy = $(if ($r.StartedHow -eq 'Manual') { "$($Session.initiatedBy.user.displayName)" } else { '' }) })
    $r
}

# The sessions as Perception itself reports them now. The Agent 365 records behind the Sessions page arrive after the work they
# describe, so a session that is running or has just ended is only here at first. Running sessions are also asked for on their
# own, because one can have started before the period.
function Get-LiveSessions {
    param([int]$Days = 7)
    $skip = Get-ScopeSkipReason 'Perception.Read.All'
    if ($skip) { throw $skip }
    $now = (Get-Date).ToUniversalTime()
    $all = [ordered]@{}
    foreach ($s in @(Get-PerceptionSessionList -Start $now.AddDays(-$Days).AddMinutes(10) -End $now -WithInputs)) { $all["$($s.id)"] = $s }
    foreach ($s in @(Get-GraphAll "$script:GraphBeta/security/agenticSecurity/sessions?`$filter=$([uri]::EscapeDataString("status eq 'running'"))&`$top=100")) { if ("$($s.id)" -and -not $all.Contains("$($s.id)")) { $all["$($s.id)"] = $s } }
    $runs = @(Read-RunList -Days $Days -TenantId "$($script:ContextInfo.TenantId)")
    # A run started here that the list leaves out is read by its id.
    foreach ($r in @($runs | Where-Object { -not (Test-RunFinished $_.Status) -and -not $all.Contains($_.SessionId) })) {
        try { $s = Invoke-Graph -Uri "$script:GraphBeta/security/agenticSecurity/sessions/$($r.SessionId)"; if ("$($s.id)") { $all["$($s.id)"] = $s } } catch { Write-Verbose $_.Exception.Message }
    }
    $mine = @($runs.SessionId)
    foreach ($s in $all.Values) { ConvertTo-LiveSessionRow -Session $s -Mine $mine }
}

# The Sessions page rows: those from the Agent 365 records with the playbook, start method, status and inputs added, and the
# sessions that have no such record yet. Those have no agents or counts, which is not the same as none.
function Join-LiveSession {
    param([object[]]$Rows, [object[]]$Live, [object[]]$McpSessions, [hashtable]$Names = @{})
    $rows = @($Rows | Where-Object { $_ }); $live = @($Live | Where-Object { $_ })
    $info = [ordered]@{}
    # What Perception reports now comes last, so its status replaces the one read with the playbooks.
    foreach ($m in @($McpSessions | Where-Object { $_ }) + $live) {
        $id = "$($m.SessionId)".ToLowerInvariant(); $old = $info[$id]
        $info[$id] = [pscustomobject]@{
            SessionId = $m.SessionId; Status = $m.Status; Playbook = if ($Names["$($m.PlaybookKey)"]) { $Names["$($m.PlaybookKey)"] } else { "$($m.Playbook)" }
            StartedHow = if ($old -and $m.StartedHow -eq 'Not recorded') { $old.StartedHow } else { $m.StartedHow }; Inputs = if ($old -and -not $m.Inputs) { $old.Inputs } else { $m.Inputs }
        }
    }
    if (-not $info.Count) { return $rows }
    $known = @($rows | ForEach-Object { "$($_.SessionId)".ToLowerInvariant() })
    $new = foreach ($s in $live) {
        if ($known -contains "$($s.SessionId)".ToLowerInvariant()) { continue }
        $how = $info["$($s.SessionId)".ToLowerInvariant()].StartedHow
        [pscustomobject][ordered]@{
            Started = $s.Created; Minutes = $s.Minutes; StartedBy = $s.StartedBy
            Initiation = $(if ($how -eq 'Manual') { 'Started by a user' } elseif ($how -eq 'Not recorded') { 'Not known yet' } else { 'Automated or started by another agent' })
            Agents = ''; ToolCalls = $null; McpToolCalls = $null; SkillCalls = $null; FailedTools = $null; ModelCalls = $null; Outputs = $null; SessionId = $s.SessionId
        }
    }
    @(Merge-SessionPlaybook -Rows (@($rows) + @($new)) -McpSessions @($info.Values) | Sort-Object { "$($_.Started)" } -Descending)
}

# A message's content as text: structured content is kept as JSON.
function ConvertTo-MessageText {
    param([object]$Content)
    if ($null -eq $Content) { return '' }
    if ($Content -is [string]) { return $Content }
    $Content | ConvertTo-Json -Compress -Depth 20
}

# One transcript message as a row. Tool requests read "[Tool Call] name(arguments)" and tool outputs "[Tool Result] name: output",
# so the tool's name is lifted into its own column. Message times come with the server's offset and are written as UTC.
# Messages in the order they were sent: the sequence number is text, and decides between messages of the same millisecond.
$script:MessageOrder = @('Timestamp', { $n = 0L; $null = [long]::TryParse("$($_.Sequence)", [ref]$n); $n })
$script:MaxMessagesPerRun = 5000

# What a transcript leaves out, when an agent run has more messages than are read.
function Get-TranscriptNote {
    param([object[]]$Rows)
    if (@($Rows | Where-Object { $_ } | Group-Object RunId | Where-Object Count -GE $script:MaxMessagesPerRun).Count) { 'Only the first {0:N0} messages of each agent run are read, and at least one run has reached that.' -f $script:MaxMessagesPerRun } else { '' }
}

function ConvertTo-TranscriptRow {
    param([object]$Message, [string]$Agent, [string]$RunId)
    $content = ConvertTo-MessageText $Message.content
    $tool = ''
    if ($content -match '^\[Tool Call\]\s+([^\s(]+)\(') { $tool = $Matches[1] }
    elseif ($content -match '^\[Tool Result\]\s+([^:\s]+):') { $tool = $Matches[1] }
    [pscustomobject][ordered]@{
        Timestamp = ConvertFrom-McpTime $Message.timestamp
        Agent     = $Agent
        Role      = "$($Message.role)"
        Type      = "$($Message.type)"
        Tool      = $tool
        Content   = $content
        Author    = if ($Message.author) { "$($Message.author.role) $($Message.author.id)".Trim() } else { '' }
        TurnId    = "$($Message.turnId)"
        Sequence  = "$($Message.sequenceId)"
        RunId     = $RunId
        MessageId = "$($Message.messageId)"
    }
}

# The approval requests in a transcript and the reply to each. An agent asks with a system message whose data carries an
# interactionId, a kind such as tool_permission, and the prompt (a Web App Pen Test plan, or a remediation action); the
# person answers with a user message carrying the same interactionId and the decision. The reply is the only record of who
# decided and what they decided.
function Get-TranscriptApproval {
    param([object[]]$Rows)
    $requests = [ordered]@{}
    $replies = @{}
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $text = "$($r.Content)".Trim()
        if (-not ($text.StartsWith('[') -or $text.StartsWith('{'))) { continue }
        try { $items = @($text | ConvertFrom-Json -Depth 32) } catch { continue }
        foreach ($i in $items) {
            if ($null -eq $i -or -not $i.PSObject.Properties['data']) { continue }
            $data = $i.data
            if ($null -eq $data -or -not $data.PSObject.Properties['interactionId']) { continue }
            $id = "$($data.interactionId)"
            if ($data.PSObject.Properties['prompt'] -or $data.PSObject.Properties['kind']) {
                if (-not $requests.Contains($id)) { $requests[$id] = [pscustomobject]@{ Row = $r; Data = $data } }
            } elseif (-not $replies.ContainsKey($id)) { $replies[$id] = [pscustomobject]@{ Row = $r; Data = $data } }
        }
    }
    foreach ($id in $requests.Keys) {
        $q = $requests[$id]
        $a = $replies[$id]
        $prompt = "$($q.Data.prompt)"
        $title = @($prompt -split "`r?`n" | ForEach-Object { ($_ -replace '^[\s#*>-]+', '' -replace '\*\*', '').Trim() } | Where-Object { $_ -match '\w' }) | Select-Object -First 1
        if ("$title".Length -gt 120) { $title = "$title".Substring(0, 117) + '...' }
        $decision = ''
        if ($a) {
            $decision = if ($a.Data.PSObject.Properties['decision']) { "$($a.Data.decision)" }
                        else { ($a.Data.PSObject.Properties | Where-Object Name -ne 'interactionId' | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; ' }
        }
        $waited = ''
        if ($a) {
            try {
                $from = [datetimeoffset]::Parse("$($q.Row.Timestamp)", [Globalization.CultureInfo]::InvariantCulture)
                $to = [datetimeoffset]::Parse("$($a.Row.Timestamp)", [Globalization.CultureInfo]::InvariantCulture)
                $waited = [Math]::Round(($to - $from).TotalMinutes, 1)
            } catch { Write-Verbose 'Unreadable message time.' }
        }
        [pscustomobject][ordered]@{
            RequestedAt   = "$($q.Row.Timestamp)"
            Agent         = "$($q.Row.Agent)"
            Kind          = "$($q.Data.kind)"
            Request       = "$title"
            Decision      = if ($a) { $decision } else { 'No reply in the transcript' }
            DecidedAt     = if ($a) { "$($a.Row.Timestamp)" } else { '' }
            DecidedBy     = if ($a) { @("$($a.Row.Author)" -split ' ')[-1] } else { '' }
            WaitedMinutes = $waited
            InteractionId = $id
            Content       = $prompt
        }
    }
}

# How long something has waited, as people say it: 12 min, 3 h 5 min, 2 d 4 h.
function Format-WaitTime {
    param([double]$Minutes)
    if ($Minutes -lt 1) { return 'under 1 min' }
    $span = [TimeSpan]::FromMinutes([Math]::Floor($Minutes))
    if ($span.TotalDays -ge 1) { return '{0} d {1} h' -f [int][Math]::Floor($span.TotalDays), $span.Hours }
    if ($span.TotalHours -ge 1) { return '{0} h {1} min' -f [int][Math]::Floor($span.TotalHours), $span.Minutes }
    '{0} min' -f $span.Minutes
}

# Requests waiting for a person: the sessions the MCP server lists as waiting for input, the agent runs in them that wait, and
# each approval request in those runs that has no reply yet. A session that waits with no approval request in its transcript is
# listed too, as waiting for input. Read with the read tools only; the requests are answered in the Defender portal.
function Get-PendingApprovals {
    param([int]$MaxSessions = 50, [datetime]$Now = (Get-Date).ToUniversalTime())
    $sessions = @(Get-McpPaged -Name 'list_sessions' -Arguments @{ pageSize = 50; filter = "statusDetail eq 'waitingForInput'" } -Max $MaxSessions)
    $note = ''
    # The one that waited longest matters most, and can be older than the sessions the MCP server lists.
    try { $sessions += @(Get-OlderSession -Since $Now.AddDays(-30) -Known @($sessions.id) | Where-Object { "$($_.statusDetail)" -eq 'waitingForInput' }) } catch { $note = "Requests in sessions older than 7 days could not be read: $($_.Exception.Message)" }
    $rows = @(if ($sessions) { Get-ApprovalRows -Sessions $sessions -Now $Now })
    [pscustomobject]@{ Rows = $rows; Note = $note }
}

function Get-ApprovalRows {
    param([object[]]$Sessions, [datetime]$Now)
    $names = @{}
    try { foreach ($p in @((Invoke-McpTool -Name 'list_playbooks').value | Where-Object { $_ })) { $names["$($p.uniqueName)"] = "$($p.displayName)" } } catch { Write-Verbose $_.Exception.Message }
    foreach ($s in $Sessions) {
        $session = ConvertTo-McpSessionRow $s
        $playbook = Get-PlaybookTitle -Key $session.PlaybookKey -Names $names
        $runs = @(Get-McpPaged -Name 'list_agent_runs' -Arguments @{ sessionId = "$($s.id)" })
        $waiting = @($runs | Where-Object { "$($_.statusDetail)" -eq 'waitingForInput' })
        if (-not $waiting) { $waiting = @($runs | Where-Object { "$($_.status)" -eq 'running' }) }
        $found = [Collections.Generic.List[object]]::new()
        foreach ($run in $waiting) {
            $agent = if ($run.agent) { Get-AgentDisplayName "$($run.agent.displayName)" } else { '' }
            $rows = @(Get-McpPaged -Name 'get_agent_run_messages' -Arguments @{ sessionId = "$($s.id)"; agentRunId = "$($run.id)"; pageSize = 200 } -Max 1000 | ForEach-Object { ConvertTo-TranscriptRow -Message $_ -Agent $agent -RunId "$($run.id)" } | Sort-Object $script:MessageOrder)
            foreach ($a in @(Get-TranscriptApproval -Rows $rows | Where-Object { -not $_.DecidedAt })) { $found.Add($a) }
        }
        if (-not $found.Count) {
            $found.Add([pscustomobject]@{ RequestedAt = ConvertFrom-McpTime $s.updatedAt; Agent = (@($waiting | ForEach-Object { if ($_.agent) { Get-AgentDisplayName "$($_.agent.displayName)" } }) -join ', '); Kind = 'waiting for input'; Request = 'The session waits for input that its transcript does not show as an approval request: open it in Defender.'; InteractionId = ''; Content = '' })
        }
        foreach ($a in $found) {
            $minutes = ''
            try { $minutes = [Math]::Round(($Now - [datetimeoffset]::Parse("$($a.RequestedAt)", [Globalization.CultureInfo]::InvariantCulture).UtcDateTime).TotalMinutes, 0) } catch { Write-Verbose 'Unreadable request time.' }
            [pscustomobject][ordered]@{
                Waiting       = if ("$minutes" -ne '') { Format-WaitTime $minutes } else { '' }
                Request       = "$($a.Request)"
                Agent         = "$($a.Agent)"
                Kind          = ("$($a.Kind)" -replace '_', ' ')
                Playbook      = $playbook
                Session       = $session.SessionName
                Inputs        = $session.Inputs
                RequestedAt   = ConvertFrom-McpTime $a.RequestedAt
                WaitedMinutes = $minutes
                SessionId     = $session.SessionId
                InteractionId = "$($a.InteractionId)"
                Content       = "$($a.Content)"
            }
        }
    }
}

# ---------------------------------------------------------------------------------------------
# Incidents page: Defender incidents with the Perception sessions that worked on them, and the verdict and suggested actions from
# each session's report. Reads only. A session belongs to an incident when its input is the incident or one of its alerts.
# ---------------------------------------------------------------------------------------------
$script:AlertInputKinds = @('defenderAlertId', 'defenderTriageAlertId')
$script:InvestigateKey = 'investigate-incident'
$script:MaxIncidents = 500
$script:MaxAlerts = 2000

# Incidents created since a time, newest first. The API documents no sorting or choice of fields, and pages of 50 at most.
function Get-DefenderIncidents {
    param([datetime]$Since, [int]$Max = $script:MaxIncidents)
    $stamp = $Since.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    @(Get-GraphAll -Uri "$script:GraphV1/security/incidents?`$filter=createdDateTime ge $stamp&`$top=50" -Max $Max | Sort-Object { "$(ConvertFrom-McpTime $_.createdDateTime)" } -Descending)
}

# Incidents as their alerts describe them, for a sign-in that can read alerts but not incidents.
function ConvertFrom-AlertsToIncidents {
    param([object[]]$Alerts)
    $rank = @{ high = 3; medium = 2; low = 1 }
    foreach ($g in @($Alerts | Where-Object { $_ -and "$($_.incidentId)" } | Group-Object { "$($_.incidentId)" })) {
        $byTime = @($g.Group | Sort-Object { "$(ConvertFrom-McpTime $_.createdDateTime)" })
        $states = @($g.Group | ForEach-Object { "$($_.status)" })
        [pscustomobject]@{
            id = $g.Name; displayName = "$($byTime[-1].title)"; createdDateTime = $byTime[0].createdDateTime
            severity = "$(@($g.Group | Sort-Object { [int]$rank["$($_.severity)"] } -Descending)[0].severity)"
            status = if (-not @($states | Where-Object { $_ -ne 'resolved' }).Count) { 'resolved' } elseif ($states -contains 'inProgress') { 'inProgress' } else { 'active' }
        }
    }
}

# Where a session stands, from its status. Perception reports a session that could not do its work as succeeded too, which only
# its report shows (ConvertTo-SessionReport).
function Get-SessionState {
    param([string]$Status, [string]$Detail)
    if ($Detail -eq 'waitingForInput') { return 'waiting' }
    if (-not (Test-RunFinished $Status)) { return 'working' }
    if ($Status -eq 'succeeded') { 'finished' } else { 'failed' }
}

function Get-IncidentQueue {
    param([int]$Days = 7)
    $since = (Get-Date).ToUniversalTime().AddDays(-$Days).AddMinutes(10)
    $notes = [Collections.Generic.List[string]]::new()
    $why = { param($e, $scope) if ("$e" -match '403|Forbidden|denied|scope|Unauthorized') { "it needs the $scope permission" } else { "$e".Split([Environment]::NewLine)[0] } }
    $alerts = @(); $alertProblem = ''
    $stamp = $since.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    try { $alerts = @(Get-GraphAll -Uri "$script:GraphV1/security/alerts_v2?`$filter=createdDateTime ge $stamp&`$orderby=createdDateTime desc&`$top=100&`$select=id,title,severity,status,createdDateTime,incidentId" -Max $script:MaxAlerts) }
    catch { $alertProblem = & $why $_.Exception.Message $script:AlertScope }
    try { $incidents = @(Get-DefenderIncidents -Since $since) }
    catch {
        $problem = & $why $_.Exception.Message $script:IncidentScope
        if ($alertProblem) { throw "The incident list could not be read: $problem." }
        $incidents = @(ConvertFrom-AlertsToIncidents $alerts)
        $notes.Add("The incident list could not be read: $problem. Incidents are shown as their alerts describe them, with the title of the latest alert.")
    }
    if ($incidents.Count -ge $script:MaxIncidents) { $notes.Add("Only the newest $($script:MaxIncidents) incidents were read.") }
    if ($alerts.Count -ge $script:MaxAlerts) { $notes.Add("Only the newest $($script:MaxAlerts) alerts were read, so a session started from an older one is not matched.") }

    $sessions = @(); $known = $true
    $skip = Get-ScopeSkipReason 'Perception.Read.All'
    try {
        if ($skip) { throw $skip }
        $sessions = @(Get-PerceptionSessionList -Start $since -End (Get-Date).ToUniversalTime() -WithInputs)
    } catch { $known = $false; $notes.Add("Sessions could not be read, so whether an agent worked on an incident is not known: $("$($_.Exception.Message)".Split([Environment]::NewLine)[0])") }
    $rows = Join-IncidentSession -Incidents $incidents -Alerts $alerts -Sessions $sessions -SessionsKnown $known
    if ($rows.Unmatched) {
        $notes.Add($(if ($alertProblem) { "Alerts could not be read ($alertProblem), so $($rows.Unmatched) sessions started from an alert could not be matched to an incident." }
                else { "$($rows.Unmatched) sessions were started from alerts of older incidents." }))
    }
    [pscustomobject]@{ Days = $Days; Incidents = $rows.Incidents; Note = $notes -join ' ' }
}

# One object per incident with its sessions, newest first. An incident merged into another passes its sessions on and is left out.
function Join-IncidentSession {
    param([object[]]$Incidents, [object[]]$Alerts, [object[]]$Sessions, [bool]$SessionsKnown = $true)
    $merged = @{}; foreach ($i in $Incidents) { if ("$($i.redirectIncidentId)") { $merged["$($i.id)"] = "$($i.redirectIncidentId)" } }
    $final = { param($id) $seen = @(); while ($merged["$id"] -and $seen -notcontains "$id") { $seen += "$id"; $id = $merged["$id"] }; "$id" }
    $ofAlert = @{}; $count = @{}
    foreach ($a in @($Alerts | Where-Object { $_ -and "$($_.incidentId)" })) { $id = & $final $a.incidentId; $ofAlert["$($a.id)"] = $id; $count[$id] = 1 + $count[$id] }
    $found = @{}; $unmatched = 0
    foreach ($s in @($Sessions | Where-Object { $_ })) {
        $tag = @($s.tags | ForEach-Object { "$_" } | Where-Object { $_ -like 'playbookId=*' } | ForEach-Object { $_.Substring(11) }) | Select-Object -First 1
        $ids = [Collections.Generic.HashSet[string]]::new()
        foreach ($in in @($s.inputs | Where-Object { $_ })) {
            if ("$($in.kind)" -eq 'defenderIncidentId') { [void]$ids.Add((& $final $in.value)) }
            elseif ($script:AlertInputKinds -contains "$($in.kind)") { $id = $ofAlert["$($in.value)"]; if ($id) { [void]$ids.Add($id) } else { $unmatched++ } }
        }
        foreach ($id in $ids) {
            if (-not $found.ContainsKey($id)) { $found[$id] = [Collections.Generic.List[object]]::new() }
            $found[$id].Add([pscustomobject]@{
                    SessionId = "$($s.id)"; PlaybookKey = "$tag"; Playbook = Get-PlaybookTitle "$tag"
                    State = Get-SessionState -Status "$($s.status)" -Detail "$($s.statusDetail)"; Status = (@("$($s.status)", "$($s.statusDetail)") | Where-Object { $_ }) -join ', '
                    Created = ConvertFrom-McpTime $s.createdDateTime
                })
        }
    }
    $rows = @(foreach ($i in @($Incidents | Where-Object { $_ -and -not "$($_.redirectIncidentId)" -and "$($_.status)" -ne 'redirected' })) {
            $id = "$($i.id)"
            [pscustomobject]@{
                Id = $id; Title = "$($i.displayName)"; Severity = "$($i.severity)"; Status = "$($i.status)"; AssignedTo = "$($i.assignedTo)"
                Classification = $(if ("$($i.classification)" -in '', 'unknown') { '' } else { Get-ColumnHeader "$($i.classification)" })
                Created = ConvertFrom-McpTime $i.createdDateTime; Alerts = [int]$count[$id]
                Link = $(if ("$($i.incidentWebUrl)" -match '^https://security\.microsoft\.com/') { "$($i.incidentWebUrl)" } else { "https://security.microsoft.com/incident2/$([uri]::EscapeDataString($id))/overview" })
                Sessions = @($found[$id] | Where-Object { $_ } | Sort-Object Created -Descending); SessionsKnown = $SessionsKnown
            }
        })
    [pscustomobject]@{ Incidents = $rows; Unmatched = $unmatched }
}

# What agents did on an incident, the session that says so, and why when it needs a person. A session that failed, or that ended
# without doing its work, never counts as an incident being looked after. A full investigation is preferred to a triaged alert.
function Get-IncidentWork {
    param([object]$Incident, [hashtable]$Reports = @{})
    $answer = { param($Work, $Session, $Report, $Reason) [pscustomobject]@{ Work = $Work; Session = $Session; Report = $Report; Reason = "$Reason" } }
    if (-not $Incident.SessionsKnown) { return (& $answer 'Not known' $null $null 'The Perception sessions could not be read.') }
    $all = @($Incident.Sessions)
    foreach ($s in $all) { if ($s.State -eq 'waiting') { return (& $answer 'Waiting for a person' $s $null 'The agent asked a question or for an approval. Answer it in the Defender portal.') } }
    foreach ($s in $all) { if ($s.State -eq 'working') { return (& $answer 'Working' $s $null '') } }
    $weak = $null
    foreach ($s in @($all | Where-Object State -EQ 'finished' | Sort-Object @{ Expression = { $_.PlaybookKey -ne $script:InvestigateKey } }, @{ Expression = 'Created'; Descending = $true })) {
        $r = $Reports[$s.SessionId]
        if (-not $r) { return (& $answer 'Finished' $s $null 'Its report has not been read yet.') }
        if ($r.Error) { return (& $answer 'Finished' $s $r "Its report could not be read: $($r.Error)") }
        if (-not $r.Problem) { return (& $answer 'Report ready' $s $r '') }
        if (-not $weak) { $weak = & $answer $(if ($r.Outputs) { 'Did not finish' } else { 'No report' }) $s $r $r.Problem }
    }
    if ($weak) { return $weak }
    if ($all) { return (& $answer 'Did not finish' $all[0] $null "The session ended as $($all[0].Status).") }
    & $answer 'No agent yet' $null $null ''
}

function Test-IncidentOpen { param([object]$Row) "$($Row.IncidentStatus)" -ne 'Resolved' }

# Open incidents that wait for someone: no agent, an agent that did not get to a result or that asks something, or a verdict that
# is not a false positive or expected activity.
function Test-IncidentAttention {
    param([object]$Row)
    if (-not (Test-IncidentOpen $Row)) { return $false }
    if ($Row.AgentWork -in 'Working', 'Finished') { return $false }
    -not ($Row.AgentWork -eq 'Report ready' -and $Row.Verdict -in 'False positive', 'Expected activity')
}

function ConvertTo-IncidentRow {
    param([object]$Incident, [hashtable]$Reports = @{})
    $w = Get-IncidentWork -Incident $Incident -Reports $Reports
    $ready = $w.Work -eq 'Report ready'
    $steps = @($w.Report.Actions | Where-Object { $_ })
    [pscustomobject][ordered]@{
        Severity         = Get-ColumnHeader $Incident.Severity
        IncidentId       = $Incident.Id
        Title            = $Incident.Title
        AgentWork        = $w.Work
        Verdict          = if ($ready) { $(if ($w.Report.Verdict) { $w.Report.Verdict } else { 'Not stated' }) } else { '' }
        Confidence       = if ($ready) { $w.Report.Confidence } else { '' }
        Actions          = if ($ready -or $steps) { $steps.Count } else { '' }
        IncidentStatus   = Get-ColumnHeader $Incident.Status
        Created          = $Incident.Created
        Alerts           = if ($Incident.Alerts) { $Incident.Alerts } else { '' }
        Playbook         = "$($w.Session.Playbook)"
        AssignedTo       = $Incident.AssignedTo
        Reason           = $w.Reason
        SuggestedActions = (@(for ($n = 0; $n -lt $steps.Count; $n++) { "$($n + 1). $($steps[$n].Step)" }) -join ' ')
        SessionId        = "$($w.Session.SessionId)"
    }
}

# The incidents in the order to work through them: highest severity first, then newest.
function Get-IncidentRows {
    param([object[]]$Incidents, [hashtable]$Reports = @{})
    $rank = @{ High = 0; Medium = 1; Low = 2 }
    @($Incidents | Where-Object { $_ } | ForEach-Object { ConvertTo-IncidentRow -Incident $_ -Reports $Reports } |
            Sort-Object @{ Expression = { if ($rank.ContainsKey($_.Severity)) { $rank[$_.Severity] } else { 3 } } }, @{ Expression = 'Created'; Descending = $true })
}

# ---------------------------------------------------------------------------------------------
# Session reports. A report is Markdown written by the agents, with no fixed layout: the reader looks for a labelled verdict and
# for a section of steps under the names Perception uses, and says so when there is none. It never guesses a verdict.
# ---------------------------------------------------------------------------------------------
$script:ActionHeadings = '^(next steps|(prioriti[sz]ed )?recommend(ed|ation)s?\b.*|(suggested|response|remediation|containment)( and \w+)? (actions|steps)\b.*|remediation|remediation and response)$'
$script:VerdictWords = '^\W*(?:likely |probable |confirmed )?(?<v>benign|informational|expected activity|true[ -]?positive|false[ -]?positive|undetermined|inconclusive|unknown|not set|unclassified)\b'
$script:NoResultWords = '(could|can)(not| not) be (investigated|triaged|classified|completed|retrieved|established|determined|found|accessed|assessed)|could not (access|complete|retrieve|classify|investigate|triage|find)|unable to (access|complete|retrieve|classify|investigate|triage|find)|no [\w ]{0,30}(verdict|classification) (was|could)|remains? un(verified|determined|classified)|(triage|investigation) (failed|did not complete)'

# Markdown emphasis, links and escapes removed: the text a person reads.
function ConvertFrom-ReportText {
    param([string]$Text)
    $t = $Text -replace '!?\[([^\]]*)\]\([^)]*\)', '$1' -replace '</?(br|strong|b|em|i|u|sub|sup|summary|details)\b[^>]*>', ' ' -replace '\*\*|__|`', '' -replace '(?<![\w*\\])\*(?=\S)|(?<=[^\s\\])\*(?![\w*])', '' -replace '\\([\\_*\[\]()#.+-])', '$1'
    ([Net.WebUtility]::HtmlDecode($t) -replace '\s+', ' ').Trim()
}

# A report as sections: each heading with its level and the lines under it. A line that is only bold text heads a section too,
# below any real heading. The title of a collapsible block, such as an appendix, starts a section of its own, and its end closes
# the one before. Code blocks are left out, because their comments look like headings.
function Get-ReportSections {
    param([string]$Text)
    $section = [pscustomobject]@{ Level = 0; Title = ''; Lines = [Collections.Generic.List[string]]::new() }
    $code = $false
    foreach ($line in ("$Text" -split '\r?\n')) {
        if ($line -match '^\s*(>\s*)*(```|~~~)') { $code = -not $code; continue }
        if ($code) { continue }
        $level = 0; $title = ''
        if ($line -match '^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$') { $level = $Matches[1].Length; $title = $Matches[2] }
        elseif ($line -match '^\s*\*\*([^*]{2,80})\*\*:?\s*$') { $level = 7; $title = $Matches[1] }
        elseif ($line -match '^\s*(?:<details[^>]*>\s*)?<summary[^>]*>(.*?)</summary>') { $level = 1; $title = $Matches[1] }
        elseif ($line -match '^\s*</details>') { $level = 1 }
        elseif ($line -match '^\s*<details[^>]*>\s*$') { continue }
        if (-not $level) { $section.Lines.Add($line); continue }
        $section
        $section = [pscustomobject]@{ Level = $level; Title = ((ConvertFrom-ReportText $title) -replace '^(\d+[.)]|\d+(\.\d+)*)\s+', '' -replace ':$', '').Trim(); Lines = [Collections.Generic.List[string]]::new() }
    }
    $section
}

function New-ReportAction {
    param([string]$Group, [string]$Step, [string]$Detail)
    $cut = { param($t, $n) if ($t.Length -gt $n) { $t.Substring(0, $n - 3).TrimEnd() + '...' } else { $t } }
    [pscustomobject]@{ Group = $Group; Step = (& $cut (ConvertFrom-ReportText $Step).TrimEnd(':') 400); Detail = (& $cut (ConvertFrom-ReportText $Detail) 1200) }
}

# The steps in one section: its list items, else the rows of its first table. Text under an item belongs to it.
function Get-SectionActions {
    param([string[]]$Lines, [string]$Group)
    $items = [Collections.Generic.List[object]]::new(); $base = -1; $columns = $null; $rows = [Collections.Generic.List[object]]::new()
    foreach ($line in $Lines) {
        # A line outside the table ends it, so a second table is not read as more steps.
        if ($rows.Count -and $line -notmatch '^\s*\|') { break }
        if ($line -match '^(\s*)(?:[-*+]|\d+[.)])\s+(?:\[[ xX]\]\s*)?(\S.*)$') {
            $indent = $Matches[1].Replace("`t", '    ').Length; $text = $Matches[2]
            if ($base -lt 0) { $base = $indent }
            if ($indent -gt $base -and $items.Count) { $items[-1].Detail += " $text"; continue }
            if ($text -match '^\*\*(.+?)\*\*[:.]?\s*[-:]?\s*(.*)$') { $items.Add([pscustomobject]@{ Step = $Matches[1].TrimEnd('.', ':'); Detail = $Matches[2] }) }
            else { $items.Add([pscustomobject]@{ Step = $text; Detail = '' }) }
        }
        elseif ($line -match '^\s*\|(.+)\|\s*$') {
            $cells = @($Matches[1] -split '(?<!\\)\|' | ForEach-Object { $_.Trim() })
            if (-not $columns) { $columns = $cells } elseif (-not ($cells -join '' -replace '[-: ]', '')) { continue } else { $rows.Add($cells) }
        }
        elseif ($line -match '^\s+\S' -and $items.Count) { $items[-1].Detail += " $($line.Trim())" }
    }
    if ($items.Count) { foreach ($i in $items) { New-ReportAction -Group $Group -Step $i.Step -Detail $i.Detail }; return }
    if (-not $rows.Count) { return }
    $names = @($columns | ForEach-Object { ConvertFrom-ReportText $_ })
    $at = [Array]::FindIndex([string[]]$names, [Predicate[string]] { param($n) $n -match '(?i)\b(action|step|recommendation)s?\b' })
    if ($at -lt 0) { $at = [Array]::FindIndex([string[]]$names, [Predicate[string]] { param($n) $n -notmatch '(?i)^(#|no\.?|priority|order|)$' }) }
    if ($at -lt 0) { return }
    foreach ($r in $rows) {
        if ($at -ge $r.Count -or -not $r[$at]) { continue }
        $rest = for ($c = 0; $c -lt [Math]::Min($r.Count, $names.Count); $c++) { if ($c -ne $at -and $r[$c] -and $names[$c] -notin '', '#') { "$($names[$c]): $($r[$c].TrimEnd('.'))." } }
        New-ReportAction -Group $Group -Step $r[$at] -Detail ($rest -join ' ')
    }
}

function Get-ReportActions {
    param([object[]]$Sections)
    for ($n = 0; $n -lt $Sections.Count; $n++) {
        if ($Sections[$n].Title -notmatch $script:ActionHeadings) { continue }
        $found = @(Get-SectionActions -Lines $Sections[$n].Lines -Group '')
        for ($m = $n + 1; $m -lt $Sections.Count -and $Sections[$m].Level -gt $Sections[$n].Level; $m++) {
            $inner = @(Get-SectionActions -Lines $Sections[$m].Lines -Group $Sections[$m].Title)
            # A heading with only text under it is itself the step.
            if (-not $inner) { $text = (@($Sections[$m].Lines) -join ' ').Trim(); if ($text) { $inner = @(New-ReportAction -Group '' -Step $Sections[$m].Title -Detail $text) } }
            $found += $inner
        }
        if (-not $found) { $text = (@($Sections[$n].Lines) -join ' ').Trim(); if ($text) { $found = @(New-ReportAction -Group '' -Step $text -Detail '') } }
        if ($found) { return $found }
    }
}

function ConvertTo-VerdictName {
    param([string]$Text)
    if ($Text -notmatch $script:VerdictWords) { return '' }
    switch -Regex ($Matches['v']) { '^true' { 'True positive' } '^false' { 'False positive' } '^(benign|info|expected)' { 'Expected activity' } default { 'Undetermined' } }
}

# The verdict a report states: on a labelled line or table row, as the first line of its verdict section, or in its title.
function Get-ReportVerdict {
    param([object[]]$Sections)
    $lines = @($Sections | ForEach-Object { $_.Title; $_.Lines } | ForEach-Object { (ConvertFrom-ReportText ($_ -replace '^\s*[-*+]\s+', '')) -replace '^\|\s*' -replace '\s*\|$' } | Where-Object { $_ })
    $labelled = { param($label) foreach ($l in $lines) { if ($l -match "^(?:(?:final|overall|incident|alert|triage|investigation) )*(?:$label)\s*[:|]\s*(.+)$") { $Matches[1] } } }
    $name = @(& $labelled 'classification|verdict' | ForEach-Object { ConvertTo-VerdictName $_ } | Where-Object { $_ }) | Select-Object -First 1
    if (-not $name) {
        foreach ($s in @($Sections | Where-Object Title -Match '^(verdict|classification)\b')) {
            $first = @($s.Lines | ForEach-Object { ConvertFrom-ReportText $_ } | Where-Object { $_ }) | Select-Object -First 1
            if ($name = ConvertTo-VerdictName $first) { break }
        }
    }
    if (-not $name) {
        $title = @($lines | Select-Object -First 1) -join ''
        if ($title -match '[:\u2013\u2014-]\s*((true|false) positive)\b') { $name = ConvertTo-VerdictName $Matches[1] }
        elseif ($title -notmatch '(?i)\b(not|no|cannot|could)\b' -and $title -match '\b(?:is|as) an? (?:likely |confirmed )?((?:true|false) positive)\b') { $name = ConvertTo-VerdictName $Matches[1] }
    }
    $confidence = @(& $labelled 'confidence(?: level| score)?')[0]
    if (-not $confidence) { foreach ($l in $lines) { if ($l -match '\b(high|medium|low) confidence\b') { $confidence = $Matches[1]; break } } }
    [pscustomobject]@{
        Verdict       = "$name"
        Confidence    = if ("$confidence" -match '^\W*(high|medium|low|\d{1,3} ?%)') { $Matches[1].Substring(0, 1).ToUpperInvariant() + $Matches[1].Substring(1).ToLowerInvariant() } else { '' }
        Determination = "$(@(& $labelled 'determination')[0])"
    }
}

# The report's own summary: the first paragraph of its summary section, else its first paragraph.
function Get-ReportHeadline {
    param([object[]]$Sections)
    $ordered = @($Sections | Where-Object Title -Match '^((executive|investigation|incident|threat) )?summary$|^verdict and summary$') + @($Sections)
    foreach ($s in $ordered) {
        $text = ''
        foreach ($l in $s.Lines) {
            $plain = $l.Trim()
            if (-not $plain) { if ($text) { break } else { continue } }
            if ($plain -match '^([-*+]\s|\d+[.)]\s|\||>|---)' -or $plain -match '^\*\*[^*]+:\*\*|^\*\*[^*]+\*\*:') { if ($text) { break } else { continue } }
            $text += " $plain"
        }
        $text = ConvertFrom-ReportText $text
        if ($text) { return $(if ($text.Length -gt 900) { $text.Substring(0, 897).TrimEnd() + '...' } else { $text }) }
    }
    ''
}

# What a session's text outputs say. The verdict and the actions come from the report that states a verdict, else from the summary.
function ConvertTo-SessionReport {
    param([string]$SessionId, [object[]]$Outputs, [int]$Total)
    $docs = @(foreach ($o in @($Outputs | Where-Object { $_ -and "$($_.Text)".Trim() })) {
            $sections = @(Get-ReportSections $o.Text)
            [pscustomobject]@{ Kind = "$($o.Kind)"; Sections = $sections; Stated = Get-ReportVerdict $sections; Actions = @(Get-ReportActions $sections | Where-Object { $_ }) }
        })
    $summary = @($docs | Where-Object Kind -EQ 'summary') + @($docs | Where-Object Kind -NE 'summary')
    $stated = @($docs | Where-Object { $_.Stated.Verdict -and $_.Kind -ne 'summary' }) + @($docs | Where-Object { $_.Stated.Verdict }) | Select-Object -First 1
    $steps = @(@($stated) + $summary | Where-Object { $_ -and $_.Actions.Count }) | Select-Object -First 1
    $headline = "$(@($summary | ForEach-Object { Get-ReportHeadline $_.Sections } | Where-Object { $_ })[0])"
    $problem = if (-not $docs) { if ($Total) { 'The session ended without a report that can be read here. Its outputs and transcript may say more.' } else { 'The session ended without a report. The agent''s findings may be in its transcript.' } }
    elseif (-not $stated -and ($headline -split '(?<=[.;])\s')[0] -match $script:NoResultWords) { $headline } else { '' }
    [pscustomobject]@{
        SessionId = $SessionId; Verdict = "$($stated.Stated.Verdict)"; Confidence = "$($stated.Stated.Confidence)"; Determination = "$($stated.Stated.Determination)"
        Headline = $headline; Problem = $problem; Actions = @($steps.Actions | Where-Object { $_ }); Outputs = $docs.Count; Error = ''
    }
}

# The reports of finished sessions, read into memory only: nothing is saved to disk.
function Get-SessionReports {
    param([string[]]$SessionIds)
    foreach ($id in @($SessionIds | Where-Object { "$_" -match $script:GuidPattern })) {
        try {
            $base = "$script:GraphBeta/security/agenticSecurity/sessions/$id/outputs"
            $outputs = @(Get-GraphAll $base)
            $texts = foreach ($o in $outputs) {
                $c = Read-SessionOutput -Uri "$base/$($o.id)/content"
                if ($c.Bytes.Length -le 2MB -and (Get-OutputExtension -Bytes $c.Bytes -Type $c.ContentType) -in '.md', '.txt') { [pscustomobject]@{ Kind = "$($o.kind)"; Text = [Text.Encoding]::UTF8.GetString($c.Bytes).TrimStart([char]0xFEFF) } }
            }
            ConvertTo-SessionReport -SessionId $id -Outputs @($texts) -Total $outputs.Count
        } catch { [pscustomobject]@{ SessionId = $id; Verdict = ''; Confidence = ''; Determination = ''; Headline = ''; Problem = ''; Actions = @(); Outputs = 0; Error = "$($_.Exception.Message)".Split([Environment]::NewLine)[0] } }
    }
}

# The whole transcript of a session: every message of every agent run, oldest first.
function Get-SessionTranscript {
    param([string]$SessionId, [int]$MaxMessagesPerRun = $script:MaxMessagesPerRun)
    $runs = @(Get-McpPaged -Name 'list_agent_runs' -Arguments @{ sessionId = $SessionId })
    $rows = foreach ($run in $runs) {
        $agent = if ($run.agent) { Get-AgentDisplayName "$($run.agent.displayName)" } else { '' }
        foreach ($m in (Get-McpPaged -Name 'get_agent_run_messages' -Arguments @{ sessionId = $SessionId; agentRunId = "$($run.id)"; pageSize = 200 } -Max $MaxMessagesPerRun)) {
            ConvertTo-TranscriptRow -Message $m -Agent $agent -RunId "$($run.id)"
        }
    }
    @($rows | Sort-Object $script:MessageOrder)
}

# A token for the transcript, as data the console can keep and hand to its background work.
function Get-McpTokenInfo {
    param([string]$Tenant, [string]$LoginHint, [string]$Client)
    if (-not $Client) { $Client = $script:GraphCliClientId }
    $null = Get-PerceptionMcpToken -Tenant $Tenant -Client $Client -LoginHint $LoginHint
    $script:McpToken
}

# The transcript and summary of a session for the evidence pack.
function Write-TranscriptSources {
    param([string]$SessionId)
    $started = Get-Date
    $request = 'Perception MCP server: list_agent_runs, get_agent_run_messages'
    try {
        $rows = @(Get-SessionTranscript -SessionId $SessionId)
        Write-Source -Source 'Perception MCP: transcript' -File 'perception-transcript.csv' -Rows $rows -Started $started -Request $request -ErrorText (Get-TranscriptNote $rows) -Status $(if (Get-TranscriptNote $rows) { 'partial' })
        $approvals = @(Get-TranscriptApproval -Rows $rows)
        Write-Source -Source 'Perception MCP: approvals' -File 'perception-approvals.csv' -Rows $approvals -Started $started -Request 'Approval requests and replies read from the transcript' -Status $(if ($approvals.Count) { 'ok' } else { 'skipped' }) -ErrorText $(if ($approvals.Count) { '' } else { 'The transcript holds no approval request.' })
    } catch { Write-Source -Source 'Perception MCP: transcript' -File '' -Rows @() -Started $started -Request $request -ErrorText "$($_.Exception.Message)" }
    $started = Get-Date
    try {
        $summary = Invoke-McpTool -Name 'get_session_summary' -Arguments @{ sessionId = $SessionId }
        $text = "$($summary.text)"
        if ($text) { Set-Content -LiteralPath (Join-Path $script:PackDir 'session-summary.md') -Value $text -Encoding utf8 }
        Write-Source -Source 'Perception MCP: session summary' -File '' -Rows @() -Started $started -Request 'Perception MCP server: get_session_summary' -Status $(if ($text) { 'ok' } else { 'skipped' }) -ErrorText $(if ($text) { 'Saved as session-summary.md' } else { 'The session has no summary.' })
    } catch { Write-Source -Source 'Perception MCP: session summary' -File '' -Rows @() -Started $started -Request 'Perception MCP server: get_session_summary' -ErrorText "$($_.Exception.Message)" }
}

# ---------------------------------------------------------------------------------------------
# Console: data. These shape query rows for the pages and hold no window code, so the tests can reach them.
# ---------------------------------------------------------------------------------------------
$script:ScriptPath = $PSCommandPath

# A query from ./queries with its parameters set, returned as rows ready for a grid.
function Invoke-NamedQuery {
    param([string]$Name, [hashtable]$Parameters = @{})
    $text = Get-QueryText $Name
    foreach ($k in $Parameters.Keys) { $text = Set-KqlParameter -Text $text -Name $k -Value $Parameters[$k] }
    @(Invoke-HuntingQuery -Text $text | ForEach-Object { ConvertTo-FlatRow $_ })
}

# Changes made by Perception agents, from the Microsoft Entra audit log in Microsoft Graph, with the columns of
# perception-agent-policy-changes. Entra can leave an application's id empty and give only its service principal id, which cannot
# be filtered on, so applications are asked for by id or name, and an event counts only when one of its ids is the agent's.
function Get-AgentEntraChange {
    param([int]$Days = 30)
    $users = @{}; $apps = @{}
    foreach ($a in @(Invoke-NamedQuery -Name 'perception-agent-inventory')) {
        if ("$($a.AgentUserId)" -match $script:GuidPattern) { $users["$($a.AgentUserId)".ToLowerInvariant()] = "$($a.AgentName)" }
        if ("$($a.EntraAgentID)" -match $script:GuidPattern) { $apps["$($a.EntraAgentID)".ToLowerInvariant()] = "$($a.AgentName)" }
    }
    $directory = @{}
    if ($apps.Count) { try { $directory = Get-DirectoryObjectName -Ids @($apps.Keys) } catch { Write-Verbose $_.Exception.Message } }
    $names = @(@($apps.Values) + @($directory.Values | ForEach-Object { "$($_.Name)" }) | Where-Object { $_ } | Sort-Object -Unique)
    $tests = @($users.Keys | ForEach-Object { "initiatedBy/user/id eq '$_'" }) + @($apps.Keys | ForEach-Object { "initiatedBy/app/appId eq '$_'" }) +
        @($names | ForEach-Object { "initiatedBy/app/displayName eq '$($_ -replace "'", "''")'" })
    $since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $seen = [Collections.Generic.HashSet[string]]::new()
    # Graph throttles the audit log after a few requests and refuses a filter of more than about 40 tests, so 30 go in each.
    $rows = for ($i = 0; $i -lt $tests.Count; $i += 30) {
        $filter = [uri]::EscapeDataString("activityDateTime ge $since and ($($tests[$i..([Math]::Min($i + 29, $tests.Count - 1))] -join ' or '))")
        foreach ($e in (Get-GraphAll "$script:GraphV1/auditLogs/directoryAudits?`$filter=$filter&`$top=500")) {
            $user = "$($e.initiatedBy.user.id)".ToLowerInvariant()
            $app = @("$($e.initiatedBy.app.appId)", "$($e.initiatedBy.app.servicePrincipalId)" | ForEach-Object { $_.ToLowerInvariant() } | Where-Object { $_ -and $apps.ContainsKey($_) }) | Select-Object -First 1
            $agent = if ($user -and $users.ContainsKey($user)) { $users[$user] } elseif ($app) { $apps[$app] } else { '' }
            if (-not $agent -or $e.activityDisplayName -match '^(Get|List|Validate|Read) ' -or -not $seen.Add("$($e.id)")) { continue }
            $target = @($e.targetResources | Where-Object { $_ }) | Select-Object -First 1
            [pscustomobject][ordered]@{
                Timestamp = ConvertTo-UtcText $e.activityDateTime; Source = 'Entra audit'; Service = "$($e.loggedByService)"; Category = "$($e.category)"
                Operation = "$($e.activityDisplayName)"; Agent = $agent; ActorType = if ($app) { 'Agent identity' } else { 'Agent user' }
                Target = "$($target.displayName)"; TargetId = "$($target.id)"; Result = "$($e.result)"
            }
        }
    }
    @($rows | Sort-Object Timestamp -Descending)
}

# perception-agent-policy-changes, or the Entra part of it from Microsoft Graph when the workspace has neither audit table. Every
# other failure stays one. PolicyChangeNote says which of the two answered, because an empty result must not read as no Intune
# changes when Intune was not read.
$script:PolicyChangeNote = ''
function Invoke-PolicyChangeQuery {
    param([string]$Name = 'perception-agent-policy-changes', [hashtable]$Parameters = @{})
    $script:PolicyChangeNote = ''
    try { return @(Invoke-NamedQuery -Name $Name -Parameters $Parameters) }
    catch { if ("$($_.Exception.Message)" -notmatch $script:MissingTablePattern) { throw } }
    $days = if ("$($Parameters['window'])" -match '^(\d+)d$') { [int]$Matches[1] } else { 30 }
    try { $rows = @(Get-AgentEntraChange -Days $days) }
    catch { throw "$script:NoAuditTables, and the Entra audit log could not be read from Microsoft Graph: $($_.Exception.Message)" }
    $script:PolicyChangeNote = "$script:NoAuditTables`: Entra changes were read from the Entra audit log in Microsoft Graph, and Intune changes are not included."
    $rows
}

# Names and real types for the objects an agent touched. Hunting names most groups and service principals from the exposure
# graph, but few users and no applications or roles, so the rest are read from Microsoft Graph with the signed-in user's
# directory permissions. Graph also returns each object's real type, which explains a failed request for an id of another type,
# such as an agent identity blueprint asked for as a service principal. Without directory read permission the rows stay as
# hunting returned them.
$script:GraphTypeFamily = @{
    user = 'users'; agentUser = 'users'; group = 'groups'; servicePrincipal = 'servicePrincipals'; agentIdentity = 'servicePrincipals'
    agentIdentityBlueprintPrincipal = 'servicePrincipals'; application = 'applications'; agentIdentityBlueprint = 'applications'
    directoryRole = 'directoryRoles'; device = 'devices'; administrativeUnit = 'administrativeUnits'
}

function Get-DirectoryObjectName {
    param([string[]]$Ids)
    $found = @{}
    $ids = @($Ids | Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    for ($i = 0; $i -lt $ids.Count; $i += 1000) {
        $batch = @($ids[$i..([Math]::Min($i + 999, $ids.Count - 1))])
        $page = Invoke-Graph -Method POST -Uri "$script:GraphV1/directoryObjects/getByIds" -Body @{ ids = $batch }
        foreach ($o in @($page.value)) {
            if ($null -eq $o) { continue }
            $type = "$($o.'@odata.type')" -replace '^#microsoft\.graph\.', ''
            $found["$($o.id)".ToLowerInvariant()] = [pscustomobject]@{ Name = "$($o.displayName)"; Type = $type }
        }
    }
    # Reading roles needs a directory role that the rest does not.
    $roles = @(try { Get-GraphAll "$script:GraphV1/roleManagement/directory/roleDefinitions?`$select=id,displayName,templateId" } catch { Write-Verbose $_.Exception.Message })
    foreach ($r in $roles) {
        foreach ($id in @("$($r.id)", "$($r.templateId)") | Where-Object { $_ }) {
            $k = $id.ToLowerInvariant()
            if (-not $found.ContainsKey($k)) { $found[$k] = [pscustomobject]@{ Name = "$($r.displayName)"; Type = 'roleDefinition' } }
        }
    }
    $found
}

function Add-ObjectName {
    param([object[]]$Rows, [hashtable]$Found)
    foreach ($row in @($Rows | Where-Object { $null -ne $_ })) {
        $hit = $Found["$($row.ObjectId)".ToLowerInvariant()]
        $source = if ("$($row.ObjectName)") { 'Defender exposure graph' } else { '' }
        if ($hit) {
            if (-not "$($row.ObjectName)") { $row.ObjectName = $hit.Name; $source = 'Microsoft Graph' }
            $row.ObjectKind = $hit.Type
            $family = $script:GraphTypeFamily[$hit.Type]
            if ([int]"0$($row.Failed)" -gt 0 -and "$($row.FailureCodes)" -match '404' -and $family -and $row.ObjectType -notlike "*$family*" -and $row.ObjectType -notmatch '^directory(Role|Object)') {
                $words = ($hit.Type -creplace '([a-z])([A-Z])', '$1 $2').ToLowerInvariant()
                $article = if ($words -match '^[aeiou]') { 'an' } else { 'a' }
                $row.FailureMeaning = "Not found: the id is $article $words, asked for as $($row.ObjectType)"
            }
        }
        elseif (-not "$($row.ObjectName)" -and [int]"0$($row.Failed)" -gt 0 -and [int]"0$($row.Succeeded)" -eq 0) {
            $row.ObjectName = '(not in the directory)'
        }
        $row | Add-Member -NotePropertyName NameSource -NotePropertyValue $source -Force
    }
    @($Rows)
}

# Incident and alert names for the objects view, from Microsoft Graph. Graph throttles both, so Add-ObjectAlertName names them
# after the view shows.
function Add-SecurityObjectName {
    param([object[]]$Rows, [string[]]$Types = @('incidents'))
    $requests = @{}
    foreach ($row in @($Rows | Where-Object { $null -ne $_ -and -not "$($_.ObjectName)" -and $Types -contains "$($_.ObjectType)" })) {
        $id = [uri]::EscapeDataString("$($row.ObjectId)")
        $requests["$($row.ObjectType)|$($row.ObjectId)"] = if ($row.ObjectType -eq 'incidents') { "/security/incidents/${id}?`$select=displayName" } else { "/security/alerts_v2/${id}?`$select=title" }
    }
    $found = if ($requests.Count) { Invoke-GraphBatch $requests } else { @{} }
    foreach ($row in @($Rows | Where-Object { $null -ne $_ })) {
        $b = $found["$($row.ObjectType)|$($row.ObjectId)"]
        if ($b) {
            $row.ObjectName = "$(@($b.title, $b.displayName) | Where-Object { $_ } | Select-Object -First 1)"
            $row.ObjectKind = if ($row.ObjectType -eq 'incidents') { 'incident' } else { 'alert' }
            $row | Add-Member -NotePropertyName NameSource -NotePropertyValue 'Microsoft Graph' -Force
        }
    }
    @($Rows)
}

function Add-ObjectAlertName {
    param([object[]]$Rows)
    try { Add-SecurityObjectName -Rows $Rows -Types 'incidents', 'alerts_v2' }
    catch { Write-Verbose "Alert names from Graph not available: $($_.Exception.Message)"; @($Rows) }
}

function Invoke-ObjectsTouchedQuery {
    param([string]$Name, [hashtable]$Parameters = @{})
    $rows = @(Invoke-NamedQuery -Name $Name -Parameters $Parameters)
    if (-not $rows -or $rows[0].PSObject.Properties.Name -notcontains 'ObjectId') { return $rows }
    try {
        $directoryIds = @($rows | Where-Object { $_.ObjectType -notin 'incidents', 'alerts_v2' } | ForEach-Object { "$($_.ObjectId)" })
        $found = if ($directoryIds.Count) { Get-DirectoryObjectName -Ids $directoryIds } else { @{} }
        $rows = Add-ObjectName -Rows $rows -Found $found
    }
    catch { Write-Verbose "Object names from Graph not available: $($_.Exception.Message)" }
    @($rows)
}

# Several Graph reads in one request, 20 at a time. Returns each response body by the key it was asked under; reads that fail
# are left out.
function Invoke-GraphBatch {
    param([hashtable]$Requests)
    # A read throttled inside a batch comes back as 429 while the batch itself succeeds, so those reads are sent again after the
    # wait Graph asks for.
    $out = @{}
    $pending = [Collections.Generic.List[string]]::new([string[]]@($Requests.Keys))
    for ($round = 1; $pending.Count -and $round -le 5; $round++) {
        $retry = [Collections.Generic.List[string]]::new()
        $wait = 0
        for ($i = 0; $i -lt $pending.Count; $i += 20) {
            $chunk = @($pending[$i..([Math]::Min($i + 19, $pending.Count - 1))])
            $n = 0; $byId = @{}
            $body = @{ requests = @($chunk | ForEach-Object { $n++; $byId["$n"] = $_; @{ id = "$n"; method = 'GET'; url = $Requests[$_] } }) }
            $resp = Invoke-Graph -Method POST -Uri "$script:GraphV1/`$batch" -Body $body
            foreach ($r in @($resp.responses)) {
                if (-not $r) { continue }
                $key = $byId["$($r.id)"]
                if ([int]$r.status -eq 200) { $out[$key] = $r.body }
                elseif ([int]$r.status -in 429, 503, 504) {
                    $retry.Add($key)
                    $after = 0; if ($r.headers -and [int]::TryParse("$($r.headers.'Retry-After')", [ref]$after)) { $wait = [Math]::Max($wait, $after) }
                }
            }
        }
        $pending = $retry
        if ($pending.Count) { Wait-Responsive ([Math]::Max($wait, 5 * $round)) }
    }
    $out
}

# Names for the work items an agent handled that hunting could not name: alerts older than AlertInfo keeps, incidents,
# threat intelligence articles and users, read from Microsoft Graph with the signed-in user's permissions.
function Add-WorkItemName {
    param([object[]]$Rows, [string[]]$Types = @('Incident', 'Threat intelligence article', 'User', 'Group', 'Service principal', 'Application', 'Directory role', 'Role definition', 'Administrative unit'))
    $directoryTypes = @('User', 'Group', 'Service principal', 'Application', 'Directory role', 'Role definition', 'Administrative unit', 'Device')
    $directoryIds = @($Rows | Where-Object { $null -ne $_ -and -not "$($_.ItemName)" -and $Types -contains "$($_.ItemType)" -and $directoryTypes -contains "$($_.ItemType)" -and "$($_.Item)" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$($_.Item)" })
    $directory = @{}; $directoryRead = $false
    if ($directoryIds.Count) {
        try { $directory = Get-DirectoryObjectName -Ids $directoryIds; $directoryRead = $true }
        catch { Write-Verbose "Directory names not available: $($_.Exception.Message)" }
    }
    $requests = @{}
    foreach ($row in @($Rows | Where-Object { $null -ne $_ -and -not "$($_.ItemName)" -and $Types -contains "$($_.ItemType)" })) {
        $id = [uri]::EscapeDataString("$($row.Item)")
        $url = switch ("$($row.ItemType)") {
            'Alert' { "/security/alerts_v2/${id}?`$select=title,severity,serviceSource" }
            'Incident' { "/security/incidents/${id}?`$select=displayName,severity,status" }
            'Threat intelligence article' { "/security/threatIntelligence/articles/${id}?`$select=title" }
            default { $null }
        }
        if ($url) { $requests["$($row.ItemType)|$($row.Item)"] = $url }
    }
    $found = if ($requests.Count) { Invoke-GraphBatch $requests } else { @{} }
    foreach ($row in @($Rows | Where-Object { $null -ne $_ })) {
        $source = if ($row.PSObject.Properties.Name -contains 'NameSource' -and "$($row.NameSource)") { $row.NameSource } elseif ("$($row.ItemName)") { 'Defender hunting' } else { '' }
        $b = $found["$($row.ItemType)|$($row.Item)"]
        $dir = if ($directoryTypes -contains "$($row.ItemType)" -and "$($row.Item)") { $directory["$($row.Item)".ToLowerInvariant()] }
        if ($dir -and -not "$($row.ItemName)") {
            $row.ItemName = $dir.Name
            if (-not "$($row.Detail)") { $row.Detail = $dir.Type }
            $source = 'Microsoft Graph'
        }
        elseif ($dir) { if (-not "$($row.Detail)") { $row.Detail = $dir.Type } }
        elseif ($directoryRead -and -not "$($row.ItemName)" -and $directoryIds -contains "$($row.Item)" -and [int]"0$($row.Failed)" -gt 0) { $row.ItemName = '(not in the directory)' }
        elseif ($b) {
            $row.ItemName = "$(@($b.title, $b.displayName) | Where-Object { $_ } | Select-Object -First 1)"
            if (-not "$($row.Detail)") {
                $row.Detail = switch ("$($row.ItemType)") {
                    'Alert' { "$($b.severity) severity, $($b.serviceSource)" }
                    'Incident' { "$($b.severity) severity, $($b.status)" }
                    default { '' }
                }
            }
            $source = 'Microsoft Graph'
        }
        $row | Add-Member -NotePropertyName NameSource -NotePropertyValue $source -Force
    }
    @($Rows)
}

function Invoke-WorkItemsQuery {
    param([string]$Name, [hashtable]$Parameters = @{})
    $rows = @(Invoke-NamedQuery -Name $Name -Parameters $Parameters)
    if (-not $rows -or $rows[0].PSObject.Properties.Name -notcontains 'ItemType') { return $rows }
    try { Add-WorkItemName -Rows $rows }
    catch { Write-Verbose "Work item names from Graph not available: $($_.Exception.Message)"; $rows }
}

# Alert names from Graph, run after the view shows: Graph throttles single-alert reads hard, so several hundred alerts take
# minutes, and the rows should not wait for them.
function Add-AlertName {
    param([object[]]$Rows)
    try { Add-WorkItemName -Rows $Rows -Types 'Alert' }
    catch { Write-Verbose "Alert names from Graph not available: $($_.Exception.Message)"; @($Rows) }
}

# A JSON list from a query cell, as plain text.
function ConvertTo-ListText {
    param([object]$Value)
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    $text = "$Value"
    if ($text -notmatch '^\s*\[') { return $text }
    try { (@($text | ConvertFrom-Json) | ForEach-Object { "$_" }) -join ', ' } catch { $text }
}

function ConvertTo-Number {
    param([object]$Value)
    $n = 0.0
    if ([double]::TryParse("$Value", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { $n } else { 0 }
}

function Format-Count {
    param([double]$Value)
    if ($Value -ge 1000000) { return ('{0:0.#}M' -f ($Value / 1000000)) }
    if ($Value -ge 10000) { return ('{0:0.#}k' -f ($Value / 1000)) }
    ('{0:N0}' -f $Value)
}

# The Sessions page rows: one per session, newest first.
function ConvertTo-SessionListRow {
    param([object[]]$Rows)
    foreach ($r in @($Rows | Sort-Object { "$($_.Started)" } -Descending)) {
        [pscustomobject][ordered]@{
            Started      = $r.Started
            Minutes      = ConvertTo-Number $r.DurationMinutes
            StartedBy    = ConvertTo-ListText $r.StartedBy
            Initiation   = $r.Initiation
            Agents       = ConvertTo-ListText $r.Agents
            ToolCalls    = ConvertTo-Number $r.ToolCalls
            McpToolCalls = ConvertTo-Number $r.McpToolCalls
            SkillCalls   = ConvertTo-Number $r.SkillCalls
            FailedTools  = ConvertTo-Number $r.FailedToolCalls
            ModelCalls   = ConvertTo-Number $r.ModelCalls
            Outputs      = ConvertTo-Number $r.OutputMessages
            SessionId    = $r.SessionId
        }
    }
}

# The work each agent did in the period, most model calls first.
function Get-AgentWorkRows {
    param([object[]]$Consumption)
    foreach ($g in @($Consumption | Group-Object Agent)) {
        $sum = { param($n) ($g.Group | ForEach-Object { ConvertTo-Number $_.$n } | Measure-Object -Sum).Sum }
        [pscustomobject][ordered]@{
            Agent          = $g.Name
            Days           = @($g.Group | Select-Object -ExpandProperty Day -Unique).Count
            Sessions       = & $sum 'Sessions'
            ModelCalls     = & $sum 'ModelCalls'
            ToolCalls      = & $sum 'ToolCalls'
            McpToolCalls   = & $sum 'McpToolCalls'
            FailedTools    = & $sum 'FailedToolCalls'
            OutputMessages = & $sum 'OutputMessages'
            ActiveMinutes  = & $sum 'ActiveMinutes'
        }
    }
}

# The Home cards. A dataset that has not arrived is $null and its card says so; one that failed shows why.
# Each Home card: its number, a line under it, the page it opens, an icon, and a tone. The tone is bad when something failed or
# an agent carries an active risk indicator, warn when there is something to look at, ok when a check came back clean, and
# neutral for plain counts.
function Get-HomeCards {
    param([hashtable]$Data, [hashtable]$Errors = @{})
    $state = {
        param([string]$Key)
        if ($Errors.ContainsKey($Key)) { return 'failed' }
        if (-not $Data.ContainsKey($Key) -or $null -eq $Data[$Key]) { return 'loading' }
        'ready'
    }
    $card = {
        param([string]$Key, [string]$Title, [string]$Target, [string]$Icon, [scriptblock]$Fill)
        $s = & $state $Key
        $value = '...'; $note = 'Loading'; $tone = 'neutral'
        if ($s -eq 'failed') { $value = '-'; $note = "Not available: $($Errors[$Key])"; $tone = 'off' }
        elseif ($s -eq 'ready') { $v = @(& $Fill @($Data[$Key])); $value = $v[0]; $note = $v[1]; if ($v.Count -gt 2 -and $v[2]) { $tone = $v[2] } }
        [pscustomobject]@{ Key = $Key; Title = $Title; Value = $value; Note = $note; Target = $Target; Icon = $Icon; Tone = $tone }
    }
    & $card 'sessions' 'Sessions' 'Sessions' ([char]0xE8FD) {
        param($rows)
        $live = @($Data['live'] | Where-Object { $_ })
        $new = @($live | Where-Object { @($rows.SessionId) -notcontains $_.SessionId })
        $running = @($live | Where-Object { Test-SessionRunning $_.Status }).Count
        $recorded = @($rows | Where-Object { (ConvertTo-ListText $_.StartedBy) -ne '' }).Count
        $byPerson = $recorded + @($new | Where-Object StartedHow -EQ 'Manual').Count
        $other = $rows.Count - $recorded + @($new | Where-Object StartedHow -NotIn 'Manual', 'Not recorded').Count
        (Format-Count ($rows.Count + $new.Count)), "$(if ($running) { "$running running now. " })$byPerson started by a person, $other by an agent or automation", 'accent'
    }
    & $card 'sessions' 'People who ran agents' 'Sessions' ([char]0xE716) {
        param($rows)
        $people = @($rows | ForEach-Object { (ConvertTo-ListText $_.StartedBy) -split ',\s*' } | Where-Object { $_ } | Select-Object -Unique)
        (Format-Count $people.Count), 'Distinct users who started a session'
    }
    & $card 'consumption' 'Model calls' 'Sessions' ([char]0xE945) {
        param($rows)
        $calls = ($rows | ForEach-Object { ConvertTo-Number $_.ModelCalls } | Measure-Object -Sum).Sum
        $failed = ($rows | ForEach-Object { ConvertTo-Number $_.FailedModelCalls } | Measure-Object -Sum).Sum
        (Format-Count $calls), ('{0} failed' -f (Format-Count $failed)), $(if ($failed) { 'warn' } else { 'neutral' })
    }
    & $card 'consumption' 'Tool calls' 'Activity|All tool calls per agent' ([char]0xE90F) {
        param($rows)
        $calls = ($rows | ForEach-Object { ConvertTo-Number $_.ToolCalls } | Measure-Object -Sum).Sum
        $mcp = ($rows | ForEach-Object { ConvertTo-Number $_.McpToolCalls } | Measure-Object -Sum).Sum
        $failed = ($rows | ForEach-Object { ConvertTo-Number $_.FailedToolCalls } | Measure-Object -Sum).Sum
        (Format-Count $calls), ('{0} to MCP servers, {1} failed' -f (Format-Count $mcp), (Format-Count $failed)), $(if ($failed) { 'warn' } else { 'neutral' })
    }
    & $card 'inventory' 'Agents' 'Agents' ([char]0xE99A) {
        param($rows)
        $agents = @($rows | Where-Object { $_.AgentName -and $_.AgentName -ne 'Unresolved agent user' })
        $risky = @($agents | Where-Object { (ConvertTo-ListText $_.ActiveRiskIndicators) -ne '' })
        (Format-Count $agents.Count), ('{0} with an active risk indicator' -f $risky.Count), $(if ($risky.Count) { 'bad' } else { 'ok' })
    }
    & $card 'mcpClients' 'MCP and API clients' 'Activity|MCP and API clients' ([char]0xE968) {
        param($rows)
        $users = @($rows | Select-Object -ExpandProperty User -ErrorAction SilentlyContinue | Select-Object -Unique)
        $apps = @($rows | Select-Object -ExpandProperty Application -ErrorAction SilentlyContinue | Select-Object -Unique)
        (Format-Count $users.Count), ('Users signing in from {0}' -f $(if ($apps) { $apps -join ', ' } else { 'no client outside the portals' })), $(if ($users.Count) { 'warn' } else { 'ok' })
    }
    # Playbooks need the MCP sign-in, so this card waits for the user instead of showing Loading.
    if ($Data.ContainsKey('playbooks') -or $Errors.ContainsKey('playbooks')) {
        & $card 'playbooks' 'Playbooks' 'Playbooks' ([char]0xE768) {
            param($rows)
            $sessions = ($rows | ForEach-Object { ConvertTo-Number $_.Sessions } | Measure-Object -Sum).Sum
            $top = @($rows | Sort-Object { ConvertTo-Number $_.Sessions } -Descending | Select-Object -First 1)
            (Format-Count $rows.Count), ('{0} sessions in the period; most run: {1} ({2})' -f (Format-Count $sessions), $top[0].Playbook, $top[0].Sessions)
        }
    }
    else { [pscustomobject]@{ Key = 'playbooks'; Title = 'Playbooks'; Value = '-'; Note = 'Select to load them from the Perception MCP server (browser sign-in)'; Target = 'Playbooks'; Icon = [string][char]0xE768; Tone = 'neutral' } }
    & $card 'incidents' 'Incidents with no agent' 'Incidents' ([char]0xE7BA) {
        param($rows)
        $open = @($rows | Where-Object { $_ -and (Test-IncidentOpen $_) })
        if (@($open | Where-Object AgentWork -EQ 'Not known').Count) { return '-', ('{0} open; the sessions could not be read' -f (Format-Count $open.Count)), 'off' }
        $none = @($open | Where-Object AgentWork -EQ 'No agent yet')
        $high = @($none | Where-Object Severity -EQ 'High').Count
        (Format-Count $none.Count), ('{0} open incidents; high severity with no agent: {1}' -f (Format-Count $open.Count), (Format-Count $high)), $(if ($high) { 'bad' } elseif ($none.Count) { 'warn' } else { 'ok' })
    }
    & $card 'policyChanges' 'Changes made by agents' 'Changes|Changes made by agents' ([char]0xE81C) {
        param($rows)
        (Format-Count $rows.Count), 'Entra, Conditional Access and PIM changes by Perception agents; Intune changes only when the workspace has the Intune audit log', $(if ($rows.Count) { 'warn' } else { 'ok' })
    }
}

# Permission rows for the Coverage page, from what the sign-in holds.
function Get-PermissionRows {
    param([string[]]$Granted)
    $uses = [ordered]@{
        'ThreatHunting.Read.All'  = 'Every hunting query: sessions, timelines, tools, consumption'
        'Perception.Read.All'     = 'Session records, inputs, agent runs, output files, agent outcomes'
        'Application.Read.All'    = 'Agent identities, owners and sponsors'
        'User.Read.All'           = 'Agent users and their sponsors'
        'AuditLog.Read.All'       = 'Entra sign-ins and directory audits for each agent'
        'AuditLogsQuery.Read.All' = 'Purview audit search (also needs an audit role)'
        $script:DefenderRolesScope = 'Check access on the Agents page: the Defender roles each agent holds'
        $script:IncidentScope     = 'Incidents page: the incident list'
        $script:AlertScope        = 'Incidents page: the alerts of each incident, to match sessions started from an alert'
    }
    if ($AllowRun) { $uses[$script:RunScope] = 'Run mode: start sessions from playbooks'; $uses[$script:ThreatIntelScope] = 'Run mode: list threat intelligence articles to choose from' }
    foreach ($k in $uses.Keys) {
        [pscustomobject][ordered]@{ Area = 'Permission'; Check = $k; Status = $(if ($Granted -contains $k) { 'Available' } else { 'Not consented' }); Detail = $uses[$k] }
    }
}

# Live checks for the Coverage page: which records arrive and which sources answer. Runs as background work.
function Get-CoverageProbeRows {
    $count = {
        param([string]$Text)
        $r = @(Invoke-HuntingQuery -Text $Text)
        # Graph puts a "<column>@odata.type" property before the value, so the count is the first property without one.
        if ($r) { ConvertTo-Number ($r[0].PSObject.Properties | Where-Object Name -notlike '*@odata.type' | Select-Object -First 1).Value } else { 0 }
    }
    $probe = {
        param([string]$Area, [string]$Check, [scriptblock]$Test)
        try { $detail = & $Test; [pscustomobject][ordered]@{ Area = $Area; Check = $Check; Status = 'Available'; Detail = "$detail" } }
        catch {
            $m = "$($_.Exception.Message)"
            $status = if ($m -match 'Failed to resolve table|could not be resolved|not available') { 'Not connected' } elseif ($m -match 'Forbidden|403|Authorization|denied') { 'No access' } else { 'Failed' }
            [pscustomobject][ordered]@{ Area = $Area; Check = $Check; Status = $status; Detail = $m.Split("`n")[0] }
        }
    }
    & $probe 'Records' 'Agent 365 observability' { '{0:N0} Perception records in the last day' -f (& $count 'CloudAppEvents | where Timestamp > ago(1d) and ActionType in ("InvokeAgent", "ExecuteToolBySDK", "InferenceCall", "AISpanOutput") | where coalesce(tostring(RawEventData.TargetAgentName), tostring(RawEventData.AgentName)) startswith "Global.Microsoft.Defender." | count') }
    & $probe 'Records' 'Agent tool runs (audit)' { '{0:N0} tool runs by agent users in the last day' -f (& $count 'CloudAppEvents | where Timestamp > ago(1d) and ActionType == "SentinelAIToolRunCompleted" | where tostring(RawEventData.UserId) startswith "SecurityCopilotAgentUser-" | count') }
    & $probe 'Records' 'Graph requests (GraphAPIAuditEvents)' { '{0:N0} requests in the last day' -f (& $count 'GraphAPIAuditEvents | where Timestamp > ago(1d) | count') }
    & $probe 'Records' 'Entra sign-ins (EntraIdSignInEvents)' { '{0:N0} sign-ins in the last day' -f (& $count 'EntraIdSignInEvents | where Timestamp > ago(1d) | count') }
    foreach ($t in 'AuditLogs', 'IntuneAuditLogs', 'MicrosoftGraphActivityLogs') {
        $table = $t
        & $probe 'Workspace table' $table { '{0:N0} records in the last day' -f (& $count "$table | where TimeGenerated > ago(1d) | count") }
    }
    if (Get-ScopeSkipReason 'Perception.Read.All') {
        [pscustomobject][ordered]@{ Area = 'API'; Check = 'Perception sessions API'; Status = 'Not consented'; Detail = 'Perception.Read.All is not consented, so session records, agent runs and output files are not available' }
    } else {
        & $probe 'API' 'Perception sessions API' { $null = Invoke-Graph -Uri "$script:GraphBeta/security/agenticSecurity/sessions?`$top=1"; 'Answers' }
    }
    if (Get-ScopeSkipReason 'AuditLog.Read.All') {
        [pscustomobject][ordered]@{ Area = 'API'; Check = 'Entra sign-in and audit logs'; Status = 'Not consented'; Detail = 'AuditLog.Read.All is not consented' }
    } else {
        & $probe 'API' 'Entra sign-in and audit logs' { $null = Invoke-Graph -Uri "$script:GraphBeta/auditLogs/signIns?`$top=1"; 'Answers' }
    }
}

# ---------------------------------------------------------------------------------------------
# Agent access: what each agent can reach, against what Microsoft Learn says it needs. Reads only; roles and groups are changed in
# the Defender portal and in Entra.
# ---------------------------------------------------------------------------------------------
# The Defender permissions by their name in the portal, with the action each one is in a role definition.
$script:DefenderActions = @{
    'Security data basics (read)'                                            = 'microsoft.xdr/secops/securitydata/basics/read'
    'Security Copilot (read)'                                                = 'microsoft.xdr/secops/securitydata/copilot/read'
    'Alerts (manage)'                                                        = 'microsoft.xdr/secops/securitydata/alerts/manage'
    'Email & collaboration metadata (read)'                                  = 'microsoft.xdr/secops/rawdata/huntingschema/read'
    'Email & collaboration content: emails associated with alerts (read)'    = 'microsoft.xdr/secops/rawdata/emailwithalertcontent/read'
    'Vulnerability management (read)'                                        = 'microsoft.xdr/securityposture/posturemanagement/vulnerabilitymanagement/read'
    'Secure Score (read)'                                                    = 'microsoft.xdr/securityposture/posturemanagement/securescore/read'
}
# What each agent's page on Microsoft Learn asks for. An agent that is not here has no published list, so nothing is called missing.
$script:AgentNeeds = @{
    'Triage Agent'               = @{
        Permissions = @('Security Copilot (read)', 'Security data basics (read)', 'Alerts (manage)')
        Email       = @('Email & collaboration metadata (read)', 'Email & collaboration content: emails associated with alerts (read)')
    }
    'Threat Intelligence Agent'  = @{ Permissions = @('Security data basics (read)') }
    'Detection Authoring Agent'  = @{ Permissions = @('Security data basics (read)', 'Email & collaboration metadata (read)') }
    'Attack Investigation Agent' = @{ Permissions = @('Security data basics (read)') }
    'Risk Reduction Agent'       = @{
        Permissions    = @('Security data basics (read)', 'Vulnerability management (read)', 'Secure Score (read)')
        SecurityReader = $true
        Note           = 'It also needs Execute query, soft and hard actions, which this check does not cover.'
    }
}
# Agents that work through Azure roles, Graph permissions or a verified domain, given by their own setup.
$script:AgentsWithOwnSetup = @('Recon Agent', 'Web App Pen Test Agent', 'Web App Risk Reduction Agent')
# Entra roles that give Defender permissions without a Defender role, by role template id.
$script:EntraDefenderRoles = @{
    '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
    '194ae4cb-b126-40b2-bd5b-6091b380977d' = 'Security Administrator'
    '5f2222b1-57c3-48ba-8ad5-d4759f1fde6f' = 'Security Operator'
    '5d6b6bb7-de71-4623-b4af-96380a352509' = 'Security Reader'
    'f2ef992c-3afb-46b9-b7cf-a126ee74c451' = 'Global Reader'
}
$script:AccessProblems = @('Blocked', 'Not found', 'No role', 'Missing permissions', 'Check by hand')

# Whether a role's actions include one action. A role can name a whole group (microsoft.xdr/secops/*/read, or
# microsoft.xdr/secops/rawdata/read for everything under rawdata), and manage includes read.
function Test-DefenderAction {
    param([string[]]$Granted, [string]$Needed)
    $need = $Needed.ToLowerInvariant() -split '/'
    foreach ($g in $Granted) {
        $have = "$g".ToLowerInvariant() -split '/'
        if ($have.Count -lt 2 -or $have.Count -gt $need.Count) { continue }
        if ($have[-1] -ne $need[-1] -and -not ($have[-1] -eq 'manage' -and $need[-1] -eq 'read')) { continue }
        $same = $true
        for ($i = 0; $i -lt $have.Count - 1; $i++) { if ($have[$i] -notin '*', $need[$i]) { $same = $false; break } }
        if ($same) { return $true }
    }
    $false
}

# The Defender roles given to any of these ids (an agent identity, its agent user, or their groups), with their actions and scopes.
function Get-DefenderRoleGrant {
    param([object[]]$Definitions, [object[]]$Assignments, [string[]]$PrincipalIds)
    $roles = @(); $actions = @(); $scopes = @()
    foreach ($a in $Assignments) {
        if (-not (@($a.principalIds) | Where-Object { $_ -and $PrincipalIds -contains $_ })) { continue }
        $role = $Definitions | Where-Object { $_.id -eq $a.roleDefinitionId -or ($_.templateId -and $_.templateId -eq $a.roleDefinitionId) } | Select-Object -First 1
        $roles += if ($role) { "$($role.displayName)" } else { "$($a.roleDefinitionId)" }
        if ($role) { $actions += @($role.rolePermissions | ForEach-Object { $_.allowedResourceActions }) }
        $scopes += @($a.appScopeIds)
    }
    [pscustomobject]@{
        Roles   = @($roles | Where-Object { $_ } | Sort-Object -Unique)
        Actions = @($actions | Where-Object { $_ } | Sort-Object -Unique)
        Scopes  = @($scopes | Where-Object { $_ } | Sort-Object -Unique)
    }
}

# An agent identity (Kind servicePrincipals) or agent user (Kind users) in Entra: whether it is enabled, and its groups and roles.
function Get-AgentPrincipal {
    param([ValidateSet('servicePrincipals', 'users')][string]$Kind, [string]$Id)
    $out = [pscustomobject]@{ Id = ''; State = 'None'; Groups = @(); EntraRoles = @(); MembershipRead = $false; RolesHidden = $false; Error = '' }
    if (-not $Id) { return $out }
    $out.Id = $Id
    $found = $null
    foreach ($path in $(if ($Kind -eq 'users') { @("users/$Id") } else { @("servicePrincipals(appId='$Id')", "servicePrincipals/$Id") })) {
        try { $found = Invoke-Graph -Uri "$script:GraphBeta/$($path)?`$select=id,displayName,accountEnabled"; break }
        catch { $out.Error = "$($_.Exception.Message)".Split("`n")[0] }
    }
    if (-not $found) { $out.State = if ($out.Error -match 'ResourceNotFound|\(Not ?Found\)') { 'Not found' } else { 'Not read' }; return $out }
    $out.Error = ''
    $out.Id = "$($found.id)"
    $out.State = if ($found.accountEnabled -eq $false) { 'Disabled' } else { 'Enabled' }
    try {
        $member = @(Get-GraphAll "$script:GraphBeta/$Kind/$($out.Id)/transitiveMemberOf")
        $out.MembershipRead = $true
        $out.Groups = @($member | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.group' -and $_.securityEnabled -ne $false })
        $entra = @($member | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.directoryRole' })
        # Without the right to read directory roles, Graph returns them with nothing but an id.
        $out.RolesHidden = [bool]($entra | Where-Object { -not $_.roleTemplateId })
        $out.EntraRoles = @($entra | ForEach-Object { $script:EntraDefenderRoles["$($_.roleTemplateId)"] } | Where-Object { $_ } | Sort-Object -Unique)
    } catch { $out.Error = "$($_.Exception.Message)".Split("`n")[0] }
    $out
}

# Where a Defender role applies: every data source, or the ones it names.
function Format-DefenderScope {
    param([string[]]$Scopes)
    if ($Scopes -contains '/') { return 'All' }
    $names = @{ mde = 'Defender for Endpoint'; mdo = 'Defender for Office 365'; mdi = 'Defender for Identity' }
    @($Scopes | Where-Object { $_ } | ForEach-Object { if ($names.ContainsKey($_)) { $names[$_] } else { $_ } } | Sort-Object -Unique) -join ', '
}

# One agent's access, from its identity, its agent user and the Defender roles.
function Get-AgentAccessRow {
    param([object]$Agent, [object]$Identity, [object]$User, [object[]]$Definitions, [object[]]$Assignments, [string]$RoleError)
    $name = "$($Agent.AgentName)"
    $parts = @(@($Identity, $User) | Where-Object { $_.Id })
    $groups = @($parts | ForEach-Object { $_.Groups } | Where-Object { $_ })
    $entra = @($parts | ForEach-Object { $_.EntraRoles } | Where-Object { $_ } | Sort-Object -Unique)
    $grant = Get-DefenderRoleGrant -Definitions $Definitions -Assignments $Assignments -PrincipalIds @(@($parts.Id) + @($groups | ForEach-Object { $_.id }) | Where-Object { $_ })
    $needs = $script:AgentNeeds[$name]
    $ownSetup = $script:AgentsWithOwnSetup -contains $name
    $notes = @(); $missing = @()
    # A role can be given to the agent user or through a group, so no role is reported missing while either is unknown.
    $unread = @(
        if (-not $User.Id) { 'its agent user is not known yet' }
        if ($parts | Where-Object { -not $_.MembershipRead }) { 'its groups could not be read' }
    )

    if ($RoleError) { $access = 'Not checked'; $notes += $RoleError }
    elseif (-not $grant.Roles) {
        if ($entra) { $access = 'Check by hand'; $notes += "It holds no Defender role, but $($entra -join ', ') in Entra, which gives some Defender permissions." }
        elseif ($unread) { $access = 'Not checked'; $notes += "No Defender role was found, but $($unread -join ' and ')." }
        elseif (-not $needs) { $access = 'Check by hand'; $notes += 'No Defender role is assigned to the agent, and Microsoft publishes no permission list for it. Compare with the permissions on its page in Defender.' }
        else { $access = 'No role'; $notes += 'No Defender role is assigned to the agent. Set it up again from its page in Defender, or assign it a role.' }
    }
    elseif (-not $needs) { $access = 'No published list'; $notes += 'Microsoft publishes no permission list for this agent. Compare its role with the permissions on its page in Defender.' }
    else {
        $missing = @($needs.Permissions | Where-Object { -not (Test-DefenderAction -Granted $grant.Actions -Needed $script:DefenderActions[$_]) })
        $access = if (-not $missing) { 'OK' } elseif ($entra) { 'Check by hand' } elseif ($unread) { 'Not checked' } else { 'Missing permissions' }
        if ($missing -and $entra) { $notes += "It also holds $($entra -join ', ') in Entra, which gives some Defender permissions." }
        elseif ($missing -and $unread) { $notes += "The rest of its access is not known: $($unread -join ' and ')." }
        $email = @($needs.Email | Where-Object { $_ -and -not (Test-DefenderAction -Granted $grant.Actions -Needed $script:DefenderActions[$_]) })
        if ($email) { $notes += "To triage email alerts it also needs $($email -join ' and ')." }
        if ($needs.SecurityReader -and -not $Identity.EntraRoles) {
            if (-not $Identity.MembershipRead -or $Identity.RolesHidden) {
                if ($access -eq 'OK') { $access = 'Check by hand' }
                $notes += 'It needs Security Reader in Entra, given by hand to the agent identity; its Entra roles could not be read.'
            } else {
                $missing += 'Security Reader in Entra (given by hand to the agent identity)'
                if ($access -eq 'OK') { $access = 'Missing permissions' }
            }
        }
        if ($needs.Note) { $notes += $needs.Note }
    }
    if ($ownSetup) {
        $access = 'Separate setup'; $missing = @()
        $notes = @('Its access comes from its own setup, not from a Defender role: see its setup page on Microsoft Learn.')
    }
    # An identity that is gone or disabled fails every session, whatever its roles are.
    foreach ($p in @{ What = 'agent identity'; Is = $Identity }, @{ What = 'agent user'; Is = $User }) {
        if ($p.Is.State -eq 'Disabled') { $access = 'Blocked'; $notes = @("Its $($p.What) is disabled in Entra, so its sessions fail. The Entra audit log shows what disabled it.") + $notes }
        elseif ($p.Is.State -eq 'Not found') { if ($access -ne 'Blocked') { $access = 'Not found' }; $notes = @("Its $($p.What) is no longer in Entra: the agent was removed or set up again.") + $notes }
        elseif ($p.Is.State -eq 'Not read') { if ($access -eq 'OK') { $access = 'Check by hand' }; $notes += "Whether its $($p.What) is enabled could not be read: $($p.Is.Error)" }
    }

    # Graph names a group only to a sign-in that may read groups; the count is right either way.
    $named = @($groups | ForEach-Object { "$($_.displayName)" } | Where-Object { $_ } | Sort-Object -Unique)
    $total = @($groups | ForEach-Object { $_.id } | Sort-Object -Unique).Count
    $devices = if ($ownSetup) { '' }
    elseif ($named) { "Through $($named -join ', '), where a device group allows it" }
    elseif ($total) { "Through $total security group$(if ($total -ne 1) { 's' }), where a device group allows it" }
    elseif ($unread) { 'Not checked' }
    else { 'None: in no security group, so it sees only devices outside device groups' }
    [pscustomobject][ordered]@{
        Agent         = $name
        EntraAgentId  = "$($Agent.EntraAgentID)"
        AgentUser     = "$($Agent.AgentUserUpn)"
        Access        = $access
        Missing       = $missing -join ', '
        DefenderRoles = $grant.Roles -join ', '
        DataSources   = Format-DefenderScope $grant.Scopes
        DeviceGroups  = $devices
        Note          = $notes -join ' '
    }
}

# Check access on the Agents page. Runs as background work.
function Get-AgentAccessRows {
    param([object[]]$Agents)
    $definitions = @(); $assignments = @(); $roleError = ''
    try {
        $definitions = @(Get-GraphAll "$script:GraphBeta/roleManagement/defender/roleDefinitions")
        $assignments = @(Get-GraphAll "$script:GraphBeta/roleManagement/defender/roleAssignments")
    } catch {
        $reason = Get-ScopeSkipReason $script:DefenderRolesScope
        $roleError = "The Defender roles could not be read: $(if ($reason) { $reason } else { "$($_.Exception.Message)".Split("`n")[0] })"
    }
    foreach ($a in $Agents) {
        Get-AgentAccessRow -Agent $a -Identity (Get-AgentPrincipal -Kind servicePrincipals -Id "$($a.EntraAgentID)") -User (Get-AgentPrincipal -Kind users -Id "$($a.AgentUserId)") -Definitions $definitions -Assignments $assignments -RoleError $roleError
    }
}

# One session's record from the sessions API, as Field and Value rows for the Summary tab.
function Get-SessionRecordRows {
    param([string]$SessionId)
    $reason = Get-ScopeSkipReason 'Perception.Read.All'
    if ($reason) { return @([pscustomobject]@{ Field = 'Session record'; Value = $reason }) }
    $record = Invoke-Graph -Uri "$script:GraphBeta/security/agenticSecurity/sessions/$SessionId"
    $detail = Get-SessionDetail -SessionRecord $record
    foreach ($p in (ConvertTo-FlatRow $detail.Row).PSObject.Properties) { [pscustomobject]@{ Field = $p.Name; Value = "$($p.Value)" } }
    foreach ($r in $detail.Runs) { [pscustomobject]@{ Field = "Agent run: $($r.AgentName)"; Value = "$($r.Status) $($r.StatusDetail), $($r.DurationMs) ms" } }
    foreach ($e in $detail.Errors) { [pscustomobject]@{ Field = 'Not read'; Value = $e } }
}

# An evidence pack made from the console: the same collection the command line runs.
function Invoke-ConsolePack {
    param([string]$Mode, [string]$SessionId, [int]$Days = 7, [string]$Folder, [switch]$Transcript, [hashtable]$SignIn)
    # A transcript the window has loaded belongs in the pack, also when that sign-in has ended since.
    $notSignedIn = ''
    if ($Transcript -and -not $script:McpAccessToken) {
        try { $null = Get-McpTokenInfo @SignIn } catch { $notSignedIn = "$($_.Exception.Message)" }
    }
    $withTranscript = [bool]($script:McpAccessToken -or $script:McpToken)
    $script:Sources = New-Object 'System.Collections.Generic.List[object]'
    $script:LastPack = ''
    $started = Get-Date
    $stamp = '{0:yyyyMMdd-HHmmss}' -f $started
    # The collection functions read these as the command line's parameters. Set here, they are the nearest ones those functions see.
    $Skip = @(); $NoOutputs = $false; $Zip = $false
    $AuditDays = $Days; $AgentName = ''; $IncludeToolRunsFromAudit = $false; $DownloadOutputs = $false; $RateCard = ''
    $MaxSessions = 500; $MaxSignInsPerAgent = 2000
    $null = $Skip, $NoOutputs, $Zip, $AuditDays, $AgentName, $IncludeToolRunsFromAudit, $DownloadOutputs, $RateCard, $MaxSessions, $MaxSignInsPerAgent
    if ($Mode -eq 'Session') {
        $script:PackDir = New-PackFolder -Requested $Folder -Name "session-$SessionId-$stamp"
        Invoke-SessionCollect -SessionId $SessionId -WithTranscript:$withTranscript
        if ($notSignedIn) { Write-Source -Source 'Perception MCP: transcript' -File '' -Rows @() -Started $started -Request 'Perception MCP server: list_agent_runs, get_agent_run_messages' -ErrorText $notSignedIn -Status 'skipped' }
        Complete-Pack -Mode 'Session' -Parameters @{ SessionId = $SessionId; Source = 'console'; Transcript = $withTranscript } -Started $started -Note ''
    } else {
        $script:PackDir = New-PackFolder -Requested $Folder -Name "collect-$stamp"
        $null = Invoke-Collect
        Complete-Pack -Mode 'Collect' -Parameters @{ Days = $Days; Source = 'console' } -Started $started -Note ''
    }
    [pscustomobject]@{ Path = $script:LastPack; Sources = $script:Sources.ToArray() }
}

# Rows of a grid that match a search: any cell containing the text, in any case.
function Select-MatchingRows {
    param([object[]]$Rows, [string]$Text, [string]$Column, [string]$Value)
    # Nulls are dropped: an empty result passed as an argument arrives as $null, which would show as one blank grid row.
    $out = @($Rows | Where-Object { $null -ne $_ })
    if ($Column -and $Value -and $Value -ne 'All') { $out = @($out | Where-Object { "$($_.$Column)" -eq $Value }) }
    if ($Text) { $out = @($out | Where-Object { $r = $_; @($r.PSObject.Properties | Where-Object { "$($_.Value)".Contains($Text, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 }) }
    $out
}

# The views of the Activity and Changes pages: the query behind each, whether it takes an agent name, and the most days it reads.
function Get-QueryViews {
    param([string]$Page)
    $views = @(
        [pscustomobject]@{ Page = 'Activity'; Label = 'All tool calls per agent'; Query = 'perception-agent-tool-spans'; AgentParameter = $true; MaxDays = 30; Note = 'Every tool each agent called, its own MCP and sandbox tools included, from the Agent 365 observability records: calls, failures, duration and sessions. These records carry no tool arguments. Double-click a row, or select it and Calls..., for each call with its session.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Failed tool calls'; Query = 'perception-agent-tool-failures'; AgentParameter = $true; MaxDays = 30; Note = 'Each failed tool call and what failed: the Defender data tool run behind it, with its failure reason and input (such as a hunting query with an unknown column, an invalid IP address or a file not found), or the Microsoft Graph requests made while it ran, with the object and status. The tool records hold only a generic error, so these are matched by agent, tool and time; when tools run in parallel a match can belong to another call.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Risk indicators per agent'; Query = 'perception-agent-risk-indicators'; AgentParameter = $true; MaxDays = 30; Note = 'The risk indicators Defender keeps on each agent in the Agent 365 registry: severity, title, whether it is an exposure (a weakness, such as a compromised owner) or blast radius (how much harm misuse could do, such as a critical resource), the description, the evidence behind it and when it was last updated. Evidence can name people. Defender shows the same indicators on the agent''s page in the Agent 365 inventory.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'What each agent worked on'; Query = 'perception-agent-work-items'; Command = 'Invoke-WorkItemsQuery'; AgentParameter = $true; MaxDays = 30; Note = 'The incidents, alerts, threat intelligence articles and profiles, devices, files, IP addresses, users, groups, service principals, applications, roles, indicators and emails each agent read or named: from its Graph requests, its Defender data tool inputs, alert ids in its hunting queries, and email previews. Names come from Defender hunting, then from Microsoft Graph (NameSource). Work done only through an agent''s own tools, such as the Web App agents'' targets, is not recorded with its target.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Objects each agent touched'; Query = 'perception-agent-objects-touched'; Command = 'Invoke-ObjectsTouchedQuery'; AgentParameter = $true; MaxDays = 30; Note = 'Every user, group, service principal, application, role and other object an agent read or changed through Microsoft Graph: its name and real type (ObjectKind), what was asked of it, and whether it worked. Names come from the Defender exposure graph, then from Microsoft Graph when you can read the directory (NameSource). FailureMeaning explains failures, such as an agent identity blueprint looked up as a service principal; "(not in the directory)" means the id does not exist. Azure resource and Key Vault reads are not recorded anywhere hunting can query.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Tool calls with inputs'; Query = 'perception-agent-tool-calls'; AgentParameter = $true; MaxDays = 2; Note = 'Each call to a Defender data tool, such as an advanced hunting query, made as the agent user, with its input parameters, API, duration, tables read and failure. Agents that only use their own tools have none here; see All tool calls per agent. Inputs can hold queries and entity values. Limited to the last 2 days; an evidence pack covers up to 30.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Defender data tools per agent'; Query = 'perception-agent-tool-activity'; AgentParameter = $false; MaxDays = 30; Note = 'Calls to Defender data tools made as the agent user, with failures, duration and APIs reached, per agent and tool.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Actions beyond tools'; Query = 'perception-agent-actions-beyond-tools'; AgentParameter = $false; MaxDays = 30; Note = 'Mailbox access, incident tags, audit searches and other audited actions by agent users.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Microsoft Graph requests'; Query = 'perception-agent-graph-requests'; AgentParameter = $true; MaxDays = 30; Note = 'Which Graph APIs, incidents, alerts and users each agent read, the permissions in its token, and failed requests.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Sign-ins'; Query = 'perception-agent-signins'; AgentParameter = $false; MaxDays = 30; Note = 'What each agent user and agent identity signed in to, failures and source addresses.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'Perception API calls'; Query = 'perception-api-activity'; AgentParameter = $false; MaxDays = 30; Note = 'Who listed, created or cancelled sessions, read them or downloaded outputs through the Perception API in Microsoft Graph.' }
        [pscustomobject]@{ Page = 'Activity'; Label = 'MCP and API clients'; Query = 'perception-mcp-clients'; AgentParameter = $false; MaxDays = 30; Note = 'Clients outside the portals that signed in to the Security Copilot API, and the sessions their users started within an hour. A time correlation: no record names the client that started a session. Double-click a row, or select Details..., for each sign-in and session.'; PlainLists = $true }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Reads and changes per agent'; Query = 'perception-agent-reads-and-changes'; AgentParameter = $true; MaxDays = 30; Note = 'Whether each agent only read or also changed something, as far as the records show: Graph requests split into reads and changes, Defender data tool runs, and other audited actions by the agent user. Work done only through an agent''s own tools, such as the Web App Pen Test Agent''s requests to the application it tests, is not recorded; actions submitted or decided through the unified actions tools are counted in ActionDecisions.' }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Action decisions and approvals'; Query = 'perception-agent-action-decisions'; AgentParameter = $true; MaxDays = 30; Note = 'Each action an agent reviewed, submitted or decided through the unified actions tools, and each Web App Pen Test plan the agent recorded as approved. For actions, DecidedBy is the person who signed in to the UnifiedActions application seconds before the decision, from the Entra sign-in logs; WentToAzure says whether the decision continued to Azure Resource Manager, which an approval that changes Azure does, and AzureChanges lists the changes UnifiedActions then wrote as that person. For pen test plans, which leave no sign-in, DecidedBy is the last person who invoked the session before the plan was recorded. Whether a decision was an approval or a rejection, and who gave it, are confirmed in the session transcript: open the session, load the transcript and choose Approvals.' }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Changes made by agents'; Query = 'perception-agent-policy-changes'; Command = 'Invoke-PolicyChangeQuery'; AgentParameter = $false; MaxDays = 30; Note = 'Entra, Conditional Access, Global Secure Access, PIM and Intune changes by Perception agent identities or agent users, from the AuditLogs and IntuneAuditLogs tables. When the workspace has neither table, Entra changes are read from the Entra audit log in Microsoft Graph and Intune changes are not included.' }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Conditional Access changes by agents'; Query = 'perception-agent-conditional-access-changes'; AgentParameter = $false; MaxDays = 30; Note = 'Conditional Access policies an agent created, changed or deleted, from the Microsoft Entra audit log: the actor, the policy, the operation and the state it set (on, off or report-only). An agent counts when Entra marks the actor as an agent, or the actor is a Perception agent identity or agent user. Changes by people and other applications are left out; run perception-agent-conditional-access-changes with agentsOnly = false on the Hunting page for every change. Needs the AuditLogs table.' }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Agent setup and role changes'; Query = 'perception-agent-setup-and-role-changes'; AgentParameter = $false; MaxDays = 30; Note = 'Who enabled, edited or removed an agent or its trigger, and which roles the agent user received.' }
        [pscustomobject]@{ Page = 'Changes'; Label = 'Billing setup and budgets'; Query = 'perception-billing-changes'; AgentParameter = $false; MaxDays = 30; Note = 'Who set up or changed the Perception pay-as-you-go entitlement in Azure, and Azure budgets that may cover Perception spend.' }
    )
    @($views | Where-Object { -not $Page -or $_.Page -eq $Page })
}

# The parameters a view's query runs with: the period, capped for the view, and the agent when the query takes one.
function Get-ViewParameters {
    param([object]$View, [int]$Days, [string]$Agent)
    $p = @{ window = "$([Math]::Min($Days, $View.MaxDays))d" }
    if ($View.AgentParameter -and $Agent) { $p['agentName'] = $Agent }
    $p
}

# Rows for one agent, by whichever agent column the query returns.
function Select-AgentRows {
    param([object[]]$Rows, [string]$Agent)
    if (-not $Agent) { return @($Rows | Where-Object { $null -ne $_ }) }
    $first = @($Rows) | Select-Object -First 1
    if (-not $first) { return @() }
    $column = @('AgentName', 'Agent') | Where-Object { $first.PSObject.Properties[$_] } | Select-Object -First 1
    if (-not $column) { return @($Rows) }
    @($Rows | Where-Object { "$($_.$column)" -eq $Agent })
}

# The Agents page rows from the inventory query.
function ConvertTo-AgentListRow {
    param([object[]]$Rows)
    foreach ($r in @($Rows | Sort-Object AgentName)) {
        [pscustomobject][ordered]@{
            Agent          = $r.AgentName
            Coverage       = $r.Coverage
            RiskIndicators = ConvertTo-ListText $r.ActiveRiskIndicators
            Platform       = $r.Platform
            Lifecycle      = $r.LifecycleStatus
            AgentUser      = $r.AgentUserUpn
            Events         = ConvertTo-Number $r.Events
            AgentToolCalls = ConvertTo-Number $r.AgentToolCalls
            DataToolCalls  = ConvertTo-Number $r.ToolCalls
            LastActivity   = $r.LastActivity
            EntraAgentId   = $r.EntraAgentID
        }
    }
}

# The agents with the result of Check access beside each name. Before a check the list has no such columns.
function Add-AgentAccess {
    param([object[]]$Rows, [object[]]$Access)
    foreach ($r in $Rows) {
        if ($null -eq $r) { continue }
        $a = $Access | Where-Object { $_ -and $_.Agent -eq $r.Agent -and $_.EntraAgentId -eq "$($r.EntraAgentId)" -and $_.AgentUser -eq "$($r.AgentUser)" } | Select-Object -First 1
        $o = [ordered]@{ Agent = $r.Agent }
        if ($Access) { $o['Access'] = if ($a) { $a.Access } else { 'Not checked' }; $o['Missing'] = if ($a) { $a.Missing } else { '' } }
        foreach ($p in $r.PSObject.Properties) { if ($p.Name -notin 'Agent', 'Access', 'Missing') { $o[$p.Name] = $p.Value } }
        [pscustomobject]$o
    }
}

# ---------------------------------------------------------------------------------------------
# Console: background work. A query can take a minute; the window keeps working while it runs. Each piece of work runs on its own
# thread with this script's functions and the signed-in user's token, and a timer on the window hands its result back.
# ---------------------------------------------------------------------------------------------
$script:Work = New-Object 'System.Collections.Generic.List[object]'

function Get-GraphAccessToken {
    if (-not $script:TokenCache) { $script:TokenCache = [hashtable]::Synchronized(@{ Token = ''; Until = [datetime]::MinValue }) }
    $now = (Get-Date).ToUniversalTime()
    if ($script:TokenCache.Token -and $now -lt $script:TokenCache.Until) { return $script:TokenCache.Token }
    $response = Invoke-MgGraphRequest -Method GET -Uri "$script:GraphV1/organization?`$select=id" -OutputType HttpResponseMessage -SkipHttpErrorCheck
    $token = "$($response.RequestMessage.Headers.Authorization.Parameter)"
    if (-not $token) { throw 'No access token could be read from the sign-in. Sign in again with -SignIn.' }
    # Kept for 20 minutes, or until five minutes before it expires, when the sign-in gives a new one.
    $until = $now.AddMinutes(20)
    $expires = Get-TokenExpiry $token
    if ($expires -and $expires.AddMinutes(-5) -lt $until) { $until = $expires.AddMinutes(-5) }
    if ($until -lt $now.AddSeconds(30)) { $until = $now.AddSeconds(30) }
    $script:TokenCache.Token = $token; $script:TokenCache.Until = $until
    $token
}

# When a token expires, read from the token itself. Nothing when it cannot be read.
function Get-TokenExpiry {
    param([string]$Token)
    try {
        $part = $Token.Split('.')[1].Replace('-', '+').Replace('_', '/')
        $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($part.PadRight([int][Math]::Ceiling($part.Length / 4) * 4, '='))) | ConvertFrom-Json
        if ($claims.exp) { [datetimeoffset]::FromUnixTimeSeconds([long]$claims.exp).UtcDateTime }
    } catch { Write-Verbose 'The token does not say when it expires.' }
}

$script:MaxWork = 10

function Start-ConsoleWork {
    param([string]$Label, [string]$Command, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, [object]$Context)
    $mcp = if ($script:McpToken -and $script:McpToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { $script:McpToken.AccessToken } else { '' }
    $arm = if ($script:ArmToken -and $script:ArmToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { $script:ArmToken.AccessToken } else { '' }
    $state = @{ MissingScopes = @($script:MissingScopes); ContextInfo = $script:ContextInfo; McpAccessToken = $mcp; ArmAccessToken = $arm }
    $path = $script:ScriptPath
    # Without a token, such as offline, the work ends with that error like any other failed work.
    $noToken = ''
    try { $null = Get-GraphAccessToken } catch { $noToken = "$($_.Exception.Message)" }
    $box = $script:TokenCache
    # More than the five at a time PowerShell runs by default: a refresh fills those with hunting queries, which can take minutes,
    # and anything opened meanwhile would wait for them.
    $job = Start-ThreadJob -ThrottleLimit $script:MaxWork -ScriptBlock {
        if ($using:noToken) { throw $using:noToken }
        . $using:path
        $script:TokenBox = $using:box
        $shared = $using:state
        foreach ($k in $shared.Keys) { Set-Variable -Name $k -Value $shared[$k] -Scope Script }
        $splat = $using:Arguments
        & $using:Command @splat
    }
    $script:Work.Add([pscustomobject]@{ Label = $Label; Job = $job; OnDone = $OnDone; Context = $Context; Started = Get-Date })
    Write-ConsoleLog "$Label started ($Command)"
    Update-WorkStatus
}

function Update-ConsoleWork {
    # Long work, such as an evidence pack, outlives a token, so it is renewed here while anything runs.
    if ($script:Work.Count -and $script:TokenCache -and (Get-Date).ToUniversalTime() -ge $script:TokenCache.Until) {
        try { $null = Get-GraphAccessToken } catch { $script:TokenCache.Until = (Get-Date).ToUniversalTime().AddMinutes(1); Write-ConsoleLog "The sign-in could not be renewed: $($_.Exception.Message)" }
    }
    foreach ($w in $script:Work.ToArray()) {
        if ($w.Job.State -notin 'Completed', 'Failed', 'Stopped') { continue }
        $out = $null; $err = ''
        try { $out = @(Receive-Job -Job $w.Job -ErrorAction Stop) } catch { $err = "$($_.Exception.Message)" }
        if (-not $err -and $w.Job.State -eq 'Failed') { $err = "$($w.Job.ChildJobs[0].JobStateInfo.Reason.Message)" }
        Remove-Job -Job $w.Job -Force
        [void]$script:Work.Remove($w)
        Write-ConsoleLog ('{0} finished in {1:N0}s, {2} items{3}' -f $w.Label, ((Get-Date) - $w.Started).TotalSeconds, @($out).Count, $(if ($err) { ", error: $err" }))
        try { & $w.OnDone $out $err $w.Context }
        catch {
            Write-ConsoleLog "Showing $($w.Label) failed: $($_.Exception.Message) at $($_.InvocationInfo.ScriptLineNumber)"
            Set-ConsoleStatus "Could not show $($w.Label): $($_.Exception.Message)"
        }
    }
    Update-WorkStatus
}

# The console's log: each piece of work started and finished, with its error, under %LOCALAPPDATA%\Perception-Operation-Console\logs.
# It holds no tenant data beyond labels, counts and error messages.
function Write-ConsoleLog {
    param([string]$Text)
    try {
        $folder = Join-Path $script:DataRoot 'logs'
        $null = New-Item -ItemType Directory -Force -Path $folder
        Add-Content -LiteralPath (Join-Path $folder ('console-{0:yyyyMMdd}.log' -f (Get-Date))) -Value ('{0:o} {1}' -f (Get-Date).ToUniversalTime(), $Text) -Encoding utf8
    } catch { Write-Verbose $_.Exception.Message }
}

function Update-WorkStatus {
    if (-not $script:Ui) { return }
    $running = @($script:Work | ForEach-Object { $_.Label })
    $script:Ui.WorkText.Text = if ($running) { 'Working: ' + ($running -join ', ') } else { 'Ready' }
    $script:Ui.WorkBar.Visibility = if ($running) { 'Visible' } else { 'Hidden' }
}

# Run what a button or double-click asks for. An error is logged, shown in the status bar, and explained in a message box. One that
# escapes a handler would close the console, so Show-Console catches those too.
function Invoke-ConsoleAction {
    param([string]$Name, [scriptblock]$Action)
    Write-ConsoleLog "Action: $Name"
    try { & $Action }
    catch {
        $where = if ($_.InvocationInfo) { " (line $($_.InvocationInfo.ScriptLineNumber))" } else { '' }
        Write-ConsoleLog "Action $Name failed: $($_.Exception.Message)$where"
        Set-ConsoleStatus "$Name failed: $($_.Exception.Message)"
        [Windows.MessageBox]::Show("$Name failed: $($_.Exception.Message)$where", 'Microsoft Perception Operation Console', 'OK', 'Warning') | Out-Null
    }
}

# A message box shown once the current work is done: one opened inside it would hold up every other result until it is closed.
function Show-LaterMessage {
    param([string]$Text, [string]$Title, [string]$Icon = 'Information', [string]$Open)
    $null = $script:Ui.Window.Dispatcher.BeginInvoke([Action[object]] {
            param($m)
            $answer = [Windows.MessageBox]::Show($m.Text, $m.Title, $(if ($m.Open) { 'YesNo' } else { 'OK' }), $m.Icon)
            if ($m.Open -and $answer -eq 'Yes') { if ($m.Open -like 'https://*') { Open-Url $m.Open } else { Start-Process explorer.exe "`"$($m.Open)`"" } }
        }, [object]@{ Text = $Text; Title = $Title; Icon = $Icon; Open = $Open })
}

# Whether a double-click was on a row, not on a column header or a scroll bar.
function Test-RowClick {
    param([object]$Source)
    $node = $Source
    while ($node -and $node -isnot [Windows.Controls.DataGridRow]) {
        $node = if ($node -is [Windows.Media.Visual]) { [Windows.Media.VisualTreeHelper]::GetParent($node) } elseif ($node -is [Windows.FrameworkContentElement]) { $node.Parent } else { $null }
    }
    [bool]$node
}

function Set-ConsoleStatus {
    param([string]$Text)
    if ($script:Ui) { $script:Ui.StatusText.Text = $Text }
}

# ---------------------------------------------------------------------------------------------
# Console: window. Same layout and theme as Agent 365 Bulk Actions: navigation on the left, one page at a time on the right.
# ---------------------------------------------------------------------------------------------
# The console's colours, light and dark. Windows refer to them by name with DynamicResource, code that colours an element at run
# time uses Set-ThemeBrush, and all windows share one set of brushes, so changing the set recolours whatever is open at once.
$script:ThemePalette = @{
    Light = [ordered]@{
        Ink = '#1F2937'; Muted = '#6B7280'; Label = '#374151'; Soft = '#4B5563'; Line = '#E5E7EB'; Field = '#D1D5DB'
        Canvas = '#F3F4F6'; Side = '#FAFAFB'; Surface = '#FFFFFF'; Hover = '#ECEEF1'; HeaderBg = '#F9FAFB'; GridLine = '#EEF0F3'
        RowHover = '#F6F9FD'; RowSelected = '#DCEBFA'; Accent = '#0F6CBD'; AccentFill = '#0F6CBD'; AccentSoft = '#EBF3FC'
        OkFg = '#107C10'; OkBg = '#E7F4E7'; BadFg = '#C42B1C'; BadBg = '#FDE7E9'; WarnFg = '#8A5300'; WarnBg = '#FFF4CE'; WarnLine = '#E8A317'
        GrayFg = '#4B5563'; GrayBg = '#EEF0F3'; NoteBg = '#FFF8E1'; NoteLine = '#F2D27A'; NoteInk = '#5B4A12'; Caution = '#B45309'
    }
    Dark  = [ordered]@{
        Ink = '#E6E8EB'; Muted = '#9AA1AB'; Label = '#D3D7DD'; Soft = '#B4BAC3'; Line = '#34373D'; Field = '#4A4F57'
        Canvas = '#17181B'; Side = '#1D1F23'; Surface = '#232529'; Hover = '#2D3036'; HeaderBg = '#2A2D32'; GridLine = '#2E3136'
        RowHover = '#2B3038'; RowSelected = '#1E3A5A'; Accent = '#62ABF5'; AccentFill = '#1F7AD1'; AccentSoft = '#1B3550'
        OkFg = '#7FD07A'; OkBg = '#1D3820'; BadFg = '#FF9A8F'; BadBg = '#4A2222'; WarnFg = '#F7C873'; WarnBg = '#43371C'; WarnLine = '#C98A12'
        GrayFg = '#C3C8CF'; GrayBg = '#33363C'; NoteBg = '#3A3322'; NoteLine = '#6B5A2A'; NoteInk = '#F1E2B3'; Caution = '#F5B041'
    }
}
$script:Theme = 'Light'
$script:ThemeChoice = 'System'
$script:ThemeBrushes = $null

function Get-ThemeColor {
    param([string]$Name)
    $script:ThemePalette[$script:Theme][$Name]
}

# The console's own settings, such as the theme chosen, kept in settings.json in the data folder.
function Get-ConsoleSetting {
    $path = Join-Path $script:DataRoot 'settings.json'
    if (Test-Path -LiteralPath $path) { try { return Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable } catch { Write-Verbose $_.Exception.Message } }
    @{}
}

function Set-ConsoleSetting {
    param([string]$Name, [object]$Value)
    $settings = Get-ConsoleSetting
    $settings[$Name] = $Value
    $null = New-Item -ItemType Directory -Force -Path $script:DataRoot
    $settings | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $script:DataRoot 'settings.json') -Encoding utf8
}

function Resolve-ConsoleTheme {
    param([string]$Preference = (Get-ConsoleSetting)['Theme'])
    if ($Preference -in 'Light', 'Dark') { return $Preference }
    try {
        $light = Get-ItemPropertyValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name 'AppsUseLightTheme' -ErrorAction Stop
        if ($light -eq 0) { return 'Dark' }
    } catch { Write-Verbose $_.Exception.Message }
    'Light'
}

# Fill the shared set of brushes with a theme. Between BeginInit and EndInit nothing is redrawn, so open windows change once.
function Set-ConsoleTheme {
    param([ValidateSet('Light', 'Dark')][string]$Theme)
    $script:Theme = $Theme
    if (-not $script:ThemeBrushes) { $script:ThemeBrushes = New-Object Windows.ResourceDictionary }
    $colors = $script:ThemePalette[$Theme]
    $script:ThemeBrushes.BeginInit()
    try {
        foreach ($name in $colors.Keys) {
            # Not New-Object: it wraps what it returns, and WPF then refuses the brush.
            $brush = [Windows.Media.SolidColorBrush]::new([Windows.Media.ColorConverter]::ConvertFromString($colors[$name])); $brush.Freeze()
            $script:ThemeBrushes[$name] = $brush
        }
    } finally { $script:ThemeBrushes.EndInit() }
    Set-ToneColors
    if ($script:Ui) { foreach ($window in @($script:Ui.Window) + @($script:Ui.Window.OwnedWindows)) { Set-TitleBarTheme $window } }
}

# Windows draws the title bar, so it is told which one to draw. A version of Windows that does not know the setting ignores it.
function Set-TitleBarTheme {
    param([object]$Window)
    try {
        $handle = (New-Object Windows.Interop.WindowInteropHelper $Window).Handle
        if ($handle -ne [IntPtr]::Zero) { [PerceptionAudit.ToneConverter]::SetTitleBar($handle, $script:Theme -eq 'Dark') }
    } catch { Write-Verbose $_.Exception.Message }
}

# Colour a property of an element made at run time with a colour of the theme, so it changes with the theme.
function Set-ThemeBrush {
    param([object]$Element, [string]$Property, [string]$Name)
    $type = $Element.GetType()
    $Element.SetResourceReference([ComponentModel.DependencyPropertyDescriptor]::FromName($Property, $type, $type).DependencyProperty, $Name)
}

# A line of text in a colour of the theme.
function New-ThemeText {
    param([hashtable]$Property, [string]$Color)
    $text = New-Object Windows.Controls.TextBlock -Property $Property
    Set-ThemeBrush $text 'Foreground' $Color
    $text
}

# What the console was last told to use: Light, Dark, or System, which is whatever Windows uses for apps.
function Get-ThemeChoice {
    $saved = (Get-ConsoleSetting)['Theme']
    foreach ($name in 'Light', 'Dark') { if ($saved -eq $name) { return $name } }
    'System'
}

# Use a theme from now on. Everything on screen stays as it is, and the choice is kept for the next time.
function Select-ConsoleTheme {
    param([ValidateSet('Light', 'Dark', 'System')][string]$Choice)
    $script:ThemeChoice = $Choice
    Set-ConsoleTheme (Resolve-ConsoleTheme -Preference $Choice)
    Update-ThemeButton
    try { Set-ConsoleSetting -Name 'Theme' -Value $Choice } catch { Set-ConsoleStatus "The theme changed, but the choice could not be saved: $($_.Exception.Message)" }
}

# While the choice is System, a change made in Windows is picked up when the console is next in front.
function Sync-SystemTheme {
    if ($script:ThemeChoice -ne 'System') { return }
    $now = Resolve-ConsoleTheme -Preference 'System'
    if ($now -ne $script:Theme) { Set-ConsoleTheme $now; Update-ThemeButton }
}

# The menu of the theme button, with a tick at the choice in use.
function New-ThemeMenu {
    param([object]$Button)
    $menu = [Windows.Controls.ContextMenu]::new()
    foreach ($choice in 'Light', 'Dark', 'System') {
        $label = switch ($choice) { 'Light' { 'Light' } 'Dark' { 'Dark' } default { 'Use Windows setting' } }
        $tick = [Windows.Controls.TextBlock]::new(); $tick.Width = 24; $tick.FontFamily = $Button.FindResource('Icons'); $tick.VerticalAlignment = 'Center'
        if ($choice -eq $script:ThemeChoice) { $tick.Text = [string][char]0xE73E }
        $text = [Windows.Controls.TextBlock]::new(); $text.Text = $label
        $line = [Windows.Controls.StackPanel]::new(); $line.Orientation = 'Horizontal'
        [void]$line.Children.Add($tick); [void]$line.Children.Add($text)
        $item = [Windows.Controls.MenuItem]::new(); $item.Header = $line; $item.Tag = $choice
        [Windows.Automation.AutomationProperties]::SetName($item, $label)
        $item.Add_Click({ param($s, $e) Select-ConsoleTheme ([string]$s.Tag) })
        [void]$menu.Items.Add($item)
    }
    $menu.PlacementTarget = $Button; $menu.Placement = 'Bottom'
    $menu
}

# The button shows the theme in use: a moon in dark, a sun in light.
function Update-ThemeButton {
    $script:Ui.ThemeButton.Content = [string][char]$(if ($script:Theme -eq 'Dark') { 0xE708 } else { 0xE706 })
}

$script:ConsoleStyles = @'
    <FontFamily x:Key="Icons">Segoe Fluent Icons, Segoe MDL2 Assets</FontFamily>
    <Style x:Key="Btn" TargetType="Button">
      <Setter Property="Foreground" Value="{DynamicResource Ink}"/><Setter Property="Background" Value="{DynamicResource Surface}"/><Setter Property="BorderBrush" Value="{DynamicResource Field}"/>
      <Setter Property="BorderThickness" Value="1"/><Setter Property="Padding" Value="14,7"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Margin" Value="0,0,8,0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="6" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.88"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="bd" Property="Opacity" Value="0.72"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="bd" Property="Opacity" Value="0.4"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="BtnAccent" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Background" Value="{DynamicResource AccentFill}"/><Setter Property="BorderBrush" Value="{DynamicResource AccentFill}"/><Setter Property="Foreground" Value="White"/>
    </Style>
    <Style x:Key="IconBtn" TargetType="Button" BasedOn="{StaticResource Btn}">
      <Setter Property="Padding" Value="9,7"/><Setter Property="FontFamily" Value="{StaticResource Icons}"/><Setter Property="FontSize" Value="14"/><Setter Property="FontWeight" Value="Normal"/>
    </Style>
    <Style x:Key="Nav" TargetType="RadioButton">
      <Setter Property="Cursor" Value="Hand"/><Setter Property="Margin" Value="10,1"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RadioButton">
            <Grid>
              <Border x:Name="bd" Background="Transparent" CornerRadius="6" Padding="12,8">
                <StackPanel Orientation="Horizontal">
                  <TextBlock x:Name="ic" Text="{TemplateBinding Tag}" FontFamily="{StaticResource Icons}" FontSize="16" Foreground="{DynamicResource Soft}" VerticalAlignment="Center" Margin="0,0,12,0"/>
                  <TextBlock x:Name="tx" Text="{TemplateBinding Content}" Foreground="{DynamicResource Label}" FontWeight="SemiBold" VerticalAlignment="Center"/>
                </StackPanel>
              </Border>
              <Border x:Name="mark" Width="3" HorizontalAlignment="Left" Margin="0,8" CornerRadius="2" Background="{DynamicResource Accent}" Visibility="Hidden"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="{DynamicResource Hover}"/></Trigger>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="bd" Property="Background" Value="{DynamicResource AccentSoft}"/><Setter TargetName="mark" Property="Visibility" Value="Visible"/>
                <Setter TargetName="tx" Property="Foreground" Value="{DynamicResource Accent}"/><Setter TargetName="ic" Property="Foreground" Value="{DynamicResource Accent}"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="NavButton" TargetType="Button">
      <Setter Property="Cursor" Value="Hand"/><Setter Property="Margin" Value="10,1"/><Setter Property="HorizontalContentAlignment" Value="Stretch"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="bd" Background="Transparent" CornerRadius="6" Padding="12,8"><ContentPresenter/></Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="{DynamicResource Hover}"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="NavGroup" TargetType="TextBlock">
      <Setter Property="Foreground" Value="{DynamicResource Muted}"/><Setter Property="FontSize" Value="11"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Margin" Value="22,16,0,4"/>
    </Style>
    <Style x:Key="PageTitle" TargetType="TextBlock">
      <Setter Property="FontSize" Value="20"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="{DynamicResource Ink}"/><Setter Property="Margin" Value="0,0,0,2"/>
    </Style>
    <Style x:Key="PageNote" TargetType="TextBlock">
      <Setter Property="Foreground" Value="{DynamicResource Muted}"/><Setter Property="Margin" Value="0,0,0,14"/><Setter Property="TextWrapping" Value="Wrap"/>
    </Style>
    <Style TargetType="Hyperlink">
      <Setter Property="Foreground" Value="{DynamicResource Accent}"/><Setter Property="TextDecorations" Value="{x:Null}"/><Setter Property="Cursor" Value="Help"/>
      <Setter Property="ToolTipService.ShowDuration" Value="60000"/><Setter Property="ToolTipService.InitialShowDelay" Value="200"/>
    </Style>
    <Style TargetType="ToolTip">
      <Setter Property="MaxWidth" Value="480"/><Setter Property="Background" Value="{DynamicResource Surface}"/><Setter Property="Foreground" Value="{DynamicResource Ink}"/><Setter Property="BorderBrush" Value="{DynamicResource Line}"/>
    </Style>
    <Style x:Key="CellText" TargetType="TextBlock">
      <Setter Property="TextTrimming" Value="CharacterEllipsis"/><Setter Property="VerticalAlignment" Value="Center"/>
      <Setter Property="ToolTip" Value="{Binding Text, RelativeSource={RelativeSource Self}}"/>
      <Style.Triggers><Trigger Property="Text" Value=""><Setter Property="ToolTip" Value="{x:Null}"/></Trigger></Style.Triggers>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="{DynamicResource HeaderBg}"/><Setter Property="Foreground" Value="{DynamicResource Muted}"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="FontSize" Value="12"/>
      <Setter Property="Padding" Value="10,7"/><Setter Property="BorderBrush" Value="{DynamicResource Line}"/><Setter Property="BorderThickness" Value="0,0,1,1"/>
    </Style>
    <Style TargetType="DataGridCell">
      <Setter Property="BorderThickness" Value="0"/><Setter Property="Padding" Value="10,0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="DataGridCell">
            <Border Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}"><ContentPresenter VerticalAlignment="Center"/></Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="IsSelected" Value="True"><Setter Property="Background" Value="{DynamicResource RowSelected}"/><Setter Property="Foreground" Value="{DynamicResource Ink}"/></Trigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="DataGridRow">
      <Setter Property="Background" Value="{DynamicResource Surface}"/>
      <Style.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="{DynamicResource RowHover}"/></Trigger></Style.Triggers>
    </Style>
    <Style TargetType="TextBox">
      <Setter Property="Padding" Value="8,6"/><Setter Property="BorderBrush" Value="{DynamicResource Field}"/><Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Background" Value="{DynamicResource Surface}"/><Setter Property="Foreground" Value="{DynamicResource Ink}"/><Setter Property="CaretBrush" Value="{DynamicResource Ink}"/>
    </Style>
    <Style TargetType="DataGrid">
      <Setter Property="IsReadOnly" Value="True"/><Setter Property="AutoGenerateColumns" Value="True"/><Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="GridLinesVisibility" Value="Horizontal"/><Setter Property="HorizontalGridLinesBrush" Value="{DynamicResource GridLine}"/><Setter Property="BorderBrush" Value="{DynamicResource Line}"/>
      <Setter Property="Background" Value="{DynamicResource Surface}"/><Setter Property="RowHeight" Value="28"/><Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/><Setter Property="EnableRowVirtualization" Value="True"/>
      <Setter Property="Foreground" Value="{DynamicResource Ink}"/><Setter Property="RowBackground" Value="{DynamicResource Surface}"/>
      <Setter Property="VerticalGridLinesBrush" Value="{DynamicResource GridLine}"/>
    </Style>
    <Style TargetType="ListBox">
      <Setter Property="Background" Value="{DynamicResource Surface}"/><Setter Property="Foreground" Value="{DynamicResource Ink}"/><Setter Property="BorderBrush" Value="{DynamicResource Field}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ListBox">
            <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}" Padding="1">
              <ScrollViewer Focusable="False" Padding="{TemplateBinding Padding}"><ItemsPresenter/></ScrollViewer>
            </Border>
            <ControlTemplate.Triggers><Trigger Property="IsEnabled" Value="False"><Setter TargetName="bd" Property="Opacity" Value="0.5"/></Trigger></ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="CheckBox"><Setter Property="Foreground" Value="{DynamicResource Ink}"/></Style>
    <Style TargetType="ContextMenu">
      <Setter Property="HasDropShadow" Value="False"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ContextMenu">
            <Border Background="{DynamicResource Surface}" BorderBrush="{DynamicResource Field}" BorderThickness="1" CornerRadius="6" Padding="4">
              <StackPanel IsItemsHost="True" KeyboardNavigation.DirectionalNavigation="Cycle"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="MenuItem">
      <Setter Property="Foreground" Value="{DynamicResource Ink}"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="MenuItem">
            <Border x:Name="bd" Background="Transparent" CornerRadius="4" Padding="12,7" MinWidth="180"><ContentPresenter ContentSource="Header"/></Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsHighlighted" Value="True"><Setter TargetName="bd" Property="Background" Value="{DynamicResource Hover}"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="{x:Static MenuItem.SeparatorStyleKey}" TargetType="Separator">
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Separator"><Border Height="1" Margin="8,4" Background="{DynamicResource Line}"/></ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="TabControl">
      <Setter Property="Background" Value="{DynamicResource Surface}"/><Setter Property="BorderBrush" Value="{DynamicResource Line}"/><Setter Property="Padding" Value="0"/>
    </Style>
    <Style TargetType="TabItem">
      <Setter Property="Foreground" Value="{DynamicResource Muted}"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabItem">
            <Border x:Name="bd" Background="Transparent" BorderBrush="Transparent" BorderThickness="0,0,0,2" Padding="14,8" Margin="0,0,2,0">
              <ContentPresenter ContentSource="Header" TextElement.Foreground="{TemplateBinding Foreground}"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="{DynamicResource Hover}"/></Trigger>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="bd" Property="BorderBrush" Value="{DynamicResource Accent}"/><Setter Property="Foreground" Value="{DynamicResource Accent}"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="ComboToggle" TargetType="ToggleButton">
      <Setter Property="Focusable" Value="False"/><Setter Property="ClickMode" Value="Press"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ToggleButton">
            <Border x:Name="bd" Background="{DynamicResource Surface}" BorderBrush="{DynamicResource Field}" BorderThickness="1" CornerRadius="6">
              <TextBlock Text="&#xE70D;" FontFamily="{StaticResource Icons}" FontSize="10" Foreground="{DynamicResource Muted}" HorizontalAlignment="Right" VerticalAlignment="Center" Margin="0,0,10,0"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="BorderBrush" Value="{DynamicResource Muted}"/></Trigger>
              <Trigger Property="IsChecked" Value="True"><Setter TargetName="bd" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="ComboBox">
      <Setter Property="Foreground" Value="{DynamicResource Ink}"/><Setter Property="MinHeight" Value="30"/><Setter Property="Padding" Value="10,4,28,4"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/><Setter Property="ScrollViewer.CanContentScroll" Value="True"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ComboBox">
            <Grid>
              <ToggleButton Style="{StaticResource ComboToggle}" IsChecked="{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}"/>
              <ContentPresenter IsHitTestVisible="False" Margin="{TemplateBinding Padding}" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"
                                Content="{TemplateBinding SelectionBoxItem}" ContentTemplate="{TemplateBinding SelectionBoxItemTemplate}"
                                ContentTemplateSelector="{TemplateBinding ItemTemplateSelector}" ContentStringFormat="{TemplateBinding SelectionBoxItemStringFormat}"/>
              <Popup IsOpen="{TemplateBinding IsDropDownOpen}" Placement="Bottom" AllowsTransparency="True" Focusable="False" PopupAnimation="Fade">
                <Border Background="{DynamicResource Surface}" BorderBrush="{DynamicResource Line}" BorderThickness="1" CornerRadius="6" Margin="0,2,0,0"
                        MinWidth="{Binding ActualWidth, RelativeSource={RelativeSource TemplatedParent}}" MaxHeight="{TemplateBinding MaxDropDownHeight}">
                  <ScrollViewer Margin="2"><ItemsPresenter KeyboardNavigation.DirectionalNavigation="Contained"/></ScrollViewer>
                </Border>
              </Popup>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.5"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="ComboBoxItem">
      <Setter Property="Foreground" Value="{DynamicResource Ink}"/><Setter Property="Padding" Value="10,6"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ComboBoxItem">
            <Border x:Name="bd" Background="Transparent" CornerRadius="4" Padding="{TemplateBinding Padding}"><ContentPresenter/></Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsHighlighted" Value="True"><Setter TargetName="bd" Property="Background" Value="{DynamicResource Hover}"/></Trigger>
              <Trigger Property="IsSelected" Value="True"><Setter TargetName="bd" Property="Background" Value="{DynamicResource AccentSoft}"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="ScrollThumb" TargetType="Thumb">
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Thumb"><Border x:Name="bd" Background="{DynamicResource Field}" CornerRadius="4"/>
            <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="Background" Value="{DynamicResource Muted}"/></Trigger></ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="ScrollPage" TargetType="RepeatButton">
      <Setter Property="Focusable" Value="False"/><Setter Property="IsTabStop" Value="False"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="RepeatButton"><Border Background="Transparent"/></ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style TargetType="ScrollBar">
      <Setter Property="Background" Value="Transparent"/><Setter Property="Width" Value="12"/><Setter Property="MinWidth" Value="12"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ScrollBar">
            <Border Background="{TemplateBinding Background}" Padding="2">
              <Track x:Name="PART_Track" IsDirectionReversed="True">
                <Track.DecreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="ScrollBar.PageUpCommand"/></Track.DecreaseRepeatButton>
                <Track.IncreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="ScrollBar.PageDownCommand"/></Track.IncreaseRepeatButton>
                <Track.Thumb><Thumb Style="{StaticResource ScrollThumb}"/></Track.Thumb>
              </Track>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="Orientation" Value="Horizontal">
          <Setter Property="Width" Value="Auto"/><Setter Property="MinWidth" Value="0"/><Setter Property="Height" Value="12"/><Setter Property="MinHeight" Value="12"/>
          <Setter Property="Template">
            <Setter.Value>
              <ControlTemplate TargetType="ScrollBar">
                <Border Background="{TemplateBinding Background}" Padding="2">
                  <Track x:Name="PART_Track" IsDirectionReversed="False">
                    <Track.DecreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="ScrollBar.PageLeftCommand"/></Track.DecreaseRepeatButton>
                    <Track.IncreaseRepeatButton><RepeatButton Style="{StaticResource ScrollPage}" Command="ScrollBar.PageRightCommand"/></Track.IncreaseRepeatButton>
                    <Track.Thumb><Thumb Style="{StaticResource ScrollThumb}"/></Track.Thumb>
                  </Track>
                </Border>
              </ControlTemplate>
            </Setter.Value>
          </Setter>
        </Trigger>
      </Style.Triggers>
    </Style>
    <Style x:Key="Search" TargetType="TextBox">
      <Setter Property="Foreground" Value="{DynamicResource Ink}"/><Setter Property="Background" Value="{DynamicResource Surface}"/><Setter Property="BorderBrush" Value="{DynamicResource Field}"/>
      <Setter Property="CaretBrush" Value="{DynamicResource Ink}"/><Setter Property="Height" Value="30"/><Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TextBox">
            <Border x:Name="bd" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="6">
              <Grid Margin="10,0,8,0">
                <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                <TextBlock Text="&#xE721;" FontFamily="{StaticResource Icons}" FontSize="12" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Margin="0,0,8,0"/>
                <TextBlock x:Name="hint" Grid.Column="1" Text="{TemplateBinding Tag}" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Visibility="Collapsed" IsHitTestVisible="False"/>
                <ScrollViewer x:Name="PART_ContentHost" Grid.Column="1" VerticalAlignment="Center"/>
              </Grid>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="Text" Value=""><Setter TargetName="hint" Property="Visibility" Value="Visible"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="bd" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
'@

$script:MainXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Microsoft Perception Operation Console" Width="1440" Height="860" MinWidth="1100" MinHeight="600" WindowStartupLocation="CenterScreen"
        FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
STYLES
  </Window.Resources>
  <DockPanel>
    <Border DockPanel.Dock="Left" Width="220" Background="{DynamicResource Side}" BorderBrush="{DynamicResource Line}" BorderThickness="0,0,1,0">
      <DockPanel>
        <Border DockPanel.Dock="Top" Height="56" BorderBrush="{DynamicResource Line}" BorderThickness="0,0,0,1" Padding="18,0">
          <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
            <Border Width="30" Height="30" CornerRadius="7" Background="{DynamicResource AccentFill}" Margin="0,0,10,0">
              <TextBlock Text="&#xE9D9;" FontFamily="{StaticResource Icons}" FontSize="15" Foreground="White" HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <StackPanel VerticalAlignment="Center">
              <TextBlock Text="Microsoft Perception" FontWeight="SemiBold" Foreground="{DynamicResource Ink}"/>
              <TextBlock Text="Operation Console" FontSize="11" Foreground="{DynamicResource Muted}"/>
            </StackPanel>
          </StackPanel>
        </Border>
        <Border DockPanel.Dock="Bottom" BorderBrush="{DynamicResource Line}" BorderThickness="0,1,0,0" Padding="18,10">
          <StackPanel>
            <Border HorizontalAlignment="Left" Background="{DynamicResource OkBg}" CornerRadius="9" Padding="7,1">
              <StackPanel Orientation="Horizontal">
                <Ellipse Width="7" Height="7" Fill="{DynamicResource OkFg}" VerticalAlignment="Center" Margin="0,0,5,0"/>
                <TextBlock Text="Signed in" FontSize="12" FontWeight="SemiBold" Foreground="{DynamicResource OkFg}"/>
              </StackPanel>
            </Border>
            <TextBlock x:Name="Account" FontSize="12" Foreground="{DynamicResource Muted}" Margin="0,6,0,0" TextTrimming="CharacterEllipsis"/>
          </StackPanel>
        </Border>
        <StackPanel>
          <TextBlock Text="OVERVIEW" Style="{StaticResource NavGroup}"/>
          <RadioButton x:Name="NavHome" Content="Home" Tag="&#xE80F;" GroupName="nav" Style="{StaticResource Nav}" IsChecked="True"/>
          <TextBlock Text="INVESTIGATE" Style="{StaticResource NavGroup}"/>
          <RadioButton x:Name="NavIncidents" Content="Incidents" Tag="&#xE7BA;" GroupName="nav" Style="{StaticResource Nav}"/>
          <RadioButton x:Name="NavSessions" Content="Sessions" Tag="&#xE8FD;" GroupName="nav" Style="{StaticResource Nav}"/>
          <RadioButton x:Name="NavAgents" Content="Agents" Tag="&#xE99A;" GroupName="nav" Style="{StaticResource Nav}"/>
          <RadioButton x:Name="NavActivity" Content="Activity" Tag="&#xE9D2;" GroupName="nav" Style="{StaticResource Nav}"/>
          <RadioButton x:Name="NavChanges" Content="Changes" Tag="&#xE81C;" GroupName="nav" Style="{StaticResource Nav}"/>
          <TextBlock Text="OPERATE" Style="{StaticResource NavGroup}"/>
          <RadioButton x:Name="NavPlaybooks" Content="Playbooks" Tag="&#xE768;" GroupName="nav" Style="{StaticResource Nav}"/>
          <RadioButton x:Name="NavApprovals" Content="Approvals" Tag="&#xE8FB;" GroupName="nav" Style="{StaticResource Nav}"/>
          <Button x:Name="RunsButton" Style="{StaticResource NavButton}" Visibility="Collapsed" ToolTip="Sessions started from this console, with their status and results">
            <DockPanel>
              <TextBlock DockPanel.Dock="Left" Text="&#xE916;" FontFamily="{StaticResource Icons}" FontSize="16" Foreground="{DynamicResource Soft}" VerticalAlignment="Center" Margin="0,0,12,0"/>
              <Border x:Name="RunsBadgeBox" DockPanel.Dock="Right" Background="{DynamicResource AccentSoft}" CornerRadius="9" Padding="7,1" Visibility="Collapsed">
                <TextBlock x:Name="RunsBadge" FontSize="11" FontWeight="SemiBold" Foreground="{DynamicResource Accent}"/>
              </Border>
              <TextBlock Text="Runs" Foreground="{DynamicResource Label}" FontWeight="SemiBold" VerticalAlignment="Center"/>
            </DockPanel>
          </Button>
          <TextBlock Text="HEALTH" Style="{StaticResource NavGroup}"/>
          <RadioButton x:Name="NavCoverage" Content="Coverage" Tag="&#xEA18;" GroupName="nav" Style="{StaticResource Nav}"/>
        </StackPanel>
      </DockPanel>
    </Border>
    <Border DockPanel.Dock="Top" Height="56" Background="{DynamicResource Surface}" BorderBrush="{DynamicResource Line}" BorderThickness="0,0,0,1" Padding="20,0">
      <DockPanel VerticalAlignment="Center">
        <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Center">
          <TextBlock x:Name="UpdatedText" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Margin="0,0,12,0"/>
          <ComboBox x:Name="Period" Width="120" Margin="0,0,8,0" SelectedIndex="1" ToolTip="The period every page reads">
            <ComboBoxItem Content="Last 1 day" Tag="1"/><ComboBoxItem Content="Last 7 days" Tag="7"/><ComboBoxItem Content="Last 14 days" Tag="14"/><ComboBoxItem Content="Last 30 days" Tag="30"/>
          </ComboBox>
          <Button x:Name="ThemeButton" Style="{StaticResource IconBtn}" ToolTip="Light or dark mode" AutomationProperties.Name="Light or dark mode"/>
          <Button x:Name="UpdateButton" Content="&#xE896;" Style="{StaticResource IconBtn}" ToolTip="Updates" AutomationProperties.Name="Updates"/>
          <Button x:Name="Refresh" Content="&#xE72C;" Style="{StaticResource IconBtn}" ToolTip="Refresh"/>
          <Button x:Name="PackPeriod" Content="Save evidence pack..." Style="{StaticResource BtnAccent}" Margin="0"/>
        </StackPanel>
        <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
          <TextBlock Text="&#xE774;" FontFamily="{StaticResource Icons}" FontSize="15" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Margin="0,0,8,0"/>
          <ComboBox x:Name="TenantPick" Width="300" Height="30" VerticalAlignment="Center" DisplayMemberPath="Label" ToolTip="The tenant this console works in. Choose another, or Add tenant..., to open the console for it."/>
          <Border x:Name="RunModeBadge" Visibility="Collapsed" Background="{DynamicResource WarnBg}" CornerRadius="10" Padding="9,2" Margin="12,0,0,0" VerticalAlignment="Center" ToolTip="Run mode is on: the Playbooks page can start sessions, which are billed">
            <StackPanel Orientation="Horizontal">
              <TextBlock Text="&#xE768;" FontFamily="{StaticResource Icons}" FontSize="11" Foreground="{DynamicResource WarnFg}" VerticalAlignment="Center" Margin="0,0,5,0"/>
              <TextBlock Text="Run mode" FontSize="12" FontWeight="SemiBold" Foreground="{DynamicResource WarnFg}"/>
            </StackPanel>
          </Border>
        </StackPanel>
      </DockPanel>
    </Border>
    <Border x:Name="UpdateBar" DockPanel.Dock="Top" Visibility="Collapsed" Background="{DynamicResource AccentSoft}" Padding="20,8">
      <DockPanel>
        <Button x:Name="UpdateDismiss" DockPanel.Dock="Right" Content="Not now" Style="{StaticResource Btn}" Margin="0"/>
        <Button x:Name="UpdateOpen" DockPanel.Dock="Right" Content="See what's new" Style="{StaticResource BtnAccent}"/>
        <TextBlock x:Name="UpdateText" Foreground="{DynamicResource Ink}" FontWeight="SemiBold" VerticalAlignment="Center" TextWrapping="Wrap" Margin="0,0,12,0"/>
      </DockPanel>
    </Border>
    <ProgressBar x:Name="WorkBar" DockPanel.Dock="Top" Height="3" IsIndeterminate="True" Visibility="Hidden" Foreground="{DynamicResource Accent}" Background="Transparent" BorderThickness="0"/>
    <Border DockPanel.Dock="Bottom" Background="{DynamicResource Surface}" BorderBrush="{DynamicResource Line}" BorderThickness="0,1,0,0" Padding="20,6">
      <DockPanel>
        <TextBlock x:Name="WorkText" DockPanel.Dock="Right" Foreground="{DynamicResource Muted}"/>
        <TextBlock x:Name="StatusText" Foreground="{DynamicResource Muted}" TextTrimming="CharacterEllipsis"/>
      </DockPanel>
    </Border>
    <Grid Margin="20,16,20,12">
      <DockPanel x:Name="PageHome">
        <TextBlock DockPanel.Dock="Top" Text="Home" Style="{StaticResource PageTitle}"/>
        <TextBlock DockPanel.Dock="Top" Style="{StaticResource PageNote}">What Perception agents did in the period. Select a card to open the page behind it. <Hyperlink><Hyperlink.ToolTip><TextBlock TextWrapping="Wrap" Text="What Perception agents did in the period, from Agent 365 observability, tool runs, sign-ins and audit records. Select a card to open the page behind it."/></Hyperlink.ToolTip>About this page</Hyperlink></TextBlock>
        <WrapPanel x:Name="Cards" DockPanel.Dock="Top" Margin="0,0,0,12"/>
        <TextBlock DockPanel.Dock="Top" Text="Work per agent" FontSize="15" FontWeight="SemiBold" Foreground="{DynamicResource Ink}" Margin="0,4,0,8"/>
        <DataGrid x:Name="AgentWork"/>
      </DockPanel>
      <DockPanel x:Name="PageIncidents" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Incidents" Style="{StaticResource PageTitle}"/>
        <TextBlock DockPanel.Dock="Top" Style="{StaticResource PageNote}">Defender incidents created in the period, what Perception agents did on each, and the verdict and actions their reports suggest. <Hyperlink><Hyperlink.ToolTip><TextBlock TextWrapping="Wrap" Text="Incidents from Microsoft Graph, matched to the Perception sessions whose input was the incident or one of its alerts. A session that failed, or that ended without a result, does not count as looked after. The verdict and the actions are read from the session's report, written by the agents: check them before you act. The console changes nothing in Defender."/></Hyperlink.ToolTip>About this page</Hyperlink></TextBlock>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
            <TextBlock x:Name="IncidentChecked" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Margin="0,0,12,0"/>
            <Button x:Name="IncidentCheck" Content="Check now" Style="{StaticResource Btn}"/>
            <Button x:Name="IncidentExport" Content="&#xE896;" Style="{StaticResource IconBtn}" Margin="0" ToolTip="Export the incidents shown to a CSV file"/>
          </StackPanel>
          <StackPanel Orientation="Horizontal">
            <TextBox x:Name="IncidentSearch" Width="300" Margin="0,0,10,0" Style="{StaticResource Search}" Tag="Search incidents" ToolTip="Search every column, suggested actions included"/>
            <ComboBox x:Name="IncidentFilter" Width="200" SelectedIndex="0">
              <ComboBoxItem Content="Needs attention" ToolTip="Open incidents with no agent, with an agent that got no result or waits for a person, or with a verdict other than false positive or expected activity"/><ComboBoxItem Content="No agent yet"/><ComboBoxItem Content="All open incidents"/><ComboBoxItem Content="All incidents"/>
            </ComboBox>
          </StackPanel>
        </DockPanel>
        <TextBlock x:Name="IncidentCount" DockPanel.Dock="Top" Foreground="{DynamicResource Muted}" Margin="0,0,0,8" TextWrapping="Wrap"/>
        <Border DockPanel.Dock="Right" Width="430" Margin="14,0,0,0" Background="{DynamicResource Surface}" BorderBrush="{DynamicResource Line}" BorderThickness="1" CornerRadius="8">
          <DockPanel>
            <Border DockPanel.Dock="Top" BorderBrush="{DynamicResource Line}" BorderThickness="0,0,0,1" Padding="16,12">
              <StackPanel>
                <TextBlock x:Name="IncidentTitle" Text="Select an incident" FontSize="15" FontWeight="SemiBold" Foreground="{DynamicResource Ink}" TextWrapping="Wrap" MaxHeight="62" TextTrimming="CharacterEllipsis"/>
                <WrapPanel Margin="0,10,0,0">
                  <Button x:Name="IncidentOpen" Content="Open in Defender" Style="{StaticResource Btn}" Margin="0,0,6,0" Padding="10,5" IsEnabled="False"/>
                  <Button x:Name="IncidentSession" Content="Its session" Style="{StaticResource Btn}" Margin="0,0,6,0" Padding="10,5" IsEnabled="False" ToolTip="Open the session behind this result, with its report under Outputs"/>
                  <Button x:Name="IncidentRun" Content="Investigate..." Style="{StaticResource BtnAccent}" Margin="0" Padding="10,5" IsEnabled="False" Visibility="Collapsed" ToolTip="Open the Run window with Investigate attack and this incident filled in. Nothing starts until you confirm there."/>
                </WrapPanel>
              </StackPanel>
            </Border>
            <ScrollViewer VerticalScrollBarVisibility="Auto"><StackPanel x:Name="IncidentFacts" Margin="16,4,16,16"/></ScrollViewer>
          </DockPanel>
        </Border>
        <DataGrid x:Name="IncidentGrid"/>
      </DockPanel>
      <DockPanel x:Name="PageSessions" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Sessions" Style="{StaticResource PageTitle}"/>
        <TextBlock DockPanel.Dock="Top" Style="{StaticResource PageNote}">Every session in the period. Double-click a session for its timeline, tools and evidence pack. <Hyperlink><Hyperlink.ToolTip><TextBlock TextWrapping="Wrap" Text="Every session in the period, from the Agent 365 observability records, and those Perception reports that have no such record yet, such as the ones running now. They show no agents or counts until their records arrive. Double-click a session for its timeline, tools and evidence pack."/></Hyperlink.ToolTip>About this page</Hyperlink></TextBlock>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
            <Button x:Name="SessionPlaybooks" Content="Load playbooks" Style="{StaticResource Btn}"/>
            <Button x:Name="OpenDefender" Content="Open in Defender" Style="{StaticResource Btn}"/>
            <Button x:Name="SessionStop" Content="Stop session" Style="{StaticResource Btn}" Visibility="Collapsed" ToolTip="Stop the selected session if it is still running (Run mode)"/>
            <Button x:Name="ExportSessions" Content="&#xE896;" Style="{StaticResource IconBtn}" ToolTip="Export the sessions shown to a CSV file"/>
            <Button x:Name="OpenSession" Content="Details..." Style="{StaticResource BtnAccent}" Margin="0"/>
          </StackPanel>
          <StackPanel Orientation="Horizontal">
            <TextBox x:Name="SessionSearch" Width="300" Margin="0,0,10,0" Style="{StaticResource Search}" Tag="Search sessions" ToolTip="Search every column"/>
            <ComboBox x:Name="SessionInitiation" Width="260" SelectedIndex="0">
              <ComboBoxItem Content="All"/><ComboBoxItem Content="Running now"/><ComboBoxItem Content="Started by a user"/><ComboBoxItem Content="Automated or started by another agent"/>
            </ComboBox>
          </StackPanel>
        </DockPanel>
        <TextBlock x:Name="SessionCount" DockPanel.Dock="Top" Foreground="{DynamicResource Muted}" Margin="0,0,0,8"/>
        <DataGrid x:Name="SessionGrid"/>
      </DockPanel>
      <DockPanel x:Name="PageAgents" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Agents" Style="{StaticResource PageTitle}"/>
        <TextBlock DockPanel.Dock="Top" Style="{StaticResource PageNote}">Each Perception agent with its identity, risk and activity in the last 30 days. <Hyperlink><Hyperlink.ToolTip><TextBlock TextWrapping="Wrap" Text="Each Perception agent from the Agent 365 registry, with its Entra agent identity, the agent user it acts as, its active risk indicators and its activity in the last 30 days. Select an agent for every field, or Its risks for what each risk indicator means and the evidence behind it. Check access shows why an agent's sessions can fail: a disabled identity, no Defender role, permissions its page on Microsoft Learn asks for that its role does not have, or no way to devices in device groups. Platform is the registry's label: agents first released in Security Copilot still show Microsoft Security Copilot there, while their activity records say Perception."/></Hyperlink.ToolTip>About this page</Hyperlink></TextBlock>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
            <Button x:Name="AgentAccessCheck" Content="Check access" Style="{StaticResource Btn}" ToolTip="Read each agent's Defender role, groups and whether its identity is enabled, and compare the role with what Microsoft Learn says the agent needs. Nothing is changed."/>
            <Button x:Name="AgentExport" Content="&#xE896;" Style="{StaticResource IconBtn}" Margin="0" ToolTip="Export the agents shown to a CSV file"/>
          </StackPanel>
          <StackPanel Orientation="Horizontal">
            <TextBox x:Name="AgentSearch" Width="300" Style="{StaticResource Search}" Tag="Search agents" ToolTip="Search every column"/>
            <TextBlock x:Name="AgentCount" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Margin="12,0,0,0"/>
          </StackPanel>
        </DockPanel>
        <Border DockPanel.Dock="Right" Width="380" Margin="14,0,0,0" Background="{DynamicResource Surface}" BorderBrush="{DynamicResource Line}" BorderThickness="1" CornerRadius="8">
          <DockPanel>
            <Border DockPanel.Dock="Top" BorderBrush="{DynamicResource Line}" BorderThickness="0,0,0,1" Padding="16,12">
              <StackPanel>
                <StackPanel Orientation="Horizontal">
                  <TextBlock Text="&#xE99A;" FontFamily="{StaticResource Icons}" FontSize="16" Foreground="{DynamicResource Accent}" VerticalAlignment="Center" Margin="0,0,8,0"/>
                  <TextBlock x:Name="AgentPanelTitle" Text="Select an agent" FontSize="15" FontWeight="SemiBold" Foreground="{DynamicResource Ink}" TextTrimming="CharacterEllipsis" MaxWidth="320"/>
                </StackPanel>
                <WrapPanel Margin="0,10,0,0">
                  <Button x:Name="AgentSessions" Content="Its sessions" Style="{StaticResource Btn}" Margin="0,0,6,0" Padding="10,5" IsEnabled="False"/>
                  <Button x:Name="AgentActivity" Content="Its activity" Style="{StaticResource Btn}" Margin="0,0,6,0" Padding="10,5" IsEnabled="False"/>
                  <Button x:Name="AgentRisks" Content="Its risks" Style="{StaticResource BtnAccent}" Margin="0" Padding="10,5" IsEnabled="False"/>
                </WrapPanel>
              </StackPanel>
            </Border>
            <StackPanel x:Name="AgentFacts" DockPanel.Dock="Top" Margin="16,4,16,8"/>
            <TextBlock DockPanel.Dock="Top" Text="ALL FIELDS" FontSize="11" FontWeight="SemiBold" Foreground="{DynamicResource Muted}" Margin="16,6,16,6"/>
            <DataGrid x:Name="AgentDetail" BorderThickness="0,1,0,0" Margin="0"/>
          </DockPanel>
        </Border>
        <DataGrid x:Name="AgentGrid"/>
      </DockPanel>
      <DockPanel x:Name="PagePlaybooks" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Playbooks" Style="{StaticResource PageTitle}"/>
        <TextBlock DockPanel.Dock="Top" Style="{StaticResource PageNote}">Every Perception playbook, whether it can be run from here, the agents and inputs it takes, and how often it ran in the period. <Hyperlink><Hyperlink.ToolTip><TextBlock TextWrapping="Wrap" Text="Every Perception playbook with the agents it runs and the inputs it takes, and how many sessions in the period ran it, started by a person or automatically. Read from the Perception MCP server with its read tools only, after a sign-in in the browser, and from the Perception API in Microsoft Graph; no hunting or audit record names the playbook. Neither lists every playbook, so the ones only the Defender portal offers are added. Run here says Available when Run playbook... can start it in Run mode, and Portal only, with the reason, when it is started in the Defender portal."/></Hyperlink.ToolTip>About this page</Hyperlink></TextBlock>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
            <Button x:Name="PlaybookLoad" Content="Load playbooks" Style="{StaticResource Btn}"/>
            <Button x:Name="PlaybookSessions" Content="Its sessions" Style="{StaticResource Btn}"/>
            <Button x:Name="PlaybookOpen" Content="Open in Defender" Style="{StaticResource Btn}"/>
            <Button x:Name="PlaybookExport" Content="&#xE896;" Style="{StaticResource IconBtn}" ToolTip="Export the playbooks shown to a CSV file"/>
            <Button x:Name="PlaybookRun" Content="Run playbook..." Style="{StaticResource BtnAccent}" Margin="0" Visibility="Collapsed"/>
          </StackPanel>
          <StackPanel Orientation="Horizontal">
            <TextBox x:Name="PlaybookSearch" Width="300" Style="{StaticResource Search}" Tag="Search playbooks" ToolTip="Search every column, for example an agent name"/>
          </StackPanel>
        </DockPanel>
        <TextBlock x:Name="PlaybookCount" DockPanel.Dock="Top" Foreground="{DynamicResource Muted}" Margin="0,0,0,8"/>
        <DataGrid x:Name="PlaybookGrid"/>
      </DockPanel>
      <DockPanel x:Name="PageApprovals" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Approvals" Style="{StaticResource PageTitle}"/>
        <TextBlock DockPanel.Dock="Top" Style="{StaticResource PageNote}">Requests from agents that wait for a person, longest wait first. <Hyperlink><Hyperlink.ToolTip><TextBlock TextWrapping="Wrap" Text="Sessions that Perception lists as waiting for input, and each approval request in them that has no reply yet: a plan to approve, or an action an agent wants to take. Read from the Perception MCP server with its read tools only, after a sign-in in the browser. The console does not answer requests: Open in Defender opens the session, where the request is approved, rejected or redirected by someone with the permission it needs."/></Hyperlink.ToolTip>About this page</Hyperlink></TextBlock>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
            <TextBlock x:Name="ApprovalChecked" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Margin="0,0,12,0"/>
            <Button x:Name="ApprovalCheck" Content="Check now" Style="{StaticResource Btn}"/>
            <Button x:Name="ApprovalSession" Content="Details..." Style="{StaticResource Btn}"/>
            <Button x:Name="ApprovalExport" Content="&#xE896;" Style="{StaticResource IconBtn}" ToolTip="Export the requests shown to a CSV file"/>
            <Button x:Name="ApprovalOpen" Content="Open in Defender" Style="{StaticResource BtnAccent}" Margin="0" ToolTip="Open the session in the Defender portal to answer the request"/>
          </StackPanel>
          <StackPanel Orientation="Horizontal">
            <TextBox x:Name="ApprovalSearch" Width="300" Style="{StaticResource Search}" Tag="Search requests" ToolTip="Search every column, for example an agent or playbook name"/>
          </StackPanel>
        </DockPanel>
        <TextBlock x:Name="ApprovalCount" DockPanel.Dock="Top" Foreground="{DynamicResource Muted}" Margin="0,0,0,8"/>
        <Border DockPanel.Dock="Bottom" Background="{DynamicResource Surface}" BorderBrush="{DynamicResource Line}" BorderThickness="1" CornerRadius="6" Margin="0,10,0,0" Height="200">
          <TextBox x:Name="ApprovalDetail" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" BorderThickness="0" Background="Transparent" Foreground="{DynamicResource Ink}" Padding="10"/>
        </Border>
        <DataGrid x:Name="ApprovalGrid"/>
      </DockPanel>
      <DockPanel x:Name="PageActivity" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Activity" Style="{StaticResource PageTitle}"/>
        <TextBlock DockPanel.Dock="Top" Style="{StaticResource PageNote}">What the agents did in the period, one view at a time. <Hyperlink><Hyperlink.ToolTip><TextBlock TextWrapping="Wrap" Text="What the agents did in the period, one view at a time: each tool call with its input, the work per tool, other audited actions, Microsoft Graph requests, sign-ins, calls to the Perception API, and clients that reach Perception from outside the portals."/></Hyperlink.ToolTip>About this page</Hyperlink></TextBlock>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <Button x:Name="ActivityCalls" DockPanel.Dock="Right" Content="Calls..." Style="{StaticResource BtnAccent}" Margin="0" Visibility="Collapsed" ToolTip="Every call behind the selected row, with its session"/>
          <Button x:Name="ActivityClient" DockPanel.Dock="Right" Content="Details..." Style="{StaticResource BtnAccent}" Margin="0" Visibility="Collapsed" ToolTip="Every sign-in behind the selected row, and the sessions its user started afterwards"/>
          <Button x:Name="ActivityExport" DockPanel.Dock="Right" Content="&#xE896;" Style="{StaticResource IconBtn}" ToolTip="Export the rows shown to a CSV file"/>
          <StackPanel Orientation="Horizontal">
            <ComboBox x:Name="ActivityView" Width="260" Margin="0,0,10,0"/>
            <ComboBox x:Name="ActivityAgent" Width="240" Margin="0,0,10,0"/>
            <TextBox x:Name="ActivitySearch" Width="260" Style="{StaticResource Search}" Tag="Search" ToolTip="Search every column"/>
          </StackPanel>
        </DockPanel>
        <TextBlock x:Name="ActivityCount" DockPanel.Dock="Top" Foreground="{DynamicResource Muted}" Margin="0,0,0,8"/>
        <TextBlock x:Name="ActivityNote" DockPanel.Dock="Bottom" Foreground="{DynamicResource Muted}" Margin="0,8,0,0" TextWrapping="Wrap"/>
        <Border x:Name="ActivityEmptyBox" DockPanel.Dock="Top" Visibility="Collapsed" Background="{DynamicResource NoteBg}" BorderBrush="{DynamicResource NoteLine}" BorderThickness="1" CornerRadius="6" Padding="12,8" Margin="0,0,0,10">
          <TextBlock x:Name="ActivityEmpty" Foreground="{DynamicResource NoteInk}" TextWrapping="Wrap"/>
        </Border>
        <DataGrid x:Name="ActivityGrid"/>
      </DockPanel>
      <DockPanel x:Name="PageChanges" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Changes" Style="{StaticResource PageTitle}"/>
        <TextBlock DockPanel.Dock="Top" Style="{StaticResource PageNote}">What changed in the tenant because of Perception agents. <Hyperlink><Hyperlink.ToolTip><TextBlock TextWrapping="Wrap" Text="What changed in the tenant because of Perception agents: Entra, Conditional Access, PIM and Intune changes they made, the actions they submitted or decided, who decided them and whether they changed Azure, the Conditional Access policies they created, changed or deleted, and who set up agents and gave them roles."/></Hyperlink.ToolTip>About this page</Hyperlink></TextBlock>
        <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
          <Button x:Name="ChangesExport" DockPanel.Dock="Right" Content="&#xE896;" Style="{StaticResource IconBtn}" Margin="0" ToolTip="Export the rows shown to a CSV file"/>
          <StackPanel Orientation="Horizontal">
            <ComboBox x:Name="ChangesView" Width="260" Margin="0,0,10,0"/>
            <ComboBox x:Name="ChangesAgent" Width="240" Margin="0,0,10,0"/>
            <TextBox x:Name="ChangesSearch" Width="260" Style="{StaticResource Search}" Tag="Search" ToolTip="Search every column"/>
          </StackPanel>
        </DockPanel>
        <TextBlock x:Name="ChangesCount" DockPanel.Dock="Top" Foreground="{DynamicResource Muted}" Margin="0,0,0,8"/>
        <TextBlock x:Name="ChangesNote" DockPanel.Dock="Bottom" Foreground="{DynamicResource Muted}" Margin="0,8,0,0" TextWrapping="Wrap"/>
        <Border x:Name="ChangesEmptyBox" DockPanel.Dock="Top" Visibility="Collapsed" Background="{DynamicResource NoteBg}" BorderBrush="{DynamicResource NoteLine}" BorderThickness="1" CornerRadius="6" Padding="12,8" Margin="0,0,0,10">
          <TextBlock x:Name="ChangesEmpty" Foreground="{DynamicResource NoteInk}" TextWrapping="Wrap"/>
        </Border>
        <DataGrid x:Name="ChangesGrid"/>
      </DockPanel>
      <DockPanel x:Name="PageCoverage" Visibility="Collapsed">
        <TextBlock DockPanel.Dock="Top" Text="Coverage" Style="{StaticResource PageTitle}"/>
        <TextBlock DockPanel.Dock="Top" Style="{StaticResource PageNote}" Text="Which sources this sign-in can read, which records arrive, and what no API exposes."/>
        <StackPanel DockPanel.Dock="Bottom" Margin="0,12,0,0">
          <TextBlock Text="Not collected, because no API exposes it" FontSize="15" FontWeight="SemiBold" Foreground="{DynamicResource Ink}" Margin="0,0,0,6"/>
          <ItemsControl x:Name="NotCollected"/>
        </StackPanel>
        <DataGrid x:Name="CoverageGrid"/>
      </DockPanel>
    </Grid>
  </DockPanel>
</Window>
'@

$script:SessionXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Session" Width="1300" Height="800" MinWidth="900" MinHeight="500" WindowStartupLocation="CenterOwner"
        FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
STYLES
  </Window.Resources>
  <DockPanel Margin="20,16">
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,12">
      <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Top">
        <Button x:Name="Defender" Content="Open in Defender" Style="{StaticResource Btn}"/>
        <Button x:Name="StopSession" Content="Stop session" Style="{StaticResource Btn}" Visibility="Collapsed" ToolTip="Stop this session if it is still running (Run mode)"/>
        <Button x:Name="ExportTimeline" Content="Export timeline" Style="{StaticResource Btn}"/>
        <Button x:Name="Pack" Content="Save evidence pack..." Style="{StaticResource BtnAccent}" Margin="0"/>
      </StackPanel>
      <StackPanel>
        <TextBlock x:Name="Heading" FontSize="18" FontWeight="SemiBold" Foreground="{DynamicResource Ink}"/>
        <WrapPanel x:Name="HeaderLabels" Margin="0,8,0,0"/>
        <TextBlock x:Name="SubHeading" Foreground="{DynamicResource Muted}" Margin="0,6,0,0" TextWrapping="Wrap"/>
      </StackPanel>
    </DockPanel>
    <TextBlock x:Name="Note" DockPanel.Dock="Bottom" Foreground="{DynamicResource Muted}" Margin="0,8,0,0" TextWrapping="Wrap"/>
    <TabControl Background="{DynamicResource Surface}">
      <TabItem Header="Summary"><DataGrid x:Name="SummaryGrid" Margin="8"/></TabItem>
      <TabItem x:Name="OutputsTab" Header="Outputs">
        <DockPanel Margin="8">
          <DockPanel DockPanel.Dock="Top" Margin="0,0,0,8">
            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
              <Button x:Name="LoadOutputs" Content="Load outputs" Style="{StaticResource BtnAccent}"/>
              <Button x:Name="OpenOutput" Content="Open file" Style="{StaticResource Btn}"/>
              <Button x:Name="OutputFolder" Content="Open folder" Style="{StaticResource Btn}" Margin="0"/>
            </StackPanel>
            <TextBlock x:Name="OutputCount" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" TextWrapping="Wrap"/>
          </DockPanel>
          <DataGrid x:Name="OutputGrid" DockPanel.Dock="Top" Height="130"/>
          <TextBox x:Name="OutputText" Margin="0,8,0,0" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12"/>
        </DockPanel>
      </TabItem>
      <TabItem Header="Timeline">
        <DockPanel Margin="8">
          <StackPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="0,0,0,8">
            <TextBox x:Name="TimelineSearch" Width="280" Margin="0,0,10,0" Style="{StaticResource Search}" Tag="Search the timeline" ToolTip="Search every column"/>
            <ComboBox x:Name="TimelineSource" Width="260"/>
            <TextBlock x:Name="TimelineCount" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Margin="12,0,0,0"/>
          </StackPanel>
          <DataGrid x:Name="TimelineGrid"/>
        </DockPanel>
      </TabItem>
      <TabItem Header="Tools"><DataGrid x:Name="ToolsGrid" Margin="8"/></TabItem>
      <TabItem Header="Transcript">
        <DockPanel Margin="8">
          <DockPanel DockPanel.Dock="Top" Margin="0,0,0,8">
            <StackPanel DockPanel.Dock="Right" Orientation="Horizontal">
              <Button x:Name="LoadTranscript" Content="Load transcript" Style="{StaticResource BtnAccent}"/>
              <Button x:Name="ExportTranscript" Content="Export transcript" Style="{StaticResource Btn}" Margin="0"/>
            </StackPanel>
            <StackPanel Orientation="Horizontal">
              <TextBox x:Name="TranscriptSearch" Width="260" Margin="0,0,10,0" Style="{StaticResource Search}" Tag="Search the transcript" ToolTip="Search every column"/>
              <ComboBox x:Name="TranscriptType" Width="180" Margin="0,0,10,0"/>
              <CheckBox x:Name="HideUsage" Content="Hide usage markers" IsChecked="True" VerticalAlignment="Center"/>
              <TextBlock x:Name="TranscriptCount" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Margin="12,0,0,0"/>
            </StackPanel>
          </DockPanel>
          <TextBox x:Name="MessageText" DockPanel.Dock="Bottom" Height="170" Margin="0,8,0,0" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" FontFamily="Consolas" FontSize="12"/>
          <DataGrid x:Name="TranscriptGrid"/>
        </DockPanel>
      </TabItem>
    </TabControl>
  </DockPanel>
</Window>
'@

$script:CallsXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Tool calls" Width="1200" Height="700" MinWidth="800" MinHeight="400" WindowStartupLocation="CenterOwner"
        FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
STYLES
  </Window.Resources>
  <DockPanel Margin="20,16">
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,12">
      <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Top">
        <Button x:Name="OpenCallSession" Content="Open session" Style="{StaticResource BtnAccent}"/>
        <Button x:Name="ExportCalls" Content="Export" Style="{StaticResource Btn}" Margin="0"/>
      </StackPanel>
      <StackPanel>
        <TextBlock x:Name="Heading" FontSize="18" FontWeight="SemiBold" Foreground="{DynamicResource Ink}"/>
        <TextBlock x:Name="SubHeading" Foreground="{DynamicResource Muted}" Margin="0,4,0,0" TextWrapping="Wrap"/>
      </StackPanel>
    </DockPanel>
    <StackPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="0,0,0,8">
      <TextBox x:Name="CallSearch" Width="280" Style="{StaticResource Search}" Tag="Search calls" ToolTip="Search every column"/>
      <TextBlock x:Name="CallCount" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Margin="12,0,0,0"/>
    </StackPanel>
    <TextBlock x:Name="Note" DockPanel.Dock="Bottom" Foreground="{DynamicResource Muted}" Margin="0,8,0,0" TextWrapping="Wrap"/>
    <DataGrid x:Name="CallGrid"/>
  </DockPanel>
</Window>
'@

$script:ClientXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Client" Width="1240" Height="700" MinWidth="860" MinHeight="420" WindowStartupLocation="CenterOwner"
        FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
STYLES
  </Window.Resources>
  <DockPanel Margin="20,16">
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,12">
      <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Top">
        <Button x:Name="OpenClientSession" Content="Open session" Style="{StaticResource BtnAccent}" IsEnabled="False" ToolTip="The selected session's timeline, tools and transcript"/>
        <Button x:Name="ExportClient" Content="Export" Style="{StaticResource Btn}" Margin="0" ToolTip="Export the list shown to a CSV file"/>
      </StackPanel>
      <StackPanel>
        <TextBlock x:Name="Heading" FontSize="18" FontWeight="SemiBold" Foreground="{DynamicResource Ink}"/>
        <TextBlock x:Name="SubHeading" Foreground="{DynamicResource Muted}" Margin="0,4,0,0" TextWrapping="Wrap"/>
      </StackPanel>
    </DockPanel>
    <TextBlock x:Name="Note" DockPanel.Dock="Bottom" Foreground="{DynamicResource Muted}" Margin="0,8,0,0" TextWrapping="Wrap"/>
    <TabControl x:Name="ClientTabs" Background="{DynamicResource Surface}">
      <TabItem x:Name="SignInTab" Header="Sign-ins">
        <DockPanel Margin="8">
          <StackPanel DockPanel.Dock="Top" Orientation="Horizontal" Margin="0,0,0,8">
            <TextBox x:Name="SignInSearch" Width="280" Style="{StaticResource Search}" Tag="Search sign-ins" ToolTip="Search every column"/>
            <TextBlock x:Name="SignInCount" Foreground="{DynamicResource Muted}" VerticalAlignment="Center" Margin="12,0,0,0"/>
          </StackPanel>
          <DataGrid x:Name="SignInFields" DockPanel.Dock="Right" Width="400" Margin="12,0,0,0"/>
          <DataGrid x:Name="SignInGrid"/>
        </DockPanel>
      </TabItem>
      <TabItem x:Name="StartedTab" Header="Sessions started afterwards">
        <DockPanel Margin="8">
          <TextBlock x:Name="StartedCount" DockPanel.Dock="Top" Foreground="{DynamicResource Muted}" Margin="0,0,0,8" TextWrapping="Wrap"/>
          <DataGrid x:Name="StartedGrid"/>
        </DockPanel>
      </TabItem>
    </TabControl>
  </DockPanel>
</Window>
'@

$script:RunsXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Runs" Width="1100" Height="520" MinWidth="700" MinHeight="320" WindowStartupLocation="CenterOwner"
        FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
STYLES
  </Window.Resources>
  <DockPanel Margin="20,16">
    <DockPanel DockPanel.Dock="Top" Margin="0,0,0,12">
      <StackPanel DockPanel.Dock="Right" Orientation="Horizontal" VerticalAlignment="Top">
        <Button x:Name="RunsOpen" Content="Open results" Style="{StaticResource BtnAccent}"/>
        <Button x:Name="RunsDefender" Content="Open in Defender" Style="{StaticResource Btn}"/>
        <Button x:Name="RunsStop" Content="Stop session" Style="{StaticResource Btn}" IsEnabled="False" ToolTip="Stop the selected run while it is still going"/>
        <Button x:Name="RunsCheck" Content="Check now" Style="{StaticResource Btn}" Margin="0"/>
      </StackPanel>
      <StackPanel>
        <TextBlock Text="Runs" FontSize="18" FontWeight="SemiBold" Foreground="{DynamicResource Ink}"/>
        <TextBlock Foreground="{DynamicResource Muted}" Margin="0,4,0,0" TextWrapping="Wrap" Text="Sessions started from this console in this tenant in the last seven days. Each is checked every 30 seconds while the console is open, and a Windows notification says when it finishes. Times are UTC."/>
      </StackPanel>
    </DockPanel>
    <TextBlock x:Name="RunsNote" DockPanel.Dock="Bottom" Foreground="{DynamicResource Muted}" Margin="0,8,0,0" TextWrapping="Wrap"/>
    <DataGrid x:Name="RunsGrid"/>
  </DockPanel>
</Window>
'@

$script:RunXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Run a playbook" Width="760" Height="740" MinWidth="560" MinHeight="560" WindowStartupLocation="CenterOwner"
        FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
STYLES
  </Window.Resources>
  <DockPanel Margin="20,16">
    <StackPanel DockPanel.Dock="Top" Margin="0,0,0,12">
      <TextBlock Text="Run a playbook" FontSize="18" FontWeight="SemiBold" Foreground="{DynamicResource Ink}"/>
      <TextBlock Foreground="{DynamicResource Muted}" Margin="0,4,0,0" TextWrapping="Wrap" Text="Starts a Perception session as you, through the Perception API in Microsoft Graph, which logs the call with your account. The session is billed like any other and needs run access to every agent in the playbook. Playbooks that API does not start go through the Perception MCP server, and those neither service offers are started in the Defender portal. Azure subscriptions and managed identities are read from Azure Resource Manager after a browser sign-in."/>
    </StackPanel>
    <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,12,0,0">
      <Button x:Name="RunPortal" Content="Open in Defender" Style="{StaticResource Btn}" Visibility="Collapsed" ToolTip="Opens Perception in the Defender portal, where this playbook can be started"/>
      <Button x:Name="RunStart" Content="Start session" Style="{StaticResource BtnAccent}" IsEnabled="False"/>
      <Button x:Name="RunClose" Content="Close" Style="{StaticResource Btn}" Margin="0"/>
    </StackPanel>
    <TextBlock x:Name="RunNote" DockPanel.Dock="Bottom" Foreground="{DynamicResource Caution}" TextWrapping="Wrap" Margin="0,12,0,0"/>
    <ScrollViewer VerticalScrollBarVisibility="Auto" Focusable="False"><StackPanel>
      <TextBlock Text="Playbook" FontWeight="SemiBold" Foreground="{DynamicResource Label}" Margin="0,0,0,4"/>
      <ComboBox x:Name="RunPlaybook" DisplayMemberPath="Label" Height="30"/>
      <TextBlock x:Name="RunDescription" Foreground="{DynamicResource Soft}" TextWrapping="Wrap" Margin="0,6,0,12"/>
      <TextBlock x:Name="RunSubscriptionLabel" Text="Azure subscription" FontWeight="SemiBold" Foreground="{DynamicResource Label}" Margin="0,0,0,4" Visibility="Collapsed"/>
      <ComboBox x:Name="RunSubscription" DisplayMemberPath="Label" Height="30" Margin="0,0,0,10" Visibility="Collapsed" ToolTip="The subscriptions your account sees in this tenant, from Azure Resource Manager"/>
      <TextBlock x:Name="RunKindLabel" Text="Input type" FontWeight="SemiBold" Foreground="{DynamicResource Label}" Margin="0,0,0,4"/>
      <ComboBox x:Name="RunKind" DisplayMemberPath="Name" Height="30" ToolTip="What the session works on. A playbook that takes more than one kind, such as incidents or alerts, lists each here."/>
      <TextBlock x:Name="RunPickLabel" Text="Recent items" FontWeight="SemiBold" Foreground="{DynamicResource Label}" Margin="0,10,0,4"/>
      <TextBox x:Name="RunSearch" Style="{StaticResource Search}" Tag="Search recent items" ToolTip="Type any part of the title, id, severity or date; every word must match"/>
      <ListBox x:Name="RunPick" DisplayMemberPath="Label" Height="170" Margin="0,6,0,0" ToolTip="Recent items of this kind; choosing one fills in its id below"/>
      <TextBlock x:Name="RunValueLabel" Text="Id" FontWeight="SemiBold" Foreground="{DynamicResource Label}" Margin="0,10,0,4"/>
      <TextBox x:Name="RunValue" Height="30" ToolTip="The incident id, alert id, article id or keyword the session works on"/>
      <TextBlock x:Name="RunPickNote" Foreground="{DynamicResource Muted}" TextWrapping="Wrap" Margin="0,6,0,0"/>
      <StackPanel x:Name="RunWebPanel" Visibility="Collapsed">
        <StackPanel x:Name="RunScopePanel">
          <TextBlock Text="Exclusions (optional)" FontWeight="SemiBold" Foreground="{DynamicResource Label}" Margin="0,4,0,4"/>
          <TextBox x:Name="RunExclusions" Height="64" AcceptsReturn="True" VerticalContentAlignment="Top" VerticalScrollBarVisibility="Auto" ToolTip="Paths, such as /admin, or subdomains the test must leave out, one on each line. They steer the test and are not an access control."/>
          <TextBlock Text="Security tests" FontWeight="SemiBold" Foreground="{DynamicResource Label}" Margin="0,10,0,4"/>
          <WrapPanel x:Name="RunTests"/>
        </StackPanel>
        <CheckBox x:Name="RunAuthorised" Margin="0,10,0,0" Content="I own this application or am authorised to test it now"/>
      </StackPanel>
    </StackPanel></ScrollViewer>
  </DockPanel>
</Window>
'@

$script:UpdateXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Updates" Width="680" Height="540" MinWidth="480" MinHeight="360" WindowStartupLocation="CenterOwner"
        FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
STYLES
  </Window.Resources>
  <DockPanel Margin="20,16">
    <TextBlock x:Name="UpdateTitle" DockPanel.Dock="Top" FontSize="18" FontWeight="SemiBold" Foreground="{DynamicResource Ink}" TextWrapping="Wrap"/>
    <TextBlock x:Name="UpdateNote" DockPanel.Dock="Top" Foreground="{DynamicResource Muted}" Margin="0,6,0,12" TextWrapping="Wrap"/>
    <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,12,0,0">
      <Button x:Name="UpdateInstall" Content="Update and restart" Style="{StaticResource BtnAccent}" IsEnabled="False"/>
      <Button x:Name="UpdatePage" Content="Open on GitHub" Style="{StaticResource Btn}"/>
      <Button x:Name="UpdateClose" Content="Close" Style="{StaticResource Btn}" Margin="0"/>
    </StackPanel>
    <CheckBox x:Name="UpdateAuto" DockPanel.Dock="Bottom" Foreground="{DynamicResource Ink}" Margin="0,12,0,0">
      <TextBlock TextWrapping="Wrap" Text="Install updates automatically when the console starts"/>
    </CheckBox>
    <Border BorderBrush="{DynamicResource Line}" BorderThickness="1" CornerRadius="6" Background="{DynamicResource Surface}">
      <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="14,10"><TextBlock x:Name="UpdateNews" Foreground="{DynamicResource Ink}" TextWrapping="Wrap"/></ScrollViewer>
    </Border>
  </DockPanel>
</Window>
'@

$script:TenantXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Add tenant" Width="520" Height="260" ResizeMode="NoResize" WindowStartupLocation="CenterOwner"
        FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True">
  <Window.Resources>
STYLES
  </Window.Resources>
  <DockPanel Margin="20,16">
    <StackPanel DockPanel.Dock="Top">
      <TextBlock Text="Add tenant" FontSize="18" FontWeight="SemiBold" Foreground="{DynamicResource Ink}"/>
      <TextBlock Foreground="{DynamicResource Muted}" Margin="0,4,0,12" TextWrapping="Wrap" Text="The tenant id or one of its domains. The console opens again for that tenant, and you sign in with an account that has access there."/>
    </StackPanel>
    <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,12,0,0">
      <Button x:Name="TenantOpen" Content="Open" Style="{StaticResource BtnAccent}" IsDefault="True"/>
      <Button x:Name="TenantCancel" Content="Cancel" Style="{StaticResource Btn}" Margin="0" IsCancel="True"/>
    </StackPanel>
    <StackPanel>
      <TextBox x:Name="TenantInput" Height="30" ToolTip="For example contoso.onmicrosoft.com or the tenant GUID"/>
      <TextBlock x:Name="TenantNote" Foreground="{DynamicResource Caution}" TextWrapping="Wrap" Margin="0,8,0,0"/>
    </StackPanel>
  </DockPanel>
</Window>
'@

function New-ConsoleWindow {
    param([string]$Xaml)
    $win = [Windows.Markup.XamlReader]::Parse($Xaml.Replace('STYLES', $script:ConsoleStyles))
    if (-not $script:ThemeBrushes) { Set-ConsoleTheme $script:Theme }
    $win.Resources.MergedDictionaries.Add($script:ThemeBrushes)
    Set-ThemeBrush $win 'Background' 'Canvas'
    Set-ThemeBrush $win 'Foreground' 'Ink'
    $win.Add_SourceInitialized({ param($w) Set-TitleBarTheme $w })
    $win
}

# Every named element of a window, by name.
function Get-NamedElements {
    param([object]$Window, [string]$Xaml)
    $names = @{}
    foreach ($m in [regex]::Matches($Xaml, 'x:Name="([^"]+)"')) { $names[$m.Groups[1].Value] = $Window.FindName($m.Groups[1].Value) }
    $names
}

# Sorting by a column header. The grid's own sort compares cells as they are, so numbers held as text sort as text and a column
# mixing blanks and numbers cannot be compared at all. This sort reads numbers as numbers, keeps blanks last in both directions,
# and is kept, in the grid's Tag, when the rows change after a search, an agent or a refresh.
$script:RowComparerSource = @'
using System;
using System.Collections;
using System.Globalization;
using System.Management.Automation;
namespace PerceptionAudit {
    public class RowComparer : IComparer {
        private readonly string member;
        private readonly int direction;
        public RowComparer(string member, bool descending) { this.member = member; this.direction = descending ? -1 : 1; }
        private static object Read(object row, string name) {
            if (row == null) return null;
            PSObject ps = row as PSObject;
            if (ps != null) { PSPropertyInfo p = ps.Properties[name]; return p == null ? null : p.Value; }
            System.Reflection.PropertyInfo pi = row.GetType().GetProperty(name);
            return pi == null ? null : pi.GetValue(row, null);
        }
        private static bool IsNumber(object v, out double d) {
            d = 0;
            if (v is string) return double.TryParse((string)v, NumberStyles.Float, CultureInfo.InvariantCulture, out d);
            if (v is bool || v is char || v is DateTime || !(v is IConvertible)) return false;
            try { d = Convert.ToDouble(v, CultureInfo.InvariantCulture); return true; } catch (Exception) { return false; }
        }
        public int Compare(object x, object y) {
            object a = Read(x, member), b = Read(y, member);
            if (a is PSObject) a = ((PSObject)a).BaseObject;
            if (b is PSObject) b = ((PSObject)b).BaseObject;
            bool ea = a == null || (a is string && ((string)a).Length == 0);
            bool eb = b == null || (b is string && ((string)b).Length == 0);
            if (ea || eb) return ea == eb ? 0 : (ea ? 1 : -1);
            double da, db;
            if (IsNumber(a, out da) && IsNumber(b, out db)) return direction * da.CompareTo(db);
            if (a is DateTime && b is DateTime) return direction * ((DateTime)a).CompareTo((DateTime)b);
            return direction * string.Compare(Convert.ToString(a, CultureInfo.InvariantCulture), Convert.ToString(b, CultureInfo.InvariantCulture), StringComparison.OrdinalIgnoreCase);
        }
    }
}
'@

function Initialize-RowComparer {
    if (-not ('PerceptionAudit.RowComparer' -as [type])) { Add-Type -TypeDefinition $script:RowComparerSource -Language CSharp }
}

function Set-GridSort {
    param([object]$Grid, [string]$Member, [string]$Direction)
    if ($null -eq $Grid.ItemsSource) { return }
    $view = [Windows.Data.CollectionViewSource]::GetDefaultView($Grid.ItemsSource)
    if ($view -isnot [Windows.Data.ListCollectionView]) { return }
    Initialize-RowComparer
    $view.CustomSort = [PerceptionAudit.RowComparer]::new($Member, $Direction -eq 'Descending')
    foreach ($c in $Grid.Columns) {
        $c.SortDirection = if ($c.SortMemberPath -eq $Member) { [ComponentModel.ListSortDirection]$Direction } else { $null }
    }
}

# Status and risk values shown as coloured labels: the tone of a value, and the label colours for each tone.
$script:ToneConverterSource = @'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows.Data;
using System.Windows.Media;
namespace PerceptionAudit {
    public class ToneConverter : IValueConverter {
        public static string Tone(object value) {
            string t = (value == null ? "" : value.ToString()).Trim().ToLowerInvariant();
            if (t.Length == 0) return "";
            if (t.Contains("fail") || t.Contains("error") || t.StartsWith("high") || t.Contains("denied") || t.Contains("blocked") || t.StartsWith("missing") || t == "no role" || t == "did not finish" || t == "true positive") return "bad";
            if (t.StartsWith("not ") || t.Contains("unavailable") || t.StartsWith("medium") || t.StartsWith("low") || t.Contains("warn") || t.Contains("partial") || t == "check by hand" || t == "no agent yet" || t == "no report" || t == "undetermined" || t.StartsWith("waiting")) return "warn";
            if (t.Contains("running") || t == "working" || t.Contains("notstarted") || t.Contains("progress") || t.Contains("pending") || t.Contains("queued")) return "run";
            if (t.Contains("succeeded") || t.Contains("success") || t.Contains("completed") || t.Contains("available") || t == "active" || t == "enabled" || t == "ok" || t == "report ready" || t == "false positive" || t == "expected activity") return "ok";
            return "neutral";
        }
        private static SolidColorBrush Make(string hex) { uint v = System.Convert.ToUInt32(hex.TrimStart('#'), 16); if (hex.Length == 7) v |= 0xFF000000; SolidColorBrush b = new SolidColorBrush(Color.FromArgb((byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v)); return b; }
        private static readonly Brush None = Brushes.Transparent;
        private static readonly Dictionary<string, SolidColorBrush> Palette = new Dictionary<string, SolidColorBrush>();
        // The label colours of the theme in use, by tone and part: ok-bg, ok-fg, bad-bg and so on. A brush already given to a label
        // is recoloured rather than replaced, so labels on screen follow a change of theme. A brush belongs to the thread that made it.
        public static void SetColor(string key, string hex) {
            SolidColorBrush next = Make(hex), now;
            if (Palette.TryGetValue(key, out now) && now.CheckAccess()) now.Color = next.Color; else Palette[key] = next;
        }
        public static Brush Get(string tone, bool bg) { if (tone == "accent") tone = "run"; SolidColorBrush b; return Palette.TryGetValue(tone + (bg ? "-bg" : "-fg"), out b) ? (Brush)b : (bg ? None : Brushes.Gray); }
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture) {
            bool bg = "bg".Equals(parameter);
            string tone = Tone(value);
            if (tone.Length == 0) return bg ? None : Get("neutral", false);
            return Get(tone, bg);
        }
        [DllImport("dwmapi.dll")] private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
        public static void SetTitleBar(IntPtr hwnd, bool dark) { int on = dark ? 1 : 0; DwmSetWindowAttribute(hwnd, 20, ref on, sizeof(int)); }
        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) { throw new NotSupportedException(); }
    }
}
'@

function Initialize-ToneConverter {
    if ('PerceptionAudit.ToneConverter' -as [type]) { return }
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
    $refs = @([Windows.Data.IValueConverter].Assembly.Location, [Windows.Media.Brush].Assembly.Location, [Windows.DependencyObject].Assembly.Location, 'System.Xaml', 'System.Collections', 'System.Runtime.InteropServices')
    Add-Type -TypeDefinition $script:ToneConverterSource -ReferencedAssemblies $refs
}

# The label colours follow the theme: green, red, amber, blue and grey on a soft background of the same colour.
function Set-ToneColors {
    $map = @{ ok = 'Ok'; bad = 'Bad'; warn = 'Warn'; neutral = 'Gray' }
    foreach ($k in $map.Keys) {
        [PerceptionAudit.ToneConverter]::SetColor("$k-fg", (Get-ThemeColor "$($map[$k])Fg"))
        [PerceptionAudit.ToneConverter]::SetColor("$k-bg", (Get-ThemeColor "$($map[$k])Bg"))
    }
    [PerceptionAudit.ToneConverter]::SetColor('run-fg', (Get-ThemeColor 'Accent'))
    [PerceptionAudit.ToneConverter]::SetColor('run-bg', (Get-ThemeColor 'AccentSoft'))
}

# Columns shown as coloured labels, and words a column header keeps as written.
$script:ToneColumns = @('Status', 'Risk', 'RiskLevel', 'Severity', 'Lifecycle', 'State', 'Result', 'RunHere', 'Access', 'AgentWork', 'Verdict')
$script:HeaderWords = @{ id = 'ID'; upn = 'UPN'; ip = 'IP'; utc = 'UTC'; mcp = 'MCP'; url = 'URL'; uri = 'URI'; api = 'API'; kql = 'KQL'; json = 'JSON'; pim = 'PIM'; entra = 'Entra'; defender = 'Defender'; azure = 'Azure'; graph = 'Graph'; intune = 'Intune'; perception = 'Perception'; microsoft = 'Microsoft'; copilot = 'Copilot' }

# A column header from a property name: AgentToolCalls reads Agent tool calls, SessionId reads Session ID.
function Get-ColumnHeader {
    param([string]$Name)
    $spaced = ($Name -replace '_', ' ') -creplace '(?<=[a-z0-9])(?=[A-Z])', ' ' -creplace '(?<=[A-Z])(?=[A-Z][a-z])', ' '
    $words = @($spaced -split '\s+' | Where-Object { $_ })
    if (-not $words) { return $Name }
    $out = for ($i = 0; $i -lt $words.Count; $i++) {
        $w = $words[$i]
        if ($script:HeaderWords.ContainsKey($w)) { $script:HeaderWords[$w] }
        elseif ($w.Length -gt 1 -and $w -cmatch '^[A-Z0-9]+$') { $w }
        elseif ($i -eq 0) { $w.Substring(0, 1).ToUpperInvariant() + $w.Substring(1) }
        else { $w.ToLowerInvariant() }
    }
    $out -join ' '
}

function New-ToneColumn {
    param([string]$Name, [string]$Header)
    Initialize-ToneConverter
    $converter = [PerceptionAudit.ToneConverter]::new()
    $border = [Windows.FrameworkElementFactory]::new([Windows.Controls.Border])
    $border.SetValue([Windows.Controls.Border]::CornerRadiusProperty, [Windows.CornerRadius]::new(9))
    $border.SetValue([Windows.Controls.Border]::PaddingProperty, [Windows.Thickness]::new(8, 1, 8, 1))
    $border.SetValue([Windows.FrameworkElement]::HorizontalAlignmentProperty, [Windows.HorizontalAlignment]::Left)
    $border.SetValue([Windows.FrameworkElement]::VerticalAlignmentProperty, [Windows.VerticalAlignment]::Center)
    $back = [Windows.Data.Binding]::new($Name); $back.Converter = $converter; $back.ConverterParameter = 'bg'
    $border.SetBinding([Windows.Controls.Border]::BackgroundProperty, $back)
    $text = [Windows.FrameworkElementFactory]::new([Windows.Controls.TextBlock])
    $text.SetBinding([Windows.Controls.TextBlock]::TextProperty, [Windows.Data.Binding]::new($Name))
    $fore = [Windows.Data.Binding]::new($Name); $fore.Converter = $converter; $fore.ConverterParameter = 'fg'
    $text.SetBinding([Windows.Controls.TextBlock]::ForegroundProperty, $fore)
    $text.SetValue([Windows.Controls.TextBlock]::FontSizeProperty, [double]12)
    $text.SetValue([Windows.Controls.TextBlock]::FontWeightProperty, [Windows.FontWeights]::SemiBold)
    $border.AppendChild($text)
    $template = [Windows.DataTemplate]::new()
    $template.VisualTree = $border
    $column = [Windows.Controls.DataGridTemplateColumn]::new()
    $column.Header = $Header
    $column.CellTemplate = $template
    $column.SortMemberPath = $Name
    $column.CanUserSort = $true
    $column.ClipboardContentBinding = [Windows.Data.Binding]::new($Name)
    $column
}

# Each generated column: a readable header, long text cut short with the full text on hover, and status and risk as labels.
function Set-GridColumn {
    param([object]$Grid, [object]$Column)
    $name = "$($Column.PropertyName)"
    $header = Get-ColumnHeader $name
    if ($script:ToneColumns -contains $name) { $Column.Column = New-ToneColumn -Name $name -Header $header; return }
    $Column.Column.Header = $header
    # A column the grid generates from a PowerShell row has a property of type object, which the grid treats as not sortable.
    $Column.Column.CanUserSort = $true
    if ($Column.Column -is [Windows.Controls.DataGridTextColumn]) {
        $Column.Column.ElementStyle = $Grid.FindResource('CellText')
        $Column.Column.MaxWidth = 520
    }
}

function Enable-GridSorting {
    param([hashtable]$Elements)
    foreach ($grid in @($Elements.Values | Where-Object { $_ -is [Windows.Controls.DataGrid] })) {
        $grid.Add_AutoGeneratingColumn({ param($s, $e) Set-GridColumn -Grid $s -Column $e })
        $grid.Add_Sorting({
            param($s, $e)
            $e.Handled = $true
            Invoke-ConsoleAction 'Sort' {
                $member = $e.Column.SortMemberPath
                $direction = if ($e.Column.SortDirection -eq [ComponentModel.ListSortDirection]::Ascending) { 'Descending' } else { 'Ascending' }
                $s.Tag = @{ Member = $member; Direction = $direction }
                Set-GridSort -Grid $s -Member $member -Direction $direction
            }
        })
        $grid.Add_AutoGeneratedColumns({
            param($s)
            $sort = $s.Tag
            if ($sort -is [hashtable] -and @($s.Columns | Where-Object SortMemberPath -eq $sort.Member).Count) { Set-GridSort -Grid $s -Member $sort.Member -Direction $sort.Direction }
        })
        Enable-RowMenu -Grid $grid
    }
}

# A right-click menu on a grid's rows: the page's actions for the row, then Copy value and Copy row. The right-click selects the
# row under the pointer first, and the menu lists only the actions whose buttons are shown and enabled.
function Enable-RowMenu {
    param([object]$Grid)
    $menu = New-Object Windows.Controls.ContextMenu
    $menu.Tag = @{ Grid = $Grid; Actions = @(); Column = ''; Item = $null }
    $Grid.ContextMenu = $menu
    $Grid.Add_PreviewMouseRightButtonDown({
            param($s, $e)
            $node = $e.OriginalSource
            while ($node -and -not ($node -is [Windows.Controls.DataGridCell]) -and $node -isnot [Windows.Controls.DataGrid]) {
                $node = if ($node -is [Windows.Media.Visual] -or $node -is [Windows.Media.Media3D.Visual3D]) { [Windows.Media.VisualTreeHelper]::GetParent($node) } else { $null }
            }
            $state = $s.ContextMenu.Tag
            $state.Column = ''; $state.Item = $null
            if ($node -is [Windows.Controls.DataGridCell]) {
                $state.Column = "$($node.Column.SortMemberPath)"
                $state.Item = $node.DataContext
                $s.SelectedItem = $node.DataContext
            }
        })
    $menu.Add_Opened({
            param($m)
            $m.Items.Clear()
            $state = $m.Tag
            if ($null -eq $state.Item) { $state.Item = $state.Grid.SelectedItem }
            foreach ($a in @($state.Actions)) {
                if ($a.Button.Visibility -ne 'Visible' -or -not $a.Button.IsEnabled) { continue }
                $mi = New-Object Windows.Controls.MenuItem -Property @{ Header = $a.Header; Tag = $a.Button }
                $mi.Add_Click({ param($i) $i.Tag.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent))) })
                [void]$m.Items.Add($mi)
            }
            if ($m.Items.Count) { [void]$m.Items.Add((New-Object Windows.Controls.Separator)) }
            $copyValue = New-Object Windows.Controls.MenuItem -Property @{ Header = 'Copy value'; IsEnabled = [bool]($state.Item -and $state.Column) }
            $copyValue.Add_Click({ param($i) $st = $i.Parent.Tag; Set-Clipboard -Value (Get-RowCopyText -Item $st.Item -Column $st.Column) })
            $copyRow = New-Object Windows.Controls.MenuItem -Property @{ Header = 'Copy row'; IsEnabled = [bool]$state.Item }
            $copyRow.Add_Click({ param($i) $st = $i.Parent.Tag; Set-Clipboard -Value (Get-RowCopyText -Item $st.Item) })
            [void]$m.Items.Add($copyValue)
            [void]$m.Items.Add($copyRow)
        })
}

# The page actions a grid's right-click menu offers: each is the menu text and the button it presses.
function Set-RowActions {
    param([object]$Grid, [object[]]$Actions)
    # PowerShell unrolls a list that holds one pair into the pair itself.
    if ($Actions.Count -eq 2 -and $Actions[0] -is [string]) { $Actions = @(, $Actions) }
    $Grid.ContextMenu.Tag.Actions = @($Actions | ForEach-Object { [pscustomobject]@{ Header = $_[0]; Button = $_[1] } })
}

# One value of a row, or the whole row as Name: value lines, for the clipboard.
function Get-RowCopyText {
    param([object]$Item, [string]$Column)
    if ($null -eq $Item) { return '' }
    if ($Column) { return ConvertTo-ListText $Item.$Column }
    (@($Item.PSObject.Properties | ForEach-Object { '{0}: {1}' -f $_.Name, (ConvertTo-ListText $_.Value) }) -join [Environment]::NewLine)
}

# The rows of a grid in the order shown, so an export follows the sort.
function Get-GridRows {
    param([object]$Grid)
    if ($null -eq $Grid.ItemsSource) { return @() }
    @([Windows.Data.CollectionViewSource]::GetDefaultView($Grid.ItemsSource) | Where-Object { $null -ne $_ })
}

function Get-PeriodDays {
    [int]$script:Ui.Period.SelectedItem.Tag
}

function Open-Url {
    param([string]$Url)
    Start-Process $Url
}

function Save-GridRows {
    param([object[]]$Rows, [string]$Name)
    if (-not $Rows) { Set-ConsoleStatus 'Nothing to export.'; return }
    $dialog = New-Object Microsoft.Win32.SaveFileDialog
    $dialog.FileName = $Name
    $dialog.Filter = 'CSV (*.csv)|*.csv|JSON (*.json)|*.json'
    if ($dialog.ShowDialog()) { Export-Rows -Rows $Rows -Path $dialog.FileName; Set-ConsoleStatus "Exported $($Rows.Count) rows to $($dialog.FileName)" }
}

# A card opens its page, and on the Activity and Changes pages the view behind its number (Target "Page|View").
function Open-CardTarget {
    param([string]$Target)
    $page, $view = $Target -split '\|', 2
    if ($view -and $script:Ui["${page}View"]) { $script:Ui["${page}View"].SelectedItem = $view }
    $nav = $script:Ui["Nav$page"]
    if ($nav -and $nav.PSObject.Properties.Name -contains 'IsChecked' -and -not $nav.IsChecked) { $nav.IsChecked = $true } else { Select-ConsolePage $page }
    if ($page -eq 'Playbooks' -and -not @($script:PlaybookRows).Count) { Start-PlaybookLoad }
}

# The colours of a card's icon tile and of the bar on its left edge, by tone.
function Get-CardColors {
    param([string]$Tone)
    switch ($Tone) {
        'bad' { @{ IconFg = 'BadFg'; IconBg = 'BadBg'; Edge = 'BadFg' } }
        'warn' { @{ IconFg = 'WarnFg'; IconBg = 'WarnBg'; Edge = 'WarnLine' } }
        'ok' { @{ IconFg = 'OkFg'; IconBg = 'OkBg'; Edge = '' } }
        'accent' { @{ IconFg = 'Accent'; IconBg = 'AccentSoft'; Edge = '' } }
        'off' { @{ IconFg = 'Muted'; IconBg = 'GrayBg'; Edge = '' } }
        default { @{ IconFg = 'GrayFg'; IconBg = 'GrayBg'; Edge = '' } }
    }
}

function Show-HomeCards {
    $panel = $script:Ui.Cards
    $panel.Children.Clear()
    foreach ($c in Get-HomeCards -Data $script:Data -Errors $script:DataErrors) {
        $colors = Get-CardColors $c.Tone
        $border = New-Object Windows.Controls.Border -Property @{ BorderThickness = 1; CornerRadius = 8; Margin = '0,0,12,12'; Width = 252; Cursor = 'Hand'; Tag = $c.Target; ToolTip = $c.Note }
        Set-ThemeBrush $border 'Background' 'Surface'; Set-ThemeBrush $border 'BorderBrush' 'Line'
        $body = New-Object Windows.Controls.DockPanel
        $bar = New-Object Windows.Controls.Border -Property @{ Width = 4; CornerRadius = '7,0,0,7' }
        if ($colors.Edge) { Set-ThemeBrush $bar 'Background' $colors.Edge }
        [Windows.Controls.DockPanel]::SetDock($bar, 'Left')
        [void]$body.Children.Add($bar)
        $stack = New-Object Windows.Controls.StackPanel -Property @{ Margin = '12,14,16,14' }
        $head = New-Object Windows.Controls.StackPanel -Property @{ Orientation = 'Horizontal' }
        $tile = New-Object Windows.Controls.Border -Property @{ Width = 28; Height = 28; CornerRadius = 6; Margin = '0,0,10,0' }
        Set-ThemeBrush $tile 'Background' $colors.IconBg
        $tile.Child = New-ThemeText -Color $colors.IconFg -Property @{ Text = "$($c.Icon)"; FontFamily = $script:Ui.Window.FindResource('Icons'); FontSize = 14; HorizontalAlignment = 'Center'; VerticalAlignment = 'Center' }
        [void]$head.Children.Add($tile)
        [void]$head.Children.Add((New-ThemeText -Color 'Muted' -Property @{ Text = $c.Title; FontWeight = 'SemiBold'; VerticalAlignment = 'Center' }))
        [void]$stack.Children.Add($head)
        [void]$stack.Children.Add((New-ThemeText -Color 'Ink' -Property @{ Text = $c.Value; FontSize = 26; FontWeight = 'SemiBold'; Margin = '0,8,0,2' }))
        [void]$stack.Children.Add((New-ThemeText -Color 'Muted' -Property @{ Text = $c.Note; TextWrapping = 'Wrap'; MaxHeight = 54; TextTrimming = 'CharacterEllipsis' }))
        [void]$body.Children.Add($stack)
        $border.Child = $body
        $border.Add_MouseEnter({ param($s) Set-ThemeBrush $s 'Background' 'Hover' })
        $border.Add_MouseLeave({ param($s) Set-ThemeBrush $s 'Background' 'Surface' })
        $border.Add_MouseLeftButtonUp({ param($s) Invoke-ConsoleAction "Open $($s.Tag)" { Open-CardTarget $s.Tag } })
        [void]$panel.Children.Add($border)
    }
}

$script:ConsolePages = @('Home', 'Incidents', 'Sessions', 'Agents', 'Playbooks', 'Approvals', 'Activity', 'Changes', 'Coverage')

function Select-ConsolePage {
    param([string]$Name)
    foreach ($p in $script:ConsolePages) {
        $script:Ui["Page$p"].Visibility = if ($p -eq $Name) { 'Visible' } else { 'Collapsed' }
        if ($p -eq $Name -and -not $script:Ui["Nav$p"].IsChecked) { $script:Ui["Nav$p"].IsChecked = $true }
    }
    if ($Name -in 'Activity', 'Changes') { Show-QueryView $Name }
}

# Playbooks page and the playbook columns on the Sessions page, loaded on request because they need the MCP sign-in.
$script:PlaybookRows = @()
$script:McpSessionRows = @()

function Get-PlaybookCountText {
    param([int]$Shown, [object[]]$Rows)
    $text = '{0:N0} of {1:N0} playbooks' -f $Shown, $Rows.Count
    if (@($Rows | Where-Object RunHere -EQ 'Not checked').Count) { return "$text; which of them can be run from here could not be checked" }
    '{0}; {1:N0} can be run from here{2}, the others in the Defender portal' -f $text, @($Rows | Where-Object RunHere -EQ 'Available').Count, $(if ($AllowRun) { '' } else { ' in Run mode' })
}

function Show-PlaybookList {
    $rows = @(Select-MatchingRows -Rows $script:PlaybookRows -Text $script:Ui.PlaybookSearch.Text)
    $script:Ui.PlaybookGrid.ItemsSource = $rows
    $script:Ui.PlaybookCount.Text = if (@($script:PlaybookRows).Count) { Get-PlaybookCountText -Shown $rows.Count -Rows $script:PlaybookRows } else { 'Select Load playbooks to read them from the Perception MCP server.' }
}

# The MCP server's sign-in follows the console's account. One completed with another account, such as a guest's home account, is
# the one renewed later.
function Get-McpSignInArguments {
    $account = if ($script:McpToken -and $script:McpToken.Account) { $script:McpToken.Account } else { $script:ContextInfo.Account }
    @{ Tenant = $script:ContextInfo.TenantId; LoginHint = $account; Client = "$ClientId" }
}

function Test-McpSignedIn { [bool]($script:McpToken -and $script:McpToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) }

function Start-PlaybookLoad {
    if ($script:PlaybookBusy) { return }
    $script:PlaybookBusy = $true
    $load = {
        Set-ConsoleStatus 'Reading playbooks and session playbooks from the Perception MCP server...'
        $script:PlaybookDays = Get-PeriodDays
        Start-ConsoleWork -Label 'playbooks' -Command 'Get-PlaybookData' -Arguments @{ Days = $script:PlaybookDays } -Context $script:PlaybookDays -OnDone {
            param($out, $err, $days)
            $script:PlaybookBusy = $false
            # The period changed while this ran, so its session counts are for another one.
            if ($days -ne (Get-PeriodDays)) { Start-PlaybookLoad; return }
            if ($err) { $script:DataErrors['playbooks'] = $err; Show-HomeCards; Set-ConsoleStatus "Playbooks could not be read: $err"; return }
            $data = @($out)[-1]
            $script:PlaybookRows = @($data.Playbooks)
            $script:McpSessionRows = @($data.Sessions)
            $script:Data['playbooks'] = @($script:PlaybookRows); $script:DataErrors.Remove('playbooks'); Show-HomeCards
            Show-PlaybookList; Update-SessionRows
            Set-ConsoleStatus ('{0} playbooks; {1} sessions in the period named their playbook. {2}' -f @($script:PlaybookRows).Count, @($script:McpSessionRows).Count, $data.Note).Trim()
        }
    }
    if (Test-McpSignedIn) { & $load; return }
    Set-ConsoleStatus 'Signing in to the Perception MCP server. The first time, a browser page opens to sign in; after that the saved sign-in is used...'
    Start-ConsoleWork -Label 'playbooks sign-in' -Command 'Get-McpTokenInfo' -Arguments (Get-McpSignInArguments) -Context $load -OnDone {
        param($out, $err, $next)
        if ($err) { $script:PlaybookBusy = $false; Set-ConsoleStatus "No playbooks: $err"; return }
        $script:McpToken = @($out)[-1]
        & $next
    }
}

# Incidents page. The list loads with the other data; the reports of finished sessions are read when the page is first opened,
# the newest first, and the rest as their incident is selected. A finished session's report does not change, so it is read once.
$script:IncidentData = $null
$script:IncidentReports = @{}
$script:ReportsReading = [Collections.Generic.HashSet[string]]::new()
$script:ReportLimit = 40

function Start-IncidentLoad {
    if ($script:IncidentBusy) { $script:IncidentAgain = $true; return }
    $script:IncidentBusy = $true
    $script:Ui.IncidentCheck.IsEnabled = $false
    Show-IncidentList
    Start-ConsoleWork -Label 'incidents' -Command 'Get-IncidentQueue' -Arguments @{ Days = Get-PeriodDays } -OnDone {
        param($out, $err)
        $script:IncidentBusy = $false
        $script:Ui.IncidentCheck.IsEnabled = $true
        # Asked again meanwhile, for example for another period: this answer is out of date.
        if ($script:IncidentAgain) { $script:IncidentAgain = $false; Start-IncidentLoad; return }
        if ($err) { $script:DataErrors['incidents'] = $err }
        else {
            $script:DataErrors.Remove('incidents')
            $script:IncidentData = @($out)[-1]
            $script:Ui.IncidentChecked.Text = 'Checked {0:HH:mm} UTC' -f (Get-Date).ToUniversalTime()
            # A report that could not be read is tried again.
            foreach ($id in @($script:IncidentReports.Keys)) { if ($script:IncidentReports[$id].Error) { $script:IncidentReports.Remove($id) } }
        }
        Show-IncidentList
        if ($script:Ui.PageIncidents.Visibility -eq 'Visible') { Start-ReportLoad }
    }
}

# The sessions whose report the list needs next, for the incidents in the order shown.
function Get-WantedReports {
    param([object[]]$Incidents, [hashtable]$Reports, [int]$Max)
    @(Get-IncidentRows -Incidents $Incidents -Reports $Reports | Where-Object { $_.AgentWork -eq 'Finished' -and -not $Reports.ContainsKey($_.SessionId) } |
            Sort-Object { -not (Test-IncidentOpen $_) } -Stable | ForEach-Object SessionId | Select-Object -Unique -First $Max)
}

function Start-ReportLoad {
    param([string[]]$SessionIds)
    $ids = if ($SessionIds) { $SessionIds } else { Get-WantedReports -Incidents $script:IncidentData.Incidents -Reports $script:IncidentReports -Max ([Math]::Max(0, $script:ReportLimit - $script:IncidentReports.Count)) }
    $ids = @($ids | Where-Object { $_ -and $script:ReportsReading.Add($_) })
    # A few at a time, so verdicts appear as they are read.
    for ($n = 0; $n -lt $ids.Count; $n += 10) {
        $some = @($ids[$n..([Math]::Min($n + 9, $ids.Count - 1))])
        Start-ConsoleWork -Label 'session reports' -Command 'Get-SessionReports' -Arguments @{ SessionIds = $some } -Context $some -OnDone {
            param($out, $err, $asked)
            foreach ($id in $asked) { [void]$script:ReportsReading.Remove($id) }
            foreach ($r in @($out | Where-Object { $_ })) { $script:IncidentReports[$r.SessionId] = $r }
            if ($err) { Set-ConsoleStatus "Session reports could not be read: $err" }
            Show-IncidentList
            # A report without a result makes an earlier session's report the next one to read.
            if (-not $err -and -not $script:ReportsReading.Count) { Start-ReportLoad }
        }
    }
}

function Select-IncidentRows {
    param([object[]]$Rows, [string]$Filter)
    switch ($Filter) {
        'Needs attention' { @($Rows | Where-Object { Test-IncidentAttention $_ }) }
        'No agent yet' { @($Rows | Where-Object { (Test-IncidentOpen $_) -and $_.AgentWork -eq 'No agent yet' }) }
        'All open incidents' { @($Rows | Where-Object { Test-IncidentOpen $_ }) }
        default { @($Rows) }
    }
}

function Get-IncidentCountText {
    param([object[]]$Rows, [int]$Shown, [string]$Note)
    $open = @($Rows | Where-Object { $_ -and (Test-IncidentOpen $_) })
    $parts = @('{0:N0} of {1:N0} incidents shown' -f $Shown, @($Rows).Count; '{0:N0} open' -f $open.Count; '{0:N0} open with no agent' -f @($open | Where-Object AgentWork -EQ 'No agent yet').Count)
    $lost = @($open | Where-Object { $_.AgentWork -in 'Did not finish', 'No report' }).Count
    if ($lost) { $parts += '{0:N0} open where the agent got no result' -f $lost }
    $unread = @($Rows | Where-Object { $_.AgentWork -eq 'Finished' }).Count
    if ($unread) { $parts += '{0:N0} with a report not read yet' -f $unread }
    (($parts -join ', ') + '. ' + $Note).Trim()
}

function Show-IncidentList {
    $data = $script:IncidentData
    $failure = "$($script:DataErrors['incidents'])"
    $rows = @(if ($data) { Get-IncidentRows -Incidents $data.Incidents -Reports $script:IncidentReports })
    if ($data) { $script:Data['incidents'] = $rows }
    $shown = @(Select-MatchingRows -Rows (Select-IncidentRows -Rows $rows -Filter "$($script:Ui.IncidentFilter.SelectedItem.Content)") -Text $script:Ui.IncidentSearch.Text)
    $was = "$($script:Ui.IncidentGrid.SelectedItem.IncidentId)"
    $script:Ui.IncidentGrid.ItemsSource = $shown
    foreach ($c in $script:Ui.IncidentGrid.Columns) { if ("$($c.SortMemberPath)" -in 'Reason', 'SuggestedActions', 'SessionId') { $c.Visibility = 'Collapsed' } }
    if ($was) { $script:Ui.IncidentGrid.SelectedItem = $shown | Where-Object IncidentId -EQ $was | Select-Object -First 1 }
    $script:Ui.IncidentCount.Text = if ($data) { "$(Get-IncidentCountText -Rows $rows -Shown $shown.Count -Note $data.Note)$(if ($failure) { " Not refreshed: $failure" })" }
    elseif ($script:IncidentBusy) { 'Loading...' } elseif ($failure) { $failure } else { 'Select Check now to read the incidents.' }
    $count = @($rows | Where-Object { Test-IncidentAttention $_ }).Count
    $script:Ui.NavIncidents.Content = if ($count) { "Incidents ($count)" } else { 'Incidents' }
    Show-IncidentDetail
    Show-HomeCards
}

# What the panel beside the list says about an incident: lines of a label and a value, then the actions its report suggests.
function Get-IncidentFacts {
    param([object]$Incident, [object]$Row, [object]$Report)
    $line = { param($Group, $Label, $Value, $Tone) if ("$Value") { [pscustomobject]@{ Group = $Group; Label = $Label; Value = "$Value"; Tone = $Tone } } }
    & $line 'Agent result' 'Agent work' $Row.AgentWork 'label'
    & $line 'Agent result' 'Why' $Row.Reason ''
    if ($Row.AgentWork -eq 'Report ready') {
        & $line 'Agent result' 'Verdict' $Row.Verdict 'label'
        & $line 'Agent result' 'Confidence' $Report.Confidence ''
        & $line 'Agent result' 'Determination' $Report.Determination ''
        & $line 'Agent result' 'Summary' $Report.Headline ''
    }
    & $line 'Agent result' 'Playbook' $Row.Playbook ''
    & $line 'Incident' 'Severity' $Row.Severity 'label'
    & $line 'Incident' 'Status' $Row.IncidentStatus ''
    & $line 'Incident' 'Classified as' $Incident.Classification ''
    & $line 'Incident' 'Created' ("$($Incident.Created)" -replace 'T', ' ' -replace '(\.\d+)?Z$', ' UTC') ''
    & $line 'Incident' 'Alerts' $Row.Alerts ''
    & $line 'Incident' 'Assigned to' $Incident.AssignedTo ''
    if (@($Incident.Sessions).Count -gt 1) { & $line 'Incident' 'Sessions' ('{0}, newest: {1}, {2}' -f @($Incident.Sessions).Count, $Incident.Sessions[0].Playbook, $Incident.Sessions[0].Status) '' }
}

function Show-IncidentDetail {
    $row = $script:Ui.IncidentGrid.SelectedItem
    $panel = $script:Ui.IncidentFacts
    $panel.Children.Clear()
    $script:Ui.IncidentOpen.IsEnabled = [bool]$row
    $script:Ui.IncidentSession.IsEnabled = [bool]"$($row.SessionId)"
    # An agent already at work, or waiting for an answer, would only be started a second time.
    $script:Ui.IncidentRun.IsEnabled = [bool]$row -and $row.AgentWork -notin 'Working', 'Waiting for a person'
    if (-not $row) { $script:Ui.IncidentTitle.Text = 'Select an incident'; return }
    $incident = $script:IncidentData.Incidents | Where-Object Id -EQ $row.IncidentId | Select-Object -First 1
    $report = if ($row.SessionId) { $script:IncidentReports[$row.SessionId] }
    $script:Ui.IncidentTitle.Text = "Incident $($row.IncidentId): $($row.Title)"
    $script:Ui.IncidentTitle.ToolTip = $row.Title
    $head = { param($t) [void]$panel.Children.Add((New-ThemeText -Color 'Muted' -Property @{ Text = $t.ToUpperInvariant(); FontSize = 11; FontWeight = 'SemiBold'; Margin = '0,14,0,4' })) }
    $facts = @(Get-IncidentFacts -Incident $incident -Row $row -Report $report)
    $add = {
        param($only)
        $group = ''
        foreach ($f in @($facts | Where-Object Group -EQ $only)) {
            if ($f.Group -ne $group) { $group = $f.Group; & $head $group }
            $item = New-Object Windows.Controls.DockPanel -Property @{ Margin = '0,3' }
            $label = New-ThemeText -Color 'Muted' -Property @{ Text = $f.Label; Width = 100; VerticalAlignment = 'Top' }
            [Windows.Controls.DockPanel]::SetDock($label, 'Left')
            [void]$item.Children.Add($label)
            $value = if ($f.Tone) { New-ToneLabel -Text $f.Value -Tone $f.Tone } else { New-ThemeText -Color 'Ink' -Property @{ Text = $f.Value; TextWrapping = 'Wrap' } }
            $value.HorizontalAlignment = 'Left'
            [void]$item.Children.Add($value)
            [void]$panel.Children.Add($item)
        }
    }
    & $add 'Agent result'
    $steps = @($report.Actions | Where-Object { $_ })
    if ($row.AgentWork -eq 'Report ready' -or $steps) {
        & $head 'Suggested actions'
        $about = if ($steps) { 'Written by the agents in their report. Check each one before you act: the console carries out none of them.' } else { 'The report has no list of steps that could be read here. Open its session and read the report under Outputs.' }
        [void]$panel.Children.Add((New-ThemeText -Color 'Muted' -Property @{ Text = $about; TextWrapping = 'Wrap'; FontSize = 12; Margin = '0,0,0,6' }))
        $n = 0; $group = ''
        foreach ($s in $steps) {
            if ($s.Group -and $s.Group -ne $group) { [void]$panel.Children.Add((New-ThemeText -Color 'Ink' -Property @{ Text = $s.Group; FontWeight = 'SemiBold'; TextWrapping = 'Wrap'; Margin = '0,8,0,2' })) }
            $group = $s.Group; $n++
            $box = New-Object Windows.Controls.StackPanel -Property @{ Margin = '10,6' }
            [void]$box.Children.Add((New-ThemeText -Color 'Ink' -Property @{ Text = "$n. $($s.Step)"; TextWrapping = 'Wrap'; FontWeight = $(if ($s.Detail) { 'SemiBold' } else { 'Normal' }) }))
            if ($s.Detail) { [void]$box.Children.Add((New-ThemeText -Color 'Muted' -Property @{ Text = $s.Detail; TextWrapping = 'Wrap'; Margin = '0,2,0,0' })) }
            $border = New-Object Windows.Controls.Border -Property @{ BorderThickness = 1; CornerRadius = 6; Margin = '0,0,0,6'; Child = $box }
            Set-ThemeBrush $border 'BorderBrush' 'Line'
            [void]$panel.Children.Add($border)
        }
    }
    & $add 'Incident'
}

function Open-IncidentSession {
    $row = $script:Ui.IncidentGrid.SelectedItem
    if (-not $row -or -not $row.SessionId) { Set-ConsoleStatus 'Select an incident an agent worked on first.'; return }
    $incident = $script:IncidentData.Incidents | Where-Object Id -EQ $row.IncidentId | Select-Object -First 1
    $s = $incident.Sessions | Where-Object SessionId -EQ $row.SessionId | Select-Object -First 1
    $known = @($script:SessionRows | Where-Object { $_ -and $_.SessionId -eq $s.SessionId }) | Select-Object -First 1
    if (-not $known) { $known = [pscustomobject][ordered]@{ Started = "$($s.Created)".Replace('T', ' ').TrimEnd('Z'); Minutes = ''; StartedBy = ''; Agents = ''; Playbook = $s.Playbook; Status = $s.Status; SessionId = $s.SessionId } }
    Show-SessionWindow $known -Outputs:($s.State -in 'finished', 'failed')
}

# Approvals page: requests waiting for a person, read from the MCP server when the page opens and on Check now.
$script:ApprovalRows = $null
$script:ApprovalNote = ''

function Show-ApprovalList {
    $all = $script:ApprovalRows
    $rows = @(Select-MatchingRows -Rows @($all) -Text $script:Ui.ApprovalSearch.Text)
    $script:Ui.ApprovalGrid.ItemsSource = $rows
    $script:Ui.ApprovalCount.Text = if ($null -eq $all) { 'Select Check now to read waiting requests from the Perception MCP server.' }
                                    elseif (-not @($all).Count) { 'Nothing is waiting for a person.' }
                                    else { '{0:N0} of {1:N0} requests waiting' -f $rows.Count, @($all).Count }
    if ($script:ApprovalNote) { $script:Ui.ApprovalCount.Text = $(if (@($all).Count) { "$($script:Ui.ApprovalCount.Text). " } else { 'Nothing found in the last 7 days. ' }) + $script:ApprovalNote }
    $script:Ui.NavApprovals.Content = if (@($all).Count) { 'Approvals ({0})' -f @($all).Count } else { 'Approvals' }
    Show-ApprovalDetail
}

function Show-ApprovalDetail {
    $r = $script:Ui.ApprovalGrid.SelectedItem
    $script:Ui.ApprovalDetail.Text = if (-not $r) { 'Select a request to read it in full.' }
                                     elseif ("$($r.Content)".Trim()) { "$($r.Content)" }
                                     else { "$($r.Request)" }
}

function Start-ApprovalLoad {
    if ($script:ApprovalBusy) { return }
    $script:ApprovalBusy = $true
    $script:Ui.ApprovalCheck.IsEnabled = $false
    $load = {
        Set-ConsoleStatus 'Reading requests waiting for a person from the Perception MCP server...'
        Start-ConsoleWork -Label 'approvals' -Command 'Get-PendingApprovals' -OnDone {
            param($out, $err)
            $script:ApprovalBusy = $false
            $script:Ui.ApprovalCheck.IsEnabled = $true
            if ($err) { Set-ConsoleStatus "Waiting requests could not be read: $err"; return }
            $found = @($out)[-1]
            $script:ApprovalNote = "$($found.Note)"
            $script:ApprovalRows = @($found.Rows | Where-Object { $null -ne $_ } | Sort-Object @{ Expression = { if ("$($_.WaitedMinutes)" -ne '') { [double]$_.WaitedMinutes } else { 0 } }; Descending = $true })
            $script:Ui.ApprovalChecked.Text = 'Checked {0:HH:mm} UTC' -f (Get-Date).ToUniversalTime()
            Show-ApprovalList
            Set-ConsoleStatus $(if (@($script:ApprovalRows).Count) { '{0} requests are waiting for a person.' -f @($script:ApprovalRows).Count } else { $script:Ui.ApprovalCount.Text })
        }
    }
    if (Test-McpSignedIn) { & $load; return }
    Set-ConsoleStatus 'Signing in to the Perception MCP server. The first time, a browser page opens to sign in; after that the saved sign-in is used...'
    Start-ConsoleWork -Label 'approvals sign-in' -Command 'Get-McpTokenInfo' -Arguments (Get-McpSignInArguments) -Context $load -OnDone {
        param($out, $err, $next)
        if ($err) { $script:ApprovalBusy = $false; $script:Ui.ApprovalCheck.IsEnabled = $true; Set-ConsoleStatus "No waiting requests: $err"; return }
        $script:McpToken = @($out)[-1]
        & $next
    }
}

function Open-PlaybookSessions {
    $row = $script:Ui.PlaybookGrid.SelectedItem
    if (-not $row) { Set-ConsoleStatus 'Select a playbook first.'; return }
    $script:Ui.SessionSearch.Text = $row.Playbook
    Select-ConsolePage 'Sessions'
}

# The sessions Perception reports now, read with the other data, when the Sessions page opens, and again while it or another page
# that shows them is open.
$script:LiveSessions = $null
$script:LiveDays = 0
$script:LiveBusy = $false
$script:LiveAgain = $false
$script:LiveReadAt = [datetime]::MinValue
$script:LiveProblem = ''

function Update-SessionRows {
    $names = @{}; foreach ($p in @($script:PlaybookRows | Where-Object { $_ -and $_.PlaybookKey })) { $names["$($p.PlaybookKey)"] = $p.Playbook }
    $recorded = @($script:Data['sessions'] | Where-Object { $_ })
    $script:SessionRows = @(Join-LiveSession -Rows @(ConvertTo-SessionListRow $recorded) -Live $script:LiveSessions -McpSessions $script:McpSessionRows -Names $names)
    Show-SessionList
}

function Get-SessionCountText {
    param([object[]]$Rows, [int]$Shown, [bool]$Loading, [bool]$Failed, [string]$Problem)
    $rows = @($Rows | Where-Object { $_ })
    $running = @($rows | Where-Object { Test-SessionRunning "$($_.Status)" }).Count
    $new = @($rows | Where-Object { $null -eq $_.ModelCalls }).Count
    $text = '{0:N0} of {1:N0} sessions{2}' -f $Shown, $rows.Count, $(if ($running) { ', {0:N0} running now' -f $running })
    if ($Loading) { $text += '. Loading the activity records' }
    elseif ($new -and -not $Failed) { $text += '. {0:N0} without activity records, which arrive some time after the work' -f $new }
    if ($Problem) { $text += ". Running sessions could not be read: $Problem" }
    $text
}

function Show-SessionList {
    $kind = "$($script:Ui.SessionInitiation.SelectedItem.Content)"
    $all = @($script:SessionRows | Where-Object { $_ })
    $rows = if ($kind -eq 'Running now') { @(Select-MatchingRows -Rows @($all | Where-Object { Test-SessionRunning "$($_.Status)" }) -Text $script:Ui.SessionSearch.Text) }
    else { @(Select-MatchingRows -Rows $all -Text $script:Ui.SessionSearch.Text -Column 'Initiation' -Value $kind) }
    $was = "$($script:Ui.SessionGrid.SelectedItem.SessionId)"
    $script:Ui.SessionGrid.ItemsSource = @($rows)
    if ($was) { $script:Ui.SessionGrid.SelectedItem = $rows | Where-Object SessionId -EQ $was | Select-Object -First 1 }
    $loading = [bool]($script:RefreshPending -and $script:RefreshPending.Contains('sessions') -and -not $script:Data['sessions'])
    $script:Ui.SessionCount.Text = Get-ListCountText -Name 'sessions' -Total $all.Count -Text (Get-SessionCountText -Rows $all -Shown @($rows).Count -Loading $loading -Failed ([bool]$script:DataErrors['sessions']) -Problem $script:LiveProblem)
}

function Get-LiveMark { param([object[]]$Rows) (@($Rows | Where-Object { $_ } | ForEach-Object { "$($_.SessionId) $($_.Status)" } | Sort-Object) -join '|') }

function Start-LiveLoad {
    if ($script:LiveBusy) { $script:LiveAgain = $true; return }
    $script:LiveBusy = $true
    Start-ConsoleWork -Label 'session status list' -Command 'Get-LiveSessions' -Arguments @{ Days = Get-PeriodDays } -Context (Get-PeriodDays) -OnDone {
        param($out, $err, $days)
        $script:LiveBusy = $false
        $script:LiveReadAt = Get-Date
        # Asked again meanwhile, or for another period: this answer is out of date.
        if ($script:LiveAgain -or $days -ne (Get-PeriodDays)) { $script:LiveAgain = $false; Start-LiveLoad; return }
        if ($err) { $script:LiveProblem = "$err".Split([Environment]::NewLine)[0]; Show-SessionList; return }
        Write-ConsoleLog ('Sessions Perception reports: {0}, {1} running' -f @($out | Where-Object { $_ }).Count, @($out | Where-Object { $_ -and (Test-SessionRunning $_.Status) }).Count)
        $first = $null -eq $script:LiveSessions
        $changed = $script:LiveProblem -or $first -or (Get-LiveMark $script:LiveSessions) -ne (Get-LiveMark $out)
        $script:LiveProblem = ''
        $script:LiveDays = $days
        # Nothing new: the list is left alone, so its order and place stay as they are.
        if (-not $changed) { return }
        $script:LiveSessions = @($out | Where-Object { $_ })
        $script:Data['live'] = $script:LiveSessions
        Update-SessionRows
        Show-HomeCards
        if (-not $first -and $script:IncidentData -and -not $script:IncidentBusy) { Start-IncidentLoad }
    }
}

# Every minute while a session runs, else every five, and only while a page that shows sessions is open.
function Test-LiveDue {
    param([datetime]$Now = (Get-Date))
    if ($script:LiveBusy -or (Get-ScopeSkipReason 'Perception.Read.All') -or "$($script:Ui.Window.WindowState)" -eq 'Minimized') { return $false }
    if (-not @('Home', 'Incidents', 'Sessions' | Where-Object { "$($script:Ui["Page$_"].Visibility)" -eq 'Visible' }).Count) { return $false }
    $running = @($script:LiveSessions | Where-Object { $_ -and (Test-SessionRunning $_.Status) }).Count
    ($Now - $script:LiveReadAt).TotalSeconds -ge $(if ($running) { 55 } else { 295 })
}

# The count above a list, or why the list is empty or not up to date: still loading, or the query failed.
function Get-ListCountText {
    param([string]$Name, [int]$Total, [string]$Text)
    $failure = if ($script:DataErrors) { "$($script:DataErrors[$Name])" } else { '' }
    if ($failure) { return $(if ($Total) { "$Text, not refreshed: $failure" } else { "Not available: $failure" }) }
    if (-not $Total -and $script:RefreshPending -and $script:RefreshPending.Contains($Name)) { return 'Loading...' }
    $Text
}

# Activity and Changes pages: one view at a time, read when first shown and kept until Refresh or a new period or agent.
$script:ViewCache = @{}
$script:ViewErrors = @{}

function Get-AgentFilter {
    param([string]$Page)
    $value = "$($script:Ui["${Page}Agent"].SelectedItem)"
    if ($value -eq 'All agents') { '' } else { $value }
}

function Show-QueryView {
    param([string]$Page)
    $view = $script:Ui["${Page}View"].SelectedItem
    if (-not $view) { return }
    $view = @(Get-QueryViews $Page | Where-Object Label -eq "$view")[0]
    $agent = Get-AgentFilter $Page
    $days = Get-PeriodDays
    $params = Get-ViewParameters -View $view -Days $days -Agent $agent
    $key = '{0}|{1}|{2}' -f $view.Query, $params.window, $(if ($view.AgentParameter) { $agent } else { '' })
    $script:Ui["${Page}Note"].Text = '{0} Period: {1}.' -f $view.Note, $params.window
    if ($script:ViewCache.ContainsKey($key)) { Show-QueryViewRows $Page; return }
    $script:ViewCache[$key] = $null
    $script:ViewErrors.Remove($key)
    $script:Ui["${Page}Grid"].ItemsSource = $null
    $script:Ui["${Page}Count"].Text = 'Loading...'
    $label = if ($agent) { "$($view.Label) for $agent" } else { $view.Label }
    $command = if ($view.PSObject.Properties.Name -contains 'Command' -and $view.Command) { $view.Command } else { 'Invoke-NamedQuery' }
    Start-ConsoleWork -Label $label -Command $command -Arguments @{ Name = $view.Query; Parameters = $params } -Context @{ Page = $Page; Key = $key; Query = $view.Query; PlainLists = [bool]$view.PSObject.Properties['PlainLists'] } -OnDone {
        param($out, $err, $ctx)
        # Assigned in each branch: an if-expression would turn an empty result into $null, which means still loading.
        # A view that cannot be read shows why in the note above the grid, not as a row in it.
        if ($err) { $script:ViewErrors[$ctx.Key] = Get-HuntingFailureText -Name $ctx.Query -Message $err; $script:ViewCache[$ctx.Key] = @() }
        else { $script:ViewErrors.Remove($ctx.Key); $script:ViewCache[$ctx.Key] = @(if ($ctx.PlainLists) { ConvertTo-PlainListRow @($out) } else { $out }) }
        Show-QueryViewRows $ctx.Page
        $unnamed = @($out | Where-Object { $null -ne $_ -and (($_.PSObject.Properties.Name -contains 'ItemType' -and $_.ItemType -eq 'Alert' -and -not "$($_.ItemName)") -or ($_.PSObject.Properties.Name -contains 'ObjectType' -and $_.ObjectType -in 'alerts_v2', 'incidents' -and -not "$($_.ObjectName)")) })
        $namer = @{ 'perception-agent-work-items' = 'Add-AlertName'; 'perception-agent-objects-touched' = 'Add-ObjectAlertName' }[$ctx.Query]
        if (-not $err -and $namer -and $unnamed.Count) {
            Set-ConsoleStatus ("Naming {0:N0} alerts and incidents from Microsoft Graph in the background; the grid fills in when done." -f $unnamed.Count)
            Start-ConsoleWork -Label "alert and incident names ($($unnamed.Count))" -Command $namer -Arguments @{ Rows = @($out) } -Context $ctx -OnDone {
                param($named, $nameErr, $c)
                if (-not $nameErr -and $named) { $script:ViewCache[$c.Key] = @($named); Show-QueryViewRows $c.Page; Set-ConsoleStatus 'Alert and incident names filled in.' }
            }
        }
    }
}

# Why a view shows nothing, and which agents do have rows in it when that is known. Empty when there are rows to show.
function Get-EmptyViewText {
    param([object[]]$Rows, [object[]]$Shown, [string]$Agent, [string]$Search, [object[]]$AllRows, [string]$Period)
    if (@($Shown).Count -gt 0) { return '' }
    $days = $Period -replace 'd$', ''
    if ($Search -and @($Rows).Count -gt 0) { return "No rows match the search '$Search'." }
    if (-not $Agent) { return "No rows for this view in the last $days days." }
    $text = "$Agent has no rows in this view in the last $days days: it has no recorded activity of this kind."
    $source = @($AllRows | Where-Object { $null -ne $_ })
    if (-not $source.Count) { $source = @($Rows | Where-Object { $null -ne $_ }) }
    $first = $source | Select-Object -First 1
    $column = if ($first) { @('AgentName', 'Agent') | Where-Object { $first.PSObject.Properties[$_] } | Select-Object -First 1 }
    if ($column) {
        $with = @($source | Group-Object { "$($_.$column)" } | Where-Object { $_.Name -and $_.Name -notlike 'Unresolved agent user*' } | Sort-Object Count -Descending -Stable | ForEach-Object { '{0} ({1:N0})' -f $_.Name, $_.Count })
        if ($with.Count) { $text += ' Agents with rows: ' + ($with -join ', ') + '.' }
    }
    $text
}

# Show the cached rows of the page's current view, with the agent and text filters applied.
function Show-QueryViewRows {
    param([string]$Page)
    $view = @(Get-QueryViews $Page | Where-Object Label -eq "$($script:Ui["${Page}View"].SelectedItem)")[0]
    if (-not $view) { return }
    $agent = Get-AgentFilter $Page
    $params = Get-ViewParameters -View $view -Days (Get-PeriodDays) -Agent $agent
    $key = '{0}|{1}|{2}' -f $view.Query, $params.window, $(if ($view.AgentParameter) { $agent } else { '' })
    $rows = $script:ViewCache[$key]
    if ($null -eq $rows) {
        # Still loading: nothing from the view shown before stays on the page.
        $script:Ui["${Page}Grid"].ItemsSource = $null
        $script:Ui["${Page}Count"].Text = 'Loading...'
        if ($script:Ui["${Page}EmptyBox"]) { $script:Ui["${Page}EmptyBox"].Visibility = 'Collapsed' }
        return
    }
    $failure = $script:ViewErrors[$key]
    if ($failure) {
        $script:Ui["${Page}Grid"].ItemsSource = @()
        $script:Ui["${Page}Count"].Text = 'Not available'
        if ($script:Ui["${Page}Empty"]) { $script:Ui["${Page}Empty"].Text = $failure; $script:Ui["${Page}EmptyBox"].Visibility = 'Visible' }
        else { Set-ConsoleStatus $failure }
        return
    }
    $shown = @(Select-MatchingRows -Rows @(Select-AgentRows -Rows $rows -Agent $agent) -Text $script:Ui["${Page}Search"].Text)
    $script:Ui["${Page}Grid"].ItemsSource = $shown
    $script:Ui["${Page}Count"].Text = if (@($rows).Count -eq 0 -or $shown.Count -eq 0) { '0 rows' } else { '{0:N0} of {1:N0} rows' -f $shown.Count, @($rows).Count }
    if ($agent -and @($rows).Count -and -not @('AgentName', 'Agent' | Where-Object { @($rows)[0].PSObject.Properties[$_] }).Count) { $script:Ui["${Page}Count"].Text += '. The agent filter does not apply to this view.' }
    $empty = Get-EmptyViewText -Rows $rows -Shown $shown -Agent $agent -Search $script:Ui["${Page}Search"].Text -AllRows $script:ViewCache[('{0}|{1}|' -f $view.Query, $params.window)] -Period $params.window
    if ($script:Ui["${Page}Empty"]) {
        $script:Ui["${Page}Empty"].Text = $empty
        $script:Ui["${Page}EmptyBox"].Visibility = if ($empty) { 'Visible' } else { 'Collapsed' }
    }
}

function Initialize-QueryPage {
    param([string]$Page)
    $script:Ui["${Page}View"].ItemsSource = @(Get-QueryViews $Page | ForEach-Object { $_.Label })
    $script:Ui["${Page}View"].SelectedIndex = 0
    $script:Ui["${Page}Agent"].ItemsSource = @('All agents')
    $script:Ui["${Page}Agent"].SelectedIndex = 0
}

# The agent filters list the agents the inventory found, once it has arrived.
function Update-AgentFilters {
    $names = @('All agents') + @($script:AgentRows | ForEach-Object { $_.Agent } | Where-Object { $_ -and $_ -ne 'Unresolved agent user' } | Sort-Object -Unique)
    foreach ($page in 'Activity', 'Changes') {
        $box = $script:Ui["${page}Agent"]
        $current = "$($box.SelectedItem)"
        $box.ItemsSource = $names
        $box.SelectedItem = if ($names -contains $current) { $current } else { 'All agents' }
    }
}

function Show-AgentList {
    $rows = @(Select-MatchingRows -Rows $script:AgentRows -Text $script:Ui.AgentSearch.Text)
    $script:Ui.AgentGrid.ItemsSource = $rows
    $script:Ui.AgentCount.Text = (Get-ListCountText -Name 'inventory' -Total @($script:AgentRows).Count -Text ('{0:N0} agents' -f $rows.Count)) + $(if ($script:AgentAccess) { ". Access checked at $($script:AgentAccessTime)" })
}

function Start-AgentAccessCheck {
    $agents = @($script:Data['inventory'] | Where-Object { $_ -and $_.AgentName -and $_.AgentName -ne 'Unresolved agent user' } | Select-Object AgentName, EntraAgentID, AgentUserId, AgentUserUpn)
    if (-not $agents) { Set-ConsoleStatus 'There are no agents to check yet. Try again once the list has loaded.'; return }
    $script:Ui.AgentAccessCheck.IsEnabled = $false
    Set-ConsoleStatus ('Checking the access of {0} agents. Nothing is changed.' -f $agents.Count)
    Start-ConsoleWork -Label 'agent access' -Command 'Get-AgentAccessRows' -Arguments @{ Agents = $agents } -OnDone {
        param($out, $err)
        $script:Ui.AgentAccessCheck.IsEnabled = $true
        if ($err) { Set-ConsoleStatus "The access check failed: $err"; return }
        $script:AgentAccess = @($out)
        $script:AgentAccessTime = '{0:HH:mm}' -f (Get-Date)
        $script:AgentRows = @(Add-AgentAccess -Rows $script:AgentRows -Access $script:AgentAccess)
        $was = $script:Ui.AgentGrid.SelectedItem
        Show-AgentList
        if ($was) { $script:Ui.AgentGrid.SelectedItem = @($script:Ui.AgentGrid.ItemsSource) | Where-Object { $_.Agent -eq $was.Agent -and $_.EntraAgentId -eq $was.EntraAgentId -and $_.AgentUser -eq $was.AgentUser } | Select-Object -First 1 }
        Set-ConsoleStatus (Get-AccessSummary $script:AgentAccess)
    }
}

function Get-AccessSummary {
    param([object[]]$Access)
    $bad = @($Access | Where-Object { $script:AccessProblems -contains $_.Access }).Count
    $unknown = @($Access | Where-Object Access -eq 'Not checked')
    # Without the Defender roles only identities are checked, and the reason, such as a missing permission, is the same for every agent.
    $noRoles = $unknown | Where-Object { $_.Note -like 'The Defender roles could not be read*' } | Select-Object -First 1
    if ($noRoles) { return $noRoles.Note }
    $text = "Checked the access of $(@($Access).Count) agents: $bad need$(if ($bad -eq 1) { 's' }) attention."
    if ($unknown) { $text += " $($unknown.Count) could not be checked; select an agent to see why." }
    $text
}

# The facts of the selected agent in the side panel, in groups; each fact is a label and a value, and risk shows as a coloured label.
function Get-AgentFacts {
    param([object]$Row, [object]$Access)
    $risk = "$($Row.RiskIndicators)"
    @(
        [pscustomobject]@{ Group = 'Identity'; Label = 'Entra agent ID'; Value = "$($Row.EntraAgentId)"; Tone = '' }
        [pscustomobject]@{ Group = 'Identity'; Label = 'Agent user'; Value = "$($Row.AgentUser)"; Tone = '' }
        [pscustomobject]@{ Group = 'Identity'; Label = 'Platform'; Value = "$($Row.Platform)"; Tone = '' }
        [pscustomobject]@{ Group = 'Identity'; Label = 'Lifecycle'; Value = "$($Row.Lifecycle)"; Tone = 'label' }
        if ($Access) {
            [pscustomobject]@{ Group = 'Access'; Label = 'Access'; Value = $Access.Access; Tone = 'label' }
            [pscustomobject]@{ Group = 'Access'; Label = 'Missing'; Value = $Access.Missing; Tone = '' }
            [pscustomobject]@{ Group = 'Access'; Label = 'Defender roles'; Value = $Access.DefenderRoles; Tone = '' }
            [pscustomobject]@{ Group = 'Access'; Label = 'Data sources'; Value = $Access.DataSources; Tone = '' }
            [pscustomobject]@{ Group = 'Access'; Label = 'Device groups'; Value = $Access.DeviceGroups; Tone = '' }
            [pscustomobject]@{ Group = 'Access'; Label = 'Note'; Value = $Access.Note; Tone = '' }
        }
        [pscustomobject]@{ Group = 'Risk'; Label = 'Active risk indicators'; Value = $(if ($risk) { $risk } else { 'None' }); Tone = $(if ($risk) { 'bad' } else { 'ok' }) }
        [pscustomobject]@{ Group = 'Risk'; Label = 'Coverage'; Value = "$($Row.Coverage)"; Tone = '' }
        [pscustomobject]@{ Group = 'Activity, last 30 days'; Label = 'Events'; Value = Format-Count $Row.Events; Tone = '' }
        [pscustomobject]@{ Group = 'Activity, last 30 days'; Label = 'Agent tool calls'; Value = Format-Count $Row.AgentToolCalls; Tone = '' }
        [pscustomobject]@{ Group = 'Activity, last 30 days'; Label = 'Defender data tool calls'; Value = Format-Count $Row.DataToolCalls; Tone = '' }
        [pscustomobject]@{ Group = 'Activity, last 30 days'; Label = 'Last activity'; Value = "$($Row.LastActivity)"; Tone = '' }
    ) | Where-Object { $_.Value -ne '' }
}

# A coloured label, as in the grids: the tone from the text, or the one given.
function New-ToneLabel {
    param([string]$Text, [string]$Tone)
    if (-not $Tone -or $Tone -eq 'label') { $Tone = [PerceptionAudit.ToneConverter]::Tone($Text) }
    $box = New-Object Windows.Controls.Border -Property @{ CornerRadius = 9; Padding = '8,1'; HorizontalAlignment = 'Right'; Background = [PerceptionAudit.ToneConverter]::Get($Tone, $true) }
    $box.Child = New-Object Windows.Controls.TextBlock -Property @{ Text = $Text; FontSize = 12; FontWeight = 'SemiBold'; Foreground = [PerceptionAudit.ToneConverter]::Get($Tone, $false); TextWrapping = 'Wrap' }
    $box
}

function Show-AgentDetail {
    $row = $script:Ui.AgentGrid.SelectedItem
    $facts = $script:Ui.AgentFacts
    $facts.Children.Clear()
    # The agent filter of the Activity page cannot name an agent user that was not resolved.
    foreach ($b in 'AgentSessions', 'AgentActivity', 'AgentRisks') { $script:Ui[$b].IsEnabled = [bool]$row -and ($b -eq 'AgentSessions' -or $row.Agent -ne 'Unresolved agent user') }
    if (-not $row) { $script:Ui.AgentDetail.ItemsSource = $null; $script:Ui.AgentPanelTitle.Text = 'Select an agent'; return }
    $script:Ui.AgentPanelTitle.Text = "$($row.Agent)"
    $script:Ui.AgentPanelTitle.ToolTip = "$($row.Agent)"
    $group = ''
    $access = $script:AgentAccess | Where-Object { $_ -and $_.Agent -eq $row.Agent -and $_.EntraAgentId -eq "$($row.EntraAgentId)" -and $_.AgentUser -eq "$($row.AgentUser)" } | Select-Object -First 1
    foreach ($f in Get-AgentFacts -Row $row -Access $access) {
        if ($f.Group -ne $group) {
            $group = $f.Group
            [void]$facts.Children.Add((New-ThemeText -Color 'Muted' -Property @{ Text = $group.ToUpperInvariant(); FontSize = 11; FontWeight = 'SemiBold'; Margin = '0,12,0,4' }))
        }
        $line = New-Object Windows.Controls.DockPanel -Property @{ Margin = '0,3' }
        # What is missing and why is read in full; other values are cut short, with the whole text on hover.
        $whole = $f.Group -eq 'Access'
        $label = New-ThemeText -Color 'Muted' -Property @{ Text = $f.Label; Width = $(if ($whole) { 100 } else { 150 }); VerticalAlignment = $(if ($whole) { 'Top' } else { 'Center' }) }
        [Windows.Controls.DockPanel]::SetDock($label, 'Left')
        [void]$line.Children.Add($label)
        $value = if ($f.Tone) { New-ToneLabel -Text $f.Value -Tone $f.Tone } else { New-ThemeText -Color 'Ink' -Property @{ Text = $f.Value; TextAlignment = 'Right'; TextTrimming = $(if ($whole) { 'None' } else { 'CharacterEllipsis' }); TextWrapping = $(if ($whole) { 'Wrap' } else { 'NoWrap' }); ToolTip = $f.Value } }
        [void]$line.Children.Add($value)
        [void]$facts.Children.Add($line)
    }
    $raw = @($script:Data['inventory'] | Where-Object { $_.AgentName -eq $row.Agent -and "$($_.EntraAgentID)" -eq "$($row.EntraAgentId)" }) | Select-Object -First 1
    if (-not $raw) { $raw = $row }
    $fields = @($raw.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Field = $_.Name; Value = ConvertTo-ListText $_.Value } })
    if (@($script:PlaybookRows).Count) {
        $plays = @($script:PlaybookRows | Where-Object { ", $($_.Agents)," -like "*, $($row.Agent),*" } | ForEach-Object { $_.Playbook })
        $fields = @([pscustomobject]@{ Field = 'Playbooks'; Value = $(if ($plays) { $plays -join ', ' } else { 'None of the listed playbooks' }) }) + $fields
    }
    $script:Ui.AgentDetail.ItemsSource = $fields
}

function Open-AgentActivity {
    $row = $script:Ui.AgentGrid.SelectedItem
    if (-not $row) { Set-ConsoleStatus 'Select an agent first.'; return }
    Update-AgentFilters
    $script:Ui.ActivityAgent.SelectedItem = $row.Agent
    Select-ConsolePage 'Activity'
}

# The risk indicators of the selected agent, with their descriptions and evidence.
function Open-AgentRisks {
    $row = $script:Ui.AgentGrid.SelectedItem
    if (-not $row) { Set-ConsoleStatus 'Select an agent first.'; return }
    Update-AgentFilters
    $script:Ui.ActivityView.SelectedItem = 'Risk indicators per agent'
    $script:Ui.ActivityAgent.SelectedItem = $row.Agent
    Select-ConsolePage 'Activity'
}

function Open-AgentSessions {
    $row = $script:Ui.AgentGrid.SelectedItem
    if (-not $row) { Set-ConsoleStatus 'Select an agent first.'; return }
    $script:Ui.SessionSearch.Text = $row.Agent
    Select-ConsolePage 'Sessions'
}

# When a saved result was taken, in local time, with the date when it is not today.
function Format-SavedTime {
    param([datetime]$Utc)
    $local = $Utc.ToLocalTime()
    if ($local.Date -eq (Get-Date).Date) { '{0:HH:mm}' -f $local } else { '{0:d MMM HH:mm}' -f $local }
}

# The top bar says how fresh the results are: saved results while the queries run again, then the time of the last update.
function Get-FreshnessText {
    param([hashtable]$Saved, [int]$Pending, [datetime]$Now = (Get-Date), [int]$Failed)
    if (-not $Saved -or -not $Saved.Count) { return $(if ($Pending) { 'Refreshing...' } elseif ($Failed) { 'Updated {0:HH:mm}, {1} not read' -f $Now, $Failed } else { 'Updated {0:HH:mm}' -f $Now }) }
    $oldest = Format-SavedTime ($Saved.Values | Sort-Object | Select-Object -First 1)
    if ($Pending) { "Saved results from $oldest, refreshing..." } else { "Some results are from $oldest" }
}

function Update-FreshnessText {
    $script:Ui.UpdatedText.Text = Get-FreshnessText -Saved $script:SavedShown -Pending $script:RefreshPending.Count -Failed @($script:DataErrors.Keys | Where-Object { $_ -ne 'playbooks' }).Count
}

# Read the period's data again: each query runs on its own, and the cards and grids fill in as each one returns.
function Start-ConsoleRefresh {
    $days = Get-PeriodDays
    $script:Data = @{}; $script:DataErrors = @{}
    if (@($script:PlaybookRows).Count) { $script:Data['playbooks'] = @($script:PlaybookRows) }
    if ($script:LiveDays -ne $days) { $script:LiveSessions = $null }
    if ($null -ne $script:LiveSessions) { $script:Data['live'] = $script:LiveSessions }
    $queries = [ordered]@{ sessions = 'perception-sessions'; consumption = 'perception-consumption'; inventory = 'perception-agent-inventory'; mcpClients = 'perception-mcp-clients'; policyChanges = 'perception-agent-policy-changes' }
    $script:RefreshPending = [Collections.Generic.HashSet[string]]::new([string[]]@($queries.Keys))
    $script:SavedShown = @{}
    # The playbooks' session counts follow the period: read them again, or drop them when the MCP sign-in has ended.
    if (@($script:PlaybookRows).Count -and -not $script:PlaybookBusy) {
        if (Test-McpSignedIn) { Start-PlaybookLoad }
        elseif ($script:PlaybookDays -ne $days) { $script:PlaybookRows = @(); $script:McpSessionRows = @(); $script:Data.Remove('playbooks'); Show-PlaybookList }
    }
    Show-HomeCards
    Update-SessionRows
    Show-AgentList
    Update-FreshnessText
    $script:Ui.AgentWork.ItemsSource = $null
    $script:ViewCache = @{}; $script:ViewErrors = @{}
    foreach ($page in 'Activity', 'Changes') { if ($script:Ui["Page$page"].Visibility -eq 'Visible') { Show-QueryView $page } }
    $script:RefreshId = [guid]::NewGuid().ToString()
    $onData = {
        param($out, $err, $ctx, $savedUtc)
        $name = $ctx.Name
        if ($err -and $name -eq 'policyChanges') { $err = Get-HuntingFailureText -Name 'perception-agent-policy-changes' -Message $err }
        if (-not $savedUtc -and -not $err -and -not $NoSavedResults) {
            try { Save-ConsoleResult -Tenant $script:ContextInfo.TenantId -Days $ctx.Days -Name $name -Rows @($out) } catch { Write-ConsoleLog "Results of $name not saved: $($_.Exception.Message)" }
        }
        # A result from an earlier refresh, for another period, is saved but not shown.
        if ($ctx.RefreshId -ne $script:RefreshId) { return }
        if (-not $savedUtc) { [void]$script:RefreshPending.Remove($name) }
        if ($savedUtc) { $script:SavedShown[$name] = $savedUtc }
        elseif ($err -and $script:SavedShown.ContainsKey($name)) {
            $label = @{ sessions = 'Sessions'; consumption = 'Usage'; inventory = 'Agents'; mcpClients = 'MCP clients'; policyChanges = 'Agent policy changes' }[$name]
            Set-ConsoleStatus ("{0} could not be read again, so the saved results from {1} stay: {2}" -f $label, (Format-SavedTime $script:SavedShown[$name]), $err)
            Update-FreshnessText; return
        } else { $script:SavedShown.Remove($name) }
        if ($err) { $script:DataErrors[$name] = $err } else { $script:Data[$name] = @($out); $script:DataErrors.Remove($name) }
        Update-FreshnessText
        if (-not $script:RefreshPending.Count -and "$($script:Ui.StatusText.Text)" -like 'Reading the last*') { Set-ConsoleStatus ('Read the last {0} days. Times are UTC.' -f $ctx.Days) }
        if ($name -eq 'sessions') { Update-SessionRows }
        if ($err -and $name -eq 'inventory') { Show-AgentList }
        if ($name -eq 'inventory' -and -not $err) { $script:AgentRows = @(Add-AgentAccess -Rows @(ConvertTo-AgentListRow @($out)) -Access $script:AgentAccess); Show-AgentList; Update-AgentFilters }
        if ($name -eq 'consumption' -and -not $err) { $script:Ui.AgentWork.ItemsSource = @(Get-AgentWorkRows @($out) | Sort-Object ModelCalls -Descending) }
        Show-HomeCards
    }
    if (-not $NoSavedResults) {
        foreach ($k in $queries.Keys) {
            $saved = Read-ConsoleResult -Tenant $script:ContextInfo.TenantId -Days $days -Name $k
            if ($saved) { & $onData $saved.Rows '' ([pscustomobject]@{ Name = $k; Days = $days; RefreshId = $script:RefreshId }) $saved.SavedUtc }
        }
    }
    # First, so what is running now does not wait behind the hunting queries.
    Start-LiveLoad
    foreach ($k in $queries.Keys) {
        $context = [pscustomobject]@{ Name = $k; Days = $days; RefreshId = $script:RefreshId }
        $command = if ($k -eq 'policyChanges') { 'Invoke-PolicyChangeQuery' } else { 'Invoke-NamedQuery' }
        Start-ConsoleWork -Label $k -Command $command -Arguments @{ Name = $queries[$k]; Parameters = @{ window = $(if ($k -eq 'inventory') { '30d' } else { "${days}d" }) } } -OnDone $onData -Context $context
    }
    Start-IncidentLoad
    Set-ConsoleStatus ("Reading the last {0} days. Times are UTC." -f $days)
}

function Start-CoverageCheck {
    $script:CoverageRows = @(Get-PermissionRows -Granted $script:GrantedScopes)
    $script:Ui.CoverageGrid.ItemsSource = $script:CoverageRows
    Start-ConsoleWork -Label 'coverage' -Command 'Get-CoverageProbeRows' -Context $script:CoverageRows -OnDone {
        param($out, $err, $permissions)
        if ($err) { Set-ConsoleStatus "Coverage check failed: $err"; return }
        $script:CoverageRows = @($permissions) + @($out)
        $script:Ui.CoverageGrid.ItemsSource = $script:CoverageRows
    }
}

function Start-PackWork {
    param([string]$Mode, [string]$SessionId, [switch]$Transcript)
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    $dialog.Description = 'Where to save the evidence pack. It holds tenant data.'
    if ($dialog.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $days = Get-PeriodDays
    $name = if ($Mode -eq 'Session') { "session-$SessionId" } else { "collect-$days-days" }
    $folder = Join-Path $dialog.SelectedPath ("{0}-{1:yyyyMMdd-HHmmss}" -f $name, (Get-Date))
    Start-ConsoleWork -Label "evidence pack ($name)" -Command 'Invoke-ConsolePack' -Arguments @{ Mode = $Mode; SessionId = $SessionId; Days = $days; Folder = $folder; Transcript = [bool]$Transcript; SignIn = (Get-McpSignInArguments) } -Context $folder -OnDone {
        param($out, $err, $ctx)
        if ($err) { Show-LaterMessage -Text "The evidence pack could not be completed: $err" -Title 'Evidence pack' -Icon 'Warning'; return }
        $result = @($out)[-1]
        $failed = @($result.Sources | Where-Object { $_.Status -in 'failed', 'skipped', 'partial' })
        $text = "Saved to $($result.Path)`n`n{0} sources, {1} not complete. The manifest lists each with the reason.`n`nOpen the folder?" -f @($result.Sources).Count, $failed.Count
        Show-LaterMessage -Text $text -Title 'Evidence pack' -Open $result.Path
    }
}

# Load a session's transcript: sign in for the MCP server first when no token is held, then read the transcript in the background.
function Start-TranscriptLoad {
    param([hashtable]$Window)
    $Window.LoadTranscript.IsEnabled = $false
    $load = {
        param($x)
        $x.TranscriptCount.Text = 'Reading the transcript...'
        Start-ConsoleWork -Label 'transcript' -Command 'Get-SessionTranscript' -Arguments @{ SessionId = $x.SessionId } -Context $x -OnDone {
            param($out, $err, $y)
            $y.LoadTranscript.IsEnabled = $true
            if ($err) { $y.TranscriptCount.Text = "The transcript could not be read: $err"; return }
            $y.Transcript = @($out)
            $y.Approvals = @(Get-TranscriptApproval -Rows $y.Transcript)
            $y.TranscriptType.ItemsSource = @('All') + @(if ($y.Approvals.Count) { 'Approvals' }) + @($y.Transcript | Select-Object -ExpandProperty Type -Unique | Sort-Object)
            $y['TranscriptRead'] = $true
            # Unset first: choosing All again would not count as a change, and the rows shown would stay the old ones.
            $y.TranscriptType.SelectedIndex = -1
            $y.TranscriptType.SelectedIndex = 0
            $y.LoadTranscript.Content = 'Reload transcript'
        }
    }
    if (Test-McpSignedIn) { & $load $Window; return }
    $Window.TranscriptCount.Text = 'Signing in to the Perception MCP server. The first time, a browser page opens to sign in; after that the saved sign-in is used...'
    $Window['Load'] = $load
    Start-ConsoleWork -Label 'transcript sign-in' -Command 'Get-McpTokenInfo' -Arguments (Get-McpSignInArguments) -Context $Window -OnDone {
        param($out, $err, $x)
        if ($err) { $x.LoadTranscript.IsEnabled = $true; $x.TranscriptCount.Text = "No transcript: $err"; return }
        $script:McpToken = @($out)[-1]
        & $x.Load $x
    }
}

# The calls behind one row of All tool calls per agent. The row names the agent by its Entra agent id where it has one, because
# two agents can share a name, and by name otherwise.
function Get-ToolCallParameters {
    param([object]$Row, [string]$Window)
    @{
        window       = $Window
        toolName     = "$($Row.Tool)"
        entraAgentId = "$($Row.EntraAgentID)"
        agentName    = if ("$($Row.EntraAgentID)") { '' } else { "$($Row.AgentName)" }
    }
}

# The session row the session window shows: the one in the Sessions list when the period has it, or one built from the call.
function Get-CallSessionRow {
    param([object]$Call)
    $found = @($script:SessionRows | Where-Object { $_ -and $_.SessionId -eq $Call.SessionId }) | Select-Object -First 1
    if ($found) { return $found }
    [pscustomobject][ordered]@{ Started = $Call.Started; Minutes = ''; StartedBy = ''; Agents = $Call.AgentName; SessionId = $Call.SessionId }
}

# What the common Microsoft Entra error codes mean. The sign-in records in Advanced Hunting hold only the code.
$script:SignInErrors = @{
    50034 = 'The account does not exist in this tenant'; 50053 = 'The account is locked, or the address is known as malicious'; 50055 = 'The password has expired'
    50057 = 'The account is disabled'; 50058 = 'Not signed in yet, so a sign-in was needed'; 50074 = 'Multifactor authentication was required and not completed'
    50076 = 'Multifactor authentication was required'; 50079 = 'The user has to register for multifactor authentication'; 50105 = 'The user is not assigned to the application'
    50126 = 'Wrong user name or password'; 50140 = 'Interrupted by the question whether to stay signed in'; 53000 = 'Blocked by Conditional Access: the device is not compliant'
    53001 = 'Blocked by Conditional Access: the device is not domain joined'; 53003 = 'Blocked by Conditional Access'; 65001 = 'Nobody has consented to the application'
    65004 = 'The user declined to consent'; 70008 = 'The token has expired'; 70043 = 'The token has expired because of the sign-in frequency policy'; 700082 = 'The token has expired because it was not used'
}

# Lists that arrive as JSON text, such as ["Main Agent"], as plain text.
function ConvertTo-PlainListRow {
    param([object[]]$Rows)
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $o = [ordered]@{}
        foreach ($p in $r.PSObject.Properties) { $o[$p.Name] = if ($p.Value -is [string]) { ConvertTo-ListText $p.Value } else { $p.Value } }
        [pscustomobject]$o
    }
}

# The policies that applied to a sign-in, by name and result. Those that did not apply are left out.
function Format-AppliedPolicy {
    param([string]$Json)
    if (-not $Json) { return '' }
    try { $all = @($Json | ConvertFrom-Json -ErrorAction Stop) } catch { return $Json }
    if (@($all | Where-Object { $_ -and -not $_.PSObject.Properties['displayName'] }).Count) { return $Json }
    (@($all | Where-Object { $_ -and "$($_.result)" -notin 'notApplied', 'notEnabled', 'reportOnlyNotApplied', '' } | ForEach-Object { "$($_.displayName) ($($_.result))" }) -join '; ')
}

# One sign-in as the client window shows it. A field Entra did not record stays empty, so it never reads as a no.
function ConvertTo-ClientSignInRow {
    param([object[]]$Rows)
    $yesNo = { param($v) switch ("$v") { '1' { 'Yes' } '0' { 'No' } default { '' } } }
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $code = "$($r.ErrorCode)"
        $number = 0; $known = [int]::TryParse($code, [ref]$number)
        $risk = switch ("$($r.RiskLevel)") { '1' { 'None' } '10' { 'Low' } '50' { 'Medium' } '100' { 'High' } default { '' } }
        [pscustomobject][ordered]@{
            SignIn                    = $r.SignIn
            Result                    = if ($known -and $number -eq 0) { 'Succeeded' } elseif ($code) { 'Failed' } else { '' }
            Reason                    = if (-not $code -or ($known -and $number -eq 0)) { '' } elseif ($script:SignInErrors[$number]) { "$($script:SignInErrors[$number]) ($code)" } else { "Microsoft Entra error $code" }
            SignInType                = if ("$($r.LogonType)" -match 'non-?interactive') { 'Automatic' } elseif ("$($r.LogonType)" -match 'interactive') { 'By the person' } else { ConvertTo-ListText $r.LogonType }
            IpAddress                 = "$($r.IpAddress)"
            Location                  = (@("$($r.City)", "$($r.Country)") | Where-Object { $_ }) -join ', '
            Device                    = (@("$($r.DeviceName)", "$($r.OSPlatform)") | Where-Object { $_ }) -join ', '
            ClientSoftware            = (@("$($r.ClientAppUsed)", "$($r.Browser)") | Where-Object { $_ }) -join ', '
            MultifactorRequired       = if ("$($r.AuthenticationRequirement)" -match 'multi') { 'Yes' } elseif ("$($r.AuthenticationRequirement)" -match 'single') { 'No' } else { '' }
            ConditionalAccess         = switch ("$($r.ConditionalAccessStatus)") { '0' { 'Applied' } '1' { 'Failed' } '2' { 'No policy applied' } default { '' } }
            RiskLevel                 = $risk
            ConditionalAccessPolicies = Format-AppliedPolicy "$($r.ConditionalAccessPolicies)"
            RiskEvents                = ConvertTo-ListText $r.RiskEventTypes
            RiskState                 = switch ("$($r.RiskState)") { '1' { 'Confirmed safe' } '2' { 'Remediated' } '3' { 'Dismissed' } '4' { 'At risk' } '5' { 'Confirmed compromised' } default { '' } }
            DeviceManaged             = & $yesNo $r.IsManaged
            DeviceCompliant           = & $yesNo $r.IsCompliant
            DeviceTrustType           = "$($r.DeviceTrustType)"
            GuestUser                 = switch ("$($r.IsGuestUser)") { 'true' { 'Yes' } 'false' { 'No' } '1' { 'Yes' } '0' { 'No' } default { '' } }
            UserAgent                 = "$($r.UserAgent)"
            CorrelationId             = "$($r.CorrelationId)"
            RequestId                 = "$($r.RequestId)"
        }
    }
}

# The sentence under the client window's title.
function Get-ClientSummary {
    param([object[]]$Rows, [string]$Period)
    $rows = @($Rows | Where-Object { $_ })
    if (-not $rows.Count) { return "No sign-ins recorded in the last $Period." }
    $distinct = { param($name) @($rows | ForEach-Object { "$($_.$name)" } | Where-Object { $_ } | Select-Object -Unique) }
    $failed = @($rows | Where-Object Result -EQ 'Failed').Count
    $places = & $distinct 'Location'
    $text = '{0:N0} sign-ins in the last {1}, {2:N0} failed. IP addresses: {3:N0}.' -f $rows.Count, $Period, $failed, @(& $distinct 'IpAddress').Count
    if ($places) { $text += ' From: {0}{1}.' -f (@($places | Select-Object -First 4) -join '; '), $(if ($places.Count -gt 4) { ' and {0} more' -f ($places.Count - 4) }) }
    $risky = @($rows | Where-Object RiskLevel -In 'Low', 'Medium', 'High').Count
    if ($risky) { $text += ' {0:N0} carried a sign-in risk.' -f $risky }
    $text
}

# The sessions behind a client's row, with the playbook and status where the Sessions list has them.
function ConvertTo-ClientSessionRow {
    param([object[]]$Rows, [object[]]$Sessions)
    $byId = @{}; foreach ($s in @($Sessions | Where-Object { $_ })) { $byId["$($s.SessionId)"] = $s }
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $s = $byId["$($r.SessionId)"]
        [pscustomobject][ordered]@{
            Started = $r.Started; MinutesAfterSignIn = $r.MinutesAfterSignIn; Playbook = "$($s.Playbook)"; Status = "$($s.Status)"
            Agents = if ("$($s.Agents)") { $s.Agents } else { ConvertTo-ListText $r.Agents }; SignIn = $r.SignIn; SessionId = $r.SessionId
        }
    }
}

function Test-ClientView { "$($script:Ui.ActivityView.SelectedItem)" -eq 'MCP and API clients' }

# A client's sign-ins and the sessions its user started afterwards: the records behind one row of MCP and API clients.
function Show-ClientWindow {
    param([object]$Row)
    if (-not (Test-ClientView) -or -not $Row -or -not $Row.PSObject.Properties['ApplicationId']) { Set-ConsoleStatus 'Select a row in MCP and API clients first.'; return }
    $window = (Get-ViewParameters -View (@(Get-QueryViews 'Activity' | Where-Object Query -eq 'perception-mcp-clients')[0]) -Days (Get-PeriodDays) -Agent '').window
    Write-ConsoleLog "Opening sign-ins from $($Row.Application)"
    $win = New-ConsoleWindow $script:ClientXaml
    $d = Get-NamedElements -Window $win -Xaml $script:ClientXaml
    $d['Window'] = $win; $d['SignIns'] = @(); $d['Period'] = $window -replace 'd$', ' days'
    Enable-GridSorting $d
    $win.Tag = $d
    $win.Owner = $script:Ui.Window
    $win.Title = "$($Row.Application): $($Row.User)"
    $d.Heading.Text = "$($Row.Application): $($Row.User)"
    $d.SubHeading.Text = "Application ID $($Row.ApplicationId)"
    $d.Note.Text = 'Sign-ins to the Security Copilot API, which the Perception MCP server uses, from the Microsoft Entra sign-in records. Times are UTC. A field Entra did not record is empty. No record shows the requests sent over the connection.'
    $d.SignInCount.Text = 'Loading...'; $d.StartedCount.Text = 'Loading...'
    $filter = {
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        $rows = @(Select-MatchingRows -Rows $x.SignIns -Text $x.SignInSearch.Text)
        $x.SignInGrid.ItemsSource = $rows
        # The list keeps to what tells sign-ins apart; every field of the selected one is beside it.
        foreach ($c in $x.SignInGrid.Columns) { if ("$($c.SortMemberPath)" -notin 'SignIn', 'Result', 'SignInType', 'IpAddress', 'Location', 'Device', 'ConditionalAccess', 'RiskLevel') { $c.Visibility = 'Collapsed' } }
        $x.SignInCount.Text = '{0:N0} of {1:N0} sign-ins' -f $rows.Count, @($x.SignIns).Count
        if ($rows) { $x.SignInGrid.SelectedIndex = 0 }
    }
    $d['Filter'] = $filter
    $d.SignInSearch.Add_TextChanged($filter)
    $d.SignInGrid.Add_SelectionChanged({
            param($s)
            $x = [Windows.Window]::GetWindow($s).Tag; $r = $s.SelectedItem
            $x.SignInFields.ItemsSource = @(if ($r) { $r.PSObject.Properties | Where-Object { "$($_.Value)" } | ForEach-Object { [pscustomobject]@{ Field = Get-ColumnHeader $_.Name; Value = "$($_.Value)" } } })
        })
    $state = { param($s) $x = [Windows.Window]::GetWindow($s).Tag; $x.OpenClientSession.IsEnabled = [bool]($x.StartedTab.IsSelected -and $x.StartedGrid.SelectedItem) }
    $d.StartedGrid.Add_SelectionChanged($state)
    $d.ClientTabs.Add_SelectionChanged($state)
    $open = {
        param($s)
        Invoke-ConsoleAction 'Open session' {
            $r = [Windows.Window]::GetWindow($s).Tag.StartedGrid.SelectedItem
            if ($r) { Show-SessionWindow (Get-CallSessionRow ([pscustomobject]@{ SessionId = $r.SessionId; Started = $r.Started; AgentName = $r.Agents })) }
        }
    }
    $d['Open'] = $open
    $d.OpenClientSession.Add_Click($open)
    $d.StartedGrid.Add_MouseDoubleClick({ param($s, $e) if (Test-RowClick $e.OriginalSource) { & ([Windows.Window]::GetWindow($s).Tag.Open) $s } })
    Set-RowActions -Grid $d.StartedGrid -Actions @('Open session', $d.OpenClientSession)
    $d.ExportClient.Add_Click({
            param($s)
            Invoke-ConsoleAction 'Export client' {
                $x = [Windows.Window]::GetWindow($s).Tag
                $grid, $what = if ($x.StartedTab.IsSelected) { $x.StartedGrid, 'sessions' } else { $x.SignInGrid, 'sign-ins' }
                Save-GridRows -Rows (Get-GridRows $grid) -Name ('client-{0}-{1}.csv' -f $what, ("$($x.Window.Title)" -replace '\W+', '-').ToLowerInvariant())
            }
        })
    $win.Show()
    $parameters = @{ window = $window; userName = "$($Row.User)"; applicationId = "$($Row.ApplicationId)" }
    Start-ConsoleWork -Label 'client sign-ins' -Command 'Invoke-NamedQuery' -Arguments @{ Name = 'perception-mcp-client-signins'; Parameters = $parameters } -Context $d -OnDone {
        param($out, $err, $x)
        if ($err) { $x.SignInCount.Text = Get-HuntingFailureText -Name 'perception-mcp-client-signins' -Message $err; return }
        $x.SignIns = @(ConvertTo-ClientSignInRow @($out))
        $x.SubHeading.Text = "$(Get-ClientSummary -Rows $x.SignIns -Period $x.Period) $($x.SubHeading.Text)."
        if ($x.Window.IsLoaded) { & $x.Filter $x.SignInSearch }
    }
    Start-ConsoleWork -Label 'client sessions' -Command 'Invoke-NamedQuery' -Arguments @{ Name = 'perception-mcp-client-sessions'; Parameters = $parameters } -Context $d -OnDone {
        param($out, $err, $x)
        if ($err) { $x.StartedCount.Text = Get-HuntingFailureText -Name 'perception-mcp-client-sessions' -Message $err; return }
        $rows = @(ConvertTo-ClientSessionRow -Rows @($out) -Sessions $script:SessionRows)
        $x.StartedGrid.ItemsSource = $rows
        $x.StartedTab.Header = 'Sessions started afterwards ({0:N0})' -f $rows.Count
        $x.StartedCount.Text = if ($rows) { 'Sessions this user started within an hour of a sign-in from this client. The link is by user and time only, so one started in a portal within that hour is listed too.' } else { 'This user started no session within an hour of a sign-in from this client.' }
    }
}

function Test-ToolCallView {
    "$($script:Ui.ActivityView.SelectedItem)" -eq 'All tool calls per agent'
}

function Show-ToolCallWindow {
    param([object]$Row)
    if (-not (Test-ToolCallView) -or -not $Row -or -not ($Row.PSObject.Properties.Name -contains 'Tool')) { Set-ConsoleStatus 'Select a row in All tool calls per agent first.'; return }
    $window = (Get-ViewParameters -View (@(Get-QueryViews 'Activity' | Where-Object Query -eq 'perception-agent-tool-spans')[0]) -Days (Get-PeriodDays) -Agent '').window
    Write-ConsoleLog "Opening tool calls for $($Row.Tool)"
    $win = New-ConsoleWindow $script:CallsXaml
    $d = Get-NamedElements -Window $win -Xaml $script:CallsXaml
    $d['Window'] = $win; $d['Calls'] = @()
    Enable-GridSorting $d
    $win.Tag = $d
    $win.Owner = $script:Ui.Window
    $win.Title = "$($Row.AgentName): $($Row.Tool)"
    $d.Heading.Text = "$($Row.AgentName): $($Row.Tool)"
    $d.SubHeading.Text = '{0} calls in {1} sessions in the last {2}, {3} failed. Select a call and Open session for its timeline and transcript; the transcript holds the tool arguments.' -f $Row.Calls, $Row.Sessions, ($window -replace 'd$', ' days'), $Row.Failed
    $d.Note.Text = 'From the Agent 365 observability records (ExecuteToolBySDK). Times are UTC. These records carry no tool arguments or results.'
    $d.CallCount.Text = 'Loading...'
    $filter = {
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        $rows = @(Select-MatchingRows -Rows $x.Calls -Text $x.CallSearch.Text)
        $x.CallGrid.ItemsSource = $rows
        $x.CallCount.Text = '{0:N0} of {1:N0} calls' -f $rows.Count, @($x.Calls).Count
    }
    $d['Filter'] = $filter
    $d.CallSearch.Add_TextChanged($filter)
    $open = {
        param($s)
        Invoke-ConsoleAction 'Open session' {
            $x = [Windows.Window]::GetWindow($s).Tag
            $call = $x.CallGrid.SelectedItem
            if (-not $call -or -not "$($call.SessionId)") { Set-ConsoleStatus 'Select a call with a session first.'; return }
            Show-SessionWindow (Get-CallSessionRow $call)
        }
    }
    $d.OpenCallSession.Add_Click($open)
    $d['Open'] = $open
    $d.CallGrid.Add_MouseDoubleClick({ param($s, $e) if (Test-RowClick $e.OriginalSource) { & ([Windows.Window]::GetWindow($s).Tag.Open) $s } })
    $d.ExportCalls.Add_Click({ param($s) Invoke-ConsoleAction 'Export calls' { $x = [Windows.Window]::GetWindow($s).Tag; Save-GridRows -Rows (Get-GridRows $x.CallGrid) -Name ('tool-calls-{0}.csv' -f ("$($x.Window.Title)" -replace '\W+', '-').ToLowerInvariant()) } })
    $win.Show()
    Start-ConsoleWork -Label "Tool calls for $($Row.Tool)" -Command 'Invoke-NamedQuery' -Arguments @{ Name = 'perception-agent-tool-call-list'; Parameters = (Get-ToolCallParameters -Row $Row -Window $window) } -Context $d -OnDone {
        param($out, $err, $x)
        if ($err) { $x.CallCount.Text = Get-HuntingFailureText -Name 'perception-agent-tool-call-list' -Message $err; return }
        $x.Calls = @($out | Where-Object { $null -ne $_ })
        if ($x.Window.IsLoaded) { & $x.Filter $x.CallSearch }
    }
}

# Recent items that match every word typed in the search box, in the title, id, severity or date.
function Select-RunChoice {
    param([object[]]$Choices, [string]$Text)
    $words = @("$Text".Trim() -split '\s+' | Where-Object { $_ })
    if (-not $words) { return @($Choices) }
    @($Choices | Where-Object { $c = "$($_.Label) $($_.Value)"; -not @($words | Where-Object { $c.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -lt 0 }).Count })
}

function Show-RunChoices {
    param([hashtable]$Window, [object]$Result)
    $all = @($Result.Choices)
    $shown = @(Select-RunChoice -Choices $all -Text $Window.RunSearch.Text)
    $Window.RunPick.ItemsSource = $shown
    $Window.RunPick.IsEnabled = $Window.RunSearch.IsEnabled = [bool]$all.Count
    $count = if (-not $all.Count) { 'No recent items found: type the id.' }
    elseif ($shown.Count -eq $all.Count) { '{0} recent items: search or choose one, or type an id.' -f $all.Count }
    else { '{0} of {1} recent items match.' -f $shown.Count, $all.Count }
    $Window.RunPickNote.Text = ("$count $($Result.Note)").Trim()
}

# The list the window shows for the input chosen: per kind, and for managed identities per subscription too.
function Get-RunChoiceKey {
    param([hashtable]$Window)
    $k = $Window.RunKind.SelectedItem
    if (-not $k -or $k.Kind -in 'keyword', 'target') { return '' }
    if ($k.Kind -ne 'azureIdentityId') { return $k.Kind }
    $sub = $Window.RunSubscription.SelectedItem
    if ($sub) { "azureIdentityId|$($sub.Value)" } else { '' }
}

# What the window would send: the input kind and value, and the subscription for an Azure playbook.
function Get-RunInputState {
    param([hashtable]$Window)
    $p = $Window.RunPlaybook.SelectedItem
    $sub = if ($Window.RunSubscription.Visibility -eq 'Visible' -and $Window.RunSubscription.SelectedItem) { "$($Window.RunSubscription.SelectedItem.Value)" } else { '' }
    $k = if ($Window.RunKind.Visibility -eq 'Visible' -and $Window.RunKind.SelectedItem) { $Window.RunKind.SelectedItem.Kind } else { '' }
    if (-not $k -and $p -and @($p.Kinds) -contains 'azureSubscriptionId') { return @{ Kind = 'azureSubscriptionId'; Value = $sub; Subscription = $sub; Options = @{} } }
    $value = "$($Window.RunValue.Text)".Trim()
    $options = @{}
    if ($k -eq 'target') {
        $options['Exclusions'] = @("$($Window.RunExclusions.Text)" -split '\r?\n' | ForEach-Object Trim | Where-Object { $_ })
        $options['Tests'] = @($Window.RunTests.Children | Where-Object IsChecked | ForEach-Object { "$($_.Tag)" })
        $options['Authorised'] = [bool]$Window.RunAuthorised.IsChecked
    } elseif ($k) {
        # The title of the item with this id, for a playbook that needs it; the list shows it with its date in brackets.
        $key = Get-RunChoiceKey $Window
        $item = if ($key -and $Window.Choices.ContainsKey($key)) { $Window.Choices[$key].Choices | Where-Object Value -EQ $value | Select-Object -First 1 }
        if ($item) { $options['Name'] = "$($item.Label)" -replace '\s*\([^()]*\)$', '' }
    }
    @{ Kind = $k; Value = $value; Subscription = $sub; Options = $options }
}

# The fields of a web application test, with a box for each security test the playbook offers, all chosen as in the portal.
function Show-RunWebFields {
    param([hashtable]$Window, [object]$Playbook)
    $web = $Playbook.CanRun -and @($Playbook.Kinds) -contains 'target'
    $Window.RunWebPanel.Visibility = if ($web) { 'Visible' } else { 'Collapsed' }
    $Window.RunExclusions.Text = ''
    $Window.RunAuthorised.IsChecked = $false
    $Window.RunTests.Children.Clear()
    if (-not $web) { return }
    $def = @($Playbook.McpInputs | Where-Object { @($_.Types) -contains 'attackCategory' }) | Select-Object -First 1
    $Window.RunScopePanel.Visibility = if ($def) { 'Visible' } else { 'Collapsed' }
    foreach ($a in @($def.Allowed | Where-Object { $_ })) {
        $words = "$($a.value)" -replace '-', ' '
        $box = New-Object Windows.Controls.CheckBox -Property @{ Content = $words.Substring(0, 1).ToUpperInvariant() + $words.Substring(1); Tag = "$($a.value)"; IsChecked = $true; ToolTip = "$($a.description)"; Width = 160; Margin = '0,0,0,6' }
        $box.Add_Click($Window.Check)
        [void]$Window.RunTests.Children.Add($box)
    }
}

# Recent items, or Azure subscriptions and managed identities, read once per window in the background; shown when they are the
# list the window needs.
function Start-RunChoiceLoad {
    param([hashtable]$Window, [string]$Kind, [string]$Subscription)
    $key = if ($Kind -eq 'azureIdentityId') { "azureIdentityId|$Subscription" } else { $Kind }
    if ($Window.Choices.ContainsKey($key) -or $Window.Loading.Contains($key)) { return }
    [void]$Window.Loading.Add($key)
    $azure = $Kind -like 'azure*'
    $command = if ($azure) { 'Get-AzureChoices' } else { 'Get-RunInputChoices' }
    $arguments = if ($azure) { @{ Kind = $Kind; Subscription = $Subscription } } else { @{ Kind = $Kind } }
    Start-ConsoleWork -Label $(if ($azure) { @{ azureSubscriptionId = 'Azure subscriptions'; azureIdentityId = 'Azure managed identities' }[$Kind] } else { "Recent $($script:RunInputKinds[$Kind])" }) -Command $command -Arguments $arguments -Context @{ Window = $Window; Key = $key; Kind = $Kind } -OnDone {
        param($out, $err, $c)
        $x = $c.Window
        [void]$x.Loading.Remove($c.Key)
        $r = if ($err) { [pscustomobject]@{ Kind = $c.Kind; Choices = @(); Note = "The list could not be read: $err" } } else { @($out)[0] }
        $x.Choices[$c.Key] = $r
        if ($c.Kind -eq 'azureSubscriptionId') { Show-RunSubscriptions $x $r; return }
        if ((Get-RunChoiceKey $x) -eq $c.Key) { Show-RunChoices $x $r }
    }
}

function Show-RunSubscriptions {
    param([hashtable]$Window, [object]$Result)
    $Window.RunSubscription.ItemsSource = @($Result.Choices)
    $Window.RunSubscription.IsEnabled = [bool]@($Result.Choices).Count
    if (@($Result.Choices).Count -eq 1) { $Window.RunSubscription.SelectedIndex = 0 }
    $Window.RunPickNote.Text = if ($Result.Note) { $Result.Note } elseif (-not $Window.RunSubscription.SelectedItem) { 'Choose the Azure subscription.' } else { $Window.RunPickNote.Text }
}

# The Azure sign-in opens a browser page once per console; the subscriptions are then listed.
function Start-RunAzureLoad {
    param([hashtable]$Window)
    if ($Window.Choices.ContainsKey('azureSubscriptionId')) { Show-RunSubscriptions $Window $Window.Choices['azureSubscriptionId']; return }
    if ($script:ArmToken -and $script:ArmToken.ExpiresOn -gt (Get-Date).ToUniversalTime().AddMinutes(5)) { Start-RunChoiceLoad -Window $Window -Kind 'azureSubscriptionId'; return }
    if ($Window.Loading.Contains('azure sign-in')) { return }
    [void]$Window.Loading.Add('azure sign-in')
    $Window.RunPickNote.Text = 'Signing in to Azure to list your subscriptions: a browser page opens. Sign in there with the same account.'
    Start-ConsoleWork -Label 'Azure sign-in' -Command 'Get-ArmTokenInfo' -Arguments @{ Tenant = $script:ContextInfo.TenantId; LoginHint = $script:ContextInfo.Account } -Context $Window -OnDone {
        param($out, $err, $x)
        [void]$x.Loading.Remove('azure sign-in')
        if ($err) { $x.RunPickNote.Text = "$err Close and open Run playbook... to try again."; return }
        $script:ArmToken = @($out)[-1]
        Write-ConsoleLog 'Run: signed in to Azure Resource Manager'
        Start-RunChoiceLoad -Window $x -Kind 'azureSubscriptionId'
    }
}

$script:StartLabel = 'Run playbook'

# What came of a start, also when its window has been closed: a start that was not confirmed can have created a billed session.
function Show-StartResult {
    param([object]$Result, [string]$Problem, [hashtable]$Context)
    $x = $Context.Window
    $x['Starting'] = $false
    $title = 'Run a playbook'
    if ($Problem) {
        $unconfirmed = $Problem -like "*$script:UnconfirmedStart*"
        $text = if ($unconfirmed) { $Problem } else { "The session was not started: $Problem" }
        if ($unconfirmed) { $x['Unconfirmed'] = $Problem }
        Write-ConsoleLog $(if ($unconfirmed) { "Run: not confirmed: $Problem" } else { "Run: refused: $Problem" })
        $x.RunNote.Text = $text
        $x.RunStart.IsEnabled = -not $unconfirmed
        if (-not $x.Window.IsLoaded) { Set-ConsoleStatus $text; Show-LaterMessage -Text "$($Context.Playbook)`n`n$text" -Title $title -Icon 'Warning' }
        return
    }
    Write-ConsoleLog "Run: started session $($Result.SessionId) ($($Result.Status))"
    $x.RunNote.Text = "Started session $($Result.SessionId) ($($Result.Status))."
    Set-ConsoleStatus "Started Perception session $($Result.SessionId). Runs in the side menu shows its progress."
    Add-ConsoleRun -SessionId $Result.SessionId -Playbook $Context.Playbook -InputText $Context.What -Status $Result.Status
    Start-LiveLoad
    if ($script:IncidentData) { Start-IncidentLoad }
    Show-LaterMessage -Title $title -Open $Result.Link -Text "The session started.`n`nPlaybook: $($Context.Playbook)`nSession id: $($Result.SessionId)`nStatus: $($Result.Status)`n`nThe console checks it every 30 seconds while it is open and shows a Windows notification when it finishes; Runs in the side menu lists it with its results.`n`nOpen it in the Defender portal too?"
}

# $Key is the playbook to show first, such as the one selected on the Playbooks page.
function Show-RunWindow {
    param([string]$Key, [string]$Kind, [string]$Value)
    if (-not $AllowRun) { return }
    $win = New-ConsoleWindow $script:RunXaml
    $d = Get-NamedElements -Window $win -Xaml $script:RunXaml
    $d['Window'] = $win
    $d['Key'] = $Key
    $d['Preset'] = @{ Kind = $Kind; Value = $Value }
    $win.Tag = $d
    $win.Owner = $script:Ui.Window
    $consent = Get-ScopeSkipReason $script:RunScope
    $d.RunNote.Text = if ($consent) { $consent } else { 'Loading playbooks...' }
    $check = {
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        # After a start that was not confirmed, nothing more is started from this window.
        if ($x['Starting']) { $x.RunStart.IsEnabled = $false; return }
        if ($x['Unconfirmed']) { $x.RunStart.IsEnabled = $false; $x.RunNote.Text = $x['Unconfirmed']; return }
        $p = $x.RunPlaybook.SelectedItem
        $in = Get-RunInputState $x
        $problem = Test-RunInput -Playbook $p -Kind $in.Kind -Value $in.Value -Subscription $in.Subscription -Options $in.Options
        $x.RunStart.IsEnabled = -not $problem
        $x.RunNote.Text = $problem
    }
    $d['Check'] = $check
    $d.RunPlaybook.Add_SelectionChanged({
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        $p = $x.RunPlaybook.SelectedItem
        if (-not $p) { return }
        $x.RunDescription.Text = ("$($p.Description)".Trim() + $(if (-not $p.CanRun -and $p.Inputs -and $p.Inputs -ne 'None') { " Input in the portal: $($p.Inputs)." }) + $(if ($p.Caution) { " $($p.Caution)" })).Trim()
        # The subscription has a picker of its own; the other inputs are chosen under Input type.
        $kinds = @($p.Kinds | Where-Object { ($script:RunInputKinds.Contains($_) -and $_ -ne 'azureSubscriptionId') -or $_ -eq 'target' })
        $x.RunKind.ItemsSource = @($kinds | ForEach-Object { [pscustomobject]@{ Kind = $_; Name = Get-RunKindName $_ } })
        foreach ($kind in @($kinds | Where-Object { $_ -notin 'keyword', 'azureIdentityId', 'target' })) { Start-RunChoiceLoad -Window $x -Kind $kind }
        # A value typed for the previous playbook never carries over, and a playbook with no input shows no input fields.
        $x.RunValue.Text = ''
        $azure = $p.CanRun -and @($p.Kinds) -contains 'azureSubscriptionId'
        $takes = $p.CanRun -and [bool]$kinds.Count
        $x.RunPortal.Visibility = if ($p.CanRun -and -not $p.Caution) { 'Collapsed' } else { 'Visible' }
        foreach ($c in $x.RunKindLabel, $x.RunKind, $x.RunValueLabel, $x.RunValue) { $c.Visibility = if ($takes) { 'Visible' } else { 'Collapsed' } }
        foreach ($c in $x.RunSubscriptionLabel, $x.RunSubscription) { $c.Visibility = if ($azure) { 'Visible' } else { 'Collapsed' } }
        if (-not $takes) { foreach ($c in $x.RunPickLabel, $x.RunSearch, $x.RunPick) { $c.Visibility = 'Collapsed' } }
        Show-RunWebFields -Window $x -Playbook $p
        $x.RunValueLabel.Text = if ($kinds -contains 'target') { 'Domain, without https:// or a path' } else { 'Id' }
        $x.RunPortal.Content = if ($p.CanRun) { 'Open in Defender' } else { 'Start in Defender' }
        $x.RunKind.SelectedIndex = 0
        $x.RunKind.IsEnabled = $x.RunValue.IsEnabled = $takes
        if ($azure) { Start-RunAzureLoad $x }
        elseif (-not $takes -and $p.CanRun) { $x.RunPickNote.Text = 'This playbook takes no input.' }
    })
    $d['Choices'] = @{}
    $d['Loading'] = [Collections.Generic.HashSet[string]]::new()
    $d.RunKind.Add_SelectionChanged({
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        $k = $x.RunKind.SelectedItem
        # An id of one kind is never sent as another.
        $x.RunValue.Text = ''
        $x.RunPick.ItemsSource = $null
        $x.RunPickNote.Text = ''
        $x.RunPick.IsEnabled = $x.RunSearch.IsEnabled = $false
        $x.RunSearch.Text = ''
        $x.RunPick.Visibility = $x.RunPickLabel.Visibility = $x.RunSearch.Visibility = if (-not $k -or $k.Kind -in 'keyword', 'target') { 'Collapsed' } else { 'Visible' }
        if (-not $k -or $k.Kind -in 'keyword', 'target') { return }
        $x.RunPickLabel.Text = if ($k.Kind -eq 'azureIdentityId') { 'Managed identities in this subscription' } else { "Recent items: $($k.Name -replace ' id$', '')s" }
        $key = Get-RunChoiceKey $x
        if (-not $key) { $x.RunPickNote.Text = 'Choose the Azure subscription first.'; return }
        if ($x.Choices.ContainsKey($key)) { Show-RunChoices $x $x.Choices[$key]; return }
        $x.RunPickNote.Text = 'Loading...'
        Start-RunChoiceLoad -Window $x -Kind $k.Kind -Subscription $(if ($x.RunSubscription.SelectedItem) { "$($x.RunSubscription.SelectedItem.Value)" } else { '' })
    })
    $d.RunSubscription.Add_SelectionChanged({
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        $k = $x.RunKind.SelectedItem
        if ($k -and $k.Kind -eq 'azureIdentityId') {
            $x.RunValue.Text = ''
            $x.RunKind.SelectedIndex = -1
            $x.RunKind.SelectedIndex = 0
        }
    })
    $d.RunSearch.Add_TextChanged({
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        $key = Get-RunChoiceKey $x
        if ($key -and $x.Choices.ContainsKey($key)) { Show-RunChoices $x $x.Choices[$key] }
    })
    $d.RunPick.Add_SelectionChanged({
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        if ($x.RunPick.SelectedItem) { $x.RunValue.Text = $x.RunPick.SelectedItem.Value }
    })
    foreach ($c in $d.RunPlaybook, $d.RunKind, $d.RunSubscription) { $c.Add_SelectionChanged($check) }
    # The confirmation is for one domain, so changing the domain clears it.
    $d.RunValue.Add_TextChanged({ param($s) [Windows.Window]::GetWindow($s).Tag.RunAuthorised.IsChecked = $false })
    $d.RunValue.Add_TextChanged($check)
    $d.RunExclusions.Add_TextChanged($check)
    $d.RunAuthorised.Add_Click($check)
    $d.RunPortal.Add_Click({ param($s) $p = [Windows.Window]::GetWindow($s).Tag.RunPlaybook.SelectedItem; if ($p) { Open-Url $p.WebUrl } })
    $d.RunClose.Add_Click({ param($s) [Windows.Window]::GetWindow($s).Close() })
    $d.RunStart.Add_Click({
        param($s)
        Invoke-ConsoleAction 'Run playbook' {
            $x = [Windows.Window]::GetWindow($s).Tag
            if ($x['Starting'] -or $x['Unconfirmed']) { return }
            $p = $x.RunPlaybook.SelectedItem
            $in = Get-RunInputState $x
            $kind = $in.Kind; $value = $in.Value; $sub = $in.Subscription
            $options = $in.Options
            $problem = Test-RunInput -Playbook $p -Kind $kind -Value $value -Subscription $sub -Options $options
            if ($problem) { $x.RunNote.Text = $problem; return }
            $lines = @()
            if ($sub) { $lines += "Azure subscription: $($x.RunSubscription.SelectedItem.Label)" }
            if ($kind -eq 'azureIdentityId') { $lines += "Managed identity: $(if ($x.RunPick.SelectedItem -and $x.RunPick.SelectedItem.Value -eq $value) { $x.RunPick.SelectedItem.Label } else { $value })" }
            elseif ($kind -and $kind -ne 'azureSubscriptionId') { $lines += "$(Get-RunKindName $kind): $value" }
            if ($kind -eq 'target') { $lines += @(Get-WebRunLines -Playbook $p -Options $options) }
            $what = if ($lines) { $lines -join "`n" } else { 'No input' }
            $via = if ($p.Via -eq 'Mcp') { "`nStarted through: the Perception MCP server" } else { '' }
            $account = if ($p.Via -eq 'Mcp' -and $script:McpToken.Account) { $script:McpToken.Account } else { $script:ContextInfo.Account }
            $text = "Start a Perception session?`n`nPlaybook: $($p.Playbook)`n$what$via`nAs: $account`nTenant: $($script:TenantLabel)`n`nThe agents start working as soon as the session is created, and it is billed like any other session. To end it, stop it in Perception; a stop cannot be undone.$(if ($p.Caution) { "`n`n$($p.Caution)" })"
            if ([Windows.MessageBox]::Show($text, 'Run a playbook', 'YesNo', 'Question', 'No') -ne 'Yes') { $x.RunNote.Text = 'Not started.'; return }
            $x['Starting'] = $true
            $x.RunStart.IsEnabled = $false
            $x.RunNote.Text = 'Starting the session...'
            Write-ConsoleLog "Run: starting a session from playbook $($p.UniqueName)"
            $context = @{ Window = $x; Playbook = $p.Playbook; What = ($what -replace "`n", '; ') }
            Start-ConsoleWork -Label $script:StartLabel -Command 'Start-PerceptionSession' -Arguments @{ Playbook = $p; Kind = $kind; Value = $value; Subscription = $sub; Options = $options } -Context $context -OnDone { param($out, $err, $c) Show-StartResult -Result @($out)[0] -Problem "$err" -Context $c }
        }
    })
    $win.Show()
    if ($consent) { return }
    Start-ConsoleWork -Label 'Playbooks to run' -Command 'Get-RunPlaybooks' -Context $d -OnDone {
        param($out, $err, $x)
        if ($err) { $x.RunNote.Text = "Playbooks could not be read: $err"; return }
        $rows = @($out | Where-Object { $null -ne $_ })
        foreach ($r in $rows) { $r | Add-Member -NotePropertyName Label -NotePropertyValue $(if ($r.CanRun) { $r.Playbook } else { "$($r.Playbook) (Defender portal only)" }) -Force }
        $x.RunPlaybook.ItemsSource = @($rows | Sort-Object @{ Expression = { -not $_.CanRun } }, Playbook)
        $x.RunNote.Text = '{0} of {1} playbooks can be started here.' -f @($rows | Where-Object CanRun).Count, $rows.Count
        $first = $rows | Where-Object { $x.Key -and $_.UniqueName -eq $x.Key } | Select-Object -First 1
        if ($first) { $x.RunPlaybook.SelectedItem = $first }
        # Opened for one input, no other playbook is offered in its place.
        elseif ($x.Preset.Value) { $x.RunNote.Text = "This tenant does not offer the playbook $(Get-PlaybookTitle $x.Key)."; return }
        elseif ($rows) { $x.RunPlaybook.SelectedIndex = 0 }
        if ($x.Preset.Value -and $first.CanRun) {
            $kind = @($x.RunKind.ItemsSource | Where-Object Kind -EQ $x.Preset.Kind)[0]
            if ($kind) { $x.RunKind.SelectedItem = $kind; $x.RunValue.Text = $x.Preset.Value }
        }
    }
}

function Start-OutputLoad {
    param([hashtable]$Window)
    if ($Window['OutputsLoading']) { return }
    $Window['OutputsLoading'] = $true
    $Window.LoadOutputs.IsEnabled = $false
    $Window.OutputCount.Text = 'Loading the outputs...'
    Start-ConsoleWork -Label 'session outputs' -Command 'Get-SessionOutputs' -Arguments @{ SessionId = $Window.SessionId } -Context $Window -OnDone {
        param($out, $err, $x)
        $x['OutputsLoading'] = $false
        $x.LoadOutputs.IsEnabled = $true
        if ($err) { $x.OutputCount.Text = "The outputs could not be read: $err"; return }
        $rows = @($out | Where-Object { $null -ne $_ })
        $x.OutputGrid.ItemsSource = @($rows | Select-Object Number, Kind, ContentType, Size, File, Error, Path, Text)
        $saved = @($rows | Where-Object Path)
        $x.OutputCount.Text = if ($saved) { '{0} outputs, {1} saved in {2}. Choose one to read it; the agents'' full findings and steps are in the Transcript tab.' -f $rows.Count, $saved.Count, (Split-Path -Parent $saved[0].Path) } elseif ($rows) { '{0} outputs, and none could be downloaded. Error says why.' -f $rows.Count } else { 'This session has no outputs. A running session adds them as its agents finish; the agents'' findings and steps are in the Transcript tab.' }
        if ($rows) { $x.OutputGrid.SelectedIndex = 0 }
        foreach ($c in $x.OutputGrid.Columns) { if ("$($c.SortMemberPath)" -in 'Path', 'Text') { $c.Visibility = 'Collapsed' } }
    }
}

# A run's session window: the run record stands in for the observability row, which arrives minutes later.
function Open-RunSession {
    param([object]$Run, [switch]$Outputs)
    if (-not $Run) { Set-ConsoleStatus 'Choose a run first.'; return }
    $row = [pscustomobject]@{ SessionId = $Run.SessionId; Started = "$($Run.StartedUtc)".Replace('T', ' ').TrimEnd('Z'); Minutes = ''; StartedBy = $script:ContextInfo.Account; Agents = ''; Playbook = $Run.Playbook; Input = $Run.Input; Status = $Run.Status }
    Show-SessionWindow $row -Outputs:$Outputs
}

function Add-ConsoleRun {
    param([string]$SessionId, [string]$Playbook, [string]$InputText, [string]$Status)
    $run = ConvertTo-RunRecord ([pscustomobject]@{ SessionId = $SessionId; TenantId = $script:ContextInfo.TenantId; Playbook = $Playbook; Input = $InputText; Status = ($Status -split ',')[0].Trim(); StartedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') })
    $script:Runs = @($run) + @($script:Runs)
    Save-RunList -Runs $script:Runs -TenantId $script:ContextInfo.TenantId.ToLowerInvariant()
    Update-RunsView
}

function Update-RunsView {
    $running = @($script:Runs | Where-Object { -not (Test-RunFinished $_.Status) }).Count
    $script:Ui.RunsBadge.Text = "$running running"
    $script:Ui.RunsBadgeBox.Visibility = if ($running) { 'Visible' } else { 'Collapsed' }
    if ($AllowRun -or @($script:Runs).Count) { $script:Ui.RunsButton.Visibility = 'Visible' }
    $w = $script:RunsWindow
    if ($w -and $w.IsLoaded) {
        $x = $w.Tag
        $keep = if ($x.RunsGrid.SelectedItem) { $x.RunsGrid.SelectedItem.SessionId } else { '' }
        $x.RunsGrid.ItemsSource = @($script:Runs | Select-Object StartedUtc, Playbook, Input, Status, Detail, Outputs, FinishedUtc, SessionId)
        if ($keep) { $x.RunsGrid.SelectedItem = @($x.RunsGrid.ItemsSource | Where-Object SessionId -EQ $keep)[0] }
        $x.RunsNote.Text = if (@($script:Runs).Count) { '{0} runs, {1} running. Open results shows the outputs of the run you choose.' -f @($script:Runs).Count, $running } else { 'No runs yet. Start one with Run playbook... on the Playbooks page.' }
        if ($script:RunPollError) { $x.RunsNote.Text += " $script:RunPollError" }
    }
}

function Show-RunsWindow {
    if ($script:RunsWindow -and $script:RunsWindow.IsLoaded) { $script:RunsWindow.Activate() | Out-Null; return }
    $win = New-ConsoleWindow $script:RunsXaml
    $d = Get-NamedElements -Window $win -Xaml $script:RunsXaml
    Enable-GridSorting $d
    $win.Tag = $d
    $win.Owner = $script:Ui.Window
    $script:RunsWindow = $win
    $selected = { param($s) $x = [Windows.Window]::GetWindow($s).Tag; $r = $x.RunsGrid.SelectedItem; if ($r) { @($script:Runs | Where-Object SessionId -EQ $r.SessionId)[0] } }
    $d['Selected'] = $selected
    $d.RunsOpen.Add_Click({ param($s) Invoke-ConsoleAction 'Open results' { Open-RunSession (& ([Windows.Window]::GetWindow($s).Tag.Selected) $s) -Outputs } })
    $d.RunsGrid.Add_MouseDoubleClick({ param($s, $e) if (-not (Test-RowClick $e.OriginalSource)) { return }; Invoke-ConsoleAction 'Open results' { Open-RunSession (& ([Windows.Window]::GetWindow($s).Tag.Selected) $s) -Outputs } })
    $d.RunsDefender.Add_Click({ param($s) Invoke-ConsoleAction 'Open in Defender' { $r = & ([Windows.Window]::GetWindow($s).Tag.Selected) $s; if ($r) { Open-Url "https://security.microsoft.com/perception/session/$($r.SessionId)" } } })
    $d.RunsCheck.Add_Click({ Invoke-ConsoleAction 'Check runs' { Start-RunPoll -All } })
    $d.RunsStop.Add_Click({ param($s) Invoke-ConsoleAction 'Stop session' { $r = & ([Windows.Window]::GetWindow($s).Tag.Selected) $s; if ($r) { Start-SessionStop -SessionId $r.SessionId -What "Playbook: $($r.Playbook). $($r.Input)" } } })
    $d.RunsGrid.Add_SelectionChanged({ param($s) $r = $s.SelectedItem; [Windows.Window]::GetWindow($s).Tag.RunsStop.IsEnabled = [bool]($r -and -not (Test-RunFinished $r.Status)) })
    Set-RowActions -Grid $d.RunsGrid -Actions @(@('Open results', $d.RunsOpen), @('Open in Defender', $d.RunsDefender), @('Stop session', $d.RunsStop))
    $win.Show()
    Update-RunsView
}

# Read the session's status first, so only a running session asks to be stopped; then ask, then stop it in the background.
# Only in Run mode: stopping changes the tenant, and needs Perception.Manage.All.
function Start-SessionStop {
    param([string]$SessionId, [string]$What)
    if (-not $AllowRun) { return }
    if ($SessionId -notmatch $script:GuidPattern) { Set-ConsoleStatus 'Select a session first.'; return }
    Set-ConsoleStatus "Reading the status of session $SessionId..."
    Start-ConsoleWork -Label 'session status' -Command 'Get-RunStates' -Arguments @{ SessionIds = @($SessionId) } -Context ([pscustomobject]@{ Id = $SessionId; What = $What }) -OnDone {
        param($out, $err, $c)
        $state = @($out)[-1]
        if ($err -or -not $state -or $state.Error) { Set-ConsoleStatus ('The status of session {0} could not be read: {1}' -f $c.Id, $(if ($err) { $err } else { $state.Error })); return }
        if (Test-RunFinished $state.Status) {
            Set-ConsoleStatus (Get-StopResultText ([pscustomobject]@{ SessionId = $c.Id; Requested = $false; Status = $state.Status; Detail = $state.Detail }))
            return
        }
        # Asked once this work is done, so the question does not hold up other results.
        $null = $script:Ui.Window.Dispatcher.BeginInvoke([Action[object]] { param($q) Invoke-ConsoleAction 'Stop session' { Confirm-SessionStop -SessionId $q.Id -What $q.What -Status $q.Status } }, [object]@{ Id = $c.Id; What = $c.What; Status = $state.Status })
    }
}

function Confirm-SessionStop {
    param([string]$SessionId, [string]$What, [string]$Status)
    $text = "Stop session ${SessionId}?`n`nStatus: $Status$(if ($What) { "`n$What" })`n`nPerception stops the session and its agents. This cannot be undone: a stopped session cannot be resumed, and running the playbook again starts a new, billed session. What the session did before it stopped, and its records, stay."
    if ([Windows.MessageBox]::Show($text, 'Stop session', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
    Write-ConsoleLog "Stop requested: session $SessionId"
    Set-ConsoleStatus "Stopping session $SessionId..."
    Start-ConsoleWork -Label 'stop session' -Command 'Stop-PerceptionSession' -Arguments @{ SessionId = $SessionId } -Context $SessionId -OnDone {
        param($out, $err, $id)
        if ($err) {
            Write-ConsoleLog "Stop failed: session $id, $err"
            Show-LaterMessage -Text "Session $id could not be stopped: $err" -Title 'Stop session' -Icon 'Warning'
            return
        }
        $result = @($out)[-1]
        Write-ConsoleLog ('Stop: session {0}, requested {1}, status {2}' -f $id, $result.Requested, $result.Status)
        Set-ConsoleStatus (Get-StopResultText $result)
        Start-LiveLoad
        if (@($script:Runs | Where-Object SessionId -EQ "$id".ToLowerInvariant()).Count) { Start-RunPoll -All }
    }
}

# Reads the status of the runs still going (or, with -All, of every run), one piece of work at a time.
function Start-RunPoll {
    param([switch]$All)
    if ($script:RunPollBusy) { return }
    $ids = @($script:Runs | Where-Object { $All -or -not (Test-RunFinished $_.Status) } | ForEach-Object SessionId)
    if (-not $ids) { return }
    $script:RunPollBusy = $true
    Start-ConsoleWork -Label 'run status' -Command 'Get-RunStates' -Arguments @{ SessionIds = $ids } -OnDone {
        param($out, $err)
        $script:RunPollBusy = $false
        $failed = @($out | Where-Object { $_ -and $_.Error })
        $reason = if ($err) { $err } elseif ($failed) { "$($failed[0].Error)" } else { '' }
        $script:RunPollError = if ($reason) { "The status of $(if ($err) { 'the runs' } else { "$($failed.Count) runs" }) could not be read: $reason" } else { '' }
        if ($reason) { Write-ConsoleLog $script:RunPollError }
        if ($err) { Update-RunsView; return }
        $merged = Merge-RunStates -Runs $script:Runs -States @($out)
        $script:Runs = $merged.Runs
        Save-RunList -Runs $script:Runs -TenantId $script:ContextInfo.TenantId.ToLowerInvariant()
        foreach ($r in $merged.Finished) {
            Write-ConsoleLog "Run: session $($r.SessionId) $($r.Status), $($r.Outputs) outputs"
        }
        if ($merged.Finished) { Show-RunNotice $merged.Finished; Start-LiveLoad; if ($script:IncidentData) { Start-IncidentLoad } }
        Update-RunsView
    }
}

# A Windows notification from the console's icon in the notification area; clicking it opens the run's results, or the list of
# runs when several finished together.
function Show-RunNotice {
    param([object[]]$Runs)
    $one = $Runs.Count -eq 1
    $n = if ($one) { Get-RunNotice $Runs[0] } else { [pscustomobject]@{ Title = "$($Runs.Count) Perception sessions finished"; Text = (@($Runs | ForEach-Object { "$($_.Playbook): $($_.Status)" }) -join '; ') + '. Click to see the runs.' } }
    Set-ConsoleStatus "$($n.Title): $($n.Text)"
    if (-not $script:Tray) {
        Add-Type -AssemblyName System.Drawing
        $script:Tray = New-Object System.Windows.Forms.NotifyIcon
        $script:Tray.Icon = [System.Drawing.SystemIcons]::Information
        $script:Tray.Text = 'Microsoft Perception Operation Console'
        $script:Tray.Add_BalloonTipClicked({ Invoke-ConsoleAction 'Open results' { $script:Ui.Window.Activate() | Out-Null; if ($script:LastNoticeRun) { Open-RunSession $script:LastNoticeRun -Outputs } else { Show-RunsWindow } } })
        $script:Tray.Add_MouseClick({ Invoke-ConsoleAction 'Show console' { $script:Ui.Window.Activate() | Out-Null; Show-RunsWindow } })
    }
    $script:LastNoticeRun = if ($one) { $Runs[0] } else { $null }
    $script:Tray.Visible = $true
    $icon = if (-not @($Runs | Where-Object Status -NE 'succeeded').Count) { [System.Windows.Forms.ToolTipIcon]::Info } else { [System.Windows.Forms.ToolTipIcon]::Warning }
    $script:Tray.ShowBalloonTip(10000, $n.Title, $n.Text, $icon)
}

# The labels under a session's title: its status, how it started, its playbook, length, agents and failed tool calls.
function Get-SessionLabels {
    param([object]$Row)
    $out = [Collections.Generic.List[object]]::new()
    $add = { param($Text, $Tone, $Tip) if ("$Text") { $out.Add([pscustomobject]@{ Text = "$Text"; Tone = $Tone; Tip = $Tip }) } }
    if ("$($Row.Status)") { & $add $Row.Status 'label' 'Status from Perception' }
    if ("$($Row.StartedBy)") { & $add 'Started by a person' 'accent' "Started by $($Row.StartedBy)" }
    elseif ("$($Row.Initiation)" -eq 'Started by a user') { & $add 'Started by a person' 'accent' 'Perception does not name the person' }
    elseif ("$($Row.Initiation)" -eq 'Not known yet') { & $add 'Starter not known yet' 'neutral' 'The activity records, which say who started the session, have not arrived' }
    elseif (-not $Row.PSObject.Properties['Initiation']) { & $add 'Starter not known' 'neutral' 'This session is not in the Sessions list, which says who started each session' }
    else { & $add 'Automated or started by an agent' 'neutral' 'No person started this session' }
    if ("$($Row.Playbook)") { & $add "Playbook: $($Row.Playbook)" 'neutral' 'The playbook this session ran' }
    if ("$($Row.Minutes)") { & $add ('{0} min' -f $Row.Minutes) 'neutral' 'Length of the session' }
    $agents = @("$($Row.Agents)" -split ',\s*' | Where-Object { $_ })
    if ($agents.Count) { & $add $(if ($agents.Count -eq 1) { $agents[0] } else { '{0} agents' -f $agents.Count }) 'neutral' ($agents -join ', ') }
    $failed = ConvertTo-Number $Row.FailedTools
    if ($failed) { & $add ('{0} failed tool calls' -f $failed) 'bad' 'Tool calls that failed in this session' }
    $out
}

function Show-SessionWindow {
    param([object]$Row, [switch]$Outputs)
    if (-not $Row) { Set-ConsoleStatus 'Select a session first.'; return }
    Write-ConsoleLog "Opening session $($Row.SessionId)"
    $win = New-ConsoleWindow $script:SessionXaml
    $d = Get-NamedElements -Window $win -Xaml $script:SessionXaml
    $d['Window'] = $win; $d['SessionId'] = $Row.SessionId; $d['Timeline'] = @()
    Enable-GridSorting $d
    $win.Tag = $d
    $win.Owner = $script:Ui.Window
    $win.Title = "Session $($Row.SessionId)"
    $d.Heading.Text = "Session $($Row.SessionId)"
    foreach ($l in Get-SessionLabels $Row) { $box = New-ToneLabel -Text $l.Text -Tone $l.Tone; $box.Margin = '0,0,6,4'; $box.HorizontalAlignment = 'Left'; $box.ToolTip = $l.Tip; [void]$d.HeaderLabels.Children.Add($box) }
    $starter = if ($Row.StartedBy) { "Started by $($Row.StartedBy)." } elseif ("$($Row.Initiation)" -eq 'Started by a user') { 'Started by a person.' } elseif ("$($Row.Initiation)" -eq 'Not known yet') { 'Who started it is not known yet.' } elseif ($Row.PSObject.Properties['Initiation']) { 'Started by an agent or automation.' } else { 'Who started it is not known here.' }
    $d.SubHeading.Text = "$(if ("$($Row.Started)") { "Started $($Row.Started) UTC" } else { 'Start time not known' })$(if ("$($Row.Minutes)") { ", $($Row.Minutes) minutes" }). $starter$(if ("$($Row.Agents)") { " Agents: $($Row.Agents)." } elseif ("$($Row.Playbook)") { " Playbook: $($Row.Playbook)." })"
    $d.Note.Text = 'Times are UTC. Only the Agent 365 records carry the session id; tool runs, Graph requests and sign-ins are tied to the session by agent and time, so a concurrent session of the same agent also appears.'
    $d.SummaryGrid.ItemsSource = @($Row.PSObject.Properties | ForEach-Object { [pscustomobject]@{ Field = $_.Name; Value = "$($_.Value)" } })
    $d.Defender.Add_Click({ param($s) Invoke-ConsoleAction 'Open in Defender' { $x = [Windows.Window]::GetWindow($s).Tag; Open-Url "https://security.microsoft.com/perception/session/$($x.SessionId)" } })
    $d.Pack.Add_Click({ param($s) Invoke-ConsoleAction 'Save evidence pack' { $x = [Windows.Window]::GetWindow($s).Tag; Start-PackWork -Mode 'Session' -SessionId $x.SessionId -Transcript:([bool]$x['TranscriptRead']) } })
    if ($AllowRun -and -not (Test-RunFinished $Row.Status)) { $d.StopSession.Visibility = 'Visible' }
    $d.StopSession.Add_Click({ param($s) Invoke-ConsoleAction 'Stop session' { $x = [Windows.Window]::GetWindow($s).Tag; Start-SessionStop -SessionId $x.SessionId } })
    $d.ExportTimeline.Add_Click({ param($s) Invoke-ConsoleAction 'Export timeline' { $x = [Windows.Window]::GetWindow($s).Tag; Save-GridRows -Rows (Get-GridRows $x.TimelineGrid) -Name "timeline-$($x.SessionId).csv" } })
    $filter = {
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        $rows = @(Select-MatchingRows -Rows $x.Timeline -Text $x.TimelineSearch.Text -Column 'Source' -Value "$($x.TimelineSource.SelectedItem)")
        $x.TimelineGrid.ItemsSource = $rows
        $x.TimelineCount.Text = if ($x['TimelineRead'] -and -not @($x.Timeline).Count) { 'No activity records for this session. They arrive some time after the work; the transcript is there sooner.' } else { '{0:N0} of {1:N0} events' -f $rows.Count, @($x.Timeline).Count }
    }
    $d['Filter'] = $filter
    $d.TimelineSearch.Add_TextChanged($filter)
    $d.TimelineSource.Add_SelectionChanged($filter)
    $d['Transcript'] = @()
    $d['Approvals'] = @()
    $d.TranscriptCount.Text = 'The transcript holds every agent message, tool request with its arguments, and tool output. Loading it opens a browser sign-in for the Perception MCP server.'
    $transcriptFilter = {
        param($s)
        $x = [Windows.Window]::GetWindow($s).Tag
        if ("$($x.TranscriptType.SelectedItem)" -eq 'Approvals') {
            $rows = @(Select-MatchingRows -Rows $x.Approvals -Text $x.TranscriptSearch.Text)
            $x.TranscriptGrid.ItemsSource = $rows
            $x.TranscriptCount.Text = '{0:N0} approval requests. Decision and DecidedBy (a user id) come from the reply in the transcript; select a row for the full request.' -f $rows.Count
            return
        }
        $rows = @(Select-MatchingRows -Rows $x.Transcript -Text $x.TranscriptSearch.Text -Column 'Type' -Value "$($x.TranscriptType.SelectedItem)")
        if ($x.HideUsage.IsChecked) { $rows = @($rows | Where-Object { -not ($_.Type -eq 'agentMessage' -and $_.Content -eq 'Usage') }) }
        $x.TranscriptGrid.ItemsSource = $rows
        if ($x['TranscriptRead']) { $x.TranscriptCount.Text = $(if (@($x.Transcript).Count) { ('{0:N0} of {1:N0} messages. {2}' -f $rows.Count, @($x.Transcript).Count, (Get-TranscriptNote $x.Transcript)).Trim() } else { 'The transcript holds no messages.' }) }
    }
    $d.TranscriptSearch.Add_TextChanged($transcriptFilter)
    $d.TranscriptType.Add_SelectionChanged($transcriptFilter)
    $d.HideUsage.Add_Click($transcriptFilter)
    $d.TranscriptGrid.Add_SelectionChanged({ param($s) $x = [Windows.Window]::GetWindow($s).Tag; $r = $x.TranscriptGrid.SelectedItem; $x.MessageText.Text = if ($r) { "$($r.Content)" } else { '' } })
    $d.ExportTranscript.Add_Click({ param($s) Invoke-ConsoleAction 'Export transcript' { $x = [Windows.Window]::GetWindow($s).Tag; Save-GridRows -Rows (Get-GridRows $x.TranscriptGrid) -Name "transcript-$($x.SessionId).csv" } })
    $d.LoadTranscript.Add_Click({ param($s) Invoke-ConsoleAction 'Load transcript' { Start-TranscriptLoad ([Windows.Window]::GetWindow($s).Tag) } })
    $d.OutputCount.Text = 'The summary and files the session produced. Loading saves them under the console data folder and shows text outputs here.'
    $d.LoadOutputs.Add_Click({ param($s) Invoke-ConsoleAction 'Load outputs' { Start-OutputLoad ([Windows.Window]::GetWindow($s).Tag) } })
    $d.OutputGrid.Add_SelectionChanged({ param($s) $x = [Windows.Window]::GetWindow($s).Tag; $r = $x.OutputGrid.SelectedItem; $x.OutputText.Text = if ($r) { "$($r.Text)" } else { '' } })
    $d.OpenOutput.Add_Click({ param($s) Invoke-ConsoleAction 'Open output' { $r = [Windows.Window]::GetWindow($s).Tag.OutputGrid.SelectedItem; if ($r -and $r.Path -and (Test-Path -LiteralPath $r.Path)) { Start-Process -FilePath $r.Path } else { Set-ConsoleStatus 'Choose a loaded output first.' } } })
    $d.OutputFolder.Add_Click({ param($s) Invoke-ConsoleAction 'Open outputs folder' { $r = @([Windows.Window]::GetWindow($s).Tag.OutputGrid.ItemsSource | Where-Object Path)[0]; if ($r) { Start-Process explorer.exe "/select,`"$($r.Path)`"" } else { Set-ConsoleStatus 'Load the outputs first.' } } })
    $win.Show()
    if ($Outputs) { $d.OutputsTab.IsSelected = $true; Start-OutputLoad $d }

    $days = if (-not "$($Row.Started)") { 30 } else { [Math]::Min(30, [Math]::Max(1, [int][Math]::Ceiling(((Get-Date).ToUniversalTime() - ([datetime]"$($Row.Started)").ToUniversalTime()).TotalDays) + 1)) }
    $d.TimelineCount.Text = 'Loading the timeline...'
    Start-ConsoleWork -Label 'timeline' -Command 'Invoke-NamedQuery' -Arguments @{ Name = 'perception-session-trail'; Parameters = @{ sessionId = $Row.SessionId; window = "${days}d" } } -Context $d -OnDone {
        param($out, $err, $x)
        if ($err) { $x.TimelineCount.Text = "The timeline could not be read: $err"; return }
        $x.Timeline = @($out | Where-Object { $null -ne $_ })
        $x['TimelineRead'] = $true
        $sources = @('All') + @($x.Timeline | Select-Object -ExpandProperty Source -Unique | Sort-Object)
        $x.TimelineSource.ItemsSource = $sources
        $x.TimelineSource.SelectedIndex = 0
        if ($x.Window.IsLoaded) { & $x.Filter $x.TimelineSearch }
    }
    Start-ConsoleWork -Label 'tools' -Command 'Invoke-NamedQuery' -Arguments @{ Name = 'perception-session-tools'; Parameters = @{ sessionId = $Row.SessionId; window = "${days}d" } } -Context $d -OnDone {
        param($out, $err, $x)
        if ($err) { $x.ToolsGrid.ItemsSource = @([pscustomobject]@{ Error = $err }) } else { $x.ToolsGrid.ItemsSource = @($out) }
    }
    Start-ConsoleWork -Label 'session record' -Command 'Get-SessionRecordRows' -Arguments @{ SessionId = $Row.SessionId } -Context $d -OnDone {
        param($out, $err, $x)
        $extra = @(); if ($err) { $extra = @([pscustomobject]@{ Field = 'Session record'; Value = "Not available: $err" }) } else { $extra = @($out | Where-Object { $null -ne $_ }) }
        $x.SummaryGrid.ItemsSource = @($x.SummaryGrid.ItemsSource) + $extra
    }
}

# ---------------------------------------------------------------------------------------------
# Tenants. The console works in one tenant at a time. Switching opens it again for the tenant chosen and closes this window, so
# nothing from one tenant is ever shown beside another's and no work in progress carries over. Sign-ins are kept per tenant
# (Select-SavedSignInForTenant), so a tenant signed in to before opens without asking again. tenants.json in the console's data
# folder holds each tenant's id, name, default domain, account and when it was last used; never a token.
# ---------------------------------------------------------------------------------------------
function Get-TenantListPath { Join-Path $script:DataRoot 'tenants.json' }

function ConvertTo-TenantItem {
    param([object]$Tenant)
    $id = "$($Tenant.TenantId)".ToLowerInvariant()
    $name = "$($Tenant.Name)"; $domain = "$($Tenant.Domain)"
    $label = if ($name -and $domain) { "$name ($domain)" } elseif ($name) { $name } elseif ($domain) { $domain } else { $id }
    [pscustomobject]@{ Kind = 'tenant'; TenantId = $id; Label = $label; Name = $name; Domain = $domain; Account = "$($Tenant.Account)"; LastUsedUtc = "$($Tenant.LastUsedUtc)" }
}

function Read-SavedTenantList {
    $path = Get-TenantListPath
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    try { @(Get-Content -Raw -LiteralPath $path | ConvertFrom-Json | Where-Object { "$($_.TenantId)" -match '^[0-9a-fA-F-]{36}$' }) } catch { Write-Verbose $_.Exception.Message; @() }
}

# The tenants named in tenants.json, and those with a sign-in kept on this computer.
function Get-KnownTenants {
    $list = [ordered]@{}
    foreach ($t in Read-SavedTenantList) { $list["$($t.TenantId)".ToLowerInvariant()] = $t }
    $folder = Split-Path -Parent $script:SavedSignInPath
    if (Test-Path -LiteralPath $folder) {
        foreach ($f in Get-ChildItem -LiteralPath $folder -Filter 'mg.authrecord*.json' -File) {
            try { $r = Get-Content -Raw -LiteralPath $f.FullName | ConvertFrom-Json } catch { continue }
            $id = "$($r.tenantId)".ToLowerInvariant()
            if ($id -notmatch '^[0-9a-f-]{36}$' -or $list.Contains($id)) { continue }
            $list[$id] = [pscustomobject]@{ TenantId = $id; Name = ''; Domain = ''; Account = "$($r.username)"; LastUsedUtc = '' }
        }
    }
    @($list.Values | ForEach-Object { ConvertTo-TenantItem $_ } | Sort-Object Label)
}

function Save-KnownTenant {
    param([string]$TenantId, [string]$Name, [string]$Domain, [string]$Account)
    $id = $TenantId.ToLowerInvariant()
    if ($id -notmatch '^[0-9a-f-]{36}$') { return }
    $clean = { param($v) (("$v" -replace '[\x00-\x1F]', '').Trim()) | ForEach-Object { if ($_.Length -gt 200) { $_.Substring(0, 200) } else { $_ } } }
    $all = @(Read-SavedTenantList)
    $old = @($all | Where-Object { "$($_.TenantId)".ToLowerInvariant() -eq $id })[0]
    if (-not $Name -and $old) { $Name = "$($old.Name)" }
    if (-not $Domain -and $old) { $Domain = "$($old.Domain)" }
    $rows = @($all | Where-Object { "$($_.TenantId)".ToLowerInvariant() -ne $id })
    $rows += [pscustomobject]@{ TenantId = $id; Name = (& $clean $Name); Domain = (& $clean $Domain); Account = (& $clean $Account); LastUsedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    $null = New-Item -ItemType Directory -Force -Path $script:DataRoot
    ConvertTo-Json -InputObject @($rows) -Depth 3 | Set-Content -LiteralPath (Get-TenantListPath) -Encoding utf8
}

# A tenant typed in Add tenant: its GUID or one of its domains.
function Test-TenantInput {
    param([string]$Value)
    $v = "$Value".Trim()
    if (-not $v) { return 'Enter the tenant id or one of its domains, such as contoso.onmicrosoft.com.' }
    $guid = [guid]::Empty
    if ([guid]::TryParse($v, [ref]$guid) -and $v -match '^[0-9a-fA-F-]{36}$') { return '' }
    if ($v.Length -le 253 -and $v -match '^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))+$') { return '' }
    'That is not a tenant id (a GUID) or a domain, such as contoso.onmicrosoft.com.'
}

# The command that opens the console again for another tenant: Start-Console.cmd where it is, so a failed sign-in stays on screen.
function Get-SwitchCommand {
    param([string]$Tenant, [switch]$AllowRun, [switch]$DeviceCode, [switch]$NoSavedResults, [string]$ScriptPath = $script:ScriptPath)
    if (Test-TenantInput $Tenant) { throw "Not a tenant: $Tenant" }
    $flags = @('-TenantId', $Tenant.Trim())
    if ($AllowRun) { $flags += '-AllowRun' }
    if ($DeviceCode) { $flags += '-DeviceCode' }
    if ($NoSavedResults) { $flags += '-NoSavedResults' }
    $launcher = Join-Path (Split-Path -Parent $ScriptPath) 'Start-Console.cmd'
    if (Test-Path -LiteralPath $launcher) { return [pscustomobject]@{ FilePath = $launcher; ArgumentList = ($flags -join ' ') } }
    [pscustomobject]@{ FilePath = (Get-Process -Id $PID).Path; ArgumentList = ((@('-NoProfile', '-STA', '-File', "`"$ScriptPath`"", '-Gui') + $flags) -join ' ') }
}

function Get-TenantInfo {
    $org = @((Invoke-Graph -Uri "$script:GraphV1/organization?`$select=id,displayName,verifiedDomains").value)[0]
    $domain = @($org.verifiedDomains | Where-Object isDefault)[0]
    [pscustomobject]@{ TenantId = "$($org.id)"; Name = "$($org.displayName)"; Domain = if ($domain) { "$($domain.name)" } else { '' } }
}

function Set-ConsoleTitle {
    $title = "Microsoft Perception Operation Console - $($script:TenantLabel)"
    if ($AllowRun) { $title += ' - Run mode' }
    $script:Ui.Window.Title = $title
}

function Update-TenantPicker {
    $script:TenantPickerBusy = $true
    try {
        $current = "$($script:ContextInfo.TenantId)".ToLowerInvariant()
        $items = @(Get-KnownTenants | Where-Object TenantId -NE $current)
        $mine = [pscustomobject]@{ Kind = 'tenant'; TenantId = $current; Label = $script:TenantLabel; Account = $script:ContextInfo.Account }
        $script:Ui.TenantPick.ItemsSource = @($mine) + $items + @([pscustomobject]@{ Kind = 'add'; TenantId = ''; Label = 'Add tenant...'; Account = '' })
        $script:Ui.TenantPick.SelectedIndex = 0
    } finally { $script:TenantPickerBusy = $false }
}

# The bar under the header stays until it is dismissed: the status line is overwritten as soon as data loads.
function Show-UpdateBar {
    param([string]$Text)
    $script:Ui.UpdateText.Text = $Text
    $script:Ui.UpdateBar.Visibility = 'Visible'
}

function Show-UpdateWindow {
    $win = New-ConsoleWindow $script:UpdateXaml
    $x = Get-NamedElements -Window $win -Xaml $script:UpdateXaml
    $win.Owner = $script:Ui.Window
    $win.Tag = $x
    $x.UpdateAuto.IsChecked = [bool](Get-ConsoleSetting)['AutoUpdate']
    $x.UpdateAuto.Add_Click({ param($s) $on = [bool]$s.IsChecked; Invoke-ConsoleAction 'Automatic updates' { Set-ConsoleSetting -Name 'AutoUpdate' -Value $on } })
    $x.UpdatePage.Add_Click({ Invoke-ConsoleAction 'Open on GitHub' { Open-Url $script:RepoUrl } })
    $x.UpdateClose.Add_Click({ param($s) [Windows.Window]::GetWindow($s).Close() })
    $x.UpdateInstall.Add_Click({ param($s) $w = [Windows.Window]::GetWindow($s); Invoke-ConsoleAction 'Update' { Start-ConsoleUpdate $w } })
    $block = Get-UpdateBlock
    if ($block) {
        $x.UpdateTitle.Text = 'This copy does not update itself'; $x.UpdateNote.Text = $block; $x.UpdateAuto.IsEnabled = $false
    } else {
        $x.UpdateTitle.Text = 'Looking for a newer version...'
        $x.UpdateNote.Text = 'Reading the latest version from GitHub. Nothing about the tenant is sent, and nothing is installed yet.'
        Start-ConsoleWork -Label 'latest version' -Command 'Get-UpdatePackage' -Arguments @{ ScriptPath = $script:ScriptPath } -Context $x -OnDone { param($out, $err, $c) Show-UpdatePackage -Elements $c -Package @($out)[-1] -Problem $err }
    }
    $win.Show()
}

function Show-UpdatePackage {
    param([hashtable]$Elements, [object]$Package, [string]$Problem)
    if ($Problem -or -not $Package) {
        $Elements.UpdateTitle.Text = 'The latest version could not be read'
        $Elements.UpdateNote.Text = $Problem
    } elseif (-not $Package.Changed) {
        $Elements.UpdateTitle.Text = 'This is the latest version'
        $Elements.UpdateNote.Text = "The latest version is from $($Package.Date)."
        $script:Ui.UpdateBar.Visibility = 'Collapsed'
    } else {
        $Elements['Package'] = $Package
        $Elements.UpdateTitle.Text = "A newer version is ready, from $($Package.Date)"
        $Elements.UpdateNote.Text = "It was downloaded from GitHub, where it passed its checks, and every file matches. $(@($Package.Changed).Count) files are replaced, including any you changed yourself; copies of the earlier ones are kept in $(Join-Path $script:DataRoot 'previous-version'). The console closes and opens again with the same sign-in and tenant."
        $Elements.UpdateNews.Text = if ($Package.News) { $Package.News } else { 'The changelog names no new entries.' }
        $Elements.UpdateInstall.IsEnabled = $true
    }
}

# Close the console so that its files can be replaced. The update itself happens after the window has gone.
function Start-ConsoleUpdate {
    param([object]$Window)
    $x = $Window.Tag
    if (Get-UnfinishedText) { $x.UpdateNote.Text = 'Wait until the evidence pack or the playbook start has finished, then select Update and restart again.'; return }
    $others = @(Get-OtherConsole)
    if ($others) { $x.UpdateNote.Text = "Close the other consoles opened from this folder first ($($others.Count) open), then select Update and restart again."; return }
    $script:PendingUpdate = $x.Package
    $script:Ui.Window.Close()
}

# Work that should not be cut off: a playbook start, which can create a billed session the console would then not list, and an
# evidence pack.
function Get-UnfinishedText {
    $labels = @($script:Work | ForEach-Object Label)
    if ($labels -contains $script:StartLabel) { return 'A playbook is being started. If the console closes now, the session can still be created and billed, and Runs will not list it.' }
    if ($labels -like 'evidence pack*') { return 'An evidence pack is being saved. If the console closes now, it stays incomplete.' }
    ''
}

function Show-AddTenantWindow {
    $win = New-ConsoleWindow $script:TenantXaml
    $x = Get-NamedElements -Window $win -Xaml $script:TenantXaml
    $win.Owner = $script:Ui.Window
    $win.Tag = $x
    $x.TenantOpen.Add_Click({
            param($s)
            $w = [Windows.Window]::GetWindow($s); $t = $w.Tag
            $problem = Test-TenantInput $t.TenantInput.Text
            if ($problem) { $t.TenantNote.Text = $problem; return }
            $w.DialogResult = $true
        })
    $x.TenantCancel.Add_Click({ param($s) [Windows.Window]::GetWindow($s).DialogResult = $false })
    $null = $x.TenantInput.Focus()
    if ($win.ShowDialog()) { "$($x.TenantInput.Text)".Trim() } else { '' }
}

function Select-ConsoleTenant {
    param([object]$Item)
    if (-not $Item -or $Item.TenantId -eq "$($script:ContextInfo.TenantId)".ToLowerInvariant()) { return }
    $target = if ($Item.Kind -eq 'add') { Show-AddTenantWindow } else { $Item.TenantId }
    if (-not $target) { Update-TenantPicker; return }
    $name = if ($Item.Kind -eq 'add') { $target } else { $Item.Label }
    $running = @($script:Work)
    $text = "Open the console for ${name}?`n`nThis window closes and the console opens again for that tenant. Sign in there if asked; a tenant signed in to before opens without asking."
    if (Get-UnfinishedText) { $text += "`n`n$(Get-UnfinishedText)" }
    if ($running) { $text += "`n`nThe work in progress here is stopped: $(@($running | ForEach-Object Label) -join ', ')." }
    if ([Windows.MessageBox]::Show($text, 'Switch tenant', 'YesNo', 'Question', 'No') -ne 'Yes') { Update-TenantPicker; return }
    $command = Get-SwitchCommand -Tenant $target -AllowRun:$AllowRun -DeviceCode:$DeviceCode -NoSavedResults:$NoSavedResults
    Write-ConsoleLog "Tenant: switching to $target"
    try { Start-Process -FilePath $command.FilePath -ArgumentList $command.ArgumentList } catch { Update-TenantPicker; throw }
    $script:CloseConfirmed = $true
    $script:Ui.Window.Close()
}

function Show-Console {
    param([object]$Context)
    if (-not $IsWindows) { throw 'The console needs Windows. Use -Collect or -Session on other systems.' }
    if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { throw 'The console needs a single-threaded apartment: start it with Start-Console.cmd, or pwsh -STA -File .\Perception-Operation-Console.ps1 -Gui.' }
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms
    Initialize-ToneConverter
    $script:ThemeChoice = Get-ThemeChoice
    Set-ConsoleTheme (Resolve-ConsoleTheme -Preference $script:ThemeChoice)
    if ($NoSavedResults) { Clear-ConsoleResult }
    $script:ContextInfo = [pscustomobject]@{ Account = [string]$Context.Account; TenantId = [string]$Context.TenantId }
    $script:GrantedScopes = @($Context.Scopes)
    $script:Data = @{}; $script:DataErrors = @{}; $script:SessionRows = @()
    $null = Get-GraphAccessToken

    $win = New-ConsoleWindow $script:MainXaml
    $script:Ui = Get-NamedElements -Window $win -Xaml $script:MainXaml
    $script:Ui['Window'] = $win
    $win.Dispatcher.Add_UnhandledException({
            param($s, $e)
            $e.Handled = $true
            Write-ConsoleLog "Error in the window: $($e.Exception.Message)"
            Set-ConsoleStatus "Something went wrong: $($e.Exception.Message)"
        })
    Enable-GridSorting $script:Ui
    $script:Ui.Account.Text = "$($Context.Account)"
    $script:Ui.Account.ToolTip = "$($Context.Account), tenant $($Context.TenantId)"
    $known = @(Get-KnownTenants | Where-Object TenantId -EQ "$($Context.TenantId)".ToLowerInvariant())
    $script:TenantLabel = if ($known) { $known[0].Label } else { "$($Context.TenantId)" }
    Set-ConsoleTitle
    Update-TenantPicker
    $script:Ui.TenantPick.Add_SelectionChanged({ if (-not $script:TenantPickerBusy -and $script:Ui.Window.IsLoaded) { Invoke-ConsoleAction 'Switch tenant' { Select-ConsoleTenant $script:Ui.TenantPick.SelectedItem } } })
    $script:Ui.NotCollected.ItemsSource = @($script:NotCollected | ForEach-Object { "- $_" })

    $script:Ui.NavHome.Add_Checked({ Select-ConsolePage 'Home' })
    $script:Ui.NavSessions.Add_Checked({ Select-ConsolePage 'Sessions'; if (Test-LiveDue) { Start-LiveLoad } })
    $script:Ui.NavCoverage.Add_Checked({ Select-ConsolePage 'Coverage' })
    $script:Ui.NavIncidents.Add_Checked({ Invoke-ConsoleAction 'Open Incidents' { Select-ConsolePage 'Incidents'; if ($script:IncidentData) { Start-ReportLoad } } })
    $script:Ui.IncidentCheck.Add_Click({ Invoke-ConsoleAction 'Check incidents' { Start-IncidentLoad } })
    $script:Ui.IncidentSearch.Add_TextChanged({ Invoke-ConsoleAction 'Search incidents' { Show-IncidentList } })
    $script:Ui.IncidentFilter.Add_SelectionChanged({ if ($script:Ui.Window.IsLoaded) { Invoke-ConsoleAction 'Filter incidents' { Show-IncidentList } } })
    $script:Ui.IncidentGrid.Add_SelectionChanged({ Invoke-ConsoleAction 'Select incident' {
                $r = $script:Ui.IncidentGrid.SelectedItem
                Show-IncidentDetail
                if ($r -and $r.AgentWork -eq 'Finished' -and -not $script:IncidentReports.ContainsKey($r.SessionId)) { Start-ReportLoad -SessionIds $r.SessionId }
            } })
    $script:Ui.IncidentOpen.Add_Click({ Invoke-ConsoleAction 'Open incident in Defender' { $r = $script:Ui.IncidentGrid.SelectedItem; if ($r) { Open-Url ($script:IncidentData.Incidents | Where-Object Id -EQ $r.IncidentId | Select-Object -First 1).Link } } })
    $script:Ui.IncidentSession.Add_Click({ Invoke-ConsoleAction 'Open incident session' { Open-IncidentSession } })
    $script:Ui.IncidentRun.Add_Click({ Invoke-ConsoleAction 'Investigate incident' { $r = $script:Ui.IncidentGrid.SelectedItem; if ($r) { Show-RunWindow -Key $script:InvestigateKey -Kind 'defenderIncidentId' -Value $r.IncidentId } } })
    $script:Ui.IncidentGrid.Add_MouseDoubleClick({ param($s, $e) if (-not (Test-RowClick $e.OriginalSource)) { return }; Invoke-ConsoleAction 'Open incident session' { Open-IncidentSession } })
    $script:Ui.IncidentExport.Add_Click({ Invoke-ConsoleAction 'Export incidents' { Save-GridRows -Rows (Get-GridRows $script:Ui.IncidentGrid) -Name 'perception-incidents.csv' } })
    Set-RowActions -Grid $script:Ui.IncidentGrid -Actions @(@('Its session', $script:Ui.IncidentSession), @('Open in Defender', $script:Ui.IncidentOpen), @('Investigate...', $script:Ui.IncidentRun))
    $script:Ui.NavAgents.Add_Checked({ Invoke-ConsoleAction 'Open Agents' { Select-ConsolePage 'Agents' } })
    $script:Ui.NavActivity.Add_Checked({ Invoke-ConsoleAction 'Open Activity' { Select-ConsolePage 'Activity' } })
    $script:Ui.NavChanges.Add_Checked({ Invoke-ConsoleAction 'Open Changes' { Select-ConsolePage 'Changes' } })
    $script:AgentRows = @()
    $script:AgentAccess = @()
    $script:AgentAccessTime = ''
    foreach ($page in 'Activity', 'Changes') {
        Initialize-QueryPage $page
        $script:Ui["${page}View"].Add_SelectionChanged({ param($s) if ($script:Ui.Window.IsLoaded) { Invoke-ConsoleAction 'Change view' { Show-QueryView ($s.Name -replace 'View$', '') } } })
        $script:Ui["${page}Agent"].Add_SelectionChanged({ param($s) if ($script:Ui.Window.IsLoaded) { Invoke-ConsoleAction 'Change agent' { Show-QueryView ($s.Name -replace 'Agent$', '') } } })
        $script:Ui["${page}Search"].Add_TextChanged({ param($s) Invoke-ConsoleAction 'Search' { Show-QueryViewRows ($s.Name -replace 'Search$', '') } })
        $script:Ui["${page}Export"].Add_Click({ param($s) $pg = $s.Name -replace 'Export$', ''; Invoke-ConsoleAction 'Export' { Save-GridRows -Rows (Get-GridRows $script:Ui["${pg}Grid"]) -Name ("{0}.csv" -f ("$($script:Ui["${pg}View"].SelectedItem)" -replace '\W+', '-').ToLowerInvariant()) } })
    }
    $script:Ui.ActivityCalls.Add_Click({ Invoke-ConsoleAction 'Tool calls' { Show-ToolCallWindow $script:Ui.ActivityGrid.SelectedItem } })
    $script:Ui.ActivityGrid.Add_MouseDoubleClick({ param($s, $e) if ((Test-ToolCallView) -and (Test-RowClick $e.OriginalSource)) { Invoke-ConsoleAction 'Tool calls' { Show-ToolCallWindow $script:Ui.ActivityGrid.SelectedItem } } })
    $script:Ui.ActivityClient.Add_Click({ Invoke-ConsoleAction 'Client details' { Show-ClientWindow $script:Ui.ActivityGrid.SelectedItem } })
    $script:Ui.ActivityGrid.Add_MouseDoubleClick({ param($s, $e) if ((Test-ClientView) -and (Test-RowClick $e.OriginalSource)) { Invoke-ConsoleAction 'Client details' { Show-ClientWindow $script:Ui.ActivityGrid.SelectedItem } } })
    $showButtons = {
        $script:Ui.ActivityCalls.Visibility = if (Test-ToolCallView) { 'Visible' } else { 'Collapsed' }
        $script:Ui.ActivityClient.Visibility = if (Test-ClientView) { 'Visible' } else { 'Collapsed' }
    }
    $script:Ui.ActivityView.Add_SelectionChanged($showButtons)
    & $showButtons
    Set-RowActions -Grid $script:Ui.SessionGrid -Actions @(@('Details...', $script:Ui.OpenSession), @('Open in Defender', $script:Ui.OpenDefender), @('Stop session', $script:Ui.SessionStop))
    if ($AllowRun) { $script:Ui.SessionStop.Visibility = 'Visible' }
    $script:Ui.SessionStop.Add_Click({ Invoke-ConsoleAction 'Stop session' { $r = $script:Ui.SessionGrid.SelectedItem; if ($r) { Start-SessionStop -SessionId $r.SessionId -What "Started $($r.Started) UTC. Agents: $($r.Agents)." } else { Set-ConsoleStatus 'Select a session first.' } } })
    Set-RowActions -Grid $script:Ui.AgentGrid -Actions @(@('Its sessions', $script:Ui.AgentSessions), @('Its activity', $script:Ui.AgentActivity), @('Its risks', $script:Ui.AgentRisks))
    Set-RowActions -Grid $script:Ui.PlaybookGrid -Actions @(@('Its sessions', $script:Ui.PlaybookSessions), @('Open in Defender', $script:Ui.PlaybookOpen), @('Run playbook...', $script:Ui.PlaybookRun))
    Set-RowActions -Grid $script:Ui.ActivityGrid -Actions @(@('Calls...', $script:Ui.ActivityCalls), @('Details...', $script:Ui.ActivityClient))
    $script:Ui.AgentSearch.Add_TextChanged({ Invoke-ConsoleAction 'Search agents' { Show-AgentList } })
    $script:Ui.AgentGrid.Add_SelectionChanged({ Invoke-ConsoleAction 'Select agent' { Show-AgentDetail } })
    $script:Ui.AgentActivity.Add_Click({ Invoke-ConsoleAction 'Agent activity' { Open-AgentActivity } })
    $script:Ui.AgentSessions.Add_Click({ Invoke-ConsoleAction 'Agent sessions' { Open-AgentSessions } })
    $script:Ui.AgentRisks.Add_Click({ Invoke-ConsoleAction 'Agent risks' { Open-AgentRisks } })
    $script:Ui.AgentAccessCheck.Add_Click({ Invoke-ConsoleAction 'Check access' { Start-AgentAccessCheck } })
    $script:Ui.AgentExport.Add_Click({ Invoke-ConsoleAction 'Export agents' { Save-GridRows -Rows (Get-GridRows $script:Ui.AgentGrid) -Name 'perception-agents.csv' } })
    Update-ThemeButton
    $script:Ui.ThemeButton.Add_Click({ param($s) $button = $s; Invoke-ConsoleAction 'Theme' { (New-ThemeMenu -Button $button).IsOpen = $true } })
    $win.Add_Activated({ Sync-SystemTheme })
    $script:Ui.Refresh.Add_Click({ Invoke-ConsoleAction 'Refresh' { Start-ConsoleRefresh; Start-CoverageCheck } })
    $script:Ui.Period.Add_SelectionChanged({ if ($script:Ui.Window.IsLoaded) { Invoke-ConsoleAction 'Change period' { Start-ConsoleRefresh } } })
    $script:Ui.PackPeriod.Add_Click({ Invoke-ConsoleAction 'Save evidence pack' { Start-PackWork -Mode 'Collect' } })
    $script:Ui.SessionSearch.Add_TextChanged({ Invoke-ConsoleAction 'Search sessions' { Show-SessionList } })
    $script:Ui.SessionInitiation.Add_SelectionChanged({ if ($script:Ui.Window.IsLoaded) { Show-SessionList } })
    $script:Ui.SessionGrid.Add_MouseDoubleClick({ param($s, $e) if (-not (Test-RowClick $e.OriginalSource)) { return }; Invoke-ConsoleAction 'Open session' { Show-SessionWindow $script:Ui.SessionGrid.SelectedItem } })
    $script:Ui.OpenSession.Add_Click({ Invoke-ConsoleAction 'Open session' { Show-SessionWindow $script:Ui.SessionGrid.SelectedItem } })
    $script:Ui.OpenDefender.Add_Click({ Invoke-ConsoleAction 'Open in Defender' { $r = $script:Ui.SessionGrid.SelectedItem; if ($r) { Open-Url "https://security.microsoft.com/perception/session/$($r.SessionId)" } } })
    $script:Ui.NavPlaybooks.Add_Checked({ Invoke-ConsoleAction 'Open Playbooks' { Select-ConsolePage 'Playbooks'; Show-PlaybookList } })
    $script:Ui.PlaybookLoad.Add_Click({ Invoke-ConsoleAction 'Load playbooks' { Start-PlaybookLoad } })
    $script:Ui.NavApprovals.Add_Checked({ Invoke-ConsoleAction 'Open Approvals' { Select-ConsolePage 'Approvals'; Show-ApprovalList; if ($null -eq $script:ApprovalRows) { Start-ApprovalLoad } } })
    $script:Ui.ApprovalCheck.Add_Click({ Invoke-ConsoleAction 'Check approvals' { Start-ApprovalLoad } })
    $script:Ui.ApprovalSearch.Add_TextChanged({ Invoke-ConsoleAction 'Search approvals' { Show-ApprovalList } })
    $script:Ui.ApprovalGrid.Add_SelectionChanged({ Invoke-ConsoleAction 'Show request' { Show-ApprovalDetail } })
    $script:Ui.ApprovalOpen.Add_Click({ Invoke-ConsoleAction 'Open in Defender' { $r = $script:Ui.ApprovalGrid.SelectedItem; if ($r) { Open-Url "https://security.microsoft.com/perception/session/$($r.SessionId)" } else { Set-ConsoleStatus 'Select a request first.' } } })
    $script:Ui.ApprovalSession.Add_Click({ Invoke-ConsoleAction 'Open session' { $r = $script:Ui.ApprovalGrid.SelectedItem; if ($r) { Show-SessionWindow (Get-CallSessionRow ([pscustomobject]@{ SessionId = $r.SessionId; Started = ''; AgentName = $r.Agent })) } else { Set-ConsoleStatus 'Select a request first.' } } })
    $script:Ui.ApprovalGrid.Add_MouseDoubleClick({ param($s, $e) if (-not (Test-RowClick $e.OriginalSource)) { return }; Invoke-ConsoleAction 'Open in Defender' { $r = $script:Ui.ApprovalGrid.SelectedItem; if ($r) { Open-Url "https://security.microsoft.com/perception/session/$($r.SessionId)" } } })
    $script:Ui.ApprovalExport.Add_Click({ Invoke-ConsoleAction 'Export approvals' { Save-GridRows -Rows (Get-GridRows $script:Ui.ApprovalGrid) -Name 'perception-waiting-requests.csv' } })
    Set-RowActions -Grid $script:Ui.ApprovalGrid -Actions @(@('Open in Defender', $script:Ui.ApprovalOpen), @('Details...', $script:Ui.ApprovalSession))
    if ($AllowRun) {
        $script:Ui.PlaybookRun.Visibility = 'Visible'
        $script:Ui.IncidentRun.Visibility = 'Visible'
        $script:Ui.RunModeBadge.Visibility = 'Visible'
        $script:Ui.PlaybookRun.Add_Click({ Invoke-ConsoleAction 'Run playbook' { Show-RunWindow -Key "$($script:Ui.PlaybookGrid.SelectedItem.PlaybookKey)" } })
        Write-ConsoleLog 'Run mode is on'
    }
    $script:Ui.SessionPlaybooks.Add_Click({ Invoke-ConsoleAction 'Load playbooks' { Start-PlaybookLoad } })
    $script:Ui.PlaybookSearch.Add_TextChanged({ Invoke-ConsoleAction 'Search playbooks' { Show-PlaybookList } })
    $script:Ui.PlaybookSessions.Add_Click({ Invoke-ConsoleAction 'Playbook sessions' { Open-PlaybookSessions } })
    $script:Ui.PlaybookOpen.Add_Click({ Invoke-ConsoleAction 'Open playbook in Defender' { $r = $script:Ui.PlaybookGrid.SelectedItem; if ($r -and $r.PortalLink) { Open-Url $r.PortalLink } } })
    $script:Ui.PlaybookExport.Add_Click({ Invoke-ConsoleAction 'Export playbooks' { Save-GridRows -Rows (Get-GridRows $script:Ui.PlaybookGrid) -Name 'perception-playbooks.csv' } })
    $script:Runs = @(Read-RunList -TenantId "$($Context.TenantId)".ToLowerInvariant())
    $script:RunPollBusy = $false
    $script:Ui.RunsButton.Add_Click({ Invoke-ConsoleAction 'Runs' { Show-RunsWindow } })
    Update-RunsView
    $runTimer = New-Object Windows.Threading.DispatcherTimer
    $runTimer.Interval = [TimeSpan]::FromSeconds(30)
    $runTimer.Add_Tick({ Start-RunPoll; if (Test-LiveDue) { Start-LiveLoad } })
    $runTimer.Start()
    $script:Ui.ExportSessions.Add_Click({ Invoke-ConsoleAction 'Export sessions' { Save-GridRows -Rows (Get-GridRows $script:Ui.SessionGrid) -Name 'perception-sessions.csv' } })

    $timer = New-Object Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(400)
    $timer.Add_Tick({ Update-ConsoleWork })
    $timer.Start()
    $win.Add_Loaded({
            # First, so the tenant's name does not wait behind the hunting queries.
            Start-ConsoleWork -Label 'tenant name' -Command 'Get-TenantInfo' -OnDone {
                param($out, $err)
                $info = @($out)[0]
                if ($err -or -not $info -or $info.TenantId -ne $script:ContextInfo.TenantId) { Save-KnownTenant -TenantId $script:ContextInfo.TenantId -Account $script:ContextInfo.Account; return }
                Save-KnownTenant -TenantId $info.TenantId -Name $info.Name -Domain $info.Domain -Account $script:ContextInfo.Account
                $script:TenantLabel = (ConvertTo-TenantItem $info).Label
                Set-ConsoleTitle
                Update-TenantPicker
            }
            Start-ConsoleRefresh; Start-CoverageCheck
            Start-RunPoll
        })
    $win.Add_Closed({ if ($script:Tray) { $script:Tray.Visible = $false; $script:Tray.Dispose(); $script:Tray = $null } })
    $script:CloseConfirmed = $false
    $win.Add_Closing({
            param($s, $e)
            $text = Get-UnfinishedText
            if ($text -and -not $script:CloseConfirmed -and [Windows.MessageBox]::Show("$text`n`nClose anyway?", 'Microsoft Perception Operation Console', 'YesNo', 'Warning', 'No') -ne 'Yes') { $e.Cancel = $true }
        })
    # Not waited for: work that waits for a browser sign-in would hold the console open for minutes.
    $win.Add_Closed({ foreach ($w in $script:Work.ToArray()) { try { $w.Job.StopJobAsync() } catch { Write-Verbose $_.Exception.Message } } })
    $script:Ui.UpdateButton.Add_Click({ Invoke-ConsoleAction 'Updates' { Show-UpdateWindow } })
    $script:Ui.UpdateOpen.Add_Click({ Invoke-ConsoleAction 'Updates' { Show-UpdateWindow } })
    $script:Ui.UpdateDismiss.Add_Click({ $script:Ui.UpdateBar.Visibility = 'Collapsed' })
    if ($script:UpdateAvailable) { Show-UpdateBar 'A newer version of this console is available.' }
    elseif ($script:UpdatedTo) { $script:Ui.UpdateOpen.Visibility = 'Collapsed'; $script:Ui.UpdateDismiss.Content = 'OK'; Show-UpdateBar "This console was updated to the version of $script:UpdatedTo. CHANGELOG.md in its folder says what changed." }
    # A console left open for days also hears about a newer version.
    $updateTimer = New-Object Windows.Threading.DispatcherTimer
    $updateTimer.Interval = [TimeSpan]::FromHours(4)
    $updateTimer.Add_Tick({ Start-ConsoleWork -Label 'update check' -Command 'Test-UpdateAvailable' -Arguments @{ ScriptPath = $script:ScriptPath } -OnDone {
                param($out) if (@($out)[-1] -eq $true) { $script:Ui.UpdateOpen.Visibility = 'Visible'; $script:Ui.UpdateDismiss.Content = 'Not now'; Show-UpdateBar 'A newer version of this console is available.' } } })
    $updateTimer.Start()
    $null = $win.ShowDialog()
    $timer.Stop()
    $updateTimer.Stop()
    $runTimer.Stop()
}

if ($script:LoadOnly) { return }

# ---------------------------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------------------------
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Host 'Installing Microsoft.Graph.Authentication 2.39.0 (CurrentUser)...' -ForegroundColor Yellow
    Install-Module Microsoft.Graph.Authentication -RequiredVersion 2.39.0 -Repository PSGallery -Scope CurrentUser
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

if (-not $ClientId -and $env:PERCEPTION_AUDIT_CLIENT_ID) { $ClientId = $env:PERCEPTION_AUDIT_CLIENT_ID }
if (-not $TenantId -and $env:PERCEPTION_AUDIT_TENANT_ID) { $TenantId = $env:PERCEPTION_AUDIT_TENANT_ID }
if ($PSCmdlet.ParameterSetName -eq 'Collect' -and -not $AuditDays) { $AuditDays = $Days }
if ($RateCard) { $null = Read-RateCard $RateCard }
$Skip = Resolve-SkipList $Skip

$script:UpdateAvailable = Test-UpdateAvailable
$script:PendingUpdate = $null
$script:UpdatedTo = if ("$env:PERCEPTION_UPDATED" -match '^\d{4}-\d\d-\d\d$') { $env:PERCEPTION_UPDATED } else { '' }
if ($Gui -and $script:UpdateAvailable -and (Invoke-AutomaticUpdate -Parameters $PSBoundParameters)) { return }
# Consoles opened from this one, for another tenant, were not just updated.
$env:PERCEPTION_UPDATED = $null
if ($script:UpdateAvailable) { Write-Host "This copy is not the latest version of the tool. Get the latest: $script:LatestPage" -ForegroundColor Yellow }

$mode = $PSCmdlet.ParameterSetName
$scopes = Get-RequiredScope -Mode $mode -Skip $Skip -IncludeAudit:($mode -eq 'Collect') -AllowRun:$AllowRun
$connect = New-ConnectSettings -Scopes $scopes -Tenant $TenantId -Client $ClientId -SignIn:($mode -eq 'SignIn')
try { Connect-GraphSession -Connect $connect -DeviceCode:$DeviceCode -Fresh:($mode -eq 'SignIn') }
catch {
    $optional = @($scopes | Where-Object { $script:OptionalScopes -contains $_ })
    if (-not (Test-ConsentRefusal $_.Exception.Message) -or -not $optional -or $ClientId) { throw }
    Write-Host ("Sign-in needs administrator approval for a permission. Signing in again without {0}; the sources that need it are skipped." -f ($optional -join ', ')) -ForegroundColor Yellow
    $scopes = @($scopes | Where-Object { $optional -notcontains $_ })
    $connect = New-ConnectSettings -Scopes $scopes -Tenant $TenantId -Client $ClientId -SignIn:($mode -eq 'SignIn')
    Connect-GraphSession -Connect $connect -DeviceCode:$DeviceCode -Fresh:($mode -eq 'SignIn')
}
$context = Get-MgContext
if ($mode -eq 'Gui') {
    $script:MissingScopes = Get-MissingScope -Requested (Get-RequiredScope -Mode 'SignIn' -AllowRun:$AllowRun) -Granted @($context.Scopes)
    Show-Console -Context $context
    if ($script:PendingUpdate) {
        # The tenant is named, because the saved sign-in can belong to another one by now.
        $again = @{ TenantId = "$($context.TenantId)" }
        foreach ($k in $PSBoundParameters.Keys) { if ($k -ne 'TenantId') { $again[$k] = $PSBoundParameters[$k] } }
        try { Complete-ConsoleUpdate -Package $script:PendingUpdate -Parameters $again }
        catch { [Windows.MessageBox]::Show("$($_.Exception.Message)`n`nStart the console again to go on with the version you have.", 'Microsoft Perception Operation Console', 'OK', 'Warning') | Out-Null }
    }
    return
}
$script:MissingScopes = Get-MissingScope -Requested (Get-RequiredScope -Mode $mode -Skip $Skip -IncludeAudit:($mode -eq 'Collect')) -Granted @($context.Scopes)
Write-Host "Signed in as $($context.Account) to tenant $($context.TenantId)" -ForegroundColor DarkGray
if ($script:MissingScopes) { Write-Host ("Not consented, so the sources that need them are skipped: {0}" -f ($script:MissingScopes -join ', ')) -ForegroundColor Yellow }
if (-not $TenantId) { Write-Host 'No -TenantId was given, so this is the tenant of the saved sign-in. Pass -TenantId to collect from another tenant.' -ForegroundColor DarkGray }
if ($mode -eq 'SignIn') { Clear-SignInCache; Write-Host 'Signed in. Later runs reuse this sign-in.' -ForegroundColor Green; return }

$runStarted = Get-Date
$stamp = '{0:yyyyMMdd-HHmmss}' -f $runStarted
if ($mode -eq 'Session') {
    $script:PackDir = New-PackFolder -Requested $OutDir -Name "session-$Session-$stamp"
    Write-Host "Collecting session $Session" -ForegroundColor Cyan
    if ($Transcript) {
        Write-Host 'Signing in for the session transcript: a browser page opens.' -ForegroundColor DarkGray
        try { $null = Get-PerceptionMcpToken -Tenant $context.TenantId -Client $(if ($ClientId) { $ClientId } else { $script:GraphCliClientId }) -LoginHint $context.Account }
        catch { Write-Source -Source 'Perception MCP: transcript' -File '' -Rows @() -Started (Get-Date) -Request 'Perception MCP server: list_agent_runs, get_agent_run_messages' -ErrorText "$($_.Exception.Message)" -Status 'skipped' }
    }
    Invoke-SessionCollect -SessionId $Session -WithTranscript:($Transcript -and $script:McpToken)
    Complete-Pack -Mode 'Session' -Parameters @{ SessionId = $Session; Skip = @($Skip); Transcript = [bool]$Transcript; DownloadOutputs = (-not $NoOutputs -and $Skip -notcontains 'Sessions') } -Started $runStarted -Note $(if ($Transcript) { '' } else { 'Add -Transcript for the agents'' messages, tool requests and approvals.' })
} else {
    $script:PackDir = New-PackFolder -Requested $OutDir -Name "collect-$stamp"
    Write-Host ("Collecting {0} days of Perception evidence{1}" -f $Days, $(if ($AgentName) { " for $AgentName" })) -ForegroundColor Cyan
    $agentCount = Invoke-Collect
    Complete-Pack -Mode 'Collect' -Parameters @{ Days = $Days; AuditDays = $AuditDays; AgentName = $AgentName; Skip = @($Skip); DownloadOutputs = [bool]$DownloadOutputs; IncludeToolRunsFromAudit = [bool]$IncludeToolRunsFromAudit; RateCard = $(if ($RateCard) { Split-Path -Leaf $RateCard } else { '' }) } -Started $runStarted -Note "Agents: $agentCount."
}
