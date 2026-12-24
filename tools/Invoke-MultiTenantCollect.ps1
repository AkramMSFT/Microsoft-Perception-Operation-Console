<#
.SYNOPSIS
  Collects Perception evidence from several tenants and merges the packs into one cross-tenant view.

.DESCRIPTION
  Perception runs inside one tenant, and so does every evidence pack. This script runs the console's -Collect once per
  tenant, each with that tenant's own sign-in, and then merges the packs: every CSV of the same name becomes one file with
  Tenant and TenantId as its first columns.

  The merged folder holds:
    tenants.csv          one row per tenant: who collected, when, sources ok/failed/skipped, sessions, agents, and whether
                         every file still matches the SHA-256 in its pack's manifest
    tenant-sources.csv   every tenant's _summary.csv, so a failed or skipped source shows next to its tenant
    <source>.csv         each source, all tenants together
    manifest.json        the tenants, each pack's manifest SHA-256, and a SHA-256 of every merged file
  The tenant packs are kept unchanged under packs/.

  -Pack merges packs that were collected elsewhere, for example by each tenant's own administrator, without signing in
  anywhere. Read-only in every tenant: it starts nothing and changes nothing.

.PARAMETER TenantId
  The tenants to collect from, as domains or GUIDs.
.PARAMETER TenantList
  A CSV with a TenantId column and an optional Name column; Name labels the tenant in the merged files. Lines whose
  TenantId starts with # are ignored. With -Pack, names are matched to each pack's tenant GUID.
.PARAMETER Pack
  Merge these existing evidence packs (folders or .zip files) instead of collecting.
.PARAMETER Days
  Days of evidence to collect in each tenant (1 to 30).
.PARAMETER Skip
  Sources to skip in every tenant, as for the console's -Skip.
.PARAMETER DeviceCode
  Sign in to each tenant with a device code instead of a window.
.PARAMETER OutDir
  Where to write. By default a new folder under the console's packs folder.
.PARAMETER Zip
  Also zip the merged folder.
.EXAMPLE
  ./tools/Invoke-MultiTenantCollect.ps1 -TenantList ./tenants.csv -Days 7
.EXAMPLE
  ./tools/Invoke-MultiTenantCollect.ps1 -TenantId contoso.onmicrosoft.com, fabrikam.onmicrosoft.com -DeviceCode
.EXAMPLE
  ./tools/Invoke-MultiTenantCollect.ps1 -Pack .\packs\contoso.zip, .\packs\fabrikam -TenantList ./tenants.csv
#>
[CmdletBinding(DefaultParameterSetName = 'Collect')]
param(
    [Parameter(ParameterSetName = 'Collect')]
    [string[]]$TenantId,
    [string]$TenantList,
    [Parameter(ParameterSetName = 'Merge', Mandatory)]
    [string[]]$Pack,
    [Parameter(ParameterSetName = 'Collect')]
    [ValidateRange(1, 30)][int]$Days = 7,
    [Parameter(ParameterSetName = 'Collect')]
    [string[]]$Skip,
    [Parameter(ParameterSetName = 'Collect')]
    [switch]$DeviceCode,
    [string]$OutDir,
    [switch]$Zip
)

$ErrorActionPreference = 'Stop'
[cultureinfo]::CurrentCulture = [cultureinfo]::InvariantCulture
$script:Console = Join-Path (Split-Path $PSScriptRoot -Parent) 'Perception-Operation-Console.ps1'
$script:DataRoot = Join-Path $(if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME '.local/share' }) 'Perception-Operation-Console'
$oldDataRoot = Join-Path (Split-Path -Parent $script:DataRoot) 'Perception-Audit-Console'
if ((Test-Path -LiteralPath $oldDataRoot) -and -not (Test-Path -LiteralPath $script:DataRoot)) {
    try { Move-Item -LiteralPath $oldDataRoot -Destination $script:DataRoot -ErrorAction Stop } catch { Write-Verbose $_.Exception.Message }
}

# A tenant label or other text that a spreadsheet could read as a formula is written as text.
function Protect-Cell {
    param([object]$Value)
    if ($Value -is [string] -and $Value -match '^[=+\-@\t\r]' -and $Value -notmatch '^-?\d+(\.\d+)?$') { return "'$Value" }
    $Value
}

function Read-TenantList {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "No tenant list at $Path." }
    $rows = @(Import-Csv -LiteralPath $Path)
    if ($rows.Count -and -not $rows[0].PSObject.Properties['TenantId']) { throw "$Path needs a TenantId column." }
    @($rows | Where-Object { $_.TenantId -and -not $_.TenantId.Trim().StartsWith('#') } | ForEach-Object {
            $id = $_.TenantId.Trim()
            $name = if ($_.PSObject.Properties['Name'] -and "$($_.Name)".Trim()) { "$($_.Name)".Trim() } else { $id }
            [pscustomobject]@{ TenantId = $id; Name = $name }
        })
}

# Tenant ids become folder names, so anything outside letters, digits, dot, dash and underscore is replaced.
function Get-SafeName {
    param([string]$Name)
    $safe = ($Name -replace '[^A-Za-z0-9._-]', '_').Trim('.')
    if (-not $safe) { $safe = 'tenant' }
    $safe
}

function Get-UniqueTenant {
    param([object[]]$Tenants)
    $seen = @{}
    foreach ($t in $Tenants) {
        if ($t.TenantId -notmatch '^[A-Za-z0-9.-]{3,253}$') { throw "Not a tenant domain or GUID: $($t.TenantId)" }
        $key = $t.TenantId.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $t
    }
}

function Get-ChildArgument {
    param([string]$Tenant, [int]$Days, [string[]]$Skip, [string]$Folder, [switch]$DeviceCode)
    $list = @('-NoProfile', '-File', $script:Console, '-Collect', '-TenantId', $Tenant, '-Days', "$Days", '-OutDir', $Folder)
    $names = @($Skip | ForEach-Object { $_ -split '\s*[,;]\s*' } | Where-Object { $_ })
    if ($names) { $list += @('-Skip', ($names -join ',')) }
    if ($DeviceCode) { $list += '-DeviceCode' }
    $list
}

# Checks every file in a pack against the SHA-256 its manifest recorded when it was collected.
function Test-PackIntegrity {
    param([string]$Folder, [object]$Manifest)
    $changed = foreach ($f in @($Manifest.files)) {
        $path = Join-Path $Folder $f.Path
        if (-not (Test-Path -LiteralPath $path)) { $f.Path; continue }
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $f.Sha256) { $f.Path }
    }
    $changed = @($changed)
    if ($changed.Count) { "Changed or missing: $($changed -join ', ')" } else { 'Verified' }
}

function Read-Pack {
    param([string]$Folder, [string]$Name)
    $manifestPath = Join-Path $Folder 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath)) {
        return [pscustomobject]@{ Name = $Name; Folder = $Folder; Manifest = $null; Error = 'No manifest.json: the collection did not finish.' }
    }
    [pscustomobject]@{ Name = $Name; Folder = $Folder; Manifest = (Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json); Error = '' }
}

function Get-CsvRowCount {
    param([string]$Folder, [string]$File)
    $path = Join-Path $Folder $File
    if (Test-Path -LiteralPath $path) { @(Import-Csv -LiteralPath $path).Count } else { 0 }
}

# One row per tenant for tenants.csv.
function ConvertTo-TenantRow {
    param([object]$Pack)
    $m = $Pack.Manifest
    if (-not $m) {
        return [pscustomobject]@{ Tenant = $Pack.Name; TenantId = ''; Account = ''; CollectedUtc = ''; Days = ''; SourcesOk = 0; SourcesPartial = 0; SourcesFailed = 0; SourcesSkipped = 0; Sessions = 0; Agents = 0; Integrity = ''; Error = $Pack.Error }
    }
    $sources = @($m.sources)
    [pscustomobject]@{
        Tenant         = $Pack.Name
        TenantId       = [string]$m.tenantId
        Account        = [string]$m.account
        CollectedUtc   = if ($m.finishedUtc -is [datetime]) { $m.finishedUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { [string]$m.finishedUtc }
        Days           = if ($m.parameters -and $m.parameters.PSObject.Properties['Days']) { $m.parameters.Days } else { '' }
        SourcesOk      = @($sources | Where-Object Status -In 'ok', 'estimate').Count
        SourcesPartial = @($sources | Where-Object Status -EQ 'partial').Count
        SourcesFailed  = @($sources | Where-Object Status -EQ 'failed').Count
        SourcesSkipped = @($sources | Where-Object Status -EQ 'skipped').Count
        Sessions       = Get-CsvRowCount -Folder $Pack.Folder -File 'perception-sessions.csv'
        Agents         = Get-CsvRowCount -Folder $Pack.Folder -File 'hunting-perception-agent-inventory.csv'
        Integrity      = Test-PackIntegrity -Folder $Pack.Folder -Manifest $m
        Error          = $Pack.Error
    }
}

# Each CSV of the same name across the packs becomes one file, Tenant and TenantId first, with every column any tenant had.
function Merge-PackCsv {
    param([object[]]$Packs, [string]$OutDir)
    $good = @($Packs | Where-Object Manifest)
    $files = @($good | ForEach-Object { Get-ChildItem -LiteralPath $_.Folder -Filter '*.csv' -File | Select-Object -ExpandProperty Name } | Sort-Object -Unique)
    foreach ($file in $files) {
        $columns = [Collections.Generic.List[string]]::new()
        $rows = [Collections.Generic.List[object]]::new()
        foreach ($p in $good) {
            $path = Join-Path $p.Folder $file
            if (-not (Test-Path -LiteralPath $path)) { continue }
            foreach ($r in @(Import-Csv -LiteralPath $path)) {
                foreach ($c in $r.PSObject.Properties.Name) { if (-not $columns.Contains($c)) { $columns.Add($c) } }
                $r | Add-Member -NotePropertyName '__Tenant' -NotePropertyValue (Protect-Cell $p.Name)
                $r | Add-Member -NotePropertyName '__TenantId' -NotePropertyValue ([string]$p.Manifest.tenantId)
                $rows.Add($r)
            }
        }
        $target = if ($file -eq '_summary.csv') { 'tenant-sources.csv' } else { $file }
        $select = @(@{ n = 'Tenant'; e = { $_.__Tenant } }, @{ n = 'TenantId'; e = { $_.__TenantId } }) + @($columns | Where-Object { $_ -notin 'Tenant', 'TenantId' })
        if ($rows.Count) { $rows | Select-Object -Property $select | Export-Csv -LiteralPath (Join-Path $OutDir $target) -Encoding utf8 }
    }
}

function Get-FileList {
    param([string]$Folder, [string[]]$Exclude)
    $root = (Resolve-Path -LiteralPath $Folder).Path.TrimEnd('\', '/').Length + 1
    Get-ChildItem -LiteralPath $Folder -File | Where-Object { $Exclude -notcontains $_.Name } | Sort-Object Name | ForEach-Object {
        [pscustomobject]@{ Path = $_.FullName.Substring($root); Bytes = $_.Length; Sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
    }
}

function Merge-TenantPacks {
    param([object[]]$Packs, [string]$OutDir)
    $null = New-Item -ItemType Directory -Force -Path $OutDir
    $tenantRows = @($Packs | ForEach-Object { ConvertTo-TenantRow $_ })
    $tenantRows | ForEach-Object { $_.Tenant = Protect-Cell $_.Tenant; $_ } | Export-Csv -LiteralPath (Join-Path $OutDir 'tenants.csv') -Encoding utf8
    Merge-PackCsv -Packs $Packs -OutDir $OutDir
    $manifest = [ordered]@{
        tool       = 'Microsoft Perception Operation Console'
        mode       = 'MultiTenant'
        createdUtc = (Get-Date).ToUniversalTime().ToString('o')
        tenants    = @($Packs | ForEach-Object {
                $mp = Join-Path $_.Folder 'manifest.json'
                [ordered]@{
                    name           = $_.Name
                    tenantId       = if ($_.Manifest) { [string]$_.Manifest.tenantId } else { '' }
                    pack           = $_.Folder
                    manifestSha256 = if (Test-Path -LiteralPath $mp) { (Get-FileHash -LiteralPath $mp -Algorithm SHA256).Hash.ToLowerInvariant() } else { '' }
                    error          = $_.Error
                }
            })
        files      = @(Get-FileList -Folder $OutDir -Exclude 'manifest.json')
    }
    $manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $OutDir 'manifest.json') -Encoding utf8
    $tenantRows
}

# Packs given with -Pack: a .zip is expanded under the output folder first; names come from the tenant list when it has the GUID.
function Resolve-PackInput {
    param([string[]]$Paths, [object[]]$Names, [string]$WorkDir)
    $i = 0
    foreach ($p in $Paths) {
        $i++
        if (-not (Test-Path -LiteralPath $p)) { throw "No pack at $p." }
        $full = (Resolve-Path -LiteralPath $p).Path
        $folder = $full
        if ($full -match '\.zip$') {
            $folder = Join-Path $WorkDir ('{0:00}-{1}' -f $i, (Get-SafeName ([IO.Path]::GetFileNameWithoutExtension($full))))
            Expand-Archive -LiteralPath $full -DestinationPath $folder -Force
        }
        $tenantPack = Read-Pack -Folder $folder -Name (Split-Path $full -Leaf)
        if ($tenantPack.Manifest) {
            $id = [string]$tenantPack.Manifest.tenantId
            $match = @($Names | Where-Object { $_.TenantId -eq $id })
            $tenantPack.Name = if ($match) { $match[0].Name } elseif ($id) { $id } else { $tenantPack.Name }
        }
        $tenantPack
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }

# ---------------------------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------------------------
$names = if ($TenantList) { @(Read-TenantList $TenantList) } else { @() }
$root = if ($OutDir) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir) } else { Join-Path (Join-Path $script:DataRoot 'packs') ('multi-tenant-{0:yyyyMMdd-HHmmss}' -f (Get-Date)) }
$null = New-Item -ItemType Directory -Force -Path $root
$packRoot = Join-Path $root 'packs'
# Files of an earlier run would be merged as if this run had collected them.
foreach ($used in @($packRoot, (Join-Path $root 'merged') | Where-Object { (Test-Path -LiteralPath $_) -and (Get-ChildItem -LiteralPath $_ -Force | Select-Object -First 1) })) {
    throw "$used is not empty. Choose a new or empty folder with -OutDir."
}

if ($PSCmdlet.ParameterSetName -eq 'Merge') {
    $packs = @(Resolve-PackInput -Paths $Pack -Names $names -WorkDir $packRoot)
} else {
    $tenants = @($TenantId | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ TenantId = $_.Trim(); Name = $_.Trim() } }) + $names
    $tenants = @(Get-UniqueTenant $tenants)
    if (-not $tenants) { throw 'Give the tenants with -TenantId or -TenantList, or merge existing packs with -Pack.' }
    $pwsh = (Get-Process -Id $PID).Path
    $number = 0
    $packs = foreach ($t in $tenants) {
        $number++
        # Numbered, because two names can become the same folder name.
        $folder = Join-Path $packRoot ('{0:00}-{1}' -f $number, (Get-SafeName $t.Name))
        Write-Host ''
        Write-Host ("[{0}] Collecting {1} days. Sign in to this tenant when asked." -f $t.Name, $Days) -ForegroundColor Cyan
        # Shown as it runs, not captured: the sign-in prompt and the progress of each source come from here.
        & $pwsh @(Get-ChildArgument -Tenant $t.TenantId -Days $Days -Skip $Skip -Folder $folder -DeviceCode:$DeviceCode) | Out-Host
        $tenantPack = Read-Pack -Folder $folder -Name $t.Name
        if ($LASTEXITCODE -and -not $tenantPack.Error) { $tenantPack.Error = "The collection ended with exit code $LASTEXITCODE." }
        if ($tenantPack.Error) { Write-Host "[$($t.Name)] $($tenantPack.Error)" -ForegroundColor Red }
        $tenantPack
    }
    $packs = @($packs)
}

$merged = Join-Path $root 'merged'
$rows = Merge-TenantPacks -Packs $packs -OutDir $merged
Write-Host ''
$rows | Format-Table Tenant, SourcesOk, SourcesPartial, SourcesFailed, SourcesSkipped, Sessions, Agents, Integrity, Error -AutoSize | Out-Host
$result = $merged
if ($Zip) {
    $result = "$merged.zip"
    Compress-Archive -Path (Join-Path $merged '*') -DestinationPath $result -Force
}
Write-Host "Merged view: $result" -ForegroundColor Cyan
Write-Host 'The packs hold tenant data from every tenant. Keep them where your evidence handling rules allow.' -ForegroundColor DarkGray
if (@($rows | Where-Object Error).Count) { exit 1 }
