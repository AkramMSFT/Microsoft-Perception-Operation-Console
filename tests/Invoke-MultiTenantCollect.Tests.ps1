BeforeAll {
    . (Join-Path $PSScriptRoot '..\tools\Invoke-MultiTenantCollect.ps1')

    # A pack as the console writes it: CSVs, _summary.csv, and a manifest with each file's SHA-256.
    function New-TestPack {
        param([string]$Folder, [string]$Tenant, [hashtable]$Files, [object[]]$Sources)
        $null = New-Item -ItemType Directory -Force -Path $Folder
        foreach ($name in $Files.Keys) { $Files[$name] | Export-Csv -LiteralPath (Join-Path $Folder $name) -Encoding utf8 }
        $Sources | Export-Csv -LiteralPath (Join-Path $Folder '_summary.csv') -Encoding utf8
        $list = Get-ChildItem -LiteralPath $Folder -File | ForEach-Object { [ordered]@{ Path = $_.Name; Bytes = $_.Length; Sha256 = (Get-FileHash -LiteralPath $_.FullName).Hash.ToLowerInvariant() } }
        [ordered]@{ tenantId = $Tenant; account = 'auditor@contoso.com'; finishedUtc = '2026-12-01T00:00:00Z'; parameters = @{ Days = 7 }; sources = @($Sources); files = @($list) } |
            ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $Folder 'manifest.json') -Encoding utf8
    }

    $script:A = Join-Path $TestDrive 'a'
    $script:B = Join-Path $TestDrive 'b'
    New-TestPack -Folder $script:A -Tenant '11111111-1111-1111-1111-111111111111' -Files @{
        'perception-sessions.csv'                = @([pscustomobject]@{ SessionId = 's1'; Status = 'completed' }, [pscustomobject]@{ SessionId = 's2'; Status = 'running' })
        'hunting-perception-agent-inventory.csv' = @([pscustomobject]@{ AgentName = 'Triage' })
    } -Sources @([pscustomobject]@{ Source = 'Sessions'; Status = 'ok' }, [pscustomobject]@{ Source = 'Audit'; Status = 'failed' })
    New-TestPack -Folder $script:B -Tenant '22222222-2222-2222-2222-222222222222' -Files @{
        'perception-sessions.csv' = @([pscustomobject]@{ SessionId = 's3'; Status = 'completed'; Playbook = 'investigate-incident' })
    } -Sources @([pscustomobject]@{ Source = 'Sessions'; Status = 'ok' }, [pscustomobject]@{ Source = 'Audit'; Status = 'skipped' })
}

Describe 'Tenant list' {
    It 'reads names, falls back to the id, and ignores commented lines' {
        $path = Join-Path $TestDrive 'tenants.csv'
        "TenantId,Name`ncontoso.onmicrosoft.com,Contoso`n#fabrikam.onmicrosoft.com,Fabrikam`nnorthwind.onmicrosoft.com," | Set-Content -LiteralPath $path
        $r = @(Read-TenantList $path)
        $r.Count | Should -Be 2
        $r[0].Name | Should -Be 'Contoso'
        $r[1].Name | Should -Be 'northwind.onmicrosoft.com'
    }
    It 'needs a TenantId column' {
        $path = Join-Path $TestDrive 'bad.csv'
        "Tenant`ncontoso.onmicrosoft.com" | Set-Content -LiteralPath $path
        { Read-TenantList $path } | Should -Throw '*TenantId column*'
    }
    It 'drops repeated tenants and refuses anything that is not a domain or GUID' {
        $t = @([pscustomobject]@{ TenantId = 'Contoso.onmicrosoft.com'; Name = 'a' }, [pscustomobject]@{ TenantId = 'contoso.onmicrosoft.com'; Name = 'b' })
        @(Get-UniqueTenant $t).Count | Should -Be 1
        { Get-UniqueTenant @([pscustomobject]@{ TenantId = 'x; rm -rf'; Name = 'x' }) } | Should -Throw '*Not a tenant*'
    }
    It 'makes a safe folder name' {
        Get-SafeName '..\..\evil name' | Should -Be '_.._evil_name'
        Get-SafeName '' | Should -Be 'tenant'
    }
}

Describe 'Child collection' {
    It 'runs the console in Collect mode for one tenant, with its own folder' {
        $a = Get-ChildArgument -Tenant 'contoso.onmicrosoft.com' -Days 14 -Skip 'Audit', 'SignIns' -Folder 'C:\out\contoso' -DeviceCode
        $a | Should -Contain '-Collect'
        $a[$a.IndexOf('-TenantId') + 1] | Should -Be 'contoso.onmicrosoft.com'
        $a[$a.IndexOf('-Days') + 1] | Should -Be '14'
        $a[$a.IndexOf('-Skip') + 1] | Should -Be 'Audit,SignIns'
        $a | Should -Contain '-DeviceCode'
        $a | Should -Not -Contain '-AllowRun'
    }
}

Describe 'Merge' {
    BeforeAll {
        $script:Out = Join-Path $TestDrive 'merged'
        $packs = @((Read-Pack -Folder $script:A -Name 'Contoso'), (Read-Pack -Folder $script:B -Name '=Fabrikam'), (Read-Pack -Folder (Join-Path $TestDrive 'missing') -Name 'Northwind'))
        $script:Rows = @(Merge-TenantPacks -Packs $packs -OutDir $script:Out)
    }
    It 'adds Tenant and TenantId first and keeps every column any tenant had' {
        $s = @(Import-Csv (Join-Path $script:Out 'perception-sessions.csv'))
        $s.Count | Should -Be 3
        @($s[0].PSObject.Properties.Name)[0..1] | Should -Be @('Tenant', 'TenantId')
        $s[0].PSObject.Properties.Name | Should -Contain 'Playbook'
        ($s | Where-Object SessionId -EQ 's3').TenantId | Should -Be '22222222-2222-2222-2222-222222222222'
    }
    It 'writes a tenant label that looks like a formula as text' {
        (@(Import-Csv (Join-Path $script:Out 'perception-sessions.csv')) | Where-Object SessionId -EQ 's3').Tenant | Should -Be "'=Fabrikam"
    }
    It 'counts sources, sessions and agents per tenant, and verifies each pack' {
        $a = $script:Rows | Where-Object Tenant -EQ 'Contoso'
        $a.SourcesOk | Should -Be 1
        $a.SourcesFailed | Should -Be 1
        $a.Sessions | Should -Be 2
        $a.Agents | Should -Be 1
        $a.Integrity | Should -Be 'Verified'
        $a.CollectedUtc | Should -Be '2026-12-01T00:00:00Z'
        ($script:Rows | Where-Object TenantId -EQ '22222222-2222-2222-2222-222222222222').SourcesSkipped | Should -Be 1
    }
    It 'lists a tenant whose collection did not finish, with the reason' {
        ($script:Rows | Where-Object Tenant -EQ 'Northwind').Error | Should -BeLike '*did not finish*'
    }
    It 'puts every tenant summary in tenant-sources.csv' {
        @(Import-Csv (Join-Path $script:Out 'tenant-sources.csv')).Count | Should -Be 4
    }
    It 'records each pack manifest and every merged file in its own manifest' {
        $m = Get-Content -Raw (Join-Path $script:Out 'manifest.json') | ConvertFrom-Json
        $m.mode | Should -Be 'MultiTenant'
        @($m.tenants).Count | Should -Be 3
        ($m.tenants | Where-Object name -EQ 'Contoso').manifestSha256 | Should -Match '^[0-9a-f]{64}$'
        $m.files.Path | Should -Contain 'tenants.csv'
        $m.files.Path | Should -Not -Contain 'manifest.json'
    }
    It 'reports a pack file changed after collection' {
        $copy = Join-Path $TestDrive 'changed'
        Copy-Item -LiteralPath $script:A -Destination $copy -Recurse
        Add-Content -LiteralPath (Join-Path $copy 'perception-sessions.csv') -Value '"s9","edited"'
        (ConvertTo-TenantRow (Read-Pack -Folder $copy -Name 'x')).Integrity | Should -BeLike '*perception-sessions.csv*'
    }
}

Describe 'Existing packs' {
    It 'expands a zip, and names each pack from the tenant list by its GUID' {
        $zip = Join-Path $TestDrive 'b.zip'
        Compress-Archive -Path (Join-Path $script:B '*') -DestinationPath $zip
        $names = @([pscustomobject]@{ TenantId = '22222222-2222-2222-2222-222222222222'; Name = 'Fabrikam' })
        $r = @(Resolve-PackInput -Paths $zip, $script:A -Names $names -WorkDir (Join-Path $TestDrive 'work'))
        $r[0].Name | Should -Be 'Fabrikam'
        $r[0].Manifest | Should -Not -BeNullOrEmpty
        $r[1].Name | Should -Be '11111111-1111-1111-1111-111111111111'
    }
    It 'fails clearly on a pack that is not there' {
        { Resolve-PackInput -Paths (Join-Path $TestDrive 'nope') -Names @() -WorkDir $TestDrive } | Should -Throw '*No pack*'
    }
}

Describe 'Separate evidence' {
    It 'refuses a folder that holds the packs of an earlier run' {
        $out = Join-Path $TestDrive 'used'
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $out 'packs\contoso')
        $message = try { & (Join-Path $PSScriptRoot '..\tools\Invoke-MultiTenantCollect.ps1') -TenantId 'contoso.onmicrosoft.com' -OutDir $out } catch { "$($_.Exception.Message)" }
        "$message" | Should -BeLike '*is not empty*'
    }
    It 'counts a partial source as partial, not as skipped' {
        $folder = Join-Path $TestDrive 'partial'
        New-TestPack -Folder $folder -Tenant '33333333-3333-3333-3333-333333333333' -Files @{} -Sources @([pscustomobject]@{ Source = 'a'; Status = 'partial' }, [pscustomobject]@{ Source = 'b'; Status = 'estimate' })
        $row = ConvertTo-TenantRow (Read-Pack -Folder $folder -Name 'x')
        $row.SourcesOk, $row.SourcesPartial, $row.SourcesSkipped | Should -Be @(1, 1, 0)
    }
}
