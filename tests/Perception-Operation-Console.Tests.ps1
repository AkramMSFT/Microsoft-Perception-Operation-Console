BeforeAll {
    # Stand-ins so the tests run without the Microsoft Graph module or a tenant.
    function Get-MgContext { [pscustomobject]@{ Account = 'tester@contoso.com'; TenantId = '00000000-0000-0000-0000-000000000000' } }
    function Invoke-MgGraphRequest { throw 'Tests must mock Graph calls.' }

    . (Join-Path $PSScriptRoot '..\Perception-Operation-Console.ps1')
}

Describe 'Bundled queries' {
    It 'has every query the collector and the session mode run' {
        foreach ($name in @($script:CollectQueries) + 'perception-session-trail') {
            Join-Path $script:QueryDir "$name.kql" | Should -Exist
        }
    }
    It 'gives every collected query a window parameter the collector can set' {
        foreach ($name in $script:CollectQueries) {
            (Get-QueryText $name) | Should -Match '(?m)^let window = \d+d;'
        }
    }
    It 'gives the session queries a sessionId parameter' {
        foreach ($name in 'perception-sessions', 'perception-session-tools', 'perception-session-trail') {
            (Get-QueryText $name) | Should -Match '(?m)^let sessionId = '
        }
    }
    It 'fails clearly on a query that is not bundled' {
        { Get-QueryText 'no-such-query' } | Should -Throw '*not in*'
    }
}

Describe 'Set-KqlParameter' {
    BeforeAll { $text = "let window = 7d;`nlet agentName = `"`";`nlet perceptionOnly = true;`nCloudAppEvents" }
    It 'writes a timespan as is' {
        (Set-KqlParameter -Text $text -Name 'window' -Value '30d') | Should -Match '(?m)^let window = 30d;$'
    }
    It 'quotes a string and escapes quotes and backslashes' {
        $r = Set-KqlParameter -Text $text -Name 'agentName' -Value 'A "quoted" \ name'
        $r | Should -Match ([regex]::Escape('let agentName = "A \"quoted\" \\ name";'))
    }
    It 'writes a boolean as a KQL boolean' {
        (Set-KqlParameter -Text $text -Name 'perceptionOnly' -Value $false) | Should -Match '(?m)^let perceptionOnly = false;$'
    }
    It 'leaves the text alone when the query has no such parameter' {
        (Set-KqlParameter -Text $text -Name 'sessionId' -Value 'x') | Should -BeExactly $text
    }
    It 'cannot be used to add a statement' {
        $r = Set-KqlParameter -Text $text -Name 'agentName' -Value '"; print 1; let x = "'
        ($r -split "`n" | Where-Object { $_ -match '^let agentName' }) | Should -Be 'let agentName = "\"; print 1; let x = \"";'
    }
}

Describe 'Get-RequiredScope' {
    It 'asks only for hunting and sessions for one session' {
        Get-RequiredScope -Mode 'Session' | Should -Be @('ThreatHunting.Read.All', 'Perception.Read.All')
    }
    It 'asks only for hunting for one session when sessions are skipped' {
        Get-RequiredScope -Mode 'Session' -Skip 'Sessions' | Should -Be @('ThreatHunting.Read.All')
    }
    It 'leaves out what a skipped source needs' {
        $s = Get-RequiredScope -Mode 'Collect' -Skip 'Sessions', 'Identities', 'SignIns', 'DirectoryAudits', 'Audit' -IncludeAudit
        $s | Should -Be @('ThreatHunting.Read.All')
    }
    It 'asks for every read permission at sign-in, and never a write permission' {
        $s = Get-RequiredScope -Mode 'SignIn'
        $s | Should -Contain 'AuditLogsQuery.Read.All'
        $s | Should -Contain 'RoleManagement.Read.Defender'
        $s | Where-Object { $_ -notmatch '\.Read\.(All|Defender)$' } | Should -BeNullOrEmpty
    }
}

Describe 'Resolve-SkipList' {
    It 'splits a comma list passed as one word, and keeps the known spelling' {
        Resolve-SkipList 'sessions,Audit' | Should -Be @('Sessions', 'Audit')
        Resolve-SkipList 'Hunting', 'SignIns; Audit' | Should -Be @('Hunting', 'SignIns', 'Audit')
    }
    It 'refuses an unknown source' {
        { Resolve-SkipList 'Sessions,Nope' } | Should -Throw '*Got: Nope*'
    }
    It 'returns nothing for nothing' {
        @(Resolve-SkipList @()) | Should -BeNullOrEmpty
    }
}

Describe 'Sign-in helpers' {
    It 'explains a missing consent' {
        (Get-SignInHelp 'AADSTS65001: The user or administrator has not consented') | Should -Match 'consent'
    }
    It 'rejects a client id that is not a GUID, and one without a tenant' {
        { New-ConnectSettings -Scopes 'x' -Client 'not-a-guid' -Tenant 't' } | Should -Throw '*GUID*'
        { New-ConnectSettings -Scopes 'x' -Client '11111111-1111-1111-1111-111111111111' } | Should -Throw '*TenantId*'
    }
    It 'passes scopes, tenant and client to the sign-in' {
        $c = New-ConnectSettings -Scopes 'A', 'A', 'B' -Tenant 'contoso.com' -Client '11111111-1111-1111-1111-111111111111'
        $c.Scopes | Should -Be @('A', 'B')
        $c.TenantId | Should -Be 'contoso.com'
    }
}

Describe 'Invoke-KeepingSavedSignIn' {
    BeforeEach {
        $script:keepPath = $script:SavedSignInPath
        $script:SavedSignInPath = Join-Path $TestDrive 'mg.authrecord.json'
        'saved' | Set-Content -LiteralPath $script:SavedSignInPath -NoNewline
    }
    AfterEach { $script:SavedSignInPath = $script:keepPath }
    It 'puts the saved sign-in back when the attempt fails' {
        { Invoke-KeepingSavedSignIn { Remove-Item -LiteralPath $script:SavedSignInPath; throw 'declined' } } | Should -Throw 'declined'
        Get-Content -Raw -LiteralPath $script:SavedSignInPath | Should -Be 'saved'
    }
    It 'puts it back when the attempt is stopped without an error' {
        foreach ($i in 1) { Invoke-KeepingSavedSignIn { Remove-Item -LiteralPath $script:SavedSignInPath; break } }
        Get-Content -Raw -LiteralPath $script:SavedSignInPath | Should -Be 'saved'
    }
    It 'keeps a new sign-in that succeeded' {
        Invoke-KeepingSavedSignIn { 'new' | Set-Content -LiteralPath $script:SavedSignInPath -NoNewline }
        Get-Content -Raw -LiteralPath $script:SavedSignInPath | Should -Be 'new'
    }
}

Describe 'Invoke-Graph' {
    It 'retries on throttling and returns the answer' {
        $script:calls = 0
        Mock Wait-Responsive { }
        Mock Invoke-MgGraphRequest {
            $script:calls++
            if ($script:calls -lt 3) {
                $ex = [Exception]::new('Too Many Requests')
                Add-Member -InputObject $ex -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 429; Headers = $null })
                throw $ex
            }
            [pscustomobject]@{ value = @(1) }
        }
        (Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/x').value | Should -Be @(1)
        $script:calls | Should -Be 3
        Should -Invoke Wait-Responsive -Times 2
    }
    It 'does not retry a refusal' {
        $script:calls = 0
        Mock Invoke-MgGraphRequest {
            $script:calls++
            $ex = [Exception]::new('Forbidden')
            Add-Member -InputObject $ex -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 403; Headers = $null })
            throw $ex
        }
        { Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/x' } | Should -Throw '*Forbidden*'
        $script:calls | Should -Be 1
    }
    It 'follows every page' {
        Mock Invoke-Graph {
            if ($Uri -eq 'p1') { [pscustomobject]@{ value = @('a', 'b'); '@odata.nextLink' = 'p2' } }
            else { [pscustomobject]@{ value = @('c') } }
        }
        @(Get-GraphAll -Uri 'p1') | Should -Be @('a', 'b', 'c')
        @(Get-GraphAll -Uri 'p1' -Max 2) | Should -Be @('a', 'b')
    }
}

Describe 'Rows and files' {
    It 'protects cells that Excel would run as a formula, and keeps numbers' {
        Protect-CsvCell '=HYPERLINK("x")' | Should -Be "'=HYPERLINK(`"x`")"
        Protect-CsvCell '@SUM(1)' | Should -Be "'@SUM(1)"
        Protect-CsvCell '-12.5' | Should -Be '-12.5'
        Protect-CsvCell 'Agent' | Should -Be 'Agent'
        Protect-CsvCell 5 | Should -Be 5
    }
    It 'flattens objects and lists to JSON' {
        $r = ConvertTo-FlatRow ([pscustomobject]@{ A = 'x'; B = @(1, 2); C = $null; D = [pscustomobject]@{ k = 'v' } })
        $r.A | Should -Be 'x'
        $r.B | Should -Be '[1,2]'
        $r.C | Should -Be ''
        $r.D | Should -Be '{"k":"v"}'
    }
    It 'keeps a one-item list a list, so it shows without quotes' {
        $r = ConvertTo-FlatRow ([pscustomobject]@{ Agents = @('Recon Agent') })
        $r.Agents | Should -Be '["Recon Agent"]'
        ConvertTo-ListText $r.Agents | Should -Be 'Recon Agent'
    }
    It 'writes times as ISO 8601 UTC, reading a time with no zone as UTC' {
        ConvertTo-UtcText ([datetime]::SpecifyKind([datetime]'2026-11-26 05:41:48', 'Unspecified')) | Should -Be '2026-11-26T05:41:48.000Z'
        ConvertTo-UtcText ([datetimeoffset]'2026-11-26T09:41:48+04:00') | Should -Be '2026-11-26T05:41:48.000Z'
        (ConvertTo-FlatRow ([pscustomobject]@{ At = [datetime]::SpecifyKind([datetime]'2026-11-26 05:41:48', 'Utc') })).At | Should -Be '2026-11-26T05:41:48.000Z'
        (ConvertTo-CsvRows @([pscustomobject]@{ At = [datetime]::SpecifyKind([datetime]'2026-11-26 05:41:48', 'Utc') })).At | Should -Be '2026-11-26T05:41:48.000Z'
    }
    It 'drops the type notes Graph adds beside numbers' {
        $r = ConvertTo-FlatRow ([pscustomobject]@{ Calls = 5; 'Calls@odata.type' = '#Int64' })
        $r.PSObject.Properties.Name | Should -Be @('Calls')
    }
    It 'always asks the hunting API for 30 days, whatever the window' {
        Mock Invoke-Graph { [pscustomobject]@{ results = @() } }
        $null = Invoke-HuntingQuery -Text 'x'
        Should -Invoke Invoke-Graph -ParameterFilter { $Body.Timespan -eq 'P30D' }
    }
    It 'names output files from their content' {
        Get-OutputExtension -Bytes ([Text.Encoding]::ASCII.GetBytes('%PDF-1.7')) -Type 'application/octet-stream' | Should -Be '.pdf'
        Get-OutputExtension -Bytes ([Text.Encoding]::UTF8.GetBytes('{"a":1}')) -Type '' | Should -Be '.json'
        Get-OutputExtension -Bytes ([Text.Encoding]::UTF8.GetBytes("# Report`n| a | b |")) -Type '' | Should -Be '.md'
        Get-OutputExtension -Bytes ([Text.Encoding]::UTF8.GetBytes('plain words')) -Type '' | Should -Be '.txt'
        Get-OutputExtension -Bytes ([byte[]](1, 0, 2, 3)) -Type '' | Should -Be '.bin'
        Get-OutputExtension -Bytes ([byte[]](65)) -Type 'text/markdown' | Should -Be '.md'
    }
    It 'records each source and writes a manifest whose hashes match the files' {
        $script:Sources = New-Object 'System.Collections.Generic.List[object]'
        $script:PackDir = Join-Path $TestDrive 'pack'
        $null = New-Item -ItemType Directory -Path $script:PackDir
        Write-Source -Source 'Test: ok' -File 'rows.csv' -Rows @([pscustomobject]@{ Name = '=bad' }) -Started (Get-Date) -Request 'GET x' 6> $null
        Write-Source -Source 'Test: failed' -File 'none.csv' -Rows @() -Started (Get-Date) -Request 'GET y' -ErrorText 'no access' 6> $null
        $script:Sources.Status | Should -Be @('ok', 'failed')
        $script:Sources[1].File | Should -Be ''
        (Import-Csv (Join-Path $script:PackDir 'rows.csv')).Name | Should -Be "'=bad"
        $files = @(Get-PackFiles $script:PackDir)
        $files.Path | Should -Be @('rows.csv')
        $files[0].Sha256 | Should -Be (Get-FileHash (Join-Path $script:PackDir 'rows.csv') -Algorithm SHA256).Hash.ToLowerInvariant()
        $m = New-Manifest -Mode 'Collect' -Parameters @{ Days = 7 } -Started (Get-Date) -Context (Get-MgContext) -Sources $script:Sources.ToArray() -Files $files
        $m.sources.Count | Should -Be 2
        $m.notCollected | Should -Not -BeNullOrEmpty
    }
}

Describe 'Session window' {
    BeforeAll { $now = [datetime]'2026-11-26T12:00:00Z' }
    It 'spans the session and its runs with a margin' {
        $s = [pscustomobject]@{ createdDateTime = '2026-11-25T10:00:00Z'; lastModifiedDateTime = '2026-11-25T10:30:00Z'; status = 'succeeded' }
        $runs = @([pscustomobject]@{ createdDateTime = '2026-11-25T09:58:00Z'; completedDateTime = '2026-11-25T10:40:00Z' })
        $w = Get-SessionWindow -SessionRecord $s -Runs $runs -Now $now.ToUniversalTime()
        $w.Start | Should -Be ([datetime]'2026-11-25T09:53:00Z').ToUniversalTime()
        $w.End | Should -Be ([datetime]'2026-11-25T10:45:00Z').ToUniversalTime()
        $w.Days | Should -Be 3
        $w.OlderThanHunting | Should -BeFalse
    }
    It 'runs to now while the session is running' {
        $s = [pscustomobject]@{ createdDateTime = '2026-11-26T11:00:00Z'; lastModifiedDateTime = '2026-11-26T11:10:00Z'; status = 'running' }
        (Get-SessionWindow -SessionRecord $s -Runs @() -Now $now.ToUniversalTime()).End | Should -Be $now.ToUniversalTime().AddMinutes(5)
    }
    It 'says when the session is older than Advanced Hunting keeps' {
        $s = [pscustomobject]@{ createdDateTime = '2026-10-01T00:00:00Z'; status = 'succeeded' }
        (Get-SessionWindow -SessionRecord $s -Runs @() -Now $now.ToUniversalTime()).OlderThanHunting | Should -BeTrue
    }
    It 'tests a time against the window' {
        Test-InWindow -Value '2026-11-25T10:00:00Z' -Start ([datetime]'2026-11-25T09:00:00Z') -End ([datetime]'2026-11-25T11:00:00Z') | Should -BeTrue
        Test-InWindow -Value '' -Start ([datetime]'2026-11-25T09:00:00Z') -End ([datetime]'2026-11-25T11:00:00Z') | Should -BeFalse
    }
}

Describe 'Hunting failures' {
    It 'explains a missing workspace table' {
        Get-HuntingFailureText -Name 'perception-agent-policy-changes' -Message "Failed to resolve table expression named 'IntuneAuditLogs'" | Should -Be 'The AuditLogs and IntuneAuditLogs tables are not in the Microsoft Sentinel workspace connected to Defender. Send them there to see this source.'
    }
    It 'names a single missing table' {
        Get-HuntingFailureText -Name 'perception-agent-conditional-access-changes' -Message "Failed to resolve table expression named 'AuditLogs'" | Should -BeLike 'The AuditLogs table is not in *Send it there*'
    }
    It 'keeps any other message' {
        Get-HuntingFailureText -Name 'perception-sessions' -Message 'Quota exceeded' | Should -Be 'Quota exceeded'
    }
}

Describe 'Consumption' {
    It 'reads a rate card and refuses an unknown outcome or a negative price' {
        $card = Join-Path $TestDrive 'card.json'
        '{"currency":"USD","Investigations":4.5}' | Set-Content $card
        $r = Read-RateCard $card
        $r.Currency | Should -Be 'USD'
        $r.Rates['Investigations'] | Should -Be 4.5
        '{"Lunch":1}' | Set-Content $card
        { Read-RateCard $card } | Should -Throw '*not an agent outcome*'
        '{"Investigations":-1}' | Set-Content $card
        { Read-RateCard $card } | Should -Throw '*zero or more*'
    }
    It 'counts succeeded runs of outcome agents per day and prices them' {
        $runs = @(
            [pscustomobject]@{ AgentName = 'Attack Investigation Agent'; Status = 'succeeded'; CompletedDateTime = '2026-11-25T10:00:00Z'; CreatedDateTime = '2026-11-25T09:00:00Z' }
            [pscustomobject]@{ AgentName = 'Attack Investigation Agent'; Status = 'failed'; CompletedDateTime = '2026-11-25T11:00:00Z'; CreatedDateTime = '2026-11-25T10:30:00Z' }
            [pscustomobject]@{ AgentName = 'Attack Investigation Agent'; Status = 'succeeded'; CompletedDateTime = '2026-11-25T12:00:00Z'; CreatedDateTime = '2026-11-25T11:30:00Z' }
            [pscustomobject]@{ AgentName = 'Main Agent'; Status = 'succeeded'; CompletedDateTime = '2026-11-25T12:00:00Z'; CreatedDateTime = '2026-11-25T11:30:00Z' }
        )
        $card = [pscustomobject]@{ Currency = 'USD'; Rates = @{ 'Investigations' = 2.25 } }
        $rows = @(Get-OutcomeRows -Runs $runs -Card $card)
        $rows.Count | Should -Be 1
        $rows[0].Outcome | Should -Be 'Investigations'
        $rows[0].CompletedOutcomes | Should -Be 2
        $rows[0].OtherRuns | Should -Be 1
        $rows[0].EstimatedCost | Should -Be 4.5
    }
    It 'leaves cost out when no rate card is given' {
        $runs = @([pscustomobject]@{ AgentName = 'Recon Agent'; Status = 'succeeded'; CompletedDateTime = '2026-11-25T10:00:00Z' })
        $row = @(Get-OutcomeRows -Runs $runs -Card $null)[0]
        $row.Outcome | Should -Be 'Reconnaissance runs'
        $row.PSObject.Properties.Name | Should -Not -Contain 'EstimatedCost'
    }
    It 'counts the outcome of a run that carries the internal agent name' {
        $run = ConvertTo-AgentRunRow -SessionId 's1' -Run ([pscustomobject]@{ id = 'r1'; status = 'succeeded'; completedDateTime = '2026-12-09T12:19:57Z'; agent = [pscustomobject]@{ displayName = 'Global.Microsoft.Defender.TriageAgent' } })
        $run.AgentName | Should -Be 'Triage Agent'
        (@(Get-OutcomeRows -Runs @($run) -Card $null)[0]).Outcome | Should -Be 'Alerts triaged'
    }
}

Describe 'Tool calls behind a row' {
    It 'asks for the calls by Entra agent id and tool, and by name only when there is no id' {
        $p = Get-ToolCallParameters -Row ([pscustomobject]@{ AgentName = 'Triage Agent'; Tool = 'report_intent'; EntraAgentID = 'abc' }) -Window '30d'
        $p.entraAgentId | Should -Be 'abc'; $p.toolName | Should -Be 'report_intent'; $p.agentName | Should -Be ''; $p.window | Should -Be '30d'
        (Get-ToolCallParameters -Row ([pscustomobject]@{ AgentName = 'Recon Agent'; Tool = 'x'; EntraAgentID = '' }) -Window '7d').agentName | Should -Be 'Recon Agent'
    }
    It 'opens the session from the Sessions list, or one built from the call' {
        $script:SessionRows = @([pscustomobject]@{ SessionId = 's1'; Started = 't'; Minutes = 5; StartedBy = 'a'; Agents = 'Triage Agent' })
        (Get-CallSessionRow ([pscustomobject]@{ SessionId = 's1'; Started = 'x'; AgentName = 'Triage Agent' })).Minutes | Should -Be 5
        $built = Get-CallSessionRow ([pscustomobject]@{ SessionId = 's2'; Started = 'x'; AgentName = 'Triage Agent' })
        $built.SessionId | Should -Be 's2'; $built.Agents | Should -Be 'Triage Agent'
        $script:SessionRows = @()
    }
    It 'has a query with the parameters the window sets, one row per call with its session' {
        $text = Get-QueryText 'perception-agent-tool-call-list'
        foreach ($name in 'window', 'agentName', 'entraAgentId', 'toolName') { $text | Should -Match "(?m)^let $name = " }
        $text | Should -Match 'SessionId = tostring\(d\.SessionIdentity\)'
        $text | Should -Not -Match 'summarize .* by AgentName'
    }
    It 'has the window and the Calls button in the console layout' {
        { [xml]$script:CallsXaml.Replace('STYLES', '') } | Should -Not -Throw
        $script:MainXaml | Should -Match 'x:Name="ActivityCalls"'
    }
}

Describe 'Moving between tenants' {
    BeforeEach {
        $script:RealSavedPath = $script:SavedSignInPath
        $script:SavedSignInPath = Join-Path $TestDrive 'mg.authrecord.json'
        Get-ChildItem $TestDrive -Filter 'mg.authrecord*' | Remove-Item
        $script:TenantA = '11111111-1111-1111-1111-111111111111'; $script:TenantB = '22222222-2222-2222-2222-222222222222'
    }
    AfterEach { $script:SavedSignInPath = $script:RealSavedPath }
    It 'keeps the saved sign-in of another tenant aside and puts back the one kept for the tenant asked for' {
        Set-Content $script:SavedSignInPath (@{ tenantId = $script:TenantA } | ConvertTo-Json)
        Set-Content (Join-Path $TestDrive "mg.authrecord.$script:TenantB.json") (@{ tenantId = $script:TenantB } | ConvertTo-Json)
        Select-SavedSignInForTenant $script:TenantB
        (Get-Content $script:SavedSignInPath -Raw | ConvertFrom-Json).tenantId | Should -Be $script:TenantB
        Join-Path $TestDrive "mg.authrecord.$script:TenantA.json" | Should -Exist
    }
    It 'leaves no saved sign-in when none was kept for the tenant asked for' {
        Set-Content $script:SavedSignInPath (@{ tenantId = $script:TenantA } | ConvertTo-Json)
        Select-SavedSignInForTenant $script:TenantB
        $script:SavedSignInPath | Should -Not -Exist
    }
    It 'leaves the saved sign-in alone for the same tenant, or when the tenant cannot be resolved' {
        Set-Content $script:SavedSignInPath (@{ tenantId = $script:TenantA } | ConvertTo-Json)
        Select-SavedSignInForTenant $script:TenantA.ToUpperInvariant()
        Mock Invoke-RestMethod { throw 'offline' }
        Select-SavedSignInForTenant 'contoso.onmicrosoft.com'
        (Get-Content $script:SavedSignInPath -Raw | ConvertFrom-Json).tenantId | Should -Be $script:TenantA
    }
    It 'resolves a domain to its tenant id from the sign-in metadata' {
        Mock Invoke-RestMethod { [pscustomobject]@{ issuer = "https://login.microsoftonline.com/$script:TenantB/v2.0" } }
        Resolve-TenantGuid 'contoso.onmicrosoft.com' | Should -Be $script:TenantB
        Resolve-TenantGuid 'bad/name' | Should -Be ''
    }
}

Describe 'Tenant differences' {
    It 'turns internal agent names into the names people know' {
        Get-AgentDisplayName 'Global.Microsoft.Defender.MainAgent' | Should -Be 'Main Agent'
        Get-AgentDisplayName 'Global.Microsoft.Defender.ThreatIntelligenceAgent' | Should -Be 'Threat Intelligence Agent'
        Get-AgentDisplayName 'Global.Microsoft.Defender.WebAppRedAgent' | Should -Be 'Web App Pen Test Agent'
        Get-AgentDisplayName 'Recon Agent' | Should -Be 'Recon Agent'
        Get-AgentDisplayName '' | Should -Be ''
    }
    It 'reads the sessions period in windows of at most seven days' {
        $w = @(Get-PerceptionSessionWindow -Start ([datetime]'2026-11-09T12:00:00Z') -End ([datetime]'2026-12-09T12:00:00Z'))
        $w.Count | Should -Be 5
        $w[0].Start | Should -Be ([datetime]'2026-11-09T12:00:00Z').ToUniversalTime()
        $w[-1].End | Should -Be ([datetime]'2026-12-09T12:00:00Z').ToUniversalTime()
        @($w | Where-Object { ($_.End - $_.Start).TotalDays -gt 7 }).Count | Should -Be 0
    }
    It 'lists sessions by creation date, once each' {
        Mock Get-GraphAll { [pscustomobject]@{ id = 'a' }; [pscustomobject]@{ id = 'b' } }
        $s = @(Get-PerceptionSessionList -Start ([datetime]'2026-11-25T00:00:00Z') -End ([datetime]'2026-12-09T00:00:00Z'))
        $s.id | Should -Be @('a', 'b')
        Should -Invoke Get-GraphAll -Times 2 -Exactly
        Should -Invoke Get-GraphAll -Times 1 -Exactly -ParameterFilter { $Uri -match 'filter=createdDateTime%20ge%202026-11-25T00%3A00%3A00Z%20and%20createdDateTime%20le%202026-12-02T00%3A00%3A00Z' }
    }
    It 'reads a coverage count after the type property Graph puts first' {
        Mock Invoke-HuntingQuery { [pscustomobject][ordered]@{ 'Count@odata.type' = '#Int64'; Count = 4675 } }
        Mock Get-ScopeSkipReason { 'not consented' }
        $row = @(Get-CoverageProbeRows) | Where-Object Check -EQ 'Entra sign-ins (EntraIdSignInEvents)'
        $row.Detail | Should -Be '4,675 sign-ins in the last day'
    }
    It 'finds agent users from their sign-ins when IdentityInfo does not list them yet' {
        foreach ($name in @(Get-ChildItem $script:QueryDir -Filter '*.kql').BaseName) {
            $text = Get-QueryText $name
            if ($text -match 'AccountUpn startswith "SecurityCopilotAgentUser-"' -and $text -match '\bIdentityInfo\b') { $text | Should -Match 'EntraIdSignInEvents \| where Timestamp > ago\(30d\) and AccountUpn startswith "SecurityCopilotAgentUser-"' }
        }
    }
    It 'gives every query that reads the agent registry the internal-name mapping' {
        foreach ($name in @(Get-ChildItem $script:QueryDir -Filter '*.kql').BaseName) {
            $text = Get-QueryText $name
            if ($text -match '\bAgentsInfo\b') {
                $text | Should -Match 'let AgentRegistry = AgentsInfo'
                ([regex]::Matches($text, '\bAgentsInfo\b')).Count | Should -Be 1
            }
        }
    }
}

Describe 'Consent' {
    It 'recognises a refusal for missing consent, and not a cancel' {
        Test-ConsentRefusal 'AADSTS90094: The grant requires admin permission.' | Should -BeTrue
        Test-ConsentRefusal 'AADSTS65001: The user or administrator has not consented' | Should -BeTrue
        Test-ConsentRefusal 'User canceled authentication.' | Should -BeFalse
    }
    It 'lists the requested permissions the sign-in does not hold' {
        Get-MissingScope -Requested 'A', 'B', 'C' -Granted 'B' | Should -Be @('A', 'C')
        @(Get-MissingScope -Requested 'A' -Granted 'A', 'B') | Should -BeNullOrEmpty
    }
    It 'gives a reason to skip only for a missing permission' {
        $script:MissingScopes = @('Perception.Read.All')
        Get-ScopeSkipReason 'Perception.Read.All' | Should -Match 'not been consented'
        Get-ScopeSkipReason 'ThreatHunting.Read.All' | Should -Be ''
        $script:MissingScopes = @()
    }
}

Describe 'Console data' {
    It 'turns a JSON list cell into plain text' {
        ConvertTo-ListText '["Main Agent","Recon Agent"]' | Should -Be 'Main Agent, Recon Agent'
        ConvertTo-ListText '' | Should -Be ''
        ConvertTo-ListText 'plain' | Should -Be 'plain'
    }
    It 'shortens large counts' {
        Format-Count 950 | Should -Be '950'
        Format-Count 50915 | Should -Be '50.9k'
        Format-Count 2500000 | Should -Be '2.5M'
    }
    It 'builds session list rows newest first with numbers' {
        $rows = @(
            [pscustomobject]@{ Started = '2026-11-25T10:00:00.000Z'; DurationMinutes = '5'; StartedBy = '["a@x"]'; Initiation = 'Started by a user'; Agents = '["Main Agent"]'; ToolCalls = '3'; McpToolCalls = 1; SkillCalls = 0; FailedToolCalls = 0; ModelCalls = 7; OutputMessages = 1; SessionId = 's1' }
            [pscustomobject]@{ Started = '2026-11-26T10:00:00.000Z'; DurationMinutes = 2; StartedBy = '[]'; Initiation = 'Automated or started by another agent'; Agents = '["Recon Agent"]'; ToolCalls = 1; McpToolCalls = 0; SkillCalls = 0; FailedToolCalls = 0; ModelCalls = 2; OutputMessages = 0; SessionId = 's2' }
        )
        $list = @(ConvertTo-SessionListRow $rows)
        $list.SessionId | Should -Be @('s2', 's1')
        $list[1].StartedBy | Should -Be 'a@x'
        $list[1].ToolCalls | Should -Be 3
        $list[0].StartedBy | Should -Be ''
    }
    It 'sums the work per agent across days' {
        $c = @(
            [pscustomobject]@{ Day = 'd1'; Agent = 'Recon Agent'; Sessions = 2; ModelCalls = 10; ToolCalls = 5; McpToolCalls = 1; FailedToolCalls = 0; OutputMessages = 1; ActiveMinutes = 3 }
            [pscustomobject]@{ Day = 'd2'; Agent = 'Recon Agent'; Sessions = 1; ModelCalls = 4; ToolCalls = 2; McpToolCalls = 0; FailedToolCalls = 1; OutputMessages = 0; ActiveMinutes = 2 }
        )
        $r = @(Get-AgentWorkRows $c)[0]
        $r.Days | Should -Be 2
        $r.ModelCalls | Should -Be 14
        $r.FailedTools | Should -Be 1
    }
    It 'shows cards as loading, failed, or filled' {
        $cards = @(Get-HomeCards -Data @{ sessions = @([pscustomobject]@{ StartedBy = '["a@x"]' }, [pscustomobject]@{ StartedBy = '[]' }) } -Errors @{ policyChanges = 'AuditLogs is not available' })
        ($cards | Where-Object Title -eq 'Sessions').Value | Should -Be '2'
        ($cards | Where-Object Title -eq 'Sessions').Note | Should -Match '1 started by a person, 1 by an agent'
        ($cards | Where-Object Title -eq 'Model calls').Note | Should -Be 'Loading'
        ($cards | Where-Object Title -eq 'Changes made by agents').Note | Should -Match 'AuditLogs is not available'
        ($cards | Where-Object Title -eq 'Changes made by agents').Tone | Should -Be 'off'
        ($cards | Where-Object Title -eq 'Sessions').Tone | Should -Be 'accent'
        ($cards | Where-Object Title -eq 'Model calls').Tone | Should -Be 'neutral'
        @($cards | Where-Object { -not $_.Icon }).Count | Should -Be 0
    }
    It 'colours a card by what its numbers show' {
        $data = @{
            inventory   = @([pscustomobject]@{ AgentName = 'A'; ActiveRiskIndicators = '["x"]' }, [pscustomobject]@{ AgentName = 'B'; ActiveRiskIndicators = '[]' })
            consumption = @([pscustomobject]@{ ModelCalls = 5; FailedModelCalls = 0; ToolCalls = 3; McpToolCalls = 1; FailedToolCalls = 2 })
            mcpClients  = @()
            policyChanges = @()
        }
        $cards = @(Get-HomeCards -Data $data)
        ($cards | Where-Object Title -eq 'Agents').Tone | Should -Be 'bad'
        ($cards | Where-Object Title -eq 'Tool calls').Tone | Should -Be 'warn'
        ($cards | Where-Object Title -eq 'Model calls').Tone | Should -Be 'neutral'
        ($cards | Where-Object Title -eq 'MCP and API clients').Tone | Should -Be 'ok'
        ($cards | Where-Object Title -eq 'Changes made by agents').Tone | Should -Be 'ok'
        (Get-CardColors 'bad').Edge | Should -Be 'BadFg'
        (Get-CardColors 'ok').Edge | Should -Be ''
    }
    It 'reports each permission as available or not consented' {
        $rows = @(Get-PermissionRows -Granted 'ThreatHunting.Read.All')
        ($rows | Where-Object Check -eq 'ThreatHunting.Read.All').Status | Should -Be 'Available'
        ($rows | Where-Object Check -eq 'Perception.Read.All').Status | Should -Be 'Not consented'
    }
    It 'filters rows by column value and by text in any column' {
        $rows = @([pscustomobject]@{ Source = 'Sign-in'; Action = 'Token for Graph' }, [pscustomobject]@{ Source = 'Tool run'; Action = 'Run query' })
        @(Select-MatchingRows -Rows $rows -Column 'Source' -Value 'Tool run').Count | Should -Be 1
        @(Select-MatchingRows -Rows $rows -Text 'graph' -Column 'Source' -Value 'All').Count | Should -Be 1
        @(Select-MatchingRows -Rows $rows -Text '').Count | Should -Be 2
    }
    It 'asks only for hunting when the console signs in' {
        Get-RequiredScope -Mode 'Gui' | Should -Be @('ThreatHunting.Read.All')
    }
}

Describe 'Console windows' {
    It 'defines well-formed windows once the styles are in' {
        foreach ($x in $script:MainXaml, $script:SessionXaml, $script:CallsXaml, $script:RunXaml, $script:TenantXaml, $script:RunsXaml, $script:UpdateXaml) {
            { [xml]($x.Replace('STYLES', $script:ConsoleStyles)) } | Should -Not -Throw
        }
    }
    It 'names every element the code uses' {
        $code = Get-Content -Raw (Join-Path $PSScriptRoot '..\Perception-Operation-Console.ps1')
        $main = [regex]::Matches($script:MainXaml, 'x:Name="([^"]+)"') | ForEach-Object { $_.Groups[1].Value }
        $used = [regex]::Matches($code, '\$script:Ui\.(\w+)') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique | Where-Object { $_ -ne 'Window' }
        foreach ($u in $used) { $main | Should -Contain $u }
        $session = [regex]::Matches($script:SessionXaml, 'x:Name="([^"]+)"') | ForEach-Object { $_.Groups[1].Value }
        foreach ($u in 'Heading', 'SubHeading', 'Note', 'SummaryGrid', 'TimelineGrid', 'TimelineSearch', 'TimelineSource', 'TimelineCount', 'ToolsGrid', 'Defender', 'Pack', 'ExportTimeline') { $session | Should -Contain $u }
    }
}

Describe 'Perception MCP client' {
    It 'reads a plain JSON answer' {
        (ConvertFrom-McpPayload -Text '{"jsonrpc":"2.0","id":1,"result":{"ok":true}}' -Id 1).result.ok | Should -BeTrue
    }
    It 'reads the answer with its id from an event stream' {
        $sse = "event: message`ndata: {`"jsonrpc`":`"2.0`",`"method`":`"notifications/progress`"}`n`nevent: message`ndata: {`"jsonrpc`":`"2.0`",`"id`":7,`"result`":{`"n`":3}}`n`n"
        (ConvertFrom-McpPayload -Text $sse -Id 7).result.n | Should -Be 3
    }
    It 'refuses any tool that is not read-only, before calling the server' {
        Mock Invoke-McpRequest { throw 'must not be called' }
        { Invoke-McpTool -Name 'stop_session' -Arguments @{ sessionId = 'x' } } | Should -Throw '*not one this read-only tool calls*'
        { Invoke-McpTool -Name 'start_session' } | Should -Throw '*not one this read-only tool calls*'
        Should -Invoke Invoke-McpRequest -Times 0
    }
    It 'returns structured content, JSON text, or plain text, and raises tool errors' {
        Mock Connect-PerceptionMcp { }
        Mock Invoke-McpRequest { [pscustomobject]@{ content = @([pscustomobject]@{ type = 'text'; text = '{"value":[1,2]}' }) } }
        (Invoke-McpTool -Name 'list_sessions').value | Should -Be @(1, 2)
        Mock Invoke-McpRequest { [pscustomobject]@{ content = @([pscustomobject]@{ type = 'text'; text = '# Summary' }) } }
        (Invoke-McpTool -Name 'get_session_summary').text | Should -Be '# Summary'
        Mock Invoke-McpRequest { [pscustomobject]@{ isError = $true; content = @([pscustomobject]@{ type = 'text'; text = 'not found' }) } }
        { Invoke-McpTool -Name 'get_session' } | Should -Throw '*not found*'
    }
    It 'follows continuation tokens' {
        Mock Invoke-McpTool {
            if ($Arguments.ContainsKey('continuationToken')) { [pscustomobject]@{ value = @('c') } }
            else { [pscustomobject]@{ value = @('a', 'b'); continuationToken = 't1' } }
        }
        @(Get-McpPaged -Name 'list_sessions') | Should -Be @('a', 'b', 'c')
    }
    It 'lifts the tool name from tool calls and results, and writes times as UTC' {
        $call = ConvertTo-TranscriptRow -Message ([pscustomobject]@{ timestamp = '2026-11-26T08:49:40.9559412+04:00'; role = 'tool'; type = 'toolRequest'; content = '[Tool Call] perception_context-RunAdvancedHunting(query=x)' }) -Agent 'Recon Agent' -RunId 'r1'
        $call.Tool | Should -Be 'perception_context-RunAdvancedHunting'
        $call.Timestamp | Should -Be '2026-11-26T04:49:40.955Z'
        $result = ConvertTo-TranscriptRow -Message ([pscustomobject]@{ timestamp = '2026-11-26T04:50:00Z'; role = 'tool'; type = 'toolOutput'; content = '[Tool Result] view: 1. # Report' }) -Agent 'Recon Agent' -RunId 'r1'
        $result.Tool | Should -Be 'view'
        $plain = ConvertTo-TranscriptRow -Message ([pscustomobject]@{ timestamp = '2026-11-26T04:50:00Z'; role = 'agent'; type = 'agentMessage'; content = 'Looking at the incident' }) -Agent 'Recon Agent' -RunId 'r1'
        $plain.Tool | Should -Be ''
    }
    It 'keeps structured message content as JSON' {
        ConvertTo-MessageText ([pscustomobject]@{ a = 1 }) | Should -Be '{"a":1}'
        ConvertTo-MessageText $null | Should -Be ''
    }
    It 'pairs each approval request with the reply that answered it' {
        $request = [pscustomobject]@{ timestamp = '2026-12-01T05:00:00Z'; role = 'system'; type = 'agentMessage'; author = [pscustomobject]@{ role = 'agent'; id = 'a1' }
            content = @([pscustomobject]@{ type = 'data'; data = [pscustomobject]@{ interactionId = 'i1'; kind = 'tool_permission'; prompt = "# Pen Test Plan, ready for your approval`n`n**Target:** https://app.example.com" } }) }
        $other = [pscustomobject]@{ timestamp = '2026-12-01T05:10:00Z'; role = 'system'; type = 'agentMessage'; author = [pscustomobject]@{ role = 'agent'; id = 'a1' }
            content = @([pscustomobject]@{ type = 'data'; data = [pscustomobject]@{ interactionId = 'i2'; kind = 'tool_permission'; prompt = 'Apply the firewall rule' } }) }
        $reply = [pscustomobject]@{ timestamp = '2026-12-01T11:32:00Z'; role = 'user'; type = 'userMessage'; author = [pscustomobject]@{ role = 'user'; id = 'u-123' }
            content = @([pscustomobject]@{ type = 'data'; data = [pscustomobject]@{ interactionId = 'i1'; decision = 'allow' } }) }
        $plain = [pscustomobject]@{ timestamp = '2026-12-01T11:33:00Z'; role = 'agent'; type = 'agentMessage'; content = '[not json' }
        $rows = foreach ($m in $request, $other, $reply, $plain) { ConvertTo-TranscriptRow -Message $m -Agent 'Web App Pen Test Agent' -RunId 'r1' }
        $out = @(Get-TranscriptApproval -Rows $rows)
        $out.Count | Should -Be 2
        $out[0].Request | Should -Be 'Pen Test Plan, ready for your approval'
        $out[0].Kind | Should -Be 'tool_permission'
        $out[0].Decision | Should -Be 'allow'
        $out[0].DecidedBy | Should -Be 'u-123'
        $out[0].DecidedAt | Should -Be '2026-12-01T11:32:00.000Z'
        $out[0].WaitedMinutes | Should -Be 392
        $out[0].Content | Should -Match 'app\.example\.com'
        $out[1].Decision | Should -Be 'No reply in the transcript'
        $out[1].DecidedBy | Should -Be ''
    }
    It 'finds no approvals in a transcript without requests' {
        @(Get-TranscriptApproval -Rows @([pscustomobject]@{ Content = 'Looking at the incident' }, $null)).Count | Should -Be 0
    }
    It 'gives the session window its transcript controls' {
        foreach ($u in 'LoadTranscript', 'ExportTranscript', 'TranscriptSearch', 'TranscriptType', 'HideUsage', 'TranscriptCount', 'MessageText', 'TranscriptGrid') {
            $script:SessionXaml | Should -Match "x:Name=`"$u`""
        }
    }
}

Describe 'Approvals' {
    BeforeAll {
        $script:Ask = { param($Id, $When, $Prompt) [pscustomobject]@{ timestamp = $When; role = 'system'; type = 'agentMessage'; author = [pscustomobject]@{ role = 'agent'; id = 'a1' }
                content = @([pscustomobject]@{ type = 'data'; data = [pscustomobject]@{ interactionId = $Id; kind = 'tool_permission'; prompt = $Prompt } }) } }
        $script:Answer = { param($Id, $When) [pscustomobject]@{ timestamp = $When; role = 'user'; type = 'userMessage'; author = [pscustomobject]@{ role = 'user'; id = 'u-1' }
                content = @([pscustomobject]@{ type = 'data'; data = [pscustomobject]@{ interactionId = $Id; decision = 'allow' } }) } }
        $script:WaitSid = 'dddddddd-1111-2222-3333-444444444444'
        $script:QuietSid = 'eeeeeeee-1111-2222-3333-444444444444'
    }
    It 'says how long a request has waited' {
        Format-WaitTime 0.4 | Should -Be 'under 1 min'
        Format-WaitTime 12 | Should -Be '12 min'
        Format-WaitTime 185 | Should -Be '3 h 5 min'
        Format-WaitTime (2 * 1440 + 250) | Should -Be '2 d 4 h'
    }
    It 'lists each request without a reply in the sessions waiting for input, with the session it belongs to' {
        Mock Get-PerceptionSessionList { }
        Mock Invoke-McpTool {
            switch ($Name) {
                'list_sessions' { [pscustomobject]@{ value = @(
                            [pscustomobject]@{ id = $script:WaitSid; status = 'running'; statusDetail = 'waitingForInput'; displayName = 'Shield devices'; tags = @('playbookId=reduce-exposures-risk'); updatedAt = '2026-12-18T09:00:00Z' }
                            [pscustomobject]@{ id = $script:QuietSid; status = 'running'; statusDetail = 'waitingForInput'; displayName = 'Quiet'; tags = @(); updatedAt = '2026-12-18T11:00:00Z' }) } }
                'list_playbooks' { [pscustomobject]@{ value = @() } }
                'list_agent_runs' { [pscustomobject]@{ value = @(
                            [pscustomobject]@{ id = 'r-main'; status = 'succeeded'; statusDetail = 'completed'; agent = [pscustomobject]@{ displayName = 'Main Agent' } }
                            [pscustomobject]@{ id = "r-$($Arguments.sessionId)"; status = 'running'; statusDetail = 'waitingForInput'; agent = [pscustomobject]@{ displayName = 'Risk Reduction Agent' } }) } }
                'get_agent_run_messages' {
                    if ($Arguments.agentRunId -ne "r-$($script:WaitSid)") { return [pscustomobject]@{ value = @() } }
                    [pscustomobject]@{ value = @((& $script:Answer 'i1' '2026-12-18T09:30:00Z'), (& $script:Ask 'i2' '2026-12-18T10:00:00Z' "# Shielding plan`nBlock the port on 3 devices"), (& $script:Ask 'i1' '2026-12-18T09:00:00Z' 'First plan')) } }
            }
        }
        $rows = @((Get-PendingApprovals -Now ([datetime]::new(2026, 12, 18, 12, 0, 0, [DateTimeKind]::Utc))).Rows)
        $rows.Count | Should -Be 2
        $rows[0].Request | Should -Be 'Shielding plan'
        $rows[0].Waiting | Should -Be '2 h 0 min'
        $rows[0].Agent | Should -Be 'Risk Reduction Agent'
        $rows[0].Kind | Should -Be 'tool permission'
        $rows[0].Playbook | Should -Be 'Reduce exposures risk'
        $rows[0].SessionId | Should -Be $script:WaitSid
        $rows[0].InteractionId | Should -Be 'i2'
        $rows[0].Content | Should -Match 'Block the port'
        $rows[1].SessionId | Should -Be $script:QuietSid
        $rows[1].Kind | Should -Be 'waiting for input'
        $rows[1].Waiting | Should -Be '1 h 0 min'
        Should -Invoke Invoke-McpTool -Times 1 -ParameterFilter { $Name -eq 'list_sessions' -and $Arguments.filter -eq "statusDetail eq 'waitingForInput'" }
        Should -Invoke Invoke-McpTool -Times 0 -ParameterFilter { $Name -eq 'get_agent_run_messages' -and $Arguments.agentRunId -eq 'r-main' }
    }
    It 'includes a session that has waited longer than the 7 days the MCP server lists' {
        Mock Get-PerceptionSessionList {
            [pscustomobject]@{ id = $script:QuietSid; status = 'running'; statusDetail = 'waitingForInput'; displayName = 'Old'; tags = @('playbookId=reduce-exposures-risk'); createdDateTime = [datetime]'2026-12-08T10:00:00Z'; lastModifiedDateTime = [datetime]'2026-12-08T12:00:00Z' }
            [pscustomobject]@{ id = $script:WaitSid; status = 'succeeded'; statusDetail = 'completed'; displayName = 'Done'; tags = @(); createdDateTime = [datetime]'2026-12-07T10:00:00Z' }
        }
        Mock Invoke-McpTool { [pscustomobject]@{ value = @() } }
        $rows = @((Get-PendingApprovals -Now ([datetime]::new(2026, 12, 18, 12, 0, 0, [DateTimeKind]::Utc))).Rows)
        $rows.Count | Should -Be 1
        $rows[0].SessionId | Should -Be $script:QuietSid
        $rows[0].Playbook | Should -Be 'Reduce exposures risk'
        $rows[0].Waiting | Should -Be '10 d 0 h'
    }
    It 'returns nothing, and reads nothing more, when no session waits' {
        Mock Get-PerceptionSessionList { }
        Mock Invoke-McpTool { [pscustomobject]@{ value = @() } }
        $none = Get-PendingApprovals
        @($none.Rows).Count | Should -Be 0
        $none.Note | Should -BeNullOrEmpty
        Should -Invoke Invoke-McpTool -Times 1 -Exactly
    }
    It 'says when the sessions older than 7 days could not be read' {
        Mock Get-PerceptionSessionList { throw 'Forbidden' }
        Mock Invoke-McpTool { [pscustomobject]@{ value = @() } }
        (Get-PendingApprovals).Note | Should -BeLike '*older than 7 days could not be read: Forbidden'
    }
    It 'reads with the read tools only' {
        $code = Get-Content -Raw (Join-Path $PSScriptRoot '..\Perception-Operation-Console.ps1')
        $body = [regex]::Match($code, '(?s)function Get-PendingApprovals \{.*?\n\}').Value
        $body | Should -Not -BeNullOrEmpty
        $body | Should -Not -Match 'Invoke-McpRequest|Invoke-Graph|review_permission|start_session|stop_session'
        $script:McpReadTools | Should -Not -Contain 'review_permission'
    }
    It 'has an Approvals page with its controls' {
        $script:ConsolePages | Should -Contain 'Approvals'
        foreach ($u in 'NavApprovals', 'PageApprovals', 'ApprovalGrid', 'ApprovalDetail', 'ApprovalCheck', 'ApprovalOpen', 'ApprovalSession', 'ApprovalSearch', 'ApprovalCount', 'ApprovalExport', 'ApprovalChecked') {
            $script:MainXaml | Should -Match "x:Name=`"$u`""
        }
    }
}

Describe 'Phase 4 pages' {
    It 'backs every Activity and Changes view with a bundled query' {
        foreach ($v in Get-QueryViews) { Join-Path $script:QueryDir "$($v.Query).kql" | Should -Exist }
        @(Get-QueryViews 'Activity').Count | Should -Be 12
        @(Get-QueryViews 'Changes').Count | Should -Be 6
    }
    It 'passes the agent only to queries that take one, and caps the period' {
        $calls = @(Get-QueryViews 'Activity' | Where-Object Query -eq 'perception-agent-tool-calls')[0]
        $p = Get-ViewParameters -View $calls -Days 30 -Agent 'Recon Agent'
        $p.window | Should -Be '2d'
        $p.agentName | Should -Be 'Recon Agent'
        (Get-QueryText 'perception-agent-tool-calls') | Should -Match '(?m)^let agentName = '
        $signins = @(Get-QueryViews 'Activity' | Where-Object Query -eq 'perception-agent-signins')[0]
        (Get-ViewParameters -View $signins -Days 7 -Agent 'Recon Agent').ContainsKey('agentName') | Should -BeFalse
    }
    It 'filters rows by the agent column the query returns' {
        $rows = @([pscustomobject]@{ AgentName = 'A'; n = 1 }, [pscustomobject]@{ AgentName = 'B'; n = 2 })
        @(Select-AgentRows -Rows $rows -Agent 'B').n | Should -Be @(2)
        @(Select-AgentRows -Rows @([pscustomobject]@{ Agent = 'A' }) -Agent 'A').Count | Should -Be 1
        @(Select-AgentRows -Rows @([pscustomobject]@{ Other = 1 }) -Agent 'A').Count | Should -Be 1
        @(Select-AgentRows -Rows $rows -Agent '').Count | Should -Be 2
    }
    It 'builds agent rows with risk indicators as text' {
        $r = @(ConvertTo-AgentListRow @([pscustomobject]@{ AgentName = 'Recon Agent'; ActiveRiskIndicators = '["High: Compromised agent owner"]'; Events = '5'; ToolCalls = 2; AgentToolCalls = '9608' }))[0]
        $r.AgentToolCalls | Should -Be 9608
        $r.DataToolCalls | Should -Be 2
        $r.RiskIndicators | Should -Be 'High: Compromised agent owner'
        $r.Events | Should -Be 5
    }
    It 'names the controls the Activity and Changes pages use' {
        foreach ($page in 'Activity', 'Changes') {
            foreach ($suffix in 'View', 'Agent', 'Search', 'Count', 'Export', 'Note', 'Grid') { $script:MainXaml | Should -Match "x:Name=`"$page$suffix`"" }
            $script:MainXaml | Should -Match "x:Name=`"Page$page`""
            $script:MainXaml | Should -Match "x:Name=`"Nav$page`""
        }
        foreach ($p in $script:ConsolePages) { $script:MainXaml | Should -Match "x:Name=`"Page$p`""; $script:MainXaml | Should -Match "x:Name=`"Nav$p`"" }
    }
}

Describe 'Empty views' {
    It 'keeps an empty result as empty, so the page does not stay on Loading' {
        $script:ViewCache = @{}
        $script:Ui = @{ ChangesView = [pscustomobject]@{ SelectedItem = 'Changes made by agents' }; ChangesAgent = [pscustomobject]@{ SelectedItem = 'All agents' }; ChangesSearch = [pscustomobject]@{ Text = '' }; ChangesGrid = [pscustomobject]@{ ItemsSource = 'unset' }; ChangesCount = [pscustomobject]@{ Text = 'Loading...' }; Period = [pscustomobject]@{ SelectedItem = [pscustomobject]@{ Tag = '7' } } }
        $key = 'perception-agent-policy-changes|7d|'
        $script:ViewCache[$key] = @()
        Show-QueryViewRows 'Changes'
        $script:Ui.ChangesCount.Text | Should -Be '0 rows'
        $script:Ui = $null
    }

    It 'shows why a view cannot be read in the note above the grid, not as a row' {
        $script:ViewCache = @{}; $script:ViewErrors = @{}
        $script:Ui = @{ ChangesView = [pscustomobject]@{ SelectedItem = 'Changes made by agents' }; ChangesAgent = [pscustomobject]@{ SelectedItem = 'All agents' }; ChangesSearch = [pscustomobject]@{ Text = '' }; ChangesGrid = [pscustomobject]@{ ItemsSource = 'unset' }; ChangesCount = [pscustomobject]@{ Text = 'Loading...' }; ChangesEmpty = [pscustomobject]@{ Text = '' }; ChangesEmptyBox = [pscustomobject]@{ Visibility = 'Collapsed' }; Period = [pscustomobject]@{ SelectedItem = [pscustomobject]@{ Tag = '7' } } }
        $key = 'perception-agent-policy-changes|7d|'
        $script:ViewCache[$key] = @()
        $script:ViewErrors[$key] = 'The AuditLogs table is not in the workspace.'
        Show-QueryViewRows 'Changes'
        @($script:Ui.ChangesGrid.ItemsSource).Count | Should -Be 0
        $script:Ui.ChangesCount.Text | Should -Be 'Not available'
        $script:Ui.ChangesEmpty.Text | Should -Be 'The AuditLogs table is not in the workspace.'
        $script:Ui.ChangesEmptyBox.Visibility | Should -Be 'Visible'
        $script:Ui = $null; $script:ViewErrors = @{}
    }

    It 'clears the note of the view shown before while the next view loads' {
        $script:ViewCache = @{}; $script:ViewErrors = @{}
        $script:Ui = @{ ChangesView = [pscustomobject]@{ SelectedItem = 'Changes made by agents' }; ChangesAgent = [pscustomobject]@{ SelectedItem = 'All agents' }; ChangesSearch = [pscustomobject]@{ Text = '' }; ChangesGrid = [pscustomobject]@{ ItemsSource = 'old' }; ChangesCount = [pscustomobject]@{ Text = 'Not available' }; ChangesEmpty = [pscustomobject]@{ Text = 'old note' }; ChangesEmptyBox = [pscustomobject]@{ Visibility = 'Visible' }; Period = [pscustomobject]@{ SelectedItem = [pscustomobject]@{ Tag = '7' } } }
        $script:ViewCache['perception-agent-policy-changes|7d|'] = $null
        Show-QueryViewRows 'Changes'
        $script:Ui.ChangesCount.Text | Should -Be 'Loading...'
        $script:Ui.ChangesEmptyBox.Visibility | Should -Be 'Collapsed'
        $script:Ui.ChangesGrid.ItemsSource | Should -BeNullOrEmpty
        $script:Ui = $null
    }

    It 'shows no rows, not one blank row, for an agent with nothing in the view' {
        $script:ViewCache = @{}
        $script:Ui = @{ ActivityView = [pscustomobject]@{ SelectedItem = 'Defender data tools per agent' }; ActivityAgent = [pscustomobject]@{ SelectedItem = 'Main Agent' }; ActivitySearch = [pscustomobject]@{ Text = '' }; ActivityGrid = [pscustomobject]@{ ItemsSource = 'unset' }; ActivityCount = [pscustomobject]@{ Text = 'Loading...' }; Period = [pscustomobject]@{ SelectedItem = [pscustomobject]@{ Tag = '7' } } }
        $script:ViewCache['perception-agent-tool-activity|7d|'] = @([pscustomobject]@{ AgentName = 'Triage Agent'; Calls = 3 }, [pscustomobject]@{ AgentName = 'Recon Agent'; Calls = 1 })
        Show-QueryViewRows 'Activity'
        @($script:Ui.ActivityGrid.ItemsSource).Count | Should -Be 0
        $script:Ui.ActivityCount.Text | Should -Be '0 rows'
        $text = Get-EmptyViewText -Rows $script:ViewCache['perception-agent-tool-activity|7d|'] -Shown @() -Agent 'Main Agent' -Period '7d'
        $text | Should -BeLike 'Main Agent has no rows in this view in the last 7 days*'
        $text | Should -BeLike '*Agents with rows: Recon Agent (1), Triage Agent (1).'
        $script:Ui = $null
    }
}

Describe 'Column sorting' {
    BeforeAll {
        Initialize-RowComparer
        $rows = @(
            [pscustomobject]@{ Name = 'beta'; Calls = '5'; Failed = 2 }
            [pscustomobject]@{ Name = 'Alpha'; Calls = '40'; Failed = '' }
            [pscustomobject]@{ Name = ''; Calls = '12'; Failed = 7 }
        )
        function Get-SortedNames([string]$Member, [bool]$Descending) {
            $list = [Collections.ArrayList]::new($rows)
            $list.Sort([PerceptionAudit.RowComparer]::new($Member, $Descending))
            @($list | ForEach-Object { $_.Name })
        }
    }
    It 'sorts numbers held as text by value' {
        (Get-SortedNames 'Calls' $false) -join ',' | Should -Be 'beta,,Alpha'
        (Get-SortedNames 'Calls' $true) -join ',' | Should -Be 'Alpha,,beta'
    }
    It 'compares a column that mixes blanks and numbers, keeping blanks last both ways' {
        (Get-SortedNames 'Failed' $false) -join ',' | Should -Be 'beta,,Alpha'
        (Get-SortedNames 'Failed' $true) -join ',' | Should -Be ',beta,Alpha'
    }
    It 'sorts text ignoring case, with blanks last' {
        (Get-SortedNames 'Name' $false) -join ',' | Should -Be 'Alpha,beta,'
        (Get-SortedNames 'Name' $true) -join ',' | Should -Be 'beta,Alpha,'
    }
    It 'sorts a grid and exports rows in the order shown' -Skip:([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        Add-Type -AssemblyName PresentationFramework
        $grid = [Windows.Controls.DataGrid]::new()
        $grid.ItemsSource = $rows
        Set-GridSort -Grid $grid -Member 'Calls' -Direction 'Descending'
        (@(Get-GridRows $grid) | ForEach-Object { $_.Calls }) -join ',' | Should -Be '40,12,5'
    }
}

Describe 'Saved sign-in' {
    It 'keeps the MCP and Azure sign-in in an encrypted file under the data folder, and clears it' {
        $keep = $script:DataRoot
        try {
            $script:DataRoot = Join-Path $TestDrive 'data'
            Initialize-Msal
            $app = [Microsoft.Identity.Client.PublicClientApplicationBuilder]::Create($script:GraphCliClientId).WithAuthority('https://login.microsoftonline.com/organizations').WithRedirectUri('http://localhost').Build()
            Register-SignInCache -App $app | Should -BeTrue
            Get-SignInCachePath | Should -Be (Join-Path $script:DataRoot 'signin')
            Test-Path (Get-SignInCachePath) | Should -BeTrue
            @($app.GetAccountsAsync().GetAwaiter().GetResult()).Count | Should -Be 0
            Clear-SignInCache
            Test-Path (Get-SignInCachePath) | Should -BeFalse
        } finally { $script:DataRoot = $keep }
    }
}

Describe 'Updating' {
    BeforeAll {
        $script:UpdateKeep = $script:DataRoot
        $script:Sha = 'a' * 40
        function Get-RawId { param([byte[]]$Bytes) [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData([byte[]]([Text.Encoding]::ASCII.GetBytes("blob $($Bytes.Length)`0") + $Bytes))).ToLowerInvariant() }
        # A made-up version: its files, the ZIP GitHub would return, and the answers of its API.
        function New-TestVersion { param([hashtable]$Files)
            $script:VersionFiles = $Files
            $script:VersionZip = Join-Path $TestDrive "$([guid]::NewGuid()).zip"
            $zip = [IO.Compression.ZipFile]::Open($script:VersionZip, 'Create')
            try { foreach ($k in $Files.Keys) { $stream = $zip.CreateEntry("Repo-$script:Sha/$k").Open(); $bytes = [Text.Encoding]::UTF8.GetBytes($Files[$k]); $stream.Write($bytes, 0, $bytes.Length); $stream.Dispose() } } finally { $zip.Dispose() }
            $script:Tree = @($Files.Keys | ForEach-Object { [pscustomobject]@{ path = $_; type = 'blob'; mode = '100644'; sha = Get-RawId ([Text.Encoding]::UTF8.GetBytes($Files[$_])) } })
            $script:Checks = @([pscustomobject]@{ status = 'completed'; conclusion = 'success'; app = [pscustomobject]@{ slug = 'github-actions' } }) }
    }
    AfterAll { $script:DataRoot = $script:UpdateKeep }
    BeforeEach {
        $script:DataRoot = Join-Path $TestDrive ([guid]::NewGuid())
        $script:Tool = Join-Path $TestDrive ([guid]::NewGuid()); $null = New-Item -ItemType Directory -Path (Join-Path $script:Tool 'queries')
        $script:ToolScript = Join-Path $script:Tool 'Perception-Operation-Console.ps1'
        $old = [ordered]@{ 'Perception-Operation-Console.ps1' = "'old'`n"; 'Start-Console.cmd' = "same`n"; 'CHANGELOG.md' = "# Changelog`n`n## 2026-12-01`n`n### Changes`n`n- Old entry.`n"; 'queries/a.kql' = "old query`n"; 'my-rates.json' = "{}" }
        foreach ($k in $old.Keys) { [IO.File]::WriteAllText((Join-Path $script:Tool $k), $old[$k]) }
        New-TestVersion @{ 'Perception-Operation-Console.ps1' = "'new'`n"; 'Start-Console.cmd' = "same`n"; 'queries/a.kql' = "new query`n"; 'queries/b.kql' = "added`n"
            'CHANGELOG.md' = "# Changelog`n`n## 2026-12-24`n`n### New features`n`n- **Updates** with ``one`` click.`n`n## 2026-12-01`n`n### Changes`n`n- Old entry.`n" }
        Mock Invoke-RestMethod {
            if ("$Uri" -like '*/commits/main') { [pscustomobject]@{ sha = $script:Sha; commit = [pscustomobject]@{ committer = [pscustomobject]@{ date = '2026-12-24T01:00:00Z' } } } }
            elseif ("$Uri" -like '*/check-runs') { [pscustomobject]@{ check_runs = $script:Checks } }
            else { [pscustomobject]@{ truncated = $false; tree = $script:Tree } } }
        Mock Invoke-WebRequest { Copy-Item -LiteralPath $script:VersionZip -Destination $OutFile }
    }
    It 'fetches a checked version without touching the tool, then installs it and keeps the earlier files' {
        $p = Get-UpdatePackage -ScriptPath $script:ToolScript
        $p.Date | Should -Be '2026-12-24'
        @($p.Changed | Sort-Object) | Should -Be @('CHANGELOG.md', 'Perception-Operation-Console.ps1', 'queries/a.kql', 'queries/b.kql')
        $p.News | Should -Be "2026-12-24 - New features`n- Updates with one click."
        Get-Content -Raw $script:ToolScript | Should -Be "'old'`n"
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter { $Uri -eq "$script:RepoUrl/archive/$script:Sha.zip" }
        Install-UpdatePackage -Package $p -ScriptPath $script:ToolScript
        Get-Content -Raw $script:ToolScript | Should -Be "'new'`n"
        Get-Content -Raw (Join-Path $script:Tool 'queries/b.kql') | Should -Be "added`n"
        Join-Path $script:Tool 'my-rates.json' | Should -Exist
        Get-Content -Raw (Join-Path $script:DataRoot 'previous-version/Perception-Operation-Console.ps1') | Should -Be "'old'`n"
        @((Get-UpdatePackage -ScriptPath $script:ToolScript).Changed).Count | Should -Be 0
    }
    It 'puts the earlier files back when one cannot be written' {
        $p = Get-UpdatePackage -ScriptPath $script:ToolScript
        $lock = [IO.File]::Open($script:ToolScript, 'Open', 'Read', 'Read')
        try { { Install-UpdatePackage -Package $p -ScriptPath $script:ToolScript } | Should -Throw 'The update could not be installed, and the earlier files were put back*' } finally { $lock.Dispose() }
        Get-Content -Raw (Join-Path $script:Tool 'queries/a.kql') | Should -Be "old query`n"
        Join-Path $script:Tool 'queries/b.kql' | Should -Not -Exist
        Get-Content -Raw $script:ToolScript | Should -Be "'old'`n"
    }
    It 'refuses a version that <Name>' -ForEach @(
        @{ Name = 'is still being checked'; Change = { $script:Checks[0].status = 'in_progress' }; Message = '*still being checked*' }
        @{ Name = 'has no checks yet'; Change = { $script:Checks = @() }; Message = '*still being checked*' }
        @{ Name = 'failed its checks'; Change = { $script:Checks[0].conclusion = 'failure' }; Message = '*did not pass its checks*' }
        @{ Name = 'does not match its commit'; Change = { $script:Tree[0].sha = 'b' * 40 }; Message = 'The download does not match*' }
        @{ Name = 'misses a file'; Change = { $script:Tree += [pscustomobject]@{ path = 'more.txt'; type = 'blob'; mode = '100644'; sha = 'b' * 40 } }; Message = 'The download is not complete*' }
        @{ Name = 'names a file outside the folder'; Change = { $script:Tree += [pscustomobject]@{ path = '../evil.ps1'; type = 'blob'; mode = '100644'; sha = 'b' * 40 } }; Message = '*cannot be installed*' }
        @{ Name = 'names an absolute path'; Change = { $script:Tree += [pscustomobject]@{ path = 'C:/evil.ps1'; type = 'blob'; mode = '100644'; sha = 'b' * 40 } }; Message = '*cannot be installed*' }
        @{ Name = 'holds a link'; Change = { $script:Tree[0].mode = '120000' }; Message = '*cannot be installed*' }
        @{ Name = 'does not parse'; Change = { New-TestVersion @{ 'Perception-Operation-Console.ps1' = 'if ('; 'Start-Console.cmd' = 'x'; 'CHANGELOG.md' = 'x' } }; Message = 'The latest version cannot be read by PowerShell*' }
    ) {
        . $Change
        { Get-UpdatePackage -ScriptPath $script:ToolScript } | Should -Throw $Message
        Get-Content -Raw $script:ToolScript | Should -Be "'old'`n"
    }
    It 'updates by itself only when that was chosen, once, and never under another open console' {
        Mock Get-OtherConsole { }
        Mock Complete-ConsoleUpdate { }
        Mock Write-Host { }
        Invoke-AutomaticUpdate -Parameters @{} -ScriptPath $script:ToolScript | Should -BeFalse
        Set-ConsoleSetting -Name 'AutoUpdate' -Value $true
        Invoke-AutomaticUpdate -Parameters @{} -ScriptPath $script:ToolScript | Should -BeTrue
        try { $env:PERCEPTION_UPDATED = '2026-12-24'; Invoke-AutomaticUpdate -Parameters @{} -ScriptPath $script:ToolScript | Should -BeFalse } finally { $env:PERCEPTION_UPDATED = $null }
        Mock Get-OtherConsole { [pscustomobject]@{ ProcessId = 1 } }
        Invoke-AutomaticUpdate -Parameters @{} -ScriptPath $script:ToolScript | Should -BeFalse
        Mock Get-OtherConsole { }
        $script:Checks[0].conclusion = 'failure'
        Invoke-AutomaticUpdate -Parameters @{} -ScriptPath $script:ToolScript | Should -BeFalse
        $null = New-Item -ItemType Directory -Path (Join-Path $script:Tool '.git')
        Get-UpdateBlock -ScriptPath $script:ToolScript | Should -BeLike '*git pull*'
        Should -Invoke Complete-ConsoleUpdate -Times 1 -Exactly
    }
    It 'opens again with the parameters it was started with' {
        @(Get-RestartArgument ([ordered]@{ Gui = [switch]$true; AllowRun = [switch]$true; DeviceCode = [switch]$false; TenantId = 'contoso.com'; ClientId = '' })) | Should -Be @('-AllowRun', '-Gui', '-TenantId', 'contoso.com')
    }
    It 'counts other consoles from this folder, not the ones it was started from' {
        Mock Get-CimInstance {
            $line = "pwsh -File `"$script:ToolScript`" -Gui"
            [pscustomobject]@{ ProcessId = $PID; ParentProcessId = 900001; Name = 'pwsh.exe'; CommandLine = $line }
            [pscustomobject]@{ ProcessId = 900001; ParentProcessId = 900002; Name = 'pwsh.exe'; CommandLine = $line }
            [pscustomobject]@{ ProcessId = 900003; ParentProcessId = 900002; Name = 'pwsh.exe'; CommandLine = $line }
            [pscustomobject]@{ ProcessId = 900004; ParentProcessId = 900002; Name = 'pwsh.exe'; CommandLine = 'pwsh -File C:\other\Perception-Operation-Console.ps1 -Gui' }
            [pscustomobject]@{ ProcessId = 900005; ParentProcessId = 900002; Name = 'pwsh.exe'; CommandLine = "pwsh -File `"$script:ToolScript`" -Collect" } }
        @(Get-OtherConsole -ScriptPath $script:ToolScript).ProcessId | Should -Be @(900003)
    }
    It 'counts a changed query or launcher as a change to the script' {
        $folder = Split-Path -Parent $PSScriptRoot
        Get-ShippedFingerprint -Folder $folder | Should -Be $script:ShippedFingerprint -Because 'a query or Start-Console.cmd changed: set $script:ShippedFingerprint to the value Get-ShippedFingerprint returns'
    }
    It 'shows the notice in the window, and what is new before anything is replaced' -Skip:([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        Add-Type -AssemblyName PresentationFramework
        Initialize-ToneConverter; Set-ConsoleTheme 'Light'
        try {
            $win = New-ConsoleWindow $script:MainXaml
            $script:Ui = Get-NamedElements -Window $win -Xaml $script:MainXaml; $script:Ui['Window'] = $win
            "$($script:Ui.UpdateBar.Visibility)" | Should -Be 'Collapsed'
            Show-UpdateBar 'A newer version of this console is available.'
            Set-ConsoleStatus 'Reading the last 7 days.'
            "$($script:Ui.UpdateBar.Visibility)", $script:Ui.UpdateText.Text | Should -Be @('Visible', 'A newer version of this console is available.')
            $u = New-ConsoleWindow $script:UpdateXaml
            $x = Get-NamedElements -Window $u -Xaml $script:UpdateXaml; $u.Tag = $x
            $package = Get-UpdatePackage -ScriptPath $script:ToolScript
            Show-UpdatePackage -Elements $x -Package $package
            $x.UpdateInstall.IsEnabled | Should -BeTrue
            $x.UpdateNews.Text | Should -BeLike '*Updates with one click.'
            $script:Work = [Collections.Generic.List[object]]::new(); $script:PendingUpdate = $null
            Mock Get-OtherConsole { [pscustomobject]@{ ProcessId = 1 } }
            Start-ConsoleUpdate $u
            $script:PendingUpdate | Should -BeNullOrEmpty
            $x.UpdateNote.Text | Should -BeLike 'Close the other consoles*'
            Mock Get-OtherConsole { }
            Start-ConsoleUpdate $u
            $script:PendingUpdate.Commit | Should -Be $script:Sha
            Show-UpdatePackage -Elements $x -Problem 'Offline'
            $x.UpdateNote.Text | Should -Be 'Offline'
            $u.Close()
        } finally { $script:Ui = $null; $script:PendingUpdate = $null }
    }
}

Describe 'Changes made by agents without the workspace audit tables' {
    BeforeAll {
        $script:AgentApp = '11111111-aaaa-4bbb-8ccc-000000000001'; $script:AgentUser = '11111111-aaaa-4bbb-8ccc-000000000002'
        function New-AuditEvent { param($Id, $User, $App, $Principal, $Operation = 'Add conditional access policy', $At = '2026-11-27T10:00:00Z')
            [pscustomobject]@{ id = $Id; activityDateTime = [datetime]::Parse($At).ToUniversalTime(); activityDisplayName = $Operation; category = 'Policy'; result = 'success'; loggedByService = 'Conditional Access'
                initiatedBy = [pscustomobject]@{ user = $(if ($User) { [pscustomobject]@{ id = $User } }); app = $(if ($App -or $Principal) { [pscustomobject]@{ appId = $App; servicePrincipalId = $Principal; displayName = "O'Agent" } }) }
                targetResources = @([pscustomobject]@{ id = 'p1'; displayName = 'Block device code' }) } }
    }
    BeforeEach {
        $script:PolicyError = 'Response status code does not indicate success: 400 (Bad Request). | BadRequest: Operator source expression should be table or column. Fix semantic errors in your query.'
        Mock Invoke-NamedQuery { if ($Name -eq 'perception-agent-inventory') { [pscustomobject]@{ AgentName = 'Identity Risk Reduction Agent'; EntraAgentID = $script:AgentApp; AgentUserId = $script:AgentUser } } else { throw $script:PolicyError } }
        Mock Get-DirectoryObjectName { @{ $script:AgentApp = [pscustomobject]@{ Name = "O'Agent"; Type = 'agentIdentity' } } }
        $script:AuditUris = [Collections.Generic.List[string]]::new()
        Mock Get-GraphAll { $script:AuditUris.Add([uri]::UnescapeDataString($Uri))
            New-AuditEvent 'e1' -Principal $script:AgentApp.ToUpperInvariant()
            New-AuditEvent 'e1' -Principal $script:AgentApp
            New-AuditEvent 'e2' -User $script:AgentUser -Operation 'Update policy' -At '2026-11-28T10:00:00Z'
            New-AuditEvent 'e3' -Principal '99999999-aaaa-4bbb-8ccc-000000000009'
            New-AuditEvent 'e4' -User $script:AgentUser -Operation 'Get tenant details' }
    }
    It 'reads the Entra audit log, and counts an event once and only when an id is the agent''s' {
        $rows = @(Invoke-PolicyChangeQuery -Parameters @{ window = '7d' })
        $rows.Operation | Should -Be @('Update policy', 'Add conditional access policy')
        $rows.ActorType | Should -Be @('Agent user', 'Agent identity')
        $rows[1].Agent, $rows[1].Target, $rows[1].Source | Should -Be @('Identity Risk Reduction Agent', 'Block device code', 'Entra audit')
        $rows[0].Timestamp | Should -Be '2026-11-28T10:00:00.000Z'
        $script:PolicyChangeNote | Should -BeLike '*Intune changes are not included.'
        $script:AuditUris.Count | Should -Be 1
        $script:AuditUris[0] | Should -BeLike "*initiatedBy/user/id eq '$($script:AgentUser)'*initiatedBy/app/appId eq '$($script:AgentApp)'*initiatedBy/app/displayName eq 'O''Agent'*"
        $since = [datetime]::Parse([regex]::Match($script:AuditUris[0], 'ge (\S+)').Groups[1].Value).ToUniversalTime()
        [Math]::Round(((Get-Date).ToUniversalTime() - $since).TotalDays) | Should -Be 7
    }
    It 'asks for 30 ids and names at a time' {
        Mock Invoke-NamedQuery { if ($Name -eq 'perception-agent-inventory') { 1..40 | ForEach-Object { [pscustomobject]@{ AgentName = 'Agent'; EntraAgentID = ''; AgentUserId = [guid]::NewGuid() } } } else { throw $script:PolicyError } }
        $null = Invoke-PolicyChangeQuery
        @($script:AuditUris | ForEach-Object { [regex]::Matches($_, "user/id eq '").Count }) | Should -Be @(30, 10)
    }
    It 'returns the columns of the query' {
        $kql = Get-QueryText 'perception-agent-policy-changes'
        $rows = @(Invoke-PolicyChangeQuery)
        foreach ($column in $rows[0].PSObject.Properties.Name) { $kql | Should -Match "\b$column\b" }
    }
    It 'uses the workspace when it answers, and keeps every other failure' {
        Mock Invoke-NamedQuery { [pscustomobject]@{ Operation = 'From the workspace' } }
        (Invoke-PolicyChangeQuery).Operation | Should -Be 'From the workspace'
        $script:PolicyChangeNote | Should -Be ''
        Mock Invoke-NamedQuery { throw 'Quota exceeded' }
        { Invoke-PolicyChangeQuery } | Should -Throw 'Quota exceeded'
        Should -Invoke Get-GraphAll -Times 0 -Exactly
    }
    It 'says why when the Entra audit log cannot be read either' {
        Mock Get-GraphAll { throw 'Forbidden' }
        $message = try { Invoke-PolicyChangeQuery } catch { $_.Exception.Message }
        $message | Should -BeLike 'The AuditLogs and IntuneAuditLogs tables are not in*and the Entra audit log could not be read from Microsoft Graph: Forbidden'
        Get-HuntingFailureText -Name 'perception-agent-policy-changes' -Message $message | Should -Be $message
    }
    It 'is marked partial in a collection, and is what the page uses' {
        Mock Write-Source { }
        $rows = @(Invoke-HuntingSource -Name 'perception-agent-policy-changes' -Days 7 -Filter { $_.Operation -eq 'Update policy' })
        $rows.Count | Should -Be 1
        Should -Invoke Write-Source -Times 1 -Exactly -ParameterFilter { $Status -eq 'partial' -and @($Rows).Count -eq 1 -and $ErrorText -like '*Intune changes are not included.' }
        (Get-QueryViews 'Changes' | Where-Object Label -EQ 'Changes made by agents').Command | Should -Be 'Invoke-PolicyChangeQuery'
    }
}

Describe 'Graph error text' {
    It 'keeps the service reason when the error body is indented JSON' {
        $detail = "`n{`n  `"error`": {`n    `"code`": `"BadRequest`",`n    `"message`": `"Operator source expression should be table or column.`"`n  }`n}" -replace '\r?\n', ' '
        $text = Format-GraphError -Summary 'Response status code does not indicate success: 400 (Bad Request).' -Detail $detail
        $text | Should -BeLike '*| BadRequest: Operator source expression should be table or column.'
        Get-HuntingFailureText -Name 'perception-agent-policy-changes' -Message $text | Should -BeLike '*tables are not in the Microsoft Sentinel workspace connected to Defender*'
    }
}

Describe 'Saved results' {
    BeforeAll { $script:KeepRoot = $script:DataRoot; $script:DataRoot = Join-Path $TestDrive 'data' }
    AfterAll { $script:DataRoot = $script:KeepRoot }

    It 'saves rows encrypted per tenant, period and query, and reads them back' -Skip:(-not $IsWindows) {
        $rows = @([pscustomobject]@{ SessionId = 'saved-session-marker-one'; Started = [datetime]'2026-01-02T03:04:05Z'; Calls = 3 }, [pscustomobject]@{ SessionId = 's2'; Started = [datetime]'2026-01-03T00:00:00Z'; Calls = 0 })
        Save-ConsoleResult -Tenant 'contoso.onmicrosoft.com' -Days 7 -Name 'sessions' -Rows $rows
        $path = Get-SavedResultPath -Tenant 'contoso.onmicrosoft.com' -Days 7 -Name 'sessions'
        $path | Should -BeLike (Join-Path $script:DataRoot 'saved*7d-sessions.dat')
        [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($path)) | Should -Not -Match 'saved-session-marker-one'
        $saved = Read-ConsoleResult -Tenant 'contoso.onmicrosoft.com' -Days 7 -Name 'sessions'
        @($saved.Rows).Count | Should -Be 2
        $saved.Rows[0].SessionId | Should -Be 'saved-session-marker-one'
        $saved.Rows[0].Started | Should -BeOfType [datetime]
        $saved.SavedUtc | Should -BeGreaterThan (Get-Date).ToUniversalTime().AddMinutes(-5)
        Read-ConsoleResult -Tenant 'contoso.onmicrosoft.com' -Days 30 -Name 'sessions' | Should -BeNullOrEmpty
        Read-ConsoleResult -Tenant 'fabrikam.onmicrosoft.com' -Days 7 -Name 'sessions' | Should -BeNullOrEmpty
    }

    It 'keeps an empty result, and ignores a damaged file' -Skip:(-not $IsWindows) {
        Save-ConsoleResult -Tenant 'contoso.onmicrosoft.com' -Days 1 -Name 'mcpClients' -Rows @()
        $saved = Read-ConsoleResult -Tenant 'contoso.onmicrosoft.com' -Days 1 -Name 'mcpClients'
        $saved | Should -Not -BeNullOrEmpty
        @($saved.Rows).Count | Should -Be 0
        [IO.File]::WriteAllText((Get-SavedResultPath -Tenant 'contoso.onmicrosoft.com' -Days 1 -Name 'inventory'), 'not encrypted')
        Read-ConsoleResult -Tenant 'contoso.onmicrosoft.com' -Days 1 -Name 'inventory' | Should -BeNullOrEmpty
    }

    It 'keeps the tenant out of the folder name characters it cannot hold' {
        Split-Path -Leaf (Split-Path -Parent (Get-SavedResultPath -Tenant 'A/B:C' -Days 7 -Name 'x')) | Should -Be 'a_b_c'
    }

    It 'deletes every saved result' -Skip:(-not $IsWindows) {
        Save-ConsoleResult -Tenant 'contoso.onmicrosoft.com' -Days 7 -Name 'inventory' -Rows @([pscustomobject]@{ A = 1 })
        Clear-ConsoleResult
        Test-Path (Join-Path $script:DataRoot 'saved') | Should -BeFalse
    }

    It 'says when results are saved, refreshing, or updated' {
        $now = Get-Date '2026-03-04 10:30'
        Get-FreshnessText -Saved @{} -Pending 0 -Now $now | Should -Be 'Updated 10:30'
        $today = (Get-Date).Date.AddHours(9).AddMinutes(5).ToUniversalTime()
        Get-FreshnessText -Saved @{ sessions = $today } -Pending 2 | Should -Be 'Saved results from 09:05, refreshing...'
        Get-FreshnessText -Saved @{ sessions = $today } -Pending 0 | Should -Be 'Some results are from 09:05'
        Format-SavedTime ([datetime]'2026-01-02T03:04:05Z') | Should -Match '^2 Jan \d\d:\d\d$'
    }
}

Describe 'Grid columns' {
    It 'turns property names into readable headers' {
        Get-ColumnHeader 'AgentToolCalls' | Should -BeExactly 'Agent tool calls'
        Get-ColumnHeader 'SessionId' | Should -BeExactly 'Session ID'
        Get-ColumnHeader 'EntraAgentId' | Should -BeExactly 'Entra agent ID'
        Get-ColumnHeader 'StartedUtc' | Should -BeExactly 'Started UTC'
        Get-ColumnHeader 'IPAddress' | Should -BeExactly 'IP address'
        Get-ColumnHeader 'count_' | Should -BeExactly 'Count'
        Get-ColumnHeader 'Status' | Should -BeExactly 'Status'
    }
    It 'gives status and risk values a tone' {
        Initialize-ToneConverter
        [PerceptionAudit.ToneConverter]::Tone('succeeded, completed') | Should -Be 'ok'
        [PerceptionAudit.ToneConverter]::Tone('Available') | Should -Be 'ok'
        [PerceptionAudit.ToneConverter]::Tone('Not consented') | Should -Be 'warn'
        [PerceptionAudit.ToneConverter]::Tone('Not available') | Should -Be 'warn'
        [PerceptionAudit.ToneConverter]::Tone('failed') | Should -Be 'bad'
        [PerceptionAudit.ToneConverter]::Tone('High') | Should -Be 'bad'
        [PerceptionAudit.ToneConverter]::Tone('Medium') | Should -Be 'warn'
        [PerceptionAudit.ToneConverter]::Tone('running') | Should -Be 'run'
        [PerceptionAudit.ToneConverter]::Tone('skipped') | Should -Be 'neutral'
        [PerceptionAudit.ToneConverter]::Tone('') | Should -Be ''
        [PerceptionAudit.ToneConverter]::Tone('OK') | Should -Be 'ok'
        foreach ($t in 'Missing permissions', 'No role', 'Blocked') { [PerceptionAudit.ToneConverter]::Tone($t) | Should -Be 'bad' }
        foreach ($t in 'Check by hand', 'Not found', 'Not checked') { [PerceptionAudit.ToneConverter]::Tone($t) | Should -Be 'warn' }
        foreach ($t in 'No published list', 'Separate setup') { [PerceptionAudit.ToneConverter]::Tone($t) | Should -Be 'neutral' }
    }
    It 'loads the main window with its theme' -Skip:([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        Add-Type -AssemblyName PresentationFramework
        $win = New-ConsoleWindow $script:MainXaml
        $x = Get-NamedElements -Window $win -Xaml $script:MainXaml
        foreach ($n in 'RunsBadge', 'RunsBadgeBox', 'RunModeBadge', 'WorkBar', 'UpdatedText', 'Account', 'ThemeButton', 'AgentFacts', 'AgentPanelTitle') { $x[$n] | Should -Not -BeNullOrEmpty }
        $win.Close()
    }
    It 'opens every window in the light and the dark theme' -Skip:([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        Add-Type -AssemblyName PresentationFramework
        Initialize-ToneConverter
        try {
            foreach ($theme in 'Light', 'Dark') {
                Set-ConsoleTheme $theme
                foreach ($xaml in $script:MainXaml, $script:SessionXaml, $script:CallsXaml, $script:RunsXaml, $script:RunXaml, $script:TenantXaml, $script:UpdateXaml) {
                    $win = New-ConsoleWindow $xaml
                    $win.Background.Color.ToString() | Should -Be ('#FF' + $script:ThemePalette[$theme].Canvas.TrimStart('#'))
                    $win.Close()
                }
            }
        } finally { Set-ConsoleTheme 'Light' }
    }
    It 'recolours open windows at once, both ways, with their cards and labels' -Skip:([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        Add-Type -AssemblyName PresentationFramework
        Initialize-ToneConverter
        try {
            Set-ConsoleTheme 'Light'
            $win = New-ConsoleWindow $script:MainXaml
            $script:Ui = Get-NamedElements -Window $win -Xaml $script:MainXaml; $script:Ui['Window'] = $win
            Mock Get-HomeCards { [pscustomobject]@{ Title = 'Sample'; Value = '3'; Note = 'A note'; Tone = 'bad'; Icon = '!'; Target = 'Sessions' } }
            Show-HomeCards
            $card = $script:Ui.Cards.Children[0]; $label = New-ToneLabel -Text 'failed'
            foreach ($theme in 'Light', 'Dark', 'Light') {
                Set-ConsoleTheme $theme
                $c = $script:ThemePalette[$theme]
                $seen = $win.Background, $script:Ui.Account.Foreground, $card.Background, $card.BorderBrush, $card.Child.Children[0].Background, $card.Child.Children[1].Children[1].Foreground, $label.Background, $label.Child.Foreground
                @($seen | ForEach-Object { '#' + $_.Color.ToString().Substring(3) }) | Should -Be @($c.Canvas, $c.Muted, $c.Surface, $c.Line, $c[(Get-CardColors 'bad').Edge], $c.Ink, $c.BadBg, $c.BadFg)
            }
            $win.Close()
        } finally { $script:Ui = $null; Set-ConsoleTheme 'Light' }
    }
    It 'colours windows only with live references to the theme' {
        $names = @($script:ThemePalette.Light.Keys)
        foreach ($xaml in $script:ConsoleStyles, $script:MainXaml, $script:SessionXaml, $script:CallsXaml, $script:RunsXaml, $script:RunXaml, $script:TenantXaml, $script:UpdateXaml) {
            $xaml | Should -Not -Match ('\{StaticResource (' + ($names -join '|') + ')\}')
            $xaml | Should -Not -Match '="#[0-9A-Fa-f]{6}"'
            foreach ($m in [regex]::Matches($xaml, '\{DynamicResource (\w+)\}')) { $m.Groups[1].Value | Should -BeIn $names }
        }
    }
    It 'offers light, dark and the Windows setting, and applies and keeps the choice' -Skip:([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        Add-Type -AssemblyName PresentationFramework
        Initialize-ToneConverter
        $keep = $script:DataRoot
        try {
            $script:DataRoot = Join-Path $TestDrive 'theme'
            Mock Get-ItemPropertyValue { 0 }
            $script:ThemeChoice = Get-ThemeChoice
            $script:ThemeChoice | Should -Be 'System'
            $win = New-ConsoleWindow $script:MainXaml
            $script:Ui = Get-NamedElements -Window $win -Xaml $script:MainXaml; $script:Ui['Window'] = $win
            $menu = New-ThemeMenu -Button $script:Ui.ThemeButton
            @($menu.Items | ForEach-Object { [Windows.Automation.AutomationProperties]::GetName($_) }) | Should -Be @('Light', 'Dark', 'Use Windows setting')
            @($menu.Items | Where-Object { $_.Header.Children[0].Text }).Tag | Should -Be 'System'
            foreach ($case in @(0, 'Light', 'Light'), @(1, 'Dark', 'Dark'), @(2, 'Dark', 'System')) {
                $menu.Items[$case[0]].RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.MenuItem]::ClickEvent))
                $script:Theme | Should -Be $case[1]
                Get-ThemeChoice | Should -Be $case[2]
            }
            Mock Get-ItemPropertyValue { 1 }
            Sync-SystemTheme
            $script:Theme | Should -Be 'Light'
            Select-ConsoleTheme 'Dark'; Sync-SystemTheme
            $script:Theme | Should -Be 'Dark'
            $win.Close()
        } finally { $script:DataRoot = $keep; $script:Ui = $null; $script:ThemeChoice = 'System'; Set-ConsoleTheme 'Light' }
    }
    It 'has the same colours named in both themes' {
        @($script:ThemePalette.Light.Keys) | Should -Be @($script:ThemePalette.Dark.Keys)
        foreach ($t in 'Light', 'Dark') { foreach ($v in $script:ThemePalette[$t].Values) { $v | Should -Match '^#[0-9A-F]{6}$' } }
    }
    It 'follows the saved theme, or Windows when none is saved' {
        Resolve-ConsoleTheme -Preference 'Dark' | Should -Be 'Dark'
        Resolve-ConsoleTheme -Preference 'Light' | Should -Be 'Light'
        Mock Get-ItemPropertyValue { 0 }
        Resolve-ConsoleTheme -Preference 'System' | Should -Be 'Dark'
        Mock Get-ItemPropertyValue { 1 }
        Resolve-ConsoleTheme -Preference '' | Should -Be 'Light'
    }
    It 'saves settings in the data folder' {
        $keep = $script:DataRoot
        try {
            $script:DataRoot = Join-Path $TestDrive 'settings'
            (Get-ConsoleSetting).Count | Should -Be 0
            Set-ConsoleSetting -Name 'Theme' -Value 'Dark'
            (Get-ConsoleSetting)['Theme'] | Should -Be 'Dark'
        } finally { $script:DataRoot = $keep }
    }
}

Describe 'Stop session' {
    BeforeAll { $script:Sid = '12345678-1111-2222-3333-444444444444' }
    It 'asks Perception to stop a running session' {
        Mock Invoke-Graph { if ($Method -eq 'POST') { [pscustomobject]@{ id = $script:Sid; status = 'running'; statusDetail = '' } } else { [pscustomobject]@{ id = $script:Sid; status = 'running'; statusDetail = '' } } }
        $r = Stop-PerceptionSession -SessionId $script:Sid
        $r.Requested | Should -BeTrue
        Should -Invoke Invoke-Graph -Times 1 -ParameterFilter { $Method -eq 'POST' -and $Uri -like "*/security/agenticSecurity/sessions/$($script:Sid)/cancel" -and $null -eq $Body }
        Get-StopResultText $r | Should -BeLike 'Stop requested for session*failed, stopped.'
    }
    It 'leaves a finished session as it is' {
        Mock Invoke-Graph { [pscustomobject]@{ id = $script:Sid; status = 'succeeded'; statusDetail = 'completed' } }
        $r = Stop-PerceptionSession -SessionId $script:Sid
        $r.Requested | Should -BeFalse
        Should -Invoke Invoke-Graph -Times 0 -ParameterFilter { $Method -eq 'POST' }
        Get-StopResultText $r | Should -BeLike '*had already finished (succeeded, completed)*'
    }
    It 'refuses anything that is not a session id' {
        { Stop-PerceptionSession -SessionId '../sessions' } | Should -Throw '*Not a session id*'
    }
    It 'has a Stop session button on the Sessions page, the session window and the Runs window' -Skip:([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        Add-Type -AssemblyName PresentationFramework
        foreach ($pair in @(@($script:MainXaml, 'SessionStop'), @($script:SessionXaml, 'StopSession'), @($script:RunsXaml, 'RunsStop'))) {
            $win = New-ConsoleWindow $pair[0]
            $x = Get-NamedElements -Window $win -Xaml $pair[0]
            $x[$pair[1]] | Should -Not -BeNullOrEmpty
            $win.Close()
        }
    }
}

Describe 'Agent panel, session labels and row menus' {
    It 'groups the facts of an agent, with risk as a label' {
        $row = [pscustomobject]@{ Agent = 'Triage'; Coverage = 'Full'; RiskIndicators = 'Unusual sign-in'; Platform = 'Microsoft Perception'; Lifecycle = 'Active'; AgentUser = ''; Events = 12000; AgentToolCalls = 40; DataToolCalls = 3; LastActivity = '2026-01-02'; EntraAgentId = 'id-1' }
        $facts = @(Get-AgentFacts $row)
        @($facts | Select-Object -ExpandProperty Group -Unique) | Should -Be @('Identity', 'Risk', 'Activity, last 30 days')
        ($facts | Where-Object Label -eq 'Agent user') | Should -BeNullOrEmpty
        ($facts | Where-Object Label -eq 'Active risk indicators').Tone | Should -Be 'bad'
        ($facts | Where-Object Label -eq 'Events').Value | Should -Be '12k'
        $row.RiskIndicators = ''
        ((Get-AgentFacts $row) | Where-Object Label -eq 'Active risk indicators').Value | Should -Be 'None'
    }
    It 'labels a session by status, start, playbook, length, agents and failures' {
        $labels = @(Get-SessionLabels ([pscustomobject]@{ Status = 'completed'; StartedBy = 'a@x'; Playbook = 'Triage'; Minutes = 4; Agents = 'One, Two'; FailedTools = 2 }))
        $labels.Text | Should -Be @('completed', 'Started by a person', 'Playbook: Triage', '4 min', '2 agents', '2 failed tool calls')
        ($labels | Where-Object Text -eq '2 failed tool calls').Tone | Should -Be 'bad'
        $auto = @(Get-SessionLabels ([pscustomobject]@{ StartedBy = ''; Initiation = 'Automated'; Agents = 'One'; Minutes = ''; FailedTools = 0 }))
        $auto.Text | Should -Be @('Automated or started by an agent', 'One')
        @(Get-SessionLabels ([pscustomobject]@{ StartedBy = ''; Agents = 'One'; Minutes = '' })).Text | Should -Be @('Starter not known', 'One')
    }
    It 'copies a value or a whole row' {
        $item = [pscustomobject]@{ Agent = 'Triage'; Tools = '["a","b"]' }
        Get-RowCopyText -Item $item -Column 'Tools' | Should -Be 'a, b'
        Get-RowCopyText -Item $item | Should -Be ("Agent: Triage{0}Tools: a, b" -f [Environment]::NewLine)
        Get-RowCopyText -Item $null | Should -Be ''
    }
    It 'adds a row menu to every grid, with the page actions first' -Skip:([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        Add-Type -AssemblyName PresentationFramework
        $win = New-ConsoleWindow $script:MainXaml
        $x = Get-NamedElements -Window $win -Xaml $script:MainXaml
        Enable-GridSorting $x
        $x.SessionGrid.ContextMenu | Should -Not -BeNullOrEmpty
        Set-RowActions -Grid $x.SessionGrid -Actions @(@('Details...', $x.OpenSession))
        $x.SessionGrid.ContextMenu.Tag.Actions[0].Header | Should -Be 'Details...'
        $row = [pscustomobject]@{ SessionId = 's-1'; Agents = 'One' }
        $x.SessionGrid.ItemsSource = @($row)
        $x.SessionGrid.SelectedItem = $row
        $menu = $x.SessionGrid.ContextMenu
        $menu.Tag.Column = 'SessionId'
        $menu.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.ContextMenu]::OpenedEvent)))
        @($menu.Items | ForEach-Object { "$($_.Header)" }) | Should -Be @('Details...', '', 'Copy value', 'Copy row')
        Mock Set-Clipboard { $script:Copied = $Value }
        $menu.Items[2].RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.MenuItem]::ClickEvent)))
        $script:Copied | Should -Be 's-1'
        $win.Close()
    }
}

Describe 'Session inputs' {
    It 'masks sign-in details, custom headers and values that read like credentials' {
        $inputs = @(
            [pscustomobject]@{ kind = 'target'; value = 'https://app.contoso.example'; displayName = '' }
            [pscustomobject]@{ kind = 'authentication'; value = '{"user":"tester","password":"P@ss"}'; displayName = 'Sign-in' }
            [pscustomobject]@{ kind = 'customHeader'; value = 'X-Api: abc'; displayName = '' }
            [pscustomobject]@{ kind = 'keyword'; value = 'Authorization: Bearer eyJabc'; displayName = '' }
            [pscustomobject]@{ kind = 'defenderIncidentId'; value = '42'; displayName = '' }
            $null
        )
        $text = Format-SessionInput $inputs
        $text | Should -Be 'target=https://app.contoso.example; authentication=[masked]; customHeader=[masked]; keyword=[masked]; defenderIncidentId=42'
        $text | Should -Not -Match 'P@ss|abc'
    }
    It 'masks inputs in a session row' {
        $row = ConvertTo-SessionRow -SessionRecord ([pscustomobject]@{ id = 's1' }) -Runs @() -Inputs @([pscustomobject]@{ kind = 'authentication'; value = 'secret' }) -OutputCount 0
        $row.Inputs | Should -Be 'authentication=[masked]'
    }
}

Describe 'Object names' {
    It 'fills names and real types from Graph and explains a lookup of the wrong type' {
        $rows = @(
            [pscustomobject]@{ ObjectType = 'servicePrincipals'; ObjectId = 'AAAAAAAA-0000-0000-0000-000000000001'; ObjectName = ''; ObjectKind = ''; Failed = 2; Succeeded = 0; FailureCodes = '[404]'; FailureMeaning = 'Not found: the object no longer exists or the id is wrong' }
            [pscustomobject]@{ ObjectType = 'groups'; ObjectId = 'aaaaaaaa-0000-0000-0000-000000000002'; ObjectName = 'Executives'; ObjectKind = 'group'; Failed = 0; Succeeded = 3; FailureCodes = '[]'; FailureMeaning = '' }
            [pscustomobject]@{ ObjectType = 'users'; ObjectId = 'aaaaaaaa-0000-0000-0000-000000000003'; ObjectName = ''; ObjectKind = ''; Failed = 1; Succeeded = 0; FailureCodes = '[404]'; FailureMeaning = 'Not found: the object no longer exists or the id is wrong' }
            [pscustomobject]@{ ObjectType = 'directoryRoleTemplates'; ObjectId = 'aaaaaaaa-0000-0000-0000-000000000004'; ObjectName = ''; ObjectKind = ''; Failed = 0; Succeeded = 1; FailureCodes = '[]'; FailureMeaning = '' }
        )
        $found = @{
            'aaaaaaaa-0000-0000-0000-000000000001' = [pscustomobject]@{ Name = 'Contoso blueprint'; Type = 'agentIdentityBlueprint' }
            'aaaaaaaa-0000-0000-0000-000000000004' = [pscustomobject]@{ Name = 'User Administrator'; Type = 'roleDefinition' }
        }
        $out = Add-ObjectName -Rows $rows -Found $found
        $out[0].ObjectName | Should -Be 'Contoso blueprint'
        $out[0].ObjectKind | Should -Be 'agentIdentityBlueprint'
        $out[0].NameSource | Should -Be 'Microsoft Graph'
        $out[0].FailureMeaning | Should -Be 'Not found: the id is an agent identity blueprint, asked for as servicePrincipals'
        $out[1].NameSource | Should -Be 'Defender exposure graph'
        $out[2].ObjectName | Should -Be '(not in the directory)'
        $out[3].ObjectName | Should -Be 'User Administrator'
    }
    It 'runs the objects view through the name lookup' {
        (Get-QueryViews 'Activity' | Where-Object Label -eq 'Objects each agent touched').Command | Should -Be 'Invoke-ObjectsTouchedQuery'
    }
}

Describe 'Work items' {
    It 'sends throttled reads in a batch again and keeps the ones that worked' {
        $script:calls = 0
        Mock Wait-Responsive {}
        Mock Invoke-Graph {
            $script:calls++
            $reqs = @($Body.requests)
            [pscustomobject]@{ responses = @($reqs | ForEach-Object {
                $status = if ($script:calls -eq 1 -and $_.id -eq '2') { 429 } elseif ($_.url -like '*missing*') { 404 } else { 200 }
                [pscustomobject]@{ id = $_.id; status = $status; body = [pscustomobject]@{ title = "T $($_.url)" }; headers = [pscustomobject]@{ 'Retry-After' = '1' } } }) }
        }
        $out = Invoke-GraphBatch @{ a = '/a'; b = '/b'; c = '/missing' }
        $out.Keys.Count | Should -Be 2
        $script:calls | Should -Be 2
    }
    It 'names incidents and users from Graph, leaves alerts for the background step, and says where each name came from' {
        $rows = @(
            [pscustomobject]@{ ItemType = 'Incident'; Item = '42'; ItemName = ''; Detail = '' }
            [pscustomobject]@{ ItemType = 'Alert'; Item = 'da1'; ItemName = ''; Detail = '' }
            [pscustomobject]@{ ItemType = 'Alert'; Item = 'da2'; ItemName = 'Known alert'; Detail = 'High severity, MDE' }
            [pscustomobject]@{ ItemType = 'IP address'; Item = '10.0.0.1'; ItemName = ''; Detail = '' }
        )
        Mock Invoke-GraphBatch { @{ 'Incident|42' = [pscustomobject]@{ displayName = 'Ransomware on host'; severity = 'high'; status = 'active' } } }
        $out = Add-WorkItemName -Rows $rows
        $out[0].ItemName | Should -Be 'Ransomware on host'
        $out[0].Detail | Should -Be 'high severity, active'
        $out[0].NameSource | Should -Be 'Microsoft Graph'
        $out[1].ItemName | Should -Be ''
        $out[2].NameSource | Should -Be 'Defender hunting'
        Should -Invoke Invoke-GraphBatch -Times 1 -ParameterFilter { $Requests.Keys -notcontains 'Alert|da1' }
        Mock Invoke-GraphBatch { @{ 'Alert|da1' = [pscustomobject]@{ title = 'Suspicious sign-in'; severity = 'medium'; serviceSource = 'microsoftDefenderForIdentity' } } }
        $out = Add-AlertName -Rows $out
        $out[1].ItemName | Should -Be 'Suspicious sign-in'
        $out[0].NameSource | Should -Be 'Microsoft Graph'
    }
}

Describe 'Directory work items' {
    It 'names directory objects in one lookup, gives the real type, and marks ids not in the directory' {
        $rows = @(
            [pscustomobject]@{ ItemType = 'Application'; Item = 'aaaaaaaa-0000-0000-0000-00000000000a'; ItemName = ''; Detail = ''; Failed = 0 }
            [pscustomobject]@{ ItemType = 'User'; Item = 'aaaaaaaa-0000-0000-0000-00000000000b'; ItemName = ''; Detail = ''; Failed = 2 }
            [pscustomobject]@{ ItemType = 'User'; Item = 'aaronb'; ItemName = ''; Detail = ''; Failed = 0 }
        )
        Mock Get-DirectoryObjectName { @{ 'aaaaaaaa-0000-0000-0000-00000000000a' = [pscustomobject]@{ Name = 'Contoso blueprint'; Type = 'agentIdentityBlueprint' } } }
        Mock Invoke-GraphBatch { @{} }
        $out = Add-WorkItemName -Rows $rows
        $out[0].ItemName | Should -Be 'Contoso blueprint'
        $out[0].Detail | Should -Be 'agentIdentityBlueprint'
        $out[1].ItemName | Should -Be '(not in the directory)'
        $out[2].ItemName | Should -Be ''
        Should -Invoke Get-DirectoryObjectName -Times 1 -ParameterFilter { @($Ids).Count -eq 2 }
    }
    It 'keeps the rows when the directory cannot be read' {
        Mock Get-DirectoryObjectName { throw 'Forbidden' }
        Mock Invoke-GraphBatch { @{} }
        $out = Add-WorkItemName -Rows @([pscustomobject]@{ ItemType = 'Group'; Item = 'aaaaaaaa-0000-0000-0000-00000000000c'; ItemName = ''; Detail = ''; Failed = 1 })
        $out[0].ItemName | Should -Be ''
    }
}

Describe 'Home cards' {
    It 'opens a page for every card, and the view behind the number where there is one' {
        $data = @{ sessions = @(); consumption = @([pscustomobject]@{ ModelCalls = 1; FailedModelCalls = 0; ToolCalls = 2; McpToolCalls = 1; FailedToolCalls = 0 }); inventory = @(); mcpClients = @(); policyChanges = @() }
        $cards = @(Get-HomeCards -Data $data -Errors @{})
        foreach ($c in $cards) { $c.Target | Should -Not -Be 'Home' }
        ($cards | Where-Object Title -eq 'Tool calls').Target | Should -Be 'Activity|All tool calls per agent'
        ($cards | Where-Object Title -eq 'Model calls').Target | Should -Be 'Sessions'
        ($cards | Where-Object Title -eq 'Playbooks').Note | Should -BeLike 'Select to load*'
        $data['playbooks'] = @([pscustomobject]@{ Playbook = 'Triage alert'; Sessions = 22 }, [pscustomobject]@{ Playbook = 'Investigate attack'; Sessions = 38 })
        $pb = @(Get-HomeCards -Data $data -Errors @{}) | Where-Object Title -eq 'Playbooks'
        $pb.Value | Should -Be '2'
        $pb.Note | Should -Be '60 sessions in the period; most run: Investigate attack (38)'
        $pb.Target | Should -Be 'Playbooks'
        foreach ($c in $cards | Where-Object { $_.Target -match '\|' }) {
            $page, $view = $c.Target -split '\|', 2
            @(Get-QueryViews $page | ForEach-Object Label) | Should -Contain $view
        }
    }
}

Describe 'Playbooks' {
    BeforeAll {
        $pb = [pscustomobject]@{ id = 'g1'; uniqueName = 'analyze-article'; displayName = 'Extract threat intelligence'; description = 'Extract threats.'; webUrl = 'https://example.test/p'
            triggers = @([pscustomobject]@{ inputs = @([pscustomobject]@{ displayName = 'Threat intelligence trigger'; acceptedInputTypes = @('defenderThreatIntelligenceId'); required = $true }) })
            agents = @([pscustomobject]@{ id = 'Microsoft.Defender.MainAgent' }, [pscustomobject]@{ id = 'Microsoft.Defender.InvestigationAgent' }) }
        $s1 = [pscustomobject]@{ id = 'S1'; status = 'succeeded'; statusDetail = 'completed'; createdAt = '2026-11-27T17:13:26.8+04:00'; displayName = 'x'
            inputs = @([pscustomobject]@{ type = 'defenderThreatIntelligenceId'; value = 'v1'; displayName = 'Example article' }); tags = @('method:Manual', 'playbookId=analyze-article') }
    }
    It 'turns a playbook into a row with registry agent names and its inputs' {
        $r = ConvertTo-PlaybookRow $pb
        $r.Agents | Should -Be 'Main Agent, Attack Investigation Agent'
        $r.Inputs | Should -Be 'Threat intelligence trigger (defenderThreatIntelligenceId, required)'
        $r.PlaybookKey | Should -Be 'analyze-article'
    }
    It 'says whether a playbook can be run from the console, and why not' {
        $run = [pscustomobject]@{ Playbook = 'Extract threat intelligence'; UniqueName = 'analyze-article'; CanRun = $true; Via = 'Graph'; Description = ''; Reason = '' }
        $r = ConvertTo-PlaybookRow -Playbook $pb -Run $run
        $r.RunHere | Should -Be 'Available'
        $r.HowToRun | Should -Be 'Run playbook... in Run mode'
        $r.Description | Should -Be 'Extract threats.'
        $run.Via = 'Mcp'
        (ConvertTo-PlaybookRow -Playbook $pb -Run $run).HowToRun | Should -BeLike '*through the Perception MCP server'
        $portal = ConvertTo-PlaybookRow -Run ([pscustomobject]@{ Playbook = 'Hunt'; UniqueName = 'hunt'; CanRun = $false; Reason = 'Portal reason'; Agents = 'Hunting Agent'; Inputs = 'None'; WebUrl = 'https://security.microsoft.com/x' })
        $portal.RunHere, $portal.HowToRun, $portal.Agents, $portal.Inputs, $portal.PlaybookKey, $portal.PortalLink | Should -Be @('Portal only', 'Portal reason', 'Hunting Agent', '', 'hunt', 'https://security.microsoft.com/x')
    }
    It 'names the incident remediation agent as the portal does' {
        ConvertTo-AgentDisplayName 'Microsoft.Defender.IncidentPrioritizationAgent' | Should -Be 'Incident Remediation Agent'
        ConvertTo-AgentDisplayName 'Microsoft.Defender.ThreatHuntingAgent' | Should -Be 'Threat Hunting Agent'
    }
    It 'reads the playbook, start method and inputs from a session, in UTC' {
        $m = ConvertTo-McpSessionRow $s1
        $m.PlaybookKey | Should -Be 'analyze-article'
        $m.StartedHow | Should -Be 'Manual'
        $m.Status | Should -Be 'succeeded, completed'
        $m.Inputs | Should -Be 'Example article'
        $m.Created | Should -BeLike '2026-11-27T13:13:26*'
    }
    It 'reads an input that is only in a tag, and the CVEs in the session name' {
        $s = [pscustomobject]@{ id = 'S9'; status = 'succeeded'; displayName = 'Reduce exposures risk - Shield devices with critical CVEs (CVE-2099-0001, CVE-2099-0002)'; inputs = $null
            tags = @('input:exposures-risk-request=synthetic:apply-shielding-on-devices', 'method:Manual', 'playbookId=reduce-exposures-risk') }
        (ConvertTo-McpSessionRow $s).Inputs | Should -Be 'Exposures risk request: apply shielding on devices; CVEs: CVE-2099-0001, CVE-2099-0002'
    }
    It 'treats a status with its detail as finished' {
        Test-RunFinished 'succeeded, completed' | Should -BeTrue
        Test-RunFinished 'failed, stopped' | Should -BeTrue
        Test-RunFinished 'running' | Should -BeFalse
    }
    It 'adds the playbook columns to the session rows by session id' {
        $m = ConvertTo-McpSessionRow $s1; $m | Add-Member -NotePropertyName Playbook -NotePropertyValue 'Extract threat intelligence'
        $rows = @(Merge-SessionPlaybook -Rows @([pscustomobject]@{ Started = 't'; SessionId = 's1'; Agents = 'Main Agent' }, [pscustomobject]@{ Started = 't2'; SessionId = 's2'; Agents = 'Recon Agent' }) -McpSessions @($m))
        $rows[0].Playbook | Should -Be 'Extract threat intelligence'
        $rows[0].PSObject.Properties.Name[1] | Should -Be 'Playbook'
        $rows[1].Playbook | Should -Be ''
        $rows[1].Agents | Should -Be 'Recon Agent'
    }
    Context 'the list from every source' {
        BeforeEach {
            Mock Get-Date { [datetime]'2026-11-28T00:00:00Z' } -ParameterFilter { -not $Date }
            Mock Read-RunList { }
            $script:PageSessions = @($s1, ([pscustomobject]@{ id = 'old'; createdAt = '2020-01-01T00:00:00Z'; tags = @() }))
            Mock Invoke-McpTool { if ($Name -eq 'list_playbooks') { [pscustomobject]@{ value = @($pb) } } else { [pscustomobject]@{ value = $script:PageSessions } } }
            Mock Get-GraphAll { [pscustomobject]@{ id = 'g1'; uniqueName = 'analyze-article'; displayName = 'Extract threat intelligence'; acceptedInputTypes = @('defenderThreatIntelligenceId') }
                [pscustomobject]@{ id = 'g2'; uniqueName = 'detect-emerging-threats'; displayName = 'Detect emerging threats'; acceptedInputTypes = @('defenderThreatIntelligenceId') } }
        }
        It 'counts the sessions of each playbook in the period' {
            $d = Get-PlaybookData -Days 7
            $p = @($d.Playbooks | Where-Object PlaybookKey -EQ 'analyze-article')
            $p.Count | Should -Be 1
            $p[0].Sessions | Should -Be 1
            $p[0].Manual | Should -Be 1
            @($d.Sessions).Count | Should -Be 1
            $d.Sessions[0].Playbook | Should -Be 'Extract threat intelligence'
        }
        It 'lists a playbook that only Microsoft Graph or only the portal offers, with whether it can be run here' {
            $list = (Get-PlaybookData -Days 7).Playbooks
            $detect = @($list | Where-Object PlaybookKey -EQ 'detect-emerging-threats')
            $detect.Count | Should -Be 1
            $detect[0].RunHere | Should -Be 'Available'
            $detect[0].Agents | Should -Be 'Threat Intelligence Agent, Detection Authoring Agent'
            $hunt = @($list | Where-Object PlaybookKey -EQ 'hunt-threat-activity')
            $hunt.Count | Should -Be 1
            $hunt[0].RunHere | Should -Be 'Portal only'
            $hunt[0].HowToRun | Should -BeLike 'Only the Defender portal offers it so far, so start it there*'
            $hunt[0].PortalLink | Should -Be 'https://security.microsoft.com/perception/playbooks?playbookId=hunt-threat-activity'
            @($list | Where-Object PlaybookKey -EQ 'remediate-ai-driven-attack')[0].HowToRun | Should -BeLike '*does not list it in every tenant yet*'
            @($list | Group-Object PlaybookKey | Where-Object Count -GT 1).Count | Should -Be 0
            $list[0].RunHere | Should -Be 'Available'
        }
        It 'counts a session with no start method as manual only when the console started it' {
            Mock Read-RunList { [pscustomobject]@{ SessionId = 's-mine' } }
            $user = [pscustomobject]@{ user = [pscustomobject]@{ id = 'u1' } }
            $script:PageSessions = @(
                [pscustomobject]@{ id = 'S-MINE'; createdAt = '2026-11-27T10:00:00Z'; tags = @('playbookId=analyze-article'); initiatedBy = $user }
                [pscustomobject]@{ id = 'S-OTHER'; createdAt = '2026-11-27T10:00:00Z'; tags = @('playbookId=analyze-article'); initiatedBy = $user })
            $d = Get-PlaybookData -Days 7
            @($d.Sessions).StartedHow | Should -Be @('Manual', 'Not recorded')
            $p = @($d.Playbooks | Where-Object PlaybookKey -EQ 'analyze-article')[0]
            $p.Sessions, $p.Manual, $p.NotRecorded, $p.Automated | Should -Be @(2, 1, 1, 0)
            Should -Invoke Read-RunList -Times 1 -Exactly -ParameterFilter { $Days -eq 7 }
        }
        It 'names the sessions of a playbook only the portal offers' {
            $script:PageSessions = @([pscustomobject]@{ id = 'S8'; createdAt = '2026-11-27T10:00:00Z'; tags = @('playbookId=hunt-threat-activity', 'method:Manual') })
            $d = Get-PlaybookData -Days 7
            $d.Sessions[0].Playbook | Should -Be 'Hunt for a threat'
            @($d.Playbooks | Where-Object PlaybookKey -EQ 'hunt-threat-activity')[0].Sessions | Should -Be 1
        }
        It 'names and lists a playbook that only a session names' {
            $script:PageSessions = @('S6', 'S7' | ForEach-Object { [pscustomobject]@{ id = $_; createdAt = '2026-11-27T10:00:00Z'; tags = @('playbookId=brand-new-thing') } })
            $d = Get-PlaybookData -Days 7
            $d.Sessions[0].Playbook | Should -Be 'Brand new thing (not in the playbook catalog)'
            $new = @($d.Playbooks | Where-Object PlaybookKey -EQ 'brand-new-thing')
            $new.Count | Should -Be 1
            $new[0].Sessions | Should -Be 2
            $new[0].RunHere | Should -Be 'Portal only'
        }
        It 'still lists the playbooks, as not checked, when Microsoft Graph cannot be read' {
            Mock Get-GraphAll { throw 'Forbidden' }
            $list = (Get-PlaybookData -Days 7).Playbooks
            @($list | Where-Object PlaybookKey -EQ 'analyze-article').Count | Should -Be 1
            @($list.RunHere | Select-Object -Unique) | Should -Be @('Not checked')
            $list[0].HowToRun | Should -BeLike 'The Perception API could not be read: *Forbidden*'
            Get-PlaybookCountText -Shown 1 -Rows $list | Should -BeLike '*could not be checked'
        }
        It 'adds the sessions older than the 7 days the MCP server returns, once each' {
            Mock Get-PerceptionSessionList {
                [pscustomobject]@{ id = 'S1'; status = 'succeeded'; createdDateTime = [datetime]'2026-11-20T10:00:00Z'; tags = @('playbookId=analyze-article') }
                [pscustomobject]@{ id = 'S0'; status = 'succeeded'; statusDetail = 'completed'; createdDateTime = [datetime]::new(2026, 11, 10, 9, 30, 0, [DateTimeKind]::Utc); displayName = 'Older'; tags = @('playbookId=analyze-article', 'method:Manual') }
            }
            $d = Get-PlaybookData -Days 30
            @($d.Sessions | Sort-Object SessionId).SessionId | Should -Be @('S0', 'S1')
            @($d.Sessions | Where-Object SessionId -EQ 'S0')[0].Created | Should -BeLike '2026-11-10T09:30:00*'
            @($d.Playbooks | Where-Object PlaybookKey -EQ 'analyze-article')[0].Sessions | Should -Be 2
            $d.Note | Should -BeNullOrEmpty
            Mock Get-PerceptionSessionList { throw 'Forbidden' }
            $d = Get-PlaybookData -Days 30
            @($d.Sessions).Count | Should -Be 1
            $d.Note | Should -BeLike 'Sessions older than 7 days could not be read*'
            $null = Get-PlaybookData -Days 7
            Should -Invoke Get-PerceptionSessionList -Times 2 -Exactly
        }
        It 'counts the playbooks that can be run from here' {
            $rows = 'Available', 'Available', 'Portal only' | ForEach-Object { [pscustomobject]@{ RunHere = $_ } }
            Get-PlaybookCountText -Shown 3 -Rows $rows | Should -Be '3 of 3 playbooks; 2 can be run from here in Run mode, the others in the Defender portal'
        }
    }
}

Describe 'Tenants' {
    BeforeEach {
        $script:SavedSignInPath = Join-Path $TestDrive '.mg/mg.authrecord.json'
        $script:DataRoot = Join-Path $TestDrive 'data'
        Remove-Item -Recurse -Force -LiteralPath (Join-Path $TestDrive '.mg'), $script:DataRoot -ErrorAction SilentlyContinue
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $TestDrive '.mg')
    }
    It 'lists tenants with a kept sign-in and those in tenants.json, once each' {
        '{"username":"a@contoso.com","tenantId":"11111111-1111-1111-1111-111111111111"}' | Set-Content (Join-Path $TestDrive '.mg/mg.authrecord.json')
        '{"username":"b@fabrikam.com","tenantId":"22222222-2222-2222-2222-222222222222"}' | Set-Content (Join-Path $TestDrive '.mg/mg.authrecord.22222222-2222-2222-2222-222222222222.json')
        Save-KnownTenant -TenantId '11111111-1111-1111-1111-111111111111' -Name 'Contoso' -Domain 'contoso.onmicrosoft.com' -Account 'a@contoso.com'
        $r = @(Get-KnownTenants)
        $r.Count | Should -Be 2
        ($r | Where-Object TenantId -EQ '11111111-1111-1111-1111-111111111111').Label | Should -Be 'Contoso (contoso.onmicrosoft.com)'
        ($r | Where-Object TenantId -EQ '22222222-2222-2222-2222-222222222222').Label | Should -Be '22222222-2222-2222-2222-222222222222'
    }
    It 'keeps a name already saved when a later save has none, and saves no token' {
        Save-KnownTenant -TenantId '11111111-1111-1111-1111-111111111111' -Name 'Contoso' -Domain 'contoso.com' -Account 'a@contoso.com'
        Save-KnownTenant -TenantId '11111111-1111-1111-1111-111111111111' -Account 'a@contoso.com'
        $saved = @(Get-Content -Raw (Join-Path $script:DataRoot 'tenants.json') | ConvertFrom-Json)
        $saved.Count | Should -Be 1
        $saved[0].Name | Should -Be 'Contoso'
        @($saved[0].PSObject.Properties.Name) | Should -Be @('TenantId', 'Name', 'Domain', 'Account', 'LastUsedUtc')
    }
    It 'ignores a tenant id that is not a GUID' {
        Save-KnownTenant -TenantId 'not-a-guid' -Name 'x'
        Join-Path $script:DataRoot 'tenants.json' | Should -Not -Exist
    }
    It 'accepts a GUID or a domain, and nothing else' {
        Test-TenantInput '11111111-1111-1111-1111-111111111111' | Should -BeNullOrEmpty
        Test-TenantInput ' contoso.onmicrosoft.com ' | Should -BeNullOrEmpty
        Test-TenantInput '' | Should -BeLike 'Enter*'
        foreach ($bad in 'contoso', 'contoso.com; calc', '-x.com', '"a.com"', 'a..com') { Test-TenantInput $bad | Should -BeLike 'That is not*' }
    }
    It 'opens the console again for the tenant through Start-Console.cmd, keeping Run mode and the device code' {
        $folder = Join-Path $TestDrive 'tool'
        $null = New-Item -ItemType Directory -Force -Path $folder
        $script = Join-Path $folder 'Perception-Operation-Console.ps1'
        Set-Content -LiteralPath (Join-Path $folder 'Start-Console.cmd') -Value '@echo off'
        $c = Get-SwitchCommand -Tenant 'fabrikam.onmicrosoft.com' -AllowRun -DeviceCode -NoSavedResults -ScriptPath $script
        $c.FilePath | Should -Be (Join-Path $folder 'Start-Console.cmd')
        $c.ArgumentList | Should -Be '-TenantId fabrikam.onmicrosoft.com -AllowRun -DeviceCode -NoSavedResults'
        (Get-SwitchCommand -Tenant 'fabrikam.onmicrosoft.com' -ScriptPath $script).ArgumentList | Should -Be '-TenantId fabrikam.onmicrosoft.com'
    }
    It 'falls back to PowerShell with -Gui where there is no Start-Console.cmd, and refuses a bad tenant' {
        $script = Join-Path $TestDrive 'other folder/Perception-Operation-Console.ps1'
        $c = Get-SwitchCommand -Tenant '11111111-1111-1111-1111-111111111111' -ScriptPath $script
        $c.ArgumentList | Should -BeLike "-NoProfile -STA -File `"$script`" -Gui -TenantId 11111111-1111-1111-1111-111111111111"
        { Get-SwitchCommand -Tenant 'a.com & calc' -ScriptPath $script } | Should -Throw '*Not a tenant*'
    }
    It 'reads the tenant name and default domain' {
        Mock Invoke-Graph { [pscustomobject]@{ value = @([pscustomobject]@{ id = 't1'; displayName = 'Contoso'; verifiedDomains = @([pscustomobject]@{ name = 'contoso.onmicrosoft.com'; isDefault = $false }, [pscustomobject]@{ name = 'contoso.com'; isDefault = $true }) }) } }
        $i = Get-TenantInfo
        $i.Name | Should -Be 'Contoso'
        $i.Domain | Should -Be 'contoso.com'
    }
}

Describe 'Run mode' {
    It 'starts the Azure playbooks: a subscription by its GUID, a managed identity by its resource id in that subscription' {
        $script:Identity.CanRun | Should -BeTrue
        $script:Paths.CanRun | Should -BeTrue
        Test-RunInput -Playbook $script:Paths -Kind 'azureSubscriptionId' -Value $script:Sub | Should -BeNullOrEmpty
        Test-RunInput -Playbook $script:Paths -Kind 'azureSubscriptionId' -Value 'my-subscription' | Should -BeLike '*GUID*'
        Test-RunInput -Playbook $script:Identity -Kind 'azureIdentityId' -Value $script:Mi -Subscription $script:Sub | Should -BeNullOrEmpty
        Test-RunInput -Playbook $script:Identity -Kind 'azureIdentityId' -Value $script:Mi | Should -BeLike 'Choose the Azure subscription*'
        Test-RunInput -Playbook $script:Identity -Kind 'azureIdentityId' -Value $script:Mi -Subscription '99999999-2222-3333-4444-555555555555' | Should -BeLike '*not in the chosen subscription*'
        foreach ($bad in 'id-app', "/subscriptions/$($script:Sub)/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1", "$($script:Mi)/../x") {
            Test-RunInput -Playbook $script:Identity -Kind 'azureIdentityId' -Value $bad -Subscription $script:Sub | Should -BeLike '*Azure resource id*'
        }
    }
    It 'sends the subscription with the managed identity, as the portal does' {
        $b = New-RunSessionBody -Playbook $script:Identity -Kind 'azureIdentityId' -Value $script:Mi -Subscription $script:Sub
        @($b.inputs).Count | Should -Be 2
        $b.inputs[0].kind | Should -Be 'azureSubscriptionId'
        $b.inputs[0].value | Should -Be $script:Sub
        $b.inputs[1].value | Should -Be $script:Mi
        $one = New-RunSessionBody -Playbook $script:Paths -Kind 'azureSubscriptionId' -Value $script:Sub
        @($one.inputs).Count | Should -Be 1
    }
    It 'lists enabled subscriptions and the managed identities of one, named with their resource group' {
        Mock Invoke-ArmList {
            if ($Path -match '^/subscriptions\?') { @([pscustomobject]@{ subscriptionId = 's-1'; displayName = 'Prod'; state = 'Enabled' }, [pscustomobject]@{ subscriptionId = 's-2'; displayName = 'Old'; state = 'Disabled' }) }
            else { @([pscustomobject]@{ id = $script:Mi; name = 'id-app' }) }
        }
        $s = Get-AzureChoices -Kind 'azureSubscriptionId'
        @($s.Choices).Count | Should -Be 1
        $s.Choices[0].Label | Should -Be 'Prod (s-1)'
        $m = Get-AzureChoices -Kind 'azureIdentityId' -Subscription $script:Sub
        $m.Choices[0].Label | Should -Be 'id-app (rg-app)'
        $m.Choices[0].Value | Should -Be $script:Mi
        Should -Invoke Invoke-ArmList -ParameterFilter { $Path -like "/subscriptions/$($script:Sub)/providers/Microsoft.ManagedIdentity/userAssignedIdentities*" }
        { Get-AzureChoices -Kind 'azureIdentityId' -Subscription 'x' } | Should -Throw '*subscription first*'
    }
    It 'follows nextLink only within Azure Resource Manager' {
        $script:ArmAccessToken = 'token'
        $script:ArmCalls = 0
        Mock Invoke-RestMethod {
            $script:ArmCalls++
            if ($script:ArmCalls -eq 1) { [pscustomobject]@{ value = @(1); nextLink = 'https://management.azure.com/subscriptions?page=2' } }
            else { [pscustomobject]@{ value = @(2); nextLink = 'https://evil.example.com/next' } }
        }
        @(Invoke-ArmList '/subscriptions?api-version=2022-12-01') | Should -Be @(1, 2)
        $script:ArmCalls | Should -Be 2
        $script:ArmAccessToken = $null
    }
    It 'narrows recent items to those matching every word typed, in any case' {
        $c = @(
            [pscustomobject]@{ Value = 'da1'; Label = 'Suspicious sign-in from TOR (high, 2026-12-10)' }
            [pscustomobject]@{ Value = 'da2'; Label = 'Code execution in AI agent activity (medium, 2026-12-15)' }
            [pscustomobject]@{ Value = '1144'; Label = 'Incident 1144: Code execution attempt (medium, 2026-12-15)' }
        )
        @(Select-RunChoice -Choices $c -Text '').Count | Should -Be 3
        @(Select-RunChoice -Choices $c -Text '  code   MEDIUM ').Value | Should -Be @('da2', '1144')
        @(Select-RunChoice -Choices $c -Text 'da1').Value | Should -Be @('da1')
        @(Select-RunChoice -Choices $c -Text '2026-12-15 incident').Value | Should -Be @('1144')
        @(Select-RunChoice -Choices $c -Text 'nothing like this').Count | Should -Be 0
        @(Select-RunChoice -Choices $c -Text '[(*').Count | Should -Be 0
    }
    BeforeAll {
        $script:Triage = ConvertTo-RunPlaybookRow ([pscustomobject]@{ id = 'p1'; uniqueName = 'triage-alert'; displayName = 'Triage an alert'; description = 'Triage one alert.'; acceptedInputTypes = @('defenderAlertId') })
        $script:Recon = ConvertTo-RunPlaybookRow ([pscustomobject]@{ id = 'p2'; uniqueName = 'web-test'; displayName = 'Test a web app'; description = 'Test one web application.'; acceptedInputTypes = @('target', 'keyword') })
        $script:Identity = ConvertTo-RunPlaybookRow ([pscustomobject]@{ id = 'p5'; uniqueName = 'assess-identity-risk'; displayName = 'Assess identity risks'; description = ''; acceptedInputTypes = @('azureSubscriptionId', 'azureIdentityId') })
        $script:Paths = ConvertTo-RunPlaybookRow ([pscustomobject]@{ id = 'p6'; uniqueName = 'run-reconnaissance'; displayName = 'Identify attack paths'; description = ''; acceptedInputTypes = @('azureSubscriptionId') })
        $script:Sub = '11111111-2222-3333-4444-555555555555'
        $script:Mi = "/subscriptions/$($script:Sub)/resourceGroups/rg-app/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-app"
        $script:NoInput = ConvertTo-RunPlaybookRow ([pscustomobject]@{ id = 'p3'; uniqueName = 'weekly-brief'; displayName = 'Weekly brief'; description = ''; acceptedInputTypes = @() })
    }
    It 'lists the playbooks only the portal offers, to start there, until the API lists them' {
        Mock Get-GraphAll { [pscustomobject]@{ id = 'p7'; uniqueName = 'reduce-exposures-risk'; displayName = 'Reduce exposures risk'; acceptedInputTypes = @() }, [pscustomobject]@{ id = 'p1'; uniqueName = 'triage-alert'; displayName = 'Triage alert'; acceptedInputTypes = @('defenderAlertId') } }
        $rows = @(Get-RunPlaybooks)
        @($rows | Where-Object Playbook -EQ 'Reduce exposures risk').Count | Should -Be 1
        @($rows | Where-Object Playbook -EQ 'Reduce exposures risk')[0].CanRun | Should -BeTrue
        $phish = @($rows | Where-Object Playbook -EQ 'Reduce credential phishing risk')[0]
        $phish.CanRun | Should -BeFalse
        $phish.WebUrl | Should -Be 'https://security.microsoft.com/perception/playbooks?playbookId=phishing-resistant-authentication'
        Test-RunInput -Playbook $phish | Should -BeLike '*cannot be started from the console: The Perception API does not offer it. The Perception MCP server may: select Load playbooks*'
        @($rows | Where-Object Playbook -EQ 'Close identity attack paths used in your environment').Count | Should -Be 1
        @($rows | Where-Object Playbook -EQ 'Hunt for a threat').Count | Should -Be 1
        @($rows | Where-Object Playbook -EQ 'Remediate incident').Count | Should -Be 1
        $rows.Count | Should -Be 7
    }
    It 'links to the playbook in the portal only by a plain id' {
        Get-PlaybookLink 'hunt-threat-activity' | Should -Be 'https://security.microsoft.com/perception/playbooks?playbookId=hunt-threat-activity'
        Get-PlaybookLink 'a&b=c' | Should -Be 'https://security.microsoft.com/perception/playbooks'
        Get-PlaybookLink '' | Should -Be 'https://security.microsoft.com/perception/playbooks'
    }
    Context 'portal-only playbooks the MCP server starts to list' {
        BeforeEach {
            $script:McpAccessToken = 'mcp-token'
            $script:Pid1 = 'aaaaaaaa-1111-2222-3333-444444444444'
            $script:Pid2 = 'bbbbbbbb-1111-2222-3333-444444444444'
            Mock Get-GraphAll { [pscustomobject]@{ id = 'p1'; uniqueName = 'triage-alert'; displayName = 'Triage alert'; acceptedInputTypes = @('defenderAlertId') } }
        }
        AfterEach { $script:McpAccessToken = $null }
        It 'unlocks a playbook once the MCP server lists it with inputs the console sends' {
            Mock Invoke-McpTool { [pscustomobject]@{ value = @(
                        [pscustomobject]@{ id = $script:Pid1; uniqueName = 'reduce-exposures-risk'; displayName = 'Reduce exposures risk'; description = 'Plan fixes.'; triggers = @([pscustomobject]@{ inputs = @([pscustomobject]@{ key = 'incident'; displayName = 'Incident'; acceptedInputTypes = @('defenderIncidentId'); required = $true }) }) }
                        [pscustomobject]@{ id = $script:Pid2; uniqueName = 'phishing-resistant-authentication'; displayName = 'Reduce credential phishing risk'; description = 'Launch it.'; triggers = @([pscustomobject]@{ inputs = @() }) }) } } -ParameterFilter { $Name -eq 'list_playbooks' }
            $rows = @(Get-RunPlaybooks)
            $r = @($rows | Where-Object Playbook -EQ 'Reduce exposures risk')[0]
            $r.CanRun | Should -BeTrue
            $r.Via | Should -Be 'Mcp'
            $r.Id | Should -Be $script:Pid1
            @($r.Kinds) | Should -Be @('defenderIncidentId')
            $r.Description | Should -BeLike 'Build a risk reduction plan*'
            Test-RunInput -Playbook $r -Kind 'defenderIncidentId' -Value '42' | Should -BeNullOrEmpty
            $phish = @($rows | Where-Object Playbook -EQ 'Reduce credential phishing risk')[0]
            $phish.CanRun | Should -BeTrue
            $phish.Inputs | Should -Be 'None'
            $phish.Description | Should -Not -BeLike 'Launch*'
            $phish.Caution | Should -BeLike '*Emergency access accounts are not excluded automatically*'
            $paths = @($rows | Where-Object Playbook -EQ 'Close identity attack paths used in your environment')[0]
            $paths.CanRun | Should -BeFalse
            $paths.Reason | Should -BeLike 'Only the Defender portal offers it so far, so start it there*'
        }
        It 'lists a playbook only the MCP server offers, even one it has just added' {
            Mock Invoke-McpTool { [pscustomobject]@{ value = @(
                        [pscustomobject]@{ id = $script:Pid1; uniqueName = 'brand-new'; displayName = 'Brand new'; description = 'New.'; triggers = @([pscustomobject]@{ inputs = @() }) }
                        [pscustomobject]@{ id = $script:Pid2; uniqueName = 'triage-alert'; displayName = 'Triage alert'; triggers = @() }) } } -ParameterFilter { $Name -eq 'list_playbooks' }
            $rows = @(Get-RunPlaybooks)
            $new = @($rows | Where-Object UniqueName -EQ 'brand-new')
            $new.Count | Should -Be 1
            $new[0].CanRun, $new[0].Via, $new[0].Description | Should -Be @($true, 'Mcp', 'New.')
            @($rows | Where-Object UniqueName -EQ 'triage-alert').Count | Should -Be 1
            @($rows | Where-Object UniqueName -EQ 'triage-alert')[0].Via | Should -Be 'Graph'
        }
        It 'keeps it in the portal when it needs an input the console does not send' {
            Mock Invoke-McpTool { [pscustomobject]@{ value = @([pscustomobject]@{ id = $script:Pid1; uniqueName = 'reduce-exposures-risk'; displayName = 'Reduce exposures risk'; triggers = @([pscustomobject]@{ inputs = @([pscustomobject]@{ key = 'exposures'; displayName = 'Exposure recommendations'; acceptedInputTypes = @('exposuresRiskRequest'); required = $true }) }) }) } } -ParameterFilter { $Name -eq 'list_playbooks' }
            $r = @(Get-RunPlaybooks | Where-Object Playbook -EQ 'Reduce exposures risk')[0]
            $r.CanRun | Should -BeFalse
            $r.Reason | Should -BeLike '*takes exposure recommendations, which the console does not send yet: start it in the Defender portal'
        }
        It 'does not ask the MCP server, or open a sign-in, without an MCP sign-in' {
            $script:McpAccessToken = $null
            Mock Invoke-McpTool { throw 'must not be called' }
            @(Get-RunPlaybooks | Where-Object CanRun).Count | Should -Be 1
            Should -Invoke Invoke-McpTool -Times 0
        }
        It 'keeps the portal list when the MCP server cannot be read' {
            Mock Invoke-McpTool { throw 'unavailable' }
            @(Get-RunPlaybooks | Where-Object Playbook -EQ 'Reduce exposures risk')[0].CanRun | Should -BeFalse
        }
        It 'starts an unlocked playbook with one start_session call and nothing through Graph' {
            $p = [pscustomobject]@{ Playbook = 'Reduce exposures risk'; CanRun = $true; Via = 'Mcp'; Id = $script:Pid1; Kinds = @('defenderIncidentId'); McpInputs = @([pscustomobject]@{ Key = 'incident'; Types = @('defenderIncidentId') }) }
            Mock Connect-PerceptionMcp { }
            Mock Invoke-Graph { throw 'must not be called' }
            Mock Invoke-McpRequest { [pscustomobject]@{ structuredContent = [pscustomobject]@{ id = 'cccccccc-1111-2222-3333-444444444444'; status = 'running'; statusDetail = 'inProgress' } } }
            $r = Start-PerceptionSession -Playbook $p -Kind 'defenderIncidentId' -Value ' 42 '
            $r.SessionId | Should -Be 'cccccccc-1111-2222-3333-444444444444'
            $r.Status | Should -Be 'running, inProgress'
            Should -Invoke Invoke-McpRequest -Times 1 -Exactly -ParameterFilter {
                $Method -eq 'tools/call' -and $Params.name -eq 'start_session' -and $Params.arguments.playbookId -eq $script:Pid1 -and $Params.arguments.method -eq 'manual' -and
                @($Params.arguments.inputs).Count -eq 1 -and $Params.arguments.inputs[0].key -eq 'incident' -and $Params.arguments.inputs[0].type -eq 'defenderIncidentId' -and $Params.arguments.inputs[0].values[0] -eq '42'
            }
            Should -Invoke Invoke-Graph -Times 0
        }
        It 'starts a playbook whose item needs a title only with that title' {
            $p = [pscustomobject]@{ Playbook = 'Hunt for a threat'; CanRun = $true; Via = 'Mcp'; Id = $script:Pid1; Kinds = @('defenderThreatIntelligenceId'); McpInputs = @([pscustomobject]@{ Key = 'article'; Types = @('defenderThreatIntelligenceId'); NameRequired = $true; Allowed = @() }) }
            Test-RunInput -Playbook $p -Kind 'defenderThreatIntelligenceId' -Value 'article-1' | Should -BeLike 'Choose the item from the list*'
            Test-RunInput -Playbook $p -Kind 'defenderThreatIntelligenceId' -Value 'article-1' -Options @{ Name = 'A threat' } | Should -BeNullOrEmpty
            $in = (New-McpStartArguments -Playbook $p -Kind 'defenderThreatIntelligenceId' -Value 'article-1' -Options @{ Name = 'A threat' }).inputs
            $in.Count | Should -Be 1
            $in[0].displayName, $in[0].values[0] | Should -Be @('A threat', 'article-1')
        }
        It 'never says that nothing was started when Perception did not confirm the start' {
            $p = [pscustomobject]@{ Playbook = 'Weekly brief'; CanRun = $true; Via = 'Mcp'; Id = $script:Pid1; Kinds = @(); McpInputs = @() }
            Mock Connect-PerceptionMcp { }
            Mock Invoke-McpRequest { throw 'The operation has timed out.' }
            { Start-PerceptionSession -Playbook $p } | Should -Throw 'Perception did not confirm the start: The operation has timed out. A session may have been created*Check Sessions*'
            Should -Invoke Invoke-McpRequest -Times 1 -Exactly
            Mock Invoke-McpRequest { [pscustomobject]@{ structuredContent = [pscustomobject]@{ status = 'running' } } }
            { Start-PerceptionSession -Playbook $p } | Should -Throw 'Perception did not confirm the start: It returned no session id.*'
        }
        It 'sends a start through the Perception API once, even when the service is busy' {
            $p = [pscustomobject]@{ Playbook = 'Weekly brief'; CanRun = $true; Via = 'Graph'; Id = 'p3'; Kinds = @(); McpInputs = @() }
            $script:AccessToken = 'token'
            try {
                Mock Wait-Responsive { }
                Mock Invoke-RestMethod { throw [Microsoft.PowerShell.Commands.HttpResponseException]::new('Gateway timeout', [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::GatewayTimeout)) }
                { Start-PerceptionSession -Playbook $p } | Should -Throw 'Perception did not confirm the start: Gateway timeout*'
                Should -Invoke Invoke-RestMethod -Times 1 -Exactly
                { Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/x' 3>$null } | Should -Throw
                Should -Invoke Invoke-RestMethod -Times 6 -Exactly
            } finally { $script:AccessToken = $null }
        }
        Context 'web application tests' {
            BeforeEach {
                Mock Get-GraphAll {
                    [pscustomobject]@{ id = $script:Pid1; uniqueName = 'red-web-pentest'; displayName = 'Run web pen test'; acceptedInputTypes = @('target', 'targetExclusions', 'authentication', 'customHeader', 'attackCategory', 'actionApproval', 'codeAnalysis') }
                    [pscustomobject]@{ id = $script:Pid2; uniqueName = 'find-fix-web-app-security-risks'; displayName = 'Protect web app'; acceptedInputTypes = @('target') }
                }
                $target = [pscustomobject]@{ key = 'target'; displayName = 'Target domain'; acceptedInputTypes = @('target'); required = $true }
                Mock Invoke-McpTool { [pscustomobject]@{ value = @(
                            [pscustomobject]@{ id = $script:Pid1; uniqueName = 'red-web-pentest'; displayName = 'Run web pen test'; triggers = @([pscustomobject]@{ inputs = @(
                                            $target
                                            [pscustomobject]@{ key = 'target-exclusions'; displayName = 'Exclusions'; acceptedInputTypes = @('targetExclusions'); required = $false }
                                            [pscustomobject]@{ key = 'attack-category'; displayName = 'Security tests'; acceptedInputTypes = @('attackCategory'); required = $false; allowedValues = @([pscustomobject]@{ value = 'injection'; description = 'Injection.' }, [pscustomobject]@{ value = 'client-side'; description = 'Client side.' }) }
                                            [pscustomobject]@{ key = 'action-approval'; displayName = 'Autonomous mode'; acceptedInputTypes = @('actionApproval'); required = $false; allowedValues = @([pscustomobject]@{ value = 'required' }, [pscustomobject]@{ value = 'not-required' }) }) }) }
                            [pscustomobject]@{ id = $script:Pid2; uniqueName = 'find-fix-web-app-security-risks'; displayName = 'Protect web app'; triggers = @([pscustomobject]@{ inputs = @($target) }) }) } }
                $rows = @(Get-RunPlaybooks)
                $script:Pen = @($rows | Where-Object UniqueName -EQ 'red-web-pentest')
                $script:Protect = @($rows | Where-Object UniqueName -EQ 'find-fix-web-app-security-risks')
                $script:Good = @{ Exclusions = @('/admin', 'internal.shop.contoso.com'); Tests = @('injection', 'client-side'); Authorised = $true }
            }
            It 'are started through the MCP server, with a caution, and listed once' {
                foreach ($p in $script:Pen, $script:Protect) {
                    $p.Count | Should -Be 1
                    $p[0].CanRun, $p[0].Via | Should -Be @($true, 'Mcp')
                    $p[0].Caution | Should -BeLike '*authorised to test*'
                }
            }
            It 'ask for Load playbooks without an MCP sign-in' {
                $script:McpAccessToken = $null
                $p = @(Get-RunPlaybooks | Where-Object UniqueName -EQ 'red-web-pentest')
                $p.Count | Should -Be 1
                $p[0].CanRun | Should -BeFalse
                $p[0].Reason | Should -BeLike '*select Load playbooks*'
            }
            It 'need a plain domain, exclusions inside it, a test and the confirmation' {
                $check = { param($Value, $Change = @{}) $o = $script:Good.Clone(); foreach ($k in $Change.Keys) { $o[$k] = $Change[$k] }; Test-RunInput -Playbook $script:Pen[0] -Kind 'target' -Value $Value -Options $o }
                & $check 'shop.contoso.com' | Should -BeNullOrEmpty
                foreach ($bad in 'https://shop.contoso.com', 'shop.contoso.com/cart', 'contoso', '10.0.0.10', 'shop contoso.com', '-a.com') { & $check $bad @{ Exclusions = @() } | Should -BeLike 'Give the domain only*' }
                & $check '' | Should -Be 'Enter the web application domain.'
                & $check 'shop.contoso.com' @{ Exclusions = @('do not test payments') } | Should -BeLike '*without spaces*'
                & $check 'shop.contoso.com' @{ Exclusions = @('admin') } | Should -BeLike 'An exclusion is a path*'
                & $check 'shop.contoso.com' @{ Exclusions = @('www.fabrikam.com') } | Should -BeLike '*not part of shop.contoso.com*'
                & $check 'shop.contoso.com' @{ Exclusions = @('evilshop.contoso.com') } | Should -BeLike '*not part of*'
                & $check 'shop.contoso.com' @{ Exclusions = @('shop.contoso.com') } | Should -BeLike '*whole domain*'
                & $check 'shop.contoso.com' @{ Tests = @() } | Should -BeLike 'Choose at least one*'
                & $check 'shop.contoso.com' @{ Tests = @('other') } | Should -BeLike '*not one the playbook offers*'
                & $check 'shop.contoso.com' @{ Authorised = $false } | Should -BeLike 'Confirm that you are authorised*'
                Test-RunInput -Playbook $script:Protect[0] -Kind 'target' -Value 'shop.contoso.com' | Should -BeLike 'Confirm that you are authorised*'
            }
            It 'always ask for approval, and send only what was chosen' {
                $in = (New-McpStartArguments -Playbook $script:Pen[0] -Kind 'target' -Value 'shop.contoso.com' -Options $script:Good).inputs
                @($in.key) | Should -Be @('target', 'target-exclusions', 'action-approval')
                @($in[1].values) | Should -Be @('/admin', 'internal.shop.contoso.com')
                @($in[2].values) | Should -Be @('required')
                $in = (New-McpStartArguments -Playbook $script:Pen[0] -Kind 'target' -Value 'shop.contoso.com' -Options @{ Exclusions = @(); Tests = @('client-side'); Authorised = $true }).inputs
                @($in.key) | Should -Be @('target', 'attack-category', 'action-approval')
                @($in[1].values) | Should -Be @('client-side')
                $in = (New-McpStartArguments -Playbook $script:Protect[0] -Kind 'target' -Value 'shop.contoso.com' -Options @{ Authorised = $true }).inputs
                @($in.key) | Should -Be @('target')
                Get-Content -Raw (Join-Path $PSScriptRoot '..\Perception-Operation-Console.ps1') | Should -Not -Match "'not-required'"
            }
            It 'say in the confirmation what is tested' {
                @(Get-WebRunLines -Playbook $script:Pen[0] -Options $script:Good) | Should -Be @('Exclusions: /admin, internal.shop.contoso.com', 'Security tests: all', 'Approval: required for the test plan and for risky actions')
                @(Get-WebRunLines -Playbook $script:Pen[0] -Options @{ Exclusions = @(); Tests = @('injection') })[0, 1] | Should -Be @('Exclusions: none', 'Security tests: injection')
                @(Get-WebRunLines -Playbook $script:Protect[0] -Options @{}).Count | Should -Be 0
            }
            It 'have their own fields in the window, and lock it after a start that was not confirmed' -Skip:([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
                Add-Type -AssemblyName PresentationFramework
                Initialize-ToneConverter
                $AllowRun = $true
                try {
                    Set-ConsoleTheme 'Light'
                    $owner = New-Object Windows.Window -Property @{ Width = 10; Height = 10; ShowInTaskbar = $false; ShowActivated = $false; Left = -4000; Top = -4000; WindowStartupLocation = 'Manual' }
                    $owner.Show()
                    $script:Ui = @{ Window = $owner }
                    $script:RunRows = @($script:Pen[0], $script:Protect[0])
                    Mock Get-ScopeSkipReason { '' }
                    Mock Write-ConsoleLog { }
                    Mock Start-ConsoleWork { if ($Command -eq 'Get-RunPlaybooks') { & $OnDone $script:RunRows $null $Context } }
                    Show-RunWindow -Key 'red-web-pentest'
                    $w = @($owner.OwnedWindows)[0]; $x = $w.Tag
                    $x.RunPlaybook.SelectedItem.UniqueName | Should -Be 'red-web-pentest'
                    "$($x.RunWebPanel.Visibility)", "$($x.RunScopePanel.Visibility)", "$($x.RunPick.Visibility)" | Should -Be @('Visible', 'Visible', 'Collapsed')
                    $x.RunTests.Children.Count | Should -Be 2
                    $x.RunValue.Text = 'shop.contoso.com'
                    $x.RunStart.IsEnabled | Should -BeFalse
                    $x.RunAuthorised.IsChecked = $true
                    $x.RunExclusions.Text = "/admin`r`n`r`n /pay "
                    $x.RunStart.IsEnabled | Should -BeTrue
                    @((Get-RunInputState $x).Options.Exclusions) | Should -Be @('/admin', '/pay')
                    $x.RunValue.Text = 'www.contoso.com'
                    $x.RunAuthorised.IsChecked | Should -BeFalse
                    $x.RunStart.IsEnabled | Should -BeFalse
                    $x.RunPlaybook.SelectedItem = $script:Protect[0]
                    "$($x.RunWebPanel.Visibility)", "$($x.RunScopePanel.Visibility)" | Should -Be @('Visible', 'Collapsed')
                    $x['Unconfirmed'] = 'Check Sessions first.'
                    $x.RunValue.Text = 'shop.contoso.com'; $x.RunAuthorised.IsChecked = $true; $x.RunPlaybook.SelectedItem = $script:Pen[0]
                    $x.RunStart.IsEnabled | Should -BeFalse
                    $x.RunNote.Text | Should -Be 'Check Sessions first.'
                    $w.Close()
                } finally { if ($owner) { $owner.Close() }; $script:Ui = $null }
            }
        }
        It 'sends nothing when the MCP sign-in has expired' {
            $script:McpAccessToken = $null
            $p = [pscustomobject]@{ Playbook = 'Reduce credential phishing risk'; CanRun = $true; Via = 'Mcp'; Id = $script:Pid2; Kinds = @(); McpInputs = @() }
            Mock Invoke-McpRequest { throw 'must not be called' }
            { Start-PerceptionSession -Playbook $p -Kind '' -Value '' } | Should -Throw '*has expired*'
            Should -Invoke Invoke-McpRequest -Times 0
        }
        It 'calls start_session in one place only, and never through the read-only tool call' {
            $code = Get-Content -Raw (Join-Path $PSScriptRoot '..\Perception-Operation-Console.ps1')
            ([regex]::Matches($code, "name = 'start_session'")).Count | Should -Be 1
            $script:McpReadTools | Should -Not -Contain 'start_session'
            { Invoke-McpTool -Name 'start_session' } | Should -Throw '*not one this read-only tool calls*'
        }
    }
    It 'asks for the permission that starts sessions only when Run mode is on' {
        Get-RequiredScope -Mode 'Gui' | Should -Not -Contain 'Perception.Manage.All'
        Get-RequiredScope -Mode 'Gui' -AllowRun | Should -Contain 'Perception.Manage.All'
        Get-RequiredScope -Mode 'SignIn' -AllowRun | Should -Contain 'Perception.Manage.All'
        Get-RequiredScope -Mode 'Collect' | Should -Not -Contain 'Perception.Manage.All'
        $script:OptionalScopes | Should -Contain 'Perception.Manage.All'
        Get-RequiredScope -Mode 'Gui' -AllowRun | Should -Contain 'ThreatIntelligence.Read.All'
        $script:OptionalScopes | Should -Contain 'ThreatIntelligence.Read.All'
    }
    It 'offers only playbooks whose inputs are incidents, alerts, articles or keywords' {
        $script:Triage.CanRun | Should -BeTrue
        $script:Recon.CanRun | Should -BeFalse
        $script:Recon.Reason | Should -BeLike '*a web application target*Defender portal*'
        $script:Recon.WebUrl | Should -BeLike 'https://security.microsoft.com/*'
        $script:NoInput.CanRun | Should -BeTrue
        $script:NoInput.Inputs | Should -Be 'None'
    }
    It 'checks the input before anything is sent' {
        Test-RunInput -Playbook $script:Triage -Kind 'defenderAlertId' -Value 'da638123456789_-1234' | Should -BeNullOrEmpty
        Test-RunInput -Playbook $script:Triage -Kind 'defenderAlertId' -Value '' | Should -BeLike 'Enter the*'
        Test-RunInput -Playbook $script:Triage -Kind 'defenderAlertId' -Value 'a b;c' | Should -BeLike '*letters, digits*'
        Test-RunInput -Playbook $script:Triage -Kind 'defenderIncidentId' -Value '42' | Should -BeLike '*does not take*'
        Test-RunInput -Playbook $script:Recon -Kind 'keyword' -Value 'x' | Should -BeLike '*cannot be started from the console*'
        Test-RunInput -Playbook $script:NoInput -Kind '' -Value '' | Should -BeNullOrEmpty
        Test-RunInput -Playbook $script:NoInput -Kind '' -Value 'x' | Should -BeLike '*takes no input*'
        Test-RunInput -Playbook $null -Kind '' -Value '' | Should -Be 'Choose a playbook.'
    }
    It 'builds the request the sessions API documents' {
        $body = New-RunSessionBody -Playbook $script:Triage -Kind 'defenderAlertId' -Value ' da1234567 '
        $body.'playbookDefinition@odata.bind' | Should -Be 'https://graph.microsoft.com/beta/security/agenticSecurity/playbookDefinitions/p1'
        $json = $body | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        @($json.inputs).Count | Should -Be 1
        $json.inputs[0].kind | Should -Be 'defenderAlertId'
        $json.inputs[0].value | Should -Be 'da1234567'
        ((New-RunSessionBody -Playbook $script:NoInput -Kind '' -Value '') | ConvertTo-Json -Depth 8) | Should -Match '"inputs":\s*\[\s*\]'
    }
    It 'starts the session with one POST and returns its id and portal link' {
        Mock Invoke-Graph { [pscustomobject]@{ id = 's-1'; status = 'running'; statusDetail = 'inProgress' } } -ParameterFilter { $Method -eq 'POST' -and $Uri -like '*/agenticSecurity/sessions' }
        $r = Start-PerceptionSession -Playbook $script:Triage -Kind 'defenderAlertId' -Value 'da1234567'
        $r.SessionId | Should -Be 's-1'
        $r.Status | Should -Be 'running, inProgress'
        $r.Link | Should -Be 'https://security.microsoft.com/perception/session/s-1'
        Should -Invoke Invoke-Graph -Times 1 -Exactly
    }
    It 'sends nothing when the input is not valid or the playbook is not allowed' {
        Mock Invoke-Graph { throw 'must not be called' }
        { Start-PerceptionSession -Playbook $script:Recon -Kind 'keyword' -Value 'x' } | Should -Throw '*cannot be started*'
        { Start-PerceptionSession -Playbook $script:Triage -Kind 'defenderAlertId' -Value '' } | Should -Throw 'Enter the*'
        Should -Invoke Invoke-Graph -Times 0
    }
    It 'accepts the triage alert input, which the playbook list uses but the documentation does not yet name' {
        $t = ConvertTo-RunPlaybookRow ([pscustomobject]@{ id = 'p4'; displayName = 'Triage alert'; acceptedInputTypes = @('defenderTriageAlertId', 'defenderAlertId') })
        $t.CanRun | Should -BeTrue
        Test-RunInput -Playbook $t -Kind 'defenderTriageAlertId' -Value 'ri2276f2fa-2fd7-4cfa-bb1e-ec01eb07bcd4_aml' | Should -BeNullOrEmpty
    }
    It 'lists recent alerts and the alerts used in recent sessions, once each' {
        Mock Get-GraphAll { @([pscustomobject]@{ id = 'da1'; title = 'Alert one'; severity = 'high'; createdDateTime = '2026-12-10T08:00:00Z'; incidentId = '7' }) } -ParameterFilter { $Uri -like '*alerts_v2*' }
        Mock Get-GraphAll { @([pscustomobject]@{ createdDateTime = '2026-12-11T08:00:00Z'; inputs = @([pscustomobject]@{ kind = 'defenderAlertId'; value = 'da1'; displayName = 'Alert one' }, [pscustomobject]@{ kind = 'defenderAlertId'; value = 'da2'; displayName = 'Alert two' }) }) } -ParameterFilter { $Uri -like '*agenticSecurity/sessions*' }
        $r = Get-RunInputChoices -Kind 'defenderAlertId' -Days 7
        @($r.Choices.Value) | Should -Be @('da2', 'da1')
        $r.Choices[1].Label | Should -Be 'Alert one (high, 2026-12-10)'
        $r.Note | Should -BeNullOrEmpty
    }
    It 'falls back to Advanced Hunting for alerts and names incidents after their alerts when Graph refuses' {
        Mock Get-GraphAll { throw 'Forbidden' } -ParameterFilter { $Uri -like '*alerts_v2*' -or $Uri -like '*security/incidents*' }
        Mock Get-GraphAll { @() } -ParameterFilter { $Uri -like '*agenticSecurity/sessions*' }
        Mock Invoke-HuntingQuery { @([pscustomobject]@{ AlertId = 'da9'; Title = 'Hunted'; Severity = 'Low'; Timestamp = '2026-12-09T08:00:00Z' }) }
        $a = Get-RunInputChoices -Kind 'defenderAlertId' -Days 7
        $a.Choices[0].Value | Should -Be 'da9'
        $a.Note | Should -BeLike '*Advanced Hunting*'
        Mock Get-GraphAll { @([pscustomobject]@{ id = 'da1'; title = 'Alert one'; severity = 'high'; createdDateTime = '2026-12-10T08:00:00Z'; incidentId = '7' }) } -ParameterFilter { $Uri -like '*alerts_v2*' }
        $i = Get-RunInputChoices -Kind 'defenderIncidentId' -Days 7
        $i.Choices[0].Value | Should -Be '7'
        $i.Choices[0].Label | Should -BeLike 'Incident 7: Alert one*'
        $i.Note | Should -BeLike '*SecurityIncident.Read.All*'
    }
    It 'says when threat intelligence articles need a licence, and still offers articles from recent sessions' {
        Mock Get-GraphAll { throw 'notAllowed' } -ParameterFilter { $Uri -like '*threatIntelligence/articles*' }
        Mock Get-GraphAll { @([pscustomobject]@{ createdDateTime = '2026-12-11T08:00:00Z'; inputs = @([pscustomobject]@{ kind = 'defenderThreatIntelligenceId'; value = 'a-1'; displayName = 'Profile' }) }) } -ParameterFilter { $Uri -like '*agenticSecurity/sessions*' }
        $r = Get-RunInputChoices -Kind 'defenderThreatIntelligenceId' -Days 7
        $r.Choices[0].Value | Should -Be 'a-1'
        $r.Note | Should -BeLike '*need*recent sessions*'
    }
    It 'keeps every other write out of the console: only starting and stopping a session change anything' {
        $code = Get-Content -Raw (Join-Path $PSScriptRoot '..\Perception-Operation-Console.ps1')
        $writes = [regex]::Matches($code, "Invoke-Graph -Method '(POST|PATCH|PUT|DELETE)'[^\r\n]*") | ForEach-Object { $_.Value }
        @($writes | Where-Object { $_ -notmatch '\$batchUri|/\$batch|auditLog/queries|getByIds|/agenticSecurity/sessions"|"\$uri/cancel"' }).Count | Should -Be 0
        @($writes | Where-Object { $_ -match '/agenticSecurity/sessions' }).Count | Should -Be 1
        @($writes | Where-Object { $_ -match '"\$uri/cancel"' }).Count | Should -Be 1
    }
}

Describe 'Runs' {
    BeforeEach {
        $script:DataRoot = Join-Path $TestDrive ([guid]::NewGuid())
        $script:S1 = '11111111-2222-3333-4444-555555555555'
        $script:S2 = '66666666-2222-3333-4444-555555555555'
    }
    It 'keeps runs per tenant for seven days, with no other tenant lost' {
        $now = (Get-Date).ToUniversalTime()
        $a = ConvertTo-RunRecord ([pscustomobject]@{ SessionId = $script:S1; TenantId = 'T-A'; Playbook = 'Triage'; Status = 'running'; StartedUtc = $now.ToString('yyyy-MM-ddTHH:mm:ssZ') })
        $old = ConvertTo-RunRecord ([pscustomobject]@{ SessionId = $script:S2; TenantId = 't-a'; Playbook = 'Old'; Status = 'succeeded'; StartedUtc = $now.AddDays(-9).ToString('yyyy-MM-ddTHH:mm:ssZ') })
        $b = ConvertTo-RunRecord ([pscustomobject]@{ SessionId = $script:S2; TenantId = 't-b'; Playbook = 'Other'; Status = 'running'; StartedUtc = $now.ToString('yyyy-MM-ddTHH:mm:ssZ') })
        Save-RunList -Runs @($b) -TenantId 't-b'
        Save-RunList -Runs @($a, $old) -TenantId 't-a'
        $mine = @(Read-RunList -TenantId 'T-A')
        $mine.Count | Should -Be 1
        $mine[0].Playbook | Should -Be 'Triage'
        $mine[0].StartedUtc | Should -Match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$'
        @(Read-RunList -TenantId 't-b').Count | Should -Be 1
        Get-Content -Raw (Get-RunListPath) | Should -Not -Match 'token'
    }
    It 'shows seven days of runs and keeps 30, each once' {
        $now = (Get-Date).ToUniversalTime()
        $run = { param($Id, $Age, $Status = 'succeeded') ConvertTo-RunRecord ([pscustomobject]@{ SessionId = $Id; TenantId = 't-a'; Status = $Status; StartedUtc = $now.AddDays(-$Age).ToString('yyyy-MM-ddTHH:mm:ssZ') }) }
        $s3 = '77777777-2222-3333-4444-555555555555'
        Save-RunList -Runs @((& $run $script:S1 0 'running'), (& $run $script:S2 9), (& $run $s3 40)) -TenantId 't-a'
        Save-RunList -Runs @(& $run $script:S1 0) -TenantId 't-a'
        @(Read-RunList -TenantId 't-a').SessionId | Should -Be @($script:S1)
        $kept = @(Read-RunList -TenantId 't-a' -Days 400)
        $kept.SessionId | Should -Be @($script:S1, $script:S2)
        $kept[0].Status | Should -Be 'succeeded'
    }
    It 'reports a run once, when it finishes' {
        $r = ConvertTo-RunRecord ([pscustomobject]@{ SessionId = $script:S1; TenantId = 't'; Playbook = 'Triage'; Status = 'notStarted' })
        $m = Merge-RunStates -Runs @($r) -States @([pscustomobject]@{ SessionId = $script:S1; Status = 'running'; Detail = ''; Outputs = ''; Error = '' })
        @($m.Finished).Count | Should -Be 0
        $m = Merge-RunStates -Runs $m.Runs -States @([pscustomobject]@{ SessionId = $script:S1.ToUpperInvariant(); Status = 'succeeded'; Detail = ''; Outputs = '2'; Error = '' })
        @($m.Finished).Count | Should -Be 1
        $m.Runs[0].FinishedUtc | Should -Not -BeNullOrEmpty
        @((Merge-RunStates -Runs $m.Runs -States @([pscustomobject]@{ SessionId = $script:S1; Status = 'succeeded'; Outputs = '2'; Error = '' })).Finished).Count | Should -Be 0
        $fresh = ConvertTo-RunRecord ([pscustomobject]@{ SessionId = $script:S1; TenantId = 't'; Status = 'running' })
        $e = Merge-RunStates -Runs @($fresh) -States @([pscustomobject]@{ SessionId = $script:S1; Status = ''; Error = 'Forbidden' })
        $e.Runs[0].Status | Should -Be 'running'
    }
    It 'words the notification by outcome' {
        $n = Get-RunNotice ([pscustomobject]@{ Playbook = 'Triage an alert'; Status = 'succeeded'; Outputs = '1'; Detail = '' })
        $n.Title | Should -Be 'Perception session finished'
        $n.Text | Should -BeLike 'Triage an alert: succeeded, 1 output.*'
        (Get-RunNotice ([pscustomobject]@{ Playbook = 'X'; Status = 'failed'; Outputs = ''; Detail = 'Agent timed out' })).Text | Should -BeLike '*failed, no outputs yet. Agent timed out*'
    }
    It 'reads the status of each run and counts outputs only when finished' {
        Mock Invoke-Graph { if ($Uri -like "*$($script:S1)*") { [pscustomobject]@{ status = 'succeeded'; statusDetail = '' } } else { [pscustomobject]@{ status = 'running'; statusDetail = 'Waiting' } } }
        Mock Get-GraphAll { @([pscustomobject]@{ id = 'o1' }, [pscustomobject]@{ id = 'o2' }) }
        $states = @(Get-RunStates -SessionIds @($script:S1, $script:S2, 'not-a-guid'))
        $states.Count | Should -Be 2
        $states[0].Outputs | Should -Be '2'
        $states[1].Outputs | Should -Be ''
        Should -Invoke Get-GraphAll -Times 1 -Exactly
    }
    It 'saves outputs under the data folder and shows text ones' {
        $script:MissingScopes = @()
        Mock Get-GraphAll { @([pscustomobject]@{ id = 'o1'; kind = 'summary' }, [pscustomobject]@{ id = 'o2'; kind = 'artifact' }) }
        Mock Save-SessionOutput {
            $null = New-Item -ItemType Directory -Force -Path $Folder
            $path = Join-Path $Folder "$BaseName$(if ($BaseName -like '*summary') { '.md' } else { '.pdf' })"
            [IO.File]::WriteAllText($path, $(if ($BaseName -like '*summary') { '# Findings' } else { '%PDF-1.7' }))
            [pscustomobject]@{ Path = $path; ContentType = 'x'; Bytes = 10 }
        }
        $rows = @(Get-SessionOutputs -SessionId $script:S1)
        $rows.Count | Should -Be 2
        $rows[0].Text | Should -Be '# Findings'
        $rows[0].Path | Should -BeLike "$($script:DataRoot)*outputs*$($script:S1)*01-summary.md"
        $rows[1].Text | Should -BeLike 'A .pdf file*Open file*'
        { Get-SessionOutputs -SessionId '..\x' } | Should -Throw '*Not a session id*'
    }
}

Describe 'Evidence that is complete, or says it is not' {
    It 'writes a pack only to a new or empty folder' {
        $folder = Join-Path $TestDrive 'pack'
        New-PackFolder -Requested $folder -Name 'x' | Should -Not -BeNullOrEmpty
        { New-PackFolder -Requested $folder -Name 'x' } | Should -Not -Throw
        'old' | Set-Content -LiteralPath (Join-Path $folder 'old.csv')
        { New-PackFolder -Requested $folder -Name 'x' } | Should -Throw '*is not empty*'
    }
    It 'filters rows by either agent column, and keeps rows that name no agent' {
        Test-RowOfAgent -Row ([pscustomobject]@{ Agent = 'Triage' }) -Name 'Hunting' | Should -BeFalse
        Test-RowOfAgent -Row ([pscustomobject]@{ AgentName = 'Hunting'; Agent = 'x' }) -Name 'Hunting' | Should -BeTrue
        Test-RowOfAgent -Row ([pscustomobject]@{ Other = 1 }) -Name 'Hunting' | Should -BeTrue
    }
    It 'orders messages of the same time by number, not as text' {
        $rows = '10', '9', '2' | ForEach-Object { [pscustomobject]@{ Timestamp = 't'; Sequence = $_ } }
        ($rows | Sort-Object $script:MessageOrder).Sequence | Should -Be @('2', '9', '10')
    }
    It 'says when an agent run has more messages than are read' {
        Get-TranscriptNote @([pscustomobject]@{ RunId = 'a' }) | Should -BeNullOrEmpty
        Get-TranscriptNote @() | Should -BeNullOrEmpty
        $keep = $script:MaxMessagesPerRun; $script:MaxMessagesPerRun = 2
        try { Get-TranscriptNote @([pscustomobject]@{ RunId = 'a' }, [pscustomobject]@{ RunId = 'a' }) | Should -BeLike 'Only the first 2 messages*' } finally { $script:MaxMessagesPerRun = $keep }
    }
    It 'reads a time from the MCP server as UTC, in every form JSON gives it' {
        ConvertFrom-McpTime '2026-12-18T10:00:00Z' | Should -BeLike '2026-12-18T10:00:00*'
        ConvertFrom-McpTime '2026-12-18T10:00:00' | Should -BeLike '2026-12-18T10:00:00*'
        ConvertFrom-McpTime '2026-12-18T14:00:00+04:00' | Should -BeLike '2026-12-18T10:00:00*'
        ConvertFrom-McpTime ('{"t":"2026-12-18T10:00:00Z"}' | ConvertFrom-Json).t | Should -BeLike '2026-12-18T10:00:00*'
        ConvertFrom-McpTime $null | Should -Be ''
    }
    It 'masks sign-in details and headers that the MCP server lists' {
        $typed = Format-McpSessionInput -Session ([pscustomobject]@{ inputs = @([pscustomobject]@{ type = 'authentication'; value = 'made-up'; displayName = 'made-up' }, [pscustomobject]@{ type = 'keyword'; value = 'phishing'; displayName = '' }) }) -Tags @()
        $typed | Should -Be 'authentication: [masked]; keyword: phishing'
        Format-SessionInput @([pscustomobject]@{ kind = 'authentication'; value = 'made-up'; displayName = 'made-up' }) | Should -Be 'authentication=[masked]'
        $tagged = Format-McpSessionInput -Session ([pscustomobject]@{ inputs = @(); displayName = '' }) -Tags @('input:custom-header=made-up', 'input:keyword=phishing')
        $tagged | Should -Not -Match 'made-up'
        $tagged | Should -Match 'Keyword: phishing'
    }
    It 'writes dates the same way in every Windows region' {
        $path = Join-Path $PSScriptRoot '..\Perception-Operation-Console.ps1'
        foreach ($name in 'da-DK', 'th-TH') {
            $job = Start-ThreadJob -ScriptBlock { [cultureinfo]::CurrentCulture = [cultureinfo]::GetCultureInfo($using:name); . $using:path; '{0:yyyy-MM-ddTHH:mm:ss}' -f [datetime]::new(2026, 1, 2, 3, 4, 5) }
            $job | Receive-Job -Wait -AutoRemoveJob | Should -Be '2026-01-02T03:04:05'
        }
    }
}

Describe 'Session record' {
    It 'shows its times as UTC, and what could not be read' {
        Mock Get-ScopeSkipReason { '' }
        Mock Invoke-Graph { [pscustomobject]@{ id = 's1'; createdDateTime = [datetime]::new(2026, 12, 18, 9, 0, 0, [DateTimeKind]::Utc) } }
        Mock Get-GraphAll { throw 'Forbidden' }
        $rows = @(Get-SessionRecordRows -SessionId 's1')
        ($rows | Where-Object Field -EQ 'CreatedDateTime').Value | Should -Be '2026-12-18T09:00:00.000Z'
        @($rows | Where-Object Field -EQ 'Not read').Value | Should -Contain 'inputs: Forbidden'
    }
}

Describe 'Sign-ins' {
    It 'reads when a token expires, and nothing from one it cannot read' {
        $part = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"exp":1800000000}')).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        Get-TokenExpiry "x.$part.y" | Should -Be ([datetimeoffset]::FromUnixTimeSeconds(1800000000).UtcDateTime)
        Get-TokenExpiry 'opaque' | Should -BeNullOrEmpty
    }
    It 'gives running work the token the window has renewed' {
        $script:TokenBox = [hashtable]::Synchronized(@{ Token = 'first' })
        try {
            Get-BackgroundToken | Should -Be 'first'
            $script:TokenBox.Token = 'second'
            Mock Invoke-RestMethod { [pscustomobject]@{ value = 1 } }
            $null = Invoke-Graph -Uri 'https://graph.microsoft.com/v1.0/x'
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter { $Headers.Authorization -eq 'Bearer second' }
        } finally { $script:TokenBox = $null }
    }
    It 'puts the saved sign-in back when signing in to another tenant fails' {
        $keep = $script:SavedSignInPath
        $script:SavedSignInPath = Join-Path $TestDrive 'mg.authrecord.json'
        try {
            '{"tenantId":"aaaaaaaa-0000-0000-0000-000000000000"}' | Set-Content -LiteralPath $script:SavedSignInPath
            Mock Invoke-GraphSignIn { throw 'cancelled' }
            { Connect-GraphSession -Connect @{ TenantId = 'bbbbbbbb-0000-0000-0000-000000000000' } } | Should -Throw 'cancelled'
            Get-Content -Raw -LiteralPath $script:SavedSignInPath | Should -Match 'aaaaaaaa'
        } finally { $script:SavedSignInPath = $keep }
    }
}

Describe 'Console messages' {
    BeforeAll {
        $script:NewUi = {
            Add-Type -AssemblyName PresentationFramework
            Initialize-ToneConverter
            Set-ConsoleTheme 'Light'
            $w = New-ConsoleWindow $script:MainXaml
            $u = Get-NamedElements -Window $w -Xaml $script:MainXaml
            $u['Window'] = $w
            $u
        }
        $script:Sta = [Threading.Thread]::CurrentThread.GetApartmentState() -eq 'STA'
    }
    AfterEach { $script:Ui = $null; $script:DataErrors = @{}; $script:RefreshPending = $null }

    It 'searches for text with brackets and other wildcard characters as typed' {
        $rows = @([pscustomobject]@{ A = 'port [443' }, [pscustomobject]@{ A = 'other' })
        @(Select-MatchingRows -Rows $rows -Text '[4').Count | Should -Be 1
        @(Select-MatchingRows -Rows $rows -Text '*').Count | Should -Be 0
        @(Select-MatchingRows -Rows $rows -Text 'PORT').Count | Should -Be 1
    }
    It 'says why a list is empty or not up to date' {
        $script:RefreshPending = [Collections.Generic.HashSet[string]]::new([string[]]@('sessions'))
        $script:DataErrors = @{ inventory = 'Forbidden' }
        Get-ListCountText -Name 'sessions' -Total 0 -Text '0 of 0 sessions' | Should -Be 'Loading...'
        Get-ListCountText -Name 'sessions' -Total 3 -Text '3 of 3 sessions' | Should -Be '3 of 3 sessions'
        Get-ListCountText -Name 'inventory' -Total 0 -Text '0 agents' | Should -Be 'Not available: Forbidden'
        Get-FreshnessText -Saved @{} -Pending 2 | Should -Be 'Refreshing...'
        Get-FreshnessText -Saved @{} -Pending 0 -Failed 1 -Now (Get-Date '2026-03-04 10:30') | Should -Be 'Updated 10:30, 1 not read'
    }
    It 'names the work that should not be cut off' {
        $keep = $script:Work
        try {
            $script:Work = [Collections.Generic.List[object]]::new()
            Get-UnfinishedText | Should -BeNullOrEmpty
            $script:Work.Add([pscustomobject]@{ Label = 'evidence pack (collect-7-days)' })
            Get-UnfinishedText | Should -BeLike '*evidence pack*'
            $script:Work.Add([pscustomobject]@{ Label = $script:StartLabel })
            Get-UnfinishedText | Should -BeLike '*billed*'
        } finally { $script:Work = $keep }
    }
    It 'delivers a failed sign-in to the work that needed it' {
        $keep = $script:Work, $script:Ui
        try {
            $script:Work = [Collections.Generic.List[object]]::new(); $script:Ui = $null; $script:Got = $null
            Mock Get-GraphAccessToken { throw 'No network' }
            Mock Write-ConsoleLog { }
            { Start-ConsoleWork -Label 'x' -Command 'Get-Date' -OnDone { param($out, $err) $null = $out; $script:Got = $err } } | Should -Not -Throw
            $null = $script:Work[0].Job | Wait-Job -Timeout 20
            Update-ConsoleWork
            $script:Got | Should -BeLike '*No network*'
        } finally { $script:Work, $script:Ui = $keep }
    }
    It 'records a start under its own playbook, and tells its outcome when the window has been closed' -Skip:([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        $script:Ui = & $script:NewUi
        Mock Write-ConsoleLog { }
        Mock Show-LaterMessage { }
        Mock Add-ConsoleRun { }
        $window = New-ConsoleWindow $script:RunXaml
        $x = Get-NamedElements -Window $window -Xaml $script:RunXaml; $x['Window'] = $window; $x['Starting'] = $true
        $context = @{ Window = $x; Playbook = 'Triage alert'; What = 'Alert id: a1' }
        Show-StartResult -Problem 'Forbidden' -Context $context
        $x['Starting'] | Should -BeFalse
        $x.RunStart.IsEnabled | Should -BeTrue
        Should -Invoke Show-LaterMessage -Times 1 -Exactly -ParameterFilter { $Text -like 'Triage alert*was not started: Forbidden' }
        Show-StartResult -Problem "Perception did not confirm the start: x. $($script:UnconfirmedStart)" -Context $context
        $x.RunStart.IsEnabled | Should -BeFalse
        $x['Unconfirmed'] | Should -Not -BeNullOrEmpty
        Show-StartResult -Result ([pscustomobject]@{ SessionId = 's-1'; Status = 'running'; Link = 'https://security.microsoft.com/perception/session/s-1' }) -Context $context
        Should -Invoke Add-ConsoleRun -Times 1 -Exactly -ParameterFilter { $Playbook -eq 'Triage alert' -and $InputText -eq 'Alert id: a1' }
    }
}

Describe 'Agent access' {
    BeforeAll {
        function New-Role([string]$Id, [string]$Name, [string[]]$Actions) { [pscustomobject]@{ id = $Id; displayName = $Name; rolePermissions = @([pscustomobject]@{ allowedResourceActions = $Actions }) } }
        function New-Grant([string]$Role, [string[]]$To, [string[]]$Scope = '/') { [pscustomobject]@{ roleDefinitionId = $Role; principalIds = $To; appScopeIds = $Scope } }
        function New-Principal([string]$Id, [string]$State = 'Enabled', [object[]]$Groups = @(), [string[]]$EntraRoles = @()) {
            [pscustomobject]@{ Id = $Id; State = $State; Groups = $Groups; EntraRoles = $EntraRoles; MembershipRead = $true; RolesHidden = $false; Error = '' }
        }
        $basics = 'microsoft.xdr/secops/securitydata/basics/read'
        $definitions = @(
            New-Role 'r-basics' 'Contoso basics' $basics
            New-Role 'r-secops' 'Contoso operations' 'microsoft.xdr/secops/*/read', 'microsoft.xdr/secops/*/manage'
            New-Role 'r-posture' 'Contoso posture' $basics, 'microsoft.xdr/securityposture/*/read'
        )
        function Get-Row([string]$Agent, [object[]]$Assignments, [object]$Identity = (New-Principal 'sp-1'), [object]$User = (New-Principal 'user-1'), [string]$RoleError) {
            Get-AgentAccessRow -Agent ([pscustomobject]@{ AgentName = $Agent; EntraAgentID = 'app-1'; AgentUserUpn = 'agent@contoso.com' }) -Identity $Identity -User $User -Definitions $definitions -Assignments $Assignments -RoleError $RoleError
        }
    }
    It 'names an action for every permission an agent needs' {
        foreach ($n in $script:AgentNeeds.Values) { foreach ($p in @($n.Permissions) + @($n.Email | Where-Object { $_ })) { $script:DefenderActions[$p] | Should -Match '^microsoft\.xdr/.+/(read|manage)$' } }
    }
    It 'matches an exact action, a wildcard, a whole group, and read under manage' {
        Test-DefenderAction -Granted $basics -Needed $basics | Should -BeTrue
        Test-DefenderAction -Granted 'microsoft.xdr/secops/*/read' -Needed $basics | Should -BeTrue
        Test-DefenderAction -Granted 'microsoft.xdr/secops/rawdata/read' -Needed 'microsoft.xdr/secops/rawdata/huntingschema/read' | Should -BeTrue
        Test-DefenderAction -Granted 'microsoft.xdr/secops/securitydata/manage' -Needed $basics | Should -BeTrue
    }
    It 'does not match manage with read, another group, a narrower action or nothing' {
        Test-DefenderAction -Granted 'microsoft.xdr/secops/*/read' -Needed 'microsoft.xdr/secops/securitydata/alerts/manage' | Should -BeFalse
        Test-DefenderAction -Granted 'microsoft.xdr/securityposture/*/read' -Needed $basics | Should -BeFalse
        Test-DefenderAction -Granted 'microsoft.xdr/secops/securitydata/basics/more/read' -Needed $basics | Should -BeFalse
        Test-DefenderAction -Granted @() -Needed $basics | Should -BeFalse
        Test-DefenderAction -Granted 'read' -Needed $basics | Should -BeFalse
    }
    It 'finds a role given to the agent user, and names what the role lacks' {
        $r = Get-Row 'Triage Agent' (New-Grant 'r-basics' 'user-1')
        $r.Access | Should -Be 'Missing permissions'
        $r.Missing | Should -Be 'Security Copilot (read), Alerts (manage)'
        $r.DefenderRoles | Should -Be 'Contoso basics'
        $r.DataSources | Should -Be 'All'
        $r.Note | Should -Match 'To triage email alerts it also needs'
    }
    It 'finds a role given through a group, and joins the roles an agent holds' {
        $user = New-Principal 'user-1' -Groups ([pscustomobject]@{ id = 'g-1'; displayName = 'Contoso agents' })
        $r = Get-Row 'Triage Agent' @((New-Grant 'r-secops' 'g-1' 'Mde', 'Mdo'), (New-Grant 'r-basics' 'sp-1' 'Mde')) -User $user
        $r.Access | Should -Be 'OK'
        $r.Missing | Should -Be ''
        $r.DefenderRoles | Should -Be 'Contoso basics, Contoso operations'
        $r.DataSources | Should -Be 'Defender for Endpoint, Defender for Office 365'
        $r.DeviceGroups | Should -Match '^Through Contoso agents,'
    }
    It 'says when an agent has no role and no security group' {
        $r = Get-Row 'Threat Intelligence Agent' (New-Grant 'r-basics' 'someone-else')
        $r.Access | Should -Be 'No role'
        $r.DeviceGroups | Should -Match '^None'
    }
    It 'does not report a missing role while the agent user or its groups are unknown' {
        $noUser = [pscustomobject]@{ Id = ''; State = 'None'; Groups = @(); EntraRoles = @(); MembershipRead = $false; RolesHidden = $false; Error = '' }
        (Get-Row 'Triage Agent' @() -User $noUser).Access | Should -Be 'Not checked'
        (Get-Row 'Triage Agent' (New-Grant 'r-basics' 'sp-1') -User $noUser).Access | Should -Be 'Not checked'
        $unread = New-Principal 'user-1'; $unread.MembershipRead = $false
        (Get-Row 'Triage Agent' @() -User $unread).Note | Should -Match 'its groups could not be read'
    }
    It 'sends an agent with an Entra security role to a check by hand' {
        $r = Get-Row 'Attack Investigation Agent' @() -User (New-Principal 'user-1' -EntraRoles 'Security Reader')
        $r.Access | Should -Be 'Check by hand'
        $r.Note | Should -Match 'Security Reader in Entra'
    }
    It 'puts a disabled or removed identity before anything else' {
        $r = Get-Row 'Threat Intelligence Agent' (New-Grant 'r-basics' 'user-1') -User (New-Principal 'user-1' 'Disabled')
        $r.Access | Should -Be 'Blocked'
        $r.Note | Should -Match '^Its agent user is disabled'
        (Get-Row 'Recon Agent' @() -Identity (New-Principal 'sp-1' 'Disabled')).Access | Should -Be 'Blocked'
        (Get-Row 'Threat Intelligence Agent' (New-Grant 'r-basics' 'user-1') -Identity (New-Principal 'sp-1' 'Not found')).Access | Should -Be 'Not found'
        (Get-Row 'Threat Intelligence Agent' (New-Grant 'r-basics' 'user-1') -Identity (New-Principal 'sp-1' 'Not read')).Access | Should -Be 'Check by hand'
    }
    It 'asks for Security Reader on the identity of the Risk Reduction Agent itself' {
        $grant = New-Grant 'r-posture' 'user-1'
        $r = Get-Row 'Risk Reduction Agent' $grant -User (New-Principal 'user-1' -EntraRoles 'Security Reader')
        $r.Access | Should -Be 'Missing permissions'
        $r.Missing | Should -Match '^Security Reader in Entra'
        (Get-Row 'Risk Reduction Agent' $grant -Identity (New-Principal 'sp-1' -EntraRoles 'Security Reader')).Access | Should -Be 'OK'
        $hidden = New-Principal 'sp-1'; $hidden.RolesHidden = $true
        (Get-Row 'Risk Reduction Agent' $grant -Identity $hidden).Access | Should -Be 'Check by hand'
    }
    It 'calls nothing missing for an agent without a published list or with its own setup' {
        $r = Get-Row 'Posture Prioritization Agent' (New-Grant 'r-basics' 'user-1')
        $r.Access | Should -Be 'No published list'
        $r.Missing | Should -Be ''
        (Get-Row 'Posture Prioritization Agent' @()).Access | Should -Be 'Check by hand'
        (Get-Row 'Recon Agent' @()).Access | Should -Be 'Separate setup'
    }
    It 'reads the roles once, and says which permission is missing when they cannot be read' {
        $script:MissingScopes = @('RoleManagement.Read.Defender')
        Mock Get-GraphAll { throw 'Forbidden' }
        Mock Get-AgentPrincipal { New-Principal $Id }
        $agents = 1..2 | ForEach-Object { [pscustomobject]@{ AgentName = 'Triage Agent'; EntraAgentID = "app-$_"; AgentUserId = "user-$_"; AgentUserUpn = '' } }
        $rows = @(Get-AgentAccessRows -Agents $agents)
        $script:MissingScopes = @()
        $rows.Access | Should -Be 'Not checked', 'Not checked'
        $rows[0].Note | Should -Match 'RoleManagement\.Read\.Defender has not been consented'
        Should -Invoke Get-GraphAll -Times 1 -Exactly
    }
    It 'reads an identity by application id and then by object id' {
        Mock Invoke-Graph { if ($Uri -match 'appId=') { throw 'NotFound (Not Found). | Request_ResourceNotFound: no such object' }; [pscustomobject]@{ id = 'sp-9'; accountEnabled = $false } }
        Mock Get-GraphAll { @(
                [pscustomobject]@{ '@odata.type' = '#microsoft.graph.group'; id = 'g-1'; displayName = 'Contoso agents'; securityEnabled = $true }
                [pscustomobject]@{ '@odata.type' = '#microsoft.graph.group'; id = 'g-2'; displayName = 'Contoso news'; securityEnabled = $false }
                [pscustomobject]@{ '@odata.type' = '#microsoft.graph.directoryRole'; id = 'd-1'; roleTemplateId = '5d6b6bb7-de71-4623-b4af-96380a352509' }) }
        $p = Get-AgentPrincipal -Kind servicePrincipals -Id 'app-9'
        $p.Id | Should -Be 'sp-9'
        $p.State | Should -Be 'Disabled'
        @($p.Groups).id | Should -Be 'g-1'
        $p.EntraRoles | Should -Be 'Security Reader'
        $p.RolesHidden | Should -BeFalse
    }
    It 'tells an identity that is gone from one it could not read' {
        Mock Invoke-Graph { throw 'NotFound (Not Found). | Request_ResourceNotFound: no such object' }
        (Get-AgentPrincipal -Kind users -Id 'user-1').State | Should -Be 'Not found'
        Mock Invoke-Graph { throw 'Forbidden (Forbidden). | Authorization_RequestDenied: no' }
        (Get-AgentPrincipal -Kind users -Id 'user-1').State | Should -Be 'Not read'
        (Get-AgentPrincipal -Kind users -Id '').State | Should -Be 'None'
    }
    It 'adds the result to the list and the panel only after a check' {
        $list = @([pscustomobject]@{ Agent = 'Triage Agent'; EntraAgentId = 'app-1'; AgentUser = 'agent@contoso.com' }, [pscustomobject]@{ Agent = 'Recon Agent'; EntraAgentId = 'app-2'; AgentUser = '' })
        @(Add-AgentAccess -Rows $list -Access @())[0].PSObject.Properties.Name | Should -Not -Contain 'Access'
        $row = Get-Row 'Triage Agent' (New-Grant 'r-basics' 'user-1')
        $shown = @(Add-AgentAccess -Rows $list -Access $row)
        $shown.Access | Should -Be 'Missing permissions', 'Not checked'
        @($shown[0].PSObject.Properties.Name)[0..2] | Should -Be 'Agent', 'Access', 'Missing'
        @(Add-AgentAccess -Rows $shown -Access $row).Access | Should -Be 'Missing permissions', 'Not checked'
        $facts = @(Get-AgentFacts -Row $list[0] -Access $row)
        ($facts | Where-Object Label -eq 'Missing').Value | Should -Be 'Security Copilot (read), Alerts (manage)'
        $unknown = [pscustomobject]@{ Access = 'Not checked'; Note = 'No permission.' }
        Get-AccessSummary @($row, $unknown) | Should -Be 'Checked the access of 2 agents: 1 needs attention. 1 could not be checked; select an agent to see why.'
        $unknown.Note = 'The Defender roles could not be read: no permission.'
        Get-AccessSummary @($row, $unknown) | Should -Be 'The Defender roles could not be read: no permission.'
    }
}

Describe 'Incident reports' {
    BeforeAll {
        function New-Output([string]$Text, [string]$Kind = 'artifact') { [pscustomobject]@{ Kind = $Kind; Text = $Text } }
        function Read-Report([object[]]$Outputs) { ConvertTo-SessionReport -SessionId 's' -Outputs $Outputs -Total @($Outputs).Count }
        $investigation = "# Investigation Report - Incident 12345`n`n## Verdict`n`n**Incident Classification:** True Positive`n**Incident Determination:** Multi-staged attack`n**Confidence:** High`n`n## Summary`n`nAn account was used from two places.`n`n## Key findings`n`n- Not a step.`n`n## Recommended response`n`n- Revoke the active sessions.`n- **Remove the forwarding rule.** It still sends mail out.`n  - Check the other mailboxes.`n`n## Appendix`n`n- Not a step either."
    }
    It 'reads the verdict, confidence, summary and steps of an investigation report' {
        $r = Read-Report (New-Output $investigation)
        $r.Verdict | Should -Be 'True positive'
        $r.Confidence | Should -Be 'High'
        $r.Determination | Should -Be 'Multi-staged attack'
        $r.Headline | Should -Be 'An account was used from two places.'
        $r.Problem | Should -BeNullOrEmpty
        @($r.Actions.Step) | Should -Be @('Revoke the active sessions.', 'Remove the forwarding rule')
        $r.Actions[1].Detail | Should -Be 'It still sends mail out. Check the other mailboxes.'
    }
    It 'reads <Name>' -ForEach @(
        @{ Name = 'a table row'; Text = "| Field | Value |`n|---|---|`n| Classification | False positive |`n| Confidence | Medium |"; Verdict = 'False positive'; Confidence = 'Medium' }
        @{ Name = 'a heading with the verdict'; Text = "## Verdict: Benign positive (low confidence)"; Verdict = 'Expected activity'; Confidence = 'Low' }
        @{ Name = 'the first line of a verdict section'; Text = "## 1. Verdict and summary`n`nLikely true positive. A mailbox was read."; Verdict = 'True positive'; Confidence = '' }
        @{ Name = 'a title'; Text = "# Incident 12: False Positive"; Verdict = 'False positive'; Confidence = '' }
        @{ Name = 'an open verdict'; Text = '- **Classification:** Not set'; Verdict = 'Undetermined'; Confidence = '' }
    ) {
        $v = Get-ReportVerdict @(Get-ReportSections $Text)
        $v.Verdict | Should -Be $Verdict
        $v.Confidence | Should -Be $Confidence
    }
    It 'does not make up a verdict from <Text>' -ForEach @(
        @{ Text = 'This was not classified as a true positive.' }
        @{ Text = "## Findings`n`nA verdict table compares true positive and false positive rates." }
        @{ Text = "``````kql`n# Verdict: True positive`n``````" }
        @{ Text = '' }
    ) { (Get-ReportVerdict @(Get-ReportSections $Text)).Verdict | Should -BeNullOrEmpty }
    It 'sees that a session reported as succeeded did not do its work: <Text>' -ForEach @(
        @{ Text = 'Incident 7 could not be investigated because the agent could not access it; no investigation verdict was established.' }
        @{ Text = 'The agent settled, but its classification could not be retrieved; the outcome remains unverified.' }
    ) { (Read-Report (New-Output "$Text`n`n## Next steps`n`n- Check access." 'summary')).Problem | Should -Be $Text }
    It 'keeps a result whose summary names one thing that is not known, when it states a verdict' {
        (Read-Report (New-Output "The first access could not be determined.`n`n**Verdict:** True positive")).Problem | Should -BeNullOrEmpty
    }
    It 'says so when there is no report, or none it can read' {
        (Read-Report @()).Problem | Should -Match 'without a report\.'
        (ConvertTo-SessionReport -SessionId 's' -Outputs @() -Total 2).Problem | Should -Match 'can be read here'
    }
    It 'takes steps from a table, with the other columns as detail' {
        $a = @(Get-ReportActions @(Get-ReportSections "## Recommended response actions`n`n| # | Priority | Action | Why |`n|---|:-:|---|---|`n| 1 | High | Isolate ``pc-1`` | It still runs the tool |"))
        $a.Count | Should -Be 1
        $a[0].Step | Should -Be 'Isolate pc-1'
        $a[0].Detail | Should -Be 'Priority: High. Why: It still runs the tool.'
    }
    It 'stops at the end of the table, before a second table or a collapsible appendix' {
        $steps = "### Recommended Response Actions`n`n| Priority | Target | Action |`n|---|---|---|`n| Medium | ``rule-1`` | Check the rule |`n"
        $other = "| Incident | Alert verdict |`n|---|---|`n| 12 | Unknown |`n"
        foreach ($text in "$steps`n</details>`n`n<details>`n<summary><strong>Appendix A</strong></summary>`n`n$other", "$steps`n$other", "$steps`n</details>`n`n- Not a step") {
            $a = @(Get-ReportActions @(Get-ReportSections $text))
            $a.Count | Should -Be 1
            $a[0].Step | Should -Be 'Check the rule'
            $a[0].Detail | Should -Be 'Priority: Medium. Target: rule-1.'
        }
        @(Get-ReportSections "<details>`n<summary><strong>Appendix A</strong></summary>`n`nText").Title | Should -Contain 'Appendix A'
    }
    It 'keeps the groups of steps, and reads a heading with text under it as a step' {
        $a = @(Get-ReportActions @(Get-ReportSections "## 6. Recommended actions`n`n### Contain now`n`n1. Disable the account.`n`n### Rotate the keys`n`nThey were read.`n`n## Other`n`n- No"))
        $a[0].Group | Should -Be 'Contain now'
        $a[0].Step | Should -Be 'Disable the account.'
        $a[1].Step | Should -Be 'Rotate the keys'
        $a[1].Detail | Should -Be 'They were read.'
        $a.Count | Should -Be 2
    }
    It 'takes the steps from the report that states the verdict, before the summary' {
        $r = Read-Report @((New-Output "Short text.`n`n## Next steps`n`n- From the summary." 'summary'), (New-Output $investigation))
        $r.Actions[0].Step | Should -Be 'Revoke the active sessions.'
        $r.Headline | Should -Be 'Short text.'
    }
    It 'reads text outputs only, saves nothing, and reports a failure per session' {
        Mock Get-GraphAll { @([pscustomobject]@{ id = 'a'; kind = 'artifact' }, [pscustomobject]@{ id = 'b'; kind = 'artifact' }) }
        Mock Read-SessionOutput { if ($Uri -like '*/a/content') { [pscustomobject]@{ ContentType = ''; Bytes = [Text.Encoding]::UTF8.GetBytes("# Report`n`n**Verdict:** False positive") } } else { [pscustomobject]@{ ContentType = ''; Bytes = [byte[]](0x50, 0x4B, 3, 4) } } }
        Mock New-Item { throw 'must not be called' }
        (Get-SessionReports -SessionIds '11111111-1111-4111-8111-111111111111').Verdict | Should -Be 'False positive'
        Should -Invoke New-Item -Times 0
        Mock Get-GraphAll { throw 'Forbidden' }
        (Get-SessionReports -SessionIds '11111111-1111-4111-8111-111111111111').Error | Should -Be 'Forbidden'
        @(Get-SessionReports -SessionIds '../x').Count | Should -Be 0
    }
}

Describe 'Incident queue' {
    BeforeAll {
        function New-Incident([string]$Id, [string]$Severity = 'high', [string]$Status = 'active', [string]$Into) { [pscustomobject]@{ id = $Id; displayName = "Incident title $Id"; severity = $Severity; status = $Status; createdDateTime = "2026-12-1$($Id)T08:00:00Z"; redirectIncidentId = $Into; classification = 'unknown'; incidentWebUrl = 'https://example.com/' } }
        function New-Session([string]$Id, [string]$Kind, [string]$Value, [string]$Status = 'succeeded', [string]$Detail, [string]$Playbook = 'investigate-incident', [string]$At = '2026-12-20T08:00:00Z') {
            [pscustomobject]@{ id = $Id; status = $Status; statusDetail = $Detail; createdDateTime = $At; tags = @("playbookId=$Playbook"); inputs = @([pscustomobject]@{ kind = $Kind; value = $Value }) }
        }
        function New-Report([string]$Verdict, [string]$Problem, [int]$Outputs = 1) { [pscustomobject]@{ Verdict = $Verdict; Confidence = 'High'; Problem = $Problem; Actions = @([pscustomobject]@{ Group = ''; Step = 'A step'; Detail = '' }); Outputs = $Outputs; Error = '' } }
        function Get-One([object[]]$Sessions, [hashtable]$Reports = @{}, [bool]$Known = $true) {
            $i = (Join-IncidentSession -Incidents (New-Incident '1') -Alerts ([pscustomobject]@{ id = 'da1'; incidentId = '1' }) -Sessions $Sessions -SessionsKnown $Known).Incidents
            ConvertTo-IncidentRow -Incident $i[0] -Reports $Reports
        }
    }
    It 'matches a session by its incident or by one of its alerts, and counts those it cannot match' {
        $r = Join-IncidentSession -Incidents (New-Incident '1'), (New-Incident '2') -Alerts ([pscustomobject]@{ id = 'da1'; incidentId = '2' }) -Sessions (New-Session 'a' 'defenderIncidentId' '1'), (New-Session 'b' 'defenderTriageAlertId' 'DA1'), (New-Session 'c' 'defenderAlertId' 'da9'), (New-Session 'd' 'keyword' '1')
        $r.Incidents[0].Sessions.SessionId | Should -Be 'a'
        $r.Incidents[1].Sessions.SessionId | Should -Be 'b'
        $r.Incidents[1].Alerts | Should -Be 1
        $r.Unmatched | Should -Be 1
        $r.Incidents[0].Link | Should -Be 'https://security.microsoft.com/incident2/1/overview'
    }
    It 'gives the sessions of a merged incident to the one it was merged into' {
        $r = Join-IncidentSession -Incidents (New-Incident '1' -Into '2'), (New-Incident '2') -Alerts @() -Sessions (New-Session 'a' 'defenderIncidentId' '1')
        @($r.Incidents).Count | Should -Be 1
        $r.Incidents[0].Sessions.SessionId | Should -Be 'a'
        $loop = Join-IncidentSession -Incidents (New-Incident '1' -Into '2'), (New-Incident '2' -Into '1') -Alerts @() -Sessions (New-Session 'a' 'defenderIncidentId' '1')
        @($loop.Incidents).Count | Should -Be 0
    }
    It 'shows an incident nobody worked on, and never says so when the sessions could not be read' {
        (Get-One @()).AgentWork | Should -Be 'No agent yet'
        (Get-One @() -Known $false).AgentWork | Should -Be 'Not known'
    }
    It 'says <Work> for a session that is <Status> <Detail>' -ForEach @(
        @{ Status = 'running'; Detail = 'inProgress'; Work = 'Working' }
        @{ Status = 'running'; Detail = 'waitingForInput'; Work = 'Waiting for a person' }
        @{ Status = 'failed'; Detail = 'stopped'; Work = 'Did not finish' }
        @{ Status = 'succeeded'; Detail = ''; Work = 'Finished' }
    ) { (Get-One (New-Session 's' 'defenderIncidentId' '1' $Status $Detail)).AgentWork | Should -Be $Work }
    It 'does not count a session that got no result as an incident looked after' {
        $row = Get-One (New-Session 's' 'defenderIncidentId' '1') @{ s = New-Report '' 'It could not be investigated.' }
        $row.AgentWork | Should -Be 'Did not finish'
        $row.Reason | Should -Be 'It could not be investigated.'
        $row.Verdict | Should -BeNullOrEmpty
        $row.Actions | Should -Be 1
        Test-IncidentAttention $row | Should -BeTrue
        (Get-One (New-Session 's' 'defenderIncidentId' '1') @{ s = New-Report '' 'None.' 0 }).AgentWork | Should -Be 'No report'
    }
    It 'prefers an investigation to a triaged alert, and an earlier result to a later failure' {
        $s = @((New-Session 'triage' 'defenderAlertId' 'da1' -Playbook 'triage-alert' -At '2026-12-22T08:00:00Z'), (New-Session 'full' 'defenderIncidentId' '1' -At '2026-12-21T08:00:00Z'), (New-Session 'bad' 'defenderIncidentId' '1' 'failed' -At '2026-12-23T08:00:00Z'))
        $row = Get-One $s @{ full = New-Report 'True positive'; triage = New-Report 'False positive' }
        $row.SessionId | Should -Be 'full'
        $row.Verdict | Should -Be 'True positive'
        (Get-One $s @{ full = New-Report '' 'It could not be investigated.'; triage = New-Report 'False positive' }).SessionId | Should -Be 'triage'
    }
    It 'keeps in Needs attention only what waits for someone' {
        $row = { param($Work, $Verdict, $Status = 'Active') [pscustomobject]@{ AgentWork = $Work; Verdict = $Verdict; IncidentStatus = $Status } }
        foreach ($yes in (& $row 'No agent yet'), (& $row 'Did not finish'), (& $row 'Waiting for a person'), (& $row 'Report ready' 'True positive'), (& $row 'Report ready' 'Not stated')) { Test-IncidentAttention $yes | Should -BeTrue }
        foreach ($no in (& $row 'Working'), (& $row 'Report ready' 'False positive'), (& $row 'Report ready' 'Expected activity'), (& $row 'No agent yet' '' 'Resolved')) { Test-IncidentAttention $no | Should -BeFalse }
    }
    It 'puts the highest severity first, then the newest' {
        $i = (Join-IncidentSession -Incidents (New-Incident '1' 'low'), (New-Incident '2' 'high'), (New-Incident '3' 'informational'), (New-Incident '4' 'high') -Alerts @() -Sessions @()).Incidents
        @((Get-IncidentRows $i).IncidentId) | Should -Be @('4', '2', '1', '3')
    }
    It 'reads incidents, alerts and sessions, and asks the sessions for their inputs' {
        Mock Get-GraphAll { @(New-Incident '1') } -ParameterFilter { $Uri -like '*security/incidents*' }
        Mock Get-GraphAll { @([pscustomobject]@{ id = 'da1'; incidentId = '1' }) } -ParameterFilter { $Uri -like '*alerts_v2*' }
        Mock Get-GraphAll { @(New-Session 'a' 'defenderAlertId' 'da1') } -ParameterFilter { $Uri -like '*agenticSecurity/sessions*' }
        $q = Get-IncidentQueue -Days 7
        $q.Incidents[0].Sessions[0].Playbook | Should -Be 'Investigate attack'
        $q.Note | Should -BeNullOrEmpty
        Should -Invoke Get-GraphAll -ParameterFilter { $Uri -like '*agenticSecurity/sessions*' -and $Uri -like '*$expand=inputs*' }
    }
    It 'lists incidents from their alerts when the incident list is refused, and says what it could not read' {
        Mock Get-GraphAll { throw 'HTTP 403 Forbidden' } -ParameterFilter { $Uri -like '*security/incidents*' -or $Uri -like '*agenticSecurity/sessions*' }
        Mock Get-GraphAll { @([pscustomobject]@{ id = 'da2'; incidentId = '7'; title = 'Later'; severity = 'low'; status = 'resolved'; createdDateTime = '2026-12-12T08:00:00Z' }, [pscustomobject]@{ id = 'da1'; incidentId = '7'; title = 'First'; severity = 'high'; status = 'new'; createdDateTime = '2026-12-11T08:00:00Z' }) } -ParameterFilter { $Uri -like '*alerts_v2*' }
        $q = Get-IncidentQueue -Days 7
        $q.Incidents[0].Title | Should -Be 'Later'
        $q.Incidents[0].Severity | Should -Be 'high'
        $q.Incidents[0].Status | Should -Be 'active'
        $q.Incidents[0].SessionsKnown | Should -BeFalse
        $q.Note | Should -Match 'SecurityIncident\.Read\.All'
        $q.Note | Should -Match 'Sessions could not be read'
    }
    It 'fails with the permission to ask for when nothing can be read' {
        Mock Get-GraphAll { throw 'HTTP 403 Forbidden' }
        { Get-IncidentQueue } | Should -Throw '*SecurityIncident.Read.All*'
    }
    It 'reads the reports of open incidents first, up to the limit' {
        $i = (Join-IncidentSession -Incidents (New-Incident '1' 'high' 'resolved'), (New-Incident '2' 'low'), (New-Incident '3') -Alerts @() -Sessions (New-Session 'a' 'defenderIncidentId' '1'), (New-Session 'b' 'defenderIncidentId' '2')).Incidents
        @(Get-WantedReports -Incidents $i -Reports @{} -Max 40) | Should -Be @('b', 'a')
        @(Get-WantedReports -Incidents $i -Reports @{} -Max 1) | Should -Be @('b')
        @(Get-WantedReports -Incidents $i -Reports @{ b = New-Report 'True positive' } -Max 40) | Should -Be @('a')
    }
    It 'counts what is open, has no agent or got no result' {
        $rows = @([pscustomobject]@{ AgentWork = 'No agent yet'; IncidentStatus = 'Active' }, [pscustomobject]@{ AgentWork = 'Did not finish'; IncidentStatus = 'In progress' }, [pscustomobject]@{ AgentWork = 'No agent yet'; IncidentStatus = 'Resolved' })
        Get-IncidentCountText -Rows $rows -Shown 2 -Note 'A note.' | Should -Be '2 of 3 incidents shown, 2 open, 1 open with no agent, 1 open where the agent got no result. A note.'
        @(Select-IncidentRows -Rows $rows -Filter 'No agent yet').Count | Should -Be 1
        @(Select-IncidentRows -Rows $rows -Filter 'All incidents').Count | Should -Be 3
    }
    It 'shows on Home how many open incidents have no agent' {
        $row = { param($Severity, $Work) [pscustomobject]@{ Severity = $Severity; AgentWork = $Work; IncidentStatus = 'Active' } }
        $card = { param($rows) @(Get-HomeCards -Data @{ incidents = $rows }) | Where-Object Target -EQ 'Incidents' }
        $c = & $card @((& $row 'High' 'No agent yet'), (& $row 'Low' 'Working'))
        $c.Value | Should -Be '1'; $c.Tone | Should -Be 'bad'
        (& $card @(& $row 'High' 'Not known')).Value | Should -Be '-'
        (& $card @()).Tone | Should -Be 'ok'
    }
    It 'colours the agent work and the verdict' {
        Initialize-ToneConverter
        foreach ($p in @{ 'No agent yet' = 'warn'; 'Working' = 'run'; 'Waiting for a person' = 'warn'; 'Did not finish' = 'bad'; 'Report ready' = 'ok'; 'True positive' = 'bad'; 'False positive' = 'ok'; 'Not stated' = 'warn' }.GetEnumerator()) { [PerceptionAudit.ToneConverter]::Tone($p.Key) | Should -Be $p.Value }
    }
}

Describe 'Sessions running now' {
    BeforeAll {
        function New-ApiSession([string]$Id, [string]$Status = 'running', [string]$Detail = 'inProgress', [string[]]$Tags = @('playbookId=investigate-incident', 'method:Manual'), [string]$At = '2026-12-20T08:00:00Z') {
            [pscustomobject]@{ id = $Id; status = $Status; statusDetail = $Detail; displayName = "Session $Id"; tags = $Tags; createdDateTime = $At; lastModifiedDateTime = '2026-12-20T08:12:20Z'
                inputs = @([pscustomobject]@{ kind = 'defenderIncidentId'; value = '7'; displayName = $null }); initiatedBy = [pscustomobject]@{ user = [pscustomobject]@{ displayName = 'Sample Analyst' } } }
        }
        function New-Recorded([string]$Id, [string]$At) { ConvertTo-SessionListRow ([pscustomobject]@{ Started = $At; DurationMinutes = 3; StartedBy = '["a@contoso.com"]'; Initiation = 'Started by a user'; Agents = '["Triage Agent"]'; ToolCalls = 2; McpToolCalls = 0; SkillCalls = 0; FailedToolCalls = 0; ModelCalls = 0; OutputMessages = 1; SessionId = $Id }) }
        Mock Read-RunList { }
    }
    It 'knows which statuses mean a session is still going on' {
        foreach ($yes in 'running', 'running, inProgress', 'running, waitingForInput', 'notStarted') { Test-SessionRunning $yes | Should -BeTrue -Because $yes }
        foreach ($no in 'succeeded, completed', 'failed, stopped', 'notStarted, completed', 'unknownFutureValue', '') { Test-SessionRunning $no | Should -BeFalse -Because $no }
    }
    It 'reads the period with the inputs, and running sessions from before it once' {
        Mock Get-GraphAll { @(New-ApiSession 'new'), (New-ApiSession 'done' 'succeeded' 'completed') } -ParameterFilter { $Uri -like '*createdDateTime*' -and $Uri -like '*$expand=inputs*' }
        Mock Get-GraphAll { @(New-ApiSession 'new'), (New-ApiSession 'old' -At '2026-12-01T08:00:00Z') } -ParameterFilter { $Uri -like '*status%20eq%20%27running%27*' }
        $r = @(Get-LiveSessions -Days 7)
        $r.SessionId | Should -Be @('new', 'done', 'old')
        $r[0].Status | Should -Be 'running, inProgress'
        $r[0].Playbook | Should -Be 'Investigate attack'
        $r[0].Inputs | Should -Be 'defenderIncidentId: 7'
        $r[0].Minutes | Should -Be 12
        $r[0].StartedBy | Should -Be 'Sample Analyst'
    }
    It 'reads an unfinished run started here by its id when the list leaves it out' {
        Mock Get-GraphAll { @(New-ApiSession 'listed') }
        Mock Read-RunList { [pscustomobject]@{ SessionId = 'mine'; Status = 'running' }, [pscustomobject]@{ SessionId = 'gone'; Status = 'running' }, [pscustomobject]@{ SessionId = 'ended'; Status = 'succeeded' } }
        Mock Invoke-Graph { if ($Uri -like '*/gone') { throw 'Not found' }; New-ApiSession 'mine' -Tags @('playbookId=triage-alert') }
        $r = @(Get-LiveSessions)
        $r.SessionId | Should -Be @('listed', 'mine')
        $r[1].StartedHow | Should -Be 'Manual'
        Should -Invoke Invoke-Graph -Times 2 -Exactly
    }
    It 'names the starter only when a person started the session' {
        (ConvertTo-LiveSessionRow (New-ApiSession 'a' -Tags @('playbookId=triage-alert', 'method:Automatic'))).StartedBy | Should -BeNullOrEmpty
        (ConvertTo-LiveSessionRow (New-ApiSession 'a' -Tags @('playbookId=triage-alert'))).StartedBy | Should -BeNullOrEmpty
        (ConvertTo-LiveSessionRow (New-ApiSession 'a' -Tags @('playbookId=triage-alert')) -Mine 'a').StartedHow | Should -Be 'Manual'
    }
    It 'masks a credential among the inputs' {
        $s = New-ApiSession 'a'; $s.inputs = @([pscustomobject]@{ kind = 'authentication'; value = 'user:pw'; displayName = $null })
        (ConvertTo-LiveSessionRow $s).Inputs | Should -Be 'authentication: [masked]'
    }
    It 'lists a running session that has no activity record, without made-up counts' {
        $rows = @(Join-LiveSession -Rows @(New-Recorded 's1' '2026-12-19T08:00:00.000Z') -Live @((ConvertTo-LiveSessionRow (New-ApiSession 's2')), (ConvertTo-LiveSessionRow (New-ApiSession 'S1' 'succeeded' 'completed'))))
        $rows.SessionId | Should -Be @('s2', 's1')
        $rows[0].Status | Should -Be 'running, inProgress'
        $rows[0].ModelCalls | Should -Be $null
        $rows[0].Initiation | Should -Be 'Started by a user'
        $rows[1].Status | Should -Be 'succeeded, completed'
        $rows[1].Agents | Should -Be 'Triage Agent'
        $rows[1].StartedBy | Should -Be 'a@contoso.com'
        @($rows[0].PSObject.Properties.Name) | Should -Be @($rows[1].PSObject.Properties.Name)
    }
    It 'lists running sessions when there is no activity record at all, and leaves the rows alone when Perception was not read' {
        @(Join-LiveSession -Rows $null -Live (ConvertTo-LiveSessionRow (New-ApiSession 's2'))).Count | Should -Be 1
        $r = New-Recorded 's1' '2026-12-19T08:00:00.000Z'
        @(Join-LiveSession -Rows $r)[0].PSObject.Properties.Name | Should -Not -Contain 'Status'
        @(Join-LiveSession).Count | Should -Be 0
    }
    It 'takes the current status over the one read with the playbooks, and keeps what only that read has' {
        $mcp = [pscustomobject]@{ SessionId = 's2'; PlaybookKey = 'my-own'; Playbook = 'Own'; StartedHow = 'Automatic'; Status = 'running'; Inputs = 'An article' }
        $live = [pscustomobject]@{ SessionId = 's2'; PlaybookKey = 'my-own'; Playbook = 'My own'; StartedHow = 'Not recorded'; Status = 'succeeded, completed'; Inputs = ''; Created = '2026-12-20T08:00:00.000Z'; Minutes = 1; StartedBy = '' }
        $r = @(Join-LiveSession -Live $live -McpSessions $mcp, ([pscustomobject]@{ SessionId = 'outside'; Status = 'succeeded' }) -Names @{ 'my-own' = 'Our playbook' })
        $r.Count | Should -Be 1
        $r[0].Status | Should -Be 'succeeded, completed'
        $r[0].Playbook | Should -Be 'Our playbook'
        $r[0].Inputs | Should -Be 'An article'
        $r[0].Initiation | Should -Be 'Automated or started by another agent'
    }
    It 'says how many run now, how many have no records yet, and what could not be read' {
        $rows = @([pscustomobject]@{ Status = 'running'; ModelCalls = $null }, [pscustomobject]@{ Status = 'succeeded'; ModelCalls = 0 })
        Get-SessionCountText -Rows $rows -Shown 1 | Should -Be '1 of 2 sessions, 1 running now. 1 without activity records, which arrive some time after the work'
        Get-SessionCountText -Rows $rows -Shown 1 -Failed $true | Should -Be '1 of 2 sessions, 1 running now'
        Get-SessionCountText -Rows $rows -Shown 1 -Loading $true | Should -BeLike '*Loading the activity records'
        Get-SessionCountText -Rows @([pscustomobject]@{ ModelCalls = 4 }) -Shown 1 -Problem 'Forbidden' | Should -Be '1 of 1 sessions. Running sessions could not be read: Forbidden'
    }
    It 'leaves room for other work beside the queries of a refresh, and reads what runs now first' {
        $script:MaxWork | Should -BeGreaterThan 8
        $body = (Get-Command Start-ConsoleRefresh).Definition
        $body.IndexOf('Start-LiveLoad') | Should -BeLessThan $body.IndexOf('Start-ConsoleWork -Label $k')
    }
    It 'counts them on Home once' {
        $live = @((ConvertTo-LiveSessionRow (New-ApiSession 's2')), (ConvertTo-LiveSessionRow (New-ApiSession 's1' 'succeeded')))
        $card = @(Get-HomeCards -Data @{ sessions = @([pscustomobject]@{ SessionId = 's1'; StartedBy = '[]' }); live = $live })[0]
        $card.Value | Should -Be '2'
        $card.Note | Should -Be '1 running now. 1 started by a person, 1 by an agent or automation'
    }
    It 'does not call a session automated before it knows who started it' {
        @(Get-SessionLabels ([pscustomobject]@{ Initiation = 'Not known yet'; StartedBy = '' })).Text | Should -Be 'Starter not known yet'
        @(Get-SessionLabels ([pscustomobject]@{ Initiation = 'Started by a user'; StartedBy = '' })).Text | Should -Be 'Started by a person'
    }
    It 'reads again each minute while one runs, else every five, and only while its page is open' {
        $keep = $script:Ui, $script:LiveSessions, $script:LiveReadAt, $script:MissingScopes
        try {
            $script:Ui = @{ Window = [pscustomobject]@{ WindowState = 'Normal' }; PageHome = [pscustomobject]@{ Visibility = 'Collapsed' }; PageIncidents = [pscustomobject]@{ Visibility = 'Collapsed' }; PageSessions = [pscustomobject]@{ Visibility = 'Visible' } }
            $script:LiveBusy = $false; $script:MissingScopes = @(); $now = Get-Date; $script:LiveReadAt = $now.AddSeconds(-60)
            $script:LiveSessions = @([pscustomobject]@{ Status = 'running' }); Test-LiveDue -Now $now | Should -BeTrue
            $script:LiveSessions = @([pscustomobject]@{ Status = 'succeeded' }); Test-LiveDue -Now $now | Should -BeFalse
            Test-LiveDue -Now $now.AddMinutes(5) | Should -BeTrue
            $script:Ui.Window.WindowState = 'Minimized'; Test-LiveDue -Now $now.AddMinutes(5) | Should -BeFalse
            $script:Ui.Window.WindowState = 'Normal'; $script:Ui.PageSessions.Visibility = 'Collapsed'; Test-LiveDue -Now $now.AddMinutes(5) | Should -BeFalse
            $script:Ui.PageSessions.Visibility = 'Visible'; $script:MissingScopes = @('Perception.Read.All'); Test-LiveDue -Now $now.AddMinutes(5) | Should -BeFalse
        } finally { $script:Ui, $script:LiveSessions, $script:LiveReadAt, $script:MissingScopes = $keep }
    }
}

Describe 'Details of an MCP or API client' {
    BeforeAll {
        function New-SignIn([hashtable]$With = @{}) {
            $r = [ordered]@{ SignIn = '2026-12-20T08:00:00.000Z'; User = 'dana@contoso.com'; Application = 'Visual Studio Code'; ApplicationId = 'a1'; ErrorCode = 0; LogonType = '["interactiveUser"]'; IpAddress = '192.0.2.10'; Country = 'SE'; City = 'Stockholm'
                DeviceName = 'pc-1'; OSPlatform = 'Windows 11'; DeviceTrustType = 'AzureAd'; IsManaged = 1; IsCompliant = 0; ClientAppUsed = 'Mobile Apps and Desktop clients'; Browser = 'Edge 143'; UserAgent = 'agent'; AuthenticationRequirement = 'multiFactorAuthentication'
                ConditionalAccessStatus = 0; ConditionalAccessPolicies = '[{"displayName":"Require MFA","result":"success"},{"displayName":"Other","result":"notApplied"}]'; RiskLevel = 1; RiskEventTypes = '[]'; RiskState = 0; IsGuestUser = 'False'; CorrelationId = 'c1'; RequestId = 'r1' }
            foreach ($k in $With.Keys) { $r[$k] = $With[$k] }
            [pscustomobject]$r
        }
    }
    It 'shows a sign-in in words' {
        $r = ConvertTo-ClientSignInRow (New-SignIn)
        $r.Result | Should -Be 'Succeeded'; $r.Reason | Should -BeNullOrEmpty; $r.SignInType | Should -Be 'By the person'
        $r.Location | Should -Be 'Stockholm, SE'; $r.Device | Should -Be 'pc-1, Windows 11'; $r.MultifactorRequired | Should -Be 'Yes'
        $r.ConditionalAccess | Should -Be 'Applied'; $r.ConditionalAccessPolicies | Should -Be 'Require MFA (success)'
        $r.RiskLevel | Should -Be 'None'; $r.RiskEvents | Should -BeNullOrEmpty; $r.DeviceManaged | Should -Be 'Yes'; $r.DeviceCompliant | Should -Be 'No'; $r.GuestUser | Should -Be 'No'
    }
    It 'gives the reason of a failed sign-in, or its code when the code is not a common one' {
        $r = @(ConvertTo-ClientSignInRow (New-SignIn @{ ErrorCode = 53003; ConditionalAccessStatus = 1; LogonType = '["nonInteractiveUser"]' }), (New-SignIn @{ ErrorCode = '999999' }))
        $r[0].Result | Should -Be 'Failed'; $r[0].Reason | Should -Be 'Blocked by Conditional Access (53003)'; $r[0].ConditionalAccess | Should -Be 'Failed'; $r[0].SignInType | Should -Be 'Automatic'
        $r[1].Reason | Should -Be 'Microsoft Entra error 999999'
    }
    It 'leaves what Entra did not record empty instead of no' {
        $empty = @{}; foreach ($p in (New-SignIn).PSObject.Properties.Name) { $empty[$p] = $null }
        $r = ConvertTo-ClientSignInRow (New-SignIn $empty)
        @($r.PSObject.Properties | Where-Object { "$($_.Value)" }).Count | Should -Be 0
    }
    It 'keeps policy text it cannot read' {
        Format-AppliedPolicy 'not json' | Should -Be 'not json'
        Format-AppliedPolicy '["a"]' | Should -Be '["a"]'
        Format-AppliedPolicy '[]' | Should -BeNullOrEmpty
    }
    It 'sums up the sign-ins' {
        $rows = @(ConvertTo-ClientSignInRow (New-SignIn), (New-SignIn @{ IpAddress = '192.0.2.11'; City = ''; Country = 'NO'; ErrorCode = 50126; RiskLevel = 100 }))
        Get-ClientSummary -Rows $rows -Period '7 days' | Should -Be '2 sign-ins in the last 7 days, 1 failed. IP addresses: 2. From: Stockholm, SE; NO. 1 carried a sign-in risk.'
        Get-ClientSummary -Rows $null -Period '7 days' | Should -Be 'No sign-ins recorded in the last 7 days.'
    }
    It 'adds the playbook and status the Sessions list has to a session' {
        $q = @([pscustomobject]@{ Started = 't'; SessionId = 's1'; SignIn = 'u'; MinutesAfterSignIn = 4; Agents = '["Main Agent"]' }, [pscustomobject]@{ Started = 't'; SessionId = 's2'; SignIn = 'u'; MinutesAfterSignIn = 9; Agents = '["Main Agent"]' })
        $r = @(ConvertTo-ClientSessionRow -Rows $q -Sessions ([pscustomobject]@{ SessionId = 's1'; Playbook = 'Investigate attack'; Status = 'running'; Agents = 'Main Agent, Triage Agent' }))
        $r[0].Playbook | Should -Be 'Investigate attack'; $r[0].Agents | Should -Be 'Main Agent, Triage Agent'
        $r[1].Status | Should -BeNullOrEmpty; $r[1].Agents | Should -Be 'Main Agent'
        @(ConvertTo-ClientSessionRow -Rows $null).Count | Should -Be 0
    }
    It 'shows lists as plain text and leaves the other values as they are' {
        $r = ConvertTo-PlainListRow ([pscustomobject]@{ Agents = '["Main Agent","Triage Agent"]'; FailureCodes = '[]'; SignIns = 6; User = 'dana@contoso.com' })
        $r.Agents | Should -Be 'Main Agent, Triage Agent'; $r.FailureCodes | Should -BeNullOrEmpty; $r.SignIns | Should -Be 6; $r.User | Should -Be 'dana@contoso.com'
        @(Get-QueryViews 'Activity' | Where-Object { $_.PSObject.Properties['PlainLists'] }).Query | Should -Be 'perception-mcp-clients'
    }
    It 'reads the same sign-ins as the view, for one user and client' {
        $view = Get-QueryText 'perception-mcp-clients'
        foreach ($name in 'perception-mcp-client-signins', 'perception-mcp-client-sessions') {
            $text = Get-QueryText $name
            foreach ($p in 'window', 'userName', 'applicationId') { $text | Should -Match "(?m)^let $p = " }
            foreach ($same in 'let securityCopilotApi = "[^"]+";', '\| where tostring\(column_ifexists[^\r\n]+') { [regex]::Match($text, $same).Value | Should -Be ([regex]::Match($view, $same).Value) }
        }
        [regex]::Match((Get-QueryText 'perception-mcp-client-sessions'), 'let followMinutes = \d+;').Value | Should -Be ([regex]::Match($view, 'let followMinutes = \d+;').Value)
    }
    It 'has the window and its button in the console layout' {
        { [xml]$script:ClientXaml.Replace('STYLES', '') } | Should -Not -Throw
        $script:MainXaml | Should -Match 'x:Name="ActivityClient"'
    }
}
