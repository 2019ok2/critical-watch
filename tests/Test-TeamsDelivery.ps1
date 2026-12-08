#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $projectRoot 'src/Core.ps1')
# Every fixture candidate is in the notification scope, and a collection starts Teams
# delivery unless a test says it ran before the webhook was set.
$noticeConfig = Get-CWNotifyDefaultConfig
$noticeConfig.Scope = 'All'
$PSDefaultParameterValues = @{ 'Invoke-CriticalWatch:NoticeConfig' = $noticeConfig; 'Invoke-CriticalWatch:StartTeams' = $true }

function Assert-Delivery([bool]$Condition, [string]$Message) { if (-not $Condition) { throw ('FAIL: ' + $Message) } }

function Get-Failure([scriptblock]$Action) {
    try { & $Action | Out-Null } catch { return $_.Exception.Message }
    return $null
}

$data = @{ Items = @() }
$snapshot = { param($Since, $Until) [pscustomobject]@{ Source = 'Fixture'; Mode = 'Snapshot'; Items = @($data.Items); Warnings = @() } }.GetNewClosure()
$fetchers = [ordered]@{ Fixture = $snapshot }
$posts = New-Object 'Collections.Generic.List[string]'
$teams = @{ Fail = $false }
$send = { param($Json) if ($teams.Fail) { throw 'synthetic Teams outage' }; $posts.Add($Json) }
$clock = @{ Now = [DateTimeOffset]'2026-12-03T00:00:00Z' }

function Add-DeliveryRun {
    # One collection of the fixture source, twelve hours after the last. With a CVE id the
    # source lists one more critical CVE.
    param([string]$Directory, [string]$Cve, [switch]$BeforeTeams)
    $clock.Now = $clock.Now.AddHours(12)
    if ($Cve) {
        $published = $clock.Now.AddHours(-1).ToString('o')
        $data.Items = @($data.Items) + @([pscustomobject][ordered]@{
            Source = 'Fixture'; RecordId = $Cve; RecordType = 'CVE'; CveIds = @($Cve)
            Title = 'Candidate'; Severity = 'CRITICAL'; SeverityScope = 'CVE'
            CvssScores = @([pscustomobject]@{ Version = '3.1'; Source = 'fixture-vendor'; Score = 9.8 })
            PublishedAt = $published; UpdatedAt = $published
            Url = ('https://example.invalid/' + $Cve); Products = @()
            MatchReasons = @('CvssAtLeast9'); ContentFingerprintData = ''
        })
    }
    $report = Invoke-CriticalWatch $Directory $fetchers -NowUtc $clock.Now -StartTeams:(-not $BeforeTeams)
    if ($report.ExitCode -ne 0) { throw ('The fixture collection failed: ' + (@($report.Sources | ForEach-Object { $_.Error }) -join '; ')) }
    return $report
}

function Send-Delivery([string]$Directory, $Report) {
    return (Invoke-CWNotification -Directory $Directory -Report $Report -Config $noticeConfig -Send $send -SettingId 'sha256:0123456789abcdef' -NowUtc $clock.Now)
}

function Get-Ledger([string]$Directory) { return (Get-CWTeamsLedger -Directory $Directory -History (Read-CWHistory -Directory $Directory)) }

function Get-PendingRunIds([string]$Directory) { return ((@((Get-Ledger $Directory).Pending) | ForEach-Object { [string]$_.Entry.RunId }) -join ',') }

function Get-RecordNames([string]$Directory) {
    $folder = Get-CWTeamsDeliveryFolder $Directory
    if (-not [IO.Directory]::Exists($folder)) { return @() }
    $names = [string[]]@([IO.Directory]::GetFiles($folder) | ForEach-Object { [IO.Path]::GetFileName($_) })
    [Array]::Sort($names, [StringComparer]::Ordinal)
    return $names
}

function Read-Record([string]$Directory, [string]$Name) {
    return (ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText((Join-Path (Get-CWTeamsDeliveryFolder $Directory) $Name)))))
}

function Write-Record([string]$Directory, [string]$Name, $Record) {
    [IO.File]::WriteAllText((Join-Path (Get-CWTeamsDeliveryFolder $Directory) $Name), (ConvertTo-Json -InputObject $Record -Depth 10))
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ('cw-teams-delivery-' + [guid]::NewGuid().ToString('N'))
$previousWebhook = $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL
try {
    # 1. Teams owes the runs committed after the TeamsStart entry; a run collected before a
    #    webhook was set stays history. Each delivery that Teams accepted, or that had
    #    nothing to send, adds one record naming the runs it covered.
    $directory = Join-Path $temp 'output'
    $before = Add-DeliveryRun $directory 'CVE-2026-0001' -BeforeTeams
    $ledger = Get-Ledger $directory
    $message = Get-Failure { Send-Delivery $directory $before }
    Assert-Delivery (-not $ledger.Started -and @($ledger.Pending).Count -eq 0 -and $message -like 'Teams delivery has not started*' -and $posts.Count -eq 0 -and
        -not [IO.Directory]::Exists((Join-Path $directory 'delivery'))) ('Before Teams delivery starts nothing is owed and delivery is refused. Got: ' + $message)
    $first = Add-DeliveryRun $directory 'CVE-2026-0002'
    $history = Read-CWHistory -Directory $directory
    Assert-Delivery ($history.TeamsStartSeq -eq 3 -and $history.RunIds[$first.RunId] -eq 4) 'The first collection with a webhook saves TeamsStart before its own run.'
    $result = Send-Delivery $directory $first
    Assert-Delivery ($result.Status -eq 'Sent' -and $result.Items -eq 1 -and $posts.Count -eq 1 -and $posts[0].Contains('CVE-2026-0002') -and -not $posts[0].Contains('CVE-2026-0001')) ('The first owed run is sent, and the run before the start is not. ' + ($result | ConvertTo-Json -Compress))
    $record = Read-Record $directory '00000001.json'
    Assert-Delivery ($record.Seq -eq 1 -and $record.Status -eq 'Sent' -and (@($record.Runs) -join ',') -ceq $first.RunId -and $record.Items -eq 1 -and $record.Shown -eq 1 -and
        $record.HistorySeq -eq 4 -and $record.HistoryHash -ceq $history.LastHash -and $record.SettingId -ceq 'sha256:0123456789abcdef') 'The record names the runs it covered, the history entry it read and the setting the post went to.'
    $quiet = Add-DeliveryRun $directory
    $result = Send-Delivery $directory $quiet
    $record = Read-Record $directory '00000002.json'
    Assert-Delivery ($result.Status -eq 'NothingToSend' -and $posts.Count -eq 1 -and $record.Status -eq 'NothingToSend' -and (@($record.Runs) -join ',') -ceq $quiet.RunId -and $record.Items -eq 0) 'A run with nothing to send is recorded as delivered.'
    $result = Send-Delivery $directory $quiet
    Assert-Delivery ($result.Status -eq 'NothingToSend' -and @(Get-RecordNames $directory).Count -eq 2) 'With nothing owed, no record is added.'
    $stranger = [pscustomobject]@{ RunId = '20261203T000000000Z-ffffffff'; StartedAt = $clock.Now.ToString('o'); Status = 'Success'; CandidateCount = 0; Sources = @() }
    $message = Get-Failure { Send-Delivery $directory $stranger }
    Assert-Delivery ($message -like 'Run 20261203T000000000Z-ffffffff is not in the history*') ('A run that the history does not publish is refused. Got: ' + $message)

    # 2. A post that fails adds no record, so its runs are sent with the next delivery. A
    #    lost record proves nothing, and its runs are sent again: a duplicate, not a miss.
    $teams.Fail = $true
    $failedRun = Add-DeliveryRun $directory 'CVE-2026-0004'
    $result = Send-Delivery $directory $failedRun
    $teams.Fail = $false
    Assert-Delivery ($result.Status -eq 'Failed' -and $result.Error -like '*synthetic Teams outage*' -and @(Get-RecordNames $directory).Count -eq 2) 'A failed post adds no record.'
    $next = Add-DeliveryRun $directory 'CVE-2026-0005'
    $result = Send-Delivery $directory $next
    $card = $posts[$posts.Count - 1]
    Assert-Delivery ($result.Status -eq 'Sent' -and $result.Items -eq 2 -and $result.PendingRuns -eq 2 -and $card.Contains('CVE-2026-0004') -and $card.Contains('CVE-2026-0005') -and $card.Contains('2回分')) 'The next delivery sends the runs of the failed post with its own.'
    [IO.File]::Delete((Join-Path (Get-CWTeamsDeliveryFolder $directory) '00000003.json'))
    Assert-Delivery ((Get-PendingRunIds $directory) -ceq ($failedRun.RunId + ',' + $next.RunId) -and @((Get-Ledger $directory).Notes).Count -eq 0) 'The runs a lost record named are owed again.'
    $again = Add-DeliveryRun $directory
    $result = Send-Delivery $directory $again
    $card = $posts[$posts.Count - 1]
    Assert-Delivery ($result.Status -eq 'Sent' -and $result.Items -eq 2 -and $result.PendingRuns -eq 3 -and $card.Contains('CVE-2026-0004') -and $card.Contains('CVE-2026-0005') -and $card.Contains('3回分')) 'The runs of a lost record are sent again with the next delivery.'

    # 3. A damaged record is left as it is and proves nothing: its runs are sent again, the
    #    delivery says why, and the next record takes the next number.
    $folder = Get-CWTeamsDeliveryFolder $directory
    $damagedPath = Join-Path $folder '00000003.json'
    $damagedBytes = [Text.Encoding]::UTF8.GetBytes('{"SchemaVersion":1,"Seq":3')
    [IO.File]::WriteAllBytes($damagedPath, $damagedBytes)
    $damagedRun = Add-DeliveryRun $directory
    $result = Send-Delivery $directory $damagedRun
    $card = $posts[$posts.Count - 1]
    Assert-Delivery ($result.Status -eq 'Sent' -and $result.Items -eq 2 -and $card.Contains('CVE-2026-0004') -and $card.Contains('4回分') -and @($result.DeliveryNotes).Count -eq 1 -and
        $result.DeliveryNotes[0] -like 'delivery/teams/00000003.json cannot be read and proves no delivery*') ('A damaged record is reported, and the runs it named are sent again. ' + ($result | ConvertTo-Json -Compress))
    Assert-Delivery ((Get-CWBytesHash ([IO.File]::ReadAllBytes($damagedPath))) -ceq (Get-CWBytesHash $damagedBytes) -and
        (@(Get-RecordNames $directory) -join ',') -ceq '00000001.json,00000002.json,00000003.json,00000004.json') 'The damaged record is kept, and its number is not used again.'

    # 4. A record is believed only for runs Teams owed at its point in the history: one that
    #    names a run from before TeamsStart, or a run the history does not have, proves
    #    nothing. Neither does an invalid field or a number that is not its file's.
    $foreign = Read-Record $directory '00000004.json'; $foreign.Seq = 5; $foreign.Runs = @($before.RunId)
    Write-Record $directory '00000005.json' $foreign
    $unknown = Read-Record $directory '00000004.json'; $unknown.Seq = 6; $unknown.Runs = @('20261203T000000000Z-ffffffff')
    Write-Record $directory '00000006.json' $unknown
    $invalid = Read-Record $directory '00000004.json'; $invalid.Seq = 7; $invalid.Items = -1
    Write-Record $directory '00000007.json' $invalid
    Write-Record $directory '00000008.json' (Read-Record $directory '00000004.json')
    $ledger = Get-Ledger $directory
    $notes = @($ledger.Notes)
    Assert-Delivery ($notes.Count -eq 5 -and @($ledger.Pending).Count -eq 0 -and $ledger.Records -eq 3 -and $ledger.Latest.Seq -eq 4) ('Records that prove nothing change neither what is owed nor where source notifications stand. Notes: ' + ($notes -join ' | '))
    Assert-Delivery ($notes[1] -like ('delivery/teams/00000005.json names run ' + $before.RunId + ', which Teams did not owe*') -and
        $notes[2] -like 'delivery/teams/00000006.json names run 20261203T000000000Z-ffffffff, which Teams did not owe*' -and
        $notes[3] -like 'delivery/teams/00000007.json cannot be read*(Invalid delivery record: Items.)' -and
        $notes[4] -like 'delivery/teams/00000008.json cannot be read*(Invalid delivery record: unsupported version or number.)') ('Each record that proves nothing is named with its reason. Notes: ' + ($notes -join ' | '))
    $numbered = Add-DeliveryRun $directory 'CVE-2026-0008'
    $result = Send-Delivery $directory $numbered
    Assert-Delivery ($result.Status -eq 'Sent' -and $result.Items -eq 1 -and @($result.DeliveryNotes).Count -eq 5 -and [IO.File]::Exists((Join-Path $folder '00000009.json'))) 'The next record takes a number after every numbered file, readable or not.'
    foreach ($name in @('00000003.json', '00000005.json', '00000006.json', '00000007.json', '00000008.json')) { [IO.File]::Delete((Join-Path $folder $name)) }

    # 5. A file that is not a numbered record is reported and left. A *.tmp file is a record
    #    whose write stopped before it was published, and is ignored.
    [IO.File]::WriteAllText((Join-Path $folder 'notes.txt'), 'kept by an operator')
    $unpublished = Join-Path $folder '00000010.json.0123456789abcdef0123456789abcdef.tmp'
    [IO.File]::WriteAllText($unpublished, '{')
    $other = Add-DeliveryRun $directory 'CVE-2026-0009'
    $result = Send-Delivery $directory $other
    Assert-Delivery ($result.Status -eq 'Sent' -and $result.Items -eq 1 -and @($result.DeliveryNotes).Count -eq 1 -and $result.DeliveryNotes[0] -ceq 'delivery/teams/notes.txt is not a delivery record. It was left as it is.' -and
        [IO.File]::Exists((Join-Path $folder '00000010.json')) -and [IO.File]::Exists((Join-Path $folder 'notes.txt'))) ('A file that is not a record is reported and kept, and an unpublished record is ignored. ' + ($result | ConvertTo-Json -Compress))
    [IO.File]::Delete((Join-Path $folder 'notes.txt'))
    [IO.File]::Delete($unpublished)

    # 6. A record written after history entries that this history does not have shows that
    #    the history was lost or replaced: delivery stops before posting.
    $waiting = Add-DeliveryRun $directory 'CVE-2026-0010'
    $history = Read-CWHistory -Directory $directory
    $ahead = Read-Record $directory '00000010.json'
    $ahead.Seq = 11; $ahead.HistorySeq = $history.LastSeq + 1
    Write-Record $directory '00000011.json' $ahead
    $posted = $posts.Count
    $message = Get-Failure { Send-Delivery $directory $waiting }
    Assert-Delivery ($message -ceq ('delivery/teams/00000011.json was written after history entry ' + ($history.LastSeq + 1) + ', but the history ends at entry ' + $history.LastSeq + '. Later history was lost; restore the history folder from backup.') -and
        $posts.Count -eq $posted) ('A record ahead of the history stops delivery. Got: ' + $message)
    $ahead.HistorySeq = $history.LastSeq; $ahead.HistoryHash = ('0' * 64)
    Write-Record $directory '00000011.json' $ahead
    $message = Get-Failure { Send-Delivery $directory $waiting }
    Assert-Delivery ($message -ceq ('History entry ' + $history.LastSeq + ' is not the one delivery/teams/00000011.json was written after. The history was replaced; restore it from backup.') -and
        $posts.Count -eq $posted) ('A record written after another history stops delivery. Got: ' + $message)
    [IO.File]::Delete((Join-Path $folder '00000011.json'))
    $result = Send-Delivery $directory $waiting
    Assert-Delivery ($result.Status -eq 'Sent' -and $posts[$posts.Count - 1].Contains('CVE-2026-0010')) 'Once the record is removed, the owed run is sent.'

    # 7. Teams reads the source results of the runs it has not been told of from their
    #    committed observations.json. One that differs from its Commit entry stops delivery
    #    before posting, and its run stays owed until the file is restored from backup.
    $changed = Add-DeliveryRun $directory 'CVE-2026-0011'
    $observationsPath = Join-Path (Join-Path (Join-Path $directory 'runs') $changed.RunId) 'observations.json'
    $savedBytes = [IO.File]::ReadAllBytes($observationsPath)
    [IO.File]::AppendAllText($observationsPath, ' ')
    $posted = $posts.Count
    $message = Get-Failure { Send-Delivery $directory $changed }
    Assert-Delivery ($message -ceq ('runs/' + $changed.RunId + '/observations.json differs from the file the history saved. Restore it from backup.') -and $posts.Count -eq $posted -and
        (Get-PendingRunIds $directory) -ceq $changed.RunId) ('A changed source result stops delivery, and its run stays owed. Got: ' + $message)
    [IO.File]::WriteAllBytes($observationsPath, $savedBytes)
    $result = Send-Delivery $directory $changed
    Assert-Delivery ($result.Status -eq 'Sent' -and $posts[$posts.Count - 1].Contains('CVE-2026-0011') -and (Get-PendingRunIds $directory) -ceq '') 'Once the file is restored, the run is sent.'

    # 8. The record folder is made before the post, so a post is never repeated because its
    #    record cannot be written: a file where the folder belongs stops delivery first.
    $blocked = Join-Path $temp 'blocked'
    $data.Items = @()
    $blockedRun = Add-DeliveryRun $blocked 'CVE-2026-0020'
    [void][IO.Directory]::CreateDirectory((Join-Path $blocked 'delivery'))
    [IO.File]::WriteAllText((Get-CWTeamsDeliveryFolder $blocked), 'not a folder')
    $posted = $posts.Count
    $message = Get-Failure { Send-Delivery $blocked $blockedRun }
    Assert-Delivery ($null -ne $message -and $posts.Count -eq $posted) ('A record folder that cannot be made stops delivery before posting. Got: ' + $message)

    # 9. Through Collect-Critical.ps1 and Test-CriticalEnvironment.ps1, with only the network
    #    replaced: a rejected post leaves its run owed, the next collection sends both, and
    #    a lost or damaged record makes its runs owed again.
    & {
        function Get-ScheduledTask { [CmdletBinding()] param($TaskName, $TaskPath) }
        # The collector's console table is not checked here.
        function Out-Host { }
        $entryOutput = Join-Path $temp 'entry'
        $collector = Join-Path $projectRoot 'Collect-Critical.ps1'
        $diagnostic = Join-Path $projectRoot 'Test-CriticalEnvironment.ps1'
        $arguments = @{ OutputDirectory = $entryOutput; Sources = @('CISAKEV'); NotifyConfigPath = (Join-Path $projectRoot 'config/notify.json'); NowUtc = [DateTimeOffset]'2026-12-02T00:00:00Z' }
        $http = @{ Reject = $true; Posts = (New-Object 'Collections.Generic.List[string]') }
        $catalog = [IO.File]::ReadAllText((Join-Path $projectRoot 'tests/fixtures/entrypoint/cisa-kev.json'))
        function Invoke-WebRequest {
            [CmdletBinding()] param([uri]$Uri, $Headers, $UserAgent, [switch]$UseBasicParsing, $TimeoutSec, $MaximumRedirection, $Method, $Body, $ContentType)
            if ($Uri.Host -eq 'raw.githubusercontent.com') { return [pscustomobject]@{ StatusCode = 200; Content = $catalog; Headers = @{ 'Content-Type' = 'application/json; charset=utf-8' } } }
            if ($Uri.Host -ne 'fixture.invalid' -or $Method -ne 'Post') { throw ('Network access is disabled in this fixture: ' + $Uri) }
            $http.Posts.Add([Text.Encoding]::UTF8.GetString($Body))
            if ($http.Reject) { throw 'Fixture webhook rejected this message.' }
            return [pscustomobject]@{ StatusCode = 202 }
        }
        $collect = {
            $arguments.NowUtc = $arguments.NowUtc.AddHours(12)
            $log = @(& $collector @arguments *>&1)
            return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Warnings = @($log | Where-Object { $_ -is [Management.Automation.WarningRecord] } | ForEach-Object { $_.Message }) }
        }
        $probe = { & $diagnostic -OutputDirectory $entryOutput -SkipNetwork | ConvertFrom-Json }
        $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = 'https://fixture.invalid/workflows/test'

        $run = & $collect
        $check = & $probe
        Assert-Delivery ($run.ExitCode -eq 2 -and $http.Posts.Count -eq 1 -and $http.Posts[0].Contains('CVE-2026-91005') -and @(Get-RecordNames $entryOutput).Count -eq 0) 'A rejected post exits with 2 and adds no record.'
        Assert-Delivery ($check.Notification.DeliveryStarted -eq $true -and $check.Notification.PendingRuns -eq 1 -and $null -eq $check.Notification.LastDelivery -and
            @($check.Notification.DeliveryNotes).Count -eq 0 -and $null -eq $check.Notification.StateError) 'The environment check shows the run still owed.'
        $http.Reject = $false
        $run = & $collect
        $check = & $probe
        Assert-Delivery ($run.ExitCode -eq 0 -and $http.Posts.Count -eq 2 -and $http.Posts[1].Contains('CVE-2026-91005') -and $http.Posts[1].Contains('2回分')) 'The next collection sends the owed run with its own.'
        Assert-Delivery ($check.Notification.PendingRuns -eq 0 -and $check.Notification.LastDelivery.Record -eq 1 -and $check.Notification.LastDelivery.Status -eq 'Sent' -and
            $check.Notification.LastDelivery.Runs -eq 2 -and $check.Notification.LastDelivery.Items -eq 1) 'The environment check shows the latest delivery record.'
        [IO.Directory]::Delete((Join-Path $entryOutput 'delivery'), $true)
        $run = & $collect
        Assert-Delivery ($run.ExitCode -eq 0 -and $http.Posts.Count -eq 3 -and $http.Posts[2].Contains('CVE-2026-91005') -and $http.Posts[2].Contains('3回分')) 'After the record folder is lost, the owed runs are sent again.'
        [IO.File]::WriteAllText((Join-Path (Get-CWTeamsDeliveryFolder $entryOutput) '00000001.json'), '{')
        $run = & $collect
        $check = & $probe
        Assert-Delivery ($run.ExitCode -eq 0 -and @($run.Warnings | Where-Object { $_ -like 'delivery/teams/00000001.json cannot be read and proves no delivery*' }).Count -eq 1 -and
            $http.Posts.Count -eq 4 -and $http.Posts[3].Contains('CVE-2026-91005') -and $http.Posts[3].Contains('4回分')) ('A damaged record is warned about, and its runs are sent again. Warnings: ' + (@($run.Warnings) -join ' | '))
        Assert-Delivery (@($check.Notification.DeliveryNotes).Count -eq 1 -and $check.Notification.PendingRuns -eq 0 -and $check.Notification.LastDelivery.Record -eq 2) 'The environment check reports the damaged record.'
    }
}
finally {
    $env:CRITICAL_WATCH_TEAMS_WEBHOOK_URL = $previousWebhook
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
Write-Host 'PASS: Teams delivery owes the runs after its start; a failed post adds no record; lost, damaged and unowed records prove nothing and their runs are sent again; numbers are never reused; history loss and changed run files stop delivery before posting; entry point and environment check'
