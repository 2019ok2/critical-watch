#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/Core.ps1')
. (Join-Path $root 'src/Notify.ps1')
. (Join-Path $root 'src/Operations.ps1')
# Every collection saves its notification decision; these tests use the shipped defaults.
$PSDefaultParameterValues = @{ 'Invoke-CriticalWatch:NoticeConfig' = (Get-CWNotifyDefaultConfig) }
$resetScript = Join-Path $root 'Reset-CriticalTeamsNotification.ps1'
function Assert-Reset($condition, $message) { if (-not $condition) { throw ('FAIL: ' + $message) } }
Assert-Reset (Test-Path -LiteralPath $resetScript -PathType Leaf) 'The explicit lost-ledger recovery command is available.'

$temp = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('cw-notify-reset-' + [guid]::NewGuid().ToString('N')))).FullName
try {
    $out = Join-Path $temp 'collection'
    $prior = [DateTimeOffset]::UtcNow.AddDays(-1)
    $fetch = @{ RedHat = {
        [pscustomobject]@{Mode='Delta'; Warnings=@('ongoing fixture warning'); Items=@(@{RecordType='CVE'; RecordId=$cve; CveIds=@($cve); Products=@('Red Hat Enterprise Linux 9')
            UpdatedAt=$when.ToString('o'); PublishedAt=$when.ToString('o'); Title=$cve; SeverityScope='CVE'; ContentFingerprintData=@{}
            CvssScores=@(@{Version='3.1';Score=9.7;Source='Red Hat'}); Severity='Critical'; Url='https://example.invalid/item'})}
    } }
    $oracleWarnings=@('resolved fixture warning')
    $fetch.OracleMySQL = { [pscustomobject]@{Mode='Delta'; Items=@(); Warnings=$oracleWarnings} }
    $cve = 'CVE-2026-71711'; $when = $prior
    $first = Invoke-CriticalWatch $out $fetch $when
    $config = Get-CWNotifyDefaultConfig
    $failed = Invoke-CWNotification $out $first $config {throw 'Synthetic rejection'}
    Assert-Reset ($failed.Status -eq 'Failed' -and $failed.Items -eq 1) ('The missing ledger previously held an unsent vulnerability. ' + ($first.Sources | ConvertTo-Json -Compress))
    $op=New-CWOperationRecord
    $op.RunId=$first.RunId; $op.Phase='Finished'; $op.CollectionStatus='Success'; $op.OutputStatus='Success'; $op.TeamsStatus='Failed'
    Write-CWOperation $out $op
    $markerPath = Join-Path $out 'notify-start.json'; $ledgerPath = Join-Path $out 'notify-state.json'
    $before = [IO.File]::ReadAllText($markerPath)
    $savedLedger = [IO.File]::ReadAllText($ledgerPath)
    $log = & $resetScript -OutputDirectory $out -Confirm:$false *>&1
    Assert-Reset ($LASTEXITCODE -eq 1 -and [IO.File]::ReadAllText($ledgerPath) -ceq $savedLedger) 'Existing notification history is never reset.'
    [IO.File]::WriteAllText($ledgerPath,'invalid')
    $log = & $resetScript -OutputDirectory $out -Confirm:$false *>&1
    Assert-Reset ($LASTEXITCODE -eq 1 -and [IO.File]::ReadAllText($ledgerPath) -ceq 'invalid') 'A damaged ledger is preserved for investigation.'
    [IO.File]::Delete($ledgerPath)
    $blocked = $false
    try { [void](Initialize-CWNotifyStart $out 'NEXT') } catch { $blocked = $_.Exception.Message -like '*Missing notify-state.json*' }
    Assert-Reset $blocked 'Ordinary collection cannot choose a new notification boundary.'
    $log = & $resetScript -OutputDirectory $out -WhatIf *>&1
    Assert-Reset ($LASTEXITCODE -eq 0 -and -not [IO.File]::Exists($ledgerPath) -and [IO.File]::ReadAllText($markerPath) -ceq $before) 'A preview does not authorize recovery.'
    $lock = [IO.File]::Open((Join-Path $out '.collector.lock'),'Open','ReadWrite','None')
    try {
        $log = & $resetScript -OutputDirectory $out -Confirm:$false *>&1
        Assert-Reset ($LASTEXITCODE -eq 1 -and [IO.File]::ReadAllText($markerPath) -ceq $before) 'A competing collector prevents publishing a reset intent.'
    } finally { $lock.Dispose() }
    $originals = @{}
    foreach ($f in (Get-ChildItem -LiteralPath $out -Recurse -File | Where-Object Name -notin @('.collector.lock','notify-start.json'))) {
        $originals[$f.FullName] = (Get-FileHash -LiteralPath $f.FullName).Hash
    }
    $log = & $resetScript -OutputDirectory $out -Confirm:$false *>&1
    Assert-Reset ($LASTEXITCODE -eq 0) ('Recovery succeeds for a missing active ledger: ' + ($log | Out-String))
    foreach ($f in $originals.Keys) { Assert-Reset ((Get-FileHash -LiteralPath $f).Hash -ceq $originals[$f]) 'Collection and review data remain intact.' }
    $messages = New-Object 'Collections.Generic.List[string]'
    $send = {param($json) $messages.Add($json)}
    $oldReport = Invoke-CWNotification $out $first $config $send
    Assert-Reset ($oldReport.Status -eq 'NothingToSend' -and $messages.Count -eq 0) 'An in-flight old run reaching Teams after reset cannot replay the forgotten backlog.'
    $when = [DateTimeOffset]::UtcNow.AddMinutes(1); $cve = 'CVE-2026-71712'; $oracleWarnings=@()
    $next = Invoke-CriticalWatch $out $fetch $when
    $sent = Invoke-CWNotification $out $next $config $send
    Assert-Reset ($sent.Status -eq 'Sent' -and $messages.Count -eq 1 -and $messages[0].Contains($cve) -and -not $messages[0].Contains('CVE-2026-71711')) 'The first eligible future run delivers only its new vulnerability.'
    Assert-Reset ($messages[0].Contains('ongoing fixture warning') -and -not $messages[0].Contains('resolved fixture warning')) 'An ongoing warning can be reannounced after explicit recovery. Old resolved warnings are not replayed.'

    foreach ($failAt in @('ledger','activation')) {
        & {
            $dir = [IO.Directory]::CreateDirectory((Join-Path $temp $failAt)).FullName
            # A committed configured operation also proves ledger loss without a start marker.
            Write-CWOperation $dir $op
            $futureRun = '20990101T000000000Z-12345678'
            $null = [IO.Directory]::CreateDirectory((Join-Path $dir ('runs/' + $futureRun)))
            $writer = (Get-Command Write-CWAtomicText).ScriptBlock
            function Write-CWAtomicText($Path,$Text) {
                if (($failAt -eq 'ledger' -and $Path.EndsWith('notify-state.json')) -or
                    ($failAt -eq 'activation' -and $Path.EndsWith('notify-start.json') -and (ConvertFrom-CWJsonText $Text).Phase -eq 'Active')) {
                    throw 'fixture interruption'
                }
                & $writer $Path $Text
            }
            $failedAtBoundary = $false
            try { Reset-CWLostNotifyLedger $dir | Out-Null } catch { $failedAtBoundary = $_.Exception.Message -ceq 'fixture interruption' }
            Assert-Reset $failedAtBoundary 'The test interrupted a real reset after its durable boundary was saved.'
            $intent = Read-CWNotifyStartMarker $dir
            $later = '20990101T000000001Z-abcdef01'
            $null = [IO.Directory]::CreateDirectory((Join-Path $dir ('runs/' + $later)))
            $ordinaryBlocked = $false
            try { [void](Initialize-CWNotifyStart $dir $later) } catch { $ordinaryBlocked = $_.Exception.Message -like '*Reset-CriticalTeamsNotification*' }
            Assert-Reset $ordinaryBlocked 'An interrupted authorized reset must report how to finish recovery on ordinary collection.'
            $log = & $resetScript -OutputDirectory $dir -Confirm:$false *>&1
            Assert-Reset ($LASTEXITCODE -eq 0) ('The explicit command finishes the recorded reset. ' + ($log | Out-String))
            $state = Read-CWNotifyState $dir
            Assert-Reset ($state.StartRunId -ceq $intent.StartRunId -and $state.HandledRuns.ContainsKey($futureRun) -and
                $state.SourceRuns.ContainsKey($futureRun) -and -not $state.HandledRuns.ContainsKey($later)) 'Recovery reuses its authorized cutoff and exact set of already archived future runs.'
            $finalPath=Join-Path $dir 'notify-state.json'
            $finalText=[IO.File]::ReadAllText($finalPath)
            $log = & $resetScript -OutputDirectory $dir -Confirm:$false *>&1
            Assert-Reset ($LASTEXITCODE -eq 1 -and [IO.File]::ReadAllText($finalPath) -ceq $finalText) 'Repeating a completed recovery cannot advance the boundary.'
        }
    }

    foreach ($path in @((Join-Path $temp 'absent'),[IO.Directory]::CreateDirectory((Join-Path $temp 'unrelated')).FullName)) {
        $log = & $resetScript -OutputDirectory $path -Confirm:$false *>&1
        Assert-Reset ($LASTEXITCODE -eq 1 -and -not [IO.File]::Exists((Join-Path $path 'notify-start.json')) -and -not [IO.File]::Exists((Join-Path $path '.collector.lock'))) 'Wrong directories are rejected without creating files.'
    }
    $log = & $resetScript -OutputDirectory 'Env:\PATH' -Confirm:$false *>&1
    Assert-Reset ($LASTEXITCODE -eq 1 -and ($log | Out-String) -like '*filesystem directory*') 'A provider path cannot be reinterpreted as a relative filesystem path.'
} finally {
    if ([IO.Directory]::Exists($temp)) { [IO.Directory]::Delete($temp, $true) }
}
Write-Host 'PASS: explicit recovery of a lost Teams notification ledger'
