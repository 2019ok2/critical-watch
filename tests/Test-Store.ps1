#Requires -Version 5.1
# The store (docs/design.md 4.2, R1, R5): new files only, reads that wait for a writer and
# never disturb others, the progress log, ids, and JSON that reads the same on both engines.
# Other programs that hold files are real processes.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')

$root = New-CWTestFolder 'Store'
$japanese = -join [char[]](0x65E5, 0x672C, 0x8A9E)
$invariant = [Globalization.CultureInfo]::InvariantCulture
$now = [DateTimeOffset]::Parse('2026-12-09T03:00:00.123Z', $invariant)

# Writing new files.
$plain = Join-Path $root 'nested\plain.txt'
Write-CWNewFile -Path $plain -Text ('a' + $japanese)
Assert-CWEqual 97 ([IO.File]::ReadAllBytes($plain)[0]) 'Without -Bom the file starts with its text.'
Assert-CWEqual ('a' + $japanese) (Read-CWText -Path $plain) 'The text reads back, in a folder made for it.'
$withBom = Join-Path $root 'bom.csv'
Write-CWNewFile -Path $withBom -Text 'x' -Bom
Assert-CWEqual '239,187,191,120' ([IO.File]::ReadAllBytes($withBom) -join ',') 'With -Bom the file starts with the UTF-8 BOM.'
Assert-CWEqual 'x' (Read-CWText -Path $withBom) 'Reading leaves the BOM out.'
$failure = Assert-CWThrows { Write-CWNewFile -Path $plain -Text 'other' } 'Writing a file that exists fails.'
Assert-CWEqual 80 (Get-CWIOErrorCode $failure) 'The failure says that the file exists.'
Assert-CWEqual ('a' + $japanese) (Read-CWText -Path $plain) 'The existing file is unchanged.'

# A writer that still holds a file: the read waits, then reads; or gives up loudly.
$held = Join-Path $root 'held.json'
Write-CWNewFile -Path $held -Text '{"held":true}'
$holder = Start-CWHolder -Path $held -Access Write -Share None -HoldMilliseconds 1500
Assert-CWEqual 'opened' $holder.Result 'The helper holds the file as a writer does.'
$watch = [Diagnostics.Stopwatch]::StartNew()
Assert-CWEqual '{"held":true}' (Read-CWText -Path $held -WaitMilliseconds 30000) 'The read waits for the writer, then reads.'
Assert-CWTrue ($watch.ElapsedMilliseconds -ge 300) 'The read did wait.'
Stop-CWHolder $holder
$holder = Start-CWHolder -Path $held -Access Write -Share None
$failure = Assert-CWThrows { Read-CWText -Path $held -WaitMilliseconds 300 } 'A read gives up when the writer keeps the file.'
Assert-CWEqual 32 (Get-CWIOErrorCode $failure) 'The failure is a sharing violation.'
Stop-CWHolder $holder

# A program that reads a file and does not share deleting (an editor, a backup, a scanner)
# stops neither new files nor reads.
$holder = Start-CWHolder -Path $held -Access Read -Share Read
Assert-CWEqual 'opened' $holder.Result 'The helper reads the file and shares only reading.'
Write-CWNewFile -Path (Join-Path $root 'next.json') -Text '{}'
Assert-CWEqual '{"held":true}' (Read-CWText -Path $held -WaitMilliseconds 0) 'The held file reads at once.'
Stop-CWHolder $holder

# A scanner that opens each new file at once does not disturb writing and reading new files
# (the situation of experiment C).
$scanned = Join-Path $root 'scanned'
[void][IO.Directory]::CreateDirectory($scanned)
$grabber = Start-CWGrabber -Root $scanned
for ($i = 0; $i -lt 30; $i++) {
    $path = Join-Path $scanned ('{0:D3}.json' -f $i)
    Write-CWNewFile -Path $path -Text ('{"n":' + $i + '}')
    Assert-CWEqual ('{"n":' + $i + '}') (Read-CWText -Path $path) 'A new file reads back while the scanner has it open.'
}
$grabbed = Stop-CWGrabber $grabber
Assert-CWTrue ($grabbed -gt 0) 'The scanner opened the new files.'

# JSON reads the same on both engines.
$value = ConvertFrom-CWJson -Text '{"t":"2026-12-09T03:00:00Z","n":9.8,"i":3,"a":[1,"x"],"o":{"k":true},"Key":"upper"}'
Assert-CWTrue ($value -is [Collections.IDictionary]) 'An object becomes a dictionary.'
Assert-CWTrue ($value['t'] -is [string]) 'Date-like text stays text.'
Assert-CWEqual '2026-12-09T03:00:00Z' $value['t'] 'Text is kept exactly.'
Assert-CWTrue ([double]$value['n'] -eq 9.8) 'A fraction reads as its value.'
Assert-CWTrue ([long]$value['i'] -eq 3) 'An integer reads as its value.'
Assert-CWEqual 2 $value['a'].Count 'An array keeps its items.'
Assert-CWTrue ($value['o']['k'] -eq $true) 'A nested object keeps its values.'
Assert-CWTrue (-not $value.ContainsKey('key')) 'Keys are case-sensitive.'
$back = ConvertFrom-CWJson -Text (ConvertTo-CWJson @{ s = 'a"b<>&' + $japanese; n = 9.8; l = @(1, 2); e = @(); d = @{ x = $null } })
Assert-CWEqual ('a"b<>&' + $japanese) $back['s'] 'Text survives a round trip.'
Assert-CWTrue ([double]$back['n'] -eq 9.8) 'A fraction survives a round trip.'
Assert-CWEqual '1 2' $back['l'] 'An array survives a round trip.'
Assert-CWEqual 0 @($back['e']).Count 'An empty array survives a round trip.'
Assert-CWTrue ($back['d'].ContainsKey('x') -and $null -eq $back['d']['x']) 'A null survives a round trip.'

# Saved files that a stopped writer left incomplete are told apart.
$cases = [ordered]@{
    'ok'        = @('{"a":1}', $true, '')
    'empty'     = @('', $false, 'Empty')
    'zeros'     = @(([string][char]0 * 8), $false, 'Empty')
    'cut'       = @('{"a":', $false, 'InvalidJson')
    'cut-zeros' = @(('{"a":1' + [char]0 + [char]0), $false, 'InvalidJson')
    'array'     = @('[1]', $false, 'NotAnObject')
}
foreach ($case in $cases.GetEnumerator()) {
    $path = Join-Path $root ($case.Key + '.json')
    Write-CWNewFile -Path $path -Text $case.Value[0]
    $read = Read-CWJsonFile -Path $path
    Assert-CWEqual $case.Value[1] $read.Ok ('Read-CWJsonFile says whether ' + $case.Key + ' is usable.')
    Assert-CWEqual $case.Value[2] $read.Reason ('Read-CWJsonFile says why ' + $case.Key + ' is not usable.')
}

# Ids.
$operations = Join-Path (New-CWTestFolder 'Operations') 'settings'
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T030000123Z-[0-9a-f]{8}$') 'An operation id is the time and random digits.'
$ids = @{}
for ($i = 0; $i -lt 100; $i++) { $ids[(New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now)] = $true }
Assert-CWEqual 100 $ids.Count 'Operation ids made at the same moment differ.'
Write-CWNewFile -Path (Join-Path $operations '20261209T030000123Z-ffffffff.json') -Text '{}'
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T030000124Z-') 'An operation in the same millisecond as the latest one comes after it.'
Write-CWNewFile -Path (Join-Path $operations '20261209T040000000Z-00000000.json') -Text '{}'
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T040000001Z-') 'An operation comes after a later one: the clock went back.'
Write-CWNewFile -Path (Join-Path $operations '20261209T050000000Z-00000000.csv') -Text ''
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T040000001Z-') 'Only operations of the same kind count.'
$data = New-CWTestFolder 'Ids'
Assert-CWEqual '20261209T030000123Z' (New-CWRunId -DataDirectory $data -NowUtc $now) 'The first run id is the start time.'
Write-CWNewFile -Path (Join-Path $data 'logs\20261209T040000000Z.log') -Text ''
Assert-CWEqual '20261209T040000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) 'A run id comes after a later log: the clock went back.'
Write-CWNewFile -Path (Join-Path $data 'runs\20261209T050000000Z.json') -Text '{}'
Assert-CWEqual '20261209T050000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) 'A run id comes after a later run.'
Write-CWNewFile -Path (Join-Path $data 'runs\notes.json') -Text '{}'
Write-CWNewFile -Path (Join-Path $data 'runs\29991231T000000000Z.json.bak') -Text '{}'
Assert-CWEqual '20261209T050000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) 'Other files in the folders are not runs.'
Assert-CWEqual '20261209T050000000Z' ((Get-CWStoredIds -Folder (Join-Path $data 'runs') -Extension '.json' -Pattern '^[0-9]{8}T[0-9]{9}Z$') -join ',') 'Only files named by the pattern are listed.'
Assert-CWEqual 0 (Get-CWStoredIds -Folder (Join-Path $data 'none') -Extension '.json' -Pattern '.').Length 'A missing folder has no files.'

# The progress log: others read it while it is written, nothing can stop the writes.
$logPath = Join-Path $root 'logs\run.log'
$log = Open-CWLog -Path $logPath
try {
    Write-CWLogLine -Writer $log -Message 'started' -NowUtc $now
    Assert-CWEqual ('2026-12-09T03:00:00.123Z started' + [Environment]::NewLine) (Read-CWText -Path $logPath -WaitMilliseconds 0) 'Others read the log while it is written.'
    $holder = Start-CWHolder -Path $logPath -Access Read -Share Read
    Assert-CWEqual 'failed 32' $holder.Result 'A program that would stop the writes cannot open the log.'
    Stop-CWHolder $holder
    $holder = Start-CWHolder -Path $logPath -Access Read -Share ReadWrite
    Assert-CWEqual 'opened' $holder.Result 'A program that lets the writes go on can read the log.'
    Write-CWLogLine -Writer $log -Message 'still writing' -NowUtc $now
    Stop-CWHolder $holder
    $failure = Assert-CWThrows { Open-CWLog -Path $logPath } 'A second log with the same name fails.'
    Assert-CWEqual 80 (Get-CWIOErrorCode $failure) 'The failure says that the log exists.'
}
finally { $log.Dispose() }
Assert-CWEqual ('2026-12-09T03:00:00.123Z started' + [Environment]::NewLine + '2026-12-09T03:00:00.123Z still writing' + [Environment]::NewLine) (Read-CWText -Path $logPath) 'The log keeps every line.'

# The source rules: the checker finds what it looks for, and the store keeps the rules.
$rules = Join-Path $root 'rules'
[void][IO.Directory]::CreateDirectory($rules)
$broken = Join-Path $rules 'Other.ps1'
Write-CWNewFile -Path $broken -Text (@(
        'Remove-Item x'
        'Get-Item x -ErrorAction SilentlyContinue'
        'try { 1 } catch { }'
        'Get-Item x 2>$null'
        '[IO.File]::WriteAllText("x", "y")'
        '$ErrorActionPreference = ''Continue'''
        '$info.Delete()'
    ) -join [Environment]::NewLine)
Assert-CWEqual 7 (Get-CWRuleViolations -Path $broken).Length 'The checker finds each broken rule.'
$brokenStore = Join-Path $rules 'Store.ps1'
Write-CWNewFile -Path $brokenStore -Text (@(
        '[IO.File]::Open($p, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)'
        '[IO.File]::Open($p, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)'
        '[IO.File]::Replace($a, $b, $null)'
    ) -join [Environment]::NewLine)
Assert-CWEqual 3 (Get-CWRuleViolations -Path $brokenStore).Length 'The checker holds the store to new files and reads.'
Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')) -join [Environment]::NewLine) 'The store keeps the source rules.'

Write-Output ('PASS Test-Store on PowerShell ' + $PSVersionTable.PSVersion)
