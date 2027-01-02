# 試し用。入れない。名前に当てる調査（Invoke-CWNvdInvestigation。続きの位置からの回）で、変わる前の中身だけが名前に当たる CVE が、
# 読み終えた調査の記録に残るかを、2つの版のコードで比べる。
param([Parameter(Mandatory = $true)][string]$Before, [Parameter(Mandatory = $true)][string]$After, [int]$Turns = 3, [int]$UntilMinute = 5)
$ErrorActionPreference = 'Stop'
$invariant = [Globalization.CultureInfo]::InvariantCulture
$work = Join-Path $env:RUNNER_TEMP 'names'
[void][IO.Directory]::CreateDirectory($work)
$script:received = [DateTimeOffset]::MinValue
$start = [DateTimeOffset]::Parse('2026-12-24T00:00:00Z', $invariant)
$stop = '2027-01-02T08:17:25'
$end = [DateTimeOffset]::UtcNow.AddMinutes(-5)
. (Join-Path $After 'src\Load.ps1')
. (Join-Path $After 'tests\NvdAnswer.ps1')
# 止まった後に変わった CVE（前に公開されたもの）。
$changed = [ordered]@{}
foreach ($page in (Read-TestNvdRange ([DateTimeOffset]::Parse('2027-01-02T08:17:00Z', $invariant)) $end)) {
    foreach ($item in (ConvertFrom-CWJson -Text $page.Text)['vulnerabilities']) { $cve = $item['cve']; if ([string]$cve['published'] -lt '2027-01-02T08:17:00') { $changed[[string]$cve['id']] = $cve } }
}
'止まった後に変わった CVE: ' + $changed.Count
function Get-Products($Cve) {
    foreach ($source in $Cve['affected']) { foreach ($product in $source['affectedData']) { foreach ($field in @('product', 'packageName')) { if ($product[$field]) { [string]$product[$field] } } } }
    foreach ($configuration in $Cve['configurations']) { foreach ($node in $configuration['nodes']) { foreach ($match in $node['cpeMatch']) { ([string]$match['criteria']).Split(':')[4].Replace('_', ' ') } } }
}
$names = [Collections.Generic.List[string]]::new()
$watch = [ordered]@{}
foreach ($id in @($changed.Keys | Select-Object -First 8)) {
    $old = $null
    for ($i = 0; $i -lt 8 -and $null -eq $old; $i++) {
        $answer = Get-TestNvdAnswer ('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + $id)
        foreach ($item in (ConvertFrom-CWJson -Text $answer.Text)['vulnerabilities']) { if ([string]$item['cve']['lastModified'] -lt $stop) { $old = $item['cve'] } }
    }
    if ($null -eq $old) { $id + ': 変わる前の中身が、返らなかった'; continue }
    $was = @(Get-Products $old | Select-Object -Unique)
    $now = @(Get-Products $changed[$id] | Select-Object -Unique)
    $id + ': 前 ' + $old['lastModified'] + ' ' + $old['vulnStatus'] + ' 製品 [' + ($was -join '、') + ']。今 ' + $changed[$id]['lastModified'] + ' ' + $changed[$id]['vulnStatus'] + ' 製品 [' + ($now -join '、') + ']'
    if ([string]$old['lastModified'] -lt '2026-12-24') { continue }
    $gone = @($was | Where-Object { $now -cnotcontains $_ -and $_ -notmatch '^\s*n/a\s*$' })
    if ($gone.Count -gt 0) { $watch[$id] = $gone[0]; if (-not $names.Contains($gone[0])) { $names.Add($gone[0]) } }
}
'使う名前: ' + ($names -join '、')
if ($names.Count -eq 0) { '変わる前の中身だけが名前に当たる CVE が無いので、比べられない'; return }
$settingsPath = Join-Path $work 'settings.json'
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{ Products = @(); Software = [object[]]@(foreach ($name in $names) { [ordered]@{ Name = $name; Except = @() } }); ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true } }))
function Invoke-Once([string]$Name, [string]$Root) {
    . (Join-Path $Root 'src\Load.ps1')
    $file = Read-CWSettingsFile -Path $settingsPath
    if (-not $file.Ok) { throw ('設定が通らない: ' + $file.Reason) }
    $settings = $file.Settings
    $data = Join-Path $work ([Guid]::NewGuid().ToString('N'))
    $script:asks = 0
    $script:time = $start.AddMinutes(5)
    $context = [ordered]@{
        DataDirectory = $data; Collection = 'x'; LastId = ''; Zone = [TimeZoneInfo]::Utc; Echo = $true; Log = (Open-CWLog -Path (Join-Path $data 'log.txt')); NvdReceived = $script:received
        Fetch = { param($Request) $script:asks++; $answer = Invoke-CWHttpGet -Url ([string]$Request['Url']) -WaitSeconds 10, 30, 60, 120; $script:received = [DateTimeOffset]::UtcNow; $answer }
        Clock = { $script:time }; Wait = { param($Seconds) Start-Sleep -Milliseconds ([int]($Seconds * 1000)) }
    }
    # 前の調査の記録（続きの位置だけが要る）。
    $id = New-CWStepId $context
    $record = New-CWSiteRecord -Context $context -Source 'NVD' -Id $id -Started $script:time
    $record['Result'] = 'Complete'; $record['Count'] = 0; $record['Records'] = @{}; $record['Unread'] = @(); $record['Whole'] = $true
    $record['Start'] = Format-CWTimeText $start; $record['End'] = $record['Start']; $record['Position'] = $record['Start']; $record['Base'] = $id
    $record['Targets'] = [object[]]@(foreach ($target in $settings.Software) { [ordered]@{ Name = [string]$target.Name; Since = (Format-CWTimeText $start.AddDays(-62)) } })
    [void](Save-CWSiteRecord -Context $context -Record $record -Line '前の調査の記録')
    $context.Clock = { [DateTimeOffset]::UtcNow }
    $result = Invoke-CWNvdInvestigation -Context $context -Settings $settings
    $context.Log.Dispose()
    $site = (Read-CWJsonFile -Path (Join-Path (Get-CWSiteFolder $data 'NVD') ([string]$result.RunId + '.json'))).Value
    $kept = @(foreach ($one in $watch.Keys) { if ((Test-CWKey $site 'Records') -and $site['Records'].ContainsKey($one)) { $one + '（更新日時 ' + $site['Records'][$one]['Modified'] + '、取り下げ ' + $site['Records'][$one]['Rejected'] + '）' } })
    '== ' + $Name + ': ' + $site['Result'] + '。要求 ' + $script:asks + ' 回。名前に当たった ' + $site['Count'] + ' 件。今は当たらないのに、記録に残ったもの ' + $kept.Count + ' 件 ' + ($kept -join '、')
}
# 次の仕事が、NVD の毎時の更新に重なる時刻に始められるように、UntilMinute 分から10分間は、新しく始めない。
foreach ($turn in 1..$Turns) {
    foreach ($one in @(@('直す前', $Before), @('直した後', $After))) {
        $minute = [DateTimeOffset]::UtcNow.Minute
        if ($minute -ge $UntilMinute -and $minute -lt $UntilMinute + 10) { '時刻のため、ここまで'; return }
        Invoke-Once ($one[0] + ' ' + $turn) $one[1]
    }
}
