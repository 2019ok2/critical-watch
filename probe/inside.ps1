# 試し用。入れない。期間の途中で更新が止まった機械が答えたとき、読み終えた中身に、変わる前のものが残るかを、2つの版のコードで比べる。
param([Parameter(Mandatory = $true)][string]$Before, [Parameter(Mandatory = $true)][string]$After)
$ErrorActionPreference = 'Stop'
$invariant = [Globalization.CultureInfo]::InvariantCulture
$work = Join-Path $env:RUNNER_TEMP 'inside'
[void][IO.Directory]::CreateDirectory($work)
$script:received = [DateTimeOffset]::MinValue
# 2ページ以上になる範囲。機械が止まったのは、世界時の 08:17 ごろ。
$start = [DateTimeOffset]::Parse('2026-12-24T00:00:00Z', $invariant)
$stop = [DateTimeOffset]::Parse('2027-01-02T08:17:00Z', $invariant)
$end = [DateTimeOffset]::UtcNow.AddMinutes(-5)
function Read-Once([string]$Name, [string]$Root) {
    . (Join-Path $Root 'src\Load.ps1')
    $log = Open-CWLog -Path (Join-Path $work ($Name + '-' + [Guid]::NewGuid().ToString('N') + '.log'))
    $script:asks = [Collections.Generic.List[string]]::new()
    $script:got = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $context = [ordered]@{
        Fetch = { param($Request) $answer = Invoke-CWHttpGet -Url ([string]$Request['Url']) -WaitSeconds 10, 30, 60, 120; $script:received = [DateTimeOffset]::UtcNow; $script:asks.Add([string]$Request['Url']); $answer }
        Clock = { [DateTimeOffset]::UtcNow }; Wait = { param($Seconds) Start-Sleep -Milliseconds ([int]($Seconds * 1000)) }; Echo = $true; Log = $log; NvdReceived = $script:received; Zone = [TimeZoneInfo]::Utc
    }
    $read = Read-CWNvdRange -Context $context -Start $start -End $end -Label $Name -Parse {
        param($Text)
        foreach ($m in [regex]::Matches($Text, '\{"cve":\{"id":"(CVE-[0-9]{4}-[0-9]+)"(?:,"sourceIdentifier":"[^"]*")?,"published":"[^"]*","lastModified":"([0-9T:.-]+)"')) { $script:got[$m.Groups[1].Value] = $m.Groups[2].Value }
        ConvertFrom-CWNvdScorePage -Text $Text
    }
    $log.Dispose()
    $script:asks | ForEach-Object { '   ' + [Uri]::UnescapeDataString($_.Substring($_.IndexOf('?') + 1)) }
    $Name + ': 要求 ' + $script:asks.Count + ' 回、' + $read.Total + ' 件'
}
$results = [ordered]@{}
foreach ($turn in 1, 2) {
    foreach ($one in @(@('件数と更新日時だけ', $Before), @('続きも求める', $After))) {
        $name = $one[0] + ' ' + $turn
        Read-Once $name $one[1]
        $results[$name] = $script:got
    }
}
# 正しい中身: 止まった後の変更を、テストの側の読み方で読む。
. (Join-Path $After 'src\Load.ps1')
. (Join-Path $After 'tests\NvdAnswer.ps1')
$truth = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
foreach ($page in (Read-TestNvdRange $stop $end)) { for ($i = 0; $i -lt $page.Count; $i++) { $truth[$page.Ids[$i]] = $page.Times[$i] } }
'止まった後に変わったか、公開された CVE: ' + $truth.Count
foreach ($name in $results.Keys) {
    $got = $results[$name]
    $old = @(foreach ($id in $truth.Keys) { if (-not $got.ContainsKey($id)) { $id + ' 無い' } elseif ($got[$id] -cne $truth[$id]) { $id + ' ' + $got[$id] + '（正しくは ' + $truth[$id] + '）' } })
    '== ' + $name + ': 変わる前の中身が残ったもの ' + $old.Count + ' 件 ' + (($old | Select-Object -First 6) -join '、')
}
