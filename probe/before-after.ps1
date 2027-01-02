# 試し用。入れない。直す前（Before）と後（After）のコードで、本物の NVD の同じ範囲を読み、受け入れた応答の中身を比べる。
param([Parameter(Mandatory = $true)][string]$Before, [Parameter(Mandatory = $true)][string]$After)
$ErrorActionPreference = 'Stop'
$invariant = [Globalization.CultureInfo]::InvariantCulture
$work = Join-Path $env:RUNNER_TEMP 'ask'
[void][IO.Directory]::CreateDirectory($work)
$script:received = [DateTimeOffset]::MinValue
function Get-Answer([string]$Query) {
    # 収集のコードを使わずに、1回聞く。
    $left = 7 - ([DateTimeOffset]::UtcNow - $script:received).TotalSeconds
    if ($left -gt 0) { Start-Sleep -Milliseconds ([int]($left * 1000)) }
    $answer = Invoke-RestMethod -Uri ('https://services.nvd.nist.gov/rest/json/cves/2.0?' + $Query) -UserAgent 'CriticalWatch' -UseBasicParsing
    $script:received = [DateTimeOffset]::UtcNow
    return $answer
}
# 変更だけの範囲: CVE-2026-162744 の、いちばん新しい更新日時の前後1ミリ秒。
$target = 'CVE-2026-162744'
$newest = ''
for ($i = 0; $i -lt 12 -and $newest -lt '2027-01-02T10'; $i++) {
    $answer = Get-Answer ('cveId=' + $target)
    foreach ($item in $answer.vulnerabilities) { $time = [string]$item.cve.lastModified; if ($item.cve.lastModified -is [datetime]) { $time = $item.cve.lastModified.ToString('yyyy-MM-ddTHH:mm:ss.fff', $invariant) }; 'いちばん新しいものを探す: ' + $time + ' ' + $item.cve.vulnStatus; if ($time -gt $newest) { $newest = $time } }
}
$at = [DateTimeOffset]::Parse($newest, $invariant, [Globalization.DateTimeStyles]::AssumeUniversal)
$only = @($at.AddMilliseconds(-1), $at.AddMilliseconds(1))
$wide = @([DateTimeOffset]::Parse('2027-01-02T07:27:00Z', $invariant), [DateTimeOffset]::Parse('2027-01-02T10:27:00Z', $invariant))
'変更だけの範囲: ' + $only[0].ToString('o') + ' から ' + $only[1].ToString('o')
$script:text = ''
function Invoke-Try([string]$Name, [string]$Root, $Range, [int]$Times, [string]$Key) {
    . (Join-Path $Root 'src\Load.ps1')
    $log = Open-CWLog -Path (Join-Path $work ($Name + '-' + [Guid]::NewGuid().ToString('N') + '.log'))
    $script:asks = 0
    $context = [ordered]@{
        Fetch = { param($Request) $script:asks++; $answer = Invoke-CWHttpGet -Url ([string]$Request['Url']); $script:received = [DateTimeOffset]::UtcNow; $answer }
        Clock = { [DateTimeOffset]::UtcNow }; Wait = { param($Seconds) Start-Sleep -Milliseconds ([int]($Seconds * 1000)) }; Echo = $false; Log = $log; NvdReceived = $script:received; Zone = [TimeZoneInfo]::Utc
    }
    $good = 0; $stale = 0; $failed = 0; $all = 0
    for ($try = 1; $try -le $Times; $try++) {
        $script:asks = 0; $script:got = @{}
        try {
            $read = Read-CWNvdRange -Context $context -Start $Range[0] -End $Range[1] -Label $Name -Parse { param($Text) foreach ($item in (ConvertFrom-Json $Text).vulnerabilities) { $script:got[[string]$item.cve.id] = $item.cve.lastModified }; ConvertFrom-CWNvdScorePage -Text $Text }
            # 受け入れた応答を、別の道具で読む。
            $old = 0
            foreach ($time in @($script:got.Values)) { if ($time -is [datetime]) { $time = $time.ToString('yyyy-MM-ddTHH:mm:ss.fff', $invariant) }; if ([string]$time -lt $Range[0].UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fff', $invariant)) { $old++ } }
            if ($old -gt 0) { $stale++ } else { $good++ }
            $note = '読めた ' + $read.Total + ' 件。変わる前の中身のもの ' + $old + ' 件'
        }
        catch { $failed++; $note = '取得できず: ' + $_.Exception.Message }
        $all += $script:asks
        [DateTimeOffset]::UtcNow.ToString('HH:mm:ss', $invariant) + ' ' + $Name + ' ' + $try + ': 要求 ' + $script:asks + ' 回。' + $note
    }
    $log.Dispose()
    '== ' + $Name + ' ' + $Key + ': ' + $Times + ' 回のうち、新しい中身で読めた ' + $good + '、変わる前の中身を受け入れた ' + $stale + '、取得できず ' + $failed + '。要求 ' + $all + ' 回'
}
Invoke-Try '直す前' $Before $only 12 '（変更だけの範囲）'
Invoke-Try '直した後' $After $only 12 '（変更だけの範囲）'
Invoke-Try '直す前' $Before $wide 8 '（3時間の範囲）'
Invoke-Try '直した後' $After $wide 8 '（3時間の範囲）'
'進行ログ:'
Get-ChildItem $work -Filter '*.log' | Sort-Object LastWriteTime | ForEach-Object { Get-Content -LiteralPath $_.FullName -Encoding UTF8 | Select-Object -First 12 }
