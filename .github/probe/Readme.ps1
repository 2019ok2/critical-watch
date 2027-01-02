# README.md から、コマンド、設定の例、エラーの文を取り出して、C:\CriticalWatch で動かし、書いたとおりになるかを見る。
$ErrorActionPreference = 'Continue'
Set-Location C:\CriticalWatch
$readme = [IO.File]::ReadAllText('C:\CriticalWatch\README.md')
$settings = 'C:\CriticalWatch\config\settings.json'
$utf8 = [Text.UTF8Encoding]::new($false)
$bad = 0
function Invoke-Test {
    $out = & powershell.exe -NoProfile -File .\Test-Settings.ps1 2>&1 | Out-String
    return @{ Text = $out.Trim(); Code = $LASTEXITCODE }
}
Write-Host '######## 1. 設定の例'
$number = 0
$first = $null
foreach ($match in [regex]::Matches($readme, '(?ms)^(?<indent> *)```json\n(?<body>.*?)^\k<indent>```')) {
    $number++
    $body = [regex]::Replace($match.Groups['body'].Value, '(?m)^' + $match.Groups['indent'].Value, '')
    $whole = $body -match '"Products"'
    if ($whole) { if ($null -eq $first) { $first = $body } }
    else { $body = '{ "Products": [' + "`n" + $body.Trim() + "`n" + '], "Software": [], "ScoreChange": { "Notify": true, "Direction": "Both", "MinimumDifference": 0.1, "NotifyNewScorer": true } }' }
    [IO.File]::WriteAllText($settings, $body, $utf8)
    $result = Invoke-Test
    Write-Host ('---- 例 ' + $number + '（全体: ' + $whole + '）終了コード ' + $result.Code)
    Write-Host $result.Text
    if ($result.Code -ne 0) { $bad++; Write-Host '!!!! 通らない' }
}
Write-Host ''
Write-Host '######## 2. 設定が通らないときに出る文'
$second = '{' + "`n" + '  "Products": [' + "`n" + '    { "Name": "RHEL 8" },' + "`n" + '    { "Name": "MySQL", "Version": "8.4.13" }' + "`n" + '  ],' + "`n" + '  "Software": [],' + "`n" + '  "ScoreChange": { "Notify": true, "Direction": "Both", "MinimumDifference": 0.1, "NotifyNewScorer": true }' + "`n" + '}' + "`n"
$cases = @(
    @('項目の最後に , が残る', $second.Replace('"NotifyNewScorer": true }', '"NotifyNewScorer": true },')),
    @('一覧の最後に , が残る', $second.Replace('"Version": "8.4.13" }', '"Version": "8.4.13" },')),
    @('項目の間の , が無い', $second.Replace('"Software": [],', '"Software": []')),
    @('製品の間の , が無い', $second.Replace('{ "Name": "RHEL 8" },', '{ "Name": "RHEL 8" }')),
    @(', が全角', $second.Replace('"Software": [],', '"Software": []，')),
    @('項目の名前の " が全角', $second.Replace('"Software"', ([string][char]0x201D + 'Software' + [string][char]0x201D))),
    @('全角の空白', $second.Replace('  "Software": [],', ([string][char]0x3000 + '"Software": [],'))),
    @(': が全角', $second.Replace('"Software":', '"Software"：')),
    @('値の " が全角', $second.Replace('"RHEL 8"', ([string][char]0x201D + 'RHEL 8' + [string][char]0x201D))),
    @('" の閉じ忘れ', $second.Replace('"RHEL 8"', '"RHEL 8')),
    @('} の閉じ忘れ', $second.TrimEnd().TrimEnd('}')),
    @('前の中身が残る', ($second + $second)),
    @('RHEL8', $second.Replace('"RHEL 8"', '"RHEL8"')),
    @('Apache Tomcat を Products に書く', $second.Replace('"RHEL 8"', '"Apache Tomcat"')),
    @('MySQL の Version が無い', $second.Replace(', "Version": "8.4.13"', '')),
    @('Software の行を消す', $second.Replace('  "Software": [],' + "`n", '')),
    @('ScoreChange の行を消す', ([regex]::Replace($second, ',\n  "ScoreChange".*', ''))),
    @('level（小文字）', $second.Replace('"RHEL 8" }', '"RHEL 8", "level": "Critical" }')),
    @('RHEL 8 に Version', $second.Replace('"RHEL 8" }', '"RHEL 8", "Version": "8.10" }')),
    @('RHEL 8 に Connectors', $second.Replace('"RHEL 8" }', '"RHEL 8", "Connectors": [{ "Name": "Connector/J", "Version": "9.7.1" }] }')),
    @('MySQL に Servers', $second.Replace('"Version": "8.4.13" }', '"Version": "8.4.13", "Servers": ["db01"] }')),
    @('Level が critical', $second.Replace('"RHEL 8" }', '"RHEL 8", "Level": "critical" }')),
    @('コメント', $second.Replace('  "Software": [],', '  // 無い' + "`n" + '  "Software": [],'))
)
$seen = [Collections.Generic.List[string]]::new()
foreach ($case in $cases) {
    [IO.File]::WriteAllText($settings, $case[1], $utf8)
    $result = Invoke-Test
    $line = @($result.Text -split "`r?`n" | Where-Object { $_ -match '^通らない' })
    Write-Host ($case[0] + ' → ' + $result.Code + ' ' + ($line -join ' / '))
    if ($result.Code -ne 2) { $bad++; Write-Host '!!!! 通ってしまった' }
    $seen.Add([string]($line -join ' '))
}
Remove-Item -LiteralPath $settings
$seen.Add((Invoke-Test).Text)
Write-Host ''
Write-Host '---- README の表の文が、実際に出たか'
$part = [regex]::Match($readme, '(?ms)^### 設定が通らないときに出る文\n(.*?)^### ').Groups[1].Value
foreach ($row in [regex]::Matches($part, '(?m)^\| (?<left>[^|]+) \|')) {
    $left = $row.Groups['left'].Value.Trim()
    if ($left -match '^出る文|^-') { continue }
    foreach ($phrase in ($left -split '<br>')) {
        $pattern = ([regex]::Escape($phrase.Trim())).Replace('…', '.*?')
        $hit = @($seen | Where-Object { $_ -match $pattern })
        if ($hit.Count -eq 0) { $bad++; Write-Host ('!!!! 出なかった: ' + $phrase) } else { Write-Host ('出た: ' + $phrase + ' … ' + $hit.Count + '回') }
    }
}
Write-Host ''
Write-Host '######## 3. コマンド'
$skip = @{
    'git clone' = '別に試した（rebuild を取った）'; 'notepad' = '画面を開くだけ'; 'Set-ExecutionPolicy' = '別に試した。ここでは下で動かす'
    'Collect-CriticalWatch.ps1' = '別に試した（2027-01-03 04:14 から）'
}
[IO.File]::WriteAllText($settings, $first, $utf8)
Remove-Item -LiteralPath $settings
$done = [Collections.Generic.HashSet[string]]::new()
foreach ($match in [regex]::Matches($readme, '(?ms)^(?<indent> *)```powershell\n(?<body>.*?)^\k<indent>```')) {
    $command = [regex]::Replace($match.Groups['body'].Value, '(?m)^' + $match.Groups['indent'].Value, '').Trim()
    if (-not $done.Add($command)) { continue }
    $why = $null
    foreach ($name in $skip.Keys) { if ($command.Contains($name)) { $why = $skip[$name] } }
    if ($command -ceq 'powershell -NoProfile -File .\Set-CriticalWatchTeams.ps1') { $why = '人が URL を入れる' }
    if ($why) { Write-Host ('---- 動かさない（' + $why + '）: ' + $command); continue }
    Write-Host ('---- ' + $command)
    $global:LASTEXITCODE = $null
    Invoke-Expression $command 2>&1 | Out-String | Write-Host
    Write-Host ('終了コード ' + $LASTEXITCODE)
}
Write-Host ''
Write-Host '######## 4. 動かせないときの文と、直し方'
[IO.File]::WriteAllText($settings, $first, $utf8)
Write-Host '---- スクリプトを動かさない設定'
& powershell.exe -NoProfile -ExecutionPolicy Restricted -File .\Test-Settings.ps1 2>&1 | Out-String | Write-Host
Write-Host '---- 違うフォルダー'
Push-Location C:\Windows
& powershell.exe -NoProfile -File .\Test-Settings.ps1 2>&1 | Out-String | Write-Host
Pop-Location
Write-Host '---- 名前の打ち間違い'
try { Invoke-Expression 'Test-Setings.ps1' } catch { Write-Host $_.Exception.Message }
Write-Host '---- すべてのファイルに、インターネットから取った印を付けて、RemoteSigned で動かす'
$files = @(Get-ChildItem -Recurse -File)
foreach ($file in $files) { Set-Content -LiteralPath $file.FullName -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3" }
$count = { @(Get-ChildItem -Recurse -File | Where-Object { Get-Item -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue }).Count }
Write-Host ('ファイル ' + $files.Count + '、印のあるもの ' + (& $count))
& powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Test-Settings.ps1 2>&1 | Out-String | Write-Host
Write-Host ('終了コード ' + $LASTEXITCODE)
$repair = @([regex]::Matches($readme, '(?m)^Get-ChildItem .*Unblock-File$') | ForEach-Object { $_.Value })
Write-Host ('README の直し方: ' + ($repair -join ' ／ '))
$watch = [Diagnostics.Stopwatch]::StartNew()
Invoke-Expression $repair[0]
Write-Host ('かかった時間 ' + $watch.Elapsed.TotalSeconds.ToString('0.0') + '秒。印のあるもの ' + (& $count))
& powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Test-Settings.ps1 2>&1 | Out-String | Write-Host
Write-Host ('終了コード ' + $LASTEXITCODE)
Write-Host ''
Write-Host '######## 5. 定期報告の見本'
. C:\CriticalWatch\src\Load.ps1
function New-Sample([string]$Key, [string]$Item, [string]$Score, [object[]]$Reasons, [string]$Fix) {
    $row = [ordered]@{ Source = 'RedHat'; Name = 'Red Hat Enterprise Linux 8'; Item = $Item; Scope = $Item; Status = 'Affected'; Fix = $Fix }
    $product = [ordered]@{
        Kind = 'Product'; Value = 'Affected'; Fix = $Fix; Sources = @('RedHat'); Rater = 'Red Hat'; Rating = 'Important'; Scores = @([ordered]@{ Scorer = 'Red Hat'; Version = '3.1'; Score = [decimal]$Score })
        Fixes = @([ordered]@{ Item = $Item; Text = $Item + '-0:1'; Advisory = 'RHSA-2026:1234'; Restart = 0 }); Unfixed = @(); Rows = @($row); Checked = $null; Mitigation = $null; MaxScore = [decimal]$Score
    }
    $now = [ordered]@{ Related = @('RHEL 8'); Products = [ordered]@{ 'RHEL 8' = $product }; KevAdded = $null; KevName = $null; Critical = $false; Problem = $true; Description = ''; Links = [ordered]@{ RedHat = '' } }
    return Get-CWReportEntry -Event ([ordered]@{ Id = 'x'; Key = $Key; RunId = '20261210T010000123Z'; Kind = 'Became'; Level = 'Important'; Reasons = $Reasons; Now = $now; ReviewWas = $null }) -Now $now
}
try {
    $entries = @(
        (New-Sample 'CVE-2026-45678' 'openssl' '8.1' @([ordered]@{ Name = 'New'; Published = '2026-12-09' }) 'Fixed')
        (New-Sample 'CVE-2026-56789' 'kernel' '7.8' @([ordered]@{ Name = 'Fix'; Items = @([ordered]@{ Item = 'kernel'; Text = 'kernel-0:4.18.0-553.el8_10'; Advisory = 'RHSA-2026:1234' }) }) 'Fixed')
    )
    $report = [ordered]@{
        Id = 'report_20261210'; RunId = '20261210T010000123Z'; Previous = '20261209T010000123Z'; FinishedAt = '2026-12-10T01:04:12.000Z'; Runs = 15
        Sources = @(
            [ordered]@{ Source = 'NVDScore'; LastSuccess = '20261210T010001123Z'; FailedSince = $null; FileTime = $null; Unread = 0 }
            [ordered]@{ Source = 'CISAKEV'; LastSuccess = '20261210T010101123Z'; FailedSince = $null; FileTime = $null; Unread = 0 }
            [ordered]@{ Source = 'RedHat'; LastSuccess = '20261210T010201123Z'; FailedSince = $null; FileTime = '2026-12-10T00:12:00Z'; Unread = 0 }
        )
        EventReasons = @('New', 'Kev'); Important = $entries; StandingImportant = 5210; Narrow = @(); Counts = [ordered]@{ Products = 1; Software = 0 }; Pending = @(); NoPlan = @(); UrgentScore = [decimal]9.0; Problems = @(); OldestUnsent = $null; Sendable = $true
        Others = [ordered]@{ Number = 0; Groups = @() }
    }
    foreach ($message in (New-CWReportMessages -Report $report)) {
        foreach ($block in ($message.Text | ConvertFrom-Json).attachments[0].content.body) {
            $text = $block.text
            if ($block.type -ceq 'RichTextBlock') { $text = (@($block.inlines) | ForEach-Object { $_.text }) -join '' }
            Write-Host $text
        }
    }
}
catch { $bad++; Write-Host ('!!!! 見本を作れない: ' + $_.Exception.Message + ' ' + $_.ScriptStackTrace) }
Write-Host ''
Write-Host ('#### 合わなかったもの: ' + $bad)
if ($bad -gt 0) { exit 1 }
exit 0
