#Requires -Version 5.1
# RHEL 8 の部品（Application Streams）の、サポートの終わりの知らせの、実際のデータでのテスト（docs/design.md 5.7、7.1 の「RHEL 8 の部品の期限」）。
# サーバーの一覧は、tests\Test-RealInstalledList.ps1 が、公開コンテナーの中で、サーバーで動かす命令そのもので取ったものを使う（-List に、その
# rhelparts.txt。渡さなければ、いちばん新しいもの）。無ければ、確かめずに失敗にする。サポートの終わった部品と、これから終わる部品が入っている。
# 答え合わせには、Red Hat の別の公開データ（RedHatInsights/digital-roadmap-backend）を使う。読むだけで、中のコードは動かさない。
#   (1) Red Hat のページから読んだ、部品の名前と、終わる月が、別の公開データと、すべて同じ。
#   (2) 部品の名前から作る、サーバーの一覧の名前が、別の公開データの、モジュールとストリームの名前か、パッケージの名前と、すべて同じ。
#   (3) 最初の定期報告に、入っている部品のうち、サポートが終わったものが、すべて載る。入っていないものは載らない。次の日の報告には、載らない。
#   (4) 「もうすぐ終わる」は、終わる月の2か月前の1日から、「終わった」は、終わる月が過ぎた日から、1回ずつ載る。前の日と、次の日には、載らない。
#   (5) ページを取れないときは、取得元の失敗を知らせ、前に読めた表で続ける。脆弱性の判定は止まらない。
# 時計だけは、進めて渡す。取得元の応答は変えない。(5) の失敗は、本物の 404 が返る URL へ向けて起こす。
#   動かし方: tests\Test-RealStreams.ps1 -Online [-Part Table|Report]（Table は (1) と (2)、Report は (3) から (5)。同時に動かせる）
param([switch]$Online, [ValidateSet('', 'Table', 'Report')][string]$Part = '', [string]$List)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealStreams（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# 別の公開データ。部品の名前 -> @{ End = 終わる日; Names = 一覧に出るはずの名前（どれか1つ） }。
$script:answers = [ordered]@{}
foreach ($kind in @('modules', 'packages')) {
    $text = (Invoke-CWHttpGet -Url ('https://raw.githubusercontent.com/RedHatInsights/digital-roadmap-backend/main/src/roadmap/data/' + $kind + '.py'))['Text']
    foreach ($match in [regex]::Matches($text, '(?s)AppStreamEntity\(\s*(.*?)\n\s*\)')) {
        $body = $match.Groups[1].Value
        if ($body -cnotmatch 'os_major=8,' -or $body -cnotmatch 'AppStreamType\.stream,') { continue }
        $value = @{}
        foreach ($field in @('name', 'application_stream_name', 'stream')) { $value[$field] = [regex]::Match($body, '(?m)^\s*' + $field + '="([^"]*)",$|\A' + $field + '="([^"]*)",').Value -creplace '^[^"]*"|",$', '' }
        $day = [regex]::Match($body, 'end_date=date\((\d+), (\d+), (\d+)\)')
        $name = $value['application_stream_name']
        if (-not $script:answers.Contains($name)) { $script:answers[$name] = @{ End = [DateTime]::new([int]$day.Groups[1].Value, [int]$day.Groups[2].Value, [int]$day.Groups[3].Value); Names = [Collections.Generic.List[string]]::new() } }
        if ($body -cmatch 'AppStreamImplementation\.module') { $script:answers[$name].Names.Add($value['name'] + ':' + $value['stream']) }
        # .NET は、共通のパッケージが、入れていない系列の元のパッケージから作られるので、実行に要るパッケージの名前で見る。
        elseif ($value['name'] -clike 'dotnet*') { $script:answers[$name].Names.Add('dotnet-runtime-' + $value['stream']) }
        else { $script:answers[$name].Names.Add($value['name']) }
    }
}
Assert-CWTrue ($script:answers.Count -ge 70) ('別の公開データに、RHEL 8 の部品がある: ' + $script:answers.Count + ' 個')

if ($Part -cne 'Report') {
    $read = ConvertFrom-CWRedHatStreams -Text (Invoke-CWHttpGet -Url $script:CWStreamsUrl)['Text']
    Assert-CWEqual 0 $read.Unread.Length '読めない行は無い'
    Assert-TestSame ([string[]]@(foreach ($name in $script:answers.Keys) { $name + ' ' + $script:answers[$name].End.ToString('yyyy-MM') })) ([string[]]@(foreach ($name in $read.Records.Keys) { $name + ' ' + $read.Records[$name]['End'] })) '部品の名前と、終わる月'
    Write-Output ('合格 (1) 部品 ' + $read.Records.Count + ' 個の、名前と、終わる月')
    $wrong = [string[]]@(foreach ($name in $read.Records.Keys) { $made = Get-CWStreamName $name; if (-not $script:answers[$name].Names.Contains($made)) { $name + ' -> ' + $made } })
    Assert-CWEqual '' ($wrong -join '、') '一覧の名前に、正しく直せる'
    Write-Output '合格 (2) サーバーの一覧の名前'
}
if ($Part -ceq 'Table') { return }

if (-not $List) {
    $made = @(Get-ChildItem -Path (Join-Path ([IO.Path]::GetTempPath()) 'CriticalWatchTests\*-real-installed-*\wsl\rhelparts.txt') -File | Sort-Object LastWriteTime -Descending)
    Assert-CWTrue ($made.Count -gt 0) '本物の一覧がある（無ければ、tests\Test-RealInstalledList.ps1 -Online を先に動かす）。'
    $List = $made[0].FullName
}
# 入っている部品。一覧の文から、システムの部品を使わずに数える。欄: 名前、エポック、版、CPU、元のパッケージ、モジュールの名札。
$present = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($line in [IO.File]::ReadAllLines($List)) {
    if ($line -ceq '# software') { break }
    $fields = $line.Split([char]9)
    if ($fields.Length -lt 8) { continue }
    [void]$present.Add($fields[0])
    [void]$present.Add(($fields[4] -creplace '-[^-]+-[^-]+\.src\.rpm$', ''))
    if ($fields[5] -cmatch '^([^:]+:[^:]+):') { [void]$present.Add($Matches[1]) }
}
$script:parts = [ordered]@{}
foreach ($name in $script:answers.Keys) { foreach ($candidate in $script:answers[$name].Names) { if ($present.Contains($candidate)) { $script:parts[$name] = $script:answers[$name].End } } }
$shown = [string[]]@(foreach ($name in $script:parts.Keys) { $name + '（' + $script:parts[$name].ToString('yyyy-MM') + '）' })
Write-Output ('一覧に入っている、期限のある部品: ' + ($shown -join '、'))

$tokyo = [TimeZoneInfo]::FindSystemTimeZoneById('Tokyo Standard Time')
$root = New-CWTestFolder 'real-streams'
$data = Join-Path $root 'records'
Copy-TestNvd $data
$lists = Join-Path $root 'lists'
[void][IO.Directory]::CreateDirectory($lists)
[IO.File]::Copy($List, (Join-Path $lists 'web01.txt'))
$settingsPath = Join-Path $root 'settings.json'
Write-CWNewFile -Path $settingsPath -Text '{"Products":[{"Name":"RHEL 8","Servers":["web01"]}],"Software":[],"ScoreChange":{"Notify":true,"Direction":"Both","MinimumDifference":0.1,"NotifyNewScorer":true}}'
$script:kept = @{}
$script:broken = $false
$fetch = {
    param($Request)
    # 一度受け取った応答は、同じテストの間、使い回す。比べる相手が変わらないようにするため。
    $quiet = Get-TestNvdResponse ([string]$Request['Url'])
    if ($null -ne $quiet) { return $quiet }
    $url = [string]$Request['Url']
    if ($script:broken -and $url -clike '*rhel-app-streams-life-cycle') { return (Invoke-CWHttpGet -Url ($url + '-no-such-page')) }
    if (-not $script:kept.ContainsKey($url)) { $script:kept[$url] = Invoke-CWHttpGet -Url $url -LimitSeconds ([double]$Request['LimitSeconds']) -KeepGzip:([bool]$Request['KeepGzip']) -Packed:([bool]$Request['Packed']) }
    elseif ($Request['IfModifiedSince'] -and [string]$Request['IfModifiedSince'] -ceq [string]$script:kept[$url]['LastModified']) { return @{ Status = 304; LastModified = $null; ETag = $null } }
    return $script:kept[$url]
}

function Invoke-TestDay([DateTime]$Day) {
    # Day の 10:00（日本時間）に収集し、その判定の記録を返す。
    $script:offset = [DateTimeOffset]::new([DateTime]::SpecifyKind($Day.Date.AddHours(10), [DateTimeKind]::Unspecified), [TimeSpan]::FromHours(9)) - [DateTimeOffset]::UtcNow
    $made = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -ListDirectory $lists -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow + $script:offset } -Zone $tokyo -Wait { param($Seconds) }
    return (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $made.JudgementId + '.json'))).Value
}

function Read-TestStreams($Record) {
    # 定期報告にある、サポートの終わりの行から、「Ended 部品（年月）」と「Soon 部品（年月）」を読む。
    $found = [Collections.Generic.List[string]]::new()
    $reports = @(foreach ($message in $Record['Messages']) { if ([string]$message['Kind'] -ceq 'Report') { $message } })
    Assert-CWTrue ($reports.Count -gt 0) '定期報告がある'
    foreach ($line in (Read-TestLines $reports)) {
        $kind = ''
        if ($line.StartsWith('サポートが終わった RHEL 8 の部品: ', [StringComparison]::Ordinal)) { $kind = 'Ended' }
        if ($line.StartsWith('サポートがもうすぐ終わる RHEL 8 の部品: ', [StringComparison]::Ordinal)) { $kind = 'Soon' }
        if (-not $kind) { continue }
        Write-Output ('    ' + $line) | Out-Host
        foreach ($match in [regex]::Matches($line.Substring($line.IndexOf(': ') + 2), '(?:^|、)([^、（。]+)（(\d+)年(\d+)月まで）')) { $found.Add($kind + ' ' + $match.Groups[1].Value + ' ' + $match.Groups[2].Value + '-' + ([int]$match.Groups[3].Value).ToString('00')) }
    }
    return , $found.ToArray()
}

function Get-TestStreams([DateTime]$Day) {
    # その日に、どちらに当たるか。終わる月の次の月の1日からが「終わった」、2か月前の1日からが「もうすぐ」。
    $found = [Collections.Generic.List[string]]::new()
    foreach ($name in $script:parts.Keys) {
        $last = [DateTime]::new($script:parts[$name].Year, $script:parts[$name].Month, 1)
        $text = $name + ' ' + $last.ToString('yyyy-MM')
        if ($Day.Date -ge $last.AddMonths(1)) { $found.Add('Ended ' + $text) } elseif ($Day.Date -ge $last.AddMonths(-2)) { $found.Add('Soon ' + $text) }
    }
    return , $found.ToArray()
}

# (3) 最初の収集と、次の日の最初の定期報告。
$day = [TimeZoneInfo]::ConvertTime([DateTimeOffset]::UtcNow, $tokyo).Date.AddDays(1)
$first = Invoke-TestDay $day
Assert-CWTrue ($null -ne $first['Start'] -and [int]$first['Start']['Count'] -gt 0) '最初の収集は、脆弱性の判定をする'
$day = $day.AddDays(1)
$wanted = [string[]](Get-TestStreams $day)
Assert-CWTrue ($wanted.Length -gt 0) 'サポートの終わった部品が、一覧に入っている'
Assert-TestSame $wanted ([string[]](Read-TestStreams (Invoke-TestDay $day))) '最初の定期報告に載る部品'
Assert-CWEqual '' ((Read-TestStreams (Invoke-TestDay $day.AddDays(1))) -join '、') '次の日の定期報告には、載らない'
Write-Output ('合格 (3) 最初の定期報告に ' + $wanted.Length + ' 個。次の日には、載らない')

# (4) これから終わる部品。
$later = @(foreach ($name in $script:parts.Keys) { if ($script:parts[$name] -gt $day.AddMonths(3)) { $name } })
Assert-CWTrue ($later.Count -gt 0) 'これから終わる部品が、一覧に入っている'
foreach ($name in $later) {
    $last = [DateTime]::new($script:parts[$name].Year, $script:parts[$name].Month, 1)
    $text = $name + ' ' + $last.ToString('yyyy-MM')
    foreach ($step in @(@($last.AddMonths(-2), ('Soon ' + $text)), @($last.AddMonths(1), ('Ended ' + $text)))) {
        $seen = [string[]](Read-TestStreams (Invoke-TestDay $step[0].AddDays(-1)))
        Assert-CWTrue ($seen -cnotcontains $step[1]) ($step[1] + ' は、前の日には載らない')
        $seen = [string[]](Read-TestStreams (Invoke-TestDay $step[0]))
        Assert-CWTrue ($seen -ccontains $step[1]) ($step[1] + ' が、その日に載る')
        Assert-CWEqual '' ((Read-TestStreams (Invoke-TestDay $step[0].AddDays(1))) -join '、') ($step[1] + ' は、次の日には載らない')
        $day = $step[0].AddDays(1)
    }
}
Write-Output ('合格 (4) これから終わる部品（' + ($later -join '、') + '）が、もうすぐ終わるときと、終わったときに、1回ずつ載る')

# (5) ページを取れないとき。
$script:broken = $true
$failed = Invoke-TestDay $day.AddDays(1)
$texts = @(foreach ($message in $failed['Messages']) { if ([string]$message['Kind'] -ceq 'Problem' -and ([string]$message['Text']).Contains('RHEL 8 の部品の期限')) { $message } })
Assert-CWEqual 1 $texts.Count '取得元の失敗を、1回知らせる'
foreach ($line in (Read-TestLines $texts)) { Write-Output ('    ' + $line) }
Assert-CWEqual '' ((Read-TestStreams $failed) -join '、') '取れない間も、同じ部品を、もう一度載せない'
Assert-TestSame ([string[]](Get-TestStreams $day)) ([string[]]@(foreach ($entry in $failed['Streams']) { $entry['Phase'] + ' ' + $entry['Name'] + ' ' + $entry['End'] })) '取れない間は、前に読めた表を使う'
$script:broken = $false
$fixed = Invoke-TestDay $day.AddDays(2)
Assert-CWEqual 0 @(foreach ($problem in $fixed['Problems']) { if ([string]$problem['Subject'] -ceq 'RedHatStreams') { $problem } }).Count '取れるようになると、失敗が終わる'
Write-Output '合格 (5) ページを取れないとき'
