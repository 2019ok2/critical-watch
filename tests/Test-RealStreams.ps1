#Requires -Version 5.1
# RHEL 8 の部品のサポートの終わりを、正しく知らせるかを確かめるテストです。実際の取得元から受け取ったデータを
# 使います。部品とは、RHEL 8 に加えて入れる、Node.js 20 や Python 3.9 などのことです。Red Hat は、
# Application Streams と呼びます。
#
# 部品には、RHEL 8 の本体より先に、サポートが終わるものがあります。終わった部品の脆弱性は、
# Red Hat が書かなくなるので、サーバーに入っていても、何も届きません。そこで、このシステムは、
# 終わる前と終わったときに、定期報告で1回ずつ知らせます。この知らせを落とすと、危険になった部品を、
# 気づかないまま使い続けることになります。
#
# 大事な考え方は、このシステムの答えを、別の所から得た答えと比べることです。同じプログラムで2回読んでも、
# 同じ間違いをくり返すだけで、間違いに気づけないためです。
# 部品の期限は、Red Hat の別の公開データと比べます。GitHub の RedHatInsights/digital-roadmap-backend
# にあるものです。読むだけで、中のプログラムは動かしません。入っている部品と、定期報告に載るはずの日は、
# テストが自分で数えます。
#
# サーバーの一覧（サーバーに入っているものを書き出したファイル）も、本物を使います。
# tests\Test-RealInstalledList.ps1 が残した rhelparts.txt です。Red Hat が公開しているコンテナー（RHEL 8 の
# 小さな動作環境）の中で、サーバーで動かす命令そのもので取ったものです。サポートの終わった部品と、
# これから終わる部品が入っています。無ければ、確かめられないので、失敗にします。
#
# 確かめること
#   (1) Red Hat のページから読んだ部品の名前と終わる月が、別の公開データと、すべて同じ。
#   (2) 部品の名前から、サーバーの一覧での名前を正しく作れる（「Node.js 20」なら nodejs:20）。
#       別の公開データにある、モジュールと系列（ストリーム）の名前か、パッケージの名前と、すべて同じになる。
#   (3) 最初の定期報告に、入っている部品のうち、サポートが終わったものと、もうすぐ終わるものが、すべて載る。
#       入っていないものは載らない。次の日の報告には載らない。
#   (4) 「もうすぐ終わる」は、終わる月の2か月前の1日から載る。「終わった」は、終わる月が過ぎた日から載る。
#       どちらも1回ずつで、前の日と次の日には載らない。
#   (5) ページを取れないときは、取得元の失敗を知らせ、前に読めた表で続ける。脆弱性の判定は止まらない。
# 時計だけは、進めて渡します。取得元から受け取った中身は変えません。(5) の失敗は、要求を存在しない URL に向けて
# 起こします。受け取るのは、本物の 404（「その URL は無い」という応答）です。
#
# 動かし方: tests\Test-RealStreams.ps1 -Online
# 後ろに -Part Table を付けると (1) と (2) だけを、-Part Report を付けると (3) から (5) だけを動かします。
# この2つは、同時に動かせます。一覧のファイルは、-List で場所を渡せます。渡さなければ、
# いちばん新しいものを使います。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.7 と、7.1 の「RHEL 8 の部品の期限」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param([switch]$Online, [ValidateSet('', 'Table', 'Report')][string]$Part = '', [string]$List)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# -Online を付けたときだけ、実際の取得元につなぎます。付けなければ、何も確かめずに終わります。
# 取得元につながない全テスト（Test-CriticalWatch.ps1）からも、付けずに呼ばれるためです。
if (-not $Online) {
    Write-Output '省略 Test-RealStreams（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
# テストの道具を読み込みます。Assert.ps1 には、答えが正しいかを見て、違えばテストを失敗で止める道具があります。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
# 実際のデータを使うテストが、共通に使う道具を読み込みます。2つの一覧が同じかを見る Assert-TestSame などです。
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# 答え合わせに使う、別の公開データを読みます。ファイルは、モジュールの分（modules.py）と、
# パッケージの分（packages.py）の2つです。
# 読んだ結果は、$script:answers という表にまとめます。見出しは部品の名前（「Node.js 20」など）で、
# 中身は次の2つです。
#   End: サポートが終わる日
#   Names: サーバーの一覧に出るはずの名前。いくつかあるときは、どれか1つが一覧にあれば、入っていると見る
$script:answers = [ordered]@{}
foreach ($kind in @('modules', 'packages')) {
    $text = (Invoke-CWHttpGet -Url ('https://raw.githubusercontent.com/RedHatInsights/digital-roadmap-backend/main/src/roadmap/data/' + $kind + '.py'))['Text']
    # ファイルには、部品1つ分の記載が「AppStreamEntity(」から「)」までの形で並んでいます。
    # それを1つずつ取り出します。
    foreach ($match in [regex]::Matches($text, '(?s)AppStreamEntity\(\s*(.*?)\n\s*\)')) {
        $body = $match.Groups[1].Value
        # RHEL 8 の部品で、種類が stream のものだけを使います。RHEL 8 の本体と同じ期限の部品などは、
        # Red Hat のページでは別の表にあり、このシステムも読まないためです（設計書 7.1）。
        if ($body -cnotmatch 'os_major=8,' -or $body -cnotmatch 'AppStreamType\.stream,') { continue }
        # 3つの項目の値を取り出します。name はモジュールかパッケージの名前、application_stream_name は部品の
        # 名前、stream は系列です。
        # どれも「項目の名前="値",」という形の行なので、" と " の間を取り出します。
        # 例: 「application_stream_name="Node.js 20",」なら Node.js 20
        $value = @{}
        foreach ($field in @('name', 'application_stream_name', 'stream')) { $value[$field] = [regex]::Match($body, '(?m)^\s*' + $field + '="([^"]*)",$|\A' + $field + '="([^"]*)",').Value -creplace '^[^"]*"|",$', '' }
        # サポートが終わる日を取り出します。例: 「end_date=date(2026, 4, 30)」なら、2026年4月30日
        $day = [regex]::Match($body, 'end_date=date\((\d+), (\d+), (\d+)\)')
        $name = $value['application_stream_name']
        # 初めて出てきた部品なら、終わる日を書いて、表に加えます。
        if (-not $script:answers.Contains($name)) { $script:answers[$name] = @{ End = [DateTime]::new([int]$day.Groups[1].Value, [int]$day.Groups[2].Value, [int]$day.Groups[3].Value); Names = [Collections.Generic.List[string]]::new() } }
        # サーバーの一覧に出るはずの名前を、部品の種類に合わせて作ります。モジュール（系列を選んで入れる、
        # パッケージのまとまり）なら、名前と系列をつなぎます。例: nodejs:20
        if ($body -cmatch 'AppStreamImplementation\.module') { $script:answers[$name].Names.Add($value['name'] + ':' + $value['stream']) }
        # .NET は、動かすのに要るパッケージの名前（dotnet-runtime-8.0 など）で見ます。.NET の共通の
        # パッケージは、入れていない系列の元のパッケージから作られていることがあります。そちらで見ると、
        # 入れていない系列が、入っているように見えるためです。
        elseif ($value['name'] -clike 'dotnet*') { $script:answers[$name].Names.Add('dotnet-runtime-' + $value['stream']) }
        # ほかの部品は、パッケージの名前を、そのまま使います。
        else { $script:answers[$name].Names.Add($value['name']) }
    }
}
# 部品が70個以上あることを確かめます。公開データの書き方が変わって、ほとんど読めなくなったときに、
# 気づけるようにするためです。
Assert-CWTrue ($script:answers.Count -ge 70) ('別の公開データに、RHEL 8 の部品がある: ' + $script:answers.Count + ' 個')

# ここから、(1) と (2) です。-Part Report を付けたときは、とばします。
if ($Part -cne 'Report') {
    # (1) Red Hat のページを受け取り、このシステムのプログラムで読みます。読めない行が1つも無いことと、
    #     部品の名前と終わる月が、別の公開データと過不足なく同じことを確かめます。
    $read = ConvertFrom-CWRedHatStreams -Text (Invoke-CWHttpGet -Url $script:CWStreamsUrl)['Text']
    Assert-CWEqual 0 $read.Unread.Length '読めない行は無い'
    Assert-TestSame ([string[]]@(foreach ($name in $script:answers.Keys) { $name + ' ' + $script:answers[$name].End.ToString('yyyy-MM') })) ([string[]]@(foreach ($name in $read.Records.Keys) { $name + ' ' + $read.Records[$name]['End'] })) '部品の名前と、終わる月'
    Write-Output ('合格 (1) 部品 ' + $read.Records.Count + ' 個の、名前と、終わる月')
    # (2) 部品の名前を、このシステムのプログラムで、サーバーの一覧での名前に直します。その名前が、
    #     別の公開データから作った名前の中にあることを、すべての部品で確かめます。違う名前に直すと、
    #     入っている部品を見つけられず、知らせを落とすためです。
    $wrong = [string[]]@(foreach ($name in $read.Records.Keys) { $made = Get-CWStreamName $name; if (-not $script:answers[$name].Names.Contains($made)) { $name + ' -> ' + $made } })
    Assert-CWEqual '' ($wrong -join '、') '一覧の名前に、正しく直せる'
    Write-Output '合格 (2) サーバーの一覧の名前'
}
# -Part Table を付けたときは、ここで終わります。この後は、(3) から (5) の準備です。
if ($Part -ceq 'Table') { return }

# 使う一覧を決めます。-List で渡されなければ、tests\Test-RealInstalledList.ps1 が残した中で、
# いちばん新しいものを使います。
if (-not $List) {
    $made = @(Get-ChildItem -Path (Join-Path ([IO.Path]::GetTempPath()) 'CriticalWatchTests\*-real-installed-*\wsl\rhelparts.txt') -File | Sort-Object LastWriteTime -Descending)
    Assert-CWTrue ($made.Count -gt 0) '本物の一覧がある（無ければ、tests\Test-RealInstalledList.ps1 -Online を先に動かす）。'
    $List = $made[0].FullName
}
# 一覧に入っている名前を、このシステムのプログラムを使わずに集めます。1行が1つのパッケージで、
# 8つの欄がタブで区切られています。欄の並びは、名前、エポック（版の前に付く番号）、版、CPU、元のパッケージ、
# モジュールの名札、入れた時刻、短い説明です。
# 集めるのは、次の3つです。別の公開データにある名前は、部品によって、このどれかの形で書かれているためです。
# - パッケージの名前。例: python3.11
# - 元のパッケージの名前。1つの元から、いくつかのパッケージが作られます。例: java-17-openjdk-headless の
#   元は java-17-openjdk
# - モジュールの名札の、始めの2つの部分（名前と系列）。例: nodejs:20
# 「# software」の行から後は、パッケージの一覧ではないので、読みません。
$present = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($line in [IO.File]::ReadAllLines($List)) {
    if ($line -ceq '# software') { break }
    $fields = $line.Split([char]9)
    if ($fields.Length -lt 8) { continue }
    [void]$present.Add($fields[0])
    [void]$present.Add(($fields[4] -creplace '-[^-]+-[^-]+\.src\.rpm$', ''))
    if ($fields[5] -cmatch '^([^:]+:[^:]+):') { [void]$present.Add($Matches[1]) }
}
# 別の公開データにある部品のうち、この一覧に入っているものと、その終わる日を、$script:parts に集めます。
# 何が入っていたかを、画面にも出します。
$script:parts = [ordered]@{}
foreach ($name in $script:answers.Keys) { foreach ($candidate in $script:answers[$name].Names) { if ($present.Contains($candidate)) { $script:parts[$name] = $script:answers[$name].End } } }
$shown = [string[]]@(foreach ($name in $script:parts.Keys) { $name + '（' + $script:parts[$name].ToString('yyyy-MM') + '）' })
Write-Output ('一覧に入っている、期限のある部品: ' + ($shown -join '、'))

# 日付と時刻は、日本の時刻で数えます。どこの PC で動かしても、同じ日付になるようにするためです。
$tokyo = [TimeZoneInfo]::FindSystemTimeZoneById('Tokyo Standard Time')
# 収集に使うフォルダーと設定を、新しく用意します。NVD のスコアは、前に tests\Test-RealNvdScore.ps1 が取った
# 記録を写します。始めるたびに、約260 MB を取り直さないためです。ただし、(4) で時計を90日以上先に進めると、
# 収集がスコアをすべて取り直すので、そのときに1回受け取ります。サーバーの一覧は、web01 というサーバーの分として
# 置きます。設定には、RHEL 8 だけを書き、Servers に web01 を書きます。
$root = New-CWTestFolder 'real-streams'
$data = Join-Path $root 'records'
Copy-TestNvd $data
$lists = Join-Path $root 'lists'
[void][IO.Directory]::CreateDirectory($lists)
[IO.File]::Copy($List, (Join-Path $lists 'web01.txt'))
$settingsPath = Join-Path $root 'settings.json'
Write-CWNewFile -Path $settingsPath -Text '{"Products":[{"Name":"RHEL 8","Servers":["web01"]}],"Software":[],"ScoreChange":{"Notify":true,"Direction":"Both","MinimumDifference":0.1,"NotifyNewScorer":true}}'
# 収集に渡す、通信の処理を用意します。$script:kept は、受け取った応答の控えです。$script:broken を「はい」
# にすると、部品の期限のページだけが取れなくなります。(5) で使います。
$script:kept = @{}
$script:broken = $false
$fetch = {
    param($Request)
    # NVD の API への要求には、変更の無い短い期間の、本物の「0件」の応答を返します（tests\RealCount.ps1 の
    # Get-TestNvdResponse）。スコアは、上で写した記録にあるためです。
    # ほかの要求は、初めの1回だけ取得元から受け取り、同じテストの間は、その控えを使い回します。
    # 途中で取得元の中身が変わると、比べる相手が変わってしまうためです。
    $quiet = Get-TestNvdResponse ([string]$Request['Url'])
    if ($null -ne $quiet) { return $quiet }
    $url = [string]$Request['Url']
    # (5) のときは、部品の期限のページへの要求だけを、存在しない URL に向けます。
    if ($script:broken -and $url -clike '*rhel-app-streams-life-cycle') { return (Invoke-CWHttpGet -Url ($url + '-no-such-page')) }
    if (-not $script:kept.ContainsKey($url)) { $script:kept[$url] = Invoke-CWHttpGet -Url $url -LimitSeconds ([double]$Request['LimitSeconds']) -KeepGzip:([bool]$Request['KeepGzip']) -Packed:([bool]$Request['Packed']) }
    # 「前に受け取ったときから変わっていれば送って」という要求で、控えの更新時刻と同じなら、「変わっていない」
    # （304）と答えます。
    elseif ($Request['IfModifiedSince'] -and [string]$Request['IfModifiedSince'] -ceq [string]$script:kept[$url]['LastModified']) { return @{ Status = 304; LastModified = $null; ETag = $null } }
    return $script:kept[$url]
}

function Invoke-TestDay([DateTime]$Day) {
    # Day の日の 10:00（日本の時刻）に動いたことにして収集し、その判定の記録を返します。
    # 今の時刻との差（$script:offset）を先に計算しておきます。収集には、今の時刻にその差を足した時計を渡します。
    # NVD の API への要求の間を空ける待ち時間は、無くします。その要求には、取っておいた応答を返すので、
    # 待たなくてよいためです。
    $script:offset = [DateTimeOffset]::new([DateTime]::SpecifyKind($Day.Date.AddHours(10), [DateTimeKind]::Unspecified), [TimeSpan]::FromHours(9)) - [DateTimeOffset]::UtcNow
    $made = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -ListDirectory $lists -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow + $script:offset } -Zone $tokyo -Wait { param($Seconds) }
    return (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $made.JudgementId + '.json'))).Value
}

function Read-TestStreams($Record) {
    # 定期報告の文から、サポートの終わりを知らせる行を探し、そこに載っている部品を返します。見つけた行は、
    # 画面にも出します。
    #
    # 返す値: 部品1つにつき、次のどちらかの形の文。年月は、サポートの終わる月
    #   Ended Node.js 20 2026-04: 終わった
    #   Soon OpenJDK 17 2027-12: もうすぐ終わる
    $found = [Collections.Generic.List[string]]::new()
    $reports = @(foreach ($message in $Record['Messages']) { if ([string]$message['Kind'] -ceq 'Report') { $message } })
    Assert-CWTrue ($reports.Count -gt 0) '定期報告がある'
    foreach ($line in (Read-TestLines $reports)) {
        $kind = ''
        if ($line.StartsWith('サポートが終わった RHEL 8 の部品: ', [StringComparison]::Ordinal)) { $kind = 'Ended' }
        if ($line.StartsWith('サポートがもうすぐ終わる RHEL 8 の部品: ', [StringComparison]::Ordinal)) { $kind = 'Soon' }
        if (-not $kind) { continue }
        Write-Output ('    ' + $line) | Out-Host
        # 行の中にある、部品の名前と、かっこの中の年月を、1つずつ取り出します。
        # 例: 「Node.js 20（2026年4月まで）」
        foreach ($match in [regex]::Matches($line.Substring($line.IndexOf(': ') + 2), '(?:^|、)([^、（。]+)（(\d+)年(\d+)月まで）')) { $found.Add($kind + ' ' + $match.Groups[1].Value + ' ' + $match.Groups[2].Value + '-' + ([int]$match.Groups[3].Value).ToString('00')) }
    }
    return , $found.ToArray()
}

function Get-TestStreams([DateTime]$Day) {
    # Day の日に、「もうすぐ終わる」か「終わった」に当たる部品を、テストが自分で数えます。
    # 「もうすぐ終わる」は終わる月の2か月前の1日から、「終わった」は終わる月の次の月の1日からです。
    # たとえば、2027年12月に終わる OpenJDK 17 は、2027-10-01 から「もうすぐ終わる」、
    # 2028-01-01 から「終わった」になります。
    #
    # 返す値: 上の Read-TestStreams と同じ形の文の一覧。比べるために、形をそろえています
    $found = [Collections.Generic.List[string]]::new()
    foreach ($name in $script:parts.Keys) {
        $last = [DateTime]::new($script:parts[$name].Year, $script:parts[$name].Month, 1)
        $text = $name + ' ' + $last.ToString('yyyy-MM')
        if ($Day.Date -ge $last.AddMonths(1)) { $found.Add('Ended ' + $text) } elseif ($Day.Date -ge $last.AddMonths(-2)) { $found.Add('Soon ' + $text) }
    }
    return , $found.ToArray()
}

# (3) 明日の日付から始めて、1日ずつ進めます。最初の収集は、脆弱性の判定をして、監視の開始を知らせます。
#     定期報告は、まだ作りません。
$day = [TimeZoneInfo]::ConvertTime([DateTimeOffset]::UtcNow, $tokyo).Date.AddDays(1)
$first = Invoke-TestDay $day
Assert-CWTrue ($null -ne $first['Start'] -and [int]$first['Start']['Count'] -gt 0) '最初の収集は、脆弱性の判定をする'
# 次の日の収集が、最初の定期報告を作ります。そこに、テストが数えた部品が、過不足なく載ることを確かめます。
# 数えた部品が1つも無ければ、確かめたことにならないので、失敗にします。そのまた次の日の報告には、
# 部品が1つも載らないことも確かめます。
$day = $day.AddDays(1)
$wanted = [string[]](Get-TestStreams $day)
Assert-CWTrue ($wanted.Length -gt 0) 'サポートの終わった部品が、一覧に入っている'
Assert-TestSame $wanted ([string[]](Read-TestStreams (Invoke-TestDay $day))) '最初の定期報告に載る部品'
Assert-CWEqual '' ((Read-TestStreams (Invoke-TestDay $day.AddDays(1))) -join '、') '次の日の定期報告には、載らない'
Write-Output ('合格 (3) 最初の定期報告に ' + $wanted.Length + ' 個。次の日には、載らない')

# (4) これから終わる部品を確かめます。使うのは、終わるのが3か月より先で、まだ「もうすぐ終わる」
#     になっていない部品です。
$later = @(foreach ($name in $script:parts.Keys) { if ($script:parts[$name] -gt $day.AddMonths(3)) { $name } })
Assert-CWTrue ($later.Count -gt 0) 'これから終わる部品が、一覧に入っている'
# 部品ごとに、載る日が2つあります。「もうすぐ終わる」になる日（終わる月の2か月前の1日）と、「終わった」
# になる日（終わる月の次の月の1日）です。$step の1つ目はその日、2つ目は、その日に載るはずの文です。
foreach ($name in $later) {
    $last = [DateTime]::new($script:parts[$name].Year, $script:parts[$name].Month, 1)
    $text = $name + ' ' + $last.ToString('yyyy-MM')
    foreach ($step in @(@($last.AddMonths(-2), ('Soon ' + $text)), @($last.AddMonths(1), ('Ended ' + $text)))) {
        # 前の日、その日、次の日の3日分を収集します。その日の報告にだけ載ることを確かめます。
        $seen = [string[]](Read-TestStreams (Invoke-TestDay $step[0].AddDays(-1)))
        Assert-CWTrue ($seen -cnotcontains $step[1]) ($step[1] + ' は、前の日には載らない')
        $seen = [string[]](Read-TestStreams (Invoke-TestDay $step[0]))
        Assert-CWTrue ($seen -ccontains $step[1]) ($step[1] + ' が、その日に載る')
        Assert-CWEqual '' ((Read-TestStreams (Invoke-TestDay $step[0].AddDays(1))) -join '、') ($step[1] + ' は、次の日には載らない')
        # 次の確かめは、ここまで進めた日の続きから始めます。
        $day = $step[0].AddDays(1)
    }
}
Write-Output ('合格 (4) これから終わる部品（' + ($later -join '、') + '）が、もうすぐ終わるときと、終わったときに、1回ずつ載る')

# (5) 次の日に、部品の期限のページを取れないときの動きを確かめます。取得元の失敗を、1回だけ知らせるはずです。
$script:broken = $true
$failed = Invoke-TestDay $day.AddDays(1)
$texts = @(foreach ($message in $failed['Messages']) { if ([string]$message['Kind'] -ceq 'Problem' -and ([string]$message['Text']).Contains('RHEL 8 の部品の期限')) { $message } })
Assert-CWEqual 1 $texts.Count '取得元の失敗を、1回知らせる'
foreach ($line in (Read-TestLines $texts)) { Write-Output ('    ' + $line) }
# 取れない間も、前に読めた期限を使い続けるはずです。同じ部品をもう一度載せないことと、
# 判定の記録に残した部品の状態が、テストが数えたものと同じことを確かめます。
Assert-CWEqual '' ((Read-TestStreams $failed) -join '、') '取れない間も、同じ部品を、もう一度載せない'
Assert-TestSame ([string[]](Get-TestStreams $day)) ([string[]]@(foreach ($entry in $failed['Streams']) { $entry['Phase'] + ' ' + $entry['Name'] + ' ' + $entry['End'] })) '取れない間は、前に読めた表を使う'
# また取れるようにして、次の日の収集を動かします。続いている問題の中から、この失敗が消えることを確かめます。
$script:broken = $false
$fixed = Invoke-TestDay $day.AddDays(2)
Assert-CWEqual 0 @(foreach ($problem in $fixed['Problems']) { if ([string]$problem['Subject'] -ceq 'RedHatStreams') { $problem } }).Count '取れるようになると、失敗が終わる'
Write-Output '合格 (5) ページを取れないとき'
