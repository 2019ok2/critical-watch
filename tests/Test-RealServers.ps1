#Requires -Version 5.1
# サーバーの一覧で、入っているパッケージだけにすることの、実際のデータでのテスト（docs/design.md 5.5、5.6、5.7、7.3、
# 7.4 の決まり）。RHEL 8 と Amazon Linux 2023 を、実際の取得元から、収集のコードで取る。サーバーの一覧は、
# tests\Test-RealInstalledList.ps1 が、公開コンテナーの中の本物の rpm で取ったものを使う（-ListFolder に、その wsl の
# フォルダー。渡さなければ、いちばん新しいもの）。一覧が無ければ、確かめずに失敗にする。
# どの回も、比べる相手は、dnf が数えた名前（.dnf と .mod）で、判定のコードを使わずに分けて数えたもの（tests\RealCount.ps1）。
# 絞り込み（-Part Narrow）
#   (1) 監視の開始に載るものと、公開元の名前の3つの分け方が、別に数えたものと同じ。
#   (2) 一覧に httpd が加わると、その分だけが、監視の開始として届く。出来事にはしない。
#   (3) 一覧から httpd が消えると、何も届かない。
#   (4) 絞るのをやめると、除いていた分だけが、監視の開始として届く。
#   (5) 前に使えた一覧が無く、一覧のファイルも無いときは、すべてを対象にし、そのことを知らせる。
# kernel の部品（-Part Kernel）。本物の kernel のパッケージを入れて取った一覧（tests\Test-RealInstalledList.ps1 の (13)）と、本物の modprobe の
# 答えを使う。除くものは、ソースのファイルを、先に、動くことがあるものと無いものに分けて数える（tests\RealCount.ps1 の Get-TestIdle）。
#   (10) 1台でも、kernel の部品を調べられなければ、その製品は部品で絞らず、監視の開始に理由が出る。もう1つの製品は絞る。
#   (11) すべて調べられると、動くことの無い部品だけの CVE が外れる。何も届かない。悪用が確認されたものは、外れない。
#   (12) 1台で、止まっていた部品が動くと、その部品の分だけが、監視の開始として届く。止まると、何も届かない。
#   (13) 定期報告に、除いている件数が出る。
#   (14) 本物の kernel で、一般の利用者の操作だけで動き出した部品（2027-01-01 に測ったもの）は、どれも「動くことがある」。
#   (16) 絞るのをやめると、動くことの無い部品だけなので除いていた分も、監視の開始として届く。
# NVD が遅れて読めたとき（-Part Late）
#   (15) 最初の収集で NVD を読めなければ、部品では絞らない。次に読めた回に、外れたことを、1件ずつは知らせない。
# 問題（-Part Trouble -OldAlas <前の、ALAS の RSS>）
#   (6) ファイルが無い、途中で切れている、OS が違うときは、前の一覧で続け、理由を知らせる。すべて使えると、復旧を知らせる。
#   (7) 定期報告に、一覧の時点が出る。出来事に、一覧に無いパッケージだけのものは無い。
#   (8) 70日前の一覧でも、古いとは知らせず、絞り込みを続け、定期報告に一覧の時点を書く。
# NVD のスコアと、Amazon Linux の VEX は、tests\Test-RealNvdScore.ps1 と tests\Test-RealAlasVex.ps1 が取った
# 調査の記録を使う（tests\RealCount.ps1）。
#   動かし方: tests\Test-RealServers.ps1 -Online -Part Narrow（4つの部分を、同時に動かせる）
param([switch]$Online, [ValidateSet('All', 'Narrow', 'Kernel', 'Late', 'Trouble')][string]$Part = 'All', [string]$ListFolder, [string]$OldAlas)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealServers（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# 本物の一覧の場所。新しい順。
$made = @(Get-ChildItem -Path (Join-Path ([IO.Path]::GetTempPath()) 'CriticalWatchTests\*-real-installed-*\wsl\amazonkernel.options') -File | Sort-Object LastWriteTime -Descending | ForEach-Object { $_.DirectoryName })
if (-not $ListFolder -and $made.Count -gt 0) { $ListFolder = $made[0] }
Assert-CWTrue ([bool]$ListFolder) '本物の一覧がある（無ければ、tests\Test-RealInstalledList.ps1 -Online を先に動かす）。'

$script:names = @{ '*cvemap.xml' = 'RedHat'; '*AL2023/alas.rss' = 'AmazonLinux2023'; '*known_exploited_vulnerabilities.json' = 'CISAKEV' }
# 受け取った応答。一度受け取った応答は、同じテストの間、使い回す。取得元が途中で更新されて、比べる相手が変わらないようにするため。
$script:kept = @{}
$script:past = @{}
$script:down = $false
$fetch = {
    param($Request)
    if ($null -ne $Request['Urls']) { return (Invoke-CWHttpGetMany -Urls $Request['Urls']) }
    $url = [string]$Request['Url']
    # NVD につながらないとき。届かない送り先に、本当につなぐ。
    if ($script:down -and $url -clike '*nvd.nist.gov/*') { return (Invoke-CWHttpGet -Url 'https://127.0.0.1:1/none' -LimitSeconds ([double]$Request['LimitSeconds'])) }
    $quiet = Get-TestNvdResponse $url
    if ($null -ne $quiet) { return $quiet }
    $name = $url
    foreach ($pattern in $script:names.Keys) { if ($url -clike $pattern) { $name = $script:names[$pattern] } }
    if ($script:past.ContainsKey($name)) { return @{ Status = 200; Text = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($script:past[$name])); LastModified = $null; ETag = $null } }
    if (-not $script:kept.ContainsKey($name)) { $script:kept[$name] = Invoke-CWHttpGet -Url $url -LimitSeconds ([double]$Request['LimitSeconds']) -KeepGzip:([bool]$Request['KeepGzip']) -Packed:([bool]$Request['Packed']) }
    # 使い回す応答は、前に受け取ったものと同じなので、「変わっていない」と答える。
    elseif ($Request['IfModifiedSince'] -and [string]$Request['IfModifiedSince'] -ceq [string]$script:kept[$name]['LastModified']) { return @{ Status = 304; LastModified = $null; ETag = $null } }
    return $script:kept[$name]
}

function New-TestData([string]$Name) {
    $script:root = New-CWTestFolder $Name
    $script:data = Join-Path $script:root 'data'
    $script:step = 0
    if (-not $script:down) { Copy-TestNvd $script:data; Read-TestNvd $script:data }
    Copy-TestVex $script:data
    Write-Output ('記録の場所: ' + $script:root)
}

function New-TestLists([Collections.IDictionary]$Files, [string]$Server = '', [string[]]$Lines = @()) {
    # サーバーの一覧のフォルダーを、新しく作る。Files は、サーバーの名前 -> 本物の一覧のファイル。更新済みの判定は、別のテスト
    # （tests\Test-RealUpdated.ps1）が確かめる。ここでは、起動の時刻を、どのパッケージより前にして、更新済みを無くす。
    # Server の一覧の2つ目の部分に、Lines を加える。
    $script:step++
    $folder = Join-Path $script:root ('lists-' + $script:step)
    [void][IO.Directory]::CreateDirectory($folder)
    foreach ($name in $Files.Keys) {
        $text = [regex]::Replace((Read-CWText -Path $Files[$name]), 'boot=\d+', 'boot=0')
        if ($name -ceq $Server) {
            $count = [int][regex]::Match($text, ' lines=(\d+)').Groups[1].Value
            $text = $text.Replace("`n# kernel`n", "`n" + ($Lines -join "`n") + "`n# kernel`n").Replace(' lines=' + $count, ' lines=' + ($count + $Lines.Length))
        }
        Write-CWNewFile -Path (Join-Path $folder ($name + '.txt')) -Text $text
    }
    return $folder
}

function Invoke-TestCollection([string]$Lists, [DateTimeOffset]$At, [string]$Source = '', [switch]$Plain) {
    # 一覧のフォルダーを渡して収集し、その判定の記録を返す。Plain なら、設定に Servers を書かない。
    $products = @([ordered]@{ Name = 'RHEL 8' }, [ordered]@{ Name = 'Amazon Linux 2023' })
    if (-not $Plain) { $products[0]['Servers'] = @('test-a', 'test-b'); $products[1]['Servers'] = @('test-c') }
    $script:step++
    $path = Join-Path $script:root ('settings-' + $script:step + '.json')
    Write-CWNewFile -Path $path -Text (ConvertTo-CWJson ([ordered]@{ Products = $products; Software = @(); ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true } }))
    $script:offset = $At - [DateTimeOffset]::UtcNow
    $script:result = Invoke-CWCollection -DataDirectory $script:data -SettingsPath $path -ListDirectory $Lists -Source $Source -Fetch $script:fetch -Clock { [DateTimeOffset]::UtcNow + $script:offset } -Echo
    $record = (Read-CWJsonFile -Path (Join-Path $script:data ('judgements\' + $script:result.JudgementId + '.json'))).Value
    foreach ($message in $record['Messages']) { Assert-CWTrue ([Text.Encoding]::UTF8.GetByteCount([string]$message['Text']) -le 25600) ('メッセージの大きさが、上限までに収まる: ' + $message.Id) }
    return $record
}

function Read-TestNames([string[]]$Lists, [string[]]$Modules, [string[]]$Unused = @('コンテナー', 'Flatpak')) {
    # dnf が数えた名前: パッケージと、元のパッケージと、渡したモジュール。
    $found = [Collections.Generic.List[string]]::new()
    foreach ($list in $Lists) { foreach ($line in (Read-CWText -Path (Join-Path $ListFolder ($list + '.dnf'))).Split("`n")) { if ($line) { $found.Add($line.Split('|')[0]); $found.Add($line.Split('|')[1]) } } }
    foreach ($module in $Modules) { $found.Add($module) }
    return (New-TestInstalled $found.ToArray() $Unused)
}

function New-TestKernelList([string]$Name, [string[]]$On) {
    # 本物の kernel のパッケージで取った一覧の、動いている部品を、On にしたもの。コンテナーの中では、WSL の kernel が動いているため。
    # 動いている kernel の版は、系列の初めのものにして、kernel の更新済みを無くす（New-TestLists と同じ理由）。
    $script:step++
    $path = Join-Path $script:root ($Name + '-' + $script:step + '.txt')
    $oldest = @{ rhelkernel = '4.18.0-80.el8.x86_64'; amazonkernel = '6.1.10-15.42.amzn2023.x86_64' }
    $rows = [regex]::Replace((Read-CWText -Path (Join-Path $ListFolder ($Name + '.txt'))), ' kernel=\S+ lines=', (' kernel=' + $oldest[$Name] + ' lines=')).Split("`n")
    for ($i = 0; $i -lt $rows.Length; $i++) {
        if (-not $rows[$i].StartsWith("part`t", [StringComparison]::Ordinal)) { continue }
        $cells = $rows[$i].Split("`t")
        $cells[3] = ''
        if ($On -ccontains $cells[1]) { $cells[3] = 'on' }
        $rows[$i] = $cells -join "`t"
    }
    Write-CWNewFile -Path $path -Text ($rows -join "`n")
    [IO.File]::Copy((Join-Path $ListFolder ($Name + '.deps')), [IO.Path]::ChangeExtension($path, '.deps'))
    return @{ List = $path; On = $On }
}

function Get-TestLess($Open, $Narrow) { return , [string[]]@($Open.Told.Keys | Where-Object { -not $Narrow.Told.ContainsKey($_) }) }

function Get-TestState([AllowNull()]$Rhel, [AllowNull()]$Amazon, [AllowNull()]$RhelIdle = $null, [AllowNull()]$AmazonIdle = $null) {
    # 今の調査の記録から、別に数えた結果。Rhel と Amazon は、入っている名前の表（$null なら絞らない）。RhelIdle と AmazonIdle は、
    # 動くことの無い kernel の部品だけの CVE（$null なら、部品では絞らない）。
    $kev = Read-TestKev $script:kept['CISAKEV']['Text']
    $products = [ordered]@{
        'RHEL 8' = (Read-TestRecords (Read-TestSite $script:data 'RedHat') $Rhel $RhelIdle)
        'Amazon Linux 2023' = (Join-TestVex (Read-TestRecords (Read-TestSite $script:data 'AmazonLinux2023') $Amazon $AmazonIdle) $script:data $Amazon $AmazonIdle)
    }
    return @{ Told = (Get-TestExpected -Products $products -Kev $kev -Wide @('RHEL 8', 'Amazon Linux 2023')); Products = $products; Kev = $kev }
}

function Get-TestGrown($Before, $After) {
    # 範囲が広がって、初めて条件に当たったもの、重さか、関係ありの製品が変わったもの、行の名前が増えたもの。
    $found = [Collections.Generic.List[string]]::new()
    foreach ($key in $After.Told.Keys) {
        $grew = -not $Before.Told.ContainsKey($key) -or ($After.Told[$key] -cne 'Important' -and $Before.Told[$key] -ceq 'Important')
        foreach ($product in $After.Products.Keys) { if ($After.Products[$product].ContainsKey($key) -and -not $Before.Products[$product].ContainsKey($key)) { $grew = $true } }
        foreach ($product in $After.Products.Keys) { if ($After.Products[$product].ContainsKey($key) -and $Before.Products[$product].ContainsKey($key) -and $After.Products[$product][$key].Names.Count -gt $Before.Products[$product][$key].Names.Count) { $grew = $true } }
        if ($grew) { $found.Add($key) }
    }
    return , $found.ToArray()
}

function Get-TestStart($Record) {
    # 監視の開始に載ったキー。
    $found = [Collections.Generic.List[string]]::new()
    if ($null -ne $Record['Start']) { foreach ($item in (Get-CWItems $Record['Start']['Items'])) { $found.Add([string]$item['Key']) } }
    return , $found.ToArray()
}

function Read-TestText($Record, [string]$Kind) {
    # その種類のメッセージの、すべての行。
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($message in (Get-CWItems $Record['Messages'])) {
        if ([string]$message['Kind'] -cne $Kind) { continue }
        foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) { if ($block.ContainsKey('inlines')) { $lines.Add([string]$block['inlines'][0]['text']) } }
    }
    return ($lines.ToArray() -join "`n")
}

function Assert-TestQuiet($Record, [string]$Label) {
    Assert-CWEqual 0 (Get-CWItems $Record['Events']).Length ($Label + ' 出来事は無い。')
    Assert-CWTrue ($null -eq $Record['Start']) ($Label + ' 監視の開始は無い。')
}

function Get-TestProblems($Record, [string]$Type, [string]$State) {
    $found = [Collections.Generic.List[object]]::new()
    foreach ($problem in (Get-CWItems $Record['ProblemEvents'])) { if ([string]$problem['Type'] -ceq $Type -and [string]$problem['State'] -ceq $State) { $found.Add($problem) } }
    return , $found.ToArray()
}

function Show-TestText([string]$Text, [int]$Lines) {
    # 文面の実物。サーバーの名前は、テストの名前。
    Write-Output '--- 文面の実物'
    foreach ($line in ($Text.Split("`n") | Select-Object -First $Lines)) { if ($line.Length -gt 300) { $line = $line.Substring(0, 300) + '（略）' }; Write-Output ('  ' + $line) }
}

$place = @{}
foreach ($name in @('rhel-0', 'rhel-1', 'rhel-2', 'amazon-0', 'amazon-1', 'amazon-2')) { $place[$name] = Join-Path $ListFolder ($name + '.txt') }
$began = [DateTimeOffset]::UtcNow
# dnf のモジュールの一覧は、httpd を消した後も httpd:2.4 を「使う」と示すので、消した後は、残した方だけを渡す。
$without = @{ Rhel = (Read-TestNames @('rhel-0', 'rhel-2') @('python39:3.9')); Amazon = (Read-TestNames @('amazon-2') @()) }
$with = @{ Rhel = (Read-TestNames @('rhel-0', 'rhel-1') @('python39:3.9', 'httpd:2.4')); Amazon = (Read-TestNames @('amazon-1') @()) }
$without['Files'] = [ordered]@{ 'test-a' = $place['rhel-0']; 'test-b' = $place['rhel-2']; 'test-c' = $place['amazon-2'] }
$with['Files'] = [ordered]@{ 'test-a' = $place['rhel-0']; 'test-b' = $place['rhel-1']; 'test-c' = $place['amazon-1'] }

if ($Part -ceq 'All' -or $Part -ceq 'Narrow') {
    New-TestData 'real-servers-narrow'
    # (1) 初めから、一覧で絞る。
    $record = Invoke-TestCollection -Lists (New-TestLists $without.Files) -At $began
    $all = Get-TestState $null $null
    $narrow = Get-TestState $without.Rhel $without.Amazon
    $start = Get-TestStart $record
    Assert-TestSame ([string[]]@($narrow.Told.Keys)) $start '(1) 監視の開始に載ったもの。'
    foreach ($item in $record['Start']['Items']) {
        $level = [string]$item['Level']
        if ($item['KevAdded']) { $level = 'Kev' }
        Assert-CWEqual $narrow.Told[[string]$item['Key']] $level ('(1) ' + $item.Key + ' の重さ。')
    }
    foreach ($pair in @(@('RHEL 8', 'RedHat', $without.Rhel), @('Amazon Linux 2023', @('AmazonLinux2023', 'AmazonLinuxVEX'), $without.Amazon))) {
        $product = $pair[0]
        $index = New-CWListIndex $record['Servers'][$product]
        $counts = [ordered]@{ Installed = 0; Unsure = 0; Absent = 0 }
        $items = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($source in $pair[1]) {
            $records = (Read-TestSite $data $source)['Records']
            foreach ($key in $records.Keys) { foreach ($row in $records[$key]['Rows']) { if ($row['Item'] -and $row['Status'] -cne 'NotAffected') { [void]$items.Add([string]$row['Item']) } } }
        }
        foreach ($item in $items) {
            $kind = Get-TestKind $pair[2] $item
            Assert-CWEqual $kind (Get-CWInstalledKind -Index $index -Item $item).Kind ('(1) ' + $product + ' の ' + $item + ' の分け方。')
            $counts[$kind]++
        }
        $one = @{}
        foreach ($state in @(@('前', $all), @('後', $narrow))) {
            $only = Get-TestExpected -Products ([ordered]@{ $product = $state[1].Products[$product] }) -Kev $all.Kev -Wide @($product)
            $one[$state[0]] = Get-TestCountText $only ([string[]]@($only.Keys))
        }
        Write-Output ('確かめた: (1) ' + $product + ' の公開元の名前: 入っている ' + $counts.Installed + '、決められない ' + $counts.Unsure + '、入っていない ' + $counts.Absent)
        Write-Output ('確かめた: (1) ' + $product + ' の絞る前: ' + $one['前'])
        Write-Output ('確かめた: (1) ' + $product + ' の絞った後: ' + $one['後'])
    }
    Write-Output ('確かめた: (1) 2つの製品を合わせて、絞る前 ' + (Get-TestCountText $all.Told ([string[]]@($all.Told.Keys))) + '、絞った後 ' + (Get-TestCountText $narrow.Told $start))
    # コンテナーと Flatpak を、使っているか確かめられないとしたときに、増えるもの。
    $open = Get-TestState (Read-TestNames @('rhel-0', 'rhel-2') @('python39:3.9') @()) (Read-TestNames @('amazon-2') @() @())
    $wanted = [string[]]@($open.Told.Keys | Where-Object { -not $narrow.Told.ContainsKey($_) })
    Assert-TestSame $wanted ([string[]](Get-CWItems $record['Unused'])) '(1) コンテナーか Flatpak を使っていないので、知らせていないもの。'
    Write-Output ('確かめた: (1) コンテナーか Flatpak を使っていないので、知らせないもの ' + $wanted.Length + ' 件')
    Show-TestText (Read-TestText $record 'Start') 8

    # (2) httpd が加わる。
    $record = Invoke-TestCollection -Lists (New-TestLists $with.Files) -At $began.AddMinutes(10) -Source 'CISAKEV'
    $wider = Get-TestState $with.Rhel $with.Amazon
    $grown = Get-TestGrown $narrow $wider
    Assert-CWTrue ($grown.Length -gt 0) '(2) httpd が加わって、知らせるものが増える（確かめが、意味を持つ）。'
    Assert-TestSame $grown (Get-TestStart $record) '(2) 監視の開始に載ったもの。'
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(2) 出来事は無い。'
    $text = Read-TestText $record 'Start'
    Assert-CWTrue ($text.Contains('RHEL 8 のサーバーの一覧に、') -and $text.Contains('httpd:2.4')) '(2) 知らせに、加わった名前がある。'
    Show-TestText $text 8
    Write-Output ('確かめた: (2) httpd が加わって、監視の開始に載ったもの ' + $grown.Length + ' 件')

    # (3) httpd が消える。
    $record = Invoke-TestCollection -Lists (New-TestLists $without.Files) -At $began.AddMinutes(20) -Source 'CISAKEV'
    Assert-CWTrue $script:result.Judged '(3) 一覧が変わったので、判定し直す。'
    Assert-TestQuiet $record '(3)'
    Assert-CWEqual 0 (Get-CWItems $record['Messages']).Length '(3) 何も届かない。'
    $record = Invoke-TestCollection -Lists (New-TestLists $without.Files) -At $began.AddMinutes(30) -Source 'CISAKEV'
    Assert-CWTrue (-not $script:result.Judged) '(3) 一覧も、取得元も同じ回は、判定し直さない。'
    Write-Output '確かめた: (3) httpd が消えても、何も届かない。同じ一覧の回は、判定し直さない'

    # (9) 1台のサーバーが、コンテナーを使い始める、Flatpak を使い始める、調べられない所がある。加える行は、本物の podman と flatpak の
    # 一覧のもの。どれも、その分だけが、監視の開始に載る。使わなくなると、何も届かない。
    $used = (Read-CWText -Path (Join-Path $ListFolder 'uses-1.txt')).Split("`n")
    $minute = 31
    foreach ($case in @(@('test-b', 'container-store', @('Flatpak'), @('コンテナー', 'Flatpak')), @('test-a', 'flatpak', @('コンテナー'), @('コンテナー', 'Flatpak')), @('test-c', 'unread', @('コンテナー', 'Flatpak'), @()))) {
        $lines = [string[]]@("unread`tネットワークの先のフォルダー`t`t/mnt/test")
        if ($case[1] -cne 'unread') { $lines = [string[]]@($used | Where-Object { $_.StartsWith($case[1] + "`t`t", [StringComparison]::Ordinal) -or $_ -cmatch ('^' + $case[1] + '\t[^\t]+\t\t/') }); Assert-CWEqual 1 $lines.Length ('(9) 本物の行: ' + $case[1]) }
        $record = Invoke-TestCollection -Lists (New-TestLists $without.Files $case[0] $lines) -At $began.AddMinutes($minute) -Source 'CISAKEV'
        $after = Get-TestState (Read-TestNames @('rhel-0', 'rhel-2') @('python39:3.9') $case[2]) (Read-TestNames @('amazon-2') @() $case[3])
        $grown = Get-TestGrown $narrow $after
        Assert-TestSame $grown (Get-TestStart $record) ('(9) 監視の開始に載ったもの: ' + $case[1])
        Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(9) 出来事は無い。'
        Write-Output ('確かめた: (9) ' + $case[1] + ' の行が加わって、監視の開始に載ったもの ' + $grown.Length + ' 件')
        if ($grown.Length -gt 0) { Show-TestText (Read-TestText $record 'Start') 3 }
        $record = Invoke-TestCollection -Lists (New-TestLists $without.Files) -At $began.AddMinutes($minute + 1) -Source 'CISAKEV'
        Assert-TestQuiet $record '(9) 使わなくなった:'
        $minute += 2
    }

    # (4) 絞るのをやめる。
    $record = Invoke-TestCollection -Lists (New-TestLists ([ordered]@{})) -At $began.AddMinutes(40) -Source 'CISAKEV' -Plain
    $grown = Get-TestGrown $narrow $all
    Assert-TestSame $grown (Get-TestStart $record) '(4) 監視の開始に載ったもの。'
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(4) 出来事は無い。'
    Assert-CWTrue (-not (Test-CWKey $record 'Servers')) '(4) 絞らない製品の一覧は、記録に無い。'
    Show-TestText (Read-TestText $record 'Start') 4
    Write-Output ('確かめた: (4) 絞るのをやめて、監視の開始に載ったもの ' + $grown.Length + ' 件')

    # (5) 使える一覧が、前にも今も無い。
    $record = Invoke-TestCollection -Lists (New-TestLists ([ordered]@{})) -At $began.AddMinutes(50) -Source 'CISAKEV'
    Assert-TestQuiet $record '(5)'
    $raised = Get-TestProblems $record 'ListProblem' 'Raised'
    Assert-CWEqual 2 $raised.Length '(5) 2つの製品の、サーバーの一覧の問題を知らせる。'
    foreach ($problem in $raised) { Assert-CWTrue (-not $problem['Continues'] -and ([string]$problem['Detail']).Contains('ファイルが無い')) ('(5) すべてを対象にしていることと、理由: ' + $problem.Detail) }
    Assert-CWTrue (-not (Test-CWKey $record 'Servers')) '(5) 使える一覧は、記録に無い。'
    Assert-CWEqual 2 $script:result.ExitCode '(5) 終了コードは 2。'
    Show-TestText (Read-TestText $record 'Problem') 4
    Write-Output '確かめた: (5) 使える一覧が無いときは、すべてを対象にして、知らせる'
}

# AWS のサーバーで、いつも動いている部品の代表（ディスク、ネットワーク、ファイルシステム、CPU）と、2台目のサーバーが使うもの。
$usual = [string[]]@('ena', 'nvme', 'nvme_core', 'xfs', 'libcrc32c', 'crc32c_intel', 'ata_piix', 'libata', 'i2c_piix4', 'serio_raw', 'sunrpc', 'dm_mod', 'intel_rapl_msr', 'intel_rapl_common')
$more = [string[]]@($usual + @('nfsv4', 'dm_multipath', 'sg'))
# 本物の kernel で、一般の利用者の操作だけで動き出した部品（docs/design.md 15章の実験 BO。AlmaLinux 8 の 4.18.0-553.187.1 と、Amazon Linux 2023 の
# 6.1.193-244.422 を起動して、利用者にできる操作を試した。2027-01-01）。同じ名前の部品でも、どちらの kernel で動き出したかを分ける。raid6_pq と xor は、
# btrfs のある Amazon Linux 2023 だけで動き出した。
$script:started = @{ both = @'
8021q af_key af_packet_diag ansi_cprng anubis arc4 auth_rpcgss binfmt_misc blowfish_common blowfish_generic blowfish_x86_64 bonding bridge
camellia_aesni_avx2 camellia_aesni_avx_x86_64 camellia_generic camellia_x86_64 can can_bcm can_dev can_raw cast5_avx_x86_64 cast5_generic
cast6_avx_x86_64 cast6_generic cast_common ccm ceph chacha20poly1305 cifs cifs_arc4 cifs_md4 cls_basic cls_bpf cls_flow cls_flower cls_fw cls_route
cls_u32 cmac crc32_generic crc_itu_t crypto_user des3_ede_x86_64 des_generic dns_resolver dummy ebt_limit ebt_mark ebt_pkttype echainiv em_cmp
em_ipset em_meta em_nbyte em_text em_u32 esp4 esp6 fcrypt fscache garp geneve grace gre ib_core ifb inet_diag ip6_gre ip6_tunnel ip6_udp_tunnel
ip6_vti ip_gre ip_set ip_tunnel ip_vs ip_vti ipip ipvlan ipvtap iw_cm khazad libarc4 libceph llc lockd lrw macvlan macvtap md4 michael_mic
mpls_iptunnel mpls_router mrp msdos netlink_diag nf_conncount nf_conntrack nf_conntrack_netlink nf_defrag_ipv4 nf_defrag_ipv6 nf_dup_ipv4 nf_dup_ipv6
nf_dup_netdev nf_flow_table nf_flow_table_inet nf_log_syslog nf_nat nf_reject_ipv4 nf_reject_ipv6 nf_socket_ipv4 nf_socket_ipv6 nf_tables
nf_tproxy_ipv4 nf_tproxy_ipv6 nfnetlink nfnetlink_cthelper nfnetlink_cttimeout nfnetlink_log nfnetlink_queue nfs nfs_acl nfsd nft_chain_nat nft_compat
nft_connlimit nft_ct nft_dup_ipv4 nft_dup_ipv6 nft_dup_netdev nft_fib nft_fib_inet nft_fib_ipv4 nft_fib_ipv6 nft_fib_netdev nft_flow_offload
nft_fwd_netdev nft_hash nft_limit nft_log nft_masq nft_nat nft_numgen nft_objref nft_queue nft_quota nft_redir nft_reject nft_reject_bridge
nft_reject_inet nft_reject_ipv4 nft_reject_ipv6 nft_socket nft_tproxy nft_xfrm nlmon openvswitch overlay pcbc pcrypt poly1305_generic poly1305_x86_64
ppp_generic pppoe pppox raw_diag rmd160 sch_codel sch_fq sch_hfsc sch_hhf sch_htb sch_ingress sch_pie sch_plug sch_prio sch_sfq sch_tbf
scsi_transport_iscsi seed serpent_avx2 serpent_avx_x86_64 serpent_generic serpent_sse2_x86_64 sit slhc squashfs stp tap tcp_diag tea team tls tun
tunnel4 tunnel6 twofish_avx_x86_64 twofish_common twofish_generic twofish_x86_64 twofish_x86_64_3way udf udp_diag udp_tunnel unix_diag veth virtiofs
vmac vmw_vmci vmw_vsock_virtio_transport_common vmw_vsock_vmci_transport vrf vsock vsock_diag vsock_loopback vxlan wp512 xcbc xfrm6_tunnel
xfrm_interface xt_AUDIT xt_CHECKSUM xt_CLASSIFY xt_CONNSECMARK xt_CT xt_DSCP xt_HL xt_HMARK xt_IDLETIMER xt_LOG xt_NETMAP xt_NFLOG xt_NFQUEUE
xt_RATEEST xt_REDIRECT xt_SECMARK xt_TCPMSS xt_TCPOPTSTRIP xt_TEE xt_TPROXY xt_TRACE xt_addrtype xt_bpf xt_cgroup xt_cluster xt_comment xt_connbytes
xt_connlabel xt_connlimit xt_connmark xt_conntrack xt_cpu xt_devgroup xt_dscp xt_ecn xt_esp xt_hashlimit xt_helper xt_hl xt_iprange xt_ipvs xt_length
xt_limit xt_mac xt_mark xt_multiport xt_osf xt_owner xt_physdev xt_pkttype xt_policy xt_quota xt_rateest xt_realm xt_recent xt_sctp xt_set xt_socket
xt_state xt_statistic xt_string xt_tcpmss xts
'@; rhelkernel = @'
6lowpan atm bluetooth bnep cfg80211 chacha20_generic chacha20_x86_64 cls_matchall cls_rsvp cls_rsvp6 cls_tcindex cmtp cramfs crc8 dh_generic dlci dlm
ecdh_generic fuse gfs2 gigaset hci_uart hidp ib_cm ib_ipoib ieee802154 ieee802154_6lowpan ieee802154_socket intel_qat kernelcapi l2tp_core l2tp_ip
l2tp_ip6 macsec n_gsm n_hdlc nf_flow_table_ipv4 nf_flow_table_ipv6 nf_osf nft_counter oprofile ppp_async ppp_synctty pps_ldisc pptp qrtr rdma_cm
rfcomm rfkill rmd128 rmd256 rmd320 rpcrdma salsa20_generic sch_mqprio_lib seqiv ser_gigaset sha3_generic tgr192 vsockmon xsk_diag xt_dccp
'@; amazonkernel = @'
af_alg algif_aead algif_hash algif_rng algif_skcipher authenc authencesn blake2b_generic bpfilter btrfs cbc cfb chacha_generic chacha_x86_64
cls_cgroup cts curve25519_x86_64 ecb em_ipt erofs essiv exfat gcm keywrap ksocklnd libcfs libchacha libchacha20poly1305 libcurve25519_generic libdes
libpoly1305 lnet lz4 lz4_compress lz4_decompress lz4hc lz4hc_compress mpls_gso netdevsim netfs nf_synproxy_core nfnetlink_acct nfnetlink_osf nft_osf
nft_synproxy nft_tunnel nls_utf8 nsh ntfs3 obdclass ofb psample raid6_pq rds rds_tcp sch_cake sch_cbs sch_choke sch_drr sch_gred sch_mqprio sch_multiq
sch_netem sch_qfq sch_red sch_sfb sch_teql sctp sctp_diag ufs vcan vfio vfio_iommu_type1 vhost vhost_iotlb vhost_net vhost_vsock wireguard xfrm_algo
xfrm_user xor xt_MASQUERADE xt_ipcomp xt_l2tp xt_nfacct xt_time xt_u32 xxhash_generic zstd zstd_compress
'@ }

if ($Part -ceq 'All' -or $Part -ceq 'Kernel') {
    New-TestData 'real-servers-kernel'
    $named = Read-TestNvdFiles $script:data
    $rhelFirst = New-TestKernelList 'rhelkernel' $usual
    $rhelSecond = New-TestKernelList 'rhelkernel' $more
    $amazonFirst = New-TestKernelList 'amazonkernel' $usual

    # (10) test-b だけ、部品の表に無い kernel（WSL のもの）。
    $mixed = [ordered]@{ 'test-a' = $rhelFirst.List; 'test-b' = $place['rhel-0']; 'test-c' = $amazonFirst.List }
    $record = Invoke-TestCollection -Lists (New-TestLists $mixed) -At $began
    $kev = Read-TestKev $script:kept['CISAKEV']['Text']
    $rhel = Read-TestNames @('rhelkernel', 'rhel-0') @()
    $amazon = Read-TestNames @('amazonkernel') @()
    $amazonIdle = Get-TestIdle -Lists @($amazonFirst) -Digit '2' -Files $named -Kev $kev
    $open = Get-TestState $rhel $amazon
    $half = Get-TestState $rhel $amazon $null $amazonIdle
    Assert-TestSame ([string[]]@($half.Told.Keys)) (Get-TestStart $record) '(10) 監視の開始に載ったもの。'
    Assert-TestSame (Get-TestLess $open $half) ([string[]](Get-CWItems $record['Idle'])) '(10) 動くことの無い部品だけなので、知らせていないもの。'
    $line = @((Read-TestText $record 'Start').Split("`n") | Where-Object { $_.StartsWith('サーバーの一覧: ', [StringComparison]::Ordinal) })
    Assert-CWTrue ($line.Count -eq 1 -and $line[0].Contains('RHEL 8 の kernel は、部品を調べられていないので、すべてが対象（test-b: 動いている kernel') -and -not $line[0].Contains('Amazon Linux 2023 の kernel')) ('(10) 監視の開始に、部品で絞っていない製品と、理由がある: ' + $line[0])
    Write-Output ('  ' + $line[0])
    Write-Output ('確かめた: (10) 部品で絞らない: ' + (Get-TestCountText $open.Told ([string[]]@($open.Told.Keys))) + '。Amazon Linux 2023 だけを絞る: ' + (Get-TestCountText $half.Told ([string[]]@($half.Told.Keys))))

    # (11) test-b も、調べられた。
    $both = [ordered]@{ 'test-a' = $rhelFirst.List; 'test-b' = $rhelSecond.List; 'test-c' = $amazonFirst.List }
    $record = Invoke-TestCollection -Lists (New-TestLists $both) -At $began.AddMinutes(10) -Source 'CISAKEV'
    Assert-TestQuiet $record '(11)'
    Assert-CWEqual 0 (Get-CWItems $record['Messages']).Length '(11) 何も届かない。'
    $rhel = Read-TestNames @('rhelkernel') @()
    $rhelIdle = Get-TestIdle -Lists @($rhelFirst, $rhelSecond) -Digit '1' -Files $named -Kev $kev
    $open = Get-TestState $rhel $amazon
    $narrow = Get-TestState $rhel $amazon $rhelIdle $amazonIdle
    $less = Get-TestLess $open $narrow
    Assert-TestSame $less ([string[]](Get-CWItems $record['Idle'])) '(11) 動くことの無い部品だけなので、知らせていないもの。'
    Assert-CWTrue ($less.Length -gt 500 -and @($less | Where-Object { $kev.Contains($_) }).Count -eq 0) '(11) 悪用が確認されたものは、外れない。'
    Write-Output ('確かめた: (11) 部品で絞らない: ' + (Get-TestCountText $open.Told ([string[]]@($open.Told.Keys))) + '。絞った後: ' + (Get-TestCountText $narrow.Told ([string[]]@($narrow.Told.Keys))) + '。外れたもの: ' + (Get-TestCountText $open.Told $less))

    # (12) test-b で、止まっていた部品が動く。止まる。
    $rhelThird = New-TestKernelList 'rhelkernel' ($more + @('mlx5_core'))
    $record = Invoke-TestCollection -Lists (New-TestLists ([ordered]@{ 'test-a' = $rhelFirst.List; 'test-b' = $rhelThird.List; 'test-c' = $amazonFirst.List })) -At $began.AddMinutes(20) -Source 'CISAKEV'
    $wider = Get-TestState $rhel $amazon (Get-TestIdle -Lists @($rhelFirst, $rhelThird) -Digit '1' -Files $named -Kev $kev) $amazonIdle
    $grown = Get-TestGrown $narrow $wider
    Assert-CWTrue ($grown.Length -gt 0) '(12) 部品が動いて、知らせるものが増える（確かめが、意味を持つ）。'
    Assert-TestSame $grown (Get-TestStart $record) '(12) 監視の開始に載ったもの。'
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(12) 出来事は無い。'
    Show-TestText (Read-TestText $record 'Start') 6
    $record = Invoke-TestCollection -Lists (New-TestLists $both) -At $began.AddMinutes(30) -Source 'CISAKEV'
    Assert-TestQuiet $record '(12) 止まると:'
    Assert-CWEqual 0 (Get-CWItems $record['Messages']).Length '(12) 止まると、何も届かない。'
    Write-Output ('確かめた: (12) mlx5_core が動いて、監視の開始に載ったもの ' + $grown.Length + ' 件。止まると、何も届かない')

    # (13) 翌日の、最初の収集。取得元の応答は、どれも前と同じ。
    $record = Invoke-TestCollection -Lists (New-TestLists $both) -At $began.AddDays(1)
    Assert-TestQuiet $record '(13)'
    $text = (Read-TestText $record 'Report').Split("`n")
    $line = [string[]]@($text | Where-Object { $_.StartsWith('kernel の部品が、どのサーバーでも動くことが無いので知らせていないもの: ' + $less.Length + '件', [StringComparison]::Ordinal) })
    Assert-CWEqual 1 $line.Length ('(13) 定期報告に、除いている件数がある: ' + $less.Length)
    Assert-CWEqual 0 @($text | Where-Object { $_.Contains(' の kernel は、') -or $_.Contains(' の kernel で、') }).Count '(13) 部品を調べられているので、そのことは書かない。'
    Write-Output ('確かめた: (13) ' + $line[0])

    # (16) 絞るのをやめる。
    $record = Invoke-TestCollection -Lists (New-TestLists ([ordered]@{})) -At $began.AddDays(1).AddMinutes(10) -Source 'CISAKEV' -Plain
    $grown = Get-TestGrown $narrow (Get-TestState $null $null)
    Assert-TestSame $grown (Get-TestStart $record) '(16) 監視の開始に載ったもの。'
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(16) 出来事は無い。'
    $back = [Collections.Generic.HashSet[string]]::new([string[]]$grown, [StringComparer]::Ordinal)
    Assert-CWEqual 0 @($less | Where-Object { -not $back.Contains($_) }).Count '(16) 動くことの無い部品だけなので除いていたものが、すべて戻る。'
    Write-Output ('確かめた: (16) 絞るのをやめて、監視の開始に載ったもの ' + $grown.Length + ' 件。そのうち、動くことの無い部品だけなので除いていたもの ' + $less.Length + ' 件')

    # (14) 一般の利用者の操作だけで動き出した部品。
    foreach ($name in @('rhelkernel', 'amazonkernel')) {
        $own = (Read-CWServerFile -Path (New-TestKernelList $name $usual).List).Kernel
        $rows = (Read-CWText -Path (Join-Path $ListFolder ($name + '.txt')))
        $here = [string[]]@(($script:started['both'] + ' ' + $script:started[$name]).Split([char[]]" `n", [StringSplitOptions]::RemoveEmptyEntries) | Where-Object { $rows.Contains("`npart`t" + $_ + "`tkernel`t") -or $rows.Contains("`npart`t" + $_ + "`textra`t") })
        Assert-CWTrue ($here.Length -gt 300) ('(14) ' + $name + ': 比べる部品がある: ' + $here.Length)
        Assert-TestSame ([string[]]@()) ([string[]]@($here | Where-Object { -not $own.Parts.Contains($_) })) ('(14) ' + $name + ': 利用者の操作で動き出した部品で、「動くことがある」に入っていないもの。')
        Write-Output ('確かめた: (14) ' + $name + ': 利用者の操作で動き出した部品 ' + $here.Length + ' 個は、どれも「動くことがある」（全部で ' + $own.Parts.Count + ' 個）')
    }
}

if ($Part -ceq 'All' -or $Part -ceq 'Late') {
    # (15) 最初の収集で、NVD につながらない。
    $script:down = $true
    New-TestData 'real-servers-late'
    $script:testNvd = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $rhelFirst = New-TestKernelList 'rhelkernel' $usual
    $rhelSecond = New-TestKernelList 'rhelkernel' $more
    $amazonFirst = New-TestKernelList 'amazonkernel' $usual
    $both = [ordered]@{ 'test-a' = $rhelFirst.List; 'test-b' = $rhelSecond.List; 'test-c' = $amazonFirst.List }
    $rhel = Read-TestNames @('rhelkernel') @()
    $amazon = Read-TestNames @('amazonkernel') @()
    $record = Invoke-TestCollection -Lists (New-TestLists $both) -At $began
    Assert-CWEqual 2 $script:result.ExitCode '(15) NVD を読めないので、終了コードは 2。'
    $before = Get-TestState $rhel $amazon
    Assert-TestSame ([string[]]@($before.Told.Keys)) (Get-TestStart $record) '(15) NVD を読めない回に、監視の開始に載ったもの。'
    Assert-CWEqual 0 (Get-CWItems $record['Idle']).Length '(15) NVD を読めない回は、部品では絞らない。'

    # つながるようになった。初めて読めた回なので、収集は、すべての CVE を、年ごとのファイルから取る（約260 MB）。
    $script:down = $false
    $script:testQuiet = $true
    $record = Invoke-TestCollection -Lists (New-TestLists $both) -At $began.AddHours(3)
    Read-TestNvd $script:data
    $kev = Read-TestKev $script:kept['CISAKEV']['Text']
    $named = Read-TestNvdFiles $script:data
    $after = Get-TestState $rhel $amazon (Get-TestIdle -Lists @($rhelFirst, $rhelSecond) -Digit '1' -Files $named -Kev $kev) (Get-TestIdle -Lists @($amazonFirst) -Digit '2' -Files $named -Kev $kev)
    Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(15) 読めた回に、出来事は無い。'
    Assert-TestSame (Get-TestLess (Get-TestState $rhel $amazon) $after) ([string[]](Get-CWItems $record['Idle'])) '(15) 読めた回に、動くことの無い部品だけなので、知らせていないもの。'
    $gone = Get-TestLess $before $after
    Assert-CWTrue ($gone.Length -gt 100) ('(15) 前に載せたものが外れる（確かめが、意味を持つ）: ' + $gone.Length)
    $shown = [Collections.Generic.HashSet[string]]::new((Get-TestStart $record), [StringComparer]::Ordinal)
    Assert-TestSame ([string[]]@()) ([string[]]@($shown | Where-Object { -not $after.Told.ContainsKey($_) })) '(15) 読めた回に、監視の開始に載ったもののうち、外れたもの。'
    $heavier = [string[]]@($after.Told.Keys | Where-Object { -not $before.Told.ContainsKey($_) -or ($before.Told[$_] -ceq 'Important' -and $after.Told[$_] -cne 'Important') })
    Assert-CWTrue ($heavier.Length -gt 0) '(15) NVD のスコアで、初めて当たったか、重くなったものがある（確かめが、意味を持つ）。'
    Assert-TestSame ([string[]]@()) ([string[]]@($heavier | Where-Object { -not $shown.Contains($_) })) '(15) NVD のスコアで、初めて当たったか、重くなったもののうち、監視の開始に載っていないもの。'
    Write-Output ('確かめた: (15) NVD を読めない回: ' + (Get-TestCountText $before.Told ([string[]]@($before.Told.Keys))) + '。読めた回: ' + (Get-TestCountText $after.Told ([string[]]@($after.Told.Keys))) + '。外れた ' + $gone.Length + ' 件は、1件ずつは知らせない')
}

if ($Part -ceq 'All' -or $Part -ceq 'Trouble') {
    New-TestData 'real-servers-trouble'
    if ($OldAlas) { $script:past['AmazonLinux2023'] = $OldAlas }
    $record = Invoke-TestCollection -Lists (New-TestLists $with.Files) -At $began
    $script:past = @{}
    $wasNarrow = Get-TestState $with.Rhel $with.Amazon
    $first = Get-CWListText $record['Servers']

    # (6) 使えない一覧。本物の一覧のファイルを、置かない、途中で切る、ほかの OS のものと取り違える。
    $good = Read-CWText -Path $place['rhel-1']
    $cases = @(
        @('ファイルが無い', $null), @('最後の行が', $good.Substring(0, [int]($good.Length / 2))), @('OS が Amazon Linux 2023', (Read-CWText -Path $place['amazon-1']))
    )
    $minute = 0
    foreach ($case in $cases) {
        $folder = New-TestLists ([ordered]@{ 'test-a' = $place['rhel-0']; 'test-c' = $place['amazon-1'] })
        if ($null -ne $case[1]) { Write-CWNewFile -Path (Join-Path $folder 'test-b.txt') -Text $case[1] }
        $minute += 10
        $record = Invoke-TestCollection -Lists $folder -At $began.AddMinutes($minute) -Source 'CISAKEV'
        $label = '(6) ' + $case[0] + ':'
        Assert-TestQuiet $record $label
        Assert-CWEqual $first (Get-CWListText $record['Servers']) ($label + ' 前の一覧で続ける。')
        $raised = Get-TestProblems $record 'ListProblem' 'Raised'
        Assert-CWEqual 1 $raised.Length ($label + ' 1つの製品の問題だけを知らせる。')
        Assert-CWTrue ([string]$raised[0]['Subject'] -ceq 'RHEL 8' -and [bool]$raised[0]['Continues'] -and ([string]$raised[0]['Detail']).Contains('test-b.txt: ' + $case[0])) ($label + ' 理由: ' + $raised[0].Detail)
        Assert-CWEqual 0 (Get-TestProblems $record 'ListProblem' 'Resolved').Length ($label + ' 理由が変わっただけでは、復旧を知らせない。')
        Assert-CWEqual 2 $script:result.ExitCode ($label + ' 終了コードは 2。')
        Show-TestText (Read-TestText $record 'Problem') 3
    }
    $record = Invoke-TestCollection -Lists (New-TestLists $with.Files) -At $began.AddMinutes(40) -Source 'CISAKEV'
    Assert-TestQuiet $record '(6) 復旧:'
    Assert-CWEqual 1 (Get-TestProblems $record 'ListProblem' 'Resolved').Length '(6) すべて使えると、復旧を知らせる。'
    Show-TestText (Read-TestText $record 'Problem') 2
    Write-Output '確かめた: (6) 使えない一覧の間は、前の一覧で続ける'

    # (7) 翌日の、最初の収集。ALAS は、前の一覧から、今の一覧に替わる。
    $record = Invoke-TestCollection -Lists (New-TestLists $with.Files) -At $began.AddDays(1)
    $nowNarrow = Get-TestState $with.Rhel $with.Amazon
    $events = Get-CWItems $record['Events']
    foreach ($event in $events) { Assert-CWTrue ($nowNarrow.Told.ContainsKey([string]$event['Key']) -or $wasNarrow.Told.ContainsKey([string]$event['Key'])) ('(7) 出来事は、入っているパッケージのもの: ' + $event.Key) }
    $text = Read-TestText $record 'Report'
    $line = @($text.Split("`n") | Where-Object { $_.StartsWith('サーバーの一覧: ', [StringComparison]::Ordinal) })
    Assert-CWEqual 1 $line.Count '(7) 定期報告に、サーバーの一覧の行がある。'
    $taken = [DateTimeOffset]::Parse([regex]::Match((Read-CWText -Path $place['rhel-0']), '# end (\S+)').Groups[1].Value)
    foreach ($product in @('RHEL 8', 'Amazon Linux 2023')) {
        Assert-CWTrue ($line[0].Contains($product + ' は ' + $taken.ToLocalTime().ToString('yyyy-MM-dd') + ' の時点')) ('(7) ' + $product + ' の一覧の時点: ' + $line[0])
    }
    Write-Output ('  ' + $line[0])
    $line = @($text.Split("`n") | Where-Object { $_.StartsWith('コンテナーか Flatpak の分で', [StringComparison]::Ordinal) })
    Assert-CWTrue ($line.Count -eq 1 -and $line[0].EndsWith(': ' + (Get-CWItems $record['Unused']).Length + '件')) '(7) 定期報告に、コンテナーか Flatpak の分の件数がある。'
    Write-Output ('  ' + $line[0])
    if ($OldAlas) {
        Assert-CWTrue ($events.Length -gt 0) '(7) ALAS の一覧が替わって、出来事がある（確かめが、意味を持つ）。'
        Write-Output ('確かめた: (7) 出来事 ' + $events.Length + ' 件は、どれも、入っているパッケージのもの')
    }
    else { Write-Output '確かめていない: (7) 出来事が、入っているパッケージのものだけか（前の ALAS の RSS を、-OldAlas で渡すと確かめる）' }

    # (8) 取り直さないまま70日がたった、最初の収集。
    $record = Invoke-TestCollection -Lists (New-TestLists $with.Files) -At $taken.AddDays(70)
    Assert-TestQuiet $record '(8) 古い一覧:'
    Assert-CWEqual 0 (Get-TestProblems $record 'ListProblem' 'Raised').Length '(8) 一覧の問題を知らせない。'
    Assert-CWTrue (Test-CWKey $record['Servers'] 'RHEL 8') '(8) 絞り込みは続ける。'
    $line = @((Read-TestText $record 'Report').Split("`n") | Where-Object { $_.StartsWith('サーバーの一覧: ', [StringComparison]::Ordinal) })
    Assert-CWTrue ($line.Count -eq 1 -and $line[0].Contains('RHEL 8 は ' + $taken.ToLocalTime().ToString('yyyy-MM-dd') + ' の時点')) '(8) 定期報告に、一覧の時点がある。'
    Assert-CWEqual 0 @($record['Messages'] | Where-Object { ([string]$_['Text']).Contains('一覧が古い') }).Count '(8) 一覧が古いとは知らせない。'
    Write-Output '確かめた: (8) 70日前の一覧でも、知らせずに続け、定期報告に時点だけを書く'
}
Write-Output ('合格 Test-RealServers（確かめた部分は ' + $Part + ' で、使った版は ' + $PSVersionTable.PSVersion + '）')
