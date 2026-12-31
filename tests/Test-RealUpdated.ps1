#Requires -Version 5.1
# 更新済みの判定の、実際のデータでのテスト（docs/design.md 5.5、7.4 の決まり）。サーバーの一覧は、tests\Test-RealInstalledList.ps1 が、
# 公開コンテナーの中で、サーバーで動かすスクリプトそのもので取ったものを使う（-ListFolder に、その wsl のフォルダー。渡さなければ、
# いちばん新しいもの）。最新のコンテナー、古いコンテナー、その一部だけを更新したものがある。無ければ、確かめずに失敗にする。
# 「最新」と「古い」の一覧（番号 0）は、起動の時刻を、一覧を取った時刻に変えて使う。コンテナーは、たった今パッケージを入れた
# ばかりで、そのままだと、どれも「再起動が要る」になるため。(5) の一覧は、変えない。
#   (1) 版の比べ方が、本物の rpm の答えと同じ。
#   (2) Amazon Linux 2023 の勧告ごとの答えが、dnf の答え（入っている修正と、入っていない修正）と合う。dnf が入っていないと言う
#       ものを、更新済みとしない。
#   (3) 監視の開始に載るものが、別に数えたもの（dnf の答えで更新済みを除いたもの）と同じ。更新済みの件数も同じ。
#   (4) 古いサーバーが加わると、更新済みでなくなったものだけが、監視の開始として届く。最新に戻すと、何も届かない。
#   (5) 更新の後に再起動していないパッケージは、「再起動が要る」と書いて知らせる。更新が要るものと、分けて書く。
#   (6) 動いている kernel が古ければ「再起動が要る」、分からなければ更新済みにしない。コンテナーの中では kernel が動かないので、
#       本物の kernel のパッケージの行に、動いている版だけを、テストが当てはめる。再起動は、起こしていない。
#       Amazon Linux 2023 の kernel は、2025年7月に、エポックが 0 から 1 に変わった。その前の勧告も、更新済みと分かる。
#   (7) 定期報告に、更新済みなので知らせていないものの数が出る。
# RHEL 8 の答え合わせ（Red Hat の OVAL）は、docs/design.md 15章の実験 AQ にある。
#   動かし方: tests\Test-RealUpdated.ps1 -Online
param([switch]$Online, [string]$ListFolder)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealUpdated（実際の取得元につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')

$made = @(Get-ChildItem -Path (Join-Path ([IO.Path]::GetTempPath()) 'CriticalWatchTests\*-real-installed-*\wsl\amazonold-1.open') -File | Sort-Object LastWriteTime -Descending | ForEach-Object { $_.DirectoryName })
if (-not $ListFolder -and $made.Count -gt 0) { $ListFolder = $made[0] }
Assert-CWTrue ([bool]$ListFolder) '本物の一覧がある（無ければ、tests\Test-RealInstalledList.ps1 -Online を先に動かす）。'

$script:kept = @{}
$fetch = {
    param($Request)
    # 一度受け取った応答は、同じテストの間、使い回す。比べる相手が変わらないようにするため。
    if ($null -ne $Request['Urls']) { return (Invoke-CWHttpGetMany -Urls $Request['Urls']) }
    $quiet = Get-TestNvdResponse ([string]$Request['Url'])
    if ($null -ne $quiet) { return $quiet }
    $url = [string]$Request['Url']
    if (-not $script:kept.ContainsKey($url)) { $script:kept[$url] = Invoke-CWHttpGet -Url $url -LimitSeconds ([double]$Request['LimitSeconds']) -KeepGzip:([bool]$Request['KeepGzip']) -Packed:([bool]$Request['Packed']) }
    elseif ($Request['IfModifiedSince'] -and [string]$Request['IfModifiedSince'] -ceq [string]$script:kept[$url]['LastModified']) { return @{ Status = 304; LastModified = $null; ETag = $null } }
    return $script:kept[$url]
}

function Invoke-TestCollection([Collections.IDictionary]$Files, [int]$Minute, [string]$Source = 'CISAKEV') {
    # サーバーの一覧（サーバーの名前 -> 一覧の文）を置いて収集し、その判定の記録を返す。
    $script:step++
    $folder = Join-Path $script:root ('lists-' + $script:step)
    [void][IO.Directory]::CreateDirectory($folder)
    $servers = @{ 'RHEL 8' = @(); 'Amazon Linux 2023' = @() }
    foreach ($name in $Files.Keys) {
        Write-CWNewFile -Path (Join-Path $folder ($name + '.txt')) -Text $Files[$name]
        if ($name -like 'rhel*') { $servers['RHEL 8'] += $name } else { $servers['Amazon Linux 2023'] += $name }
    }
    $products = @(foreach ($name in @('RHEL 8', 'Amazon Linux 2023')) { [ordered]@{ Name = $name; Servers = $servers[$name] } })
    $path = Join-Path $script:root ('settings-' + $script:step + '.json')
    Write-CWNewFile -Path $path -Text (ConvertTo-CWJson ([ordered]@{ Products = $products; Software = @(); ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true } }))
    $script:offset = $began.AddMinutes($Minute) - [DateTimeOffset]::UtcNow
    $script:result = Invoke-CWCollection -DataDirectory $script:data -SettingsPath $path -ListDirectory $folder -Source $Source -Fetch $fetch -Clock { [DateTimeOffset]::UtcNow + $script:offset } -Echo
    return (Read-CWJsonFile -Path (Join-Path $script:data ('judgements\' + $script:result.JudgementId + '.json'))).Value
}

function Read-TestAdvisories([string]$Name, [string]$Kind) {
    # dnf が答えた、修正の入っている勧告（done）か、入っていない勧告（open）の ID。
    $found = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($line in (Read-CWText -Path (Join-Path $ListFolder ($Name + '.' + $Kind))).Split("`n")) { if ($line -cmatch '^(ALAS2023\S*)\s') { [void]$found.Add($Matches[1]) } }
    return , $found
}

function Read-TestAmazonNames([string[]]$Lists) {
    # dnf が数えた、入っているパッケージと、元のパッケージの名前。
    $found = [Collections.Generic.List[string]]::new()
    foreach ($list in $Lists) { foreach ($line in (Read-CWText -Path (Join-Path $ListFolder ($list + '.dnf'))).Split("`n")) { if ($line) { $found.Add($line.Split('|')[0]); $found.Add($line.Split('|')[1]) } } }
    return (New-TestInstalled $found.ToArray())
}

function Get-TestAmazon([string[]]$Lists) {
    # Amazon Linux 2023 で、知らせるもの（キー -> Critical、Important、Kev）と、更新済みのもの。dnf の答えから、テストが数える。
    $installed = Read-TestAmazonNames $Lists
    $alas = Read-TestSite $script:data 'AmazonLinux2023'
    $found = Join-TestVex (Read-TestRecords $alas $installed) $script:data $installed
    $kev = Read-TestKev $script:kept[$script:CWKevUrl]['Text']
    $told = Get-TestExpected -Products ([ordered]@{ 'Amazon Linux 2023' = $found }) -Kev $kev -Wide @('Amazon Linux 2023')
    $waiting = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($list in $Lists) { $waiting.UnionWith((Read-TestAdvisories $list 'open')) }
    $sets = @(foreach ($list in $Lists) { , (Read-TestAdvisories $list 'done') })
    $vex = (Read-TestSite $script:data 'AmazonLinuxVEX')['Records']
    $done = [Collections.Generic.List[string]]::new()
    foreach ($key in @($told.Keys)) {
        $left = 0
        if ($alas['Records'].ContainsKey($key)) {
            foreach ($row in $alas['Records'][$key]['Rows']) {
                if ((Get-TestKind $installed ([string]$row['Item'])) -ceq 'Absent') { continue }
                $id = [regex]::Match([string]$row['Scope'], 'ALAS2023\S*$').Value
                # どのサーバーでも、入っていない修正に無く、どれかのサーバーで、入っている修正にある。
                if ($waiting.Contains($id) -or @($sets | Where-Object { $_.Contains($id) }).Count -eq 0) { $left++ }
            }
        }
        if ($vex.ContainsKey($key)) { foreach ($row in $vex[$key]['Rows']) { if ($row['Status'] -cne 'NotAffected' -and (Get-TestKind $installed ([string]$row['Item'])) -cne 'Absent') { $left++ } } }
        if ($left -eq 0) { $done.Add($key); [void]$told.Remove($key) }
    }
    return @{ Told = $told; Done = $done.ToArray() }
}

function Get-TestItems($Record, [string]$Product) {
    # 監視の開始に載ったもののうち、その製品で条件に当たるもの。
    $found = [ordered]@{}
    if ($null -ne $Record['Start']) { foreach ($item in (Get-CWItems $Record['Start']['Items'])) { if ((Test-CWKey $item['Products'] $Product) -and [bool]$item['Products'][$Product]['Problem']) { $found[[string]$item['Key']] = $item } } }
    return $found
}

function Show-TestText($Record, [string]$Kind, [string]$Like, [int]$Count) {
    # 文面の実物。
    foreach ($message in (Get-CWItems $Record['Messages'])) {
        if ([string]$message['Kind'] -cne $Kind) { continue }
        foreach ($block in (ConvertFrom-CWJson -Text ([string]$message['Text']))['attachments'][0]['content']['body']) {
            if (-not $block.ContainsKey('inlines')) { continue }
            $line = [string]$block['inlines'][0]['text']
            if ($Count -gt 0 -and $line -like $Like) { $Count--; if ($line.Length -gt 260) { $line = $line.Substring(0, 260) + '（略）' }; Write-Output ('  文面: ' + $line) }
        }
    }
}

# (1) 版の比べ方。
$count = 0
foreach ($path in [IO.Directory]::GetFiles($ListFolder, '*.cmp')) {
    foreach ($line in (Read-CWText -Path $path).Split("`n")) {
        if (-not $line) { continue }
        $parts = $line.Split(' ')
        Assert-CWEqual ([int]$parts[2]) (Compare-CWRpmText -A $parts[0] -B $parts[1]) ('(1) ' + $parts[0] + ' と ' + $parts[1])
        $count++
    }
}
Assert-CWTrue ($count -ge 10000) '(1) 本物の版の組が、1万以上ある。'
Write-Output ('確かめた: (1) 本物の rpm と比べた版の組 ' + $count)

$text = @{}
foreach ($name in @('rhel-0', 'rhelold-0', 'rhelold-1', 'amazon-0', 'amazonold-0', 'amazonold-1')) { $text[$name] = Read-CWText -Path (Join-Path $ListFolder ($name + '.txt')) }
foreach ($name in @($text.Keys)) {
    if ($name -notlike '*-0') { continue }
    $taken = [DateTimeOffset]::Parse([regex]::Match($text[$name], '# end (\S+)').Groups[1].Value)
    $text[$name] = [regex]::Replace($text[$name], 'boot=\d+', ('boot=' + ($taken.ToUnixTimeSeconds() + 1)))
}
$began = [DateTimeOffset]::UtcNow
$script:step = 0
$script:root = New-CWTestFolder 'real-updated'
$script:data = Join-Path $script:root 'data'
Copy-TestNvd $data
Copy-TestVex $data
Read-TestNvd $data
Write-Output ('記録の場所: ' + $script:root)

# (3) 最新のサーバーだけ。
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'amazon-a' = $text['amazon-0'] }) 0 ''
$new = Get-TestAmazon @('amazon-0')
$items = Get-TestItems $record 'Amazon Linux 2023'
Assert-TestSame ([string[]]@($new.Told.Keys)) ([string[]]@($items.Keys)) '(3) Amazon Linux 2023 の、監視の開始に載ったもの。'
$rhelShown = Get-TestItems $record 'RHEL 8'
$updated = (Get-CWItems $record['Updated']).Length
Write-Output ('確かめた: (3) Amazon Linux 2023 で知らせるもの ' + $items.Count + ' 件、更新済み ' + $new.Done.Length + ' 件。RHEL 8 で知らせるもの ' + $rhelShown.Count + ' 件。2つを合わせた更新済み ' + $updated + ' 件')
$lost = @($new.Done | Where-Object { (Get-CWItems $record['Updated']) -cnotcontains $_ -and -not $rhelShown.Contains($_) })
Assert-CWEqual 0 $lost.Count ('(3) 更新済みのものは、記録に残るか、RHEL 8 の分として知らせる: ' + ($lost -join '、'))
Show-TestText $record 'Start' '*' 6

# (2) 勧告ごと。
$alas = (Read-TestSite $data 'AmazonLinux2023')['Records']
foreach ($name in @('amazon-0', 'amazonold-0', 'amazonold-1')) {
    $folder = Join-Path $root ('one-' + $name)
    [void][IO.Directory]::CreateDirectory($folder)
    Write-CWNewFile -Path (Join-Path $folder 'one.txt') -Text $text[$name]
    $read = Read-CWServerLists -Settings ([ordered]@{ Products = @([ordered]@{ Name = 'Amazon Linux 2023'; Servers = @('one') }) }) -Directory $folder -Previous $null
    $table = New-CWUpdateTable $read.Lists['Amazon Linux 2023']
    $done = Read-TestAdvisories $name 'done'
    $open = Read-TestAdvisories $name 'open'
    $counts = @{ Done = 0; Waiting = 0; Old = 0; Unsure = 0 }
    $unsure = [Collections.Generic.List[string]]::new()
    foreach ($id in $alas.Keys) {
        if ($id -notlike 'ALAS*' -or (-not $done.Contains($id) -and -not $open.Contains($id))) { continue }
        $row = $alas[$id]['Rows'][0]
        $state = -1
        if (([string]$row['Scope']).Contains('、')) { $state = Get-CWUpdateState -Table $table -Item ([string]$row['Item']) -Text ([string]$row['Scope']).Split([char]'、')[0] }
        if ($open.Contains($id)) { Assert-CWEqual -1 $state ('(2) ' + $name + ': dnf が、入っていないと言う勧告を、更新済みとしない: ' + $id); $counts.Old++; continue }
        if ($state -eq 0) { $counts.Done++ } elseif ($state -gt 0) { $counts.Waiting++ } else { $counts.Unsure++; $unsure.Add($id + ' ' + $row['Item']) }
    }
    Assert-CWTrue ($counts.Unsure * 20 -le $counts.Done + $counts.Waiting) ('(2) ' + $name + ': dnf が入っていると言う勧告の、95% 以上を、更新済みか、再起動が要ると言える。言えないもの: ' + ($unsure.ToArray() -join '、'))
    Write-Output ('確かめた: (2) ' + $name + ' の勧告: 更新済み ' + $counts.Done + '、再起動が要る ' + $counts.Waiting + '、古い ' + $counts.Old + '、確かめられないので知らせる ' + $counts.Unsure + '（' + (($unsure.ToArray() | Select-Object -First 5) -join '、') + '）')
}

# (4) 古いサーバーが加わる。
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'rhel-b' = $text['rhelold-0']; 'amazon-a' = $text['amazon-0']; 'amazon-b' = $text['amazonold-0'] }) 10
$both = Get-TestAmazon @('amazon-0', 'amazonold-0')
$items = Get-TestItems $record 'Amazon Linux 2023'
$wanted = @($both.Told.Keys | Where-Object { -not $new.Told.ContainsKey($_) })
Assert-CWTrue ($wanted.Count -gt 0) '(4) 古いサーバーで、知らせるものが増える（確かめが、意味を持つ）。'
Assert-CWEqual 0 @($wanted | Where-Object { -not $items.Contains($_) }).Count '(4) 更新済みでなくなったものが、すべて監視の開始に載る。'
Assert-CWEqual 0 @($items.Keys | Where-Object { -not $both.Told.ContainsKey($_) }).Count '(4) 更新済みのままのものは、載らない。'
Assert-CWEqual 0 (Get-CWItems $record['Events']).Length '(4) 出来事は無い。'
$rhelShown = Get-TestItems $record 'RHEL 8'
$updated = (Get-CWItems $record['Updated']).Length
Write-Output ('確かめた: (4) 古いサーバーが加わって、監視の開始に載った Amazon Linux 2023 のもの ' + $items.Count + ' 件、RHEL 8 のもの ' + $rhelShown.Count + ' 件。更新済み ' + $updated + ' 件')
Show-TestText $record 'Start' '*' 5
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'amazon-a' = $text['amazon-0'] }) 20
Assert-CWEqual 0 ((Get-CWItems $record['Events']).Length + (Get-CWItems $record['Messages']).Length) '(4) 最新に戻すと、何も届かない。'

# (5) 古いコンテナーで、openssl だけを更新した。起動の時刻は、更新より前。
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'rhel-b' = $text['rhelold-1']; 'amazon-a' = $text['amazon-0']; 'amazon-b' = $text['amazonold-1'] }) 30
foreach ($product in @('RHEL 8', 'Amazon Linux 2023')) {
    $states = @{ Restart = 0; Other = 0 }
    foreach ($item in (Get-TestItems $record $product).Values) {
        foreach ($fix in (Get-CWItems $item['Products'][$product]['Fixes'])) {
            if ([string]$fix['Item'] -ceq 'openssl') { Assert-CWEqual 1 ([int]$fix['Restart']) ('(5) ' + $product + ' の openssl は、再起動が要るサーバーが1台: ' + $item.Key); $states.Restart++ }
            elseif ([int]$fix['Restart'] -eq 0) { $states.Other++ }
        }
    }
    Assert-CWTrue ($states.Restart -gt 0 -and $states.Other -gt 0) ('(5) ' + $product + ' に、再起動が要るものと、更新が要るものが、両方ある。')
    Write-Output ('確かめた: (5) ' + $product + ' の修正版: 再起動が要る ' + $states.Restart + '、更新が要る ' + $states.Other)
}
Show-TestText $record 'Start' '*再起動*' 6
foreach ($name in @('openssl（RHEL 8）', 'openssl（Amazon Linux 2023）')) { Assert-CWTrue ((Get-CWItems $record['Restart']) -ccontains $name) ('(5) 再起動が要るものに、記録される: ' + $name) }
# 既に知らせたものも、再起動が済むまで、毎日の定期報告に出る。
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'rhel-b' = $text['rhelold-1']; 'amazon-a' = $text['amazon-0']; 'amazon-b' = $text['amazonold-1'] }) 1440 ''
Assert-CWEqual 1 @($record['Messages'] | Where-Object { [string]$_['Kind'] -ceq 'Report' -and ([string]$_['Text']).Contains('再起動が要るもの: ') }).Count '(5) 翌日の定期報告に、再起動が要るものがある。'
Show-TestText $record 'Report' '再起動が要るもの*' 1

# (6) 動いている kernel の版。
$release = '4.18.0-553.el8_10'
$row = "kernel-core`t0`t$release`tx86_64`tkernel-$release.src.rpm`t(none)`t1700000000`tThe Linux kernel"
$older = $row.Replace($release, '4.18.0-513.5.1.el8_9')
foreach ($case in @(@('4.18.0-553.el8_10.x86_64', 0), @('4.18.0-513.5.1.el8_9.x86_64', 1), @('5.14.0-1.el9.x86_64', -1), @('4.18.0-553.el8_10.x86_64+debug', -1))) {
    $folder = Join-Path $root ('kernel-' + $case[0])
    [void][IO.Directory]::CreateDirectory($folder)
    $count = [int][regex]::Match($text['rhel-0'], 'lines=(\d+)').Groups[1].Value + 2
    $changed = $text['rhel-0'].Replace("`n# software`n", ("`n" + $older + "`n" + $row + "`n# software`n"))
    $changed = [regex]::Replace($changed, 'kernel=\S+ lines=\d+', ('kernel=' + $case[0] + ' lines=' + $count))
    Write-CWNewFile -Path (Join-Path $folder 'one.txt') -Text $changed
    $read = Read-CWServerLists -Settings ([ordered]@{ Products = @([ordered]@{ Name = 'RHEL 8'; Servers = @('one') }) }) -Directory $folder -Previous $null
    Assert-CWEqual 0 $read.Problems.Length '(6) 一覧を読める。'
    $table = New-CWUpdateTable $read.Lists['RHEL 8']
    Assert-CWEqual $case[1] (Get-CWUpdateState -Table $table -Item 'kernel' -Text 'kernel-0:4.18.0-553.el8_10') ('(6) 動いている kernel が ' + $case[0] + ' のとき。')
    Assert-CWEqual -1 (Get-CWUpdateState -Table $table -Item 'kernel' -Text 'kernel-0:4.18.0-553.5.1.el8_10') '(6) 入っている kernel より新しい修正版。'
}
Write-Output '確かめた: (6) 動いている kernel が新しい、古い、分からないとき'
# 入っているのは、2023.9.20251208 の kernel。動いているのは、同じ版か、エポックが 0 のときの版（ALAS2023-2025-1037 のもの）。
$release = '6.1.158-180.294.amzn2023'
$row = "kernel`t1`t$release`tx86_64`tkernel-$release.src.rpm`t(none)`t1700000000`tThe Linux kernel"
foreach ($running in @($release, '6.1.141-155.222.amzn2023')) {
    $folder = Join-Path $root ('epoch-' + $running)
    [void][IO.Directory]::CreateDirectory($folder)
    $count = [int][regex]::Match($text['amazon-0'], 'lines=(\d+)').Groups[1].Value + 2
    $changed = $text['amazon-0'].Replace("`n# software`n", ("`n" + $row + "`n" + $row.Replace($release, $running).Replace("`t1`t", "`t0`t") + "`n# software`n"))
    if ($running -ceq $release) { $count--; $changed = $text['amazon-0'].Replace("`n# software`n", ("`n" + $row + "`n# software`n")) }
    $changed = [regex]::Replace($changed, 'kernel=\S+ lines=\d+', ('kernel=' + $running + '.x86_64 lines=' + $count))
    Write-CWNewFile -Path (Join-Path $folder 'one.txt') -Text $changed
    $read = Read-CWServerLists -Settings ([ordered]@{ Products = @([ordered]@{ Name = 'Amazon Linux 2023'; Servers = @('one') }) }) -Directory $folder -Previous $null
    Assert-CWEqual 0 $read.Problems.Length '(6) 一覧を読める。'
    $table = New-CWUpdateTable $read.Lists['Amazon Linux 2023']
    $counts = @{ Before = 0; After = 0 }
    foreach ($id in $alas.Keys) {
        $line = [regex]::Match([string]$alas[$id]['Rows'][0]['Scope'], '^kernel-([01]):(6\.1\.[0-9]+)-([^、]+)、')
        if ($id -notlike 'ALAS*' -or -not $line.Success) { continue }
        # この版の番号は、3つ目の数だけで、順に並ぶ。
        $third = [int]$line.Groups[2].Value.Split('.')[2]
        $wanted = 0
        if ($third -gt 158) { $wanted = -1 } elseif ($third -gt [int]$running.Split('.')[2].Split('-')[0]) { $wanted = 1 }
        if ($third -eq 158) { continue }
        if ($line.Groups[1].Value -ceq '0') { $counts.Before++ } else { $counts.After++ }
        Assert-CWEqual $wanted (Get-CWUpdateState -Table $table -Item 'kernel' -Text ([string]$alas[$id]['Rows'][0]['Scope']).Split([char]'、')[0]) ('(6) 動いている kernel が ' + $running + ' のときの、' + $id + ' ' + $line.Value)
    }
    Assert-CWTrue ($counts.Before -gt 0 -and $counts.After -gt 0) '(6) エポックが変わる前と後の勧告が、両方ある。'
    Write-Output ('確かめた: (6) 動いている kernel が ' + $running + ' のとき、エポックが変わる前の勧告 ' + $counts.Before + ' 件と、後の勧告 ' + $counts.After + ' 件')
}

# (7) 2日後の定期報告。再起動が要るものは、もう無い。
$record = Invoke-TestCollection ([ordered]@{ 'rhel-a' = $text['rhel-0']; 'amazon-a' = $text['amazon-0'] }) 2880 ''
Assert-CWEqual 0 @($record['Messages'] | Where-Object { ([string]$_['Text']).Contains('再起動が要るもの: ') }).Count '(7) 再起動が要るものの行は、無くなる。'
$line = '更新済みなので知らせていないもの: ' + (Get-CWItems $record['Updated']).Length + '件'
Assert-CWEqual 1 @($record['Messages'] | Where-Object { [string]$_['Kind'] -ceq 'Report' -and ([string]$_['Text']).Contains($line) }).Count ('(7) 定期報告に、更新済みの数がある: ' + $line)
Assert-CWTrue ((Get-CWItems $record['Updated']).Length -gt 0) '(7) 更新済みのものがある。'
Show-TestText $record 'Report' '更新済み*' 1
Write-Output ('合格 Test-RealUpdated（使った版は ' + $PSVersionTable.PSVersion + '）')
