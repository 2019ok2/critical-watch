#Requires -Version 5.1
# サーバーに入っているものの一覧を、Excel で見られる表（CSV）にするファイルです。
#
# 人が、何が入っているかを見るためと、設定に書く名前を選ぶために使います。選ぶのは、知らせから除く名前（設定の
# Except）と、個別に入れたソフトの名前（設定の Software）です（設計書 7.3）。
# 人が手で動かします。その前に、次の2つを済ませておきます（README）。
# 1. すべてのサーバーで、docs\server-list.md の命令を動かします。サーバーごとに <サーバーの名前>.txt
#    ができるので、output\サーバーの一覧 に置きます。
# 2. 収集を1回は動かします。公開元（Red Hat や AWS）が使う名前と脆弱性の件数を、
#    収集が残した調査の記録から読むためです。
# このフォルダーで、次のように入力します。1分ほどかかります。
# 例: powershell -NoProfile -File .\New-InstalledList.ps1
#
# 動かすと、output\標準ソフト一覧 に、OS ごとに2つか3つの表ができます。
# - 導入済みパッケージ: 入っているパッケージ。版、入っているサーバー、関係する CVE の数などを書く
# - 入っていない名前: 公開元が使う名前のうち、入っていると分からなかったもの
# - 個別に入れたソフト: OS の配布元ではない所から入れたもの。1つも無ければ作らない
# サーバーにも取得元にもつなぎません。
#
# 使えないファイルが1つでもあれば、表を1つも作らずに終わります。足りない一覧から作ると、
# 入っているものを「入っていない」と示してしまうためです。
# 収集は、この表を使いません。設定の Servers に書いたサーバーの一覧を、同じ部品
# （src\InstalledList.ps1）で直接読みます。
#
# 終わるときに、結果を番号で返します（終了コード）。
#   0: 表を作った。
#   2: 作れなかった。理由を画面に出す。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.4 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param(
    # サーバーの一覧（<サーバーの名前>.txt）を集めたフォルダー。
    [string]$ListDirectory = (Join-Path $PSScriptRoot 'output\サーバーの一覧'),
    # 収集の記録があるフォルダー（設計書 7.2）。
    [string]$DataDirectory = (Join-Path $PSScriptRoot 'records'),
    # 表（CSV）を作るフォルダー。
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'output\標準ソフト一覧')
)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $PSScriptRoot 'src\Load.ps1')

# 公開元が使う名前が見つからなかったパッケージで、「公開元の名前」の欄に入れる文です。
$noVendorName = '（公開元の記録に無い）'
# 画面に出す時刻の形です。例: 2027-01-04 10:05
$timeFormat = 'yyyy-MM-dd HH:mm'

function Read-VendorNames {
    # 1つの OS について、公開元が脆弱性の情報に書いているパッケージの名前を集め、名前ごとに件数を数えます。
    #
    # 件数は、収集と同じ部品（src\Judge.ps1）で数えます。「監視の開始」の知らせに出る件数と、
    # 数え方をそろえるためです（設計書 7.4）。設定の Except（除く名前）は、無いものとして数えます。
    # 「影響なし」と書かれているだけの名前は、集めません。
    #
    # 受け取る値
    #   Product: OS の名前。「RHEL 8」か「Amazon Linux 2023」
    #   Sources: その OS の取得元の一覧
    #   Records: 調査の記録から読んだ、取得元ごとの脆弱性の情報。悪用が確認された脆弱性の一覧（CISA KEV）も含む
    #   NvdScores: CVE ごとの NVD のスコア。値なし（$null）なら、公開元の値だけで数える
    # 返す値: 公開元の名前ごとに、次の3つを持つ表
    #   Words: 比べるために、書き方をそろえた名前
    #   Cves: 関係する CVE の番号
    #   Problems: 通知の条件に当たるものの番号。Amazon Linux 2023 では、CVE のほかに勧告の番号も入る
    param([Parameter(Mandatory = $true)][string]$Product, [Parameter(Mandatory = $true)][string[]]$Sources, [Parameter(Mandatory = $true)]$Records, [AllowNull()]$NvdScores)
    # どこまでを知らせるものと数えるか（判定の範囲）を決めます。この OS だけを書いた設定を用意して、
    # 設定を読む部品に作らせます。通知の範囲を書いていないので、「重要まで」で数えます。
    # 判定の範囲を、ここで自分で組み立てることはしません。判定に使う項目が増えたときに、
    # ここだけが抜けるためです。
    $scope = Get-CWScope (ConvertTo-CWSettings @{ Products = @(@{ Name = $Product }); Software = @(); ScoreChange = @{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true } })
    # 結果を入れる表と、これから調べる番号（CVE か勧告の番号）の一覧を用意します。番号は、
    # すべての取得元から集めます。同じ番号は1つにまとまります。
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($source in $Sources) { foreach ($key in $Records[$source].Keys) { [void]$keys.Add([string]$key) } }
    # 番号を1つずつ見て、関係するパッケージの名前を集め、通知の条件に当たるかを決めます。
    foreach ($key in $keys) {
        $items = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        # 通知の条件に当たるはずのないものは、時間のかかる判定の前に外します。外してよいかは、
        # 収集と同じ部品で決めます。全体の7割ほどが外れます。外さないと、約3倍の時間がかかります。
        # 悪用が確認されたもの（CISA KEV に載っているもの）は、外しません。
        $kept = Test-CWKey $Records['CISAKEV'] $key
        $given = [ordered]@{}
        $nvd = $null
        # この番号の情報がある取得元だけを見て、その情報を集めます。
        foreach ($source in $Sources) {
            if (-not (Test-CWKey $Records[$source] $key)) { continue }
            $content = $Records[$source][$key]
            $given[$source] = [ordered]@{ Content = $content; FirstSeen = ''; RowsChecked = '' }
            # 「影響なし」でない行から、パッケージの名前を取り出します。
            foreach ($row in $content['Rows']) { if ([string]$row['Status'] -cne 'NotAffected' -and $row['Item']) { [void]$items.Add([string]$row['Item']) } }
            if (Test-CWMayBeKept $content) { $kept = $true }
            # NVD のスコアも加えます。ただし、修正版が出た Amazon Linux の情報（ALAS）では、勧告にだけ加えます。
            # 更新は勧告ごとに行うので、勧告を1件と数えるためです（設計書 5.1）。
            if ($null -ne $NvdScores -and ($source -cne 'AmazonLinux2023' -or $key -clike 'ALAS*')) { $nvd = Get-CWNvdScore -NvdScores $NvdScores -Key $key -Content $content }
        }
        # 関係するパッケージの名前が1つも無ければ、次の番号へ進みます。
        if ($items.Count -eq 0) { continue }
        # 通知の条件に当たるかを、収集と同じ部品で決めます。調べるのは、上で外さなかったものと、
        # NVD のスコアが 7.0 以上のものだけです。
        $problem = $false
        if ($kept -or ($null -ne $nvd -and $nvd['Score'] -ge $script:CWImportantScore)) {
            if (Test-CWKey $Records['CISAKEV'] $key) { $given['CISAKEV'] = [ordered]@{ Content = $Records['CISAKEV'][$key]; FirstSeen = ''; RowsChecked = '' } }
            if ($null -ne $nvd) { $given['NVDScore'] = [ordered]@{ Content = [ordered]@{ Scores = @($nvd) }; FirstSeen = ''; RowsChecked = '' } }
            $problem = (Get-CWRecordJudgment -Sources $given -Scope $scope -Key $key).Problem
        }
        # 集めた名前ごとに、この番号を加えます。初めて出てきた名前なら、表に新しく作ります。
        foreach ($item in $items) {
            if (-not $found.ContainsKey($item)) { $found[$item] = [ordered]@{ Words = (ConvertTo-CWNameWords $item); Cves = [Collections.Generic.HashSet[string]]::new(); Problems = [Collections.Generic.HashSet[string]]::new() } }
            # 「関係する CVE」に入れるのは、CVE だけです。ALAS の情報には、CVE のほかに勧告もあるためです
            # （設計書 7.1）。例: ALAS2023-2026-123
            if ($key -clike 'CVE-*') { [void]$found[$item].Cves.Add($key) }
            if ($problem) { [void]$found[$item].Problems.Add($key) }
        }
    }
    return $found
}

function New-InstalledTable {
    # 1つの OS について、すべてのサーバーの一覧と、公開元が使う名前を突き合わせて、表の中身を作ります。
    #
    # パッケージの名前と、公開元が脆弱性の情報に書く名前は、違うことがあります。たとえば openssl-libs の
    # 脆弱性は、元のパッケージの名前の openssl で書かれます。そこで、パッケージごとに、
    # 比べる名前を3つまで用意してあります。パッケージの名前、元のパッケージの名前、モジュールの名前とストリーム
    # （httpd:2.4 など）です。そのどれかが同じなら、「入っている」とします（設計書 7.4 の「名前の合わせ方」）。
    #
    # 受け取る値
    #   Lists: サーバーごとの一覧（src\InstalledList.ps1 の Read-CWServerFile が返したもの）
    #   Vendor: 公開元の名前ごとの表（上の Read-VendorNames が返したもの）
    # 返す値
    #   Installed: 入っているパッケージの行の一覧
    #   Others: 公開元の名前のうち、入っていると分からなかったものの行の一覧
    #   Matched: 公開元の名前のうち、入っていると分かったものの数
    param([Parameter(Mandatory = $true)][object[]]$Lists, [Parameter(Mandatory = $true)][Collections.IDictionary]$Vendor)
    # 公開元の名前を、探しやすい形の表にします。大文字と小文字の違いや、記号の違いをそろえた名前で探します。
    # 例: httpd:2.4 は「httpd 2 4」にそろえます。
    $byWords = @{}
    foreach ($item in $Vendor.Keys) {
        $words = $Vendor[$item].Words
        if (-not $byWords.ContainsKey($words)) { $byWords[$words] = [Collections.Generic.List[string]]::new() }
        $byWords[$words].Add($item)
    }
    # 入っているパッケージと、入っていると分かった公開元の名前を、ためていく場所です。
    $packages = [Collections.Generic.SortedDictionary[string, object]]::new([StringComparer]::Ordinal)
    $matched = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    # コンテナーと Flatpak は、パッケージ（RPM）の記録に出ないので、使っているかをサーバーで別に調べてあります。
    # 「使っていない」とするのは、すべてのサーバーでそう確かめられたときだけです。1台でも使っているか、
    # 確かめられなければ、使っていないとはしません。
    $index = New-CWInstalledIndex -Without ([string[]]@($script:CWListOutside.Keys | Where-Object { $kind = $_; @($Lists | Where-Object { $_.Uses[$kind] -cne 'None' }).Count -eq 0 }))
    # サーバーを1台ずつ、入っているパッケージを1つずつ見ます。
    foreach ($list in $Lists) {
        foreach ($package in $list.Packages) {
            # 同じパッケージの同じ版が、ほかのサーバーの分でもう出てきていれば、サーバーの名前を
            # 加えるだけにします。
            $id = $package.Name + ' ' + $package.Version
            if ($packages.ContainsKey($id)) { if (-not $packages[$id].Servers.Contains($list.Server)) { $packages[$id].Servers.Add($list.Server) }; continue }
            # 比べるために用意してある名前（上の説明の、3つまでの名前）を1つずつ、上で作った表から探します。
            $vendorNames = [Collections.Generic.List[string]]::new()
            foreach ($name in $package.Names) {
                $words = ConvertTo-CWNameWords $name
                if ($byWords.ContainsKey($words)) { foreach ($item in $byWords[$words]) { if (-not $vendorNames.Contains($item)) { $vendorNames.Add($item); [void]$matched.Add($item) } } }
                Add-CWInstalledName -Index $index -Name $name -Package $package.Name
            }
            # 初めて出てきた名前と版の組に、入っているサーバーと、見つかった公開元の名前を付けて覚えます。
            $servers = [Collections.Generic.List[string]]::new()
            $servers.Add($list.Server)
            $packages[$id] = [ordered]@{ Package = $package; Servers = $servers; VendorNames = $vendorNames }
        }
    }
    # 入っているパッケージの、1つの版を、表の1行にします。カーネルのように、
    # 版が2つ以上入っていれば、行も2つ以上になります。CVE の数は、見つかった公開元の名前の分を
    # 合わせて数えます。同じ CVE は、1件と数えます。
    $installed = foreach ($entry in $packages.Values) {
        $cves = [Collections.Generic.HashSet[string]]::new()
        $problems = [Collections.Generic.HashSet[string]]::new()
        foreach ($item in $entry.VendorNames) { $cves.UnionWith($Vendor[$item].Cves); $problems.UnionWith($Vendor[$item].Problems) }
        $shown = $noVendorName
        if ($entry.VendorNames.Count -gt 0) { $shown = $entry.VendorNames -join '、' }
        [pscustomobject][ordered]@{
            'パッケージ' = $entry.Package.Name; '公開元の名前' = $shown; '版' = $entry.Package.Version; '説明' = $entry.Package.Summary
            '入っているサーバー' = ($entry.Servers -join '、'); '関係する CVE' = $cves.Count; '通知の条件に当たる件数' = $problems.Count
        }
    }
    # 入っていると分からなかった公開元の名前も、1つを1行にします。「入っていない」と言い切れるものと、
    # 「決められない」ものに分けて、そう決めた理由を書きます。
    $others = foreach ($item in $Vendor.Keys) {
        if ($matched.Contains($item)) { continue }
        $found = Get-CWInstalledKind -Index $index -Item $item
        $kind = '決められない'
        if ($found.Kind -ceq 'Absent') { $kind = '入っていない' }
        [pscustomobject][ordered]@{ '名前' = $item; '区分' = $kind; '理由' = $found.Reason; '関係する CVE' = $Vendor[$item].Cves.Count; '通知の条件に当たる件数' = $Vendor[$item].Problems.Count }
    }
    # 通知の条件に当たる件数の多い順に並べます。同じなら、関係する CVE の多い順、名前の順です。上のほうに、
    # 使っているソフトの名前が無いかを、人が確かめるためです（README）。
    $order = @(@{ Expression = '通知の条件に当たる件数'; Descending = $true }, @{ Expression = '関係する CVE'; Descending = $true }, @{ Expression = '名前'; Descending = $false })
    return [ordered]@{ Installed = @($installed); Others = @($others | Sort-Object -Property $order); Matched = $matched.Count }
}

function Stop-WithReason([string[]]$Reasons) {
    # 表を作れないときに、その理由をすべて画面に出して、終了コード 2 で終わります。
    Write-Host '一覧を作れません。1つも作っていません。'
    foreach ($reason in $Reasons) { Write-Host ('- ' + $reason) }
    exit 2
}

# ここから、実際の仕事が始まります。まず、サーバーの一覧のファイルを探します。1つも無ければ、そこで終わります。
$folder = [IO.Path]::GetFullPath($ListDirectory)
$paths = @()
if ([IO.Directory]::Exists($folder)) { $paths = @(Get-ChildItem -LiteralPath $folder -Filter '*.txt' -File | Sort-Object Name | ForEach-Object { $_.FullName }) }
if ($paths.Count -eq 0) { Stop-WithReason ('サーバーの結果のファイル（*.txt）が、1つも無い: ' + $folder) }
# 見つかったファイルを、すべて読みます。途中で切れているなど、使えないものが1つでもあれば、
# 理由を出して終わります。
$lists = @($paths | ForEach-Object { Read-CWServerFile -Path $_ })
$reasons = @($lists | Where-Object { $_.Reason } | ForEach-Object { $_.Server + '.txt: ' + $_.Reason })
if ($reasons.Count -gt 0) { Stop-WithReason $reasons }
# サーバーごとに、OS、パッケージの数、いつの一覧かを画面に出します。古い一覧を使っていないかを、
# 人が確かめるためです。
foreach ($list in $lists) { Write-Host ($list.Server + ': ' + $list.System.Product + '、パッケージ ' + $list.Packages.Count + ' 個、' + $list.Taken.ToLocalTime().ToString($timeFormat) + ' の一覧') }

# 収集が残した調査の記録から、公開元が使う名前と脆弱性の情報を読みます。要るものがすべてそろうまで、
# 表は1つも作りません。
$records = @{}
# サーバーの一覧にあった OS と、その OS の取得元を決めます。Amazon Linux 2023 の取得元は2つです。
# 修正版が出た脆弱性は ALAS、まだ無い脆弱性は VEX から読みます。CISA KEV は、どの OS でも使います。
$used = @($script:CWListSystems | Where-Object { $lists.System -contains $_ })
$sources = @{}
foreach ($system in $used) { $sources[$system.Product] = [string[]]@(($script:CWBasicProducts | Where-Object Name -CEQ $system.Product).Source) }
if ($sources.ContainsKey('Amazon Linux 2023')) { $sources['Amazon Linux 2023'] += 'AmazonLinuxVEX' }
$needed = [string[]]@($sources.Values | ForEach-Object { $_ }) + 'CISAKEV'
# 取得元ごとに、使える記録のうち、いちばん新しいものを読みます。いつの調査かも画面に出します。
# 使える記録が1つも無ければ、作れない理由に加えます。
foreach ($need in $needed) {
    $found = Resolve-CWListInput -DataDirectory ([IO.Path]::GetFullPath($DataDirectory)) -Source $need
    foreach ($broken in $found.Unreadable) { Write-Host ('読めない調査の記録（使わない）: ' + $broken) }
    if ($null -eq $found.Record) { $reasons += $script:CWSiteLabels[$need] + ' の、使える調査の記録が無い。設定に監視製品を書いて、Collect-CriticalWatch.ps1 を先に動かす'; continue }
    $records[$need] = $found.Record['Records']
    Write-Host ($script:CWSiteLabels[$need] + ' の記録: ' + (ConvertFrom-CWTimeId $found.Input).ToLocalTime().ToString($timeFormat) + ' の調査')
}
if ($reasons.Count -gt 0) { Stop-WithReason $reasons }
# NVD のスコアの記録も読みます。まだ無ければ、そのことを画面に出して、公開元の値だけで数えます。
$nvdScores = $null
$latest = Read-CWLatestSite -DataDirectory ([IO.Path]::GetFullPath($DataDirectory)) -Source 'NVDScore'
if ($null -ne $latest) { $nvdScores = (Read-CWNvdScoreTable -DataDirectory ([IO.Path]::GetFullPath($DataDirectory)) -Id $latest['RunId']).Scores }
if ($null -eq $nvdScores) { Write-Host 'NVD のスコアの記録: まだ無い。公開元の値だけで数える' }

# OS ごとに、表の中身を作ります。個別に入れたソフトは、サーバーの一覧に書いてあるものを、そのまま行にします。
# 版や場所が書かれていなければ、空の欄にします。
$tables = foreach ($system in $used) {
    $vendor = Read-VendorNames -Product $system.Product -Sources $sources[$system.Product] -Records $records -NvdScores $nvdScores
    $software = foreach ($list in $lists) { if ($list.System -eq $system) { foreach ($line in $list.Software) { [pscustomobject][ordered]@{ 'サーバー' = $list.Server; '種類' = $line[0]; '名前' = ($line + @('', '', ''))[1]; '版' = ($line + @('', '', ''))[2]; '場所か提供元' = ($line + @('', '', ''))[3] } } } }
    @{ System = $system; Software = @($software); Table = (New-InstalledTable -Lists @($lists | Where-Object { $_.System -eq $system }) -Vendor $vendor) }
}
# ファイルの名前に入れる時刻です。動かすたびに新しい名前になり、前に作った表は変わりません。例: 20270104-100500
$time = [DateTime]::Now.ToString('yyyyMMdd-HHmmss')
# OS ごとに、件数を画面に出してから、表を1つずつファイルに書きます。
foreach ($made in $tables) {
    $unsure = @($made.Table.Others | Where-Object { $_.'区分' -ceq '決められない' }).Count
    Write-Host ($made.System.Product + ': 入っているパッケージ ' + $made.Table.Installed.Count + ' 個。公開元の名前では、入っている ' + $made.Table.Matched + '、入っていない ' + ($made.Table.Others.Count - $unsure) + '、決められない ' + $unsure)
    foreach ($part in @(@('導入済みパッケージ', $made.Table.Installed), @('入っていない名前', $made.Table.Others), @('個別に入れたソフト', $made.Software))) {
        # 1行も無い表は、作りません。個別に入れたソフトは、1つも無いことがあるためです。
        if (@($part[1]).Count -eq 0) { Write-Host ($made.System.Product + ': ' + $part[0] + ' は無い'); continue }
        # 表を CSV の形にして書き出します。Excel で開けるように、ファイルの初めに、文字コードが UTF-8 だと示す印
        # （BOM）を付けます。
        $path = Join-Path ([IO.Path]::GetFullPath($OutputDirectory)) ($made.System.Prefix + '_' + $part[0] + '_' + $time + '.csv')
        Write-CWNewFile -Path $path -Text ((@($part[1] | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine) + [Environment]::NewLine) -Bom
        Write-Host ('作った: ' + $path)
    }
}
exit 0
