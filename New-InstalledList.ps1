#Requires -Version 5.1
# サーバーに入っているものの一覧を作る入口（docs/design.md 7.4）。サーバーで命令（docs/server-list.md）を動かした
# 結果のファイルを読み、入っているパッケージ、入っていない名前、個別に入れたソフトの一覧を、OS ごとに CSV にする。
# 人が、入っているものを見るためと、設定の Except と Software（7.3）に書く名前を選ぶために使う。
# 収集は、この CSV ではなく、設定の Servers に書いたサーバーの結果のファイルを、同じ部品（src\InstalledList.ps1）で読む。
# サーバーにも取得元にもつながない。公開元の名前と件数は、保存してある調査の記録から取る。
# 足りない一覧を使うと、入っているものを「入っていない」と示してしまう。1つでも使えないファイルが
# あれば、一覧を1つも作らない。
# 終了コード: 0 は作った、2 は作れない。
param(
    # サーバーの結果のファイル（*.txt）を集めたフォルダー。
    [string]$ListDirectory = (Join-Path $PSScriptRoot 'output\サーバーの一覧'),
    # 収集の記録のフォルダー（7.2）。
    [string]$DataDirectory = (Join-Path $PSScriptRoot 'records'),
    # 一覧を作るフォルダー。
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'output\標準ソフト一覧')
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'src\Load.ps1')

# 公開元の記録に名前の無いパッケージの、「公開元の名前」の欄に書く文。
$noVendorName = '（公開元の記録に無い）'
# 画面に出す時刻の形。
$timeFormat = 'yyyy-MM-dd HH:mm'

function Read-VendorNames {
    # 公開元の名前 -> @{ Words = そろえた名前; Cves = 関係する CVE; Problems = 通知の条件に当たる記録 }。
    # 影響なしの行だけの名前は、入れない。件数は、判定の部品で、設定の Except を無いものとして数える。
    # Sources は、その製品の取得元。Records は、取得元 -> 調査の記録の観測（CISA KEV を含む）。
    # NvdScores は、CVE -> NVD のスコアの文（無ければ $null。公開元の値だけで数える）。
    param([Parameter(Mandatory = $true)][string]$Product, [Parameter(Mandatory = $true)][string[]]$Sources, [Parameter(Mandatory = $true)]$Records, [AllowNull()]$NvdScores)
    # 判定の範囲は、その製品だけを書いた設定から作る。ここで値を組み立てると、判定に欄が増えたときに抜ける。
    $scope = Get-CWScope (ConvertTo-CWSettings @{ Products = @(@{ Name = $Product }); Software = @(); ScoreChange = @{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true } })
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($source in $Sources) { foreach ($key in $Records[$source].Keys) { [void]$keys.Add([string]$key) } }
    foreach ($key in $keys) {
        $items = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        # 通知の条件に当たり得ない記録は、収集と同じ部品で、判定の前に外す。記録の7割ほどで、外さないと約3倍の時間がかかる。
        $kept = Test-CWKey $Records['CISAKEV'] $key
        $given = [ordered]@{}
        $nvd = $null
        foreach ($source in $Sources) {
            if (-not (Test-CWKey $Records[$source] $key)) { continue }
            $content = $Records[$source][$key]
            $given[$source] = [ordered]@{ Content = $content; FirstSeen = ''; RowsChecked = '' }
            foreach ($row in $content['Rows']) { if ([string]$row['Status'] -cne 'NotAffected' -and $row['Item']) { [void]$items.Add([string]$row['Item']) } }
            if (Test-CWMayBeKept $content) { $kept = $true }
            # ALAS では、勧告の記録だけに NVD のスコアを加える（5.1）。
            if ($null -ne $NvdScores -and ($source -cne 'AmazonLinux2023' -or $key -clike 'ALAS*')) { $nvd = Get-CWNvdScore -NvdScores $NvdScores -Key $key -Content $content }
        }
        if ($items.Count -eq 0) { continue }
        $problem = $false
        if ($kept -or ($null -ne $nvd -and $nvd['Score'] -ge $script:CWImportantScore)) {
            if (Test-CWKey $Records['CISAKEV'] $key) { $given['CISAKEV'] = [ordered]@{ Content = $Records['CISAKEV'][$key]; FirstSeen = ''; RowsChecked = '' } }
            if ($null -ne $nvd) { $given['NVDScore'] = [ordered]@{ Content = [ordered]@{ Scores = @($nvd) }; FirstSeen = ''; RowsChecked = '' } }
            $problem = (Get-CWRecordJudgment -Sources $given -Scope $scope -Key $key).Problem
        }
        foreach ($item in $items) {
            if (-not $found.ContainsKey($item)) { $found[$item] = [ordered]@{ Words = (ConvertTo-CWNameWords $item); Cves = [Collections.Generic.HashSet[string]]::new(); Problems = [Collections.Generic.HashSet[string]]::new() } }
            # ALAS の記録には、CVE のほかに、勧告の記録がある（7.1）。
            if ($key -clike 'CVE-*') { [void]$found[$item].Cves.Add($key) }
            if ($problem) { [void]$found[$item].Problems.Add($key) }
        }
    }
    return $found
}

function New-InstalledTable {
    # 1つの OS の、すべてのサーバーのファイル（Lists）と、公開元の名前（Vendor）を合わせる。
    # 返すもの: @{ Installed = 入っているパッケージの行; Others = 入っていると分からなかった名前の行; Matched = 入っている公開元の名前の数 }。
    param([Parameter(Mandatory = $true)][object[]]$Lists, [Parameter(Mandatory = $true)][Collections.IDictionary]$Vendor)
    $byWords = @{}
    foreach ($item in $Vendor.Keys) {
        $words = $Vendor[$item].Words
        if (-not $byWords.ContainsKey($words)) { $byWords[$words] = [Collections.Generic.List[string]]::new() }
        $byWords[$words].Add($item)
    }
    $packages = [Collections.Generic.SortedDictionary[string, object]]::new([StringComparer]::Ordinal)
    $matched = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    # 1台でも使っているか、確かめられなければ、使っていないとはしない。
    $index = New-CWInstalledIndex -Without ([string[]]@($script:CWListOutside.Keys | Where-Object { $kind = $_; @($Lists | Where-Object { $_.Uses[$kind] -cne 'None' }).Count -eq 0 }))
    foreach ($list in $Lists) {
        foreach ($package in $list.Packages) {
            $id = $package.Name + ' ' + $package.Version
            if ($packages.ContainsKey($id)) { if (-not $packages[$id].Servers.Contains($list.Server)) { $packages[$id].Servers.Add($list.Server) }; continue }
            $vendorNames = [Collections.Generic.List[string]]::new()
            foreach ($name in $package.Names) {
                $words = ConvertTo-CWNameWords $name
                if ($byWords.ContainsKey($words)) { foreach ($item in $byWords[$words]) { if (-not $vendorNames.Contains($item)) { $vendorNames.Add($item); [void]$matched.Add($item) } } }
                Add-CWInstalledName -Index $index -Name $name -Package $package.Name
            }
            $servers = [Collections.Generic.List[string]]::new()
            $servers.Add($list.Server)
            $packages[$id] = [ordered]@{ Package = $package; Servers = $servers; VendorNames = $vendorNames }
        }
    }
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
    $others = foreach ($item in $Vendor.Keys) {
        if ($matched.Contains($item)) { continue }
        $found = Get-CWInstalledKind -Index $index -Item $item
        $kind = '決められない'
        if ($found.Kind -ceq 'Absent') { $kind = '入っていない' }
        [pscustomobject][ordered]@{ '名前' = $item; '区分' = $kind; '理由' = $found.Reason; '関係する CVE' = $Vendor[$item].Cves.Count; '通知の条件に当たる件数' = $Vendor[$item].Problems.Count }
    }
    $order = @(@{ Expression = '通知の条件に当たる件数'; Descending = $true }, @{ Expression = '関係する CVE'; Descending = $true }, @{ Expression = '名前'; Descending = $false })
    return [ordered]@{ Installed = @($installed); Others = @($others | Sort-Object -Property $order); Matched = $matched.Count }
}

function Stop-WithReason([string[]]$Reasons) {
    Write-Host '一覧を作れません。1つも作っていません。'
    foreach ($reason in $Reasons) { Write-Host ('- ' + $reason) }
    exit 2
}

$folder = [IO.Path]::GetFullPath($ListDirectory)
$paths = @()
if ([IO.Directory]::Exists($folder)) { $paths = @(Get-ChildItem -LiteralPath $folder -Filter '*.txt' -File | Sort-Object Name | ForEach-Object { $_.FullName }) }
if ($paths.Count -eq 0) { Stop-WithReason ('サーバーの結果のファイル（*.txt）が、1つも無い: ' + $folder) }
$lists = @($paths | ForEach-Object { Read-CWServerFile -Path $_ })
$reasons = @($lists | Where-Object { $_.Reason } | ForEach-Object { $_.Server + '.txt: ' + $_.Reason })
if ($reasons.Count -gt 0) { Stop-WithReason $reasons }
foreach ($list in $lists) { Write-Host ($list.Server + ': ' + $list.System.Product + '、パッケージ ' + $list.Packages.Count + ' 個、' + $list.Taken.ToLocalTime().ToString($timeFormat) + ' の一覧') }

# 公開元の名前を取る記録。すべてそろうまで、1つも書かない。
$records = @{}
$used = @($script:CWListSystems | Where-Object { $lists.System -contains $_ })
$sources = @{}
foreach ($system in $used) { $sources[$system.Product] = [string[]]@(($script:CWBasicProducts | Where-Object Name -CEQ $system.Product).Source) }
if ($sources.ContainsKey('Amazon Linux 2023')) { $sources['Amazon Linux 2023'] += 'AmazonLinuxVEX' }
$needed = [string[]]@($sources.Values | ForEach-Object { $_ }) + 'CISAKEV'
foreach ($need in $needed) {
    $found = Resolve-CWListInput -DataDirectory ([IO.Path]::GetFullPath($DataDirectory)) -Source $need
    foreach ($broken in $found.Unreadable) { Write-Host ('読めない調査の記録（使わない）: ' + $broken) }
    if ($null -eq $found.Record) { $reasons += $script:CWSiteLabels[$need] + ' の、使える調査の記録が無い。設定に監視製品を書いて、Collect-CriticalWatch.ps1 を先に動かす'; continue }
    $records[$need] = $found.Record['Records']
    Write-Host ($script:CWSiteLabels[$need] + ' の記録: ' + (ConvertFrom-CWTimeId $found.Input).ToLocalTime().ToString($timeFormat) + ' の調査')
}
if ($reasons.Count -gt 0) { Stop-WithReason $reasons }
# NVD のスコア。まだ取れていなければ、公開元の値だけで数える。
$nvdScores = $null
$latest = Read-CWLatestSite -DataDirectory ([IO.Path]::GetFullPath($DataDirectory)) -Source 'NVDScore'
if ($null -ne $latest) { $nvdScores = (Read-CWNvdScoreTable -DataDirectory ([IO.Path]::GetFullPath($DataDirectory)) -Id $latest['RunId']).Scores }
if ($null -eq $nvdScores) { Write-Host 'NVD のスコアの記録: まだ無い。公開元の値だけで数える' }

$tables = foreach ($system in $used) {
    $vendor = Read-VendorNames -Product $system.Product -Sources $sources[$system.Product] -Records $records -NvdScores $nvdScores
    $software = foreach ($list in $lists) { if ($list.System -eq $system) { foreach ($line in $list.Software) { [pscustomobject][ordered]@{ 'サーバー' = $list.Server; '種類' = $line[0]; '名前' = ($line + @('', '', ''))[1]; '版' = ($line + @('', '', ''))[2]; '場所か提供元' = ($line + @('', '', ''))[3] } } } }
    @{ System = $system; Software = @($software); Table = (New-InstalledTable -Lists @($lists | Where-Object { $_.System -eq $system }) -Vendor $vendor) }
}
$time = [DateTime]::Now.ToString('yyyyMMdd-HHmmss')
foreach ($made in $tables) {
    $unsure = @($made.Table.Others | Where-Object { $_.'区分' -ceq '決められない' }).Count
    Write-Host ($made.System.Product + ': 入っているパッケージ ' + $made.Table.Installed.Count + ' 個。公開元の名前では、入っている ' + $made.Table.Matched + '、入っていない ' + ($made.Table.Others.Count - $unsure) + '、決められない ' + $unsure)
    foreach ($part in @(@('導入済みパッケージ', $made.Table.Installed), @('入っていない名前', $made.Table.Others), @('個別に入れたソフト', $made.Software))) {
        # 個別に入れたソフトは、1つも無いことがある。
        if (@($part[1]).Count -eq 0) { Write-Host ($made.System.Product + ': ' + $part[0] + ' は無い'); continue }
        $path = Join-Path ([IO.Path]::GetFullPath($OutputDirectory)) ($made.System.Prefix + '_' + $part[0] + '_' + $time + '.csv')
        Write-CWNewFile -Path $path -Text ((@($part[1] | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine) + [Environment]::NewLine) -Bom
        Write-Host ('作った: ' + $path)
    }
}
exit 0
