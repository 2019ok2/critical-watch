#Requires -Version 5.1
# サーバーに入っているパッケージの一覧を作る入口（docs/design.md 7.4）。サーバーで rpm のコマンドを
# 動かした結果のファイルを読み、入っているパッケージの一覧と、入っていない名前の一覧を、OS ごとに
# CSV にする。人が、設定の Except（7.3）に書く名前を選ぶために使う。収集と判定は、この一覧を使わない。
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

# 監視できる OS。Release は、その OS に必ず入っている、OS の版を示すパッケージ。
$systems = @(
    [ordered]@{ Product = 'RHEL 8'; Prefix = 'RHEL8'; Release = 'redhat-release'; Version = '^8\.'; Label = 'Red Hat' }
    [ordered]@{ Product = 'Amazon Linux 2023'; Prefix = 'AmazonLinux2023'; Release = 'system-release'; Version = '^2023\.'; Label = 'ALAS' }
)
# 1行の欄の数（7.4 のコマンド）。
$fieldCount = 6
# 公開元の記録に名前の無いパッケージの、「公開元の名前」の欄に書く文。
$noVendorName = '（公開元の記録に無い）'
# 画面に出す時刻の形。
$timeFormat = 'yyyy-MM-dd HH:mm'

function Read-ServerList {
    # サーバー1台分のファイル。返すもの: @{ Server; Reason; System; Taken; Packages }。使えなければ、
    # Reason に理由を入れる。Packages の1つは @{ Name; Version; Summary; Names = 公開元が使いうる名前 }。
    param([Parameter(Mandatory = $true)][string]$Path)
    $list = [ordered]@{ Server = [IO.Path]::GetFileNameWithoutExtension($Path); Reason = $null; System = $null; Taken = $null; Packages = [Collections.Generic.List[object]]::new() }
    $lines = (Read-CWText -Path $Path).Replace("`r", '').TrimEnd("`n").Split("`n")
    $end = [regex]::Match($lines[$lines.Length - 1], '^# end ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)$')
    if (-not $end.Success) { $list.Reason = '最後の行が「# end 時刻」ではない。コマンドが途中で終わったか、写す途中で切れている'; return $list }
    $list.Taken = [DateTimeOffset]::Parse($end.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)
    for ($i = 0; $i -lt $lines.Length - 1; $i++) {
        # 欄: 名前、版とリリース、CPU の種類、元のパッケージ、モジュールの名札、説明。
        $fields = $lines[$i].Split([char[]]"`t", $fieldCount)
        if ($fields.Length -ne $fieldCount -or -not $fields[0]) { $list.Reason = [string]($i + 1) + '行目の欄が ' + $fieldCount + ' つではない。タブで分けた、rpm の結果のままのファイルが要る'; return $list }
        # 署名を確かめる鍵。ソフトではない。
        if ($fields[0] -ceq 'gpg-pubkey') { continue }
        foreach ($system in $systems) { if ($fields[0] -ceq $system.Release -and $fields[1] -match $system.Version) { $list.System = $system } }
        # 公開元は、モジュールの名前とストリーム、元のパッケージの名前、パッケージの名前の、どれかで書く。
        $names = [Collections.Generic.List[string]]::new()
        $module = $fields[4].Split(':')
        if ($module.Length -ge 2) { $names.Add($module[0] + ':' + $module[1]) }
        $source = [regex]::Match($fields[3], '^(.+)-[^-]+-[^-]+\.(no)?src\.rpm$')
        if ($source.Success) { $names.Add($source.Groups[1].Value) }
        $names.Add($fields[0])
        $list.Packages.Add([ordered]@{ Name = $fields[0]; Version = $fields[1]; Summary = $fields[5]; Names = $names.ToArray() })
    }
    if ($null -eq $list.System) { $list.Reason = 'OS が決まらない。RHEL 8 の redhat-release も、Amazon Linux 2023 の system-release も入っていない' }
    return $list
}

function Read-VendorNames {
    # 公開元の名前 -> @{ Words = そろえた名前; Cves = 関係する CVE; Problems = 通知の条件に当たる記録 }。
    # 影響なしの行だけの名前は、入れない。件数は、判定の部品で、設定の Except を無いものとして数える。
    param([Parameter(Mandatory = $true)][string]$Product, [Parameter(Mandatory = $true)][string]$Source, [Parameter(Mandatory = $true)]$Records, [Parameter(Mandatory = $true)]$Kev)
    $scope = Get-CWScope @{ UrgentScore = $script:CWDefaultUrgentScore; Targets = @(@{ Name = $Product; Key = (ConvertTo-CWNameWords $Product); Kind = 'Product'; Source = $Source; Level = 'Important'; ExceptKeys = @() }) }
    $found = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($key in $Records.Keys) {
        $items = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($row in $Records[$key]['Rows']) { if ([string]$row['Status'] -cne 'NotAffected' -and $row['Item']) { [void]$items.Add([string]$row['Item']) } }
        if ($items.Count -eq 0) { continue }
        # 通知の条件に当たり得ない記録は、収集と同じ部品で、判定の前に外す。記録の7割ほどで、外さないと約3倍の時間がかかる。
        $problem = $false
        $exploited = Test-CWKey $Kev $key
        if ($exploited -or (Test-CWMayBeKept $Records[$key])) {
            $sources = [ordered]@{ $Source = [ordered]@{ Content = $Records[$key]; FirstSeen = ''; RowsChecked = '' } }
            if ($exploited) { $sources['CISAKEV'] = [ordered]@{ Content = $Kev[$key]; FirstSeen = ''; RowsChecked = '' } }
            $problem = (Get-CWRecordJudgment -Sources $sources -Scope $scope).Problem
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
    # 入っているパッケージの名前の、はじめの語の並び -> そのパッケージの名前の例。
    $starts = @{}
    foreach ($list in $Lists) {
        foreach ($package in $list.Packages) {
            $id = $package.Name + ' ' + $package.Version
            if ($packages.ContainsKey($id)) { if (-not $packages[$id].Servers.Contains($list.Server)) { $packages[$id].Servers.Add($list.Server) }; continue }
            $vendorNames = [Collections.Generic.List[string]]::new()
            foreach ($name in $package.Names) {
                $words = ConvertTo-CWNameWords $name
                if ($byWords.ContainsKey($words)) { foreach ($item in $byWords[$words]) { if (-not $vendorNames.Contains($item)) { $vendorNames.Add($item); [void]$matched.Add($item) } } }
                $parts = $words.Split(' ')
                for ($i = 1; $i -lt $parts.Length; $i++) { $start = $parts[0..($i - 1)] -join ' '; if (-not $starts.ContainsKey($start)) { $starts[$start] = $package.Name } }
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
        $words = $Vendor[$item].Words
        $kind = '決められない'
        if ($item.Contains('/') -or $item.EndsWith('-container', [StringComparison]::Ordinal)) { $reason = 'コンテナーのイメージの名前。RPM の記録には出ない' }
        elseif ($item.EndsWith(':flatpak', [StringComparison]::Ordinal)) { $reason = 'Flatpak の名前。RPM の記録には出ない' }
        elseif ($starts.ContainsKey($words)) { $reason = '名前がこの語で始まるパッケージが入っている（' + $starts[$words] + '）' }
        else { $kind = '入っていない'; $reason = 'どのサーバーの RPM の記録にも、この名前が無い' }
        [pscustomobject][ordered]@{ '名前' = $item; '区分' = $kind; '理由' = $reason; '関係する CVE' = $Vendor[$item].Cves.Count; '通知の条件に当たる件数' = $Vendor[$item].Problems.Count }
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
$lists = @($paths | ForEach-Object { Read-ServerList -Path $_ })
$reasons = @($lists | Where-Object { $_.Reason } | ForEach-Object { $_.Server + '.txt: ' + $_.Reason })
if ($reasons.Count -gt 0) { Stop-WithReason $reasons }
foreach ($list in $lists) { Write-Host ($list.Server + ': ' + $list.System.Product + '、パッケージ ' + $list.Packages.Count + ' 個、' + $list.Taken.ToLocalTime().ToString($timeFormat) + ' の一覧') }

# 公開元の名前を取る記録。すべてそろうまで、1つも書かない。
$records = @{}
$used = @($systems | Where-Object { $lists.System -contains $_ })
$needed = @($used | ForEach-Object { @{ Source = ($script:CWBasicProducts | Where-Object Name -CEQ $_.Product).Source; Label = $_.Label } }) + @(@{ Source = 'CISAKEV'; Label = 'CISA KEV' })
foreach ($need in $needed) {
    $found = Resolve-CWListInput -DataDirectory ([IO.Path]::GetFullPath($DataDirectory)) -Source $need.Source
    foreach ($broken in $found.Unreadable) { Write-Host ('読めない調査の記録（使わない）: ' + $broken) }
    if ($null -eq $found.Record) { $reasons += $need.Label + ' の、使える調査の記録が無い。設定に監視製品を書いて、Collect-CriticalWatch.ps1 を先に動かす'; continue }
    $records[$need.Source] = $found.Record['Records']
    Write-Host ($need.Label + ' の記録: ' + (ConvertFrom-CWTimeId $found.Input).ToLocalTime().ToString($timeFormat) + ' の調査')
}
if ($reasons.Count -gt 0) { Stop-WithReason $reasons }

$tables = foreach ($system in $used) {
    $source = ($script:CWBasicProducts | Where-Object Name -CEQ $system.Product).Source
    $vendor = Read-VendorNames -Product $system.Product -Source $source -Records $records[$source] -Kev $records['CISAKEV']
    @{ System = $system; Table = (New-InstalledTable -Lists @($lists | Where-Object { $_.System -eq $system }) -Vendor $vendor) }
}
$time = [DateTime]::Now.ToString('yyyyMMdd-HHmmss')
foreach ($made in $tables) {
    $unsure = @($made.Table.Others | Where-Object { $_.'区分' -ceq '決められない' }).Count
    Write-Host ($made.System.Product + ': 入っているパッケージ ' + $made.Table.Installed.Count + ' 個。公開元の名前では、入っている ' + $made.Table.Matched + '、入っていない ' + ($made.Table.Others.Count - $unsure) + '、決められない ' + $unsure)
    foreach ($part in @(@('導入済みパッケージ', $made.Table.Installed), @('入っていない名前', $made.Table.Others))) {
        $path = Join-Path ([IO.Path]::GetFullPath($OutputDirectory)) ($made.System.Prefix + '_' + $part[0] + '_' + $time + '.csv')
        Write-CWNewFile -Path $path -Text ((@($part[1] | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine) + [Environment]::NewLine) -Bom
        Write-Host ('作った: ' + $path)
    }
}
exit 0
