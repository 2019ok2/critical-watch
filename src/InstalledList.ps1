# サーバーに入っているパッケージの一覧（docs/design.md 7.4）: 一覧のファイルの読み取りと、公開元の名前の合わせ方。
# 収集（設定の Servers を書いた製品の絞り込み）と、人が見る一覧の作成（New-InstalledList.ps1）が、同じ決まりを使う。
# 足りない一覧で絞ると、入っているものを見逃す。1台分でも使えなければ、その製品の新しい一覧は使わない。
# サーバーにはつながない。src/Store.ps1、src/Names.ps1、src/Settings.ps1、src/Judge.ps1（Test-CWKey、Get-CWItems）が要る。

# 一覧のファイル（<サーバーの名前>.txt）を置くフォルダー。
$script:CWListDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'output\サーバーの一覧'
# 監視できる OS。Release は、その OS に必ず入っている、OS の版を示すパッケージ。
$script:CWListSystems = @(
    [ordered]@{ Product = 'RHEL 8'; Prefix = 'RHEL8'; Release = 'redhat-release'; Version = '^8\.'; Label = 'Red Hat' }
    [ordered]@{ Product = 'Amazon Linux 2023'; Prefix = 'AmazonLinux2023'; Release = 'system-release'; Version = '^2023\.'; Label = 'ALAS' }
)
# 1行の欄の数（7.4 のコマンド）。
$script:CWListFields = 6

function Read-CWServerFile {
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
        $fields = $lines[$i].Split([char[]]"`t", $script:CWListFields)
        if ($fields.Length -ne $script:CWListFields -or -not $fields[0]) { $list.Reason = [string]($i + 1) + '行目の欄が ' + $script:CWListFields + ' つではない。タブで分けた、rpm の結果のままのファイルが要る'; return $list }
        # 署名を確かめる鍵。ソフトではない。
        if ($fields[0] -ceq 'gpg-pubkey') { continue }
        foreach ($system in $script:CWListSystems) { if ($fields[0] -ceq $system.Release -and $fields[1] -match $system.Version) { $list.System = $system } }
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

function New-CWInstalledIndex {
    # 入っている名前（Names。公開元が使いうる名前）から作る、合わせるための表。Words = そろえた名前。
    # Starts = 名前の、はじめの語の並び -> その名前の例。Kinds = 一度分けた公開元の名前の結果。
    param([AllowEmptyCollection()][string[]]$Names = @())
    $index = [ordered]@{ Words = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); Starts = [Collections.Hashtable]::new([StringComparer]::Ordinal); Kinds = [Collections.Hashtable]::new([StringComparer]::Ordinal) }
    foreach ($name in $Names) { Add-CWInstalledName -Index $index -Name $name -Package $name }
    return $index
}

function Add-CWInstalledName {
    # 表に、パッケージ（Package）の、公開元が使いうる名前を1つ加える。
    param([Parameter(Mandatory = $true)]$Index, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Package)
    $words = ConvertTo-CWNameWords $Name
    if (-not $Index.Words.Add($words)) { return }
    $parts = $words.Split(' ')
    for ($i = 1; $i -lt $parts.Length; $i++) { $start = $parts[0..($i - 1)] -join ' '; if (-not $Index.Starts.ContainsKey($start)) { $Index.Starts[$start] = $Package } }
}

function Get-CWInstalledKind {
    # 公開元の名前（Item）を、3つに分ける（7.4 の「名前の合わせ方」）。返すもの: @{ Kind; Reason }。
    # Kind は Installed（入っている）、Unsure（決められない）、Absent（入っていない）。
    param([Parameter(Mandatory = $true)]$Index, [Parameter(Mandatory = $true)][string]$Item)
    $found = $Index.Kinds[$Item]
    if ($null -ne $found) { return $found }
    $words = ConvertTo-CWNameWords $Item
    $found = [ordered]@{ Kind = 'Unsure'; Reason = '' }
    if ($Index.Words.Contains($words)) { $found.Kind = 'Installed' }
    elseif ($Item.Contains('/') -or $Item.EndsWith('-container', [StringComparison]::Ordinal)) { $found.Reason = 'コンテナーのイメージの名前。RPM の記録には出ない' }
    elseif ($Item.EndsWith(':flatpak', [StringComparison]::Ordinal)) { $found.Reason = 'Flatpak の名前。RPM の記録には出ない' }
    elseif ($Index.Starts.ContainsKey($words)) { $found.Reason = '名前がこの語で始まるパッケージが入っている（' + $Index.Starts[$words] + '）' }
    else { $found.Kind = 'Absent'; $found.Reason = 'どのサーバーの RPM の記録にも、この名前が無い' }
    $Index.Kinds[$Item] = $found
    return $found
}

function Get-CWListText {
    # 絞り込みに使う一覧を、1つの文にしたもの。前の判定と同じ一覧かを比べるのに使う（8章）。
    param([AllowNull()]$Lists)
    if ($null -eq $Lists) { return '' }
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($name in (Get-CWSortedKeys $Lists)) {
        $lines.Add('製品 ' + $name)
        foreach ($server in (Get-CWItems $Lists[$name]['Servers'])) { $lines.Add('サーバー ' + [string]$server['Server'] + ' ' + [string]$server['Taken']) }
        foreach ($item in (Get-CWItems $Lists[$name]['Names'])) { $lines.Add([string]$item) }
    }
    return ($lines.ToArray() -join "`n")
}

function Read-CWServerLists {
    # 設定に Servers を書いた製品の一覧を読み、絞り込みに使う一覧を決める（7.4）。Previous は、前の判定の記録の
    # Servers（製品 -> 一覧）。
    # 返すもの: Lists = 製品 -> @{ Servers = @{ Server; Taken } の一覧; Names = 入っている名前 }。使える一覧の無い
    # 製品は無い（絞らない）。Products = Servers を書いた製品の名前。Problems = 運用の問題（5.6）。
    param([Parameter(Mandatory = $true)]$Settings, [Parameter(Mandatory = $true)][string]$Directory, [AllowNull()]$Previous)
    $lists = [ordered]@{}
    $products = [Collections.Generic.List[string]]::new()
    $problems = [Collections.Generic.List[object]]::new()
    foreach ($target in $Settings.Products) {
        if (@($target.Servers).Count -eq 0) { continue }
        $product = [string]$target.Name
        $products.Add($product)
        $servers = [Collections.Generic.List[object]]::new()
        $names = [Collections.Generic.SortedDictionary[string, string]]::new([StringComparer]::Ordinal)
        $reasons = [Collections.Generic.List[string]]::new()
        foreach ($server in $target.Servers) {
            $reason = $null
            try {
                $list = Read-CWServerFile -Path (Join-Path $Directory ($server + '.txt'))
                $reason = $list.Reason
                if (-not $reason -and [string]$list.System.Product -cne $product) { $reason = 'OS が ' + $list.System.Product + ' で、' + $product + ' ではない' }
            }
            catch [IO.FileNotFoundException] { $reason = 'ファイルが無い' }
            catch [IO.DirectoryNotFoundException] { $reason = 'ファイルが無い' }
            catch [IO.IOException] { $reason = 'ファイルを読めない（' + $_.Exception.Message + '）' }
            catch [UnauthorizedAccessException] { $reason = 'ファイルを読めない（' + $_.Exception.Message + '）' }
            if ($reason) { $reasons.Add([string]$server + '.txt: ' + $reason); continue }
            $servers.Add([ordered]@{ Server = [string]$server; Taken = (Format-CWTimeText $list.Taken) })
            foreach ($package in $list.Packages) { foreach ($name in $package.Names) { $words = ConvertTo-CWNameWords $name; if (-not $names.ContainsKey($words)) { $names[$words] = $name } } }
        }
        if ($reasons.Count -eq 0) { $lists[$product] = [ordered]@{ Servers = $servers.ToArray(); Names = [string[]]@($names.Values) } }
        else {
            $continues = Test-CWKey $Previous $product
            if ($continues) { $lists[$product] = $Previous[$product] }
            $problems.Add([ordered]@{ Type = 'ListProblem'; Subject = $product; Detail = ($reasons.ToArray() -join '。'); Continues = $continues })
        }
    }
    return [ordered]@{ Lists = $lists; Products = $products.ToArray(); Problems = $problems.ToArray() }
}

function Get-CWOldestServer {
    # 一覧のうち、いちばん古いサーバーの分（@{ Server; Taken }）。
    param([Parameter(Mandatory = $true)]$List)
    $oldest = $null
    foreach ($server in (Get-CWItems $List['Servers'])) { if ($null -eq $oldest -or (ConvertFrom-CWTimeText ([string]$server['Taken'])) -lt (ConvertFrom-CWTimeText ([string]$oldest['Taken']))) { $oldest = $server } }
    return $oldest
}
