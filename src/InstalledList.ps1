# サーバーに入っているパッケージの一覧（docs/design.md 7.4）: 一覧のファイルの読み取り、公開元の名前の合わせ方、更新済みの判定。
# 収集（設定の Servers を書いた製品の絞り込み）と、人が見る一覧の作成（New-InstalledList.ps1）が、同じ決まりを使う。
# 足りない一覧で絞ると、入っているものを見逃す。1台分でも使えなければ、その製品の新しい一覧は使わない。
# サーバーにはつながない。src/Store.ps1、src/Names.ps1、src/Settings.ps1、src/Judge.ps1（Test-CWKey、Get-CWItems）、src/RpmVersion.ps1、src/KernelParts.ps1 が要る。

# 一覧のファイル（<サーバーの名前>.txt）を置くフォルダー。
$script:CWListDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'output\サーバーの一覧'
# 監視できる OS。Release は、その OS に必ず入っている、OS の版を示すパッケージ。
$script:CWListSystems = @(
    [ordered]@{ Product = 'RHEL 8'; Prefix = 'RHEL8'; Release = 'redhat-release'; Version = '^8\.' }
    [ordered]@{ Product = 'Amazon Linux 2023'; Prefix = 'AmazonLinux2023'; Release = 'system-release'; Version = '^2023\.' }
)
# サーバーで取った結果のファイル（docs/server-list.md の命令が作る）の、始めの印と、2つ目の部分（OS の配布元のほかから入れたもの）と、3つ目の部分（kernel の部品）の印。
$script:CWListBegin = '# critical-watch 5'
$script:CWListSoftware = '# software'
$script:CWListParts = '# kernel'
# RPM の部分の、1行の欄の数。
$script:CWListFields = 8
# 最後の行: 終わりの印、一覧を取った時刻、サーバーが起動した時刻（1970年からの秒数）、動いている kernel の版、その前の行の数。
$script:CWListEnd = [regex]::new('^# end ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) boot=([0-9]+) kernel=(\S+) lines=([0-9]+)$')
# RPM の記録に出ないもの: 種類 -> 画面に出す名前。使っているかは、一覧の2つ目の部分の行で決める。
$script:CWListOutside = [ordered]@{ Container = 'コンテナー'; Flatpak = ' Flatpak ' }
# kernel の、元のパッケージの名前（kernel、kernel-rt、kernel6.12 など）。古い版も一緒に入っていて、動くのは1つ。
$script:CWListKernel = [regex]::new('^kernel([0-9.]+|-rt)?$')
# RHEL 8 の部品（Application Streams）の、Red Hat のページの名前 -> 一覧に出る名前（{0} は版。7.1 の「RHEL 8 の部品の期限」）。ここに無い部品は、
# モジュールの「名前:ストリーム」（Node.js 20 なら nodejs:20）。.NET は、系列をまたぐ共通のパッケージがあるので、動かすのに要るものの名前で見る。
$script:CWStreamNames = @{
    '.NET' = 'dotnet-runtime-{0}'; 'authd' = 'authd'; 'gcc-toolset' = 'gcc-toolset-{0}'; 'Apache Subversion' = 'subversion:{0}'
    'OpenJDK' = 'java-{0}-openjdk'; 'OpenJDK 8' = 'java-1.8.0-openjdk'
    'Python' = 'python{0}'; 'Python 2.7' = 'python27:{0}'; 'Python 3.8' = 'python38:{0}'; 'Python 3.9' = 'python39:{0}'
    'SWIG 3' = 'swig:3.0'; 'SWIG 4' = 'swig:4.0'
}
# 「もうすぐ終わる」と知らせ始めるのは、終わる月の、この月数だけ前の1日から（7.1）。
$script:CWStreamMonths = 2
# 修正版の名前の形: 「名前-エポック:版-リリース」と、モジュールの「名前:ストリーム-版.印」。
$script:CWFixPackage = [regex]::new('^(.+)-([0-9]+):([^:/]+-[^:/-]+)$')
$script:CWFixModule = [regex]::new('^([^:/]+:[^:/-]+)-([0-9]+)\.')

function Read-CWServerFile {
    # サーバー1台分のファイル。返すもの: @{ Server; Reason; System; Taken; Packages; Software; Uses; Updates; Kernel }。使えなければ、
    # Reason に理由を入れる。Packages の1つは @{ Name; Version; Summary; Names = 公開元が使いうる名前 }。
    # Software は、OS の配布元のほかから入れたものの行（種類、名前、版、場所）。Uses は、コンテナーと
    # Flatpak を使っているか（None = 無い、Used = ある、Unknown = 分からない）。Updates は、更新済みの判定に使う値（Get-CWServerUpdates）。
    # Kernel は、kernel の部品（Get-CWServerKernel）。
    param([Parameter(Mandatory = $true)][string]$Path)
    $list = [ordered]@{ Server = [IO.Path]::GetFileNameWithoutExtension($Path); Reason = $null; System = $null; Taken = $null; Packages = [Collections.Generic.List[object]]::new(); Software = [Collections.Generic.List[object]]::new(); Uses = [ordered]@{ Container = 'None'; Flatpak = 'None' }; Updates = $null; Kernel = $null }
    $lines = (Read-CWText -Path $Path).Replace("`r", '').TrimEnd("`n").Split("`n")
    $end = $script:CWListEnd.Match($lines[$lines.Length - 1])
    if (-not $end.Success) { $list.Reason = '最後の行が、終わりの印（# end）の形ではない。途中で終わったか、持ち出す途中で切れているか、前の形の一覧。docs\server-list.md の手順で取り直す'; return $list }
    if ($lines[0] -cne $script:CWListBegin -or [long]$end.Groups[4].Value -ne $lines.Length - 1) { $list.Reason = '始めの印が無いか、行の数が、終わりの印に書いた数（' + $end.Groups[4].Value + '）と違う。行が欠けている。docs\server-list.md の手順で取り直す'; return $list }
    $list.Taken = [DateTimeOffset]::Parse($end.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)
    $boot = [long]$end.Groups[2].Value
    $builds = [Collections.Generic.List[object]]::new()
    $software = [Array]::IndexOf($lines, $script:CWListSoftware)
    $parts = [Array]::IndexOf($lines, $script:CWListParts)
    if ($software -lt 0 -or $parts -lt $software) { $list.Reason = '2つ目の部分の印（# software）か、3つ目の部分の印（# kernel）が無い。docs\server-list.md の手順で取り直す'; return $list }
    for ($i = $software + 1; $i -lt $parts; $i++) { $list.Software.Add($lines[$i].Split([char[]]"`t", 4)) }
    # 調べられなかった所が1つでもあれば、無いとは言えない。
    foreach ($line in $list.Software) { if ($line[0] -ceq 'unread') { $list.Uses.Container = 'Unknown'; $list.Uses.Flatpak = 'Unknown' } }
    foreach ($line in $list.Software) { if ($line[0] -ceq 'container' -or $line[0] -ceq 'container-store') { $list.Uses.Container = 'Used' } elseif ($line[0] -ceq 'flatpak') { $list.Uses.Flatpak = 'Used' } }
    for ($i = 1; $i -lt $software; $i++) {
        # 欄: 名前、エポック、版とリリース、CPU の種類、元のパッケージ、モジュールの名札、入れた時刻、説明。
        $fields = $lines[$i].Split([char[]]"`t", $script:CWListFields)
        if ($fields.Length -ne $script:CWListFields -or -not $fields[0]) { $list.Reason = [string]($i + 1) + '行目の欄が ' + $script:CWListFields + ' つではない。タブで分けた、rpm の結果のままのファイルが要る'; return $list }
        # 署名を確かめる鍵。ソフトではない。
        if ($fields[0] -ceq 'gpg-pubkey') { continue }
        foreach ($system in $script:CWListSystems) { if ($fields[0] -ceq $system.Release -and $fields[2] -match $system.Version) { $list.System = $system } }
        # 公開元は、モジュールの名前とストリーム、元のパッケージの名前、パッケージの名前の、どれかで書く。
        $names = [Collections.Generic.List[string]]::new()
        $module = $fields[5].Split(':')
        if ($module.Length -ge 2) { $names.Add($module[0] + ':' + $module[1]) }
        $source = [regex]::Match($fields[4], '^(.+)-([^-]+-[^-]+)\.(no)?src\.rpm$')
        if ($source.Success) { $names.Add($source.Groups[1].Value) }
        $names.Add($fields[0])
        $list.Packages.Add([ordered]@{ Name = $fields[0]; Version = $fields[2]; Summary = $fields[7]; Names = $names.ToArray() })
        $time = [long]0
        # 入れた時刻が読めなければ、起動した後に入れたものとして扱う。
        $after = -not [long]::TryParse($fields[6], [ref]$time) -or $time -ge $boot
        $builds.Add([ordered]@{ Name = $fields[0]; Full = ($fields[2] + '.' + $fields[3]); Epoch = $fields[1]; Source = $source.Groups[1].Value; Version = $source.Groups[2].Value; Module = $module; After = $after })
    }
    $list.Updates = Get-CWServerUpdates -Builds $builds.ToArray() -Kernel $end.Groups[3].Value
    $rows = [string[]]::new($lines.Length - $parts - 2)
    [Array]::Copy($lines, $parts + 1, $rows, 0, $rows.Length)
    $list.Kernel = Get-CWServerKernel -Lines $rows -Release $end.Groups[3].Value
    if ($null -eq $list.System) { $list.Reason = 'OS が決まらない。RHEL 8 の redhat-release も、Amazon Linux 2023 の system-release も入っていない' }
    return $list
}

function Get-CWServerUpdates {
    # サーバー1台の、更新済みの判定に使う値（7.4）。Builds は、入っているパッケージ。Kernel は、動いている kernel の版。
    # 返すもの: 公開元の名前（元のパッケージか、モジュール）を、そろえたもの -> 「版 エポック 状態」の文。
    #   版: 元のパッケージの版。違う版が入っていれば、いちばん古いもの。モジュールは、名札の3つ目の数の、いちばん古いもの
    #   状態: Booted（起動した後には、入れても更新してもいない）、After（起動した後に、入れたか更新した。古いものが
    #     動いているかもしれない）、Unknown（確かめられない）。動いている kernel では、その版
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Builds, [Parameter(Mandatory = $true)][string]$Kernel)
    $running = $null
    foreach ($build in $Builds) { if ($build.Full -ceq $Kernel -and $script:CWListKernel.IsMatch($build.Source)) { $running = $build } }
    # kernel は、古い版も残る。パッケージの名前ごとに、いちばん新しい版だけを見る。
    $newest = @{}
    foreach ($build in $Builds) {
        if (-not $script:CWListKernel.IsMatch($build.Source)) { continue }
        if (-not $newest.ContainsKey($build.Name) -or (Compare-CWRpmVersion -A $build.Version -B $newest[$build.Name].Version) -gt 0) { $newest[$build.Name] = $build }
    }
    $found = @{}
    $take = {
        param($Name, $Version, $Epoch, $State)
        $words = ConvertTo-CWNameWords $Name
        if (-not $found.ContainsKey($words)) { $found[$words] = [ordered]@{ Name = $Name; Version = $Version; Epochs = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal); State = $State } }
        $entry = $found[$words]
        if ((Compare-CWRpmVersion -A $Version -B $entry.Version) -lt 0) { $entry.Version = $Version }
        [void]$entry.Epochs.Add($Epoch)
        # 違う名前が、同じ文になった。どちらの版か、決められない。
        if ($entry.Name -cne $Name) { $entry.State = 'Unknown' }
        if ($State -cne 'Booted' -and $entry.State -cne 'Unknown') { $entry.State = $State }
    }
    foreach ($build in $Builds) {
        $state = 'Booted'
        if ($build.After) { $state = 'After' }
        if ($build.Module.Length -ge 3) {
            & $take ($build.Module[0] + ':' + $build.Module[1]) ('0-' + $build.Module[2]) '0' $state
            # モジュールの修正版は、モジュールの名前で書かれる。元のパッケージの名前で書かれたものとは、比べない。
            if ($build.Source) { & $take $build.Source $build.Version $build.Epoch 'Unknown' }
        }
        elseif (-not $build.Source) { continue }
        elseif ($script:CWListKernel.IsMatch($build.Source)) {
            if (-not [object]::ReferenceEquals($newest[$build.Name], $build)) { continue }
            $state = 'Booted'
            if ($null -eq $running) { $state = 'Unknown' } elseif ($running.Source -ceq $build.Source) { $state = $running.Version }
            & $take $build.Source $build.Version $build.Epoch $state
        }
        else { & $take $build.Source $build.Version $build.Epoch $state }
    }
    $texts = @{}
    foreach ($words in $found.Keys) { $texts[$words] = $found[$words].Version + ' ' + (@($found[$words].Epochs) -join ',') + ' ' + $found[$words].State }
    return $texts
}

function Get-CWUpdateState {
    # 公開元の1つの行（Item = 名前、Text = 修正版の名前）が、一覧のサーバーで更新済みか（7.4）。Table は、
    # @{ Packages = そろえた名前 -> 「版 エポック 状態 台数」の一覧; States = 一度決めた結果 }。
    # 返すもの: 更新済みなら 0。更新は入っているが、再起動していないなら、そのサーバーの台数。1台でも古いか、確かめられなければ -1。
    param([Parameter(Mandatory = $true)]$Table, [Parameter(Mandatory = $true)][string]$Item, [Parameter(Mandatory = $true)][string]$Text)
    $id = $Item + '|' + $Text
    if ($Table.States.ContainsKey($id)) { return $Table.States[$id] }
    $Table.States[$id] = -1
    $words = ConvertTo-CWNameWords $Item
    if (-not (Test-CWKey $Table.Packages $words)) { return -1 }
    $epoch = '0'
    $match = $script:CWFixPackage.Match($Text)
    if ($match.Success) { $epoch = $match.Groups[2].Value; $fixed = $match.Groups[3].Value }
    else {
        $match = $script:CWFixModule.Match($Text)
        if (-not $match.Success) { return -1 }
        $fixed = '0-' + $match.Groups[2].Value
    }
    if ($match.Groups[1].Value -cne $Item) { return -1 }
    $waiting = 0
    foreach ($line in (Get-CWItems $Table.Packages[$words])) {
        $parts = ([string]$line).Split(' ')
        if ($parts[2] -ceq 'Unknown' -or (Compare-CWRpmVersion -A $parts[0] -B $fixed) -lt 0) { return -1 }
        # エポックが違うときは、入っているほうが、どれも大きければ、修正版より新しい。rpm は、版より先に、エポックを比べる。
        # 公開元がエポックを書き間違えていても見逃さないように、上で、版も修正版以上のものだけに限っている。
        $epochs = $parts[1].Split(',')
        if ($epochs -cnotcontains $epoch) { foreach ($number in $epochs) { if ([int]$number -lt [int]$epoch) { return -1 } } }
        if ($parts[2] -ceq 'Booted') { continue }
        if ($parts[2] -ceq 'After' -or (Compare-CWRpmVersion -A $parts[2] -B $fixed) -lt 0) { $waiting += [int]$parts[3] }
    }
    $Table.States[$id] = $waiting
    return $waiting
}

function New-CWUpdateTable($List) {
    # 更新済みの判定に使う表（Get-CWUpdateState の Table）。List は、1つの製品の一覧。
    return @{ Packages = $List['Packages']; States = [Collections.Hashtable]::new([StringComparer]::Ordinal) }
}

function New-CWInstalledIndex {
    # 入っている名前（Names。公開元が使いうる名前）から作る、合わせるための表。Words = そろえた名前。
    # Starts = 名前の、はじめの語の並び -> その名前の例。Kinds = 一度分けた公開元の名前の結果。Without = どのサーバーでも
    # 使っていないと確かめられた種類（Container、Flatpak）。
    param([AllowEmptyCollection()][string[]]$Names = @(), [AllowEmptyCollection()][string[]]$Without = @())
    $index = [ordered]@{ Without = $Without; Words = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); Starts = [Collections.Hashtable]::new([StringComparer]::Ordinal); Kinds = [Collections.Hashtable]::new([StringComparer]::Ordinal) }
    foreach ($name in $Names) { Add-CWInstalledName -Index $index -Name $name -Package $name }
    return $index
}

function Get-CWUnusedKinds($List) {
    # 1つの製品の一覧で、どのサーバーでも使っていないと確かめられた種類。
    $kinds = [string[]]@(foreach ($kind in $script:CWListOutside.Keys) { if ([string]$List['Uses'][$kind] -ceq 'None') { $kind } })
    return , $kinds
}

function New-CWListIndex($List) {
    # 1つの製品の一覧から作る、合わせるための表。
    return New-CWInstalledIndex -Names ([string[]](Get-CWItems $List['Names'])) -Without (Get-CWUnusedKinds $List)
}

function Get-CWOutsideKinds([string]$Item) {
    # RPM の記録に出ない名前なら、その種類。Flatpak を配るためのコンテナーのイメージは、両方。RPM の名前なら、空。
    if ($Item.Contains(':flatpak')) { return , [string[]]@('Flatpak') }
    if (-not $Item.Contains('/') -and -not $Item.EndsWith('-container', [StringComparison]::Ordinal)) { return , [string[]]@() }
    if ($Item.Contains('flatpak')) { return , [string[]]@('Container', 'Flatpak') }
    return , [string[]]@('Container')
}

function Test-CWInstalledPart($Index, [string]$Item) {
    # 「モジュール:ストリーム/パッケージ」の形の名前で、モジュールかパッケージが入っているか。コンテナーの名前と、形だけでは見分けられない。
    $place = $Item.IndexOf('/')
    if ($place -lt 0 -or $Item.Contains('flatpak') -or -not $Item.Substring(0, $place).Contains(':')) { return $false }
    foreach ($part in @($Item.Substring(0, $place), $Item.Substring($place + 1))) { $words = ConvertTo-CWNameWords $part; if ($Index.Words.Contains($words) -or $Index.Starts.ContainsKey($words)) { return $true } }
    return $false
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
    # 公開元の名前（Item）を、3つに分ける（7.4 の「名前の合わせ方」）。返すもの: @{ Kind; Reason; Unused }。
    # Unused は、コンテナーか Flatpak を使っていないので、入っていないとしたか。
    # Kind は Installed（入っている）、Unsure（決められない）、Absent（入っていない）。
    param([Parameter(Mandatory = $true)]$Index, [Parameter(Mandatory = $true)][string]$Item)
    $found = $Index.Kinds[$Item]
    if ($null -ne $found) { return $found }
    $words = ConvertTo-CWNameWords $Item
    $found = [ordered]@{ Kind = 'Unsure'; Reason = ''; Unused = $false }
    $outside = Get-CWOutsideKinds $Item
    $open = [Collections.Generic.List[string]]::new()
    foreach ($kind in $outside) { if ($Index.Without -cnotcontains $kind) { $open.Add([string]$script:CWListOutside[$kind]) } }
    if ($Index.Words.Contains($words)) { $found.Kind = 'Installed' }
    elseif ($open.Count -gt 0) { $found.Reason = ($open.ToArray() -join 'と').TrimStart() + 'の名前。RPM の記録には出ない。使っているサーバーがあるか、確かめられない' }
    elseif ($outside.Length -gt 0 -and (Test-CWInstalledPart $Index $Item)) { $found.Reason = '名前の一部が、入っているモジュールかパッケージと同じ' }
    elseif ($Index.Starts.ContainsKey($words)) { $found.Reason = '名前がこの語で始まるパッケージが入っている（' + $Index.Starts[$words] + '）' }
    elseif ($outside.Length -gt 0) { $found.Kind = 'Absent'; $found.Unused = $true; $found.Reason = 'コンテナーか Flatpak の名前。どのサーバーでも使っていない' }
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
        foreach ($kind in $script:CWListOutside.Keys) { $lines.Add($kind + ' ' + [string]$Lists[$name]['Uses'][$kind]) }
        foreach ($item in (Get-CWItems $Lists[$name]['Names'])) { $lines.Add([string]$item) }
        foreach ($item in (Get-CWSortedKeys $Lists[$name]['Packages'])) { $lines.Add($item + ' = ' + ((Get-CWItems $Lists[$name]['Packages'][$item]) -join '、')) }
        $lines.Add((Get-CWKernelText $Lists[$name]['Kernel']))
    }
    return ($lines.ToArray() -join "`n")
}

function Read-CWServerLists {
    # 設定に Servers を書いた製品の一覧を読み、絞り込みに使う一覧を決める（7.4）。Previous は、前の判定の記録の
    # Servers（製品 -> 一覧）。
    # 返すもの: Lists = 製品 -> @{ Servers = @{ Server; Taken } の一覧; Names = 入っている名前; Packages = 更新済みの
    # 判定に使う値（そろえた名前 -> 「版 エポック 状態 台数」の一覧。同じ値のサーバーは、まとめる）; Uses = コンテナーと Flatpak を
    # 使っているか。1台でも使っていれば Used、無いと言い切れないサーバーがあれば Unknown; Kernel = kernel の部品（Join-CWServerKernels） }。使える一覧の無い製品は無い（絞らない）。Products = Servers を書いた製品の名前。Problems = 運用の問題（5.6）。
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
        $counts = [Collections.Generic.SortedDictionary[string, object]]::new([StringComparer]::Ordinal)
        $uses = [ordered]@{ Container = 'None'; Flatpak = 'None' }
        $kernels = [ordered]@{}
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
            $kernels[[string]$server] = $list.Kernel
            foreach ($package in $list.Packages) { foreach ($name in $package.Names) { $words = ConvertTo-CWNameWords $name; if (-not $names.ContainsKey($words)) { $names[$words] = $name } } }
            foreach ($kind in $script:CWListOutside.Keys) { if ($uses[$kind] -cne 'Used' -and $list.Uses[$kind] -cne 'None') { $uses[$kind] = $list.Uses[$kind] } }
            foreach ($words in $list.Updates.Keys) {
                if (-not $counts.ContainsKey($words)) { $counts[$words] = [Collections.Generic.SortedDictionary[string, int]]::new([StringComparer]::Ordinal) }
                $text = $list.Updates[$words]
                if ($counts[$words].ContainsKey($text)) { $counts[$words][$text]++ } else { $counts[$words][$text] = 1 }
            }
        }
        if ($reasons.Count -eq 0) {
            $packages = [ordered]@{}
            foreach ($words in $counts.Keys) { $packages[$words] = [string[]]@(foreach ($text in $counts[$words].Keys) { $text + ' ' + $counts[$words][$text] }) }
            $lists[$product] = [ordered]@{ Servers = $servers.ToArray(); Names = [string[]]@($names.Values); Packages = $packages; Uses = $uses; Kernel = (Join-CWServerKernels $kernels) }
        }
        else {
            $continues = Test-CWKey $Previous $product
            if ($continues) { $lists[$product] = $Previous[$product] }
            $problems.Add([ordered]@{ Type = 'ListProblem'; Subject = $product; Detail = ($reasons.ToArray() -join '。'); Continues = $continues })
        }
    }
    return [ordered]@{ Lists = $lists; Products = $products.ToArray(); Problems = $problems.ToArray() }
}

function Get-CWStreamName([string]$Name) {
    # Red Hat のページの部品の名前（「Node.js 20」）を、サーバーの一覧に出る名前（nodejs:20）にする。
    $place = $Name.LastIndexOf(' ')
    $family = $Name.Substring(0, $place)
    foreach ($key in @($Name, $family)) { if ($script:CWStreamNames.ContainsKey($key)) { return ($script:CWStreamNames[$key] -f $Name.Substring($place + 1)) } }
    return $family.ToLowerInvariant().Replace('.', '').Replace(' ', '') + ':' + $Name.Substring($place + 1)
}

function Get-CWEndingStreams {
    # サーバーに入っている RHEL 8 の部品のうち、Day の時点で、サポートがもうすぐ終わるもの（Soon）と、終わったもの（Ended）（7.1）。
    # Streams = 部品の名前 -> @{ End = 終わる月（「2026-04」） }（src/sources/RedHatStreams.ps1）。List = RHEL 8 のサーバーの一覧。
    # 返すもの: @{ Name; End; Phase } の一覧。
    param([Parameter(Mandatory = $true)]$Streams, [Parameter(Mandatory = $true)]$List, [Parameter(Mandatory = $true)][DateTime]$Day)
    $index = New-CWListIndex $List
    $month = $Day.ToString('yyyy-MM', [Globalization.CultureInfo]::InvariantCulture)
    $soon = $Day.AddMonths($script:CWStreamMonths).ToString('yyyy-MM', [Globalization.CultureInfo]::InvariantCulture)
    $found = [Collections.Generic.List[object]]::new()
    foreach ($name in $Streams.Keys) {
        $end = [string]$Streams[$name]['End']
        if ([string]::CompareOrdinal($end, $soon) -gt 0 -or -not $index.Words.Contains((ConvertTo-CWNameWords (Get-CWStreamName $name)))) { continue }
        $phase = 'Soon'
        if ([string]::CompareOrdinal($end, $month) -lt 0) { $phase = 'Ended' }
        $found.Add([ordered]@{ Name = [string]$name; End = $end; Phase = $phase })
    }
    return , $found.ToArray()
}

function Get-CWOldestServer {
    # 一覧のうち、いちばん古いサーバーの分（@{ Server; Taken }）。
    param([Parameter(Mandatory = $true)]$List)
    $oldest = $null
    foreach ($server in (Get-CWItems $List['Servers'])) { if ($null -eq $oldest -or (ConvertFrom-CWTimeText ([string]$server['Taken'])) -lt (ConvertFrom-CWTimeText ([string]$oldest['Taken']))) { $oldest = $server } }
    return $oldest
}
