# kernel の部品（docs/design.md 7.4 の「kernel の部品」）: サーバーの一覧の kernel の部分の読み取りと、直したファイルの名前から、どのサーバーでも
# 動くことの無い部品だけの脆弱性かを決める部品。ソースのファイルと部品の対応は、KernelParts.txt にある（tests\Test-RealKernel.ps1 が作る）。
# src/Store.ps1（Read-CWText）、src/Judge.ps1（Get-CWItems）が要る。

$script:CWKernelTableFile = Join-Path $PSScriptRoot 'KernelParts.txt'
$script:CWKernelTable = $null
# 対応の表にある kernel の系列: 系列の番号 -> 動いている kernel の版（uname -r）の形。kernel-rt と、調べもの用の kernel（+debug）は、
# 確かめていないので、当たらない。
$script:CWKernelSeries = [ordered]@{
    '1' = '^4\.18\.0-[0-9.]+\.el8(_[0-9]+)?\.x86_64$'
    '2' = '^6\.1\.[0-9]+-[0-9.]+\.amzn2023\.x86_64$'
    '3' = '^6\.12\.[0-9]+-[0-9.]+\.amzn2023\.x86_64$'
    '4' = '^6\.18\.[0-9]+-[0-9.]+\.amzn2023\.x86_64$'
}
# 部品で絞る行の名前: kernel と、動いたまま直すパッケージ。
$script:CWKernelItem = [regex]::new('^(kernel([0-9.]+|-rt)?|kernel-livepatch-[0-9].*|kpatch-patch(-.*)?)$')
# 一般の利用者が、使おうとするだけで、kernel が自分で読み込む部品の、頼むときの名前。「-」は「_」にそろえて比べる。kernel のソースの、
# 部品を頼む命令（request_module）の名前の形（15章の実験 BO）。ここに無い形は、機器をつないだときと、管理者だけができる操作のもの。
$script:CWKernelAsked = [regex]::new('^(net_pf_|bt_proto_|can_proto_|fs_|binfmt_|crypto_|algif_|rtnl_link_|rtnl_lwt_|net_sch_|net_cls_|net_act_|sch_|cls_|act_|ematch_kind_|em_|ts_|xt_|ipt_|ip6t_|arpt_|ebt_|iptable_|ip6table_|arptable_|ebtable_|nft_|nf_flowtable_|nf_nat|nf_log|nf_conntrack|ip_conntrack|ip_nat|nfct_helper_|nfnetlink_subsys_|ip_set_|ip_vs_|br_netfilter$|bridge$|8021q$|dlci$|br2684$|clip$|lec$|mpoa$|pppoatm$|atm_device_|net_l2tp_type_|vport_type_|xfrm_|nhc_|rds_|rdma_client_|rdma_netlink_subsys_|rpc|nfsv|nfs_layouttype4_|nls_|quota_v|ppp_compress_|tty_ldisc_|tcp_|team_mode_|snd_seq_client_|snd_timer_|cryptomgr$|bpfilter$|bpf_preload$|lustre$|lnet$|ksocklnd$|kefalnd$|ptlrpc|obdclass$|osc$|mdc$|lov$|lmv$|mgc$|fid$|fld$|devname:)')
# 直したファイルのうち、サーバーで動かないもの（開発用の道具、例、説明）。
$script:CWKernelAside = [regex]::new('^(tools|samples|scripts|Documentation)/')

function Read-CWKernelTable {
    # 対応の表。1つのプロセスで、1回だけ読む。返すもの: @{ Folders = フォルダー -> その行の一覧（Get-CWKernelFolder が、使うときに分ける）;
    # Parts = 系列の番号 -> 部品の名前の集まり; Options = 設定の名前の集まり }。
    if ($null -ne $script:CWKernelTable) { return $script:CWKernelTable }
    $table = @{
        Folders = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
        Parts = @{}; Options = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    }
    foreach ($digit in $script:CWKernelSeries.Keys) { $table.Parts[$digit] = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal) }
    # 系列の番号と対応の組は、何度も現れる。1回だけ分ける。
    $heads = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $rows = $null
    foreach ($line in (Read-CWText -Path $script:CWKernelTableFile).Split("`n")) {
        if ($line.Length -eq 0 -or $line[0] -ceq '#') { continue }
        if ($line[0] -cne ' ') { $rows = [Collections.Generic.List[string]]::new(); $table.Folders[$line] = $rows; continue }
        $rows.Add($line)
        $head = $line.Substring(0, $line.IndexOf(' ', $line.IndexOf(' ', 1) + 1))
        if (-not $heads.Add($head)) { continue }
        $words = $head.Split(' ')
        foreach ($pair in $words[2].Split('|')) {
            if ($pair -ceq '-') { continue }
            $place = $pair.IndexOf(':')
            [void]$table.Options.Add($pair.Substring(0, $place))
            $name = $pair.Substring($place + 1)
            foreach ($digit in $words[1].ToCharArray()) { [void]$table.Parts[[string]$digit].Add($name) }
        }
    }
    $script:CWKernelTable = $table
    return $table
}

function Get-CWKernelFolder([string]$Folder) {
    # 1つのフォルダーの対応。返すもの: 「系列の番号 ファイルの名前（拡張子なし）」-> 「設定の名前:部品の名前」の一覧。フォルダーの
    # 中身のすべては、ファイルの名前を「/」とする。フォルダーが表に無ければ $null。
    $table = Read-CWKernelTable
    $rows = $null
    if (-not $table.Folders.TryGetValue($Folder, [ref]$rows)) { return $null }
    if ($rows -is [Collections.Generic.Dictionary[string, string[]]]) { return , $rows }
    $files = [Collections.Generic.Dictionary[string, string[]]]::new([StringComparer]::Ordinal)
    foreach ($row in $rows) {
        $words = $row.Split(' ')
        $pairs = $words[2].Split('|')
        foreach ($digit in $words[1].ToCharArray()) {
            for ($i = 3; $i -lt $words.Length; $i++) { $files[$digit + ' ' + $words[$i]] = $pairs }
            $all = $digit + ' /'
            if ($files.ContainsKey($all)) { $files[$all] += $pairs } else { $files[$all] = $pairs }
        }
    }
    $table.Folders[$Folder] = $files
    return , $files
}

function Get-CWServerKernel {
    # サーバー1台の、kernel の部品。Lines は、一覧の「# kernel」の後の行、Release は、動いている kernel の版。返すもの:
    # @{ Reason = 調べられなかった理由（調べられたら空）; Series = 系列の番号; Options = 本体に入れる設定の名前（表にあるものだけ）;
    # Parts = 動くことがある部品の名前; Strange = そのうち、表に無い kernel の部品 }。
    param([AllowEmptyCollection()][string[]]$Lines = @(), [Parameter(Mandatory = $true)][string]$Release)
    $found = [ordered]@{ Reason = ''; Series = ''; Options = [Collections.Generic.List[string]]::new(); Parts = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); Strange = [string[]]@() }
    foreach ($digit in $script:CWKernelSeries.Keys) { if ($Release -cmatch $script:CWKernelSeries[$digit]) { $found.Series = $digit } }
    if (-not $found.Series) { $found.Reason = '動いている kernel（' + $Release + '）が、部品の表に無い'; return $found }
    $table = Read-CWKernelTable
    # 部品の名前 -> 置き場所（OS の kernel のものなら kernel）と、要るほかの部品。
    $places = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $needs = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    # 使おうとしたときに呼ばれる名前 -> 部品の名前。要るほかの部品が、この名前で書いてあることもある（modules.softdep）。
    $called = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $todo = [Collections.Generic.Stack[string]]::new()
    $options = 0
    foreach ($line in $Lines) {
        $cells = $line.Split([char]9)
        if ($cells[0] -ceq 'option' -and $cells.Length -eq 2) { $options++; if ($table.Options.Contains($cells[1])) { $found.Options.Add($cells[1]) }; continue }
        if ($cells[0] -cne 'part' -or $cells.Length -ne 6) { $found.Reason = 'kernel の部品を、すべては調べられなかった（' + $cells[$cells.Length - 1] + '）'; return $found }
        $places[$cells[1]] = $cells[2]
        $needs[$cells[1]] = $cells[4]
        $starts = $cells[3] -ceq 'on' -or $script:CWKernelAsked.IsMatch($cells[1])
        if ($cells[5]) {
            foreach ($asked in $cells[5].Replace('-', '_').Split(' ')) {
                if (-not $starts) { $starts = $script:CWKernelAsked.IsMatch($asked) }
                if ($called.ContainsKey($asked)) { $called[$asked] += ' ' + $cells[1] } else { $called[$asked] = $cells[1] }
            }
        }
        if ($starts) { $todo.Push($cells[1]) }
    }
    if ($options -eq 0 -or $places.Count -eq 0) { $found.Reason = 'kernel の設定か、部品の一覧が無い'; return $found }
    while ($todo.Count -gt 0) {
        $name = $todo.Pop()
        if (-not $found.Parts.Add($name)) { continue }
        if (-not $needs[$name]) { continue }
        # modprobe と同じ順で探す: 部品の名前、呼ばれる名前。サーバーに無い部品が書いてあることもある。
        foreach ($other in $needs[$name].Split(' ')) {
            if ($places.ContainsKey($other)) { $todo.Push($other) }
            elseif ($called.ContainsKey($other)) { foreach ($part in $called[$other].Split(' ')) { $todo.Push($part) } }
        }
    }
    # 表が古くて、部品の名前が変わっていると、動いている部品のファイルを、サーバーに無いものと間違える。動くことがある kernel の部品に、
    # 表に無いものがあれば、このサーバーに無い部品は、どれも、動くことがあるものとする。
    $known = $table.Parts[$found.Series]
    $found.Strange = [string[]]@(foreach ($name in $found.Parts) { if ($places[$name] -ceq 'kernel' -and -not $known.Contains($name)) { $name } })
    if ($found.Strange.Length -gt 0) { foreach ($name in $known) { if (-not $places.ContainsKey($name)) { [void]$found.Parts.Add($name) } } }
    return $found
}

function Join-CWServerKernels {
    # 1つの製品の、すべてのサーバーの kernel の部品（Servers = サーバーの名前 -> Get-CWServerKernel の結果）を合わせる。同じ系列のサーバーは、
    # どれか1台で動くことがあれば、動くことがあるとする。返すもの（判定の記録に残す）: @{ Series = 系列の番号 -> @{ Options; Parts }（名前を
    # 空白で区切った文。調べられなかったサーバーが1台でもあれば、空）; Unknown = 調べられなかったサーバーと理由; Strange = 表に無い部品が動くサーバーと、部品の名前 }。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Servers)
    $unknown = [Collections.Generic.List[string]]::new()
    $strange = [Collections.Generic.List[string]]::new()
    $sets = [Collections.Generic.SortedDictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($server in $Servers.Keys) {
        $kernel = $Servers[$server]
        if ($kernel.Reason) { $unknown.Add($server + ': ' + $kernel.Reason); continue }
        if ($kernel.Strange.Length -gt 0) { $strange.Add($server + ' の ' + ($kernel.Strange -join '、')) }
        if (-not $sets.ContainsKey($kernel.Series)) { $sets[$kernel.Series] = @{ Options = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal); Parts = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal) } }
        $sets[$kernel.Series].Options.UnionWith($kernel.Options)
        $sets[$kernel.Series].Parts.UnionWith($kernel.Parts)
    }
    $series = [ordered]@{}
    if ($unknown.Count -eq 0) { foreach ($digit in $sets.Keys) { $series[$digit] = [ordered]@{ Options = [string]::Join(' ', $sets[$digit].Options); Parts = [string]::Join(' ', $sets[$digit].Parts) } } }
    return [ordered]@{ Series = $series; Unknown = $unknown.ToArray(); Strange = $strange.ToArray() }
}

function Get-CWKernelText($Kernel) {
    # Join-CWServerKernels の結果を、1つの文にしたもの。一覧が変わったかを比べるため。
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($digit in $Kernel['Series'].Keys) { $lines.Add('kernel ' + $digit + ' ' + [string]$Kernel['Series'][$digit]['Options'] + ' / ' + [string]$Kernel['Series'][$digit]['Parts']) }
    foreach ($name in @('Unknown', 'Strange')) { foreach ($text in (Get-CWItems $Kernel[$name])) { $lines.Add('kernel ' + $name + ' ' + [string]$text) } }
    return ($lines.ToArray() -join "`n")
}

function New-CWKernelIndex($Kernel) {
    # Join-CWServerKernels の結果から作る、Test-CWKernelIdle の表。調べられなかったサーバーがあれば、何も返さない。
    if ($Kernel['Series'].Keys.Count -eq 0) { return }
    $index = @{ Series = [ordered]@{}; Files = [Collections.Generic.Dictionary[string, bool]]::new([StringComparer]::Ordinal); Texts = [Collections.Generic.Dictionary[string, bool]]::new([StringComparer]::Ordinal) }
    foreach ($digit in $Kernel['Series'].Keys) {
        $part = $Kernel['Series'][$digit]
        $index.Series[[string]$digit] = @{
            Options = [Collections.Generic.HashSet[string]]::new(([string]$part['Options']).Split(' '), [StringComparer]::Ordinal)
            Parts = [Collections.Generic.HashSet[string]]::new(([string]$part['Parts']).Split(' '), [StringComparer]::Ordinal)
        }
    }
    return $index
}

function Test-CWKernelFileIdle($Index, [string]$File) {
    # 直したファイルの1つ（コードか、ヘッダー）が、どのサーバーでも動くことの無い部品のものか。決められなければ $false。
    $done = $false
    if ($Index.Files.TryGetValue($File, [ref]$done)) { return $done }
    $Index.Files[$File] = $false
    $cut = $File.LastIndexOf('/')
    if ($cut -lt 0) { return $false }
    $files = Get-CWKernelFolder $File.Substring(0, $cut)
    if ($null -eq $files) { return $false }
    # ヘッダーは、同じフォルダーの、すべてのコードで見る。
    $name = '/'
    if (-not $File.EndsWith('.h', [StringComparison]::Ordinal)) { $name = $File.Substring($cut + 1, $File.LastIndexOf('.') - $cut - 1) }
    foreach ($digit in $Index.Series.Keys) {
        $pairs = $null
        if (-not $files.TryGetValue($digit + ' ' + $name, [ref]$pairs) -and -not $files.TryGetValue($digit + ' *', [ref]$pairs)) { return $false }
        foreach ($pair in $pairs) {
            # 「-」は、本体に入り得るもの。
            if ($pair -ceq '-') { return $false }
            $place = $pair.IndexOf(':')
            if ($Index.Series[$digit].Options.Contains($pair.Substring(0, $place)) -or $Index.Series[$digit].Parts.Contains($pair.Substring($place + 1))) { return $false }
        }
    }
    $Index.Files[$File] = $true
    return $true
}

function Test-CWKernelIdle {
    # 1つの CVE の、直したファイル（Files。空白で区切った名前。無ければ空）が、どれも、どのサーバーでも動くことの無い部品のものか。
    # 決められなければ $false。
    param([Parameter(Mandatory = $true)]$Index, [AllowEmptyString()][AllowNull()][string]$Files)
    if (-not $Files) { return $false }
    $done = $false
    if ($Index.Texts.TryGetValue($Files, [ref]$done)) { return $done }
    $Index.Texts[$Files] = $false
    $code = $false
    foreach ($file in $Files.Split(' ')) {
        if ($script:CWKernelAside.IsMatch($file)) { continue }
        # x86 でない CPU 用のもの。表は、x86_64 の kernel だけ。
        if ($file.StartsWith('arch/', [StringComparison]::Ordinal) -and -not $file.StartsWith('arch/x86/', [StringComparison]::Ordinal)) { $code = $true; continue }
        $header = $file.EndsWith('.h', [StringComparison]::Ordinal)
        if (-not $header -and -not $file.EndsWith('.c', [StringComparison]::Ordinal) -and -not $file.EndsWith('.S', [StringComparison]::Ordinal) -and -not $file.EndsWith('.rs', [StringComparison]::Ordinal)) { continue }
        if (-not (Test-CWKernelFileIdle $Index $file)) { return $false }
        if (-not $header) { $code = $true }
    }
    $Index.Texts[$Files] = $code
    return $code
}
