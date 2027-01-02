# kernel（OS の中心のプログラム）の脆弱性が、「サーバーで動くことの無い kernel の部品」だけのものかを決めます。
#
# 「kernel の部品」は、必要なときだけ kernel に加わる部品（モジュール）です。機器のドライバー、通信の方式、
# ファイルシステムなどがあります。kernel の脆弱性の多くは、機器ごとのドライバーや、使っていない機能の部品の
# 欠陥です。ところが、公開元が書くのはパッケージの名前（kernel）だけなので、入っているパッケージだけに
# 絞っても、すべて残ります。
# そこで、どのサーバーでも動くことの無い部品だけのものは、1件ずつは知らせず、定期報告に件数だけを書きます
# （2027-01-01 の決定。設計書 13章）。
#
# 決め方は、次のとおりです。
# 1. サーバーの一覧（docs/server-list.md の命令で書き出したファイル）から、動くことがある部品を調べます。
#    動いている部品、一般の利用者が使おうとするだけで動き出す部品と、それらが動くのに要る部品です。
# 2. その脆弱性で直したファイルの名前を見ます。NVD の情報に書いてあります。
#    例: drivers/media/usb/uvc/uvc_driver.c
# 3. 対応の表（src\KernelParts.txt）で、そのファイルがどの部品に入るかを調べます。上の例なら、
#    USB カメラの部品 uvcvideo です。
# 4. 直したファイルが、どれも、どのサーバーでも動くことの無い部品のものなら、「動くことが無い」とします。
#    そうした部品は、機器をつなぐか、管理者が設定するまで動きません。
#    サーバーで動かないファイル（開発用の道具、例、説明など）は、数えません。x86 でない CPU 用のファイルは、
#    動くことの無いものとします。
#
# 分からないときは、いつも知らせる側にします。見逃しを防ぐためです。たとえば、次のときは知らせます。
# - 直したファイルの名前が書かれていないか、対応の表に無い。
# - 直したファイルの中に、コードが1つも無い。例: 開発用の道具だけの変更
# - kernel の本体（いつも動いている部分）に入ることのあるファイルを直している。
# - kernel の部品を調べられなかったサーバーが、1台でもある。その製品では、部品で絞ることをしません。
# 悪用が確認されたもの（CISA KEV）も、どの部品のものでも知らせます。それを決めるのは src\Judge.ps1 です。
#
# 使うのは、一覧を読む src\InstalledList.ps1 と、知らせるかを決める src\Judge.ps1 です。
# ファイルの読み取りは src\Store.ps1 の関数を、一覧の取り出しは src\Judge.ps1 の関数を使います。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.4 の「kernel の部品」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 対応の表のファイルの場所と、読んだ表を覚えておく場所です。表は約1 MB で、読むのに 0.5秒かかります（実験 BO）。
# プログラムを1回動かす間に、読むのは1回だけにします。
$script:CWKernelTableFile = Join-Path $PSScriptRoot 'KernelParts.txt'
$script:CWKernelTable = $null
# 対応の表にある kernel の系列です。上から、RHEL 8 の kernel（4.18）と、Amazon Linux 2023 の3つの系列（6.1、
# 6.12、6.18）です。左は、表で使う系列の番号です。右は、動いている kernel の版の形を表す、
# 文字の並びの型（正規表現）です。
# 例: 4.18.0-553.6.1.el8_10.x86_64 は 1、6.1.193-244.422.amzn2023.x86_64 は 2
# kernel-rt（リアルタイム用の kernel）と、調べもの用の kernel（版の終わりに +debug が付く）は、
# どれにも当たりません。表が合うかを、確かめていないためです。
$script:CWKernelSeries = [ordered]@{
    '1' = '^4\.18\.0-[0-9.]+\.el8(_[0-9]+)?\.x86_64$'
    '2' = '^6\.1\.[0-9]+-[0-9.]+\.amzn2023\.x86_64$'
    '3' = '^6\.12\.[0-9]+-[0-9.]+\.amzn2023\.x86_64$'
    '4' = '^6\.18\.[0-9]+-[0-9.]+\.amzn2023\.x86_64$'
}
# 判定が部品で絞るパッケージの、公開元が書く名前です。kernel（kernel-rt と kernel6.12 なども）と、
# kernel を動いたまま直すパッケージ（kernel-livepatch-… と kpatch-patch）に当たります。同じ脆弱性に、
# ほかのパッケージも書いてあれば、そちらは部品で絞りません。
$script:CWKernelItem = [regex]::new('^(kernel([0-9.]+|-rt)?|kernel-livepatch-[0-9].*|kpatch-patch(-.*)?)$')
# 一般の利用者（root でない人）が使おうとするだけで、kernel が自分で読み込む部品を見分けるための、名前の形です。
# kernel は、部品が要るときに、決まった形の名前で頼みます。たとえば、XFS というファイルシステムを使うときは
# 「fs-xfs」、暗号を使うときは「crypto-」で始まる名前です。頼むときの名前か、部品の名前そのものが、
# この形に当たる部品は、「動くことがある」とします。「-」は「_」にそろえてから比べます。
# 形は、kernel のソース（もとのプログラム）の、部品を頼む命令（request_module）から集めました（実験 BO）。
# ここに無い形は、機器をつないだときか、管理者だけができる操作で使うものです。
$script:CWKernelAsked = [regex]::new('^(net_pf_|bt_proto_|can_proto_|fs_|binfmt_|crypto_|algif_|rtnl_link_|rtnl_lwt_|net_sch_|net_cls_|net_act_|sch_|cls_|act_|ematch_kind_|em_|ts_|xt_|ipt_|ip6t_|arpt_|ebt_|iptable_|ip6table_|arptable_|ebtable_|nft_|nf_flowtable_|nf_nat|nf_log|nf_conntrack|ip_conntrack|ip_nat|nfct_helper_|nfnetlink_subsys_|ip_set_|ip_vs_|br_netfilter$|bridge$|8021q$|dlci$|br2684$|clip$|lec$|mpoa$|pppoatm$|atm_device_|net_l2tp_type_|vport_type_|xfrm_|nhc_|rds_|rdma_client_|rdma_netlink_subsys_|rpc|nfsv|nfs_layouttype4_|nls_|quota_v|ppp_compress_|tty_ldisc_|tcp_|team_mode_|snd_seq_client_|snd_timer_|cryptomgr$|bpfilter$|bpf_preload$|lustre$|lnet$|ksocklnd$|kefalnd$|ptlrpc|obdclass$|osc$|mdc$|lov$|lmv$|mgc$|fid$|fld$|devname:)')
# 直したファイルのうち、サーバーで動かないものの置き場所です。開発用の道具（tools と scripts）、例（samples）、
# 説明（Documentation）です。
$script:CWKernelAside = [regex]::new('^(tools|samples|scripts|Documentation)/')

function Read-CWKernelTable {
    # ソースのファイルと部品の対応の表（KernelParts.txt）を読みます。2回目からは、覚えてある表を返します。
    #
    # 表は、tests\Test-RealKernel.ps1 が、kernel のソースの組み立ての決まりから作ります。行は、次の3種類です。
    # - 「#」で始まる行: 説明と、作るのに使った kernel の版。読みとばします。
    # - 空白で始まらない行: ソースのフォルダー。例: drivers/media/usb/uvc
    # - 空白で始まる行: そのフォルダーの中のファイルと、部品の対応。
    # 例:  1234 USB_VIDEO_CLASS:uvcvideo uvc_ctrl uvc_debugfs uvc_driver …
    # この例の「1234」は、当てはまる系列の番号を、1字ずつ並べたものです。「USB_VIDEO_CLASS」
    # は kernel の設定の名前、「uvcvideo」は部品の名前です。その後は、ファイルの名前です（拡張子は付けない）。
    # 対応が2つ以上あれば、「|」で並べてあります。「-」は、kernel の本体に入ることのあるファイルの印です。
    # いつも本体に入るものと、組み立てる条件が分からないものに付いています。ファイルの名前が「*」なら、
    # そのフォルダーのすべてのファイルです。
    #
    # 返す値（表）
    #   Folders: フォルダーの名前ごとの、その下の行（下の Get-CWKernelFolder が、使うときに細かく分ける）
    #   Parts: 系列の番号ごとの、部品の名前の集まり
    #   Options: 設定の名前の集まり
    if ($null -ne $script:CWKernelTable) { return $script:CWKernelTable }
    # 返す表を用意します。大文字と小文字だけが違う部品（xt_TCPMSS と xt_tcpmss）があるので、どれも、
    # 大文字と小文字を区別するものにします。
    $table = @{
        Folders = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
        Parts = @{}; Options = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    }
    foreach ($digit in $script:CWKernelSeries.Keys) { $table.Parts[$digit] = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal) }
    # 「系列の番号」と「設定と部品の名前」の組は、同じものが何度も出てきます。名前を取り出すのは、
    # 初めて見た組のときだけにします。そのために、もう見た組を覚えておきます。
    $heads = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $rows = $null
    # 1行ずつ読みます。フォルダーの行なら、そのフォルダーの入れ物を作ります。その後の、
    # 空白で始まる行を、そこに入れます。
    foreach ($line in (Read-CWText -Path $script:CWKernelTableFile).Split("`n")) {
        if ($line.Length -eq 0 -or $line[0] -ceq '#') { continue }
        if ($line[0] -cne ' ') { $rows = [Collections.Generic.List[string]]::new(); $table.Folders[$line] = $rows; continue }
        $rows.Add($line)
        # 行の初めの2つ（系列の番号と、設定と部品の名前）だけを取り出します。初めて見た組なら、「|」で分け、
        # 「:」の前を設定の名前、後ろを部品の名前として、集まりに加えます。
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
    # 読んだ表を覚えておきます。次からは、上の初めの行が、これを返します。
    $script:CWKernelTable = $table
    return $table
}

function Get-CWKernelFolder([string]$Folder) {
    # フォルダー1つについて、中のファイルと部品の対応を返します。
    # 表には約2,900のフォルダーがあるので、使うフォルダーだけを、使うときに分けます。分けた結果は覚えておき、
    # 2回目からはそれを返します。
    #
    # 受け取る値
    #   Folder: ソースのフォルダー。例: drivers/media/usb/uvc
    # 返す値: 「系列の番号 ファイルの名前」ごとに、「設定の名前:部品の名前」の一覧を入れた表。
    # たとえば「1 uvc_driver」の所に「USB_VIDEO_CLASS:uvcvideo」が入る。ファイルの名前に「/」と書いた所には、
    # フォルダーの中のすべての対応が入る。フォルダーが表に無ければ、値なし（$null）
    $table = Read-CWKernelTable
    $rows = $null
    if (-not $table.Folders.TryGetValue($Folder, [ref]$rows)) { return $null }
    # もう分けてあれば、その結果を返します。まだなら、下で分けます。
    if ($rows -is [Collections.Generic.Dictionary[string, string[]]]) { return , $rows }
    $files = [Collections.Generic.Dictionary[string, string[]]]::new([StringComparer]::Ordinal)
    # 1行を、系列の番号、設定と部品の名前、ファイルの名前に分けます。系列の番号は、1字が1つの系列です。
    foreach ($row in $rows) {
        $words = $row.Split(' ')
        $pairs = $words[2].Split('|')
        foreach ($digit in $words[1].ToCharArray()) {
            for ($i = 3; $i -lt $words.Length; $i++) { $files[$digit + ' ' + $words[$i]] = $pairs }
            # 「/」の所に、このフォルダーの対応をすべて足していきます。ヘッダー（.h のファイル）
            # を調べるときに使います。
            $all = $digit + ' /'
            if ($files.ContainsKey($all)) { $files[$all] += $pairs } else { $files[$all] = $pairs }
        }
    }
    $table.Folders[$Folder] = $files
    return , $files
}

function Get-CWServerKernel {
    # サーバー1台の一覧から、そのサーバーで動くことがある kernel の部品を決めます。
    #
    # 「動くことがある」とするのは、次の3つです。
    # - 一覧を取ったときに、動いていた部品。
    # - 一般の利用者が使おうとするだけで、kernel が読み込む部品（上の $script:CWKernelAsked）。
    # - 上の2つが動くのに要る、ほかの部品。
    # 調べられなければ、理由を Reason に入れて返します。下の Join-CWServerKernels が、それを見て、
    # その製品を部品で絞るのをやめます。
    #
    # 受け取る値
    #   Lines: 一覧の「# kernel」の後の行。次の2種類がある。欄の区切りはタブ（下の例では「|」）
    #     - option の行は、kernel の本体に組み込んである機能の、設定の名前。例: option | PCI
    #     - part の行は、部品1つ。名前、置き場所、動いていれば on、要るほかの部品、頼むときの名前の順。
    #       例: part | xfs | kernel | on | libcrc32c | fs-xfs
    #   Release: 動いている kernel の版。例: 4.18.0-553.6.1.el8_10.x86_64
    # 返す値（表）
    #   Reason: 調べられなかった理由。調べられたら空
    #   Series: 系列の番号
    #   Options: 本体に組み込んである機能の、設定の名前（対応の表で使うものだけ）
    #   Parts: 動くことがある部品の名前
    #   Strange: 動くことがある部品のうち、OS の kernel のものなのに、対応の表に無いもの
    param([AllowEmptyCollection()][string[]]$Lines = @(), [Parameter(Mandatory = $true)][string]$Release)
    $found = [ordered]@{ Reason = ''; Series = ''; Options = [Collections.Generic.List[string]]::new(); Parts = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); Strange = [string[]]@() }
    # 動いている kernel の版から、系列を決めます。対応の表に無い kernel なら、調べられなかったものとします。
    foreach ($digit in $script:CWKernelSeries.Keys) { if ($Release -cmatch $script:CWKernelSeries[$digit]) { $found.Series = $digit } }
    if (-not $found.Series) { $found.Reason = '動いている kernel（' + $Release + '）が、部品の表に無い'; return $found }
    $table = Read-CWKernelTable
    # 一覧から読み取ったものを入れる場所です。$places は、部品の名前ごとの置き場所です。
    # OS の kernel に付いている部品なら「kernel」です。$needs は、その部品が動くのに要る、ほかの部品です。
    $places = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $needs = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    # $called は、頼むときの名前から、部品の名前を調べるための表です。要るほかの部品が、部品の名前ではなく、
    # この名前で書いてあることもあるためです（サーバーの modules.softdep というファイル）。
    $called = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    # $todo は、「動くことがある」と分かった部品です。下で、それが要る部品をたどるために、ためておきます。
    $todo = [Collections.Generic.Stack[string]]::new()
    $options = 0
    # 一覧の行を、1つずつ読みます。option の行は、対応の表で使う設定の名前だけを残します。
    foreach ($line in $Lines) {
        $cells = $line.Split([char]9)
        if ($cells[0] -ceq 'option' -and $cells.Length -eq 2) { $options++; if ($table.Options.Contains($cells[1])) { $found.Options.Add($cells[1]) }; continue }
        # part の行でないときと、欄の数が違うときは、調べられなかったものとします。サーバーの命令は、
        # 部品を読めなかったときに「unread」の行を書きます。
        if ($cells[0] -cne 'part' -or $cells.Length -ne 6) { $found.Reason = 'kernel の部品を、すべては調べられなかった（' + $cells[$cells.Length - 1] + '）'; return $found }
        # 部品の置き場所と、要る部品を覚えます。動いているか、使おうとするだけで読み込まれる名前の形
        # （$script:CWKernelAsked）に当たれば、「動くことがある」とします。
        $places[$cells[1]] = $cells[2]
        $needs[$cells[1]] = $cells[4]
        $starts = $cells[3] -ceq 'on' -or $script:CWKernelAsked.IsMatch($cells[1])
        # 頼むときの名前は、1つの部品にいくつもあることがあります。1つでもその形に当たれば、
        # 「動くことがある」とします。
        if ($cells[5]) {
            foreach ($asked in $cells[5].Replace('-', '_').Split(' ')) {
                if (-not $starts) { $starts = $script:CWKernelAsked.IsMatch($asked) }
                if ($called.ContainsKey($asked)) { $called[$asked] += ' ' + $cells[1] } else { $called[$asked] = $cells[1] }
            }
        }
        if ($starts) { $todo.Push($cells[1]) }
    }
    # 設定か部品が1つも無ければ、正しく書き出せていないので、調べられなかったものとします。
    if ($options -eq 0 -or $places.Count -eq 0) { $found.Reason = 'kernel の設定か、部品の一覧が無い'; return $found }
    # 「動くことがある」部品を1つずつ取り出して、それが要る部品も「動くことがある」に加えます。要る部品が、
    # さらにほかの部品を要ることもあるので、無くなるまでくり返します。もう加えた部品は、とばします。
    while ($todo.Count -gt 0) {
        $name = $todo.Pop()
        if (-not $found.Parts.Add($name)) { continue }
        if (-not $needs[$name]) { continue }
        # 要る部品は、サーバーの modprobe（部品を読み込む命令）と同じ順で探します。初めに部品の名前、次に、
        # 頼むときの名前です。どちらにも無ければ、とばします。サーバーに無い部品が書いてあることもあるためです。
        foreach ($other in $needs[$name].Split(' ')) {
            if ($places.ContainsKey($other)) { $todo.Push($other) }
            elseif ($called.ContainsKey($other)) { foreach ($part in $called[$other].Split(' ')) { $todo.Push($part) } }
        }
    }
    # ここから、対応の表が古くないかを確かめます。新しい kernel で部品の名前が変わると、表は、
    # 動いている部品のファイルを、サーバーに無い部品のものと間違えます。
    # そこで、動くことがある kernel の部品に、表に無いものが1つでもあれば、このサーバーに無い部品は、
    # どれも「動くことがある」とします。「動くことが無い」とするのは、サーバーにあって、
    # この関数の初めに書いた3つに当たらない部品だけになります。
    $known = $table.Parts[$found.Series]
    $found.Strange = [string[]]@(foreach ($name in $found.Parts) { if ($places[$name] -ceq 'kernel' -and -not $known.Contains($name)) { $name } })
    if ($found.Strange.Length -gt 0) { foreach ($name in $known) { if (-not $places.ContainsKey($name)) { [void]$found.Parts.Add($name) } } }
    return $found
}

function Join-CWServerKernels {
    # 1つの製品の、すべてのサーバーの kernel の部品を合わせます。
    #
    # 同じ系列の kernel のサーバーでは、どれか1台で動くことがある部品を、「動くことがある」とします。
    # 調べられなかったサーバーが1台でもあれば、Series を空にします。その製品では、部品で絞らないという意味です。
    #
    # 受け取る値
    #   Servers: サーバーの名前ごとの、上の Get-CWServerKernel の結果
    # 返す値（表。判定の記録に残す）
    #   Series: 系列の番号ごとの、設定の名前（Options）と、動くことがある部品の名前（Parts）。どちらも、
    #     名前を空白で区切った1つの文
    #   Unknown: 調べられなかったサーバーと、その理由
    #   Strange: 動くことがある部品に、対応の表に無いものがあるサーバーと、その部品の名前。
    #     表を作り直すことを、人に知らせるため
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Servers)
    $unknown = [Collections.Generic.List[string]]::new()
    $strange = [Collections.Generic.List[string]]::new()
    $sets = [Collections.Generic.SortedDictionary[string, object]]::new([StringComparer]::Ordinal)
    # サーバーを1台ずつ見ます。調べられなかったサーバーは、理由を覚えて、次へ進みます。
    foreach ($server in $Servers.Keys) {
        $kernel = $Servers[$server]
        if ($kernel.Reason) { $unknown.Add($server + ': ' + $kernel.Reason); continue }
        if ($kernel.Strange.Length -gt 0) { $strange.Add($server + ' の ' + ($kernel.Strange -join '、')) }
        # その系列で初めてのサーバーなら、入れ物を作ります。そこに、このサーバーの、設定の名前と、
        # 動くことがある部品の名前を加えます。同じ名前は、1つになります。
        if (-not $sets.ContainsKey($kernel.Series)) { $sets[$kernel.Series] = @{ Options = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal); Parts = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal) } }
        $sets[$kernel.Series].Options.UnionWith($kernel.Options)
        $sets[$kernel.Series].Parts.UnionWith($kernel.Parts)
    }
    # すべてのサーバーを調べられたときだけ、系列ごとの名前を、空白で区切った文にします。
    $series = [ordered]@{}
    if ($unknown.Count -eq 0) { foreach ($digit in $sets.Keys) { $series[$digit] = [ordered]@{ Options = [string]::Join(' ', $sets[$digit].Options); Parts = [string]::Join(' ', $sets[$digit].Parts) } } }
    return [ordered]@{ Series = $series; Unknown = $unknown.ToArray(); Strange = $strange.ToArray() }
}

function Get-CWKernelText($Kernel) {
    # kernel の部品をまとめたもの（上の Join-CWServerKernels が返した表）を、1つの文にします。
    # 前の一覧と今の一覧が同じかを、文どうしで比べるためです。
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($digit in $Kernel['Series'].Keys) { $lines.Add('kernel ' + $digit + ' ' + [string]$Kernel['Series'][$digit]['Options'] + ' / ' + [string]$Kernel['Series'][$digit]['Parts']) }
    foreach ($name in @('Unknown', 'Strange')) { foreach ($text in (Get-CWItems $Kernel[$name])) { $lines.Add('kernel ' + $name + ' ' + [string]$text) } }
    return ($lines.ToArray() -join "`n")
}

function New-CWKernelIndex($Kernel) {
    # kernel の部品をまとめたもの（上の Join-CWServerKernels が返した表）から、下の Test-CWKernelIdle が使う表を
    # 作ります。調べられなかったサーバーがあれば、何も返しません。返すものが無ければ、判定は、部品で絞りません。
    #
    # 返す値（表）
    #   Series: 系列の番号ごとの、設定の名前（Options）と、動くことがある部品の名前（Parts）の集まり
    #   Files: 一度調べたファイルの、答えの控え。初めは空
    #   Texts: 一度調べた、直したファイルの並びの、答えの控え。初めは空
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
    # 直したファイル1つが、どのサーバーでも動くことの無い部品のものなら、「はい」（$true）を返します。
    # 決められなければ、「いいえ」（$false）です。
    #
    # 受け取る値
    #   Index: 上の New-CWKernelIndex が作った表
    #   File: ソースのファイル。コードか、ヘッダー（いくつものコードが共通で読み込む、.h のファイル）。
    #     例: drivers/media/usb/uvc/uvc_driver.c
    #
    # 一度調べたファイルなら、その答えを返します。初めてなら、先に「いいえ」を覚えておきます。
    # 下の途中で「いいえ」を返して終わっても、次に正しく答えられるようにするためです。
    $done = $false
    if ($Index.Files.TryGetValue($File, [ref]$done)) { return $done }
    $Index.Files[$File] = $false
    # フォルダーの名前を取り出して、対応の表で探します。フォルダーが書かれていないか、
    # 表に無ければ、「いいえ」です。
    $cut = $File.LastIndexOf('/')
    if ($cut -lt 0) { return $false }
    $files = Get-CWKernelFolder $File.Substring(0, $cut)
    if ($null -eq $files) { return $false }
    # コードなら、拡張子を除いた名前で探します。ヘッダーは、対応の表に載っていません。そこで、「/」の所にある、
    # 同じフォルダーのすべてのコードの対応で調べます。
    $name = '/'
    if (-not $File.EndsWith('.h', [StringComparison]::Ordinal)) { $name = $File.Substring($cut + 1, $File.LastIndexOf('.') - $cut - 1) }
    # サーバーで動いている系列を、1つずつ調べます。ファイルの名前が無ければ、フォルダーのすべてのファイルを表す
    # 「*」で探します。それも無ければ、「いいえ」です。
    foreach ($digit in $Index.Series.Keys) {
        $pairs = $null
        if (-not $files.TryGetValue($digit + ' ' + $name, [ref]$pairs) -and -not $files.TryGetValue($digit + ' *', [ref]$pairs)) { return $false }
        foreach ($pair in $pairs) {
            # 「-」は、本体に入ることのあるファイルの印です。本体はいつも動いているので、「いいえ」です。
            if ($pair -ceq '-') { return $false }
            # 次のどちらかなら、「いいえ」です。
            # - その設定の機能が、サーバーの kernel の本体に組み込んである。
            # - その部品が、動くことがある。
            $place = $pair.IndexOf(':')
            if ($Index.Series[$digit].Options.Contains($pair.Substring(0, $place)) -or $Index.Series[$digit].Parts.Contains($pair.Substring($place + 1))) { return $false }
        }
    }
    # どの系列でも、動くことの無い部品だけのものでした。
    $Index.Files[$File] = $true
    return $true
}

function Test-CWKernelIdle {
    # 1つの脆弱性（CVE）で直したファイルが、どれも、どのサーバーでも動くことの無い部品のものなら、「はい」
    # （$true）を返します。判定は、その脆弱性の kernel の行を、1件ずつは知らせません。
    # 決められなければ、「いいえ」（$false）を返します。その脆弱性は、ふつうに知らせます。
    #
    # 受け取る値
    #   Index: 上の New-CWKernelIndex が作った表
    #   Files: 直したファイルの名前を、空白で区切って並べたもの。書かれていなければ空
    param([Parameter(Mandatory = $true)]$Index, [AllowEmptyString()][AllowNull()][string]$Files)
    if (-not $Files) { return $false }
    # 同じ並びを一度調べていれば、その答えを返します。初めてなら、上の関数と同じに、先に「いいえ」
    # を覚えておきます。
    $done = $false
    if ($Index.Texts.TryGetValue($Files, [ref]$done)) { return $done }
    $Index.Texts[$Files] = $false
    # ファイルを1つずつ調べます。$code には、「動くことが無い」と決められたコードがあったかを入れます。
    # 開発用の道具、例、説明は、サーバーで動かないので、とばします。
    $code = $false
    foreach ($file in $Files.Split(' ')) {
        if ($script:CWKernelAside.IsMatch($file)) { continue }
        # x86 でない CPU 用のファイルは、動くことの無いものと数えます。対応の表は、x86_64（Intel と AMD の CPU）
        # の kernel だけのものです。ほかの CPU のサーバーは、「調べられなかった」になり、ここまで来ません。
        # 例: arch/arm64/kernel/setup.c
        if ($file.StartsWith('arch/', [StringComparison]::Ordinal) -and -not $file.StartsWith('arch/x86/', [StringComparison]::Ordinal)) { $code = $true; continue }
        # 残りのうち、調べるのは、ヘッダー（.h）と、コード（.c、.S、.rs）だけです。ほかのファイル（組み立ての
        # 決まりを書いた Makefile など）は、とばします。1つでも「いいえ」なら、そこで終わります。
        $header = $file.EndsWith('.h', [StringComparison]::Ordinal)
        if (-not $header -and -not $file.EndsWith('.c', [StringComparison]::Ordinal) -and -not $file.EndsWith('.S', [StringComparison]::Ordinal) -and -not $file.EndsWith('.rs', [StringComparison]::Ordinal)) { continue }
        if (-not (Test-CWKernelFileIdle $Index $file)) { return $false }
        if (-not $header) { $code = $true }
    }
    # コードが1つも無ければ、「いいえ」です。開発用の道具やヘッダーだけの変更では、どの部品の欠陥かを
    # 決められないためです。
    $Index.Texts[$Files] = $code
    return $code
}
