# kernel のソースのファイルが、どの部品に入るかの対応の表（src\KernelParts.txt）を作る道具です。
#
# 表は、kernel（OS の中心のプログラム）の脆弱性が、サーバーで動く部品のものかを決めるために使います
# （src\KernelParts.ps1）。表が間違っていると、動いている部品の脆弱性を見逃すおそれがあります。
# この道具を使うのは、表を作り直して確かめるテスト（tests\Test-RealKernel.ps1）だけです。収集は、
# できあがった表だけを使います。
#
# kernel は、たくさんのソースのファイル（もとのプログラム）を組み立てて作ります。どのファイルをどの部品に
# 入れるかは、フォルダーごとの Makefile か Kbuild というファイルに書いてあります。これを「組み立ての決まり」
# と呼びます。kernel-devel というパッケージに入っています。たとえば、次のような行です。「.o」は、
# ソースのファイル（.c など）を組み立てたものです。
# 例: obj-$(CONFIG_XFS_FS) += xfs.o（kernel の設定 XFS_FS を使うときに、xfs という部品を作る）
# 例: xfs-y += xfs_log.o xfs_acl.o（xfs という部品の中身は、xfs_log と xfs_acl）
# 例: obj-y += core.o（core は、いつも kernel の本体に入る）
# 例: obj-$(CONFIG_XFS_FS) += xfs/（下の xfs フォルダーも、XFS_FS を使うときに組み立てる）
# この道具は、これを文字として読むだけです。組み立てる命令（make）は動かしません。
#
# ファイルの名前を読めなければ、そのファイルを表に載せません。条件を読めなければ、そのフォルダーを組み立てる条件
# （上のいちばん後の例）を使います。それも分からなければ、「本体に入ることがある」として載せます。
# 表に無いファイルと、本体に入ることがあるファイルは、判定では「決められない」になり、その脆弱性は知らせます。
# 見逃さないためです。
# 配布元が新しい書き方を使い始めると、行そのものを読み落とし、ファイルを別の部品だけのものと
# 間違えることがあります。これは、tests\Test-RealKernel.ps1 の (2) の確かめで見つけます。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.4 の「kernel の部品」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 組み立ての決まりが kernel-devel に入っていない、3つのフォルダーと、その部品の名前です。
# 公開のデバッグ情報（どのソースからどの部品ができたかが分かるもの）で確かめました（実験 BO）。
$script:kernelHidden = @{ 'drivers/gpu/drm/nouveau' = 'nouveau'; 'drivers/infiniband/ulp/srp' = 'ib_srp'; 'drivers/scsi/cxgbi/cxgb4i' = 'cxgb4i' }
# 名前を比べるときに、大文字と小文字を区別するための指定です。大文字と小文字だけが違う部品があるためです。
$script:ordinal = [StringComparer]::Ordinal
# ここから8つは、組み立ての決まりの中の、決まった書き方を見つけるための、文字の並びの型（正規表現）です。
# 1つ目は、変数（名前の付いた値）です。例: $(obj)
$script:makeName = [regex]'\$[({]([\w.-]+)[)}]'
# 名前の前か後ろに、同じ文字を付ける書き方です。例: $(addprefix core/,a.o b.o) は「core/a.o core/b.o」
$script:makeAdd = [regex]'\$\((addprefix|addsuffix) ([^,()]*),([^()]*)\)'
# 並べ替えるか、余分な空白を除く書き方です。中の名前は変わりません。例: $(sort b.o a.o)
$script:makeSort = [regex]'\$\((?:sort|strip) ([^()]*)\)'
# 名前の一部を置き換える書き方です。例: $(patsubst %.c,%.o,a.c b.c) は「a.o b.o」
$script:makeSwap = [regex]'\$\(patsubst ([^,()%]*)%([^,()%]*),([^,()%]*)%([^,()%]*),([^()]*)\)'
# 値を入れる行です。左の名前、記号（+= など）、右の値に分けます。例: obj-$(CONFIG_XFS_FS) += xfs.o
$script:makeSet = [regex]'^((?:[^\s:=+?#$]|\$\([^()]*(?:\([^()]*\)[^()]*)*\)|\$\{[^{}]*\})+)\s*(\+=|::?=|\?=|=)\s*(.*)$'
# 左の名前に条件が付いたものです。例: obj-$(CONFIG_XFS_FS) は「obj」と「$(CONFIG_XFS_FS)」に分ける
$script:makeIf = [regex]'^(.+)-(\$[({].*)$'
# 条件の中の、kernel の設定の名前です。例: $(CONFIG_XFS_FS) は XFS_FS、$(subst y,$(CONFIG_A),$(CONFIG_B)) は A
$script:makeOption = [regex]'^\$[({]CONFIG_(\w+)[)}]$|^\$\(subst y,\$\(CONFIG_(\w+)\),\$\(CONFIG_\w+\)\)$'
# 条件の付いていない左の名前から、後ろの「-y」「-m」「-objs」を除いた部分です。例: xfs-y、xfs-m、xfs-objs は、
# どれも xfs。obj-y は obj
$script:makeKind = [regex]'^(.+)-(?:y|m|objs)$'
# 言葉の区切りになる文字（空白とタブ）です。
$script:spaces = [char[]]@(' ', "`t")

function Join-KernelPath([string]$Folder, [string]$Path) {
    # フォルダーとファイルの名前をつないで、1つの書き方にそろえます。同じファイルが、違う書き方で
    # 出てくるためです。
    # 「..」は1つ上のフォルダー、「.」は今のフォルダーという意味なので、たどって取り除きます。
    # 例: fs/xfs と ../ext4/inode なら、fs/ext4/inode
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($part in ($Folder + '/' + $Path).Split('/')) {
        if ($part -ceq '' -or $part -ceq '.') { continue }
        if ($part -ceq '..' -and $parts.Count -gt 0 -and $parts[$parts.Count - 1] -cne '..') { $parts.RemoveAt($parts.Count - 1) } else { $parts.Add($part) }
    }
    return [string]::Join('/', $parts)
}

function Expand-KernelText([string]$Text, $Vars) {
    # 組み立ての決まりの中の文で、変数と、名前を並べる書き方（上の型で見つけるもの）を、実際の値に置き換えます。
    #
    # 値の中に、また変数が入っていることがあるので、変わらなくなるまで、12回までくり返します。
    # 値の分からない変数は、そのまま残します。後で、読めない名前だと分かるようにするためです。
    #
    # 受け取る値
    #   Text: 置き換える前の文。例: $(obj)/xfs_log.o
    #   Vars: 変数の名前ごとの値
    # 返す値: 置き換えた文。例: fs/xfs/xfs_log.o
    for ($round = 0; $round -lt 12 -and $Text.Contains('$'); $round++) {
        # 名前の前（addprefix）か後ろ（addsuffix）に、同じ文字を付けます。
        $next = $script:makeAdd.Replace($Text, { param($m) [string]::Join(' ', [string[]]@(foreach ($word in $m.Groups[3].Value.Split($script:spaces, [StringSplitOptions]::RemoveEmptyEntries)) { if ($m.Groups[1].Value -ceq 'addprefix') { $m.Groups[2].Value.Trim() + $word } else { $word + $m.Groups[2].Value.Trim() } })) })
        # 並べ替え（sort）と空白の整理（strip）は、外側の書き方だけを除いて、中の名前を残します。
        $next = $script:makeSort.Replace($next, '$1')
        # 名前の置き換え（patsubst）は、型に合う名前だけを変え、合わない名前はそのまま残します。
        $next = $script:makeSwap.Replace($next, { param($m)
                $head = $m.Groups[1].Value; $tail = $m.Groups[2].Value
                [string]::Join(' ', [string[]]@(foreach ($word in $m.Groups[5].Value.Split($script:spaces, [StringSplitOptions]::RemoveEmptyEntries)) { if ($word.StartsWith($head, [StringComparison]::Ordinal) -and $word.EndsWith($tail, [StringComparison]::Ordinal)) { $m.Groups[3].Value + $word.Substring($head.Length, $word.Length - $head.Length - $tail.Length) + $m.Groups[4].Value } else { $word } })) })
        # 残りの変数を、値に置き換えます。何も変わらなくなったら、そこで終わります。
        $next = $script:makeName.Replace($next, { param($m) $value = $null; if ($Vars.TryGetValue($m.Groups[1].Value, [ref]$value)) { $value } else { $m.Value } })
        if ($next -ceq $Text) { break }
        $Text = $next
    }
    return $Text
}

function Read-KernelMakefile($Texts, [string]$Folder, [string]$Path) {
    # 組み立ての決まりのファイル1つを読んで、何を組み立てるかをまとめます。
    #
    # 「もし、この設定なら」という分かれ道の行は、見ません。どちらの側に書いてある行も読むので、
    # どちらの設定で組み立てるファイルも集まります。
    #
    # 受け取る値
    #   Texts: すべての組み立ての決まりの中身。ファイルの場所で探す
    #   Folder: このファイルがあるフォルダー。例: fs/xfs
    #   Path: このファイルの場所。例: fs/xfs/Makefile
    # 返す値（表）
    #   Objects: 組み立てるもの（「obj-」「lib-」などの行）の一覧。1つずつに、条件（設定の名前）、
    #     ファイルか下のフォルダーの名前、部品の名前がある。条件が空なのは、いつも組み立てるものと、
    #     条件を読めなかったもの。部品の名前が空なのは、ファイルの名前と同じもの
    #   Parts: いくつかのファイルをまとめた部品の名前ごとの、中身のファイルの一覧
    $objects = [Collections.Generic.List[object]]::new()
    $parts = [Collections.Generic.Dictionary[string, object]]::new($script:ordinal)
    # 変数の値を入れる表です。初めから決まっている値を、先に入れておきます。BITS と SRCARCH は、
    # 64ビットの x86 の CPU 用という意味です。src と obj は、今のフォルダーです。srctree と objtree は、
    # いちばん上のフォルダーです。
    $vars = [Collections.Generic.Dictionary[string, string]]::new($script:ordinal)
    foreach ($pair in @(@('BITS', '64'), @('SRCARCH', 'x86'), @('src', $Folder), @('obj', $Folder), @('srctree', ''), @('objtree', ''))) { $vars[$pair[0]] = $pair[1] }
    # 1行ずつに分けます。行の終わりの「\」は、次の行に続く印なので、先に1行につなぎます。
    $lines = [Collections.Generic.List[string]]::new($Texts[$Path].Replace("\`n", ' ').Split("`n"))
    $reads = 0
    for ($i = 0; $i -lt $lines.Count; $i++) {
        # 「#」から後ろは説明（コメント）なので、除きます。空になった行は、とばします。
        $line = $lines[$i]
        $place = $line.IndexOf('#')
        if ($place -ge 0) { $line = $line -replace '(^|\s)#.*$', '' }
        $line = $line.Trim()
        if (-not $line) { continue }
        if ($line -cmatch '^[-s]?include\s+(.*)$') {
            # include の行は、ほかのファイルの中身を、その場所に読み込むという意味です（amdgpu、
            # kvm などの部品にある）。その中身を次の行に入れて、続きとして読みます。終わりなく続かないように、
            # 400回目からは読み込みません。
            $reads++
            $more = [Collections.Generic.List[string]]::new()
            foreach ($word in (Expand-KernelText $Matches[1] $vars).Split($script:spaces, [StringSplitOptions]::RemoveEmptyEntries)) { $name = Join-KernelPath '' $word; if ($Texts.ContainsKey($name)) { $more.AddRange($Texts[$name].Replace("\`n", ' ').Split("`n")) } }
            if ($reads -lt 400) { $lines.InsertRange($i + 1, $more) }
            continue
        }
        # 値を入れる行（「=」のある行）だけを、左の名前、記号、右の値に分けます。
        if (-not $line.Contains('=')) { continue }
        $match = $script:makeSet.Match($line)
        if (-not $match.Success) { continue }
        # 左の名前に条件が付いていれば、条件の設定の名前（$condition）を取り出します。
        # 例: obj-$(CONFIG_XFS_FS) なら、名前は obj、条件は XFS_FS
        # 設定の値が y（本体に組み込む）か m（部品にする）かは、ここでは分かりません。そこで、変数としては、
        # obj-y と obj-m の両方に、右の値を入れます。
        $left = $match.Groups[1].Value
        $condition = ''
        $key = ''
        $names = @($left)
        $if = $script:makeIf.Match($left)
        if ($if.Success) {
            $key = $if.Groups[1].Value
            $option = $script:makeOption.Match($if.Groups[2].Value)
            if ($option.Success) { $condition = $option.Groups[1].Value + $option.Groups[2].Value }
            $names = @(($key + '-y'), ($key + '-m'))
        }
        # 条件が無ければ、「-y」「-m」「-objs」の前を、名前とします。例: xfs-y なら xfs、obj-y なら obj
        else { $kind = $script:makeKind.Match($left); if ($kind.Success) { $key = $kind.Groups[1].Value } }
        # 右の値を、変数として覚えます。前の値を捨てるのは、記号が「:=」のときだけです。ほかの記号なら、
        # 前の値の後ろに足します。
        $value = Expand-KernelText $match.Groups[3].Value $vars
        foreach ($name in $names) { if ($vars.ContainsKey($name) -and $match.Groups[2].Value -cne ':=') { $vars[$name] = $vars[$name] + ' ' + $value } else { $vars[$name] = $value } }
        # ここから、右の値に並んでいる名前を1つずつ見ます。「.o」で終わるものはファイル、「/」
        # で終わるものは下のフォルダーです。ほかは、とばします。
        if (-not $key) { continue }
        $key = Expand-KernelText $key $vars
        foreach ($word in $value.Split($script:spaces, [StringSplitOptions]::RemoveEmptyEntries)) {
            $down = $word.EndsWith('/', [StringComparison]::Ordinal)
            if (-not $down -and -not $word.EndsWith('.o', [StringComparison]::Ordinal)) { continue }
            # 名前を、このフォルダーから見た書き方にそろえます。例: fs/xfs/xfs_log.o なら xfs_log.o
            if ($Folder -and $word.StartsWith($Folder + '/', [StringComparison]::Ordinal)) { $word = $word.Substring($Folder.Length + 1) }
            $word = Join-KernelPath '' $word
            if ($down) { $word += '/' }
            # 「obj-」と「lib-」の行なら、組み立てるものに加えます。
            if ($key -ceq 'obj' -or $key -ceq 'lib') { $objects.Add(@($condition, $word, '')) }
            elseif ($key -ceq 'crypto-objs') {
                # Amazon Linux 2023 の kernel 6.18 は、暗号の部品を、この別の書き方で並べています。「obj-」
                # の行と同じに組み立てます（scripts/Makefile.build というファイルで決まっている）。
                # いつも組み立てるものは、fips140 という1つの部品に入ります。
                $part = ''; if (-not $condition) { $part = 'fips140' }
                $objects.Add(@($condition, $word, $part))
            }
            # ほかの名前の行は、部品の中身です。部品の名前ごとにためます。
            else { if (-not $parts.ContainsKey($key)) { $parts[$key] = [Collections.Generic.List[string]]::new() }; $parts[$key].Add($word) }
        }
    }
    return @{ Objects = $objects; Parts = $parts }
}

function Get-KernelPlace([string]$Folder) {
    # フォルダーの中の、条件の書いていないファイルが、どの設定のときに組み立てられるかを返します。
    #
    # 条件の無い行（obj-y）でも、そのフォルダー自体が「設定 XFS_FS を使うときだけ」と、
    # 上のフォルダーの決まりに書いてあることがあります。そのときは、上の条件を引き継ぎます。
    # 分からなければ、空の文を1つだけ返します。kernel の本体に入ることがあるものとして扱うためです。
    #
    # 使う表は、下の Get-KernelFiles が用意します。$script:into は、フォルダーごとの「上のどのフォルダーから、
    # どの条件で進むか」です。$script:places は、一度調べた答えの控えです。
    if ($script:places.ContainsKey($Folder)) { return , $script:places[$Folder] }
    # 先に「分からない」（空の文）を覚えておきます。フォルダーどうしが互いを指していても、
    # 終わりなく調べ続けないためです。
    $script:places[$Folder] = @('')
    $found = [Collections.Generic.SortedSet[string]]::new($script:ordinal)
    # このフォルダーへ進む行の条件を、すべて集めます。行に条件が無いか、条件を読めなければ、
    # さらに上のフォルダーの条件を調べます。
    if ($script:into.ContainsKey($Folder)) { foreach ($entry in $script:into[$Folder]) { if ($entry[0]) { [void]$found.Add($entry[0]) } else { foreach ($one in (Get-KernelPlace $entry[1])) { [void]$found.Add($one) } } } }
    if ($found.Count -gt 0) { $script:places[$Folder] = [string[]]@($found) }
    return , $script:places[$Folder]
}

function Get-KernelFiles([string]$Root) {
    # kernel 1つ分の組み立ての決まりをすべて読んで、ソースのファイルと部品の対応を集めます。
    #
    # 受け取る値
    #   Root: kernel-devel を広げたフォルダーの中の、いちばん上の Makefile がある所
    # 返す値（表）
    #   Files: ソースのファイル（拡張子は付けない）ごとの、「設定の名前:部品の名前」の集まり。
    #     本体に入ることがあるものは「-」。フォルダーの中のファイルの名前が分からないときは、名前を「*」にする。
    #     例: fs/xfs/xfs_log の所に「XFS_FS:xfs」
    #   Missing: 組み立ての決まりが入っていないフォルダー。中のファイルは、表に載らない
    #
    # 次の $skip は、読まないフォルダーです。開発用の道具、例、説明、ヘッダー（いくつものコードが共通で読み込む
    # ファイル）などがあります。
    $skip = @('tools', 'scripts', 'samples', 'Documentation', 'usr', 'include')
    $Root = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    $texts = [Collections.Generic.Dictionary[string, string]]::new($script:ordinal)
    # 広げたフォルダーから、組み立ての決まりのファイル（Kbuild、Makefile と、「Makefile.」で始まるもの）
    # だけを読みます。x86 でない CPU 用のフォルダー（arch/arm64 など）は、とばします。表は、
    # x86_64 の kernel だけのものだからです。
    foreach ($path in [IO.Directory]::EnumerateFiles($Root, '*', [IO.SearchOption]::AllDirectories)) {
        $name = [IO.Path]::GetFileName($path)
        if ($name -cne 'Kbuild' -and $name -cne 'Makefile' -and -not $name.StartsWith('Makefile.', [StringComparison]::Ordinal)) { continue }
        $place = $path.Substring($Root.Length + 1).Replace('\', '/')
        if ($place.Contains('/') -and ($skip -ccontains $place.Substring(0, $place.IndexOf('/')) -or ($place.StartsWith('arch/', [StringComparison]::Ordinal) -and $place.IndexOf('/') -ne $place.LastIndexOf('/') -and -not $place.StartsWith('arch/x86/', [StringComparison]::Ordinal)))) { continue }
        $texts[$place] = [IO.File]::ReadAllText($path).Replace("`r", '')
    }
    # フォルダーごとに、初めに読むファイルを1つ決めます。
    $main = [Collections.Generic.SortedDictionary[string, string]]::new($script:ordinal)
    foreach ($place in $texts.Keys) {
        $cut = $place.LastIndexOf('/'); $name = $place.Substring($cut + 1)
        if ($name -cne 'Kbuild' -and $name -cne 'Makefile') { continue }
        $folder = ''; if ($cut -ge 0) { $folder = $place.Substring(0, $cut) }
        # Kbuild と Makefile の両方があれば、Kbuild を使います。kernel を組み立てるときの決まりと同じです。
        if (-not $main.ContainsKey($folder) -or $name -ceq 'Kbuild') { $main[$folder] = $place }
    }
    # フォルダーを1つずつ読みます。下のフォルダーへ進む行があれば、どの条件で進むかを、$script:into に入れます。
    $made = [ordered]@{}
    $script:into = [Collections.Generic.Dictionary[string, object]]::new($script:ordinal)
    $script:places = [Collections.Generic.Dictionary[string, object]]::new($script:ordinal)
    foreach ($folder in $main.Keys) {
        $read = Read-KernelMakefile $texts $folder $main[$folder]
        $made['/' + $folder] = $read
        foreach ($entry in $read.Objects) {
            if (-not $entry[1].EndsWith('/', [StringComparison]::Ordinal)) { continue }
            $down = Join-KernelPath $folder $entry[1]
            if (-not $script:into.ContainsKey($down)) { $script:into[$down] = [Collections.Generic.List[object]]::new() }
            $script:into[$down].Add(@($entry[0], $folder))
        }
    }
    # ここから、対応の表を作ります。初めに、組み立ての決まりが入っていないフォルダーを扱います。
    # 部品の名前が分かっている3つ（$script:kernelHidden）は、中のすべてのファイル（「*」）を、
    # その部品のものとします。ほかは、Missing に入れます。
    $table = [Collections.Generic.Dictionary[string, object]]::new($script:ordinal)
    $missing = [Collections.Generic.SortedSet[string]]::new($script:ordinal)
    foreach ($down in $script:into.Keys) {
        if ($main.ContainsKey($down) -or $down.Contains('$')) { continue }
        if (-not $script:kernelHidden.ContainsKey($down)) { [void]$missing.Add($down); continue }
        $table[$down + '/*'] = [Collections.Generic.SortedSet[string]]::new($script:ordinal)
        foreach ($condition in (Get-KernelPlace $down)) { if ($condition) { [void]$table[$down + '/*'].Add($condition + ':' + $script:kernelHidden[$down]) } else { [void]$table[$down + '/*'].Add('-') } }
    }
    # 次に、組み立てるファイルを1つずつ見て、部品の名前（$name）と条件（$conditions）を決めます。
    # 部品の名前の「-」は「_」に変えます。サーバーの一覧に出る名前と、書き方をそろえるためです。
    foreach ($key in $made.Keys) {
        $folder = $key.Substring(1)
        $parts = $made[$key].Parts
        foreach ($entry in $made[$key].Objects) {
            if (-not $entry[1].EndsWith('.o', [StringComparison]::Ordinal)) { continue }
            $name = $entry[1].Substring($entry[1].LastIndexOf('/') + 1); $name = $name.Substring(0, $name.Length - 2).Replace('-', '_')
            if ($entry[2]) { $name = $entry[2] }
            # 行に条件が無いか、条件を読めなければ、フォルダーの条件を使います。
            $conditions = @($entry[0]); if (-not $entry[0]) { $conditions = Get-KernelPlace $folder }
            # 部品が、いくつかのファイルをまとめたものなら、その中身をたどります。部品と同じ名前のソースの
            # ファイルは、ふつうはありません。あるときは、部品の中身に、その名前も書いてあります。
            $seen = [Collections.Generic.HashSet[string]]::new($script:ordinal)
            $todo = [Collections.Generic.Stack[string]]::new(); $todo.Push($entry[1])
            while ($todo.Count -gt 0) {
                $word = $todo.Pop(); $part = $word.Substring(0, $word.Length - 2)
                if (-not $seen.Add($part)) { continue }
                $inside = $null
                if ($parts.TryGetValue($part, [ref]$inside)) { foreach ($one in $inside) { if ($one.EndsWith('.o', [StringComparison]::Ordinal)) { $todo.Push($one) } }; if (-not $inside.Contains($word)) { continue } }
                # 「$」が残っている名前は、make の関数で作る名前なので、読めません。表に載せないので、
                # 判定では「決められない」になり、その脆弱性は知らせます。
                if ($part.Contains('$') -or $name.Contains('$')) { continue }
                # このファイルの所に、「設定の名前:部品の名前」を加えます。条件が空なら、
                # 本体に入ることがある印の「-」を加えます。
                $file = Join-KernelPath $folder $part
                if (-not $table.ContainsKey($file)) { $table[$file] = [Collections.Generic.SortedSet[string]]::new($script:ordinal) }
                foreach ($condition in $conditions) { if ($condition) { [void]$table[$file].Add($condition + ':' + $name) } else { [void]$table[$file].Add('-') } }
            }
        }
    }
    return @{ Files = $table; Missing = [string[]]@($missing) }
}

function Format-KernelTable($Series) {
    # 集めた対応を、表のファイル（src\KernelParts.txt）に書く文にします。
    #
    # 同じ系列の、いくつもの版の対応は、1つに合わせます。版の途中で、ファイルの分け方や部品の名前が
    # 変わることがあるためです（実験 BO）。
    #
    # 受け取る値
    #   Series: 系列の番号ごとの、読んだ kernel の一覧。1つずつに、版（Version）と、上の Get-KernelFiles が
    #     集めた対応（Files）がある
    # 返す値: 表の文。フォルダーの行の下に、次の形の行が並ぶ。初めに空白が1つあり、「12」
    # は系列 1 と 2 で同じという意味
    # 例:  12 XFS_FS:xfs kmem
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('# kernel のソースのファイルと、部品の対応（docs/design.md 7.4 の「kernel の部品」）。tests\Test-RealKernel.ps1 が作る。手で直さない。')
    # 系列ごとに、表を作るのに使った版を、「# 系列の番号 版 …」の行に書きます。次に、対応を、ファイルごと、
    # 系列ごとに合わせます。
    $files = [Collections.Generic.SortedDictionary[string, object]]::new($script:ordinal)
    foreach ($digit in $Series.Keys) {
        $lines.Add('# ' + $digit + ' ' + (@(foreach ($one in $Series[$digit]) { $one.Version }) -join ' '))
        foreach ($one in $Series[$digit]) {
            foreach ($file in $one.Files.Keys) {
                $by = $null
                if (-not $files.TryGetValue($file, [ref]$by)) { $by = [Collections.Generic.SortedDictionary[string, object]]::new($script:ordinal); $files[$file] = $by }
                if (-not $by.ContainsKey($digit)) { $by[$digit] = [Collections.Generic.SortedSet[string]]::new($script:ordinal) }
                $by[$digit].UnionWith($one.Files[$file])
            }
        }
    }
    # フォルダーごとに、同じ対応のファイルを1行にまとめます。いくつもの系列で対応が同じなら、
    # 系列の番号をつなげます。たとえば、1 と 2 で同じなら「12」です。
    $folders = [Collections.Generic.SortedDictionary[string, object]]::new($script:ordinal)
    foreach ($file in $files.Keys) {
        $cut = $file.LastIndexOf('/')
        $folder = $file.Substring(0, $cut)
        if (-not $folders.ContainsKey($folder)) { $folders[$folder] = [Collections.Generic.SortedDictionary[string, object]]::new($script:ordinal) }
        $same = [ordered]@{}
        foreach ($digit in $files[$file].Keys) { $text = [string]::Join('|', $files[$file][$digit]); $same[$text] = [string]$same[$text] + $digit }
        foreach ($text in $same.Keys) {
            $row = $same[$text] + ' ' + $text
            if (-not $folders[$folder].ContainsKey($row)) { $folders[$folder][$row] = [Collections.Generic.List[string]]::new() }
            $folders[$folder][$row].Add($file.Substring($cut + 1))
        }
    }
    # フォルダーの名前と、その中の行を、順に並べます。
    foreach ($folder in $folders.Keys) {
        $lines.Add($folder)
        foreach ($row in $folders[$folder].Keys) { $lines.Add(' ' + $row + ' ' + [string]::Join(' ', $folders[$folder][$row])) }
    }
    return ([string]::Join("`n", $lines) + "`n")
}
