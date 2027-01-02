# サーバーに入っているものの一覧を読んで、脆弱性が公開されたパッケージが「入っているか」と、もう「更新済みか」
# を決める部品です。
#
# Red Hat と AWS が公開する脆弱性には、サーバーに入っていないパッケージのものも、たくさんあります。その中から、
# 関係のあるものだけを選ぶために使います。使うのは次の2つで、どちらも同じ決まりで決めます。
# - 収集: 設定に Servers（サーバーの名前）を書いた製品で、知らせるものを絞ります。
# - New-InstalledList.ps1: 何が入っているかを人が見るための表（CSV）を作ります。
#
# 読むのは、人がサーバーで命令を動かして書き出し、この PC に持ち出したファイルです（docs/server-list.md）。
# サーバー1台に1つあり、「サーバーの一覧」と呼びます。この部品は、サーバーにはつなぎません。
# ファイルを読むだけで、書きません。
# ファイルの中身は、次の順に並んでいます。下の例では、欄の区切りを「|」で示します。実際の区切りはタブです。
# 1. 始めの印
# 例: # critical-watch 4
# 2. 入っているパッケージ。1行が1つで、8つの欄があります。名前、エポック、版とリリース、CPU の種類、
#    元のパッケージ、モジュールの名札、入れた時刻、説明の順です。
# 例: openssl-libs | 1 | 1.1.1k-14.el8_6 | x86_64 | openssl-1.1.1k-14.el8_6.src.rpm | (none) | 1798600000 | 説明
# 3. 「# software」の行と、OS の配布元のほかから入れたもの。種類、名前、版、場所か提供元の4つの欄があります。
# 例: java | log4j-core-2.17.1.jar | | /opt/app/lib/log4j-core-2.17.1.jar
# 4. 「# kernel」の行と、kernel（OS の中心のプログラム）の部品。読み方は src\KernelParts.ps1 にあります。
# 例: part | xfs | kernel | on | libcrc32c | fs-xfs
# 5. 終わりの印。一覧を取った時刻、サーバーが起動した時刻、動いている kernel の版、
#    その前までの行の数が入ります。
# 例: # end 2027-01-04T01:00:00Z boot=1798700000 kernel=4.18.0-553.6.1.el8_10.x86_64 lines=2345
#
# 中に出てくる言葉の意味は、次のとおりです。
# - 入れた時刻と、サーバーが起動した時刻（boot=）は、1970年の初めからの秒数で書いてあります。
# - 「元のパッケージ」は、そのパッケージを作るもとになったもの（ソースの RPM）です。1つの元から、
#   いくつものパッケージが作られます。たとえば openssl-libs は、openssl から作られます。
# - 「モジュール」は、RHEL 8 で、版の系列（ストリーム）を選んで入れるパッケージのまとまりです。例: httpd:2.4
#
# 見逃しを防ぐために、次の2つを守ります。
# - 1台分でも使えないファイルがあれば、その製品の新しい一覧は使いません。足りない一覧で絞ると、
#   入っているものを「入っていない」と間違えるためです。
# - 「入っていない」「更新済み」と決めるのは、すべてのサーバーで確かめられたときだけです。分からないものは、
#   知らせる側に残します。
#
# ほかの部品の関数も使います。ファイルの読み取りは Store.ps1、名前のそろえ方は Names.ps1、
# 版の比べ方は RpmVersion.ps1、kernel の部品は KernelParts.ps1、時刻の書き方は Investigate.ps1、
# 表や一覧から値を取り出す関数は Judge.ps1 にあります。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.4 にあります。サポートの期限は 7.1 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# サーバーの一覧（<サーバーの名前>.txt）を、人が置くフォルダーです。収集は、
# 別の場所を指定されなければ、ここを読みます。
$script:CWListDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'output\サーバーの一覧'
# この部品で扱える OS です。Product は、設定に書く製品の名前です。Prefix は、New-InstalledList.ps1 が作る表の
# ファイルの名前の始まりです。
# どの OS の一覧かは、OS の版を示すパッケージで見分けます。その名前が Release で、OS に必ず入っています。
# Version は、その版の始まりを表す文字の並びの型（正規表現）です。「^8\.」は「8.10-0.3.el8」に当たります。
$script:CWListSystems = @(
    [ordered]@{ Product = 'RHEL 8'; Prefix = 'RHEL8'; Release = 'redhat-release'; Version = '^8\.' }
    [ordered]@{ Product = 'Amazon Linux 2023'; Prefix = 'AmazonLinux2023'; Release = 'system-release'; Version = '^2023\.' }
)
# ファイルの中の、部分の始まりを示す行です。上から、ファイルの始め、OS の配布元のほかから入れたもの、
# kernel の部品です。
# 始めの印の「4」は、一覧の形の番号です。一覧で調べることを増やしたら、docs/server-list.md の命令と、
# ここの数を上げます。前の形の一覧を読んで、調べていないものを「無かった」と間違えないためです。
$script:CWListBegin = '# critical-watch 4'
$script:CWListSoftware = '# software'
$script:CWListParts = '# kernel'
# パッケージの行にある、欄の数です。これより少ない行があれば、ファイルは使えません。
$script:CWListFields = 8
# 最後の行（終わりの印）の形です。一覧を取った時刻、サーバーが起動した時刻（1970年からの秒数）、
# 動いている kernel の版、その前の行の数を取り出します。
# 例: # end 2027-01-04T01:00:00Z boot=1798700000 kernel=4.18.0-553.6.1.el8_10.x86_64 lines=2345
$script:CWListEnd = [regex]::new('^# end ([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) boot=([0-9]+) kernel=(\S+) lines=([0-9]+)$')
# パッケージ（RPM）の記録に出ないものの種類と、人に見せる文に書くときの名前です。Flatpak は、RPM とは別の、
# アプリの配り方です。サーバーで使っているかは、一覧の「# software」の後の行で決めます。
$script:CWListOutside = [ordered]@{ Container = 'コンテナー'; Flatpak = ' Flatpak ' }
# kernel の、元のパッケージの名前の形です。kernel、kernel-rt、kernel6.12 などに当たります。
# kernel だけは、ほかと分けて扱います。更新しても古い版が残り、その中の1つだけが動くためです。
$script:CWListKernel = [regex]::new('^kernel([0-9.]+|-rt)?$')
# RHEL 8 の部品（Application Streams）の名前を、Red Hat のページの書き方から、サーバーの一覧に出る名前に
# 直すための表です。「RHEL 8 の部品」は、Node.js 20 や Python 3.9 のように、OS の本体とは別にサポートの
# 期限があるものです（設計書 7.1 の「RHEL 8 の部品の期限」）。
# 左が Red Hat のページの名前、右が一覧の名前です。{0} の所には、版が入ります。たとえば OpenJDK 17 は
# java-17-openjdk です。
# ここに無い部品は、モジュールの「名前:ストリーム」の形で出ます。たとえば Node.js 20 は nodejs:20 です。
# .NET は、動かすのに要るパッケージの名前で見ます。系列をまたぐ共通のパッケージがあり、それで見ると、
# 入れていない系列も「入っている」に見えるためです。
$script:CWStreamNames = @{
    '.NET' = 'dotnet-runtime-{0}'; 'authd' = 'authd'; 'gcc-toolset' = 'gcc-toolset-{0}'; 'Apache Subversion' = 'subversion:{0}'
    'OpenJDK' = 'java-{0}-openjdk'; 'OpenJDK 8' = 'java-1.8.0-openjdk'
    'Python' = 'python{0}'; 'Python 2.7' = 'python27:{0}'; 'Python 3.8' = 'python38:{0}'; 'Python 3.9' = 'python39:{0}'
    'SWIG 3' = 'swig:3.0'; 'SWIG 4' = 'swig:4.0'
}
# サポートが「もうすぐ終わる」と知らせ始める時期です。終わる月の2か月前の1日から知らせます（設計書 7.1）。
$script:CWStreamMonths = 2
# 公開元が書く、修正版の名前の形です。1つ目は、ふつうのパッケージの「名前-エポック:版-リリース」です。2つ目は、
# モジュールの「名前:ストリーム-番号.印」です。
# 例: openssl-1:1.1.1k-14.el8_6 と、httpd:2.4-8100020261218003047.489197e6
$script:CWFixPackage = [regex]::new('^(.+)-([0-9]+):([^:/]+-[^:/-]+)$')
$script:CWFixModule = [regex]::new('^([^:/]+:[^:/-]+)-([0-9]+)\.')

function Read-CWServerFile {
    # サーバー1台分のファイルを読み、中身を表に直します。
    #
    # ファイルの中身がおかしいときは、そこで読むのをやめて、理由を Reason に入れて返します。欠けた一覧を使うと、
    # 入っているものを「入っていない」と間違えるためです。ファイルが無いときと開けないときは、
    # エラーとして止まります。
    #
    # 受け取る値
    #   Path: ファイルの場所。名前から .txt を除いたものを、サーバーの名前とする
    # 返す値（表）
    #   Server: サーバーの名前
    #   Reason: 使えない理由。使えるなら、値なし（$null）
    #   System: どの OS か（上の $script:CWListSystems の中の1つ）
    #   Taken: 一覧を取った時刻
    #   Packages: 入っているパッケージの一覧。1つずつに、名前（Name）、版（Version）、説明（Summary）、
    #     公開元が使うことのある名前（Names）がある
    #   Software: OS の配布元のほかから入れたものの一覧。1つずつに、種類、名前、版、場所か提供元がある
    #   Uses: コンテナーと Flatpak を使っているか。None は「使っていない」、Used は「使っている」、
    #     Unknown は「分からない」
    #   Updates: 更新済みかを決めるための値（下の Get-CWServerUpdates が返すもの）
    #   Kernel: kernel の部品（src\KernelParts.ps1 の Get-CWServerKernel が返すもの）
    param([Parameter(Mandatory = $true)][string]$Path)
    $list = [ordered]@{ Server = [IO.Path]::GetFileNameWithoutExtension($Path); Reason = $null; System = $null; Taken = $null; Packages = [Collections.Generic.List[object]]::new(); Software = [Collections.Generic.List[object]]::new(); Uses = [ordered]@{ Container = 'None'; Flatpak = 'None' }; Updates = $null; Kernel = $null }
    # ファイルを読み、1行ずつに分けます。PC に持ち出すときに、行の終わりの印が Windows の形に
    # 変わることがあるので、先にそろえます。
    $lines = (Read-CWText -Path $Path).Replace("`r", '').TrimEnd("`n").Split("`n")
    # 最後の行が、終わりの印かを確かめます。サーバーの命令は、すべてを書き終えてから、この行を書きます。
    # 無ければ、途中で止まったか、途中で切れたファイルか、前の形の一覧です。
    $end = $script:CWListEnd.Match($lines[$lines.Length - 1])
    if (-not $end.Success) { $list.Reason = '最後の行が、終わりの印（# end）の形ではない。途中で終わったか、持ち出す途中で切れているか、前の形の一覧。docs\server-list.md の手順で取り直す'; return $list }
    # 始めの印と、行の数を確かめます。行の数が終わりの印の lines= と違えば、途中の行が抜けています。
    if ($lines[0] -cne $script:CWListBegin -or [long]$end.Groups[4].Value -ne $lines.Length - 1) { $list.Reason = '始めの印が無いか、行の数が、終わりの印に書いた数（' + $end.Groups[4].Value + '）と違う。行が欠けている。docs\server-list.md の手順で取り直す'; return $list }
    # 一覧を取った時刻と、サーバーが起動した時刻を覚えます。起動した時刻は、下で、パッケージを入れた時刻と
    # 比べます。$builds は、更新済みかを決めるための値をためる場所です。
    $list.Taken = [DateTimeOffset]::Parse($end.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)
    $boot = [long]$end.Groups[2].Value
    $builds = [Collections.Generic.List[object]]::new()
    # 「# software」と「# kernel」の行が、何行目にあるかを探します。ファイルを3つの部分に分けるためです。
    # どちらかが無ければ、使えません。
    $software = [Array]::IndexOf($lines, $script:CWListSoftware)
    $parts = [Array]::IndexOf($lines, $script:CWListParts)
    if ($software -lt 0 -or $parts -lt $software) { $list.Reason = '2つ目の部分の印（# software）か、3つ目の部分の印（# kernel）が無い。docs\server-list.md の手順で取り直す'; return $list }
    # 2つ目の部分（OS の配布元のほかから入れたもの）を、4つの欄に分けて覚えます。
    for ($i = $software + 1; $i -lt $parts; $i++) { $list.Software.Add($lines[$i].Split([char[]]"`t", 4)) }
    # コンテナーと Flatpak を使っているかを決めます。調べられなかった所（unread の行）が1つでもあれば、
    # 「使っていない」とは言えません。そこで、両方を「分からない」にします。
    foreach ($line in $list.Software) { if ($line[0] -ceq 'unread') { $list.Uses.Container = 'Unknown'; $list.Uses.Flatpak = 'Unknown' } }
    # 使っていると分かる行（container、container-store、flatpak）があれば、「使っている」にします。
    foreach ($line in $list.Software) { if ($line[0] -ceq 'container' -or $line[0] -ceq 'container-store') { $list.Uses.Container = 'Used' } elseif ($line[0] -ceq 'flatpak') { $list.Uses.Flatpak = 'Used' } }
    # 1つ目の部分（入っているパッケージ）を、1行ずつ読みます。
    for ($i = 1; $i -lt $software; $i++) {
        # 1行を8つの欄に分けます。順番は、名前、エポック、版とリリース、CPU の種類、元のパッケージ、
        # モジュールの名札、入れた時刻、説明です。欄が足りない行か、名前が空の行が1つでもあれば、
        # ファイルが崩れているので、使いません。
        $fields = $lines[$i].Split([char[]]"`t", $script:CWListFields)
        if ($fields.Length -ne $script:CWListFields -or -not $fields[0]) { $list.Reason = [string]($i + 1) + '行目の欄が ' + $script:CWListFields + ' つではない。タブで分けた、rpm の結果のままのファイルが要る'; return $list }
        # gpg-pubkey は、パッケージの署名を確かめる鍵です。ソフトではないので、とばします。
        if ($fields[0] -ceq 'gpg-pubkey') { continue }
        # OS の版を示すパッケージなら、どの OS かが決まります。たとえば、redhat-release の版が「8.」
        # で始まれば RHEL 8 です。
        foreach ($system in $script:CWListSystems) { if ($fields[0] -ceq $system.Release -and $fields[2] -match $system.Version) { $list.System = $system } }
        # 公開元が脆弱性の情報に書く名前は、次の3つのどれかです。1つでも省くと、入っているものを「入っていない」
        # と間違えるので、すべてを用意します（設計書 7.4 の「名前の合わせ方」）。
        # - モジュールの名前とストリーム。名札の、初めの2つの部分です。
        #   例: httpd:2.4:8100020261218003047:489197e6 なら httpd:2.4
        # - 元のパッケージの名前。例: openssl-1.1.1k-14.el8_6.src.rpm なら openssl
        # - パッケージの名前。例: mod_http2
        $names = [Collections.Generic.List[string]]::new()
        $module = $fields[5].Split(':')
        if ($module.Length -ge 2) { $names.Add($module[0] + ':' + $module[1]) }
        # 元のパッケージのファイルの名前を、名前（openssl）と、版とリリース（1.1.1k-14.el8_6）に分けます。
        $source = [regex]::Match($fields[4], '^(.+)-([^-]+-[^-]+)\.(no)?src\.rpm$')
        if ($source.Success) { $names.Add($source.Groups[1].Value) }
        $names.Add($fields[0])
        $list.Packages.Add([ordered]@{ Name = $fields[0]; Version = $fields[2]; Summary = $fields[7]; Names = $names.ToArray() })
        # このパッケージを、サーバーが起動した後に入れたか（更新したか）を調べます。後に入れたものは、
        # 古いプログラムがまだ動いているおそれがあるためです。入れた時刻が読めなければ、
        # 起動した後に入れたものとして扱います。「再起動が要る」と知らせる側です。
        $time = [long]0
        $after = -not [long]::TryParse($fields[6], [ref]$time) -or $time -ge $boot
        # 更新済みかを決めるための値を、1つ分ためます。Full は、動いている kernel の版と比べるための
        # 「版-リリース.CPU の種類」です。
        $builds.Add([ordered]@{ Name = $fields[0]; Full = ($fields[2] + '.' + $fields[3]); Epoch = $fields[1]; Source = $source.Groups[1].Value; Version = $source.Groups[2].Value; Module = $module; After = $after })
    }
    # すべてのパッケージを見終わったので、ためた値を、公開元の名前ごとにまとめます。
    $list.Updates = Get-CWServerUpdates -Builds $builds.ToArray() -Kernel $end.Groups[3].Value
    # 3つ目の部分（kernel の部品）は、行をそのまま取り出して、src\KernelParts.ps1 に読んでもらいます。
    # 「# kernel」の行と、終わりの印は渡しません。
    $rows = [string[]]::new($lines.Length - $parts - 2)
    [Array]::Copy($lines, $parts + 1, $rows, 0, $rows.Length)
    $list.Kernel = Get-CWServerKernel -Lines $rows -Release $end.Groups[3].Value
    # RHEL 8 か Amazon Linux 2023 だと分かるパッケージが無ければ、どの製品の一覧かが決まらないので、使えません。
    # ほかの版の OS（RHEL 9 など）の一覧も、これに当たります。
    if ($null -eq $list.System) { $list.Reason = 'OS が決まらない。RHEL 8 の redhat-release も、Amazon Linux 2023 の system-release も入っていない' }
    return $list
}

function Get-CWServerUpdates {
    # サーバー1台に入っているものの版と、その版がもう動いているかを、公開元が書く名前ごとにまとめます。
    #
    # 修正版が出たときに「更新済みか」を決めるための材料です。決めるのは、下の Get-CWUpdateState です
    # （設計書 7.4 の「更新済みの判定」）。
    #
    # 受け取る値
    #   Builds: 入っているパッケージの一覧（上の Read-CWServerFile がためたもの）
    #   Kernel: 動いている kernel の版。例: 4.18.0-553.6.1.el8_10.x86_64
    # 返す値: 公開元が書く名前（元のパッケージか、モジュール）ごとに、「版 エポック 状態」の文を入れた表。
    # 名前は、比べやすいように書き方をそろえてある。例: openssl の所に「1.1.1k-14.el8_6 1 Booted」
    #   - 版: 元のパッケージの版。違う版が入っていれば、いちばん古いもの。
    #     一部だけを更新したサーバーを「更新済み」と間違えないため。モジュールでは、
    #     名札の3つ目の数の、いちばん古いもの（初めに「0-」を付ける）
    #   - エポック: rpm が版より先に比べる数。いくつもあれば、「,」でつなぐ
    #   - 状態: 次のどれか。動いている kernel では、その代わりに、動いている版が入る
    #       Booted: サーバーが起動した後には、入れても更新してもいない。今の版で動いている
    #       After: 起動した後に、入れたか更新した。古いものが動いているかもしれない
    #       Unknown: 確かめられない
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Builds, [Parameter(Mandatory = $true)][string]$Kernel)
    # 動いている kernel が、入っているどのパッケージのものかを探します。
    $running = $null
    foreach ($build in $Builds) { if ($build.Full -ceq $Kernel -and $script:CWListKernel.IsMatch($build.Source)) { $running = $build } }
    # kernel は、更新しても古い版が残ります。古い版と比べると、いつまでも「更新が要る」になるので、
    # パッケージの名前ごとに、いちばん新しい版だけを見ます。
    $newest = @{}
    foreach ($build in $Builds) {
        if (-not $script:CWListKernel.IsMatch($build.Source)) { continue }
        if (-not $newest.ContainsKey($build.Name) -or (Compare-CWRpmVersion -A $build.Version -B $newest[$build.Name].Version) -gt 0) { $newest[$build.Name] = $build }
    }
    # ここから、公開元の名前ごとにまとめます。$take は、値を1つ、表に加える処理です。下の何か所かで使います。
    # 同じ名前の値がもうあれば、版は古いほうを残します。エポックは、すべて覚えます。
    $found = @{}
    $take = {
        param($Name, $Version, $Epoch, $State)
        $words = ConvertTo-CWNameWords $Name
        if (-not $found.ContainsKey($words)) { $found[$words] = [ordered]@{ Name = $Name; Version = $Version; Epochs = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal); State = $State } }
        $entry = $found[$words]
        if ((Compare-CWRpmVersion -A $Version -B $entry.Version) -lt 0) { $entry.Version = $Version }
        [void]$entry.Epochs.Add($Epoch)
        # 書き方をそろえると、違う名前が同じ文になることがあります。たとえば「a-b」と「a_b」は、どちらも「a b」
        # です。どちらの版か決められないので、「確かめられない」にします。
        if ($entry.Name -cne $Name) { $entry.State = 'Unknown' }
        # 状態は、「起動した後に入れた」と「確かめられない」を優先して残します。一度「確かめられない」
        # になったものは、変えません。
        if ($State -cne 'Booted' -and $entry.State -cne 'Unknown') { $entry.State = $State }
    }
    # パッケージを1つずつ、表に加えます。加え方は、モジュール、kernel、そのほかで違います。
    foreach ($build in $Builds) {
        $state = 'Booted'
        if ($build.After) { $state = 'After' }
        # モジュールのパッケージは、「名前:ストリーム」で加えます。公開元が、モジュールの修正版を、
        # この名前と番号で書くためです。番号の前には「0-」を付けます。ほかのパッケージの「版-リリース」と、
        # 同じ方法で比べられるようにするためです。
        if ($build.Module.Length -ge 3) {
            & $take ($build.Module[0] + ':' + $build.Module[1]) ('0-' + $build.Module[2]) '0' $state
            # モジュールの修正版は、モジュールの名前で書かれます。元のパッケージの名前で書かれた修正版とは、
            # 比べられません。そこで、元のパッケージの名前の分は、「確かめられない」にします。
            if ($build.Source) { & $take $build.Source $build.Version $build.Epoch 'Unknown' }
        }
        # 元のパッケージが分からないものは、とばします。表に無い名前は、「更新済み」になりません。
        elseif (-not $build.Source) { continue }
        # kernel は、更新しても、再起動するまで古い版が動き続けます。そこで、入れた時刻ではなく、
        # 動いている版を、状態の所に入れます。動いている kernel がどのパッケージのものか分からなければ、
        # 「確かめられない」にします。動いていない種類の kernel（使っていない kernel-rt など）は、
        # 再起動が要らないので、Booted のままです。
        elseif ($script:CWListKernel.IsMatch($build.Source)) {
            if (-not [object]::ReferenceEquals($newest[$build.Name], $build)) { continue }
            $state = 'Booted'
            if ($null -eq $running) { $state = 'Unknown' } elseif ($running.Source -ceq $build.Source) { $state = $running.Version }
            & $take $build.Source $build.Version $build.Epoch $state
        }
        # そのほかのパッケージは、元のパッケージの名前で加えます。
        else { & $take $build.Source $build.Version $build.Epoch $state }
    }
    # 名前ごとに、「版 エポック 状態」の1つの文にします。下の Read-CWServerLists が、同じ文になった
    # サーバーをまとめて、台数を数えます。
    $texts = @{}
    foreach ($words in $found.Keys) { $texts[$words] = $found[$words].Version + ' ' + (@($found[$words].Epochs) -join ',') + ' ' + $found[$words].State }
    return $texts
}

function Get-CWUpdateState {
    # 公開元が書いた修正版1つについて、すべてのサーバーで「更新済み」かを決めます（設計書 7.4）。
    #
    # 「更新済み」は、修正版以上の版が入っていて、再起動も済んでいることです。更新済みの分は、知らせません。
    # 1台でも古いか、確かめられなければ、知らせます。更新が入っていても、再起動がまだのサーバーがあれば、
    # 「再起動が要る」と知らせます。
    #
    # 受け取る値
    #   Table: 更新済みの判定に使う表（下の New-CWUpdateTable が作るもの）。Packages は、
    #     そろえた名前ごとの「版 エポック 状態 台数」の一覧。States は、一度決めた答えの控え
    #   Item: 公開元が書いたパッケージの名前。例: openssl
    #   Text: 公開元が書いた修正版。例: openssl-1:1.1.1k-14.el8_6
    # 返す値: 次の数
    #   0: すべてのサーバーで、更新済み
    #   1以上: 更新は入っているが、再起動が要るサーバーの台数
    #   -1: 1台でも古いか、確かめられない
    param([Parameter(Mandatory = $true)]$Table, [Parameter(Mandatory = $true)][string]$Item, [Parameter(Mandatory = $true)][string]$Text)
    # 同じ修正版は、いくつもの CVE に出てきます。一度決めていれば、その答えを返します。
    $id = $Item + '|' + $Text
    if ($Table.States.ContainsKey($id)) { return $Table.States[$id] }
    # 先に「-1」を覚えておきます。下の途中で「-1」を返して終わっても、次に同じことを聞かれたときに、
    # 正しく答えられるようにするためです。
    $Table.States[$id] = -1
    # その名前のものが一覧に無ければ、確かめられません。
    $words = ConvertTo-CWNameWords $Item
    if (-not (Test-CWKey $Table.Packages $words)) { return -1 }
    # 公開元が書いた修正版から、エポックと、版とリリースを取り出します。モジュールなら、番号の前に「0-」
    # を付けて、一覧の値と同じ形にします。どちらの形でもなければ、比べられません。
    $epoch = '0'
    $match = $script:CWFixPackage.Match($Text)
    if ($match.Success) { $epoch = $match.Groups[2].Value; $fixed = $match.Groups[3].Value }
    else {
        $match = $script:CWFixModule.Match($Text)
        if (-not $match.Success) { return -1 }
        $fixed = '0-' + $match.Groups[2].Value
    }
    # 修正版の文の中の名前が、この行のパッケージの名前と違えば、比べられません。
    if ($match.Groups[1].Value -cne $Item) { return -1 }
    # 入っている版を、修正版と比べます。同じ値のサーバーは1行にまとめてあり、行の終わりに台数があります。
    # 1行でも、確かめられないか、修正版より古ければ、「-1」で終わります。
    $waiting = 0
    foreach ($line in (Get-CWItems $Table.Packages[$words])) {
        $parts = ([string]$line).Split(' ')
        if ($parts[2] -ceq 'Unknown' -or (Compare-CWRpmVersion -A $parts[0] -B $fixed) -lt 0) { return -1 }
        # 修正版と同じエポックのものが無いときは、入っているほうのエポックが、
        # どれも修正版より大きければ、修正版より新しいとします。rpm は、版より先にエポックを
        # 比べるためです。1つでも小さければ、「-1」で終わります。
        # すぐ上で、版も修正版以上のものだけに限っています。公開元がエポックを書き間違えていても、
        # 見逃さないためです。
        $epochs = $parts[1].Split(',')
        if ($epochs -cnotcontains $epoch) { foreach ($number in $epochs) { if ([int]$number -lt [int]$epoch) { return -1 } } }
        # 起動した後に変えていなければ、更新済みです。
        if ($parts[2] -ceq 'Booted') { continue }
        # 更新は入っていても、再起動がまだなら、その台数を足します。kernel では、
        # 動いている版が修正版より古いときです。
        if ($parts[2] -ceq 'After' -or (Compare-CWRpmVersion -A $parts[2] -B $fixed) -lt 0) { $waiting += [int]$parts[3] }
    }
    # 決めた答えを覚えてから、返します。
    $Table.States[$id] = $waiting
    return $waiting
}

function New-CWUpdateTable($List) {
    # 更新済みの判定に使う表（上の Get-CWUpdateState に渡す Table）を用意します。答えの控え（States）
    # は、初めは空です。
    # List は、1つの製品の一覧です（下の Read-CWServerLists が返す Lists の中の1つ）。
    return @{ Packages = $List['Packages']; States = [Collections.Hashtable]::new([StringComparer]::Ordinal) }
}

function New-CWInstalledIndex {
    # 公開元が書く名前が、入っているものの名前かを、すばやく調べるための表を作ります。
    #
    # 受け取る値
    #   Names: 入っているパッケージの、公開元が使うことのある名前（上の Read-CWServerFile の Names）
    #   Without: コンテナー（Container）と Flatpak のうち、どのサーバーでも使っていないと確かめられたもの
    # 返す値（表）
    #   Without: 受け取ったものと同じ
    #   Words: 書き方をそろえた名前の集まり。例: httpd:2.4 は「httpd 2 4」
    #   Starts: 名前の、初めの語の並びと、その語で始まるパッケージの例（下の Add-CWInstalledName）
    #   Kinds: 一度調べた、公開元の名前の答えの控え。初めは空
    param([AllowEmptyCollection()][string[]]$Names = @(), [AllowEmptyCollection()][string[]]$Without = @())
    $index = [ordered]@{ Without = $Without; Words = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); Starts = [Collections.Hashtable]::new([StringComparer]::Ordinal); Kinds = [Collections.Hashtable]::new([StringComparer]::Ordinal) }
    foreach ($name in $Names) { Add-CWInstalledName -Index $index -Name $name -Package $name }
    return $index
}

function Get-CWUnusedKinds($List) {
    # コンテナーと Flatpak のうち、どのサーバーでも使っていないと確かめられたものの一覧を返します。List は、
    # 1つの製品の一覧です。
    # 「分からない」（Unknown）サーバーが1台でもあれば、「使っていない」とはしません。
    $kinds = [string[]]@(foreach ($kind in $script:CWListOutside.Keys) { if ([string]$List['Uses'][$kind] -ceq 'None') { $kind } })
    return , $kinds
}

function New-CWListIndex($List) {
    # 1つの製品の一覧から、公開元の名前を調べるための表を作ります。作り方は、
    # 上の New-CWInstalledIndex にあります。
    return New-CWInstalledIndex -Names ([string[]](Get-CWItems $List['Names'])) -Without (Get-CWUnusedKinds $List)
}

function Get-CWOutsideKinds([string]$Item) {
    # 公開元が書く名前が、コンテナーか Flatpak のものなら、その種類の一覧を返します。
    #
    # どちらもパッケージ（RPM）の記録には出ないので、入っているかを、名前だけでは決められません。そのため、
    # 初めに見分けます。上から順に見て、初めに当たったもので決めます。
    # 1. 「:flatpak」がある: Flatpak。例: gimp:flatpak/OpenEXR
    # 2. 「/」が無く、「-container」で終わらない: RPM の名前なので、空の一覧。例: openssl
    # 3. 「flatpak」がある: 両方。Flatpak を配るための、コンテナーのイメージのため。例: rhel8/firefox-flatpak
    # 4. そのほか（「/」があるか、「-container」で終わる）: コンテナー。例: rhel8/httpd-24
    if ($Item.Contains(':flatpak')) { return , [string[]]@('Flatpak') }
    if (-not $Item.Contains('/') -and -not $Item.EndsWith('-container', [StringComparison]::Ordinal)) { return , [string[]]@() }
    if ($Item.Contains('flatpak')) { return , [string[]]@('Container', 'Flatpak') }
    return , [string[]]@('Container')
}

function Test-CWInstalledPart($Index, [string]$Item) {
    # 「go-toolset:rhel8/…」のような名前の、「/」の前か後ろが、入っているものの名前なら、「はい」
    # （$true）を返します。
    #
    # この形の名前は、コンテナーのことも、モジュールの中のパッケージのこともあり、形だけでは見分けられません。
    # コンテナーを使っていなくても、一部が入っているものの名前なら、「入っていない」とは決めないために使います。
    # 調べるのは、「/」の前に「:」がある名前だけです。ほかの形の名前と、「flatpak」のある名前は、
    # 「いいえ」（$false）です。
    $place = $Item.IndexOf('/')
    if ($place -lt 0 -or $Item.Contains('flatpak') -or -not $Item.Substring(0, $place).Contains(':')) { return $false }
    # 「/」の前と後ろを1つずつ、入っているものの名前か、その初めの語の並びと比べます。
    foreach ($part in @($Item.Substring(0, $place), $Item.Substring($place + 1))) { $words = ConvertTo-CWNameWords $part; if ($Index.Words.Contains($words) -or $Index.Starts.ContainsKey($words)) { return $true } }
    return $false
}

function Add-CWInstalledName {
    # 入っているパッケージの名前を1つ、調べるための表に加えます。
    #
    # 名前の全体のほかに、初めの語の並びも覚えます。公開元が「kpatch-patch」とだけ書いても、
    # 実際のパッケージの名前には、その後に kernel の版が続くためです。
    #
    # 受け取る値
    #   Index: 上の New-CWInstalledIndex が作る表
    #   Name: 公開元が使うことのある名前
    #   Package: その名前を持つパッケージ。「決められない」とした理由の文に、例として書く
    param([Parameter(Mandatory = $true)]$Index, [Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Package)
    $words = ConvertTo-CWNameWords $Name
    # 同じ名前がもうあれば、何もしません。
    if (-not $Index.Words.Add($words)) { return }
    # 初めの1語、初めの2語、初めの3語、のように、語の並びを加えます。たとえば「kpatch patch 4 18」なら、
    # 「kpatch」と「kpatch patch」と「kpatch patch 4」です。
    $parts = $words.Split(' ')
    for ($i = 1; $i -lt $parts.Length; $i++) { $start = $parts[0..($i - 1)] -join ' '; if (-not $Index.Starts.ContainsKey($start)) { $Index.Starts[$start] = $Package } }
}

function Get-CWInstalledKind {
    # 公開元が書く名前を、「入っている」「入っていない」「決められない」の3つに分けます
    # （設計書 7.4 の「名前の合わせ方」）。
    #
    # 「入っていない」とした名前の脆弱性は、知らせません。そこで、入っていないと言い切れないものは
    # 「決められない」にして、知らせる側に残します。
    #
    # 受け取る値
    #   Index: 入っているものの名前を調べるための表（上の New-CWInstalledIndex）
    #   Item: 公開元が書く名前
    # 返す値（表）
    #   Kind: Installed（入っている）、Unsure（決められない）、Absent（入っていない）のどれか
    #   Reason: そう決めた理由の文。New-InstalledList.ps1 が作る表に出る。「入っている」なら空
    #   Unused: コンテナーか Flatpak をどのサーバーでも使っていないので「入っていない」としたなら、「はい」。
    #     定期報告に、その件数を書くため
    param([Parameter(Mandatory = $true)]$Index, [Parameter(Mandatory = $true)][string]$Item)
    # 一度調べた名前なら、その答えを返します。
    $found = $Index.Kinds[$Item]
    if ($null -ne $found) { return $found }
    # 名前が、コンテナーか Flatpak のものかを調べます。そのうち、使っていないと確かめられていない種類を、
    # $open に集めます。
    $words = ConvertTo-CWNameWords $Item
    $found = [ordered]@{ Kind = 'Unsure'; Reason = ''; Unused = $false }
    $outside = Get-CWOutsideKinds $Item
    $open = [Collections.Generic.List[string]]::new()
    foreach ($kind in $outside) { if ($Index.Without -cnotcontains $kind) { $open.Add([string]$script:CWListOutside[$kind]) } }
    # 上から順に確かめ、初めに当たったもので決めます。
    # 1. 名前が、入っているものと同じ: 入っている
    # 2. コンテナーか Flatpak の名前で、使っているかもしれない: 決められない
    # 3. 使っていない種類の名前だが、一部が、入っているモジュールかパッケージの名前と同じ: 決められない
    # 4. 入っているパッケージの名前が、この名前の語で始まる（kpatch-patch など）: 決められない
    # 5. コンテナーか Flatpak の名前で、どのサーバーでも使っていない: 入っていない
    # 6. どれにも当たらない: 入っていない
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
    # 絞り込みに使う一覧を、まとめて1つの文にします。
    #
    # 収集が、前の判定で使った一覧と、今の一覧が同じかを、この文で比べます。違えば、新しい脆弱性の情報が
    # 無くても、判定をやり直します（設計書 8章）。一覧が1つも無ければ、空の文を返します。
    param([AllowNull()]$Lists)
    if ($null -eq $Lists) { return '' }
    $lines = [Collections.Generic.List[string]]::new()
    # 製品ごとに、サーバーと一覧の時刻、コンテナーと Flatpak を使っているか、入っているものの名前、
    # 更新済みかを決めるための値、kernel の部品を並べます。中身が同じなら必ず同じ文になるように、
    # 順番をそろえます。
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
    # 設定に Servers を書いた製品について、サーバーの一覧を読み、絞り込みに使う一覧を決めます（設計書 7.4）。
    # 収集が、初めに1回使います。
    #
    # 1台分でも使えないファイルがあれば、その製品では、今読んだ一覧を使いません。前の判定で使った一覧があれば、
    # それで絞り続けます。無ければ、絞らずに、すべてのパッケージを対象にします。どちらのときも、
    # 「サーバーの一覧の問題」として人に知らせます（設計書 5.6）。
    #
    # 受け取る値
    #   Settings: 読んだ設定
    #   Directory: サーバーの一覧を置くフォルダー
    #   Previous: 前の判定の記録にある、製品ごとの一覧。無ければ、値なし（$null）
    # 返す値（表）
    #   Lists: 絞り込みに使う一覧を、製品の名前ごとに入れた表。使える一覧の無い製品は入れない（絞らない）。
    #     1つの製品に、次の5つがある
    #     Servers: サーバーの名前と、一覧を取った時刻
    #     Names: 入っているものの名前（公開元が使うことのある名前）
    #     Packages: 更新済みかを決めるための値。そろえた名前ごとの、「版 エポック 状態 台数」の一覧。
    #       同じ値のサーバーは、1つにまとめる
    #     Uses: コンテナーと Flatpak を使っているか。1台でも使っていれば Used。無くても、
    #       使っていないと言い切れないサーバーがあれば Unknown。ほかは None
    #     Kernel: すべてのサーバーの kernel の部品を合わせたもの（src\KernelParts.ps1 の Join-CWServerKernels）
    #   Products: 設定に Servers を書いた製品の名前
    #   Problems: 人に知らせる問題の一覧
    param([Parameter(Mandatory = $true)]$Settings, [Parameter(Mandatory = $true)][string]$Directory, [AllowNull()]$Previous)
    $lists = [ordered]@{}
    $products = [Collections.Generic.List[string]]::new()
    $problems = [Collections.Generic.List[object]]::new()
    # 設定に Servers を書いた製品だけを、1つずつ見ます。
    foreach ($target in $Settings.Products) {
        if (@($target.Servers).Count -eq 0) { continue }
        $product = [string]$target.Name
        $products.Add($product)
        # すべてのサーバーの分を、合わせてためる場所です。上から、サーバーと時刻、入っているものの名前、
        # 更新済みかを決めるための値、コンテナーと Flatpak、kernel の部品、使えない理由です。
        $servers = [Collections.Generic.List[object]]::new()
        $names = [Collections.Generic.SortedDictionary[string, string]]::new([StringComparer]::Ordinal)
        $counts = [Collections.Generic.SortedDictionary[string, object]]::new([StringComparer]::Ordinal)
        $uses = [ordered]@{ Container = 'None'; Flatpak = 'None' }
        $kernels = [ordered]@{}
        $reasons = [Collections.Generic.List[string]]::new()
        # サーバーを1台ずつ読みます。ファイルが無いとき、開けないとき、中身がおかしいとき、
        # OS がこの製品でないときは、理由を覚えて、次のサーバーへ進みます。最後に、すべての理由をまとめて
        # 知らせるためです。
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
            # 使えた一覧を、ためる場所に加えます。入っているものの名前は、書き方をそろえて、
            # 同じものを1つにします。
            $servers.Add([ordered]@{ Server = [string]$server; Taken = (Format-CWTimeText $list.Taken) })
            $kernels[[string]$server] = $list.Kernel
            foreach ($package in $list.Packages) { foreach ($name in $package.Names) { $words = ConvertTo-CWNameWords $name; if (-not $names.ContainsKey($words)) { $names[$words] = $name } } }
            # コンテナーと Flatpak は、「使っている」をいちばん優先し、次に「分からない」を優先します。
            # 「使っていない」が残るのは、すべてのサーバーがそうだったときだけです。
            foreach ($kind in $script:CWListOutside.Keys) { if ($uses[$kind] -cne 'Used' -and $list.Uses[$kind] -cne 'None') { $uses[$kind] = $list.Uses[$kind] } }
            # 更新済みかを決めるための値は、同じ値のサーバーをまとめて、台数を数えます。
            foreach ($words in $list.Updates.Keys) {
                if (-not $counts.ContainsKey($words)) { $counts[$words] = [Collections.Generic.SortedDictionary[string, int]]::new([StringComparer]::Ordinal) }
                $text = $list.Updates[$words]
                if ($counts[$words].ContainsKey($text)) { $counts[$words][$text]++ } else { $counts[$words][$text] = 1 }
            }
        }
        # すべてのサーバーの一覧が使えたときだけ、新しい一覧を使います。「版 エポック 状態」
        # の後ろには、台数を付けます。
        # 例: 1.1.1k-14.el8_6 1 Booted 3
        if ($reasons.Count -eq 0) {
            $packages = [ordered]@{}
            foreach ($words in $counts.Keys) { $packages[$words] = [string[]]@(foreach ($text in $counts[$words].Keys) { $text + ' ' + $counts[$words][$text] }) }
            $lists[$product] = [ordered]@{ Servers = $servers.ToArray(); Names = [string[]]@($names.Values); Packages = $packages; Uses = $uses; Kernel = (Join-CWServerKernels $kernels) }
        }
        # 1台分でも使えなければ、前の判定の一覧で続けます。Continues は、その一覧があって、
        # 絞り続けられるかどうかです。知らせの文が、これで変わります。
        else {
            $continues = Test-CWKey $Previous $product
            if ($continues) { $lists[$product] = $Previous[$product] }
            $problems.Add([ordered]@{ Type = 'ListProblem'; Subject = $product; Detail = ($reasons.ToArray() -join '。'); Continues = $continues })
        }
    }
    return [ordered]@{ Lists = $lists; Products = $products.ToArray(); Problems = $problems.ToArray() }
}

function Get-CWStreamName([string]$Name) {
    # RHEL 8 の部品の名前を、Red Hat のページの書き方から、サーバーの一覧に出る名前に直します。
    # 例: 「Node.js 20」は nodejs:20
    #
    # まず、最後の空白で、種類（Node.js）と版（20）に分けます。
    $place = $Name.LastIndexOf(' ')
    $family = $Name.Substring(0, $place)
    # このファイルの初めの表（$script:CWStreamNames）にあれば、その形にします。版まで付けた名前（Python 3.9）
    # を先に探し、無ければ、種類の名前（Python）で探します。
    foreach ($key in @($Name, $family)) { if ($script:CWStreamNames.ContainsKey($key)) { return ($script:CWStreamNames[$key] -f $Name.Substring($place + 1)) } }
    # 表に無ければ、小文字にして、「.」と空白を除き、「名前:版」の形にします。
    return $family.ToLowerInvariant().Replace('.', '').Replace(' ', '') + ':' + $Name.Substring($place + 1)
}

function Get-CWEndingStreams {
    # サーバーに入っている RHEL 8 の部品のうち、サポートがもうすぐ終わるものと、
    # もう終わったものを選びます（設計書 7.1）。
    #
    # サポートが終わった部品について、Red Hat は脆弱性の情報を書かなくなります。入っていても、
    # 何も届かなくなります。そこで、終わる前と、終わったときに、定期報告で知らせます。
    #
    # 受け取る値
    #   Streams: 部品の名前ごとの、サポートが終わる月（src\sources\RedHatStreams.ps1 が読んだもの）。例: 2026-04
    #   List: RHEL 8 のサーバーの一覧
    #   Day: いつの時点で調べるか
    # 返す値: 次の3つを持つものの一覧
    #   Name: 部品の名前
    #   End: サポートが終わる月
    #   Phase: Soon（もうすぐ終わる）か Ended（終わった）
    param([Parameter(Mandatory = $true)]$Streams, [Parameter(Mandatory = $true)]$List, [Parameter(Mandatory = $true)][DateTime]$Day)
    $index = New-CWListIndex $List
    # 今の月と、2か月後の月を、「2027-01」の形にします。この形なら、文字の順に比べるだけで、
    # どちらの月が先かが分かります。例: 2027-01-04 なら、2027-01 と 2027-03
    $month = $Day.ToString('yyyy-MM', [Globalization.CultureInfo]::InvariantCulture)
    $soon = $Day.AddMonths($script:CWStreamMonths).ToString('yyyy-MM', [Globalization.CultureInfo]::InvariantCulture)
    $found = [Collections.Generic.List[object]]::new()
    # 部品を1つずつ見ます。終わる月が2か月後よりも先のものと、サーバーに入っていないものは、とばします。
    foreach ($name in $Streams.Keys) {
        $end = [string]$Streams[$name]['End']
        if ([string]::CompareOrdinal($end, $soon) -gt 0 -or -not $index.Words.Contains((ConvertTo-CWNameWords (Get-CWStreamName $name)))) { continue }
        # 終わる月が今の月より前なら、「終わった」にします。今の月なら、まだ「もうすぐ終わる」です。
        # ページには月だけが書いてあるので、その月の終わりまでサポートがあると考えるためです。
        $phase = 'Soon'
        if ([string]::CompareOrdinal($end, $month) -lt 0) { $phase = 'Ended' }
        $found.Add([ordered]@{ Name = [string]$name; End = $end; Phase = $phase })
    }
    return , $found.ToArray()
}

function Get-CWOldestServer {
    # サーバーの一覧のうち、取った時刻がいちばん古いサーバーを返します。いつの時点の一覧で絞っているかを、
    # 定期報告、監視の開始の知らせ、進行ログに書くためです。
    # 返す値: サーバーの名前（Server）と、一覧を取った時刻（Taken）
    param([Parameter(Mandatory = $true)]$List)
    $oldest = $null
    foreach ($server in (Get-CWItems $List['Servers'])) { if ($null -eq $oldest -or (ConvertFrom-CWTimeText ([string]$server['Taken'])) -lt (ConvertFrom-CWTimeText ([string]$oldest['Taken']))) { $oldest = $server } }
    return $oldest
}
