# Red Hat が公開している、脆弱性の一覧のファイルを読む部品です。
#
# このファイルには、Red Hat が扱うすべての CVE（約7万件）が載っています。その中から RHEL 8 に関係する CVE を
# 選び、判定で使う形（観測）に直して返します。監視製品のうち Red Hat の情報を使うのは、
# RHEL 8 だけだからです（設計書 7.3）。
# 使うのは、Red Hat の調査（src\investigations\RedHat.ps1）だけです。調査がファイルを受け取り、
# この部品が中身を読みます。この部品は通信をせず、ファイルにも書きません。
# ファイルの場所: https://security.access.redhat.com/data/meta/v1/cvemap.xml
#
# ファイルは XML という形（<名前>値</名前> の並び）で書いてあります。CVE 1件分には、番号、評価、スコアなどと、
# 製品ごとの行が入っています。行には2つの種類があります。
# - 修正版の行（AffectedRelease）: その製品の修正版が出ている。修正版の名前と、勧告（RHSA）の番号が書いてある
# - パッケージの状態の行（PackageState）: 修正版が無い。「影響あり」「調査中」「直さない」などの状態が書いてある
#
# とても大きいファイルなので、少しずつ読みます。
# - ファイルは、縮めた形（gzip）のまま受け取ります。約 47 MB です。元に戻すと、約 500 MB になります。
# - 元に戻した中身を、まとめてメモリーに入れることはしません。メモリーを使いすぎるためです。
# - 代わりに、元に戻しながら、CVE を1件分ずつ読みます。1件を読み終えたら、要る所だけを残して、
#   次の1件に進みます。
#
# CVE ごとに、RHEL 8 の行を見て、次のように分けます（設計書 7.1）。
# - 影響ありか調査中の行がある: 観測にして返す（Records）。影響なしの行も含めて、RHEL 8 の行をすべて入れる
# - 影響なしの行だけがある: CVE の番号だけを返す（Cleared）。前は影響ありだった CVE が影響なしに
#   訂正されたことを、判定が知るため
# - RHEL 8 の行が無い: 何も返さない
#
# 想定と違うものがあったときは、次のようにします。
# - ファイルの全体が読めない: エラーとして止める。途中まで読めた分も返さない。gzip や XML として読めない、
#   いちばん外が cvemap でない、CVE が1件も無い、のどれか
# - CVE 1件分だけが読めない: その CVE を「読めない記録」（Unread）にして、ほかの CVE を読み続ける
#
# この部品は、src\Observations.ps1（観測の形）と src\Cvss4.ps1（CVSS 4.0 の計算）を使います。
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「Red Hat のファイル」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# ファイルの場所です。
$script:CWRedHatCveMapUrl = 'https://security.access.redhat.com/data/meta/v1/cvemap.xml'
# 行の名前には、製品名（ProductName）を使います。RHEL 8 の行は、製品名が次の文字で始まります。
# 例: 「Red Hat Enterprise Linux 8」「Red Hat Enterprise Linux 8 Advanced Virtualization」
# 延長サポートの行（「Red Hat Enterprise Linux 8.8 …」）も同じ文字で始まるので、
# 下の CWRedHatCveMapExtended で外します。
$script:CWRedHatCveMapProduct = 'Red Hat Enterprise Linux 8'
# 製品名が無いか空の行は、代わりに、行に書いてある CPE（製品と版を表す共通の書き方）を名前にします。
# 2026-12-12 のファイルに、製品名が空の行が4つありました。製品名が欠けただけの RHEL 8 の行を、
# 読み落とさないためです。
# 次の値は、その CPE が RHEL 8 を指しているかを見分ける、文字の並びの型（正規表現）です。
# - 当たる例: 「cpe:/o:redhat:enterprise_linux:8」「cpe:/a:redhat:enterprise_linux:8::appstream」
# - 当たる例（延長サポート。後で、下の CWRedHatCveMapExtended で外す）: 「cpe:/a:redhat:rhel_eus:8.8」
# - 当たらない例: 「cpe:/o:redhat:enterprise_linux:9」（RHEL 9）
$script:CWRedHatCveMapCpe = [regex]::new('^cpe:/[ao]:redhat:(enterprise_linux|rhel_[a-z0-9_]+):8([.:]|$)', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# 修正版の行に書いてある文字（Package）から、パッケージの名前だけを取り出す型です。修正版は
# 「名前-エポック:版-リリース」の形で書いてあります。
# - 当たる例: 「glibc-0:2.28-225.el8_8.6」から「glibc」を取り出す
# - 当たらない例: モジュールの「httpd:2.4-8070020230131172653.bd1311ed」。下の型で取り出す
$script:CWRedHatCveMapPackage = [regex]::new('^(.+)-[0-9]+:[^:/]+$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# モジュール（httpd の 2.4 系のように、系列を選んで入れるもの）の修正版は、「名前:系列-版」
# の形で書いてあります。そこから「名前:系列」を取り出す型です。
# - 当たる例: 「httpd:2.4-8070020230131172653.bd1311ed」から「httpd:2.4」を取り出す
# - 当たらない例: 「kpatch-patch」。上の型にも当たらないので、書いてあるままを名前にする
$script:CWRedHatCveMapModule = [regex]::new('^([^:/]+:[^:/-]+)-', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# パッケージの状態の行では、モジュールの中のパッケージが「名前:系列/パッケージ」の形で書いてあります。
# そこから「名前:系列」を取り出す型です。
# - 当たる例: 「python27:2.7/python2」から「python27:2.7」を取り出す
# - 当たらない例: 「openssl」。モジュールでないので、書いてあるままを名前にする
$script:CWRedHatCveMapModulePackage = [regex]::new('^([^:/]+:[^:/]+)/', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# パッケージの状態の行で、Red Hat が状態の欄（FixState）に書く語と、このシステムで使う状態の対応表です
# （設計書 7.1 の表）。
# - 影響あり（Affected）にする語: Affected、Will not fix（直さない）、Fix deferred（修正を先へ延ばす）、
#   Out of support scope（サポートの対象外）。後ろの3つも、影響があることを前提に、修正をどうするかを書いた語
# - 調査中（UnderInvestigation）にする語: Under investigation、New。影響を受けるかを、まだ決めていない
# - 影響なし（NotAffected）にする語: Not affected
$script:CWRedHatCveMapFixStates = @{
    'Affected' = 'Affected'; 'Will not fix' = 'Affected'; 'Fix deferred' = 'Affected'; 'Out of support scope' = 'Affected'
    'Under investigation' = 'UnderInvestigation'; 'New' = 'UnderInvestigation'; 'Not affected' = 'NotAffected'
}
# 上の語のうち、修正版を出す予定が無いものです。影響ありと調査中のほかの語と、知らない語は「修正待ち」
# とします（設計書 5.1）。影響なし（Not affected）の行には、修正版の有無を付けません。
$script:CWRedHatCveMapNoPlan = @('Will not fix', 'Out of support scope')
# 延長サポートの行の名前を見分ける型です。延長サポートは、8.8 などの小さい版にとどまったまま、
# 修正版を受け取る契約です。契約の無いサーバーには当てはまらないので、修正版も評価も、
# 判定に使いません（設計書 5.1）。
# CPE のほうは、RHEL 8 の本体を指すものを除いて、Red Hat のどの製品の CPE にも当たります。
# 上の2つの値で RHEL 8 の行だと分かった後に使うので、それで足ります。
# - 当たる例（製品名）: 「Red Hat Enterprise Linux 8.8 Extended Update Support」
# - 当たる例（CPE を名前にした行）: 「cpe:/a:redhat:rhel_eus:8.8」「cpe:/a:redhat:enterprise_linux:8.8」
# - 当たらない例: 「Red Hat Enterprise Linux 8」「cpe:/o:redhat:enterprise_linux:8」
$script:CWRedHatCveMapExtended = [regex]::new('^Red Hat Enterprise Linux 8\.|^cpe:/[ao]:redhat:(?!enterprise_linux:8(:|$))', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# この3つの語は、上の対応表で直した状態と、意味が同じです。対応表のほかの4つの語（Will not fix など）は、
# 状態に直すと、もとの意味が分からなくなります。そこで、行のくわしい内容（Scope）に、Red Hat が書いたままの語も
# 添えます。例: 「openssh、Will not fix」
$script:CWRedHatCveMapPlainFixStates = @('Affected', 'Under investigation', 'Not affected')
# Red Hat の評価の語と、このシステムでの書き方の対応表です。CVE 全体の評価（ThreatSeverity）と、
# 行ごとの評価（impact）の、どちらにも使います。
# この表に無い語があれば、その CVE を読めない記録にします。Critical に当たる新しい語ができたときに、
# 重大でないものとして読み落とさないためです。
$script:CWRedHatCveMapLevels = @{ critical = 'Critical'; important = 'Important'; moderate = 'Moderate'; low = 'Low' }
# スコアの欄の名前です。CVSS の版ごとに、別の欄に書いてあります。上から、CVSS 3.x、2.0、4.0 の欄です。
#   Element: 欄の名前
#   Score: その欄の中の、基本値の名前
#   Vector: その欄の中の、ベクトルの名前
#   Version: ベクトルに CVSS の版が書いていないときに使う版
$script:CWRedHatCveMapScores = @(
    @{ Element = 'CVSS3'; Score = 'CVSS3BaseScore'; Vector = 'CVSS3ScoringVector'; Version = '3' }
    @{ Element = 'CVSS'; Score = 'CVSSBaseScore'; Vector = 'CVSSScoringVector'; Version = '2.0' }
    @{ Element = 'CVSS4'; Score = 'CVSS4BaseScore'; Vector = 'CVSS4ScoringVector'; Version = '4.0' }
)
# ファイルが作られた時刻の形です。いちばん外の cvemap に、updated という名前で書いてあります。
# 例: 2026-12-11T13:51:18
# 時差が書いていなければ、UTC（世界で共通の時刻）として読みます。2つ目は、秒の下に、
# さらに細かい数が付いた形です。
$script:CWRedHatCveMapTimeFormats = [string[]]@('yyyy-MM-ddTHH:mm:ssK', 'yyyy-MM-ddTHH:mm:ss.FFFFFFFK')

function ConvertTo-CWRedHatCveMapTime {
    # ファイルが作られた時刻を、UTC の決まった書き方に直します。
    # 例: 「2026-12-11T13:51:18」を「2026-12-11T13:51:18Z」にする
    # 書いていないか、読めなければ、値なし（$null）を返します。このときは、収集（src\Collect.ps1）が、
    # 取得元の警告として「ファイルの時点を読めない」と知らせます（設計書 7.1）。ファイルの中身は、
    # そのまま判定に使います。
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text) { return $null }
    $time = [DateTimeOffset]::MinValue
    $read = [DateTimeOffset]::TryParseExact($Text.Trim(), $script:CWRedHatCveMapTimeFormats, $script:CWObservationInvariant, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$time)
    if (-not $read) { return $null }
    return $time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $script:CWObservationInvariant)
}

function Get-CWRedHatCveMapText {
    # CVE 1件分や、その中の欄（Parent）から、決まった名前（Name）の欄の文を取り出します。前後の空白は除きます。
    # 欄が無いか、中が空なら、値なし（$null）を返します。
    #
    # 欄の中の文は、get_InnerText() という命令で読みます。PowerShell では「$x.name」のように短く書くと、
    # XML の中に同じ名前の値があるときに、そちらが返ってしまうためです。CVE 1件分（Vulnerability）には、
    # 実際に name という名前の値が付いています。この部品では、どこでも、このような命令で読みます。
    param($Parent, [string]$Name)
    $child = $Parent[$Name]
    if ($null -eq $child) { return $null }
    $text = $child.get_InnerText().Trim()
    if ($text.Length -eq 0) { return $null }
    return $text
}

function Get-CWRedHatCveMapItem {
    # 行に書いてある文字から、パッケージの名前を取り出します。設定の Except（知らせから除く名前）
    # と比べるための名前です（設計書 7.1 の「除くときの名前」）。版は入りません。
    # どの形でもなければ、書いてあるままを名前にします。空なら、値なし（$null）を返します。
    #
    # 受け取る値
    #   Text: 行に書いてある文字。修正版の行では Package、パッケージの状態の行では PackageName の欄
    #   Fixed: 修正版の行なら「はい」、パッケージの状態の行なら「いいえ」
    param([AllowNull()][AllowEmptyString()][string]$Text, [bool]$Fixed)
    if (-not $Text) { return $null }
    # 修正版の行では、ふつうのパッケージの形、モジュールの形の順に当ててみます。モジュールは、
    # 系列（httpd:2.4 の 2.4）までを名前にします。使っていない系列だけを、Except で除けるようにするためです。
    if ($Fixed) {
        $match = $script:CWRedHatCveMapPackage.Match($Text)
        if ($match.Success) { return $match.Groups[1].Value }
        $match = $script:CWRedHatCveMapModule.Match($Text)
        if ($match.Success) { return $match.Groups[1].Value }
        return $Text
    }
    # パッケージの状態の行では、モジュールの中のパッケージなら、「/」の手前までを名前にします。
    $match = $script:CWRedHatCveMapModulePackage.Match($Text)
    if ($match.Success) { return $match.Groups[1].Value }
    return $Text
}

function ConvertTo-CWRedHatCveMapObservation {
    # CVE 1件分を、観測（判定で使う形）に直します。RHEL 8 の行に、影響ありか調査中のものがある
    # CVE だけに使います。
    #
    # 評価とスコアは、欄が無ければ、値なし（$null）にします。「今回のファイルには書いていない」という意味で、
    # 判定は、前に書いてあった値を使い続けます（設計書 5.2）。公開日と説明も、欄が無ければ、値なしです。
    # 行（Rows）は、いつも書いてあるものとして渡します。
    #
    # 受け取る値
    #   Element: ファイルから読んだ、CVE 1件分
    #   Where: エラーの文の初めに書く、場所の名前。例: 「Red Hat の CVE-2026-12345」
    #   Rows: 下の ConvertFrom-CWRedHatCveMap が取り出した、RHEL 8 の行の一覧
    param($Element, [string]$Where, $Rows)
    $observation = New-CWObservation
    # 公開日と説明です。説明は、Bugzilla（Red Hat の不具合の管理）の欄の文を使い、
    # 無ければ Details の欄の文を使います。
    $observation.Published = Get-CWRedHatCveMapText $Element 'PublicDate'
    $description = Get-CWRedHatCveMapText $Element 'Bugzilla'
    if ($null -eq $description) { $description = Get-CWRedHatCveMapText $Element 'Details' }
    $observation.Description = $description
    # CVE 全体の評価です。決まった語でなければ、エラーにします。このエラーで、
    # この CVE は読めない記録になります。
    $severity = Get-CWRedHatCveMapText $Element 'ThreatSeverity'
    if ($null -eq $severity) { $observation.Ratings = $null }
    else {
        $word = $severity.ToLowerInvariant()
        if (-not $script:CWRedHatCveMapLevels.ContainsKey($word)) { throw ($Where + ': 評価（ThreatSeverity）が、決まった語ではありません: ' + $severity) }
        $observation.Ratings = @([ordered]@{ Rater = 'Red Hat'; Level = $script:CWRedHatCveMapLevels[$word] })
    }
    # スコアです。CVSS の版ごとの欄を、順に見ます。欄があるのに基本値が無ければ、エラーにします。
    # CVSS 4.0 では、ベクトルに悪用の状況などが書いてあると、Red Hat の書いた値が基本値より低いことがあります。
    # Get-CWCvss4Score が基本値を計算し、高いほうを使います（設計書 5.1）。
    $scores = [Collections.Generic.List[object]]::new()
    $scored = $false
    foreach ($field in $script:CWRedHatCveMapScores) {
        $block = $Element[$field.Element]
        if ($null -eq $block) { continue }
        $scored = $true
        $value = Get-CWRedHatCveMapText $block $field.Score
        if ($null -eq $value) { throw ($Where + ': ' + $field.Element + ' に ' + $field.Score + ' がありません。') }
        $vector = [string](Get-CWRedHatCveMapText $block $field.Vector)
        $score = Get-CWCvss4Score -Vector $vector -Score (ConvertTo-CWScore $value ($Where + ': ' + $field.Score)) -Where $Where
        $scores.Add([ordered]@{ Scorer = 'Red Hat'; Version = (Get-CWCvssVersion -Vector $vector -Default $field.Version); Score = $score })
    }
    # スコアの欄が1つも無ければ、「書いていない」という意味の、値なし（$null）にします。
    if ($scored) { $observation.Scores = $scores.ToArray() } else { $observation.Scores = $null }
    $observation.Rows = $Rows.ToArray()
    # 回避策の文があれば、加えます。修正版がまだ無い製品の知らせに添えるためです（設計書 5.8）。
    $mitigation = Get-CWRedHatCveMapText $Element 'Mitigation'
    if ($null -ne $mitigation) { $observation['Mitigation'] = $mitigation }
    return $observation
}

function ConvertFrom-CWRedHatCveMap {
    # Red Hat のファイルを初めから終わりまで読み、RHEL 8 に関係する CVE を取り出します。
    #
    # この関数は、次の順に進みます。
    # 1. 結果を入れる場所と、XML の読み方の決まりを用意する。
    # 2. 縮めた形（gzip）を元に戻しながら読み始め、いちばん外が cvemap であることを確かめる。
    # 3. CVE を1件分ずつ読む。1件ごとに、次の4から6を行う。
    # 4. CVE の番号を確かめる。
    # 5. 製品ごとの行を1つずつ見て、RHEL 8 の行から、状態、修正版の有無、評価などを取り出す。
    # 6. 影響ありか調査中の行があれば、観測にする。影響なしの行だけなら、番号だけを残す。
    # 7. ファイルの終わりまで、正しい形であることを確かめる。
    # 8. 読めない記録と同じ番号の CVE を結果から外して、返す。
    #
    # 受け取る値
    #   Stream: 縮めた形（gzip）のままの、ファイルの中身
    # 返す値（表）
    #   Updated: ファイルが作られた時刻（UTC）。読めなければ、値なし（$null）
    #   Total: ファイルにあった CVE の数
    #   Records: CVE の番号 -> 観測 の表。RHEL 8 の行に、影響ありか調査中のものがある CVE
    #   Cleared: RHEL 8 の行が影響なしだけだった CVE の番号の一覧
    #   Unread: 読めない記録の一覧。番号と、読めなかった理由を持つ
    param([Parameter(Mandatory = $true)][IO.Stream]$Stream)
    # 1. 結果を入れる場所を用意します。
    # targets は、製品名ごとに、RHEL 8 の行かどうかを覚えておく表です。行は約110万ありますが、
    # 製品名の種類はずっと少ないので、同じ名前を何度も調べずに済みます。
    # names は、もう読んだ CVE の番号です。同じ番号が2回出てこないかを確かめるのに使います。
    $targets = [Collections.Generic.Dictionary[string, bool]]::new([StringComparer]::Ordinal)
    $records = [ordered]@{}
    $cleared = [Collections.Generic.List[string]]::new()
    $unread = [Collections.Generic.List[object]]::new()
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $total = 0
    $updated = $null
    # XML の読み方の決まりです。
    $settings = [Xml.XmlReaderSettings]::new()
    # XML には、ほかのファイルやサイトの中身を読み込ませる書き方（DTD と外部の参照）があります。
    # 外から受け取ったファイルなので、この書き方は使わせません。
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    # ファイルの中の注記（XML のコメント）、XML を扱うソフトへの指示、見た目をそろえるための空白は、
    # 読み飛ばします。どれも、脆弱性の情報ではありません。
    $settings.IgnoreComments = $true
    $settings.IgnoreProcessingInstructions = $true
    $settings.IgnoreWhitespace = $true
    # CVE 1件分を、ひとまとまりの XML として取り出すための道具です。
    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    $gzip = $null
    $reader = $null
    try {
        # 2. 元に戻しながら読む道具（gzip）と、XML を前から順に読む道具（reader）をつなぎます。これで、
        #    読んだ分だけが、少しずつ元に戻ります。
        $gzip = [IO.Compression.GZipStream]::new($Stream, [IO.Compression.CompressionMode]::Decompress, $true)
        $reader = [Xml.XmlReader]::Create($gzip, $settings)
        # いちばん外が cvemap であることを確かめ、ファイルが作られた時刻を読みます。その後、
        # cvemap の中へ進みます。
        [void]$reader.MoveToContent()
        if ($reader.NodeType -ne [Xml.XmlNodeType]::Element -or $reader.LocalName -cne 'cvemap') { throw ('Red Hat のファイルの、いちばん外の要素が cvemap ではありません: ' + $reader.LocalName) }
        $updated = ConvertTo-CWRedHatCveMapTime $reader.GetAttribute('updated')
        $inside = -not $reader.IsEmptyElement
        [void]$reader.Read()
        # 3. cvemap の中を、前から順に見ていきます。
        while ($inside) {
            [void]$reader.MoveToContent()
            # 閉じの印（</cvemap>）まで来たら、終わりです。その前にファイルが終わっていれば、
            # 途中で切れているので、エラーにします。CVE 1件分（Vulnerability）でないものは、とばします。
            if ($reader.NodeType -eq [Xml.XmlNodeType]::EndElement) { break }
            if ($reader.EOF) { throw 'Red Hat のファイルが、閉じのタグ（</cvemap>）の前で終わっています。' }
            if ($reader.NodeType -ne [Xml.XmlNodeType]::Element) { [void]$reader.Read(); continue }
            if ($reader.LocalName -cne 'Vulnerability') { $reader.Skip(); continue }
            # CVE 1件分を、まとめて読みます。一度にメモリーに入れるのは、この1件分だけです。
            # XML として壊れていれば、ここでエラーになり、ファイルの全体の失敗になります（下の「7」
            # の後にある catch へ進みます）。
            $element = $document.ReadNode($reader)
            $total++
            # 4. CVE の番号を確かめます。番号の形でないか、同じ番号が2回目なら、エラーにします。
            # ここから「6」までの間に起きたエラーは、この CVE だけの失敗として扱います。key は、
            # 読めない記録に付ける番号です。番号の形でなかったときは、値なし（$null）のままです。
            $key = $null
            try {
                $name = $element.GetAttribute('name')
                if ($name -cnotmatch $script:CWCvePattern) { throw ('Red Hat のファイルに、CVE の ID でない項目があります: ' + $name) }
                $key = $name
                if (-not $names.Add($name)) { throw ('Red Hat のファイルに、' + $name + ' が2回あります。') }
                $where = 'Red Hat の ' + $name
                # rows は、この CVE の RHEL 8 の行を入れる場所です。seen は、同じ行を2回入れないための控えです。
                $rows = [Collections.Generic.List[object]]::new()
                $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                # concerned は、RHEL 8 の行に、影響なしのほかのもの（影響あり、調査中、知らない語）
                # があったかを覚えます。
                $concerned = $false
                # 5. 製品ごとの行を、書いてある順に見ます。「*[self::AffectedRelease or self::PackageState]」
                #    は、修正版の行と、パッケージの状態の行だけを選ぶ書き方です。
                foreach ($row in $element.SelectNodes('*[self::AffectedRelease or self::PackageState]')) {
                    # 行の名前を決めます。製品名（ProductName）を使い、無いか空なら CPE を使います。
                    # どちらも無ければ、RHEL 8 の行かどうかを決められないので、エラーにします。これは、
                    # すべての行で確かめます。kind は、行の種類（AffectedRelease か PackageState）です。
                    $kind = $row.get_LocalName()
                    $product = ''
                    $node = $row['ProductName']
                    if ($null -ne $node) { $product = $node.get_InnerText().Trim() }
                    if ($product.Length -eq 0) {
                        $product = $row.GetAttribute('cpe').Trim()
                        if ($product.Length -eq 0) { throw ($where + ': ' + $kind + ' の行に、製品名（ProductName）も CPE もありません。') }
                    }
                    # RHEL 8 の行かどうかを決めます。前に同じ名前を調べていれば、その答えを使います。
                    # 初めての名前なら、製品名か CPE が RHEL 8 のもので、延長サポートでないことを
                    # 確かめ、答えを覚えます。
                    $isTarget = $false
                    if (-not $targets.TryGetValue($product, [ref]$isTarget)) {
                        $isTarget = ($product.StartsWith($script:CWRedHatCveMapProduct, [StringComparison]::OrdinalIgnoreCase) -or $script:CWRedHatCveMapCpe.IsMatch($product)) -and -not $script:CWRedHatCveMapExtended.IsMatch($product)
                        $targets[$product] = $isTarget
                    }
                    # ほかの製品の行の中身は、読みません。
                    if (-not $isTarget) { continue }
                    # parts は、行のくわしい内容（Scope）にする文字を集める場所です。item は、
                    # パッケージの名前です。
                    $parts = [Collections.Generic.List[string]]::new()
                    $item = $null
                    if ($kind -ceq 'AffectedRelease') {
                        # 修正版の行です。Red Hat がこの製品の修正版を出したという意味なので、
                        # 状態は「影響あり」、修正版は「出ている」（Fixed）です。修正版の名前（Package）と、
                        # 勧告の番号（Advisory）を取り出します。
                        $status = 'Affected'
                        $fix = 'Fixed'
                        foreach ($field in @('Package', 'Advisory')) {
                            $node = $row[$field]
                            if ($null -eq $node) { continue }
                            $text = $node.get_InnerText().Trim()
                            if ($text.Length -gt 0) { $parts.Add($text) }
                            if ($field -ceq 'Package') { $item = Get-CWRedHatCveMapItem $text $true }
                        }
                    }
                    else {
                        # パッケージの状態の行です。修正版の無いパッケージについて、Red Hat が状態を
                        # 書いています。状態の欄（FixState）は、必ず要ります。無いか空なら、エラーにします。
                        $node = $row['FixState']
                        if ($null -eq $node) { throw ($where + ': PackageState の行に FixState がありません。') }
                        $state = $node.get_InnerText().Trim()
                        if ($state.Length -eq 0) { throw ($where + ': PackageState の行の FixState が空です。') }
                        # 状態の語を、上の対応表で直します。表に無い語は、書いてあるままを状態にします。判定は、
                        # それを調査中として扱い、知らない語があると警告で知らせます（設計書 5.2）。
                        $status = $state
                        $known = $script:CWRedHatCveMapFixStates.ContainsKey($state)
                        if ($known) { $status = $script:CWRedHatCveMapFixStates[$state] }
                        # 修正版の有無です。「直さない」と「サポートの対象外」なら「予定なし」（NoPlan）、
                        # ほかは「修正待ち」（Pending）です。
                        $fix = 'Pending'
                        if ($script:CWRedHatCveMapNoPlan -contains $state) { $fix = 'NoPlan' }
                        # パッケージの名前を取り出します。状態に直すと意味が変わる語は、もとの語も添えます。
                        # 例: 「openssh、Will not fix」
                        $node = $row['PackageName']
                        if ($null -ne $node) {
                            $text = $node.get_InnerText().Trim()
                            if ($text.Length -gt 0) { $parts.Add($text) }
                            $item = Get-CWRedHatCveMapItem $text $false
                        }
                        if ($known -and $script:CWRedHatCveMapPlainFixStates -cnotcontains $state) { $parts.Add($state) }
                    }
                    # 行に、その製品だけの評価（impact）が付いていることがあります。付いていれば、
                    # 行の Level に入れます。判定は、CVE 全体の評価の代わりに、これを使います（設計書 5.1）。
                    # 付いていない行には、Level を作りません。
                    $level = $null
                    if ($row.HasAttribute('impact')) {
                        $impact = $row.GetAttribute('impact').Trim()
                        $word = $impact.ToLowerInvariant()
                        if (-not $script:CWRedHatCveMapLevels.ContainsKey($word)) { throw ($where + ': ' + $kind + ' の行の評価（impact）が、決まった語ではありません: ' + $impact) }
                        $level = $script:CWRedHatCveMapLevels[$word]
                        $parts.Add('impact: ' + $impact)
                    }
                    # 集めた文字を「、」でつないで、行のくわしい内容（Scope）にします。
                    # 例: 「glibc-0:2.28-225.el8_8.6、RHSA-2023:5455」「tomcat10、impact: critical」
                    $scope = $null
                    if ($parts.Count -gt 0) { $scope = $parts.ToArray() -join '、' }
                    # 同じ行は、1回だけ入れます。ファイルには、CPE だけが違う同じ行があるためです。
                    if (-not $seen.Add($product + '|' + [string]$scope + '|' + $status)) { continue }
                    # 行を、判定で使う形にします。
                    #   Name: 行の名前。製品名か、CPE
                    #   Item: パッケージの名前。設定の Except と比べる
                    #   Scope: 修正版の名前など、くわしい内容
                    #   Status: 影響あり（Affected）、調査中（UnderInvestigation）、
                    #     影響なし（NotAffected）か、表に無い語
                    #   Level: この行の製品だけの評価。付いているときだけ入れる
                    #   Fix: 修正版の有無（Fixed、Pending、NoPlan）。影響なしの行には入れない
                    $entry = [ordered]@{ Name = $product; Item = $item; Scope = $scope; Status = $status }
                    if ($null -ne $level) { $entry.Level = $level }
                    if ($status -cne 'NotAffected') { $entry.Fix = $fix }
                    $rows.Add($entry)
                    if ($status -cne 'NotAffected') { $concerned = $true }
                }
                # 6. 行をすべて見た結果で、この CVE を分けます。RHEL 8 の行が1つも無ければ、何も残しません。
                if ($rows.Count -eq 0) { continue }
                if ($concerned) { $records[$name] = ConvertTo-CWRedHatCveMapObservation $element $where $rows }
                else { $cleared.Add($name) }
            }
            # この CVE の中に、想定と違うものがありました。番号と理由を、読めない記録に入れて、
            # 次の CVE へ進みます。1件のために、ほかの CVE を読めなくしないためです。
            catch { $unread.Add((New-CWUnread $key $_.Exception.Message)) }
        }
        # 7. 閉じの印の後ろも、終わりまで読みます。XML が最後まで正しい形かを確かめるためです。
        while ($reader.Read()) { }
    }
    catch {
        # ここに来るのは、ファイルの全体が読めないときです。エラーは、別のエラーに包まれて届くことがあります。
        # そこで、中のエラーを順に見ていき、gzip の失敗か XML の失敗なら、何が読めなかったかを、
        # 分かる文にして知らせます。
        for ($reason = $_.Exception; $null -ne $reason; $reason = $reason.InnerException) {
            if ($reason -is [IO.InvalidDataException]) { throw ('Red Hat のファイルを、gzip として読めません: ' + $reason.Message) }
            if ($reason -is [Xml.XmlException]) { throw ('Red Hat のファイルを、XML として読めません: ' + $reason.Message) }
        }
        throw
    }
    finally {
        # うまくいっても、エラーになっても、使った道具を片付けます。
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $gzip) { $gzip.Dispose() }
    }
    # CVE が1件も無いファイルは、正しく読めたとは言えないので、エラーにします。
    if ($total -eq 0) { throw 'Red Hat のファイルに、CVE の項目（Vulnerability）が1つもありません。' }
    $failed = $unread.ToArray()
    # 8. 読めない記録と同じ番号の CVE を、観測からも、影響なしだけの一覧からも外します。
    #    同じ番号が2回あって片方だけ読めたときに、読めた方を正しいものとして使わないためです（設計書 7.1）。
    Remove-CWUnreadRecords $records $failed
    $doubtful = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($entry in $failed) { if ($entry['Key']) { [void]$doubtful.Add([string]$entry['Key']) } }
    $certain = [Collections.Generic.List[string]]::new()
    foreach ($id in $cleared) { if (-not $doubtful.Contains($id)) { $certain.Add($id) } }
    return [ordered]@{ Updated = $updated; Total = $total; Records = $records; Cleared = $certain.ToArray(); Unread = $failed }
}
