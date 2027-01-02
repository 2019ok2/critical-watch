# AWS が公開している、RDS for MySQL の、どの版でどの CVE が直ったかを読む部品です。
#
# RDS は、AWS が運用するデータベースのサービスです。MySQL の脆弱性は Oracle が発表しますが、
# RDS の修正版は AWS が出します。Oracle の勧告だけでは、RDS をどの版に上げれば直るかが分かりません。そこで、
# AWS の使い方の案内（RDS のユーザーガイド）にある、版の一覧のページを読みます。版ごとに、
# 直した CVE が書いてあります。ただし、ふつうの版（8.4.13 など）で直った CVE は載りません。載っていなくても、
# 直っていないとは限りません（設計書 7.1）。
# ページの場所: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/MySQL.Concepts.VersionMgmt.md
#
# 読んだ結果は、設定に書いた、使っている版（Version）と比べます。もう直っているか、どの版に上げれば直るかが
# 分かります。比べるのは src\MySqlVersion.ps1 です。このページには、スコアも評価も書いてありません。そこで、
# 重大か重要かを決めるのには使いません（設計書 5.1、7.1）。
#
# このファイルが受け持つのは、受け取った中身のどこを読むかです。いつ受け取り、どう記録するかは、
# 調査の部品（src\investigations\RdsMySql.ps1）が受け持ちます。
#
# 形の違う所は、中身を推測で補わず、読めない記録にします。ほかの所は、そのまま使います。
#
# この部品は、src\Observations.ps1（読めない記録の形）を使います。
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「RDS の修正版」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 読むページの場所です。人が見るページと同じ内容を、Markdown という、文字だけの簡単な書き方で配っています。
$script:CWRdsUrl = 'https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/MySQL.Concepts.VersionMgmt.md'
# 版の見出しの形です。文字の並びの型（正規表現）で、2つ書いています。1つ目は、ふつうの版と、
# AWS が出した修正版に当たります。日付が続くことがあります。2つ目は、延長サポートの版に当たります。
# 例: #### MySQL version 8.4.13
# 例: ##### MySQL version 8.4.13.R5, 16 December 2026
# 例: ### RDS Extended Support for RDS for MySQL version 8.0.46-RDS.20261202
$script:CWRdsHeadings = @(
    [regex]::new('^#{4,5} MySQL version ([0-9][0-9A-Za-z.-]*)(?:,.*)?$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
    [regex]::new('^### RDS Extended Support for RDS for MySQL version ([0-9][0-9A-Za-z.-]*)$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
)
# ページの初めにある目次の、版の行の形です。例: 「+ [MySQL version 8.4.13](#」で始まる行
$script:CWRdsTopic = [regex]::new('^\+ \[(?:MySQL version|RDS Extended Support for RDS for MySQL version) ([0-9][0-9A-Za-z.-]*)\]\(#', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 直した CVE の行の形です。例: + [CVE-2026-12345](https://nvd.nist.gov/vuln/detail/CVE-2026-12345)
$script:CWRdsCveLine = [regex]::new('^\+ \[(CVE-[0-9]{4}-[0-9]{4,})\]\(https://nvd\.nist\.gov/vuln/detail/\1\)$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function ConvertFrom-CWRdsVersions {
    # ページの文を読んで、CVE ごとに、直った版の一覧を作ります。このファイルの中心の仕事です。
    #
    # ページには、版ごとに、たとえば次のように書いてあります。
    # 例: ##### MySQL version 8.4.13.R5, 16 December 2026
    # 例: **CVEs fixed**
    # 例: + [CVE-2026-12345](https://nvd.nist.gov/vuln/detail/CVE-2026-12345)
    # 上から1行ずつ読み、版の見出しから次の見出しまでにある CVE を、その版で直ったものとします。
    #
    # 返す値（表）
    #   Records: CVE の番号を見出しにした表。1つは、直った版（Versions）を、ページに載っている順に持つ
    #   Unread: 読めない記録の一覧
    #   Count: 版の見出しの数
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    # 読みながら覚えておくものの入れ物です。found は CVE ごとの直った版、unread は読めない記録、
    # topics は目次にある版、versions は見出しのあった版、version はいま読んでいる版です。
    $found = [ordered]@{}
    $unread = [Collections.Generic.List[object]]::new()
    $topics = [Collections.Generic.List[string]]::new()
    $versions = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $version = $null
    # promised は、「CVEs fixed」（直した CVE）と書いてあるのに、まだ CVE が1つも出てきていない版です。
    $promised = $null
    # 1行ずつ読みます。最後の版の終わりも分かるように、ページの後ろに、見出しの行を1つ足しておきます。
    foreach ($raw in ($Text.Split("`n") + @('# '))) {
        $line = $raw.TrimEnd()
        # 見出しの行が来たら、前の版の読み取りは終わりです。「CVEs fixed」とあったのに CVE が無かった版は、
        # 読めない記録にします。次に、いまの見出しが版のものなら、その版を覚えます。同じ版が2回目なら、
        # それも読めない記録にします。
        if ($raw.StartsWith('#')) {
            if ($promised) { $unread.Add((New-CWUnread $promised '「CVEs fixed」とあるのに、CVE が1つも無い')) }
            $promised = $null
            $version = $null
            foreach ($heading in $script:CWRdsHeadings) { $match = $heading.Match($line); if ($match.Success) { $version = $match.Groups[1].Value } }
            if ($version -and -not $versions.Add($version)) { $unread.Add((New-CWUnread $version '同じ版の見出しが2回ある')) }
            # 見出しの中に CVE の番号があれば、とばさずに、下の確かめへ進みます。
            if (-not $line.Contains('CVE-')) { continue }
        }
        # 目次の行なら、その版を覚えます。見出しがそろっているかを、最後に確かめるためです。
        $topic = $script:CWRdsTopic.Match($line)
        if ($topic.Success) { $topics.Add($topic.Groups[1].Value); continue }
        # 「CVEs fixed」の行なら、この後に CVE が並ぶはずだと覚えます。そのほかの、
        # CVE の番号が無い行は、とばします。
        if ($version -and $line -match '^\*\*CVEs fixed\*\*$') { $promised = $version; continue }
        if ($line -cnotmatch 'CVE-[0-9]') { continue }
        # ここに来るのは、CVE の番号がある行だけです。知っている形でないか、版の見出しの下に無ければ、
        # 黙って飛ばさずに、読めない記録にします。
        $match = $script:CWRdsCveLine.Match($line)
        if (-not $version -or -not $match.Success) {
            $detail = 'CVE の行が、知っている形でない: '
            if (-not $version) { $detail = 'CVE の行が、版の見出しの下に無い: ' }
            $unread.Add((New-CWUnread $version ($detail + $line)))
            # この行は、いま読めない記録にしました。「CVE が1つも無い」とは、重ねて書きません。
            $promised = $null
            continue
        }
        # 正しい形の行なら、その CVE に、いま読んでいる版を加えます。
        $promised = $null
        $cve = $match.Groups[1].Value
        if (-not $found.Contains($cve)) { $found[$cve] = [Collections.Generic.List[string]]::new() }
        if (-not $found[$cve].Contains($version)) { $found[$cve].Add($version) }
    }
    # 最後に、ページの全体を確かめます。版の見出しか CVE が1つも無ければ、エラーとして止めます。
    # 目次にあるのに見出しが無い版は、読めない記録にします。ページが途中で切れたときと、
    # 見出しの形が変わったときに、気づくためです（設計書 7.1）。
    if ($versions.Count -eq 0) { throw 'AWS の RDS for MySQL の版のページに、版の見出しが1つもありません。' }
    if ($found.Count -eq 0) { throw 'AWS の RDS for MySQL の版のページに、直した CVE が1つもありません。' }
    foreach ($name in $topics) { if (-not $versions.Contains($name)) { $unread.Add((New-CWUnread $name '目次にある版の見出しが無い')) } }
    # 返す形に整えます。
    $records = [ordered]@{}
    foreach ($cve in $found.Keys) { $records[$cve] = [ordered]@{ Versions = $found[$cve].ToArray() } }
    return [ordered]@{ Records = $records; Unread = $unread.ToArray(); Count = $versions.Count }
}
