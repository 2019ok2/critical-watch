# RDS の修正版（docs/design.md 7.1 の「RDS の修正版」）: AWS の RDS のユーザーガイドの、RDS for MySQL の
# 版のページ（Markdown）から、版ごとの「直した CVE」を読む。
# 取得する URL: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/MySQL.Concepts.VersionMgmt.md
# スコアと評価は無いので、重大か重要かの判定には使わない。設定の版と比べて、MySQL の修正版の有無（5.1）を決めるのに使う（src/MySqlVersion.ps1）。
# src/Observations.ps1（読めない記録の形）が要る。

$script:CWRdsUrl = 'https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/MySQL.Concepts.VersionMgmt.md'
# 版の見出し。1つ目は、ふつうの版と修正版（日付が続くことがある）。2つ目は、延長サポートの版。
$script:CWRdsHeadings = @(
    [regex]::new('^#{4,5} MySQL version ([0-9][0-9A-Za-z.-]*)(?:,.*)?$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
    [regex]::new('^### RDS Extended Support for RDS for MySQL version ([0-9][0-9A-Za-z.-]*)$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
)
# 目次の、版の行。
$script:CWRdsTopic = [regex]::new('^\+ \[(?:MySQL version|RDS Extended Support for RDS for MySQL version) ([0-9][0-9A-Za-z.-]*)\]\(#', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWRdsCveLine = [regex]::new('^\+ \[(CVE-[0-9]{4}-[0-9]{4,})\]\(https://nvd\.nist\.gov/vuln/detail/\1\)$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function ConvertFrom-CWRdsVersions {
    # ページ: @{ Records = CVE -> @{ Versions = 直った版（ページに載っている順） }; Unread = 読めない記録;
    # Count = 版の見出しの数 }。版の見出しか CVE が1つも無ければ、例外を投げる。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $found = [ordered]@{}
    $unread = [Collections.Generic.List[object]]::new()
    $topics = [Collections.Generic.List[string]]::new()
    $versions = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $version = $null
    # 「CVEs fixed」とある版のうち、まだ CVE が1つも出ていないもの。
    $promised = $null
    foreach ($raw in ($Text.Split("`n") + @('# '))) {
        $line = $raw.TrimEnd()
        if ($raw.StartsWith('#')) {
            if ($promised) { $unread.Add((New-CWUnread $promised '「CVEs fixed」とあるのに、CVE が1つも無い')) }
            $promised = $null
            $version = $null
            foreach ($heading in $script:CWRdsHeadings) { $match = $heading.Match($line); if ($match.Success) { $version = $match.Groups[1].Value } }
            if ($version -and -not $versions.Add($version)) { $unread.Add((New-CWUnread $version '同じ版の見出しが2回ある')) }
            if (-not $line.Contains('CVE-')) { continue }
        }
        $topic = $script:CWRdsTopic.Match($line)
        if ($topic.Success) { $topics.Add($topic.Groups[1].Value); continue }
        if ($version -and $line -match '^\*\*CVEs fixed\*\*$') { $promised = $version; continue }
        if ($line -cnotmatch 'CVE-[0-9]') { continue }
        $match = $script:CWRdsCveLine.Match($line)
        if (-not $version -or -not $match.Success) {
            $detail = 'CVE の行が、知っている形でない: '
            if (-not $version) { $detail = 'CVE の行が、版の見出しの下に無い: ' }
            $unread.Add((New-CWUnread $version ($detail + $line)))
            # 読めない行として知らせたので、CVE が無いとは、重ねて知らせない。
            $promised = $null
            continue
        }
        $promised = $null
        $cve = $match.Groups[1].Value
        if (-not $found.Contains($cve)) { $found[$cve] = [Collections.Generic.List[string]]::new() }
        if (-not $found[$cve].Contains($version)) { $found[$cve].Add($version) }
    }
    if ($versions.Count -eq 0) { throw 'AWS の RDS for MySQL の版のページに、版の見出しが1つもありません。' }
    if ($found.Count -eq 0) { throw 'AWS の RDS for MySQL の版のページに、直した CVE が1つもありません。' }
    foreach ($name in $topics) { if (-not $versions.Contains($name)) { $unread.Add((New-CWUnread $name '目次にある版の見出しが無い')) } }
    $records = [ordered]@{}
    foreach ($cve in $found.Keys) { $records[$cve] = [ordered]@{ Versions = $found[$cve].ToArray() } }
    return [ordered]@{ Records = $records; Unread = $unread.ToArray(); Count = $versions.Count }
}
