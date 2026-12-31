# ALAS（docs/design.md 5.1、7.1）: Amazon Linux 2023 の勧告の一覧（HTML の1ページ）を読む。
# 取得する URL: https://alas.aws.amazon.com/alas2023.html
# 深刻度は勧告に付いていて、CVE ごとの評価ではない。そのため、勧告の記録（深刻度を持つ）と、
# CVE の記録（Amazon Linux との関係の行だけを持つ）を作る。
# 勧告は、修正版が出たときに公開される。どの行も、修正版の有無（Fix）は Fixed（5.1）。
# src/Observations.ps1 が要る。

$script:CWAlasUrl = 'https://alas.aws.amazon.com/alas2023.html'
$script:CWAlasAdvisoryUrl = 'https://alas.aws.amazon.com/AL2023/'
$script:CWAlasIdPattern = '^ALAS2023[A-Z0-9]*-[0-9]{4}-[0-9]+$'
# 一覧が使う深刻度の語。知らない語は、Critical に当たる新しい語かもしれないので失敗にする。
$script:CWAlasLevels = @('Critical', 'Important', 'Medium', 'Low')
$script:CWAlasRegexOptions = [Text.RegularExpressions.RegexOptions]'IgnoreCase, Singleline, CultureInvariant'

function ConvertFrom-CWAlasCell {
    # 欄の HTML を、タグを除いた1行の文にする。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Html)
    $text = [Net.WebUtility]::HtmlDecode([regex]::Replace($Html, '<[^>]+>', ' '))
    return ([regex]::Replace($text, '\s+', ' ')).Trim()
}

function Get-CWAlasCount {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Html, [Parameter(Mandatory = $true)][string]$Pattern)
    return [regex]::Matches($Html, $Pattern, $script:CWAlasRegexOptions).Count
}

function ConvertFrom-CWAlasList {
    # 勧告の一覧: @{ Advisories = 勧告の数; Records = キー -> 観測; Unread = 読めない行 }。キーは、
    # 勧告の ID と、勧告に載っている CVE。HTML には仕様が無いので、想定した形かを確かめる。行は
    # 1つずつ読み、読めない行は Unread に入れる。表の全体が想定した形でなければ例外を投げる（7.1）。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    if (-not $Text.TrimEnd().EndsWith('</html>', [StringComparison]::OrdinalIgnoreCase)) { throw 'ALAS の一覧が </html> で終わっていません。途中で切れています。' }
    $tables = [regex]::Matches($Text, '<table\b[^>]*\bid\s*=\s*[''"]ALAStable[''"][^>]*>(.*?)</table\s*>', $script:CWAlasRegexOptions)
    if ($tables.Count -ne 1) { throw ('ALAS の一覧に、勧告の表（ALAStable）が ' + $tables.Count + ' つあります。') }
    $table = $tables[0].Groups[1].Value
    $bodies = [regex]::Matches($table, '<tbody\b[^>]*>(.*?)</tbody\s*>', $script:CWAlasRegexOptions)
    if ($bodies.Count -ne 1 -or (Get-CWAlasCount $table '<tbody\b') -ne 1) { throw 'ALAS の一覧の表に、本体（tbody）がちょうど1つありません。' }
    $body = $bodies[0].Groups[1].Value
    $rows = [regex]::Matches($body, '<tr\b([^>]*)>(.*?)</tr\s*>', $script:CWAlasRegexOptions)
    if ($rows.Count -eq 0) { throw 'ALAS の一覧に、勧告の行が1つもありません。' }
    if ((Get-CWAlasCount $body '<tr\b') -ne $rows.Count) { throw 'ALAS の一覧に、閉じていない行があります。' }

    $records = [ordered]@{}
    $cveRows = [ordered]@{}
    $cveUrls = @{}
    $unread = [Collections.Generic.List[object]]::new()
    foreach ($row in $rows) {
        $key = $null
        try {
            $attributes = $row.Groups[1].Value
            $inner = $row.Groups[2].Value
            $cells = [regex]::Matches($inner, '<td\b[^>]*>(.*?)</td\s*>', $script:CWAlasRegexOptions)
            $id = ConvertFrom-CWAlasCell $(if ($cells.Count -ge 3) { $cells[2].Groups[1].Value } else { '' })
            if ($id -cmatch $script:CWAlasIdPattern) { $key = $id }
            $where = 'ALAS の一覧の ' + $id
            if ($cells.Count -ne 6 -or (Get-CWAlasCount $inner '<td\b') -ne 6) { throw ($where + ': 行の欄が6つではありません。') }
            if ($id -cnotmatch $script:CWAlasIdPattern) { throw ('ALAS の一覧に、勧告の ID の形でない行があります: ' + $id) }
            $rowId = [regex]::Match($attributes, '\bid\s*=\s*[''"]([^''"]*)[''"]', $script:CWAlasRegexOptions)
            if (-not $rowId.Success -or $rowId.Groups[1].Value -cne $id) { throw ($where + ': 行の id が勧告の ID と違います。') }
            if ($records.Contains($id)) { throw ($where + ': 同じ勧告が2回あります。') }
            $released = ConvertFrom-CWAlasCell $cells[0].Groups[1].Value
            if ($released -cnotmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') { throw ($where + ': 公開日が yyyy-MM-dd の形ではありません: ' + $released) }
            $link = [regex]::Match($cells[2].Groups[1].Value, '<a\b[^>]*\bhref\s*=\s*[''"]([^''"]*)[''"]', $script:CWAlasRegexOptions)
            $url = $script:CWAlasAdvisoryUrl + $id + '.html'
            if (-not $link.Success -or @(('AL2023/' + $id + '.html'), $url) -cnotcontains $link.Groups[1].Value) { throw ($where + ': リンクが、その勧告のページではありません。') }
            $level = ConvertFrom-CWAlasCell $cells[3].Groups[1].Value
            if ($script:CWAlasLevels -cnotcontains $level) { throw ($where + ': 知らない深刻度です: ' + $level) }
            $package = ConvertFrom-CWAlasCell $cells[4].Groups[1].Value
            $product = ('Amazon Linux 2023 ' + $package).Trim()
            $cves = [Collections.Generic.List[string]]::new()
            foreach ($word in (ConvertFrom-CWAlasCell $cells[5].Groups[1].Value).Split(@(' '), [StringSplitOptions]::RemoveEmptyEntries)) {
                if ($word -cnotmatch $script:CWCvePattern) { throw ($where + ': CVE の欄に、CVE の ID でない語があります: ' + $word) }
                if (-not $cves.Contains($word)) { $cves.Add($word) }
            }

            # 勧告の記録: 深刻度は勧告のもの。
            $observation = New-CWObservation
            $observation.Published = $released
            $observation.Url = $url
            $observation.Ratings = @([ordered]@{ Rater = 'Amazon Linux'; Level = $level })
            # 除くときの名前は、勧告のパッケージの欄（7.1）。
            $observation.Rows = @([ordered]@{ Name = $product; Item = $package; Scope = $null; Status = 'Affected'; Fix = 'Fixed' })
            $observation.Description = $package
            if ($cves.Count -gt 0) { $observation.Description = ($package + ': ' + ($cves.ToArray() -join ', ')).TrimStart(':', ' ') }
            # 勧告のスコアは、載っている CVE の NVD のスコアから決める（5.1）。
            $observation.Cves = $cves.ToArray()
            $records[$id] = $observation
            # CVE の記録に入れる行: その勧告で、そのパッケージの修正版が出た。
            foreach ($cve in $cves) {
                if (-not $cveRows.Contains($cve)) {
                    $cveRows[$cve] = [Collections.Generic.List[object]]::new()
                    # 一覧は新しい勧告が上なので、最初に見た勧告がいちばん新しい。
                    $cveUrls[$cve] = $url
                }
                $cveRows[$cve].Add([ordered]@{ Name = $product; Item = $package; Scope = $id; Status = 'Affected'; Fix = 'Fixed' })
            }
        }
        catch { $unread.Add((New-CWUnread $key $_.Exception.Message)) }
    }
    Remove-CWUnreadRecords $records $unread.ToArray()
    $advisories = $records.Count
    foreach ($cve in $cveRows.Keys) {
        $observation = New-CWObservation
        $observation.Url = $cveUrls[$cve]
        $observation.Rows = $cveRows[$cve].ToArray()
        $records[$cve] = $observation
    }
    return [ordered]@{ Advisories = $advisories; Records = $records; Unread = $unread.ToArray() }
}
