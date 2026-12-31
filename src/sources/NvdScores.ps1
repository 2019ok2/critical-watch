# NVD のスコア（docs/design.md 7.1 の「NVD のスコア」）: 年ごとのファイルと、CVE API 2.0 の応答から、CVE ごとの、
# いちばん高いスコア1つだけを読む。どちらも、同じ書き方の JSON。
# JSON として読まずに、少しずつ、正規表現で読む。年ごとのファイルは、広げると合わせて約3.2 GB あり、全体を読むと、
# メモリーが足りなくなるため。書き方が変わって読み落としたことに気づけるように、CVE の数を totalResults と、採点の数を、
# 応答にある採点の項目（cvssData）の数と比べる。
# src/Observations.ps1（スコアの確かめ）が要る。

$script:CWNvdFeedUrl = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-'
$script:CWNvdFeedFirstYear = 2002
$script:CWNvdScoreRecord = [regex]::new('\{\s*"cve"\s*:\s*\{\s*"id"\s*:\s*"(CVE-[0-9]{4}-[0-9]{4,})"', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWNvdScoreMetric = [regex]::new('"source"\s*:\s*"([^"]*)",\s*"type"\s*:\s*"[^"]*",\s*"cvssData"\s*:\s*\{\s*"version"\s*:\s*"([0-9.]+)"[^{}]*?"baseScore"\s*:\s*([0-9.]+)', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWNvdScoreField = [regex]::new('"cvssData"\s*:', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWNvdScoreRejected = [regex]::new('"vulnStatus"\s*:\s*"Rejected"', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 採点者の名前。NVD は、メールアドレスか、組織の番号（UUID）で書く。番号のうち、数の多い2つに、名前を付ける。
$script:CWNvdScoreNames = @{ 'nvd@nist.gov' = 'NVD'; '134c704f-9b21-4f2e-91b3-4a467353bcc0' = 'CISA'; '416baaa9-dc9f-4396-8d5f-8c081fb06d67' = 'kernel.org' }

function Get-CWNvdScorerName([string]$Source) {
    if ($script:CWNvdScoreNames.ContainsKey($Source)) { return $script:CWNvdScoreNames[$Source] }
    if ($Source -cmatch '^([0-9a-f]{8})-[0-9a-f-]+$') { return '番号 ' + $Matches[1] + ' の組織' }
    return $Source
}

function Get-CWNvdTopScore {
    # 1つの CVE の記録の文にある採点のうち、いちばん高いもの。「9.8 3.1 NVD」（スコア、CVSS の版、採点者）の文。
    # 無ければ空。CVSS 2.0 は、ほかの方式が1つも無いときだけ使う（5.1）。同じ高さなら、NVD 自身の採点を先にする。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()]$Metrics, [Parameter(Mandatory = $true)][string]$Key)
    $best = $null
    foreach ($metric in $Metrics) {
        $version = $metric.Groups[2].Value
        $score = ConvertTo-CWScore $metric.Groups[3].Value ('NVD の ' + $Key)
        $new = $version[0] -ne '2'
        $byNvd = $metric.Groups[1].Value -ceq 'nvd@nist.gov'
        if ($null -ne $best) {
            if ($best.New -and -not $new) { continue }
            if ($best.New -eq $new -and ($score -lt $best.Score -or ($score -eq $best.Score -and ($best.ByNvd -or -not $byNvd)))) { continue }
        }
        $best = @{ Score = $score; New = $new; ByNvd = $byNvd; Version = $version; Source = $metric.Groups[1].Value }
    }
    if ($null -eq $best) { return '' }
    return $best.Score.ToString('0.0', $script:CWObservationInvariant) + ' ' + $best.Version + ' ' + (Get-CWNvdScorerName $best.Source)
}

function Read-CWNvdScores {
    # Reader の応答を読み、Table に、CVE -> いちばん高いスコアの文（Get-CWNvdTopScore。無ければ空）を入れる。
    # 返すもの: @{ Total; Start; Count = 読んだ CVE の数; Created = 応答が作られた時刻の文 }。
    param([Parameter(Mandatory = $true)][IO.TextReader]$Reader, [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Table)
    $head = $null
    $rest = ''
    $count = 0
    $buffer = [char[]]::new(8388608)
    while ($true) {
        $size = $Reader.ReadBlock($buffer, 0, $buffer.Length)
        $text = $rest + [string]::new($buffer, 0, $size)
        $found = $script:CWNvdScoreRecord.Matches($text)
        if ($null -eq $head) {
            $top = $text
            if ($found.Count -gt 0) { $top = $text.Substring(0, $found[0].Index) }
            $head = @{}
            foreach ($name in @('totalResults', 'startIndex')) {
                $value = [regex]::Match($top, '"' + $name + '"\s*:\s*([0-9]+)')
                if (-not $value.Success) { throw ('NVD の応答に、' + $name + ' がありません。') }
                $head[$name] = [int]$value.Groups[1].Value
            }
            $head['timestamp'] = [regex]::Match($top, '"timestamp"\s*:\s*"([^"]+)"').Groups[1].Value
        }
        # 最後の1件は、続きが次に読む分にあるかもしれないので、残す。
        $last = $found.Count - 1
        if ($size -gt 0) { $last-- }
        $metrics = 0
        for ($i = 0; $i -le $last; $i++) {
            $end = $text.Length
            if ($i + 1 -lt $found.Count) { $end = $found[$i + 1].Index }
            $key = $found[$i].Groups[1].Value
            $body = $text.Substring($found[$i].Index, $end - $found[$i].Index)
            $values = $script:CWNvdScoreMetric.Matches($body)
            $metrics += $values.Count
            $line = ''
            if ($values.Count -gt 0 -and -not $script:CWNvdScoreRejected.IsMatch($body)) { $line = Get-CWNvdTopScore -Metrics $values -Key $key }
            $Table[$key] = $line
            $count++
        }
        if ($last -ge 0) {
            $end = $text.Length
            if ($last + 1 -lt $found.Count) { $end = $found[$last + 1].Index }
            $fields = $script:CWNvdScoreField.Matches($text.Substring($found[0].Index, $end - $found[0].Index)).Count
            if ($fields -ne $metrics) { throw ('NVD の応答に、読めない採点があります（' + $fields + ' 件のうち、読めたのは ' + $metrics + ' 件）。') }
        }
        if ($size -eq 0) { break }
        $rest = $text
        if ($found.Count -gt 0) { $rest = $text.Substring($found[$found.Count - 1].Index) }
    }
    return [ordered]@{ Total = $head['totalResults']; Start = $head['startIndex']; Count = $count; Created = $head['timestamp'] }
}

function ConvertFrom-CWNvdScorePage {
    # CVE API 2.0 の1ページを、ConvertFrom-CWNvdPage と同じ形にしたもの。Records は、CVE -> スコアの文。
    param([Parameter(Mandatory = $true)][string]$Text)
    $table = [ordered]@{}
    $reader = [IO.StringReader]::new($Text)
    try { $read = Read-CWNvdScores -Reader $reader -Table $table }
    finally { $reader.Dispose() }
    return [ordered]@{ Total = $read.Total; Start = $read.Start; Count = $read.Count; Records = $table; Unread = @() }
}
