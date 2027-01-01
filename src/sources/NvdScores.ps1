# NVD のスコア（docs/design.md 7.1 の「NVD のスコア」）: 年ごとのファイルと、CVE API 2.0 の応答から、CVE ごとの、
# いちばん高いスコア1つと、kernel の CVE の、直したファイルの名前だけを読む。どちらも、同じ書き方の JSON。
# すべての CVE を読むので、JSON として読まずに、正規表現で読む。書き方が変わって読み落としたことに気づけるように、採点の数を、
# 応答にある採点の項目（cvssData）の数と比べる。
# src/sources/Nvd.ps1（記録の分け方）、src/Observations.ps1（スコアの確かめ）、src/Cvss4.ps1（CVSS 4.0 の基本値）が要る。

$script:CWNvdFeedUrl = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-'
$script:CWNvdFeedFirstYear = 2002
# 1つの採点: 採点者、CVSS の版、ベクトル（値を変えるほかの指標が書かれた、CVSS 4.0 のものだけ。ほかは空）、スコア。
$script:CWNvdScoreMetric = [regex]::new('"source"\s*:\s*"([^"]*)",\s*"type"\s*:\s*"[^"]*",\s*"cvssData"\s*:\s*\{\s*"version"\s*:\s*"([0-9.]+)"[^{}]*?"vectorString"\s*:\s*"((?:CVSS:4\.0/[^"]*' + $script:CWCvss4Other.ToString() + '[^"]*)?)[^{}]*?"baseScore"\s*:\s*([0-9.]+)', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWNvdScoreField = [regex]::new('"cvssData"\s*:', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWNvdScoreRejected = [regex]::new('"vulnStatus"\s*:\s*"Rejected"', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 直したファイルの名前（7.1、7.4）。kernel の CVE を届け出た組織の記載のうち、製品が Linux のもの。
$script:CWNvdKernelFiles = [regex]::new('"vendor"\s*:\s*"Linux"\s*,\s*"product"\s*:\s*"Linux"[^\[\]{}]*"programFiles"\s*:\s*\[([^\]]*)\]', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWNvdKernelName = [regex]::new('"([^"]*)"', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 採点の並び（採点者、CVSS の版、ベクトル、スコア）-> スコアの文。並びだけで決まる値なので、使い回す。同じ並びが、何千もの CVE に現れるため。
$script:CWNvdScoreLines = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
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
        $score = ConvertTo-CWScore $metric.Groups[4].Value ('NVD の ' + $Key)
        if ($metric.Groups[3].Length -gt 0) { $score = Get-CWCvss4Score -Vector $metric.Groups[3].Value -Score $score -Where ('NVD の ' + $Key) }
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

function Get-CWNvdKernelFiles([string]$Body) {
    # 1つの CVE の記録の文にある、直したファイルの名前を、空白で区切った文。無いか、名前に空白か「\」があれば、空。
    $names = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($match in $script:CWNvdKernelFiles.Matches($Body)) { foreach ($name in $script:CWNvdKernelName.Matches($match.Groups[1].Value)) { [void]$names.Add($name.Groups[1].Value) } }
    $text = [string]::Join(' ', $names)
    if ($text.Contains('\') -or $text.Split(' ').Length -ne $names.Count) { return '' }
    return $text
}

function Read-CWNvdScores {
    # Bodies（CVE ごとの記録の文。Ids は、その CVE の ID）を読み、Table に、CVE -> いちばん高いスコアの文（Get-CWNvdTopScore。無ければ空）を入れる。
    # 直したファイルの名前（Get-CWNvdKernelFiles）があれば、タブの後に続ける。
    param([Parameter(Mandatory = $true)][string[]]$Ids, [Parameter(Mandatory = $true)][string[]]$Bodies, [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Table)
    $fields = 0
    $metrics = 0
    for ($i = 0; $i -lt $Ids.Length; $i++) {
        $values = $script:CWNvdScoreMetric.Matches($Bodies[$i])
        $metrics += $values.Count
        $fields += $script:CWNvdScoreField.Matches($Bodies[$i]).Count
        $line = ''
        if ($values.Count -gt 0 -and -not $script:CWNvdScoreRejected.IsMatch($Bodies[$i])) {
            $list = ''
            foreach ($value in $values) { $list += $value.Groups[1].Value + '|' + $value.Groups[2].Value + '|' + $value.Groups[3].Value + '|' + $value.Groups[4].Value + '|' }
            if (-not $script:CWNvdScoreLines.TryGetValue($list, [ref]$line)) {
                $line = Get-CWNvdTopScore -Metrics $values -Key $Ids[$i]
                $script:CWNvdScoreLines[$list] = $line
            }
        }
        if ($Bodies[$i].Contains('"programFiles"')) { $files = Get-CWNvdKernelFiles $Bodies[$i]; if ($files) { $line += "`t" + $files } }
        $Table[$Ids[$i]] = $line
    }
    if ($fields -ne $metrics) { throw ('NVD の応答に、読めない採点があります（' + $fields + ' 件のうち、読めたのは ' + $metrics + ' 件）。') }
}

function ConvertFrom-CWNvdScorePage {
    # CVE API 2.0 の1ページを、ConvertFrom-CWNvdPage と同じ形にしたもの。Records は、CVE -> スコアの文と、直したファイルの名前（Read-CWNvdScores の Table）。
    param([Parameter(Mandatory = $true)][string]$Text)
    $pageTable = [ordered]@{}
    $read = Read-CWNvdRecords -Reader ([IO.StringReader]::new($Text)) -Each { param([string[]]$Ids, [string[]]$Bodies) Read-CWNvdScores -Ids $Ids -Bodies $Bodies -Table $pageTable }
    return [ordered]@{ Total = $read.Total; Start = $read.Start; Count = $read.Count; Records = $pageTable; Unread = @() }
}
