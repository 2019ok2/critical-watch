# 個別に入れたソフトの版の比べ方（docs/design.md 7.1 の「個別に入れたソフト」）: 設定に書いた版が、NVD の記録に書かれた影響の
# 範囲に入るかを決め、名前に当たる行のうち、知らせるものを選ぶ。何も読まず、何も保存しない。src/Names.ps1（名前のそろえ方と当て方）が要る。
# 比べられる版は、「.」で区切った数（Java の 8u391 と 1.8.0_391 は、1.8.0.391 と読む）と、その後に、次のどれかが付いた形だけ。
#   正式版の印（Final、GA、RELEASE。無いものと同じ）
#   正式版より前の印（10.1.0-M1、3.0.0-rc2。Python の 3.15.0a7 と 3.15.0b1 も）
#   英字1つか2つと番号（1.1.1w、2.3.0p15、2.4.7-p3。無いものより新しい）。英字の後の、正式版より前の印（0.9.5a-beta1）
#   「-」と番号（7.1.2-13。無いものより新しい）。数が3つ以上のものだけ。「8-11」や「2019-2021」は、範囲のことが多い
# 範囲の境目だけは、ほかの字（12.3.1+security-01）が付いていてもよい。数が違えば、字を読まなくても、順は決まる。
# Java の 8u441-perf、8u511b33-perf、1.8.0_472-b08（組み立ての番号と、性能を上げた版の印）は、8u441、8u511、8u472 と読む。

$script:CWSoftwareVersionPattern = [regex]::new('^v?(?:(?<java>[1-8])u(?<update>[0-9]{1,3})(?:b[0-9]{1,3})?(?:-perf)?|1\.(?<java>[1-8])\.0(?:_|[_-]update_?)(?<update>[0-9]{1,3})(?:[_-]?b[0-9]{1,3})?|(?<numbers>[0-9]{1,18}(?:\.[0-9]{1,18})*))(?:[._+-]?(?:final|ga|release)|[._-]?(?<stage>dev|snapshot|preview|pre|alpha|beta|milestone|rc|cr|[abm](?=[0-9]))[._-]?(?<number>[0-9]{0,9})|(?<=\.[0-9]+\.[0-9]+)-(?<number>[0-9]{1,9})|(?:-(?=s?p[0-9]))?(?<letters>[a-z]{1,2})(?:(?<number>[0-9]{1,9})|[._-](?<stage>dev|snapshot|preview|pre|alpha|beta|milestone|rc|cr)[._-]?(?<number>[0-9]{0,9}))?)?$', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
$script:CWSoftwareStages = @{ dev = 0; snapshot = 0; preview = 0; pre = 0; alpha = 1; a = 1; beta = 2; b = 2; milestone = 3; m = 3; rc = 4; cr = 4 }
# Java の CPE の製品名と、その版の読み方。NVD は、8u202 を、1.8.0 の update202、8.0 の update_202、8 の update202 など、いろいろな形で書く。
# 始めを 1.8.0 にそろえ、更新の番号を続けて、1.8.0.202 と読む（1.4.2_37 は、1.4.2.37）。
$script:CWJavaCpeProducts = @('jdk', 'jre', 'openjdk', 'java_se')
$script:CWJavaCpeNumbers = [regex]::new('(?<=^|[<>=]\s*)(?:1\.)?([1-8])(?:\.0)*(?![0-9.u])', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWJavaCpeUpdate = [regex]::new('(?<=[0-9])[_-](?:update_?)?([0-9]{1,3})(?:[_-]?b[0-9]{1,3})?$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 範囲の境目の、ほかの字の付いた版。「6.0.0-6.0.35」（範囲）、「9.0.x」（系列）、「2.53.0.windows.3」（Windows 専用の版）は、当てない。
$script:CWSoftwareEdgePattern = [regex]::new('^v?([0-9]{1,18}(?:\.[0-9]{1,18})+)(?:[._+~-]?(?!x(?:[^a-z]|$)|windows)[a-z][a-z0-9._+~-]*|[_-][0-9]+[a-z]*|\+[a-z0-9][a-z0-9._+~-]*)$', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# 1つの文に書いた範囲（4.0.0-4.4.9、13.0.1 to 13.0.2）。どちらの版も、数が2つ以上のもの。
$script:CWSoftwareSpanPattern = [regex]::new('^v?([0-9]{1,18}(?:\.[0-9]{1,18})+)\s*(?:[-–~]|to|through)\s*v?([0-9]{1,18}(?:\.[0-9]{1,18})+)$', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# 系列の全体を指す書き方（8.1.* と 8.1.x、30.x.x）と、すべての版を指す書き方。
$script:CWSoftwareSeriesPattern = [regex]::new('^v?([0-9]{1,18}(?:\.[0-9]{1,18})*)(?:\.[*x])+$', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
$script:CWSoftwareAllPattern = [regex]::new('^(?:\*|all|all versions)$', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# そのソフトそのものの製品名で、設定の名前の後に続いてよいもの（MongoDB Server、BIND 9、Drupal core、Confluence Data Center）。無くてもよい。
$script:CWSoftwareOwnTail = [regex]::new('^(?: (?:server|core|oss|open source|community|edition|data center|[0-9]+))*$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWSoftwareConditionPattern = [regex]::new('^\s*(>=|<=|>|<|=)\s*(\S+)\s*$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 開発元の名前を比べるときに見ない語（Docker, Inc. と Docker、The Apache Software Foundation と Apache）と、開発元の欄の、書いていないのと同じもの。
$script:CWMakerWords = @('the', 'inc', 'incorporated', 'ltd', 'limited', 'llc', 'gmbh', 'corp', 'corporation', 'co', 'company', 'software', 'foundation', 'project', 'org', 'com')
$script:CWMakerNone = @('', 'n a', 'na', 'unknown', 'unspecified', 'none')
# そのソフトの CVE のうち、この割合以上で、開発元として書かれている名前を、そのソフトの開発元とする（7.1 の「ほかの開発元の製品」）。
$script:CWMakerShare = 0.05
# 版の文 -> 比べるための文。版の文だけで決まる値なので、使い回す。同じ版は、多くの記録に何度も現れる。
$script:CWSoftwareVersionKeys = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
# 版の文 -> 数の並び。同じ理由で、使い回す。
$script:CWSoftwarePartsOf = [Collections.Generic.Dictionary[string, string[]]]::new([StringComparer]::Ordinal)
# 名前と行 -> そのソフトそのものか。版と CPE の行 -> 状態。どちらも、文だけで決まる値なので、使い回す。同じ製品の行は、多くの記録に現れる。
$script:CWSoftwareOwnRows = [Collections.Generic.Dictionary[string, bool]]::new([StringComparer]::Ordinal)
$script:CWSoftwareCpeStates = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)

function Get-CWSoftwareNumbersKey([string]$Numbers) {
    # 「9.0.113」の数を、桁をそろえてつなぐ。後ろの 0 は、無いものと同じ（9 と 9.0）。最後の空白は、数の続き（.）より小さい。
    $parts = [Collections.Generic.List[string]]::new($Numbers.Split('.'))
    while ($parts.Count -gt 1 -and $parts[$parts.Count - 1].Trim('0') -ceq '') { $parts.RemoveAt($parts.Count - 1) }
    return (@(foreach ($part in $parts) { $part.PadLeft(18, '0') }) -join '.') + ' '
}

function Get-CWSoftwareNumbers([Text.RegularExpressions.Match]$Match) {
    # 版の形に当てた結果の、数の部分。Java の 8u391 と 1.8.0_391 は、1.8.0.391 にする。
    if ($Match.Groups['java'].Success) { return '1.' + $Match.Groups['java'].Value + '.0.' + $Match.Groups['update'].Value }
    return $Match.Groups['numbers'].Value
}

function ConvertTo-CWSoftwareVersion {
    # 版の文を、文字の順に並べると版の順になる文にする。比べられない形なら $null。
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text) { return $null }
    $key = $null
    if ($script:CWSoftwareVersionKeys.TryGetValue($Text, [ref]$key)) { if ($key) { return $key }; return $null }
    $match = $script:CWSoftwareVersionPattern.Match($Text.Trim())
    $key = ''
    if ($match.Success) {
        $letters = $match.Groups['letters'].Value.ToLowerInvariant()
        $stage = '9'
        if ($match.Groups['stage'].Success) { $stage = [string]$script:CWSoftwareStages[$match.Groups['stage'].Value.ToLowerInvariant()] }
        if ($match.Groups['number'].Success) { $stage += $match.Groups['number'].Value.PadLeft(9, '0') }
        $key = (Get-CWSoftwareNumbersKey (Get-CWSoftwareNumbers $match)) + $letters.Length + $letters + ' ' + $stage
    }
    $script:CWSoftwareVersionKeys[$Text] = $key
    if ($key) { return $key }
    return $null
}

function ConvertTo-CWSoftwareEdge {
    # 範囲の境目の版（Text）を、比べるための文にする。読めなければ $null。順の分からない字が付いていれば、数が同じ版のすべてより
    # 後（After）か、前にする。影響なしの範囲は、狭くなる側、ほかの範囲は、広くなる側にする。影響ありを、影響なしと間違えないため。
    # 「-13」の付いた境目は、前にするときだけ、番号を見ない。設定に番号を書いていない版（7.1.2）は、どの番号かが分からないため。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [switch]$After)
    $key = ConvertTo-CWSoftwareVersion $Text
    if ($null -ne $key -and ($After -or $Text -cnotmatch '^v?[0-9.]+-[0-9]+$')) { return $key }
    $match = $script:CWSoftwareEdgePattern.Match($Text)
    if (-not $match.Success) { return $null }
    $key = Get-CWSoftwareNumbersKey $match.Groups[1].Value
    if ($After) { return $key + '~' }
    return $key
}

function ConvertTo-CWSoftwareSeries {
    # 系列の全体を指す書き方の、系列の始め。Next なら、次の系列の始め（8.1.* なら 8.2）。その書き方でなければ $null。
    param([AllowEmptyString()][string]$Text, [switch]$Next)
    $match = $script:CWSoftwareSeriesPattern.Match($Text)
    if (-not $match.Success) { return $null }
    $parts = $match.Groups[1].Value.Split('.')
    if ($Next) { $parts[-1] = [string]([long]$parts[-1] + 1) }
    return Get-CWSoftwareNumbersKey ($parts -join '.')
}

function Test-CWSoftwareEmpty {
    # どの版も入らない範囲か（始めが終わりより後か、終わりを含まないのに、始めと同じ）。影響があると書いた記録なので、書き間違い。
    param([Parameter(Mandatory = $true)]$Range)
    if ($null -eq $Range.To) { return $false }
    $order = [string]::CompareOrdinal([string]$Range.From, [string]$Range.To)
    return $order -gt 0 -or ($order -eq 0 -and -not ($Range.FromIn -and $Range.ToIn))
}

function ConvertTo-CWSoftwareConditions {
    # 「>= 8.0.0, < 8.1.6」の形の文を、範囲にする。範囲は @{ From; FromIn = 下の端を含むか; To; ToIn }。To が $null なら、上の端が無い。
    # 範囲の終わりが版で書いてあれば、書いてあるとおりの版（End）を付ける。1つの版には、付けない。始めの版（Start）も、書いてあれば付ける。
    # 読めなければ $null。NVD の CPE の範囲（Get-CWNvdScope の文）と、届け出た組織が版の欄に書いた範囲は、この形。Narrow は、影響なしの範囲。
    param([Parameter(Mandatory = $true)][string]$Text, [switch]$Narrow)
    $range = @{ From = ''; FromIn = $true; To = $null; ToIn = $false }
    foreach ($part in $Text.Split(',')) {
        $match = $script:CWSoftwareConditionPattern.Match($part)
        if (-not $match.Success) { return $null }
        $sign = $match.Groups[1].Value
        if ($sign -ceq '=') { $key = ConvertTo-CWSoftwareVersion $match.Groups[2].Value }
        else { $key = ConvertTo-CWSoftwareEdge $match.Groups[2].Value -After:(($sign[0] -ceq '<') -ne [bool]$Narrow) }
        if ($null -eq $key) { return $null }
        if ($sign -cne '<' -and $sign -cne '<=') { $range.From = $key; $range.FromIn = $sign -cne '>'; $range.Start = $match.Groups[2].Value }
        if ($sign -cne '>' -and $sign -cne '>=') { $range.To = $key; $range.ToIn = $sign -cne '<' }
        if ($sign[0] -ceq '<') { $range.End = $match.Groups[2].Value }
    }
    if (Test-CWSoftwareEmpty $range) { return $null }
    return $range
}

function ConvertTo-CWSoftwareRange {
    # 届け出た組織の、版の記載の1項目（CVE の仕様の versions の項目）を、上の形の範囲にする。読めなければ $null。どの版も入らない範囲
    # （Samba の「4.22.0 から 4.21.5 より前」）も、書き間違いで、どの版のことかが分からないので、$null。ただし、始めと終わりに同じ文を
    # 書いた、影響ありの範囲（Rails の「7.0.4.3 から 7.0.4.3 より前」）は、記録を直したときに、始めが失われたもので、「7.0.4.3 より前」
    # とする。この範囲には、Startless を付ける（7.1 の「版と比べる」）。
    param([Parameter(Mandatory = $true)]$Entry)
    $narrow = (Test-CWKey $Entry 'status') -and [string]$Entry['status'] -ceq 'unaffected'
    $from = ''
    if (Test-CWKey $Entry 'version') { $from = ([string]$Entry['version']).Trim() }
    $end = $null
    foreach ($name in @('lessThan', 'lessThanOrEqual')) { if ($null -eq $end -and (Test-CWKey $Entry $name)) { $end = ([string]$Entry[$name]).Trim(); $within = $name -cne 'lessThan' } }
    if ($null -eq $end) {
        $span = $script:CWSoftwareSpanPattern.Match($from)
        if ($span.Success) { $from = $span.Groups[1].Value; $end = $span.Groups[2].Value; $within = $true }
    }
    if ($null -eq $end) {
        if ($from -cmatch '^[<>=]') { return ConvertTo-CWSoftwareConditions $from -Narrow:$narrow }
        if ($script:CWSoftwareAllPattern.IsMatch($from)) { return @{ From = ''; FromIn = $true; To = $null; ToIn = $false } }
        $start = ConvertTo-CWSoftwareSeries $from
        if ($null -ne $start) { return @{ From = $start; FromIn = $true; To = (ConvertTo-CWSoftwareSeries $from -Next); ToIn = $false; Start = $from } }
        $start = ConvertTo-CWSoftwareVersion $from
        if ($null -eq $start) { return $null }
        return @{ From = (ConvertTo-CWSoftwareEdge $from -After:$narrow); FromIn = $true; To = $start; ToIn = $true; Start = $from }
    }
    $start = ''
    if (@('', '0', '*', 'unspecified', 'n/a') -cnotcontains $from) {
        $start = ConvertTo-CWSoftwareSeries $from
        if ($null -eq $start) { $start = ConvertTo-CWSoftwareEdge $from -After:$narrow }
        if ($null -eq $start) { return $null }
    }
    if ($end -ceq '*') { return @{ From = $start; FromIn = $true; To = $null; ToIn = $false; Start = $from } }
    $range = @{ From = $start; FromIn = $true; To = (ConvertTo-CWSoftwareSeries $end -Next); ToIn = $false }
    if ($start) { $range.Start = $from }
    if ($null -eq $range.To) {
        $range.To = ConvertTo-CWSoftwareEdge $end -After:(-not $narrow)
        $range.ToIn = $within
        $range.End = $end
        if (-not $narrow -and -not $within -and $from -ceq $end) { $range.From = ''; $range.Remove('Start'); $range.Startless = $true }
    }
    if ($null -eq $range.To -or (Test-CWSoftwareEmpty $range)) { return $null }
    return $range
}

function Test-CWSoftwareRange {
    # 版（Key。ConvertTo-CWSoftwareVersion の結果）が、範囲に入るか。
    param([Parameter(Mandatory = $true)]$Range, [Parameter(Mandatory = $true)][string]$Key)
    $low = [string]::CompareOrdinal($Key, [string]$Range.From)
    if ($low -lt 0 -or ($low -eq 0 -and -not $Range.FromIn)) { return $false }
    if ($null -eq $Range.To) { return $true }
    $high = [string]::CompareOrdinal($Key, [string]$Range.To)
    return $high -lt 0 -or ($high -eq 0 -and $Range.ToIn)
}

function Get-CWSoftwareParts([string]$Text) {
    # 版の文の、数の並び。版として読めない文（12.3.1+security-01）は、初めにある数の並び。文だけで決まる値なので、使い回す。
    $parts = $null
    if ($script:CWSoftwarePartsOf.TryGetValue($Text, [ref]$parts)) { return , $parts }
    $match = $script:CWSoftwareVersionPattern.Match($Text)
    if ($match.Success) { $numbers = Get-CWSoftwareNumbers $match } else { $numbers = [regex]::Match($Text, '[0-9]+(?:\.[0-9]+)*').Value }
    $parts = $numbers.Split('.')
    $script:CWSoftwarePartsOf[$Text] = $parts
    return , $parts
}

function Get-CWSoftwareShared([string]$One, [string]$Two) {
    # 2つの版で、始めから続けて同じ数が、いくつあるか。27.3.4.11 と 27.3.4.12 は3つ。多いほど、近い系列。
    $mine = Get-CWSoftwareParts $One
    $theirs = Get-CWSoftwareParts $Two
    $count = 0
    while ($count -lt $mine.Length -and $count -lt $theirs.Length -and $mine[$count].TrimStart('0') -ceq $theirs[$count].TrimStart('0')) { $count++ }
    return $count
}

function Test-CWSoftwareSeries([string]$One, [string]$Two) {
    # 2つの版が、同じ系列か。初めの2つの数が同じもの（17.0.17 と 17.0.20.1）。どちらかの数が2つまでなら、初めの数が同じもの。どちらの
    # 数も5つ以上なら（WebLogic Server の 14.1.1.0.0 と 14.1.2.0.0）、初めの3つの数が同じもの。
    $mine = Get-CWSoftwareParts $One
    $theirs = Get-CWSoftwareParts $Two
    $least = [Math]::Min($mine.Length, $theirs.Length)
    $same = 1
    if ($least -ge 5) { $same = 3 } elseif ($least -ge 3) { $same = 2 }
    for ($i = 0; $i -lt $same; $i++) { if ($mine[$i].TrimStart('0') -cne $theirs[$i].TrimStart('0')) { return $false } }
    return $true
}

function Test-CWSoftwareOlder {
    # 版（Text）が、公開元が影響ありと書いた1つの版（Stated）より古い、同じ系列の版か。Oracle の Java のように、サポート中のいちばん
    # 新しい版だけを書く公開元があるため（7.1 の「版と比べる」）。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Stated)
    $key = ConvertTo-CWSoftwareVersion $Stated
    return $null -ne $key -and [string]::CompareOrdinal((ConvertTo-CWSoftwareVersion $Text), $key) -lt 0 -and (Test-CWSoftwareSeries $Text $Stated)
}

function Get-CWSoftwareEnds($Range) {
    # 範囲の終わりを、同じかどうかを比べるための文にする。「3.4.1 より前」も、その試しの版の「3.4.1rc1 より前」も、「3.4.0 まで」と
    # 同じ。終わりが書いてなければ、空の一覧。
    if (-not (Test-CWKey $Range 'End')) { return , [string[]]@() }
    $ends = @([string]$Range.ToIn + $Range.To)
    if (-not $Range.ToIn -and $Range.End -cmatch '^v?((?:[0-9]+\.)+)([0-9]{1,15})(?:-?(?:a|b|rc|alpha|beta)\.?[0-9]*)?$' -and [long]$Matches[2] -gt 0) {
        $ends += [string]$true + (ConvertTo-CWSoftwareVersion ($Matches[1] + [string]([long]$Matches[2] - 1)))
    }
    return , [string[]]$ends
}

function Get-CWSoftwareEnded {
    # 影響ありの範囲のうち、版（Text）と同じ系列の版で終わり、版が、その終わりより後にあるもの。その系列では、もう影響を受けない。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Ranges)
    $key = ConvertTo-CWSoftwareVersion $Text
    $ended = [Collections.Generic.List[object]]::new()
    foreach ($range in $Ranges) {
        if (-not (Test-CWKey $range 'End') -or $null -eq $range.To) { continue }
        $place = [string]::CompareOrdinal([string]$range.To, $key)
        if (($place -lt 0 -or ($place -eq 0 -and -not $range.ToIn)) -and (Test-CWSoftwareSeries $range.End $Text)) { $ended.Add($range) }
    }
    return , $ended.ToArray()
}

function Test-CWSoftwareBetween {
    # 版（Text）の系列が、影響ありの範囲（Ranges）のどこにも書いてなくて、それより古い系列にも、新しい系列にも、影響があると書いてあるか。
    # サポートの終わった系列を、公開元は書かない（ActiveMQ の 6.3 と、CVE-2026-158212 の「5.19.13 より前」「6.4.0 から 6.4.1 より前」。
    # 7.1 の「書いていない系列」）。古い系列のほうが、この版に近ければ、そこで直った後の版（Node.js の 24.24.0。「24.0.0 から
    # 24.22.3 より前」と「26.0.0 から」）なので、数えない。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Ranges)
    $key = ConvertTo-CWSoftwareVersion $Text
    # ほとんどの版は、どの範囲よりも後にある。系列を比べるのは、前にも後にも範囲があるときだけ（1つずつの比べは遅い）。
    $places = @{}
    foreach ($range in $Ranges) { $places[[string]::CompareOrdinal($key, [string]$range.From) -lt 0] = $true }
    if ($places.Count -lt 2) { return $false }
    $before = -1
    $after = -1
    foreach ($range in $Ranges) {
        $later = [string]::CompareOrdinal($key, [string]$range.From) -lt 0
        $place = 'End'
        if ($later -or -not (Test-CWKey $range 'End')) { $place = 'Start' }
        if (-not (Test-CWKey $range $place)) { continue }
        # 数が2つまでの「8.3 から」は、8.3.0 から。この版（8.2.13）と、8.3 系かを見分けるため、数を3つにそろえる。
        $edge = ((Get-CWSoftwareParts $range[$place]) + @('0', '0'))[0..([Math]::Max(3, (Get-CWSoftwareParts $range[$place]).Length) - 1)] -join '.'
        if (Test-CWSoftwareSeries $edge $Text) { return $false }
        $near = Get-CWSoftwareShared $edge $Text
        if ($later) { $after = [Math]::Max($after, $near) } else { $before = [Math]::Max($before, $near) }
    }
    return $before -ge 0 -and $after -ge $before
}

function Select-CWSoftwareNested {
    # 1つの行に、系列ごとの範囲を、どれも始めから書く公開元がある（Redis の「0 から 7.2.16 より前」と「0 から 8.2.9 より前」。7.1 の
    # 「版と比べる」）。版（Text）が入る範囲（Hits）のうち、ほかの系列の版で終わり、同じ行（Ranges）に、この版の系列の直った版がある
    # ものを除いた、残り。直った版より後から始まる範囲は、後から入った別の影響なので、除かない。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][object[]]$Hits, [Parameter(Mandatory = $true)][object[]]$Ranges)
    $fixes = [object[]]@(foreach ($range in (Get-CWSoftwareEnded $Text $Ranges)) { if (-not $range.ToIn) { $range } })
    if ($fixes.Length -eq 0) { return , $Hits }
    $left = [Collections.Generic.List[object]]::new()
    foreach ($hit in $Hits) {
        $fixed = $false
        if ((Test-CWKey $hit 'End') -and -not (Test-CWSoftwareSeries $hit.End $Text)) { foreach ($range in $fixes) { if ([string]::CompareOrdinal([string]$hit.From, [string]$range.To) -lt 0) { $fixed = $true } } }
        if (-not $fixed) { $left.Add($hit) }
    }
    return , $left.ToArray()
}

function Test-CWSoftwareFiner {
    # 片方（Coarse）が、いくつもの系列の影響の範囲を、まとめて書いただけで、もう一方（Fine）が、版（Text）の系列の、直った版を書いて
    # いるか（7.1 の「細かく書いたほう」）。Coarse は、この版が入る影響ありの範囲、Fine は、この版が入らない影響ありの範囲。
    # Coarse のどの範囲も、ほかの系列の版で終わり、Fine にも同じ終わりがあるときだけ。終わりが違えば、細かさの違いではなく、食い違い。
    # Coarse の、始めが失われた範囲（Startless。Node.js の「24.12.0 より前」）は、Fine に、同じ終わりで、この版より後から始まる範囲
    # （24.0.0 から 24.12.0 より前）があれば、その始めを使い、この版は入らないものとする。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][object[]]$Coarse, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Fine)
    # 直った版は、「7.2.11 より前」の終わり。「7.2.10 まで」は、直った版を書いていない。
    $fixed = @(foreach ($range in (Get-CWSoftwareEnded $Text $Fine)) { if (-not $range.ToIn) { $range } }).Count -gt 0
    $key = ConvertTo-CWSoftwareVersion $Text
    $ends = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $later = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($range in $Fine) {
        $same = Get-CWSoftwareEnds $range
        $ends.UnionWith($same)
        if ([string]::CompareOrdinal($key, [string]$range.From) -lt 0) { $later.UnionWith($same) }
    }
    foreach ($range in $Coarse) {
        $same = Get-CWSoftwareEnds $range
        if ((Test-CWKey $range 'Startless') -and $later.Overlaps($same)) { continue }
        if (-not $fixed -or -not $ends.Overlaps($same) -or (Test-CWSoftwareSeries $range.End $Text)) { return $false }
    }
    return $true
}

function Test-CWSoftwareNewest {
    # 版（Text）が、公開元が系列ごとに書いた、影響のあるいちばん新しい版より古いか。Stated は、始めと終わりに同じ版を書いた範囲の、
    # 版の一覧。Node.js は、サポート中の系列ごとに、1つ書く（22.23.3 から 22.23.3 まで）。初めの数が同じものが2つ以上あれば、
    # 版を1つずつ並べたもの（curl）なので、書いてある版だけが影響を受ける（7.1 の「版と比べる」）。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Stated)
    $first = (Get-CWSoftwareNumbers $script:CWSoftwareVersionPattern.Match($Text)).Split('.')[0]
    $same = [Collections.Generic.List[string]]::new()
    foreach ($one in $Stated) {
        $match = $script:CWSoftwareVersionPattern.Match($one)
        if ($match.Success -and (Get-CWSoftwareNumbers $match).Split('.')[0] -ceq $first -and -not $same.Contains($one)) { $same.Add($one) }
    }
    return $same.Count -eq 1 -and [string]::CompareOrdinal((ConvertTo-CWSoftwareVersion $Text), (ConvertTo-CWSoftwareVersion $same[0])) -lt 0
}

function Test-CWSoftwareStarts {
    # 公開元が、影響の始まりの版だけを、範囲を書かずに並べたもの（Stated）で、版（Text）が、そのどれかの後の版か。系列（初めの2つの
    # 数が同じもの）ごとに1つずつ、2つ以上の版が並び、その中に系列の始めの版（12.3.0）があるときだけ、そう読む。Text の系列が
    # 並んでいれば、その版より新しいか。並んでいなければ、並んだ版の間にあるか。Grafana の書き方（7.1 の「版と比べる」）。
    param([Parameter(Mandatory = $true)][string]$Text, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Stated)
    if ($Stated.Length -lt 2) { return $false }
    $key = ConvertTo-CWSoftwareVersion $Text
    $mine = (Get-CWSoftwareNumbers $script:CWSoftwareVersionPattern.Match($Text)).Split('.')
    $later = @{}
    $first = $false
    foreach ($one in $Stated) {
        $match = $script:CWSoftwareVersionPattern.Match($one)
        if (-not $match.Success) { continue }
        $theirs = (Get-CWSoftwareNumbers $match).Split('.')
        if ($theirs.Length -lt 2) { continue }
        $place = $theirs[0] + '.' + $theirs[1]
        if ($later.ContainsKey($place)) { return $false }
        $later[$place] = [string]::CompareOrdinal($key, (ConvertTo-CWSoftwareVersion $one)) -gt 0
        $zero = $true
        for ($i = 2; $i -lt $theirs.Length; $i++) { if ($theirs[$i].Trim('0')) { $zero = $false } }
        if ($zero) { $first = $true }
    }
    if (-not $first -or $later.Count -lt 2) { return $false }
    $own = ''
    if ($mine.Length -ge 2) { $own = $mine[0] + '.' + $mine[1] }
    if ($later.ContainsKey($own)) { return $later[$own] }
    return $later.ContainsValue($true) -and $later.ContainsValue($false)
}

function Test-CWSoftwareOwn {
    # 行の製品が、設定に書いたソフトそのものか。プラグインや、ほかの製品に入っている同じ名前の部品は、版の付け方が違うので、比べない。
    # 製品名、開発元と製品名をつないだもの、製品名の始めにある開発元の名前を除いたもの、のどれかが、名前（Phrases。Get-CWNamePhrases の
    # 結果）のどれかと同じなら、そのもの。後に「Server」や番号だけが続くもの（MongoDB Server、BIND 9）も、同じとする。英字で終わる
    # 名前では、すぐ後の数字を見ない（log4j と log4j2）。
    # 除くのは、空白か「/」で区切られた開発元の名前だけ（Apache Log4j、grafana/grafana）。「-」でつないだ名前（auth0-PHP、
    # rust-openssl）は、全体が1つの、別の製品の名前。
    param([Parameter(Mandatory = $true)]$Row, [Parameter(Mandatory = $true)][string[]]$Phrases)
    $place = $Phrases[0] + "`n" + [string]$Row['Name'] + "`n" + [string]$Row['Item']
    $known = $false
    if ($script:CWSoftwareOwnRows.TryGetValue($place, [ref]$known)) { return $known }
    $script:CWSoftwareOwnRows[$place] = $false
    $cpe = Get-CWCpeNames ([string]$Row['Name'])
    if ($null -ne $cpe) { $vendor = ConvertTo-CWNameWords $cpe.Vendor; $product = ConvertTo-CWNameWords $cpe.Product }
    else { $vendor = ConvertTo-CWNameWords ([string]$Row['Vendor']); $product = ConvertTo-CWNameWords ([string]$Row['Item']) }
    $names = [Collections.Generic.List[string]]::new()
    $names.Add($product)
    $names.Add($vendor + ' ' + $product)
    if ($null -eq $cpe) {
        $parts = ([string]$Row['Item']).Split([char[]]@(' ', '/'), [StringSplitOptions]::RemoveEmptyEntries)
        $makers = $vendor.Split(' ')
        for ($i = 1; $i -lt $parts.Length; $i++) {
            if (@((ConvertTo-CWNameWords $parts[$i - 1]).Split(' ') | Where-Object { $makers -cnotcontains $_ }).Count -gt 0) { break }
            $names.Add((ConvertTo-CWNameWords ($parts[$i..($parts.Length - 1)] -join ' ')))
        }
    }
    foreach ($name in $names) {
        foreach ($phrase in $Phrases) {
            if (-not $name.StartsWith($phrase, [StringComparison]::Ordinal)) { continue }
            $rest = $name.Substring($phrase.Length)
            if ([char]::IsLetter($phrase[$phrase.Length - 1])) { $rest = $rest.TrimStart([char[]]'0123456789') }
            if ($script:CWSoftwareOwnTail.IsMatch($rest)) { $script:CWSoftwareOwnRows[$place] = $true; return $true }
        }
    }
    return $false
}

function Get-CWRowMaker {
    # 行の開発元の名前を、比べるための形にしたもの: そろえて、見ない語を除き、つなぐ（Docker, Inc. は docker）。書いていなければ、空の文字列。
    param([Parameter(Mandatory = $true)]$Row)
    $cpe = Get-CWCpeNames ([string]$Row['Name'])
    if ($null -ne $cpe) { $words = ConvertTo-CWNameWords $cpe.Vendor } else { $words = ConvertTo-CWNameWords ([string]$Row['Vendor']) }
    if ($script:CWMakerNone -ccontains $words) { return '' }
    $own = [string[]]@(foreach ($word in $words.Split(' ')) { if ($script:CWMakerWords -cnotcontains $word) { $word } })
    if ($own.Length -eq 0) { return $words.Replace(' ', '') }
    return $own -join ''
}

function Get-CWSoftwareMakers {
    # 個別に入れたソフトの開発元（7.1 の「ほかの開発元の製品」）。Records は、NVD のすべての CVE を取った回の観測（CVE -> 観測）、Keys は、
    # 設定の名前（そろえたもの）。そのソフトそのものの行がある CVE の、5% 以上で、開発元として書かれている名前と、ソフトの名前そのもの。
    # 返すもの: 設定の名前 -> 開発元の名前の一覧（Get-CWRowMaker の形）。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Records, [Parameter(Mandatory = $true)][string[]]$Keys)
    # 同じ製品の行は、多くの CVE に現れるので、製品ごとにまとめてから見る。CPE の行は、版の前まで（開発元と製品の部分）が同じなら、同じ製品。
    $places = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($id in $Records.Keys) {
        if ($Records[$id]['Rejected'] -eq $true) { continue }
        foreach ($row in $Records[$id]['Rows']) {
            $text = [string]$row['Name']
            if ($text.StartsWith($script:CWCpePrefix, [StringComparison]::OrdinalIgnoreCase)) { $text = $script:CWNvdCpeHead.Match($text).Value }
            else { $text += "`n" + [string]$row['Vendor'] + "`n" + [string]$row['Item'] }
            $place = $null
            if (-not $places.TryGetValue($text, [ref]$place)) {
                $place = [pscustomobject]@{ Row = $row; Words = (Get-CWRowWords $row); Ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal) }
                $places[$text] = $place
            }
            [void]$place.Ids.Add([string]$id)
        }
    }
    $makers = [ordered]@{}
    foreach ($key in $Keys) {
        $phrases = Get-CWNamePhrases $key
        $all = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $counts = @{}
        foreach ($place in $places.Values) {
            $near = $false
            foreach ($phrase in $phrases) { if ($place.Words.Contains($phrase)) { $near = $true; break } }
            if (-not $near -or -not (Test-CWSoftwareOwn -Row $place.Row -Phrases $phrases)) { continue }
            $all.UnionWith($place.Ids)
            $maker = Get-CWRowMaker $place.Row
            if (-not $maker) { continue }
            if (-not $counts.ContainsKey($maker)) { $counts[$maker] = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal) }
            $counts[$maker].UnionWith($place.Ids)
        }
        $names = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
        foreach ($phrase in $phrases) { [void]$names.Add($phrase.Replace(' ', '')) }
        foreach ($maker in $counts.Keys) { if ($counts[$maker].Count -ge $script:CWMakerShare * $all.Count) { [void]$names.Add($maker) } }
        $makers[$key] = [string[]]@($names)
    }
    return $makers
}

function Get-CWRowPackage {
    # 届け出た組織の行の、パッケージの名前。行の名前は、開発元、製品、パッケージの名前を、空白でつないだもの。書いていない行と、CPE の行は、空の文字列。
    param([Parameter(Mandatory = $true)]$Row)
    $name = [string]$Row['Name']
    $head = ([string]$Row['Vendor'] + ' ' + [string]$Row['Item']).Trim()
    if ($name.StartsWith($script:CWCpePrefix, [StringComparison]::OrdinalIgnoreCase) -or $name.Length -le $head.Length) { return '' }
    return $name.Substring($head.Length).Trim()
}

function Test-CWNameIn {
    # 文（Text）に、ソフトの名前（Phrases）のどれかが、語のまとまりとして入っているか。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][string[]]$Phrases)
    $words = ConvertTo-CWNameWords $Text
    foreach ($phrase in $Phrases) { if (Test-CWNamePhrase -Words $words -Phrase $phrase) { return $true } }
    return $false
}

function Test-CWNameHead {
    # 名前（Text）が、ソフトの名前（Phrases）のどれかで始まるか（netty-codec-mqtt と netty）。英字で終わる名前では、すぐ後の数字を見ない。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][string[]]$Phrases)
    $words = ConvertTo-CWNameWords $Text
    foreach ($phrase in $Phrases) {
        if (-not $words.StartsWith($phrase, [StringComparison]::Ordinal)) { continue }
        $rest = $words.Substring($phrase.Length)
        if ([char]::IsLetter($phrase[$phrase.Length - 1])) { $rest = $rest.TrimStart([char[]]'0123456789') }
        if ($rest.Length -eq 0 -or $rest.StartsWith(' ', [StringComparison]::Ordinal)) { return $true }
    }
    return $false
}

function Test-CWSoftwareOther {
    # 名前に当たった NVD の行（Hits のすべて）が、どれも、ほかの開発元の、別の製品の行か（7.1 の「ほかの開発元の製品」）。そのソフトそのものの
    # 行、開発元の分からない行（製品の記載が無く、説明文に当たったものも）、そのソフトの開発元（Makers）の行、パッケージの名前が、その
    # ソフトの名前の行、そのソフトの部品かもしれない行が、1つでもあれば、$false。開発元をまだ決めていない（Makers が空）間も、$false。
    # 部品かもしれない行: 配布元が、自分の製品に入っている、ソフトの部品を、パッケージの名前で書いたもの（Red Hat の netty-codec-mqtt）。
    # 行の開発元は配布元なので、ほかの開発元とは言えない。別の製品（haproxy-rhel9）も、同じ形の名前なので、CVE の説明文（Text）にも、
    # ソフトの名前があるときだけ、そうみなす。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Hits, [Parameter(Mandatory = $true)][string[]]$Phrases, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Makers, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    if ($Hits.Length -eq 0 -or $Makers.Length -eq 0) { return $false }
    $said = Test-CWNameIn $Text $Phrases
    foreach ($row in $Hits) {
        if (Test-CWSoftwareOwn -Row $row -Phrases $Phrases) { return $false }
        $maker = Get-CWRowMaker $row
        if (-not $maker -or $Makers -ccontains $maker) { return $false }
        # Red Hat は、パッケージを redis:6/redis と書く。
        $package = Get-CWRowPackage $row
        $last = $package.Substring($package.LastIndexOf('/') + 1)
        foreach ($part in @($last, $last.Split(':')[0], $package.Split([char[]]'/:')[0])) {
            if ($part -and (Test-CWSoftwareOwn -Row ([ordered]@{ Name = 'パッケージ ' + $part; Item = $part; Vendor = '' }) -Phrases $Phrases)) { return $false }
        }
        if (-not $said -or (Test-CWNameIn ([string]$row['Item']) $Phrases)) { continue }
        foreach ($part in $last.Split(':')) { if (Test-CWNameHead $part $Phrases) { return $false } }
    }
    return $true
}

function Get-CWOtherNames {
    # 定期報告に載せる、ほかの開発元の製品の名前。「製品名（開発元）」の形。届け出た組織が書いたもの。無ければ、NVD の CPE の、製品と開発元の部分。
    # 製品名に、ソフトの名前（Phrases）が入っていなければ、当たったのはパッケージの名前なので、それを書く（eap8-log4j（Red Hat））。
    # Rows は、NVD の記録の行（Select-CWSoftwareRows の Other）。影響なしの行と、Except（そろえた名前）に書いた製品の行は、載せない。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rows, [Parameter(Mandatory = $true)][string[]]$Phrases, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Except)
    $names = [Collections.Generic.List[string]]::new()
    foreach ($isCpe in @($false, $true)) {
        foreach ($row in $Rows) {
            $cpe = Get-CWCpeNames ([string]$row['Name'])
            if (($null -ne $cpe) -ne $isCpe -or [string]$row['Status'] -ceq 'NotAffected') { continue }
            $name = [string]$row['Item']
            if ($name -and $Except -ccontains (ConvertTo-CWNameWords $name)) { continue }
            $maker = [string]$row['Vendor']
            if ($isCpe) { $name = $name.Replace('\', '').Replace('_', ' '); $maker = $cpe.Vendor.Replace('\', '').Replace('_', ' ') }
            else {
                $package = Get-CWRowPackage $row
                if ($package -and -not (Test-CWNameIn $name $Phrases)) { $name = $package }
            }
            if ($name) { $name += '（' + $maker + '）' } else { $name = $maker }
            if (-not $names.Contains($name)) { $names.Add($name) }
        }
        if ($names.Count -gt 0) { break }
    }
    return , $names.ToArray()
}

function Get-CWSoftwareRowState {
    # そのソフトの行に、版（Text）が当たるか。@{ State = In（影響あり）、Out（影響なし）、Unsure（決められない）、None（版を書いていない）;
    # Named = 届け出た組織が、この版を、影響なしの項目に書いているか（名指し。途中で直ったと書いただけの changes は、含めない）;
    # Older = 影響ありとしたのは、同じ系列の新しい版が影響ありだからか; Near = そのときの、新しい版とこの版で、始めから同じ数がいくつあるか;
    # Ranges = 影響ありの範囲のうち、この版が入るもの。範囲で書いていないものと、途中で状態が変わるものは、中身の無い @{}。この版について
    # 読めない項目があれば $null; Written = 影響ありの範囲のうち、この版がもう影響を受けない系列を探すのに使うもの（届け出た組織の行は、
    # すべて。CPE の行は、この版が入らないときだけ）; Silent = 影響なしとしたのは、どの項目にも当たらないからだけか; Doubt = 届け出た組織が、この版を、
    # 影響するかは不明（unknown）と書いているか }。
    param([Parameter(Mandatory = $true)]$Row, [Parameter(Mandatory = $true)][string]$Text)
    $name = [string]$Row['Name']
    $key = ConvertTo-CWSoftwareVersion $Text
    # 修正の番号の付いた版（BIND の 9.9.8-P4、OpenSSH の 9.8p1）なら、番号を除いた版。範囲が、その版で終わり（まで）、番号が書いてないときに使う。
    $plain = ''
    if ($Text -match '^(.*[0-9])-?s?p[0-9]+$') { $plain = ConvertTo-CWSoftwareVersion $Matches[1] }
    if ($name.StartsWith($script:CWCpePrefix, [StringComparison]::OrdinalIgnoreCase)) {
        $place = $Text + "`n" + $name + "`n" + [string]$Row['Scope']
        $state = $null
        if ($script:CWSoftwareCpeStates.TryGetValue($place, [ref]$state)) { return $state }
        # NVD の CPE: 範囲があれば、範囲。無ければ、CPE にある版。「*」は、すべての版。「-」は、版が分からない。
        $parts = @(foreach ($part in (Split-CWCpe $name)) { $part.Replace('\', '') })
        $state = @{ State = 'In'; Named = $false; Older = $false; Near = 0; Ranges = [object[]]@(@{}); Written = [object[]]@(); Silent = $false; Doubt = $false }
        $scope = [string]$Row['Scope']
        if ($scope -or $parts[5] -cne '*') {
            $stated = ''
            $series = $null
            if (-not $scope) {
                # CPE の版の欄に、範囲は書かない。Tomcat の 9.0.35-3.39.1 は、9.0.35 を詰め直したパッケージの番号で、3.39.1 までではない。
                $stated = $script:CWSoftwareSpanPattern.Replace($parts[5], '$1')
                # 修正の番号を、patch1 や patch_1 と書いた CPE（sudo、Zimbra）もある。p1 と同じ。
                if (@('*', '-') -cnotcontains $parts[6]) { $stated += '-' + ($parts[6] -creplace '^patch_?(?=[0-9])', 'p') }
            }
            if ($script:CWJavaCpeProducts -ccontains $parts[4]) {
                # Java の範囲は、終わりの版の更新の番号が、CPE の次の欄にある（1.6.0 の update19 まで）。
                if ($scope -and $parts[6] -cmatch '^(?:update_?)?[0-9]') { $scope += '-' + $parts[6] }
                $scope = $script:CWJavaCpeUpdate.Replace($script:CWJavaCpeNumbers.Replace($scope, '1.$1.0'), '.$1')
                $stated = $script:CWJavaCpeUpdate.Replace($script:CWJavaCpeNumbers.Replace($stated, '1.$1.0'), '.$1')
            }
            if ($scope) { $range = ConvertTo-CWSoftwareConditions $scope }
            else {
                $range = ConvertTo-CWSoftwareRange @{ version = $stated; status = 'affected' }
                if ($null -eq $range) {
                    # 次の欄の字が読めないとき（ImageMagick の 7.0.8-50 の q16、vCenter Server の 7.0 の update1）は、版の欄だけで比べる。
                    $stated = $parts[5]
                    if ($script:CWJavaCpeProducts -ccontains $parts[4]) { $stated = $script:CWJavaCpeNumbers.Replace($stated, '1.$1.0') }
                    $range = ConvertTo-CWSoftwareRange @{ version = $stated; status = 'affected' }
                    $series = ConvertTo-CWSoftwareRange @{ version = $stated + '.*'; status = 'affected' }
                }
            }
            if ($null -eq $range) { $state.State = 'Unsure'; $state.Ranges = $null }
            # CPE では、修正の番号を、版の次の欄に書く。範囲は、版の欄だけを比べるので、「9.9.8 まで」は、9.9.8-P4 を含む。次の欄が「*」の版も、同じ。
            elseif ((Test-CWSoftwareRange $range $key) -or ($plain -and ($scope -or $parts[6] -ceq '*') -and $range.ToIn -and [string]$range.To -ceq $plain)) { $state.Ranges = [object[]]@($range) }
            elseif (Test-CWSoftwareOlder $Text $stated) { $state.Older = $true; $state.Near = Get-CWSoftwareShared $Text $stated }
            elseif ($null -ne $series -and (Test-CWSoftwareRange $series $key)) { $state.State = 'Unsure'; $state.Ranges = $null }   # 7.0 の update3 は、7.0.3 のこと
            else { $state.State = 'Out'; $state.Silent = $true; $state.Ranges = [object[]]@(); $state.Written = [object[]]@($range) }
        }
        $script:CWSoftwareCpeStates[$place] = $state
        return $state
    }
    # 届け出た組織の記載: 当たる項目の状態。どの項目にも当たらなければ、既定の状態（defaultStatus。無ければ、不明）。
    $found = [Collections.Generic.List[string]]::new()
    $listed = $false
    $older = $false
    $near = 0
    $newest = [Collections.Generic.List[string]]::new()
    $single = [Collections.Generic.List[string]]::new()
    $entries = Get-CWItems $Row['Versions']
    $commits = 0
    $named = $false
    $doubt = $false
    $ranges = [Collections.Generic.List[object]]::new()
    $hits = [Collections.Generic.List[object]]::new()
    $from = ''
    for ($i = 0; $i -lt $entries.Length; $i++) {
        $entry = $entries[$i]
        # 古い形から直した記録は、1つの範囲（9.17.0 から 9.17.4 より前）を、「9.17.0 から」と「9.17.4 より前」の、続く2つの項目に書く。
        if ([string]$entry['lessThan'] -ceq 'unspecified' -and $i + 1 -lt $entries.Length -and [string]$entries[$i + 1]['version'] -ceq 'unspecified' -and [string]$entries[$i + 1]['status'] -ceq [string]$entry['status']) { $from = [string]$entry['version']; continue }
        if ($from) {
            $joined = @{ version = $from }
            foreach ($item in $entry.Keys) { if ([string]$item -cne 'version') { $joined[[string]$item] = $entry[$item] } }
            $entry = $joined
            $from = ''
        }
        $status = [string]$entry['status']
        if ($status -ceq 'affected') { $listed = $true }
        $range = ConvertTo-CWSoftwareRange $entry
        $changes = Get-CWItems $entry['changes']
        # コミットの番号（40桁の16進数）で書いた項目は、版ではない（Erlang/OTP、curl）。版で書いた項目と行だけで決める。
        if ($null -eq $range -and ([string]$entry['version'] + ' ' + [string]$entry['lessThan'] + ' ' + [string]$entry['lessThanOrEqual']) -cmatch '(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])') { $commits++; continue }
        if ($null -eq $range) { if ($status -cne 'unaffected' -or $changes.Length -gt 0) { $found.Add('unknown') }; continue }
        if ($status -ceq 'affected') {
            # 途中で状態が変わる範囲（changes）の終わりは、その系列の直った版とは限らない。
            if ($changes.Length -gt 0) { $range.Remove('End') }
            $ranges.Add($range)
        }
        if (-not (Test-CWSoftwareRange $range $key)) {
            # 「2.3.0」とだけ書いた記載が、2.3.0p15 を含むかは、公開元によって違う（Checkmk では含み、Adobe Commerce では含まない）。
            if ($plain -and $status -ceq 'affected' -and $range.ToIn -and [string]$range.To -ceq $plain) { $found.Add('unknown'); continue }
            if ($status -cne 'affected' -or (Test-CWKey $entry 'lessThan')) { continue }
            $stated = ([string]$entry['version']).Trim()
            if (-not (Test-CWKey $entry 'lessThanOrEqual')) { $single.Add($stated); if (Test-CWSoftwareOlder $Text $stated) { $older = $true } }
            elseif ($stated -and $stated -ceq ([string]$entry['lessThanOrEqual']).Trim()) { $newest.Add($stated) }
            else { continue }
            $near = [Math]::Max($near, (Get-CWSoftwareShared $Text $stated))
            continue
        }
        # 範囲の途中で、状態が変わるもの（changes）。この版までの変化のうち、いちばん後のもの（Last）を使う。並びは、版の順とは限らない。
        $last = @{ Key = ''; Text = '' }
        $next = @{ Key = ''; Text = ''; Status = 'unaffected' }
        foreach ($change in $changes) {
            $at = ConvertTo-CWSoftwareEdge ([string]$change['at']) -After:([string]$change['status'] -ceq 'unaffected')
            if ($null -eq $at) { $status = 'unknown'; break }
            if ([string]::CompareOrdinal($key, $at) -lt 0) { if (-not $next.Key -or [string]::CompareOrdinal($at, $next.Key) -lt 0) { $next = @{ Key = $at; Text = [string]$change['at']; Status = [string]$change['status'] } } }
            elseif ([string]::CompareOrdinal($at, $last.Key) -ge 0) { $last = @{ Key = $at; Text = [string]$change['at'] }; $status = [string]$change['status'] }
        }
        # 系列ごとの修正版を、続けて並べる公開元がある（Erlang/OTP の 26.2.5.21、27.3.4.12、28.5.0.1。Vault）。前の修正版（Last）より、次の
        # 修正版に近い系列なら、まだ直っていない。範囲の終わりの版も、直った版の1つ。
        if ($last.Key -and $status -ceq 'unaffected' -and $next.Status -ceq 'unaffected') {
            if (-not $next.Key) { foreach ($field in @('lessThan', 'lessThanOrEqual')) { if (Test-CWKey $entry $field) { $next.Text = [string]$entry[$field] } } }
            if ($next.Text -cnotmatch '\*' -and $next.Text -cmatch '[0-9]' -and (Get-CWSoftwareShared $Text $next.Text) -ge (Get-CWSoftwareShared $Text $last.Text)) { $status = [string]$entry['status'] }
        }
        $found.Add($status)
        if ($status -ceq 'unaffected' -and [string]$entry['status'] -ceq 'unaffected') { $named = $true }
        if ($status -ceq 'unknown' -and [string]$entry['status'] -ceq 'unknown') { $doubt = $true }
        if ($status -ceq 'affected') { if ($changes.Length -eq 0) { $hits.Add($range) } else { $hits.Add(@{}) } }
    }
    $default = [string]$Row['Default']
    $state = @{ State = 'Unsure'; Named = $false; Older = $false; Near = $near; Ranges = [object[]]@(); Written = $ranges.ToArray(); Silent = $false; Doubt = $doubt }
    # 系列ごとの範囲を、どれも始めから書いた行で、この版の系列の直った版が書いてあるときは、影響ありと数えない。
    $inside = $hits.ToArray()
    if ($hits.Count -gt 0 -and $ranges.Count -gt $hits.Count -and -not $found.Contains('unknown')) { $inside = Select-CWSoftwareNested -Text $Text -Hits $inside -Ranges $state.Written }
    if ($commits -gt 0 -and $commits -eq $entries.Length) { $state.State = 'None' }
    elseif ($inside.Length -gt 0) { $state.State = 'In'; $state.Ranges = $inside }
    elseif ($hits.Count -gt 0) { $state.State = 'Out'; $state.Named = $named }
    elseif (-not $found.Contains('unaffected') -and (($older -and $default -cne 'unaffected') -or ($newest.Count -gt 0 -and (Test-CWSoftwareNewest $Text $newest.ToArray())))) { $state.State = 'In'; $state.Older = $true; $state.Ranges = [object[]]@(@{}) }
    elseif (@($found | Where-Object { $_ -cne 'unaffected' }).Count -gt 0) { $state.Ranges = $null }
    elseif ($found.Count -gt 0) { $state.State = 'Out'; $state.Named = $named }
    elseif ($default -ceq 'unaffected' -and -not (Test-CWSoftwareStarts $Text $single.ToArray())) { $state.State = 'Out'; $state.Silent = $true }
    # 影響ありの範囲も書いてあるのに、既定も「影響あり」なのは、書き間違いのことが多い（15章の実験 AW）。
    elseif ($default -ceq 'affected' -and -not $listed) { $state.State = 'In'; $state.Ranges = [object[]]@(@{}) }
    return $state
}

function Get-CWSoftwareState {
    # 1つの CVE で、ソフト（Phrases。Get-CWNamePhrases の結果）の1つの版（Text）が影響を受けるか（7.1 の「版と比べる」）。Rows は、NVD の行のうち、名前に当たるもの。
    # 比べるのは、そのソフトそのものの行だけ。届け出た組織の行と、NVD の CPE の行のどれかが、影響ありなら、影響あり。ただし、
    # 届け出た組織が、この版を影響なしと名指ししていて、ほかに影響ありとも書いていなければ、影響なし。片方が、いくつもの系列を
    # まとめて書いただけで、もう一方が、この版の系列の、直った版を書いていても、影響なし（Redis、RabbitMQ）。同じ系列の新しい版だけが
    # 影響ありなら（Older）、届け出た組織の行が、すべて影響なしのときのほかは、影響あり。
    # 影響なしにするのは、どちらかの行が、すべて影響なしのときだけ。ただし、どの範囲にも入らないだけで、この版の系列が、どちらの記載にも
    # 無いとき（Test-CWSoftwareBetween）と、届け出た組織が、この版を「不明」と書いているときは、影響なしの根拠にしない。ほかは、決められない。
    # 返すもの: @{ State = In、Out、Unsure; Rows = In なら、影響ありの行の番号。Unsure なら、そのソフトそのもので影響なしの行を除いた、残りの番号
    # （影響なしの根拠にしなかった行は、残す） }。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Rows, [Parameter(Mandatory = $true)][string[]]$Phrases, [Parameter(Mandatory = $true)][string]$Text)
    $in = [Collections.Generic.List[int]]::new()
    $older = [Collections.Generic.List[int]]::new()
    $rest = [Collections.Generic.List[int]]::new()
    $count = @{ Nvd = 0; Reporter = 0 }
    $out = @{ Nvd = 0; Reporter = 0 }
    # 影響ありの範囲: この版が入るもの（inside）と、書いてあるもの（written）。読めない行（unread）があれば、細かく書いたほうには数えない。
    # sides は、Older の行が、どちらの記載か。nears は、その行の Near。
    $sides = @{}
    $nears = @{}
    $inside = @{ Nvd = [Collections.Generic.List[object]]::new(); Reporter = [Collections.Generic.List[object]]::new() }
    $written = @{ Nvd = [Collections.Generic.List[object]]::new(); Reporter = [Collections.Generic.List[object]]::new() }
    $unread = @{ Nvd = $false; Reporter = $false }
    $silent = @{ Nvd = [Collections.Generic.List[int]]::new(); Reporter = [Collections.Generic.List[int]]::new() }
    $named = $false
    $stated = $false
    $doubt = $false
    for ($i = 0; $i -lt $Rows.Length; $i++) {
        if (-not (Test-CWSoftwareOwn $Rows[$i] $Phrases)) { if ([string]$Rows[$i]['Status'] -cne 'NotAffected') { $rest.Add($i) }; continue }
        $side = 'Reporter'
        if (([string]$Rows[$i]['Name']).StartsWith($script:CWCpePrefix, [StringComparison]::OrdinalIgnoreCase)) { $side = 'Nvd' }
        $state = Get-CWSoftwareRowState $Rows[$i] $Text
        if ($state.State -ceq 'None') { $rest.Add($i); continue }
        $count[$side]++
        if ($state.Doubt) { $doubt = $true }
        $written[$side].AddRange($state.Written)
        if ($null -eq $state.Ranges) { $unread[$side] = $true } elseif (-not $state.Older) { $inside[$side].AddRange($state.Ranges) }
        if ($state.State -ceq 'Out') { $out[$side]++; if ($state.Silent) { $silent[$side].Add($i) }; if ($state.Named) { $named = $true }; continue }
        $rest.Add($i)
        if ($state.State -ceq 'In' -and $state.Older) { $older.Add($i); $sides[$i] = $side; $nears[$i] = $state.Near }
        elseif ($state.State -ceq 'In') { $in.Add($i); if ($side -ceq 'Reporter') { $stated = $true } }
    }
    # 新しい版だけを書いた行でも、同じ側に、この版の系列の影響の終わりが書いてあって、この版が、その後なら、影響なし（MariaDB の 10.6.9。
    # 「10.6.8 より前」と「10.9」）。書いてある新しい版のほうが、この版に近いか、同じ近さなら、影響ありのまま（BIND の 9.10.4。
    # 「9.10.3 まで」と「9.10.4-P2」。9.10.4 だけが、一覧から抜けている）。
    foreach ($i in $older.ToArray()) {
        $side = $sides[$i]
        $ended = $false
        foreach ($range in (Get-CWSoftwareEnded $Text $written[$side].ToArray())) { if ((Get-CWSoftwareShared $Text $range.End) -gt $nears[$i]) { $ended = $true } }
        if ($ended) { [void]$older.Remove($i); [void]$rest.Remove($i); $out[$side]++ } else { $inside[$side].Add(@{}) }
    }
    $result = 'Unsure'
    if ($in.Count -gt 0 -and ($stated -or -not $named)) { $result = 'In' }
    elseif ($named -and -not $stated) { $result = 'Out' }
    elseif ($older.Count -gt 0 -and ($count.Reporter -eq 0 -or $out.Reporter -lt $count.Reporter)) { $in = $older; $result = 'In' }
    else {
        foreach ($side in @('Nvd', 'Reporter')) {
            if ($count[$side] -eq 0 -or $out[$side] -lt $count[$side]) { continue }
            if ($silent[$side].Count -lt $count[$side] -or -not ($doubt -or (Test-CWSoftwareBetween -Text $Text -Ranges ($written.Nvd.ToArray() + $written.Reporter.ToArray())))) { $result = 'Out' } else { $rest.AddRange($silent[$side]) }
        }
    }
    if ($result -ceq 'In') {
        foreach ($pair in @(@('Nvd', 'Reporter'), @('Reporter', 'Nvd'))) {
            $fine, $coarse = $pair
            if ($unread[$fine] -or $inside[$fine].Count -gt 0 -or -not (Test-CWSoftwareFiner -Text $Text -Coarse $inside[$coarse].ToArray() -Fine $written[$fine].ToArray())) { continue }
            $result = 'Out'
            if (Test-CWSoftwareBetween -Text $Text -Ranges $written[$fine].ToArray()) { $result = 'Unsure' }
        }
    }
    if ($result -ceq 'In') { return @{ State = 'In'; Rows = $in.ToArray() } }
    if ($result -ceq 'Out') { return @{ State = 'Out'; Rows = [int[]]@() } }
    $rest.Sort()
    return @{ State = 'Unsure'; Rows = $rest.ToArray() }
}

function Select-CWSoftwareRows {
    # 個別に入れたソフト（Target。判定の範囲の1つ）の、名前に当たる行のうち、知らせるもの（7.1）。Sources は、取得元 -> 観測。
    # Kev は、悪用を確認済みか。最近のものは、NVD の記録が Target の Since 以後に変更されたものと、悪用を確認済みのもの。
    #   版（Target の Versions）を書いていない: 最近のものだけ
    #   版を書いた: どれかの版に影響するもの。どの版にも影響しないものは、除く。決められないものは、最近のものだけ
    # 版は @{ Text; Also } の形で、Also（入れ替える前の版）があれば、そのどれかと状態が同じときだけ数える（版を変えた回の、前からの範囲。5.5）。
    # 返すもの: @{ Rows = 取得元 -> 行の一覧。版と比べた行は写しで、Label（名前と版）か、Unsure（影響するかを確かめられない）を持つ; Other = 名前に
    # 当たった NVD の行が、どれも、ほかの開発元の製品のもの（Test-CWSoftwareOther）なら、その行。違えば空。悪用を確認済みのものでは、いつも空 }。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Sources, [Parameter(Mandatory = $true)]$Target, [bool]$Kev)
    $hits = [ordered]@{}
    $modified = ''
    foreach ($source in @('NVD', 'CISAKEV')) {
        if ($Target.See -cnotcontains $source -or -not (Test-CWKey $Sources $source)) { continue }
        $content = $Sources[$source]['Content']
        # NVD が CVE を取り下げた: NVD 自身の根拠は数えない（5.3）。
        if ($content['Rejected'] -eq $true) { continue }
        # 製品の記載が無い NVD の記録は、説明文に当てる。
        $text = ''
        if ($source -ceq 'NVD') { $text = [string]$content['Description']; $modified = [string]$content['Modified'] }
        $rows = Get-CWNamedRows -Rows $content['Rows'] -Description $text -Phrases $Target.Phrases
        if ($rows.Length -gt 0) { $hits[$source] = $rows }
    }
    if ($hits.Count -eq 0) { return @{ Rows = $hits; Other = [object[]]@() } }
    $recent = $Kev -or (Test-CWSoftwareRecent $modified ([string]$Target.Since))
    $own = [object[]]@()
    if ($hits.Contains('NVD')) { $own = $hits['NVD'] }
    $other = [object[]]@()
    if ($recent -and -not $Kev -and $own.Length -gt 0 -and (Test-CWSoftwareOther -Hits $own -Phrases $Target.Phrases -Makers $Target.Makers -Text ([string]$Sources['NVD']['Content']['Description']))) { $other = $own }
    if ($Target.Versions.Length -eq 0) { if (-not $recent) { $hits = [ordered]@{} }; return @{ Rows = $hits; Other = $other } }
    $found = [ordered]@{}
    $add = {
        param([string]$From, $Row, [string]$Label)
        $copy = [ordered]@{}
        foreach ($name in $Row.Keys) { $copy[[string]$name] = $Row[$name] }
        if ($Label) { $copy['Label'] = $Label } else { $copy['Unsure'] = $true }
        if (-not $found.Contains($From)) { $found[$From] = [Collections.Generic.List[object]]::new() }
        $found[$From].Add($copy)
    }
    $open = $false
    foreach ($version in $Target.Versions) {
        $state = Get-CWSoftwareState -Rows $own -Phrases $Target.Phrases -Text ([string]$version.Text)
        $same = @($version.Also).Count -eq 0
        foreach ($text in $version.Also) { if ((Get-CWSoftwareState -Rows $own -Phrases $Target.Phrases -Text ([string]$text)).State -ceq $state.State) { $same = $true } }
        if (-not $same -or $state.State -ceq 'Out') { continue }
        $label = ''
        if ($state.State -ceq 'In') { $label = [string]$Target.Name + ' ' + [string]$version.Text }
        elseif ($open -or -not $recent) { continue }
        else { $open = $true }
        foreach ($i in $state.Rows) { & $add 'NVD' $own[$i] $label }
        if ($hits.Contains('CISAKEV')) { foreach ($row in $hits['CISAKEV']) { & $add 'CISAKEV' $row $label } }
    }
    foreach ($source in @($found.Keys)) { $found[$source] = $found[$source].ToArray() }
    return @{ Rows = $found; Other = $other }
}

function Test-CWSoftwareRecent {
    # NVD の記録の変更日（Modified。オフセットの無い UTC）が、Since（最近のものの始め）以後か。どちらかが無ければ、最近のものとしない。
    param([AllowNull()][AllowEmptyString()][string]$Modified, [AllowNull()][AllowEmptyString()][string]$Since)
    if (-not $Modified -or -not $Since) { return $false }
    $times = [DateTimeOffset[]]@(foreach ($text in @($Modified, $Since)) { [DateTimeOffset]::Parse($text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal) })
    return $times[0] -ge $times[1]
}
