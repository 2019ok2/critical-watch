# Red Hat のファイル（docs/design.md 7.1 の「Red Hat のファイル」）: Red Hat が扱うすべての CVE を
# 載せた、1つのファイルを読む。
# 取得する URL: https://security.access.redhat.com/data/meta/v1/cvemap.xml
# 応答は、gzip で圧縮されたまま受け取り、解きながら読む。解くと約 500 MB あり、1つの文字列には
# しないため。読むのは、監視製品（7.3 の基本の製品のうち、Red Hat を使う RHEL 8）の行がある CVE
# だけ。RHEL 8 の行は、行の名前が「Red Hat Enterprise Linux 8」で始まる行。ただし、延長サポートの行
# （8.8 など、小さい版の番号が続くもの）は、ほかの製品の行として読まない（5.1）。行の名前は、製品名
# （ProductName）。製品名が無いか空の行は、行の CPE を名前にする（2026-12-12 のファイルに、
# 製品名が空の行が4つあった）。CPE を名前にした行は、CPE が RHEL 8 のものなら、RHEL 8 の行。
# 製品名が欠けただけの RHEL 8 の行を、読み落とさないため。
#   監視製品の行に、影響ありか調査中のものがある -> 観測（Records）。行は、監視製品の行のすべて
#   監視製品の行が、影響なしだけ                 -> ID だけ（Cleared）
#   監視製品の行が無い                           -> 書かない
# Red Hat が行に評価（impact）を付けていれば、行の Level に入れる。判定は、その行の製品について
# の評価として使う（5.1）。付いていない行には、Level を作らない。
# 影響なしでない行には、修正版の有無（Fix。Fixed、Pending、NoPlan）を入れる（7.1 の「修正版の有無と回避策」）。
# 観測には、回避策（Mitigation）の文があれば加える。
# 行の Item は、設定の Except と比べる名前（パッケージ名。版は入れない。7.1 の「除くときの名前」）。
# ファイルの外側（gzip、XML、いちばん外の cvemap、CVE の項目が1つも無い）が想定と違えば、例外を
# 投げる。途中まで読めた分は返さない。CVE の項目が想定と違えば、その CVE を読めない記録
# （Unread）にして、ほかの CVE を読み進める。
# XML の要素の値は、メソッド（get_InnerText など）で読む。PowerShell は、子の要素や属性と同じ
# 名前のプロパティを、その子や属性の値に置き換えるため（Vulnerability の name など）。
# src/Observations.ps1、src/Cvss4.ps1 が要る。

$script:CWRedHatCveMapUrl = 'https://security.access.redhat.com/data/meta/v1/cvemap.xml'
# RHEL 8 の行の名前の始まり。
$script:CWRedHatCveMapProduct = 'Red Hat Enterprise Linux 8'
# 製品名が無く、CPE を名前にした行が、RHEL 8 の行かを決める形。enterprise_linux:8 と、延長サポート
# などの rhel_eus:8.8 の形。
$script:CWRedHatCveMapCpe = [regex]::new('^cpe:/[ao]:redhat:(enterprise_linux|rhel_[a-z0-9_]+):8([.:]|$)', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# 修正版の行の Package から、パッケージ名を取り出す形。「名前-エポック:版-リリース」と、モジュールの
# 「名前:ストリーム-版」。
$script:CWRedHatCveMapPackage = [regex]::new('^(.+)-[0-9]+:[^:/]+$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWRedHatCveMapModule = [regex]::new('^([^:/]+:[^:/-]+)-', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# パッケージの状態の行の PackageName が、モジュールの中のパッケージ（「名前:ストリーム/パッケージ」）のときの形。
$script:CWRedHatCveMapModulePackage = [regex]::new('^([^:/]+:[^:/]+)/', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# パッケージの状態の行の FixState を、判定が知っている関係の語に当てる（7.1 の表）。
$script:CWRedHatCveMapFixStates = @{
    'Affected' = 'Affected'; 'Will not fix' = 'Affected'; 'Fix deferred' = 'Affected'; 'Out of support scope' = 'Affected'
    'Under investigation' = 'UnderInvestigation'; 'New' = 'UnderInvestigation'; 'Not affected' = 'NotAffected'
}
# 直す予定なしと、サポート対象外の FixState。知らない語を含むほかの語は、修正待ちにする（5.1）。
$script:CWRedHatCveMapNoPlan = @('Will not fix', 'Out of support scope')
# 延長サポートの行の名前。製品名では「Red Hat Enterprise Linux 8.8 Extended Update Support」の形。CPE を
# 名前にした行では、enterprise_linux:8 でないもの（rhel_eus:8.8 など）と、小さい版の番号が続くもの。その契約の
# 無いサーバーには当てはまらないので、修正版も、評価も、判定に使わない（5.1）。
$script:CWRedHatCveMapExtended = [regex]::new('^Red Hat Enterprise Linux 8\.|^cpe:/[ao]:redhat:(?!enterprise_linux:8(:|$))', [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
# 関係の語そのものを言う FixState。これ以外は、行の範囲に原文を添える。
$script:CWRedHatCveMapPlainFixStates = @('Affected', 'Under investigation', 'Not affected')
# Red Hat の評価の語（ThreatSeverity と、行の impact）。これ以外の語は、読めない記録にする。
# Critical に当たる新しい語を、重大でないとして読み落とさないため。
$script:CWRedHatCveMapLevels = @{ critical = 'Critical'; important = 'Important'; moderate = 'Moderate'; low = 'Low' }
# スコアの欄。要素、基本スコア、ベクトル、ベクトルが版を書いていないときの版。
$script:CWRedHatCveMapScores = @(
    @{ Element = 'CVSS3'; Score = 'CVSS3BaseScore'; Vector = 'CVSS3ScoringVector'; Version = '3' }
    @{ Element = 'CVSS'; Score = 'CVSSBaseScore'; Vector = 'CVSSScoringVector'; Version = '2.0' }
    @{ Element = 'CVSS4'; Score = 'CVSS4BaseScore'; Vector = 'CVSS4ScoringVector'; Version = '4.0' }
)
# ファイルが作られた時刻（cvemap の updated）の形。時差の記載が無ければ、UTC として読む。
$script:CWRedHatCveMapTimeFormats = [string[]]@('yyyy-MM-ddTHH:mm:ssK', 'yyyy-MM-ddTHH:mm:ss.FFFFFFFK')

function ConvertTo-CWRedHatCveMapTime {
    # cvemap の updated を、UTC の ISO の時刻にする。無いか、読めなければ $null。調査が、取得元の
    # 警告として知らせる（7.1）。
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text) { return $null }
    $time = [DateTimeOffset]::MinValue
    $read = [DateTimeOffset]::TryParseExact($Text.Trim(), $script:CWRedHatCveMapTimeFormats, $script:CWObservationInvariant, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$time)
    if (-not $read) { return $null }
    return $time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $script:CWObservationInvariant)
}

function Get-CWRedHatCveMapText {
    # Parent の、Name という子の要素の文。前後の空白は除く。要素が無いか、文が空なら $null。
    param($Parent, [string]$Name)
    $child = $Parent[$Name]
    if ($null -eq $child) { return $null }
    $text = $child.get_InnerText().Trim()
    if ($text.Length -eq 0) { return $null }
    return $text
}

function Get-CWRedHatCveMapItem {
    # 行の、除くときの名前（7.1）。修正版の行（Fixed）は、Package の名前の部分。モジュールは、
    # ストリームまで。パッケージの状態の行は、PackageName。モジュールの中のパッケージは、「/」の
    # 手前まで。どの形でもなければ、書かれたまま。空なら $null。
    param([AllowNull()][AllowEmptyString()][string]$Text, [bool]$Fixed)
    if (-not $Text) { return $null }
    if ($Fixed) {
        $match = $script:CWRedHatCveMapPackage.Match($Text)
        if ($match.Success) { return $match.Groups[1].Value }
        $match = $script:CWRedHatCveMapModule.Match($Text)
        if ($match.Success) { return $match.Groups[1].Value }
        return $Text
    }
    $match = $script:CWRedHatCveMapModulePackage.Match($Text)
    if ($match.Success) { return $match.Groups[1].Value }
    return $Text
}

function ConvertTo-CWRedHatCveMapObservation {
    # 監視製品の行（Rows）に、影響ありか調査中のものがある CVE の観測。評価、スコア、公開日、
    # 説明は、欄が無ければ記載なしにする（判定は、前に記載されたものを保つ。5.2）。行は、
    # いつも記載あり。
    param($Element, [string]$Where, $Rows)
    $observation = New-CWObservation
    $observation.Published = Get-CWRedHatCveMapText $Element 'PublicDate'
    $description = Get-CWRedHatCveMapText $Element 'Bugzilla'
    if ($null -eq $description) { $description = Get-CWRedHatCveMapText $Element 'Details' }
    $observation.Description = $description
    $severity = Get-CWRedHatCveMapText $Element 'ThreatSeverity'
    if ($null -eq $severity) { $observation.Ratings = $null }
    else {
        $word = $severity.ToLowerInvariant()
        if (-not $script:CWRedHatCveMapLevels.ContainsKey($word)) { throw ($Where + ': 評価（ThreatSeverity）が、決まった語ではありません: ' + $severity) }
        $observation.Ratings = @([ordered]@{ Rater = 'Red Hat'; Level = $script:CWRedHatCveMapLevels[$word] })
    }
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
    if ($scored) { $observation.Scores = $scores.ToArray() } else { $observation.Scores = $null }
    $observation.Rows = $Rows.ToArray()
    $mitigation = Get-CWRedHatCveMapText $Element 'Mitigation'
    if ($null -ne $mitigation) { $observation['Mitigation'] = $mitigation }
    return $observation
}

function ConvertFrom-CWRedHatCveMap {
    # Stream は、gzip で圧縮されたままの応答。
    # @{ Updated = ファイルが作られた時刻（UTC の ISO の時刻。読めなければ $null）;
    #    Total = ファイルにあった CVE の項目の数; Records = CVE -> 観測;
    #    Cleared = 監視製品の行が影響なしだけだった CVE の ID; Unread = 読めない記録 }
    param([Parameter(Mandatory = $true)][IO.Stream]$Stream)
    # 行の名前ごとに、監視製品の行かを覚える。行は約110万あり、名前の種類はずっと少ない。
    $targets = [Collections.Generic.Dictionary[string, bool]]::new([StringComparer]::Ordinal)
    $records = [ordered]@{}
    $cleared = [Collections.Generic.List[string]]::new()
    $unread = [Collections.Generic.List[object]]::new()
    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $total = 0
    $updated = $null
    $settings = [Xml.XmlReaderSettings]::new()
    # 外から受け取った XML なので、DTD と外部の参照は読まない。
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.IgnoreComments = $true
    $settings.IgnoreProcessingInstructions = $true
    $settings.IgnoreWhitespace = $true
    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    $gzip = $null
    $reader = $null
    try {
        $gzip = [IO.Compression.GZipStream]::new($Stream, [IO.Compression.CompressionMode]::Decompress, $true)
        $reader = [Xml.XmlReader]::Create($gzip, $settings)
        [void]$reader.MoveToContent()
        if ($reader.NodeType -ne [Xml.XmlNodeType]::Element -or $reader.LocalName -cne 'cvemap') { throw ('Red Hat のファイルの、いちばん外の要素が cvemap ではありません: ' + $reader.LocalName) }
        $updated = ConvertTo-CWRedHatCveMapTime $reader.GetAttribute('updated')
        $inside = -not $reader.IsEmptyElement
        [void]$reader.Read()
        while ($inside) {
            [void]$reader.MoveToContent()
            if ($reader.NodeType -eq [Xml.XmlNodeType]::EndElement) { break }
            if ($reader.EOF) { throw 'Red Hat のファイルが、閉じのタグ（</cvemap>）の前で終わっています。' }
            if ($reader.NodeType -ne [Xml.XmlNodeType]::Element) { [void]$reader.Read(); continue }
            if ($reader.LocalName -cne 'Vulnerability') { $reader.Skip(); continue }
            # 1つの CVE の項目を、まとめて読む。XML として読めなければ、ここで例外になり、
            # ファイルの全体の失敗になる。
            $element = $document.ReadNode($reader)
            $total++
            $key = $null
            try {
                $name = $element.GetAttribute('name')
                if ($name -cnotmatch $script:CWCvePattern) { throw ('Red Hat のファイルに、CVE の ID でない項目があります: ' + $name) }
                $key = $name
                if (-not $names.Add($name)) { throw ('Red Hat のファイルに、' + $name + ' が2回あります。') }
                $where = 'Red Hat の ' + $name
                $rows = [Collections.Generic.List[object]]::new()
                $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                # 監視製品の行に、影響なしでないものがあるか。
                $concerned = $false
                foreach ($row in $element.SelectNodes('*[self::AffectedRelease or self::PackageState]')) {
                    # 行の名前は、すべての行で確かめる。無ければ、監視製品の行かどうかを決められない。
                    $kind = $row.get_LocalName()
                    $product = ''
                    $node = $row['ProductName']
                    if ($null -ne $node) { $product = $node.get_InnerText().Trim() }
                    if ($product.Length -eq 0) {
                        $product = $row.GetAttribute('cpe').Trim()
                        if ($product.Length -eq 0) { throw ($where + ': ' + $kind + ' の行に、製品名（ProductName）も CPE もありません。') }
                    }
                    $isTarget = $false
                    if (-not $targets.TryGetValue($product, [ref]$isTarget)) {
                        $isTarget = ($product.StartsWith($script:CWRedHatCveMapProduct, [StringComparison]::OrdinalIgnoreCase) -or $script:CWRedHatCveMapCpe.IsMatch($product)) -and -not $script:CWRedHatCveMapExtended.IsMatch($product)
                        $targets[$product] = $isTarget
                    }
                    # ほかの製品の行の中身は、読まない。
                    if (-not $isTarget) { continue }
                    $parts = [Collections.Generic.List[string]]::new()
                    $item = $null
                    if ($kind -ceq 'AffectedRelease') {
                        # 修正版の行: Red Hat が、その製品の修正版を出した。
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
                        # パッケージの状態の行: 修正版の無い製品とパッケージについて、Red Hat が書いた状態。
                        $node = $row['FixState']
                        if ($null -eq $node) { throw ($where + ': PackageState の行に FixState がありません。') }
                        $state = $node.get_InnerText().Trim()
                        if ($state.Length -eq 0) { throw ($where + ': PackageState の行の FixState が空です。') }
                        # 知らない語は、そのまま状態にする。判定が調査中として扱い、警告にする（5.2）。
                        $status = $state
                        $known = $script:CWRedHatCveMapFixStates.ContainsKey($state)
                        if ($known) { $status = $script:CWRedHatCveMapFixStates[$state] }
                        $fix = 'Pending'
                        if ($script:CWRedHatCveMapNoPlan -contains $state) { $fix = 'NoPlan' }
                        $node = $row['PackageName']
                        if ($null -ne $node) {
                            $text = $node.get_InnerText().Trim()
                            if ($text.Length -gt 0) { $parts.Add($text) }
                            $item = Get-CWRedHatCveMapItem $text $false
                        }
                        if ($known -and $script:CWRedHatCveMapPlainFixStates -cnotcontains $state) { $parts.Add($state) }
                    }
                    $level = $null
                    if ($row.HasAttribute('impact')) {
                        $impact = $row.GetAttribute('impact').Trim()
                        $word = $impact.ToLowerInvariant()
                        if (-not $script:CWRedHatCveMapLevels.ContainsKey($word)) { throw ($where + ': ' + $kind + ' の行の評価（impact）が、決まった語ではありません: ' + $impact) }
                        $level = $script:CWRedHatCveMapLevels[$word]
                        $parts.Add('impact: ' + $impact)
                    }
                    $scope = $null
                    if ($parts.Count -gt 0) { $scope = $parts.ToArray() -join '、' }
                    # 同じ行は1回だけ書く。ファイルには、CPE だけが違う同じ行がある。
                    if (-not $seen.Add($product + '|' + [string]$scope + '|' + $status)) { continue }
                    $entry = [ordered]@{ Name = $product; Item = $item; Scope = $scope; Status = $status }
                    if ($null -ne $level) { $entry.Level = $level }
                    if ($status -cne 'NotAffected') { $entry.Fix = $fix }
                    $rows.Add($entry)
                    if ($status -cne 'NotAffected') { $concerned = $true }
                }
                if ($rows.Count -eq 0) { continue }
                if ($concerned) { $records[$name] = ConvertTo-CWRedHatCveMapObservation $element $where $rows }
                else { $cleared.Add($name) }
            }
            catch { $unread.Add((New-CWUnread $key $_.Exception.Message)) }
        }
        # 閉じのタグの後ろまで読み、XML が最後まで正しいことを確かめる。
        while ($reader.Read()) { }
    }
    catch {
        # gzip と XML の読み取りの失敗は、ファイルの全体の失敗として、何が読めなかったかを書く。
        for ($reason = $_.Exception; $null -ne $reason; $reason = $reason.InnerException) {
            if ($reason -is [IO.InvalidDataException]) { throw ('Red Hat のファイルを、gzip として読めません: ' + $reason.Message) }
            if ($reason -is [Xml.XmlException]) { throw ('Red Hat のファイルを、XML として読めません: ' + $reason.Message) }
        }
        throw
    }
    finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $gzip) { $gzip.Dispose() }
    }
    if ($total -eq 0) { throw 'Red Hat のファイルに、CVE の項目（Vulnerability）が1つもありません。' }
    $failed = $unread.ToArray()
    # 読めない記録と同じ ID は、観測からも、影響なしだけの一覧からも除く。同じ ID が2回あって、
    # 片方だけ読めたときに、読めた方を正しいものとして使わないため（7.1）。
    Remove-CWUnreadRecords $records $failed
    $doubtful = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($entry in $failed) { if ($entry['Key']) { [void]$doubtful.Add([string]$entry['Key']) } }
    $certain = [Collections.Generic.List[string]]::new()
    foreach ($id in $cleared) { if (-not $doubtful.Contains($id)) { $certain.Add($id) } }
    return [ordered]@{ Updated = $updated; Total = $total; Records = $records; Cleared = $certain.ToArray(); Unread = $failed }
}
