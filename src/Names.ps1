# 名前の比べ方（docs/design.md 7.1 の「個別に入れたソフト」、7.3）: 設定に人が書いた名前と、
# 取得元が書いた製品名を比べる、ただ1つの決まり。設定の読み取り、NVD の調査、判定が使う。
#   そろえ方: 英字を小文字にし、英数字でない文字を空白に変え、続いた空白を1つにする。
#   当て方:   設定の名前の語が、製品名の中に、同じ順に、続いて現れれば当たり。語の途中には
#             当たらない（git は gitlab に当たらない）。ただし、英字で終わる名前は、最後の語の
#             すぐ後に数字だけが続く語にも当たる（log4j は log4j2 に当たる）。
#   ほかの名前: 終わりの「Server」や番号を除いた名前と、公開元が書く別の名前（docker と moby）でも当てる。
#   除き方:   そろえた名前の全体が同じときだけ（kernel は kernel-rt を除かない）。
# 追加の部品は要らない。

$script:CWNameSeparators = [regex]::new('[^a-z0-9]+', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWCpePrefix = 'cpe:2.3:'
$script:CWCpeSeparator = [regex]::new('(?<=(?:^|[^\\])(?:\\\\)*):', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 設定の名前の、終わりの語。除いた名前でも当てる（MongoDB Server は MongoDB でも、BIND 9 は BIND でも）。除くと、広い語（CWNameBroad）
# だけが残る名前（SQL Server）では、除かない。
$script:CWNameTail = [regex]::new('(?: (?:server|core|oss|open source|community|edition|enterprise|data center|[0-9]+))+$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWNameBroad = @('sql', 'windows', 'web', 'http', 'application', 'database', 'directory', 'mail', 'ftp', 'dns', 'proxy', 'media', 'file', 'print')
# Java の名前。NVD の CPE は、oracle の JDK、JRE、OpenJDK と書く。Oracle は、2020年の夏ごろまで、製品名を「Java」とだけ書いていた。開発元を
# 付けない「jdk」は、GraalVM for JDK にも当たる。Sun の名前（sun の jdk）は、1.7.0 までの版だけに使われている。
$script:CWJavaNames = @('java se', 'oracle jdk', 'oracle jre', 'oracle openjdk')
# 設定の名前（そろえたもの）-> 一緒に当てる、公開元が書くほかの名前（7.1 の表）。
$script:CWOtherNames = @{
    'node js' = @('nodejs node'); 'nodejs' = @('nodejs node', 'node js')
    'python' = @('cpython'); 'cpython' = @('python')
    'docker' = @('docker engine', 'moby'); 'docker engine' = @('docker', 'moby'); 'docker ce' = @('docker', 'docker engine', 'moby'); 'moby' = @('docker', 'docker engine')
    'java' = $script:CWJavaNames; 'java se' = $script:CWJavaNames; 'oracle java' = $script:CWJavaNames; 'oracle java se' = $script:CWJavaNames
    'jdk' = $script:CWJavaNames; 'oracle jdk' = $script:CWJavaNames; 'jre' = $script:CWJavaNames; 'oracle jre' = $script:CWJavaNames; 'openjdk' = $script:CWJavaNames
    'corretto' = $script:CWJavaNames; 'amazon corretto' = $script:CWJavaNames; 'temurin' = $script:CWJavaNames; 'eclipse temurin' = $script:CWJavaNames
    'erlang' = @('erlang otp'); 'dovecot' = @('ox dovecot ce'); 'roundcube' = @('roundcube webmail'); 'xwiki' = @('xwiki platform')
    'varnish' = @('varnish cache', 'vinyl cache'); 'varnish cache' = @('varnish', 'vinyl cache')
    'openssl' = @('openssl library'); 'gitea' = @('gitea open source git server'); 'laravel' = @('laravel framework')
    'jira' = @('jira software'); 'jira software' = @('jira'); 'kubernetes' = @('kubernetes kubelet', 'kubernetes kube apiserver')
    'splunk' = @('splunk enterprise'); 'magento' = @('magento open source', 'adobe commerce'); 'wazuh' = @('wazuh manager'); 'joomla' = @('joomla cms'); 'typo3' = @('typo3 cms')
    'nexus repository' = @('nexus repository manager'); 'nexus repository manager' = @('nexus repository')
    'curl' = @('libcurl'); 'libcurl' = @('curl'); 'bind9' = @('bind')
    'expat' = @('libexpat'); 'jboss eap' = @('jboss enterprise application platform')
    'httpd' = @('apache http server'); 'apache httpd' = @('apache http server'); 'apache2' = @('apache http server')
}
# 製品の記載が無い記録を、説明文で当てたときの行の名前（7.1）。
$script:CWDescriptionRowName = '製品の記載なし（説明文に名前がある）'
# 行の名前 -> 名前を当てるときの文（Get-CWRowWords の結果）。行の名前だけで
# 決まり、変わらない値なので、一度そろえたら使い回す。同じ名前の行は、何度も現れるため。
$script:CWRowWordsByName = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)

function ConvertTo-CWNameWords {
    # そろえた名前。英数字が1つも無ければ、空の文字列。
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text) { return '' }
    return $script:CWNameSeparators.Replace($Text.ToLowerInvariant(), ' ').Trim()
}

function Get-CWNamePhrases {
    # 設定の名前（Key。そろえたもの）に当てる名前の、すべて: 書いたままの名前、終わりの語を除いた名前、公開元が書くほかの名前。
    # 初めのものは、書いたままの名前。空の名前なら、空の一覧。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Key)
    $all = [Collections.Generic.List[string]]::new()
    foreach ($name in @($Key, $script:CWNameTail.Replace($Key, ''))) {
        if ($name -cne $Key -and $script:CWNameBroad -ccontains $name) { continue }
        foreach ($phrase in (@($name) + @($script:CWOtherNames[$name]))) { if ($phrase -and -not $all.Contains($phrase)) { $all.Add($phrase) } }
    }
    return , $all.ToArray()
}

function Test-CWNamePhrase {
    # Words（そろえた製品名）の中に、Phrase（そろえた設定の名前）が、語のまとまりとして入っているか。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Words, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Phrase)
    if ($Phrase.Length -eq 0 -or $Words.Length -lt $Phrase.Length) { return $false }
    $text = ' ' + $Words + ' '
    if ($text.Contains(' ' + $Phrase + ' ')) { return $true }
    # 英字で終わる名前は、すぐ後に続く数字を飛ばして、そこで語が終われば当たり。数字で終わる名前は、
    # 別の番号に当たるので（Foo2 と Foo21）、飛ばさない。
    if ([char]::IsDigit($Phrase[$Phrase.Length - 1])) { return $false }
    $at = $text.IndexOf(' ' + $Phrase, [StringComparison]::Ordinal)
    while ($at -ge 0) {
        $end = $at + 1 + $Phrase.Length
        while ([char]::IsDigit($text[$end])) { $end++ }
        if ($text[$end] -ceq ' ') { return $true }
        $at = $text.IndexOf(' ' + $Phrase, $at + 1, [StringComparison]::Ordinal)
    }
    return $false
}

function Split-CWCpe([string]$Cpe) {
    # CPE 2.3 の文字列を、欄に分ける。「\:」は、名前の中の字（lemonldap\:\:ng）で、区切りではない。
    return , $script:CWCpeSeparator.Split($Cpe)
}

function Get-CWCpeNames {
    # CPE 2.3 の文字列の、開発元の部分と製品の部分。CPE の形でなければ $null。
    # 版や動作環境の部分（target_sw の wordpress など）は、製品名ではないので返さない。
    param([AllowNull()][AllowEmptyString()][string]$Cpe)
    if (-not $Cpe -or -not $Cpe.StartsWith($script:CWCpePrefix, [StringComparison]::OrdinalIgnoreCase)) { return $null }
    $parts = Split-CWCpe $Cpe
    if ($parts.Length -lt 5) { return $null }
    return [ordered]@{ Vendor = $parts[3]; Product = $parts[4] }
}

function Get-CWRowWords {
    # 行の、名前を当てるときの文（そろえたもの）。開発元の名前と製品名を、空白でつないだもの。
    # CPE の行は、CPE の開発元の部分と製品の部分。ほかの行は、行の名前。
    param([Parameter(Mandatory = $true)]$Row)
    $name = [string]$Row['Name']
    $cpe = Get-CWCpeNames $name
    if ($null -ne $cpe) { return ConvertTo-CWNameWords ($cpe.Vendor + ' ' + $cpe.Product) }
    return ConvertTo-CWNameWords $name
}

function Get-CWRowsWords {
    # 観測の行（Rows）の、名前を当てるときの文。行と同じ順。行の記載が無い観測（Rows が無いか空）では、
    # 説明文（Description）をそろえたもの1つ。
    param([AllowNull()]$Rows, [AllowNull()][AllowEmptyString()][string]$Description)
    $all = [Collections.Generic.List[string]]::new()
    foreach ($row in $Rows) {
        $name = [string]$row['Name']
        $words = $null
        if (-not $script:CWRowWordsByName.TryGetValue($name, [ref]$words)) {
            $words = Get-CWRowWords $row
            $script:CWRowWordsByName[$name] = $words
        }
        $all.Add($words)
    }
    if ($all.Count -eq 0) { $all.Add((ConvertTo-CWNameWords $Description)) }
    return , $all.ToArray()
}

function Get-CWSourceWords {
    # 1つの CVE の、NVD と KEV の観測（Sources。取得元 -> @{ Content }）の、名前を当てるときの文を、すべてつないだもの。
    # この文に名前の文字が入っていないソフトには、当たる行が無い。ソフトごとに行をたどる前に、外すために使う。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Sources)
    $all = [Collections.Generic.List[string]]::new()
    foreach ($source in @('NVD', 'CISAKEV')) {
        if (-not (Test-CWKey $Sources $source)) { continue }
        $content = $Sources[$source]['Content']
        $all.AddRange([string[]](Get-CWRowsWords -Rows $content['Rows'] -Description ([string]$content['Description'])))
    }
    return [string]::Join("`n", $all)
}

function Get-CWNamedRows {
    # 観測の行のうち、Phrases（Get-CWNamePhrases の結果）のどれかに当たるもの。行の記載が無い観測（Rows が
    # 無いか空）は、説明文に当て、当たれば、その旨の行を1つ返す（7.1 の「個別に入れたソフト」）。
    param([AllowNull()]$Rows, [AllowNull()][AllowEmptyString()][string]$Description, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Phrases)
    $words = Get-CWRowsWords -Rows $Rows -Description $Description
    $hits = [Collections.Generic.List[object]]::new()
    $count = 0
    foreach ($row in $Rows) {
        # 名前の文字が入っていなければ、当たらない。関数を呼ぶのは遅いので、入っている行だけを、語の切れ目まで見る。
        foreach ($phrase in $Phrases) { if ($words[$count].Contains($phrase) -and (Test-CWNamePhrase -Words $words[$count] -Phrase $phrase)) { $hits.Add($row); break } }
        $count++
    }
    if ($count -eq 0) {
        foreach ($phrase in $Phrases) { if (Test-CWNamePhrase -Words $words[0] -Phrase $phrase) { $hits.Add([ordered]@{ Name = $script:CWDescriptionRowName; Item = $null; Scope = $null; Status = 'Affected' }); break } }
    }
    return , $hits.ToArray()
}
