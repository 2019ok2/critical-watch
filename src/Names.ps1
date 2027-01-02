# 設定に書いた製品名と、取得元が書いた製品名が、同じものかを決める部品です。
#
# 同じソフトでも、名前の書き方は、人や取得元によって違います。設定に「Apache Tomcat」と書いても、
# 取得元は「apache:tomcat」や、開発元「Apache」と製品名「Tomcat」のように書きます。同じものだと気づけなければ、
# 脆弱性を見逃します。広く当てすぎれば、関係の無いものまで届きます。
# そこで、比べ方の決まりを、このファイルに1つだけ置きます。設定の読み取り（src\Settings.ps1）、NVD の調査、
# 判定（src\Judge.ps1）などが、同じ決まりを使います。
#
# 決まりは、次の4つです（設計書 7.1、7.3）。
# 1. そろえる: 比べる前に、英字を小文字にし、英数字でない文字を空白に変え、続いた空白を1つにします。「RHEL 8」
#    と「RHEL-8」は、どちらも「rhel 8」になります。
# 2. 当てる: 設定の名前の語が、製品名の中に、同じ順に、続いて現れれば、当たりです。「nginx」は「F5 NGINX Plus」
#    に当たります。語の途中には当たりません。「git」は「GitLab」に当たりません。ただし、英字で終わる名前は、
#    最後の語のすぐ後に数字だけが続く語にも当たります。「Log4j」は「Log4j2」に当たります。
# 3. ほかの名前でも当てる: 設定の名前から、終わりの「Server」や番号を除いた名前でも当てます。「MongoDB Server」
#    は「MongoDB」にも当たります。公開元が書く別の名前でも当てます。「Docker」は「moby」にも当たります。
# 4. 除く: 設定の Except に書いた名前は、そろえた名前の全体が同じものだけを除きます。「kernel」と書いても、
#    「kernel-rt」は除きません。
#
# 2で数字を許すのは、CISA KEV が、Log4Shell（CVE-2021-44228）の製品名を「Log4j2」と書いているためです。
# 設定に「Log4j」と書いた人が、これを見逃さないようにします（実験 AJ）。
#
# ほとんどの関数は、ほかの部品が無くても動きます。Get-CWSourceWords だけは、
# src\Judge.ps1 の Test-CWKey を使います。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「個別に入れたソフト」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 英数字でない文字が続く所を見つける、文字の並びの型（正規表現）です。当たる例: 「-」、「_」、「 / 」、「・」
$script:CWNameSeparators = [regex]::new('[^a-z0-9]+', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# CPE（製品と版を表す、共通の書き方）の、始まりの文字です。例: cpe:2.3:a:apache:tomcat:9.0.1:*:*:*:*:*:*:*
$script:CWCpePrefix = 'cpe:2.3:'
# CPE を欄に分けるときの、区切りの「:」を見つける型です。「\:」と書いてある「:」には当たりません。
# 区切りではなく、名前の中の字だからです。
# 例: 「lemonldap\:\:ng」は、1つの欄です（製品名は lemonldap::ng）
$script:CWCpeSeparator = [regex]::new('(?<=(?:^|[^\\])(?:\\\\)*):', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 設定の名前の終わりから、除いてみる語の型です。当たる例: 「mongodb server」の「 server」、「bind 9」の「 9」、
# 「apache tomcat 9 0」の「 9 0」
# 公開元は、これらの語を付けずに書くことがあります。付けたままの「Redis Server」は、公開元が書いた Redis の97の
# 記載に、1つも当たりません（実験 AZ）。そこで、除いた名前でも当てます。MongoDB Server は「MongoDB」でも、
# BIND 9 は「BIND」でも当てます。
$script:CWNameTail = [regex]::new('(?: (?:server|core|oss|open source|community|edition|enterprise|data center|[0-9]+))+$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 広い意味の語の一覧です。終わりの語を除いた後に、これだけが残る名前では、除きません。たとえば「SQL Server」
# から「Server」を除くと「SQL」になり、関係の無い製品にも当たるためです。
$script:CWNameBroad = @('sql', 'windows', 'web', 'http', 'application', 'database', 'directory', 'mail', 'ftp', 'dns', 'proxy', 'media', 'file', 'print')
# Java の、公開元での書き方です。Java を表す名前（JDK、OpenJDK、Corretto など）を設定に書いたときは、
# この4つでも当てます。
# 「oracle」の付く3つは、NVD が CPE に書く名前です。Oracle は、2020年の夏ごろまで、製品名を「Java」
# とだけ書いていました。「java se」だけで当てると、そのころの脆弱性を見逃すので、
# NVD の名前も使います（実験 BD）。
# 「oracle」を付けずに「jdk」だけで当てると、別の製品の GraalVM for JDK にも当たります。
# Sun の名前（開発元が sun の jdk）は、1.7.0 までの版にだけ使われているので、入れていません。
$script:CWJavaNames = @('java se', 'oracle jdk', 'oracle jre', 'oracle openjdk')
# 公開元が、同じソフトを、設定とは違う名前で書くものの表です（設計書 7.1 の表）。「=」の左が設定の名前、
# 右が一緒に当てる名前です。どれも、そろえた形で書きます。
# たとえば「Node.js」は、NVD では、開発元が nodejs、製品名が node です。つなぐと「nodejs node」になり、
# 設定の名前（node js）のままでは当たりません。
# NVD のすべての CVE で、公開元の書き方を調べて選びました（実験 AZ）。
$script:CWOtherNames = @{
    'node js' = @('nodejs node'); 'nodejs' = @('nodejs node', 'node js')
    'python' = @('cpython'); 'cpython' = @('python')
    'docker' = @('docker engine', 'moby'); 'docker engine' = @('docker', 'moby'); 'docker ce' = @('docker', 'docker engine', 'moby'); 'moby' = @('docker', 'docker engine')
    # Java を表す名前です。どれを設定に書いても、その名前のほかに、上の CWJavaNames の4つでも当てます。
    'java' = $script:CWJavaNames; 'java se' = $script:CWJavaNames; 'oracle java' = $script:CWJavaNames; 'oracle java se' = $script:CWJavaNames
    'jdk' = $script:CWJavaNames; 'oracle jdk' = $script:CWJavaNames; 'jre' = $script:CWJavaNames; 'oracle jre' = $script:CWJavaNames; 'openjdk' = $script:CWJavaNames
    'corretto' = $script:CWJavaNames; 'amazon corretto' = $script:CWJavaNames; 'temurin' = $script:CWJavaNames; 'eclipse temurin' = $script:CWJavaNames
    # そのほかのソフトの名前です。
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
# 製品名が書いていない CVE を、説明の文で当てたときに使う、行の名前です（設計書 7.1）。知らせの文にも、
# この名前が出ます。
$script:CWDescriptionRowName = '製品の記載なし（説明文に名前がある）'
# 一度そろえた文の控えです。行の名前を渡すと、それをそろえた文（Get-CWRowWords が返したもの）が分かる表です。
# 同じ名前の行は、何度も現れます。そのたびにそろえ直すと、初めての判定に約7分38秒かかりました（実験 X）。
# そろえた文は、行の名前だけで決まり、後から変わることもありません。そのため、一度作ったものを使い回せます。
$script:CWRowWordsByName = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)

function ConvertTo-CWNameWords {
    # 名前をそろえて返します。英字を小文字にし、英数字でない文字（記号や日本語）を空白に変え、
    # 続いた空白を1つにします。前後の空白は除きます。
    # 例: 「RHEL-8」は「rhel 8」、「Apache_HTTP.Server/2:4」は「apache http server 2 4」になります。「RHEL8」
    #     は「rhel8」なので、「RHEL 8」とは別の名前です。
    # 英数字が1つも無ければ、空の文を返します。
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text) { return '' }
    return $script:CWNameSeparators.Replace($Text.ToLowerInvariant(), ' ').Trim()
}

function Get-CWNamePhrases {
    # 設定の名前1つについて、当てる名前を、すべて返します。公開元が違う書き方をしていても、
    # 見つけられるようにするためです。
    # 初めは、設定に書いたままの名前です。その後に、公開元が書く別の名前と、終わりの語を除いた名前が続きます。
    # 例: 「java 17」なら、java 17、java、java se、oracle jdk、oracle jre、oracle openjdk の6つ
    #
    # 受け取る値
    #   Key: 設定の名前を、そろえたもの
    # 返す値: 当てる名前の一覧。空の名前なら、空の一覧
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Key)
    $all = [Collections.Generic.List[string]]::new()
    # 書いたままの名前と、終わりの語を除いた名前を、順に見ます。除いて広い語だけが残るときは、
    # その名前を使いません。
    foreach ($name in @($Key, $script:CWNameTail.Replace($Key, ''))) {
        if ($name -cne $Key -and $script:CWNameBroad -ccontains $name) { continue }
        # その名前と、上の表にある別の名前を、一覧に加えます。同じ名前は、1回だけにします。
        foreach ($phrase in (@($name) + @($script:CWOtherNames[$name]))) { if ($phrase -and -not $all.Contains($phrase)) { $all.Add($phrase) } }
    }
    return , $all.ToArray()
}

function Test-CWNamePhrase {
    # 製品名の中に、設定の名前が、語のまとまりとして入っているかを調べます。
    # - 当たる例: nginx と「nginx ui」、log4j と「apache log4j2 core」
    # - 当たらない例: git と「gitlab」（語の途中）、apache tomcat と「apache software foundation tomcat」
    #   （間に別の語がある）、tomcat apache と「apache tomcat」（順番が違う）、foo2 と「foo21」（別の番号）
    #
    # 受け取る値
    #   Words: 取得元が書いた製品名を、そろえたもの
    #   Phrase: 設定の名前を、そろえたもの
    # 返す値: 入っていれば「はい」
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Words, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Phrase)
    if ($Phrase.Length -eq 0 -or $Words.Length -lt $Phrase.Length) { return $false }
    # 製品名の前後に空白を付けると、語の切れ目は、いつも空白になります。「 nginx 」が「 nginx ui 」
    # に入っていれば、当たりです。
    $text = ' ' + $Words + ' '
    if ($text.Contains(' ' + $Phrase + ' ')) { return $true }
    # ここからは、すぐ後に数字が続く語を見ます。英字で終わる名前では、続く数字をとばします。そこで語が終われば、
    # 当たりです。「log4j」は「log4j2」に当たりますが、「log4j2x」には当たりません。
    # 数字で終わる名前では、とばしません。「foo2」が、別の番号の「foo21」に当たってしまうためです。
    if ([char]::IsDigit($Phrase[$Phrase.Length - 1])) { return $false }
    # 名前が現れる所を、前から順に調べます。1つ目で当たらなくても、後の語で当たることがあるためです。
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
    # CPE を、「:」で区切られた欄の一覧に分けます。
    # 「\:」は、名前の中の字なので、区切りません。「lemonldap\:\:ng」をここで区切ると、製品名が途中で切れて、
    # 脆弱性を見逃します（実験 AZ）。
    return , $script:CWCpeSeparator.Split($Cpe)
}

function Get-CWCpeNames {
    # CPE から、開発元と製品の名前を取り出します。CPE の形でなければ、値なし（$null）を返します。
    # 例: cpe:2.3:a:apache:tomcat:9.0.1:*:*:*:*:*:*:* なら、Vendor（開発元）は apache、Product（製品）は tomcat
    # ほかの欄は、製品名ではないので返しません。たとえば WordPress のプラグインの CPE には、
    # 動作環境の欄（target_sw）に wordpress と書いてあります。これを製品名とみなすと、プラグインの脆弱性を、
    # WordPress 本体のものと間違えます。
    param([AllowNull()][AllowEmptyString()][string]$Cpe)
    if (-not $Cpe -or -not $Cpe.StartsWith($script:CWCpePrefix, [StringComparison]::OrdinalIgnoreCase)) { return $null }
    $parts = Split-CWCpe $Cpe
    if ($parts.Length -lt 5) { return $null }
    return [ordered]@{ Vendor = $parts[3]; Product = $parts[4] }
}

function Get-CWRowWords {
    # 1つの行（どの製品に影響するかの1つ分）から、名前を当てるときに使う文を作ります。
    # 開発元と製品の名前を空白でつなぎ、そろえたものです。
    # 開発元もつなぐのは、「Apache Tomcat」のように、開発元を付けた名前で設定に書くことがあるためです。
    # 行の名前が CPE なら、その中の開発元と製品を使います。ほかの行の名前は、初めから、
    # 開発元と製品名をつないだ形です。
    param([Parameter(Mandatory = $true)]$Row)
    $name = [string]$Row['Name']
    $cpe = Get-CWCpeNames $name
    if ($null -ne $cpe) { return ConvertTo-CWNameWords ($cpe.Vendor + ' ' + $cpe.Product) }
    return ConvertTo-CWNameWords $name
}

function Get-CWRowsWords {
    # CVE 1件分のすべての行について、名前を当てるときに使う文を、行と同じ順に返します。
    # 製品の書いていない CVE には、行が1つもありません。そのときは、説明の文をそろえたものを、1つだけ返します。
    #
    # 受け取る値
    #   Rows: CVE 1件分の行
    #   Description: CVE の説明の文
    param([AllowNull()]$Rows, [AllowNull()][AllowEmptyString()][string]$Description)
    $all = [Collections.Generic.List[string]]::new()
    foreach ($row in $Rows) {
        # 同じ名前の行を前にそろえていれば、控えを使います。無ければ、そろえて、控えに加えます。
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
    # 1つの CVE について、名前を当てるときに使う文を、NVD の分と CISA KEV の分を合わせて、1つの文につなぎます。
    # この文に名前の文字が無いソフトには、当たる行がありません。判定は、ソフトごとに行を1つずつ調べる前に、
    # この文を見て、関係の無いソフトを外します。その分、速く終わります。
    #
    # 受け取る値
    #   Sources: 取得元ごとの、この CVE の観測（調査で読み取った情報）。中身は、
    #     取得元の名前の下の Content に入っている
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
    # CVE 1件分の行から、設定の名前に当たるものだけを選んで返します。
    # 製品の書いていない CVE（行が1つも無い）では、説明の文に名前があるかを見ます。黙って落とさないためです。
    # あれば、そのことを示す行を1つ作って返します（設計書 7.1 の「個別に入れたソフト」）。
    #
    # 受け取る値
    #   Rows: CVE 1件分の行
    #   Description: CVE の説明の文
    #   Phrases: 当てる名前の一覧（Get-CWNamePhrases が返したもの）。どれか1つに当たればよい
    param([AllowNull()]$Rows, [AllowNull()][AllowEmptyString()][string]$Description, [Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Phrases)
    $words = Get-CWRowsWords -Rows $Rows -Description $Description
    $hits = [Collections.Generic.List[object]]::new()
    $count = 0
    foreach ($row in $Rows) {
        # 初めに、名前の文字がそのまま入っているかを見ます。入っていなければ、当たりません。入っている行だけ、
        # 語の切れ目まで調べます。関数を呼ぶのには時間がかかるので、呼ぶ回数を減らすためです。
        foreach ($phrase in $Phrases) { if ($words[$count].Contains($phrase) -and (Test-CWNamePhrase -Words $words[$count] -Phrase $phrase)) { $hits.Add($row); break } }
        $count++
    }
    # 行が1つも無い CVE です。説明の文に名前があれば、「製品の記載なし」という名前の行を1つ作ります。
    if ($count -eq 0) {
        foreach ($phrase in $Phrases) { if (Test-CWNamePhrase -Words $words[0] -Phrase $phrase) { $hits.Add([ordered]@{ Name = $script:CWDescriptionRowName; Item = $null; Scope = $null; Status = 'Affected' }); break } }
    }
    return , $hits.ToArray()
}
