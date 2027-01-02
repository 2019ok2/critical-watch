#Requires -Version 5.1
# 設定に書いた製品名と、取得元が書いた製品名が、同じものかを決める部品（src/Names.ps1）を確かめるテストです。
#
# この部品が当て損なうと、使っている製品の脆弱性を見逃します。広く当てすぎると、関係の無い製品の脆弱性まで
# 知らせます。そこで、当たるはずの名前と、当たらないはずの名前の、両方を試します。
#
# 確かめること
# 1. そろえ方: 比べる前に、名前の書き方をそろえる決まり
# 2. 当て方: 設定の名前が、取得元の書いた製品名に当たるかを決める決まり
# 3. ほかの名前: 設定の名前と一緒に当てる、別の書き方
# 4. CPE の読み方: CPE（製品と版を表す、共通の書き方）から、開発元と製品の名前を取り出す決まり
#
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。取得元にはつながないので、
# いつ動かしてもかまいません。
# 動かし方: powershell.exe -NoProfile -File tests\Test-Names.ps1
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「個別に入れたソフト」と、7.3 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# テストで共通に使う道具、書き方の規則を調べるプログラム、確かめる相手の部品を、この順に読み込みます。
# ほかの部品は読み込みません。ここで確かめる関数は、ほかの部品が無くても動くためです。
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Names.ps1')

# このテストだけで使う関数です。設定の名前（Setting）が、取得元の書いた製品名（Written）に当たるかを調べます。
# どちらも、そろえてから比べます。当たれば「はい」を返します。
function Test-Hit([string]$Setting, [string]$Written) { return (Test-CWNamePhrase -Words (ConvertTo-CWNameWords $Written) -Phrase (ConvertTo-CWNameWords $Setting)) }

# 1. そろえ方を確かめます。
# 英字を小文字にし、英数字でない文字を空白に変え、続いた空白を1つにします。どの行も、初めに書いてあるのが、
# 正しいはずの答えです。
# 「RHEL-8」は「rhel 8」になるので、「RHEL 8」と同じ名前です。「RHEL8」は「rhel8」なので、別の名前です。
# 英数字が1つも無い名前と、値なし（$null）は、空の文になります。
Assert-CWEqual 'rhel 8' (ConvertTo-CWNameWords 'RHEL 8') '英字は小文字にする。'
Assert-CWEqual 'rhel 8' (ConvertTo-CWNameWords ' RHEL-8 ') '「-」と前後の空白は、空白として扱う。'
Assert-CWEqual 'rhel8' (ConvertTo-CWNameWords 'RHEL8') '空白の無い RHEL8 は、別の名前になる。'
Assert-CWEqual 'apache http server 2 4' (ConvertTo-CWNameWords 'Apache_HTTP.Server/2:4') '「_」「.」「/」「:」も空白として扱う。'
Assert-CWEqual '' (ConvertTo-CWNameWords '＊・　') '英数字が1つも無ければ、空になる。'
Assert-CWEqual '' (ConvertTo-CWNameWords $null) '無い名前は、空になる。'

# 2. 当て方を確かめます（設計書 7.1 の表）。
# 設定の名前の語が、製品名の中に、同じ順に、続いて現れれば、当たりです。「-not」の付いた行は、
# 当たらないはずのものです。
# 初めは、ふつうの当て方です。取得元が書いた名前は、「F5 NGINX Plus」のように、開発元と
# 製品名をつないだものです。「git」は、「GitLab」という1つの語の途中なので、当たりません。
Assert-CWTrue (Test-Hit 'nginx' 'F5 NGINX Plus') '開発元 F5、製品名 NGINX Plus に、nginx は当たる。'
Assert-CWTrue (Test-Hit 'nginx' 'nginx-ui') 'nginx-ui は nginx と ui の2語になるので、nginx は当たる。'
Assert-CWTrue (Test-Hit 'Apache Tomcat' 'Apache Tomcat') 'KEV の開発元 Apache と製品名 Tomcat をつないだ名前に、Apache Tomcat は当たる。'
Assert-CWTrue (Test-Hit 'Zabbix' 'Zabbix Frontend') '開発元 Zabbix、製品名 Frontend に、Zabbix は当たる。'
Assert-CWTrue (-not (Test-Hit 'git' 'GitLab GitLab')) 'gitlab は1語なので、git は当たらない。'
# 英字で終わる名前は、最後の語のすぐ後に、数字だけが続く語にも当たります。CISA KEV が、Log4j を「Log4j2」
# と書いているためです。数字の後に英字が続く語（Log4j2x）には、当たりません。途中の語に数字が付いたもの
# （「Apache Tomcat」と「Apache2 Tomcat」）も、当たりません。
# 数字で終わる名前は、数字が続く語には当たりません。「Foo2」と「Foo21」は、別の製品だからです。
Assert-CWTrue (Test-Hit 'log4j' 'Apache Log4j2') '英字で終わる名前は、すぐ後に数字だけが続く語にも当たるので、log4j は log4j2 に当たる。'
Assert-CWTrue (Test-Hit 'Apache Log4j' 'Apache Log4j2 Core') '数字が続くのを許すのは、名前の最後の語。その後に、別の語があってもよい。'
Assert-CWTrue (Test-Hit 'log4j' 'Log4shell Log4j2') '前に、途中まで同じ語があっても、後の語に当たる。'
Assert-CWTrue (-not (Test-Hit 'log4j' 'Log4j2x')) '数字の後に英字が続く語には、当たらない。'
Assert-CWTrue (-not (Test-Hit 'Apache Tomcat' 'Apache2 Tomcat')) '最後でない語の後の数字は、許さない。'
Assert-CWTrue (-not (Test-Hit 'Foo2' 'Foo21')) '数字で終わる名前は、続く数字に当たらない。'
Assert-CWTrue (Test-Hit 'Foo2' 'Foo2 Server') '数字で終わる名前も、語のまとまりとしては当たる。'
Assert-CWTrue (Test-Hit 'Log4j2' 'Apache Log4j2') '設定に Log4j2 と書けば当たる。'
# 次のものも、当たりません。間に別の語があるもの、語の順番が違うもの、版まで付けた名前、
# 空の名前、空の製品名です。
# 「nginx 1.24」は、そのままでは当たりません。実際に使うときは、終わりの番号を除いた「nginx」でも当てるので、
# 見つかります（下の3）。
Assert-CWTrue (-not (Test-Hit 'Apache Tomcat' 'Apache Software Foundation Tomcat')) '語が続いていなければ、当たらない。'
Assert-CWTrue (-not (Test-Hit 'Tomcat Apache' 'Apache Tomcat')) '語の順が違えば、当たらない。'
Assert-CWTrue (-not (Test-Hit 'nginx 1.24' 'F5 NGINX Plus')) '版を付けた名前は、当たらない。'
Assert-CWTrue (-not (Test-Hit '' 'F5 NGINX Plus')) '空の名前は、何にも当たらない。'
Assert-CWTrue (-not (Test-Hit 'nginx' '')) '空の製品名には、何も当たらない。'

# 3. 設定の名前と一緒に当てる、ほかの名前を確かめます（設計書 7.1 の表）。
# 取得元の情報には、「MongoDB Server」が「MongoDB」とだけ書いてあったり、「Node.js」が、開発元「nodejs」
# の製品「node」と書いてあったりします。そこで、終わりの語を除いた名前と、公開元が書く別の名前でも当てます。

# このテストだけで使う関数です。設定の名前1つについて、当てる名前をすべて求め、「|」でつないで返します。
# 名前と順番を、1つの文にして比べるためです。
function Get-TestPhrases([string]$Setting) { return (Get-CWNamePhrases (ConvertTo-CWNameWords $Setting)) -join '|' }
# ほかの名前が無ければ、書いたままの名前だけです。終わりの「Server」や番号は、除いた名前でも当てます。
# 「SQL Server 2019」では、除きません。除くと「SQL」だけが残り、関係の無い製品にも当たるためです。
Assert-CWEqual 'apache tomcat' (Get-TestPhrases 'Apache Tomcat') 'ほかの名前が無ければ、書いたままの名前だけ。'
Assert-CWEqual 'mongodb server|mongodb' (Get-TestPhrases 'MongoDB Server') '終わりの Server を除いた名前でも当てる。'
Assert-CWEqual 'bind 9|bind' (Get-TestPhrases 'BIND 9') '終わりの番号を除いた名前でも当てる。'
Assert-CWEqual 'apache tomcat 9 0|apache tomcat' (Get-TestPhrases 'Apache Tomcat 9.0') '名前に版を付けて書いても、除いた名前で当たる。'
Assert-CWEqual 'sql server 2019' (Get-TestPhrases 'SQL Server 2019') '除くと、広い語だけが残る名前では、除かない。'
# 公開元が、別の名前で書くものです。「Java 17」では、番号を除いた「java」の、別の名前も加わります。
Assert-CWEqual 'node js|nodejs node' (Get-TestPhrases 'Node.js') '公開元が書く、ほかの名前でも当てる。'
Assert-CWEqual 'java 17|java|java se|oracle jdk|oracle jre|oracle openjdk' (Get-TestPhrases 'Java 17') '終わりの語を除いた名前の、ほかの名前でも当てる。'
# 終わりに「Data Center」や「Open Source」が付く名前は、それを除いた名前でも当てます。空の名前には、
# 当てる名前がありません。
Assert-CWEqual 'confluence data center|confluence' (Get-TestPhrases 'Confluence Data Center') '終わりの Data Center を除いた名前でも当てる。'
Assert-CWEqual 'redis open source|redis' (Get-TestPhrases 'Redis Open Source') '終わりの Open Source を除いた名前でも当てる。'
Assert-CWEqual '' (Get-TestPhrases '') '空の名前には、当てる名前が無い。'
# 公開元が書く別の名前の表（src\Names.ps1 の CWOtherNames）が、すべて、そろえた形で書いてあることを見ます。
# たとえば、表に「Node.js」と書いてあると、そろえた名前（node js）とは、いつも違うものになります。
# エラーにはならず、当たらなくなるだけなので、ここで見つけます。
foreach ($name in $script:CWOtherNames.Keys) {
    foreach ($text in (@($name) + @($script:CWOtherNames[$name]))) { Assert-CWEqual (ConvertTo-CWNameWords $text) $text ('表の名前は、そろえた形で書いてある: ' + $text) }
}

# 4. CPE の読み方を確かめます。
# CPE は、「cpe:2.3:a:apache:tomcat:9.0.1:…」のように、製品と版などを「:」で区切って書いたものです。使うのは、
# 開発元（apache）と、製品（tomcat）の部分だけです。版や動作環境の部分は、製品名ではないので使いません。
# CPE の形でない名前は、CPE として読まずに、値なし（$null）を返します。
$cpe = Get-CWCpeNames 'cpe:2.3:a:apache:tomcat:9.0.1:*:*:*:*:*:*:*'
Assert-CWEqual 'apache|tomcat' ($cpe.Vendor + '|' + $cpe.Product) 'CPE の開発元と製品の部分。'
Assert-CWTrue ($null -eq (Get-CWCpeNames 'Apache Tomcat')) 'CPE の形でない名前は、CPE として読まない。'
# 1つの行（どの製品に影響するかの1つ分）から、名前を当てるときに使う文を作ります。CPE の行では、
# 開発元と製品をつないで、そろえたものです。ほかの行では、行の名前をそろえたものです。
Assert-CWEqual 'apache tomcat' (Get-CWRowWords ([ordered]@{ Name = 'cpe:2.3:a:apache:tomcat:9.0.1:*:*:*:*:*:*:*' })) 'CPE の行は、開発元と製品の部分を当てる。'
Assert-CWEqual 'f5 nginx plus' (Get-CWRowWords ([ordered]@{ Name = 'F5 NGINX Plus' })) 'ほかの行は、行の名前を当てる。'
# WordPress のプラグイン（WordPress に加えて使う部品）の CPE では、動作環境の部分に「wordpress」
# と書いてあります。これが当たると、プラグインの脆弱性を、WordPress 本体のものと間違えます。
# 当たらないことを見ます。
$plugin = Get-CWRowWords ([ordered]@{ Name = 'cpe:2.3:a:example:gallery_plugin:1.0:*:*:*:*:wordpress:*:*' })
Assert-CWTrue (-not (Test-CWNamePhrase -Words $plugin -Phrase 'wordpress')) '動作環境が wordpress のプラグインの CPE に、WordPress は当たらない。'
# CPE では、製品名の中の空白を「_」と書きます。「http_server」は、そろえると「http server」になります。
# 開発元の「apache」とつなぐと「apache http server」なので、設定の「Apache HTTP Server」に当たります。
Assert-CWTrue (Test-CWNamePhrase -Words (Get-CWRowWords ([ordered]@{ Name = 'cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*' })) -Phrase (ConvertTo-CWNameWords 'Apache HTTP Server')) 'CPE の http_server は、http と server の2語になる。'

# 最後に、名前を比べる部品の書き方を調べます。規則 R1（ファイルは新しく作るだけで、扱うのは src\Store.ps1 だけ）
# と、規則 R4（失敗を隠さない）に、反する所が無いことを見ます（設計書 11章）。
Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Names.ps1')) -join [Environment]::NewLine) '名前の比べ方の部品は、ソースの規則を守る。'

Write-Output ('合格 Test-Names（PowerShell ' + $PSVersionTable.PSVersion + '）')
