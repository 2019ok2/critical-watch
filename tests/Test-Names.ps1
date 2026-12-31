#Requires -Version 5.1
# 名前の比べ方（docs/design.md 7.1 の「個別に入れたソフト」、7.3）: そろえ方、語のまとまりとしての
# 当て方、CPE の開発元と製品の部分の取り出し方。設計書の表の例を、そのまま確かめる。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Names.ps1')

function Test-Hit([string]$Setting, [string]$Written) { return (Test-CWNamePhrase -Words (ConvertTo-CWNameWords $Written) -Phrase (ConvertTo-CWNameWords $Setting)) }

# 1. そろえ方: 英字を小文字にし、英数字でない文字を空白に変え、続いた空白を1つにする。
Assert-CWEqual 'rhel 8' (ConvertTo-CWNameWords 'RHEL 8') '英字は小文字にする。'
Assert-CWEqual 'rhel 8' (ConvertTo-CWNameWords ' RHEL-8 ') '「-」と前後の空白は、空白として扱う。'
Assert-CWEqual 'rhel8' (ConvertTo-CWNameWords 'RHEL8') '空白の無い RHEL8 は、別の名前になる。'
Assert-CWEqual 'apache http server 2 4' (ConvertTo-CWNameWords 'Apache_HTTP.Server/2:4') '「_」「.」「/」「:」も空白として扱う。'
Assert-CWEqual '' (ConvertTo-CWNameWords '＊・　') '英数字が1つも無ければ、空になる。'
Assert-CWEqual '' (ConvertTo-CWNameWords $null) '無い名前は、空になる。'

# 2. 当て方: 設計書の表のとおり。
Assert-CWTrue (Test-Hit 'nginx' 'F5 NGINX Plus') '開発元 F5、製品名 NGINX Plus に、nginx は当たる。'
Assert-CWTrue (Test-Hit 'nginx' 'nginx-ui') 'nginx-ui は nginx と ui の2語になるので、nginx は当たる。'
Assert-CWTrue (Test-Hit 'Apache Tomcat' 'Apache Tomcat') 'KEV の開発元 Apache と製品名 Tomcat をつないだ名前に、Apache Tomcat は当たる。'
Assert-CWTrue (Test-Hit 'Zabbix' 'Zabbix Frontend') '開発元 Zabbix、製品名 Frontend に、Zabbix は当たる。'
Assert-CWTrue (-not (Test-Hit 'git' 'GitLab GitLab')) 'gitlab は1語なので、git は当たらない。'
Assert-CWTrue (Test-Hit 'log4j' 'Apache Log4j2') '英字で終わる名前は、すぐ後に数字だけが続く語にも当たるので、log4j は log4j2 に当たる。'
Assert-CWTrue (Test-Hit 'Apache Log4j' 'Apache Log4j2 Core') '数字が続くのを許すのは、名前の最後の語。その後に、別の語があってもよい。'
Assert-CWTrue (Test-Hit 'log4j' 'Log4shell Log4j2') '前に、途中まで同じ語があっても、後の語に当たる。'
Assert-CWTrue (-not (Test-Hit 'log4j' 'Log4j2x')) '数字の後に英字が続く語には、当たらない。'
Assert-CWTrue (-not (Test-Hit 'Apache Tomcat' 'Apache2 Tomcat')) '最後でない語の後の数字は、許さない。'
Assert-CWTrue (-not (Test-Hit 'Foo2' 'Foo21')) '数字で終わる名前は、続く数字に当たらない。'
Assert-CWTrue (Test-Hit 'Foo2' 'Foo2 Server') '数字で終わる名前も、語のまとまりとしては当たる。'
Assert-CWTrue (Test-Hit 'Log4j2' 'Apache Log4j2') '設定に Log4j2 と書けば当たる。'
Assert-CWTrue (-not (Test-Hit 'Apache Tomcat' 'Apache Software Foundation Tomcat')) '語が続いていなければ、当たらない。'
Assert-CWTrue (-not (Test-Hit 'Tomcat Apache' 'Apache Tomcat')) '語の順が違えば、当たらない。'
Assert-CWTrue (-not (Test-Hit 'nginx 1.24' 'F5 NGINX Plus')) '版を付けた名前は、当たらない。'
Assert-CWTrue (-not (Test-Hit '' 'F5 NGINX Plus')) '空の名前は、何にも当たらない。'
Assert-CWTrue (-not (Test-Hit 'nginx' '')) '空の製品名には、何も当たらない。'

# 3. 設定の名前に当てる、ほかの名前: 終わりの語を除いた名前と、公開元が書く別の名前。設計書の表のとおり。
function Get-TestPhrases([string]$Setting) { return (Get-CWNamePhrases (ConvertTo-CWNameWords $Setting)) -join '|' }
Assert-CWEqual 'apache tomcat' (Get-TestPhrases 'Apache Tomcat') 'ほかの名前が無ければ、書いたままの名前だけ。'
Assert-CWEqual 'mongodb server|mongodb' (Get-TestPhrases 'MongoDB Server') '終わりの Server を除いた名前でも当てる。'
Assert-CWEqual 'bind 9|bind' (Get-TestPhrases 'BIND 9') '終わりの番号を除いた名前でも当てる。'
Assert-CWEqual 'apache tomcat 9 0|apache tomcat' (Get-TestPhrases 'Apache Tomcat 9.0') '名前に版を付けて書いても、除いた名前で当たる。'
Assert-CWEqual 'sql server 2019' (Get-TestPhrases 'SQL Server 2019') '除くと、広い語だけが残る名前では、除かない。'
Assert-CWEqual 'node js|nodejs node' (Get-TestPhrases 'Node.js') '公開元が書く、ほかの名前でも当てる。'
Assert-CWEqual 'java 17|java|java se|oracle jdk|oracle jre|oracle openjdk' (Get-TestPhrases 'Java 17') '終わりの語を除いた名前の、ほかの名前でも当てる。'
Assert-CWEqual 'confluence data center|confluence' (Get-TestPhrases 'Confluence Data Center') '終わりの Data Center を除いた名前でも当てる。'
Assert-CWEqual 'redis open source|redis' (Get-TestPhrases 'Redis Open Source') '終わりの Open Source を除いた名前でも当てる。'
Assert-CWEqual '' (Get-TestPhrases '') '空の名前には、当てる名前が無い。'
foreach ($name in $script:CWOtherNames.Keys) {
    foreach ($text in (@($name) + @($script:CWOtherNames[$name]))) { Assert-CWEqual (ConvertTo-CWNameWords $text) $text ('表の名前は、そろえた形で書いてある: ' + $text) }
}

# 4. CPE: 開発元の部分と製品の部分だけを使う。版や動作環境の部分は、製品名ではない。
$cpe = Get-CWCpeNames 'cpe:2.3:a:apache:tomcat:9.0.1:*:*:*:*:*:*:*'
Assert-CWEqual 'apache|tomcat' ($cpe.Vendor + '|' + $cpe.Product) 'CPE の開発元と製品の部分。'
Assert-CWTrue ($null -eq (Get-CWCpeNames 'Apache Tomcat')) 'CPE の形でない名前は、CPE として読まない。'
Assert-CWEqual 'apache tomcat' (Get-CWRowWords ([ordered]@{ Name = 'cpe:2.3:a:apache:tomcat:9.0.1:*:*:*:*:*:*:*' })) 'CPE の行は、開発元と製品の部分を当てる。'
Assert-CWEqual 'f5 nginx plus' (Get-CWRowWords ([ordered]@{ Name = 'F5 NGINX Plus' })) 'ほかの行は、行の名前を当てる。'
$plugin = Get-CWRowWords ([ordered]@{ Name = 'cpe:2.3:a:example:gallery_plugin:1.0:*:*:*:*:wordpress:*:*' })
Assert-CWTrue (-not (Test-CWNamePhrase -Words $plugin -Phrase 'wordpress')) '動作環境が wordpress のプラグインの CPE に、WordPress は当たらない。'
Assert-CWTrue (Test-CWNamePhrase -Words (Get-CWRowWords ([ordered]@{ Name = 'cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*' })) -Phrase (ConvertTo-CWNameWords 'Apache HTTP Server')) 'CPE の http_server は、http と server の2語になる。'

Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Names.ps1')) -join [Environment]::NewLine) '名前の比べ方の部品は、ソースの規則を守る。'

Write-Output ('合格 Test-Names（PowerShell ' + $PSVersionTable.PSVersion + '）')
