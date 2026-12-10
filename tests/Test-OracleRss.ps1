#Requires -Version 5.1
# Oracle の文書の一覧（docs/design.md 7.1）: RSS が、文書の URL の一覧になる。
# 形の違う RSS は例外を投げる。失敗は、狙った箇所で起きたかまで確かめる。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

# 保存した実データと同じ形。link の中に改行と空白が入り、題名の月は文書と食い違う。
$rss = @'
<?xml version="1.0" encoding="utf-8" standalone="no"?>
<rss xmlns:atom="http://www.w3.org/2005/Atom" version="2.0">
    <channel>
        <title>Oracle Security Alerts</title>
        <link>http://www.oracle.com/technetwork/topics/security/alerts-086861.html</link>
        <pubDate>Tue, 17 Nov 2026 13:00:00 -0700</pubDate>
	<item>
	  <title>Oracle Critical Security Patch Update Advisory - November 2026 </title>
	  <link>https://www.oracle.com/a/tech/docs/security-alerts/cspunov2026csaf.json </link>
	  <pubDate>Tue, 17 Nov 2026 13:00:00 -0700</pubDate>
	  <guid isPermaLink="false">CSPUNov2026</guid>
	</item>
	<item>
	  <title>Oracle Critical Security Patch Update Advisory - September 2026
          </title>
      <link>https://www.oracle.com/a/tech/docs/security-alerts/cpuoct2026csaf.json
          </link>
	  <pubDate>Tue, 20 Oct 2026 13:00:00 -0700</pubDate>
          <guid isPermaLink="false">CPUOct2026</guid>
	</item>
	<item>
	  <title>Oracle Security Alert for CVE-2022-21500 - 19 May 2022</title>
	  <link>https://www.oracle.com/docs/tech/security-alerts/cve-2022-21500csaf.json</link>
	</item>
    </channel>
</rss>
'@
$urls = ConvertFrom-CWOracleRss -Text $rss
Assert-CWEqual 'https://www.oracle.com/a/tech/docs/security-alerts/cspunov2026csaf.json|https://www.oracle.com/a/tech/docs/security-alerts/cpuoct2026csaf.json|https://www.oracle.com/docs/tech/security-alerts/cve-2022-21500csaf.json' ($urls -join '|') '文書の URL を、前後の空白と改行を除いて、載っている順に読む。'
Assert-CWEqual 3 (ConvertFrom-CWOracleRss -Text ([string][char]0xFEFF + $rss)).Count '先頭に BOM があっても読める。'
Assert-CWEqual 1 @(ConvertFrom-CWOracleRss -Text '<rss><channel><item><link>https://www.oracle.com/docs/tech/security-alerts/cpujan2026csaf.json</link></item></channel></rss>').Count '1件の RSS は、1件の一覧になる。'

Assert-ReadFails { ConvertFrom-CWOracleRss -Text '<html><body>Access Denied' } 'Oracle の文書の一覧が、XML として読めません: ' 'XML でない応答は失敗にする。'
Assert-ReadFails { ConvertFrom-CWOracleRss -Text $rss.Substring(0, $rss.Length - 30) } 'Oracle の文書の一覧が、XML として読めません: ' '途中で切れた RSS は失敗にする。'
Assert-ReadFails { ConvertFrom-CWOracleRss -Text '<rss><channel><title>Oracle Security Alerts</title></channel></rss>' } 'Oracle の文書の一覧に、項目（item）が1つもありません。' '項目の無い RSS は失敗にする。'
Assert-ReadFails { ConvertFrom-CWOracleRss -Text '<rss><channel><item><title>x</title></item></channel></rss>' } 'Oracle の文書の一覧に、link の無い項目があります。' 'link の無い項目は失敗にする。'
Assert-ReadFails { ConvertFrom-CWOracleRss -Text $rss.Replace('https://www.oracle.com/docs/tech/security-alerts/cve-2022-21500csaf.json', 'https://example.com/cve-2022-21500csaf.json') } 'Oracle の文書の一覧の link が、Oracle のサイトの JSON ではありません: https://example.com/cve-2022-21500csaf.json' 'ほかのサイトの文書は失敗にする。'
Assert-ReadFails { ConvertFrom-CWOracleRss -Text $rss.Replace('cve-2022-21500csaf.json', 'cve-2022-21500.html') } 'Oracle の文書の一覧の link が、Oracle のサイトの JSON ではありません: https://www.oracle.com/docs/tech/security-alerts/cve-2022-21500.html' 'JSON でない link は失敗にする。'
Assert-ReadFails { ConvertFrom-CWOracleRss -Text $rss.Replace('https://www.oracle.com/docs/tech/security-alerts/cve-2022-21500csaf.json', 'https://www.oracle.com/a/tech/docs/security-alerts/cspunov2026csaf.json') } 'Oracle の文書の一覧に、同じ link が2回あります: https://www.oracle.com/a/tech/docs/security-alerts/cspunov2026csaf.json' '同じ文書が2回あれば失敗にする。'
Assert-ReadFails { ConvertFrom-CWOracleRss -Text ('<!DOCTYPE rss [<!ENTITY x SYSTEM "file:///c:/windows/win.ini">]>' + '<rss><channel><item><link>&x;</link></item></channel></rss>') } 'Oracle の文書の一覧が、XML として読めません: ' '外の定義を読ませる RSS は失敗にする。'

Confirm-SourceRules 'src\sources\OracleRss.ps1'

Write-Output ('合格 Test-OracleRss（PowerShell ' + $PSVersionTable.PSVersion + '）')
