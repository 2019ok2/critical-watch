#Requires -Version 5.1
# Red Hat の VEX の索引（docs/design.md 7.1）: 索引が、CVE と文書の場所の対応になる。
# 形の違う索引は例外を投げる。失敗は、狙った行で起きたかまで確かめる。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'SourceTests.ps1')

$index = ConvertFrom-CWRedHatVexIndex -Text "1999/cve-1999-0199.json`n2026/cve-2026-9082.json`n2026/cve-2026-143534.json`n"
Assert-CWEqual '3|2026/cve-2026-9082.json|2026/cve-2026-143534.json|False' ([string]$index.Count + '|' + $index['CVE-2026-9082'] + '|' + $index['CVE-2026-143534'] + '|' + $index.ContainsKey('CVE-2026-0001')) 'CVE から文書の場所を引ける。索引に無い CVE は無い。'
Assert-CWEqual 2 (ConvertFrom-CWRedHatVexIndex -Text "1999/cve-1999-0199.json`r`n2026/cve-2026-9082.json").Count '改行が CRLF でも、最後の改行が無くても読める。'
Assert-CWEqual 'https://security.access.redhat.com/data/csaf/v2/vex/2026/cve-2026-9082.json' (Get-CWRedHatVexUrl -Path $index['CVE-2026-9082']) '文書の URL。'
Assert-ReadFails { Get-CWRedHatVexUrl -Path '../../other.json' } 'VEX 文書の場所の形ではありません: ../../other.json' '場所の形でないものは、URL にしない。'
Assert-ReadFails { ConvertFrom-CWRedHatVexIndex -Text "1999/cve-1999-0199.json`n<html>Service Unavailable</html>`n" } 'Red Hat の VEX の索引の 2 行目が、文書の場所の形ではありません: <html>Service Unavailable</html>' '索引でない行があれば失敗にする。'
Assert-ReadFails { ConvertFrom-CWRedHatVexIndex -Text '' } 'Red Hat の VEX の索引に、文書が1つもありません。' '空の索引は失敗にする。'
Assert-ReadFails { ConvertFrom-CWRedHatVexIndex -Text "`n`n" } 'Red Hat の VEX の索引に、文書が1つもありません。' '改行だけの索引は失敗にする。'

Confirm-SourceRules 'src\sources\RedHatVexIndex.ps1'

Write-Output ('合格 Test-RedHatVexIndex（PowerShell ' + $PSVersionTable.PSVersion + '）')
