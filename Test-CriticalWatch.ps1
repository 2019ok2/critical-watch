#Requires -Version 5.1
# 取得元につながずにできるテストを、まとめてすべて動かすファイルです。
#
# テストは、プログラムが正しく動くかを確かめるためのプログラムです。ふだんの運用では使いません。
# プログラムを直した後に、人が動かします。GitHub に直した内容を出したときにも、自動で動きます。
# その指示は .github\workflows\test.yml にあります。
# Windows に初めから入っている PowerShell（Windows PowerShell 5.1）で動かします。このフォルダーで、
# 次のように入力します。
# 例: powershell -NoProfile -File .\Test-CriticalWatch.ps1
#
# 動かすと、次の順に確かめます。1つでも合わなければ、その場所と理由を出して、そこで止まります。
# 1. PowerShell のファイルに、読み取れなくなる書き間違いが無く、書き方の規則（設計書 11章）を守っているか。
#    規則の内容は、下の確かめる所に書いてあります。
# 2. tests フォルダーの、名前が「Test-」で始まるテストが、すべて合格するか。名前の順に動かします。
# すべて合格すると、最後に「合格: オフラインの全テスト」と出ます。「オフライン」は、
# インターネットにつながない、という意味です。
# 「Test-Real」で始まるテストは、実際の取得元につなぐものです。ここでは -Online を付けずに動かすので、
# どこにもつながず、何も確かめずに終わります。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 11章にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 書き方の規則を調べる部品（tests\SourceRules.ps1）を読み込みます。
. (Join-Path $PSScriptRoot 'tests\SourceRules.ps1')
# 調べるファイルの一覧を作ります。いちばん上のフォルダーと、src、tests の中の PowerShell のファイルです。
# output など、手元に置いただけのファイルは、リポジトリのものではないので調べません。
$files = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File) + @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src'), (Join-Path $PSScriptRoot 'tests') -Filter '*.ps1' -File -Recurse)
# 見つかった規則の違反を、ためていく場所です。
$violations = [Collections.Generic.List[string]]::new()
# 規則 R10（設計書 11章）: 人が読む文が日本語で書いてあるか、日本語が文字化けしない形で保存してあるかを
# 調べます。tests フォルダーのファイルでは、テストの確かめの文も調べます。
$testFolder = Join-Path $PSScriptRoot 'tests'
foreach ($file in $files) { $violations.AddRange([string[]](Get-CWTextRuleViolations -Path $file.FullName -Test:($file.FullName.StartsWith($testFolder + '\', [StringComparison]::OrdinalIgnoreCase)))) }
# 規則 R11: 関数が受け取る値の名前を、大文字と小文字だけを変えて、別の変数のつもりで使っていないかを調べます。
# PowerShell では同じ変数になり、受け取った値が消えるためです。
foreach ($file in $files) { $violations.AddRange([string[]](Get-CWNameRuleViolations -Path $file.FullName)) }
# 規則 R1 と R4: 部品（src フォルダー）が、ファイルを新しく作るだけにしているか（R1）、
# 失敗を隠していないか（R4）を調べます。
foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src') -Filter '*.ps1' -File -Recurse)) { $violations.AddRange([string[]](Get-CWRuleViolations -Path $file.FullName)) }
# 違反が1つでもあれば、すべて並べて出して止まります。テストには進みません。
if ($violations.Count -gt 0) { throw ('規則の違反:' + [Environment]::NewLine + ($violations -join [Environment]::NewLine)) }
# テストを、名前の順に1つずつ動かします。どれかが失敗すると、そこで止まります。
foreach ($test in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'tests') -Filter 'Test-*.ps1' -File | Sort-Object Name)) { & $test.FullName }
Write-Host '合格: オフラインの全テスト'
