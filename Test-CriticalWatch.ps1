#Requires -Version 5.1
# オフラインの全テストの入口。Windows PowerShell 5.1 で実行する（docs/design.md 11章）。先に、リポジトリのすべての PowerShell のファイルが構文として読め、
# R10 と R11 を守ること、部品（src）が R1 と R4 を守ることを確かめ、その後で tests\Test-*.ps1 を名前の順に実行する。
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'tests\SourceRules.ps1')
# output\ など、手元に置いただけのファイルは、リポジトリのものではないので検査しない。
$files = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File) + @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src'), (Join-Path $PSScriptRoot 'tests') -Filter '*.ps1' -File -Recurse)
$violations = [Collections.Generic.List[string]]::new()
$testFolder = Join-Path $PSScriptRoot 'tests'
foreach ($file in $files) { $violations.AddRange([string[]](Get-CWTextRuleViolations -Path $file.FullName -Test:($file.FullName.StartsWith($testFolder + '\', [StringComparison]::OrdinalIgnoreCase)))) }
foreach ($file in $files) { $violations.AddRange([string[]](Get-CWNameRuleViolations -Path $file.FullName)) }
foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'src') -Filter '*.ps1' -File -Recurse)) { $violations.AddRange([string[]](Get-CWRuleViolations -Path $file.FullName)) }
if ($violations.Count -gt 0) { throw ('規則の違反:' + [Environment]::NewLine + ($violations -join [Environment]::NewLine)) }
foreach ($test in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'tests') -Filter 'Test-*.ps1' -File | Sort-Object Name)) { & $test.FullName }
Write-Host '合格: オフラインの全テスト'
