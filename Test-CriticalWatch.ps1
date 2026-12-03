#Requires -Version 5.1
$ErrorActionPreference='Stop'
foreach ($file in (Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -Recurse -File)) {
    $tokens=$null;$parseErrors=$null
    [Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$parseErrors) | Out-Null
    if ($parseErrors.Count -gt 0) { throw ($parseErrors | Out-String) }
}
foreach ($test in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'tests') -Filter 'Test-*.ps1' -File | Sort-Object Name)) { & $test.FullName }
Write-Host 'PASS: all offline validation suites'
