# Loaded only at the end of the disposable installation's Operations.ps1 by
# Test-CommitNotices.ps1. The collector otherwise runs its production code; only
# commit faults, the console and the network are replaced.
$fixtureWriter = (Get-Command Write-CWAtomicText).ScriptBlock
function Write-CWAtomicText {
    param([string]$Path, [AllowEmptyString()][string]$Text, [switch]$Bom)
    if ($env:CW_TEST_COMMIT_FAULT -eq 'StatusWrite' -and $Path -match '[\\/]runs[\\/][^\\/]+[\\/]status\.json$') {
        # The real atomic replace against an exclusively held file. The holder removes
        # its own placeholder, so the next collector can complete the commit.
        $blocked = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { & $fixtureWriter $Path $Text -Bom:$Bom }
        finally { $blocked.Dispose(); [IO.File]::Delete($Path) }
        throw 'Fixture: the exclusively locked status was unexpectedly writable.'
    }
    & $fixtureWriter $Path $Text -Bom:$Bom
    if ($env:CW_TEST_COMMIT_FAULT -eq 'JournalWritten' -and [IO.Path]::GetFileName($Path) -eq 'pending-commit.json') {
        [Environment]::Exit(71)
    }
}
function Remove-Item {
    [CmdletBinding()] param([string]$LiteralPath, [switch]$Force, [switch]$Recurse)
    Microsoft.PowerShell.Management\Remove-Item @PSBoundParameters
    if ($env:CW_TEST_COMMIT_FAULT -eq 'JournalRemoved' -and [IO.Path]::GetFileName($LiteralPath) -eq 'pending-commit.json') {
        [Environment]::Exit(72)
    }
}
function Out-Host {
    # The collector prints its source table after the commit and before Teams.
    if ($env:CW_TEST_COMMIT_FAULT -ne 'HoldBeforeTeams') { return }
    [IO.File]::WriteAllText((Join-Path $OutputDirectory 'collector.waiting'), 'ready')
    $timeout = [Diagnostics.Stopwatch]::StartNew()
    while ($timeout.Elapsed.TotalSeconds -le 90) { Start-Sleep -Milliseconds 50 }
    throw 'Fixture timed out waiting for the parent to stop the held collector.'
}
function Get-CWTeamsWebhookStorePath {
    # Unconfigured scenarios never read a webhook saved in the user's profile.
    return (Join-Path $OutputDirectory 'unused-fixture-webhook.dat')
}
function Invoke-WebRequest {
    [CmdletBinding()] param([uri]$Uri, $Headers, $UserAgent, [switch]$UseBasicParsing, $TimeoutSec, $MaximumRedirection, $Method, $Body, $ContentType)
    if ($Uri.Host -eq 'raw.githubusercontent.com') {
        return [pscustomobject]@{ StatusCode = 200; Headers = @{ 'Content-Type' = 'application/json; charset=utf-8' }; Content = [IO.File]::ReadAllText($env:CW_TEST_KEV_CATALOG) }
    }
    if ($Uri.Host -ne 'teams.example.invalid' -or $Method -ne 'Post') { throw ('Unexpected fixture request: ' + $Uri.Host) }
    $bodyText = [Text.Encoding]::UTF8.GetString($Body)
    if ($bodyText.Contains('CVE-2026-91005')) { [IO.File]::AppendAllText((Join-Path $OutputDirectory 'fixture-cve-posts.txt'), "1`n") }
    return [pscustomobject]@{ StatusCode = 202 }
}
