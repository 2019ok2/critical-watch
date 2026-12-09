# Helpers shared by the tests. A failed check throws, which stops the test script.
# Programs that hold files open run as real processes (docs/design.md R5).
$script:CWRepositoryRoot = Split-Path -Parent $PSScriptRoot
$script:CWEngine = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
# Test folders stay after the run, so a failure can be looked at.
$script:CWTestRoot = Join-Path ([IO.Path]::GetTempPath()) 'CriticalWatchTests'

function Assert-CWTrue {
    param([AllowNull()]$Condition, [Parameter(Mandatory = $true)][string]$Message)
    if (-not $Condition) { throw ('FAILED: ' + $Message) }
}

function Assert-CWEqual {
    # Compares the text of both values, case-sensitively.
    param([AllowNull()]$Expected, [AllowNull()]$Actual, [Parameter(Mandatory = $true)][string]$Message)
    if ([string]$Expected -cne [string]$Actual) {
        throw ('FAILED: ' + $Message + [Environment]::NewLine + '  expected: ' + [string]$Expected + [Environment]::NewLine + '  actual:   ' + [string]$Actual)
    }
}

function Assert-CWThrows {
    # Runs Script and returns the exception it threw. Fails if it threw nothing.
    param([Parameter(Mandatory = $true)][scriptblock]$Script, [Parameter(Mandatory = $true)][string]$Message)
    $caught = $null
    try { & $Script | Out-Null }
    catch { $caught = $_.Exception }
    if ($null -eq $caught) { throw ('FAILED (nothing was thrown): ' + $Message) }
    return $caught
}

function New-CWTestFolder {
    param([Parameter(Mandatory = $true)][string]$Name)
    $path = Join-Path $script:CWTestRoot ((Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + $Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    [void][IO.Directory]::CreateDirectory($path)
    return $path
}

function ConvertTo-CWArgument {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    return '"' + $Value.Replace('"', '\"') + '"'
}

function Start-CWHelperProcess {
    # Runs a helper script in its own process of the same PowerShell engine.
    param([Parameter(Mandatory = $true)][string]$Script, [Parameter(Mandatory = $true)][Collections.IDictionary]$Parameters)
    $parts = New-Object 'Collections.Generic.List[string]'
    foreach ($part in @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (ConvertTo-CWArgument $Script))) { $parts.Add($part) }
    foreach ($entry in $Parameters.GetEnumerator()) {
        $parts.Add('-' + $entry.Key)
        $parts.Add((ConvertTo-CWArgument ([string]$entry.Value)))
    }
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $script:CWEngine
    $info.Arguments = $parts.ToArray() -join ' '
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    return [Diagnostics.Process]::Start($info)
}

function Wait-CWFileText {
    # The text a helper process writes to Path, once it is there.
    param([Parameter(Mandatory = $true)][string]$Path, [Diagnostics.Process]$Process, [int]$TimeoutMilliseconds = 60000)
    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMilliseconds)
    while ($true) {
        # Look whether the helper has ended before looking at the file: a helper writes the file
        # and then ends, so the file may appear between the two looks.
        $ended = $null -ne $Process -and $Process.HasExited
        $text = $null
        if ([IO.File]::Exists($Path)) {
            # The helper may still be writing the file.
            try { $text = [IO.File]::ReadAllText($Path) }
            catch [IO.IOException] { $text = $null }
        }
        if ($text) { return $text.Trim() }
        if ($ended) { throw ('The helper process ended without writing ' + $Path + ' (exit code ' + $Process.ExitCode + ').') }
        if ([DateTime]::UtcNow -ge $deadline) { throw ('Timed out waiting for ' + $Path) }
        Start-Sleep -Milliseconds 20
    }
}

function Start-CWHolder {
    # Another program holding Path open, such as an editor, a backup or a virus scanner
    # (tests/helpers/Hold-File.ps1). Returns once that program has opened the file or failed
    # to; Result is "opened" or "failed <Windows error code>".
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][ValidateSet('Read', 'Write', 'ReadWrite')][string]$Access,
        [Parameter(Mandatory = $true)][string]$Share,
        [int]$HoldMilliseconds = 60000
    )
    $control = New-CWTestFolder 'holder'
    $result = Join-Path $control 'result.txt'
    $release = Join-Path $control 'release.txt'
    $process = Start-CWHelperProcess -Script (Join-Path $script:CWRepositoryRoot 'tests\helpers\Hold-File.ps1') -Parameters ([ordered]@{
            Path = $Path; Access = $Access; Share = $Share; Result = $result; Release = $release; HoldMilliseconds = $HoldMilliseconds
        })
    return [pscustomobject]@{ Process = $process; Release = $release; Result = (Wait-CWFileText -Path $result -Process $process) }
}

function Stop-CWHolder {
    param([Parameter(Mandatory = $true)]$Holder)
    [IO.File]::WriteAllText($Holder.Release, 'release')
    if (-not $Holder.Process.WaitForExit(30000)) { $Holder.Process.Kill(); throw 'The file holder did not stop.' }
}

function Start-CWGrabber {
    # A program that opens every new file under Root at once, as a virus scanner does
    # (tests/helpers/Grab-NewFiles.ps1). Returns once it is watching.
    param([Parameter(Mandatory = $true)][string]$Root)
    $control = New-CWTestFolder 'grabber'
    $grabber = [pscustomobject]@{ Process = $null; Stop = (Join-Path $control 'stop.txt'); Count = (Join-Path $control 'count.txt') }
    $ready = Join-Path $control 'ready.txt'
    $grabber.Process = Start-CWHelperProcess -Script (Join-Path $script:CWRepositoryRoot 'tests\helpers\Grab-NewFiles.ps1') -Parameters ([ordered]@{
            Root = $Root; Stop = $grabber.Stop; Count = $grabber.Count; Ready = $ready
        })
    [void](Wait-CWFileText -Path $ready -Process $grabber.Process)
    return $grabber
}

function Stop-CWGrabber {
    # Stops the grabber and returns how many files it opened.
    param([Parameter(Mandatory = $true)]$Grabber)
    [IO.File]::WriteAllText($Grabber.Stop, 'stop')
    $count = [int](Wait-CWFileText -Path $Grabber.Count -Process $null)
    if (-not $Grabber.Process.WaitForExit(30000)) { $Grabber.Process.Kill(); throw 'The grabber did not stop.' }
    return $count
}
