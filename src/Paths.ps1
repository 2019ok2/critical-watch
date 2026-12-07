function Resolve-CWEnvironmentOutputPath {
    param([string]$Path)

    $provider = $null
    $drive = $null
    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
    if ($provider.Name -ne 'FileSystem') { throw 'The output directory must be a filesystem path.' }
    return [IO.Path]::GetFullPath($resolved)
}
