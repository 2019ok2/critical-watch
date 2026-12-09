# Store: the only way the system reads and writes its data files (docs/design.md 4.2).
# A write creates a new file and writes its whole content. Nothing is changed, replaced,
# deleted or renamed, because Windows refuses those while another program holds the file,
# and creating a new file is never stopped that way. A read never stops another program.

$script:CWUtf8 = New-Object Text.UTF8Encoding($false)
$script:CWInvariant = [Globalization.CultureInfo]::InvariantCulture
$script:CWTimeFormat = 'yyyyMMddTHHmmssfffZ'
# A run id is the UTC time the run started; an operation id adds random digits so that
# people working at the same moment never pick the same name.
$script:CWRunIdPattern = '^[0-9]{8}T[0-9]{9}Z$'
$script:CWOperationIdPattern = '^[0-9]{8}T[0-9]{9}Z-[0-9a-f]{8}$'
# Windows error codes in the low word of IOException.HResult.
$script:CWSharingViolation = 32
$script:CWLockViolation = 33

if ($PSVersionTable.PSVersion.Major -ge 6 -and -not (Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) {
    throw 'PowerShell 7.5 or later is required: ConvertFrom-Json must keep date-like text as strings (-DateKind String).'
}
if ($PSVersionTable.PSVersion.Major -lt 6) { Add-Type -AssemblyName System.Web.Extensions }

function Get-CWIOErrorCode {
    # The Windows error code of an IOException, also when PowerShell has wrapped it: an
    # exception from a .NET method reaches callers inside a MethodInvocationException.
    param($Exception)
    for ($current = $Exception; $null -ne $current; $current = $current.InnerException) {
        if ($current -is [IO.IOException]) { return ($current.HResult -band 0xFFFF) }
    }
    return $null
}

function Format-CWTime {
    param([Parameter(Mandatory = $true)][DateTimeOffset]$Time)
    return $Time.UtcDateTime.ToString($script:CWTimeFormat, $script:CWInvariant)
}

function ConvertFrom-CWTimeId {
    # The time at the start of a run id or an operation id.
    param([Parameter(Mandatory = $true)][string]$Id)
    if ($Id -cnotmatch $script:CWRunIdPattern -and $Id -cnotmatch $script:CWOperationIdPattern) { throw ('Not a run or operation id: ' + $Id) }
    return [DateTimeOffset]::ParseExact($Id.Substring(0, 19), $script:CWTimeFormat, $script:CWInvariant, [Globalization.DateTimeStyles]::AssumeUniversal)
}

function Get-CWTimeAfter {
    # NowUtc as the time of a new id, or one millisecond after the time of Latest when the clock
    # is not past it: a new id comes after every id already saved, even if the clock goes back.
    param([string]$Latest, [Parameter(Mandatory = $true)][DateTimeOffset]$NowUtc)
    $time = Format-CWTime $NowUtc
    if ($Latest -and [string]::CompareOrdinal($time, $Latest.Substring(0, 19)) -le 0) { $time = Format-CWTime ((ConvertFrom-CWTimeId $Latest).AddMilliseconds(1)) }
    return $time
}

function Get-CWStoredIds {
    # The ids of one kind of file in a folder, in order. A file with another name is not
    # one of the system's files and is left alone.
    param(
        [Parameter(Mandatory = $true)][string]$Folder,
        [Parameter(Mandatory = $true)][string]$Extension,
        [Parameter(Mandatory = $true)][string]$Pattern
    )
    $ids = New-Object 'Collections.Generic.List[string]'
    if ([IO.Directory]::Exists($Folder)) {
        foreach ($path in [IO.Directory]::GetFiles($Folder)) {
            $name = [IO.Path]::GetFileName($path)
            if (-not $name.EndsWith($Extension, [StringComparison]::Ordinal)) { continue }
            $id = $name.Substring(0, $name.Length - $Extension.Length)
            if ($id -cmatch $Pattern) { $ids.Add($id) }
        }
    }
    $sorted = $ids.ToArray()
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    return , $sorted
}

function New-CWRunId {
    # The start time of a new run, later than every run already started. Each run leaves its
    # log first, and only one collector runs at a time, so run ids keep the order in which
    # runs started even if the clock goes back.
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow)
    $latest = $null
    foreach ($kind in @{ logs = '.log'; runs = '.json' }.GetEnumerator()) {
        $ids = Get-CWStoredIds -Folder (Join-Path $DataDirectory $kind.Key) -Extension $kind.Value -Pattern $script:CWRunIdPattern
        if ($ids.Length -gt 0 -and ($null -eq $latest -or [string]::CompareOrdinal($ids[$ids.Length - 1], $latest) -gt 0)) { $latest = $ids[$ids.Length - 1] }
    }
    return Get-CWTimeAfter -Latest $latest -NowUtc $NowUtc
}

function New-CWOperationId {
    # The time of an operation and random digits, so that people working at the same moment
    # never pick the same name. It comes after every operation already saved in Folder, so the
    # latest operation is the one in force (settings, reviews) even if the clock goes back.
    param(
        [Parameter(Mandatory = $true)][string]$Folder,
        [Parameter(Mandatory = $true)][string]$Extension,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $ids = Get-CWStoredIds -Folder $Folder -Extension $Extension -Pattern $script:CWOperationIdPattern
    $latest = $null
    if ($ids.Length -gt 0) { $latest = $ids[$ids.Length - 1] }
    $bytes = New-Object byte[] 4
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) }
    finally { $random.Dispose() }
    return (Get-CWTimeAfter -Latest $latest -NowUtc $NowUtc) + '-' + [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}

function Write-CWNewFile {
    # Creates the file and writes its whole content; fails if the file already exists. While
    # it writes, no one else can open the file, so a reader waits (Read-CWText) and, after a
    # crash, finds the file incomplete.
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [switch]$Bom
    )
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    $encoding = New-Object Text.UTF8Encoding([bool]$Bom)
    $bytes = $encoding.GetBytes($Text)
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $preamble = $encoding.GetPreamble()
        if ($preamble.Length -gt 0) { $stream.Write($preamble, 0, $preamble.Length) }
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
}

function Read-CWText {
    # Reads a whole file and lets others read, write and delete it meanwhile. A writer that
    # still has the file open makes the open fail with a sharing violation: try again until
    # WaitMilliseconds have passed, then fail.
    param([Parameter(Mandatory = $true)][string]$Path, [ValidateRange(0, 600000)][int]$WaitMilliseconds = 5000)
    $deadline = [DateTime]::UtcNow.AddMilliseconds($WaitMilliseconds)
    $stream = $null
    while ($null -eq $stream) {
        try { $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete') }
        catch [IO.IOException] {
            $code = Get-CWIOErrorCode $_.Exception
            if (($code -ne $script:CWSharingViolation -and $code -ne $script:CWLockViolation) -or [DateTime]::UtcNow -ge $deadline) { throw }
            Start-Sleep -Milliseconds 100
        }
    }
    try { return (New-Object IO.StreamReader($stream, $script:CWUtf8, $true)).ReadToEnd() }
    finally { $stream.Dispose() }
}

function ConvertFrom-CWJson {
    # The same values on both engines: objects become dictionaries with case-sensitive keys,
    # arrays become arrays, and text stays text. PowerShell 7 would otherwise turn date-like
    # text into dates. Numbers are integers or fractions of engine-specific types: cast them
    # where they are used. Test a key with ContainsKey, which both engines' dictionaries have.
    # Invalid JSON throws ArgumentException.
    param([Parameter(Mandatory = $true)][string]$Text)
    if ($PSVersionTable.PSVersion.Major -ge 6) { return , (ConvertFrom-Json -InputObject $Text -AsHashtable -DateKind String -ErrorAction Stop) }
    $serializer = New-Object Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength = [int]::MaxValue
    $serializer.RecursionLimit = 1000
    return , $serializer.DeserializeObject($Text)
}

function ConvertTo-CWJson {
    # Compact JSON of dictionaries, arrays, strings, numbers and booleans. Saved data never
    # holds other objects, so both engines write the same values.
    param([Parameter(Mandatory = $true)][AllowNull()]$Value)
    if ($PSVersionTable.PSVersion.Major -ge 6) { return (ConvertTo-Json -InputObject $Value -Depth 100 -Compress) }
    $serializer = New-Object Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength = [int]::MaxValue
    $serializer.RecursionLimit = 1000
    return $serializer.Serialize($Value)
}

function Read-CWJsonFile {
    # A saved file. One that is empty or not JSON was left incomplete by a writer that
    # stopped (docs/design.md 4.2): the caller reports it and does not use it. After a power
    # failure, Windows may show the unwritten part of a file as zero bytes.
    param([Parameter(Mandatory = $true)][string]$Path, [ValidateRange(0, 600000)][int]$WaitMilliseconds = 5000)
    $text = Read-CWText -Path $Path -WaitMilliseconds $WaitMilliseconds
    if ([string]::IsNullOrWhiteSpace($text.Replace([string][char]0, ''))) { return [pscustomobject]@{ Path = $Path; Ok = $false; Value = $null; Reason = 'Empty' } }
    try { $value = ConvertFrom-CWJson -Text $text }
    catch [ArgumentException] { return [pscustomobject]@{ Path = $Path; Ok = $false; Value = $null; Reason = 'InvalidJson' } }
    if ($value -isnot [Collections.IDictionary]) { return [pscustomobject]@{ Path = $Path; Ok = $false; Value = $null; Reason = 'NotAnObject' } }
    return [pscustomobject]@{ Path = $Path; Ok = $true; Value = $value; Reason = $null }
}

function Open-CWLog {
    # A run's progress log. It is created at the start and kept open until the run ends, so
    # no other program can stop the writes; others may read it meanwhile.
    param([Parameter(Mandatory = $true)][string]$Path)
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $writer = New-Object IO.StreamWriter($stream, $script:CWUtf8)
    $writer.AutoFlush = $true
    return $writer
}

function Write-CWLogLine {
    param(
        [Parameter(Mandatory = $true)][IO.StreamWriter]$Writer,
        [Parameter(Mandatory = $true)][string]$Message,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $Writer.WriteLine($NowUtc.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $script:CWInvariant) + ' ' + $Message)
}
