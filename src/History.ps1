# History of an output directory: history\<seq>.json, one file per saved fact, in the
# order the facts were saved. Entries are only ever added. Each names the hash of the
# entry before it, so a missing, reordered or replaced entry is found whenever the
# history is read, and stops the caller. state.json and review-state.json are
# projections of this history and the run files it names: they can be deleted and are
# rebuilt from it. Teams delivery owes every run committed after its TeamsStart entry.

function Get-CWBytesHash {
    param([byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-CWFileFact {
    # The length and SHA-256 of a file as written, for a history entry to name it.
    param([Parameter(Mandatory = $true)][string]$Path)
    $bytes = [IO.File]::ReadAllBytes($Path)
    return [ordered]@{ Length = $bytes.Length; Hash = (Get-CWBytesHash $bytes) }
}

function Get-CWRunFileNames {
    # The files of a run that its Commit entry names. status.json is written after the
    # commit as its display and completion marker; its facts are in observations.json.
    return @('observations.json', 'candidates.json', 'candidates.csv', 'notices.json')
}

function Assert-CWHistoryEntry {
    # Known is the history read up to this entry.
    param($Entry, [int]$Seq, $PreviousHash, [Parameter(Mandatory = $true)][Collections.IDictionary]$Known)
    $label = 'History entry ' + $Seq.ToString('D8')
    if ($Entry -isnot [Collections.IDictionary] -or $Entry['SchemaVersion'] -ne 1 -or $Entry['Seq'] -ne $Seq) {
        throw ($label + ' is unreadable or unsupported. Preserve the history folder and restore it from backup.')
    }
    if ([string]$Entry['PreviousHash'] -cne [string]$PreviousHash) {
        throw ($label + ' does not follow the entry before it: the history was changed. Restore the history folder from backup.')
    }
    $at = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$Entry['At'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at)) {
        throw ($label + ' has no valid time.')
    }
    $type = [string]$Entry['Type']
    if (($Seq -eq 1) -ne ($type -eq 'Created')) { throw ($label + ': only the first entry starts the history.') }
    switch ($type) {
        'Created' {
            if ([string]$Entry['StoreId'] -cnotmatch '^[a-f0-9]{32}$') { throw ($label + ' has no valid store id.') }
        }
        'Commit' {
            $runId = [string]$Entry['RunId']
            if ($runId -cnotmatch '^[0-9]{8}T[0-9]{9}Z-[a-f0-9]{8}$') { throw ($label + ' names no valid run.') }
            if ($Known.RunIds.Contains($runId)) { throw ($label + ' saves run ' + $runId + ' a second time.') }
            $files = $Entry['Files']
            if ($files -isnot [Collections.IDictionary]) { throw ($label + ' names no run files.') }
            foreach ($name in Get-CWRunFileNames) {
                $fact = $files[$name]
                if ($fact -isnot [Collections.IDictionary] -or ($fact['Length'] -isnot [int] -and $fact['Length'] -isnot [long]) -or [string]$fact['Hash'] -cnotmatch '^[a-f0-9]{64}$') {
                    throw ($label + ' does not name ' + $name + ' of run ' + $runId + '.')
                }
            }
        }
        'Review' {
            # A human decision: the review item, its new state, and the note when one was
            # given. Review.ps1 checks the values when the decision is applied.
            if ([string]::IsNullOrEmpty([string]$Entry['ItemId']) -or $Entry['ItemId'] -isnot [string] -or $Entry['Status'] -isnot [string] -or
                ($Entry.Contains('Note') -and $Entry['Note'] -isnot [string])) {
                throw ($label + ' is not a valid review decision.')
            }
        }
        'TeamsStart' {
            # Teams delivery owes the runs committed after this entry. The first collection
            # with a Teams webhook set saves it once, before its own run.
            if ($Known['TeamsStartSeq'] -gt 0) { throw ($label + ' starts Teams delivery a second time.') }
        }
        default { throw ($label + ' has an unsupported type: ' + $type) }
    }
}

function Read-CWHistory {
    # Every entry in order, verified from the first: numbers 1..N without a gap, each
    # entry's number and the hash of the entry before it. Nothing is repaired or
    # shortened here; a damaged history stops the caller.
    param([Parameter(Mandatory = $true)][string]$Directory)
    $result = @{ Entries = @(); LastSeq = 0; LastHash = $null; RunIds = @{}; StoreId = $null; TeamsStartSeq = 0 }
    $folder = Join-Path $Directory 'history'
    if (-not [IO.Directory]::Exists($folder)) { return $result }
    # A *.tmp file is an entry that was never published: its append stopped before the move.
    $names = @([IO.Directory]::GetFiles($folder) | ForEach-Object { [IO.Path]::GetFileName($_) } |
        Where-Object { -not $_.EndsWith('.tmp', [StringComparison]::OrdinalIgnoreCase) } | Sort-Object)
    $entries = New-Object 'Collections.Generic.List[object]'
    $strict = New-Object Text.UTF8Encoding($false, $true)
    $previousHash = $null
    $expected = 1
    foreach ($name in $names) {
        if ($name -cnotmatch '^[0-9]{8}\.json$') { throw ('Unexpected file in the history folder: ' + $name + '. Only numbered entries belong there; preserve the folder.') }
        if ([int]$name.Substring(0, 8) -ne $expected) {
            throw ('History entry ' + $expected.ToString('D8') + ' is missing. Entries are never removed; restore the history folder from backup.')
        }
        $bytes = [IO.File]::ReadAllBytes((Join-Path $folder $name))
        $entry = $null
        try { $entry = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ($strict.GetString($bytes))) } catch { $entry = $null }
        Assert-CWHistoryEntry -Entry $entry -Seq $expected -PreviousHash $previousHash -Known $result
        $hash = Get-CWBytesHash $bytes
        if ($entry.Type -eq 'Created') { $result.StoreId = [string]$entry.StoreId }
        if ($entry.Type -eq 'Commit') { $result.RunIds[[string]$entry.RunId] = $expected }
        if ($entry.Type -eq 'TeamsStart') { $result.TeamsStartSeq = $expected }
        $entries.Add(@{ Seq = $expected; Hash = $hash; Entry = $entry })
        $previousHash = $hash
        $expected++
    }
    $result.Entries = @($entries.ToArray())
    $result.LastSeq = $expected - 1
    $result.LastHash = $previousHash
    return $result
}

function Invoke-CWTemporaryFileOperation {
    # A scanner holds a new file for moments, so waiting clears it. A program that keeps
    # the file open (a backup, an editor) does not let go: past LimitMilliseconds the
    # sharing error goes to the caller, so the run fails and is reported instead of
    # waiting until the task is killed and the next scheduled runs are skipped.
    param([scriptblock]$Operation, [string]$ReplaceSource, [int]$LimitMilliseconds = 60000)
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        try { & $Operation; return }
        catch [IO.IOException] {
            if (($_.Exception.GetBaseException().HResult -band 0xffff) -notin 32, 33) { throw }
            if ($elapsed.ElapsedMilliseconds -ge $LimitMilliseconds) { throw }
        }

        # A viewer can keep a replace destination (e.g. latest.csv) open indefinitely.
        # After a short grace period, check whether the *source* is still in use.
        # If it is free, try publishing once more to cover release since the failure;
        # a remaining destination error goes to the caller's existing reporting path.
        if ($ReplaceSource -and $elapsed.ElapsedMilliseconds -ge 5000) {
            $sourceIsFree = $false
            try {
                $probe = [IO.File]::Open($ReplaceSource, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
                $probe.Dispose()
                $sourceIsFree = $true
            }
            catch [IO.IOException] {
                if (($_.Exception.GetBaseException().HResult -band 0xffff) -notin 32, 33) { throw }
            }
            if ($sourceIsFree) { & $Operation; return }
        }
        Start-Sleep -Milliseconds 250
    }
}

function Complete-CWTemporaryFile {
    param([string]$TemporaryPath, [string]$Path, [switch]$Replace)
    if ($Replace -and [IO.File]::Exists($Path)) {
        Invoke-CWTemporaryFileOperation -ReplaceSource $TemporaryPath -Operation {
            [IO.File]::Replace($TemporaryPath, $Path, [NullString]::Value)
        }
    }
    else {
        Invoke-CWTemporaryFileOperation -Operation { [IO.File]::Move($TemporaryPath, $Path) }
    }
}

function Write-CWNewFile {
    # Saves a fact under a name that must be new: the bytes are written and flushed under
    # <name>.tmp, then moved to the name with a move that fails when it exists, so a saved
    # fact is never replaced. Nothing is deleted: another process may hold any file open,
    # and a delete or replace would then fail. A stop part way leaves <name>.tmp, which
    # readers skip and the next write of the same name overwrites.
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][byte[]]$Bytes)
    $temporary = $Path + '.tmp'
    $stream = Invoke-CWTemporaryFileOperation -Operation {
        [IO.File]::Open($temporary, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    }
    try { $stream.Write($Bytes, 0, $Bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
    Complete-CWTemporaryFile -TemporaryPath $temporary -Path $Path
}

function Write-CWNewText {
    # A text fact under a new name (Write-CWNewFile), as UTF-8 with or without a BOM.
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [switch]$Bom)
    $encoding = New-Object Text.UTF8Encoding([bool]$Bom)
    $body = $encoding.GetBytes($Text)
    $preamble = $encoding.GetPreamble()
    $bytes = New-Object byte[] ($preamble.Length + $body.Length)
    [Buffer]::BlockCopy($preamble, 0, $bytes, 0, $preamble.Length)
    [Buffer]::BlockCopy($body, 0, $bytes, $preamble.Length, $body.Length)
    Write-CWNewFile -Path $Path -Bytes $bytes
}

function Add-CWHistoryEntry {
    # Appends the next entry. Callers hold .collector.lock and pass the history they read
    # under it. The history object is updated to include the new entry.
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][hashtable]$History,
        [Parameter(Mandatory = $true)][string]$Type,
        [Collections.IDictionary]$Data = @{},
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $seq = [int]$History.LastSeq + 1
    $record = [ordered]@{ SchemaVersion = 1; Seq = $seq; PreviousHash = $History.LastHash; Type = $Type; At = $NowUtc.ToUniversalTime().ToString('o') }
    foreach ($key in $Data.Keys) { $record[[string]$key] = $Data[$key] }
    $text = ConvertTo-Json -InputObject $record -Depth 20
    $entry = ConvertTo-CWHashtable (ConvertFrom-CWJsonText $text)
    Assert-CWHistoryEntry -Entry $entry -Seq $seq -PreviousHash $History.LastHash -Known $History
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($text)
    $folder = Join-Path $Directory 'history'
    [void][IO.Directory]::CreateDirectory($folder)
    Write-CWNewFile -Path (Join-Path $folder ($seq.ToString('D8') + '.json')) -Bytes $bytes
    $hash = Get-CWBytesHash $bytes
    if ($Type -eq 'Created') { $History.StoreId = [string]$entry.StoreId }
    if ($Type -eq 'Commit') { $History.RunIds[[string]$entry.RunId] = $seq }
    if ($Type -eq 'TeamsStart') { $History.TeamsStartSeq = $seq }
    $History.Entries = @($History.Entries) + @(@{ Seq = $seq; Hash = $hash; Entry = $entry })
    $History.LastSeq = $seq
    $History.LastHash = $hash
    return @{ Seq = $seq; Hash = $hash }
}

function Add-CWHistoryCreated {
    # The first entry of a history carries the output directory's own id.
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][hashtable]$History)
    if ($History.LastSeq -eq 0) { [void](Add-CWHistoryEntry -Directory $Directory -History $History -Type 'Created' -Data ([ordered]@{ StoreId = [guid]::NewGuid().ToString('N') })) }
}

function Assert-CWHistoryComplete {
    # Called after a stopped commit is completed, when every saved run is one the history
    # published. Saved results without a history were written by an earlier version, or
    # lost their history; a saved run that no entry publishes shows that entries were
    # lost. Neither is continued from the files that remain.
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][hashtable]$History)
    $unpublished = @()
    $runs = Join-Path $Directory 'runs'
    if ([IO.Directory]::Exists($runs)) {
        $unpublished = @([IO.Directory]::GetDirectories($runs) | Where-Object { [IO.Directory]::GetFiles($_).Count -gt 0 } |
            ForEach-Object { [IO.Path]::GetFileName($_) } | Where-Object { -not $History.RunIds.ContainsKey($_) } | Sort-Object)
    }
    if ($History.LastSeq -eq 0) {
        $saved = @(@('state.json', 'review-state.json') | Where-Object { [IO.File]::Exists((Join-Path $Directory $_)) })
        if ($unpublished.Count -gt 0) { $saved += 'runs' }
        if ($saved.Count -gt 0) {
            throw ('This output directory has saved results (' + ($saved -join ', ') + ') but no history folder. It was saved by an earlier version, or its history was lost. Restore the history folder from backup, or collect into a new output directory (README chapter 8).')
        }
        return
    }
    if ($unpublished.Count -gt 0) {
        $count = ''
        if ($unpublished.Count -gt 1) { $count = ' (' + $unpublished.Count + ' runs in all)' }
        throw ('runs/' + $unpublished[0] + ' was saved, but no history entry publishes it' + $count + '. History entries were lost; restore the history folder from backup.')
    }
}

function Read-CWHistoryProjection {
    # A file derived from the history names the last entry it includes (LedgerSeq and
    # LedgerHash). It is caught up from the entries after that one, and rebuilt from the
    # whole history when it is missing or unreadable; Notes says so. One that includes
    # entries the history no longer has shows that facts were lost, and stops. New,
    # Assert and Apply name the commands that make an empty projection, validate one
    # (-State) and apply one entry (-Directory -State -Entry).
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][hashtable]$History,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$New,
        [Parameter(Mandatory = $true)][string]$Assert,
        [Parameter(Mandatory = $true)][string]$Apply,
        [Collections.Generic.List[string]]$Notes
    )
    $path = Join-Path $Directory $Name
    $projection = $null
    if ([IO.File]::Exists($path)) {
        try {
            $projection = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($path)))
            & $Assert -State $projection
        }
        catch {
            $projection = $null
            if ($null -ne $Notes) { $Notes.Add($Name + ' could not be read and was rebuilt from the history (' + $_.Exception.Message + ')') }
        }
    }
    elseif ($History.RunIds.Count -gt 0 -and $null -ne $Notes) { $Notes.Add($Name + ' was missing and was rebuilt from the history.') }
    if ($null -ne $projection) {
        $seq = [int]$projection.LedgerSeq
        if ($seq -gt $History.LastSeq) {
            throw ($Name + ' includes history entry ' + $seq + ', but the history ends at entry ' + $History.LastSeq + '. Later history was lost; restore the history folder from backup.')
        }
        if ($seq -gt 0 -and $History.Entries[$seq - 1].Hash -cne [string]$projection.LedgerHash) {
            throw ('History entry ' + $seq + ' is not the one ' + $Name + ' was built from. The history was replaced; restore it from backup.')
        }
    }
    else { $projection = & $New }
    Sync-CWHistoryProjection -Directory $Directory -History $History -State $projection -Apply $Apply
    & $Assert -State $projection
    return $projection
}

function Sync-CWHistoryProjection {
    # Applies the entries after the last one the projection includes, in history order.
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][hashtable]$History,
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][string]$Apply
    )
    foreach ($item in $History.Entries) {
        if ($item.Seq -le $State.LedgerSeq) { continue }
        & $Apply -Directory $Directory -State $State -Entry $item.Entry
        $State.LedgerSeq = $item.Seq
        $State.LedgerHash = $item.Hash
    }
}

function Save-CWProjection {
    # Writes a file derived from the history. While another process holds it, it cannot
    # be replaced; it then stays as it was, the next command catches it up from the
    # history, and Notes says so.
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][hashtable]$State,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.Generic.List[string]]$Notes
    )
    try { Write-CWAtomicText (Join-Path $Directory $Name) (ConvertTo-Json -InputObject $State -Depth 100) }
    catch { $Notes.Add($Name + ' could not be updated; the next command catches it up from the history (' + $_.Exception.Message + ')') }
}

function Read-CWCommittedRunFile {
    # A file of a committed run, verified against the hash its Commit entry names.
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][Collections.IDictionary]$Commit, [Parameter(Mandatory = $true)][string]$Name)
    $path = Join-Path (Join-Path (Join-Path $Directory 'runs') ([string]$Commit.RunId)) $Name
    if (-not [IO.File]::Exists($path)) { throw ('Missing runs/' + $Commit.RunId + '/' + $Name + '. Restore it from backup; the history names it as a saved fact.') }
    $bytes = [IO.File]::ReadAllBytes($path)
    if ((Get-CWBytesHash $bytes) -cne [string]$Commit.Files[$Name].Hash) {
        throw ('runs/' + $Commit.RunId + '/' + $Name + ' differs from the file the history saved. Restore it from backup.')
    }
    return (New-Object Text.UTF8Encoding($false, $true)).GetString($bytes).TrimStart([char]0xfeff)
}
