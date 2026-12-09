. (Join-Path $PSScriptRoot 'History.ps1')
. (Join-Path $PSScriptRoot 'Review.ps1')
. (Join-Path $PSScriptRoot 'Http.ps1')
# Every commit saves the run's notification decision (New-CWRunNotices).
. (Join-Path $PSScriptRoot 'Notify.ps1')

function ConvertTo-CWHashtable {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) { return [string]$Value }
    if ($Value -is [ValueType]) { return $Value }
    if ($Value -is [System.Collections.IDictionary]) {
        $result = @{}
        foreach ($key in $Value.Keys) { $result[[string]$key] = ConvertTo-CWHashtable $Value[$key] }
        return $result
    }
    if ($Value -is [pscustomobject]) {
        $result = @{}
        foreach ($property in $Value.PSObject.Properties) { $result[$property.Name] = ConvertTo-CWHashtable $property.Value }
        return $result
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $result = @()
        foreach ($entry in $Value) { $result += ,(ConvertTo-CWHashtable $entry) }
        return ,$result
    }
    return $Value
}

function Write-CWAtomicText {
    # Replaces a file that can be made again: a derived file, a list, a setting. The text
    # is written to <name>.tmp and swapped in whole. A replace fails while another process
    # holds the file, so callers of files written on every run treat that as a note and
    # carry on. Nothing is deleted: a failure leaves <name>.tmp, which the next write
    # overwrites.
    param([string]$Path, [AllowEmptyString()][string]$Text, [switch]$Bom)
    $temporary = $Path + '.tmp'
    $encoding = New-Object Text.UTF8Encoding([bool]$Bom)
    Invoke-CWTemporaryFileOperation -Operation { [IO.File]::WriteAllText($temporary, $Text, $encoding) }
    Complete-CWTemporaryFile -TemporaryPath $temporary -Path $Path -Replace
}

function Get-CWHash {
    param([string]$Text)
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose() }
}

function ConvertTo-CWFingerprintText {
    param($Value,[string]$Field)
    # Type tags and string lengths make punctuation in evidence unambiguous.
    # These tokens are private to comparison; published JSON retains its types.
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [string]) { return ('s'+$Value.Length+':'+$Value) }
    if ($Value -is [bool]) { return $Value.ToString() }
    if ($Value -is [Collections.IDictionary]) {
        $keys=[string[]]@($Value.Keys)
        [array]::Sort($keys,[StringComparer]::Ordinal)
        $text=[Text.StringBuilder]::new('{')
        foreach ($key in $keys) {
            [void]$text.Append((ConvertTo-CWFingerprintText $key))
            [void]$text.Append((ConvertTo-CWFingerprintText $Value[$key] $key))
        }
        return $text.Append('}').ToString()
    }
    if ($Value -is [array]) {
        $parts=[string[]]@(foreach ($entry in $Value) { ConvertTo-CWFingerprintText $entry })
        # Sort only collections whose members describe independent facts.
        if ($Field -in @(
            'AffectedPackages','Advisories','Packages','CveIds','Products','MatchReasons','CvssScores','CvssMetrics',
            'References','Tags','ScoreProducts','AffectedProducts','ProductIds','CriticalProductIds','Remediations',
            'Entitlements','VendorIds','Notes','known_affected','first_affected','last_affected','known_not_affected',
            'fixed','first_fixed','recommended','under_investigation'
        )) {
            [array]::Sort($parts,[StringComparer]::Ordinal)
        }
        return ('['+($parts -join '')+']')
    }
    $culture=[Globalization.CultureInfo]::InvariantCulture
    # 5.1 reads fractional JSON numbers as Decimal, 7 as Double. Compare
    # fractional values at their shared precision, retaining exact integers.
    if ($Value -is [double] -or $Value -is [single] -or
        ($Value -is [decimal] -and [decimal]::Truncate($Value) -ne $Value)) {
        return ('n'+([double]$Value).ToString('G17',$culture)+';')
    }
    if ($Value -is [decimal]) { return ('n'+$Value.ToString('G29',$culture)+';') }
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) {
        return ConvertTo-CWFingerprintText ($Value.ToUniversalTime().ToString('o',$culture))
    }
    return ('n'+[Convert]::ToString($Value,$culture)+';')
}

function Get-CWValueHash {
    param($Value,[string]$Field)
    $text=ConvertTo-CWFingerprintText (ConvertTo-CWHashtable $Value) $Field
    return ('v2:'+(Get-CWHash $text))
}

function Assert-CWKevEvidence {
    param($Details, [string]$Context)
    if ($Details -isnot [Collections.IDictionary] -or -not $Details.Contains('ShortDescription') -or -not $Details.Contains('KnownRansomwareCampaignUse')) {
        throw "Unsupported KEV evidence in $Context. Both ShortDescription and KnownRansomwareCampaignUse fields are required."
    }
}

function Assert-CWStoredEvidence {
    param($Record, [string]$DetailsField, [string]$File)

    if ($Record -isnot [Collections.IDictionary] -or -not $Record['RecordId'] -or -not $Record['Source'] -or
        $Record['ObservationStatus'] -notin @('Observed','NotInLatestCandidateSnapshot') -or $Record['MeetsThreshold'] -isnot [bool] -or
        -not $Record.Contains($DetailsField)) {
        throw "Unsupported or incomplete record in $File. Preserve the file for recovery."
    }
    if ($Record.Source -eq 'CISAKEV') { Assert-CWKevEvidence $Record[$DetailsField] $File }
}

function Assert-CWCheckpointState {
    param($State, [string]$File='state.json')

    if ($State -isnot [Collections.IDictionary] -or $State['SchemaVersion'] -ne 3 -or $State['Sources'] -isnot [Collections.IDictionary] -or
        ($State['LedgerSeq'] -isnot [int] -and $State['LedgerSeq'] -isnot [long]) -or $State.LedgerSeq -lt 0 -or
        ($State.LedgerSeq -gt 0 -and [string]$State['LedgerHash'] -cnotmatch '^[a-f0-9]{64}$')) {
        throw "Unsupported or invalid $File."
    }
    foreach ($source in $State.Sources.Values) {
        if ($source -isnot [Collections.IDictionary] -or $source['Seen'] -isnot [Collections.IDictionary] -or -not $source['BootstrapSinceUtc'] -or -not $source.Contains('LastSuccessUtc')) {
            throw "Unsupported or incomplete source checkpoint in $File."
        }
        if (($source.Contains('WarningHash') -or $source.Contains('WarningRunId')) -and
            ($source['WarningHash'] -cnotmatch '^v2:[a-f0-9]{64}$' -or $source['WarningRunId'] -cnotmatch '^[0-9]{8}T[0-9]{9}Z-[a-f0-9]{8}$')) {
            throw "Invalid source warning checkpoint in $File."
        }
        foreach ($seen in $source.Seen.Values) {
            if ($seen -isnot [Collections.IDictionary] -or $seen['Hash'] -cnotmatch '^v2:[a-f0-9]{64}$' -or $seen['Present'] -isnot [bool]) {
                throw "Unsupported stored fingerprint or presence flag in $File."
            }
            Assert-CWStoredEvidence $seen['Record'] 'ContentFingerprintData' $File
        }
    }
}

function Assert-CWRunObservations {
    # runs/<id>/observations.json: what one collection observed, per source. A source that
    # succeeded carries its checkpoint after the run, its warnings and every record whose
    # content or presence changed, including records kept only as the comparison baseline.
    # One that failed carries its error, and its start when the run started it. Teams
    # reads the failures, recoveries and warnings of the runs it owes from here.
    param($Observations, [string]$RunId, [string]$File = 'observations.json')
    $fail = { throw ('Invalid ' + $File + ' for ' + $RunId + '. Preserve the file for recovery.') }
    if ($Observations -isnot [Collections.IDictionary] -or $Observations['SchemaVersion'] -ne 1 -or [string]$Observations['RunId'] -cne $RunId -or
        -not $Observations['ObservedAt'] -or $Observations['Sources'] -isnot [Collections.IDictionary]) { & $fail }
    foreach ($entry in $Observations.Sources.Values) {
        if ($entry -isnot [Collections.IDictionary] -or $entry['Status'] -notin @('Success','Failed') -or
            ($entry.Contains('BootstrapSinceUtc') -and -not $entry['BootstrapSinceUtc'])) { & $fail }
        if ($entry.Status -ne 'Success') {
            if ($entry['Error'] -isnot [string]) { & $fail }
            continue
        }
        if (-not $entry.Contains('LastSuccessUtc') -or $entry['Seen'] -isnot [Collections.IDictionary] -or $entry['Warnings'] -isnot [array]) { & $fail }
        foreach ($warning in $entry.Warnings) { if ($warning -isnot [string] -or [string]::IsNullOrWhiteSpace($warning)) { & $fail } }
        # A source with warnings names the run their episode began in; one without has none.
        if (($entry.Warnings.Count -gt 0) -ne [bool]$entry['WarningRunId'] -or
            (($entry['WarningHash'] -or $entry['WarningRunId']) -and
            ([string]$entry['WarningHash'] -cnotmatch '^v2:[a-f0-9]{64}$' -or [string]$entry['WarningRunId'] -cnotmatch '^[0-9]{8}T[0-9]{9}Z-[a-f0-9]{8}$'))) { & $fail }
        foreach ($seen in $entry.Seen.Values) {
            if ($seen -isnot [Collections.IDictionary] -or [string]$seen['Hash'] -cnotmatch '^v2:[a-f0-9]{64}$' -or $seen['Present'] -isnot [bool]) { & $fail }
            Assert-CWStoredEvidence $seen['Record'] 'ContentFingerprintData' $File
        }
    }
}

function Add-CWRunObservations {
    # Applies one run's observations to the checkpoints, exactly as the collector changed
    # them when it saved that run.
    param([Parameter(Mandatory=$true)][hashtable]$State, [Parameter(Mandatory=$true)][Collections.IDictionary]$Observations)
    foreach ($name in @($Observations.Sources.Keys)) {
        $source = [string]$name
        $entry = $Observations.Sources[$name]
        if ($entry.Contains('BootstrapSinceUtc')) {
            if ($State.Sources.ContainsKey($source)) { throw ('Run ' + $Observations.RunId + ' starts ' + $source + ' a second time. Preserve the history for recovery.') }
            $State.Sources[$source] = @{Seen=@{};LastSuccessUtc=$null;BootstrapSinceUtc=[string]$entry.BootstrapSinceUtc}
        }
        elseif (-not $State.Sources.ContainsKey($source)) { throw ('Run ' + $Observations.RunId + ' continues ' + $source + ', which no earlier run started. Preserve the history for recovery.') }
        if ($entry.Status -ne 'Success') { continue }
        $target = $State.Sources[$source]
        $target.LastSuccessUtc = $entry['LastSuccessUtc']
        if ($entry['WarningHash']) { $target.WarningHash = [string]$entry.WarningHash; $target.WarningRunId = [string]$entry.WarningRunId }
        else { $target.Remove('WarningHash'); $target.Remove('WarningRunId') }
        foreach ($id in @($entry.Seen.Keys)) { $target.Seen[[string]$id] = $entry.Seen[$id] }
    }
}

function New-CWCheckpointState { return @{SchemaVersion=3;LedgerSeq=0;LedgerHash=$null;Sources=@{}} }

function Update-CWCheckpointState {
    # Applies one history entry to the checkpoints: only a committed run observed sources.
    param([Parameter(Mandatory=$true)][string]$Directory, [Parameter(Mandatory=$true)][hashtable]$State, [Parameter(Mandatory=$true)][Collections.IDictionary]$Entry)
    if ($Entry.Type -ne 'Commit') { return }
    $observations = ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Read-CWCommittedRunFile -Directory $Directory -Commit $Entry -Name 'observations.json'))
    Assert-CWRunObservations $observations ([string]$Entry.RunId)
    Add-CWRunObservations -State $State -Observations $observations
}

function Get-CWCheckpointProjection {
    # state.json: the checkpoints that the observations of the committed runs give.
    param([Parameter(Mandatory=$true)][string]$Directory, [Parameter(Mandatory=$true)][hashtable]$History, [Collections.Generic.List[string]]$Notes)
    return (Read-CWHistoryProjection -Directory $Directory -History $History -Name 'state.json' -New 'New-CWCheckpointState' -Assert 'Assert-CWCheckpointState' -Apply 'Update-CWCheckpointState' -Notes $Notes)
}

function Add-CWRunCommit {
    # Publishes a run: a Commit entry names its files by length and hash.
    param([Parameter(Mandatory=$true)][string]$Directory, [Parameter(Mandatory=$true)][hashtable]$History, [Parameter(Mandatory=$true)][string]$RunId)
    $runDirectory = Join-Path (Join-Path $Directory 'runs') $RunId
    $files = [ordered]@{}
    foreach ($name in Get-CWRunFileNames) { $files[$name] = Get-CWFileFact (Join-Path $runDirectory $name) }
    return (Add-CWHistoryEntry -Directory $Directory -History $History -Type 'Commit' -Data ([ordered]@{RunId=$RunId;Files=$files}))
}

function ConvertTo-CWCandidate {
    param($Item, [string]$Source, [switch]$AllowNonMatching)
    $value = ConvertTo-CWHashtable $Item
    if ([string]::IsNullOrWhiteSpace([string]$value.RecordId)) { throw 'Source returned an item without RecordId.' }
    $scores = @()
    foreach ($metric in @($value.CvssScores)) {
        if ($null -eq $metric) { continue }
        $number = 0.0
        if (-not [double]::TryParse([string]$metric.Score, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$number)) { throw 'Source returned an invalid CVSS score.' }
        if ($number -lt 0 -or $number -gt 10 -or [double]::IsNaN($number)) { throw 'Source returned a CVSS score outside 0..10.' }
        $scores += [pscustomobject][ordered]@{Version=[string]$metric.Version;Source=[string]$metric.Source;Score=$number}
    }
    $scores = @($scores | Sort-Object Version,Source,Score -Unique)
    $maximum = $null
    if ($scores.Count -gt 0) { $maximum = ($scores | Measure-Object -Property Score -Maximum).Maximum }
    $isCritical = ([string]$value.Severity).Trim() -ieq 'Critical'
    $knownExploited = $Source -eq 'CISAKEV'
    if ($knownExploited) { Assert-CWKevEvidence $value['ContentFingerprintData'] 'source response' }
    $meetsThreshold=$isCritical -or ($null -ne $maximum -and $maximum -ge 9.0) -or $knownExploited
    if (-not $meetsThreshold -and -not $AllowNonMatching) { return $null }
    $reasons = @()
    if ($null -ne $maximum -and $maximum -ge 9.0) { $reasons += 'CvssAtLeast9' }
    if ($isCritical) { $reasons += 'PublishedCritical' }
    if ($knownExploited) { $reasons += 'KnownExploited' }
    return [pscustomobject][ordered]@{
        Source=$Source;RecordId=[string]$value.RecordId;RecordType=[string]$value.RecordType
        CveIds=@($value.CveIds | Where-Object { $_ } | Sort-Object -Unique)
        Title=[string]$value.Title;Severity=[string]$value.Severity;SeverityScope=[string]$value.SeverityScope
        MaxCvss=$maximum;CvssScores=$scores;PublishedAt=$value.PublishedAt;UpdatedAt=$value.UpdatedAt
        Url=[string]$value.Url;Products=@($value.Products | Where-Object { $_ } | Sort-Object -Unique)
        MatchReasons=$reasons;MeetsThreshold=[bool]$meetsThreshold;ObservationStatus='Observed';ContentFingerprintData=$value['ContentFingerprintData']
    }
}

function ConvertTo-CWSafeCell {
    param($Value)
    $text = [string]$Value
    if ($text -match '^\s*[=+\-@]' -or $text.StartsWith("`t") -or $text.StartsWith("`r")) { return "'" + $text }
    return $text
}

function Get-CWCsvText {
    param([object[]]$Items)
    $rows = @($Items | ForEach-Object {
        $item = $_
        [pscustomobject][ordered]@{
            ChangeType=ConvertTo-CWSafeCell $item.ChangeType
            ChangeKind=ConvertTo-CWSafeCell $item.ChangeKind
            NeedsReview=$item.NeedsReview
            ChangeReasons=ConvertTo-CWSafeCell ($item.ChangeReasons -join '; ')
            Source=ConvertTo-CWSafeCell $item.Source
            RecordId=ConvertTo-CWSafeCell $item.RecordId
            RecordType=ConvertTo-CWSafeCell $item.RecordType
            CveIds=ConvertTo-CWSafeCell ($item.CveIds -join '; ')
            MaxCvss=$item.MaxCvss
            Severity=ConvertTo-CWSafeCell $item.Severity
            SeverityScope=ConvertTo-CWSafeCell $item.SeverityScope
            CvssScores=ConvertTo-CWSafeCell (($item.CvssScores | ForEach-Object { '{0} v{1}={2}' -f $_.Source,$_.Version,$_.Score }) -join '; ')
            Title=ConvertTo-CWSafeCell $item.Title
            PublishedAt=ConvertTo-CWSafeCell $item.PublishedAt
            UpdatedAt=ConvertTo-CWSafeCell $item.UpdatedAt
            ObservedAt=ConvertTo-CWSafeCell $item.ObservedAt
            Products=ConvertTo-CWSafeCell ($item.Products -join '; ')
            MatchReasons=ConvertTo-CWSafeCell ($item.MatchReasons -join '; ')
            Url=ConvertTo-CWSafeCell $item.Url
            TriageStatus='SeeReviewState'
        }
    })
    if ($rows.Count -eq 0) {
        return '"ChangeType","ChangeKind","NeedsReview","ChangeReasons","Source","RecordId","RecordType","CveIds","MaxCvss","Severity","SeverityScope","CvssScores","Title","PublishedAt","UpdatedAt","ObservedAt","Products","MatchReasons","Url","TriageStatus"' + [Environment]::NewLine
    }
    return (($rows | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine) + [Environment]::NewLine
}

function Get-CWRunIdPrefix {
    # Run ids start with the collection time, so ordinal order is start order and a
    # prefix taken before a run marks where it will sort.
    param([DateTimeOffset]$NowUtc)
    return $NowUtc.UtcDateTime.ToString('yyyyMMddTHHmmssfffZ')
}

function Invoke-CriticalWatch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$OutputDirectory,
        [Parameter(Mandatory=$true)][System.Collections.IDictionary]$SourceFetchers,
        [DateTimeOffset]$NowUtc=[DateTimeOffset]::UtcNow,
        [ValidateRange(1,3650)][int]$InitialLookbackDays=1,
        [ValidateRange(0,168)][int]$OverlapHours=2,
        # The validated notification config. The run's notification decision
        # (runs/<id>/notices.json) is part of the commit; deliverers only read it.
        [Parameter(Mandatory=$true)]$NoticeConfig,
        # A Teams webhook is set: Teams delivery owes this run and every later one.
        [switch]$StartTeams
    )
    $ErrorActionPreference = 'Stop'
    if ($SourceFetchers.Count -eq 0) { throw 'At least one source is required.' }
    $directory = [IO.Path]::GetFullPath($OutputDirectory)
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    $lock = $null
    try {
        try { $lock = [IO.File]::Open((Join-Path $directory '.collector.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
        catch { throw 'Another collector is using this output directory, or the directory is not writable.' }
        # Files rebuilt from the history are reported, not hidden.
        $projectionNotes=New-Object 'Collections.Generic.List[string]'
        $recoveredCommit=Repair-CWPendingCommit -Directory $directory -Notes $projectionNotes
        # The history holds the saved facts; the checkpoints and the review ledger are
        # its projections.
        $history=Read-CWHistory -Directory $directory
        Assert-CWHistoryComplete -Directory $directory -History $history
        # The history exists before anything is prepared against it.
        Add-CWHistoryCreated -Directory $directory -History $history
        # Saved before this run, so the run is owed to Teams even when this collection
        # stops and a later one completes its commit.
        if ($StartTeams) { Add-CWTeamsStart -Directory $directory -History $history }
        $state=Get-CWCheckpointProjection -Directory $directory -History $history -Notes $projectionNotes
        $reviewState=Get-CWReviewProjection -Directory $directory -History $history -Notes $projectionNotes
        $runId = (Get-CWRunIdPrefix $NowUtc) + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
        # The run folder is created when the run is saved, so a run that stops before
        # leaves nothing behind.
        $runDirectory = Join-Path (Join-Path $directory 'runs') $runId
        # What this run observed per source; the checkpoints are rebuilt from these.
        $observationSources=[ordered]@{}
        $createdSources=@{}
        $candidates = New-Object 'Collections.Generic.List[object]'
        # Review records the sources returned again unchanged: the run file carries them so
        # the review list can show when each record was last actually returned.
        $observedRecords = New-Object 'Collections.Generic.List[string]'
        $statuses = New-Object 'Collections.Generic.List[object]'
        $cutoff = $NowUtc.AddDays(-$InitialLookbackDays)
        foreach ($sourceName in $SourceFetchers.Keys) {
            $source = [string]$sourceName
            if (-not $state.Sources.ContainsKey($source)) {
                # Save the initial lower bound even when the first request fails.
                $state.Sources[$source] = @{Seen=@{};LastSuccessUtc=$null;BootstrapSinceUtc=$cutoff.ToString('o')}
                $createdSources[$source] = $cutoff.ToString('o')
            }
            $observation=[ordered]@{Status='Failed'}
            if ($createdSources.ContainsKey($source)) { $observation.BootstrapSinceUtc=$createdSources[$source] }
            $observationSources[$source]=$observation
            $sourceState = ConvertTo-CWHashtable $state.Sources[$source]
            $isFirst = -not $sourceState.LastSuccessUtc
            $since = [DateTimeOffset]::Parse($sourceState.BootstrapSinceUtc)
            $emissionCutoff = $since
            if ($isFirst -and $source -in @('AmazonLinux2023','CISAKEV')) {
                # These sources publish calendar dates. Include the UTC day that overlaps the initial search.
                $emissionCutoff = [DateTimeOffset]$since.UtcDateTime.Date
            }
            if ($sourceState.LastSuccessUtc) {
                $lastSuccess=[DateTimeOffset]::Parse($sourceState.LastSuccessUtc)
                if ($lastSuccess -gt $NowUtc) { throw ('Source checkpoint is in the future: ' + $source + '. Check the system clock.') }
                $since=$lastSuccess.AddHours(-$OverlapHours)
            }
            if ($since -ge $NowUtc) { throw ('Source checkpoint is in the future: ' + $source + '. Check the system clock.') }
            try {
                $result = & $SourceFetchers[$sourceName] $since $NowUtc @($sourceState.Seen.Keys)
                if ($null -eq $result -or -not $result.PSObject.Properties['Items'] -or $result.Items -isnot [Collections.IList]) { throw 'Source did not return an Items array.' }
                if (-not $result.PSObject.Properties['Mode'] -or $result.Mode -notin @('Delta','Snapshot')) { throw 'Source returned an unknown collection mode.' }
                if ($result.PSObject.Properties['Source'] -and $result.Source -ne $source) { throw 'Source result does not match the requested source.' }
                $checkpointThrough = $NowUtc
                if ($result.PSObject.Properties['CheckpointThroughUtc']) {
                    $checkpointThrough = $result.CheckpointThroughUtc
                    if ($result.Mode -ne 'Delta' -or ($null -eq $checkpointThrough -and $result.Items.Count -gt 0) -or
                        ($null -ne $checkpointThrough -and ($checkpointThrough -isnot [DateTimeOffset] -or $checkpointThrough -le $since -or $checkpointThrough -gt $NowUtc))) {
                        throw 'Source returned an invalid CheckpointThroughUtc for this search window.'
                    }
                }
                $sourceEvents = New-Object 'Collections.Generic.List[object]'
                $sourceObserved = New-Object 'Collections.Generic.List[string]'
                $unique = @{}
                foreach ($rawItem in @($result.Items)) {
                    $rawIdentity=ConvertTo-CWHashtable $rawItem
                    $allowNonMatching=$sourceState.Seen.ContainsKey([string]$rawIdentity['RecordId'])
                    $item = ConvertTo-CWCandidate -Item $rawItem -Source $source -AllowNonMatching:$allowNonMatching
                    if ($null -eq $item) { continue }
                    if ($unique.ContainsKey($item.RecordId)) { throw ('Duplicate source record ID: '+$item.RecordId) }
                    $unique[$item.RecordId] = $item
                }
                foreach ($id in ($unique.Keys | Sort-Object)) {
                    $item = $unique[$id]
                    $fingerprint = Get-CWValueHash $item
                    $known = $sourceState.Seen.ContainsKey($id)
                    $seen=$sourceState.Seen[$id]
                    $reappeared = $known -and -not $seen.Present
                    $reviewKey=$source+':'+$id
                    $durableRecord=$reviewState.Records[$reviewKey]
                    $durableDifference=$durableRecord -and $durableRecord.Fingerprint -ne (Get-CWValueHash (Get-CWSemanticRecord $item))
                    $changed = $durableDifference -or -not $known -or $sourceState.Seen[$id].Hash -ne $fingerprint -or $reappeared
                    $emit = $changed
                    if ($isFirst) {
                        $dates = @()
                        foreach ($dateText in @($item.PublishedAt,$item.UpdatedAt)) {
                            if ($dateText) { $dates += [DateTimeOffset]::Parse([string]$dateText) }
                        }
                        # Keep undated candidates; never guess that an undated record is old.
                        if ($dates.Count -gt 0 -and @($dates | Where-Object { $_ -ge $emissionCutoff }).Count -eq 0) { $emit = $false }
                    }
                    $sourceState.Seen[$id] = @{Hash=$fingerprint;Present=$true;Record=(ConvertTo-CWHashtable $item)}
                    if (-not $emit -and $reviewState.Records.ContainsKey($reviewKey)) { $sourceObserved.Add($reviewKey) }
                    if ($emit) {
                        $previous=$null
                        if ($known) { $previous=$seen['Record'] }
                        if ($durableRecord) { $previous=$durableRecord.Record }
                        $assessment=if ($known) { Get-CWChangeAssessment -Previous $previous -Current $item }
                            else { [pscustomobject]@{Kind='NewCandidate';Reasons=@('NewCandidate');NeedsReview=$true} }
                        if ($reappeared) { $assessment=[pscustomobject]@{Kind='Reappeared';Reasons=@('Reappeared')+@($assessment.Reasons | Where-Object {$_ -ne 'TimestampOnly'});NeedsReview=$true} }
                        $event = [ordered]@{ChangeType=$(if($reappeared){'Reappeared'}elseif($known){'Updated'}else{'New'});ObservedAt=$NowUtc.ToString('o');TriageStatus='SeeReviewState';ChangeKind=$assessment.Kind;ChangeReasons=$assessment.Reasons;NeedsReview=$assessment.NeedsReview}
                        if ($previous -and $source -ne 'CISAKEV' -and $event.ChangeType -eq 'Updated' -and
                            $previous['CveIds'] -is [array] -and $previous['Products'] -is [array] -and $previous['ObservationStatus'] -eq 'Observed' -and
                            ($assessment.Reasons -contains 'AffectedProductsChanged' -or $assessment.Reasons -contains 'CveAssociationChanged')) {
                            $event.PreviousAssociation=[ordered]@{CveIds=$previous.CveIds;Products=$previous.Products;ObservationStatus=$previous.ObservationStatus}
                        }
                        foreach ($property in $item.PSObject.Properties) {
                            if ($property.Name -eq 'ContentFingerprintData') { $event['SourceDetails'] = $property.Value }
                            else { $event[$property.Name] = $property.Value }
                        }
                        $sourceEvents.Add([pscustomobject]$event)
                    }
                }
                $missingIds=@()
                if ($result.Mode -eq 'Snapshot') {
                    $missingIds=@($sourceState.Seen.Keys | Where-Object { -not $unique.ContainsKey($_) })
                }
                elseif ($result.PSObject.Properties['MissingRecordIds']) {
                    if ($result.MissingRecordIds -isnot [array]) { throw 'MissingRecordIds must be an array.' }
                    $missingIds=$result.MissingRecordIds
                }
                foreach ($seenId in $missingIds) {
                    if ($seenId -isnot [string] -or -not $sourceState.Seen.ContainsKey($seenId) -or $unique.ContainsKey($seenId)) {
                        throw 'Source reported an unknown or contradictory missing record.'
                    }
                    $seen=$sourceState.Seen[$seenId]
                    if ($seen.Present -and $reviewState.Records.ContainsKey($source+':'+$seenId)) {
                        $missing=ConvertTo-CWHashtable $seen.Record
                        $missing.ObservationStatus='NotInLatestCandidateSnapshot'
                        $event=[ordered]@{ChangeType='NoLongerListed';ChangeKind='UnclassifiedChange';ChangeReasons=@('CandidateNoLongerListed');NeedsReview=$true;ObservedAt=$NowUtc.ToString('o');TriageStatus='SeeReviewState'}
                        foreach ($field in $missing.Keys) {
                            if ($field -eq 'ContentFingerprintData') { $event['SourceDetails']=$missing[$field] }
                            else { $event[$field]=$missing[$field] }
                        }
                        $sourceEvents.Add([pscustomobject]$event)
                        $seen.Record=$missing
                    }
                    $seen.Present=$false
                }
                # A continuing warning keeps its original identity across retries and host changes.
                $messages = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
                if ($result.PSObject.Properties['Warnings']) {
                    if ($result.Warnings -isnot [array]) { throw 'Source Warnings must be an array.' }
                    foreach ($message in $result.Warnings) {
                        if ($message -isnot [string] -or [string]::IsNullOrWhiteSpace($message)) { throw 'Invalid source warning.' }
                        [void]$messages.Add($message)
                    }
                }
                $warnings = [string[]]@($messages)
                if ($warnings.Count) {
                    $warningHash = Get-CWValueHash $warnings
                    if ($sourceState['WarningHash'] -cne $warningHash) {
                        $sourceState.WarningHash = $warningHash
                        $sourceState.WarningRunId = $runId
                    }
                } else {
                    $sourceState.Remove('WarningHash')
                    $sourceState.Remove('WarningRunId')
                }
                $notes = @()
                if ($result.PSObject.Properties['CoverageNotes']) { $notes = $result.CoverageNotes }
                if ($null -ne $checkpointThrough -and ($isFirst -or $checkpointThrough -gt $lastSuccess)) {
                    $sourceState.LastSuccessUtc = $checkpointThrough.ToString('o')
                }
                # Only records whose content or presence changed are observations to keep;
                # one returned again unchanged leaves the checkpoint as it was.
                $previousSeen=$state.Sources[$source].Seen
                $changedSeen=[ordered]@{}
                foreach ($seenId in @($sourceState.Seen.Keys | Sort-Object)) {
                    $now=$sourceState.Seen[$seenId]
                    $before=$previousSeen[$seenId]
                    if ($null -eq $before -or [string]$before.Hash -cne [string]$now.Hash -or [bool]$before.Present -ne [bool]$now.Present) { $changedSeen[[string]$seenId]=$now }
                }
                foreach ($event in $sourceEvents) { $candidates.Add($event) }
                foreach ($key in $sourceObserved) { $observedRecords.Add($key) }
                $statuses.Add([pscustomobject][ordered]@{Source=$source;Status='Success';CheckedFrom=$since.ToString('o');CheckedThrough=$NowUtc.ToString('o');LastSuccessUtc=$sourceState.LastSuccessUtc;MatchingRecords=$unique.Count;NewOrUpdated=$sourceEvents.Count;Warnings=$warnings;WarningRunId=$sourceState['WarningRunId'];CoverageNotes=$notes;Error=$null})
                # The observation and the checkpoint change together, last: the projection
                # rebuilt from the observations is the state saved here.
                $observation.Status='Success'
                $observation.LastSuccessUtc=$sourceState.LastSuccessUtc
                $observation.Warnings=$warnings
                $observation.WarningHash=$sourceState['WarningHash']
                $observation.WarningRunId=$sourceState['WarningRunId']
                $observation.Seen=$changedSeen
                $state.Sources[$source] = $sourceState
            }
            catch {
                $observation.Error=[string]$_.Exception.Message
                $statuses.Add([pscustomobject][ordered]@{Source=$source;Status='Failed';CheckedFrom=$since.ToString('o');CheckedThrough=$NowUtc.ToString('o');LastSuccessUtc=$state.Sources[$source].LastSuccessUtc;MatchingRecords=$null;NewOrUpdated=0;Warnings=@();WarningRunId=$null;CoverageNotes=@();Error=$_.Exception.Message;ErrorType=$_.Exception.GetType().FullName;ErrorId=$_.FullyQualifiedErrorId;ErrorScript=[IO.Path]::GetFileName([string]$_.InvocationInfo.ScriptName);ErrorLine=$_.InvocationInfo.ScriptLineNumber})
            }
        }
        $failures = @($statuses | Where-Object {$_.Status -eq 'Failed'}).Count
        $runStatus = 'Success'
        if ($failures -eq $SourceFetchers.Count) { $runStatus='Failed' }
        elseif ($failures -gt 0) { $runStatus='Partial' }
        $exitCode = 0
        if ($failures -gt 0) { $exitCode=2 }
        $report = [pscustomobject][ordered]@{SchemaVersion=2;RunId=$runId;StartedAt=$NowUtc.ToString('o');FinishedAt=[DateTimeOffset]::UtcNow.ToString('o');Status=$runStatus;CollectionStatus=$runStatus;ExitCode=$exitCode;CandidateCount=$candidates.Count;RecoveredPendingCommit=[bool]$recoveredCommit;ProjectionNotes=@($projectionNotes.ToArray());ReviewTotalCount=0;ReviewPendingCount=0;ReviewRequiredChanges=@($candidates | Where-Object {$_.NeedsReview}).Count;Sources=@($statuses.ToArray());RunDirectory=$runDirectory;LatestRefreshErrors=@()}
        $payload = [ordered]@{SchemaVersion=2;EvidenceVersion=2;RunId=$runId;ObservedAt=$NowUtc.ToString('o');Status=$runStatus;Items=@($candidates.ToArray());ObservedRecords=@($observedRecords.ToArray())}
        $json = ConvertTo-Json -InputObject $payload -Depth 100
        $csv = Get-CWCsvText -Items $candidates.ToArray()
        $observationsText = ConvertTo-Json -InputObject ([ordered]@{SchemaVersion=1;RunId=$runId;ObservedAt=$NowUtc.ToString('o');Sources=$observationSources}) -Depth 100
        $stateText = ConvertTo-Json -InputObject $state -Depth 100
        # The notification decision is made once, from exactly what this commit saves.
        # A failure stops the collection before any checkpoint moves, so the next run
        # collects the same period and decides again.
        $notices = New-CWRunNotices -RunId $runId -StartedAt $NowUtc -Config $NoticeConfig -PayloadText $json -StateText $stateText
        $noticesText = ConvertTo-Json -InputObject $notices -Depth 10
        Assert-CWRunNotices (ConvertTo-CWHashtable (ConvertFrom-CWJsonText $noticesText)) $runId
        Assert-CWRunObservations (ConvertTo-CWHashtable (ConvertFrom-CWJsonText $observationsText)) $runId
        # The journal holds everything this commit saves, so a stopped commit is completed
        # with the same content. It is named for the history entry that will publish the
        # run and is never removed: the history and the run's status.json say whether the
        # commit finished. Every file of the commit is new, so no file another process
        # holds can stop it.
        $journalSeq=[int]$history.LastSeq+1
        $journal=[ordered]@{SchemaVersion=1;Seq=$journalSeq;PreviousHash=$history.LastHash;RunId=$runId;ObservationsText=$observationsText;JsonText=$json;CsvText=$csv;NoticesText=$noticesText;Report=$report}
        $journalFolder=Join-Path $directory 'journal'
        [void][IO.Directory]::CreateDirectory($journalFolder)
        Write-CWNewText (Join-Path $journalFolder ($journalSeq.ToString('D8')+'.json')) (ConvertTo-Json -InputObject $journal -Depth 100)
        [void][IO.Directory]::CreateDirectory($runDirectory)
        Write-CWNewText (Join-Path $runDirectory 'observations.json') $observationsText
        Write-CWNewText (Join-Path $runDirectory 'candidates.json') $json
        Write-CWNewText (Join-Path $runDirectory 'candidates.csv') $csv -Bom
        Write-CWNewText (Join-Path $runDirectory 'notices.json') $noticesText
        # The Commit entry publishes the run. The review ledger and the checkpoints after
        # it are derived from the history: one that cannot be replaced now is caught up
        # by the next command.
        $commit=Add-CWRunCommit -Directory $directory -History $history -RunId $runId
        Sync-CWHistoryProjection -Directory $directory -History $history -State $reviewState -Apply 'Update-CWReviewState'
        Save-CWProjection -Directory $directory -Name 'review-state.json' -State $reviewState -Notes $projectionNotes
        # The checkpoints already include this run's observations.
        $state.LedgerSeq=$commit.Seq
        $state.LedgerHash=$commit.Hash
        Save-CWProjection -Directory $directory -Name 'state.json' -State $state -Notes $projectionNotes
        $report.ProjectionNotes=@($projectionNotes.ToArray())
        $refreshErrors = New-Object 'Collections.Generic.List[string]'
        $reviewViews=Write-CWReviewViews -Directory $directory -State $reviewState
        $report.ReviewTotalCount=$reviewViews.Total
        $report.ReviewPendingCount=$reviewViews.Pending
        foreach ($viewError in $reviewViews.Errors) { $refreshErrors.Add($viewError) }
        try { Write-CWAtomicText (Join-Path $directory 'latest.json') $json } catch { $refreshErrors.Add('latest.json: ' + $_.Exception.Message) }
        try { Write-CWAtomicText (Join-Path $directory 'latest.csv') $csv -Bom } catch { $refreshErrors.Add('latest.csv: ' + $_.Exception.Message) }
        if ($refreshErrors.Count -gt 0) {
            if ($report.Status -eq 'Success') { $report.Status='Partial' }
            $report.ExitCode=2
            $report.LatestRefreshErrors=@($refreshErrors.ToArray())
        }
        try { Write-CWAtomicText (Join-Path $directory 'status.json') (ConvertTo-Json -InputObject $report -Depth 100) }
        catch {
            $refreshErrors.Add('status.json: ' + $_.Exception.Message)
            if ($report.Status -eq 'Success') { $report.Status='Partial' }
            $report.ExitCode=2
            $report.LatestRefreshErrors=@($refreshErrors.ToArray())
        }
        # The run's own report is written once, last: it marks the commit finished.
        Write-CWNewText (Join-Path $runDirectory 'status.json') (ConvertTo-Json -InputObject $report -Depth 100)
        return $report
    }
    finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Invoke-CWHttpText {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Url,[Parameter(Mandatory=$true)][hashtable]$ClientState)
    $uri = [Uri]$Url
    if ($uri.Scheme -ne 'https') { throw 'Only HTTPS source URLs are supported.' }
    $isNvd = $uri.Host -eq 'services.nvd.nist.gov'
    for ($attempt=0;$attempt -lt 4;$attempt++) {
        if ($isNvd -and $ClientState.LastNvdRequestUtc) {
            $elapsed = ([DateTimeOffset]::UtcNow - $ClientState.LastNvdRequestUtc).TotalMilliseconds
            $delay = [int][Math]::Ceiling(6500-$elapsed)
            if ($delay -gt 0) { Start-Sleep -Milliseconds $delay }
        }
        $headers = @{'Accept'='application/json, application/xml, text/html, */*'}
        if ($isNvd -and $ClientState.NvdApiKey) { $headers['apiKey']=[string]$ClientState.NvdApiKey }
        if ($isNvd) { $ClientState.LastNvdRequestUtc=[DateTimeOffset]::UtcNow }
        try {
            $response = Invoke-WebRequest -Uri $Url -Headers $headers -UserAgent 'CriticalWatch/2.1 (public vulnerability collection)' -UseBasicParsing -TimeoutSec $ClientState.TimeoutSeconds -ErrorAction Stop
            break
        }
        catch {
            $status = 0
            $responseProperty=$_.Exception.PSObject.Properties['Response']
            if ($responseProperty -and $responseProperty.Value) {
                $statusProperty=$responseProperty.Value.PSObject.Properties['StatusCode']
                if ($statusProperty -and $null -ne $statusProperty.Value) { $status=[int]$statusProperty.Value }
            }
            $retryable = $status -eq 0 -or $status -eq 408 -or $status -eq 429 -or $status -ge 500
            if (-not $retryable -or $attempt -ge 3) { throw }
            Start-Sleep -Seconds ([Math]::Min(30,5*[Math]::Pow(2,$attempt)))
        }
    }
    return (ConvertFrom-CWHttpResponse -Response $response -Url $uri)
}
