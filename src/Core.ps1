. (Join-Path $PSScriptRoot 'Review.ps1')
. (Join-Path $PSScriptRoot 'Http.ps1')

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
    param([string]$Path, [AllowEmptyString()][string]$Text, [switch]$Bom)
    $temporary = $Path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::WriteAllText($temporary, $Text, (New-Object Text.UTF8Encoding([bool]$Bom)))
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temporary, $Path, [NullString]::Value) }
        else { [IO.File]::Move($temporary, $Path) }
    }
    finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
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

function Update-CWLegacyEvidence {
    param($Stored,$Current,$CurrentDetails,[string]$DetailsField)
    # Repair only representations confirmed by the newly fetched evidence.
    # All other differences, including a genuine title or package edit, survive.
    if ($Stored.Title -cne $Current.Title) {
        $oldDecoding=[Text.Encoding]::GetEncoding(28591).GetString([Text.Encoding]::UTF8.GetBytes($Current.Title))
        if ([string]::Equals($Stored.Title,$oldDecoding,[StringComparison]::Ordinal)) { $Stored.Title=$Current.Title }
    }
    if ($Current.Source -eq 'AmazonLinux2023') {
        # Older versions joined ALAS package names in culture order, which differs
        # between engines. Adopt the ordinal text only when the names are the same.
        $oldText=$Stored[$DetailsField]
        if ($oldText -isnot [string] -or $CurrentDetails -isnot [string] -or $oldText -ceq $CurrentDetails) { return }
        $oldNames=[string[]]($oldText -split ', ')
        $newNames=[string[]]($CurrentDetails -split ', ')
        [array]::Sort($oldNames,[StringComparer]::Ordinal)
        [array]::Sort($newNames,[StringComparer]::Ordinal)
        if (($oldNames -join "`n") -cne ($newNames -join "`n")) { return }
        if ($Stored.Title -ceq ([string]$Current.RecordId+' - '+$oldText)) { $Stored.Title=$Current.Title }
        $Stored[$DetailsField]=$CurrentDetails
        return
    }
    if ($Current.Source -ne 'RedHat') { return }
    $details=$Stored[$DetailsField]
    if ($details -isnot [Collections.IDictionary] -or $CurrentDetails -isnot [Collections.IDictionary]) { return }
    $oldNames=[string[]]$details['AffectedPackages']
    $newNames=[string[]]$CurrentDetails['AffectedPackages']
    if ($null -eq $oldNames -or $null -eq $newNames -or $oldNames.Count -ge $newNames.Count) { return }
    $exact=[Collections.Generic.HashSet[string]]::new($newNames,[StringComparer]::Ordinal)
    $folded=[Collections.Generic.HashSet[string]]::new($oldNames,[StringComparer]::OrdinalIgnoreCase)
    if ($exact.IsSupersetOf($oldNames) -and $folded.SetEquals($newNames)) { $details.AffectedPackages=$newNames }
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
    $meetsThreshold=$isCritical -or ($null -ne $maximum -and $maximum -ge 9.0)
    if (-not $meetsThreshold -and -not $AllowNonMatching) { return $null }
    $reasons = @()
    if ($null -ne $maximum -and $maximum -ge 9.0) { $reasons += 'CvssAtLeast9' }
    if ($isCritical) { $reasons += 'PublishedCritical' }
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
        [ValidateRange(0,168)][int]$OverlapHours=2
    )
    $ErrorActionPreference = 'Stop'
    if ($SourceFetchers.Count -eq 0) { throw 'At least one source is required.' }
    $directory = [IO.Path]::GetFullPath($OutputDirectory)
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    $lock = $null
    try {
        try { $lock = [IO.File]::Open((Join-Path $directory '.collector.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
        catch { throw 'Another collector is using this output directory, or the directory is not writable.' }
        $recoveredCommit=Repair-CWPendingCommit -Directory $directory
        $statePath = Join-Path $directory 'state.json'
        $state = @{SchemaVersion=2;Sources=@{}}
        if (Test-Path -LiteralPath $statePath) {
            $state = ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $statePath))
            if ($state.SchemaVersion -ne 2 -or $state.Sources -isnot [Collections.IDictionary]) { throw 'Unsupported or invalid state.json (only schema version 2 is supported). Preserve the file and use a different output directory if restarting.' }
        }
        $reviewState=Read-CWReviewState -Directory $directory
        Import-CWReviewRuns -Directory $directory -State $reviewState
        $runId = (Get-CWRunIdPrefix $NowUtc) + '-' + [guid]::NewGuid().ToString('N').Substring(0,8)
        $runDirectory = Join-Path (Join-Path $directory 'runs') $runId
        [IO.Directory]::CreateDirectory($runDirectory) | Out-Null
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
            }
            $sourceState = ConvertTo-CWHashtable $state.Sources[$source]
            if ($sourceState.Seen -isnot [Collections.IDictionary]) { throw ('Invalid state for source ' + $source) }
            $isFirst = -not $sourceState.LastSuccessUtc
            $sourceCutoff = $cutoff
            if ($sourceState.BootstrapSinceUtc) { $sourceCutoff = [DateTimeOffset]::Parse($sourceState.BootstrapSinceUtc) }
            $since = $sourceCutoff
            if ($sourceState.LastSuccessUtc) { $since = [DateTimeOffset]::Parse($sourceState.LastSuccessUtc).AddHours(-$OverlapHours) }
            if ($since -ge $NowUtc) { throw ('Source checkpoint is in the future: ' + $source + '. Check the system clock.') }
            try {
                $result = & $SourceFetchers[$sourceName] $since $NowUtc @($sourceState.Seen.Keys)
                if ($null -eq $result -or $null -eq $result.PSObject.Properties['Items']) { throw 'Source did not return an Items collection.' }
                $sourceEvents = New-Object 'Collections.Generic.List[object]'
                $sourceObserved = New-Object 'Collections.Generic.List[string]'
                $migratedReviewRecords=@{}
                $unique = @{}
                foreach ($rawItem in @($result.Items)) {
                    $rawIdentity=ConvertTo-CWHashtable $rawItem
                    $allowNonMatching=$sourceState.Seen.ContainsKey([string]$rawIdentity['RecordId'])
                    $item = ConvertTo-CWCandidate -Item $rawItem -Source $source -AllowNonMatching:$allowNonMatching
                    if ($null -eq $item) { continue }
                    $unique[$item.RecordId] = $item
                }
                foreach ($id in ($unique.Keys | Sort-Object)) {
                    $item = $unique[$id]
                    $fingerprint = Get-CWValueHash $item
                    $known = $sourceState.Seen.ContainsKey($id)
                    $seen=$sourceState.Seen[$id]
                    if ($known -and $seen.Hash -notlike 'v2:*' -and $seen['Record']) {
                        Update-CWLegacyEvidence $seen.Record $item $item.ContentFingerprintData 'ContentFingerprintData'
                        $seen.Hash=Get-CWValueHash $seen.Record
                    }
                    $reappeared = $known -and $result.Mode -eq 'Snapshot' -and $sourceState.Seen[$id].ContainsKey('Present') -and -not $sourceState.Seen[$id].Present
                    $reviewKey=$source+':'+$id
                    $durableRecord=$reviewState.Records[$reviewKey]
                    if ($durableRecord -and ($durableRecord.Fingerprint -notlike 'v2:*' -or $durableRecord['LegacyEvidence'])) {
                        # Commit the migration only after this source has completed.
                        $durableRecord=ConvertTo-CWHashtable $durableRecord
                        Update-CWLegacyEvidence $durableRecord.Record $item $item.ContentFingerprintData 'SourceDetails'
                        $durableRecord.Fingerprint=Get-CWValueHash (Get-CWSemanticRecord $durableRecord.Record)
                        $durableRecord.Remove('LegacyEvidence')
                        $migratedReviewRecords[$reviewKey]=$durableRecord
                    }
                    $durableDifference=$durableRecord -and $durableRecord.Fingerprint -ne (Get-CWValueHash (Get-CWSemanticRecord $item))
                    $changed = $durableDifference -or -not $known -or $sourceState.Seen[$id].Hash -ne $fingerprint -or $reappeared
                    $emit = $changed
                    if ($isFirst) {
                        $dates = @()
                        foreach ($dateText in @($item.PublishedAt,$item.UpdatedAt)) {
                            if ($dateText) { $dates += [DateTimeOffset]::Parse([string]$dateText) }
                        }
                        # Keep undated candidates; never guess that an undated record is old.
                        if ($dates.Count -gt 0 -and @($dates | Where-Object { $_ -ge $sourceCutoff }).Count -eq 0) { $emit = $false }
                    }
                    $firstSeen = $NowUtc.ToString('o')
                    if ($known) { $firstSeen = $sourceState.Seen[$id].FirstSeenUtc }
                    $sourceState.Seen[$id] = @{Hash=$fingerprint;FirstSeenUtc=$firstSeen;LastSeenUtc=$NowUtc.ToString('o');Present=$true;Record=(ConvertTo-CWHashtable $item)}
                    if (-not $emit -and $reviewState.Records.ContainsKey($reviewKey)) { $sourceObserved.Add($reviewKey) }
                    if ($emit) {
                        $previous=$null
                        if ($known) { $previous=$seen['Record'] }
                        if ($durableRecord) { $previous=$durableRecord.Record }
                        $assessment=Get-CWChangeAssessment -Previous $previous -Current $item
                        if (-not $known) { $assessment=[pscustomobject]@{Kind='NewCandidate';Reasons=@('NewCandidate');NeedsReview=$true} }
                        if ($reappeared) { $assessment=[pscustomobject]@{Kind='Reappeared';Reasons=@('Reappeared')+@($assessment.Reasons | Where-Object {$_ -ne 'TimestampOnly'});NeedsReview=$true} }
                        $event = [ordered]@{ChangeType=$(if($reappeared){'Reappeared'}elseif($known){'Updated'}else{'New'});ObservedAt=$NowUtc.ToString('o');TriageStatus='SeeReviewState';ChangeKind=$assessment.Kind;ChangeReasons=$assessment.Reasons;NeedsReview=$assessment.NeedsReview}
                        foreach ($property in $item.PSObject.Properties) {
                            if ($property.Name -eq 'ContentFingerprintData') { $event['SourceDetails'] = $property.Value }
                            else { $event[$property.Name] = $property.Value }
                        }
                        $sourceEvents.Add([pscustomobject]$event)
                    }
                }
                if ($result.Mode -eq 'Snapshot') {
                    foreach ($seenId in $sourceState.Seen.Keys) {
                        if (-not $unique.ContainsKey($seenId)) {
                            $seen=$sourceState.Seen[$seenId]
                            $wasPresent=-not $seen.ContainsKey('Present') -or $seen.Present
                            if ($wasPresent -and $reviewState.Records.ContainsKey($source+':'+$seenId)) {
                                $missing=$seen['Record']
                                if ($null -eq $missing -and $reviewState.Records.ContainsKey($source+':'+$seenId)) { $missing=$reviewState.Records[$source+':'+$seenId].Record }
                                if ($null -ne $missing) {
                                    $missing=ConvertTo-CWHashtable $missing
                                    $missing.ObservationStatus='NotInLatestCandidateSnapshot'
                                    $event=[ordered]@{ChangeType='NoLongerListed';ChangeKind='UnclassifiedChange';ChangeReasons=@('CandidateNoLongerListed');NeedsReview=$true;ObservedAt=$NowUtc.ToString('o');TriageStatus='SeeReviewState'}
                                    foreach ($field in $missing.Keys) {
                                        if ($field -eq 'ContentFingerprintData') { $event['SourceDetails']=$missing[$field] }
                                        else { $event[$field]=$missing[$field] }
                                    }
                                    $sourceEvents.Add([pscustomobject]$event)
                                    $seen.Record=$missing
                                }
                            }
                            $seen.Present=$false
                        }
                    }
                }
                $sourceState.LastSuccessUtc = $NowUtc.ToString('o')
                $state.Sources[$source] = $sourceState
                foreach ($key in $migratedReviewRecords.Keys) { $reviewState.Records[$key]=$migratedReviewRecords[$key] }
                foreach ($event in $sourceEvents) { $candidates.Add($event) }
                foreach ($key in $sourceObserved) { $observedRecords.Add($key) }
                $warnings = @()
                if ($result.PSObject.Properties['Warnings']) { $warnings = @($result.Warnings | Where-Object { $_ }) }
                $statuses.Add([pscustomobject][ordered]@{Source=$source;Status='Success';CheckedFrom=$since.ToString('o');CheckedThrough=$NowUtc.ToString('o');MatchingRecords=$unique.Count;NewOrUpdated=$sourceEvents.Count;Warnings=$warnings;Error=$null})
            }
            catch {
                $statuses.Add([pscustomobject][ordered]@{Source=$source;Status='Failed';CheckedFrom=$since.ToString('o');CheckedThrough=$NowUtc.ToString('o');MatchingRecords=$null;NewOrUpdated=0;Warnings=@();Error=$_.Exception.Message;ErrorType=$_.Exception.GetType().FullName;ErrorId=$_.FullyQualifiedErrorId;ErrorScript=[IO.Path]::GetFileName([string]$_.InvocationInfo.ScriptName);ErrorLine=$_.InvocationInfo.ScriptLineNumber})
            }
        }
        $failures = @($statuses | Where-Object {$_.Status -eq 'Failed'}).Count
        $runStatus = 'Success'
        if ($failures -eq $SourceFetchers.Count) { $runStatus='Failed' }
        elseif ($failures -gt 0) { $runStatus='Partial' }
        $exitCode = 0
        if ($failures -gt 0) { $exitCode=2 }
        $report = [pscustomobject][ordered]@{SchemaVersion=2;RunId=$runId;StartedAt=$NowUtc.ToString('o');FinishedAt=[DateTimeOffset]::UtcNow.ToString('o');Status=$runStatus;CollectionStatus=$runStatus;ExitCode=$exitCode;CandidateCount=$candidates.Count;RecoveredPendingCommit=[bool]$recoveredCommit;ReviewTotalCount=0;ReviewPendingCount=0;ReviewRequiredChanges=@($candidates | Where-Object {$_.NeedsReview}).Count;Sources=@($statuses.ToArray());RunDirectory=$runDirectory;LatestRefreshErrors=@()}
        $payload = [ordered]@{SchemaVersion=2;EvidenceVersion=2;RunId=$runId;ObservedAt=$NowUtc.ToString('o');Status=$runStatus;Items=@($candidates.ToArray());ObservedRecords=@($observedRecords.ToArray())}
        $json = ConvertTo-Json -InputObject $payload -Depth 100
        $csv = Get-CWCsvText -Items $candidates.ToArray()
        # Prepare an atomic recovery journal before publishing evidence or checkpoints.
        $pending=@{SchemaVersion=1;RunId=$runId;State=$state;Payload=$payload;JsonText=$json;CsvText=$csv;Report=$report}
        Write-CWAtomicText (Join-Path $directory 'pending-commit.json') (ConvertTo-Json -InputObject $pending -Depth 100)
        # Immutable run output is available before advancing checkpoints.
        Write-CWAtomicText (Join-Path $runDirectory 'candidates.json') $json
        Write-CWAtomicText (Join-Path $runDirectory 'candidates.csv') $csv -Bom
        # Review evidence is committed before checkpoints; repeated history replay is idempotent.
        Import-CWReviewRuns -Directory $directory -State $reviewState
        Write-CWAtomicText (Join-Path $directory 'review-state.json') (ConvertTo-Json -InputObject $reviewState -Depth 100)
        Write-CWAtomicText $statePath (ConvertTo-Json -InputObject $state -Depth 100)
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
        $reportJson=ConvertTo-Json -InputObject $report -Depth 100
        Write-CWAtomicText (Join-Path $runDirectory 'status.json') $reportJson
        try { Write-CWAtomicText (Join-Path $directory 'status.json') $reportJson }
        catch {
            $refreshErrors.Add('status.json: ' + $_.Exception.Message)
            if ($report.Status -eq 'Success') { $report.Status='Partial' }
            $report.ExitCode=2
            $report.LatestRefreshErrors=@($refreshErrors.ToArray())
            Write-CWAtomicText (Join-Path $runDirectory 'status.json') (ConvertTo-Json -InputObject $report -Depth 100)
        }
        Remove-Item -LiteralPath (Join-Path $directory 'pending-commit.json') -Force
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
            return (ConvertFrom-CWHttpResponse -Response $response)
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
}
