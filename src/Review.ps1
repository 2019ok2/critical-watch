# Human decisions are separate from source checkpoints. Immutable run files are
# replayable; the review ledger is updated under the collector's directory lock.
function ConvertFrom-CWJsonText {
    param([string]$Text)
    # Keep a top-level JSON array as one array, as Windows PowerShell 5.1 does.
    # PowerShell 7 otherwise turns [] into null and one row into a bare object.
    $parameters=@{InputObject=$Text}
    $available=(Get-Command ConvertFrom-Json).Parameters
    if ($available.ContainsKey('DateKind')) { $parameters['DateKind']='String' }
    if ($available.ContainsKey('NoEnumerate')) { $parameters['NoEnumerate']=$true }
    return ,(ConvertFrom-Json @parameters)
}

function Get-CWReviewRecord {
    param($Value)
    $inputMap=ConvertTo-CWHashtable $Value
    $record=[ordered]@{}
    foreach ($name in @('Source','RecordId','RecordType','CveIds','Title','Severity','SeverityScope','MaxCvss','CvssScores','PublishedAt','UpdatedAt','Url','Products','MatchReasons','ObservationStatus')) {
        $record[$name]=$inputMap[$name]
    }
    if (-not $record.ObservationStatus) { $record.ObservationStatus='Observed' }
    $record.MeetsThreshold=([string]$record.Severity).Trim() -ieq 'Critical' -or @($record.CvssScores | Where-Object {$_.Score -ge 9.0}).Count -gt 0
    $record.SourceDetails=$inputMap['SourceDetails']
    if ($inputMap.ContainsKey('ContentFingerprintData')) { $record.SourceDetails=$inputMap['ContentFingerprintData'] }
    return $record
}

function Get-CWSemanticRecord {
    param($Value)
    $record=ConvertTo-CWHashtable (Get-CWReviewRecord $Value)
    $record.Remove('PublishedAt');$record.Remove('UpdatedAt')
    return $record
}

function Get-CWChangeAssessment {
    param($Previous,$Current)
    if ($null -eq $Previous) {
        return [pscustomobject]@{Kind='UnclassifiedChange';Reasons=@('PreviousContentUnavailable');NeedsReview=$true}
    }
    $before=Get-CWSemanticRecord $Previous
    $after=Get-CWSemanticRecord $Current
    if ((Get-CWValueHash $before) -eq (Get-CWValueHash $after)) {
        return [pscustomobject]@{Kind='MetadataOnly';Reasons=@('TimestampOnly');NeedsReview=$false}
    }
    $reasons=New-Object 'Collections.Generic.List[string]'
    if ((Get-CWValueHash $before.CvssScores CvssScores) -ne (Get-CWValueHash $after.CvssScores CvssScores)) { $reasons.Add('ScoreChanged') }
    if ($before.Severity -ne $after.Severity -or $before.SeverityScope -ne $after.SeverityScope) {
        if ($before.Severity -ine 'Critical' -and $after.Severity -ieq 'Critical') { $reasons.Add('BecameCritical') }
        else { $reasons.Add('SeverityChanged') }
    }
    if ((Get-CWValueHash $before.Products Products) -ne (Get-CWValueHash $after.Products Products)) { $reasons.Add('AffectedProductsChanged') }
    if ((Get-CWValueHash $before.CveIds CveIds) -ne (Get-CWValueHash $after.CveIds CveIds)) { $reasons.Add('CveAssociationChanged') }
    if ($before.ObservationStatus -ne $after.ObservationStatus) {
        if ($after.ObservationStatus -eq 'NotInLatestCandidateSnapshot') { $reasons.Add('CandidateNoLongerListed') }
        else { $reasons.Add('Reappeared') }
    }
    if ($before.MeetsThreshold -and -not $after.MeetsThreshold) { $reasons.Add('NoLongerMeetsThreshold') }
    $unknown=$false
    foreach ($field in @('Title','Url','RecordType')) {
        if ((Get-CWValueHash $before[$field]) -ne (Get-CWValueHash $after[$field])) { $unknown=$true }
    }
    if ((Get-CWValueHash $before.SourceDetails) -ne (Get-CWValueHash $after.SourceDetails)) {
        if ($before.SourceDetails -is [Collections.IDictionary] -and $after.SourceDetails -is [Collections.IDictionary]) {
            $keys=@(@($before.SourceDetails.Keys)+@($after.SourceDetails.Keys) | Sort-Object -Unique)
            foreach ($key in $keys) {
                if ((Get-CWValueHash $before.SourceDetails[$key] $key) -eq (Get-CWValueHash $after.SourceDetails[$key] $key)) { continue }
                switch -Regex ($key) {
                    # Red Hat keeps its CVSS vectors as Cvss3Vector and Cvss2Vector.
                    '^(CvssMetrics|Scores|ScoreProducts|Vectors|Cvss3Vector|Cvss2Vector)$' { $reasons.Add('ScoreContextChanged');break }
                    '^(Configurations|ProductStatus|KnownAffected|AffectedProducts|AffectedPackages|Packages)$' { $reasons.Add('AffectedProductsChanged');break }
                    '^(Remediations|Advisories)$' { $reasons.Add('RemediationChanged');break }
                    default { $unknown=$true }
                }
            }
        }
        else { $unknown=$true }
    }
    if ($unknown -or $reasons.Count -eq 0) { $reasons.Add('ChangeContentUnconfirmed') }
    $kind='SubstantiveChange'
    if ($unknown -or $reasons -contains 'ChangeContentUnconfirmed') { $kind='UnclassifiedChange' }
    return [pscustomobject]@{Kind=$kind;Reasons=@($reasons.ToArray() | Sort-Object -Unique);NeedsReview=$true}
}

function Read-CWReviewState {
    param([string]$Directory)
    $path=Join-Path $Directory 'review-state.json'
    if (-not (Test-Path -LiteralPath $path)) { return @{SchemaVersion=1;Records=@{};Items=@{};AppliedRuns=@{}} }
    $state=ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $path))
    if ($state.SchemaVersion -ne 1 -or $state.Records -isnot [Collections.IDictionary] -or $state.Items -isnot [Collections.IDictionary] -or $state.AppliedRuns -isnot [Collections.IDictionary]) {
        throw 'Invalid review-state.json. Preserve it; do not reset human decisions automatically.'
    }
    foreach ($entry in $state.Items.Values) {
        if ($entry.Status -notin @('未確認','確認中','確認済み') -or $entry.Revision -lt 1 -or $null -eq $entry.RecordKeys) {
            throw 'Invalid human review entry. Preserve review-state.json for recovery.'
        }
    }
    return $state
}

function Get-CWReviewIds {
    param($Record)
    $ids=@($Record.CveIds | Where-Object { $_ -match '^CVE-\d{4}-\d{4,}$' } | ForEach-Object { ([string]$_).ToUpperInvariant() } | Sort-Object -Unique)
    if ($ids.Count -gt 0) { return $ids }
    return ('Advisory:'+ $Record.Source + ':' + $Record.RecordId)
}

function Add-CWReviewEvent {
    param([hashtable]$State,$Event,[switch]$LegacyEvidence)
    $value=ConvertTo-CWHashtable $Event
    if (-not $value['Source'] -or -not $value['RecordId'] -or -not $value['ObservedAt']) { throw 'Invalid archived candidate identity or observation time.' }
    $record=Get-CWReviewRecord $value
    $key=[string]$record.Source+':'+[string]$record.RecordId
    $observed=[DateTimeOffset]::Parse([string]$value.ObservedAt)
    $fingerprint=Get-CWValueHash (Get-CWSemanticRecord $record)
    $existing=$State.Records[$key]
    # Replayed older history must never replace evidence already seen later.
    if ($existing -and $observed -lt [DateTimeOffset]::Parse([string]$existing.ObservedAt)) { return }
    if ($existing -and ($existing.Fingerprint -notlike 'v2:*' -or $existing['LegacyEvidence'])) {
        Update-CWLegacyEvidence $existing.Record $record $record.SourceDetails 'SourceDetails'
        $existing.Fingerprint=Get-CWValueHash (Get-CWSemanticRecord $existing.Record)
    }
    $same=$existing -and $existing.Fingerprint -eq $fingerprint
    $returned=$existing -and $value['ChangeType'] -eq 'Reappeared' -and $observed -gt [DateTimeOffset]::Parse([string]$existing.ObservedAt)
    $ids=@(Get-CWReviewIds $record)
    $oldIds=@()
    if ($existing) { $oldIds=@(Get-CWReviewIds $existing.Record) }
    $State.Records[$key]=@{Fingerprint=$fingerprint;ObservedAt=$observed.ToString('o');Record=(ConvertTo-CWHashtable $record)}
    # A new hash of an old archive still represents legacy decoding and
    # package deduplication until this source supplies fresh evidence.
    if ($LegacyEvidence) { $State.Records[$key].LegacyEvidence=$true }
    $reasons=@($value['ChangeReasons'] | Where-Object { $_ })
    if ($reasons.Count -eq 0) { $reasons=@('ImportedHistory') }
    $needsReview=$true
    if ($value.ContainsKey('NeedsReview')) { $needsReview=[bool]$value.NeedsReview }
    if ($existing -and -not $same) {
        $assessment=Get-CWChangeAssessment -Previous $existing.Record -Current $record
        $needsReview=$assessment.NeedsReview
        $reasons=$assessment.Reasons
    }
    # Only a record the source still listed was observed at this time. One that left the
    # candidate snapshot changed now, but was last observed before.
    $listed=$record.ObservationStatus -ne 'NotInLatestCandidateSnapshot'
    foreach ($id in (@($ids)+@($oldIds) | Sort-Object -Unique)) {
        if (-not $State.Items.ContainsKey($id)) {
            $State.Items[$id]=@{
                Id=$id;Status='未確認';Note='';NeedsReview=$true;Revision=1
                FirstSeenUtc=$observed.ToString('o');LastObservedUtc=$observed.ToString('o')
                LastContentChangeUtc=$observed.ToString('o');ReviewedAtUtc=$null;HumanUpdatedAtUtc=$null
                ChangeReasons=$reasons;RecordKeys=@($key)
                EvidenceSnapshots=@{$key=@{Record=(ConvertTo-CWHashtable $record);ObservedAt=$observed.ToString('o')}}
            }
            continue
        }
        $entry=$State.Items[$id]
        if (-not $entry.ContainsKey('EvidenceSnapshots')) { $entry.EvidenceSnapshots=@{} }
        if ($ids -contains $id) { $entry.EvidenceSnapshots[$key]=@{Record=(ConvertTo-CWHashtable $record);ObservedAt=$observed.ToString('o')} }
        elseif ($oldIds -contains $id) { $entry.EvidenceSnapshots[$key]=@{Record=$existing.Record;ObservedAt=$existing.ObservedAt} }
        $newSource=$entry.RecordKeys -notcontains $key
        $entry.RecordKeys=@(@($entry.RecordKeys)+@($key) | Sort-Object -Unique)
        # A CVE the advisory no longer lists was not observed in it now either.
        if ($listed -and $ids -contains $id -and [DateTimeOffset]::Parse([string]$entry.LastObservedUtc) -lt $observed) { $entry.LastObservedUtc=$observed.ToString('o') }
        if ($newSource -or ((-not $same -or $returned) -and $needsReview)) {
            $entry.Revision=[int]$entry.Revision+1
            $entry.NeedsReview=$true
            $entry.LastContentChangeUtc=$observed.ToString('o')
            $entry.ChangeReasons=$reasons
            if ($newSource) { $entry.ChangeReasons=@('AdditionalSourceEvidence')+$reasons }
        }
    }
}

function Import-CWReviewRuns {
    param([string]$Directory,[hashtable]$State)
    $runs=Join-Path $Directory 'runs'
    if (-not (Test-Path -LiteralPath $runs)) { return }
    foreach ($run in (Get-ChildItem -LiteralPath $runs -Directory | Sort-Object Name)) {
        if ($State.AppliedRuns.ContainsKey($run.Name)) { continue }
        $path=Join-Path $run.FullName 'candidates.json'
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $payload=ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $path))
        if ($payload.SchemaVersion -ne 2 -or -not $payload.ContainsKey('Items')) { throw ('Invalid or unsupported archived run: '+$run.Name) }
        $legacy=$null -eq $payload['EvidenceVersion']
        foreach ($event in @($payload.Items)) { Add-CWReviewEvent -State $State -Event $event -LegacyEvidence:$legacy }
        foreach ($key in @($payload['ObservedRecords'] | Where-Object { $_ })) { Set-CWReviewObserved -State $State -Key ([string]$key) -ObservedAt $payload['ObservedAt'] }
        $State.AppliedRuns[$run.Name]=$true
    }
}

function Set-CWReviewObserved {
    # A source returned this record again with the same content. Only the observation
    # time of the items it is currently associated with moves; notes, revisions and the
    # content change time stay as they are.
    param([hashtable]$State,[string]$Key,$ObservedAt)
    if (-not $State.Records.ContainsKey($Key) -or $null -eq $ObservedAt) { return }
    if ($ObservedAt -is [DateTimeOffset]) { $observed=$ObservedAt }
    elseif ($ObservedAt -is [DateTime]) { $observed=[DateTimeOffset]$ObservedAt }
    else { $observed=[DateTimeOffset]::Parse([string]$ObservedAt,[Globalization.CultureInfo]::InvariantCulture) }
    $stored=$State.Records[$Key]
    foreach ($id in @(Get-CWReviewIds $stored.Record)) {
        if (-not $State.Items.ContainsKey($id)) { continue }
        $entry=$State.Items[$id]
        if (@($entry.RecordKeys) -notcontains $Key) { continue }
        if ([DateTimeOffset]::Parse([string]$entry.LastObservedUtc,[Globalization.CultureInfo]::InvariantCulture) -lt $observed) { $entry.LastObservedUtc=$observed.ToString('o') }
    }
}

function Get-CWReasonText {
    param([string[]]$Reasons)
    $labels=@{
        NewCandidate='新しい候補';AdditionalSourceEvidence='情報源の追加';ScoreChanged='CVSS変更'
        ScoreContextChanged='CVSSの条件変更';BecameCritical='Critical評価の追加';SeverityChanged='重要度変更'
        AffectedProductsChanged='影響製品・範囲変更';CveAssociationChanged='CVE対応関係の変更'
        RemediationChanged='修正情報変更';ChangeContentUnconfirmed='変更内容未確認'
        PreviousContentUnavailable='以前の内容との比較不可';TimestampOnly='日時のみ変更'
        Reappeared='取得元の候補一覧に再登場';ImportedHistory='既存履歴から取込'
        CandidateNoLongerListed='取得元の候補一覧から消失・理由未確認';NoLongerMeetsThreshold='最新評価が収集条件外に変更'
    }
    return (@($Reasons | ForEach-Object { if ($labels.ContainsKey($_)) {$labels[$_]} else {$_} }) -join '; ')
}

function Get-CWReviewRows {
    param([hashtable]$State)
    foreach ($id in ($State.Items.Keys | Sort-Object)) {
        $entry=$State.Items[$id]
        $evidence=@()
        foreach ($key in @($entry.RecordKeys | Sort-Object)) {
            if (-not $State.Records.ContainsKey($key)) { throw ('Review evidence missing for '+$id) }
            $stored=$State.Records[$key]
            $currentAssociation=(@(Get-CWReviewIds $stored.Record) -contains $id)
            if (-not $currentAssociation -and $entry.ContainsKey('EvidenceSnapshots') -and $entry.EvidenceSnapshots.ContainsKey($key)) { $stored=$entry.EvidenceSnapshots[$key] }
            $record=ConvertTo-CWHashtable (Get-CWReviewRecord $stored.Record)
            $record.ObservedAt=$stored.ObservedAt
            $record.CurrentAssociation=$currentAssociation
            $evidence+=[pscustomobject]$record
        }
        $currentEvidence=@($evidence | Where-Object {$_.CurrentAssociation -and $_.ObservationStatus -eq 'Observed'})
        $scores=@($currentEvidence | ForEach-Object { $_.CvssScores } | Where-Object { $null -ne $_ })
        # Scores are hashtables here; Windows PowerShell 5.1 Measure-Object cannot read their keys.
        $maximum=$null
        foreach ($score in $scores) {
            $value=$null
            if ($score -is [Collections.IDictionary]) { $value=$score['Score'] } else { $value=$score.Score }
            if ($null -ne $value -and ($null -eq $maximum -or [double]$value -gt $maximum)) { $maximum=[double]$value }
        }
        $cveCritical=@($currentEvidence | Where-Object {$_.SeverityScope -eq 'CVE' -and $_.Severity -ieq 'Critical'}).Count -gt 0
        $advisoryCritical=@($currentEvidence | Where-Object {$_.SeverityScope -eq 'Advisory' -and $_.Severity -ieq 'Critical'}).Count -gt 0
        $meetsThreshold=@($currentEvidence | Where-Object {$_.MeetsThreshold}).Count -gt 0
        $currentMatchState='現在は条件外'
        if ($meetsThreshold) { $currentMatchState='9以上またはCritical' }
        elseif ($currentEvidence.Count -eq 0) { $currentMatchState='現在の情報なし' }
        $workStatus=$entry.Status
        if ($entry.Status -eq '確認済み' -and $entry.NeedsReview) { $workStatus='再確認必要' }
        [pscustomobject][ordered]@{
            Id=$id;Status=$entry.Status;NeedsReview=[bool]$entry.NeedsReview;WorkStatus=$workStatus
            Revision=[int]$entry.Revision;Note=$entry.Note;MaxCvss=$maximum
            HasCveLevelCritical=$cveCritical;HasAdvisoryLevelCritical=$advisoryCritical
            MeetsThreshold=$meetsThreshold;CurrentMatchState=$currentMatchState
            Sources=@($evidence | ForEach-Object {$_.Source} | Sort-Object -Unique)
            Products=@($currentEvidence | ForEach-Object {$_.Products} | Where-Object {$_} | Sort-Object -Unique)
            Titles=@($currentEvidence | ForEach-Object {$_.Title} | Where-Object {$_} | Sort-Object -Unique)
            Urls=@($evidence | ForEach-Object {$_.Url} | Where-Object {$_} | Sort-Object -Unique)
            ChangeReasons=@($entry.ChangeReasons);ChangeSummary=(Get-CWReasonText $entry.ChangeReasons)
            FirstSeenUtc=$entry.FirstSeenUtc;LastObservedUtc=$entry.LastObservedUtc
            LastContentChangeUtc=$entry.LastContentChangeUtc;ReviewedAtUtc=$entry.ReviewedAtUtc
            Evidence=$evidence
        }
    }
}

function Get-CWReviewCsvText {
    param([object[]]$Rows)
    $columns=@('Id','WorkStatus','Status','NeedsReview','Revision','Note','MaxCvss','MeetsThreshold','CurrentMatchState','HasCveLevelCritical','HasAdvisoryLevelCritical','Sources','Products','Titles','Urls','ChangeSummary','FirstSeenUtc','LastObservedUtc','LastContentChangeUtc','ReviewedAtUtc')
    if ($Rows.Count -eq 0) { return (($columns | ForEach-Object {'"'+$_+'"'}) -join ',')+[Environment]::NewLine }
    $values=@(foreach ($row in $Rows) {
        $flat=[ordered]@{}
        foreach ($column in $columns) {
            $value=$row.$column
            if ($value -is [Array]) { $value=$value -join '; ' }
            $flat[$column]=ConvertTo-CWSafeCell $value
        }
        [pscustomobject]$flat
    })
    return (($values | ConvertTo-Csv -NoTypeInformation) -join [Environment]::NewLine)+[Environment]::NewLine
}

function Write-CWReviewViews {
    param([string]$Directory,[hashtable]$State)
    $all=@(Get-CWReviewRows -State $State | Sort-Object @{Expression='NeedsReview';Descending=$true},@{Expression='MaxCvss';Descending=$true},Id)
    $queue=@($all | Where-Object {$_.Status -ne '確認済み' -or $_.NeedsReview})
    $errors=New-Object 'Collections.Generic.List[string]'
    foreach ($view in @(@{Name='review-all';Rows=$all},@{Name='review-queue';Rows=$queue})) {
        $payload=@{SchemaVersion=1;GeneratedAt=[DateTimeOffset]::UtcNow.ToString('o');Items=@($view.Rows)}
        try { Write-CWAtomicText (Join-Path $Directory ($view.Name+'.json')) (ConvertTo-Json -InputObject $payload -Depth 100) } catch { $errors.Add($view.Name+'.json: '+$_.Exception.Message) }
        try { Write-CWAtomicText (Join-Path $Directory ($view.Name+'.csv')) (Get-CWReviewCsvText -Rows $view.Rows) -Bom } catch { $errors.Add($view.Name+'.csv: '+$_.Exception.Message) }
    }
    return [pscustomobject]@{Total=$all.Count;Pending=$queue.Count;Errors=@($errors.ToArray())}
}

function Set-CWReview {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Directory,
        [Parameter(Mandatory=$true)][string]$Id,
        [Parameter(Mandatory=$true)][ValidateSet('未確認','確認中','確認済み')][string]$Status,
        [AllowEmptyString()][string]$Note,
        [int]$ExpectedRevision=-1
    )
    $directoryPath=[IO.Path]::GetFullPath($Directory)
    if (-not (Test-Path -LiteralPath $directoryPath -PathType Container)) { throw 'Collection output directory does not exist.' }
    $lock=$null
    try {
        try { $lock=[IO.File]::Open((Join-Path $directoryPath '.collector.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
        catch { throw 'Collector or another review command is using this directory. Retry after it finishes.' }
        $state=Read-CWReviewState -Directory $directoryPath
        Import-CWReviewRuns -Directory $directoryPath -State $state
        if (-not $state.Items.ContainsKey($Id)) { throw ('Review ID was not found: '+$Id) }
        $entry=$state.Items[$Id]
        if ($ExpectedRevision -ge 0 -and $entry.Revision -ne $ExpectedRevision) { throw ('この行は更新されています。最新の行を確認し、Revision '+$entry.Revision+' を指定してください。') }
        $entry.Status=$Status
        $entry.Revision=[int]$entry.Revision+1
        if ($PSBoundParameters.ContainsKey('Note')) { $entry.Note=$Note }
        $entry.NeedsReview=$Status -ne '確認済み'
        $entry.HumanUpdatedAtUtc=[DateTimeOffset]::UtcNow.ToString('o')
        if ($Status -eq '確認済み') { $entry.ReviewedAtUtc=$entry.HumanUpdatedAtUtc }
        Write-CWAtomicText (Join-Path $directoryPath 'review-state.json') (ConvertTo-Json -InputObject $state -Depth 100)
        $views=Write-CWReviewViews -Directory $directoryPath -State $state
        return [pscustomobject]@{Id=$Id;Status=$Status;Revision=$entry.Revision;Note=$entry.Note;ViewErrors=$views.Errors}
    }
    finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Repair-CWPendingCommit {
    param([string]$Directory)
    $path=Join-Path $Directory 'pending-commit.json'
    if (-not (Test-Path -LiteralPath $path)) { return $false }
    $pending=ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $path))
    if ($pending.SchemaVersion -ne 1 -or $pending.RunId -notmatch '^[A-Za-z0-9-]+$' -or $pending.State.SchemaVersion -ne 2 -or
        $pending.State.Sources -isnot [Collections.IDictionary] -or $pending.Payload.RunId -ne $pending.RunId -or -not $pending.Payload.ContainsKey('Items')) {
        throw 'Invalid pending-commit.json. Preserve the file for recovery.'
    }
    $runDirectory=Join-Path (Join-Path $Directory 'runs') $pending.RunId
    [IO.Directory]::CreateDirectory($runDirectory) | Out-Null
    $archiveJson=Join-Path $runDirectory 'candidates.json'
    $archiveCsv=Join-Path $runDirectory 'candidates.csv'
    if (-not (Test-Path -LiteralPath $archiveJson)) {
        $text=$pending['JsonText']
        if ($null -eq $text) { $text=ConvertTo-Json -InputObject $pending.Payload -Depth 100 }
        Write-CWAtomicText $archiveJson $text
    }
    if (-not (Test-Path -LiteralPath $archiveCsv)) {
        $text=$pending['CsvText']
        if ($null -eq $text) { $text=Get-CWCsvText -Items @($pending.Payload.Items) }
        Write-CWAtomicText $archiveCsv $text -Bom
    }
    $review=Read-CWReviewState -Directory $Directory
    Import-CWReviewRuns -Directory $Directory -State $review
    Write-CWAtomicText (Join-Path $Directory 'review-state.json') (ConvertTo-Json -InputObject $review -Depth 100)
    Write-CWAtomicText (Join-Path $Directory 'state.json') (ConvertTo-Json -InputObject $pending.State -Depth 100)
    $report=$pending['Report']
    if ($null -ne $report) {
        $rows=@(Get-CWReviewRows -State $review)
        $report.ReviewTotalCount=$rows.Count
        $report.ReviewPendingCount=@($rows | Where-Object {$_.Status -ne '確認済み' -or $_.NeedsReview}).Count
        $report.RecoveredAtUtc=[DateTimeOffset]::UtcNow.ToString('o')
        $reportPath=Join-Path $runDirectory 'status.json'
        if (-not (Test-Path -LiteralPath $reportPath)) { Write-CWAtomicText $reportPath (ConvertTo-Json -InputObject $report -Depth 100) }
    }
    Remove-Item -LiteralPath $path -Force
    return $true
}
