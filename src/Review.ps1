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
    foreach ($name in @('Source','RecordId','RecordType','CveIds','Title','Severity','SeverityScope','MaxCvss','CvssScores','PublishedAt','UpdatedAt','Url','Products','MatchReasons','ObservationStatus','MeetsThreshold')) {
        $record[$name]=$inputMap[$name]
    }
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
    $textFields=@('Title','Url','RecordType')
    if ((Get-CWValueHash $before.SourceDetails) -ne (Get-CWValueHash $after.SourceDetails)) {
        if ($before.SourceDetails -is [Collections.IDictionary] -and $after.SourceDetails -is [Collections.IDictionary]) {
            $keys=@(@($before.SourceDetails.Keys)+@($after.SourceDetails.Keys) | Sort-Object -Unique)
            foreach ($key in $keys) {
                if ((Get-CWValueHash $before.SourceDetails[$key] $key) -eq (Get-CWValueHash $after.SourceDetails[$key] $key)) { continue }
                switch -Regex ($key) {
                    # Red Hat keeps its CVSS vectors as Cvss3Vector and Cvss2Vector.
                    '^(CvssMetrics|Scores|ScoreProducts|Vectors|Cvss3Vector|Cvss2Vector)$' { $reasons.Add('ScoreContextChanged');break }
                    '^(Configurations|ProductStatus|KnownAffected|AffectedProducts|AffectedPackages|Packages)$' { $reasons.Add('AffectedProductsChanged');break }
                    '^(Remediations|Advisories|RequiredAction|DueDate)$' { $reasons.Add('RemediationChanged');break }
                    '^KnownRansomwareCampaignUse$' { $reasons.Add('RansomwareUseChanged');break }
                    default { $unknown=$true }
                }
            }
        }
        elseif ($after.Source -eq 'AmazonLinux2023' -and $before.SourceDetails -is [string] -and $after.SourceDetails -is [string]) {
            $reasons.Add('AffectedProductsChanged')
            # ALAS builds the title from the advisory ID and its sorted package names.
            $packageTitles=@(foreach ($record in @($before,$after)) {
                if ($record.SourceDetails) { $record.RecordId + ' - ' + $record.SourceDetails } else { $record.RecordId }
            })
            if ($before.Title -ceq $packageTitles[0] -and $after.Title -ceq $packageTitles[1]) { $textFields=@('Url','RecordType') }
        }
        else { $unknown=$true }
    }
    foreach ($field in $textFields) {
        if ((Get-CWValueHash $before[$field]) -ne (Get-CWValueHash $after[$field])) { $unknown=$true }
    }
    if ($unknown -or $reasons.Count -eq 0) { $reasons.Add('ChangeContentUnconfirmed') }
    $kind='SubstantiveChange'
    if ($unknown -or $reasons -contains 'ChangeContentUnconfirmed') { $kind='UnclassifiedChange' }
    return [pscustomobject]@{Kind=$kind;Reasons=@($reasons.ToArray() | Sort-Object -Unique);NeedsReview=$true}
}

function Read-CWReviewState {
    param([string]$Directory)
    $path=Join-Path $Directory 'review-state.json'
    if (-not (Test-Path -LiteralPath $path)) {
        if ((Test-Path -LiteralPath (Join-Path $Directory 'review-all.json')) -or (Test-Path -LiteralPath (Join-Path $Directory 'review-queue.json'))) {
            throw 'Missing review-state.json. Restore the review ledger from backup to preserve human decisions.'
        }
        return @{SchemaVersion=1;Records=@{};Items=@{};AppliedRuns=@{}}
    }
    $state=ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $path))
    if ($state.SchemaVersion -ne 1 -or $state.Records -isnot [Collections.IDictionary] -or $state.Items -isnot [Collections.IDictionary] -or $state.AppliedRuns -isnot [Collections.IDictionary]) {
        throw 'Invalid review-state.json. Preserve it; do not reset human decisions automatically.'
    }
    foreach ($stored in $state.Records.Values) {
        if ($stored['Fingerprint'] -cnotmatch '^v2:[a-f0-9]{64}$') {
            throw 'Unsupported evidence fingerprint in review-state.json. Preserve the file for recovery.'
        }
        Assert-CWStoredEvidence $stored['Record'] 'SourceDetails' 'review-state.json'
    }
    foreach ($entry in $state.Items.Values) {
        if ($entry.Status -notin @('未確認','確認中','確認済み') -or $entry.Revision -lt 1 -or $entry.RecordKeys -isnot [array] -or $entry['EvidenceSnapshots'] -isnot [Collections.IDictionary]) {
            throw 'Invalid human review entry. Preserve review-state.json for recovery.'
        }
        foreach ($key in $entry.RecordKeys) {
            if (-not $entry.EvidenceSnapshots.ContainsKey($key) -or -not $state.Records.ContainsKey($key)) { throw 'Missing associated evidence in review-state.json.' }
            Assert-CWStoredEvidence $entry.EvidenceSnapshots[$key].Record 'SourceDetails' 'review-state.json'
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
    param([hashtable]$State,$Event)
    $value=ConvertTo-CWHashtable $Event
    $record=Get-CWReviewRecord $value
    $key=[string]$record.Source+':'+[string]$record.RecordId
    $observed=[DateTimeOffset]::Parse([string]$value.ObservedAt)
    $fingerprint=Get-CWValueHash (Get-CWSemanticRecord $record)
    $existing=$State.Records[$key]
    # Replayed older history must never replace evidence already seen later.
    if ($existing -and $observed -lt [DateTimeOffset]::Parse([string]$existing.ObservedAt)) { return }
    $same=$existing -and $existing.Fingerprint -eq $fingerprint
    $returned=$existing -and $value['ChangeType'] -eq 'Reappeared' -and $observed -gt [DateTimeOffset]::Parse([string]$existing.ObservedAt)
    $ids=@(Get-CWReviewIds $record)
    $oldIds=@()
    if ($existing) { $oldIds=@(Get-CWReviewIds $existing.Record) }
    $State.Records[$key]=@{Fingerprint=$fingerprint;ObservedAt=$observed.ToString('o');Record=(ConvertTo-CWHashtable $record)}
    $reasons=$value.ChangeReasons
    $needsReview=$value.NeedsReview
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
        if ($ids -contains $id) { $entry.EvidenceSnapshots[$key]=@{Record=(ConvertTo-CWHashtable $record);ObservedAt=$observed.ToString('o')} }
        elseif ($oldIds -contains $id) { $entry.EvidenceSnapshots[$key]=@{Record=$existing.Record;ObservedAt=$existing.ObservedAt} }
        $newSource=$entry.RecordKeys -notcontains $key
        $entry.RecordKeys=@(@($entry.RecordKeys)+@($key) | Sort-Object -Unique)
        # A CVE the advisory no longer lists was not observed in it now either.
        if ($listed -and $ids -contains $id -and [DateTimeOffset]::Parse([string]$entry.LastObservedUtc) -lt $observed) { $entry.LastObservedUtc=$observed.ToString('o') }
        if ($newSource -or ((-not $same -or $returned) -and $needsReview)) {
            $outstanding=@()
            if ($entry.NeedsReview) { $outstanding=@($entry.ChangeReasons) }
            $entry.Revision=[int]$entry.Revision+1
            $entry.NeedsReview=$true
            $entry.LastContentChangeUtc=$observed.ToString('o')
            if ($newSource) { $outstanding+=@('AdditionalSourceEvidence') }
            $entry.ChangeReasons=@(@($outstanding)+@($reasons) | Select-Object -Unique)
        }
    }
}

function Assert-CWRunPayload {
    param($Payload, [string]$RunId)
    if ($Payload -isnot [Collections.IDictionary] -or $Payload['SchemaVersion'] -ne 2 -or $Payload['EvidenceVersion'] -ne 2 -or
        $Payload['RunId'] -cne $RunId -or $Payload['Items'] -isnot [array] -or $Payload['ObservedRecords'] -isnot [array] -or
        -not $Payload['ObservedAt'] -or $Payload['Status'] -notin @('Success','Partial','Failed')) {
        throw ('Invalid or unsupported archived run: '+$RunId)
    }
    foreach ($event in $Payload.Items) {
        Assert-CWStoredEvidence $event 'SourceDetails' 'archived candidates.json'
        if (-not $event['ObservedAt'] -or $event['NeedsReview'] -isnot [bool] -or $event['ChangeReasons'] -isnot [array] -or
            $event.ChangeReasons.Count -eq 0 -or -not $event['ChangeKind'] -or $event['ChangeType'] -notin @('New','Updated','Reappeared','NoLongerListed')) {
            throw "Unsupported or incomplete archived change in candidates.json for $RunId."
        }
    }
}

function Import-CWReviewRuns {
    # Applies the changes of every committed run the review ledger has not applied yet, in
    # history order. Only runs the history published are read, each checked against the
    # hash its Commit entry saved. Applying is idempotent (AppliedRuns).
    param([string]$Directory,[hashtable]$History,[hashtable]$State)
    foreach ($item in $History.Entries) {
        if ($item.Entry.Type -ne 'Commit') { continue }
        $runId=[string]$item.Entry.RunId
        if ($State.AppliedRuns.ContainsKey($runId)) { continue }
        $payload=ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Read-CWCommittedRunFile -Directory $Directory -Commit $item.Entry -Name 'candidates.json'))
        Assert-CWRunPayload $payload $runId
        foreach ($event in $payload.Items) { Add-CWReviewEvent -State $State -Event $event }
        foreach ($key in $payload.ObservedRecords) { Set-CWReviewObserved -State $State -Key $key -ObservedAt $payload.ObservedAt }
        $State.AppliedRuns[$runId]=$true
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
        RansomwareUseChanged='ランサムウェア攻撃での悪用情報の変更'
        ScoreContextChanged='CVSSの条件変更';BecameCritical='Critical評価の追加';SeverityChanged='重要度変更'
        AffectedProductsChanged='影響製品・範囲変更';CveAssociationChanged='CVE対応関係の変更'
        RemediationChanged='修正情報変更';ChangeContentUnconfirmed='変更内容未確認'
        TimestampOnly='日時のみ変更'
        Reappeared='取得元の候補一覧に再登場'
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
            if (-not $currentAssociation) { $stored=$entry.EvidenceSnapshots[$key] }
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
        if (@($currentEvidence | Where-Object Source -eq 'CISAKEV').Count -gt 0) { $currentMatchState='悪用確認（CISA KEV）' }
        elseif ($meetsThreshold) { $currentMatchState='9以上またはCritical' }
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
        # A stopped collection is completed first, so a decision always follows the runs
        # saved before it.
        [void](Repair-CWPendingCommit -Directory $directoryPath)
        $history=Read-CWHistory -Directory $directoryPath
        Assert-CWHistoryComplete -Directory $directoryPath -History $history
        $state=Read-CWReviewState -Directory $directoryPath
        Import-CWReviewRuns -Directory $directoryPath -History $history -State $state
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

function Test-CWNoticeText {
    param($Value, [int]$MaxLength)
    return ($Value -is [string] -and -not [string]::IsNullOrWhiteSpace($Value) -and $Value.Length -le $MaxLength -and $Value -notmatch '[\x00-\x1f\x7f]')
}

function Assert-CWRunNotices {
    # runs/<id>/notices.json is the notification decision saved with the collection.
    # Teams and the Windows monitor deliver it; neither decides again. It is written
    # once, inside the commit journal, and never changed afterwards.
    param($Notices, [string]$RunId)
    $fail = { param($What) throw ('Invalid notices.json for ' + $RunId + ': ' + $What) }
    if ($Notices -isnot [Collections.IDictionary] -or $Notices['SchemaVersion'] -ne 1) { & $fail 'unsupported version' }
    if ($Notices['RunId'] -isnot [string] -or $Notices.RunId -cne $RunId) { & $fail 'run id' }
    $instant = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$Notices['StartedAt'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$instant)) { & $fail 'start time' }
    $items = $Notices['Items']
    if ($items -isnot [array]) { & $fail 'items' }
    foreach ($item in $items) {
        if ($item -isnot [Collections.IDictionary] -or -not (Test-CWNoticeText $item['Key'] 300) -or -not (Test-CWNoticeText $item['Label'] 300) -or
            $item['Critical'] -isnot [bool] -or $item['CveLevelCritical'] -isnot [bool] -or $item['Title'] -isnot [string] -or $item['RecordType'] -isnot [string]) { & $fail 'item fields' }
        $score = $item['MaxCvss']
        if ($null -ne $score -and $score -isnot [double] -and $score -isnot [decimal] -and $score -isnot [int] -and $score -isnot [long]) { & $fail 'item score' }
        foreach ($name in @('Targets','Sources','Changes','CveIds')) {
            if ($item[$name] -isnot [array]) { & $fail ('item ' + $name) }
            foreach ($entry in $item[$name]) { if (-not (Test-CWNoticeText $entry 300)) { & $fail ('item ' + $name) } }
        }
        if ($item['Links'] -isnot [array]) { & $fail 'item links' }
        foreach ($link in $item.Links) {
            if ($link -isnot [Collections.IDictionary] -or -not (Test-CWNoticeText $link['Source'] 64) -or [string]$link['Url'] -notmatch '^https://') { & $fail 'item link' }
        }
    }
    $summary = $Notices['Summary']
    if ($summary -isnot [Collections.IDictionary] -or ($summary['Count'] -isnot [int] -and $summary['Count'] -isnot [long]) -or $summary.Count -ne $items.Count) { & $fail 'summary count' }
    if ($summary.Count -eq 0) { if ($summary.Contains('Example')) { & $fail 'summary example' } }
    elseif (-not (Test-CWNoticeText $summary['Example'] 256)) { & $fail 'summary example' }
}

function Repair-CWPendingCommit {
    # pending-commit.json holds everything one collection saves. A collector that stopped
    # part way leaves it, and the next command that takes the lock completes the same
    # commit from it: the run files, the Commit entry that publishes them, and the review
    # ledger. Run files that differ from the journal stop the repair before anything is
    # published. state.json is caught up from the history by the next collection.
    param([string]$Directory)
    $path=Join-Path $Directory 'pending-commit.json'
    if (-not (Test-Path -LiteralPath $path)) { return $false }
    $pending=ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $path))
    # The journal carries the run's observations and notification decision. A collector
    # that cannot read them must leave the journal alone rather than commit without them.
    if ($pending -isnot [Collections.IDictionary] -or $pending['SchemaVersion'] -ne 3 -or [string]$pending['RunId'] -cnotmatch '^[0-9]{8}T[0-9]{9}Z-[a-f0-9]{8}$' -or
        $pending['ObservationsText'] -isnot [string] -or $pending['NoticesText'] -isnot [string] -or
        $pending['JsonText'] -isnot [string] -or [string]::IsNullOrWhiteSpace($pending.JsonText) -or
        $pending['CsvText'] -isnot [string] -or [string]::IsNullOrWhiteSpace($pending.CsvText) -or $pending['Report'] -isnot [Collections.IDictionary]) {
        throw 'Invalid or unsupported pending-commit.json. Preserve the file for recovery.'
    }
    $runId=[string]$pending.RunId
    Assert-CWRunNotices (ConvertTo-CWHashtable (ConvertFrom-CWJsonText $pending.NoticesText)) $runId
    Assert-CWRunObservations (ConvertTo-CWHashtable (ConvertFrom-CWJsonText $pending.ObservationsText)) $runId 'pending-commit.json'
    $payload=ConvertTo-CWHashtable (ConvertFrom-CWJsonText $pending.JsonText)
    Assert-CWRunPayload $payload $runId
    $runDirectory=Join-Path (Join-Path $Directory 'runs') $runId
    $reportPath=Join-Path $runDirectory 'status.json'
    $report=$pending['Report']
    $existingReport=$null
    if (Test-Path -LiteralPath $reportPath) {
        $existingReport=ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($reportPath)))
        if ((Get-CWValueHash $existingReport.Sources) -ne (Get-CWValueHash $report.Sources)) {
            throw ('Existing status.json source results conflict with pending-commit.json for '+$runId)
        }
    }
    foreach ($summary in @($report,$existingReport)) {
        if ($null -eq $summary) { continue }
        if ($summary.RunId -cne $runId -or $summary.CandidateCount -ne $payload.Items.Count -or $summary.Sources -isnot [array] -or $summary.Sources.Count -eq 0 -or
            $summary.CollectionStatus -ne $payload.Status -or $summary.Status -notin @('Success','Partial','Failed') -or
            ($summary.Status -eq 'Success' -and ($summary.CollectionStatus -ne 'Success' -or $summary.ExitCode -ne 0)) -or
            ($summary.Status -ne 'Success' -and $summary.ExitCode -ne 2)) { throw ('Invalid status report for pending run '+$runId) }
    }
    $texts=[ordered]@{'observations.json'=$pending.ObservationsText;'candidates.json'=$pending.JsonText;'candidates.csv'=$pending.CsvText;'notices.json'=$pending.NoticesText}
    foreach ($name in $texts.Keys) {
        $file=Join-Path $runDirectory $name
        if ((Test-Path -LiteralPath $file) -and -not [string]::Equals([IO.File]::ReadAllText($file),$texts[$name],[StringComparison]::Ordinal)) {
            throw ('Existing '+$name+' conflicts with pending-commit.json for '+$runId)
        }
    }
    $history=Read-CWHistory -Directory $Directory
    $review=Read-CWReviewState -Directory $Directory
    if (-not $history.RunIds.ContainsKey($runId)) {
        [IO.Directory]::CreateDirectory($runDirectory) | Out-Null
        foreach ($name in $texts.Keys) {
            $file=Join-Path $runDirectory $name
            if (-not (Test-Path -LiteralPath $file)) { Write-CWAtomicText $file $texts[$name] -Bom:($name -eq 'candidates.csv') }
        }
        [void](Add-CWRunCommit -Directory $Directory -History $history -RunId $runId)
    }
    Import-CWReviewRuns -Directory $Directory -History $history -State $review
    Write-CWAtomicText (Join-Path $Directory 'review-state.json') (ConvertTo-Json -InputObject $review -Depth 100)
    if ($null -eq $existingReport) {
        $rows=@(Get-CWReviewRows -State $review)
        $report.ReviewTotalCount=$rows.Count
        $report.ReviewPendingCount=@($rows | Where-Object {$_.Status -ne '確認済み' -or $_.NeedsReview}).Count
        $report.RecoveredAtUtc=[DateTimeOffset]::UtcNow.ToString('o')
        Write-CWAtomicText $reportPath (ConvertTo-Json -InputObject $report -Depth 100)
    }
    Remove-Item -LiteralPath $path -Force
    return $true
}
