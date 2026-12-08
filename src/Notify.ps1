# Notification decisions and Teams delivery. A collection decides what to notify
# while it commits (New-CWRunNotices -> runs/<id>/notices.json). Teams and the
# Windows monitor then deliver those saved decisions; Teams adds a record of each
# delivery under delivery\teams. Nothing here changes collection checkpoints or review
# decisions.

function Get-CWNotifyField {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $null
}

function Get-CWNotifyDefaultConfig {
    return [pscustomobject]@{
        Scope = 'WatchedProducts'
        MaxItemsPerMessage = 20
        NotifySourceFailures = $true
        Targets = @(
            [pscustomobject]@{ Name = 'RHEL'; Sources = @(); ProductPatterns = @('^Red Hat Enterprise Linux', '^cpe:2\.3:o:redhat:enterprise_linux') }
            [pscustomobject]@{ Name = 'Amazon Linux'; Sources = @('AmazonLinux2023'); ProductPatterns = @('^Amazon Linux', '^cpe:2\.3:o:amazon:linux') }
            [pscustomobject]@{ Name = 'MySQL'; Sources = @('OracleMySQL'); ProductPatterns = @('^(Oracle )?MySQL', '^cpe:2\.3:a:(oracle|mysql):mysql') }
        )
    }
}

# config\notify.local.json is not tracked by Git, so local settings survive git pull.
# When it exists it replaces config\notify.json; fields it omits take the built-in defaults.
function Get-CWDefaultNotifyConfigPath {
    param([Parameter(Mandatory = $true)][string]$Root)
    $directory = Join-Path $Root 'config'
    $local = Join-Path $directory 'notify.local.json'
    try { if (Test-Path -LiteralPath $local -ErrorAction Stop) { return $local } }
    catch {
        # Let the config reader report the access problem after collection is saved.
        return $local
    }
    return (Join-Path $directory 'notify.json')
}

function Read-CWNotifyConfig {
    param([string]$Path)
    $config = Get-CWNotifyDefaultConfig
    if ([string]::IsNullOrWhiteSpace($Path)) { return $config }
    $json = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop
    if (-not $json.TrimStart().StartsWith('{')) { throw ('Notification config must be a JSON object: ' + $Path) }
    try { $raw = ConvertFrom-Json -InputObject $json -ErrorAction Stop }
    catch { throw ('Notification config is not valid JSON: ' + $Path) }
    foreach ($property in $raw.PSObject.Properties) {
        if ($property.Name -notin @('Scope', 'MaxItemsPerMessage', 'NotifySourceFailures', 'Targets') -or $null -eq $property.Value) {
            throw ('Unknown or empty notification config field: ' + $property.Name)
        }
        $config.($property.Name) = $property.Value
    }
    if ($config.Scope -isnot [string] -or $config.Scope -notin @('WatchedProducts', 'All')) { throw 'Notification config Scope must be WatchedProducts or All.' }
    $maximum = 0
    if (-not [int]::TryParse([string]$config.MaxItemsPerMessage, [ref]$maximum) -or $maximum -lt 1 -or $maximum -gt 50) {
        throw 'Notification config MaxItemsPerMessage must be between 1 and 50.'
    }
    $config.MaxItemsPerMessage = $maximum
    if ($config.NotifySourceFailures -isnot [bool]) { throw 'Notification config NotifySourceFailures must be true or false.' }
    $knownSources = @('NVD', 'RedHat', 'AmazonLinux2023', 'OracleMySQL', 'CISAKEV')
    if ($config.Targets -isnot [array]) { throw 'Notification config Targets must be an array.' }
    $targets = @(
        foreach ($target in @($config.Targets)) {
            foreach ($property in $target.PSObject.Properties) {
                if ($property.Name -notin @('Name','Sources','ProductPatterns')) { throw ('Unknown notification target field: ' + $property.Name) }
                if ($property.Name -in @('Sources','ProductPatterns')) {
                    if ($property.Value -isnot [array]) { throw ('Notification target field must be an array: ' + $property.Name) }
                    foreach ($entry in $property.Value) {
                        if ($entry -isnot [string] -or [string]::IsNullOrWhiteSpace($entry)) { throw ('Expected nonempty strings in notification target field: ' + $property.Name) }
                    }
                }
            }
            $name = Get-CWNotifyField $target 'Name'
            if ($name -isnot [string] -or [string]::IsNullOrWhiteSpace($name)) { throw 'Each notification target needs a Name.' }
            # Names are saved in each run's notices.json and shown on one line.
            if ($name.Trim().Length -gt 100 -or $name -match '[\x00-\x1f\x7f]') { throw ('Notification target Name must be one line of at most 100 characters: ' + $name.Trim()) }
            $sources = @(Get-CWNotifyField $target 'Sources' | Where-Object { $_ } | ForEach-Object { [string]$_ })
            foreach ($source in $sources) {
                if ($knownSources -notcontains $source) { throw ('Unknown source in notification target ' + $name + ': ' + $source) }
            }
            $patterns = @(Get-CWNotifyField $target 'ProductPatterns' | Where-Object { $_ } | ForEach-Object { [string]$_ })
            if ($sources.Count -eq 0 -and $patterns.Count -eq 0) { throw ('Notification target needs Sources or ProductPatterns: ' + $name) }
            foreach ($pattern in $patterns) {
                try { [void][regex]::new($pattern) }
                catch { throw ('Invalid ProductPatterns regex in notification target ' + $name + ': ' + $pattern) }
            }
            [pscustomobject]@{ Name = $name.Trim(); Sources = $sources; ProductPatterns = $patterns }
        }
    )
    if ($config.Scope -eq 'WatchedProducts' -and $targets.Count -eq 0) { throw 'Notification config needs at least one target when Scope is WatchedProducts.' }
    $config.Targets = $targets
    return $config
}

function Test-CWNotifiableEvent {
    param($Event)
    if (-not [bool](Get-CWNotifyField $Event 'NeedsReview')) { return $false }
    if (-not [bool](Get-CWNotifyField $Event 'MeetsThreshold')) { return $false }
    $type = [string](Get-CWNotifyField $Event 'ChangeType')
    if ($type -in @('New', 'Reappeared')) { return $true }
    if ($type -ne 'Updated') { return $false }
    # Description or link edits alone (ChangeContentUnconfirmed) stay in the review
    # queue but are not worth a chat message.
    $substantive = @('ScoreChanged', 'ScoreContextChanged', 'BecameCritical', 'SeverityChanged', 'AffectedProductsChanged', 'CveAssociationChanged', 'RemediationChanged', 'RansomwareUseChanged')
    foreach ($reason in @(Get-CWNotifyField $Event 'ChangeReasons')) {
        if ($substantive -contains [string]$reason) { return $true }
    }
    return $false
}

function Get-CWWatchTargetNames {
    param($Event, $Config)
    $source = [string](Get-CWNotifyField $Event 'Source')
    $products = @(Get-CWNotifyField $Event 'Products' | Where-Object { $_ } | ForEach-Object { [string]$_ })
    foreach ($target in @($Config.Targets)) {
        $hit = @($target.Sources) -contains $source
        if (-not $hit) {
            foreach ($product in $products) {
                foreach ($pattern in @($target.ProductPatterns)) {
                    if ($product -match $pattern) { $hit = $true; break }
                }
                if ($hit) { break }
            }
        }
        if ($hit) { [string]$target.Name }
    }
}

function Test-CWCurrentlyListedEvent {
    param($Event)
    # The latest event of a record is its current state: a later delisting or
    # downgrade withdraws an earlier change that was never sent.
    if (-not [bool](Get-CWNotifyField $Event 'MeetsThreshold')) { return $false }
    if ([string](Get-CWNotifyField $Event 'ChangeType') -eq 'NoLongerListed') { return $false }
    return ([string](Get-CWNotifyField $Event 'ObservationStatus') -ne 'NotInLatestCandidateSnapshot')
}

function Get-CWAssociationTargets {
    param($Evidence, [string]$Source, [string]$Cve, $Config)
    if (-not $Cve -or $Evidence.CveIds -notcontains $Cve -or
        (Get-CWNotifyField $Evidence 'ObservationStatus') -eq 'NotInLatestCandidateSnapshot' -or
        (Get-CWNotifyField $Evidence 'ChangeType') -eq 'NoLongerListed') { return }
    # A revised tracked Oracle record can explicitly lose all MySQL products.
    if ($Source -eq 'OracleMySQL' -and @($Evidence.Products).Count -eq 0) { return }
    Get-CWWatchTargetNames -Event @{ Source = $Source; Products = $Evidence.Products } -Config $Config
}

function Update-CWPendingAssociation {
    param($Pending, $Event, $Config)
    $priorField = $Event.PSObject.Properties['PreviousAssociation']
    if (-not $priorField -and $Pending.AddedTargets.Count -eq 0) { return }
    $cve = if ($Event.CveIds.Count -eq 1) { [string]$Event.CveIds[0] }
    $now = @(Get-CWAssociationTargets $Event $Event.Source $cve $Config)
    if ($Pending.AssociationCve -ne $cve) { $Pending.AddedTargets = @() }
    $Pending.AssociationCve = $cve
    $Pending.AddedTargets = @($Pending.AddedTargets | Where-Object { $now -contains $_ })
    if (-not $priorField -or -not $Event.NeedsReview -or $Event.MeetsThreshold -or $Event.Source -eq 'CISAKEV' -or $Event.ChangeType -ne 'Updated' -or
        ($Event.ChangeReasons -notcontains 'AffectedProductsChanged' -and $Event.ChangeReasons -notcontains 'CveAssociationChanged')) { return }
    $before = $priorField.Value
    if ($null -eq $before -or $before.CveIds -isnot [array] -or $before.Products -isnot [array] -or
        $before.ObservationStatus -notin @('Observed','NotInLatestCandidateSnapshot')) { throw 'Invalid PreviousAssociation in candidate archive.' }
    $was = @(Get-CWAssociationTargets $before $Event.Source $cve $Config)
    $added = @($now | Where-Object { $was -notcontains $_ })
    $Pending.AddedTargets = @($Pending.AddedTargets + $added | Sort-Object -Unique)
}

function Get-CWNotifySourceIndex {
    # Baseline entries are deliberately absent from review-state, so evidence comes from
    # the checkpoint this run saves. Only CVEs involved in a join are indexed.
    param($PendingRecords, [Collections.IDictionary]$State)
    $index = @{ KevSeen=$null; ByCve=@{} }
    Assert-CWCheckpointState $State
    foreach ($pending in $PendingRecords.Values) {
        if ($pending.Latest.Source -eq 'CISAKEV' -or $pending.AddedTargets.Count -gt 0) {
            foreach ($id in $pending.Latest.CveIds) { $index.ByCve[$id] = @{} }
        }
    }
    foreach ($name in $State.Sources.Keys) {
        $source = $State.Sources[$name]
        if (-not $source.LastSuccessUtc) { continue }
        if ($name -eq 'CISAKEV') { $index.KevSeen = $source.Seen; continue }
        if ($index.ByCve.Count -eq 0) { continue }
        foreach ($recordId in $source.Seen.Keys) {
            $seen = $source.Seen[$recordId]
            if (-not $seen.Present) { continue }
            if ($seen.Record.CveIds -isnot [array] -or $seen.Record.Source -ne $name) { throw ('Invalid source evidence in state.json: ' + $recordId) }
            foreach ($id in $seen.Record.CveIds) {
                if ($index.ByCve.ContainsKey($id)) { $index.ByCve[$id][$name + ':' + $recordId] = $seen.Record }
            }
        }
    }
    return $index
}

function Get-CWActiveKevEvidence {
    param([string]$Cve, $SourceIndex)
    if ($null -eq $SourceIndex.KevSeen) { return }
    $entry = $SourceIndex.KevSeen[$Cve]
    if ($null -eq $entry -or -not $entry.Present) { return }
    $evidence = $entry.Record
    if ($evidence.Source -ne 'CISAKEV' -or $evidence.CveIds -notcontains $Cve -or -not (Test-CWCurrentlyListedEvent $evidence)) {
        throw ('Invalid CISAKEV evidence in state.json: ' + $Cve)
    }
    return $evidence
}

function Get-CWNotificationItems {
    # The selection rule. A collection runs it once for its own run while committing:
    # Payload and State are the candidates and the checkpoint that the commit saves.
    param([string]$RunId, $Payload, [Collections.IDictionary]$State, $Config)
    $path = 'the candidates of ' + $RunId
    if ($null -eq $Payload -or $Payload -is [array] -or (Get-CWNotifyField $Payload 'SchemaVersion') -ne 2 -or (Get-CWNotifyField $Payload 'EvidenceVersion') -ne 2 -or
        (Get-CWNotifyField $Payload 'RunId') -cne $RunId -or $Payload.PSObject.Properties['Items'].Value -isnot [array]) {
        throw ('Invalid candidate archive: ' + $path)
    }
    # Each source record is judged by its event, with the change label it carries.
    $records = [ordered]@{}
    foreach ($event in $Payload.Items) {
        if ([string]::IsNullOrWhiteSpace((Get-CWNotifyField $event 'Source')) -or [string]::IsNullOrWhiteSpace((Get-CWNotifyField $event 'RecordId')) -or
            (Get-CWNotifyField $event 'ChangeType') -notin @('New','Updated','Reappeared','NoLongerListed') -or
            (Get-CWNotifyField $event 'NeedsReview') -isnot [bool] -or (Get-CWNotifyField $event 'MeetsThreshold') -isnot [bool]) {
            throw ('Invalid candidate in archive: ' + $path)
        }
        foreach ($name in @('CveIds','Products','ChangeReasons')) {
            $field = $event.PSObject.Properties[$name]
            if ($null -eq $field -or $field.Value -isnot [array]) { throw ('Invalid candidate ' + $name + ' in archive: ' + $path) }
        }
        $recordKey = [string](Get-CWNotifyField $event 'Source') + ':' + [string](Get-CWNotifyField $event 'RecordId')
        if ($records.Contains($recordKey)) { throw ('Duplicate candidate in archive: ' + $path) }
        $record = [pscustomobject]@{ Latest = $event; Changes = @(); AssociationCve = $null; AddedTargets = @() }
        $records[$recordKey] = $record
        Update-CWPendingAssociation $record $event $Config
        if (Test-CWNotifiableEvent $event) { $record.Changes = @(Get-CWNotifyChangeLabel -Event $event) }
    }
    $groups = [ordered]@{}
    $sourceIndex = $null
    foreach ($record in $records.Values) {
        $event = $record.Latest
        if ($record.Changes.Count -gt 0 -and (Test-CWCurrentlyListedEvent $event)) {
            $changes = $record.Changes
            $targets = @(Get-CWWatchTargetNames -Event $event -Config $Config)
        }
        elseif ($record.AddedTargets.Count -gt 0) {
            if ($null -eq $sourceIndex) { $sourceIndex = Get-CWNotifySourceIndex $records $State }
            $cve = $record.AssociationCve
            $kev = Get-CWActiveKevEvidence $cve $sourceIndex
            if (-not $kev) { continue }
            $known = @(Get-CWWatchTargetNames $kev $Config)
            # A second vendor confirming an already-watched product doesn't
            # establish that association again. Concurrent additions coalesce.
            $vendors = $sourceIndex.ByCve[$cve]
            foreach ($otherKey in $vendors.Keys) {
                if ($otherKey -eq ($event.Source + ':' + $event.RecordId)) { continue }
                $addedInPending = @()
                $other = $vendors[$otherKey]
                if ($records.Contains($otherKey)) { $addedInPending = $records[$otherKey].AddedTargets }
                $known += @(Get-CWAssociationTargets $other $other.Source $cve $Config | Where-Object { $addedInPending -notcontains $_ })
            }
            $targets = @($record.AddedTargets | Where-Object { $known -notcontains $_ })
            $currentKey = $event.Source + ':' + $event.RecordId
            # The association must still be present in the checkpoint this run saves.
            if (-not $vendors.ContainsKey($currentKey)) { continue }
            $stillMatched = @(Get-CWAssociationTargets $vendors[$currentKey] $event.Source $cve $Config)
            $targets = @($targets | Where-Object { $stillMatched -contains $_ })
            if ($targets.Count -eq 0) { continue }
            $changes = @('監視対象製品との新しい関連')
        }
        else { continue }
        # KEV can name an upstream component while a vendor already lists this CVE
        # against a watched OS. Use only evidence still associated with this CVE.
        if ($event.Source -eq 'CISAKEV') {
            if ($null -eq $sourceIndex) { $sourceIndex = Get-CWNotifySourceIndex $records $State }
            $cve = [string]$event.RecordId
            $kev = Get-CWActiveKevEvidence $cve $sourceIndex
            if (-not $kev) { continue }
            $targets = @(Get-CWWatchTargetNames $kev $Config)
            $vendors = $sourceIndex.ByCve[$cve]
            $vendorTargets = @(foreach ($evidence in $vendors.Values) { Get-CWAssociationTargets $evidence $evidence.Source $cve $Config })
            $targets = @($targets + $vendorTargets | Sort-Object -Unique)
        }
        if ($Config.Scope -eq 'WatchedProducts' -and $targets.Count -eq 0) { continue }
        $source = [string](Get-CWNotifyField $event 'Source')
        $recordId = [string](Get-CWNotifyField $event 'RecordId')
        $recordType = [string](Get-CWNotifyField $event 'RecordType')
        $cves = @(Get-CWNotifyField $event 'CveIds' | Where-Object { $_ } | ForEach-Object { ([string]$_).ToUpperInvariant() } | Sort-Object -Unique)
        # One line per CVE even when several sources report it; an advisory
        # that lists several CVEs (ALAS) stays one line.
        $key = $source + ':' + $recordId
        $label = $recordId
        if ($cves.Count -eq 1) { $key = $cves[0]; $label = $cves[0] }
        if (-not $groups.Contains($key)) {
            $groups[$key] = [pscustomobject]@{
                Key = $key; Label = $label; RecordType = $recordType
                MaxCvss = $null; Critical = $false; CveLevelCritical = $false; Targets = @(); Sources = @(); Links = @(); Changes = @()
                Title = ''; CveIds = $cves
            }
        }
        $item = $groups[$key]
        $score = Get-CWNotifyField $event 'MaxCvss'
        if ($null -ne $score -and ($null -eq $item.MaxCvss -or [double]$score -gt [double]$item.MaxCvss)) { $item.MaxCvss = [double]$score }
        if (([string](Get-CWNotifyField $event 'Severity')).Trim() -ieq 'Critical') {
            $item.Critical = $true
            # Same scope as the review ledger: an advisory rating (Oracle aggregate,
            # ALAS) is not a CVE rating, whatever the record type.
            $scope = [string](Get-CWNotifyField $event 'SeverityScope')
            if ($scope -notin @('CVE','Advisory')) { throw ('Invalid Critical severity scope in candidate archive: ' + $recordId) }
            if ($scope -ne 'Advisory') { $item.CveLevelCritical = $true }
        }
        $item.Targets = @(@($item.Targets) + $targets | Where-Object { $_ } | Sort-Object -Unique)
        if ($item.Sources -notcontains $source) { $item.Sources = @(@($item.Sources) + $source) }
        $url = [string](Get-CWNotifyField $event 'Url')
        if ($url -match '^https://' -and @($item.Links | Where-Object { $_.Url -eq $url }).Count -eq 0) {
            $item.Links = @(@($item.Links) + [pscustomobject]@{ Source = $source; Url = $url })
        }
        foreach ($change in $changes) {
            if ($item.Changes -notcontains $change) { $item.Changes = @(@($item.Changes) + $change) }
        }
        if (-not $item.Title) { $item.Title = [string](Get-CWNotifyField $event 'Title') }
    }
    # A newly actionable vendor change can follow the KEV listing by several
    # runs. Attach its current exploitation evidence to that CVE only, without
    # promoting unrelated events or marking an entire multi-CVE advisory.
    foreach ($item in $groups.Values) {
        if ($item.CveIds.Count -ne 1 -or $item.Sources -contains 'CISAKEV') { continue }
        if ($null -eq $sourceIndex) { $sourceIndex = Get-CWNotifySourceIndex $records $State }
        $kev = Get-CWActiveKevEvidence $item.CveIds[0] $sourceIndex
        if (-not $kev) { continue }
        $item.Sources = @($item.Sources) + 'CISAKEV'
        if ($kev.Url -match '^https://' -and @($item.Links | Where-Object { $_.Url -eq $kev.Url }).Count -eq 0) {
            $item.Links = @($item.Links) + [pscustomobject]@{ Source = 'CISAKEV'; Url = $kev.Url }
        }
    }
    return (Sort-CWNotificationItems @($groups.Values))
}

function Sort-CWNotificationItems {
    # KEV entries first, then the highest score, then Critical, then the key.
    param([object[]]$Items)
    return @($Items | Where-Object { $null -ne $_ } | Sort-Object @{ Expression = { @($_.Sources) -contains 'CISAKEV' }; Descending = $true }, @{ Expression = { if ($null -eq $_.MaxCvss) { 0 } else { [double]$_.MaxCvss } }; Descending = $true }, @{ Expression = { [bool]$_.Critical }; Descending = $true }, @{ Expression = { [string]$_.Key } })
}

function Get-CWNoticeSummary {
    # The one-line Windows summary of a run's decision: the count and the first item.
    param([object[]]$Items)
    $Items = @($Items | Where-Object { $null -ne $_ })
    if ($Items.Count -eq 0) { return [ordered]@{ Count = 0 } }
    $example = $Items[0]
    $reason = if (@($example.Sources) -contains 'CISAKEV') { '悪用確認（CISA KEV）' }
        elseif ($example.Critical) { 'Critical' }
        elseif ($null -ne $example.MaxCvss) { 'CVSS ' + ([double]$example.MaxCvss).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture) }
        else { '監視対象製品との新しい関連' }
    $label = if ([string]$example.Label -match '^[a-zA-Z0-9_.:-]{1,80}$') { [string]$example.Label } else { '勧告' }
    $targets = @($example.Targets | Where-Object { [string]$_ -match '^[\p{L}\p{N} ._()+-]{1,60}$' } | Select-Object -First 2)
    return [ordered]@{ Count = $Items.Count; Example = ((@($label) + $targets + @($reason)) -join ' / ') }
}

function ConvertTo-CWNoticeItem {
    # A plain copy of one selected item, stable across both PowerShell engines.
    param($Item)
    $score = $null
    if ($null -ne $Item.MaxCvss) { $score = [double]$Item.MaxCvss }
    return [ordered]@{
        Key = [string]$Item.Key; Label = [string]$Item.Label; RecordType = [string]$Item.RecordType; Title = [string]$Item.Title
        MaxCvss = $score; Critical = [bool]$Item.Critical; CveLevelCritical = [bool]$Item.CveLevelCritical
        Targets = @($Item.Targets | ForEach-Object { [string]$_ }); Sources = @($Item.Sources | ForEach-Object { [string]$_ })
        Changes = @($Item.Changes | ForEach-Object { [string]$_ }); CveIds = @($Item.CveIds | ForEach-Object { [string]$_ })
        Links = @(foreach ($link in @($Item.Links)) { [ordered]@{ Source = [string]$link.Source; Url = [string]$link.Url } })
    }
}

function New-CWRunNotices {
    # The notification decision of one run, made while it is committed from the same
    # candidates and checkpoint state that the commit saves.
    param([string]$RunId, [DateTimeOffset]$StartedAt, $Config, [string]$PayloadText, [string]$StateText)
    $payload = ConvertFrom-CWJsonText $PayloadText
    $state = ConvertTo-CWHashtable (ConvertFrom-CWJsonText $StateText)
    $selected = @(Get-CWNotificationItems -RunId $RunId -Payload $payload -State $state -Config $Config)
    return [ordered]@{
        SchemaVersion = 1; RunId = $RunId; StartedAt = $StartedAt.ToUniversalTime().ToString('o')
        Summary = (Get-CWNoticeSummary $selected); Items = @($selected | ForEach-Object { ConvertTo-CWNoticeItem $_ })
    }
}

function Read-CWRunNotices {
    # The saved decision of one committed run, checked against the hash its Commit entry
    # names. A missing or changed file stops delivery; it is never decided again from
    # today's data.
    param([string]$Directory, [Collections.IDictionary]$Commit)
    $notices = ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Read-CWCommittedRunFile -Directory $Directory -Commit $Commit -Name 'notices.json'))
    Assert-CWRunNotices $notices ([string]$Commit.RunId)
    return $notices
}

function Merge-CWNoticeItems {
    # Decisions of several unsent runs, oldest first. A later decision about the same
    # CVE or record updates its scores and adds its labels; an earlier one is never dropped.
    param([object[]]$Batches)
    $merged = [ordered]@{}
    foreach ($batch in @($Batches)) {
        foreach ($item in @($batch | Where-Object { $null -ne $_ })) {
            $key = [string]$item.Key
            if (-not $merged.Contains($key)) {
                $merged[$key] = [pscustomobject]@{ Key = $key; Label = ''; RecordType = ''; Title = ''; MaxCvss = $null; Critical = $false; CveLevelCritical = $false
                    Targets = @(); Sources = @(); Changes = @(); CveIds = @(); Links = @() }
            }
            $entry = $merged[$key]
            $entry.Label = [string]$item.Label; $entry.RecordType = [string]$item.RecordType; $entry.CveIds = @($item.CveIds)
            if ($item.Title) { $entry.Title = [string]$item.Title }
            $entry.MaxCvss = $item.MaxCvss; $entry.Critical = [bool]$item.Critical; $entry.CveLevelCritical = [bool]$item.CveLevelCritical
            $entry.Targets = @(@($entry.Targets) + @($item.Targets) | Where-Object { $_ } | Sort-Object -Unique)
            foreach ($name in @('Sources','Changes')) {
                foreach ($value in @($item.$name)) { if (@($entry.$name) -notcontains $value) { $entry.$name = @(@($entry.$name) + $value) } }
            }
            foreach ($link in @($item.Links)) {
                if (@($entry.Links | Where-Object { $_.Url -eq $link.Url }).Count -eq 0) { $entry.Links = @(@($entry.Links) + [pscustomobject]@{ Source = [string]$link.Source; Url = [string]$link.Url }) }
            }
        }
    }
    return (Sort-CWNotificationItems @($merged.Values))
}

function Get-CWNotifyChangeLabel {
    param($Event)
    switch ([string](Get-CWNotifyField $Event 'ChangeType')) {
        'New' { return '新規' }
        'Reappeared' { return '再登場' }
        default {
            $reasons = @(Get-CWNotifyField $Event 'ChangeReasons' | Where-Object { $_ -and $_ -ne 'ChangeContentUnconfirmed' })
            return ('更新（' + (Get-CWReasonText $reasons) + '）')
        }
    }
}

function Get-CWSourceLabel {
    param([string]$Source)
    switch ($Source) {
        'NVD' { return 'NVD' }
        'RedHat' { return 'Red Hat' }
        'AmazonLinux2023' { return 'ALAS' }
        'OracleMySQL' { return 'Oracle' }
        'CISAKEV' { return 'CISA KEV' }
        default { return $Source }
    }
}

function Get-CWShortText {
    param([string]$Text, [int]$Length)
    $flat = ([regex]::Replace([string]$Text, '\s+', ' ')).Trim()
    if ($flat.Length -le $Length) { return $flat }
    return $flat.Substring(0, $Length - 1) + '…'
}

function Format-CWLocalTime {
    # Accepts the ISO text the collector writes, or the DateTime that PowerShell 7
    # ConvertFrom-Json makes of it. Never stringify a DateTime first: that drops its offset.
    param($Value)
    if ($Value -is [DateTimeOffset]) { $moment = $Value }
    elseif ($Value -is [DateTime]) { $moment = [DateTimeOffset]$Value }
    else {
        $moment = [DateTimeOffset]::MinValue
        if (-not [DateTimeOffset]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$moment)) { return [string]$Value }
    }
    $local = $moment.ToLocalTime()
    return $local.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' (UTC' + $local.ToString('zzz', [Globalization.CultureInfo]::InvariantCulture) + ')'
}

function New-CWTeamsText {
    param([string]$Text, [switch]$Bold, [switch]$Subtle, [string]$Color, [string]$Size, [switch]$Separator)
    $block = [ordered]@{ type = 'TextBlock'; text = $Text; wrap = $true }
    if ($Bold) { $block.weight = 'Bolder' }
    if ($Subtle) { $block.isSubtle = $true }
    if ($Color) { $block.color = $Color }
    if ($Size) { $block.size = $Size }
    if ($Separator) { $block.separator = $true; $block.spacing = 'Medium' }
    return $block
}

function ConvertTo-CWTeamsMessageJson {
    param([object[]]$Body)
    $card = [ordered]@{
        '$schema' = 'http://adaptivecards.io/schemas/adaptive-card.json'
        type = 'AdaptiveCard'; version = '1.4'; body = @($Body); msteams = [ordered]@{ width = 'Full' }
    }
    $message = [ordered]@{
        type = 'message'
        attachments = @([ordered]@{ contentType = 'application/vnd.microsoft.card.adaptive'; contentUrl = $null; content = $card })
    }
    return (ConvertTo-Json -InputObject $message -Depth 30 -Compress)
}

function Get-CWNotifyErrorText {
    # The error shown after a source line: shortened, or left out when there is no room.
    param([string]$Text, [int]$Length)
    if ($Length -le 0 -or [string]::IsNullOrWhiteSpace($Text)) { return '' }
    return (Get-CWShortText -Text $Text -Length $Length)
}

function New-CWTeamsMessage {
    # FailedSources: Source, Error, New (not yet told to Teams), Since and SinceRunId.
    # TransientFailures: failures that began and ended among the unsent runs.
    # PendingRuns: how many runs' saved decisions the items come from.
    param(
        [object[]]$Items, $Report, $Config,
        [object[]]$FailedSources, [string[]]$RecoveredSources, [object[]]$TransientFailures,
        [object[]]$WarningGroups, [int]$PendingRuns = 1
    )
    $Items = @($Items | Where-Object { $null -ne $_ })
    $FailedSources = @($FailedSources | Where-Object { $null -ne $_ })
    $RecoveredSources = @($RecoveredSources | Where-Object { $_ })
    $TransientFailures = @($TransientFailures | Where-Object { $null -ne $_ })
    $WarningGroups = @($WarningGroups | Where-Object { $null -ne $_ })
    # A transient failure is told once per source, whatever the number of failures and
    # recoveries: the count, the first failure, the last recovery and the last error.
    $transientGroups = @(
        foreach ($group in @($TransientFailures | Group-Object { [string]$_.Source })) {
            $episodes = @($group.Group)
            [pscustomobject]@{
                Source = [string]$group.Name; Count = $episodes.Count
                FailedAt = $episodes[0].FailedAt; RecoveredAt = $episodes[$episodes.Count - 1].RecoveredAt
                Error = [string]$episodes[$episodes.Count - 1].Error
            }
        }
    )
    $scopeText = 'CVSS 9.0以上／Critical／CISA KEV'
    $targetText = '全製品'
    if ($Config.Scope -eq 'WatchedProducts') { $targetText = (@($Config.Targets | ForEach-Object { $_.Name }) -join ' / ') }
    $statusLabels = @{ Success = '成功'; Partial = '一部失敗'; Failed = '失敗' }
    $statusText = [string]$Report.Status
    if ($statusLabels.ContainsKey($statusText)) { $statusText = $statusLabels[$statusText] }

    $shown = [Math]::Min($Items.Count, [int]$Config.MaxItemsPerMessage)
    $errorLength = 200
    while ($true) {
        $body = New-Object 'Collections.Generic.List[object]'
        if ($Items.Count -gt 0) {
            $headline = 'Critical Watch：監視対象に ' + $scopeText + ' の情報 ' + $Items.Count + '件'
            if ($Config.Scope -eq 'All') { $headline = 'Critical Watch：' + $scopeText + ' の情報 ' + $Items.Count + '件' }
            $body.Add((New-CWTeamsText -Text $headline -Bold -Size 'Large' -Color 'Attention'))
        }
        else {
            $body.Add((New-CWTeamsText -Text 'Critical Watch：取得元の状態が変わりました' -Bold -Size 'Large' -Color 'Warning'))
        }
        $body.Add((New-CWTeamsText -Text ('収集 ' + (Format-CWLocalTime $Report.StartedAt) + '　監視対象：' + $targetText + '　収集結果：' + $statusText) -Subtle))
        if ($Items.Count -gt 0 -and $PendingRuns -gt 1) {
            $body.Add((New-CWTeamsText -Text ('送信済みと確認できない回を含む ' + $PendingRuns + '回分の収集です。各項目は、その回の収集時点で判定した内容です。') -Subtle))
        }

        for ($index = 0; $index -lt $shown; $index++) {
            $item = $Items[$index]
            $facts = @()
            if (@(Get-CWNotifyField $item 'Sources') -contains 'CISAKEV') { $facts += '悪用確認（CISA KEV）' }
            if ($null -ne $item.MaxCvss) { $facts += ('CVSS ' + ([double]$item.MaxCvss).ToString('0.0', [Globalization.CultureInfo]::InvariantCulture)) }
            if ($item.Critical) {
                if ($item.CveLevelCritical) { $facts += 'Critical' } else { $facts += 'Critical（勧告単位）' }
            }
            $body.Add((New-CWTeamsText -Text ($item.Label + '　' + ($facts -join '・')) -Bold -Separator))
            $links = @($item.Links | ForEach-Object { '[' + (Get-CWSourceLabel $_.Source) + '](' + $_.Url + ')' })
            $line = @()
            if (@($item.Targets).Count -gt 0) { $line += ('対象：' + (@($item.Targets) -join ', ')) }
            $line += (@($item.Changes) -join ' / ')
            if ($links.Count -gt 0) { $line += ($links -join ' ') }
            $body.Add((New-CWTeamsText -Text ($line -join '　')))
            $detail = Get-CWShortText -Text $item.Title -Length 180
            if (@($item.CveIds).Count -gt 1) {
                $cveText = (@($item.CveIds | Select-Object -First 5) -join ', ')
                if (@($item.CveIds).Count -gt 5) { $cveText += (' ほか' + (@($item.CveIds).Count - 5) + '件') }
                $detail += ('（' + $cveText + '）')
            }
            if ($detail) { $body.Add((New-CWTeamsText -Text $detail -Subtle)) }
        }
        if ($Items.Count -gt $shown) {
            $body.Add((New-CWTeamsText -Text ('ほか ' + ($Items.Count - $shown) + '件は data\review-queue.csv を確認してください。') -Separator))
        }

        if ($WarningGroups.Count -gt 0) {
            $warningBlocks = @(
                New-CWTeamsText -Text '取得元の警告' -Bold -Color 'Warning'
                foreach ($warning in ($WarningGroups | Select-Object -First 5)) {
                    $line = (Get-CWShortText -Text (Get-CWSourceLabel $warning.Source) -Length 80) + '：'
                    if ($warning.Count -gt 1) { $line += ('警告の発生・変更が' + $warning.Count + '回。直近の警告：') }
                    $details = @(foreach ($warningText in ($warning.Texts | Select-Object -First 2)) {
                        Get-CWNotifyErrorText -Text $warningText -Length $errorLength
                    })
                    $line += ($details -join ' / ')
                    if ($warning.Texts.Count -gt 2) { $line += ('（ほか' + ($warning.Texts.Count - 2) + '件）') }
                    New-CWTeamsText -Text $line
                    $reference = 'runs/' + $warning.LastRunId + '/status.json'
                    if ($warning.Count -gt 1) { $reference = '最初：runs/' + $warning.FirstRunId + '/status.json　直近：' + $reference }
                    New-CWTeamsText -Text $reference -Subtle
                }
                if ($WarningGroups.Count -gt 5) { New-CWTeamsText -Text ('ほか' + ($WarningGroups.Count - 5) + '取得元。各回の runs/<実行ID>/status.json を確認してください。') -Subtle }
            )
            $body.Add([ordered]@{ type = 'Container'; style = 'warning'; separator = $true; spacing = 'Medium'; items = $warningBlocks })
        }
        if ($FailedSources.Count -gt 0) {
            $failureBlocks = @(
                New-CWTeamsText -Text '取得失敗（この取得元の期間は未確認です。0件という意味ではありません）' -Bold -Color 'Attention'
                foreach ($failure in $FailedSources) {
                    $name = [string]$failure.Source
                    $state = '継続'
                    if ($failure.New) {
                        $state = '今回から'
                        if ([string]$failure.SinceRunId -ne [string]$Report.RunId) { $state = (Format-CWLocalTime $failure.Since) + ' の収集から' }
                    }
                    $line = (Get-CWSourceLabel $name) + '（' + $state + '）'
                    $errorText = Get-CWNotifyErrorText -Text ([string]$failure.Error) -Length $errorLength
                    if ($errorText) { $line += ('：' + $errorText) }
                    New-CWTeamsText -Text $line
                }
            )
            $body.Add([ordered]@{ type = 'Container'; style = 'attention'; separator = $true; spacing = 'Medium'; items = $failureBlocks })
        }
        if ($transientGroups.Count -gt 0) {
            # A failure that ended before Teams heard of it is still told once, with both times.
            $transientBlocks = @(
                New-CWTeamsText -Text '一時的な取得失敗（すでに復旧）' -Bold -Color 'Warning'
                foreach ($transient in $transientGroups) {
                    $label = Get-CWSourceLabel $transient.Source
                    if ($transient.Count -eq 1) { $line = $label + '：' + (Format-CWLocalTime $transient.FailedAt) + ' の収集で失敗、' + (Format-CWLocalTime $transient.RecoveredAt) + ' の収集で復旧。' }
                    else { $line = $label + '：失敗と復旧が' + $transient.Count + '回（' + (Format-CWLocalTime $transient.FailedAt) + ' の収集で最初に失敗、' + (Format-CWLocalTime $transient.RecoveredAt) + ' の収集で最後に復旧）。' }
                    $errorText = Get-CWNotifyErrorText -Text $transient.Error -Length $errorLength
                    if ($errorText) {
                        if ($transient.Count -gt 1) { $line += '最後のエラー：' }
                        $line += $errorText
                    }
                    New-CWTeamsText -Text $line
                }
                New-CWTeamsText -Text '各回のエラーは出力先の runs\<実行ID>\status.json で確認できます。' -Subtle
            )
            $body.Add([ordered]@{ type = 'Container'; style = 'warning'; separator = $true; spacing = 'Medium'; items = $transientBlocks })
        }
        if ($RecoveredSources.Count -gt 0) {
            $text = '取得が復旧：' + (@($RecoveredSources | ForEach-Object { Get-CWSourceLabel $_ }) -join ', ')
            $body.Add([ordered]@{ type = 'Container'; style = 'good'; separator = $true; spacing = 'Medium'; items = @(New-CWTeamsText -Text $text -Bold) })
        }
        if ($FailedSources.Count -or $transientGroups.Count -or $RecoveredSources.Count) {
            $body.Add((New-CWTeamsText -Text '再取得では復旧時点の状態を確認します。NVD は未確認の更新期間を検索し、Oracle は RSS に残る文書、ほかの取得元は公開中の一覧を読みます。停止中だけの Critical 評価や掲載は確認できない場合があります。' -Subtle))
        }
        $footer = '自社環境への影響は未判定です。確認状態は Set-CriticalReview.ps1 で記録します（一覧：data\review-queue.csv）。'
        if ($null -ne $Report.CandidateCount) {
            $footer = '今回の収集で9.0以上／Criticalの新規・更新は全製品で ' + $Report.CandidateCount + '件（監視対象外を含む）。' + $footer
        }
        $body.Add((New-CWTeamsText -Text $footer -Subtle -Separator))

        $json = ConvertTo-CWTeamsMessageJson -Body $body.ToArray()
        # Teams rejects messages above roughly 28 KB; leave room for the envelope. A card
        # that is refused would be sent again with every later run and hold back new CVEs,
        # so the whole card is fitted: fewer CVEs first (the rest stay in review-queue.csv),
        # then shorter errors (each run keeps its own in runs\<id>\status.json).
        if ([Text.Encoding]::UTF8.GetByteCount($json) -le 24000) { return [pscustomobject]@{ Json = $json; Shown = $shown } }
        if ($shown -gt 1) { $shown = [Math]::Max(1, [int][Math]::Floor($shown * 0.75)) }
        elseif ($errorLength -gt 60) { $errorLength = 60 }
        elseif ($shown -gt 0) { $shown = 0 }
        elseif ($errorLength -gt 0) { $errorLength = 0 }
        else { return [pscustomobject]@{ Json = $json; Shown = $shown } }
    }
}

# Teams delivery. The history's TeamsStart entry marks where it begins: every run
# committed after it is owed to Teams. Each attempt that Teams accepted, or that found
# nothing to send, adds a record under delivery\teams, and records are never changed.
# The runs still owed are the ones no readable record names, so a lost or unreadable
# record makes its runs owed again: a duplicate rather than a miss.

function Get-CWTeamsDeliveryFolder {
    param([Parameter(Mandatory = $true)][string]$Directory)
    return (Join-Path (Join-Path $Directory 'delivery') 'teams')
}

function Add-CWTeamsStart {
    # Saved once, by the first collection that starts with a Teams webhook set, before its
    # own run. The caller holds .collector.lock.
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][hashtable]$History)
    if ($History.TeamsStartSeq -gt 0) { return }
    Add-CWHistoryCreated -Directory $Directory -History $History
    [void](Add-CWHistoryEntry -Directory $Directory -History $History -Type 'TeamsStart')
}

function Assert-CWTeamsDelivery {
    # delivery\teams\<n>.json: one attempt that Teams accepted (Sent) or that had nothing
    # to send (NothingToSend). Runs are the runs whose saved decisions it covered, and
    # HistorySeq and HistoryHash the last history entry it read. SourceFailures (failures
    # observed), ToldFailures (failures Teams was told of) and WarningRuns (the warning
    # episode each source was last told of) are where source notifications stood after it.
    param($Record, [int]$Seq)
    $runPattern = '^[0-9]{8}T[0-9]{9}Z-[a-f0-9]{8}$'
    $fail = { param($What) throw ('Invalid delivery record: ' + $What + '.') }
    if ($Record -isnot [Collections.IDictionary] -or $Record['SchemaVersion'] -ne 1 -or $Seq -lt 1 -or $Record['Seq'] -ne $Seq) { & $fail 'unsupported version or number' }
    if ($Record['Status'] -notin @('Sent', 'NothingToSend')) { & $fail 'status' }
    $instant = [DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse([string]$Record['At'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$instant)) { & $fail 'time' }
    if ($null -ne $Record['SettingId'] -and [string]$Record['SettingId'] -cnotmatch '^sha256:[a-f0-9]{16}$') { & $fail 'Teams setting' }
    if (($Record['HistorySeq'] -isnot [int] -and $Record['HistorySeq'] -isnot [long]) -or $Record.HistorySeq -lt 1 -or [string]$Record['HistoryHash'] -cnotmatch '^[a-f0-9]{64}$') { & $fail 'history position' }
    if ($Record['Runs'] -isnot [array] -or $Record.Runs.Count -eq 0) { & $fail 'runs' }
    foreach ($id in $Record.Runs) { if ($id -isnot [string] -or $id -cnotmatch $runPattern) { & $fail 'run id' } }
    foreach ($name in @('Items', 'Shown')) {
        if (($Record[$name] -isnot [int] -and $Record[$name] -isnot [long]) -or $Record[$name] -lt 0) { & $fail $name }
    }
    if ($Record.Shown -gt $Record.Items -or ($Record.Status -eq 'NothingToSend' -and $Record.Items -gt 0)) { & $fail 'item counts' }
    if ($Record['SourceFailures'] -isnot [Collections.IDictionary]) { & $fail 'source failures' }
    foreach ($failure in $Record.SourceFailures.Values) {
        if ($failure -isnot [Collections.IDictionary] -or [string]$failure['SinceRunId'] -cnotmatch $runPattern -or
            -not [DateTimeOffset]::TryParse([string]$failure['Since'], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$instant) -or
            -not $failure.Contains('Error') -or ($null -ne $failure.Error -and $failure.Error -isnot [string])) { & $fail 'source failure' }
    }
    if ($Record['ToldFailures'] -isnot [array]) { & $fail 'told failures' }
    foreach ($name in $Record.ToldFailures) { if ($name -isnot [string] -or [string]::IsNullOrWhiteSpace($name)) { & $fail 'told failure' } }
    if ($Record['WarningRuns'] -isnot [Collections.IDictionary]) { & $fail 'warning runs' }
    foreach ($origin in $Record.WarningRuns.Values) { if ($origin -isnot [string] -or $origin -cnotmatch $runPattern) { & $fail 'warning run' } }
}

function Read-CWTeamsDeliveries {
    # The readable delivery records, in the order they were added. A record that cannot be
    # read, or that names a run Teams did not owe, is left as it is and proves nothing;
    # Notes says so. One written after history entries that this history does not have
    # shows that the history was lost or replaced, and stops.
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][hashtable]$History, [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.Generic.List[string]]$Notes)
    $records = New-Object 'Collections.Generic.List[object]'
    $folder = Get-CWTeamsDeliveryFolder $Directory
    if (-not [IO.Directory]::Exists($folder)) { return ,$records.ToArray() }
    # A *.tmp file is a record that was never published: its write stopped before the move.
    $names = [string[]]@([IO.Directory]::GetFiles($folder) | ForEach-Object { [IO.Path]::GetFileName($_) } |
        Where-Object { -not $_.EndsWith('.tmp', [StringComparison]::OrdinalIgnoreCase) })
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $strict = New-Object Text.UTF8Encoding($false, $true)
    foreach ($name in $names) {
        $label = 'delivery/teams/' + $name
        if ($name -cnotmatch '^[0-9]{8}\.json$') { $Notes.Add($label + ' is not a delivery record. It was left as it is.'); continue }
        try {
            $record = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ($strict.GetString([IO.File]::ReadAllBytes((Join-Path $folder $name)))))
            Assert-CWTeamsDelivery $record ([int]$name.Substring(0, 8))
        }
        catch {
            $Notes.Add($label + ' cannot be read and proves no delivery: runs that no other record names are sent. The file was left as it is (' + $_.Exception.Message + ')')
            continue
        }
        if ($record.HistorySeq -gt $History.LastSeq) {
            throw ($label + ' was written after history entry ' + $record.HistorySeq + ', but the history ends at entry ' + $History.LastSeq + '. Later history was lost; restore the history folder from backup.')
        }
        if ($History.Entries[$record.HistorySeq - 1].Hash -cne [string]$record.HistoryHash) {
            throw ('History entry ' + $record.HistorySeq + ' is not the one ' + $label + ' was written after. The history was replaced; restore it from backup.')
        }
        $unowed = @($record.Runs | Where-Object { $History.TeamsStartSeq -eq 0 -or -not $History.RunIds.ContainsKey($_) -or
            $History.RunIds[$_] -le $History.TeamsStartSeq -or $History.RunIds[$_] -gt $record.HistorySeq })
        if ($unowed.Count -gt 0) {
            $Notes.Add($label + ' names run ' + $unowed[0] + ', which Teams did not owe at that point of the history, and proves no delivery: runs that no other record names are sent. The file was left as it is.')
            continue
        }
        $records.Add($record)
    }
    return ,$records.ToArray()
}

function Get-CWTeamsLedger {
    # What Teams owes, from the history and the delivery records. Pending: the runs
    # committed after TeamsStart that no readable record names, oldest first. SourceRuns:
    # the runs after the latest readable record (Latest), whose source results Teams has
    # not been told of; Latest says where source notifications stood before them.
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][hashtable]$History)
    $notes = New-Object 'Collections.Generic.List[string]'
    $records = Read-CWTeamsDeliveries -Directory $Directory -History $History -Notes $notes
    $delivered = @{}
    foreach ($record in $records) { foreach ($id in $record.Runs) { $delivered[[string]$id] = $true } }
    $latest = $null
    $sourceFrom = $History.TeamsStartSeq
    if ($records.Count -gt 0) { $latest = $records[$records.Count - 1]; $sourceFrom = [int]$latest.HistorySeq }
    $pending = New-Object 'Collections.Generic.List[object]'
    $sourceRuns = New-Object 'Collections.Generic.List[object]'
    if ($History.TeamsStartSeq -gt 0) {
        foreach ($item in $History.Entries) {
            if ($item.Seq -le $History.TeamsStartSeq -or $item.Entry.Type -ne 'Commit') { continue }
            if (-not $delivered.ContainsKey([string]$item.Entry.RunId)) { $pending.Add($item) }
            if ($item.Seq -gt $sourceFrom) { $sourceRuns.Add($item) }
        }
    }
    return @{ Started = ($History.TeamsStartSeq -gt 0); Pending = $pending.ToArray(); SourceRuns = $sourceRuns.ToArray(); Latest = $latest; Records = $records.Count; Notes = $notes.ToArray() }
}

function Add-CWTeamsDelivery {
    # Adds the next delivery record. The caller holds .collector.lock. A number is never
    # used twice: a record that cannot be read keeps its number and its file.
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][Collections.IDictionary]$Record)
    $folder = Get-CWTeamsDeliveryFolder $Directory
    [void][IO.Directory]::CreateDirectory($folder)
    $last = 0
    foreach ($path in [IO.Directory]::GetFiles($folder)) {
        $name = [IO.Path]::GetFileName($path)
        if ($name -cmatch '^[0-9]{8}\.json$') { $last = [Math]::Max($last, [int]$name.Substring(0, 8)) }
    }
    $seq = $last + 1
    $data = [ordered]@{ SchemaVersion = 1; Seq = $seq }
    foreach ($key in $Record.Keys) { $data[[string]$key] = $Record[$key] }
    $text = ConvertTo-Json -InputObject $data -Depth 10
    Assert-CWTeamsDelivery (ConvertTo-CWHashtable (ConvertFrom-CWJsonText $text)) $seq
    Write-CWNewFile -Path (Join-Path $folder ($seq.ToString('D8') + '.json')) -Bytes ((New-Object Text.UTF8Encoding($false)).GetBytes($text))
    return $seq
}

function Test-CWTeamsWebhookConfigured {
    # Notifications are enabled once a webhook is set, whether or not it can be read.
    if (-not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('CRITICAL_WATCH_TEAMS_WEBHOOK_URL'))) { return $true }
    # A directory at the expected file path or an access error must reach the
    # normal webhook read and error reporting, not disable notifications.
    try { return (Test-Path -LiteralPath (Get-CWTeamsWebhookStorePath) -ErrorAction Stop) }
    catch { return $true }
}

function ConvertTo-CWNotifyTimeText {
    param($Value)
    if ($Value -is [DateTimeOffset] -or $Value -is [DateTime]) { return $Value.ToString('o') }
    if ($null -eq $Value) { return $null }
    return [string]$Value
}

function Get-CWSourceChanges {
    # Replays, in history order, the source results that each run saved in its committed
    # observations.json. It starts from the failures observed (Observed: Since, SinceRunId,
    # Error) and the ones told to Teams (Told); they differ while failures are not
    # notified. A source a run left out keeps its state. A failure that began and ended
    # before Teams heard of it is reported once, with both times.
    param([string]$Directory, [object[]]$Commits, [string[]]$Told, [Collections.IDictionary]$Observed, [Collections.IDictionary]$WarningRuns)
    $toldNames = @($Told | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $tracks = @{}
    $warningPositions = @{}
    if ($null -ne $WarningRuns) { foreach ($name in $WarningRuns.Keys) { $warningPositions[$name] = $WarningRuns[$name] } }
    $warnings = [ordered]@{}
    $newTrack = { @{ Failed = $false; Notified = $false; Seen = $false; Since = $null; SinceRunId = $null; Error = $null; Recovered = $false } }
    if ($null -ne $Observed) {
        foreach ($name in @($Observed.Keys)) {
            $saved = $Observed[$name]
            $track = & $newTrack
            $track.Failed = $true
            $track.Notified = $toldNames -contains [string]$name
            $track.Since = $saved['Since']; $track.SinceRunId = $saved['SinceRunId']; $track.Error = $saved['Error']
            $tracks[[string]$name] = $track
        }
    }
    foreach ($name in $toldNames) {
        if ($tracks.ContainsKey($name)) { continue }
        # Told as failed, then it recovered while failures were not told: say so now.
        $track = & $newTrack
        $track.Recovered = $true
        $tracks[$name] = $track
    }
    $transient = New-Object 'Collections.Generic.List[object]'
    foreach ($commit in @($Commits)) {
        $runId = [string]$commit.Entry.RunId
        $observations = ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Read-CWCommittedRunFile -Directory $Directory -Commit $commit.Entry -Name 'observations.json'))
        Assert-CWRunObservations $observations $runId
        $startedAt = [string]$observations.ObservedAt
        $sourceNames = [string[]]@($observations.Sources.Keys)
        [Array]::Sort($sourceNames, [StringComparer]::Ordinal)
        foreach ($name in $sourceNames) {
            $entry = $observations.Sources[$name]
            $origin = $entry['WarningRunId']
            if ($origin -and $warningPositions[$name] -cne $origin) {
                if (-not $warnings.Contains($name)) {
                    $warnings[$name] = [pscustomobject]@{ Source=$name; Count=0; FirstRunId=$origin; LastRunId=$origin; Texts=@() }
                }
                $warnings[$name].Count++
                $warnings[$name].LastRunId = $origin
                $warnings[$name].Texts = @($entry.Warnings)
                $warningPositions[$name] = $origin
            }
            if (-not $tracks.ContainsKey($name)) { $tracks[$name] = & $newTrack }
            $track = $tracks[$name]
            switch ([string]$entry.Status) {
                'Failed' {
                    if (-not $track.Failed) { $track.Failed = $true; $track.Notified = $false; $track.Since = $startedAt; $track.SinceRunId = $runId }
                    $track.Seen = $true
                    $track.Error = [string]$entry.Error
                }
                'Success' {
                    if ($track.Failed) {
                        if ($track.Notified) { $track.Recovered = $true }
                        else { $transient.Add([pscustomobject]@{ Source = $name; FailedAt = $track.Since; RecoveredAt = $startedAt; Error = $track.Error }) }
                        $track.Failed = $false; $track.Notified = $false; $track.Seen = $false; $track.Since = $null; $track.SinceRunId = $null; $track.Error = $null
                    }
                }
            }
        }
    }
    $names = [string[]]@($tracks.Keys)
    [Array]::Sort($names, [StringComparer]::Ordinal)
    # Failures already told and not seen again in these runs stay failed but are not repeated.
    $failed = @(foreach ($name in $names) {
        $track = $tracks[$name]
        if ($track.Failed -and (-not $track.Notified -or $track.Seen)) {
            [pscustomobject]@{ Source = $name; Error = $track.Error; New = (-not $track.Notified); Since = $track.Since; SinceRunId = $track.SinceRunId }
        }
    })
    $newFailures = @($failed | Where-Object { $_.New } | ForEach-Object { $_.Source })
    $recovered = @($names | Where-Object { $tracks[$_].Recovered })
    $observedNext = @{}
    foreach ($name in @($names | Where-Object { $tracks[$_].Failed })) {
        $track = $tracks[$name]
        $errorText = $null
        if ($track.Error) { $errorText = Get-CWShortText -Text ([string]$track.Error) -Length 500 }
        $observedNext[$name] = @{ Since = (ConvertTo-CWNotifyTimeText $track.Since); SinceRunId = $track.SinceRunId; Error = $errorText }
    }
    return [pscustomobject]@{
        Failed = $failed; NewFailures = $newFailures; Recovered = $recovered; Transient = @($transient.ToArray())
        NextFailed = @($names | Where-Object { $tracks[$_].Failed }); Observed = $observedNext
        WarningGroups = @($warnings.Values); WarningRuns = $warningPositions
        Changed = ($newFailures.Count -gt 0 -or $recovered.Count -gt 0 -or $transient.Count -gt 0 -or $warnings.Count -gt 0)
    }
}

function Invoke-CWNotification {
    # Sends Teams the saved decisions of the runs it owes and the source changes since the
    # last delivery, then adds a delivery record. Nothing is recorded when the post fails,
    # so those runs stay owed and are sent with the next attempt.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)]$Report,
        [Parameter(Mandatory = $true)]$Config,
        [Parameter(Mandatory = $true)][scriptblock]$Send,
        # The webhook setting the post goes to (Get-CWTeamsSettingId), kept in the record.
        [string]$SettingId,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $directoryPath = [IO.Path]::GetFullPath($Directory)
    $lock = $null
    try {
        try { $lock = [IO.File]::Open((Join-Path $directoryPath '.collector.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
        catch { throw 'Another collector or review command is using this output directory.' }
        # Only the next collection completes a stopped commit. Until then nothing is
        # delivered; the run it holds is owed once it is published.
        if (Test-Path -LiteralPath (Join-Path $directoryPath 'pending-commit.json') -ErrorAction Stop) {
            $failure = [IO.IOException]::new('Teams notification deferred because pending-commit.json exists. The next collection must finish the interrupted commit before delivery.')
            $failure.Data['CriticalWatchPendingCommit'] = $true
            throw $failure
        }
        $history = Read-CWHistory -Directory $directoryPath
        $currentRunId = [string]$Report.RunId
        if ($history.TeamsStartSeq -eq 0) { throw 'Teams delivery has not started in this output directory. A collection that starts with the Teams webhook set starts it.' }
        if (-not $history.RunIds.ContainsKey($currentRunId)) { throw ('Run ' + $currentRunId + ' is not in the history of this output directory.') }
        $ledger = Get-CWTeamsLedger -Directory $directoryPath -History $history
        $pending = @($ledger.Pending)
        # Each run's decision was saved with it (notices.json); Teams only delivers it.
        $batches = @(foreach ($commit in $pending) { ,@((Read-CWRunNotices -Directory $directoryPath -Commit $commit.Entry).Items) })
        $items = @(Merge-CWNoticeItems $batches)
        $told = @(); $observed = @{}; $warningRuns = @{}
        if ($null -ne $ledger.Latest) { $told = @($ledger.Latest.ToldFailures); $observed = $ledger.Latest.SourceFailures; $warningRuns = $ledger.Latest.WarningRuns }
        $changes = Get-CWSourceChanges -Directory $directoryPath -Commits $ledger.SourceRuns -Told $told -Observed $observed -WarningRuns $warningRuns
        $notifyFailures = [bool]$Config.NotifySourceFailures

        $result = [ordered]@{
            AttemptedAtUtc = $NowUtc.ToString('o'); RunId = $currentRunId; Status = 'NothingToSend'
            Items = $items.Count; Shown = 0; PendingRuns = $pending.Count
            FailedSources = @($changes.NextFailed); RecoveredSources = @($changes.Recovered)
            TransientFailures = @($changes.Transient | ForEach-Object { $_.Source }); Error = $null
            DeliveryNotes = @($ledger.Notes)
        }
        if ($items.Count -gt 0 -or ($notifyFailures -and $changes.Changed)) {
            # With source failures turned off, neither the decision nor the card mentions them.
            $cardFailed = @(); $cardRecovered = @(); $cardTransient = @(); $cardWarnings = @()
            if ($notifyFailures) { $cardFailed = @($changes.Failed); $cardRecovered = @($changes.Recovered); $cardTransient = @($changes.Transient); $cardWarnings = @($changes.WarningGroups) }
            $message = New-CWTeamsMessage -Items $items -Report $Report -Config $Config -FailedSources $cardFailed -RecoveredSources $cardRecovered -TransientFailures $cardTransient -WarningGroups $cardWarnings -PendingRuns $pending.Count
            # The record folder must exist before the post, so a post is not repeated
            # because its record cannot be written.
            [void][IO.Directory]::CreateDirectory((Get-CWTeamsDeliveryFolder $directoryPath))
            try {
                & $Send $message.Json
                $result.Status = 'Sent'
                $result.Shown = $message.Shown
            }
            catch {
                $result.Status = 'Failed'
                $result.Error = $_.Exception.Message
            }
        }
        if ($result.Status -ne 'Failed' -and $pending.Count -gt 0) {
            # What Teams was told changes only while failures are told, so turning them back
            # on reports a failure that began meanwhile, and the recovery of one told before.
            if ($notifyFailures) { $told = @($changes.NextFailed) }
            if ($notifyFailures -and $result.Status -eq 'Sent' -and $changes.WarningGroups.Count -gt 0) { $warningRuns = $changes.WarningRuns }
            $setting = $null
            if ($SettingId) { $setting = $SettingId }
            [void](Add-CWTeamsDelivery -Directory $directoryPath -Record ([ordered]@{
                At = $NowUtc.ToUniversalTime().ToString('o'); Status = $result.Status; SettingId = $setting
                HistorySeq = $history.LastSeq; HistoryHash = $history.LastHash
                Runs = @($pending | ForEach-Object { [string]$_.Entry.RunId }); Items = $result.Items; Shown = $result.Shown
                SourceFailures = $changes.Observed; ToldFailures = $told; WarningRuns = $warningRuns
            }))
        }
        return [pscustomobject]$result
    }
    finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Get-CWTeamsWebhookStorePath {
    $base = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
    return (Join-Path (Join-Path $base 'CriticalWatch') 'teams-webhook.dat')
}

function Get-CWTeamsWebhook {
    # The environment variable wins so that tests and special runs can redirect it.
    $fromEnvironment = [Environment]::GetEnvironmentVariable('CRITICAL_WATCH_TEAMS_WEBHOOK_URL')
    if (-not [string]::IsNullOrWhiteSpace($fromEnvironment)) {
        return [pscustomobject]@{ Url = $fromEnvironment.Trim(); Origin = 'Environment' }
    }
    $path = Get-CWTeamsWebhookStorePath
    if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { return $null }
    try {
        $secure = ConvertTo-SecureString -String ([IO.File]::ReadAllText($path).Trim())
        $url = (New-Object Net.NetworkCredential('', $secure)).Password
    }
    catch {
        throw 'The saved Teams webhook cannot be decrypted. Only the Windows account that saved it on this computer can read it; run Set-CriticalTeamsWebhook.ps1 as the account that runs the task.'
    }
    return [pscustomobject]@{ Url = $url; Origin = 'ProtectedFile' }
}

function Test-CWTeamsWebhookUrl {
    param([string]$Url)
    $uri = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https') {
        throw 'The Teams webhook URL must be an absolute HTTPS URL.'
    }
    return $uri
}

function Send-CWTeamsMessage {
    param([Parameter(Mandatory = $true)][string]$WebhookUrl, [Parameter(Mandatory = $true)][string]$Json, [int]$TimeoutSeconds = 30)
    $uri = Test-CWTeamsWebhookUrl -Url $WebhookUrl
    $body = [Text.Encoding]::UTF8.GetBytes($Json)
    for ($attempt = 0; $attempt -lt 3; $attempt++) {
        try {
            $response = Invoke-WebRequest -Uri $uri -Method Post -Body $body -ContentType 'application/json; charset=utf-8' -UseBasicParsing -TimeoutSec $TimeoutSeconds -ErrorAction Stop
            $code = [int]$response.StatusCode
            if ($code -lt 200 -or $code -ge 300) { throw ('Teams webhook returned HTTP ' + $code + '.') }
            return $code
        }
        catch {
            $status = 0
            $responseProperty = $_.Exception.PSObject.Properties['Response']
            if ($responseProperty -and $responseProperty.Value) {
                $statusProperty = $responseProperty.Value.PSObject.Properties['StatusCode']
                if ($statusProperty -and $null -ne $statusProperty.Value) { $status = [int]$statusProperty.Value }
            }
            $retryable = $status -eq 408 -or $status -eq 429 -or $status -ge 500
            if (-not $retryable -or $attempt -ge 2) {
                # The webhook URL carries its own signature; keep it out of logs.
                $detail = ([string]$_.Exception.Message).Replace($WebhookUrl, '[webhook URL]')
                if ($status -gt 0) { throw ('Teams webhook request failed with HTTP ' + $status + '. ' + $detail) }
                throw ('Teams webhook request failed. ' + $detail)
            }
            Start-Sleep -Seconds (5 * ($attempt + 1))
        }
    }
}

function Invoke-CWConfiguredNotification {
    # Config is the notification config the collection validated before it started. The
    # collection started with a webhook set, so Teams delivery owes its run.
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)]$Report, [Parameter(Mandatory = $true)]$Config)
    # An exception carries the stage it came from, so the operations record can say
    # which step failed without storing the message.
    $stage = 'WebhookRead'
    $settingId = $null
    $webhookUnreadable = $false
    try {
        # The webhook is read once, first, so any failure below is recorded against its setting.
        $webhook = $null
        try { $webhook = Get-CWTeamsWebhook }
        catch { $webhookUnreadable = $true; throw }
        # Removed while the collection ran: the runs stay owed until a webhook is set again.
        if ($null -eq $webhook) { return [pscustomobject]@{ Status = 'NotConfigured'; Items = 0; Shown = 0; Error = $null; DeliveryNotes = @(); SettingId = $null } }
        $settingId = Get-CWTeamsSettingId -WebhookUrl $webhook.Url
        $webhookUrl = $webhook.Url
        [void](Test-CWTeamsWebhookUrl -Url $webhookUrl)
        $stage = 'NotifyState'
        $send = { param($Json) [void](Send-CWTeamsMessage -WebhookUrl $webhookUrl -Json $Json) }
        $result = Invoke-CWNotification -Directory $Directory -Report $Report -Config $Config -Send $send -SettingId $settingId
    }
    catch {
        $_.Exception.Data['CriticalWatchStage'] = $stage
        $_.Exception.Data['CriticalWatchSettingId'] = $settingId
        # Only a webhook that could not be read leaves the failure without a setting that
        # a later post can be matched with.
        $_.Exception.Data['CriticalWatchWebhookUnreadable'] = $webhookUnreadable
        throw
    }
    $result | Add-Member -NotePropertyName SettingId -NotePropertyValue $settingId
    return $result
}

function Send-CWTeamsCollectorFailure {
    # The caller passes the webhook it read (null when none is set), so the setting it
    # records and the post use the same reading.
    param([string]$Message, $Webhook)
    if (-not $PSBoundParameters.ContainsKey('Webhook')) { $Webhook = Get-CWTeamsWebhook }
    if ($null -eq $Webhook) { return $false }
    $body = @(
        New-CWTeamsText -Text 'Critical Watch：収集処理が中断しました' -Bold -Size 'Large' -Color 'Attention'
        New-CWTeamsText -Text ('発生 ' + (Format-CWLocalTime ([DateTimeOffset]::UtcNow)) + '　PC：' + [Environment]::MachineName) -Subtle
        New-CWTeamsText -Text (Get-CWShortText -Text $Message -Length 500)
        New-CWTeamsText -Text 'この実行では脆弱性情報の判定と通知を行っていません。data\status.json と PowerShell の出力を確認してください。' -Subtle -Separator
    )
    [void](Send-CWTeamsMessage -WebhookUrl $Webhook.Url -Json (ConvertTo-CWTeamsMessageJson -Body $body))
    return $true
}
