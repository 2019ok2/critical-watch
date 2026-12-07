# Notification decisions and Teams delivery. A collection decides what to notify
# while it commits (New-CWRunNotices -> runs/<id>/notices.json). Teams and the
# Windows monitor then deliver those saved decisions; Teams keeps its own
# notify-state.json. Nothing here changes collection checkpoints or review decisions.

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
    # The saved decision of one run. Every saved run has one; a missing or damaged file
    # is reported, never decided again from today's data.
    param([string]$Directory, [string]$RunId)
    $path = Join-Path (Join-Path (Join-Path $Directory 'runs') $RunId) 'notices.json'
    if (-not [IO.File]::Exists($path)) {
        throw ('Missing runs/' + $RunId + '/notices.json. Restore it from backup; this run decided its notifications when it was saved.')
    }
    $notices = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($path)))
    Assert-CWRunNotices $notices $RunId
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
    # SourceHeldRunId: a saved run whose source results cannot be read yet.
    # PendingRuns: how many runs' saved decisions the items come from.
    param(
        [object[]]$Items, $Report, $Config,
        [object[]]$FailedSources, [string[]]$RecoveredSources, [object[]]$TransientFailures,
        [string]$SourceHeldRunId, [object[]]$WarningGroups, [int]$PendingRuns = 1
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
            $body.Add((New-CWTeamsText -Text ('送信できなかった回を含む ' + $PendingRuns + '回分の収集です。各項目は、その回の収集時点で判定した内容です。') -Subtle))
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
        if ($SourceHeldRunId) {
            $body.Add((New-CWTeamsText -Text ('実行 ' + $SourceHeldRunId + ' の結果（data\runs\' + $SourceHeldRunId + '\status.json）を読み取れないため、この回以降の取得元の警告・失敗・復旧は保留中です。読み取れるようになった後の通知で送ります。') -Subtle -Separator))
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

function Read-CWNotifyLedgerFile {
    param([string]$Directory)
    $path = Join-Path $Directory 'notify-state.json'
    if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) { return $null }
    $state = ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $path))
    $instant = [DateTimeOffset]::MinValue
    if ($state -isnot [Collections.IDictionary] -or $state['SchemaVersion'] -ne 1 -or
        -not [DateTimeOffset]::TryParse([string]$state['CreatedAtUtc'], [ref]$instant) -or
        $state['StartRunId'] -isnot [string] -or $state['StartRunId'] -notmatch '^[A-Za-z0-9_-]+$' -or
        $state['PendingRunIds'] -isnot [array] -or $state['LastFailedSources'] -isnot [array] -or
        $state['HandledRuns'] -isnot [Collections.IDictionary] -or $state['SourceRuns'] -isnot [Collections.IDictionary] -or
        $state['SourceFailures'] -isnot [Collections.IDictionary] -or -not $state.ContainsKey('LastResult')) {
        throw 'Invalid or unsupported notify-state.json. Preserve the directory; restore a current backup or use a new output directory.'
    }
    $last = $state.LastResult
    if ($null -ne $last) {
        if ($last -isnot [Collections.IDictionary] -or $last['Status'] -notin @('Sent','NothingToSend','Failed') -or
            $last['RunId'] -notmatch '^[A-Za-z0-9_-]+$' -or -not [DateTimeOffset]::TryParse([string]$last['AttemptedAtUtc'], [ref]$instant) -or
            $last['FailedSources'] -isnot [array] -or $last['RecoveredSources'] -isnot [array] -or $last['TransientFailures'] -isnot [array] -or
            -not $last.ContainsKey('SourceHeldRunId') -or -not $last.ContainsKey('Error')) { throw 'Invalid LastResult in notify-state.json.' }
        foreach ($name in @('Items','Shown','PendingRuns')) {
            $value = $last[$name]
            if (($value -isnot [int] -and $value -isnot [long]) -or $value -lt 0) { throw ('Invalid LastResult.' + $name + ' in notify-state.json.') }
        }
        if ($last.Shown -gt $last.Items) { throw 'Invalid LastResult.Shown in notify-state.json.' }
    }
    foreach ($id in (@($state.HandledRuns.Keys) + @($state.SourceRuns.Keys) + $state.PendingRunIds)) {
        if ($id -isnot [string] -or $id -notmatch '^[A-Za-z0-9_-]+$') { throw 'Invalid run ID in notify-state.json.' }
    }
    foreach ($source in $state.LastFailedSources) {
        if ($source -isnot [string] -or [string]::IsNullOrWhiteSpace($source)) { throw 'Invalid source name in notify-state.json.' }
    }
    foreach ($handled in $state.HandledRuns.Values) {
        if ($handled -isnot [Collections.IDictionary] -or $handled['Mode'] -notin @('Baseline','Sent','NothingToSend') -or
            -not [DateTimeOffset]::TryParse([string]$handled['HandledAtUtc'], [ref]$instant)) {
            throw 'Invalid handled run in notify-state.json.'
        }
    }
    foreach ($record in $state.SourceFailures.Values) {
        if ($record -isnot [Collections.IDictionary] -or $record['SinceRunId'] -notmatch '^[A-Za-z0-9_-]+$' -or
            -not [DateTimeOffset]::TryParse([string]$record['Since'], [ref]$instant) -or -not $record.ContainsKey('Error')) {
            throw 'Invalid stored source failure in notify-state.json.'
        }
    }
    foreach ($readTime in $state.SourceRuns.Values) {
        if (-not [DateTimeOffset]::TryParse([string]$readTime, [ref]$instant)) { throw 'Invalid source position in notify-state.json.' }
    }
    if ($state.ContainsKey('WarningRuns')) {
        if ($state.WarningRuns -isnot [Collections.IDictionary]) { throw 'Invalid WarningRuns in notify-state.json.' }
        foreach ($name in $state.WarningRuns.Keys) {
            if ([string]::IsNullOrWhiteSpace($name) -or $state.WarningRuns[$name] -isnot [string] -or $state.WarningRuns[$name] -notmatch '^[A-Za-z0-9_-]{1,255}\z') {
                throw 'Invalid WarningRuns source or episode in notify-state.json.'
            }
        }
    }
    return $state
}

function New-CWNotifyState {
    # StartRunId is the first run notifications cover: earlier runs are history, and
    # every run from it on is sent, however its own notification attempt ended.
    # HandledRuns are the runs whose CVEs are done; SourceRuns the runs whose source
    # results are read, which can lag behind while a saved result cannot be read.
    # SourceFailures are the failures observed; LastFailedSources the ones told to Teams.
    param([string]$StartRunId, [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow)
    return @{
        SchemaVersion = 1; CreatedAtUtc = $NowUtc.ToString('o'); StartRunId = $StartRunId; HandledRuns = @{}; SourceRuns = @{}
        SourceFailures = @{}; LastFailedSources = @(); PendingRunIds = @(); LastResult = $null
    }
}

function Test-CWRecordedTeamsUse {
    # With both notification files missing, the operations records still tell whether
    # Teams was used here, so a lost ledger is not taken for a first setup. A standalone
    # collector-error post does not prove delivery of any collection, so require a
    # committed run ID.
    param([string]$Directory)
    $operations = Join-Path $Directory 'operations'
    if (-not (Test-Path -LiteralPath $operations -ErrorAction Stop)) { return $false }
    if (-not (Test-Path -LiteralPath $operations -PathType Container -ErrorAction Stop)) {
        # A new installation can still collect when its operation recording
        # fails. Existing collection artifacts make the missing history ambiguous.
        foreach ($file in @('runs','state.json','status.json','pending-commit.json')) {
            if (Test-Path -LiteralPath (Join-Path $Directory $file) -ErrorAction Stop) { throw 'Cannot inspect the operations directory for prior Teams use.' }
        }
        return $false
    }
    foreach ($file in (Get-ChildItem -LiteralPath $operations -File -Filter '*.json' -ErrorAction Stop)) {
        try { $record = ConvertFrom-CWJsonText ([IO.File]::ReadAllText($file.FullName)) }
        catch { throw ('Cannot determine prior Teams use from ' + $file.FullName + '. Restore the operation record before initializing notifications.') }
        if ((Get-CWNotifyField $record 'SchemaVersion') -ne 1 -or (Get-CWNotifyField $record 'Phase') -notin @('Started','Finished')) {
            throw ('Cannot determine prior Teams use from ' + $file.FullName + '. Restore the operation record before initializing notifications.')
        }
        if ($record.Phase -eq 'Started') { continue }
        $status = Get-CWNotifyField $record 'TeamsStatus'
        if ([string]::IsNullOrWhiteSpace([string](Get-CWNotifyField $record 'RunId'))) {
            if ($null -eq (Get-CWNotifyField $record 'CollectionStatus') -and (Get-CWNotifyField $record 'OutputStatus') -eq 'NotReached' -and
                $status -in @('Skipped','NotConfigured','NotReached','Sent','Failed')) { continue }
            throw ('Missing RunId for a finished operation reporting a collection or output result in ' + $file.FullName + '. Restore the operation record before initializing notifications.')
        }
        if ($status -in @('Sent','NothingToSend','Failed') -or (Get-CWNotifyField $record 'TeamsSettingId')) { return $true }
        if ($status -notin @('Skipped','NotConfigured','NotReached')) { throw ('Invalid Teams status in ' + $file.FullName) }
    }
    return $false
}

function Read-CWNotifyStartMarker {
    param([string]$Directory)
    $markerPath = Join-Path $Directory 'notify-start.json'
    if (Test-Path -LiteralPath $markerPath -ErrorAction Stop) {
        $marker = ConvertTo-CWHashtable (ConvertFrom-CWJsonText ([IO.File]::ReadAllText($markerPath)))
        $instant = [DateTimeOffset]::MinValue
        if ($marker -isnot [Collections.IDictionary] -or $marker['SchemaVersion'] -ne 1 -or
            $marker['Phase'] -notin @('Initializing','Active','Resetting') -or $marker['StartRunId'] -isnot [string] -or
            $marker.StartRunId -notmatch '^[A-Za-z0-9_-]+$' -or -not [DateTimeOffset]::TryParse([string]$marker['CreatedAtUtc'], [ref]$instant)) {
            throw 'Invalid notify-start.json. Restore the notification start marker from backup.'
        }
        if ($marker.Phase -eq 'Resetting') {
            if ($marker.StartRunId -cne (Get-CWRunIdPrefix $instant.AddMilliseconds(1)) -or $marker['BaselineRunIds'] -isnot [array]) {
                throw 'Invalid recovery boundary in notify-start.json. Restore the notification start marker from backup.'
            }
            foreach ($id in $marker.BaselineRunIds) {
                if ($id -isnot [string] -or $id -notmatch '^[A-Za-z0-9_-]{1,255}\z' -or [string]::CompareOrdinal($id,$marker.StartRunId) -lt 0) {
                    throw 'Invalid archived recovery run in notify-start.json. Restore the notification start marker from backup.'
                }
            }
        }
        return $marker
    }
}

function Get-CWNotifyLedger {
    # Initialization callers hold .collector.lock. The marker persists even if
    # the changing ledger is lost. No delivery occurs in the Initializing phase.
    param([string]$Directory, [switch]$Initialize, [string]$StartRunId, [DateTimeOffset]$NowUtc, [switch]$ForDelivery)
    # A concurrent collection may have published its archive before its source
    # checkpoints. Delivery holds the collector lock here. Only collection can
    # repair the journal, so leave both notification positions untouched.
    if ($ForDelivery -and (Test-Path -LiteralPath (Join-Path $Directory 'pending-commit.json') -ErrorAction Stop)) {
        $failure = [IO.IOException]::new('Teams notification deferred because pending-commit.json exists. The next collection must finish the interrupted commit before delivery.')
        $failure.Data['CriticalWatchPendingCommit'] = $true
        throw $failure
    }
    $markerPath = Join-Path $Directory 'notify-start.json'
    $marker = Read-CWNotifyStartMarker $Directory
    if ($null -ne $marker -and $marker.Phase -eq 'Resetting') {
        throw 'Notification setup is incomplete after an explicit reset. Rerun Reset-CriticalTeamsNotification.ps1 with this output directory to finish the saved recovery.'
    }
    $state = Read-CWNotifyLedgerFile $Directory
    $created = $null -eq $state
    # The start marker is always written before the ledger, so a ledger without it
    # means the marker was lost.
    if ($null -eq $marker -and -not $created) {
        throw 'Missing notify-start.json for an existing notify-state.json. Restore both files from the same backup.'
    }
    if ($null -ne $marker -and $null -ne $state -and ($marker.StartRunId -cne $state.StartRunId -or
        [DateTimeOffset]$marker.CreatedAtUtc -ne [DateTimeOffset]$state.CreatedAtUtc)) {
        throw 'notify-start.json does not match notify-state.json. Restore both files from the same output directory.'
    }
    if ($null -ne $marker -and $marker.Phase -eq 'Active') {
        if ($created) { throw 'Missing notify-state.json for an active notification ledger. Restore it from backup, or use Reset-CriticalTeamsNotification.ps1 to abandon old unsent notifications.' }
        return @{State=$state; Created=$false}
    }
    if ($created -and (Test-CWRecordedTeamsUse $Directory)) {
        throw 'Missing notify-state.json despite recorded Teams use. Restore it from backup, or use Reset-CriticalTeamsNotification.ps1 to abandon old unsent notifications.'
    }
    if ($null -ne $marker -and -not $created -and ($state.HandledRuns.Count -gt 0 -or $state.SourceRuns.Count -gt 0 -or
        $state.PendingRunIds.Count -gt 0 -or $null -ne $state.LastResult -or $state.SourceFailures.Count -gt 0 -or $state.LastFailedSources.Count -gt 0 -or
        ($state.ContainsKey('WarningRuns') -and $state.WarningRuns.Count -gt 0))) {
        throw 'notify-start.json is still initializing but notify-state.json already records activity. Restore the matching notification files.'
    }
    if (-not $Initialize) {
        if ($null -ne $marker) { throw 'Notification setup is incomplete in notify-start.json. Retry collection with the configured Teams webhook.' }
        return @{State=$state; Created=$false}
    }
    if ($null -eq $marker) {
        if ($StartRunId -notmatch '^[A-Za-z0-9_-]+$') { throw 'Cannot initialize notifications without a valid start run ID.' }
        $marker = @{SchemaVersion=1; Phase='Initializing'; StartRunId=$StartRunId; CreatedAtUtc=$NowUtc.ToString('o')}
        Write-CWAtomicText $markerPath (ConvertTo-Json $marker)
    }
    if ($created) {
        $state = New-CWNotifyState -StartRunId $marker.StartRunId -NowUtc ([DateTimeOffset]$marker.CreatedAtUtc)
        Write-CWAtomicText (Join-Path $Directory 'notify-state.json') (ConvertTo-Json $state -Depth 20)
    }
    $marker.Phase = 'Active'
    Write-CWAtomicText $markerPath (ConvertTo-Json $marker)
    return @{State=$state; Created=$created}
}

function Read-CWNotifyState {
    param([string]$Directory)
    return (Get-CWNotifyLedger -Directory $Directory).State
}

function Get-CWLostNotifyMarker {
    # Read-only eligibility check, repeated under the collector lock after confirmation.
    param([string]$Directory)
    if (-not (Test-Path -LiteralPath $Directory -PathType Container -ErrorAction Stop)) { throw 'The collection output directory does not exist.' }
    $marker = Read-CWNotifyStartMarker $Directory
    if ($null -ne $marker -and $marker.Phase -eq 'Resetting') { return $marker }
    if (Test-Path -LiteralPath (Join-Path $Directory 'notify-state.json') -ErrorAction Stop) {
        throw 'notify-state.json exists. This command only recovers a missing ledger. The existing file has been preserved.'
    }
    if (($null -eq $marker -or $marker.Phase -ne 'Active') -and -not (Test-CWRecordedTeamsUse $Directory)) {
        throw 'No evidence of a lost active Teams notification ledger in this output directory.'
    }
    return $marker
}

function Reset-CWLostNotifyLedger {
    param([string]$Directory, [AllowNull()][Collections.IDictionary]$ExpectedMarker)
    $lock = $null
    try {
        try { $lock = [IO.File]::Open((Join-Path $Directory '.collector.lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
        catch { throw 'Cannot lock this output directory for Teams recovery. Check that it is writable and another collector or review command is not using it.' }
        $marker = Get-CWLostNotifyMarker $Directory
        if ((Get-CWValueHash $marker) -cne (Get-CWValueHash $ExpectedMarker)) {
            throw 'The Teams start marker changed during confirmation. Inspect the current notification history and retry.'
        }
        $markerPath = Join-Path $Directory 'notify-start.json'
        if ($null -eq $marker -or $marker.Phase -ne 'Resetting') {
            $now = [DateTimeOffset]::UtcNow
            # Run IDs have millisecond precision. An already started collection
            # in the same millisecond belongs to the old delivery history.
            $boundary = Get-CWRunIdPrefix $now.AddMilliseconds(1)
            $oldStart = Get-CWNotifyField $marker 'StartRunId'
            $runs = Join-Path $Directory 'runs'
            $baseline = @(if (Test-Path -LiteralPath $runs -ErrorAction Stop) {
                if (-not (Test-Path -LiteralPath $runs -PathType Container -ErrorAction Stop)) { throw 'Cannot inspect archived runs for Teams recovery.' }
                foreach ($folder in (Get-ChildItem -LiteralPath $runs -Directory -Force -ErrorAction Stop)) {
                    # Explicit historical/future collection times are supported.
                    # Already reserved future IDs must also be excluded, without
                    # pushing the boundary forward for genuinely new collections.
                    if ([string]::CompareOrdinal($folder.Name,$boundary) -ge 0) {
                        if ($folder.Name -notmatch '^[A-Za-z0-9_-]{1,255}\z') { throw ('Invalid run directory for Teams recovery: ' + $folder.Name) }
                        $folder.Name
                    }
                }
            })
            $marker = @{SchemaVersion=1; Phase='Resetting'; StartRunId=$boundary; CreatedAtUtc=$now.ToString('o'); PreviousStartRunId=$oldStart; BaselineRunIds=$baseline}
            Write-CWAtomicText $markerPath (ConvertTo-Json $marker)
        }
        $expected = New-CWNotifyState $marker.StartRunId ([DateTimeOffset]$marker.CreatedAtUtc)
        foreach ($id in $marker.BaselineRunIds) {
            $expected.HandledRuns[$id] = @{HandledAtUtc=$expected.CreatedAtUtc; Mode='Baseline'}
            $expected.SourceRuns[$id] = $expected.CreatedAtUtc
        }
        $existing = Read-CWNotifyLedgerFile $Directory
        if ($null -eq $existing) {
            Write-CWAtomicText (Join-Path $Directory 'notify-state.json') (ConvertTo-Json $expected -Depth 20)
        }
        elseif ((Get-CWValueHash $existing) -cne (Get-CWValueHash $expected)) {
            throw 'The existing notify-state.json differs from the recorded reset. Both files have been preserved.'
        }
        $marker.Phase = 'Active'
        $marker.Remove('BaselineRunIds')
        Write-CWAtomicText $markerPath (ConvertTo-Json $marker)
        return $marker.StartRunId
    }
    finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Test-CWTeamsWebhookConfigured {
    # Notifications are enabled once a webhook is set, whether or not it can be read.
    if (-not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('CRITICAL_WATCH_TEAMS_WEBHOOK_URL'))) { return $true }
    # A directory at the expected file path or an access error must reach the
    # normal webhook read and error reporting, not disable notifications.
    try { return (Test-Path -LiteralPath (Get-CWTeamsWebhookStorePath) -ErrorAction Stop) }
    catch { return $true }
}

function Initialize-CWNotifyStart {
    # Saves, once, where notifications begin, before anything that can fail first: an
    # unreadable webhook or config, or another run that reaches Teams first. Runs from
    # StartRunId on then stay pending until they are sent.
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][string]$StartRunId, [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow, [switch]$ForDelivery)
    $directoryPath = [IO.Path]::GetFullPath($Directory)
    [void][IO.Directory]::CreateDirectory($directoryPath)
    $lock = $null
    try {
        try { $lock = [IO.File]::Open((Join-Path $directoryPath '.collector.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
        catch { throw 'Another collector or review command is using this output directory.' }
        return (Get-CWNotifyLedger -Directory $directoryPath -Initialize -StartRunId $StartRunId -NowUtc $NowUtc -ForDelivery:$ForDelivery).Created
    }
    finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Get-CWRunSourceResults {
    # The per-source results of one run, from its saved status.json; the current run's
    # report is already in memory. A missing or invalid committed status keeps
    # the source cursor here until its complete ordered results are available.
    param([string]$Directory, [string]$RunId, $Report)
    $unread = @{ Status = 'Unread'; StartedAt = $null; Sources = @() }
    if ([string]$Report.RunId -eq $RunId) { $saved = $Report }
    else {
        $path = Join-Path (Join-Path (Join-Path $Directory 'runs') $RunId) 'status.json'
        try { $saved = ConvertFrom-CWJsonText ([IO.File]::ReadAllText($path)) }
        catch { return $unread }
    }
    if ($null -eq $saved -or $saved -is [array] -or (Get-CWNotifyField $saved 'RunId') -cne $RunId) { return $unread }
    if ($saved -is [Collections.IDictionary]) { $sources = $saved['Sources'] }
    else {
        $sourcesProperty = $saved.PSObject.Properties['Sources']
        if ($null -eq $sourcesProperty) { return $unread }
        $sources = $sourcesProperty.Value
    }
    $startedAt = Get-CWNotifyField $saved 'StartedAt'
    $instant = [DateTimeOffset]::MinValue
    if ($sources -isnot [array] -or $sources.Count -eq 0 -or -not [DateTimeOffset]::TryParse([string]$startedAt, [ref]$instant)) { return $unread }
    $seen = @{}
    foreach ($entry in $sources) {
        $name = Get-CWNotifyField $entry 'Source'
        if ($name -isnot [string] -or [string]::IsNullOrWhiteSpace($name) -or $seen.ContainsKey($name) -or
            (Get-CWNotifyField $entry 'Status') -notin @('Success','Failed')) { return $unread }
        $seen[$name] = $true
        # Every source result carries its warnings, the run that began them and its
        # coverage notes; a result without them is not read as having none.
        foreach ($field in @('Warnings','WarningRunId','CoverageNotes')) {
            $present = if ($entry -is [Collections.IDictionary]) { $entry.Contains($field) } else { $null -ne $entry.PSObject.Properties[$field] }
            if (-not $present) { return $unread }
        }
        # Read directly: a function return would turn an empty array into $null.
        if ($entry -is [Collections.IDictionary]) { $sourceWarnings = $entry['Warnings'] } else { $sourceWarnings = $entry.Warnings }
        $origin = Get-CWNotifyField $entry 'WarningRunId'
        if ($sourceWarnings -isnot [array]) { return $unread }
        if ($sourceWarnings.Count -eq 0) {
            if ($null -ne $origin) { return $unread }
        } else {
            if ($origin -isnot [string] -or $origin -notmatch '^[A-Za-z0-9_-]{1,255}\z') { return $unread }
            foreach ($warningText in $sourceWarnings) {
                if ($warningText -isnot [string] -or [string]::IsNullOrWhiteSpace($warningText)) { return $unread }
            }
        }
    }
    return @{ Status = 'Ok'; StartedAt = $startedAt; Sources = $sources }
}

function ConvertTo-CWNotifyTimeText {
    param($Value)
    if ($Value -is [DateTimeOffset] -or $Value -is [DateTime]) { return $Value.ToString('o') }
    if ($null -eq $Value) { return $null }
    return [string]$Value
}

function Get-CWSourceChanges {
    # Replays the source results of the runs not read yet, oldest first. It starts from
    # the failures observed (Observed: Since, SinceRunId, Error) and the ones told to Teams
    # (Told); they differ while failures are not notified. A source a run left out keeps
    # its state. A failure that began and ended before Teams heard of it is reported once,
    # with both times. A saved run whose results cannot be read stops the replay: it and
    # every later run are read again next time, so its failures are neither lost nor
    # mistaken for none.
    param([string]$Directory, [string[]]$RunIds, $Report, [string[]]$Told, [Collections.IDictionary]$Observed, [Collections.IDictionary]$WarningRuns)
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
            if ($saved -is [Collections.IDictionary]) { $track.Since = $saved['Since']; $track.SinceRunId = $saved['SinceRunId']; $track.Error = $saved['Error'] }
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
    $applied = New-Object 'Collections.Generic.List[string]'
    $heldRunId = $null
    foreach ($runId in @($RunIds)) {
        $run = Get-CWRunSourceResults -Directory $Directory -RunId $runId -Report $Report
        if ($run.Status -eq 'Unread') { $heldRunId = $runId; break }
        $applied.Add($runId)
        foreach ($entry in @($run.Sources)) {
            $name = [string](Get-CWNotifyField $entry 'Source')
            if (-not $name) { continue }
            $origin = Get-CWNotifyField $entry 'WarningRunId'
            if ($origin -and $warningPositions[$name] -cne $origin) {
                if (-not $warnings.Contains($name)) {
                    $warnings[$name] = [pscustomobject]@{ Source=$name; Count=0; FirstRunId=$origin; LastRunId=$origin; Texts=@() }
                }
                $warnings[$name].Count++
                $warnings[$name].LastRunId = $origin
                $warnings[$name].Texts = $entry.Warnings
                $warningPositions[$name] = $origin
            }
            if (-not $tracks.ContainsKey($name)) { $tracks[$name] = & $newTrack }
            $track = $tracks[$name]
            switch ([string](Get-CWNotifyField $entry 'Status')) {
                'Failed' {
                    if (-not $track.Failed) { $track.Failed = $true; $track.Notified = $false; $track.Since = $run.StartedAt; $track.SinceRunId = $runId }
                    $track.Seen = $true
                    $track.Error = [string](Get-CWNotifyField $entry 'Error')
                }
                'Success' {
                    if ($track.Failed) {
                        if ($track.Notified) { $track.Recovered = $true }
                        else { $transient.Add([pscustomobject]@{ Source = $name; FailedAt = $track.Since; RecoveredAt = $run.StartedAt; Error = $track.Error }) }
                        $track.Failed = $false; $track.Notified = $false; $track.Seen = $false; $track.Since = $null; $track.SinceRunId = $null; $track.Error = $null
                    }
                }
            }
        }
    }
    $names = @($tracks.Keys | Sort-Object)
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
        AppliedRuns = @($applied.ToArray()); HeldRunId = $heldRunId
        WarningGroups = @($warnings.Values); WarningRuns = $warningPositions
        Changed = ($newFailures.Count -gt 0 -or $recovered.Count -gt 0 -or $transient.Count -gt 0 -or $warnings.Count -gt 0)
    }
}

function Invoke-CWNotification {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)]$Report,
        [Parameter(Mandatory = $true)]$Config,
        [Parameter(Mandatory = $true)][scriptblock]$Send,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $directoryPath = [IO.Path]::GetFullPath($Directory)
    $lock = $null
    try {
        try { $lock = [IO.File]::Open((Join-Path $directoryPath '.collector.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
        catch { throw 'Another collector or review command is using this output directory.' }
        $state = (Get-CWNotifyLedger -Directory $directoryPath -Initialize -StartRunId ([string]$Report.RunId) -NowUtc $NowUtc -ForDelivery).State
        $runsPath = Join-Path $directoryPath 'runs'
        $currentRunId = [string]$Report.RunId
        $runIds = @(foreach ($folder in (Get-ChildItem -LiteralPath $runsPath -Directory -ErrorAction Stop)) {
            if ($folder.Name -eq $currentRunId -or $state.HandledRuns.ContainsKey($folder.Name) -or $state.SourceRuns.ContainsKey($folder.Name)) {
                $folder.Name
            }
            else {
                # Core reserves a directory before collecting. An interrupted run
                # can leave it empty. Any published archive makes this run eligible.
                $artifacts = Get-ChildItem -LiteralPath $folder.FullName -Force -ErrorAction Stop |
                    Where-Object { $_.Name -in @('candidates.json','candidates.csv','notices.json','status.json') } | Select-Object -First 1
                if ($artifacts) { $folder.Name }
            }
        })
        if ($runIds -notcontains $currentRunId) { throw ('Missing current run archive: ' + $currentRunId) }
        # A directory that disappears while one of its cursors lags still needs
        # attention. Include positions left pending by a previous delivery error.
        $awaitingSource = @($state.HandledRuns.Keys | Where-Object { -not $state.SourceRuns.ContainsKey($_) })
        $awaitingItems = @($state.SourceRuns.Keys | Where-Object { -not $state.HandledRuns.ContainsKey($_) })
        $runIds = @(@($runIds) + $awaitingSource + $awaitingItems + @($state['PendingRunIds'] | Where-Object { $_ }) | Sort-Object -Unique)
        foreach ($runId in $runIds) {
            if ([string]::CompareOrdinal($runId, $state.StartRunId) -ge 0) { continue }
            if (-not $state.HandledRuns.ContainsKey($runId)) { $state.HandledRuns[$runId] = @{ HandledAtUtc = $NowUtc.ToString('o'); Mode = 'Baseline' } }
            if (-not $state.SourceRuns.ContainsKey($runId)) { $state.SourceRuns[$runId] = $NowUtc.ToString('o') }
        }
        $pending = @($runIds | Where-Object { -not $state.HandledRuns.ContainsKey($_) })
        $sourcePending = @($runIds | Where-Object { -not $state.SourceRuns.ContainsKey($_) })
        try {
            # Each run's decision was saved with it (notices.json); Teams only delivers it.
            $batches = @(foreach ($runId in @($pending | Sort-Object)) { ,@((Read-CWRunNotices -Directory $directoryPath -RunId $runId).Items) })
            $items = @(Merge-CWNoticeItems $batches)
        }
        catch {
            # Remember the discovered runs even if the failing file/directory is
            # subsequently removed. A later retry must see all pending archives.
            $state['PendingRunIds'] = $pending
            Write-CWAtomicText (Join-Path $directoryPath 'notify-state.json') (ConvertTo-Json -InputObject $state -Depth 20)
            throw
        }

        $told = @($state.LastFailedSources | Where-Object { $_ } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
        $changes = Get-CWSourceChanges -Directory $directoryPath -RunIds $sourcePending -Report $Report -Told $told -Observed $state.SourceFailures -WarningRuns $state['WarningRuns']
        $notifyFailures = [bool]$Config.NotifySourceFailures

        $result = [ordered]@{
            AttemptedAtUtc = $NowUtc.ToString('o'); RunId = [string]$Report.RunId; Status = 'NothingToSend'
            Items = $items.Count; Shown = 0; PendingRuns = $pending.Count
            FailedSources = @($changes.NextFailed); RecoveredSources = @($changes.Recovered)
            TransientFailures = @($changes.Transient | ForEach-Object { $_.Source }); SourceHeldRunId = $changes.HeldRunId; Error = $null
        }
        if ($items.Count -gt 0 -or ($notifyFailures -and $changes.Changed)) {
            # With source failures turned off, neither the decision nor the card mentions them.
            $cardFailed = @(); $cardRecovered = @(); $cardTransient = @(); $cardWarnings = @(); $cardHeld = $null
            if ($notifyFailures) { $cardFailed = @($changes.Failed); $cardRecovered = @($changes.Recovered); $cardTransient = @($changes.Transient); $cardHeld = $changes.HeldRunId; $cardWarnings = @($changes.WarningGroups) }
            $message = New-CWTeamsMessage -Items $items -Report $Report -Config $Config -FailedSources $cardFailed -RecoveredSources $cardRecovered -TransientFailures $cardTransient -SourceHeldRunId $cardHeld -WarningGroups $cardWarnings -PendingRuns $pending.Count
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
        if ($result.Status -ne 'Failed') {
            $state['PendingRunIds'] = @()
            foreach ($runId in $pending) { $state.HandledRuns[$runId] = @{ HandledAtUtc = $NowUtc.ToString('o'); Mode = $result.Status } }
            foreach ($runId in @($changes.AppliedRuns)) { $state.SourceRuns[$runId] = $NowUtc.ToString('o') }
            $state.SourceFailures = $changes.Observed
            # What Teams was told changes only while failures are told, so turning them back
            # on reports a failure that began meanwhile, and the recovery of one told before.
            if ($notifyFailures) { $state.LastFailedSources = @($changes.NextFailed) }
            if ($notifyFailures -and $result.Status -eq 'Sent' -and $changes.WarningGroups.Count -gt 0) { $state['WarningRuns'] = $changes.WarningRuns }
            if ($changes.HeldRunId) {
                $result.Status = 'Failed'
                $result.ErrorStage = 'NotifyState'
                $result.Error = 'Cannot read valid source results from runs/' + $changes.HeldRunId + '/status.json. Repair the archive to resume source notifications.'
            }
        }
        else { $state['PendingRunIds'] = $pending }
        $state.LastResult = $result
        Write-CWAtomicText (Join-Path $directoryPath 'notify-state.json') (ConvertTo-Json -InputObject $state -Depth 20)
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
    # Config is the notification config the collection validated before it started.
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)]$Report, [Parameter(Mandatory = $true)]$Config)
    # An exception carries the stage it came from, so the operations record can say
    # which step failed without storing the message.
    $stage = 'WebhookRead'
    $settingId = $null
    $webhookUnreadable = $false
    try {
        if (-not (Test-CWTeamsWebhookConfigured)) { return [pscustomobject]@{ Status = 'NotConfigured'; Items = 0; Shown = 0; Error = $null; SettingId = $null } }
        # The webhook is read once, first, so any failure below is recorded against its
        # setting. One that cannot be read is reported after the next step.
        $webhook = $null
        $readFailure = $null
        try { $webhook = Get-CWTeamsWebhook }
        catch { $readFailure = $_; $webhookUnreadable = $true }
        if ($null -ne $webhook) { $settingId = Get-CWTeamsSettingId -WebhookUrl $webhook.Url }
        # Where notifications begin is saved before anything is reported, so this run stays
        # pending whatever fails next.
        $stage = 'NotifyState'
        [void](Initialize-CWNotifyStart -Directory $Directory -StartRunId ([string]$Report.RunId) -ForDelivery)
        $stage = 'WebhookRead'
        if ($null -ne $readFailure) { throw $readFailure }
        if ($null -eq $webhook) { return [pscustomobject]@{ Status = 'NotConfigured'; Items = 0; Shown = 0; Error = $null; SettingId = $null } }
        $webhookUrl = $webhook.Url
        [void](Test-CWTeamsWebhookUrl -Url $webhookUrl)
        $stage = 'NotifyState'
        $send = { param($Json) [void](Send-CWTeamsMessage -WebhookUrl $webhookUrl -Json $Json) }
        $result = Invoke-CWNotification -Directory $Directory -Report $Report -Config $Config -Send $send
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
