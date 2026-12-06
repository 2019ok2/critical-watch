# Teams notification. Runs after a collection is committed: it reads the
# immutable run output (runs/<id>/candidates.json) and keeps its own
# notify-state.json. It never changes collection checkpoints or review decisions.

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
    if (Test-Path -LiteralPath $local -PathType Leaf) { return $local }
    return (Join-Path $directory 'notify.json')
}

function Read-CWNotifyConfig {
    param([string]$Path)
    $config = Get-CWNotifyDefaultConfig
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $config }
    try { $raw = ConvertFrom-Json -InputObject (Get-Content -Encoding UTF8 -Raw -LiteralPath $Path) }
    catch { throw ('Notification config is not valid JSON: ' + $Path) }
    foreach ($name in @('Scope', 'MaxItemsPerMessage', 'NotifySourceFailures', 'Targets')) {
        $value = Get-CWNotifyField $raw $name
        if ($null -ne $value) { $config.$name = $value }
    }
    if ($config.Scope -notin @('WatchedProducts', 'All')) { throw 'Notification config Scope must be WatchedProducts or All.' }
    $maximum = 0
    if (-not [int]::TryParse([string]$config.MaxItemsPerMessage, [ref]$maximum) -or $maximum -lt 1 -or $maximum -gt 50) {
        throw 'Notification config MaxItemsPerMessage must be between 1 and 50.'
    }
    $config.MaxItemsPerMessage = $maximum
    if ($config.NotifySourceFailures -isnot [bool]) { throw 'Notification config NotifySourceFailures must be true or false.' }
    $knownSources = @('NVD', 'RedHat', 'AmazonLinux2023', 'OracleMySQL')
    $targets = @(
        foreach ($target in @($config.Targets)) {
            $name = [string](Get-CWNotifyField $target 'Name')
            if ([string]::IsNullOrWhiteSpace($name)) { throw 'Each notification target needs a Name.' }
            $sources = @(Get-CWNotifyField $target 'Sources' | Where-Object { $_ } | ForEach-Object { [string]$_ })
            foreach ($source in $sources) {
                if ($knownSources -notcontains $source) { throw ('Unknown source in notification target ' + $name + ': ' + $source) }
            }
            $patterns = @(Get-CWNotifyField $target 'ProductPatterns' | Where-Object { $_ } | ForEach-Object { [string]$_ })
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
    $substantive = @('ScoreChanged', 'ScoreContextChanged', 'BecameCritical', 'SeverityChanged', 'AffectedProductsChanged', 'CveAssociationChanged', 'RemediationChanged')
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

function Get-CWNotificationItems {
    param([string]$Directory, [string[]]$RunIds, $Config)
    # Pending runs are read oldest first. Each source record is judged by its
    # latest event, and keeps the change labels of its unsent notifiable events.
    $records = [ordered]@{}
    foreach ($runId in @($RunIds)) {
        $path = Join-Path (Join-Path (Join-Path $Directory 'runs') $runId) 'candidates.json'
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $payload = ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $path)
        foreach ($event in @(Get-CWNotifyField $payload 'Items')) {
            if ($null -eq $event) { continue }
            $recordKey = [string](Get-CWNotifyField $event 'Source') + ':' + [string](Get-CWNotifyField $event 'RecordId')
            if (-not $records.Contains($recordKey)) { $records[$recordKey] = [pscustomobject]@{ Latest = $null; Changes = @() } }
            $record = $records[$recordKey]
            $record.Latest = $event
            if (Test-CWNotifiableEvent $event) {
                $change = Get-CWNotifyChangeLabel -Event $event
                if ($record.Changes -notcontains $change) { $record.Changes = @(@($record.Changes) + $change) }
            }
        }
    }
    $groups = [ordered]@{}
    foreach ($record in $records.Values) {
        $event = $record.Latest
        if (@($record.Changes).Count -eq 0 -or -not (Test-CWCurrentlyListedEvent $event)) { continue }
        $targets = @(Get-CWWatchTargetNames -Event $event -Config $Config)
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
            if (-not $scope) { $scope = $recordType }
            if ($scope -ne 'Advisory') { $item.CveLevelCritical = $true }
        }
        $item.Targets = @(@($item.Targets) + $targets | Where-Object { $_ } | Sort-Object -Unique)
        if ($item.Sources -notcontains $source) { $item.Sources = @(@($item.Sources) + $source) }
        $url = [string](Get-CWNotifyField $event 'Url')
        if ($url -match '^https://' -and @($item.Links | Where-Object { $_.Url -eq $url }).Count -eq 0) {
            $item.Links = @(@($item.Links) + [pscustomobject]@{ Source = $source; Url = $url })
        }
        foreach ($change in @($record.Changes)) {
            if ($item.Changes -notcontains $change) { $item.Changes = @(@($item.Changes) + $change) }
        }
        if (-not $item.Title) { $item.Title = [string](Get-CWNotifyField $event 'Title') }
    }
    return @($groups.Values | Sort-Object @{ Expression = { if ($null -eq $_.MaxCvss) { 0 } else { $_.MaxCvss } }; Descending = $true }, @{ Expression = 'Critical'; Descending = $true }, Key)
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
    param(
        [object[]]$Items, $Report, $Config,
        [object[]]$FailedSources, [string[]]$RecoveredSources, [object[]]$TransientFailures,
        [string]$SourceHeldRunId
    )
    $Items = @($Items | Where-Object { $null -ne $_ })
    $FailedSources = @($FailedSources | Where-Object { $null -ne $_ })
    $RecoveredSources = @($RecoveredSources | Where-Object { $_ })
    $TransientFailures = @($TransientFailures | Where-Object { $null -ne $_ })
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
    $scopeText = 'CVSS 9.0以上／Critical'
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

        for ($index = 0; $index -lt $shown; $index++) {
            $item = $Items[$index]
            $facts = @()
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
                New-CWTeamsText -Text '成功時刻は進めていないため、次回の収集で同じ範囲から再取得します。' -Subtle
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
                New-CWTeamsText -Text '失敗した期間は、復旧した収集で同じ範囲から再取得しています。各回のエラーは data\runs\<実行ID>\status.json に残っています。' -Subtle
            )
            $body.Add([ordered]@{ type = 'Container'; style = 'warning'; separator = $true; spacing = 'Medium'; items = $transientBlocks })
        }
        if ($RecoveredSources.Count -gt 0) {
            $text = '取得が復旧：' + (@($RecoveredSources | ForEach-Object { Get-CWSourceLabel $_ }) -join ', ')
            $body.Add([ordered]@{ type = 'Container'; style = 'good'; separator = $true; spacing = 'Medium'; items = @(New-CWTeamsText -Text $text -Bold) })
        }
        if ($SourceHeldRunId) {
            $body.Add((New-CWTeamsText -Text ('実行 ' + $SourceHeldRunId + ' の結果（data\runs\' + $SourceHeldRunId + '\status.json）を読み取れないため、この回以降の取得元の失敗・復旧はまだ含めていません。読み取れるようになった後の通知で送ります。') -Subtle -Separator))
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

function Read-CWNotifyState {
    param([string]$Directory)
    $path = Join-Path $Directory 'notify-state.json'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    $state = ConvertTo-CWHashtable (ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $path))
    if ($state -isnot [Collections.IDictionary] -or $state.SchemaVersion -ne 1 -or $state.HandledRuns -isnot [Collections.IDictionary]) {
        throw 'Invalid notify-state.json. Preserve it; renaming it re-baselines notifications to the current run.'
    }
    if (-not $state.ContainsKey('LastFailedSources') -or $null -eq $state.LastFailedSources) { $state.LastFailedSources = @() }
    # Files written before source results had their own reading position: every handled
    # run had its source results read, and the failures last told were the ones observed.
    if ($state['SourceRuns'] -isnot [Collections.IDictionary]) {
        $state.SourceRuns = @{}
        foreach ($runId in @($state.HandledRuns.Keys)) { $state.SourceRuns[[string]$runId] = $state['CreatedAtUtc'] }
    }
    if ($state['SourceFailures'] -isnot [Collections.IDictionary]) {
        $state.SourceFailures = @{}
        foreach ($name in @($state.LastFailedSources | Where-Object { $_ })) { $state.SourceFailures[[string]$name] = @{ Since = $null; SinceRunId = $null; Error = $null } }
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
        SourceFailures = @{}; LastFailedSources = @(); LastResult = $null
    }
}

function Test-CWTeamsWebhookConfigured {
    # Notifications are enabled once a webhook is set, whether or not it can be read.
    if (-not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('CRITICAL_WATCH_TEAMS_WEBHOOK_URL'))) { return $true }
    return (Test-Path -LiteralPath (Get-CWTeamsWebhookStorePath) -PathType Leaf)
}

function Initialize-CWNotifyStart {
    # Saves, once, where notifications begin, before anything that can fail first: an
    # unreadable webhook or config, or another run that reaches Teams first. Runs from
    # StartRunId on then stay pending until they are sent.
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)][string]$StartRunId, [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow)
    $directoryPath = [IO.Path]::GetFullPath($Directory)
    $path = Join-Path $directoryPath 'notify-state.json'
    if (Test-Path -LiteralPath $path -PathType Leaf) { return $false }
    [void][IO.Directory]::CreateDirectory($directoryPath)
    $lock = $null
    try {
        try { $lock = [IO.File]::Open((Join-Path $directoryPath '.collector.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
        catch { throw 'Another collector or review command is using this output directory.' }
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $false }
        Write-CWAtomicText $path (ConvertTo-Json -InputObject (New-CWNotifyState -StartRunId $StartRunId -NowUtc $NowUtc) -Depth 20)
        return $true
    }
    finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Get-CWRunSourceResults {
    # The per-source results of one run, from its saved status.json; the current run's
    # report is used as is. Unread: the file exists but cannot be read or parsed now, which
    # is not the same as no failures. Missing: no file was saved, or it was taken away, so
    # nothing is known about the run and nothing is waited for.
    param([string]$Directory, [string]$RunId, $Report)
    if ([string]$Report.RunId -eq $RunId) { return @{ Status = 'Ok'; StartedAt = $Report.StartedAt; Sources = @($Report.Sources) } }
    $path = Join-Path (Join-Path (Join-Path $Directory 'runs') $RunId) 'status.json'
    $unread = @{ Status = 'Unread'; StartedAt = $null; Sources = @() }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return @{ Status = 'Missing'; StartedAt = $null; Sources = @() } }
    try { $saved = ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $path) }
    catch { return $unread }
    $sources = Get-CWNotifyField $saved 'Sources'
    if ($null -eq $sources) { return $unread }
    return @{ Status = 'Ok'; StartedAt = (Get-CWNotifyField $saved 'StartedAt'); Sources = @($sources | Where-Object { $null -ne $_ }) }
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
    param([string]$Directory, [string[]]$RunIds, $Report, [string[]]$Told, [Collections.IDictionary]$Observed)
    $toldNames = @($Told | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $tracks = @{}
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
        Changed = ($newFailures.Count -gt 0 -or $recovered.Count -gt 0 -or $transient.Count -gt 0)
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
        $state = Read-CWNotifyState -Directory $directoryPath
        $runsPath = Join-Path $directoryPath 'runs'
        $runIds = @()
        if (Test-Path -LiteralPath $runsPath) { $runIds = @(Get-ChildItem -LiteralPath $runsPath -Directory | Sort-Object Name | ForEach-Object { $_.Name }) }
        if ($null -eq $state) {
            # Called without Initialize-CWNotifyStart: this run is the first one covered.
            $state = New-CWNotifyState -StartRunId ([string]$Report.RunId) -NowUtc $NowUtc
        }
        # Runs before the start are history, not news. State files written before the
        # start was recorded have their history marked already.
        $startRunId = [string]$state['StartRunId']
        if ($startRunId) {
            foreach ($runId in $runIds) {
                if ([string]::CompareOrdinal($runId, $startRunId) -ge 0) { continue }
                if (-not $state.HandledRuns.ContainsKey($runId)) { $state.HandledRuns[$runId] = @{ HandledAtUtc = $NowUtc.ToString('o'); Mode = 'Baseline' } }
                if (-not $state.SourceRuns.ContainsKey($runId)) { $state.SourceRuns[$runId] = $NowUtc.ToString('o') }
            }
        }
        $pending = @($runIds | Where-Object { -not $state.HandledRuns.ContainsKey($_) })
        $sourcePending = @($runIds | Where-Object { -not $state.SourceRuns.ContainsKey($_) })
        $items = @(Get-CWNotificationItems -Directory $directoryPath -RunIds $pending -Config $Config)

        $told = @($state.LastFailedSources | Where-Object { $_ } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
        $changes = Get-CWSourceChanges -Directory $directoryPath -RunIds $sourcePending -Report $Report -Told $told -Observed $state.SourceFailures
        $notifyFailures = [bool]$Config.NotifySourceFailures

        $result = [ordered]@{
            AttemptedAtUtc = $NowUtc.ToString('o'); RunId = [string]$Report.RunId; Status = 'NothingToSend'
            Items = $items.Count; Shown = 0; PendingRuns = $pending.Count
            FailedSources = @($changes.NextFailed); RecoveredSources = @($changes.Recovered)
            TransientFailures = @($changes.Transient | ForEach-Object { $_.Source }); SourceHeldRunId = $changes.HeldRunId; Error = $null
        }
        if ($items.Count -gt 0 -or ($notifyFailures -and $changes.Changed)) {
            # With source failures turned off, neither the decision nor the card mentions them.
            $cardFailed = @(); $cardRecovered = @(); $cardTransient = @(); $cardHeld = $null
            if ($notifyFailures) { $cardFailed = @($changes.Failed); $cardRecovered = @($changes.Recovered); $cardTransient = @($changes.Transient); $cardHeld = $changes.HeldRunId }
            $message = New-CWTeamsMessage -Items $items -Report $Report -Config $Config -FailedSources $cardFailed -RecoveredSources $cardRecovered -TransientFailures $cardTransient -SourceHeldRunId $cardHeld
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
            foreach ($runId in $pending) { $state.HandledRuns[$runId] = @{ HandledAtUtc = $NowUtc.ToString('o'); Mode = $result.Status } }
            foreach ($runId in @($changes.AppliedRuns)) { $state.SourceRuns[$runId] = $NowUtc.ToString('o') }
            $state.SourceFailures = $changes.Observed
            # What Teams was told changes only while failures are told, so turning them back
            # on reports a failure that began meanwhile, and the recovery of one told before.
            if ($notifyFailures) { $state.LastFailedSources = @($changes.NextFailed) }
        }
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
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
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
    param([Parameter(Mandatory = $true)][string]$Directory, [Parameter(Mandatory = $true)]$Report, [string]$ConfigPath)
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
        if ($null -ne $webhook -and (Get-Command -Name Get-CWTeamsSettingId -CommandType Function -ErrorAction SilentlyContinue)) { $settingId = Get-CWTeamsSettingId -WebhookUrl $webhook.Url }
        # Where notifications begin is saved before anything is reported, so this run stays
        # pending whatever fails next.
        $stage = 'NotifyState'
        [void](Initialize-CWNotifyStart -Directory $Directory -StartRunId ([string]$Report.RunId))
        $stage = 'WebhookRead'
        if ($null -ne $readFailure) { throw $readFailure }
        if ($null -eq $webhook) { return [pscustomobject]@{ Status = 'NotConfigured'; Items = 0; Shown = 0; Error = $null; SettingId = $null } }
        $webhookUrl = $webhook.Url
        $stage = 'NotifyConfig'
        $config = Read-CWNotifyConfig -Path $ConfigPath
        [void](Test-CWTeamsWebhookUrl -Url $webhookUrl)
        $stage = 'NotifyState'
        $send = { param($Json) [void](Send-CWTeamsMessage -WebhookUrl $webhookUrl -Json $Json) }
        $result = Invoke-CWNotification -Directory $Directory -Report $Report -Config $config -Send $send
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
