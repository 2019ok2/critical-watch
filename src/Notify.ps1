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

function Get-CWNotificationItems {
    param([string]$Directory, [string[]]$RunIds, $Config)
    $groups = [ordered]@{}
    foreach ($runId in @($RunIds)) {
        $path = Join-Path (Join-Path (Join-Path $Directory 'runs') $runId) 'candidates.json'
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $payload = ConvertFrom-CWJsonText (Get-Content -Encoding UTF8 -Raw -LiteralPath $path)
        foreach ($event in @(Get-CWNotifyField $payload 'Items')) {
            if ($null -eq $event -or -not (Test-CWNotifiableEvent $event)) { continue }
            $targets = @(Get-CWWatchTargetNames -Event $event -Config $Config)
            if ($Config.Scope -eq 'WatchedProducts' -and $targets.Count -eq 0) { continue }
            $source = [string](Get-CWNotifyField $event 'Source')
            $recordId = [string](Get-CWNotifyField $event 'RecordId')
            $cves = @(Get-CWNotifyField $event 'CveIds' | Where-Object { $_ } | ForEach-Object { ([string]$_).ToUpperInvariant() } | Sort-Object -Unique)
            # One line per CVE even when several sources report it; an advisory
            # that lists several CVEs (ALAS) stays one line.
            $key = $source + ':' + $recordId
            $label = $recordId
            if ($cves.Count -eq 1) { $key = $cves[0]; $label = $cves[0] }
            if (-not $groups.Contains($key)) {
                $groups[$key] = [pscustomobject]@{
                    Key = $key; Label = $label; RecordType = [string](Get-CWNotifyField $event 'RecordType')
                    MaxCvss = $null; Critical = $false; Targets = @(); Sources = @(); Links = @(); Changes = @()
                    Title = ''; CveIds = $cves
                }
            }
            $item = $groups[$key]
            $score = Get-CWNotifyField $event 'MaxCvss'
            if ($null -ne $score -and ($null -eq $item.MaxCvss -or [double]$score -gt [double]$item.MaxCvss)) { $item.MaxCvss = [double]$score }
            if (([string](Get-CWNotifyField $event 'Severity')).Trim() -ieq 'Critical') { $item.Critical = $true }
            $item.Targets = @(@($item.Targets) + $targets | Where-Object { $_ } | Sort-Object -Unique)
            if ($item.Sources -notcontains $source) { $item.Sources = @(@($item.Sources) + $source) }
            $url = [string](Get-CWNotifyField $event 'Url')
            if ($url -match '^https://' -and @($item.Links | Where-Object { $_.Url -eq $url }).Count -eq 0) {
                $item.Links = @(@($item.Links) + [pscustomobject]@{ Source = $source; Url = $url })
            }
            $change = Get-CWNotifyChangeLabel -Event $event
            if ($item.Changes -notcontains $change) { $item.Changes = @(@($item.Changes) + $change) }
            if (-not $item.Title) { $item.Title = [string](Get-CWNotifyField $event 'Title') }
        }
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

function New-CWTeamsMessage {
    param(
        [object[]]$Items, $Report, $Config,
        [object[]]$FailedSources, [string[]]$NewFailures, [string[]]$RecoveredSources
    )
    $Items = @($Items | Where-Object { $null -ne $_ })
    $FailedSources = @($FailedSources | Where-Object { $null -ne $_ })
    $RecoveredSources = @($RecoveredSources | Where-Object { $_ })
    $NewFailures = @($NewFailures | Where-Object { $_ })
    $scopeText = 'CVSS 9.0以上／Critical'
    $targetText = '全製品'
    if ($Config.Scope -eq 'WatchedProducts') { $targetText = (@($Config.Targets | ForEach-Object { $_.Name }) -join ' / ') }
    $statusLabels = @{ Success = '成功'; Partial = '一部失敗'; Failed = '失敗' }
    $statusText = [string]$Report.Status
    if ($statusLabels.ContainsKey($statusText)) { $statusText = $statusLabels[$statusText] }

    $shown = [Math]::Min($Items.Count, [int]$Config.MaxItemsPerMessage)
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
                if ($item.RecordType -eq 'Advisory') { $facts += 'Critical（勧告単位）' } else { $facts += 'Critical' }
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
                    if ($NewFailures -contains $name) { $state = '今回から' }
                    New-CWTeamsText -Text ((Get-CWSourceLabel $name) + '（' + $state + '）：' + (Get-CWShortText -Text ([string]$failure.Error) -Length 200))
                }
                New-CWTeamsText -Text '成功時刻は進めていないため、次回の収集で同じ範囲から再取得します。' -Subtle
            )
            $body.Add([ordered]@{ type = 'Container'; style = 'attention'; separator = $true; spacing = 'Medium'; items = $failureBlocks })
        }
        if ($RecoveredSources.Count -gt 0) {
            $text = '取得が復旧：' + (@($RecoveredSources | ForEach-Object { Get-CWSourceLabel $_ }) -join ', ')
            $body.Add([ordered]@{ type = 'Container'; style = 'good'; separator = $true; spacing = 'Medium'; items = @(New-CWTeamsText -Text $text -Bold) })
        }
        $footer = '自社環境への影響は未判定です。確認状態は Set-CriticalReview.ps1 で記録します（一覧：data\review-queue.csv）。'
        if ($null -ne $Report.CandidateCount) {
            $footer = '今回の収集で9.0以上／Criticalの新規・更新は全製品で ' + $Report.CandidateCount + '件（監視対象外を含む）。' + $footer
        }
        $body.Add((New-CWTeamsText -Text $footer -Subtle -Separator))

        $json = ConvertTo-CWTeamsMessageJson -Body $body.ToArray()
        # Teams rejects messages above roughly 28 KB; leave room for the envelope.
        if ([Text.Encoding]::UTF8.GetByteCount($json) -le 24000 -or $shown -le 1) {
            return [pscustomobject]@{ Json = $json; Shown = $shown }
        }
        $shown = [Math]::Max(1, [int][Math]::Floor($shown * 0.75))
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
    return $state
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
            # First use: earlier runs are history, not news. Notify from this run on.
            $state = @{ SchemaVersion = 1; CreatedAtUtc = $NowUtc.ToString('o'); HandledRuns = @{}; LastFailedSources = @(); LastResult = $null }
            foreach ($runId in $runIds) {
                if ($runId -ne [string]$Report.RunId) { $state.HandledRuns[$runId] = @{ HandledAtUtc = $NowUtc.ToString('o'); Mode = 'Baseline' } }
            }
        }
        $pending = @($runIds | Where-Object { -not $state.HandledRuns.ContainsKey($_) })
        $items = @(Get-CWNotificationItems -Directory $directoryPath -RunIds $pending -Config $Config)

        $sourceResults = @($Report.Sources)
        $failed = @($sourceResults | Where-Object { $_.Status -eq 'Failed' })
        $failedNames = @($failed | ForEach-Object { [string]$_.Source } | Sort-Object -Unique)
        $succeededNames = @($sourceResults | Where-Object { $_.Status -eq 'Success' } | ForEach-Object { [string]$_.Source })
        $previousFailed = @($state.LastFailedSources | Where-Object { $_ } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
        # A source left out of this run (-Sources) keeps its previous state.
        $nextFailed = @(@($previousFailed | Where-Object { $succeededNames -notcontains $_ }) + $failedNames | Sort-Object -Unique)
        $recovered = @($previousFailed | Where-Object { $succeededNames -contains $_ })
        $newFailures = @($failedNames | Where-Object { $previousFailed -notcontains $_ })
        $failureChanged = (($nextFailed -join ',') -ne ($previousFailed -join ','))

        $result = [ordered]@{
            AttemptedAtUtc = $NowUtc.ToString('o'); RunId = [string]$Report.RunId; Status = 'NothingToSend'
            Items = $items.Count; Shown = 0; PendingRuns = $pending.Count
            FailedSources = $failedNames; RecoveredSources = $recovered; Error = $null
        }
        if ($items.Count -gt 0 -or ($Config.NotifySourceFailures -and $failureChanged)) {
            $message = New-CWTeamsMessage -Items $items -Report $Report -Config $Config -FailedSources $failed -NewFailures $newFailures -RecoveredSources $recovered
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
            $state.LastFailedSources = $nextFailed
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
    $webhook = Get-CWTeamsWebhook
    if ($null -eq $webhook) { return [pscustomobject]@{ Status = 'NotConfigured'; Items = 0; Shown = 0; Error = $null } }
    $config = Read-CWNotifyConfig -Path $ConfigPath
    $webhookUrl = $webhook.Url
    [void](Test-CWTeamsWebhookUrl -Url $webhookUrl)
    $send = { param($Json) [void](Send-CWTeamsMessage -WebhookUrl $webhookUrl -Json $Json) }
    return Invoke-CWNotification -Directory $Directory -Report $Report -Config $config -Send $send
}

function Send-CWTeamsCollectorFailure {
    param([string]$Message)
    $webhook = Get-CWTeamsWebhook
    if ($null -eq $webhook) { return $false }
    $body = @(
        New-CWTeamsText -Text 'Critical Watch：収集処理が中断しました' -Bold -Size 'Large' -Color 'Attention'
        New-CWTeamsText -Text ('発生 ' + (Format-CWLocalTime ([DateTimeOffset]::UtcNow)) + '　PC：' + [Environment]::MachineName) -Subtle
        New-CWTeamsText -Text (Get-CWShortText -Text $Message -Length 500)
        New-CWTeamsText -Text 'この実行では脆弱性情報の判定と通知を行っていません。data\status.json と PowerShell の出力を確認してください。' -Subtle -Separator
    )
    [void](Send-CWTeamsMessage -WebhookUrl $webhook.Url -Json (ConvertTo-CWTeamsMessageJson -Body $body))
    return $true
}
