function Get-NvdProperty {
    param($Object, [string] $Name)

    if ($null -eq $Object) { return }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }

    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
}

function Get-NvdPageNumber {
    param($Response, [string] $Name, [int] $StartIndex)

    # The field must be present as a JSON integer. -as [int] turns a missing
    # value into 0, which would record an error body as an empty successful page.
    $value = $null
    if ($Response -is [System.Collections.IDictionary]) {
        if ($Response.Contains($Name)) { $value = $Response[$Name] }
    }
    elseif ($null -ne $Response) {
        $property = $Response.PSObject.Properties[$Name]
        if ($null -ne $property) { $value = $property.Value }
    }
    $isInteger = $value -is [int] -or $value -is [long] -or $value -is [int16] -or $value -is [byte]
    if (-not $isInteger -or $value -lt 0 -or $value -gt [int]::MaxValue) {
        throw "NVD returned invalid pagination data at index $StartIndex."
    }
    return [int] $value
}

function Get-NvdPage {
    param($Response, [int]$StartIndex)

    $responseStart = Get-NvdPageNumber $Response 'startIndex' $StartIndex
    $pageSize = Get-NvdPageNumber $Response 'resultsPerPage' $StartIndex
    $total = Get-NvdPageNumber $Response 'totalResults' $StartIndex
    if ($responseStart -ne $StartIndex) { throw "NVD returned invalid pagination data at index $StartIndex." }
    # Avoid pipeline unwrapping: an empty array is valid, a missing or scalar field is not.
    if ($Response -is [Collections.IDictionary]) { $page = $Response['vulnerabilities'] }
    else { $page = $Response.vulnerabilities }
    if ($page -isnot [array]) { throw "NVD returned an invalid vulnerabilities array at index $StartIndex." }
    $expectedCount = [Math]::Min($pageSize, [Math]::Max(0, $total - $StartIndex))
    if ($page.Count -ne $expectedCount -or ($page.Count -eq 0 -and $StartIndex -lt $total)) {
        throw "NVD returned an incomplete page at index $StartIndex."
    }
    return [pscustomobject]@{ Total = $total; Rows = $page }
}

function ConvertTo-NvdDateText {
    param($Value)

    if ($null -eq $Value) { return }
    if ($Value -is [datetime]) {
        # NVD timestamps sometimes omit the offset. They represent UTC.
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) {
            $Value = [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc)
        }
        return $Value.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    }

    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    $date = [DateTimeOffset]::Parse([string] $Value, [Globalization.CultureInfo]::InvariantCulture, $styles)
    return $date.UtcDateTime.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-NvdVulnerableCpe {
    param($Node)

    foreach ($match in (Get-NvdProperty $Node 'cpeMatch')) {
        if ((Get-NvdProperty $match 'vulnerable') -eq $true) {
            $criteria = [string] (Get-NvdProperty $match 'criteria')
            if ($criteria) { $criteria }
        }
    }
    foreach ($childProperty in 'nodes', 'children') {
        foreach ($child in (Get-NvdProperty $Node $childProperty)) {
            Get-NvdVulnerableCpe $child
        }
    }
}

function Sort-NvdEvidence {
    param([object[]] $Entries)

    if ($Entries.Count -gt 1) {
        # All fields contribute to the key, including differences between entries sharing a source or URL.
        $keys = [string[]] @(foreach ($entry in $Entries) { ConvertTo-Json -InputObject $entry -Depth 4 -Compress })
        [array]::Sort([array] $keys, [array] $Entries, [StringComparer]::Ordinal)
    }
    return $Entries
}

function ConvertTo-NvdCandidate {
    param($Cve, [switch] $IncludeNonMatching)

    $id = [string] (Get-NvdProperty $Cve 'id')
    if ($id -notmatch '^CVE-\d{4}-\d{4,}$') { throw 'NVD returned a record without a valid CVE ID.' }
    $publishedAt = ConvertTo-NvdDateText (Get-NvdProperty $Cve 'published')
    $updatedAt = ConvertTo-NvdDateText (Get-NvdProperty $Cve 'lastModified')
    if (-not $publishedAt -or -not $updatedAt) { throw "NVD returned $id without required publication or modification dates." }

    $metrics = Get-NvdProperty $Cve 'metrics'
    if ($null -ne $metrics -and $metrics -isnot [Collections.IDictionary] -and $metrics -isnot [pscustomobject]) {
        throw "NVD returned an invalid metrics object for $id."
    }
    $versions = [ordered] @{ cvssMetricV2 = '2.0'; cvssMetricV30 = '3.0'; cvssMetricV31 = '3.1'; cvssMetricV40 = '4.0' }
    $metricNames = if ($metrics -is [Collections.IDictionary]) {
        $metrics.Keys
    } elseif ($null -ne $metrics) {
        foreach ($property in $metrics.PSObject.Properties) { $property.Name }
    }
    foreach ($name in $metricNames) {
        if ($name -like 'cvss*' -and -not $versions.Contains($name)) {
            throw "NVD returned unsupported CVSS field '$name' for $id."
        }
    }
    $scoreAtLeastNine = $false
    $publishedCritical = $false
    $highestScore = -1.0
    $severity = ''
    $scores = New-Object 'System.Collections.Generic.List[object]'
    $cvssMetrics = @(
        foreach ($metricName in $versions.Keys) {
            foreach ($metric in (Get-NvdProperty $metrics $metricName)) {
                $data = Get-NvdProperty $metric 'cvssData'
                if ($null -eq $data -or ($data -isnot [Collections.IDictionary] -and $data -isnot [pscustomobject])) {
                    throw "NVD returned a CVSS metric without valid cvssData for $id."
                }
                $source = [string] (Get-NvdProperty $metric 'source')
                $metricSeverity = [string] (Get-NvdProperty $metric 'baseSeverity')
                $dataSeverity = [string] (Get-NvdProperty $data 'baseSeverity')
                if ($metricSeverity -eq 'CRITICAL' -or $dataSeverity -eq 'CRITICAL') {
                    $publishedCritical = $true
                }

                $score = 0.0
                $scoreValue = Get-NvdProperty $data 'baseScore'
                $scoreText = [Convert]::ToString($scoreValue, [Globalization.CultureInfo]::InvariantCulture)
                $parsed = [double]::TryParse($scoreText, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref] $score)
                $baseScore = $null
                if ($null -ne $scoreValue -and (-not $parsed -or [double]::IsNaN($score) -or $score -lt 0 -or $score -gt 10)) {
                    throw "NVD returned an invalid CVSS score for $id."
                }
                if ($parsed -and $score -ge 0 -and $score -le 10) {
                    $baseScore = $score
                    if ($score -ge 9) { $scoreAtLeastNine = $true }
                    if ($score -gt $highestScore) {
                        $highestScore = $score
                        $severity = $metricSeverity
                        if ($dataSeverity) { $severity = $dataSeverity }
                    }
                    $scores.Add([pscustomobject] @{
                        Version = $versions[$metricName]
                        Source = $source
                        Score = $score
                    })
                }

                $version = [string] (Get-NvdProperty $data 'version')
                if (-not $version) { $version = $versions[$metricName] }
                [ordered] @{
                    Version = $version
                    Source = $source
                    Type = [string] (Get-NvdProperty $metric 'type')
                    Vector = [string] (Get-NvdProperty $data 'vectorString')
                    BaseScore = $baseScore
                    MetricSeverity = $metricSeverity
                    DataSeverity = $dataSeverity
                }
            }
        }
    )

    $matchReasons = @(
        if ($scoreAtLeastNine) { 'CvssAtLeast9' }
        if ($publishedCritical) { 'PublishedCritical' }
    )
    if ($matchReasons.Count -eq 0 -and -not $IncludeNonMatching) { return }
    if ($publishedCritical) { $severity = 'CRITICAL' }

    $title = $id
    foreach ($description in (Get-NvdProperty $Cve 'descriptions')) {
        $value = [string] (Get-NvdProperty $description 'value')
        if ([string]::IsNullOrWhiteSpace($value)) { continue }
        if ($title -eq $id) { $title = $value }
        if ((Get-NvdProperty $description 'lang') -eq 'en') {
            $title = $value
            break
        }
    }

    $configurations = @(Get-NvdProperty $Cve 'configurations')
    $products = @(
        foreach ($configuration in $configurations) {
            Get-NvdVulnerableCpe $configuration
        }
    )
    $references = @(
        foreach ($reference in (Get-NvdProperty $Cve 'references')) {
            $tags = [string[]] @(Get-NvdProperty $reference 'tags')
            [array]::Sort($tags, [StringComparer]::Ordinal)
            [ordered] @{
                Url = [string] (Get-NvdProperty $reference 'url')
                Source = [string] (Get-NvdProperty $reference 'source')
                Tags = $tags
            }
        }
    )

    return [pscustomobject] @{
        Source = 'NVD'
        RecordId = $id
        RecordType = 'CVE'
        CveIds = @($id)
        Title = $title
        Severity = $severity
        SeverityScope = 'CVE'
        CvssScores = $scores.ToArray()
        PublishedAt = $publishedAt
        UpdatedAt = $updatedAt
        Url = "https://nvd.nist.gov/vuln/detail/$id"
        Products = @($products | Sort-Object -Unique)
        MatchReasons = $matchReasons
        ContentFingerprintData = [ordered] @{
            VulnStatus = [string] (Get-NvdProperty $Cve 'vulnStatus')
            Configurations = $configurations
            References = @(Sort-NvdEvidence $references)
            CvssMetrics = @(Sort-NvdEvidence $cvssMetrics)
        }
    }
}

function Get-NvdCandidates {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [DateTimeOffset] $Since,
        [Parameter(Mandatory = $true)] [DateTimeOffset] $Until,
        [Parameter(Mandatory = $true)] [scriptblock] $FetchJson,
        [string[]] $TrackedRecordIds = @()
    )

    if ($Until -lt $Since) { throw 'NVD request end time is earlier than its start time.' }

    $tracked = @{}
    foreach ($recordId in $TrackedRecordIds) {
        if ($recordId) { $tracked[$recordId] = $true }
    }
    $items = [ordered] @{}
    $windowStart = $Since.UtcDateTime
    $untilUtc = $Until.UtcDateTime
    $checkpointThrough = $null
    $dateFormat = "yyyy-MM-dd'T'HH:mm:ss.fff'Z'"
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $endpoint = 'https://services.nvd.nist.gov/rest/json/cves/2.0'

    while ($windowStart -lt $untilUtc) {
        $windowEnd = $untilUtc
        if (($untilUtc - $windowStart).TotalDays -gt 120) { $windowEnd = $windowStart.AddDays(120) }
        $startDate = [uri]::EscapeDataString($windowStart.ToString($dateFormat, $culture))
        $endDate = [uri]::EscapeDataString($windowEnd.ToString($dateFormat, $culture))
        $startIndex = 0
        $windowTotal = $null
        $windowIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        do {
            # Query every modified record to retain CNA scores and version-specific severity labels.
            $url = "${endpoint}?lastModStartDate=$startDate&lastModEndDate=$endDate&startIndex=$startIndex&resultsPerPage=2000"
            $response = & $FetchJson $url
            $page = Get-NvdPage $response $startIndex
            $total = $page.Total
            if ($null -ne $windowTotal -and $windowTotal -ne $total) {
                throw "NVD changed its totalResults during pagination at index $startIndex."
            }
            if ($total -eq 0 -and ($windowEnd - $windowStart).TotalHours -ge 12) {
                throw ('NVD returned zero unfiltered modified CVEs from {0:u} to {1:u} (at least 12 hours).' -f $windowStart, $windowEnd)
            }
            $windowTotal = $total
            foreach ($entry in $page.Rows) {
                $cve = Get-NvdProperty $entry 'cve'
                $recordId = [string] (Get-NvdProperty $cve 'id')
                if (-not $windowIds.Add($recordId)) {
                    throw "NVD repeated CVE $recordId in the same date window at index $startIndex."
                }
                $candidate = ConvertTo-NvdCandidate $cve -IncludeNonMatching:($tracked.ContainsKey($recordId))
                if ($null -ne $candidate) {
                    # Date windows can overlap at the 120-day boundary.
                    $items[$candidate.RecordId] = $candidate
                }
                elseif ($items.Contains($recordId)) {
                    # A later window can contain a newer, below-threshold revision.
                    # Untracked CVEs should not retain the older qualifying result.
                    $items.Remove($recordId)
                }
            }
            $startIndex += $page.Rows.Count
        } while ($startIndex -lt $total)

        # Only a fully read, populated window moves the durable lower bound.
        if ($windowTotal -gt 0) { $checkpointThrough = [DateTimeOffset]$windowEnd }
        $windowStart = $windowEnd
    }

    return [pscustomobject] @{
        Source = 'NVD'
        Mode = 'Delta'
        Items = @($items.Values)
        Warnings = @()
        CheckpointThroughUtc = $checkpointThrough
        CoverageNotes = @(if ($Since -lt $Until -and $checkpointThrough -ne $Until) {
            'The final short NVD search returned no modified CVEs. That interval will be searched again.'
        })
    }
}
