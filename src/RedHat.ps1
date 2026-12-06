function Get-RedHatListField {
    param([object]$Row, [string]$Name)

    $property = $Row.PSObject.Properties[$Name]
    if ($null -ne $property) {
        $property.Value
    }
}

function ConvertTo-RedHatUtcTimestamp {
    param([object]$Value)

    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $format = 'yyyy-MM-ddTHH:mm:ss.FFFFFFFZ'
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) {
        return $Value.ToUniversalTime().ToString($format, $culture)
    }

    $timestamp = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse([string]$Value, $culture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$timestamp)) {
        return $timestamp.ToUniversalTime().ToString($format, $culture)
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$Value)) { throw 'Red Hat returned an invalid public_date.' }
    return $null
}

function Get-RedHatUniqueNames {
    param([string[]]$Names)
    $unique=[Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($name in $Names) { if ($name) { [void]$unique.Add($name) } }
    return $unique
}

function ConvertFrom-RedHatEncodedJson {
    param([object]$Value)

    # With isCompressed=false the API returns the JSON document encoded once more
    # as a JSON string literal ("[{\"CVE\":...}]"). Decode that layer; any other
    # bare string is still an unexpected response and fails row validation.
    if ($Value -isnot [string] -or $Value.TrimStart() -notmatch '^[\[\{]') {
        return ,$Value
    }
    $parameters = @{ InputObject = $Value }
    $available = (Get-Command ConvertFrom-Json).Parameters
    if ($available.ContainsKey('DateKind')) { $parameters['DateKind'] = 'String' }
    # Keep "[]" an empty array so that it stays distinct from a null response.
    if ($available.ContainsKey('NoEnumerate')) { $parameters['NoEnumerate'] = $true }
    return ,(ConvertFrom-Json @parameters)
}

function Get-RedHatRows {
    param([scriptblock]$FetchJson, [string]$Filter)

    $baseUrl = 'https://access.redhat.com/hydra/rest/securitydata/cve.json'
    $seenIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    for ($page = 1; ; $page++) {
        $url = '{0}?{1}&per_page=1000&page={2}&isCompressed=false' -f $baseUrl, $Filter, $page
        $response = ConvertFrom-RedHatEncodedJson (& $FetchJson $url)
        # Only an empty JSON array ends the pages. Accepting null or an empty
        # body would complete the snapshot and mark every known CVE as delisted.
        if ($null -eq $response) {
            throw "Red Hat Security Data API returned an empty or null response for '$Filter' page $page."
        }
        if ($response -is [array] -and $response.Count -eq 0) {
            break
        }

        foreach ($row in @($response)) {
            if ($null -eq $row) {
                throw "Red Hat Security Data API returned an empty row for '$Filter' page $page."
            }
            $id = [string](Get-RedHatListField -Row $row -Name 'CVE')
            if ($id -notmatch '^CVE-[0-9]{4}-[0-9]{4,}$') {
                throw "Red Hat Security Data API returned a row without a valid CVE ID for '$Filter' page $page."
            }
            if (-not $seenIds.Add($id)) {
                throw "Red Hat Security Data API repeated CVE $id for '$Filter' on page $page."
            }
        }

        @($response)
    }
}

function Get-RedHatCandidates {
    [CmdletBinding()]
    param([Parameter(Mandatory)][scriptblock]$FetchJson, [string[]]$TrackedRecordIds = @())

    # The list API documents CVSS v2 and v3 filters. Run them separately from the
    # vendor severity filter because the API combines query parameters with AND.
    # Collection stays product-wide. The same filters restricted to RHEL only mark
    # CVEs for which Red Hat's data lists Red Hat Enterprise Linux.
    $filters = @('severity=critical', 'cvss3_score=9.0', 'cvss_score=9.0')
    $rhelName = 'Red Hat Enterprise Linux'
    $queries = @(
        foreach ($filter in $filters) { [pscustomobject]@{ Filter = $filter; Rhel = $false } }
        foreach ($filter in $filters) { [pscustomobject]@{ Filter = $filter + '&product=' + [uri]::EscapeDataString($rhelName); Rhel = $true } }
    )
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $byId = @{}
    $tracked = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($recordId in $TrackedRecordIds) { [void]$tracked.Add($recordId) }
    $ratingsById = @{}
    $rhelIds = @{}

    foreach ($query in $queries) {
        foreach ($row in @(Get-RedHatRows -FetchJson $FetchJson -Filter $query.Filter)) {
            $id = ([string](Get-RedHatListField -Row $row -Name 'CVE')).ToUpperInvariant()
            if ($query.Rhel) {
                $rhelIds[$id] = $true
            }
            $severity = ([string](Get-RedHatListField -Row $row -Name 'severity')).Trim().ToLowerInvariant()
            $cvss2Vector = [string](Get-RedHatListField -Row $row -Name 'cvss_scoring_vector')
            $cvss3Vector = [string](Get-RedHatListField -Row $row -Name 'cvss3_scoring_vector')
            $cvss3Version = '3'
            if ($cvss3Vector -match '^CVSS:(3\.[0-9]+)/') {
                $cvss3Version = $Matches[1]
            }

            $scoreFields = [ordered]@{
                $cvss3Version = Get-RedHatListField -Row $row -Name 'cvss3_score'
                '2.0'         = Get-RedHatListField -Row $row -Name 'cvss_score'
            }
            $scores = @(
                foreach ($field in $scoreFields.GetEnumerator()) {
                    $number = [decimal]0
                    $scoreText = [Convert]::ToString($field.Value, $culture)
                    if ([string]::IsNullOrWhiteSpace($scoreText)) { continue }
                    if (-not [decimal]::TryParse($scoreText, [System.Globalization.NumberStyles]::Float, $culture, [ref]$number) -or $number -lt 0 -or $number -gt 10) {
                        throw "Red Hat returned an invalid CVSS $($field.Key) score for $id."
                    }
                    [pscustomobject]@{ Version = $field.Key; Source = 'RedHat'; Score = $number }
                }
            )
            if (-not $severity -and $scores.Count -eq 0) {
                throw "Red Hat returned no severity or score for $id in a filtered result."
            }
            # The six queries overlap. A revision between queries must not mix
            # yesterday's score with today's severity or mark a stale RHEL match.
            $rating = @(
                $severity
                $cvss2Vector
                $cvss3Vector
                foreach ($score in $scores) { $score.Version + '=' + $score.Score.ToString('G29', $culture) }
            ) -join '|'
            if ($ratingsById.ContainsKey($id) -and $ratingsById[$id] -cne $rating) {
                throw "Red Hat returned conflicting ratings for $id across queries."
            }
            $ratingsById[$id] = $rating
            $reasons = @(
                if ($scores | Where-Object { $_.Score -ge 9 }) { 'CvssAtLeast9' }
                if ($severity -eq 'critical') { 'VendorCritical' }
            )
            if ($reasons.Count -eq 0 -and -not $tracked.Contains($id)) {
                continue
            }

            $title = [string](Get-RedHatListField -Row $row -Name 'bugzilla_description')
            if ([string]::IsNullOrWhiteSpace($title)) {
                $title = [string](Get-RedHatListField -Row $row -Name 'description')
            }
            if ([string]::IsNullOrWhiteSpace($title)) {
                $title = $id
            }

            $fingerprintData = [pscustomobject]@{
                Advisories        = [string[]]@(Get-RedHatUniqueNames (Get-RedHatListField -Row $row -Name 'advisories'))
                AffectedPackages  = [string[]]@(Get-RedHatUniqueNames (Get-RedHatListField -Row $row -Name 'affected_packages'))
                Cvss2Vector       = $cvss2Vector
                Cvss3Vector       = $cvss3Vector
            }

            if ($byId.ContainsKey($id)) {
                $existing = $byId[$id]
                $existing.CvssScores = @($existing.CvssScores + $scores | Sort-Object Version, Score -Unique)
                $existing.MatchReasons = [string[]]@($existing.MatchReasons + $reasons | Sort-Object -Unique)
                if ($severity -eq 'critical') {
                    $existing.Severity = $severity
                }
                $existing.ContentFingerprintData.Advisories = [string[]]@(Get-RedHatUniqueNames ($existing.ContentFingerprintData.Advisories + $fingerprintData.Advisories))
                $existing.ContentFingerprintData.AffectedPackages = [string[]]@(Get-RedHatUniqueNames ($existing.ContentFingerprintData.AffectedPackages + $fingerprintData.AffectedPackages))
                continue
            }

            $byId[$id] = [pscustomobject]@{
                Source                 = 'RedHat'
                RecordId               = $id
                RecordType             = 'CVE'
                CveIds                 = [string[]]@($id)
                Title                  = $title.Trim()
                Severity               = $severity
                CvssScores             = $scores
                PublishedAt            = ConvertTo-RedHatUtcTimestamp (Get-RedHatListField -Row $row -Name 'public_date')
                UpdatedAt              = $null
                Url                    = "https://access.redhat.com/security/cve/$id"
                Products               = [string[]]@()
                MatchReasons           = [string[]]$reasons
                SeverityScope          = 'CVE'
                ContentFingerprintData = $fingerprintData
            }
        }
    }

    if ($tracked.Count -gt 0 -and $ratingsById.Count -eq 0) {
        throw 'Red Hat returned empty results for all six searches while CVEs are tracked. The snapshot could not be confirmed.'
    }
    foreach ($id in $rhelIds.Keys) {
        if ($byId.ContainsKey($id)) {
            $byId[$id].Products = [string[]]@($rhelName)
        }
    }

    [pscustomobject]@{
        Source   = 'RedHat'
        Mode     = 'Snapshot'
        Items    = @($byId.Values | Sort-Object RecordId)
        Warnings = [string[]]@()
    }
}
