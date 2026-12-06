function ConvertFrom-AlasHtmlCell {
    param([string]$Html)

    $text = [System.Net.WebUtility]::HtmlDecode([regex]::Replace($Html, '<[^>]+>', ' '))
    return ([regex]::Replace($text, '\s+', ' ')).Trim()
}

function ConvertTo-AlasDate {
    param([string]$Text)

    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $style = [System.Globalization.DateTimeStyles]::AssumeUniversal
    $style = $style -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $date = [datetime]::MinValue
    if ([datetime]::TryParseExact($Text, 'yyyy-MM-dd', $culture, $style, [ref]$date)) {
        return $date.ToString('yyyy-MM-ddTHH:mm:ssZ', $culture)
    }
    return $null
}

function Get-AlasCandidates {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][scriptblock]$FetchText,
        [string[]]$TrackedRecordIds = @()
    )

    $source = 'AmazonLinux2023'
    $index = [uri]'https://alas.aws.amazon.com/alas2023.html'
    $html = [string](& $FetchText $index.AbsoluteUri)
    if (($html -match '(?i)<html\b' -and $html -notmatch '(?i)</html\s*>') -or
        [regex]::Matches($html, '(?i)<table\b').Count -ne [regex]::Matches($html, '(?i)</table\s*>').Count -or
        [regex]::Matches($html, '(?i)<tr\b').Count -ne [regex]::Matches($html, '(?i)</tr\s*>').Count) {
        throw 'The Amazon Linux 2023 advisory index contains an incomplete table or document.'
    }
    $advisories = @{}
    $rowPattern = '(?is)<tr\b[^>]*>(.*?)</tr\s*>'
    $cellPattern = '(?is)<td\b[^>]*>(.*?)</td\s*>'
    $linkPattern = '(?is)<a\b[^>]*\bhref\s*=\s*["'']([^"'']+)["'']'
    $severityRanks = @{ '' = 0; Low = 1; Moderate = 2; Medium = 3; Important = 4; Critical = 5 }
    $tracked = @{}
    foreach ($recordId in $TrackedRecordIds) { $tracked[$recordId] = $true }

    $rows = foreach ($table in [regex]::Matches($html, '(?is)<table\b[^>]*>.*?</table\s*>')) {
        if ($table.Value -match '(?is)<th\b[^>]*>\s*ALAS\s*</th>|/AL2023/|ALAS2023[A-Z0-9-]*-\d{4}-\d+') {
            [regex]::Matches($table.Value, $rowPattern)
        }
    }
    foreach ($row in $rows) {
        $cells = [regex]::Matches($row.Groups[1].Value, $cellPattern)
        if ($cells.Count -eq 0) { continue }
        if ($cells.Count -lt 3) {
            throw 'The Amazon Linux 2023 advisory index has an incomplete advisory row.'
        }
        $advisoryId = ConvertFrom-AlasHtmlCell $cells[2].Groups[1].Value
        if ($advisoryId -notmatch '^ALAS2023[A-Z0-9-]*-\d{4}-\d+$') {
            throw 'The Amazon Linux 2023 advisory index has a row without a valid advisory ID.'
        }
        if ($cells.Count -lt 6) {
            throw "The Amazon Linux 2023 advisory index is missing columns for $advisoryId."
        }

        $link = [regex]::Match($cells[2].Groups[1].Value, $linkPattern)
        $url = $null
        $path = '^/AL2023/(?:[^/]+/)*' + [regex]::Escape($advisoryId) + '\.html$'
        if (-not $link.Success -or
            -not [uri]::TryCreate($index, [System.Net.WebUtility]::HtmlDecode($link.Groups[1].Value), [ref]$url) -or
            $url.Scheme -ne 'https' -or $url.Host -ne $index.Host -or $url.AbsolutePath -notmatch $path) {
            throw "The Amazon Linux 2023 advisory index has an unexpected advisory URL for $advisoryId."
        }

        $severity = ConvertFrom-AlasHtmlCell $cells[3].Groups[1].Value
        if (-not $severity -or -not $severityRanks.ContainsKey($severity)) {
            throw "The Amazon Linux 2023 advisory index has an unrecognized severity cell for $advisoryId."
        }
        $package = ConvertFrom-AlasHtmlCell $cells[4].Groups[1].Value
        $cveText = ConvertFrom-AlasHtmlCell $cells[5].Groups[1].Value
        $publishedAt = ConvertTo-AlasDate (ConvertFrom-AlasHtmlCell $cells[0].Groups[1].Value)
        $updateText = ConvertFrom-AlasHtmlCell $cells[1].Groups[1].Value
        $updatedAt = ConvertTo-AlasDate $updateText
        if (-not $publishedAt -or ($updateText -and -not $updatedAt)) {
            throw "The Amazon Linux 2023 advisory index has an invalid date for $advisoryId."
        }

        if (-not $advisories.ContainsKey($advisoryId)) {
            $advisories[$advisoryId] = @{
                Url         = $url.AbsoluteUri
                Severity    = ''
                Packages    = @{}
                CveIds      = @{}
                PublishedAt = $publishedAt
                UpdatedAt   = $updatedAt
            }
        }
        $advisory = $advisories[$advisoryId]
        if ($severityRanks[$severity] -gt $severityRanks[$advisory.Severity]) {
            $advisory.Severity = $severity
        }
        if ($package) {
            $advisory.Packages[$package] = $true
        }
        foreach ($cve in [regex]::Matches($cveText, '(?i)\bCVE-\d{4}-\d{4,}\b')) {
            $advisory.CveIds[$cve.Value.ToUpperInvariant()] = $true
        }
        if ($publishedAt -and (-not $advisory.PublishedAt -or $publishedAt -lt $advisory.PublishedAt)) {
            $advisory.PublishedAt = $publishedAt
        }
        if ($updatedAt -and (-not $advisory.UpdatedAt -or $updatedAt -gt $advisory.UpdatedAt)) {
            $advisory.UpdatedAt = $updatedAt
        }
    }

    if ($advisories.Count -eq 0) {
        throw 'No advisory rows with recognized URLs were found in the Amazon Linux 2023 advisory index.'
    }

    $items = @(foreach ($advisoryId in ($advisories.Keys | Sort-Object)) {
        $advisory = $advisories[$advisoryId]
        $isCritical = $advisory.Severity -eq 'Critical'
        if (-not $isCritical -and -not $tracked.ContainsKey($advisoryId)) {
            continue
        }
        # Ordinal order is the same on Windows PowerShell 5.1 and PowerShell 7.
        # Culture order is not ('libpng-2' and 'libpng10-0' swap), and this text is
        # part of both the title and the compared evidence.
        $packageNames = [string[]]@($advisory.Packages.Keys)
        [array]::Sort($packageNames, [StringComparer]::Ordinal)
        $packageText = $packageNames -join ', '
        $cveIds = [string[]]@($advisory.CveIds.Keys)
        [array]::Sort($cveIds, [StringComparer]::Ordinal)
        $title = if ($packageText) { "$advisoryId - $packageText" } else { $advisoryId }
        [pscustomobject]@{
            Source                 = $source
            RecordId               = $advisoryId
            RecordType             = 'Advisory'
            CveIds                 = $cveIds
            Title                  = $title
            Severity               = if ($isCritical) { 'Critical' } else { $advisory.Severity }
            CvssScores             = @()
            PublishedAt            = $advisory.PublishedAt
            UpdatedAt              = $advisory.UpdatedAt
            Url                    = $advisory.Url
            Products               = [string[]]@('Amazon Linux 2023')
            MatchReasons           = @(if ($isCritical) { 'VendorCritical' })
            SeverityScope          = 'Advisory'
            ContentFingerprintData = $packageText
        }
    })

    return [pscustomobject]@{
        Source   = $source
        Mode     = 'Snapshot'
        Items    = $items
        Warnings = @()
        CoverageNotes = @(
            'ALAS supplies advisory-level severity and CVE references. The index does not supply CVSS scores or CVEs without published advisories.'
            'The Amazon Linux 2023 HTML index is a snapshot of published rows. Dates are supplied by AWS without times and are represented at UTC midnight.'
        )
    }
}
