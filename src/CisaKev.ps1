function Get-CisaKevCatalogUrl {
    'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'
}

function Get-CisaKevCandidates {
    [CmdletBinding()]
    param([Parameter(Mandatory)][scriptblock]$FetchJson)

    $document = & $FetchJson (Get-CisaKevCatalogUrl)
    if ($null -eq $document -or $document -isnot [pscustomobject]) {
        throw 'CISA KEV returned an unexpected catalog format.'
    }
    foreach ($field in @('catalogVersion', 'dateReleased', 'count', 'vulnerabilities')) {
        if ($null -eq $document.PSObject.Properties[$field]) { throw "CISA KEV catalog is missing $field." }
    }
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $released = [DateTimeOffset]::MinValue
    if ($document.catalogVersion -isnot [string] -or [string]::IsNullOrWhiteSpace($document.catalogVersion) -or
        ($document.dateReleased -isnot [datetime] -and -not [DateTimeOffset]::TryParse([string]$document.dateReleased, $culture, [Globalization.DateTimeStyles]::None, [ref]$released))) {
        throw 'CISA KEV returned invalid catalog metadata.'
    }
    # Snapshot reconciliation treats missing rows as removed. Validate every row and
    # the publisher's count before returning anything to the collector.
    $count = $document.count
    $rows = $document.vulnerabilities
    if (($count -isnot [int] -and $count -isnot [long]) -or $count -le 0 -or $rows -isnot [array] -or $count -ne $rows.Count) {
        throw 'CISA KEV returned an empty or incomplete catalog.'
    }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $items = @(foreach ($row in $rows) {
        if ($null -eq $row -or $row -isnot [pscustomobject]) { throw 'CISA KEV returned an invalid catalog entry.' }
        foreach ($field in @('cveID', 'vendorProject', 'product', 'vulnerabilityName', 'dateAdded', 'dueDate', 'requiredAction', 'shortDescription')) {
            $property = $row.PSObject.Properties[$field]
            if ($null -eq $property -or $property.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($property.Value)) {
                throw "CISA KEV catalog entry has an invalid $field."
            }
        }
        $id = $row.cveID
        if ($id -cnotmatch '\ACVE-[0-9]{4}-[0-9]{4,19}\z' -or -not $seen.Add($id)) {
            throw 'CISA KEV returned an invalid or duplicate CVE ID.'
        }
        foreach ($field in @('dateAdded', 'dueDate')) {
            $date = [datetime]::MinValue
            if (-not [datetime]::TryParseExact($row.$field, 'yyyy-MM-dd', $culture, [Globalization.DateTimeStyles]::None, [ref]$date)) {
                throw "CISA KEV entry $id has an invalid $field."
            }
        }
        $product = $row.product.Trim()
        $vendor = $row.vendorProject.Trim()
        $products = @($product)
        if ($product -ine $vendor) { $products += "$vendor $product" }
        $ransomwareUse = $null
        $property = $row.PSObject.Properties['knownRansomwareCampaignUse']
        if ($property) {
            if ($property.Value -isnot [string]) { throw "CISA KEV entry $id has invalid knownRansomwareCampaignUse." }
            switch ($property.Value.Trim()) {
                'Known' { $ransomwareUse = 'Known' }
                'Unknown' { $ransomwareUse = 'Unknown' }
                default { throw "CISA KEV entry $id has invalid knownRansomwareCampaignUse." }
            }
        }
        [pscustomobject]@{
            Source = 'CISAKEV'; RecordId = $id; RecordType = 'CVE'; CveIds = @($id)
            Title = $row.vulnerabilityName; Severity = $null; SeverityScope = $null; CvssScores = @()
            PublishedAt = $row.dateAdded + 'T00:00:00Z'; UpdatedAt = $null
            Url = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=$id"
            Products = $products; MatchReasons = @('KnownExploited')
            ContentFingerprintData = [ordered]@{
                DateAdded = $row.dateAdded; DueDate = $row.dueDate; RequiredAction = $row.requiredAction
                ShortDescription = $row.shortDescription; KnownRansomwareCampaignUse = $ransomwareUse
            }
        }
    })
    [pscustomobject]@{
        Source = 'CISAKEV'; Mode = 'Snapshot'; Items = $items
        Warnings = @()
        CoverageNotes = @('CISA KEV reports known exploitation. PublishedAt represents the date added to the catalog at UTC midnight. KEV supplies no severity or CVSS score.')
    }
}
