# These projections reproduce v1 fingerprints for persisted-state comparisons.
# Keep current candidate data and comparison rules in Core.ps1.
function ConvertTo-CWLegacyHashtable {
    param($Value)

    if ($null -eq $Value) { return $null }
    if ($Value -is [System.Collections.IDictionary]) {
        $result = @{}
        foreach ($key in $Value.Keys) { $result[[string] $key] = ConvertTo-CWLegacyHashtable $Value[$key] }
        return $result
    }
    # v1 treated some PowerShell-wrapped scalars as property bags.
    if ($Value -is [pscustomobject]) {
        $result = @{}
        foreach ($property in $Value.PSObject.Properties) { $result[$property.Name] = ConvertTo-CWLegacyHashtable $property.Value }
        return $result
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $result = @()
        foreach ($entry in $Value) { $result += ,(ConvertTo-CWLegacyHashtable $entry) }
        return ,$result
    }
    return $Value
}

function ConvertTo-CWLegacyStableValue {
    param($Value)

    if ($null -eq $Value) { return $null }
    if ($Value -is [Collections.IDictionary] -or $Value -is [pscustomobject]) {
        $map = ConvertTo-CWLegacyHashtable $Value
        $ordered = [ordered] @{}
        foreach ($key in ($map.Keys | Sort-Object)) { $ordered[[string] $key] = ConvertTo-CWLegacyStableValue $map[$key] }
        return $ordered
    }
    if ($Value -is [Collections.IEnumerable] -and $Value -isnot [string]) {
        $items = @()
        foreach ($entry in $Value) { $items += ,(ConvertTo-CWLegacyStableValue $entry) }
        return ,$items
    }
    return $Value
}

function Get-CWLegacyProperty {
    param($Object, [string] $Name)

    if ($null -eq $Object) { return }
    if ($Object -is [Collections.IDictionary]) { return $Object[$Name] }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
}

function Get-CWLegacyNvdProducts {
    param($Context)

    $products = @(
        foreach ($configuration in (Get-CWLegacyProperty $Context 'Configurations')) {
            foreach ($node in (Get-CWLegacyProperty $configuration 'nodes')) {
                foreach ($match in (Get-CWLegacyProperty $node 'cpeMatch')) {
                    if ((Get-CWLegacyProperty $match 'vulnerable') -eq $true) {
                        $criteria = [string] (Get-CWLegacyProperty $match 'criteria')
                        if ($criteria) { $criteria }
                    }
                }
            }
        }
    )
    return ,@($products | Sort-Object -Unique)
}

function Get-CWLegacyCandidateHash {
    param($Item, [string] $Source)

    $value = ConvertTo-CWLegacyHashtable $Item
    if ([string]::IsNullOrWhiteSpace([string] $value.RecordId)) { throw 'Source returned an item without RecordId.' }

    $scores = @()
    foreach ($metric in @($value.CvssScores)) {
        if ($null -eq $metric) { continue }
        $number = 0.0
        if (-not [double]::TryParse([string] $metric.Score, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref] $number)) { throw 'Source returned an invalid CVSS score.' }
        if ($number -lt 0 -or $number -gt 10 -or [double]::IsNaN($number)) { throw 'Source returned a CVSS score outside 0..10.' }
        $scores += [pscustomobject] [ordered] @{ Version = [string] $metric.Version; Source = [string] $metric.Source; Score = $number }
    }
    $scores = @($scores | Sort-Object Version, Source, Score -Unique)
    $maximum = $null
    if ($scores.Count -gt 0) { $maximum = ($scores | Measure-Object -Property Score -Maximum).Maximum }
    $isCritical = ([string] $value.Severity).Trim() -ieq 'Critical'
    if (-not $isCritical -and ($null -eq $maximum -or $maximum -lt 9.0)) { return $null }
    $reasons = @()
    if ($null -ne $maximum -and $maximum -ge 9.0) { $reasons += 'CvssAtLeast9' }
    if ($isCritical) { $reasons += 'PublishedCritical' }

    $products = $value.Products
    $context = $value['ContentFingerprintData']
    if ($Source -eq 'NVD') {
        if ($context -is [Collections.IDictionary] -and $context.Contains('Configurations')) {
            $nvdContext = Get-CWLegacyProperty $Item 'ContentFingerprintData'
            $products = ConvertTo-CWLegacyHashtable (Get-CWLegacyNvdProducts $nvdContext)
        }
        $context = $null
    }

    $projected = [pscustomobject] [ordered] @{
        Source = $Source
        RecordId = [string] $value.RecordId
        RecordType = [string] $value.RecordType
        CveIds = @($value.CveIds | Where-Object { $_ } | Sort-Object -Unique)
        Title = [string] $value.Title
        Severity = [string] $value.Severity
        SeverityScope = [string] $value.SeverityScope
        MaxCvss = $maximum
        CvssScores = $scores
        PublishedAt = $value.PublishedAt
        UpdatedAt = $value.UpdatedAt
        Url = [string] $value.Url
        Products = @($products | Where-Object { $_ } | Sort-Object -Unique)
        MatchReasons = $reasons
        ContentFingerprintData = $context
    }
    $text = ConvertTo-Json -InputObject (ConvertTo-CWLegacyStableValue $projected) -Depth 100 -Compress
    $hash = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($text)))).Replace('-', '').ToLowerInvariant() }
    finally { $hash.Dispose() }
}
