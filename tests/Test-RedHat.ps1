$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$adapterPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'src/RedHat.ps1'
if (Test-Path -LiteralPath $adapterPath) {
    . $adapterPath
}
if (-not (Get-Command Get-RedHatCandidates -ErrorAction SilentlyContinue)) {
    throw 'The Red Hat candidate adapter is missing.'
}
# The collector parses response text with this function before the adapter sees it.
. (Join-Path (Split-Path $PSScriptRoot -Parent) 'src/Review.ps1')

function Assert-RedHatEqual {
    param([object]$Expected, [object]$Actual, [string]$What)

    if ($Expected -cne $Actual) {
        throw "${What}: expected '$Expected', got '$Actual'."
    }
}

function New-RedHatTestRow {
    param(
        [string]$Id,
        [string]$Severity,
        [AllowNull()][object]$Cvss3,
        [AllowNull()][object]$Cvss2 = $null
    )

    [pscustomobject]@{
        CVE             = $Id
        severity        = $Severity
        public_date     = '2022-01-15T10:30:00-05:00'
        cvss_score      = $Cvss2
        cvss_scoring_vector = $null
        cvss3_score     = $Cvss3
        cvss3_scoring_vector = $null
        bugzilla        = '100001'
        bugzilla_description = "$Id test description"
        CWE             = $null
        affected_packages = @()
        advisories      = @()
        resource_url    = "https://access.redhat.com/hydra/rest/securitydata/cve/$Id.json"
    }
}

$both = New-RedHatTestRow 'CVE-2022-10001' 'critical' '9.0'
$both.cvss3_scoring_vector = 'CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H'
$both.affected_packages = @('libpng10-0','jbossas','libpng-2','JBossAS','jbossas')
$both.advisories = @('RHSA-2022:1001')
$criticalOnly = New-RedHatTestRow 'CVE-2022-10002' 'critical' '8.9'
$scoreOnly = New-RedHatTestRow 'CVE-2022-10003' 'important' '9.0'
$below = New-RedHatTestRow 'CVE-2022-10004' 'important' '8.9'
$scoreOnlyV2 = New-RedHatTestRow 'CVE-2009-10005' 'important' $null '9.0'
$oldPage2 = New-RedHatTestRow 'CVE-2020-10006' 'critical' $null
$oldPage2.public_date = '2020-01-01T00:00:00Z'

$fetchJson = {
    param([string]$Url)

    $query = ([uri]$Url).Query
    # Only the RHEL marker queries may filter by product; collection stays product-wide.
    $rhel = $query -match '[?&]product=Red%20Hat%20Enterprise%20Linux(?:&|$)'
    if ($query -match '[?&](after|before|created_days_ago)=' -or ($query -match '[?&]product=' -and -not $rhel)) {
        throw "Unexpected applicability or time filter: $Url"
    }
    if ($query -notmatch '[?&]page=(\d+)') {
        throw "Page parameter missing: $Url"
    }
    $page = [int]$Matches[1]
    if ($rhel) {
        if ($page -eq 1 -and $query -match '[?&]cvss3_score=9\.0(?:&|$)') { return @($scoreOnly) }
        return ,@()
    }
    if ($query -match '[?&]severity=critical(?:&|$)') {
        if ($page -eq 1) { return @($both, $criticalOnly) }
        if ($page -eq 2) { return @($oldPage2) }
        if ($page -eq 3) { return ,@() }
    }
    if ($query -match '[?&]cvss3_score=9\.0(?:&|$)') {
        if ($page -eq 1) { return @($both, $scoreOnly, $below) }
        if ($page -eq 2) { return ,@() }
    }
    if ($query -match '[?&]cvss_score=9\.0(?:&|$)') {
        if ($page -eq 1) { return @($scoreOnlyV2) }
        if ($page -eq 2) { return ,@() }
    }
    throw "Unexpected Red Hat request: $Url"
}.GetNewClosure()

$result = Get-RedHatCandidates -FetchJson $fetchJson
Assert-RedHatEqual 'RedHat' $result.Source 'Snapshot source'
Assert-RedHatEqual 'Snapshot' $result.Mode 'Collection mode'
Assert-RedHatEqual 5 $result.Items.Count 'Unique qualifying records from all pages'
Assert-RedHatEqual 0 $result.Warnings.Count 'Unexpected warnings'

$byId = @{}
foreach ($item in $result.Items) {
    $byId.Add($item.RecordId, $item)
}

$bothResult = $byId['CVE-2022-10001']
Assert-RedHatEqual 'CvssAtLeast9,VendorCritical' (($bothResult.MatchReasons | Sort-Object) -join ',') 'Both inclusion reasons'
Assert-RedHatEqual 'CVE' $bothResult.RecordType 'Record type'
Assert-RedHatEqual 'CVE' $bothResult.SeverityScope 'Severity scope'
Assert-RedHatEqual 'CVE-2022-10001' ($bothResult.CveIds -join ',') 'CVE identifiers'
Assert-RedHatEqual '2022-01-15T15:30:00Z' $bothResult.PublishedAt 'Published time in UTC'
Assert-RedHatEqual $null $bothResult.UpdatedAt 'Missing source update timestamp'
Assert-RedHatEqual 'https://access.redhat.com/security/cve/CVE-2022-10001' $bothResult.Url 'CVE page URL'
Assert-RedHatEqual 'CVE-2022-10001 test description' $bothResult.Title 'Red Hat CVE description'
Assert-RedHatEqual '3.1' $bothResult.CvssScores[0].Version 'CVSS version from the vector'
Assert-RedHatEqual 'RedHat' $bothResult.CvssScores[0].Source 'CVSS source'
Assert-RedHatEqual 9.0 $bothResult.CvssScores[0].Score 'Inclusive CVSS v3 boundary'
Assert-RedHatEqual 0 $bothResult.Products.Count 'Package identifiers do not imply product applicability'
Assert-RedHatEqual 'JBossAS,jbossas,libpng-2,libpng10-0' ($bothResult.ContentFingerprintData.AffectedPackages -join ',') 'Ordinal package names, including distinct case-sensitive identifiers'
Assert-RedHatEqual 'RHSA-2022:1001' ($bothResult.ContentFingerprintData.Advisories -join ',') 'Erratum context'
Assert-RedHatEqual 'VendorCritical' ($byId['CVE-2022-10002'].MatchReasons -join ',') 'Critical despite score below 9.0'
Assert-RedHatEqual 'CvssAtLeast9' ($byId['CVE-2022-10003'].MatchReasons -join ',') '9.0 despite vendor rating below Critical'
Assert-RedHatEqual 'Red Hat Enterprise Linux' ($byId['CVE-2022-10003'].Products -join ',') 'A CVE returned by the RHEL product query is marked as listing RHEL'
Assert-RedHatEqual 0 $byId['CVE-2022-10002'].Products.Count 'A CVE absent from the RHEL product query is not marked'
Assert-RedHatEqual $false ($byId.ContainsKey('CVE-2022-10004')) 'CVSS 8.9 without Critical does not match'
$tracked = Get-RedHatCandidates -FetchJson $fetchJson -TrackedRecordIds @($below.CVE,'CVE-2022-88888')
$trackedBelow = @($tracked.Items | Where-Object RecordId -eq $below.CVE)
Assert-RedHatEqual 1 $trackedBelow.Count 'A tracked below-threshold CVE actually returned by a filtered query must remain observed'
Assert-RedHatEqual 8.9 $trackedBelow[0].CvssScores[0].Score 'Preserve the newly observed lower score'
Assert-RedHatEqual 0 $trackedBelow[0].MatchReasons.Count 'A tracked downgrade earns no current threshold reason'
Assert-RedHatEqual 0 @($tracked.Items | Where-Object RecordId -eq 'CVE-2022-88888').Count 'A CVE absent from all queries has no inferred lower score'
try {
    $below.cvss3_score = '9.2'
    $raised = Get-RedHatCandidates -FetchJson $fetchJson -TrackedRecordIds @($below.CVE)
    $raisedRow = @($raised.Items | Where-Object RecordId -eq $below.CVE)[0]
    Assert-RedHatEqual 'CvssAtLeast9' ($raisedRow.MatchReasons -join ',') 'Re-escalation must restore the numeric threshold reason'
} finally { $below.cvss3_score = '8.9' }
Assert-RedHatEqual 'CvssAtLeast9' ($byId['CVE-2009-10005'].MatchReasons -join ',') 'CVSS v2-only candidate'
Assert-RedHatEqual 'VendorCritical' ($byId['CVE-2020-10006'].MatchReasons -join ',') 'Old Critical candidate on second page'

$repeatingFetch = { param($Url) return ,@($criticalOnly) }.GetNewClosure()
$failure = try {
    Get-RedHatCandidates -FetchJson $repeatingFetch
} catch {
    $_.Exception.Message
}
if ($failure -notlike '*repeated*page*') {
    throw 'A repeated page must fail the snapshot so that it cannot silently lose candidates.'
}

# With isCompressed=false the live API returns the JSON document as a JSON string
# literal, so the parsed response is a string holding the real JSON array.
$encodedRows = '[{"CVE":"CVE-2026-50001","severity":"critical","public_date":"2026-12-01T00:00:00Z","cvss3_score":"9.8","cvss3_scoring_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","cvss_score":null,"cvss_scoring_vector":null,"advisories":[],"affected_packages":[],"bugzilla_description":"encoded fixture"}]'
$encodedFetch = {
    param($Url)
    if ($Url -like '*`?severity=critical&per_page=1000&page=1&*' -or $Url -like '*`?severity=critical&product=*&page=1&*') { return $encodedRows }
    return '[]'
}.GetNewClosure()
$encoded = Get-RedHatCandidates -FetchJson $encodedFetch
Assert-RedHatEqual 1 $encoded.Items.Count 'A JSON-string-encoded page is decoded into rows'
Assert-RedHatEqual 'CVE-2026-50001' $encoded.Items[0].RecordId 'Decoded CVE ID'
Assert-RedHatEqual 9.8 $encoded.Items[0].CvssScores[0].Score 'Decoded CVSS score'
Assert-RedHatEqual '2026-12-01T00:00:00Z' $encoded.Items[0].PublishedAt 'Decoded public date stays UTC'
Assert-RedHatEqual 'Red Hat Enterprise Linux' ($encoded.Items[0].Products -join ',') 'Decoded RHEL marker rows'

$textFetch = { param($Url) return 'Service temporarily unavailable' }
$failure = try { Get-RedHatCandidates -FetchJson $textFetch } catch { $_.Exception.Message }
if ($failure -notlike '*without a valid CVE ID*') {
    throw 'A non-JSON string response must still fail the snapshot.'
}

# Response text goes through the collector's parser, as in Collect-Critical.ps1.
# Only an empty JSON array ends the pages, on both engines. A null or empty body,
# or an error object, must fail the snapshot: completing it would mark every
# known CVE as no longer listed.
$responseText = @{ First = '[]'; Later = '[]' }
# A plain script block, like Collect-Critical.ps1: a closure could not resolve the
# dot-sourced parser when this file runs from Test-CriticalWatch.ps1.
$textPages = {
    param($Url)
    $null = $Url -match '[?&]page=(\d+)'
    $text = if ($Matches[1] -eq '1') { $responseText.First } else { $responseText.Later }
    return ,(ConvertFrom-CWJsonText $text)
}
$empty = Get-RedHatCandidates -FetchJson $textPages
Assert-RedHatEqual 0 @($empty.Items).Count 'An empty JSON array is a complete, empty snapshot'
$emptyFailure = try { $null = Get-RedHatCandidates -FetchJson $textPages -TrackedRecordIds @('CVE-2026-50001'); '' } catch { $_.Exception.Message }
if ($emptyFailure -notlike '*empty*tracked*') { throw 'Six empty searches must not delist a populated Red Hat checkpoint.' }
$responseText.First = $encodedRows
$parsed = Get-RedHatCandidates -FetchJson $textPages
Assert-RedHatEqual 1 @($parsed.Items).Count 'A one-row JSON array followed by [] is read as one row'
foreach ($case in @(
    @{ First = 'null'; Later = '[]'; Expected = '*empty or null response*' },
    @{ First = ''; Later = '[]'; Expected = '*empty or null response*' },
    @{ First = '{"error":"temporary"}'; Later = '[]'; Expected = '*without a valid CVE ID*' },
    @{ First = $encodedRows; Later = 'null'; Expected = '*empty or null response*page 2*' }
)) {
    $responseText.First = $case.First
    $responseText.Later = $case.Later
    $failure = try { Get-RedHatCandidates -FetchJson $textPages; '' } catch { $_.Exception.Message }
    if ($failure -notlike $case.Expected) {
        throw "An invalid page ('$($case.First)' then '$($case.Later)') must fail the snapshot. Observed '$failure'."
    }
}
foreach ($body in @(
    '[{"CVE":"CVE-2026-50001"}]'
    '[{"CVE":"CVE-2026-50001","severity":"important","cvss3_score":"broken"}]'
    '[{"CVE":"CVE-2026-50001","severity":"critical","public_date":"invalid date"}]'
)) {
    $responseText.First = $body
    $responseText.Later = '[]'
    $failed = $false
    try { $null = Get-RedHatCandidates -FetchJson $textPages } catch { $failed = $true }
    if (-not $failed) { throw 'Missing classification evidence or malformed scores and dates must fail the Red Hat snapshot.' }
}
$overlappingPages = {
    param($Url)
    if ($Url -match '[?&]page=1&') { return ,@($both, $criticalOnly) }
    if ($Url -match '[?&]page=2&') { return ,@($criticalOnly, $scoreOnly) }
    return ,@()
}
$failed = $false
try { $null = Get-RedHatCandidates -FetchJson $overlappingPages } catch { $failed = $true }
if (-not $failed) { throw 'A CVE repeated across partial pages of the same filter must fail the snapshot.' }
$revised = New-RedHatTestRow $both.CVE 'important' '8.0'
foreach ($first in @($both, $revised)) {
    $later = if ($first.severity -eq 'critical') { $revised } else { $both }
    $changedDuringFetch = {
        param($Url)
        if ($Url -match 'page=1&' -and $Url -notmatch 'product=') {
            if ($Url -match 'severity=critical') { return ,@($first) }
            if ($Url -match 'cvss3_score=9.0') { return ,@($later) }
        }
        return ,@()
    }
    $failed = $false
    try { $null = Get-RedHatCandidates -FetchJson $changedDuringFetch } catch { $failed = $true }
    if (-not $failed) { throw 'Overlapping filters that both return the same CVE with contradictory threshold outcomes must not commit a stale snapshot.' }
}
$revised = New-RedHatTestRow $both.CVE 'critical' '9.0'
$revised.cvss3_scoring_vector = $both.cvss3_scoring_vector.Replace('AV:A','AV:N')
$first = $both
$later = $revised
$failed = $false
try { $null = Get-RedHatCandidates -FetchJson $changedDuringFetch } catch { $failed = $true }
if (-not $failed) { throw 'Conflicting source CVSS vectors cannot be merged as a stable snapshot even when the numeric score is unchanged.' }
Write-Output 'Red Hat adapter tests passed.'
