# Run with Windows PowerShell 5.1 or PowerShell 7.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$adapterPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'src/Nvd.ps1'
if (-not (Test-Path -LiteralPath $adapterPath -PathType Leaf)) {
    throw 'NVD adapter is missing.'
}
. $adapterPath

function Assert-NvdTest {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw $Message }
}

$fixture = @'
[
  {"cve":{"id":"CVE-2026-10001","published":"2026-11-30T11:22:33.123","lastModified":"2026-12-02T23:00:01.000","descriptions":[{"lang":"en","value":"Below threshold."}],"metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","cvssData":{"version":"3.1","baseScore":8.9,"baseSeverity":"HIGH"}}]}}},
  {"cve":{"id":"CVE-2026-10002","published":"2026-11-10T07:00:00.543","lastModified":"2026-12-03T05:30:00.000","descriptions":[{"lang":"es","value":"Otro idioma."},{"lang":"en","value":"At threshold."}],"metrics":{"cvssMetricV30":[{"source":"nvd@nist.gov","cvssData":{"version":"3.0","baseScore":9}}]},"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:example:prerequisite:*:*:*:*:*:*:*:*"},{"vulnerable":true,"criteria":"cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*","versionEndExcluding":"2.1"}]}]}]}},
  {"cve":{"id":"CVE-2026-10003","published":"2026-12-03T00:00:00Z","lastModified":"2026-12-03T10:00:00+00:00","metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","baseScore":8.1,"baseSeverity":"HIGH"}},{"source":"cna@example.invalid","type":"Secondary","cvssData":{"version":"3.1","baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}},
  {"cve":{"id":"CVE-2026-10004","published":"2026-12-02T00:00:00.000","lastModified":"2026-12-03T11:00:00.000","metrics":{"cvssMetricV40":[{"source":"cna@example.invalid","cvssData":{"version":"4.0","baseSeverity":"CRITICAL"}}]}}},
  {"cve":{"id":"CVE-2026-10005","published":"2026-12-02T00:00:00.000","lastModified":"2026-12-03T10:01:00.000","vulnStatus":"Rejected"}},
  {"cve":{"id":"CVE-2026-10006","published":"2026-12-02T00:00:00.000","lastModified":"2026-12-03T10:02:00.000","vulnStatus":"Awaiting Analysis","metrics":{}}},
  {"cve":{"id":"CVE-2026-10007","published":"2026-12-02T00:00:00.000","lastModified":"2026-12-03T10:03:00.000","metrics":{"cvssMetricV2":[{"source":"nvd@nist.gov","baseSeverity":"HIGH","cvssData":{"version":"2.0","baseScore":9.3}}]}}}
]
'@ | ConvertFrom-Json

$urls = New-Object 'System.Collections.Generic.List[string]'
$fetchFixture = {
    param($Url)
    [void] $urls.Add($Url)
    if ($Url -match '[?&]startIndex=0(?:&|$)') {
        return [pscustomobject] @{ startIndex = 0; resultsPerPage = 3; totalResults = 7; vulnerabilities = $fixture[0..2] }
    }
    if ($Url -match '[?&]startIndex=3(?:&|$)') {
        return [pscustomobject] @{ startIndex = 3; resultsPerPage = 3; totalResults = 7; vulnerabilities = $fixture[3..5] }
    }
    if ($Url -match '[?&]startIndex=6(?:&|$)') {
        return [pscustomobject] @{ startIndex = 6; resultsPerPage = 1; totalResults = 7; vulnerabilities = @($fixture[6]) }
    }
    throw "Unexpected NVD request: $Url"
}.GetNewClosure()

$since = [DateTimeOffset] '2026-12-03T08:00:00+09:00'
$until = [DateTimeOffset] '2026-12-03T20:00:00+09:00'
$result = Get-NvdCandidates -Since $since -Until $until -FetchJson $fetchFixture

Assert-NvdTest ($result.Source -eq 'NVD' -and $result.Mode -eq 'Delta') 'The NVD source must return a delta batch.'
Assert-NvdTest (($result.Items.RecordId -join ',') -eq 'CVE-2026-10002,CVE-2026-10003,CVE-2026-10004,CVE-2026-10007') 'The delta must include 9.0, a CNA-only qualifying score, explicit v4 CRITICAL, and qualifying v2; 8.9 and unscored records must be excluded.'
Assert-NvdTest ($urls.Count -eq 3) 'All three pages must be fetched.'
foreach ($url in $urls) {
    $decodedUrl = [uri]::UnescapeDataString($url)
    Assert-NvdTest ($decodedUrl -match 'lastModStartDate=2026-12-02T23:00:00.000Z') 'Queries must use UTC last-modified start, preserving the actual instant.'
    Assert-NvdTest ($decodedUrl -match 'lastModEndDate=2026-12-03T11:00:00.000Z') 'Queries must use UTC last-modified end.'
    Assert-NvdTest ($decodedUrl -match 'resultsPerPage=2000') 'Requests must use the API page capacity.'
    Assert-NvdTest ($decodedUrl -notmatch 'cvss|keywordSearch|cpeName') 'Server-side severity and product filters can miss candidates.'
}

$threshold = $result.Items[0]
Assert-NvdTest ($threshold.RecordType -eq 'CVE' -and $threshold.SeverityScope -eq 'CVE' -and $threshold.CveIds[0] -eq 'CVE-2026-10002') 'The result must expose an exact CVE ID and CVE-level severity.'
Assert-NvdTest ($threshold.PublishedAt -eq '2026-11-10T07:00:00.5430000Z' -and $threshold.UpdatedAt -eq '2026-12-03T05:30:00.0000000Z') 'Publication and last modification must remain distinct UTC dates.'
Assert-NvdTest ($threshold.Title -eq 'At threshold.' -and $threshold.Url -eq 'https://nvd.nist.gov/vuln/detail/CVE-2026-10002') 'The result must include an English description and canonical source link.'
Assert-NvdTest ($threshold.Products.Count -eq 1 -and $threshold.Products[0] -eq 'cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*') 'Only vulnerable CPEs should appear as products.'
Assert-NvdTest ($threshold.MatchReasons -contains 'CvssAtLeast9') 'A score of exactly 9.0 must qualify.'
Assert-NvdTest ($result.Items[1].CvssScores.Count -eq 2 -and $result.Items[1].CvssScores[1].Source -eq 'cna@example.invalid' -and $result.Items[1].CvssScores[1].Score -eq 9.8) 'CNA and NVD scores must retain their original sources.'
Assert-NvdTest ($result.Items[2].MatchReasons.Count -eq 1 -and $result.Items[2].MatchReasons[0] -eq 'PublishedCritical') 'The explicit v4 label must qualify independently of a score.'
Assert-NvdTest ($result.Items[3].CvssScores[0].Version -eq '2.0') 'Legacy CVSS v2 records must retain their version.'
Assert-NvdTest ($result.Items[3].Severity -eq 'HIGH' -and $result.Items[3].MatchReasons.Count -eq 1) 'A high numeric CVSS v2 must retain its source label and must not invent a published critical label.'

$downgradeFixture = @'
[
  {"cve":{"id":"CVE-2026-10009","published":"2026-12-01T00:00:00.000","lastModified":"2026-12-03T03:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Revised score (8.8)."}],"metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","baseScore":8.8,"baseSeverity":"HIGH","vectorString":"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}]}}},
  {"cve":{"id":"CVE-2026-10010","published":"2026-12-01T00:00:00.000","lastModified":"2026-12-03T04:00:00.000","vulnStatus":"Rejected"}},
  {"cve":{"id":"CVE-2026-10011","published":"2026-12-01T00:00:00.000","lastModified":"2026-12-03T05:00:00.000","vulnStatus":"Analyzed","metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","baseScore":8.8,"baseSeverity":"HIGH","vectorString":"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}]}}}
]
'@ | ConvertFrom-Json
$fetchDowngrades = {
    param($Url)
    return @{ startIndex = 0; resultsPerPage = 3; totalResults = 3; vulnerabilities = $downgradeFixture }
}.GetNewClosure()

$untracked = Get-NvdCandidates -Since $since -Until $until -FetchJson $fetchDowngrades
Assert-NvdTest ($untracked.Items.Count -eq 0) 'New CVEs without a qualifying score or label must be omitted.'

$tracked = Get-NvdCandidates -Since $since -Until $until -FetchJson $fetchDowngrades -TrackedRecordIds @('CVE-2026-10009', 'CVE-2026-10010')
Assert-NvdTest (($tracked.Items.RecordId -join ',') -eq 'CVE-2026-10009,CVE-2026-10010') 'Only tracked IDs may be returned as below-threshold observations.'
$lowered = $tracked.Items[0]
Assert-NvdTest ($lowered.Severity -ceq 'HIGH' -and $lowered.MatchReasons.Count -eq 0) 'A tracked downgrade must expose the revised severity and empty match reasons.'
Assert-NvdTest ($lowered.CvssScores.Count -eq 1 -and $lowered.CvssScores[0].Score -eq 8.8 -and $lowered.CvssScores[0].Source -ceq 'nvd@nist.gov') 'A tracked downgrade must retain the actual revised score and source.'
Assert-NvdTest ($lowered.ContentFingerprintData.CvssMetrics[0].BaseScore -eq 8.8 -and $lowered.Title -ceq 'Revised score (8.8).') 'A tracked downgrade must carry the revised metric evidence and description.'
$unscored = $tracked.Items[1]
Assert-NvdTest ($unscored.CvssScores.Count -eq 0 -and $unscored.MatchReasons.Count -eq 0 -and $unscored.ContentFingerprintData.VulnStatus -ceq 'Rejected') 'A tracked CVE with a removed score must retain the revised status and empty scores.'

$evidenceFixture = @'
{
  "id": "CVE-2026-10008",
  "published": "2026-12-01T00:00:00.000",
  "lastModified": "2026-12-02T00:00:00.000",
  "vulnStatus": "Analyzed",
  "descriptions": [{"lang": "en", "value": "Example vulnerability."}],
  "configurations": [{"operator": "AND", "negate": false, "nodes": [
    {"operator": "OR", "negate": true, "cpeMatch": [
      {"vulnerable": false, "criteria": "cpe:2.3:o:example:platform:*:*:*:*:*:*:*:*", "matchCriteriaId": "c9f554d4-fac6-425b-9145-aa56aef1aaf1"}
    ], "children": [{"operator": "OR", "cpeMatch": [
      {"vulnerable": true, "criteria": "cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*", "matchCriteriaId": "05c67bd4-abd1-4afd-a4fa-5b99f303c823", "versionStartIncluding": "1.0", "versionEndExcluding": "2.1"},
      {"vulnerable": true, "criteria": "cpe:2.3:a:example:gadget:*:*:*:*:*:*:*:*", "matchCriteriaId": "517972bc-c276-457e-8e89-0cef48d6585c", "versionStartExcluding": "3.0", "versionEndIncluding": "3.5"}
    ]}]}
  ]}],
  "references": [
    {"url": "https://vendor.example.invalid/notice", "source": "nvd@nist.gov", "tags": ["Vendor Advisory", "Patch"]},
    {"url": "https://vendor.example.invalid/notice", "source": "cna@example.invalid", "tags": ["Release Notes"]}
  ],
  "metrics": {"cvssMetricV31": [
    {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8, "baseSeverity": "CRITICAL"}},
    {"source": "cna@example.invalid", "type": "Secondary", "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 8.1, "baseSeverity": "HIGH"}}
  ]}
}
'@

function Get-NvdTestContextJson {
    param($Candidate)
    Assert-NvdTest ($null -ne $Candidate.PSObject.Properties['ContentFingerprintData']) 'The qualifying candidate must carry structured source evidence.'
    ConvertTo-Json -InputObject $Candidate.ContentFingerprintData -Depth 20 -Compress
}

$evidence = ConvertTo-NvdCandidate ($evidenceFixture | ConvertFrom-Json)
$evidenceJson = Get-NvdTestContextJson $evidence
$details = $evidence.ContentFingerprintData
Assert-NvdTest (($evidence.Products -join ',') -eq 'cpe:2.3:a:example:gadget:*:*:*:*:*:*:*:*,cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*') 'Nested vulnerable CPEs must be collected without listing prerequisite CPEs as products.'
$parentNode = $details.Configurations[0].nodes[0]
Assert-NvdTest ($details.Configurations[0].operator -eq 'AND' -and $parentNode.operator -eq 'OR' -and $parentNode.negate -eq $true -and $parentNode.cpeMatch[0].vulnerable -eq $false) 'Configuration context must retain logical grouping, negation and prerequisites.'
$nestedMatches = $parentNode.children[0].cpeMatch
Assert-NvdTest ($nestedMatches[0].versionStartIncluding -eq '1.0' -and $nestedMatches[0].versionEndExcluding -eq '2.1' -and $nestedMatches[1].versionStartExcluding -eq '3.0' -and $nestedMatches[1].versionEndIncluding -eq '3.5') 'Each inclusive and exclusive bound must remain attached to its original CPE match.'
Assert-NvdTest ($nestedMatches[0].matchCriteriaId -eq '05c67bd4-abd1-4afd-a4fa-5b99f303c823') 'Configuration context must retain match criteria identifiers.'
$primaryMetric = @($details.CvssMetrics | Where-Object { $_.Source -eq 'nvd@nist.gov' })[0]
Assert-NvdTest ($primaryMetric.Version -eq '3.1' -and $primaryMetric.Type -eq 'Primary' -and $primaryMetric.Vector -eq 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H') 'CVSS version, vector and metric type must remain attached to the source that published them.'
$vendorReference = @($details.References | Where-Object { $_.Source -eq 'nvd@nist.gov' })[0]
Assert-NvdTest ($vendorReference.Url -eq 'https://vendor.example.invalid/notice' -and ($vendorReference.Tags -join ',') -eq 'Patch,Vendor Advisory') 'Reference context must keep tags and contributor attached to the URL.'
Assert-NvdTest ($details.VulnStatus -eq 'Analyzed') 'The NVD analysis status must be available in the candidate context.'

$contextChanges = @(
    @{ Before = '"versionEndExcluding": "2.1"'; After = '"versionEndExcluding": "2.2"'; Field = 'configuration bound' }
    @{ Before = '"Vendor Advisory", "Patch"'; After = '"Vendor Advisory", "Release Notes"'; Field = 'reference tags' }
    @{ Before = '"url": "https://vendor.example.invalid/notice"'; After = '"url": "https://vendor.example.invalid/updated-notice"'; Field = 'reference URL' }
    @{ Before = '"url": "https://vendor.example.invalid/notice", "source": "nvd@nist.gov"'; After = '"url": "https://vendor.example.invalid/notice", "source": "other@example.invalid"'; Field = 'reference source' }
    @{ Before = 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'; After = 'AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H'; Field = 'CVSS vector' }
    @{ Before = '"vulnStatus": "Analyzed"'; After = '"vulnStatus": "Modified"'; Field = 'analysis status' }
)
foreach ($change in $contextChanges) {
    $changed = ConvertTo-NvdCandidate ($evidenceFixture.Replace($change.Before, $change.After) | ConvertFrom-Json)
    Assert-NvdTest ((Get-NvdTestContextJson $changed) -cne $evidenceJson) "A change to $($change.Field) must change the evidence even when scores and CPE product strings stay the same."
}

$timestampOnly = ConvertTo-NvdCandidate ($evidenceFixture.Replace('2026-12-02T00:00:00.000', '2026-12-03T00:00:00.000') | ConvertFrom-Json)
Assert-NvdTest ($timestampOnly.UpdatedAt -ne $evidence.UpdatedAt) 'Last modification must still be updated on the candidate.'
Assert-NvdTest ((Get-NvdTestContextJson $timestampOnly) -ceq $evidenceJson) 'An NVD last-modified change alone must leave the evidence identical.'

$reordered = $evidenceFixture | ConvertFrom-Json
[array]::Reverse($reordered.references)
[array]::Reverse($reordered.references[1].tags)
[array]::Reverse($reordered.metrics.cvssMetricV31)
Assert-NvdTest ((Get-NvdTestContextJson (ConvertTo-NvdCandidate $reordered)) -ceq $evidenceJson) 'Reordering references, tags and metric entries must leave the evidence identical.'

$windowUrls = New-Object 'System.Collections.Generic.List[string]'
$fetchBelowThreshold = {
    param($Url)
    $decoded = [uri]::UnescapeDataString($Url)
    [void] $windowUrls.Add($decoded)
    $windowDate = [regex]::Match($decoded, 'lastModStartDate=([^&]+)').Groups[1].Value
    $row = @{ cve = @{ id = 'CVE-2025-11001'; published = '2025-12-31T00:00:00Z'; lastModified = $windowDate } }
    return @{ startIndex = 0; resultsPerPage = 1; totalResults = 1; vulnerabilities = @($row) }
}.GetNewClosure()
$empty = Get-NvdCandidates -Since ([DateTimeOffset] '2026-01-01T00:00:00Z') -Until ([DateTimeOffset] '2026-06-01T00:00:00Z') -FetchJson $fetchBelowThreshold
Assert-NvdTest ($empty.Items.Count -eq 0 -and $empty.Warnings.Count -eq 0) 'A long window containing only nonqualifying records must succeed.'
Assert-NvdTest ($windowUrls.Count -eq 2) 'More than 120 days must be split into two requests.'
Assert-NvdTest ($windowUrls[0] -match 'lastModEndDate=2026-05-01T00:00:00.000Z' -and $windowUrls[1] -match 'lastModStartDate=2026-05-01T00:00:00.000Z') 'Adjacent windows must share a boundary and must not skip changes.'

$emptyPage = @{ startIndex = 0; resultsPerPage = 0; totalResults = 0; vulnerabilities = @() }
$quiet = Get-NvdCandidates -Since $since -Until $since.AddHours(12).AddMilliseconds(-1) -FetchJson { $emptyPage }
Assert-NvdTest ($quiet.Items.Count -eq 0 -and $quiet.Warnings.Count -eq 0) 'A valid zero-result page under 12 hours must succeed.'
$failure = ''
try { $null = Get-NvdCandidates -Since $since -Until $since.AddHours(12) -FetchJson { $emptyPage } } catch { $failure = $_.Exception.Message }
Assert-NvdTest ($failure -match 'zero.*unfiltered|unfiltered.*zero') 'Exactly 12 hours with zero raw modified CVEs must fail.'

$mixedWindows = {
    param($Url)
    if ([uri]::UnescapeDataString($Url) -match 'lastModStartDate=2026-05-01') { return $emptyPage }
    return & $fetchBelowThreshold $Url
}
$boundsStart = [DateTimeOffset]'2026-01-01T00:00:00Z'
$quietTail = Get-NvdCandidates -Since $boundsStart -Until $boundsStart.AddDays(120).AddHours(6) -FetchJson $mixedWindows
Assert-NvdTest ($quietTail.Items.Count -eq 0) 'A short final window may be quiet after a populated long window.'
$failure = ''
try { $null = Get-NvdCandidates -Since $boundsStart -Until $boundsStart.AddDays(121) -FetchJson $mixedWindows } catch { $failure = $_.Exception.Message }
Assert-NvdTest ($failure -match 'zero.*unfiltered|unfiltered.*zero') 'A populated first window must not conceal a long empty second window.'

$truncated = { param($Url) @{ startIndex = 0; resultsPerPage = 0; totalResults = 5; vulnerabilities = @() } }
$threw = $false
try {
    $null = Get-NvdCandidates -Since $since -Until $until -FetchJson $truncated
} catch {
    $threw = $true
}
Assert-NvdTest $threw 'An incomplete page must fail the batch so the caller does not advance its checkpoint.'

# An error body has no pagination fields, and PowerShell turns a missing value
# into 0. Such a response must fail rather than pass as an empty successful page.
$invalidBodies = @(
    (ConvertFrom-Json '{"error":"temporary"}'),
    (ConvertFrom-Json '{"startIndex":0,"resultsPerPage":"0","totalResults":0,"vulnerabilities":[]}'),
    @{ startIndex = 0; totalResults = 0; vulnerabilities = @() },
    @{ startIndex = 0; resultsPerPage = 0; totalResults = $null; vulnerabilities = @() }
)
foreach ($invalidBody in $invalidBodies) {
    $fetchInvalid = { param($Url) $invalidBody }.GetNewClosure()
    $failure = ''
    try { $null = Get-NvdCandidates -Since $since -Until $until -FetchJson $fetchInvalid } catch { $failure = $_.Exception.Message }
    Assert-NvdTest ($failure -like '*invalid pagination data*') ('A response without integer pagination fields must fail the batch: ' + (ConvertTo-Json -InputObject $invalidBody -Compress))
}
$failure = ''
try { $null = Get-NvdCandidates -Since $since -Until $until -FetchJson { param($Url) $null } } catch { $failure = $_.Exception.Message }
Assert-NvdTest ($failure -like '*invalid pagination data*') 'A null response must fail the batch.'

foreach ($badPage in @(
    @{startIndex=0; resultsPerPage=0; totalResults=0}
    @{startIndex=0; resultsPerPage=1; totalResults=1; vulnerabilities=$fixture[0]}
    @{startIndex=0; resultsPerPage=2; totalResults=2; vulnerabilities=@($fixture[0],$fixture[0])}
    @{startIndex=0; resultsPerPage=1; totalResults=1; vulnerabilities=@(@{cve=@{id='CVE-2026-99123'; metrics=@{cvssMetricV31=@(@{cvssData=@{baseScore='corrupt'}})}}})}
)) {
    $failed = $false
    try { $null = Get-NvdCandidates -Since $since -Until $until -FetchJson { $badPage } } catch { $failed = $true }
    Assert-NvdTest $failed 'A malformed row list, duplicate CVE, or corrupt score must fail the NVD window.'
}
$validRow = $fixture[0].cve | ConvertTo-Json -Depth 20 | ConvertFrom-Json
foreach ($damaged in @('lastModified','cvssData','metricsType')) {
    $badRow = $validRow | ConvertTo-Json -Depth 20 | ConvertFrom-Json
    switch ($damaged) {
        'lastModified' { $badRow.PSObject.Properties.Remove('lastModified') }
        'cvssData' { $badRow.metrics.cvssMetricV31[0].PSObject.Properties.Remove('cvssData') }
        'metricsType' { $badRow.metrics = 'unexpected text' }
    }
    $failed = $false
    try { $null = Get-NvdCandidates -Since $since -Until $until -FetchJson { @{startIndex=0; resultsPerPage=1; totalResults=1; vulnerabilities=@(@{cve=$badRow})} } } catch { $failed=$true }
    Assert-NvdTest $failed "NVD must report malformed $damaged even when the row has no qualifying score."
}
$changingTotal = {
    param($Url)
    if ($Url -match 'startIndex=0') { return @{ startIndex=0; resultsPerPage=1; totalResults=2; vulnerabilities=@($fixture[0]) } }
    return @{ startIndex=1; resultsPerPage=0; totalResults=1; vulnerabilities=@() }
}
$failed = $false
try { $null = Get-NvdCandidates -Since $since -Until $until -FetchJson $changingTotal } catch { $failed = $true }
Assert-NvdTest $failed 'Changing totals must not complete an inconsistent paginated window.'
$late = [DateTimeOffset]'2026-06-01T00:00:00Z'
$boundaryFetch = {
    param($Url)
    $cve = ($fixture[1].cve | ConvertTo-Json -Depth 20 | ConvertFrom-Json)
    $cve.lastModified = '2026-05-01T00:00:00Z'
    if ([uri]::UnescapeDataString($Url) -match 'lastModStartDate=2026-05-01') {
        $cve.lastModified = '2026-05-01T01:00:00Z'
        $cve.metrics.cvssMetricV30[0].cvssData.baseScore = 8
    }
    return @{startIndex=0; resultsPerPage=1; totalResults=1; vulnerabilities=@(@{cve=$cve})}
}
$bounds = @{Since=[DateTimeOffset]'2026-01-01T00:00:00Z'; Until=$late; FetchJson=$boundaryFetch}
$boundary = Get-NvdCandidates @bounds
Assert-NvdTest ($boundary.Items.Count -eq 0) 'An untracked CVE corrected below threshold in the next window must not emit the stale score.'
$boundary = Get-NvdCandidates @bounds -TrackedRecordIds @('CVE-2026-10002')
Assert-NvdTest ($boundary.Items.Count -eq 1 -and $boundary.Items[0].CvssScores[0].Score -eq 8) 'The last observation supplies the corrected score for an existing tracked CVE.'

$futureCve = @{ id='CVE-2026-42001'; published='2026-12-01T00:00:00Z'; lastModified='2026-12-03T10:00:00Z'; metrics=@{} }
$futureCve.metrics['cvssMetricV50'] = @(@{ cvssData=@{ version='5.0'; baseScore=10 } })
foreach ($futureRow in @($futureCve, ($futureCve | ConvertTo-Json -Depth 8 | ConvertFrom-Json))) {
    $failure = ''
    try { $null = ConvertTo-NvdCandidate $futureRow } catch { $failure = $_.Exception.Message }
    Assert-NvdTest ($failure -match 'cvssMetricV50' -and $failure -match 'CVE-2026-42001') 'A new CVSS field must identify the CVE and unsupported metric even when no known metric exists.'
}
$auxiliary = $futureCve.Clone()
$auxiliary.metrics = @{ ssvcV2=@(@{ example='auxiliary' }) }
Assert-NvdTest ($null -eq (ConvertTo-NvdCandidate $auxiliary)) 'Non-CVSS supplemental metrics may be present on an unscored CVE.'

. (Join-Path (Split-Path -Parent $PSScriptRoot) 'src/Core.ps1')
# Every collection saves its notification decision; these tests use the shipped defaults.
$PSDefaultParameterValues = @{ 'Invoke-CriticalWatch:NoticeConfig' = (Get-CWNotifyDefaultConfig) }
$replayDirectory = Join-Path ([IO.Path]::GetTempPath()) ('cw-nvd-replay-' + [guid]::NewGuid())
try {
    $baselineTime = [DateTimeOffset]'2026-12-02T23:00:00Z'
    $baselineRow = @{ cve=@{ id='CVE-2026-42002'; published='2026-12-02T21:00:00Z'; lastModified='2026-12-02T22:00:00Z' } }
    $replayInput = @{ page=@{ startIndex=0; resultsPerPage=1; totalResults=1; vulnerabilities=@($baselineRow) }; url='' }
    $fetchReplay = { param($Url) $replayInput.url = [uri]::UnescapeDataString($Url); return $replayInput.page }
    $replaySources = [ordered]@{ NVD={ param($Since,$Until,$TrackedRecordIds) Get-NvdCandidates -Since $Since -Until $Until -TrackedRecordIds $TrackedRecordIds -FetchJson $fetchReplay } }
    $replayArgs = @{ OutputDirectory=$replayDirectory; SourceFetchers=$replaySources; InitialLookbackDays=1; OverlapHours=0 }
    $baselineRun = Invoke-CriticalWatch @replayArgs -NowUtc $baselineTime
    Assert-NvdTest ($baselineRun.ExitCode -eq 0 -and $baselineRun.CandidateCount -eq 0) 'A healthy nonqualifying baseline must commit its checkpoint.'

    $replayInput.page = $emptyPage
    $manualArgs = $replayArgs.Clone()
    $manualArgs.OverlapHours = 2
    $manualArgs.SourceFetchers = [ordered]@{ NVD=$replaySources.NVD; Other={ [pscustomobject]@{Mode='Snapshot';Items=@()} } }
    foreach ($hours in @(3,7)) {
        $manualTime = $baselineTime.AddHours($hours)
        $manual = Invoke-CriticalWatch @manualArgs -NowUtc $manualTime
        $saved = Get-Content -Raw -LiteralPath (Join-Path $replayDirectory 'state.json') | ConvertFrom-Json
        Assert-NvdTest ($manual.ExitCode -eq 0 -and $manual.Sources[0].Warnings.Count -eq 0 -and [DateTimeOffset]$saved.Sources.NVD.LastSuccessUtc -eq $baselineTime) 'Short raw-empty manual searches must succeed quietly without consuming the scheduled search window.'
        Assert-NvdTest ([DateTimeOffset]$manual.Sources[0].CheckedThrough -eq $manualTime -and [DateTimeOffset]$manual.Sources[0].LastSuccessUtc -eq $baselineTime -and [DateTimeOffset]$saved.Sources.Other.LastSuccessUtc -eq $manualTime) 'Report the requested end and retained NVD checkpoint independently; a healthy sibling still advances.'
        Assert-NvdTest ($replayInput.url -match 'lastModStartDate=2026-12-02T21:00:00.000Z') 'Repeated manual checks must request the same durable start plus overlap.'
    }

    $futureCve.metrics['cvssMetricV30'] = $fixture[1].cve.metrics.cvssMetricV30
    $unknownPage = @{ startIndex=0; resultsPerPage=2; totalResults=2; vulnerabilities=@($fixture[1], @{cve=$futureCve}) }
    foreach ($failedPage in @($emptyPage, $unknownPage)) {
        $replayInput.page = $failedPage
        $failedRun = Invoke-CriticalWatch @replayArgs -NowUtc $baselineTime.AddHours(12)
        Assert-NvdTest ($failedRun.ExitCode -eq 2 -and $failedRun.Sources[0].Status -eq 'Failed' -and $failedRun.CandidateCount -eq 0) 'A suspect empty result or unknown CVSS field must fail the entire source before publishing any candidates.'
        $replayState = Get-Content -LiteralPath (Join-Path $replayDirectory 'state.json') -Raw | ConvertFrom-Json
        Assert-NvdTest (([DateTimeOffset]$replayState.Sources.NVD.LastSuccessUtc) -eq $baselineTime) 'An NVD failure must preserve the last successful checkpoint.'
    }
    $replayInput.page = @{ startIndex=0; resultsPerPage=1; totalResults=1; vulnerabilities=@($fixture[1]) }
    $replayed = Invoke-CriticalWatch @replayArgs -NowUtc $baselineTime.AddHours(16)
    Assert-NvdTest ($replayInput.url -match 'lastModStartDate=2026-12-02T23:00:00.000Z' -and $replayed.ExitCode -eq 0 -and $replayed.CandidateCount -eq 1) 'The next healthy run must replay the failed interval and publish the missed qualifying record once.'

    # A retained bootstrap has no previously covered interval. Even the first quiet success must keep that distinction.
    # The first request fails while the clock is a day ahead, so the source keeps only its start; once the clock
    # is corrected, its first search is a short one.
    $bootstrapDirectory = Join-Path $replayDirectory 'bootstrap'
    $bootstrapArgs = $replayArgs.Clone()
    $bootstrapArgs.OutputDirectory = $bootstrapDirectory
    $replayInput.page = $emptyPage
    $started = Invoke-CriticalWatch @bootstrapArgs -NowUtc $baselineTime.AddDays(1)
    $pending = Get-Content -Raw -LiteralPath (Join-Path $bootstrapDirectory 'state.json') | ConvertFrom-Json
    Assert-NvdTest ($started.ExitCode -eq 2 -and $null -eq $pending.Sources.NVD.LastSuccessUtc -and [DateTimeOffset]$pending.Sources.NVD.BootstrapSinceUtc -eq $baselineTime) 'A first request that fails must keep the start of the source.'
    $firstQuiet = Invoke-CriticalWatch @bootstrapArgs -NowUtc $baselineTime.AddHours(1)
    $pending = Get-Content -Raw -LiteralPath (Join-Path $bootstrapDirectory 'state.json') | ConvertFrom-Json
    Assert-NvdTest ($firstQuiet.ExitCode -eq 0 -and $null -eq $firstQuiet.Sources[0].LastSuccessUtc -and $null -eq $pending.Sources.NVD.LastSuccessUtc -and [DateTimeOffset]$pending.Sources.NVD.BootstrapSinceUtc -eq $baselineTime) 'A first short quiet search must preserve the unprocessed bootstrap position.'
    $replayInput.page = @{ startIndex=0; resultsPerPage=1; totalResults=1; vulnerabilities=@($fixture[0]) }
    $populated = Invoke-CriticalWatch @bootstrapArgs -NowUtc $baselineTime.AddHours(2)
    Assert-NvdTest ($populated.ExitCode -eq 0 -and $populated.CandidateCount -eq 0 -and [DateTimeOffset]$populated.Sources[0].LastSuccessUtc -eq $baselineTime.AddHours(2) -and $replayInput.url -match 'lastModStartDate=2026-12-02T23:00:00.000Z') 'The first raw nonempty response must cover the retained bootstrap even when every CVE is below threshold.'

    $splitArgs = @{OutputDirectory=(Join-Path $replayDirectory 'split'); OverlapHours=0; SourceFetchers=[ordered]@{NVD={param($Since,$Until) Get-NvdCandidates -Since $Since -Until $Until -FetchJson $mixedWindows}}}
    $null = Invoke-CriticalWatch @splitArgs -NowUtc $boundsStart
    $boundaryTime = $boundsStart.AddDays(120)
    $split = Invoke-CriticalWatch @splitArgs -NowUtc $boundaryTime.AddHours(6)
    $splitState = Get-Content -Raw -LiteralPath (Join-Path $splitArgs.OutputDirectory 'state.json') | ConvertFrom-Json
    Assert-NvdTest ($split.ExitCode -eq 0 -and [DateTimeOffset]$split.Sources[0].CheckedThrough -eq $boundaryTime.AddHours(6) -and [DateTimeOffset]$splitState.Sources.NVD.LastSuccessUtc -eq $boundaryTime) 'A confirmed 120-day window can advance to its end, but its short empty tail must be replayed.'
    $tailRetry = Invoke-CriticalWatch @splitArgs -NowUtc $boundaryTime.AddHours(12)
    Assert-NvdTest ($tailRetry.ExitCode -eq 2 -and [DateTimeOffset]$tailRetry.Sources[0].CheckedFrom -eq $boundaryTime -and [DateTimeOffset]$tailRetry.Sources[0].LastSuccessUtc -eq $boundaryTime) 'Once that entire tail reaches 12 hours with zero raw CVEs it must fail at the retained checkpoint.'
} finally {
    if (Test-Path -LiteralPath $replayDirectory) { Remove-Item -LiteralPath $replayDirectory -Recurse -Force }
}
Write-Output 'NVD adapter tests passed.'
