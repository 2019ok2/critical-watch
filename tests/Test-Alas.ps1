$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$sourcePath = Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'src') 'Alas.ps1'
if (Test-Path -LiteralPath $sourcePath) {
    . $sourcePath
}

$fixture = @'
<!DOCTYPE html>
<html><body>
<h1>Amazon Linux 2023 Security Advisories</h1>
<table><thead><tr><th>Date Released</th><th>Date Updated</th><th>ALAS</th><th>Severity</th><th>Package</th><th>CVE(s)</th></tr></thead><tbody>
<tr><td>2026-11-27</td><td>2026-11-28</td><td><a href="/AL2023/ALAS2023-2026-3540.html">ALAS2023-2026-3540</a></td><td><strong>Critical</strong></td><td>kernel</td><td><a href="https://explore.alas.aws.amazon.com/CVE-2026-99362.html">CVE-2026-99362</a>&nbsp;<a href="https://explore.alas.aws.amazon.com/CVE-2026-99676.html">CVE-2026-99676</a></td></tr>
<tr><td>2026-11-27</td><td>2026-11-27</td><td><a href="AL2023/ALAS2023-2026-3541.html">ALAS2023-2026-3541</a></td><td>Important</td><td>kernel6.18</td><td>CVE-2026-99676</td></tr>
</tbody></table>
<table><thead><tr><th>Date Released</th><th>Date Updated</th><th>ALAS</th><th>Severity</th><th>Package</th><th>CVE(s)</th></tr></thead><tbody>
<tr><td>2025-07-17</td><td>2025-07-17</td><td><a href='AL2023/ALAS2023NVIDIA-2025-126.html'>ALAS2023NVIDIA-2025-126</a></td><td>Critical</td><td>libnvidia-container</td><td></td></tr>
<tr><td>2026-11-27</td><td>2026-11-29</td><td><a href="/AL2023/ALAS2023-2026-3540.html">ALAS2023-2026-3540</a></td><td>Critical</td><td>kernel</td><td>CVE-2026-99676 CVE-2026-99677</td></tr>
</tbody></table>
</body></html>
'@

function Assert-AlasTest {
    param([bool]$Condition, [string]$Failure)

    if (-not $Condition) {
        throw $Failure
    }
}

$result = Get-AlasCandidates -FetchText ({ param($Url) $fixture }.GetNewClosure())
Assert-AlasTest ($result.Source -eq 'AmazonLinux2023' -and $result.Mode -eq 'Snapshot') 'Expected the Amazon Linux 2023 advisory snapshot.'
Assert-AlasTest ($result.Items.Count -eq 2) 'Expected two Critical advisories across both tables. Important advisories must be excluded.'
$primary = @($result.Items | Where-Object { $_.RecordId -eq 'ALAS2023-2026-3540' })[0]
Assert-AlasTest ($primary.RecordType -eq 'Advisory' -and $primary.SeverityScope -eq 'Advisory' -and $primary.Severity -eq 'Critical') 'Critical severity belongs to the advisory.'
Assert-AlasTest (($primary.CveIds -join ',') -eq 'CVE-2026-99362,CVE-2026-99676,CVE-2026-99677') 'Repeated advisory rows must contribute their unique CVEs to the same item.'
Assert-AlasTest ($primary.CvssScores.Count -eq 0 -and $primary.MatchReasons[0] -eq 'VendorCritical') 'The advisory supplies the vendor rating without scoring its CVEs.'
Assert-AlasTest ($primary.Url -eq 'https://alas.aws.amazon.com/AL2023/ALAS2023-2026-3540.html') 'Expected the resolved AWS advisory URL.'
Assert-AlasTest ($primary.PublishedAt -eq '2026-11-27T00:00:00Z' -and $primary.UpdatedAt -eq '2026-11-29T00:00:00Z') 'Expected the release date and the latest revision date in UTC format.'
$supplemental = @($result.Items | Where-Object { $_.RecordId -eq 'ALAS2023NVIDIA-2025-126' })[0]
Assert-AlasTest ($supplemental.CveIds.Count -eq 0) 'A Critical advisory without a CVE must remain eligible.'
Assert-AlasTest ($result.CoverageNotes.Count -gt 0 -and $result.Warnings.Count -eq 0) 'Routine coverage limits must not be sent as operational warnings.'

$failed = $false
try {
    $null = Get-AlasCandidates -FetchText { param($Url) '<html><body>Page not found</body></html>' }
} catch {
    $failed = $true
}
Assert-AlasTest $failed 'An unexpected response must surface as a source failure rather than an empty successful snapshot.'

$wrongColumns = $fixture -replace 'Critical|Important', 'linux-package-name'
$failed = $false
try {
    $null = Get-AlasCandidates -FetchText ({ param($Url) $wrongColumns }.GetNewClosure())
} catch {
    $failed = $true
}
Assert-AlasTest $failed 'Unrecognized severity cells must surface as a source failure rather than an empty successful snapshot.'

$nonCriticalFixture = $fixture -replace 'Critical', 'Important'
$empty = Get-AlasCandidates -FetchText ({ param($Url) $nonCriticalFixture }.GetNewClosure())
Assert-AlasTest ($empty.Items.Count -eq 0) 'A recognized table may successfully report no Critical advisories.'


$downgradedFixture = $fixture.Replace('<strong>Critical</strong>', 'Important').Replace('<td>Critical</td><td>kernel</td>', '<td>Important</td><td>kernel</td>')
$downgraded = Get-AlasCandidates -FetchText ({ param($Url) $downgradedFixture }.GetNewClosure()) -TrackedRecordIds @('alas2023-2026-3540')
Assert-AlasTest ($downgraded.Mode -eq 'Snapshot' -and $downgraded.Items.Count -eq 2) 'Snapshot must include the tracked downgrade and the current Critical advisory.'
Assert-AlasTest ('ALAS2023-2026-3541' -notin @($downgraded.Items.RecordId)) 'A non-Critical advisory that was never tracked stays excluded.'
$trackedDowngrade = @($downgraded.Items | Where-Object { $_.RecordId -eq 'ALAS2023-2026-3540' })[0]
Assert-AlasTest ($trackedDowngrade.Severity -eq 'Important' -and $trackedDowngrade.SeverityScope -eq 'Advisory') 'Tracked downgrade must report the current vendor severity.'
Assert-AlasTest ($trackedDowngrade.MatchReasons.Count -eq 0 -and $trackedDowngrade.CvssScores.Count -eq 0) 'Tracked non-Critical evidence must have no threshold match or inferred CVSS score.'

$badIndexes = @(
    $fixture.Substring(0, $fixture.IndexOf('</tbody>'))
    $fixture.Replace('>ALAS2023-2026-3541</a>', '>broken advisory ID</a>')
    $fixture.Replace('Important', '')
    $fixture.Replace('2025-07-17', '2025-02-31')
    $fixture.Replace('</thead><tbody>','</thead><tbody><tr><td>Temporarily unavailable</td></tr>')
)
foreach ($badIndex in $badIndexes) {
    $failed = $false
    try { $null = Get-AlasCandidates -FetchText { $badIndex } } catch { $failed = $true }
    Assert-AlasTest $failed 'Truncated HTML or damaged advisory rows must not commit a partial snapshot.'
}
Write-Output 'Amazon Linux 2023 advisory extraction tests passed.'
