$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$snapshotItem = [pscustomobject] @{
    Source = 'AmazonLinux2023'
    RecordId = 'ALAS2023-2001-001'
    RecordType = 'Advisory'
    CveIds = [string[]] @('CVE-2001-1001')
    Title = 'ALAS2023-2001-001 - package-a'
    Severity = 'Critical'
    SeverityScope = 'Advisory'
    CvssScores = @()
    PublishedAt = '2001-01-01T00:00:00Z'
    UpdatedAt = '2001-02-01T00:00:00Z'
    Url = 'https://alas.aws.amazon.com/AL2023/ALAS2023-2001-001.html'
    Products = [string[]] @('Amazon Linux 2023')
    MatchReasons = @('VendorCritical')
    ContentFingerprintData = 'package-a'
}

$nvdInput = @'
{
  "id": "CVE-2001-1002",
  "published": "2001-02-01T00:00:00.000",
  "lastModified": "2001-03-01T00:00:00.000",
  "vulnStatus": "Analyzed",
  "descriptions": [{"lang": "en", "value": "Synthetic NVD description."}],
  "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
    {"vulnerable": true, "criteria": "cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.1"}
  ], "children": [{"operator": "OR", "cpeMatch": [
    {"vulnerable": true, "criteria": "cpe:2.3:a:example:nested:*:*:*:*:*:*:*:*"}
  ]}]}]}],
  "references": [{"url": "https://example.invalid/bulletin", "source": "example.invalid", "tags": ["Patch"]}],
  "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
    "version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
  }}]}
}
'@

$sourceDirectory = Join-Path (Split-Path -Parent $PSScriptRoot) 'src'
. (Join-Path $sourceDirectory 'Nvd.ps1')

function Assert-CompatibilityTest {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw $Message }
}

Assert-CompatibilityTest (Test-Path -LiteralPath (Join-Path $sourceDirectory 'Compatibility.ps1')) 'The migration must supply a v1 candidate fingerprint helper.'
. (Join-Path $sourceDirectory 'Compatibility.ps1')

# These fixtures were hashed with the released v1 normalizer on PowerShell 7.6.6.
$snapshotHash = '60c4f993ff451c138cb9d697f646c3b6d8398fc8ed5ab51fccf47816240562a6'
$nvdHash = 'c1583e7efd35f9a10b02fbc44c508be31f743fdfe3da35221979cec7f38b0759'
Assert-CompatibilityTest ((Get-CWLegacyCandidateHash -Item $snapshotItem -Source 'AmazonLinux2023') -ceq $snapshotHash) 'An old snapshot record must match its recorded v1 fingerprint.'
$snapshotItem.ContentFingerprintData = 'package-b'
Assert-CompatibilityTest ((Get-CWLegacyCandidateHash -Item $snapshotItem -Source 'AmazonLinux2023') -cne $snapshotHash) 'A change to package context visible to v1 must produce a different fingerprint.'

$nvd = ConvertTo-NvdCandidate ($nvdInput | ConvertFrom-Json)
Assert-CompatibilityTest ($nvd.Products.Count -eq 2) 'The migration test must exercise NVD content expanded in v2.'
Assert-CompatibilityTest ((Get-CWLegacyCandidateHash -Item $nvd -Source 'NVD') -ceq $nvdHash) 'Newly recorded NVD context and nested products must project to the original v1 fingerprint.'

$contextOnlyInput = $nvdInput.Replace('"versionEndExcluding": "2.1"', '"versionEndExcluding": "2.2"')
$changedContext = ConvertTo-NvdCandidate ($contextOnlyInput | ConvertFrom-Json)
Assert-CompatibilityTest ((Get-CWLegacyCandidateHash -Item $changedContext -Source 'NVD') -ceq $nvdHash) 'A version bound only captured by v2 must leave the legacy fingerprint unchanged.'

$changedScore = ConvertTo-NvdCandidate ($nvdInput.Replace('"baseScore": 9.8', '"baseScore": 9.9') | ConvertFrom-Json)
Assert-CompatibilityTest ((Get-CWLegacyCandidateHash -Item $changedScore -Source 'NVD') -cne $nvdHash) 'A substantive score change must produce a different legacy fingerprint.'
$changedProduct = ConvertTo-NvdCandidate ($nvdInput.Replace('example:widget:', 'example:changed:') | ConvertFrom-Json)
Assert-CompatibilityTest ((Get-CWLegacyCandidateHash -Item $changedProduct -Source 'NVD') -cne $nvdHash) 'A substantive first-level product change must produce a different legacy fingerprint.'

. (Join-Path $sourceDirectory 'Core.ps1')
$snapshotItem.ContentFingerprintData='package-a'
$temp=Join-Path ([IO.Path]::GetTempPath()) ('cw-compatibility-'+[guid]::NewGuid().ToString('N'))
$time=[DateTimeOffset]::Parse('2026-12-03T00:00:00Z')
try {
    [IO.Directory]::CreateDirectory($temp) | Out-Null
    $seen=@{}
    $seen[$snapshotItem.RecordId]=@{Hash=$snapshotHash;FirstSeenUtc=$time.AddDays(-1).ToString('o');LastSeenUtc=$time.AddDays(-1).ToString('o');Present=$true}
    $state=@{SchemaVersion=1;Sources=@{AmazonLinux2023=@{Seen=$seen;LastSuccessUtc=$time.AddDays(-1).ToString('o');BootstrapSinceUtc=$time.AddDays(-2).ToString('o')}}}
    Write-CWAtomicText (Join-Path $temp 'state.json') (ConvertTo-Json -InputObject $state -Depth 100)
    $fetch={param($Since,$Until,$TrackedRecordIds) [pscustomobject]@{Mode='Snapshot';Items=@($snapshotItem);Warnings=@()}}.GetNewClosure()
    $same=Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers ([ordered]@{AmazonLinux2023=$fetch}) -NowUtc $time
    Assert-CompatibilityTest ($same.CandidateCount -eq 0 -and $same.ReviewPendingCount -eq 0) 'Upgrading an unchanged v1 excluded baseline must not flood the queue.'
    $snapshotItem.ContentFingerprintData='package-changed-after-upgrade'
    $changed=Invoke-CriticalWatch -OutputDirectory $temp -SourceFetchers ([ordered]@{AmazonLinux2023=$fetch}) -NowUtc $time.AddHours(12)
    Assert-CompatibilityTest ($changed.CandidateCount -eq 1 -and $changed.ReviewPendingCount -eq 1) 'A genuine change after migration must still be admitted for review.'
}
finally {if (Test-Path -LiteralPath $temp) {Remove-Item -LiteralPath $temp -Recurse -Force}}

Write-Output 'Candidate fingerprint migration tests passed.'
