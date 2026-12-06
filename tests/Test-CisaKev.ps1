$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$adapter = Join-Path $PSScriptRoot '../src/CisaKev.ps1'
if (Test-Path -LiteralPath $adapter) { . $adapter }

function Assert-Kev {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function New-KevTestCatalog {
    [pscustomobject]@{
        catalogVersion = '2026.12.05'; dateReleased = '2026-12-05T19:00:00.000Z'; count = 1
        vulnerabilities = @([pscustomobject]@{
            cveID = 'CVE-2020-12345'; vendorProject = 'Oracle'; product = 'MySQL'
            vulnerabilityName = 'Example product issue'; dateAdded = '2026-12-05'
            shortDescription = 'Example description'; requiredAction = 'Install the vendor update.'
            dueDate = '2026-12-26'
        })
    }
}

Assert-Kev ([bool](Get-Command Get-CisaKevCandidates -ErrorAction SilentlyContinue)) 'The CISA KEV adapter must be available.'
$catalog = New-KevTestCatalog
$result = Get-CisaKevCandidates -FetchJson {
    param($Url)
    Assert-Kev ($Url -ceq 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json') 'Fetch the JSON catalog from the official CISA mirror.'
    $catalog
}
Assert-Kev ($result.Source -ceq 'CISAKEV' -and $result.Mode -ceq 'Snapshot' -and $result.Items.Count -eq 1) 'A complete catalog produces one snapshot.'
$item = $result.Items[0]
Assert-Kev ($item.Source -ceq 'CISAKEV' -and $item.RecordType -ceq 'CVE' -and $item.RecordId -ceq 'CVE-2020-12345' -and ($item.CveIds -join ',') -ceq $item.RecordId) 'KEV entries are keyed by CVE.'
Assert-Kev ($item.Title -ceq 'Example product issue' -and 'MySQL' -cin $item.Products -and 'Oracle MySQL' -cin $item.Products) 'Vendor, product, and official title must be available for triage.'
Assert-Kev (($item.MatchReasons -join ',') -ceq 'KnownExploited' -and -not $item.Severity -and $item.CvssScores.Count -eq 0) 'KEV membership supplies no severity or score.'
Assert-Kev ($item.PublishedAt -ceq '2026-12-05T00:00:00Z' -and $null -eq $item.UpdatedAt) 'The source event is the KEV addition date even for an older CVE.'
Assert-Kev ($item.Url -ceq 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2020-12345') 'Reference the exact CVE in the CISA catalog.'
$details = $item.ContentFingerprintData
Assert-Kev ($details.RequiredAction -ceq 'Install the vendor update.' -and $details.DueDate -ceq '2026-12-26' -and $details.DateAdded -ceq '2026-12-05') 'Fingerprint remediation guidance and the original dates.'
Assert-Kev ($details.ShortDescription -ceq 'Example description' -and $details.Contains('KnownRansomwareCampaignUse') -and $null -eq $details.KnownRansomwareCampaignUse) 'Preserve source description and absent ransomware evidence distinctly.'
$catalog.vulnerabilities[0].shortDescription = 'Revised description.'
$catalog.vulnerabilities[0] | Add-Member -NotePropertyName knownRansomwareCampaignUse -NotePropertyValue 'Known'
$revised = (Get-CisaKevCandidates -FetchJson { $catalog }).Items[0].ContentFingerprintData
Assert-Kev ($revised.ShortDescription -ceq 'Revised description.' -and $revised.KnownRansomwareCampaignUse -ceq 'Known') 'Both changed KEV fields must reach source evidence.'

$cases = [ordered]@{
    'missing count' = { $catalog.PSObject.Properties.Remove('count') }
    'string count' = { $catalog.count = '1' }
    'truncated list' = { $catalog.count = 2 }
    'empty catalog' = { $catalog.count = 0; $catalog.vulnerabilities = @() }
    'missing array' = { $catalog.PSObject.Properties.Remove('vulnerabilities') }
    'scalar row' = { $catalog.vulnerabilities = $catalog.vulnerabilities[0] }
    'missing release' = { $catalog.PSObject.Properties.Remove('dateReleased') }
    'invalid CVE ID' = { $catalog.vulnerabilities[0].cveID = 'invalid' }
    'duplicate CVE' = { $catalog.count = 2; $catalog.vulnerabilities += $catalog.vulnerabilities[0] }
    'bad date' = { $catalog.vulnerabilities[0].dateAdded = '2026-02-31' }
    'bad due date' = { $catalog.vulnerabilities[0].dueDate = 'soon' }
    'missing action' = { $catalog.vulnerabilities[0].PSObject.Properties.Remove('requiredAction') }
}
foreach ($name in $cases.Keys) {
    $catalog = New-KevTestCatalog
    & $cases[$name]
    $failed = $false
    try { $null = Get-CisaKevCandidates -FetchJson { $catalog } } catch { $failed = $true }
    Assert-Kev $failed "The $name must fail the source before its snapshot can replace stored observations."
}
Write-Output 'PASS: CISA KEV catalog, evidence, and snapshot validation'
