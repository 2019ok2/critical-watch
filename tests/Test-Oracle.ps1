#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$adapter = Join-Path (Split-Path -Parent $PSScriptRoot) 'src/Oracle.ps1'
if (Test-Path -LiteralPath $adapter) { . $adapter }

function Assert-OracleTest {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Assert-OracleFailure {
    param([scriptblock]$Action, [string]$Expected)
    $failure = ''
    try { & $Action | Out-Null } catch { $failure = $_.Exception.Message }
    Assert-OracleTest ($failure -like "*$Expected*") "Expected an Oracle failure mentioning '$Expected'. Observed '$failure'."
}

function New-OracleTestDocument {
    param([string]$Id = 'cpu-test', [string]$Current = '2026-11-17T13:00:00-07:00')
    $document = @'
{
    "document": {
        "category": "csaf_security_advisory",
        "csaf_version": "2.0",
        "publisher": {"category": "vendor", "name": "Oracle", "namespace": "https://www.oracle.com"},
        "title": "Oracle Critical Security Patch Update Advisory",
        "aggregate_severity": {"text": "Critical"},
        "tracking": {
            "id": "cpu-test",
            "initial_release_date": "2026-10-20T20:00:00Z",
            "current_release_date": "2026-11-17T13:00:00-07:00",
            "status": "final",
            "version": "2",
            "revision_history": [
                {"date": "2026-10-20T20:00:00Z", "number": "1", "summary": "Initial Release."},
                {"date": "2026-11-17T13:00:00-07:00", "number": "2", "summary": "Updated."}
            ]
        }
    },
    "product_tree": {
        "branches": [{
            "category": "vendor",
            "name": "Oracle",
            "branches": [{
                "category": "product_family",
                "name": "Oracle MySQL",
                "branches": [{
                    "category": "product_name",
                    "name": "MySQL Server",
                    "branches": [{
                        "category": "product_version_range",
                        "name": ">=8.4.0|<=8.4.13",
                        "product": {
                            "product_id": "MYSQL-84",
                            "name": "MySQL Server Version 8.4.0-8.4.13",
                            "product_identification_helper": {"cpe": "cpe:2.3:a:oracle:mysql_server:8.4.0-8.4.13:*:*:*:*:*:*:*"}
                        }
                    }, {
                        "category": "product_version_range",
                        "name": ">=9.7.0|<=9.7.4",
                        "product": {"product_id": "MYSQL-97", "name": "MySQL Server Version 9.7.0-9.7.4"}
                    }]
                }]
            }, {
                "category": "product_name",
                "name": "Oracle Java",
                "product": {"product_id": "JAVA", "name": "Oracle Java"}
            }]
        }],
        "product_groups": [{"group_id": "MYSQL-GROUP", "product_ids": ["MYSQL-84", "MYSQL-97"]}]
    },
    "vulnerabilities": [{
        "cve": "CVE-2026-1001",
        "title": "Critical Java score",
        "product_status": {"known_affected": ["JAVA", "MYSQL-84"]},
        "scores": [
            {"products":["JAVA"],"cvss_v3":{"baseScore":9.8,"baseSeverity":"CRITICAL","version":"3.1"}},
            {"products":["MYSQL-84"],"cvss_v3":{"baseScore":8.9,"baseSeverity":"HIGH","version":"3.1"}}
        ],
        "threats":[{"category":"impact","details":"Critical","product_ids":["JAVA"]}]
    }, {
        "cve": "CVE-2025-1002",
        "release_date": "2025-04-10T08:00:00Z",
        "product_status": {"known_affected": ["MYSQL-84", "JAVA"]},
        "notes":[{"category":"description","text":"Oracle vulnerability disclosure."}],
        "scores": [
            {"products":["MYSQL-84"],"cvss_v3":{"baseScore":9.0,"baseSeverity":"HIGH","version":"3.1","vectorString":"fixture-1"}},
            {"products":["JAVA"],"cvss_v3":{"baseScore":10.0,"baseSeverity":"CRITICAL","version":"3.1"}}
        ],
        "remediations": [
            {"product_ids":["JAVA","MYSQL-84"],"category":"vendor_fix","details":"MySQL and Java shared remediation.","url":"https://support.oracle.com/fix","restart_required":{"category":"service","details":"Restart the MySQL service."}},
            {"product_ids":["JAVA"],"category":"vendor_fix","details":"Java-only remediation."}
        ]
    }, {
        "cve": "CVE-2026-1003",
        "product_status": {"known_affected": ["MYSQL-84"]},
        "scores": [{"products":["MYSQL-84"],"cvss_v3":{"baseScore":8.5,"baseSeverity":"CRITICAL","version":"3.1"}}]
    }, {
        "cve": "CVE-2026-1004",
        "title": "Critical",
        "product_status": {"known_affected": ["MYSQL-84"]},
        "scores": [{"products":["MYSQL-84"],"cvss_v3":{"baseScore":8.8,"baseSeverity":"HIGH","version":"3.1"}}]
    }, {
        "cve": "CVE-2025-1002",
        "product_status": {"known_affected": ["MYSQL-97"]},
        "scores": [{"products":["MYSQL-97"],"cvss_v3":{"baseScore":8.2,"baseSeverity":"HIGH","version":"3.1","vectorString":"fixture-2"}}]
    }, {
        "cve": "CVE-2026-1005",
        "product_status": {"known_affected": ["MYSQL-84", "MYSQL-97"]},
        "threats": [{"category":"impact","details":"Critical","group_ids":["MYSQL-GROUP"]}]
    }, {
        "ids":[{"system_name":"Oracle Bug ID of MySQL Server","text":"12345"}],
        "product_status": {"known_affected": ["MYSQL-97"]},
        "scores": [{"products":["MYSQL-97"],"cvss_v3":{"baseScore":9.8,"baseSeverity":"CRITICAL","version":"3.1"}}]
    }]
}
'@ | ConvertFrom-Json
    $document.document.tracking.id = $Id
    $document.document.tracking.current_release_date = $Current
    return $document
}

Assert-OracleTest ([bool](Get-Command Get-OracleMySqlCandidates -ErrorAction SilentlyContinue)) 'Missing Get-OracleMySqlCandidates for RSS and CSAF collection.'

$since = [DateTimeOffset]'2026-11-17T20:00:00Z'
$until = [DateTimeOffset]'2026-11-18T20:00:00Z'
$url = 'https://www.oracle.com/docs/tech/security-alerts/cpu-test.json'
$url2 = 'https://www.oracle.com/a/tech/docs/security-alerts/cpu-test-2.json'
$rss = @'
<rss version="2.0"><channel><title>Oracle CSAF</title>
<item><title>Old listing revised later</title><pubDate>Tue, 20 Oct 2026 20:00:00 GMT</pubDate>
<link>https://www.oracle.com/docs/tech/security-alerts/cpu-test.json</link></item>
<item><title>Duplicate alias</title><link>https://www.oracle.com/a/tech/docs/security-alerts/cpu-test.json#copy</link></item>
<item><title>Second advisory</title><link>https://www.oracle.com/security-alerts/cpu-test-2.html</link>
<enclosure url="https://www.oracle.com/a/tech/docs/security-alerts/cpu-test-2.json" length="0" type="application/json"/></item>
</channel></rss>
'@
$fetchText = {
    param($requested)
    if ($requested -ne 'https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml') {
        throw 'Oracle discovery must request the officially published CSAF RSS URL.'
    }
    $rss
}.GetNewClosure()
$requestedDocuments = [System.Collections.Generic.List[string]]::new()
$first = New-OracleTestDocument
$second = New-OracleTestDocument -Id 'cpu-test-2' -Current '2026-11-18T20:00:00Z'
$second.vulnerabilities = @($second.vulnerabilities[1], $second.vulnerabilities[4])
$second.vulnerabilities[0].release_date = '2026-11-18T01:00:00Z'
$fetchJson = {
    param($requested)
    $requestedDocuments.Add($requested)
    switch ($requested) {
        $url { $first }
        $url2 { $second }
        default { throw "Unexpected Oracle document request '$requested'." }
    }
}.GetNewClosure()

$result = Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchText -FetchJson $fetchJson
Assert-OracleTest ($result.Source -eq 'OracleMySQL' -and $result.Mode -eq 'Delta') 'Oracle adapter must publish OracleMySQL delta results.'
Assert-OracleTest ($requestedDocuments.Count -eq 2) 'Duplicate RSS document references must be fetched only once, including Oracle URL aliases.'
$cves = @($result.Items | ForEach-Object { $_.CveIds } | Sort-Object)
Assert-OracleTest (($cves -join ',') -eq 'CVE-2025-1002,CVE-2025-1002,CVE-2026-1003,CVE-2026-1005') 'Only MySQL-qualified records should be returned, with one CVE record per distinct advisory.'
$changed = @($result.Items | Where-Object { $_.CveIds -contains 'CVE-2025-1002' } | Sort-Object UpdatedAt)
Assert-OracleTest ($changed.Count -eq 2 -and $changed[0].RecordId -ne $changed[1].RecordId) 'Different Oracle advisory IDs must preserve distinct records for the same CVE.'
Assert-OracleTest ([DateTimeOffset]$changed[0].PublishedAt -eq [DateTimeOffset]'2025-04-10T08:00:00Z') 'An explicit CVE release date must survive a later advisory revision.'
Assert-OracleTest ([DateTimeOffset]$changed[0].UpdatedAt -eq $since) 'An older CVE in an updated advisory must use the current advisory date at the inclusive lower bound.'
Assert-OracleTest ([DateTimeOffset]$changed[1].PublishedAt -eq [DateTimeOffset]'2026-11-18T01:00:00Z') 'A duplicate CVE row without a release date must not override an explicit release date.'
Assert-OracleTest ([DateTimeOffset]$changed[1].UpdatedAt -eq $until) 'The inclusive upper date bound must retain a document updated at Until.'
Assert-OracleTest ((@($changed[0].CvssScores.Score | Sort-Object) -join ',') -eq '8.2,9') 'An exact 9.0 MySQL CVSS must qualify. Same-document MySQL scores must be preserved without attaching the Java score.'
Assert-OracleTest ($changed[0].MatchReasons -contains 'CvssAtLeast9' -and $changed[0].MatchReasons -notcontains 'PublishedCritical') 'Java CVSS severity and mixed document aggregate severity must not determine the MySQL match reason.'
$affected = @($changed[0].ContentFingerprintData.AffectedProducts | Where-Object { $_.ProductId -eq 'MYSQL-84' })
Assert-OracleTest ($affected.Count -eq 1 -and $affected[0].VersionRange -eq '>=8.4.0|<=8.4.13') 'Preserve the published MySQL version range in comparison evidence.'
$scoreMappings = @($changed[0].ContentFingerprintData.ScoreProducts | Sort-Object Score)
Assert-OracleTest ($scoreMappings.Count -eq 2 -and ($scoreMappings[0].ProductIds -join ',') -eq 'MYSQL-97' -and ($scoreMappings[1].ProductIds -join ',') -eq 'MYSQL-84') 'Preserve each MySQL score-to-product mapping separately.'
$remediations = @($changed[0].ContentFingerprintData.Remediations)
Assert-OracleTest ($remediations.Count -eq 1 -and $remediations[0].Url -eq 'https://support.oracle.com/fix' -and ($remediations[0].ProductIds -join ',') -eq 'MYSQL-84') 'Retain the vendor remediation and its MySQL scope without adding the Java-only fix.'
Assert-OracleTest ($remediations[0].RestartRequired.Category -eq 'service' -and $remediations[0].RestartRequired.Details -eq 'Restart the MySQL service.') 'Changes to the vendor restart requirement must be part of remediation evidence.'
foreach ($explicitId in @('CVE-2026-1003', 'CVE-2026-1005')) {
    $explicit = @($result.Items | Where-Object { $_.CveIds -contains $explicitId })
    Assert-OracleTest ($explicit.Count -eq 1 -and $explicit[0].MatchReasons -contains 'PublishedCritical') 'Explicit Critical for a MySQL score or a MySQL vulnerability group must qualify below the CVSS threshold.'
}
$advisory = @($result.Items | Where-Object RecordType -eq 'Advisory')
Assert-OracleTest ($advisory.Count -eq 1 -and @($advisory[0].CveIds).Count -eq 0 -and $advisory[0].RecordId) 'A MySQL vulnerability with a vendor ID and no CVE must retain an advisory key.'
$outOfWindow = Get-OracleMySqlCandidates -Since $since.AddSeconds(1) -Until $until.AddSeconds(-1) -FetchText $fetchText -FetchJson $fetchJson
Assert-OracleTest ($outOfWindow.Items.Count -eq 0) 'Documents outside both time bounds must contribute no candidates.'

Assert-OracleFailure { Get-OracleMySqlCandidates -Since $since -Until $until -FetchText { '<rss><channel>' } -FetchJson $fetchJson } 'RSS'
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $since -Until $until -FetchText { '<rss version="2.0"><channel><title>Empty</title></channel></rss>' } -FetchJson $fetchJson } 'RSS'
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchText -FetchJson { @{ unexpected = $true } } } 'CSAF'
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchText -FetchJson { throw 'Unavailable for test.' } } 'Unavailable for test'
# In the next document revision Oracle lowers the old CVE's score and drops the Critical label.
$revised = New-OracleTestDocument
$revised.vulnerabilities = @($revised.vulnerabilities[1], $revised.vulnerabilities[3])
$revised.vulnerabilities[0].scores[0].cvss_v3.baseScore = 9.8
$revised.vulnerabilities[0].scores[0].cvss_v3.baseSeverity = 'CRITICAL'
$revisionFeed = '<rss version="2.0"><channel><item><link>https://www.oracle.com/docs/tech/security-alerts/cpu-test.json</link></item></channel></rss>'
$fetchRevisionFeed = { $revisionFeed }.GetNewClosure()
$fetchRevised = { $revised }.GetNewClosure()
$baseline = Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchRevisionFeed -FetchJson $fetchRevised
Assert-OracleTest ($baseline.Items.Count -eq 1 -and $baseline.Items[0].CvssScores[0].Score -eq 9.8 -and $baseline.Items[0].Severity -eq 'CRITICAL') 'The earlier Oracle revision must qualify the tracked CVE.'
$revised.document.tracking.current_release_date = '2026-11-20T20:00:00Z'
$revised.vulnerabilities[0].scores[0].cvss_v3.baseScore = 8.8
$revised.vulnerabilities[0].scores[0].cvss_v3.baseSeverity = 'HIGH'
$trackedIds = @($baseline.Items[0].RecordId, 'cpu-test/CVE-2026-1003', 'cpu-test-2/CVE-2026-1004')
$revision = Get-OracleMySqlCandidates -Since $until -Until $until.AddDays(3) -FetchText $fetchRevisionFeed -FetchJson $fetchRevised -TrackedRecordIds $trackedIds
Assert-OracleTest ($revision.Items.Count -eq 1 -and $revision.Items[0].RecordId -eq 'cpu-test/CVE-2025-1002') 'A tracked Oracle record must retain its score downgrade. A new low score or an absent record must not appear as an update.'
Assert-OracleTest ($revision.Items[0].CvssScores.Count -eq 1 -and $revision.Items[0].CvssScores[0].Score -eq 8.8 -and $revision.Items[0].MatchReasons.Count -eq 0) 'A tracked downgrade retains the newly published MySQL score without carrying forward its previous Critical qualification.'
Assert-OracleTest (($revision.MissingRecordIds -join ',') -ceq 'cpu-test/CVE-2026-1003') 'Only tracked identities absent from the fully revised advisory are reported missing.'
$staleRevision = Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchRevisionFeed -FetchJson $fetchRevised -TrackedRecordIds $trackedIds
Assert-OracleTest ($staleRevision.Items.Count -eq 0) 'Tracked record IDs must not override the advisory revision date bounds.'
Assert-OracleTest ($staleRevision.MissingRecordIds.Count -eq 0) 'Neither stale advisories nor advisories omitted from RSS prove that a member was removed.'
$conflict = New-OracleTestDocument -Id 'cpu-test' -Current '2026-11-20T20:00:00Z'
$conflict.vulnerabilities = @($conflict.vulnerabilities[2])
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $until -Until $until.AddDays(3) -FetchText $fetchText -FetchJson { param($requested) if ($requested -eq $url) { $revised } else { $conflict } } -TrackedRecordIds $trackedIds } 'Duplicate Oracle CSAF document'

$revised.vulnerabilities[0].product_status = [pscustomobject]@{ known_not_affected = @('MYSQL-84') }
$revised.vulnerabilities[0].scores = @($revised.vulnerabilities[0].scores[1])
$nonAffected = Get-OracleMySqlCandidates -Since $until -Until $until.AddDays(3) -FetchText $fetchRevisionFeed -FetchJson $fetchRevised -TrackedRecordIds $trackedIds
Assert-OracleTest ($nonAffected.Items.Count -eq 1 -and ($nonAffected.Items[0].ContentFingerprintData.ProductStatus.known_not_affected -join ',') -eq 'MYSQL-84') 'Preserve an explicit Oracle change to a tracked MySQL product status even when the document contains no MySQL score.'

# A later revision corrects the affected product from MySQL to Java. Oracle still
# lists the vulnerability, so the tracked MySQL record must report the correction.
function New-OracleProductCorrection {
    param([string]$Current, [string]$Product, [double]$Score)
    $document = New-OracleTestDocument -Current $Current
    $document.vulnerabilities = @($document.vulnerabilities[1])
    $document.vulnerabilities[0].product_status = [pscustomobject]@{ known_affected = @($Product) }
    $document.vulnerabilities[0].scores = @([pscustomobject]@{ products = @($Product); cvss_v3 = [pscustomobject]@{ baseScore = $Score; baseSeverity = 'CRITICAL'; version = '3.1' } })
    return $document
}
$correction = @{ Document = (New-OracleProductCorrection '2026-11-20T20:00:00Z' 'JAVA' 9.7) }
$fetchCorrection = { $correction.Document }.GetNewClosure()
$corrected = Get-OracleMySqlCandidates -Since $until -Until $until.AddDays(3) -FetchText $fetchRevisionFeed -FetchJson $fetchCorrection -TrackedRecordIds $trackedIds
Assert-OracleTest ($corrected.Items.Count -eq 1 -and $corrected.Items[0].RecordId -eq 'cpu-test/CVE-2025-1002') 'A tracked record whose vulnerability no longer lists MySQL must be returned.'
$correctedItem = $corrected.Items[0]
Assert-OracleTest (@($correctedItem.Products).Count -eq 0 -and @($correctedItem.CvssScores).Count -eq 0 -and @($correctedItem.MatchReasons).Count -eq 0 -and $correctedItem.Severity -eq '') 'The correction must carry no MySQL product, score or Critical rating, and must not inherit the Java score.'
$untrackedCorrection = Get-OracleMySqlCandidates -Since $until -Until $until.AddDays(3) -FetchText $fetchRevisionFeed -FetchJson $fetchCorrection -TrackedRecordIds @()
Assert-OracleTest ($untrackedCorrection.Items.Count -eq 0) 'A vulnerability outside MySQL that was never tracked stays out.'

# The same correction through the collector reopens the review and replaces the
# stored MySQL CVSS 9.7 evidence, keeping the human note.
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'src/Core.ps1')
$ledger = Join-Path ([IO.Path]::GetTempPath()) ('cw-oracle-' + [guid]::NewGuid().ToString('N'))
try {
    $correction.Document = New-OracleProductCorrection '2026-11-17T13:00:00-07:00' 'MYSQL-84' 9.7
    # Plain script blocks, like Collect-Critical.ps1, so they resolve the dot-sourced adapter.
    $oracleSources = [ordered]@{ OracleMySQL = { param($Since, $Until, $TrackedRecordIds) Get-OracleMySqlCandidates -Since $Since -Until $Until -FetchText $fetchRevisionFeed -FetchJson $fetchCorrection -TrackedRecordIds $TrackedRecordIds } }
    $firstRun = Invoke-CriticalWatch -OutputDirectory $ledger -SourceFetchers $oracleSources -NowUtc ([DateTimeOffset]'2026-11-18T00:00:00Z')
    Assert-OracleTest ($firstRun.ExitCode -eq 0 -and $firstRun.CandidateCount -eq 1) ('The MySQL 9.7 record must be collected first. ' + ($firstRun.Sources | Out-String))
    Set-CWReview -Directory $ledger -Id 'CVE-2025-1002' -Status '確認済み' -Note 'MySQL 8.4 is not used' | Out-Null
    $correction.Document = New-OracleProductCorrection '2026-11-20T20:00:00Z' 'JAVA' 9.7
    $secondRun = Invoke-CriticalWatch -OutputDirectory $ledger -SourceFetchers $oracleSources -NowUtc ([DateTimeOffset]'2026-11-21T00:00:00Z')
    Assert-OracleTest ($secondRun.ExitCode -eq 0 -and $secondRun.CandidateCount -eq 1 -and $secondRun.ReviewRequiredChanges -eq 1) ('The product correction must be an update that needs review. ' + ($secondRun.Sources | Out-String))
    $row = @((Get-Content -Encoding UTF8 -Raw -LiteralPath (Join-Path $ledger 'review-all.json') | ConvertFrom-Json).Items | Where-Object Id -eq 'CVE-2025-1002')[0]
    Assert-OracleTest ($row.WorkStatus -eq '再確認必要' -and $row.Note -eq 'MySQL 8.4 is not used' -and -not $row.MeetsThreshold -and $null -eq $row.MaxCvss -and @($row.Products).Count -eq 0) ('The ledger must stop showing MySQL CVSS 9.7 and reopen the review with the note. ' + ($row | Select-Object WorkStatus, Note, MeetsThreshold, MaxCvss, Products | ConvertTo-Json -Compress))
    Assert-OracleTest (@($row.ChangeReasons) -contains 'NoLongerMeetsThreshold' -and @($row.ChangeReasons) -contains 'AffectedProductsChanged') ('The change must say why. ' + (@($row.ChangeReasons) -join ','))
}
finally {
    if (Test-Path -LiteralPath $ledger) { Remove-Item -LiteralPath $ledger -Recurse -Force }
}

# Oracle published CPUOct2025 with current_release_date one day before
# initial_release_date. That must not fail the whole source.
$invertedRss = '<rss version="2.0"><channel><item><link>https://www.oracle.com/docs/tech/security-alerts/cpu-inverted.json</link></item></channel></rss>'
$inverted = New-OracleTestDocument -Id 'cpu-inverted' -Current '2026-10-19T20:00:00Z'
$fetchInvertedRss = { $invertedRss }.GetNewClosure()
$fetchInverted = { param($requested) $inverted }.GetNewClosure()
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchInvertedRss -FetchJson $fetchInverted } 'precedes'
$knownRss = $invertedRss.Replace('cpu-inverted.json','cpuoct2025csaf.json')
$known = New-OracleTestDocument -Id 'CPUOct2025csaf' -Current '2025-10-20T20:00:00Z'
$known.document.tracking.initial_release_date = '2025-10-21T20:00:00Z'
$known.document.tracking.revision_history = @(@{date='2025-10-20T20:00:00Z';number='1';summary='Initial release.'})
$outside = Get-OracleMySqlCandidates -Since $since -Until $until -FetchText { $knownRss } -FetchJson { $known }
Assert-OracleTest ($outside.Items.Count -eq 0 -and @($outside.Warnings | Where-Object { $_ -like '*CPUOct2025csaf*outside*' }).Count -eq 1) 'Only the confirmed historical document can be skipped when every recorded date is outside the window.'
Assert-OracleFailure { Get-OracleMySqlCandidates -Since ([DateTimeOffset]'2025-10-21T00:00:00Z') -Until ([DateTimeOffset]'2025-10-21T21:00:00Z') -FetchText { $knownRss } -FetchJson { $known } } 'precedes'
$known.document.tracking.revision_history = @(@{date='2026-11-17T20:00:00Z'})
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $since -Until $until -FetchText { $knownRss } -FetchJson { $known } } 'precedes'

$modern = New-OracleTestDocument
$modern.document.csaf_version = '2.1'
$modern.vulnerabilities = @(
    @{ cve='CVE-2026-61001'; metrics=@(@{products=@('MYSQL-84');content=@{cvss_v4=@{version='4.0';baseScore=9.4}}}) }
    @{ cve='CVE-2026-61002'; metrics=@(@{products=@('MYSQL-97');content=@{qualitative_severity_rating='critical'}}) }
    @{ cve='CVE-2026-61003'; metrics=@(@{products=@('MYSQL-84');content=@{epss=@{probability='0.98'}}},@{products=@('JAVA');content=@{qualitative_severity_rating='critical'}}) }
)
$modernResult = Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchRevisionFeed -FetchJson { $modern }
Assert-OracleTest (($modernResult.Items.RecordId -join ',') -ceq 'cpu-test/CVE-2026-61001,cpu-test/CVE-2026-61002') 'CSAF 2.1 must evaluate product-scoped metrics, including an explicit qualitative Critical.'
Assert-OracleTest ($modernResult.Items[0].CvssScores[0].Score -eq 9.4 -and $modernResult.Items[1].CvssScores.Count -eq 0) 'Only a published MySQL CVSS metric supplies a numeric score.'
$relDoc = New-OracleProductCorrection '2026-11-20T20:00:00Z' 'DEPLOYMENT' 9.7
$relationships = @(
    @{category='installed_on';product_reference='BUILD';relates_to_product_reference='JAVA';full_product_name=@{product_id='DEPLOYMENT';name='Deployment'}}
    @{category='installed_with';product_reference='MYSQL-84';relates_to_product_reference='JAVA';full_product_name=@{product_id='BUILD';name='Build'}}
)
$relDoc.product_tree | Add-Member -NotePropertyName relationships -NotePropertyValue $relationships
$relResult = Get-OracleMySqlCandidates -Since $until -Until $until.AddDays(3) -FetchText $fetchRevisionFeed -FetchJson { $relDoc } -TrackedRecordIds $trackedIds
Assert-OracleTest ($relResult.Items.Count -eq 1 -and $relResult.Items[0].CvssScores.Count -eq 1 -and $relResult.Items[0].CvssScores[0].Score -eq 9.7) 'A valid forward reference to a MySQL product relationship must retain the deployment score.'
$relationships[1].product_reference = 'DEPLOYMENT'
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $until -Until $until.AddDays(3) -FetchText $fetchRevisionFeed -FetchJson { $relDoc } -TrackedRecordIds $trackedIds } 'product relationship'
$malformed = New-OracleTestDocument
$malformed.vulnerabilities = [pscustomobject]@{ error = 'temporary' }
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchRevisionFeed -FetchJson { $malformed } } 'vulnerability records'
$malformed.vulnerabilities = @([pscustomobject]@{})
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchRevisionFeed -FetchJson { $malformed } } 'vulnerability record'
$malformed.vulnerabilities = @()
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchRevisionFeed -FetchJson { $malformed } -TrackedRecordIds $trackedIds } 'vulnerability records'
$first.product_tree = $null
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchText -FetchJson $fetchJson } 'product_tree'
$blockedRss = '<rss version="2.0"><channel><item><link>https://www.oracle.com.invalid/suspicious.json</link></item></channel></rss>'
$fetchBlockedRss = { $blockedRss }.GetNewClosure()
Assert-OracleFailure { Get-OracleMySqlCandidates -Since $since -Until $until -FetchText $fetchBlockedRss -FetchJson { throw 'Unexpected fetch' } } 'Oracle HTTPS'

Write-Host 'PASS: Oracle MySQL RSS discovery, scoped CSAF scores, dates, evidence, product corrections and failures'
