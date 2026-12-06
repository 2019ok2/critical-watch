function Get-OracleValue {
    param($Object, [string]$Name)

    if ($null -eq $Object) { return }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
}

function ConvertTo-OracleDate {
    param($Value, [string]$Field)

    if ($Value -is [DateTimeOffset]) { return $Value.ToUniversalTime() }
    if ($Value -is [DateTime]) {
        if ($Value.Kind -eq [DateTimeKind]::Unspecified) {
            $Value = [DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc)
        }
        return ([DateTimeOffset]$Value).ToUniversalTime()
    }

    $date = [DateTimeOffset]::MinValue
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if (-not [DateTimeOffset]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$date)) {
        throw "Oracle CSAF has an invalid $Field."
    }
    return $date
}

function Get-OracleCsafLinks {
    param([string]$XmlText, [uri]$FeedUrl)

    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $stream = [System.IO.StringReader]::new($XmlText)
    $reader = [System.Xml.XmlReader]::Create($stream, $settings)
    try {
        $xml = [System.Xml.XmlDocument]::new()
        $xml.XmlResolver = $null
        $xml.Load($reader)
    }
    catch {
        throw "Oracle CSAF RSS returned invalid XML. $($_.Exception.Message)"
    }
    finally {
        $reader.Dispose()
        $stream.Dispose()
    }

    $items = $xml.SelectNodes('/*[local-name() = "rss"]/*[local-name() = "channel"]/*[local-name() = "item"]')
    if ($items.Count -eq 0) { throw 'Oracle CSAF RSS did not contain any advisory items.' }

    $links = [ordered]@{}
    foreach ($item in $items) {
        $references = $item.SelectNodes('*[local-name() = "link"]/text() | *[local-name() = "link"]/@href | *[local-name() = "enclosure"]/@url | *[local-name() = "guid" and not(@isPermaLink = "false")]/text()')
        $found = $false
        foreach ($reference in $references) {
            $value = $reference.Value.Trim()
            if ($value -notmatch '\.json(?:[?#].*)?$') { continue }
            $uri = $null
            if (-not [uri]::TryCreate($FeedUrl, $value, [ref]$uri) -or $uri.Scheme -ne 'https' -or
                $uri.Host -notin @('www.oracle.com', 'oracle.com') -or $uri.Port -ne 443 -or $uri.UserInfo) {
                throw "Oracle CSAF RSS contains a JSON reference outside Oracle HTTPS. $value"
            }

            $found = $true
            # Oracle publishes the same resource below both these paths.
            $path = $uri.AbsolutePath -replace '^/a/tech/docs/security-alerts/', '/docs/tech/security-alerts/'
            $canonical = 'https://www.oracle.com' + $path
            if (-not $links.Contains($canonical)) {
                $links[$canonical] = [pscustomobject]@{
                    RequestUrl = $uri.GetLeftPart([UriPartial]::Query)
                    CanonicalUrl = $canonical
                }
            }
        }
        if (-not $found) { throw 'Oracle CSAF RSS contains an advisory item without a JSON reference.' }
    }
    return $links.Values
}

function Add-OracleProduct {
    param($Product, [hashtable]$Index, [bool]$MySqlScope, [string]$Version, [string]$VersionRange)

    $id = [string](Get-OracleValue $Product 'product_id')
    $name = [string](Get-OracleValue $Product 'name')
    if (-not $id -or -not $name) { throw 'Oracle CSAF contains a product without a name or product_id.' }
    $cpe = [string](Get-OracleValue (Get-OracleValue $Product 'product_identification_helper') 'cpe')
    $isMySql = $MySqlScope -or $name -match '^(?:Oracle )?MySQL(?:\s|$)' -or
        $cpe -match '^cpe:(?:2\.3:a:|/a:)(?:oracle|mysql):mysql(?:_[^:]+)?:'
    if ($Index.ContainsKey($id) -and $Index[$id].IsMySql -ne $isMySql) {
        throw "Oracle CSAF product_id '$id' has conflicting MySQL attribution."
    }

    $Index[$id] = [pscustomobject]@{
        ProductId = $id
        Name = $name
        Version = $Version
        VersionRange = $VersionRange
        Cpe = $cpe
        IsMySql = $isMySql
    }
}

function Add-OracleProductBranches {
    param($Branches, [hashtable]$Index, [bool]$MySqlScope = $false)

    foreach ($branch in $Branches) {
        $name = [string](Get-OracleValue $branch 'name')
        $category = [string](Get-OracleValue $branch 'category')
        $scope = $MySqlScope -or ($category -in @('product_family','product_name') -and $name -match '^(?:Oracle )?MySQL(?:\s|$)')
        $product = Get-OracleValue $branch 'product'
        if ($null -ne $product) {
            $version = if ($category -eq 'product_version') { $name }
            $range = if ($category -eq 'product_version_range') { $name }
            Add-OracleProduct -Product $product -Index $Index -MySqlScope $scope -Version $version -VersionRange $range
        }
        Add-OracleProductBranches -Branches @(Get-OracleValue $branch 'branches') -Index $Index -MySqlScope $scope
    }
}

function Get-OracleProductIndex {
    param($Tree)

    $index = @{}
    Add-OracleProductBranches -Branches @(Get-OracleValue $Tree 'branches') -Index $index
    foreach ($product in (Get-OracleValue $Tree 'full_product_names')) {
        Add-OracleProduct -Product $product -Index $index
    }
    # A relationship may refer to a product defined by a later relationship.
    # Resolve both endpoints before assigning the source product's MySQL scope.
    $pending = @(Get-OracleValue $Tree 'relationships' | Where-Object { $null -ne $_ })
    while ($pending.Count -gt 0) {
        $unresolved = @(foreach ($relationship in $pending) {
            $productId = [string](Get-OracleValue $relationship 'product_reference')
            $relatedId = [string](Get-OracleValue $relationship 'relates_to_product_reference')
            if (-not $index.ContainsKey($productId) -or -not $index.ContainsKey($relatedId)) {
                $relationship
                continue
            }
            Add-OracleProduct -Product (Get-OracleValue $relationship 'full_product_name') -Index $index `
                -MySqlScope $index[$productId].IsMySql
        })
        if ($unresolved.Count -eq $pending.Count) { throw 'Oracle CSAF contains a missing or circular product relationship.' }
        $pending = $unresolved
    }
    if ($index.Count -eq 0) { throw 'Oracle CSAF did not contain a usable product_tree.' }
    return $index
}

function Get-OracleScopedProductIds {
    param($ProductIds, [hashtable]$Index)

    foreach ($id in $ProductIds) {
        if (-not $Index.ContainsKey([string]$id)) {
            throw "Oracle CSAF references unknown product_id '$id'."
        }
        if ($Index[[string]$id].IsMySql) { [string]$id }
    }
}

function Get-OracleContextProductIds {
    param($Entry, [hashtable]$Groups)

    Get-OracleValue $Entry 'product_ids'
    foreach ($groupId in (Get-OracleValue $Entry 'group_ids')) {
        if (-not $Groups.ContainsKey([string]$groupId)) {
            throw "Oracle CSAF references unknown product group '$groupId'."
        }
        $Groups[[string]$groupId]
    }
}

function Get-OracleOrdinalUnique {
    param([string[]]$Values)

    # Ordinal order is the same on Windows PowerShell 5.1 and PowerShell 7, so
    # identities and titles joined from these values do not change by engine.
    $unique = [System.Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    foreach ($value in $Values) { if ($value) { [void]$unique.Add($value) } }
    return [string[]]@($unique)
}

function Get-OracleUniqueEvidence {
    param($Values)

    $byJson = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($value in $Values) {
        if ($null -eq $value) { continue }
        $key = ConvertTo-Json -InputObject $value -Depth 30 -Compress
        $byJson[$key] = $value
    }
    foreach ($key in ($byJson.Keys | Sort-Object -CaseSensitive)) { $byJson[$key] }
}

function ConvertTo-OracleMySqlEvidence {
    param($Vulnerability, [hashtable]$Index, [hashtable]$Groups)

    $cve = [string](Get-OracleValue $Vulnerability 'cve')
    if ($cve -and $cve -notmatch '^CVE-\d{4}-\d{4,}$') { throw "Oracle CSAF contains invalid CVE ID '$cve'." }
    $vendorIds = @(
        foreach ($vendorId in (Get-OracleValue $Vulnerability 'ids')) {
            $system = Get-OracleValue $vendorId 'system_name'
            $text = Get-OracleValue $vendorId 'text'
            if (-not $system -or -not $text) { throw 'Oracle CSAF contains an incomplete vendor vulnerability ID.' }
            '{0}: {1}' -f $system, $text
        }
    )
    $identity = if ($cve) { $cve.ToUpperInvariant() }
        elseif ($vendorIds.Count -gt 0) { 'Advisory/' + ((Get-OracleOrdinalUnique $vendorIds) -join ' | ') }
        else { 'Advisory' }

    $statuses = Get-OracleValue $Vulnerability 'product_status'
    $productStatus = [ordered]@{}
    foreach ($status in @('known_affected','first_affected','last_affected','known_not_affected','fixed','first_fixed','recommended','under_investigation')) {
        $ids = @(Get-OracleScopedProductIds -ProductIds @(Get-OracleValue $statuses $status) -Index $Index | Sort-Object -Unique)
        if ($ids.Count -gt 0) { $productStatus[$status] = $ids }
    }
    $excluded = @(
        foreach ($status in @('known_not_affected','fixed','first_fixed','recommended')) {
            $productStatus[$status]
        }
    )
    $affectedIds = @(
        foreach ($status in @('known_affected','first_affected','last_affected')) {
            $productStatus[$status]
        }
    )

    $versionByField = [ordered]@{ cvss_v2 = '2.0'; cvss_v3 = '3'; cvss_v4 = '4.0' }
    $criticalMetricIds = [Collections.Generic.List[string]]::new()
    # CSAF 2.0 places CVSS directly on each scores entry. In 2.1 metrics wrap
    # their content and may provide a product-specific qualitative rating alone.
    $scoreEntries = @(
        foreach ($entry in (Get-OracleValue $Vulnerability 'scores')) {
            @{ Products = @(Get-OracleValue $entry 'products'); Content = $entry; IsMetric = $false }
        }
        foreach ($entry in (Get-OracleValue $Vulnerability 'metrics')) {
            @{ Products = @(Get-OracleValue $entry 'products'); Content = Get-OracleValue $entry 'content'; IsMetric = $true }
        }
    )
    $scores = @(
        foreach ($entry in $scoreEntries) {
            $ids = $entry.Products
            if ($ids.Count -eq 0) { throw 'Oracle CSAF contains a score without product IDs.' }
            $scoped = @(Get-OracleScopedProductIds -ProductIds $ids -Index $Index | Where-Object { $_ -notin $excluded } | Sort-Object -Unique)
            if ($scoped.Count -eq 0) { continue }

            $foundCvss = $false
            foreach ($field in $versionByField.Keys) {
                $cvss = Get-OracleValue $entry.Content $field
                if ($null -eq $cvss) { continue }
                $foundCvss = $true
                $scoreValue = Get-OracleValue $cvss 'baseScore'
                $score = 0.0
                $scoreText = [Convert]::ToString($scoreValue, [Globalization.CultureInfo]::InvariantCulture)
                if (-not [double]::TryParse($scoreText, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$score) -or
                    [double]::IsNaN($score) -or $score -lt 0 -or $score -gt 10) {
                    throw 'Oracle CSAF contains an invalid MySQL CVSS base score.'
                }
                $version = [string](Get-OracleValue $cvss 'version')
                if (-not $version) { $version = $versionByField[$field] }
                [pscustomobject]@{
                    Version = $version
                    Source = 'OracleMySQL'
                    Score = $score
                    Severity = ((Get-OracleValue $cvss 'baseSeverity') -join '').Trim().ToUpperInvariant()
                    Vector = [string](Get-OracleValue $cvss 'vectorString')
                    ProductIds = $scoped
                }
            }
            $rating = Get-OracleValue $entry.Content 'qualitative_severity_rating'
            if ($rating -eq 'critical') { foreach ($id in $scoped) { $criticalMetricIds.Add($id) } }
            if (-not $foundCvss) {
                if ($entry.IsMetric -and ($rating -in @('critical','high','medium','low','none') -or
                    (Get-OracleValue $entry.Content 'epss') -or (Get-OracleValue $entry.Content 'ssvc_v2') -or (Get-OracleValue $entry.Content 'x_extensions'))) { continue }
                throw 'Oracle CSAF contains an unsupported MySQL CVSS score or metric.'
            }
        }
    )

    $criticalProducts = @(
        $criticalMetricIds
        foreach ($threat in (Get-OracleValue $Vulnerability 'threats')) {
            if ((Get-OracleValue $threat 'category') -ne 'impact' -or ((Get-OracleValue $threat 'details') -join '').Trim() -ne 'Critical') { continue }
            $ids = @(Get-OracleContextProductIds -Entry $threat -Groups $Groups)
            if ($ids.Count -eq 0) {
                # An unscoped vulnerability threat applies to the vulnerability, including its affected MySQL products.
                $ids = @($affectedIds | Where-Object { $_ })
            }
            Get-OracleScopedProductIds -ProductIds $ids -Index $Index | Where-Object { $_ -notin $excluded }
        }
    )
    $affected = @(
        $ids = @($affectedIds; $scores | ForEach-Object { $_.ProductIds }; $criticalProducts)
        foreach ($id in ($ids | Where-Object { $_ } | Sort-Object -Unique)) {
            $product = $Index[$id]
            [pscustomobject]@{ ProductId = $id; Name = $product.Name; Version = $product.Version; VersionRange = $product.VersionRange; Cpe = $product.Cpe }
        }
    )
    $released = Get-OracleValue $Vulnerability 'release_date'
    if ($affected.Count -eq 0 -and $productStatus.Count -eq 0) {
        # Oracle lists this vulnerability, but not for MySQL. Keep its identity so
        # that a record tracked as MySQL can follow Oracle's product correction.
        # Dates of other products' entries were never validated, so a bad one
        # only leaves the date empty here.
        $published = $null
        if ($null -ne $released) {
            try { $published = ConvertTo-OracleDate $released 'vulnerability release_date' } catch { $published = $null }
        }
        return [pscustomobject]@{
            Identity = $identity
            Cve = if ($cve) { $cve.ToUpperInvariant() } else { '' }
            Title = [string](Get-OracleValue $Vulnerability 'title')
            PublishedAt = $published
            MySqlScope = $false
            AffectedProducts = @()
            ProductStatus = [ordered]@{}
            ScoreProducts = @()
            Remediations = @()
            CriticalProducts = @()
            Notes = @(Get-OracleValue $Vulnerability 'notes')
            References = @(Get-OracleValue $Vulnerability 'references')
            VendorIds = $vendorIds
        }
    }

    $remediations = @(
        foreach ($remediation in (Get-OracleValue $Vulnerability 'remediations')) {
            $ids = @(Get-OracleContextProductIds -Entry $remediation -Groups $Groups)
            $scoped = @(Get-OracleScopedProductIds -ProductIds $ids -Index $Index | Sort-Object -Unique)
            if ($ids.Count -gt 0 -and $scoped.Count -eq 0) { continue }
            [pscustomobject]@{
                Category = [string](Get-OracleValue $remediation 'category')
                Details = [string](Get-OracleValue $remediation 'details')
                ProductIds = $scoped
                Url = [string](Get-OracleValue $remediation 'url')
                Entitlements = @(Get-OracleValue $remediation 'entitlements' | Sort-Object -Unique)
                RestartRequired = Get-OracleValue $remediation 'restart_required'
            }
        }
    )
    $published = if ($null -ne $released) { ConvertTo-OracleDate $released 'vulnerability release_date' }
    return [pscustomobject]@{
        Identity = $identity
        Cve = if ($cve) { $cve.ToUpperInvariant() } else { '' }
        Title = [string](Get-OracleValue $Vulnerability 'title')
        PublishedAt = $published
        MySqlScope = $true
        AffectedProducts = $affected
        ProductStatus = $productStatus
        ScoreProducts = $scores
        Remediations = $remediations
        CriticalProducts = $criticalProducts
        Notes = @(Get-OracleValue $Vulnerability 'notes')
        References = @(Get-OracleValue $Vulnerability 'references')
        VendorIds = $vendorIds
    }
}

function ConvertTo-OracleMySqlCandidates {
    param($Csaf, [string]$Url, [DateTimeOffset]$Since, [DateTimeOffset]$Until, [string[]]$TrackedRecordIds,
        [Collections.Generic.List[string]]$Warnings, [Collections.Generic.HashSet[string]]$DocumentIds,
        [Collections.Generic.List[string]]$MissingRecordIds)

    $document = Get-OracleValue $Csaf 'document'
    $tracking = Get-OracleValue $document 'tracking'
    $documentId = [string](Get-OracleValue $tracking 'id')
    $title = [string](Get-OracleValue $document 'title')
    if (-not $documentId -or -not $title -or (Get-OracleValue $document 'csaf_version') -notin @('2.0','2.1')) {
        throw 'Oracle CSAF document metadata is missing or invalid.'
    }
    if (-not $DocumentIds.Add($documentId)) { throw "Duplicate Oracle CSAF document ID '$documentId' across RSS resources." }
    $published = ConvertTo-OracleDate (Get-OracleValue $tracking 'initial_release_date') 'initial_release_date'
    $updated = ConvertTo-OracleDate (Get-OracleValue $tracking 'current_release_date') 'current_release_date'
    if ($updated -lt $published) {
        # This unrevised historical CPU has conflicting dates. Only skip its
        # known version when none of its dates can fall inside the requested window.
        if ($Url -ceq 'https://www.oracle.com/docs/tech/security-alerts/cpuoct2025csaf.json' -and $documentId -ceq 'CPUOct2025csaf' -and
            $published -eq [DateTimeOffset]'2025-10-21T20:00:00Z' -and $updated -eq [DateTimeOffset]'2025-10-20T20:00:00Z' -and
            ($published -lt $Since -or $updated -gt $Until)) {
            $revisions = @(Get-OracleValue $tracking 'revision_history')
            if ($revisions.Count -eq 1 -and (ConvertTo-OracleDate (Get-OracleValue $revisions[0] 'date') 'revision_history.date') -eq $updated) {
                if ($null -ne $Warnings) { $Warnings.Add("$documentId has conflicting release dates. Both dates and its sole revision fall outside this window.") }
                return
            }
        }
        throw "Oracle CSAF $documentId current_release_date precedes initial_release_date."
    }

    $tree = Get-OracleValue $Csaf 'product_tree'
    $index = Get-OracleProductIndex -Tree $tree
    if ($Csaf -is [Collections.IDictionary]) { $vulnerabilities = $Csaf['vulnerabilities'] }
    else { $vulnerabilities = $Csaf.vulnerabilities }
    if ($vulnerabilities -isnot [array] -or $vulnerabilities.Count -eq 0) { throw 'Oracle CSAF document did not contain an array of vulnerability records.' }
    if ($updated -lt $Since -or $updated -gt $Until) { return }
    $groups = @{}
    foreach ($group in (Get-OracleValue $tree 'product_groups')) {
        $groups[[string](Get-OracleValue $group 'group_id')] = @(Get-OracleValue $group 'product_ids')
    }

    $vendorCritical = ((Get-OracleValue (Get-OracleValue $document 'aggregate_severity') 'text') -join '').Trim() -eq 'Critical'
    $onlyMySql = @($index.Values | Where-Object { -not $_.IsMySql }).Count -eq 0
    $evidence = @(
        foreach ($vulnerability in $vulnerabilities) {
            if ($null -eq $vulnerability -or ($vulnerability -isnot [System.Collections.IDictionary] -and
                $vulnerability -isnot [System.Management.Automation.PSCustomObject])) {
                throw 'Oracle CSAF contains an invalid vulnerability record.'
            }
            if ($vulnerability -is [Collections.IDictionary]) { $fieldNames = $vulnerability.Keys }
            else { $fieldNames = @($vulnerability.PSObject.Properties | ForEach-Object Name) }
            if (-not ($fieldNames -match '^(acknowledgments|cve|cwe|cwes|discovery_date|disclosure_date|flags|ids|involvements|metrics|notes|product_status|references|release_date|remediations|scores|threats|title|x_extensions)$')) {
                throw 'Oracle CSAF contains an unrecognized vulnerability record.'
            }
            ConvertTo-OracleMySqlEvidence -Vulnerability $vulnerability -Index $index -Groups $groups
        }
    )

    $memberIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($record in ($evidence | Group-Object Identity)) {
        $recordId = $documentId + '/' + $record.Name
        [void]$memberIds.Add($recordId)
        $entries = @($record.Group | Where-Object { $_.MySqlScope })
        if ($entries.Count -eq 0) {
            # The revised document still lists this vulnerability, but no longer for
            # MySQL. A tracked record reports that as an update below the threshold;
            # an untracked one stays out, as before.
            if ($recordId -notin $TrackedRecordIds) { continue }
            $entries = @($record.Group)
        }
        $products = @(Get-OracleUniqueEvidence -Values @($entries | ForEach-Object { $_.AffectedProducts }))
        $advisoryCritical = $vendorCritical -and $onlyMySql -and $products.Count -gt 0
        $scoreProducts = @(Get-OracleUniqueEvidence -Values @($entries | ForEach-Object { $_.ScoreProducts }))
        $rankedScores = @($scoreProducts | Sort-Object Score -Descending)
        $criticalProducts = @($entries | ForEach-Object { $_.CriticalProducts } | Sort-Object -Unique)
        $explicit = $criticalProducts.Count -gt 0 -or @($scoreProducts | Where-Object Severity -eq 'CRITICAL').Count -gt 0
        $matchReasons = @(
            if ($rankedScores.Count -gt 0 -and $rankedScores[0].Score -ge 9.0) { 'CvssAtLeast9' }
            if ($explicit) { 'PublishedCritical' }
            if ($advisoryCritical) { 'AdvisoryCritical' }
        )
        if ($matchReasons.Count -eq 0 -and $recordId -notin $TrackedRecordIds) { continue }

        $cve = [string]$entries[0].Cve
        $recordType = if ($cve) { 'CVE' } else { 'Advisory' }
        $severity = if ($explicit -or $advisoryCritical) { 'CRITICAL' }
            elseif ($rankedScores.Count -gt 0) { $rankedScores[0].Severity }
            else { '' }
        $severityScope = if ($explicit) { $recordType }
            elseif ($advisoryCritical) { 'Advisory' }
            else { $recordType }
        $titles = @(Get-OracleOrdinalUnique @($entries | ForEach-Object { $_.Title }))
        $recordTitle = if ($titles.Count -gt 0) { $titles -join ' / ' } elseif ($cve) { $cve } else { $title }
        $firstRelease = $entries | ForEach-Object { $_.PublishedAt } | Where-Object { $_ } | Sort-Object | Select-Object -First 1
        if ($null -eq $firstRelease) { $firstRelease = $published }
        $productStatus = [ordered]@{}
        foreach ($status in @($entries | ForEach-Object { $_.ProductStatus.Keys } | Sort-Object -Unique)) {
            $productStatus[$status] = @($entries | ForEach-Object { $_.ProductStatus[$status] } | Where-Object { $_ } | Sort-Object -Unique)
        }
        $references = @(
            Get-OracleValue $document 'references'
            $entries | ForEach-Object { $_.References }
        )
        [pscustomobject]@{
            Source = 'OracleMySQL'
            RecordId = $recordId
            RecordType = $recordType
            CveIds = @(if ($cve) { $cve })
            Title = $recordTitle
            Severity = $severity
            SeverityScope = $severityScope
            CvssScores = @($scoreProducts | Select-Object Version, Source, Score | Sort-Object Version, Source, Score -Unique)
            PublishedAt = $firstRelease.UtcDateTime.ToString('o')
            UpdatedAt = $updated.UtcDateTime.ToString('o')
            Url = $Url
            Products = @($products | ForEach-Object { $_.Name } | Sort-Object -Unique)
            MatchReasons = $matchReasons
            ContentFingerprintData = [pscustomobject]@{
                AdvisoryId = $documentId
                AffectedProducts = $products
                ProductStatus = $productStatus
                ScoreProducts = $scoreProducts
                CriticalProductIds = $criticalProducts
                Remediations = @(Get-OracleUniqueEvidence -Values @($entries | ForEach-Object { $_.Remediations }))
                Notes = @(Get-OracleUniqueEvidence -Values @($entries | ForEach-Object { $_.Notes }))
                References = @(Get-OracleUniqueEvidence -Values $references)
                VendorIds = @($entries | ForEach-Object { $_.VendorIds } | Sort-Object -Unique)
            }
        }
    }
    # Absence is meaningful only within a fully parsed, in-window advisory,
    # not across the delta feed. Split at the member marker, not a prefix match.
    foreach ($trackedId in $TrackedRecordIds) {
        if ($trackedId -match '\A(.+)/(?:CVE-[0-9]{4}-[0-9]{4,}|Advisory(?:/.+)?)\z' -and
            $Matches[1] -ieq $documentId -and -not $memberIds.Contains($trackedId)) {
            $MissingRecordIds.Add($trackedId)
        }
    }
}

function Get-OracleMySqlCandidates {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [DateTimeOffset]$Since,
        [Parameter(Mandatory = $true)] [DateTimeOffset]$Until,
        [Parameter(Mandatory = $true)] [scriptblock]$FetchText,
        [Parameter(Mandatory = $true)] [scriptblock]$FetchJson,
        [string[]]$TrackedRecordIds
    )

    if ($Until -lt $Since) { throw 'Oracle request end time is earlier than its start time.' }

    $feedUrl = 'https://www.oracle.com/docs/tech/security-alerts/oracle-cpu-csaf-rss.xml'
    $rss = & $FetchText $feedUrl
    $links = @(Get-OracleCsafLinks -XmlText $rss -FeedUrl $feedUrl)
    $byId = @{}
    $documentIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $missingIds = [Collections.Generic.List[string]]::new()
    $warnings = New-Object 'Collections.Generic.List[string]'
    $warnings.Add('Oracle coverage is limited to CSAF documents currently listed in the Oracle RSS feed.')

    # An RSS item may keep its original pubDate after the CSAF document changes.
    # Read all documents still in the feed and use the CSAF tracking dates.
    foreach ($link in $links) {
        try {
            $csaf = & $FetchJson $link.RequestUrl
            foreach ($candidate in (ConvertTo-OracleMySqlCandidates -Csaf $csaf -Url $link.CanonicalUrl -Since $Since -Until $Until -TrackedRecordIds $TrackedRecordIds -Warnings $warnings -DocumentIds $documentIds -MissingRecordIds $missingIds)) {
                if ($byId.ContainsKey($candidate.RecordId)) {
                    throw "Duplicate Oracle CSAF record '$($candidate.RecordId)' across advisory documents."
                }
                $byId[$candidate.RecordId] = $candidate
            }
        }
        catch {
            throw "Oracle CSAF could not be processed at $($link.RequestUrl). $($_.Exception.Message)"
        }
    }

    return [pscustomobject]@{
        Source = 'OracleMySQL'
        Mode = 'Delta'
        Items = @($byId.Values | Sort-Object RecordId)
        MissingRecordIds = @($missingIds | Sort-Object -Unique)
        Warnings = @($warnings.ToArray())
    }
}
