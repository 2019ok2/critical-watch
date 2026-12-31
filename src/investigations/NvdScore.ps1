# NVD のスコアの調査（docs/design.md 7.1 の「NVD のスコア」）: 基本の製品のスコアに加える、NVD に載っている値を取る。
# 初めの回は、年ごとのファイルをすべて取り、その後の変更を API で取って、すべての CVE の値を、1つの記録に書く（Whole）。
# 2回目からは、前の続きの位置から後に変更された CVE の値だけを書く。判定は、初めの回の記録に、その後の記録を重ねる。
# 続きの位置、期間の終わり、ページの読み方、調査の間隔は、個別に入れたソフトの調査（Nvd.ps1）と同じ。
# src/Investigate.ps1、src/investigations/Nvd.ps1、src/sources/NvdScores.ps1 が要る。

# 初めの回の記録から、この日数がたったら、すべて取り直す。重ねる記録が、増え続けないようにするため。
$script:CWNvdScoreDays = 90
# 1つのファイルの受け取りに使える秒数。試し直しを含む（7.1）。
$script:CWNvdFeedLimitSeconds = 300

function Read-CWNvdFeeds {
    # 年ごとのファイルのすべてを、Table に入れる。返すもの: API で続きを取り始める位置。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Table)
    $plan = [ordered]@{ Conditional = $false; Responses = @{} }
    $now = & $Context.Clock
    $year = $now.UtcDateTime.Year
    $newest = $null
    # 新しい年の番号の CVE は、前の年の11月の終わりから公開されることがある。その年のファイルが無い間は、11月1日から取る。
    $early = $null
    if ($now.UtcDateTime.Month -ge 11) { $early = [DateTimeOffset]::new($year, 11, 1, 0, 0, 0, [TimeSpan]::Zero) }
    for ($each = $script:CWNvdFeedFirstYear; $each -le $year; $each++) {
        $url = $script:CWNvdFeedUrl + $each + '.json.gz'
        try { $response = Get-CWSiteResponse -Context $Context -Plan $plan -Url $url -Packed -LimitSeconds $script:CWNvdFeedLimitSeconds }
        catch {
            # 年が明けて、今の年のファイルがまだ作られていない。
            if ($each -ne $year -or [string]$_.Exception.Data['CWAnswered'] -cnotmatch '^HTTP 404(、HTTP 404)*$') { throw }
            $early = [DateTimeOffset]::new($year - 1, 11, 1, 0, 0, 0, [TimeSpan]::Zero)
            Write-CWProgress $Context ('NVD のスコアの調査: ' + $each + '年のファイルは、まだ無い')
            continue
        }
        $reader = [IO.StreamReader]::new([IO.Compression.GZipStream]::new([IO.MemoryStream]::new([byte[]]$response.Bytes, $false), [IO.Compression.CompressionMode]::Decompress), [Text.Encoding]::UTF8)
        try { $read = Read-CWNvdScores -Reader $reader -Table $Table }
        finally { $reader.Dispose() }
        if ($read.Count -ne $read.Total) { throw ('NVD の' + $each + '年のファイルに、' + $read.Total + ' 件あるはずの CVE が、' + $read.Count + ' 件しかありません。') }
        if (-not $read.Created) { throw ('NVD の' + $each + '年のファイルに、作られた時刻がありません。') }
        $created = ConvertFrom-CWTimeText $read.Created
        if ($null -eq $newest -or $created -gt $newest) { $newest = $created }
        Write-CWProgress $Context ('NVD のスコアの調査: ' + $each + '年のファイルを読んだ（' + (Format-CWCount $read.Count) + ' 件）')
    }
    $start = $newest.AddDays(-1)
    if ($null -ne $early -and $early -lt $start) { $start = $early }
    return $start
}

function Invoke-CWNvdScoreInvestigation {
    # 1回の調査。調査の記録を保存し、@{ RunId; Source; Result } を返す。前の調査から間が空いていなければ、
    # 取らずに、何も返さない（7.1）。
    param([Parameter(Mandatory = $true)]$Context)
    $started = & $Context.Clock
    $id = New-CWStepId $Context
    $record = New-CWSiteRecord -Context $Context -Source 'NVDScore' -Id $id -Started $started
    $previous = $null
    $line = $null
    try {
        $previous = Read-CWLatestSite -DataDirectory $Context.DataDirectory -Source 'NVDScore'
        # 初めの回の記録が、フォルダーにあり、古くなっていないか。
        $whole = $true
        if ($null -ne $previous -and (Test-CWKey $previous 'Base') -and $previous['Base']) {
            $base = [string]$previous['Base']
            $age = $started - (ConvertFrom-CWTimeId $base)
            $whole = $age.TotalDays -ge $script:CWNvdScoreDays -or -not [IO.File]::Exists((Join-Path (Get-CWSiteFolder $Context.DataDirectory 'NVDScore') ($base + '.json')))
        }
        if (-not $whole -and (Test-CWNvdTooSoon -Context $Context -Previous $previous -Started $started -Label 'NVD のスコアの調査')) { return $null }
        $end = $started.AddMinutes(-$script:CWNvdLagMinutes)
        $table = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
        if ($whole) {
            Write-CWProgress $Context 'NVD のスコアの調査: すべての CVE のスコアを取る（初めてか、初めの記録が無いか、90日たった）。約260 MB あり、時間がかかる'
            $base = $id
            $start = Read-CWNvdFeeds -Context $Context -Table $table
            $range = '年ごとのファイルの ' + (Format-CWCount $table.Count) + ' 件と、' + (Format-CWLogTime $Context (Format-CWTimeText $start)) + ' からの変更'
        }
        else {
            $start = ConvertFrom-CWTimeText ([string]$previous['Position'])
            $range = (Format-CWLogTime $Context ([string]$previous['Position'])) + ' からの変更'
        }
        $read = Read-CWNvdRange -Context $Context -Start $start -End $end -Label 'NVD のスコアの調査' -Parse { param($Text) ConvertFrom-CWNvdScorePage -Text $Text }
        foreach ($key in $read.Records.Keys) { $table[$key] = $read.Records[$key] }
        # すべてを書く記録では、スコアの無い CVE は書かない。変更分の記録では、無くなったことが分かるように、番号だけを書く。
        $lines = [Collections.Generic.List[string]]::new()
        foreach ($entry in $table.GetEnumerator()) { if ($entry.Value) { $lines.Add($entry.Key + ' ' + $entry.Value) } elseif (-not $whole) { $lines.Add($entry.Key) } }
        $record['Result'] = 'Complete'
        $record['Start'] = Format-CWTimeText $start
        $record['End'] = Format-CWTimeText $end
        # 時計が戻って、範囲が空だった回は、位置を戻さない。
        $record['Position'] = $record['Start']
        if ($end -gt $start) { $record['Position'] = $record['End'] }
        $record['Whole'] = $whole
        $record['Base'] = $base
        $record['Count'] = $lines.Count
        $record['Table'] = $lines.ToArray() -join "`n"
        $line = '最後まで読めた。' + $range + ' ' + (Format-CWCount $read.Total) + ' 件から、' + (Format-CWCount $lines.Count) + ' 件を記録'
    }
    catch {
        $record = New-CWSiteRecord -Context $Context -Source 'NVDScore' -Id $id -Started $started
        $record['Result'] = 'Failed'
        $record['Failure'] = $_.Exception.Message
        if ($null -ne $previous -and (Test-CWKey $previous 'Base')) { $record['Position'] = $previous['Position']; $record['Base'] = $previous['Base'] }
        $line = '取得できず。' + $_.Exception.Message
    }
    return Save-CWSiteRecord -Context $Context -Record $record -Line $line
}
