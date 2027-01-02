# NVD のスコアの調査（docs/design.md 7.1 の「NVD のスコア」）: 基本の製品のスコアに加える、NVD に載っている値と、kernel の CVE の、直したファイルの名前を取る。
# 初めの回は、NVD のすべての CVE を取って（Nvd.ps1 の Read-CWNvdAll）、その値を、1つの記録に書く（Whole）。同じ収集の NVD の調査が、
# すべてを取っていれば、初めの回でなくても、それを使う。
# 2回目からは、前の続きの位置から後に変更された CVE の値だけを書く。判定は、初めの回の記録に、その後の記録を重ねる。
# 続きの位置、期間の終わり、ページの読み方、API から読めないときの読み方、調査の間隔は、個別に入れたソフトの調査（Nvd.ps1）と同じ。
# src/Investigate.ps1、src/investigations/Nvd.ps1、src/sources/NvdScores.ps1 が要る。

# 初めの回の記録から、この日数がたったら、すべて取り直す。重ねる記録が、増え続けないようにするため。
$script:CWNvdScoreDays = 90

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
        # 同じ収集の NVD の調査が、すべての CVE を取っていれば、それを使う。
        $all = $Context['NvdAll']
        $Context['NvdAll'] = $null
        # 初めの回の記録が、フォルダーにあり、古くなっていないか。
        $whole = $true
        if ($null -eq $all -and $null -ne $previous -and (Test-CWKey $previous 'Base') -and $previous['Base']) {
            $base = [string]$previous['Base']
            $age = $started - (ConvertFrom-CWTimeId $base)
            $whole = $age.TotalDays -ge $script:CWNvdScoreDays -or -not [IO.File]::Exists((Join-Path (Get-CWSiteFolder $Context.DataDirectory 'NVDScore') ($base + '.json')))
        }
        if (-not $whole -and (Test-CWNvdTooSoon -Context $Context -Previous $previous -Started $started -Label 'NVD のスコアの調査')) { return $null }
        $end = $started.AddMinutes(-$script:CWNvdLagMinutes)
        $changed = $null
        if ($whole) {
            if ($null -ne $all) { Write-CWProgress $Context 'NVD のスコアの調査: この収集の NVD の調査が取った、すべての CVE のスコアを使う' }
            else {
                Write-CWProgress $Context 'NVD のスコアの調査: すべての CVE のスコアを取る（初めてか、初めの記録が無いか、90日たった）。約260 MB あり、時間がかかる'
                $all = Read-CWNvdAll -Context $Context -End $end -Label 'NVD のスコアの調査'
            }
            $base = $id
            $start = $all.Start
            $end = $all.End
            $table = $all.Table
            $range = $all.Range
        }
        else {
            $table = [ordered]@{}
            $changed = Read-CWNvdNext -Context $Context -Previous $previous -End $end -Label 'NVD のスコアの調査' -Each { param([string[]]$Ids, [string[]]$Bodies) Read-CWNvdScores -Ids $Ids -Bodies $Bodies -Table $table } -Clear { $table.Clear() }
            $start = $changed.Start
            $end = $changed.End
            $range = (Format-CWLogTime $Context (Format-CWTimeText $start)) + ' からの変更 ' + (Format-CWCount $changed.Total) + ' 件'
        }
        # すべてを書く記録では、スコアの無い CVE は書かない。変更分の記録では、無くなったことが分かるように、番号だけを書く。
        # kernel の CVE の、直したファイルの名前は、別に書く。
        $lines = [Collections.Generic.List[string]]::new()
        $named = [Collections.Generic.List[string]]::new()
        foreach ($entry in $table.GetEnumerator()) {
            $value = $entry.Value
            $place = $value.IndexOf("`t")
            if ($place -ge 0) { $named.Add($entry.Key + ' ' + $value.Substring($place + 1)); $value = $value.Substring(0, $place) }
            if ($value) { $lines.Add($entry.Key + ' ' + $value) } elseif (-not $whole) { $lines.Add($entry.Key) }
        }
        # 書き方が変わって、1つも読めなくなったことに気づけるように。黙って続けると、kernel の部品で除いていたものが、すべて届く（7.1）。
        if ($whole -and $named.Count -eq 0) { throw 'NVD の応答に、kernel の CVE の、直したファイルの名前が、1つもありません。NVD の書き方が変わったおそれがあります。' }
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
        $record['Files'] = $named.ToArray() -join "`n"
        $line = '最後まで読めた。' + $range + 'から、' + (Format-CWCount $lines.Count) + ' 件を記録'
        if ($null -ne $changed -and $changed.Failure) {
            # 変更分のファイルで補った。取れた中身は、判定に使う。
            $record['Result'] = 'Failed'
            $record['Failure'] = $changed.Failure
            $record['Covered'] = $changed.Covered
            $record['Position'] = $previous['Position']
            $record['Reached'] = Format-CWTimeText $changed.Reached
            $line = '取得できず。' + $changed.Failure + '。' + $range + 'から、' + (Format-CWCount $lines.Count) + ' 件を記録。続きの位置は進めない'
        }
    }
    catch {
        $record = New-CWSiteRecord -Context $Context -Source 'NVDScore' -Id $id -Started $started
        $record['Result'] = 'Failed'
        $record['Failure'] = $_.Exception.Message
        if ($null -ne $previous -and (Test-CWKey $previous 'Base')) { $record['Position'] = $previous['Position']; $record['Base'] = $previous['Base']; if (Test-CWKey $previous 'Reached') { $record['Reached'] = $previous['Reached'] } }
        $line = '取得できず。' + $_.Exception.Message
    }
    return Save-CWSiteRecord -Context $Context -Record $record -Line $line
}
