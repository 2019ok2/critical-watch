# NVD の API に、テストが自分で聞くときの、応答の読み方と、そろった応答が返るまでの聞き直し（docs/design.md 7.1 の「そろっていないページ」）。
# 収集のコードは使わない。同じコードで読むと、収集の読み落としが、テストの側にも入り、見えないため。使うのは、通信の部品だけ。

# 応答の先頭（返った件数、位置、総件数）と、1つの CVE の記録の始まり（ID、更新日時）。
$script:nvdHead = [regex]::new('^\{"resultsPerPage":([0-9]+),"startIndex":([0-9]+),"totalResults":([0-9]+),')
$script:nvdItem = [regex]::new('\{"cve":\{"id":"(CVE-[0-9]{4}-[0-9]+)"(?:,"sourceIdentifier":"[^"]*")?,"published":"[^"]*","lastModified":"([0-9T:.-]+)"')

function Read-TestNvdAnswer([string]$Text) {
    # 応答の文から、返った件数、位置、総件数、CVE の ID と更新日時を読む。形が想定と違えば、テストを止める。
    $head = $script:nvdHead.Match($Text)
    if (-not $head.Success) { throw 'NVD の応答の先頭が、テストの想定した形ではありません。' }
    $ids = [Collections.Generic.List[string]]::new()
    $times = [Collections.Generic.List[string]]::new()
    foreach ($found in $script:nvdItem.Matches($Text)) { $ids.Add($found.Groups[1].Value); $times.Add($found.Groups[2].Value) }
    $count = [int]$head.Groups[1].Value
    if ($ids.Count -ne $count) { throw ('NVD の応答から読んだ ID の数（' + $ids.Count + '）が、応答に書いてある件数（' + $count + '）と違います。') }
    return [pscustomobject]@{ Text = $Text; Count = $count; Start = [int]$head.Groups[2].Value; Total = [int]$head.Groups[3].Value; Ids = $ids; Times = $times }
}

function Get-TestNvdFault($Answer, [string]$From) {
    # 応答が、そろっていない理由の文。そろっていれば、空。From は、求めた期間の始め（2027-01-02T08:17:25.123 の形。期間で聞いていなければ、空）。
    $expected = [Math]::Min(2000, [Math]::Max(0, $Answer.Total - $Answer.Start))
    if ($Answer.Count -ne $expected) { return ([string]$expected + ' 件のはずが、' + $Answer.Count + ' 件') }
    $old = @($Answer.Times | Where-Object { [string]::CompareOrdinal($_, $From) -lt 0 }).Count
    if ($old -gt 0) { return ('変わる前の中身のものが、' + $old + ' 件') }
    return ''
}

function Get-TestNvdAnswer([string]$Url, [string]$From = '', [int[]]$WaitSeconds = @(5, 10)) {
    # NVD に聞き、そろった応答だけを返す。そろっていなければ、10回まで聞く。要求の前に、いつも6.5秒空ける。
    for ($try = 1; $try -le 10; $try++) {
        Start-Sleep -Milliseconds 6500
        $answer = Read-TestNvdAnswer ([string](Invoke-CWHttpGet -Url $Url -WaitSeconds $WaitSeconds)['Text'])
        $fault = Get-TestNvdFault $answer $From
        if (-not $fault) { return $answer }
        Write-Host ('  テストの要求への、NVD の応答が、そろっていない（' + $fault + '）。もう一度聞く: ' + $Url)
    }
    throw ('テストの要求への、NVD の応答が、10回続けて、そろわなかった（' + $fault + '）: ' + $Url)
}
