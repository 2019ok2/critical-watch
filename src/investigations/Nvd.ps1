# NVD の調査（docs/design.md 7.1 の「個別に入れたソフト」）: 前の続きの位置より後に変更された CVE を
# 取り、設定の個別に入れたソフト（Software）の名前に当たったものだけを、調査の記録に書く。
# 設定にソフトの名前が加わった回（初めての回を含む）は、続きの位置ではなく、NVD のすべての CVE を取る（7.1 の「NVD のすべての CVE を
# 取る回」）。NVD の記録は変更分だけを持ち、古い CVE は、変更されるまで返らないため。版（Version）と Except は、見ない。それを変えた回は、
# 判定が、保存してある記録を読み直す。
# 期間の終わりは、調査を始めた時刻の5分前。更新されたばかりの記録は、NVD の応答に遅れて現れ、
# 取っている間に、一覧の途中に加わるため（7.1 の「NVD のページの読み方」）。
# 続きの位置を進めるのは、最後まで取れ、読めない記録が無かった回だけ。次の調査が、同じ範囲を取り直す。
# 2ページ以上あるときは、後ろのページから前へ読む（7.1 の「NVD のページの読み方」）。NVD は、
# 取っている間にも記録を更新する。更新された記録は範囲から出て、後ろの記録が手前へずれる。
# 前から読むと、ずれた分を読み飛ばす。後ろから読めば、同じ記録をもう一度読むだけで済む。
# 応答の読み方は、src/sources/Nvd.ps1 と NvdScores.ps1 にある。src/Investigate.ps1、src/Names.ps1 と、それが要る。

# 応答を受け取り終えてから、次の要求までに空ける秒数（API キーが無いときの制限は、30秒に5回）、
# 1回の範囲の上限の日数、最近のものとする日数（2か月。7月と8月、12月と1月が、いちばん長くて62日）、
# 期間の終わりを、調査を始めた時刻の何分前にするか。
$script:CWNvdWaitSeconds = 6.5
# そろっていないページを、初めの1回を含めて、何回まで求めるか（7.1 の「そろっていないページ」）。
$script:CWNvdPageTries = 20
$script:CWNvdWindowDays = 120
$script:CWNvdRecentDays = 62
$script:CWNvdLagMinutes = 5
# 前の調査から、この分数がたつまで、次の調査をしない。NVD は、自動の要求を2時間に1回までにするよう
# 求めている。5分短いのは、起動の時刻が秒の単位でずれても、2時間後の収集で取るため（7.1）。
$script:CWNvdIntervalMinutes = 115
# 年ごとのファイル1つの受け取りに使える秒数。試し直しを含む（7.1）。
$script:CWNvdFeedLimitSeconds = 300
# 変更分のファイル（約3 MB）の受け取りに使える秒数。試し直しを含む（7.1 の「API から読めないとき」）。
$script:CWNvdChangesLimitSeconds = 120
# 変更分のファイルが、この時間より長く作り直されていなければ、補えていないものとして知らせる（7.1 の同じ所）。
$script:CWNvdChangesHours = 6

function Read-CWNvdRange {
    # Start から End までに変更された CVE の、ID の一覧と、記録の文の一覧を、1ページごとに、Each に渡す（Read-CWNvdRecords と同じ形）。
    # 渡すのは、そろったページだけ。同じ CVE を、もう一度渡すことがある。後のもののほうが新しいので、Each は、前のものを置き換える。
    # Label は、進行ログに出す名前。120日を超える範囲は分ける。
    # 範囲ごとに、まず先頭のページを取って、総件数（totalResults）を知る。1ページに収まらなければ、
    # いちばん後ろのページから前へ読み、最後に、先頭のページをもう一度取る。総件数が途中で
    # 減っても、失敗にしない。増えたら、失敗にする。加わった記録に押し出された記録を、取りこぼす
    # ため。そろっていないページは、もう一度求める。何度求めてもそろわなければ、失敗にする。
    # 読み終えたら、読み残しがあるかもしれない時刻から後の変更を、無くなるまで求める。
    # API が答えないか、何度求めてもそろわなければ、例外の Data['CWNvdDown'] に、印を付ける。
    # 返すもの: 渡した CVE の数。
    param(
        [Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][DateTimeOffset]$Start,
        [Parameter(Mandatory = $true)][DateTimeOffset]$End, [Parameter(Mandatory = $true)][scriptblock]$Each, [Parameter(Mandatory = $true)][string]$Label
    )
    $plan = [ordered]@{ Conditional = $false; Responses = @{} }
    $from = $Start
    # 前の応答を受け取り終えた時刻。同じ収集の中の、もう1つの NVD の調査とも、間を空ける。
    $received = $Context['NvdReceived']
    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    while ($from -lt $End) {
        $to = $End
        if (($End - $from).TotalDays -gt $script:CWNvdWindowDays) { $to = $from.AddDays($script:CWNvdWindowDays) }
        # index は、要求する位置。upper は、そこから後ろを読み終えた位置（先頭のページを取るまでは $null）。
        # before は、前の応答の総件数。sure は、それより前の変更は、すべて読めたと分かる時刻。
        $index = 0
        $upper = $null
        $before = $null
        $sure = $null
        $tries = 0
        while ($true) {
            if ($null -ne $received) {
                # ページを読むのにかかった時間も、空けた時間に含める。
                $left = $script:CWNvdWaitSeconds - ((& $Context.Clock) - $received).TotalSeconds
                if ($left -gt 0) { & $Context.Wait ([Math]::Min($left, $script:CWNvdWaitSeconds)) }
            }
            try { $response = Get-CWSiteResponse -Context $Context -Plan $plan -Url (Get-CWNvdUrl -Start $from -End $to -StartIndex $index) }
            catch { $_.Exception.GetBaseException().Data['CWNvdDown'] = $true; throw }
            $received = & $Context.Clock
            $Context['NvdReceived'] = $received
            $pageIds = [Collections.Generic.List[string]]::new()
            $pageBodies = [Collections.Generic.List[string]]::new()
            $page = Read-CWNvdRecords -Reader ([IO.StringReader]::new($response.Text)) -Each { param([string[]]$Ids, [string[]]$Bodies) $pageIds.AddRange($Ids); $pageBodies.AddRange($Bodies) }
            if ($page.Start -ne $index) { throw ('NVD が、' + $index + ' 件目からのページとして、' + $page.Start + ' 件目からのページを返しました。') }
            $total = $page.Total
            if ($null -ne $before -and $total -gt $before) { throw ('NVD の総件数が、取っている間に、' + $before + ' 件から ' + $total + ' 件に増えました。読み飛ばした記録があるかもしれません。') }
            $before = $total
            # 返る件数は、総件数と位置から決まる（1ページ分か、残りの件数。一覧が縮んで、位置より
            # 後ろに記録が無ければ、0）。合わないページには、返らなかった記録がある。件数が合っても、変わる前の
            # 中身で返った記録があれば、その変更を読めていない。どちらも、もう一度求めると、そろうことがある。
            $expected = [Math]::Min($script:CWNvdPageSize, [Math]::Max(0, $total - $index))
            $times = Read-CWNvdTimes -Text $response.Text -Count $page.Count -Start $from
            $tries++
            if ($page.Count -ne $expected -or $times.Old -gt 0) {
                $problem = (Format-CWCount $total) + ' 件のうち ' + (Format-CWCount $index) + ' 件目からのページが、そろっていない（' + (Format-CWCount $expected) + ' 件のうち、返ったのは ' + (Format-CWCount $page.Count) + ' 件。変わる前の中身で返ったものは ' + (Format-CWCount $times.Old) + ' 件）'
                if ($tries -ge $script:CWNvdPageTries) {
                    $down = [InvalidOperationException]::new('NVD の応答が、' + $tries + ' 回続けて、そろいませんでした。最後の回: ' + $problem)
                    $down.Data['CWNvdDown'] = $true
                    throw $down
                }
                Write-CWProgress $Context ($Label + ': ' + $problem + '。もう一度求める')
                continue
            }
            $tries = 0
            # 答えた機械には、返した中でいちばん新しい更新日時まで、更新が届いている。
            if ($null -ne $times.Newest -and ($null -eq $sure -or $times.Newest -lt $sure)) { $sure = $times.Newest }
            $ids.UnionWith($pageIds)
            if ($page.Count -gt 0) { & $Each $pageIds.ToArray() $pageBodies.ToArray() }
            if ($null -eq $upper) {
                # 先頭のページだけで全部なら、終わり（ふだんの調査）。
                if ($page.Count -ge $total) { break }
                $upper = $total
                Write-CWProgress $Context ($Label + ': ' + (Format-CWLogTime $Context (Format-CWTimeText $from)) + ' からの変更が、' + (Format-CWCount $total) + ' 件ある。後ろのページから、前へ読む')
            }
            else {
                $upper = $index
                Write-CWProgress $Context ($Label + ': ' + (Format-CWCount $total) + ' 件のうち、' + (Format-CWCount $index) + ' 件目から後ろを読んだ')
            }
            if ($upper -le 0) { break }
            $index = [Math]::Max(0, $upper - $script:CWNvdPageSize)
        }
        # 範囲の途中で更新が止まった機械が答えると、止まった後の変更が、前の中身のまま、範囲の中の更新日時で返り、上の確かめでは
        # 気づけない。そこで、sure から後を、変更が無くなるまで求める。機械が古くても、総件数は正しい（7.1）。sure ちょうども求めるのは、
        # 同じ時刻の更新の途中で止まっていることがあるため。それより新しいものが無ければ、1ミリ秒進める。
        if ($null -eq $sure) { $from = $to }
        elseif ($sure -gt $from) { $from = $sure }
        else { $from = $from.AddMilliseconds(1) }
    }
    return $ids.Count
}

function New-CWNvdFeedReader {
    # NVD が配るファイル（gzip のままの Bytes）を、解きながら読むもの。使い終わったら閉じる。
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)
    return [IO.StreamReader]::new([IO.Compression.GZipStream]::new([IO.MemoryStream]::new($Bytes, $false), [IO.Compression.CompressionMode]::Decompress), [Text.Encoding]::UTF8)
}

function Read-CWNvdChanges {
    # NVD の変更分のファイル（直近の約8日に変更された CVE。7.1 の「API から読めないとき」）から、From から後に変更された CVE を、Each に渡す
    # （Read-CWNvdRange と同じ形）。同じ収集の中の2つの NVD の調査は、同じ応答を使う。Known は、前の調査が読んだファイルの、配られた時刻。同じ
    # ファイルを、From まで読み終えていれば、何も渡さない。新しい観測が無いのに、収集のたびに判定し直すことを防ぐため。
    # 受け取れなければ、例外の Data['CWNvdDown'] に、印を付ける（Read-CWNvdRange と同じ）。
    # 返すもの: @{ Total = 渡した CVE の数; Oldest、Newest = ファイルにある、いちばん古い更新日時と、いちばん新しい更新日時; Made = ファイルが配られた時刻 }。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][DateTimeOffset]$From, [Parameter(Mandatory = $true)][scriptblock]$Each, [AllowNull()]$Known)
    if ($null -eq $Context['NvdChanges']) {
        try { $Context['NvdChanges'] = Get-CWSiteResponse -Context $Context -Plan ([ordered]@{ Conditional = $false; Responses = @{} }) -Url ($script:CWNvdFeedUrl + 'modified.json.gz') -Packed -LimitSeconds $script:CWNvdChangesLimitSeconds }
        catch { $_.Exception.GetBaseException().Data['CWNvdDown'] = $true; throw }
    }
    $response = $Context['NvdChanges']
    $made = [DateTimeOffset]::ParseExact([string]$response.Entry['LastModified'], 'r', $script:CWInvestigateInvariant)
    # 更新日時は、世界時で、いつも同じ書き方なので、文字のまま比べる（Read-CWNvdTimes と同じ）。
    $since = $From.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fff', $script:CWInvestigateInvariant)
    # 下のブロックは、Read-CWNvdRecords の中から呼ばれる。その関数の変数と、名前を重ねない。
    $fileIds = [Collections.Generic.List[string]]::new()
    $fileBodies = [Collections.Generic.List[string]]::new()
    $reader = New-CWNvdFeedReader $response.Bytes
    try { $read = Read-CWNvdRecords -Reader $reader -Each { param([string[]]$Ids, [string[]]$Bodies) $fileIds.AddRange($Ids); $fileBodies.AddRange($Bodies) } }
    finally { $reader.Dispose() }
    if ($read.Count -ne $read.Total -or $read.Count -eq 0) { throw ('NVD の変更分のファイルに、' + $read.Total + ' 件あるはずの CVE が、' + $read.Count + ' 件しかありません。') }
    $oldest = $null
    $newest = $null
    $newIds = [Collections.Generic.List[string]]::new()
    $newBodies = [Collections.Generic.List[string]]::new()
    for ($at = 0; $at -lt $fileIds.Count; $at++) {
        $time = $script:CWNvdRecordTime.Match($fileBodies[$at]).Groups[2].Value
        if (-not $time) { throw ('NVD の変更分のファイルの、' + $fileIds[$at] + ' の更新日時を読めません。') }
        if ($null -eq $oldest -or [string]::CompareOrdinal($time, $oldest) -lt 0) { $oldest = $time }
        if ($null -eq $newest -or [string]::CompareOrdinal($time, $newest) -gt 0) { $newest = $time }
        if ([string]::CompareOrdinal($time, $since) -lt 0) { continue }
        $newIds.Add($fileIds[$at])
        $newBodies.Add($fileBodies[$at])
    }
    $last = ConvertFrom-CWTimeText $newest
    if ($null -ne $Known -and $Known -eq $made -and $From -ge $last.AddMinutes(-$script:CWNvdLagMinutes)) { $newIds.Clear(); $newBodies.Clear() }
    if ($newIds.Count -gt 0) { & $Each $newIds.ToArray() $newBodies.ToArray() }
    return [ordered]@{ Total = $newIds.Count; Oldest = (ConvertFrom-CWTimeText $oldest); Newest = $last; Made = $made }
}

function Get-CWNvdReason {
    # 取得できなかった理由の文「URL: 理由」を、「理由（URL）」に並べ替える。知らせに載るのは、初めの200字まで（CWDetailLength）なので、
    # 長い URL が前にあると、理由が見えない。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $match = [regex]::Match($Text, '(?s)^(https://\S+): (.+)$')
    if (-not $match.Success) { return $Text }
    return $match.Groups[2].Value + '（' + $match.Groups[1].Value + '）'
}

function Read-CWNvdNext {
    # 前の調査の記録（Previous）の続きの位置から End までの変更を、Each に渡す（Read-CWNvdRange）。API から読めなければ、Clear で、先に渡した分を
    # 捨てさせて、かわりに、変更分のファイルで読めるところまでを渡す（7.1 の「API から読めないとき」）。どちらも読めなければ、例外を投げる。
    # 返すもの: @{ Start = 読み始めた更新日時; End = 読み終えた更新日時; Total = 渡した CVE の数; Failure = 使ったファイルの説明と、API から読めなかった
    # 理由。すべて読めたら $null; Place = Failure があるときに、調査の記録に足す項目（7.2 の Covered、Made、Reached） }。Failure があれば、呼び出し側は、
    # 「取得できず」にして、続きの位置を進めない。
    param(
        [Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Previous, [Parameter(Mandatory = $true)][DateTimeOffset]$End,
        [Parameter(Mandatory = $true)][scriptblock]$Each, [Parameter(Mandatory = $true)][scriptblock]$Clear, [Parameter(Mandatory = $true)][string]$Label
    )
    $start = ConvertFrom-CWTimeText ([string]$Previous['Position'])
    # 同じ収集の、前の NVD の調査が、API から読めなかったときは、もう一度は待たない。
    $down = [string]$Context['NvdDown']
    if (-not $down) {
        try { return [ordered]@{ Start = $start; End = $End; Total = (Read-CWNvdRange -Context $Context -Start $start -End $End -Each $Each -Label $Label); Failure = $null; Place = [ordered]@{} } }
        catch {
            if (-not $_.Exception.GetBaseException().Data['CWNvdDown']) { throw }
            $down = Get-CWNvdReason $_.Exception.Message
            $Context['NvdDown'] = $down
        }
    }
    Write-CWProgress $Context ($Label + ': API から読めないので、かわりに、変更分のファイルを読む。理由: ' + $down)
    & $Clear
    # 位置を進めなかった前の調査が、もう読んだ更新日時より前は、渡さない。ファイルの古い中身に、戻さないため。
    $from = $start
    if (Test-CWKey $Previous 'Reached') { $from = ConvertFrom-CWTimeText ([string]$Previous['Reached']) }
    # 読み終えたことは、Reached があるときだけ分かる。外した名前があった回は、ファイルを読んでも、Reached を書かない。
    $known = $null
    if ((Test-CWKey $Previous 'Made') -and (Test-CWKey $Previous 'Reached')) { $known = ConvertFrom-CWTimeText ([string]$Previous['Made']) }
    $now = & $Context.Clock
    try { $file = Read-CWNvdChanges -Context $Context -From $from -Each $Each -Known $known }
    catch {
        $down = '変更分のファイルも読めない: ' + (Get-CWNvdReason $_.Exception.Message) + '。API から読めない理由: ' + $down
        # 前に補えたファイルが、まだ古くなければ、補えている。ファイルの受け取りが1回失敗するたびに、知らせないため。受け取れても読めないときは、
        # NVD の書き方が変わったことがあるので、隠さない。
        if (-not $_.Exception.GetBaseException().Data['CWNvdDown'] -or -not (Test-CWKey $Previous 'Covered') -or -not $Previous['Covered'] -or ($now - (ConvertFrom-CWTimeText ([string]$Previous['Made']))).TotalHours -gt $script:CWNvdChangesHours) { throw $down }
        & $Clear
        return [ordered]@{ Start = $from; End = $from; Total = 0; Failure = $down; Place = [ordered]@{ Covered = $true; Made = $Previous['Made']; Reached = (Format-CWTimeText $from) } }
    }
    $last = $file.Newest
    if ($last -lt $from) { $last = $from }
    # 更新されたばかりの記録は、遅れて現れる。いちばん新しい変更の直前は、次のファイルでも読む（CWNvdLagMinutes と同じ理由）。ファイルが配られた時刻
    # からは、数えない。作られてから配られるまでに、15分かかることがある（15章の実験 BS）。
    $reached = $file.Newest.AddMinutes(-$script:CWNvdLagMinutes)
    if ($reached -lt $from) { $reached = $from }
    $covered = $false
    $made = Format-CWLogTime $Context (Format-CWTimeText $file.Made)
    # 抜けがあるあいだは、読んだ所を進めない。次の調査も、抜けに気づけるように。
    if ($file.Oldest -gt $from) { $reached = $from; $text = '変更分のファイルにあるのは、' + (Format-CWLogTime $Context (Format-CWTimeText $file.Oldest)) + ' から後の変更だけで、それより前が抜けている' }
    elseif (($now - $file.Made).TotalHours -gt $script:CWNvdChangesHours) { $text = '変更分のファイルも、' + $made + ' から、作り直されていない' }
    else { $covered = $true; $text = '変更分のファイル（' + $made + ' に更新）で補った' }
    return [ordered]@{
        Start = $from; End = $last; Total = $file.Total; Failure = ($text + '。API から読めない理由: ' + $down)
        Place = [ordered]@{ Covered = $covered; Made = (Format-CWTimeText $file.Made); Reached = (Format-CWTimeText $reached) }
    }
}

function Read-CWNvdFeeds {
    # 年ごとのファイルのすべてを読み、CVE の ID の一覧と、記録の文の一覧を、Each に渡す（Read-CWNvdRecords）。Label は、進行ログに出す名前。
    # 返すもの: API で続きを取り始める位置。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][scriptblock]$Each, [Parameter(Mandatory = $true)][string]$Label)
    $plan = [ordered]@{ Conditional = $false; Responses = @{} }
    $now = & $Context.Clock
    $year = $now.UtcDateTime.Year
    $newest = $null
    # 新しい年の番号の CVE は、前の年の11月の終わりから公開されることがある。その年のファイルが無い間は、11月1日から取る。
    $early = $null
    if ($now.UtcDateTime.Month -ge 11) { $early = [DateTimeOffset]::new($year, 11, 1, 0, 0, 0, [TimeSpan]::Zero) }
    # くり返しの変数に、引数（Each）と同じ名前を付けない。PowerShell は、名前の大文字と小文字を区別しない。
    for ($one = $script:CWNvdFeedFirstYear; $one -le $year; $one++) {
        $url = $script:CWNvdFeedUrl + $one + '.json.gz'
        try { $response = Get-CWSiteResponse -Context $Context -Plan $plan -Url $url -Packed -LimitSeconds $script:CWNvdFeedLimitSeconds }
        catch {
            # 年が明けて、今の年のファイルがまだ作られていない。
            if ($one -ne $year -or [string]$_.Exception.Data['CWAnswered'] -cnotmatch '^HTTP 404(、HTTP 404)*$') { throw }
            $early = [DateTimeOffset]::new($year - 1, 11, 1, 0, 0, 0, [TimeSpan]::Zero)
            Write-CWProgress $Context ($Label + ': ' + $one + '年のファイルは、まだ無い')
            continue
        }
        $reader = New-CWNvdFeedReader $response.Bytes
        try { $read = Read-CWNvdRecords -Reader $reader -Each $Each }
        finally { $reader.Dispose() }
        if ($read.Count -ne $read.Total) { throw ('NVD の' + $one + '年のファイルに、' + $read.Total + ' 件あるはずの CVE が、' + $read.Count + ' 件しかありません。') }
        if (-not $read.Created) { throw ('NVD の' + $one + '年のファイルに、作られた時刻がありません。') }
        $created = ConvertFrom-CWTimeText $read.Created
        if ($null -eq $newest -or $created -gt $newest) { $newest = $created }
        Write-CWProgress $Context ($Label + ': ' + $one + '年のファイルを読んだ（' + (Format-CWCount $read.Count) + ' 件）')
    }
    $start = $newest.AddDays(-1)
    if ($null -ne $early -and $early -lt $start) { $start = $early }
    return $start
}

function Read-CWNvdAll {
    # NVD のすべての CVE（7.1 の「NVD のすべての CVE を取る回」）。年ごとのファイルのすべてと、その後の変更（End まで。API）を取り、
    # スコアの表と、個別に入れたソフトの名前（Names）に当たる CVE の観測を、同じ応答から取り出す。
    # 返すもの: @{ Start = API で取った範囲の始め; End; Table = CVE -> スコアの文と、直したファイルの名前（Read-CWNvdScores の Table）; Records = 名前に当たった CVE の観測;
    # Unread = 読めない記録; Range = 取った範囲の説明 }。
    param(
        [Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)][DateTimeOffset]$End, [AllowEmptyCollection()][string[]]$Names = @(), [Parameter(Mandatory = $true)][string]$Label
    )
    # 下のブロックは、ほかの関数の中から呼ばれる。その関数の変数と、名前を重ねない。
    $nvdAll = @{ Table = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal); Records = [ordered]@{}; Unread = [ordered]@{} }
    $nvdSearch = New-CWNvdSearch $Names
    $nvdTake = {
        param([string[]]$Ids, [string[]]$Bodies)
        Read-CWNvdScores -Ids $Ids -Bodies $Bodies -Table $nvdAll.Table
        Read-CWNvdNamed -Ids $Ids -Bodies $Bodies -Search $nvdSearch -Found $nvdAll
    }
    $start = Read-CWNvdFeeds -Context $Context -Each $nvdTake -Label $Label
    $range = '年ごとのファイルの ' + (Format-CWCount $nvdAll.Table.Count) + ' 件と、' + (Format-CWLogTime $Context (Format-CWTimeText $start)) + ' からの変更 '
    # 変更は、後から入れるので、ファイルの内容を置き換える。
    $changed = Read-CWNvdRange -Context $Context -Start $start -End $End -Label $Label -Each $nvdTake
    return [ordered]@{ Start = $start; End = $End; Table = $nvdAll.Table; Records = $nvdAll.Records; Unread = [object[]]@($nvdAll.Unread.Values); Range = ($range + (Format-CWCount $changed) + ' 件') }
}

function Test-CWNvdTooSoon {
    # 前の調査が最後まで読めていて、まだ間が空いていないか（7.1）。空いていなければ、進行ログに書く。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Previous, [Parameter(Mandatory = $true)][DateTimeOffset]$Started, [Parameter(Mandatory = $true)][string]$Label)
    if ([string]$Previous['Result'] -cne 'Complete') { return $false }
    $last = ConvertFrom-CWTimeText ([string]$Previous['Started'])
    $next = $last.AddMinutes($script:CWNvdIntervalMinutes)
    # 時計が戻って、前の調査が先の時刻になっているときは、待たずに取る。
    if ($Started -ge $next -or $Started -lt $last) { return $false }
    Write-CWProgress $Context ($Label + ': 今回は取らない。前に取ったのは ' + (Format-CWLogTime $Context ([string]$Previous['Started'])) + '。約2時間おきに取る（次は ' + (Format-CWLogTime $Context (Format-CWTimeText $next)) + ' より後の収集）')
    return $true
}

function Copy-CWNvdPlace {
    # 前の調査の記録（Previous）の、続きの位置、すべてを取った記録、ソフトの名前、もう読んだ更新日時を、Record に写す。次の調査は、同じ所から取り直す（7.1）。
    # 前の記録が無いか、「使わない」なら、写さない。次の調査は、初めてのときと同じに取る（5.5）。
    param([Parameter(Mandatory = $true)]$Record, [AllowNull()]$Previous)
    if ($null -eq $Previous -or [string]$Previous['Result'] -ceq 'Unused') { return }
    foreach ($name in @('Position', 'Base', 'Targets', 'Reached')) { if (Test-CWKey $Previous $name) { $Record[$name] = $Previous[$name] } }
}

function Invoke-CWNvdInvestigation {
    # 1回の調査。Settings は、その回の設定（個別に入れたソフトが、1つ以上ある）。
    # 調査の記録を保存し、@{ RunId; Source; Result } を返す。前の調査から間が空いていなければ、
    # 取らずに、何も返さない（7.1）。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Settings)
    $started = & $Context.Clock
    $id = New-CWStepId $Context
    $record = New-CWSiteRecord -Context $Context -Source 'NVD' -Id $id -Started $started
    $previous = $null
    $old = @{}
    $position = ''
    $base = ''
    $line = $null
    try {
        $previous = Read-CWLatestSite -DataDirectory $Context.DataDirectory -Source 'NVD'
        # 前の記録の続き。「使わない」の後は、初めてのときと同じに取る（5.5）。
        if ($null -ne $previous -and [string]$previous['Result'] -cne 'Unused') {
            foreach ($entry in (Get-CWItems $previous['Targets'])) { $old[(ConvertTo-CWNameWords ([string]$entry['Name']))] = [string]$entry['Since'] }
            $position = [string]$previous['Position']
            $base = [string]$previous['Base']
        }
        # すべてを取った記録が、フォルダーにあるか。無ければ、版か Except を変えた回に読み直すもの（5.5）が無いので、取り直す。
        $whole = -not $position -or -not $base -or -not [IO.File]::Exists((Join-Path (Get-CWSiteFolder $Context.DataDirectory 'NVD') ($base + '.json')))
        $names = [Collections.Generic.List[string]]::new()
        foreach ($target in $Settings.Software) { $names.Add([string]$target.Name); if (-not $old.ContainsKey([string]$target.Key)) { $whole = $true } }
        if (-not $whole -and (Test-CWNvdTooSoon -Context $Context -Previous $previous -Started $started -Label 'NVD の調査')) { return $null }
        $end = $started.AddMinutes(-$script:CWNvdLagMinutes)
        $changed = $null
        # 前に調べた名前の、すべてで読むか。外した名前があるあいだは、もう読んだ更新日時（Reached）を進めない。名前を戻したときに、間の変更を読むため。
        $everyName = $old.Count -eq $names.Count
        if ($whole) {
            Write-CWProgress $Context 'NVD の調査: NVD のすべての CVE を取る（初めてか、ソフトの名前が加わったか、前にすべてを取った記録が無い）。約260 MB あり、時間がかかる'
            $read = Read-CWNvdAll -Context $Context -End $end -Names $names.ToArray() -Label 'NVD の調査'
            # この後の、NVD のスコアの調査が使う。同じものを、2回取らないため。
            $Context['NvdAll'] = [ordered]@{ Start = $read.Start; End = $read.End; Table = $read.Table; Range = $read.Range }
            $start = $read.Start
            $range = $read.Range
        }
        else {
            # ブロックは、ほかの関数の中から呼ばれる。その関数の変数と、名前を重ねない。
            $nvdSearch = New-CWNvdSearch $names.ToArray()
            $nvdFound = @{ Records = [ordered]@{}; Unread = [ordered]@{} }
            $nvdRead = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            $changed = Read-CWNvdNext -Context $Context -Previous $previous -End $end -Label 'NVD の調査' -Each { param([string[]]$Ids, [string[]]$Bodies) $nvdRead.UnionWith($Ids); Read-CWNvdNamed -Ids $Ids -Bodies $Bodies -Search $nvdSearch -Found $nvdFound } -Clear { $nvdFound.Records.Clear(); $nvdFound.Unread.Clear(); $nvdRead.Clear() }
            $read = @{ Records = $nvdFound.Records; Unread = [object[]]@($nvdFound.Unread.Values) }
            # ファイルで補った回は、もう読んだものを渡さないので、前の調査で読めなかった記録を、引き継ぐ。
            if ($changed.Failure) { $read.Unread = [object[]]@($read.Unread) + @(foreach ($entry in (Get-CWItems $previous['Unread'])) { if (-not $nvdRead.Contains([string]$entry['Key'])) { $entry } }) }
            $start = $changed.Start
            $end = $changed.End
            $range = (Format-CWLogTime $Context (Format-CWTimeText $start)) + ' からの変更 ' + (Format-CWCount $changed.Total) + ' 件'
        }
        $record['Start'] = Format-CWTimeText $start
        $record['End'] = Format-CWTimeText $end
        $records = Get-CWSortedRecords $read.Records
        $unread = Get-CWItems $read.Unread
        $record['Count'] = $records.Count
        $record['Records'] = $records
        $record['Unread'] = $unread
        $record['Whole'] = $whole
        $summary = $range + 'のうち、名前に当たった ' + (Format-CWCount $records.Count) + ' 件を記録'
        if ($null -ne $changed -and $changed.Failure) {
            # 変更分のファイルで補った。取れた中身は、判定に使う。
            $record['Result'] = 'Failed'
            $record['Failure'] = $changed.Failure
            Copy-CWNvdPlace -Record $record -Previous $previous
            foreach ($name in $changed.Place.Keys) { $record[$name] = $changed.Place[$name] }
            if (-not $everyName) { $record.Remove('Reached'); if (Test-CWKey $previous 'Reached') { $record['Reached'] = $previous['Reached'] } }
            $line = '取得できず。' + $changed.Failure + '。' + $summary + '。続きの位置は進めない'
        }
        elseif ($unread.Count -eq 0) {
            $record['Result'] = 'Complete'
            # 時計が戻るか、前の調査のすぐ後に動かして、範囲が空だった回は、位置を戻さない。
            $record['Position'] = $record['Start']
            if ($end -gt $start) { $record['Position'] = $record['End'] }
            $record['Base'] = $base
            if ($whole) { $record['Base'] = $id }
            # 最近のものの始め（Since）は、名前が加わった回に決めて、動かさない。
            $since = Format-CWTimeText ($end.AddDays(-$script:CWNvdRecentDays))
            $record['Targets'] = [object[]]@(foreach ($target in $Settings.Software) { $own = $since; if ($old.ContainsKey([string]$target.Key)) { $own = $old[[string]$target.Key] }; [ordered]@{ Name = [string]$target.Name; Since = $own } })
            $line = '最後まで読めた。' + $summary
        }
        else {
            $record['Result'] = 'Partial'
            Copy-CWNvdPlace -Record $record -Previous $previous
            # すべての CVE を取った回は、次も、初めから取り直す。
            if (-not $whole -and $everyName) { $record['Reached'] = $record['End'] }
            $line = '一部を読めず。読めない記録 ' + (Format-CWCount $unread.Count) + ' 件。' + $summary + '。続きの位置は進めない'
        }
    }
    catch {
        $failed = New-CWSiteRecord -Context $Context -Source 'NVD' -Id $id -Started $started
        $failed['Result'] = 'Failed'
        $failed['Failure'] = $_.Exception.Message
        Copy-CWNvdPlace -Record $failed -Previous $previous
        if ($null -ne $previous -and (Get-CWItems $previous['Unread']).Count -gt 0) { $failed['Unread'] = $previous['Unread'] }
        $record = $failed
        $line = '取得できず。' + $_.Exception.Message
    }
    return Save-CWSiteRecord -Context $Context -Record $record -Line $line
}
