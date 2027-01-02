# Oracle から、MySQL の脆弱性の勧告を受け取って、記録する調査です。
#
# Oracle は、製品の脆弱性の勧告を、CSAF という形の文書で出しています。どの CVE が、MySQL のどの版に
# 影響するかと、スコアが分かります。文書の場所は、RSS の一覧に並んでいます。2026-12-25 には34個ありました。
# このファイルが受け持つのは、いつ、何を受け取り、どう記録するかです。中身のどこを読むかは、
# 読む部品が受け持ちます。文書の一覧は src\sources\OracleRss.ps1、文書の中身は src\sources\OracleCsaf.ps1 です。
#
# 設定に MySQL が書いてあれば、収集のたび（平日の日中に30分おき）に動きます。次の順に進めます。
# 1. 文書の一覧と、前に受け取ったすべての文書について、変わったかを確かめる。前の更新時刻か印を付けて頼むので、
#    変わっていなければ、中身を受け取らずに済む
# 2. どれも変わっていなければ、「変わっていない」と記録して終わる
# 3. 1つでも変わっていれば、すべての文書を受け取り直し、CVE ごとに記載を合わせて記録する
#
# 文書を1つずつ確かめるのは、後から直された文書があっても、一覧の日付に表れないことがあるためです。
# すべてを受け取り直すのは、同じ CVE が、いくつもの文書に載ることがあるためです。
# その日の最初の調査では、1 の確かめをせずに、すべてを受け取ります。Oracle の「変わっていない」
# という答えだけに頼らないためです（設計書 7.1）。
#
# 読めないとき、受け取れないときは、次のようにします。
# - 中身を読めない文書と、Oracle が失敗（404 など）を答えた文書は、「読めない記録」として知らせます。
#   読めた文書は使います。
# - Oracle から応答が無いときと、失敗を答えた文書に、合計で3分を超えて費やしたときは、「取得できず」
#   と記録して知らせます。文書の一覧を受け取れないか読めないときと、読めた文書が1つも無いときも、同じです。
#   判定は、前に読めた記録を使います。次の収集（30分後）が、すべてを受け取り直します。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 失敗を答えた文書に使ってよい秒数の、合計（3分）です。応答の無い取得元1つを待つ時間（60秒を3回）
# と同じにしました。失敗を答えた文書は、1つにつき、試し直しの間に約15秒待ちます（設計書 7.1）。
$script:CWOracleRefusedSeconds = 180

function Get-CWOracleRefusal {
    # 文書を受け取れなかったのが、Oracle が「失敗」と答えたためかを調べます。
    #
    # 3回とも、Oracle が 404 などを答えたのなら、試した回ごとの結果の文（「HTTP 404、HTTP 404、HTTP 404」など）
    # を返します。その文書だけの問題とみなして、呼んだ側は、ほかの文書へ進みます。
    # 応答の無い回が1回でもあれば、値なし（$null）を返します。呼んだ側は、調査をやめます。
    # 通信の全体が止まっているときに、文書の数だけ待ち続けないためです（設計書 7.1）。
    # 見分けるための目印（CWAnswered）は、通信の部品（src\Http.ps1）が、エラーに付けています。
    param([Parameter(Mandatory = $true)][Exception]$Problem)
    return $Problem.GetBaseException().Data['CWAnswered']
}

function Get-CWOracleEarlierDocument {
    # 前の調査で分かっている記載を、1つの文書の形にして返します。読めない文書があった回に、
    # 読めた文書と合わせるためのものです。
    #
    # 同じ CVE が、違うスコアで、いくつもの文書に載ることがあります。1つの文書が読めないと、
    # そこにだけあった行とスコアが、消えたように見えます。たとえば CVE-2023-38545 は、
    # 文書を1つ除いて合わせると、スコアが 9.8 から 7.5 に下がりました（実験 Y）。前の記載も合わせれば、
    # そう見えずに済みます（設計書 7.1）。
    #
    # 使うのは、観測（Records）が入っている記録のうち、いちばん新しいものです。無ければ、
    # 値なし（$null）を返します。
    param([Parameter(Mandatory = $true)]$Context)
    $ids = Get-CWStoredIds -Folder (Get-CWSiteFolder $Context.DataDirectory 'OracleMySQL') -Extension '.json' -Pattern $script:CWRunIdPattern
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $record = Read-CWSiteRecord -DataDirectory $Context.DataDirectory -Source 'OracleMySQL' -Id $ids[$i]
        if ($null -eq $record) { continue }
        # 「使わない」と書いた回は、設定に MySQL が無かった回です。そこに来たら、それより前の記録は使わず、
        # 初めてのときと同じに扱います（設計書 5.5）。
        if ([string]$record['Result'] -ceq 'Unused') { return $null }
        if (-not (Test-CWKey $record 'Records')) { continue }
        # 日付を 0001-01-01 にして、いちばん古い文書として扱わせます。リンクと説明の文は、
        # 新しい文書のものが使われるので、いま読めた文書のほうが優先されます。
        return [ordered]@{ Id = ''; Current = '0001-01-01T00:00:00Z'; MySqlProducts = 0; Records = $record['Records']; Unread = @() }
    }
    return $null
}

function Invoke-CWOracleMySqlInvestigation {
    # Oracle の MySQL の調査を、1回行います。結果は records\sites\OracleMySQL に、1つのファイルとして残ります。
    #
    # 受け取る値
    #   Context: 1回の収集で共通に使うもの。記録の場所、時計、通信の道具など
    # 返す値（表）
    #   RunId: この調査の実行ID。記録のファイルの名前になる
    #   Source: 取得元の名前（OracleMySQL）
    #   Result: 結果。Complete（最後まで読めた）、Partial（一部を読めず）、Same（変わっていない）、
    #     Failed（取得できず）のどれか
    param([Parameter(Mandatory = $true)]$Context)
    # 下の { } の中が、この取得元だけの手順です。共通の手順（src\Investigate.ps1 の Invoke-CWListInvestigation）
    # が、これを動かし、返したものを記録に書きます。途中でエラーが起きれば、「取得できず」と記録します。
    return Invoke-CWListInvestigation -Context $Context -Source 'OracleMySQL' -Read {
        param($Context, $Plan, $Previous)
        $rssText = $null
        # まず、変わったかを確かめます。Conditional は、前の値を付けて頼んでよい回のときだけ「はい」です。
        # その日の最初の調査や、前の調査が「取得できず」だったときは、確かめずに、下の受け取りへ進みます。
        if ($Plan.Conditional) {
            # 初めに、文書の一覧を確かめます。一覧が変わっていれば、文書を1つずつ確かめるまでもなく、
            # すべてを受け取り直します。
            $rss = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWOracleRssUrl
            $changed = $rss.Status -ne 304
            if ($changed) { $rssText = $rss.Text }
            else {
                # 一覧が変わっていなければ、前に受け取った文書を、1つずつ確かめます。変わったものが
                # 1つ見つかれば、残りは確かめません。応答が無ければ、エラーとして止めます。
                foreach ($url in $Plan.Responses.Keys) {
                    if ([string]$url -ceq $script:CWOracleRssUrl) { continue }
                    try { $status = (Get-CWSiteResponse -Context $Context -Plan $Plan -Url ([string]$url)).Status }
                    catch {
                        if ($null -eq (Get-CWOracleRefusal $_.Exception)) { throw }
                        # 前の調査でも受け取れなかった文書（Refused の目印がある）が、まだ受け取れないのは、
                        # 変わっていないのと同じです。次の文書へ進みます。前は受け取れた文書が、
                        # 受け取れなくなったのなら、変わったものとします。
                        if (Test-CWKey $Plan.Responses[$url] 'Refused') { continue }
                        $changed = $true
                        break
                    }
                    if ($status -ne 304) { $changed = $true; break }
                }
            }
            if (-not $changed) { return @{ Same = $true } }
        }
        # ここからは、すべてを受け取り直します。前の値は付けません（-Unconditional）。文書の一覧は、
        # 上の確かめで受け取っていれば、それを使います。
        $responses = [Collections.Generic.List[object]]::new()
        if ($null -eq $rssText) {
            $rss = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWOracleRssUrl -Unconditional
            $rssText = $rss.Text
        }
        $responses.Add($rss.Entry)
        # 文書を入れる場所を用意します。documents は読めた文書、broken は読めない記録、refused は、
        # 失敗を答えた文書に費やした時間の合計です。
        $documents = [Collections.Generic.List[object]]::new()
        $broken = [Collections.Generic.List[object]]::new()
        $refused = [TimeSpan]::Zero
        # 一覧にある文書を、1つずつ受け取ります。
        foreach ($url in (ConvertFrom-CWOracleRss -Text $rssText)) {
            $watch = [Diagnostics.Stopwatch]::StartNew()
            try { $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $url -Unconditional }
            catch {
                # 受け取れなかったときです。応答が無いか、費やした時間の合計が上限（3分）を超えたら、
                # エラーとして止めます。そうでなければ、その文書を読めない記録に入れます。CVE の番号の代わりに、
                # 文書のファイルの名前（cspudec2026csaf.json など）を書きます。
                $reason = Get-CWOracleRefusal $_.Exception
                $refused += $watch.Elapsed
                if ($null -eq $reason -or $refused.TotalSeconds -gt $script:CWOracleRefusedSeconds) { throw }
                $broken.Add((New-CWUnread $url.Split('/')[-1] ('文書を受け取れない: ' + $reason)))
                # 次の調査が、この文書をもう一度頼むように、場所を控えに残して、次の文書へ進みます。
                # 更新時刻と印が無いので、次の調査は、前の値を付けずに頼みます。Refused は、
                # 受け取れなかったことの目印です。次の調査の、上の確かめで使います。
                $responses.Add([ordered]@{ Url = $url; LastModified = $null; ETag = $null; Refused = $true })
                continue
            }
            $responses.Add($response.Entry)
            # 受け取れた文書を読みます。次の調査で付ける更新時刻と印は、上の行で控えました。
            try { $documents.Add((ConvertFrom-CWOracleCsaf -Text $response.Text -Url $url)) }
            catch {
                # 中身を読めない文書も、ファイルの名前で、読めない記録に入れます。理由の文からは、
                # 文書の場所（URL）を除きます。ファイルの名前で分かるうえ、知らせに載せられる理由の長さに、
                # 限りがあるためです。
                $reason = $_.Exception.GetBaseException().Message.Replace('Oracle の文書 ' + $url + ': ', '')
                $broken.Add((New-CWUnread $url.Split('/')[-1] ('文書を読めない: ' + $reason)))
            }
        }
        # 読めた文書が1つも無ければ、「取得できず」にします。
        # 読めない文書が1つでもあれば、前の調査の記載も、合わせるものに加えます。
        # すべてを読めた回は、加えません。
        $count = $documents.Count
        if ($count -eq 0) { throw ('Oracle の文書を、1つも読めませんでした。最初の理由: ' + (Get-CWUnreadText $broken[0] -1)) }
        if ($broken.Count -gt 0) {
            $earlier = Get-CWOracleEarlierDocument -Context $Context
            if ($null -ne $earlier) { $documents.Add($earlier) }
        }
        # すべての文書の記載を、CVE ごとに合わせます。文書の中に読めない項目があれば、
        # それも読めない記録に加えます。
        $read = Merge-CWOracleDocuments -Documents $documents.ToArray()
        foreach ($entry in $read.Unread) { $broken.Add($entry) }
        # 進行ログに書く文を作って、読んだ結果を返します。文の例: 850 件（読めた文書 33 個）
        $summary = (Format-CWCount $read.Records.Count) + ' 件（読めた文書 ' + (Format-CWCount $count) + ' 個）'
        return @{ Records = $read.Records; Unread = $broken.ToArray(); Responses = $responses.ToArray(); Summary = $summary }
    }
}
