# AWS から、Amazon Linux 2023 の、修正版がまだ無い脆弱性の情報を受け取って、記録する調査です。
#
# 勧告の一覧（ALAS）に載るのは、修正版が出た脆弱性だけです。まだ無いものは、AWS が CVE ごとに公開している文書
# （VEX）から読みます。文書は約4万個あり、まとめて受け取る方法はありません。
# このファイルが受け持つのは、いつ、何を受け取り、どう記録するかです。文書の中身のどこを読むかは、
# 読む部品（src\sources\AlasVex.ps1）が受け持ちます。
#
# 設定に Amazon Linux 2023 が書いてあれば、収集のたび（平日の日中に30分おき）に動きます。次の順に進めます。
# 1. すべての文書の名前と、変わった時刻の一覧（changes.csv）を頼む。前から変わっていなければ、ここで終わる
# 2. 前に読んだときと比べて、新しい文書と、変わった文書だけを受け取る。初めての回は、
#    すべて受け取る（約4万個、約8分）
# 3. 前の調査で分かっている全体に、いま読んだ文書の分を重ねる。記録には、変わった分だけでなく、
#    今の全体を書く（Records）。どの文書を、いつの時刻で読んだかも書く（Read）。前の記録と同じだった回は、
#    Records を書かない
#
# その日の最初の調査では、changes.csv を必ず受け取り直して、前に読んだものと比べます。AWS の「変わっていない」
# という答えだけに頼らないためです（設計書 7.1）。
#
# 途中で止まった回は、「取得できず」と記録して知らせます。そこまでに読めた分は記録に残すので、次の調査は、
# 続きから受け取ります。判定は、最後まで読めた記録を使い続けます。途中までの分を判定に使うと、
# 一部だけの一覧を「監視の開始」として、何度も知らせることになるためです。
# 読めない文書があれば、その文書だけを「読めない記録」として知らせ、次の調査で、もう一度受け取ります。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「Amazon Linux の VEX」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 1回の調査で、文書を受け取るのに使ってよい時間（分）です。過ぎたら、その回はやめて、続きは、
# 次の調査で受け取ります。次の収集（30分後）を、長く待たせないためです（設計書 7.1）。
$script:CWAlasVexLimitMinutes = 25
# 1度に頼む文書の数です。この数を受け取るごとに読み、要る情報だけを残して、文書の文は捨てます。
# すべての文書（約1.5 GB）を、一度にメモリーに入れないためです。
$script:CWAlasVexBlock = 200
# 「無い」「故障」などと答えられて、受け取れなかった文書の数の上限です。これより多くなったら、続きをやめます。
# 1つの文書を試し直すのに、約15秒かかるためです（設計書 7.1）。
$script:CWAlasVexRefused = 12

function Read-CWAlasVexEarlier {
    # 今の全体が書いてある記録のうち、いちばん新しいものを返します。無ければ、値なし（$null）を返します。
    #
    # 今の全体とは、観測（Records）と、読んだ文書の一覧（Read）のことです。「変わっていない」
    # と書いた回の記録には、観測が入っていません。そこで、入っている記録が見つかるまで、さかのぼります。
    # 途中で止まった回の記録にも、そこまでに読めた分が入っているので、続きから始められます。
    param([Parameter(Mandatory = $true)]$Context)
    $ids = Get-CWStoredIds -Folder (Get-CWSiteFolder $Context.DataDirectory 'AmazonLinuxVEX') -Extension '.json' -Pattern $script:CWRunIdPattern
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $record = Read-CWSiteRecord -DataDirectory $Context.DataDirectory -Source 'AmazonLinuxVEX' -Id $ids[$i]
        if ($null -eq $record) { continue }
        # 「使わない」と書いた回は、設定に Amazon Linux 2023 が無かった回です。そこに来たら、
        # それより前の記録は使わず、初めてのときと同じに扱います（設計書 5.5）。
        if ([string]$record['Result'] -ceq 'Unused') { return $null }
        if ((Test-CWKey $record 'Read') -and (Test-CWKey $record 'Records')) { return $record }
    }
    return $null
}

function Merge-CWAlasVexRows {
    # 前の調査で影響ありだったパッケージの行を、いま読んだ文書に合わせます。
    #
    # 前に影響ありだったパッケージが、新しい文書の「影響あり」から消えていることがあります。そのときは、
    # 次のようにします。
    # - 「影響なし」に書いてあれば、影響なしの行に直す
    # - 「影響なし」にも書いていなければ、修正版が出たときなので、行を残して、消えた目印（Gone）を付ける
    # 前に調査中だったパッケージの行も、同じに扱います。
    # 消えたことだけで、影響が無くなったとは決めません。修正版が出たかは、ALAS の勧告で決めます（設計書 7.1）。
    # 目印のある行は、同じパッケージの勧告の修正版がすべてのサーバーに入ったときに、判定が、
    # 更新済みとして除きます（設計書 7.4）。
    #
    # 受け取る値
    #   Read: いま読んだ文書。読む部品（ConvertFrom-CWAlasVex）が返したもの
    #   Earlier: 同じ CVE の、前の観測
    # 返す値: 行を合わせた観測
    param([Parameter(Mandatory = $true)]$Read, [Parameter(Mandatory = $true)]$Earlier)
    # まず、いま読んだ文書の行を、そのまま入れます。named には、行のあるパッケージの名前を覚えておきます。
    $rows = [Collections.Generic.List[object]]::new()
    $named = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($row in $Read.Observation.Rows) { $rows.Add($row); [void]$named.Add([string]$row['Item']) }
    # 次に、前の行を1つずつ見ます。いま読んだ文書にも行があるパッケージは、そちらを使うので、とばします。
    # 「影響なし」に書いてあれば影響なしの行に直し、そうでなければ、目印を付けて残します。
    foreach ($row in (Get-CWItems $Earlier['Rows'])) {
        if (-not $named.Add([string]$row['Item'])) { continue }
        if ($Read.Clear -ccontains [string]$row['Item']) { $row = [ordered]@{ Name = $row['Name']; Item = $row['Item']; Scope = $null; Status = 'NotAffected' } }
        else { $row = [ordered]@{ Name = $row['Name']; Item = $row['Item']; Scope = $row['Scope']; Status = $row['Status']; Fix = $row['Fix']; Gone = $true }; if (-not $row['Fix']) { $row.Remove('Fix') } }
        $rows.Add($row)
    }
    # いま読んだ文書に行が1つも無ければ、読む部品は、説明とスコアを読んでいません。そこで、前の観測を写し、
    # 行だけを入れ替えます。
    $observation = $Read.Observation
    if ($observation.Rows.Length -eq 0) { $observation = [ordered]@{}; foreach ($name in $Earlier.Keys) { $observation[[string]$name] = $Earlier[$name] } }
    $observation['Rows'] = $rows.ToArray()
    return $observation
}

function Invoke-CWAlasVexInvestigation {
    # Amazon Linux の VEX の調査を、1回行います。結果は records\sites\AmazonLinuxVEX に、
    # 1つのファイルとして残ります。
    #
    # 受け取る値
    #   Context: 1回の収集で共通に使うもの。記録の場所、時計、通信の道具など
    # 返す値（表）
    #   RunId: この調査の実行ID。記録のファイルの名前になる
    #   Source: 取得元の名前（AmazonLinuxVEX）
    #   Result: 結果。Complete（最後まで読めた）、Partial（一部を読めず）、Same（変わっていない）、
    #     Failed（取得できず）のどれか
    param([Parameter(Mandatory = $true)]$Context)
    # 下の { } の中が、この取得元だけの手順です。共通の手順（src\Investigate.ps1 の Invoke-CWListInvestigation）
    # が、これを動かし、返したものを記録に書きます。途中でエラーが起きれば、「取得できず」と記録します。
    # Plan には前の更新時刻と印が、Previous には前の調査の記録が入っています。
    return Invoke-CWListInvestigation -Context $Context -Source 'AmazonLinuxVEX' -Read {
        param($Context, $Plan, $Previous)
        # 文書の一覧（changes.csv）を頼みます。前の調査で読めなかった文書があれば、前の更新時刻や印を付けずに
        # 頼みます（-Unconditional）。一覧が変わっていなくても、その文書をもう一度受け取るためです。
        # 「変わっていない」（304）と答えが来たら、ここで終わります。
        $again = $null -ne $Previous -and (Get-CWItems $Previous['Unread']).Length -gt 0
        $changes = Get-CWSiteResponse -Context $Context -Plan $Plan -Url ($script:CWAlasVexUrl + 'changes.csv') -Unconditional:$again
        if ($changes.Status -eq 304) { return @{ Same = $true } }
        $listed = ConvertFrom-CWAlasVexChanges -Text $changes.Text
        # 前の調査の全体を読み込みます。records は観測、read は、どの文書を、いつの時刻で読んだかの表です。
        # 記録には、read を「2026/cve-2026-12345.json 2026-12-30T00:00:00Z」のような行を並べた文で
        # 残しているので、1行ずつ表に戻します。
        $records = [ordered]@{}
        $read = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
        $earlier = Read-CWAlasVexEarlier -Context $Context
        if ($null -ne $earlier) {
            foreach ($key in $earlier['Records'].Keys) { $records[[string]$key] = $earlier['Records'][$key] }
            foreach ($line in ([string]$earlier['Read']).Split([char[]]@("`n"), [StringSplitOptions]::RemoveEmptyEntries)) { $parts = $line.Split(' '); $read[$parts[0]] = $parts[1] }
        }
        # 受け取る文書を選びます。前に読んでいないものと、一覧の時刻が前と違うものの、すべてです。
        # 「前より新しい時刻のもの」だけを選ぶと、後から加わった、時刻の古い文書を見落とします。
        $wanted = [Collections.Generic.List[string]]::new()
        foreach ($name in $listed.Keys) { $was = $null; if (-not $read.TryGetValue($name, [ref]$was) -or $was -cne $listed[$name]) { $wanted.Add($name) } }
        if ($wanted.Count -gt $script:CWAlasVexBlock) { Write-CWProgress $Context ('Amazon Linux の VEX の調査: ' + (Format-CWCount $wanted.Count) + ' 個の文書を取る') }
        # ここから、200個ずつ受け取って読みます。begun は始めた時刻、refused は受け取れなかった文書の数、
        # stopped は途中でやめる理由です。やめる理由ができたら、くり返しを終えます。
        $unread = [Collections.Generic.List[object]]::new()
        $begun = & $Context.Clock
        $refused = 0
        $stopped = $null
        for ($at = 0; $at -lt $wanted.Count -and $null -eq $stopped; $at += $script:CWAlasVexBlock) {
            # 次の200個の場所を並べて、まとめて頼みます。通信の部品（src\Http.ps1）が、
            # 16個ずつ同時に受け取ります。
            $urls = [Collections.Generic.List[string]]::new()
            foreach ($name in $wanted.GetRange($at, [Math]::Min($script:CWAlasVexBlock, $wanted.Count - $at))) { $urls.Add($script:CWAlasVexUrl + $name) }
            $response = & $Context.Fetch @{ Urls = $urls.ToArray() }
            # 受け取った文書を1つずつ読みます。文書の名前（2026/cve-2026-12345.json など）から、
            # CVE の番号（CVE-2026-12345）を作ります。
            foreach ($item in $response['Items']) {
                $name = ([string]$item['Url']).Substring($script:CWAlasVexUrl.Length)
                $cve = $name.Substring(5, $name.Length - 10).ToUpperInvariant()
                # 受け取れなかった文書と、読めない文書は、読めない記録に入れて、次の文書へ進みます。
                # read には書かないので、次の調査が、もう一度受け取ります。
                if ($null -ne $item['Refused']) { $refused++; $unread.Add((New-CWUnread $cve ('文書を受け取れない: ' + $item['Refused']))); continue }
                try { $document = ConvertFrom-CWAlasVex -Text $item['Text'] -Cve $cve }
                catch { $unread.Add((New-CWUnread $cve ('文書を読めない: ' + $_.Exception.GetBaseException().Message))); continue }
                # 読めた文書を、全体に重ねます。前からある CVE なら、前の行と合わせます。初めて見る CVE は、
                # 影響ありか調査中の行があるときだけ加えます。終わったら、いつの時刻の文書を読んだかを、
                # read に書きます。
                if ($records.Contains($cve)) { $records[$cve] = Merge-CWAlasVexRows -Read $document -Earlier $records[$cve] }
                elseif ($document.Observation.Rows.Length -gt 0) { $records[$cve] = $document.Observation }
                $read[$name] = $listed[$name]
            }
            # 200個を終えるたびに、続きをやめるかを決めます。やめるのは、次のどれかのときです。
            # - 応答が無く、通信の部品が途中でやめた
            # - 受け取れなかった文書が、上限（12個）を超えた
            # - まだ残りがあり、使ってよい時間（25分）を過ぎた
            # どれでもなければ、次の200個へ進みます。4,000個ごとに、どこまで進んだかを進行ログに書きます。
            $stopped = $response['Stopped']
            $done = [Math]::Min($at + $script:CWAlasVexBlock, $wanted.Count)
            if ($null -eq $stopped -and $refused -gt $script:CWAlasVexRefused) { $stopped = '失敗を答えた文書が、' + $refused + ' 個になった' }
            if ($null -eq $stopped -and $done -lt $wanted.Count -and ((& $Context.Clock) - $begun).TotalMinutes -ge $script:CWAlasVexLimitMinutes) { $stopped = $script:CWAlasVexLimitMinutes.ToString() + '分で、読み終えなかった' }
            if ($done % 4000 -eq 0) { Write-CWProgress $Context ('Amazon Linux の VEX の調査: ' + (Format-CWCount $done) + ' 個まで取った') }
        }
        # 次の調査が比べるための文を作ります。どの文書を、いつの時刻で読んだかを、1行に1つ書きます。
        # 一覧の並びが変わっても同じ文になるように、名前の順に並べます。
        $lines = [Collections.Generic.List[string]]::new()
        foreach ($name in $listed.Keys) { $was = $null; if ($read.TryGetValue($name, [ref]$was)) { $lines.Add($name + ' ' + $was) } }
        $lines.Sort([StringComparer]::Ordinal)
        $mark = $lines.ToArray() -join "`n"
        # 途中でやめたときは、残りの数を数えて、エラーとして知らせます。そこまでに読めた分を、
        # エラーに付けて渡します（CWKeep）。共通の手順が、「取得できず」の記録に、それも書きます。
        if ($null -ne $stopped) {
            $left = 0
            foreach ($name in $wanted) { $was = $null; if (-not $read.TryGetValue($name, [ref]$was) -or $was -cne $listed[$name]) { $left++ } }
            $problem = [InvalidOperationException]::new('残り ' + (Format-CWCount $left) + ' 個の文書を確かめていない（' + $stopped + '）。次の収集で、続きから取る')
            $problem.Data['CWKeep'] = [ordered]@{ Records = (Get-CWSortedRecords $records); Read = $mark }
            throw $problem
        }
        # 途中でやめずに終えたときは、今の全体を返します。進行ログに書く文の例: 4,480 件（取った文書 40,619 個、
        # 一覧の文書 40,619 個）
        $summary = (Format-CWCount $records.Count) + ' 件（取った文書 ' + (Format-CWCount $wanted.Count) + ' 個、一覧の文書 ' + (Format-CWCount $listed.Count) + ' 個）'
        return @{ Records = $records; Unread = $unread.ToArray(); Responses = @($changes.Entry); Extra = [ordered]@{ Read = $mark }; Summary = $summary }
    }
}
