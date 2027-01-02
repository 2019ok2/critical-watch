# AWS から、Amazon Linux 2023 の勧告の一覧を受け取って、記録する調査です。
#
# 勧告（ALAS）は、AWS が修正版を出したときのお知らせです。どのパッケージの修正版が出て、
# どの CVE が直るかが分かります。
# このファイルが受け持つのは、いつ、何を受け取り、どう記録するかです。受け取った中身のどこを読むかは、
# 読む部品（src\sources\Alas.ps1）が受け持ちます。
#
# 設定に Amazon Linux 2023 が書いてあれば、収集のたび（平日の日中に30分おき）に動きます。動かすのは、
# 収集の進行役（src\Collect.ps1）です。受け取るものは、2つあります。
# - 勧告の一覧: すべての勧告が載っている、RSS という形の1つのファイルです。約1.9 MB あります。
# - 更新情報: 勧告ごとに、パッケージの名前と、修正版の版が書いてあるファイルです。約2.7 MB あります。
#   サーバーが更新済みかを決めるのに使います（設計書 7.4）。
#
# 前に受け取ったときから変わっていなければ、受け取りません。前の更新時刻か印を付けて頼み、
# AWS が「変わっていない」と答えたら、そう記録して終わります。ただし、その日の最初の調査では、
# いつもすべてを受け取ります。AWS の「変わっていない」という答えだけに頼らないためです（設計書 7.1）。
# 記録を作る、前の記録と比べる、という手順は、どの取得元にも共通で、src\Investigate.ps1 にあります。
#
# 受け取れないとき、読めないときは、次のようにします。
# - 勧告の一覧を受け取れないか、全体が読めなければ、「取得できず」と記録して知らせます。判定は、
#   前に読めた記録を使います。次の収集（30分後）が、すべてを受け取り直します。
# - 一部の勧告だけが読めなければ、その勧告を「読めない記録」として知らせます。ほかの勧告は使います。
# - 更新情報だけを受け取れなくても、勧告は知らせます。修正版の版は、前に受け取れたものだけを使います。
#   新しい勧告は版が分からないので、サーバーが更新済みでも、知らせます。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

function Read-CWAlasEarlierFixes {
    # 前の調査で分かった修正版の名前を、勧告ごとに集めて返します。
    #
    # 更新情報が変わっていない回は、更新情報を受け取りません。代わりに、前の記録に書いてある名前を使います。
    # 勧告の修正版の版は、後から変わらないので、前のもので足ります（設計書 7.1）。
    #
    # 返す値: 勧告の ID を見出しにした、修正版の名前（openssl-1:3.0.8-1.amzn2023.0.5 など）の表。
    # 使える記録が無ければ、空の表
    param([Parameter(Mandatory = $true)]$Context)
    $texts = @{}
    $ids = Get-CWStoredIds -Folder (Get-CWSiteFolder $Context.DataDirectory 'AmazonLinux2023') -Extension '.json' -Pattern $script:CWRunIdPattern
    # 記録を、新しいものから順に見ます。「変わっていない」や「取得できず」だった回の記録には、観測（Records）
    # が入っていないので、とばします。
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $record = Read-CWSiteRecord -DataDirectory $Context.DataDirectory -Source 'AmazonLinux2023' -Id $ids[$i]
        if ($null -eq $record -or -not (Test-CWKey $record 'Records')) { continue }
        # 勧告の観測（名前が ALAS で始まるもの）から、修正版の名前を取り出します。行の Scope が
        # 「openssl-1:3.0.8-1.amzn2023.0.5、ALAS2023-2026-1234」のように2つに分かれていれば、
        # 1つ目が修正版の名前です。勧告の ID だけなら、版が分からなかった勧告なので、入れません。
        foreach ($key in $record['Records'].Keys) {
            if (-not ([string]$key).StartsWith('ALAS', [StringComparison]::Ordinal)) { continue }
            $parts = ([string](Get-CWItems $record['Records'][$key]['Rows'])[0]['Scope']).Split([char]'、')
            if ($parts.Length -eq 2) { $texts[[string]$key] = $parts[0] }
        }
        # 観測のある記録を1つ読めば足ります。それより古い記録は見ません。
        break
    }
    return $texts
}

function Get-CWAlasUpdates {
    # 更新情報を、AWS のパッケージの置き場から受け取って、読みます。
    #
    # 更新情報の場所は、置き場の目録（repomd.xml）に書いてあります。目録には、中身から計算した値（SHA-256）
    # も書いてあるので、正しく受け取れたかを確かめられます。うまくいかなければ、エラーとして止めます。
    # 呼んだ側は、それを読めない記録にして、勧告の調査を続けます。
    #
    # 受け取る値
    #   Mirror: 置き場の今の場所を書いた1行（mirror.list の中身）
    # 返す値: 勧告ごとの、パッケージの名前と版の表。src\sources\Alas.ps1 の ConvertFrom-CWAlasUpdates が作る
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Plan, [Parameter(Mandatory = $true)][string]$Mirror)
    # 決まった場所の形でなければ、止めます。1行に書いてある場所へ、確かめずに受け取りに行かないためです。
    $place = $Mirror.Trim()
    if ($place -cnotmatch $script:CWAlasMirrorPattern) { throw ('Amazon のパッケージの置き場の場所が、決まった形ではありません: ' + $place) }
    $place = $place.TrimEnd('/') + '/repodata/'
    # 目録を受け取り、更新情報の SHA-256 と、ファイルの名前を取り出します。-Unconditional は、
    # 前の更新時刻や印を付けずに頼む指定です。目録には、たとえば次の順に書いてあります。
    # 例: <data type="updateinfo">
    # 例: <checksum type="sha256">（64文字の英数字）</checksum>
    # 例: <location href="repodata/updateinfo.xml.gz"/>
    $index = [regex]::Match((Get-CWSiteResponse -Context $Context -Plan $Plan -Url ($place + 'repomd.xml') -Unconditional).Text, '(?s)<data type="updateinfo">.*?<checksum type="sha256">([0-9a-f]{64})</checksum>.*?<location href="repodata/([A-Za-z0-9._-]+)"')
    if (-not $index.Success) { throw 'Amazon のパッケージの置き場の目録に、更新情報がありません。' }
    # 更新情報を受け取ります。縮めたファイル（gzip）そのものが置いてあるので、-Packed を付けて、
    # 受け取ったままのデータで返してもらいます。
    $bytes = [byte[]](Get-CWSiteResponse -Context $Context -Plan $Plan -Url ($place + $index.Groups[2].Value) -Packed -Unconditional).Bytes
    # 受け取ったデータの SHA-256 を計算して、目録の値と比べます。違えば、壊れているか、
    # 目録と別のものなので、使いません。
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
    if ($digest -cne $index.Groups[1].Value) { throw 'Amazon の更新情報の中身が、目録の値と違います。' }
    return (ConvertFrom-CWAlasUpdates -Bytes $bytes)
}

function Invoke-CWAlasInvestigation {
    # Amazon Linux 2023 の勧告の調査を、1回行います。結果は records\sites\AmazonLinux2023 に、
    # 1つのファイルとして残ります。
    #
    # 受け取る値
    #   Context: 1回の収集で共通に使うもの。記録の場所、時計、通信の道具など
    # 返す値（表）
    #   RunId: この調査の実行ID。記録のファイルの名前になる
    #   Source: 取得元の名前（AmazonLinux2023）
    #   Result: 結果。Complete（最後まで読めた）、Partial（一部を読めず）、Same（変わっていない）、
    #     Failed（取得できず）のどれか
    param([Parameter(Mandatory = $true)]$Context)
    # 下の { } の中が、この取得元だけの手順です。共通の手順（Invoke-CWListInvestigation）が、これを動かし、
    # 返したものを記録に書きます。途中でエラーが起きれば、「取得できず」と記録します。
    # { } の中の Plan には、前の更新時刻と印、それを付けて頼むかどうかが入っています。
    return Invoke-CWListInvestigation -Context $Context -Source 'AmazonLinux2023' -Read {
        param($Context, $Plan, $Previous)
        # 勧告の一覧（RSS）を頼みます。付ける値があれば、頼むときに付きます。
        $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWAlasUrl
        # 次に、更新情報が変わったかを調べます。updates は受け取った更新情報、entry は次の調査で付ける更新時刻と
        # 印、failure は受け取れなかった理由を入れる場所です。
        $updates = $null
        $entry = $null
        $failure = $null
        # 先に、置き場の今の場所を書いた1行（mirror.list）を頼みます。置き場の場所は、
        # 中身が変わるたびに変わります。この1行が変わっていなければ（304）、更新情報も変わっていません。
        # 変わっていれば、新しい場所から更新情報を受け取ります。
        # 失敗しても、ここでは止めません。理由を覚えておき、勧告の一覧を読み進めます。
        try {
            $mirror = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWAlasMirrorUrl
            if ($mirror.Status -eq 304) { $entry = $Plan.Responses[$script:CWAlasMirrorUrl] }
            else { $updates = Get-CWAlasUpdates -Context $Context -Plan $Plan -Mirror $mirror.Text; $entry = $mirror.Entry }
        }
        catch { $failure = $_.Exception.Message }
        # 勧告の一覧が変わっていないときです。更新情報も変わらず、失敗も無ければ、「変わっていない」
        # と答えて終わります。
        # 更新情報だけが変わったときと、受け取れなかったときは、観測を作り直して記録します。そのために、
        # 前の値を付けずに（-Unconditional）、勧告の一覧を受け取り直します。
        if ($response.Status -eq 304) {
            if ($null -eq $updates -and $null -eq $failure) { return @{ Same = $true } }
            $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWAlasUrl -Unconditional
        }
        # 勧告の一覧を読んで、観測にします。修正版の名前は、前の調査で分かったものから始めます。
        $read = ConvertFrom-CWAlasList -Text $response.Text
        $texts = Read-CWAlasEarlierFixes -Context $Context
        # 更新情報を受け取っていれば、そこに載っている勧告の、修正版の名前を、新しいものに置き換えます。
        # 新しい更新情報から版を決められない勧告は、前の名前も使いません。
        if ($null -ne $updates) {
            foreach ($id in $updates.Keys) {
                if (-not $read.Records.Contains($id)) { continue }
                $text = Get-CWAlasFixText -Updates $updates -Advisory $id -Package ([string]$read.Records[$id]['Rows'][0]['Item'])
                if ($text) { $texts[$id] = $text } else { $texts.Remove($id) }
            }
        }
        Add-CWAlasFixes -Records $read.Records -Texts $texts
        $unread = Get-CWItems $read.Unread
        # 更新情報を受け取れなかったことは、読めない記録に1件加えて知らせます。このとき entry は空のままなので、
        # 次の調査は、置き場の場所の1行から、もう一度受け取ります。
        if ($null -ne $failure) { $unread += (New-CWUnread $null ('修正版の版（AWS の更新情報）を取れない。前に取れた版だけを使い、新しい勧告は、更新済みでも知らせる: ' + $failure)) }
        # 進行ログに書く文を作って、読んだ結果を返します。文の例: 16,147 件（勧告 3,429 件と、
        # 勧告に載っている CVE。修正版の版が分かる勧告 2,606 件）
        $summary = (Format-CWCount $read.Records.Count) + ' 件（勧告 ' + (Format-CWCount $read.Advisories) + ' 件と、勧告に載っている CVE。修正版の版が分かる勧告 ' + (Format-CWCount $texts.Count) + ' 件）'
        return @{ Records = $read.Records; Unread = $unread; Responses = @(@($response.Entry, $entry) | Where-Object { $null -ne $_ }); Summary = $summary }
    }
}
