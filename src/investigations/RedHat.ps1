# Red Hat から、すべての CVE を載せたファイルを受け取って、RHEL 8 の脆弱性を記録する調査です。
#
# Red Hat は、扱うすべての CVE（約7.2万件）を、1つのファイル（cvemap.xml）で公開しています。
# どの製品のどのパッケージに影響するか、修正版が出ているか、評価とスコアが分かります。
# このファイルが受け持つのは、いつ、何を受け取り、どう記録するかです。受け取った中身のどこを読むかは、
# 読む部品（src\sources\RedHatCveMap.ps1）が受け持ちます。
#
# 設定に RHEL 8 が書いてあれば、収集のたび（平日の日中に30分おき）に動きます。動かすのは、
# 収集の進行役（src\Collect.ps1）です。1回頼めば、すべてがそろいます。
# ファイルは、縮めた形（gzip）のまま受け取ります。約47 MB で、元に戻すと約500 MB になります。
# 戻したものをまとめてメモリーに入れないように、読む部品が、少しずつ戻しながら読みます。
#
# 記録には、主に次のものを書きます。
# - 観測: RHEL 8 の行に、影響ありか調査中がある CVE の情報です。
# - 影響なしだけの CVE の番号: RHEL 8 の行が、影響なしだけの CVE です。前は影響ありだったものが
#   訂正されたことを、判定が知るために使います。
# - ファイルが作られた時刻: 古いままのファイルに気づくために使います。ここでは調べません。すべての調査の後に、
#   収集の進行役（src\Collect.ps1）が調べます。調査を始めた時刻より24時間を超えて古いか、時刻を読めなければ、
#   警告として知らせます。
#
# 前に受け取ったときから変わっていなければ、受け取りません。前の更新時刻か印を付けて頼み、
# Red Hat が「変わっていない」と答えたら、そう記録して終わります。Red Hat は、ファイルを作り直す間隔を
# 公表していません。2026-12-31 から翌日にかけては、1時間ごとでした（実験 BK）。6時間を超えて、
# 作り直されなかった日もあります（実験 S）。受け取って読んでも、RHEL 8 の内容が前と同じなら、観測は書かずに、
# 前の記録と同じだったことと、今回のファイルの時刻などを書きます。
# その日の最初の調査では、いつも受け取ります。Red Hat の「変わっていない」という答えだけに
# 頼らないためです（設計書 7.1）。
#
# 受け取れないとき、読めないときは、次のようにします。
# - ファイルを受け取れないか、全体が読めなければ、「取得できず」と記録して知らせます。判定は、
#   前に読めた記録を使います。次の収集（30分後）が、受け取り直します。
# - 一部の CVE だけが読めなければ、その CVE を「読めない記録」として知らせます。ほかの CVE は使います。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「Red Hat のファイル」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 受け取りに使ってよい秒数（5分）です。試し直しと、その間の待ち時間も含めます。Red Hat が遅い日に、
# 最初の判定と知らせを、それより長く待たせないためです（設計書 7.1）。
$script:CWRedHatLimitSeconds = 300

function Get-CWRedHatFileText {
    # ファイルがいつ作られたものかを、進行ログに書く文にして返します。例: ファイルは 09:12 の時点（51分前）
    # どれだけ新しい情報を使ったかを、ログを読む人が確かめられるようにするためです。
    #
    # 受け取る値
    #   Updated: ファイルが作られた時刻。読めなかったときは値なしで、「ファイルの時点は読めない」という文を返す
    param([Parameter(Mandatory = $true)]$Context, [AllowNull()]$Updated)
    if (-not $Updated) { return 'ファイルの時点は読めない' }
    $age = (& $Context.Clock) - (ConvertFrom-CWTimeText ([string]$Updated))
    return 'ファイルは ' + (Format-CWLogTime $Context $Updated) + ' の時点（' + (Format-CWAgo $age) + '）'
}

function Invoke-CWRedHatInvestigation {
    # Red Hat の調査を、1回行います。結果は records\sites\RedHat に、1つのファイルとして残ります。
    #
    # 受け取る値
    #   Context: 1回の収集で共通に使うもの。記録の場所、時計、通信の道具など
    # 返す値（表）
    #   RunId: この調査の実行ID。記録のファイルの名前になる
    #   Source: 取得元の名前（RedHat）
    #   Result: 結果。Complete（最後まで読めた）、Partial（一部を読めず）、Same（変わっていない）、
    #     Failed（取得できず）のどれか
    param([Parameter(Mandatory = $true)]$Context)
    # 下の { } の中が、この取得元だけの手順です。共通の手順（src\Investigate.ps1 の Invoke-CWListInvestigation）
    # が、これを動かし、返したものを記録に書きます。途中でエラーが起きれば、「取得できず」と記録します。
    return Invoke-CWListInvestigation -Context $Context -Source 'RedHat' -Read {
        param($Context, $Plan, $Previous)
        # ファイルを頼みます。-KeepGzip は縮めたまま受け取る指定、-LimitSeconds は使ってよい時間の上限です。
        # 「変わっていない」（304）と答えが来たら、ここで終わります。そのときも、前に受け取ったファイルの
        # 時点を、進行ログに添えます（Tail）。
        $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWRedHatCveMapUrl -KeepGzip -LimitSeconds $script:CWRedHatLimitSeconds
        if ($response.Status -eq 304) { return @{ Same = $true; Tail = (Get-CWRedHatFileText -Context $Context -Updated $Previous['Updated']) } }
        # 受け取ったデータを読む部品に渡して、RHEL 8 に関係する CVE を取り出します。
        $stream = [IO.MemoryStream]::new([byte[]]$response.Bytes, $false)
        try { $read = ConvertFrom-CWRedHatCveMap -Stream $stream }
        finally { $stream.Dispose() }
        # 進行ログに書く文を作ります。例: ファイルは 09:12 の時点（51分前）。72,133 件のうち、
        # 監視製品に影響ありの 19,399 件を記録
        $file = Get-CWRedHatFileText -Context $Context -Updated $read.Updated
        $summary = $file + '。' + (Format-CWCount $read.Total) + ' 件のうち、監視製品に影響ありの ' + (Format-CWCount $read.Records.Count) + ' 件を記録'
        # 読んだ結果を返します。Cleared は影響なしだけの CVE の番号です。Extra は、記録に書き加えるもの
        # （ファイルが作られた時刻と、ファイルにある CVE の数）です。What と Tail は、
        # 内容が前と同じだったときの、進行ログの文に使われます。
        return @{
            Records = $read.Records; Unread = $read.Unread; Cleared = $read.Cleared; Responses = @($response.Entry)
            Extra = [ordered]@{ Updated = $read.Updated; Total = $read.Total }
            Summary = $summary; What = 'RHEL 8 の内容'; Tail = $file
        }
    }
}
