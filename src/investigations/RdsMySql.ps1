# AWS から、RDS for MySQL の、どの版でどの CVE が直ったかを受け取って、記録する調査です。
#
# RDS は、AWS が運用するデータベースのサービスです。MySQL の脆弱性は Oracle が発表しますが、
# RDS の修正版は AWS が出します。そこで、AWS の版の一覧のページから、どの版に上げれば直るかを調べます。
# このファイルが受け持つのは、いつ、何を受け取り、どう記録するかです。受け取った中身のどこを読むかは、
# 読む部品（src\sources\RdsMySql.ps1）が受け持ちます。
#
# 設定に MySQL が書いてあれば、収集のたび（平日の日中に30分おき）に動きます。動かすのは、
# 収集の進行役（src\Collect.ps1）です。ページは1つなので、1回頼めば、すべてがそろいます。
#
# 前に受け取ったときから変わっていなければ、受け取りません。前の更新時刻か印を付けて頼み、
# AWS が「変わっていない」と答えたら、そう記録して終わります。ただし、その日の最初の調査では、
# いつもすべてを受け取ります。AWS の「変わっていない」という答えだけに頼らないためです（設計書 7.1）。
#
# 受け取れないとき、読めないときは、次のようにします。
# - ページを受け取れないか、全体が読めなければ、「取得できず」と記録して知らせます。判定は、
#   前に読めた記録を使います。次の収集（30分後）が、すべてを受け取り直します。
# - 一部だけが読めなければ、そこを「読めない記録」として知らせます。ほかの所は使います。
# Oracle の勧告の調査とは、別にしてあります。こちらが失敗しても、MySQL の脆弱性の判定は止まりません。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「RDS の修正版」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

function Invoke-CWRdsMySqlInvestigation {
    # RDS の修正版の調査を、1回行います。結果は records\sites\RdsMySQL に、1つのファイルとして残ります。
    #
    # 受け取る値
    #   Context: 1回の収集で共通に使うもの。記録の場所、時計、通信の道具など
    # 返す値（表）
    #   RunId: この調査の実行ID。記録のファイルの名前になる
    #   Source: 取得元の名前（RdsMySQL）
    #   Result: 結果。Complete（最後まで読めた）、Partial（一部を読めず）、Same（変わっていない）、
    #     Failed（取得できず）のどれか
    param([Parameter(Mandatory = $true)]$Context)
    # 下の { } の中が、この取得元だけの手順です。共通の手順（src\Investigate.ps1 の Invoke-CWListInvestigation）
    # が、これを動かし、返したものを記録に書きます。途中でエラーが起きれば、「取得できず」と記録します。
    return Invoke-CWListInvestigation -Context $Context -Source 'RdsMySQL' -Read {
        param($Context, $Plan, $Previous)
        # ページを頼みます。Plan に入っている前の更新時刻か印が、あれば付きます。「変わっていない」（304）
        # と答えが来たら、ここで終わります。
        $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWRdsUrl
        if ($response.Status -eq 304) { return @{ Same = $true } }
        # 変わっていれば、ページを読み、進行ログに書く文を作って返します。文の例: 直った CVE 179 件（版 37 個）
        $read = ConvertFrom-CWRdsVersions -Text $response.Text
        $summary = '直った CVE ' + (Format-CWCount $read.Records.Count) + ' 件（版 ' + (Format-CWCount $read.Count) + ' 個）'
        return @{ Records = $read.Records; Unread = $read.Unread; Responses = @($response.Entry); Summary = $summary }
    }
}
