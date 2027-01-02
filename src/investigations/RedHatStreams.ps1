# Red Hat から、RHEL 8 の部品のサポートが終わる月を受け取って、記録する調査です。
#
# RHEL 8 の部品（Node.js 20 や Python 3.9 など）には、RHEL 8 の本体より先に、サポートが終わるものがあります。
# 終わった部品の脆弱性は、何も届かなくなります。そこで、終わる前と、終わったときに、1回ずつ定期報告で知らせます
# （設計書 7.1）。そのために、部品ごとの終わる月を調べます。
# このファイルが受け持つのは、いつ、何を受け取り、どう記録するかです。受け取った中身のどこを読むかは、
# 読む部品（src\sources\RedHatStreams.ps1）が受け持ちます。
#
# 動くのは、設定の RHEL 8 に、サーバーの一覧（Servers）を書いたときだけです。サーバーに何が入っているかが
# 分からなければ、知らせるものを選べないためです。書いてあれば、収集のたび（平日の日中に30分おき）に動きます。
# ページは1つなので、1回頼めば、すべてがそろいます。
#
# 前に受け取ったときから変わっていなければ、受け取りません。前の更新時刻か印を付けて頼み、
# Red Hat が「変わっていない」と答えたら、そう記録して終わります。ただし、その日の最初の調査では、
# いつもすべてを受け取ります。Red Hat の「変わっていない」という答えだけに頼らないためです（設計書 7.1）。
#
# 受け取れないとき、読めないときは、次のようにします。
# - ページを受け取れないか、全体が読めなければ、「取得できず」と記録して知らせます。期限は、
#   前に読めた記録を使って調べます。次の収集（30分後）が、受け取り直します。
# - 一部の行だけが読めなければ、その行を「読めない記録」として知らせます。ほかの行は使います。
# Red Hat の脆弱性の調査とは、別にしてあります。こちらが失敗しても、脆弱性の判定は止まりません。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「RHEL 8 の部品の期限」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

function Invoke-CWRedHatStreamsInvestigation {
    # RHEL 8 の部品の期限の調査を、1回行います。結果は records\sites\RedHatStreams に、
    # 1つのファイルとして残ります。
    #
    # 受け取る値
    #   Context: 1回の収集で共通に使うもの。記録の場所、時計、通信の道具など
    # 返す値（表）
    #   RunId: この調査の実行ID。記録のファイルの名前になる
    #   Source: 取得元の名前（RedHatStreams）
    #   Result: 結果。Complete（最後まで読めた）、Partial（一部を読めず）、Same（変わっていない）、
    #     Failed（取得できず）のどれか
    param([Parameter(Mandatory = $true)]$Context)
    # 下の { } の中が、この取得元だけの手順です。共通の手順（src\Investigate.ps1 の Invoke-CWListInvestigation）
    # が、これを動かし、返したものを記録に書きます。途中でエラーが起きれば、「取得できず」と記録します。
    return Invoke-CWListInvestigation -Context $Context -Source 'RedHatStreams' -Read {
        param($Context, $Plan, $Previous)
        # ページを頼みます。Plan に入っている前の更新時刻か印が、あれば付きます。「変わっていない」（304）
        # と答えが来たら、ここで終わります。変わっていれば、ページを読んで返します。Summary は、
        # 進行ログに書く文です。例: 部品 76 個の期限
        $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWStreamsUrl
        if ($response.Status -eq 304) { return @{ Same = $true } }
        $read = ConvertFrom-CWRedHatStreams -Text $response.Text
        return @{ Records = $read.Records; Unread = $read.Unread; Responses = @($response.Entry); Summary = '部品 ' + (Format-CWCount $read.Records.Count) + ' 個の期限' }
    }
}
