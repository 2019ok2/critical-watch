# CISA から、実際に悪用されたことが確認された脆弱性の一覧（KEV）を受け取って、記録する調査です。
#
# KEV は、アメリカの政府機関 CISA が出しています。載っている CVE は、もう攻撃に使われています。そこで、
# 監視製品に関係すれば、評価やスコアにかかわらず、すぐに知らせます（設計書 5.1）。
# このファイルが受け持つのは、いつ、何を受け取り、どう記録するかです。受け取った中身のどこを読むかは、
# 読む部品（src\sources\CisaKev.ps1）が受け持ちます。
#
# どの製品を監視していても使うので、収集のたび（平日の日中に30分おき）に、いつも動きます。動かすのは、
# 収集の進行役（src\Collect.ps1）です。一覧は1つのファイルなので、1回頼めば、すべてがそろいます。
#
# 前に受け取ったときから変わっていなければ、受け取りません。前の更新時刻か印を付けて頼み、
# CISA が「変わっていない」と答えたら、そう記録して終わります。ただし、その日の最初の調査では、
# いつもすべてを受け取ります。CISA の「変わっていない」という答えだけに頼らないためです（設計書 7.1）。
#
# 受け取れないとき、読めないときは、次のようにします。
# - 一覧を受け取れないか、全体が読めなければ、「取得できず」と記録して知らせます。判定は、
#   前に読めた記録を使います。次の収集（30分後）が、すべてを受け取り直します。
# - 一部の項目だけが読めなければ、その項目を「読めない記録」として知らせます。ほかの項目は使います。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

function Invoke-CWCisaKevInvestigation {
    # CISA KEV の調査を、1回行います。結果は records\sites\CISAKEV に、1つのファイルとして残ります。
    #
    # 受け取る値
    #   Context: 1回の収集で共通に使うもの。記録の場所、時計、通信の道具など
    # 返す値（表）
    #   RunId: この調査の実行ID。記録のファイルの名前になる
    #   Source: 取得元の名前（CISAKEV）
    #   Result: 結果。Complete（最後まで読めた）、Partial（一部を読めず）、Same（変わっていない）、
    #     Failed（取得できず）のどれか
    param([Parameter(Mandatory = $true)]$Context)
    # 下の { } の中が、この取得元だけの手順です。共通の手順（src\Investigate.ps1 の Invoke-CWListInvestigation）
    # が、これを動かし、返したものを記録に書きます。途中でエラーが起きれば、「取得できず」と記録します。
    return Invoke-CWListInvestigation -Context $Context -Source 'CISAKEV' -Read {
        param($Context, $Plan, $Previous)
        # 一覧を頼みます。Plan に入っている前の更新時刻か印が、あれば付きます。「変わっていない」（304）
        # と答えが来たら、ここで終わります。変わっていれば、読んだ観測と、次の調査で付ける更新時刻と印
        # （Entry）を返します。
        $response = Get-CWSiteResponse -Context $Context -Plan $Plan -Url $script:CWKevUrl
        if ($response.Status -eq 304) { return @{ Same = $true } }
        $read = ConvertFrom-CWKevCatalog -Text $response.Text
        return @{ Records = $read.Records; Unread = $read.Unread; Responses = @($response.Entry) }
    }
}
