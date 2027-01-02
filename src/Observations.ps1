# 取得元から受け取った情報を、どの取得元にも共通の形にそろえるための部品です。
#
# 情報の書き方は、取得元ごとに違います。そこで、読む部品（src\sources フォルダーのファイル）が、同じ形の「観測」
# （脆弱性1件分の情報）に直します。こうすると、知らせるかどうかを決める判定（src\Judge.ps1）は、
# 取得元ごとに読み方を変えずに済みます。ただし、RDS の修正版、RHEL 8 の部品の期限、NVD のスコアは、
# 観測ではなく、要る値だけの簡単な形にします。
# このファイルには、観測の形と、受け取った情報の項目を確かめながら取り出す道具を置いています。
#
# 読む部品は、ファイルにもインターネットにも触れません。調査（src\investigations フォルダーのファイル）
# が受け取った中身を、渡されて読むだけです。JSON という形の文字を読み解くのは、保存の部品（src\Store.ps1）です。
# ここでは、読み解いた後のものを扱います。
#
# 読むときの決まりは、どの取得元にも同じです。
# - 1件分の情報が、決まった形になっていなければ、その1件だけを「読めない記録」とし、番号と理由を残します
#   （Unread）。ほかの情報は、そのまま使います。1件のために全体を止めないためと、重大な脆弱性を、
#   黙って読み落とさないためです。
# - 全体の形が違えば（JSON でない、一覧が無い、など）、どの1件も読めません。エラーとして止め、
#   その回のその取得元を「取得できず」にします（設計書 5.6）。Oracle の勧告と、Amazon Linux の VEX は、
#   いくつもの文書に分かれています。そこで、形の違う文書だけを「読めない記録」にします。
# - 取り出す項目は、取得元が公開している仕様に照らして確かめます。必ずあるはずの項目が無いときと、値なし（null）
#   と書いてあるときは、読めないものとします。
# - 省略してよい項目が無いときは、「記載なし」とします。観測の Scores、Ratings、Rows を、値なし（$null）
#   にします。判定は、その取得元が前に書いたものを使い続けます（設計書 5.2）。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「取得元の応答から観測を作る」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 数と日時を、PC の言語や地域の設定に左右されずに、いつも同じ書き方で読み書きするための指定です。
$script:CWObservationInvariant = [Globalization.CultureInfo]::InvariantCulture
# CVE の番号かどうかを見分けるための、文字の並びの型（正規表現）です。「CVE-」、4つの数字の年、「-」、
# 4つ以上の数字の順に並ぶものに当たります。例: CVE-2026-12345
$script:CWCvePattern = '^CVE-[0-9]{4}-[0-9]{4,}$'

function New-CWObservation {
    # 中身の入っていない観測を1つ作って返します。読む部品が、取得元の情報から分かったことを、
    # ここに書き込んでいきます。
    #
    # 観測が持つ値
    #   Published: 公開日
    #   Description: 説明の文
    #   Url: くわしい情報のあるページの URL
    #   Scores: CVSS のスコアの一覧。1つは、付けた組織（Scorer）、CVSS の版（Version）、値（Score）を持つ
    #   Ratings: 評価（Critical など）の一覧。1つは、付けた組織（Rater）と、評価の語（Level）を持つ
    #   KevAdded: CISA KEV に載った日
    #   Rejected: 取り下げられた CVE なら「はい」
    #   Rows: 行の一覧。1つは「どの製品に、どう影響するか」の1つ分で、次の値を持つ
    #     Name: 取得元が書いた製品名
    #     Item: 設定の Except に書いた名前と比べるための名前。パッケージの名前など
    #       （設計書 7.1 の「除くときの名前」）
    #     Scope: 影響する版や、パッケージの範囲
    #     Status: Affected（影響あり）、UnderInvestigation（調査中）、NotAffected（影響なし）のどれか。
    #       このシステムの知らない語を、取得元が書いていれば、その語のまま
    #     Fix: 修正版の有無。Fixed（出ている）、Pending（まだ無い）、NoPlan（直す予定が無い）のどれか。
    #       Red Hat と AWS の行にある。無ければ「不明」とする（設計書 5.1）
    #     Level: Red Hat が、その行だけに付けた評価。付いていないことがある
    #
    # 取得元によっては、ほかの値が加わります。
    # - 観測に: Red Hat の回避策の文（Mitigation）、Oracle の勧告にあるサーバー本体の系列（Series）、
    #   ALAS の勧告に載っている CVE の一覧（Cves）、NVD がその情報を最後に変えた日時（Modified）
    # - 行に: NVD の、版と比べるための値（Vendor、Default、Versions）、AWS の文書から消えた行の目印（Gone）
    #
    # 取得元がスコアや行を書いていないとき（記載なし）は、読む部品が、Scores や Rows を値なし（$null）
    # に書き換えます。空の一覧のままにすると、「1つも無い」という意味になり、前に書いてあったものが
    # 消えたことになるためです。
    return [ordered]@{ Published = $null; Description = $null; Url = $null; Scores = @(); Ratings = @(); KevAdded = $null; Rejected = $false; Rows = @() }
}

function New-CWUnread {
    # 「読めない記録」1件分の表を作って返します（設計書 7.1）。
    #
    # 受け取る値
    #   Key: どの1件かを示す番号か名前。CVE の番号、勧告の ID、文書のファイルの名前など。
    #     それも読めなかったときは空
    #   Detail: 読めなかった理由。運用の問題の知らせと、進行ログに出る
    param([AllowNull()][AllowEmptyString()][string]$Key, [Parameter(Mandatory = $true)][string]$Detail)
    $id = $null
    if ($Key) { $id = $Key }
    return [ordered]@{ Key = $id; Detail = $Detail }
}

function Remove-CWUnreadRecords {
    # 読めない記録と同じ番号の観測を、使うもの（Records）から外します。
    #
    # 同じ番号が2回出てきて、片方だけ読めたときのためです。どちらが正しいか分からないので、
    # 読めたほうも正しいものとしては使いません（設計書 7.1）。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][Collections.IDictionary]$Records, [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Unread)
    foreach ($entry in $Unread) { if ($entry['Key'] -and $Records.Contains([string]$entry['Key'])) { $Records.Remove([string]$entry['Key']) } }
}

function ConvertTo-CWScore {
    # CVSS の基本値（0.0 から 10.0）を、数として読み取って返します。
    #
    # 取得元によって、9.8 のように数で書くものと、"9.8" のように文字で書くものがあります。どちらも読めるように、
    # いったん文字にそろえてから、数に直します。数でないか、0 より小さいか、10 より大きければ、
    # エラーとして止めます。
    #
    # 受け取る値
    #   Value: 取得元が書いた値
    #   Where: どこを読んでいるか。エラーの文の初めに付ける
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][string]$Where)
    $text = [Convert]::ToString($Value, $script:CWObservationInvariant)
    $score = [decimal]0
    if ($null -eq $Value -or -not [decimal]::TryParse($text, [Globalization.NumberStyles]::Float, $script:CWObservationInvariant, [ref]$score) -or $score -lt 0 -or $score -gt 10) {
        throw ($Where + ': CVSS の基本スコアではありません: ' + $text)
    }
    return $score
}

function Get-CWJsonObject {
    # JSON のひとまとまり（{ 名前: 値 } の形）かどうかを確かめて、そのまま返します。違えば、
    # 想定と違った場所（Where）を示して、エラーとして止めます。
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][string]$Where)
    if ($Value -isnot [Collections.IDictionary]) { throw ('JSON のオブジェクトではありません: ' + $Where) }
    return , $Value
}

function Get-CWJsonList {
    # JSON の一覧（[ 値, 値 ] の形）かどうかを確かめて、返します。違うときと、項目の数が Minimum より
    # 少ないときは、エラーとして止めます。
    param([AllowNull()]$Value, [Parameter(Mandatory = $true)][string]$Where, [int]$Minimum = 0)
    # 文字と、ひとまとまりの情報も、プログラムの中では「並んだもの」として扱えてしまうので、先に除きます。
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [Collections.IDictionary] -or $Value -isnot [Collections.IEnumerable]) { throw ('JSON の一覧ではありません: ' + $Where) }
    $items = @($Value)
    if ($items.Count -lt $Minimum) { throw ('項目が ' + $Minimum + ' 件未満です: ' + $Where) }
    return , $items
}

function Get-CWJsonValue {
    # ひとまとまりの情報（Parent）から、名前（Name）の付いた項目を1つ取り出します。取得元の仕様のとおりの
    # 種類かも確かめます（設計書 7.1）。
    #
    # 項目が無ければ、エラーとして止めます。ただし、仕様が省略を認めている項目（Optional）なら、「記載なし」
    # という意味で、値なし（$null）を返します。
    # 項目はあるのに、値なし（null）と書いてあるときは、省略を認めている項目でもエラーにします。
    # ここで読む取得元の仕様は、どれも null を認めていないためです。
    #
    # 受け取る値
    #   Parent: 項目が入っている、ひとまとまりの情報
    #   Name: 項目の名前
    #   Kind: 項目の種類。List（一覧）、Object（ひとまとまり）、Text（文字）、Flag（はいか、いいえ）、
    #     Count（0 以上の整数）のどれか
    #   Where: どこを読んでいるか。エラーの文の初めに付ける
    #   Optional: 仕様が省略を認めている項目なら、付ける
    #   Minimum: 種類が List のときの、項目の数の下限
    param(
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Parent, [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][ValidateSet('List', 'Object', 'Text', 'Flag', 'Count')][string]$Kind,
        [Parameter(Mandatory = $true)][string]$Where, [switch]$Optional, [int]$Minimum = 0
    )
    # その名前の項目があるかを調べます。Windows PowerShell 5.1 が JSON から作る表は、次の行のように種類
    # （IDictionary）を示してから聞かないと、答えられません。
    if (-not ([Collections.IDictionary]$Parent).Contains($Name)) {
        if ($Optional) { return $null }
        throw ($Where + ': ' + $Name + ' がありません。')
    }
    # 項目の値を取り出し、値なし（null）でないことと、種類が合っていることを確かめます。
    $value = $Parent[$Name]
    if ($null -eq $value) { throw ($Where + ': ' + $Name + ' が null です。') }
    switch ($Kind) {
        'List' { return , (Get-CWJsonList $value ($Where + ': ' + $Name) -Minimum $Minimum) }
        'Object' { return , (Get-CWJsonObject $value ($Where + ': ' + $Name)) }
        'Text' { if ($value -isnot [string]) { throw ($Where + ': ' + $Name + ' が文字列ではありません。') } }
        'Flag' { if ($value -isnot [bool]) { throw ($Where + ': ' + $Name + ' が true か false ではありません。') } }
        'Count' { if (-not ($value -is [int] -or $value -is [long]) -or $value -lt 0) { throw ($Where + ': ' + $Name + ' が0以上の整数ではありません。') } }
    }
    return $value
}

function Get-CWCvssVersion {
    # CVSS のベクトル（点数の内訳を記号で表した文字）の初めに書いてある、CVSS の版を返します。
    # 例: 「CVSS:3.1/AV:N/AC:L…」なら 3.1 です。
    #
    # ベクトルが無いか、版が書いていなければ、Default に渡された値を返します。CVSS 2.0 のベクトルのように、
    # 版を書かないものがあるためです。
    param([AllowNull()][string]$Vector, [Parameter(Mandatory = $true)][string]$Default)
    if ($Vector -cmatch '^CVSS:([0-9]+\.[0-9]+)/') { return $Matches[1] }
    return $Default
}
