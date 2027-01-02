# Teams に知らせを送る部品です。
#
# 送り先は Webhook です。決まった URL に文を送ると、Teams のチャネルに投稿される仕組みです。
# 収集の進行役（src\Collect.ps1）が、判定の記録を保存した後に、この部品を使って、まだ送っていない知らせを
# 送ります（設計書 8章の手順7）。
# 収集が送るのは、判定の記録に保存したメッセージだけです。先に保存してあるので、送れなくても、途中で止まっても、
# 次の収集が同じものを送れます。
#
# 送り方の決まりは、次のとおりです（設計書 5.7）。
# - 古いものから順に送ります。1通につき、3回まで試します。
# - Webhook から、受け取ったことを示す応答（コードが 200 番台のもの）が返ったら、「受理記録」
#   を新しいファイルに書きます。teams フォルダーの、「<操作ID>.json」という名前のファイルです。
#   受理記録のあるメッセージは、もう送りません。
# - 3回とも受け取られなければ、その回は、そこで送るのをやめます。後のメッセージも送りません。次の収集が、
#   古いものから送ります。
# - そのため、まだ送っていないのは、読める受理記録のうち、いちばん新しいもののメッセージより後の、すべてです。
#
# 受け取られたかどうかが分からないときは、もう一度送ります。分からなくなるのは、次のようなときです。
# - Webhook は受け取ったのに、応答だけが、途中で失われた
# - 応答は返ったが、受理記録を書き終える前に、PC や収集が止まった
# 前のものが受け取られていたなら、同じ知らせが重なって届きます。それでも送るのは、重なりを避けることより、
# 知らせを漏らさないことを優先するためです（設計書 2章）。急ぐ脆弱性に誰も気づかないより、
# 同じ知らせが2回届くほうが、害は小さくて済みます。Teams には、「前のものを受け取ったか」
# と後から聞く方法がありません（設計書 10章）。重なるのは、受け取られたと確かめられなかったメッセージだけです。
# 同じ ID で、同じ内容を送ります。
#
# 確かめられるのは、Webhook が受け取ったところまでです。その後で、チャネルへの投稿に失敗しても、
# こちらには知らされません。
#
# Webhook の URL は、知っていれば誰でも投稿できるので、秘密の情報です。進行ログ、記録、
# エラーの文のどこにも書きません（設計書 4.7）。
#
# この部品が使う、ほかの部品は、次のとおりです。
# - src\Store.ps1: ファイルの読み書き
# - src\Judge.ps1: 表と一覧の読み方
# - src\Messages.ps1: 長い文を短く切る
# - src\Investigate.ps1: 進行ログと、時刻の書き方
# - src\Collect.ps1: 読んだファイルが、判定の記録として使えるかの確かめ
# 会社のプロキシと、通信を暗号にする方式（TLS）の設定は、src\Http.ps1 が、
# 動いているプログラムの全体に済ませています。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.7 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 送れなかったときに、もう一度試す前に待つ秒数です。初めの1回の後、5秒待って2回目、
# 10秒待って3回目を試します（設計書 5.7）。
$script:CWTeamsWaitSeconds = @(5, 10)
# 1回送るごとに、応答を待つ秒数の上限です（設計書 5.7）。
$script:CWTeamsTimeoutSeconds = 30
# 続けて送るときに、間に空ける秒数です。Teams の Workflows（Webhook が受け取った文を、チャネルに投稿する仕組み）
# が投稿できるのは、300秒に25回までです。ならすと、12秒に1回です。これを超えると、受け取られた後で、
# 投稿が断られます。断られたことは、こちらには知らされません。そこで、断られない間隔を空けています。
# 縮めてはいけません（設計書 5.7）。
$script:CWTeamsGapSeconds = 13
# 送れなかった理由の文を、記録に書くときの、長さの上限（文字の数）です。知らせに載せるエラーの文と、
# 同じ長さです（設計書 5.8）。
$script:CWTeamsErrorLength = 200
# URL を「/」や「&」で区切った部分のうち、この文字数以上のものは、番号か署名とみなして隠します。「workflows」
# のような、隠さなくてよい語は、これより短いためです。下の Hide-CWTeamsUrl が使います。
$script:CWTeamsSecretLength = 16
# 受理記録に必ずある項目です。1つでも無ければ、受理記録として読みません。
$script:CWReceiptFields = @('Id', 'Message', 'Judgement', 'Remaining')

function ConvertTo-CWTeamsUri {
    # 入力された文字が、Webhook の URL として使えるかを確かめます。使えれば、プログラムで扱える URL の形に直して
    # 返します。「https://」で始まる、省略の無い URL でなければ、エラーとして止めます。
    # URL を保存する Set-CriticalWatchTeams.ps1 も使います。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Url)
    $uri = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -cne 'https') { throw 'Teams の Webhook の URL は、https:// で始まる、完全な URL で入力してください。' }
    return $uri
}

function Hide-CWTeamsUrl {
    # 文の中から、Webhook の URL と、その一部を消して返します。通信のエラーの文には、URL やホスト名が
    # 入ることがあるためです。
    #
    # 消すのは、URL の全体、ホスト名、その後ろの部分、署名です。ホスト名も消すのは、会社や組織が分かる文字が
    # 入っていることがあるためです（設計書 4.7）。
    # Webhook の応答の文に、URL の一部（ワークフローの番号など）だけが書いてあることもあります。そこで、
    # URL を細かく区切り、長い部分は、1つずつ探して消します。
    #
    # 受け取る値
    #   Text: もとの文
    #   Uri: Webhook の URL
    # 返す値: URL の部分を「［Webhook の URL］」に置き換えた文
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][Uri]$Uri)
    # 消すものを集めます。まず、URL の全体と、その大きな部分です。次に、「/」「?」「&」「=」で区切った、
    # 16文字以上の部分です。URL では、記号などを「%2B」のように書き換えてあることがあります。
    # 元の文字に戻したものも、一緒に集めます。
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($part in @($Uri.OriginalString, $Uri.AbsoluteUri, $Uri.PathAndQuery, $Uri.Query, $Uri.AbsolutePath, $Uri.Host)) { $parts.Add($part) }
    foreach ($part in $Uri.PathAndQuery.Split([char[]]'/?&=')) { if ($part.Length -ge $script:CWTeamsSecretLength) { $parts.Add($part); $parts.Add([Uri]::UnescapeDataString($part)) } }
    # 集めたものを、1つずつ文の中から探して消します。空のものと、1文字のもの（「/」だけなど）は、
    # URL と関係のない所まで消してしまうので、使いません。
    foreach ($part in $parts) {
        if ($part.Length -gt 1) { $Text = [regex]::Replace($Text, [regex]::Escape($part), '［Webhook の URL］', 'IgnoreCase') }
    }
    return $Text
}

function Send-CWTeamsText {
    # 1通を、Teams に送ります。
    #
    # 受け取られなければ、理由を問わず、5秒、10秒と待って、3回まで試します。応答が無かったときは、
    # 受け取られたかどうかが分かりません。そのときも、もう一度送ります。重なって届くことより、
    # 届かないことを避けるためです（くわしくは、このファイルの初めに書きました）。
    # 送るのに使う命令（Invoke-WebRequest）は、本番の Webhook に受け取られることが分かっているものです。
    # URL を保存する前にテストの1通を送る Set-CriticalWatchTeams.ps1 も、この関数を使います。
    #
    # 受け取る値
    #   Url: Webhook の URL
    #   Text: 送る文。Teams のカードの中身を、JSON という形で書いたもの
    #   Wait: 秒数を受け取って、その間だけ待つ処理。渡さなければ、ふつうに待つ
    #   Clock: 今の時刻を返す処理。渡さなければ、この PC の時刻を使う
    # 返す値（表）
    #   Ok: 受け取られたら「はい」
    #   Status: 最後の回の、応答のコード。応答が無ければ値なし（$null）
    #   Attempts: 失敗した回の一覧。1つは、時刻（At）、応答のコード（Status）、理由の文（Text）を持つ
    param(
        [Parameter(Mandatory = $true)][string]$Url, [Parameter(Mandatory = $true)][string]$Text,
        [scriptblock]$Wait = { param($Seconds) Start-Sleep -Seconds $Seconds }, [scriptblock]$Clock = { [DateTimeOffset]::UtcNow }
    )
    # URL を確かめ、送る文を、通信で送る形（UTF-8 という文字の表し方のデータ）に直します。
    $uri = ConvertTo-CWTeamsUri $Url
    $body = [Text.Encoding]::UTF8.GetBytes($Text)
    $attempts = [Collections.Generic.List[object]]::new()
    # 3回まで、くり返し試します。2回目からは、送る前に待ちます。
    for ($try = 0; $try -le $script:CWTeamsWaitSeconds.Length; $try++) {
        if ($try -gt 0) { & $Wait $script:CWTeamsWaitSeconds[$try - 1] }
        $at = Format-CWTimeText (& $Clock)
        $status = $null
        # 送って、応答を待ちます。200 番台の応答が返れば、受け取られたとして、ここで終わります。ほかの応答は、
        # 受け取られなかったものとします。
        try {
            $response = Invoke-WebRequest -Uri $uri -Method Post -Body $body -ContentType 'application/json; charset=utf-8' -UseBasicParsing -TimeoutSec $script:CWTeamsTimeoutSeconds
            $status = [int]$response.StatusCode
            if ($status -ge 200 -and $status -lt 300) { return [ordered]@{ Ok = $true; Status = $status; Attempts = $attempts.ToArray() } }
            $reason = '受け取られたことを示す応答ではない'
        }
        catch {
            # エラーになったときは、その理由の文を控えます。Webhook の応答に説明の文があれば、それも足します。
            # 失敗の応答が返っていれば、そのコードも取り出します。応答が無ければ、コードは値なしのままです。
            $reason = $_.Exception.Message
            if ($null -ne $_.ErrorDetails -and $_.ErrorDetails.Message) { $reason += ' ' + $_.ErrorDetails.Message }
            if ($_.Exception -is [Net.WebException] -and $null -ne $_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
        }
        # 失敗した回の結果を書きためます。理由の文からは、URL を消し、長すぎれば短く切ります。
        $attempts.Add([ordered]@{ At = $at; Status = $status; Text = (Get-CWShortText -Text (Hide-CWTeamsUrl -Text $reason -Uri $uri) -Length $script:CWTeamsErrorLength) })
    }
    return [ordered]@{ Ok = $false; Status = $status; Attempts = $attempts.ToArray() }
}

function Read-CWLatestReceipt {
    # 読める受理記録のうち、いちばん新しいものを返します。どのメッセージまで受け取られたかが、これで分かります。
    #
    # 書きかけの受理記録は、とばします。受け取られたことを示すものとして、使えないためです。
    # とばされたメッセージは、まだ送っていないものに数えられ、もう一度送られます。
    #
    # 返す値（表）
    #   Value: 受理記録。1つも無ければ値なし（$null）
    #   Unreadable: とばしたファイルの一覧。進行役が、読めないファイルとして知らせる
    param([Parameter(Mandatory = $true)][string]$DataDirectory)
    $folder = Join-Path $DataDirectory 'teams'
    $ids = Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWOperationIdPattern
    $unreadable = [Collections.Generic.List[string]]::new()
    # 新しいものから順に見ます。ファイルの名前（操作ID）は、作った時刻で始まるので、名前の順が時刻の
    # 順になります。要る項目がすべてあり、中に書いた ID がファイルの名前と同じなら、それを返します。
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $read = Read-CWJsonFile -Path (Join-Path $folder ($ids[$i] + '.json'))
        $good = $read.Ok
        if ($good) { foreach ($field in $script:CWReceiptFields) { if (-not (Test-CWKey $read.Value $field)) { $good = $false } } }
        if ($good -and [string]$read.Value['Id'] -ceq $ids[$i]) { return [ordered]@{ Value = $read.Value; Unreadable = $unreadable.ToArray() } }
        $unreadable.Add('teams\' + $ids[$i] + '.json')
    }
    return [ordered]@{ Value = $null; Unreadable = $unreadable.ToArray() }
}

function Get-CWUnsentMessages {
    # まだ送っていないメッセージを集めて、送る順（古い順）に並べて返します。
    #
    # 古い順に送り、送れなければそこでやめる決まりなので、まだ送っていないのは、いちばん新しい受理記録の
    # メッセージより後のすべてです。そこで、その判定の記録と、それより後の判定の記録だけを読みます。
    # 毎回すべてを読むと、記録が増えるほど遅くなるためです（設計書 5.7）。
    # どの Webhook で受け取られたかは、区別しません。送り先を変えたときに、受け取られたメッセージを、
    # 新しい送り先へ送り直さないためです。
    # 定期報告に、いちばん古い、まだ送っていないメッセージを書くときにも使います。
    #
    # 受け取る値
    #   Receipt: いちばん新しい受理記録。無ければ値なし（$null）
    #   First: Webhook の URL を、最初に保存したファイルの番号（操作ID）。受理記録が無いときは、
    #     それより後の判定から送る
    # 返す値（表）
    #   Messages: まだ送っていないメッセージの一覧。1つは、次の値を持つ
    #     Judgement: どの判定のメッセージか（判定の実行ID）
    #     Remaining: 同じ判定の中で、このメッセージより後にある数
    #     Id: メッセージの ID
    #     Kind: メッセージの種類
    #     Text: 送る文
    #   Stopped: 途中で読むのをやめた理由。最後まで読めたら値なし（$null）
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [AllowNull()]$Receipt, [Parameter(Mandatory = $true)][string]$First)
    # どこから送るかを決めます。from は、始める判定の実行ID です。受理記録が無ければ、
    # URL を最初に保存した時刻（操作ID の初めの19文字。20261209T030000123Z など）より後の判定から送ります。
    # 受理記録があれば、受け取られたメッセージの判定から始めます。その判定に、後のメッセージが残っていれば
    # （Remaining が 0 より大きい）、続きから送ります。after は、受け取られたメッセージの ID です。
    # 残っていなければ、次の判定から送ります。
    $from = $First.Substring(0, 19)
    $after = $null
    if ($null -ne $Receipt) {
        $from = [string]$Receipt['Judgement']
        if ([int]$Receipt['Remaining'] -gt 0) { $after = [string]$Receipt['Message'] }
    }
    $messages = [Collections.Generic.List[object]]::new()
    $folder = Join-Path $DataDirectory 'judgements'
    # 判定の記録を、古いものから順に見ます。from より前のものは、とばします。from の判定も、
    # 残りのメッセージが無ければ、とばします。
    foreach ($id in (Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWRunIdPattern)) {
        $order = [string]::CompareOrdinal($id, $from)
        if ($order -lt 0 -or ($order -eq 0 -and $null -eq $after)) { continue }
        # ほかのソフトが使っていて開けない記録があれば、そこで読むのをやめます。とばして後のメッセージを送ると、
        # とばしたメッセージが、送られないまま残るためです。
        try { $read = Read-CWJsonFile -Path (Join-Path $folder ($id + '.json')) }
        catch [IO.IOException] { return [ordered]@{ Messages = $messages.ToArray(); Stopped = ('判定の記録 ' + $id + ' を開けない: ' + $_.Exception.Message) } }
        # 書きかけの判定の記録は、とばします。書き終えていない判定は、決まったものとして
        # 使えないためです（設計書 4.2）。
        if (-not (Test-CWJudgementRecord -Read $read -Id $id)) { continue }
        # この判定のメッセージを、順に加えます。受理記録の判定なら、受け取られたメッセージの次から加えます。
        $all = Get-CWItems $read.Value['Messages']
        $begin = 0
        if ($order -eq 0) { for ($i = 0; $i -lt $all.Length; $i++) { if ([string]$all[$i]['Id'] -ceq $after) { $begin = $i + 1 } } }
        for ($i = $begin; $i -lt $all.Length; $i++) {
            $messages.Add([ordered]@{ Judgement = $id; Remaining = $all.Length - 1 - $i; Id = [string]$all[$i]['Id']; Kind = [string]$all[$i]['Kind']; Text = [string]$all[$i]['Text'] })
        }
    }
    return [ordered]@{ Messages = $messages.ToArray(); Stopped = $null }
}

function Send-CWUnsentMessages {
    # まだ送っていないメッセージを、古い順に、Teams へ送ります。収集の進行役が、判定の記録を保存した後に呼びます
    # （設計書 8章の手順7）。
    #
    # 1通が受け取られるたびに、受理記録を1つ作ります。まとめて最後に作ると、途中で止まったときに、
    # 送ったものがすべて重なって届いてしまいます。
    #
    # 受け取る値
    #   Context: 1回の収集で共通に使うもの。記録の場所、時計など
    #   Secret: Webhook の URL と、その番号。src\Secrets.ps1 の Read-CWSecret が返したもの
    #   Receipt: いちばん新しい受理記録。無ければ値なし（$null）
    # 返す値（表）。収集の記録に書かれる（設計書 7.2 の Teams）
    #   Sent: 送った数
    #   Unsent: まだ残っている数。判定の記録を開けずに、途中で読むのをやめたときは、読めた所までの数
    #   Failure: 送れなかった理由。無ければ値なし（$null）
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Secret, [AllowNull()]$Receipt)
    # まだ送っていないメッセージを集めます。sent は送った数、failure は送れなかった理由を入れる場所です。
    $unsent = Get-CWUnsentMessages -DataDirectory $Context.DataDirectory -Receipt $Receipt -First $Secret.First
    $folder = Join-Path $Context.DataDirectory 'teams'
    $sent = 0
    $failure = $null
    # 1通ずつ送ります。2通目からは、13秒空けてから送ります。投稿を断られないようにするためと、
    # チャネルでの並びが入れ替わらないようにするためです。
    foreach ($message in $unsent.Messages) {
        if ($sent -gt 0) { & $Context.Wait $script:CWTeamsGapSeconds }
        $result = Send-CWTeamsText -Url $Secret.Value -Text $message.Text -Wait $Context.Wait -Clock $Context.Clock
        # 3回とも受け取られなかったときです。最後の回の理由を控え、進行ログに書いて、送るのをやめます。
        if (-not $result.Ok) {
            $last = $result.Attempts[$result.Attempts.Length - 1]
            $failure = [ordered]@{ Message = $message.Id; Detail = $last.Text; Attempts = $result.Attempts }
            $code = '応答なし'
            if ($null -ne $last.Status) { $code = '応答のコード ' + $last.Status }
            Write-CWProgress $Context ('Teams: 送れなかった（' + $result.Attempts.Length + ' 回試した。' + $code + '）: ' + $message.Id + '。' + $last.Text)
            break
        }
        # 受け取られたので、受理記録を、新しいファイルに書きます。次の収集が続きの場所を見つけられるように、
        # どの判定のものか（Judgement）と、その判定の残りの数（Remaining）も書きます。送ったときの Webhook は、
        # 番号（Secret）だけを書き、URL そのものは書きません。
        # ここを書き終える前に止まると、受け取られたことを確かめられないので、次の収集が、
        # このメッセージをもう一度送ります。
        $id = New-CWOperationId -Folder $folder -Extension '.json' -NowUtc (& $Context.Clock)
        Write-CWNewFile -Path (Join-Path $folder ($id + '.json')) -Text (ConvertTo-CWJson ([ordered]@{
                    Id = $id; Message = $message.Id; Kind = $message.Kind; Judgement = $message.Judgement; Remaining = $message.Remaining
                    Secret = $Secret.Id; Accepted = (Format-CWTimeText (& $Context.Clock)); Status = $result.Status; Attempts = $result.Attempts
                }))
        $sent++
        Write-CWProgress $Context ('Teams: 受け取られた: ' + $message.Id)
    }
    # 判定の記録を開けずに、途中で読むのをやめていたときも、送れなかった理由として残します。
    if ($null -eq $failure -and $null -ne $unsent.Stopped) {
        $failure = [ordered]@{ Message = $null; Detail = $unsent.Stopped; Attempts = @() }
        Write-CWProgress $Context ('Teams: ' + $unsent.Stopped + '。それより後のメッセージは、次の収集で送る')
    }
    # 最後に、送った数と残りの数を、進行ログに書いて、返します。
    $left = $unsent.Messages.Length - $sent
    if ($null -ne $failure) { Write-CWProgress $Context ('Teams: 送った ' + $sent + ' 通、残り ' + $left + ' 通。次の収集で、古いものから送る') }
    elseif ($sent -eq 0) { Write-CWProgress $Context 'Teams: 送るメッセージは無い' }
    else { Write-CWProgress $Context ('Teams: 送った ' + $sent + ' 通。残りは無い') }
    return [ordered]@{ Sent = $sent; Unsent = $left; Failure = $failure }
}
