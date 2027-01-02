#Requires -Version 5.1
# 知らせを送る先（Teams のチャネル）の URL を、保存する、試す、使うのをやめるためのファイルです。
#
# 扱うのは、Teams の「ワークフロー」で作る Webhook の URL です。Webhook は、決まった URL に文を送ると、
# チャネルに投稿される仕組みです。
# 収集を始める前に、人が1回だけ手で動かします。送り先を替えるときは、もう一度動かします。
# 保存しなくても収集は動きますが、知らせは Teams に届きません。このフォルダーで、次のように入力します。
# 例: powershell -NoProfile -File .\Set-CriticalWatchTeams.ps1
#
# 命令の後に何を付けるかで、することが変わります。
# - 何も付けないとき: URL を保存する。URL を入力すると、テストの1通を送る。受け取られたときだけ保存する
# - 「-Test」を付けたとき: 保存してある URL を試す。テストの1通を送る
# - 「-Remove」を付けたとき: 使うのをやめる。次の収集から、Teams に送らない
#
# 必ず、収集を動かすのと同じ Windows のアカウントで動かします。URL は暗号化して保存し、元に戻せるのは、
# 同じ PC の同じアカウントだけです。別のアカウントで保存すると、収集が URL を読めません。
# URL を知っていれば、誰でもそのチャネルに投稿できます。そのため、入力した URL は、画面にも記録にも出しません。
#
# 終わるときに、結果を番号で返します（終了コード）。
#   0: 成功。
#   1: 成功しなかった。テストの1通が受け取られなかった、保存できなかった、など。理由を画面に出す。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 4.7 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param([switch]$Test, [switch]$Remove)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $PSScriptRoot 'src\Load.ps1')

# ここから下のどこで失敗しても、いちばん下の catch の所に移ります。そこで理由を画面に出して終わります。
try {
    if ($Test -and $Remove) { throw '-Test と -Remove は、どちらか1つだけを付けてください。' }
    # URL を保存するフォルダーの場所と、今のアカウントの名前を調べます。名前は、この後の文に入れます。
    # 保存した URL を読めるのは、保存したのと同じアカウントだけだからです（設計書 4.7）。
    $folder = Get-CWSecretFolder
    $account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    # 使うのをやめるとき（-Remove）は、「送り先は無い」と書いた新しいファイルを作って終わります。有効なのは、
    # いちばん新しいファイルだけです。前に保存したファイルは、消さずに残します。ほかのソフトが開いている
    # ファイルは、消せないことがあるためです（設計書 4.7）。
    if ($Remove) {
        $id = Save-CWSecret -Folder $folder -Kind 'TeamsWebhook'
        Write-Host ('次の収集から、Teams に送りません（アカウント ' + $account + '、保存 ' + $id + '）。')
        exit 0
    }
    # 試すとき（-Test）は、保存してある URL を読みます。一度も保存していないとき、ファイルを開けないとき、
    # 元の文字に戻せないとき、使うのをやめているときは、その理由を出して終わります。
    if ($Test) {
        $secret = Read-CWSecret -Folder $folder -Kind 'TeamsWebhook'
        if ($null -eq $secret) { throw ('アカウント ' + $account + ' では、Webhook の URL を保存していません。') }
        if ($secret.Problem) { throw $secret.Problem }
        if (-not $secret.Value) { throw 'Teams に送らない設定になっています。' }
        $url = $secret.Value
    }
    # 保存するとき（何も付けないとき）は、URL を入力してもらいます。入力した文字は、画面に出しません。
    else {
        $url = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString -Prompt 'Teams の Webhook の URL（入力は画面に出ません）')).Password.Trim()
        # 入力された文字が、https:// で始まる URL かを確かめます。違えば、ここで止まります。
        $uri = ConvertTo-CWTeamsUri $url
        # 廃止された前の方式（Office 365 コネクタ）の URL も、ここで断ります。URL の中の、
        # 送り先のコンピューターの名前で見分けます。例: 会社の名前.webhook.office.com、outlook.office.com
        if ($uri.Host -match '(^|\.)webhook\.office\.com$|^outlook\.office(365)?\.com$') { throw 'これは、廃止された Office 365 コネクタの URL です。Teams の「ワークフロー」で Webhook を作り、その URL を入力してください。' }
    }
    # テストの1通を作ります。題、送った時刻と PC とアカウントの名前、このチャネルに何を知らせるかの3行です。
    $now = [DateTimeOffset]::UtcNow
    $body = @(
        New-CWCardLine -Text 'Critical Watch: Teams 通知のテスト' -Bold -Size 'Large' -Color 'Accent'
        New-CWCardLine -Text ('送った時刻 ' + (Format-CWShownTime -Time (Format-CWTimeText $now) -Zone ([TimeZoneInfo]::Local)) + '、PC ' + [Environment]::MachineName + '、アカウント ' + $account) -Subtle
        New-CWCardLine -Text 'このチャネルに、監視製品の重大な脆弱性、CISA KEV への掲載、収集の問題を知らせます。'
    )
    # テストの1通を送ります。受け取られなければ、5秒、10秒と待って、3回まで試します（設計書 5.7）。
    $sent = Send-CWTeamsText -Url $url -Text (New-CWTeamsMessage -Id ('test_' + (Format-CWTime $now)) -Kind 'Test' -Body $body).Text
    # 3回とも受け取られなかったときは、何回試したか、最後の応答の番号、その理由を書いて、エラーとして止めます。
    # URL は保存しません。
    if (-not $sent.Ok) {
        $last = $sent.Attempts[$sent.Attempts.Length - 1]
        $code = '応答なし'
        if ($null -ne $last.Status) { $code = '応答のコード ' + $last.Status }
        $what = '保存していません。'
        if ($Test) { $what = '' }
        throw ('テストの1通が、受け取られませんでした（' + $sent.Attempts.Length + ' 回試した。' + $code + '）。' + $what + $last.Text)
    }
    # 受け取られても、チャネルに投稿されたとは限りません。投稿できたかどうかは、こちらに返ってこないためです
    # （設計書 5.7）。そこで、チャネルに出ているかを、人に見てもらいます。
    Write-Host ('テストの1通が受け取られました（応答のコード ' + $sent.Status + '）。チャネルに出ているかを、見て確かめてください。')
    # 保存するときは、受け取られた URL だけを、暗号化して保存します。
    if (-not $Test) {
        $id = Save-CWSecret -Folder $folder -Kind 'TeamsWebhook' -Value $url
        Write-Host ('保存しました（アカウント ' + $account + '、保存 ' + $id + '）。次の収集から、Teams に送ります。')
    }
    exit 0
}
catch {
    # 失敗したときは、理由を画面に出して、終了コード 1 で終わります。
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
