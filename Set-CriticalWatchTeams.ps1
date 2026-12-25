#Requires -Version 5.1
# Teams の Webhook の URL を、保存する、試す、使うのをやめる（docs/design.md 4.7）。収集を動かす
# アカウントで動かす。URL は、このアカウントだけが復号できる形で保存する。
#   保存する: Set-CriticalWatchTeams.ps1          URL を入力すると、テストの1通を送り、受け取られたら保存する
#   試す:     Set-CriticalWatchTeams.ps1 -Test    保存してある URL に、テストの1通を送る
#   やめる:   Set-CriticalWatchTeams.ps1 -Remove  次の収集から、Teams に送らない
# 入力した URL は、画面にも記録にも出さない。
# 終了コード: 0 は成功、1 は、受け取られなかったか、保存できなかった。
param([switch]$Test, [switch]$Remove)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'src\Load.ps1')

try {
    if ($Test -and $Remove) { throw '-Test と -Remove は、どちらか1つだけを付けてください。' }
    $folder = Get-CWSecretFolder
    $account = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($Remove) {
        $id = Save-CWSecret -Folder $folder -Kind 'TeamsWebhook'
        Write-Host ('次の収集から、Teams に送りません（アカウント ' + $account + '、保存 ' + $id + '）。')
        exit 0
    }
    if ($Test) {
        $secret = Read-CWSecret -Folder $folder -Kind 'TeamsWebhook'
        if ($null -eq $secret) { throw ('アカウント ' + $account + ' では、Webhook の URL を保存していません。') }
        if ($secret.Problem) { throw $secret.Problem }
        if (-not $secret.Value) { throw 'Teams に送らない設定になっています。' }
        $url = $secret.Value
    }
    else {
        $url = [Net.NetworkCredential]::new('', (Read-Host -AsSecureString -Prompt 'Teams の Webhook の URL（入力は画面に出ません）')).Password.Trim()
        $uri = ConvertTo-CWTeamsUri $url
        if ($uri.Host -match '(^|\.)webhook\.office\.com$|^outlook\.office(365)?\.com$') { throw 'これは、廃止された Office 365 コネクタの URL です。Teams の「ワークフロー」で Webhook を作り、その URL を入力してください。' }
    }
    $now = [DateTimeOffset]::UtcNow
    $body = @(
        New-CWCardLine -Text 'Critical Watch: Teams 通知のテスト' -Bold -Size 'Large' -Color 'Accent'
        New-CWCardLine -Text ('送った時刻 ' + (Format-CWShownTime -Time (Format-CWTimeText $now) -Zone ([TimeZoneInfo]::Local)) + '、PC ' + [Environment]::MachineName + '、アカウント ' + $account) -Subtle
        New-CWCardLine -Text 'このチャネルに、監視製品の重大な脆弱性、CISA KEV への掲載、収集の問題を知らせます。'
    )
    $sent = Send-CWTeamsText -Url $url -Text (New-CWTeamsMessage -Id ('test_' + (Format-CWTime $now)) -Kind 'Test' -Body $body).Text
    if (-not $sent.Ok) {
        $last = $sent.Attempts[$sent.Attempts.Length - 1]
        $code = '応答なし'
        if ($null -ne $last.Status) { $code = '応答のコード ' + $last.Status }
        $what = '保存していません。'
        if ($Test) { $what = '' }
        throw ('テストの1通が、受け取られませんでした（' + $sent.Attempts.Length + ' 回試した。' + $code + '）。' + $what + $last.Text)
    }
    Write-Host ('テストの1通が受け取られました（応答のコード ' + $sent.Status + '）。チャネルに出ているかを、見て確かめてください。')
    if (-not $Test) {
        $id = Save-CWSecret -Folder $folder -Kind 'TeamsWebhook' -Value $url
        Write-Host ('保存しました（アカウント ' + $account + '、保存 ' + $id + '）。次の収集から、Teams に送ります。')
    }
    exit 0
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
