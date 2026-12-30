# Windows 通知の表示（docs/design.md 5.7）。表示の方法は、本番の今の版（main）の
# src/WindowsNotification.ps1 と同じ。送信元は、Windows に元から登録されている「Windows PowerShell」を
# 使うので、レジストリにもスタートメニューにも書き込まない（4.1）。

$script:CWToastSender = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'

function New-CWToastXml {
    # 見出しと、2行までの文。文の中の記号は、XML の記号として読まれないように置き換える。
    param([Parameter(Mandatory = $true)]$Toast)
    $texts = '<text>' + [Security.SecurityElement]::Escape([string]$Toast['Title']) + '</text>'
    foreach ($line in (Get-CWItems $Toast['Lines'])) { $texts += '<text>' + [Security.SecurityElement]::Escape([string]$line) + '</text>' }
    return '<toast><visual><binding template="ToastGeneric">' + $texts + '</binding></visual></toast>'
}

function Show-CWToast {
    # 1つ表示する。通知が許可されていなければ、例外を投げる。
    param([Parameter(Mandatory = $true)]$Toast)
    [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
    $document = New-Object Windows.Data.Xml.Dom.XmlDocument
    $document.LoadXml((New-CWToastXml $Toast))
    $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($script:CWToastSender)
    $setting = [string]$notifier.Setting
    if ($setting -cne 'Enabled') { throw ('Windows 通知が許可されていません（' + $setting + '）。Windows の設定の「通知」で、通知と「Windows PowerShell」をオンにしてください。') }
    $notifier.Show((New-Object Windows.UI.Notifications.ToastNotification $document))
}
