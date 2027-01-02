# Windows 通知（画面の右下に小さく出るお知らせ）を出す部品です。監視が、知らせを1つ出すたびに使います。
#
# Windows 通知を出すには、どのソフトが出すのかを、Windows に登録しておく必要があります。このシステムは、
# Windows に元から登録されている「Windows PowerShell」を使います。自分用に新しく登録すると、
# Windows の設定（レジストリ）やスタートメニューに書き込むことになり、ウイルス対策ソフトに
# 疑われるためです（設計書 4.1）。
# そのため、通知には「Windows PowerShell」という名前が出ます。見出しに「Critical Watch」と書くので、
# このシステムの知らせだと見分けられます。
# 出し方は、このシステムの前の版と同じです。前の版では、2026-12-05 に、実際に画面に出せています。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.7 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 通知を出すソフトの名前です。Windows が「Windows PowerShell」に付けている、決まった名前を書きます。
$script:CWToastSender = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'

function New-CWToastXml {
    # 見出しと、2行までの文を、Windows が通知として読める形（XML）にします。
    # 「<」や「&」は、XML では特別な意味を持つ記号です。文の中にあると読み違えられるので、
    # 別の書き方に置き換えます。例: 「A & B」は「A &amp; B」になり、画面では「A & B」に戻る
    #
    # 受け取る値
    #   Toast: 知らせ1つ。Title（見出し）と Lines（文の一覧）を入れた表
    param([Parameter(Mandatory = $true)]$Toast)
    $texts = '<text>' + [Security.SecurityElement]::Escape([string]$Toast['Title']) + '</text>'
    foreach ($line in (Get-CWItems $Toast['Lines'])) { $texts += '<text>' + [Security.SecurityElement]::Escape([string]$line) + '</text>' }
    return '<toast><visual><binding template="ToastGeneric">' + $texts + '</binding></visual></toast>'
}

function Show-CWToast {
    # 知らせを1つ、画面に出します。受け取る値は、上の New-CWToastXml と同じです。
    # Windows の設定で通知が許可されていないときは、エラーとして止めます。そのまま進むと、監視が「画面に出した」
    # と記録してしまい、その知らせが誰にも見られないまま終わるためです。エラーの文には、直し方を書きます。
    param([Parameter(Mandatory = $true)]$Toast)
    # Windows の中にある、通知の道具と、XML を扱う道具を、使えるようにします。
    [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
    # 知らせを XML の形にして、読み込ませます。
    $document = New-Object Windows.Data.Xml.Dom.XmlDocument
    $document.LoadXml((New-CWToastXml $Toast))
    # この PC で、通知が許可されているかを調べます。許可されていれば「Enabled」という答えが返ります。
    $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($script:CWToastSender)
    $setting = [string]$notifier.Setting
    if ($setting -cne 'Enabled') { throw ('Windows 通知が許可されていません（' + $setting + '）。Windows の設定の「通知」で、通知と「Windows PowerShell」をオンにしてください。') }
    $notifier.Show((New-Object Windows.UI.Notifications.ToastNotification $document))
}
