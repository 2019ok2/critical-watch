#Requires -Version 5.1
# 「監視」を始めるためのファイルです。監視は、新しい知らせを Windows 通知（画面の右下に小さく出るお知らせ）
# で出し、収集が止まっていないかを見張る仕事です。
#
# 始めると、動かした窓を閉じるまで、5分おきに次のことを確かめます。
# - まだ画面に出していない知らせがあるか。あれば、Windows 通知で出します。
# - 収集が、予定どおりに動いているか。止まっていれば、Windows 通知で知らせます。
# - 知らせを Teams に送れているか。送れていなければ、Windows 通知で知らせます。
#
# ふだんは、人が Windows の「タスク スケジューラ」に登録したタスクが、サインインしたときに、
# 新しい窓を1つ開いて動かします（README）。人が手で動かすときは、このフォルダーで次のように入力します。
# -Once を付けると、1回だけ確かめて終わります。
# 例: powershell -NoProfile -File .\Watch-CriticalWatch.ps1
#
# 窓は隠しません。窓を隠して動くプログラムは、ウイルス対策ソフトに疑われるためです（設計書 4.1）。
# 何をしているかと、失敗したときの理由は、この窓に出ます。
# 窓を閉じると、監視は止まります。README のとおりに登録したタスクなら、5分以内にもう一度開きます。
# 収集のタスクの予定は、読むだけです。タスクの登録や変更はしません。登録は、人が画面で行います。
#
# -Once を付けたときは、終わるときに結果を番号で返します（終了コード）。
#   0: 確かめを終えた。収集の止まりなどの問題を見つけて知らせたときも、0 を返す
#   1: 確かめを終えられなかった。記録や予定を読めない、Windows 通知を出せない、など
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.7 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param(
    # 収集の記録があるフォルダー。収集に別の場所を指定しているときは、ここにも同じ場所を指定します。
    # 指定しなければ、このファイルと同じ場所にある records フォルダーを見ます（設計書 7.2）。
    [string]$DataDirectory = (Join-Path $PSScriptRoot 'records'),
    # 付けると、1回だけ確かめて終わります。人が手で試すときに使います。
    [switch]$Once
)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $PSScriptRoot 'src\Load.ps1')

$folder = [IO.Path]::GetFullPath($DataDirectory)
# 確かめる間隔です。300秒は、5分です。
$intervalSeconds = 300
# 窓に出す時刻の形です。例: 01/04 10:05:00
$shownFormat = 'MM/dd HH:mm:ss'
# 前の回の失敗の理由です。同じ理由の失敗が続く間、Windows 通知をくり返さないために覚えておきます。
$lastFailure = ''
# 途切れずに見続けている時間の始まりです。
# 監視が動き始めてから15分たつまでは、予定の収集が動いていなくても「止まっている」とは決めません。
# PC が止まっていた間に逃した収集が、遅れて始まるのを待つためです（設計書 5.7）。
# 人が1回だけ動かすとき（-Once）は、待たずにその場で決めます。そのため、値なし（$null）にします。
$watching = [DateTimeOffset]::UtcNow
$checked = $watching
if ($Once) { $watching = $null }
# -Once を付けていなければ、窓に名前を付けて、この窓をどうしておけばよいかを書きます。
if (-not $Once) {
    $Host.UI.RawUI.WindowTitle = 'Critical Watch の監視'
    Write-Host 'Critical Watch の監視です。5分おきに確かめて、Windows 通知で知らせます。この窓は、最小化したまま開いておいてください。'
}
# ここから下を、窓を閉じるまで5分おきにくり返します。-Once を付けたときは、1回で終わります。
while ($true) {
    $failure = ''
    $now = [DateTimeOffset]::UtcNow
    # 前に確かめてから、間隔の2倍（10分）を超えて空いていれば、PC がスリープしていたとみなします。
    # 見続けている時間は、今から数え直します。
    if (-not $Once -and ($now - $checked).TotalSeconds -gt 2 * $intervalSeconds) { $watching = $now }
    $checked = $now
    # 1回分の確かめを行います。実際の仕事は、src\Monitor.ps1 の Invoke-CWMonitor が行います。
    # -Show に渡しているのは、知らせを1つ受け取って、Windows 通知で画面に出す処理です。
    try {
        $result = Invoke-CWMonitor -DataDirectory $folder -Plan (Get-CWTaskPlan) -Watching $watching -Show { param($Toast) Show-CWToast $Toast }
        # 窓に1行出すのは、-Once のとき、知らせを出したとき、前の回の失敗から直ったときだけです。
        if ($Once -or $result.Shown -gt 0 -or $lastFailure) { Write-Host ([DateTime]::Now.ToString($shownFormat) + ' 確かめた。表示した知らせ ' + $result.Shown + ' 件') }
    }
    # 失敗しても、監視は続けます。理由を覚えておき、すぐ下で知らせます。
    catch { $failure = $_.Exception.Message }
    if ($failure) {
        # 失敗の理由は、毎回、窓に出します。
        Write-Host ([DateTime]::Now.ToString($shownFormat) + ' 監視を終えられなかった: ' + $failure)
        # Windows 通知でも知らせるのは、理由が前の回と違うときだけです。同じ知らせが、
        # 5分おきに出続けるのを防ぐためです。
        if ($failure -cne $lastFailure) {
            # 通知には、理由の初めの60字までを載せます。通知も出せないときは、そのことを窓に出します。
            try { Show-CWToast ([ordered]@{ Title = 'Critical Watch: 監視を続けられない'; Lines = @((Get-CWShortText -Text $failure -Length $script:CWToastDetailLength), '理由は、監視の窓に出ている') }) }
            catch { Write-Host ([DateTime]::Now.ToString($shownFormat) + ' そのことを Windows 通知でも表示できなかった: ' + $_.Exception.Message) }
        }
    }
    # 次の回と比べるために、今回の失敗の理由を覚えます。失敗していなければ、空にします。
    $lastFailure = $failure
    # -Once のときは、ここで終わります。失敗していれば 1 を、していなければ 0 を返します。-Once でなければ、
    # 5分待って、次の回に進みます。
    if ($Once) { exit [int][bool]$failure }
    Start-Sleep -Seconds $intervalSeconds
}
