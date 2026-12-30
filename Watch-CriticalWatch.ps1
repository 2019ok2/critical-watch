#Requires -Version 5.1
# 監視の入口（docs/design.md 5.7）。サインインしたときに監視タスクが1回起動し、窓を1つ開いたまま、5分おきに
# 確かめ続ける。まだ表示していない知らせを Windows 通知で表示し、収集の止まりと、Teams への送信の失敗を
# 見つける。窓は隠さない。何をしているかと、失敗の理由は、窓に出る。窓を閉じれば止まる。
# タスクの登録は、人が、タスク スケジューラの画面で行う（README）。このスクリプトは、予定を読むだけ。
# 終了コード（-Once のとき）: 0 は成功、1 は、記録を読めないか、通知を表示できなかった。
param(
    # データのフォルダー。収集と同じ場所を渡す。既定は、クローンの中の records\（7.2）。
    [string]$DataDirectory = (Join-Path $PSScriptRoot 'records'),
    # 付けると、1回だけ確かめて終わる。人が手で試すとき。
    [switch]$Once
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'src\Load.ps1')

$folder = [IO.Path]::GetFullPath($DataDirectory)
$intervalSeconds = 300
$shownFormat = 'MM/dd HH:mm:ss'
# 続いている失敗の理由。同じ理由の間は、通知を繰り返さない。
$lastFailure = ''
# 途切れずに見続けている時間の始まり。前に確かめてから、間隔の2倍を超えて空いていれば、PC が止まって
# いたとみなして、数え直す（5.7）。人が1回だけ動かすときは、考えない。
$watching = [DateTimeOffset]::UtcNow
$checked = $watching
if ($Once) { $watching = $null }
if (-not $Once) {
    $Host.UI.RawUI.WindowTitle = 'Critical Watch の監視'
    Write-Host 'Critical Watch の監視です。5分おきに確かめて、Windows 通知で知らせます。この窓は、最小化したまま開いておいてください。'
}
while ($true) {
    $failure = ''
    $now = [DateTimeOffset]::UtcNow
    if (-not $Once -and ($now - $checked).TotalSeconds -gt 2 * $intervalSeconds) { $watching = $now }
    $checked = $now
    try {
        $result = Invoke-CWMonitor -DataDirectory $folder -Plan (Get-CWTaskPlan) -Watching $watching -Show { param($Toast) Show-CWToast $Toast }
        if ($Once -or $result.Shown -gt 0 -or $lastFailure) { Write-Host ([DateTime]::Now.ToString($shownFormat) + ' 確かめた。表示した知らせ ' + $result.Shown + ' 件') }
    }
    catch { $failure = $_.Exception.Message }
    if ($failure) {
        Write-Host ([DateTime]::Now.ToString($shownFormat) + ' 監視を終えられなかった: ' + $failure)
        if ($failure -cne $lastFailure) {
            try { Show-CWToast ([ordered]@{ Title = 'Critical Watch: 監視を続けられない'; Lines = @((Get-CWShortText -Text $failure -Length $script:CWToastDetailLength), '理由は、監視の窓に出ている') }) }
            catch { Write-Host ([DateTime]::Now.ToString($shownFormat) + ' そのことを Windows 通知でも表示できなかった: ' + $_.Exception.Message) }
        }
    }
    $lastFailure = $failure
    if ($Once) { exit [int][bool]$failure }
    Start-Sleep -Seconds $intervalSeconds
}
