# README に載せる知らせの見本を、本物の文面の部品で作って出す。中身は、形を見せるための作り物。
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\..\src\Load.ps1')
function Show-Card($Message) {
    foreach ($block in ($Message.Text | ConvertFrom-Json).attachments[0].content.body) {
        $text = $block.text
        if ($block.type -ceq 'RichTextBlock') { $text = (@($block.inlines) | ForEach-Object { $_.text }) -join '' }
        Write-Host $text
    }
    Write-Host ''
}
$row = [ordered]@{ Source = 'RedHat'; Name = 'Red Hat Enterprise Linux 8'; Item = 'kernel'; Scope = 'kernel、kernel-0:4.18.0-553.el8_10、RHSA-2026:1234'; Status = 'Affected'; Fix = 'Fixed' }
$product = [ordered]@{
    Kind = 'Product'; Value = 'Affected'; Fix = 'Fixed'; Sources = @('RedHat'); Rater = 'Red Hat'; Rating = 'Important'
    Scores = @([ordered]@{ Scorer = 'Red Hat'; Version = '3.1'; Score = 7.8 })
    Fixes = @([ordered]@{ Item = 'kernel'; Text = 'kernel-0:4.18.0-553.el8_10'; Advisory = 'RHSA-2026:1234'; Restart = 0 }); Unfixed = @(); Rows = @($row); Checked = $null; Mitigation = $null; MaxScore = 7.8
}
$now = [ordered]@{
    Related = @('RHEL 8'); Products = [ordered]@{ 'RHEL 8' = $product }; KevAdded = '2026-12-10'; KevName = 'Linux Kernel'; Critical = $false; Problem = $true
    Description = "A use-after-free flaw was found in the Linux kernel's netfilter subsystem that allows a local user to crash the system or potentially escalate their privileges on the system."
    Links = [ordered]@{ RedHat = ''; CISAKEV = '' }
}
$event = [ordered]@{ Id = '20261210T030000456Z_CVE-2026-34567'; Key = 'CVE-2026-34567'; RunId = '20261210T030000456Z'; Kind = 'Changed'; Level = 'Critical'; Reasons = @([ordered]@{ Name = 'Kev' }); Now = $now; ReviewWas = $null }
Show-Card (New-CWEventMessage -Event $event)
$toast = New-CWRunToast -Events @($event) -Start $null
Write-Host $toast.Title; $toast.Lines | ForEach-Object { Write-Host $_ }
Write-Host ''
# 修正版がまだ無いもの。
$pending = [ordered]@{} ; foreach ($name in $product.Keys) { $pending[$name] = $product[$name] }
$pending.Fix = 'Pending'; $pending.Fixes = @(); $pending.Unfixed = @([ordered]@{ Item = 'httpd:2.4'; Fix = 'Pending' }); $pending.Rating = 'Critical'; $pending.Scores = @([ordered]@{ Scorer = 'Red Hat'; Version = '3.1'; Score = 9.8 })
$pending.Rows = @([ordered]@{ Source = 'RedHat'; Name = 'Red Hat Enterprise Linux 8'; Item = 'httpd:2.4'; Scope = 'httpd:2.4'; Status = 'Affected'; Fix = 'Pending' })
$now2 = [ordered]@{ Related = @('RHEL 8'); Products = [ordered]@{ 'RHEL 8' = $pending }; KevAdded = $null; KevName = $null; Critical = $true; Problem = $true; Description = 'A flaw was found in httpd. A remote attacker can bypass authentication via a crafted request.'; Links = [ordered]@{ RedHat = '' } }
$event2 = [ordered]@{ Id = '20261210T010000123Z_CVE-2026-12345'; Key = 'CVE-2026-12345'; RunId = '20261210T010000123Z'; Kind = 'Became'; Level = 'Critical'; Reasons = @([ordered]@{ Name = 'New'; Published = '2026-12-06' }); Now = $now2; ReviewWas = $null }
Show-Card (New-CWEventMessage -Event $event2)
foreach ($problem in @(
        [ordered]@{ Id = '20261210T010546123Z_source-failed-RedHat_raised'; RunId = '20261210T010546123Z'; State = 'Raised'; Type = 'SourceFailed'; Subject = 'RedHat'; Since = '20261210T010546123Z'; Until = $null; Detail = '応答が無い' }
        [ordered]@{ Id = '20261210T013546123Z_source-failed-RedHat_resolved'; RunId = '20261210T013546123Z'; State = 'Resolved'; Type = 'SourceFailed'; Subject = 'RedHat'; Since = '20261210T010546123Z'; Until = '20261210T013546123Z'; Detail = $null }
        [ordered]@{ Id = '20261210T010546123Z_settings-problem_raised'; RunId = '20261210T010546123Z'; State = 'Raised'; Type = 'SettingsProblem'; Subject = 'config\settings.json'; Since = '20261210T010546123Z'; Until = $null; Detail = '3行目: 「,」の後ろに、項目がありません。最後の項目の後ろには「,」を書きません。'; Continues = $true }
    )) { Show-Card (New-CWProblemMessage -Problem $problem) }
exit 0
