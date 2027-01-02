# 保存したメッセージの文を、Teams のカードに並ぶ順に出す。
$ErrorActionPreference = 'Stop'
foreach ($file in (Get-ChildItem .\records\judgements\*.json)) {
    $record = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($message in $record.Messages) {
        Write-Host ('==== ' + $message.Kind + '  ' + $message.Id + '  ' + [Text.Encoding]::UTF8.GetByteCount($message.Text) + ' バイト')
        foreach ($block in ($message.Text | ConvertFrom-Json).attachments[0].content.body) {
            $text = $block.text
            if ($block.type -ceq 'RichTextBlock') { $text = (@($block.inlines) | ForEach-Object { $_.text }) -join '' }
            if ($text.Length -gt 900) { $text = $text.Substring(0, 900) + '…（以下、略）' }
            Write-Host $text
        }
    }
}
Write-Host '==== 一覧（CSV）の初めの6行'
foreach ($file in (Get-ChildItem .\records\lists\*.csv)) { Write-Host $file.FullName; Get-Content -LiteralPath $file.FullName -TotalCount 6 -Encoding UTF8 | Out-Host }
exit 0
