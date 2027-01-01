# RHEL 8 の部品の期限（docs/design.md 7.1 の「RHEL 8 の部品の期限」）: Red Hat の Application Streams のページ（HTML）から、RHEL 8 の
# 部品ごとの、サポートの終わる月を読む。
# 取得する URL: https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle
# 脆弱性の判定には使わない。サーバーに入っている部品と比べて（src/InstalledList.ps1 の Get-CWEndingStreams）、定期報告に載せる。
# src/Observations.ps1（読めない記録の形）が要る。

$script:CWStreamsUrl = 'https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle'
# RHEL 8 の表。次の節（RHEL 8 の本体と同じ期限の部品など）の表まで、読み進まない。
$script:CWStreamsTable = [regex]::new('(?s)<a name="rhel8_application_streams"></a>(?:(?!<a name=).)*?</table>', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:CWStreamsHeads = 'Application Stream、Release Date、Retirement Date、Release'
$script:CWStreamsRow = [regex]::new('(?s)<tr\b[^>]*>(?:(?!</tr>).)*?<td.*?</tr>', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 1行: 名前と版、出た月、終わる月、その部品が加わった RHEL 8 の版。
$script:CWStreamsCells = [regex]::new('^<tr>\s*<td>\s*([^<]*\S [0-9][0-9.]*)\s*</td>\s*<td data-order="[0-9]{4}-[0-9]{2}">[^<]*</td>\s*<td data-order="([0-9]{4}-(?:0[1-9]|1[0-2]))">[^<]*</td>\s*<td>[^<]*</td>\s*</tr>$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function ConvertFrom-CWRedHatStreams {
    # ページ: @{ Records = 部品の名前（「Node.js 20」）-> @{ End = 終わる月（「2026-04」） }; Unread = 読めない記録 }。
    # RHEL 8 の表が無いか、見出しの並びが知っている形と違うか、読める行が1つも無ければ、例外を投げる。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $table = $script:CWStreamsTable.Match($Text)
    if (-not $table.Success) { throw 'Red Hat の Application Streams のページに、RHEL 8 の表がありません。' }
    $heads = [string[]]@(foreach ($match in [regex]::Matches($table.Value, '<th scope="col">([^<]*)</th>')) { $match.Groups[1].Value.Trim() })
    if (($heads -join '、') -cne $script:CWStreamsHeads) { throw ('Red Hat の Application Streams のページの、RHEL 8 の表の見出しの並びが、知っている形と違います: ' + ($heads -join '、')) }
    $records = [ordered]@{}
    $unread = [Collections.Generic.List[object]]::new()
    foreach ($row in $script:CWStreamsRow.Matches($table.Value)) {
        $cells = $script:CWStreamsCells.Match($row.Value)
        if (-not $cells.Success) { $unread.Add((New-CWUnread $null ('部品の行が、知っている形でない: ' + ([regex]::Replace($row.Value, '<[^>]*>|\s+', ' ')).Trim()))); continue }
        $name = [Net.WebUtility]::HtmlDecode($cells.Groups[1].Value)
        if ($records.Contains($name)) { $unread.Add((New-CWUnread $name '同じ部品の行が2回ある')); continue }
        $records[$name] = [ordered]@{ End = $cells.Groups[2].Value }
    }
    Remove-CWUnreadRecords -Records $records -Unread $unread.ToArray()
    if ($records.Count -eq 0) { throw 'Red Hat の Application Streams のページの、RHEL 8 の表に、読める行が1つもありません。' }
    return [ordered]@{ Records = $records; Unread = $unread.ToArray() }
}
