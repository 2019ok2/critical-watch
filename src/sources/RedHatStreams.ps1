# Red Hat が公開している、RHEL 8 の部品のサポートが終わる月を読む部品です。
#
# RHEL 8 の部品（Application Streams。Node.js 20 や Python 3.9 など）には、RHEL 8 の本体より先に、
# サポートが終わるものがあります。終わった部品について、Red Hat は、修正も、影響するかどうかも
# 書かなくなります。サーバーに入っていても、脆弱性は何も届きません。そこで、部品ごとの終わる月を、
# Red Hat の Web ページの表から読みます。
# ページの場所: https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle
#
# 脆弱性の判定には使いません。サーバーに入っている部品と比べて（src\InstalledList.ps1 の Get-CWEndingStreams）、
# 終わる前と、終わったときに、1回ずつ定期報告に載せます（設計書 7.1）。
#
# このファイルが受け持つのは、受け取った中身のどこを読むかです。いつ受け取り、どう記録するかは、
# 調査の部品（src\investigations\RedHatStreams.ps1）が受け持ちます。
#
# 形の違う行は、中身を推測で補わず、読めない記録にします。ほかの行は、そのまま使います。
#
# このファイルは、src\Observations.ps1（読めない記録の形）を使います。
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.1 の「RHEL 8 の部品の期限」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 読むページの場所です。ページは HTML という、Web ページの書き方で書いてあります。「<td>」のような印で、
# 表の欄などを区切ります。
$script:CWStreamsUrl = 'https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle'
# ページの中から、RHEL 8 の表だけを取り出すための、文字の並びの型（正規表現）です。「rhel8_application_streams」
# という目印から、その後の初めの表の終わり（</table>）までに当たります。次の目印は越えません。その先には、
# RHEL 8 の本体と同じ期限の部品など、別の表があるためです。
# 例: <a name="rhel8_application_streams"></a> … <table> … </table>
$script:CWStreamsTable = [regex]::new('(?s)<a name="rhel8_application_streams"></a>(?:(?!<a name=).)*?</table>', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 表の見出しの、知っている並びです。左から、部品の名前、出た月、サポートの終わる月、
# その部品が加わった RHEL 8 の版です。
$script:CWStreamsHeads = 'Application Stream、Release Date、Retirement Date、Release'
# 表の1行を取り出す型です。「<tr>」から「</tr>」までの、欄（<td>）のある行に当たります。
# 見出しの行には当たりません。
$script:CWStreamsRow = [regex]::new('(?s)<tr\b[^>]*>(?:(?!</tr>).)*?<td.*?</tr>', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
# 1行の中の、4つの欄の型です。部品の名前と版、出た月、サポートの終わる月、その部品が加わった RHEL 8 の版の順に
# 並びます。このうち、部品の名前（「Node.js 20」のように、版も付いたまま）と、終わる月を取り出します。たとえば、
# 次の形の行に当たります。
# 例: <tr><td>Node.js 20</td><td data-order="2023-11">…</td><td data-order="2026-04">…</td><td>…</td></tr>
$script:CWStreamsCells = [regex]::new('^<tr>\s*<td>\s*([^<]*\S [0-9][0-9.]*)\s*</td>\s*<td data-order="[0-9]{4}-[0-9]{2}">[^<]*</td>\s*<td data-order="([0-9]{4}-(?:0[1-9]|1[0-2]))">[^<]*</td>\s*<td>[^<]*</td>\s*</tr>$', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function ConvertFrom-CWRedHatStreams {
    # ページの文から、RHEL 8 の部品の名前と、サポートの終わる月を取り出します。
    #
    # ページの作りが変わったときに、違うものを読んでしまわないように、表の見出しの並びも確かめます。
    # RHEL 8 の表が無いとき、見出しの並びが違うとき、読める行が1つも無いときは、エラーとして止めます。
    # その回の調査は「取得できず」になります。
    #
    # 返す値（表）
    #   Records: 部品の名前（「Node.js 20」など）を見出しにした表。1つは、終わる月（End。「2026-04」など）を持つ
    #   Unread: 読めない記録の一覧
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    # RHEL 8 の表を取り出して、見出しの並びを確かめます。
    $table = $script:CWStreamsTable.Match($Text)
    if (-not $table.Success) { throw 'Red Hat の Application Streams のページに、RHEL 8 の表がありません。' }
    $heads = [string[]]@(foreach ($match in [regex]::Matches($table.Value, '<th scope="col">([^<]*)</th>')) { $match.Groups[1].Value.Trim() })
    if (($heads -join '、') -cne $script:CWStreamsHeads) { throw ('Red Hat の Application Streams のページの、RHEL 8 の表の見出しの並びが、知っている形と違います: ' + ($heads -join '、')) }
    # 表の行を、上から1つずつ読みます。知っている形でない行は、読めない記録に入れます。理由の文には、「<td>」
    # などの印を除いた、行の中の文を書きます。
    $records = [ordered]@{}
    $unread = [Collections.Generic.List[object]]::new()
    foreach ($row in $script:CWStreamsRow.Matches($table.Value)) {
        $cells = $script:CWStreamsCells.Match($row.Value)
        if (-not $cells.Success) { $unread.Add((New-CWUnread $null ('部品の行が、知っている形でない: ' + ([regex]::Replace($row.Value, '<[^>]*>|\s+', ' ')).Trim()))); continue }
        # 名前の中の、HTML だけの書き方（「&」を「&amp;」と書くなど）を、ふつうの文字に直します。
        # 同じ名前が2回目なら、読めない記録に入れます。
        $name = [Net.WebUtility]::HtmlDecode($cells.Groups[1].Value)
        if ($records.Contains($name)) { $unread.Add((New-CWUnread $name '同じ部品の行が2回ある')); continue }
        $records[$name] = [ordered]@{ End = $cells.Groups[2].Value }
    }
    # 2回出てきた部品は、どちらが正しいか分からないので、先に読めたほうも外します。
    Remove-CWUnreadRecords -Records $records -Unread $unread.ToArray()
    if ($records.Count -eq 0) { throw 'Red Hat の Application Streams のページの、RHEL 8 の表に、読める行が1つもありません。' }
    return [ordered]@{ Records = $records; Unread = $unread.ToArray() }
}
