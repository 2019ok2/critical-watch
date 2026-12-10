# 通信の部品（docs/design.md 7.1「取得のしかた」）を、この PC の中だけで受ける偽のサーバーへの
# 実際の通信で確かめる: 応答の読み方、404 の扱い、試し直し、待つ時間、使える時間の上限。
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Http.ps1')

$japanese = '{"説明":"脆弱性"}'
# 謝辞の人名が、UTF-8 でない文字コードのまま入った文書（保存した Oracle の文書と同じ）。
$latin = [byte[]](@([Text.Encoding]::UTF8.GetBytes('{"name":"B')) + @(0xFC) + @([Text.Encoding]::UTF8.GetBytes('low","cve":"CVE-2026-0001"}')))
$server = Start-CWHttpServer -Plan ([ordered]@{
        '/plain?a=1&b=2' = @((New-CWHttpStep -Bytes ([byte[]](@(0xEF, 0xBB, 0xBF) + @([Text.Encoding]::UTF8.GetBytes($japanese))))))
        '/gzip'          = @((New-CWHttpStep -Text $japanese -Gzip))
        '/latin'         = @((New-CWHttpStep -Bytes $latin))
        '/empty'         = @((New-CWHttpStep))
        '/missing'       = @((New-CWHttpStep -Status 404 -Text 'Not Found'))
        '/once'          = @((New-CWHttpStep -Status 503 -Text 'busy'), (New-CWHttpStep -Text 'ok'))
        '/cut'           = @((New-CWHttpStep -Abort), (New-CWHttpStep -Text 'ok'))
        '/down'          = @((New-CWHttpStep -Status 500), (New-CWHttpStep -Status 502), (New-CWHttpStep -Status 403))
        '/slow'          = @((New-CWHttpStep -Text 'late' -DelayMs 3000))
    })
try {
    # 1. 応答の読み方。
    $read = Invoke-CWHttpGet -Url ($server.Base + '/plain?a=1&b=2')
    Assert-CWEqual 200 $read.Status '成功の応答は、コードを返す。'
    Assert-CWEqual $japanese $read.Text 'UTF-8 として読み、先頭の BOM は除く。'
    Assert-CWEqual $japanese (Invoke-CWHttpGet -Url ($server.Base + '/gzip')).Text '圧縮された応答は、解いて読む。'
    $text = (Invoke-CWHttpGet -Url ($server.Base + '/latin')).Text
    Assert-CWEqual ('{"name":"B' + [char]0xFFFD + 'low","cve":"CVE-2026-0001"}') $text 'UTF-8 として正しくないバイトは置き換えの文字にし、ほかはそのまま読む。'
    Assert-CWEqual '' (Invoke-CWHttpGet -Url ($server.Base + '/empty')).Text '空の応答は、空の文。'

    # 2. 404 は「記録なし」。試し直さない。
    $read = Invoke-CWHttpGet -Url ($server.Base + '/missing') -WaitSeconds @(0, 0)
    Assert-CWEqual 404 $read.Status '404 は、失敗にせずに返す。'
    Assert-CWTrue ($null -eq $read.Text) '404 の応答の文は読まない。'

    # 3. それ以外の応答と、応答が無いことは、理由を問わず試し直す。
    Assert-CWEqual 'ok' (Invoke-CWHttpGet -Url ($server.Base + '/once') -WaitSeconds @(0, 0)).Text '503 の後で成功すれば、成功。'
    Assert-CWEqual 'ok' (Invoke-CWHttpGet -Url ($server.Base + '/cut') -WaitSeconds @(0, 0)).Text '接続を切られた後で成功すれば、成功。'
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/down') -WaitSeconds @(0, 0) } '3回とも失敗すれば、失敗。'
    Assert-CWEqual ($server.Base + '/down: HTTP 500、HTTP 502、HTTP 403') $caught.Message '失敗の文に、試行ごとの応答のコードを並べる。'

    # 4. 待つ時間を過ぎた応答は、応答なし。
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/slow') -TimeoutSeconds 1 -WaitSeconds @() } '待つ時間を過ぎたら、失敗。'
    Assert-CWEqual ($server.Base + '/slow: 応答なし（1秒待った）') $caught.Message '失敗の文に、応答が無かったことを書く。'
    Assert-CWTrue ($clock.Elapsed.TotalSeconds -lt 2.5) '応答を、待つ時間より長くは待たない。'

    # 5. 使える時間の上限が尽きたら、失敗ではなく、時間切れを返す。
    $clock.Restart()
    $read = Invoke-CWHttpGet -Url ($server.Base + '/slow') -TimeoutSeconds 60 -LimitSeconds 1
    Assert-CWEqual 0 $read.Status '上限が尽きたら、Status 0 を返す。'
    Assert-CWTrue ($clock.Elapsed.TotalSeconds -lt 2.5) '上限より長くは待たない。'
    Assert-CWEqual 0 (Invoke-CWHttpGet -Url ($server.Base + '/down') -WaitSeconds @(5, 5) -LimitSeconds 3).Status '試し直しの待ち時間が上限を超えるなら、待たずに時間切れを返す。'
    Assert-CWEqual 0 (Invoke-CWHttpGet -Url ($server.Base + '/plain?a=1&b=2') -LimitSeconds 0).Status '残りの時間が無ければ、要求しない。'

    # 6. 受けた要求: 試し直した回数と、User-Agent。
    $counts = @{}
    foreach ($entry in (Get-CWHttpServerLog $server)) {
        $requested = [string]$entry['Url']
        Assert-CWEqual 'GET' $entry['Method'] ('GET だけを使う: ' + $requested)
        Assert-CWEqual 'CriticalWatch' $entry['UserAgent'] ('User-Agent に、PC や人を示す情報を入れない: ' + $requested)
        $counts[$requested] = [int]$counts[$requested] + 1
    }
    Assert-CWEqual 1 $counts['/plain?a=1&b=2'] '問い合わせの部分を、そのまま送る。残りの時間が無いときは要求しない。'
    Assert-CWEqual 1 $counts['/missing'] '404 は試し直さない。'
    Assert-CWEqual 2 $counts['/once'] '503 は1回試し直した。'
    Assert-CWEqual 2 $counts['/cut'] '切られた接続は1回試し直した。'
    Assert-CWEqual 4 $counts['/down'] '失敗し続ける URL は、3回試した（時間切れの1回を加えて4回）。'
}
finally { Stop-CWHttpServer $server }

# 7. HTTPS でない URL には、要求しない。この PC の中の偽のサーバーだけは別。
$caught = Assert-CWThrows { Invoke-CWHttpGet -Url 'http://example.com/a' } 'HTTPS でない URL は断る。'
Assert-CWEqual 'HTTPS の URL ではありません: http://example.com/a' $caught.Message '断った理由が分かる。'

Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Http.ps1')) -join [Environment]::NewLine) '通信の部品は、ソースの規則を守る。'

Write-Output ('合格 Test-Http（PowerShell ' + $PSVersionTable.PSVersion + '）')
