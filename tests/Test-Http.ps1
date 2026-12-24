# 通信の部品（docs/design.md 7.1「取得のしかた」）を、この PC の中だけで受ける偽のサーバーへの
# 実際の通信で確かめる: 応答の読み方、圧縮の扱い、Red Hat のファイルの受け取り方、変わって
# いなければ受け取らないこと、試し直し、待つ時間、使える時間の上限。
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Http.ps1')

function Expand-Gzip {
    # gzip のバイト列を解いた文。通信の部品とは別の手順で解いて、確かめに使う。
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)
    $gzip = [IO.Compression.GZipStream]::new([IO.MemoryStream]::new($Bytes, $false), [IO.Compression.CompressionMode]::Decompress)
    $reader = [IO.StreamReader]::new($gzip, [Text.Encoding]::UTF8)
    try { return $reader.ReadToEnd() }
    finally { $reader.Dispose() }
}

$japanese = '{"説明":"脆弱性"}'
# 謝辞の人名が、UTF-8 でない文字コードのまま入った文書（保存した Oracle の文書と同じ）。
$latin = [byte[]](@([Text.Encoding]::UTF8.GetBytes('{"name":"B')) + @(0xFC) + @([Text.Encoding]::UTF8.GetBytes('low","cve":"CVE-2026-0001"}')))
# Red Hat のファイルの代わり。圧縮なしで約110 KB。
$fileText = '<cvemap>' + ('<Vulnerability name="CVE-2026-0001"><Details>説明</Details></Vulnerability>' * 1500) + '</cvemap>'
$file = [Text.Encoding]::UTF8.GetBytes($fileText)
$server = Start-CWHttpServer -Plan ([ordered]@{
        '/plain?a=1&b=2' = @((New-CWHttpStep -Bytes ([byte[]](@(0xEF, 0xBB, 0xBF) + @([Text.Encoding]::UTF8.GetBytes($japanese))))))
        '/gzip'          = @((New-CWHttpStep -Text $japanese -Gzip))
        '/latin'         = @((New-CWHttpStep -Bytes $latin))
        '/empty'         = @((New-CWHttpStep))
        '/br'            = @((New-CWHttpStep -Text $japanese -Encoding 'br'))
        '/broken'        = @((New-CWHttpStep -Text $japanese -Encoding 'gzip'))
        '/file'          = @((New-CWHttpStep -Bytes $file -Gzip))
        '/filecut'       = @((New-CWHttpStep -Bytes $file -Gzip -FirstBytes 20 -Cut), (New-CWHttpStep -Bytes $file -Gzip))
        '/fileplain'     = @((New-CWHttpStep -Bytes $file -FirstBytes 1 -StallMs 3000))
        '/missing'       = @((New-CWHttpStep -Status 404 -Text 'Not Found'))
        '/once'          = @((New-CWHttpStep -Status 503 -Text 'busy'), (New-CWHttpStep -Text 'ok'))
        '/cut'           = @((New-CWHttpStep -Abort), (New-CWHttpStep -Text 'ok'))
        '/bodycut'       = @((New-CWHttpStep -Text $japanese -FirstBytes 5 -Cut), (New-CWHttpStep -Text $japanese))
        '/down'          = @((New-CWHttpStep -Status 500), (New-CWHttpStep -Status 502), (New-CWHttpStep -Status 403))
        '/slow'          = @((New-CWHttpStep -Text 'late' -DelayMs 3000))
        '/stall'         = @((New-CWHttpStep -Text $japanese -FirstBytes 5 -StallMs 3000))
        '/filestall'     = @((New-CWHttpStep -Bytes $file -Gzip -FirstBytes 20 -StallMs 3000))
        '/idle'          = @((New-CWHttpStep -Text 'idle'))
        '/dated'         = @((New-CWHttpStep -Text $japanese -LastModified 'Fri, 11 Dec 2026 13:51:02 GMT' -ETag '"abc-1"'))
        '/tagged'        = @((New-CWHttpStep -Text $japanese -ETag 'W/"0x8DE-KEV"'))
        '/datedfile'     = @((New-CWHttpStep -Bytes $file -Gzip -LastModified 'Sat, 12 Dec 2026 09:12:00 GMT'))
        '/never'         = @((New-CWHttpStep -Status 304))
    })
# 偽のサーバーは、要求を1つずつ順に受ける。前の応答の途中で止まっている間は、次の要求を待たせる。
# 待つ時間を確かめる前に、止まっている応答が終わるのを待つ。
$waitIdle = { Assert-CWEqual 'idle' (Invoke-CWHttpGet -Url ($server.Base + '/idle')).Text '偽のサーバーが、次の要求を受けられる。' }
try {
    # 1. 応答の読み方。
    $read = Invoke-CWHttpGet -Url ($server.Base + '/plain?a=1&b=2')
    Assert-CWEqual 200 $read.Status '成功の応答は、コードを返す。'
    Assert-CWEqual $japanese $read.Text 'UTF-8 として読み、先頭の BOM は除く。'
    Assert-CWEqual $japanese (Invoke-CWHttpGet -Url ($server.Base + '/gzip')).Text '圧縮された応答は、解いて読む。'
    $text = (Invoke-CWHttpGet -Url ($server.Base + '/latin')).Text
    Assert-CWEqual ('{"name":"B' + [char]0xFFFD + 'low","cve":"CVE-2026-0001"}') $text 'UTF-8 として正しくないバイトは置き換えの文字にし、ほかはそのまま読む。'
    Assert-CWEqual '' (Invoke-CWHttpGet -Url ($server.Base + '/empty')).Text '空の応答は、空の文。'
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/br') -WaitSeconds @() } 'gzip のほかの圧縮の応答は、失敗。'
    Assert-CWEqual ($server.Base + '/br: 知らない圧縮（br）') $caught.Message '失敗の文に、圧縮の名前を書く。'
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/broken') -WaitSeconds @() } 'gzip と名乗っていて解けない応答は、失敗。'
    Assert-CWTrue ($caught.Message.StartsWith($server.Base + '/broken: 壊れた gzip（', [StringComparison]::Ordinal)) ('失敗の文に、解けなかったことを書く: ' + $caught.Message)

    # 2. Red Hat のファイル: 圧縮されたまま受け取る。
    $read = Invoke-CWHttpGet -Url ($server.Base + '/file') -KeepGzip
    Assert-CWEqual 200 $read.Status '圧縮されたまま受け取るときも、成功の応答は、コードを返す。'
    Assert-CWTrue (-not $read.Contains('Text')) '圧縮されたまま受け取るときは、文にしない。'
    Assert-CWEqual '1F-8B' ([BitConverter]::ToString($read.Bytes, 0, 2)) '受け取ったバイト列は、gzip のまま（先頭の2バイト）。'
    Assert-CWTrue ($read.Bytes.Length -lt ($file.Length / 10)) ('受け取ったバイト列は、解いていない大きさ: ' + $read.Bytes.Length)
    Assert-CWTrue ((Expand-Gzip $read.Bytes) -ceq $fileText) '受け取ったバイト列を解くと、元のファイルになる。'
    $read = Invoke-CWHttpGet -Url ($server.Base + '/filecut') -KeepGzip -WaitSeconds @(0, 0)
    Assert-CWTrue ((Expand-Gzip $read.Bytes) -ceq $fileText) '本文の途中で接続を切られたら試し直し、途中までの分は使わない。'
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/fileplain') -KeepGzip -WaitSeconds @() } '圧縮されていない応答は、失敗。'
    Assert-CWEqual ($server.Base + '/fileplain: gzip でない応答') $caught.Message '失敗の文に、gzip でなかったことを書く。'
    Assert-CWTrue ($clock.Elapsed.TotalSeconds -lt 2) ('gzip でない応答の本文は、受け取らない（本文を待たない）: ' + $clock.Elapsed.TotalSeconds)
    Assert-CWTrue ((Invoke-CWHttpGet -Url ($server.Base + '/fileplain')).Text -ceq $fileText) '同じ応答を、文としては読める。'

    # 3. 変わっていなければ受け取らない。更新時刻と印は、取得元が書いたまま返し、そのまま付ける。
    $read = Invoke-CWHttpGet -Url ($server.Base + '/dated')
    Assert-CWEqual 'Fri, 11 Dec 2026 13:51:02 GMT|"abc-1"' ($read.LastModified + '|' + $read.ETag) '成功の応答は、付いていた更新時刻と印を返す。'
    Assert-CWEqual $japanese $read.Text '更新時刻の付いた応答も、文を読む。'
    $same = Invoke-CWHttpGet -Url ($server.Base + '/dated') -IfModifiedSince $read.LastModified
    Assert-CWEqual 304 $same.Status '更新時刻を付けた要求に、変わっていないと答えたら、そのまま返す。'
    Assert-CWTrue (-not $same.Contains('Text')) '変わっていない応答に、文は無い。'
    Assert-CWEqual 200 (Invoke-CWHttpGet -Url ($server.Base + '/dated') -IfModifiedSince 'Thu, 10 Dec 2026 00:00:00 GMT').Status '更新時刻が違えば、すべてを受け取る。'
    $read = Invoke-CWHttpGet -Url ($server.Base + '/tagged')
    Assert-CWTrue ($null -eq $read.LastModified -and $read.ETag -ceq 'W/"0x8DE-KEV"') '更新時刻の無い応答は、印だけを返す。'
    Assert-CWEqual 304 (Invoke-CWHttpGet -Url ($server.Base + '/tagged') -IfNoneMatch $read.ETag).Status '印を付けた要求に、変わっていないと答えたら、そのまま返す。'
    $read = Invoke-CWHttpGet -Url ($server.Base + '/plain?a=1&b=2')
    Assert-CWTrue ($null -eq $read.LastModified -and $null -eq $read.ETag) '更新時刻も印も無い応答は、どちらも無しで返す。'
    $read = Invoke-CWHttpGet -Url ($server.Base + '/datedfile') -KeepGzip
    Assert-CWEqual 'Sat, 12 Dec 2026 09:12:00 GMT' $read.LastModified '圧縮されたまま受け取るときも、更新時刻を返す。'
    Assert-CWEqual 304 (Invoke-CWHttpGet -Url ($server.Base + '/datedfile') -KeepGzip -IfModifiedSince $read.LastModified).Status '圧縮されたまま受け取る要求も、変わっていなければ受け取らない。'
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/never') -WaitSeconds @() } '何も付けていない要求への 304 は、失敗。'
    Assert-CWEqual ($server.Base + '/never: HTTP 304') $caught.Message '失敗の文に、応答のコードを書く。'
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/missing') -WaitSeconds @(0, 0) } '404 も、ほかの失敗と同じに扱う。'
    Assert-CWEqual ($server.Base + '/missing: HTTP 404、HTTP 404、HTTP 404') $caught.Message '404 も試し直し、失敗の文に並べる。'

    # 4. それ以外の応答と、応答が無いことは、理由を問わず試し直す。
    Assert-CWEqual 'ok' (Invoke-CWHttpGet -Url ($server.Base + '/once') -WaitSeconds @(0, 0)).Text '503 の後で成功すれば、成功。'
    Assert-CWEqual 'ok' (Invoke-CWHttpGet -Url ($server.Base + '/cut') -WaitSeconds @(0, 0)).Text '接続を切られた後で成功すれば、成功。'
    Assert-CWEqual $japanese (Invoke-CWHttpGet -Url ($server.Base + '/bodycut') -WaitSeconds @(0, 0)).Text '本文の途中で接続を切られた後で成功すれば、成功。'
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/down') -WaitSeconds @(0, 0) } '3回とも失敗すれば、失敗。'
    Assert-CWEqual ($server.Base + '/down: HTTP 500、HTTP 502、HTTP 403') $caught.Message '失敗の文に、試行ごとの応答のコードを並べる。'

    # 5. 待つ時間を過ぎた応答は、応答なし。本文の途中で止まった応答も同じ。
    $clock.Restart()
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/slow') -TimeoutSeconds 1 -WaitSeconds @() } '待つ時間を過ぎたら、失敗。'
    Assert-CWEqual ($server.Base + '/slow: 応答なし（1秒待った）') $caught.Message '失敗の文に、応答が無かったことを書く。'
    Assert-CWTrue ($clock.Elapsed.TotalSeconds -lt 2.5) '応答を、待つ時間より長くは待たない。'
    & $waitIdle
    $clock.Restart()
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/stall') -TimeoutSeconds 1 -WaitSeconds @() } '本文の途中で待つ時間を過ぎたら、失敗。'
    Assert-CWEqual ($server.Base + '/stall: 応答なし（1秒待った）') $caught.Message '本文の途中で止まった応答も、応答なし。'
    Assert-CWTrue ($clock.Elapsed.TotalSeconds -lt 2.5) ('本文の途中でも、待つ時間より長くは待たない: ' + $clock.Elapsed.TotalSeconds)

    # 6. 使える時間の上限が尽きたら、失敗。失敗の文に、使えた時間を書く。
    & $waitIdle
    $clock.Restart()
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/filestall') -KeepGzip -TimeoutSeconds 60 -LimitSeconds 1 } '本文の途中で上限が尽きたら、失敗。'
    Assert-CWEqual ($server.Base + '/filestall: 合わせて1秒で受け取り終えなかった') $caught.Message '失敗の文に、使えた時間を書く。'
    Assert-CWTrue ($clock.Elapsed.TotalSeconds -lt 2.5) ('本文の途中でも、上限より長くは待たない: ' + $clock.Elapsed.TotalSeconds)
    $clock.Restart()
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/slow') -TimeoutSeconds 60 -LimitSeconds 1 } '上限が尽きたら、失敗。'
    Assert-CWEqual ($server.Base + '/slow: 合わせて1秒で受け取り終えなかった') $caught.Message '応答を待つ間に上限が尽きたときも、同じ文。'
    Assert-CWTrue ($clock.Elapsed.TotalSeconds -lt 2.5) '上限より長くは待たない。'
    & $waitIdle
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/down') -WaitSeconds @(5, 5) -LimitSeconds 3 } '試し直しの待ち時間が上限を超えるなら、待たずに失敗。'
    Assert-CWEqual ($server.Base + '/down: 合わせて3秒で受け取り終えなかった（HTTP 403）') $caught.Message '失敗の文に、それまでの試行の結果も書く。'
    $caught = Assert-CWThrows { Invoke-CWHttpGet -Url ($server.Base + '/plain?a=1&b=2') -LimitSeconds 0 } '残りの時間が無ければ、要求しない。'
    Assert-CWEqual '5分' (Format-CWHttpLimit 300) '使えた時間は、分で割り切れれば分で書く（Red Hat のファイルは、合わせて5分）。'

    # 7. 受けた要求: 試し直した回数、User-Agent、求める圧縮。
    $counts = @{}
    $datedSent = ''
    $taggedSent = ''
    foreach ($entry in (Get-CWHttpServerLog $server)) {
        # 偽のサーバーが、待ちきれずに去った相手に書けなかった、という記録は、要求ではない。
        if ($entry['Method'] -ceq 'ERROR') { continue }
        $requested = [string]$entry['Url']
        Assert-CWEqual 'GET' $entry['Method'] ('GET だけを使う: ' + $requested)
        Assert-CWEqual 'CriticalWatch' $entry['UserAgent'] ('User-Agent に、PC や人を示す情報を入れない: ' + $requested)
        Assert-CWEqual 'gzip' $entry['AcceptEncoding'] ('圧縮は、gzip だけを求める: ' + $requested)
        $counts[$requested] = [int]$counts[$requested] + 1
        if ($requested -ceq '/dated') { $datedSent += [string]$entry['IfModifiedSince'] + '|' + [string]$entry['IfNoneMatch'] + ';' }
        if ($requested -ceq '/tagged') { $taggedSent += [string]$entry['IfModifiedSince'] + '|' + [string]$entry['IfNoneMatch'] + ';' }
    }
    Assert-CWEqual '|;Fri, 11 Dec 2026 13:51:02 GMT|;Thu, 10 Dec 2026 00:00:00 GMT|;' $datedSent '更新時刻は、渡されたときだけ、渡されたままの値で付ける。'
    Assert-CWEqual '|;|W/"0x8DE-KEV";' $taggedSent '印は、渡されたときだけ、渡されたままの値で付ける。' 
    Assert-CWEqual 2 $counts['/plain?a=1&b=2'] '問い合わせの部分を、そのまま送る。残りの時間が無いときは要求しない。'
    Assert-CWEqual 3 $counts['/missing'] '404 は、3回試した。'
    Assert-CWEqual 3 $counts['/dated'] '更新時刻の付いた URL に、3回要求した。'
    Assert-CWEqual 2 $counts['/once'] '503 は1回試し直した。'
    Assert-CWEqual 2 $counts['/cut'] '切られた接続は1回試し直した。'
    Assert-CWEqual 2 $counts['/filecut'] '本文の途中で切られたファイルは1回試し直した。'
    Assert-CWEqual 2 $counts['/bodycut'] '本文の途中で切られた応答は1回試し直した。'
    Assert-CWEqual 4 $counts['/down'] '失敗し続ける URL は、3回試した（時間切れの1回を加えて4回）。'
}
finally { Stop-CWHttpServer $server }

# 8. HTTPS でない URL には、要求しない。この PC の中の偽のサーバーだけは別。
$caught = Assert-CWThrows { Invoke-CWHttpGet -Url 'http://example.com/a' } 'HTTPS でない URL は断る。'
Assert-CWEqual 'HTTPS の URL ではありません: http://example.com/a' $caught.Message '断った理由が分かる。'

Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Http.ps1')) -join [Environment]::NewLine) '通信の部品は、ソースの規則を守る。'

Write-Output ('合格 Test-Http（PowerShell ' + $PSVersionTable.PSVersion + '）')
