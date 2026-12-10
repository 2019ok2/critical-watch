# 通信（docs/design.md 7.1「取得のしかた」）: このシステムが、取得元から応答を受け取る唯一の手段。
# HTTPS の GET だけを使う。2xx が成功で、404 は「記録なし」としてそのまま返す。それ以外の応答と、
# 応答が無いことは、理由を問わず、待ってから試し直す。応答はバイト列で受け取り、UTF-8 として読む。
# .NET の HttpClient を使う。両方の PowerShell で同じ動きになり、404 を例外にせずに受け取れる。

$script:CWHttpUserAgent = 'CriticalWatch'
$script:CWHttpClient = $null

if ($PSVersionTable.PSVersion.Major -lt 6) {
    Add-Type -AssemblyName System.Net.Http
    # Windows PowerShell 5.1 は、構成によっては TLS 1.2 を使わない。今の版と同じく、使うものに加える。
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

function Get-CWHttpClient {
    # 1つのプロセスで1つだけ作って使い回す。プロキシは Windows の既定の設定に従う。待つ時間は
    # 要求ごとに決めるので、ここでは決めない。
    if ($null -eq $script:CWHttpClient) {
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AutomaticDecompression = [Net.DecompressionMethods]'GZip, Deflate'
        $client = [Net.Http.HttpClient]::new($handler)
        $client.Timeout = [Threading.Timeout]::InfiniteTimeSpan
        [void]$client.DefaultRequestHeaders.UserAgent.TryParseAdd($script:CWHttpUserAgent)
        $script:CWHttpClient = $client
    }
    return $script:CWHttpClient
}

function ConvertFrom-CWHttpBytes {
    # UTF-8 として読む。UTF-8 として正しくないバイトは置き換えの文字になり、先頭の BOM は除く。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][byte[]]$Bytes)
    $text = [Text.Encoding]::UTF8.GetString($Bytes)
    if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) { $text = $text.Substring(1) }
    return $text
}

function Invoke-CWHttpGet {
    # Url の応答。@{ Status; Text }。
    # Status 200 台: Text が応答の文。
    # Status 404:    記録なし。試し直さない。Text は $null。
    # Status 0:      LimitSeconds（この呼び出しの全体に使える秒数。待ち時間を含む）が尽きた。
    # それ以外の応答と、応答が無いことは、WaitSeconds の秒数を順に待って試し直す。すべて失敗
    # したら、試行ごとの結果を並べた例外を投げる。
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [AllowEmptyCollection()][int[]]$WaitSeconds = @(5, 10),
        [double]$LimitSeconds = -1
    )
    $uri = [Uri]$Url
    if ($uri.Scheme -cne 'https' -and -not ($uri.Scheme -ceq 'http' -and $uri.IsLoopback)) { throw ('HTTPS の URL ではありません: ' + $Url) }
    $outOfTime = [ordered]@{ Status = 0; Text = $null }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $failures = [Collections.Generic.List[string]]::new()
    for ($attempt = 0; $attempt -le $WaitSeconds.Length; $attempt++) {
        if ($attempt -gt 0) {
            $wait = $WaitSeconds[$attempt - 1]
            if ($LimitSeconds -ge 0 -and ($clock.Elapsed.TotalSeconds + $wait) -ge $LimitSeconds) { return $outOfTime }
            if ($wait -gt 0) { Start-Sleep -Seconds $wait }
        }
        $timeout = [double]$TimeoutSeconds
        if ($LimitSeconds -ge 0) {
            $left = $LimitSeconds - $clock.Elapsed.TotalSeconds
            if ($left -le 0) { return $outOfTime }
            if ($left -lt $timeout) { $timeout = $left }
        }
        $cancel = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($timeout))
        $response = $null
        try {
            $response = (Get-CWHttpClient).GetAsync($uri, $cancel.Token).GetAwaiter().GetResult()
            $status = [int]$response.StatusCode
            if ($status -eq 404) { return [ordered]@{ Status = 404; Text = $null } }
            if ($status -ge 200 -and $status -lt 300) {
                $bytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                return [ordered]@{ Status = $status; Text = (ConvertFrom-CWHttpBytes $bytes) }
            }
            $failures.Add('HTTP ' + $status)
        }
        catch {
            # 理由を問わず、試し直す。待つ時間を過ぎたときは、.NET が要求を取り消す。
            # 取り消しの例外の形は .NET の版で違うので、取り消したかどうかで見分ける。
            $reason = $_.Exception.GetBaseException()
            if ($cancel.IsCancellationRequested) {
                if ($LimitSeconds -ge 0 -and $clock.Elapsed.TotalSeconds -ge $LimitSeconds) { return $outOfTime }
                $failures.Add('応答なし（' + [Math]::Round($timeout) + '秒待った）')
            }
            else { $failures.Add('応答なし（' + $reason.Message + '）') }
        }
        finally {
            if ($null -ne $response) { $response.Dispose() }
            $cancel.Dispose()
        }
    }
    throw ($Url + ': ' + ($failures.ToArray() -join '、'))
}
