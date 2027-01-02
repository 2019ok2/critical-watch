# 通信（docs/design.md 7.1「取得のしかた」「変わっていなければ受け取らない」）: このシステムが、
# 取得元から応答を受け取る唯一の手段。
# HTTPS の GET だけを使う。2xx が成功。調査が、前に受け取った応答の更新時刻か印を渡したときは、
# 要求に付け、取得元が「変わっていない」（304）と答えたら、失敗ではなく、そのまま返す。それ以外の
# 応答と、応答が無いことは、理由を問わず、待ってから試し直す。すべて失敗したら、例外を投げる。
# 応答はバイト列で受け取り、UTF-8 として読む。圧縮は gzip だけを求め、圧縮された応答は、
# 受け取った後で、この部品が解く。Red Hat のファイル（圧縮なしで約500 MB）だけは、解かずに、
# gzip のままのバイト列で返す（KeepGzip）。NVD の年ごとのファイルは、gzip のファイルそのものを配っていて、応答に
# 圧縮の印が無い。受け取ったままのバイト列で返す（Packed）。
# .NET の HttpClient を使う。成功でない応答を例外にせずに受け取れる。追加の部品は要らない。

$script:CWHttpUserAgent = 'CriticalWatch'
$script:CWHttpClient = $null
# Invoke-CWHttpGetMany が、1つの取得元に、同時につなぐ数（docs/design.md 7.1、15章の実験 BK）。
$script:CWHttpParallel = 16

Add-Type -AssemblyName System.Net.Http
# Windows PowerShell 5.1 は、構成によっては TLS 1.2 を使わない。使うものに加える。
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
# 既定のプロキシが認証を求めたら、動かしている Windows のアカウントで応じる（NTLM、Negotiate、Kerberos
# だけ）。TLS と同じく、プロセスの全体に効くので、Teams への送信（src/Teams.ps1）にも効く。
if ($null -ne [Net.WebRequest]::DefaultWebProxy) { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultCredentials }

function Get-CWHttpClient {
    # 1つのプロセスで1つだけ作って使い回す。プロキシは Windows の既定の設定に従う（認証は上）。待つ時間は
    # 要求ごとに決めるので、ここでは決めない。圧縮を解くことは、.NET に任せない。任せると、
    # Red Hat のファイルを、解かずに受け取れない。
    if ($null -eq $script:CWHttpClient) {
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AutomaticDecompression = [Net.DecompressionMethods]::None
        $client = [Net.Http.HttpClient]::new($handler)
        $client.Timeout = [Threading.Timeout]::InfiniteTimeSpan
        [void]$client.DefaultRequestHeaders.UserAgent.TryParseAdd($script:CWHttpUserAgent)
        [void]$client.DefaultRequestHeaders.AcceptEncoding.TryParseAdd('gzip')
        $script:CWHttpClient = $client
    }
    return $script:CWHttpClient
}

function Expand-CWHttpGzip {
    # gzip で圧縮されたバイト列を解いたバイト列。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][byte[]]$Bytes)
    $plain = [IO.MemoryStream]::new()
    $gzip = [IO.Compression.GZipStream]::new([IO.MemoryStream]::new($Bytes, $false), [IO.Compression.CompressionMode]::Decompress)
    try {
        $buffer = [byte[]]::new(81920)
        while ($true) {
            $count = $gzip.Read($buffer, 0, $buffer.Length)
            if ($count -le 0) { break }
            $plain.Write($buffer, 0, $count)
        }
    }
    finally { $gzip.Dispose() }
    return , $plain.ToArray()
}

function ConvertFrom-CWHttpBytes {
    # UTF-8 として読む。UTF-8 として正しくないバイトは置き換えの文字になり、先頭の BOM は除く。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][byte[]]$Bytes)
    $text = [Text.Encoding]::UTF8.GetString($Bytes)
    if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) { $text = $text.Substring(1) }
    return $text
}

function Get-CWHttpHeader {
    # 応答のヘッダーの値を、取得元が書いたまま。無ければ $null。次の要求に、そのまま付けるため。
    param([Parameter(Mandatory = $true)]$Headers, [Parameter(Mandatory = $true)][string]$Name)
    $values = $null
    if (-not $Headers.TryGetValues($Name, [ref]$values)) { return $null }
    foreach ($value in $values) { if ($value) { return [string]$value } }
    return $null
}

function Format-CWHttpLimit {
    # 使える時間を、「5分」「3秒」のように示す。
    param([Parameter(Mandatory = $true)][double]$Seconds)
    if ($Seconds -ge 60 -and ($Seconds % 60) -eq 0) { return ([string][int]($Seconds / 60) + '分') }
    return ([string]$Seconds + '秒')
}

function Invoke-CWHttpGet {
    # Url の応答。@{ Status; Text; LastModified; ETag }。KeepGzip のときは、Text の代わりに Bytes。
    # Status 200 台: Text が応答の文。圧縮された応答は、解いてから読む。KeepGzip のときは、
    #                解かずに、gzip のままのバイト列を Bytes で返す。LastModified と ETag は、
    #                応答に付いていた更新時刻と印（無ければ $null）。
    # Status 304:    IfModifiedSince か IfNoneMatch を付けた要求に、取得元が「変わっていない」と
    #                答えた。本文は無い。
    # それ以外の応答と、応答が無いことは、WaitSeconds の秒数を順に待って試し直す。すべて失敗
    # したら、試行ごとの結果を並べた例外を投げる。どの試行にも応答があったときだけ、例外の
    # Data['CWAnswered'] に、その結果の文を入れる。応答が無い失敗（通信の全体が止まっているときを
    # 含む）と見分けるため。gzip のほかの圧縮の応答と、解けない gzip も、
    # 失敗。KeepGzip のときは、gzip でない応答も失敗で、その本文は受け取らない。
    # Packed のときも、Bytes で返す。圧縮の印のある応答は、失敗。
    # TimeoutSeconds は、1回の試行で、要求を送ってから本文を受け取り終えるまでに待つ秒数。
    # LimitSeconds は、この呼び出しの全体に使える秒数（待ち時間を含む）。尽きたら、例外を投げる。
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [AllowEmptyCollection()][int[]]$WaitSeconds = @(5, 10),
        [double]$LimitSeconds = -1,
        [switch]$KeepGzip,
        [switch]$Packed,
        [AllowNull()][AllowEmptyString()][string]$IfModifiedSince,
        [AllowNull()][AllowEmptyString()][string]$IfNoneMatch
    )
    $uri = [Uri]$Url
    if ($uri.Scheme -cne 'https' -and -not ($uri.Scheme -ceq 'http' -and $uri.IsLoopback)) { throw ('HTTPS の URL ではありません: ' + $Url) }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $failures = [Collections.Generic.List[string]]::new()
    $outOfTime = $false
    $silent = $false
    for ($attempt = 0; $attempt -le $WaitSeconds.Length -and -not $outOfTime; $attempt++) {
        if ($attempt -gt 0) {
            $wait = $WaitSeconds[$attempt - 1]
            if ($LimitSeconds -ge 0 -and ($clock.Elapsed.TotalSeconds + $wait) -ge $LimitSeconds) { $outOfTime = $true; break }
            if ($wait -gt 0) { Start-Sleep -Seconds $wait }
        }
        $timeout = [double]$TimeoutSeconds
        if ($LimitSeconds -ge 0) {
            $left = $LimitSeconds - $clock.Elapsed.TotalSeconds
            if ($left -le 0) { $outOfTime = $true; break }
            if ($left -lt $timeout) { $timeout = $left }
        }
        $started = $clock.Elapsed.TotalSeconds
        $cancel = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($timeout))
        $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, $uri)
        # 取得元が書いた値を、そのまま返す。書き方を変えると、同じ内容でも「変わった」と答える
        # 取得元があるため。
        if ($IfModifiedSince) { [void]$request.Headers.TryAddWithoutValidation('If-Modified-Since', $IfModifiedSince) }
        if ($IfNoneMatch) { [void]$request.Headers.TryAddWithoutValidation('If-None-Match', $IfNoneMatch) }
        $response = $null
        $failure = $null
        $late = $false
        try {
            # 先に、応答のコードとヘッダーだけを受け取る。gzip でない Red Hat のファイル
            # （約500 MB）の本文を、メモリーに入れないため。
            $response = (Get-CWHttpClient).SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cancel.Token).GetAwaiter().GetResult()
            $status = [int]$response.StatusCode
            if ($status -eq 304 -and ($IfModifiedSince -or $IfNoneMatch)) { return [ordered]@{ Status = 304 } }
            $packing = @($response.Content.Headers.ContentEncoding) -join ', '
            if ($status -lt 200 -or $status -ge 300) { $failure = 'HTTP ' + $status }
            elseif ($KeepGzip -and $packing -ne 'gzip') { $failure = 'gzip でない応答' }
            elseif ($Packed -and $packing -ne '') { $failure = '圧縮の印のある応答（' + $packing + '）' }
            elseif ($packing -ne '' -and $packing -ne 'gzip') { $failure = '知らない圧縮（' + $packing + '）' }
            else {
                $result = [ordered]@{
                    Status       = $status
                    LastModified = (Get-CWHttpHeader $response.Content.Headers 'Last-Modified')
                    ETag         = (Get-CWHttpHeader $response.Headers 'ETag')
                }
                # 本文を受け取る。待つのは、この試行の残りの時間まで。.NET の取り消しは、ヘッダーを
                # 受け取った後の読み取りには届かないことがあるので、待つ時間をここで数える。
                $body = [IO.MemoryStream]::new()
                $copy = $response.Content.CopyToAsync($body)
                $rest = [Math]::Max(0, $timeout - ($clock.Elapsed.TotalSeconds - $started))
                if (-not $copy.Wait([TimeSpan]::FromSeconds($rest))) { $late = $true }
                elseif ($KeepGzip -or $Packed) { $result['Bytes'] = $body.ToArray(); return $result }
                else {
                    $bytes = $body.ToArray()
                    if ($packing -eq 'gzip') {
                        try { $bytes = Expand-CWHttpGzip $bytes }
                        catch { $failure = '壊れた gzip（' + $_.Exception.GetBaseException().Message + '）' }
                    }
                    if ($null -eq $failure) { $result['Text'] = ConvertFrom-CWHttpBytes $bytes; return $result }
                }
            }
        }
        catch {
            # 理由を問わず、試し直す。待つ時間を過ぎたときは、.NET が要求を取り消す。
            # 取り消しの例外の形は .NET の版で違うので、取り消したかどうかで見分ける。
            if ($cancel.IsCancellationRequested) { $late = $true }
            else { $silent = $true; $failure = '応答なし（' + $_.Exception.GetBaseException().Message + '）' }
        }
        finally {
            # 本文を受け取っている途中の応答は、ここで閉じると、接続ごと打ち切られる。
            if ($null -ne $response) { $response.Dispose() }
            $request.Dispose()
            $cancel.Dispose()
        }
        if ($late) {
            if ($LimitSeconds -ge 0 -and $clock.Elapsed.TotalSeconds -ge $LimitSeconds) { $outOfTime = $true; break }
            $silent = $true
            $failure = '応答なし（' + [Math]::Round($timeout) + '秒待った）'
        }
        $failures.Add($failure)
    }
    if ($outOfTime) {
        $text = $Url + ': 合わせて' + (Format-CWHttpLimit $LimitSeconds) + 'で受け取り終えなかった'
        if ($failures.Count -gt 0) { $text += '（' + ($failures.ToArray() -join '、') + '）' }
        throw $text
    }
    $reasons = $failures.ToArray() -join '、'
    $problem = [InvalidOperationException]::new($Url + ': ' + $reasons)
    if (-not $silent) { $problem.Data['CWAnswered'] = $reasons }
    throw $problem
}

function Invoke-CWHttpGetMany {
    # 小さな文書の多い取得元（Amazon Linux の VEX）から、Urls の文書を、同時に CWHttpParallel 個ずつ取る。
    # 1回目で受け取れなかったものだけを、Invoke-CWHttpGet で、1つずつ取り直す（待ち時間と回数も同じ）。
    # 返すもの: Items = 終えた文書ごとに @{ Url; Text; Refused = 3回とも失敗の応答だったときの、その結果の文 }。
    # Stopped = 応答が無く、続きをやめたときの理由（無ければ $null）。$null なら、すべての Url が Items にある。あれば、Items に無い Url は、取っていない。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Urls, [ValidateRange(1, 600)][int]$TimeoutSeconds = 60)
    $items = [Collections.Generic.List[object]]::new()
    $again = [Collections.Generic.List[string]]::new()
    $running = [Collections.Generic.List[object]]::new()
    $next = 0
    # 試し直しを待つもの（$again）が残っている間も、続ける。最後のほうで始めたものが失敗したときに、黙って抜けないようにするため。
    while ($next -lt $Urls.Length -or $running.Count -gt 0 -or $again.Count -gt 0) {
        # 1つでも受け取れなければ、新しく始めない。取得元が止まっているときに、すべてを試し続けないため。
        while ($next -lt $Urls.Length -and $running.Count -lt $script:CWHttpParallel -and $again.Count -eq 0) {
            $uri = [Uri]$Urls[$next]
            if ($uri.Scheme -cne 'https') { throw ('HTTPS の URL ではありません: ' + $Urls[$next]) }
            # .NET の既定では、1つの取得元に、同時に2つまでしかつながない。
            [Net.ServicePointManager]::FindServicePoint($uri).ConnectionLimit = $script:CWHttpParallel
            $cancel = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($TimeoutSeconds))
            $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, $uri)
            $running.Add(@{ Url = $Urls[$next]; Cancel = $cancel; Request = $request; Task = (Get-CWHttpClient).SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseContentRead, $cancel.Token) })
            $next++
        }
        if ($running.Count -gt 0) {
            $tasks = [Threading.Tasks.Task[]]::new($running.Count)
            for ($i = 0; $i -lt $tasks.Length; $i++) { $tasks[$i] = $running[$i].Task }
            $done = [Threading.Tasks.Task]::WaitAny($tasks)
            $entry = $running[$done]
            $running.RemoveAt($done)
            $text = $null
            if ($entry.Task.Status -eq [Threading.Tasks.TaskStatus]::RanToCompletion) {
                $response = $entry.Task.Result
                if ([int]$response.StatusCode -eq 200 -and @($response.Content.Headers.ContentEncoding).Count -eq 0) { $text = ConvertFrom-CWHttpBytes $response.Content.ReadAsByteArrayAsync().Result }
                $response.Dispose()
            }
            $entry.Request.Dispose()
            $entry.Cancel.Dispose()
            if ($null -ne $text) { $items.Add([ordered]@{ Url = $entry.Url; Text = $text; Refused = $null }) } else { $again.Add($entry.Url) }
            continue
        }
        foreach ($url in $again) {
            try { $items.Add([ordered]@{ Url = $url; Text = (Invoke-CWHttpGet -Url $url -TimeoutSeconds $TimeoutSeconds)['Text']; Refused = $null }) }
            catch {
                $refused = $_.Exception.GetBaseException().Data['CWAnswered']
                if ($null -eq $refused) { return [ordered]@{ Items = $items.ToArray(); Stopped = $_.Exception.Message } }
                $items.Add([ordered]@{ Url = $url; Text = $null; Refused = [string]$refused })
            }
        }
        $again.Clear()
    }
    return [ordered]@{ Items = $items.ToArray(); Stopped = $null }
}
