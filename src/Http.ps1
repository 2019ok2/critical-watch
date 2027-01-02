# 取得元（Red Hat、AWS、Oracle、NVD、CISA）から、インターネットを通して情報を受け取る部品です。
#
# このシステムが取得元と通信するのは、このファイルだけです。取得元ごとの調査（src\investigations
# フォルダーのファイル）が、収集の進行役（src\Collect.ps1）を通して使います。Teams への送信は、
# 別の部品（src\Teams.ps1）が行います。
#
# 受け取り方の決まりは、どの取得元にも同じです。
# - 取得元には「この中身をください」と頼むだけです（HTTPS の GET という頼み方）。取得元の側に、
#   何かを書き込むことはありません。
# - 応答（相手から返ってきたもの）のコード（結果の番号）が 200 番台なら、成功です。
# - 前に受け取った中身の更新時刻か、中身を見分ける印を付けて、頼むことがあります。取得元が「変わっていない」
#   （304）と答えたら、失敗ではなく、その答えをそのまま返します。同じ中身を、受け取り直さずに済みます。
# - そのほかのコードの応答と、応答が無いことは、理由を問わず失敗です。少し待ってから試し直します。
#   すべて失敗したら、エラーとして止めます。影響を受けるのは、その取得元の調査だけです。
#   ほかの取得元の調査は続きます。
#
# 中身の返し方は、3通りあります。
# - ふつうは、文字に直して返します（文字コードは UTF-8）。gzip という形で縮めてあれば、先に元に戻します。
#   ほかの縮め方は元に戻せないので、取得元には gzip だけを頼みます。
# - Red Hat のファイルは、gzip で縮めたまま返します（KeepGzip）。元に戻すと約500 MB になるので、読む側が、
#   少しずつ戻しながら読みます。
# - NVD の年ごとのファイルと、AWS の更新情報（Amazon Linux の修正版の版が書いてあるファイル）は、
#   受け取ったままのデータで返します（Packed）。どちらも gzip のファイルそのものを配っていて、
#   応答には「縮めてある」と書かれないためです。元に戻すのは、読む側です。
#
# 「設計書」は docs/design.md です。
# くわしい決まりは、その 7.1 の「取得のしかた」と「変わっていなければ受け取らない」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 取得元に名乗る、このシステムの名前です。PC や人を示す情報は入れません。
$script:CWHttpUserAgent = 'CriticalWatch'
# 通信に使う道具を入れておく場所です。初めて使うときに、下の Get-CWHttpClient が用意します。
$script:CWHttpClient = $null
# たくさんの小さな文書を受け取るときに、同時に頼む数です（下の Invoke-CWHttpGetMany）。16個ずつ頼むと、
# 約4万個の文書が約8分で終わります。8個ずつでは約16分でした。32個ずつにすると、AWS にかける負荷が2倍になるので、
# 増やしません（設計書 7.1、実験 AP、実験 BK）。
$script:CWHttpParallel = 16

# Windows に初めから入っている、プログラム用の命令の集まり（.NET）のうち、通信用のもの（HttpClient）
# を使えるようにします。これを選んだのは、404 のような成功でない応答も、エラーで止まらずに受け取れるためです。
# 追加のソフトは要りません。
Add-Type -AssemblyName System.Net.Http
# 通信を暗号にする方式のうち、TLS 1.2 を、使ってよいものに加えます。Windows PowerShell 5.1 は、
# PC の構成によっては、これを使わないためです。
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
# 会社のプロキシ（インターネットへの中継のサーバー）が、だれの通信かの確認を求めることがあります。そのときは、
# このプログラムを動かしている Windows のアカウントで応じます。応じるのは、Windows の認証の方式（NTLM、
# Negotiate、Kerberos）だけです。
# この設定は、上の TLS と同じく、動いているこのプログラムの全体に効きます。Teams への送信
# （src\Teams.ps1）にも効きます。
if ($null -ne [Net.WebRequest]::DefaultWebProxy) { [Net.WebRequest]::DefaultWebProxy.Credentials = [Net.CredentialCache]::DefaultCredentials }

function Get-CWHttpClient {
    # 通信に使う道具を返します。初めて呼ばれたときに1つだけ作り、その後は同じものを使い回します。
    #
    # どのプロキシを通るかは、Windows の設定に従います。プロキシの確認に応じる設定は、上で済ませてあります。
    if ($null -eq $script:CWHttpClient) {
        # 縮めてある中身を自動で元に戻す働きは、使いません。使うと、Red Hat のファイルも元に戻されて、
        # 縮めたまま受け取れないためです。ふつうの中身を元に戻すのは、下の Expand-CWHttpGzip です。
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AutomaticDecompression = [Net.DecompressionMethods]::None
        # 待つ時間の上限も、ここでは付けません。上限は、頼むたびに決めます。
        $client = [Net.Http.HttpClient]::new($handler)
        $client.Timeout = [Threading.Timeout]::InfiniteTimeSpan
        # どの頼みにも、このシステムの名前と、「縮めるなら gzip で」という希望を付けます。
        [void]$client.DefaultRequestHeaders.UserAgent.TryParseAdd($script:CWHttpUserAgent)
        [void]$client.DefaultRequestHeaders.AcceptEncoding.TryParseAdd('gzip')
        $script:CWHttpClient = $client
    }
    return $script:CWHttpClient
}

function Expand-CWHttpGzip {
    # gzip で縮めてあるデータを、元に戻して返します。受け取るものも返すものも、文字に直す前のデータです。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][byte[]]$Bytes)
    $plain = [IO.MemoryStream]::new()
    $gzip = [IO.Compression.GZipStream]::new([IO.MemoryStream]::new($Bytes, $false), [IO.Compression.CompressionMode]::Decompress)
    try {
        # 80 KB ずつ元に戻して、書きためていきます。読み出せるものが無くなったら、終わりです。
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
    # 受け取ったままのデータを、文字に直して返します。文字コードは UTF-8 とします。
    #
    # UTF-8 として正しくない部分があっても、止まりません。その部分だけを代わりの記号にして、読み進めます。
    # Oracle の文書に、人の名前が別の文字コードのまま入っているものがあったためです（設計書 7.1）。
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][byte[]]$Bytes)
    $text = [Text.Encoding]::UTF8.GetString($Bytes)
    # 初めに付いていることのある印（BOM）は、中身ではないので除きます。
    if ($text.Length -gt 0 -and $text[0] -eq [char]0xFEFF) { $text = $text.Substring(1) }
    return $text
}

function Get-CWHttpHeader {
    # 応答に添えられた情報（ヘッダー）から、名前で指定した1つを取り出します。中身の更新時刻（Last-Modified）と、
    # 中身を見分ける印（ETag）を読むのに使います。
    #
    # 取得元が書いたままの文字で返します。次に頼むときに、そのまま付けるためです。無ければ、
    # 値なし（$null）を返します。
    param([Parameter(Mandatory = $true)]$Headers, [Parameter(Mandatory = $true)][string]$Name)
    $values = $null
    if (-not $Headers.TryGetValues($Name, [ref]$values)) { return $null }
    foreach ($value in $values) { if ($value) { return [string]$value } }
    return $null
}

function Format-CWHttpLimit {
    # 時間の上限を、エラーの文に書く形にします。例: 300 なら「5分」、90 なら「90秒」。
    param([Parameter(Mandatory = $true)][double]$Seconds)
    if ($Seconds -ge 60 -and ($Seconds % 60) -eq 0) { return ([string][int]($Seconds / 60) + '分') }
    return ([string]$Seconds + '秒')
}

function Invoke-CWHttpGet {
    # 1つの URL から、中身を受け取って返します。このファイルの中心の仕事です。
    #
    # 失敗したら、少し待って試し直します。指定が無ければ、5秒、10秒と待って、3回まで試します。すべて失敗したら、
    # 試した回ごとの結果を並べた文を付けて、エラーとして止めます。
    #
    # どの回にも応答があったうえでの失敗（404 など）なら、そのエラーに目印（CWAnswered）を付けます。
    # 「その文書だけが受け取れない」のか、「通信の全体が止まっている」のかを、呼んだ側が見分けるためです。
    # Oracle と Amazon Linux の VEX の調査は、目印があれば、決めた上限までは次の文書へ進みます。目印が無ければ、
    # そこでやめます。全体の時間（LimitSeconds）を使い切ったときのエラーには、目印を付けません。
    #
    # 受け取る値
    #   Url: 受け取りに行く場所
    #   TimeoutSeconds: 1回に待つ秒数の上限。頼んでから、中身を受け取り終えるまでを数える。指定が無ければ60秒
    #   WaitSeconds: 試し直す前に待つ秒数の一覧。秒数が2つなら、初めの1回と合わせて3回まで試す
    #   LimitSeconds: 待ち時間と試し直しを含めて、全体で使える秒数。0 より小さければ、上限を付けない
    #   KeepGzip: 付けると、gzip で縮めたままのデータを返す。gzip で縮めていない応答は失敗とし、
    #     中身を受け取らない
    #   Packed: 付けると、受け取ったままのデータを返す。「縮めてある」と書かれた応答は失敗とする
    #   IfModifiedSince、IfNoneMatch: 前に受け取った中身の更新時刻と、印。付けると「変わっていれば、ください」
    #     という頼み方になる
    # 返す値（表）
    #   Status: 応答のコード。200 番台は成功。304 は「変わっていない」で、ほかの項目は無い
    #   Text: 受け取った中身の文字
    #   Bytes: KeepGzip か Packed を付けたときに、Text の代わりに入るデータ
    #   LastModified、ETag: 応答に付いていた更新時刻と、印。無ければ値なし（$null）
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
    # 頼む先は、通信が暗号になる https:// の URL だけです。この PC 自身への http:// だけは、
    # 通信が外へ出ないので認めます。
    $uri = [Uri]$Url
    if ($uri.Scheme -cne 'https' -and -not ($uri.Scheme -ceq 'http' -and $uri.IsLoopback)) { throw ('HTTPS の URL ではありません: ' + $Url) }
    # 時間を計り始め、途中の結果を入れる場所を用意します。failures には、失敗した回ごとの理由を
    # 書きためます。outOfTime は、全体の時間を使い切ったら「はい」にします。silent は、
    # 応答の無い回が1回でもあれば「はい」にします。
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $failures = [Collections.Generic.List[string]]::new()
    $outOfTime = $false
    $silent = $false
    # 決めた回数まで、くり返し試します。
    for ($attempt = 0; $attempt -le $WaitSeconds.Length -and -not $outOfTime; $attempt++) {
        # 2回目からは、先に少し待ちます。待つと全体の時間を使い切るなら、待たずに終わります。
        if ($attempt -gt 0) {
            $wait = $WaitSeconds[$attempt - 1]
            if ($LimitSeconds -ge 0 -and ($clock.Elapsed.TotalSeconds + $wait) -ge $LimitSeconds) { $outOfTime = $true; break }
            if ($wait -gt 0) { Start-Sleep -Seconds $wait }
        }
        # この回に待つ時間を決めます。全体の残り時間のほうが短ければ、それに合わせます。残り時間が無ければ、
        # ここで終わります。
        $timeout = [double]$TimeoutSeconds
        if ($LimitSeconds -ge 0) {
            $left = $LimitSeconds - $clock.Elapsed.TotalSeconds
            if ($left -le 0) { $outOfTime = $true; break }
            if ($left -lt $timeout) { $timeout = $left }
        }
        # 時間が来たら自動で取り消す仕掛けと、頼む内容を用意します。
        $started = $clock.Elapsed.TotalSeconds
        $cancel = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($timeout))
        $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, $uri)
        # 前に受け取った中身の更新時刻か印があれば、付けます。取得元が書いた値を、そのまま付けます。
        # 書き方を変えると、同じ中身でも「変わった」と答える取得元があるためです。
        if ($IfModifiedSince) { [void]$request.Headers.TryAddWithoutValidation('If-Modified-Since', $IfModifiedSince) }
        if ($IfNoneMatch) { [void]$request.Headers.TryAddWithoutValidation('If-None-Match', $IfNoneMatch) }
        # この回の結果を入れる場所です。failure には失敗の理由を入れます。late は、
        # 待つ時間を過ぎたら「はい」にします。
        $response = $null
        $failure = $null
        $late = $false
        try {
            # 先に、応答のコードと、添えられた情報（ヘッダー）だけを受け取ります。中身を受け取るのは、
            # 受け取ってよいと分かってからです。縮めていない Red Hat のファイル（約500 MB）が返ってきたときに、
            # メモリーに入れてしまわないためです。
            $response = (Get-CWHttpClient).SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cancel.Token).GetAwaiter().GetResult()
            $status = [int]$response.StatusCode
            # 前の更新時刻か印を付けて頼み、「変わっていない」と答えが来たら、それを返して終わります。
            if ($status -eq 304 -and ($IfModifiedSince -or $IfNoneMatch)) { return [ordered]@{ Status = 304 } }
            # 中身を受け取ってよい応答かを確かめます。次のどれかなら、理由を failure に入れて、
            # この回は失敗とします。
            # - コードが 200 番台でない
            # - KeepGzip を付けたのに、gzip で縮めていない
            # - Packed を付けたのに、応答に「縮めてある」と書いてある
            # - gzip のほかの方法で縮めてある
            $packing = @($response.Content.Headers.ContentEncoding) -join ', '
            if ($status -lt 200 -or $status -ge 300) { $failure = 'HTTP ' + $status }
            elseif ($KeepGzip -and $packing -ne 'gzip') { $failure = 'gzip でない応答' }
            elseif ($Packed -and $packing -ne '') { $failure = '圧縮の印のある応答（' + $packing + '）' }
            elseif ($packing -ne '' -and $packing -ne 'gzip') { $failure = '知らない圧縮（' + $packing + '）' }
            else {
                # 受け取ってよい応答です。次の調査で付ける更新時刻と印を、控えておきます。
                $result = [ordered]@{
                    Status       = $status
                    LastModified = (Get-CWHttpHeader $response.Content.Headers 'Last-Modified')
                    ETag         = (Get-CWHttpHeader $response.Headers 'ETag')
                }
                # 続けて、中身を受け取ります。待つのは、この回の残りの時間までです。上の取り消しの仕掛けは、
                # ヘッダーを受け取った後の読み取りには届かないことがあります。そこで、
                # 残りの時間をここで数えて打ち切ります。
                $body = [IO.MemoryStream]::new()
                $copy = $response.Content.CopyToAsync($body)
                $rest = [Math]::Max(0, $timeout - ($clock.Elapsed.TotalSeconds - $started))
                # 時間内に終わらなければ、late を「はい」にします。KeepGzip か Packed なら、
                # データをそのまま返します。どちらでもなければ、gzip は元に戻してから、文字に直して返します。
                # gzip が壊れていて元に戻せなければ、この回は失敗とします。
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
            # 通信のエラーが起きた回です。理由を問わず、試し直します。待つ時間を過ぎて、
            # 上の仕掛けが頼みを取り消したときも、ここに来ます。そのときのエラーの形は .NET の版で違うので、
            # 仕掛けが働いたかどうかで見分けます。
            if ($cancel.IsCancellationRequested) { $late = $true }
            else { $silent = $true; $failure = '応答なし（' + $_.Exception.GetBaseException().Message + '）' }
        }
        finally {
            # 成功しても失敗しても、使った道具を片付けます。中身を受け取っている途中なら、
            # ここで接続ごと打ち切られます。
            if ($null -ne $response) { $response.Dispose() }
            $request.Dispose()
            $cancel.Dispose()
        }
        # 待つ時間を過ぎた回です。全体の時間も使い切っていれば、そこで終わります。まだ残っていれば、「応答なし」
        # の失敗として、次の回に進みます。
        if ($late) {
            if ($LimitSeconds -ge 0 -and $clock.Elapsed.TotalSeconds -ge $LimitSeconds) { $outOfTime = $true; break }
            $silent = $true
            $failure = '応答なし（' + [Math]::Round($timeout) + '秒待った）'
        }
        $failures.Add($failure)
    }
    # ここに来るのは、1回も成功しなかったときだけです。まず、全体の時間を使い切ったときの文を作って、
    # エラーとして止めます。
    if ($outOfTime) {
        $text = $Url + ': 合わせて' + (Format-CWHttpLimit $LimitSeconds) + 'で受け取り終えなかった'
        if ($failures.Count -gt 0) { $text += '（' + ($failures.ToArray() -join '、') + '）' }
        throw $text
    }
    # 決めた回数をすべて試しても失敗したときは、回ごとの理由を並べて、エラーとして止めます。
    # どの回にも応答があったときだけ、上で説明した目印（CWAnswered）を付けます。
    $reasons = $failures.ToArray() -join '、'
    $problem = [InvalidOperationException]::new($Url + ': ' + $reasons)
    if (-not $silent) { $problem.Data['CWAnswered'] = $reasons }
    throw $problem
}

function Invoke-CWHttpGetMany {
    # たくさんの小さな文書を、同時に受け取ります。使うのは、Amazon Linux の VEX（CVE ごとの文書。約4万個）
    # の調査だけです。1つずつ受け取ると、約2時間かかるためです（設計書 7.1）。
    #
    # 初めは、16個ずつ同時に頼みます。受け取れなかったものだけを、上の Invoke-CWHttpGet で、
    # 1つずつ試し直します。そこでの待つ時間と試す回数は、上と同じです。
    #
    # 受け取る値
    #   Urls: 文書の場所の一覧
    #   TimeoutSeconds: 1つの文書を1回に待つ秒数の上限。指定が無ければ60秒
    # 返す値（表）
    #   Items: 終えた文書の一覧。1つは、次の3つを持つ
    #     Url: 文書の場所
    #     Text: 受け取った中身の文字。受け取れなければ値なし（$null）
    #     Refused: 試し直しも3回とも失敗の応答だったときの、その結果の文。受け取れたら値なし（$null）
    #   Stopped: 応答が無く、続きをやめたときの理由。この理由があるときは、Items に無い文書を、
    #     まだ受け取っていない。最後まで終えたら値なし（$null）で、頼んだ文書は、すべて Items にある
    param([Parameter(Mandatory = $true)][AllowEmptyCollection()][string[]]$Urls, [ValidateRange(1, 600)][int]$TimeoutSeconds = 60)
    # items は終えた文書、again は試し直す文書、running は受け取っている途中の文書を入れる場所です。next は、
    # 次に頼む文書が何番目かです。
    $items = [Collections.Generic.List[object]]::new()
    $again = [Collections.Generic.List[string]]::new()
    $running = [Collections.Generic.List[object]]::new()
    $next = 0
    # まだ頼んでいない文書、受け取っている途中の文書、試し直しを待つ文書（again）の、どれかが残っている間、
    # くり返します。again も見るのは、最後のほうで頼んだ文書が失敗したときに、試し直さないまま終わって、
    # 黙って抜けることを防ぐためです。
    while ($next -lt $Urls.Length -or $running.Count -gt 0 -or $again.Count -gt 0) {
        # 途中のものが16個になるまで、次の文書を頼みます。1つでも受け取れなければ、新しくは頼みません。
        # 取得元が止まっているときに、残りのすべてを試し続けないためです。
        while ($next -lt $Urls.Length -and $running.Count -lt $script:CWHttpParallel -and $again.Count -eq 0) {
            $uri = [Uri]$Urls[$next]
            if ($uri.Scheme -cne 'https') { throw ('HTTPS の URL ではありません: ' + $Urls[$next]) }
            # .NET は、何も決めなければ、1つの取得元に同時に2つまでしかつなぎません。その上限を16に上げます。
            [Net.ServicePointManager]::FindServicePoint($uri).ConnectionLimit = $script:CWHttpParallel
            # 時間の上限を付けて頼みます。返ってくるのを待たずに、次の文書へ進みます。
            $cancel = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds($TimeoutSeconds))
            $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get, $uri)
            $running.Add(@{ Url = $Urls[$next]; Cancel = $cancel; Request = $request; Task = (Get-CWHttpClient).SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseContentRead, $cancel.Token) })
            $next++
        }
        # どれか1つが終わるまで待ち、それを途中の一覧から外します。
        if ($running.Count -gt 0) {
            $tasks = [Threading.Tasks.Task[]]::new($running.Count)
            for ($i = 0; $i -lt $tasks.Length; $i++) { $tasks[$i] = $running[$i].Task }
            $done = [Threading.Tasks.Task]::WaitAny($tasks)
            $entry = $running[$done]
            $running.RemoveAt($done)
            # 成功（200）の応答で、縮めていない中身なら、文字に直します。縮めてあるものは、ここでは元に戻さず、
            # 受け取れなかったものと同じに、試し直しに回します。
            $text = $null
            if ($entry.Task.Status -eq [Threading.Tasks.TaskStatus]::RanToCompletion) {
                $response = $entry.Task.Result
                if ([int]$response.StatusCode -eq 200 -and @($response.Content.Headers.ContentEncoding).Count -eq 0) { $text = ConvertFrom-CWHttpBytes $response.Content.ReadAsByteArrayAsync().Result }
                $response.Dispose()
            }
            # 道具を片付けて、受け取れたものは items に、そうでないものは again に入れます。
            # 途中のものがまだあるかもしれないので、くり返しの初めに戻ります。
            $entry.Request.Dispose()
            $entry.Cancel.Dispose()
            if ($null -ne $text) { $items.Add([ordered]@{ Url = $entry.Url; Text = $text; Refused = $null }) } else { $again.Add($entry.Url) }
            continue
        }
        # 途中のものがすべて終わりました。受け取れなかった文書を、1つずつ試し直します。
        # 応答の無い回が1回でもあれば、取得元か通信が止まっているとみなし、続きをやめて、
        # そこまでの結果を返します。3回とも失敗の応答なら、その結果を書いて、次の文書へ進みます。
        foreach ($url in $again) {
            try { $items.Add([ordered]@{ Url = $url; Text = (Invoke-CWHttpGet -Url $url -TimeoutSeconds $TimeoutSeconds)['Text']; Refused = $null }) }
            catch {
                $refused = $_.Exception.GetBaseException().Data['CWAnswered']
                if ($null -eq $refused) { return [ordered]@{ Items = $items.ToArray(); Stopped = $_.Exception.Message } }
                $items.Add([ordered]@{ Url = $url; Text = $null; Refused = [string]$refused })
            }
        }
        # 試し直しが済んだので、残りの文書を、また同時に頼みます。
        $again.Clear()
    }
    return [ordered]@{ Items = $items.ToArray(); Stopped = $null }
}
