#Requires -Version 5.1
# 偽の取得元と偽の Teams: この PC の中（127.0.0.1）だけで受ける HTTP のサーバー。別のプロセスで
# 動かし、通信の部品を、実際の通信で試す。Plan は JSON のファイルで、URL（パスと問い合わせ）ごとに、
# 返す応答を順に並べる。並びを使い切った後は、最後の応答を返し続ける。
#   Status    応答のコード
#   Base64    応答のバイト列
#   Gzip      true なら、圧縮して返す
#   DelayMs   応答の前に待つ時間
#   Abort     true なら、応答せずに接続を切る
# /__log は、受けた要求の一覧（Method、Url、UserAgent、Body）を JSON で返す。/__stop で終わる。
param(
    [Parameter(Mandatory = $true)][int]$Port,
    [Parameter(Mandatory = $true)][string]$Plan,
    [Parameter(Mandatory = $true)][string]$Ready
)
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'src\Store.ps1')
$steps = ConvertFrom-CWJson -Text ([IO.File]::ReadAllText($Plan))
$listener = [Net.HttpListener]::new()
$listener.Prefixes.Add('http://127.0.0.1:' + $Port + '/')
$listener.Start()
$log = [Collections.Generic.List[object]]::new()
$used = @{}

function Send-Response($Context, [int]$Status, [byte[]]$Bytes) {
    # 待ちきれずに接続を切った相手には書けない。その失敗は、要求の一覧に残す。
    try {
        $Context.Response.StatusCode = $Status
        $Context.Response.ContentLength64 = $Bytes.Length
        $Context.Response.OutputStream.Write($Bytes, 0, $Bytes.Length)
        $Context.Response.Close()
    }
    catch { $log.Add([ordered]@{ Method = 'ERROR'; Url = [string]$Context.Request.RawUrl; UserAgent = ''; Body = $_.Exception.GetBaseException().Message }) }
}

[IO.File]::WriteAllText($Ready, 'ready')
try {
    while ($true) {
        $context = $listener.GetContext()
        $request = $context.Request
        $url = [string]$request.RawUrl
        $body = ''
        if ($request.HasEntityBody) {
            $reader = [IO.StreamReader]::new($request.InputStream, [Text.Encoding]::UTF8)
            try { $body = $reader.ReadToEnd() }
            finally { $reader.Dispose() }
        }
        if ($url -ceq '/__stop') { Send-Response $context 200 ([byte[]]@()); break }
        if ($url -ceq '/__log') { Send-Response $context 200 ([Text.Encoding]::UTF8.GetBytes((ConvertTo-CWJson $log.ToArray()))); continue }
        $log.Add([ordered]@{ Method = [string]$request.HttpMethod; Url = $url; UserAgent = [string]$request.UserAgent; Body = $body })
        if (-not $steps.ContainsKey($url)) { Send-Response $context 500 ([Text.Encoding]::UTF8.GetBytes('偽のサーバーの予定に無い URL です: ' + $url)); continue }
        $list = @($steps[$url])
        $index = [int]$used[$url]
        $used[$url] = $index + 1
        if ($index -ge $list.Count) { $index = $list.Count - 1 }
        $step = $list[$index]
        if ($step.ContainsKey('DelayMs')) { Start-Sleep -Milliseconds ([int]$step['DelayMs']) }
        if ($step.ContainsKey('Abort') -and $step['Abort']) { $context.Response.Abort(); continue }
        $bytes = [byte[]]@()
        if ($step.ContainsKey('Base64')) { $bytes = [Convert]::FromBase64String([string]$step['Base64']) }
        if ($step.ContainsKey('Gzip') -and $step['Gzip']) {
            $packed = [IO.MemoryStream]::new()
            $gzip = [IO.Compression.GZipStream]::new($packed, [IO.Compression.CompressionMode]::Compress)
            $gzip.Write($bytes, 0, $bytes.Length)
            $gzip.Dispose()
            $bytes = $packed.ToArray()
            $context.Response.AddHeader('Content-Encoding', 'gzip')
        }
        Send-Response $context ([int]$step['Status']) $bytes
    }
}
finally { $listener.Stop() }
