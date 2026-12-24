# テストで共通に使う補助。確かめが失敗すると例外を投げ、テストのスクリプトを止める。
# ファイルを開き続けるプログラムは、実際のプロセスとして動かす（docs/design.md R5）。
$script:CWRepositoryRoot = Split-Path -Parent $PSScriptRoot
$script:CWEngine = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
# テストのフォルダーは実行の後も残し、失敗を後から調べられるようにする。
$script:CWTestRoot = Join-Path ([IO.Path]::GetTempPath()) 'CriticalWatchTests'

function Assert-CWTrue {
    param([AllowNull()]$Condition, [Parameter(Mandatory = $true)][string]$Message)
    if (-not $Condition) { throw ('失敗: ' + $Message) }
}

function Assert-CWEqual {
    # 両方の値を文字列にして、大文字と小文字を区別して比べる。
    param([AllowNull()]$Expected, [AllowNull()]$Actual, [Parameter(Mandatory = $true)][string]$Message)
    if ([string]$Expected -cne [string]$Actual) {
        throw ('失敗: ' + $Message + [Environment]::NewLine + '  期待: ' + [string]$Expected + [Environment]::NewLine + '  実際: ' + [string]$Actual)
    }
}

function Assert-CWThrows {
    # Script を実行し、投げた例外を返す。何も投げなければ失敗にする。
    param([Parameter(Mandatory = $true)][scriptblock]$Script, [Parameter(Mandatory = $true)][string]$Message)
    $caught = $null
    try { & $Script | Out-Null }
    catch { $caught = $_.Exception }
    if ($null -eq $caught) { throw ('失敗（例外が起きなかった）: ' + $Message) }
    return $caught
}

function New-CWTestFolder {
    param([Parameter(Mandatory = $true)][string]$Name)
    $path = Join-Path $script:CWTestRoot ((Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + $Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    [void][IO.Directory]::CreateDirectory($path)
    return $path
}

function ConvertTo-CWArgument {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    return '"' + $Value.Replace('"', '\"') + '"'
}

function Start-CWHelperProcess {
    # 補助のスクリプトを、同じ PowerShell のエンジンの別のプロセスで動かす。
    param([Parameter(Mandatory = $true)][string]$Script, [Parameter(Mandatory = $true)][Collections.IDictionary]$Parameters)
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($part in @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (ConvertTo-CWArgument $Script))) { $parts.Add($part) }
    foreach ($entry in $Parameters.GetEnumerator()) {
        $parts.Add('-' + $entry.Key)
        $parts.Add((ConvertTo-CWArgument ([string]$entry.Value)))
    }
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $script:CWEngine
    $info.Arguments = $parts.ToArray() -join ' '
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    return [Diagnostics.Process]::Start($info)
}

function Wait-CWFileText {
    # 補助のプロセスが Path に書いた文字列。書かれるまで待つ。
    param([Parameter(Mandatory = $true)][string]$Path, [Diagnostics.Process]$Process, [int]$TimeoutMilliseconds = 60000)
    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMilliseconds)
    while ($true) {
        # ファイルを見る前に、補助が終わったかを見る。補助はファイルを書いてから終わるので、
        # 2回見る間にファイルが現れることがある。
        $ended = $null -ne $Process -and $Process.HasExited
        $text = $null
        if ([IO.File]::Exists($Path)) {
            # 補助が、まだファイルを書いているかもしれない。
            try { $text = [IO.File]::ReadAllText($Path) }
            catch [IO.IOException] { $text = $null }
        }
        if ($text) { return $text.Trim() }
        if ($ended) { throw ('補助のプロセスが、' + $Path + ' を書かずに終わりました（終了コード ' + $Process.ExitCode + '）。') }
        if ([DateTime]::UtcNow -ge $deadline) { throw ('待ちきれませんでした: ' + $Path) }
        Start-Sleep -Milliseconds 20
    }
}

function Start-CWHolder {
    # エディター、バックアップ、ウイルス対策ソフトのように、Path を開き続ける別のプログラム
    # （tests/helpers/Hold-File.ps1）。そのプログラムがファイルを開いたか、開けなかったときに戻る。
    # Result は "opened" か "failed <Windows のエラーコード>"。
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][ValidateSet('Read', 'Write', 'ReadWrite')][string]$Access,
        [Parameter(Mandatory = $true)][string]$Share,
        [int]$HoldMilliseconds = 60000
    )
    $control = New-CWTestFolder 'holder'
    $result = Join-Path $control 'result.txt'
    $release = Join-Path $control 'release.txt'
    $process = Start-CWHelperProcess -Script (Join-Path $script:CWRepositoryRoot 'tests\helpers\Hold-File.ps1') -Parameters ([ordered]@{
            Path = $Path; Access = $Access; Share = $Share; Result = $result; Release = $release; HoldMilliseconds = $HoldMilliseconds
        })
    return [pscustomobject]@{ Process = $process; Release = $release; Result = (Wait-CWFileText -Path $result -Process $process) }
}

function Stop-CWHolder {
    param([Parameter(Mandatory = $true)]$Holder)
    [IO.File]::WriteAllText($Holder.Release, 'release')
    if (-not $Holder.Process.WaitForExit(30000)) { $Holder.Process.Kill(); throw 'ファイルを開き続けるプロセスが止まりませんでした。' }
}

function Start-CWGrabber {
    # ウイルス対策ソフトのように、Root の下の新しいファイルをすぐに開くプログラム
    # （tests/helpers/Grab-NewFiles.ps1）。見張りを始めたら戻る。
    param([Parameter(Mandatory = $true)][string]$Root)
    $control = New-CWTestFolder 'grabber'
    $grabber = [pscustomobject]@{ Process = $null; Stop = (Join-Path $control 'stop.txt'); Count = (Join-Path $control 'count.txt') }
    $ready = Join-Path $control 'ready.txt'
    $grabber.Process = Start-CWHelperProcess -Script (Join-Path $script:CWRepositoryRoot 'tests\helpers\Grab-NewFiles.ps1') -Parameters ([ordered]@{
            Root = $Root; Stop = $grabber.Stop; Count = $grabber.Count; Ready = $ready
        })
    [void](Wait-CWFileText -Path $ready -Process $grabber.Process)
    return $grabber
}

function Stop-CWGrabber {
    # 新しいファイルを開くプログラムを止め、開いたファイルの数を返す。
    param([Parameter(Mandatory = $true)]$Grabber)
    [IO.File]::WriteAllText($Grabber.Stop, 'stop')
    $count = [int](Wait-CWFileText -Path $Grabber.Count -Process $Grabber.Process)
    if (-not $Grabber.Process.WaitForExit(30000)) { $Grabber.Process.Kill(); throw '新しいファイルを開くプロセスが止まりませんでした。' }
    return $count
}

function Start-CWHttpServer {
    # 偽の取得元や偽の Teams として、この PC の中だけで受ける HTTP のサーバー
    # （tests/helpers/Serve-Http.ps1）を、別のプロセスで動かす。Plan は、URL（パスと問い合わせ）
    # ごとの、返す応答の並び。受け始めたら戻る。Base は、URL の先頭に付ける部分。
    param([Parameter(Mandatory = $true)][Collections.IDictionary]$Plan)
    $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $probe.Start()
    $port = $probe.LocalEndpoint.Port
    $probe.Stop()
    $control = New-CWTestFolder 'http'
    $planPath = Join-Path $control 'plan.json'
    $ready = Join-Path $control 'ready.txt'
    [IO.File]::WriteAllText($planPath, (ConvertTo-CWJson $Plan))
    $process = Start-CWHelperProcess -Script (Join-Path $script:CWRepositoryRoot 'tests\helpers\Serve-Http.ps1') -Parameters ([ordered]@{ Port = $port; Plan = $planPath; Ready = $ready })
    [void](Wait-CWFileText -Path $ready -Process $process)
    return [pscustomobject]@{ Process = $process; Base = ('http://127.0.0.1:' + $port) }
}

function New-CWHttpStep {
    # 偽のサーバーが返す応答1つ。Text は UTF-8 にして返す。Bytes を渡せば、そのバイト列を返す。
    # Gzip は、圧縮して返す。Encoding は、圧縮せずに、Content-Encoding にその値を付けて返す。
    # FirstBytes は、本文をそのバイト数まで送ったところで、StallMs の間止まる。Cut を付けると、
    # 止まった後、残りを送らずに接続を切る。LastModified と ETag は、応答に付ける更新時刻と印。
    # 要求が同じ値を付けてきたら、偽のサーバーは、本文を送らずに 304 を返す。
    param(
        [int]$Status = 200, [string]$Text = '', [byte[]]$Bytes, [switch]$Gzip, [string]$Encoding = '', [int]$DelayMs = 0, [switch]$Abort,
        [int]$FirstBytes = 0, [int]$StallMs = 0, [switch]$Cut, [string]$LastModified = '', [string]$ETag = ''
    )
    if ($null -eq $Bytes) { $Bytes = [Text.Encoding]::UTF8.GetBytes($Text) }
    return [ordered]@{
        Status = $Status; Base64 = [Convert]::ToBase64String($Bytes); Gzip = [bool]$Gzip; Encoding = $Encoding; DelayMs = $DelayMs; Abort = [bool]$Abort
        FirstBytes = $FirstBytes; StallMs = $StallMs; Cut = [bool]$Cut; LastModified = $LastModified; ETag = $ETag
    }
}

function Get-CWHttpServerLog {
    # 偽のサーバーが受けた要求の一覧（Method、Url、UserAgent、AcceptEncoding、
    # IfModifiedSince、IfNoneMatch、Body を持つ）。
    param([Parameter(Mandatory = $true)]$Server)
    $client = [Net.WebClient]::new()
    try { return , (ConvertFrom-CWJson -Text ([Text.Encoding]::UTF8.GetString($client.DownloadData($Server.Base + '/__log')))) }
    finally { $client.Dispose() }
}

function Stop-CWHttpServer {
    param([Parameter(Mandatory = $true)]$Server)
    $client = [Net.WebClient]::new()
    try { [void]$client.DownloadData($Server.Base + '/__stop') }
    finally { $client.Dispose() }
    if (-not $Server.Process.WaitForExit(30000)) { $Server.Process.Kill(); throw '偽の HTTP のサーバーが止まりませんでした。' }
}
