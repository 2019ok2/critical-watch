# どのテストでも使う、共通の道具です。テスト（tests フォルダーの Test- で始まるファイル）が、
# 初めに読み込みます。
#
# 道具は、次の3種類です。
# - 結果が正しいかを確かめる道具（Assert- で始まるもの）: 正しくなければ「失敗:」で始まる文を出して、
#   そのテストを止めます。
# - テスト用のフォルダーを作る道具（New-CWTestFolder）
# - ほかのソフトの代わりをする、補助のプログラムを動かす道具（Start-CWHolder など）:
#   ウイルス対策ソフトのように、ファイルを開いたままにします。
#
# ほかのソフトがファイルを開いている様子は、まねで済ませず、別のプログラムを本当に動かして作ります。
# 規則 R5（設計書 11章）です。テストがすべて成功していたのに、本当に動かして試すと、3件の問題が
# 見つかったことがあるためです（2026-12-08。実験 B から D）。
#
# 「設計書」は docs/design.md です。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# このシステムのファイルがある、いちばん上のフォルダーです。このファイルがある tests フォルダーの、1つ上です。
$script:CWRepositoryRoot = Split-Path -Parent $PSScriptRoot
# 今このテストを動かしている PowerShell の場所です。補助のプログラムも、同じ PowerShell で動かします。
$script:CWEngine = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
# テストが使うフォルダーを作る場所です。Windows の一時フォルダーの中の、CriticalWatchTests です。
# 作ったフォルダーは、テストが終わっても消しません。失敗したときに、後から中身を調べられるようにするためです。
$script:CWTestRoot = Join-Path ([IO.Path]::GetTempPath()) 'CriticalWatchTests'

function Assert-CWTrue {
    # 条件に合っていることを確かめます。合っていなければ、「失敗:」の後に Message の文を付けて、止めます。
    param([AllowNull()]$Condition, [Parameter(Mandatory = $true)][string]$Message)
    if (-not $Condition) { throw ('失敗: ' + $Message) }
}

function Assert-CWEqual {
    # 2つの値が同じことを確かめます。違えば、止めます。エラーの文には、正しいはずの値（期待）と、
    # プログラムが出した値（実際）を並べます。
    # 比べる前に、どちらも文字に直します。大文字と小文字は区別します。
    param([AllowNull()]$Expected, [AllowNull()]$Actual, [Parameter(Mandatory = $true)][string]$Message)
    if ([string]$Expected -cne [string]$Actual) {
        throw ('失敗: ' + $Message + [Environment]::NewLine + '  期待: ' + [string]$Expected + [Environment]::NewLine + '  実際: ' + [string]$Actual)
    }
}

function Assert-CWThrows {
    # 渡した処理が、エラーとして止まることを確かめます。エラーになるはずなのに、
    # 最後まで動いてしまったら、失敗です。
    # 返す値: 起きたエラー。続けて、エラーの番号や文を確かめるときに使う
    param([Parameter(Mandatory = $true)][scriptblock]$Script, [Parameter(Mandatory = $true)][string]$Message)
    $caught = $null
    try { & $Script | Out-Null }
    catch { $caught = $_.Exception }
    if ($null -eq $caught) { throw ('失敗（例外が起きなかった）: ' + $Message) }
    return $caught
}

function New-CWTestFolder {
    # テスト用の、空のフォルダーを1つ作って、その場所を返します。フォルダーの名前は、日時、テストの名前、
    # でたらめな8文字をつないだものです。いつ動かしても、前に作ったものと重なりません。
    # 例: 20270104-100000-Store-1a2b3c4d
    param([Parameter(Mandatory = $true)][string]$Name)
    $path = Join-Path $script:CWTestRoot ((Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + $Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    [void][IO.Directory]::CreateDirectory($path)
    return $path
}

function ConvertTo-CWArgument {
    # プログラムに渡す値を、「"」で囲みます。フォルダーの名前などに空白があっても、1つの値として
    # 渡るようにするためです。値の中の「"」は、「\"」に直します。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    return '"' + $Value.Replace('"', '\"') + '"'
}

function Start-CWHelperProcess {
    # PowerShell のファイルを、このテストとは別のプログラム（プロセス）として動かします。動き始めたら、
    # 終わるのを待たずに戻ります。
    #
    # 受け取る値
    #   Script: 動かすファイルの場所
    #   Parameters: そのファイルに渡す値。名前と値を組にした表
    # 返す値: 動かしたプログラム。終わったかを調べるときや、止めるときに使う
    param([Parameter(Mandatory = $true)][string]$Script, [Parameter(Mandatory = $true)][Collections.IDictionary]$Parameters)
    # 動かす命令の後ろに付ける指定を、並べます。初めに動かすファイル、続けて、渡す値の名前と値です。
    # 例: -File "（動かすファイル）" -Path "（渡す値）"
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($part in @('-NoProfile', '-NonInteractive', '-File', (ConvertTo-CWArgument $Script))) { $parts.Add($part) }
    foreach ($entry in $Parameters.GetEnumerator()) {
        $parts.Add('-' + $entry.Key)
        $parts.Add((ConvertTo-CWArgument ([string]$entry.Value)))
    }
    # テストの途中で、別の窓が開かないようにして動かします。
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $script:CWEngine
    $info.Arguments = $parts.ToArray() -join ' '
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    return [Diagnostics.Process]::Start($info)
}

function Wait-CWFileText {
    # 補助のプログラムが、ファイルに文字を書くのを待ち、その文字を返します。補助のプログラムは、
    # 用意ができたことや結果を、ファイルに書いて知らせるためです。
    #
    # 受け取る値
    #   Path: 待っているファイルの場所
    #   Process: ファイルを書くはずのプログラム。書かずに終わってしまったら、待つのをやめて、失敗とする
    #   TimeoutMilliseconds: 待つ時間の上限。1000 で1秒。指定が無ければ60秒
    param([Parameter(Mandatory = $true)][string]$Path, [Diagnostics.Process]$Process, [int]$TimeoutMilliseconds = 60000)
    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMilliseconds)
    while ($true) {
        # ファイルより先に、補助のプログラムが終わっているかを見ておきます。補助のプログラムは、
        # ファイルを書いてから終わります。先にファイルを見ると、見た直後に書いて終わったときに、
        # 「書かずに終わった」と間違えるためです。
        $ended = $null -ne $Process -and $Process.HasExited
        $text = $null
        if ([IO.File]::Exists($Path)) {
            # 補助のプログラムがまだ書いている途中だと、開けないことがあります。そのときは、
            # 文字が無いものとして、次の回にもう一度見ます。
            try { $text = [IO.File]::ReadAllText($Path) }
            catch [IO.IOException] { $text = $null }
        }
        # 文字があれば、それを返します。補助のプログラムが書かずに終わったときと、時間切れのときは、
        # 失敗として止めます。
        if ($text) { return $text.Trim() }
        if ($ended) { throw ('補助のプロセスが、' + $Path + ' を書かずに終わりました（終了コード ' + $Process.ExitCode + '）。') }
        if ([DateTime]::UtcNow -ge $deadline) { throw ('待ちきれませんでした: ' + $Path) }
        Start-Sleep -Milliseconds 20
    }
}

function Start-CWHolder {
    # エディター、バックアップ、ウイルス対策ソフトのように、ファイルを開いたままにするプログラムを動かします。
    # 動かすのは、tests\helpers\Hold-File.ps1 です。そのプログラムがファイルを開いたか、
    # 開けなかったかが分かったら、戻ります。
    #
    # 受け取る値
    #   Path: 開いたままにするファイル
    #   Access: 何のために開くか。Read は読む、Write は書く、ReadWrite は両方
    #   Share: 開いている間、ほかのソフトに何を許すか。None は何も許さない、Read は読むことだけ、
    #     ReadWrite は読むことと書くこと
    #   HoldMilliseconds: 開いたままにする時間。1000 で1秒。指定が無ければ60秒。下の Stop-CWHolder を使うと、
    #     それより早く閉じる
    # 返す値（表）
    #   Process: 動かしたプログラム
    #   Release: 閉じるように伝えるためのファイルの場所
    #   Result: 「opened」なら、ファイルを開けた。「failed 32」なら、開けなかった。数字は Windows のエラーの
    #     番号で、32 は、ほかのソフトが使っていて開けない
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][ValidateSet('Read', 'Write', 'ReadWrite')][string]$Access,
        [Parameter(Mandatory = $true)][string]$Share,
        [int]$HoldMilliseconds = 60000
    )
    # 動かしたプログラムとやり取りするための、2つのファイルの場所を決めます。result.txt は、
    # 向こうが結果を書くもの、release.txt は、こちらが「閉じてよい」と伝えるものです。
    $control = New-CWTestFolder 'holder'
    $result = Join-Path $control 'result.txt'
    $release = Join-Path $control 'release.txt'
    $process = Start-CWHelperProcess -Script (Join-Path $script:CWRepositoryRoot 'tests\helpers\Hold-File.ps1') -Parameters ([ordered]@{
            Path = $Path; Access = $Access; Share = $Share; Result = $result; Release = $release; HoldMilliseconds = $HoldMilliseconds
        })
    return [pscustomobject]@{ Process = $process; Release = $release; Result = (Wait-CWFileText -Path $result -Process $process) }
}

function Stop-CWHolder {
    # 上の Start-CWHolder で動かしたプログラムに、ファイルを閉じて終わるように伝えます。
    # 30秒たっても終わらなければ、そのプログラムを止めて、失敗とします。
    param([Parameter(Mandatory = $true)]$Holder)
    [IO.File]::WriteAllText($Holder.Release, 'release')
    if (-not $Holder.Process.WaitForExit(30000)) { $Holder.Process.Kill(); throw 'ファイルを開き続けるプロセスが止まりませんでした。' }
}

function Start-CWGrabber {
    # ウイルス対策ソフトのように、フォルダーに新しくできたファイルを、すぐに開くプログラムを動かします。
    # 動かすのは、tests\helpers\Grab-NewFiles.ps1 です。見張る用意ができたら、戻ります。
    #
    # 受け取る値
    #   Root: 見張るフォルダー。その中のフォルダーも見張る
    # 返す値（表）
    #   Process: 動かしたプログラム
    #   Stop: 終わるように伝えるためのファイルの場所
    #   Count: そのプログラムが、開いたファイルの数を書くファイルの場所
    param([Parameter(Mandatory = $true)][string]$Root)
    $control = New-CWTestFolder 'grabber'
    $grabber = [pscustomobject]@{ Process = $null; Stop = (Join-Path $control 'stop.txt'); Count = (Join-Path $control 'count.txt') }
    $ready = Join-Path $control 'ready.txt'
    $grabber.Process = Start-CWHelperProcess -Script (Join-Path $script:CWRepositoryRoot 'tests\helpers\Grab-NewFiles.ps1') -Parameters ([ordered]@{
            Root = $Root; Stop = $grabber.Stop; Count = $grabber.Count; Ready = $ready
        })
    # 「用意ができた」という知らせが書かれるまで、待ちます。
    [void](Wait-CWFileText -Path $ready -Process $grabber.Process)
    return $grabber
}

function Stop-CWGrabber {
    # 上の Start-CWGrabber で動かしたプログラムを終わらせて、そのプログラムが開いたファイルの数を返します。
    # 数を書いた後、30秒たっても終わらなければ、そのプログラムを止めて、失敗とします。
    param([Parameter(Mandatory = $true)]$Grabber)
    [IO.File]::WriteAllText($Grabber.Stop, 'stop')
    $count = [int](Wait-CWFileText -Path $Grabber.Count -Process $Grabber.Process)
    if (-not $Grabber.Process.WaitForExit(30000)) { $Grabber.Process.Kill(); throw '新しいファイルを開くプロセスが止まりませんでした。' }
    return $count
}
