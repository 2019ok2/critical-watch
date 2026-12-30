# 保存: このシステムが、データのファイルを読み書きする唯一の手段（docs/design.md 4.2）。
# 書くときは、新しいファイルを作って中身をすべて書く。変更、置き換え、削除、名前の変更はしない。
# 他のプログラムがファイルを開いていると、Windows はそれらを拒むが、新しいファイルの作成は
# そうして止められることが無いため。読むときは、他のプログラムを止めない。

$script:CWUtf8 = New-Object Text.UTF8Encoding($false)
$script:CWInvariant = [Globalization.CultureInfo]::InvariantCulture
$script:CWTimeFormat = 'yyyyMMddTHHmmssfffZ'
# 実行ID は、収集を始めた UTC の時刻。操作ID は、それに乱数を加え、同時に操作した人が
# 同じ名前を選ばないようにする。
$script:CWRunIdPattern = '^[0-9]{8}T[0-9]{9}Z$'
$script:CWOperationIdPattern = '^[0-9]{8}T[0-9]{9}Z-[0-9a-f]{8}$'
# IOException.HResult の下位ワードにある、Windows のエラーコード。
$script:CWSharingViolation = 32
$script:CWLockViolation = 33

# 対象は、Windows PowerShell 5.1 だけ（2章）。すべての部品がこのファイルを使うので、ここで確かめる。
if ($PSVersionTable.PSVersion.Major -ne 5) { throw 'Windows PowerShell 5.1 だけで動きます。pwsh ではなく、powershell で動かしてください。' }
Add-Type -AssemblyName System.Web.Extensions

function Get-CWIOErrorCode {
    # IOException の Windows のエラーコード。PowerShell が包んだ場合も取り出す。.NET の
    # メソッドからの例外は、MethodInvocationException に包まれて呼び出し側に届く。
    param($Exception)
    for ($current = $Exception; $null -ne $current; $current = $current.InnerException) {
        if ($current -is [IO.IOException]) { return ($current.HResult -band 0xFFFF) }
    }
    return $null
}

function Format-CWTime {
    param([Parameter(Mandatory = $true)][DateTimeOffset]$Time)
    return $Time.UtcDateTime.ToString($script:CWTimeFormat, $script:CWInvariant)
}

function ConvertFrom-CWTimeId {
    # 実行ID か操作ID の先頭にある時刻。
    param([Parameter(Mandatory = $true)][string]$Id)
    if ($Id -cnotmatch $script:CWRunIdPattern -and $Id -cnotmatch $script:CWOperationIdPattern) { throw ('実行ID でも操作ID でもありません: ' + $Id) }
    return [DateTimeOffset]::ParseExact($Id.Substring(0, 19), $script:CWTimeFormat, $script:CWInvariant, [Globalization.DateTimeStyles]::AssumeUniversal)
}

function Get-CWTimeAfter {
    # 新しい ID の時刻としての NowUtc。時計が Latest の時刻を過ぎていなければ、Latest の
    # 1ミリ秒後にする。時計が戻っても、新しい ID は保存済みのどの ID よりも後になる。
    param([string]$Latest, [Parameter(Mandatory = $true)][DateTimeOffset]$NowUtc)
    $time = Format-CWTime $NowUtc
    if ($Latest -and [string]::CompareOrdinal($time, $Latest.Substring(0, 19)) -le 0) { $time = Format-CWTime ((ConvertFrom-CWTimeId $Latest).AddMilliseconds(1)) }
    return $time
}

function Get-CWStoredIds {
    # フォルダーにある、ある種類のファイルの ID を、順に並べたもの。ほかの名前のファイルは、
    # このシステムのファイルではないので、触れない。
    param(
        [Parameter(Mandatory = $true)][string]$Folder,
        [Parameter(Mandatory = $true)][string]$Extension,
        [Parameter(Mandatory = $true)][string]$Pattern
    )
    $ids = [Collections.Generic.List[string]]::new()
    if ([IO.Directory]::Exists($Folder)) {
        foreach ($path in [IO.Directory]::GetFiles($Folder)) {
            $name = [IO.Path]::GetFileName($path)
            if (-not $name.EndsWith($Extension, [StringComparison]::Ordinal)) { continue }
            $id = $name.Substring(0, $name.Length - $Extension.Length)
            if ($id -cmatch $Pattern) { $ids.Add($id) }
        }
    }
    $sorted = $ids.ToArray()
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    return , $sorted
}

function Get-CWLatestRunId {
    # 保存済みの実行ID のうち、いちばん後のもの。収集（進行ログ、収集の記録）、判定、取得元ごとの
    # 調査のすべてを見る。1つも無ければ $null。
    param([Parameter(Mandatory = $true)][string]$DataDirectory)
    $folders = [Collections.Generic.List[object]]::new()
    $folders.Add(@((Join-Path $DataDirectory 'logs'), '.log'))
    $folders.Add(@((Join-Path $DataDirectory 'runs'), '.json'))
    $folders.Add(@((Join-Path $DataDirectory 'judgements'), '.json'))
    $sites = Join-Path $DataDirectory 'sites'
    if ([IO.Directory]::Exists($sites)) { foreach ($folder in [IO.Directory]::GetDirectories($sites)) { $folders.Add(@($folder, '.json')) } }
    $latest = $null
    foreach ($kind in $folders) {
        $ids = Get-CWStoredIds -Folder $kind[0] -Extension $kind[1] -Pattern $script:CWRunIdPattern
        if ($ids.Length -gt 0 -and ($null -eq $latest -or [string]::CompareOrdinal($ids[$ids.Length - 1], $latest) -gt 0)) { $latest = $ids[$ids.Length - 1] }
    }
    return $latest
}

function New-CWRunId {
    # 新しい収集、調査、判定を始める時刻。保存済みのどの実行ID よりも後になる（7.2）。Latest は、
    # この収集の中で、最後に作った実行ID。渡せば、フォルダーを見ずに、それより後にする。各回は
    # 最初に進行ログを作り、収集は一度に1つしか動かないので、時計が戻っても、実行ID は始めた順を保つ。
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow, [string]$Latest)
    if (-not $Latest) { $Latest = Get-CWLatestRunId -DataDirectory $DataDirectory }
    return Get-CWTimeAfter -Latest $Latest -NowUtc $NowUtc
}

function New-CWOperationId {
    # 操作の時刻と乱数。同時に操作した人が、同じ名前を選ばないようにする。Folder に保存済みの
    # どの操作よりも後になるので、時計が戻っても、最新の操作が有効になる（設定、確認状態）。
    param(
        [Parameter(Mandatory = $true)][string]$Folder,
        [Parameter(Mandatory = $true)][string]$Extension,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $ids = Get-CWStoredIds -Folder $Folder -Extension $Extension -Pattern $script:CWOperationIdPattern
    $latest = $null
    if ($ids.Length -gt 0) { $latest = $ids[$ids.Length - 1] }
    $bytes = [byte[]]::new(4)
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) }
    finally { $random.Dispose() }
    return (Get-CWTimeAfter -Latest $latest -NowUtc $NowUtc) + '-' + [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}

function Write-CWNewFile {
    # ファイルを作り、中身をすべて書く。ファイルが既にあれば失敗する。書いている間は誰も
    # ファイルを開けないので、読む側は待つ（Read-CWText）。途中で止まった後は、書きかけの
    # ファイルとして見つかる。
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [switch]$Bom
    )
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    $encoding = New-Object Text.UTF8Encoding([bool]$Bom)
    $bytes = $encoding.GetBytes($Text)
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $preamble = $encoding.GetPreamble()
        if ($preamble.Length -gt 0) { $stream.Write($preamble, 0, $preamble.Length) }
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
}

function Read-CWText {
    # ファイル全体を読む。読んでいる間も、他のプログラムの読み書きと削除を妨げない。書き手が
    # まだファイルを開いているときや、ウイルス対策ソフトが新しいファイルを調べる間ロックして
    # いるときは、共有違反で開けない。WaitMilliseconds が過ぎるまで開き直し、過ぎたら失敗にする。
    # 調査はすぐに終わる。待つ時間より長くロックするプログラムは、待ち続けずに知らせる。
    param([Parameter(Mandatory = $true)][string]$Path, [ValidateRange(0, 600000)][int]$WaitMilliseconds = 60000)
    $deadline = [DateTime]::UtcNow.AddMilliseconds($WaitMilliseconds)
    $stream = $null
    while ($null -eq $stream) {
        try { $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete') }
        catch [IO.IOException] {
            $code = Get-CWIOErrorCode $_.Exception
            if (($code -ne $script:CWSharingViolation -and $code -ne $script:CWLockViolation) -or [DateTime]::UtcNow -ge $deadline) { throw }
            Start-Sleep -Milliseconds 100
        }
    }
    try { return (New-Object IO.StreamReader($stream, $script:CWUtf8, $true)).ReadToEnd() }
    finally { $stream.Dispose() }
}

function ConvertFrom-CWJson {
    # オブジェクトは、キーの大文字と小文字を区別する辞書に、配列は配列に、文字列は（日付の形でも）
    # 文字列のままにする。数は、書き方によって型の違う整数か小数になるので、使うところで型を変える。
    # キーは ContainsKey で確かめる。最上位の一覧は、1件でも0件でも
    # 一覧のまま。正しくない JSON は ArgumentException を投げる。
    param([Parameter(Mandatory = $true)][string]$Text)
    $serializer = New-Object Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength = [int]::MaxValue
    $serializer.RecursionLimit = 1000
    return , $serializer.DeserializeObject($Text)
}

function ConvertTo-CWJson {
    # 辞書、配列、文字列、数、真偽値だけからなる、詰めた JSON。保存するデータにほかの
    # オブジェクトは入れない。
    param([Parameter(Mandatory = $true)][AllowNull()]$Value)
    $serializer = New-Object Web.Script.Serialization.JavaScriptSerializer
    $serializer.MaxJsonLength = [int]::MaxValue
    $serializer.RecursionLimit = 1000
    return $serializer.Serialize($Value)
}

function Read-CWJsonFile {
    # 保存したファイル。空のファイルや JSON でないファイルは、途中で止まった書き手が書きかけで
    # 残したもの（docs/design.md 4.2）。呼び出し側は知らせて、使わない。停電の後は、書かれて
    # いない部分を、Windows が0のバイトとして見せることがある。
    param([Parameter(Mandatory = $true)][string]$Path, [ValidateRange(0, 600000)][int]$WaitMilliseconds = 60000)
    $text = Read-CWText -Path $Path -WaitMilliseconds $WaitMilliseconds
    if ([string]::IsNullOrWhiteSpace($text.Replace([string][char]0, ''))) { return [pscustomobject]@{ Path = $Path; Ok = $false; Value = $null; Reason = 'Empty' } }
    try { $value = ConvertFrom-CWJson -Text $text }
    catch [ArgumentException] { return [pscustomobject]@{ Path = $Path; Ok = $false; Value = $null; Reason = 'InvalidJson' } }
    if ($value -isnot [Collections.IDictionary]) { return [pscustomobject]@{ Path = $Path; Ok = $false; Value = $null; Reason = 'NotAnObject' } }
    return [pscustomobject]@{ Path = $Path; Ok = $true; Value = $value; Reason = $null }
}

function Open-CWLog {
    # 収集の進行ログ。収集を始めるときに作り、終わるまで開いたままにするので、他のプログラムに
    # 書き込みを止められない。その間も、他のプログラムは読める。
    param([Parameter(Mandatory = $true)][string]$Path)
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $writer = New-Object IO.StreamWriter($stream, $script:CWUtf8)
    $writer.AutoFlush = $true
    return $writer
}

function Test-CWFileInUse {
    # ほかの処理が、書き込み用に開いたままにしているか（動いている収集の進行ログ。4.1）。読み取り用に、
    # 書き込みを許さずに開いてみる。書き手がいれば、Windows が拒む。読むだけのプログラムは、数えない。
    param([Parameter(Mandatory = $true)][string]$Path)
    try { $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'Read, Delete') }
    catch [IO.IOException] {
        if ((Get-CWIOErrorCode $_.Exception) -eq $script:CWSharingViolation) { return $true }
        throw
    }
    $stream.Dispose()
    return $false
}

function Write-CWLogLine {
    param(
        [Parameter(Mandatory = $true)][IO.StreamWriter]$Writer,
        [Parameter(Mandatory = $true)][string]$Message,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $Writer.WriteLine($NowUtc.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $script:CWInvariant) + ' ' + $Message)
}
