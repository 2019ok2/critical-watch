# ファイルを読み書きする部品です。テストを除けば、ファイルの中身を読み書きするのは、ここだけです。
# 規則 R1（設計書 11章）で決めています。
#
# いちばん大事な決まりは、「ファイルは、新しく作るだけにする」です。一度作ったファイルは、書き換えません。
# 消したり、名前を変えたりもしません。変わったことは、別の新しいファイルに書きます。名前に時刻が入っているので、
# どれが新しいかが分かります。
# そうする理由は、次の2つです。
# - ほかのソフトが開いているファイルは、Windows が、書き換え、削除、名前の変更をさせてくれないことがあります。
#   たとえば、ウイルス対策ソフトが調べている間です。そこで失敗すると、収集が止まります。
#   新しいファイルをすぐに開くソフトを動かしながら、仮の名前で作って後から名前を変える方法を試すと、
#   12回のうち11回の収集が止まりました（実験 C）。
# - 新しい名前のファイルを作ることは、ほかのソフトが別のファイルを開いていても、じゃまされません（実験 A）。
# 例外は、収集の進行ログだけです。収集が終わるまで開いたままにして、書き足していきます（下の Open-CWLog）。
#
# ほかのソフトとの関わりは、次のようになります。
# - 書くとき: 書き終わるまで、ほかのソフトにそのファイルを開かせません。書きかけの中身を読まれないためです。
# - 読むとき: ほかのソフトが読み書きするのを、じゃましません。ほかのソフトが使っていて開けないときは、
#   60秒まで待って開き直します。それでも開けなければ、エラーとして知らせます。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 4.2 に、実験の結果は15章にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# ファイルに書く文字の形です。UTF-8 で書き、ファイルの初めの印（BOM）は付けません。
$script:CWUtf8 = New-Object Text.UTF8Encoding($false)
# 日付や数を、PC の国や言葉の設定に左右されず、いつも同じ形で書くための指定です。
$script:CWInvariant = [Globalization.CultureInfo]::InvariantCulture
# 実行ID に使う時刻の形です。例: 20261209T030000123Z（2026年12月9日 3時0分0.123秒。世界で共通の時刻 UTC）
$script:CWTimeFormat = 'yyyyMMddTHHmmssfffZ'
# このシステムは、ファイルの名前に、次の2種類の番号を使います。
# - 実行ID: 収集、調査、判定を始めた時刻（UTC）。例: 20261209T030000123Z
# - 操作ID: 人が操作した時刻や、知らせを送った時刻に、でたらめに選んだ8文字を付けたもの。
#   同時に操作した人どうしが、同じ名前を選ばないようにするため。例: 20261209T030000123Z-1a2b3c4d
# 下の2つは、文字がその番号の形になっているかを調べるための、文字の並びの型（正規表現）です。
$script:CWRunIdPattern = '^[0-9]{8}T[0-9]{9}Z$'
$script:CWOperationIdPattern = '^[0-9]{8}T[0-9]{9}Z-[0-9a-f]{8}$'
# ファイルを開けなかったときに、Windows が返すエラーの番号です。32 は「ほかのソフトが使っていて開けない」、
# 33 は「ほかのソフトが、ファイルの一部を使っていて読み書きできない」です。
$script:CWSharingViolation = 32
$script:CWLockViolation = 33

# このシステムは、Windows PowerShell 5.1 だけで動きます（設計書 2章）。ほかの版で動かされたら、ここで止めます。
# すべての部品がこのファイルを使うので、ここで1回確かめれば足ります。
if ($PSVersionTable.PSVersion.Major -ne 5) { throw 'Windows PowerShell 5.1 だけで動きます。pwsh ではなく、powershell で動かしてください。' }
# JSON（記録を書くときの形）を読み書きする道具を、使えるようにします。Windows に初めから入っているものです。
Add-Type -AssemblyName System.Web.Extensions

function Get-CWIOErrorCode {
    # ファイルの読み書きに失敗したエラーから、Windows のエラーの番号を取り出します。
    # 番号を見るのは、失敗の理由によって、することを変えるためです。たとえば 32（ほかのソフトが使っている）
    # なら、少し待って試し直します。
    # PowerShell は、元のエラーを別のエラーに包んで渡すことがあります。そこで、包みを1つずつ開けながら、
    # 読み書きのエラーを探します。
    # 返す値: Windows のエラーの番号。読み書きのエラーでなければ、値なし（$null）
    param($Exception)
    for ($current = $Exception; $null -ne $current; $current = $current.InnerException) {
        # 番号は、エラーに付いている大きな数の一部に入っているので、その部分だけを取り出します。
        if ($current -is [IO.IOException]) { return ($current.HResult -band 0xFFFF) }
    }
    return $null
}

function Format-CWTime {
    # 時刻を、実行ID の形の文字にします。例: 20261209T030000123Z
    param([Parameter(Mandatory = $true)][DateTimeOffset]$Time)
    return $Time.UtcDateTime.ToString($script:CWTimeFormat, $script:CWInvariant)
}

function ConvertFrom-CWTimeId {
    # 実行ID か操作ID の初めに書いてある時刻を取り出します。どちらの形でもない文字を渡されたら、
    # エラーとして止めます。
    param([Parameter(Mandatory = $true)][string]$Id)
    if ($Id -cnotmatch $script:CWRunIdPattern -and $Id -cnotmatch $script:CWOperationIdPattern) { throw ('実行ID でも操作ID でもありません: ' + $Id) }
    return [DateTimeOffset]::ParseExact($Id.Substring(0, 19), $script:CWTimeFormat, $script:CWInvariant, [Globalization.DateTimeStyles]::AssumeUniversal)
}

function Get-CWTimeAfter {
    # 新しい番号（実行ID か操作ID）に使う時刻を決めます。ふつうは、今の時刻です。
    # PC の時計は、直されて前に戻ることがあります。そのまま使うと、新しい番号が、
    # 前の番号より古く見えてしまいます。そこで、今の時刻が、いちばん新しい番号の時刻より後でなければ、
    # その番号の1ミリ秒（1000分の1秒）後にします。こうすると、新しい番号は、
    # 保存してあるどの番号よりも後になります。
    #
    # 受け取る値
    #   Latest: 今ある番号のうち、いちばん新しいもの。1つも無ければ、空
    #   NowUtc: 今の時刻（UTC）
    # 返す値: 番号に使う時刻の文字。例: 20261209T030000123Z
    param([string]$Latest, [Parameter(Mandatory = $true)][DateTimeOffset]$NowUtc)
    $time = Format-CWTime $NowUtc
    if ($Latest -and [string]::CompareOrdinal($time, $Latest.Substring(0, 19)) -le 0) { $time = Format-CWTime ((ConvertFrom-CWTimeId $Latest).AddMilliseconds(1)) }
    return $time
}

function Get-CWStoredIds {
    # フォルダーにあるファイルの名前から、番号（実行ID か操作ID）を集め、古い順に並べて返します。
    # 名前が番号の形でないファイルは、このシステムが作ったものではないので、とばします。
    #
    # 受け取る値
    #   Folder: 調べるフォルダー。フォルダーが無ければ、空の一覧を返す
    #   Extension: ファイルの名前の終わり。例: .json
    #   Pattern: 集める番号の形。上の CWRunIdPattern（実行ID）か CWOperationIdPattern（操作ID）
    param(
        [Parameter(Mandatory = $true)][string]$Folder,
        [Parameter(Mandatory = $true)][string]$Extension,
        [Parameter(Mandatory = $true)][string]$Pattern
    )
    $ids = [Collections.Generic.List[string]]::new()
    if ([IO.Directory]::Exists($Folder)) {
        # 「20261209T030000123Z.json」のような名前から、終わりの「.json」を除き、残りが番号の形なら集めます。
        foreach ($path in [IO.Directory]::GetFiles($Folder)) {
            $name = [IO.Path]::GetFileName($path)
            if (-not $name.EndsWith($Extension, [StringComparison]::Ordinal)) { continue }
            $id = $name.Substring(0, $name.Length - $Extension.Length)
            if ($id -cmatch $Pattern) { $ids.Add($id) }
        }
    }
    # 番号は時刻から始まるので、文字の順に並べると、古い順になります。
    $sorted = $ids.ToArray()
    [Array]::Sort($sorted, [StringComparer]::Ordinal)
    return , $sorted
}

function Get-CWLatestRunId {
    # 保存してある実行ID のうち、いちばん新しいものを返します。1つも無ければ、値なし（$null）を返します。
    # 見るのは、収集の進行ログ（logs）と記録（runs）、判定の記録（judgements）、取得元ごとの調査の記録（sites）
    # のすべてです。収集、調査、判定の実行ID は、合わせて1つの並びにしているためです（設計書 7.2）。
    param([Parameter(Mandatory = $true)][string]$DataDirectory)
    # 調べるフォルダーと、ファイルの名前の終わりを、1組ずつ並べます。調査の記録は、
    # 取得元ごとのフォルダーに分かれています。
    $folders = [Collections.Generic.List[object]]::new()
    $folders.Add(@((Join-Path $DataDirectory 'logs'), '.log'))
    $folders.Add(@((Join-Path $DataDirectory 'runs'), '.json'))
    $folders.Add(@((Join-Path $DataDirectory 'judgements'), '.json'))
    $sites = Join-Path $DataDirectory 'sites'
    if ([IO.Directory]::Exists($sites)) { foreach ($folder in [IO.Directory]::GetDirectories($sites)) { $folders.Add(@($folder, '.json')) } }
    # フォルダーごとに、いちばん新しい実行ID を取り出し、その中で最も新しいものを残します。
    $latest = $null
    foreach ($kind in $folders) {
        $ids = Get-CWStoredIds -Folder $kind[0] -Extension $kind[1] -Pattern $script:CWRunIdPattern
        if ($ids.Length -gt 0 -and ($null -eq $latest -or [string]::CompareOrdinal($ids[$ids.Length - 1], $latest) -gt 0)) { $latest = $ids[$ids.Length - 1] }
    }
    return $latest
}

function New-CWRunId {
    # 新しい収集、調査、判定に付ける実行ID を作ります。始めた時刻を使い、保存してあるどの実行ID よりも
    # 後にします（設計書 7.2）。
    # 収集は一度に1つしか動かず、始めるとすぐに進行ログを作ります。そのため、PC の時計が前に戻っても、
    # 実行ID の順は、始めた順のままです。
    #
    # 受け取る値
    #   DataDirectory: 記録のフォルダー
    #   NowUtc: 今の時刻（UTC）。指定が無ければ、PC の時計の時刻
    #   Latest: この収集の中で、最後に作った実行ID。渡すと、フォルダーを調べずに、それより後にする
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow, [string]$Latest)
    if (-not $Latest) { $Latest = Get-CWLatestRunId -DataDirectory $DataDirectory }
    return Get-CWTimeAfter -Latest $Latest -NowUtc $NowUtc
}

function New-CWOperationId {
    # 操作ID を作ります。Teams の URL を保存したとき、Teams に送ったとき、Windows 通知を出したときの、
    # 記録の名前に使います。例: 20261209T030000123Z-1a2b3c4d
    # 後ろに付ける8文字は、でたらめに選びます。同時に操作した人どうしが、同じ名前を選ばないようにするためです。
    # 時刻は、同じフォルダーに保存してあるどの操作ID よりも後にします。PC の時計が前に戻っても、最後の操作が、
    # いちばん新しいものとして扱われるようにするためです。
    param(
        [Parameter(Mandatory = $true)][string]$Folder,
        [Parameter(Mandatory = $true)][string]$Extension,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $ids = Get-CWStoredIds -Folder $Folder -Extension $Extension -Pattern $script:CWOperationIdPattern
    $latest = $null
    if ($ids.Length -gt 0) { $latest = $ids[$ids.Length - 1] }
    # 後ろに付ける8文字を、でたらめに選びます。次に何が出るかを当てられない、Windows の道具を使います。
    $bytes = [byte[]]::new(4)
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) }
    finally { $random.Dispose() }
    return (Get-CWTimeAfter -Latest $latest -NowUtc $NowUtc) + '-' + [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}

function Write-CWNewFile {
    # 新しいファイルを作り、中身をすべて書きます。
    # 同じ名前のファイルがもうあれば、書き換えずに、エラーとして止めます。
    # 書いている間は、ほかのソフトにこのファイルを開かせません。書きかけの中身を読まれないためです。読む側は、
    # 書き終わるまで待ちます（下の Read-CWText）。
    # 停電などで途中で止まると、書きかけのファイルが残ります。書きかけかどうかは、下の Read-CWJsonFile が、
    # 読むときに見分けます。
    #
    # 受け取る値
    #   Path: 作るファイルの場所。フォルダーが無ければ、フォルダーも作る
    #   Text: 書く中身
    #   Bom: 付けると、ファイルの初めに、UTF-8 だと示す印（BOM）を書く。Excel で開く表（CSV）に使う
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text,
        [switch]$Bom
    )
    # フォルダーを用意し、書く文字を UTF-8 に直しておきます。
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    $encoding = New-Object Text.UTF8Encoding([bool]$Bom)
    $bytes = $encoding.GetBytes($Text)
    # ファイルを開きます。CreateNew は「まだ無いときだけ、新しく作る」、None は「閉じるまで、
    # ほかのソフトに開かせない」という指定です。
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        # 印（BOM）と中身を書きます。最後の Flush は、まだディスクに書かれていない分を、書き終えさせる命令です。
        $preamble = $encoding.GetPreamble()
        if ($preamble.Length -gt 0) { $stream.Write($preamble, 0, $preamble.Length) }
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
}

function Read-CWText {
    # ファイルの中身を、初めから終わりまで読んで返します。
    #
    # ほかのソフトがそのファイルを使っている間は、Windows が開かせてくれないことがあります。たとえば、
    # まだ書いている途中のときや、ウイルス対策ソフトが新しいファイルを調べている間です。
    # ふつうはすぐに終わるので、少し待って開き直します。
    # 決めた時間を過ぎても開けなければ、待ち続けずに、エラーとして知らせます。
    #
    # 受け取る値
    #   Path: 読むファイルの場所
    #   WaitMilliseconds: 開けるまで待つ時間の上限。1000 で1秒。指定が無ければ60秒
    # 返す値: ファイルに書いてある文字
    param([Parameter(Mandatory = $true)][string]$Path, [ValidateRange(0, 600000)][int]$WaitMilliseconds = 60000)
    $deadline = [DateTime]::UtcNow.AddMilliseconds($WaitMilliseconds)
    $stream = $null
    # 開けるまで、くり返し試します。
    while ($null -eq $stream) {
        # こちらが読んでいる間も、ほかのソフトがこのファイルを読み書きしたり、消したりできるように開きます。
        try { $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete') }
        catch [IO.IOException] {
            # 「ほかのソフトが使っている」という失敗で、まだ時間が残っているときだけ、0.1秒待って試し直します。
            # ほかの失敗（ファイルが無い、など）と、時間を使い切ったときは、そのままエラーとして止めます。
            $code = Get-CWIOErrorCode $_.Exception
            if (($code -ne $script:CWSharingViolation -and $code -ne $script:CWLockViolation) -or [DateTime]::UtcNow -ge $deadline) { throw }
            Start-Sleep -Milliseconds 100
        }
    }
    # 最後まで読んで返します。ファイルの初めに印（BOM）があれば、除きます。
    try { return (New-Object IO.StreamReader($stream, $script:CWUtf8, $true)).ReadToEnd() }
    finally { $stream.Dispose() }
}

function ConvertFrom-CWJson {
    # JSON の文字を読み解いて、プログラムで使える表や一覧にします。例: {"Id": "a", "Names": ["b", "c"]}
    # - 「{ }」は、表になります。名前の大文字と小文字は区別します。ある名前が入っているかは、
    #   ContainsKey で調べます。
    # - 「[ ]」は、一覧になります。いちばん外側が「[ ]」なら、中身が1つでも0個でも、一覧のまま返します。
    # - 文字は、日付の形をしていても、文字のままです。
    # - 数は、書き方によって、整数になったり小数になったりします。使う所で、種類をそろえます。
    # 正しい JSON でなければ、エラー（ArgumentException という種類）として止めます。
    param([Parameter(Mandatory = $true)][string]$Text)
    $serializer = New-Object Web.Script.Serialization.JavaScriptSerializer
    # 大きなファイルや、中に何重にも入れ子になった表も読めるように、上限を広げます。
    $serializer.MaxJsonLength = [int]::MaxValue
    $serializer.RecursionLimit = 1000
    return , $serializer.DeserializeObject($Text)
}

function ConvertTo-CWJson {
    # 表や一覧を、JSON の文字にして書き出します。空白や改行は入れません。
    # 入れてよいのは、表、一覧、文字、数、はいといいえ（$true、$false）、値なし（$null）だけです。
    # ほかの種類の値は、保存する記録に入れません。
    param([Parameter(Mandatory = $true)][AllowNull()]$Value)
    $serializer = New-Object Web.Script.Serialization.JavaScriptSerializer
    # 読むときと同じように、上限を広げます。
    $serializer.MaxJsonLength = [int]::MaxValue
    $serializer.RecursionLimit = 1000
    return $serializer.Serialize($Value)
}

function Read-CWJsonFile {
    # 保存した JSON のファイルを読み、使えるかどうかを付けて返します。
    # 空のファイルと、正しい JSON でないファイルは、書いている途中で止まって残ったものです（設計書 4.2）。
    # ここではエラーにせず、使えない理由を返します。呼んだ側は、そのファイルを使いません。収集は、
    # 使えないファイルがあることを、「読めないファイル」という問題として知らせます。
    #
    # 受け取る値
    #   Path: 読むファイルの場所
    #   WaitMilliseconds: 開けるまで待つ時間の上限（上の Read-CWText と同じ）
    # 返す値（表）
    #   Path: 読んだファイルの場所
    #   Ok: 使えるか
    #   Value: 読んだ中身。使えなければ、値なし（$null）
    #   Reason: 使えない理由。Empty は空、InvalidJson は正しい JSON でない、
    #     NotAnObject はいちばん外側が「{ }」でない
    param([Parameter(Mandatory = $true)][string]$Path, [ValidateRange(0, 600000)][int]$WaitMilliseconds = 60000)
    $text = Read-CWText -Path $Path -WaitMilliseconds $WaitMilliseconds
    # 停電の後は、まだ書かれていない部分を、Windows が、番号 0 の目に見えない文字で埋めて見せることがあります。
    # その文字と空白を除いて何も残らなければ、空のファイルとします。
    if ([string]::IsNullOrWhiteSpace($text.Replace([string][char]0, ''))) { return [pscustomobject]@{ Path = $Path; Ok = $false; Value = $null; Reason = 'Empty' } }
    try { $value = ConvertFrom-CWJson -Text $text }
    catch [ArgumentException] { return [pscustomobject]@{ Path = $Path; Ok = $false; Value = $null; Reason = 'InvalidJson' } }
    if ($value -isnot [Collections.IDictionary]) { return [pscustomobject]@{ Path = $Path; Ok = $false; Value = $null; Reason = 'NotAnObject' } }
    return [pscustomobject]@{ Path = $Path; Ok = $true; Value = $value; Reason = $null }
}

function Open-CWLog {
    # 収集の進行ログを作り、開いたままにして返します。進行ログは、収集が、いつ、
    # 何をしたかを書いていくファイルです。
    # 収集が終わるまで開いたままにするので、ほかのソフトに、書き込みを止められることがありません。その間も、
    # ほかのソフトは読めます。
    param([Parameter(Mandatory = $true)][string]$Path)
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    # CreateNew は「まだ無いときだけ、新しく作る」、Read は「ほかのソフトには、
    # 読むことだけを許す」という指定です。
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    # AutoFlush は、1行書くたびに、ためておかずにファイルへ書く指定です。収集の途中でも、進み具合を見られます。
    $writer = New-Object IO.StreamWriter($stream, $script:CWUtf8)
    $writer.AutoFlush = $true
    return $writer
}

function Test-CWFileInUse {
    # ほかのプログラムが、書き込むためにファイルを開いたままにしているかを調べます。
    # 収集がまだ動いているかを、進行ログで見分けるために使います（設計書 4.1）。動いている収集は、
    # 進行ログを開いたままにしているためです。
    # 調べるには、「ほかに書き込むプログラムがいないなら」という条件を付けて、読むために開いてみます。
    # 書き込むプログラムがいれば、Windows が断ります。読んでいるだけのソフトがいても、
    # ふつうは断られないので、数えません。
    # 返す値: 書き込むために開いているプログラムがあれば「はい」（$true）、無ければ「いいえ」（$false）
    param([Parameter(Mandatory = $true)][string]$Path)
    try { $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'Read, Delete') }
    catch [IO.IOException] {
        # 「ほかのソフトが使っている」という失敗なら、「はい」です。ほかの失敗（ファイルが無い、など）は、
        # そのままエラーとして止めます。
        if ((Get-CWIOErrorCode $_.Exception) -eq $script:CWSharingViolation) { return $true }
        throw
    }
    # 開けたので、書き込んでいるプログラムはいません。閉じて、「いいえ」を返します。
    $stream.Dispose()
    return $false
}

function Write-CWLogLine {
    # 進行ログに1行書きます。行の初めに時刻（UTC）を付けます。例: 2026-12-09T03:00:00.123Z 開始
    param(
        [Parameter(Mandatory = $true)][IO.StreamWriter]$Writer,
        [Parameter(Mandatory = $true)][string]$Message,
        [DateTimeOffset]$NowUtc = [DateTimeOffset]::UtcNow
    )
    $Writer.WriteLine($NowUtc.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $script:CWInvariant) + ' ' + $Message)
}
