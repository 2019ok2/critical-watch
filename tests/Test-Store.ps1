#Requires -Version 5.1
# 保存（docs/design.md 4.2、R1、R5）: 新しいファイルを作るだけにすること、書き手を待ち、
# 他のプログラムを妨げない読み取り、進行ログ、ID、両方のエンジンで同じに読める JSON。
# ファイルを開き続ける他のプログラムは、実際のプロセスで動かす。
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')

$root = New-CWTestFolder 'Store'
$japanese = -join [char[]](0x65E5, 0x672C, 0x8A9E)
$invariant = [Globalization.CultureInfo]::InvariantCulture
$now = [DateTimeOffset]::Parse('2026-12-09T03:00:00.123Z', $invariant)

# 新しいファイルを書く。
$plain = Join-Path $root 'nested\plain.txt'
Write-CWNewFile -Path $plain -Text ('a' + $japanese)
Assert-CWEqual 97 ([IO.File]::ReadAllBytes($plain)[0]) '-Bom が無ければ、ファイルは文字列から始まる。'
Assert-CWEqual ('a' + $japanese) (Read-CWText -Path $plain) '文字列を読み直せ、フォルダーも作られる。'
$withBom = Join-Path $root 'bom.csv'
Write-CWNewFile -Path $withBom -Text 'x' -Bom
Assert-CWEqual '239,187,191,120' ([IO.File]::ReadAllBytes($withBom) -join ',') '-Bom があれば、ファイルは UTF-8 の BOM から始まる。'
Assert-CWEqual 'x' (Read-CWText -Path $withBom) '読むときは BOM を除く。'
$failure = Assert-CWThrows { Write-CWNewFile -Path $plain -Text 'other' } '既にあるファイルへの書き込みは失敗する。'
Assert-CWEqual 80 (Get-CWIOErrorCode $failure) '失敗は、ファイルが既にあることを示す。'
Assert-CWEqual ('a' + $japanese) (Read-CWText -Path $plain) '既にあるファイルは変わらない。'

# ファイルをまだ開いている書き手: 読み取りは待ってから読む。待ちきれなければ、はっきり失敗する。
$held = Join-Path $root 'held.json'
Write-CWNewFile -Path $held -Text '{"held":true}'
$holder = Start-CWHolder -Path $held -Access Write -Share None -HoldMilliseconds 1500
Assert-CWEqual 'opened' $holder.Result '補助が、書き手と同じようにファイルを開いている。'
$watch = [Diagnostics.Stopwatch]::StartNew()
Assert-CWEqual '{"held":true}' (Read-CWText -Path $held -WaitMilliseconds 30000) '読み取りは、書き手を待ってから読む。'
Assert-CWTrue ($watch.ElapsedMilliseconds -ge 300) '読み取りが待った。'
Stop-CWHolder $holder
$holder = Start-CWHolder -Path $held -Access Write -Share None
$failure = Assert-CWThrows { Read-CWText -Path $held -WaitMilliseconds 300 } '書き手がファイルを離さなければ、読み取りはあきらめる。'
Assert-CWEqual 32 (Get-CWIOErrorCode $failure) '失敗は共有違反。'
Stop-CWHolder $holder

# ファイルを読み、削除を共有しないプログラム（エディター、バックアップ、ウイルス対策ソフト）
# がいても、新しいファイルの作成も読み取りも止まらない。
$holder = Start-CWHolder -Path $held -Access Read -Share Read
Assert-CWEqual 'opened' $holder.Result '補助がファイルを読み、読み取りだけを共有している。'
Write-CWNewFile -Path (Join-Path $root 'next.json') -Text '{}'
Assert-CWEqual '{"held":true}' (Read-CWText -Path $held -WaitMilliseconds 0) '開かれているファイルも、すぐに読める。'
Stop-CWHolder $holder

# 新しいファイルをすぐに開くウイルス対策ソフトがいても、新しいファイルの書き込みと読み取りは
# 妨げられない（実験 C の状況）。
$scanned = Join-Path $root 'scanned'
[void][IO.Directory]::CreateDirectory($scanned)
$grabber = Start-CWGrabber -Root $scanned
for ($i = 0; $i -lt 30; $i++) {
    $path = Join-Path $scanned ('{0:D3}.json' -f $i)
    Write-CWNewFile -Path $path -Text ('{"n":' + $i + '}')
    Assert-CWEqual ('{"n":' + $i + '}') (Read-CWText -Path $path) 'ウイルス対策ソフトが開いている間も、新しいファイルを読み直せる。'
}
$grabbed = Stop-CWGrabber $grabber
Assert-CWTrue ($grabbed -gt 0) 'ウイルス対策ソフトが、新しいファイルを開いた。'
# 書かれたばかりの新しいファイルをすぐにロックするウイルス対策ソフト: ファイルの作成は
# すぐに続き、ロックされたファイルの読み取りは、ウイルス対策ソフトが離すまで待つ。
$scannedFile = Join-Path $root 'locked.json'
Write-CWNewFile -Path $scannedFile -Text '{"locked":true}'
$holder = Start-CWHolder -Path $scannedFile -Access Read -Share None -HoldMilliseconds 1500
Assert-CWEqual 'opened' $holder.Result '補助が、ウイルス対策ソフトのように新しいファイルをロックしている。'
$watch = [Diagnostics.Stopwatch]::StartNew()
Write-CWNewFile -Path (Join-Path $root 'after-lock.json') -Text '{}'
Assert-CWTrue ($watch.ElapsedMilliseconds -lt 500) '次のファイルは、すぐに作られる。'
Assert-CWEqual '{"locked":true}' (Read-CWText -Path $scannedFile) '読み取りは、ウイルス対策ソフトを待ってから読む。'
Assert-CWTrue ($watch.ElapsedMilliseconds -ge 300) '読み取りが待った。'
Stop-CWHolder $holder

# JSON は、両方のエンジンで同じに読める。
$value = ConvertFrom-CWJson -Text '{"t":"2026-12-09T03:00:00Z","n":9.8,"i":3,"a":[1,"x"],"o":{"k":true},"Key":"upper"}'
Assert-CWTrue ($value -is [Collections.IDictionary]) 'オブジェクトは辞書になる。'
Assert-CWTrue ($value['t'] -is [string]) '日付の形の文字列は、文字列のまま。'
Assert-CWEqual '2026-12-09T03:00:00Z' $value['t'] '文字列はそのまま保たれる。'
Assert-CWTrue ([double]$value['n'] -eq 9.8) '小数は、その値として読める。'
Assert-CWTrue ([long]$value['i'] -eq 3) '整数は、その値として読める。'
Assert-CWEqual 2 $value['a'].Count '配列は項目を保つ。'
Assert-CWTrue ($value['o']['k'] -eq $true) '入れ子のオブジェクトは値を保つ。'
Assert-CWTrue (-not $value.ContainsKey('key')) 'キーは大文字と小文字を区別する。'
$back = ConvertFrom-CWJson -Text (ConvertTo-CWJson @{ s = 'a"b<>&' + $japanese; n = 9.8; l = @(1, 2); e = @(); d = @{ x = $null } })
Assert-CWEqual ('a"b<>&' + $japanese) $back['s'] '文字列は、書いて読み直しても変わらない。'
Assert-CWTrue ([double]$back['n'] -eq 9.8) '小数は、書いて読み直しても変わらない。'
Assert-CWEqual '1 2' $back['l'] '配列は、書いて読み直しても変わらない。'
Assert-CWEqual 0 @($back['e']).Count '空の配列は、書いて読み直しても変わらない。'
Assert-CWTrue ($back['d'].ContainsKey('x') -and $null -eq $back['d']['x']) 'null は、書いて読み直しても変わらない。'

# 止まった書き手が書きかけで残した保存ファイルを、見分ける。
$cases = [ordered]@{
    'ok'        = @('{"a":1}', $true, '')
    'empty'     = @('', $false, 'Empty')
    'zeros'     = @(([string][char]0 * 8), $false, 'Empty')
    'cut'       = @('{"a":', $false, 'InvalidJson')
    'cut-zeros' = @(('{"a":1' + [char]0 + [char]0), $false, 'InvalidJson')
    'array'     = @('[1]', $false, 'NotAnObject')
}
foreach ($case in $cases.GetEnumerator()) {
    $path = Join-Path $root ($case.Key + '.json')
    Write-CWNewFile -Path $path -Text $case.Value[0]
    $read = Read-CWJsonFile -Path $path
    Assert-CWEqual $case.Value[1] $read.Ok ('Read-CWJsonFile が、' + $case.Key + ' を使えるかどうかを示す。')
    Assert-CWEqual $case.Value[2] $read.Reason ('Read-CWJsonFile が、' + $case.Key + ' を使えない理由を示す。')
}

# 実行ID と操作ID。
$operations = Join-Path (New-CWTestFolder 'Operations') 'settings'
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T030000123Z-[0-9a-f]{8}$') '操作ID は、時刻と乱数からなる。'
$ids = @{}
for ($i = 0; $i -lt 100; $i++) { $ids[(New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now)] = $true }
Assert-CWEqual 100 $ids.Count '同時に作った操作ID は、互いに違う。'
Write-CWNewFile -Path (Join-Path $operations '20261209T030000123Z-ffffffff.json') -Text '{}'
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T030000124Z-') '最新の操作と同じミリ秒の操作は、その後になる。'
Write-CWNewFile -Path (Join-Path $operations '20261209T040000000Z-00000000.json') -Text '{}'
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T040000001Z-') '時計が戻っても、操作は、より後の時刻の操作の後になる。'
Write-CWNewFile -Path (Join-Path $operations '20261209T050000000Z-00000000.csv') -Text ''
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T040000001Z-') '同じ種類の操作だけを数える。'
$data = New-CWTestFolder 'Ids'
Assert-CWEqual '20261209T030000123Z' (New-CWRunId -DataDirectory $data -NowUtc $now) '最初の実行ID は、開始の時刻。'
Write-CWNewFile -Path (Join-Path $data 'logs\20261209T040000000Z.log') -Text ''
Assert-CWEqual '20261209T040000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) '時計が戻っても、実行ID は、より後の時刻の進行ログの後になる。'
Write-CWNewFile -Path (Join-Path $data 'runs\20261209T050000000Z.json') -Text '{}'
Assert-CWEqual '20261209T050000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) '実行ID は、より後の時刻の収集の記録の後になる。'
Write-CWNewFile -Path (Join-Path $data 'runs\notes.json') -Text '{}'
Write-CWNewFile -Path (Join-Path $data 'runs\29991231T000000000Z.json.bak') -Text '{}'
Assert-CWEqual '20261209T050000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) 'フォルダーにあるほかのファイルは、収集の回ではない。'
# 実行ID は、収集、判定、取得元ごとの調査で、1つの並びにする（7.2）。
Write-CWNewFile -Path (Join-Path $data 'judgements\20261209T060000000Z.json') -Text '{}'
Assert-CWEqual '20261209T060000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) '実行ID は、より後の時刻の判定の記録の後になる。'
Write-CWNewFile -Path (Join-Path $data 'sites\RedHat\20261209T070000000Z.json') -Text '{}'
Write-CWNewFile -Path (Join-Path $data 'sites\NVD\20261209T065900000Z.json') -Text '{}'
Assert-CWEqual '20261209T070000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) '実行ID は、どの取得元の調査の記録よりも後になる。'
Assert-CWEqual '20261209T070000000Z' (Get-CWLatestRunId -DataDirectory $data) '保存済みの、いちばん後の実行ID。'
Assert-CWTrue ($null -eq (Get-CWLatestRunId -DataDirectory (Join-Path $data 'none'))) '何も保存していなければ、いちばん後の実行ID は無い。'
Assert-CWEqual '20261209T080000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now -Latest '20261209T080000000Z') '最後に作った実行ID を渡せば、それより後にする。'
Assert-CWEqual '20261209T030000123Z' (New-CWRunId -DataDirectory $data -NowUtc $now -Latest '20261209T020000000Z') '時計が、渡した実行ID より後なら、時計の時刻にする。'
Assert-CWEqual '20261209T050000000Z' ((Get-CWStoredIds -Folder (Join-Path $data 'runs') -Extension '.json' -Pattern '^[0-9]{8}T[0-9]{9}Z$') -join ',') '決まった形の名前のファイルだけを並べる。'
Assert-CWEqual 0 (Get-CWStoredIds -Folder (Join-Path $data 'none') -Extension '.json' -Pattern '.').Length '無いフォルダーには、ファイルが無い。'

# 進行ログ: 書いている間も他のプログラムが読め、何も書き込みを止められない。
$logPath = Join-Path $root 'logs\run.log'
$log = Open-CWLog -Path $logPath
try {
    Write-CWLogLine -Writer $log -Message '開始' -NowUtc $now
    Assert-CWEqual ('2026-12-09T03:00:00.123Z 開始' + [Environment]::NewLine) (Read-CWText -Path $logPath -WaitMilliseconds 0) '書いている間も、他のプログラムが進行ログを読める。'
    $holder = Start-CWHolder -Path $logPath -Access Read -Share Read
    Assert-CWEqual 'failed 32' $holder.Result '書き込みを止めるような開き方では、進行ログを開けない。'
    Stop-CWHolder $holder
    $holder = Start-CWHolder -Path $logPath -Access Read -Share ReadWrite
    Assert-CWEqual 'opened' $holder.Result '書き込みを妨げない開き方なら、進行ログを読める。'
    Write-CWLogLine -Writer $log -Message 'まだ書いている' -NowUtc $now
    Stop-CWHolder $holder
    $failure = Assert-CWThrows { Open-CWLog -Path $logPath } '同じ名前の2つ目の進行ログは失敗する。'
    Assert-CWEqual 80 (Get-CWIOErrorCode $failure) '失敗は、進行ログが既にあることを示す。'
}
finally { $log.Dispose() }
Assert-CWEqual ('2026-12-09T03:00:00.123Z 開始' + [Environment]::NewLine + '2026-12-09T03:00:00.123Z まだ書いている' + [Environment]::NewLine) (Read-CWText -Path $logPath) '進行ログは、すべての行を保つ。'

# ソースの規則: 検査が探すものを見つけること、保存の部品が規則を守ること。
$rules = Join-Path $root 'rules'
[void][IO.Directory]::CreateDirectory($rules)
$broken = Join-Path $rules 'Other.ps1'
Write-CWNewFile -Path $broken -Text (@(
        'Remove-Item x'
        'Get-Item x -ErrorAction SilentlyContinue'
        'try { 1 } catch { }'
        'Get-Item x 2>$null'
        '[IO.File]::WriteAllText("x", "y")'
        '$ErrorActionPreference = ''Continue'''
        '$info.Delete()'
    ) -join [Environment]::NewLine)
Assert-CWEqual 7 (Get-CWRuleViolations -Path $broken).Length '検査は、破られた規則をそれぞれ見つける。'
$brokenStore = Join-Path $rules 'Store.ps1'
Write-CWNewFile -Path $brokenStore -Text (@(
        '[IO.File]::Open($p, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)'
        '[IO.File]::Open($p, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)'
        '[IO.File]::Replace($a, $b, $null)'
    ) -join [Environment]::NewLine)
Assert-CWEqual 3 (Get-CWRuleViolations -Path $brokenStore).Length '検査は、保存の部品に、新しいファイルの作成と読み取りだけを認める。'
Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')) -join [Environment]::NewLine) '保存の部品は、ソースの規則を守る。'

# R10 の検査: 日本語の無いコメントを、行のコメントもブロックのコメントも行末のコメントも見つけ、
# #Requires と、# だけの空の行は数えない。BOM の無いファイルの日本語を見つける。
$english = Join-Path $rules 'Comments.ps1'
Write-CWNewFile -Bom -Path $english -Text (@(
        '#Requires -Version 5.1'
        ('# ' + $japanese)
        '#'
        '# An English comment'
        '<# An English block #>'
        '$x = 1 # An English note'
    ) -join [Environment]::NewLine)
Assert-CWEqual 3 (Get-CWTextRuleViolations -Path $english).Length '検査は、日本語の無いコメントをそれぞれ見つける。'
# 例外の文、出力の文、テストの確かめの文の英語を見つけ、データの文字列と、確かめの文より前の
# 引数は数えない。
$sentences = Join-Path $rules 'Sentences.ps1'
Write-CWNewFile -Bom -Path $sentences -Text (@(
        'throw ''An English failure.'''
        ('throw (''' + $japanese + ': '' + $x)')
        'Write-Output "An English line for $name"'
        'Assert-CWTrue $true ''An English check.'''
        ('Assert-CWTrue $true ''' + $japanese + '''')
        ('Assert-CWEqual ''Ended CVE-2026-0001'' $x ''' + $japanese + '''')
        '$data = ''An example flaw.'''
    ) -join [Environment]::NewLine)
Assert-CWEqual 3 (Get-CWTextRuleViolations -Path $sentences -Test).Length '検査は、日本語の無い例外の文、出力の文、確かめの文をそれぞれ見つける。'
Assert-CWEqual 2 (Get-CWTextRuleViolations -Path $sentences).Length '部品のファイルでは、Assert- で始まる関数の最後の引数を、確かめの文として扱わない。'
$withoutBom = Join-Path $rules 'WithoutBom.ps1'
Write-CWNewFile -Path $withoutBom -Text ('$x = ''' + $japanese + '''')
Assert-CWEqual 1 (Get-CWTextRuleViolations -Path $withoutBom).Length '検査は、BOM の無いファイルの日本語を見つける。'
$withBomScript = Join-Path $rules 'WithBom.ps1'
Write-CWNewFile -Bom -Path $withBomScript -Text ('$x = ''' + $japanese + '''')
Assert-CWEqual 0 (Get-CWTextRuleViolations -Path $withBomScript).Length 'BOM のあるファイルの日本語は、違反にならない。'

Write-Output ('合格 Test-Store（PowerShell ' + $PSVersionTable.PSVersion + '）')
