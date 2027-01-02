#Requires -Version 5.1
# ファイルを読み書きする部品（src/Store.ps1）が、決まりどおりに動くかを確かめるテストです。
#
# この部品が間違っていると、ウイルス対策ソフトなどがファイルを開いている間に、収集が止まってしまいます。また、
# 書きかけの記録を正しいものとして使うと、受け取り終えていない情報を、受け取ったことにしてしまいます。どちらも、
# 脆弱性の見逃しにつながります。
#
# 確かめること
# - ファイルは新しく作るだけで、もとからあるファイルを書き換えません（規則 R1。設計書 11章）。
# - ほかのソフトが書いているファイルは、待ってから読みます。読んでいる間も、ほかのソフトのじゃまをしません。
# - JSON（記録を書くときの形）は、書いて読み直しても、中身が変わりません。書きかけのファイルは見分けます。
# - 実行ID と操作ID（ファイルの名前に使う番号）は、保存してあるどの番号よりも、後になります。
# - 収集の進行ログは、書いている間も、ほかのソフトが読めます。
# - 書き方の規則を調べるプログラム（tests/SourceRules.ps1）が、規則に反する書き方を見つけます。
# ほかのソフトがファイルを開いている様子は、別のプログラムを本当に動かして作ります（規則 R5）。
#
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。取得元にはつながないので、
# いつ動かしてもかまいません。
# 動かし方: powershell.exe -NoProfile -File tests\Test-Store.ps1
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 4.2 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# テストで共通に使う道具、書き方の規則を調べるプログラム、確かめる相手の部品を、この順に読み込みます。
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $PSScriptRoot 'SourceRules.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')

# この後の確かめで使うものを用意します。テスト用のフォルダー、「日本語」という3文字、決まった時刻（2026年12月9日
# 3時0分0.123秒。世界で共通の時刻 UTC）です。
$root = New-CWTestFolder 'Store'
$japanese = -join [char[]](0x65E5, 0x672C, 0x8A9E)
$invariant = [Globalization.CultureInfo]::InvariantCulture
$now = [DateTimeOffset]::Parse('2026-12-09T03:00:00.123Z', $invariant)

# 新しいファイルを書く道具を確かめます。
# 初めは、ふつうに書いた場合です。ファイルの先頭に、余分な印（BOM）は付きません。先頭の値は、書いた文字「a」
# を表す 97 になります。読み直すと、書いた文字がそのまま返ります。無かったフォルダー（nested）も作られます。
$plain = Join-Path $root 'nested\plain.txt'
Write-CWNewFile -Path $plain -Text ('a' + $japanese)
Assert-CWEqual 97 ([IO.File]::ReadAllBytes($plain)[0]) '-Bom が無ければ、ファイルは文字列から始まる。'
Assert-CWEqual ('a' + $japanese) (Read-CWText -Path $plain) '文字列を読み直せ、フォルダーも作られる。'
# 次は、印を付けて書いた場合です。先頭に、印の3つの値（239、187、191）が付きます。その次の 120 は、
# 書いた文字「x」を表す値です。読むときは、印を除いた文字だけが返ります。
$withBom = Join-Path $root 'bom.csv'
Write-CWNewFile -Path $withBom -Text 'x' -Bom
Assert-CWEqual '239,187,191,120' ([IO.File]::ReadAllBytes($withBom) -join ',') '-Bom があれば、ファイルは UTF-8 の BOM から始まる。'
Assert-CWEqual 'x' (Read-CWText -Path $withBom) '読むときは BOM を除く。'
# 同じ名前のファイルがあるときは、書かずにエラーになり、もとの中身は変わりません。エラーの番号は 80（同じ名前の
# ファイルが、もうある）です。
$failure = Assert-CWThrows { Write-CWNewFile -Path $plain -Text 'other' } '既にあるファイルへの書き込みは失敗する。'
Assert-CWEqual 80 (Get-CWIOErrorCode $failure) '失敗は、ファイルが既にあることを示す。'
Assert-CWEqual ('a' + $japanese) (Read-CWText -Path $plain) '既にあるファイルは変わらない。'

# ほかのソフトが、まだ書いているファイルを読む場合を確かめます。補助のプログラムに、書くためにファイルを開かせ、
# ほかのソフトには、読むことも書くことも許さないようにします。
# 初めは、1.5秒で閉じる場合です。閉じるのを待ってから、正しく読めます。0.3秒以上かかっていれば、
# 本当に待ったと分かります。
$held = Join-Path $root 'held.json'
Write-CWNewFile -Path $held -Text '{"held":true}'
$holder = Start-CWHolder -Path $held -Access Write -Share None -HoldMilliseconds 1500
Assert-CWEqual 'opened' $holder.Result '補助が、書き手と同じようにファイルを開いている。'
$watch = [Diagnostics.Stopwatch]::StartNew()
Assert-CWEqual '{"held":true}' (Read-CWText -Path $held -WaitMilliseconds 30000) '読み取りは、書き手を待ってから読む。'
Assert-CWTrue ($watch.ElapsedMilliseconds -ge 300) '読み取りが待った。'
Stop-CWHolder $holder
# 次は、なかなか閉じない場合です。待つ時間を0.3秒にして読むと、待ち続けずに、エラーになります。
# エラーの番号は 32（ほかのソフトが使っていて開けない）です。
$holder = Start-CWHolder -Path $held -Access Write -Share None
$failure = Assert-CWThrows { Read-CWText -Path $held -WaitMilliseconds 300 } '書き手がファイルを離さなければ、読み取りはあきらめる。'
Assert-CWEqual 32 (Get-CWIOErrorCode $failure) '失敗は共有違反。'
Stop-CWHolder $holder

# エディター、バックアップ、ウイルス対策ソフトなどが、ファイルを読んでいる場合を確かめます。ほかのソフトには、
# 読むことだけを許し、書くことも消すことも許していません。それでも、新しいファイルは作れます。
# 開かれているファイルも、待たずに読めます。
$holder = Start-CWHolder -Path $held -Access Read -Share Read
Assert-CWEqual 'opened' $holder.Result '補助がファイルを読み、読み取りだけを共有している。'
Write-CWNewFile -Path (Join-Path $root 'next.json') -Text '{}'
Assert-CWEqual '{"held":true}' (Read-CWText -Path $held -WaitMilliseconds 0) '開かれているファイルも、すぐに読める。'
Stop-CWHolder $holder

# 新しいファイルができるとすぐに開く、ウイルス対策ソフトのようなソフトがいる場合を確かめます。
# 名前を変えるやり方で保存すると収集が止まった、実験 C と同じ状況です。30個のファイルを続けて作り、
# 作るたびに読み直しても、どれも止まりません。
$scanned = Join-Path $root 'scanned'
[void][IO.Directory]::CreateDirectory($scanned)
$grabber = Start-CWGrabber -Root $scanned
for ($i = 0; $i -lt 30; $i++) {
    $path = Join-Path $scanned ('{0:D3}.json' -f $i)
    Write-CWNewFile -Path $path -Text ('{"n":' + $i + '}')
    Assert-CWEqual ('{"n":' + $i + '}') (Read-CWText -Path $path) 'ウイルス対策ソフトが開いている間も、新しいファイルを読み直せる。'
}
# 補助のプログラムが、本当にファイルを開いていたかも見ます。1つも開いていなければ、
# 何も確かめていないのと同じだからです。
$grabbed = Stop-CWGrabber $grabber
Assert-CWTrue ($grabbed -gt 0) 'ウイルス対策ソフトが、新しいファイルを開いた。'

# ウイルス対策ソフトが、できたばかりのファイルを調べている間、ほかのソフトに何も許さない場合を確かめます。
# その間も、次のファイルは、すぐに（0.5秒より早く）作れます。調べられているファイルは、
# 終わるのを待ってから読みます。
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

# JSON を読み解く道具を確かめます。日付の形の文字、小数、整数、一覧、表の中の表が入った JSON を読むと、
# どれも正しい種類の値になります。「Key」という名前を「key」で探しても、見つかりません。
# 大文字と小文字を区別するためです。
$value = ConvertFrom-CWJson -Text '{"t":"2026-12-09T03:00:00Z","n":9.8,"i":3,"a":[1,"x"],"o":{"k":true},"Key":"upper"}'
Assert-CWTrue ($value -is [Collections.IDictionary]) 'オブジェクトは辞書になる。'
Assert-CWTrue ($value['t'] -is [string]) '日付の形の文字列は、文字列のまま。'
Assert-CWEqual '2026-12-09T03:00:00Z' $value['t'] '文字列はそのまま保たれる。'
Assert-CWTrue ([double]$value['n'] -eq 9.8) '小数は、その値として読める。'
Assert-CWTrue ([long]$value['i'] -eq 3) '整数は、その値として読める。'
Assert-CWEqual 2 $value['a'].Count '配列は項目を保つ。'
Assert-CWTrue ($value['o']['k'] -eq $true) '入れ子のオブジェクトは値を保つ。'
Assert-CWTrue (-not $value.ContainsKey('key')) 'キーは大文字と小文字を区別する。'
# 次に、表を JSON にして、もう一度読み直します。記号の入った文字、日本語、小数、一覧、空の一覧、値なし（$null）
# のどれも、もとのまま戻ります。
$back = ConvertFrom-CWJson -Text (ConvertTo-CWJson @{ s = 'a"b<>&' + $japanese; n = 9.8; l = @(1, 2); e = @(); d = @{ x = $null } })
Assert-CWEqual ('a"b<>&' + $japanese) $back['s'] '文字列は、書いて読み直しても変わらない。'
Assert-CWTrue ([double]$back['n'] -eq 9.8) '小数は、書いて読み直しても変わらない。'
Assert-CWEqual '1 2' $back['l'] '配列は、書いて読み直しても変わらない。'
Assert-CWEqual 0 @($back['e']).Count '空の配列は、書いて読み直しても変わらない。'
Assert-CWTrue ($back['d'].ContainsKey('x') -and $null -eq $back['d']['x']) 'null は、書いて読み直しても変わらない。'

# 書きかけで残ったファイルを、見分けられるかを確かめます。下の表には、1行に1つずつ、ファイルの名前、中身、
# 使えるはずか、使えない理由を書いてあります。
# - ok: 正しい記録
# - empty: 空のファイル
# - zeros: 番号 0 の目に見えない文字だけのファイル。停電の後に、このように見えることがある
# - cut: 途中で切れた JSON
# - cut-zeros: 途中で切れて、後ろに、番号 0 の目に見えない文字が続く JSON
# - array: JSON としては正しいが、記録の形ではないもの。記録は、いちばん外側が表になっている
$cases = [ordered]@{
    'ok'        = @('{"a":1}', $true, '')
    'empty'     = @('', $false, 'Empty')
    'zeros'     = @(([string][char]0 * 8), $false, 'Empty')
    'cut'       = @('{"a":', $false, 'InvalidJson')
    'cut-zeros' = @(('{"a":1' + [char]0 + [char]0), $false, 'InvalidJson')
    'array'     = @('[1]', $false, 'NotAnObject')
}
# 1つずつファイルを作って読み、使えるかどうかと、使えない理由を、表と比べます。
foreach ($case in $cases.GetEnumerator()) {
    $path = Join-Path $root ($case.Key + '.json')
    Write-CWNewFile -Path $path -Text $case.Value[0]
    $read = Read-CWJsonFile -Path $path
    Assert-CWEqual $case.Value[1] $read.Ok ('Read-CWJsonFile が、' + $case.Key + ' を使えるかどうかを示す。')
    Assert-CWEqual $case.Value[2] $read.Reason ('Read-CWJsonFile が、' + $case.Key + ' を使えない理由を示す。')
}

# 操作ID を作る道具を確かめます。操作ID は、時刻の後に、でたらめな8文字が付いたものになります。
# 同じ時刻に100個作っても、同じものは1つもありません。
$operations = Join-Path (New-CWTestFolder 'Operations') 'settings'
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T030000123Z-[0-9a-f]{8}$') '操作ID は、時刻と乱数からなる。'
$ids = @{}
for ($i = 0; $i -lt 100; $i++) { $ids[(New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now)] = $true }
Assert-CWEqual 100 $ids.Count '同時に作った操作ID は、互いに違う。'
# 操作ID は、保存してあるどの操作ID よりも後になります。同じ時刻のものがあるときも、
# PC の時計が戻って、もっと後の時刻のものがあるときも、その1000分の1秒後になります。
# 名前の終わりが違うファイル（.csv）は、数えません。
Write-CWNewFile -Path (Join-Path $operations '20261209T030000123Z-ffffffff.json') -Text '{}'
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T030000124Z-') '最新の操作と同じミリ秒の操作は、その後になる。'
Write-CWNewFile -Path (Join-Path $operations '20261209T040000000Z-00000000.json') -Text '{}'
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T040000001Z-') '時計が戻っても、操作は、より後の時刻の操作の後になる。'
Write-CWNewFile -Path (Join-Path $operations '20261209T050000000Z-00000000.csv') -Text ''
Assert-CWTrue ((New-CWOperationId -Folder $operations -Extension '.json' -NowUtc $now) -cmatch '^20261209T040000001Z-') '同じ種類の操作だけを数える。'
# 実行ID を作る道具を確かめます。何も保存していなければ、始めた時刻がそのまま実行ID になります。
# 進行ログと収集の記録に、もっと後の番号があれば、その1000分の1秒後になります。決まった形の名前でない
# ファイルは、数えません。
$data = New-CWTestFolder 'Ids'
Assert-CWEqual '20261209T030000123Z' (New-CWRunId -DataDirectory $data -NowUtc $now) '最初の実行ID は、開始の時刻。'
Write-CWNewFile -Path (Join-Path $data 'logs\20261209T040000000Z.log') -Text ''
Assert-CWEqual '20261209T040000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) '時計が戻っても、実行ID は、より後の時刻の進行ログの後になる。'
Write-CWNewFile -Path (Join-Path $data 'runs\20261209T050000000Z.json') -Text '{}'
Assert-CWEqual '20261209T050000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) '実行ID は、より後の時刻の収集の記録の後になる。'
Write-CWNewFile -Path (Join-Path $data 'runs\notes.json') -Text '{}'
Write-CWNewFile -Path (Join-Path $data 'runs\29991231T000000000Z.json.bak') -Text '{}'
Assert-CWEqual '20261209T050000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) 'フォルダーにあるほかのファイルは、収集の回ではない。'
# 実行ID は、収集、判定、取得元ごとの調査で、1つの並びにしています（設計書 7.2）。そのため、判定の記録と、
# どの取得元の調査の記録よりも、後になります。
Write-CWNewFile -Path (Join-Path $data 'judgements\20261209T060000000Z.json') -Text '{}'
Assert-CWEqual '20261209T060000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) '実行ID は、より後の時刻の判定の記録の後になる。'
Write-CWNewFile -Path (Join-Path $data 'sites\RedHat\20261209T070000000Z.json') -Text '{}'
Write-CWNewFile -Path (Join-Path $data 'sites\NVD\20261209T065900000Z.json') -Text '{}'
Assert-CWEqual '20261209T070000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now) '実行ID は、どの取得元の調査の記録よりも後になる。'
# いちばん新しい実行ID を調べる道具です。何も保存していなければ、値なし（$null）が返ります。
Assert-CWEqual '20261209T070000000Z' (Get-CWLatestRunId -DataDirectory $data) '保存済みの、いちばん後の実行ID。'
Assert-CWTrue ($null -eq (Get-CWLatestRunId -DataDirectory (Join-Path $data 'none'))) '何も保存していなければ、いちばん後の実行ID は無い。'
# 最後に作った実行ID を渡すと、それより後になります。今の時刻のほうが後なら、今の時刻がそのまま使われます。
Assert-CWEqual '20261209T080000001Z' (New-CWRunId -DataDirectory $data -NowUtc $now -Latest '20261209T080000000Z') '最後に作った実行ID を渡せば、それより後にする。'
Assert-CWEqual '20261209T030000123Z' (New-CWRunId -DataDirectory $data -NowUtc $now -Latest '20261209T020000000Z') '時計が、渡した実行ID より後なら、時計の時刻にする。'
# フォルダーの中の番号を集める道具です。決まった形の名前だけを集めます。フォルダーが無ければ、
# 空の一覧が返ります。
Assert-CWEqual '20261209T050000000Z' ((Get-CWStoredIds -Folder (Join-Path $data 'runs') -Extension '.json' -Pattern '^[0-9]{8}T[0-9]{9}Z$') -join ',') '決まった形の名前のファイルだけを並べる。'
Assert-CWEqual 0 (Get-CWStoredIds -Folder (Join-Path $data 'none') -Extension '.json' -Pattern '.').Length '無いフォルダーには、ファイルが無い。'

# 収集の進行ログを確かめます。進行ログは、収集が終わるまで開いたままにして、書き足していくファイルです。
# 初めに、1行だけ書きます。書いている途中でも、ほかのソフトが、すぐに読めます。
$logPath = Join-Path $root 'logs\run.log'
$log = Open-CWLog -Path $logPath
try {
    Write-CWLogLine -Writer $log -Message '開始' -NowUtc $now
    Assert-CWEqual ('2026-12-09T03:00:00.123Z 開始' + [Environment]::NewLine) (Read-CWText -Path $logPath -WaitMilliseconds 0) '書いている間も、他のプログラムが進行ログを読める。'
    # ほかのソフトが、「自分が開いている間は、誰にも書かせない」という開き方をしようとすると、
    # Windows が断ります。エラーの番号は 32 です。そのため、収集が、途中で書けなくなることはありません。
    $holder = Start-CWHolder -Path $logPath -Access Read -Share Read
    Assert-CWEqual 'failed 32' $holder.Result '書き込みを止めるような開き方では、進行ログを開けない。'
    Stop-CWHolder $holder
    # 書くことを許す開き方なら、ほかのソフトも開けます。開かれている間も、収集は続きを書けます。
    $holder = Start-CWHolder -Path $logPath -Access Read -Share ReadWrite
    Assert-CWEqual 'opened' $holder.Result '書き込みを妨げない開き方なら、進行ログを読める。'
    Write-CWLogLine -Writer $log -Message 'まだ書いている' -NowUtc $now
    Stop-CWHolder $holder
    # 同じ名前の進行ログは、2つ作れません。エラーの番号は 80（同じ名前のファイルが、もうある）です。
    $failure = Assert-CWThrows { Open-CWLog -Path $logPath } '同じ名前の2つ目の進行ログは失敗する。'
    Assert-CWEqual 80 (Get-CWIOErrorCode $failure) '失敗は、進行ログが既にあることを示す。'
}
finally { $log.Dispose() }
# 最後に読み直すと、書いた2行が、どちらも残っています。
Assert-CWEqual ('2026-12-09T03:00:00.123Z 開始' + [Environment]::NewLine + '2026-12-09T03:00:00.123Z まだ書いている' + [Environment]::NewLine) (Read-CWText -Path $logPath) '進行ログは、すべての行を保つ。'

# ここからは、書き方の規則を調べるプログラム（tests/SourceRules.ps1）が、正しく調べるかを確かめます。
# 初めは、ファイルを新しく作るだけにする規則（R1）と、失敗を隠さない規則（R4）です。規則に反する行を7つ書いた
# ファイルを作って調べさせると、7つとも見つけます。書いた行は、調べるだけで、動かしません。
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
# 保存の部品と同じ名前（Store.ps1）のファイルでも、調べさせます。もとの中身を消して作り直す、書くために開く、
# 別のファイルと置き換える、の3つを見つけます。
$brokenStore = Join-Path $rules 'Store.ps1'
Write-CWNewFile -Path $brokenStore -Text (@(
        '[IO.File]::Open($p, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)'
        '[IO.File]::Open($p, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)'
        '[IO.File]::Replace($a, $b, $null)'
    ) -join [Environment]::NewLine)
Assert-CWEqual 3 (Get-CWRuleViolations -Path $brokenStore).Length '検査は、保存の部品に、新しいファイルの作成と読み取りだけを認める。'
# 本物の src/Store.ps1 には、違反が1つもありません。
Assert-CWEqual '' ((Get-CWRuleViolations -Path (Join-Path $script:CWRepositoryRoot 'src\Store.ps1')) -join [Environment]::NewLine) '保存の部品は、ソースの規則を守る。'

# 人が読む文を日本語で書く規則（R10）です。初めは、コメントを調べさせます。英語だけのコメントを、
# 3つとも見つけます。1行のコメント、「<# #>」で囲んだコメント、行の終わりのコメントです。「#Requires」の行と、
# 「#」だけの行は、数えません。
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
# 次は、コメントのほかの文です。英語だけの文を、3つとも見つけます。エラーの文、画面に出す文、
# テストの確かめの文です。プログラムが使う値（$data）と、確かめの文より前に渡す値は、数えません。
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
# 同じファイルを、-Test を付けずに（部品のファイルとして）調べさせると、テストの確かめの文は
# 数えないので、2つになります。
Assert-CWEqual 2 (Get-CWTextRuleViolations -Path $sentences).Length '部品のファイルでは、Assert- で始まる関数の最後の引数を、確かめの文として扱わない。'
# 日本語があるのに印（BOM）の無いファイルは、文字化けするので、違反になります。印があれば、違反になりません。
$withoutBom = Join-Path $rules 'WithoutBom.ps1'
Write-CWNewFile -Path $withoutBom -Text ('$x = ''' + $japanese + '''')
Assert-CWEqual 1 (Get-CWTextRuleViolations -Path $withoutBom).Length '検査は、BOM の無いファイルの日本語を見つける。'
$withBomScript = Join-Path $rules 'WithBom.ps1'
Write-CWNewFile -Bom -Path $withBomScript -Text ('$x = ''' + $japanese + '''')
Assert-CWEqual 0 (Get-CWTextRuleViolations -Path $withBomScript).Length 'BOM のあるファイルの日本語は、違反にならない。'

# ここまで進めば、すべて正しいので、「合格」と表示します。
Write-Output ('合格 Test-Store（PowerShell ' + $PSVersionTable.PSVersion + '）')
