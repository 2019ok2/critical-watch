#Requires -Version 5.1
# 実際の取得元のデータから作った知らせを、本物の Teams に送り、正しく届けられるかを確かめるテストです。
#
# ここが間違っていると、重大な脆弱性が見つかっても、知らせがだれにも届きません。同じ知らせが、
# 何度も届くこともあります。送り先の URL が記録に残るのも困ります。URL を知っていれば、誰でも、
# そのチャネルに投稿できるためです。
#
# 送り先は、次の2つです。受け取る側のまねをするプログラムを、この PC の中に作ることは、しません。
# - つながらない送り先: 実在しないサーバーの名前（「.invalid」で終わる）を書いた URL です。(1) で使います。
#   どこにも届きません。
# - 本物の Teams: この PC に保存してある送り先（Webhook）です。(2) から (5) で使います。動かすたびに、
#   そのチャネルに、本当に投稿されます。
#
# 本物の送り先は、人が Set-CriticalWatchTeams.ps1 で保存したものです。ふだんの収集が使うものと、
# 同じ場所から読みます。本番のチャネルの URL を保存した PC で動かすと、本番のチャネルに投稿されます。そのため、
# テスト用のチャネルの URL を保存した PC で、保存したときと同じアカウントで動かします。
# 保存していない PC では、(1) までを確かめます。(2) から (5) は、「確かめていない」と表示して終わります。
#
# 確かめ方: 送る知らせ（メッセージ）は、このシステムの収集に、実際の取得元から作らせます。取得元は、
# Amazon Linux の勧告と CISA KEV です。(5) だけは、Red Hat と CISA KEV です。手で作った知らせは使いません。
# 時計も、送り直すまでに待つ時間も、変えません。
# 次に、判定の記録から、送るはずの知らせの番号（ID）を、テストが自分で、送る順に並べます。これを、
# 受け取られた知らせの番号の並びと比べます。自分で並べるときは、このシステムの送信の部品を使いません。
# 同じプログラムで2回並べると、同じ間違いをするので、比べても気づけないためです。使うのは、
# 記録のファイルを読む部品だけです。
#
# 確かめること
# (1) つながらない送り先のとき: 1通を3回試して、そこで送るのをやめます。試したことが収集の記録に残り、
#     終了コードは 2 になります。次の収集も、同じ知らせから送ろうとします。URL とホスト名（送り先のサーバーの
#     名前）は、どの記録にもありません。
# (2) 本物の送り先に替えたとき: (1) で送れなかった知らせから、古い順に、すべて受け取られます。
#     終了コードは 0 になります。その次の収集では、送るものがありません。
# (3) 「受け取られた」という記録（受理記録）が、書きかけのとき: いちばん新しい受理記録の知らせが、
#     もう一度送られます。その次の収集では、もう送られません。
# (4) 本物の URL の、署名の所を変えたとき: 受け取られません。失敗の応答のコードが残ります。
# (5) 上限に近い大きさの知らせ: RHEL 8 の監視の開始が、受け取られます。
# このほかに、初めに、URL を暗号化して保存し、元に戻せることを見ます。(1) の後には、送り先を渡さない収集が、
# Teams に送らないことも見ます。
#
# 1つでも違えば、その場でエラーとして止まります。最後まで進めば「合格」と表示します。テストで分かるのは、
# Webhook が受け取ったところまでです。チャネルに出たかどうかは、人が見て確かめます。
#
# 先に、tests\Test-RealNvdScore.ps1 と tests\Test-RealAlasVex.ps1 を動かしておきます。2つが残した調査の記録を、
# 写して使うためです。
#
# 動かし方: powershell.exe -NoProfile -File tests\Test-RealTeams.ps1 -Online
# このテストは、GitHub の Windows では動かしません。送り先の URL が、人の PC にだけ保存してあるためです。
# Teams への送信か、URL の保存のしかたを変えたときは、人の PC で動かします。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 4.7、5.7 と、11章の「実際の取得元での
# テスト」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# -Online を付けたときだけ、実際の取得元と Teams につなぎます。付けなければ、何も確かめずに終わります。
param([switch]$Online)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# 取得元につながないテストをまとめて動かす Test-CriticalWatch.ps1 は、-Online を付けずに、
# このファイルも動かします。そのときは、省いたことだけを表示して終わります。
if (-not $Online) {
    Write-Output '省略 Test-RealTeams（実際の取得元と Teams につなぐので、手で -Online を付けて動かす）'
    return
}
# テストで共通に使う道具を読み込みます。「同じはず」を確かめ、違えばエラーとして止める Assert-CWEqual
# などが入っています。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
# 実際のデータでのテストが、共通に使う道具を読み込みます。ここでは、前に取った記録を写す Copy-TestNvd と
# Copy-TestVex、通信の処理 testReceive を使います。
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# このテスト専用のフォルダーを、新しく作ります。ふだんの収集の記録（records）には触れません。
$root = New-CWTestFolder 'real-teams'
Write-Output ('記録の場所: ' + $root)

function New-TestSettings {
    # 監視する製品を1つだけ書いた設定ファイルを作り、その場所を返します。Name は作るファイルの名前、
    # Product は製品の名前です。
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Product)
    $path = Join-Path $root $Name
    Write-CWNewFile -Path $path -Text (ConvertTo-CWJson ([ordered]@{
                Products = @([ordered]@{ Name = $Product; Except = @() }); Software = @()
                ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
            }))
    return $path
}

# 収集の記録を1つ読みます。Teams に何通送れたか、送れなかった理由は何か、などが書いてあります。
# このシステムが残した記録で、テストが確かめる相手です。
function Read-TestRun([Parameter(Mandatory = $true)]$Result) { return (Read-CWJsonFile -Path $Result.Path).Value }

function Get-TestMessages {
    # 判定の記録に保存してある知らせの番号（ID）を、送るはずの順に並べて返します。古い判定から順に見て、
    # 1つの判定の中では、書いてある順に並べます。Data は、記録のフォルダーです。
    # このシステムの送信の部品は使わず、テストが自分で並べます。下の Get-TestReceipts と
    # 比べるための、正しい答えです。
    param([Parameter(Mandatory = $true)][string]$Data)
    $ids = [Collections.Generic.List[string]]::new()
    foreach ($entry in (Get-ChildItem -LiteralPath (Join-Path $Data 'judgements') -Filter '*.json' -File | Sort-Object Name)) {
        foreach ($message in (Get-CWItems (Read-CWJsonFile -Path $entry.FullName).Value['Messages'])) { $ids.Add([string]$message['Id']) }
    }
    return , $ids.ToArray()
}

function Get-TestReceipts {
    # 受け取られた知らせの番号（ID）を、送った順に並べて返します。受理記録（Teams が受け取ったことを書いた
    # ファイル。teams フォルダーにある）から読みます。このシステムが残した記録で、テストが確かめる相手です。
    # 書きかけで読めない受理記録は、とばします。
    param([Parameter(Mandatory = $true)][string]$Data)
    $ids = [Collections.Generic.List[string]]::new()
    $folder = Join-Path $Data 'teams'
    if ([IO.Directory]::Exists($folder)) {
        foreach ($entry in (Get-ChildItem -LiteralPath $folder -Filter '*.json' -File | Sort-Object Name)) {
            $read = Read-CWJsonFile -Path $entry.FullName
            if ($read.Ok) { $ids.Add([string]$read.Value['Message']) }
        }
    }
    return , $ids.ToArray()
}

function Assert-NoUrl {
    # 記録のフォルダー（Data）のすべてのファイルを調べ、Words の言葉が、1つも入っていないことを確かめます。
    # Words には、送り先の URL の一部を渡します。大文字と小文字は、区別せずに探します。見つかれば、
    # Message の文を出して、エラーとして止めます。
    param([Parameter(Mandatory = $true)][string]$Data, [Parameter(Mandatory = $true)][string[]]$Words, [Parameter(Mandatory = $true)][string]$Message)
    foreach ($entry in (Get-ChildItem -LiteralPath $Data -File -Recurse)) {
        $text = [IO.File]::ReadAllText($entry.FullName)
        foreach ($word in $Words) { Assert-CWTrue ($text.IndexOf($word, [StringComparison]::OrdinalIgnoreCase) -lt 0) ($Message + ' ファイル: ' + $entry.Name) }
    }
}

# まず、URL の保存と、元に戻すことを確かめます。使うのは、つながらない送り先の URL（deadUrl）です。「.invalid」
# で終わる名前は、インターネットの決まり（RFC 2606）で、試すときなどのために取ってあり、
# 本物のサーバーには使われません。暗号化には、この PC の Windows に入っている仕組み（DPAPI）を、
# そのまま使います。
# 保存する前は「無い」と答え、保存した後は、元と同じ URL を返すはずです。
$alSettings = New-TestSettings -Name 'al2023.json' -Product 'Amazon Linux 2023'
$deadSecrets = Join-Path $root 'secrets-dead'
$deadUrl = 'https://critical-watch-test.invalid/workflows/hook?sig=NOTAREALSIGNATURE'
Assert-CWTrue ($null -eq (Read-CWSecret -Folder $deadSecrets -Kind 'TeamsWebhook')) '保存していなければ、秘密は無い。'
$deadId = Save-CWSecret -Folder $deadSecrets -Kind 'TeamsWebhook' -Value $deadUrl
$secret = Read-CWSecret -Folder $deadSecrets -Kind 'TeamsWebhook'
Assert-CWEqual $deadUrl $secret.Value '保存した URL を、同じアカウントで復号できる。'
Assert-CWEqual $deadId $secret.Id '使った秘密のファイルの ID が分かる。'
# 保存したファイルに、URL が、読める文字のままで入っていないことを見ます。
Assert-NoUrl -Data $deadSecrets -Words @('invalid', 'NOTAREALSIGNATURE') -Message '秘密のファイルに、URL が平文で入っていない。'
Write-Output '確かめた: 秘密の保存と復号'

# 次は、(1) つながらない送り先です。Amazon Linux 2023 だけを見張る設定で、最初の収集をします。
# 監視の開始などの知らせができ、収集は、それを送ろうとして失敗するはずです。
# NVD のスコアと、Amazon Linux の VEX（修正版がまだ無い脆弱性の、CVE ごとの文書）は、ほかのテストが実際に取った
# 調査の記録を写して使います（tests\RealCount.ps1）。
$data = Join-Path $root 'data'
Copy-TestNvd $data
Copy-TestVex $data
$first = Invoke-CWCollection -DataDirectory $data -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive
$saved = Get-TestMessages $data
Assert-CWTrue ($saved.Length -gt 0) '実際の取得元から、送るメッセージができた。'
# 送れなかったことが、収集の記録に、正しく書いてあるかを見ます。受け取られたものは 0通、
# 残っているのは全部の知らせ、止まったのは1通目のはずです。どの送り先を使ったかは、URL ではなく、
# 保存したファイルの番号で書いてあるはずです。
$run = Read-TestRun $first
Assert-CWEqual 2 $first.ExitCode '送れなかった収集の終了コードは 2。'
Assert-CWEqual $deadId ((Get-CWItems $run['Secrets']) -join ',') '収集の記録に、使った秘密のファイルの ID がある。'
Assert-CWEqual 0 $run['Teams']['Sent'] '受け取られたメッセージは無い。'
Assert-CWEqual $saved.Length $run['Teams']['Unsent'] 'すべてのメッセージが残っている。'
Assert-CWEqual $saved[0] $run['Teams']['Failure']['Message'] '最初のメッセージで止まった。'
# 1通目を、3回試したはずです。送り先が無いので、応答のコードは無く、理由の文だけが残ります。
$attempts = Get-CWItems $run['Teams']['Failure']['Attempts']
Assert-CWEqual 3 $attempts.Count '1通につき3回試した。'
foreach ($attempt in $attempts) {
    Assert-CWTrue ($null -eq $attempt['Status']) '応答が無いので、応答のコードは無い。'
    Assert-CWTrue ([bool]$attempt['Text']) '失敗の理由が残っている。'
}
Assert-CWEqual 0 (Get-TestReceipts $data).Length '受理記録は無い。'
# もう一度、収集します。この収集も、同じ1通目から送ろうとするはずです。とばして次を送ると、とばした知らせが、
# 届かないまま残るためです。
$second = Invoke-CWCollection -DataDirectory $data -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive
$run = Read-TestRun $second
Assert-CWEqual 2 $second.ExitCode '次の収集も送れず、終了コードは 2。'
Assert-CWEqual $saved[0] $run['Teams']['Failure']['Message'] '次の収集も、いちばん古い未送信のメッセージから送ろうとした。'
# どの記録にも、送り先のサーバーの名前と、署名が無いことを見ます。
Assert-NoUrl -Data $data -Words @('critical-watch-test', 'NOTAREALSIGNATURE') -Message '送れなかったときの記録に、URL とホスト名が無い。'
$reason = [string]$attempts[0]['Text']
Write-Output ('確かめた: (1) つながらない送り先。理由の文: ' + $reason)

# 送り先を保存したフォルダー（SecretDirectory）を渡さなければ、Teams には送らないはずです。
# 送れなかったことにもならないので、終了コードは 0 になります。ほかのテストが収集を動かしたときに、
# 知らないうちに、本物の送り先に送らないようにするための決まりです。
$silent = Invoke-CWCollection -DataDirectory $data -SettingsPath $alSettings -Fetch $script:testReceive
Assert-CWEqual 0 $silent.ExitCode '送らない収集の終了コードは、送信の失敗に影響されない。'
Assert-CWTrue ($null -eq (Read-TestRun $silent)['Teams']) '秘密のフォルダーを渡さなければ、送らない。'

# ここからは、本物の Teams に送ります。この PC に保存してある送り先を読みます。保存していないときと、
# このアカウントでは読めないときは、「確かめていない」と表示して、ここで終わります。
$real = Read-CWSecret -Folder (Get-CWSecretFolder) -Kind 'TeamsWebhook'
if ($null -eq $real -or -not $real.Value) {
    Write-Output '注意: この PC に Teams の Webhook が保存されていないので、(2) から (5)（実際の Teams が受け取ること）は、確かめていない'
    Write-Output ('一部だけ合格 Test-RealTeams（PowerShell ' + $PSVersionTable.PSVersion + '）: 秘密の保存と (1) だけ')
    return
}
# 本物の URL のうち、どの記録にもあってはいけない言葉を、words に集めます。最後に、すべての記録から
# 探すためです。集めるのは、サーバーの名前と、URL を「/」「?」「&」「=」で区切った、16文字以上の部分です。
# 長い部分は、番号か署名です。「workflows」のような短い言葉は、秘密ではないので、集めません。
$uri = [Uri]$real.Value
$words = [Collections.Generic.List[string]]::new()
$words.Add($uri.Host)
foreach ($part in $uri.PathAndQuery.Split([char[]]'/?&=')) { if ($part.Length -ge 16) { $words.Add($part) } }

# 次は、(2) 本物の送り先に替えたときです。初めに、本物の送り先だけを保存したフォルダー（liveSecrets）
# も作っておきます。後の確かめで使います。
$liveSecrets = Join-Path $root 'secrets-live'
[void](Save-CWSecret -Folder $liveSecrets -Kind 'TeamsWebhook' -Value $real.Value)
# つながらない送り先を保存したのと同じフォルダーに、本物の送り先を保存します。いちばん新しいものが有効なので、
# これで送り先が替わります。
# 同じフォルダーにするのは、(1) の知らせを、送るものとして残すためです。このシステムが送るのは、
# そのフォルダーに送り先を初めて保存した時刻より、後の判定の知らせだけです（設計書 5.7）。liveSecrets を渡すと、
# (1) の判定のほうが前になるので、送られません。
[void](Save-CWSecret -Folder $deadSecrets -Kind 'TeamsWebhook' -Value $real.Value)
# 収集を始め、終わるまでの時間も測ります。時間は表示するだけで、合格かどうかには使いません。
$watch = [Diagnostics.Stopwatch]::StartNew()
$third = Invoke-CWCollection -DataDirectory $data -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive
# 送るはずの知らせの並びと、受け取られた知らせの並びが、同じはずです。同じなら、すべてが、
# 古い順に1回ずつ受け取られています。
$saved = Get-TestMessages $data
Assert-CWEqual ($saved -join '|') ((Get-TestReceipts $data) -join '|') 'すべてのメッセージが、古い順に1回ずつ受け取られた。'
Assert-CWEqual 0 $third.ExitCode 'すべて送れた収集の終了コードは 0。'
Write-Output ('確かめた: (2) 本物の送り先に ' + $saved.Length + ' 通。収集の全体で ' + [int]$watch.Elapsed.TotalSeconds + ' 秒')
# もう一度、収集します。受け取られた知らせは、送らないはずです。
$fourth = Invoke-CWCollection -DataDirectory $data -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive
Assert-CWEqual 0 (Read-TestRun $fourth)['Teams']['Sent'] '受け取られたメッセージは、もう一度送らない。'
# 新しい記録のフォルダーと、本物の送り先だけのフォルダーで、最初の収集もします。初めて使い始めるときと、
# 同じ形です。終了コードが 0 なら、できた知らせは、すべて受け取られています。
$other = Join-Path $root 'data-live'
Copy-TestNvd $other
Copy-TestVex $other
$late = Invoke-CWCollection -DataDirectory $other -SettingsPath $alSettings -SecretDirectory $liveSecrets -Echo -Fetch $script:testReceive
Assert-CWEqual 0 $late.ExitCode '別のデータのフォルダーでも、最初の収集のメッセージが受け取られた。'

# 次は、(3) 書きかけの受理記録です。知らせは受け取られたのに、受理記録を書いている途中で止まった、
# という場面を作ります。(2) の記録をすべて別のフォルダーに写し、いちばん新しい受理記録だけを、
# 半分の長さで切ります。
$broken = Join-Path $root 'data-broken'
$receipts = @(Get-ChildItem -LiteralPath (Join-Path $data 'teams') -Filter '*.json' -File | Sort-Object Name)
$newest = $receipts[$receipts.Count - 1]
foreach ($entry in (Get-ChildItem -LiteralPath $data -File -Recurse)) {
    $text = [IO.File]::ReadAllText($entry.FullName)
    if ($entry.FullName -ceq $newest.FullName) { $text = $text.Substring(0, [int]($text.Length / 2)) }
    Write-CWNewFile -Path (Join-Path $broken $entry.FullName.Substring($data.Length + 1)) -Text $text
}
# again は、切った受理記録の知らせの番号です。count は、読める受理記録の数です。もう一度収集すると、
# 読める受理記録の次に、again の知らせが送られるはずです。受け取られたかどうかが分からないものは、
# 漏らさないように、もう一度送る決まりです（設計書 5.7）。
$again = [string](Read-CWJsonFile -Path $newest.FullName).Value['Message']
$count = (Get-TestReceipts $broken).Length
[void](Invoke-CWCollection -DataDirectory $broken -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive)
$after = Get-TestReceipts $broken
Assert-CWEqual $again $after[$count] '書きかけの受理記録のメッセージが、最初に、もう一度送られた。'
# もう一度送られるのは、その1通だけのはずです。その後に、「読めないファイルがある」という、
# 新しい知らせが続きます。
Assert-CWEqual ((Get-TestMessages $broken) -join '|') ($after -join '|') '送り直したのは、そのメッセージだけ。読めないファイルの知らせも、続けて送られた。'
# その次の収集では、もう送るものが無いはずです。
$last = Invoke-CWCollection -DataDirectory $broken -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive
Assert-CWEqual 0 (Read-TestRun $last)['Teams']['Sent'] 'その次の収集では、送り直しが終わっている。'
Write-Output '確かめた: (3) 書きかけの受理記録からの送り直し'

# 次は、(4) 署名が違う URL です。署名は、正しい URL かどうかを、受け取る側が見分けるための文字です。
# 本物の URL の「sig=」の後ろから、次の「&」の前までが署名です。そこを探し、同じ長さの「A」に替えて送ります。
# 例: 「…?sig=x7Kq2&v=1」なら、「x7Kq2」を取り出し、「…?sig=AAAAA&v=1」にする
$found = [regex]::Match($real.Value, '(?<=[?&]sig=)[^&]+')
if ($found.Success) {
    $wrong = $real.Value.Replace($found.Value, ('A' * $found.Value.Length))
    # 送る文は、(1) の収集でできた、最初の知らせと同じです。受け取られず、3回試して、失敗を表す応答のコード（400
    # か、それより大きい番号）が残るはずです。
    $sent = Send-CWTeamsText -Url $wrong -Text ((Read-CWJsonFile -Path $first.Path.Replace('\runs\' + $first.RunId, '\judgements\' + $first.JudgementId)).Value['Messages'][0]['Text'])
    Assert-CWTrue (-not $sent.Ok) '署名の違う URL では、受け取られない。'
    Assert-CWEqual 3 $sent.Attempts.Length '署名の違う URL でも、3回試す。'
    Assert-CWTrue ([int]$sent.Attempts[0]['Status'] -ge 400) 'HTTP の失敗の、応答のコードが記録される。'
    $code = [string]$sent.Attempts[0]['Status']
    $reason = [string]$sent.Attempts[0]['Text']
    Write-Output ('確かめた: (4) 署名の違う URL。応答のコード ' + $code + '、文: ' + $reason)
}
else { Write-Output '注意: URL に署名（sig）が無いので、(4) は確かめていない' }

# 最後は、(5) 上限に近い大きさの知らせです。RHEL 8 だけを見張る設定で、最初の収集をします。RHEL 8 は、
# 今ある重大な脆弱性がいちばん多いので、監視の開始も大きくなります。このシステムは、1通を
# 25,600バイトまでにしています。Teams の上限が、約28 KB だからです（設計書 5.7）。
$rhel = Join-Path $root 'data-rhel'
Copy-TestNvd $rhel
$big = Invoke-CWCollection -DataDirectory $rhel -SettingsPath (New-TestSettings -Name 'rhel8.json' -Product 'RHEL 8') -SecretDirectory $liveSecrets -Echo -Fetch $script:testReceive
# 送る知らせのうち、いちばん大きいもののバイト数を調べます。人が見るために表示するだけで、
# 合格かどうかには使いません。
$size = 0
foreach ($message in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $rhel ('judgements\' + $big.JudgementId + '.json'))).Value['Messages'])) { $size = [Math]::Max($size, [Text.Encoding]::UTF8.GetByteCount([string]$message['Text'])) }
# できた知らせが、すべて受け取られたはずです。
Assert-CWEqual ((Get-TestMessages $rhel) -join '|') ((Get-TestReceipts $rhel) -join '|') 'RHEL 8 の監視の開始が受け取られた。'
Write-Output ('確かめた: (5) いちばん大きいカード ' + $size + ' バイト')

# 最後に、4つの記録のフォルダーの、どのファイルにも、本物の URL の一部が無いことを見ます。
foreach ($folder in @($data, $other, $broken, $rhel)) { Assert-NoUrl -Data $folder -Words $words.ToArray() -Message '本物の URL とホスト名が、どの記録にも無い。' }
# チャネルに出たかどうかは、人が見て確かめます。下に書いた3通は、3つの記録のフォルダーの分です。監視の開始は、
# 大きいと何通かに分かれるので、3通より多いこともあります。
Write-Output ('合格 Test-RealTeams（PowerShell ' + $PSVersionTable.PSVersion + '）: (1) から (5)。チャネルに、監視の開始が3通、読めないファイルの発生が1通、送り直しが1通出ているかを、見て確かめる')
