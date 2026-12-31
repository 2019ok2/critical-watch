#Requires -Version 5.1
# 実際の Teams でのテスト（docs/design.md 4.7、5.7、11章の「実際の取得元でのテスト」）。
# 実際の取得元（ALAS と CISA KEV。(5) は Red Hat と CISA KEV）から収集のコードで取り、できた
# メッセージを送って、次を確かめる。偽の Teams も、手で作ったメッセージも使わない。
#   (1) 送り先が、実在しないホスト（.invalid）のとき。1通につき3回試して止まり、試行が収集の記録に
#       残り、終了コードが 2 になる。次の収集も、同じメッセージから送ろうとする。URL とホスト名が、
#       どの記録にも無い。
#   (2) 送り先を、本物の Webhook に替えたとき。送れなかったメッセージから、古い順にすべて受け取られ、
#       終了コードが 0 になる。その次の収集では、送るものが無い。
#   (3) いちばん新しい受理記録が書きかけのとき。そのメッセージがもう一度送られ、その次は送られない。
#   (4) 本物の Webhook の URL の、署名を変えたとき。HTTP の失敗として、応答のコードが記録される。
#   (5) RHEL 8 の監視の開始（上限に近い大きさのカード）が、受け取られる。
# (2) から (5) は、Set-CriticalWatchTeams.ps1 で、テスト用のチャネルの Webhook を保存した PC で、
# 保存したアカウントで動かしたときだけ確かめる。保存していなければ、確かめていないと表示する。
# チャネルに出たかどうかは、人が見て確かめる。
#   動かし方: tests\Test-RealTeams.ps1 -Online
param([switch]$Online)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealTeams（実際の取得元と Teams につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')

$root = New-CWTestFolder 'real-teams'
Write-Output ('記録の場所: ' + $root)

function New-TestSettings {
    # 基本の製品を1つだけ書いた設定ファイル。
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Product)
    $path = Join-Path $root $Name
    Write-CWNewFile -Path $path -Text (ConvertTo-CWJson ([ordered]@{
                Products = @([ordered]@{ Name = $Product; Except = @() }); Software = @()
                ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
            }))
    return $path
}

function Read-TestRun([Parameter(Mandatory = $true)]$Result) { return (Read-CWJsonFile -Path $Result.Path).Value }

function Get-TestMessages {
    # データのフォルダーに保存されたメッセージの ID を、送る順（判定の順、その中の並びの順）に。
    param([Parameter(Mandatory = $true)][string]$Data)
    $ids = [Collections.Generic.List[string]]::new()
    foreach ($entry in (Get-ChildItem -LiteralPath (Join-Path $Data 'judgements') -Filter '*.json' -File | Sort-Object Name)) {
        foreach ($message in (Get-CWItems (Read-CWJsonFile -Path $entry.FullName).Value['Messages'])) { $ids.Add([string]$message['Id']) }
    }
    return , $ids.ToArray()
}

function Get-TestReceipts {
    # 受理記録に書かれたメッセージの ID を、送った順に。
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
    # データのフォルダーのどのファイルにも、Words（URL の一部）が無い。
    param([Parameter(Mandatory = $true)][string]$Data, [Parameter(Mandatory = $true)][string[]]$Words, [Parameter(Mandatory = $true)][string]$Message)
    foreach ($entry in (Get-ChildItem -LiteralPath $Data -File -Recurse)) {
        $text = [IO.File]::ReadAllText($entry.FullName)
        foreach ($word in $Words) { Assert-CWTrue ($text.IndexOf($word, [StringComparison]::OrdinalIgnoreCase) -lt 0) ($Message + ' ファイル: ' + $entry.Name) }
    }
}

# 秘密の保存と読み取り。この PC の DPAPI を、そのまま使う。
$alSettings = New-TestSettings -Name 'al2023.json' -Product 'Amazon Linux 2023'
$deadSecrets = Join-Path $root 'secrets-dead'
$deadUrl = 'https://critical-watch-test.invalid/workflows/hook?sig=NOTAREALSIGNATURE'
Assert-CWTrue ($null -eq (Read-CWSecret -Folder $deadSecrets -Kind 'TeamsWebhook')) '保存していなければ、秘密は無い。'
$deadId = Save-CWSecret -Folder $deadSecrets -Kind 'TeamsWebhook' -Value $deadUrl
$secret = Read-CWSecret -Folder $deadSecrets -Kind 'TeamsWebhook'
Assert-CWEqual $deadUrl $secret.Value '保存した URL を、同じアカウントで復号できる。'
Assert-CWEqual $deadId $secret.Id '使った秘密のファイルの ID が分かる。'
Assert-NoUrl -Data $deadSecrets -Words @('invalid', 'NOTAREALSIGNATURE') -Message '秘密のファイルに、URL が平文で入っていない。'
Write-Output '確かめた: 秘密の保存と復号'

# (1) 送り先に、つながらない。
# NVD のスコアと、Amazon Linux の VEX は、実際に取った調査の記録を使う（tests\RealCount.ps1）。
$data = Join-Path $root 'data'
Copy-TestNvd $data
Copy-TestVex $data
$first = Invoke-CWCollection -DataDirectory $data -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive
$saved = Get-TestMessages $data
Assert-CWTrue ($saved.Length -gt 0) '実際の取得元から、送るメッセージができた。'
$run = Read-TestRun $first
Assert-CWEqual 2 $first.ExitCode '送れなかった収集の終了コードは 2。'
Assert-CWEqual $deadId ((Get-CWItems $run['Secrets']) -join ',') '収集の記録に、使った秘密のファイルの ID がある。'
Assert-CWEqual 0 $run['Teams']['Sent'] '受け取られたメッセージは無い。'
Assert-CWEqual $saved.Length $run['Teams']['Unsent'] 'すべてのメッセージが残っている。'
Assert-CWEqual $saved[0] $run['Teams']['Failure']['Message'] '最初のメッセージで止まった。'
$attempts = Get-CWItems $run['Teams']['Failure']['Attempts']
Assert-CWEqual 3 $attempts.Count '1通につき3回試した。'
foreach ($attempt in $attempts) {
    Assert-CWTrue ($null -eq $attempt['Status']) '応答が無いので、応答のコードは無い。'
    Assert-CWTrue ([bool]$attempt['Text']) '失敗の理由が残っている。'
}
Assert-CWEqual 0 (Get-TestReceipts $data).Length '受理記録は無い。'
$second = Invoke-CWCollection -DataDirectory $data -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive
$run = Read-TestRun $second
Assert-CWEqual 2 $second.ExitCode '次の収集も送れず、終了コードは 2。'
Assert-CWEqual $saved[0] $run['Teams']['Failure']['Message'] '次の収集も、いちばん古い未送信のメッセージから送ろうとした。'
Assert-NoUrl -Data $data -Words @('critical-watch-test', 'NOTAREALSIGNATURE') -Message '送れなかったときの記録に、URL とホスト名が無い。'
$reason = [string]$attempts[0]['Text']
Write-Output ('確かめた: (1) つながらない送り先。理由の文: ' + $reason)

# 秘密のフォルダーを渡さなければ、送らない（ほかのテストが、本物の送り先に送らないため）。
$silent = Invoke-CWCollection -DataDirectory $data -SettingsPath $alSettings -Fetch $script:testReceive
Assert-CWEqual 0 $silent.ExitCode '送らない収集の終了コードは、送信の失敗に影響されない。'
Assert-CWTrue ($null -eq (Read-TestRun $silent)['Teams']) '秘密のフォルダーを渡さなければ、送らない。'

$real = Read-CWSecret -Folder (Get-CWSecretFolder) -Kind 'TeamsWebhook'
if ($null -eq $real -or -not $real.Value) {
    Write-Output '注意: この PC に Teams の Webhook が保存されていないので、(2) から (5)（実際の Teams が受け取ること）は、確かめていない'
    Write-Output ('一部だけ合格 Test-RealTeams（PowerShell ' + $PSVersionTable.PSVersion + '）: 秘密の保存と (1) だけ')
    return
}
$uri = [Uri]$real.Value
$words = [Collections.Generic.List[string]]::new()
$words.Add($uri.Host)
foreach ($part in $uri.PathAndQuery.Split([char[]]'/?&=')) { if ($part.Length -ge 16) { $words.Add($part) } }

# (2) 本物の送り先に替える。前の送り先で送れなかったメッセージから、すべて届く。
$liveSecrets = Join-Path $root 'secrets-live'
[void](Save-CWSecret -Folder $liveSecrets -Kind 'TeamsWebhook' -Value $real.Value)
# (1) のメッセージは、最初に保存した秘密より後の判定なので、同じフォルダーに保存し直せば、送る対象に
# 残る（5.7）。別のフォルダーの新しい秘密では、それより前の判定は、送る対象にならない。
[void](Save-CWSecret -Folder $deadSecrets -Kind 'TeamsWebhook' -Value $real.Value)
$watch = [Diagnostics.Stopwatch]::StartNew()
$third = Invoke-CWCollection -DataDirectory $data -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive
$saved = Get-TestMessages $data
Assert-CWEqual ($saved -join '|') ((Get-TestReceipts $data) -join '|') 'すべてのメッセージが、古い順に1回ずつ受け取られた。'
Assert-CWEqual 0 $third.ExitCode 'すべて送れた収集の終了コードは 0。'
Write-Output ('確かめた: (2) 本物の送り先に ' + $saved.Length + ' 通。収集の全体で ' + [int]$watch.Elapsed.TotalSeconds + ' 秒')
$fourth = Invoke-CWCollection -DataDirectory $data -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive
Assert-CWEqual 0 (Read-TestRun $fourth)['Teams']['Sent'] '受け取られたメッセージは、もう一度送らない。'
$other = Join-Path $root 'data-live'
Copy-TestNvd $other
Copy-TestVex $other
$late = Invoke-CWCollection -DataDirectory $other -SettingsPath $alSettings -SecretDirectory $liveSecrets -Echo -Fetch $script:testReceive
Assert-CWEqual 0 $late.ExitCode '別のデータのフォルダーでも、最初の収集のメッセージが受け取られた。'

# (3) いちばん新しい受理記録が、書きかけで残った。
$broken = Join-Path $root 'data-broken'
$receipts = @(Get-ChildItem -LiteralPath (Join-Path $data 'teams') -Filter '*.json' -File | Sort-Object Name)
$newest = $receipts[$receipts.Count - 1]
foreach ($entry in (Get-ChildItem -LiteralPath $data -File -Recurse)) {
    $text = [IO.File]::ReadAllText($entry.FullName)
    if ($entry.FullName -ceq $newest.FullName) { $text = $text.Substring(0, [int]($text.Length / 2)) }
    Write-CWNewFile -Path (Join-Path $broken $entry.FullName.Substring($data.Length + 1)) -Text $text
}
$again = [string](Read-CWJsonFile -Path $newest.FullName).Value['Message']
$count = (Get-TestReceipts $broken).Length
[void](Invoke-CWCollection -DataDirectory $broken -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive)
$after = Get-TestReceipts $broken
Assert-CWEqual $again $after[$count] '書きかけの受理記録のメッセージが、最初に、もう一度送られた。'
Assert-CWEqual ((Get-TestMessages $broken) -join '|') ($after -join '|') '送り直したのは、そのメッセージだけ。読めないファイルの知らせも、続けて送られた。'
$last = Invoke-CWCollection -DataDirectory $broken -SettingsPath $alSettings -SecretDirectory $deadSecrets -Echo -Fetch $script:testReceive
Assert-CWEqual 0 (Read-TestRun $last)['Teams']['Sent'] 'その次の収集では、送り直しが終わっている。'
Write-Output '確かめた: (3) 書きかけの受理記録からの送り直し'

# (4) 署名が違う。
$found = [regex]::Match($real.Value, '(?<=[?&]sig=)[^&]+')
if ($found.Success) {
    $wrong = $real.Value.Replace($found.Value, ('A' * $found.Value.Length))
    $sent = Send-CWTeamsText -Url $wrong -Text ((Read-CWJsonFile -Path $first.Path.Replace('\runs\' + $first.RunId, '\judgements\' + $first.JudgementId)).Value['Messages'][0]['Text'])
    Assert-CWTrue (-not $sent.Ok) '署名の違う URL では、受け取られない。'
    Assert-CWEqual 3 $sent.Attempts.Length '署名の違う URL でも、3回試す。'
    Assert-CWTrue ([int]$sent.Attempts[0]['Status'] -ge 400) 'HTTP の失敗の、応答のコードが記録される。'
    $code = [string]$sent.Attempts[0]['Status']
    $reason = [string]$sent.Attempts[0]['Text']
    Write-Output ('確かめた: (4) 署名の違う URL。応答のコード ' + $code + '、文: ' + $reason)
}
else { Write-Output '注意: URL に署名（sig）が無いので、(4) は確かめていない' }

# (5) 上限に近い大きさのカード。
$rhel = Join-Path $root 'data-rhel'
Copy-TestNvd $rhel
$big = Invoke-CWCollection -DataDirectory $rhel -SettingsPath (New-TestSettings -Name 'rhel8.json' -Product 'RHEL 8') -SecretDirectory $liveSecrets -Echo -Fetch $script:testReceive
$size = 0
foreach ($message in (Get-CWItems (Read-CWJsonFile -Path (Join-Path $rhel ('judgements\' + $big.JudgementId + '.json'))).Value['Messages'])) { $size = [Math]::Max($size, [Text.Encoding]::UTF8.GetByteCount([string]$message['Text'])) }
Assert-CWEqual ((Get-TestMessages $rhel) -join '|') ((Get-TestReceipts $rhel) -join '|') 'RHEL 8 の監視の開始が受け取られた。'
Write-Output ('確かめた: (5) いちばん大きいカード ' + $size + ' バイト')

foreach ($folder in @($data, $other, $broken, $rhel)) { Assert-NoUrl -Data $folder -Words $words.ToArray() -Message '本物の URL とホスト名が、どの記録にも無い。' }
Write-Output ('合格 Test-RealTeams（PowerShell ' + $PSVersionTable.PSVersion + '）: (1) から (5)。チャネルに、監視の開始が3通、読めないファイルの発生が1通、送り直しが1通出ているかを、見て確かめる')
