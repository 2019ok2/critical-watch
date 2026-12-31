# Teams への送信（docs/design.md 5.7、8章の手順7）。送るのは、判定の記録に保存したメッセージだけ。
# 古い順に送り、1通が3回とも送れなければ、その回の送信をやめる。そのため、未送信なのは、いちばん
# 新しい、読める受理記録（teams\<操作ID>.json）のメッセージより後の、すべて。
# 送り方は、前の版が本番の Webhook に受け取られていたのと同じ Invoke-WebRequest。2xx の応答を、受け取られた
# とする。プロキシと TLS の設定は、通信の部品（src/Http.ps1）が、プロセスの全体に行う。
# Webhook の URL は、それを知っていれば誰でも投稿できるので、ログ、記録、エラーの文に書かない。
# src/Store.ps1、Judge.ps1（辞書と一覧の読み方）、Messages.ps1（文を切る）、Investigate.ps1（進行
# ログと時刻）、Collect.ps1（判定の記録として認める形）が要る。

# 送り直す前に待つ秒数と、1回の応答を待つ秒数（5.7）。
$script:CWTeamsWaitSeconds = @(5, 10)
$script:CWTeamsTimeoutSeconds = 30
# 続けて送るときに空ける秒数。Workflows のカードの投稿は、300秒に25回まで（5.7）。
$script:CWTeamsGapSeconds = 13
# 失敗の文を記録する長さ（5.8 のエラーの文と同じ）。
$script:CWTeamsErrorLength = 200
# URL のパスと値のうち、この長さ以上のものは、番号か署名とみなす（workflows などの語は、これより短い）。
$script:CWTeamsSecretLength = 16
$script:CWReceiptFields = @('Id', 'Message', 'Judgement', 'Remaining')

function ConvertTo-CWTeamsUri {
    # Webhook の URL として使えるもの（HTTPS の、完全な URL）。違えば、例外を投げる。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Url)
    $uri = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -cne 'https') { throw 'Teams の Webhook の URL は、https:// で始まる、完全な URL で入力してください。' }
    return $uri
}

function Hide-CWTeamsUrl {
    # Text から、URL と、その一部（ホスト名、パス、署名）を除いた文。応答の文に、パスの一部
    # （ワークフローの番号）だけが書いてあることもあるので、長い部分は、1つずつ除く。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text, [Parameter(Mandatory = $true)][Uri]$Uri)
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($part in @($Uri.OriginalString, $Uri.AbsoluteUri, $Uri.PathAndQuery, $Uri.Query, $Uri.AbsolutePath, $Uri.Host)) { $parts.Add($part) }
    foreach ($part in $Uri.PathAndQuery.Split([char[]]'/?&=')) { if ($part.Length -ge $script:CWTeamsSecretLength) { $parts.Add($part); $parts.Add([Uri]::UnescapeDataString($part)) } }
    foreach ($part in $parts) {
        if ($part.Length -gt 1) { $Text = [regex]::Replace($Text, [regex]::Escape($part), '［Webhook の URL］', 'IgnoreCase') }
    }
    return $Text
}

function Send-CWTeamsText {
    # 1通（送る JSON の文）を送る。理由を問わず、3回まで試す。
    # 返すもの: @{ Ok; Status = 最後の応答のコード; Attempts = 失敗した試行ごとの @{ At; Status; Text } }。
    # 応答が無かった試行の Status は $null。Wait は、秒数を受け取って待つ。
    param(
        [Parameter(Mandatory = $true)][string]$Url, [Parameter(Mandatory = $true)][string]$Text,
        [scriptblock]$Wait = { param($Seconds) Start-Sleep -Seconds $Seconds }, [scriptblock]$Clock = { [DateTimeOffset]::UtcNow }
    )
    $uri = ConvertTo-CWTeamsUri $Url
    $body = [Text.Encoding]::UTF8.GetBytes($Text)
    $attempts = [Collections.Generic.List[object]]::new()
    for ($try = 0; $try -le $script:CWTeamsWaitSeconds.Length; $try++) {
        if ($try -gt 0) { & $Wait $script:CWTeamsWaitSeconds[$try - 1] }
        $at = Format-CWTimeText (& $Clock)
        $status = $null
        try {
            $response = Invoke-WebRequest -Uri $uri -Method Post -Body $body -ContentType 'application/json; charset=utf-8' -UseBasicParsing -TimeoutSec $script:CWTeamsTimeoutSeconds
            $status = [int]$response.StatusCode
            if ($status -ge 200 -and $status -lt 300) { return [ordered]@{ Ok = $true; Status = $status; Attempts = $attempts.ToArray() } }
            $reason = '受け取られたことを示す応答ではない'
        }
        catch {
            $reason = $_.Exception.Message
            if ($null -ne $_.ErrorDetails -and $_.ErrorDetails.Message) { $reason += ' ' + $_.ErrorDetails.Message }
            if ($_.Exception -is [Net.WebException] -and $null -ne $_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
        }
        $attempts.Add([ordered]@{ At = $at; Status = $status; Text = (Get-CWShortText -Text (Hide-CWTeamsUrl -Text $reason -Uri $uri) -Length $script:CWTeamsErrorLength) })
    }
    return [ordered]@{ Ok = $false; Status = $status; Attempts = $attempts.ToArray() }
}

function Read-CWLatestReceipt {
    # いちばん新しい、読める受理記録。書きかけのものは、受け取られたことを示さないので、飛ばす。
    # 返すもの: @{ Value = 受理記録（無ければ $null）; Unreadable = 飛ばしたファイル }。
    param([Parameter(Mandatory = $true)][string]$DataDirectory)
    $folder = Join-Path $DataDirectory 'teams'
    $ids = Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWOperationIdPattern
    $unreadable = [Collections.Generic.List[string]]::new()
    for ($i = $ids.Length - 1; $i -ge 0; $i--) {
        $read = Read-CWJsonFile -Path (Join-Path $folder ($ids[$i] + '.json'))
        $good = $read.Ok
        if ($good) { foreach ($field in $script:CWReceiptFields) { if (-not (Test-CWKey $read.Value $field)) { $good = $false } } }
        if ($good -and [string]$read.Value['Id'] -ceq $ids[$i]) { return [ordered]@{ Value = $read.Value; Unreadable = $unreadable.ToArray() } }
        $unreadable.Add('teams\' + $ids[$i] + '.json')
    }
    return [ordered]@{ Value = $null; Unreadable = $unreadable.ToArray() }
}

function Get-CWUnsentMessages {
    # 未送信のメッセージを、送る順に。Receipt = いちばん新しい受理記録（無ければ $null）。First =
    # Webhook を最初に保存したファイルの ID。受理記録が無ければ、それより後の判定から送る。
    # 返すもの: @{ Messages = @{ Judgement; Remaining; Id; Kind; Text } の一覧; Stopped = 途中で読む
    # のをやめた理由（無ければ $null）}。
    param([Parameter(Mandatory = $true)][string]$DataDirectory, [AllowNull()]$Receipt, [Parameter(Mandatory = $true)][string]$First)
    $from = $First.Substring(0, 19)
    $after = $null
    if ($null -ne $Receipt) {
        $from = [string]$Receipt['Judgement']
        if ([int]$Receipt['Remaining'] -gt 0) { $after = [string]$Receipt['Message'] }
    }
    $messages = [Collections.Generic.List[object]]::new()
    $folder = Join-Path $DataDirectory 'judgements'
    foreach ($id in (Get-CWStoredIds -Folder $folder -Extension '.json' -Pattern $script:CWRunIdPattern)) {
        $order = [string]::CompareOrdinal($id, $from)
        if ($order -lt 0 -or ($order -eq 0 -and $null -eq $after)) { continue }
        # 開けない記録を飛ばすと、そのメッセージが送られないまま残るので、そこでやめる。
        try { $read = Read-CWJsonFile -Path (Join-Path $folder ($id + '.json')) }
        catch [IO.IOException] { return [ordered]@{ Messages = $messages.ToArray(); Stopped = ('判定の記録 ' + $id + ' を開けない: ' + $_.Exception.Message) } }
        # 書きかけの記録は、確定していない判定なので、飛ばす（4.2）。
        if (-not (Test-CWJudgementRecord -Read $read -Id $id)) { continue }
        $all = Get-CWItems $read.Value['Messages']
        $begin = 0
        if ($order -eq 0) { for ($i = 0; $i -lt $all.Length; $i++) { if ([string]$all[$i]['Id'] -ceq $after) { $begin = $i + 1 } } }
        for ($i = $begin; $i -lt $all.Length; $i++) {
            $messages.Add([ordered]@{ Judgement = $id; Remaining = $all.Length - 1 - $i; Id = [string]$all[$i]['Id']; Kind = [string]$all[$i]['Kind']; Text = [string]$all[$i]['Text'] })
        }
    }
    return [ordered]@{ Messages = $messages.ToArray(); Stopped = $null }
}

function Send-CWUnsentMessages {
    # 未送信のメッセージを、古い順に送る（8章の手順7）。受け取られるたびに、受理記録を作る。
    # Secret = Webhook の秘密（Read-CWSecret の結果）。Receipt = いちばん新しい受理記録。
    # 返すもの: 収集の記録の Teams（7.2）: @{ Sent; Unsent; Failure = 送れなかった理由（無ければ $null）}。
    param([Parameter(Mandatory = $true)]$Context, [Parameter(Mandatory = $true)]$Secret, [AllowNull()]$Receipt)
    $unsent = Get-CWUnsentMessages -DataDirectory $Context.DataDirectory -Receipt $Receipt -First $Secret.First
    $folder = Join-Path $Context.DataDirectory 'teams'
    $sent = 0
    $failure = $null
    foreach ($message in $unsent.Messages) {
        if ($sent -gt 0) { & $Context.Wait $script:CWTeamsGapSeconds }
        $result = Send-CWTeamsText -Url $Secret.Value -Text $message.Text -Wait $Context.Wait -Clock $Context.Clock
        if (-not $result.Ok) {
            $last = $result.Attempts[$result.Attempts.Length - 1]
            $failure = [ordered]@{ Message = $message.Id; Detail = $last.Text; Attempts = $result.Attempts }
            $code = '応答なし'
            if ($null -ne $last.Status) { $code = '応答のコード ' + $last.Status }
            Write-CWProgress $Context ('Teams: 送れなかった（' + $result.Attempts.Length + ' 回試した。' + $code + '）: ' + $message.Id + '。' + $last.Text)
            break
        }
        $id = New-CWOperationId -Folder $folder -Extension '.json' -NowUtc (& $Context.Clock)
        Write-CWNewFile -Path (Join-Path $folder ($id + '.json')) -Text (ConvertTo-CWJson ([ordered]@{
                    Id = $id; Message = $message.Id; Kind = $message.Kind; Judgement = $message.Judgement; Remaining = $message.Remaining
                    Secret = $Secret.Id; Accepted = (Format-CWTimeText (& $Context.Clock)); Status = $result.Status; Attempts = $result.Attempts
                }))
        $sent++
        Write-CWProgress $Context ('Teams: 受け取られた: ' + $message.Id)
    }
    if ($null -eq $failure -and $null -ne $unsent.Stopped) {
        $failure = [ordered]@{ Message = $null; Detail = $unsent.Stopped; Attempts = @() }
        Write-CWProgress $Context ('Teams: ' + $unsent.Stopped + '。それより後のメッセージは、次の収集で送る')
    }
    $left = $unsent.Messages.Length - $sent
    if ($null -ne $failure) { Write-CWProgress $Context ('Teams: 送った ' + $sent + ' 通、残り ' + $left + ' 通。次の収集で、古いものから送る') }
    elseif ($sent -eq 0) { Write-CWProgress $Context 'Teams: 送るメッセージは無い' }
    else { Write-CWProgress $Context ('Teams: 送った ' + $sent + ' 通。残りは無い') }
    return [ordered]@{ Sent = $sent; Unsent = $left; Failure = $failure }
}
