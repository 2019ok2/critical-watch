# Teams の送り先の URL を、ほかの人が読めない形で保存し、使うときに元に戻す部品です。
# この URL を知っていれば、誰でも、そのチャネルに投稿できます。そこで、この部品では URL を「秘密」と呼び、
# そのままの文字では保存しません。
#
# 守り方は、次の3つです。
# - 読めない文字に変えて保存します。使うのは、Windows に初めから入っている暗号化の仕組み（DPAPI）です。
#   元に戻せるのは、保存したときと同じ PC の、同じ Windows のアカウントだけです。ファイルを写し取られても、
#   ほかの PC やほかのアカウントでは読めません。
# - 収集を動かすアカウントの、自分用のフォルダーに置きます。収集の記録を残すフォルダーとは、別の場所です。
# - 画面、進行ログ、記録、エラーの文には、URL を書きません。収集の記録に書くのは、
#   使った秘密のファイルの番号だけです。
#
# 保存するたびに、新しいファイルを作ります。読めるもののうち、いちばん新しいファイルが有効です。
# 使うのをやめるときも、ファイルを消さずに、「なし」と書いた新しいファイルを作ります。
#
# src/Store.ps1（ファイルの読み書き）と src/Judge.ps1（表の読み方）を使います。
# 「設計書」は docs/design.md です。くわしい決まりは、その 4.7 にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

function Get-CWSecretFolder {
    # 秘密を置くフォルダーの場所を返します。今このプログラムを動かしている、Windows のアカウントの
    # フォルダーの中です。
    # 例: C:\Users\（アカウント名）\AppData\Local\CriticalWatch\secrets
    return Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)) 'CriticalWatch\secrets'
}

function Save-CWSecret {
    # 秘密を、読めない文字に変えて、新しいファイルに保存します。
    #
    # 受け取る値
    #   Folder: 秘密を置くフォルダー
    #   Kind: 秘密の種類。今使っているのは TeamsWebhook（Teams の送り先の URL）だけ
    #   Value: 保存する秘密。渡さなければ、「なし」（使うのをやめる）を保存する
    # 返す値: 保存したファイルの番号（操作ID）。ファイルの名前は、この番号に「.json」を付けたもの
    param([Parameter(Mandatory = $true)][string]$Folder, [Parameter(Mandatory = $true)][string]$Kind, [string]$Value)
    $id = New-CWOperationId -Folder $Folder -Extension '.json'
    $protected = $null
    # 秘密を、読めない文字に変えます。変える命令が返す文字には、PowerShell が余分な情報を付けています。
    # そのままでは JSON に書けないので、[string] を付けて、ただの文字にします。
    if ($Value) { $protected = [string](ConvertFrom-SecureString -SecureString (ConvertTo-SecureString -String $Value -AsPlainText -Force)) }
    # 番号、種類、読めない文字にした秘密を書きます。「なし」のときは、秘密の所が、値なし（$null）になります。
    Write-CWNewFile -Path (Join-Path $Folder ($id + '.json')) -Text (ConvertTo-CWJson ([ordered]@{ Id = $id; Kind = $Kind; Protected = $protected }))
    return $id
}

function Read-CWSecret {
    # 保存してある秘密のうち、いちばん新しいものを読み、元の文字に戻して返します。1つも保存していなければ、
    # 値なし（$null）を返します。
    #
    # 受け取る値
    #   Folder: 秘密を置くフォルダー
    #   Kind: 秘密の種類。例: TeamsWebhook
    # 返す値（表）
    #   Id: 読んだファイルの番号（操作ID）
    #   Value: 元の文字に戻した秘密。「なし」を保存してあるときと、読めなかったときは、値なし（$null）
    #   Problem: 読めなかった理由の文。読めたときは、値なし（$null）
    #   First: 同じ種類の秘密を、最初に保存したファイルの番号。まだ1通も Teams に送っていないときは、
    #     これより後の判定の知らせから送る（設計書 5.7）
    param([Parameter(Mandatory = $true)][string]$Folder, [Parameter(Mandatory = $true)][string]$Kind)
    # ファイルを古い順に読みます。最後に残ったものが、いちばん新しい秘密です。
    $newest = $null
    $first = $null
    foreach ($id in (Get-CWStoredIds -Folder $Folder -Extension '.json' -Pattern $script:CWOperationIdPattern)) {
        # 開けないファイルがあると、どれがいちばん新しいかを決められません。やめたはずの古い送り先に
        # 送らないように、ここで止めて、開けない理由を返します。
        try { $read = Read-CWJsonFile -Path (Join-Path $Folder ($id + '.json')) }
        catch [IO.IOException] { return [ordered]@{ Id = $id; Value = $null; Problem = ('秘密のファイルを開けない（' + $_.Exception.Message + '）'); First = $first } }
        # 書きかけのファイルは、保存が最後まで終わらなかったものなので、とばします。ファイルの名前と中の番号が
        # 違うものと、種類の違うものも、とばします。
        if (-not $read.Ok -or -not (Test-CWKey $read.Value 'Protected') -or [string]$read.Value['Id'] -cne $id -or [string]$read.Value['Kind'] -cne $Kind) { continue }
        $newest = $read.Value
        if ($null -eq $first) { $first = $id }
    }
    if ($null -eq $newest) { return $null }
    $result = [ordered]@{ Id = [string]$newest['Id']; Value = $null; Problem = $null; First = $first }
    # 読めない文字を、元の文字に戻します。別のアカウントや別の PC で保存したものなどは、戻せません。そのときは、
    # 保存し直すように伝える文を返します。
    if ($newest['Protected']) {
        try { $result.Value = [Net.NetworkCredential]::new('', (ConvertTo-SecureString -String ([string]$newest['Protected']))).Password }
        catch { $result.Problem = 'このアカウントでは復号できない。収集を動かすアカウントで、保存し直す（' + $_.Exception.Message.Trim() + '）' }
    }
    return $result
}
