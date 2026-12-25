# 秘密の保存と読み取り（docs/design.md 4.7）。秘密は、Windows の DPAPI で保護して、収集タスクの
# アカウントのフォルダーに置く。復号できるのは、同じ PC の、同じ Windows のアカウントだけ。
# 保存のたびに、新しいファイル（<操作ID>.json）を作る。読める、最新のファイルが有効。使うのを
# やめるときも、値の無い新しいファイルを作る。src/Store.ps1 と src/Judge.ps1（辞書の読み方）が要る。

function Get-CWSecretFolder {
    # このアカウントの、秘密のフォルダー。
    return Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)) 'CriticalWatch\secrets'
}

function Save-CWSecret {
    # Kind の秘密を、新しいファイルに保存し、その ID を返す。Value が無ければ、「なし」を保存する。
    param([Parameter(Mandatory = $true)][string]$Folder, [Parameter(Mandatory = $true)][string]$Kind, [string]$Value)
    $id = New-CWOperationId -Folder $Folder -Extension '.json'
    $protected = $null
    # 命令が返す文字列には、PowerShell の付けた情報があり、そのままでは JSON に書けない。
    if ($Value) { $protected = [string](ConvertFrom-SecureString -SecureString (ConvertTo-SecureString -String $Value -AsPlainText -Force)) }
    Write-CWNewFile -Path (Join-Path $Folder ($id + '.json')) -Text (ConvertTo-CWJson ([ordered]@{ Id = $id; Kind = $Kind; Protected = $protected }))
    return $id
}

function Read-CWSecret {
    # Kind の、読める、最新の秘密。1つも保存していなければ $null。書きかけのファイルは、保存が
    # 終わらなかったものなので、飛ばす。
    # 返すもの: @{ Id; Value = 復号した値（「なし」なら $null）; Problem = 読めない理由（無ければ $null）;
    # First = その種類を最初に保存した、ファイルの ID }。
    param([Parameter(Mandatory = $true)][string]$Folder, [Parameter(Mandatory = $true)][string]$Kind)
    $newest = $null
    $first = $null
    foreach ($id in (Get-CWStoredIds -Folder $Folder -Extension '.json' -Pattern $script:CWOperationIdPattern)) {
        # 開けないファイルがあると、どれが最新か分からないので、古い秘密を使わずに知らせる。
        try { $read = Read-CWJsonFile -Path (Join-Path $Folder ($id + '.json')) }
        catch [IO.IOException] { return [ordered]@{ Id = $id; Value = $null; Problem = ('秘密のファイルを開けない（' + $_.Exception.Message + '）'); First = $first } }
        if (-not $read.Ok -or -not (Test-CWKey $read.Value 'Protected') -or [string]$read.Value['Id'] -cne $id -or [string]$read.Value['Kind'] -cne $Kind) { continue }
        $newest = $read.Value
        if ($null -eq $first) { $first = $id }
    }
    if ($null -eq $newest) { return $null }
    $result = [ordered]@{ Id = [string]$newest['Id']; Value = $null; Problem = $null; First = $first }
    if ($newest['Protected']) {
        try { $result.Value = [Net.NetworkCredential]::new('', (ConvertTo-SecureString -String ([string]$newest['Protected']))).Password }
        catch { $result.Problem = 'このアカウントでは復号できない。収集を動かすアカウントで、保存し直す（' + $_.Exception.Message.Trim() + '）' }
    }
    return $result
}
