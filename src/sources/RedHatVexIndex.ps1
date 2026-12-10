# Red Hat の VEX の索引（docs/design.md 7.1）: VEX 文書がある CVE の一覧を読む。
# 取得する URL: https://security.access.redhat.com/data/csaf/v2/vex/index.txt
# 索引に無いことは、その索引に文書が載っていないという事実だけ（4.8）。
# src/Observations.ps1 が要る。

$script:CWRedHatVexIndexUrl = 'https://security.access.redhat.com/data/csaf/v2/vex/index.txt'

function ConvertFrom-CWRedHatVexIndex {
    # 索引: CVE -> 文書の場所（"2026/cve-2026-9082.json"）。1行に1つの文書。この形でない行が
    # あれば、索引が想定した形でないので例外を投げる。
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $documents = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    $number = 0
    foreach ($line in $Text.Split("`n")) {
        $number++
        $path = $line.TrimEnd("`r")
        # 最後の改行の後は、行ではない。
        if ($path.Length -eq 0) { continue }
        if ($path -cnotmatch '^[0-9]{4}/cve-([0-9]{4}-[0-9]{4,})\.json$') { throw ('Red Hat の VEX の索引の ' + $number + ' 行目が、文書の場所の形ではありません: ' + $path) }
        $documents['CVE-' + $Matches[1]] = $path
    }
    if ($documents.Count -eq 0) { throw 'Red Hat の VEX の索引に、文書が1つもありません。' }
    return , $documents
}
