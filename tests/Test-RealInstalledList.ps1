#Requires -Version 5.1
# サーバーに入っているパッケージの一覧の、実際のデータでのテスト（docs/design.md 7.4、11章の
# 「実際の取得元でのテスト」）。運用中のサーバーは使えないので、Red Hat と AWS が公開しているコンテナー
# （UBI 8 と Amazon Linux 2023）を、WSL の使い捨てのフォルダーに広げ、その中の本物の rpm で、設計書に
# 書いてあるコマンドを、そのまま動かす。確かめるのは、コマンドと、一覧への変換だけ。コンテナーの
# 中身は、サーバーに入っているものの代わりにはならない。
# 公開元の名前と件数は、実際の取得元から、収集のコードで新しく取った記録を使う。
#   (1) パッケージの数と名前が、dnf で別に数えたものと同じ。どのパッケージも、抜けない。
#   (2) 公開元の名前の「入っている」「入っていない」「決められない」が、dnf の数えた名前から、
#       テストが自分で分けたものと同じ。モジュールは、dnf のモジュールの一覧と同じ。
#   (3) 件数が、判定のコードを通さずに数えた値と、監視の開始の知らせの内訳の、両方と同じ。
#   (4) 2台分を合わせると、片方だけに入っているものも「入っている」になり、そのサーバーの名前が出る。
#   (5) httpd を消した後の一覧では、「入っていない」に移る。
#   (6) 切れたファイル、最後の行の無いファイル、OS の決まらないファイルが1つでもあるとき、ファイルや
#       調査の記録が無いときは、一覧を作らず、終了コード 2 で終わり、ファイルの名前か理由を出す。
# WSL と、その中の curl が要る。WSL には何も入れず、使ったフォルダーは消す。
#   動かし方: tests\Test-RealInstalledList.ps1 -Online
param([switch]$Online)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealInstalledList（実際の取得元と、公開コンテナーの置き場につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
$entry = Join-Path $script:CWRepositoryRoot 'New-InstalledList.ps1'
Assert-CWTrue ([IO.File]::Exists($entry)) '一覧を作る入口（New-InstalledList.ps1）がある。'
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# 設計書に書いてあるコマンド。人が写して使うものと、同じものを確かめるため、設計書から取り出す。
$design = Read-CWText -Path (Join-Path $script:CWRepositoryRoot 'docs\design.md')
$found = [regex]::Match($design, '(?s)\n### 7\.4 .*?\n```bash\n(.*?\n)```')
Assert-CWTrue $found.Success '設計書の 7.4 に、サーバーで動かすコマンドがある。'
$command = $found.Groups[1].Value

# 公開コンテナーを取り、加える前（0）、加えた後（1）、消した後（2）の一覧を取るスクリプト。
# 一覧のコマンドは、root でない利用者で動かす。.dnf と .mod は、比べる相手。
$script:linux = @'
#!/bin/bash
# 引数: 結果を置く場所、コマンドのファイル
set -u
OUT=$1; COMMAND=$2
exec > "$OUT/wsl.log" 2>&1
T=$(mktemp -d /var/tmp/cw-rpm.XXXXXX) || exit 1
trap 'rm -rf --one-file-system "$T"' EXIT
ACCEPT='Accept: application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json'
get() { curl -sSfL -A CriticalWatch -m 300 "$@"; }
image() { # 名前、置き場、イメージ、札、認証の見出し
  local list digest layer
  mkdir -p "$T/$1"
  list=$(get -H "$ACCEPT" ${5:+-H "$5"} "$2/v2/$3/manifests/$4" | tr -d ' \n') || return 1
  digest=$(printf '%s' "$list" | grep -o '"digest":"sha256:[0-9a-f]*","platform":{"architecture":"amd64"' | head -1 | cut -d'"' -f4)
  [ -n "$digest" ] || return 1
  for layer in $(get -H "$ACCEPT" ${5:+-H "$5"} "$2/v2/$3/manifests/$digest" | tr -d ' \n' | sed 's/.*"layers"//' | grep -o 'sha256:[0-9a-f]*'); do
    get ${5:+-H "$5"} "$2/v2/$3/blobs/$layer" -o "$T/$1.tgz" || return 1
    [ "sha256:$(sha256sum "$T/$1.tgz" | cut -c1-64)" = "$layer" ] || { echo "$1 の中身が、目録の値と違う"; return 1; }
    tar -xzf "$T/$1.tgz" -C "$T/$1" || return 1
  done
}
steps() { # 名前、加えるパッケージ
  local root="$T/$1"
  cp /etc/resolv.conf "$root/etc/resolv.conf"; cp "$COMMAND" "$root/command.sh"; mkdir -p "$root/lists"
  cat > "$root/steps.sh" <<'INNER'
take() {
  mkdir -m 777 /lists/$1
  chroot --userspec=65534:65534 / /bin/bash -c "cd /lists/$1 && . /command.sh" || return 1
  dnf -q repoquery --installed --qf '%{name}|%{source_name}|%{version}-%{release}' > /lists/$1.dnf || return 1
  dnf -q module list --enabled > /lists/$1.mod || return 1
}
name=$1; shift
take 0 && dnf -y -q install "$@" && take 1 && dnf -y -q remove httpd && take 2 && echo "終わり $name"
INNER
  unshare --mount --pid --fork bash -c "mount -t proc proc '$root/proc'; for x in null zero random urandom; do touch '$root/dev/'\$x; mount --bind /dev/\$x '$root/dev/'\$x; done; chroot '$root' /bin/bash /steps.sh $*" || return 1
  for n in 0 1 2; do
    cp "$root"/lists/$n/*.txt "$OUT/$1-$n.txt" && cp "$root/lists/$n.dnf" "$OUT/$1-$n.dnf" && cp "$root/lists/$n.mod" "$OUT/$1-$n.mod" || return 1
  done
}
rhel() { image rhel https://registry.access.redhat.com ubi8/ubi latest '' && steps rhel httpd python39; }
amazon() {
  local token
  token=$(get https://public.ecr.aws/token/ | sed 's/.*"token":"\([^"]*\)".*/\1/') || return 1
  image amazon https://public.ecr.aws amazonlinux/amazonlinux 2023 "Authorization: Bearer $token" && steps amazon httpd bind-utils
}
rhel & a=$!
amazon & b=$!
wait $a; r=$?
wait $b; s=$?
echo "結果 rhel $r amazon $s"
[ $r = 0 ] && [ $s = 0 ]
'@

function Start-TestWsl {
    # WSL の中で、スクリプトを root で動かす。使い捨てのフォルダーの中に、chroot するため。
    param([Parameter(Mandatory = $true)][string]$Folder)
    Write-CWNewFile -Path (Join-Path $Folder 'command.sh') -Text $command
    Write-CWNewFile -Path (Join-Path $Folder 'linux.sh') -Text $script:linux
    $place = '/mnt/' + $Folder.Substring(0, 1).ToLowerInvariant() + $Folder.Substring(2).Replace('\', '/')
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = 'wsl.exe'
    $info.Arguments = '-u root -- bash "' + $place + '/linux.sh" "' + $place + '" "' + $place + '/command.sh"'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    return [Diagnostics.Process]::Start($info)
}

function ConvertTo-TestWords([string]$Text) {
    # 名前のそろえ方（7.3）を、部品を使わずに書いたもの。
    return [regex]::Replace($Text.ToLowerInvariant(), '[^a-z0-9]+', ' ').Trim()
}

function Read-TestDnf([string]$Path) {
    # dnf が数えたパッケージ。
    $list = [Collections.Generic.List[object]]::new()
    foreach ($line in (Read-CWText -Path $Path).Split("`n")) {
        if (-not $line) { continue }
        $parts = $line.Split('|')
        $list.Add([pscustomobject]@{ Name = $parts[0]; Source = $parts[1]; Version = $parts[2] })
    }
    return , $list.ToArray()
}

function Read-TestModules([string]$Path) {
    # dnf が示す、使っているモジュールの「名前:ストリーム」。
    $list = [Collections.Generic.List[string]]::new()
    foreach ($line in (Read-CWText -Path $Path).Split("`n")) { if ($line -match '^(\S+)\s+(\S+)\s.*\[e\]') { $list.Add($Matches[1] + ':' + $Matches[2]) } }
    return , $list.ToArray()
}

function Read-TestCounts([string]$Source) {
    # 公開元の名前 -> 関係する CVE と、通知の条件に当たる記録。5.1 の決まりを、判定のコードを使わずに書いた。
    $ranks = @{ Low = 1; Moderate = 2; Medium = 2; High = 3; Important = 3; Critical = 4 }
    $latest = @{}
    foreach ($name in @($Source, 'CISAKEV')) {
        $paths = @([IO.Directory]::GetFiles((Join-Path $data ('sites\' + $name)), '*.json'))
        [Array]::Sort($paths, [StringComparer]::Ordinal)
        $latest[$name] = (Read-CWJsonFile -Path $paths[0]).Value['Records']
    }
    if ($Source -ceq 'AmazonLinux2023') {
        # 修正版のまだ無いパッケージ（VEX）の行とスコアを、同じ CVE に合わせる。
        $open = (Read-TestSite $data 'AmazonLinuxVEX')['Records']
        foreach ($key in $open.Keys) {
            $rows = @($open[$key]['Rows'] | Where-Object { $_['Status'] -cne 'NotAffected' })
            if ($rows.Count -eq 0) { continue }
            if ($latest[$Source].ContainsKey($key)) { $rows = @($latest[$Source][$key]['Rows']) + $rows }
            $latest[$Source][$key] = @{ Rows = $rows; Ratings = @(); Scores = $open[$key]['Scores']; Description = ''; Open = $true }
        }
    }
    $counts = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($key in $latest[$Source].Keys) {
        $record = $latest[$Source][$key]
        $general = 0
        foreach ($rating in $record['Ratings']) { $general = [Math]::Max($general, $ranks[[string]$rating['Level']]) }
        $rank = 0
        $items = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($row in $record['Rows']) {
            if ($row['Status'] -ceq 'NotAffected') { continue }
            [void]$items.Add([string]$row['Item'])
            if ($row.ContainsKey('Level') -and $row['Level']) { $rank = [Math]::Max($rank, $ranks[[string]$row['Level']]) } else { $rank = [Math]::Max($rank, $general) }
        }
        # いちばん高いスコア。Amazon Linux 2023 では、NVD のスコアは、勧告と、修正版のまだ無い CVE に加える（5.1）。
        $keys = @([string]$key)
        if ($Source -ceq 'AmazonLinux2023' -and -not $record.ContainsKey('Open')) { $keys = @(); if ($key -like 'ALAS*') { $keys = @([regex]::Matches([string]$record['Description'], 'CVE-\d{4}-\d{4,}') | ForEach-Object { $_.Value }) } }
        $top = Get-TestTop $record['Scores'] $keys
        $exploited = $latest['CISAKEV'].ContainsKey($key) -and [bool]$latest['CISAKEV'][$key]['KevAdded']
        # 評価が Important 以上か、スコアが 7.0 以上（評価に関係なく）か、KEV。
        $problem = $rank -ge 3 -or $top -ge 7 -or $exploited
        foreach ($item in $items) {
            if (-not $counts.ContainsKey($item)) { $counts[$item] = @{ Cves = [Collections.Generic.HashSet[string]]::new(); Problems = [Collections.Generic.HashSet[string]]::new() } }
            if ($key -like 'CVE-*') { [void]$counts[$item].Cves.Add($key) }
            if ($problem) { [void]$counts[$item].Problems.Add($key) }
        }
    }
    return $counts
}

function Copy-TestList([string]$Folder, [Collections.IDictionary]$Names) {
    # サーバーの一覧のフォルダーを作る。Names は、置く名前 -> 取った一覧の名前。
    foreach ($name in $Names.Keys) { Write-CWNewFile -Path (Join-Path $Folder ($name + '.txt')) -Text (Read-CWText -Path (Join-Path $root ('wsl\' + $Names[$name] + '.txt'))) }
}

function Read-TestCsv([string]$Folder, [string]$Pattern) {
    $paths = @([IO.Directory]::GetFiles($Folder, $Pattern))
    Assert-CWEqual 1 $paths.Count ('一覧のファイルが1つある: ' + $Pattern)
    return , @(ConvertFrom-Csv -InputObject (Read-CWText -Path $paths[0]))
}

function Assert-TestSame([string[]]$Expected, [string[]]$Actual, [string]$Message) {
    # 2つの一覧が、順を問わず同じ。違うものを、知らせる。
    $left = [Collections.Generic.HashSet[string]]::new([string[]]@($Expected), [StringComparer]::Ordinal)
    $right = [Collections.Generic.HashSet[string]]::new([string[]]@($Actual), [StringComparer]::Ordinal)
    $missing = @($left | Where-Object { -not $right.Contains($_) } | Select-Object -First 10)
    $extra = @($right | Where-Object { -not $left.Contains($_) } | Select-Object -First 10)
    Assert-CWTrue ($missing.Count -eq 0 -and $extra.Count -eq 0) ($Message + ' 足りないもの: ' + ($missing -join '、') + '。余分なもの: ' + ($extra -join '、'))
}

function Test-TestLists {
    # 1つの OS の2つの CSV を、dnf の数えたものと、テストが自分で数えた件数に合わせる。
    param([string]$Label, [string]$Folder, [string]$System, [Collections.Generic.Dictionary[string, object]]$Counts, [object[]]$Packages, [string[]]$Modules)
    $installed = Read-TestCsv $Folder ($System + '_導入済みパッケージ_*.csv')
    $others = Read-TestCsv $Folder ($System + '_入っていない名前_*.csv')
    # (1) パッケージ。
    Assert-TestSame @($Packages | ForEach-Object { $_.Name + ' ' + $_.Version }) @($installed | ForEach-Object { $_.'パッケージ' + ' ' + $_.'版' }) ($Label + ' (1) パッケージと版が、dnf の数えたものと同じ。')
    # (2) 名前。
    $own = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($package in $Packages) { [void]$own.Add((ConvertTo-TestWords $package.Name)); [void]$own.Add((ConvertTo-TestWords $package.Source)) }
    foreach ($module in $Modules) { [void]$own.Add((ConvertTo-TestWords $module)) }
    $in = [Collections.Generic.List[string]]::new()
    $unsure = [Collections.Generic.List[string]]::new()
    $out = [Collections.Generic.List[string]]::new()
    foreach ($item in $Counts.Keys) {
        $words = ConvertTo-TestWords $item
        if ($own.Contains($words)) { $in.Add($item); continue }
        $longer = $false
        foreach ($name in $own) { if ($name.StartsWith($words + ' ', [StringComparison]::Ordinal)) { $longer = $true; break } }
        if ($longer -or $item.Contains('/') -or $item.EndsWith('-container') -or $item.EndsWith(':flatpak')) { $unsure.Add($item) } else { $out.Add($item) }
    }
    $none = '（公開元の記録に無い）'
    $shown = @($installed | ForEach-Object { $_.'公開元の名前' } | Where-Object { $_ -cne $none } | ForEach-Object { $_ -split '、' })
    Assert-TestSame $in.ToArray() $shown ($Label + ' (2) 「入っている」公開元の名前。')
    Assert-TestSame $unsure.ToArray() @($others | Where-Object { $_.'区分' -ceq '決められない' } | ForEach-Object { $_.'名前' }) ($Label + ' (2) 「決められない」名前。')
    Assert-TestSame $out.ToArray() @($others | Where-Object { $_.'区分' -ceq '入っていない' } | ForEach-Object { $_.'名前' }) ($Label + ' (2) 「入っていない」名前。')
    # (3) 件数。
    foreach ($row in $others) {
        $count = $Counts[$row.'名前']
        Assert-CWEqual ([string]$count.Cves.Count + ' と ' + $count.Problems.Count) ($row.'関係する CVE' + ' と ' + $row.'通知の条件に当たる件数') ($Label + ' (3) ' + $row.'名前' + ' の件数。')
    }
    foreach ($row in $installed) {
        $cves = [Collections.Generic.HashSet[string]]::new()
        $problems = [Collections.Generic.HashSet[string]]::new()
        if ($row.'公開元の名前' -cne $none) { foreach ($name in ($row.'公開元の名前' -split '、')) { $cves.UnionWith([Collections.Generic.IEnumerable[string]]$Counts[$name].Cves); $problems.UnionWith([Collections.Generic.IEnumerable[string]]$Counts[$name].Problems) } }
        Assert-CWEqual ([string]$cves.Count + ' と ' + $problems.Count) ($row.'関係する CVE' + ' と ' + $row.'通知の条件に当たる件数') ($Label + ' (3) ' + $row.'パッケージ' + ' の件数。')
    }
    Write-Output ('確かめた: ' + $Label + 'の (1) から (3): パッケージ ' + $installed.Count + ' 個、入っている名前 ' + $in.Count + '、入っていない ' + $out.Count + '、決められない ' + $unsure.Count)
}

$root = New-CWTestFolder 'real-installed'
$data = Join-Path $root 'data'
$wslFolder = Join-Path $root 'wsl'
$wslLog = Join-Path $wslFolder 'wsl.log'
Write-Output ('公開コンテナーで一覧を取りながら、実際の取得元から収集する（記録の場所: ' + $root + '）')
$wsl = Start-TestWsl -Folder $wslFolder
$settingsPath = Join-Path $root 'settings.json'
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @([ordered]@{ Name = 'RHEL 8'; Except = @() }, [ordered]@{ Name = 'Amazon Linux 2023'; Except = @() }); Software = @()
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
# NVD のスコアと、Amazon Linux の VEX は、実際に取った調査の記録を使う（tests\RealCount.ps1）。
Copy-TestNvd $data
Copy-TestVex $data
Read-TestNvd $data
$result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $script:testReceive -Echo
Assert-CWEqual 0 $result.ExitCode '実際の取得元からの収集が、成功した。'
Assert-CWTrue ($wsl.WaitForExit(600000)) '公開コンテナーでの一覧の取得が、10分で終わる。'
Assert-CWEqual 0 $wsl.ExitCode ('公開コンテナーで、設計書のコマンドが動いた。ログ: ' + $wslLog)
Write-Output ('確かめた: 公開コンテナーで、設計書のコマンドを、root でない利用者で動かした。' + (Read-CWText -Path $wslLog).Trim().Split("`n")[-1])

# 一覧を作る。1回目は、加える前と加えた後の2台分の RHEL 8 と、加えた後の Amazon Linux 2023。
# 2回目は、httpd を消した後。3回目は、1台だけ。別のプロセスで、同時に動かす。
$runs = [ordered]@{
    first  = [ordered]@{ 'rhel-old' = 'rhel-0'; 'rhel-web' = 'rhel-1'; 'amazon-web' = 'amazon-1' }
    second = [ordered]@{ 'rhel-web' = 'rhel-2'; 'amazon-web' = 'amazon-2' }
    single = [ordered]@{ 'amazon-web' = 'amazon-1' }
}
$processes = [ordered]@{}
$watch = [Diagnostics.Stopwatch]::StartNew()
foreach ($name in $runs.Keys) {
    Copy-TestList (Join-Path $root ('lists-' + $name)) $runs[$name]
    $processes[$name] = Start-CWHelperProcess -Script $entry -Parameters ([ordered]@{ ListDirectory = (Join-Path $root ('lists-' + $name)); DataDirectory = $data; OutputDirectory = (Join-Path $root ('out-' + $name)) })
}
foreach ($name in $processes.Keys) {
    $processes[$name].WaitForExit()
    Assert-CWEqual 0 $processes[$name].ExitCode ('一覧を作る入口が、成功した: ' + $name)
}
Write-Output ('一覧を作るのにかかった時間（3つを同時に動かして）: ' + [int]$watch.Elapsed.TotalSeconds + ' 秒')

$rhelCounts = Read-TestCounts 'RedHat'
$amazonCounts = Read-TestCounts 'AmazonLinux2023'
$first = Join-Path $root 'out-first'
$second = Join-Path $root 'out-second'
$modules = Read-TestModules (Join-Path $wslFolder 'rhel-1.mod')
Assert-CWTrue ($modules -ccontains 'httpd:2.4' -and $modules -ccontains 'python39:3.9') '(2) 加えた後の RHEL 8 で、dnf がモジュールを示す（確かめが、意味を持つ）。'
$both = (Read-TestDnf (Join-Path $wslFolder 'rhel-0.dnf')) + (Read-TestDnf (Join-Path $wslFolder 'rhel-1.dnf'))
Test-TestLists -Label 'RHEL 8 の2台分' -Folder $first -System 'RHEL8' -Counts $rhelCounts -Packages $both -Modules $modules
Test-TestLists -Label 'Amazon Linux 2023' -Folder $first -System 'AmazonLinux2023' -Counts $amazonCounts -Packages (Read-TestDnf (Join-Path $wslFolder 'amazon-1.dnf')) -Modules @()
# dnf のモジュールの一覧は、httpd を消した後も httpd:2.4 を「使う」と示すので、消した後は、残した方だけを渡す。
Test-TestLists -Label 'httpd を消した後の RHEL 8' -Folder $second -System 'RHEL8' -Counts $rhelCounts -Packages (Read-TestDnf (Join-Path $wslFolder 'rhel-2.dnf')) -Modules @('python39:3.9')
Test-TestLists -Label 'httpd を消した後の Amazon Linux 2023' -Folder $second -System 'AmazonLinux2023' -Counts $amazonCounts -Packages (Read-TestDnf (Join-Path $wslFolder 'amazon-2.dnf')) -Modules @()

# (3) 監視の開始の知らせの内訳（名前ごとの件数の、多い順の10個）とも同じ。内訳は、その製品だけで見て、
# 通知の条件に当たるものを数える（7.4）。
$start = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value['Start']
$checked = 0
foreach ($part in $start['Breakdown']) {
    $counts = $rhelCounts
    if ($part['Product'] -cne 'RHEL 8') { $counts = $amazonCounts }
    foreach ($item in $part['Names']) {
        $name = [string]$item['Name']
        Assert-CWEqual $item['Count'] $counts[$name].Problems.Count ('(3) 監視の開始の内訳の件数と同じ: ' + $name)
        $checked++
    }
}
Assert-CWEqual 20 $checked '(3) 2つの製品の内訳を、10個ずつ比べた。'

# (4) 片方だけに入っているもの。(5) 消したもの。
$rows = @(Read-TestCsv $first 'RHEL8_導入済みパッケージ_*.csv' | ForEach-Object { $_ } | Where-Object { $_.'パッケージ' -ceq 'httpd' })
Assert-CWEqual 1 $rows.Count '(4) 片方だけに入っている httpd が、2台分の一覧にある。'
Assert-CWEqual 'rhel-web' $rows[0].'入っているサーバー' '(4) httpd の入っているサーバーは、片方だけ。'
$rows = @(Read-TestCsv $first 'RHEL8_導入済みパッケージ_*.csv' | ForEach-Object { $_ } | Where-Object { $_.'パッケージ' -ceq 'openssl-libs' })
Assert-CWEqual 'rhel-old、rhel-web' $rows[0].'入っているサーバー' '(4) 両方に入っているものは、両方のサーバーの名前が出る。'
Assert-CWEqual 'openssl' $rows[0].'公開元の名前' '(4) openssl-libs の公開元の名前は、openssl。'
foreach ($pair in @(@('RHEL8', 'httpd:2.4'), @('AmazonLinux2023', 'httpd'))) {
    $before = @(Read-TestCsv $first ($pair[0] + '_入っていない名前_*.csv') | ForEach-Object { $_ } | Where-Object { $_.'名前' -ceq $pair[1] })
    $after = @(Read-TestCsv $second ($pair[0] + '_入っていない名前_*.csv') | ForEach-Object { $_ } | Where-Object { $_.'名前' -ceq $pair[1] })
    Assert-CWEqual 0 $before.Count ('(5) 入っている間は、「入っていない」に出ない: ' + $pair[1])
    Assert-CWEqual 1 $after.Count ('(5) 消した後は、「入っていない」に出る: ' + $pair[1])
}
$single = Join-Path $root 'out-single'
Assert-CWEqual 2 @([IO.Directory]::GetFiles($single)).Count '(4) 1台だけのときは、その OS の2つの一覧だけを作る。'
foreach ($pattern in @('AmazonLinux2023_導入済みパッケージ_*.csv', 'AmazonLinux2023_入っていない名前_*.csv')) {
    $texts = @(foreach ($place in @($first, $single)) { Read-CWText -Path ([IO.Directory]::GetFiles($place, $pattern)[0]) })
    Assert-CWEqual $texts[0] $texts[1] ('(4) 1台だけで作っても、ほかの OS と一緒に作ったときと同じ: ' + $pattern)
}
Write-Output '確かめた: (4) 2台分を合わせた一覧と、1台だけの一覧、(5) 消した後の一覧'

# (6) 使えないファイル。本物の一覧から、最後の行を除く、途中で切る、OS を示すパッケージの行を除く。
$script:refused = 0
function Assert-Refused([string]$Text, [string]$Records, [string]$Wanted, [string]$Label) {
    $script:refused++
    $folder = Join-Path $root ('lists-refused-' + $script:refused)
    [void][IO.Directory]::CreateDirectory($folder)
    if ($Text) {
        Copy-TestList $folder ([ordered]@{ 'amazon-web' = 'amazon-1' })
        Write-CWNewFile -Path (Join-Path $folder 'rhel-web.txt') -Text $Text
    }
    $target = Join-Path $root ('out-refused-' + $script:refused)
    $said = (& $entry -ListDirectory $folder -DataDirectory $Records -OutputDirectory $target 6>&1 | Out-String)
    Assert-CWEqual 2 $LASTEXITCODE ('(6) 終了コードは 2: ' + $Label)
    Assert-CWTrue (-not [IO.Directory]::Exists($target)) ('(6) 一覧を、1つも作らない: ' + $Label)
    Assert-CWTrue ($said.Contains($Wanted)) ('(6) 理由に「' + $Wanted + '」がある: ' + $Label + '。実際: ' + $said)
    Write-Output ('断った文（' + $Label + '）: ' + $said.Trim())
}
$good = Read-CWText -Path (Join-Path $wslFolder 'rhel-1.txt')
$lines = $good.TrimEnd("`n").Split("`n")
$noEnd = ($lines[0..($lines.Length - 2)] -join "`n") + "`n"
$noSystem = (@($lines | Where-Object { $_ -notlike 'redhat-release*' }) -join "`n") + "`n"
Assert-Refused $noEnd $data 'rhel-web.txt' '最後の行が無い'
Assert-Refused $good.Substring(0, [int]($good.Length / 2)) $data 'rhel-web.txt' '途中で切れている'
Assert-Refused $good.Replace("`t", ' ') $data 'rhel-web.txt' 'タブが空白に変わっている'
Assert-Refused $noSystem $data 'rhel-web.txt' 'OS を示すパッケージが無い'
Assert-Refused '' $data '.txt' 'ファイルが1つも無い'
Assert-Refused $good (Join-Path $root 'no-data') 'Collect-CriticalWatch.ps1' '調査の記録が無い'
Write-Output '確かめた: (6) 使えないファイルがあるときと、記録が無いとき'

Write-Output ('合格 Test-RealInstalledList（PowerShell ' + $PSVersionTable.PSVersion + '）')
