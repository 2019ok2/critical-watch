#Requires -Version 5.1
# kernel の部品の対応の表（src\KernelParts.txt）が正しいかを、公開されている本物の kernel のパッケージで
# 確かめるテストです。
#
# この表には、kernel（OS の中心のプログラム）のソースのファイルが、どの部品に入るかが書いてあります。判定は、
# この表を使って、サーバーで動くことの無い部品だけの脆弱性を見分け、1件ずつは知らせません
# （src\KernelParts.ps1）。表が間違っていると、動いている部品の脆弱性まで外して、見逃すおそれがあります。
#
# 確かめること
# (1) 表の始めに書いてある版の kernel-devel を取って、表を作り直します。それが、今の表と1文字も違わないことを
#     確かめます。kernel-devel は、kernel の組み立ての決まりが入っているパッケージです。
# (2) いちばん新しい kernel のパッケージに入っている部品が、どれも表にあることを確かめます。無い部品があれば、
#     失敗にします。表が古いので、人が作り直します（下の -Write）。表が古い間も、見逃しにはなりませんが、
#     知らせなくてよいものまで届くことがあります。配布元が組み立ての決まりの書き方を変えて、読み落としたときも、
#     ここで分かります（実験 BO）。
#
# RHEL 8 の kernel-devel を取るには、Red Hat との契約が要ります。そこで、同じソースから作られた、
# CentOS Stream 8 の最後の版と、AlmaLinux 8 のものを使います。
# サーバーの一覧と合わせた確かめは、tests\Test-RealServers.ps1 の -Part Kernel にあります。
#
# 動かし方: powershell.exe -NoProfile -File tests\Test-RealKernel.ps1 -Online
# 2分から3分かかります。表を作り直すときは、後ろに -Write src\KernelParts.txt を付けます。今の表に使った版に、
# いちばん新しい版を加えて作ります。
# Package と Folder は、このテストが、パッケージを1つずつ読むために、自分を別のプログラムとして動かすときに
# 使います。人が付けることはありません。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.4 の「kernel の部品」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param([switch]$Online, [string]$Write, [string]$Package, [string]$Folder)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# -Online を付けたときだけ、実際の取得元につなぎます。付けなければ、何も確かめずに終わります。
# Package があるのは、このテストが自分を動かしたときなので、先へ進みます。
if (-not $Online -and -not $Package) {
    Write-Output '省略 Test-RealKernel（公開の kernel のパッケージの置き場につなぐので、手で -Online を付けて動かす）'
    return
}
# テストで共通に使う道具を読み込みます。答えが正しいかを見て、違えばエラーとして止める Assert-CWEqual
# などが入っています。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
# 組み立ての決まりを読んで、対応の表を作る道具を読み込みます。
. (Join-Path $PSScriptRoot 'KernelSource.ps1')

if ($Package) {
    # Package を渡されたときの仕事です。パッケージを1つ取って中を読み、結果をファイルに書いて終わります。
    # 下の本体が、これをいくつも同時に動かします。
    # - kernel-devel なら、ソースのファイルと部品の対応を files.txt に書きます。
    # - ほかのパッケージなら、入っている部品の名前を parts.txt に書きます。
    # パッケージは、Windows に初めから入っている tar.exe で読みます。中に入っているプログラムは動かしません。
    $path = Join-Path $Folder 'package.rpm'
    # パッケージを受け取ります。AlmaLinux の置き場は、パッケージをさらに gzip で縮めて送ってくるので、
    # 元に戻してから使います。
    if ($Package -clike 'https://repo.almalinux.org/*') { $bytes = Expand-CWHttpGzip (Invoke-CWHttpGet -Url $Package -KeepGzip -TimeoutSeconds 300)['Bytes'] }
    else { $bytes = (Invoke-CWHttpGet -Url $Package -Packed -TimeoutSeconds 300)['Bytes'] }
    [IO.File]::WriteAllBytes($path, $bytes)
    $tar = Join-Path $env:SystemRoot 'System32\tar.exe'
    if ($Package -clike '*-devel-*') {
        # 組み立ての決まりのファイル（Makefile と Kbuild）だけを取り出します。うまく取り出せたことと、
        # kernel のソースの場所が1つだけなことを確かめます。
        & $tar -xf $path -C $Folder --include '*/Makefile*' --include '*/Kbuild*'
        Assert-CWEqual 0 $LASTEXITCODE ('パッケージを広げられた: ' + $Package)
        $roots = [string[]]@([IO.Directory]::GetDirectories((Join-Path $Folder 'usr\src\kernels')))
        Assert-CWEqual 1 $roots.Length ('kernel のソースの場所が1つ: ' + $Package)
        # 組み立ての決まりを読んで、ファイルと部品の対応を集めます。下で、名前の順に書きます。
        $read = Get-KernelFiles $roots[0]
        $keys = [string[]]@($read.Files.Keys)
        [Array]::Sort($keys, [StringComparer]::Ordinal)
        # 組み立ての決まりが入っていなかったフォルダーを、missing.txt に書きます。対応は files.txt に、
        # 1つのファイルを1行で書きます。例: fs/xfs/xfs_log XFS_FS:xfs
        $missing = '無い'
        if ($read.Missing.Length -gt 0) { $missing = $read.Missing -join '、' }
        Write-CWNewFile -Path (Join-Path $Folder 'missing.txt') -Text $missing
        Write-CWNewFile -Path (Join-Path $Folder 'files.txt') -Text ([string]::Join("`n", [string[]]@(foreach ($key in $keys) { $key + ' ' + [string]::Join('|', [string[]]@($read.Files[$key])) })))
        return
    }
    # ほかのパッケージでは、中にあるファイルの名前だけを読みます。「.ko」のファイルが部品です（縮めてあれば
    # 「.ko.xz」など）。「-」は「_」にそろえます。例: …/kernel/fs/xfs/xfs.ko.xz なら xfs
    $lines = [string[]]@(& $tar -tf $path)
    Assert-CWEqual 0 $LASTEXITCODE ('パッケージの中の名前を読めた: ' + $Package)
    Write-CWNewFile -Path (Join-Path $Folder 'parts.txt') -Text ([string]::Join("`n", [string[]]@(foreach ($line in $lines) { if ($line -cmatch '/kernel/.*?([^/]+)\.ko(\.[a-z0-9]+)?$') { $Matches[1].Replace('-', '_') } })))
    return
}

# ここから、テストの本体です。結果を残すフォルダーを作り、今の表を読みます。
$root = New-CWTestFolder 'real-kernel'
Write-Output ('記録の場所: ' + $root)
$text = Read-CWText -Path (Join-Path $script:CWRepositoryRoot 'src\KernelParts.txt')
# 表の始めの行から、系列の番号ごとに、表を作るのに使った kernel の版を取り出します。
# 例: # 2 6.1.10-15.42.amzn2023 6.1.170-208.319.amzn2023 …
$versions = [ordered]@{}
foreach ($line in $text.Split("`n")) { if ($line -cmatch '^# ([1-9]) (.+)$') { $versions[$Matches[1]] = [string[]]$Matches[2].Split(' ') } }

# 公開の置き場にある kernel のパッケージを調べて、名前と版ごとに、受け取る URL を覚えます。
# 初めは、RHEL 8 の代わりに使う AlmaLinux 8 です。置き場のページに並んでいる名前を拾います。
$found = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
$alma = 'https://repo.almalinux.org/almalinux/8/BaseOS/x86_64/os/Packages/'
foreach ($match in [regex]::Matches((Invoke-CWHttpGet -Url $alma)['Text'], '"(kernel-(?:devel|core|modules|modules-extra)-4[^"]*)\.x86_64\.rpm"')) { $found[$match.Groups[1].Value] = $alma + $match.Groups[1].Value + '.x86_64.rpm' }
# 表に使った RHEL 8 の版のうち、AlmaLinux 8 に無いものは、CentOS Stream 8 の置き場から取ります。
foreach ($version in $versions['1']) { $name = 'kernel-devel-' + $version; if (-not $found.ContainsKey($name)) { $found[$name] = 'https://vault.centos.org/8-stream/BaseOS/x86_64/os/Packages/' + $name + '.x86_64.rpm' } }
# Amazon Linux 2023 は、3回に分けて調べます。初めに、置き場の場所を聞きます。次に、置き場の目次（repomd.xml）
# から、パッケージの一覧の場所を読みます。最後に、その一覧から、kernel のパッケージを拾います。一覧は、
# gzip で縮めてあります。
$amazon = (Invoke-CWHttpGet -Url 'https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list')['Text'].Trim().Split("`n")[0].TrimEnd('/') + '/'
$place = [regex]::Match((Invoke-CWHttpGet -Url ($amazon + 'repodata/repomd.xml'))['Text'], '<data type="primary">[\s\S]*?<location href="([^"]+)"').Groups[1].Value
$list = [Text.Encoding]::UTF8.GetString((Expand-CWHttpGzip (Invoke-CWHttpGet -Url ($amazon + $place) -Packed -TimeoutSeconds 300)['Bytes']))
foreach ($match in [regex]::Matches($list, '<location href="([^"]*/(kernel(?:6\.\d+)?(?:-devel|-modules-extra)?-6\.[^"/]*)\.x86_64\.rpm)"')) { $found[$match.Groups[2].Value] = $amazon + $match.Groups[1].Value }
$list = $null

# 系列ごとに、読むパッケージを決めて、$jobs に入れます。$heads は、パッケージの名前の始まりです。
# $starts は、版の始まりです。
$heads = [ordered]@{ '1' = 'kernel'; '2' = 'kernel'; '3' = 'kernel6.12'; '4' = 'kernel6.18' }
$starts = @{ '1' = '4.18.'; '2' = '6.1.'; '3' = '6.12.'; '4' = '6.18.' }
$jobs = [ordered]@{}
foreach ($digit in $heads.Keys) {
    # 公開の置き場にある kernel-devel の中から、いちばん新しい版を探します。
    $head = $heads[$digit] + '-devel-'
    $last = ''
    foreach ($name in $found.Keys) {
        if (-not $name.StartsWith($head + $starts[$digit], [StringComparison]::Ordinal)) { continue }
        $version = $name.Substring($head.Length)
        if (-not $last -or (Compare-CWRpmVersion $version $last) -gt 0) { $last = $version }
    }
    Assert-CWTrue ([bool]$last) ('公開の置き場に、kernel がある: ' + $head)
    # -Write を付けたときは、表を作る版に、いちばん新しい版も加えます。
    if ($Write -and $versions[$digit] -cnotcontains $last) { $versions[$digit] = [string[]]@($versions[$digit] + $last) }
    # 表に使った版の kernel-devel を、読むものに加えます。置き場に無くなっていれば、
    # 確かめられないので、失敗にします。
    foreach ($version in $versions[$digit]) {
        # 6.12 の初めのころのものは、名前に 6.12 が付かず、kernel-devel です。
        $name = $head + $version
        if (-not $found.ContainsKey($name)) { $name = 'kernel-devel-' + $version }
        Assert-CWTrue $found.ContainsKey($name) ('表に使った版のパッケージが、公開の置き場にある: ' + $name)
        $jobs[$name] = @{ Digit = $digit; Version = $version }
    }
    # いちばん新しい版の、部品が入っているパッケージも加えます。部品は、いくつかのパッケージに分かれています。
    # 例: kernel-core、kernel-modules、kernel-modules-extra
    foreach ($kind in @('', '-core', '-modules', '-modules-extra')) { $name = $heads[$digit] + $kind + '-' + $last; if ($found.ContainsKey($name)) { $jobs[$name] = @{ Digit = $digit; Version = $last } } }
}

# パッケージ1つを、別のプログラム1つで読みます。1つに 30秒から40秒かかるので、8つまで同時に動かします。
$watch = [Diagnostics.Stopwatch]::StartNew()
foreach ($name in $jobs.Keys) {
    while (@($jobs.Values | Where-Object { $_.ContainsKey('Process') -and -not $_.Process.HasExited }).Count -ge 8) { Start-Sleep -Milliseconds 200 }
    $jobs[$name].Folder = Join-Path $root $name
    [void][IO.Directory]::CreateDirectory($jobs[$name].Folder)
    $jobs[$name].Process = Start-CWHelperProcess -Script $PSCommandPath -Parameters ([ordered]@{ Package = $found[$name]; Folder = $jobs[$name].Folder })
}
# すべてが終わるのを待ち、どれも成功したことを確かめます。
foreach ($name in $jobs.Keys) { $jobs[$name].Process.WaitForExit(); Assert-CWEqual 0 $jobs[$name].Process.ExitCode ('パッケージを読めた: ' + $name) }
Write-Output ('パッケージ ' + $jobs.Count + ' 個を読むのにかかった時間: ' + [int]$watch.Elapsed.TotalSeconds + ' 秒')

# (1) 表を作り直して、今の表と比べます。初めに、上で書いた files.txt を、系列ごとに集めます。
$series = [ordered]@{}
foreach ($digit in $heads.Keys) { $series[$digit] = [Collections.Generic.List[object]]::new() }
foreach ($name in $jobs.Keys) {
    if (-not $name.Contains('-devel-')) { continue }
    $files = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($line in (Read-CWText -Path (Join-Path $jobs[$name].Folder 'files.txt')).Split("`n")) { $cut = $line.IndexOf(' '); $files[$line.Substring(0, $cut)] = $line.Substring($cut + 1).Split('|') }
    $series[$jobs[$name].Digit].Add(@{ Version = $jobs[$name].Version; Files = $files })
    # 組み立ての決まりが入っていなかったフォルダーも、画面に出します。その中のファイルは表に載らないので、
    # どこが抜けているかを人が見られるようにするためです。
    $missing = Read-CWText -Path (Join-Path $jobs[$name].Folder 'missing.txt')
    Write-Output ('  ' + $name + ': ソースのファイル ' + $files.Count + ' 件。組み立ての決まりが入っていない所: ' + $missing)
}
# 集めた対応から、表の文を作ります。-Write を付けたときは、それをファイルに書き、今の表と同じだったかを画面に
# 出して終わります。
$made = Format-KernelTable $series
if ($Write) {
    [IO.File]::WriteAllText($Write, $made)
    Write-Output ('表を書いた: ' + $Write + '（' + $made.Split("`n").Length + ' 行）。前と同じか: ' + ($made -ceq $text))
    return
}
# 今の表と違えば、違う行を、両方の表から5行までずつ画面に出してから、失敗にします。どこが変わったかを、
# 人が調べられるようにするためです。
if ($made -cne $text) {
    $new = [Collections.Generic.HashSet[string]]::new($made.Split("`n"), [StringComparer]::Ordinal)
    $old = [Collections.Generic.HashSet[string]]::new($text.Split("`n"), [StringComparer]::Ordinal)
    foreach ($line in @(@($old | Where-Object { -not $new.Contains($_) } | Select-Object -First 5) + @($new | Where-Object { -not $old.Contains($_) } | Select-Object -First 5))) { Write-Output ('  違う行: ' + $line) }
}
Assert-CWTrue ($made -ceq $text) '(1) 作り直した表が、今の表と同じ。'
# 確かめた版の数を画面に出します。
$used = 0
foreach ($digit in $versions.Keys) { $used += $versions[$digit].Length }
Write-Output ('確かめた: (1) 公開の kernel-devel ' + $used + ' 個から作り直した表が、今の表と同じ（' + $text.Split("`n").Length + ' 行）')

# (2) いちばん新しい kernel の部品が、どれも表にあるかを、系列ごとに確かめます。
$known = (Read-CWKernelTable).Parts
foreach ($digit in $heads.Keys) {
    # その系列の、部品が入っているパッケージの parts.txt を、1つに合わせます。
    $parts = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    $from = [Collections.Generic.List[string]]::new()
    foreach ($name in $jobs.Keys) { if ($jobs[$name].Digit -ceq $digit -and -not $name.Contains('-devel-')) { $from.Add($name); $parts.UnionWith([string[]](Read-CWText -Path (Join-Path $jobs[$name].Folder 'parts.txt')).Split([char[]]"`n", [StringSplitOptions]::RemoveEmptyEntries)) } }
    # 部品を 500個より多く読めたことも確かめます。ほとんど読めていないのに、「表に無い部品は無かった」
    # と合格にしないためです。
    Assert-CWTrue ($parts.Count -gt 500) ('(2) 部品を読めた: ' + ($from -join '、') + ' の ' + $parts.Count + ' 個')
    $unknown = [string[]]@($parts | Where-Object { -not $known[$digit].Contains($_) })
    Assert-CWEqual 0 $unknown.Length ('(2) 表に無い部品がある。表を作り直す（-Write）: ' + ($from -join '、') + ' の ' + ($unknown -join '、'))
    Write-Output ('確かめた: (2) ' + ($from -join '、') + ' の部品 ' + $parts.Count + ' 個は、どれも表にある')
}
Write-Output ('合格 Test-RealKernel（PowerShell ' + $PSVersionTable.PSVersion + '）')
