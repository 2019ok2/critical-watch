#Requires -Version 5.1
# kernel のソースのファイルと、部品の対応の表（src\KernelParts.txt）の、実際のデータでのテスト（docs/design.md 7.4 の「kernel の部品」）。
# 公開の kernel のパッケージを取って、確かめる。サーバーの一覧と合わせた確かめは、tests\Test-RealServers.ps1 の -Part Kernel にある。
#   (1) 表の始めに書いてある版の kernel-devel（組み立ての決まりが入っている）から作り直した表が、今の表と同じ。
#   (2) いちばん新しい kernel のパッケージに入っている部品が、どれも表にある。無ければ、表が古いので、作り直す。
# RHEL 8 の kernel-devel を取るには、契約が要る。同じソースから作られた、CentOS Stream 8 の最後の版と、AlmaLinux 8 のものを使う。
#   動かし方: tests\Test-RealKernel.ps1 -Online
#   表を作り直すとき: tests\Test-RealKernel.ps1 -Online -Write src\KernelParts.txt（今の版に、いちばん新しい版を加えて作る）
# Package と Folder は、このテストが、自分を別のプロセスで動かすときに使う。
param([switch]$Online, [string]$Write, [string]$Package, [string]$Folder)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online -and -not $Package) {
    Write-Output '省略 Test-RealKernel（公開の kernel のパッケージの置き場につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'KernelSource.ps1')

if ($Package) {
    # パッケージを1つ取る。kernel-devel なら、ソースのファイルと部品の対応（files.txt）を、ほかのパッケージなら、部品の名前（parts.txt）を書く。
    # 中身は、Windows の tar.exe で読む。中のスクリプトは、動かさない。
    $path = Join-Path $Folder 'package.rpm'
    # AlmaLinux の置き場は、パッケージも、gzip で圧縮して送る。
    if ($Package -clike 'https://repo.almalinux.org/*') { $bytes = Expand-CWHttpGzip (Invoke-CWHttpGet -Url $Package -KeepGzip -TimeoutSeconds 300)['Bytes'] }
    else { $bytes = (Invoke-CWHttpGet -Url $Package -Packed -TimeoutSeconds 300)['Bytes'] }
    [IO.File]::WriteAllBytes($path, $bytes)
    $tar = Join-Path $env:SystemRoot 'System32\tar.exe'
    if ($Package -clike '*-devel-*') {
        & $tar -xf $path -C $Folder --include '*/Makefile*' --include '*/Kbuild*'
        Assert-CWEqual 0 $LASTEXITCODE ('パッケージを広げられた: ' + $Package)
        $roots = [string[]]@([IO.Directory]::GetDirectories((Join-Path $Folder 'usr\src\kernels')))
        Assert-CWEqual 1 $roots.Length ('kernel のソースの場所が1つ: ' + $Package)
        $read = Get-KernelFiles $roots[0]
        $keys = [string[]]@($read.Files.Keys)
        [Array]::Sort($keys, [StringComparer]::Ordinal)
        $missing = '無い'
        if ($read.Missing.Length -gt 0) { $missing = $read.Missing -join '、' }
        Write-CWNewFile -Path (Join-Path $Folder 'missing.txt') -Text $missing
        Write-CWNewFile -Path (Join-Path $Folder 'files.txt') -Text ([string]::Join("`n", [string[]]@(foreach ($key in $keys) { $key + ' ' + [string]::Join('|', [string[]]@($read.Files[$key])) })))
        return
    }
    $lines = [string[]]@(& $tar -tf $path)
    Assert-CWEqual 0 $LASTEXITCODE ('パッケージの中の名前を読めた: ' + $Package)
    Write-CWNewFile -Path (Join-Path $Folder 'parts.txt') -Text ([string]::Join("`n", [string[]]@(foreach ($line in $lines) { if ($line -cmatch '/kernel/.*?([^/]+)\.ko(\.[a-z0-9]+)?$') { $Matches[1].Replace('-', '_') } })))
    return
}

$root = New-CWTestFolder 'real-kernel'
Write-Output ('記録の場所: ' + $root)
$text = Read-CWText -Path (Join-Path $script:CWRepositoryRoot 'src\KernelParts.txt')
# 系列の番号 -> 表に使った版。
$versions = [ordered]@{}
foreach ($line in $text.Split("`n")) { if ($line -cmatch '^# ([1-9]) (.+)$') { $versions[$Matches[1]] = [string[]]$Matches[2].Split(' ') } }

# 公開の置き場にある、kernel のパッケージ。名前と版 -> URL。
$found = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
$alma = 'https://repo.almalinux.org/almalinux/8/BaseOS/x86_64/os/Packages/'
foreach ($match in [regex]::Matches((Invoke-CWHttpGet -Url $alma)['Text'], '"(kernel-(?:devel|core|modules|modules-extra)-4[^"]*)\.x86_64\.rpm"')) { $found[$match.Groups[1].Value] = $alma + $match.Groups[1].Value + '.x86_64.rpm' }
foreach ($version in $versions['1']) { $name = 'kernel-devel-' + $version; if (-not $found.ContainsKey($name)) { $found[$name] = 'https://vault.centos.org/8-stream/BaseOS/x86_64/os/Packages/' + $name + '.x86_64.rpm' } }
$amazon = (Invoke-CWHttpGet -Url 'https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list')['Text'].Trim().Split("`n")[0].TrimEnd('/') + '/'
$place = [regex]::Match((Invoke-CWHttpGet -Url ($amazon + 'repodata/repomd.xml'))['Text'], '<data type="primary">[\s\S]*?<location href="([^"]+)"').Groups[1].Value
$list = [Text.Encoding]::UTF8.GetString((Expand-CWHttpGzip (Invoke-CWHttpGet -Url ($amazon + $place) -Packed -TimeoutSeconds 300)['Bytes']))
foreach ($match in [regex]::Matches($list, '<location href="([^"]*/(kernel(?:6\.\d+)?(?:-devel|-modules-extra)?-6\.[^"/]*)\.x86_64\.rpm)"')) { $found[$match.Groups[2].Value] = $amazon + $match.Groups[1].Value }
$list = $null

# 系列ごとに、パッケージの名前の始めと、いちばん新しい版。
$heads = [ordered]@{ '1' = 'kernel'; '2' = 'kernel'; '3' = 'kernel6.12'; '4' = 'kernel6.18' }
$starts = @{ '1' = '4.18.'; '2' = '6.1.'; '3' = '6.12.'; '4' = '6.18.' }
$jobs = [ordered]@{}
foreach ($digit in $heads.Keys) {
    $head = $heads[$digit] + '-devel-'
    $last = ''
    foreach ($name in $found.Keys) {
        if (-not $name.StartsWith($head + $starts[$digit], [StringComparison]::Ordinal)) { continue }
        $version = $name.Substring($head.Length)
        if (-not $last -or (Compare-CWRpmVersion $version $last) -gt 0) { $last = $version }
    }
    Assert-CWTrue ([bool]$last) ('公開の置き場に、kernel がある: ' + $head)
    if ($Write -and $versions[$digit] -cnotcontains $last) { $versions[$digit] = [string[]]@($versions[$digit] + $last) }
    foreach ($version in $versions[$digit]) {
        # 6.12 の初めのころのものは、名前が kernel-devel。
        $name = $head + $version
        if (-not $found.ContainsKey($name)) { $name = 'kernel-devel-' + $version }
        Assert-CWTrue $found.ContainsKey($name) ('表に使った版のパッケージが、公開の置き場にある: ' + $name)
        $jobs[$name] = @{ Digit = $digit; Version = $version }
    }
    foreach ($kind in @('', '-core', '-modules', '-modules-extra')) { $name = $heads[$digit] + $kind + '-' + $last; if ($found.ContainsKey($name)) { $jobs[$name] = @{ Digit = $digit; Version = $last } } }
}

# 1つずつ、別のプロセスで、8つまで同時に動かす。1つに 30秒から40秒かかる。
$watch = [Diagnostics.Stopwatch]::StartNew()
foreach ($name in $jobs.Keys) {
    while (@($jobs.Values | Where-Object { $_.ContainsKey('Process') -and -not $_.Process.HasExited }).Count -ge 8) { Start-Sleep -Milliseconds 200 }
    $jobs[$name].Folder = Join-Path $root $name
    [void][IO.Directory]::CreateDirectory($jobs[$name].Folder)
    $jobs[$name].Process = Start-CWHelperProcess -Script $PSCommandPath -Parameters ([ordered]@{ Package = $found[$name]; Folder = $jobs[$name].Folder })
}
foreach ($name in $jobs.Keys) { $jobs[$name].Process.WaitForExit(); Assert-CWEqual 0 $jobs[$name].Process.ExitCode ('パッケージを読めた: ' + $name) }
Write-Output ('パッケージ ' + $jobs.Count + ' 個を読むのにかかった時間: ' + [int]$watch.Elapsed.TotalSeconds + ' 秒')

# (1) 表を作り直す。
$series = [ordered]@{}
foreach ($digit in $heads.Keys) { $series[$digit] = [Collections.Generic.List[object]]::new() }
foreach ($name in $jobs.Keys) {
    if (-not $name.Contains('-devel-')) { continue }
    $files = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($line in (Read-CWText -Path (Join-Path $jobs[$name].Folder 'files.txt')).Split("`n")) { $cut = $line.IndexOf(' '); $files[$line.Substring(0, $cut)] = $line.Substring($cut + 1).Split('|') }
    $series[$jobs[$name].Digit].Add(@{ Version = $jobs[$name].Version; Files = $files })
    $missing = Read-CWText -Path (Join-Path $jobs[$name].Folder 'missing.txt')
    Write-Output ('  ' + $name + ': ソースのファイル ' + $files.Count + ' 件。組み立ての決まりが入っていない所: ' + $missing)
}
$made = Format-KernelTable $series
if ($Write) {
    [IO.File]::WriteAllText($Write, $made)
    Write-Output ('表を書いた: ' + $Write + '（' + $made.Split("`n").Length + ' 行）。前と同じか: ' + ($made -ceq $text))
    return
}
if ($made -cne $text) {
    $new = [Collections.Generic.HashSet[string]]::new($made.Split("`n"), [StringComparer]::Ordinal)
    $old = [Collections.Generic.HashSet[string]]::new($text.Split("`n"), [StringComparer]::Ordinal)
    foreach ($line in @(@($old | Where-Object { -not $new.Contains($_) } | Select-Object -First 5) + @($new | Where-Object { -not $old.Contains($_) } | Select-Object -First 5))) { Write-Output ('  違う行: ' + $line) }
}
Assert-CWTrue ($made -ceq $text) '(1) 作り直した表が、今の表と同じ。'
$used = 0
foreach ($digit in $versions.Keys) { $used += $versions[$digit].Length }
Write-Output ('確かめた: (1) 公開の kernel-devel ' + $used + ' 個から作り直した表が、今の表と同じ（' + $text.Split("`n").Length + ' 行）')

# (2) いちばん新しい kernel の部品。
$known = (Read-CWKernelTable).Parts
foreach ($digit in $heads.Keys) {
    $parts = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
    $from = [Collections.Generic.List[string]]::new()
    foreach ($name in $jobs.Keys) { if ($jobs[$name].Digit -ceq $digit -and -not $name.Contains('-devel-')) { $from.Add($name); $parts.UnionWith([string[]](Read-CWText -Path (Join-Path $jobs[$name].Folder 'parts.txt')).Split([char[]]"`n", [StringSplitOptions]::RemoveEmptyEntries)) } }
    Assert-CWTrue ($parts.Count -gt 500) ('(2) 部品を読めた: ' + ($from -join '、') + ' の ' + $parts.Count + ' 個')
    $unknown = [string[]]@($parts | Where-Object { -not $known[$digit].Contains($_) })
    Assert-CWEqual 0 $unknown.Length ('(2) 表に無い部品がある。表を作り直す（-Write）: ' + ($from -join '、') + ' の ' + ($unknown -join '、'))
    Write-Output ('確かめた: (2) ' + ($from -join '、') + ' の部品 ' + $parts.Count + ' 個は、どれも表にある')
}
Write-Output ('合格 Test-RealKernel（PowerShell ' + $PSVersionTable.PSVersion + '）')
