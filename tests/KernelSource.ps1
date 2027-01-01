# kernel のソースのファイルと部品の対応の表（src\KernelParts.txt）を作る部品（docs/design.md 7.4 の「kernel の部品」）。
# kernel のパッケージ（kernel-devel）にある、組み立ての決まり（Makefile と Kbuild）を読む。決まりは読むだけで、make は動かさない。
# tests\Test-RealKernel.ps1 が使う。収集は、できた表だけを使う。

# Makefile と Kbuild が kernel-devel に入っていないフォルダーの、部品の名前。公開のデバッグ情報で確かめた（15章の実験 BO）。
$script:kernelHidden = @{ 'drivers/gpu/drm/nouveau' = 'nouveau'; 'drivers/infiniband/ulp/srp' = 'ib_srp'; 'drivers/scsi/cxgbi/cxgb4i' = 'cxgb4i' }
$script:ordinal = [StringComparer]::Ordinal
$script:makeName = [regex]'\$[({]([\w.-]+)[)}]'
$script:makeAdd = [regex]'\$\((addprefix|addsuffix) ([^,()]*),([^()]*)\)'
$script:makeSort = [regex]'\$\((?:sort|strip) ([^()]*)\)'
$script:makeSwap = [regex]'\$\(patsubst ([^,()%]*)%([^,()%]*),([^,()%]*)%([^,()%]*),([^()]*)\)'
$script:makeSet = [regex]'^((?:[^\s:=+?#$]|\$\([^()]*(?:\([^()]*\)[^()]*)*\)|\$\{[^{}]*\})+)\s*(\+=|::?=|\?=|=)\s*(.*)$'
$script:makeIf = [regex]'^(.+)-(\$[({].*)$'
$script:makeOption = [regex]'^\$[({]CONFIG_(\w+)[)}]$|^\$\(subst y,\$\(CONFIG_(\w+)\),\$\(CONFIG_\w+\)\)$'
$script:makeKind = [regex]'^(.+)-(?:y|m|objs)$'
$script:spaces = [char[]]@(' ', "`t")

function Join-KernelPath([string]$Folder, [string]$Path) {
    # 場所の「..」と「.」をたどって、1つの書き方にする。
    $parts = [Collections.Generic.List[string]]::new()
    foreach ($part in ($Folder + '/' + $Path).Split('/')) {
        if ($part -ceq '' -or $part -ceq '.') { continue }
        if ($part -ceq '..' -and $parts.Count -gt 0 -and $parts[$parts.Count - 1] -cne '..') { $parts.RemoveAt($parts.Count - 1) } else { $parts.Add($part) }
    }
    return [string]::Join('/', $parts)
}

function Expand-KernelText([string]$Text, $Vars) {
    # 変数と、名前を並べ替えるだけの関数を、値に置き換える。分からない変数は、そのまま残す。
    for ($round = 0; $round -lt 12 -and $Text.Contains('$'); $round++) {
        $next = $script:makeAdd.Replace($Text, { param($m) [string]::Join(' ', [string[]]@(foreach ($word in $m.Groups[3].Value.Split($script:spaces, [StringSplitOptions]::RemoveEmptyEntries)) { if ($m.Groups[1].Value -ceq 'addprefix') { $m.Groups[2].Value.Trim() + $word } else { $word + $m.Groups[2].Value.Trim() } })) })
        $next = $script:makeSort.Replace($next, '$1')
        $next = $script:makeSwap.Replace($next, { param($m)
                $head = $m.Groups[1].Value; $tail = $m.Groups[2].Value
                [string]::Join(' ', [string[]]@(foreach ($word in $m.Groups[5].Value.Split($script:spaces, [StringSplitOptions]::RemoveEmptyEntries)) { if ($word.StartsWith($head, [StringComparison]::Ordinal) -and $word.EndsWith($tail, [StringComparison]::Ordinal)) { $m.Groups[3].Value + $word.Substring($head.Length, $word.Length - $head.Length - $tail.Length) + $m.Groups[4].Value } else { $word } })) })
        $next = $script:makeName.Replace($next, { param($m) $value = $null; if ($Vars.TryGetValue($m.Groups[1].Value, [ref]$value)) { $value } else { $m.Value } })
        if ($next -ceq $Text) { break }
        $Text = $next
    }
    return $Text
}

function Read-KernelMakefile($Texts, [string]$Folder, [string]$Path) {
    # 1つの Makefile。返すもの: Objects = 「obj-」の行の（条件、名前、部品の名前。名前と同じなら空）、Parts = 組の名前 -> 中身のファイル。
    # 条件の空は、いつも組み立てるか、読めないもの。
    $objects = [Collections.Generic.List[object]]::new()
    $parts = [Collections.Generic.Dictionary[string, object]]::new($script:ordinal)
    $vars = [Collections.Generic.Dictionary[string, string]]::new($script:ordinal)
    foreach ($pair in @(@('BITS', '64'), @('SRCARCH', 'x86'), @('src', $Folder), @('obj', $Folder), @('srctree', ''), @('objtree', ''))) { $vars[$pair[0]] = $pair[1] }
    $lines = [Collections.Generic.List[string]]::new($Texts[$Path].Replace("\`n", ' ').Split("`n"))
    $reads = 0
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        $place = $line.IndexOf('#')
        if ($place -ge 0) { $line = $line -replace '(^|\s)#.*$', '' }
        $line = $line.Trim()
        if (-not $line) { continue }
        if ($line -cmatch '^[-s]?include\s+(.*)$') {
            # ほかの Makefile を読み込む行: その中身を、この場所に置く（amdgpu、kvm など）。
            $reads++
            $more = [Collections.Generic.List[string]]::new()
            foreach ($word in (Expand-KernelText $Matches[1] $vars).Split($script:spaces, [StringSplitOptions]::RemoveEmptyEntries)) { $name = Join-KernelPath '' $word; if ($Texts.ContainsKey($name)) { $more.AddRange($Texts[$name].Replace("\`n", ' ').Split("`n")) } }
            if ($reads -lt 400) { $lines.InsertRange($i + 1, $more) }
            continue
        }
        if (-not $line.Contains('=')) { continue }
        $match = $script:makeSet.Match($line)
        if (-not $match.Success) { continue }
        $left = $match.Groups[1].Value
        $condition = ''
        $key = ''
        $names = @($left)
        $if = $script:makeIf.Match($left)
        if ($if.Success) {
            $key = $if.Groups[1].Value
            $option = $script:makeOption.Match($if.Groups[2].Value)
            if ($option.Success) { $condition = $option.Groups[1].Value + $option.Groups[2].Value }
            $names = @(($key + '-y'), ($key + '-m'))
        }
        else { $kind = $script:makeKind.Match($left); if ($kind.Success) { $key = $kind.Groups[1].Value } }
        $value = Expand-KernelText $match.Groups[3].Value $vars
        foreach ($name in $names) { if ($vars.ContainsKey($name) -and $match.Groups[2].Value -cne ':=') { $vars[$name] = $vars[$name] + ' ' + $value } else { $vars[$name] = $value } }
        if (-not $key) { continue }
        $key = Expand-KernelText $key $vars
        foreach ($word in $value.Split($script:spaces, [StringSplitOptions]::RemoveEmptyEntries)) {
            $down = $word.EndsWith('/', [StringComparison]::Ordinal)
            if (-not $down -and -not $word.EndsWith('.o', [StringComparison]::Ordinal)) { continue }
            if ($Folder -and $word.StartsWith($Folder + '/', [StringComparison]::Ordinal)) { $word = $word.Substring($Folder.Length + 1) }
            $word = Join-KernelPath '' $word
            if ($down) { $word += '/' }
            if ($key -ceq 'obj' -or $key -ceq 'lib') { $objects.Add(@($condition, $word, '')) }
            elseif ($key -ceq 'crypto-objs') {
                # Amazon Linux 2023 の kernel 6.18 の、暗号の部品の書き方。obj と同じに組み立てる（scripts/Makefile.build）。
                # いつも組み立てるものは、fips140 という1つの部品に入る。
                $part = ''; if (-not $condition) { $part = 'fips140' }
                $objects.Add(@($condition, $word, $part))
            }
            else { if (-not $parts.ContainsKey($key)) { $parts[$key] = [Collections.Generic.List[string]]::new() }; $parts[$key].Add($word) }
        }
    }
    return @{ Objects = $objects; Parts = $parts }
}

function Get-KernelPlace([string]$Folder) {
    # この場所の、条件の無いファイルが、組み立てられる条件。上の場所の条件を引き継ぐ。分からなければ空（本体に入り得る）。
    if ($script:places.ContainsKey($Folder)) { return , $script:places[$Folder] }
    $script:places[$Folder] = @('')
    $found = [Collections.Generic.SortedSet[string]]::new($script:ordinal)
    if ($script:into.ContainsKey($Folder)) { foreach ($entry in $script:into[$Folder]) { if ($entry[0]) { [void]$found.Add($entry[0]) } else { foreach ($one in (Get-KernelPlace $entry[1])) { [void]$found.Add($one) } } } }
    if ($found.Count -gt 0) { $script:places[$Folder] = [string[]]@($found) }
    return , $script:places[$Folder]
}

function Get-KernelFiles([string]$Root) {
    # Root は、kernel-devel を広げたフォルダーの、Makefile のある所。返すもの: @{ Files = ソースのファイル（拡張子なし）->
    # 「設定の名前:部品の名前」の集まり（本体に入り得るものは「-」。フォルダーの中身が分からなければ、ファイルの名前は「*」）;
    # Missing = 組み立ての決まりが入っていないフォルダー }。
    $skip = @('tools', 'scripts', 'samples', 'Documentation', 'usr', 'include')
    $Root = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    $texts = [Collections.Generic.Dictionary[string, string]]::new($script:ordinal)
    foreach ($path in [IO.Directory]::EnumerateFiles($Root, '*', [IO.SearchOption]::AllDirectories)) {
        $name = [IO.Path]::GetFileName($path)
        if ($name -cne 'Kbuild' -and $name -cne 'Makefile' -and -not $name.StartsWith('Makefile.', [StringComparison]::Ordinal)) { continue }
        $place = $path.Substring($Root.Length + 1).Replace('\', '/')
        if ($place.Contains('/') -and ($skip -ccontains $place.Substring(0, $place.IndexOf('/')) -or ($place.StartsWith('arch/', [StringComparison]::Ordinal) -and $place.IndexOf('/') -ne $place.LastIndexOf('/') -and -not $place.StartsWith('arch/x86/', [StringComparison]::Ordinal)))) { continue }
        $texts[$place] = [IO.File]::ReadAllText($path).Replace("`r", '')
    }
    $main = [Collections.Generic.SortedDictionary[string, string]]::new($script:ordinal)
    foreach ($place in $texts.Keys) {
        $cut = $place.LastIndexOf('/'); $name = $place.Substring($cut + 1)
        if ($name -cne 'Kbuild' -and $name -cne 'Makefile') { continue }
        $folder = ''; if ($cut -ge 0) { $folder = $place.Substring(0, $cut) }
        # Kbuild があれば、そちらが先（kernel の組み立ての決まり）。
        if (-not $main.ContainsKey($folder) -or $name -ceq 'Kbuild') { $main[$folder] = $place }
    }
    $made = [ordered]@{}
    $script:into = [Collections.Generic.Dictionary[string, object]]::new($script:ordinal)
    $script:places = [Collections.Generic.Dictionary[string, object]]::new($script:ordinal)
    foreach ($folder in $main.Keys) {
        $read = Read-KernelMakefile $texts $folder $main[$folder]
        $made['/' + $folder] = $read
        foreach ($entry in $read.Objects) {
            if (-not $entry[1].EndsWith('/', [StringComparison]::Ordinal)) { continue }
            $down = Join-KernelPath $folder $entry[1]
            if (-not $script:into.ContainsKey($down)) { $script:into[$down] = [Collections.Generic.List[object]]::new() }
            $script:into[$down].Add(@($entry[0], $folder))
        }
    }
    $table = [Collections.Generic.Dictionary[string, object]]::new($script:ordinal)
    $missing = [Collections.Generic.SortedSet[string]]::new($script:ordinal)
    foreach ($down in $script:into.Keys) {
        if ($main.ContainsKey($down) -or $down.Contains('$')) { continue }
        if (-not $script:kernelHidden.ContainsKey($down)) { [void]$missing.Add($down); continue }
        $table[$down + '/*'] = [Collections.Generic.SortedSet[string]]::new($script:ordinal)
        foreach ($condition in (Get-KernelPlace $down)) { if ($condition) { [void]$table[$down + '/*'].Add($condition + ':' + $script:kernelHidden[$down]) } else { [void]$table[$down + '/*'].Add('-') } }
    }
    foreach ($key in $made.Keys) {
        $folder = $key.Substring(1)
        $parts = $made[$key].Parts
        foreach ($entry in $made[$key].Objects) {
            if (-not $entry[1].EndsWith('.o', [StringComparison]::Ordinal)) { continue }
            $name = $entry[1].Substring($entry[1].LastIndexOf('/') + 1); $name = $name.Substring(0, $name.Length - 2).Replace('-', '_')
            if ($entry[2]) { $name = $entry[2] }
            $conditions = @($entry[0]); if (-not $entry[0]) { $conditions = Get-KernelPlace $folder }
            # 組の中身をたどる。組の名前と同じ名前のソースは無い。あれば、自分自身を中身に書いている。
            $seen = [Collections.Generic.HashSet[string]]::new($script:ordinal)
            $todo = [Collections.Generic.Stack[string]]::new(); $todo.Push($entry[1])
            while ($todo.Count -gt 0) {
                $word = $todo.Pop(); $part = $word.Substring(0, $word.Length - 2)
                if (-not $seen.Add($part)) { continue }
                $inside = $null
                if ($parts.TryGetValue($part, [ref]$inside)) { foreach ($one in $inside) { if ($one.EndsWith('.o', [StringComparison]::Ordinal)) { $todo.Push($one) } }; if (-not $inside.Contains($word)) { continue } }
                # make の関数で作る名前は、読めない。表に無いファイルは、決められないもの（知らせる）になる。
                if ($part.Contains('$') -or $name.Contains('$')) { continue }
                $file = Join-KernelPath $folder $part
                if (-not $table.ContainsKey($file)) { $table[$file] = [Collections.Generic.SortedSet[string]]::new($script:ordinal) }
                foreach ($condition in $conditions) { if ($condition) { [void]$table[$file].Add($condition + ':' + $name) } else { [void]$table[$file].Add('-') } }
            }
        }
    }
    return @{ Files = $table; Missing = [string[]]@($missing) }
}

function Format-KernelTable($Series) {
    # 表の文。Series は、系列の番号 -> 読んだ kernel の一覧（@{ Version; Files }）。同じ系列の、いくつもの版は、合わせる。
    # フォルダーの行の下に、「 系列の番号 設定の名前:部品の名前|… ファイル…」の行（始めに空白）を並べる。系列の番号は、同じ対応の系列の、すべて。
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('# kernel のソースのファイルと、部品の対応（docs/design.md 7.4 の「kernel の部品」）。tests\Test-RealKernel.ps1 が作る。手で直さない。')
    $files = [Collections.Generic.SortedDictionary[string, object]]::new($script:ordinal)
    foreach ($digit in $Series.Keys) {
        $lines.Add('# ' + $digit + ' ' + (@(foreach ($one in $Series[$digit]) { $one.Version }) -join ' '))
        foreach ($one in $Series[$digit]) {
            foreach ($file in $one.Files.Keys) {
                $by = $null
                if (-not $files.TryGetValue($file, [ref]$by)) { $by = [Collections.Generic.SortedDictionary[string, object]]::new($script:ordinal); $files[$file] = $by }
                if (-not $by.ContainsKey($digit)) { $by[$digit] = [Collections.Generic.SortedSet[string]]::new($script:ordinal) }
                $by[$digit].UnionWith($one.Files[$file])
            }
        }
    }
    # フォルダー -> 「系列の番号 対応」-> ファイル。
    $folders = [Collections.Generic.SortedDictionary[string, object]]::new($script:ordinal)
    foreach ($file in $files.Keys) {
        $cut = $file.LastIndexOf('/')
        $folder = $file.Substring(0, $cut)
        if (-not $folders.ContainsKey($folder)) { $folders[$folder] = [Collections.Generic.SortedDictionary[string, object]]::new($script:ordinal) }
        $same = [ordered]@{}
        foreach ($digit in $files[$file].Keys) { $text = [string]::Join('|', $files[$file][$digit]); $same[$text] = [string]$same[$text] + $digit }
        foreach ($text in $same.Keys) {
            $row = $same[$text] + ' ' + $text
            if (-not $folders[$folder].ContainsKey($row)) { $folders[$folder][$row] = [Collections.Generic.List[string]]::new() }
            $folders[$folder][$row].Add($file.Substring($cut + 1))
        }
    }
    foreach ($folder in $folders.Keys) {
        $lines.Add($folder)
        foreach ($row in $folders[$folder].Keys) { $lines.Add(' ' + $row + ' ' + [string]::Join(' ', $folders[$folder][$row])) }
    }
    return ([string]::Join("`n", $lines) + "`n")
}
