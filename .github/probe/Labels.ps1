# 日本語の言語パックを入れて、README に書いた画面の言葉が、本物の Windows の言葉と同じかを見る。Culture に en を渡すと、言語パックを入れずに、同じ処理を英語の言葉で試す。
param([string]$Culture = 'ja')
$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$watch = [Diagnostics.Stopwatch]::StartNew()
$tag = @{ ja = 'ja-JP'; en = 'en-US' }[$Culture]
if ($Culture -ceq 'ja') {
foreach ($name in 'wuauserv', 'bits', 'UsoSvc') { try { Set-Service -Name $name -StartupType Manual -ErrorAction Stop; Start-Service -Name $name -ErrorAction Stop } catch { Write-Host ($name + ' を始められない: ' + $_.Exception.Message) } }
$job = Start-Job { Install-Language -Language ja-JP -ExcludeFeatures -ErrorAction Stop | Out-String }
while ($job.State -eq 'Running' -and $watch.Elapsed.TotalMinutes -lt 45) {
    $null = Wait-Job $job -Timeout 120
    Write-Host ($watch.Elapsed.TotalMinutes.ToString('0.0') + '分: ' + $job.State)
}
Receive-Job $job -ErrorAction Continue 2>&1 | Out-String | Write-Host
}

function Read-Strings([string]$Path) {
    # .resources.dll の中の、文字の項目だけを、「資源の名前 | 項目の名前 | 文」で返す。文字でない項目は、読まずに飛ばす。
    $library = [Reflection.Assembly]::LoadFile($Path)
    foreach ($name in $library.GetManifestResourceNames()) {
        if ($name -notlike '*.resources') { continue }
        try { $reader = [Resources.ResourceReader]::new($library.GetManifestResourceStream($name)) } catch { Write-Host ('読めない資源 ' + $name + ': ' + $_.Exception.Message); continue }
        $entries = $reader.GetEnumerator()
        while ($entries.MoveNext()) {
            $key = [string]$entries.Key; $type = ''; $data = [byte[]]@()
            try { $reader.GetResourceData($key, [ref]$type, [ref]$data) } catch { continue }
            if ($type -cne 'ResourceTypeCode.String' -and $type -notlike 'System.String*') { continue }
            $text = [IO.BinaryReader]::new([IO.MemoryStream]::new($data), [Text.Encoding]::UTF8).ReadString()
            $name + ' | ' + $key + ' | ' + ($text -replace "`r?`n", '⏎')
        }
    }
}
function Read-Native([string]$Path, [string]$Pattern) {
    # 実行ファイルの言葉のファイル（.mui と .pri）の中の、Unicode の文のうち、Pattern に合うもの。
    $bytes = [IO.File]::ReadAllBytes($Path)
    # .pri は、文を UTF-8 で持つことがあるので、両方で読む。
    $found = @(foreach ($hit in [regex]::Matches([Text.Encoding]::UTF8.GetString($bytes), '[\u0020-\u007E\u3000-\u30FF\u4E00-\u9FFF\uFF00-\uFFEF]{2,160}')) { if ($hit.Value -match $Pattern) { $hit.Value } })
    $found += foreach ($shift in 0, 1) { foreach ($hit in [regex]::Matches([Text.Encoding]::Unicode.GetString($bytes, $shift, $bytes.Length - $shift - (($bytes.Length - $shift) % 2)), '[\u0020-\u007E\u3000-\u30FF\u4E00-\u9FFF\uFF00-\uFFEF]{2,160}')) { if ($hit.Value -match $Pattern) { $hit.Value } } }
    $found | Select-Object -Unique
}

$roots = 'C:\Windows\assembly', 'C:\Windows\Microsoft.NET\assembly'
$satellites = @(Get-ChildItem $roots -Recurse -File -Filter '*.resources.dll' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match ('_' + $Culture + '_|\\' + $Culture + '\\') })
Write-Host '######## タスク スケジューラ'
foreach ($file in @($satellites | Where-Object { $_.Name -match '^(TaskScheduler|MIGUIControls)\.' })) {
    Write-Host ('==== ' + $file.FullName)
    # 画面の部品の名前（Microsoft.Windows.ManagementUI.CombinedControls.ControlTaskGeneral など）は、初めを省いて出す。
    Read-Strings $file.FullName | Where-Object { $_ -notlike '* | >>*' } | ForEach-Object { $_ -replace '^Microsoft\.Windows\.ManagementUI\.CombinedControls\.', '' } | ForEach-Object { if ($_.Length -gt 320) { $_.Substring(0, 320) + '…' } else { $_ } } | Write-Host
}
Write-Host '######## PowerShell の文'
$said = @{ ja = '実行が無効|デジタル署名|存在しません|認識されません|変更しますか|インストールしてください|すべて続行|はい\(|実行ポリシー'; en = 'is disabled on this system|digitally signed|does not exist|is not recognized|change the execution policy|Install the latest' }
foreach ($file in @($satellites | Where-Object { $_.Name -match '^(System\.Management\.Automation|Microsoft\.PowerShell\.(ConsoleHost|Security|Commands\.Utility))\.resources' })) {
    Write-Host ('==== ' + $file.FullName)
    Read-Strings $file.FullName | Where-Object { $_ -match $said[$Culture] } | ForEach-Object { Write-Host $_ }
}
Write-Host '######## 番号の文（Windows が番号を言い換えた日本語）'
Add-Type -Namespace Probe -Name Message -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern uint FormatMessageW(uint flags, IntPtr source, uint id, uint language, System.Text.StringBuilder buffer, uint size, IntPtr args); [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr LoadLibraryExW(string file, IntPtr zero, uint flags);'
$language = @{ ja = 0x0411; en = 0x0409 }[$Culture]
foreach ($from in '', 'taskschd.dll', 'schedsvc.dll', 'taskcomp.dll') {
    $module = [IntPtr]::Zero; $flags = [uint32]0x1200
    if ($from) { $module = [Probe.Message]::LoadLibraryExW('C:\Windows\System32\' + $from, [IntPtr]::Zero, 2); $flags = [uint32]0x0A00 }
    foreach ($code in '0', '1', '2', '41301', '41303', '80070002', '8007010B', '8007052E', 'FFFD0000', '80070569') {
        $buffer = [Text.StringBuilder]::new(2000)
        $size = [Probe.Message]::FormatMessageW($flags, $module, [Convert]::ToUInt32($code, 16), $language, $buffer, 2000, [IntPtr]::Zero)
        if ($size -gt 0) { Write-Host ('0x' + $code + ' [' + $from + ']: ' + $buffer.ToString().Trim()) }
    }
}
Write-Host '######## エクスプローラーと ZIP'
foreach ($path in ('C:\Windows\System32\' + $tag + '\zipfldr.dll.mui'), ('C:\Windows\System32\' + $tag + '\ExplorerFrame.dll.mui'), ('C:\Windows\System32\' + $tag + '\shell32.dll.mui')) {
    if (-not [IO.File]::Exists($path)) { Write-Host ('無い: ' + $path); continue }
    Write-Host ('==== ' + $path)
    Read-Native $path (@{ ja = '展開|アドレス バー|許可する|名前の変更'; en = 'Extract|Address bar|Unblock|Rename' }[$Culture]) | Select-Object -First 40 | ForEach-Object { Write-Host ('  ' + $_) }
}
Write-Host '######## Windows の「設定」'
$pages = @(Get-ChildItem C:\Windows\SystemResources, C:\Windows\ImmersiveControlPanel, ('C:\Windows\System32\' + $tag) -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)setting' -and $_.FullName -match ('(?i)' + $tag) })
Write-Host ('見るファイル ' + $pages.Count + ' 個。.pri は ' + @($pages | Where-Object { $_.Extension -eq '.pri' }).Count + ' 個')
foreach ($file in $pages) {
    $hits = @(Read-Native $file.FullName (@{ ja = '応答不可|^通知$|^電源|スリープ|休止|^システム$|アプリやその他の送信者'; en = 'Do not disturb|^Notifications$|^Power|[Ss]leep|^System$|Notifications from apps' }[$Culture]) | Select-Object -First 60)
    if ($hits.Count -eq 0) { continue }
    Write-Host ('==== ' + $file.FullName + ' ' + $file.Length + '（' + $hits.Count + ' 個）')
    $hits | ForEach-Object { Write-Host ('  ' + $_) }
}
Write-Host '######## 終わり'
exit 0
