# 日本語の言語パックを入れて、README に書いた画面の言葉（タスク スケジューラ、エクスプローラー、PowerShell の文）が、本物の Windows の言葉と同じかを見る。
$ErrorActionPreference = 'Continue'
Get-ComputerInfo -Property OsName, OsBuildNumber | Format-List | Out-String | Write-Host
$watch = [Diagnostics.Stopwatch]::StartNew()
# GitHub の機械では、Windows Update のサービスが止めてあり、言語パックを取りに行けない。この使い捨ての機械の中だけで、動かす。
Get-Service wuauserv, bits, UsoSvc, TrustedInstaller -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType -AutoSize | Out-String | Write-Host
foreach ($name in 'wuauserv', 'bits', 'UsoSvc') { try { Set-Service -Name $name -StartupType Manual -ErrorAction Stop; Start-Service -Name $name -ErrorAction Stop } catch { Write-Host ($name + ' を始められない: ' + $_.Exception.Message) } }
Get-Service wuauserv, bits, UsoSvc -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType -AutoSize | Out-String | Write-Host
$job = Start-Job { Install-Language -Language ja-JP -ExcludeFeatures -ErrorAction Stop | Out-String }
while ($job.State -eq 'Running' -and $watch.Elapsed.TotalMinutes -lt 20) {
    $null = Wait-Job $job -Timeout 60
    Write-Host ($watch.Elapsed.TotalMinutes.ToString('0.0') + '分: ' + $job.State + '、System32\ja-JP のファイル ' + @(Get-ChildItem C:\Windows\System32\ja-JP -File -ErrorAction SilentlyContinue).Count + ' 個')
}
Receive-Job $job -ErrorAction Continue 2>&1 | Out-String | Write-Host
Write-Host ('かかった時間 ' + $watch.Elapsed.TotalMinutes.ToString('0.0') + '分')
Write-Host '######## PowerShell の文'
$ja = [Globalization.CultureInfo]::GetCultureInfo('ja-JP')
foreach ($assembly in [AppDomain]::CurrentDomain.GetAssemblies()) {
    if ($assembly.GetName().Name -notmatch '^(Microsoft\.PowerShell\.(ConsoleHost|Security|Commands\.Utility)|System\.Management\.Automation)$') { continue }
    foreach ($name in $assembly.GetManifestResourceNames()) {
        if ($name -notmatch '^(?<base>CommandLineParameterParserStrings|DiscoveryExceptions|ExecutionPolicyCommands|Authenticode|MshSecurityPolicy.*|.*SecurityManager.*|ConsoleHostStrings|ManagedEntranceStrings)\.resources$') { continue }
        $manager = [Resources.ResourceManager]::new($Matches['base'], $assembly)
        try { $set = $manager.GetResourceSet($ja, $true, $false) } catch { $set = $null }
        if ($null -eq $set) { Write-Host ($name + ': 日本語が無い'); continue }
        foreach ($entry in $set) { if ([string]$entry.Value -match '実行が無効|デジタル署名|存在しません|認識されません|変更しますか|インストールしてください|はい\(|実行ポリシー') { Write-Host ('[' + $Matches[0] + '] ' + $name + ' ' + $entry.Key + ': ' + $entry.Value) } }
    }
}
Write-Host '######## 画面の部品のファイル'
$found = @(Get-ChildItem C:\Windows\System32\ja-JP, C:\Windows\SystemResources, C:\Windows\assembly, C:\Windows\Microsoft.NET\assembly -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(taskschd|TaskScheduler|miguiresource|mmc|mmcbase|mmcndmgr|shell32|zipfldr|Notepad|notepad|SystemSettings).*\.(mui|dll)$' -and $_.FullName -match 'ja-JP|_ja_|\\ja\\' })
$found | ForEach-Object { Write-Host ($_.FullName + ' ' + $_.Length) }
$words = @(
    'タスクの作成', '基本タスクの作成', 'セキュリティ オプション', 'ユーザーがログオンしているかどうかにかかわらず実行する', 'ユーザーがログオンしているときのみ実行する', 'パスワードを保存しない', '最上位の特権で実行する'
    'タスクの開始', 'スケジュールに従う', '毎週', '繰り返し間隔', '継続時間', '無期限', 'ログオン時', '特定のユーザー', 'プログラムの開始', 'プログラム/スクリプト', '引数の追加', '開始 (オプション)', '開始'
    'コンピューターを AC 電源で使用している場合のみタスクを開始する', 'スケジュールされた時刻にタスクを開始できなかった場合', 'タスクを停止するまでの時間', 'タスクが既に実行中の場合に適用される規則', '新しいインスタンスを開始しない'
    'タスク スケジューラ ライブラリ', '前回の実行結果', '前回の実行時刻', '実行する', '無効', '有効', '削除', '新規', '全般', 'トリガー', '操作', '条件', '設定', 'バッチ ジョブとしてログオン'
    '許可する', 'すべて展開', 'プロパティ', '名前の変更', 'このファイルは他のコンピューターから', '展開'
)
foreach ($file in $found) {
    $texts = [Collections.Generic.List[string]]::new()
    if ($file.Name -match '\.resources\.dll$') {
        try {
            $library = [Reflection.Assembly]::LoadFile($file.FullName)
            foreach ($name in $library.GetManifestResourceNames()) {
                $stream = $library.GetManifestResourceStream($name)
                try { $reader = [Resources.ResourceReader]::new($stream); foreach ($entry in $reader) { if ($entry.Value -is [string]) { $texts.Add([string]$entry.Key + ' = ' + $entry.Value) } } } catch { }
            }
        }
        catch { Write-Host ('読めない: ' + $file.FullName + ' ' + $_.Exception.Message) }
    }
    else {
        $bytes = [IO.File]::ReadAllBytes($file.FullName)
        foreach ($shift in 0, 1) { foreach ($hit in [regex]::Matches([Text.Encoding]::Unicode.GetString($bytes, $shift, $bytes.Length - $shift - (($bytes.Length - $shift) % 2)), '[\u0020-\u007E\u3000-\u30FF\u4E00-\u9FFF\uFF00-\uFFEF]{4,200}')) { if ($hit.Value -match '[\u3040-\u30FF\u4E00-\u9FFF]') { $texts.Add($hit.Value) } } }
    }
    Write-Host ('==== ' + $file.Name + '（' + $texts.Count + ' 個）')
    foreach ($word in $words) {
        $hits = @($texts | Where-Object { $_.Contains($word) } | Select-Object -Unique -First 6)
        if ($hits.Count -gt 0) { Write-Host ('  「' + $word + '」: ' + ((@($hits | ForEach-Object { if ($_.Length -gt 110) { $_.Substring(0, 110) + '…' } else { $_ } })) -join ' ｜ ')) }
    }
}
exit 0
