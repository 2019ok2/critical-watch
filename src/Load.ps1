# このシステムの部品を、要る順に読み込む。入口のスクリプトとテストが、ドットソースで使う。
# 部品を加えたときに、読み込む順を書く場所を、1つにするため。
$script:CWSourceFolder = $PSScriptRoot
. (Join-Path $script:CWSourceFolder 'Store.ps1')
. (Join-Path $script:CWSourceFolder 'Names.ps1')
. (Join-Path $script:CWSourceFolder 'MySqlVersion.ps1')
. (Join-Path $script:CWSourceFolder 'SoftwareVersion.ps1')
. (Join-Path $script:CWSourceFolder 'Settings.ps1')
. (Join-Path $script:CWSourceFolder 'Judge.ps1')
. (Join-Path $script:CWSourceFolder 'RpmVersion.ps1')
. (Join-Path $script:CWSourceFolder 'KernelParts.ps1')
. (Join-Path $script:CWSourceFolder 'InstalledList.ps1')
. (Join-Path $script:CWSourceFolder 'Messages.ps1')
. (Join-Path $script:CWSourceFolder 'Cvss4.ps1')
. (Join-Path $script:CWSourceFolder 'Observations.ps1')
foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $script:CWSourceFolder 'sources') -Filter '*.ps1' -File | Sort-Object Name)) { . $file.FullName }
. (Join-Path $script:CWSourceFolder 'Http.ps1')
. (Join-Path $script:CWSourceFolder 'Investigate.ps1')
foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $script:CWSourceFolder 'investigations') -Filter '*.ps1' -File | Sort-Object Name)) { . $file.FullName }
. (Join-Path $script:CWSourceFolder 'Secrets.ps1')
. (Join-Path $script:CWSourceFolder 'Teams.ps1')
. (Join-Path $script:CWSourceFolder 'Collect.ps1')
. (Join-Path $script:CWSourceFolder 'Schedule.ps1')
. (Join-Path $script:CWSourceFolder 'Monitor.ps1')
. (Join-Path $script:CWSourceFolder 'WindowsNotification.ps1')
