#Requires -Version 5.1
<#
.SYNOPSIS
Save, test or remove the Teams Workflows webhook used by Collect-Critical.ps1.
.DESCRIPTION
Prompts for the webhook URL without echoing it and saves it encrypted with Windows
DPAPI under %LOCALAPPDATA%\CriticalWatch. Only the same Windows account on the same
computer can decrypt it, so run this as the account that runs the scheduled task.
The environment variable CRITICAL_WATCH_TEAMS_WEBHOOK_URL, when set, takes precedence.
.PARAMETER Test
Send a test message using the saved URL (or the environment variable).
.PARAMETER Remove
Delete the saved URL. The environment variable, if any, is not changed.
.PARAMETER NoTest
Save without sending a test message.
#>
[CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Save')]
param(
    [Parameter(ParameterSetName = 'Test', Mandatory = $true)][switch]$Test,
    [Parameter(ParameterSetName = 'Remove', Mandatory = $true)][switch]$Remove,
    [Parameter(ParameterSetName = 'Save')][switch]$NoTest
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'The protected webhook file uses Windows DPAPI and must be created on Windows.' }
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    . (Join-Path (Join-Path $PSScriptRoot 'src') 'Core.ps1')
    . (Join-Path (Join-Path $PSScriptRoot 'src') 'Notify.ps1')
    $storePath = Get-CWTeamsWebhookStorePath
    $account = [Security.Principal.WindowsIdentity]::GetCurrent().Name

    if ($Remove) {
        if (-not (Test-Path -LiteralPath $storePath)) { Write-Host 'No saved webhook for this account.'; exit 0 }
        if ($PSCmdlet.ShouldProcess($storePath, 'Delete the saved Teams webhook')) {
            Remove-Item -LiteralPath $storePath -Force
            Write-Host ('Removed the saved Teams webhook for ' + $account + '.')
        }
        exit 0
    }

    if (-not $Test) {
        $secure = Read-Host -AsSecureString -Prompt 'Teams Workflows webhook URL (input is hidden)'
        $plain = (New-Object Net.NetworkCredential('', $secure)).Password.Trim()
        $uri = Test-CWTeamsWebhookUrl -Url $plain
        if ($uri.Host -match '(^|\.)webhook\.office\.com$|^outlook\.office(365)?\.com$') {
            Write-Warning 'This looks like an Office 365 connector (Incoming Webhook) URL. Microsoft has retired those connectors; create a Teams Workflows webhook instead.'
        }
        if ($PSCmdlet.ShouldProcess($storePath, ('Save the Teams webhook (DPAPI, ' + $account + ')'))) {
            [IO.Directory]::CreateDirectory((Split-Path -Parent $storePath)) | Out-Null
            $protected = ConvertFrom-SecureString -SecureString (ConvertTo-SecureString -String $plain -AsPlainText -Force)
            Write-CWAtomicText $storePath $protected
            Write-Host ('Saved for ' + $account + ': ' + $storePath)
        }
        $plain = $null
        if ($NoTest) { exit 0 }
    }

    $webhook = Get-CWTeamsWebhook
    if ($null -eq $webhook) { throw 'No Teams webhook is configured for this account.' }
    if ($webhook.Origin -eq 'Environment') { Write-Host 'Using CRITICAL_WATCH_TEAMS_WEBHOOK_URL (it takes precedence over the saved file).' }
    $body = @(
        New-CWTeamsText -Text 'Critical Watch：Teams 通知のテスト' -Bold -Size 'Large' -Color 'Accent'
        New-CWTeamsText -Text ('送信 ' + (Format-CWLocalTime ([DateTimeOffset]::UtcNow)) + '　PC：' + [Environment]::MachineName + '　アカウント：' + $account) -Subtle
        New-CWTeamsText -Text 'このチャネルに、監視対象の CVSS 9.0以上／Critical・CISA KEV の悪用確認と、取得元の障害が通知されます。'
    )
    $status = Send-CWTeamsMessage -WebhookUrl $webhook.Url -Json (ConvertTo-CWTeamsMessageJson -Body $body)
    Write-Host ('Test message accepted by Teams (HTTP ' + $status + '). Check the channel.')
    exit 0
}
catch {
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
    exit 1
}
