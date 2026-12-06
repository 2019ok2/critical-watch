# Windows desktop notifications for the batch monitor. A notification is shown under a
# dedicated AppUserModelID that is registered for the receiving user and attached to
# the user's Start menu item. Windows PowerShell 5.1 shows it through WinRT directly;
# PowerShell 7 hands the same message to Windows PowerShell 5.1, so both engines give
# the same result.

function Get-CWWindowsPowerShellPath {
    param([string]$SystemRoot = $env:SystemRoot)
    return (Join-Path $SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
}

function New-CWToastXml {
    # Title plus at most two lines, as the ToastGeneric template shows them. All text is escaped.
    param([string]$Title, [string[]]$Lines)
    $texts = @('<text>' + [Security.SecurityElement]::Escape([string]$Title) + '</text>')
    foreach ($line in @($Lines | Where-Object { $_ } | Select-Object -First 2)) { $texts += ('<text>' + [Security.SecurityElement]::Escape([string]$line) + '</text>') }
    return ('<toast><visual><binding template="ToastGeneric">' + ($texts -join '') + '</binding></visual></toast>')
}

function Show-CWToastWinRT {
    param([string]$AppId, [string]$Xml, [string]$Tag, [string]$Group)
    $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
    $null = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
    $document = New-Object Windows.Data.Xml.Dom.XmlDocument
    $document.LoadXml($Xml)
    $toast = New-Object Windows.UI.Notifications.ToastNotification $document
    # The same tag and group replace an earlier copy, so a retried delivery does not stack.
    $toast.Tag = $Tag
    $toast.Group = $Group
    $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($AppId)
    $setting = $notifier.Setting
    if ([string]$setting -ne 'Enabled') { throw ('Windows通知が許可されていません（' + $setting + '）。') }
    $notifier.Show($toast)
}

function Invoke-CWToastHost {
    # PowerShell 7 cannot load the WinRT projection; Windows PowerShell 5.1 shows the toast.
    param([Collections.IDictionary]$Message)
    $payload = (ConvertTo-Json -InputObject $Message -Compress).Replace("'", "''")
    $script = "`$ErrorActionPreference='Stop'`nfunction Show-CWToastWinRT {" + ${function:Show-CWToastWinRT}.ToString() + "}`n" +
        "`$m = ConvertFrom-Json '" + $payload + "'`nShow-CWToastWinRT -AppId `$m.AppId -Xml `$m.Xml -Tag `$m.Tag -Group `$m.Group"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($script))
    $output = & (Get-CWWindowsPowerShellPath) -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1
    if ($LASTEXITCODE -ne 0) { throw ('Windows PowerShell could not show the notification (exit ' + $LASTEXITCODE + ').') }
    $null = $output
}

function Send-CWWindowsAlert {
    param(
        [Parameter(Mandatory = $true)][Collections.IDictionary]$Alert,
        [Parameter(Mandatory = $true)][string]$AppId,
        [scriptblock]$Transport
    )
    $message = @{
        AppId = $AppId; Xml = (New-CWToastXml -Title ([string]$Alert.Title) -Lines @($Alert.Lines))
        Tag = [string]$Alert.NotificationId; Group = 'CriticalWatch'
    }
    if ($null -ne $Transport) { & $Transport $message; return }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Show-CWToastWinRT -AppId $message.AppId -Xml $message.Xml -Tag $message.Tag -Group $message.Group }
    else { Invoke-CWToastHost -Message $message }
}

function Get-CWNotificationAppKey {
    param([Parameter(Mandatory = $true)][string]$AppId)
    return ('HKCU:\Software\Classes\AppUserModelId\' + $AppId)
}

function Register-CWNotificationApp {
    # Per-user registration of the notification sender; no administrator rights needed.
    param([Parameter(Mandatory = $true)][string]$AppId, [Parameter(Mandatory = $true)][string]$DisplayName, [string]$IconPath)
    $key = Get-CWNotificationAppKey -AppId $AppId
    if (-not (Test-Path -LiteralPath $key)) { [void](New-Item -Path $key -Force) }
    [void](New-ItemProperty -LiteralPath $key -Name 'DisplayName' -Value $DisplayName -PropertyType String -Force)
    [void](New-ItemProperty -LiteralPath $key -Name 'ShowInSettings' -Value 1 -PropertyType DWord -Force)
    if ($IconPath) { [void](New-ItemProperty -LiteralPath $key -Name 'IconUri' -Value $IconPath -PropertyType String -Force) }
}

function Test-CWNotificationApp {
    param([Parameter(Mandatory = $true)][string]$AppId)
    return (Test-Path -LiteralPath (Get-CWNotificationAppKey -AppId $AppId))
}

function Unregister-CWNotificationApp {
    param([Parameter(Mandatory = $true)][string]$AppId)
    $key = Get-CWNotificationAppKey -AppId $AppId
    if (Test-Path -LiteralPath $key) { Remove-Item -LiteralPath $key -Recurse -Force }
}

function Initialize-CWShortcutInterop {
    if ('CriticalWatch.ShortcutWriter' -as [type]) { return }
    # IShellLinkW, IPropertyStore and PKEY_AppUserModel_ID: WScript.Shell cannot set the
    # AppUserModelID that associates the Start menu item with the notification sender.
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;

namespace CriticalWatch
{
    [ComImport, Guid("000214F9-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IShellLinkW
    {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder file, int size, IntPtr data, uint flags);
        void GetIDList(out IntPtr list);
        void SetIDList(IntPtr list);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int size);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string name);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder directory, int size);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string directory);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder arguments, int size);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string arguments);
        void GetHotkey(out short hotkey);
        void SetHotkey(short hotkey);
        void GetShowCmd(out int command);
        void SetShowCmd(int command);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int size, out int index);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string path, int index);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string path, uint reserved);
        void Resolve(IntPtr window, uint flags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string file);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    internal struct PropertyKey
    {
        public Guid FormatId;
        public int PropertyId;
    }

    [StructLayout(LayoutKind.Explicit, Size = 24)]
    internal struct PropVariant
    {
        [FieldOffset(0)] public ushort VarType;
        [FieldOffset(8)] public IntPtr Pointer;
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IPropertyStore
    {
        void GetCount(out uint count);
        void GetAt(uint index, out PropertyKey key);
        void GetValue(ref PropertyKey key, out PropVariant value);
        void SetValue(ref PropertyKey key, ref PropVariant value);
        void Commit();
    }

    [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
    internal class ShellLink { }

    public static class ShortcutWriter
    {
        private const ushort VarTypeString = 31;

        [DllImport("ole32.dll")]
        private static extern int PropVariantClear(ref PropVariant value);

        private static PropertyKey AppIdKey()
        {
            PropertyKey key = new PropertyKey();
            key.FormatId = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3");
            key.PropertyId = 5;
            return key;
        }

        public static void Write(string path, string target, string arguments, string workingDirectory, string description, string iconPath, string appId)
        {
            IShellLinkW link = (IShellLinkW)new ShellLink();
            try
            {
                link.SetPath(target);
                link.SetArguments(arguments);
                link.SetWorkingDirectory(workingDirectory);
                link.SetDescription(description);
                if (!string.IsNullOrEmpty(iconPath)) { link.SetIconLocation(iconPath, 0); }
                IPropertyStore store = (IPropertyStore)link;
                PropertyKey key = AppIdKey();
                PropVariant value = new PropVariant();
                value.VarType = VarTypeString;
                value.Pointer = Marshal.StringToCoTaskMemUni(appId);
                try
                {
                    store.SetValue(ref key, ref value);
                    store.Commit();
                }
                finally { PropVariantClear(ref value); }
                ((IPersistFile)link).Save(path, true);
            }
            finally { Marshal.ReleaseComObject(link); }
        }

        public static string ReadAppId(string path)
        {
            IShellLinkW link = (IShellLinkW)new ShellLink();
            try
            {
                ((IPersistFile)link).Load(path, 0);
                IPropertyStore store = (IPropertyStore)link;
                PropertyKey key = AppIdKey();
                PropVariant value;
                store.GetValue(ref key, out value);
                try { return value.VarType == VarTypeString ? Marshal.PtrToStringUni(value.Pointer) : null; }
                finally { PropVariantClear(ref value); }
            }
            finally { Marshal.ReleaseComObject(link); }
        }
    }
}
'@
}

function New-CWStartMenuShortcut {
    param(
        [Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Target, [string]$Arguments,
        [string]$WorkingDirectory, [string]$Description, [string]$IconPath, [Parameter(Mandatory = $true)][string]$AppId
    )
    Initialize-CWShortcutInterop
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    [CriticalWatch.ShortcutWriter]::Write($Path, $Target, $Arguments, $WorkingDirectory, $Description, $IconPath, $AppId)
}

function Get-CWShortcutAppId {
    param([Parameter(Mandatory = $true)][string]$Path)
    Initialize-CWShortcutInterop
    return [CriticalWatch.ShortcutWriter]::ReadAppId($Path)
}
