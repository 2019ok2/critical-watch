# タスク スケジューラの右クリックの一覧に並ぶ言葉と、「前回の実行結果」の文と番号の並べ方を、プログラムの中身（IL）から読む。タスク スケジューラは動かさない。
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Reflection; using System.Reflection.Emit; using System.Text;
public static class IL {
  static readonly Dictionary<short, OpCode> codes = new Dictionary<short, OpCode>();
  static IL() { foreach (var f in typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)) { var c = (OpCode)f.GetValue(null); codes[c.Value] = c; } }
  const BindingFlags All = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
  public static IEnumerable<string> Read(MethodBase m) {
    var list = new List<string>(); MethodBody body = null; try { body = m.GetMethodBody(); } catch { } if (body == null) return list;
    byte[] il = body.GetILAsByteArray(); int i = 0;
    Type[] ta = m.DeclaringType != null && m.DeclaringType.IsGenericType ? m.DeclaringType.GetGenericArguments() : null; Type[] ma = m.IsGenericMethod ? m.GetGenericArguments() : null;
    while (i < il.Length) {
      short v = il[i++]; if (v == 0xFE) v = (short)(0xFE00 | il[i++]); OpCode c; if (!codes.TryGetValue(v, out c)) { list.Add("?? " + v.ToString("X")); break; }
      switch (c.OperandType) {
        case OperandType.InlineNone: break;
        case OperandType.ShortInlineBrTarget: case OperandType.ShortInlineI: case OperandType.ShortInlineVar: i += 1; break;
        case OperandType.InlineVar: i += 2; break;
        case OperandType.InlineI8: case OperandType.InlineR: i += 8; break;
        case OperandType.InlineSwitch: int n = BitConverter.ToInt32(il, i); i += 4 + 4 * n; break;
        case OperandType.InlineString: try { list.Add("str \"" + m.Module.ResolveString(BitConverter.ToInt32(il, i)) + "\""); } catch { } i += 4; break;
        case OperandType.InlineMethod: case OperandType.InlineTok: case OperandType.InlineField: case OperandType.InlineType:
          try { var x = m.Module.ResolveMember(BitConverter.ToInt32(il, i), ta, ma); list.Add(c.Name + " " + (x.DeclaringType == null ? "" : x.DeclaringType.Name + ".") + x.Name); } catch (Exception e) { list.Add(c.Name + " (" + e.GetType().Name + ")"); } i += 4; break;
        default: i += 4; break;
      }
    }
    return list;
  }
  public static IEnumerable<MethodBase> Methods(Assembly a) {
    Type[] types; try { types = a.GetTypes(); } catch (ReflectionTypeLoadException e) { types = e.Types; }
    foreach (var t in types) { if (t == null) continue; foreach (var m in t.GetMethods(All)) yield return m; foreach (var m in t.GetConstructors(All)) yield return m; }
  }
}
'@
$paths = @(Get-ChildItem C:\Windows\Microsoft.NET\assembly, C:\Windows\assembly -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -in 'MIGUIControls.dll', 'TaskScheduler.dll', 'Microsoft.ManagementConsole.dll' } | ForEach-Object FullName)
$paths | ForEach-Object { Write-Host ('見つけた: ' + $_) }
$null = [Reflection.Assembly]::LoadFrom(@($paths | Where-Object { $_ -match 'ManagementConsole' })[0])
foreach ($path in @($paths | Where-Object { $_ -notmatch 'ManagementConsole' })) {
    $library = [Reflection.Assembly]::LoadFrom($path)
    Write-Host ('######## ' + $library.GetName().Name)
    foreach ($method in [IL]::Methods($library)) {
        $steps = @([IL]::Read($method))
        if ($method.DeclaringType.Name -ceq 'TaskDetailControl' -and $method.Name -ceq 'SetListItemContextMenu') {
            Write-Host ('==== ' + $method.DeclaringType.Name + '::' + $method.Name + ' の、分かれ道の条件と言葉')
            $steps | Where-Object { $_ -match '^str |get_|Equals|Enabled|State' } | ForEach-Object { Write-Host ('    ' + $_) }
        }
        if (@($steps | Where-Object { $_ -match 'LastRunResult(Message|Number)Format' }).Count -eq 0 -or $method.Name -like 'get_LastRunResult*') { continue }
        Write-Host ('==== ' + $method.DeclaringType.FullName + '::' + $method + ' static=' + $method.IsStatic)
        $steps | ForEach-Object { Write-Host ('    ' + $_) }
        $takes = @($method.GetParameters())
        if (-not $method.IsStatic -or $takes.Count -ne 1) { continue }
        foreach ($code in '0', '1', '2', '41301', '41303', '80070002', '8007010B', '8007052E', 'FFFD0000', '80070569') {
            $number = [Convert]::ToUInt32($code, 16)
            $value = if ($takes[0].ParameterType -eq [uint32]) { $number } elseif ($takes[0].ParameterType -eq [int]) { [BitConverter]::ToInt32([BitConverter]::GetBytes($number), 0) } else { $null }
            try { Write-Host ('  0x' + $code + ' => ' + $method.Invoke($null, @($value))) } catch { Write-Host ('  0x' + $code + ' => 呼べない: ' + $_.Exception.Message) }
        }
    }
}
Write-Host '######## 終わり'
