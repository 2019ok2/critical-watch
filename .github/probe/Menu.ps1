# タスク スケジューラの右クリックの一覧が、2組ある言葉（MIGUICommon の Menu… と、TaskSchedulerResource の MMCActionName…）の、どちらを使うかを、プログラムの中身（IL）から読む。読むだけで、タスク スケジューラは動かさない。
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
foreach ($path in @($paths | Where-Object { $_ -notmatch 'ManagementConsole' })) {
    $library = [Reflection.Assembly]::LoadFrom($path)
    Write-Host ('######## ' + $library.FullName)
    foreach ($method in [IL]::Methods($library)) {
        $steps = @([IL]::Read($method))
        $hit = @($steps | Where-Object { $_ -match 'MenuRunTask|MenuDisableTask|MenuEnableTask|MMCActionNameRunTask|MMCActionNameDisableTasks|MMCActionNameEnableTasks|ShowContextMenu|ContextMenuStrip' })
        if ($hit.Count -eq 0) { continue }
        Write-Host ('==== ' + $method.DeclaringType.FullName + '::' + $method.Name + '（手順 ' + $steps.Count + '）')
        $steps | Where-Object { $_ -match 'Menu|MMCAction|ActionsPane|ContextMenu|Items|Click|Show' } | Select-Object -First 60 | ForEach-Object { Write-Host ('    ' + $_) }
    }
}
