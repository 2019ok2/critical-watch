# The rules of docs/design.md that can be read from the source, checked on the parsed script
# so that comments and text do not count:
#   R1  Files are only created, and only src/Store.ps1 touches files: it creates new files
#       (FileMode CreateNew), reads (FileMode Open with read access) and lists folders.
#   R4  No failure is silenced: no empty catch, no trap, no redirection, no -ErrorAction
#       SilentlyContinue or Ignore, no $ErrorActionPreference other than Stop.
function Get-CWRuleViolations {
    param([Parameter(Mandatory = $true)][string]$Path)
    $isStore = [IO.Path]::GetFileName($Path) -ceq 'Store.ps1'
    $tokens = $null
    $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { throw ('Cannot parse ' + $Path + ': ' + $parseErrors[0].Message) }
    $found = New-Object 'Collections.Generic.List[string]'
    $report = {
        param($Node, [string]$Rule)
        $found.Add(('{0}:{1} {2}: {3}' -f [IO.Path]::GetFileName($Path), $Node.Extent.StartLineNumber, $Rule, $Node.Extent.Text.Split("`n")[0].Trim()))
    }
    $nodes = { param([type]$Type) $ast.FindAll({ param($node) $node -is $Type }.GetNewClosure(), $true) }
    $fileTypes = '^(System\.)?IO\.(File|FileInfo|FileStream|StreamWriter|Directory|DirectoryInfo|FileMode)$'
    $fileCommands = @(
        'Remove-Item', 'Move-Item', 'Rename-Item', 'Copy-Item', 'Set-Content', 'Add-Content', 'Out-File', 'Clear-Content',
        'New-Item', 'Export-Csv', 'Export-Clixml', 'Tee-Object', 'del', 'erase', 'rm', 'rmdir', 'rd', 'ri', 'mv', 'move', 'mi',
        'ren', 'rni', 'cp', 'copy', 'cpi', 'sc', 'ac', 'clc', 'ni'
    )

    foreach ($command in (& $nodes ([Management.Automation.Language.CommandAst]))) {
        $name = $command.GetCommandName()
        if ($name -and $fileCommands -contains $name) { & $report $command 'R1 command that changes files' }
        if ($command.Extent.Text -match '(?i)-(ErrorAction|EA)\s*:?\s*[''"]?(SilentlyContinue|Ignore)\b') { & $report $command 'R4 error silenced' }
        if (-not $isStore -and $name -eq 'New-Object' -and $command.Extent.Text -match '(?i)\b(System\.)?IO\.(FileInfo|FileStream|StreamWriter|DirectoryInfo)\b') { & $report $command 'R1 file object outside Store.ps1' }
    }
    foreach ($redirection in (& $nodes ([Management.Automation.Language.FileRedirectionAst]))) { & $report $redirection 'R1/R4 redirection' }
    foreach ($catch in (& $nodes ([Management.Automation.Language.CatchClauseAst]))) {
        if ($catch.Body.Statements.Count -eq 0) { & $report $catch 'R4 empty catch' }
    }
    foreach ($trap in (& $nodes ([Management.Automation.Language.TrapStatementAst]))) { & $report $trap 'R4 trap' }
    foreach ($assignment in (& $nodes ([Management.Automation.Language.AssignmentStatementAst]))) {
        if ($assignment.Left.Extent.Text -match '(?i)^\$ErrorActionPreference$' -and $assignment.Right.Extent.Text -notmatch '^[''"]Stop[''"]$') { & $report $assignment 'R4 error preference other than Stop' }
    }
    foreach ($member in (& $nodes ([Management.Automation.Language.MemberExpressionAst]))) {
        if ($member.Expression -isnot [Management.Automation.Language.TypeExpressionAst]) {
            if ($member -is [Management.Automation.Language.InvokeMemberExpressionAst] -and $member.Member.Extent.Text -in @('Delete', 'MoveTo', 'CopyTo')) { & $report $member 'R1 method that changes files' }
            continue
        }
        $type = $member.Expression.TypeName.FullName
        if ($type -notmatch $fileTypes) { continue }
        $memberName = $member.Member.Extent.Text
        if (-not $isStore) {
            if ($memberName -ne 'Exists') { & $report $member 'R1 file access outside Store.ps1' }
            continue
        }
        $allowed = switch -Regex ($type) {
            'File$' { @('Open', 'Exists') }
            'Directory$' { @('GetFiles', 'CreateDirectory', 'Exists') }
            'FileMode$' { @('CreateNew', 'Open') }
            default { @() }
        }
        if ($allowed -cnotcontains $memberName) { & $report $member 'R1 file access the store does not allow' }
        if ($memberName -eq 'Open' -and $type -match 'File$' -and $member -is [Management.Automation.Language.InvokeMemberExpressionAst]) {
            $arguments = ($member.Arguments | ForEach-Object { $_.Extent.Text }) -join ','
            if ($arguments -match 'FileMode\]::Open\b' -and $arguments -match 'FileAccess\]::(Write|ReadWrite)\b') { & $report $member 'R1 existing file opened for writing' }
        }
    }
    return , $found.ToArray()
}
