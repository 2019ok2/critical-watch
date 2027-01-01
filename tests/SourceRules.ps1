# docs/design.md の規則のうち、ソースから読み取れるものを、構文解析したスクリプトで確かめる。
# R1 と R4 は、コメントや文字列を数えない（Get-CWRuleViolations）:
# R1  ファイルは新しく作るだけにし、ファイルに触れるのは src/Store.ps1 だけにする。保存の
#     部品がするのは、新しいファイルの作成（FileMode CreateNew）、読み取り（読み取りの
#     アクセスでの FileMode Open）、フォルダーの一覧だけ。
# R4  失敗を握りつぶさない: 空の catch、trap、リダイレクト、-ErrorAction の SilentlyContinue と
#     Ignore、Stop 以外の $ErrorActionPreference を使わない。
# R10 人が読む文は日本語で書き、日本語を含むファイルは BOM 付きの UTF-8 にする
#     （Get-CWTextRuleViolations）。確かめるのは、コメントと、例外の文（throw）、出力の文
#     （Write-*）、テストの確かめの文（-Test のとき、Assert-* の最後の引数）の文字列。部品にも
#     Assert- で始まる確かめの関数があり、その最後の引数は項目の名前なので、テストのファイル
#     だけで確かめの文として扱う。#Requires は指定なので、
#     # だけの空の行は区切りなので数えない。そのほかの文字列は、コードの値やテストのデータ
#     なので数えない。
# R11 引数の名前を、大文字と小文字を変えて書かない（Get-CWNameRuleViolations）。PowerShell では同じ変数なので、
#     別の変数のつもりで値を入れると、引数の値が消える。
function Get-CWRuleViolations {
    param([Parameter(Mandatory = $true)][string]$Path)
    $isStore = [IO.Path]::GetFileName($Path) -ceq 'Store.ps1'
    $tokens = $null
    $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { throw ('構文として読めません: ' + $Path + ': ' + $parseErrors[0].Message) }
    $found = [Collections.Generic.List[string]]::new()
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
        if ($name -and $fileCommands -contains $name) { & $report $command 'R1 ファイルを変える命令' }
        if ($command.Extent.Text -match '(?i)-(ErrorAction|EA)\s*:?\s*[''"]?(SilentlyContinue|Ignore)\b') { & $report $command 'R4 握りつぶしたエラー' }
        if (-not $isStore -and $name -eq 'New-Object' -and $command.Extent.Text -match '(?i)\b(System\.)?IO\.(FileInfo|FileStream|StreamWriter|DirectoryInfo)\b') { & $report $command 'R1 Store.ps1 の外のファイルのオブジェクト' }
    }
    foreach ($redirection in (& $nodes ([Management.Automation.Language.FileRedirectionAst]))) { & $report $redirection 'R1/R4 リダイレクト' }
    foreach ($catch in (& $nodes ([Management.Automation.Language.CatchClauseAst]))) {
        if ($catch.Body.Statements.Count -eq 0) { & $report $catch 'R4 空の catch' }
    }
    foreach ($trap in (& $nodes ([Management.Automation.Language.TrapStatementAst]))) { & $report $trap 'R4 trap' }
    foreach ($assignment in (& $nodes ([Management.Automation.Language.AssignmentStatementAst]))) {
        if ($assignment.Left.Extent.Text -match '(?i)^\$ErrorActionPreference$' -and $assignment.Right.Extent.Text -notmatch '^[''"]Stop[''"]$') { & $report $assignment 'R4 Stop 以外のエラーの扱い' }
    }
    foreach ($member in (& $nodes ([Management.Automation.Language.MemberExpressionAst]))) {
        if ($member.Expression -isnot [Management.Automation.Language.TypeExpressionAst]) {
            if ($member -is [Management.Automation.Language.InvokeMemberExpressionAst] -and $member.Member.Extent.Text -in @('Delete', 'MoveTo', 'CopyTo')) { & $report $member 'R1 ファイルを変えるメソッド' }
            continue
        }
        $type = $member.Expression.TypeName.FullName
        if ($type -notmatch $fileTypes) { continue }
        $memberName = $member.Member.Extent.Text
        if (-not $isStore) {
            if ($memberName -ne 'Exists') { & $report $member 'R1 Store.ps1 の外でのファイルの操作' }
            continue
        }
        $allowed = switch -Regex ($type) {
            'File$' { @('Open', 'Exists') }
            'Directory$' { @('GetFiles', 'GetDirectories', 'CreateDirectory', 'Exists') }
            'FileMode$' { @('CreateNew', 'Open') }
            default { @() }
        }
        if ($allowed -cnotcontains $memberName) { & $report $member 'R1 保存の部品に認めていないファイルの操作' }
        if ($memberName -eq 'Open' -and $type -match 'File$' -and $member -is [Management.Automation.Language.InvokeMemberExpressionAst]) {
            $arguments = ($member.Arguments | ForEach-Object { $_.Extent.Text }) -join ','
            if ($arguments -match 'FileMode\]::Open\b' -and $arguments -match 'FileAccess\]::(Write|ReadWrite)\b') { & $report $member 'R1 書き込みのために開いた既存のファイル' }
        }
    }
    return , $found.ToArray()
}

function Get-CWNameRuleViolations {
    # R11 を確かめる。関数の中の関数は、別の変数を持つので、外の関数の引数とは比べない。
    param([Parameter(Mandatory = $true)][string]$Path)
    $tokens = $null
    $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { throw ('構文として読めません: ' + $Path + ': ' + $parseErrors[0].Message) }
    $found = [Collections.Generic.List[string]]::new()
    $owner = { param($Node) $up = $Node.Parent; while ($null -ne $up -and $up -isnot [Management.Automation.Language.FunctionDefinitionAst]) { $up = $up.Parent }; $up }
    foreach ($parameter in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.ParameterAst] }, $true)) {
        if ($parameter.Parent -is [Management.Automation.Language.ParamBlockAst]) { $scope = $parameter.Parent.Parent } else { $scope = $parameter.Parent.Body }
        $name = $parameter.Name.VariablePath.UserPath
        foreach ($variable in $scope.FindAll({ param($node) $node -is [Management.Automation.Language.VariableExpressionAst] }, $true)) {
            $used = $variable.VariablePath.UserPath
            if ($used -ine $name -or $used -ceq $name -or (& $owner $variable) -ne (& $owner $parameter)) { continue }
            $found.Add(('{0}:{1} R11 引数 ${2} と、大文字と小文字だけが違う変数: ${3}' -f [IO.Path]::GetFileName($Path), $variable.Extent.StartLineNumber, $name, $used))
        }
    }
    return , $found.ToArray()
}

function Get-CWTextRuleViolations {
    # R10 を確かめる。Windows PowerShell 5.1 は、BOM の無いファイルを Windows の既定の
    # 文字コードで読むので、日本語を含むファイルには BOM が要る。
    param([Parameter(Mandatory = $true)][string]$Path, [switch]$Test)
    $name = [IO.Path]::GetFileName($Path)
    $found = [Collections.Generic.List[string]]::new()
    $bytes = [IO.File]::ReadAllBytes($Path)
    $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    if (-not $hasBom) {
        foreach ($byte in $bytes) {
            # 文字が化けたファイルは、構文として読めないことがあるので、ここで返す。
            if ($byte -ge 0x80) { return , @($name + ': R10 BOM の無いファイルに、ASCII でない文字がある') }
        }
    }
    $tokens = $null
    $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { throw ('構文として読めません: ' + $Path + ': ' + $parseErrors[0].Message) }
    $japanese = '[\p{IsHiragana}\p{IsKatakana}\p{IsCJKUnifiedIdeographs}]'
    foreach ($token in $tokens) {
        if ($token.Kind -ne [Management.Automation.Language.TokenKind]::Comment) { continue }
        if ($token.Text.StartsWith('#Requires', [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($token.Text.TrimStart('#').Trim().Length -eq 0) { continue }
        if ($token.Text -notmatch $japanese) {
            $found.Add(('{0}:{1} R10 日本語の無いコメント: {2}' -f $name, $token.Extent.StartLineNumber, $token.Text.Split("`n")[0].Trim()))
        }
    }
    # 人が読む文の置き場所: 例外の文、出力の文、テストの確かめの文。
    $places = [Collections.Generic.List[object]]::new()
    foreach ($throw in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.ThrowStatementAst] }, $true)) {
        if ($null -ne $throw.Pipeline) { $places.Add($throw.Pipeline) }
    }
    foreach ($command in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)) {
        $commandName = $command.GetCommandName()
        if (-not $commandName -or $command.CommandElements.Count -lt 2) { continue }
        if ($commandName -match '^Write-(Host|Output|Warning|Error|Verbose|Information)$') {
            for ($i = 1; $i -lt $command.CommandElements.Count; $i++) { $places.Add($command.CommandElements[$i]) }
        }
        elseif ($Test -and $commandName -like 'Assert-*') { $places.Add($command.CommandElements[$command.CommandElements.Count - 1]) }
    }
    foreach ($place in $places) {
        $texts = $place.FindAll({ param($node) ($node -is [Management.Automation.Language.StringConstantExpressionAst] -and $node.StringConstantType -ne 'BareWord') -or $node -is [Management.Automation.Language.ExpandableStringExpressionAst] }, $true)
        foreach ($text in $texts) {
            # 埋め込んだ変数や式の名前は、文ではないので除いて確かめる。
            $words = [regex]::Replace([string]$text.Value, '\$(\{[^}]*\}|\([^)]*\)|[\w:]+)', '')
            if ($words -match '[A-Za-z]{2,}' -and $words -notmatch $japanese) {
                $found.Add(('{0}:{1} R10 日本語の無い文: {2}' -f $name, $text.Extent.StartLineNumber, $text.Extent.Text.Split("`n")[0].Trim()))
            }
        }
    }
    return , $found.ToArray()
}
