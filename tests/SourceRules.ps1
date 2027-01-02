# プログラムの書き方を調べるプログラムです。PowerShell のファイルを読み、このシステムの規則に反する書き方を
# 見つけます。使うのは Test-CriticalWatch.ps1 です。どのファイルに、どの規則を当てるかも、そこで決めています。
#
# 人の目だけに頼らず、毎回、機械で調べるためのものです。調べるファイルは読むだけで、動かしません。
# 調べるときは、PowerShell に、文の組み立てを読み取らせます。すると、「ここは命令」「ここはコメント」のように、
# 書いてあるものの種類が分かります。文字を探すだけの方法では、コメントに書いた命令の名前まで、
# 違反と間違えてしまいます。
#
# 調べるのは、次の4つの規則です（設計書 11章）。
# - 規則 R1: ファイルは新しく作るだけにして、ファイルを扱うのは src/Store.ps1 だけにする。
#   ほかのソフトが開いているファイルを、書き換えたり消したりしようとして、収集が止まるのを防ぐため。
# - 規則 R4: 失敗を隠さない。情報を受け取れなかったことなどに誰も気づかず、脆弱性を見逃すのを防ぐため。
# - 規則 R10: 人が読む文は日本語で書く。日本語のあるファイルには、初めに印（BOM）を付ける。
#   読む人が分からない文が混じるのと、日本語が文字化けするのを防ぐため。
# - 規則 R11: 関数が受け取る値の名前を、大文字と小文字だけを変えて、別の変数のつもりで使わない。
#   PowerShell では同じ変数なので、受け取った値が消え、違う値が画面や知らせに出るため。
#   エラーにはならないので、気づきにくい。
#
# 「設計書」は docs/design.md です。
# 記号と用語の読み方は、docs/code-guide.md にあります。

function Get-CWRuleViolations {
    # 規則 R1 と R4 に反する書き方を見つけます。コメントと、文の中の文字は、数えません。
    #
    # R1 に反するもの
    # - ファイルを作る、書く、消す、移す、写す、名前を変える命令
    # - src/Store.ps1 の外で、ファイルやフォルダーを直接扱うこと。あるかどうかを調べるのは、かまわない
    # - src/Store.ps1 の中で、認めていない扱い方をすること。認めるのは、新しいファイルを作る、読むために開く、
    #   フォルダーの中を並べる、フォルダーを作る、あるかどうかを調べる、の5つ
    # R4 に反するもの
    # - エラーが起きたときの処理（catch）が空であること
    # - エラーを無視する指定（SilentlyContinue、Ignore）
    # - エラーの扱いを、「その場で止める」（Stop）のほかに変えること
    # - エラーをまとめて受け止める書き方（trap）と、出力をファイルや捨て先へ流す書き方（「>」）
    #
    # 受け取る値
    #   Path: 調べるファイルの場所
    # 返す値: 見つけた違反を書いた文の一覧。例: Judge.ps1:120 R4 空の catch: catch { }
    param([Parameter(Mandatory = $true)][string]$Path)
    # 調べるファイルが、src/Store.ps1 かどうかです。認める書き方が、ほかのファイルと違います。
    $isStore = [IO.Path]::GetFileName($Path) -ceq 'Store.ps1'
    # PowerShell に、文の組み立てを読み取らせます。結果の $ast には、命令や条件などに分けたものが入っています。
    # 書き間違いがあって読み取れなければ、エラーとして止めます。
    $tokens = $null
    $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { throw ('構文として読めません: ' + $Path + ': ' + $parseErrors[0].Message) }
    # 見つけた違反を入れる一覧と、そこに違反を1つ加える処理（$report）です。文の形は、上の「返す値」
    # の例のとおりです。
    $found = [Collections.Generic.List[string]]::new()
    $report = {
        param($Node, [string]$Rule)
        $found.Add(('{0}:{1} {2}: {3}' -f [IO.Path]::GetFileName($Path), $Node.Extent.StartLineNumber, $Rule, $Node.Extent.Text.Split("`n")[0].Trim()))
    }
    # 読み取った結果から、決まった種類のもの（命令、代入など）を、すべて取り出す処理です。
    $nodes = { param([type]$Type) $ast.FindAll({ param($node) $node -is $Type }.GetNewClosure(), $true) }
    # ファイルやフォルダーを直接扱う道具の名前に当たる、文字の並びの型（正規表現）です。
    # 例: IO.File、System.IO.Directory
    $fileTypes = '^(System\.)?IO\.(File|FileInfo|FileStream|StreamWriter|Directory|DirectoryInfo|FileMode)$'
    # ファイルを作る、書く、消す、移す、写す、名前を変える命令の一覧です。「del」のような、
    # 短い別の名前も入れてあります。
    $fileCommands = @(
        'Remove-Item', 'Move-Item', 'Rename-Item', 'Copy-Item', 'Set-Content', 'Add-Content', 'Out-File', 'Clear-Content',
        'New-Item', 'Export-Csv', 'Export-Clixml', 'Tee-Object', 'del', 'erase', 'rm', 'rmdir', 'rd', 'ri', 'mv', 'move', 'mi',
        'ren', 'rni', 'cp', 'copy', 'cpi', 'sc', 'ac', 'clc', 'ni'
    )

    # 命令を1つずつ調べます。上の一覧にある命令、エラーを無視する指定、src/Store.ps1 の外でファイルを扱う道具を
    # 用意する命令を見つけます。
    # 無視する指定の例: -ErrorAction SilentlyContinue、-EA Ignore
    foreach ($command in (& $nodes ([Management.Automation.Language.CommandAst]))) {
        $name = $command.GetCommandName()
        if ($name -and $fileCommands -contains $name) { & $report $command 'R1 ファイルを変える命令' }
        if ($command.Extent.Text -match '(?i)-(ErrorAction|EA)\s*:?\s*[''"]?(SilentlyContinue|Ignore)\b') { & $report $command 'R4 握りつぶしたエラー' }
        if (-not $isStore -and $name -eq 'New-Object' -and $command.Extent.Text -match '(?i)\b(System\.)?IO\.(FileInfo|FileStream|StreamWriter|DirectoryInfo)\b') { & $report $command 'R1 Store.ps1 の外のファイルのオブジェクト' }
    }
    # 出力を「>」で流している所を見つけます。ファイルへ流すと、ファイルに書くことになります（R1）。
    # 捨て先へ流すと、失敗を隠すことになります（R4）。
    foreach ($redirection in (& $nodes ([Management.Automation.Language.FileRedirectionAst]))) { & $report $redirection 'R1/R4 リダイレクト' }
    # エラーが起きたときの処理（catch）が、空の所を見つけます。
    foreach ($catch in (& $nodes ([Management.Automation.Language.CatchClauseAst]))) {
        if ($catch.Body.Statements.Count -eq 0) { & $report $catch 'R4 空の catch' }
    }
    # エラーをまとめて受け止める書き方（trap）を見つけます。
    foreach ($trap in (& $nodes ([Management.Automation.Language.TrapStatementAst]))) { & $report $trap 'R4 trap' }
    # エラーの扱い（$ErrorActionPreference）を、Stop のほかに変えている所を見つけます。
    foreach ($assignment in (& $nodes ([Management.Automation.Language.AssignmentStatementAst]))) {
        if ($assignment.Left.Extent.Text -match '(?i)^\$ErrorActionPreference$' -and $assignment.Right.Extent.Text -notmatch '^[''"]Stop[''"]$') { & $report $assignment 'R4 Stop 以外のエラーの扱い' }
    }
    # 「[IO.File]::Open」や「$info.Delete」のように、道具と命令を記号でつないだ所を、1つずつ調べます。
    foreach ($member in (& $nodes ([Management.Automation.Language.MemberExpressionAst]))) {
        # 道具が「[ ]」の形でないとき（$info など）は、消す、移す、写す命令だけを見つけます。
        if ($member.Expression -isnot [Management.Automation.Language.TypeExpressionAst]) {
            if ($member -is [Management.Automation.Language.InvokeMemberExpressionAst] -and $member.Member.Extent.Text -in @('Delete', 'MoveTo', 'CopyTo')) { & $report $member 'R1 ファイルを変えるメソッド' }
            continue
        }
        # 道具が「[ ]」の形なら、ファイルやフォルダーを扱うものだけを調べます。
        $type = $member.Expression.TypeName.FullName
        if ($type -notmatch $fileTypes) { continue }
        $memberName = $member.Member.Extent.Text
        # src/Store.ps1 の外で認めるのは、あるかどうかを調べる命令（Exists）だけです。
        if (-not $isStore) {
            if ($memberName -ne 'Exists') { & $report $member 'R1 Store.ps1 の外でのファイルの操作' }
            continue
        }
        # src/Store.ps1 の中で認める命令の一覧です。道具の種類（ファイル、フォルダー、開き方）
        # ごとに決めています。
        $allowed = switch -Regex ($type) {
            'File$' { @('Open', 'Exists') }
            'Directory$' { @('GetFiles', 'GetDirectories', 'CreateDirectory', 'Exists') }
            'FileMode$' { @('CreateNew', 'Open') }
            default { @() }
        }
        if ($allowed -cnotcontains $memberName) { & $report $member 'R1 保存の部品に認めていないファイルの操作' }
        # もとからあるファイルを、書くために開いている所を見つけます。開いてよいのは、読むときだけです。
        if ($memberName -eq 'Open' -and $type -match 'File$' -and $member -is [Management.Automation.Language.InvokeMemberExpressionAst]) {
            $arguments = ($member.Arguments | ForEach-Object { $_.Extent.Text }) -join ','
            if ($arguments -match 'FileMode\]::Open\b' -and $arguments -match 'FileAccess\]::(Write|ReadWrite)\b') { & $report $member 'R1 書き込みのために開いた既存のファイル' }
        }
    }
    return , $found.ToArray()
}

function Get-CWNameRuleViolations {
    # 規則 R11 に反する所を見つけます。関数が受け取る値と、大文字と小文字だけが違う名前を使っている所です。
    # 例: $Label を受け取る関数の中で $label = '予定なし' と書くと、受け取った $Label も「予定なし」に変わる
    # 2027-01-01 に、この書き方のために、定期報告の「スコアの変化」などの理由が、「予定なし」
    # などの別の言葉に変わっていたことが分かりました（設計書 12章）。
    # 関数の中に別の関数が書いてあるときは、それぞれが別の変数を持つので、比べません。
    #
    # 受け取る値
    #   Path: 調べるファイルの場所
    # 返す値: 見つけた違反を書いた文の一覧
    param([Parameter(Mandatory = $true)][string]$Path)
    # PowerShell に、文の組み立てを読み取らせます。書き間違いがあって読み取れなければ、エラーとして止めます。
    $tokens = $null
    $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { throw ('構文として読めません: ' + $Path + ': ' + $parseErrors[0].Message) }
    $found = [Collections.Generic.List[string]]::new()
    # 変数が、どの関数の中にあるかを答える処理です。外側へ1つずつたどり、初めに出会った関数を答えます。
    $owner = { param($Node) $up = $Node.Parent; while ($null -ne $up -and $up -isnot [Management.Automation.Language.FunctionDefinitionAst]) { $up = $up.Parent }; $up }
    # 受け取る値を、1つずつ取り上げます。
    foreach ($parameter in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.ParameterAst] }, $true)) {
        # その値を受け取る関数の中身を見つけます。受け取る値の書き方には、「param( )」と、「function 名前( )」
        # の2つがあります。
        if ($parameter.Parent -is [Management.Automation.Language.ParamBlockAst]) { $scope = $parameter.Parent.Parent } else { $scope = $parameter.Parent.Body }
        $name = $parameter.Name.VariablePath.UserPath
        # その関数の中の変数を、1つずつ見ます。つづりの違うもの、大文字と小文字まで同じもの、
        # 別の関数の中にあるものは、違反ではないのでとばします。
        foreach ($variable in $scope.FindAll({ param($node) $node -is [Management.Automation.Language.VariableExpressionAst] }, $true)) {
            $used = $variable.VariablePath.UserPath
            if ($used -ine $name -or $used -ceq $name -or (& $owner $variable) -ne (& $owner $parameter)) { continue }
            $found.Add(('{0}:{1} R11 引数 ${2} と、大文字と小文字だけが違う変数: ${3}' -f [IO.Path]::GetFileName($Path), $variable.Extent.StartLineNumber, $name, $used))
        }
    }
    return , $found.ToArray()
}

function Get-CWTextRuleViolations {
    # 規則 R10 に反する所を見つけます。日本語の無い文と、日本語が文字化けする形で保存したファイルです。
    #
    # 調べるのは、人が読む次の文です。
    # - コメント
    # - エラーとして止めるときの文（throw）
    # - 画面に出す文（Write-Host や Write-Warning などの命令に渡すもの）
    # - テストで何を確かめたかの文（Assert- で始まる命令に、最後に渡すもの）。-Test を付けたときだけ調べる
    # -Test は、テストのファイルを調べるときに付けます。部品にも Assert- で始まる関数があり、
    # そこで最後に渡すのは、文ではなく項目の名前なので、同じようには調べられないためです。
    # このほかの文字は、プログラムが使う値や、テストのデータです。英字のままでよいので、調べません。
    #
    # 受け取る値
    #   Path: 調べるファイルの場所
    #   Test: テストのファイルを調べるときに付ける
    # 返す値: 見つけた違反を書いた文の一覧
    param([Parameter(Mandatory = $true)][string]$Path, [switch]$Test)
    # 初めに、印（BOM）があるかを調べます。印は、ファイルの先頭の3つの値（EF、BB、BF）です。
    # 印の無いファイルを、Windows PowerShell 5.1 は、UTF-8 ではなく、Windows の国や言葉の設定に合わせた
    # 文字コードで読みます。日本語があると、文字化けします。
    $name = [IO.Path]::GetFileName($Path)
    $found = [Collections.Generic.List[string]]::new()
    $bytes = [IO.File]::ReadAllBytes($Path)
    $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    if (-not $hasBom) {
        foreach ($byte in $bytes) {
            # 値が 128（0x80）以上なら、英字や数字ではない文字（日本語など）があります。
            # 印が無いのにそれがあれば、違反です。文字化けしたファイルでは、下の読み取りが
            # 失敗することがあるので、ほかは調べずに、ここで返します。
            if ($byte -ge 0x80) { return , @($name + ': R10 BOM の無いファイルに、ASCII でない文字がある') }
        }
    }
    # PowerShell に、文の組み立てを読み取らせます。書き間違いがあって読み取れなければ、エラーとして止めます。
    $tokens = $null
    $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) { throw ('構文として読めません: ' + $Path + ': ' + $parseErrors[0].Message) }
    # 日本語の文字（ひらがな、カタカナ、漢字）に当たる、文字の並びの型です。
    $japanese = '[\p{IsHiragana}\p{IsKatakana}\p{IsCJKUnifiedIdeographs}]'
    # コメントを1つずつ調べます。次の2つは、説明の文ではないので、とばします。
    # - 「#Requires」で始まる行。PowerShell に、動かす条件を伝える指定です。
    # - 「#」だけの行。説明の区切りです。
    foreach ($token in $tokens) {
        if ($token.Kind -ne [Management.Automation.Language.TokenKind]::Comment) { continue }
        if ($token.Text.StartsWith('#Requires', [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($token.Text.TrimStart('#').Trim().Length -eq 0) { continue }
        if ($token.Text -notmatch $japanese) {
            $found.Add(('{0}:{1} R10 日本語の無いコメント: {2}' -f $name, $token.Extent.StartLineNumber, $token.Text.Split("`n")[0].Trim()))
        }
    }
    # コメントのほかに、人が読む文がある場所を集めます。初めは、エラーとして止めるときの文です。
    $places = [Collections.Generic.List[object]]::new()
    foreach ($throw in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.ThrowStatementAst] }, $true)) {
        if ($null -ne $throw.Pipeline) { $places.Add($throw.Pipeline) }
    }
    # 次に、画面に出す文と、テストで何を確かめたかの文を集めます。
    foreach ($command in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)) {
        $commandName = $command.GetCommandName()
        if (-not $commandName -or $command.CommandElements.Count -lt 2) { continue }
        if ($commandName -match '^Write-(Host|Output|Warning|Error|Verbose|Information)$') {
            for ($i = 1; $i -lt $command.CommandElements.Count; $i++) { $places.Add($command.CommandElements[$i]) }
        }
        elseif ($Test -and $commandName -like 'Assert-*') { $places.Add($command.CommandElements[$command.CommandElements.Count - 1]) }
    }
    # 集めた場所の文を、1つずつ調べます。英字が2つ以上続くのに、日本語が1つも無ければ、違反です。
    foreach ($place in $places) {
        $texts = $place.FindAll({ param($node) ($node -is [Management.Automation.Language.StringConstantExpressionAst] -and $node.StringConstantType -ne 'BareWord') -or $node -is [Management.Automation.Language.ExpandableStringExpressionAst] }, $true)
        foreach ($text in $texts) {
            # 「$name」や「$( )」のように、文の中に埋め込んだ変数や式は、画面では値に置き換わります。
            # 文ではないので、除いてから調べます。
            $words = [regex]::Replace([string]$text.Value, '\$(\{[^}]*\}|\([^)]*\)|[\w:]+)', '')
            if ($words -match '[A-Za-z]{2,}' -and $words -notmatch $japanese) {
                $found.Add(('{0}:{1} R10 日本語の無い文: {2}' -f $name, $text.Extent.StartLineNumber, $text.Extent.Text.Split("`n")[0].Trim()))
            }
        }
    }
    return , $found.ToArray()
}
