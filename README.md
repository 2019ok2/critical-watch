# Critical Watch v2.2 — CVSS 9.0 以上・Critical・CISA KEV の収集と通知

Windows で半日に一度、5つの公開情報源から脆弱性の候補を集める PowerShell スクリプトです。**CVSS 基本値のいずれかが 9.0 以上、公開元が Critical と評価、または CISA KEV に掲載**のいずれかで収集します。KEV（Known Exploited Vulnerabilities）は、CISA が実際の悪用を確認した脆弱性のカタログです。掲載された CVE はスコアが低くても未公表でも対象になります。資産への該当性は確認台帳で判断します。第6章の監視を登録すると、既定では RHEL・Amazon Linux・MySQL の新規候補や重要な更新が Windows に日本語で届きます。チームでも受け取るには第4章で Teams の Webhook を設定します。

| 取得元 | 取得方法 |
|---|---|
| NVD | CVE API 2.0（全製品） |
| Red Hat | Security Data API（RHEL の記載有無も判定） |
| Amazon Linux 2023 | ALAS2023 インデックス |
| Oracle MySQL | 公式 CSAF RSS と JSON |
| CISA KEV | CISA 公式 GitHub ミラーの KEV カタログ（JSON） |

RHEL、Amazon Linux 2023、RDS for MySQL の資産への影響を自動判定するものではありません。NVD は全製品を対象にします。Oracle の MySQL 情報は上流製品の根拠として保持し、RDS への影響とは区別します。

## 1. 初期設定と動作確認

[Git for Windows](https://gitforwindows.org/) で clone し、そのフォルダーで PowerShell を開きます。ZIP にまとめる必要はありません。Windows PowerShell 5.1 と PowerShell 7 で動作を確認しています。追加の PowerShell モジュールは不要です。

```powershell
git clone https://github.com/2019ok2/critical-watch.git
cd critical-watch
```

`git clone` はソースと Git 履歴を新しいディレクトリに取得し、`cd` は現在の PowerShell の作業ディレクトリをそこに移します。以下の `.\` はそのディレクトリを指します。

タスクは clone したフォルダーのスクリプトを直接実行し、収集結果も既定でその中の `data` に保存します。後から移動しない場所に clone してください。サインアウト中も動かす構成（第5章）では、タスクの実行アカウントがこのフォルダーを読み書きできる場所（例：`C:\Tools\critical-watch`）を選びます。

clone したファイルにはインターネットから取得した印（Zone.Identifier）が付かないため、実行ポリシーが RemoteSigned ならブロックを解除する手順は不要です。スクリプト自身が実行ポリシーを変更・回避する処理はありません。

```powershell
# 収集タスクに使うアカウントと PowerShell で確認
whoami
Get-ExecutionPolicy -List
```

`whoami` は現在の Windows アカウントを表示し、`Get-ExecutionPolicy -List` はスコープごとの実行ポリシーを表示します。

ローカルスクリプトの実行が禁止されている場合、組織管理の PC では管理者に署名・実行許可を確認します。自分で管理する PC で現在の利用者にローカルスクリプトの実行を許可する場合は、使う PowerShell で `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned` を実行します。Windows 通知の監視タスクは Windows PowerShell 5.1 を使うため、収集に PowerShell 7 を使う場合も、通知を受ける利用者の `powershell.exe` で実行ポリシーを確認します。[Microsoft の実行ポリシーの説明](https://learn.microsoft.com/ja-jp/powershell/module/microsoft.powershell.core/about/about_execution_policies)

### 全機能を使う場合の設定順

| 順番 | 誰が、どこで設定するか | 次に進む前の確認 |
|---|---|---|
| 1. 接続と保存先 | 収集用 Windows アカウントで、下記の環境診断を実行 | `Output.Status` が `Writable`、5件の `Sources[].Status` がすべて `Reachable` |
| 2. Teams 通知 | チャネルの担当者が第4章のワークフローを作成し、収集用 Windows アカウントで URL を保存 | 指定したチャネルに「Critical Watch：Teams 通知のテスト」が届く。初回の候補も通知するには収集前に設定する |
| 3. 手動収集と確認台帳 | 同じアカウントで収集し、下記のコマンドで結果を開く | 5取得元すべてが `Success`。候補があれば第3章の手順で確認状態とメモを保存できる |
| 4. 定期収集 | 第5章でサインイン中のみ、またはサインアウト中も動く方式を1つ選んで登録 | 初回の定期実行が完了し、タスクの最終実行結果が `0`、出力先の `status.json` がその回の時刻に更新される |
| 5. Windows 通知 | 脆弱性の候補と運用障害を受け取る利用者が第6章で監視を登録。Teams 未設定も検出するには `-TeamsRequired` を付ける | テスト通知が画面に届き、スタートメニューの「Critical Watch 運用状況」で監視の最終確認時刻が更新される |

社内ネットワークでは、収集アカウントから外向きの HTTPS（TCP 443）で `services.nvd.nist.gov`、`access.redhat.com`、`alas.aws.amazon.com`、`www.oracle.com`（フィード内のリンクによっては `oracle.com`）、`raw.githubusercontent.com` とリダイレクト先に接続できるようにします。Teams 用には第4章で発行した URL のホストへの HTTPS POST も必要です。プロキシを使う場合はタスクの実行アカウントでも接続を確認します。NVD API キーは任意です（第7章）。

```powershell
.\Test-CriticalEnvironment.ps1 | Out-File .\environment-report.json -Encoding utf8
$report = Get-Content .\environment-report.json -Raw -Encoding utf8 | ConvertFrom-Json
$report.Output
$report.Sources | Format-Table Source, Status, HttpStatusCode, Error -Wrap
```

診断スクリプトは結果を JSON 文字列として出力します。`Out-File` はその文字列を指定ファイルに書き込みます（既存なら上書き）。`Get-Content -Raw` はファイル全体を1つの文字列として読み、`ConvertFrom-Json` が PowerShell オブジェクトに変換します。`$report.Output` は保存先の診断、`$report.Sources` は取得元ごとの診断です。`Format-Table` は選んだ列を画面表示用に整形します。

第4章で Teams のテスト投稿を確認したら、手動で一度収集します。初回は直前1日を開始範囲にします。

```powershell
.\Collect-Critical.ps1
$LASTEXITCODE
(Get-Content .\data\status.json -Raw -Encoding utf8 | ConvertFrom-Json).Sources |
  Format-Table Source, Status, Error -Wrap

# 継続して確認する一覧。Excel で確認した後は閉じます。
Invoke-Item .\data\review-queue.csv
```

`$LASTEXITCODE` は直前の収集スクリプトが返した終了コードです。自動化ではこの値で分岐し（第9章）、失敗した取得元は `status.json` の `Sources` で特定します。`Invoke-Item` は CSV に関連付けられたアプリで確認一覧を開きます。

`environment-report.json` は HTTP 接続、Teams 通知の設定（URL は出力しません）とタスク設定の診断です。HTTP 接続が成功しても、全ページ・全 JSON の解析成功や別アカウントでの実行成功は保証しません。収集後は `data/status.json` の各 `Sources[].Status` と `Status` を確認してください。

初回に30日遡りたい場合は、まだその取得元の成功チェックポイントがない出力先で、以下を使います。

```powershell
.\Collect-Critical.ps1 -InitialLookbackDays 30
```

成功済みの取得元には保存済みチェックポイントを使います。`-InitialLookbackDays` を増やしても既存チェックポイントより前は自動で再取得しません。長期の過去調査は別の `-OutputDirectory` で行います。

出力先を変える場合は、収集・診断・レビュー・タスク登録のすべてに同じ場所を指定してください。手動で `-OutputDirectory .\data\watch` と指定した場合は、そのコマンドを実行した PowerShell の現在のフォルダーが起点です。タスク登録時には絶対パスに変換して保存します。

```powershell
.\Collect-Critical.ps1 -OutputDirectory 'D:\CriticalWatchData'
```

### スクリプトの入出力と実装箇所

| 呼び出すスクリプト | 処理と副作用 | 実装をたどる場所 |
|---|---|---|
| `Collect-Critical.ps1` | 1回収集し、指定した出力先の前回状態と照合して差分履歴・確認台帳・チェックポイントを保存します。既定は全取得元。`-Sources CISAKEV` で KEV だけに絞れます。`-NoNotify` は今回の Teams 送信を省き、収集結果は保存します。 | `Collect-Critical.ps1` の取得元分岐 → `src/Core.ps1` の `Invoke-CriticalWatch` → `src/Notify.ps1` |
| `Test-CriticalEnvironment.ps1` | 実行中のアカウントで出力先の書き込み、各取得元への HTTP 接続、タスクと Webhook の設定を調べ、JSON を返します。`-RequireTask` は対応するタスクの登録を、`-RequireUnattended` は Password ログオンでの登録を成功条件に加えます。 | `src/Environment.ps1`、`src/Notify.ps1` |
| `Set-CriticalReview.ps1` | 一覧から取得した `-Id` の確認状態と任意のメモを台帳に保存し、CSV・JSON を再生成します。`-ExpectedRevision` が現在値と違えば書き込まず終了コード 1 を返します。 | `src/Review.ps1` の `Set-CWReview` |
| `Set-CriticalTeamsWebhook.ps1` | 収集アカウント用に URL を暗号化保存してテスト投稿します。`-Test` はテスト投稿のみ、`-Remove` はそのアカウントの保存ファイルを削除します。 | `Set-CriticalTeamsWebhook.ps1`、`src/Notify.ps1` |
| `Reset-CriticalTeamsNotification.ps1` | Teams 通知台帳を紛失した出力先で、過去の未送信分を放棄して通知の開始位置を作り直します。`-OutputDirectory` は必須です。`-WhatIf` で対象を確認できます。 | `Reset-CriticalTeamsNotification.ps1`、`src/Notify.ps1` |
| `Register-CriticalTask.ps1` | スクリプト・出力先のパスと PowerShell 実行ファイルを Windows タスク スケジューラに登録します。収集は登録されたトリガーで始まります。`-TaskName` はタスク名、`-Credential` はサインアウト中に収集するアカウントの資格情報です。 | `Register-CriticalTask.ps1` のタスク定義と `RegisterTaskDefinition` |
| `Register-CriticalBatchMonitor.ps1` | 通知を受けるユーザーに監視タスク・通知送信元・スタートメニュー項目を登録します。`-TaskPath` で監視対象を指定し、`-WhatIf` で予定操作を表示、`-Remove` でその監視を解除します。 | `src/MonitorSetup.ps1` |
| `Watch-CriticalBatch.ps1` | `-SettingId` の監視設定で収集タスク・実行記録を確認し、通知対象の脆弱性や運用障害・復旧を Windows に通知して監視台帳を更新します。`-TestNotification` は表示確認用の通知を1回送ります。 | `src/BatchMonitor.ps1`、`src/WindowsNotification.ps1` |
| `Show-CriticalBatchStatus.ps1` | 監視設定、台帳、タスクの現状を読み、監視フォルダーの `status.html` を再生成して開きます。コードから状態オブジェクトを受け取るには `-NoOpen -PassThru` を指定します。 | `Show-CriticalBatchStatus.ps1`、`src/BatchMonitor.ps1` |
| `Test-CriticalWatch.ps1` | リポジトリ内の PowerShell ファイルを構文解析し、`tests/Test-*.ps1` を名前順に実行します。失敗時は例外で停止し、全スイートの成功時に `PASS: all offline validation suites` を表示します。 | `Test-CriticalWatch.ps1`、`tests/` |

## 2. 普段見るファイル

| ファイル | 用途 |
|---|---|
| `data/review-queue.csv` | 未確認、確認中、再確認必要な候補の継続一覧。実行ごとのゼロ件で消えません。 |
| `data/review-queue.json` | 同じ候補の詳細。`Evidence` に情報源ごとの点数・製品範囲・修正情報を保持。 |
| `data/review-all.csv` / `.json` | 確認済みを含む全一覧。 |
| `data/review-state.json` | 人の確認状態・メモと根拠を保存する台帳。自動生成 CSV を編集しても台帳には反映されません。 |
| `data/latest.csv` / `.json` | 今回の変更だけ。日時だけの変更、追跡済み候補の条件外への変更も含みます。 |
| `data/runs/<実行ID>/` | 各実行の変更と取得元別の成否を保存。 |
| `data/status.json` | 最新の収集成否、取得件数、未処理件数、更新失敗。 |
| `data/state.json` | 取得元別チェックポイント、前回の内容、重複防止。 |
| `data/pending-commit.json` | 保存中の復旧用ファイル。途中停止時は次回収集が復旧します。手動で削除しないでください。 |
| `data/notify-state.json` | Teams 通知の対象とする最初の実行、通知済みの実行、取得元の成否を読み終えた実行、観測中の取得元の失敗、最後に通知した取得元の失敗、最後の送信結果。Webhook URL は含みません。 |
| `data/notify-start.json` | この出力先で Teams 通知を開始した記録。通知台帳の紛失と初回設定を区別するため、台帳と一緒にバックアップします。 |

CSV は Excel 用に UTF-8 BOM を付けています。JSON は UTF-8 です。CSV の数式として解釈される可能性がある先頭文字には保護用のアポストロフィを付けます。元の文字列は JSON に保存します。

### 一覧の主な列

| 列 | 意味 |
|---|---|
| `Id` | CVE ID。CVE のない勧告は `Advisory:取得元:勧告ID`。 |
| `WorkStatus` | 未確認／確認中／確認済み／再確認必要。 |
| `Status` | 最後に人が指定した確認状態。 |
| `NeedsReview` | 新しい確認・再確認が必要か。 |
| `Revision` | 根拠または人の判断が変わると増える番号。更新時の衝突検出に使います。 |
| `Note` | 人が入力したメモ。 |
| `MaxCvss` | 現在この CVE に対応する保存済み根拠の最大値。自社の環境スコアではありません。 |
| `MeetsThreshold` | 現在の保存済み根拠の中に9以上／Criticalがあるか。 |
| `CurrentMatchState` | 9以上またはCritical／悪用確認（CISA KEV）／現在は条件外／現在の情報なし。 |
| `HasCveLevelCritical` | CVE単位の明示的なCritical評価があるか。 |
| `HasAdvisoryLevelCritical` | 関連する勧告単位のCritical評価があるか。各CVEの個別評価とは区別します。 |
| `ChangeSummary` | スコア変更、修正情報変更、変更内容未確認など。 |
| `Sources` / `Products` / `Urls` | 根拠の情報源、取得できた製品情報、参照先。製品欄が空でも除外しません。 |

同じ CVE は確認一覧で1件にまとめます。異なる情報源の評価・URL・CVSSバージョンは JSON の `Evidence` に分けて残します。1つの Critical 勧告に複数の CVE が列挙されている場合は各 CVE の確認候補に関連づけますが、個々の CVE を Critical と断定しません。

`CurrentMatchState` は、収集できた最新の根拠に基づく表示です。情報源が失敗したときに以前の根拠を削除したり、未修正・修正済みを推定したりしません。取得元の成功日時と `LastObservedUtc` を併せて確認します。

`LastObservedUtc` は、成功した取得元の応答にその記録が最後に含まれていた収集の日時です。内容が変わらない再取得でも進みます。その場合、`Note`・`Revision`・`LastContentChangeUtc`（内容が最後に変わった日時）は変わりません。差分取得の NVD は更新された記録だけを返すため、変更のない NVD の記録では進まないことがあります。取得に失敗した回は進みません。候補一覧から消えた回や、勧告から外れた CVE でも進みません。消えた・外れた日時は内容の変更として `LastContentChangeUtc` に残ります（例：9時に掲載、21時に消失なら、`LastObservedUtc` は9時、`LastContentChangeUtc` は21時）。

## 3. 確認状態を保存する

一覧の内容を確認してから、該当行の `Id` と `Revision` を指定します。以下の ID と数値は例です。

```powershell
.\Set-CriticalReview.ps1 `
  -Id 'CVE-2026-12345' `
  -ExpectedRevision 2 `
  -Status '確認中' `
  -Note '対象製品と利用バージョンを確認中'
```

判断を終えたら、更新後の行に表示された Revision を使います。

```powershell
.\Set-CriticalReview.ps1 `
  -Id 'CVE-2026-12345' `
  -ExpectedRevision 3 `
  -Status '確認済み' `
  -Note '確認結果と根拠URL、確認日を記録'
```

指定できる状態は `未確認`、`確認中`、`確認済み` です。`-Note` を省略すると既存メモを保持し、`-Note ''` で消去します。`確認済み` は修正済みを意味しません。「対象外と判断」「別チケットで対応」などの判断はメモに残します。

`-ExpectedRevision` を指定すると、読んだ後で根拠や他の人のメモが変わっていた場合は保存を拒否します。省略すると実行時点の行に保存するため、通常は指定してください。CSV を開いたまま一覧更新に失敗しても、保存済みの判断は台帳に残り、コマンドは警告と終了コード2を返します。

### 再確認の扱い

Windows PowerShell 5.1 と PowerShell 7 は同じ形式で収集結果を保存します。CVSS の `10` と `10.0`、Red Hat や ALAS のパッケージの並び順だけの違いは同じ内容として扱います。2回目以降は同じ出力先を使うと、評価の変更を追いながら確認状態とメモを保持できます。

| 変化 | 扱い |
|---|---|
| 新規の9以上／Critical、情報源の追加 | 確認一覧へ追加。 |
| 更新日時だけの変更 | 実行履歴へ記録。確認済みを再確認に戻しません。 |
| 点数、評価、影響製品・範囲、修正情報の変更 | メモと人の確認状態を保持し、`NeedsReview=true`。同じ CVE に更新が続いた場合、確認を完了するまで各変更理由を一覧に残します。時系列は実行ID別の履歴で確認できます。 |
| 説明やリンクなど重要性を自動判別できない変更 | 「変更内容未確認」として残します。 |
| 追跡中の CVE・勧告の明示的な格下げ | NVD・Red Hat・Oracle・ALAS が返した新しい評価を保存して再確認に回します。Red Hat の検索結果から消えただけなら、新しいスコアは不明です。 |
| Oracle の改訂で MySQL や CVE の記載が外れた | MySQL の対象製品が外れた場合は製品・スコアの変更を記録します。同じ勧告の改訂版を最後まで正常に読み、追跡中の CVE 自体が外れていた場合も再確認に回し、以前の評価を現在値から外します。掲載終了の理由は不明です。RSS に勧告がない場合や取得に失敗した場合は、掲載終了と判定しません。 |
| Red Hat や CISA KEV の候補スナップショットから消失 | 「取得元の候補一覧から消失・理由未確認」。修正・格下げとは断定しません。初回範囲外として記憶しただけの項目は、この消失だけでは追加しません。 |
| 候補一覧へ再登場 | 再確認へ回します。保存途中の停止から同じ事象を復旧した場合は二重に戻しません。 |
| 勧告と CVE の対応が変化 | 以前の対応関係と根拠を保持し、別の CVE の新スコアを旧 CVE に転記しません。 |

## 4. Teams 通知

### 通知される内容

収集が保存された後、その実行で記録された変更から次の条件をすべて満たすものを1通にまとめて送ります。

- 新規、再登場、または実質的な更新（CVSS・Critical 評価・影響製品・CVE 対応・修正情報・KEV のランサムウェア悪用情報の変更）。説明文やリンクだけの変更は確認一覧で扱い、日時だけの変更は履歴に残します。
- 現在の根拠が CVSS 9.0 以上、Critical、または KEV 掲載のいずれかに該当する。
- 監視対象に関係する（既定）。

| 監視対象 | 判定 |
|---|---|
| RHEL | Red Hat のデータに RHEL の記載がある CVE、または NVD の CPE に `redhat:enterprise_linux` がある CVE |
| Amazon Linux | ALAS2023 の Critical 勧告すべて、または NVD の CPE に `amazon:linux` がある CVE |
| MySQL | Oracle CSAF の MySQL 製品の候補すべて、または NVD の CPE に `mysql` がある CVE。RDS for MySQL への影響は判定しません |

KEV の候補はカタログのベンダー名・製品名に加え、同じ CVE について台帳に残っている現在の製品情報でも照合します。たとえば KEV が上流の製品名のみを記載していても、Red Hat 側にその CVE の RHEL の根拠があれば対象になります。全製品を通知したい場合は `Scope` を `All` に変更します。

KEV の説明文、ランサムウェア悪用情報、対応期限、必要な対策は初回収集から保存し、次回の成功時に比較します。

NVD の新しい CVE は多くの場合まだ CPE（製品情報）がなく、監視対象と判定できません。そのため NVD だけの候補は、CPE が付いた時点（「影響製品・範囲変更」の更新）で通知されることがあります。全製品の候補は従来どおり `review-queue.csv` で確認します。

同じ CVE が複数の取得元から来た場合は1行にまとめ、取得元ごとのリンクを付けます。1通の表示は最大20件で、残りは件数だけを表示します。1通は取得元の失敗欄を含めて Teams の上限内（24,000 バイト以下）に収めます。収まらない場合は、表示する CVE の件数、エラー文の長さの順に減らします（残りの CVE は `review-queue.csv`、各回のエラーは `runs/<実行ID>/status.json` で確認できます）。ALAS の勧告や Oracle の勧告全体の評価による Critical は、確認一覧の `SeverityScope` と同じく「Critical（勧告単位）」と表示し、CVE 単体の Critical と区別します。

**取得元の失敗**は、失敗が始まったときと復旧したときに通知します。同じ失敗が続く間は繰り返しません。収集処理そのものが中断した場合（終了コード1）は毎回通知します。`NotifySourceFailures` を `false` にすると、取得元の失敗・復旧の欄は通知本文に出しません（新しい CVE だけを送ります）。`false` の間も取得元の成否は記録し続け、`true` に戻した後の通知で、その間に始まって続いている失敗を1回（「（日時）の収集から」）、通知済みだった失敗のその間の復旧を1回送ります。

取得に成功しても注意が必要な場合は、候補が0件でも「取得元の警告」を送ります。同じ取得元で同じ警告が続く間は初回だけ届き、内容が変わった場合や、解消後に再発した場合は再度届きます。`NotifySourceFailures=false` は Teams の警告も抑止します。各回の警告全文は `runs/<実行ID>/status.json` の `Warnings`、取得範囲や既知のデータ事情に関する注記は `CoverageNotes` にあります。

Webhook を後から設定すると、その設定後に始まった最初の収集から通知対象になります。利用開始後に `notify-state.json` を紛失すると、Webhook を設定した状態での収集は `-NoNotify` を付けても終了コード `1` で停止します。Webhook を無効にしていても、環境診断で台帳の欠落を確認できます。

送信に失敗した実行は通知済みにせず、次回の通知でまとめて再送します。再送時はレコードごとに最新の状態で判定し、現在も収集条件に該当する候補を送ります。表示するスコアも最新の値です。取得元の失敗・復旧も、未送信の各回の記録（`runs/<実行ID>/status.json`）を古い順に読み直して送ります。

- 次の回が一部の取得元だけを収集した場合も、まだ送れていない失敗は「（日時）の収集から」として送ります。
- 未送信の間に失敗して復旧した取得元は、「一時的な取得失敗（すでに復旧）」として1通にまとめます。複数回の失敗と復旧は取得元ごとに1行で、回数・最初の失敗・最後の復旧・最後のエラーを表示します。
- 復旧した収集では、その時点で公開されている状態を確認します。NVD は前回の確認時刻に基づいて更新期間を検索しますが、返るのは各 CVE の現在の評価です。Oracle は RSS に残っている勧告の現行文書、Red Hat・Amazon Linux・KEV は現在の一覧を読みます。停止中だけ Critical だった CVE や、停止中に掲載・撤回された勧告をすべて復元することはできません。
- 別の収集が保存の途中で止まり、`pending-commit.json` が残っている場合、Teams 送信は保留します。その通知を試みた実行は終了コード `2` で終了し、`operations` の実行記録に `TeamsStatus=Failed`、`ErrorCode=PendingCollectionCommit` が残ります。Windows 監視を登録していると、定期実行では Teams 送信失敗、手動実行ではその回の送信保留が通知されます。次の収集が保存を完了すると、未送信分を再判定します。
- 未送信の回の `status.json` が欠落・破損している場合、その回以降の取得元の失敗・復旧は保留し、収集コマンドは終了コード `2` を返します。読み取れる CVE は先に送信できます。該当する `runs/<実行ID>/status.json` をバックアップから復元すると、次回は保留分から再開します。未処理の `candidates.json` が壊れている場合も、その実行を未送信として保持します。
- 送信できた後は、同じ失敗・復旧を繰り返し送りません。

### Teams 通知台帳を紛失したとき

**未送信分を再送したい場合**は、定期収集を止め、同じ出力先のバックアップから `notify-state.json` を復元します。`notify-start.json` も失った場合は、対応する開始記録も一緒に復元します。

**バックアップがなく、過去の未送信分を放棄して再開する場合**は、次の手順を使います。放棄した回の候補・取得元の警告・失敗・復旧は Teams に再送されません。必要な対応は保存済みの `review-queue.csv` と各回の `runs` で確認できます。

この手順は、開始記録または実行記録から Teams の利用履歴を確認でき、`notify-state.json` が欠落している出力先が対象です。台帳が残っていて内容が壊れている場合は、ファイルを保全してバックアップと照合してください。

1. 定期収集を止め、実行中の収集が終了したことを確認します。
2. 収集タスクの `-OutputDirectory` または手動収集の `Output:` に表示された絶対パスを指定し、対象を確認します。次のパスは例です。

   ```powershell
   $watchOutput = 'C:\CriticalWatch\data\watch'
   .\Reset-CriticalTeamsNotification.ps1 -OutputDirectory $watchOutput -WhatIf
   ```

3. 表示された出力先で過去の未送信分を放棄すると決めたら、次を実行し、確認に応答します。再開コマンドが書き換えるのは Teams 通知の開始記録と台帳です。収集履歴、確認メモ、Windows 監視の実行記録は保持されます。

   ```powershell
   .\Reset-CriticalTeamsNotification.ps1 -OutputDirectory $watchOutput
   ```

4. 完了メッセージを確認して定期収集を再開します。手順3が書き込みの途中で中断した場合は、同じ出力先でもう一度手順3を実行すると、最初に確認した開始位置から復旧を完了します。再開後に始まった収集から、通常の Teams 通知設定が適用されます。その収集でも続いている取得元の警告や失敗は、現在の問題として通知されます。

### 設定手順

**アカウントを先に確認してください。** この Webhook を作成するには、Teams と Power Automate のクラウドフローを使える職場または学校アカウントと、投稿先の組織のチャネルが必要です。個人用 Teams だけを利用する場合は、この章をスキップできます。収集結果は `data/review-queue.csv` で確認し、第6章の Windows 障害通知を登録する場合は `-TeamsRequired` を省略してください。組織の担当者が投稿先の Webhook を用意する場合は、Windows 側の手順2から始めます。[Microsoft のアカウント要件](https://learn.microsoft.com/en-us/power-automate/frequently-asked-questions)

1. **Teams で投稿先のワークフローを作成します。**

   - 通知先に投稿できる職場アカウントで Teams を開き、実際にカードを届けたいチャネル名の［…］→［ワークフロー］を開きます。メニューに見当たらない場合は、左側の［アプリ］で「Workflows」を検索します。
   - テンプレート検索に `webhook` と入力し、**［Webhook アラートをチャネルに送信する］**（Send webhook alerts to a channel）を選びます。呼び出し元を指定する欄があれば **［誰でも（Anyone）］** を選びます。組織内ユーザー・特定ユーザー用のテンプレートは認証トークンが必要で、現在のスクリプトでは投稿できません。組織のポリシーでこの方式が選べない場合は、Teams／Power Platform 管理者に利用可能な方式を確認してください。[トリガーの認証仕様](https://learn.microsoft.com/connectors/teams/#when-a-teams-webhook-request-is-received)
   - Teams 接続のサインインを求められたら、投稿権限のあるアカウントで接続します。投稿先の**チーム名とチャネル名**を確認して保存します。作成完了画面で Webhook URL をコピーし、次の Windows 側の入力に使います。[Microsoft の画面付き手順](https://support.microsoft.com/ja-jp/workflows/send-messages-in-teams-using-incoming-webhooks)

2. **タスクを実行する Windows アカウントで** 次を実行し、URL を貼り付けます。入力は画面に表示されず、Windows DPAPI で暗号化して `%LOCALAPPDATA%\CriticalWatch\teams-webhook.dat` に保存します。保存後にテスト通知を送ります。

```powershell
.\Set-CriticalTeamsWebhook.ps1
```

3. 投稿先のチャネルを開き、テスト通知の PC 名とアカウントを確認します。Critical Watch の `Sent` は、Workflows が HTTP 2xx を返した時点で記録します。その後のチャネルへの配信結果は Power Automate の実行履歴で確認します。投稿が見えない場合は、投稿ステップの結果、接続アカウント、投稿先を確認してください。各自のバナーも必要な場合は、受信者ごとにチャネル名の［…］→［チャネル通知］で設定します。[Teams のチャネル通知の設定](https://support.microsoft.com/ja-jp/teams/teams-channels/manage-channel-notifications-in-microsoft-teams)

```powershell
.\Set-CriticalTeamsWebhook.ps1 -Test     # テスト通知だけ送る
.\Set-CriticalTeamsWebhook.ps1 -Remove   # 保存した URL を削除
.\Collect-Critical.ps1 -NoNotify         # 今回の Teams 投稿を省く。Windows 通知は有効
```

Webhook URL を知っている人は誰でもチャネルに投稿できます。URL をファイル・チケット・チャットに貼らないでください。保存したファイルは、同じ PC の同じ Windows アカウントでしか復号できません。サインアウト中も動かす別アカウントのタスクでは、そのアカウントで手順2を実行します（例：`runas /user:<アカウント> pwsh`）。環境変数 `CRITICAL_WATCH_TEAMS_WEBHOOK_URL` を設定すると、保存ファイルより優先します。

### 通知範囲の変更

`config\notify.json` をコピーして `config\notify.local.json` を作り、そちらを編集します。`notify.local.json` があれば `notify.json` の代わりに使います。Git の管理外なので `git pull` で上書きされません。書かなかった項目は既定値（同梱の `notify.json` と同じ）になります。

```powershell
Copy-Item .\config\notify.json .\config\notify.local.json
notepad .\config\notify.local.json
```

`Copy-Item` でローカル設定を初めて作成し、`notepad` で編集・保存します。すでにローカル設定がある場合は2行目だけ実行すれば、それまでの設定に追記できます。

| 項目 | 意味 |
|---|---|
| `Scope` | `WatchedProducts`（既定、監視対象だけ）または `All`（全製品。NVD を含め1日に数百件になることがあります） |
| `MaxItemsPerMessage` | 1通に表示する件数（1〜50） |
| `NotifySourceFailures` | 取得元の失敗・復旧・警告を Teams に通知するか。既定は `true` |
| `Targets` | 監視対象。`Sources` に書いた取得元の候補はすべて対象、`ProductPatterns`（正規表現、大文字小文字を区別しない）は候補の `Products` に照合 |

例えば Apache HTTP Server を追加する場合は、`Targets` に `{"Name": "Apache httpd", "Sources": [], "ProductPatterns": ["^cpe:2\\.3:a:apache:http_server"]}` を加えます。設定に誤りがあると通知は失敗扱いになり、収集結果は保存されたまま終了コード2を返します。

## 5. 半日に一度のタスク

手動収集の結果を確認してから登録します。同名タスクは上書きしません。Teams 通知を使う場合は、先に第4章の手順2をタスクの実行アカウントで済ませてください。

### サインイン中だけ動かす

```powershell
.\Register-CriticalTask.ps1
.\Test-CriticalEnvironment.ps1 -RequireTask |
  Out-File .\environment-report.json -Encoding utf8
```

既定は登録から約1分後、その後12時間ごとです。登録に使った PowerShell の実行ファイルをタスクでも使用します。サインアウトすると実行されません。

### サインアウト中も動かす構成

組織で利用可能な Windows 実行アカウントを選び、その PC の資格情報入力画面で指定します。既存タスクと別名にしています。**両方式を同時に登録する必要はありません。**

```powershell
$credential = Get-Credential
.\Register-CriticalTask.ps1 -TaskName 'CriticalWatch-Unattended' -Credential $credential
Remove-Variable credential

.\Test-CriticalEnvironment.ps1 -TaskName 'CriticalWatch-Unattended' -RequireUnattended |
  Out-File .\environment-report.json -Encoding utf8
```

`Get-Credential` は入力された資格情報を `PSCredential` として返します。`Register-CriticalTask.ps1` に渡した後、`Remove-Variable` でこのセッションの変数を削除します。

スクリプトはパスワードをファイルやログへ保存しません。Windows Task Scheduler の Password ログオンに渡し、資格情報の管理は Windows が行います。アカウントの権限・バッチログオン・パスワード期限・プロキシなどの影響は実機で確認してください。

無人実行だけログオンエラーになる場合は、管理者に［ローカル セキュリティ ポリシー］または適用中のグループポリシーの［ローカル ポリシー］→［ユーザー権利の割り当て］で、実行アカウントの「バッチ ジョブとしてログオン」と、その拒否設定を確認してもらいます。指定時刻の収集が必要な PC は、Windows の［設定］→［システム］の電源設定で、その時間帯にスリープに入らないようにします。登録スクリプトはスリープ解除を設定しません。[Microsoft のタスク実行権限の確認手順](https://learn.microsoft.com/ja-jp/troubleshoot/windows-server/system-management-components/troubleshooting-task-scheduler-access-denied-error)

PC の電源とネットワークが必要です。スリープ中の実行は保証しません。診断の `UnattendedConfigured` は設定確認の結果であり、無人実行成功を表しません。登録後は対象アカウントがサインアウトした状態でタスクを実行し、`Get-ScheduledTaskInfo` の `LastTaskResult` と `data/status.json` の実行時刻・全取得元の成否を確認してください。

```powershell
Get-ScheduledTaskInfo -TaskName 'CriticalWatch-Unattended' |
  Select-Object LastRunTime, LastTaskResult, NextRunTime
```

`Get-ScheduledTaskInfo` は登録済みタスクの実行情報を読み取り、`Select-Object` は前回実行時刻・前回終了コード・次回予定時刻の3プロパティを取り出します。

診断は実行ポリシーを表示しますが変更しません。スクリプトが組織の実行ポリシーで拒否された場合は、署名や配置許可を含めて管理方針に従ってください。

## 6. 脆弱性の候補と運用障害を Windows 通知で受け取る

監視を登録した利用者には、登録後の収集で監視対象の脆弱性に新規・重要な更新があると、収集回ごとに日本語の Windows 通知が1通届きます。通知には対象件数と代表1件の ID・製品・理由が表示され、KEV の候補があれば代表例に優先されます。その回の全変更は通知にある `runs/<実行ID>/candidates.csv` で確認できます。対象製品は第4章の通知設定で決まります。監視対象の定期タスクに加え、同じ保存先での手動収集も対象です。Teams の Webhook が未設定でも、収集時に `-NoNotify` を付けても Windows 通知は利用できます。

監視タスクは、通知を受け取る利用者のサインイン時と、その後5分ごとに実行記録を確認します。定期収集の未起動・中断・取得失敗や Teams の送信失敗も、次の条件で通知します。

取得元の警告は Windows にも届きます。対象は監視登録後の手動収集と、登録した定期収集です。Teams が未設定でも利用でき、通知に示された実行の `status.json` で詳細を確認できます。

Windows 通知用の対象判定に失敗した場合は、通知設定や該当回の `candidates.json` を確認します。同じ設定ファイルのパスで収集すると、新規候補が0件でも、保存期間内に残っている失敗分を再判定します。後から配信する通知には元の収集日時を表示します。

| 通知の名前 | 内容 | 復旧とみなす時 |
|---|---|---|
| 定期収集が始まっていない | 予定時刻から30分たっても定期収集の起動を確認できない | 次の予定時刻の起動を確認した時 |
| 収集が完了していない | 起動したが終了の記録がない（強制終了、時間切れ、スクリプトを読み込めない等） | 後の定期収集が終了した時 |
| 収集の中断 | 状態ファイルの破損・ロック等で収集が止まった | 収集が最後まで進んだ時 |
| 取得失敗（取得元名） | 取得元ごとの失敗 | その取得元の成功 |
| 一覧ファイルの更新失敗（ファイル名） | CSV・JSON を更新できなかった | 一覧の更新成功 |
| Teams送信失敗 | 収集後の Teams 送信の失敗 | 同じ実行アカウントが同じ送信先（Webhook の設定）へ送信成功 |
| Teams通知が未設定 | `-TeamsRequired` を指定し、定期収集で送信設定がなかった | 送信設定のある定期収集が終了した時 |
| 収集タスクが見つからない／無効／更新待ち／設定が監視と不一致 | 収集タスクの状態 | 解消を確認した時 |
| 監視不能（理由） | 収集タスクや実行記録を読めない、記録や監視台帳の破損 | 読めるようになった時（監視台帳の破損は「一覧を開く」を参照） |

同じ障害が続く間は再通知せず、一覧の回数が増えます。復旧した時に1回通知します。

Teams は、対象0件・送信スキップ・収集成功だけでは復旧としません。復旧は、記録に残した実行アカウント（SID）と送信先の設定ID（Webhook URL から作る、URL を含まない識別子）で照合します。照合するのは、その障害が最初に起きた時のアカウントと送信先です。送信先を変えた後に新しい送信先でも失敗し、その後に新しい送信先で成功した場合も、元の送信先の疎通は未確認として扱います。

| 失敗後の送信成功 | 扱い |
|---|---|
| 同じアカウント・同じ送信先 | 復旧（1回通知） |
| 同じアカウント・別の送信先 | 「Teams送信先の変更」として1回通知し、一覧では解消済み（状態「送信先変更・元の送信先の疎通は未確認」）に移す |
| 別のアカウント | 復旧としない。一覧の状態に「別のアカウントで送信成功、失敗したアカウントでは未確認」 |
| アカウントまたは送信先が記録にない（古い版の記録など） | 一致とはみなさず復旧としない。一覧の状態に「送信成功、送信先またはアカウントを照合できず未確認」 |
| 失敗時に保存した Webhook を読めなかった（送信先が不明。収集の中断を知らせる投稿の失敗を含む） | 同じアカウントの送信成功で復旧。Webhook を読めたのに送信先が記録にない失敗は、照合できないものとして扱います |

未送信の対象がなくなったことが分かった場合は、一覧の状態に「未送信対象は解消、疎通未確認」と表示します。

実行記録が壊れている、または書き換え中で読めない間は「監視不能（実行記録の破損）」とし、読める記録の結果は反映します。読めない記録が関わる判定（その実行の未完了、予定時刻の未起動など）は推測で通知せず、読めるようになってから1回だけ判定します。記録の書き込み時刻が予定時刻より前なら、その予定の記録ではないため判定を止めません。後の実行の結果をすでに反映した後で古い記録が読めるようになった場合は、その記録の失敗・成功を後の実行の結果と時刻順に並べて判定し直します（例：朝の Teams 送信失敗の記録が壊れている間に夜の送信成功を反映し、翌日に朝の記録を修復すると、朝から夜までの障害として発生と復旧を1回ずつ通知します）。最初から順に読んだ場合と同じ最終状態になります。すでに復旧済みの障害の期間は書き換えません。

### 前提：収集タスクを実行記録に対応させる

監視は、収集が出力先の `operations` フォルダー（例：`data\operations\<試行ID>.json`）に書く実行記録を読みます。`Register-CriticalTask.ps1` はタスクの引数に `-ScheduledTaskPath` と `-OperationsVersion 1` を付け、定期収集の実行記録を識別できるようにします。手動実行は `Manual` と記録され、脆弱性の候補通知には使われますが、定期収集の成否判定からは除かれます。実行記録の保存期間は90日です。

**この版より前に登録した収集タスクには、この引数がありません。** 監視では「収集タスク更新待ち」と表示します。既存のタスクは自動では書き換えないため、次の手順で登録し直してください（例は既定のタスク名）。

```powershell
Unregister-ScheduledTask -TaskName 'CriticalWatch' -Confirm:$false
.\Register-CriticalTask.ps1
.\Test-CriticalEnvironment.ps1 -RequireTask |
  Out-File .\environment-report.json -Encoding utf8
```

1行目は指定名の収集タスクを削除します。`-Confirm:$false` は確認プロンプトを省く指定です。2行目で現在のスクリプトと引数を使うタスクを新規登録し、最後の診断で登録結果を読み取ります。

サインアウト中も動かす構成では、`-TaskName 'CriticalWatch-Unattended' -Credential $credential` を付けて登録し直します（第5章）。登録後、`environment-report.json` の `Task.OperationsVersion` が `1` になっていることを確認します。

### 登録

通知を受け取る利用者本人のアカウントで実行します。管理者権限は不要です。先に `-WhatIf` で内容を確認できます。

```powershell
.\Register-CriticalBatchMonitor.ps1 -WhatIf
.\Register-CriticalBatchMonitor.ps1
```

第5章の無人実行例で Teams 未設定も通知する場合は、上の登録コマンドを次に置き換えます。収集先を変更した場合は同じ `-OutputDirectory` も指定します。

```powershell
.\Register-CriticalBatchMonitor.ps1 -TaskPath '\CriticalWatch-Unattended' -TeamsRequired
```

| 引数 | 内容 |
|---|---|
| `-TaskPath` | 監視する収集タスク。既定は `\CriticalWatch`。サインアウト中も動かす構成では `\CriticalWatch-Unattended` |
| `-OutputDirectory` | 収集の出力先。既定はスクリプトと同じフォルダーの `data` |
| `-TeamsRequired` | 定期収集で Teams の送信設定がない場合も障害として通知する |
| `-Remove` | 監視を解除する（後述） |

この利用者だけに、次の3つを登録します。

- 監視タスク `CriticalWatch Monitor <設定の8桁>-<利用者の8桁>`（サインイン時と5分ごと）
- 通知の送信元
- スタートメニューの「Critical Watch 運用状況 (<設定の8桁>)」

監視の記録は `%LOCALAPPDATA%\CriticalWatch\monitor\<設定ID>\` に保存します。同じ収集タスクと出力先で再実行すると、同じ登録を更新します。途中で失敗した場合は、その実行で追加した分だけを取り消します。登録より前の実行記録は通知しません。

タスクスケジューラは PC の全利用者で共有するため、監視タスクの名前には設定と利用者の両方を入れます。同じ PC の複数の利用者が同じ収集を監視しても、タスクは利用者ごとに分かれます。登録と解除で変更するのは、実行アカウントと設定IDがこの利用者・この設定と一致する監視タスクだけです。同じ名前で別の利用者や別の設定のタスク、別の設定のスタートメニュー項目がある場合、登録は何も変更せずに止まり、解除はそれを残して警告を表示します。タスクスケジューラに照会できない、またはタスクの実行アカウントを確認できない場合は、誰のものか分からないため、登録も解除も何も変更せずに止まります。

登録時に収集タスクや実行記録を読めない場合は、注意を表示します。収集タスクを別のアカウントで動かしていて実行記録を読めない時は、表示される `icacls` コマンドで、`operations` フォルダーだけにこの利用者の読み取りを許可してください（フォルダーの管理者に依頼）。出力先全体の権限は広げないでください。

### テスト通知

登録完了時に表示されるコマンドを実行します。

```powershell
.\Watch-CriticalBatch.ps1 -SettingId <登録時に表示された16桁> -TestNotification
```

Windows 11 では、通知を受ける利用者が［設定］→［システム］→［通知］で通知全体をオンにします。テスト通知を一度実行し、送信元「Critical Watch 運用状況」（独自のタスク名では末尾にその名前が付きます）を選び、通知バナーと通知センターへの表示をオンにします。バナーが出ない場合は `Win+N` で通知センターを開き、［応答不可］とその自動ルールを確認してからテストを再実行します。[Windows の通知と応答不可の設定](https://support.microsoft.com/ja-jp/windows/experience/notifications-and-do-not-disturb-in-windows)

### 一覧を開く

スタートメニューの「Critical Watch 運用状況 (<設定の8桁>)」を開きます。開くたびに監視タスク・最後の確認・障害の記録を読み直し、ブラウザーで表示します。Windows 通知を閉じた後や、通知をオフにしている場合もここで確認できます。

```powershell
.\Show-CriticalBatchStatus.ps1
```

| 全体の表示 | 意味 |
|---|---|
| 正常 | 最後の確認で継続中の障害なし |
| 障害あり（N件） | 継続中の障害がある。表で発生時刻・最終確認・回数を確認 |
| 監視の確認が止まっています | 最後の確認から15分以上たっている |
| 監視停止 | 監視タスクが無効または未登録 |
| 監視不能（監視台帳の破損） | `ledger.json` を保全して判定を停止しています。監視の記録フォルダーを控え、バックアップから同じ監視設定の台帳を復元します。監視の解除・再登録は過去の障害記録と未配信通知を失うため、履歴を初期化すると決めた場合に使います |
| Windows通知に未配信があります | Windows に引き渡せていない通知があります。監視状況の未配信一覧と、Windows の通知設定を確認します |
| 未確認 | 監視がまだ1回も確認していない |

一覧には、復旧・解消済み（30日以内。送信先の変更で閉じたものは状態欄に表示）、判定できなかった時間（観測空白）、まだ表示できていない通知の件数も表示します。

### 監視の解除

登録時と同じ `-TaskPath`・`-OutputDirectory` を指定して実行します。

```powershell
.\Register-CriticalBatchMonitor.ps1 -Remove
```

この利用者の監視タスク、スタートメニューの項目、通知の送信元、監視の記録を削除します。収集タスク、収集データ（`data`）、保存した Teams の Webhook はそのまま残します。監視タスクを照会できなかった場合は何も削除せずに中断し（終了コード1）、監視の設定と記録を残します。時間をおいて同じ指定で再実行すると解除できます。

### 監視の限界

- PC の電源が切れている間とスリープ中は、判定も通知もできません。サインアウト中の障害と復旧は、次のサインイン時に、継続中の障害を先に、その後「離席中の障害と復旧」として1通にまとめて知らせます。サインイン後の1回の確認でまとめて読んだ記録も、実行の開始順に反映するため、5分ごとに確認していた場合と同じ状態になります（例：途中で止まった回と、その後に成功した回を同時に読むと、「収集が完了していない」の発生と復旧が両方残り、継続中にはなりません）。
- サインイン中だけ動かす収集タスクでは、収集アカウントがサインアウトしていた間の予定を観測空白として一覧に残し、未起動とはしません。収集アカウントと通知を受け取る利用者が違う場合は、未起動を判定できません（観測空白）。
- サインアウト中も動かす構成で、サインアウト中に予定時刻を過ぎた場合は、サインインしてから30分以内に起動の記録が見つからなければ未起動として通知します。
- タスクスケジューラの履歴（イベントログ `Microsoft-Windows-TaskScheduler/Operational`）が有効なら、手動起動と予定の起動を区別します。履歴が無効な場合、監視が動いていた間の、予定時刻から30分より後の起動は予定の起動とみなしません。
- 監視タスク自体が止まると通知は出ません。一覧を開いた時に「監視の確認が止まっています」または「監視停止」と表示されます。
- Windows が受け付けなかった通知は、5分ごとに約1日再試行します。一覧の未表示件数にも残ります。
- 監視タスクはウィンドウを出さないよう、Windows の `conhost.exe --headless` から Windows PowerShell 5.1 を起動します。

## 7. 取得元と収集の限界

| 取得元 | 取得方法 | 判定・注意点 |
|---|---|---|
| NVD | CVE API 2.0 の更新日時による差分。全製品。 | 公開されている CVSS v2/v3/v4 の評価元別スコアと Critical を確認。NVD 自身の評価だけに限定しません。 |
| Red Hat | Security Data API の Critical、CVSS v3 9以上、CVSS v2 9以上を併合。同じ3条件に `product=Red Hat Enterprise Linux` を付けた一覧も取得。候補一覧を比較。 | Red Hat の全対象製品から収集。RHEL 一覧に含まれる CVE は `Products` が `Red Hat Enterprise Linux` になります。これは Red Hat のデータに RHEL の記載があるという意味で、影響あり・修正済みの区別は CVE ページで確認します。一覧の候補から消えた理由は取得結果だけで断定できません。 |
| Amazon Linux 2023 | ALAS2023 の全公開インデックス。 | 初回は Critical 勧告を各 CVE に関連づけ、以降は重要度の変更も記録します。インデックスは CVSS 数値を提供しません。追跡中の Critical 勧告で影響パッケージが追加・削除されると、影響範囲の変更として通知対象になります。 |
| Oracle MySQL | 公式 CSAF RSS → 掲載 JSON。 | MySQL 製品IDに結びつく個別スコア・重要度を使用。他のOracle製品の高スコアや「Critical Patch Update」という文書名だけでは判定しません。明示的な勧告全体のCriticalは勧告の評価として保持。 |
| CISA KEV（`CISAKEV`） | CISA 公式 GitHub ミラーの JSON カタログ。初回は掲載日 `dateAdded` が収集期間に入る CVE を対象にします。 | 以降は成功した取得時のカタログと比較し、新規掲載、内容変更、追跡中の CVE の掲載終了を検出します。KEV 掲載は実際の悪用の根拠として保存します。CVSS や Critical 評価は他の取得元の根拠を参照できます。 |

KEV と Amazon Linux は日付単位で掲載されるため、初回収集では検索開始日を UTC の日付で丸一日含めます。たとえば対象期間が 12 月 5 日 12:00 UTC からなら、KEV の掲載日、または Amazon Linux の公開日・更新日のいずれかが 12 月 5 日の項目も候補になります。この扱いは、運用中にその取得元を初めて追加したときも同じです。

Red Hat API は `isCompressed=false` を付けると JSON 全体を JSON 文字列として返すため、この1層を展開して読みます。環境診断では `JsonEncodedAsString: true` と表示されます。

NVD は全製品の更新総数が0件だった検索区間を次回も取得します。1区間が12時間未満なら収集結果は `Success` ですが、その空の区間について前回成功時刻を進めません。実行レポートの `CheckedThrough` は今回の検索終了時刻、`LastSuccessUtc` は確認済みの時刻です。手動収集を重ねても、次の検索は未確認の期間を含みます。12時間以上の区間で更新総数が0件なら NVD は取得失敗になります。更新を取得し、監視条件に合う CVE だけが0件だった区間は確認済みになります。未対応の `cvss*` 欄を検出した場合も取得失敗とし、エラーに CVE と欄名を残します。

Oracle は RSS 掲載中の全 CSAF 文書を毎回解析します。初回は期間外の古い候補を比較用に保存し、それ以降は内容の違いを検出します。`cpuoct2025csaf.json` にある既知の日付逆転は、文書・元の両日付・改訂履歴が一致した場合に限り、元の日付と本文を使って評価を続けます。理由は実行レポートの `CoverageNotes` に残ります。他の未確認の日付逆転は取得失敗です。RSS に掲載されていない文書の改訂は観測できません。

Red Hat は CVE を追跡中に6つの検索がすべて空配列を返した場合、取得失敗として前回の候補を保持します。Amazon Linux 2023 の勧告行が0件の応答と CISA KEV の空カタログも取得失敗になります。

Amazon Linux 2 はこの版の ALAS 取得対象に含みません（2026年6月30日にサポート終了）。RDS 固有の影響、パッチ適用状況、利用中のエンジンバージョンは判定しません。公表済みデータを基にするため、未公表・未採点の脆弱性の検出を保証するものでもありません。

更新日時による差分取得は、取得元ごとの前回成功時刻から2時間重ねて取得します。KEV などの一覧形式の取得元は毎回一覧を比較します。取得に失敗した元の成功時刻は進めず、成功した元の結果は保持します。新規取得元の最初の接続失敗後も、保存した初回開始範囲から再試行します。

API キーなしで NVD を利用できます。NVD へのリクエスト間隔は6.5秒以上です。必要なら実行アカウントの環境変数 `NVD_API_KEY` に設定できます。キーは出力・ログへ保存しません。タスクは別のログオンセッションを使うため、対話セッションだけで設定した環境変数を引き継ぐとは限りません。

## 8. 新しい版に更新する

**既存の出力先で Oracle MySQL を監視している場合は、更新後の初回収集前に通知先へ周知してください。** 全文書を評価する版へ初めて更新すると、以前の収集で読み飛ばしていた過去の勧告がまとめて新規候補として通知される場合があります。Teams を利用中に `-NoNotify` で初回収集すると、その分は次に送信を有効にした回の対象になります。通知日と勧告の公開日は異なるため、候補の参照先で公開日を確認してください。

1. タスクを止め、使用中の出力フォルダーをバックアップします。
2. clone したフォルダーで `git pull` を実行します。タスクはこのフォルダーのスクリプトを直接実行します。
3. **旧形式から新規運用を始める場合**は、未作成の出力先で初回収集します。例として `.\Collect-Critical.ps1 -OutputDirectory .\data\watch -NoNotify` を実行すると、収集結果を保存して今回の Teams 投稿を省きます。現行形式で運用中の場合は同じ出力先で手動収集し、前回との差分、確認メモ、未送信通知を引き継ぎます。
4. 全取得元が `Success`、終了コードが `0` であることを確認します。出力先を変えた場合は、収集タスクと Windows 監視を同じ出力先で登録し直します。環境診断でタスクの引数が不正と表示された場合も、第5・6章の手順で該当タスクを登録し直します。確認が済んだらタスクを再開します。

台帳や通知履歴を読み込む際に対応外の形式や必須項目の欠落を検出すると、エラーを記録して該当処理を停止します。新しい出力先を選ぶと、そこに作成した今回以降の履歴を基に差分を判定します。

`git pull` が「ローカルの変更が上書きされる」と表示して止まった場合は、`git status` で変更したファイルを確認します。`config\notify.json` を直接編集していた場合は、内容を `notify.local.json` に移してから `git checkout -- config/notify.json` で元に戻し、もう一度 `git pull` します。

`git status` は作業ツリーとステージの変更を表示します。`git checkout -- config/notify.json` はそのファイルの作業ツリー上の変更を破棄してステージの内容を復元します。`git pull` はリモートの更新を取得し、現在のブランチに統合します。

## 9. 終了コードと障害時

| コマンド | 0 | 1 | 2 |
|---|---|---|---|
| `Collect-Critical.ps1` | 全指定取得元の処理と出力更新に成功し、必要な通知処理が完了 | 状態破損、ロック、復旧用ファイルとの不一致、設定済み Teams の通知開始位置の保存失敗などで中断 | 取得元、生成一覧の更新、Windows 通知用の要約作成、Teams の送信・履歴読み取り、手動・定期実行の記録保存のいずれかが失敗。保存済みの収集結果は保持 |
| `Set-CriticalReview.ps1` | 台帳と一覧の更新成功 | ID・Revision・ロックなどの問題 | 判断は保存済みだが生成一覧の更新に失敗 |
| `Set-CriticalTeamsWebhook.ps1` | 保存・テスト送信・削除に成功 | URL 不正、送信失敗など | 使用しません |
| `Register-CriticalBatchMonitor.ps1` | 登録・解除・`-WhatIf` の完了 | 登録・解除の失敗（登録はその実行で追加した分を取り消し。監視タスクを照会できない場合、解除は何も削除しない） | 使用しません |
| `Watch-CriticalBatch.ps1` | 確認またはテスト通知の完了（別の確認が実行中の場合を含む） | Windows への通知の引き渡しに失敗、台帳の破損、設定・記録のアクセスエラーなど | 使用しません |
| `Test-CriticalEnvironment.ps1` | 指定条件の診断成功 | 指定条件を満たさない（保存した Webhook を復号できない、`notify.json` が不正、`-RequireNotification` 指定時の未設定を含む） | 使用しません |

失敗は0件扱いにしません。NVD のページ情報（`startIndex`・`resultsPerPage`・`totalResults`）が整数で揃っていない応答や、Red Hat の `null`・空の本文・エラー本体も取得失敗として扱います。その取得元の成功時刻は進めず、Red Hat の既存候補を消失扱いにもしません。`status.json` の `Sources[].Error` と実行履歴を見ます。取得に失敗したときは、エラー本文、例外の種類、エラーID、スクリプト名、行番号を保存し、環境診断の `LastCollection.Sources` にも含めます。Red Hat の接続診断は本文の型、Content-Type、Content-Encoding、文字数、JSON のルートプロパティ名も記録します。

ExcelがCSVをロックした場合はCSVを閉じて次回実行します。台帳は保存済みであれば維持されます。収集と確認状態の更新は同じ排他ロックを使います。`state.json` や台帳の JSON が壊れているときは、空の状態で処理を続けず停止します。

保存途中の停止では、復旧用ファイルから履歴・台帳・チェックポイントを整合させて次回処理を続けます。既に出力した履歴ファイルのバイト列を変更せず、失敗した取得元の情報も残します。容量上限や自動削除機能はありません。運用時は出力フォルダー全体のバックアップと容量管理を行ってください。

**収集後の確認先**　取得元の結果は `runs/<実行ID>/status.json`、Teams 送信や Windows 通知用の要約作成を含む実行結果は同じ `RunId` の `operations/*.json` にあります。記録自体を書けなかった場合はコンソールの警告と終了コードを確認してください。Windows への引き渡しは別の監視タスクが行います。第6章の監視状況で確認できます。

**復旧時の注意**　保存済みの履歴と `pending-commit.json` が食い違うと、処理はチェックポイントを進める前に止まります。該当ファイルを保全し、同じ実行のバックアップを照合してください。`notify-state.json` を含め履歴を丸ごと失うと、初回設定と区別できず、過去の未送信分を特定できないことがあります。

## 10. 検証

```powershell
.\Test-CriticalWatch.ps1
```

このコマンドはオフラインテストです。外部データ取得・実機タスク登録・実際の Teams への送信の成功確認とは別です。テスト対象は判定境界、製品ごとのスコア、差分、確認状態保持、格下げ、保存途中の復旧、v1 データの拒否、Teams 通知の選別・まとめ方・再送・失敗と復旧・サイズ上限、実行記録、第6章の監視の判定・通知の重複防止と再表示・登録と解除などです。監視のテストはタスクスケジューラ・スタートメニュー・Windows 通知を置き換え、実際の登録や通知表示は行いません。別プロセスの通常呼び出しテストでは Teams 送信まで通し、Webhook URL が出力に残らないことも確認します。テストは環境変数で偽の Webhook に向けるため、保存済みの実 URL へは送りません。

実施した検証と未確認事項は [VALIDATION.md](VALIDATION.md) にあります。

## 11. 公式資料

- [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities)
- [Red Hat Security Data API](https://access.redhat.com/documentation/en-us/red_hat_security_data_api/1.0/html/red_hat_security_data_api/index)
- [Amazon Linux 2023 セキュリティ通知](https://docs.aws.amazon.com/linux/al2023/ug/alas.html)
- [ALAS2023 インデックス](https://alas.aws.amazon.com/alas2023.html)
- [Oracle CSAF の説明とRSSへのリンク](https://www.oracle.com/security-alerts/cpufaq.html)
- [CISA KEV カタログ](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)・[収集に使う CISA 公式ミラーの JSON](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json)
- [RDS for MySQL バージョン管理資料](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/MySQL.Concepts.VersionMgmt.html)
- [Task Scheduler ログオン方式](https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-logontype)
- [Microsoft Teams：Workflows で受信 Webhook を作成する](https://support.microsoft.com/en-us/office/create-incoming-webhooks-with-workflows-for-microsoft-teams-8ae491c7-0394-4861-ba59-055e33f75498)
