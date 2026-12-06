# Critical Watch v2.2 — 9以上／Critical の収集、確認台帳、Teams 通知

Windows で半日に一度、公開情報を取得する PowerShell スクリプトです。**新しく収集する条件は「公表された CVSS 基本値のいずれかが 9.0 以上、または明示的な Critical 評価」**です。まず広く集め、対象システムへの該当性は後から確認します。収集後、RHEL・Amazon Linux・MySQL に関係する新しい候補と取得元の失敗を Teams に通知できます（第4章）。定期収集や Teams 送信の障害は、この PC の Windows 通知でも受け取れます（第6章）。

| 取得元 | 取得方法 |
|---|---|
| NVD | CVE API 2.0（全製品） |
| Red Hat | Security Data API（RHEL の記載有無も判定） |
| Amazon Linux 2023 | ALAS2023 インデックス |
| Oracle MySQL | 公式 CSAF RSS と JSON |

RHEL、Amazon Linux 2023、RDS for MySQL の資産への影響を自動判定するものではありません。NVD は全製品を対象にします。Oracle の MySQL 情報は上流製品の根拠として保持し、RDS への影響とは区別します。

## 1. 初期設定と動作確認

[Git for Windows](https://gitforwindows.org/) で clone し、そのフォルダーで PowerShell を開きます。ZIP にまとめる必要はありません。Windows PowerShell 5.1 と PowerShell 7 で動作を確認しています。追加の PowerShell モジュールは不要です。

```powershell
git clone https://github.com/2019ok2/critical-watch.git
cd critical-watch
```

タスクは clone したフォルダーのスクリプトを直接実行し、収集結果も既定でその中の `data` に保存します。後から移動しない場所に clone してください。サインアウト中も動かす構成（第5章）では、タスクの実行アカウントがこのフォルダーを読み書きできる場所（例：`C:\Tools\critical-watch`）を選びます。

clone したファイルにはインターネットから取得した印（Zone.Identifier）が付かないため、実行ポリシーが RemoteSigned ならブロックを解除する手順は不要です。スクリプト自身が実行ポリシーを変更・回避する処理はありません。

```powershell
# 収集タスクに使うアカウントと PowerShell で確認
whoami
Get-ExecutionPolicy -List
```

ローカルスクリプトの実行が禁止されている場合、組織管理の PC では管理者に署名・実行許可を確認します。自分で管理する PC で現在の利用者にローカルスクリプトの実行を許可する場合は、使う PowerShell で `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned` を実行します。Windows 通知の監視タスクは Windows PowerShell 5.1 を使うため、収集に PowerShell 7 を使う場合も、通知を受ける利用者の `powershell.exe` で実行ポリシーを確認します。[Microsoft の実行ポリシーの説明](https://learn.microsoft.com/ja-jp/powershell/module/microsoft.powershell.core/about/about_execution_policies)

### 全機能を使う場合の設定順

| 順番 | 誰が、どこで設定するか | 次に進む前の確認 |
|---|---|---|
| 1. 接続と保存先 | 収集用 Windows アカウントで、下記の環境診断を実行 | `Output.Status` が `Writable`、4件の `Sources[].Status` がすべて `Reachable` |
| 2. Teams 通知 | チャネルの担当者が第4章のワークフローを作成し、収集用 Windows アカウントで URL を保存 | 指定したチャネルに「Critical Watch：Teams 通知のテスト」が届く。初回の候補も通知するには収集前に設定する |
| 3. 手動収集と確認台帳 | 同じアカウントで収集し、下記のコマンドで結果を開く | 4取得元すべてが `Success`。候補があれば第3章の手順で確認状態とメモを保存できる |
| 4. 定期収集 | 第5章でサインイン中のみ、またはサインアウト中も動く方式を1つ選んで登録 | 初回の定期実行が完了し、タスクの最終実行結果が `0`、出力先の `status.json` がその回の時刻に更新される |
| 5. Windows 障害通知 | 通知を受ける利用者が第6章で監視を登録。Teams 未設定も検出するには `-TeamsRequired` を付ける | テスト通知が画面に届き、スタートメニューの「Critical Watch 運用状況」で監視の最終確認時刻が更新される |

社内ネットワークでは、収集アカウントから外向きの HTTPS（TCP 443）で `services.nvd.nist.gov`、`access.redhat.com`、`alas.aws.amazon.com`、`www.oracle.com`（フィード内のリンクによっては `oracle.com`）とリダイレクト先に接続できるようにします。Teams 用には第4章で発行した URL のホストへの HTTPS POST も必要です。プロキシを使う場合はタスクの実行アカウントでも接続を確認します。NVD API キーは任意です（第7章）。

```powershell
.\Test-CriticalEnvironment.ps1 | Out-File .\environment-report.json -Encoding utf8
$report = Get-Content .\environment-report.json -Raw -Encoding utf8 | ConvertFrom-Json
$report.Output
$report.Sources | Format-Table Source, Status, HttpStatusCode, Error -Wrap
```

第4章で Teams のテスト投稿を確認したら、手動で一度収集します。初回は直前1日を開始範囲にします。

```powershell
.\Collect-Critical.ps1
$LASTEXITCODE
(Get-Content .\data\status.json -Raw -Encoding utf8 | ConvertFrom-Json).Sources |
  Format-Table Source, Status, Error -Wrap

# 継続して確認する一覧。Excel で確認した後は閉じます。
Invoke-Item .\data\review-queue.csv
```

`environment-report.json` は HTTP 接続、Teams 通知の設定（URL は出力しません）とタスク設定の診断です。HTTP 接続が成功しても、全ページ・全 JSON の解析成功や別アカウントでの実行成功は保証しません。収集後は `data/status.json` の各 `Sources[].Status` と `Status` を確認してください。

初回に30日遡りたい場合は、まだその取得元の成功チェックポイントがない出力先で、以下を使います。

```powershell
.\Collect-Critical.ps1 -InitialLookbackDays 30
```

成功済みの取得元には保存済みチェックポイントを使います。`-InitialLookbackDays` を増やしても既存チェックポイントより前は自動で再取得しません。長期の過去調査は別の `-OutputDirectory` で行います。

出力先を変える場合は、収集・診断・レビュー・タスク登録のすべてに同じ場所を指定してください。

```powershell
.\Collect-Critical.ps1 -OutputDirectory 'D:\CriticalWatchData'
```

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
| `CurrentMatchState` | 9以上またはCritical／現在は条件外／現在の情報なし。 |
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

Windows PowerShell 5.1 と PowerShell 7 は同じ出力先を使えます。CVSS の `10` と `10.0`、Red Hat のパッケージ一覧と ALAS のパッケージ名の並び順は同じ内容として扱います。旧版の台帳は、次にそのレコードを取得したときに保存済みの根拠から比較用ハッシュを更新します。`data` の初期化は不要です。すでに確認待ちに入った行の判断は利用者の台帳に残ります。

| 変化 | 扱い |
|---|---|
| 新規の9以上／Critical、情報源の追加 | 確認一覧へ追加。 |
| 更新日時だけの変更 | 実行履歴へ記録。確認済みを再確認に戻しません。 |
| 点数、評価、影響製品・範囲、修正情報の変更 | メモと人の確認状態を保持し、`NeedsReview=true`。 |
| 説明やリンクなど重要性を自動判別できない変更 | 「変更内容未確認」として残します。 |
| 追跡済みの NVD・Oracle・ALAS の明示的な格下げ | 条件外の値も更新として保存し、再確認へ回します。新規の低スコアを集めることはしません。 |
| Oracle の改訂で、勧告に残る脆弱性の対象製品から MySQL が外れた | 追跡済みのレコードを「MySQL の製品・スコアなし」の更新として保存し、再確認へ回します。以前の MySQL のスコアは現在の根拠として残しません。勧告から脆弱性そのものが消えた場合は、理由を判断できないため更新として扱いません。 |
| Red Hat などの候補スナップショットから消失 | 「取得元の候補一覧から消失・理由未確認」。修正・格下げとは断定しません。初回範囲外として記憶しただけの項目は、この消失だけでは追加しません。 |
| 候補一覧へ再登場 | 再確認へ回します。保存途中の停止から同じ事象を復旧した場合は二重に戻しません。 |
| 勧告と CVE の対応が変化 | 以前の対応関係と根拠を保持し、別の CVE の新スコアを旧 CVE に転記しません。 |

## 4. Teams 通知

### 通知される内容

収集が保存された後、その実行で記録された変更から次の条件をすべて満たすものを1通にまとめて送ります。

- 新規、取得元の候補一覧への再登場、または実質的な更新（CVSS・Critical 評価・影響製品・CVE 対応・修正情報の変更）。説明文やリンクだけの変更、日時だけの変更は送りません。
- 現在の根拠で 9.0 以上または Critical。格下げは送りません（確認一覧には残ります）。
- 監視対象に関係する（既定）。

| 監視対象 | 判定 |
|---|---|
| RHEL | Red Hat のデータに RHEL の記載がある CVE、または NVD の CPE に `redhat:enterprise_linux` がある CVE |
| Amazon Linux | ALAS2023 の Critical 勧告すべて、または NVD の CPE に `amazon:linux` がある CVE |
| MySQL | Oracle CSAF の MySQL 製品の候補すべて、または NVD の CPE に `mysql` がある CVE。RDS for MySQL への影響は判定しません |

NVD の新しい CVE は多くの場合まだ CPE（製品情報）がなく、監視対象と判定できません。そのため NVD だけの候補は、CPE が付いた時点（「影響製品・範囲変更」の更新）で通知されることがあります。全製品の候補は従来どおり `review-queue.csv` で確認します。

同じ CVE が複数の取得元から来た場合は1行にまとめ、取得元ごとのリンクを付けます。1通の表示は最大20件で、残りは件数だけを表示します。1通は取得元の失敗欄を含めて Teams の上限内（24,000 バイト以下）に収めます。収まらない場合は、表示する CVE の件数、エラー文の長さの順に減らします（残りの CVE は `review-queue.csv`、各回のエラーは `runs/<実行ID>/status.json` で確認できます）。ALAS の勧告や Oracle の勧告全体の評価による Critical は、確認一覧の `SeverityScope` と同じく「Critical（勧告単位）」と表示し、CVE 単体の Critical と区別します。

**取得元の失敗**は、失敗が始まったときと復旧したときに通知します。同じ失敗が続く間は繰り返しません。収集処理そのものが中断した場合（終了コード1）は毎回通知します。`NotifySourceFailures` を `false` にすると、取得元の失敗・復旧の欄は通知本文に出しません（新しい CVE だけを送ります）。`false` の間も取得元の成否は記録し続け、`true` に戻した後の通知で、その間に始まって続いている失敗を1回（「（日時）の収集から」）、通知済みだった失敗のその間の復旧を1回送ります。

Webhook を設定した後に最初に始まった収集から通知の対象にします。この開始は収集を始める前に `notify-state.json` に記録するため、その回の通知が設定ファイルの誤りなどで失敗しても、修正後の通知でその回の CVE を1回だけ送ります。それより前に始まった実行は通知済みとして扱います。

送信に失敗した実行は通知済みにせず、次回の通知でまとめて再送します。再送時はレコードごとに最新の状態で判定し、その間に候補一覧から消えたもの・9.0 未満になったものは送りません。表示するスコアも最新の値です。取得元の失敗・復旧も、未送信の各回の記録（`runs/<実行ID>/status.json`）を古い順に読み直して送ります。

- 次の回が一部の取得元だけを収集した場合も、まだ送れていない失敗は「（日時）の収集から」として送ります。
- 未送信の間に失敗して復旧した取得元は、「一時的な取得失敗（すでに復旧）」として1通にまとめます。何度も失敗と復旧を繰り返した場合も取得元ごとに1行で、回数・最初の失敗・最後の復旧・最後のエラーだけを表示します。失敗した期間は、復旧した収集が同じ範囲から取り直しています。
- 未送信の回の `status.json` が読めない（ロック中・破損）場合は、取得元の失敗がなかったとはみなしません。その回以降の取得元の成否は読み取れるようになるまで保留し、読めた後の通知で1回だけ送ります（CVE の通知は保留しません）。保留中に送る通知には、読めない実行IDを表示します。破損したファイルは修復するか取り除くと、その回を成否不明として読み飛ばし、続きの回から送ります。
- 送信できた後は、同じ失敗・復旧を繰り返し送りません。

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

3. 投稿先のチャネルを開き、テスト通知の PC 名とアカウントを確認します。HTTP 成功が表示されても投稿が見えない場合は、Power Automate で対象フローの実行履歴を開き、Teams への投稿ステップの結果、接続アカウント、投稿先を確認します。チャネルに届いていて各自のバナーも必要な場合は、受信者ごとにチャネル名の［…］→［チャネル通知］で新しい投稿の通知先を設定します。[Teams のチャネル通知の設定](https://support.microsoft.com/ja-jp/teams/teams-channels/manage-channel-notifications-in-microsoft-teams)

```powershell
.\Set-CriticalTeamsWebhook.ps1 -Test     # テスト通知だけ送る
.\Set-CriticalTeamsWebhook.ps1 -Remove   # 保存した URL を削除
.\Collect-Critical.ps1 -NoNotify         # この実行だけ通知しない（次回の通知に含まれます）
```

Webhook URL を知っている人は誰でもチャネルに投稿できます。URL をファイル・チケット・チャットに貼らないでください。保存したファイルは、同じ PC の同じ Windows アカウントでしか復号できません。サインアウト中も動かす別アカウントのタスクでは、そのアカウントで手順2を実行します（例：`runas /user:<アカウント> pwsh`）。環境変数 `CRITICAL_WATCH_TEAMS_WEBHOOK_URL` を設定すると、保存ファイルより優先します。

### 通知範囲の変更

`config\notify.json` をコピーして `config\notify.local.json` を作り、そちらを編集します。`notify.local.json` があれば `notify.json` の代わりに使います。Git の管理外なので `git pull` で上書きされません。書かなかった項目は既定値（同梱の `notify.json` と同じ）になります。

```powershell
Copy-Item .\config\notify.json .\config\notify.local.json
notepad .\config\notify.local.json
```

| 項目 | 意味 |
|---|---|
| `Scope` | `WatchedProducts`（既定、監視対象だけ）または `All`（全製品。NVD を含め1日に数百件になることがあります） |
| `MaxItemsPerMessage` | 1通に表示する件数（1〜50） |
| `NotifySourceFailures` | 取得元の失敗・復旧を通知するか。`false` では失敗・復旧の欄を本文に出さない |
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

スクリプトはパスワードをファイルやログへ保存しません。Windows Task Scheduler の Password ログオンに渡し、資格情報の管理は Windows が行います。アカウントの権限・バッチログオン・パスワード期限・プロキシなどの影響は実機で確認してください。

無人実行だけログオンエラーになる場合は、管理者に［ローカル セキュリティ ポリシー］または適用中のグループポリシーの［ローカル ポリシー］→［ユーザー権利の割り当て］で、実行アカウントの「バッチ ジョブとしてログオン」と、その拒否設定を確認してもらいます。指定時刻の収集が必要な PC は、Windows の［設定］→［システム］の電源設定で、その時間帯にスリープに入らないようにします。登録スクリプトはスリープ解除を設定しません。[Microsoft のタスク実行権限の確認手順](https://learn.microsoft.com/ja-jp/troubleshoot/windows-server/system-management-components/troubleshooting-task-scheduler-access-denied-error)

PC の電源とネットワークが必要です。スリープ中の実行は保証しません。診断の `UnattendedConfigured` は設定確認の結果であり、無人実行成功を表しません。登録後は対象アカウントがサインアウトした状態でタスクを実行し、`Get-ScheduledTaskInfo` の `LastTaskResult` と `data/status.json` の実行時刻・全取得元の成否を確認してください。

```powershell
Get-ScheduledTaskInfo -TaskName 'CriticalWatch-Unattended' |
  Select-Object LastRunTime, LastTaskResult, NextRunTime
```

診断は実行ポリシーを表示しますが変更しません。スクリプトが組織の実行ポリシーで拒否された場合は、署名や配置許可を含めて管理方針に従ってください。

## 6. 収集と Teams 送信の障害を Windows 通知で受け取る

半日ごとの収集が始まらない、途中で止まる、取得元や一覧ファイルの更新に失敗する、Teams へ送れない、といった障害を、この PC の Windows 通知で知らせます。監視は収集とは別の、通知を受け取る利用者のタスクで動きます。サインイン中に、サインイン時と5分ごとに確認します。監視が収集を起動したり、Teams へ送信したりすることはありません。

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

監視は、定期収集が出力先の `operations` フォルダー（例：`data\operations\<試行ID>.json`）に書く実行記録を読みます。実行記録は、タスクの引数に `-ScheduledTaskPath` と `-OperationsVersion 1` がある時だけ書かれます。この版の `Register-CriticalTask.ps1` は自動で付けます。手動の `Collect-Critical.ps1` は「手動」として記録し、定期収集の判定には使いません。記録は90日で削除します。

**この版より前に登録した収集タスクには、この引数がありません。** 監視では「収集タスク更新待ち」と表示します。既存のタスクは自動では書き換えないため、次の手順で登録し直してください（例は既定のタスク名）。

```powershell
Unregister-ScheduledTask -TaskName 'CriticalWatch' -Confirm:$false
.\Register-CriticalTask.ps1
.\Test-CriticalEnvironment.ps1 -RequireTask |
  Out-File .\environment-report.json -Encoding utf8
```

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
| 監視不能（監視台帳の破損） | 監視の記録 `ledger.json` を読めない。元のファイルは残し、判定を止めています。調べる場合は `ledger.json` を控えてから、監視を解除して登録し直します（それまでの障害の記録は引き継ぎません） |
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
| Amazon Linux 2023 | ALAS2023 の全公開インデックス。 | 初回対象は勧告の Critical。インデックスにCVSS数値はないため、そこで数値による判定はしません。Critical勧告と各CVEを関連づけます。追跡済み勧告の重要度変更も保持。 |
| Oracle MySQL | 公式 CSAF RSS → 掲載 JSON。 | MySQL 製品IDに結びつく個別スコア・重要度を使用。他のOracle製品の高スコアや「Critical Patch Update」という文書名だけでは判定しません。明示的な勧告全体のCriticalは勧告の評価として保持。 |

Red Hat API は `isCompressed=false` を付けると JSON 全体を JSON 文字列として返すため、この1層を展開して読みます。環境診断では `JsonEncodedAsString: true` と表示されます。

Oracle はフィードに掲載された文書を読み、文書の `current_release_date` を更新範囲として使います。**フィードから消えた文書の改訂、配信元が更新日を変えない改訂、長期間の停止による配信期間外の情報まで完全に取得できるとは保証しません。** 日付が取得できない候補は、古いと推測して除外しません。`current_release_date` が `initial_release_date` より前になっている文書（例：`cpuoct2025csaf.json`）は、その1文書で取得元全体を失敗にせず、遅い方の日付を更新日として使い、警告に残します。

Amazon Linux 2 はこの版の ALAS 取得対象に含みません（2026年6月30日にサポート終了）。RDS 固有の影響、パッチ適用状況、利用中のエンジンバージョンは判定しません。公表済みデータを基にするため、未公表・未採点の脆弱性の検出を保証するものでもありません。

後続実行は取得元ごとの前回成功時刻から2時間重ねて取得します。取得に失敗した元の成功時刻は進めず、成功した元の結果は保持します。新規取得元の最初の接続失敗後も、保存した初回開始範囲から再試行します。

API キーなしで NVD を利用できます。NVD へのリクエスト間隔は6.5秒以上です。必要なら実行アカウントの環境変数 `NVD_API_KEY` に設定できます。キーは出力・ログへ保存しません。タスクは別のログオンセッションを使うため、対話セッションだけで設定した環境変数を引き継ぐとは限りません。

## 8. 新しい版に更新する

1. タスクを止め、`data` フォルダー全体をバックアップします。
2. clone したフォルダーで `git pull` を実行します。`data`、`environment-report.json`、`config\notify.local.json` は Git の管理外なので上書きされません。タスクはこのフォルダーのスクリプトを直接実行するため、登録し直す必要はありません。ただし第6章の監視を使う場合、この版より前に登録した収集タスクは第6章の手順で一度登録し直します。
3. `.\Collect-Critical.ps1` を手動実行し、全取得元が Success、終了コード0であることを確認してからタスクを再開します。

`git pull` が「ローカルの変更が上書きされる」と表示して止まった場合は、`git status` で変更したファイルを確認します。`config\notify.json` を直接編集していた場合は、内容を `notify.local.json` に移してから `git checkout -- config/notify.json` で元に戻し、もう一度 `git pull` します。

**`data` や既存の `runs` を上書き・削除しないでください。** チェックポイント・確認状態・メモはそのまま引き継がれます。

v2 以降の `data`（`state.json` の `SchemaVersion` が 2）に対応しています。v1 の `data` は読み込みません。v1 の `state.json` や実行履歴を見つけると停止し（終了コード1）、それらのファイルは変更しません。v1 から移る場合は、別の `-OutputDirectory` で新しく収集を始めてください。

## 9. 終了コードと障害時

| コマンド | 0 | 1 | 2 |
|---|---|---|---|
| `Collect-Critical.ps1` | 全指定取得元の処理と出力更新に成功（Teams 通知が未設定、または通知に成功） | 状態破損・ロック・書き込みなどで中断 | 取得元の失敗、生成一覧の更新失敗、Teams 通知の失敗（収集結果は保存済み、通知は次回再送）、またはタスク実行で実行記録を保存できなかった（開始の記録だけ失敗した場合も含む。終了の記録には `ErrorStage` を `Record` として残し、記録と終了コードを一致させます） |
| `Set-CriticalReview.ps1` | 台帳と一覧の更新成功 | ID・Revision・ロックなどの問題 | 判断は保存済みだが生成一覧の更新に失敗 |
| `Set-CriticalTeamsWebhook.ps1` | 保存・テスト送信・削除に成功 | URL 不正、送信失敗など | 使用しません |
| `Register-CriticalBatchMonitor.ps1` | 登録・解除・`-WhatIf` の完了 | 登録・解除の失敗（登録はその実行で追加した分を取り消し。監視タスクを照会できない場合、解除は何も削除しない） | 使用しません |
| `Watch-CriticalBatch.ps1` | 確認またはテスト通知の完了（別の確認が実行中で何もしなかった場合を含む） | 設定や監視の記録を読み書きできない等（監視の記録フォルダーの `last-error.json` に種類だけを残す） | 使用しません |
| `Test-CriticalEnvironment.ps1` | 指定条件の診断成功 | 指定条件を満たさない（保存した Webhook を復号できない、`notify.json` が不正、`-RequireNotification` 指定時の未設定を含む） | 使用しません |

失敗は0件扱いにしません。NVD のページ情報（`startIndex`・`resultsPerPage`・`totalResults`）が整数で揃っていない応答や、Red Hat の `null`・空の本文・エラー本体も取得失敗として扱います。その取得元の成功時刻は進めず、Red Hat の既存候補を消失扱いにもしません。`status.json` の `Sources[].Error` と実行履歴を見ます。取得に失敗したときは、エラー本文、例外の種類、エラーID、スクリプト名、行番号を保存し、環境診断の `LastCollection.Sources` にも含めます。Red Hat の接続診断は本文の型、Content-Type、Content-Encoding、文字数、JSON のルートプロパティ名も記録します。

ExcelがCSVをロックした場合はCSVを閉じて次回実行します。台帳は保存済みであれば維持されます。収集と確認状態の更新は同じ排他ロックを使います。`state.json` や台帳の JSON が壊れているときは、空の状態で処理を続けず停止します。

保存途中の停止では、復旧用ファイルから履歴・台帳・チェックポイントを整合させて次回処理を続けます。既に出力した履歴ファイルのバイト列を変更せず、失敗した取得元の情報も残します。容量上限や自動削除機能はありません。運用時は出力フォルダー全体のバックアップと容量管理を行ってください。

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
- [RDS for MySQL バージョン管理資料](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/MySQL.Concepts.VersionMgmt.html)
- [Task Scheduler ログオン方式](https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-logontype)
- [Microsoft Teams：Workflows で受信 Webhook を作成する](https://support.microsoft.com/en-us/office/create-incoming-webhooks-with-workflows-for-microsoft-teams-8ae491c7-0394-4861-ba59-055e33f75498)
