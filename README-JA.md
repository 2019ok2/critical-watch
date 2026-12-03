# Critical Watch v2.2 — 9以上／Critical の収集、確認台帳、Teams 通知

Windows で半日に一度、公開情報を取得する PowerShell スクリプトです。**新しく収集する条件は「公表された CVSS 基本値のいずれかが 9.0 以上、または明示的な Critical 評価」**です。まず広く集め、対象システムへの該当性は後から確認します。収集後、RHEL・Amazon Linux・MySQL に関係する新しい候補と取得元の失敗を Teams に通知できます（第4章）。

RHEL、Amazon Linux 2023、RDS for MySQL の資産への影響を自動判定するものではありません。NVD は全製品を対象にします。Oracle の MySQL 情報は上流製品の根拠として保持し、RDS への影響とは区別します。

## v2.2の変更

| 変更 | 内容 |
|---|---|
| Red Hat の取得失敗を修正 | `isCompressed=false` を付けると Red Hat API は JSON 全体を**JSON 文字列として二重にエンコード**して返します。各行が文字列になり「CVE ID がない行」として失敗していました。この1層を展開します。v2.1 の環境診断で Red Hat が「形式不一致」になるのも同じ原因です。 |
| Oracle の取得失敗を修正 | Oracle 公開の `cpuoct2025csaf.json` は `current_release_date`（10/20）が `initial_release_date`（10/21）より前になっています。この1文書で取得元全体を失敗にせず、遅い方の日付を更新日として使い、警告に残します。 |
| RHEL の記載を判定 | Red Hat の候補は従来どおり全製品から集め、同じ条件に `product=Red Hat Enterprise Linux` を付けた一覧にも含まれる CVE の `Products` に `Red Hat Enterprise Linux` を入れます。 |
| Teams 通知 | 新規・再登場・実質的な更新を、監視対象の製品に絞って Teams Workflows へ送ります。取得元の失敗と復旧も通知します。 |
| Windows PowerShell 5.1 | 環境診断の構文エラーと、確認一覧作成時の `Measure-Object` エラーを修正しました。全テストを 5.1 と 7.6 で実行しています。 |

台帳・チェックポイントの形式は変更していません。既存の `data` をそのまま使えます。v2.1 の修正内容は `FIX-v2.1-JA.md` を参照してください。

## 1. 最初に実行するコマンド

ZIP を展開し、`critical-watch` フォルダーで PowerShell を開きます。コードは Windows PowerShell 5.1 以降を想定しています。追加の PowerShell モジュールは不要です。実行ポリシーを変更・回避する処理はありません。

```powershell
# 実行環境、出力先、4取得元への接続を確認。タスク未登録でも診断できます。
.\Test-CriticalEnvironment.ps1 | Out-File .\environment-report.json -Encoding utf8

# 手動で一度収集。初回は直前1日を開始範囲にします。
.\Collect-Critical.ps1

# 継続して確認する一覧
Invoke-Item .\data\review-queue.csv

# Teams 通知を使う場合（第4章）
.\Set-CriticalTeamsWebhook.ps1

# 半日ごとのタスク登録（第5章）
.\Register-CriticalTask.ps1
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
| `data/notify-state.json` | Teams に通知済みの実行、最後に通知した取得元の失敗、最後の送信結果。Webhook URL は含みません。 |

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

| 変化 | 扱い |
|---|---|
| 新規の9以上／Critical、情報源の追加 | 確認一覧へ追加。 |
| 更新日時だけの変更 | 実行履歴へ記録。確認済みを再確認に戻しません。 |
| 点数、評価、影響製品・範囲、修正情報の変更 | メモと人の確認状態を保持し、`NeedsReview=true`。 |
| 説明やリンクなど重要性を自動判別できない変更 | 「変更内容未確認」として残します。 |
| 追跡済みの NVD・Oracle・ALAS の明示的な格下げ | 条件外の値も更新として保存し、再確認へ回します。新規の低スコアを集めることはしません。 |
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

同じ CVE が複数の取得元から来た場合は1行にまとめ、取得元ごとのリンクを付けます。1通の表示は最大20件で、残りは件数だけを表示します。

**取得元の失敗**は、失敗が始まったときと復旧したときに通知します。同じ失敗が続く間は繰り返しません。収集処理そのものが中断した場合（終了コード1）は毎回通知します。

初めて通知を有効にした実行では、それ以前の実行を通知済みとして扱い、その実行の分から送ります。送信に失敗した実行は通知済みにせず、次回の通知でまとめて再送します。

### 設定手順

1. Teams で通知先チャネルの「…」→「ワークフロー」を開き、テンプレート「Webhook 要求を受信したらチャネルに投稿する」（英語名 *Send webhook alerts to a channel* / *Post to a channel when a webhook request is received*）を作成し、表示された URL をコピーします。旧来の Office 365 コネクタ（Incoming Webhook）は廃止済みのため使いません。
2. **タスクを実行する Windows アカウントで** 次を実行し、URL を貼り付けます。入力は画面に表示されず、Windows DPAPI で暗号化して `%LOCALAPPDATA%\CriticalWatch\teams-webhook.dat` に保存します。保存後にテスト通知を送ります。

```powershell
.\Set-CriticalTeamsWebhook.ps1
```

3. チャネルにテスト通知が届いたことを確認します。以降の `Collect-Critical.ps1` は自動で通知します。

```powershell
.\Set-CriticalTeamsWebhook.ps1 -Test     # テスト通知だけ送る
.\Set-CriticalTeamsWebhook.ps1 -Remove   # 保存した URL を削除
.\Collect-Critical.ps1 -NoNotify         # この実行だけ通知しない（次回の通知に含まれます）
```

Webhook URL を知っている人は誰でもチャネルに投稿できます。URL をファイル・チケット・チャットに貼らないでください。保存したファイルは、同じ PC の同じ Windows アカウントでしか復号できません。サインアウト中も動かす別アカウントのタスクでは、そのアカウントで手順2を実行します（例：`runas /user:<アカウント> pwsh`）。環境変数 `CRITICAL_WATCH_TEAMS_WEBHOOK_URL` を設定すると、保存ファイルより優先します。

### 通知範囲の変更

`config\notify.json` で変更します。

| 項目 | 意味 |
|---|---|
| `Scope` | `WatchedProducts`（既定、監視対象だけ）または `All`（全製品。NVD を含め1日に数百件になることがあります） |
| `MaxItemsPerMessage` | 1通に表示する件数（1〜50） |
| `NotifySourceFailures` | 取得元の失敗・復旧を通知するか |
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

PC の電源とネットワークが必要です。スリープ中の実行は保証しません。診断の `UnattendedConfigured` は設定確認の結果であり、無人実行成功を表しません。登録後は対象アカウントがサインアウトした状態でタスクを実行し、`Get-ScheduledTaskInfo` の `LastTaskResult` と `data/status.json` の実行時刻・全取得元の成否を確認してください。

```powershell
Get-ScheduledTaskInfo -TaskName 'CriticalWatch-Unattended' |
  Select-Object LastRunTime, LastTaskResult, NextRunTime
```

診断は実行ポリシーを表示しますが変更しません。スクリプトが組織の実行ポリシーで拒否された場合は、署名や配置許可を含めて管理方針に従ってください。

## 6. 取得元と収集の限界

| 取得元 | 取得方法 | 判定・注意点 |
|---|---|---|
| NVD | CVE API 2.0 の更新日時による差分。全製品。 | 公開されている CVSS v2/v3/v4 の評価元別スコアと Critical を確認。NVD 自身の評価だけに限定しません。 |
| Red Hat | Security Data API の Critical、CVSS v3 9以上、CVSS v2 9以上を併合。同じ3条件に `product=Red Hat Enterprise Linux` を付けた一覧も取得。候補一覧を比較。 | Red Hat の全対象製品から収集。RHEL 一覧に含まれる CVE は `Products` が `Red Hat Enterprise Linux` になります。これは Red Hat のデータに RHEL の記載があるという意味で、影響あり・修正済みの区別は CVE ページで確認します。一覧の候補から消えた理由は取得結果だけで断定できません。 |
| Amazon Linux 2023 | ALAS2023 の全公開インデックス。 | 初回対象は勧告の Critical。インデックスにCVSS数値はないため、そこで数値による判定はしません。Critical勧告と各CVEを関連づけます。追跡済み勧告の重要度変更も保持。 |
| Oracle MySQL | 公式 CSAF RSS → 掲載 JSON。 | MySQL 製品IDに結びつく個別スコア・重要度を使用。他のOracle製品の高スコアや「Critical Patch Update」という文書名だけでは判定しません。明示的な勧告全体のCriticalは勧告の評価として保持。 |

Oracle はフィードに掲載された文書を読み、文書の `current_release_date` を更新範囲として使います。**フィードから消えた文書の改訂、配信元が更新日を変えない改訂、長期間の停止による配信期間外の情報まで完全に取得できるとは保証しません。** 日付が取得できない候補は、古いと推測して除外しません。

Amazon Linux 2 はこの版の ALAS 取得対象に含みません（2026年6月30日にサポート終了）。RDS 固有の影響、パッチ適用状況、利用中のエンジンバージョンは判定しません。公表済みデータを基にするため、未公表・未採点の脆弱性の検出を保証するものでもありません。

後続実行は取得元ごとの前回成功時刻から2時間重ねて取得します。取得に失敗した元の成功時刻は進めず、成功した元の結果は保持します。新規取得元の最初の接続失敗後も、保存した初回開始範囲から再試行します。

API キーなしで NVD を利用できます。NVD へのリクエスト間隔は6.5秒以上です。必要なら実行アカウントの環境変数 `NVD_API_KEY` に設定できます。キーは出力・ログへ保存しません。タスクは別のログオンセッションを使うため、対話セッションだけで設定した環境変数を引き継ぐとは限りません。

## 7. 旧版から更新する

収集中のタスクを停止してから作業します。既存の `data` フォルダー全体をバックアップし、新しいコード（ルートの `.ps1`、`src`、`config`）に差し替え、同じ出力先で収集してください。**`data` や既存の `runs` を空のサンプルで上書きしないでください。** v2・v2.1からv2.2への更新では、既存のチェックポイント・確認状態・メモをそのまま使用します。v2.2では `src/Notify.ps1` と `config/notify.json` が新たに必要です。

v1 の `state.json` は自動移行し、`state-v1.backup.json` を残します。既存の `runs/*/candidates.json` から確認一覧を作り、成功チェックポイントを引き継ぎます。v1 で初回範囲外として記憶しただけの古い候補は、ハッシュを照合し、変更がないのに一覧へ大量追加されることを防ぎます。

v1 は全項目の以前の内容を保存していません。さらに一部の製品文字列が長さだけでハッシュ化されていたため、同じ文字数の変更など、v1 のハッシュしかない過去の差分は完全に復元できません。v2 では文字列と構造を保持します。JSON の破損を検知したときは、台帳を空にして処理を続けず停止します。

移行後に v1 へ戻す場合は、v2 の `state.json` をそのまま読ませないでください。コードだけでなく、退避した `data` 全体を別の場所に復元して確認します。

## 8. 終了コードと障害時

| コマンド | 0 | 1 | 2 |
|---|---|---|---|
| `Collect-Critical.ps1` | 全指定取得元の処理と出力更新に成功（Teams 通知が未設定、または通知に成功） | 状態破損・ロック・書き込みなどで中断 | 取得元の失敗、生成一覧の更新失敗、または Teams 通知の失敗（収集結果は保存済み、通知は次回再送） |
| `Set-CriticalReview.ps1` | 台帳と一覧の更新成功 | ID・Revision・ロックなどの問題 | 判断は保存済みだが生成一覧の更新に失敗 |
| `Set-CriticalTeamsWebhook.ps1` | 保存・テスト送信・削除に成功 | URL 不正、送信失敗など | 使用しません |
| `Test-CriticalEnvironment.ps1` | 指定条件の診断成功 | 指定条件を満たさない（保存した Webhook を復号できない、`notify.json` が不正、`-RequireNotification` 指定時の未設定を含む） | 使用しません |

v2.1では取得失敗時のエラー本文に加え、例外の種類、エラーID、スクリプト名、行番号を保存し、環境診断の `LastCollection.Sources` にも含めます。Red Hatの接続診断には本文の型、Content-Type、Content-Encoding、文字数、JSONのルートプロパティ名を追加しました。

失敗は0件扱いにしません。`status.json` の `Sources[].Error` と実行履歴を見ます。ExcelがCSVをロックした場合はCSVを閉じて次回実行します。台帳は保存済みであれば維持されます。収集と確認状態の更新は同じ排他ロックを使います。

保存途中の停止では、復旧用ファイルから履歴・台帳・チェックポイントを整合させて次回処理を続けます。既に出力した履歴ファイルのバイト列を変更せず、失敗した取得元の情報も残します。容量上限や自動削除機能はありません。運用時は出力フォルダー全体のバックアップと容量管理を行ってください。

## 9. 検証と同梱例

```powershell
.\Test-CriticalWatch.ps1
```

このコマンドはオフラインテストです。外部データ取得・実機タスク登録・実際の Teams への送信の成功確認とは別です。テスト対象は判定境界、製品ごとのスコア、差分、確認状態保持、格下げ、保存途中の復旧、旧版移行、Teams 通知の選別・まとめ方・再送・失敗と復旧・サイズ上限などです。v2.2では、別プロセスの通常呼び出しテストで Teams 送信まで通し、Webhook URL が出力に残らないことも確認します。テストは環境変数で偽の Webhook に向けるため、保存済みの実 URL へは送りません。

- `example-output/nvd-live-v2.1/`：v2.1を通常の方法で呼び出し、実際に取得したNVD候補199件と成功記録。対象環境への影響件数ではありません。
- `example-output/nvd-live/`：v2で実際に取得した過去のNVD候補と、次回差分0件でも196件の未確認候補を保持した一覧。すべての候補が対象環境に影響するという意味ではありません。
- `example-output/oracle-replay/`：Oracleの公開情報の一部を再構成した入力と生成結果。8.8への改訂とRSSはテスト用であり、実際の公表改訂ではありません。
- `VALIDATION.md`：今回実行した検証と未確認事項。

## 10. 公式資料

- [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities)
- [Red Hat Security Data API](https://access.redhat.com/documentation/en-us/red_hat_security_data_api/1.0/html/red_hat_security_data_api/index)
- [Amazon Linux 2023 セキュリティ通知](https://docs.aws.amazon.com/linux/al2023/ug/alas.html)
- [ALAS2023 インデックス](https://alas.aws.amazon.com/alas2023.html)
- [Oracle CSAF の説明とRSSへのリンク](https://www.oracle.com/security-alerts/cpufaq.html)
- [RDS for MySQL バージョン管理資料](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/MySQL.Concepts.VersionMgmt.html)
- [Task Scheduler ログオン方式](https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-logontype)
- [Microsoft Teams：Workflows で受信 Webhook を作成する](https://support.microsoft.com/en-us/office/create-incoming-webhooks-with-workflows-for-microsoft-teams-8ae491c7-0394-4861-ba59-055e33f75498)
