# Critical Watch

Windows で12時間ごとに公開情報源から重大な脆弱性の情報を集め、前回からの変化を記録して、Teams と Windows 通知で知らせる PowerShell スクリプトです。

次のいずれかに当たる脆弱性を集めます。

- CVSS 基本値のいずれかが 9.0 以上
- 公開元が Critical と評価
- CISA KEV（実際の悪用が確認された脆弱性のカタログ）に掲載。スコアが低くても、未採点でも対象です。

| 取得元 | 取得方法 |
|---|---|
| NVD | CVE API 2.0。全製品を更新日時の差分で取得 |
| Red Hat | Security Data API。RHEL の記載の有無も判定 |
| Amazon Linux 2023 | ALAS2023 インデックス |
| Oracle MySQL | 公式 CSAF RSS と、そこに掲載された JSON |
| CISA KEV | CISA 公式 GitHub ミラーの KEV カタログ（JSON） |

自社の資産（RHEL、Amazon Linux 2023、RDS for MySQL など）が影響を受けるかは判定しません。集めた候補を確認一覧で人が判断し、確認状態とメモを記録します。

Windows PowerShell 5.1 と PowerShell 7 で動作します。追加の PowerShell モジュールは不要です。初めて使う場合は、短い手順をまとめた [使い方](docs/quick-guide.md) から始められます。

## 仕組み

### 1回の収集で行うこと

1. **取得**　取得元ごとに、前回成功した時刻以降（初回は指定した期間）の情報を取得します。一覧全体を返す取得元は、毎回その一覧を読みます。収集条件に当たらない記録は、過去に候補になったことがなければここで除きます。
2. **比較**　記録（取得元と記録IDの組）ごとに、前回保存した内容と比べます。内容が完全に同じ記録は、その回の変更にしません。新規、内容の変化、一覧からの消失、再登場を変更として記録します。
3. **保存**　その回の変更・通知内容・取得元ごとの成否を `runs\<実行ID>\` に保存し、確認一覧と取得元ごとのチェックポイントを更新します。`runs` の各回は後から書き換えません。途中で止まっても、次の収集が復旧用ファイルから同じ内容で保存を完了します。
4. **通知**　保存した通知内容を Teams（第4章）と Windows 通知（第6章）に届けます。届けられなかった回は未送信として残り、次の機会に届けます。

### 変更の種類と扱い

変更はすべて履歴に残しますが、確認待ちに入れるものと通知するものは種類で決まります。

| 変更の種類 | 確認待ちに入る | 通知 |
|---|---|---|
| 新規、再登場 | 入る | する |
| スコア、深刻度（Critical 化を含む）、影響製品、CVE の関連付け、修正情報、KEV のランサムウェア悪用情報の変更 | 入る | する |
| タイトルや説明文など、上の項目以外だけの変更 | 入る | しない |
| 日付だけの変更 | 入らない（確認状態を保つ） | しない |
| 格下げ、一覧からの消失 | 入る | しない |

### 通知の対象

上の表で「通知する」変更のうち、現在の根拠が収集条件を満たし、監視対象に関係するものを通知します。監視対象は通知設定（第4章）で変えられ、全製品を対象にもできます。既定の監視対象は次の3つです。

| 監視対象 | 判定 |
|---|---|
| RHEL | Red Hat のデータに RHEL の記載がある CVE、または NVD の CPE に `redhat:enterprise_linux` がある CVE |
| Amazon Linux | ALAS2023 の Critical 勧告すべて、または NVD の CPE に `amazon:linux` がある CVE |
| MySQL | Oracle CSAF の MySQL 製品の候補すべて、または NVD の CPE に `mysql` がある CVE。RDS for MySQL への影響は判定しません |

- KEV の候補は、カタログのベンダー名・製品名に加え、同じ CVE について確認台帳に残っている現在の製品情報でも照合します。KEV が上流の製品名だけを記載していても、Red Hat 側にその CVE の RHEL の根拠があれば対象になります。
- NVD の新しい CVE は CPE（製品情報）がまだ付いていないことが多く、監視対象と判定できません。NVD だけの候補は、CPE が付いた時点で「影響製品の変更」として通知されることがあります。全製品の候補は確認一覧で確認できます。
- 取得元の失敗と警告は、変更とは別に通知します。

### 届けることの保証と限界

- 通知するかどうかは保存時に1回だけ決め、`runs\<実行ID>\notices.json` に残します。Teams と Windows はこの内容を届けるだけで、後から判定し直しません。後の回で掲載終了や格下げがあっても、まだ届けていない通知は取り消しません。
- 保存した通知内容は、Teams と Windows のそれぞれで、届けるか、届けられなかったことが分かる形で残します。Teams は未送信の回を次の送信でまとめて届け、失敗は終了コード・実行記録・Windows 通知で知らせます。Windows 通知は約1日再試行し、届かなかった分は運用状況の一覧に未配信として表示します。
- 取りこぼすより重複を優先します。台帳を失った場合などには、同じ内容が重複して届くことがあります。例外は、Teams の未送信分を `Reset-CriticalTeamsNotification.ps1` で明示的に放棄した場合です（第4章）。
- 取得元が上書きする情報のうち、収集と収集の間や停止中だけ公開されていた内容（一時的な Critical 評価、すぐに取り下げられた掲載など）は観測できません。
- 通知先ごとの受理記録、初回の比較基準、確認メモの復元を含む次期仕様の設計案は [観測・通知・確認判断の保存設計](docs/superpowers/specs/2026-12-08-notification-history-design.md) にあります。

処理の順序は [シーケンス図](docs/system-sequence.md) で確認できます。

## 1. 導入

### 取得と実行ポリシー

[Git for Windows](https://gitforwindows.org/) で clone し、そのフォルダーで PowerShell を開きます。

```powershell
git clone https://github.com/2019ok2/critical-watch.git
cd critical-watch
```

以降の `.\` はこのフォルダーを指します。定期タスクはこのフォルダーのスクリプトを直接実行し、収集結果も既定でこの中の `data` に保存します。後から移動しない場所に clone してください。サインアウト中も収集する構成（第5章）では、タスクの実行アカウントが読み書きできる場所（例：`C:\Tools\critical-watch`）を選びます。

clone したファイルにはインターネットから取得した印（Zone.Identifier）が付かないため、実行ポリシーが RemoteSigned ならそのまま実行できます。スクリプトが実行ポリシーを変更・回避することはありません。収集に使うアカウントで次を確認します。

```powershell
whoami
Get-ExecutionPolicy -List
```

ローカルのスクリプトを実行できない場合、組織が管理する PC では管理者に署名・実行許可を確認します。自分で管理する PC では、使う PowerShell で `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned` を実行すると、現在の利用者に許可できます。Windows 監視（第6章）は Windows PowerShell 5.1 で動くため、収集に PowerShell 7 を使う場合も、通知を受ける利用者の `powershell.exe` で実行ポリシーを確認してください。[Microsoft の実行ポリシーの説明](https://learn.microsoft.com/ja-jp/powershell/module/microsoft.powershell.core/about/about_execution_policies)

### ネットワーク

収集アカウントから外向きの HTTPS（TCP 443）で、次のホストとそのリダイレクト先に接続できるようにします。プロキシを使う場合は、タスクの実行アカウントでも接続を確認してください。

- `services.nvd.nist.gov`
- `access.redhat.com`
- `alas.aws.amazon.com`
- `www.oracle.com`（フィード内のリンクによっては `oracle.com`）
- `raw.githubusercontent.com`
- Teams を使う場合は、第4章で発行した Webhook URL のホスト（HTTPS POST）

### 環境診断

収集に使うアカウントで実行します。出力先への書き込み、各取得元への HTTP 接続、タスクと Teams の設定を調べ、結果を JSON で返します。Webhook の URL は出力しません。

```powershell
.\Test-CriticalEnvironment.ps1 | Out-File .\environment-report.json -Encoding utf8
$report = Get-Content .\environment-report.json -Raw -Encoding utf8 | ConvertFrom-Json
$report.Output
$report.Sources | Format-Table Source, Status, HttpStatusCode, Error -Wrap
```

`Output.Status` が `Writable`、5件の `Sources[].Status` がすべて `Reachable` なら次に進めます。接続できても、全ページの解析や別アカウントでの実行が成功するとは限りません。収集後に `data\status.json` で取得元ごとの結果を確認してください。

| 引数 | 内容 |
|---|---|
| `-OutputDirectory` | 診断する出力先。収集と同じ場所を指定します |
| `-TaskName` | 診断する収集タスク。既定は `CriticalWatch` |
| `-RequireTask` | 収集タスクが登録済みで、このフォルダーの設定と一致することを成功条件に加えます |
| `-RequireUnattended` | サインアウト中も動く設定（Password ログオン）での登録を成功条件に加えます |
| `-RequireNotification` | Teams の Webhook が使えることを成功条件に加えます |
| `-SkipNetwork` | 取得元への接続を調べません |

### 設定の順番

全機能を使う場合は、次の順に設定します。

| 順番 | 誰が、どこで | 次に進む前の確認 |
|---|---|---|
| 1. 接続と出力先 | 収集用アカウントで環境診断 | `Output.Status` が `Writable`、全取得元が `Reachable` |
| 2. Teams 通知 | チャネルの担当者がワークフローを作成し、収集用アカウントで URL を保存（第4章） | チャネルに「Critical Watch：Teams 通知のテスト」が届く。初回の候補も通知するなら、最初の収集より前に設定する |
| 3. 手動収集 | 収集用アカウントで収集（第2章） | 全取得元が `Success`、終了コード `0` |
| 4. 定期収集 | サインイン中だけ、またはサインアウト中も動く方式を1つ選んで登録（第5章） | 最初の定期実行の終了コードが `0` で、`data\status.json` がその時刻に更新される |
| 5. Windows 通知 | 通知を受ける利用者が監視を登録（第6章） | テスト通知が届き、スタートメニューの「Critical Watch 運用状況」で最終確認時刻が更新される |

## 2. 収集する

### 手動で収集する

```powershell
.\Collect-Critical.ps1
$LASTEXITCODE
(Get-Content .\data\status.json -Raw -Encoding utf8 | ConvertFrom-Json).Sources |
  Format-Table Source, Status, Error -Wrap
Invoke-Item .\data\review-queue.csv
```

`$LASTEXITCODE` は収集の終了コードです（`0` 成功、`1` 中断、`2` 一部失敗。第9章）。失敗した取得元は `status.json` の `Sources` で確認します。最後の行は確認待ちの一覧を開きます。Excel で開いた一覧は、確認が済んだら閉じてください。開いたままだと次の収集で一覧を更新できません。

初回は直前1日を対象にします。2回目以降は取得元ごとの前回の成功時刻から取得します。

| 引数 | 内容 |
|---|---|
| `-OutputDirectory` | 出力先。既定はスクリプトと同じフォルダーの `data`。収集・確認・診断・タスク登録・監視登録で同じ場所を指定します。相対パスは実行時の現在のフォルダーが起点で、タスク登録時は絶対パスにして保存します |
| `-InitialLookbackDays` | チェックポイントがまだない取得元の取得期間（日数、既定1）。成功済みの取得元には効かず、保存済みのチェックポイントより前は再取得しません。過去の調査は別の出力先で行います |
| `-Sources` | 取得元を絞ります（`NVD`、`RedHat`、`AmazonLinux2023`、`OracleMySQL`、`CISAKEV`）。既定は5つすべて |
| `-NoNotify` | 今回の Teams 投稿を省きます。収集結果と通知内容は保存し、Teams を使っていれば、その回は次に送信した時に一緒に届きます。Windows 通知は届きます |
| `-NotifyConfigPath` | 通知設定ファイル。既定は `config\notify.local.json`、なければ `config\notify.json` |
| `-RequestTimeoutSeconds` | 1回の HTTP 要求の待ち時間（10〜300秒、既定60） |
| `-OverlapHours` | 差分取得で前回の成功時刻から重ねて取得する時間（0〜168、既定2） |
| `-NowUtc` | 収集の終了時刻。過去の時点を調べる場合に、別の出力先で使います |

例えば初回だけ30日さかのぼる場合は `.\Collect-Critical.ps1 -InitialLookbackDays 30`、出力先を変える場合は `.\Collect-Critical.ps1 -OutputDirectory 'D:\CriticalWatchData'` とします。

### 出力ファイル

| ファイル | 内容 |
|---|---|
| `data\review-queue.csv` / `.json` | 確認待ち（未確認、確認中、再確認必要）の一覧。収集のたびに作り直し、変更0件の回でも消えません。JSON の `Evidence` には取得元ごとのスコア・製品範囲・修正情報があります |
| `data\review-all.csv` / `.json` | 確認済みを含む全件の一覧 |
| `data\review-state.json` | 人の確認状態・メモと根拠を保存する確認台帳。CSV を編集しても台帳には反映されません |
| `data\latest.csv` / `.json` | 直近の回の変更。日付だけの変更や、候補が条件から外れた変更も含みます |
| `data\runs\<実行ID>\` | 各回の変更（`candidates.csv` / `.json`）、通知内容（`notices.json`）、取得元ごとの成否（`status.json`）。後から書き換えません |
| `data\status.json` | 直近の回の成否、取得件数、確認待ちの件数、一覧の更新失敗 |
| `data\state.json` | 取得元ごとのチェックポイントと、記録ごとの前回の内容 |
| `data\pending-commit.json` | 保存中だけ存在する復旧用ファイル。途中で止まった場合、次の収集がここから保存を完了します。削除しないでください |
| `data\notify-state.json` | Teams 通知の台帳。送信済み・未送信の回、取得元の失敗の状態、最後の送信結果。Webhook の URL は含みません |
| `data\notify-start.json` | この出力先で Teams 通知を始めた記録。台帳の紛失と初回設定を区別するため、台帳と一緒にバックアップします |
| `data\operations\<試行ID>.json` | 手動・定期の各実行の開始と終了、Teams の送信結果、終了コード。Windows 監視が読みます。90日で削除します |

CSV は Excel で開けるよう UTF-8（BOM 付き）で保存し、JSON は UTF-8 です。数式として解釈されうる先頭文字にはアポストロフィを付けます。元の文字列は JSON にあります。

### 確認一覧の主な列

同じ CVE は1行にまとめます。取得元ごとの評価・URL・CVSS のバージョンは、JSON の `Evidence` に分けて残します。

| 列 | 意味 |
|---|---|
| `Id` | CVE ID。CVE のない勧告は `Advisory:取得元:勧告ID` |
| `WorkStatus` | 未確認、確認中、確認済み、再確認必要 |
| `Status` | 最後に人が記録した確認状態 |
| `NeedsReview` | 確認・再確認が必要か |
| `Revision` | 根拠か人の判断が変わるたびに増える番号。確認状態の更新で競合を検出するのに使います |
| `Note` | 人が記録したメモ |
| `MaxCvss` | この CVE の現在の根拠の最大値。自社環境でのスコアではありません |
| `MeetsThreshold` | 現在の根拠に 9.0 以上か Critical があるか |
| `CurrentMatchState` | 9以上またはCritical、悪用確認（CISA KEV）、現在は条件外、現在の情報なし |
| `HasCveLevelCritical` | CVE 単位の Critical 評価があるか |
| `HasAdvisoryLevelCritical` | 関連する勧告単位の Critical 評価があるか。1つの Critical 勧告に複数の CVE が並ぶ場合、各 CVE を Critical とは断定しません |
| `ChangeSummary` | スコア変更、修正情報の変更、変更内容未確認など |
| `Sources` / `Products` / `Urls` | 根拠の取得元、取得できた製品情報、参照先。製品欄が空でも除外しません |
| `LastObservedUtc` | 成功した取得元の応答に、その記録が最後に含まれていた収集の日時 |
| `LastContentChangeUtc` | 内容が最後に変わった日時 |

- `CurrentMatchState` は、取得できた最新の根拠による表示です。取得元が失敗した回に以前の根拠を消したり、修正済みかどうかを推定したりはしません。取得元の成功日時と `LastObservedUtc` も併せて確認します。
- 内容の変わらない再取得では `LastObservedUtc` だけが進み、`Note`・`Revision`・`LastContentChangeUtc` は変わりません。NVD は更新された記録だけを返すため、変更のない NVD の記録では進まないことがあります。取得に失敗した回、一覧から消えた回、勧告から外れた CVE でも進みません。消えた日時は内容の変更として `LastContentChangeUtc` に残ります（例：9時に掲載、21時に消失なら、`LastObservedUtc` は9時、`LastContentChangeUtc` は21時）。

## 3. 確認状態を記録する

一覧で内容を確認したら、その行の `Id` と `Revision` を指定して記録します。次の ID と数値は例です。

```powershell
.\Set-CriticalReview.ps1 -Id 'CVE-2026-12345' -ExpectedRevision 2 -Status '確認中' -Note '対象製品と利用バージョンを確認中'
```

判断を終えたら、更新後の行に表示された `Revision` を使って記録します。

```powershell
.\Set-CriticalReview.ps1 -Id 'CVE-2026-12345' -ExpectedRevision 3 -Status '確認済み' -Note '確認結果、根拠URL、確認日'
```

- 状態は `未確認`、`確認中`、`確認済み` のいずれかです。`確認済み` は「修正済み」の意味ではありません。「対象外と判断」「別チケットで対応」などの判断はメモに残します。
- `-Note` を省くと既存のメモを残し、`-Note ''` で消します。
- `-ExpectedRevision` を指定すると、一覧を読んだ後に根拠や他の人のメモが変わっていた場合は記録せずに終了コード `1` を返します。省くと実行時点の行に記録するため、通常は指定してください。
- 一覧の CSV を開いたままでも、判断は確認台帳に記録されます。一覧を更新できなかった場合は警告を表示し、終了コード `2` を返します。
- 出力先を変えている場合は `-OutputDirectory` も指定します。

### 確認済みの候補が再確認に戻る場合

確認状態とメモは、内容が変わらない限り保ちます。Windows PowerShell 5.1 と PowerShell 7 は同じ形式で保存するため、途中で切り替えても変更にはなりません。CVSS の `10` と `10.0`、Red Hat や ALAS のパッケージの並び順だけの違いも同じ内容として扱います。

| 変化 | 扱い |
|---|---|
| 新規の候補、根拠となる取得元の追加 | 確認一覧に加えます |
| 日付だけの変更 | 履歴に記録し、確認済みのまま保ちます |
| スコア、評価、影響製品・範囲、修正情報の変更 | メモと確認状態を残して再確認に戻します。同じ CVE に変更が続いた場合は、確認を終えるまで各変更理由を一覧に残します。時系列は各回の `runs` で確認できます |
| 説明やリンクなど、重要性を自動で判別できない変更 | 「変更内容未確認」として再確認に戻します |
| 追跡中の CVE・勧告の明示的な格下げ | NVD・Red Hat・Oracle・ALAS が返した新しい評価を保存して再確認に戻します。Red Hat の検索結果から消えただけなら、新しいスコアは不明として扱います |
| Oracle の改訂で MySQL や CVE の記載が外れた | MySQL の製品が外れた場合は製品・スコアの変更として記録します。改訂版を最後まで正常に読めて、追跡中の CVE そのものが外れていた場合も再確認に戻し、以前の評価を現在値から外します。RSS に勧告がない場合や取得に失敗した場合は、掲載終了と判定しません |
| Red Hat や CISA KEV の一覧から消えた | 「取得元の候補一覧から消失・理由未確認」として再確認に戻します。修正や格下げとは断定しません。初回の期間外として記録しただけの項目は、消えても候補にしません |
| 一覧に再び現れた | 再確認に戻します。保存途中の停止から同じ回を復旧した場合は二重に戻しません |
| 勧告と CVE の対応が変わった | 以前の対応と根拠を残し、別の CVE の新しいスコアを元の CVE に移しません |

## 4. Teams 通知

### 設定する

Teams のワークフロー（Power Automate のクラウドフロー）を使える職場・学校アカウントと、投稿先の組織のチャネルが必要です。個人用の Teams だけを使う場合はこの章を飛ばし、確認一覧と Windows 通知（第6章）を使います。その場合、監視の登録で `-TeamsRequired` は付けません。組織の担当者が Webhook を用意する場合は、手順2から始めます。[Microsoft のアカウント要件](https://learn.microsoft.com/en-us/power-automate/frequently-asked-questions)

1. **Teams で投稿用のワークフローを作ります。**
   - 投稿できる職場アカウントで Teams を開き、投稿先のチャネル名の［…］→［ワークフロー］を開きます。見当たらない場合は、左側の［アプリ］で「Workflows」を検索します。
   - テンプレートの検索に `webhook` と入力し、**［Webhook アラートをチャネルに送信する］**（Send webhook alerts to a channel）を選びます。呼び出し元を指定する欄があれば **［誰でも（Anyone）］** を選びます。組織内ユーザーや特定ユーザー向けのテンプレートは認証トークンが必要で、このスクリプトからは投稿できません。組織のポリシーで選べない場合は、Teams／Power Platform の管理者に使える方式を確認してください。[トリガーの認証の仕様](https://learn.microsoft.com/connectors/teams/#when-a-teams-webhook-request-is-received)
   - Teams 接続のサインインを求められたら、投稿できるアカウントで接続します。投稿先のチーム名とチャネル名を確かめて保存し、作成完了の画面に表示される Webhook URL をコピーします。[Microsoft の画面付きの手順](https://support.microsoft.com/ja-jp/workflows/send-messages-in-teams-using-incoming-webhooks)
2. **収集タスクを実行する Windows アカウントで URL を保存します。** 入力は画面に表示されず、Windows DPAPI で暗号化して `%LOCALAPPDATA%\CriticalWatch\teams-webhook.dat` に保存されます。保存後にテスト通知を送ります。

   ```powershell
   .\Set-CriticalTeamsWebhook.ps1
   ```

3. **チャネルでテスト通知を確認します。** PC 名とアカウントが表示されます。Critical Watch はワークフローが HTTP 2xx を返した時点で送信成功（`Sent`）と記録します。チャネルに表示されない場合は、Power Automate の実行履歴で投稿ステップの結果、接続アカウント、投稿先を確認してください。各自にバナーを出すには、受け取る人がチャネル名の［…］→［チャネル通知］で設定します。[チャネル通知の設定](https://support.microsoft.com/ja-jp/teams/teams-channels/manage-channel-notifications-in-microsoft-teams)

```powershell
.\Set-CriticalTeamsWebhook.ps1 -Test     # テスト通知だけを送る
.\Set-CriticalTeamsWebhook.ps1 -Remove   # 保存した URL を削除する
.\Set-CriticalTeamsWebhook.ps1 -NoTest   # テスト通知を送らずに保存する
```

- Webhook URL を知っていれば誰でもチャネルに投稿できます。URL をファイル・チケット・チャットに貼らないでください。
- 保存したファイルは、同じ PC の同じ Windows アカウントでしか復号できません。サインアウト中も動かす別アカウントのタスクでは、そのアカウントで手順2を実行します（例：`runas /user:<アカウント> pwsh`）。
- 環境変数 `CRITICAL_WATCH_TEAMS_WEBHOOK_URL` を設定すると、保存したファイルより優先します。

### 届く内容

収集を保存した後、送る内容があれば1通のカードにまとめて投稿します。

- 同じ CVE を複数の取得元が報告した場合は1行にまとめ、取得元ごとのリンクを付けます。
- 1通に表示するのは最大20件（設定で1〜50件）で、残りは件数だけを表示します。残りの候補は `review-queue.csv` で確認します。
- 1通は Teams の上限内（24,000 バイト以下）に収めます。収まらない場合は、表示する件数、エラー文の長さの順に減らします。各回のエラーの全文は `runs\<実行ID>\status.json` にあります。
- ALAS や Oracle の勧告全体の評価による Critical は「Critical（勧告単位）」と表示し、CVE 単体の Critical と区別します。
- 送れなかった回をまとめて送る場合は、「送信できなかった回を含む N回分の収集です」と表示します。

### 通知範囲を変える

`config\notify.json` をコピーして `config\notify.local.json` を作り、そちらを編集します。`notify.local.json` があれば `notify.json` の代わりに使います。Git の管理外なので `git pull` で上書きされません。書かなかった項目は既定値（同梱の `notify.json` と同じ）になります。

```powershell
Copy-Item .\config\notify.json .\config\notify.local.json   # 初めて作るときだけ
notepad .\config\notify.local.json
```

| 項目 | 意味 |
|---|---|
| `Scope` | `WatchedProducts`（既定。監視対象だけ）または `All`（全製品。NVD を含め1日に数百件になることがあります） |
| `MaxItemsPerMessage` | 1通に表示する件数（1〜50、既定20） |
| `NotifySourceFailures` | 取得元の失敗・復旧・警告を Teams に知らせるか（既定 `true`） |
| `Targets` | 監視対象。`Sources` に書いた取得元の候補はすべて対象になり、`ProductPatterns`（正規表現、大文字・小文字を区別しない）は候補の `Products` と照合します |

例えば Apache HTTP Server を加える場合は、`Targets` に `{"Name": "Apache httpd", "Sources": [], "ProductPatterns": ["^cpe:2\\.3:a:apache:http_server"]}` を追加します。

通知設定は、収集のたびに取得を始める前に読み込みます。設定に誤りがあると、取得元に接続する前に収集を中止して終了コード `1` を返し、Teams を設定していれば中断を投稿します。チェックポイントは進まないため、設定を直した後の収集が同じ期間から取得します。設定の変更は、変更後に保存する回から適用されます。

### 取得元の失敗と警告

- **取得元の失敗**は、失敗が始まった時と復旧した時に通知します。同じ失敗が続く間は繰り返しません。
- **収集の中断**（終了コード `1`）は毎回通知します。
- **取得元の警告**は、取得に成功しても注意が必要な場合に、候補が0件でも送ります。同じ取得元で同じ警告が続く間は最初の1回だけで、内容が変わった場合や、解消後に再発した場合にもう一度送ります。各回の警告の全文は `runs\<実行ID>\status.json` の `Warnings`、取得範囲や既知のデータ事情に関する注記は `CoverageNotes` にあります。
- `NotifySourceFailures` を `false` にすると、失敗・復旧・警告の欄を出さず、脆弱性の情報だけを送ります。その間も取得元の成否は記録し、`true` に戻した後の通知で、その間に始まって続いている失敗と、通知済みだった失敗の復旧を1回ずつ送ります。

### 送れなかった回

送信に失敗した回は送信済みにせず、次の通知で未送信の回をまとめて送ります。

- 各項目は、その回の収集時点で決めた内容です。後の回で掲載終了や格下げがあっても取り消しません。同じ CVE に後の回の判定があれば、スコアと変更内容はその判定で更新します。
- 取得元の失敗・復旧は、未送信の各回の `status.json` を古い順に読み直して求めます。次の回が一部の取得元だけを収集した場合も、まだ送れていない失敗を「（日時）の収集から」として送ります。未送信の間に失敗して復旧した取得元は「一時的な取得失敗（すでに復旧）」として1通にまとめ、取得元ごとに回数・最初の失敗・最後の復旧・最後のエラーを表示します。
- 送れた後は、同じ内容を繰り返しません。
- 別の収集が保存の途中で止まり `pending-commit.json` が残っている間は、Teams 送信を保留します。その通知を試みた実行は終了コード `2` で終わり、実行記録に `TeamsStatus=Failed`、`ErrorCode=PendingCollectionCommit` が残ります。Windows 監視を登録していれば、定期収集では「Teams送信失敗」、手動収集では「手動収集の Teams 送信を保留」として通知されます。次の収集が保存を完了すると、未送信分を送ります。
- 未送信の回の `notices.json` が欠落・破損している場合は送信を止め、その回を未送信のまま残します。判定し直しはしません。バックアップから戻すと、次の通知で送ります。
- 未送信の回の `status.json` が欠落・破損している場合は、その回以降の取得元の失敗・復旧を保留し、読める脆弱性の情報だけを先に送ります。バックアップから戻すと、次の通知で保留分から再開します。
- どちらの欠落・破損でも、収集の終了コードは `2` です。

### 通知の開始と台帳の紛失

Webhook を後から設定すると、設定後に始まった最初の収集から通知の対象になります。それより前の回は送りません。この開始位置は `notify-start.json` に、送信の状態は `notify-state.json` に記録します。

どちらかを失うと、Webhook を設定した状態の収集は `-NoNotify` を付けても終了コード `1` で止まり、台帳を作り直しません。Webhook を無効にしていても、環境診断で台帳の欠落を確認できます。

**未送信分を残したまま再開する場合**は、定期収集を止め、同じ出力先のバックアップから2つのファイルを戻します。

**バックアップがない場合**は、過去の未送信分を放棄して通知をやり直せます。放棄した回の脆弱性・警告・失敗・復旧は Teams に送られません。必要な対応は `review-queue.csv` と各回の `runs` で確認できます。この手順は、`notify-state.json` が欠落していて、開始記録か実行記録から Teams を使っていたことが分かる出力先が対象です。台帳が残っていて内容が壊れている場合は、ファイルを保全してバックアップと照合してください。

1. 定期収集を止め、実行中の収集が終わったことを確認します。
2. 収集タスクの `-OutputDirectory`、または手動収集の `Output:` に表示された絶対パスを指定し、対象を確認します（パスは例です）。

   ```powershell
   $watchOutput = 'C:\CriticalWatch\data\watch'
   .\Reset-CriticalTeamsNotification.ps1 -OutputDirectory $watchOutput -WhatIf
   ```

3. 放棄すると決めたら、`-WhatIf` を外して実行し、確認に応答します。書き換えるのは Teams 通知の開始記録と台帳だけで、収集履歴、確認メモ、実行記録は残ります。途中で中断した場合は、同じコマンドをもう一度実行すると、最初に確認した開始位置で完了します。
4. 完了の表示を確認して定期収集を再開します。再開後に始まった収集から通知されます。その時点でも続いている取得元の警告や失敗は、現在の問題として通知されます。

## 5. 定期収集タスク

手動収集の結果を確認してから登録します。Teams 通知を使う場合は、先にタスクの実行アカウントで第4章の手順2を済ませてください。同じ名前のタスクがある場合は上書きしません。2つの方式のどちらか1つを登録します。

### サインイン中だけ収集する

```powershell
.\Register-CriticalTask.ps1
.\Test-CriticalEnvironment.ps1 -RequireTask | Out-File .\environment-report.json -Encoding utf8
```

登録から約1分後に最初の収集が始まり、その後12時間ごとに動きます（最初の時刻は `-StartAt`、出力先は `-OutputDirectory` で変えられます）。登録に使った PowerShell の実行ファイルをタスクでも使います。サインアウトしている間は動きません。

### サインアウト中も収集する

組織で使える Windows アカウントを選び、その PC の資格情報の入力画面で指定します。

```powershell
$credential = Get-Credential
.\Register-CriticalTask.ps1 -TaskName 'CriticalWatch-Unattended' -Credential $credential
Remove-Variable credential
.\Test-CriticalEnvironment.ps1 -TaskName 'CriticalWatch-Unattended' -RequireUnattended |
  Out-File .\environment-report.json -Encoding utf8
```

- パスワードはファイルやログに保存しません。タスクスケジューラの Password ログオンに渡し、資格情報は Windows が管理します。
- サインアウト中だけログオンエラーになる場合は、管理者に［ローカル セキュリティ ポリシー］（またはグループ ポリシー）の［ユーザー権利の割り当て］で、実行アカウントの「バッチ ジョブとしてログオン」とその拒否設定を確認してもらいます。[タスク実行権限の確認手順](https://learn.microsoft.com/ja-jp/troubleshoot/windows-server/system-management-components/troubleshooting-task-scheduler-access-denied-error)
- PC の電源とネットワークが必要です。スリープ中は動きません。登録スクリプトはスリープ解除を設定しないため、決まった時刻に収集する PC は、その時間帯にスリープしないよう電源設定を変えます。
- 診断の `UnattendedConfigured` は設定を確認した結果で、無人実行の成功を示すものではありません。登録後、実行アカウントがサインアウトした状態でタスクを動かし、結果を確認してください。

```powershell
Get-ScheduledTaskInfo -TaskName 'CriticalWatch-Unattended' |
  Select-Object LastRunTime, LastTaskResult, NextRunTime
```

`LastTaskResult` が `0` で、`data\status.json` の時刻と全取得元の成否が期待どおりなら成功です。

## 6. Windows 通知

監視を登録すると、通知を受ける利用者の PC に、脆弱性の情報と収集の運用障害が Windows 通知で届きます。監視タスクはサインイン時と、その後5分ごとに動きます。Teams の設定や `-NoNotify` に関係なく使えます。

### 届く通知

**脆弱性の情報**　登録後に保存された回ごとに、その回の通知内容（Teams と同じ判定）を1通で届けます。件数と代表1件の ID・製品・理由を表示し、KEV の候補があれば代表に優先します。全変更は通知に示す `runs\<実行ID>\candidates.csv` で確認します。定期収集と、同じ出力先での手動収集の両方が対象です。

- 4回分以上を同時に届けるときは、1通にまとめます。
- 保存中の回（`status.json` がまだない回）は、保存が終わるまで待ちます。
- 保存済みなのに `notices.json` が欠落・破損している回は「監視不能（脆弱性の通知内容を読み取れない）」として知らせ、届けたことにはしません。バックアップから戻すと、次の確認で届けます。
- 監視の記録（監視台帳）を失った場合は、登録後の各回をもう一度届けます。

**取得元の警告**　監視の登録後の手動収集と、監視している定期収集の警告を届けます。詳細は通知に示す回の `status.json` にあります。

**運用障害**　次の障害が起きた時と、復旧した時に1回ずつ知らせます。同じ障害が続く間は繰り返さず、一覧の回数が増えます。

| 通知の名前 | 内容 | 復旧とみなす時 |
|---|---|---|
| 定期収集が始まっていない | 予定時刻から30分たっても起動を確認できない | 次の予定時刻の起動を確認した時 |
| 収集が完了していない | 起動したが終了の記録がない（強制終了、時間切れ、スクリプトを読み込めない等） | 後の定期収集が終了した時 |
| 収集の中断 | 状態ファイルの破損、ロック、通知設定の誤り等で止まった | 収集が最後まで進んだ時 |
| 収集の実行記録を保存できません | 定期収集が開始の記録を保存できなかった | 後の定期収集が記録を保存できた時 |
| 取得失敗（取得元名） | 取得元ごとの失敗 | その取得元の成功 |
| 一覧ファイルの更新失敗（ファイル名） | CSV・JSON を更新できなかった | 一覧の更新の成功 |
| Teams送信失敗 | 収集後の Teams 送信の失敗 | 同じ実行アカウントが同じ送信先へ送信に成功した時（下記） |
| Teams通知が未設定 | `-TeamsRequired` を付けて登録し、定期収集で送信設定がなかった | 送信設定のある定期収集が終了した時 |
| 収集タスクが見つからない／無効／設定が監視と不一致 | 収集タスクの状態 | 解消を確認した時 |
| 監視不能（理由） | 収集タスクや実行記録を読めない、記録・監視台帳・通知内容の破損 | 読めるようになった時（監視台帳の破損は「一覧を開く」を参照） |

### 前提：収集タスクと実行記録

監視は、収集が出力先の `operations` フォルダーに書く実行記録を読みます。`Register-CriticalTask.ps1` はタスクの引数に `-ScheduledTaskPath` を付け、定期収集の記録を見分けられるようにします。手動収集は `Manual` と記録され、脆弱性の通知には使いますが、定期収集の成否の判定には使いません。

収集タスクの引数・トリガー・実行ファイルが `Register-CriticalTask.ps1` の登録内容と違う場合（手で変更した、別の方法で登録した等）、監視は「収集タスクの設定が監視と不一致」と表示し、定期実行を判定しません。次の手順で登録し直します（既定のタスク名の例）。

```powershell
Unregister-ScheduledTask -TaskName 'CriticalWatch' -Confirm:$false
.\Register-CriticalTask.ps1
.\Test-CriticalEnvironment.ps1 -RequireTask | Out-File .\environment-report.json -Encoding utf8
```

サインアウト中も動かす構成では、第5章の `-TaskName` と `-Credential` を付けて登録し直します。登録後、`environment-report.json` の `Task.Issues` が空であることを確認します。

### 登録する

通知を受け取る利用者本人のアカウントで実行します。管理者権限は不要です。`-WhatIf` で内容を先に確認できます。

```powershell
.\Register-CriticalBatchMonitor.ps1 -WhatIf
.\Register-CriticalBatchMonitor.ps1
```

| 引数 | 内容 |
|---|---|
| `-TaskPath` | 監視する収集タスク。既定は `\CriticalWatch`。サインアウト中も動かす構成では `\CriticalWatch-Unattended` |
| `-OutputDirectory` | 収集の出力先。既定はスクリプトと同じフォルダーの `data` |
| `-TeamsRequired` | 定期収集で Teams の送信設定がない場合も障害として通知します |
| `-Remove` | 監視を解除します |

例えば、サインアウト中も動かす構成で Teams の未設定も障害として通知するには `.\Register-CriticalBatchMonitor.ps1 -TaskPath '\CriticalWatch-Unattended' -TeamsRequired` とします。

この利用者だけに次の3つを登録し、監視の記録を `%LOCALAPPDATA%\CriticalWatch\monitor\<設定ID>\` に保存します。

- 監視タスク `CriticalWatch Monitor <設定の8桁>-<利用者の8桁>`（サインイン時と5分ごと）
- 通知の送信元「Critical Watch 運用状況」
- スタートメニューの「Critical Watch 運用状況 (<設定の8桁>)」

同じ収集タスクと出力先で再実行すると、監視の開始時刻と記録を保ったまま同じ登録を更新します。途中で失敗した場合は、その実行で追加した分だけを取り消します。登録より前の回は通知しません。

タスクスケジューラは PC の全利用者で共有するため、監視タスクの名前に設定と利用者の両方を入れています。同じ収集を複数の利用者が監視しても、タスクは利用者ごとに分かれます。登録と解除が変更するのは、実行アカウントと設定 ID がこの利用者・この設定と一致するものだけです。同じ名前で別の利用者や別の設定のタスク・スタートメニュー項目がある場合、登録は何も変えずに止まり、解除はそれを残して警告します。タスクスケジューラに照会できない場合も、登録・解除とも何も変えずに止まります。

収集タスクを別のアカウントで動かしていて実行記録を読めない場合は、登録時に表示される `icacls` コマンドで、`operations` フォルダーだけにこの利用者の読み取りを許可します（フォルダーの管理者に依頼）。出力先全体の権限は広げないでください。

### テスト通知

登録の完了時に表示されるコマンドを実行します。

```powershell
.\Watch-CriticalBatch.ps1 -SettingId <登録時に表示された16桁> -TestNotification
```

Windows 11 では、［設定］→［システム］→［通知］で通知全体をオンにし、送信元「Critical Watch 運用状況」（独自のタスク名では末尾にその名前が付きます）のバナーと通知センターへの表示をオンにします。バナーが出ない場合は `Win+N` で通知センターを開き、［応答不可］とその自動ルールを確認してからもう一度試します。[Windows の通知と応答不可の設定](https://support.microsoft.com/ja-jp/windows/experience/notifications-and-do-not-disturb-in-windows)

### 一覧を開く

スタートメニューの「Critical Watch 運用状況 (<設定の8桁>)」を開くと、監視タスク・最後の確認・障害の記録を読み直してブラウザーで表示します。通知を閉じた後や、通知をオフにしている場合もここで確認できます。コマンドでは `.\Show-CriticalBatchStatus.ps1` で開けます（`-SettingId` で設定を1つに絞れます）。

| 全体の表示 | 意味 |
|---|---|
| 正常 | 最後の確認で、続いている障害なし |
| 障害あり（N件） | 続いている障害がある。表で発生時刻・最終確認・回数を確認します |
| 監視の確認が止まっています | 最後の確認から15分以上たっている |
| 監視停止 | 監視タスクが無効または未登録 |
| 監視不能（監視台帳の破損） | `ledger.json` を保全して判定を止めています。監視の記録フォルダーを控え、バックアップから同じ設定の台帳を戻します。監視の解除・再登録は過去の障害の記録と未配信の通知を失うため、履歴を初期化すると決めた場合だけ使います |
| Windows通知に未配信があります | Windows に渡せていない通知があります。一覧の未配信と Windows の通知設定を確認します |
| 未確認 | 監視がまだ1回も確認していない |

一覧には、30日以内に復旧・解消した障害、判定できなかった時間（観測空白）、まだ表示できていない通知の件数も表示します。

### 解除する

登録時と同じ `-TaskPath`・`-OutputDirectory` を指定して実行します。

```powershell
.\Register-CriticalBatchMonitor.ps1 -Remove
```

この利用者の監視タスク、スタートメニューの項目、通知の送信元、監視の記録を削除します。収集タスク、収集データ、保存した Webhook は残ります。監視タスクを照会できなかった場合は何も削除せずに終了コード `1` で止まり、時間をおいて同じ指定で再実行すると解除できます。

### Teams 送信失敗の復旧の判定

Teams 送信失敗は、対象0件、送信の省略、収集の成功だけでは復旧としません。失敗した時の実行アカウント（SID）と送信先の設定 ID（Webhook URL から作る、URL を含まない識別子）を記録し、障害が最初に起きた時のものと照合します。

| 失敗後の送信成功 | 扱い |
|---|---|
| 同じアカウント・同じ送信先 | 復旧として1回通知します |
| 同じアカウント・別の送信先 | 「Teams送信先の変更」として1回通知し、一覧では解消済み（送信先変更・元の送信先の疎通は未確認）にします。送信先を変えた後に新しい送信先でも失敗し、その後成功した場合も、元の送信先は未確認のままです |
| 別のアカウント | 復旧としません。一覧に「別のアカウントで送信成功、失敗したアカウントでは未確認」と表示します |
| アカウントか送信先が記録にない（SID を取得できなかった記録など） | 復旧としません。一覧に「送信成功、送信先またはアカウントを照合できず未確認」と表示します |
| 失敗時に保存した Webhook を読めなかった（送信先が不明） | 同じアカウントの送信成功で復旧とします |

未送信の対象がなくなったことが分かった場合は、一覧に「未送信対象は解消、疎通未確認」と表示します。

### 実行記録を読めないとき

実行記録が壊れている、または書き換え中で読めない間は「監視不能（実行記録の破損）」とし、読める記録の結果は反映します。読めない記録が関わる判定（その回の未完了、予定時刻の未起動など）は推測で通知せず、読めるようになってから1回だけ判定します。記録の書き込み時刻が予定時刻より前なら、その予定の記録ではないため判定を止めません。

後の回の結果を反映した後で古い記録が読めるようになった場合は、時刻順に並べて判定し直し、最初から順に読んだ場合と同じ状態にします。例えば、朝の Teams 送信失敗の記録が壊れている間に夜の送信成功を反映し、翌日に朝の記録を直すと、朝から夜までの障害として発生と復旧を1回ずつ通知します。すでに復旧した障害の期間は書き換えません。

### 監視の限界

- PC の電源が切れている間とスリープ中は、判定も通知もできません。サインアウト中の障害と復旧は、次のサインイン時に、続いている障害を先に、その後「離席中の障害と復旧」として1通にまとめて知らせます。まとめて読んだ記録も実行の開始順に反映するため、5分ごとに確認した場合と同じ状態になります。
- サインイン中だけ動かす収集タスクでは、収集アカウントがサインアウトしていた間の予定を観測空白として一覧に残し、未起動とはしません。収集アカウントと通知を受け取る利用者が違う場合は、未起動を判定できません（観測空白）。
- サインアウト中も動かす構成で、サインアウト中に予定時刻を過ぎた場合は、サインインから30分以内に起動の記録が見つからなければ未起動として通知します。
- タスクスケジューラの履歴（イベントログ `Microsoft-Windows-TaskScheduler/Operational`）が有効なら、手動の起動と予定の起動を区別します。無効な場合、監視が動いていた間の、予定時刻から30分より後の起動は予定の起動とみなしません。
- 監視タスク自体が止まると通知は出ません。一覧を開くと「監視の確認が止まっています」か「監視停止」と表示されます。
- Windows が受け付けなかった通知は、5分ごとに約1日再試行します。一覧の未配信の件数にも残ります。
- 監視タスクはウィンドウを出さないよう、`conhost.exe --headless` から Windows PowerShell 5.1 を起動します。

## 7. 取得元ごとの仕様と限界

| 取得元 | 取得方法 | 判定と注意点 |
|---|---|---|
| NVD | CVE API 2.0 の更新日時による差分。全製品 | 公開されている CVSS v2/v3/v4 の評価元別スコアと Critical を確認します。NVD 自身の評価だけに限りません |
| Red Hat | Security Data API で Critical、CVSS v3 9以上、CVSS v2 9以上の一覧を併合。同じ条件に `product=Red Hat Enterprise Linux` を付けた一覧も取得し、候補一覧を前回と比べます | 全製品から収集します。RHEL の一覧に含まれる CVE は `Products` が `Red Hat Enterprise Linux` になります。これは RHEL の記載があるという意味で、影響の有無や修正済みかは CVE のページで確認します。一覧から消えた理由は取得結果だけでは断定できません |
| Amazon Linux 2023 | ALAS2023 の全公開インデックス | Critical の勧告を各 CVE に関連付け、以降は重要度の変更も記録します。インデックスに CVSS の数値はありません。追跡中の勧告で影響パッケージが増減すると、影響範囲の変更として通知の対象になります |
| Oracle MySQL | 公式 CSAF RSS に掲載中の全文書を毎回解析 | MySQL の製品 ID に結びつく個別のスコア・重要度を使います。他の Oracle 製品の高スコアや「Critical Patch Update」という文書名だけでは判定しません。勧告全体の明示的な Critical は勧告単位の評価として保持します |
| CISA KEV | CISA 公式 GitHub ミラーの JSON カタログ | 初回は掲載日（`dateAdded`）が期間に入る CVE を対象にし、以降はカタログ全体を前回と比べて、新規掲載、内容の変更、追跡中の CVE の掲載終了を検出します。説明文、ランサムウェア悪用情報、対応期限、必要な対策を保存します。CVSS や Critical の評価は他の取得元の根拠を使います |

- **重ねて取得**　差分で取得する取得元は、前回の成功時刻から2時間重ねて取得します。取得に失敗した取得元の成功時刻は進めず、成功した取得元の結果は保存します。新しく加えた取得元が最初の接続で失敗しても、保存した初回の開始時刻から取り直します。
- **停止後の収集**　停止から復旧した収集は、その時点で公開されている状態を読みます。NVD は前回の確認時刻以降に更新された CVE を検索しますが、返るのは各 CVE の現在の評価です。Oracle は RSS に残っている勧告の現行文書、Red Hat・Amazon Linux・KEV は現在の一覧を読みます。停止中だけ Critical だった CVE や、停止中に掲載・撤回された勧告は復元できません。
- **日付単位の取得元**　KEV と Amazon Linux は日付単位で掲載されるため、初回は検索開始日の UTC の1日全体を含めます。例えば対象期間が 12 月 5 日 12:00 UTC からなら、KEV の掲載日か Amazon Linux の公開日・更新日が 12 月 5 日の項目も候補になります。運用中に取得元を加えた時も同じです。
- **NVD の0件の区間**　全製品の更新が0件だった検索区間は、次回も取得し直します。区間が12時間未満なら収集は `Success` ですが、その区間について成功時刻を進めません。12時間以上の区間で0件なら取得失敗にします。更新を取得して、条件に合う CVE だけが0件だった区間は確認済みになります。実行結果の `CheckedThrough` は今回の検索の終わり、`LastSuccessUtc` は確認が済んだ時刻です。未対応の `cvss*` 欄を見つけた場合も取得失敗にし、CVE と欄名をエラーに残します。
- **Oracle の日付**　初回は期間外の古い候補も比較用に保存し、以降は内容の違いを検出します。`cpuoct2025csaf.json` の既知の日付の逆転は、文書・元の両日付・改訂履歴が一致した場合に限り、元の日付と本文で評価を続け、理由を `CoverageNotes` に残します。それ以外の日付の逆転は取得失敗にします。RSS に掲載されていない文書の改訂は観測できません。
- **空の応答**　Red Hat で CVE を追跡中に6つの検索がすべて空だった場合は、取得失敗にして前回の候補を保ちます。Amazon Linux 2023 の勧告が0行の応答と、KEV の空のカタログも取得失敗です。
- **Red Hat の応答形式**　Red Hat API は `isCompressed=false` を付けると JSON 全体を JSON 文字列として返すため、この1層を展開して読みます。環境診断では `JsonEncodedAsString: true` と表示されます。
- **NVD API キー**　なくても使えます。NVD への要求は6.5秒以上の間隔を空けます。キーを使う場合は、実行アカウントの環境変数 `NVD_API_KEY` に設定します。タスクは別のログオンセッションで動くため、対話セッションだけで設定した環境変数は引き継がれないことがあります。キーは出力やログに保存しません。
- **対象外**　Amazon Linux 2（2026年6月30日にサポート終了）、RDS 固有の影響、パッチの適用状況、利用中のエンジンのバージョンは扱いません。公表済みのデータを使うため、未公表・未採点の脆弱性の検出は保証しません。

## 8. 最新版に更新する

常に最新版で運用します。以前の版のデータや登録を読み替える処理はありません。タスクの引数は版によって変わることがあるため、更新のたびに収集タスクと Windows 監視も最新のスクリプトで登録し直します。

1. 収集タスクを止め、使っている出力フォルダーをバックアップします。
2. clone したフォルダーで `git pull` を実行します。
3. 収集タスクを登録し直します（第6章「前提：収集タスクと実行記録」の手順。サインアウト中も動かす構成では第5章の指定を付けます）。
4. Windows 監視を使っている場合は、通知を受ける利用者が登録時と同じ指定で `.\Register-CriticalBatchMonitor.ps1` を実行します。
5. 同じ出力先で手動収集し、全取得元が `Success`、終了コードが `0` であることを確認します。

保存形式が変わる更新の後に以前の出力先を使うと、収集が終了コード `1` で止まる、Teams 送信が失敗する、Windows 監視が「監視不能（脆弱性の通知内容を読み取れない）」を通知する、のいずれかの障害として現れます。元のファイルは変更しません。その場合は、まだない出力先で収集を始め（例：`.\Collect-Critical.ps1 -OutputDirectory .\data\watch -NoNotify`）、収集タスクと Windows 監視をその出力先で登録し直します。以前の出力先の監視は、その出力先を指定した `-Remove` で解除します。以前の出力先は参照用に残せますが、確認メモと未送信の通知は新しい出力先に引き継がれません。

`git pull` が「ローカルの変更が上書きされる」と表示して止まった場合は、`git status` で変更したファイルを確認します。`config\notify.json` を直接編集していた場合は、内容を `notify.local.json` に移してから `git checkout -- config/notify.json` で元に戻し、もう一度 `git pull` します。

## 9. 終了コードと障害対応

| コマンド | 0 | 1 | 2 |
|---|---|---|---|
| `Collect-Critical.ps1` | 全取得元の処理、出力の更新、必要な通知処理がすべて成功 | 状態ファイルの破損、ロック、復旧用ファイルとの不一致、通知設定の誤り、Teams 通知の台帳・開始記録の問題などで中断 | 取得元、一覧の更新、Teams の送信・台帳の読み取り、実行記録の保存のいずれかが失敗。保存した収集結果は残ります |
| `Set-CriticalReview.ps1` | 台帳と一覧の更新に成功 | ID・Revision・ロックなどの問題 | 判断は記録したが一覧の更新に失敗 |
| `Set-CriticalTeamsWebhook.ps1` | 保存・テスト送信・削除に成功 | URL の誤り、送信失敗など | 使いません |
| `Register-CriticalBatchMonitor.ps1` | 登録・解除・`-WhatIf` が完了 | 登録・解除の失敗（登録はその実行で追加した分を取り消し、照会できない場合の解除は何も削除しない） | 使いません |
| `Watch-CriticalBatch.ps1` | 確認またはテスト通知が完了（別の確認が実行中だった場合を含む） | Windows への通知の受け渡しの失敗、台帳の破損、設定・記録へのアクセスエラーなど | 使いません |
| `Test-CriticalEnvironment.ps1` | 指定した条件の診断に成功 | 指定した条件を満たさない（保存した Webhook を復号できない、通知設定の誤り、`-RequireNotification` 指定時の未設定を含む） | 使いません |
| `Reset-CriticalTeamsNotification.ps1` | 再開が完了、または `-WhatIf` | 対象外の出力先（台帳が残っている等）、確認した後の開始記録の変化、ロック、書き込みの失敗など | 使いません |

**失敗を0件扱いにしない**　NVD のページ情報（`startIndex`・`resultsPerPage`・`totalResults`）がそろっていない応答や、Red Hat の `null`・空の本文・エラー本体は取得失敗にします。その取得元の成功時刻は進めず、Red Hat の既存の候補を消失扱いにもしません。取得に失敗した時は、エラーの本文、例外の種類、エラー ID、スクリプト名、行番号を `status.json` の `Sources[].Error` などに保存し、環境診断の `LastCollection.Sources` にも含めます。Red Hat の接続診断は、本文の型、Content-Type、Content-Encoding、文字数、JSON のルートの項目名も記録します。

**ファイルの破損**　`state.json`、確認台帳、通知台帳などの JSON が壊れている場合や、既存の出力先で必要なファイルが欠けている場合は、空の状態で続けずに止まります。ファイルを保全し、同じ出力先のバックアップと照合してください。

**保存の途中で止まった場合**　次の収集が復旧用ファイルから、変更・通知内容・確認台帳・チェックポイントの保存を完了します。保存済みの各回のファイルの内容は変えません。保存済みの内容と復旧用ファイルが食い違うと、チェックポイントを進める前に止まります。

**一覧のロック**　Excel が CSV を開いたままだと一覧を更新できず、終了コード `2` になります。CSV を閉じて次の収集を待つか、もう一度収集します。収集と確認状態の記録は同じ排他ロックを使います。

**結果の確認先**　取得元の結果は `runs\<実行ID>\status.json`、その回の通知内容は同じフォルダーの `notices.json`、Teams 送信を含む実行の結果は同じ `RunId` の `operations\*.json` にあります。記録自体を書けなかった場合は、コンソールの警告と終了コードを確認します。Windows への受け渡しの状況は、第6章の一覧で確認します。

**バックアップと容量**　容量の上限や自動削除はありません（実行記録の90日を除く）。出力フォルダー全体のバックアップと容量の管理を行ってください。`notify-state.json` を含めて履歴を丸ごと失うと、初回の設定と区別できず、過去の未送信分を特定できないことがあります。

## 10. スクリプト一覧

| スクリプト | 処理 | 実装 |
|---|---|---|
| `Collect-Critical.ps1` | 1回収集し、前回と比べた変更・通知内容・確認台帳・チェックポイントを保存して、Teams に通知します | `src\Core.ps1`、`src\Notify.ps1`、各取得元の `src\*.ps1` |
| `Set-CriticalReview.ps1` | 確認状態とメモを確認台帳に記録し、一覧を作り直します | `src\Review.ps1` |
| `Test-CriticalEnvironment.ps1` | 出力先、取得元への接続、タスク、Teams の設定を診断して JSON で返します | `src\Environment.ps1` |
| `Set-CriticalTeamsWebhook.ps1` | Webhook URL を暗号化して保存し、テスト通知を送ります | `src\Notify.ps1` |
| `Reset-CriticalTeamsNotification.ps1` | 台帳を失った出力先で、過去の未送信分を放棄して Teams 通知をやり直します | `src\Notify.ps1` |
| `Register-CriticalTask.ps1` | 12時間ごとの収集タスクをタスクスケジューラに登録します | `src\Environment.ps1` |
| `Register-CriticalBatchMonitor.ps1` | 通知を受ける利用者に Windows 監視を登録・解除します | `src\MonitorSetup.ps1` |
| `Watch-CriticalBatch.ps1` | 監視タスクから動き、実行記録と通知内容を読んで Windows に通知します | `src\BatchMonitor.ps1`、`src\WindowsNotification.ps1` |
| `Show-CriticalBatchStatus.ps1` | 監視の状況の一覧（HTML）を作って開きます | `src\MonitorSetup.ps1`、`src\BatchMonitor.ps1` |
| `Test-CriticalWatch.ps1` | 全スクリプトを構文解析し、`tests\Test-*.ps1` を順に実行します | `tests\` |

## 11. テスト

```powershell
.\Test-CriticalWatch.ps1
```

外部への通信をしないオフラインのテストです。取得元の応答、Teams、Windows 通知、タスクスケジューラ、スタートメニューは置き換え、実際の登録や通知の表示は行いません。Teams の送信先は環境変数で偽の URL に向けるため、保存済みの Webhook には送りません。全テストが成功すると `PASS: all offline validation suites` と表示します。確認している内容と、実機・実通信での確認の範囲は [VALIDATION.md](VALIDATION.md) にあります。

## 12. 公式資料

- [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities)
- [Red Hat Security Data API](https://access.redhat.com/documentation/en-us/red_hat_security_data_api/1.0/html/red_hat_security_data_api/index)
- [Amazon Linux 2023 セキュリティ通知](https://docs.aws.amazon.com/linux/al2023/ug/alas.html)・[ALAS2023 インデックス](https://alas.aws.amazon.com/alas2023.html)
- [Oracle CSAF の説明と RSS](https://www.oracle.com/security-alerts/cpufaq.html)
- [CISA KEV カタログ](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)・[収集に使う CISA 公式ミラーの JSON](https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json)
- [RDS for MySQL のバージョン管理](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/MySQL.Concepts.VersionMgmt.html)
- [タスクスケジューラのログオン方式](https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-logontype)
- [Microsoft Teams：Workflows で受信 Webhook を作成する](https://support.microsoft.com/en-us/office/create-incoming-webhooks-with-workflows-for-microsoft-teams-8ae491c7-0394-4861-ba59-055e33f75498)
