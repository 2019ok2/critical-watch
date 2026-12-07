# 検証結果 — Critical Watch v2.2

## 2026年12月7日　保存中断・相対パス・対象パッケージ・初回収集の検証

Windows PowerShell 5.1 と PowerShell 7 で `.\Test-CriticalWatch.ps1` を実行し、どちらも全20テスト群が終了コード `0` で完了しました。収集には一時フォルダーと模擬応答を使い、Teams と Windows の通知はテスト用の受信先で確認しました。

| 再現した条件 | 確認した結果 |
|---|---|
| 同じ出力先で一方の収集が新しい MySQL の KEV を保存中に中断し、もう一方が Teams 通知を開始 | 投稿0件、通知台帳は同一、終了コードは `2`。実行記録に `TeamsStatus=Failed` と `ErrorCode=PendingCollectionCommit` が残った。次回の収集で保存を完了すると、元の KEV が1回だけ届いた |
| 上記の手動実行を Windows 監視が読み取り、初回の配信に失敗 | 同じ通知 ID で再試行して1件を引き渡し、次の監視では0件。定期実行の送信保留は通常の Teams 送信失敗として1回通知された |
| PowerShell でフォルダーを移動し、空白を含む相対パスで収集・確認メモ保存 | 収集履歴、実行記録、通知台帳、確認メモが指定先に揃った。プロセス起動時の別フォルダーへの書き込みは0件 |
| Critical の ALAS 勧告でパッケージを変更し、再取得 | Windows の通知対象と Teams の模擬投稿が各1件。同じ内容を再取得すると追加通知は0件で、確認済みのまま。タイトルだけの編集は確認一覧に記録された |
| 初回の検索開始が 12 月 2 日 21:00 UTC（日本時間 12 月 3 日 06:00） | 12 月 2 日付の KEV と同日更新の ALAS は候補に含まれた。時刻付きの取得元では開始1秒前を除外し、開始時刻ちょうどの候補を含めた |

## 2026年12月7日　取りこぼしと未送信履歴の検証（`53851d0`）

| 条件 | 確認した結果 |
|---|---|
| NVD の手動収集で短時間の検索が繰り返し0件 | 収集は成功。前回成功時刻を保持し、次も同じ開始位置から検索。更新を実際に取得し、すべて条件外だった回はチェックポイントが進んだ |
| NVD の検索期間を120日で分割し、最後の6時間だけ更新総数が0件 | 先頭120日分までを確認済みとして保存。残りの検索区間が12時間になっても0件なら取得失敗となり、その区間を保留 |
| NVD の12時間以上の検索で更新総数が0件、または未知の CVSS 欄がある | NVD は取得失敗。前回成功時刻を保持し、次の正常な応答で同じ期間から候補を取得 |
| Oracle が過去の日付の文書を訂正、または RSS に後から掲載 | 初回に古い候補を比較用に保存し、2回目以降は日付据え置き・過去日付の変更も検出。同一内容の再取得では重複せず、RSS から消えただけの文書は削除扱いにしない |
| Teams が候補を受け付けず、未送信のまま `notify-state.json` だけが消失 | 次回の通常の収集は取得元へ接続する前に終了コード `1` で停止。台帳名を含むエラーが出て、チェックポイントと通知開始記録の内容は同一。初めて Webhook を設定した保存先では初期化できた |
| テスト用の収集先で、台帳紛失後に明示的な再開を実行 | `-WhatIf` では変更なし。再開後の模擬投稿には新しい CVE と継続中の警告が含まれ、放棄した CVE と解消した警告は含まれなかった。収集履歴、確認台帳、実行記録は元と同じ内容 |
| 再開コマンドの台帳書き込み、または有効化の直前に中断 | 通常収集は停止。専用コマンドを再実行すると最初の開始位置から復旧した。復旧済みの台帳で再実行すると終了コード `1` となり、内容を保持 |
| 候補0件で取得元に警告、同じ警告が継続、解消後に再発 | Windows と Teams の模擬受信先で初回と再発を確認。同じ警告の継続では再通知0件。送信失敗後に警告が消えても、Teams は保存済みレポートから未送信分を再送 |
| 追跡中の Red Hat に対する6検索がすべて空配列 | 取得失敗となり、追跡中の CVE を一斉に掲載終了扱いにしない |

実通信では、日付逆転の扱いを変更した後に Oracle の公式 RSS から CSAF 33文書を再取得し、MySQL の条件に合うレコードを38件取得しました。`CPUOct2025csaf` の事情は `CoverageNotes` に1件あり、取得元の警告は0件でした。同じ日付のまま CVE のスコアが変わった場合は、テストデータで Teams の模擬受信先に更新が届きました。NVD の実通信では、日本時間12月6日11:00から12月7日01:00までの約14時間で、全製品の更新60件、条件に合うレコード2件でした。件数はいずれも取得時点の値です。

修正後に Windows PowerShell 5.1 と PowerShell 7 で `.\Test-CriticalWatch.ps1` を実行し、両方とも全19テスト群が終了コード `0` で完了しました。台帳の紛失・復旧には一時ディレクトリを使用し、Teams と Windows の通知は模擬送信で確認しました。

12月6日に空の保存先から2回収集した結果と、Critical の格上げ・格下げ・再昇格に障害を重ねた試験の結果は、[新規運用の検証記録](docs/fresh-start-validation.md) にまとめました。

## 旧形式の自動変換を削除した後の確認

新しい一時フォルダーで収集を開始し、2回目以降はそのフォルダーを使いました。旧形式を誤って指定した場合の試験にも、一時フォルダー内に作ったデータを使いました。

| 条件 | 確認した結果 |
|---|---|
| 確認済みの CVE を同じ内容でもう一度取得 | 重複通知の対象にならず、確認状態とメモを保持 |
| 評価が Critical に昇格し、格下げを経て再び昇格 | 各変更が履歴に残り、再昇格が通知対象になった |
| 現行形式で保存中に中断し、もう一方の PowerShell で再開 | 5.1 から 7、7 から 5.1 の両方向で、保存済み履歴の内容と確認メモを保持して復旧 |
| 旧形式のハッシュ、KEV の必須項目の欠落、不完全な復旧用ファイル・通知台帳 | 対応する読み込み処理がエラーを返し、元のファイルを保持 |

Windows PowerShell 5.1 と PowerShell 7 で `.\Test-CriticalWatch.ps1` を実行し、どちらも全18テスト群が成功しました（終了コード `0`）。外部サイトの応答、Teams 投稿、Windows 通知にはテスト用の入力と送信先を使いました。

## 2026年12月6日　異常を成功扱いしていないかの監査

前回の `data/teams-dummy/status.json` は18:06開始、4取得元とも成功、候補0件でした。ただし Oracle の日付逆転を遅い方の日付で補った警告がありました。実行記録は Teams が `Skipped` で、この回の対象に CISA KEV は含まれていません。通常出力 `data/status.json` に残る別の12月3日実行は、Red Hat・Oracle の取得失敗で `Partial`、終了コード `2` です。

### 異常を与えて確認した結果

| 検証した異常 | 修正後の挙動 |
|---|---|
| NVD・Red Hat のページ重複や壊れたスコア、ALAS の途中で切れた表や勧告に混じるエラー行、KEV の公称件数と配列長の不一致 | その取得元は `Failed`。成功時刻と既存候補を保持し、他の取得元の結果は保存する |
| Oracle の公開日と更新日が逆転、本文の UTF-8 が不正 | 日付の大小だけで更新日を決めない。既知の2025年10月文書は、公開日・更新日・唯一の改訂日がすべて確認期間の同じ側にある場合だけ範囲外とする。文字コードの例外は過去2文書の確認済みの氏名のバイト列だけで、それ以外のバイトは UTF-8 として厳密に読む |
| 未対応の取得方式、配列でない候補、重複した候補ID | 取得元の失敗を記録し、既存候補の消失や新しいチェックポイントを記録しない |
| 復旧用ファイルと保存済みの候補・実行結果が矛盾、既存の出力先からチェックポイントや確認台帳が欠落 | 処理を停止し、不一致の履歴と復旧用ファイルを保持する。担当者は同じ実行のバックアップと照合できる |
| 手動実行の記録が書けない、候補0件で通知設定が不正、設定済み Teams の最初の通知開始位置を書けない | 記録・通知対象判定の失敗は終了コード `2`。通知開始位置の保存失敗は収集前に `1` で中断する |
| Teams の未送信履歴が欠落・破損、設定が不正、送信先が拒否 | 失敗を実行記録に残す。取得元の履歴を読めない間も、送信できた CVE と保留となった取得元の履歴を区別し、修復後に保留分を再処理する |
| Windows の配信拒否、監視記録の破損、ロックファイルへのアクセス拒否、監視の登録途中の失敗 | 配信失敗・台帳破損は監視コマンドが `1` を返す。運用状況に未配信や判定不能を表示する。登録に失敗した場合は以前の設定・台帳を保持する |
| 通知台帳や直近の収集結果が不正 | `Test-CriticalEnvironment.ps1 -SkipNetwork` でも `ChecksFailed`、終了コード `1` |

### 通常の収集コマンドでの実測

22:15〜22:16（日本時間）に、新規の検証用出力先で次のコマンドを実行しました。

```powershell
.\Collect-Critical.ps1 -NoNotify -OutputDirectory .\data\audit-20261206-failure-handling -RequestTimeoutSeconds 45
```

| 取得元 | 判定 | 取得元で条件に合った件数 | 今回の新規・更新 |
|---|---|---:|---:|
| NVD | Success | 42 | 42 |
| Red Hat | Success | 4,167 | 1 |
| Amazon Linux 2023 | Success | 30 | 0 |
| Oracle MySQL | Success | 0 | 0 |
| CISA KEV | Success | 1,814 | 0 |

実行IDは `20261206T131520120Z-b49a7493`。候補43件、終了コード `0`、実行記録は `Finished`、Teams は `Skipped` でした。5取得元のチェックポイント、実行ID別の履歴、実行記録を照合しました。Oracle の既知の2025年文書は今回の期間外だったことが警告に残っています。

Windows PowerShell 5.1 と PowerShell 7.6.10 で `.\Test-CriticalWatch.ps1` を実行し、17テスト群が通過しました。外部への Teams 投稿と Windows のバナー表示は模擬配信で検証しました。配信元が形式・件数のどちらにも矛盾のないまま項目を省いた場合、受信側のデータだけでは誤配信か正規の削除かを確定できません。

## 2026年12月3日〜5日の検証記録

以下は当時の版を利用者の Windows 11 Pro 実機で検証した記録です。文字コード処理を含む旧版の挙動は、12月6日の監査で上記のとおり更新しています。

## オフラインテスト

Windows PowerShell 5.1.26100 と PowerShell 7.6.10 の両方で `Test-CriticalWatch.ps1` を実行し、全スクリプトの構文解析と16のテスト群がすべて成功、終了コード0でした（12月5日、バッチ監視の追加と、そのレビューで指摘された9件の修正後）。出力は両版で同じです。

```text
Amazon Linux 2023 advisory extraction tests passed.
PASS: batch monitor first missed run at 30 minutes, manual and late runs, forced stops, launches without records, user-triggered starts, access problems, resume grace, interactive sign-out, per-source recovery, Teams failure and recovery rules, webhook changes, disabled and outdated tasks, stable ids, one late reading after an absence, damaged records held until repaired
PASS: core bootstrap, old-CVE update, deduplication, CSV safety, failure checkpoint, invalid NVD and Red Hat responses, partial failure, locking, corrupt-state handling
PASS: entry point invoked twice in a clean child process; four real adapters, saved candidates, checkpoints and scope isolation
PASS: environment assessment, stored collection errors, response diagnostics, and platform guards
PASS: legacy fingerprint migration, engine switches (including ALAS package order), preserved decisions and real changes
PASS: HTTP byte/string decoding, Latin-1 fallback for bodies that are not UTF-8, raw gzip rejection, BOM handling and original exception preservation
PASS: batch monitor delivery once per failure and recovery, absence summary order, restart after stops before and after Windows accepts, retry limit, busy lock, damaged ledger, toast tag and escaping
PASS: batch monitor registration plan, -WhatIf, repeated registration, rollback of partial registration, access notes without permission changes, monitor stopped, list escaping, closed-failure reasons, removal keeping the collector and its data, shortcut sender id, two users on one collector, foreign tasks and Start menu items left alone
PASS: Teams notification selection, grouping, retry, latest state of unsent runs, severity scope, Red Hat vector changes, failure/recovery, unsent source failures and recoveries, failures turned off, first run with an invalid config, start saved before collecting, size limit, config, local config override and transport
NVD adapter tests passed.
PASS: operations records for scheduled and manual runs, Teams failure after a saved collection, nothing to send, config errors, aborted runs and record failures, a start record that alone failed, read back by the batch monitor
PASS: Oracle MySQL RSS discovery, scoped CSAF scores, dates, evidence, product corrections and failures
PASS: scalar normalization, tracked downgrades, human edit conflicts, CVE associations and interrupted commit recovery
Red Hat adapter tests passed.
PASS: review queue retention, source merging, timestamp classification, recheck, notes, revisions, replay, advisory scope, unsupported version 1 data, last observation of unchanged records and locking
PASS: all offline validation suites
```

上の一覧のほかに、登録の試験が `-WhatIf` の確認メッセージを2行表示します。このメッセージの言語は PowerShell の版によって異なります（7 は日本語、5.1 は英語）。

5.1 での実行により、v2.1 から残っていた次の3点を見つけて修正しました。v2.1 は 5.1 では構文解析の段階で止まっていました。

- `src/Environment.ps1`：`else` のない `if` をハッシュテーブルの値に使っていたため、5.1 で構文エラー。
- `src/Review.ps1`：5.1 の `Measure-Object -Property` はハッシュテーブルのキーを読めず、確認一覧の最大 CVSS 計算で失敗。
- ルートの4スクリプト（`Collect-Critical.ps1`、`Test-CriticalEnvironment.ps1`、`Set-CriticalReview.ps1`、`Register-CriticalTask.ps1`）：`-OutputDirectory` の既定値に `$PSScriptRoot` を使っていたため、5.1 を `powershell.exe -File` で起動して `-OutputDirectory` を省略すると失敗。既定値をスクリプト本体で決めるように変更し、前の3つは clone したフォルダーで `-File` 起動して確認しました。登録されるタスクは常に `-OutputDirectory` を渡すため、収集タスクには影響していませんでした。

12月4日のレビューで指摘された次の7点を修正しました。それぞれ修正を1つずつ元に戻すと、追加したテストが失敗することも確認しています。

- NVD：ページ情報が欠けた応答や整数でない応答（エラー本体など）を、0件の成功ではなく失敗として扱います。成功時刻は進みません。
- Red Hat：JSON の `null` や空の本文をページの終わりとせず、失敗として扱います。ページの終わりは `[]` だけです。PowerShell 7 でも `[]` を配列のまま読みます。
- Oracle：改訂で追跡中の脆弱性の対象製品が MySQL から外れた場合、MySQL の製品・スコアを持たない更新として保存し、再確認に戻します。
- ALAS：パッケージ名と CVE ID を版に依存しない順序で並べ、5.1 と 7 で同じ題名・根拠になるようにしました。旧台帳は一度だけ移行します。
- Teams の再送：未送信の実行をまとめるとき、レコードごとの最新状態で判定します。後の回で消失・格下げされた CVE は送りません。
- Teams カード：勧告単位の Critical を「Critical（勧告単位）」と表示します。
- Red Hat：CVSS ベクトルだけが変わった場合も「CVSSの条件変更」として通知します。

実通信の収集では、作業中の変更（UTF-8 として読めない本文を失敗にする処理。公開済みの版には含まれていません）が Oracle 全体を失敗させることも見つかりました。`cpuapr2026csaf.json` は文字コードの指定がなく、1バイトだけ UTF-8 ではない文字（Latin-1 の `ü`）を含みます。このような本文は両版とも Latin-1 として読むように直しました。

| テスト群 | 確認したこと |
|---|---|
| ALAS | Critical抽出、複数表、勧告結合、構造変化、追跡済みImportantへの変更 |
| Core | 初回期間、過去CVEの更新、重複、取得元別チェックポイント、部分失敗、CSVロック、状態破損時の停止。実際の NVD・Red Hat 取得処理に異常応答（NVD のエラー本体、Red Hat の `null`）を渡し、両取得元が失敗扱いになり、成功時刻が進まず、Red Hat の既存候補が消失扱いにならず、次の正常回で再登場が出ないこと |
| EntryPoint | 別プロセスで通常のファイル呼び出しを2回実行。4つの実アダプターで候補・チェックポイント・確認台帳を保存し、補助関数が呼び出し元に漏れないこと。Teams 送信まで通し、監視対象の3件だけを送り、CPE のない NVD 候補を送らないこと、`notify-state.json` に Webhook URL が残らないこと |
| Environment | 出力先、タスク構成、保存されたエラー本文、HTTP応答の型と意味、Red Hatの有効・無効なJSON構造（二重エンコードされた応答を含む）、5.1のJSON配列出力契約。収集タスクの引数に実行記録用の `-ScheduledTaskPath` と `-OperationsVersion 1` を付けること、空白を含むパス、旧版の引数を有効なまま「更新待ち」と判定すること、タスクパスの不一致と未対応の版の検出 |
| Fingerprint | 試験用の旧台帳と未反映の履歴を引き継ぎ、5.1 と 7 の往復で更新0件。確認済み・メモ・Revision を保持し、移行初回または移行後に CVSS とパッケージが実際に変わると1件を再確認に戻すこと。実際の ALAS 取得処理で `libpng-2` と `libpng10-0` を同じ勧告に載せ、行の順序を入れ替えながら往復しても、5.1 の並び順で保存された旧台帳から移行しても更新0件であること |
| Http | UTF-8の文字列・バイト列・BOM、UTF-8 として読めない本文（文字コード指定なし）を両版とも Latin-1 として同じに読むこと、未展開gzipの明示的な拒否、Responseのない例外の保持、上限のある再試行 |
| Notify | 監視対象の判定、通知しない変更（日時のみ・説明のみ・格下げ・確認不要）、同じ CVE の統合とリンク、初回の既存実行の除外、送信失敗後の再送、再送時にレコードごとの最新状態で判定すること（後の回で消失・格下げされた CVE を送らない、日時のみの更新では取り消さない、最新のスコアと未送信の変更をすべて表示）、勧告単位の Critical を CVE 単体の Critical と区別して表示、Red Hat の CVSS ベクトル変更を「CVSSの条件変更」として通知、取得元の失敗・継続・部分実行・復旧、未送信の各回の取得元の成否を古い順に読み直すこと（一部の取得元だけの回でも未送信の失敗を送る、未送信の間の失敗と復旧を1通にまとめる、送れた後は繰り返さない）、`NotifySourceFailures` が `false` なら失敗の欄を出さないこと、Webhook 設定後の最初の回が通知設定の誤りで失敗しても修正後にその回の CVE を1回だけ送ること、件数と 24KB の上限、設定の検証、`notify.local.json` が `notify.json` より優先され、書かなかった項目が既定値になること、状態ファイル破損時の停止、UTF-8 送信、4xx を再試行せず 5xx を3回まで再試行、エラーに URL を含めない、時刻表示 |
| NVD | CVSS v2/v3/v4、9.0境界、CNA評価、複数ページ、影響範囲と参照、既存候補の格下げ。ページ情報が欠けた応答・文字列や `null` の応答・`null` 本体を失敗にすること |
| Oracle | MySQLへのスコア帰属、別製品の高スコア除外、Critical文書名の誤判定防止、RSS/XML異常、変更後の条件外評価、`current_release_date` が `initial_release_date` より前の文書で取得元が失敗せず遅い日付と警告を使うこと。改訂で追跡中の脆弱性の対象製品が MySQL から Java に訂正されると、別製品のスコアを引き継がない条件外の更新になり、収集を通すと台帳の MySQL・CVSS 9.7 が消えて「再確認必要」に戻り、メモが残ること。追跡していなければ出さないこと |
| Operations | 別プロセスで実際の `Collect-Critical.ps1` を実行し、1回の定期収集で開始と終了の実行記録が同じファイルになること。Teams 送信失敗（HTTP 400、未送信3件、終了コード2）、送信対象なし、通知設定の誤り、収集の中断（終了コード1）、手動実行、実行記録を保存できない場合（収集は保存して終了コード2、警告あり）。開始の記録だけを保存できず、収集と Teams 送信は成功した場合に、終了の記録とプロセスの終了コードがどちらも2になること。通知設定の誤りの記録に送信先の設定IDが入ること。記録に Webhook URL と署名が残らないこと。書かれた記録を監視側が読み、Teams 送信失敗と収集の中断として判定すること |
| BatchMonitor | 時刻を固定した判定。導入直後に一度も起動しない場合の30分後の1回だけの通知、手動実行や説明のない遅い起動では解消しないこと、強制終了・記録のない起動・手動起動、権限不足とタスク削除の区別、PC 停止明けの猶予と追いつき起動、サインアウト中の観測空白、取得元ごとの復旧、Teams の失敗と復旧の条件（別アカウントでは復旧しない、別の送信先への成功は「送信先変更」として解消、アカウントか送信先が記録にない時は照合不能）、無効化・更新待ち、ID が入力だけで決まること。離席中に途中で止まった回と後の成功した回を1回の確認で読んでも、5分ごとに読んだ場合と同じ最終状態になること。壊れた実行記録がある間は中断・未起動を推測せず、修復後に1回だけ判定すること |
| MonitorDelivery | 監視の保存と通知を通しで実行。同じ障害の再読込で再通知しないこと、離席明けは継続中の障害を先に、その後にまとめを出すこと、台帳保存直後の停止と Windows が受け付けた直後の停止のどちらでも、次回は同じ通知 ID で出し新しい判定を作らないこと、約1日で再試行を打ち切ること、実行中の別プロセスを待たずに終えること、壊れた台帳を変更せずに1回だけ知らせること、通知の識別子・文字のエスケープ・行数 |
| MonitorRegistration | 登録内容の生成（同じ設定は同じ ID、空白を含むパスの引数、`conhost.exe --headless`、スタートメニュー名）、`-WhatIf` で変更0件、再登録で監視開始時刻を保つこと、一部失敗で今回追加した分だけを戻すこと、権限不足では `operations` フォルダーとその利用者だけの `icacls` を案内し権限を変えないこと、監視タスクの無効・削除で「監視停止」、一覧の HTML エスケープ、解除で収集データが残ること、一時フォルダーに作った実際のショートカットに通知送信元の ID が入ること。2人の利用者が同じ収集を監視し、1人が解除してももう1人の監視が残ること。別の利用者・別の設定の監視タスクや別の設定のスタートメニュー項目があると、登録は何も変えずに止まり、解除はそれを残すこと。一覧の「復旧・解消済み」に送信先変更による解消を表示すること |
| Recovery | 文字列保持、格下げ、編集競合、CVE対応変更、保存中断・再開、履歴のハッシュ保持と取得エラー復元 |
| Red Hat | Critical／数値基準の併合、CVSS v2のみの評価、ページング、重複・繰り返しページ拒否、RHEL 一覧による `Products` の付与、JSON 文字列として二重エンコードされた応答の展開、JSON でない文字列応答の失敗。収集時と同じ JSON 読み込みを通し、`[]` だけをページの終わりとし、`null`・空の本文・エラー本体・途中ページの `null` を失敗にすること |
| Review | 継続一覧、CVE統合、メモ保持、日時のみの更新、再確認、履歴再読込、CVEのない勧告、v1 の `state.json` と実行履歴を変更せずに拒否。内容が変わらない再取得で `LastObservedUtc` だけが進み、メモ・Revision・`LastContentChangeUtc` は変わらないこと、取得失敗の回では進まないこと |

EntryPoint では HTTP 境界だけを固定入力に置き換え、Teams の送信先は環境変数で偽の URL に向けています。補助関数を呼び出し元へ事前に読み込む方法は使っていません。

## 実通信

- Red Hat：取得関数を直接実行し 4,160 件（Critical または CVSS 9.0 以上）、うち RHEL の記載ありは 2,999 件。RHEL 以外（spring-boot など）に印が付かないことを確認。
- Oracle：RSS の 33 文書をすべて解析。直近400日の MySQL 該当は 9 件。`CPUOct2025csaf` の日付逆転は警告になりました。
- 収集全体（12月3日）：既存 `data` の**コピー**に対し `Collect-Critical.ps1 -NoNotify` を実行。4取得元すべて Success、終了コード0（NVD 17件中6件、Red Hat 4,160件中1件、ALAS 30件中0件、Oracle 0件が新規・更新）。利用者の `data` には書き込んでいません。
- 収集全体（12月4日、v1 移行コードの削除後）：既存 `data` の新しいコピーに対し Windows PowerShell 5.1 で同じ実行。4取得元すべて Success、終了コード0（NVD 46件中39件、Red Hat 4,160件中1件、ALAS 30件中0件、Oracle 0件が新規・更新）。
- 収集全体（12月4日、レビュー指摘の修正後）：新しい空の出力先に PowerShell 7 で収集し、続けて同じ出力先に Windows PowerShell 5.1 で収集しました。
  - 7：4取得元すべて Success、終了コード0、40秒。初回は直前1日が対象で、NVD 142件、Red Hat 4,165件中1件、ALAS 30件中1件、Oracle 0件が新規・更新。Oracle は `cpuapr2026csaf.json` を含めて失敗なく処理しました。
  - 5.1：4取得元すべて Success、終了コード0、227秒。新規・更新は全取得元で0件でした。修正前は、同じ手順で版を切り替えるたびに400件を超える見かけ上の更新が出ていました。
- clone での利用：GitHub から新しく clone したフォルダーの全 27 個の `.ps1` に Zone.Identifier（インターネットから取得した印）がないことを確認。
- v1 データの拒否：v1 形式の `state.json` だけを置いた出力先で `Collect-Critical.ps1` を実行し、終了コード1で停止し、`state.json` が変更されないことを確認。
- 環境診断：4取得元すべて Reachable（Red Hat は `JsonEncodedAsString: true`）、終了コード0。
- Teams カード：実データから通知カードを生成し、内容と時刻表示を確認。12月3日の実行の新規・更新に監視対象（RHEL・Amazon Linux・MySQL）はなく、既定設定では通知対象0件でした。

## Windows 通知によるバッチ監視（12月5日）

収集と Teams 送信の障害を Windows 通知で知らせる監視（README 第6章）の検証です。

### 自動試験

上の「オフラインテスト」に含まれる Operations・BatchMonitor・MonitorDelivery・MonitorRegistration と、Environment に追加した項目です。Windows PowerShell 5.1 と PowerShell 7 の両方で成功しました。タスクスケジューラ・スタートメニュー・通知の送信元の登録・Windows 通知の表示は置き換えています。監視の記録は一時フォルダーに作ります。

実装中に次の問題を見つけ、修正しました。

- 監視が読む値（収集タスクの状態、実行記録、監視台帳、設定）にキーが欠けていると、厳格モードの読み取りで監視全体が止まりました。例えば、収集タスクが見つからない時の読み取り結果にはエラーコードの項目がなく、確認のたびに失敗していました。読み込み時に欠けた項目を補うようにしました。
- 5.1 では、作成時刻が同じ通知の並べ替え順が保証されないため、離席明けの通知の順番が入れ替わるおそれがありました。計画した順番のまま保存するようにしました。
- `last-error.json` が読めないと一覧が開けませんでした。「読めない」と表示するようにし、確認が成功した時にはこのファイルを消すようにしました。

### 実機確認

#### 読み取りだけの確認

利用者の Windows 11 Pro で、**読み取りだけ**で行いました。監視の記録は環境変数 `CRITICAL_WATCH_MONITOR_ROOT` で一時フォルダーに向けました。通知を Windows に渡す部分は記録だけに置き換え、通知は表示していません。

- 実際のタスクスケジューラを読む監視（5.1 と 7）
  - 未登録の `\CriticalWatch` を監視：「収集タスクが見つからない」を1件通知する判定になり、続けて確認しても再通知しませんでした。
  - 既存の `\Microsoft\Windows\Defrag\ScheduledDefrag` を収集タスクとみなして監視：「障害 2件（収集タスク更新待ち、収集タスクの設定が監視と不一致）」になり、不一致の理由（トリガー、引数、実行ファイル、ログオン方式、作業フォルダー）を記録しました。
  - 保存された通知文は日本語で、題名・本文・一覧への案内が正しく入っていました。
- 一覧（`Show-CriticalBatchStatus.ps1 -NoOpen -PassThru`）：上の2つの設定の HTML を作り、監視タスクを登録していないため両方とも「監視停止（監視タスクが無効または未登録）」になりました。
- 登録（`Register-CriticalBatchMonitor.ps1 -WhatIf`）：実行前後で、通知の送信元（`HKCU:\Software\Classes\AppUserModelId\CriticalWatch*`）、スタートメニューの項目、`CriticalWatch Monitor*` タスク、監視の記録フォルダーがどれも0件のままでした。収集タスクが見つからない旨の注意が日本語で表示されました。

#### 手動実行による確認（タスク登録なし）

同じ PC で、監視タスク・通知の送信元・スタートメニューの項目を**登録せず**、実際のスクリプトを手で実行しました。

- **置き場所**：収集の出力と監視の記録は一時フォルダーに置きました。
- **収集**：実際に NVD と Red Hat から取得しました。`-ScheduledTaskPath '\CriticalWatch-ManualTest' -OperationsVersion 1` を付けて、定期実行の記録として書かせています。このタスクは存在しません。
- **監視**：監視タスクと同じ Windows PowerShell 5.1 で実行しました。
- **通知**：送信元を登録しないため、設定の送信元だけを登録不要の Windows PowerShell に替えて実際に表示しました。表示されたかどうかは、通知センターの内容を読み取って確かめました。
- **Teams**：送信先を環境変数で、ローカルの閉じたポートに向けました。

| 操作 | 結果 |
| --- | --- |
| テスト通知（`-TestNotification`） | 表示され、通知センターに残りました。 |
| 収集1回目（NVD の API キーを無効な値にした） | NVD は 404 で取得失敗、Red Hat は成功、Teams は接続拒否で送信失敗、終了コード 2。実行記録はコードと件数だけでした。 |
| 監視を2回 | 1回目に「障害 3件（収集タスクが見つからない、取得失敗（NVD）、Teams送信失敗）」を1通。2回目は0通。 |
| 収集2回目を開始直後に強制終了 → 監視 | 開始記録だけが残り、この監視では通知なし。収集タスクがないため、実行の終了を確認できません。 |
| 収集3回目（NVD は正常、Teams は失敗のまま）→ 監視 | 「復旧：取得失敗（NVD）」と「収集が完了していない」の2通。後の収集の開始によって、2回目を中断と判定しました。Teams送信失敗は継続中なので再通知していません。 |
| 収集4回目 → 監視 | 「復旧：収集が完了していない」を1通。 |
| 確認間隔を1分にして、監視を4分半止める。その間に NVD の失敗と復旧の収集を1回ずつ実行 → 監視 | 「離席中の障害と復旧 1件：取得失敗（NVD） 08:22～08:23」を1通。 |
| 監視の実行中（ロックを保持）に、もう1つ監視を実行 | `Busy` で何もせず終了。 |
| 監視台帳を壊し、PowerShell 7 で監視を2回 | 1回目に「監視不能（監視台帳の破損）」を、5.1 を経由して1通。2回目は0通。壊れた台帳は書き換えていません。一覧も「監視不能（監視台帳の破損）」になり、台帳を元に戻すと通常の確認に戻りました。 |
| 一覧（`Show-CriticalBatchStatus.ps1 -NoOpen`） | 継続中2件（Teams送信失敗3回、収集タスクが見つからない）、復旧済み2件。監視タスクを登録していないため、全体は「監視停止」。 |

- **Webhook の URL**：書き出したファイルには入っていませんでした。ただし、収集側の `notify-state.json` のエラー文には、接続先のホスト名とポート（`localhost:49731`）が残ります。この部分は以前からの動作です。
- **後片付け**：実行後、`%LOCALAPPDATA%\CriticalWatch`、通知の送信元、スタートメニュー、タスクに何も作られていないことを確かめました。

### 未確認

- **登録と解除**：監視タスク、通知の送信元、スタートメニューの項目の登録と解除。登録した送信元「Critical Watch 運用状況」の名前で通知が表示されること。利用者の方針で、タスクは登録していません。通知の表示そのものは、手動実行で確認しました（送信元は Windows PowerShell）。
- **監視タスクを登録した状態での確認**：
  - 導入直後の未起動
  - 収集タスクの終了状態から分かる中断（記録がない、最終記録がない）
  - 5分ごとの自動確認による通知
  - 通知を無効にした時の一覧

  手動実行では収集タスクがないため、中断は次の収集が始まった時点で判定しました。
- **Teams 送信の成功による復旧**：信頼された HTTPS の送信先がないため、手動実行では送信失敗と継続中までを確認しました。復旧は自動試験で確認済みです。
- `conhost.exe --headless` で5分ごとの確認時にウィンドウが出ないこと。
- タスクスケジューラの履歴が有効な環境で、手動起動と予定の起動を区別すること（イベント 107・110 の読み取り）。この PC の確認では履歴の内容を使う場面がありませんでした。
- 別アカウントで動く収集タスクの実行記録を読めない時の表示と、案内した `icacls` での解消。
- サインアウト中も動かす構成での、サインアウト中の未起動と次のサインイン後の通知。

## バッチ監視レビューの9件の修正（12月5日）

監視の実装とシーケンス図を照合したレビューで見つかった9件を修正しました。修正を1つずつ元に戻した複製では、それぞれ追加した試験が失敗しました（PowerShell 7 で確認）。修正後の試験は両版で成功しています。

1. **Webhook 設定後の最初の回の CVE が通知されない**
   - 問題：その回の通知が設定ファイルの誤りで失敗すると、次の回が「最初の回」になり、前の回は通知済み扱いになっていました。
   - 修正：通知の対象とする最初の実行を、収集を始める前と通知設定を読む前に `notify-state.json` へ記録します。
   - 試験：設定前の回 A、CVE があり設定が誤っている回 B、修正後で新規0件の回 C。C の通知に B の CVE だけが1回入り、次の回では再送しません。
2. **送信失敗の後、取得元の失敗が再送から漏れる**
   - 修正：未送信の各回の `status.json` を古い順に読み直し、取得元の失敗と復旧を求めます。
   - 試験：次の回が Red Hat だけでも、未解決の NVD の失敗を1回送ります。次の回で NVD が成功した場合は、失敗と復旧を1通で送ります。その後の正常な回では繰り返しません。
3. **離席明けにまとめて読むと、中断と復旧が逆順に反映される**
   - 問題：後の回の成功を先に反映し、その後で前の回を中断と判定するため、中断が継続中のまま残っていました。
   - 修正：記録を実行の開始順に反映します。後の回の開始で前の未完了の回を中断と確定し、その後で後の回の結果を反映します。
   - 試験：09:00 に開始だけ記録された回と 21:00 に成功した回を、サインイン後の1回の確認で読みます。中断の発生と復旧が残り、継続中は0件、通知は離席中のまとめ1通です。5分後の確認では何も増えません。5分ごとに読み続けた場合と同じ最終状態になります。
4. **壊れた実行記録による誤報**
   - 修正：読めない記録がある間は、その記録が関わる判定（その回の未完了、記録のない起動、予定時刻の未起動）を保留します。読める記録の結果は反映します。記録の書き込み時刻が予定時刻より前なら、その予定の記録ではないため保留しません。
   - 試験：直前の回の記録だけが壊れている間は「監視不能（実行記録の破損）」だけで、中断・未起動は出ません。修復後にその回の結果を1回だけ反映し、監視不能は復旧します。
5. **同じ収集を別の利用者が監視すると、監視タスク名が衝突する**
   - 修正：タスク名に、利用者の SID から作る8桁を加えました。スタートメニュー項目の名前には設定の8桁を加えました。登録と解除の前に、タスクの実行アカウントと設定IDを確認します。
   - 試験：2人が登録し、1人が解除しても、もう1人のタスク・項目・送信元は残ります。同じ名前で別の利用者や別の設定のタスクがある場合、登録は何も変えずに止まり、解除はそのタスクを残します。
6. **別の Webhook への送信成功を、元の送信先の復旧とみなす**
   - 修正：実行アカウント（SID）と送信先の設定IDで照合します。記録にない値は一致とみなしません。
   - 試験：
     - A で失敗した後に B で成功：「Teams送信先の変更」を1通出し、一覧では「送信先変更・元の送信先の疎通は未確認」になります。
     - A で失敗した後に A で成功：復旧を1回出します。
     - SID のない記録：照合できないため、継続中のままです。
     - 保存した Webhook を読めずに失敗した回：同じアカウントの送信成功で復旧します。
7. **開始の記録だけ保存できない時、記録の終了コード（0）とプロセスの終了コード（2）が食い違う**
   - 修正：終了の記録に `ErrorStage: Record`・`ErrorCode: StartNotSaved` を残し、記録を保存する前に終了コードを決めます。
   - 試験：開始の保存だけを失敗させ、収集と Teams 送信は成功させます。記録とプロセスの終了コードはどちらも2です。
8. **`NotifySourceFailures` が `false` でも、CVE と一緒に送る通知に失敗の欄が出る**
   - 試験：新しい CVE と取得元の失敗が同じ回にある時、`false` では CVE だけ、`true` では両方を送ります。
9. **内容が変わらない再取得で、確認一覧の `LastObservedUtc` が進まない**
   - 修正：収集の記録に再取得したレコードを残し、台帳に反映する時に観測日時だけを進めます。
   - 試験：観測日時だけが進み、メモ・Revision・`LastContentChangeUtc` は変わりません。取得に失敗した回では進みません。

### 9件の修正の実機確認（読み取りのみ）

- **タスクの所有者の読み取り**：実際のタスクスケジューラから、監視タスクの実行アカウントと引数を読む処理を Windows PowerShell 5.1 で確かめました。存在しない名前は「なし」になりました。既存の `\Microsoft\Windows\Defrag\ScheduledDefrag` は、実行アカウントを `S-1-5-18`（SYSTEM）と読めました。
- **登録の確認**：`Register-CriticalBatchMonitor.ps1 -WhatIf` は、新しい形式の名前（`CriticalWatch Monitor <設定の8桁>-<利用者の8桁>`）を表示しました。`CriticalWatch Monitor*` タスクは0件のままでした。

### 9件の修正の未確認

- 2人の利用者が実際に監視を登録・解除する確認。利用者の方針で、タスクは登録していません。
- 実際の Teams での送信先の変更。信頼された HTTPS の送信先がないため、確認していません。

## 追補修正後の対象試験

追補修正後に実行したのは、監視登録と通知の2群です。Windows PowerShell 5.1 と PowerShell 7.6.10 で両群が終了コード0となりました。前述の16群の一括実行は追補修正前の結果です。

- **監視の解除**　両版で、所有者SIDを取得できないケースが旧試験の「他人のタスク」という期待値で失敗することを確認しました。更新した試験では、SID不明・アクセス拒否・照会エラー・照会時の例外の4通りで登録による変更が0件、解除結果が `Incomplete` になることを確認しました。設定・台帳が残り、照会が復旧すると解除できます。一時コピーでスケジューラ照会を置き換え、SID不明の `Register-CriticalBatchMonitor.ps1 -Remove` が両版で再実行を案内し、終了コード1を返すことも確認しました。[登録の試験](tests/Test-MonitorRegistration.ps1)
- **通知状態の移行**　旧形式の `HandledRuns` と `LastFailedSources` を持つファイルから開始しました。処理済みの取得元履歴は破損していても再読せず、未送信CVEだけを1回送信しました。対象から一時的に外れたNVDの障害は保持され、次にNVDが成功すると復旧を1回送信しました。再読込後も重複送信は0件でした。送信先にはカードを記録するテスト用の関数を使いました。[通知の試験](tests/Test-Notify.ps1)

旧形式は、取得元の失敗を観測した時点と、それをTeamsに知らせた時点を個別に保存しません。移行時は旧 `LastFailedSources` を通知済みとして引き継ぎます。旧版で障害通知を無効にしていた期間については、その値だけから実際の配信有無を復元できません。

## 収集と Teams 送信の未確認

- 実際の Teams チャネルへの送信。Webhook URL がないため、送信はテスト用の偽エンドポイントでのみ確認しています。`Set-CriticalTeamsWebhook.ps1` のテスト送信で確認してください。
- タスク登録、タスクからの通知（Webhook を保存したアカウントでの実行）、サインアウト中の実行。診断の設定確認と実際の無人実行成功は別です。

対象環境の棚卸し、RDS への影響確定、修正適用は扱いません。収集条件や配信元の限界は [README.md](README.md) に記載しています。

## 2026年12月6日　サインイン中の Windows 利用者での実登録

既存の確認台帳と分けた出力先で、収集タスクと Windows 障害通知を実際に登録しました。時刻は日本時間です。

| 確認した操作 | 実機で得られた結果 |
|---|---|
| 12時間間隔のタスクを登録し、最初の予定時刻まで待つ | 17時50分27秒に起動。4取得元がすべて `Success`、タスクの終了コードは `0`。実行記録は `Origin=ScheduledTask`、`Phase=Finished`。確認一覧に45件を出力 |
| Windows 障害通知を登録し、テスト通知を送る | 専用の送信元とスタートメニュー項目が作成され、Windows 通知センターにこの送信元の通知が1件記録された。画面上のバナーの目視は未確認 |
| 5分間隔の監視を確認する | 17時54分45秒の自動起動が終了コード `0`。運用状況一覧の最終確認は17時54分47秒、表示は「正常」 |
| 検証後に解除する | 収集・監視の検証タスクは残り0件。検証用のショートカットと通知送信元の解除を確認 |

この回の収集時点では Teams の Webhook が未設定で、実行記録の `TeamsStatus` は `NotConfigured` でした。サインアウト中の収集は未検証です。同日に PowerShell 7.6.10 で `Test-CriticalWatch.ps1` のオフライン試験も全群成功しました。
