# 検証結果 — Critical Watch v2.2

検証日：2026年12月3日〜4日（日本時間）。利用者の Windows 11 Pro 実機で実行しました。

## オフラインテスト

Windows PowerShell 5.1.26100 と PowerShell 7.6.10 の両方で `Test-CriticalWatch.ps1` を実行し、全スクリプトの構文解析と11のテスト群がすべて成功、終了コード0でした。出力は両版で同じです。

```text
Amazon Linux 2023 advisory extraction tests passed.
PASS: core bootstrap, old-CVE update, deduplication, CSV safety, failure checkpoint, partial failure, locking, corrupt-state handling
PASS: entry point invoked twice in a clean child process; four real adapters, saved candidates, checkpoints and scope isolation
PASS: environment assessment, stored collection errors, response diagnostics, and platform guards
PASS: HTTP byte/string decoding, raw gzip rejection, BOM handling and original exception preservation
PASS: Teams notification selection, grouping, retry, failure/recovery, size limit, config, local config override and transport
NVD adapter tests passed.
PASS: Oracle MySQL RSS discovery, scoped CSAF scores, dates, evidence and failures
PASS: scalar normalization, tracked downgrades, human edit conflicts, CVE associations and interrupted commit recovery
Red Hat adapter tests passed.
PASS: review queue retention, source merging, timestamp classification, recheck, notes, revisions, replay, advisory scope, unsupported version 1 data and locking
PASS: all offline validation suites
```

5.1 での実行により、v2.1 から残っていた次の3点を見つけて修正しました。v2.1 は 5.1 では構文解析の段階で止まっていました。

- `src/Environment.ps1`：`else` のない `if` をハッシュテーブルの値に使っていたため、5.1 で構文エラー。
- `src/Review.ps1`：5.1 の `Measure-Object -Property` はハッシュテーブルのキーを読めず、確認一覧の最大 CVSS 計算で失敗。
- ルートの4スクリプト（`Collect-Critical.ps1`、`Test-CriticalEnvironment.ps1`、`Set-CriticalReview.ps1`、`Register-CriticalTask.ps1`）：`-OutputDirectory` の既定値に `$PSScriptRoot` を使っていたため、5.1 を `powershell.exe -File` で起動して `-OutputDirectory` を省略すると失敗。既定値をスクリプト本体で決めるように変更し、前の3つは clone したフォルダーで `-File` 起動して確認しました。登録されるタスクは常に `-OutputDirectory` を渡すため、収集タスクには影響していませんでした。

| テスト群 | 確認したこと |
|---|---|
| ALAS | Critical抽出、複数表、勧告結合、構造変化、追跡済みImportantへの変更 |
| Core | 初回期間、過去CVEの更新、重複、取得元別チェックポイント、部分失敗、CSVロック、状態破損時の停止 |
| EntryPoint | 別プロセスで通常のファイル呼び出しを2回実行。4つの実アダプターで候補・チェックポイント・確認台帳を保存し、補助関数が呼び出し元に漏れないこと。Teams 送信まで通し、監視対象の3件だけを送り、CPE のない NVD 候補を送らないこと、`notify-state.json` に Webhook URL が残らないこと |
| Environment | 出力先、タスク構成、保存されたエラー本文、HTTP応答の型と意味、Red Hatの有効・無効なJSON構造（二重エンコードされた応答を含む）、5.1のJSON配列出力契約 |
| Http | UTF-8の文字列・バイト列・BOM、未展開gzipの明示的な拒否、Responseのない例外の保持、上限のある再試行 |
| Notify | 監視対象の判定、通知しない変更（日時のみ・説明のみ・格下げ・確認不要）、同じ CVE の統合とリンク、初回の既存実行の除外、送信失敗後の再送、取得元の失敗・継続・部分実行・復旧、件数と 24KB の上限、設定の検証、`notify.local.json` が `notify.json` より優先され、書かなかった項目が既定値になること、状態ファイル破損時の停止、UTF-8 送信、4xx を再試行せず 5xx を3回まで再試行、エラーに URL を含めない、時刻表示 |
| NVD | CVSS v2/v3/v4、9.0境界、CNA評価、複数ページ、影響範囲と参照、既存候補の格下げ |
| Oracle | MySQLへのスコア帰属、別製品の高スコア除外、Critical文書名の誤判定防止、RSS/XML異常、変更後の条件外評価、`current_release_date` が `initial_release_date` より前の文書で取得元が失敗せず遅い日付と警告を使うこと |
| Recovery | 文字列保持、格下げ、編集競合、CVE対応変更、保存中断・再開、履歴のハッシュ保持と取得エラー復元 |
| Red Hat | Critical／数値基準の併合、CVSS v2のみの評価、ページング、重複・繰り返しページ拒否、RHEL 一覧による `Products` の付与、JSON 文字列として二重エンコードされた応答の展開、JSON でない文字列応答の失敗 |
| Review | 継続一覧、CVE統合、メモ保持、日時のみの更新、再確認、履歴再読込、CVEのない勧告、v1 の `state.json` と実行履歴を変更せずに拒否 |

EntryPoint では HTTP 境界だけを固定入力に置き換え、Teams の送信先は環境変数で偽の URL に向けています。補助関数を呼び出し元へ事前に読み込む方法は使っていません。

## 実通信

- Red Hat：取得関数を直接実行し 4,160 件（Critical または CVSS 9.0 以上）、うち RHEL の記載ありは 2,999 件。RHEL 以外（spring-boot など）に印が付かないことを確認。
- Oracle：RSS の 33 文書をすべて解析。直近400日の MySQL 該当は 9 件。`CPUOct2025csaf` の日付逆転は警告になりました。
- 収集全体（12月3日）：既存 `data` の**コピー**に対し `Collect-Critical.ps1 -NoNotify` を実行。4取得元すべて Success、終了コード0（NVD 17件中6件、Red Hat 4,160件中1件、ALAS 30件中0件、Oracle 0件が新規・更新）。利用者の `data` には書き込んでいません。
- 収集全体（12月4日、v1 移行コードの削除後）：既存 `data` の新しいコピーに対し Windows PowerShell 5.1 で同じ実行。4取得元すべて Success、終了コード0（NVD 46件中39件、Red Hat 4,160件中1件、ALAS 30件中0件、Oracle 0件が新規・更新）。
- clone での利用：GitHub から新しく clone したフォルダーの全 27 個の `.ps1` に Zone.Identifier（インターネットから取得した印）がないことを確認。
- v1 データの拒否：v1 形式の `state.json` だけを置いた出力先で `Collect-Critical.ps1` を実行し、終了コード1で停止し、`state.json` が変更されないことを確認。
- 環境診断：4取得元すべて Reachable（Red Hat は `JsonEncodedAsString: true`）、終了コード0。
- Teams カード：実データから通知カードを生成し、内容と時刻表示を確認。12月3日の実行の新規・更新に監視対象（RHEL・Amazon Linux・MySQL）はなく、既定設定では通知対象0件でした。

## 未確認

- 実際の Teams チャネルへの送信。Webhook URL がないため、送信はテスト用の偽エンドポイントでのみ確認しています。`Set-CriticalTeamsWebhook.ps1` のテスト送信で確認してください。
- タスク登録、タスクからの通知（Webhook を保存したアカウントでの実行）、サインアウト中の実行。診断の設定確認と実際の無人実行成功は別です。

対象環境の棚卸し、RDS への影響確定、修正適用は扱いません。収集条件や配信元の限界は [README.md](README.md) に記載しています。
