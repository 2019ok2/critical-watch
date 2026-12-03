# v2.1 修正内容と更新手順

2026年12月3日（日本時間）

## 今回の原因

提供された `status.json` では、4取得元すべてが対応する取得関数を見つけられず失敗していました。

| 取得元 | 見つからなかった関数 |
|---|---|
| NVD | `Get-NvdCandidates` |
| Red Hat | `Get-RedHatCandidates` |
| Amazon Linux 2023 | `Get-AlasCandidates` |
| Oracle MySQL | `Get-OracleMySqlCandidates` |

提供した収集スクリプトの実装上の問題です。`Collect-Critical.ps1` が読み込んだ補助関数を、`.GetNewClosure()` で別モジュールに結びつけたコールバックから参照できなくなっていました。通常のファイル呼び出しで同じ4件のエラーを再現し、HTTP取得より前に失敗することを確認しました。従来のテストでは、この呼び出し方の違いを検証できていませんでした。

`CandidateCount: 0` は脆弱性が0件という結果ではありません。この実行では収集に失敗しており、存在の有無を判断できません。

## 修正

1. 収集元とHTTP取得の計6つのコールバックから不要な `.GetNewClosure()` を外し、同じスクリプト内の関数を参照できるようにしました。補助関数をグローバルに公開する回避策は使っていません。
2. Red Hatの診断URLにも `isCompressed=false` を付け、収集処理と要求条件をそろえました。CVE配列・CVE単独オブジェクト・空配列を確認し、未知の包み構造やエラーオブジェクトは失敗として扱います。
3. HTTP応答の本文がUTF-8バイト列の場合も正しく文字列へ変換します。BOMを除去し、HTTPクライアントで展開されずに残ったgzipのバイト列は明示的なエラーにします。壊れた圧縮データを空の成功結果として扱いません。
4. `Response` プロパティのない通信例外でも、元のエラーが別のプロパティ参照エラーに置き換わらないようにしました。
5. `status.json` と環境診断に、取得元ごとのエラー本文・種類・ID・スクリプト名・行番号を残します。接続診断には本文の型、Content-Type、Content-Encoding、文字数、JSONのルートプロパティ名を追加しました。

元のRed Hat診断のHTTP 200応答本文は提供されていません。したがって、その形式不一致が圧縮、単独オブジェクト、その他の応答のどれだったかは確定していません。今回確定した4取得元の関数参照エラーとは別の診断事象です。

収集条件、v2の台帳形式、保存済みチェックポイント、確認状態・メモの扱いは変更していません。

## 更新と再実行

1. 収集が実行中でないことを確認します。タスクを登録済みなら更新中の起動を止めます。未登録ならタスク操作は不要です。
2. 既存の `data` フォルダーをバックアップします。
3. ZIPを別の場所に展開し、その中の `critical-watch` にあるルートの `.ps1` ファイルと `src` フォルダーを、既存の `critical-watch` の同じ場所へまとめて上書きします。`src/Http.ps1` は新規ファイルです。
4. **既存の `data` は残します。** 同梱サンプルを `data` にコピーしないでください。
5. 既存の `critical-watch` フォルダーで次を実行します。

```powershell
.\Collect-Critical.ps1
$LASTEXITCODE

$result = Get-Content .\data\status.json -Raw -Encoding UTF8 | ConvertFrom-Json
$result | Select-Object Status, ExitCode, CandidateCount
$result.Sources | Format-Table Source, Status, MatchingRecords, NewOrUpdated, Error -Wrap

.\Test-CriticalEnvironment.ps1 |
    Out-File .\environment-report.json -Encoding utf8
```

収集の終了コード0、全4取得元の `Status: Success`、全体の `Status: Success` が手動収集の成功条件です。成功して変更がなければ、`CandidateCount` は0でも正常です。`Failed` や `Partial` が残る場合は、その実行の `data/status.json` を確認します。

今回の失敗履歴を消す必要はありません。失敗した取得元の成功チェックポイントは進んでいないため、保存された開始範囲から再試行します。

## 確認結果

- PowerShell 7.6.6 / Linuxで、構文解析と11のオフラインテスト群がすべて成功、終了コード0。
- 別のPowerShellプロセスから通常のファイル呼び出しを2回行い、毎回4取得元の実際の解析処理で候補・チェックポイント・確認台帳を保存。外部HTTP応答だけを固定データに置き換えて検証。
- 通常の呼び出し方でNVD実通信に成功。199件を収集し、確認一覧も199件、終了コード0。実データは `example-output/nvd-live-v2.1/` に同梱。
- Windows PowerShell 5.1でのJSON配列の出力契約について、互換の出力を再現した限定テストも成功。ただしWindows 5.1そのものでは実行していません。

利用者のWindows / PowerShell 7.6.10での実行、Red Hat・ALAS・Oracleの全件実取得、タスクの無人実行は、この検証環境では確認していません。確認できた内容と残る条件は `VALIDATION.md` に記載しています。

## 参考資料

- [Microsoft: ScriptBlock.GetNewClosure](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.scriptblock.getnewclosure?view=powershellsdk-7.4.0)
- [Red Hat Security Data API](https://docs.redhat.com/en/documentation/red_hat_security_data_api/1.0/security_data_api-security_data_api_overview)
