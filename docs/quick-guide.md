# Critical Watch の使い方

Critical Watch は、5つの公開情報源（NVD、Red Hat、Amazon Linux 2023、Oracle MySQL、CISA KEV）から重大な脆弱性の情報を集め、前回からの変化を記録します。CVSS 9.0 以上、公開元の Critical 評価、CISA KEV（悪用が確認された脆弱性のカタログ）への掲載のいずれかが収集の条件です。自分の環境に関係するかは、一覧を見て人が判断します。

この資料は最初の1回を試すための短い手順です。設定の詳細と仕組みは [README](../README.md) にあります。本番で使う前に設定するもの（実行ポリシー、Teams、定期収集、バックアップなど）は [初回設定の一覧](../README.md#初回設定の一覧)、各ファイルの役割は [資材一覧](../README.md#10-資材一覧) にまとめています。

## 1. 収集する

clone したフォルダーで PowerShell を開き、次を実行します。

```powershell
.\Collect-Critical.ps1
```

1回の実行で、取得、前回との比較、保存までを行います。初回は直前1日分を取得し、2回目以降は前回の続きから取得します。前回と内容が同じ記録は変更として扱いません。終わると、取得元ごとの結果と、この回の保存先（`Saved run:`）が表示されます。

## 2. 結果を見る

| 知りたいこと | 開くファイル |
|---|---|
| 確認が必要な脆弱性 | `data\review-queue.csv`。前回までの分も含む確認待ちの一覧で、Excel で開けます。確認が済んだら閉じてください |
| この回に何が変わったか | `Saved run:` のフォルダーの `candidates.csv` |
| この回に何を通知するか | 同じフォルダーの `notices.json`。Teams と Windows 通知はこの内容を届けます |
| 取得元がすべて成功したか | 同じフォルダーの `status.json`。取得元の警告の詳細もここにあります |

## 3. 確認した結果を記録する

一覧の `Id` と `Revision` を指定して、確認状態とメモを記録します。次の ID と数値は例です。

```powershell
.\Set-CriticalReview.ps1 -Id 'CVE-2026-12345' -ExpectedRevision 2 -Status '確認済み' -Note '対象外（利用していない製品）'
```

記録した候補は、内容が変わらない限り確認待ちに戻りません。スコアや影響製品が変わると、メモを残したまま再確認に戻ります。

## 4. 自動で収集して通知を受ける

平日の 10:00・12:00・17:00 に自動で収集し、Windows 通知で知らせるには、次の2つを一度ずつ登録します。

```powershell
# 収集に使うアカウントで：平日 10:00・12:00・17:00 の収集タスク
.\Register-CriticalTask.ps1

# 通知を受ける利用者で：Windows 通知の監視
.\Register-CriticalBatchMonitor.ps1
```

既定では、RHEL・Amazon Linux・MySQL に関係する新規の脆弱性と重要な変更を通知します。収集の失敗やタスクの停止も知らせます。Teams にも送る場合は、[README 第4章](../README.md#4-teams-通知) で Webhook を設定します。

## 5. うまくいかないとき

- 終了コード（`$LASTEXITCODE`）が `2` なら一部の失敗、`1` なら中断です。表示された警告と `status.json` を確認します。
- 一覧の CSV を開いたままだと一覧を更新できません。閉じてからもう一度収集します。
- 以前の版で作った出力先では、収集が止まることがあります。`-OutputDirectory` で新しいフォルダーを指定して始めます（[README 第8章](../README.md#8-最新版に更新する)）。
- 取得元に接続できるかは `.\Test-CriticalEnvironment.ps1` で確かめられます（[README 第1章](../README.md#1-導入)）。
