# Critical Watch の使い方

Critical Watch は5つの公開情報源から脆弱性の候補を集め、前回からの変化をこの PC に保存します。CVSS 基本値が 9.0 以上、公開元による Critical 評価、CISA の悪用確認済みカタログ（KEV）への掲載のいずれかが収集条件です。KEV は初回は掲載日が収集期間に入る CVE を対象とし、その後はカタログの変更も追います。自分の環境に該当するかは、一覧を見て判断します。

## 収集する

`critical-watch` フォルダーで PowerShell を開き、次の1行を実行します。

```powershell
.\Collect-Critical.ps1 -OutputDirectory .\data\watch -NoNotify
```

これで **収集 → 前回との比較 → レポート保存** が1回で完了します。初回は `-OutputDirectory` に未作成のフォルダーを指定してください。2回目以降も同じフォルダーを指定すると、前回からの変更を追跡できます。

Critical への昇格・格下げ・再昇格を再現するには、リポジトリ直下で `.\tests\Test-RatingTransitions.ps1` を実行します。このオフライン試験は毎回新しい一時フォルダーを使います。[新規運用の検証記録](fresh-start-validation.md)

## 結果を見る

実行後、画面の `Saved run` に表示されたフォルダーを開きます。

| 知りたいこと | 開くファイル |
|---|---|
| 今回、何が追加・更新されたか | `candidates.csv`。Excelで件名、変更理由、参照URLを確認できます。 |
| 取得元はすべて成功したか | `status.json`。取得元ごとの成否と件数が載っています。変更が0件でも保存されます。 |
| 取得元の警告が届いた理由は何か | 通知に表示された実行の `status.json` を開き、該当する取得元の `Warnings` を確認します。 |
| 前回までの分を含めて、何が確認待ちか | `data/watch/review-queue.csv`。確認待ちの候補をまとめた一覧です。 |

## Windows・Teams 通知と自動実行

手動で使う場合は、必要なときに同じ収集コマンドを実行します。12時間ごとに自動収集し、Windows で通知を受け取る場合は、収集用アカウントで収集タスクを、通知を受け取る利用者で監視タスクを一度ずつ登録します。両方に収集と同じ保存先を指定します。

```powershell
# サインイン中に収集するタスクを登録
.\Register-CriticalTask.ps1 -OutputDirectory .\data\watch

# この Windows 利用者に通知する監視タスクを登録
.\Register-CriticalBatchMonitor.ps1 -OutputDirectory .\data\watch
```

登録後、既定では RHEL・Amazon Linux・MySQL に関係する新規候補や重要な更新を日本語で通知します。手動収集の `-NoNotify` は今回の Teams 投稿だけを省きます。Teams にも届けたい場合は Webhook を設定し、手動実行では `-NoNotify` を外します。Teams・自動収集・Windows 通知の設定は [README の第4〜6章](../README.md) にあります。
