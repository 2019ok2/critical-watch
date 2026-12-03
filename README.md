# critical-watch

Windows で半日に一度、公開されている脆弱性情報を集め、**CVSS 9.0 以上または Critical** の候補を確認一覧に残し、RHEL・Amazon Linux・MySQL に関係する新しい候補を Teams に通知する PowerShell スクリプトです。

PowerShell scripts for Windows that collect CVSS >= 9.0 or Critical vulnerability advisories every 12 hours and notify Microsoft Teams. Documentation is in Japanese.

| 取得元 | 取得方法 |
|---|---|
| NVD | CVE API 2.0（全製品） |
| Red Hat | Security Data API（RHEL の記載有無も判定） |
| Amazon Linux 2023 | ALAS2023 インデックス |
| Oracle MySQL | 公式 CSAF RSS と JSON |

自社環境への影響（RDS for MySQL を含む）は自動判定しません。候補を集め、確認状態とメモを台帳に記録する運用を前提にしています。

## はじめに

Windows PowerShell 5.1 または PowerShell 7 で動きます。追加のモジュールは不要です。[Git for Windows](https://gitforwindows.org/) で clone したフォルダーからそのまま実行します。ZIP にまとめる必要はありません。

```powershell
git clone https://github.com/2019ok2/critical-watch.git
cd critical-watch

.\Test-CriticalWatch.ps1          # オフラインテスト
.\Test-CriticalEnvironment.ps1    # 実行環境と取得元への接続を確認
.\Collect-Critical.ps1            # 手動で一度収集
.\Set-CriticalTeamsWebhook.ps1    # Teams 通知を使う場合
.\Register-CriticalTask.ps1       # 12時間ごとのタスクを登録
```

手順・出力ファイル・通知の条件・取得元ごとの限界は **[README-JA.md](README-JA.md)** を、検証した内容は [VALIDATION.md](VALIDATION.md) を参照してください。

新しい版への更新は、同じフォルダーで `git pull` です。収集データ（`data`）と通知範囲の個別設定（`config\notify.local.json`）は Git の管理外なので、更新で上書きされません。
