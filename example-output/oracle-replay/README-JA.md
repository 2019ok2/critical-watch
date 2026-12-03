# Oracle MySQL の再現例

Oracle が公開した 2026 年 11 月の CSAF から、CVE-2026-115557 の製品 ID、CVSS スコアと修正情報のリンクを確認しました。Oracle MySQL Shell 26.10.0 のスコアは 9.8、別製品の Oracle Database Server のスコアは 7.4 です。以下の入力と出力はローカルで再現したものです。

- `inputs/oracle-csaf-reconstructed.json` は、確認した項目を抜粋して再構成した JSON です。公開ファイル全体は含みません。
- `inputs/rss-synthetic.xml` は再現用に作成した RSS です。公開 RSS の取得は検証環境の制限で遮られました。
- `inputs/oracle-csaf-simulated-revision.json` は、後日 MySQL Shell のスコアが 9.8 から 8.8 に変更されたケースを確認するための架空の改訂です。
- `outputs/initial-candidates.json` と CSV は、最初の収集で MySQL Shell の 9.8 と、この製品に対応する修正情報が保存された結果です。
- `outputs/simulated-revision-candidates.json` と CSV は、追跡済みのレコードに 8.8 の改訂を適用した結果です。
- `outputs/review-queue.json` と CSV は、レビュー状態が「確認済み」のまま、メモが保持され、再確認が必要になった結果です。

[Oracle の CSAF JSON](https://www.oracle.com/a/tech/docs/security-alerts/cspunov2026csaf.json) · [Oracle の公開勧告](https://www.oracle.com/security-alerts/cspunov2026.html)
