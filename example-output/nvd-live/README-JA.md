# NVDの実取得例

最終コードでNVD APIを実際に2回取得した結果です。

- 初回の対象期間：2026年12月2日21:45:43.665〜12月3日21:45:43.665（日本時間、24時間）。新規公開と既存CVEの更新を含めて196候補。
- 2回目は対象終了時刻を1分進め、2時間重ねて差分取得。変更出力は0件、未確認の一覧は196件を保持しました。どちらもNVDの収集はSuccessです。
- `initial-candidates.*` と `initial-status.json` が初回の結果、`latest.*` と `status.json` が2回目の結果です。`review-queue.*` が継続一覧です。
- `all-sources-partial-status.json` は別の4取得元通信試験の結果です。この環境でNVDは成功、Red Hat・ALAS・OracleはHTTP 403となり、Partialを記録しました。

いずれも実行時点の公開データであり、その後の配信元の更新によって同じ期間の取得結果が変わる場合があります。196件は全製品の候補数で、RHEL・Amazon Linux・RDSへの影響件数ではありません。
