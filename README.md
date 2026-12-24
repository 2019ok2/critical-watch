# Critical Watch

公開情報源から、監視している製品の重大な脆弱性の情報を集め、Teams と Windows 通知で知らせる仕組みです。[docs\design.md](docs/design.md) の設計で作っています。作業の進め方と落とし穴は [AGENTS.md](AGENTS.md) にあります。

知らせるのは、設定に書いた製品に関係があり、次のどちらかに当たる脆弱性だけです。

- 重大: その製品の公開元の評価が Critical。または、スコアが 9.0 以上で、評価が Moderate でも Low でもない
- 悪用を確認済み: CISA KEV に載っている

## 今の状況

| 段階 | 状況 |
|---|---|
| 設定、取得元ごとの調査、判定、記録の保存 | 作った。手で動かす |
| 通知の文面（Teams のカードと Windows 通知の文） | 作った |
| Teams への送信、定期報告、秘密の保存、タスクの登録、状態のまとめ | まだ無い |
| Windows 通知、画面 | まだ無い |

今できるのは、実際の取得元から収集して、判定の結果と、届けるメッセージを、判定の記録に保存するところまでです。**通知は、まだどこにも届きません。**

## 動かし方

Windows PowerShell 5.1 か、PowerShell 7.5 以降で動きます。7.4 以前の PowerShell 7 は使いません。日付の形の文字列を、JSON から文字列のまま読めないためです。

### 1. 設定を書く

見本を写して、書き換えます。`config\settings.json` は、Git の管理に入りません。

```powershell
Copy-Item .\config\settings.sample.json .\config\settings.json
```

| 項目 | 書くこと |
|---|---|
| `Products` | 基本の製品。`RHEL 8`、`Amazon Linux 2023`、`MySQL` から選ぶ。RHEL 8 と Amazon Linux 2023 の配布元のパッケージ（openssl、openssh など）は、すべて対象に入るので、1つずつ書かない |
| `Software` | 配布元のほかから、個別に入れたソフトの名前。無ければ空（`[]`）にする |
| `Except` | 通知から除く行の名前。入れていないパッケージ（`webkit2gtk3` など）や、名前の似た別の製品（`openssl_encrypt` など）を書く |
| `ScoreChange` | スコアの変化の通知のしかた |

書いた後に、次で確かめます。取得元にはつなぎません。書き方の詳しい決まりは、設計の 7.3 にあります。

```powershell
pwsh -NoProfile -File .\Test-Settings.ps1
```

### 2. 収集する

```powershell
pwsh -NoProfile -File .\Collect-CriticalWatch.ps1
```

Windows PowerShell 5.1 では、`pwsh -NoProfile` を `powershell -NoProfile -ExecutionPolicy Bypass` に替えます。

- 使う取得元は、設定に書いた製品で決まります。RHEL 8 は Red Hat、Amazon Linux 2023 は ALAS、MySQL は Oracle、個別に入れたソフトは NVD です。CISA KEV は、いつも使います。通信は HTTPS の GET だけで、秘密や PC の情報は送りません。
- 最初の回は、その時点で当たるものを「監視の開始」の1通にまとめます。2回目からは、変わったものだけを出来事にします。
- 取得元が前から変わっていなければ、本文を受け取りません。NVD は、前の続きだけを取ります。
- 個別に入れたソフトがあると、最初の回は、NVD の過去120日分を取ります。開発用の PC で、PowerShell 7 は約15〜20分、Windows PowerShell 5.1 は約35分かかりました。ソフトの名前を加えた回と、ソフトの `Except` から名前を外した回も、同じです。
- 記録は `records\` に保存します（`sites` は調査、`judgements` は判定とメッセージ、`runs` は収集、`logs` は進行ログ）。Git の管理には入りません。別の場所を使うときは、`-DataDirectory <フォルダー>` を渡します。
- 終了コードは、0 が成功、2 が運用の問題あり（取得元の失敗、読めない記録、設定の問題など）、1 が記録を読めないか保存できないときです。
- 同時に2つ動かさないでください。同じ出来事が2回確定することがあります。

## ファイル

### 入口、設定、文書

| ファイル | 役割 |
|---|---|
| `Collect-CriticalWatch.ps1` | 収集の入口。1回の収集をして、終了コードを返す |
| `Test-Settings.ps1` | 設定ファイルが通るかと、通らない場所と理由を出す |
| `Test-CriticalWatch.ps1` | オフラインの全テストの入口 |
| `config\settings.sample.json` | 設定の見本 |
| `docs\design.md` | 設計、規則（R1〜R10）、経緯、決定の記録、未決事項、実験の記録。コードより先に更新する |
| `AGENTS.md` | 作業の進め方と、作業の中で学んだこと |
| `README.md` | この文書 |
| `.gitattributes` | 改行コードを変換せずに、保存し、取り出す指定 |
| `.gitignore` | 収集の記録、使う人の設定、環境の情報、手元だけのファイルを、Git の管理から外す指定 |

### 部品（`src`）

| ファイル | 役割 |
|---|---|
| `src\Load.ps1` | すべての部品を、要る順に読み込む |
| `src\Store.ps1` | データのファイルの読み書きのすべて。新しいファイルを作るだけで、変更、置き換え、削除はしない |
| `src\Names.ps1` | 設定に書いた名前と、取得元が書いた製品名の比べ方 |
| `src\Settings.ps1` | 設定の読み取りと確かめ |
| `src\Http.ps1` | 通信。待ち時間、試し直し、圧縮、変わっていなければ受け取らない要求 |
| `src\Observations.ps1` | 取得元の応答を読む部品が共通に使う、観測の形と、項目の確かめ方 |
| `src\Investigate.ps1` | 取得元ごとの調査の共通の部分。調査の記録の保存 |
| `src\Judge.ps1` | 判定と出来事。ファイルにも通信にも触れない |
| `src\Messages.ps1` | Teams のカードと Windows 通知の文面 |
| `src\Collect.ps1` | 1回の収集の流れ。調査、判定、記録の保存 |
| `src\investigations\Nvd.ps1` | NVD の調査。後ろのページから前へ読む |
| `src\investigations\CisaKev.ps1` | CISA KEV の調査 |
| `src\investigations\Alas.ps1` | Amazon Linux 2023 の調査 |
| `src\investigations\OracleMySql.ps1` | Oracle の MySQL の調査 |
| `src\investigations\RedHat.ps1` | Red Hat の調査 |
| `src\sources\Nvd.ps1` | NVD の URL と、1ページの読み取り |
| `src\sources\CisaKev.ps1` | CISA KEV のカタログの URL と読み取り |
| `src\sources\Alas.ps1` | Amazon Linux 2023 の勧告の一覧の URL と読み取り |
| `src\sources\OracleRss.ps1` | Oracle の RSS の URL と読み取り |
| `src\sources\OracleCsaf.ps1` | Oracle の文書（CSAF）の読み取り。MySQL の製品だけを読む |
| `src\sources\RedHatCveMap.ps1` | Red Hat のすべての CVE を載せたファイル（`cvemap.xml`）の URL と読み取り |

### テスト（`tests`）

| ファイル | 役割 |
|---|---|
| `tests\Test-RealNvd.ps1` | 実際の NVD から取って、最後まで読めることと、取りこぼしが無いことを確かめる。`-Online` を付けたときだけ動く |
| `tests\SourceRules.ps1` | 規則（R1、R4、R10）を、ソースの構文から確かめる検査 |
| `tests\Assert.ps1` | 確かめの関数と、別のプロセスを動かす補助 |
| `tests\SourceTests.ps1` | 読み取りと判定のテストが共通に使う補助 |
| `tests\JudgeTests.ps1` | 判定のテストが使う補助 |
| `tests\FakeSources.ps1` | 収集のテストが使う、偽の取得元 |
| `tests\helpers\Hold-File.ps1` | ファイルを開き続ける、別のプロセス |
| `tests\helpers\Grab-NewFiles.ps1` | 新しいファイルをすぐに開く、別のプロセス |
| `tests\helpers\Serve-Http.ps1` | この PC の中だけで受ける、偽の HTTP のサーバー |
| `tests\Test-Store.ps1` | 保存の部品と、規則の検査のテスト |
| `tests\Test-Names.ps1` | 名前の比べ方のテスト |
| `tests\Test-Settings.ps1` | 設定の部品のテスト |
| `tests\Test-Http.ps1` | 通信の部品のテスト |
| `tests\Test-Observations.ps1` | 読み取りの共通の部品のテスト |
| `tests\Test-Nvd.ps1` | NVD の読み取りのテスト |
| `tests\Test-CisaKev.ps1` | CISA KEV の読み取りのテスト |
| `tests\Test-Alas.ps1` | Amazon Linux 2023 の読み取りのテスト |
| `tests\Test-OracleRss.ps1` | Oracle の RSS の読み取りのテスト |
| `tests\Test-OracleCsaf.ps1` | Oracle の文書の読み取りのテスト |
| `tests\Test-RedHatCveMap.ps1` | Red Hat のファイルの読み取りのテスト |
| `tests\Test-Judge.ps1` | 判定のテスト |
| `tests\Test-Messages.ps1` | 通知の文面のテスト |
| `tests\Test-Collect.ps1` | 収集のテスト。偽の取得元を使う。今は、後半が失敗する |

## テスト

動作は、実際の取得元から新しく取ったデータで確かめます。

```powershell
pwsh -NoProfile -File .\tests\Test-RealNvd.ps1 -Online -WaitMinute 10
```

手で作ったデータや、偽の取得元を使うオフラインのテストも残っています。どうするかは、決めていません（設計の14章）。`Test-Collect.ps1` が失敗するので、次の全テストは、今は最後まで通りません。

```powershell
pwsh -NoProfile -File .\Test-CriticalWatch.ps1
```

## 書き方の決まり

- 人が読む文は、日本語で書きます。日本語を含む PowerShell のファイルは、BOM 付きの UTF-8 で保存します。Windows PowerShell 5.1 は、BOM の無いファイルを Windows の既定の文字コードで読むためです（規則 R10）。
- 改行は LF です。
- そのほかの規則は、[docs\design.md](docs/design.md) の11章にあります。
