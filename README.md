# Critical Watch

公開情報源から、監視している製品の、対応を急ぐ脆弱性の情報を集め、Teams と Windows 通知で知らせる仕組みです。[docs\design.md](docs/design.md) の設計で作っています。作業の進め方と落とし穴は [AGENTS.md](AGENTS.md) にあります。

知らせるのは、設定に書いた製品に関係があり、次のどれかに当たる脆弱性だけです。

| 区分 | 条件 | Teams への届き方 |
|---|---|---|
| 悪用を確認済み | CISA KEV に載っている | 1件に1通 |
| 重大 | その製品の公開元の評価が Critical。または、スコアが 9.0 以上で、評価が Moderate でも Low でもない | 1件に1通 |
| 重要 | その製品の公開元の評価が Important か High。評価の無い取得元（Oracle、NVD）では、スコアが 7.0 以上 | 収集の回ごとに、1通か数通にまとめる |

「重要」を知らせるかどうかは、製品ごとに、設定で切り替えられます（下の「監視の範囲を切り替える」）。

## 今の状況

| 段階 | 状況 |
|---|---|
| 設定、取得元ごとの調査、判定、記録の保存 | 作った |
| 重大、悪用を確認済み、重要の通知と、製品ごとの範囲の切り替え | 作った。実際の取得元のデータで、テストが別に数えたものと、すべて同じことを確かめた |
| 通知の文面（Teams のカードと Windows 通知の文） | 作った |
| Teams の Webhook の URL の保存と、Teams への送信 | 作った。実際の Teams が受け取ることは、まだ確かめていない |
| サーバーに入っているパッケージの一覧（`Except` に書く名前を選ぶため） | 作った。公開コンテナーで確かめた。運用中のサーバーでは、まだ動かしていない |
| 定期報告、収集の止まりの見張り、二重に動かさない仕組み | 作った。実際の取得元のデータと、進めた時計で確かめた |
| Windows 通知 | 作った。実際の画面に出ることは、まだ確かめていない |
| 認証の要るプロキシ | Windows の認証（NTLM、Negotiate、Kerberos）に応じるようにした。実際のプロキシでは、まだ確かめていない |
| 自動で動かすこと | 人が、Windows の「タスク スケジューラ」の画面で登録する（下の「5. 自動で動かす」）。登録したタスクでの動作は、まだ確かめていない |

### まだ作っていないもの

| もの | 無いときの影響 |
|---|---|
| 画面（`Open-CriticalWatch.ps1`） | 監視の開始の全件と根拠を、コマンドで見る（[docs\operation-check.md](docs/operation-check.md) の3章）。CSV の出力も、画面で行う予定 |
| 確認の記録（未確認、確認中、確認済みとメモ） | 誰が何を確認したかを、このシステムには残せない。画面と一緒に作る |
| NVD の API キー | ほとんど無い。キーで縮むのは要求の間の待ち時間で、今は、1ページを読む時間（約17秒）のほうが、待ち時間（6.5秒）より長い |
| 状態のまとめ | 記録が増えると、収集が少しずつ遅くなる。10週間分で約4秒なので、急がない |

決まっていないことと、弱いところは、[docs\design.md](docs/design.md) の14章にあります。

### 知っておくこと

- **MySQL:** 2026-12-25 の時点で、Oracle の2026年12月の文書（`cspudec2026csaf.json`）が正しい形ではなく、読めません。ほかの33個の文書は、判定に使います。読めない文書の名前を「読めない記録」として知らせ、直るまで、収集の終了コードは 2 になります。12月に加わった MySQL の脆弱性は、Oracle の勧告のページで確かめてください。文書が直れば、次の収集で自動で入ります。
- **RDS for MySQL:** 設定には `MySQL` と書きます。重大か重要かは Oracle のスコアで決め、「RDS で直った版」を AWS のページから添えます。ふつうのマイナーバージョン（`8.4.13` など）で直ったものは、AWS のページに載りません。知らせた後に修正版が出たことは、知らせません。
- **個別に入れたソフト（NVD）:** 収集を始める5分前までの変更を取ります。それより後の変更は、次の調査で分かります。NVD の案内に合わせて、約2時間おきに取ります。

## 動かし方

Windows に入っている Windows PowerShell 5.1（`powershell`）で動かします。PowerShell 7（`pwsh`）には対応しません。

後から動かさない場所に、新しく置きます。

```powershell
git clone https://github.com/2019ok2/critical-watch.git C:\CriticalWatch
```

「このシステムではスクリプトの実行が無効になっているため…」と出るときは、次を1回だけ実行します。自分の PC で作ったスクリプトと、`git clone` で取ったスクリプトを、動かせるようになります。会社の決まりで変えられないときは、PC の管理者に相談してください。実行の制限を外す指定（`-ExecutionPolicy Bypass`）は、付けません。ウイルス対策ソフトに、不正なプログラムと見分けてもらえなくなるためです。

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### 1. 設定を書く

見本を写して、書き換えます。`config\settings.json` は、Git の管理に入りません。

```powershell
Copy-Item .\config\settings.sample.json .\config\settings.json
```

| 項目 | 書くこと |
|---|---|
| `Products` | 基本の製品。`RHEL 8`、`Amazon Linux 2023`、`MySQL` から選ぶ。RHEL 8 と Amazon Linux 2023 の配布元のパッケージ（openssl、openssh など）は、すべて対象に入るので、1つずつ書かない |
| `Software` | 配布元のほかから、個別に入れたソフトの名前。無いか、まだ調べていなければ、空（`[]`）にする。調べ方は、下の「4. サーバーに入っているパッケージの一覧を作る」の「個別に入れたソフトを調べる」 |
| `Level` | 通知の範囲。製品とソフトの1つずつに書く。`Important` は重要まで、`Critical` は重大と悪用を確認済みだけ。書かなければ `Important` |
| `Except` | 通知から除く行の名前。入れていないパッケージ（`webkit2gtk3` など）や、名前の似た別の製品（`openssl_encrypt` など）を書く。入れていないことは、下の「4. サーバーに入っているパッケージの一覧を作る」で確かめる。はじめは空のままでよい |
| `ScoreChange` | スコアの変化の通知のしかた |

書いた後に、次で確かめます。取得元にはつなぎません。書き方の詳しい決まりは、設計の 7.3 にあります。

```powershell
powershell -NoProfile -File .\Test-Settings.ps1
```

#### 監視の範囲を切り替える

`config\settings.json` を書き換えて保存し、`Test-Settings.ps1` で確かめます。次の収集から効きます。タスクの登録は、変えません。

```json
{ "Name": "RHEL 8", "Level": "Critical", "Except": ["webkit2gtk3", "firefox", "thunderbird"] },
{ "Name": "Amazon Linux 2023", "Level": "Important" }
```

| 切り替えたいこと | 書き換えるところ | 次の収集で届くもの |
|---|---|---|
| 重大だけにする | その製品の `Level` を `Critical` にする | 何も届かない。その後の「重要」が止まる |
| 重要まで広げる | その製品の `Level` を `Important` にする | 新しく範囲に入った分が、「監視の開始」の1通で届く |
| 製品やソフトを加える | `Products` か `Software` に書く | 加えた分が、「監視の開始」の1通で届く |
| 製品やソフトを外す | `Products` か `Software` から消す | 何も届かない |
| 入れていないパッケージを除く | その製品の `Except` に書く | 何も届かない |

- `Critical` にした製品の「重要」は、KEV に載るか、重大に上がるまで届きません。`Critical` にしている製品の名前は、毎日の定期報告に出ます。
- 「重要」の数は、製品で大きく違います。`Except` が空のとき、RHEL 8 では、この3か月の平日に平均15件、多い日に138件ありました。
- 書き間違い（`critical`、`High` など）は、通りません。直すまで、前の設定で監視を続け、「設定の問題」として知らせます。

### 2. Teams の送り先を保存する

Teams の「ワークフロー」で、チャネルに投稿する Webhook を作り、その URL を保存します。**収集を動かすのと同じ Windows のアカウントで動かします。**

```powershell
powershell -NoProfile -File .\Set-CriticalWatchTeams.ps1
```

- URL を入力すると、テストの1通を送り、受け取られたときだけ保存します。入力した文字は、画面に出ません。
- URL は暗号化して、`%LOCALAPPDATA%\CriticalWatch\secrets\` に置きます。同じ PC の、同じアカウントだけが復号できます。URL を知っていれば誰でも投稿できるので、ほかの場所に書かないでください。
- 保存した送り先を試すときは `-Test`、送るのをやめるときは `-Remove` を付けます。
- 保存しなければ、Teams には送りません。収集と記録は、そのまま動きます。

### 3. 収集する

```powershell
powershell -NoProfile -File .\Collect-CriticalWatch.ps1
```

- 使う取得元は、設定に書いた製品で決まります。RHEL 8 は Red Hat、Amazon Linux 2023 は ALAS、MySQL は Oracle、個別に入れたソフトは NVD です。MySQL では、AWS の RDS のページも読み、「RDS のどの版で直ったか」を知らせに添えます。CISA KEV は、いつも使います。取得元への通信は HTTPS の GET だけで、秘密や PC の情報は送りません。プロキシは、Windows の設定に従います。Windows の認証を使うプロキシには、収集を動かしているアカウントで応じます。名前とパスワードを入力させる方式（Basic）のプロキシには、対応していません。
- Teams には、送り先を最初に保存した後の結果だけを、古い順に送ります。1通につき3回試し、送れなければ、次の収集で続きから送ります。
- 最初の回は、その時点で当たるものを「監視の開始」の1通にまとめます。2回目からは、変わったものだけを出来事にします。
- 取得元が前から変わっていなければ、本文を受け取りません。NVD は、前の続きだけを取ります。
- 個別に入れたソフトがあると、最初の回は、NVD の過去120日分を取ります。開発用の PC で、判定まで含めて約26分かかりました。ソフトの名前を加えた回と、ソフトの `Except` から名前を外した回も、同じです。
- 記録は `records\` に保存します（`sites` は調査、`judgements` は判定とメッセージ、`teams` は Teams に受け取られたメッセージ、`runs` は収集、`logs` は進行ログ）。Git の管理には入りません。別の場所を使うときは、`-DataDirectory <フォルダー>` を渡します。
- 終了コードは、0 が成功、2 が運用の問題あり（取得元の失敗、読めない記録、設定の問題、Teams に送れなかったなど）、1 が記録を読めないか保存できないときです。
- 前の収集がまだ動いていれば、何もせずに、終了コード 1 で終わります。
- 日付が変わった最初の収集は、0件でも、Teams に定期報告を送ります。届かない日は、PC、収集、Teams のどれかが止まっています。

### 4. サーバーに入っているパッケージの一覧を作る

`Except` に書く名前を選ぶための一覧です。収集は、この一覧を使わないので、作らなくても、検知は変わりません。

1. RHEL 8 と Amazon Linux 2023 の、すべてのサーバーで、次を1回ずつ動かします。読むだけで、サーバーの設定やパッケージは変えません。今のフォルダーに、`<サーバーの名前>.txt` ができます。

   ```bash
   f="$(uname -n).txt"
   rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\t%{SUMMARY}\n' > "$f" && echo "# end $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$f"
   ```

2. できたファイルを、そのまま、この PC の `output\サーバーの一覧\` に写します。画面の文字を写して貼ると、タブが空白に変わって使えません。1台につき、いちばん新しい1つだけを置きます。
3. 収集（上の3）を1回は動かした後で、次を動かします。1分ほどかかります。

   ```powershell
   powershell -NoProfile -File .\New-InstalledList.ps1
   ```

4. `output\標準ソフト一覧\` に、OS ごとに2つの CSV ができます。

| ファイル | 中身 |
|---|---|
| `<OS>_導入済みパッケージ_<時刻>.csv` | 入っているパッケージ。版、入っているサーバー、関係する CVE の数 |
| `<OS>_入っていない名前_<時刻>.csv` | 入っていると分からなかった名前。`Except` に書いてよいのは、区分が「入っていない」のものだけ。件数の多い順に並ぶので、上から選ぶ |

- `Except` に書く前に、その名前のソフトを使っていないことを、人が確かめます。除いたパッケージの脆弱性は、届きません。
- サーバーが1台でも抜けると、そこにだけ入っているものが「入っていない」に出ます。すべてのサーバーのファイルをそろえます。
- パッケージを加えたら、一覧を作り直し、`Except` を見直します。
- 切れたファイルなど、使えないものが1つでもあれば、理由を出して、一覧を作りません（終了コード 2）。
- `RHEL8_標準パッケージ.csv` と `AmazonLinux2023_標準パッケージ.csv` は、2026-12-24 に公開の情報から作った参考です。サーバーの中身とは違うので、`Except` の根拠に使いません。
- サーバーの名前と、入っているものの一覧は、公開しません。`output\` は、Git の管理に入りません。

#### 個別に入れたソフトを調べる

設定の `Software` に書く名前を選ぶための手順です。本番サーバーを動かせるようになってから行います。運用を始めた後でもかまいません。**`Software` に書くまで、配布元のほかから入れたソフトの脆弱性は届きません。**

1. `Get-ServerSoftware.sh` を、RHEL 8 と Amazon Linux 2023 の、すべてのサーバーに写し、サーバーごとに1回動かします。読むだけで、サーバーの設定やパッケージは変えません。

   ```bash
   sudo bash Get-ServerSoftware.sh
   ```

2. 今のフォルダーにできた2つのファイルを、そのまま、この PC の `output\サーバーの一覧\` に写します。`<サーバーの名前>.txt` は、上の1のコマンドと同じ形なので、`New-InstalledList.ps1` にそのまま使えます。上の1を、別に動かす必要はありません。
3. `<サーバーの名前>.software.tsv` を見ます。最後の行が `# end` で始まらなければ、途中で切れているので、取り直します。`unread` の行があれば、そこは調べられていません（終了コード 2）。理由を直して動かし直すか、人が別に確かめます。使っているソフトの製品名を、`config\settings.json` の `Software` に書きます。

   | 種類 | 中身 |
   |---|---|
   | `rpm-other` | OS の配布元でない RPM |
   | `running`、`service` | RPM のものでない、動いているプログラムとサービス |
   | `path` | `/opt`、`/usr/local`、`/srv` の中身 |
   | `java`、`python`、`npm` | Java、Python、npm の部品。ソフトの中に入っている部品も、すべて出る。数百行になることがある |
   | `container` | コンテナーのイメージ。中身は見ない |
   | `unread` | 調べられなかった所。読めないフォルダー、ネットワークの先のフォルダー、イメージの一覧を読めなかった `docker` か `podman` |

4. 設定が通るかを確かめます。

   ```powershell
   powershell -NoProfile -File .\Test-Settings.ps1
   ```

5. 次の収集で届く「監視の開始」で、ソフトごとの、当たった件数と製品名を見ます。0件のソフトと、知らない製品名が混じるソフトは、書いた名前を見直します。ソフトを加えた回の収集は、約26分かかります。

- 1つのファイルだけのプログラムなどは、置き場所しか分かりません。製品名は、人が決めます。
- 確かめたのは、公開コンテナーだけです。実際のサーバーでは、まだ動かしていません。
- ソフトを加えたら、もう一度調べて、`Software` を見直します。

### 5. 自動で動かす

登録は、人が、Windows の「タスク スケジューラ」の画面で行います。スクリプトは、タスクを登録も変更もしません。収集を手で動かして（上の3）、結果を確かめてから行います。2つのタスクは、Teams の URL を保存したのと同じ Windows のアカウントで登録します。

`<クローンの場所>` は、このフォルダーの場所（例: `C:\CriticalWatch`）に置き換えます。

#### 収集のタスク（平日の 10:00 から 17:00 まで、30分おき）

タスク スケジューラを開き、右の「タスクの作成」を選びます（「基本タスクの作成」ではありません）。

| タブ | 項目 | 入れる値 |
|---|---|---|
| 全般 | 名前 | `CriticalWatch-Collect`（この名前のとおりに。監視が、この名前で予定を読む） |
| 全般 | セキュリティ オプション | 「ユーザーがログオンしているかどうかにかかわらず実行する」。「パスワードを保存しない」と「最上位の特権で実行する」には、チェックを入れない |
| トリガー（1つ目） | 設定 | 「毎週」、開始 10:00:00、1週間ごと、月・火・水・木・金 |
| トリガー（1つ目） | 詳細設定 | 「繰り返し間隔」に `30 分間`、「継続時間」に `7 時間` と入れる |
| トリガー（2つ目） | 設定 | 「毎週」、開始 17:00:00、1週間ごと、月・火・水・木・金。繰り返しは付けない |
| 操作 | プログラム/スクリプト | `powershell.exe` |
| 操作 | 引数の追加 | `-NoProfile -File "<クローンの場所>\Collect-CriticalWatch.ps1"` |
| 操作 | 開始 | `<クローンの場所>`（引用符は付けない） |
| 条件 | 電源 | 「コンピューターを AC 電源で使用している場合のみ…」のチェックを外す |
| 設定 | 開始できなかったとき | 「スケジュールされた時刻にタスクを開始できなかった場合、すぐにタスクを実行する」にチェックを入れる |
| 設定 | 既に実行中のとき | 「新しいインスタンスを開始しない」 |

- 「OK」を押すと、Windows がパスワードを聞きます。Windows が管理し、このシステムは見ません。
- 17:00 を別のトリガーにするのは、繰り返しの最後の回が、PC の負荷によって動かないことがあるためです。
- 「ログオンしているかどうかにかかわらず」が会社の決まりで使えないときは、「ログオンしているときのみ」にします。サインアウト中は収集されず、収集の間は窓が見えます。

#### 監視のタスク（Windows 通知）

| タブ | 項目 | 入れる値 |
|---|---|---|
| 全般 | 名前 | `CriticalWatch-Monitor` |
| 全般 | セキュリティ オプション | 「ユーザーがログオンしているときのみ実行する」（通知を画面に出すため） |
| トリガー | タスクの開始 | 「ログオン時」、「特定のユーザー」に自分 |
| トリガー | 詳細設定 | 「繰り返し間隔」に `5 分間`、「継続時間」に「無期限」 |
| 操作 | プログラム/スクリプト | `powershell.exe` |
| 操作 | 引数の追加 | `-NoProfile -WindowStyle Minimized -File "<クローンの場所>\Watch-CriticalWatch.ps1"` |
| 操作 | 開始 | `<クローンの場所>` |
| 条件 | 電源 | 「コンピューターを AC 電源で使用している場合のみ…」のチェックを外す |
| 設定 | 停止 | 「タスクを停止するまでの時間」のチェックを外す |
| 設定 | 既に実行中のとき | 「新しいインスタンスを開始しない」 |

- サインインすると、「Critical Watch の監視」の窓が1つ、最小化して開きます。PC の設定によっては、大きいまま開くので、そのときは手で最小化します。開いたままにしてください。失敗の理由は、この窓に出ます。閉じても、5分以内にもう一度開きます。
- 通知の送信元は「Windows PowerShell」と表示されます。見出しは「Critical Watch」で始まります。

#### 登録した後に確かめること

1. 収集のタスクを右クリックして「実行する」を選びます。数分後に、「前回の実行結果」が `0x0`（成功）か `0x2`（運用の問題あり。理由は Teams の知らせにあります）になり、`records\runs\` に新しいファイルができます。`0x1` のときは、`records\logs\` のいちばん新しいファイルを見ます。
2. 監視のタスクを「実行する」と、「Critical Watch: 監視を始めた」という Windows 通知が出ます。出ないときは、Windows の設定の「通知」で、「Windows PowerShell」がオンかを見ます。
3. ウイルス対策ソフトが止めたときは、**除外の設定をせずに**、タスクを無効にして、検知の名前を知らせてください。
4. 次の平日の 10:00 過ぎに、定期報告が Teams に届きます。

### 6. 運用しながら、問題がないことを確かめる

本番の PC で動かしながら、止まっていないか、見逃しが無いか、届いているかを確かめます。手順は [docs\operation-check.md](docs/operation-check.md) にあります。登録の前に読んでください。

## ファイル

### 入口、設定、文書

| ファイル | 役割 |
|---|---|
| `Collect-CriticalWatch.ps1` | 収集の入口。1回の収集をして、終了コードを返す |
| `Watch-CriticalWatch.ps1` | 監視の入口。5分おきに確かめて、Windows 通知で知らせる。`-Once` を付けると、1回だけ |
| `Set-CriticalWatchTeams.ps1` | Teams の Webhook の URL の保存、テスト、取りやめ |
| `Test-Settings.ps1` | 設定ファイルが通るかと、通らない場所と理由を出す |
| `New-InstalledList.ps1` | サーバーの RPM の記録から、入っているパッケージと、入っていない名前の一覧を作る |
| `Get-ServerSoftware.sh` | サーバーで動かし、RPM の一覧と、配布元のほかから入れたソフトの一覧を作る |
| `Test-CriticalWatch.ps1` | オフラインの全テストの入口 |
| `config\settings.sample.json` | 設定の見本 |
| `docs\design.md` | 設計、規則（R1〜R10）、経緯、決定の記録、未決事項、実験の記録。コードより先に更新する |
| `docs\operation-check.md` | 運用しながら、問題がないことを確かめる手順 |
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
| `src\Secrets.ps1` | 秘密（Teams の Webhook の URL）の、暗号化した保存と読み取り |
| `src\Teams.ps1` | Teams への送信、送り直し、受け取られた記録 |
| `src\Collect.ps1` | 1回の収集の流れ。調査、判定、定期報告、送信、記録の保存 |
| `src\Schedule.ps1` | 登録されているタスクの予定の読み取り。登録も変更もしない |
| `src\Monitor.ps1` | 1回の監視。表示していない知らせ、収集の止まり、Teams への送信の失敗を見つける |
| `src\WindowsNotification.ps1` | Windows 通知の表示 |
| `src\investigations\Nvd.ps1` | NVD の調査。後ろのページから前へ読む |
| `src\investigations\CisaKev.ps1` | CISA KEV の調査 |
| `src\investigations\Alas.ps1` | Amazon Linux 2023 の調査 |
| `src\investigations\OracleMySql.ps1` | Oracle の MySQL の調査 |
| `src\investigations\RdsMySql.ps1` | RDS の修正版の調査。判定には使わず、知らせに添える |
| `src\investigations\RedHat.ps1` | Red Hat の調査 |
| `src\sources\Nvd.ps1` | NVD の URL と、1ページの読み取り |
| `src\sources\CisaKev.ps1` | CISA KEV のカタログの URL と読み取り |
| `src\sources\Alas.ps1` | Amazon Linux 2023 の勧告の一覧の URL と読み取り |
| `src\sources\OracleRss.ps1` | Oracle の RSS の URL と読み取り |
| `src\sources\OracleCsaf.ps1` | Oracle の文書（CSAF）の読み取り。MySQL の製品だけを読む |
| `src\sources\RdsMySql.ps1` | AWS の RDS のページの URL と、版ごとの直した CVE の読み取り |
| `src\sources\RedHatCveMap.ps1` | Red Hat のすべての CVE を載せたファイル（`cvemap.xml`）の URL と読み取り |

### テスト（`tests`）

| ファイル | 役割 |
|---|---|
| `tests\Test-RealNvd.ps1` | 実際の NVD から取って、最後まで読めることと、取りこぼしが無いことを確かめる。`-Online` を付けたときだけ動く |
| `tests\Test-RealOracle.ps1` | 実際の Oracle から取って、読めない文書があっても、読めた文書を使うことを確かめる。`-Online` を付けたときだけ動く |
| `tests\Test-RealRds.ps1` | 実際の AWS のページから取って、版ごとの CVE が、テストが別に数えたものと同じこと、知らせに載ること、取得できなくても MySQL の判定が進むことを確かめる。`-Online` を付けたときだけ動く |
| `tests\Test-RealCisaKev.ps1` | 実際の CISA KEV を公式サイトから取って、記録が一覧とすべて同じことと、ソフトの名前（`Log4j`）が、一覧の表記（Log4j2）に当たることを確かめる。`-Online` を付けたときだけ動く |
| `tests\Test-RealLevel.ps1` | 実際の取得元から取って、重大、重要、悪用を確認済みの判定、範囲の切り替え、出来事が、テストが別に数えたものと同じことを確かめる。`-Online` を付けたときだけ動く |
| `tests\Test-RealTeams.ps1` | 実際の取得元から作ったメッセージを、実際の Teams に送って確かめる。`-Online` を付けたときだけ動く |
| `tests\Test-RealMonitor.ps1` | 実際の CISA KEV、Amazon Linux、NVD のデータと、進めた時計で、定期報告、収集の止まり、二重に動かさないこと、NVD の間隔、個別に入れたソフトの範囲を広げることを確かめる。タスクの登録と、本物の Windows 通知の表示はしない。`-Online` を付けたときだけ動く |
| `tests\Test-RealInstalledList.ps1` | Red Hat と AWS の公開コンテナーの `rpm` と、実際の取得元の記録で、パッケージの一覧を確かめる。WSL が要る。`-Online` を付けたときだけ動く |
| `tests\SourceRules.ps1` | 規則（R1、R4、R10）を、ソースの構文から確かめる検査 |
| `tests\Assert.ps1` | 確かめの関数と、別のプロセスを動かす補助 |
| `tests\helpers\Hold-File.ps1` | ファイルを開き続ける、別のプロセス |
| `tests\helpers\Grab-NewFiles.ps1` | 新しいファイルをすぐに開く、別のプロセス |
| `tests\Test-Store.ps1` | 保存の部品と、規則の検査のテスト |
| `tests\Test-Names.ps1` | 名前の比べ方のテスト |
| `tests\Test-Settings.ps1` | 設定の部品のテスト |

## テスト

動作は、実際の取得元から新しく取ったデータで確かめます。

```powershell
powershell -NoProfile -File .\tests\Test-RealNvd.ps1 -Online -WaitMinute 5
powershell -NoProfile -File .\tests\Test-RealCisaKev.ps1 -Online
powershell -NoProfile -File .\tests\Test-RealLevel.ps1 -Online
powershell -NoProfile -File .\tests\Test-RealTeams.ps1 -Online
powershell -NoProfile -File .\tests\Test-RealMonitor.ps1 -Online
powershell -NoProfile -File .\tests\Test-RealInstalledList.ps1 -Online
```

取得元につながないテスト（書き方の規則、設定、名前の比べ方、保存）は、次でまとめて動かします。

```powershell
powershell -NoProfile -File .\Test-CriticalWatch.ps1
```

## 書き方の決まり

- 人が読む文は、日本語で書きます。日本語を含む PowerShell のファイルは、BOM 付きの UTF-8 で保存します。Windows PowerShell 5.1 は、BOM の無いファイルを Windows の既定の文字コードで読むためです（規則 R10）。
- 改行は LF です。
- そのほかの規則は、[docs\design.md](docs/design.md) の11章にあります。
