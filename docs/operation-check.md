# 運用しながら、問題がないことを確かめる手順

本番の収集 PC で実際に動かしながら、次の3つを確かめるための手順です。

| 確かめること | 主な見方 | かかる時間 |
|---|---|---|
| **止まっていないか** | 平日の朝の定期報告（Teams） | 毎日1分 |
| **見逃しが無いか** | 公開元の一覧と、知らせた記録の突き合わせ | 初日と、週に1回。10分ほど |
| **届いているか** | 送った記録と、Teams のチャネルの突き合わせ | 週に1回。5分ほど |

わざと障害を起こすことはしません。ふだんの運用で起きたことを、そのつど確かめます。

## 1. 進め方

| 段階 | 期間 | 今の版 | 新しい版 |
|---|---|---|---|
| 準備と初日（2章、3章） | 1日 | そのまま動かす | 手で1回収集し、突き合わせてから、タスクを登録する |
| 並べて動かす（4章から6章） | 2週間以上。新しい脆弱性の知らせが1件以上届くまで | そのまま動かす。頼るのは、こちら | 確かめ用のチャネルに送る |
| 切り替える（8章） | 7章の条件がすべてそろった日 | 止める | 本番のチャネルに送る |
| 切り替えた後（9章） | ずっと | 2週間は残しておく | 月に1回、突き合わせる |

- 今の版を止めずに進めるので、途中で問題が見つかっても、知らせは途切れません。
- 2週間にするのは、週末を2回またぐためです。1回目に問題が見つかっても、直した後の週末をもう一度見られます。
- 新しい脆弱性の知らせは、`Except` が空なら、ほとんどの週に届きます（2026年10月から12月の公開元の情報で、12週のうち10週）。

> **今は、まだ切り替えられません。** 新しい版が知らせるのは、「重大」（Critical 相当）と、CISA KEV に載ったものだけです。「重要」（Important）の通知は、これから作ります。並べて動かすことは、今から始められます。

## 2. 準備

1. **置き場所を分けます。** 今の版とは別のフォルダーに、新しい版を置きます。今の版のフォルダーは変えません。

   ```powershell
   git clone -b rebuild https://github.com/2019ok2/critical-watch.git C:\CriticalWatch
   ```

2. **確かめ用のチャネルを用意します。** Teams に、今の版とは別のチャネルと、その「ワークフロー」の Webhook を作ります。ワークフローは作った人に結び付くので、共同所有者を1人以上加えます。
3. **設定を書きます。** [README](../README.md) の「1. 設定を書く」のとおりに書きます。**`Except` は、空（`[]`）のままにします。** 除く名前を先に書くと、見逃しと区別できません。
4. **Teams の送り先を保存します。** README の「2. Teams の送り先を保存する」のとおりに、確かめ用のチャネルの URL を保存します。チャネルに「Teams 通知のテスト」が出たことを、目で見ます。
5. **1人を決めます。** 毎朝の定期報告を見る人と、その人が休みの日に代わる人を決めます。

以降のコマンドは、新しい版のフォルダーで、Windows PowerShell に貼り付けて使います。

## 3. 初日

### 3.1 手で1回、収集する

```powershell
powershell -NoProfile -File .\Collect-CriticalWatch.ps1
```

開発用の PC では約5分、個別に入れたソフト（`Software`）を書くと約26分かかりました。`Software` を書いたときは、今の版が動く時刻と重ねません。どちらの版も NVD を使い、NVD には回数の制限があるためです。

確かめ用のチャネルに、次の2通が届けば進みます。

- 「監視の開始　初めての収集で n件」
- 「発生　読めない記録: Oracle」（Oracle の2026年12月の文書が壊れているため。直るまで続く、分かっている問題です。このため、終了コードは 2 になります）

「監視の開始」の1通に載るのは、一部だけです。通知には「全 n件は収集の PC の画面で見られる」と出ますが、画面はまだありません。全件は、次のコマンドで CSV にして見ます。

```powershell
$null = New-Item -ItemType Directory -Force .\output
Get-ChildItem .\records\judgements\*.json |
    ForEach-Object { (Get-Content $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json).Start.Items } |
    Select-Object @{n='ID';e={$_.Key}}, @{n='製品';e={$_.Now.Related -join '、'}}, @{n='公開元の評価で重大';e={$_.Now.Critical}}, @{n='いちばん高いスコア';e={$_.Now.MaxScore}}, @{n='KEV に載った日';e={$_.Now.KevAdded}} |
    Export-Csv .\output\監視の開始の一覧.csv -NoTypeInformation -Encoding UTF8
```

### 3.2 見逃しが無いかを、突き合わせる

公開元の一覧から、最近30日の重大なものを集め、収集が知らせたかを1件ずつ照らします。Red Hat と CISA は、収集が読むものとは別の入口から集めます。Amazon は、同じページを別の読み方で読みます。読むだけで、記録は変えません。30秒ほどかかります。

```powershell
$from = (Get-Date).AddDays(-30).ToString('yyyy-MM-dd')
$ids = @(
    # Amazon: 深刻度が Critical の勧告
    $page = (Invoke-WebRequest -UseBasicParsing -UserAgent CriticalWatch -Uri 'https://alas.aws.amazon.com/alas2023.html').Content
    foreach ($row in ($page -split "<tr id='")) { if ($row -match '>Critical</td>' -and $row -match '>(\d{4}-\d\d-\d\d)</td>' -and $Matches[1] -ge $from) { ($row -split "'")[0] } }
    # Red Hat: 評価が Critical で、RHEL 8 のパッケージの修正が出たもの
    $found = Invoke-RestMethod -UserAgent CriticalWatch -Uri "https://access.redhat.com/hydra/rest/securitydata/cve.json?after=$from&severity=critical&per_page=1000"
    foreach ($cve in $found) { if (@($cve.affected_packages) -match '\.el8(_\d+)?(\.\d+)*$|\+el8') { $cve.CVE } }
    # CISA: 悪用を確認した脆弱性の一覧（KEV）に加わったもの
    $kev = Invoke-RestMethod -UserAgent CriticalWatch -Uri 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
    foreach ($item in $kev.vulnerabilities) { if ($item.dateAdded -ge $from) { $item.cveID } }
)
$names = @{}
foreach ($item in $kev.vulnerabilities) { $names[$item.cveID] = $item.vendorProject + ' ' + $item.product }
$told = Get-ChildItem .\records\judgements\*.json | ForEach-Object { $j = Get-Content $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json; $j.Start.Items.Key; $j.Events.Key }
# 取得元ごとに、いちばん新しい全件の記録を読む（前と同じだった回の記録は小さいので、飛ばす）
$read = Get-ChildItem .\records\sites -Directory | ForEach-Object { Get-ChildItem $_.FullName -Filter *.json | Where-Object Length -gt 100KB | Select-Object -Last 1 } |
    ForEach-Object { [pscustomobject]@{ 取得元 = $_.Directory.Name; 中身 = Get-Content $_.FullName -Raw -Encoding UTF8 } }
$result = $ids | Select-Object -Unique | ForEach-Object {
    $id = $_
    $where = $read | Where-Object { $_.中身.Contains('"' + $id + '":{') } | ForEach-Object 取得元
    [pscustomobject]@{ ID = $id; 知らせた = $told -contains $id; 記載のある取得元 = $where -join '、'; 'KEV の製品' = $names[$id] }
}
$result | Group-Object 知らせた | Format-Table Name, Count
$result | Where-Object { -not $_.知らせた -and $_.記載のある取得元 -ne 'CISAKEV' } | Format-Table -AutoSize
```

はじめの表は、集めたもののうち、知らせたもの（`True`）と、知らせていないもの（`False`）の数です。`False` のほとんどは、監視製品に関係のない KEV なので、多くてもかまいません。

**見るのは、2つ目の表です。** 監視製品に関係があるかもしれないのに、知らせていないものだけが並びます。空なら合格です。行があれば、1つずつ次で決めます。

| 「記載のある取得元」 | 意味 | すること |
|---|---|---|
| 空 | 収集がまだ読んでいないか、読み落とした | 「KEV の製品」が、使っていない製品なら問題ない。使っている製品か、`CVE-` ではなく `ALAS` で始まるものか、「KEV の製品」が空のものは、次の平日の朝の収集の後で、突き合わせ直す。それでも残れば、**見逃し** |
| `RedHat` か `AmazonLinux2023` | 読んだうえで、知らせなかった | 公開元のページを開く。次のどれかなら問題ない。(1) 監視製品は影響なし。(2) その製品での評価が Critical でなく、スコアも 9.0 未満。(3) その製品での評価が Moderate か Low。(4) その行の名前を `Except` に書いた。どれでもなければ、**見逃し**。KEV に載っているものは、(1) と (4) だけを見る |

公開元のページは、Red Hat が `https://access.redhat.com/security/cve/<CVE の番号>`、Amazon が [Amazon Linux 2023 の一覧](https://alas.aws.amazon.com/alas2023.html)、CISA が [KEV カタログ](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) です。

「空」のものを翌朝まで待つのは、収集が読むまとめのファイルへの反映が、公開元のページより遅れることがあるためです。CISA では、最大で約14時間の遅れがありました。

この突き合わせに入らないものは、人が見ます。

- **MySQL:** [Oracle の勧告のページ](https://www.oracle.com/security-alerts/) で、いちばん新しい勧告を開き、MySQL の表でスコアが 9.0 以上の CVE を探します。知らせたかどうかは、`$told -contains 'CVE-2026-12345'` のように打つと、`True` か `False` で出ます。**2026年12月の勧告は、収集が読めないので、必ず人が見ます。**
- **Red Hat の、修正がまだ出ていないもの:** 今の版の知らせとの見比べ（5章の2）で見ます。
- **個別に入れたソフト:** 「監視の開始」の知らせに、書いたソフトごとの件数と、当たった製品名が載ります。0件のソフトと、知らない製品名が混じるソフトは、書いた名前を見直します。

### 3.3 知らせの中身が正しいかを見る

「監視の開始」の一覧から、製品の違う3件を選び、公開元のページを開いて、製品、評価、スコアが同じことを見ます。

### 3.4 タスクを登録する

3.2 で見逃しと決まったものが無く、3.3 が合格したら（3.2 で翌朝を待つものが残っていても、進めてかまいません）、[README](../README.md) の「5. 自動で動かす」のとおりに、2つのタスクを画面で登録し、「登録した後に確かめること」まで進めます。

ウイルス対策ソフトが何かを止めたら、除外の設定はせずに、2つのタスクを「無効」にして、検知の名前を知らせてください。

## 4. 毎日すること（1分）

平日の 10:15 ごろまでに、確かめ用のチャネルに「定期報告」が届きます。次の行だけを見ます。初めての報告は、最初に収集した日の、次の平日に届きます。

| 行 | 問題がないとき | 違うとき |
|---|---|---|
| 2行目 | 「使っている n つの取得元をすべて確かめた」 | 「…は取得できず」なら、その取得元の範囲は確かめられていない。その日のうちに「復旧」が届くかを見る |
| 期間 | 「収集 15回」。月曜も15回（金曜の残りと、月曜の1回目）。手で動かした分だけ増える | 少なければ、PC が止まっていた時間があるかを、付録の一覧で見る |
| 最後に成功した時刻 | すべてが、今日の時刻 | 昨日より前の取得元は、止まっている |
| 続いている問題 | 「なし」か、「読めない記録: Oracle」だけ | ほかの問題は、同じ名前の「発生」の知らせで理由を読む |
| いちばん古い未送信 | 「なし」 | 送れなかった知らせがある。次の収集で送られたかを、付録の一覧で見る |

**届かないときは、それ自体が異常です。** PC が動いているか、付録の一覧に今日の収集があるかを見ます。

あわせて、Windows 通知に「収集の止まり」か「Teams への送信の失敗」が出ていないかを見ます。

## 5. 週に1回すること（15分）

1. **見逃しの突き合わせ:** 3.2 のコマンドを、もう一度貼り付けます。2つ目の表の行を、同じ決め方で1つずつ決めます。
2. **今の版との見比べ:** その週に、今の版だけが知らせたものを、1件ずつ見ます。次のどれかなら、設計どおりの違いです。どれでもなければ、見逃しとして扱います。
   - RHEL 8 ではない RHEL（RHEL 9 など）だけの話
   - 他の評価では 9.0 以上でも、その製品の公開元の評価が Moderate か Low（新しい版は、監視製品の公開元の評価で決める）
   - `Except` に書いた名前だけの話
3. **Teams に出ているか:** 次の一覧の知らせが、すべてチャネルに出ているかを見ます。どの知らせも、いちばん下の行に、同じ ID が書いてあります。受け取られた記録は、Teams の入口が受け取ったことしか示さないので、目で見ます。

   ```powershell
   Get-ChildItem .\records\teams\*.json | Select-Object -Last 20 | ForEach-Object { Get-Content $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } |
       Format-Table @{n='受け取られた時刻';e={([datetime]$_.Accepted).ToString('MM-dd HH:mm')}}, Kind, Message -AutoSize
   ```

4. **新しい脆弱性の知らせ:** その週に届いたものを、すべて公開元のページと見比べます。見るのは、製品、評価、スコアと、公開から知らせまでの時間です。Amazon は、一覧に載った後の、次の収集（30分おき）で届きます。個別に入れたソフトは、2時間ほどです。Red Hat と CISA は、まとめのファイルへの反映を待つので、さらに数時間かかることがあります。平日に1日を超えて遅れたものは、知らせてください。
5. **ウイルス対策ソフトの履歴:** 新しい版のフォルダーと `powershell.exe` についての検知が、0件であることを見ます。

## 6. 起きたときに確かめること

わざと起こす必要はありません。起きた日に、右の列を確かめて、7章の表に日付を書きます。

| 起きたこと | 確かめること |
|---|---|
| 週末をまたいだ | 土日に「収集の止まり」が出ない。月曜の定期報告が「収集 15回」 |
| PC を再起動した | サインインする前も、予定の時刻に収集されている（付録の一覧）。サインインすると、監視の窓が1つ、最小化して開く |
| サインアウトして帰った | サインアウト中も収集され、Teams に届いている。次にサインインすると、その間の Windows 通知が出る（多いときは、1つにまとまる） |
| スリープした、電源を切った | 起きた後に、逃した予定の収集が1回動く（10分ほど遅れることがある） |
| 取得元の失敗が届いた | 直った後に、同じ取得元の「復旧」が届く。失敗していた間に公開されたものが、復旧の後に届いている（3.2 の突き合わせで見る） |
| 平日の祝日に PC を止めた | 次に動かした日に、「収集の止まり」と定期報告が届く。止めていたためなので、問題ない |
| 設定を変えた | `Test-Settings.ps1` が通る。次の収集の後に「設定の問題」が届かない。製品かソフトを加えたときは、その分の「監視の開始」が届く |
| 新しい脆弱性の知らせが届いた | 5章の4のとおりに、公開元のページと見比べる |

`Except` は、並べて動かし始めて1週間たち、突き合わせが合格してから書きます。書く名前は、README の「4. サーバーに入っているパッケージの一覧を作る」で選びます。書いた後は、その名前だけの脆弱性が、3.2 の2つ目の表に「読んだうえで、知らせなかった」として並びます。

## 7. 切り替えてよい条件と、止める条件

### 切り替えてよい条件

すべてに日付が入ったら、切り替えます。

| 条件 | 確かめた日 |
|---|---|
| 「重要」の通知ができていて、その通知でも 3.2 の突き合わせをした | |
| 並べて動かして2週間がたち、毎朝の定期報告がすべて届いた | |
| 予定した収集が、すべて動いた（動かなかった回は、PC を止めていたなどの理由が分かっている） | |
| 初日と毎週の突き合わせで、見逃しが0件 | |
| 今の版だけが知らせたものを、すべて説明できた | |
| 送った知らせが、すべてチャネルに出ていた | |
| 新しい脆弱性の知らせが1件以上届き、中身が公開元と同じだった | |
| 週末、PC の再起動、サインアウトを、それぞれ1回以上またいで、収集が続いた | |
| Windows 通知が、画面に出た | |
| ウイルス対策ソフトの検知が0件 | |
| 2026年12月の Oracle の勧告を、人が見た | |

### 止める条件

次のどれかが起きたら、タスク スケジューラの画面で、`CriticalWatch-Collect` と `CriticalWatch-Monitor` を「無効」にして、知らせてください。今の版が動いているので、知らせは途切れません。

- ウイルス対策ソフトに止められた（すぐに無効にする）
- 公開元の Web サイトから、通信が多すぎるなどの連絡が来た（すぐに無効にする）

次のどれかが起きたら、タスクは動かしたまま、切り替えを延ばして、知らせてください。直した後に、2週間を数え直します。

- 見逃しが1件でも見つかった
- 定期報告が届かない朝があり、PC を止めていたなどの理由が無い
- 同じ取得元の失敗が、1日たっても直らない

知らせるときは、起きた時刻、脆弱性の ID、`records\logs\` のその回のファイルを添えます。Webhook の URL と、サーバーの名前は添えません。

## 8. 切り替える

1. 朝の定期報告を見て、7章の表がすべて埋まっていることを確かめます。
2. 新しい版の送り先を、本番のチャネルに変えます。`powershell -NoProfile -File .\Set-CriticalWatchTeams.ps1` で、本番のチャネルの URL を入力し、「Teams 通知のテスト」が出たことを見ます。
3. 次の収集（30分以内）の後、付録の一覧で、「残り」が 0 であることを見ます。
4. タスク スケジューラの画面で、今の版の収集のタスク（`CriticalWatch` か `CriticalWatch-Unattended`）と、監視のタスク（`CriticalWatch Monitor` で始まる名前）を「無効」にします。削除はしません。
5. 翌朝、本番のチャネルに、定期報告が届くことを見ます。

**戻すとき:** 今の版の2つのタスクを「有効」に、新しい版の2つのタスクを「無効」にします。今の版は、前に成功した時刻からの続きを取ります。

## 9. 切り替えた後

| いつ | すること |
|---|---|
| 毎日 | 4章の定期報告を見る |
| 月に1回 | 3.2 の突き合わせ（30日分なので、月に1回で切れ目なく見られる）。MySQL は、Oracle の新しい勧告が出た月に見る |
| 月に1回 | 記録の量と、ディスクの空きを見る（下のコマンド）。1年分が空きに収まらなければ、知らせる |
| パッケージを加えたとき | サーバーの一覧を作り直し、`Except` を見直す。除いた名前のものを入れると、その脆弱性は届かない |
| Teams の担当者が変わるとき | ワークフローの所有者を引き継ぐ。所有者がいなくなると、投稿が止まることがある |
| 2週間後 | 今の版のタスクとフォルダーを、人が片付ける |

```powershell
'{0:N2} GB' -f ((Get-ChildItem .\records -Recurse -File | Measure-Object Length -Sum).Sum / 1GB)
```

## 付録: 最近の収集の一覧

```powershell
Get-ChildItem .\records\runs\*.json | Select-Object -Last 15 | ForEach-Object { Get-Content $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } |
    Format-Table @{n='開始';e={([datetime]$_.Started).ToString('MM-dd HH:mm')}}, @{n='分';e={[int](([datetime]$_.Finished) - ([datetime]$_.Started)).TotalMinutes}}, @{n='終了コード';e={$_.ExitCode}}, @{n='Teams に送った';e={$_.Teams.Sent}}, @{n='残り';e={$_.Teams.Unsent}} -AutoSize
```

| 見る列 | 問題がないとき |
|---|---|
| 開始 | 平日の 10:00 から 17:00 まで、30分おき |
| 分 | 変わったものが無い回は 0 か 1、ある回は数分 |
| 終了コード | 0。Oracle の文書が直るまでは 2 |
| 残り | 0 |
