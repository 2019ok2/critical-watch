# 運用しながら、問題がないことを確かめる手順

本番の収集 PC で実際に動かしながら、次の3つを確かめるための手順です。

| 確かめること | 主な見方 | かかる時間 |
|---|---|---|
| **止まっていないか** | 平日の朝の定期報告（Teams） | 毎日1分 |
| **見逃しが無いか** | 公開元の一覧と、知らせた記録の突き合わせ | 確認の期間は毎日3分。その後は月に1回 |
| **届いているか** | 送った記録と、Teams のチャネルの突き合わせ | 週に1回。5分ほど |

わざと障害を起こすことはしません。ふだんの運用で起きたことを、そのつど確かめます。

## 1. 進め方

| 段階 | 期間 | すること |
|---|---|---|
| 準備と初日（2章、3章） | 1日 | 手で1回収集し、公開元と突き合わせてから、タスクを登録する |
| 確認の期間（4章から6章） | 2週間以上。新しい脆弱性の知らせが1件以上届くまで | 自動で動かしながら、毎朝、定期報告と突き合わせを見る |
| 確認を終えた後（8章） | ずっと | 毎朝、定期報告を見る。突き合わせは、月に1回に減らす |

- 確認の期間に突き合わせを毎日するのは、見逃しがあっても、次の平日には人が気づけるようにするためです。
- 2週間にするのは、週末を2回またぐためです。1回目に問題が見つかっても、直した後の週末をもう一度見られます。
- 新しい脆弱性の知らせは、`Except` が空なら、ほとんどの週に届きます。2026年10月から12月の公開元の情報では、重大なものは12週のうち10週、RHEL 8 の重要なものは平日65日のうち46日に出ました。重大なものは1件に1通、重要なものは定期報告にまとまって届きます。
- 確認の期間は、どの製品も `Level` を `Important`（重要まで）のままにします。多すぎると分かった製品は、確認を終えた後に `Critical`（重大だけ）にします。

## 2. 準備

1. **置きます。** 後から動かさない場所に、新しく置きます。

   ```powershell
   git clone https://github.com/2019ok2/critical-watch.git C:\CriticalWatch
   ```

2. **Teams のチャネルを用意します。** 知らせを受けるチャネルに、「ワークフロー」の Webhook を作ります。ワークフローは作った人に結び付くので、共同所有者を1人以上加えます。
3. **設定を書きます。** [README](../README.md) の「1. 設定を書く」のとおりに書きます。`MySQL` の `Version` には、使っている RDS の版を書きます。アプリケーションが使っている MySQL の接続部品（Connector/J など）は、`Connectors` に、名前と版を書きます。書いていない接続部品の脆弱性は、届きません。**`Except` は、空（`[]`）のままにします。** 除く名前を先に書くと、見逃しと区別できません。`Software` は、サーバーをまだ調べていなければ、空（`[]`）のままで始めます。調べて書くまで、配布元のほかから入れたソフトの脆弱性は届きません（8章の「個別に入れたソフトを調べて加える」）。
4. **Teams の送り先を保存します。** README の「2. Teams の送り先を保存する」のとおりに、チャネルの URL を保存します。チャネルに「Teams 通知のテスト」が出たことを、目で見ます。
5. **1人を決めます。** 毎朝の定期報告を見る人と、その人が休みの日に代わる人を決めます。

以降のコマンドは、置いたフォルダー（`C:\CriticalWatch`）で、Windows PowerShell に貼り付けて使います。

## 3. 初日

### 3.1 手で1回、収集する

```powershell
powershell -NoProfile -File .\Collect-CriticalWatch.ps1
```

最初の回は、NVD のすべてのスコアと、Amazon Linux 2023 の CVE ごとの文書（約4万個）を取るので、時間がかかります。開発用の PC では、個別に入れたソフト（`Software`）を8つ書いた設定で、約25分でした。2回目からは、数分です。

チャネルに、次の2種類が届けば進みます。

- 「監視の開始　初めての収集で n件」。件数が多いので、何通かに分かれます。「1/8通目」のように書いてあるので、すべて届いたことを見ます
- 「発生　読めない記録: Oracle」（Oracle の2026年12月の文書が壊れているため。直るまで続く、分かっている問題です。12月の勧告のページで、MySQL そのものの修正が無いことを確かめてあります。このため、終了コードは 2 になります）

「監視の開始」には、すぐに知らせるもの（悪用を確認済みと、重大）のすべての名前が、急ぐ順に、パッケージごとに載ります。**1通目の「先に対応するパッケージ」から始めます。** 重要なものは件数だけで、次の平日の定期報告に、名前が載ります。

同じ内容が、`records\lists\` の CSV にもあります。Excel で開き、パッケージやスコアで並べ替えて使えます。「区分」の列が「すぐに知らせる」のものから見ます。Amazon Linux 2023 の CVE の行は、スコアと評価が空のことがあります。「勧告」の列の番号と同じ番号の行に、値があります。CSV を並べ替えて保存するときは、別の場所に写してから行います。

### 3.2 見逃しが無いかを、突き合わせる

公開元の一覧から、最近30日の重大と重要のもの（`Level` を `Critical` にした製品は、重大だけ）を集め、収集が知らせたかを1件ずつ照らします。Red Hat と Amazon は、収集が読むものとは別の入口から集めます（Amazon は、収集が RSS を、この突き合わせが、人が見るページを読みます）。CISA は、同じ一覧を別の読み方で読みます。読むだけで、記録は変えません。2分ほどかかります。

```powershell
$from = (Get-Date).AddDays(-30).ToString('yyyy-MM-dd')
# 設定の通知の範囲。書いていない製品は、集めない
$level = @{}; $servers = @{}
foreach ($item in (Get-Content .\config\settings.json -Raw -Encoding UTF8 | ConvertFrom-Json).Products) {
    $level[$item.Name] = @('critical', 'important')
    if ($item.Level -ceq 'Critical') { $level[$item.Name] = @('critical') }
    $servers[$item.Name] = $item.PSObject.Properties['Servers']
}
$ids = @(
    # Amazon: 深刻度が Critical か Important の勧告
    $words = $level['Amazon Linux 2023'] -join '|'
    $page = (Invoke-WebRequest -UseBasicParsing -UserAgent CriticalWatch -Uri 'https://alas.aws.amazon.com/alas2023.html').Content
    foreach ($row in ($page -split "<tr id='")) { if ($words -and $row -match ('>(' + $words + ')</td>') -and $row -match '>(\d{4}-\d\d-\d\d)</td>' -and $Matches[1] -ge $from) { ($row -split "'")[0] } }
    # Red Hat: 評価が Critical か Important で、RHEL 8 のパッケージの修正が出たもの
    foreach ($word in $level['RHEL 8']) {
        $number = 0
        do {
            $number++
            $found = Invoke-RestMethod -UserAgent CriticalWatch -Uri "https://access.redhat.com/hydra/rest/securitydata/cve.json?after=$from&severity=$word&per_page=1000&page=$number"
            foreach ($cve in $found) { if (@($cve.affected_packages) -match '\.el8(_\d+)?(\.\d+)*$|\+el8') { $cve.CVE } }
        } while (@($found).Count -eq 1000)
    }
    # CISA: 悪用を確認した脆弱性の一覧（KEV）に加わったもの
    $kev = Invoke-RestMethod -UserAgent CriticalWatch -Uri 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
    foreach ($item in $kev.vulnerabilities) { if ($item.dateAdded -ge $from) { $item.cveID } }
)
$names = @{}
foreach ($item in $kev.vulnerabilities) { $names[$item.cveID] = $item.vendorProject + ' ' + $item.product }
# 更新済みか、kernel の部品がどのサーバーでも動くことが無いので、知らせていないもの
$last = Get-Content (Get-ChildItem .\records\judgements\*.json | Select-Object -Last 1).FullName -Raw -Encoding UTF8 | ConvertFrom-Json
$updated = $last.Updated
$idle = $last.Idle
$told = Get-ChildItem .\records\judgements\*.json | ForEach-Object { $j = Get-Content $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json; $j.Start.Items.Key; $j.Events.Key }
$absent = @{}
foreach ($pair in @(@('RHEL 8', 'RedHat', 'RHEL8'), @('Amazon Linux 2023', 'AmazonLinux2023', 'AmazonLinux2023'))) {
    $absent[$pair[1]] = @()
    if (-not $servers[$pair[0]]) { continue }
    $file = Get-ChildItem ('.\output\標準ソフト一覧\' + $pair[2] + '_入っていない名前_*.csv') | Select-Object -Last 1
    if ($file) { $absent[$pair[1]] = @(Import-Csv $file.FullName -Encoding UTF8 | Where-Object 区分 -eq '入っていない' | ForEach-Object 名前) }
}
# 修正版のまだ無いものは、別の取得元の記録にある
$absent['AmazonLinuxVEX'] = $absent['AmazonLinux2023']
# 取得元ごとに、いちばん新しい全件の記録を読む（前と同じだった回の記録は小さいので、飛ばす）
$read = Get-ChildItem .\records\sites -Directory | ForEach-Object { Get-ChildItem $_.FullName -Filter *.json | Where-Object Length -gt 100KB | Select-Object -Last 1 } |
    ForEach-Object { [pscustomobject]@{ 取得元 = $_.Directory.Name; 中身 = Get-Content $_.FullName -Raw -Encoding UTF8 } }
$result = $ids | Select-Object -Unique | ForEach-Object {
    $id = $_
    $where = $read | Where-Object { $_.中身.Contains('"' + $id + '":{') } | ForEach-Object 取得元
    # 影響なしでない行の名前。すべてが、サーバーに入っていない名前なら、それが理由
    $packages = foreach ($site in $read) {
        $at = $site.中身.IndexOf('"' + $id + '":{', [StringComparison]::Ordinal)
        if ($at -ge 0 -and $absent.ContainsKey($site.取得元)) {
            $part = [regex]::Match($site.中身.Substring($at), '^.*?"Rows":\[(.*?)\]').Groups[1].Value
            foreach ($row in [regex]::Matches($part, '"Item":"([^"]+)".*?"Status":"([A-Za-z]+)"')) { if ($row.Groups[2].Value -ne 'NotAffected') { [pscustomobject]@{ 名前 = $row.Groups[1].Value; 無い = $absent[$site.取得元] -ccontains $row.Groups[1].Value } } }
        }
    }
    $why = $null
    if (@($packages).Count -gt 0 -and @($packages | Where-Object { -not $_.無い }).Count -eq 0) { $why = '入っていない' }
    if ($idle -contains $id) { $why = '動かない部品' }
    if ($updated -contains $id) { $why = '更新済み' }
    [pscustomobject]@{ ID = $id; 知らせた = $told -contains $id; 知らせない理由 = $why; 記載のある取得元 = $where -join '、'; 'KEV の製品' = $names[$id] }
}
$result | Group-Object 知らせた | Format-Table Name, Count
'サーバーに入っていないので、知らせていないもの: ' + @($result | Where-Object { -not $_.知らせた -and $_.知らせない理由 -eq '入っていない' }).Count + ' 件'
'更新済みなので、知らせていないもの: ' + @($result | Where-Object { -not $_.知らせた -and $_.知らせない理由 -eq '更新済み' }).Count + ' 件'
'kernel の部品が、どのサーバーでも動くことが無いので、知らせていないもの: ' + @($result | Where-Object { -not $_.知らせた -and $_.知らせない理由 -eq '動かない部品' }).Count + ' 件'
$result | Where-Object { -not $_.知らせた -and $_.知らせない理由 -in '更新済み', '動かない部品' } | Group-Object 知らせない理由 | ForEach-Object { $_.Group | Select-Object -First 3 } | Format-Table ID, 知らせない理由, 記載のある取得元
$result | Where-Object { -not $_.知らせた -and -not $_.知らせない理由 -and $_.記載のある取得元 -ne 'CISAKEV' } | Format-Table -AutoSize
```

設定に `Servers` を書いたときは、先に `powershell -NoProfile -File .\New-InstalledList.ps1` を動かします。このコマンドが作る「入っていない名前」の表で、入っていないパッケージだけのものを、最後の表から外すためです。外した件数は、表の前に出ます。

**更新済みのものと、動くことの無い kernel の部品だけのものも、外します。** 件数の下に、例が3つずつまで出ます。それぞれ1つを選び、目で確かめます。

- **更新済み:** 公開元のページにある修正版の版が、サーバーに入っている版（`output\サーバーの一覧\` のファイル）以下であること。
- **動かない部品:** CVE の説明に出てくる部品（ドライバーなど）を、サーバーで使っていないこと。サーバーで `lsmod` を動かして、その部品の名前が出なければ、動いていません。

はじめの表は、集めたもののうち、知らせたもの（`True`）と、知らせていないもの（`False`）の数です。`False` のほとんどは、監視製品に関係のない KEV なので、多くてもかまいません。

**見るのは、最後の表です。** 監視製品に関係があるかもしれないのに、知らせていないものだけが並びます。空なら合格です。行があれば、1つずつ次で決めます。

| 「記載のある取得元」 | 意味 | すること |
|---|---|---|
| 空 | 収集がまだ読んでいないか、読み落とした | 「KEV の製品」に、使っていない製品の名前があれば問題ない。Red Hat のページで、RHEL 8 の行が `8.8 Extended Update Support` のような延長サポートだけのものも、問題ない。ほかは、もう一度収集してから、突き合わせ直す。「KEV の製品」が空の `CVE-`（Red Hat のもの）だけは、次の平日の朝の収集の後まで待つ。それでも残れば、**見逃し** |
| `RedHat` か `AmazonLinux2023` | 読んだうえで、知らせなかった | 公開元のページを開く。次のどれかなら問題ない。(1) 監視製品は影響なし。(2) RHEL 8（か Amazon Linux 2023）での評価が Moderate か Low で、スコアが 7.0 未満。延長サポートの行の評価は見ない。Red Hat は、CVE の全体の評価と、製品ごとの評価が違うことがあるので、ページの表の RHEL 8 の行で見る。(3) その行の名前を `Except` に書いたか、そのパッケージがサーバーに入っていない。(4) RHEL 8 の行が、`8.8 Extended Update Support` のような延長サポートだけ。どれでもなければ、**見逃し**。KEV に載っているものは、(1) と (3) だけを見る |

公開元のページは、Red Hat が `https://access.redhat.com/security/cve/<CVE の番号>`、Amazon が [Amazon Linux 2023 の一覧](https://alas.aws.amazon.com/alas2023.html)、CISA が [KEV カタログ](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) です。

Red Hat のものを翌朝まで待つのは、収集が読むまとめのファイルへの反映が、公開元のページより数時間遅れることがあるためです。

この突き合わせに入らないものは、人が見ます。

- **MySQL:** [Oracle の勧告のページ](https://www.oracle.com/security-alerts/) で、いちばん新しい勧告を開き、MySQL の表で、製品が MySQL Server で影響を受ける版に設定の `Version` が入るか、製品が MySQL Connectors で、設定の `Connectors` に書いた部品の版が入り、スコアが 7.0 以上（`Level` を `Critical` にしたら、`UrgentScore` 以上）の CVE を探します。知らせたかどうかは、`$told -contains 'CVE-2026-12345'` のように打つと、`True` か `False` で出ます。AWS のページで、その版までに直ったと書いてあるものは、知らせません。**2026年12月の勧告は、収集が読めないので、必ず人が見ます。**
- **Red Hat の、修正がまだ出ていないもの:** Red Hat の公開の検索では、RHEL 8 のものかを一覧で見分けられません。この突き合わせで分かるのは、KEV に載ったものだけです。
- **個別に入れたソフト:** 「監視の開始」の知らせに、書いたソフトごとの件数と、当たった製品名が載ります。0件のソフトと、知らない製品名が混じるソフトは、書いた名前を見直します。版を書いたソフトには、版と比べられた件数も載ります。「版と比べられたものは無かった」と出たら、名前を、公開元が書く製品名に合わせます。名前の一部だけが同じ、ほかの開発元の製品は、1件ずつは届かず、次の定期報告の終わりに、製品名が並びます。使っているソフトが混じっていないかを見ます。

### 3.3 知らせの中身が正しいかを見る

「監視の開始」の一覧から、製品の違う3件を選び、公開元のページを開いて、製品、評価、スコアが同じことを見ます。スコアは、公開元と NVD の、高いほうです。公開元のページより高いときは、NVD のページ（`https://nvd.nist.gov/vuln/detail/<CVE の番号>`）と見比べます。知らせに「v4.0 の基本値」とあり、NVD のページの CVSS 4.0 の値がそれより低いときは、ベクトルを見ます。`E:U` か `E:P` があれば、合っています。NVD の値は、悪用の報告が無いことなどを入れたものです。

### 3.4 タスクを登録する

3.2 で見逃しと決まったものが無く、3.3 が合格したら（3.2 で翌朝を待つものが残っていても、進めてかまいません）、[README](../README.md) の「5. 自動で動かす」のとおりに、2つのタスクを画面で登録し、「登録した後に確かめること」まで進めます。

ウイルス対策ソフトが何かを止めたら、除外の設定はせずに、2つのタスクを「無効」にして、検知の名前を知らせてください。

## 4. 毎日すること

### 4.1 定期報告を見る（1分）

平日の 10:15 ごろまでに、チャネルに「定期報告」が届きます。次の行だけを見ます。初めての報告は、最初に収集した日の、次の平日に届きます。初めての収集の重要なもののすべての名前が載るので、何通にも分かれます。

| 行 | 問題がないとき | 違うとき |
|---|---|---|
| 2行目 | 「使っている n つの取得元をすべて確かめた」 | 「…に、読めない記録がある」なら、その件数が「確かめていない範囲」にある。「…は取得できず」なら、その取得元の範囲は確かめられていない。その日のうちに「復旧」が届くかを見る |
| 期間 | 「収集 15回」。月曜も15回（金曜の残りと、月曜の1回目）。手で動かした分だけ増える | 少なければ、PC が止まっていた時間があるかを、付録の一覧で見る |
| 最後に成功した時刻 | すべてが、今日の時刻 | 昨日より前の取得元は、止まっている |
| 続いている問題 | 「なし」か、「読めない記録: Oracle」だけ | ほかの問題は、同じ名前の「発生」の知らせで理由を読む |
| 新しく増えた重要なもの | 件数と、下に並ぶ名前。その日のうちに整理する | 一度載ったものは、次の日には載らない |
| サーバーの一覧（`Servers` を書いたとき） | 一覧の時点が、パッケージを加えた日、機器をつないだ日、新しい機能を使い始めた日の、どれよりも後。「kernel は、部品を調べられていない」「部品の表に無い部品が動く」と書かれていない | 一覧を取り直す。表が古いときは、[server-list.md](server-list.md) の「kernel の部品」のとおりに、作り直す |
| サポートが終わった（もうすぐ終わる）RHEL 8 の部品 | 行が無い | サポート中の系列に替える。終わった部品の脆弱性は、届かない。一度載ったものは、次の日には載らない |
| ほかの開発元の製品 | 行が無いか、終わりに並ぶ製品名に、使っているものが無い | 使っているものがあれば、設定の `Software` に、その名前と版を書く。一度載ったものは、次の日には載らない |
| いちばん古い未送信 | 「なし」 | 送れなかった知らせがある。次の収集で送られたかを、付録の一覧で見る |

**届かないときは、それ自体が異常です。** PC が動いているか、付録の一覧に今日の収集があるかを見ます。

あわせて、Windows 通知に「収集の止まり」か「Teams への送信の失敗」が出ていないかを見ます。

### 4.2 見逃しが無いかを、突き合わせる（3分。確認の期間だけ）

定期報告を見た後で、3.2 のコマンドをもう一度貼り付け、2つ目の表の行を、同じ決め方で1つずつ決めます。前の日に問題ないと決めた行は、飛ばしてかまいません。

## 5. 週に1回すること（10分）

1. **Teams に出ているか:** 次の一覧の知らせが、すべてチャネルに出ているかを見ます。どの知らせも、いちばん下の行に、同じ ID が書いてあります。受け取られた記録は、Teams の入口が受け取ったことしか示さないので、目で見ます。

   ```powershell
   Get-ChildItem .\records\teams\*.json | Select-Object -Last 20 | ForEach-Object { Get-Content $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json } |
       Format-Table @{n='受け取られた時刻';e={([datetime]$_.Accepted).ToString('MM-dd HH:mm')}}, Kind, Message -AutoSize
   ```

2. **新しい脆弱性の知らせ:** その週に届いたものを、すべて公開元のページと見比べます。見るのは、製品、評価、スコアと、公開から知らせまでの時間です。定期報告に載った重要なものは、多ければ、1日につき3件を選んで見ます。Amazon と CISA は、一覧に載った後の、次の収集（30分おき）で届きます。個別に入れたソフトは、2時間ほどです。Red Hat は、まとめのファイルへの反映を待つので、さらに数時間かかることがあります。平日に1日を超えて遅れたものは、知らせてください。
3. **ウイルス対策ソフトの履歴:** `C:\CriticalWatch` と `powershell.exe` についての検知が、0件であることを見ます。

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
| 設定の `Level` を変えた | `Important` に広げたときは、増えた件数が「監視の開始」で届き、次の定期報告に名前が載る。`Critical` に狭めたときは、何も届かない。次の日の定期報告の「通知の範囲」に、狭めた製品の名前が出る |
| 設定に `Servers` を書いた、サーバーの一覧を取り直した | 「サーバーの一覧の問題」が届かない。書いたときは、何も届かない。取り直して、パッケージが加わっていたら、その分が「監視の開始」で届く。更新してから取り直したら、何も届かず、次の定期報告の「更新済みなので知らせていないもの」が増える。「再起動が要る」と届いたら、再起動してから、もう一度取り直す。動き出した kernel の部品があれば、その部品の分も「監視の開始」で届く |
| 新しい脆弱性の知らせが届いた | 5章の2のとおりに、公開元のページと見比べる |

`Servers` と `Except` は、動かし始めて1週間たち、その間の見逃しが0件だったら書きます。書き方は、README の「4. サーバーに入っているパッケージだけにする」にあります。`Except` に書いた名前だけの脆弱性は、3.2 の最後の表に「読んだうえで、知らせなかった」として並びます。

## 7. 確認を終えてよい条件と、止める条件

### 確認を終えてよい条件

すべてに日付が入ったら、確認の期間を終えます。

| 条件 | 確かめた日 |
|---|---|
| 2週間がたち、毎朝の定期報告がすべて届いた | |
| 予定した収集が、すべて動いた（動かなかった回は、PC を止めていたなどの理由が分かっている） | |
| 初日と毎日の突き合わせで、見逃しが0件 | |
| 送った知らせが、すべてチャネルに出ていた | |
| 新しい脆弱性の知らせが1件以上届き、中身が公開元と同じだった | |
| 週末、PC の再起動、サインアウトを、それぞれ1回以上またいで、収集が続いた | |
| Windows 通知が、画面に出た | |
| ウイルス対策ソフトの検知が0件 | |
| 2026年12月の Oracle の勧告を、人が見た | |

### 止める条件

次のどちらかが起きたら、すぐに、タスク スケジューラの画面で、`CriticalWatch-Collect` と `CriticalWatch-Monitor` を「無効」にして、知らせてください。**止めている間は、何も届きません。** 直るまで、毎朝、3.2 に挙げた公開元のページを、人がブラウザーで見ます。

- ウイルス対策ソフトに止められた
- 公開元の Web サイトから、通信が多すぎるなどの連絡が来た

次のどれかが起きたら、タスクは動かしたまま、知らせてください。直した後に、2週間を数え直します。

- 見逃しが1件でも見つかった（その脆弱性への対応は、待たずに始める）
- 定期報告が届かない朝があり、PC を止めていたなどの理由が無い
- 同じ取得元の失敗が、1日たっても直らない

知らせるときは、起きた時刻、脆弱性の ID、`records\logs\` のその回のファイルを添えます。Webhook の URL と、サーバーの名前は添えません。

## 8. 確認を終えた後

| いつ | すること |
|---|---|
| 毎日 | 4.1 の定期報告を見る |
| 月に1回 | 3.2 の突き合わせ（30日分を見るので、30日より間を空けない）。MySQL は、Oracle の新しい勧告が出た月に見る |
| 月に1回 | 記録の量と、ディスクの空きを見る（下のコマンド）。1年分が空きに収まらなければ、知らせる |
| 本番サーバーを動かせるようになったとき（確認の期間の途中でもよい） | 下の「個別に入れたソフトを調べて加える」を、サーバーごとに1回行う |
| 配布元のほかからソフトを加えたとき | 同じ手順で調べ直し、`Software` に加える |
| パッケージを更新したとき、加えたとき、サーバーを増やしたとき、機器をつないだとき、仮想マシンの種類を変えたとき、OS の新しい機能（VPN、暗号化したディスク、iSCSI など）を使い始めたとき、2か月に1回 | 更新したら、サーバーを再起動する。[server-list.md](server-list.md) の手順で、サーバーの一覧を取り直す。サーバーを増やしたら、設定の `Servers` にも書く。取り直すまで、加えたパッケージと、動き出した kernel の部品の脆弱性は届かない |
| Teams の担当者が変わるとき | ワークフローの所有者を引き継ぐ。所有者がいなくなると、投稿が止まることがある |

```powershell
'{0:N2} GB' -f ((Get-ChildItem .\records -Recurse -File | Measure-Object Length -Sum).Sum / 1GB)
```

### 個別に入れたソフトを調べて加える

配布元のほかから入れたソフトは、設定の `Software` に書いたものだけが届きます。**この手順を終えるまで、それらの脆弱性は届きません。**

1. [server-list.md](server-list.md) の手順で、サーバーごとに1回、命令を画面に貼り付けて動かし、できたファイルを、この PC の `output\サーバーの一覧\` に置きます。もう取ってあれば、それを使います。
2. `powershell -NoProfile -File .\New-InstalledList.ps1` を動かし、`output\標準ソフト一覧\` の `<OS>_個別に入れたソフト_<時刻>.csv` を見ます。`unread` の行は、調べられなかった所です。人が別に確かめます。
3. 使っているソフトの製品名と版を、`config\settings.json` の `Software` に書きます。MySQL の接続部品（種類が `connector` の行）は、`MySQL` の `Connectors` に、名前と版を書きます。
4. `powershell -NoProfile -File .\Test-Settings.ps1` で、設定が通ることを確かめます。
5. 次の収集で届く「監視の開始」で、ソフトごとの、当たった件数と製品名を見ます。0件のソフトと、知らない製品名が混じるソフトは、書いた名前を見直します。

詳しくは、[README](../README.md) の「4. サーバーに入っているパッケージだけにする」の「個別に入れたソフトを調べる」にあります。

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
