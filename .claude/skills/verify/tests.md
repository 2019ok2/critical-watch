# 実際のデータでのテストの一覧

テストごとの、確かめること、時間、先に要るもの、引数です。時間は、依頼者の PC で測ったものです。GitHub では、先に要る記録も、自動でそろいます。どのファイルを変えたときに動くかは、`.github/real-tests.json` にあります。

```
powershell.exe -NoProfile -File tests\Test-RealNvd.ps1 -Online -WaitMinute 5
powershell.exe -NoProfile -File tests\Test-RealNvdScore.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealNvdScore.ps1 -Online -WithSoftware
powershell.exe -NoProfile -File tests\Test-RealNvdChanges.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealSoftware.ps1 -Online -OldKev <控えた、前の KEV の一覧>
powershell.exe -NoProfile -File tests\Test-RealAlas.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealAlasVex.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealNew.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealOracle.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealRds.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealCisaKev.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealLevel.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealFix.ps1 -Online -Part Count
powershell.exe -NoProfile -File tests\Test-RealTeams.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealInstalledList.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealStreams.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealKernel.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealServers.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealUpdated.ps1 -Online
powershell.exe -NoProfile -File tests\Test-RealMonitor.ps1 -Online
```

`tests\Test-RealNvd.ps1` は、実際の NVD から、すべての CVE（年ごとのファイルと、その後の変更）を、収集のコードで取ります。最後まで読めること、取りこぼしが無いことと、変わる前の中身を読んでいないこと（テストが自分で同じ期間を取り直して比べる）、余分に読んだ記録が、どれも期間から出たものであること、名前に当たる CVE を落としていないことを確かめます。約25分かかります（始める分まで待つ時間は除く。変更分の少ない日は、GitHub で6分から12分）。NVD の毎時の更新（16〜20分ごろ）をまたぐように、`-WaitMinute` で始める分を選びます。GitHub では、待たずに動かします。NVD を使うテストは1つずつ動くので、待つ間、ほかのテストも止まるためです。1月から10月は、年ごとのファイルの後の変更分が数日分だけなので、ふつうは1回の要求（2,000件まで。2027-01-02 は 929件）で済みます。そのときは、更新をまたぐことと、2ページ以上の読み取りは確かめられず、「注意」と「確かめていない」の行が出ます。NVD のページの読み方を変えたときは、`-ManyPages` と `-WaitMinute` を付けて動かし、この2つの行が出なくなるまで、確かめたことにしません。`-ManyPages` は、今の年のファイルだけを、無い名前で求めて、NVD の 404 を受け取ります。年が明けてすぐと同じ動きになり、前の年の11月1日からの変更（2027-01-02 は 56,308件）を、2ページ以上で読みます。取り直しは、1つの応答に収まる短い期間に分けます。1つの応答は、その時点の写しなので、NVD が更新されている間でも、読み飛ばしません。古い応答（`.claude/rules/nvd.md`）にも気づけるように、いちばん新しい更新日時の後を、0件になるまで聞きます（`tests\NvdAnswer.ps1` の `Read-TestNvdRange`）。`-ClockAheadMinute 5` を付けると、収集の時計だけを進めて、期間の終わりを「今」にします。一覧が増えた回が、「取得できず」で終わることを確かめるためです。

`tests\Test-RealNvdScore.ps1` は、実際の NVD の年ごとのファイル（約260 MB）と変更分を、収集のコードで取り、スコアと、kernel の CVE の、直したファイルの名前を、テストが JSON として読んだものと比べます。ほかの取得元のテスト（Fix、Level、Servers、Rds、Monitor、InstalledList、Teams）は、このテストが残した記録（`%TEMP%\CriticalWatchTests\*-real-nvd-score-*`）を写して使うので、先に動かしておきます。`-WithSoftware` を付けると、個別に入れたソフトのある設定で、ソフトの調査とスコアの調査が、年ごとのファイルを1回だけ取ることを確かめます。

`tests\Test-RealNvdChanges.ps1` は、NVD の API から読めないときに、NVD が配っている変更分のファイルで補うことを、実際の NVD で確かめます。13分から34分かかります（API の故障のしかたで変わります）。NVD が古い応答しか返さないあいだに動かすと、「確かめていない: (6)」と出ます。失敗の応答（HTTP 503 など）しか返さないあいだなら、「確かめていない: (4)」も出ます。合格ですが、ファイルに抜けが無いことと、API から読めるようになった回の読み直しは、NVD が直ってから、もう一度動かして確かめます。NVD が故障しているあいだは、ほかのテスト（`Test-RealRds.ps1`、`Test-RealFix.ps1` など）も、ファイルで補います。2回の収集の間に、新しいファイルが配られると、「判定し直さない」で失敗することがあります。進行ログの「変更分のファイル（…に更新）」の時刻が替わっていれば、コードの誤りではありません。`Test-RealLevel.ps1 -Part Level` と `Test-RealInstalledList.ps1` は、NVD の API から読めることも確かめるので、NVD が直るまで合格しません。

`tests\Test-RealSoftware.ps1` は、個別に入れたソフトの、版の比べ方を確かめます。実際の NVD と KEV から、収集のコードで取り、知らせるものを、NVD の検索（版を書いた CPE で、影響ありのもの）の答えと比べます。もう直っている版に、知らせないことも確かめます。版の無いソフトが直近2か月だけになること、版を加える回に取り直さないこと、製品名が `n/a` だけの CVE が当たること、公開元が違う名前で書いた CVE（Node.js の `nodejs / node`、Dovecot の `OX Dovecot CE` など）が当たることも確かめます。(8) は、サーバーの一覧とソフトを両方書いた設定の、続けての収集の確かめです（先に、`tests\Test-RealInstalledList.ps1` と `tests\Test-RealNvdScore.ps1` を動かしておく）。(9) は、後から KEV に載った CVE の確かめで、`-OldKev` に、控えておいた前の KEV の一覧（CISA の公式サイトの、実際の応答）を渡したときだけ動きます。(10) は、名前の一部だけが同じで、開発元も違う製品（`docs/design.md` 7.1 の「ほかの開発元の製品」）の確かめです。`-Part Servers` は (8) だけ、`-Part Kev` は (9) だけ、`-Part Others` は (4)、(5)、(10) だけを動かします。1回動かした後は、`-Again <前の回の記録の場所>` で、前の回に NVD から取った記録を使って、判定からやり直せます。答え合わせには NVD の検索を使うので、NVD を使うほかのテストと、同時に動かしません。版の比べ方（`src\SoftwareVersion.ps1`）や判定を直している間は、これで確かめます。ソフトの名前を加えたときと、NVD の読み取り（`src\investigations\Nvd.ps1`、`src\sources\Nvd.ps1`、名前の当て方）を変えたときは、`-Again` を付けずに動かします（ほかのテストと同時で、約65分）。NVD の検索が答えないときは、1つの版で、約31分まで待って聞き直すので、止まったように見えることがあります。

`tests\Test-RealAlas.ps1` は、Amazon Linux 2023 の勧告の一覧を、収集のコードで AWS の RSS から取り、テストが自分で取って読んだ、人が見るページ（`alas2023.html`）と、すべての勧告と CVE で比べます。失敗は、AWS の存在しない URL へ向けて起こします。約3分から4分かかります。`src\sources\Alas.ps1` か `src\investigations\Alas.ps1` を変えたら、動かします。

`tests\Test-RealAlasVex.ps1` は、実際の AWS から、Amazon Linux 2023 の CVE ごとの文書（約4万個、約1.5 GB）を、収集のコードで取り、テストが別に取って数えたものと比べます。約14分かかります。そのうち約4分は、つながらない送り先（`127.0.0.1:9`）で、失敗と決まるのを待つ時間です。Windows の「簡易 TCP/IP サービス」が動いている PC では、つながっても答えが来ないので、60秒の待ちが4回になります。Amazon Linux 2023 を使うほかのテストは、このテストが残した記録（`%TEMP%\CriticalWatchTests\*-real-alas-vex-*`）を写して使うので、先に動かしておきます。

`tests\Test-RealNew.ps1` は、「新規」と「既公開・今回初検知」の分け方（`docs/design.md` 5.3）を、公開の何日か後に一覧に載った文書で確かめます。上のテストが残した記録を使い、抜いた文書だけを AWS から取り直します。約1分半（ほかのテストと同時で約5分）。NVD にはつなぎません。公開日の扱いか、理由の言葉の決め方を変えたら、動かします。

`tests\Test-RealOracle.ps1` は、実際の Oracle の RSS と、すべての文書を、収集のコードで取ります。応答を、テストが別の数え方で数えて、調査の記録と比べます。読めない文書があっても、読めた文書が使われること、読めない文書の名前が知らされることも確かめます。MySQL の本体の系列（勧告が書いた `8.4`、`9.7` など）も比べます。約3分かかります。

`tests\Test-RealRds.ps1` は、AWS の RDS のページを、収集のコードで取り、テストが別の切り方で数えた、版ごとの CVE と比べます。失敗は、本物の 404 が返る URL へ向けて起こします。`-Part Page`（約1分）と `-Part Notice`（約3分）、`-Part Version`（版の切り替え）、`-Part Series`（Oracle が書かない系列を、初めて読めた回）、`-Part Unsure`（影響するかを確かめられないもの）、`-Part Connectors`（接続部品）に分けて、同時に動かせます。

`tests\Test-RealCisaKev.ps1` は、CISA KEV を、収集のコードで公式サイトから取り、テストが自分で取って読んだ一覧と、すべての項目を比べます。約25秒かかります。

`tests\Test-RealLevel.ps1` は、実際の Red Hat、ALAS、Oracle、CISA KEV から取り、通知の条件に当たる CVE を、判定のコードを使わずに数えて、監視の開始、範囲の切り替え、出来事と比べます。`-Part Level` は、範囲とスコアの下限の切り替え。`-Part Change -OldRedHat <控えた cvemap.xml の gzip> -OldAlas <前の alas.rss>` は、前の実際の応答から今までの変化。2つは、同時に動かせます。判定（`src\Judge.ps1`）か、文面（`src\Messages.ps1`）を変えたら、両方を動かします。`-Part Level` は、始めてから約2時間を過ぎると、スコアが取り直されて止まるので、PC が空いているときに動かします。Red Hat のファイルは、1時間ごとに変わります。範囲を切り替える回は、取得元に「今から後に変わったか」を聞き、本物の 304 を受け取ります。途中で更新されると、範囲の切り替えで増えたものと、更新で増えたものを、分けられないためです。

`tests\Test-RealFix.ps1` は、修正版の有無（`docs/design.md` 5.1）と、後から出た修正版の知らせを確かめます。部分ごとに、同時に動かせます。`-Part Count` は、件数、監視の開始と CSV の中身、定期報告の中身。`-Part RedHat -OldRedHat <控えた cvemap.xml の gzip>`、`-Part Rds -OldRds <前のページの .md>`、`-Part Alas -OldAlas <前の alas.rss>` は、前の実際の応答と、今の応答の順に収集します（2分から8分。1か月前の RSS からの `Alas` は、ほかのテストと同時で約30分）。前の応答は、控えておいたものか、Internet Archive（`web.archive.org/web/<時刻>id_/<URL>`。元のままの中身）から取ります。取得元が圧縮して返したものは、圧縮されたまま返るので、解いて受け取ります（`curl` なら `--compressed`）。`cvemap.xml` だけは、解いた後で、1回だけ gzip にして渡します。その間に修正版が1つも出ていなければ、失敗します。数日前の Red Hat のファイルでは、そうなることがあります。Internet Archive にある1年ほど前のもの（`web.archive.org/web/20251210143411id_/https://security.access.redhat.com/data/metrics/cvemap.xml`、21.9 MB）なら、確かめられました（15章の実験 BA）。`tests\Test-RealLevel.ps1 -Part Change` にも使えます。

`tests\Test-RealTeams.ps1` は、実際の取得元から作ったメッセージを、実際の Teams に送ります。送り先は、人が `Set-CriticalWatchTeams.ps1` で保存した、テスト用のチャネルの Webhook です。保存していない PC では、つながらない送り先での動きだけを確かめます。URL は、チャット、コード、記録に書きません。

`tests\Test-RealInstalledList.ps1` は、Red Hat と AWS の公開コンテナーを WSL の使い捨てのフォルダーに広げ、`docs/server-list.md` の命令を取り出して、対話の端末（`bash`）に貼り付けて動かします。壊れた貼り付け（途中で切れた、行が落ちた、字が変わった）で、ファイルができないことも確かめます。一覧を、`dnf` で別に数えたものと比べます。本物の MySQL の接続部品を、WAR や、1つにまとめた jar の中などに置き、すべて見つけることも確かめます。約15分かかります。WSL には何も入れません。確かめるのはコマンドと変換だけで、コンテナーの中身を、サーバーに入っているものの代わりにはしません。kernel の部品は、公開の kernel のパッケージを入れたコンテナーで、本物の `depmod` が作った一覧から書き出し、要るほかの部品を、本物の `modprobe` の答えと比べます。コンテナーの中では、WSL の kernel が動いているので、動いている部品は、WSL のもので確かめます。

`tests\Test-RealKernel.ps1` は、kernel のソースのファイルと部品の対応の表（`src\KernelParts.txt`）を、公開の kernel のパッケージから作り直して、今の表と比べます。いちばん新しい kernel の部品が、すべて表にあることも確かめます。約3分かかります。RHEL 8 の kernel は、同じソースから作られた AlmaLinux 8 と CentOS Stream 8 のパッケージで代えます。定期報告に「部品の表に無い部品が動く」と出たときと、このテストの (2) が失敗したときは、`-Write src\KernelParts.txt` を付けて動かし、表を作り直します。`tests\KernelSource.ps1`（組み立ての決まりの読み取り）を変えたら、動かします。

`tests\Test-RealStreams.ps1` は、RHEL 8 の部品（Node.js 20 など）のサポートの期限を、Red Hat のページから取り、別の公開データと比べ、終わる前と終わったときに、定期報告に1回ずつ載ることを確かめます。一覧は、上のテストが残した `rhelparts.txt` を使います。`-List` で渡すこともできます。`-Part Table`（約10秒）は、ページの読み取り、`-Part Report`（約20分）は、定期報告です。2つは、同時に動かせます。部品の期限（`src\sources\RedHatStreams.ps1`、`src\InstalledList.ps1` の `Get-CWStreamName`）か、定期報告を変えたら、動かします。

`tests\Test-RealServers.ps1` は、上のテストが残した本物の一覧（`%TEMP%\CriticalWatchTests\*-real-installed-*\wsl`）を使って、`Servers` で絞った結果を、`dnf` の名前から別に数えたものと比べます。先に、`tests\Test-RealInstalledList.ps1` を動かしておきます。`-Part Narrow` は絞り込み、`-Part Kernel` は kernel の部品での絞り込み、`-Part Late` は NVD が遅れて読めた回、`-Part Trouble -OldAlas <前の alas.rss>` は使えない一覧、古い一覧、定期報告です。4つは、同時に動かせます。1つに約10分かかります。一覧の読み取り、名前の合わせ方、kernel の部品、判定の範囲を変えたら、すべてを動かします。

`tests\Test-RealUpdated.ps1` は、同じ本物の一覧を使って、更新済みの判定（`docs/design.md` 7.4）を、`dnf` の答えと本物の `rpm` の答えと比べます。先に、`tests\Test-RealInstalledList.ps1` を動かしておきます。版の比べ方、一覧の読み取り、判定を変えたら、動かします。

`tests\Test-RealMonitor.ps1` は、実際の CISA KEV、Amazon Linux 2023、NVD から取ったデータで、定期報告、収集の止まり、Windows 通知の内容、二重に動かさないこと、NVD の間隔、個別に入れたソフトの範囲を広げることを確かめます。時計だけを進めて渡します。タスクの登録と、本物の Windows 通知の表示はしません。Teams の代わりに、つながらない送り先を使います。`-Part Monitor` と `-Part Nvd` に分けて、同時に動かせます。
