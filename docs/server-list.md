# サーバーの一覧を取る手順

サーバーに何が入っているかを調べて、結果のファイルを1つ、Windows の PC に持ち出す手順です。調べるときは、人がサーバーで命令を1回だけ動かします。Critical Watch は、サーバーでは動きません。サーバーには、スクリプトもソフトも置きません。

この結果のファイルを「サーバーの一覧」と呼びます。下の手順を終えると、Critical Watch は、この一覧を見て、知らせるものを絞ります。どのサーバーにも入っていないパッケージの脆弱性と、すべてのサーバーで更新と再起動が済んで、もう直っている脆弱性は、届かなくなります。入っているか、直っているかを決められないものは、今までどおり届きます。

RHEL 8 と Amazon Linux 2023 で、同じ命令を使います。**すべてのサーバーで、1台に1回ずつ、混んでいない時間に行います。** ディスク全体のファイルの名前をたどるためです。一覧は、2か月に1回と、次のときに取り直します。

- パッケージを更新したとき、加えたとき、サーバーを増やしたとき
- サーバーに機器をつないだとき、仮想マシンの種類（EC2 のインスタンスタイプ）を変えたとき、OS の新しい機能（VPN、暗号化したディスク、iSCSI など）を使い始めたとき。理由は、下の「kernel の部品」にあります

## 手順

1. 更新の後なら、**先にサーバーを再起動します。** 再起動するまでは、古いプログラムが動き続けているおそれがあります。そのため、更新したものも「再起動が要る」と届きます。
2. サーバーに、`sudo` を使える利用者でサインインします。結果のファイルは、命令を動かしたフォルダーにできます。置きたいフォルダー（ふつうは、ホームフォルダー）に移っておきます。
3. 下の「貼り付ける命令」を、最初の行から最後の行まで全部コピーして、サーバーの画面に貼り付けます。`sudo` がパスワードを聞いてこなければ、Enter を押します。
4. `sudo` がパスワードを聞いたら、打ちます。貼り付けた命令の文字が、パスワードの欄に入ることはありません。
5. 終わるまで待つと、「できたファイル: …/<サーバーの名前>.txt」と出ます。
   - 「調べられなかった所が…」と出ても、ファイルは使えます。調べられなかった所は、ファイルの `unread` と `part-unread` で始まる行に書いてあります。そこだけを、人が別に確かめます。
   - かかる時間は、ファイルの数で変わります。公開コンテナーでは約5秒でした。Java のプログラム（`.jar`）が3,000個、6.7 GB あるサーバーで、約3分の見込みです（開発用の PC の中で測った値です）。
   - 途中で止めたいときは、Ctrl+C を押します。止めた回のファイルは使われません。
6. そのファイルを、Critical Watch を動かす PC の `output\サーバーの一覧\` に、名前を変えずに置きます。持ち出すときに、改行の形が変わったり、文字コードの印（BOM）が付いたりしても、読めます。取り直したときは、同じ名前のファイルを置き換えます。
7. すべてのサーバーの分がそろったら、`config\settings.json` の、その製品の `Servers` に、サーバーの名前をすべて書きます。ファイルの名前から `.txt` を除いたものです（`web01.txt` なら `web01`）。
8. サーバーに残った結果のファイルは、消してかまいません。

## サポートの終わった部品（RHEL 8）

RHEL 8 の部品には、Node.js 20 や Python 3.9 のように、RHEL 8 の本体より先に、サポートが終わるものがあります。終わった部品の脆弱性は、Red Hat が書かなくなります。そのため、**サーバーに入っていても、このシステムには届きません。**

代わりに、サポートの終わりを、定期報告で知らせます。設定の `Servers` にサーバーの名前を書くと、入っている部品のサポートが、もうすぐ終わるとき（終わる月の2か月前の1日から）と、終わったときに、1回ずつ載ります。一覧を取るたびに、人が期限を確かめる必要はありません。

載ったら、サポート中の系列に替えます。替えるまでの間は、`config\settings.json` の `Software` に、名前と版（`Node.js`、`20.20.2` など）を書きます。NVD がその版に影響ありと書いたものは、届くようになります。

## kernel の部品

kernel は、OS の中心のプログラムです。Linux の kernel は、1つのパッケージに、数千個の部品（モジュール。機器のドライバーなど）が入っています。kernel の脆弱性の多くは、どれか1つの部品のものです。その部品がサーバーに無いか、動くことが無ければ、そのサーバーには影響しません。

設定の `Servers` にサーバーの名前を書くと、**どのサーバーでも動くことの無い部品だけの脆弱性は、1件ずつは届かなくなります。** 定期報告に、件数だけが載ります。次のものは、今までどおり届きます。

- 悪用が確認されたもの（CISA KEV）
- 一覧を取ったときに動いていた部品と、kernel の本体のもの
- 動いていなくても、一般の利用者が使おうとするだけで動き出す部品（通信の方式、ファイルシステムなど）のもの
- どの部品のものか、決められないもの

**動いていない部品は、機器をつなぐか、管理者が新しい機能を使い始めると、動き出します。** 一覧を取り直すまでは、その部品の脆弱性が届きません。機器をつないだときと、新しい機能を使い始めたときは、すぐに一覧を取り直します。取り直すと、それまでに出ていたものも、まとめて届きます。夜間のバックアップのときだけ使う部品のように、一覧を取るときに動いていないものも、同じです。その部品を使っている間に一覧を取ると、届くようになります。

このシステムは、脆弱性がどの部品のものかを、表（`src\KernelParts.txt`）で調べます。kernel のソースのファイルと、部品との対応を書いた表です。定期報告に「部品の表に無い部品が動く」と出たときは、この表が古くなっています。そのままでも、見逃しにはなりません（サーバーに無い部品の分も、届くようになるだけです）。表は、開発用の PC で、`powershell.exe -NoProfile -File tests\Test-RealKernel.ps1 -Online -Write src\KernelParts.txt` を動かすと、作り直せます。

## うまくいかないとき

| 起きたこと | すること |
|---|---|
| 「止めました: 貼り付けた文字が、欠けたか、変わっています」と出た | 何も調べていません。もう一度、全部を貼り付けます。何度も出るときは、下の命令を、書き換えずにコピーしたかを確かめます。それでも出るときは、端末のソフト（サーバーにつなぐのに使うソフト）を変えます |
| 画面が `>` のままか、何も出ないまま進まない | 最初の行か、最後の行（`CRITICAL_WATCH_END`）が貼り付いていません。何も調べていません。Ctrl+C を押して、貼り付け直します |
| パスワードを打つ前に「Sorry, try again.」と出て、もう一度聞かれた | 改行が1つ余分に届き、空のパスワードとして読まれました。Enter を押したか、端末のソフトが送ったためです。もう一度聞かれたところで、打ちます。命令は、正しく動きます |
| 「止めました: root で動いていません」「…コマンドが無いので」と出た | 何も調べていません。root で動いていないときは、`sudo` を使える利用者で動かします。コマンドが無いときは、サーバーの担当者に確かめます |
| 途中で画面が閉じた | ファイルに終わりの印が付かないので、使われません。もう一度動かします |
| 定期報告や知らせに「サーバーの一覧の問題」が出た | どのファイルの、何が悪いかは、知らせに書いてあります。「ファイルが無い」なら、ファイルを置いたかと、`Servers` に書いた名前を確かめます。「OS が…ではない」なら、`Servers` を書いた製品が、そのサーバーの OS と合っているかを確かめます。ほかは、途中で欠けているか、前の形のファイルであることが多いので、取り直して、置き直します |

## この命令がすること

命令の中の、`#` で始まる行は、何をしているかの説明です。上から順に読むと、流れが分かります。記号と言葉の意味は、[コードの読み方](code-guide.md) の4章と5章にあります。

- **読むだけです。** 設定もパッケージも変えません。通信もしません。書くのは、今のフォルダーの `<サーバーの名前>.txt` だけです。ほかに、`bash`（貼り付けた命令を受け取って動かすプログラム）が、文字を受け渡すための仮のファイルを自分で作り、すぐに消すことがあります。
- **ほかの処理を優先します。** CPU は、いちばん低い優先度（`nice`）で使います。`ionice` があるサーバーでは、ディスクも、ほかの処理が使っていないときだけ使います。ただし、ディスクの設定によっては効きません。
- はじめの5行は、貼り付けた文字が、1つも欠けず、変わっていないことを確かめます。確かめるのに使うのは、照合値（`cksum`）です。照合値は、文字の並びから計算した数で、1文字でも違えば、違う数になります。違っていれば、何も調べずに止まります。空の行と、`#` で始まる説明の行は、動かさないので、計算に入れません。最後の行が届くまで、何も動きません。
- 1つ目に、入っている RPM の一覧を書きます。版、元のパッケージ、入れた時刻などです。
- 2つ目に、OS の配布元のほかから入れたものを書きます。設定の `Software` に書く名前と版、`MySQL` の `Connectors` に書く接続部品の名前と版を、人が選ぶためです。種類は、下の表です。
- 同じ所で、コンテナーのイメージと Flatpak が、どこかにあるかも調べます。**どのサーバーにも無ければ、その分の脆弱性は、届かなくなります。** `unread` の行が1つでもあるサーバーは、「無い」と言い切れないので、今までどおり届きます。
- 3つ目に、動いている kernel の部品を書きます。上の「kernel の部品」で使うためです。書くのは、組み込みの機能（`option`）と、部品（`part`）です。部品には、名前、置き場所、動いているか、いっしょに要る部品、何を使おうとしたときに動き出すかを書きます。
- 4つ目に、終わりの印を書きます。サーバーが起動した時刻と、動いている kernel の版も書くのは、更新の後に再起動したかを確かめるためです。行の数も書くのは、持ち出す途中で欠けたことを、PC で見つけるためです。
- プログラムを起動したときに渡した値（引数）と、環境変数は、書きません。パスワードが混じることがあるためです。

| 種類 | 中身 |
|---|---|
| `rpm-other` | OS に付いているものでない RPM。RHEL 8 に入れた AWS の RPM（`amazon-ssm-agent` など）、Red Hat の別の製品の RPM（JBoss Web Server の Tomcat など）、Amazon Linux 2023 の補助の置き場（SPAL）の RPM も出る。どれも、このシステムが読む、OS の勧告（脆弱性と修正版のお知らせ）には載らない |
| `running`、`service` | RPM で入れたものでない、動いているプログラム（`running`）と、サービス（`service`）。サービスは、止まっているものも出る |
| `path` | `/opt`、`/usr/local`、`/srv`、`/var/www` の中身のうち、RPM で入れたものでないもの。WordPress のような、Web の公開フォルダーに置いたものも出る |
| `java`、`python`、`npm` | Java、Python、npm の部品。Java と Python の部品は、書庫（いくつものファイルを1つにまとめたもの。WAR、EAR、1つにまとめた JAR、Jenkins のプラグイン、zip）の中にあるものも出る。場所の `!/` の後が、書庫の中の場所。数百行になることがある |
| `connector` | MySQL の接続部品（プログラムが MySQL につなぐための部品）。名前と版は、設定の `Connectors` に、そのまま書ける。版が空なら、読み取れなかったので、場所のファイルを人が確かめる |
| `container` | コンテナーのイメージの名前（root のもの）。中身は見ない |
| `container-store` | コンテナーのイメージの置き場所。どの利用者のものでも、1つでもあれば出る |
| `flatpak` | Flatpak で入れたもの。どの利用者のものでも出る |
| `unread` | 調べられなかった所。読めないフォルダー、ネットワークの先のフォルダー、イメージの一覧を読めなかった `docker` か `podman` |
| `part-unread` | 開けなかった書庫。壊れているもの、暗号化されているもの、広げると 256 MB を超えるもの。サーバーに Python が無いときも出る |

`# kernel` の行より後に `unread` の行があれば、動いている kernel の部品の一覧を読めていません。古い kernel のパッケージを消した後に、再起動していないときに起きます。再起動して、取り直します。取り直すまでは、動くことの無い部品の分も除かれず、kernel の脆弱性がすべて届きます。

次のものは、この命令では見つけられません。使っているかを、サーバーの担当者に確かめます。

- 上の `path` の場所のほかに置いた、動いていないプログラム（Java、Python、npm の部品は、ほかの場所にあっても出る）
- 仮の置き場（`/tmp` など）に置いた部品と、動いていないプログラム
- Ruby（gem）、PHP（Composer）、Go、Rust の部品
- C や C++ のプログラムに、作るときに組み込んだ接続部品（静的リンク）
- 1つの実行ファイルにまとめたプログラム（PyInstaller、.NET の単一ファイル）の中の部品
- コンテナーのイメージの中の部品
- `tar.gz` などの、zip でない書庫の中の部品
- ほかの npm の部品の中や、zip などの書庫の中に入っている、npm の部品（MySQL の接続部品は、そこに入っていても出る）
- このサーバーではなく、ほかの所（AWS Lambda、別の PC など）から MySQL につなぐプログラムの部品

## 貼り付ける命令

```bash
$([ "$(id -u)" = 0 ] || echo sudo) bash -c '
text="$(tr -d "\r" | LC_ALL=C grep -av "^ *\(#.*\)\?$")"
[ "$(printf "%s\n" "$text" | cksum)" = "3661414840 10160" ] || {
  echo "止めました: 貼り付けた文字が、欠けたか、変わっています。何も調べていません。もう一度、全部を貼り付けてください"; exit 2; }
nice -n 19 $(command -v ionice >/dev/null && echo ionice -c3 -t) bash -c "$text" < /dev/null' <<'CRITICAL_WATCH_END'
# ここから下が、サーバーを調べる部分です。上の5行が、貼り付けた文字に欠けや違いが無いことを
# 確かめてから、この部分を動かします。# で始まる行は、読む人のための説明です。動かす前に除かれます。
#
# まず、準備をします。
# 命令が出す文と並べ方を、いちばん単純な形（C）にそろえます。サーバーの言葉の設定が違っても、
# 同じ結果になるようにするためです。
export LC_ALL=C
# root（管理者）で動いていなければ、始めません。root でないと、見えないものがあるためです。
[ "$(id -u)" = 0 ] || { echo "止めました: root で動いていません。見えないものが出るためです" >&2; exit 2; }
# 次の6つの命令があるかを確かめます。1つでも無ければ、始めません。抜けのある一覧になるためです。
for tool in rpm find awk sed grep readlink; do
  command -v "$tool" >/dev/null 2>&1 || { echo "止めました: $tool コマンドが無いので、抜けのある一覧になります" >&2; exit 2; }
done
# サーバーが起動した時刻を控えます。終わりの印に書いて、更新の後に再起動したかを確かめるのに使います。
boot="$(awk '$1 == "btime" { print $2 }' /proc/stat)"
# 結果のファイルの名前を決めます。サーバーの名前が web01 なら、web01.txt です。
out="$(uname -n).txt"
# 途中で失敗したときの処理です。理由と、結果のファイルが使えないことを画面に出して、止めます。
stop() { echo "止めました: $1。$out は使えません" >&2; exit 2; }

# 1. 入っている RPM の一覧
#
# 結果のファイルを作り、1行目に始めの印を書きます。同じ名前のファイルがあれば、中身を書き直します。
# 印の 4 は、一覧の形の番号です。調べることを増やしたら、上げます。PC が、前の形の一覧を読んで、
# 調べていないものを「無かった」と間違えないようにするためです。
echo '# critical-watch 4' > "$out" || stop "今のフォルダーに書けません"
# RPM を、1行に1つずつ書きます。欄は、名前、エポック、版とリリース、CPU の種類、元のパッケージ、
# モジュールの名札、入れた時刻、短い説明の順です。
rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\t%{INSTALLTIME}\t%{SUMMARY}\n' >> "$out" ||
  stop "RPM の一覧を作れません"
# 2つ目の部分の始まりを示す印を書きます。
echo "# software" >> "$out"

# 2. OS の配布元のほかから入れたもの
#
# 1行に1つずつ、種類、名前、版、場所か提供元の順に書きます。先に、調べるための小さな処理を、1つずつ
# 用意します。動かすのは、すべてを用意した後です。
#
# OS の配布元は、RHEL なら Red Hat、Amazon Linux なら AWS です。配布元の RPM は、中の部品も、配布元が
# 脆弱性を知らせて直すので、調べません。配布元の RPM かは、提供元の名前の全体で見分けます。
# 次の RPM は、OS の配布元が脆弱性を知らせません。配布元のものには含めず、調べて書き出します。
# - RHEL に入れた、AWS の RPM
# - Amazon Linux に入れた、補助の置き場（SPAL）の RPM
# - Red Hat の別の製品（JBoss など）の RPM。提供元の名前は同じですが、版の el8 の後に字が続くので
#   分かります（el8jws など）
vendor='^Red Hat, Inc[.]$'
# Amazon Linux なら、提供元の名前を、AWS のものに替えます。
! grep -q '^ID="*amzn' /etc/os-release || vendor='^Amazon( Linux|[.]com| Web Services, Inc)?$'
# コンテナーのイメージがあることを示す印（イメージの記録のファイル）の、探し方です。podman、docker、
# containerd の順に並んでいます。どの利用者のものでも、コンテナーが動いていなくても、残っています。
# podman の記録は、イメージが無いときも2バイトあるので、それより大きいものだけを探します。
images=(-type f '(' -path '*-images/images.json' -size +2c -o -path '*/imagedb/content/sha256/*' -o
  -path '*/io.containerd.content.v1.content/blobs/sha256/*' ')' -printf 'image\t%p\n')
# ディスクをたどって、調べるものを探す処理です。見つけたものの種類と場所を、1行に1つずつ出します。
#   image: 上の、コンテナーのイメージがある印
#   net: ネットワークの先のフォルダー。中は調べず、後で unread（調べられなかった所）に書きます
#   flatpak: Flatpak で入れたもの
#   npm: npm の部品が入っているフォルダー（いちばん外側の node_modules）
#   java: Java の部品のファイル（jar、war など）
#   python: Python の部品の説明のファイル（METADATA など）
#   part: 中だけを調べるファイル。zip などの書庫と、MySQL の接続部品のファイル
# 読めない所があったときに find が出す文も、一緒に出します。これも、後で unread に書きます。
walk() {
  # コンテナーの置き場と、仮の置き場（/tmp など）です。ここでは、イメージがある印だけを探します。
  # コンテナーの中身のフォルダー（diff、merged、snapshots）には入りません。
  find /var/lib/docker /var/lib/containers /var/lib/containerd /tmp /var/tmp \
    '(' -name diff -o -name merged -o -name snapshots ')' -prune -o "${images[@]}" 2>&1
  # ディスクの全体です。上で見た所と、/proc のような、ディスクに無いものが見えている所は、とばします。
  find / -regextype posix-extended \
    -regex '/(proc|sys|dev|run|tmp|var/tmp|var/lib/(docker|containers|containerd))' -prune -o \
    '(' -fstype nfs -o -fstype nfs4 -o -fstype cifs -o -fstype autofs ')' -printf 'net\t%p\n' -prune -o \
    "${images[@]}" -o -type l -regex '.*/(app|runtime)/[^/]+/[^/]+/[^/]+/active' -printf 'flatpak\t%p\n' -o \
    -type d -name node_modules ! -path '*/node_modules/*' -printf 'npm\t%p\n' -o \
    -type f -iregex '.*\.(jar|war|ear|rar|sar|hpi|jpi)' -printf 'java\t%p\n' -o \
    -type f -regex '.*\.dist-info/METADATA|.*\.egg-info/PKG-INFO|.*/EGG-INFO/PKG-INFO' -printf 'python\t%p\n' -o \
    -type f '(' -iregex '.*\.(zip|whl|egg|pyz|nupkg)' -o -regex '.*/(com/mysql/(cj/(core/)?Constants|jdbc/DatabaseMetaData)\.class|mysql/connector/version\.py|@mysql/xdevapi/package\.json|libmyodbc[0-9][^S/]*\.so|libmysqlcppconn[^/]*|MySql\.Data\.dll)' ')' -printf 'part\t%p\n' 2>&1
  # find が途中で止まったおそれがあるときは、そのことも1行出します。終了コードが 2 以上のときです。
  # 1 は、読めない所があっただけの印です。
  code=$?
  [ "$code" -le 1 ] || printf 'find: 終了コード %s\n' "$code"
}
# ファイルが、RPM で入れたものかを調べる処理です。
owned() { rpm -qf --quiet "$1" >/dev/null 2>&1; }
# ファイルが、OS の配布元の RPM で入れたものかを調べる処理です。提供元を、上で決めた名前と比べます。
# 版の el8 の後に字が続くもの（Red Hat の別の製品）は、配布元のものに数えません。
os_owned() { rpm -qf --qf '%{RELEASE}\t%{VENDOR}\n' "$1" 2>/dev/null | grep -v '[.]el8[a-z]' | cut -f 2 | grep -qE "$vendor"; }
# npm の部品の、名前と版を書き出す処理です。1つの node_modules の、いちばん上にある部品を調べます。
# 部品の中に入っている、ほかの部品は、ここでは調べません。
npm_parts() {
  # 部品ごとに、package.json という説明のファイルがあります。@ で始まるまとまりの部品
  # （@mysql/xdevapi など）は、1つ深い所にあります。
  for file in "$1"/*/package.json "$1"/@*/*/package.json; do
    # package.json が無いものと、OS の配布元の RPM で入れたものは、とばします。
    [ -f "$file" ] && ! os_owned "$file" || continue
    # 置き場所の名前が、package.json の name のどれかと同じなら、それを部品の名前にします。name は、
    # 作者などの名前にも使われるので、はじめの name だけで決めると紛れるためです。どれとも違えば
    # （別名で入れたもの）、はじめの name を使います。
    name="${file#"$1"/}"; name="${name%/package.json}"
    names="$(grep -o '"name"[[:space:]]*:[[:space:]]*"[^"]*"' "$file" | sed 's/.*"\([^"]*\)"$/\1/')"
    printf '%s\n' "$names" | grep -qxF -- "$name" || [ -z "$names" ] || name="${names%%$'\n'*}"
    # 版は、はじめの version を使います。
    version="$(grep -o '"version"[[:space:]]*:[[:space:]]*"[^"]*"' "$file" | head -1 | sed 's/.*"\([^"]*\)"$/\1/')"
    printf 'npm\t%s\t%s\t%s\n' "$name" "$version" "$file"
  done
}
# 書庫の中を調べる処理です。書庫とは、jar、war、zip のように、いくつものファイルを1つにまとめたものです。
# 中にある Java と Python の部品（java、python）と、MySQL の接続部品（connector）を書き出します。
# 調べるファイルの場所を、1行に1つずつ受け取ります。書庫は、ディスクに広げずに読みます。
inside() {
  # OS に付いている Python を使います。platform-python（RHEL 8 のもの）が無ければ、python3 を使います。
  python="$(command -v /usr/libexec/platform-python python3 | head -n 1)"
  # ここから下は、Python で書いた部分です。ファイルには書き出さず、そのまま Python に渡します。
  # -I は、利用者が置いた Python のファイルや設定に、影響されないようにする指定です。
  [ -n "$python" ] && "$python" -I -c '
import io, os, re, sys, zipfile
# 調べるファイルを、名前で見分けるための型（正規表現）です。
#   java: Java の部品。例: app.jar
#   book: 中を開けて調べる書庫。例: tool.zip
#   info: Python の部品の説明のファイル。例: mysql_connector_python-9.1.0.dist-info/METADATA
#   maven: jar の中にある、元の部品の説明のファイル。名前は、いつも pom.properties
java = re.compile(r"\.(jar|war|ear|rar|sar|hpi|jpi)$", re.I)
book = re.compile(r"\.(jar|war|ear|rar|sar|hpi|jpi|zip|whl|egg|pyz|nupkg)$", re.I)
info = re.compile(r"\.dist-info/METADATA$|\.egg-info/PKG-INFO$|(^|/)EGG-INFO/PKG-INFO$")
maven = re.compile(r"(^|/)META-INF/maven/[^/]+/([^/]+)/pom\.properties$")
# MySQL の接続部品の見分け方です。1行が1つの接続部品で、ファイルの名前、設定に書く名前、版の書き方の
# 順です。版は、ファイルの中から読みます。C++ の版だけは、ファイルの名前から読みます。
tools = [(re.compile("(^|/)(" + a + ")$"), "Connector/" + b, re.compile(c, re.S)) for a, b, c in [
  (r"com/mysql/(cj/(core/)?Constants|jdbc/DatabaseMetaData)\.class", "J", rb"mysql-connector-j(?:ava)?-([0-9.]+)"),
  (r"mysql/connector/version\.py", "Python", rb"VERSION = \(([0-9, ]+)"),
  (r"@mysql/xdevapi/package\.json", "Node.js", rb"\"version\": *\"([0-9.]+)"),
  (r"libmyodbc[0-9][^S/]*\.so", "ODBC", rb"[^0-9]0?([0-9]{2}\.[0-9]{2}\.[0-9]{4})[^0-9]"),
  (r"libmysqlcppconn[^/]*", "C++", rb"^[^\n]*\.so\.[0-9]+\.([0-9]+\.[0-9]+\.[0-9]+)\n"),
  (r"MySql\.Data\.dll", "NET", rb"P.r.o.d.u.c.t.V.e.r.s.i.o.n.(?:\0\0)+((?:[0-9.]\0)+)")]]
# 結果を1行書き出す処理です。欄をタブで分けます。値の中にタブや改行があれば、空白に替えます。
def show(*cells):
  line = "\t".join(re.sub(r"[\t\r\n]", " ", cell) for cell in cells) + "\n"
  sys.stdout.buffer.write(line.encode("utf-8", "surrogateescape"))
# ファイルが MySQL の接続部品のものなら、設定に書く名前と、版を返す処理です。版は、数の頭の 0 を取って
# そろえます。例: 09.01.0000 なら 9.1.0。版を読めなければ、空にします。
def tool(name, data):
  for shape, title, version in tools:
    if shape.search(name):
      hit = version.search(name.encode("utf-8", "surrogateescape") + b"\n" + data)
      return title, ".".join(str(int(n)) for n in re.findall(rb"[0-9]+", hit.group(1).replace(b"\0", b""))) if hit else ""
# 書庫を1つ開けて、中のファイルを1つずつ調べる処理です。中に書庫があれば、それも開けて調べます。
# room は、広げてよい残りの大きさです。depth は、書庫が何重になっているかです。
def look(path, source, room, depth):
  found = {}
  with zipfile.ZipFile(source) as box:
    for item in box.infolist():
      name = item.filename
      place = path + "!/" + name
      own = maven.search(name)
      # Java の部品（jar など）は、書庫の中にあるものも、1行ずつ書き出します。
      if java.search(name): show("java", os.path.basename(name), "", place)
      # 中身まで読むのは、書庫、部品の説明のファイル、MySQL の接続部品だけです。ほかは、とばします。
      if not (own or book.search(name) or info.search(name) or any(shape.search(name) for shape, _, _ in tools)): continue
      try:
        # 中身は、メモリーの上に広げます。使い過ぎないように、重なった書庫の分も合わせて、256 MB までに
        # します。書庫の重なりは、8つまでです。超えたものは、下の part-unread の行にします。
        if item.file_size > room or depth > 8: raise ValueError
        data = box.read(item)
        # 書庫なら、同じ処理をくり返して、その中も調べます。
        if book.search(name): look(place, io.BytesIO(data), room - len(data), depth + 1)
        elif own:
          # いくつもの部品を1つにまとめた jar の、元の部品です。書庫の名前が、その部品の名前で始まるときは、
          # 書庫そのもののことで、もう書き出してあるので、とばします。
          version = re.search(rb"(?m)^version=(\S+)", data)
          if not os.path.basename(path).startswith(own.group(2)): show("java", own.group(2), version.group(1).decode("ascii", "replace") if version else "", path)
        elif info.search(name):
          # Python の部品です。説明のファイルの、Name と Version の行から、名前と版を読みます。
          cells = [re.search("(?m)^" + key + ": *(.*?)\r?$", data.decode("utf-8", "replace")) for key in ("Name", "Version")]
          show("python", *[cell.group(1) if cell else "" for cell in cells], place)
        else:
          # MySQL の接続部品です。ここでは覚えておくだけにします。版は、はじめに読めたものを使います。
          title, version = tool(name, data)
          found[title] = found.get(title) or version
      # 読めなかったもの（壊れている、暗号化されているなど）は、part-unread の行にします。
      except Exception: show("part-unread", "", "", place)
  # 覚えておいた接続部品を書き出します。1つの書庫の中の同じ接続部品は、1行にまとまります。
  for title in found: show("connector", title, found[title], path)
# Python は、ここから動き始めます。調べるファイルの場所を1つずつ受け取り、開けて調べます。
done = set()
for line in sys.stdin.buffer:
  path = line.rstrip(b"\n").decode("utf-8", "surrogateescape")
  try:
    with open(path.encode("utf-8", "surrogateescape"), "rb") as file:
      # 書庫なら、中を調べます。268435456 は、256 MB をバイトで書いた数です。
      if book.search(path): look(path, file, 268435456, 1)
      # 書庫でないものは、MySQL の接続部品のファイルです。
      else:
        row = tool(path, file.read())
        # 1つの接続部品が、いくつものファイルに分かれていることがあります。同じフォルダーにある、同じ名前と
        # 同じ版のものは、1行にします。
        if row and (row, os.path.dirname(path)) not in done: show("connector", row[0], row[1], path)
        done.add((row, os.path.dirname(path)))
  # 調べている間に消えたファイルは、数えません。ほかの理由で読めなかったものは、part-unread の行にします。
  except FileNotFoundError: pass
  except Exception: show("part-unread", "", "", path)
# Python の部分は、ここまでです。Python が無いか、途中で止まったときは、次の行が、そのことを書き出します。
' || printf 'part-unread\t書庫の中を、最後まで調べられない (Python が無いか、途中で止まった)\t\t\n'
}
# 用意が終わったので、ここから順に調べて、結果のファイルに書き足します。行の初めの語が、種類です。
{
  # OS の配布元のものでない RPM（rpm-other）。gpg-pubkey は、署名を確かめる鍵で、ソフトではないので除きます。
  rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n' |
    awk -F'\t' -v vendor="$vendor" '$1 != "gpg-pubkey" && ($3 !~ vendor || $2 ~ /[.]el8[a-z]/) { print "rpm-other\t" $0 }'
  # 動いているプログラムのうち、RPM で入れたものでないもの（running）。書くのは、名前と場所だけです。
  # 起動したときに渡した値は、パスワードが混じることがあるので、書きません。
  for link in /proc/[0-9]*/exe; do readlink "$link"; done 2>/dev/null | sed 's/ (deleted)$//' | sort -u |
    while IFS= read -r file; do [ -e "$file" ] && ! owned "$file" && printf 'running\t%s\t\t%s\n' "${file##*/}" "$file"; done
  # RPM で入れたものでないサービス（service）。サービスの設定のファイルを、1つずつ確かめます。
  for unit in /etc/systemd/system/*.service /usr/lib/systemd/system/*.service; do
    [ -f "$unit" ] && [ ! -L "$unit" ] && ! owned "$unit" && printf 'service\t%s\t\t%s\n' "${unit##*/}" "$unit"
  done
  # 手で入れることの多い場所にあるもの（path）。RPM で入れたものは除きます。
  for path in /opt/* /usr/local/* /usr/local/bin/* /usr/local/sbin/* /usr/local/lib/* /srv/* /var/www/* /var/www/html/*; do
    [ -e "$path" ] && ! owned "$path" && printf 'path\t%s\t\t%s\n' "${path##*/}" "$path"
  done
  # ディスクから見つけたもの。上の walk を動かし、見つけたものを、種類に合わせて書き出します。分かるのは、
  # コンテナーと Flatpak を使っているか、Java、Python、npm の部品、調べられなかった場所です。
  # OS の配布元の RPM で入れた部品は、書き出さず、中も調べません。
  # store は、イメージがある印を、もう書いたかの控えです。parts には、後で中を調べるファイルの場所をためます。
  walk | { store= parts=
  while IFS=$'\t' read -r kind file; do
    case "$kind" in
      # ネットワークの先のフォルダーは、中を調べていないので、unread に書きます。
      net) printf 'unread\tネットワークの先のフォルダー\t\t%s\n' "$file" ;;
      # Java の部品（Log4j など）。版は、ファイルの名前から、人が読みます。中も調べるので、parts にためます。
      java) os_owned "$file" || { printf 'java\t%s\t\t%s\n' "${file##*/}" "$file"; parts+="$file"$'\n'; } ;;
      # 中だけを調べるもの。ここでは書き出さず、場所を parts にためます。
      part) os_owned "$file" || parts+="$file"$'\n' ;;
      # Python の部品。説明のファイルの、Name と Version の行から、名前と版を読みます。
      python) os_owned "$file" || awk -v f="$file" '/^Name: /&&!n{n=$2} /^Version: /&&!v{v=$2} /^$/{exit} END{print "python\t" n "\t" v "\t" f}' "$file" ;;
      # コンテナーのイメージがある印。1つ見つかれば足りるので、2つ目からは書きません。
      image) [ -n "$store" ] || printf 'container-store\t\t\t%s\n' "$file"; store=1 ;;
      # Flatpak で入れたもの。名前は、場所の途中にあるフォルダーの名前です。
      flatpak) name="${file%/*/*/active}"; printf 'flatpak\t%s\t\t%s\n' "${name##*/}" "$file" ;;
      # npm の部品。上の npm_parts で、名前と版を書き出します。
      npm) npm_parts "$file" ;;
      # 「無い」という文。調べている間に消えたファイルか、サーバーに無いコンテナーの置き場のことです。
      # 調べ残しではないので、書きません。
      *"No such file or directory") ;;
      # ほかは、読めなかった所を知らせる文です。そのまま unread に書きます。
      *) printf 'unread\t%s\t\t\n' "$kind" ;;
    esac
  done
  # ためておいたファイルの中を、上の inside で、まとめて調べます。
  printf '%s' "$parts" | inside; }
  # コンテナーのイメージの名前（container）。docker と podman のコマンドに聞きます。
  for tool in docker podman; do
    # イメージがどこにも無ければ、聞きません。podman は、聞くだけで、置き場所のフォルダーを作るためです。
    grep -q '^container-store' "$out" || break
    # そのコマンドがサーバーに無ければ、次へ進みます。
    command -v "$tool" >/dev/null 2>&1 || continue
    # イメージの一覧を読めなければ、unread に書きます。
    "$tool" images --format "container\t{{.Repository}}\t{{.Tag}}\t$tool" 2>/dev/null ||
      printf 'unread\t%s のイメージの一覧\t\t\n' "$tool"
  done
} >> "$out" || stop "結果を書けません"
# 3. kernel の部品
#
# kernel には、要るときだけ加わる部品（モジュール）が、数千個あります。動いている kernel のものだけを
# 書きます。1行は、次のどちらかです。
#   option: kernel の本体に組み込んだ機能の名前
#   part: 部品の名前、置き場所、動いていれば on、いっしょに要る部品、使おうとしたときに呼ばれる名前
echo "# kernel" >> "$out"
kernel="/lib/modules/$(uname -r)"
# kernel のフォルダーの4つのファイルと、今動いている部品の一覧（/proc/modules）を読み、部品ごとに
# まとめます。行を読み分ける所は、awk という命令の書き方です。読めないファイルがあれば、unread の行を
# 加えます。
{ awk '
  # 部品の名前をそろえる処理です。フォルダーと、.ko から後を取り、- を _ に替えます。部品の名前では、
  # この2つの字は、同じものとして扱われるためです。例: snd-hda-intel.ko.xz なら snd_hda_intel
  function n(x) { sub(/.*\//, "", x); sub(/[.]ko.*/, "", x); gsub(/-/, "_", x); return x }
  # config: 本体に組み込んだ機能。例: CONFIG_EXT4_FS=y の行なら EXT4_FS
  FILENAME ~ /config$/ { if (/^CONFIG_[A-Za-z0-9_]+=y$/) print "option\t" substr($0, 8, length($0) - 9); next }
  # modules.dep: 部品の置き場所と、いっしょに要る部品
  FILENAME ~ /[.]dep$/ { sub(/:$/, "", $1); m = n($1); at[m] = $1; sub(/\/.*/, "", at[m]); for (i = 2; i <= NF; i++) need[m] = need[m] " " n($i); next }
  # modules.softdep: いっしょに要る部品の、追加の分
  FILENAME ~ /softdep$/ { if ($1 == "softdep") for (i = 3; i <= NF; i++) if ($i !~ /:$/) need[n($2)] = need[n($2)] " " n($i); next }
  # modules.alias: 使おうとしたときに呼ばれる名前。機器の番号などの、: の付く名前は除きます。ただし、
  # devname: で始まる名前は残します。
  FILENAME ~ /alias$/ { if ($1 == "alias" && ($2 !~ /:/ || $2 ~ /^devname:/) && !(($3, $2) in seen)) { seen[$3, $2] = 1; ask[n($3)] = ask[n($3)] " " $2 } next }
  # /proc/modules: 今動いている部品。on を付けます。
  { on[n($1)] = "on"; at[n($1)] = at[n($1)] }
  # すべてを読み終えたら、部品を1行に1つずつ書き出します。
  END { for (m in at) print "part\t" m "\t" at[m] "\t" on[m] "\t" substr(need[m], 2) "\t" substr(ask[m], 2) }
' "$kernel/config" "$kernel/modules.dep" "$kernel/modules.softdep" "$kernel/modules.alias" /proc/modules 2>/dev/null |
  sort; [ "${PIPESTATUS[0]}" = 0 ] || printf 'unread\t%s の中の、kernel の部品の一覧\n' "$kernel"; } >> "$out" || stop "結果を書けません"
# 4. 終わりの印
#
# 最後の行に、今の時刻、サーバーが起動した時刻、動いている kernel の版、ここまでの行の数を書きます。
# 起動した時刻と kernel の版は、更新の後に再起動したかを確かめるためです。行の数は、持ち出す途中で
# 欠けたことを、PC で見つけるためです。
lines="$(wc -l < "$out")"
echo "# end $(date -u +%Y-%m-%dT%H:%M:%SZ) boot=$boot kernel=$(uname -r) lines=$lines" >> "$out" || stop "結果を書けません"
# できたファイルの場所を、画面に出します。
echo "できたファイル: $PWD/$out ($lines 行)"
# 調べられなかった所があれば、その数も出します。終了コードは 2 になりますが、ファイルは使えます。
unread="$(grep -c '^\(part-\)\?unread' "$out")"
[ "$unread" = 0 ] || { echo "調べられなかった所が $unread か所あります。$out の unread と part-unread の行を見てください"; exit 2; }
CRITICAL_WATCH_END
```
