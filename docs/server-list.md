# サーバーの一覧を取る手順

サーバーに入っているものを、サーバーで人が1回だけ命令を動かして調べ、結果のファイルを1つ、Windows に持ち出す手順です。Critical Watch は、サーバーでは動きません。サーバーには、スクリプトもソフトも置きません。

RHEL 8 と Amazon Linux 2023 で、同じ命令を使います。**すべてのサーバーで、1台に1回ずつ、混んでいない時間に行います。** ディスク全体のファイルの名前をたどるためです。2か月に1回と、次のときに、取り直します。

- パッケージを更新したとき、加えたとき、サーバーを増やしたとき
- サーバーに機器をつないだとき、仮想マシンの種類（EC2 のインスタンスタイプ）を変えたとき、OS の新しい機能（VPN、暗号化したディスク、iSCSI など）を使い始めたとき。理由は、下の「kernel の部品」にあります

## 手順

1. 更新の後なら、**先にサーバーを再起動します。** 再起動していないと、古いものが動いているおそれがあるので、更新したものも「再起動が要る」と届きます。
2. サーバーに、`sudo` を使える利用者でサインインし、結果を置くフォルダー（ふつうは、ホームフォルダー）に移ります。
3. 下の「貼り付ける命令」の全部を写し、サーバーの画面に貼り付けます。`sudo` がパスワードを聞いてこなければ、Enter を押します。
4. `sudo` がパスワードを聞いたら、打ちます。貼り付けた命令の文字が、パスワードの欄に入ることはありません。
5. 終わるまで待つと、「できたファイル: …/<サーバーの名前>.txt」と出ます。「調べられなかった所が…」と出ても、ファイルは使えます。ファイルの `unread` と `part-unread` の行にある所だけを、人が別に確かめます。かかる時間は、ファイルの数で変わります。公開コンテナーでは約5秒でした。Java のプログラム（`.jar`）が3,000個、6.7 GB あるサーバーで、約3分の見込みです（開発用の PC の中で測った値です）。npm の部品は、5,000個で約50秒でした（作業用の Linux で測った値です）。途中で止めたいときは、Ctrl+C を押します。止めた回のファイルは使われません。
6. そのファイルを、この PC の `output\サーバーの一覧\` に、名前を変えずに置きます。改行や文字コードの印（BOM）が変わっても、読めます。取り直したときは、同じ名前のファイルを置き換えます。
7. すべてのサーバーの分がそろったら、`config\settings.json` の、その製品の `Servers` に、ファイルの名前から `.txt` を除いたものを、すべて書きます。
8. サーバーに残った結果のファイルは、消してかまいません。

## サポートの終わった部品（RHEL 8）

RHEL 8 の部品には、Node.js 20 や Python 3.9 のように、RHEL 8 より先に、サポートが終わるものがあります。終わった部品の脆弱性は、Red Hat が書かないので、**入っていても、このシステムには届きません。**

`Servers` に一覧を書くと、入っている部品のサポートが、もうすぐ終わるとき（終わる月の2か月前の1日から）と、終わったときに、定期報告に1回ずつ載ります。一覧を取るたびに、人が期限を確かめる必要はありません。

載ったら、サポート中の系列に替えます。替えるまでの間は、`config\settings.json` の `Software` に、名前と版（`Node.js`、`20.20.2` など）を書くと、NVD がその版に影響ありと書いたものは、届きます。

## kernel の部品

Linux の kernel は、1つのパッケージに、数千個の部品（モジュール）が入っています。kernel の脆弱性の多くは、どれか1つの部品のもので、その部品がサーバーに無いか、動くことが無ければ、そのサーバーには影響しません。

`Servers` に一覧を書くと、**どのサーバーでも動くことの無い部品だけの脆弱性は、1件ずつは届かなくなります。** 定期報告に、件数だけが載ります。次のものは、今までどおり届きます。

- 悪用が確認されたもの（CISA KEV）
- 一覧を取ったときに動いていた部品と、kernel の本体のもの
- 動いていなくても、一般の利用者が使おうとするだけで動き出す部品（通信の方式、ファイルシステムなど）のもの
- どの部品のものか、決められないもの

**動いていない部品は、機器をつなぐか、管理者が新しい機能を使い始めると、動き出します。** 一覧を取り直すまでは、その部品の脆弱性が届かないので、そのときは、すぐに取り直します。取り直すと、それまでに出ていたものも、まとめて届きます。夜間のバックアップのときだけ使う部品のような、一覧を取るときに動いていないものも、同じです。使っている間に取ると、載ります。

定期報告に「部品の表に無い部品が動く」と出たときは、このシステムが持っている、部品とソースのファイルの対応の表（`src\KernelParts.txt`）が、古くなっています。そのままでも、見逃しにはなりません（サーバーに無い部品の分も、届くようになるだけです）。表は、開発用の PC で、`powershell.exe -NoProfile -File tests\Test-RealKernel.ps1 -Online -Write src\KernelParts.txt` を動かすと、作り直せます。

## うまくいかないとき

| 起きたこと | すること |
|---|---|
| 「止めました: 貼り付けた文字が、欠けたか、変わっています」と出た | 何も調べていません。もう一度、全部を貼り付けます。何度も出るときは、端末のソフトを変えるか、下の命令を、書き換えずに写したかを確かめます |
| 画面が `>` のままか、何も出ないまま進まない | 最初の行か、最後の行（`CRITICAL_WATCH_END`）が貼り付いていません。何も調べていません。Ctrl+C を押して、貼り付け直します |
| パスワードを打つ前に「Sorry, try again.」と出て、もう一度聞かれた | 改行が1つ余分に届き（Enter を押したか、端末のソフトが送りました）、空のパスワードとして読まれました。もう一度聞かれたところで、打ちます。命令は、正しく動きます |
| 「止めました: root で動いていません」「…コマンドが無いので」と出た | 何も調べていません。`sudo` を使える利用者で動かします。無いコマンドは、サーバーの担当者に確かめます |
| 途中で画面が閉じた | ファイルに終わりの印が付かないので、使われません。もう一度動かします |
| 定期報告や知らせに「サーバーの一覧の問題」が出た | 結果のファイルが、欠けているか、前の形です。取り直します |

## この命令がすること

- **読むだけです。** 設定もパッケージも変えません。通信もしません。書くのは、今のフォルダーの `<サーバーの名前>.txt` だけです（`bash` が、貼り付けた文字を受け渡すために、仮のファイルを自分で作り、すぐに消すことがあります）。
- **ほかの処理を優先します。** CPU は、いちばん低い優先度（`nice`）で動きます。`ionice` があるサーバーでは、ディスクも、ほかの処理が使っていないときだけ使います。ただし、ディスクの設定によっては効きません。
- はじめの5行は、貼り付けた文字が、1つも欠けず、変わっていないことを、照合値（`cksum`）で確かめます。違えば、何も調べずに止まります。最後の行が届くまで、何も動きません。
- 1つ目に、入っている RPM の一覧を書きます。版、元のパッケージ、入れた時刻です。
- 2つ目に、OS の配布元のほかから入れたものを書きます。設定の `Software` に書く名前と版、`MySQL` の `Connectors` に書く接続部品の名前と版を、人が選ぶためです。種類は、下の表です。
- 同じ所で、コンテナーのイメージと Flatpak が、どこかにあるかも調べます。**どのサーバーにも無ければ、その分の脆弱性は、届かなくなります。** `unread` の行が1つでもあるサーバーは、「無い」と言い切れないので、今までどおり届きます。
- 3つ目に、動いている kernel の部品を書きます。組み込みの機能（`option`）と、部品（`part`）の名前、動いているか、いっしょに要る部品、何を使おうとしたときに動き出すかです。上の「kernel の部品」のためです。
- 4つ目に、終わりの印を書きます。サーバーが起動した時刻と、動いている kernel の版は、更新の後に再起動したかを確かめるためです。行の数は、持ち出す途中で欠けたことを、PC で見つけるためです。
- 起動の引数と環境変数は、パスワードが混じることがあるので、書きません。

| 種類 | 中身 |
|---|---|
| `rpm-other` | OS に付いているものでない RPM。RHEL 8 に入れた AWS の RPM（`amazon-ssm-agent` など）、Red Hat の別の製品の RPM（JBoss Web Server の Tomcat など）、Amazon Linux 2023 の補助の置き場（SPAL）の RPM も出る。どれも、このシステムが読む、OS の勧告には載らない |
| `running`、`service` | RPM のものでない、動いているプログラムとサービス |
| `path` | `/opt`、`/usr/local`、`/srv`、`/var/www` の中身。WordPress のような、Web の公開フォルダーに置いたものも出る |
| `java`、`python`、`npm` | Java、Python、npm の部品。ほかの部品の中にあるもの、WAR、EAR、1つにまとめた JAR、Jenkins のプラグイン、zip の中のものも出る。場所の `!/` の後が、書庫の中の場所。npm を使うプログラムがあると、数百行から数千行になることがある |
| `connector` | MySQL の接続部品。名前と版は、設定の `Connectors` に、そのまま書ける。版が空なら、読み取れなかったので、場所のファイルを人が確かめる |
| `container` | コンテナーのイメージの名前（root のもの）。中身は見ない |
| `container-store` | コンテナーのイメージの置き場所。どの利用者のものでも、1つでもあれば出る |
| `flatpak` | Flatpak で入れたもの。どの利用者のものでも出る |
| `unread` | 調べられなかった所。読めないフォルダー、ネットワークの先のフォルダー、イメージの一覧を読めなかった `docker` か `podman` |
| `part-unread` | 開けなかった書庫。壊れているもの、暗号化されているもの、広げると 256 MB を超えるもの。サーバーに Python が無いときも出る |

`# kernel` の後に `unread` の行があれば、動いている kernel の部品の一覧を読めていません。古い kernel のパッケージを消した後に、再起動していないときに起きます。再起動して、取り直します。取り直すまでは、kernel の脆弱性が、部品で除かれずに、すべて届きます。

次のものは、この命令では見つけられません。使っているかを、サーバーの担当者に確かめます。

- 上の `path` の場所のほかに置いた、動いていないプログラム（Java、Python、npm の部品は、どこにあっても出る）
- Ruby（gem）、PHP（Composer）、Go、Rust の部品
- C や C++ のプログラムに、作るときに組み込んだ接続部品（静的リンク）
- 1つの実行ファイルにまとめたプログラム（PyInstaller、.NET の単一ファイル）の中の部品
- コンテナーのイメージの中の部品
- `tar.gz` などの、zip でない書庫の中の部品
- このサーバーではなく、ほかの所（AWS Lambda、別の PC など）から MySQL につなぐプログラムの部品

## 貼り付ける命令

```bash
$([ "$(id -u)" = 0 ] || echo sudo) bash -c '
text="$(tr -d "\r" | LC_ALL=C grep -av "^ *\(#.*\)\?$")"
[ "$(printf "%s\n" "$text" | cksum)" = "397478751 10605" ] || {
  echo "止めました: 貼り付けた文字が、欠けたか、変わっています。何も調べていません。もう一度、全部を貼り付けてください"; exit 2; }
nice -n 19 $(command -v ionice >/dev/null && echo ionice -c3 -t) bash -c "$text" < /dev/null' <<'CRITICAL_WATCH_END'
export LC_ALL=C
[ "$(id -u)" = 0 ] || { echo "止めました: root で動いていません。見えないものが出るためです" >&2; exit 2; }
for tool in rpm find awk sed grep readlink; do
  command -v "$tool" >/dev/null 2>&1 || { echo "止めました: $tool コマンドが無いので、抜けのある一覧になります" >&2; exit 2; }
done
boot="$(awk '$1 == "btime" { print $2 }' /proc/stat)"
out="$(uname -n).txt"
stop() { echo "止めました: $1。$out は使えません" >&2; exit 2; }

# 1. RPM の一覧。結果のファイルは、始めの印から書き始める
echo '# critical-watch 5' > "$out" || stop "今のフォルダーに書けません"
rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\t%{INSTALLTIME}\t%{SUMMARY}\n' >> "$out" ||
  stop "RPM の一覧を作れません"
echo "# software" >> "$out"

# 2. OS の配布元のほかから入れたもの。欄: 種類、名前、版、場所か提供元
# OS の配布元の RPM。中の部品も、OS の配布元が直すので、調べない。提供元の名前の全体で決める。RHEL に入れた AWS の RPM と、
# Amazon Linux の補助の置き場 (SPAL) の RPM は、OS の配布元が脆弱性を知らせないので、含めない。Red Hat の別の製品 (JBoss など) の
# RPM も同じ。版の el8 の後に、字が続くので分かる (el8jws など)
vendor='^Red Hat, Inc[.]$'
! grep -q '^ID="*amzn' /etc/os-release || vendor='^Amazon( Linux|[.]com| Web Services, Inc)?$'
# 調べない場所: 仮の置き場、コンテナーの中身。ネットワークの先のフォルダーも調べず、unread に書く
# コンテナーのイメージがある印 (podman、docker、containerd)。どの利用者のものでも、動いていなくても残る
images=(-type f '(' -path '*-images/images.json' -size +2c -o -path '*/imagedb/content/sha256/*' -o
  -path '*/io.containerd.content.v1.content/blobs/sha256/*' ')' -printf 'image\t%p\n')
walk() {
  find /var/lib/docker /var/lib/containers /var/lib/containerd /tmp /var/tmp \
    '(' -name diff -o -name merged -o -name snapshots ')' -prune -o "${images[@]}" 2>&1
  find / -regextype posix-extended \
    -regex '/(proc|sys|dev|run|tmp|var/tmp|var/lib/(docker|containers|containerd))' -prune -o \
    '(' -fstype nfs -o -fstype nfs4 -o -fstype cifs -o -fstype autofs ')' -printf 'net\t%p\n' -prune -o \
    "${images[@]}" -o -type l -regex '.*/(app|runtime)/[^/]+/[^/]+/[^/]+/active' -printf 'flatpak\t%p\n' -o \
    -type d -name node_modules -printf 'npm\t%p\n' -o \
    -type f -iregex '.*\.(jar|war|ear|rar|sar|hpi|jpi)' -printf 'java\t%p\n' -o \
    -type f -regex '.*\.dist-info/METADATA|.*\.egg-info(/PKG-INFO)?|.*/EGG-INFO/PKG-INFO' -printf 'python\t%p\n' -o \
    -type f '(' -iregex '.*\.(zip|whl|egg|pyz|nupkg)' -o -regex '.*/(com/mysql/(cj/(core/)?Constants|jdbc/DatabaseMetaData)\.class|mysql/connector/version\.py|@mysql/xdevapi/package\.json|libmyodbc[0-9][^S/]*\.so|libmysqlcppconn[^/]*|MySql\.Data\.dll)' ')' -printf 'part\t%p\n' 2>&1
  code=$?
  [ "$code" -le 1 ] || printf 'find: 終了コード %s\n' "$code"
}
owned() { rpm -qf --quiet "$1" >/dev/null 2>&1; }
os_owned() { rpm -qf --qf '%{RELEASE}\t%{VENDOR}\n' "$1" 2>/dev/null | grep -v '[.]el8[a-z]' | cut -f 2 | grep -qE "$vendor"; }
npm_parts() {
  # 1つの node_modules の部品。部品の中にも node_modules があり、walk は、それも1つずつ渡す
  for file in "$1"/*/package.json "$1"/@*/*/package.json; do
    [ -f "$file" ] && ! os_owned "$file" || continue
    # ほかの node_modules の部品へのリンク (pnpm など) は、実体の場所で出す
    [ ! -L "${file%/*}" ] || [[ "$(readlink -f "$file")" != */node_modules/* ]] || continue
    # 名前は、置き場所の名前が package.json の name のどれかと同じなら、それ。作者などの name と
    # 紛れないため。どれとも違えば (別名で入れたもの)、はじめの name
    name="${file#"$1"/}"; name="${name%/package.json}"
    names="$(grep -o '"name"[[:space:]]*:[[:space:]]*"[^"]*"' "$file" | sed 's/.*"\([^"]*\)"$/\1/')"
    printf '%s\n' "$names" | grep -qxF -- "$name" || [ -z "$names" ] || name="${names%%$'\n'*}"
    version="$(grep -o '"version"[[:space:]]*:[[:space:]]*"[^"]*"' "$file" | head -1 | sed 's/.*"\([^"]*\)"$/\1/')"
    printf 'npm\t%s\t%s\t%s\n' "$name" "$version" "$file"
  done
}
inside() {
  # jar、war、zip などの書庫の中の部品 (java、python、npm) と、MySQL の接続部品 (connector)。入力は、ファイルの場所。書庫は、広げずに読む
  python="$(command -v /usr/libexec/platform-python python3 | head -n 1)"
  [ -n "$python" ] && "$python" -I -c '
import io, json, os, re, sys, zipfile
java = re.compile(r"\.(jar|war|ear|rar|sar|hpi|jpi)$", re.I)
book = re.compile(r"\.(jar|war|ear|rar|sar|hpi|jpi|zip|whl|egg|pyz|nupkg)$", re.I)
info = re.compile(r"\.dist-info/METADATA$|\.egg-info(/PKG-INFO)?$|(^|/)EGG-INFO/PKG-INFO$")
maven = re.compile(r"(^|/)META-INF/maven/[^/]+/([^/]+)/pom\.properties$")
node = re.compile(r"(^|/)node_modules/((@[^/]+/)?[^/@.][^/]*)/package\.json$")
# 接続部品のファイルの名前、設定に書く名前、版の書き方 (C++ は、ファイルの名前にある)
tools = [(re.compile("(^|/)(" + a + ")$"), "Connector/" + b, re.compile(c, re.S)) for a, b, c in [
  (r"com/mysql/(cj/(core/)?Constants|jdbc/DatabaseMetaData)\.class", "J", rb"mysql-connector-j(?:ava)?-([0-9.]+)"),
  (r"mysql/connector/version\.py", "Python", rb"VERSION = \(([0-9, ]+)"),
  (r"@mysql/xdevapi/package\.json", "Node.js", rb"\"version\": *\"([0-9.]+)"),
  (r"libmyodbc[0-9][^S/]*\.so", "ODBC", rb"[^0-9]0?([0-9]{2}\.[0-9]{2}\.[0-9]{4})[^0-9]"),
  (r"libmysqlcppconn[^/]*", "C++", rb"^[^\n]*\.so\.[0-9]+\.([0-9]+\.[0-9]+\.[0-9]+)\n"),
  (r"MySql\.Data\.dll", "NET", rb"P.r.o.d.u.c.t.V.e.r.s.i.o.n.(?:\0\0)+((?:[0-9.]\0)+)")]]
def show(*cells):
  line = "\t".join(re.sub(r"[\t\r\n]", " ", cell) for cell in cells) + "\n"
  sys.stdout.buffer.write(line.encode("utf-8", "surrogateescape"))
def tool(name, data):
  for shape, title, version in tools:
    if shape.search(name):
      hit = version.search(name.encode("utf-8", "surrogateescape") + b"\n" + data)
      return title, ".".join(str(int(n)) for n in re.findall(rb"[0-9]+", hit.group(1).replace(b"\0", b""))) if hit else ""
def look(path, source, room, depth):
  found = {}
  with zipfile.ZipFile(source) as box:
    for item in box.infolist():
      name = item.filename
      place = path + "!/" + name
      own = maven.search(name)
      if java.search(name): show("java", os.path.basename(name), "", place)
      npm = node.search(name)
      if not (own or npm or book.search(name) or info.search(name) or any(shape.search(name) for shape, _, _ in tools)): continue
      try:
        # 広げた中身を、メモリーに合わせて 256 MB までに収める。書庫の重なりは、8つまで
        if item.file_size > room or depth > 8: raise ValueError
        data = box.read(item)
        if npm:
          # 名前が書いてなければ、置き場所の名前
          written = json.loads(data.decode("utf-8-sig"))
          show("npm", str(written.get("name") or npm.group(2)), str(written.get("version") or ""), place)
        if book.search(name): look(place, io.BytesIO(data), room - len(data), depth + 1)
        elif own:
          # 1つにまとめた jar の、元の部品。書庫の名前が、その部品の名前と版なら、もう出ている
          version = re.search(rb"(?m)^version=(\S+)", data)
          version = version.group(1).decode("ascii", "replace") if version else ""
          if not re.fullmatch(re.escape(own.group(2) + "-" + version) + r"(-.*)?\.\w+", os.path.basename(path)): show("java", own.group(2), version, path)
        elif info.search(name):
          cells = [re.search("(?m)^" + key + ": *(.*?)\r?$", data.decode("utf-8", "replace")) for key in ("Name", "Version")]
          show("python", *[cell.group(1) if cell else "" for cell in cells], place)
        else:
          row = tool(name, data)
          if row: found[row[0]] = found.get(row[0]) or row[1]
      except Exception: show("part-unread", "", "", place)
  for title in found: show("connector", title, found[title], path)
done = set()
for line in sys.stdin.buffer:
  path = line.rstrip(b"\n").decode("utf-8", "surrogateescape")
  try:
    with open(path.encode("utf-8", "surrogateescape"), "rb") as file:
      if book.search(path): look(path, file, 268435456, 1)
      else:
        row = tool(path, file.read())
        # 1つの接続部品の、いくつものファイルは、1行にする
        if row and (row, os.path.dirname(path)) not in done: show("connector", row[0], row[1], path)
        done.add((row, os.path.dirname(path)))
  except FileNotFoundError: pass
  except Exception: show("part-unread", "", "", path)
' || printf 'part-unread\t書庫の中を、最後まで調べられない (Python が無いか、途中で止まった)\t\t\n'
}
{
  # OS の配布元でない RPM
  rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n' |
    awk -F'\t' -v vendor="$vendor" '$1 != "gpg-pubkey" && ($3 !~ vendor || $2 ~ /[.]el8[a-z]/) { print "rpm-other\t" $0 }'
  # 動いているプログラムのうち、RPM のものでないもの (引数は出さない)
  for link in /proc/[0-9]*/exe; do readlink "$link"; done 2>/dev/null | sed 's/ (deleted)$//' | sort -u |
    while IFS= read -r file; do [ -e "$file" ] && ! owned "$file" && printf 'running\t%s\t\t%s\n' "${file##*/}" "$file"; done
  # RPM のものでないサービス
  for unit in /etc/systemd/system/*.service /usr/lib/systemd/system/*.service; do
    [ -f "$unit" ] && [ ! -L "$unit" ] && ! owned "$unit" && printf 'service\t%s\t\t%s\n' "${unit##*/}" "$unit"
  done
  # 手で入れることの多い場所
  for path in /opt/* /usr/local/* /usr/local/bin/* /usr/local/sbin/* /usr/local/lib/* /srv/* /var/www/* /var/www/html/*; do
    [ -e "$path" ] && ! owned "$path" && printf 'path\t%s\t\t%s\n' "${path##*/}" "$path"
  done
  # コンテナーと Flatpak を使っているか、Java、Python、npm の部品、調べられなかった場所
  walk | { store= parts=
  while IFS=$'\t' read -r kind file; do
    case "$kind" in
      net) printf 'unread\tネットワークの先のフォルダー\t\t%s\n' "$file" ;;
      # Log4j など。版は、ファイル名から人が読む
      java) os_owned "$file" || { printf 'java\t%s\t\t%s\n' "${file##*/}" "$file"; parts+="$file"$'\n'; } ;;
      part) os_owned "$file" || parts+="$file"$'\n' ;;
      python) os_owned "$file" || awk -v f="$file" '/^Name: /&&!n{n=$2} /^Version: /&&!v{v=$2} /^$/{exit} END{print "python\t" n "\t" v "\t" f}' "$file" ;;
      # イメージの印は、1つ見つかれば足りる
      image) [ -n "$store" ] || printf 'container-store\t\t\t%s\n' "$file"; store=1 ;;
      flatpak) name="${file%/*/*/active}"; printf 'flatpak\t%s\t\t%s\n' "${name##*/}" "$file" ;;
      npm) npm_parts "$file" ;;
      # 調べている間に消えたファイルは、数えない
      *"No such file or directory") ;;
      *) printf 'unread\t%s\t\t\n' "$kind" ;;
    esac
  done
  printf '%s' "$parts" | inside; }
  # コンテナーのイメージ
  for tool in docker podman; do
    # イメージがどこにも無ければ、聞かない (podman は、聞くだけで置き場所を作る)
    grep -q '^container-store' "$out" || break
    command -v "$tool" >/dev/null 2>&1 || continue
    "$tool" images --format "container\t{{.Repository}}\t{{.Tag}}\t$tool" 2>/dev/null ||
      printf 'unread\t%s のイメージの一覧\t\t\n' "$tool"
  done
} >> "$out" || stop "結果を書けません"
# 3. kernel の部品。動いている kernel のものだけ。欄: option、組み込みの機能の名前。part、部品の名前、置き場所、動いていれば on、
# いっしょに要る部品、使おうとしたときに呼ばれる名前
echo "# kernel" >> "$out"
kernel="/lib/modules/$(uname -r)"
{ awk '
  function n(x) { sub(/.*\//, "", x); sub(/[.]ko.*/, "", x); gsub(/-/, "_", x); return x }
  FILENAME ~ /config$/ { if (/^CONFIG_[A-Za-z0-9_]+=y$/) print "option\t" substr($0, 8, length($0) - 9); next }
  FILENAME ~ /[.]dep$/ { sub(/:$/, "", $1); m = n($1); at[m] = $1; sub(/\/.*/, "", at[m]); for (i = 2; i <= NF; i++) need[m] = need[m] " " n($i); next }
  FILENAME ~ /softdep$/ { if ($1 == "softdep") for (i = 3; i <= NF; i++) if ($i !~ /:$/) need[n($2)] = need[n($2)] " " n($i); next }
  FILENAME ~ /alias$/ { if ($1 == "alias" && ($2 !~ /:/ || $2 ~ /^devname:/) && !(($3, $2) in seen)) { seen[$3, $2] = 1; ask[n($3)] = ask[n($3)] " " $2 } next }
  { on[n($1)] = "on"; at[n($1)] = at[n($1)] }
  END { for (m in at) print "part\t" m "\t" at[m] "\t" on[m] "\t" substr(need[m], 2) "\t" substr(ask[m], 2) }
' "$kernel/config" "$kernel/modules.dep" "$kernel/modules.softdep" "$kernel/modules.alias" /proc/modules 2>/dev/null |
  sort; [ "${PIPESTATUS[0]}" = 0 ] || printf 'unread\t%s の中の、kernel の部品の一覧\n' "$kernel"; } >> "$out" || stop "結果を書けません"
# 4. 終わりの印。起動した時刻と、動いている kernel の版 (更新の後に再起動したかを確かめるため) と、ここまでの行の数
lines="$(wc -l < "$out")"
echo "# end $(date -u +%Y-%m-%dT%H:%M:%SZ) boot=$boot kernel=$(uname -r) lines=$lines" >> "$out" || stop "結果を書けません"
echo "できたファイル: $PWD/$out ($lines 行)"
unread="$(grep -c '^\(part-\)\?unread' "$out")"
[ "$unread" = 0 ] || { echo "調べられなかった所が $unread か所あります。$out の unread と part-unread の行を見てください"; exit 2; }
CRITICAL_WATCH_END
```
