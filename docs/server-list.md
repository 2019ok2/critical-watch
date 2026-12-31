# サーバーの一覧を取る手順

サーバーに入っているものを、サーバーで人が1回だけ命令を動かして調べ、結果のファイルを1つ、Windows に持ち出す手順です。Critical Watch は、サーバーでは動きません。サーバーには、スクリプトもソフトも置きません。

RHEL 8 と Amazon Linux 2023 で、同じ命令を使います。**すべてのサーバーで、1台に1回ずつ、混んでいない時間に行います。** ディスク全体のファイルの名前をたどるためです。 2か月に1回と、パッケージを更新したとき、加えたとき、サーバーを増やしたときに、取り直します。

## 手順

1. 更新の後なら、**先にサーバーを再起動します。** 再起動していないと、古いものが動いているおそれがあるので、更新したものも「再起動が要る」と届きます。
2. サーバーに、`sudo` を使える利用者でサインインし、結果を置くフォルダー（ふつうは、ホームフォルダー）に移ります。
3. 下の「貼り付ける命令」の全部を写し、サーバーの画面に貼り付けて、Enter を押します。
4. `sudo` がパスワードを聞いたら、打ちます。貼り付けた文字が、パスワードの欄に入ることはありません。
5. 終わるまで待つと、「できたファイル: …/<サーバーの名前>.txt」と出ます。「調べられなかった所が…」と出ても、ファイルは使えます。ファイルの `unread` の行にある所だけを、人が別に確かめます。かかる時間は、ファイルの数で変わります。公開コンテナーでは1秒ほどでしたが、本番のサーバーはファイルが多いので、もっと長くかかる見込みです。途中で止めたいときは、Ctrl+C を押します。止めた回のファイルは使われません。
6. そのファイルを、この PC の `output\サーバーの一覧\` に、名前を変えずに置きます。改行や文字コードの印（BOM）が変わっても、読めます。取り直したときは、同じ名前のファイルを置き換えます。
7. すべてのサーバーの分がそろったら、`config\settings.json` の、その製品の `Servers` に、ファイルの名前から `.txt` を除いたものを、すべて書きます。
8. サーバーに残った結果のファイルは、消してかまいません。

## うまくいかないとき

| 起きたこと | すること |
|---|---|
| 「止めました: 貼り付けた文字が、欠けたか、変わっています」と出た | 何も調べていません。もう一度、全部を貼り付けます。何度も出るときは、端末のソフトを変えるか、下の命令を、書き換えずに写したかを確かめます |
| 画面が `>` のままか、何も出ないまま進まない | 最初の行か、最後の行（`CRITICAL_WATCH_END`）が貼り付いていません。何も調べていません。Ctrl+C を押して、貼り付け直します |
| 「止めました: root で動いていません」「…コマンドが無いので」と出た | 何も調べていません。`sudo` を使える利用者で動かします。無いコマンドは、サーバーの担当者に確かめます |
| 途中で画面が閉じた | ファイルに終わりの印が付かないので、使われません。もう一度動かします |
| 定期報告や知らせに「サーバーの一覧の問題」が出た | 結果のファイルが、欠けているか、前の形です。取り直します |

## この命令がすること

- **読むだけです。** 設定もパッケージも変えません。通信もしません。書くのは、今のフォルダーの `<サーバーの名前>.txt` だけです（`bash` が、貼り付けた文字を受け渡すために、仮のファイルを自分で作り、すぐに消すことがあります）。
- **ほかの処理を優先します。** CPU は、いちばん低い優先度（`nice`）で動きます。`ionice` があるサーバーでは、ディスクも、ほかの処理が使っていないときだけ使います。ただし、ディスクの設定によっては効きません。
- はじめの5行は、貼り付けた文字が、1つも欠けず、変わっていないことを、照合値（`cksum`）で確かめます。違えば、何も調べずに止まります。最後の行が届くまで、何も動きません。
- 1つ目に、入っている RPM の一覧を書きます。版、元のパッケージ、入れた時刻です。
- 2つ目に、OS の配布元のほかから入れたものを書きます。設定の `Software` に書く名前を、人が選ぶためです。種類は、下の表です。
- 同じ所で、コンテナーのイメージと Flatpak が、どこかにあるかも調べます。**どのサーバーにも無ければ、その分の脆弱性は、届かなくなります。** `unread` の行が1つでもあるサーバーは、「無い」と言い切れないので、今までどおり届きます。
- 3つ目に、終わりの印を書きます。サーバーが起動した時刻と、動いている kernel の版は、更新の後に再起動したかを確かめるためです。行の数は、持ち出す途中で欠けたことを、PC で見つけるためです。
- 起動の引数と環境変数は、パスワードが混じることがあるので、書きません。

| 種類 | 中身 |
|---|---|
| `rpm-other` | OS の配布元でない RPM |
| `running`、`service` | RPM のものでない、動いているプログラムとサービス |
| `path` | `/opt`、`/usr/local`、`/srv` の中身 |
| `java`、`python`、`npm` | Java、Python、npm の部品。ソフトの中に入っている部品も、すべて出る。数百行になることがある |
| `container` | コンテナーのイメージの名前（root のもの）。中身は見ない |
| `container-store` | コンテナーのイメージの置き場所。どの利用者のものでも、1つでもあれば出る |
| `flatpak` | Flatpak で入れたもの。どの利用者のものでも出る |
| `unread` | 調べられなかった所。読めないフォルダー、ネットワークの先のフォルダー、イメージの一覧を読めなかった `docker` か `podman` |

## 貼り付ける命令

```bash
$([ "$(id -u)" = 0 ] || echo sudo) bash -c '
text="$(tr -d "\r" | LC_ALL=C grep -av "^ *\(#.*\)\?$")"
[ "$(printf "%s\n" "$text" | cksum)" = "2652531050 4711" ] || {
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
echo '# critical-watch 2' > "$out" || stop "今のフォルダーに書けません"
rpm -qa --qf '%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\t%{INSTALLTIME}\t%{SUMMARY}\n' >> "$out" ||
  stop "RPM の一覧を作れません"
echo "# software" >> "$out"

# 2. OS の配布元のほかから入れたもの。欄: 種類、名前、版、場所か提供元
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
    -type d -name node_modules ! -path '*/node_modules/*' -printf 'npm\t%p\n' -o \
    -type f '(' -name '*.jar' -o -name '*.war' -o -name '*.ear' ')' -printf 'java\t%p\n' -o \
    -type f -path '*.dist-info/METADATA' -printf 'python\t%p\n' 2>&1
  code=$?
  [ "$code" -le 1 ] || printf 'find: 終了コード %s\n' "$code"
}
owned() { rpm -qf --quiet "$1" >/dev/null 2>&1; }
npm_parts() {
  # 1つの node_modules の、いちばん上の部品
  for file in "$1"/*/package.json "$1"/@*/*/package.json; do
    [ -f "$file" ] && ! owned "$file" || continue
    # 名前は、置き場所の名前が package.json の name のどれかと同じなら、それ。作者などの name と
    # 紛れないため。どれとも違えば (別名で入れたもの)、はじめの name
    name="${file#"$1"/}"; name="${name%/package.json}"
    names="$(grep -o '"name"[[:space:]]*:[[:space:]]*"[^"]*"' "$file" | sed 's/.*"\([^"]*\)"$/\1/')"
    printf '%s\n' "$names" | grep -qxF -- "$name" || [ -z "$names" ] || name="${names%%$'\n'*}"
    version="$(grep -o '"version"[[:space:]]*:[[:space:]]*"[^"]*"' "$file" | head -1 | sed 's/.*"\([^"]*\)"$/\1/')"
    printf 'npm\t%s\t%s\t%s\n' "$name" "$version" "$file"
  done
}
{
  # OS の配布元でない RPM
  rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n' |
    awk -F'\t' '$1 != "gpg-pubkey" && $3 !~ /^(Red Hat, Inc\.|Amazon Linux|Amazon\.com)/ { print "rpm-other\t" $0 }'
  # 動いているプログラムのうち、RPM のものでないもの (引数は出さない)
  for link in /proc/[0-9]*/exe; do readlink "$link"; done 2>/dev/null | sed 's/ (deleted)$//' | sort -u |
    while IFS= read -r file; do [ -e "$file" ] && ! owned "$file" && printf 'running\t%s\t\t%s\n' "${file##*/}" "$file"; done
  # RPM のものでないサービス
  for unit in /etc/systemd/system/*.service /usr/lib/systemd/system/*.service; do
    [ -f "$unit" ] && [ ! -L "$unit" ] && ! owned "$unit" && printf 'service\t%s\t\t%s\n' "${unit##*/}" "$unit"
  done
  # 手で入れることの多い場所
  for path in /opt/* /usr/local/* /usr/local/bin/* /usr/local/sbin/* /usr/local/lib/* /srv/*; do
    [ -e "$path" ] && ! owned "$path" && printf 'path\t%s\t\t%s\n' "${path##*/}" "$path"
  done
  # コンテナーと Flatpak を使っているか、Java、Python、npm の部品、調べられなかった場所
  store=
  walk | while IFS=$'\t' read -r kind file; do
    case "$kind" in
      net) printf 'unread\tネットワークの先のフォルダー\t\t%s\n' "$file" ;;
      # Log4j など。版は、ファイル名から人が読む
      java) owned "$file" || printf 'java\t%s\t\t%s\n' "${file##*/}" "$file" ;;
      python) owned "$file" || awk -v f="$file" '/^Name: /&&!n{n=$2} /^Version: /&&!v{v=$2} /^$/{exit} END{print "python\t" n "\t" v "\t" f}' "$file" ;;
      # イメージの印は、1つ見つかれば足りる
      image) [ -n "$store" ] || printf 'container-store\t\t\t%s\n' "$file"; store=1 ;;
      flatpak) name="${file%/*/*/active}"; printf 'flatpak\t%s\t\t%s\n' "${name##*/}" "$file" ;;
      npm) npm_parts "$file" ;;
      # 調べている間に消えたファイルは、数えない
      *"No such file or directory") ;;
      *) printf 'unread\t%s\t\t\n' "$kind" ;;
    esac
  done
  # コンテナーのイメージ
  for tool in docker podman; do
    # イメージがどこにも無ければ、聞かない (podman は、聞くだけで置き場所を作る)
    grep -q '^container-store' "$out" || break
    command -v "$tool" >/dev/null 2>&1 || continue
    "$tool" images --format "container\t{{.Repository}}\t{{.Tag}}\t$tool" 2>/dev/null ||
      printf 'unread\t%s のイメージの一覧\t\t\n' "$tool"
  done
} >> "$out" || stop "結果を書けません"
# 3. 終わりの印。起動した時刻と、動いている kernel の版 (更新の後に再起動したかを確かめるため) と、ここまでの行の数
lines="$(wc -l < "$out")"
echo "# end $(date -u +%Y-%m-%dT%H:%M:%SZ) boot=$boot kernel=$(uname -r) lines=$lines" >> "$out" || stop "結果を書けません"
echo "できたファイル: $PWD/$out ($lines 行)"
unread="$(grep -c '^unread' "$out")"
[ "$unread" = 0 ] || { echo "調べられなかった所が $unread か所あります。$out の unread の行を見てください"; exit 2; }
CRITICAL_WATCH_END
```
