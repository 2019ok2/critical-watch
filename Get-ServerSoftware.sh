#!/bin/bash
# サーバーに入っているソフトを調べる (RHEL 8 / Amazon Linux 2023 共通)
# 使い方: sudo bash Get-ServerSoftware.sh
# 読むだけ。設定もパッケージも変えない。書くのは、今のフォルダーの結果ファイル2つだけ。
# 調べられなかった所は、結果に unread の行で書き、終了コード 2 で終わる。すべて調べられたら 0。
# パスワードが混じることがあるので、プロセスの引数と環境変数は書き出さない。
export LC_ALL=C
[ "$(id -u)" = 0 ] || { echo "止めました: root で動かしてください (sudo bash Get-ServerSoftware.sh)。見えないものが出るためです" >&2; exit 2; }
for tool in rpm find awk sed grep readlink; do
  command -v "$tool" >/dev/null 2>&1 || { echo "止めました: $tool コマンドが無いので、抜けのある一覧になります" >&2; exit 2; }
done
host="$(uname -n)"
rpms="$host.txt"
other="$host.software.tsv"

# 1. RPM の一覧 (README 4章と同じ形)
rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\t%{SUMMARY}\n' > "$rpms" || { echo "止めました: RPM の一覧を作れません (rpm の失敗か、今のフォルダーに書けない)" >&2; exit 2; }
echo "# end $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$rpms"

# 2. OS の配布元のほかから入れたもの。欄: 種類、名前、版、場所か提供元
# 調べない場所: 仮の置き場、コンテナーの中身。ネットワークの先のフォルダーも調べず、unread に書く
walk() {
  find / -regextype posix-extended \
    -regex '/(proc|sys|dev|run|tmp|var/tmp|var/lib/(docker|containers|containerd))' -prune -o \
    '(' -fstype nfs -o -fstype nfs4 -o -fstype cifs ')' -printf 'net\t%p\n' -prune -o \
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
  # Java、Python、npm の部品と、調べられなかった場所。ディスクをたどるのは1回だけ
  walk | while IFS=$'\t' read -r kind file; do
    case "$kind" in
      net) printf 'unread\tネットワークの先のフォルダー\t\t%s\n' "$file" ;;
      # Log4j など。版は、ファイル名から人が読む
      java) owned "$file" || printf 'java\t%s\t\t%s\n' "${file##*/}" "$file" ;;
      python) owned "$file" || awk -v f="$file" '/^Name: /&&!n{n=$2} /^Version: /&&!v{v=$2} /^$/{exit} END{print "python\t" n "\t" v "\t" f}' "$file" ;;
      npm) npm_parts "$file" ;;
      # 調べている間に消えたファイルは、数えない
      *"No such file or directory") ;;
      *) printf 'unread\t%s\t\t\n' "$kind" ;;
    esac
  done
  # コンテナーのイメージ
  for tool in docker podman; do
    command -v "$tool" >/dev/null 2>&1 || continue
    "$tool" images --format "container\t{{.Repository}}\t{{.Tag}}\t$tool" 2>/dev/null ||
      printf 'unread\t%s のイメージの一覧\t\t\n' "$tool"
  done
  echo "# end $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$other"
echo "できたファイル: $rpms ($(grep -vc '^#' "$rpms") 件)、$other ($(grep -vc '^#' "$other") 件)"
unread="$(grep -c '^unread' "$other")"
[ "$unread" = 0 ] || { echo "調べられなかった所が $unread か所あります。$other の unread の行を見てください" >&2; exit 2; }
