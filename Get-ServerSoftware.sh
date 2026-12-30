#!/bin/bash
# サーバーに入っているソフトを調べる (RHEL 8 / Amazon Linux 2023 共通)
# 使い方: sudo bash Get-ServerSoftware.sh
# 読むだけ。設定もパッケージも変えない。書くのは、今のフォルダーの結果ファイル2つだけ。
# パスワードが混じることがあるので、プロセスの引数と環境変数は書き出さない。
export LC_ALL=C
for tool in rpm find awk sed readlink; do
  command -v "$tool" >/dev/null 2>&1 || { echo "止めました: $tool コマンドが無いので、抜けのある一覧になります" >&2; exit 2; }
done
host="$(uname -n)"
rpms="$host.txt"
other="$host.software.tsv"
[ "$(id -u)" = 0 ] || echo "注意: root ではないので、見えないものがあります" >&2

# 1. RPM の一覧 (README 4章と同じ形)
rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{MODULARITYLABEL}\t%{SUMMARY}\n' > "$rpms" && echo "# end $(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$rpms"

# 2. OS の配布元のほかから入れたもの。欄: 種類、名前、版、場所か提供元
# 調べない場所: 仮の置き場、コンテナーの中身、ネットワークの先のフォルダー
skip=( '(' -regex '/(proc|sys|dev|run|tmp|var/tmp|var/lib/(docker|containers|containerd))' -o -fstype nfs -o -fstype nfs4 -o -fstype cifs ')' -prune )
owned() { rpm -qf --quiet "$1" >/dev/null 2>&1; }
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
  # Java の部品 (Log4j など)。版は、ファイル名から人が読む
  find / -regextype posix-extended "${skip[@]}" -o -type f \( -name '*.jar' -o -name '*.war' -o -name '*.ear' \) -print 2>/dev/null |
    while IFS= read -r file; do owned "$file" || printf 'java\t%s\t\t%s\n' "${file##*/}" "$file"; done
  # Python の部品のうち、RPM のものでないもの
  find / -regextype posix-extended "${skip[@]}" -o -type f -path '*.dist-info/METADATA' -print 2>/dev/null |
    while IFS= read -r file; do
      owned "$file" || awk -v f="$file" '/^Name: /&&!n{n=$2} /^Version: /&&!v{v=$2} /^$/{exit} END{print "python\t" n "\t" v "\t" f}' "$file"
    done
  # npm の部品 (いちばん上のものだけ)
  find / -regextype posix-extended "${skip[@]}" -o -type d -name node_modules -prune -print 2>/dev/null |
    while IFS= read -r dir; do
      for file in "$dir"/*/package.json "$dir"/@*/*/package.json; do
        [ -f "$file" ] && ! owned "$file" && printf 'npm\t%s\t%s\t%s\n' "$(sed -n 's/^[[:space:],]*"name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$file" | head -1)" "$(sed -n 's/^[[:space:],]*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$file" | head -1)" "$file"
      done
    done
  # コンテナーのイメージ
  for tool in docker podman; do
    command -v "$tool" >/dev/null 2>&1 && "$tool" images --format "container\t{{.Repository}}\t{{.Tag}}\t$tool" 2>/dev/null
  done
  echo "# end $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$other"
echo "できたファイル: $rpms ($(grep -vc '^#' "$rpms") 件)、$other ($(grep -vc '^#' "$other") 件)"
