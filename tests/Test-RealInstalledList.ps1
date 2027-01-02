#Requires -Version 5.1
# サーバーの一覧の取り方と読み方が正しいかを、本物の rpm で確かめるテストです。「サーバーの一覧」は、
# サーバーに入っているものを、人がサーバーで命令を動かして書き出したファイルです。その命令は、
# docs/server-list.md にあります。
#
# 命令がパッケージを1つでも書き落とすと、このシステムは、それを「入っていない」と思い込みます。すると、
# その脆弱性が届かず、だれも気づけません。貼り付けた命令の文字が欠けて、間違った一覧ができたときも、同じです。
#
# 運用中のサーバーは、テストに使えません。そこで、Red Hat と AWS が公開しているコンテナー（OS の小さな動作環境）
# を使います。RHEL 8 の UBI 8 と、Amazon Linux 2023 です。これを、この PC の WSL（Windows の中で Linux を動かす
# 仕組み）の、使い捨てのフォルダーに広げます。その中で、サーバーに貼り付ける命令を、そのまま動かします。
# 確かめるのは、命令と、その結果の読み方だけです。コンテナーの中身を、サーバーに入っているものの
# 代わりにはしません。公開元が書く名前と件数には、実際の取得元から、このシステムの収集で新しく
# 取った記録を使います。
#
# 大事な考え方は、このシステムの答えを、別の方法で得た答えと比べることです。入っているパッケージは dnf
# （パッケージを入れる命令）に、kernel の部品は modprobe（部品を読み込む命令）に聞きます。件数は、
# テストが自分で数えます。同じプログラムで2回数えても、同じ間違いをくり返すだけで、間違いに気づけないためです。
#
# 確かめること
# (1) 入っているパッケージと版が、dnf が数えたものと、すべて同じ。
# (2) 公開元が書く名前を「入っている」「入っていない」「決められない」に分けた答えが、
#     テストが自分で分けたものと、すべて同じ。テストは、dnf が数えた名前と、dnf が示すモジュールから分ける。
#     モジュールは、httpd の 2.4 系のように、系列を選んで入れるパッケージのまとまり。
# (3) 公開元の名前ごとの件数が、テストが判定のプログラムを使わずに数えた値と同じ。「監視の開始」
#     （見張り始めたときの、まとめの知らせ）に出る件数とも同じ。
# (4) 2台分の一覧を合わせると、片方だけに入っているものも「入っている」になり、そのサーバーの名前が出る。
#     1台分だけでも、同じ表ができる。
# (5) httpd を消した後の一覧では、httpd が「入っていない」に移る。
# (6) 使えないファイルが1つでもあると、表を1つも作らない。理由を画面に出し、終了コード 2 で終わる。試すのは、
#     終わりの印が無い、途中で切れている、1行が抜けている、タブが空白に変わっている、どの OS か分からない、
#     の5通り。ファイルが1つも無いときと、調査の記録が無いときも、同じ。
# (7) 命令を、本物の対話の画面（端末）に貼り付けると、結果のファイルが1つできる。行の終わりが Windows の形
#     （CRLF）でも同じ。途中で切れたり、1行が落ちたり、文字が変わったりした貼り付けでは、ファイルができない。
# (8) 結果のファイルを持ち出すときに、行の終わりが CRLF に変わり、文字コードの印（BOM）が付いても、
#     同じ一覧として読める。
# (9) コンテナーと Flatpak（RPM とは別の、アプリの配り方）を使っているかを、正しく見分ける。
#     本物の podman（コンテナーを動かす道具）と flatpak を入れて、3回調べる。使う前は「無い」、root（管理者）
#     でない利用者が使っている間は「ある」、消した後は「無い」になる。
# (10) MySQL の接続部品（アプリケーションが MySQL につなぐための部品）6種類と Log4j を、
#      いろいろな形で置いても見つける。置くのは本物で、形は、RPM、ファイルのまま、名前を変えた jar、WAR、EAR、
#      1つにまとめた jar、Jenkins のプラグイン、Python の zip、npm（Node.js）の部品の中。jar、WAR、EAR は、
#      Java のプログラムをまとめたファイル。接続部品は、設定にそのまま書ける名前と版で、1回ずつ出る。
#      開けない書庫（いくつものファイルを1つにまとめたもの）は、調べられなかったもの（part-unread）として出る。
#      RHEL 8 と Amazon Linux 2023 の両方で確かめる。
# (11) OS の配布元が脆弱性を知らせない RPM だけが、rpm-other という種類で出る。RHEL 8 では、
#      AWS の SSM エージェントと、Red Hat の別の製品の RPM が出る。Amazon Linux 2023 では、補助の置き場（SPAL）
#      の RPM が出る。基本の置き場の SSM エージェントと Corretto（AWS が配る Java）は出ない。どちらの OS でも、
#      MySQL の接続部品の RPM が出る。Web の公開フォルダーに置いた、本物の WordPress も出る。
# (12) 動いている kernel（OS の中心のプログラム）の部品が、kernel のファイルから別に数えたものと同じ。
#      コンテナーの中で動いているのは、WSL の kernel。これは、ファイルと部品の対応の表に無い kernel なので、
#      脆弱性を部品では絞らないことも確かめる。
# (13) RHEL 8 系と Amazon Linux 2023 の、本物の kernel のパッケージを入れ、それが動いているものとして一覧を
#      取る。一覧の部品が、パッケージに入っている部品と、すべて同じ。いっしょに要る部品も、
#      modprobe の答えにあるものは、すべて一覧から分かる。その kernel で起動はせず、「動いている kernel の版」
#      だけを、テストが当てはめる。
#
# 番号の順に確かめます。ただし、(6) は最後です。1つでも違えば、その場でエラーとして止まります。
# 最後まで進めば「合格」と表示します。
#
# ここで取った一覧と答えは、テスト用のフォルダーに残します。次のテストが使うためです。
# - tests\Test-RealUpdated.ps1（更新済みの判定）: 新しいコンテナーと古いコンテナーの一覧。
#   修正が入っているかを dnf に聞いた答えと、版の新しさを本物の rpm に聞いた答えも使う
# - tests\Test-RealServers.ps1（一覧での絞り込み）: (13) の一覧など
# - tests\Test-RealStreams.ps1（RHEL 8 の部品のサポートの終わり）: (10) の、RHEL 8 の一覧
# - tests\Test-RealSoftware.ps1（個別に入れたソフト）: httpd を加えた RHEL 8 の一覧
#
# 動かし方: powershell.exe -NoProfile -File tests\Test-RealInstalledList.ps1 -Online
# 約15分かかります。WSL と、その中の curl と python3 が要ります。WSL には何も入れず、WSL の中で使った
# フォルダーは消します。
# 先に、tests\Test-RealNvdScore.ps1 と tests\Test-RealAlasVex.ps1 を動かしておきます。
# この2つが残した調査の記録を、写して使うためです。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 7.4 と、11章の「実際の取得元でのテスト」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。
param([switch]$Online)
# エラーが起きたら、その場で止めます。失敗したまま先へ進まないようにするためです。
$ErrorActionPreference = 'Stop'
# 名前の書き間違いなどを、見過ごさずにエラーにします。
Set-StrictMode -Version 2.0
# -Online を付けたときだけ、実際の取得元と、公開コンテナーの置き場につなぎます。付けなければ、
# 何も確かめずに終わります。取得元につながない全テスト（Test-CriticalWatch.ps1）からも、
# 付けずに呼ばれるためです。
if (-not $Online) {
    Write-Output '省略 Test-RealInstalledList（実際の取得元と、公開コンテナーの置き場につなぐので、手で -Online を付けて動かす）'
    return
}
# テストで共通に使う道具を読み込みます。答えが正しいかを見て、違えばエラーとして止める Assert-CWEqual
# などが入っています。
. (Join-Path $PSScriptRoot 'Assert.ps1')
# 確かめる相手の New-InstalledList.ps1 があることを、先に見ておきます。サーバーの一覧から、
# Excel で見られる表（CSV）を作るファイルです。画面に出る文では、この表のことも「一覧」と呼んでいます。
$entry = Join-Path $script:CWRepositoryRoot 'New-InstalledList.ps1'
Assert-CWTrue ([IO.File]::Exists($entry)) '一覧を作る入口（New-InstalledList.ps1）がある。'
# このシステムの部品（src フォルダーのファイル）を、すべて読み込みます。
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
# 実際のデータを使うテストが、共通に使う道具を読み込みます。名前の分け方や、スコアの選び方を、
# 判定のプログラムとは別に書いたものです。
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# コンテナーの中で、サーバーの一覧と、答え合わせに使うファイルを作る命令です。「@'」から「'@」までは、
# 1つの長い文字です。PowerShell ではなく、Linux の命令（bash）で書いてあります。下の Start-TestWsl が、
# これをファイルに書いて、WSL の中で動かします。
#
# 初めに、仕事用のフォルダーを作ります。このフォルダーは、終わるときに消します。画面に出るはずの文は、
# wsl.log に残します。続けて、次の仕事が並んでいます。
# - get: インターネットから、ファイルを1つ受け取る
# - image: コンテナーの中身を受け取って、フォルダーに広げる。受け取ったものの照合値（中身から計算した文字）が、
#   置き場の目録と同じかも確かめる
# - kernel: WSL の kernel の、部品の一覧と設定を写す。コンテナーの中には、kernel が無いため
# - steps: 広げたフォルダーを1台のサーバーに見立てて、一覧を2回か3回取る。くわしくは、下の「steps の順」にある
# - uses: RHEL 8 に podman と flatpak を入れて、使う前、使っている間、消した後の一覧を取る。(9) で使う
# - parts: MySQL の接続部品、Log4j、OS の配布元のものでない RPM、WordPress を置いて、一覧を取る。どれも、
#   公開されている本物を受け取る。(10) と (11) で使う
# - running: 本物の kernel のパッケージを入れて、一覧を取る。動いている kernel の版を答える命令（uname）を、
#   入れた kernel の版を答えるものに差し替える。(13) で使う
# - 終わりの十数行: (12) の比べる相手を書いてから、9つのコンテナーの仕事を同時に進める。すべてが終わるのを待ち、
#   1つでも失敗していたら、終了コードを 1 にする
#
# steps の順
# 1. sudo（管理者として動かす命令）を使える利用者 op を作ります。
# 2. 初めの一覧（0）を取ります。人がするのと同じように、画面に貼り付けて作ります（下の $script:paste）。
#    この後の一覧は、命令のファイルを動かして作ります。
# 3. パッケージを加えて、次の一覧（1）を取ります。古いコンテナーでは、加える代わりに、
#    openssl-libs だけを更新します。
# 4. 新しいコンテナーでは、httpd を消して、もう1つの一覧（2）を取ります。
# 5. 一覧を取るたびに、同じことを dnf にも聞いて、比べる相手にします。
# 6. 最後に、本物の rpm に、2つの版のどちらが新しいかを聞きます。聞くのは、パッケージの置き場にある版や
#    リリースから作った組です。でたらめに選んだ組と、近いものどうしの組を、1,500組ずつまで作ります。
#
# 9つのコンテナーの名前
# - rhel、amazon: いちばん新しい RHEL 8 と Amazon Linux 2023
# - rhelold、amazonold: 古い版。RHEL 8 の 8.6 と、Amazon Linux 2023 の 2024年7月22日の版
# - uses: podman と flatpak を入れる RHEL 8
# - rhelparts、amazonparts: 接続部品などを置く2つ
# - rhelkernel、amazonkernel: kernel のパッケージを入れる2つ
#
# できるファイルは、次のとおりです。名前の「rhel」がコンテナーの名前、「-1」が一覧の番号です。
# 番号は 0 から始まるので、「-1」は2回目の一覧です。一覧を1回だけ取るコンテナーでは、番号が付きません。
# - rhel-1.txt: サーバーの一覧
# - rhel-1.dnf: dnf が数えたパッケージ。(1) と (2) の比べる相手
# - rhel-1.mod: dnf が示すモジュール。(2) の比べる相手
# - rhel-1.done と rhel-1.open: dnf が答えた、修正の入っている勧告と、入っていない勧告
# - rhel.cmp: 本物の rpm が、どちらが新しいかを比べた、版の組
# - rhel.paste: 画面に貼り付けた結果。(7) で使う
# - rhelkernel.deps と rhelkernel.options: modprobe の答えと、kernel の本体に組み込んだ機能の数。
#   (13) の比べる相手
# - kernel.txt: WSL の kernel の、部品の数、動いている部品の名前、組み込んだ機能の数。(12) の比べる相手
$script:linux = @'
#!/bin/bash
# 引数: 結果を置く場所、サーバーに貼り付ける命令。はじめの一覧は、対話の端末に貼り付けて取る（paste.py）
set -u
OUT=$1; COMMAND=$2
exec > "$OUT/wsl.log" 2>&1
T=$(mktemp -d /var/tmp/cw-rpm.XXXXXX) || exit 1
trap 'rm -rf --one-file-system "$T"' EXIT
ACCEPT='Accept: application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json'
get() { curl -sSfL -A CriticalWatch -m 300 "$@"; }
image() { # 名前、置き場、イメージ、札、認証の見出し
  local list digest layer
  mkdir -p "$T/$1"
  list=$(get -H "$ACCEPT" ${5:+-H "$5"} "$2/v2/$3/manifests/$4" | tr -d ' \n') || return 1
  digest=$(printf '%s' "$list" | tr '{' '\n' | grep -B1 '"architecture":"amd64"' | grep -o 'sha256:[0-9a-f]*' | head -1)
  [ -n "$digest" ] || return 1
  for layer in $(get -H "$ACCEPT" ${5:+-H "$5"} "$2/v2/$3/manifests/$digest" | tr -d ' \n' | sed 's/.*"layers"//' | grep -o 'sha256:[0-9a-f]*'); do
    get ${5:+-H "$5"} "$2/v2/$3/blobs/$layer" -o "$T/$1.tgz" || return 1
    [ "sha256:$(sha256sum "$T/$1.tgz" | cut -c1-64)" = "$layer" ] || { echo "$1 の中身が、目録の値と違う"; return 1; }
    tar -xzf "$T/$1.tgz" -C "$T/$1" || return 1
  done
}
kernel() { # 置く場所。動いている kernel の、部品の一覧と設定を写す。コンテナーの中には、kernel が無いため
  local own="$1/lib/modules/$(uname -r)"
  mkdir -p "$own" && cp "/lib/modules/$(uname -r)"/modules.{dep,softdep,alias} "$own/" && zcat /proc/config.gz > "$own/config"
}
steps() { # 名前、手順の種類、加えるパッケージ
  local root="$T/$1"
  kernel "$root" || return 1
  cp /etc/resolv.conf "$root/etc/resolv.conf"; cp "$COMMAND" "$root/command.sh"; cp "$OUT/paste.py" "$T/$1.py"; mkdir -p "$root/lists" "$root/dev/pts"
  cat > "$root/steps.sh" <<'INNER'
take() {
  mkdir /lists/$1
  if [ $1 = 0 ]; then while [ ! -e /lists/pasted ]; do sleep 1; done; cp /home/op/right/*.txt /lists/0/
  else (cd /lists/$1 && bash /command.sh); fi || return 1
  dnf -q $o repoquery --installed --qf '%{name}|%{source_name}|%{version}-%{release}' > /lists/$1.dnf || return 1
  dnf -q $o module list --enabled > /lists/$1.mod || return 1
  dnf -q $o updateinfo list --installed > /lists/$1.done || return 1
  dnf -q $o updateinfo list --updates > /lists/$1.open || return 1
}
name=$1; kind=$2; shift 2
[ -e /dev/fd ] || ln -s /proc/self/fd /dev/fd
o=''
case $name in amazon*) o='--releasever=latest'; rpm -q findutils >/dev/null || dnf -y -q $o install findutils ;; esac
dnf -y -q $o install sudo util-linux shadow-utils passwd && useradd -m op && echo op:Test-1234 | chpasswd && echo 'op ALL=(ALL) ALL' > /etc/sudoers.d/op || exit 1
touch /lists/ready
if [ $kind = new ]; then take 0 && dnf -y -q $o install "$@" && take 1 && dnf -y -q $o remove httpd && take 2 || exit 1
else take 0 && dnf -y -q $o update "$@" && take 1 || exit 1; fi
dnf -q $o repoquery --showduplicates --qf '%{version}-%{release}' | tr -- '-' '\n' | sort -u > /tmp/v
paste <(shuf -n 1500 --random-source=<(yes) /tmp/v) <(shuf -n 1500 --random-source=<(yes 1) /tmp/v) > /tmp/p
paste <(sort -V /tmp/v | head -n -1) <(sort -V /tmp/v | tail -n +2) | shuf -n 1500 --random-source=<(yes) >> /tmp/p
split -l 300 /tmp/p /tmp/p.
for part in /tmp/p.*; do
  { echo '%{lua:'; while IFS=$'\t' read -r a b; do echo "print('$a $b '..rpm.vercmp('$a','$b')..'\\n')"; done < $part; echo '}'; } > /tmp/l
  rpm --eval "$(cat /tmp/l)" | grep . >> /lists/cmp || exit 1
done
echo "終わり $name"
INNER
  unshare --mount --pid --fork bash -c "mount -t proc proc '$root/proc'; for x in null zero random urandom; do touch '$root/dev/'\$x; mount --bind /dev/\$x '$root/dev/'\$x; done
    mount -t devpts devpts '$root/dev/pts' -o newinstance,ptmxmode=666,mode=620,gid=5; ln -s pts/ptmx '$root/dev/ptmx'; touch '$root/dev/tty'; mount --bind /dev/tty '$root/dev/tty'
    python3 -I '$T/$1.py' '$root' '$OUT/$1.paste' & chroot '$root' /bin/bash /steps.sh $* && wait \$!" || return 1
  cp "$root/lists/cmp" "$OUT/$1.cmp" || return 1
  for n in 0 1 2; do
    [ -d "$root/lists/$n" ] || continue
    for f in "$root"/lists/$n/*.txt; do cp "$f" "$OUT/$1-$n.txt" || return 1; done
    for k in dnf mod done open; do cp "$root/lists/$n.$k" "$OUT/$1-$n.$k" || return 1; done
  done
}
rhel() { image rhel https://registry.access.redhat.com ubi8/ubi latest '' && steps rhel new httpd python39; }
rhelold() { image rhelold https://registry.access.redhat.com ubi8/ubi 8.6 '' && steps rhelold old openssl-libs; }
amazonimage() { # 名前、札
  local token
  token=$(get https://public.ecr.aws/token/ | sed 's/.*"token":"\([^"]*\)".*/\1/') || return 1
  image $1 https://public.ecr.aws amazonlinux/amazonlinux $2 "Authorization: Bearer $token"
}
amazon() { # 名前、札、手順の種類、パッケージ
  local name=$1 tag=$2; shift 2
  amazonimage $name $tag && steps $name "$@"
}
uses() { # RHEL 8 に、本物の podman と flatpak を入れて、使う前、使っている間、消した後の一覧を取る
  image uses https://registry.access.redhat.com ubi8/ubi latest '' || return 1
  local root="$T/uses" top="$T/uses.top"
  kernel "$root" || return 1
  mkdir -p "$top" "$root/lists" "$root/old"; cp /etc/resolv.conf "$root/etc/resolv.conf"; cp "$COMMAND" "$root/command.sh"
  cat > "$root/uses.sh" <<'INNER'
[ -e /dev/fd ] || ln -s /proc/self/fd /dev/fd
take() { mkdir /lists/$1; (cd /lists/$1 && bash /command.sh); [ $? = $2 ]; }
own() { su op -c "cd; $1"; }
alma=https://repo.almalinux.org/almalinux/8
dnf -y -q install podman util-linux dbus-daemon || exit 1
# newuidmap の権限は、イメージを広げるときに落ちる
dnf -y -q reinstall shadow-utils || exit 1
umount -l /old || exit 1
# flatpak は、UBI の置き場に無い
dnf -y -q --nogpgcheck --repofrompath=a,$alma/AppStream/x86_64/os/ --repofrompath=b,$alma/BaseOS/x86_64/os/ install flatpak || exit 1
useradd -m op; pod='podman --storage-driver=vfs --cgroup-manager=cgroupfs'; pak='dbus-run-session flatpak'
own "$pod images"; take 0 0 || exit 1
own "$pod pull -q public.ecr.aws/docker/library/busybox:latest" || exit 1
own "$pak remote-add --user flathub https://dl.flathub.org/repo/flathub.flatpakrepo && $pak install --user -y --noninteractive --no-deps flathub runtime/org.gtk.Gtk3theme.Adwaita-dark/x86_64/3.22" || exit 1
take 1 0 || take 1b 2 || exit 1
own "$pod rmi -af; $pak uninstall --user -y --noninteractive --all"; take 2 0 || exit 1
echo '終わり uses'
INNER
  unshare --mount --propagation private --pid --fork bash -c "mount --bind '$root' '$top'; mount -t proc proc '$top/proc'; mount -t tmpfs tmpfs '$top/run'
    for x in null zero random urandom tty; do touch '$top/dev/'\$x; mount --bind /dev/\$x '$top/dev/'\$x; done
    cd '$top'; pivot_root . old; exec /bin/bash /uses.sh" || return 1
  for n in 0 1 1b 2; do for f in "$root"/lists/$n/*.txt; do [ ! -f "$f" ] || cp "$f" "$OUT/uses-${n%b}.txt"; done; done
}
parts() { # 名前、RPM の種類（el の数）、加えるパッケージ。本物の MySQL の接続部品と Log4j を、いろいろな形で置いて、一覧を取る
  local root="$T/$1"
  kernel "$root" || return 1
  mkdir -p "$root/lists"; cp /etc/resolv.conf "$root/etc/resolv.conf"; cp "$COMMAND" "$root/command.sh"
  cat > "$root/parts.sh" <<'INNER'
set -e
export HOME=/root
[ -e /dev/fd ] || ln -s /proc/self/fd /dev/fd
get() { curl -sSfL -A CriticalWatch -m 300 "$@"; }
el=$1; shift
yum=https://repo.mysql.com/yum/mysql-connectors-community/el/$el/x86_64
maven=https://repo1.maven.org/maven2
[ $el != 8 ] || dnf -y -q module enable nodejs:20
dnf -y -q install zip unzip tar findutils nodejs npm "$@"
mkdir -p /srv/rpm /srv/w/WEB-INF/lib /srv/s /srv/z /opt/a/lib /opt/a/net
cd /srv/rpm
for f in odbc-26.10.0 c++-9.1.0 python3-9.1.0; do get $yum/mysql-connector-$f-1.el$el.x86_64.rpm -o $f.rpm; done
rpm -i --nodeps --nosignature *.rpm
if [ $el = 8 ]; then
  get https://s3.amazonaws.com/ec2-downloads-windows/SSMAgent/latest/linux_amd64/amazon-ssm-agent.rpm -o ssm
  # Red Hat の、RHEL 8 とは別の製品（Fast Datapath）の RPM
  get https://mirror.openshift.com/pub/openshift-v4/x86_64/dependencies/rpms/4.12-el8-beta/openvswitch-selinux-extra-policy-1.0-31.el8fdp.noarch.rpm -o fdp
  rpm -i --nodeps --nosignature --noscripts ssm fdp
else
  dnf -y -q install amazon-ssm-agent java-17-amazon-corretto-headless spal-release
  dnf -y -q install tinyproxy
fi
mkdir -p /var/www/html
get https://wordpress.org/wordpress-6.8.3.tar.gz | tar -xz -C /var/www/html
get $maven/mysql/mysql-connector-java/5.1.49/mysql-connector-java-5.1.49.jar -o /opt/a/lib/old.jar
get $maven/mysql/mysql-connector-java/6.0.6/mysql-connector-java-6.0.6.jar -o /opt/a/lib/middle.jar
get $maven/com/mysql/mysql-connector-j/8.0.33/mysql-connector-j-8.0.33.jar -o /opt/a/lib/mysql.jar
get $maven/com/mysql/mysql-connector-j/9.1.0/mysql-connector-j-9.1.0.jar -o /srv/w/WEB-INF/lib/mysql-connector-j-9.1.0.jar
get $maven/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar -o /srv/w/WEB-INF/lib/log4j-core-2.14.1.jar
(cd /srv/w && zip -qr /srv/app.war . && zip -qj /opt/a/app.ear /srv/app.war)
(cd /srv/s && for f in ../w/WEB-INF/lib/*.jar; do unzip -qo $f; done && zip -qr /opt/a/shaded.jar .)
get https://updates.jenkins.io/download/plugins/mysql-api/9.7.0-93.v116e5451fd05/mysql-api.hpi -o /opt/a/mysql-api.hpi
get https://www.nuget.org/api/v2/package/MySql.Data/9.1.0 -o /srv/net.zip
unzip -qj /srv/net.zip lib/net8.0/MySql.Data.dll -d /opt/a/net
python3.9 -m pip install -q --disable-pip-version-check --target /srv/z mysql-connector-python==9.1.0
echo 'print(1)' > /srv/z/__main__.py
python3.9 -m zipapp /srv/z -o /opt/a/app.pyz
mkdir -p /opt/a/node_modules/x
cd /opt/a/node_modules/x
npm init -y > /dev/null
npm install --silent @mysql/xdevapi@8.0.35
echo 'jar ではない' > /opt/a/broken.jar
rm -rf /srv/rpm /srv/w /srv/s /srv/z /srv/app.war /srv/net.zip
cd /lists
bash /command.sh || [ $? = 2 ]
echo '終わり parts'
INNER
  unshare --mount --pid --fork bash -c "mount -t proc proc '$root/proc'; for x in null zero random urandom; do touch '$root/dev/'\$x; mount --bind /dev/\$x '$root/dev/'\$x; done; chroot '$root' /bin/bash /parts.sh ${*:2}" || return 1
  cp "$root"/lists/*.txt "$OUT/$1.txt"
}
rhelparts() { # サポートの期限が RHEL 8 と違う部品（tests/Test-RealStreams.ps1 が使う）も入れる
  image rhelparts https://registry.access.redhat.com ubi8/ubi latest '' && parts rhelparts 8 python39 python39-pip python3.11 java-1.8.0-openjdk-headless java-17-openjdk-headless dotnet-runtime-8.0
}
amazonparts() { amazonimage amazonparts 2023 && parts amazonparts 9 python3-pip; }
running() { # 名前。本物の kernel のパッケージを入れて、uname がその版を答えるようにして、一覧を取る。.deps は、modprobe の答え
  local root="$T/$1"
  mkdir -p "$root/lists"; cp /etc/resolv.conf "$root/etc/resolv.conf"; cp "$COMMAND" "$root/command.sh"
  cat > "$root/running.sh" <<'INNER'
set -e
[ -e /dev/fd ] || ln -s /proc/self/fd /dev/fd
mkdir /root/kernel; cd /root/kernel
if [ -e /etc/redhat-release ]; then
  dnf -y -q install kmod
  alma=https://repo.almalinux.org/almalinux/8/BaseOS/x86_64/os/Packages/
  version=$(curl -sSfL -A CriticalWatch $alma | grep -o 'kernel-core-4[0-9.]*-[0-9]*[.][0-9][0-9.]*el8[^"<>]*x86_64[.]rpm' | sort -V | tail -n 1); version=${version#kernel-core-}
  for part in core modules modules-extra; do curl -sSfL -A CriticalWatch -m 300 $alma/kernel-$part-$version -O; done
else
  dnf -y -q --releasever=latest install kmod findutils util-linux
  dnf -y -q --releasever=latest install --downloadonly --downloaddir=. kernel kernel-modules-extra
  mkdir own; mv kernel-[0-9]* kernel-modules-extra-[0-9]* own; rm -f *.rpm; mv own/* .
fi
rpm -i --nodeps --nosignature --noscripts *.rpm
version=$(ls /lib/modules); depmod $version
cp /usr/bin/uname own-uname
printf '#!/bin/bash\n[ "$1" = -r ] && echo %s || exec /root/kernel/own-uname "$@"\n' $version > uname; chmod 755 uname
mount --bind uname /usr/bin/uname
(cd /lists && bash /command.sh)
dnf -q --disablerepo='*' repoquery --installed --qf '%{name}|%{source_name}|%{version}-%{release}' > /lists/dnf
find /lib/modules/$version -name '*.ko*' | sed 's/.*\///; s/[.]ko.*//' | sort -u > names
while read -r name; do echo "$name $(modprobe --show-depends -S $version $name 2>/dev/null | sed -n 's/^insmod .*\/\([^ ]*\)[.]ko.*/\1/p' | tr '\n' ' ')"; done < names > /lists/deps
grep -c '^CONFIG_.*=y$' /lib/modules/$version/config > /lists/options
echo '終わり running'
INNER
  unshare --mount --pid --fork bash -c "mount -t proc proc '$root/proc'; for x in null zero random urandom; do touch '$root/dev/'\$x; mount --bind /dev/\$x '$root/dev/'\$x; done; chroot '$root' /bin/bash /running.sh" || return 1
  cp "$root"/lists/*.txt "$OUT/$1.txt" || return 1
  for name in dnf deps options; do cp "$root/lists/$name" "$OUT/$1.$name" || return 1; done
}
# (12) の比べる相手。部品の数、動いている部品の名前、組み込みの機能の数
{ wc -l < "/lib/modules/$(uname -r)/modules.dep"; cut -d ' ' -f 1 /proc/modules | sort | tr '\n' ' '; echo; zcat /proc/config.gz | grep -c '^CONFIG_.*=y$'; } > "$OUT/kernel.txt"
code=0; jobs=
uses & jobs="$jobs $!"
rhelparts & jobs="$jobs $!"
amazonparts & jobs="$jobs $!"
{ image rhelkernel https://registry.access.redhat.com ubi8/ubi latest '' && running rhelkernel; } & jobs="$jobs $!"
{ amazonimage amazonkernel 2023 && running amazonkernel; } & jobs="$jobs $!"
rhel & jobs="$jobs $!"
rhelold & jobs="$jobs $!"
amazon amazon 2023 new httpd bind-utils & jobs="$jobs $!"
amazon amazonold 2023.5.20240722.0 old openssl-libs & jobs="$jobs $!"
for job in $jobs; do wait $job || code=1; done
echo "結果 $code"
exit $code
'@

# サーバーに貼り付ける命令を、人がするのと同じように、画面に貼り付けるプログラムです。
# Python という言葉で書いてあり、上の steps が、WSL の中で動かします。
#
# 画面への貼り付けでは、ファイルから動かすときには無い失敗が起きることがあります。途中の文字が落ちたり、
# sudo がパスワードを聞いている所に、続きの文字が入ったりします。そこで、本物の対話の画面を用意して、
# 利用者 op でサインインし、次の7通りを順に試します。初めの3つが正しい貼り付け、後の4つが壊れた貼り付けです。
# - right: 命令のとおり
# - plain: 命令のとおり。画面の側に、日本語を扱う設定が無い（LC_ALL=C）
# - crlf: 行の終わりが、Windows の形（CRLF）になっている
# - cut: 途中で切れた
# - drop: 途中の1行が落ちた
# - garble: 文字が1つ変わった（local が loca1 になった）
# - first: 初めの1行が落ちた
#
# 文字の送り方も、サーバーにつなぐのに使うソフトに合わせます。行の終わりは、crlf のほかは、
# Enter を押したときの文字（CR）で送ります。画面の側（bash）が求めれば、貼り付けの始まりと終わりに、
# そのことを示す印を付けます。
# sudo がパスワードを聞いたら、パスワードを送って、終わるまで待ちます。crlf では、最後に1文字余るので、
# それが空のパスワードとして読まれ、もう一度聞かれることがあります。そのときは、2回目に聞かれてから送ります。
# cut と first では、パスワードを聞いてこないので、人がするのと同じように、
# Ctrl+C を押したときの文字を送って抜けます。
#
# 結果は、<コンテナーの名前>.paste に、1通りを1行で書きます。順に、名前、終了コード、
# できたファイルの数です。例: right 0 1
# <コンテナーの名前>.paste.screen には、画面の終わりの部分を残します。結果が合わなかったときに、
# 原因を見るためです。
$script:paste = @'
import os, pty, re, select, sys, time
root, out = sys.argv[1:3]
while not os.path.exists(root + '/lists/ready'):
    time.sleep(1)
result, screen = open(out, 'w'), open(out + '.screen', 'w', encoding='utf-8')
os.chroot(root)
os.chdir('/')
right = open('/command.sh', 'rb').read()
lines = right.split(b'\n')
cases = {
    'right': right, 'plain': right, 'crlf': right.replace(b'\n', b'\r\n'), 'cut': right[:len(right) // 2],
    'drop': b'\n'.join(line for line in lines if b"printf 'running" not in line),
    'garble': right.replace(b'/usr/local/sbin', b'/usr/loca1/sbin'), 'first': b'\n'.join(lines[1:])}
for name in cases:
    pid, terminal = pty.fork()
    if pid == 0:
        os.execve('/usr/bin/su', ['su', '-', 'op'], {'TERM': 'xterm', 'PATH': '/usr/bin:/usr/sbin'})
    log, start = b'', 0
    def read(pattern, limit):
        # 最後に送り始めた所から後の、画面の文字を探す
        global log
        end = time.time() + limit
        while time.time() < end and not re.search(pattern, log[start:]):
            if select.select([terminal], [], [], 0.2)[0]:
                log += os.read(terminal, 65536)
        return re.search(pattern, log[start:])
    def send(data):
        global start
        start = len(log)
        while data:
            data = data[os.write(terminal, data[:512]):]
            read(b'(?!)', 0.02)
    read(rb'\$ ', 10)
    text = 'C' if name == 'plain' else 'C.UTF-8'
    send(('export LC_ALL=%s; mkdir %s; cd %s; bash -i\r' % (text, name, name)).encode())
    read(rb'\$ $', 5)
    read(b'(?!)', 1)
    body = cases[name].replace(b'\n', b'\r') if name != 'crlf' else cases[name]
    marked = b'\x1b[?2004h' in log
    send(b'\x1b[200~' + body + b'\x1b[201~\r' if marked else body)
    if read(b'password for op', 5 if name in ('cut', 'first') else 60):
        if name == 'crlf' and not marked:
            # 最後の LF が、空のパスワードとして読まれて、もう一度聞かれる。その前に送ると、sudo が捨てる
            read(b'(?s)password for op.*password for op', 30)
        send(b'Test-1234\r')
        read('(できたファイル|止めました).*\n'.encode(), 300)
    else:
        # 人が、Ctrl+C で入力待ちを抜ける
        for _ in range(2):
            send(b'\x03')
            read(b'(?!)', 2)
    read(b'(?!)', 1)
    send(b'echo code=$?\r')
    code = read(rb'code=(\d+)', 5 if name == 'first' else 30)
    result.write('%s %s %d\n' % (name, code.group(1).decode() if code else '?', len(os.listdir('/home/op/' + name))))
    result.flush()
    screen.write('== %s\n%s\n' % (name, log[-600:].decode('utf-8', 'replace')))
    screen.flush()
    if name == 'right':
        open('/lists/pasted', 'w').close()
    os.close(terminal)
'@

function Start-TestWsl {
    # WSL の中で、上の Linux の命令を動かし始めます。終わるのは待たずに戻ります。その間に、
    # 収集を進めるためです。
    # root（管理者）で動かします。広げたフォルダーの中に閉じこもって命令を動かす仕組み（chroot）は、
    # root でないと使えないためです。
    #
    # 受け取る値
    #   Folder: 結果を置くフォルダー
    # 返す値: 動かしたプログラム。終わったかを調べるときに使う
    param([Parameter(Mandatory = $true)][string]$Folder)
    # サーバーに貼り付ける命令を、docs\server-list.md から、そのまま取り出してファイルに書きます。
    # 人が貼り付けるものと、同じものを確かめるためです。取り出すのは、見出し「貼り付ける命令」の下の、
    # 「```bash」と「```」の間です。
    # 上の2つ（画面に貼り付けるプログラムと、Linux の命令）も、ファイルに書きます。
    Write-CWNewFile -Path (Join-Path $Folder 'command.sh') -Text ([regex]::Match((Read-CWText -Path (Join-Path $script:CWRepositoryRoot 'docs\server-list.md')), '(?s)## 貼り付ける命令\n\n```bash\n(.*?)```').Groups[1].Value)
    Write-CWNewFile -Path (Join-Path $Folder 'paste.py') -Text $script:paste
    Write-CWNewFile -Path (Join-Path $Folder 'linux.sh') -Text $script:linux
    # フォルダーの場所を、WSL の中での書き方に直します。例: C:\Temp\wsl なら /mnt/c/Temp/wsl
    $place = '/mnt/' + $Folder.Substring(0, 1).ToLowerInvariant() + $Folder.Substring(2).Replace('\', '/')
    # WSL を動かします。テストの途中で、別の窓が開かないようにしています。
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = 'wsl.exe'
    $info.Arguments = '-u root -- bash "' + $place + '/linux.sh" "' + $place + '" "' + $place + '/command.sh"'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    return [Diagnostics.Process]::Start($info)
}

function ConvertTo-TestWords([string]$Text) {
    # 名前の書き方を、比べられるようにそろえます（設計書 7.3）。このシステムの部品を使わずに書いてあります。
    # 小文字にして、英数字でない文字を空白1つに変えます。例: 「httpd:2.4」は「httpd 2 4」
    # 今は、どこからも使っていません。(2) の確かめでは、tests\RealCount.ps1 の New-TestInstalled が、
    # 同じことをします。
    return [regex]::Replace($Text.ToLowerInvariant(), '[^a-z0-9]+', ' ').Trim()
}

function Read-TestDnf([string]$Path) {
    # dnf が数えたパッケージのファイル（.dnf）を読み、一覧にして返します。
    # 1行が1つのパッケージで、「|」で区切って、名前、元のパッケージの名前、版が書いてあります。
    # 例: openssl-libs|openssl|1.1.1k-14.el8_6
    $list = [Collections.Generic.List[object]]::new()
    foreach ($line in (Read-CWText -Path $Path).Split("`n")) {
        if (-not $line) { continue }
        $parts = $line.Split('|')
        $list.Add([pscustomobject]@{ Name = $parts[0]; Source = $parts[1]; Version = $parts[2] })
    }
    return , $list.ToArray()
}

function Read-TestModules([string]$Path) {
    # dnf が示したモジュールのファイル（.mod）から、使っているものの「名前:ストリーム」を集めて返します。
    # ストリームは、モジュールの系列のことです。
    # 使っているモジュールの行には、「[e]」（使う、の印）があります。次の行からは、httpd:2.4 を取り出します。
    # 例: httpd  2.4 [d][e]  common [d], devel, minimal  Apache HTTP Server
    $list = [Collections.Generic.List[string]]::new()
    foreach ($line in (Read-CWText -Path $Path).Split("`n")) { if ($line -match '^(\S+)\s+(\S+)\s.*\[e\]') { $list.Add($Matches[1] + ':' + $Matches[2]) } }
    return , $list.ToArray()
}

function Read-TestCounts([string]$Source) {
    # 公開元が書く名前ごとに、関係する CVE と、通知の条件に当たるものを数えます。
    # (3) で比べる「正しい答え」です。
    # どれが通知の条件に当たるかの決まり（設計書 5.1）を、判定のプログラムを使わずに書いています。材料は、
    # 下の収集が残した調査の記録（$data のフォルダー）です。
    #
    # 受け取る値
    #   Source: 取得元の名前。RedHat か AmazonLinux2023
    # 返す値: 公開元の名前（openssl など）ごとに、次の2つを入れた表
    #   Cves: 関係する CVE の番号の集まり
    #   Problems: 通知の条件に当たるものの番号の集まり。Amazon Linux 2023 では、勧告の番号も入る
    #
    # $ranks は、評価の言葉を、重さを比べられるように、数に直す表です。数が大きいほど、重い評価です。
    $ranks = @{ Low = 1; Moderate = 2; Medium = 2; High = 3; Important = 3; Critical = 4 }
    # 取得元と、悪用が確認された脆弱性の一覧（CISA KEV）の記録を読みます。このテストの収集は1回だけなので、
    # 記録は1つずつです。
    $latest = @{}
    foreach ($name in @($Source, 'CISAKEV')) {
        $paths = @([IO.Directory]::GetFiles((Join-Path $data ('sites\' + $name)), '*.json'))
        [Array]::Sort($paths, [StringComparer]::Ordinal)
        $latest[$name] = (Read-CWJsonFile -Path $paths[0]).Value['Records']
    }
    if ($Source -ceq 'AmazonLinux2023') {
        # Amazon Linux 2023 では、修正版がまだ無いパッケージの記録（VEX）も読み、同じ CVE の行に合わせます。
        # スコアは、VEX に書いてあるものを使います。「影響なし」の行しか無い CVE は、とばします。Open は、
        # 修正版がまだ無いパッケージのある CVE に付ける印です。
        $open = (Read-TestSite $data 'AmazonLinuxVEX')['Records']
        foreach ($key in $open.Keys) {
            $rows = @($open[$key]['Rows'] | Where-Object { $_['Status'] -cne 'NotAffected' })
            if ($rows.Count -eq 0) { continue }
            if ($latest[$Source].ContainsKey($key)) { $rows = @($latest[$Source][$key]['Rows']) + $rows }
            $latest[$Source][$key] = @{ Rows = $rows; Ratings = @(); Scores = $open[$key]['Scores']; Description = ''; Open = $true }
        }
    }
    # CVE か勧告を1件ずつ見て、名前ごとに加えていきます。$general は、その1件の全体に付いた評価のうち、
    # いちばん重いものです。
    $counts = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($key in $latest[$Source].Keys) {
        $record = $latest[$Source][$key]
        $general = 0
        foreach ($rating in $record['Ratings']) { $general = [Math]::Max($general, $ranks[[string]$rating['Level']]) }
        # 「影響なし」でない行から、公開元の名前を集めます。評価は、行に付いていればそれを、
        # 無ければ全体の評価を使います。$rank には、いちばん重いものが残ります。
        $rank = 0
        $items = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($row in $record['Rows']) {
            if ($row['Status'] -ceq 'NotAffected') { continue }
            [void]$items.Add([string]$row['Item'])
            if ($row.ContainsKey('Level') -and $row['Level']) { $rank = [Math]::Max($rank, $ranks[[string]$row['Level']]) } else { $rank = [Math]::Max($rank, $general) }
        }
        # いちばん高いスコアを選びます。公開元のスコアに、NVD のスコアも加えて比べます。
        # Amazon Linux 2023 では、NVD のスコアを加えるのは、勧告と、修正版がまだ無い CVE だけです
        # （設計書 5.1）。勧告では、説明の文に書いてあるすべての CVE のスコアを見ます。CVE の番号は、
        # 「CVE-2026-12345」のような並びで探します。
        $keys = @([string]$key)
        if ($Source -ceq 'AmazonLinux2023' -and -not $record.ContainsKey('Open')) { $keys = @(); if ($key -like 'ALAS*') { $keys = @([regex]::Matches([string]$record['Description'], 'CVE-\d{4}-\d{4,}') | ForEach-Object { $_.Value }) } }
        $top = Get-TestTop $record['Scores'] $keys
        # 悪用が確認されているか（KEV に載っているか）も調べます。
        $exploited = $latest['CISAKEV'].ContainsKey($key) -and [bool]$latest['CISAKEV'][$key]['KevAdded']
        # 通知の条件に当たるのは、次のどれかのときです。評価が Important（重要）以上か、スコアが 7.0 以上か、
        # 悪用が確認されているか。スコアが 7.0 以上なら、評価が低くても当たります。
        $problem = $rank -ge 3 -or $top -ge 7 -or $exploited
        # 集めた名前ごとに、この1件を加えます。「関係する CVE」に入れるのは、CVE だけです。
        # Amazon Linux 2023 の記録には、勧告もあるためです。
        foreach ($item in $items) {
            if (-not $counts.ContainsKey($item)) { $counts[$item] = @{ Cves = [Collections.Generic.HashSet[string]]::new(); Problems = [Collections.Generic.HashSet[string]]::new() } }
            if ($key -like 'CVE-*') { [void]$counts[$item].Cves.Add($key) }
            if ($problem) { [void]$counts[$item].Problems.Add($key) }
        }
    }
    return $counts
}

function Copy-TestList([string]$Folder, [Collections.IDictionary]$Names) {
    # サーバーの一覧を置くフォルダーを作ります。置くファイルの名前が、そのままサーバーの名前になります。
    #
    # 受け取る値
    #   Folder: 作るフォルダー
    #   Names: 左がサーバーの名前、右が上で取った一覧の名前の表。「rhel-web」が「rhel-1」なら、
    #     rhel-1.txt の中身を rhel-web.txt に写す
    foreach ($name in $Names.Keys) { Write-CWNewFile -Path (Join-Path $Folder ($name + '.txt')) -Text (Read-CWText -Path (Join-Path $root ('wsl\' + $Names[$name] + '.txt'))) }
}

function Read-TestCsv([string]$Folder, [string]$Pattern) {
    # New-InstalledList.ps1 が作った表（CSV）を1つ読んで、行の一覧を返します。ファイルの名前には作った時刻が
    # 入るので、Pattern では、その所を「*」と書きます。当てはまるファイルが、ちょうど1つあることも確かめます。
    $paths = @([IO.Directory]::GetFiles($Folder, $Pattern))
    Assert-CWEqual 1 $paths.Count ('一覧のファイルが1つある: ' + $Pattern)
    return , @(ConvertFrom-Csv -InputObject (Read-CWText -Path $paths[0]))
}

function Assert-TestSame([string[]]$Expected, [string[]]$Actual, [string]$Message) {
    # 2つの一覧の中身が同じかを確かめます。並ぶ順と、同じものが何回あるかは見ません。違えば、
    # 足りないものと余分なものを10個ずつまで見せて、エラーとして止めます。
    # tests\RealCount.ps1 にも、同じ名前の道具があります。このテストでは、後から読まれる、こちらが使われます。
    #
    # 受け取る値
    #   Expected: あるはずのもの
    #   Actual: 実際にあったもの
    #   Message: 何を確かめているかの説明。失敗したときに画面に出る
    $left = [Collections.Generic.HashSet[string]]::new([string[]]@($Expected), [StringComparer]::Ordinal)
    $right = [Collections.Generic.HashSet[string]]::new([string[]]@($Actual), [StringComparer]::Ordinal)
    $missing = @($left | Where-Object { -not $right.Contains($_) } | Select-Object -First 10)
    $extra = @($right | Where-Object { -not $left.Contains($_) } | Select-Object -First 10)
    Assert-CWTrue ($missing.Count -eq 0 -and $extra.Count -eq 0) ($Message + ' 足りないもの: ' + ($missing -join '、') + '。余分なもの: ' + ($extra -join '、'))
}

function Test-TestLists {
    # 1つの OS の2つの表（導入済みパッケージと、入っていない名前）を、別に数えた答えと比べます。
    # (1) から (3) の確かめです。
    #
    # 受け取る値
    #   Label: 画面に出す、何の確かめかの名前
    #   Folder: 表のあるフォルダー
    #   System: 表のファイルの名前の始まり。RHEL8 か AmazonLinux2023
    #   Counts: 公開元の名前ごとの正しい答え（上の Read-TestCounts が返すもの）
    #   Packages: dnf が数えたパッケージ（上の Read-TestDnf が返すもの）。2台分なら、2台を合わせたもの
    #   Modules: 使っているモジュールの「名前:ストリーム」
    param([string]$Label, [string]$Folder, [string]$System, [Collections.Generic.Dictionary[string, object]]$Counts, [object[]]$Packages, [string[]]$Modules)
    $installed = Read-TestCsv $Folder ($System + '_導入済みパッケージ_*.csv')
    $others = Read-TestCsv $Folder ($System + '_入っていない名前_*.csv')
    # (1) パッケージの名前と版の組が、dnf の数えたものと、すべて同じかを見ます。
    Assert-TestSame @($Packages | ForEach-Object { $_.Name + ' ' + $_.Version }) @($installed | ForEach-Object { $_.'パッケージ' + ' ' + $_.'版' }) ($Label + ' (1) パッケージと版が、dnf の数えたものと同じ。')
    # (2) 公開元の名前を、dnf の数えた名前とモジュールから、テストが自分で3つに分けます。
    #     $in が「入っている」、$unsure が「決められない」、$out が「入っていない」です。分け方は、
    #     tests\RealCount.ps1 の Get-TestKind にあります。
    $table = New-TestInstalled (@($Packages | ForEach-Object { $_.Name; $_.Source }) + $Modules)
    $in = [Collections.Generic.List[string]]::new()
    $unsure = [Collections.Generic.List[string]]::new()
    $out = [Collections.Generic.List[string]]::new()
    foreach ($item in $Counts.Keys) {
        switch (Get-TestKind $table $item) { 'Installed' { $in.Add($item) } 'Unsure' { $unsure.Add($item) } default { $out.Add($item) } }
    }
    # 表から、「入っている」とされた公開元の名前を集めます。1つのパッケージに名前が2つ以上あれば、「、」
    # でつないで書いてあるので、分けます。
    # 「入っている」「決められない」「入っていない」の3つを、テストの分けたものと比べます。
    $none = '（公開元の記録に無い）'
    $shown = @($installed | ForEach-Object { $_.'公開元の名前' } | Where-Object { $_ -cne $none } | ForEach-Object { $_ -split '、' })
    Assert-TestSame $in.ToArray() $shown ($Label + ' (2) 「入っている」公開元の名前。')
    Assert-TestSame $unsure.ToArray() @($others | Where-Object { $_.'区分' -ceq '決められない' } | ForEach-Object { $_.'名前' }) ($Label + ' (2) 「決められない」名前。')
    Assert-TestSame $out.ToArray() @($others | Where-Object { $_.'区分' -ceq '入っていない' } | ForEach-Object { $_.'名前' }) ($Label + ' (2) 「入っていない」名前。')
    # (3) 入っていない名前と、決められない名前の件数を、1行ずつ比べます。件数は、「関係する CVE」
    #     と「通知の条件に当たる件数」の2つです。
    foreach ($row in $others) {
        $count = $Counts[$row.'名前']
        Assert-CWEqual ([string]$count.Cves.Count + ' と ' + $count.Problems.Count) ($row.'関係する CVE' + ' と ' + $row.'通知の条件に当たる件数') ($Label + ' (3) ' + $row.'名前' + ' の件数。')
    }
    # 入っているパッケージの件数も、1行ずつ比べます。公開元の名前が2つ以上あれば、合わせて数えます。
    # 同じ CVE は1件です。
    foreach ($row in $installed) {
        $cves = [Collections.Generic.HashSet[string]]::new()
        $problems = [Collections.Generic.HashSet[string]]::new()
        if ($row.'公開元の名前' -cne $none) { foreach ($name in ($row.'公開元の名前' -split '、')) { $cves.UnionWith([Collections.Generic.IEnumerable[string]]$Counts[$name].Cves); $problems.UnionWith([Collections.Generic.IEnumerable[string]]$Counts[$name].Problems) } }
        Assert-CWEqual ([string]$cves.Count + ' と ' + $problems.Count) ($row.'関係する CVE' + ' と ' + $row.'通知の条件に当たる件数') ($Label + ' (3) ' + $row.'パッケージ' + ' の件数。')
    }
    Write-Output ('確かめた: ' + $Label + 'の (1) から (3): パッケージ ' + $installed.Count + ' 個、入っている名前 ' + $in.Count + '、入っていない ' + $out.Count + '、決められない ' + $unsure.Count)
}

# ここから、テストの本体です。結果を残すフォルダーを作り、WSL の中で、一覧を取り始めます。
$root = New-CWTestFolder 'real-installed'
$data = Join-Path $root 'data'
$wslFolder = Join-Path $root 'wsl'
$wslLog = Join-Path $wslFolder 'wsl.log'
Write-Output ('公開コンテナーで一覧を取りながら、実際の取得元から収集する（記録の場所: ' + $root + '）')
$wsl = Start-TestWsl -Folder $wslFolder
# 待っている間に、実際の取得元から収集します。RHEL 8 と Amazon Linux 2023 だけを書いた設定を用意します。
# 除く名前（Except）は書かず、個別に入れたソフトも書きません。
$settingsPath = Join-Path $root 'settings.json'
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @([ordered]@{ Name = 'RHEL 8'; Except = @() }, [ordered]@{ Name = 'Amazon Linux 2023'; Except = @() }); Software = @()
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
# NVD のスコアと、Amazon Linux の VEX（修正版がまだ無い脆弱性の文書）は、ほかのテストが実際に取った調査の記録を
# 写して使います（tests\RealCount.ps1）。どちらも量が多く、テストのたびに取り直すと、時間がかかるためです。
Copy-TestNvd $data
Copy-TestVex $data
Read-TestNvd $data
# 収集を1回動かして、調査の記録を作ります。
$result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $script:testReceive -Echo
Assert-CWEqual 0 $result.ExitCode '実際の取得元からの収集が、成功した。'
# 一覧を取り終わるのを、30分まで待ちます。GitHub の Windows では、一覧を取るだけで7分19秒かかりました
# （2027-01-02）。ここでは、収集と同時に動くので、もっとかかります。
Assert-CWTrue ($wsl.WaitForExit(1800000)) '公開コンテナーでの一覧の取得が、30分で終わる。'
Assert-CWEqual 0 $wsl.ExitCode ('公開コンテナーで、命令が動いた。ログ: ' + $wslLog)
Write-Output ('確かめた: 公開コンテナーで、サーバーに貼り付ける命令を、そのまま動かした。' + (Read-CWText -Path $wslLog).Trim().Split("`n")[-1])

# 取った一覧から、New-InstalledList.ps1 で表を作ります。サーバーの組を替えて、3回作ります。
# - first: 3台分。パッケージを加える前の RHEL 8、加えた後の RHEL 8、加えた後の Amazon Linux 2023
# - second: httpd を消した後の2台分
# - single: 1台だけ
# 左がサーバーの名前、右が上で取った一覧の名前です。
$runs = [ordered]@{
    first  = [ordered]@{ 'rhel-old' = 'rhel-0'; 'rhel-web' = 'rhel-1'; 'amazon-web' = 'amazon-1' }
    second = [ordered]@{ 'rhel-web' = 'rhel-2'; 'amazon-web' = 'amazon-2' }
    single = [ordered]@{ 'amazon-web' = 'amazon-1' }
}
# それぞれを別のプログラムとして、3つ同時に動かします。終わったら、どれも成功（終了コード 0）したかを見ます。
$processes = [ordered]@{}
$watch = [Diagnostics.Stopwatch]::StartNew()
foreach ($name in $runs.Keys) {
    Copy-TestList (Join-Path $root ('lists-' + $name)) $runs[$name]
    $processes[$name] = Start-CWHelperProcess -Script $entry -Parameters ([ordered]@{ ListDirectory = (Join-Path $root ('lists-' + $name)); DataDirectory = $data; OutputDirectory = (Join-Path $root ('out-' + $name)) })
}
foreach ($name in $processes.Keys) {
    $processes[$name].WaitForExit()
    Assert-CWEqual 0 $processes[$name].ExitCode ('一覧を作る入口が、成功した: ' + $name)
}
Write-Output ('一覧を作るのにかかった時間（3つを同時に動かして）: ' + [int]$watch.Elapsed.TotalSeconds + ' 秒')

# 比べる相手を、テストが自分で数えます。
$rhelCounts = Read-TestCounts 'RedHat'
$amazonCounts = Read-TestCounts 'AmazonLinux2023'
$first = Join-Path $root 'out-first'
$second = Join-Path $root 'out-second'
# dnf が示したモジュールを読みます。httpd:2.4 と python39:3.9 が入っていることも見ます。
# モジュールが1つも無いと、(2) の確かめで、モジュールの分を見たことにならないためです。
$modules = Read-TestModules (Join-Path $wslFolder 'rhel-1.mod')
Assert-CWTrue ($modules -ccontains 'httpd:2.4' -and $modules -ccontains 'python39:3.9') '(2) 加えた後の RHEL 8 で、dnf がモジュールを示す（確かめが、意味を持つ）。'
# (1) から (3) を、first の2つの OS で確かめます。RHEL 8 は、2台分を合わせて比べます。
$both = (Read-TestDnf (Join-Path $wslFolder 'rhel-0.dnf')) + (Read-TestDnf (Join-Path $wslFolder 'rhel-1.dnf'))
Test-TestLists -Label 'RHEL 8 の2台分' -Folder $first -System 'RHEL8' -Counts $rhelCounts -Packages $both -Modules $modules
Test-TestLists -Label 'Amazon Linux 2023' -Folder $first -System 'AmazonLinux2023' -Counts $amazonCounts -Packages (Read-TestDnf (Join-Path $wslFolder 'amazon-1.dnf')) -Modules @()
# httpd を消した後の second でも、同じことを確かめます。
# dnf は、httpd を消した後も、モジュールの httpd:2.4 を「使う」と示します。入っているかどうかとは別の印なので、
# ここでは、残っている python39:3.9 だけを渡します。
Test-TestLists -Label 'httpd を消した後の RHEL 8' -Folder $second -System 'RHEL8' -Counts $rhelCounts -Packages (Read-TestDnf (Join-Path $wslFolder 'rhel-2.dnf')) -Modules @('python39:3.9')
Test-TestLists -Label 'httpd を消した後の Amazon Linux 2023' -Folder $second -System 'AmazonLinux2023' -Counts $amazonCounts -Packages (Read-TestDnf (Join-Path $wslFolder 'amazon-2.dnf')) -Modules @()

# (3) の続きです。監視の開始の知らせには、名前ごとの件数が、多い順に10個ずつ出ます。この件数も、
#     テストの数えた値と同じかを見ます。知らせのほうも、その製品だけで見て、通知の条件に当たるものを
#     数えています（設計書 7.4）。
$start = (Read-CWJsonFile -Path (Join-Path $data ('judgements\' + $result.JudgementId + '.json'))).Value['Start']
$checked = 0
foreach ($part in $start['Breakdown']) {
    $counts = $rhelCounts
    if ($part['Product'] -cne 'RHEL 8') { $counts = $amazonCounts }
    foreach ($item in $part['Names']) {
        $name = [string]$item['Name']
        Assert-CWEqual $item['Count'] $counts[$name].Problems.Count ('(3) 監視の開始の内訳の件数と同じ: ' + $name)
        $checked++
    }
}
# 2つの製品で10個ずつ、合わせて20個を比べたことを見ます。1つも比べずに合格にしないためです。
Assert-CWEqual 20 $checked '(3) 2つの製品の内訳を、10個ずつ比べた。'

# (4) 2台のうち、片方だけに入っている httpd が、表に1行だけあることを見ます。「入っているサーバー」には、
#     片方の名前だけが出ます。
$rows = @(Read-TestCsv $first 'RHEL8_導入済みパッケージ_*.csv' | ForEach-Object { $_ } | Where-Object { $_.'パッケージ' -ceq 'httpd' })
Assert-CWEqual 1 $rows.Count '(4) 片方だけに入っている httpd が、2台分の一覧にある。'
Assert-CWEqual 'rhel-web' $rows[0].'入っているサーバー' '(4) httpd の入っているサーバーは、片方だけ。'
# 両方に入っている openssl-libs では、両方のサーバーの名前が出ます。公開元の名前は、元のパッケージの名前の
# openssl になります。
$rows = @(Read-TestCsv $first 'RHEL8_導入済みパッケージ_*.csv' | ForEach-Object { $_ } | Where-Object { $_.'パッケージ' -ceq 'openssl-libs' })
Assert-CWEqual 'rhel-old、rhel-web' $rows[0].'入っているサーバー' '(4) 両方に入っているものは、両方のサーバーの名前が出る。'
Assert-CWEqual 'openssl' $rows[0].'公開元の名前' '(4) openssl-libs の公開元の名前は、openssl。'
# (5) httpd が入っている間は、「入っていない名前」の表に出ません。消した後は、そこに出ます。公開元が書く名前は、
#     RHEL 8 ではモジュールの httpd:2.4、Amazon Linux 2023 では httpd です。
foreach ($pair in @(@('RHEL8', 'httpd:2.4'), @('AmazonLinux2023', 'httpd'))) {
    $before = @(Read-TestCsv $first ($pair[0] + '_入っていない名前_*.csv') | ForEach-Object { $_ } | Where-Object { $_.'名前' -ceq $pair[1] })
    $after = @(Read-TestCsv $second ($pair[0] + '_入っていない名前_*.csv') | ForEach-Object { $_ } | Where-Object { $_.'名前' -ceq $pair[1] })
    Assert-CWEqual 0 $before.Count ('(5) 入っている間は、「入っていない」に出ない: ' + $pair[1])
    Assert-CWEqual 1 $after.Count ('(5) 消した後は、「入っていない」に出る: ' + $pair[1])
}
# (4) の続きです。1台分だけで作ると、その OS の2つの表だけができます。中身は、ほかの OS と一緒に作ったときと、
#     1文字も違いません。
$single = Join-Path $root 'out-single'
Assert-CWEqual 2 @([IO.Directory]::GetFiles($single)).Count '(4) 1台だけのときは、その OS の2つの一覧だけを作る。'
foreach ($pattern in @('AmazonLinux2023_導入済みパッケージ_*.csv', 'AmazonLinux2023_入っていない名前_*.csv')) {
    $texts = @(foreach ($place in @($first, $single)) { Read-CWText -Path ([IO.Directory]::GetFiles($place, $pattern)[0]) })
    Assert-CWEqual $texts[0] $texts[1] ('(4) 1台だけで作っても、ほかの OS と一緒に作ったときと同じ: ' + $pattern)
}
Write-Output '確かめた: (4) 2台分を合わせた一覧と、1台だけの一覧、(5) 消した後の一覧'

# (6) の確かめに使う道具です。実際に使うのは、このファイルの終わりです。$script:refused は、確かめた回数です。
#     作るフォルダーの名前にこの数を付けて、重ならないようにします。
$script:refused = 0
function Assert-Refused([string]$Text, [string]$Records, [string]$Wanted, [string]$Label) {
    # 使えない一覧を渡すと、New-InstalledList.ps1 が、表を1つも作らずに断ることを確かめます。
    #
    # 受け取る値
    #   Text: rhel-web.txt に書く中身。空なら、ファイルを1つも置かない
    #   Records: 調査の記録のフォルダー
    #   Wanted: 断る理由の文に、入っているはずの言葉
    #   Label: どんな場合かの説明。画面に出す
    #
    # ファイルを置くときは、使える一覧（amazon-web.txt）も一緒に置きます。使えるものがあっても、
    # その分の表も作らないことを見るためです。
    $script:refused++
    $folder = Join-Path $root ('lists-refused-' + $script:refused)
    [void][IO.Directory]::CreateDirectory($folder)
    if ($Text) {
        Copy-TestList $folder ([ordered]@{ 'amazon-web' = 'amazon-1' })
        Write-CWNewFile -Path (Join-Path $folder 'rhel-web.txt') -Text $Text
    }
    # 動かして、画面に出る文を受け取ります（6>&1 が、そのための指定です）。終了コードが 2 で、
    # 表のフォルダーが無く、理由の文に、あるはずの言葉があることを見ます。
    $target = Join-Path $root ('out-refused-' + $script:refused)
    $said = (& $entry -ListDirectory $folder -DataDirectory $Records -OutputDirectory $target 6>&1 | Out-String)
    Assert-CWEqual 2 $LASTEXITCODE ('(6) 終了コードは 2: ' + $Label)
    Assert-CWTrue (-not [IO.Directory]::Exists($target)) ('(6) 一覧を、1つも作らない: ' + $Label)
    Assert-CWTrue ($said.Contains($Wanted)) ('(6) 理由に「' + $Wanted + '」がある: ' + $Label + '。実際: ' + $said)
    Write-Output ('断った文（' + $Label + '）: ' + $said.Trim())
}
# (7) 画面に貼り付けた結果を、4つのコンテナーで見ます。1行は、名前、終了コード、できたファイルの数です。
#     正しい貼り付けは「0 1」になります。壊れた貼り付けは、どれも、ファイルが1つもできません。
# 終了コードの 130 は、Ctrl+C で抜けた印です。2 は、命令が文字の違いに気づいて、自分で止まった印です。
foreach ($name in @('rhel', 'rhelold', 'amazon', 'amazonold')) {
    $wanted = "right 0 1`nplain 0 1`ncrlf 0 1`ncut 130 0`ndrop 2 0`ngarble 2 0`nfirst 0`n"
    # 初めの行が落ちたとき（first）は、残りの文字が、入力として読まれるだけです。何も動きません。終了コードは、
    # 画面の様子で変わるので、比べる前に取り除きます。
    $told = [regex]::Replace((Read-CWText -Path (Join-Path $wslFolder ($name + '.paste'))), 'first \S+ ', 'first ')
    # 違っていたら、原因を見られるように、画面の終わりの部分を出してから止めます。
    $screen = Join-Path $wslFolder ($name + '.paste.screen')
    if ($told -cne $wanted) { Write-Output ('端末の画面の終わり:' + [Environment]::NewLine + (Read-CWText -Path $screen)) }
    Assert-CWEqual $wanted $told ('(7) 対話の端末への貼り付け（名前、終了コード、できたファイルの数）: ' + $name)
}
Write-Output '確かめた: (7) 対話の端末への、正しい貼り付け3通りと、壊れた貼り付け4通り。4つのコンテナーで'
# (8) 持ち出すときに、行の終わりと、文字コードの印が変わった一覧を作ります。元の一覧と同じに読めるかを見ます。
#     比べるのは、名前ごとに版をまとめた表（Updates）です。
$path = Join-Path $root 'changed.txt'
Write-CWNewFile -Path $path -Text (Read-CWText -Path (Join-Path $wslFolder 'rhel-1.txt')).Replace("`n", "`r`n") -Bom
Assert-CWEqual (ConvertTo-CWJson (Read-CWServerFile -Path (Join-Path $wslFolder 'rhel-1.txt')).Updates) (ConvertTo-CWJson (Read-CWServerFile -Path $path).Updates) '(8) CRLF と BOM が付いても、同じに読む。'
# (9) コンテナーと Flatpak を使っているかの答えを見ます。uses-0 が使う前、uses-1 が使っている間、
#     uses-2 が消した後です。None は「使っていない」、Used は「使っている」という答えです。
foreach ($case in @(@('uses-0', 'None'), @('uses-1', 'Used'), @('uses-2', 'None'))) {
    $read = Read-CWServerFile -Path (Join-Path $wslFolder ($case[0] + '.txt'))
    Assert-CWTrue ($null -eq $read.Reason -and $read.Packages.Count -gt 0) ('(9) 使える一覧: ' + $case[0] + ' ' + $read.Reason)
    foreach ($kind in @('Container', 'Flatpak')) { Assert-CWEqual $case[1] $read.Uses[$kind] ('(9) ' + $case[0] + ' の ' + $kind) }
}
Write-Output '確かめた: (9) 本物の podman と flatpak の、使う前、root でない利用者が使っている間、消した後'
# (10) 置いた接続部品が、見つかるはずの名前、版、場所です。場所の「!/」の後は、書庫の中の場所です。
#      たとえば「app.ear!/app.war!/…」は、EAR の中の WAR の、さらに中にあることを表します。
$wanted = @(
    'Connector/C++ 9.1.0 /usr/lib64/libmysqlcppconn', 'Connector/ODBC 26.10.0 /usr/lib64/libmyodbc26', 'Connector/Python 9.1.0 /usr/lib64/python3.9/site-packages/mysql/connector/version.py'
    'Connector/J 5.1.49 /opt/a/lib/old.jar', 'Connector/J 6.0.6 /opt/a/lib/middle.jar', 'Connector/J 8.0.33 /opt/a/lib/mysql.jar', 'Connector/J 9.1.0 /opt/a/app.ear!/app.war!/WEB-INF/lib/mysql-connector-j-9.1.0.jar'
    'Connector/J 9.1.0 /opt/a/shaded.jar', 'Connector/J 9.7.0 /opt/a/mysql-api.hpi!/WEB-INF/lib/mysql-connector-j-9.7.0.jar', 'Connector/NET 9.1.0 /opt/a/net/MySql.Data.dll'
    'Connector/Python 9.1.0 /opt/a/app.pyz', 'Connector/Node.js 8.0.35 /opt/a/node_modules/x/node_modules/@mysql/xdevapi/package.json'
)
# (11) 入れた RPM のうち、「OS の配布元のものでない RPM」として、一覧に出るはずのものです。
#      下の (10) と同じ一覧で確かめます。
$others = @{
    rhelparts = @('amazon-ssm-agent', 'mysql-connector-c++', 'mysql-connector-odbc', 'mysql-connector-python3', 'openvswitch-selinux-extra-policy')
    amazonparts = @('mysql-connector-c++', 'mysql-connector-odbc', 'mysql-connector-python3', 'spal-release', 'spal-repo-cdn', 'tinyproxy')
}
# RHEL 8 と Amazon Linux 2023 の一覧を、1つずつ見ます。初めは、使える一覧かどうかです。
foreach ($name in @('rhelparts', 'amazonparts')) {
    $label = '(10) ' + $name + ': '
    $read = Read-CWServerFile -Path (Join-Path $wslFolder ($name + '.txt'))
    Assert-CWTrue ($null -eq $read.Reason) ($label + '使える一覧。' + $read.Reason)
    # 一覧から、接続部品の行を取り出して、名前、版、場所を、上の $wanted と比べます。数も比べて、
    # 同じものが2回出ていないことを見ます。
    # libmysqlcppconn と libmyodbc26 で始まるファイルは、名前の終わりを除いて比べます。終わりは、
    # 版などで変わるためです。
    $connectors = @($read.Software | Where-Object { $_[0] -ceq 'connector' })
    Assert-TestSame $wanted @($connectors | ForEach-Object { ($_[1..3] -join ' ') -creplace '(libmysqlcppconn|libmyodbc26)[^/]*$', '$1' }) ($label + '置いた接続部品が、すべて出る。')
    Assert-CWEqual $wanted.Count $connectors.Count ($label + '同じ接続部品を、2回出さない。')
    # 名前と版が、設定の Connectors（接続部品を書く欄）に、そのまま書ける形かも見ます。
    foreach ($line in $connectors) { Assert-CWTrue ($script:CWMySqlConnectors -ccontains $line[1] -and $line[2] -cmatch $script:CWMySqlConnectorVersion) ($label + '設定の接続部品に、そのまま書ける: ' + ($line -join ' ')) }
    # 書庫の中の Log4j も見つかることを見ます。WAR の中に jar のまま入っているものは、
    # ファイルの名前で出ます。版は名前の中にあるので、版の欄は空です。1つにまとめた jar の中のものは、
    # 中の説明から読んだ名前と版で出ます。
    $parts = @($read.Software | Where-Object { $_[0] -ceq 'java' -and $_[1] -clike 'log4j-core*' } | ForEach-Object { $_[1..3] -join ' ' })
    Assert-TestSame @('log4j-core-2.14.1.jar  /opt/a/app.ear!/app.war!/WEB-INF/lib/log4j-core-2.14.1.jar', 'log4j-core 2.14.1 /opt/a/shaded.jar') $parts ($label + '書庫の中の Log4j も出る。')
    # 調べられなかったものとして出るのは、わざと置いた、開けない書庫（broken.jar）だけのはずです。
    # 中身は jar ではなく、ただの文字です。
    $closed = @($read.Software | Where-Object { $_[0] -clike '*unread' } | ForEach-Object { $_[0] + ' ' + $_[3] })
    Assert-TestSame @('part-unread /opt/a/broken.jar') $closed ($label + '開けない書庫を、調べられなかったものとして出す。')
    # (11) SSM エージェントは、どちらの OS にも入っています。それでも、配布元のものでない RPM として出るのは、
    #      RHEL 8 だけです。Amazon Linux 2023 では、OS の配布元（AWS）のものだからです。
    #      Web の公開フォルダーに置いた WordPress が、1回だけ出ることも見ます。
    Assert-CWTrue (@($read.Packages | Where-Object { $_.Name -ceq 'amazon-ssm-agent' }).Count -eq 1) ('(11) ' + $name + ': SSM エージェントが入っている。')
    Assert-TestSame $others[$name] @($read.Software | Where-Object { $_[0] -ceq 'rpm-other' } | ForEach-Object { $_[1] }) ('(11) ' + $name + ': OS の配布元が脆弱性を知らせない RPM だけが出る。')
    Assert-CWTrue (@($read.Software | Where-Object { $_[0] -ceq 'path' -and $_[3] -ceq '/var/www/html/wordpress' }).Count -eq 1) ('(11) ' + $name + ': Web の公開フォルダーに置いた WordPress が出る。')
}
Write-Output ('確かめた: (10) 2つの OS で、本物の接続部品 ' + $wanted.Count + ' 個ずつと、書庫の中の Log4j')
Write-Output '確かめた: (11) RHEL 8 に入れた AWS の RPM と Red Hat の別の製品の RPM、Amazon Linux 2023 の補助の置き場の RPM、公開フォルダーの WordPress'
Write-Output '確かめた: (8) 改行が CRLF で、BOM の付いた一覧'

# (12) WSL の kernel の部品が、kernel のファイルから別に数えたもの（kernel.txt）と同じかを、4つの一覧で見ます。
#      kernel.txt は3行で、部品の数、動いている部品の名前、組み込みの機能の数です。
$wanted = (Read-CWText -Path (Join-Path $wslFolder 'kernel.txt')).Split("`n")
foreach ($name in @('rhel-0', 'amazon-0', 'uses-0', 'rhelparts')) {
    # 一覧の「# kernel」の後の行を取り出します。$own は、置き場所の書いてある部品で、数を比べるのに使います。
    # $on は、動いている部品の名前です。
    $rows = [string[]]@((Read-CWText -Path (Join-Path $wslFolder ($name + '.txt'))) -split "`n# kernel`n")[1].Split("`n")
    $own = [string[]]@($rows | Where-Object { $_ -clike "part`t*" -and $_.Split("`t")[2] })
    $on = [string[]]@($rows | Where-Object { $_ -clike "part`t*" -and $_.Split("`t")[3] -ceq 'on' } | ForEach-Object { $_.Split("`t")[1] })
    Assert-CWEqual ($wanted[0].Trim() + ' と ' + $wanted[2]) ([string]$own.Length + ' と ' + @($rows | Where-Object { $_ -clike "option`t*" }).Count) ('(12) ' + $name + ': 部品と、組み込みの機能の数。')
    Assert-TestSame $wanted[1].Trim().Split(' ') $on ('(12) ' + $name + ': 動いている部品。')
    # このシステムが、この一覧をどう読むかも見ます。WSL の kernel は、対応の表に無いので、「部品の表に無い」
    # という理由が付いて、部品では絞らない、という答えになるはずです。
    $kernel = (Read-CWServerFile -Path (Join-Path $wslFolder ($name + '.txt'))).Kernel
    Assert-CWTrue ($kernel.Reason -clike '*部品の表に無い') ('(12) ' + $name + ': 表に無い kernel なので、部品では絞らない: ' + $kernel.Reason)
}
Write-Output ('確かめた: (12) 動いている kernel の部品 ' + $wanted[0].Trim() + ' 個（動いているもの: ' + $wanted[1].Trim() + '）、組み込みの機能 ' + $wanted[2] + ' 個')
# (13) 本物の kernel のパッケージを入れて取った、RHEL 8 系と Amazon Linux 2023 の一覧を見ます。使える一覧で、
#      動くことがある部品が、どれも対応の表にあることを、初めに確かめます。
foreach ($name in @('rhelkernel', 'amazonkernel')) {
    $list = Read-CWServerFile -Path (Join-Path $wslFolder ($name + '.txt'))
    Assert-CWTrue (-not $list.Reason -and -not $list.Kernel.Reason -and $list.Kernel.Strange.Length -eq 0) ('(13) ' + $name + ': 使える一覧で、動くことがある部品が、どれも表にある: ' + $list.Reason + $list.Kernel.Reason + ($list.Kernel.Strange -join '、'))
    # 次に、一覧に書いてある部品を、テストが自分で読みます。$needs は、部品ごとの、いっしょに要る部品です。
    # $called は、kernel が部品を頼むときの名前から、部品の名前を調べる表です。いっしょに要る部品が、
    # この名前で書いてあることもあるためです。
    # 大文字と小文字だけが違う部品（xt_TCPMSS と xt_tcpmss）があります。ふつうの表（@{ }）は、
    # この2つを同じものとするので、区別する表を使います。
    $needs = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $called = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $options = 0
    foreach ($row in @((Read-CWText -Path (Join-Path $wslFolder ($name + '.txt'))) -split "`n# kernel`n")[1].Split("`n")) {
        $cells = $row.Split("`t")
        if ($cells[0] -ceq 'option') { $options++ }
        if ($cells[0] -cne 'part' -or -not $cells[2]) { continue }
        $needs[$cells[1]] = $cells[4]
        foreach ($asked in $cells[5].Replace('-', '_').Split(' ')) { $called[$asked] = $cells[1] }
    }
    # 組み込みの機能の数が、kernel の設定のファイルから別に数えた値と同じかを見ます。
    Assert-CWEqual ([int](Read-CWText -Path (Join-Path $wslFolder ($name + '.options')))) $options ('(13) ' + $name + ': 組み込みの機能の数。')
    # 部品を1つずつ、modprobe の答えと比べます。
    $count = 0
    foreach ($line in (Read-CWText -Path (Join-Path $wslFolder ($name + '.deps'))).Trim().Split("`n")) {
        # 答えの1行は、初めが部品の名前で、その後ろが、その部品と、いっしょに読み込む部品のすべてです。
        # 読み込む順に並んでいます。
        # 例: xfs libcrc32c xfs
        # 一覧のほうは、いっしょに要る部品を、次々にたどって集めます（$found）。部品の名前でないものは、
        # 頼むときの名前として探します。「-」と「_」は、同じものなので、「_」にそろえます。
        $words = [string[]]@($line.Replace('-', '_').Trim().Split(' '))
        $found = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $todo = [Collections.Generic.Stack[string]]::new()
        $todo.Push($words[0])
        while ($todo.Count -gt 0) {
            $one = $todo.Pop()
            if (-not $needs.ContainsKey($one) -and $called.ContainsKey($one)) { $one = $called[$one] }
            if ($needs.ContainsKey($one) -and $found.Add($one) -and $needs[$one]) { foreach ($other in $needs[$one].Split(' ')) { $todo.Push($other) } }
        }
        # modprobe の答えにある部品が、すべて集まったかを見ます。足りないと、いっしょに動く部品を「動くことが
        # 無い」と間違えて、その脆弱性を知らせなくなるためです。
        Assert-CWTrue ($needs.ContainsKey($words[0]) -and @($words | Where-Object { -not $found.Contains($_) }).Count -eq 0) ('(13) ' + $name + ': 書き出した一覧で、' + $words[0] + ' と、いっしょに要る部品が分かる: ' + ($words -join ' '))
        # このシステムの答えも見ます。この部品を「動くことがある」としていれば、いっしょに要る部品も、
        # すべて「動くことがある」になっているはずです。
        if ($list.Kernel.Parts.Contains($words[0])) { Assert-CWTrue (@($words | Where-Object { -not $list.Kernel.Parts.Contains($_) }).Count -eq 0) ('(13) ' + $name + ': ' + $words[0] + ' が動くことがあるので、いっしょに要る部品も、動くことがある: ' + ($words -join ' ')) }
        $count++
    }
    # 比べた部品の数が、一覧の部品の数と同じことを見ます。800個より多いことも見ます。ほとんど読めていないのに、
    # 合格にしないためです。
    Assert-CWTrue ($count -eq $needs.Count -and $count -gt 800) ('(13) ' + $name + ': 部品の数: ' + $count + ' と ' + $needs.Count)
    Write-Output ('確かめた: (13) ' + $name + ': 部品 ' + $count + ' 個と、いっしょに要る部品が、modprobe の答えと同じ。動くことがある部品 ' + $list.Kernel.Parts.Count + ' 個')
}
# (6) 使えない一覧を、本物の一覧（rhel-1.txt）から作ります。
# - $noEnd: 最後の行（終わりの印）を除いたもの
# - $noSystem: OS の版を示すパッケージ（redhat-release）の行を除いたもの。行の数は書き直して、
#   OS が分からないことだけを起こす
# - $short: bash の行を除いたもの。行の数は、元のまま
$good = Read-CWText -Path (Join-Path $wslFolder 'rhel-1.txt')
$lines = $good.TrimEnd("`n").Split("`n")
$noEnd = ($lines[0..($lines.Length - 2)] -join "`n") + "`n"
$noSystem = [regex]::Replace((@($lines | Where-Object { $_ -notlike 'redhat-release*' }) -join "`n") + "`n", 'lines=\d+', ('lines=' + ($lines.Length - 2)))
$short = (@($lines | Where-Object { $_ -notlike 'bash*' }) -join "`n") + "`n"
# これらと、半分で切ったもの、タブを空白に変えたものを、1つずつ渡します。どれも断られ、理由の文に、
# そのファイルの名前か、理由の言葉が出ることを見ます。終わりの2つは、ファイルが1つも無いときと、
# 調査の記録が無いときです。
Assert-Refused $noEnd $data 'rhel-web.txt' '最後の行が無い'
Assert-Refused $good.Substring(0, [int]($good.Length / 2)) $data 'rhel-web.txt' '途中で切れている'
Assert-Refused $good.Replace("`t", ' ') $data 'rhel-web.txt' 'タブが空白に変わっている'
Assert-Refused $short $data '行の数' '1行が抜けている'
Assert-Refused $noSystem $data 'rhel-web.txt' 'OS を示すパッケージが無い'
Assert-Refused '' $data '.txt' 'ファイルが1つも無い'
Assert-Refused $good (Join-Path $root 'no-data') 'Collect-CriticalWatch.ps1' '調査の記録が無い'
Write-Output '確かめた: (6) 使えないファイルがあるときと、記録が無いとき'

Write-Output ('合格 Test-RealInstalledList（PowerShell ' + $PSVersionTable.PSVersion + '）')
