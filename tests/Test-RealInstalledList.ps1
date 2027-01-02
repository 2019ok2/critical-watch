#Requires -Version 5.1
# サーバーに入っているパッケージの一覧の、実際のデータでのテスト（docs/design.md 7.4、11章の
# 「実際の取得元でのテスト」）。運用中のサーバーは使えないので、Red Hat と AWS が公開しているコンテナー
# （UBI 8 と Amazon Linux 2023）を、WSL の使い捨てのフォルダーに広げ、その中の本物の rpm で、サーバーに
# 貼り付ける命令（docs/server-list.md から取り出したもの）を、そのまま動かす。確かめるのは、命令と、一覧への変換だけ。コンテナーの
# 中身は、サーバーに入っているものの代わりにはならない。更新済みの判定のテスト（tests\Test-RealUpdated.ps1）が使う、
# 古いコンテナーの一覧、dnf の答え、本物の rpm の版の比べも、ここで取る。
# 公開元の名前と件数は、実際の取得元から、収集のコードで新しく取った記録を使う。
#   (1) パッケージの数と名前が、dnf で別に数えたものと同じ。どのパッケージも、抜けない。
#   (2) 公開元の名前の「入っている」「入っていない」「決められない」が、dnf の数えた名前から、
#       テストが自分で分けたものと同じ。モジュールは、dnf のモジュールの一覧と同じ。
#   (3) 件数が、判定のコードを通さずに数えた値と、監視の開始の知らせの内訳の、両方と同じ。
#   (4) 2台分を合わせると、片方だけに入っているものも「入っている」になり、そのサーバーの名前が出る。
#   (5) httpd を消した後の一覧では、「入っていない」に移る。
#   (6) 切れたファイル、最後の行の無いファイル、OS の決まらないファイルが1つでもあるとき、ファイルや
#       調査の記録が無いときは、一覧を作らず、終了コード 2 で終わり、ファイルの名前か理由を出す。
#   (7) 対話の端末への貼り付け、(8) 改行と文字コードの印の変わったファイル。
#   (9) コンテナーと Flatpak を使っているかを、本物の podman と flatpak で確かめる。道具だけがある、root でない利用者が
#       使っている、消した後の3つで、「無い」「ある」「無い」になる。
#   (10) 本物の MySQL の接続部品6種類を、RPM、ファイルのまま、名前を変えた jar、WAR、EAR、1つにまとめた jar、Jenkins のプラグイン、
#       Python の zip、npm の部品の中の部品として置くと、どれも、設定に書ける名前と版で出る。開けない書庫は、part-unread に出る。
#       npm の部品は、ほかの部品の中のもの、pnpm がリンクで並べたもの、zip の中のものも、npm と pnpm が自分で答える一覧と、すべて同じ。
#       Log4j は、書庫の名前が、部品の名前で始まる別の名前でも、版の無い名前でも、名前と版が出る。setup.py で入れた Python の部品も出る。
#       RHEL 8 と Amazon Linux 2023 の両方で確かめる。
#   (11) OS の配布元が脆弱性を知らせない RPM だけが、rpm-other に出る。RHEL 8 に入れた AWS の SSM エージェントと、Amazon Linux 2023 の
#       Red Hat の、RHEL 8 とは別の製品の RPM と、補助の置き場（SPAL）の RPM は出て、Amazon Linux 2023 の基本の置き場の SSM エージェントと Corretto は出ない。
#       Web の公開フォルダーに置いた、本物の WordPress も出る。
#   (12) 動いている kernel（コンテナーの中では、WSL のもの）の部品が、kernel のファイルから別に数えたものと同じ。部品の表に無い
#       kernel なので、部品では絞らない。
#   (13) RHEL 8 系と Amazon Linux 2023 の、本物の kernel のパッケージを入れて、それが動いているものとして取った一覧（kernel の版だけを、
#       テストが当てはめる）で、部品と、いっしょに要る部品が、本物の modprobe の答えと同じ。この一覧は、tests\Test-RealServers.ps1 も使う。
# WSL と、その中の curl が要る。WSL には何も入れず、使ったフォルダーは消す。
#   動かし方: tests\Test-RealInstalledList.ps1 -Online
param([switch]$Online)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
if (-not $Online) {
    Write-Output '省略 Test-RealInstalledList（実際の取得元と、公開コンテナーの置き場につなぐので、手で -Online を付けて動かす）'
    return
}
. (Join-Path $PSScriptRoot 'Assert.ps1')
$entry = Join-Path $script:CWRepositoryRoot 'New-InstalledList.ps1'
Assert-CWTrue ([IO.File]::Exists($entry)) '一覧を作る入口（New-InstalledList.ps1）がある。'
. (Join-Path $script:CWRepositoryRoot 'src\Load.ps1')
. (Join-Path $PSScriptRoot 'RealCount.ps1')

# 公開コンテナーを取り、加える前（0）、加えた後（1）、消した後（2）の一覧を取るスクリプト。古いコンテナーでは、
# 古いまま（0）、一部だけ更新した後（1）。.dnf と .mod は、比べる相手。.done と .open は、dnf が答えた、
# 修正の入っている勧告と、入っていない勧告。.cmp は、本物の rpm が比べた版の組。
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
# まとめて入れる道具（pm2）は、ほとんどの部品が、部品の中にある。pnpm は、部品をリンクで並べる。比べる相手は、npm と pnpm の答え。
# npm は、pm2 の書き方のために、1つの部品に :INVALID を付けて、終了コード 1 で終わる
npm install --silent -g --prefix /opt/n pm2@5.4.3
(cd /opt/n && zip -qr /opt/n.zip lib)
npm install --silent -g --prefix /srv/pnpm pnpm@9.15.4
mkdir /opt/p
cd /opt/p
npm init -y > /dev/null
/srv/pnpm/bin/pnpm install --silent --store-dir /srv/pnpm/store express@4.17.1
{ npm ls -g --prefix /opt/n --all --parseable --long || true; /srv/pnpm/bin/pnpm ls --depth Infinity --parseable --long; } | grep /node_modules/ | sed 's/:[A-Z]*$//' > /lists/npm
for f in log4j-core log4j-core-agent-1.0; do cp /srv/w/WEB-INF/lib/log4j-core-2.14.1.jar /opt/a/$f.jar; done
get https://files.pythonhosted.org/packages/64/c2/b80047c7ac2478f9501676c988a5411ed5572f35d1beff9cae07d321512c/PyYAML-5.3.1.tar.gz | tar -xz -C /srv
(cd /srv/PyYAML-5.3.1 && python3.9 setup.py --without-libyaml install --prefix=/opt/y > /dev/null 2>&1)
echo 'jar ではない' > /opt/a/broken.jar
rm -rf /srv/rpm /srv/w /srv/s /srv/z /srv/app.war /srv/net.zip /srv/pnpm /srv/PyYAML-5.3.1
cd /lists
bash /command.sh || [ $? = 2 ]
echo '終わり parts'
INNER
  unshare --mount --pid --fork bash -c "mount -t proc proc '$root/proc'; for x in null zero random urandom; do touch '$root/dev/'\$x; mount --bind /dev/\$x '$root/dev/'\$x; done; chroot '$root' /bin/bash /parts.sh ${*:2}" || return 1
  cp "$root"/lists/*.txt "$OUT/$1.txt" && cp "$root/lists/npm" "$OUT/$1.npm"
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

# 対話の端末（bash）に、貼り付ける。端末のソフトと同じように、行の終わりを CR で送り、bash が求めれば、貼り付けの印で
# 囲む。正しい貼り付け（right と、文字コードの設定が無い plain、行の終わりが CRLF の crlf）と、壊れた貼り付け（途中で切れた cut、
# 行が落ちた drop、字が変わった garble、はじめの行が落ちた first）を行い、終了コードと、できたファイルの数を書く。
# .screen は、画面の終わり。合わなかったときに、原因を見るため。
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
    # WSL の中で、スクリプトを root で動かす。使い捨てのフォルダーの中に、chroot するため。
    param([Parameter(Mandatory = $true)][string]$Folder)
    Write-CWNewFile -Path (Join-Path $Folder 'command.sh') -Text ([regex]::Match((Read-CWText -Path (Join-Path $script:CWRepositoryRoot 'docs\server-list.md')), '(?s)## 貼り付ける命令\n\n```bash\n(.*?)```').Groups[1].Value)
    Write-CWNewFile -Path (Join-Path $Folder 'paste.py') -Text $script:paste
    Write-CWNewFile -Path (Join-Path $Folder 'linux.sh') -Text $script:linux
    $place = '/mnt/' + $Folder.Substring(0, 1).ToLowerInvariant() + $Folder.Substring(2).Replace('\', '/')
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = 'wsl.exe'
    $info.Arguments = '-u root -- bash "' + $place + '/linux.sh" "' + $place + '" "' + $place + '/command.sh"'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    return [Diagnostics.Process]::Start($info)
}

function ConvertTo-TestWords([string]$Text) {
    # 名前のそろえ方（7.3）を、部品を使わずに書いたもの。
    return [regex]::Replace($Text.ToLowerInvariant(), '[^a-z0-9]+', ' ').Trim()
}

function Read-TestDnf([string]$Path) {
    # dnf が数えたパッケージ。
    $list = [Collections.Generic.List[object]]::new()
    foreach ($line in (Read-CWText -Path $Path).Split("`n")) {
        if (-not $line) { continue }
        $parts = $line.Split('|')
        $list.Add([pscustomobject]@{ Name = $parts[0]; Source = $parts[1]; Version = $parts[2] })
    }
    return , $list.ToArray()
}

function Read-TestModules([string]$Path) {
    # dnf が示す、使っているモジュールの「名前:ストリーム」。
    $list = [Collections.Generic.List[string]]::new()
    foreach ($line in (Read-CWText -Path $Path).Split("`n")) { if ($line -match '^(\S+)\s+(\S+)\s.*\[e\]') { $list.Add($Matches[1] + ':' + $Matches[2]) } }
    return , $list.ToArray()
}

function Read-TestCounts([string]$Source) {
    # 公開元の名前 -> 関係する CVE と、通知の条件に当たる記録。5.1 の決まりを、判定のコードを使わずに書いた。
    $ranks = @{ Low = 1; Moderate = 2; Medium = 2; High = 3; Important = 3; Critical = 4 }
    $latest = @{}
    foreach ($name in @($Source, 'CISAKEV')) {
        $paths = @([IO.Directory]::GetFiles((Join-Path $data ('sites\' + $name)), '*.json'))
        [Array]::Sort($paths, [StringComparer]::Ordinal)
        $latest[$name] = (Read-CWJsonFile -Path $paths[0]).Value['Records']
    }
    if ($Source -ceq 'AmazonLinux2023') {
        # 修正版のまだ無いパッケージ（VEX）の行とスコアを、同じ CVE に合わせる。
        $open = (Read-TestSite $data 'AmazonLinuxVEX')['Records']
        foreach ($key in $open.Keys) {
            $rows = @($open[$key]['Rows'] | Where-Object { $_['Status'] -cne 'NotAffected' })
            if ($rows.Count -eq 0) { continue }
            if ($latest[$Source].ContainsKey($key)) { $rows = @($latest[$Source][$key]['Rows']) + $rows }
            $latest[$Source][$key] = @{ Rows = $rows; Ratings = @(); Scores = $open[$key]['Scores']; Description = ''; Open = $true }
        }
    }
    $counts = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($key in $latest[$Source].Keys) {
        $record = $latest[$Source][$key]
        $general = 0
        foreach ($rating in $record['Ratings']) { $general = [Math]::Max($general, $ranks[[string]$rating['Level']]) }
        $rank = 0
        $items = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($row in $record['Rows']) {
            if ($row['Status'] -ceq 'NotAffected') { continue }
            [void]$items.Add([string]$row['Item'])
            if ($row.ContainsKey('Level') -and $row['Level']) { $rank = [Math]::Max($rank, $ranks[[string]$row['Level']]) } else { $rank = [Math]::Max($rank, $general) }
        }
        # いちばん高いスコア。Amazon Linux 2023 では、NVD のスコアは、勧告と、修正版のまだ無い CVE に加える（5.1）。
        $keys = @([string]$key)
        if ($Source -ceq 'AmazonLinux2023' -and -not $record.ContainsKey('Open')) { $keys = @(); if ($key -like 'ALAS*') { $keys = @([regex]::Matches([string]$record['Description'], 'CVE-\d{4}-\d{4,}') | ForEach-Object { $_.Value }) } }
        $top = Get-TestTop $record['Scores'] $keys
        $exploited = $latest['CISAKEV'].ContainsKey($key) -and [bool]$latest['CISAKEV'][$key]['KevAdded']
        # 評価が Important 以上か、スコアが 7.0 以上（評価に関係なく）か、KEV。
        $problem = $rank -ge 3 -or $top -ge 7 -or $exploited
        foreach ($item in $items) {
            if (-not $counts.ContainsKey($item)) { $counts[$item] = @{ Cves = [Collections.Generic.HashSet[string]]::new(); Problems = [Collections.Generic.HashSet[string]]::new() } }
            if ($key -like 'CVE-*') { [void]$counts[$item].Cves.Add($key) }
            if ($problem) { [void]$counts[$item].Problems.Add($key) }
        }
    }
    return $counts
}

function Copy-TestList([string]$Folder, [Collections.IDictionary]$Names) {
    # サーバーの一覧のフォルダーを作る。Names は、置く名前 -> 取った一覧の名前。
    foreach ($name in $Names.Keys) { Write-CWNewFile -Path (Join-Path $Folder ($name + '.txt')) -Text (Read-CWText -Path (Join-Path $root ('wsl\' + $Names[$name] + '.txt'))) }
}

function Read-TestCsv([string]$Folder, [string]$Pattern) {
    $paths = @([IO.Directory]::GetFiles($Folder, $Pattern))
    Assert-CWEqual 1 $paths.Count ('一覧のファイルが1つある: ' + $Pattern)
    return , @(ConvertFrom-Csv -InputObject (Read-CWText -Path $paths[0]))
}

function Assert-TestSame([string[]]$Expected, [string[]]$Actual, [string]$Message) {
    # 2つの一覧が、順を問わず同じ。違うものを、知らせる。
    $left = [Collections.Generic.HashSet[string]]::new([string[]]@($Expected), [StringComparer]::Ordinal)
    $right = [Collections.Generic.HashSet[string]]::new([string[]]@($Actual), [StringComparer]::Ordinal)
    $missing = @($left | Where-Object { -not $right.Contains($_) } | Select-Object -First 10)
    $extra = @($right | Where-Object { -not $left.Contains($_) } | Select-Object -First 10)
    Assert-CWTrue ($missing.Count -eq 0 -and $extra.Count -eq 0) ($Message + ' 足りないもの: ' + ($missing -join '、') + '。余分なもの: ' + ($extra -join '、'))
}

function Test-TestLists {
    # 1つの OS の2つの CSV を、dnf の数えたものと、テストが自分で数えた件数に合わせる。
    param([string]$Label, [string]$Folder, [string]$System, [Collections.Generic.Dictionary[string, object]]$Counts, [object[]]$Packages, [string[]]$Modules)
    $installed = Read-TestCsv $Folder ($System + '_導入済みパッケージ_*.csv')
    $others = Read-TestCsv $Folder ($System + '_入っていない名前_*.csv')
    # (1) パッケージ。
    Assert-TestSame @($Packages | ForEach-Object { $_.Name + ' ' + $_.Version }) @($installed | ForEach-Object { $_.'パッケージ' + ' ' + $_.'版' }) ($Label + ' (1) パッケージと版が、dnf の数えたものと同じ。')
    # (2) 名前。
    $table = New-TestInstalled (@($Packages | ForEach-Object { $_.Name; $_.Source }) + $Modules)
    $in = [Collections.Generic.List[string]]::new()
    $unsure = [Collections.Generic.List[string]]::new()
    $out = [Collections.Generic.List[string]]::new()
    foreach ($item in $Counts.Keys) {
        switch (Get-TestKind $table $item) { 'Installed' { $in.Add($item) } 'Unsure' { $unsure.Add($item) } default { $out.Add($item) } }
    }
    $none = '（公開元の記録に無い）'
    $shown = @($installed | ForEach-Object { $_.'公開元の名前' } | Where-Object { $_ -cne $none } | ForEach-Object { $_ -split '、' })
    Assert-TestSame $in.ToArray() $shown ($Label + ' (2) 「入っている」公開元の名前。')
    Assert-TestSame $unsure.ToArray() @($others | Where-Object { $_.'区分' -ceq '決められない' } | ForEach-Object { $_.'名前' }) ($Label + ' (2) 「決められない」名前。')
    Assert-TestSame $out.ToArray() @($others | Where-Object { $_.'区分' -ceq '入っていない' } | ForEach-Object { $_.'名前' }) ($Label + ' (2) 「入っていない」名前。')
    # (3) 件数。
    foreach ($row in $others) {
        $count = $Counts[$row.'名前']
        Assert-CWEqual ([string]$count.Cves.Count + ' と ' + $count.Problems.Count) ($row.'関係する CVE' + ' と ' + $row.'通知の条件に当たる件数') ($Label + ' (3) ' + $row.'名前' + ' の件数。')
    }
    foreach ($row in $installed) {
        $cves = [Collections.Generic.HashSet[string]]::new()
        $problems = [Collections.Generic.HashSet[string]]::new()
        if ($row.'公開元の名前' -cne $none) { foreach ($name in ($row.'公開元の名前' -split '、')) { $cves.UnionWith([Collections.Generic.IEnumerable[string]]$Counts[$name].Cves); $problems.UnionWith([Collections.Generic.IEnumerable[string]]$Counts[$name].Problems) } }
        Assert-CWEqual ([string]$cves.Count + ' と ' + $problems.Count) ($row.'関係する CVE' + ' と ' + $row.'通知の条件に当たる件数') ($Label + ' (3) ' + $row.'パッケージ' + ' の件数。')
    }
    Write-Output ('確かめた: ' + $Label + 'の (1) から (3): パッケージ ' + $installed.Count + ' 個、入っている名前 ' + $in.Count + '、入っていない ' + $out.Count + '、決められない ' + $unsure.Count)
}

$root = New-CWTestFolder 'real-installed'
$data = Join-Path $root 'data'
$wslFolder = Join-Path $root 'wsl'
$wslLog = Join-Path $wslFolder 'wsl.log'
Write-Output ('公開コンテナーで一覧を取りながら、実際の取得元から収集する（記録の場所: ' + $root + '）')
$wsl = Start-TestWsl -Folder $wslFolder
$settingsPath = Join-Path $root 'settings.json'
Write-CWNewFile -Path $settingsPath -Text (ConvertTo-CWJson ([ordered]@{
            Products = @([ordered]@{ Name = 'RHEL 8'; Except = @() }, [ordered]@{ Name = 'Amazon Linux 2023'; Except = @() }); Software = @()
            ScoreChange = [ordered]@{ Notify = $true; Direction = 'Both'; MinimumDifference = 0.1; NotifyNewScorer = $true }
        }))
# NVD のスコアと、Amazon Linux の VEX は、実際に取った調査の記録を使う（tests\RealCount.ps1）。
Copy-TestNvd $data
Copy-TestVex $data
Read-TestNvd $data
$result = Invoke-CWCollection -DataDirectory $data -SettingsPath $settingsPath -Fetch $script:testReceive -Echo
Assert-CWEqual 0 $result.ExitCode '実際の取得元からの収集が、成功した。'
# GitHub の Windows では、これだけを動かして7分19秒かかった（2027-01-02）。ここでは、収集と同時に動くので、もっとかかる。
Assert-CWTrue ($wsl.WaitForExit(1800000)) '公開コンテナーでの一覧の取得が、30分で終わる。'
Assert-CWEqual 0 $wsl.ExitCode ('公開コンテナーで、命令が動いた。ログ: ' + $wslLog)
Write-Output ('確かめた: 公開コンテナーで、サーバーに貼り付ける命令を、そのまま動かした。' + (Read-CWText -Path $wslLog).Trim().Split("`n")[-1])

# 一覧を作る。1回目は、加える前と加えた後の2台分の RHEL 8 と、加えた後の Amazon Linux 2023。
# 2回目は、httpd を消した後。3回目は、1台だけ。別のプロセスで、同時に動かす。
$runs = [ordered]@{
    first  = [ordered]@{ 'rhel-old' = 'rhel-0'; 'rhel-web' = 'rhel-1'; 'amazon-web' = 'amazon-1' }
    second = [ordered]@{ 'rhel-web' = 'rhel-2'; 'amazon-web' = 'amazon-2' }
    single = [ordered]@{ 'amazon-web' = 'amazon-1' }
}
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

$rhelCounts = Read-TestCounts 'RedHat'
$amazonCounts = Read-TestCounts 'AmazonLinux2023'
$first = Join-Path $root 'out-first'
$second = Join-Path $root 'out-second'
$modules = Read-TestModules (Join-Path $wslFolder 'rhel-1.mod')
Assert-CWTrue ($modules -ccontains 'httpd:2.4' -and $modules -ccontains 'python39:3.9') '(2) 加えた後の RHEL 8 で、dnf がモジュールを示す（確かめが、意味を持つ）。'
$both = (Read-TestDnf (Join-Path $wslFolder 'rhel-0.dnf')) + (Read-TestDnf (Join-Path $wslFolder 'rhel-1.dnf'))
Test-TestLists -Label 'RHEL 8 の2台分' -Folder $first -System 'RHEL8' -Counts $rhelCounts -Packages $both -Modules $modules
Test-TestLists -Label 'Amazon Linux 2023' -Folder $first -System 'AmazonLinux2023' -Counts $amazonCounts -Packages (Read-TestDnf (Join-Path $wslFolder 'amazon-1.dnf')) -Modules @()
# dnf のモジュールの一覧は、httpd を消した後も httpd:2.4 を「使う」と示すので、消した後は、残した方だけを渡す。
Test-TestLists -Label 'httpd を消した後の RHEL 8' -Folder $second -System 'RHEL8' -Counts $rhelCounts -Packages (Read-TestDnf (Join-Path $wslFolder 'rhel-2.dnf')) -Modules @('python39:3.9')
Test-TestLists -Label 'httpd を消した後の Amazon Linux 2023' -Folder $second -System 'AmazonLinux2023' -Counts $amazonCounts -Packages (Read-TestDnf (Join-Path $wslFolder 'amazon-2.dnf')) -Modules @()

# (3) 監視の開始の知らせの内訳（名前ごとの件数の、多い順の10個）とも同じ。内訳は、その製品だけで見て、
# 通知の条件に当たるものを数える（7.4）。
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
Assert-CWEqual 20 $checked '(3) 2つの製品の内訳を、10個ずつ比べた。'

# (4) 片方だけに入っているもの。(5) 消したもの。
$rows = @(Read-TestCsv $first 'RHEL8_導入済みパッケージ_*.csv' | ForEach-Object { $_ } | Where-Object { $_.'パッケージ' -ceq 'httpd' })
Assert-CWEqual 1 $rows.Count '(4) 片方だけに入っている httpd が、2台分の一覧にある。'
Assert-CWEqual 'rhel-web' $rows[0].'入っているサーバー' '(4) httpd の入っているサーバーは、片方だけ。'
$rows = @(Read-TestCsv $first 'RHEL8_導入済みパッケージ_*.csv' | ForEach-Object { $_ } | Where-Object { $_.'パッケージ' -ceq 'openssl-libs' })
Assert-CWEqual 'rhel-old、rhel-web' $rows[0].'入っているサーバー' '(4) 両方に入っているものは、両方のサーバーの名前が出る。'
Assert-CWEqual 'openssl' $rows[0].'公開元の名前' '(4) openssl-libs の公開元の名前は、openssl。'
foreach ($pair in @(@('RHEL8', 'httpd:2.4'), @('AmazonLinux2023', 'httpd'))) {
    $before = @(Read-TestCsv $first ($pair[0] + '_入っていない名前_*.csv') | ForEach-Object { $_ } | Where-Object { $_.'名前' -ceq $pair[1] })
    $after = @(Read-TestCsv $second ($pair[0] + '_入っていない名前_*.csv') | ForEach-Object { $_ } | Where-Object { $_.'名前' -ceq $pair[1] })
    Assert-CWEqual 0 $before.Count ('(5) 入っている間は、「入っていない」に出ない: ' + $pair[1])
    Assert-CWEqual 1 $after.Count ('(5) 消した後は、「入っていない」に出る: ' + $pair[1])
}
$single = Join-Path $root 'out-single'
Assert-CWEqual 2 @([IO.Directory]::GetFiles($single)).Count '(4) 1台だけのときは、その OS の2つの一覧だけを作る。'
foreach ($pattern in @('AmazonLinux2023_導入済みパッケージ_*.csv', 'AmazonLinux2023_入っていない名前_*.csv')) {
    $texts = @(foreach ($place in @($first, $single)) { Read-CWText -Path ([IO.Directory]::GetFiles($place, $pattern)[0]) })
    Assert-CWEqual $texts[0] $texts[1] ('(4) 1台だけで作っても、ほかの OS と一緒に作ったときと同じ: ' + $pattern)
}
Write-Output '確かめた: (4) 2台分を合わせた一覧と、1台だけの一覧、(5) 消した後の一覧'

# (6) 使えないファイル。本物の一覧から、最後の行を除く、途中で切る、OS を示すパッケージの行を除く。
$script:refused = 0
function Assert-Refused([string]$Text, [string]$Records, [string]$Wanted, [string]$Label) {
    $script:refused++
    $folder = Join-Path $root ('lists-refused-' + $script:refused)
    [void][IO.Directory]::CreateDirectory($folder)
    if ($Text) {
        Copy-TestList $folder ([ordered]@{ 'amazon-web' = 'amazon-1' })
        Write-CWNewFile -Path (Join-Path $folder 'rhel-web.txt') -Text $Text
    }
    $target = Join-Path $root ('out-refused-' + $script:refused)
    $said = (& $entry -ListDirectory $folder -DataDirectory $Records -OutputDirectory $target 6>&1 | Out-String)
    Assert-CWEqual 2 $LASTEXITCODE ('(6) 終了コードは 2: ' + $Label)
    Assert-CWTrue (-not [IO.Directory]::Exists($target)) ('(6) 一覧を、1つも作らない: ' + $Label)
    Assert-CWTrue ($said.Contains($Wanted)) ('(6) 理由に「' + $Wanted + '」がある: ' + $Label + '。実際: ' + $said)
    Write-Output ('断った文（' + $Label + '）: ' + $said.Trim())
}
# 壊れた貼り付けは、結果のファイルを1つも作らない。
foreach ($name in @('rhel', 'rhelold', 'amazon', 'amazonold')) {
    $wanted = "right 0 1`nplain 0 1`ncrlf 0 1`ncut 130 0`ndrop 2 0`ngarble 2 0`nfirst 0`n"
    # はじめの行が落ちると、残りは入力待ちに読まれるだけで、何も動かない。終了コードは、画面の様子で変わるので、比べない。
    $told = [regex]::Replace((Read-CWText -Path (Join-Path $wslFolder ($name + '.paste'))), 'first \S+ ', 'first ')
    $screen = Join-Path $wslFolder ($name + '.paste.screen')
    if ($told -cne $wanted) { Write-Output ('端末の画面の終わり:' + [Environment]::NewLine + (Read-CWText -Path $screen)) }
    Assert-CWEqual $wanted $told ('(7) 対話の端末への貼り付け（名前、終了コード、できたファイルの数）: ' + $name)
}
Write-Output '確かめた: (7) 対話の端末への、正しい貼り付け3通りと、壊れた貼り付け4通り。4つのコンテナーで'
# 持ち出すときに、改行と文字コードの印が変わっても、同じに読む。
$path = Join-Path $root 'changed.txt'
Write-CWNewFile -Path $path -Text (Read-CWText -Path (Join-Path $wslFolder 'rhel-1.txt')).Replace("`n", "`r`n") -Bom
Assert-CWEqual (ConvertTo-CWJson (Read-CWServerFile -Path (Join-Path $wslFolder 'rhel-1.txt')).Updates) (ConvertTo-CWJson (Read-CWServerFile -Path $path).Updates) '(8) CRLF と BOM が付いても、同じに読む。'
foreach ($case in @(@('uses-0', 'None'), @('uses-1', 'Used'), @('uses-2', 'None'))) {
    $read = Read-CWServerFile -Path (Join-Path $wslFolder ($case[0] + '.txt'))
    Assert-CWTrue ($null -eq $read.Reason -and $read.Packages.Count -gt 0) ('(9) 使える一覧: ' + $case[0] + ' ' + $read.Reason)
    foreach ($kind in @('Container', 'Flatpak')) { Assert-CWEqual $case[1] $read.Uses[$kind] ('(9) ' + $case[0] + ' の ' + $kind) }
}
Write-Output '確かめた: (9) 本物の podman と flatpak の、使う前、root でない利用者が使っている間、消した後'
# (10) 置いた接続部品。名前、版、場所。
$wanted = @(
    'Connector/C++ 9.1.0 /usr/lib64/libmysqlcppconn', 'Connector/ODBC 26.10.0 /usr/lib64/libmyodbc26', 'Connector/Python 9.1.0 /usr/lib64/python3.9/site-packages/mysql/connector/version.py'
    'Connector/J 5.1.49 /opt/a/lib/old.jar', 'Connector/J 6.0.6 /opt/a/lib/middle.jar', 'Connector/J 8.0.33 /opt/a/lib/mysql.jar', 'Connector/J 9.1.0 /opt/a/app.ear!/app.war!/WEB-INF/lib/mysql-connector-j-9.1.0.jar'
    'Connector/J 9.1.0 /opt/a/shaded.jar', 'Connector/J 9.7.0 /opt/a/mysql-api.hpi!/WEB-INF/lib/mysql-connector-j-9.7.0.jar', 'Connector/NET 9.1.0 /opt/a/net/MySql.Data.dll'
    'Connector/Python 9.1.0 /opt/a/app.pyz', 'Connector/Node.js 8.0.35 /opt/a/node_modules/x/node_modules/@mysql/xdevapi/package.json'
)
# (11) 入れた RPM のうち、OS の配布元のものでないもの。
$others = @{
    rhelparts = @('amazon-ssm-agent', 'mysql-connector-c++', 'mysql-connector-odbc', 'mysql-connector-python3', 'openvswitch-selinux-extra-policy')
    amazonparts = @('mysql-connector-c++', 'mysql-connector-odbc', 'mysql-connector-python3', 'spal-release', 'spal-repo-cdn', 'tinyproxy')
}
foreach ($name in @('rhelparts', 'amazonparts')) {
    $label = '(10) ' + $name + ': '
    $read = Read-CWServerFile -Path (Join-Path $wslFolder ($name + '.txt'))
    Assert-CWTrue ($null -eq $read.Reason) ($label + '使える一覧。' + $read.Reason)
    $connectors = @($read.Software | Where-Object { $_[0] -ceq 'connector' })
    Assert-TestSame $wanted @($connectors | ForEach-Object { ($_[1..3] -join ' ') -creplace '(libmysqlcppconn|libmyodbc26)[^/]*$', '$1' }) ($label + '置いた接続部品が、すべて出る。')
    Assert-CWEqual $wanted.Count $connectors.Count ($label + '同じ接続部品を、2回出さない。')
    foreach ($line in $connectors) { Assert-CWTrue ($script:CWMySqlConnectors -ccontains $line[1] -and $line[2] -cmatch $script:CWMySqlConnectorVersion) ($label + '設定の接続部品に、そのまま書ける: ' + ($line -join ' ')) }
    $parts = @($read.Software | Where-Object { $_[0] -ceq 'java' -and $_[1] -clike 'log4j-core*' } | ForEach-Object { $_[1..3] -join ' ' })
    Assert-TestSame @(
        'log4j-core-2.14.1.jar  /opt/a/app.ear!/app.war!/WEB-INF/lib/log4j-core-2.14.1.jar', 'log4j-core 2.14.1 /opt/a/shaded.jar'
        'log4j-core.jar  /opt/a/log4j-core.jar', 'log4j-core 2.14.1 /opt/a/log4j-core.jar', 'log4j-core-agent-1.0.jar  /opt/a/log4j-core-agent-1.0.jar', 'log4j-core 2.14.1 /opt/a/log4j-core-agent-1.0.jar'
    ) $parts ($label + '書庫の中の Log4j も、名前を変えた書庫のものも出る。')
    # npm の部品。場所、名前、版。OS の配布元の RPM で入れた npm の中の部品は、出さない。
    $told = @((Read-CWText -Path (Join-Path $wslFolder ($name + '.npm'))).Trim().Split("`n"))
    $told += @($told -clike '/opt/n/*' -creplace '^/opt/n/', '/opt/n.zip!/')
    Assert-CWTrue (@($told -clike '/opt/n/*').Count -gt 100 -and @($told -clike '/opt/p/*').Count -gt 40) ($label + 'npm と pnpm が、部品を答える（確かめが、意味を持つ）: ' + $told.Count)
    $npm = @($read.Software | Where-Object { $_[0] -ceq 'npm' -and $_[3] -cnotlike '/opt/a/*' } | ForEach-Object { ($_[3] -creplace '/package\.json$', '') + ':' + $_[1] + '@' + $_[2] })
    Assert-TestSame $told $npm ($label + 'npm の部品が、部品の中のものと zip の中のものも、すべて出る。')
    Assert-CWEqual $told.Count $npm.Count ($label + '同じ npm の部品を、2回出さない。')
    $yaml = @($read.Software | Where-Object { $_[0] -ceq 'python' -and $_[3] -clike '/opt/y/*' } | ForEach-Object { $_[1..2] -join ' ' })
    Assert-TestSame @('PyYAML 5.3.1') $yaml ($label + 'setup.py で入れた Python の部品が出る。')
    $closed = @($read.Software | Where-Object { $_[0] -clike '*unread' } | ForEach-Object { $_[0] + ' ' + $_[3] })
    Assert-TestSame @('part-unread /opt/a/broken.jar') $closed ($label + '開けない書庫を、調べられなかったものとして出す。')
    Assert-CWTrue (@($read.Packages | Where-Object { $_.Name -ceq 'amazon-ssm-agent' }).Count -eq 1) ('(11) ' + $name + ': SSM エージェントが入っている。')
    Assert-TestSame $others[$name] @($read.Software | Where-Object { $_[0] -ceq 'rpm-other' } | ForEach-Object { $_[1] }) ('(11) ' + $name + ': OS の配布元が脆弱性を知らせない RPM だけが出る。')
    Assert-CWTrue (@($read.Software | Where-Object { $_[0] -ceq 'path' -and $_[3] -ceq '/var/www/html/wordpress' }).Count -eq 1) ('(11) ' + $name + ': Web の公開フォルダーに置いた WordPress が出る。')
}
Write-Output ('確かめた: (10) 2つの OS で、本物の接続部品 ' + $wanted.Count + ' 個ずつと、書庫の中の Log4j、npm の部品 ' + $told.Count + ' 個（ほかの部品の中、pnpm のリンク、zip の中）、setup.py で入れた Python の部品')
Write-Output '確かめた: (11) RHEL 8 に入れた AWS の RPM と Red Hat の別の製品の RPM、Amazon Linux 2023 の補助の置き場の RPM、公開フォルダーの WordPress'
Write-Output '確かめた: (8) 改行が CRLF で、BOM の付いた一覧'

# (12) 動いている kernel の部品。
$wanted = (Read-CWText -Path (Join-Path $wslFolder 'kernel.txt')).Split("`n")
foreach ($name in @('rhel-0', 'amazon-0', 'uses-0', 'rhelparts')) {
    $rows = [string[]]@((Read-CWText -Path (Join-Path $wslFolder ($name + '.txt'))) -split "`n# kernel`n")[1].Split("`n")
    $own = [string[]]@($rows | Where-Object { $_ -clike "part`t*" -and $_.Split("`t")[2] })
    $on = [string[]]@($rows | Where-Object { $_ -clike "part`t*" -and $_.Split("`t")[3] -ceq 'on' } | ForEach-Object { $_.Split("`t")[1] })
    Assert-CWEqual ($wanted[0].Trim() + ' と ' + $wanted[2]) ([string]$own.Length + ' と ' + @($rows | Where-Object { $_ -clike "option`t*" }).Count) ('(12) ' + $name + ': 部品と、組み込みの機能の数。')
    Assert-TestSame $wanted[1].Trim().Split(' ') $on ('(12) ' + $name + ': 動いている部品。')
    $kernel = (Read-CWServerFile -Path (Join-Path $wslFolder ($name + '.txt'))).Kernel
    Assert-CWTrue ($kernel.Reason -clike '*部品の表に無い') ('(12) ' + $name + ': 表に無い kernel なので、部品では絞らない: ' + $kernel.Reason)
}
Write-Output ('確かめた: (12) 動いている kernel の部品 ' + $wanted[0].Trim() + ' 個（動いているもの: ' + $wanted[1].Trim() + '）、組み込みの機能 ' + $wanted[2] + ' 個')
# (13) RHEL 8 系と Amazon Linux 2023 の kernel の部品。
foreach ($name in @('rhelkernel', 'amazonkernel')) {
    $list = Read-CWServerFile -Path (Join-Path $wslFolder ($name + '.txt'))
    Assert-CWTrue (-not $list.Reason -and -not $list.Kernel.Reason -and $list.Kernel.Strange.Length -eq 0) ('(13) ' + $name + ': 使える一覧で、動くことがある部品が、どれも表にある: ' + $list.Reason + $list.Kernel.Reason + ($list.Kernel.Strange -join '、'))
    # 大文字と小文字だけが違う部品（xt_TCPMSS と xt_tcpmss）があるので、@{ } は使わない。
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
    Assert-CWEqual ([int](Read-CWText -Path (Join-Path $wslFolder ($name + '.options')))) $options ('(13) ' + $name + ': 組み込みの機能の数。')
    $count = 0
    foreach ($line in (Read-CWText -Path (Join-Path $wslFolder ($name + '.deps'))).Trim().Split("`n")) {
        # modprobe の答え: その部品と、先に入れる部品のすべて。
        $words = [string[]]@($line.Replace('-', '_').Trim().Split(' '))
        $found = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $todo = [Collections.Generic.Stack[string]]::new()
        $todo.Push($words[0])
        while ($todo.Count -gt 0) {
            $one = $todo.Pop()
            if (-not $needs.ContainsKey($one) -and $called.ContainsKey($one)) { $one = $called[$one] }
            if ($needs.ContainsKey($one) -and $found.Add($one) -and $needs[$one]) { foreach ($other in $needs[$one].Split(' ')) { $todo.Push($other) } }
        }
        Assert-CWTrue ($needs.ContainsKey($words[0]) -and @($words | Where-Object { -not $found.Contains($_) }).Count -eq 0) ('(13) ' + $name + ': 書き出した一覧で、' + $words[0] + ' と、いっしょに要る部品が分かる: ' + ($words -join ' '))
        if ($list.Kernel.Parts.Contains($words[0])) { Assert-CWTrue (@($words | Where-Object { -not $list.Kernel.Parts.Contains($_) }).Count -eq 0) ('(13) ' + $name + ': ' + $words[0] + ' が動くことがあるので、いっしょに要る部品も、動くことがある: ' + ($words -join ' ')) }
        $count++
    }
    Assert-CWTrue ($count -eq $needs.Count -and $count -gt 800) ('(13) ' + $name + ': 部品の数: ' + $count + ' と ' + $needs.Count)
    Write-Output ('確かめた: (13) ' + $name + ': 部品 ' + $count + ' 個と、いっしょに要る部品が、modprobe の答えと同じ。動くことがある部品 ' + $list.Kernel.Parts.Count + ' 個')
}
$good = Read-CWText -Path (Join-Path $wslFolder 'rhel-1.txt')
$lines = $good.TrimEnd("`n").Split("`n")
$noEnd = ($lines[0..($lines.Length - 2)] -join "`n") + "`n"
$noSystem = [regex]::Replace((@($lines | Where-Object { $_ -notlike 'redhat-release*' }) -join "`n") + "`n", 'lines=\d+', ('lines=' + ($lines.Length - 2)))
$short = (@($lines | Where-Object { $_ -notlike 'bash*' }) -join "`n") + "`n"
Assert-Refused $noEnd $data 'rhel-web.txt' '最後の行が無い'
Assert-Refused $good.Substring(0, [int]($good.Length / 2)) $data 'rhel-web.txt' '途中で切れている'
Assert-Refused $good.Replace("`t", ' ') $data 'rhel-web.txt' 'タブが空白に変わっている'
Assert-Refused $short $data '行の数' '1行が抜けている'
Assert-Refused $noSystem $data 'rhel-web.txt' 'OS を示すパッケージが無い'
Assert-Refused '' $data '.txt' 'ファイルが1つも無い'
Assert-Refused $good (Join-Path $root 'no-data') 'Collect-CriticalWatch.ps1' '調査の記録が無い'
Write-Output '確かめた: (6) 使えないファイルがあるときと、記録が無いとき'

Write-Output ('合格 Test-RealInstalledList（PowerShell ' + $PSVersionTable.PSVersion + '）')
