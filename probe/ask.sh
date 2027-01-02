#!/bin/bash
# 試し用。入れない。NVD の応答が古いのは、取得方法のせいかを、curl だけで、条件を1つずつ変えて確かめる。リポジトリのコードは使わない。
T=$(mktemp -d); A=https://services.nvd.nist.gov/rest/json/cves/2.0; F=https://nvd.nist.gov/feeds/json/cve/2.0
now() { date -u +%H:%M:%S; }
curl -sS -A CriticalWatch -D $T/fh -o $T/f.gz $F/nvdcve-2.0-modified.json.gz; gzip -dc $T/f.gz > $T/f.json; grep -i '^last-modified' $T/fh
# 範囲の終わりは、ファイルにある、いちばん新しい更新日時。同じ範囲を、ファイルと API で比べる。
read S E < <(python3 -I - $T/f.json <<'P'
import json,sys
r=[x['cve'] for x in json.load(open(sys.argv[1]))['vulnerabilities']]
print('2027-01-02T08:17:00.000', max(c['lastModified'] for c in r))
P
)
cat > $T/show.py <<'P'
import json,sys
f,body,s,e,name,code,ip,ver=sys.argv[1:9]
try: d=json.load(open(body))
except Exception as x: print(name,'| HTTP',code,'|',ip,'| JSON でない',open(body,errors='replace').read(120).replace('\n',' ')); sys.exit()
F={x['cve']['id']:x['cve'] for x in json.load(open(f))['vulnerabilities']}
v=[x['cve'] for x in d.get('vulnerabilities',[])]; t=[c['lastModified'] for c in v]
same=sum(1 for c in v if c['id'] in F and F[c['id']]['lastModified']==c['lastModified']); old=sum(1 for c in v if c['id'] in F and F[c['id']]['lastModified']>c['lastModified'])
print(name,'| HTTP',code,'h'+ver,'|',ip,'| 総件数',d.get('totalResults'),'返った',len(v),'| いちばん新しい',max(t,default='無い'),'| 範囲より前',sum(1 for x in t if x<s),'| ファイルと同じ',same,'ファイルより古い',old,'| 応答の時刻',d.get('timestamp'),flush=True)
P
ask() { # 名前 URL [curl の追加の引数…]
  local n=$1 u=$2; shift 2; sleep 7
  local w; w=$(curl -sS --compressed -m 90 -D $T/h -o $T/b -w '%{http_code} %{remote_ip} %{http_version}' -A CriticalWatch "$@" "$u" 2>$T/err) || w="失敗 - -"
  python3 -I $T/show.py $T/f.json $T/b $S $E "$(now) $n" $w
}
base="lastModStartDate=${S}Z&lastModEndDate=${E}Z"
python3 -I - $T/f.json $S $E <<'P'
import json,sys
from collections import Counter
f,s,e=sys.argv[1:]; d=json.load(open(f)); r=[x['cve'] for x in d['vulnerabilities'] if s<=x['cve']['lastModified']<=e]
print('== ファイル（作成',d['timestamp'],'米国東部）: 範囲',s,'から',e,'まで',len(r),'件。状態',dict(Counter(c['vulnStatus'] for c in r)),'新しく公開',sum(c['published']>=s for c in r),'件')
P
echo '== もとの形（2回ずつ、あいだにはさむ）'
ask 'もとの形' "$A?$base&resultsPerPage=2000&startIndex=0"
echo '-- 応答のヘッダー'; grep -iE '^(HTTP|date|age|x-cache|via|server|cache-control|etag|last-modified|apikey|message|x-)' $T/h
echo '== 日時の書き方'
ask '時差なし' "$A?lastModStartDate=$S&lastModEndDate=$E"
ask '+00:00' "$A?lastModStartDate=${S}%2B00:00&lastModEndDate=${E}%2B00:00"
ask '米国東部 -05:00' "$A?lastModStartDate=2027-01-02T03:17:00.000-05:00&lastModEndDate=$(python3 -c "from datetime import *;print((datetime.fromisoformat('$E')-timedelta(hours=5)).strftime('%Y-%m-%dT%H:%M:%S.%f')[:23])")-05:00"
ask 'ミリ秒なし' "$A?lastModStartDate=2027-01-02T08:17:00Z&lastModEndDate=${E%.*}Z"
echo '== 範囲の幅と、終わり'
ask '終わりを今より先' "$A?lastModStartDate=${S}Z&lastModEndDate=2027-01-03T23:59:59.000Z"
ask '1時間だけ（13時台）' "$A?lastModStartDate=2027-01-02T13:00:00.000Z&lastModEndDate=2027-01-02T14:30:00.000Z"
ask '1日前から' "$A?lastModStartDate=2027-01-01T08:17:00.000Z&lastModEndDate=${E}Z"
ask '故障の前の1日（12月30日）' "$A?lastModStartDate=2026-12-30T00:00:00.000Z&lastModEndDate=2026-12-30T23:59:59.999Z"
echo '== ページ'
ask '1ページ 100件' "$A?$base&resultsPerPage=100&startIndex=0"
ask '1ページ 20件、50件目から' "$A?$base&resultsPerPage=20&startIndex=50"
ask 'ページの指定なし' "$A?$base"
ask 'もとの形（2回目）' "$A?$base&resultsPerPage=2000&startIndex=0"
echo '== 絞り込み'
ask 'noRejected' "$A?$base&noRejected"
ask '重大だけ v3' "$A?$base&cvssV3Severity=CRITICAL"
ask '公開日で（pub）' "$A?pubStartDate=${S}Z&pubEndDate=${E}Z"
echo '== 送り方'
ask 'UA curl' "$A?$base" -A "curl/8.5.0"
ask 'UA ブラウザー風' "$A?$base" -A "Mozilla/5.0"
ask '圧縮なし' "$A?$base" -H 'Accept-Encoding: identity'
ask 'HTTP/1.1' "$A?$base" --http1.1
ask 'キャッシュを使わない' "$A?$base&resultsPerPage=1999" -H 'Cache-Control: no-cache' -H 'Pragma: no-cache'
sleep 40; ask '40秒あけて' "$A?$base"
echo '== 接続先の IP'
for ip in $(getent ahostsv4 services.nvd.nist.gov | awk '{print $1}' | sort -u | head -4); do ask "IP $ip" "$A?$base" --resolve services.nvd.nist.gov:443:$ip; done
echo '== cveId で1件ずつ。ファイルにある、新しく公開されたもの3件と、前からあって変わったもの3件'
python3 -I - $T/f.json $S $E > $T/ids <<'P'
import json,sys
f,s,e=sys.argv[1:]; r=[x['cve'] for x in json.load(open(f))['vulnerabilities'] if s<=x['cve']['lastModified']<=e]
new=sorted((c for c in r if c['published']>=s),key=lambda c:c['published']); old=sorted((c for c in r if c['published']<s),key=lambda c:c['lastModified'])
pick=lambda l:[l[0],l[len(l)//2],l[-1]] if len(l)>2 else l
for k,l in (('新しい',pick(new)),('変わった',pick(old))):
    for c in l: print(k,c['id'],c['lastModified'],c['vulnStatus'].replace(' ','_'))
P
while read k id m st; do echo "ファイル: $k $id 更新 $m $st"; ask "cveId $id" "$A?cveId=$id"; ask "cveId $id 2回目" "$A?cveId=$id"; done < $T/ids
echo '== 変更の履歴の API（CVE Change History）'
sleep 7; curl -sS --compressed -m 90 -A CriticalWatch -o $T/b "https://services.nvd.nist.gov/rest/json/cvehistory/2.0?changeStartDate=${S}Z&changeEndDate=${E}Z" -w 'HTTP %{http_code}\n'
python3 -I - $T/b <<'P'
import json,sys
try: d=json.load(open(sys.argv[1]))
except Exception as x: print('JSON でない'); sys.exit()
c=[x['change'] for x in d['cveChanges']]; print('総件数',d['totalResults'],'返った',len(c),'いちばん新しい',max((x['created'] for x in c),default='無い'),'CVE の数',len({x['cveId'] for x in c}))
P
echo '== 人が見るページ'
while read k id m st; do sleep 7; curl -sSL -m 60 -A 'Mozilla/5.0' -o $T/p -w "$id HTTP %{http_code} " https://nvd.nist.gov/vuln/detail/$id; python3 -I - $T/p <<'P'
import re,sys
t=re.sub(r'<[^>]+>',' ',open(sys.argv[1],errors='replace').read()); t=re.sub(r'\s+',' ',t)
m=re.search(r'NVD Last Modified:?\s*([0-9/]+)',t); n=re.search(r'CVE ID Not Found|cannot be found',t); print('Last Modified',m and m.group(1),'見つからない' if n else '')
P
done < $T/ids
echo '== 公式の告知'
for u in https://nvd.nist.gov/ https://nvd.nist.gov/general/news https://nvd.nist.gov/developers https://www.nist.gov/itl/nvd; do sleep 3; echo "-- $u"; curl -sSL -m 60 -A 'Mozilla/5.0' -o $T/p -w 'HTTP %{http_code}\n' $u; python3 -I - $T/p <<'P'
import html,re,sys
t=open(sys.argv[1],errors='replace').read(); t=re.sub(r'(?s)<(script|style)\b.*?</\1>',' ',t); t=html.unescape(re.sub(r'<[^>]+>','\n',t))
L=[re.sub(r'\s+',' ',x).strip() for x in t.split('\n')]; L=[x for x in L if x]
for i,x in enumerate(L):
    if re.search(r'202[67]|outage|maintenance|degrad|unavailab|delay|stale|disrupt|incident|known issue|intermittent|experienc',x,re.I): print('  ',x[:300])
P
done | head -120
