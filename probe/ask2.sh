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
one() { # 名前 URL [curl の追加の引数…]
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

# HTTP 503 は、答えではないので、10秒ずつ空けて、6回まで聞き直す。
ask() { local o i; for i in 1 2 3 4 5 6; do o=$(one "$@"); echo "$o"; case "$o" in *'HTTP 200'*) return;; esac; sleep 10; done; }
ask 'もとの形' "$A?$base&resultsPerPage=2000&startIndex=0"
echo '-- 応答のヘッダー'; cat $T/h
ask 'noRejected' "$A?$base&noRejected"
ask 'もとの形' "$A?$base&resultsPerPage=2000&startIndex=0"
ask '重大だけ v3' "$A?$base&cvssV3Severity=CRITICAL"
ask '+00:00' "$A?lastModStartDate=${S}%2B00:00&lastModEndDate=${E}%2B00:00"
ask '1日前から' "$A?lastModStartDate=2027-01-01T08:17:00.000Z&lastModEndDate=${E}Z"
ask '12月30日だけ（止まる前の変更）' "$A?lastModStartDate=2026-12-30T00:00:00.000Z&lastModEndDate=2026-12-30T23:59:59.999Z"
ask '12月1日から（39日。最後のページの手前まで）' "$A?lastModStartDate=2026-12-20T00:00:00.000Z&lastModEndDate=${E}Z&resultsPerPage=2000&startIndex=0"
ask 'cveId CVE-2026-160316' "$A?cveId=CVE-2026-160316"
ask 'cveId 故障の前からあり、変わっていないもの（CVE-2021-44228）' "$A?cveId=CVE-2021-44228"
echo '== PC の 20:51 の収集（137件のうち89件）を、ファイルで説明できるか'
python3 -I - $T/f.json <<'P'
import json,sys
from collections import Counter
r=[x['cve'] for x in json.load(open(sys.argv[1]))['vulnerabilities']]
a='2027-01-01T22:14:00.000'; b='2027-01-02T11:46:30.000'
w=[c for c in r if a<=c['lastModified']<=b]
print('ファイルの中で、1月1日 22:14 から 1月2日 11:46 までに変わったもの',len(w),'件。そのうち 08:17 から後に公開されたもの',sum(c['published']>='2027-01-02T08:17' for c in w),'件、その前に公開されたもの',sum(c['published']<'2027-01-02T08:17' for c in w),'件。取り下げ',sum(c['vulnStatus']=='Rejected' for c in w),'件')
P
echo '== 人が見るページ'
for id in CVE-2027-26875 CVE-2026-138861; do sleep 7; curl -sSL -m 60 -A 'Mozilla/5.0' -o $T/p -w "$id HTTP %{http_code} %{size_download} バイト\n" https://nvd.nist.gov/vuln/detail/$id; python3 -I - $T/p <<'P'
import html,re,sys
t=open(sys.argv[1],errors='replace').read(); t=re.sub(r'(?s)<(script|style)\b.*?</\1>',' ',t); t=re.sub(r'\s+',' ',html.unescape(re.sub(r'<[^>]+>',' ',t)))
print(t[:300]); 
for m in re.finditer(r'(?i)last modified|published date|not found|received',t): print('  …',t[max(0,m.start()-60):m.end()+80])
P
done 2>&1 | head -40
