# 試し用。入れない。NVD の応答が、今、そろっているかを、間を空けて何度か聞く。API とは別に配られている、変更分のファイルに、止まった後の変更があるかも見る。
import gzip, json, sys, time, http.client
from datetime import datetime, timedelta, timezone
def get(host, path):
    link = http.client.HTTPSConnection(host, timeout=120)
    try:
        link.request('GET', path, headers={'User-Agent': 'CriticalWatch', 'Accept-Encoding': 'gzip'})
        r = link.getresponse(); body = r.read()
        if r.getheader('Content-Encoding') == 'gzip' and not path.endswith('.gz'): body = gzip.decompress(body)
        return r.status, body, dict(r.getheaders())
    finally: link.close()
text = lambda t: t.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (t.microsecond // 1000)
turns, gap = int(sys.argv[1]), int(sys.argv[2])
start = '2027-01-02T08:17:00.000Z'
whole = old = 0
for turn in range(turns):
    if turn: time.sleep(gap)
    end = text(datetime.now(timezone.utc) - timedelta(minutes=5))
    try:
        status, body, heads = get('services.nvd.nist.gov', '/rest/json/cves/2.0?lastModStartDate=%s&lastModEndDate=%s&resultsPerPage=2000&startIndex=0' % (start, end))
        if status != 200: print(datetime.now(timezone.utc).strftime('%H:%M:%S'), 'HTTP', status, flush=True); continue
        d = json.loads(body)
    except Exception as e: print(type(e).__name__, e, flush=True); continue
    times = [x['cve']['lastModified'] for x in d['vulnerabilities']]; before = sum(1 for t in times if t < start[:23])
    fine = len(times) == d['totalResults'] and before == 0
    whole += fine; old += not fine
    print(datetime.now(timezone.utc).strftime('%H:%M:%S'), 'そろっている' if fine else 'そろっていない', '総件数', d['totalResults'], '返った', len(times), '始めより前', before, 'いちばん新しい', max(times, default='無い'), flush=True)
print('== そろっている', whole, '、そろっていない', old)
status, body, heads = get('nvd.nist.gov', '/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz')
print('変更分のファイル: HTTP', status, 'Last-Modified', heads.get('Last-Modified') or heads.get('last-modified'), len(body), 'バイト')
if status == 200:
    d = json.loads(gzip.decompress(body)); times = sorted(x['cve']['lastModified'] for x in d['vulnerabilities'])
    late = [t for t in times if t >= start[:23]]
    print('作成', d['timestamp'], '件数', d['totalResults'], '更新日時', times[0], 'から', times[-1], '。08:17 から後の変更', len(late), '件')
    if late:
        time.sleep(7)
        status, body, heads = get('services.nvd.nist.gov', '/rest/json/cves/2.0?lastModStartDate=%s&lastModEndDate=%sZ&resultsPerPage=1&startIndex=0' % (start, times[-1]))
        if status == 200: print('同じ範囲の、API の総件数', json.loads(body)['totalResults'])
