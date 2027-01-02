# 試し用。入れない。平日の収集の2時間の範囲に、新しい CVE が1つも無く、変更だけがあることが、どのくらいあるかを数える。
import gzip, json, time, http.client, collections
from datetime import datetime, timedelta, timezone
last = 0.0
def ask(start, end, index):
    global last
    for attempt in range(12):
        time.sleep(max(0, 7 - (time.time() - last)))
        link = http.client.HTTPSConnection('services.nvd.nist.gov', timeout=120)
        try:
            link.request('GET', '/rest/json/cves/2.0?lastModStartDate=%s&lastModEndDate=%s&resultsPerPage=2000&startIndex=%d' % (start, end, index), headers={'User-Agent': 'CriticalWatch', 'Accept-Encoding': 'gzip'})
            r = link.getresponse(); body = r.read()
            if r.getheader('Content-Encoding') == 'gzip': body = gzip.decompress(body)
            if r.status != 200: print('HTTP', r.status); continue
            d = json.loads(body)
        except Exception as e: print(type(e).__name__, e); continue
        finally: link.close(); last = time.time()
        n = len(d['vulnerabilities']); want = min(2000, max(0, d['totalResults'] - index)); old = sum(x['cve']['lastModified'] < start[:-1] for x in d['vulnerabilities'])
        print('位置', index, '総件数', d['totalResults'], '返った', n, '合う件数', want, '変わる前の中身', old, flush=True)
        if n == want and not old: return d
    raise SystemExit('そろわない')
now = datetime.now(timezone.utc) - timedelta(minutes=5)
start = datetime(2026, 12, 14, tzinfo=timezone.utc)
f = lambda t: t.strftime('%Y-%m-%dT%H:%M:%S.000Z')
rows = {}; index = 0
while True:
    d = ask(f(start), f(now), index)
    for x in d['vulnerabilities']: rows[x['cve']['id']] = (x['cve']['published'][:19], x['cve']['lastModified'][:19])
    index += 2000
    if index >= d['totalResults']: break
print('記録', len(rows))
count = collections.Counter(); shown = []
day = start
while day < now:
    jst = day + timedelta(hours=9)
    if jst.weekday() < 5:
        for hour in (3, 5, 7):   # 日本時間の 12時、14時、16時の収集。前の収集から2時間の範囲
            b = day.replace(hour=hour) - timedelta(minutes=5); a = b - timedelta(hours=2)
            if b > now: continue
            s, e = a.strftime('%Y-%m-%dT%H:%M:%S'), b.strftime('%Y-%m-%dT%H:%M:%S')
            new = sum(s <= p <= e for p, m in rows.values()); changed = sum(s <= m <= e and p < s for p, m in rows.values())
            kind = '新しい CVE がある' if new else ('変更だけ' if changed else '何も無い')
            count[kind] += 1; shown.append((e, new, changed, kind))
    day += timedelta(days=1)
for row in shown: print(*row)
print(dict(count))
