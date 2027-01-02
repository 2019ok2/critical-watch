# 試し用。入れない。NVD の機械の1つが、ある時刻で止まったとして、どの止まり方なら、収集が気づかずに変更を見逃すかを、本物の変更の履歴で数える。
# 直す前: 件数だけを見る。直した後: 件数と、期間の始めより前の更新日時を見る。
import gzip, json, time, http.client, collections
from datetime import datetime, timedelta, timezone
last = 0.0
def ask(start, end, index):
    global last
    for attempt in range(12):
        time.sleep(max(0, 7 - (time.time() - last)))
        link = http.client.HTTPSConnection('services.nvd.nist.gov', timeout=120)
        try:
            link.request('GET', '/rest/json/cvehistory/2.0?changeStartDate=%s&changeEndDate=%s&resultsPerPage=5000&startIndex=%d' % (start, end, index), headers={'User-Agent': 'CriticalWatch', 'Accept-Encoding': 'gzip'})
            r = link.getresponse(); body = r.read()
            if r.getheader('Content-Encoding') == 'gzip': body = gzip.decompress(body)
            if r.status != 200: print('HTTP', r.status, r.getheader('message')); continue
            d = json.loads(body)
        except Exception as e: print(type(e).__name__, e); continue
        finally: link.close(); last = time.time()
        n = len(d['cveChanges']); want = min(5000, max(0, d['totalResults'] - index))
        print('位置', index, '総件数', d['totalResults'], '返った', n, '合う件数', want, flush=True)
        if n == want: return d
    raise SystemExit('そろわない')
begin = datetime(2026, 12, 11, tzinfo=timezone.utc)
now = datetime.now(timezone.utc) - timedelta(minutes=5)
f = lambda t: t.strftime('%Y-%m-%dT%H:%M:%S.000Z')
events = []; index = 0
while True:
    d = ask(f(begin), f(now), index)
    events += [(x['change']['created'][:23], x['change']['cveId'], x['change']['eventName']) for x in d['cveChanges']]
    index += 5000
    if index >= d['totalResults']: break
events = sorted(set(events))
print('変更', len(events), 'CVE', len({c for t, c, n in events}))
print(collections.Counter(n for t, c, n in events).most_common(12))
at = lambda text: datetime.fromisoformat(text + '+00:00')
rows = [(at(t), c, n) for t, c, n in events]
# 収集の予定: 平日の日本時間の 10時、12時、14時、16時。期間は、前の回の5分前から、この回の5分前まで。
ends = []
day = datetime(2026, 12, 14, tzinfo=timezone.utc)
while day < now:
    if day.weekday() < 5: ends += [day.replace(hour=h) - timedelta(minutes=5) for h in (1, 3, 5, 7)]
    day += timedelta(days=1)
ends = [e for e in ends if e <= now]
step = timedelta(minutes=1)
table = collections.defaultdict(lambda: [0, 0, 0, 0]); shown = []
for p, e in zip(ends, ends[1:]):
    inside = [(t, c, n) for t, c, n in rows if p <= t <= e]
    fresh = {c: t for t, c, n in reversed(inside) if n == 'New CVE Received'}
    kind = '2時間' if e - p <= timedelta(hours=2) else '夜と休みの日をまたぐ'
    s = p; run = 0
    while s < e:
        later = {c for t, c, n in inside if t > s}
        earlier = {c for t, c, n in inside if t <= s}
        row = table[kind]; row[0] += 1
        if later:
            row[1] += 1
            if not any(c in fresh and fresh[c] > s for c in later): row[2] += 1
            if later <= earlier:
                row[3] += 1; run += 1
        s += step
    if run: shown.append((e.strftime('%m-%d %H:%M'), run, '分。最後の変更', max(t for t, c, n in inside).strftime('%H:%M:%S')))
for kind, (all_, some, before, after) in table.items():
    print(kind, '止まる時刻', all_, '分のうち、後に変更がある', some, '分。気づかない: 直す前', before, '分、直した後', after, '分')
for row in shown: print('直した後も気づかない', *row)
