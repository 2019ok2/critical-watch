# 試し用。入れない。11月1日からの変更（2ページ以上）を1回読み、ページごとのいちばん新しい更新日時から、続きの問い合わせが何回、何ページになるかを数える。
import gzip, json, time, http.client, collections
from datetime import datetime, timedelta, timezone
last = 0.0; asked = 0
def ask(start, end, index):
    global last, asked
    for attempt in range(30):
        time.sleep(max(0, 7 - (time.time() - last)))
        link = http.client.HTTPSConnection('services.nvd.nist.gov', timeout=120)
        try:
            asked += 1
            link.request('GET', '/rest/json/cves/2.0?lastModStartDate=%s&lastModEndDate=%s&resultsPerPage=2000&startIndex=%d' % (start, end, index), headers={'User-Agent': 'CriticalWatch', 'Accept-Encoding': 'gzip'})
            r = link.getresponse(); body = r.read()
            if r.getheader('Content-Encoding') == 'gzip': body = gzip.decompress(body)
            if r.status != 200: print('HTTP', r.status, r.getheader('message'), flush=True); time.sleep(min(60, 5 * attempt)); continue
            d = json.loads(body)
        except Exception as e: print(type(e).__name__, e, flush=True); continue
        finally: link.close(); last = time.time()
        rows = [(x['cve']['id'], x['cve']['published'], x['cve']['lastModified']) for x in d['vulnerabilities']]
        want = min(2000, max(0, d['totalResults'] - index)); old = sum(1 for r in rows if r[2] < start[:23])
        if len(rows) == want and old == 0: return d['totalResults'], rows
        print('   そろっていない: 位置', index, '返った', len(rows), '合う件数', want, '範囲より前の更新日時', old, flush=True)
    raise SystemExit('そろわない')
text = lambda t: t.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (t.microsecond // 1000)
end = datetime.now(timezone.utc) - timedelta(minutes=5)
start = datetime(2026, 11, 1, tzinfo=timezone.utc)
began = time.time()
total, rows = ask(text(start), text(end), 0)
pages = {0: rows}; upper = total
while upper > 0:
    index = max(0, upper - 2000)
    count, rows = ask(text(start), text(end), index)
    if count != total: print('総件数が変わった', total, count)
    pages[index] = rows; upper = index
print('要求', asked, '回', round((time.time() - began) / 60, 1), '分。総件数', total)
for index in sorted(pages):
    rows = pages[index]; times = sorted(r[2] for r in rows)
    print('位置 %5d: 公開 %s から %s、更新日時 いちばん古い %s、真ん中 %s、新しい %s' % (index, min(r[1] for r in rows)[:10], max(r[1] for r in rows)[:10], times[0][:19], times[len(times) // 2][:19], times[-1][:23]))
# 一覧の並び順のまま、1件ずつにする。
seen = {}; order = []
for index in sorted(pages):
    for r in pages[index]:
        if r[0] not in seen: order.append(r[0])
        seen[r[0]] = max(seen.get(r[0], ''), r[2])
plus = lambda t: text(datetime.fromisoformat(t[:23] + '+00:00') + timedelta(milliseconds=1))[:23]
def rounds(begin, inclusive):
    at = begin; out = []
    while True:
        rest = [seen[i] for i in order if seen[i] >= at]
        if not rest: out.append((at, 0, 1)); break
        n = len(rest); cuts = []; upper = n
        while upper > 0: low = max(0, upper - 2000); cuts.append(rest[low:upper]); upper = low
        out.append((at, n, len(cuts) + (1 if len(cuts) > 1 else 0)))
        sure = min(max(c) for c in cuts)
        if inclusive: at = sure if sure > at else plus(at)
        else: at = plus(sure)
    return out
for begin in ('2026-11-01T00:00:00.000', '2026-11-15T00:00:00.000', '2026-12-01T00:00:00.000', '2026-12-15T00:00:00.000', '2026-12-24T00:00:00.000', '2026-12-31T00:00:00.000', '2027-01-01T00:00:00.000'):
    for name, inclusive in (('1ミリ秒の後から', False), ('その時刻から', True)):
        out = rounds(begin, inclusive)
        print('== %s からの %d 件、%s: 読み方 %d 段、要求 %d 回（1段目 %d 回）' % (begin[:10], out[0][1], name, len(out), sum(o[2] for o in out), out[0][2]))
        for at, n, asks in out: print('      ', at, n, '件', asks, '回')
# 同じミリ秒の記録。
groups = collections.Counter(seen.values())
print('同じミリ秒に2件以上ある時刻', sum(1 for v in groups.values() if v > 1), '、その記録', sum(v for v in groups.values() if v > 1), '件。多い順', groups.most_common(12))
recent = collections.Counter(v for v in seen.values() if v >= '2026-12-20')
print('12月20日から: 時刻', len(recent), '、2件以上', sum(1 for v in recent.values() if v > 1), '、多い順', recent.most_common(8))
days = collections.Counter(v[:10] for v in seen.values())
print('日ごとの件数', sorted(days.items()))
