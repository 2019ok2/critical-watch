# 試し用。入れない。NVD の API が直ったかを、間を空けて見る。1回に3つ聞き（7秒おき）、1つでもそろった回が、2回続けば終わる（直し始めた機械があれば、20回のうちには、そろうので）。
import gzip, http.client, json, sys, time
from datetime import datetime, timedelta, timezone
turns, gap = int(sys.argv[1]), int(sys.argv[2])
start = '2027-01-02T08:17:00.000Z'
def ask():
    end = (datetime.now(timezone.utc) - timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    link = http.client.HTTPSConnection('services.nvd.nist.gov', timeout=60)
    try:
        link.request('GET', '/rest/json/cves/2.0?lastModStartDate=%s&lastModEndDate=%s&resultsPerPage=2000&startIndex=0' % (start, end), headers={'User-Agent': 'CriticalWatch', 'Accept-Encoding': 'gzip'})
        r = link.getresponse(); body = r.read()
        if r.status != 200: return 'HTTP %d' % r.status
        d = json.loads(gzip.decompress(body) if r.getheader('Content-Encoding') == 'gzip' else body)
    except Exception as e: return type(e).__name__
    finally: link.close()
    times = [x['cve']['lastModified'] for x in d['vulnerabilities']]
    if len(times) == d['totalResults'] and min(times, default=start) >= start[:23]: return 'そろった'
    return '古い（%d 件のうち %d 件）' % (d['totalResults'], len(times))
good = 0
for turn in range(turns):
    if turn: time.sleep(gap)
    said = []
    for one in range(3):
        if one: time.sleep(7)
        said.append(ask())
    good = good + 1 if 'そろった' in said else 0
    print(datetime.now(timezone.utc).strftime('%m-%d %H:%M:%S'), ' / '.join(said), flush=True)
    if good == 2: print('直り始めた'); break
