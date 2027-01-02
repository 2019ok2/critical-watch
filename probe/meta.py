# 試し用。NVD の変更分のファイルが、何時間おきに作り直されるかを、説明のファイル（.meta。数百バイト）だけで見る。API には聞かない。
import sys, time, urllib.request
from datetime import datetime, timezone
turns, gap = int(sys.argv[1]), int(sys.argv[2])
last = None
for turn in range(turns):
    if turn: time.sleep(gap)
    try:
        request = urllib.request.Request('https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta', headers={'User-Agent': 'CriticalWatch'})
        with urllib.request.urlopen(request, timeout=60) as response: text = response.read().decode('utf-8', 'replace').split()
    except Exception as e: text = [type(e).__name__, str(e)]
    if text[:1] != last: print(datetime.now(timezone.utc).strftime('%m-%d %H:%M:%S'), '変わった' if last else '初め', text[:4], flush=True)
    last = text[:1]
print('終わり', datetime.now(timezone.utc).strftime('%m-%d %H:%M:%S'))
