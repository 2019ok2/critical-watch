#!/usr/bin/env python3
"""変えたファイルから、動かす「実際のデータでのテスト」を選ぶ。表は .github/real-tests.json。

手元で見る: python3 .github/select_tests.py --base origin/rebuild
.github/workflows/real.yml も、これで選ぶ。

表の読み方:
  everything  変えたら、すべてのテストを動かすファイル
  judging     変えたら、判定まで通すテスト（judges）を、すべて動かすファイル
  sources     取得元の名前（src/Investigate.ps1 の CWSiteLabels と同じ）と、その取得元だけを読むファイル
  offline     オフラインの全テスト（Test-CriticalWatch.ps1）が確かめるファイル
  pc          パソコンで動かすテスト（Test-RealTeams.ps1）が確かめるファイル
  untested    動かすテストが無いファイル
  tests       run = 動かし方。$OLD は、取得元が前に返した応答のフォルダー。needs = 先に要る記録。makes = ほかのテストが使う、作る記録。
              keep = その記録の控えを使い回す期間（strftime の形）。sources = 使う取得元。files = ほかに、変えたら動かすファイル。
              nvd = NVD から多く取るので、同時に2つ動かさない
どこにも無い PowerShell のファイルを変えたときは、すべてのテストを動かす。表に書き忘れて、確かめずに入ることを防ぐため。
"""
import argparse
import fnmatch
import glob
import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TABLE = '.github/real-tests.json'
RECORDS = ('scores', 'vex', 'lists')


def git(*words):
    return subprocess.run(['git', '-c', 'core.quotePath=false', *words], cwd=ROOT, check=True, capture_output=True).stdout.decode('utf-8')


def matched(path, patterns):
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)


def select(table, paths, before):
    """選んだテストの番号 -> 理由にしたファイル。before は、変える前の表。"""
    tests = table['tests']
    reasons = {}
    for path in paths:
        hit = set()
        for i, test in enumerate(tests):
            own = [test['run'].split()[0]] + test.get('files', []) + [pattern for source in test['sources'] for pattern in table['sources'][source]]
            if matched(path, own) or (test.get('judges') and matched(path, table['judging'])) or (path == TABLE and test not in before):
                hit.add(i)
        known = table['offline'] + table['pc'] + table['untested']
        if matched(path, table['everything']) or (not hit and path.endswith('.ps1') and not matched(path, known)):
            hit = set(range(len(tests)))
        for i in hit:
            reasons.setdefault(i, []).append(path)
    # 記録を作るテストを動かすなら、その記録を使うテストも動かす。
    for i, test in enumerate(tests):
        for need in test.get('needs', []):
            if i not in reasons and any(other.get('makes') == need and k in reasons for k, other in enumerate(tests)):
                reasons[i] = ['記録（%s）を作り直すため' % need]
    return reasons


def record_key(table, test):
    """記録の控えの名前。期間（keep）が過ぎるか、記録を作るファイルが変われば、作り直す。"""
    patterns = table['everything'] + test.get('files', []) + [pattern for source in test['sources'] for pattern in table['sources'][source]] + [test['run'].split()[0]]
    digest = hashlib.sha256()
    for path in git('ls-files').splitlines():
        if matched(path, patterns):
            with open(os.path.join(ROOT, path), 'rb') as source:
                digest.update(source.read())
    return '%s-%s-%s' % (test['makes'], datetime.now(timezone.utc).strftime(test['keep']), digest.hexdigest()[:16])


def check(table, run, folder):
    """動かしたテストが調べた取得元が、表の sources にすべてあるか。抜けると、その取得元を変えたときに、このテストが選ばれない。"""
    test = next(test for test in table['tests'] if test['run'] == run)
    known = set(test['sources']).union(*(other['sources'] for other in table['tests'] if other.get('makes') in test.get('needs', [])))
    used = set()
    for log in glob.glob(os.path.join(glob.escape(folder), '**', 'logs', '*.log'), recursive=True):
        with open(log, encoding='utf-8') as source:
            text = source.read()
        used.update(source for source in table['sources'] if source + ' の調査: ' in text)
    print('調べた取得元: ' + ('、'.join(sorted(used)) or '無い'))
    if used - known:
        raise SystemExit('%s の「%s」の sources に足す: %s' % (TABLE, test['name'], '、'.join(sorted(used - known))))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--base', help='比べる相手。分かれた所からの違いを見る（コミットしていないものも含む）')
    parser.add_argument('--every', action='store_true', help='すべてのテスト')
    parser.add_argument('--records', action='store_true', help='ほかのテストが使う記録だけ')
    parser.add_argument('--check', nargs=2, metavar=('RUN', 'FOLDER'), help='動かしたテストの記録（FOLDER）を見て、表の sources に抜けが無いかを確かめる')
    options = parser.parse_args()
    with open(os.path.join(ROOT, TABLE), encoding='utf-8') as source:
        table = json.load(source)
    if options.check:
        return check(table, *options.check)
    tests = table['tests']
    paths = []
    before = []
    if options.base:
        start = git('merge-base', options.base, 'HEAD').strip()
        paths = sorted(set((git('diff', '--name-only', '--no-renames', start) + git('ls-files', '--others', '--exclude-standard')).splitlines()))
        if git('ls-tree', start, TABLE):
            before = json.loads(git('show', start + ':' + TABLE))['tests']
    reasons = {i: ['すべて'] for i in range(len(tests))} if options.every else select(table, paths, before)

    # 選んだテストが使う記録も要る。作るテストを選んでいれば作り直し（new）、いなければ、控えを使う（控えの名前）。
    makers = {test['makes']: i for i, test in enumerate(tests) if 'makes' in test}
    wanted = set(reasons)
    if options.records:
        wanted |= set(makers.values())
    queue = list(wanted)
    while queue:
        for need in tests[queue.pop()].get('needs', []):
            if need in makers and makers[need] not in wanted:
                wanted.add(makers[need])
                queue.append(makers[need])
    outputs = {name: 'new' if makers[name] in reasons else record_key(table, tests[makers[name]]) if makers[name] in wanted else '' for name in RECORDS}
    chosen = [tests[i] for i in sorted(reasons) if 'makes' not in tests[i]]
    for name, flag in (('tests', False), ('nvd', True)):
        outputs[name] = json.dumps([{'name': test['name'], 'run': test['run'], 'old': 'old' in test.get('needs', [])} for test in chosen if test.get('nvd', False) == flag], ensure_ascii=False)
    outputs['old'] = str(options.records or any('old' in test.get('needs', []) for test in chosen)).lower()

    print('変えたファイル %d 個から、実際のデータでのテストを %d 個選んだ。\n' % (len(paths), len(reasons)))
    if reasons:
        print('| テスト | 動かし方 | 理由 |\n|---|---|---|')
        for i in sorted(reasons):
            print('| %s | `%s` | %s |' % (tests[i]['name'], tests[i]['run'], '、'.join(reasons[i][:3]) + (' など' if len(reasons[i]) > 3 else '')))
    kept = [tests[i]['name'] for i in sorted(wanted - set(reasons))]
    if kept:
        print('\nほかのテストが使う記録（控えがあれば、それを使う）: ' + ''.join('「%s」' % name for name in kept))
    for patterns, text in (('pc', '**パソコンで動かす: `tests\\Test-RealTeams.ps1 -Online`**（送り先が、パソコンに保存してあるため）'), ('untested', '**動かすテストが無い。実際の運用で確かめる**')):
        found = [path for path in paths if matched(path, table[patterns])]
        if found:
            print('\n%s: %s' % (text, '、'.join(found)))
    if 'GITHUB_OUTPUT' in os.environ:
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as target:
            target.writelines('%s=%s\n' % item for item in outputs.items())


if __name__ == '__main__':
    main()
