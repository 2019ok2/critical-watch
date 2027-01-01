#!/usr/bin/env python3
"""変えたファイルから、動かす「実際のデータでのテスト」を選ぶ。表は .github/real-tests.json。

手元で見る: python3 .github/select_tests.py --base origin/rebuild
.github/workflows/real.yml も、これで選ぶ。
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
RECORDS = ('scores', 'vex', 'lists')


def git(*words):
    return subprocess.run(['git', '-c', 'core.quotePath=false', *words], cwd=ROOT, check=True, capture_output=True).stdout.decode('utf-8').splitlines()


def matched(path, patterns):
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)


def select(table, paths):
    """選んだテストの番号 -> 理由にしたファイル。表に無い PowerShell のファイルなら、すべてを選ぶ。表に書き忘れて、確かめずに入ることを防ぐため。"""
    reasons = {}
    for path in paths:
        if matched(path, table['pc'] + table['offline']):
            continue
        hit = [i for i, test in enumerate(table['tests']) if matched(path, test['files'])]
        if matched(path, table['all']) or (not hit and path.endswith('.ps1')):
            hit = range(len(table['tests']))
        for i in hit:
            reasons.setdefault(i, []).append(path)
    return reasons


def record_key(test):
    """記録の控えの名前。週が変わるか、その記録を作るファイルが変われば、作り直す。"""
    digest = hashlib.sha256()
    for path in sorted(path for pattern in test['files'] for path in glob.glob(os.path.join(ROOT, pattern))):
        with open(path, 'rb') as source:
            digest.update(source.read())
    return '%s-%s-%s' % (test['makes'], datetime.now(timezone.utc).strftime('%G-%V'), digest.hexdigest()[:16])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--base', help='比べる相手。分かれた所からの違いを見る（コミットしていないものも含む）')
    parser.add_argument('--every', action='store_true', help='すべてのテスト')
    parser.add_argument('--records', action='store_true', help='ほかのテストが使う記録だけ')
    options = parser.parse_args()
    with open(os.path.join(ROOT, '.github', 'real-tests.json'), encoding='utf-8') as source:
        table = json.load(source)
    tests = table['tests']
    paths = []
    if options.base:
        start = git('merge-base', options.base, 'HEAD')[0]
        paths = sorted(set(git('diff', '--name-only', '--no-renames', start) + git('ls-files', '--others', '--exclude-standard')))
    reasons = {i: ['すべて'] for i in range(len(tests))} if options.every else select(table, paths)

    # 選んだテストが使う記録も要る。その記録を作るテストが選ばれていれば作り直し（new）、いなければ、控えを使う（控えの名前）。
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
    outputs = {name: 'new' if makers[name] in reasons else record_key(tests[makers[name]]) if makers[name] in wanted else '' for name in RECORDS}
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
        print('\nほかのテストが使う記録（控えがあれば、それを使う）: ' + '、'.join(kept))
    alone = [path for path in paths if matched(path, table['pc'])]
    if alone:
        print('\n**パソコンで動かす: `tests\\Test-RealTeams.ps1 -Online`**（送り先が、パソコンに保存してあるため）: ' + '、'.join(alone))
    if 'GITHUB_OUTPUT' in os.environ:
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as target:
            target.writelines('%s=%s\n' % item for item in outputs.items())


if __name__ == '__main__':
    main()
