#!/usr/bin/env python3
"""変えたファイルから、動かす「実際のデータでのテスト」を選ぶプログラムです。

テストをすべて動かすと長くかかり、取得元にも負担をかけます。そこで、直したファイルに関わるテストだけを選びます。
どのファイルを変えたら、どのテストを動かすかは、表（.github/real-tests.json）に書いてあります。

GitHub では、.github/workflows/real.yml が、これを使ってテストを選びます。手元で結果だけを見るときは、次のように
動かします。テストは動きません。

    python3 .github/select_tests.py --base origin/rebuild

このファイルは、Python という言葉で書いてあります。「#」の行と、3つ続きの「"」で囲んだ文が、説明です。
用語の説明は、docs/code-guide.md にあります。

表（.github/real-tests.json）の読み方:
  everything  変えたら、すべてのテストを動かすファイル。通信や保存など、どのテストも通る所
  judging     変えたら、知らせるかどうかを決めるところまで通すテスト（judges が true のもの）を、すべて動かすファイル
  sources     取得元の名前（src/Investigate.ps1 の CWSiteLabels と同じ）と、その取得元だけを読むファイル
  offline     オフラインの全テスト（Test-CriticalWatch.ps1）が確かめるファイル
  pc          人の PC で動かすテスト（Test-RealTeams.ps1）が確かめるファイル
  untested    動かすテストが無いファイル。実際の運用で確かめる
  tests       テストの一覧。1つのテストに、次のことを書く
    name      テストの名前
    run       動かし方。$OLD は、取得元が前に返した応答を置いたフォルダー
    needs     先に要る記録（scores、vex、lists）か、前の応答（old）
    makes     このテストが作る、ほかのテストも使う記録の名前
    keep      その記録の控えを使い回す期間。%Y-%m-%d なら同じ日のうち、%G-W%V なら同じ週のうち（世界時で数える）
    judges    true なら、知らせるかどうかを決めるところまで通すテスト
    sources   使う取得元
    files     ほかに、変えたらこのテストを動かすファイル
    nvd       true なら、NVD から多く受け取るので、同時に2つ動かさない

表のどこにも書いていない PowerShell のファイルを変えたときは、すべてのテストを動かします。表に書き忘れて、
確かめないまま入ることを防ぐためです。
"""
import argparse
import fnmatch
import glob
import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timezone

# ROOT は、リポジトリのいちばん上のフォルダー。TABLE は、表の場所。RECORDS は、ほかのテストが使う記録の名前です。
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TABLE = '.github/real-tests.json'
RECORDS = ('scores', 'vex', 'lists')


def git(*words):
    """git（変更の履歴を扱う道具）の命令を1つ動かし、答えの文を返します。失敗したら、ここで止まります。"""
    return subprocess.run(['git', '-c', 'core.quotePath=false', *words], cwd=ROOT, check=True, capture_output=True).stdout.decode('utf-8')


def matched(path, patterns):
    """ファイルの場所が、書き方の一覧（patterns）のどれかに当たるかを調べます。

    「*」は、どの文字が、いくつ並んでいてもよいという意味です。例: src/*/Alas.ps1 は、src/sources/Alas.ps1 に
    当たります。
    """
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)


def concerns(table, test):
    """このテストに関わるファイルの一覧を返します。どれかを変えたら、このテストを動かします。

    すべてのテストに関わるもの、テストのファイルそのもの、表の files、使う取得元のファイルを合わせます。
    知らせるかどうかを決めるところまで通すテストなら、それに関わるファイルも加えます。
    """
    sources = [pattern for source in test['sources'] for pattern in table['sources'][source]]
    return table['everything'] + [test['run'].split()[0]] + test.get('files', []) + sources + (table['judging'] if test.get('judges') else [])


def unknown(table, path):
    """表のどこにも書いていない PowerShell のファイルかを調べます。書き忘れを見つけるためです。"""
    known = table['offline'] + table['pc'] + table['untested'] + [pattern for test in table['tests'] for pattern in concerns(table, test)]
    return path.endswith('.ps1') and not matched(path, known)


def select(table, paths, before):
    """動かすテストを選び、「テストの番号 → 選んだ理由」の表を返します。番号は、表に書いてある順で、0 から数えます。

    理由は、変えたファイルの名前か、「記録を作り直すため」という文です。
    paths は、変えたファイルの一覧です。before は、変える前の表にあったテストです。
    """
    tests = table['tests']
    reasons = {}
    # 変えたファイルと、テストを、すべての組で見比べます。次のどれかに当たれば、そのテストを選びます。
    # - そのテストに関わるファイルを変えた
    # - 表に書いていない PowerShell のファイルを変えた（すべてのテストが選ばれる）
    # - 表そのものを変えて、そのテストの書き方が変わったか、新しく加わった
    for path in paths:
        for i, test in enumerate(tests):
            if matched(path, concerns(table, test)) or unknown(table, path) or (path == TABLE and test not in before):
                reasons.setdefault(i, []).append(path)
    # 記録を作るテストを動かすなら、その記録を使うテストも動かします。新しい記録でも正しいかを確かめるためです。
    for i, test in enumerate(tests):
        for need in test.get('needs', []):
            if i not in reasons and any(other.get('makes') == need and k in reasons for k, other in enumerate(tests)):
                reasons[i] = ['記録（%s）を作り直すため' % need]
    return reasons


def digest(table, test):
    """このテストの結果を決めるファイルの、名前と中身から、16字の目印を計算します。

    1文字でも変わると、違う目印になります。前に合格したときと同じ目印なら、動かし直さずに済みます。
    先に要る記録を作るテストのファイルも含めます。そちらが変わると、記録が変わり、結果も変わり得るためです。
    """
    # このテストと、先に要る記録を作るテストを、たどって集めます。記録を作るテストが、さらに別の記録を使うことも
    # あります。集めたものを using の後ろに足しながら、同じくり返しの中で、それも調べます。
    using = [test]
    for one in using:
        using += [other for other in table['tests'] if other.get('makes') in one.get('needs', []) and other not in using]
    # 表の書き方と、関わるファイルの名前と中身を、順に足しながら、目印を計算します（SHA-256）。
    patterns = [pattern for one in using for pattern in concerns(table, one)]
    mark = hashlib.sha256(json.dumps(using, ensure_ascii=False, sort_keys=True).encode('utf-8'))
    for path in git('ls-files').splitlines():
        if matched(path, patterns) or unknown(table, path):
            with open(os.path.join(ROOT, path), 'rb') as source:
                mark.update(path.encode('utf-8') + b'\0' + source.read())
    return mark.hexdigest()[:16]


def check(table, run, folder):
    """動かしたテストが使った取得元が、表の sources にすべて書いてあるかを確かめます。抜けていれば、失敗にします。

    書き忘れると、その取得元の部品を変えたときに、このテストが選ばれず、確かめないまま入ってしまうためです。
    run は、表の run と同じ文です。folder は、そのテストが残した記録の場所です。
    """
    # known は、表に書いてある取得元です。先に要る記録を作るテストの分も含めます。
    test = next(test for test in table['tests'] if test['run'] == run)
    known = set(test['sources']).union(*(other['sources'] for other in table['tests'] if other.get('makes') in test.get('needs', [])))
    # used は、テストが実際に使った取得元です。収集の進行ログに「ALAS の調査: 」のような行があれば、使っています。
    used = set()
    for log in glob.glob(os.path.join(glob.escape(folder), '**', 'logs', '*.log'), recursive=True):
        with open(log, encoding='utf-8') as source:
            text = source.read()
        used.update(source for source in table['sources'] if source + ' の調査: ' in text)
    print('調べた取得元: ' + ('、'.join(sorted(used)) or '無い'))
    if used - known:
        raise SystemExit('%s の「%s」の sources に足す: %s' % (TABLE, test['name'], '、'.join(sorted(used - known))))


def main():
    """渡された指定を読み、テストを選び、結果を書き出します。

    画面には、選んだテストと理由の表を出します（GitHub では、実行のページの「まとめ」になります）。
    GitHub の次の仕事に渡す値は、GitHub が用意したファイルに書きます。その場所は、GITHUB_OUTPUT に入っています。
    """
    # 付けられる指定と、その説明です。「--help」を付けて動かすと、この説明が出ます。
    parser = argparse.ArgumentParser()
    parser.add_argument('--base', help='比べる相手。分かれた所からの違いを見る（コミットしていないものも含む）')
    parser.add_argument('--every', action='store_true', help='すべてのテスト')
    parser.add_argument('--records', action='store_true', help='ほかのテストが使う記録だけ')
    parser.add_argument('--passed', metavar='FILE', help='前に合格したテストの目印（pass-<目印>-<実行の番号>-<何回目か>）を並べたファイル。同じ中身で合格したものは、選ばない')
    parser.add_argument('--check', nargs=2, metavar=('RUN', 'FOLDER'), help='動かしたテストの記録（FOLDER）を見て、表の sources に抜けが無いかを確かめる')
    options = parser.parse_args()
    # 表を読みます。--check のときは、確かめるだけで終わります。
    with open(os.path.join(ROOT, TABLE), encoding='utf-8') as source:
        table = json.load(source)
    if options.check:
        return check(table, *options.check)
    # 比べる相手（--base）があるときは、変えたファイルの一覧を作ります。相手と分かれた所からの違いを、git に聞きます。
    # まだコミットしていない変更と、新しいファイルも含めます。before には、変える前の表のテストを入れます。
    tests = table['tests']
    paths = []
    before = []
    if options.base:
        start = git('merge-base', options.base, 'HEAD').strip()
        paths = sorted(set((git('diff', '--name-only', '--no-renames', start) + git('ls-files', '--others', '--exclude-standard')).splitlines()))
        if git('ls-tree', start, TABLE):
            before = json.loads(git('show', start + ':' + TABLE))['tests']
    # 動かすテストを選びます。reasons は、「テストの番号 → 選んだ理由」の表です。
    reasons = {i: ['すべて'] for i in range(len(tests))} if options.every else select(table, paths, before)

    # 前に、同じ中身で合格したテストは、動かしません。文書だけを直したときに、すべてを動かし直さないためです。
    # 合格の目印は、「pass-<中身の目印>-<実行の番号>-<何回目か>」という名前です。例: pass-0123456789abcdef-123456-1
    # 同じ目印が2つ以上あれば、いちばん新しい実行を覚えておきます。まとめに、その実行へのリンクを載せるためです。
    passed = {}
    if options.passed and os.path.exists(options.passed):
        with open(options.passed, encoding='utf-8') as source:
            for mark, *run in re.findall(r'^(pass-[0-9a-f]+)-(\d+)-(\d+)$', source.read(), re.M):
                passed[mark] = max([int(n) for n in run], passed.get(mark, []))
    marks = {i: 'pass-' + digest(table, tests[i]) for i in reasons if 'makes' not in tests[i]}
    skipped = [i for i in sorted(marks) if marks[i] in passed]
    for i in skipped:
        del reasons[i]

    # 選んだテストが使う記録も、用意しなければなりません。wanted に、選んだテストと、その記録を作るテストを集めます。
    # 記録を作るテストが、別の記録を使うこともあるので、順にたどります。--records のときは、記録を作るテストの
    # すべてを入れます。
    makers = {test['makes']: i for i, test in enumerate(tests) if 'makes' in test}
    wanted = set(makers.values()) if options.records else set(reasons)
    queue = list(wanted)
    while queue:
        for need in tests[queue.pop()].get('needs', []):
            if need in makers and makers[need] not in wanted:
                wanted.add(makers[need])
                queue.append(makers[need])
    # 記録ごとに、控えの名前を決めます。名前には、使い回す期間（日か週）と、作るテストの目印を入れます。この名前の控えが
    # 見つかれば、同じ中身のテストが、その期間に合格して作った記録です。要らない記録の名前は、空にします。
    outputs = {}
    for name in RECORDS:
        maker = tests[makers[name]]
        outputs[name] = '%s-%s-%s' % (name, datetime.now(timezone.utc).strftime(maker['keep']), digest(table, maker)) if makers[name] in wanted else ''
    # 選んだテストを、並べて動かすもの（tests）と、1つずつ動かすもの（nvd）に分けます。記録を作るテストは、別の仕事が
    # 動かすので除きます。old は、取得元が前に返した応答が要るかです。--records のときは、いつも要るとします。
    chosen = [i for i in sorted(reasons) if 'makes' not in tests[i]]
    for name, flag in (('tests', False), ('nvd', True)):
        outputs[name] = json.dumps([{'name': tests[i]['name'], 'run': tests[i]['run'], 'old': 'old' in tests[i].get('needs', []), 'pass': marks[i]} for i in chosen if tests[i].get('nvd', False) == flag], ensure_ascii=False)
    outputs['old'] = str(options.records or any('old' in tests[i].get('needs', []) for i in chosen)).lower()

    # 選んだ結果を、人が読む表にして出します。
    print('変えたファイル %d 個から、実際のデータでのテストを %d 個選んだ。\n' % (len(paths), len(reasons)))
    if reasons:
        print('| テスト | 動かし方 | 理由 |\n|---|---|---|')
        for i in sorted(reasons):
            print('| %s | `%s` | %s |' % (tests[i]['name'], tests[i]['run'], '、'.join(reasons[i][:3]) + (' など' if len(reasons[i]) > 3 else '')))
    if wanted - set(reasons):
        print('\nほかのテストが使う記録（控えがあれば、それを使う）: ' + ''.join('「%s」' % tests[i]['name'] for i in sorted(wanted - set(reasons))))
    if skipped:
        print('\n1日のうちに、同じ中身で合格しているので、動かさない。「確かめていない」の行は、合格した実行の「まとめ」で読む:\n')
        for i in skipped:
            print('- [%s](%s/%s/actions/runs/%d/attempts/%d)' % (tests[i]['name'], os.environ.get('GITHUB_SERVER_URL', ''), os.environ.get('GITHUB_REPOSITORY', ''), *passed[marks[i]]))
    # GitHub では確かめられないファイルを変えたときは、そのことも書きます。見落とさないようにするためです。
    for patterns, text in (('pc', '**パソコンで動かす: `tests\\Test-RealTeams.ps1 -Online`**（送り先が、パソコンに保存してあるため）'), ('untested', '**動かすテストが無い。実際の運用で確かめる**')):
        found = [path for path in paths if matched(path, table[patterns])]
        if found:
            print('\n%s: %s' % (text, '、'.join(found)))
    # GitHub の次の仕事に渡す値を書きます。手元で動かしたときは、GITHUB_OUTPUT が無いので、何も書きません。
    if 'GITHUB_OUTPUT' in os.environ:
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as target:
            target.writelines('%s=%s\n' % item for item in outputs.items())


# このファイルを直接動かしたときに、上の main を動かします。
if __name__ == '__main__':
    main()
