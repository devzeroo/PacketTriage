"""Checks the PCAP Dataset: the app finds what each scene promises, and Wireshark finds each answer.

python3 dataset/check.py FOLDER [number ...]      needs dist/cli/packettriage.js and tshark
"""

import concurrent.futures, json, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
run = lambda *a: subprocess.run(a, capture_output=True, text=True, stdin=subprocess.DEVNULL)


def one(a):
    d, to = a
    f, bad, note = to / d['file'], [], []
    r = json.loads(run('node', str(ROOT / 'dist/cli/packettriage.js'), 'analyze', str(f), '-q', '-f', 'json').stdout)
    got = [(x['signature'], x['severity'], x['title']) for x in r['findings']]
    names = {g[0] for g in got} | {
        x for x in r['signatures']['matched'] if x.startswith('cap-') and x in d['sigs']
    }  # notes about the capture are not findings
    d['found'] = sorted(names)
    d['findings'] = [g for g in got]
    d['duration'] = round(r['duration_s'], 1)
    d['conversations'] = r['conversations']
    if d['with']:
        k = json.loads(run('node', str(ROOT / 'dataset/opened.js'), str(f), str(to / d['with'][0])).stdout)
        d['opened'] = k
        note.append('with the keys: %(open)d of %(all)d open; outside %(outside)s, inside %(inside)s' % k)
        bad += ['the app does not find %s with the keys' % s for s in d['sigs'] if s not in k['inside']]
        bad += ['the app finds %s without the keys' % s for s in d['sigs'] if s in k['outside']]
    else:
        bad += ['the app does not find ' + s for s in d['sigs'] if s not in names]
    if d['quiet']:
        bad += ['a healthy capture shows ' + g[0] for g in got if g[1] == 'broken']
    note += ['%s [%s] %s' % g for g in got if g[0] not in d['sigs']]
    key = ['-o', 'tls.keylog_file:' + str(to / d['with'][0])] if d['with'] and d['with'][0].endswith('.keys') else []
    if d['with'] and d['with'][0].endswith('.pem'):
        key = ['-o', 'uat:rsa_keys:"%s",""' % (to / d['with'][0])]
    asks = [x for x in d['asks'] if x[2]]
    # one pass for all the filters: each packet says which of them it matches
    for q, _, w in asks:
        n = run('tshark', '-r', str(f), *key, '-Y', w, '-T', 'fields', '-e', 'frame.number')
        if n.returncode:
            bad.append('filter refused: %s: %s' % (w, n.stderr.strip().splitlines()[-1]))
        elif not n.stdout.strip():
            bad.append('filter shows nothing: ' + w)
    m = run(
        'tshark',
        '-r',
        str(f),
        *key,
        '-Y',
        '_ws.malformed',
        '-T',
        'fields',
        '-e',
        'frame.number',
        '-e',
        '_ws.col.Protocol',
        '-e',
        '_ws.col.Info',
    ).stdout.splitlines()
    if m:
        note.append('%d malformed, such as %s' % (len(m), m[0]))
    h = run('tshark', '-r', str(f), *key, '-q', '-z', 'io,phs').stdout
    d['protocols'] = [x.split()[0] for x in h.splitlines() if 'frames:' in x]
    return d, bad, note


if __name__ == '__main__':
    to = pathlib.Path(sys.argv[1]).resolve()
    all_ = json.loads((to / 'scenes.json').read_text())
    want = [int(x) for x in sys.argv[2:]]
    with concurrent.futures.ThreadPoolExecutor(4) as p:
        out = list(p.map(one, [(d, to) for d in all_ if not want or d['no'] in want]))
    fail = 0
    for d, bad, note in out:
        fail += bool(bad)
        print('%s %02d %s  %.0f s' % ('FAIL' if bad else 'ok  ', d['no'], d['slug'], d['duration']))
        for x in bad:
            print('       ! ' + x)
        for x in note:
            print('       . ' + x[:170])
    (to / 'scenes.json').write_text(json.dumps(all_, indent=1))
    print(len(out), 'captures,', fail, 'with problems')
    sys.exit(bool(fail))
