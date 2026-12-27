"""Writes the PCAP Dataset. Each scene runs alone, so one can be made again without the others.

python3 dataset/build.py FOLDER [number ...]
"""

import concurrent.futures, json, pathlib, random, sys, time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def one(a):
    try:
        return make(*a)
    except Exception:
        import traceback

        print('scene', a[0], traceback.format_exc().splitlines()[-3:])


def make(no, to):
    import kit, gen, lib

    for m in ('faults', 'attacks', 'mixed', 'locked', 'more', 'more2'):
        if (HERE / (m + '.py')).exists():
            __import__(m)
    s = kit.SCENES[no]
    to = pathlib.Path(to)
    random.seed(9000 + no)
    gen.IDS.clear()
    gen.OUT.clear()
    lib.C_.clear()
    lib.T0 = gen.T0 = kit.T0 = kit.stamp(s['when'])
    name = 'pt-%02d-%s' % (no, s['slug'])
    t = time.time()
    extra = s['make']() or {}
    # nothing in the dataset leaves the hour that the story says
    s['packets'] = kit.write(to / (name + ('.pcapng' if s['ng'] else '.pcap')), lib.T0, s['snap'], s['ng'])
    for k, v in extra.items():
        (to / (name + k)).write_text(v)
    d = {k: v for k, v in s.items() if k != 'make'}
    d['file'] = name + ('.pcapng' if s['ng'] else '.pcap')
    d['with'] = [name + k for k in extra]
    d['seconds'] = round(time.time() - t, 1)
    return d


if __name__ == '__main__':
    sys.dont_write_bytecode = True
    to = pathlib.Path(sys.argv[1]).resolve()
    to.mkdir(parents=True, exist_ok=True)
    import kit

    for m in ('faults', 'attacks', 'mixed', 'locked', 'more', 'more2'):
        if (HERE / (m + '.py')).exists():
            __import__(m)
    want = [int(x) for x in sys.argv[2:]] or sorted(kit.SCENES)
    old = json.loads((to / 'scenes.json').read_text()) if (to / 'scenes.json').exists() else []
    with concurrent.futures.ProcessPoolExecutor(4, max_tasks_per_child=1) as p:
        got = [d for d in p.map(one, [(n, str(to)) for n in want]) if d]
    for d in got:
        print(
            '%02d %-44s %7d packets %8.1f kB %5.1f s'
            % (d['no'], d['slug'], d['packets'], (to / d['file']).stat().st_size / 1e3, d['seconds'])
        )
    keep = [d for d in old if d['no'] not in want and d['no'] in kit.SCENES]
    (to / 'scenes.json').write_text(json.dumps(sorted(keep + got, key=lambda d: d['no']), indent=1))
