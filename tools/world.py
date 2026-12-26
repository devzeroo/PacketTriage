#!/usr/bin/env python3
"""Makes src/world.js, the country shapes of the map, from Natural Earth (public domain). Standard library only.

  python3 tools/world.py DIR VERSION

DIR has ne_110m_admin_0_countries.geojson (the shapes), ne_10m_admin_0_countries.geojson and
ne_10m_admin_0_map_units.geojson (one point inside each country and territory, also the ones too small for a shape),
all from https://github.com/nvkelso/natural-earth-vector, folder geojson of the tag v<VERSION>.

Shapes: a two letter code ('--' without one), then rings. Each number is a step of a tenth of a degree from the previous point.
"""

import json, pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
A = ''.join(chr(i) for i in range(35, 127) if chr(i) not in "'<\\`")
N = len(A)
ONE, TWO = 58, N - 1


def num(v):
    v = v * 2 if v >= 0 else -v * 2 - 1
    if v < ONE:
        return A[v]
    w = v - ONE
    if w < (TWO - ONE) * N:
        return A[ONE + w // N] + A[w % N]
    assert v < N * N
    return A[TWO] + A[v // N] + A[v % N]


def ring(r):
    p = []
    for x, y in r:
        q = (round(x * 10), round(y * 10))
        if not p or p[-1] != q:
            p.append(q)
    if p[0] == p[-1]:
        p.pop()
    return p


def main(d, version):
    L = lambda f: json.loads((pathlib.Path(d) / (f + '.geojson')).read_text(encoding='utf-8'))['features']
    code = lambda p: p['ISO_A2_EH'] if len(p['ISO_A2_EH']) == 2 and p['ISO_A2_EH'].isalpha() else '--'
    S = {}
    for f in L('ne_110m_admin_0_countries'):
        c, g = code(f['properties']), f['geometry']
        if c == 'AQ':
            continue  # its edge is drawn along the bottom of the map; no country, and it would take a third of the height
        for poly in g['coordinates'] if g['type'] == 'MultiPolygon' else [g['coordinates']]:
            x, y = poly[0][0]
            k = (
                'GF' if c == 'FR' and x < -40 else 'SJ' if c == 'NO' and y > 74 else c
            )  # territories with a code of their own
            rs = [r for r in map(ring, poly) if len(r) > 2]
            for r in rs:
                assert all(abs(a[0] - b[0]) < 1800 for a, b in zip(r, r[1:])), 'a shape crosses the 180 meridian'
            if rs:
                S.setdefault(k, []).append(rs)
    out = []
    for k in sorted(S):
        s = ''
        for poly in S[k]:
            s += num(len(poly))
            for r in poly:
                s += num(len(r))
                px = py = 0
                for x, y in r:
                    s += num(x - px) + num(y - py)
                    px, py = x, y
        out.append(k + num(len(S[k])) + s)
    P = {}
    for f in L('ne_10m_admin_0_countries') + L('ne_10m_admin_0_map_units'):
        p = f['properties']
        c = code(p)
        if c not in ('--', 'XD'):
            P.setdefault(c, (round(p['LABEL_X'], 1), round(p['LABEL_Y'], 1)))
    js = (
        '/* Country shapes for the map: Natural Earth '
        + version
        + ', 1:110m, public domain (naturalearthdata.com). Made by tools/world.py: do not edit.\n'
        '   p: a point inside each country, for a marker that stands for the whole country. s: the shapes. */\n'
        "const WORLD={v:'"
        + version
        + "',p:'"
        + ' '.join('%s%g,%g' % (k, *P[k]) for k in sorted(P))
        + "',s:'"
        + ''.join(out)
        + "'};\n"
    )
    (ROOT / 'src/world.js').write_text(js, encoding='utf-8')
    print('src/world.js', len(js), 'bytes,', len(S), 'shapes,', len(P), 'points')


if __name__ == '__main__':
    main(*sys.argv[1:])
