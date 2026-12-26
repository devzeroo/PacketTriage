#!/usr/bin/env python3
"""python3 tools/geoip.py YYYY-MM-DD country4.csv country6.csv asn4.csv asn6.csv   writes vendor/dbip-country.gz and vendor/dbip-asn.gz

DB-IP Lite (CC BY 4.0) as CSV: first address, last address, then the country, or the number and the name of the operator.
The same tables are at https://db-ip.com/db/lite.php and, with IPv4 and IPv6 apart, in the releases of
https://github.com/sapics/ip-location-db (dbip-country-ipv4.csv, dbip-country-ipv6.csv, dbip-asn-ipv4.csv, dbip-asn-ipv6.csv).
The date is the one of the files. Nothing is dropped: only the way of writing changes. unpackGeo() in src/sources.js reads it.

Format, inside gzip: one line of JSON {v, kind, made, len: [bytes of each part]}, then the parts:
  names of the values, one per line: countries from the most to the least used, operators by their number
  only for operators, the number of each one, as the distance from the one before
  for IPv4 and then for IPv6, three parts: zeros, numbers, values. Each range starts where the one before ends: the distance
  is written as (number * 2 + 1) << zeros, and the value is the line of its name, from 1. Value 0 is a hole in the table."""

import collections, csv, datetime, gzip, json, pathlib, socket, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def read(path, six):
    fam = socket.AF_INET6 if six else socket.AF_INET
    n = lambda s: int.from_bytes(socket.inet_pton(fam, s), 'big')
    with open(path, encoding='utf-8', newline='') as f:
        rows = sorted((n(r[0]), n(r[1]), r[2:]) for r in csv.reader(f))
    out = []
    end = 0
    put = lambda at, v: None if out and out[-1][1] == v else out.append((at, v))
    for a, b, v in rows:
        if a < end or b < a:
            raise SystemExit('ranges out of order in %s' % path)
        if a > end or not out:
            put(end, None) if a > end else None
        put(a, ' '.join(' '.join(v).split()) if v and v[0] not in ('', 'ZZ', '0') else None)
        end = b + 1
    if end < 1 << (128 if six else 32):
        put(end, None)
    return out


def varint(n, o):
    while n > 127:
        o.append(n & 127 | 128)
        n >>= 7
    o.append(n)


def pack(kind, made, four, six):
    T = [read(four, 0), read(six, 1)]
    use = collections.Counter(v for t in T for _, v in t if v is not None)
    asn = kind == 'asn'
    number = lambda k: int(k.split(' ', 1)[0])
    names = sorted(use, key=(lambda k: (number(k), k)) if asn else (lambda k: (-use[k], k)))
    no = {k: i + 1 for i, k in enumerate(names)}
    gap = bytearray()
    last = 0
    if asn:
        for k in names:
            varint(number(k) - last, gap)
            last = number(k)
    parts = ['\n'.join(k.partition(' ')[2] if asn else k for k in names).encode(), bytes(gap)]
    for t in T:
        z, m, w = bytearray(), bytearray(), bytearray()
        last = 0
        for i, (at, v) in enumerate(t):
            d = at - last
            last = at
            if not d:
                z.append(255)
                varint(0, m)  # only the first range starts where the count starts
            else:
                k = (d & -d).bit_length() - 1
                z.append(k)
                varint(d >> k >> 1, m)
            varint(no.get(v, 0), w)
        parts += [bytes(z), bytes(m), bytes(w)]
    head = (
        json.dumps(
            {
                'v': 1,
                'kind': kind,
                'made': int(datetime.datetime.fromisoformat(made + 'T00:00:00+00:00').timestamp()),
                'len': [len(p) for p in parts],
            }
        ).encode()
        + b'\n'
    )
    f = ROOT / 'vendor' / ('dbip-%s.gz' % kind)
    f.write_bytes(gzip.compress(head + b''.join(parts), 9, mtime=0))
    print(f.name, f.stat().st_size, 'bytes,', len(T[0]), '+', len(T[1]), 'ranges,', len(names), 'values')


made, c4, c6, a4, a6 = sys.argv[1:]
pack('country', made, c4, c6)
pack('asn', made, a4, a6)
