// node tests/map.js   Investigation graph and map: what the engine says about captures and databases whose content is known
const { Engine, open, WORLD } = require('./load.js');
const W = require('./world.js');
const fs = require('fs');
const os = require('os');
const path = require('path');
let bad = 0;
let n = 0;
const ok = (c, m) => {
  n++;
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const eq = (a, b, m) =>
  ok(JSON.stringify(a) === JSON.stringify(b), m + ': ' + JSON.stringify(a) + ' instead of ' + JSON.stringify(b));
const none = (f, m) => {
  let x;
  try {
    x = f();
  } catch (e) {
    x = e.message;
  }
  eq(x, null, m);
};
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-'));
const read = async (b) => {
  const f = path.join(tmp, 'c.pcap');
  fs.writeFileSync(f, b);
  return open(f);
};
const bytes = (s) => new TextEncoder().encode(s);
const f = W.f;
(async () => {
  /* ---------- the graph: links that the packets say, and nothing else ---------- */
  const r = await read(W.graphCapture());
  const G = Engine.graph(r);
  const E = (k) => G.E.filter((e) => e.k === k).map((e) => [e.a.slice(2), e.b.slice(2)]);
  const has = (k, a, b) => G.E.find((e) => e.k === k && e.a.slice(2) === a && e.b.slice(2) === b);
  eq(
    E('dns'),
    [
      ['shop.test', '198.18.0.5'],
      ['v6.test', '2001:db8::5'],
    ],
    'DNS answers, A and AAAA',
  );
  eq(has('dns', 'shop.test', '198.18.0.5').fr, [[2, 0]], 'a DNS link points to the packet of the answer');
  ok(
    has('ask', W.ME, 'silent.test') && !G.E.some((e) => e.a === 'd:silent.test'),
    'a question with no answer resolves to nothing',
  );
  ok([...has('ask', W.ME, 'shop.test').via].join() === 'dns,tls', 'the name was asked by DNS and by TLS');
  eq(
    E('at'),
    [
      ['shop.test', '198.18.0.6'],
      ['plain.test', '198.18.0.7'],
    ],
    'name and address without DNS',
  );
  ok(
    G.E.every((e) => e.inf === (e.k === 'at' ? 1 : 0)),
    'only the links that were concluded are marked as inferred',
  );
  const C = G.N.filter((x) => x.k === 'cert');
  eq(C.length, 2, 'the same name with two certificates is two certificates');
  ok(
    C.every((x) => /^[0-9a-f]{64}$/.test(x.v)),
    'fingerprints are SHA-256',
  );
  {
    const c = require('crypto')
      .createHash('sha256')
      .update(Buffer.from(W.cert(['shop.test'], '260101', '270101', 1)))
      .digest('hex');
    ok(has('cert', '198.18.0.5', c), 'the fingerprint is the SHA-256 of the whole certificate');
  }
  const talk = has('talk', W.ME, '198.18.0.5');
  ok(
    talk.by[0] + talk.by[1] === r.C.filter((c) => c.b === '198.18.0.5').reduce((s, c) => s + c.bytes, 0),
    'bytes of a link add up',
  );
  ok(talk.syn === talk.n, 'direction known by the first packet');
  {
    const h = new Set(G.N.map((x) => x.id));
    ok(h.size === G.N.length, 'no entity twice');
    ok(
      G.E.every((e) => h.has(e.a) && h.has(e.b)),
      'no link to nowhere',
    );
    ok(
      G.E.every((e) => e.fr.length && e.fr.every(([i, c]) => i >= 1 && i <= r.P.length && r.C[c])),
      'each link leads to packets that exist',
    );
  }
  // indicators and findings
  const io = Engine.readIoc('198.18.0.5\nshop.test\n203.0.113.77\n');
  const H = Engine.findIoc(r, io.list);
  const M = Engine.graphMore(G, r, H.hits || H);
  eq(
    [...M.N.values()]
      .filter((x) => x.k === 'ioc')
      .map((x) => x.v)
      .sort(),
    ['198.18.0.5', 'shop.test'],
    'only the indicators that were found',
  );
  ok(M.adj.get('i:198.18.0.5') && M.N.get('i:198.18.0.5').sev === 'crit', 'an indicator is linked to its entity');
  {
    const q = await read(
      (() => {
        const c = W.capture();
        for (let i = 0; i < 4; i++) c.refused(i, W.ME, 42000 + i, '198.18.0.9', 8443);
        return c.bytes();
      })(),
    );
    const m = Engine.graphMore(Engine.graph(q), q, []);
    const d = [...m.N.values()].find((x) => x.k === 'find');
    ok(d && d.v === 'tcp-refused', 'the finding is an entity');
    eq(
      m.E.filter((e) => e.k === 'find')
        .map((e) => [e.a, e.inf])
        .sort(),
      [
        ['h:192.168.7.20', 1],
        ['h:198.18.0.9', 1],
      ],
      'and links to the hosts, as inferred',
    );
    eq(m.N.get('h:198.18.0.9').sev, d.sev, 'severity comes from the finding');
    ok(m.E.find((e) => e.k === 'talk').sev === d.sev, 'the link carries it too');
  }
  {
    const e = await read(W.capture().bytes()).catch(() => null);
    if (e) {
      const g = Engine.graph(e);
      const m = Engine.graphMore(g, e, []);
      eq(
        [g.N.length, g.E.length, Engine.graphPick(m).ids.length, Engine.graphPlace(m, [], []).size],
        [0, 0, 0, 0],
        'a capture without packets',
      );
    } else ok(true, 'a capture without packets is refused before');
  }
  // filters
  {
    const p = Engine.graphPick(M, { hit: (x) => x.v === 'silent.test' });
    eq(
      [...p.role].sort(),
      [
        ['d:silent.test', 1],
        ['h:' + W.ME, 0],
      ],
      'a search brings the neighbors as context',
    );
    const o = Engine.graphPick(M, { kinds: new Set(['host', 'ext']) });
    ok(o.ids.every((i) => i[0] === 'h') && o.links.every((i) => M.E[i].k === 'talk'), 'kinds');
    const a = Engine.graphPick(M, { roots: new Set(['d:v6.test']) });
    eq(a.ids, ['d:v6.test', 'h:' + W.ME, 'h:2001:db8::5'].sort(), 'around one entity');
    ok(!Engine.graphPick(M, { roots: new Set(['d:nothing']) }).ids.length, 'around an entity that is not there');
  }
  // by zones: every address in exactly one block, the same drawing every time, and no line over a block that is not its end
  {
    const c = W.capture();
    for (let i = 0; i < 14; i++) c.refused(i, W.ME, 42000 + i, '198.18.0.' + (20 + i), 8443);
    const q = await read(c.bytes());
    const m = Engine.graphMore(Engine.graph(q), q, []);
    const hs = [...m.N.values()]
      .filter((x) => x.k === 'host' || x.k === 'ext')
      .map((x) => x.id)
      .sort();
    const Z = Engine.graphZones(m);
    const in_ = (z) => z.zones.flatMap((a) => a.units.flatMap((u) => u.ids)).sort();
    eq(in_(Z), hs, 'every address is in one block');
    ok(Z.units.size < hs.length, 'and similar ones share it');
    const g = [...Z.units.values()].find((u) => u.ids.length > 2);
    const O = Engine.graphZones(m, { open: new Set([g.key]) });
    eq([in_(O), O.units.size], [hs, Z.units.size + g.ids.length - 1], 'an open block shows its addresses');
    for (const w of [350, 816, 1500]) {
      const L = Engine.zonePlace(O, w);
      const K = [...O.units.keys()];
      eq(
        K.map((k) => L.way(K[0], k)),
        K.map((k) => Engine.zonePlace(O, w).way(K[0], k)),
        'the same lines, width ' + w,
      );
      ok(
        K.every((k) => {
          const p = L.at.get(k);
          return p.x > 30 && p.x < w - 30 && p.y < L.h;
        }),
        'inside the width ' + w,
      );
      let hit = 0;
      for (const k of K.slice(1)) {
        const P = L.way(K[0], k);
        for (let i = 1; i < P.length; i++) {
          for (const o of K) {
            if (o !== K[0] && o !== k) {
              const p = L.at.get(o);
              const [a, b] = [P[i - 1], P[i]];
              if (
                Math.min(a[0], b[0]) < p.x + 30 &&
                Math.max(a[0], b[0]) > p.x - 30 &&
                Math.min(a[1], b[1]) < p.y + 15 &&
                Math.max(a[1], b[1]) > p.y - 15
              ) {
                hit++;
              }
            }
          }
        }
      }
      eq(hit, 0, 'no line over another block, width ' + w);
    }
  }
  // big graphs: limits and places
  {
    const big = (v, e) => {
      const N = [];
      const L = [];
      for (let i = 0; i < v; i++) {
        N.push({ id: 'h:' + i, k: ['host', 'ext'][i % 2], v: String(i), tx: i, rx: 0, n: 1, f: 0, t0: 0, t1: 1 });
      }
      let s = 7;
      const rnd = (k) => (s = (s * 1103515245 + 12345) & 0x7fffffff) % k;
      for (let i = 0; i < e; i++) {
        L.push({
          id: 'talk ' + i,
          k: 'talk',
          a: 'h:' + (rnd(100) < 60 ? rnd(Math.min(v, 20)) : rnd(v)),
          b: 'h:' + rnd(v),
          inf: 0,
          n: 1,
          by: [1, 1],
          pr: new Map(),
          t0: 0,
          t1: 1,
          fr: [[1, 0]],
        });
      }
      return Engine.graphMore({ N, E: L, cut: {}, skip: {} }, { D: [], C: [] }, []);
    };
    const m = big(5000, 20000);
    const t = Date.now();
    const p = Engine.graphPick(m, {});
    const q = Engine.graphPick(m, { max: 1000, links: 5000 });
    eq([p.ids.length, p.all], [250, 5000], 'at most 250 entities at first');
    ok(
      p.links.length <= 1000 && q.ids.length === 1000 && q.links.length <= 5000,
      'and never more than 1,000 with 5,000 links',
    );
    const x = Engine.graphPlace(m, q.ids, q.links);
    ok(Date.now() - t < 8000, 'in a reasonable time: ' + (Date.now() - t) + ' ms');
    ok(
      [...x.values()].every((a) => a.every(Number.isFinite)),
      'places are numbers',
    );
    eq(
      [...Engine.graphPlace(m, p.ids, p.links)],
      [...Engine.graphPlace(m, p.ids, p.links)],
      'the same entities go to the same places',
    );
    for (const by of ['link', 'kind']) {
      const a = [...Engine.graphPlace(m, p.ids, p.links, by).values()];
      let near = 0;
      for (let i = 0; i < a.length; i++) {
        for (let j = 0; j < i; j++) if (Math.hypot(a[i][0] - a[j][0], a[i][1] - a[j][1]) < 20) near++;
      }
      ok(near < a.length * 0.02, 'entities do not cover each other (' + by + '): ' + near);
    }
  }

  /* ---------- which addresses can have a country ---------- */
  for (const [k, l] of Object.entries({
    public:
      '8.8.8.8 1.1.1.1 100.63.255.255 100.128.0.0 172.15.255.255 172.32.0.0 192.0.1.0 198.17.255.255 198.20.0.0 223.255.255.255 2001:4860:4860::8888 2a00::1 2003::1 ::ffff:8.8.8.8 64:ff9b::808:808 0:0:0:0:0:ffff:0808:0808',
    private: '10.0.0.1 172.16.0.0 172.31.255.255 192.168.0.1 fd00::1 fc00::1 ::ffff:10.0.0.1',
    cgnat: '100.64.0.0 100.127.255.255',
    link: '169.254.1.1 fe80::1 febf::1',
    loop: '127.0.0.1 ::1',
    multi: '224.0.0.1 239.255.255.255 ff02::1',
    doc: '192.0.2.1 198.51.100.7 203.0.113.255 2001:db8::1 3fff::1',
    bench: '198.18.0.0 198.19.255.255 2001:2::1',
    tunnel: '2001::1 2002::1',
    reserved: '0.0.0.0 0.1.2.3 192.0.0.1 240.0.0.1 255.255.255.255 :: 2001:100::1 4000::1 fec0::1 nonsense',
  })) {
    for (const ip of l.split(' ')) eq(Engine.scope(ip), k, 'kind of ' + ip);
  }
  for (const [a, b] of [
    ['::ffff:1.2.3.4', '1.2.3.4'],
    ['::FFFF:102:304', '1.2.3.4'],
    ['0:0:0:0:0:ffff:102:304', '1.2.3.4'],
    ['64:ff9b::1.2.3.4', '1.2.3.4'],
    ['64:ff9b:1::1', '64:ff9b:1::1'],
    ['::1', '::1'],
    ['2001:4860::1', '2001:4860::1'],
    ['1.2.3.4', '1.2.3.4'],
  ]) {
    eq(Engine.normIp(a), b, 'the same address as ' + a);
  }

  /* ---------- the database that comes with the page ---------- */
  {
    const gz = (k) =>
      new Uint8Array(
        require('zlib').gunzipSync(fs.readFileSync(path.join(__dirname, '..', 'vendor', 'dbip-' + k + '.gz'))),
      );
    const cc = Engine.unpackGeo(gz('country'));
    const as = Engine.unpackGeo(gz('asn'));
    const look = Engine.mergeGeo([cc, as]);
    const v = (ip) => {
      const g = look(ip);
      return g && [g.cc, g.asn];
    };
    eq(
      ['8.8.8.8', '1.1.1.1', '200.160.2.3', '193.0.6.139', '2001:12ff::1', '::ffff:8.8.8.8'].map(v),
      [
        ['US', '15169'],
        ['AU', '13335'],
        ['BR', '22548'],
        ['NL', '3333'],
        ['BR', '22548'],
        ['US', '15169'],
      ],
      'known addresses',
    );
    eq(look('2001:4860:4860::8888').asn, '15169', 'and in IPv6');
    ok(/Google/.test(look('8.8.8.8').org), 'name of the operator');
    for (const ip of [
      '0.0.0.0',
      '10.0.0.1',
      '192.168.1.1',
      '255.255.255.255',
      '::',
      'fe80::1',
      'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff',
    ]) {
      none(() => {
        const g = cc.find(ip);
        if (g && !/^[A-Z]{2}$/.test(g.cc)) throw new Error(ip);
        return null;
      }, 'the ends of the tables');
    }
    ok(cc.built === as.built && cc.built > 1.7e9 && cc.n > 3e5 && as.n > 3e5, 'date and number of ranges');
    ok(cc.find('nothing') === null, 'what is not an address');
    const mine = Engine.readGeo(bytes('8.8.8.0,8.8.8.255,FR\n'));
    const g = Engine.mergeGeo([mine, cc, as])('8.8.8.8');
    eq(
      [g.cc, g.asn, g.from, g.diff],
      ['FR', '15169', { cc: 0, asn: 2 }, []],
      'it fills what an opened database leaves empty, and never argues with it',
    );
    eq(Engine.mergeGeo([mine, cc, as])('1.1.1.1').from, { cc: 1, asn: 2 }, 'and answers what the other does not know');
  }

  /* ---------- databases ---------- */
  const city = Engine.readGeo(W.cityDb());
  const asn = Engine.readGeo(W.asnCsv());
  const G1 = Engine.mergeGeo([city]);
  const G2 = Engine.mergeGeo([city, asn]);
  const G3 = Engine.mergeGeo([asn, city]);
  {
    const g = G1('200.160.2.3');
    eq(
      [g.cc, g.country, g.city, g.lat, g.lon, g.rad],
      ['BR', 'Brazil', 'São Paulo', -23.55, -46.63, 20],
      'MMDB with a city',
    );
    eq([city.type, city.built], ['Test-City', 1785542400], 'edition and date');
  }
  for (const [ip, cc] of [
    ['200.159.255.255', ''],
    ['200.160.0.0', 'BR'],
    ['200.160.255.255', 'BR'],
    ['200.161.0.0', ''],
    ['192.255.255.255', ''],
    ['193.0.7.255', 'NL'],
    ['193.0.8.0', ''],
    ['2001:4860:ffff:ffff:ffff:ffff:ffff:ffff', 'US'],
    ['2001:4861::', ''],
    ['::ffff:200.160.2.3', 'BR'],
    ['64:ff9b::c8a0:203', 'BR'],
  ]) {
    eq((G1(ip) || { cc: '' }).cc, cc, 'edge of a range, ' + ip);
  }
  {
    const g = G1('193.0.6.139');
    eq(
      [g.cc, g.reg, g.lat],
      ['NL', 'GB', null],
      'country only: no coordinates are made up, and the registered country stays apart',
    );
    eq(G1('202.12.29.175').lat, null, '0,0 is not a place');
  }
  {
    const g = G2('202.12.29.175');
    eq([g.cc, g.asn, g.org, g.from.cc, g.from.asn], ['AU', '4608', 'APNIC', 0, 1], 'two databases complete each other');
    eq(g.diff, [['cc', 'NZ', 1]], 'and the disagreement is kept');
    eq(Engine.geoState('public', g), 'diff', 'and said');
    eq(G3('202.12.29.175').cc, 'NZ', 'the first database wins');
    eq(Engine.geoState('doc', null), 'na', 'documentation');
    eq(Engine.geoState('public', null), 'none', 'not in the database');
    eq(
      Engine.geoState(
        'public',
        Engine.mergeGeo([Engine.readGeo(bytes('9.0.0.0,9.255.255.255,64500,,Someone\n'))])('9.1.1.1'),
      ),
      'part',
      'operator only',
    );
  }
  for (const s of [24, 28, 32]) {
    eq(
      Engine.mergeGeo([
        Engine.readGeo(
          W.mmdb(
            [
              ['9.0.0.0', 8, { country: { iso_code: 'FR' } }],
              ['9.9.0.0', 16, { country: { iso_code: 'DE' } }],
            ],
            'x',
            1,
            s,
          ),
        ),
      ])('9.9.9.9').cc,
      'DE',
      'records of ' + s + ' bits, most specific range',
    );
  }
  {
    const t = (s) => Engine.mergeGeo([Engine.readGeo(bytes(s))]);
    const g =
      t(
        'start,end,continent,country,region,city,latitude,longitude\n9.0.0.0,9.0.0.255,EU,PT,Lisboa,"Lisboa, centro",38.72,-9.14\n',
      ) || 0;
    eq(
      [g('9.0.0.7').cc, g('9.0.0.7').city, g('9.0.0.7').lat],
      ['PT', 'Lisboa, centro', 38.72],
      'CSV with a city and quotes',
    );
    eq(
      ['9.0.0.1', '9.1.0.1', '9.2.0.1'].map(
        (ip) => (t('9.0.0.0,9.255.255.255,BR\n9.1.0.0,9.1.255.255,AR\n')(ip) || {}).cc,
      ),
      ['BR', 'AR', 'BR'],
      'a range inside another',
    );
    const six = Engine.readGeo(bytes('9.0.0.0,9.0.0.255,BR\n2001:db8::,2001:db8::ffff,US\n'));
    eq(six.six, 1, 'IPv6 lines of a CSV are counted, not hidden');
    eq((t('9.0.0.0,9.0.0.255,BR,x,y,91,500\n')('9.0.0.1') || { lat: null }).lat, null, 'coordinates outside the world');
  }
  for (const b of [
    new Uint8Array(0),
    bytes('hello\nworld\n'),
    bytes('{"a":1}'),
    W.cityDb().slice(0, -40),
    W.cityDb().slice(0, 60),
    new Uint8Array(5000),
  ]) {
    none(() => Engine.readGeo(b), 'a file that is not a database is refused (' + b.length + ' bytes)');
  }
  {
    let s = 5;
    let stuck = 0;
    let wrong = 0;
    const rnd = (k) => (s = (s * 1103515245 + 12345) & 0x7fffffff) % k;
    const base = W.cityDb();
    for (let i = 0; i < 3000; i++) {
      const b = base.slice(0, rnd(8) ? base.length : rnd(base.length));
      for (let k = rnd(12) + 1; k--;) b[rnd(b.length)] = rnd(256);
      const t = Date.now();
      try {
        const d = Engine.readGeo(b);
        if (!d) continue;
        const g = Engine.mergeGeo([d]);
        for (const ip of ['200.160.2.3', '193.0.6.139', '2001:4860::1', '9.9.9.9']) {
          const x = g(ip);
          if (
            x &&
            (typeof x.cc !== 'string' ||
              typeof x.city !== 'string' ||
              (x.lat !== null && !(Math.abs(x.lat) <= 90 && Math.abs(x.lon) <= 180)))
          ) {
            wrong++;
          }
        }
      } catch (e) {
        wrong++;
        if (wrong < 4) console.error(e);
      }
      if (Date.now() - t > 500) stuck++;
    }
    eq([stuck, wrong], [0, 0], '3,000 damaged databases');
  }

  /* ---------- sums of the map, against a second count made here from the conversations ---------- */
  const m = await read(W.mapCapture());
  const B = Engine.geoBase(m);
  const one = (look, x) => Engine.geoSum(m, B, look, x);
  const S = one(G2);
  {
    const T = {};
    const by = {};
    const inside = (ip) => /^(192\.168\.|fd)/.test(ip);
    for (const c of m.C) {
      if (c.proto === 'ARP') continue;
      const out = [c.a, c.b].filter((ip) => !inside(ip));
      if (!out.length) continue;
      let o = 0;
      let i = 0;
      let u = 0;
      for (const k of c.pk) {
        const p = m.P.at(k);
        if (out.length === 2) u += p.len;
        else if (inside(p.src)) o += p.len;
        else i += p.len;
      }
      for (const ip of out) {
        const e = (T[ip] = T[ip] || [0, 0, 0, 0]);
        e[0]++;
        e[1] += o;
        e[2] += i;
        e[3] += u;
      }
      for (const cc of new Set(
        out.map((ip) => {
          const g = G2(ip);
          return Engine.scope(ip) !== 'public' ? '-' : g ? g.cc : '?';
        }),
      )) {
        const e = (by[cc] = by[cc] || [0, 0, 0, 0]);
        e[0]++;
        e[1] += o;
        e[2] += i;
        e[3] += u;
      }
    }
    const row = (e) => [e.n, e.out, e.in, e.unk];
    const sort = (o) => Object.entries(o).sort((a, b) => (a[0] < b[0] ? -1 : 1));
    eq(sort(Object.fromEntries(S.eps.map((e) => [e.ip, row(e)]))), sort(T), 'by address');
    eq(sort(Object.fromEntries([...S.cc].map(([k, e]) => [k, row(e)]))), sort(by), 'by country');
    {
      const o = {};
      for (const c of m.C) {
        for (const k of new Set(
          [c.a, c.b]
            .filter((ip) => !inside(ip))
            .map((ip) => (Engine.scope(ip) !== 'public' ? '-' : (G2(ip) || {}).asn || '?')),
        )) {
          o[k] = (o[k] || 0) + 1;
        }
      }
      eq(sort(Object.fromEntries([...S.net].map(([k, e]) => [k, e.n]))), sort(o), 'by operator');
    }
    eq(S.pairs.length, 1, 'one pair of outside addresses');
    ok(
      S.tot.n < [...S.cc.values()].reduce((s, z) => s + z.n, 0),
      'a conversation between two countries counts once in the total',
    );
  }
  eq([S.cov.pub, S.cov.ok, S.cov.na], [5, 4, 1], 'coverage');
  eq(S.by.get('193.0.6.139').sev, 'crit', 'severity by address');
  eq(
    [one(() => null).cc.get('?').eps, [...one(() => null).cc.keys()].sort()],
    [5, ['-', '?']],
    'with no database nothing has a country',
  );
  {
    const a = one(G2, { cc: 'BR' });
    const b = one(G2, { proto: 'HTTP' });
    const c = one(G2, { sev: 'crit' });
    const d = one(G2, { sev: 'none' });
    const o = one(G2, { dir: 'out' });
    const i = one(G2, { dir: 'in' });
    const u = one(G2, { dir: 'unk' });
    eq(
      a.eps.map((e) => e.ip),
      ['200.160.2.3'],
      'by country',
    );
    eq(
      b.eps.map((e) => e.ip),
      ['193.0.6.139'],
      'by protocol',
    );
    eq(
      c.eps.map((e) => [e.ip, e.fail]),
      [['193.0.6.139', 3]],
      'by severity',
    );
    eq(c.tot.n + d.tot.n, S.tot.n, 'with and without findings make the total');
    eq([o.tot.out, i.tot.in, u.tot.unk, o.tot.in, i.tot.out], [S.tot.out, S.tot.in, S.tot.unk, 0, 0], 'by direction');
    eq(one(G2, { hit: (ip) => ip === '41.1.2.3' }).tot.n, 1, 'by search');
    eq(
      one(G2, { net: '3333' }).eps.map((e) => e.ip),
      ['193.0.6.139'],
      'by operator',
    );
    eq(one(G2, { cc: 'ZZ' }).tot.n, 0, 'nothing left');
  }

  {
    const q = await read(W.capture().udp(0, '200.160.2.3', 7, '200.160.2.3', 7, [1, 2, 3]).bytes());
    const z = Engine.geoSum(q, Engine.geoBase(q), G2, {});
    eq(
      [z.eps.length, z.eps[0].n, z.eps[0].unk, z.tot.unk, z.pairs.length],
      [1, 1, 45, 45, 0],
      'an address that talks to itself counts once',
    );
  }

  /* ---------- the path and the changes ---------- */
  {
    const ex = async (f) => {
      const x = Engine.analyze(
        await Engine.decode(new Uint8Array(fs.readFileSync(path.join(__dirname, '..', 'examples', f + '.pcap')))),
      );
      return [x, Engine.graphMore(Engine.graph(x), x, [])];
    };
    const sane = (Z, w, m) => {
      const Q = Engine.zonePlace(Z, w);
      const ks = Z.zones.flatMap((z) => z.units.map((u) => u.key));
      eq(
        [ks.length, ks.filter((k) => Q.at.has(k)).length],
        [Z.units.size, Z.units.size],
        m + ': every block has a place',
      );
      for (const l of Z.lines || [...Z.links.values()]) {
        const v = Q.way(l.a, l.b);
        ok(
          v.length > 1 && v.every(([x, y]) => x >= 0 && x <= w && y >= 0 && y <= Q.h),
          m + ': the line stays in the drawing: ' + l.id,
        );
      }
    };
    const [co, cM] = await ex('company-incident');
    const Z = Engine.graphPath(co, cM);
    for (const w of [340, 1100]) sane(Z, w, 'path at ' + w);
    const gw = [...Z.units.values()].find((u) => u.ip === '192.168.10.1');
    ok(gw && gw.z === 'gw' && gw.behind > 50, 'the gateway, with what is behind it');
    ok(
      [...Z.units.values()].filter((u) => u.z === 'far').every((u) => u.lo === null || (u.lo >= 1 && u.hi >= u.lo)),
      'what is behind a router is at least one hop away',
    );
    eq(
      Z.zones.reduce((s, z) => s + z.units.reduce((t, u) => t + u.ids.length, 0), 0),
      Z.of.size,
      'every address once',
    );
    ok(
      Z.lines.every((l) => Z.units.has(l.a) && Z.units.has(l.b)),
      'no line without an end',
    );
    {
      const e = await ex('company-incident');
      for (const m of [e[0].hostMac]) m.clear();
      eq(Engine.graphPath(e[0], e[1]), null, 'without MAC addresses there is no path');
    }
    const [a] = await ex('before-change');
    const [b] = await ex('after-change');
    const c = Engine.compare(a, b);
    const D = Engine.graphDiff(c);
    const st = (ip) => D.N.get('h:' + ip) && D.N.get('h:' + ip).st;
    const DZ = Engine.graphZones(D, {});
    for (const w of [340, 1100]) sane(DZ, w, 'changes at ' + w);
    eq(
      [st('10.20.0.30'), st('10.20.0.35'), st('10.20.0.26'), st('10.20.1.90'), st('10.20.0.50')],
      ['broke', 'broke', 'gone', 'new', 'same'],
      'what happened to each server',
    );
    eq(
      D.E.reduce((s, e) => s + e.rows.length, 0) >= c.rows.filter((x) => x.g.port).length,
      true,
      'every integration is in the drawing',
    );
    ok(
      Engine.graphDiff(Engine.compare(a, a)).E.every((e) => e.st === 'same'),
      'a capture against itself has no change',
    );
  }

  /* ---------- the shapes ---------- */
  const L = Engine.land(WORLD);
  const Pl = Engine.places(WORLD);
  const at = (x, y) => {
    const l = Engine.landAt(L, x, y);
    return l && l.cc;
  };
  for (const [x, y, c] of [
    [-47.9, -15.8, 'BR'],
    [-98, 39, 'US'],
    [28.2, -29.6, 'LS'],
    [25, -29, 'ZA'],
    [2.3, 48.8, 'FR'],
    [-53, 4, 'GF'],
    [100, 62, 'RU'],
    [-175, 67, 'RU'],
    [178, -18, 'FJ'],
    [138, 36.5, 'JP'],
    [-30, 0, null],
    [-140, -20, null],
  ]) {
    eq(at(x, y), c, 'country at ' + x + ',' + y);
  }
  ok(
    L.every((l) =>
      l.polys.every((p) =>
        p.every((a) => {
          for (let i = 0; i < a.length; i += 2) if (!(Math.abs(a[i]) <= 180 && Math.abs(a[i + 1]) <= 90)) return false;
          return true;
        }),
      ),
    ),
    'no shape leaves the world',
  );
  ok(
    L.every((l) =>
      l.polys.every((p) =>
        p.every((a) => {
          for (let i = 2; i < a.length; i += 2) if (Math.abs(a[i] - a[i - 2]) > 180) return false;
          return true;
        }),
      ),
    ),
    'no shape crosses the map from one side to the other',
  );
  ok(
    L.filter((l) => l.cc).every((l) => Pl.has(l.cc)),
    'each shape has a point',
  );
  ok(
    [...Pl.values()].every((p) => !(p[0] === 0 && p[1] === 0)),
    'no country at 0,0',
  );
  ok(Pl.size >= 245, 'countries: ' + Pl.size);
  {
    const s = JSON.stringify(m.C).length;
    Engine.graph(m);
    one(G2);
    eq(JSON.stringify(m.C).length, s, 'the analysis is not changed by the graph or by the map');
  }
  fs.rmSync(tmp, { recursive: true });
  console.log(bad ? bad + ' of ' + n + ' checks failed' : 'graph and map: ' + n + ' checks, all good');
  process.exit(bad ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
