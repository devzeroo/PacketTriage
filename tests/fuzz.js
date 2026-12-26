// node tests/fuzz.js [rounds] [seed] : damaged captures must never crash the engine, hang it or leak broken text.
const fs = require('fs');
const path = require('path');
const { I18N, Engine } = require('./load.js');
const { le, ng } = require('./pcap.js');
const rounds = +process.argv[2] || 4000;
let seed = +process.argv[3] || 1;
const seed0 = seed;
const rnd = (n) => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) % n;
};
const dir = path.join(__dirname, 'captures');
const pool = fs
  .readdirSync(dir)
  .map((f) => [f, fs.readFileSync(path.join(dir, f))])
  .filter((x) => x[1].length < 200000);
const ODD = [0, 1, 2, 3, 4, 20, 127, 128, 129, 254, 255];
function hurt(b) {
  b = Buffer.from(b);
  const k = rnd(6);
  const times = 1 + rnd(12);
  for (let i = 0; i < times; i++) {
    const at = rnd(5) ? 24 + rnd(Math.max(1, b.length - 24)) : rnd(b.length);
    if (k === 0) b[at] ^= 1 << rnd(8);
    else if (k === 1) b[at] = ODD[rnd(ODD.length)];
    else if (k === 2) for (let j = 0; j < 4 && at + j < b.length; j++) b[at + j] = ODD[rnd(ODD.length)];
    else if (k === 3) return b.subarray(0, at);
    else if (k === 4) {
      const n = 1 + rnd(40);
      b = Buffer.concat([b.subarray(0, at), b.subarray(at + n)]);
      if (b.length < 30) return b;
    } else {
      b = Buffer.concat([
        b.subarray(0, at),
        Buffer.from(Array.from({ length: rnd(30) }, () => rnd(256))),
        b.subarray(at),
      ]);
    }
  }
  return b;
}
const BAD = /undefined|NaN|\[object|\{\w+[}:#?]/;
// packet view, export, anonymizer, baseline, validation and two points over the same damaged capture
async function more(b, r, fail) {
  for (const p of r.P.slice(0, 60)) {
    const x = await Engine.packet(b, r.cap, p.i);
    if (!x) return fail('packet ' + p.i + ' was read and cannot be found again');
    if (x.ol !== p.len) return fail('packet ' + p.i + ' has ' + x.ol + ' bytes, not ' + p.len);
    for (const l of Engine.dissect(x.b, x.lt, x.ol)) {
      for (const f of l.f) {
        if (
          (/^[a-z]+\.[a-z0-9]+$/.test(f[0]) && !I18N.D[f[0]]) ||
          /undefined|NaN|\[object/.test(f[1]) ||
          f[3] < 0 ||
          f[3] + f[4] > x.b.length
        ) {
          return fail('field ' + l.n + ' ' + f.join(',') + ' of ' + x.b.length);
        }
      }
    }
  }
  if (r.P.length) {
    const w = Uint32Array.from(r.P, (p) => p.i);
    for (const [k, o] of [
      ['cut', await Engine.cut(b, r.cap, w)],
      ['anonymize', await Engine.anonymize(b, r.cap, w)],
    ]) {
      const z = await Engine.decode(new Uint8Array(await o.arrayBuffer()), null, true);
      if (z.no !== w.length) return fail(k + ' wrote ' + z.no + ' of ' + w.length + ' packets');
      Engine.analyze(z);
    }
  }
  const k = Engine.readBaseline(Engine.baseline(r, {}));
  if (!k) return fail('baseline does not read its own file');
  Engine.validate(k, r);
  Engine.validate(r, r);
  Engine.points(r, r);
}
// the investigation graph and the sums of the map
const FR = {
  cc: 'FR',
  country: '',
  city: '',
  asn: '1',
  org: '',
  reg: '',
  lat: null,
  lon: null,
  rad: null,
  from: {},
  diff: [],
};
function maps(r, fail) {
  const M = Engine.graphMore(Engine.graph(r), r, []);
  const p = Engine.graphPick(M, { max: 60 });
  if (
    M.E.some(
      (e) =>
        !M.N.has(e.a) || !M.N.has(e.b) || !Number.isFinite(e.t0 + e.t1) || (e.by && !(e.by[0] >= 0 && e.by[1] >= 0)),
    )
  ) {
    return fail('link of the graph');
  }
  if ([...Engine.graphPlace(M, p.ids, p.links).values()].some((a) => !a.every(Number.isFinite))) {
    return fail('place in the graph');
  }
  const s = Engine.geoSum(r, Engine.geoBase(r), () => FR, {});
  const all = (o) => o.out + o.in + o.unk;
  if (
    s.eps.some((e) => !(all(e) >= 0) || all(e) > all(s.tot) || e.n > s.tot.n) ||
    s.tot.n > r.C.length ||
    all(s.tot) > r.C.reduce((n, c) => n + c.bytes, 0)
  ) {
    fail('sums of the map');
  }
}
// files that come from other tools or other people
const RULE =
  '{"rules":[{"name":"a","when":{"all":[{"field":"port","op":"in","value":[1,2]},{"field":"src","op":"net","value":"10.0.0.0/8"}]},"count":{"by":"src","distinct":"dst","min":2,"within":5},"mitre":["T1021"]}]}';
const ZEEK =
  '#separator \\x09\n#path\tconn\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\n1700000000.1\tC\t10.0.0.1\t1\t10.0.0.2\t2\ttcp\thttp\n';
const EVE =
  '{"timestamp":"2026-01-01T00:00:00.1+0000","event_type":"alert","src_ip":"10.0.0.1","src_port":1,"dest_ip":"10.0.0.2","dest_port":2,"proto":"TCP","alert":{"signature":"x","severity":1,"metadata":{"mitre_technique_id":["T1"]}}}\n';
const CSV = 'network,country_iso_code\n1.0.0.0/24,AU\n2001:db8::/32,PT\n1.2.3.0,1.2.3.255,13335,US,X\n';
function side(base, r, fail) {
  const f = [
    [
      'rules',
      RULE,
      (t) => {
        const x = Engine.readRules(t);
        Engine.runRules(r, x.rules);
        for (const d of r.D) if (d.rule) Engine.txt(d);
        for (const e of x.bad) I18N.tr(e.err[0], e.err[1]);
        Engine.runRules(r, []);
      },
    ],
    [
      'log',
      rnd(2) ? ZEEK : EVE,
      (t) => {
        const x = Engine.readLog(t, 'conn.log');
        if (x) Engine.matchLog(r, x.list);
      },
    ],
    [
      'baseline',
      base,
      (t) => {
        const x = Engine.readBaseline(t);
        if (x) Engine.validate(x, r);
      },
    ],
    [
      'geo',
      CSV,
      (t, u) => {
        const g = Engine.readGeo(u);
        if (g) Engine.mergeGeo([g])('1.0.0.1');
      },
    ],
  ][rnd(4)];
  const u = hurt(Buffer.concat([Buffer.from(f[1]), Buffer.alloc(0)]));
  try {
    f[2](u.toString('utf8'), new Uint8Array(u));
  } catch (e) {
    fail('crash in ' + f[0] + ': ' + JSON.stringify(u.toString('latin1').slice(0, 300)), e);
  }
}
(async () => {
  const ref = await Engine.analyze(
    await Engine.decode(new Uint8Array(fs.readFileSync(path.join(__dirname, '..', 'examples', 'before-change.pcap')))),
  );
  const base = Engine.baseline(ref, {}).slice(0, -1) + '}';
  let n = 0;
  let read = 0;
  let slow = 0;
  for (let i = 0; i < rounds; i++) {
    const [f, src] = pool[rnd(pool.length)];
    const b = hurt(rnd(2) && !f.endsWith('ng') ? ng(src) : src);
    const t0 = Date.now();
    const fail = (m, e) => {
      n++;
      if (n <= 5) {
        const p = path.join(require('os').tmpdir(), 'fuzz-' + seed0 + '-' + i + '.bin');
        fs.writeFileSync(p, b);
        console.error('FAIL', f, m, p, e && e.stack ? e.stack.split('\n').slice(0, 3).join(' ') : '');
      }
    };
    try {
      const cap = await Engine.decode(new Uint8Array(b), null, true);
      const r = Engine.analyze(cap);
      read++;
      for (const d of r.D) {
        const x = Engine.txt(d);
        const t = [x.t, x.w, ...x.c, ...x.x].join(' ');
        if (BAD.test(t)) {
          fail('broken text ' + d.sig + ': ' + t.slice(0, 200));
          break;
        }
      }
      for (const p of r.P.slice(0, 400)) {
        if (BAD.test(Engine.info(p))) {
          fail('broken packet text: ' + Engine.info(p));
          break;
        }
      }
      if (!Number.isFinite(r.stats.dur) || r.stats.dur < 0) fail('duration ' + r.stats.dur);
      {
        const M = Engine.graphMore(Engine.graph(r), r, []);
        for (const G of [
          Engine.graphZones(M, {}),
          Engine.graphPath(r, M),
          Engine.graphZones(Engine.graphDiff(Engine.compare(r, r)), {}),
        ]) {
          if (G) Engine.zonePlace(G, 1100);
        }
      }
      maps(r, fail);
      if (i % 4 === 0) await more(new Uint8Array(b), r, fail);
    } catch (e) {
      if (!/^err\./.test(e.message)) fail('crash', e);
    }
    if (i % 2 === 0) side(base, ref, fail);
    const ms = Date.now() - t0;
    slow = Math.max(slow, ms);
    if (ms > 4000) fail('took ' + ms + ' ms');
  }
  console.log(
    `${rounds} damaged captures, seed ${seed0}: ${read} read, ${rounds - read} refused, slowest ${slow} ms: ${n ? n + ' failures' : 'all good'}`,
  );
  process.exit(n ? 1 : 0);
})();
