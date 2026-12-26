/* ---------- validation of a change: criteria, tolerances and baselines ---------- */
const pq = (a, q) => (a.length ? a[Math.min(a.length - 1, Math.max(0, Math.ceil(a.length * q) - 1))] : null);
// what a change may cost. pct: how much worse, and by at least abs seconds; pp: percentage points
const CRITERIA = {
  q: 95,
  min: 5,
  rtt: { pct: 20, abs: 0.005 },
  ttfb: { pct: 30, abs: 0.05 },
  dns: { pct: 30, abs: 0.02 },
  loss: { pp: 1 },
  ok: { pp: 2 },
  strict: false,
  need: [],
  map: [],
  allow: [],
};
const lim = (v, d, hi) => {
  v = Number(v);
  return Number.isFinite(v) && v >= 0 ? Math.min(v, hi) : d;
};
function criteria(o) {
  o = o && typeof o === 'object' ? o : {};
  const D = CRITERIA;
  const g = (k, f, hi) => lim(o[k] && o[k][f], D[k][f], hi);
  const L = (a) =>
    Array.isArray(a)
      ? a
          .filter((x) => typeof x === 'string' && x.trim())
          .map((x) => x.trim().slice(0, 300))
          .slice(0, 500)
      : [];
  return {
    q: [50, 90, 95, 99].includes(+o.q) ? +o.q : 95,
    min: Math.max(1, lim(o.min, 5, 1e6)),
    rtt: { pct: g('rtt', 'pct', 1e4), abs: g('rtt', 'abs', 60) },
    ttfb: { pct: g('ttfb', 'pct', 1e4), abs: g('ttfb', 'abs', 600) },
    dns: { pct: g('dns', 'pct', 1e4), abs: g('dns', 'abs', 60) },
    loss: { pp: g('loss', 'pp', 100) },
    ok: { pp: g('ok', 'pp', 100) },
    strict: o.strict === true,
    need: L(o.need),
    map: L(o.map),
    allow: L(o.allow),
  };
}
// "10.0.0.5 -> 10.9.0.5": the same server, with a new address
const mapOf = (L) => {
  const m = new Map();
  for (const l of L) {
    const x = /^(\S+?)\s*(?:->|=>|→|=|\s)\s*(\S+)$/.exec(l);
    if (x && kindOf(x[1]) === 'ip' && kindOf(x[2]) === 'ip') m.set(x[1].toLowerCase(), x[2].toLowerCase());
  }
  return m;
};

// A baseline is what a comparison needs from a capture, without its packets. It can be saved, and used as the "before" months later.
const QN = 101;
const thin = (a) => {
  const s = [...a].sort((x, y) => x - y);
  return s.length <= QN ? s : Array.from({ length: QN }, (_, i) => s[Math.round((i * (s.length - 1)) / (QN - 1))]);
};
const r6 = (x) => Math.round(x * 1e6) / 1e6;
function baseline(r, o = {}) {
  const pf = (lv) =>
    [...profile(r, lv).I.values()]
      .sort((a, b) => b.n - a.n)
      .slice(0, 3000)
      .map((g) => ({
        ...g,
        ids: undefined,
        rtt: thin(g.rtt).map(r6),
        rn: g.rtt.length,
        think: thin(g.think).map(r6),
        tn: g.think.length,
        tls: [...g.tls],
        cl: [...g.cl].slice(0, 200),
        worst: r6(g.worst),
      }));
  const p = profile(r, 'svc');
  return JSON.stringify(
    {
      schema: 'packettriage-baseline/1',
      name: o.name || '',
      version: o.version || '',
      created_utc: o.at || '',
      sha256: o.sha || '',
      first_packet_utc: r.cap.t0 > 1e8 ? I18N.iso(r.cap.t0) : '',
      stats: { n: r.stats.n, dur: r.stats.dur, bytes: r.stats.bytes, c: r.C.length, oneway: !!r.stats.oneway },
      svc: pf('svc'),
      int: pf('int'),
      names: [...p.N].slice(0, 3000).map(([k, v]) => [k, [...v].slice(0, 20)]),
      hosts: [...r.names].slice(0, 3000),
      hops: [...p.hops],
      mac: [...p.mac],
      findings: r.D.map((d) => ({ sig: d.sig, sub: d.sub, sev: d.sev, n: d.n, conf: d.conf, t: d.t, p: d.p })),
    },
    (k, v) => (v instanceof Set ? [...v].slice(0, 50) : v instanceof Map ? undefined : v),
  );
}
// the file may come from anyone: only known fields, of the expected type, get in
function readBaseline(text) {
  let j;
  try {
    j = JSON.parse(text);
  } catch {
    return null;
  }
  if (!j || j.schema !== 'packettriage-baseline/1' || !Array.isArray(j.svc) || !Array.isArray(j.int)) return null;
  const n = (v, d = 0) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : d);
  const s = (v, l = 300) => (typeof v === 'string' ? v.slice(0, l) : '');
  const arr = (v, l) => (Array.isArray(v) ? v.slice(0, l) : []);
  const nums = (v) => arr(v, QN).map((x) => n(x));
  const plain = (v, k = 0) =>
    typeof v === 'string'
      ? v.slice(0, 500)
      : typeof v === 'number' || typeof v === 'boolean'
        ? v
        : Array.isArray(v) && k < 3
          ? v.slice(0, 50).map((x) => plain(x, k + 1))
          : v && typeof v === 'object' && k < 3
            ? Object.fromEntries(
                Object.entries(v)
                  .slice(0, 40)
                  .filter(([x]) => x !== '__proto__')
                  .map(([x, y]) => [x, plain(y, k + 1)]),
              )
            : null;
  const g = (x) => {
    const why = {};
    for (const [k, v] of Object.entries(x.why && typeof x.why === 'object' ? x.why : {}).slice(0, 20)) {
      if (v && Array.isArray(v.w) && /^w\.\w+$/.test(v.w[0])) {
        why[s(k)] = { w: [v.w[0], plain(v.w[1]) || {}], n: n(v.n) };
      }
    }
    return {
      k: s(x.k),
      a: s(x.a),
      b: s(x.b),
      port: n(x.port),
      proto: s(x.proto, 8),
      n: n(x.n),
      ok: n(x.ok),
      fail: n(x.fail),
      na: n(x.na),
      soft: n(x.soft),
      one: n(x.one),
      why,
      rtt: nums(x.rtt),
      rn: n(x.rn),
      think: nums(x.think),
      tn: n(x.tn),
      worst: n(x.worst),
      seg: n(x.seg),
      re: n(x.re),
      bytes: n(x.bytes),
      tls: new Set(arr(x.tls, 10).map((y) => n(y))),
      cert: n(x.cert),
      mss: n(x.mss),
      nm: s(x.nm),
      cl: new Set(arr(x.cl, 200).map((y) => s(y))),
      ids: new Set(),
    };
  };
  const ok = (a) =>
    arr(a, 3000)
      .filter((x) => x && typeof x === 'object' && s(x.k) && s(x.b))
      .map(g);
  const pr = (a, f) =>
    new Map(
      arr(a, 5000)
        .filter((x) => Array.isArray(x) && typeof x[0] === 'string')
        .map((x) => [s(x[0]), f(x[1])]),
    );
  const D = arr(j.findings, 500)
    .filter((d) => d && SIG[d.sig])
    .map((d, i) => ({
      id: i,
      sig: d.sig,
      sub: s(d.sub),
      sev: ['crit', 'warn', 'info'].includes(d.sev) ? d.sev : 'info',
      n: n(d.n),
      t: n(d.t),
      conf: 'c2',
      convs: new Set(),
      p: plain(d.p) || {},
    }));
  const st = j.stats || {};
  const N = pr(j.names, (v) => new Set(arr(v, 20).map((x) => s(x))));
  const hops = pr(j.hops, (v) => n(v));
  const mac = pr(j.mac, (v) => arr(v, 20).map((x) => s(x)));
  return {
    base: {
      name: s(j.name),
      at: s(j.created_utc, 40),
      version: s(j.version, 40),
      sha: s(j.sha256, 64),
      first: s(j.first_packet_utc, 40),
    },
    stats: { n: n(st.n), dur: n(st.dur), bytes: n(st.bytes), oneway: st.oneway === true },
    C: { length: n(st.c) },
    D,
    names: pr(j.hosts, (v) => s(v)),
    kept: { svc: ok(j.svc), int: ok(j.int), N, hops, mac },
  };
}
const keptProfile = (r, lv) => {
  const k = r.kept;
  return {
    I: new Map(k[lv === 'svc' ? 'svc' : 'int'].map((g) => [g.k, { ...g }])),
    N: new Map(k.N),
    hops: k.hops,
    mac: k.mac,
    hostMac: new Map(),
    D: r.D,
  };
};

/* Verdict of a change. Each service that both sides have is measured the same way on the two sides, so a longer capture
     does not look worse than a short one: rates per minute, percentages and percentiles, never totals.
     Approval needs proof. A capture with only one direction, or a service seen from one side only, does not give it. */
function validate(ra, rb, crit) {
  const K = criteria(crit);
  const Q = K.q / 100;
  const cmp = compare(ra, rb, 'svc', mapOf(K.map));
  const rows = [];
  const S = (a) => [...a].sort((x, y) => x - y);
  const nq = (s, k) => (s ? s[k] : 0);
  const worse = (t, a, b, na, nb) =>
    a == null || b == null
      ? 'none'
      : na < K.min || nb < K.min
        ? 'few'
        : b > a * (1 + t.pct / 100) && b - a > t.abs
          ? 'bad'
          : 'ok';
  const perf = (bad) => (bad === 'bad' ? (K.strict ? 'fail' : 'degr') : bad === 'ok' ? 'pass' : bad);
  const need = K.need.map((x) => {
    const m = /^(.*?)(?::(\d+))?$/.exec(x);
    return { x, h: m[1].toLowerCase(), p: m[2] ? +m[2] : 0, hit: false, dim: false };
  });
  const isNeed = (c) =>
    need.filter(
      (w) => (w.h === '*' || !w.h || w.h === c.ip || w.h === (c.name || '').toLowerCase()) && (!w.p || w.p === c.port),
    );
  const all = {
    A: { ok: 0, bad: 0, seg: 0, re: 0, rtt: [], dns: [], think: [] },
    B: { ok: 0, bad: 0, seg: 0, re: 0, rtt: [], dns: [], think: [] },
  };
  const wt = (L, a, n) => {
    if (a.length) L.push([a, n / a.length]);
  };
  const half = (s) => !!s && s.one > 0 && s.one >= (s.n - s.fail) / 2;
  const oneA = !!ra.stats.oneway;
  const oneB = !!rb.stats.oneway;
  for (const c of cmp.cards) {
    const a = c.A;
    const b = c.B;
    const w = isNeed(c);
    const dns = c.port === 53 || c.port === 5353;
    const dimA = half(a);
    const dimB = half(b);
    for (const x of w) {
      if (b && b.ok && !dimB) x.hit = true;
      else if (dimB) x.dim = true;
    }
    const ck = [];
    const add = (k, x, y, st, o = {}) => ck.push({ k, a: x, b: y, st, ...o });
    if (a && b) {
      const ta = a.ok + a.fail + a.soft;
      const tb = b.ok + b.fail + b.soft;
      const sa = ta ? a.ok / ta : null;
      const sb = tb ? b.ok / tb : null;
      add('ok', sa, sb, sa == null || sb == null ? 'none' : sa - sb > K.ok.pp / 100 + 1e-9 ? 'fail' : 'pass', {
        na: ta,
        nb: tb,
      });
      const ar = S(a.rtt);
      const br = S(b.rtt);
      const at = S(a.think);
      const bt = S(b.think);
      if (!dns) {
        add('rtt', pq(ar, Q), pq(br, Q), perf(worse(K.rtt, pq(ar, Q), pq(br, Q), a.rn, b.rn)), { na: a.rn, nb: b.rn });
      }
      const t = dns ? 'dns' : 'ttfb';
      add(t, pq(at, Q), pq(bt, Q), perf(worse(K[t], pq(at, Q), pq(bt, Q), a.tn, b.tn)), { na: a.tn, nb: b.tn });
      if (c.proto === 'TCP') {
        add(
          'loss',
          a.seg ? a.loss : null,
          b.seg ? b.loss : null,
          !a.seg || !b.seg
            ? 'none'
            : a.seg < K.min || b.seg < K.min
              ? 'few'
              : b.loss - a.loss > K.loss.pp / 100
                ? K.strict
                  ? 'fail'
                  : 'degr'
                : 'pass',
          { na: a.seg, nb: b.seg },
        );
      }
      for (const [T, s] of [
        [all.A, a],
        [all.B, b],
      ]) {
        T.ok += s.ok;
        T.bad += s.fail + s.soft;
        T.seg += s.seg;
        T.re += s.re;
        if (dns) wt(T.dns, s.think, s.tn);
        else {
          wt(T.rtt, s.rtt, s.rn);
          wt(T.think, s.think, s.tn);
        }
      }
    }
    const st =
      dimA || (dimB && !(b.fail + b.soft > 0 && ck.some((x) => x.st === 'fail')))
        ? 'dim'
        : ck.some((x) => x.st === 'fail')
          ? 'fail'
          : !a
            ? b.bad > 0.5
              ? 'fail'
              : 'new'
            : !b
              ? w.length
                ? 'fail'
                : 'gone'
              : ck.some((x) => x.st === 'degr')
                ? 'degr'
                : ck.some((x) => x.st === 'pass')
                  ? 'pass'
                  : 'none';
    rows.push({
      ip: c.ip,
      port: c.port,
      proto: c.proto,
      name: c.name,
      cl: c.cl.length,
      need: w.length > 0,
      st,
      ck,
      ids: b ? [...b.ids] : [],
      D: c.D || [],
      x: c.x,
      was: (a && a.from) || '',
      na: nq(a, 'n') / Math.max(ra.stats.dur / 60, 1 / 60),
      nb: nq(b, 'n') / Math.max(rb.stats.dur / 60, 1 / 60),
    });
  }
  const O = { fail: 0, degr: 1, dim: 2, gone: 3, new: 4, none: 5, pass: 6 };
  rows.sort((x, y) => O[x.st] - O[y.st] || y.need - x.need || y.nb - x.nb);
  const miss = need.filter((w) => !w.hit && !w.dim).map((w) => w.x);
  const unsure = need.filter((w) => !w.hit && w.dim).map((w) => w.x);
  const cnt = (k) => rows.filter((r) => r.st === k).length;
  // percentile over the common services, each measure counted as many times as it stands for
  const wp = (L) => {
    const f = L.flatMap(([a, w]) => a.map((v) => [v, w])).sort((x, y) => x[0] - y[0]);
    const t = f.reduce((s, x) => s + x[1], 0);
    let c = 0;
    for (const [v, w] of f) {
      c += w;
      if (c >= t * Q - 1e-9) return v;
    }
    return null;
  };
  const rate = (T) => (T.ok + T.bad ? T.ok / (T.ok + T.bad) : null);
  const A = all.A;
  const B = all.B;
  const per = (r, v) => v / Math.max(r.stats.dur / 60, 1 / 60);
  const sum = [
    ['rtt', wp(A.rtt), wp(B.rtt)],
    ['ttfb', wp(A.think), wp(B.think)],
    ['dns', wp(A.dns), wp(B.dns)],
    ['loss', A.seg ? A.re / A.seg : null, B.seg ? B.re / B.seg : null],
    ['ok', rate(A), rate(B)],
    ['cpm', per(ra, ra.C.length), per(rb, rb.C.length)],
    ['bpm', per(ra, ra.stats.bytes), per(rb, rb.stats.bytes)],
  ].map(([k, a, b]) => ({ k, a, b }));
  const newBad = cmp.fNew.filter((d) => d.sev !== 'info');
  const notes = [];
  // something broken that was not there before. Loss and delay are left to the limits, which measure them, and nothing is new when the first capture could not show it
  const grave = oneA
    ? []
    : newBad.filter((d) => d.sev === 'crit' && SIG[d.sig].type !== 'perf' && !K.allow.includes(d.sig));
  if (oneA || oneB) notes.push([oneA && oneB ? 'va.n.one2' : oneA ? 'va.n.oneA' : 'va.n.oneB', {}]);
  else if (cnt('dim')) notes.push(['va.n.dim', { n: cnt('dim') }]);
  const x = ra.stats.dur;
  const y = rb.stats.dur;
  if (Math.max(x, y) > Math.min(x, y) * 3) notes.push(['va.n.dur', { a: x, b: y }]);
  if (rows.some((r) => r.ck.some((c) => c.st === 'few'))) notes.push(['va.n.few', { n: K.min }]);
  if (cnt('gone')) notes.push(['va.n.gone', { n: cnt('gone') }]);
  if (!cmp.common) notes.push(['va.n.none', {}]);
  const st =
    !cmp.common && !miss.length
      ? 'none'
      : miss.length || cnt('fail') || grave.length
        ? 'fail'
        : oneA || oneB || unsure.length || (!cnt('pass') && !cnt('degr'))
          ? 'none'
          : cnt('degr')
            ? 'degr'
            : 'pass';
  const why =
    st === 'none'
      ? !cmp.common
        ? 'va.novd'
        : oneA || oneB || unsure.length || cnt('dim')
          ? 'va.novone'
          : 'va.novfew'
      : st === 'fail' && !miss.length && !cnt('fail')
        ? 'va.failnew'
        : { pass: 'va.passd', degr: 'va.degrd', fail: 'va.faild' }[st];
  return {
    st,
    why,
    rows,
    sum,
    miss,
    unsure,
    grave,
    notes,
    crit: K,
    cmp,
    newBad,
    n: {
      pass: cnt('pass'),
      degr: cnt('degr'),
      fail: cnt('fail') + miss.filter((m) => !rows.some((r) => r.st === 'fail' && r.need)).length,
      other: cnt('new') + cnt('gone') + cnt('none') + cnt('dim'),
    },
  };
}
