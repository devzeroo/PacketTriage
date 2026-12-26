/* ---------- the root cause, explained ----------
     rca() chooses one cause for each problem. This says why it won, what speaks against it, what the capture could not show, why the others
     lost, what tells them apart and where to capture next. It changes no link and no finding. There is no percentage: nothing here was calibrated. */
const HV = 'packettriage-causes/1';
// numbers of both problems that support the link (+) or weaken it (-). A number that was not measured says nothing
// The time that somebody stood still is compared inside the longest wait, in the same conversation. The sum of all the conversations would explain any wait
const wait = (k) => (a, b, C) => {
  let v = a.p[k === 'rto' ? 'rtw' : k === 'zw' ? 'dur' : 'max'];
  let m = b.p.max;
  if (!(v > 0) || !(m > 0)) return null;
  if (k !== 'dns') {
    let c;
    for (const i of b.convs) if (!c || (C[i].maxTh || 0) > (c.maxTh || 0)) c = C[i];
    if (!c || !c.inTh || !(c.maxTh > 0)) return null;
    v = c.inTh[k] || 0;
    m = c.maxTh;
  }
  return v >= m * 0.4 ? ['+', 'hy.' + k, { a: v, b: m }] : v < m * 0.1 ? ['-', 'hy.' + k + 'n', { a: v, b: m }] : null;
};
const MEASURE = { 'tcp-loss>app-slow': wait('rto'), 'tcp-zero>app-slow': wait('zw'), 'dns-slow>app-slow': wait('dns') };
const FAR = (a, b) => ['+', 'hy.rtt', { a: a.p.rtt, b: b.p.max }];
MEASURE['rtt-high>app-slow'] = MEASURE['rtt-high>db-slow'] = FAR;
// a capture that loses packets looks like these
const LOSSY = new Set('tcp-loss tcp-ooo tcp-spur ping-loss voip-loss'.split(' '));
// the path itself is slow or loses packets, with no doubt that the service answers
const PATH = new Set([
  ...LOSSY,
  ...'tcp-stuck tcp-zero tcp-win-shrink rtt-high rtt-jit mtu-hole mtu-icmp vxlan-mtu'.split(' '),
]);
// where another capture helps: both ends of the path, the server, the server and what it asks for, the machine itself, the segment, or nowhere because the answer is already in the packets
const WHERE = {};
for (const [k, l] of Object.entries({
  both: 'tcp-loss tcp-stuck tcp-ooo tcp-spur tcp-interm tcp-synretry tcp-idle tcp-kadead tcp-win-shrink rtt-high rtt-jit mtu-hole mtu-icmp vxlan-mtu mss-low ping-dead ping-loss voip-loss voip-oneway voip-jit esp-oneway v6-frag ip-frag ip-ecn dsr-src dsr-arp',
  server:
    'tcp-timeout tcp-host tcp-half tcp-empty app-none udp-none dns-none dns-refused quic-none nfs-none ike-none dc-none tls-mute tcp-reuse lb-probe icmp-port',
  back: 'app-slow app-empty http-cut greet-slow http-gw http-500 http-503 http-timeout grpc-down grpc-err db-slow db-lock dns-slow dns-fail kafka-err tcp-backlog h2-goaway',
  rst: 'tcp-refused tcp-reset tls-reset rst-why',
  host: 'tcp-zero tcp-nows tcp-dack',
})) {
  for (const s of l.split(' ')) WHERE[s] = k;
}
const placeOf = (s) => WHERE[s] || { 1: 'seg', 2: 'none', 3: 'path', 4: 'server', 5: 'none', 6: 'host' }[SIG[s].step];

// x: what rca() knows. E: every pair that has something in common, the strongest first. up: the one that was chosen for each problem. no: what was ruled out
function explain(x) {
  const { C, D, E, up, no, trees, cap, caps, stats } = x;
  const has = (id) => caps.some((c) => c.sig === id);
  const clock = cap.nots || has('cap-time-back') || has('cap-clock-jump');
  const by = (L, o = new Map()) => {
    for (const e of L) (o.get(e.b) || o.set(e.b, []).get(e.b)).push(e);
    return o;
  };
  const all = by(E);
  const out = by(no);
  const above = (i) => {
    const l = [];
    for (let e = up.get(i); e; e = up.get(e.a)) l.push(e.a);
    return l;
  };
  const is = (e, k) => e.ev.some((v) => v[0] === k);
  const gone = (e) => is(e, 'rc.after');
  const timeOnly = (e) => is(e, 'rc.any');
  // why another cause of the same problem was not the one: [reason, values, still open]
  const lost = (w, e) => {
    const W = above(w.b);
    const A = above(e.a);
    if (W.includes(e.a)) return ['ry.before', { d: w.a }];
    if (A.includes(w.b)) return ['ry.loop', {}];
    if (A.includes(w.a) || (A.length && A.at(-1) === W.at(-1))) return ['ry.same', { d: W.at(-1) }];
    if (e.sc < w.sc) {
      return gone(e) && !gone(w)
        ? ['ry.after', {}]
        : timeOnly(e) && !timeOnly(w)
          ? ['ry.any', {}]
          : is(w, 'rc.conv') && !is(e, 'rc.conv')
            ? ['ry.conv', {}]
            : is(e, 'rc.apart') && !is(w, 'rc.apart')
              ? e.ev.find((v) => v[0] === 'rc.apart')
              : D[w.b].on - D[e.a].te > 60
                ? ['ry.old', { a: D[w.b].on - D[e.a].te }]
                : ['ry.less', {}];
    }
    if (e.k !== w.k) return ['ry.seq', {}];
    const t = D[e.a].on - D[w.a].on;
    return [t > 0 ? 'ry.tie' : 'ry.tie0', { a: t }, 1];
  };
  // what to do to tell two causes of the same problem apart
  const kind = (i) => {
    const s = SIG[D[i].sig];
    return s.step === 2 ? 'dns' : PATH.has(s.id) ? 'net' : 'srv';
  };
  const tell = (w, e) => {
    const a = kind(w.a);
    const b = kind(e.a);
    if (w.k === 's' || e.k === 's') return ['dt.log', { x: (D[w.b].p.clients || [])[0] || D[w.b].p.ip || '' }];
    if (a !== b && (a === 'dns' || b === 'dns')) return ['dt.dns', {}];
    if (a !== b && /^(app|db)-slow$/.test(D[w.b].sig) && !is(w, 'rc.dep') && !is(e, 'rc.dep')) return ['dt.net', {}];
    return ['dt.fix', { d: w.a, e: w.b }];
  };
  const single = (c) => x.rich.has(c) && (!c.nrep || c.nrep === c.pk.length);
  const some = (s, f) => {
    let n = 0;
    let k = 0;
    for (const i of s) {
      if (k++ >= 5000) break;
      if (f(i)) n++;
    }
    return n;
  };

  const list = [];
  for (const d of D) {
    const w = up.get(d.id);
    const ruled = (out.get(d.id) || [])
      .filter((e) => !w || e.a !== w.a)
      .slice(0, 2)
      .map((e) => ({ a: e.a, st: 'contradicted', why: e.why }));
    if (!w) {
      if (ruled.length) list.push({ b: d.id, a: null, st: 'none', up: [], dn: [], miss: [], alt: ruled, more: 0 });
      continue;
    }
    const a = D[w.a];
    const pro = w.ev
      .filter((v) => v[0] !== 'rc.after' && v[0] !== 'rc.apart' && !(clock && v[0] === 'rc.before'))
      .map((v) => (v[0] === 'rc.before' && v[1].t < 1e-6 ? ['hy.now', {}] : v));
    const con = w.ev.filter((v) => v[0] === 'rc.after' || v[0] === 'rc.apart');
    const miss = [];
    const m = MEASURE[a.sig + '>' + d.sig]?.(a, d, C);
    if (m) (m[0] === '+' ? pro : con).push(m.slice(1));
    if (is(w, 'rc.conv') && d.convs.size > 1) {
      const n = some(d.convs, (i) => a.convs.has(i));
      const t = Math.min(d.convs.size, 5000);
      if (n >= t * 0.9) pro[pro.findIndex((v) => v[0] === 'rc.conv')] = ['hy.all', { n, m: t }];
      else if (n < t * 0.5) con.push(['hy.few', { n: t - n, m: t }]);
    }
    const lone = some(d.convs, (i) => single(C[i]));
    if (clock) miss.push(['hy.clock', {}]);
    if (lone) miss.push(['hy.lone', { n: lone, m: Math.min(d.convs.size, 5000) }]);
    if (x.lost && (LOSSY.has(a.sig) || ABSENT.has(a.sig))) miss.push(['hy.lost', { n: x.lost }]);
    if (a.conf === 'c1') miss.push(['hy.weak', {}]);
    if (cap.cut) miss.push(['hy.cut', { n: stats.n }]);
    const seen = new Set([w.a]);
    const alt = [];
    let more = 0;
    let tie = 0;
    for (const e of all.get(d.id)) {
      if (e === w || seen.has(e.a)) continue;
      seen.add(e.a);
      const [k, p, open] = lost(w, e);
      if (open) tie = 1;
      if (alt.length >= 3) {
        more++;
        continue;
      }
      const rival = !/^ry\.(before|loop|same)$/.test(k);
      alt.push({
        a: e.a,
        st: open ? 'undetermined' : 'plausible',
        why: [k, p],
        ...(rival ? { tell: tell(w, e) } : {}),
      });
    }
    list.push({
      b: d.id,
      a: w.a,
      k: w.k === 's' ? 'sequence' : timeOnly(w) ? 'association' : 'causal_candidate',
      st:
        tie || timeOnly(w)
          ? 'undetermined'
          : w.k === 'c' && w.sc >= 4 && !con.length && !miss.length
            ? 'supported'
            : 'plausible',
      ...(tie ? { tie } : {}),
      up: pro,
      dn: con,
      miss,
      alt: alt.concat(ruled),
      more,
    });
  }

  // for each first cause: how long it lasted, how much traffic, and where the next capture would answer more
  const roots = trees.map((t) => {
    const d = D[t.root];
    const cv = new Set();
    const k = placeOf(d.sig);
    const c = [...d.convs].map((i) => C[i])[0] || {};
    const srv = d.p.ip || c.b || '';
    const cl = (d.p.clients || [])[0] || c.a || '';
    let t0 = d.on;
    let t1 = d.on;
    let by = 0;
    for (const i of t.ids) {
      t0 = Math.min(t0, D[i].on);
      t1 = Math.max(t1, D[i].te);
      for (const j of D[i].convs) cv.add(j);
    }
    for (const j of cv) by += C[j].bytes || 0;
    const near = x.point;
    const code =
      k === 'both' || k === 'server'
        ? near === 'server'
          ? 'cn.client'
          : near === 'client'
            ? 'cn.server'
            : 'cn.both'
        : 'cn.' + k;
    const at =
      code === 'cn.client' || (k === 'host' && d.sig !== 'tcp-zero' && d.sig !== 'tcp-nows') ? cl : d.p.who || srv;
    return {
      root: t.root,
      t0,
      t1,
      by,
      next: [
        code === 'cn.host' && SIG[d.sig].step === 6
          ? 'cn.attack'
          : !at && !/seg|none|path/.test(code)
            ? 'cn.path'
            : code,
        { x: at, y: code === 'cn.client' ? srv : cl, p: c.port || 0 },
      ],
    };
  });
  return { v: HV, roots, list, pairs: E.length, ruled: no.length };
}
