/* ---------- comparison of two captures (data only; the text is built by the page) ---------- */
const grpBy = (a, f) => {
  const m = new Map();
  for (const x of a) {
    const k = f(x);
    (m.get(k) || m.set(k, []).get(k)).push(x);
  }
  return m;
};
const net = (ip) =>
  ip.includes(':') ? ip.split(':').slice(0, 4).join(':') + '::/64' : ip.split('.').slice(0, 3).join('.') + '.0/24';
const SOFT = /^w\.(nores|app|tlsalert|tlsmute|rstpend|dns)$/;
// Summarizes the capture by integration (client → server:port) or by service (server:port)
function profile(r, level) {
  if (r.kept) return keptProfile(r, level);
  const { C, P, names, hostHops, hostMac, macs } = r;
  const I = new Map();
  const N = new Map();
  const eph = (c) => c.proto === 'UDP' && c.port >= 32768 && !svc(c.port);
  const noise = new Set(r.D.filter((d) => /^scan|syn-flood|arp-scan/.test(d.sig)).flatMap((d) => [...d.convs]));
  const hit = (g, w) => {
    const o = (g.why[w[0]] = g.why[w[0]] || { w, n: 0 });
    o.n++;
  };
  for (const c of C) {
    if (!['TCP', 'UDP', 'ICMP'].includes(c.proto) || eph(c) || isMulti(c.b) || c.ie || noise.has(c.id)) continue;
    const k = (level === 'svc' ? '' : c.a + '>') + c.b + ':' + c.port + '/' + c.proto;
    let g = I.get(k);
    if (!g) {
      I.set(
        k,
        (g = {
          k,
          a: c.a,
          b: c.b,
          port: c.port,
          proto: c.proto,
          n: 0,
          ok: 0,
          fail: 0,
          na: 0,
          soft: 0,
          one: 0,
          why: {},
          rtt: [],
          think: [],
          worst: 0,
          seg: 0,
          re: 0,
          bytes: 0,
          tls: new Set(),
          cert: 0,
          mss: 0,
          nm: '',
          cl: new Set(),
          ids: new Set(),
        }),
      );
    }
    const tx = c.tx && c.tx.length ? c.tx : null;
    g.ids.add(c.id);
    g.cl.add(c.a);
    g.bytes += c.bytes;
    g.nm = g.nm || (c.port === 53 ? '' : c.nm) || names.get(c.b) || '';
    if (tx) {
      g.n += tx.length;
      for (const x of tx) {
        if (!x.r) {
          if (c.st === 'fail') {
            g.fail++;
            hit(g, ['w.dnsno']);
          } else {
            g.na++;
          }
        } else if (x.rc === 2 || x.rc === 5) {
          g.fail++;
          hit(g, ['w.dns', { r: RCODE[x.rc] }]);
        } else {
          g.ok++;
          g.think.push(x.rt);
        }
      }
      continue;
    }
    if (c.proto === 'TCP' && c.st !== 'fail' && (!c.nrep || c.nrep === c.pk.length)) g.one++; // only one side of it is in the file, so it proves nothing
    g.n++;
    if (c.st === 'na') g.na++;
    else if (c.st === 'fail') {
      g.fail++;
      hit(g, c.why[0]);
    } else {
      const s = c.why.find((w) => SOFT.test(w[0]) || (w[0] === 'w.http' && w[1].s >= 500));
      if (s) {
        g.soft++;
        hit(g, s);
      } else g.ok++;
    }
    if (c.rtt != null) g.rtt.push(c.rtt);
    if (c.think) for (const v of c.think) g.think.push(v);
    g.worst = Math.max(g.worst, c.maxTh || 0);
    if (c.s) {
      g.seg += c.s[0].data + c.s[1].data;
      g.re += c.retx || 0;
    }
    if (c.tlsv) g.tls.add(c.tlsv);
    if (c.cert) g.cert = c.cert[1];
    if (c.opt && c.opt[1] && c.opt[1].mss) g.mss = c.opt[1].mss;
  }
  for (const p of P) {
    if (p.app && p.app.k === 'dns' && p.app.qr && p.app.q && !p.app.rc) {
      for (const ip of p.app.ans) (N.get(p.app.q) || N.set(p.app.q, new Set()).get(p.app.q)).add(ip);
    }
  }
  for (const c of C) if (c.proto === 'TCP' && c.nm && /[a-z]/i.test(c.nm) && !N.has(c.nm)) N.set(c.nm, new Set([c.b]));
  return {
    I,
    N,
    hops: new Map([...hostHops].map(([k, v]) => [k, hop(v)])),
    mac: new Map([...macs].map(([k, v]) => [k, [...v.set]])),
    hostMac,
    D: r.D,
  };
}
const TLSN = {
  0x300: 'SSL 3.0',
  0x301: 'TLS 1.0',
  0x302: 'TLS 1.1',
  0x303: 'TLS 1.2',
  0x304: 'TLS 1.3',
  0x3ff: 'TLS 1.2/1.3',
};
// merges several clients of the same service into one side
function side(a) {
  a = a.filter(Boolean);
  if (!a.length) return null;
  const s = {
    n: 0,
    ok: 0,
    fail: 0,
    soft: 0,
    na: 0,
    one: 0,
    rn: 0,
    tn: 0,
    rtt: [],
    think: [],
    seg: 0,
    re: 0,
    worst: 0,
    why: {},
    cl: new Set(),
    ids: new Set(),
    tls: new Set(),
    mss: 0,
    cert: 0,
    from: '',
    b: a[0].b,
    port: a[0].port,
  };
  for (const g of a) {
    for (const k of ['n', 'ok', 'fail', 'soft', 'na', 'one', 'seg', 're']) s[k] += g[k];
    for (const v of g.rtt) s.rtt.push(v);
    for (const v of g.think) s.think.push(v);
    s.rn += g.rn ?? g.rtt.length;
    s.tn += g.tn ?? g.think.length;
    s.worst = Math.max(s.worst, g.worst);
    for (const [k, v] of Object.entries(g.why)) s.why[k] = { w: v.w, n: (s.why[k] ? s.why[k].n : 0) + v.n };
    g.cl.forEach((x) => s.cl.add(x));
    g.ids.forEach((x) => s.ids.add(x));
    g.tls.forEach((x) => s.tls.add(x));
    s.mss = s.mss || g.mss;
    s.cert = s.cert || g.cert;
    s.from = s.from || g.from || '';
  }
  s.mr = med(s.rtt);
  s.mt = med(s.think);
  s.loss = s.seg ? s.re / s.seg : 0;
  s.bad = (s.fail + s.soft) / (s.ok + s.fail + s.soft || 1);
  const w = Object.values(s.why).sort((x, y) => y.n - x.n)[0];
  s.top = w ? w.w : null;
  return s;
}
function judge(A, B) {
  // status and what got worse
  if (!A) return [B.bad > 0.5 ? 'newfail' : 'new', []];
  if (!B) return ['gone', []];
  if (B.bad >= A.bad + 0.1 && B.fail + B.soft) return ['broke', []];
  const w = [];
  if (A.mr != null && B.mr != null && B.mr > A.mr * 1.5 && B.mr - A.mr > 0.005) w.push('rtt');
  if (A.mt != null && B.mt != null && B.think.length > 1 && B.mt > A.mt * 2 && B.mt - A.mt > 0.1) w.push('think');
  if (B.loss > A.loss + 0.01 && B.re >= 3) w.push('loss');
  if (w.length) return ['worse', w];
  if (A.bad >= B.bad + 0.1) return ['better', []];
  if (
    (A.mr != null && B.mr != null && A.mr > B.mr * 1.5 && A.mr - B.mr > 0.005) ||
    (A.mt != null && B.mt != null && A.think.length > 1 && A.mt > B.mt * 2 && A.mt - B.mt > 0.1)
  ) {
    return ['better', ['fast']];
  }
  return ['same', []];
}
/**  */
function explainCards({ B, rows, cards, U }) {
  const common = rows.filter((x) => x.a && x.b).length;
  const good = cards.filter((c) => c.B && ['same', 'better', 'worse'].includes(c.st) && c.B.bad < 0.1);
  // explanation of each integration and link to the diagnosis of the "after" capture
  for (const c of cards) {
    c.under = U.filter((x) => x.ip === c.ip || (x.ips && x.ips.includes(c.ip)));
    const S = c.B;
    if (S) {
      const d = B.D.filter((d) => SIG[d.sig].step < 7 && [...S.ids].some((i) => d.convs.has(i)));
      c.D = d.map((x) => x.id);
    }
    const t = S && S.top ? S.top[0] : '';
    const oth = good.find((y) => y.ip === c.ip && y.port !== c.port);
    c.x =
      c.st === 'broke' || c.st === 'newfail'
        ? /synno|udpno/.test(t)
          ? oth
            ? ['h.fw', { port: String(c.port), other: String(oth.port) }]
            : ['h.gone']
          : t === 'w.refused'
            ? ['h.listen', { port: String(c.port) }]
            : /mtu|stuck/.test(t)
              ? ['h.mtu']
              : /dns/.test(t)
                ? ['h.dns']
                : t === 'w.icmp'
                  ? ['h.icmp']
                  : /tls/.test(t)
                    ? ['h.tls']
                    : ['h.app']
        : c.st === 'worse'
          ? [c.w[0] === 'rtt' ? 'h.rtt' : c.w[0] === 'think' ? 'h.think' : 'h.loss']
          : c.st === 'gone'
            ? ['h.absent']
            : c.st === 'new'
              ? ['h.new']
              : c.st === 'better'
                ? ['h.better']
                : ['h.same'];
  }
  // consequence: the failing server also lost one of its own dependencies
  for (const c of cards) {
    if (['broke', 'newfail', 'gone'].includes(c.st)) {
      const d = cards.find(
        (o) =>
          o !== c &&
          (o.st === 'broke' || o.st === 'newfail') &&
          (c.st === 'gone' ? o.cl.some((x) => c.cl.includes(x)) : o.cl.includes(c.ip)),
      );
      if (d) c.due = { ip: d.ip, port: d.port };
    }
  }
  return { common, good };
}

function compare(ra, rb, level, map = new Map()) {
  let lv = level || 'int';
  let A = profile(ra, lv);
  let B = profile(rb, lv);
  let auto = false;
  if (!level) {
    const both = [...A.I.keys()].filter((k) => B.I.has(k)).length;
    const As = profile(ra, 'svc');
    const Bs = profile(rb, 'svc');
    const s = [...As.I.keys()].filter((k) => Bs.I.has(k)).length;
    if (both < s * 0.5) {
      lv = 'svc';
      A = As;
      B = Bs;
      auto = true;
    }
  }
  // addresses that the person says are the same server or client
  if (map.size) {
    for (const P of [A]) {
      const t = (x) => map.get(x) || x;
      const I = new Map();
      for (const g of P.I.values()) {
        const b = t(g.b);
        const a = t(g.a);
        const k = (lv === 'svc' ? '' : a + '>') + b + ':' + g.port + '/' + g.proto;
        if (b !== g.b || a !== g.a) {
          I.set(k, { ...g, k, a, b, cl: new Set([...g.cl].map(t)), from: b !== g.b ? g.b : '' });
        } else if (!I.has(k)) I.set(k, { ...g, cl: new Set([...g.cl].map(t)) });
      }
      P.I = I;
    }
  }
  // name now pointing to another IP: old and new servers count as the same integration
  const mig = new Map();
  for (const [n, s] of A.N) {
    const t = B.N.get(n);
    if (!t || s.size !== 1 || t.size !== 1) continue;
    const o = [...s][0];
    const w = [...t][0];
    if (o !== w && ![...B.I.values()].some((g) => g.b === o) && ![...A.I.values()].some((g) => g.b === w)) {
      mig.set(o, [w, n]);
    }
  }
  for (const [k, g] of [...A.I]) {
    if (mig.has(g.b)) {
      const nk = (lv === 'svc' ? '' : g.a + '>') + mig.get(g.b)[0] + ':' + g.port + '/' + g.proto;
      if (B.I.has(nk) && !A.I.has(nk)) {
        A.I.delete(k);
        g.from = g.b;
        A.I.set(nk, g);
      }
    }
  }
  const rows = [];
  for (const k of new Set([...A.I.keys(), ...B.I.keys()])) {
    const a = A.I.get(k);
    const b = B.I.get(k);
    const [st, w] = judge(side([a]), side([b]));
    if (st === 'gone' && !a.ok) continue;
    rows.push({ k, a, b, g: b || a, st, w });
  }
  {
    const sk = (r) => r.g.b + ':' + r.g.port + '/' + r.g.proto;
    for (const v of grpBy(rows, sk).values()) {
      if (v.some((r) => r.a) && v.some((r) => r.b)) {
        for (const r of v) {
          if (r.st === 'new' || (r.st === 'gone' && v.some((x) => x.b && x.st !== 'gone'))) {
            const o = v.find((x) => !['new', 'gone'].includes(x.st));
            r.st = o ? o.st : 'same';
            r.w = o ? o.w : [];
          }
        }
      }
    }
  }
  const O = { broke: 0, newfail: 1, worse: 2, gone: 3, new: 4, better: 5, same: 6 };
  const cards = [
    ...grpBy(
      rows,
      (r) =>
        r.g.b +
        ':' +
        r.g.port +
        '/' +
        r.g.proto +
        '|' +
        r.st +
        (r.st === 'broke' ? Object.keys((r.b || r.a).why)[0] : ''),
    ).values(),
  ]
    .map((v) => {
      const a = side(v.map((r) => r.a));
      const b = side(v.map((r) => r.b));
      const g = v[0].g;
      return {
        st: v[0].st,
        w: [...new Set(v.flatMap((r) => r.w))],
        ip: g.b,
        port: g.port,
        proto: g.proto,
        name: v.map((r) => r.g.nm).find(Boolean) || '',
        cl: [...new Set(v.flatMap((r) => [...r.g.cl]))],
        A: a,
        B: b,
        rows: v,
      };
    })
    .sort((x, y) => O[x.st] - O[y.st] || (y.B || y.A).n - (x.B || x.A).n);
  // changes underneath: address, path, device, packet size, TLS, certificate
  const U = [];
  const seen = new Set([...B.I.values()].map((g) => g.b));
  const u = (k, ip, a, b, o = {}) => U.push({ k, ip, a, b, ...o });
  for (const [n, s] of A.N) {
    const t = B.N.get(n);
    if (!t) continue;
    const gone = [...s].filter((x) => !t.has(x));
    const neu = [...t].filter((x) => !s.has(x));
    if (gone.length && neu.length && gone.length === s.size) {
      u('addr', neu[0], gone.join(', '), neu.join(', '), { name: n });
    }
  }
  for (const [k, v] of grpBy(
    [...B.hops].filter(([ip, h]) => seen.has(ip) && A.hops.has(ip) && A.hops.get(ip) !== h),
    ([ip, h]) => A.hops.get(ip) + '>' + h,
  )) {
    const [x, y] = k.split('>');
    u('path', v[0][0], +x, +y, { ips: v.map((q) => q[0]) });
  }
  for (const [ip, m] of B.mac) {
    const o = A.mac.get(ip);
    if (o && !m.some((x) => o.includes(x))) u('mac', ip, o.join(', '), m.join(', '));
  }
  for (const c of cards) {
    if (c.A && c.B) {
      const v = (t) =>
        [...t]
          .map((x) => TLSN[x] || x)
          .sort()
          .join(', ');
      if (c.A.mss && c.B.mss && Math.abs(c.A.mss - c.B.mss) >= 8 && !U.some((x) => x.k === 'mss' && x.ip === c.ip)) {
        u('mss', c.ip, c.A.mss, c.B.mss);
      }
      if (c.A.tls.size && c.B.tls.size && v(c.A.tls) !== v(c.B.tls) && !U.some((x) => x.k === 'tls' && x.ip === c.ip)) {
        u('tls', c.ip, v(c.A.tls), v(c.B.tls));
      }
      if (c.A.cert && c.B.cert && c.A.cert !== c.B.cert) u('cert', c.ip, c.A.cert, c.B.cert);
    }
  }
  const { common, good } = explainCards({ B, rows, cards, U });
  // what the broken ones share and the good ones do not
  let shared = null;
  const br = cards.filter((c) => c.st === 'broke' || c.st === 'newfail');
  if (br.length > 1) {
    let best = 0;
    for (const [n, f] of [
      ['ip', (c) => c.ip],
      ['net', (c) => net(c.ip)],
      ['cl', (c) => (c.cl.length === 1 ? c.cl[0] : '')],
      ['port', (c) => c.port],
    ]) {
      for (const [v, a] of grpBy(br, f)) {
        if (!v || a.length < 2) continue;
        const ok = good.filter((c) => f(c) === v).length;
        const cov = a.length / br.length;
        const pur = a.length / (a.length + ok);
        const sc = cov * 0.6 + pur * 0.4;
        if (cov >= 0.6 && pur >= 0.5 && sc > best + 0.001) {
          best = sc;
          shared = { k: 's.' + n, v: String(v), n: a.length, of: br.length, ok };
        }
      }
    }
  }
  const key = (d) => d.sig + '|' + d.sub;
  const ka = new Set(A.D.map(key));
  const kb = new Set(B.D.map(key));
  return {
    level: lv,
    auto,
    rows,
    cards,
    U,
    common,
    shared,
    fNew: B.D.filter((d) => !ka.has(key(d))),
    fGone: A.D.filter((d) => !kb.has(key(d))),
    fSame: B.D.filter((d) => ka.has(key(d))),
    n: Object.fromEntries(Object.keys(O).map((k) => [k, cards.filter((c) => c.st === k).length])),
    ra,
    rb,
  };
}
