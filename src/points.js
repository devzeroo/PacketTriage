/** The packets of each pair of conversations, in each direction, joined by their contents. */
function matchPackets({ ra, rb, turned, body, T, pairs }) {
  // 2. packets of each pair, in each direction
  const conv = [];
  const D = [[], []];
  const some = [];
  const usual = [[], []];
  for (const [x, y, nat] of pairs) {
    const o = { a: x.c, b: y.c, nat, dir: [] };
    const tn = turned(x.c, y.c) ? 1 : 0;
    for (const d of [0, 1]) {
      const P = x.p.filter((p) => (p.dir || 0) === d);
      const Q = y.p.filter((p) => (p.dir || 0) === (d ^ tn));
      const tcp = x.c.proto === 'TCP';
      const isn = (L) => {
        const s = L.find((p) => p.fl & 2);
        return s ? s.seq : null;
      };
      const ia = tcp ? isn(P) : 0;
      const ib = tcp ? isn(Q) : 0;
      const rel = tcp && ia != null && ib != null && ia !== ib;
      const ids = (() => {
        const s = new Set(Q.map((p) => p.id).filter(Boolean));
        let h = 0;
        let n = 0;
        for (const p of P) {
          if (p.id) {
            n++;
            if (s.has(p.id)) h++;
          }
        }
        return n > 0 && h >= n * 0.5;
      })();
      const key = (p, z) =>
        (tcp ? ((p.seq - (rel ? z : 0)) >>> 0) + ',' + (rel ? '' : p.ack) + ',' : '') +
        body(p) +
        (ids ? ',' + (p.id || 0) : '');
      const m = new Map();
      const of = (k, i) => (m.get(k) || m.set(k, [[], []]).get(k))[i];
      for (const p of P) of(key(p, ia), 0).push(p);
      for (const q of Q) of(key(q, ib), 1).push(q);
      // packets that look the same, such as confirmations with no IP ID, are matched in order. When one of the points saw fewer of them, that waits for the usual time of the crossing
      const hit = [];
      const miss = [];
      const extra = [];
      const z = { hit, miss, extra, ids, rel };
      const one = [];
      for (const [u, v] of m.values()) {
        if (u.length === v.length) {
          u.forEach((p, i) => {
            hit.push([p, v[i]]);
            if (u.length === 1) one.push(T(rb, v[i]) - T(ra, p));
          });
        } else if (!u.length) extra.push(...v);
        else if (!v.length) miss.push(...u);
        else some.push([z, u, v, d]);
      }
      z.own =
        one.length >= 3
          ? pq(
              one.sort((x, y) => x - y),
              0.5,
            )
          : null;
      for (const v of one) usual[d].push(v);
      o.dir.push(z);
    }
    conv.push(o);
  }
  {
    const all = usual.map((l) =>
      l.length
        ? pq(
            l.sort((x, y) => x - y),
            0.5,
          )
        : null,
    );
    let room = 5e6;
    for (const [z, u, v, d] of some) {
      const far = z.own ?? all[d];
      const few = u.length < v.length;
      const S = few ? u : v;
      const L = few ? v : u;
      const n = S.length;
      const w = L.length - n + 1;
      const to = new Int32Array(n);
      if (far == null || (room -= n * w) < 0) for (let i = 0; i < n; i++) to[i] = i;
      else {
        // the order is kept: the i-th of the few goes to one of the places from i to i+w-1, and the sum of the distances from the usual time is the smallest
        let was = new Float64Array(w);
        const from = new Int32Array(n * w);
        for (let i = 0; i < n; i++) {
          const now = new Float64Array(w);
          let b = Infinity;
          let at = 0;
          for (let j = 0; j < w; j++) {
            if (was[j] < b) {
              b = was[j];
              at = j;
            }
            const x = S[i];
            const y = L[i + j];
            now[j] = b + Math.abs((few ? T(rb, y) - T(ra, x) : T(rb, x) - T(ra, y)) - far);
            from[i * w + j] = at;
          }
          was = now;
        }
        let j = 0;
        for (let k = 1; k < w; k++) if (was[k] < was[j]) j = k;
        for (let i = n - 1; i >= 0; i--) {
          to[i] = i + j;
          j = from[i * w + j];
        }
      }
      const used = new Set(to);
      S.forEach((x, i) => z.hit.push(few ? [x, L[to[i]]] : [L[to[i]], x]));
      L.forEach((x, i) => {
        if (!used.has(i)) (few ? z.extra : z.miss).push(x);
      });
    }
    const t = (x, y) => x.t - y.t;
    for (const o of conv) {
      o.dir.forEach((z, d) => {
        z.hit.sort((x, y) => x[0].t - y[0].t);
        z.miss.sort(t);
        z.extra.sort(t);
        z.dl = z.hit.map(([p, q]) => T(rb, q) - T(ra, p));
        for (const v of z.dl) D[d].push(v);
      });
    }
  }
  return { conv, D };
}

/** What was lost and how long each packet took, only inside the time when both points were capturing. */
function lossOf({ ra, rb, turned, T, conv, md, off, base }) {
  // 5. loss, only inside the time when both points were capturing
  const ea = [ra.cap.t0, ra.cap.t0 + ra.stats.dur];
  const eb = [rb.cap.t0 - off, rb.cap.t0 + rb.stats.dur - off];
  const pad = Math.max(0.05, (base || 0) * 2);
  const t0 = Math.max(ea[0], eb[0]) + (eb[0] > ea[0] + 0.001 ? pad : 0);
  const t1 = Math.min(ea[1], eb[1]) - (eb[1] < ea[1] - 0.001 ? pad : 0);
  const inT = (t) => t >= t0 - 1e-6 && t <= t1 + 1e-6;
  const tot = { ab: { n: 0, lost: 0, odd: 0, d: [] }, ba: { n: 0, lost: 0, odd: 0, d: [] } };
  const rows = [];
  for (const o of conv) {
    const r = { a: o.a.id, b: o.b.id, nat: o.nat, lost: [0, 0], odd: [0, 0], n: [0, 0], d: [[], []], when: [], ch: [] };
    for (const d of [0, 1]) {
      const z = o.dir[d];
      const fw = o.w[d] > 0;
      const k = fw ? 0 : 1;
      const t = fw ? tot.ab : tot.ba;
      const L = (fw ? z.miss : z.extra).filter((p) => inT(fw ? T(ra, p) : T(rb, p) - off));
      const X = (fw ? z.extra : z.miss).filter((p) => inT(fw ? T(rb, p) - off : T(ra, p)));
      r.n[k] += z.hit.length + L.length;
      r.lost[k] += L.length;
      r.odd[k] += X.length;
      t.n += z.hit.length + L.length;
      t.lost += L.length;
      t.odd += X.length;
      const dl = z.dl.map((v) => Math.max(0, fw ? v - off : off - v));
      for (const v of dl) r.d[k].push(v);
      for (const v of dl) t.d.push(v);
      for (const p of L.slice(0, 200)) r.when.push(fw ? T(ra, p) - ra.cap.t0 : T(rb, p) - off - ra.cap.t0);
      // what the path changed
      const h = z.hit;
      const one = (f, g) => {
        const m = new Map();
        for (const [p, q] of h) {
          const u = f(p);
          const v = f(q);
          if (u == null || v == null || u === v) continue;
          const x = u + '>' + v;
          m.set(x, (m.get(x) || 0) + 1);
        }
        const b = [...m].sort((x, y) => y[1] - x[1])[0];
        if (b && b[1] >= (g || 1) && b[1] >= h.length * 0.5) {
          const [u, v] = b[0].split('>');
          return fw ? [u, v] : [v, u];
        }
        return null;
      };
      const ch = (k, v, s) => v && r.ch.push({ k, a: v[0], b: v[1], w: s, fw });
      const syn = h.filter(([p]) => p.fl & 2);
      const o1 = (f) => {
        for (const [p, q] of syn) {
          const u = f(p);
          const v = f(q);
          if (u !== v) return fw ? [u ?? 0, v ?? 0] : [v ?? 0, u ?? 0];
        }
        return null;
      };
      ch(
        'ttl',
        one((p) => p.ttl),
      );
      if (!d && !turned(o.a, o.b)) {
        if (o.a.a !== o.b.a || (o.a.cp || 0) !== (o.b.cp || 0)) {
          r.ch.push({ k: 'snat', a: o.a.a + (o.a.cp ? ':' + o.a.cp : ''), b: o.b.a + (o.b.cp ? ':' + o.b.cp : '') });
        }
        if (o.a.b !== o.b.b || o.a.port !== o.b.port) {
          r.ch.push({
            k: 'dnat',
            a: o.a.b + (o.a.port ? ':' + o.a.port : ''),
            b: o.b.b + (o.b.port ? ':' + o.b.port : ''),
          });
        }
      }
      if (syn.length) {
        ch(
          'mss',
          o1((p) => p.mss),
        );
        ch(
          'ws',
          o1((p) => p.ws),
        );
        ch(
          'sack',
          o1((p) => (p.sack ? 1 : 0)),
        );
      }
      if (z.rel) r.ch.push({ k: 'isn', a: '', b: '', fw });
      if (!z.ids && h.some(([p, q]) => p.id && q.id && p.id !== q.id)) r.ch.push({ k: 'ipid', a: '', b: '', fw });
      ch(
        'vlan',
        one((p) => p.vlan ?? 0),
      );
      ch(
        'ecn',
        one((p) => (p.ce ? 1 : 0), 3),
      );
      if (h.length >= 10) {
        const v = one((p) => p.dscp || 0, Math.ceil(h.length * 0.8));
        ch('dscp', v);
      }
    }
    r.d = r.d.map((a) =>
      a.length
        ? {
            p50: md(a),
            p95: pq(
              [...a].sort((x, y) => x - y),
              0.95,
            ),
            max: a.reduce((m, v) => (v > m ? v : m), 0),
          }
        : null,
    );
    rows.push(r);
  }
  const st = (t) => {
    const s = t.d.sort((x, y) => x - y);
    return {
      n: t.n,
      lost: t.lost,
      odd: t.odd,
      p50: pq(s, 0.5),
      p95: pq(s, 0.95),
      p99: pq(s, 0.99),
      max: s.length ? s[s.length - 1] : null,
    };
  };
  return { t0, t1, inT, tot, rows, st };
}

/* ---------- the same traffic captured at two points of the network ----------
   Each packet of point A is looked for at point B. What is missing was lost on the way, what took longer was held on the way,
   and what is different was changed on the way. The two clocks do not have to agree: the difference is measured. */
function points(ra, rb) {
  const side = (r) => {
    const L = [];
    for (const c of r.C) {
      if (!['TCP', 'UDP', 'ICMP'].includes(c.proto)) continue;
      L.push({ c, r, p: c.pk.map((i) => r.P.at(i)).filter((p) => !p.frag || p.proto !== 'Other') });
    }
    return L;
  };
  const A = side(ra);
  const B = side(rb);
  const k5 = (c) => {
    const x = c.a + ' ' + (c.cp || 0);
    const y = c.b + ' ' + c.port;
    return (x < y ? x + '|' + y : y + '|' + x) + c.proto;
  };
  const turned = (p, q) =>
    p.a === q.b && p.b === q.a && (p.cp || 0) === q.port && p.port === (q.cp || 0) && !(p.a === q.a && p.b === q.b);
  // a packet described without what a router or a NAT may change
  const body = (p) => {
    const a = p.app;
    return p.proto === 'ICMP'
      ? a
        ? [a.ty, a.id, a.sq, p.pl].join()
        : ''
      : p.proto === 'TCP'
        ? [p.fl & 23, p.pl].join()
        : [p.pl, a && a.id !== undefined ? a.id : '', a && a.k === 'rtp' ? a.sq + '/' + a.ss : ''].join();
  };
  const T = (r, p) => r.cap.t0 + p.t;
  // 1. conversations: by address, and then by content for those that crossed a NAT
  const pairs = [];
  const freeB = new Map();
  for (const x of B) (freeB.get(k5(x.c)) || freeB.set(k5(x.c), []).get(k5(x.c))).push(x);
  const left = [];
  for (const x of A) {
    const l = freeB.get(k5(x.c));
    if (l && l.length) {
      let j = 0;
      if (l.length > 1) {
        const s = x.p[0];
        const q = l.findIndex((y) => y.p[0] && y.p[0].seq === s.seq && y.p[0].id === s.id);
        if (q >= 0) j = q;
      }
      pairs.push([x, l.splice(j, 1)[0], 0]);
    } else left.push(x);
  }
  {
    const by = new Map();
    const sig = (x) => {
      const o = [];
      for (const p of x.p.slice(0, 8)) {
        if (p.proto === 'TCP' && p.fl & 2) o.push('s' + p.seq + '/' + (p.fl & 16 ? 1 : 0));
        if (p.id) o.push('i' + p.id + '/' + body(p));
        else if (p.proto !== 'TCP') o.push('b' + body(p));
        else if (p.pl) o.push('q' + p.seq + '/' + p.pl);
      }
      return o;
    };
    for (const l of freeB.values()) {
      for (const x of l) for (const s of sig(x)) (by.get(s) || by.set(s, []).get(s)).push(x);
    }
    const used = new Set();
    for (const x of left) {
      const n = new Map();
      for (const s of sig(x)) {
        for (const y of by.get(s) || []) if (!used.has(y) && y.c.proto === x.c.proto) n.set(y, (n.get(y) || 0) + 1);
      }
      let best = null;
      let m = 0;
      let tie = false;
      for (const [y, v] of n) {
        const w = v + (y.c.b === x.c.b || y.c.a === x.c.a ? 1.5 : 0) + (y.c.port === x.c.port ? 0.5 : 0);
        if (w > m) {
          best = y;
          m = w;
          tie = false;
        } else if (w === m) tie = true;
      }
      if (best && !tie && m >= Math.min(2, x.p.length) + 0.5) {
        used.add(best);
        pairs.push([x, best, 1]);
      }
    }
    for (const [k, l] of freeB) {
      freeB.set(
        k,
        l.filter((y) => !used.has(y)),
      );
    }
  }
  const { conv, D } = matchPackets({ ra, rb, turned, body, T, pairs });
  const hits = conv.reduce((s, o) => s + o.dir[0].hit.length + o.dir[1].hit.length, 0);
  if (!hits) return { ok: false, convs: [0, A.length, B.length] };
  // Captures of different moments can still hold equal contents, such as a monitor that asks the same thing every minute.
  // Between two points of one path the differences of time stay together; between different moments they are scattered.
  {
    const s = [...D[0], ...D[1]].sort((x, y) => x - y);
    if (s.length >= 10 && pq(s, 0.9) - pq(s, 0.1) > 5) return { ok: false, convs: [0, A.length, B.length] };
  }
  // 3. which way each direction crosses: a router lowers the TTL. Without one, the direction that arrives later at B.
  const min = (a) => a.reduce((m, v) => (v < m ? v : m), Infinity);
  const md = (a) =>
    pq(
      [...a].sort((x, y) => x - y),
      0.5,
    );
  const way = (o) =>
    o.dir.map((z) => {
      let v = 0;
      for (const [p, q] of z.hit.slice(0, 50)) if (p.ttl != null && q.ttl != null) v += Math.sign(p.ttl - q.ttl);
      return Math.sign(v);
    });
  const F = [];
  const G = [];
  for (const o of conv) {
    const w = way(o);
    if (w[0] && !w[1]) w[1] = -w[0];
    if (w[1] && !w[0]) w[0] = -w[1];
    o.w = w;
  }
  const known = conv.filter((o) => o.w[0]);
  const byTtl = known.length > 0;
  if (!byTtl) {
    const a = min(D[0]);
    const b = min(D[1]);
    const f = a >= b ? 1 : -1;
    for (const o of conv) o.w = [f, -f];
  } else {
    const v = known.reduce((s, o) => s + o.w[0], 0) >= 0 ? 1 : -1;
    for (const o of conv) if (!o.w[0]) o.w = [v, -v];
  }
  for (const o of conv) for (const d of [0, 1]) (o.w[d] > 0 ? F : G).push(...o.dir[d].dl); // F: from A to B. G: from B to A
  // 4. clocks: the fastest packet of each way took about the same time
  const fa = F.length ? min(F) : null;
  const ga = G.length ? -G.reduce((m, v) => (v > m ? v : m), -Infinity) : null;
  const two = fa != null && ga != null;
  const off = two ? (fa - ga) / 2 : fa != null ? fa : -ga;
  const base = two ? Math.max(0, (fa + ga) / 2) : null;
  // drift: one clock that runs faster than the other pulls the two ways apart by the same amount, in opposite directions. A queue or another path changes only one way, or both to the same side
  const drift = (() => {
    if (!two) return null;
    const S = [[], []];
    for (const o of conv) {
      for (const d of [0, 1]) for (const [p, q] of o.dir[d].hit) S[o.w[d] > 0 ? 0 : 1].push([p.t, T(rb, q) - T(ra, p)]);
    }
    const line = (L) => {
      if (L.length < 30) return null;
      L.sort((x, y) => x[0] - y[0]);
      const a = L[0][0];
      const span = L[L.length - 1][0] - a;
      if (span < 60) return null;
      const n = Math.min(12, Math.floor(L.length / 8));
      const B = Array.from({ length: n }, () => []);
      for (const v of L) B[Math.min(n - 1, Math.floor(((v[0] - a) / span) * n))].push(v);
      const m = B.filter((b) => b.length >= 3).map((b) => [md(b.map((v) => v[0])), md(b.map((v) => v[1]))]);
      if (m.length < 3) return null;
      const s = [];
      const part = [[], []];
      for (let i = 0; i < m.length; i++) {
        for (let j = i + 1; j < m.length; j++) {
          const v = (m[j][1] - m[i][1]) / (m[j][0] - m[i][0]);
          s.push(v);
          if (j <= m.length >> 1) part[0].push(v);
          if (i >= (m.length - 1) >> 1) part[1].push(v);
        }
      }
      return { s: md(s), h: part.map((p) => (p.length ? md(p) : NaN)), n: L.length, span };
    };
    const f = line(S[0]);
    const g = line(S[1]);
    if (!f || !g) return null;
    const v = (f.s + g.s) / 2;
    const err = Math.abs(f.s - g.s) / 2;
    if (
      Math.abs(v) < 1e-4 ||
      err > Math.abs(v) * 0.3 ||
      [...f.h, ...g.h].some((h) => !(Math.abs(h - v) <= Math.abs(v) * 0.5))
    ) {
      return null;
    }
    return {
      ppm: Math.round(v * 1e6),
      err: Math.max(1, Math.round(err * 1e6)),
      n: f.n + g.n,
      span: Math.min(f.span, g.span),
    };
  })();
  const { t0, t1, inT, tot, rows, st } = lossOf({ ra, rb, turned, T, conv, md, off, base });
  // changes seen in most conversations describe the equipment, so they are shown once
  const CH = new Map();
  const noPort = (v) => String(v).replace(/^(\d+\.\d+\.\d+\.\d+):\d+$/, '$1');
  for (const r of rows) {
    for (const c of r.ch) {
      const nat = c.k === 'snat' || c.k === 'dnat';
      const k =
        c.k +
        (c.k === 'ttl'
          ? c.fw + '|' + (c.a - c.b)
          : nat
            ? '|' + noPort(c.b)
            : ['mss', 'ws', 'sack', 'vlan', 'ecn', 'dscp'].includes(c.k)
              ? '|' + c.a + '|' + c.b + '|' + c.fw
              : '');
      const z = CH.get(k) || { ...c, n: 0, from: new Set(), hops: c.k === 'ttl' ? c.a - c.b : 0 };
      z.n++;
      if (nat) {
        z.from.add(z.n > 1 || c.k === 'snat' ? noPort(c.a) : c.a);
        z.b = c.k === 'snat' ? noPort(z.b) : z.b;
      }
      CH.set(k, z);
    }
  }
  for (const z of CH.values()) {
    z.from = [...z.from];
    if (z.from.length > 1) z.a = '';
  }
  const only = (L) => L.filter((x) => x.p.length && x.p.some((p) => inT(x.r === ra ? T(ra, p) : T(rb, p) - off)));
  const oa = only(left.filter((x) => !conv.some((o) => o.a === x.c)));
  const ob = only([...freeB.values()].flat());
  // where the time goes, for the connections that open inside both captures: before A, between the points, after B
  const seg = [];
  for (const o of conv) {
    if (o.a.rttS === undefined || o.b.rttS === undefined) continue;
    const f = o.w[0] > 0;
    const near = f ? o.a : o.b;
    const far = f ? o.b : o.a;
    seg.push([near.rttC ?? null, Math.max(0, near.rttS - far.rttS), far.rttS]);
  }
  const sg = (i) => {
    const a = seg.map((s) => s[i]).filter((v) => v != null);
    return a.length ? md(a) : null;
  };
  rows.sort(
    (x, y) =>
      y.lost[0] + y.lost[1] - x.lost[0] - x.lost[1] ||
      ((y.d[0] || y.d[1] || {}).p95 || 0) - ((x.d[0] || x.d[1] || {}).p95 || 0),
  );
  return {
    ok: true,
    byTtl,
    drift,
    off,
    two,
    base,
    win: [t0 - ra.cap.t0, t1 - ra.cap.t0],
    ab: st(tot.ab),
    ba: st(tot.ba),
    rows,
    ch: [...CH.values()].sort((x, y) => y.n - x.n),
    onlyA: oa.map((x) => x.c.id),
    onlyB: ob.map((x) => x.c.id),
    convs: [conv.length, A.length, B.length],
    nat: conv.filter((o) => o.nat).length,
    seg: seg.length ? { n: seg.length, near: sg(0), mid: sg(1), far: sg(2) } : null,
    fwd: known.length ? known.reduce((s, o) => s + o.w[0], 0) >= 0 : conv[0].w[0] > 0,
  };
}
