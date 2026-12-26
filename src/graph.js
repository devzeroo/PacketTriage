/* ================= investigation graph: entities and what links them =================
     Built from the packets and conversations of one capture. A link is "seen" when the packets say it, and "inferred" when this program
     concluded it: then it carries the reason. Two addresses are never said to be one machine, and a certificate is the same only when its
     whole content is the same. Entities: h: address, d: name, c: certificate, f: finding, i: indicator. */
const certKey = (p) =>
  p.cert[4] || '@' + p.src + '|' + p.cert[0] + '|' + p.cert[1] + '|' + (p.cert[3] || []).slice(0, 5).join(',');
const GMAX = { hosts: 6000, names: 4000, certs: 1500, links: 30000, frames: 20 };
// the hosts of a finding, by the same rule as the inventory of assets: a finding that touches a crowd belongs to who caused it
function whoOf(d, C) {
  const A = new Set();
  const B = new Set();
  const H = new Set();
  let k = 0;
  for (const i of d.convs) {
    if (k++ > 5000) break;
    A.add(C[i].a);
    B.add(C[i].b);
  }
  for (const s of [A, B]) if (s.size <= 50) for (const ip of s) if (isHost(ip)) H.add(ip);
  for (const ip of [d.p.ip, d.sub, d.p.cl0]) {
    if (typeof ip === 'string' && (ipNum(ip) >= 0 || ipBytes(ip)) && isHost(ip)) H.add(ip);
  }
  return H;
}
function graph(r) {
  const { P, C, D } = r;
  const H = new Map();
  const cut = { hosts: 0, names: 0, certs: 0, links: 0 };
  const skip = { group: 0, arp: 0 };
  for (const c of C) {
    if (c.proto === 'ARP') {
      skip.arp++;
      continue;
    }
    if (!isHost(c.a) || !isHost(c.b)) {
      skip.group++;
      continue;
    }
    for (const [ip, d] of [
      [c.a, 0],
      [c.b, 1],
    ]) {
      let h = H.get(ip);
      if (!h) H.set(ip, (h = { ip, tx: 0, rx: 0, n: 0, f: 0, t0: c.t0, t1: c.t1, w: 0 }));
      h.tx += c.by[d];
      h.rx += c.by[1 - d];
      h.n++;
      if (c.st === 'fail') h.f++;
      if (c.t0 < h.t0) h.t0 = c.t0;
      if (c.t1 > h.t1) h.t1 = c.t1;
      if (c.a === c.b) break;
    }
  }
  // too many addresses: the ones with findings stay first, then the ones that moved more data
  if (H.size > GMAX.hosts) {
    for (const d of D) {
      for (const ip of whoOf(d, C)) {
        const h = H.get(ip);
        if (h) h.w = Math.max(h.w, { crit: 3, warn: 2, info: 1 }[d.sev]);
      }
    }
    const L = [...H.values()].sort((x, y) => y.w - x.w || y.tx + y.rx - x.tx - x.rx || (x.ip < y.ip ? -1 : 1));
    cut.hosts = L.length - GMAX.hosts;
    for (const h of L.slice(GMAX.hosts)) H.delete(h.ip);
  }
  const N = [];
  const E = new Map();
  const names = new Map();
  const certs = new Map();
  for (const h of H.values()) {
    N.push({
      id: 'h:' + h.ip,
      k: isPriv(normIp(h.ip)) ? 'host' : 'ext',
      v: h.ip,
      tx: h.tx,
      rx: h.rx,
      n: h.n,
      f: h.f,
      t0: h.t0,
      t1: h.t1,
    });
  }
  const link = (k, a, b, t) => {
    const id = k + ' ' + a + ' > ' + b;
    let e = E.get(id);
    if (!e) {
      if (E.size >= GMAX.links) {
        cut.links++;
        return null;
      }
      E.set(id, (e = { id, k, a, b, inf: 0, n: 0, t0: t, t1: t, fr: [] }));
    }
    if (t < e.t0) e.t0 = t;
    if (t > e.t1) e.t1 = t;
    return e;
  };
  const proof = (e, p) => {
    e.n++;
    if (e.fr.length < GMAX.frames) e.fr.push([p.i, p.c]);
  };
  // conversations: one link for each pair, from who started it. by: bytes in that direction and back
  for (const c of C) {
    if (c.proto === 'ARP' || c.a === c.b || !H.has(c.a) || !H.has(c.b)) continue;
    const e = link('talk', 'h:' + c.a, 'h:' + c.b, c.t0);
    if (!e) continue;
    if (!e.by) {
      e.by = [0, 0];
      e.pr = new Map();
      e.fail = e.syn = 0;
    }
    e.n++;
    e.by[0] += c.by[0];
    e.by[1] += c.by[1];
    if (c.t1 > e.t1) e.t1 = c.t1;
    if (c.st === 'fail') e.fail++;
    if (c.proto !== 'TCP' || c.synT !== undefined) e.syn++;
    const x = protoOf(c);
    if (e.pr.size < 40 || e.pr.has(x)) e.pr.set(x, (e.pr.get(x) || 0) + 1);
    if (e.fr.length < GMAX.frames) e.fr.push([P.at(c.pk[0]).i, c.id]);
  }
  const name = (q, p) => {
    q = String(q).toLowerCase().replace(/\.$/, '');
    if (!q || q.length > 253 || /\.arpa$/.test(q) || /^[\d.]+$/.test(q) || q.includes(':')) return null;
    let n = names.get(q);
    if (!n) {
      if (names.size >= GMAX.names) {
        cut.names++;
        return null;
      }
      names.set(q, (n = { id: 'd:' + q, k: 'name', v: q, n: 0, nx: 0, by: new Set(), t0: p.t, t1: p.t }));
    }
    n.n++;
    if (p.t < n.t0) n.t0 = p.t;
    if (p.t > n.t1) n.t1 = p.t;
    return n;
  };
  const used = [];
  for (const p of P) {
    if (p.c === undefined || (!p.app && !p.cert) || p.ev === 'cdup') continue;
    if (p.app) {
      for (let m = -1; m < (p.more ? p.more.length : 0); m++) {
        const a = m < 0 ? p.app : p.more[m];
        if (a.k === 'dns' && a.q) {
          const n = name(a.q, p);
          if (!n) continue;
          n.by.add('dns');
          if (!a.qr) {
            if (H.has(p.src)) {
              const e = link('ask', 'h:' + p.src, n.id, p.t);
              if (e) {
                (e.via = e.via || new Set()).add('dns');
                proof(e, p);
              }
            }
          } else {
            if (a.rc === 3) n.nx++;
            if (a.ans) {
              for (const ip of a.ans) {
                if (H.has(ip) || isHost(ip)) {
                  if (!H.has(ip)) {
                    if (H.size >= GMAX.hosts) {
                      cut.hosts++;
                      continue;
                    }
                    H.set(ip, 1);
                    N.push({
                      id: 'h:' + ip,
                      k: isPriv(normIp(ip)) ? 'host' : 'ext',
                      v: ip,
                      tx: 0,
                      rx: 0,
                      n: 0,
                      f: 0,
                      t0: p.t,
                      t1: p.t,
                      only: 'dns',
                    });
                  }
                  const e = link('dns', n.id, 'h:' + ip, p.t);
                  if (e) proof(e, p);
                }
              }
            }
          }
        } else if ((a.k === 'tls' && a.m === 'ch' && a.sni) || (a.k === 'http' && a.me && a.host)) {
          const v = a.k === 'tls' ? 'tls' : 'http';
          const n = name(v === 'tls' ? a.sni : a.host.replace(/:\d+$/, ''), p);
          if (!n) continue;
          n.by.add(v);
          if (H.has(p.src)) {
            const e = link('ask', 'h:' + p.src, n.id, p.t);
            if (e) {
              (e.via = e.via || new Set()).add(v);
              proof(e, p);
            }
          }
          if (a.me !== 'CONNECT' && H.has(p.dst)) used.push([n.id, p, v]);
        }
      }
    }
    if (p.cert && H.has(p.src)) {
      const k = certKey(p);
      let n = certs.get(k);
      if (!n) {
        if (certs.size >= GMAX.certs) {
          cut.certs++;
          continue;
        }
        const [t0, t1, self, nm, fp] = p.cert;
        certs.set(
          k,
          (n = {
            id: 'c:' + k,
            k: 'cert',
            v: fp || '',
            nm: (nm || []).slice(0, 20),
            from: t0,
            to: t1,
            self: self ? 1 : 0,
            n: 0,
            t0: p.t,
            t1: p.t,
          }),
        );
      }
      n.n++;
      if (p.t > n.t1) n.t1 = p.t;
      const e = link('cert', 'h:' + p.src, n.id, p.t);
      if (e) proof(e, p);
    }
  }
  // a name that was asked of an address, with no DNS answer that says it: the address probably serves it, and nothing more
  for (const [n, p, v] of used) {
    if (E.has('dns ' + n + ' > h:' + p.dst)) continue;
    const e = link('at', n, 'h:' + p.dst, p.t);
    if (e) {
      e.inf = 1;
      (e.via = e.via || new Set()).add(v);
      proof(e, p);
    }
  }
  for (const n of [...names.values(), ...certs.values()]) N.push(n);
  return { N, E: [...E.values()], cut, skip };
}
/** Adds what can change while a capture is open (findings, also of the person's rules, and indicators), and the indexes used to walk around */
function graphMore(G, r, ioc = []) {
  const N = new Map(G.N.map((n) => [n.id, { ...n, sev: '' }]));
  const E = G.E.map((e) => ({ ...e, sev: '' }));
  const pair = new Map(E.map((e) => [e.id, e]));
  const adj = new Map();
  const S = ['', 'info', 'warn', 'crit'];
  const up = (o, s) => {
    if (o && S.indexOf(s) > S.indexOf(o.sev)) o.sev = s;
  };
  const put = (e) => {
    if (!pair.has(e.id)) {
      pair.set(e.id, e);
      E.push(e);
    }
  };
  const bare = (ip, t) => {
    const id = 'h:' + ip;
    if (!N.has(id)) {
      N.set(id, {
        id,
        k: isPriv(normIp(ip)) ? 'host' : 'ext',
        v: ip,
        tx: 0,
        rx: 0,
        n: 0,
        f: 0,
        t0: t,
        t1: t,
        sev: '',
        only: 'find',
      });
    }
    return id;
  };
  for (const d of r.D) {
    const id = 'f:' + d.sig + '|' + d.sub;
    if (N.has(id)) continue;
    const te = d.te ?? d.on;
    N.set(id, { id, k: 'find', v: d.sig, d: d.id, sev: d.sev, n: d.n, t0: d.on, t1: te });
    for (const ip of whoOf(d, r.C)) {
      const a = bare(ip, d.on);
      up(N.get(a), d.sev);
      put({
        id: 'find ' + a + ' > ' + id,
        k: 'find',
        a,
        b: id,
        inf: 1,
        n: d.convs.size,
        t0: d.on,
        t1: te,
        fr: [],
        d: d.id,
        sev: d.sev,
      });
    }
    const cs = new Set();
    let k = 0;
    for (const i of d.convs) {
      if (k++ > 5000) break;
      const c = r.C[i];
      if (c.cert && /^tls-/.test(d.sig)) cs.add('c:' + certKey({ cert: c.cert, src: c.b }));
      if (c.proto !== 'ARP') {
        const e = pair.get('talk h:' + c.a + ' > h:' + c.b);
        up(e, d.sev);
        if (e) (e.ds = e.ds || new Set()).add(d.id);
      }
    }
    if (/^tls-(exp|soon|self|name|cert)$/.test(d.sig)) {
      for (const a of cs) {
        if (N.has(a) && cs.size <= 20) {
          up(N.get(a), d.sev);
          put({
            id: 'find ' + a + ' > ' + id,
            k: 'find',
            a,
            b: id,
            inf: 1,
            n: d.convs.size,
            t0: d.on,
            t1: te,
            fr: [],
            d: d.id,
            sev: d.sev,
          });
        }
      }
    }
  }
  for (const h of ioc) {
    const id = 'i:' + h.v;
    N.set(id, {
      id,
      k: 'ioc',
      v: h.v,
      nm: h.nm,
      ik: h.k,
      old: h.old,
      where: h.where,
      sev: 'crit',
      n: h.n,
      t0: h.t,
      t1: h.t,
    });
    for (const [a, x] of h.on || []) {
      if (N.has(a)) {
        put({
          id: 'ioc ' + a + ' > ' + id,
          k: 'ioc',
          a,
          b: id,
          inf: 0,
          n: 1,
          t0: x.t,
          t1: x.t,
          fr: [[x.f, -1]],
          via: new Set([x.w]),
          sev: 'crit',
        });
      }
    }
  }
  E.forEach((e, i) => {
    for (const x of [e.a, e.b]) {
      const l = adj.get(x);
      if (l) l.push(i);
      else adj.set(x, [i]);
    }
  });
  return { N, E, adj, cut: G.cut, skip: G.skip };
}
const gRank = { crit: 3e6, warn: 2e6, info: 5e5, '': 0 };
/** The part of the graph that is asked for. f: {kinds:Set, sev, hit(node), roots:Set (only these and their neighbors), more:Set (always in), max, links}.
      Entities that match come with their neighbors, marked as context, and the strongest ones are kept when there are too many. */
function graphPick(M, f = {}) {
  const { N, E, adj } = M;
  const okK = (n) => !f.kinds || f.kinds.has(n.k);
  const near = (id) => (adj.get(id) || []).map((i) => (E[i].a === id ? E[i].b : E[i].a));
  const role = new Map();
  if (f.roots && f.roots.size) {
    for (const id of f.roots) if (N.has(id)) role.set(id, 1);
    for (const id of f.roots) for (const o of near(id)) if (!role.has(o) && okK(N.get(o))) role.set(o, 1);
  } else for (const n of N.values()) if (okK(n)) role.set(n.id, 1);
  if (f.sev || f.hit) {
    const on = new Set();
    for (const id of role.keys()) {
      const n = N.get(id);
      if ((!f.sev || (f.sev === 'none' ? !n.sev : n.sev === f.sev)) && (!f.hit || f.hit(n))) on.add(id);
    }
    const all = new Set(role.keys());
    role.clear();
    for (const id of on) role.set(id, 1);
    for (const id of on) for (const o of near(id)) if (all.has(o) && !on.has(o)) role.set(o, 0);
  }
  const score = (id) => {
    const n = N.get(id);
    return (
      (role.get(id) ? 1e7 : 0) +
      gRank[n.sev] +
      (n.k === 'ioc' ? 4e6 : 0) +
      Math.min(4e5, (adj.get(id) || []).length * 1000) +
      Math.min(9e4, Math.log2(1 + (n.tx || 0) + (n.rx || 0)) * 2000)
    );
  };
  const max = f.max || 250;
  const ml = f.links || 1000;
  let ids = [...role.keys()];
  const all = ids.length;
  let L = [];
  for (let i = 0; i < E.length; i++) {
    if (role.has(E[i].a) && role.has(E[i].b) && (role.get(E[i].a) || role.get(E[i].b))) L.push(i);
  }
  const allE = L.length;
  const scope = new Set(ids);
  const scopeE = L;
  if (ids.length > max) {
    const s = new Map(ids.map((id) => [id, score(id) + (f.more && f.more.has(id) ? 1e9 : 0)]));
    const O = ids.sort((a, b) => s.get(b) - s.get(a) || (a < b ? -1 : 1));
    const keep = new Set(); // strongest first, each one with its strongest neighbor, so that few stay alone
    for (const id of O) {
      if (keep.size >= max) break;
      keep.add(id);
      if (keep.size < max) {
        let b = '';
        let v = -1;
        for (const o of near(id)) {
          if (keep.has(o)) {
            b = '';
            break;
          }
          if (s.has(o) && s.get(o) > v) {
            v = s.get(o);
            b = o;
          }
        }
        if (b) keep.add(b);
      }
    }
    ids = [...keep];
    L = L.filter((i) => keep.has(E[i].a) && keep.has(E[i].b));
  }
  if (L.length > ml) {
    L = L.map((i) => [i, gRank[E[i].sev] + (E[i].k === 'talk' ? 0 : 4e5) + E[i].n])
      .sort((a, b) => b[1] - a[1] || a[0] - b[0])
      .slice(0, ml)
      .map((x) => x[0]);
  }
  return { ids: ids.sort(), links: L.sort((a, b) => a - b), role, scope, scopeE, all, allE };
}
/** Positions. The same entities always end in the same places: no random numbers. Repulsion looks only at the cells around, so the time grows
      with the number of entities and not with its square. by: 'link' (what is connected stays close) or 'kind' (one column for each kind). */
const COLS = { host: 0, name: 1, ext: 2, cert: 3, find: 4, ioc: 4 };
function graphPlace(M, ids, links, by = 'link') {
  const n = ids.length;
  const X = new Float64Array(n);
  const Y = new Float64Array(n);
  const at = new Map(ids.map((id, i) => [id, i]));
  const K = ids.map((id) => M.N.get(id).k);
  const L = links
    .map((i) => [at.get(M.E[i].a), at.get(M.E[i].b)])
    .filter((l) => l[0] !== undefined && l[1] !== undefined);
  const deg = new Uint32Array(n);
  for (const [a, b] of L) {
    deg[a]++;
    deg[b]++;
  }
  const pos = () => new Map(ids.map((id, i) => [id, [X[i], Y[i]]]));
  if (!n) return pos();
  if (by === 'kind') {
    // columns, and inside each one the order that keeps links short
    const col = [[], [], [], [], []];
    ids.forEach((id, i) => col[COLS[K[i]]].push(i));
    const nb = ids.map(() => []);
    for (const [a, b] of L) {
      nb[a].push(b);
      nb[b].push(a);
    }
    col.forEach((c) => c.sort((a, b) => deg[b] - deg[a] || (ids[a] < ids[b] ? -1 : 1)));
    const rank = () =>
      col.forEach((c) =>
        c.forEach((i, k) => {
          Y[i] = (k - (c.length - 1) / 2) / Math.max(1, c.length);
        }),
      );
    rank();
    for (let t = 0; t < 8; t++) {
      for (const c of t % 2 ? [...col].reverse() : col) {
        const m = new Map(c.map((i) => [i, nb[i].length ? nb[i].reduce((s, j) => s + Y[j], 0) / nb[i].length : Y[i]]));
        c.sort((a, b) => m.get(a) - m.get(b) || a - b);
      }
      rank();
    }
    let x = 0;
    for (const c of col) {
      if (!c.length) continue;
      const rows = Math.max(9, Math.ceil(Math.sqrt(c.length * 2.2)));
      const w = Math.ceil(c.length / rows);
      c.forEach((i, k) => {
        const q = Math.floor(k / rows);
        const h = Math.min(rows, c.length - q * rows);
        X[i] = x + q * 130 + (k % 2 && h > 6 ? 22 : 0);
        Y[i] = ((k % rows) - (h - 1) / 2) * 62;
      });
      x += (w - 1) * 130 + 230;
    }
    return pos();
  }
  const k = 92 * Math.min(1.5, Math.max(1, Math.sqrt(L.length / n / 2)));
  const wide = Math.sqrt(n) * k * 0.62;
  const home = [-1, -0.1, 0.55, 1.05, 1.15].map((v) => v * wide * 0.55);
  // start: a spiral, the most connected in the middle
  [...ids.keys()]
    .sort((a, b) => deg[b] - deg[a] || a - b)
    .forEach((i, r) => {
      const a = r * 2.399963;
      const d = k * 0.6 * Math.sqrt(r + 0.5);
      X[i] = Math.cos(a) * d * 1.35 + home[COLS[K[i]]] * 0.8;
      Y[i] = Math.sin(a) * d * 0.75;
    });
  const FX = new Float64Array(n);
  const FY = new Float64Array(n);
  const R = k * 2.6;
  const turns = n <= 300 ? 320 : n <= 1000 ? 180 : 90;
  for (let t = 0; t < turns; t++) {
    FX.fill(0);
    FY.fill(0);
    const cell = new Map();
    for (let i = 0; i < n; i++) {
      const q = Math.floor(X[i] / R) * 65536 + Math.floor(Y[i] / R);
      const c = cell.get(q);
      if (c) c.push(i);
      else cell.set(q, [i]);
    }
    for (const [q, c] of cell) {
      for (const dq of [0, 1, 65535, 65536, 65537]) {
        const o = dq ? cell.get(q + dq) : c;
        if (!o) continue;
        for (let ii = 0; ii < c.length; ii++) {
          const i = c[ii];
          for (let jj = dq ? 0 : ii + 1, e = Math.min(o.length, jj + 160); jj < e; jj++) {
            const j = o[jj];
            let dx = X[i] - X[j];
            let dy = (Y[i] - Y[j]) * 1.35;
            let d = dx * dx + dy * dy;
            if (d > R * R) continue;
            if (d < 1) {
              dx = ((i % 7) - 3) * 0.7 + 0.1;
              dy = ((j % 5) - 2) * 0.7 + 0.1;
              d = 1;
            }
            const f = ((k * k) / d) * 0.9;
            FX[i] += dx * f;
            FY[i] += dy * f;
            FX[j] -= dx * f;
            FY[j] -= dy * f;
          }
        }
      }
    }
    for (const [a, b] of L) {
      const dx = X[b] - X[a];
      const dy = Y[b] - Y[a];
      const d = Math.hypot(dx, dy) || 1;
      const f = ((d - k * (deg[a] > 1 && deg[b] > 1 ? 1.5 : 1)) * 0.55) / Math.sqrt(Math.min(deg[a], deg[b]) || 1);
      FX[a] += (dx / d) * f;
      FY[a] += (dy / d) * f;
      FX[b] -= (dx / d) * f;
      FY[b] -= (dy / d) * f;
    }
    const cool = k * 0.45 * (1 - t / turns) + 1.5;
    for (let i = 0; i < n; i++) {
      FX[i] += (home[COLS[K[i]]] - X[i]) * 0.035;
      FY[i] -= Y[i] * 0.06;
      const d = Math.hypot(FX[i], FY[i]) || 1;
      const m = Math.min(d, cool) / d;
      X[i] += FX[i] * m;
      Y[i] += FY[i] * m;
    }
  }
  // room for the text under each one
  const W = 106;
  const G = 58;
  for (let t = 0; t < 40; t++) {
    let moved = 0;
    const cell = new Map();
    for (let i = 0; i < n; i++) {
      const q = Math.floor(X[i] / W) * 65536 + Math.floor(Y[i] / G);
      const c = cell.get(q);
      if (c) c.push(i);
      else cell.set(q, [i]);
    }
    for (const [q, c] of cell) {
      for (const dq of [0, 1, 65535, 65536, 65537]) {
        const o = dq ? cell.get(q + dq) : c;
        if (!o) continue;
        for (let ii = 0; ii < c.length; ii++) {
          for (let jj = dq ? 0 : ii + 1; jj < o.length; jj++) {
            const i = c[ii];
            const j = o[jj];
            const dx = X[i] - X[j];
            const dy = Y[i] - Y[j];
            const ox = W - Math.abs(dx);
            const oy = G - Math.abs(dy);
            if (ox <= 0 || oy <= 0) continue;
            moved = 1;
            if (ox / W < oy / G) {
              const s = (dx || i - j) > 0 ? ox / 2 : -ox / 2;
              X[i] += s;
              X[j] -= s;
            } else {
              const s = (dy || i - j) > 0 ? oy / 2 : -oy / 2;
              Y[i] += s;
              Y[j] -= s;
            }
          }
        }
      }
    }
    if (!moved) break;
  }
  return pos();
}
/* ---------- the same graph by zones: networks as areas, and inside each one the addresses that do the same thing as one block ----------
     Only addresses are blocks. Names, certificates and findings belong to the addresses they touch, and are read in the panel.
     what(ip) -> the roles of an address; open: Set of blocks shown address by address. Nothing is left out: every address is in one block. */
const JOBS = [
  'gw',
  'dc',
  'dns',
  'ident',
  'db',
  'file',
  'mail',
  'web',
  'voip',
  'mq',
  'print',
  'ot',
  'k8s',
  'mon',
  'time',
  'remote',
  'srv',
  'client',
  'other',
  'mute',
];
const SERVE = new Set(JOBS.slice(0, 17));
const jobOf = (n, roles) => {
  const r = (roles || []).map((x) => (x === 'dhcp' ? 'dns' : x));
  for (const j of JOBS) if (r.includes(j)) return j;
  return r.includes('scan') ? 'client' : !n.tx ? 'mute' : 'other';
};
const netOf = (ip) => {
  const x = normIp(ip);
  return x.includes(':') ? x.split(':').slice(0, 4).join(':') + '::/64' : x.split('.').slice(0, 3).join('.') + '.0/24';
};
function graphZones(
  M,
  {
    what = () => [],
    open = new Set(),
    ids = null,
    own = 4,
    out = 6,
    area = null,
    weigh = null,
    mark = (n) => n.sev === 'crit' || n.sev === 'warn',
  } = {},
) {
  const { N, E, adj } = M;
  const H = [...N.values()].filter((n) => (n.k === 'host' || n.k === 'ext') && (!ids || ids.has(n.id)));
  const nets = new Map();
  const W = { crit: 3, warn: 2, info: 0, '': 0 };
  // how much an address stands out: a finding that touches a crowd says little about each one of them
  const hosts = new Map();
  const fs = new Map();
  for (const e of E) if (e.k === 'find' && e.a[0] === 'h') hosts.set(e.b, (hosts.get(e.b) || 0) + 1);
  const score = (n) => {
    let s = 0;
    const F = [];
    for (const i of adj.get(n.id) || []) {
      const e = E[i];
      if (e.k === 'find') {
        F.push(N.get(e.b));
        s += W[e.sev] / Math.sqrt(hosts.get(e.b));
      } else if (e.k === 'ioc') s += 4;
    }
    fs.set(n.id, F);
    return s;
  };
  const sc = new Map(
    H.map((n) => {
      const s = score(n);
      return [n.id, weigh ? weigh(n) : s];
    }),
  );
  for (const n of H) {
    const z = area ? area(n) : n.k === 'ext' ? 'out' : netOf(n.v);
    (nets.get(z) || nets.set(z, []).get(z)).push(n);
  }
  // three networks have an area of their own; the other ones share the last area
  const inner = [...nets]
    .filter((z) => z[0] !== 'out')
    .sort((a, b) => b[1].length - a[1].length || (a[0] < b[0] ? -1 : 1));
  const Z = [];
  if (nets.has('out')) Z.push({ id: 'out', nets: [], H: nets.get('out') });
  const many = inner.length > 3;
  const k = many ? 2 : inner.length;
  for (const [id, L] of inner.slice(0, k)) Z.push({ id, nets: [id], H: L });
  if (many) Z.push({ id: 'rest', nets: inner.slice(k).map((x) => x[0]), H: inner.slice(k).flatMap((x) => x[1]) });
  const by = (a, b) => sc.get(b.id) - sc.get(a.id) || b.tx + b.rx - a.tx - a.rx || (a.v < b.v ? -1 : 1);
  const U = new Map();
  const of = new Map();
  for (const z of Z) {
    const L = [...z.H].sort(by);
    const alone = new Set(L.length <= 8 ? L : L.slice(0, z.id === 'out' ? out : own).filter((n) => sc.get(n.id) >= 1));
    const G = new Map();
    z.units = [];
    z.open = [];
    const add = (key, job, ns) => {
      const F = new Map();
      let sev = '';
      for (const n of ns) {
        of.set(n.id, key);
        if (gRank[n.sev] > gRank[sev]) sev = n.sev;
        for (const f of fs.get(n.id)) F.set(f.id, f);
      }
      const u = {
        key,
        z: z.id,
        job,
        ids: ns.map((n) => n.id),
        k: ns[0].k,
        sev,
        finds: [...F.values()].sort((a, b) => gRank[b.sev] - gRank[a.sev] || (a.id < b.id ? -1 : 1)),
        hit: ns.filter(mark).length,
        sc: Math.max(...ns.map((n) => sc.get(n.id))),
        serve: SERVE.has(job),
      };
      U.set(key, u);
      z.units.push(u);
    };
    for (const n of L) {
      const j = jobOf(n, what(n.v));
      if (alone.has(n)) add(n.id, j, [n]);
      else (G.get(j) || G.set(j, []).get(j)).push(n);
    }
    // small kinds of server share one block, so that the area stays easy to read. The ones that a network depends on are always named
    const few = [...G].filter(
      ([j, ns]) => SERVE.has(j) && ns.length < 3 && !(z.id !== 'out' && (j === 'gw' || j === 'dc' || j === 'dns')),
    );
    if (few.length > 1 || (few.length && G.has('srv'))) {
      const all = [];
      for (const [j, ns] of few) {
        G.delete(j);
        all.push(...ns);
      }
      G.set('srv', [...(G.get('srv') || []), ...all]);
    }
    for (const [j, ns] of [...G].sort((a, b) => JOBS.indexOf(a[0]) - JOBS.indexOf(b[0]))) {
      const key = 'g:' + z.id + '|' + j;
      if (ns.length === 1 || (ns.length === 2 && z.id !== 'out' && (j === 'gw' || j === 'dc' || j === 'dns'))) {
        for (const n of ns) add(n.id, j, [n]);
      } else if (open.has(key)) {
        z.open.push({ key, job: j, n: ns.length });
        for (const n of ns.slice(0, 60)) add(n.id, jobOf(n, what(n.v)), [n]);
        if (ns.length > 60) add(key + '+', j, ns.slice(60));
      } else add(key, j, ns);
    }
    z.n = z.H.length;
    delete z.H;
  }
  // the busiest area comes first, so that the way between the two biggest ones is short
  const L = new Map();
  const T = new Map();
  E.forEach((e, i) => {
    if (e.k !== 'talk') return;
    const a = of.get(e.a);
    const b = of.get(e.b);
    if (!a || !b) return;
    const put = (m, x, y) => {
      const id = x + ' > ' + y;
      let l = m.get(id);
      if (!l) m.set(id, (l = { id, a: x, b: y, by: 0, n: 0, sev: '', es: [], ds: new Set() }));
      l.by += e.by[0] + e.by[1];
      l.n += e.n;
      l.es.push(i);
      if (gRank[e.sev] > gRank[l.sev]) l.sev = e.sev;
      if (e.ds) for (const d of e.ds) l.ds.add(d);
    };
    if (a !== b) put(L, a, b);
    const za = U.get(a).z;
    const zb = U.get(b).z;
    if (za !== zb) put(T, ...[za, zb].sort((x, y) => Z.findIndex((z) => z.id === x) - Z.findIndex((z) => z.id === y)));
  });
  // what deserves a line before anything is selected: findings that touch few blocks, first where the ends stand out
  const use = new Map();
  const sev = new Map([...N.values()].filter((n) => n.k === 'find').map((n) => [n.d, n.sev]));
  for (const l of L.values()) for (const d of l.ds) use.set(d, (use.get(d) || 0) + 1);
  const heat = (l) => {
    let s = 0;
    for (const d of l.ds) s += (W[sev.get(d)] || 0) / use.get(d);
    return s * (1 + (U.get(l.a).sc + U.get(l.b).sc) / 10);
  };
  const hot = [...L.values()]
    .map((l) => [l, heat(l)])
    .filter((x) => x[1] >= 0.8)
    .sort((a, b) => b[1] - a[1] || (a[0].id < b[0].id ? -1 : 1))
    .slice(0, 9)
    .map((x) => x[0]);
  return { zones: Z, units: U, of, links: L, trunks: T, hot };
}
/** Places for the zones in a given width, and the lanes that lines may use: around the blocks, never over them. */
function zonePlace(G, w) {
  const slim = w < 600;
  const CW = slim ? 98 : 112;
  const RH = 118;
  const HD = 36;
  const FT = 14;
  const GAP = slim ? 0 : 86;
  const COR = slim ? 44 : 52;
  const SIDE = slim ? 12 : 26;
  const TOP = slim ? 14 : 46;
  const FULL = Math.max(220, w - SIDE * 2);
  const at = new Map();
  const box = new Map();
  const nodes = [];
  const idx = new Map();
  const node = (x, y) => {
    const k = Math.round(x * 4) + ',' + Math.round(y * 4);
    let i = idx.get(k);
    if (i === undefined) {
      i = nodes.length;
      idx.set(k, i);
      nodes.push({ x, y, to: [] });
    }
    return i;
  };
  const join = (a, b, c = 0) => {
    if (a === b) return;
    const d = Math.abs(nodes[a].x - nodes[b].x) + Math.abs(nodes[a].y - nodes[b].y) + c;
    nodes[a].to.push([b, d]);
    nodes[b].to.push([a, d]);
  };
  const line = (L, k) => {
    L.sort((a, b) => nodes[a][k] - nodes[b][k]);
    for (let i = 1; i < L.length; i++) join(L[i - 1], L[i]);
  };
  const out = G.zones.filter((z) => z.id === 'out');
  const inn = G.zones.filter((z) => z.id !== 'out');
  const bands = G.bands ? [...G.bands] : out.map((z) => [z]);
  if (G.bands);
  else if (slim) inn.forEach((z) => bands.push([z]));
  else for (let i = 0; i < inn.length; i += 2) bands.push(inn.slice(i, i + 2));
  const rows = (n, c) => Math.ceil(n / c);
  const corr = [];
  const walls = [];
  let y = TOP;
  bands.forEach((band, bi) => {
    const all = Math.max(2, Math.floor((FULL - (band.length - 1) * GAP) / CW));
    let cols = [all];
    if (band.length === 2) {
      const [p, q] = band.map((z) => z.units.length);
      let best = 1e9;
      for (let c = 1; c < all; c++) {
        const r =
          Math.max(rows(p, c), rows(q, all - c)) * 100 +
          Math.abs(c / all - p / (p + q)) * 10 +
          (c < 2 || all - c < 2 ? 30 : 0);
        if (r < best) {
          best = r;
          cols = [c, all - c];
        }
      }
    }
    const hs = band.map((z, i) => rows(z.units.length, cols[i]));
    const h = HD + Math.max(...hs) * RH + FT;
    const usable = FULL - (band.length - 1) * GAP;
    let x = SIDE;
    const mids = [];
    corr.push({ y: y - COR / 2, L: [] });
    const up = corr[corr.length - 1];
    const C = (x) => {
      const i = node(x, up.y);
      up.L.push(i);
      return i;
    };
    band.forEach((z, zi) => {
      const zw = band.length === 1 ? FULL : (usable * cols[zi]) / all;
      const c = Math.max(1, Math.min(cols[zi], z.units.length));
      const cw = zw / c;
      const x0 = x;
      const b = [];
      box.set(z.id, { x: x0, y, w: zw, h, band: bi });
      for (let i = 0; i <= c; i++) b.push(x0 + Math.min(zw - 9, Math.max(9, i * cw)));
      const R = Math.max(1, Math.floor((h - HD - FT) / RH + 0.01));
      const aisle = (r) => y + HD + r * RH + 4;
      const mid = (r) => y + HD + r * RH + 50;
      const lanes = b.map(() => []);
      for (let r = 0; r <= R; r++) {
        const L = [];
        for (let i = 0; i <= c; i++) {
          const k = node(b[i], aisle(r));
          L.push(k);
          lanes[i].push(k);
          if (i < c) L.push(node(x0 + (i + 0.5) * cw, aisle(r)));
          if (r < R) lanes[i].push(node(b[i], mid(r)));
        }
        line(L, 'x');
        if (r === 0 || r === R) z['e' + (r ? 1 : 0)] = L;
      }
      lanes.forEach((L) => line(L, 'y'));
      z.sides = [lanes[0], lanes[c]];
      z.units.forEach((u, k) => {
        const i = k % c;
        const r = Math.floor(k / c);
        const cx = x0 + (i + 0.5) * cw;
        const cy = mid(r);
        const p = nodes.length;
        nodes.push({ x: cx, y: cy, to: [], port: u.key });
        at.set(u.key, { x: cx, y: cy, w: cw, n: p });
        join(p, node(b[i], cy));
        join(p, node(b[i + 1], cy));
        join(p, node(cx, aisle(r)), 60);
      });
      for (const k of z.e0) if (nodes[k].x > x0 + Math.min(230, zw * 0.62)) join(k, C(nodes[k].x)); // not over the title
      x += zw;
      if (zi < band.length - 1) mids.push([x + GAP / 2, z]);
      x += GAP;
    });
    const wall = (xw, L) => {
      const V = [C(xw)];
      for (const k of L) {
        const i = node(xw, nodes[k].y);
        V.push(i);
        join(i, k);
      }
      walls.push([xw, V, bi]);
    };
    if (!slim || bands.length > 1) {
      wall(SIDE / 2 - 1, band[0].sides[0]);
      wall(w - SIDE / 2 + 1, band[band.length - 1].sides[1]);
    }
    mids.forEach(([mx, z], i) => wall(mx, [...z.sides[1], ...band[i + 1].sides[0]]));
    y += h + COR;
  });
  corr.push({ y: y - COR / 2, L: [] });
  bands.forEach((band, bi) => {
    const low = corr[bi + 1];
    for (const z of band) {
      for (const k of z.e1) {
        const i = node(nodes[k].x, low.y);
        low.L.push(i);
        join(k, i);
      }
    }
  });
  for (const [xw, V, bi] of walls) {
    const i = node(xw, corr[bi + 1].y);
    corr[bi + 1].L.push(i);
    V.push(i);
    line([...new Set(V)], 'y');
  }
  for (const c of corr) line([...new Set(c.L)], 'x');
  // the ways from one block to all the others: shortest, with few bends. They share the lanes, so they look like one tree
  const memo = new Map();
  function from(key) {
    if (memo.has(key)) return memo.get(key);
    const n = nodes.length;
    const D = new Float64Array(n * 2).fill(Infinity);
    const B = new Int32Array(n * 2).fill(-1);
    const Q = [];
    const put = (d, s) => {
      let i = Q.length;
      Q.push([d, s]);
      while (i) {
        const p = (i - 1) >> 1;
        if (Q[p][0] <= Q[i][0]) break;
        [Q[p], Q[i]] = [Q[i], Q[p]];
        i = p;
      }
    };
    const pop = () => {
      const t = Q[0];
      const l = Q.pop();
      if (Q.length) {
        Q[0] = l;
        let i = 0;
        for (;;) {
          let c = i * 2 + 1;
          if (c >= Q.length) break;
          if (c + 1 < Q.length && Q[c + 1][0] < Q[c][0]) c++;
          if (Q[i][0] <= Q[c][0]) break;
          [Q[i], Q[c]] = [Q[c], Q[i]];
          i = c;
        }
      }
      return t;
    };
    const s = at.get(key).n;
    D[s * 2] = D[s * 2 + 1] = 0;
    put(0, s * 2);
    put(0, s * 2 + 1);
    while (Q.length) {
      const [d, q] = pop();
      if (d > D[q]) continue;
      const i = q >> 1;
      const h = q & 1;
      const a = nodes[i];
      if (a.port && i !== s) continue;
      for (const [j, c] of a.to) {
        const o = Math.abs(nodes[j].y - a.y) > Math.abs(nodes[j].x - a.x) ? 1 : 0;
        const e = d + c + (o !== h ? 38 : 0);
        if (e < D[j * 2 + o]) {
          D[j * 2 + o] = e;
          B[j * 2 + o] = q;
          put(e, j * 2 + o);
        }
      }
    }
    const r = { D, B, s };
    memo.set(key, r);
    return r;
  }
  function way(a, b) {
    const { D, B, s } = from(a);
    const t = at.get(b).n;
    let q = D[t * 2] <= D[t * 2 + 1] ? t * 2 : t * 2 + 1;
    if (D[q] === Infinity) {
      return [
        [at.get(a).x, at.get(a).y],
        [at.get(b).x, at.get(b).y],
      ];
    }
    const L = [];
    while (q >= 0) {
      const i = q >> 1;
      L.push([nodes[i].x, nodes[i].y]);
      if (i === s) break;
      q = B[q];
    }
    L.reverse();
    return L.filter(
      (p, i) =>
        !i ||
        i === L.length - 1 ||
        !(
          (Math.abs(L[i - 1][0] - L[i + 1][0]) < 0.5 && Math.abs(p[0] - L[i - 1][0]) < 0.5) ||
          (Math.abs(L[i - 1][1] - L[i + 1][1]) < 0.5 && Math.abs(p[1] - L[i - 1][1]) < 0.5)
        ),
    );
  }
  // the wide lines between two areas
  function trunk(a, b) {
    const p = box.get(a);
    const q = box.get(b);
    if (p.band === q.band) {
      const [l, r] = p.x < q.x ? [p, q] : [q, p];
      const ty = l.y + HD + RH * 0.5;
      return [
        [l.x + l.w, ty],
        [r.x, ty],
      ];
    }
    const [u, d] = p.band < q.band ? [p, q] : [q, p];
    if (d.band - u.band === 1) {
      const x0 = Math.max(u.x, d.x);
      const x1 = Math.min(u.x + u.w, d.x + d.w);
      if (x1 - x0 > 60) {
        return [
          [(x0 + x1) / 2, u.y + u.h],
          [(x0 + x1) / 2, d.y],
        ];
      }
    }
    const m = w - SIDE / 2 + 1;
    const r = (z) => z.x + z.w;
    const yu = u.y + u.h - 30;
    const yd = d.y + HD + 30;
    return [
      [r(u), yu],
      [m, yu],
      [m, yd],
      [r(d), yd],
    ];
  }
  return { w, h: y - COR + 52, at, box, way, trunk, slim };
}
/** The path that packets take, deduced from MAC addresses, TTL and ICMP: who is on the same link as the capture, which router leads out and
      how many routers there are to each network. The same shape as graphZones, with lines in place of conversations. null: no MAC to deduce it from. */
function graphPath(r, M, o = {}) {
  const H = [...M.N.values()].filter((n) => (n.k === 'host' || n.k === 'ext') && n.n);
  const first = new Map();
  for (const c of r.C) {
    if (c.proto !== 'ARP' && !r.hostHops.has(c.a) && !first.has(c.a)) {
      const p = r.P.at(c.pk[0]);
      if (p && p.src === c.a && p.ttl != null) first.set(c.a, hop(p.ttl));
    }
  }
  const hops = (ip) => (r.hostHops.has(ip) ? hop(r.hostHops.get(ip)) : first.has(ip) ? first.get(ip) : null);
  const past = (ip) => {
    const h = hops(ip);
    return h === null ? null : Math.max(1, h);
  };
  const by = new Map();
  for (const n of H) {
    const m = r.hostMac.get(n.v);
    if (m && !(parseInt(m.slice(0, 2), 16) & 1)) (by.get(m) || by.set(m, []).get(m)).push(n);
  }
  if (!by.size) return null;
  const own = new Map();
  for (const [ip, m] of r.macs) for (const x of m.set) if (!own.has(x)) own.set(x, ip);
  const netN = (n) => (n.k === 'ext' ? 'out' : netOf(n.v));
  const R = [];
  const local = new Set(); // one card with addresses of several networks, or of one that is routers away, is a router
  for (const [m, L] of by) {
    if (
      (L.length > 1 && (new Set(L.map(netN)).size > 1 || L.some((n) => hops(n.v) > 0))) ||
      (L.length === 1 && hops(L[0].v) > 0)
    ) {
      R.push({ m, ip: own.get(m) || '', L: L.filter((n) => n.v !== own.get(m)) });
    } else for (const n of L) local.add(n.id);
  }
  R.sort((a, b) => b.L.length - a.L.length || (a.m < b.m ? -1 : 1));
  const G = graphZones(M, { what: o.what, open: o.open, ids: local, area: () => 'link', weigh: () => 0 });
  const U = new Map();
  const of = new Map();
  const lines = [];
  const gw = { id: 'gw', nets: [], units: [], open: [], n: 0 };
  const far = { id: 'far', nets: [], units: [], open: [], n: 0 };
  const put = (z, u) => {
    const x = { z: z.id, job: 'gw', ids: [], k: 'host', sev: '', finds: [], hit: 0, sc: 0, serve: true, ...u };
    U.set(x.key, x);
    z.units.push(x);
    for (const id of x.ids) of.set(id, x.key);
    return x;
  };
  const line = (a, b, lo, hi) => lines.push({ id: 'p ' + a + ' > ' + b, a, b, lo, hi });
  for (const q of R.slice(0, 6)) {
    const id = 'h:' + q.ip;
    const has = q.ip && M.N.has(id);
    const nb = r.neigh.get(q.m);
    local.delete(id);
    q.u = put(gw, {
      key: 'm:' + q.m,
      t: (nb && nb.nm) || q.ip || '',
      ids: has ? [id] : [],
      mac: q.m,
      ip: q.ip,
      behind: q.L.length,
    });
    gw.n++;
  }
  // what the router itself said about its own address may have put it among the neighbors: it is one thing, drawn once
  for (const z of G.zones) {
    z.units = z.units.filter((u) => {
      u.ids = u.ids.filter((id) => !of.has(id));
      return u.ids.length;
    });
    z.n = z.units.reduce((s, u) => s + u.ids.length, 0);
    for (const u of z.units) {
      U.set(u.key, u);
      for (const id of u.ids) of.set(id, u.key);
      const nets = new Set(u.ids.map((id) => netN(M.N.get(id))));
      const q =
        R.slice(0, 6).find((q) => q.ip && nets.has(netN({ k: isPriv(normIp(q.ip)) ? 'host' : 'ext', v: q.ip }))) ||
        R[0];
      if (q) line(u.key, q.u.key);
    }
  }
  R.slice(0, 6).forEach((q, i) => {
    const m = new Map();
    for (const n of q.L) (m.get(netN(n)) || m.set(netN(n), []).get(netN(n))).push(n);
    const all = [...m].sort(
      (a, b) => (b[0] === 'out') - (a[0] === 'out') || b[1].length - a[1].length || (a[0] < b[0] ? -1 : 1),
    );
    const few = all.length > 9 ? all.slice(0, 8) : all;
    const rest = all.slice(few.length);
    for (const [net, L] of [...few, ...(rest.length ? [['more', rest.flatMap((x) => x[1])]] : [])]) {
      const h = L.map((n) => past(n.v)).filter((x) => x !== null);
      const u = put(far, {
        key: 'n:' + i + '|' + net,
        net,
        nets: net === 'more' ? rest.length : 1,
        ids: L.map((n) => n.id),
        k: net === 'out' ? 'ext' : 'host',
        job: net === 'out' ? 'web' : 'srv',
        lo: h.length ? least(h) : null,
        hi: h.length ? most(h) : null,
        hops: new Map(L.map((n) => [n.id, past(n.v)])),
      });
      far.n += L.length;
      line(q.u.key, u.key, u.lo, u.hi);
    }
  });
  let prev = R[0] && R[0].u.key;
  for (const ip of r.onPath.filter((ip) => !R.some((q) => q.ip === ip) && !of.has('h:' + ip)).slice(0, 8)) {
    const u = put(gw, { key: 'r:' + ip, t: ip, ip, icmp: true });
    gw.n++;
    if (prev) line(prev, u.key);
    prev = u.key;
  }
  const Z = [far, gw, ...G.zones].filter((z) => z.units.length);
  return {
    zones: Z,
    units: U,
    of,
    links: new Map(),
    trunks: new Map(),
    hot: [],
    lines,
    bands: Z.map((z) => [z]),
    blind: H.filter((n) => !of.has(n.id)).length,
  };
}
/** Two captures as one graph: every address and conversation of both, each one with what happened to it (the answers of compare()) */
const FATE = ['broke', 'newfail', 'worse', 'gone', 'new', 'better', 'same'];
const worst = (a, b) => (!a || FATE.indexOf(b) < FATE.indexOf(a) ? b : a);
function graphDiff(c) {
  const N = new Map();
  const pair = new Map();
  const adj = new Map();
  const host = (ip) => {
    const id = 'h:' + ip;
    let n = N.get(id);
    if (!n) {
      N.set(
        id,
        (n = {
          id,
          k: isPriv(normIp(ip)) ? 'host' : 'ext',
          v: ip,
          tx: 0,
          rx: 0,
          n: 0,
          f: 0,
          sev: '',
          was: 0,
          is: 0,
          st: '',
        }),
      );
    }
    return n;
  };
  for (const x of c.rows) {
    const g = x.g;
    if (!g.port && g.proto !== 'ICMP') continue;
    const cl = c.level === 'svc' ? new Set([...(x.a ? x.a.cl : []), ...(x.b ? x.b.cl : [])]) : [g.a];
    for (const ip of cl) {
      if (ip === g.b) continue;
      const inA = x.a && (c.level !== 'svc' || x.a.cl.has(ip));
      const inB = x.b && (c.level !== 'svc' || x.b.cl.has(ip));
      const a = host(ip);
      const b = host(g.b);
      const id = 'talk ' + a.id + ' > ' + b.id;
      const by = g.bytes || 0;
      for (const n of [a, b]) {
        if (inA) n.was = 1;
        if (inB) n.is = 1;
        n.tx += by || 1;
        n.n += g.n;
      }
      if (x.a && x.a.from) b.old = x.a.from;
      let e = pair.get(id);
      if (!e) {
        pair.set(
          id,
          (e = {
            id,
            k: 'talk',
            a: a.id,
            b: b.id,
            inf: 0,
            n: 0,
            by: [0, 0],
            fail: 0,
            syn: 0,
            pr: new Map(),
            fr: [],
            sev: '',
            st: '',
            rows: [],
          }),
        );
      }
      e.rows.push(x);
      e.n += g.n;
      e.by[0] += by;
      e.fail += g.fail;
      e.st = worst(e.st, x.st);
      b.st = worst(b.st, x.st);
    }
  }
  const E = [...pair.values()];
  const SV = { broke: 'crit', newfail: 'crit', worse: 'warn' };
  E.forEach((e, i) => {
    e.sev = SV[e.st] || '';
    for (const x of [e.a, e.b]) {
      const l = adj.get(x);
      if (l) l.push(i);
      else adj.set(x, [i]);
    }
  });
  for (const n of N.values()) {
    n.sev = SV[n.st] || '';
    if (!SV[n.st]) n.st = n.old ? 'moved' : !n.is ? 'gone' : !n.was ? 'new' : n.st || 'same';
  }
  return { N, E, adj, diff: true, cut: { hosts: 0, names: 0, certs: 0, links: 0 }, skip: { group: 0, arp: 0 } };
}
