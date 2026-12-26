/* ================= outside addresses and where they are =================
     Pure functions. Places come only from the database inside the page and from those that the person opened (sources.js): nothing is looked up outside the page.
     A place is an estimate about a network, never about a person. */

// the same address written as IPv6 (mapped, or behind the well-known NAT64 prefix) is the IPv4 one
function normIp(ip) {
  if (!ip || !ip.includes(':')) return ip;
  const d = /^(?:0*:)*:?(?:ffff:|64:ff9b::)(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if (d) return d[1];
  const l = ip.toLowerCase();
  if (!l.startsWith('::ffff:') && !l.startsWith('64:ff9b::') && !l.startsWith('0:')) return ip;
  const b = ipBytes(l);
  if (!b) return ip;
  const z = (x, y) => {
    for (let i = x; i < y; i++) if (b[i]) return false;
    return true;
  };
  return (z(0, 10) && b[10] === 255 && b[11] === 255) ||
    (b[0] === 0 && b[1] === 100 && b[2] === 255 && b[3] === 155 && z(4, 12))
    ? b.slice(12).join('.')
    : ip;
}
// addresses that no country owns (IANA registries of special-purpose addresses). They never go to the map
const NET4 =
  `0.0.0.0/8 reserved|10.0.0.0/8 private|100.64.0.0/10 cgnat|127.0.0.0/8 loop|169.254.0.0/16 link|172.16.0.0/12 private|192.0.0.0/24 reserved|192.0.2.0/24 doc|192.88.99.0/24 reserved|192.168.0.0/16 private|198.18.0.0/15 bench|198.51.100.0/24 doc|203.0.113.0/24 doc|224.0.0.0/4 multi|240.0.0.0/4 reserved`
    .split('|')
    .map((l) => {
      const [c, k] = l.split(' ');
      const [a, n] = c.split('/');
      return [ipNum(a), 2 ** (32 - n), k];
    });
const NET6 = [
  ['::1', 128, 'loop'],
  ['fc00::', 7, 'private'],
  ['fe80::', 10, 'link'],
  ['ff00::', 8, 'multi'],
  ['2001:db8::', 32, 'doc'],
  ['3fff::', 20, 'doc'],
  ['2001::', 32, 'tunnel'],
  ['2001:2::', 48, 'bench'],
  ['2001::', 23, 'reserved'],
  ['2002::', 16, 'tunnel'],
  ['2000::', 3, 'public'],
].map(([a, n, k]) => [ipBytes(a), n, k]);
const SCOPES = ['private', 'cgnat', 'link', 'loop', 'multi', 'doc', 'bench', 'tunnel', 'reserved'];
function scope(raw) {
  const ip = normIp(raw);
  const n = ipNum(ip);
  if (n >= 0) {
    for (const [a, l, k] of NET4) if (n >= a && n < a + l) return k;
    return 'public';
  }
  const b = ip ? ipBytes(ip.split('%')[0]) : null;
  if (!b) return 'reserved';
  for (const [a, n6, k] of NET6) {
    let ok = true;
    for (let i = 0, l = n6; l > 0 && ok; i++, l -= 8) {
      const m = l >= 8 ? 255 : (255 << (8 - l)) & 255;
      if ((a[i] & m) !== (b[i] & m)) ok = false;
    }
    if (ok) return k;
  }
  return 'reserved';
}

/* ---------- the shapes of world.js ---------- */
const DIG = (() => {
  const m = new Uint8Array(127);
  let n = 0;
  for (let i = 35; i < 127; i++) if (!"'<\\`".includes(String.fromCharCode(i))) m[i] = n++;
  return m;
})();
// -> [{cc, polys:[[ring, hole…]…], box}], each ring as x,y,x,y… in degrees
function land(W) {
  const s = W.s;
  const L = [];
  let i = 0;
  const N = 88;
  const v = () => {
    const a = DIG[s.charCodeAt(i++)];
    let n = a;
    if (a === N - 1) n = DIG[s.charCodeAt(i++)] * N + DIG[s.charCodeAt(i++)];
    else if (a >= 58) n = 58 + (a - 58) * N + DIG[s.charCodeAt(i++)];
    return n & 1 ? -(n + 1) / 2 : n / 2;
  };
  while (i < s.length) {
    const cc = s.slice(i, i + 2);
    i += 2;
    const polys = [];
    const box = [180, 90, -180, -90];
    for (let p = v(); p > 0; p--) {
      const rings = [];
      for (let r = v(); r > 0; r--) {
        const n = v();
        const a = new Float32Array(n * 2);
        let x = 0;
        let y = 0;
        for (let k = 0; k < n; k++) {
          x += v();
          y += v();
          a[k * 2] = x / 10;
          a[k * 2 + 1] = y / 10;
          if (x / 10 < box[0]) box[0] = x / 10;
          if (x / 10 > box[2]) box[2] = x / 10;
          if (y / 10 < box[1]) box[1] = y / 10;
          if (y / 10 > box[3]) box[3] = y / 10;
        }
        rings.push(a);
      }
      polys.push(rings);
    }
    L.push({ cc: cc === '--' ? '' : cc, polys, box });
  }
  return L;
}
const places = (W) =>
  new Map(
    W.p.split(' ').map((t) => {
      const [x, y] = t.slice(2).split(',').map(Number);
      return [t.slice(0, 2), [x, y]];
    }),
  );
// the country under a point: a hole counts as outside
function landAt(L, x, y) {
  for (const l of L) {
    if (x < l.box[0] || x > l.box[2] || y < l.box[1] || y > l.box[3]) continue;
    let on = false;
    for (const p of l.polys) {
      for (const a of p) {
        for (let i = 0, j = a.length - 2; i < a.length; j = i, i += 2) {
          if (a[i + 1] > y !== a[j + 1] > y && x < ((a[j] - a[i]) * (y - a[i + 1])) / (a[j + 1] - a[i + 1]) + a[i]) {
            on = !on;
          }
        }
      }
    }
    if (on) return l;
  }
  return null;
}

/* ---------- what was exchanged ---------- */
// name of the protocol of a conversation, as people call it
const protoOf = (c) =>
  c.q || c.qv
    ? 'QUIC'
    : svc(c.port)
      ? svc(c.port).toUpperCase()
      : c.proto === 'Other'
        ? 'IP'
        : c.proto + (c.port && (c.synT !== undefined || c.port < 1024) ? ' ' + c.port : '');
const SEVN = { crit: 3, warn: 2, info: 1 };
const SEVS = ['', 'info', 'warn', 'crit'];
/** What does not depend on filters: which side of each conversation is outside, and the findings of each conversation */
function geoBase(r) {
  const n = r.C.length;
  const side = new Uint8Array(n);
  const D = new Map();
  const sc = new Map();
  const kind = (ip) => {
    let k = sc.get(ip);
    if (k === undefined) {
      sc.set(ip, (k = !isHost(ip) || isPriv(ip) || (ip.includes(':') && isPriv(normIp(ip))) ? '' : scope(ip)));
    }
    return k;
  };
  for (const c of r.C) {
    if (c.proto !== 'ARP') side[c.id] = isHost(c.a) && isHost(c.b) ? (kind(c.b) ? 1 : 0) | (kind(c.a) ? 2 : 0) : 0;
  }
  for (const d of r.D) {
    for (const i of d.convs) {
      const a = D.get(i);
      if (a) a.push(d);
      else D.set(i, [d]);
    }
  }
  return { side, D, scope: sc };
}
const goodCc = (g) => (g && /^[A-Z]{2}$/.test(g.cc) && !/^(EU|AP|XX|ZZ|XD)$/.test(g.cc) ? g.cc : ''); // those five are not countries: a region, or not known
// what the databases said about one address: na (no country can own it), none, part (only the operator), diff (they disagree) or ok
const geoState = (sc, g) =>
  sc !== 'public'
    ? 'na'
    : !g
      ? 'none'
      : g.diff.some((d) => d[0] === 'cc')
        ? 'diff'
        : goodCc(g)
          ? 'ok'
          : g.asn || g.org
            ? 'part'
            : 'none';
/** Sums by address, by country and in total, all with the same filters.
      f: {proto, dir: out|in|unk, sev: crit|warn|info|none, cc ('?' without a country, '-' special use), net (number or name of the operator, '?' without one), hit(ip, geo)}.
      Bytes sent by the inside machine are "out" and bytes sent by the outside address are "in". Between two outside addresses, or sent by a
      router in the middle, the direction is not known ("unk"). A conversation counts once in the total and once in each country and in each operator. */
function geoSum(r, B, look, f = {}) {
  const E = new Map();
  const Z = new Map();
  const O = new Map();
  const T = { n: 0, pk: 0, out: 0, in: 0, unk: 0, eps: 0, D: new Set() };
  const V = { pub: 0, ok: 0, by: 0, byOk: 0, n: 0, nOk: 0, na: 0 };
  const memo = new Map();
  const W = new Map();
  const info = (ip) => {
    let x = memo.get(ip);
    if (!x) {
      const sc = B.scope.get(ip);
      const g = sc === 'public' ? look(ip) : null;
      const cc = goodCc(g);
      const key = sc !== 'public' ? '-' : cc || '?';
      const net = sc !== 'public' ? '-' : (g && (g.asn || g.org)) || '?';
      memo.set(
        ip,
        (x = {
          sc,
          g,
          cc,
          key,
          net,
          on: (!f.cc || f.cc === key) && (!f.net || f.net === net) && (!f.hit || f.hit(ip, g)),
        }),
      );
    }
    return x;
  };
  const add = (o, c, a, b, u, ds) => {
    o.n++;
    o.pk += c.pk.length;
    o.out += a;
    o.in += b;
    o.unk += u;
    if (ds) for (const d of ds) o.D.add(d.id);
  };
  for (const c of r.C) {
    const s = B.side[c.id];
    if (!s) continue;
    const ds = B.D.get(c.id);
    if (f.proto && protoOf(c) !== f.proto) continue;
    if (f.sev) {
      let m = 0;
      if (ds) for (const d of ds) if (SEVN[d.sev] > m) m = SEVN[d.sev];
      if (f.sev === 'none' ? m : SEVS[m] !== f.sev) continue;
    }
    let a = 0;
    let b = 0;
    let u = 0;
    if (s === 1) {
      a = c.by[0];
      b = c.by[1];
    } else if (s === 2) {
      a = c.by[1];
      b = c.by[0];
    }
    u = Math.max(0, c.bytes - a - b);
    if (f.dir === 'out') {
      if (!a) continue;
      b = u = 0;
    } else if (f.dir === 'in') {
      if (!b) continue;
      a = u = 0;
    } else if (f.dir === 'unk') {
      if (!u) continue;
      a = b = 0;
    }
    const L = [];
    if (s & 1) {
      const x = info(c.b);
      if (x.on) L.push([c.b, x]);
    }
    if (s & 2 && c.a !== c.b) {
      const x = info(c.a);
      if (x.on) L.push([c.a, x]);
    }
    if (!L.length) continue;
    add(T, c, a, b, u, ds);
    if (L.length === 2 && (W.size < 5000 || W.has(c.a + '|' + c.b))) {
      const k = c.a + '|' + c.b;
      let p = W.get(k);
      if (!p) W.set(k, (p = { a: c.a, b: c.b, n: 0, pk: 0, out: 0, in: 0, unk: 0, D: new Set() }));
      add(p, c, a, b, u, ds);
    }
    let pub = false;
    let ok = true;
    const seen = new Set();
    for (const [ip, x] of L) {
      let e = E.get(ip);
      if (!e) {
        E.set(
          ip,
          (e = {
            ip,
            sc: x.sc,
            g: x.g,
            cc: x.cc,
            key: x.key,
            net: x.net,
            n: 0,
            pk: 0,
            out: 0,
            in: 0,
            unk: 0,
            fail: 0,
            inn: 0,
            D: new Set(),
            pr: new Map(),
            t0: c.t0,
            t1: c.t1,
          }),
        );
        if (x.sc === 'public') {
          V.pub++;
          if (x.cc) V.ok++;
        } else V.na++;
      }
      add(e, c, a, b, u, ds);
      if (c.st === 'fail') e.fail++;
      if (ip === c.a) e.inn++;
      const p = protoOf(c);
      e.pr.set(p, (e.pr.get(p) || 0) + 1);
      if (c.t0 < e.t0) e.t0 = c.t0;
      if (c.t1 > e.t1) e.t1 = c.t1;
      if (x.sc === 'public') {
        pub = true;
        if (!x.cc) ok = false;
      }
      for (const [S, k, w] of [
        [Z, x.key, 'c' + x.key],
        [O, x.net, 'o' + x.net],
      ]) {
        let z = S.get(k);
        if (!z) S.set(k, (z = { key: k, g: x.g, eps: 0, n: 0, pk: 0, out: 0, in: 0, unk: 0, D: new Set(), ips: [] }));
        if (!seen.has(w)) {
          seen.add(w);
          add(z, c, a, b, u, ds);
        }
      }
    }
    if (pub) {
      V.n++;
      V.by += a + b + u;
      if (ok) {
        V.nOk++;
        V.byOk += a + b + u;
      }
    }
  }
  const worst = (o) => {
    let m = 0;
    for (const i of o.D) {
      const s = SEVN[r.D[i].sev];
      if (s > m) m = s;
    }
    o.sev = SEVS[m];
  };
  for (const e of E.values()) {
    worst(e);
    for (const z of [Z.get(e.key), O.get(e.net)]) {
      z.eps++;
      z.ips.push(e.ip);
    }
  }
  for (const S of [Z, O]) for (const z of S.values()) worst(z);
  T.eps = E.size;
  worst(T);
  for (const p of W.values()) worst(p);
  return { eps: [...E.values()], by: E, cc: Z, net: O, tot: T, cov: V, pairs: [...W.values()] };
}
