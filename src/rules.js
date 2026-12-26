/* ---------- rules written by the person ----------
     A rule describes conversations, in JSON, and becomes a finding like the others. There is no code in a rule, only
     comparisons, so opening a file with rules from someone else runs nothing. */
const RF = {
  src: (c) => c.a,
  dst: (c) => c.b,
  src_port: (c) => c.cp || 0,
  port: (c) => c.port || 0,
  proto: (c) => c.proto,
  service: (c) => svc(c.port),
  status: (c) => c.st,
  name: (c) => c.nm || '',
  sni: (c) => c.sni || '',
  bytes: (c) => c.bytes,
  bytes_out: (c) => (c.s ? c.s[0].bytes : null),
  bytes_in: (c) => (c.s ? c.s[1].bytes : null),
  packets: (c) => c.pk.length,
  duration: (c) => c.t1 - c.t0,
  rtt: (c) => c.rtt,
  wait: (c) => c.maxTh,
  resent_pct: (c) => (c.s && c.s[0].data + c.s[1].data ? ((c.retx || 0) / (c.s[0].data + c.s[1].data)) * 100 : null),
  tls: (c) => TLSN[c.tlsv] || '',
  ja3: (c) => c.ja3 || '',
  ja4: (c) => c.ja4 || '',
  url: (c) => c.url || '',
  dns: (c) => (c.tx ? c.tx.map((x) => x.q).filter(Boolean) : null),
  vlan: (c, P) => P.at(c.pk[0]).vlan ?? null,
  vni: (c, P) => P.at(c.pk[0]).vni ?? null,
  dst_private: (c) => isPriv(c.b),
  src_private: (c) => isPriv(c.a),
  hour_utc: (c, P, t0) => (t0 > 1e8 ? new Date((t0 + c.t0) * 1000).getUTCHours() : null),
};
const OPS = {
  is: (v, x) => String(v).toLowerCase() === String(x).toLowerCase(),
  not: (v, x) => String(v).toLowerCase() !== String(x).toLowerCase(),
  in: (v, x) => x.some((y) => OPS.is(v, y)),
  not_in: (v, x) => !OPS.in(v, x),
  contains: (v, x) => String(v).toLowerCase().includes(String(x).toLowerCase()),
  starts: (v, x) => String(v).toLowerCase().startsWith(String(x).toLowerCase()),
  ends: (v, x) => String(v).toLowerCase().endsWith(String(x).toLowerCase()),
  matches: (v, x) => x.test(String(v).slice(0, 2000)),
  gt: (v, x) => v > x,
  lt: (v, x) => v < x,
  net: (v, x) => x.some((n) => inNet(String(v), n)),
};
// The expression of a rule may come from someone else, and some take years on a short text, like ^(a+)+$. The simple ones use the browser. The others
// run here, following all the paths at once: the time grows with the text and never explodes. Look-around and back-references do not exist here
function lineRe(src) {
  const whole = new RegExp(src, 'i');
  let i = 0;
  let simple = true;
  let big = 0;
  let few = 0;
  const no = () => {
    throw new Error('unsupported');
  };
  const P = [];
  const MAX = 3000;
  const add = (o) => {
    if (P.push(o) > MAX) no();
    return P.length - 1;
  };
  const single = new Map();
  const one = (a) => {
    let f = single.get(a);
    if (!f) {
      const r = new RegExp('^(?:' + a + ')$', 'i');
      const seen = new Map();
      single.set(
        a,
        (f = (c) => {
          let v = seen.get(c);
          if (v === undefined) seen.set(c, (v = r.test(c)));
          return v;
        }),
      );
    }
    return f;
  };
  const alt = () => {
    const L = [seq()];
    while (src[i] === '|') {
      i++;
      L.push(seq());
    }
    return L.length > 1 ? { k: 'alt', L } : L[0];
  };
  const seq = () => {
    const L = [];
    while (i < src.length && src[i] !== '|' && src[i] !== ')') L.push(rep());
    return { k: 'seq', L };
  };
  const rep = () => {
    const n = atom();
    let m;
    let r = null;
    const c = src[i];
    if (c === '*' || c === '+' || c === '?') {
      i++;
      r = c === '*' ? [0, Infinity] : c === '+' ? [1, Infinity] : [0, 1];
    } else if (c === '{' && (m = /^\{(\d+)(,(\d*))?\}/.exec(src.slice(i, i + 20)))) {
      i += m[0].length;
      r = [+m[1], m[2] === undefined ? +m[1] : m[3] === '' ? Infinity : +m[3]];
    }
    if (!r) return n;
    if (src[i] === '?') i++;
    if (n.k === 'grp' || n.k === 'is') simple = false;
    if (r[1] === 1) few++;
    else big++;
    return { k: 'rep', n, lo: r[0], hi: r[1] };
  };
  const atom = () => {
    const c = src[i];
    if (c === '(') {
      i++;
      if (src[i] === '?') {
        const m = /^\?(:|<[A-Za-z_$][\w$]*>)/.exec(src.slice(i, i + 80));
        if (!m) no();
        i += m[0].length;
      }
      const n = alt();
      if (src[i++] !== ')') no();
      return { k: 'grp', n };
    }
    if (c === '^' || c === '$') {
      i++;
      return { k: 'is', c };
    }
    if (c === '[') {
      let j = i + 1;
      if (src[j] === '^') j++;
      while (j < src.length && src[j] !== ']') j += src[j] === '\\' ? 2 : 1;
      const a = src.slice(i, j + 1);
      i = j + 1;
      return { k: 'chr', a };
    }
    if (c === '\\') {
      const d = src[i + 1];
      if (d === 'b' || d === 'B') {
        i += 2;
        return { k: 'is', c: d };
      }
      if (/[1-9k]/.test(d)) no();
      const m = /^\\(x[0-9a-f]{2}|u[0-9a-f]{4}|c[a-z]|[^])/i.exec(src.slice(i, i + 6));
      i += m[0].length;
      return { k: 'chr', a: m[0] };
    }
    i++;
    return { k: 'chr', a: /[{}\]]/.test(c) ? '\\' + c : c };
  };
  const tree = alt();
  if (i < src.length) no();
  if (simple && big < 2 && few < 4) return whole;
  // the program: a character, a choice of two ways, a place in the text, or the end
  const put = (n) => {
    if (n.k === 'seq') n.L.forEach(put);
    else if (n.k === 'grp') put(n.n);
    else if (n.k === 'chr') add({ f: one(n.a) });
    else if (n.k === 'is') add({ is: n.c });
    else if (n.k === 'alt') {
      const ends = [];
      n.L.forEach((x, j) => {
        if (j < n.L.length - 1) {
          const s = add({ a: P.length + 1 });
          put(x);
          ends.push(add({}));
          P[s].b = P.length;
        } else put(x);
      });
      for (const e of ends) P[e].a = P.length;
    } else {
      for (let j = 0; j < n.lo; j++) put(n.n);
      if (n.hi === Infinity) {
        const s = add({ a: P.length + 1 });
        put(n.n);
        add({ a: s });
        P[s].b = P.length;
      } else {
        const S = [];
        for (let j = n.lo; j < n.hi; j++) {
          S.push(add({ a: P.length + 1 }));
          put(n.n);
        }
        for (const s of S) P[s].b = P.length;
      }
    }
  };
  put(tree);
  const end = add({ ok: 1 });
  const word = (c) => c !== undefined && /\w/.test(c);
  return {
    test(t) {
      let now = [];
      const on = new Int32Array(P.length).fill(-1);
      const go = (s, at, to) => {
        const W = [s];
        while (W.length) {
          const x = W.pop();
          if (x === undefined || on[x] === at) continue;
          on[x] = at;
          const p = P[x];
          if (p.f || p.ok) to.push(x);
          else if (p.is) {
            if (
              p.is === '^'
                ? at === 0
                : p.is === '$'
                  ? at === t.length
                  : (word(t[at - 1]) !== word(t[at])) === (p.is === 'b')
            ) {
              W.push(x + 1);
            }
          } else {
            W.push(p.b, p.a);
          }
        }
      };
      for (let at = 0; at <= t.length; at++) {
        go(0, at, now);
        if (on[end] === at) return true;
        const next = [];
        if (at < t.length) for (const x of now) if (P[x].f(t[at])) go(x + 1, at + 1, next);
        now = next;
      }
      return false;
    },
  };
}
const inNet = (ip, [b, k]) => {
  const a = ipNum(ip);
  if (b.length === 4) {
    if (a < 0) return false;
    const y = ((b[0] * 256 + b[1]) * 256 + b[2]) * 256 + b[3];
    const d = 2 ** (32 - k);
    return Math.floor(a / d) === Math.floor(y / d);
  }
  const x = ipBytes(ip);
  if (!x) return false;
  for (let i = 0; i < k; i++) {
    if (((x[i >> 3] >> (7 - (i & 7))) & 1) !== ((b[i >> 3] >> (7 - (i & 7))) & 1)) return false;
  }
  return true;
};
// "10.0.0.0/8" -> [bytes, bits]
const cidrOf = (s) => {
  const m = /^([0-9a-f.:]+)(?:\/(\d+))?$/i.exec(String(s).trim());
  if (!m) return null;
  const n = ipNum(m[1]);
  const b = n >= 0 ? [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255] : ipBytes(m[1]);
  if (!b) return null;
  const w = b.length * 8;
  const k = m[2] === undefined ? w : +m[2];
  return k <= w ? [b, k] : null;
};
const bySpec = {
  src: (c) => c.a,
  dst: (c) => c.b,
  service: (c) => c.b + ':' + c.port,
  pair: (c) => c.a + ' ' + c.b + ':' + c.port,
  all: () => '',
};
// checks a rule and prepares it. Returns {err} with the reason when it cannot be used.
function compileRule(r) {
  const no = (k, p = {}) => ({ err: [k, p] });
  if (!r || typeof r !== 'object') return no('ru.e.obj');
  if (typeof r.name !== 'string' || !r.name.trim()) return no('ru.e.name');
  const id = String(r.id || r.name)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 60);
  if (!id) return no('ru.e.name');
  const sev = {
    broken: 'crit',
    crit: 'crit',
    critical: 'crit',
    attention: 'warn',
    warn: 'warn',
    warning: 'warn',
    note: 'info',
    info: 'info',
  }[String(r.severity || 'warn').toLowerCase()];
  if (!sev) return no('ru.e.sev', { x: sx(r.severity, 40) });
  const type = Object.keys(TYPES).find((k) => TYPES[k] === String(r.finding_type || TYPES.event).toLowerCase());
  if (!type) return no('ru.e.type', { x: sx(r.finding_type, 40), y: Object.values(TYPES).join(', ') });
  let err = null;
  let n = 0;
  const W = (w, k = 0) => {
    if (err || k > 6 || ++n > 200) {
      err = err || ['ru.e.deep', {}];
      return () => false;
    }
    if (Array.isArray(w)) {
      const L = w.map((x) => W(x, k + 1));
      return (...a) => L.every((f) => f(...a));
    }
    if (!w || typeof w !== 'object') {
      err = ['ru.e.cond', { x: sx(w, 60) }];
      return () => false;
    }
    if (w.all || w.any || w.none) {
      const L = w.all || w.any || w.none;
      if (!Array.isArray(L) || !L.length) {
        err = ['ru.e.cond', { x: w.all ? 'all' : w.any ? 'any' : 'none' }];
        return () => false;
      }
      const F = L.map((x) => W(x, k + 1));
      return w.all
        ? (...a) => F.every((f) => f(...a))
        : w.any
          ? (...a) => F.some((f) => f(...a))
          : (...a) => !F.some((f) => f(...a));
    }
    const f = Object.hasOwn(RF, w.field) && RF[w.field];
    if (!f) {
      err = ['ru.e.field', { x: sx(w.field, 60) }];
      return () => false;
    }
    const op = w.op || 'is';
    if (!Object.hasOwn(OPS, op)) {
      err = ['ru.e.op', { x: sx(op, 40) }];
      return () => false;
    }
    let x = w.value;
    if (op === 'matches') {
      if (typeof x !== 'string' || x.length > 300) {
        err = ['ru.e.re', { x: sx(x, 60) }];
        return () => false;
      }
      try {
        x = lineRe(x);
      } catch {
        err = ['ru.e.re', { x: sx(x, 60) }];
        return () => false;
      }
    } else if (op === 'net') {
      x = (Array.isArray(x) ? x : [x]).map(cidrOf);
      if (x.includes(null)) {
        err = ['ru.e.net', { x: sx(w.value, 60) }];
        return () => false;
      }
    } else if (op === 'in' || op === 'not_in') {
      if (!Array.isArray(x)) {
        err = ['ru.e.list', { x: sx(w.field) }];
        return () => false;
      }
    } else if (op === 'gt' || op === 'lt') {
      if (typeof x !== 'number') {
        err = ['ru.e.num', { x: sx(w.field) }];
        return () => false;
      }
    } else if (x === undefined || x === null || typeof x === 'object') {
      err = ['ru.e.val', { x: sx(w.field) }];
      return () => false;
    }
    const g = OPS[op];
    const neg = op === 'not' || op === 'not_in';
    return (...a) => {
      const v = f(...a);
      if (v === null || v === undefined) return false;
      return Array.isArray(v) ? (neg ? v.every((y) => g(y, x)) : v.some((y) => g(y, x))) : g(v, x);
    };
  };
  if (r.when === undefined) return no('ru.e.when');
  const test = W(r.when);
  if (err) return { err };
  const c = r.count && typeof r.count === 'object' ? r.count : {};
  const by = c.by || 'service';
  if (!Object.hasOwn(bySpec, by)) return no('ru.e.by', { x: sx(by, 40) });
  if (c.distinct !== undefined && !Object.hasOwn(RF, c.distinct)) return no('ru.e.field', { x: sx(c.distinct, 60) });
  return {
    id: 'user:' + id,
    name: sx(r.name.trim(), 200),
    sev,
    type,
    step: r.kind === 'network' ? 3 : r.kind === 'application' ? 5 : 6,
    test,
    min: Math.max(1, nx(c.min) || 1),
    by,
    distinct: c.distinct || '',
    within: nx(c.within) || 0,
    about: sx(r.about, 400),
    text: sx(r.text, 400),
    cause: sx(r.cause, 400),
    check: (Array.isArray(r.check) ? r.check : r.check ? [r.check] : []).slice(0, 8).map((x) => sx(x, 400)),
    tech: (Array.isArray(r.mitre) ? r.mitre : []).filter((x) => /^T\d{4}(\.\d{3})?$/.test(x)).slice(0, 8),
  };
}
function readRules(text) {
  let j;
  try {
    j = JSON.parse(text);
  } catch (e) {
    return { rules: [], bad: [{ i: 0, name: '', err: ['ru.e.json', { x: sx(e.message, 120) }] }] };
  }
  const L = Array.isArray(j) ? j : j && Array.isArray(j.rules) ? j.rules : j && j.when ? [j] : null;
  if (!L) return { rules: [], bad: [{ i: 0, name: '', err: ['ru.e.none', {}] }] };
  const rules = [];
  const bad = [];
  const seen = new Set();
  L.slice(0, 500).forEach((r, i) => {
    const x = compileRule(r);
    if (x.err) bad.push({ i: i + 1, name: sx(r && r.name, 80), err: x.err });
    else {
      while (seen.has(x.id)) x.id += '-2';
      seen.add(x.id);
      rules.push(x);
    }
  });
  return { rules, bad };
}
// runs the rules over an analysis and adds what they find to it. Running again replaces what was found before.
function runRules(R, rules) {
  if (R.D.some((d) => d.rule) || R.sigs.some((s) => s.rule)) {
    R.D = R.D.filter((d) => !d.rule);
    R.sigs = R.sigs.filter((s) => !s.rule);
    for (const d of R.D) d.rel = d.rel.filter((i) => i < R.D.length);
    for (const h of R.hosts.list) h.f = h.f.filter((i) => i < R.D.length);
  }
  for (const u of rules) {
    SIG[u.id] = {
      id: u.id,
      step: u.step,
      cat: 'user',
      sev: u.sev,
      need: 'any',
      conf: 3,
      grp: 'user',
      type: u.type,
      rule: 1,
    };
    ATTACKS[u.id] = u.tech.map((id) => TECH[id] || { id, name: '', tactics: [] });
    const esc1 = (t) => t.replace(/\|/g, '/');
    for (const l in I18N.S) {
      I18N.S[l][u.id] = {
        n: u.name,
        look: u.about || u.name,
        t:
          esc1(u.text || u.name) +
          (u.text && /\{(dst|service|src)\}/.test(u.text) ? '' : u.by === 'all' ? '' : ': {sub}'),
        w: tr1(l, u),
        c: u.cause ? [u.cause] : [],
        x: u.check,
      };
    }
    const G = new Map();
    for (const c of R.C) {
      if (u.test(c, R.P, R.cap.t0)) {
        const k = bySpec[u.by](c);
        (G.get(k) || G.set(k, []).get(k)).push(c);
      }
    }
    const hits = [];
    for (const [k, a] of G) {
      let L = a.sort((x, y) => x.t0 - y.t0);
      if (u.within > 0) {
        let best = [];
        let s = 0;
        for (let e = 0; e < L.length; e++) {
          while (L[e].t0 - L[s].t0 > u.within) s++;
          if (e - s + 1 > best.length) best = L.slice(s, e + 1);
        }
        L = best;
      }
      const ds = u.distinct
        ? new Set(
            L.flatMap((c) => {
              const v = RF[u.distinct](c, R.P, R.cap.t0);
              return Array.isArray(v) ? v : [v];
            }),
          )
        : null;
      const n = ds ? ds.size : L.length;
      if (n < u.min) continue;
      const c = L[0];
      const cl = [...new Set(L.map((x) => x.a))];
      const d = {
        id: R.D.length,
        sig: u.id,
        sub: k,
        sev: u.sev,
        rule: 1,
        convs: new Set(L.map((x) => x.id)),
        n: L.length,
        t: c.t0,
        on: c.t0,
        te: Math.max(...L.slice(0, 5000).map((x) => x.t1)),
        conf: 'c3',
        up: [],
        dn: [],
        rel: [],
        basis: 'seen',
        proof: { k: 'fact', i: L.slice(0, PROOFS).map((x) => x.pk[0]), n: L.length },
        ws: [
          (c.b.includes(':') ? 'ipv6' : 'ip') + '.addr == ' + (u.by === 'src' ? c.a : c.b),
          c.port && u.by !== 'src' && ['TCP', 'UDP'].includes(c.proto)
            ? c.proto.toLowerCase() + '.port == ' + c.port
            : '',
        ]
          .filter(Boolean)
          .join(' && '),
        p: {
          ip: c.b,
          port: c.port,
          src: u.by === 'dst' || u.by === 'service' ? cl : c.a,
          dst: c.b,
          service: c.b + (c.port ? ':' + c.port : ''),
          sub: k.replace(/^(\S+) (\S+)$/, '$1 → $2'),
          clients: cl,
          cl0: c.a,
          n,
          count: L.length,
          names: [...new Set(L.map((x) => x.nm).filter(Boolean))],
        },
      };
      hits.push(d.id);
      R.D.push(d);
      for (const h of R.hosts.list) if (h.ip === c.b || cl.includes(h.ip)) h.f.push(d.id);
    }
    R.sigs.push({
      ...SIG[u.id],
      hits,
      caps: [],
      state: hits.length ? 'hit' : 'clear',
      ...(R.cap.cut ? { part: [['k.part']] } : {}),
    });
  }
  R.priority = priority(R);
  return R;
}
const W1 = {
  en: 'Your rule matched {count#conversation#conversations}, from {clients}.',
  pt: 'A sua regra encontrou {count#conversa#conversas}, a partir de {clients}.',
  es: 'Su regla encontró {count#conversación#conversaciones}, desde {clients}.',
};
const tr1 = (l, u) => W1[l] || W1.en;
const RFIELDS = Object.keys(RF);
const ROPS = Object.keys(OPS); // what a rule of the person can ask, for the test of the texts
