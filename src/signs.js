/* ---------- weak signs, and what they add up to ----------
     A careful intruder stays below every fixed limit: calls home at uneven times, uses one real account, opens one server. Each rule here
     catches one of these habits and is only a note, because honest work looks the same. riskOf() puts the signs of each host together. */
const FILES = new Set([21, 22, 139, 445, 873, 1433, 1521, 2049, 3306, 5432]);
const REMOTE = new Set([3389, 5985, 5986]);
// names given to accounts of programs, not of people
const SVCACC =
  /^(svc|srv|service|servico|servicio|sa|backup|bkp|sql|task|job|cron|bot)[-_.]|[-_.](svc|srv|service|servico|servicio|backup|bkp|sql)$/i;
const net24 = (ip) => (ip.includes(':') ? ip.split(':').slice(0, 4).join(':') : ip.replace(/\.\d+$/, ''));

/** Does what no similar host does: the personal computers of one network compared with each other. */
function unlikeOthers({ F_, priv, group, open, serves }) {
  const M = new Map();
  const at = (ip) => {
    let m = M.get(ip);
    if (!m) M.set(ip, (m = { ip, out: 0, got: 0, adm: new Set(), c: { out: [], got: [], adm: [] } }));
    return m;
  };
  for (const c of open) {
    if (serves(c.a)) continue;
    const m = at(c.a);
    if (!priv(c.b)) {
      m.out += c.s[0].bytes;
      m.c.out.push(c);
    } else {
      if (FILES.has(c.port)) {
        m.got += c.s[1].bytes;
        m.c.got.push(c);
      }
      if (REMOTE.has(c.port)) {
        m.adm.add(c.b);
        m.c.adm.push(c);
      }
    }
  }
  const FLOOR = { out: 2e7, got: 5e7, adm: 2 };
  const val = (m, k) => (k === 'adm' ? m.adm.size : m[k]);
  for (const l of group([...M.values()], (m) => net24(m.ip)).values()) {
    if (l.length < 8) continue;
    const P = {};
    const S = {};
    for (const k in FLOOR) {
      const s = l.map((m) => val(m, k)).sort((p, q) => p - q);
      S[k] = s;
      P[k] = s[s.length >> 1];
    }
    for (const m of l) {
      const odd = Object.keys(FLOOR).filter((k) => {
        const v = val(m, k);
        const s = S[k];
        const rest = s[Math.floor((s.length - 1) * 0.9) - (v <= s[Math.floor((s.length - 1) * 0.9)] ? 1 : 0)];
        return v >= FLOOR[k] && v >= rest * 4;
      });
      if (!odd.length) continue;
      const cs = odd.flatMap((k) => m.c[k]);
      F_('peer-odd', cs, {
        sub: m.ip,
        cl0: m.ip,
        n: odd.length,
        peers: l.length - 1,
        ...Object.fromEntries(
          ['out', 'got', 'adm'].flatMap((k) => [
            [k, odd.includes(k) ? val(m, k) : 0],
            [k + 'm', P[k]],
          ]),
        ),
        t: cs.reduce((p, c) => (c.bytes > p.bytes ? c : p)).t0,
        ws: wip(m.ip),
      });
    }
  }
}

/**  */
function suspiciousContacts({ F_, D, group, out, dest, ipsOf, any, talkers, who }) {
  const clock = new Set(D.filter((d) => d.sig === 'beacon').flatMap((d) => [...d.convs]));
  if (talkers >= 5) {
    for (const a of group(out, (c) => c.a + '|' + dest(c) + '|' + c.port).values()) {
      if (a.length < 12) continue;
      const c = a[0];
      if (clock.has(c.id) || who.get(dest(c)).size > 1 || a.some((y) => who.get(y.b).size > 1)) continue;
      const t = a.map((y) => y.t0).sort((p, q) => p - q);
      const g = t.slice(1).map((v, i) => v - t[i]);
      const m = med(g);
      if (m < 60 || t[t.length - 1] - t[0] < 3600) continue;
      if (g.filter((v) => v >= m / 3 && v <= m * 3).length < g.length * 0.75 || med(a.map((y) => y.bytes)) > 1e5) {
        continue;
      } // a person reads several pages at once and then stops
      F_('far-calls', a, {
        sub: c.a + '|' + dest(c) + '|' + c.port,
        to: dest(c),
        gap: m,
        span: t[t.length - 1] - t[0],
        hosts: talkers - 1,
        ws: any(c.a, a) + ' && tcp.flags.syn == 1',
      });
    }
  }
  /* A steady interval that varies on purpose, as controllers of malware let their operator set. People leave gaps of every size; here the variation
       stays inside a band, in the start, in the middle and in the end, and each visit sends about the same. Two connections of one visit count once */
  const seen = new Set(D.filter((d) => d.sig === 'beacon' || d.sig === 'far-calls').flatMap((d) => [...d.convs]));
  for (const a of group(out, (c) => c.a + '|' + dest(c) + '|' + c.port).values()) {
    const c = a[0];
    if (
      a.length < 12 ||
      seen.has(c.id) ||
      (talkers > 1 && (who.get(dest(c)).size > 1 || a.some((y) => who.get(y.b).size > 1)))
    ) {
      continue;
    }
    const v = [];
    for (const y of [...a].sort((p, q) => p.t0 - q.t0)) if (!v.length || y.t0 - v[v.length - 1].t0 > 2) v.push(y);
    if (v.length < 12 || v[v.length - 1].t0 - v[0].t0 < 1200) continue;
    const g = v.slice(1).map((y, i) => y.t0 - v[i].t0);
    const m = med(g);
    const off = (l) => med(l.map((z) => Math.abs(z - m))) / m;
    const dev = off(g);
    const third = Math.ceil(g.length / 3);
    const b = med(v.map((y) => y.s[0].bytes));
    if (m < 10 || dev < 0.08 || dev > 0.35) continue;
    if (
      [0, 1, 2].some((i) => {
        const l = g.slice(i * third, (i + 1) * third);
        const n = med(l);
        return l.length > 1 && (n < m * 0.7 || n > m * 1.4 || off(l) > 0.45);
      }) ||
      g.filter((z) => z >= m * 0.4 && z <= m * 2).length < g.length * 0.9 ||
      v.filter((y) => Math.abs(y.s[0].bytes - b) <= b * 0.2).length < v.length * 0.7
    ) {
      continue;
    }
    F_('beacon', a, {
      sub: c.a + '|' + (ipsOf(a).length > 1 ? dest(c) + '|' + c.port : c.b + '|' + c.port),
      ...(ipsOf(a).length > 1 ? { svc: dest(c) + ':' + c.port } : {}),
      gap: m,
      jit: Math.round(dev * 100),
      span: v[v.length - 1].t0 - v[0].t0,
      sev: 'info',
      lo: 1,
      ws: any(c.a, a) + ' && tcp.flags.syn == 1',
    });
  }
}

function signs(x) {
  const { tcp, accts, F_, priv, uc, dur, D } = x;
  const group = (a, f) => {
    const m = new Map();
    for (const v of a) {
      const k = f(v);
      const l = m.get(k);
      if (l) {
        l.push(v);
      } else {
        m.set(k, [v]);
      }
    }
    return m;
  };
  const sum = (a, f) => a.reduce((s, v) => s + f(v), 0);
  const open = tcp.filter((c) => c.s && c.saT !== undefined && priv(c.a) && !isGroup(c.b));
  const out = open.filter((c) => !priv(c.b));
  const inn = open.filter((c) => priv(c.b) && c.a !== c.b);
  const asked = new Map();
  for (const c of inn) {
    const s = asked.get(c.b);
    if (s) {
      s.add(c.a);
    } else {
      asked.set(c.b, new Set([c.a]));
    }
  }
  const serves = (ip) => (asked.get(ip) || []).size >= 2; // two hosts depend on it: not a personal computer
  const dest = (c) => (c.sni || c.nm || c.b).toLowerCase();
  const ipsOf = (a) => uc(a.map((c) => c.b));
  const any = (a, b) =>
    wip(a) +
    ' && (' +
    ipsOf(b)
      .slice(0, 8)
      .map((i) => wip(i))
      .join(' || ') +
    ')';

  // the same small conversation, again and again, with a destination that nobody else on the network uses. The interval may vary
  const talkers = new Set(out.map((c) => c.a)).size;
  const who = new Map();
  for (const c of out) {
    for (const k of [dest(c), c.b]) {
      const s = who.get(k);
      if (s) {
        s.add(c.a);
      } else {
        who.set(k, new Set([c.a]));
      }
    }
  }
  suspiciousContacts({ F_, D, group, out, dest, ipsOf, any, talkers, who });

  // an account made for a program, used on the computer of a person
  {
    const U = group(
      [...accts.values()].filter((v) => SVCACC.test(v.u)),
      (v) => v.u.toLowerCase(),
    );
    const people = new Set([...accts.values()].filter((v) => !SVCACC.test(v.u)).map((v) => v.a));
    for (const l of U.values()) {
      if (l.length > 4) continue;
      const home = [...l].sort((p, q) => serves(q.a) - serves(p.a) || q.n - p.n)[0];
      for (const v of l) {
        if (!priv(v.a) || serves(v.a)) continue;
        const moved = v !== home && (serves(home.a) || home.n > v.n);
        if (!moved && !people.has(v.a)) continue;
        F_('acct-odd', v.c, {
          proof: v.i,
          sub: v.a + '|' + v.u.toLowerCase(),
          cl0: v.a,
          user: v.u,
          home: moved ? home.a : '',
          n: v.n,
          t: v.t,
          ws:
            wip(v.a) +
            ' && (kerberos.CNameString == "' +
            v.u.replace(/["\\]/g, '') +
            '" || ntlmssp.auth.username == "' +
            v.u.replace(/["\\]/g, '') +
            '")',
        });
      }
    }
  }

  // a personal computer that opens remote control of a server for the first time well into the capture. Many targets are "lateral"
  if (dur >= 3600) {
    const seen = new Map();
    for (const c of tcp) {
      const t = seen.get(c.a);
      if (t === undefined || c.t0 < t) seen.set(c.a, c.t0);
    }
    const adm = inn.filter((c) => REMOTE.has(c.port));
    const by = new Map();
    for (const c of adm) {
      const s = by.get(c.b);
      if (s) {
        s.add(c.a);
      } else {
        by.set(c.b, new Set([c.a]));
      }
    }
    for (const [ip, a] of group(adm, (c) => c.a)) {
      const h = ipsOf(a);
      const t = least(a.map((c) => c.t0));
      if (
        serves(ip) ||
        h.length >= 5 ||
        t - seen.get(ip) < 1800 ||
        a.some((c) => c.port === 3389 && by.get(c.b).size > 3)
      ) {
        continue;
      }
      F_('admin-new', a, {
        sub: ip,
        srv: h.slice(0, 4),
        ports: uc(a.map((c) => c.port)),
        t,
        after: t - seen.get(ip),
        ws: any(ip, a) + ' && tcp.port in {3389, 5985, 5986}',
      });
    }
  }

  // a lot read from an internal server, and then a similar volume sent out
  const reads = group(
    inn.filter((c) => FILES.has(c.port)),
    (c) => c.a,
  );
  const sent = group(out, (c) => c.a);
  for (const [ip, r] of reads) {
    const u = sent.get(ip);
    if (!u) continue;
    const big = [...group(r, (c) => c.b).values()].filter((l) => sum(l, (c) => c.s[1].bytes) >= 2e7).flat();
    if (!big.length) continue;
    const from = least(big.filter((c) => c.s[1].bytes >= 1e6).map((c) => c.t0));
    for (const l of group(
      u.filter((c) => c.t0 > from),
      (c) => dest(c) + '|' + c.port,
    ).values()) {
      const up = sum(l, (c) => c.s[0].bytes);
      const last = most(l.map((c) => c.t1));
      const got = big.filter((c) => c.t0 < last);
      const rd = sum(got, (c) => c.s[1].bytes);
      if (up < 1e7 || up < sum(l, (c) => c.s[1].bytes) * 5 || up < rd * 0.2 || up > rd * 3) continue;
      F_('stage-out', [...got, ...l], {
        sub: ip + '|' + dest(l[0]) + '|' + l[0].port,
        cl0: ip,
        got: rd,
        vol: up,
        srv: ipsOf(got).slice(0, 4),
        to: dest(l[0]),
        n: l.length,
        t: from,
        ws: any(ip, [...got, ...l]),
      });
    }
  }

  unlikeOthers({ F_, priv, group, open, serves });
}

/* The steps of an attack, and the findings that suggest each one, with the weight each carries alone */
const PHASE = {
  entry: 'web-hit 3 login-won 2 exe-http 3 agent-odd 2 odd-file 2 smb-out 2 raw-ip 1',
  recon: 'scan-host 2 scan-port 2 scan-flag 2 arp-scan 1 web-scan 1',
  c2: 'rev-shell 3 beacon 2 far-calls 1 cert-out 1 dns-dga 3 dns-tun 2 icmp-tun 2 isn-text 2',
  cred: 'brute 2 krb-roast 3 krb-asrep 2 krb-spray 3 ntlm-spray 3 acct-odd 2 web-brute 2 win-coerce 3 zerologon 3 ad-dcsync 3 reg-save 3 ntlm-relay 3',
  move: 'lateral 2 smb-admin 2 admin-new 1 wmi-exec 1 win-svc 1 win-task 1 acct-new 1',
  got: 'stage-out 1',
  out: 'exfil 2 odd-up 2 clear-mail 2',
  impact: 'miner 3 smb-ransom 3 smb-mass-write 1 mail-fan 2',
  peer: 'peer-odd 1',
};
const PHASES = Object.keys(PHASE).filter((k) => k !== 'peer');
const PHOF = new Map(
  Object.entries(PHASE).flatMap(([k, l]) =>
    l.split(' ').reduce((a, w, i, s) => (i % 2 ? a : [...a, [w, [k, +s[i + 1]]]]), []),
  ),
);
// -> hosts with at least one sign, the most suspicious first. d is the finding itself
function riskOf(D, C, inside = isPriv) {
  const H = new Map();
  const sentBy = new Map();
  for (const d of D) if (d.sig === 'exfil') for (const i of d.convs) sentBy.set(i, 1);
  for (const d of D) {
    const w = PHOF.get(d.sig);
    if (!w || (d.known && d.known.all) || (d.sig === 'clear-mail' && !d.p.out)) continue;
    const convs = [...d.convs].slice(0, 3000);
    const who =
      d.sig === 'stage-out' || d.sig === 'acct-odd' || d.sig === 'peer-odd'
        ? [d.p.cl0]
        : [...new Set(convs.map((i) => C[i].a))].filter(inside);
    if (!who.length || who.length > 5) continue;
    if (d.sig === 'beacon' && convs.filter((i) => sentBy.has(i)).length >= convs.length * 0.8) continue; // a scheduled upload is one sign, not two
    for (const ip of who) {
      const h = H.get(ip) || { ip, s: [] };
      const mine = convs.filter((i) => C[i].a === ip);
      const t = mine.length ? Math.max(d.on, least(mine.map((i) => C[i].t0))) : d.on;
      h.s.push({ d, k: w[0], w: d.p.lo ? 1 : w[1], t });
      H.set(ip, h);
    }
  }
  const L = [...H.values()].map((h) => {
    const best = {};
    for (const s of h.s) best[s.k] = Math.max(best[s.k] || 0, s.w);
    const steps = PHASES.filter((k) => best[k]);
    const n = steps.length;
    const score = Object.values(best).reduce((a, b) => a + b, 0) + 2 * Math.max(0, n - 1);
    h.s.sort((a, b) => a.t - b.t);
    return {
      ip: h.ip,
      steps,
      score,
      lv: n >= 4 || (n === 3 && score >= 10) ? 3 : n === 3 || (n === 2 && score >= 6) ? 2 : 1,
      s: h.s,
    };
  });
  return L.sort((a, b) => b.lv - a.lv || b.score - a.score || a.s[0].t - b.s[0].t);
}
