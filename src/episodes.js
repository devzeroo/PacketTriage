/* ---------- correlated incidents ----------
     riskOf() adds up the signs of a host in the whole capture, and rca() links one finding to the next. This puts the signs of one host that
     are close in time together, says which known story they resemble, and what weakens that reading. It creates no finding and changes no
     level: it only points at findings that are already there. Nothing here proves an intrusion, so the confidence never goes above "Likely". */
const EP = { v: 'packettriage-incident/1', gap: 1800, max: 14400, list: 100, convs: 1000, refs: 200 };
// signs that usually describe the same event. They count as one piece of evidence, however many findings there are
const KIN = new Map(
  Object.entries({
    contact: 'beacon far-calls cert-out raw-ip agent-odd',
    upload: 'exfil odd-up stage-out clear-mail',
    scan: 'scan-host scan-port scan-flag arp-scan web-scan',
    login: 'brute ntlm-spray krb-spray web-brute login-won acct-odd',
    ticket: 'krb-roast krb-asrep',
    tunnel: 'dns-tun icmp-tun isn-text',
    names: 'dns-dga',
    file: 'exe-http odd-file',
    spread: 'lateral',
    remote: 'smb-admin admin-new smb-out',
    run: 'win-svc win-task wmi-exec reg-save acct-new',
    shell: 'rev-shell',
    web: 'web-hit',
    domain: 'win-coerce zerologon ad-dcsync ntlm-relay',
    write: 'smb-ransom smb-mass-write',
    mail: 'mail-fan',
    mine: 'miner',
  }).flatMap(([k, l]) => l.split(' ').map((s) => [s, k])),
);
/* The packets that show a finding. Some detectors know which ones they read: proof. A habit, such as calling home at regular times, is in no single
     packet: each connection is one of many. What is left is only the start of a conversation of the finding, and it says so: context. */
const OPENS = new Set(
  'beacon far-calls scan-host scan-port arp-scan lateral admin-new mail-fan brute icmp-tun'.split(' '),
);
const BULK = new Set('exfil odd-up smb-out stage-out'.split(' '));
const PROOFS = 300;
// the first one is the most important. A long list keeps packets from the start to the end
function proofOf(l) {
  const v = [...new Set(l)].filter((i) => i !== undefined);
  const n = v.length;
  return {
    ev: n > PROOFS ? Array.from({ length: PROOFS }, (_, k) => v[Math.floor((k * (n - 1)) / (PROOFS - 1))]) : v,
    evn: n,
  };
}
const three = (l) => (l.length < 4 ? l : [l[0], l[l.length >> 1], l[l.length - 1]]);
function shown(e, D, C, P) {
  const d = D[e.d];
  const all = [...e.cs].map((i) => C[i]).filter((c) => c.pk.length);
  const from = all.filter((c) => c.t0 >= e.on - 1e-6);
  const cs = from.length ? from : all;
  if (e.ev.length) {
    return { k: OPENS.has(d.sig) ? 'many' : 'fact', l: three(e.ev), n: e.ev.length + (d.evn - d.ev.length) };
  }
  if (OPENS.has(d.sig)) return { k: 'many', l: three(cs).map((c) => c.pk[0]), n: cs.length };
  if (BULK.has(d.sig)) {
    const l = three(cs)
      .map((c) => {
        const way = c.s && c.s[1].bytes > c.s[0].bytes ? 1 : 0;
        let big;
        for (const i of c.pk.slice(0, 200)) {
          const p = P.at(i);
          if (p.pl > 0 && (p.dir || 0) === way && !(big && big.pl >= p.pl)) big = { i, pl: p.pl };
        }
        return big && big.i;
      })
      .filter((i) => i !== undefined);
    if (l.length) return { k: 'many', l, n: cs.length };
  }
  return { k: 'context', l: three(cs).map((c) => c.pk[0]), n: cs.length };
}
// the stories. Each one says what it needs, in which order, and what else honest could look like it. o: the signs of the host in the window, in order
const has = (o, l) => o.filter((e) => l.includes(e.sig));
const MOVE = 'smb-admin win-svc win-task wmi-exec lateral reg-save acct-new admin-new'.split(' ');
const GUESS = ['brute', 'ntlm-spray', 'krb-spray', 'web-brute'];
const BACK = ['rev-shell', 'beacon', 'far-calls', 'cert-out', 'dns-tun', 'icmp-tun', 'isn-text', 'exe-http', 'raw-ip'];
const STORY = [
  [
    'wipe',
    (o) => {
      const w = has(o, ['smb-ransom', 'smb-mass-write'])[0];
      if (!w) return null;
      const p = o.filter((e) => e.on <= w.on && e.g !== w.g && /^(cred|move|entry|c2)$/.test(e.k));
      return p.length ? [...p, w] : null;
    },
    ['batch', 'admin'],
  ],
  [
    'web',
    (o) => {
      const h = has(o, ['web-hit'])[0];
      if (!h) return null;
      const b = has(o, BACK).filter(
        (e) => e.on >= h.on && e.g !== h.g && (e.sig === 'rev-shell' || ![...e.to].every((ip) => h.from.has(ip))),
      );
      return b.length ? [h, ...b] : null;
    },
    ['update', 'scanner'],
  ],
  [
    'take',
    (o) => {
      const s = has(o, ['stage-out'])[0];
      const u = has(o, ['exfil', 'odd-up'])[0];
      if (!s || !u || u.last < s.on) return null;
      const p = o.filter((e) => e.g !== s.g && e.g !== u.g && /^(cred|move|entry|c2|recon)$/.test(e.k));
      return p.length ? [s, u, ...p] : null;
    },
    ['backup', 'sync'],
  ],
  [
    'login',
    (o) => {
      const w = has(o, ['login-won'])[0];
      if (!w) return null;
      const m = has(o, MOVE).filter((e) => e.last >= w.at && [...e.to].some((ip) => w.to.has(ip)));
      return m.length ? [...has(o, GUESS), w, ...m] : null;
    },
    ['typo', 'admin'],
  ],
  [
    'steps',
    (o) => (new Set(o.map((e) => e.k)).size >= 3 && new Set(o.map((e) => e.g)).size >= 3 ? o : null),
    ['admin', 'scanner'],
  ],
];

function episodesOf(x) {
  const { P, C, D, cap, stats, risk, rca, hosts } = x;
  const all = [];
  const H = new Map(hosts.list.map((h) => [h.ip, h]));
  const next = new Map();
  for (const l of rca.links) if (l.k === 's') next.set(l.a + '>' + l.b, l);
  // a time that was made up, or a clock that went back, puts nothing in order
  const time = cap.nots || (cap.back && cap.back.max > 1);
  const weak = [];
  if (time) weak.push('time');
  if (stats.oneway) weak.push('oneway');
  if (x.lost) weak.push('lost');
  if (cap.cut || cap.trunc || cap.dmg) weak.push('cut');
  for (const h of risk) {
    const o = h.s
      .filter((s) => KIN.has(D[s.d].sig))
      .flatMap((s) => pieces(s, h.ip, D, C, P))
      .sort((a, b) => a.on - b.on || a.d - b.d);
    // windows: a pause of half an hour closes one, and none is longer than four hours. The pieces of one finding come together again inside each
    const W = [];
    let w = null;
    let end = 0;
    for (const e of o) {
      if (!w || e.on - end > EP.gap || e.on - w[0].on > EP.max) {
        const on = w && e.on - end <= EP.gap;
        W.push((w = []));
        w.on = on;
        end = 0;
      }
      end = Math.max(end, e.te);
      const z = w.find((y) => y.d === e.d);
      if (!z) {
        w.push(e);
        continue;
      }
      z.te = Math.max(z.te, e.te);
      z.at = Math.min(z.at, e.at);
      z.last = Math.max(z.last, e.last);
      z.ev = [...z.ev, ...e.ev];
      for (const k of ['cs', 'to', 'from']) for (const v of e[k]) z[k].add(v);
    }
    let prev = null;
    for (const l of W) {
      const was = l.on ? prev : null;
      prev = null;
      if (l.length < 2) continue;
      groups(l);
      let sc = null;
      let use = null;
      let alt = null;
      const also = [];
      // every story that the signs fit, with two or more pieces of evidence, because two names for one event are not a story. The first one is told; the others are named, unless they are only "several steps"
      for (const [k, f, a] of STORY) {
        const r = f(l);
        if (!r || new Set(r.map((e) => e.g)).size < 2) continue;
        const u = [...new Set(r)].sort((a, b) => a.on - b.on || a.d - b.d);
        if (!sc) {
          sc = k;
          use = u;
          alt = a;
        } else if (k !== 'steps') also.push({ sc: k, ids: u.map((e) => e.d) });
      }
      if (!sc) continue;
      const g = new Set(use.map((e) => e.g));
      const y = H.get(h.ip) || { role: [], vlan: [] };
      const lim = ['intent', ...weak];
      if (was && use.every((e) => was.obs.some((o) => o.d === e.d))) {
        if (!was.lim.includes('on')) was.lim.push('on');
        prev = was;
        continue;
      } // the same story, still going on
      const shared =
        y.role.includes('gw') ||
        (y.vlan && y.vlan.length > 1) ||
        D.some((d) => /^(arp|nd)-dup$/.test(d.sig) && (d.p.ip === h.ip || d.sub === h.ip));
      if (shared) lim.push('shared');
      const sure = !use.some((e) => e.sig === 'login-won' && !D[e.d].p.sure);
      if (!sure) lim.push('login');
      if (cap.files.length > 1) lim.push('files');
      // a jump of the clock inside the story, a conversation with two versions of its content, and signs that say little on their own
      const jump = x.leap && x.leap.b >= use[0].on && x.leap.a <= most(use.map((e) => e.last));
      const clash = use.some((e) => (D[e.d].dn || []).some((y) => y[0] === 'k.clash'));
      const firm = new Set(use.filter((e) => D[e.d].conf !== 'c1' && !D[e.d].p.lo).map((e) => e.g)).size;
      if (jump) lim.push('jump');
      if (clash) lim.push('clash');
      const faint = g.size >= 3 && firm < 2;
      if (faint) lim.push('faint');
      const conf =
        !weak.length && !shared && !jump && !clash && !faint && g.size >= 3 && (sc !== 'login' || sure) ? 'c2' : 'c1';
      const links = [];
      for (let i = 1; i < use.length; i++) {
        const b = use[i];
        let a = use[i - 1];
        let r = null;
        for (let j = i - 1; j >= 0 && !r; j--) if ((r = next.get(use[j].d + '>' + b.d))) a = use[j];
        links.push({ a: a.d, b: b.d, k: r ? 'rule' : 'time', gap: Math.max(0, b.on - a.on), ev: r ? r.ev : [] });
      }
      const refs = [];
      const seen = new Set();
      let omit = 0;
      for (const e of use) {
        const w = shown(e, D, C, P);
        let n = 0;
        e.kind = w.k;
        e.f = new Set(w.l.map((i) => (cap.files.length ? fileOf(cap, P.at(i).i) : 0)));
        for (const i of new Set(w.l)) {
          if (refs.length >= EP.refs) break;
          n++;
          if (seen.has(e.d + '|' + i)) continue;
          seen.add(e.d + '|' + i);
          const q = P.at(i);
          const f = cap.files.length ? fileOf(cap, q.i) : 0;
          refs.push({ d: e.d, k: w.k, i, file: f, no: q.i - (cap.files[f] ? cap.files[f].base : 0) });
        }
        omit += w.n - n;
      }
      const names = [...g];
      all.push({
        sc,
        ip: h.ip,
        role: sc === 'web' ? 'server' : 'client',
        t0: use[0].on,
        t1: most(use.map((e) => e.te)),
        conf,
        high: conf === 'c2' && use.some((e) => e.w >= 3) ? 1 : 0,
        steps: PHASES.filter((k) => use.some((e) => e.k === k)),
        groups: names.map((n) => ({
          k: KIN.get(use.find((e) => e.g === n).sig),
          ids: use.filter((e) => e.g === n).map((e) => e.d),
        })),
        obs: use.map((e) => ({ d: e.d, k: e.k, t: e.on, te: e.te, last: e.last, g: names.indexOf(e.g) })),
        rest: l.filter((e) => !use.includes(e)).map((e) => e.d),
        links,
        lim,
        alt: [...alt, 'test'],
        ...(also.length ? { also } : {}),
        refs,
        omit,
        story: storyOf(sc, h.ip, use, l, lim, x),
      });
      prev = all[all.length - 1];
    }
  }
  all.sort(
    (a, b) =>
      b.high - a.high ||
      (a.conf < b.conf ? 1 : a.conf > b.conf ? -1 : 0) ||
      b.groups.length - a.groups.length ||
      a.t0 - b.t0 ||
      (a.ip < b.ip ? -1 : 1),
  );
  all.forEach((e, i) => (e.id = i));
  return { rule: EP.v, gap: EP.gap, max: EP.max, list: all.slice(0, EP.list), more: Math.max(0, all.length - EP.list) };
}
// a finding covers the whole capture. Here it is cut in pieces of half an hour, so that what happened in the morning does not explain the night
// on: the first packet that shows it. last: the last one, which is not the end of the conversation. A connection can stay open long after the fact
function pieces(s, ip, D, C, P) {
  const d = D[s.d];
  const server = d.sig === 'web-hit';
  const cs = [...d.convs]
    .slice(0, EP.convs)
    .map((i) => C[i])
    .filter((c) => (server ? c.b === ip : c.a === ip))
    .sort((a, b) => a.t0 - b.t0);
  const L = [];
  const add = (on, te) => {
    const e = {
      d: s.d,
      sig: d.sig,
      k: s.k,
      w: s.w,
      on,
      at: on,
      te,
      last: on,
      ev: [],
      cs: new Set(),
      to: new Set(),
      from: new Set(),
    };
    L.push(e);
    return e;
  };
  let e = null;
  for (const c of cs) {
    if (!e || c.t0 - e.on > EP.gap) e = add(e || server ? c.t0 : Math.max(s.t, c.t0), c.t1);
    e.te = Math.max(e.te, c.t1);
    e.last = Math.max(e.last, c.t0);
    e.cs.add(c.id);
    e.to.add(server ? c.a : c.b);
    e.from.add(c.a);
  }
  if (!e) add(s.t, s.t);
  for (const y of L) {
    if (d.ev) {
      y.ev = d.ev.filter((i) => y.cs.has(P.at(i).c));
      if (y.ev.length) {
        const t = y.ev.map((i) => P.at(i).t);
        y.on = least(t);
        y.last = most(t);
      }
    }
    y.at = d.t > y.on && d.t <= y.te ? d.t : y.on;
  }
  return L;
}
// one event seen by several signs is one group: signs of the same kind, a scan and the logins it tried, the administrator share and what ran through it,
// or regular contact with the place that received the files. Other signs in the same conversation, such as a login and what came after it, are two events
const SAME = new Set(['scan spread', 'remote run', 'contact upload']);
function groups(l) {
  l.forEach((e, i) => (e.g = i));
  const join = (a, b) => {
    const x = Math.min(a.g, b.g);
    const y = Math.max(a.g, b.g);
    for (const e of l) if (e.g === y) e.g = x;
  };
  const half = (p, q) => {
    const [s, m] = p.size < q.size ? [p, q] : [q, p];
    let n = 0;
    for (const v of s) if (m.has(v)) n++;
    return s.size > 0 && n >= s.size / 2;
  };
  const kin = (e) => KIN.get(e.sig);
  for (let i = 0; i < l.length; i++) {
    for (let j = 0; j < i; j++) {
      const a = l[j];
      const b = l[i];
      if (a.g === b.g) continue;
      const near = SAME.has(kin(a) + ' ' + kin(b)) || SAME.has(kin(b) + ' ' + kin(a));
      if (kin(a) === kin(b) || (near && (half(a.cs, b.cs) || (/contact|upload/.test(kin(a)) && half(a.to, b.to))))) {
        join(a, b);
      }
    }
  }
}
