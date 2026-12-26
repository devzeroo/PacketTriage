/* How sure each finding is, and what the capture cannot answer. */

/** How sure each finding is: what the signature can prove, and then what this capture adds or takes away. */
function howSure({ cap, P, C, oneway, capLost, D, bySig }) {
  const lost = capLost >= 5 && capLost > P.length * 0.002;
  const src = (d) => (SIG[d.sig].step === 6 ? d.p.cl0 || d.sub : d.p.ip);
  const clash = new Set(D.filter((d) => d.sig === 'tcp-conflict').flatMap((d) => [...d.convs].map((i) => C[i])));
  for (const d of D) {
    const s = SIG[d.sig];
    const cs = [...d.convs].slice(0, 500).map((i) => C[i]);
    const up = (d.up = []);
    const dn = (d.dn = []);
    const cl = new Set(cs.map((c) => c.a)).size;
    if (ABSENT.has(d.sig)) {
      if (oneway) dn.push(['k.oneway']);
      if (lost) dn.push(['k.lost', { n: capLost }]);
      if (cap.dmg) dn.push(['k.dmg']);
    }
    if (d.p.seg && d.p.seg < 100 && /^(tcp-loss|voip-loss)$/.test(d.sig)) dn.push(['k.small', { n: d.p.seg }]);
    if (
      clash.size &&
      s.step >= 5 &&
      s.step < 7 &&
      d.sig !== 'tcp-conflict' &&
      cs.length &&
      cs.every((c) => clash.has(c))
    ) {
      dn.push(['k.clash']);
    }
    if (s.conf < 3) {
      const t = cs.filter((c) => c.proto === 'TCP');
      if (t.length && t.every((c) => c.synT === undefined)) dn.push(['k.mid']);
      if (cs.length === 1 && d.n === 1 && s.step < 6) dn.push(['k.once']);
      if (cs.length >= 5 && cl > 1) up.push(['k.many', { n: cs.length, c: cl }]);
      const ag = (AGREE[d.sig] || []).find((k) =>
        (bySig.get(k) || []).some(
          (e) =>
            e !== d &&
            !e.p.lo &&
            ((src(e) && src(e) === src(d)) || e.sub === d.sub || [...d.convs].some((x) => e.convs.has(x))),
        ),
      );
      if (ag) up.unshift(['k.also', { sig: ag }]);
      const v = (d.p.cf || s.conf) + (up.length ? 1 : 0) - (dn.length ? 1 : 0);
      d.conf = v <= 1 ? 'c1' : v === 2 ? 'c2' : 'cv';
      if (s.step === 6 && d.conf === 'cv') d.conf = 'c2'; // a behaviour is never proof
    } else d.conf = dn.length ? 'c2' : 'c3';
    if (d.known) dn.push(knownWhy(d));
  }
  return lost;
}

/** What this file cannot answer. That is not the same as "it did not happen". */
function limitsOf({ cap, P, dur, dupCap, jumped, tso, tcp, quiet, rich, oneway, capLost, uc }) {
  // what this file cannot answer: that is not the same as "it did not occur"
  const blind = {
    'cap-time-back': cap.text || cap.nots ? 'k.notime' : cap.cut ? 'k.part' : '',
    'cap-ng-meta': cap.ng ? '' : 'k.nong',
    'cap-clock-jump': cap.leap ? '' : cap.text || cap.nots ? 'k.notime' : 'k.noclock',
    'cap-tcp-offload': tcp.some((c) => c.opt[0] && c.opt[1]) ? '' : 'k.nosyn',
    'tcp-win-shrink': tcp.some((c) => c.s[0].sc >= 0 || c.s[1].sc >= 0) ? '' : 'k.nosyn',
    'tcp-conflict': cap.cut ? 'k.part' : cap.late ? 'k.late' : '',
  };
  // stretches with nothing recorded, while connections that were in use before went on after. The clocks of the machines tell if the time passed
  const leap = ((L) => {
    let w = null;
    for (const x of L) {
      if (x[2] < 5) continue;
      const y = L.filter(
        (z) => Math.max(z[0], x[0]) < Math.min(z[1], x[1]) && Math.abs(z[2] - x[2]) <= Math.max(1, x[2] * 0.1),
      );
      const n = uc(y.map((z) => z[3])).length;
      if (n >= 2 && (!w || n > w.n)) {
        w = {
          n,
          g: med(y.map((z) => z[2])),
          a: most(y.map((z) => z[0])),
          b: least(y.map((z) => z[1])),
          i: String(y[0][4]),
        };
      }
    }
    return w;
  })((cap.leap || []).slice(0, 500));
  const holes = [];
  if (dur >= 60) {
    for (let n = 1; n < P.length; n++) {
      const b = P.t[n];
      const a = P.t[n - 1];
      const g = b - a;
      if (g < 5 || a < P.t[0] + 10 || holes.length >= 50) continue;
      let m = n - 1;
      const from = a - Math.max(20, Math.min(g, 120));
      if (from < P.t[0]) continue;
      while (m > 0 && P.t[m - 1] >= from) m--;
      if (g < (20 * (a - P.t[m])) / Math.max(1, n - 1 - m)) continue;
      // in use: it spoke from the start to the end of the stretch before, with no silence like this one. A person who stops clicking does not count
      const k = new Map();
      const z = new Set();
      const calm = g / 4;
      for (let q = m; q < n; q++) {
        const t = P.t[q];
        const x = k.get(P.c[q]);
        if (!P.c[q]) continue;
        if (!x) k.set(P.c[q], { t, n: 1, ok: t - from <= calm });
        else {
          if (t - x.t > calm) x.ok = false;
          x.t = t;
          x.n++;
        }
      }
      for (let q = n; q < P.length && P.t[q] <= b + 5; q++) {
        const x = k.get(P.c[q]);
        if (x && x.ok && x.n >= 5 && a - x.t <= calm) z.add(P.c[q]);
      }
      if (z.size < 3) continue;
      holes.push({
        g,
        a,
        f: z.size,
        miss: uc(jumped.filter((x) => x[0] >= b && x[0] <= b + 60).map((x) => x[1])).length,
        jump: leap && leap.a <= b && leap.b >= a,
      });
    }
  }
  const hole = holes.filter((h) => h.miss >= 2 && !h.jump).sort((p, q) => q.g - p.g)[0];
  const still = holes.filter((h) => h.miss < 2 && !h.jump).sort((p, q) => q.g - p.g);
  const caps = [];
  const cn = (sig, p = {}) => caps.push({ sig, p });
  if (
    oneway &&
    (!quiet.size || rich.filter((c) => !quiet.has(c.b) && (!c.nrep || c.nrep === c.pk.length)).length >= 3)
  ) {
    cn('cap-oneway');
  }
  if (dupCap > P.length * 0.01) cn('cap-dup', { n: dupCap });
  if ((capLost >= 5 && capLost > P.length * 0.002) || hole) {
    cn('cap-lost', { n: capLost, ...(hole ? { gap: hole.g, at: hole.a, fl: hole.f } : {}) });
  }
  if (cap.trunc) cn('cap-cut', { n: P.length });
  if (cap.snap > P.length * 0.02) cn('cap-snap', { n: cap.snap });
  if (cap.back && (cap.back.n >= 3 || cap.back.max > 1)) cn('cap-time-back', { ...cap.back, i: String(cap.back.i) });
  if (cap.ng && cap.ng.n) {
    cn('cap-ng-meta', {
      n: cap.ng.n,
      how: Object.keys(cap.ng.k).map((k) => ({ k: 'ng.' + k })),
      at: String(cap.ng.at[0]),
    });
  }
  if (leap) cn('cap-clock-jump', { n: leap.n, gap: leap.g, at: leap.a, i: leap.i });
  if (tso.n >= 3) cn('cap-tcp-offload', tso);
  return { blind, leap, still, caps };
}

/** What the person has to know about the file before reading the findings. */
function notesOf({ cap, known, P, C, sealed, still }) {
  const notes = [];
  if (known.nets.length || known.tools.length) notes.push(['kn.note', { n: known.nets.length, m: known.tools.length }]);
  if (still.length) notes.push(['note.hole', { n: still.length, g: still[0].g, at: still[0].a, f: still[0].f }]);
  if (sealed && [...sealed.values()].some((o) => o.s === 'open')) {
    const L = C.filter((c) => c.tk);
    notes.push(['bm.note', { n: L.filter((c) => c.tk.s === 'open').length, m: L.length }]);
  }
  if (cap.cut) notes.push(['note.limit', { n: P.length }]);
  if (cap.skip) notes.push(['note.skip', { n: cap.skip }]);
  if (cap.dmg) notes.push(['note.dmg', { n: cap.dmg }]);
  if (cap.text) notes.push(['note.text']);
  if (cap.nots) notes.push(['note.nots']);
  if (cap.same) notes.push(['note.same', { n: cap.same }]); // several files read as one
  return notes;
}

/** The time of each service, split between the network and the application. */
function servicesOf({ names, tcp, byS, each }) {
  const svcs = [];
  each(
    tcp.filter((c) => c.rttS !== undefined && c.think.length),
    byS,
    (a, c) => {
      svcs.push({
        ip: c.b,
        port: c.port,
        nm: c.nm || names.get(c.b) || '',
        n: a.length,
        rtt: med(a.map((x) => x.rttS + (x.rttC || 0))),
        think: med(a.flatMap((x) => x.think)),
        worst: most(a.map((x) => x.maxTh || 0)),
        convs: new Set(a.map((x) => x.id)),
      });
    },
  );
  svcs.sort((a, b) => b.rtt + b.worst - (a.rtt + a.worst));
  return svcs;
}
