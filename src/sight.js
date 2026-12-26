/* ---------- what the capture let the app verify, machine by machine ----------
     The quality of the evidence speaks of the whole file. A capture point sees some machines well and others from far away, so the same questions
     are asked here for each one. "Nothing found" on a machine is worth what these answers say. No finding changes because of them. */
const HABIT = 600; // seconds that a machine has to be in sight before the absence of a regular contact means something
// nobody outside the conversation can read it: '' when it can be read, 'veiled' for TLS and QUIC, 'shut' for the others
const shutKind = (c) =>
  c.tk && c.tk.s === 'open'
    ? ''
    : c.hid || c.nm === 'ipsec'
      ? 'shut'
      : c.sh || (c.ch && !c.nrep) || (c.q && c.q.sh)
        ? 'veiled'
        : c.port === 22 && c.proto === 'TCP'
          ? 'shut'
          : '';

function sightOf(x) {
  const { C, D, rich, hosts } = x;
  const H = new Map(
    hosts.list.map((h) => [
      h.ip,
      { both: 0, all: 0, start: 0, tcp: 0, shut: 0, talks: 0, asked: 0, answered: 0, hidden: 0 },
    ]),
  );
  const richs = new Set(rich);
  const doh = new Set(D.filter((d) => d.sig === 'dns-doh').flatMap((d) => [...d.convs]));
  for (const c of C) {
    for (const ip of c.a === c.b ? [c.a] : [c.a, c.b]) {
      const h = H.get(ip);
      if (!h) continue;
      if (richs.has(c)) {
        h.all++;
        if (c.nrep && c.nrep < c.pk.length) h.both++;
      }
      if (c.proto === 'TCP') {
        h.tcp++;
        if (c.synT !== undefined) h.start++;
      }
      if (c.s ? c.s[0].data + c.s[1].data > 0 : c.proto === 'UDP' && c.n) {
        h.talks++;
        if (shutKind(c)) h.shut++;
      }
      if (ip === c.a) {
        if (c.tx) {
          for (const q of c.tx) {
            h.asked++;
            if (q.r) h.answered++;
          }
        }
        if (c.port === 853 || doh.has(c.id)) h.hidden++;
      }
    }
  }
  // [point, state, reason, values]
  for (const h of hosts.list) {
    const s = H.get(h.ip);
    const span = h.t1 - h.t0;
    const out = !isPriv(h.ip) && !h.mac;
    h.sight = [
      !s.all
        ? ['dir', 'not_measured', 'si.dir0']
        : s.both < s.all
          ? ['dir', 'limited', 'si.dir1', { n: s.all - s.both, m: s.all }]
          : ['dir', 'supported', 'si.dir2', { m: s.all }],
      !s.tcp
        ? ['start', 'not_applicable', 'si.start0']
        : s.start < s.tcp
          ? ['start', s.start ? 'limited' : 'not_measured', 'si.start1', { n: s.tcp - s.start, m: s.tcp }]
          : ['start', 'supported', 'si.start2', { m: s.tcp }],
      out
        ? ['names', 'not_applicable', 'si.out']
        : !s.asked
          ? ['names', 'not_measured', s.hidden ? 'si.names9' : 'si.names0']
          : s.hidden
            ? ['names', 'limited', 'si.names3', { n: s.hidden }]
            : s.answered
              ? ['names', 'supported', 'si.names2', { n: s.answered, m: s.asked }]
              : ['names', 'limited', 'si.names1', { m: s.asked }],
      out
        ? ['lan', 'not_applicable', 'si.out']
        : h.mac
          ? ['lan', 'supported', 'si.lan2']
          : ['lan', 'not_measured', 'si.lan0'],
      !s.talks
        ? ['content', 'not_applicable', 'si.content0']
        : s.shut
          ? ['content', s.shut === s.talks ? 'not_measured' : 'limited', 'si.content1', { n: s.shut, m: s.talks }]
          : ['content', 'supported', 'si.content2', { m: s.talks }],
      span < HABIT ? ['time', 'limited', 'si.time1', { d: span }] : ['time', 'supported', 'si.time2', { d: span }],
    ];
  }
}
