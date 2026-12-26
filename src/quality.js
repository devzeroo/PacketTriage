/* ---------- quality of the evidence ----------
     What this capture allows someone to conclude, in seven separate points. There is no total and no grade, because one good point does not make
     up for a bad one, and nothing here says that the file is authentic. It reads what the analysis already counted, and changes no finding. */
const QV = 'packettriage-evidence/1';
// where a protocol goes when it is encrypted. What is on other ports counts as web traffic
const VEIL = Object.fromEntries(
  Object.entries({
    mail: [25, 465, 587],
    mbox: [110, 143, 993, 995],
    ldap: [389, 636, 3268, 3269],
    db: [1433, 1521, 3306, 5432, 6379, 27017],
    ftp: [21, 990],
    amqp: [5671, 5672],
    mqtt: [1883, 8883],
    kafka: [9092, 9093, 9094],
    sip: [5061],
    dns: [853],
    rdp: [3389],
    syslog: [6514],
  }).map(([k, l]) => [k, new Set(l)]),
);
const VEILED = new Set(Object.values(VEIL).flatMap((l) => [...l]));
const OTHER = new Set([22, 23, 49, 53, 88, 111, 135, 139, 179, 445, 2049, 3260]);
// signatures that read the clock of the capture
const CLOCKED = new Set('rtt-high rtt-jit app-slow dns-slow db-slow voip-jit beacon tcp-idle tcp-kadead'.split(' '));

function qualityOf(x) {
  const { cap, C, tcp, rich, caps, feat, capLost, lost, D, still } = x;
  const has = (id) => caps.find((c) => c.sig === id);
  const dims = [];
  // s: the state when nothing is wrong. say: another conclusion than the usual one of that state. bad: [state, reason, values]. more: facts that change nothing
  const RANK = { supported: 0, not_applicable: 0, not_measured: 1, limited: 2, inconsistent: 3 };
  const dim = (k, s, bad, more = [], say = '') => {
    const l = bad.filter(Boolean);
    dims.push({
      k,
      s: l.reduce((a, b) => (RANK[b[0]] > RANK[a] ? b[0] : a), s),
      why: l.map((b) => [b[1], b[2] || {}]),
      more: more.filter(Boolean).map((m) => [m[0], m[1] || {}]),
      ...(say ? { say } : {}),
    });
  };
  const capOf = (id, s) => {
    const c = has(id);
    return c && [s, id, c.p];
  };
  const drops = Object.values(cap.drops || {}).reduce((a, n) => a + n, 0);

  const flows = C.filter((c) => (c.s ? c.s[0].data + c.s[1].data > 0 : c.n && c.proto === 'UDP'));
  const shut = [];
  const veiled = [];
  let unsure = 0;
  for (const c of flows) {
    if (c.tk && c.tk.s === 'open') continue;
    const kind = shutKind(c);
    if (kind) {
      shut.push(c);
      if (kind === 'veiled') veiled.push(c);
    } else if (
      !c.ch &&
      !c.sh &&
      !c.q &&
      !c.httpq &&
      (c.proto === 'TCP' ? TLSP.has(c.port) && c.synT === undefined : c.port === 443)
    ) {
      unsure++;
    }
  }
  const esp = C.filter((c) => c.proto === 'Other' && c.nm === 'ipsec').length;
  const closed = shut.length + esp;
  const talks = flows.length + esp;
  const lone = rich.filter((c) => !c.nrep || c.nrep === c.pk.length);
  const clash = D.find((d) => d.sig === 'tcp-conflict');
  const late = tcp.filter((c) => c.synT === undefined).length;
  const blind = rich.length && lone.length === rich.length; // a loss shows when one side confirms what the other never sent

  dim('file', 'supported', [
    capOf('cap-ng-meta', 'inconsistent'),
    cap.dmg && ['limited', 'note.dmg', { n: cap.dmg }],
    capOf('cap-cut', 'limited'),
    cap.text && ['limited', 'note.text'],
  ]);
  dim(
    'capture',
    feat.has('tcpdata') ? 'supported' : 'not_measured',
    [
      cap.cut && ['limited', 'qe.cut', { n: x.n, m: cap.no }],
      cap.skip && ['limited', 'note.skip', { n: cap.skip }],
      drops && ['limited', 'qe.drops', { n: drops }],
      capOf('cap-lost', 'limited'),
      still.length && ['limited', 'note.hole', { n: still.length, g: still[0].g, at: still[0].a, f: still[0].f }],
      !feat.has('tcpdata') && ['not_measured', 'qe.nodata'],
      blind && ['not_measured', 'qe.lone', { n: lone.length, m: rich.length }],
    ],
    [has('cap-dup') && ['cap-dup', has('cap-dup').p], !has('cap-lost') && capLost && ['qe.few', { n: capLost }]],
  );
  dim(
    'time',
    'supported',
    [
      capOf('cap-time-back', 'inconsistent'),
      capOf('cap-clock-jump', 'inconsistent'),
      cap.nots && ['not_measured', 'note.nots'],
      !cap.nots && !(cap.t0 > 1e8) && ['limited', 'qe.nodate'],
    ],
    [['qe.clock']],
  );
  dim(
    'direction',
    'supported',
    [
      lone.length && ['limited', 'qe.lone', { n: lone.length, m: rich.length }],
      !rich.length && ['not_measured', 'qe.norich'],
    ],
    [late && ['qe.late', { n: late, m: tcp.length }]],
  );
  dim(
    'content',
    talks ? 'supported' : 'not_applicable',
    [
      cap.text && ['limited', 'note.text'],
      closed && ['limited', 'qe.shut', { n: closed, m: talks }],
      unsure && ['limited', 'qe.unsure', { n: unsure }],
      cap.snap && ['limited', 'cap-snap', { n: cap.snap }],
    ],
    [x.opened && ['bm.note', x.opened]],
  );
  dim(
    'tcp',
    feat.has('tcpdata') ? (cap.text ? 'not_measured' : 'supported') : 'not_applicable',
    [
      clash && ['inconsistent', 'qe.clash', { n: clash.convs.size }],
      cap.late && ['limited', 'k.late'],
      cap.holes && ['limited', 'qe.holes', { n: cap.holes }],
    ],
    [],
    cap.late && !clash && !cap.holes ? 'late' : '',
  );
  dim('origin', 'not_measured', [], [cap.files.length > 1 && ['qe.files', { n: cap.files.length }]]);

  /* What each signature could not see. It never changes the answer of the signature: it says on how much of the traffic the answer stands.
       Only the signatures that depend on a missing answer, on the clock or on readable content are looked at */
  const L = {};
  const on = (k) => L[k] || (L[k] = veiled.filter((c) => (VEIL[k] ? VEIL[k].has(c.port) : !VEILED.has(c.port))).length);
  const noCert = C.filter((c) => c.ch && c.sh && !c.cert).length;
  const tls = C.filter((c) => c.ch && c.sh).length;
  const sealedSmb = C.filter((c) => c.hid).length;
  const doh = new Set([
    ...veiled.filter((c) => c.port === 853).map((c) => c.id),
    ...D.filter((d) => d.sig === 'dns-doh').flatMap((d) => [...d.convs]),
  ]).size;
  const OPEN = new Set(['http', 'grpc', 'h2', ...Object.keys(VEIL)]);
  const cuts = Object.entries(cap.snaps || {}).map(([p, n]) => [+p, n]);
  const CUT = {};
  const cutOn = (k) =>
    CUT[k] ??
    (CUT[k] = cuts.reduce(
      (a, [p, n]) =>
        a +
        ((
          k === 'dns'
            ? p === 53
            : k === 'smb'
              ? p === 445 || p === 139
              : k === 'cert'
                ? TLSP.has(p)
                : VEIL[k]
                  ? VEIL[k].has(p)
                  : !VEILED.has(p) && !OTHER.has(p)
        )
          ? n
          : 0),
      0,
    ));
  const clock = cap.nots || has('cap-time-back') || has('cap-clock-jump');
  const partOf = (s) => {
    const w = [];
    if (s.step === 7) return w;
    if (cap.cut) w.push(['k.part']);
    if (ABSENT.has(s.id)) {
      if (lost) w.push(['k.lost', { n: capLost }]);
      if (drops) w.push(['qe.drops', { n: drops }]);
      if (cap.dmg) w.push(['k.dmg']);
      if (lone.length && /^(tcp|tcpdata|tls)$/.test(s.need)) w.push(['qe.lone', { n: lone.length, m: rich.length }]);
    }
    if (clock && CLOCKED.has(s.id)) w.push(['qe.badclock']);
    const n = s.need === 'dns' ? doh : OPEN.has(s.need) ? on(s.need) : s.need === 'smb' ? sealedSmb : 0;
    if (n) w.push(['qe.veil', { n }]);
    if (s.need === 'cert' && noCert) w.push(['qe.nocert', { n: noCert, m: tls }]);
    if (OPEN.has(s.need) || s.need === 'smb' || s.need === 'cert') {
      const k = cutOn(s.need);
      if (k) w.push(['qe.snap', { n: k }]);
    }
    return w;
  };
  return { quality: { v: QV, dims }, partOf };
}
