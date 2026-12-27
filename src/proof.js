/* ---------- the packets that show each finding ----------
     Every finding points at packets that anyone can open in Wireshark, and says what they are worth:
       fact    the packets show it by themselves
       set     each packet is ordinary. The finding is in the whole: a rhythm, a count, a volume
       nothing the packets are the ones left with no answer. What proves it is what is not in the capture
       start   no packet was singled out. These only open the conversations
     Detectors that read messages hand over their packets (show, in F_). For the others, PICK says how to find them in the conversations of the finding. */
const SETS = new Set(
  'scan-host scan-port scan-flag arp-scan syn-flood brute login-won beacon far-calls lateral admin-new mail-fan icmp-tun isn-text ipid-text tcp-rsvd exfil odd-up smb-out stage-out peer-odd host-risk lb-probe http-noka http-loop dns-tun dns-dga dns-amp dns-port dns-loop voip-jit tcp-empty l2-storm bgp-flap fw-ha zerologon smb-mass-write smb-ransom web-scan web-brute krb-spray ntlm-spray'.split(
    ' ',
  ),
);
// they depend on a complete capture, and still the packets show them: the connection that closed early, the segment sent again and again, the numbers that jump
const STILL = new Set(
  'app-empty http-cut tcp-stuck mtu-hole voip-loss tcp-idle bgp-md5 ospf-oneway isis-oneway'.split(' '),
);
const SYN = (p) => (p.fl & 18) === 2;
const SYNACK = (p) => (p.fl & 18) === 18;
const END = (p) => p.fl & 5;
const is = (k, f) => (p) => [p.app, ...(p.more || [])].some((a) => a && a.k === k && (!f || f(a, p)));
// [signatures, test of a packet (packet, conversation, state of this conversation), how many packets of each conversation to look at]
const PICK = new Map();
for (const [l, f, max] of [
  [
    'tcp-timeout tcp-host tcp-interm v6-fallback pod-none syn-flood beacon far-calls lateral admin-new mail-fan brute login-won lb-probe http-noka',
    SYN,
    60,
  ],
  ['tcp-synretry tcp-half rtt-high rtt-jit bgp-md5', (p) => p.fl & 2, 60],
  ['tcp-nows', (p) => p.fl & 2 && p.ws === undefined, 60],
  ['mss-low tcp-backlog', SYNACK],
  ['tcp-reuse', (p, c, o) => SYN(p) || (p.dir === 1 && !o.n++ && (p.fl & 18) === 16), 60],
  ['tcp-loss tcp-stuck mtu-hole', (p) => p.ev === 'retx'],
  ['tcp-ooo', (p) => p.ev === 'ooo'],
  ['tcp-zero', (p) => p.ev === 'zero'],
  ['tcp-kadead', (p) => p.ev === 'ka'],
  ['tcp-idle', (p, c) => p.t >= c.gapAt],
  ['tcp-empty', END],
  ['ssh-drop', (p) => p.dir === 1 && END(p)],
  ['tacacs-drop', (p) => (p.dir === 1 ? END(p) : p.pl > 0)],
  ['ip-frag', (p) => p.frag || p.tf],
  ['vxlan-mtu', (p) => p.tf],
  ['app-slow db-slow', (p) => p.th > 1],
  ['http-loop', is('http', (a) => a.st >= 300 && a.st < 400)],
  ['tls-mix', is('http')],
  ['tls-old tls-weak tls-alpn', is('tls', (a) => a.m === 'sh')],
  ['tls-inspect', (p) => p.cert],
  ['voip-oneway voip-jit', is('rtp')],
  ['quic-retry', is('quic', (a) => a.ty === 'Retry')],
  // a number that skips the next one: what is missing was sent and did not arrive
  [
    'voip-loss',
    (p, c, o) => {
      const a = p.app;
      if (!a || a.k !== 'rtp') return false;
      const k = a.ss + '/' + p.dir;
      const was = o[k];
      o[k] = a.sq;
      return was !== undefined && ((a.sq - was) & 65535) > 1 && ((a.sq - was) & 65535) < 1000;
    },
  ],
  ['arp-multi', (p, c, o, d) => p.app && p.app.mac === d.sub],
  ['bgp-flap', is('bgp', (a) => a.ty === 1)],
  ['ike-auth', is('ike')],
  ['esp-oneway', is('esp')],
  ['quic-fail', is('quic', (a, p) => !p.dir)],
  ['icmp-tun', (p) => p.pl > 200],
  ['apipa', (p) => /^169\.254\./.test(p.src)],
  ['clear-proto', (p) => p.pl > 0],
  ['llmnr', is('dns')],
  ['snmp-clear', is('snmp')],
  ['ot-public', (p, c) => p.app && p.app.k === c.ot],
  ['udp-none quic-none ike-none dsr-on', () => true],
]) {
  for (const s of l.split(' ')) PICK.set(s, [f, max]);
}
// these are about the capture as a whole, and belong to no conversation
const WIDE = {
  'ip-ecn': (p) => p.ce,
  'ip-sum': (p) => p.bad,
  'ra-multi': (p) => p.app && p.app.m === 'ra',
  'l2-storm': (p, d) =>
    p.t >= d.t && p.t < d.t + 1 && ((p.dm && parseInt(p.dm.slice(0, 2), 16) & 1) || (p.dst && isMulti(p.dst))),
};
// how a person finds a packet: the file, and its number there
const refOf = (cap, P, i) => {
  const n = P.at(i).i;
  const f = cap.files.length ? fileOf(cap, n) : 0;
  return { i, file: f, no: n - (cap.files[f] ? cap.files[f].base : 0) };
};
const LOOK = 400000; // packets to look at for each finding

// a volume: the largest packet of data that each conversation carried in the way that weighs more
const heavy = (P, c) => {
  const way = c.s ? (c.s[1].bytes > c.s[0].bytes ? 1 : 0) : c.pb && c.pb[1] > c.pb[0] ? 1 : 0;
  let w;
  for (const i of c.pk.slice(0, 2000)) {
    const p = P.at(i);
    if (p.pl > 0 && (p.dir || 0) === way && !(w && w.pl >= p.pl)) w = { i, pl: p.pl };
  }
  return w ? w.i : c.pk[0];
};
function find1(d, D, C, P) {
  if (d.show) return d.show;
  if (d.ev && d.ev.length) return { ev: d.ev, evn: d.evn };
  if (d.sig === 'host-risk') {
    return proofOf(
      d.p.sigs.flatMap((s) =>
        D.filter((e) => e.sig === s && (e.p.cl0 === d.sub || e.p.ip === d.sub)).flatMap((e) =>
          (e.proof || { i: [] }).i.slice(0, 20),
        ),
      ),
    );
  }
  const out = [];
  let left = LOOK;
  let cut = 0;
  if (WIDE[d.sig]) {
    for (let i = 0; i < P.length; i++) if (WIDE[d.sig](P.at(i), d)) out.push(i);
    return proofOf(out);
  }
  const cs = [...d.convs].map((i) => C[i]);
  if (BULK.has(d.sig) || d.sig === 'peer-odd') return proofOf(cs.map((c) => heavy(P, c)));
  const k = PICK.get(d.sig);
  if (!k) return { ev: [], evn: 0 };
  for (const c of cs) {
    const o = { n: 0 };
    const m = Math.min(c.pk.length, k[1] || 1 / 0);
    for (let j = 0; j < m; j++) {
      if (!left--) {
        cut = 1;
        break;
      }
      if (k[0](P.at(c.pk[j]), c, o, d)) out.push(c.pk[j]);
    }
    if (cut) break;
  }
  return { ...proofOf(out), cut };
}

/* What a finding is worth as evidence:
       seen    the packets show it, or measure it, and the protocol leaves no other reading
       deduced the packets fit it, and something else could look the same. A missing answer is always here: it may have passed out of sight of the capture
       open    it rests on what is missing, and this capture has gaps of its own. The file cannot tell the two apart
     This is not the confidence. The confidence says how likely it is, and this says where it comes from. */
const HOLED = new Set(['k.oneway', 'k.lost', 'k.dmg', 'k.clash']);
function prove(D, C, P) {
  const last = [];
  for (const d of D) {
    if (d.sig === 'host-risk') last.push(d);
    else one(d);
  }
  last.forEach(one);
  function one(d) {
    const e = find1(d, D, C, P);
    const none = ABSENT.has(d.sig) && !STILL.has(d.sig);
    delete d.show;
    let l = e.ev;
    let n = e.evn;
    let k = none ? 'nothing' : SETS.has(d.sig) ? 'set' : 'fact';
    if (!l.length) {
      k = 'start';
      l = [...d.convs]
        .slice(0, PROOFS)
        .map((i) => C[i].pk[0])
        .filter((i) => i !== undefined);
      n = d.convs.size;
    }
    d.proof = { k, i: l, n, ...(e.cut ? { cut: 1 } : {}) };
    d.basis = d.dn.some((x) => HOLED.has(x[0]))
      ? 'open'
      : SIG[d.sig].conf === 3 && (k === 'fact' || k === 'set')
        ? 'seen'
        : 'deduced';
  }
}
