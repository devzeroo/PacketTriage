/* ---------- analysis ---------- */
const lt32 = (a, b) => ((a - b) | 0) < 0;
const least = (a) => a.reduce((m, x) => Math.min(m, x), Infinity);
const most = (a) => a.reduce((m, x) => Math.max(m, x), -Infinity); // Math.min(...a) breaks on a list of 100 thousand
const med = (a) => {
  if (!a.length) return null;
  const s = [...a].sort((x, y) => x - y);
  return s[s.length >> 1];
};
const isMulti = (ip) =>
  /^(22[4-9]|23\d)\./.test(ip) ||
  ip === '255.255.255.255' ||
  (/^ff/i.test(ip) && ip.includes(':')) ||
  /\.255$/.test(ip);
const v6 = (ip) => ip.includes(':');
const wip = (ip, k = 'addr') => (v6(ip) ? 'ipv6.' : 'ip.') + k + ' == ' + ip;
const { ms } = I18N;

// signatures that rest on something not being there: they need a capture that would have shown it
const ABSENT = new Set(
  'tcp-timeout tcp-host tcp-interm tcp-half tcp-idle tcp-kadead tcp-stuck v6-fallback mtu-hole app-none app-empty http-cut voip-oneway voip-loss tls-mute dns-none dns-aaaa udp-none quic-none quic-fail nfs-none nd-none v6-frag pod-none ike-none ike-auth esp-oneway ping-dead ping-loss arp-none dhcp-none capwap-none dot1x-none fw-ha igmp-none bgp-md5 ospf-oneway isis-oneway dc-none'.split(
    ' ',
  ),
);
// independent signs that support a finding when they appear on the same host or conversation
const AGREE = Object.fromEntries(
  `tcp-timeout fw-log icmp-filter icmp-unreach route-loop arp-none ping-dead
tcp-host fw-log icmp-filter icmp-unreach route-loop arp-none ping-dead
ping-dead arp-none icmp-unreach route-loop tcp-host
udp-none icmp-port icmp-filter arp-none tcp-host
dns-none icmp-port icmp-filter icmp-unreach arp-none ping-dead
mtu-hole mtu-icmp mss-low
tls-mute mtu-hole mtu-icmp
tcp-idle tcp-kadead tcp-rst-ttl
tcp-kadead tcp-idle
tcp-rst-ttl tls-reset tcp-idle
tls-reset tcp-rst-ttl
dhcp-none apipa
beacon cert-out dns-dga dns-tun exe-http exfil lateral smb-admin acct-odd
far-calls cert-out acct-odd admin-new stage-out exfil lateral smb-admin krb-roast exe-http dns-dga
cert-out beacon far-calls exe-http odd-file agent-odd exfil dns-dga lateral smb-admin web-hit
acct-odd far-calls beacon admin-new stage-out krb-roast brute
admin-new acct-odd far-calls beacon stage-out exe-http
stage-out far-calls acct-odd admin-new beacon peer-odd
peer-odd stage-out exfil lateral smb-admin far-calls
dns-dga beacon exe-http miner
dns-tun beacon exfil
icmp-tun beacon exfil
isn-text ipid-text tcp-rsvd beacon far-calls exfil
ipid-text isn-text tcp-rsvd beacon far-calls exfil
tcp-rsvd isn-text ipid-text beacon far-calls
exfil dns-tun exe-http smb-admin lateral far-calls acct-odd admin-new
exe-http beacon dns-dga
lateral smb-admin scan-host arp-scan brute beacon exe-http
smb-admin lateral scan-host brute beacon
brute scan-port scan-host
web-hit rev-shell beacon exe-http web-leak raw-ip
login-won brute win-svc smb-admin lateral stage-out
ntlm-relay llmnr wpad win-coerce smb-nosign
reg-save win-svc smb-admin login-won brute
dc-none icmp-filter fw-log ldap-auth krb-err
smb-mass-write win-svc win-task wmi-exec login-won acct-odd admin-new lateral beacon
upd-fail icmp-filter fw-log tcp-timeout dns-none proxy-deny`
    .split('\n')
    .map((l) => {
      const a = l.split(' ');
      return [a[0], a.slice(1)];
    }),
);

const OT = new Set(['modbus', 's7', 'dnp3', 'bacnet', 'enip', 'iec104', 'opcua']);
const KNOW = new Set(['quic', 'kafka', 'nfs', 'krb', 'smb', 'snmp', 'bgp', 'ike', 'esp', ...OT]);
const NEWU = new Set(['ike', 'bacnet', 'dnp3', 'nfs', 'enip', 'tftp', 'rpc']);
// a certificate name may start with *, which stands for one label
const nameFits = (n, host) => {
  n = n.toLowerCase();
  host = host.toLowerCase();
  return n === host || (n.startsWith('*.') && host.includes('.') && host.slice(host.indexOf('.')) === n.slice(1));
};
// stretches of a side of a conversation that are not in the file: {s: first byte, n: how many}. What appears later, out of order or sent again, fills them
const filled = (L, s, n) => {
  for (let k = L.length - 1; k >= 0; k--) {
    const g = L[k];
    const a = (s - g.s) | 0;
    const b = a + n;
    if (b <= 0 || a >= g.n) continue;
    if (a <= 0 && b >= g.n) L.splice(k, 1);
    else if (a <= 0) {
      g.s = (g.s + b) >>> 0;
      g.n -= b;
    } else {
      if (b < g.n) L.splice(k + 1, 0, { s: (g.s + b) >>> 0, n: g.n - b });
      g.n = a;
    }
  }
};
const hop = (t) => (t == null ? null : (t <= 64 ? 64 : t <= 128 ? 128 : 255) - t); // routers crossed, from the TTL that arrived

// the request in a packet that may hold other messages too. f: the mark it has to have
const asked = (p, f) => {
  const L = [p.app, ...(p.more || [])].filter((a) => a && a.k === 'http');
  const z = f && L.find((a) => a[f]);
  return z ? (z.me ? z : z.q || z) : L.find((a) => a.me) || (L.find((a) => a.q) || {}).q || p.app;
};
/** The questions that every detector asks, and F_, which adds a finding: data only, because the text comes from the catalog. */
function askers(x) {
  const { P, C, names, hev, tcp } = x;
  const D = [];
  const uc = (a) => [...new Set(a)];
  const uconv = (a) => uc(a).filter(Boolean);
  const grp = (a, f) => {
    const m = new Map();
    for (const x of a) {
      const k = f(x);
      (m.get(k) || m.set(k, []).get(k)).push(x);
    }
    return m;
  };
  const byS = (c) => c.b + '|' + c.port;
  const look = lookups(C, tcp, hev, byS);
  const nm = (ip) => (names.has(ip) ? names.get(ip) + ' (' + ip + ')' : ip);
  const sv = (ip, p) => ip + (p ? ':' + p : '') + (svc(p) ? ' (' + svc(p) + ')' : '');
  const F_ = (id, convs, o = {}) => {
    const s = SIG[id];
    const a = uconv(convs);
    const c = a[0] || {};
    const { n, t, on, ws, sev, sub, proof, show, ...x } = o;
    const p = {
      svc: c.b ? sv(c.b, c.port) : '',
      srv: c.b ? nm(c.b) : '',
      ip: c.b,
      port: String(c.port || ''),
      clients: uc(a.map((x) => x.a)),
      cl0: c.a,
      c: a.length,
      name: c.nm || names.get(c.b) || (c.b ? sv(c.b, c.port) : ''),
      n: n ?? a.length,
      ...x,
    };
    D.push({
      sig: id,
      sev: sev || s.sev,
      sub: sub ?? (c.b ? byS(c) : ''),
      n: p.n,
      t: t ?? c.t0 ?? 0,
      on: Math.min(on ?? Infinity, t ?? c.t0 ?? 0),
      ws:
        ws && c.proto === 'UDP' && /\bhttp\b/.test(ws)
          ? 'http3 && ' + wip(c.b)
          : ws ||
            (c.port && c.proto !== 'ICMP'
              ? wip(c.b) + ' && ' + c.proto.toLowerCase() + '.port == ' + c.port
              : c.b
                ? wip(c.b)
                : 'frame'),
      convs: new Set(a.map((c) => c.id)),
      p,
    });
    const d = D[D.length - 1];
    if (proof && KIN.has(id)) Object.assign(d, proofOf(proof));
    if (proof || show) d.show = proofOf(show || proof);
  };
  const each = (a, f, g) => {
    for (const x of grp(a, f).values()) g(x, x[0]);
  };
  const alive = new Set();
  for (const c of tcp) if (c.saT !== undefined || c.nrep > 0) alive.add(c.b);
  for (const c of C) {
    if (c.proto !== 'TCP' && c.pk.some((i) => P.at(i).dir === 1 && P.at(i).src === c.b)) alive.add(c.b);
  }
  const priv = isPriv; // one rule for the whole app
  return { D, uc, grp, byS, look, nm, sv, F_, each, alive, priv };
}

/** Findings about the same conversations or the same server. */
function linkFindings({ D }) {
  // findings about the same conversations or the same server
  const put = (m, k, d) => {
    const l = m.get(k);
    if (l) {
      l.push(d);
    } else {
      m.set(k, [d]);
    }
  };
  const byIp = new Map();
  const byCl = new Map();
  const byConv = new Map();
  const bySig = new Map();
  for (const d of D) {
    put(bySig, d.sig, d);
    const s = SIG[d.sig].step;
    if (s >= 7) continue;
    if (d.p.ip) put(byIp, d.p.ip, d);
    if (s === 6 && d.p.cl0) put(byCl, d.p.cl0, d);
    for (const i of d.convs) put(byConv, i, d);
  }
  for (const d of D) {
    const ip = d.p.ip;
    const sec = SIG[d.sig].step === 6 && d.p.cl0;
    const r = new Set();
    for (const l of [
      ip && byIp.get(ip),
      sec && byCl.get(sec),
      ...[...d.convs].slice(0, 300).map((x) => byConv.get(x)),
    ]) {
      if (l) for (const e of l.slice(0, 9)) r.add(e.id);
    }
    r.delete(d.id);
    d.rel = [...r].sort((a, b) => a - b).slice(0, 8);
  }
  return bySig;
}

function analyze(cap, prog) {
  const known = readKnown(cap.known);
  if (cap.known !== undefined) setHome(known);
  const x = { cap, known, prog, P: cap.pkts, dur: cap.dur };
  const { P, dur } = x;
  const { C, names, macs, dupCap, dataSeg, retxSeg, sealed, jumped, tso, neigh, feat, hostHops, hostMac, icmpErr } =
    Object.assign(x, follow(x));

  const { tcp, quiet, rich, oneway, capLost } = Object.assign(x, firstLook(x));
  Object.assign(x, judgeTcp(x));
  Object.assign(x, judgeTalks(x));

  /* ---- findings: data only; the text comes from the catalog in the current language ---- */
  const { D, uc, byS, each } = Object.assign(x, askers(x));

  Object.assign(x, findScans(x));
  findFallback(x);
  findOpening(x);
  findSlowPath(x);
  findPath(x);
  findVoice(x);
  findSlowServer(x);
  findHttp(x);
  Object.assign(x, findRefusals(x));
  findTls(x);
  Object.assign(x, findDns(x));
  findLan(x);
  findCloud(x);
  findTunnels(x);
  findDhcp(x);
  Object.assign(x, sidesOf(x));
  findOdd(x);
  findSent(x);
  findClear(x);
  findHidden(x);
  findDirectory(x);
  findFiles(x);
  finds(x);

  signs(x);
  explainKnown(D, C, known); // before the signs of each host are added up
  const { risk } = Object.assign(x, findRisk(x));

  const SV = { crit: 0, warn: 1, info: 2 };
  const hot = new Set(
    risk
      .filter((h) => h.lv > 1)
      .flatMap((h) => [...h.s.map((s) => s.d), ...D.filter((d) => d.sig === 'host-risk' && d.sub === h.ip)]),
  );
  D.sort((a, b) => SV[a.sev] - SV[b.sev] || hot.has(b) - hot.has(a) || SIG[a.sig].step - SIG[b.sig].step || b.n - a.n);
  D.forEach((d, i) => (d.id = i));
  for (const h of risk) h.s = h.s.map(({ d, ...s }) => ({ ...s, d: d.id }));
  const bySig = linkFindings({ D });

  /* ---- how sure: starts at what the signature can prove, then the evidence of this capture moves it ---- */
  const lost = howSure({ cap, P, C, oneway, capLost, D, bySig });
  prove(D, C, P);

  /* ---- capture quality ---- */
  const { blind, leap, still, caps } = limitsOf({
    cap,
    P,
    dur,
    dupCap,
    jumped,
    tso,
    tcp,
    quiet,
    rich,
    oneway,
    capLost,
    uc,
  });
  const notes = notesOf({ cap, known, P, C, sealed, still });
  const boxes = C.filter((c) => c.tk);
  const { quality, partOf } = qualityOf({
    cap,
    C,
    D,
    tcp,
    rich,
    caps,
    feat,
    capLost,
    lost,
    still,
    n: P.length,
    opened: boxes.some((c) => c.tk.s === 'open') && {
      n: boxes.filter((c) => c.tk.s === 'open').length,
      m: boxes.length,
    },
  });
  const sigs = SIGS.map((s) => {
    const h = bySig.get(s.id) || [];
    const cp = caps.filter((x) => x.sig === s.id);
    return {
      ...s,
      hits: h.map((d) => d.id),
      caps: cp,
      ...(h.length || cp.length
        ? { state: 'hit' }
        : !feat.has(s.need)
          ? { state: 'na' }
          : blind[s.id]
            ? { state: 'na', why: blind[s.id] }
            : ABSENT.has(s.id) && (oneway || dur < 3)
              ? { state: 'na', why: oneway ? 'k.oneway' : 'k.short' }
              : { state: 'clear' }),
    };
  });
  for (const s of sigs) {
    if (s.state !== 'na') {
      const w = partOf(s);
      if (w.length) s.part = w;
    }
  }

  /* ---- network or application ---- */
  const svcs = servicesOf({ names, tcp, byS, each });
  for (const c of C) {
    for (const l of [c.tx, c.ec]) if (l) for (const x of l) x.c = null;
    if (c.s) c.s[0].recent = c.s[1].recent = null;
  } // the result holds no loops, so it can travel between threads
  if (cap.boss) delete cap.boss.at;
  const stats = { dataSeg, retxSeg, dupCap, oneway, dur, n: P.length, bytes: P.bytes };
  const X = { P, C, D, names, macs, hostMac, neigh, stats, lost: lost ? capLost : 0 };
  const hl = hosts(X);
  const pf = perf(X);
  const rc = rca({ ...X, cap, caps, rich: new Set(rich), point: pf.point });
  const incidents = episodesOf({ ...X, cap, leap, risk, sigs, rca: rc, hosts: hl });
  sightOf({ C, D, rich, hosts: hl });
  const R = {
    cap,
    P,
    C,
    D,
    names,
    notes,
    caps,
    svcs,
    sigs,
    quality,
    feat,
    macs,
    neigh,
    hostHops,
    hostMac,
    onPath: [...new Set(icmpErr.filter((e) => e[0].app.m === 'ttl').map((e) => e[0].src))],
    stats,
    risk,
    incidents,
    hosts: hl,
    perf: pf,
    rca: rc,
    hunt: hunt(X),
  };
  R.priority = priority(R);
  return R;
}

// packet event → class (fail, warn, slow or mute)
const EV = {
  drop: 'fail',
  rst: 'fail',
  icmp: 'fail',
  dnserr: 'fail',
  dhcpnak: 'fail',
  apperr: 'fail',
  alert: 'fail',
  http5: 'fail',
  nxd: 'warn',
  http4: 'warn',
  retx: 'warn',
  synre: 'warn',
  zero: 'warn',
  arpdup: 'warn',
  slow: 'slow',
  dupack: 'mute',
  ooo: 'mute',
  ka: 'mute',
  cdup: 'mute',
};
const whyText = (c) => c.why.map((w) => tr(w[0], w[1])).join(' · ');
const convName = (c) => c.nm || (c.nk ? tr(c.nk[0], c.nk[1]) : '');
function info(p) {
  const a =
    (p.app &&
      (p.app.k === 'h2' || p.app.k === 'quic') &&
      p.more &&
      (p.more.find((x) => x.k === 'http') || (p.app.k === 'quic' && p.more.find((x) => x.k !== 'quic' || x.err)))) ||
    p.app;
  const B = (n) => tr('p.bytes', { n });
  const tc = p.proto === 'TCP';
  const base = tc ? flagStr(p.fl) + (p.pl ? ' · ' + B(p.pl) : '') + (p.win === 0 && !(p.fl & 7) ? ' · win 0' : '') : '';
  if (a) {
    let s = '';
    switch (a.k) {
      case 'http':
        s = a.me ? a.me + ' ' + a.url.slice(0, 110) : 'HTTP ' + a.st + ' ' + (a.txt || '');
        break;
      case 'tls':
        s = a.m === 'ch' ? 'Client Hello ' + (a.sni || '') : a.m === 'sh' ? 'Server Hello' : 'Alert: ' + a.a;
        break;
      case 'dns':
        s =
          tr(a.qr ? 'p.answer' : 'p.query') +
          ' ' +
          a.ty +
          ' ' +
          a.q +
          (a.qr ? ' → ' + (a.rc ? RCODE[a.rc] || a.rc : a.ans.join(', ') || 'ok') : '');
        break;
      case 'dhcp':
        s = 'DHCP ' + a.m;
        break;
      case 'arp':
        s = a.op === 2 ? tr('p.isat', { ip: p.src, mac: a.mac }) : tr('p.whohas', { ip: p.dst });
        break;
      case 'icmp':
        s = a.m === 'echo' ? (a.rep ? 'echo reply' : 'echo request') + ' ' + a.sq : a.txt ? tr(a.txt) : 'ICMP ' + a.ty;
        break;
      case 'smb':
        s =
          'SMB' +
          a.v +
          (a.err
            ? ' ' + a.err
            : a.rp
              ? ' ' + a.rp[0] + ' opnum ' + a.rp[1]
              : a.path
                ? ' ' + a.path
                : a.adm
                  ? ' ' + a.adm
                  : '');
        break;
      case 'rtp':
        s = tr('p.voice');
        break;
      case 'ssh':
        s = a.ban || 'SSH KEXINIT';
        break;
      case 'mine':
        s = 'Stratum';
        break;
      case 'stp':
        s = 'STP' + (a.tc ? ' ' + tr('p.stptc') : '') + (a.root ? ' root ' + a.root : '');
        break;
      case 'fhrp':
        s = a.p + ' ' + a.g + ' prio ' + a.pr;
        break;
      case 'ntp':
        s = 'NTP stratum ' + a.st;
        break;
      case 'neigh':
        s = (a.nm || '') + (a.port ? ' ' + a.port : '');
        break;
      case 'bgp':
        s = 'BGP ' + (['', 'OPEN', 'UPDATE', 'NOTIFICATION ' + a.code + '/' + a.sub, 'KEEPALIVE'][a.ty] || a.ty);
        break;
      case 'sip':
        s = 'SIP ' + (a.st || '') + ' ' + (a.err || '');
        break;
      case 'radius':
        s = 'RADIUS' + (a.rej ? ' Access-Reject' : '');
        break;
      case 'ospf':
        s =
          'OSPF ' +
          (['', 'Hello', 'DB Description', 'LS Request', 'LS Update', 'LS Ack'][a.ty] || '') +
          ', area ' +
          a.area;
        break;
      case 'isis':
        s =
          'IS-IS ' +
          ({
            15: 'L1 Hello',
            16: 'L2 Hello',
            17: 'P2P Hello',
            18: 'L1 LSP',
            20: 'L2 LSP',
            24: 'L1 CSNP',
            25: 'L2 CSNP',
            26: 'L1 PSNP',
            27: 'L2 PSNP',
          }[a.ty] || '') +
          (a.sys ? ' ' + a.sys : '');
        break;
      case 'eigrp':
        s =
          'EIGRP ' +
          ({ 1: 'Update', 3: 'Query', 4: 'Reply', 5: 'Hello', 10: 'SIA-Query', 11: 'SIA-Reply' }[a.op] || a.op) +
          ', AS ' +
          a.as;
        break;
      case 'igmp':
        s = 'IGMP ' + (a.q ? 'query' : a.ty === 0x17 || a.leave ? 'leave' : 'report') + (a.g ? ' ' + a.g : '');
        break;
      case 'lacp':
        s = 'LACP ' + a.a.sys + ' port ' + a.a.port;
        break;
      case 'eapol':
        s =
          '802.1X ' +
          ({
            start: 'start',
            logoff: 'logoff',
            req: 'request',
            rsp: 'response',
            ok: 'success',
            fail: 'failure',
            key: 'key',
          }[a.m] || '');
        break;
      case 'pn':
        s = 'PROFINET' + (a.name ? ' ' + a.name : '');
        break;
      case 'ha':
        s = a.by + ' HA';
        break;
      case 'syslog':
        s = 'SYSLOG' + (a.txt ? ' ' + a.txt : a.fw ? ' ' + a.fw[0] + ' deny' : '');
        break;
      case 'dce':
        s = 'DCE/RPC' + (a.rp ? ' ' + a.rp[0] + ' opnum ' + a.rp[1] : '');
        break;
      case 'rst':
        s = a.err;
        break;
      case 'bfd':
        s = 'BFD ' + ['AdminDown', 'Down', 'Init', 'Up'][a.st];
        break;
      case 'ldap':
        s = 'LDAP' + (a.simple ? ' bind' : a.code !== undefined ? ' result ' + a.code + ' ' + (a.err || '') : '');
        break;
      case 'krb':
        s = 'Kerberos' + (a.err ? ' ' + a.err : '');
        break;
      default:
        s =
          (a.k === 'db' ? svc(p.sp) || svc(p.dp) : a.k).toUpperCase() +
          (a.err ? ' ' + a.err : a.code ? ' ' + a.code : '');
    }
    return tc ? base + ' · ' + s : s;
  }
  if (tc) return base;
  return (
    (p.frag ? tr('p.frag') : p.proto === 'UDP' ? 'UDP' : p.pn ? tr('p.proto', { n: p.pn }) : tr('p.l2')) +
    (p.pl ? ' · ' + B(p.pl) : '')
  );
}
// text of a finding in the current language; h=true returns HTML with highlighted values
const sure = ([k, p]) => tr(k, p && p.sig ? { x: I18N.sig(p.sig).n } : p);
const txt = (d, h) => {
  const s = I18N.sig(d.sig);
  const p = { ...d.p };
  if (p.dt && /^tls-(exp|soon)$/.test(d.sig)) p.date = I18N.date(p.dt);
  if (d.sig === 'host-risk') p.sigs = p.sigs.map((k) => I18N.sig(k).n).join('; ');
  const f = (t, q) => I18N.fmt(t, p, q);
  return {
    t: f(s.t),
    w: f(s.w, h).trim(),
    c: s.c.map((x) => f(x, h)),
    x: s.x.map((x) => f(x)),
    n: s.n,
    up: (d.up || []).map(sure),
    dn: (d.dn || []).map(sure),
  };
};
