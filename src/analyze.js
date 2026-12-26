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
function analyze(cap, prog) {
  const known = readKnown(cap.known);
  if (cap.known !== undefined) setHome(known);
  const P = cap.pkts;
  const C = [];
  const cur = new Map();
  const names = new Map();
  const macs = new Map();
  const dur = cap.dur;
  const mk = (proto, a, b, cp, port, p) => {
    const c = {
      id: C.length,
      proto,
      a,
      b,
      cp,
      port,
      pk: [],
      bytes: 0,
      by: [0, 0],
      t0: p.t,
      t1: p.t,
      st: 'ok',
      why: [],
      nm: '',
    };
    if (p.vni !== undefined) {
      c.vni = p.vni;
      c.vt = [p.ts, p.td];
    }
    if (p.vlan) c.vlan = p.vlan;
    C.push(c);
    return c;
  };
  const key = (x, a, ap, b, bp) => {
    const l = a + '|' + ap;
    const r = b + '|' + bp;
    return x + (l < r ? l + '>' + r : r + '>' + l);
  };
  const side = () => ({
    next: null,
    maxT: 0,
    lastAck: null,
    lastWin: -1,
    dup: 0,
    data: 0,
    retx: 0,
    bytes: 0,
    hole: 0,
    reB: 0,
    zero: 0,
    fin: 0,
    recent: [],
    gap: 0,
    w: 0,
    wn: 0,
    wf: 0,
    wx: 0,
    sT: undefined,
    rw: 0,
    sc: -2,
    edge: -1,
    was: -1,
    sh: 0,
    shB: 0,
    shI: 0,
  });
  let dupCap = 0;
  let dataSeg = 0;
  let retxSeg = 0;
  const sealed = cap.boss && cap.boss.at; // Boss Mode: how each TLS session ended
  // the other side confirmed what the file does not have: the network delivered it, and the capture lost it. It is counted in packets of the size that side sends, and no fewer than the stretches missing
  let capLost = 0;
  let biggest = 0;
  const missed = (S, g) => {
    if (S.back === undefined || lt32(S.back, (g.s + g.n) >>> 0)) return;
    S.holes = (S.holes || 0) + 1;
    if (g.n < 2 ** 30) S.lost = (S.lost || 0) + Math.min(1.5e8, g.n);
  };
  const away = (S, s, n) => {
    const L = (S.away = S.away || []);
    L.push({ s, n });
    if (L.length > 200) missed(S, L.shift());
  };
  const questions = new Map(); // of DNS, by conversation and number: one port may ask thousands of them
  const jumped = [];
  const tso = { n: 0, max: 0, mss: 0 };
  const app = [];
  const hev = [];
  const ras = new Set();
  const ospf = new Map();
  const bfd = [];
  const ssh = [];
  const mine = [];
  const tree = [];
  const ntlm = [];
  const simple = [];
  const certs = [];
  const stp = [];
  const fhrp = new Map();
  const ntp = [];
  const redir = [];
  const bcast = new Map();
  const neigh = new Map();
  const dhcpEv = [];
  const rloops = new Map();
  const l2loops = new Map();
  const odd = [];
  const feat = new Set(['any']);
  const hostHops = new Map();
  const hostMac = new Map();
  const note = (o, k, i) => {
    if ((o[k] = o[k] || []).length < 100) {
      o[k].push(i);
    }
  }; // the packets that a count was made of, up to a hundred
  const near = [];
  const sumBy = new Map();
  let ce = 0;
  let bad = 0;
  let frags = 0;
  let winT = -9;
  let win = new Map();
  let was = win;
  let llm = 0;
  const snmp = [];
  const accts = new Map();
  const kthr = [];
  const otw = [];
  const sniw = [];
  const roast = [];
  const noPre = [];
  const ntl = [];
  const rpc = new Map();
  const nds = new Map();
  const fwd = new Map();
  const f6 = new Map();
  const ike = new Map();
  const esp = new Map();
  const routes = new Map();
  const copies = [];
  let tfr = 0;
  let tfI = -1;
  const B = { loops: [], origin: new Map() };
  for (const k in KEEP) B[k] = [];
  const landed = new Map();
  const dnsTx = [];
  const echo = new Map();
  const arpReq = new Map();
  const dhcp = new Map();
  const icmpErr = [];
  const alerts = [];

  // who signed in from where. Accounts of computers end with $
  const acct = (u, c, i) => {
    if (!u || u.endsWith('$') || u === '?') return;
    const k = c.a + '|' + u.toLowerCase();
    let v = accts.get(k);
    if (!v) {
      if (accts.size >= 1e5) return;
      accts.set(k, (v = { u, a: c.a, n: 0, t: c.t0, c: [], i: [] }));
    }
    if (v.c[v.c.length - 1] !== c) {
      v.n++;
      if (v.c.length < 500) {
        v.c.push(c);
        v.i.push(i);
      }
    }
  };
  // protocols of proto.js: what each message changes in what is known about the conversation
  const know = (a, c, i, d, p) => {
    switch (a.k) {
      case 'quic': {
        const q = (c.q = c.q || { ini: 0, sh: 0, retry: 0 });
        if (a.sh) q.sh++;
        else if (a.vn) {
          q.vn = a.vn;
          q.vi = i;
        } else if (a.ty === 'Retry') {
          if (++q.retry === 2) q.ri = i;
        } else if (a.ty === 'Initial' && !d) q.ini++;
        if (a.v) c.qv = a.v;
        break;
      }
      case 'kafka':
        if (a.thr) kthr.push([a, c, i]);
        break;
      case 'nfs':
        if (a.call) {
          const k = c.id + '/' + a.x;
          const o = rpc.get(k);
          if (o) o.n++;
          else rpc.set(k, { t: p.t, i, n: 1, c });
        } else rpc.delete(c.id + '/' + a.x);
        break;
      case 'krb':
        if (a.cn && a.m !== 'err' && a.m !== 'asp') acct(a.cn, c, i);
        if (a.m === 'asq') c.asq = a;
        else if (a.m === 'asp') {
          if (c.asq && c.asq.cn && !c.asq.pa) noPre.push([a, c, i]);
        } else if (a.m === 'tgp' && a.et === 23 && a.sn && !/^krbtgt|\$$/i.test(a.sn)) roast.push([a, c, i]);
        break;
      case 'smb':
        if (a.user !== undefined) {
          c.nu = a.user;
          acct(a.user, c, i);
          if (a.v1) ntl.push([a, c, i]);
        }
        if (a.cl === 'logon') c.nf = (c.nf || new Set()).add(c.nu || '');
        break;
      case 'snmp':
        c.snmp = a.v;
        if (a.cl) snmp.push([a, c, i]);
        break;
      case 'bgp':
        if (a.ty === 1) {
          (c.bo = c.bo || [0, 0])[d]++;
          if (a.as) (c.as = c.as || [])[d] = a.as;
        } else if (a.ty === 2) {
          if (a.path && a.up) {
            const me = c.as && c.as[1 - d];
            if (me && a.path.includes(me) && c.as[d] !== me) B.loops.push([a, c, i, me]);
            const o = a.path[a.path.length - 1];
            for (const x of a.up) {
              const m = B.origin.get(x) || (B.origin.size < 2e5 ? B.origin.set(x, new Map()).get(x) : null);
              if (m) {
                for (const v of m.values()) if (v.from === p.src) v.on = 0;
                m.set(o, { on: 1, from: p.src, e: [a, c, i] });
              }
            }
          }
          if (a.wd) {
            for (const x of a.wd) {
              const m = B.origin.get(x);
              if (m) for (const v of m.values()) if (v.from === p.src) v.on = 0;
            }
          }
        }
        if (a.ty === 2) {
          for (const [l, w] of [
            [a.wd, 1],
            [a.up, 0],
          ]) {
            if (l) {
              for (const x of l) {
                const r = routes.get(x) || { wd: 0, up: 0, c, i, t: p.t };
                if (w) {
                  if (!r.wd) {
                    r.t = p.t;
                    r.i = i;
                    r.c = c;
                  }
                  r.wd++;
                } else r.up++;
                r.last = w;
                if (routes.size < 2e5) routes.set(x, r);
              }
            }
          }
        }
        break;
      case 'ike': {
        const k = c.a < c.b ? c.a + '|' + c.b : c.b + '|' + c.a;
        const r = ike.get(k) || { c: [], init: new Map(), auth: 0, authR: 0, quick: 0, i };
        if (!r.c.includes(c)) r.c.push(c);
        const s = r.init.get(a.spi) || { r: 0, t: p.t };
        if (a.x === 34 || a.x === 2 || a.x === 4) {
          if (a.rsp && (a.v === 2 || d)) s.r = 1;
        }
        r.init.set(a.spi, s);
        if (a.x === 35) {
          if (a.rsp) {
            r.authR++;
          } else {
            r.auth++;
          }
        }
        if (a.x === 32 || a.x === 36) r.quick++;
        ike.set(k, r);
        break;
      }
      case 'esp': {
        const k = c.a < c.b ? c.a + '|' + c.b : c.b + '|' + c.a;
        const r = esp.get(k) || { n: {}, c: [] };
        r.n[p.src] = (r.n[p.src] || 0) + 1;
        if (!r.c.includes(c)) r.c.push(c);
        esp.set(k, r);
        break;
      }
    }
    if (a.wr && c.a !== c.b) otw.push([a, c, i]);
    if (OT.has(a.k) && !a.g) {
      feat.add('ot');
      c.ot = a.k;
    }
  };
  // what TLS and HTTP say, over TCP or inside QUIC
  const said = (ap, c, i, d, p) => {
    if (ap.k === 'tls') {
      if (ap.m === 'ch') {
        c.ch = 1;
        c.chI = i;
        c.ja3 = ap.ja3;
        c.ja4 = ap.ja4;
        c.al = ap.al;
        if (ap.sni) {
          c.nm = c.sni = ap.sni;
          if (!names.has(c.b)) names.set(c.b, ap.sni);
        }
      } else if (ap.m === 'sh') {
        c.sh = 1;
        c.tlsv = ap.ver;
        c.cs = ap.cs;
        c.al1 = ap.al;
      } else if (ap.a === 'unrecognized_name' && ap.lvl === 1) sniw.push([c, i]);
      else if (ap.lvl === 2) {
        alerts.push([c, i, ap]);
        p.ev = p.ev || 'alert';
      }
    } else if (ap.me) {
      c.req = ap;
      c.url = c.url || ap.me + ' ' + ap.url;
      if (ap.host) {
        if (!/^[\d.]+$|^\[/.test(ap.host) || ap.host === c.b) c.nm = c.nm || ap.host;
        if (!names.has(c.b) && !/^[\d.]+$/.test(ap.host) && ap.me !== 'CONNECT') names.set(c.b, ap.host);
      }
      if (ap.basic && !ap.dec) c.basic = i;
      if (ap.tk && !ap.dec && !ap.h3) {
        if ((c.tok = c.tok || []).length < 1000) {
          c.tok.push([ap.tk, i]);
        }
      }
      if (ap.form && !ap.dec) (c.form = c.form || []).push(i);
      if (ap.atk) (c.atk = c.atk || []).push(i);
      if (ap.ntlm && !ap.dec) ntlm.push([c, i]);
      if (!d && TLSP.has(c.port) && ap.me !== 'CONNECT' && !ap.dec) c.mix = 1;
      c.httpq = (c.httpq || 0) + 1;
      if (!ap.h3 && PROG.test(ap.url)) c.exeq = i;
    } else {
      if (c.ch && !ap.dec) c.mix = 1;
      const q = ap.q || c.req || {};
      if (ap.to !== undefined && d) c.due = { to: ap.to, cl: ap.cl, url: q.url ? q.me + ' ' + q.url : '', i };
      hev.push(Object.assign([c, i, ap.st, q], { rq: c.reqI }));
      if (ap.exe || (c.exeq !== undefined && ap.st === 200 && !notProgram(ap.hd || '', q.url || ''))) {
        (c.exe = c.exe || []).push(c.exeq ?? i);
      }
      c.exeq = undefined;
      if (ap.st >= 300 && ap.st < 400 && ap.st !== 304) {
        c.rd = (c.rd || 0) + 1;
        c.rdT = p.t;
      } else if (ap.st < 300) {
        c.rd2 = 1;
        if (ap.st >= 200) landed.set(c.a + '|' + c.b, p.t);
      }
      if (ap.st >= 500) p.ev = p.ev || 'http5';
      else if (ap.st >= 400 && ap.st !== 404) p.ev = p.ev || 'http4';
    }
  };
  for (let i = 0; i < P.length; i++) {
    const p = P.at(i);
    p.ev = '';
    let c;
    if (prog && i % 50000 === 0) prog(i / P.length);
    if (p.ttl != null) {
      feat.add('ip');
      if (p.ce) ce++;
      if (p.bad) {
        bad++;
        sumBy.set(p.src, (sumBy.get(p.src) || 0) + 1);
      }
      if (p.frag || (p.tf && p.vni === undefined)) frags++;
    }
    if (p.vni !== undefined) {
      feat.add('tun');
      if (p.tf) {
        tfr++;
        if (tfI < 0) tfI = i;
      }
    }
    if (p.f6) {
      const [id, off, mf, l] = p.f6;
      const k = p.src + '|' + p.dst + '|' + id;
      const x = f6.get(k) || { got: 0, end: -1, t: p.t, i };
      x.got += l;
      if (!mf) x.end = off + l;
      if (f6.size < 1e5) f6.set(k, x);
    }
    if (p.sm) feat.add('l2');
    // copies of the same packet: routing loop (TTL going down) or layer 2 loop (identical broadcast)
    if (p.t - winT > 1) {
      winT = p.t;
      was = win;
      win = new Map();
    }
    const bc =
      (p.dm && (p.dm === 'ff:ff:ff:ff:ff:ff' || parseInt(p.dm.slice(0, 2), 16) & 1)) || (p.dst && isMulti(p.dst));
    if (bc) {
      const s = Math.floor(p.t);
      bcast.set(s, (bcast.get(s) || 0) + 1);
    }
    if (p.id || (bc && !p.l2)) {
      const k =
        p.src +
        '|' +
        p.dst +
        '|' +
        (p.id || 0) +
        '|' +
        (p.seq || 0) +
        '|' +
        (p.sp || 0) +
        '|' +
        p.len +
        '|' +
        ((p.app && p.app.sq) || 0);
      let o = win.get(k);
      if (!o) {
        o = was.get(k);
        if (o && p.t - o.t > 0.1) o = undefined;
      }
      if (!o) win.set(k, { n: 1, ttl: p.ttl, t: p.t, same: 1, i });
      else {
        if (p.sm && !bc && o.ttl != null && o.ttl - p.ttl <= 1 && o.ttl >= p.ttl) {
          const q = P.at(o.i);
          if (q.dm === p.sm && q.sm !== p.sm) {
            const f = fwd.get(p.dst) || { n: 0, same: 0, to: new Set(), via: p.sm, i };
            f.n++;
            f.to.add(p.dm);
            if (o.ttl === p.ttl) f.same++;
            if (fwd.size < 1e4) fwd.set(p.dst, f);
            p.ev = 'cdup';
          }
        }
        if (p.ttl != null && p.ttl < o.ttl) {
          o.n++;
          o.ttl = p.ttl;
          if (o.n >= 3) rloops.set(k, { n: o.n, p, i: o.i });
        } else if (p.ttl === o.ttl) {
          o.same++;
          if (bc && o.same >= 5 && p.t - o.t < 0.5) l2loops.set(k, { n: o.same, p, i: o.i });
        }
      }
    }
    const a0 = p.app;
    if (a0) {
      if (a0.k === 'stp') {
        feat.add('stp');
        stp.push([a0, i]);
      } else if (a0.k === 'fhrp') {
        feat.add('fhrp');
        if (a0.act) {
          const k = a0.p + ' ' + a0.g;
          const m = fhrp.get(k) || { s: [], i: [] };
          if (m.s[m.s.length - 1] !== p.src) {
            m.s.push(p.src);
            m.i.push(i);
          }
          fhrp.set(k, m);
        }
      } else if (a0.k === 'ntp') {
        feat.add('ntp');
        if (a0.mode === 4) ntp.push([a0, p, i]);
      } else if (a0.k === 'neigh') {
        neigh.set(p.sm, a0);
      } else if (a0.k === 'dhcp') dhcpEv.push([a0, p, i]);
      else if (a0.k === 'ospf' && a0.ty === 1 && a0.hello !== undefined) {
        feat.add('ospf');
        ospf.set(p.src, [a0, i, p.vlan || 0]);
      } else if (a0.m === 'ra') {
        feat.add('ra');
        ras.add(p.src);
      } else if (a0.tg) {
        feat.add('nd');
        const x =
          nds.get(a0.tg) ||
          nds.set(a0.tg, { n: 0, na: 0, i: [], t: p.t, macs: new Map(), dad: null, from: new Set() }).get(a0.tg);
        if (a0.m === 'na') {
          x.na++;
          const m = a0.mac || p.sm;
          if (m && !x.macs.has(m)) x.macs.set(m, i);
          if (x.dad && p.t - x.dad.t < 2 && m !== x.dad.m) x.dup = i;
        } else if (p.src === '::') x.dad = { t: p.t, m: p.sm };
        else {
          x.n++;
          x.i.push(i);
          x.from.add(p.src);
        }
      }
    }
    if (p.v6) feat.add('v6');
    if (p.proto === 'TCP') {
      const k = key('T', p.src, p.sp, p.dst, p.dp);
      c = cur.get(k);
      const syn = p.fl & F.SYN && !(p.fl & F.ACK);
      if (
        !c ||
        (syn && c.synSeq !== undefined && c.synSeq !== p.seq && (c.closed || (c.nrep === 0 && p.t - c.t1 > 1) || c.rst))
      ) {
        let cl = true;
        if (!syn) {
          if (p.fl & F.SYN) cl = false;
          else {
            const ks = !!PORTS[p.sp];
            const kd = !!PORTS[p.dp];
            cl = ks !== kd ? kd : p.dp <= p.sp;
          }
        }
        c = cl ? mk('TCP', p.src, p.dst, p.sp, p.dp, p) : mk('TCP', p.dst, p.src, p.dp, p.sp, p);
        c.s = [side(), side()];
        c.opt = [null, null];
        c.ttl = [null, null];
        c.nrep = 0;
        c.rtt = null;
        c.think = [];
        cur.set(k, c);
      }
      const d = p.src === c.a && p.sp === c.cp ? 0 : 1;
      p.dir = d;
      const S = c.s[d];
      const O = c.s[1 - d];
      // Capture duplicate (SPAN, "-i any"): same IP ID, seq, ack and size within 5 ms. IPv6 and some systems have no IP ID. Without it, a segment
      // that comes back this soon, and that the other side did not ask for, is a copy too. Repeated ACKs may be real, so one packet accounts for one copy
      const sig = (p.id || '-' + p.win) + '/' + p.seq + '/' + p.ack + '/' + p.pl + '/' + p.fl;
      const k0 = S.recent.findIndex((r) => r[0] === sig && p.t - r[1] < 0.005);
      const was = k0 >= 0 && (p.id ? 1 : p.pl > 0 || p.fl & 3 ? O.dup < 2 || p.seq !== O.lastAck : c.twin > 0);
      if (was) {
        c.twin = (c.twin || 0) + 1;
        if (!p.id && !p.pl && !(p.fl & 3)) S.recent.splice(k0, 1);
        if (p.ev !== 'cdup') dupCap++;
        p.ev = 'cdup';
        c.pk.push(i);
        p.c = c.id;
        continue;
      }
      S.recent.push([sig, p.t]);
      if (S.recent.length > 12) S.recent.shift();
      feat.add('tcp');
      if (p.pl > 0) feat.add('tcpdata');
      const quiet = c.pk.length ? p.t - c.t1 : 0;
      if (quiet > 60 && c.pk.length) {
        c.gapAt = p.t;
        c.gapLen = quiet;
        c.gapRep = 0;
        c.gapRe = 0;
      }
      if (c.gapAt !== undefined) {
        if (p.fl & F.RST && c.gapD !== undefined && d !== c.gapD && c.gapDt) c.gapRst = 1;
        if (p.pl > 0 && (c.gapD === undefined || d === c.gapD) && p.pl > 1) c.gapDt = 1;
        if (d !== (c.gapD ?? (c.gapD = d)) && !(p.fl & F.RST)) c.gapRep++;
        else if (p.pl > 0) c.gapRe++;
      }
      if (p.ttl != null) {
        if (c.ttl[d] === null) c.ttl[d] = p.ttl;
        else if (!(p.fl & F.RST) && hop(p.ttl) !== hop(c.ttl[d]) && !c.ttlCh) {
          c.ttlCh = [c.ttl[d], p.ttl, i, d];
        }
      }
      if (p.fl === 0 || (p.fl & 3) === 3 || ((p.fl & 41) === 41 && !(p.fl & F.ACK))) odd.push([c, i]);
      if (d) c.nrep++;
      if (p.fl & F.SYN) {
        c.opt[d] = { mss: p.mss, ws: p.ws, sack: p.sack, known: p.hopt };
        if (d) {
          c.sas = (c.sas || 0) + 1;
          c.saL = p.t;
        }
      }
      if (p.cert) {
        c.cert = p.cert;
        certs.push([c, i]);
        feat.add('cert');
      }
      const seg = p.pl + (p.fl & F.SYN ? 1 : 0) + (p.fl & F.FIN ? 1 : 0);
      const end = (p.seq + seg) >>> 0;
      if (syn) {
        if (c.synT === undefined) {
          c.synT = p.t;
          c.synSeq = p.seq;
          c.syns = 1;
        } else {
          c.syns++;
          if (c.saT === undefined) p.ev = 'synre';
        }
        c.lastSyn = p.t;
      } else if (p.fl & F.SYN && d) {
        if (c.saT === undefined) {
          c.saT = p.t;
          if (c.synT !== undefined) c.rttS = p.t - c.lastSyn;
        }
      } else if (!d && c.saT !== undefined && c.rttC === undefined && p.fl & F.ACK && !(p.fl & F.RST)) {
        c.rttC = p.t - c.saL;
      }
      if (!d && !syn && p.fl & F.ACK) c.cliAck = 1;
      if (
        d &&
        c.synSeq !== undefined &&
        c.saT === undefined &&
        (p.fl & 23) === F.ACK &&
        !p.pl &&
        p.ack !== (c.synSeq + 1) >>> 0 &&
        !c.cliAck
      ) {
        c.chal = 1;
      }
      // how full the window of the other side is at each data packet: what was sent and not confirmed, against what it accepts. Far above it, the confirmations are missing from the capture
      if (
        O.w > 0 &&
        O.lastAck !== null &&
        p.pl > 0 &&
        !p.noseq &&
        c.opt[0] &&
        c.opt[1] &&
        c.opt[0].known &&
        c.opt[1].known
      ) {
        const f = (p.seq + p.pl - O.lastAck) >>> 0;
        const w =
          O.w * (c.opt[0].ws !== undefined && c.opt[1].ws !== undefined ? 1 << Math.min(14, c.opt[1 - d].ws) : 1);
        if (f < 0x40000000) {
          if (f > w * 1.25) S.wx++;
          else {
            S.wn++;
            if (f >= w * 0.9) S.wf++;
          }
        }
      }
      if (!(p.fl & (F.SYN | F.RST))) S.w = p.win;
      // what this side accepts ends at the confirmation plus the window. That end may stop, and must not come back. One that comes back and stays there for the next one too is counted
      if (
        p.fl & F.ACK &&
        p.win &&
        !(p.fl & (F.SYN | F.RST)) &&
        c.opt[0] &&
        c.opt[1] &&
        (S.lastAck === null || !lt32(p.ack, S.lastAck))
      ) {
        if (S.sc === -2) {
          S.sc =
            c.opt[0].known && c.opt[1].known
              ? c.opt[0].ws !== undefined && c.opt[1].ws !== undefined
                ? Math.min(14, c.opt[d].ws)
                : 0
              : -1;
        }
        if (S.sc >= 0) {
          const e = (p.ack + p.win * 2 ** S.sc) >>> 0;
          const slack = Math.max(c.opt[d].mss || 1460, 2 << S.sc);
          if (S.edge >= 0 && ((S.edge - e) | 0) > slack) {
            if (S.was >= 0) {
              S.sh++;
              S.shB = Math.max(S.shB, (S.edge - e) | 0);
              note(S, 'shI', i);
              S.edge = e;
              S.was = -1;
            } else S.was = e;
          } else {
            S.edge = e;
            S.was = -1;
          }
        }
      }
      if (p.pl > 0 && !(p.fl & F.SYN) && !p.noseq) {
        dataSeg++;
        S.data++;
        if (p.pl > (S.big || 0)) S.big = p.pl;
        if (p.pl > biggest) biggest = p.pl;
        if (S.t0 === undefined) S.t0 = p.t;
        const old = S.next !== null && lt32(p.seq, S.next) ? Math.min(p.pl, (S.next - p.seq) >>> 0) : 0; // bytes that are at or before what was already seen
        if (S.next !== null && lt32(p.seq, S.next)) {
          if (S.away && S.away.length) filled(S.away, p.seq, p.pl);
          if (p.pl === 1 && p.seq === (S.next - 1) >>> 0) p.ev = 'ka';
          else if (
            S.gap &&
            !(O.dup >= 2 && p.seq === O.lastAck && p.t - O.lastAckT < 0.02) &&
            p.t - S.maxT < (c.rttS !== undefined ? c.rttS + (c.rttC || 0) : 0.003)
          ) {
            p.ev = 'ooo';
            c.ooo = (c.ooo || 0) + 1;
          } else {
            p.ev = 'retx';
            S.retx++;
            {
              const w = p.t - (S.sT ?? p.t);
              const again = S.rn && S.rsq === p.seq && S.rw;
              if (
                O.dup < 2 &&
                w >= Math.max(0.2, ((c.rttS || 0) + (c.rttC || 0)) * 1.5) &&
                w <= (again ? S.rw * 3 : 10)
              ) {
                c.rto = (c.rto || 0) + 1;
                c.rtw = (c.rtw || 0) + w;
                if (again && w > S.rw * 1.6) c.rtb = (c.rtb || 0) + 1;
                S.rw = w;
                if (c.reqT !== undefined) c.wRe = (c.wRe || 0) + w;
              }
            }
            retxSeg++;
            c.retx = (c.retx || 0) + 1;
            if (O.dup >= 2) p.fast = 1;
            if (p.pl >= 1200) c.bigRe = (c.bigRe || 0) + 1;
          }
        } else if (S.next !== null && p.seq !== S.next) {
          S.gap = 1;
          S.hole += (p.seq - S.next) >>> 0;
          away(S, S.next, (p.seq - S.next) >>> 0);
          c.gap = (c.gap || 0) + 1;
          if (quiet >= 5) jumped.push([p.t, c.id]);
        }
        // the volume counts each byte once. A segment sent again adds only what the capture had not seen yet
        const fill = p.ev === 'ka' ? 0 : Math.min(S.hole, old);
        S.hole -= fill;
        S.bytes += p.pl - old + fill;
        if (p.ev === 'retx') S.reB += old - fill;
        S.sT = p.t;
        if (p.pl > 1000 && !p.ev && !p.frag && c.opt[1 - d] && c.opt[1 - d].mss && p.pl > 2 * c.opt[1 - d].mss) {
          tso.n++;
          if (p.pl > tso.max) {
            tso.max = p.pl;
            tso.mss = c.opt[1 - d].mss;
          }
        }
      }
      if (seg && !p.noseq && (S.next === null || lt32(S.next, end))) {
        S.next = end;
        S.maxT = p.t;
      }
      if (p.fl & F.ACK && !(p.fl & F.RST) && O.next !== null && lt32(O.next, p.ack)) {
        away(O, O.next, (p.ack - O.next) >>> 0);
        if (quiet >= 5) jumped.push([p.t, c.id]);
        O.next = p.ack;
        O.gap = 0;
      }
      if (p.fl & F.ACK && !(p.fl & F.RST) && (O.back === undefined || lt32(O.back, p.ack))) O.back = p.ack;
      if (p.pl > 0 && p.ev === 'retx') {
        if (S.rsq === p.seq) S.rn++;
        else {
          S.rsq = p.seq;
          S.rn = 1;
          S.rpl = p.pl;
          S.ri = i;
        }
        if (O.lastAck !== null && !lt32(O.lastAck, (p.seq + p.pl) >>> 0)) {
          c.spur = (c.spur || 0) + 1;
          note(c, 'spI', i);
        }
      }
      if (p.fl & F.ACK && O.rn && !lt32(p.ack, (O.rsq + O.rpl) >>> 0)) {
        O.rn = 0;
      }
      if (p.ev === 'ka') {
        c.ka = (c.ka || 0) + 1;
        c.kaD = d;
        c.kaMax = Math.max(c.kaMax || 0, c.ka);
        c.kaI = i;
      } else if (c.kaD !== undefined && d !== c.kaD) c.ka = 0;
      // Delayed ACK: data → pure ACK 40/200 ms later → next data right away
      if (p.pl > 0) {
        if (S.dkT !== undefined && p.t - S.dkT < 0.005) {
          c.dack = (c.dack || 0) + 1;
          note(c, 'dkI', S.dkI);
        }
        S.dkT = undefined;
        S.ldT = p.t;
      } else if (p.fl & F.ACK && !(p.fl & 7) && O.ldT !== undefined) {
        const w = p.t - O.ldT;
        if ((w > 0.18 && w < 0.22) || (w > 0.038 && w < 0.045)) {
          O.dkT = p.t;
          O.dkI = i;
        }
        O.ldT = undefined;
      }
      // Duplicate ACK
      if (p.fl & F.ACK) {
        if (
          p.pl === 0 &&
          !(p.fl & 7) &&
          S.lastAck === p.ack &&
          S.lastWin === p.win &&
          O.next !== null &&
          lt32(p.ack, O.next)
        ) {
          S.dup++;
          if (!p.ev) p.ev = 'dupack';
          c.dupack = (c.dupack || 0) + 1;
        } else if (S.lastAck !== p.ack) S.dup = 0;
        S.lastAck = p.ack;
        S.lastAckT = p.t;
      }
      if (p.win === 0 && !(p.fl & 7)) {
        S.zero++;
        if (S.lastWin !== 0) {
          c.zw = (c.zw || 0) + 1;
          c.zwBy = d;
          c.zwT = p.t;
        }
        p.ev = 'zero';
      } else if (S.lastWin === 0 && p.win > 0 && c.zwT !== undefined) {
        c.zwDur = (c.zwDur || 0) + p.t - c.zwT;
        if (c.reqT !== undefined) c.wZw = (c.wZw || 0) + p.t - Math.max(c.zwT, c.reqT);
      }
      S.lastWin = p.win;
      if (p.win > (S.mw || 0) && !(p.fl & F.SYN)) S.mw = p.win;
      // Response time: last client data → first server data
      if (p.pl > 0 && p.ev !== 'ka') {
        if (!d) {
          if (p.ev !== 'retx' && !p.al) {
            c.reqT = p.t;
            c.reqI = i;
            c.wRe = c.wZw = 0;
          }
        } else if (c.reqT !== undefined) {
          const th = p.t - c.reqT;
          c.think.push(th);
          p.th = th;
          if (th > 1 && !p.ev) p.ev = 'slow';
          if (th > (c.maxTh || 0)) {
            c.maxTh = th;
            c.maxThI = i;
            c.inTh = { rto: c.wRe, zw: c.wZw };
          }
          c.reqT = undefined;
        }
      }
      if (p.fl & (F.FIN | F.RST) && c.end === undefined) {
        c.end = d;
        c.endT = p.t;
      }
      if (p.fl & F.RST) {
        if (!c.rst) {
          c.rst = 1;
          c.rstBy = d;
          c.rstI = i;
          if (c.reqT !== undefined) c.pend = p.t - c.reqT;
          c.rstEarly = c.saT === undefined && c.synT !== undefined;
          c.finBefore = c.s[0].fin || c.s[1].fin;
        }
        c.closed = 1;
      }
      if (p.fl & F.FIN) {
        S.fin = 1;
        if (!d && c.reqT !== undefined && c.pend === undefined) c.pend = p.t - c.reqT;
        if (O.fin) c.closed = 1;
      }
      if (p.app) {
        for (let m = -1; m < (p.more ? p.more.length : 0); m++) {
          const ap = m < 0 ? p.app : p.more[m];
          if (ap.enc === 1 && ap.k === 'smb') {
            c.hid = 1;
            continue;
          } // SMB 3 that nobody else can read: there is no SMB to evaluate in it
          feat.add(ap.k);
          if (KNOW.has(ap.k)) know(ap, c, i, d, p);
          if (ap.k === 'tls' || ap.k === 'http') said(ap, c, i, d, p);
          else if (ap.k === 'dns') {
            if (ap.qr) for (const ip of ap.ans) if (ap.q && !names.has(ip)) names.set(ip, ap.q);
          } else if (ap.k === 'ssh') {
            if (c.port !== 22 && d && ap.ban) ssh.push([c, i]);
          } else if (ap.k === 'mine') mine.push([c, i]);
          else if (ap.k === 'smb') {
            if (ap.v === 1 || ap.err) {
              app.push([ap, c, i]);
              if (ap.err) p.ev = p.ev || 'apperr';
            }
            if (ap.adm) tree.push([ap, c, i]);
            if (ap.ntlm) ntlm.push([c, i]);
          } else if (ap.k === 'ldap') {
            if (ap.simple && !ap.dec) simple.push([c, i]);
            if (ap.bad) {
              app.push([ap, c, i]);
              p.ev = p.ev || 'apperr';
            }
          } else if (
            ap.k === 'bgp'
              ? ap.ty === 3
              : ap.k === 'krb'
                ? ap.cl
                : ap.k === 'sip'
                  ? ap.st >= 400 && ![401, 407, 487].includes(ap.st)
                  : ap.k === 'rdp' || ap.k === 'iscsi'
                    ? ap.code
                    : ap.err && ap.cl !== ''
          ) {
            app.push([ap, c, i]);
            p.ev = p.ev || 'apperr';
          }
        }
      }
    } else if (p.proto === 'UDP') {
      const k = key('U', p.src, p.sp, p.dst, p.dp);
      c = cur.get(k);
      if (!c) {
        const a = p.app;
        let cl;
        if (a && a.k === 'dns' && p.sp !== p.dp) cl = a.qr === 0;
        else {
          const ks = !!PORTS[p.sp];
          const kd = !!PORTS[p.dp];
          cl = ks !== kd ? kd : p.sp === p.dp ? true : p.dp <= p.sp;
          if (isMulti(p.dst)) cl = true;
        }
        c = cl ? mk('UDP', p.src, p.dst, p.sp, p.dp, p) : mk('UDP', p.dst, p.src, p.dp, p.sp, p);
        c.n = [0, 0];
        c.pb = [0, 0];
        c.tx = [];
        cur.set(k, c);
      }
      const d = p.src === c.a && p.sp === c.cp ? 0 : 1;
      p.dir = d;
      c.n[d]++;
      c.pb[d] += p.pl || 0;
      feat.add('udp');
      if (p.dp === 5355) llm++;
      if ((p.sp === 5355 || p.sp === 137) && p.app && p.app.qr && p.app.ans && near.length < 1e5) {
        near.push([p.app, c, i]);
      }
      if (p.app) {
        const q = p.app;
        if (q.k === 'rtp') {
          const R = (c.rtp = c.rtp || [null, null]);
          let x = R[d];
          if (!x || x.ss !== q.ss) x = R[d] = { ss: q.ss, n: 0, seq: 0, lost: 0, jit: 0, lo: 0, hi: 0, e: 0 };
          else {
            const g = ((q.sq - x.last + 32768) & 65535) - 32768;
            if (Math.abs(g) <= 60 && g) {
              x.seq++;
              x.e += g;
              x.lo = Math.min(x.lo, x.e);
              x.hi = Math.max(x.hi, x.e);
              const D = Math.abs(p.t - x.t - ((q.ts - x.ts) | 0) / 8000);
              if (D < 1) {
                x.jit += (D - x.jit) / 16;
                x.jm = Math.max(x.jm || 0, x.jit);
              }
            }
          }
          x.n++;
          x.lost = Math.max(0, x.hi - x.lo + 1 - x.n);
          x.last = q.sq;
          x.t = p.t;
          x.ts = q.ts;
        } else if (!['dns', 'dhcp', 'ntp', 'fhrp', 'nbns'].includes(q.k)) {
          feat.add(q.k);
          if (KNOW.has(q.k)) know(q, c, i, d, p);
          if (
            NEWU.has(q.k)
              ? q.err && q.cl !== ''
              : q.k === 'sip'
                ? q.st >= 400 && ![401, 407, 487].includes(q.st)
                : q.k === 'krb'
                  ? q.cl
                  : q.k === 'radius'
                    ? q.rej
                    : q.k === 'snmp'
                      ? q.weak
                      : 0
          ) {
            app.push([q, c, i]);
            if (q.k !== 'snmp') p.ev = 'apperr';
          }
          if (q.k === 'bfd' && q.st === 1) {
            bfd.push([c, i]);
            p.ev = 'icmp';
          }
        }
      }
      // Boss Mode opened it: the certificate and the messages of HTTP/3
      if (p.cert) {
        c.cert = p.cert;
        certs.push([c, i]);
        feat.add('cert');
      }
      if (p.more) {
        for (const ap of p.more) {
          feat.add(ap.k);
          if (ap.k === 'tls' || ap.k === 'http') said(ap, c, i, d, p);
          else if (ap.k === 'grpc' && ap.err && ap.cl !== '') {
            app.push([ap, c, i]);
            p.ev = p.ev || 'apperr';
          }
          if (ap.th !== undefined) {
            (c.think = c.think || []).push(ap.th);
            p.th = Math.max(p.th || 0, ap.th);
            if (ap.th > 1 && !p.ev) p.ev = 'slow';
            if (ap.th > (c.maxTh || 0)) {
              c.maxTh = ap.th;
              c.maxThI = i;
              c.inTh = null;
              c.maxU = ap.q && ap.q.me ? ap.q.me + ' ' + ap.q.url : '';
            }
          }
        }
      }
      const a = p.app;
      if (a && a.k === 'dns') feat.add('dns');
      if (a && a.k === 'dns' && c.port === 53) {
        const same = questions.get(c.id * 65536 + a.id) || [];
        if (!a.qr) {
          const o = same.find((x) => x.q === a.q && !x.r);
          if (o) {
            o.re++;
            o.i.push(i);
          } else {
            const x = { id: a.id, q: a.q, ty: a.ty, t: p.t, i: [i], re: 0, r: 0, c, sz: [p.pl] };
            if (a.op) x.op = a.op;
            if (a.ed) x.ed = 1;
            if (a.cd) x.cd = 1;
            c.tx.push(x);
            dnsTx.push(x);
            same.push(x);
            if (same.length === 1) questions.set(c.id * 65536 + a.id, same);
          }
        } else {
          const o = same.find((x) => !x.r);
          if (!o && !a.rc && a.ans.length) {
            const z = same.find((x) => x.q === a.q && x.r && !x.re && x.ans && x.ans.length && p.t - x.t < 5);
            if (z && !a.ans.some((x) => z.ans.includes(x))) copies.push([z, a.ans, c, i]);
          }
          if (o) {
            o.r = 1;
            o.rt = p.t - o.t;
            o.rc = a.rc;
            o.ri = i;
            o.an = a.an;
            o.tc = a.tc;
            o.ans = a.ans;
            o.sz[1] = p.pl;
            if (a.cn || a.ede || a.t0 || a.xr) o.a = a;
          }
          for (const ip of a.ans) if (a.q && !names.has(ip)) names.set(ip, a.q);
          if (a.rc) p.ev = a.rc === 3 ? 'nxd' : 'dnserr';
        }
        c.nm = c.nm || a.q;
      } else if (a && a.k === 'dhcp') {
        feat.add('dhcp');
        const x = dhcp.get(a.x) || { t: p.t, i: [], m: new Set(), c };
        x.m.add(a.m);
        x.i.push(i);
        dhcp.set(a.x, x);
        if (a.m === 'NAK' || a.m === 'Decline') p.ev = 'dhcpnak';
        if (a.m === 'Offer' && (a.sv || p.src)) (x.of = x.of || new Set()).add(a.sv || p.src);
      }
    } else if (p.proto === 'ICMP') {
      const a = p.app || {};
      if (a.m === 'echo') {
        feat.add('ping');
        const cl = a.rep ? p.dst : p.src;
        const sv = a.rep ? p.src : p.dst;
        const k = 'E' + cl + '>' + sv;
        c = cur.get(k);
        if (!c) {
          c = mk('ICMP', cl, sv, 0, 0, p);
          c.nm = 'ping';
          c.ec = [];
          cur.set(k, c);
        }
        p.dir = a.rep ? 1 : 0;
        const ek = k + a.id + '/' + a.sq;
        if (!a.rep) {
          c.pz = Math.max(c.pz || 0, p.pl || 0);
          const e = { t: p.t, i, r: 0, c, h: a.ph };
          echo.set(ek, e);
          c.ec.push(e);
          if (a.ph !== undefined) {
            c.en = (c.en || 0) + 1;
            if ((c.eh = c.eh || new Set()).size < 1e4) {
              c.eh.add(a.ph);
            }
          }
        } else {
          const e = echo.get(ek);
          if (e && !e.r) {
            e.r = 1;
            e.rt = p.t - e.t;
            if (e.h !== undefined && a.ph !== undefined && a.ph !== e.h) c.ed = (c.ed || 0) + 1;
          }
        }
      } else if (a.m === 'unreach' || a.m === 'big' || a.m === 'ttl') {
        let o = null;
        if (a.or) {
          o = cur.get(key(a.or.pn === 6 ? 'T' : 'U', a.or.src, a.or.sp, a.or.dst, a.or.dp));
          if (!o && !a.or.sp) {
            for (let j = C.length - 1; j >= 0 && j > C.length - 300; j--) {
              if (C[j].b === a.or.dst && C[j].port === a.or.dp) {
                o = C[j];
                break;
              }
            }
          }
          if (!o && (a.or.pn === 1 || a.or.pn === 58)) {
            o = cur.get('E' + a.or.src + '>' + a.or.dst);
            const e = echo.get('E' + a.or.src + '>' + a.or.dst + a.or.ei);
            if (e) e.r = 2;
          }
        }
        if (o) {
          c = o;
          (c.ic = c.ic || []).push(i);
        } else {
          const k = 'I' + p.dst + '>' + p.src;
          c = cur.get(k);
          if (!c) {
            c = mk('ICMP', p.dst, p.src, 0, 0, p);
            c.ie = 1;
            cur.set(k, c);
          }
        }
        p.dir = 1;
        p.ev = 'icmp';
        icmpErr.push([p, i, c]);
      } else {
        if (a.m === 'redir') {
          redir.push([p, i]);
          p.ev = 'icmp';
        }
        const k = key('I', p.src, 0, p.dst, 0);
        c = cur.get(k);
        if (!c) {
          c = mk('ICMP', p.src, p.dst, 0, 0, p);
          cur.set(k, c);
        }
        p.dir = p.src === c.a ? 0 : 1;
      }
    } else if (p.proto === 'ARP') {
      const a = p.app;
      feat.add('arp');
      if (a.mac && p.src !== '0.0.0.0') {
        const m = macs.get(p.src) || { seq: [], i: [], set: new Set() };
        if (m.seq[m.seq.length - 1] !== a.mac) {
          m.seq.push(a.mac);
          m.i.push(i);
        }
        m.set.add(a.mac);
        macs.set(p.src, m);
      }
      const rep = a.op === 2;
      let k = rep ? 'A' + p.dst + '>' + p.src : 'A' + p.src + '>' + p.dst;
      if (rep && p.dst === '?') for (const kk of arpReq.keys()) if (kk.endsWith('>' + p.src)) k = kk;
      c = cur.get(k);
      if (!c) {
        c = rep ? mk('ARP', p.dst, p.src, 0, 0, p) : mk('ARP', p.src, p.dst, 0, 0, p);
        c.nm = 'arp';
        cur.set(k, c);
      }
      p.dir = rep ? 1 : 0;
      const r = arpReq.get(k) || { n: 0, r: 0, i: [], t: p.t, c };
      if (rep) r.r++;
      else {
        r.n++;
        r.i.push(i);
        r.last = p.t;
      }
      arpReq.set(k, r);
    } else {
      const k = key('O' + (p.pn || p.et || ''), p.src, 0, p.dst, 0);
      c = cur.get(k);
      if (!c) {
        c = mk('Other', p.src, p.dst, 0, 0, p);
        c.nk = p.frag ? ['p.frag'] : p.pn ? ['p.proto', { n: p.pn }] : ['p.l2'];
        cur.set(k, c);
      }
      p.dir = p.src === c.a ? 0 : 1;
      if (p.app && p.app.k === 'esp') {
        feat.add('esp');
        know(p.app, c, i, p.dir, p);
        c.nm = 'ipsec';
      }
    }
    if (p.app) {
      for (let m = -1; m < (p.more ? p.more.length : 0); m++) {
        const a = m < 0 ? p.app : p.more[m];
        const f = KEEP[a.k];
        if (f) {
          if (c.proto !== 'TCP') feat.add(a.k);
          if (f(a) && B[a.k].length < 2e5) B[a.k].push([a, c, i]);
        }
      }
    }
    if (p.vni !== undefined && p.dir !== undefined) {
      const v = (c.vd = c.vd || []);
      if (v[p.dir] === undefined) v[p.dir] = p.vni;
      else if (v[p.dir] !== p.vni && !c.vmix) c.vmix = [v[p.dir], p.vni, i];
      if (!c.vmix && v[1 - p.dir] !== undefined && v[1 - p.dir] !== p.vni) c.vmix = [v[1 - p.dir], p.vni, i];
    }
    if (p.ttl != null && p.src === c.b && !(p.fl & F.RST) && p.proto !== 'ICMP') {
      const h = hostHops.get(p.src);
      if (!h) hostHops.set(p.src, p.ttl);
    }
    if (p.sm && !p.l2 && p.proto !== 'ARP') {
      const m = hostMac.get(p.src);
      if (!m) hostMac.set(p.src, p.sm);
      if (p.dm && !(parseInt(p.dm.slice(0, 2), 16) & 1) && !hostMac.has(p.dst)) hostMac.set(p.dst, p.dm);
    }
    if (sealed) {
      const o = sealed.get(p.i);
      if (o) {
        c.tk = o;
        if (o.rt !== undefined && c.rtt == null) c.rtt = o.rt;
      }
    }
    p.c = c.id;
    c.pk.push(i);
    c.bytes += p.len;
    if (p.src === c.a) c.by[0] += p.len;
    else if (p.src === c.b) c.by[1] += p.len;
    c.t1 = p.t;
  }

  /* ---- verdict of each conversation ---- */
  const add = (c, st, k, p) => {
    if (st === 'fail') {
      if (c.st !== 'fail') c.why = [];
      c.st = 'fail';
    } else if (c.st !== 'fail') c.st = 'warn';
    else return;
    if (!c.why.some((w) => w[0] === k)) c.why.push([k, p]);
  };
  const fail = (c, k, p) => add(c, 'fail', k, p);
  const warn = (c, k, p) => add(c, 'warn', k, p);
  const tcp = C.filter((c) => c.proto === 'TCP');
  const quiet = quietOnes(fwd, C);
  // One-way capture: a missing reply proves nothing
  const rich = tcp.filter((c) => c.pk.length >= 3 && c.s[0].data + c.s[1].data + (c.cliAck || 0) > 0);
  const oneway = rich.length >= 3 && rich.filter((c) => !c.nrep || c.nrep === c.pk.length).length / rich.length > 0.6;
  for (const c of tcp) {
    for (const S of c.s) {
      if (S.away) {
        for (const g of S.away) missed(S, g);
        capLost += Math.max(
          S.holes || 0,
          Math.ceil((S.lost || 0) / Math.max(S.big || 0, Math.min(1460, biggest) || 1460)),
        );
      }
    }
  }
  const T = {};
  for (const k of 'empty cut greet timeout refused reset loss zero slow rtt tls stuck idle half kad nores rstttl ooo synre tlsr'.split(
    ' ',
  )) {
    T[k] = [];
  }
  const ONEW = new Set([514, 601, 6514, 2055, 9092, 5044, 9100, 4317, 20]);
  const GREET = new Set([21, 22, 25, 110, 143, 587, 3306, 5900]);
  for (const c of tcp) {
    const total = c.s[0].data + c.s[1].data;
    if (c.rttS !== undefined) c.rtt = c.rttS + (c.rttC || 0);
    if (c.ic && c.saT === undefined && c.ic.some((i) => P.at(i).app.m === 'unreach')) {
      fail(c, 'w.icmp', { x: { k: P.at(c.ic.find((i) => P.at(i).app.m === 'unreach')).app.txt } });
      c.kind = 'icmp';
      continue;
    }
    if (c.synT !== undefined && c.nrep === 0) {
      if (c.cliAck || oneway) {
        c.st = 'na';
        c.why = [['w.onedir']];
      } else if (c.syns < 2 && dur - c.synT < 1.5) {
        c.st = 'na';
        c.why = [['w.cut']];
      } else {
        fail(c, 'w.synno');
        c.kind = 'timeout';
        for (const i of c.pk) if (P.at(i).fl & F.SYN) P.at(i).ev = 'drop';
        T.timeout.push(c);
      }
      continue;
    }
    if (c.rstEarly && c.rstBy === 1) {
      fail(c, 'w.refused');
      c.kind = 'refused';
      P.at(c.rstI).ev = 'rst';
      T.refused.push(c);
      continue;
    }
    if (c.syns > 1 && c.saT !== undefined) {
      c.openT = c.saT - c.synT;
      warn(c, 'w.synre', { t: c.openT });
      T.synre.push(c);
    }
    const cutHello = c.ch && !c.sh && c.rst && c.rstBy === 1 && c.s[1].bytes === 0;
    if (cutHello) {
      fail(c, 'w.tlsreset');
      P.at(c.rstI).ev = 'rst';
      T.tlsr.push(c);
    } else if (c.rst && c.rstBy === 1 && !c.finBefore && c.saT !== undefined) {
      warn(c, c.reqT !== undefined ? 'w.rstpend' : 'w.rst');
      P.at(c.rstI).ev = 'rst';
      if (c.reqT !== undefined) T.reset.push(c);
    }
    const rate = total ? (c.retx || 0) / total : 0;
    c.rate = rate;
    const mtu = c.ic && c.ic.some((i) => P.at(i).app.m === 'big');
    if (mtu) fail(c, 'w.mtu');
    const sk = c.s.findIndex((s) => s.rn >= 3);
    if (sk >= 0 && !mtu && !c.gapAt) {
      const q = c.s[sk];
      c.stuck = { d: sk, n: q.rn, pl: q.rpl, i: q.ri };
      fail(c, 'w.stuck', { n: q.rn });
      T.stuck.push(c);
    }
    if (c.gapAt !== undefined && !c.gapRep && (c.gapRst || c.gapRe >= 2)) {
      warn(c, 'w.idle', { t: c.gapLen });
      T.idle.push(c);
    }
    if (c.sas && c.synT !== undefined && !c.cliAck && !c.rst && dur - c.saT > 3) {
      warn(c, 'w.half');
      T.half.push(c);
    }
    if ((c.kaMax || 0) >= 3 && !(c.gapAt !== undefined && !c.gapRep)) {
      warn(c, 'w.ka');
      T.kad.push(c);
    }
    // the server took the request and hung up without a word
    const [L, R] = c.s;
    const whole = !L.holes && !R.holes && !R.hole;
    const idle = c.end === undefined ? null : c.endT - (R.sT ?? c.saT);
    if (
      c.end === 1 &&
      !c.rst &&
      c.saT !== undefined &&
      L.bytes &&
      !R.bytes &&
      c.reqT !== undefined &&
      !c.ch &&
      !ONEW.has(c.port) &&
      c.port !== 49 &&
      whole &&
      !oneway
    ) {
      c.empty = 1;
      warn(c, 'w.empty');
      T.empty.push(c);
    }
    // the reply said its size, and less than that arrived. A person who cancels does it while the data flows; a full window is the client that does not read
    if (c.due && whole && !c.stuck && !mtu && !oneway && R.next !== null) {
      const left = (c.due.to - R.next + (R.fin ? 1 : 0)) | 0;
      const by = c.end === 1 ? 1 : 0;
      const w = c.end === undefined ? dur - R.sT : idle;
      const room =
        L.w *
        (c.opt[0] && c.opt[1] && c.opt[0].ws !== undefined && c.opt[1].ws !== undefined
          ? 2 ** Math.min(14, c.opt[0].ws)
          : 1);
      if (left > 1 && (by || (room >= 2920 && w >= (c.end === undefined ? 10 : 5)))) {
        c.cut = { left, by, idle: w };
        warn(c, 'w.cuthttp', { p: Math.floor((1 - left / c.due.cl) * 100) });
        T.cut.push(c);
      }
    }
    // protocols in which the server speaks first
    if (
      GREET.has(c.port) &&
      c.synT !== undefined &&
      c.saT !== undefined &&
      c.cliAck &&
      !c.gap &&
      whole &&
      !oneway &&
      !(L.t0 !== undefined && (R.t0 === undefined || L.t0 < R.t0))
    ) {
      const no = R.t0 === undefined;
      const w = (no ? (c.end === undefined ? dur : c.endT) : R.t0) - c.saT;
      if (w > (no ? (c.end === undefined ? 8 : 5) : 2)) {
        c.greet = { w, no };
        warn(c, 'w.greet', { t: w });
        T.greet.push(c);
      }
    }
    if (
      !c.empty &&
      !c.stuck &&
      !mtu &&
      !c.gapAt &&
      c.saT !== undefined &&
      !ONEW.has(c.port) &&
      c.reqT !== undefined &&
      ((c.pend || 0) >= 3 || (c.pend === undefined && !c.rst && dur - c.reqT > 8 && c.httpq)) &&
      !(c.rst && c.rstBy === 1) &&
      !(c.ch && !c.sh)
    ) {
      warn(c, 'w.nores');
      T.nores.push(c);
    }
    if (
      !cutHello &&
      c.rst &&
      c.rstBy === 1 &&
      c.saT !== undefined &&
      c.ttl[1] !== null &&
      P.at(c.rstI).ttl != null &&
      hop(P.at(c.rstI).ttl) !== hop(c.ttl[1])
    ) {
      warn(c, 'w.rstttl');
      T.rstttl.push(c);
    }
    if ((c.ooo || 0) >= 5 && c.ooo / total > 0.01) {
      warn(c, 'w.ooo');
      T.ooo.push(c);
    }
    if (
      (c.retx || 0) >= 3 &&
      rate > 0.01 &&
      !(c.stuck && c.stuck.n >= c.retx - 1) &&
      !(c.gapAt !== undefined && !c.gapRep) &&
      (c.spur || 0) < c.retx * 0.7
    ) {
      warn(c, 'w.loss', { p: Math.round(rate * 1000) / 10 });
      if (!mtu) T.loss.push(c);
    }
    if (c.zw) {
      warn(c, 'w.zero');
      T.zero.push(c);
    }
    if (c.maxTh > 1) {
      warn(c, 'w.slow', { t: c.maxTh });
      T.slow.push(c);
    }
    if (c.rtt > 0.2) {
      warn(c, 'w.rtt', { t: c.rtt });
      T.rtt.push(c);
    }
    if (
      c.ch &&
      !c.sh &&
      c.nrep &&
      !c.rst &&
      dur - c.t0 > 3 &&
      !alerts.some((a) => a[0] === c) &&
      !((c.gap || 0) > (c.ooo || 0)) &&
      c.s[1].bytes === 0
    ) {
      warn(c, 'w.tlsmute');
      T.tls.push(c);
    }
  }
  for (const c of C) {
    if (c.proto === 'UDP' && c.maxTh > 1) {
      warn(c, 'w.slow', { t: c.maxTh });
      T.slow.push(c);
    }
  }
  for (const [c, , a] of alerts) warn(c, 'w.tlsalert', { x: a.a });
  for (const [q, c] of app) {
    if (q.k !== 'snmp' && (q.err || q.k !== 'smb')) {
      warn(c, 'w.app', {
        x: (q.k === 'bgp'
          ? 'BGP NOTIFICATION'
          : q.k === 'sip'
            ? 'SIP ' + q.st
            : q.k === 'ldap'
              ? 'LDAP ' + q.code + (q.err ? ' ' + q.err : '')
              : q.k === 'radius'
                ? 'Access-Reject'
                : q.k === 'rdp'
                  ? 'RDP negotiation ' + q.code
                  : q.k === 'iscsi'
                    ? 'iSCSI login ' + q.code
                    : q.err || ''
        ).slice(0, 60),
      });
    }
  }
  for (const [c, , st] of hev) if (st >= 400 && st !== 404) warn(c, 'w.http', { s: st });
  const dnsNo = [];
  const dnsBad = [];
  const dnsSlow = [];
  const dns6 = [];
  const okA = new Set(dnsTx.filter((x) => x.r && !x.rc && x.ty === 'A').map((x) => x.c.b + '|' + x.q));
  for (const x of dnsTx) {
    if (!x.r) {
      if (!oneway && dur - x.t > 2 && !quiet.has(x.c.b)) {
        (x.ty === 'AAAA' && okA.has(x.c.b + '|' + x.q) ? dns6 : dnsNo).push(x);
        for (const i of x.i) P.at(i).ev = 'drop';
        fail(x.c, 'w.dnsno');
      }
    } else if (x.rc) {
      if (x.op === 5) continue;
      dnsBad.push(x);
      (x.rc === 3 ? warn : fail)(x.c, 'w.dns', { r: RCODE[x.rc] || String(x.rc) });
    } else if (x.rt > 0.5) {
      dnsSlow.push(x);
      warn(x.c, 'w.dnsslow', { t: x.rt });
      if (!P.at(x.ri).ev) P.at(x.ri).ev = 'slow';
      P.at(x.ri).th = x.rt;
    }
  }
  const udpNo = [];
  const tftp = new Set();
  for (const c of C) {
    if (c.proto === 'UDP' && c.port !== 69) tftp.add(c.b + '|' + c.a + '|' + c.cp).add(c.a + '|' + c.b + '|' + c.port);
  } // the file comes from another port of the server
  for (const c of C) {
    if (c.proto === 'UDP' && c.port !== 53 && c.st !== 'fail') {
      if (c.ic && c.ic.some((i) => P.at(i).app.m === 'unreach')) {
        fail(c, 'w.icmp', { x: { k: P.at(c.ic[0]).app.txt } });
        c.kind = 'icmp';
      } else if (
        !c.n[1] &&
        UDP_REPLY.has(c.port) &&
        !isMulti(c.b) &&
        !oneway &&
        dur - c.t1 > 2 &&
        !quiet.has(c.b) &&
        !(c.port === 69 && tftp.has(c.b + '|' + c.a + '|' + c.cp))
      ) {
        fail(c, 'w.udpno');
        c.kind = 'udp';
        udpNo.push(c);
        for (const i of c.pk) P.at(i).ev = 'drop';
      }
    }
  }
  const nfsNo = [...rpc.values()].filter(
    (x) => !oneway && dur - x.t > 2 && x.c.st !== 'fail' && (x.c.n ? x.c.n[1] : x.c.nrep),
  );
  for (const [c, a] of ((m) => {
    for (const x of nfsNo) {
      const l = m.get(x.c) || [];
      l.push(x);
      m.set(x.c, l);
    }
    return m;
  })(new Map())) {
    fail(c, 'w.nfs', { n: a.length });
    for (const x of a) P.at(x.i).ev = 'drop';
  }
  const quicNo = C.filter(
    (c) => c.q && c.n && c.n[1] && c.q.ini >= 3 && !c.q.sh && !c.q.vn && !oneway && dur - c.t1 > 2,
  );
  for (const c of quicNo) fail(c, 'w.quic');
  const pings = [];
  for (const c of C) {
    if (c.ec) {
      const l = c.ec.filter((e) => !e.r && dur - e.t > 2);
      if (l.length && !oneway) {
        for (const e of l) P.at(e.i).ev = 'drop';
        c.lost = l.length;
        (l.length === c.ec.length ? fail : warn)(c, 'w.ping', { a: l.length, b: c.ec.length });
        pings.push(c);
      }
    }
  }
  const arpNo = [];
  for (const r of arpReq.values()) {
    if (!r.r && r.n >= 3 && !isMulti(r.c.b) && r.c.a !== r.c.b && r.c.a !== '0.0.0.0') {
      arpNo.push(r);
      fail(r.c, 'w.arpno');
      for (const i of r.i) P.at(i).ev = 'drop';
    }
  }

  /* ---- findings: data only; the text comes from the catalog in the current language ---- */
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

  // scans first: they explain many failures at once
  const scan = new Set();
  const sweeps = new Map();
  const inScan = (c) => (sweeps.get(c.a) || []).some(([from, to]) => c.t0 >= from && c.t0 <= to);
  for (const [src, all] of grp([...T.timeout, ...T.refused, ...tcp.filter((c) => c.kind === 'icmp')], (c) => c.a)) {
    const wide = (l) => new Set(l.map(byS)).size >= 15;
    if (!wide(all)) continue;
    // half an hour with no failure separates one attempt from the next. If one of them is a scan by itself, what failed at another time is not part of it
    const runs = [];
    for (const c of all.sort((x, y) => x.t0 - y.t0)) {
      const l = runs[runs.length - 1];
      if (l && c.t0 - l[l.length - 1].t0 <= 1800) {
        l.push(c);
      } else {
        runs.push([c]);
      }
    }
    const own = runs.some(wide) ? runs.filter(wide) : [all];
    const a = own.flat();
    sweeps.set(
      src,
      own.map((l) => [l[0].t0 - 2, l[l.length - 1].t0 + 2]),
    );
    a.forEach((c) => scan.add(c));
    // it reached what it was looking for: a connection opened meanwhile to one of the ports of the sweep, or to one of the hosts of the port scan
    const hs = new Set(a.map((c) => c.b));
    const hosts = hs.size;
    const ports = uc(a.map((c) => c.port));
    const h = hosts >= 15 && ports.length <= 3;
    const open = look.openedFrom(src).filter((c) => (h ? ports.includes(c.port) : hs.has(c.b)) && inScan(c));
    F_(h ? 'scan-host' : 'scan-port', a.concat(open), {
      proof: a.map((c) => c.pk[0]),
      sub: src,
      n: a.length,
      ports: h ? ports : ports.length,
      hosts,
      re: a.length,
      names: uc(open.map((c) => sv(c.b, c.port))),
      ws: wip(src, 'src') + ' && tcp.flags.syn == 1 && tcp.flags.ack == 0',
    });
  }
  T.half = T.half.filter((c) => !inScan(c));
  const tmo = T.timeout.filter((c) => !scan.has(c) && !inScan(c));
  each([...T.half, ...tmo], byS, (a, c) => {
    const src = uc(a.map((c) => c.a)).length;
    if (src < 20 && a.length < 100) return;
    a.forEach((x) => (x.fld = 1));
    F_('syn-flood', a, { src, ws: wip(c.b) + ' && tcp.flags.syn == 1' });
  });
  // IPv6 fails and IPv4 works for the same name, on the same machine and right after. The two addresses have nothing in common: the MAC joins them when it belongs to one IPv4
  // address. When it is the one of a router, or was not captured, only one machine may have opened that name over IPv4 then
  const v4of = new Map();
  const macOf = (ip) => {
    const m = hostMac.get(ip);
    return m === '00:00:00:00:00:00' ? undefined : m;
  };
  for (const [ip, m] of hostMac) if (!v6(ip)) v4of.set(m, (v4of.get(m) || 0) + 1);
  const named = new Map();
  if (tmo.some((c) => v6(c.b) && names.has(c.b))) {
    for (const x of tcp) {
      if (!v6(x.b) && x.saT !== undefined) {
        for (const n of new Set([names.get(x.b), x.nm])) if (n) (named.get(n) || named.set(n, []).get(n)).push(x);
      }
    }
  }
  const v6f = tmo.filter((c) => {
    const n = names.get(c.b);
    if (!v6(c.b) || !n) return false;
    const L = (named.get(n) || []).filter((x) => x.synT >= c.synT - 2 && x.synT <= 2 * c.lastSyn - c.synT + 6);
    const m = macOf(c.a);
    const other = (x) => {
      const k = macOf(x.a);
      return m && k && m !== k && (v4of.get(m) === 1 || v4of.get(k) === 1);
    };
    const l = L.filter((x) => !other(x));
    return new Set(l.map((x) => x.a)).size === 1 || l.some((x) => m && v4of.get(m) === 1 && macOf(x.a) === m);
  });
  if (v6f.length) {
    v6f.forEach((c) => (c.fld = 1));
    F_('v6-fallback', v6f, { name: names.get(v6f[0].b) });
  }
  const tm = tmo.filter((c) => !c.fld);
  const mute = new Set();
  each(
    tm,
    (c) => c.b,
    (a, c) => {
      const pt = uc(a.map((c) => c.port));
      if (pt.length < 2 || alive.has(c.b)) return;
      mute.add(c.b);
      F_('tcp-host', a, { sub: c.b, ports: pt, ws: wip(c.b) + ' && tcp.flags.syn == 1' });
    },
  );
  each(
    tm.filter((c) => !mute.has(c.b)),
    byS,
    (a, c) => {
      const okn = look.opened(byS(c)).length;
      F_(okn ? 'tcp-interm' : 'tcp-timeout', a, {
        syn: a.reduce((s, x) => s + x.syns, 0),
        okn,
        up: alive.has(c.b) ? 1 : 0,
      });
    },
  );
  each(T.synre, byS, (a, c) => {
    const w = a.reduce((m, x) => (x.openT > m.openT ? x : m));
    F_('tcp-synretry', a, {
      wait: w.openT,
      t: w.synT,
      on: least(a.map((x) => x.synT)),
      ws: wip(c.b) + ' && tcp.port == ' + c.port + ' && tcp.analysis.retransmission',
    });
  });
  each(
    T.refused.filter((c) => !scan.has(c)),
    byS,
    (a, c) =>
      F_('tcp-refused', a, {
        show: a.map((c) => c.rstI),
        dt: P.at(c.rstI).t - c.lastSyn,
        ws: wip(c.b) + ' && tcp.port == ' + c.port + ' && tcp.flags.reset == 1',
      }),
  );
  each(
    T.half.filter((c) => !c.fld),
    byS,
    (a) => F_('tcp-half', a),
  );
  each(T.reset, byS, (a, c) =>
    F_('tcp-reset', a, {
      show: a.map((c) => c.rstI),
      t: P.at(c.rstI).t,
      ws: wip(c.b) + ' && tcp.port == ' + c.port + ' && tcp.flags.reset == 1',
    }),
  );
  each(T.rstttl, byS, (a, c) =>
    F_('tcp-rst-ttl', a, {
      show: a.map((c) => c.rstI),
      ttl1: P.at(c.rstI).ttl,
      ttl0: c.ttl[1],
      t: P.at(c.rstI).t,
      ws: wip(c.b) + ' && tcp.flags.reset == 1',
    }),
  );
  each(T.idle, byS, (a, c) => F_('tcp-idle', a, { gap: least(a.map((x) => x.gapLen)), t: c.gapAt }));
  each(T.kad, byS, (a, c) =>
    F_('tcp-kadead', a, {
      ka: most(a.map((x) => x.kaMax)),
      t: P.at(c.kaI).t,
      ws: 'tcp.analysis.keep_alive && ' + wip(c.b),
    }),
  );
  each(
    tcp.filter(
      (c) =>
        c.saT !== undefined &&
        c.cliAck &&
        !c.s[0].bytes &&
        !c.s[1].bytes &&
        c.closed &&
        !c.gapAt &&
        !c.greet &&
        !inScan(c),
    ),
    byS,
    (a) => {
      if (a.length >= 5) F_('tcp-empty', a);
    },
  );
  // performance
  each(T.loss, byS, (a, c) => {
    const re = a.reduce((s, c) => s + c.retx, 0);
    const seg = a.reduce((s, c) => s + c.s[0].data + c.s[1].data, 0);
    const r = re / seg;
    const up = a.reduce((s, c) => s + c.s[0].retx, 0);
    F_('tcp-loss', a, {
      sev: r > 0.03 ? 'crit' : 'warn',
      n: re,
      re,
      seg,
      rto: a.reduce((s, c) => s + (c.rto || 0), 0),
      rtw: a.reduce((s, c) => s + (c.rtw || 0), 0),
      bko: a.some((c) => c.rtb) ? 1 : 0,
      pct: Math.round(r * 1000) / 10,
      dir: up > re / 2 ? 0 : 1,
      t: P.at(c.pk.find((i) => P.at(i).ev === 'retx')).t,
      ws: wip(c.b) + ' && tcp.port == ' + c.port + ' && tcp.analysis.retransmission',
    });
  });
  each(T.stuck, byS, (a, c) => {
    const k = c.stuck;
    const big = k.pl >= 1200 && c.s[k.d].data > k.n + 1;
    F_(big ? 'mtu-hole' : 'tcp-stuck', a, {
      n: a.reduce((s, x) => s + x.stuck.n, 0),
      size: k.pl,
      re: k.n + 1,
      t: P.at(k.i).t,
      ws: wip(c.b) + ' && tcp.port == ' + c.port + ' && tcp.analysis.retransmission',
    });
  });
  each(T.ooo, byS, (a, c) => {
    const re = a.reduce((s, x) => s + x.ooo, 0);
    F_('tcp-ooo', a, { n: re, re, ws: wip(c.b) + ' && tcp.analysis.out_of_order' });
  });
  each(
    tcp.filter((c) => c.s[0].sh >= 3 || c.s[1].sh >= 3),
    (c) => (c.s[1].sh >= c.s[0].sh ? c.b : c.a) + '|' + c.port,
    (a, c) => {
      const d = c.s[1].sh >= c.s[0].sh ? 1 : 0;
      const who = d ? c.b : c.a;
      F_('tcp-win-shrink', a, {
        sub: who,
        who,
        ip: who,
        n: a.reduce((s, x) => s + x.s[d].sh, 0),
        max: most(a.map((x) => x.s[d].shB)),
        t: P.at(c.s[d].shI[0]).t,
        show: a.flatMap((x) => x.s[d].shI || []),
        ws: 'tcp.window_size && ' + wip(who, 'src') + ' && tcp.port == ' + c.port,
      });
    },
  );
  {
    const a = tcp.filter((c) => (c.spur || 0) >= 5 && c.spur > c.retx * 0.3);
    const re = a.reduce((s, c) => s + c.spur, 0);
    if (a.length) {
      F_('tcp-spur', a, { show: a.flatMap((c) => c.spI || []), n: re, re, ws: 'tcp.analysis.spurious_retransmission' });
    }
  }
  each(
    T.zero,
    (c) => (c.zwBy ? c.b : c.a) + '|' + c.port,
    (a, c) => {
      const who = c.zwBy ? c.b : c.a;
      F_('tcp-zero', a, {
        sub: who,
        who,
        n: a.reduce((s, c) => s + c.zw, 0),
        dur: a.reduce((s, c) => s + (c.zwDur || 0), 0),
        t: c.zwT,
        ws: 'tcp.analysis.zero_window && ' + wip(who),
      });
    },
  );
  each(
    tcp.filter((c) => (c.dack || 0) >= 5),
    byS,
    (a) => F_('tcp-dack', a, { show: a.flatMap((c) => c.dkI || []), n: a.reduce((s, x) => s + x.dack, 0) }),
  );
  each(
    tcp.filter(
      (c) =>
        c.bytes > 1e6 &&
        c.rtt > 0.02 &&
        c.opt[0] &&
        c.opt[1] &&
        c.opt[0].known &&
        (c.opt[0].ws === undefined || c.opt[1].ws === undefined),
    ),
    byS,
    (a, c) => F_('tcp-nows', a, { rtt: c.rtt, ws: 'tcp.flags.syn == 1 && !tcp.options.wscale' }),
  );
  each(T.rtt, byS, (a, c) =>
    F_('rtt-high', a, {
      rtt: med(a.map((x) => x.rtt)),
      rs: med(a.map((x) => x.rttS)),
      rc: med(a.map((x) => x.rttC || 0)),
      ws: wip(c.b) + ' && tcp.analysis.initial_rtt > 0.2',
    }),
  );
  each(
    tcp.filter((c) => c.rtt != null && c.rtt !== undefined),
    byS,
    (a) => {
      if (a.length < 5) return;
      const m = med(a.map((c) => c.rtt));
      const h = a.filter((c) => c.rtt > m * 5);
      const w = h.length && h.reduce((x, c) => (c.rtt > x.rtt ? c : x));
      if (w && w.rtt > 0.1) F_('rtt-jit', h, { rtt: m, max: w.rtt, t: w.t0, on: least(h.map((x) => x.t0)) });
    },
  );
  // packet size and ICMP
  const im = (e) => e[0].app;
  const eph = (o) => o.dp >= 32768 && !svc(o.dp);
  const icv = (a) => a.map((e) => e[2]);
  const dstOf = (o, p) => (o ? (eph(o) || !o.dp ? nm(o.dst) : sv(o.dst, o.dp)) : p.dst);
  {
    const a = icmpErr.filter((e) => im(e).m === 'big');
    if (a.length) {
      const p = a[0][0];
      const x = p.app;
      const d = x.or ? x.or.dst : p.src;
      F_('mtu-icmp', icv(a), {
        show: a.map((e) => e[1]),
        sub: d,
        n: a.length,
        router: p.src,
        dst: d,
        mtu: x.mtu || 0,
        test: String(Math.max(500, (x.mtu || 1400) - 28)),
        t: p.t,
        ws: 'icmp.type == 3 && icmp.code == 4 || icmpv6.type == 2',
      });
    }
  }
  each(
    tcp.filter((c) => c.opt[1] && c.opt[1].mss > 0 && c.opt[1].mss < 1300),
    (c) => c.b,
    (a, c) => F_('mss-low', a, { sub: c.b, mss: c.opt[1].mss, ws: 'tcp.options.mss_val < 1300' }),
  );
  if (frags >= 20 && frags > P.length * 0.01) {
    F_('ip-frag', C.filter((c) => c.pk.some((i) => P.at(i).frag || P.at(i).tf)).slice(0, 200), {
      sub: '',
      n: frags,
      ws: 'ip.flags.mf == 1 || ip.frag_offset > 0',
    });
  }
  each(
    icmpErr.filter((e) => im(e).m === 'unreach' && !scan.has(e[2])),
    (e) =>
      e[0].src + '|' + im(e).txt + '|' + (im(e).or ? im(e).or.dst + '|' + (eph(im(e).or) ? 'eph' : im(e).or.dp) : ''),
    (a) => {
      const p = a[0][0];
      const x = p.app;
      const o = x.or;
      const port = x.txt === 'i.port';
      F_(x.adm ? 'icmp-filter' : port ? 'icmp-port' : 'icmp-unreach', icv(a), {
        show: a.map((e) => e[1]),
        sub: o ? o.dst + ':' + (eph(o) ? '' : o.dp) : p.dst,
        sev: port && o && eph(o) ? 'info' : undefined,
        n: a.length,
        router: nm(p.src),
        dst: dstOf(o, p),
        clients: uc(a.map((e) => e[0].dst)),
        t: p.t,
        ws: 'icmp || icmpv6',
      });
    },
  );
  each(
    icmpErr.filter((e) => im(e).m === 'ttl'),
    (e) => (im(e).or ? im(e).or.dst : '?'),
    (a) => {
      const p = a[0][0];
      const o = p.app.or;
      const rt = uc(a.map((e) => e[0].src));
      F_(rt.length >= 3 ? 'route-trace' : 'route-loop', icv(a), {
        show: a.map((e) => e[1]),
        sub: o ? o.dst : '',
        n: a.length,
        router: rt,
        dst: o ? nm(o.dst) : '?',
        t: p.t,
        ws: p.v6 ? 'icmpv6.type == 3' : 'icmp.type == 11',
      });
    },
  );
  if (rloops.size) {
    const v = [...rloops.values()];
    const p = v[0].p;
    const ids = p.v6 ? [] : uc(v.map((x) => x.p.id).filter(Boolean)).slice(0, 20);
    if (!D.some((d) => d.sig === 'route-loop' && d.sub === p.dst)) {
      F_(
        'route-loop',
        v.map((x) => C[x.p.c]),
        {
          show: v.flatMap((x) => [x.i, x.p.n]),
          sub: p.dst,
          n: v.length,
          dst: nm(p.dst),
          t: p.t,
          ws:
            wip(p.dst, 'dst') +
            (ids.length ? ` && ip.id in {${ids.map((i) => '0x' + i.toString(16)).join(', ')}}` : ''),
        },
      );
    }
  }
  if (redir.length) {
    const [p] = redir[0];
    F_(
      'route-redir',
      redir.map((x) => C[x[0].c]),
      {
        show: redir.map((x) => x[1]),
        sub: p.src,
        n: redir.length,
        router: p.src,
        gw: p.app.gw,
        t: p.t,
        ws: 'icmp.type == 5',
      },
    );
  }
  {
    const a = tcp.filter((c) => c.ttlCh && c.ttlCh[3] === 1);
    if (a.length) {
      const c = a[0];
      F_('route-change', a, {
        show: a.map((c) => c.ttlCh[2]),
        sub: c.b,
        ttl0: c.ttlCh[0],
        ttl1: c.ttlCh[1],
        t: P.at(c.ttlCh[2]).t,
      });
    }
  }
  if (ce >= 10) F_('ip-ecn', [], { n: ce, ws: 'ip.dsfield.ecn == 3' });
  if (bad >= 3) F_('ip-sum', [], { n: bad, ...oneCard(sumBy, bad), ws: 'ip.checksum.status == "Bad"' });
  // one host that pings dozens of others, few times each and with no answer: one sweep, not a fault for each address
  const swept = new Set();
  for (const l of grp(
    pings.filter((c) => c.lost === c.ec.length && c.ec.length <= 4),
    (c) => c.a,
  ).values()) {
    if (l.length < 30) continue;
    for (const c of l) swept.add(c);
    F_('scan-host', l, {
      show: l.flatMap((c) => c.ec.map((e) => e.i)),
      sub: l[0].a + '|ping',
      cl0: l[0].a,
      n: l.length,
      ports: '',
      hosts: l.length,
      re: l.reduce((s, c) => s + c.lost, 0),
      names: [],
      ws: wip(l[0].a, 'src') + ' && ' + (l[0].a.includes(':') ? 'icmpv6.type == 128' : 'icmp.type == 8'),
    });
  }
  for (const c of pings) {
    if (swept.has(c)) continue;
    const all = c.lost === c.ec.length;
    F_(all ? 'ping-dead' : 'ping-loss', [c], {
      show: c.ec.filter((e) => !e.r).map((e) => e.i),
      sub: c.b,
      n: c.lost,
      seg: c.ec.length,
      ip: nm(c.b),
      t: P.at(c.ec.find((e) => !e.r).i).t,
      ws: (v6(c.b) ? 'icmpv6' : 'icmp') + ' && ' + wip(c.b),
    });
  }
  each(
    udpNo.filter((c) => c.port === 500 || c.port === 4500),
    byS,
    (a) => F_('ike-none', a, { n: a.reduce((s, x) => s + x.pk.length, 0), ws: 'isakmp && ' + wip(a[0].b) }),
  );
  each(
    udpNo.filter((c) => c.port !== 500 && c.port !== 4500),
    byS,
    (a, c) => F_(c.port === 443 ? 'quic-none' : 'udp-none', a, { n: a.reduce((s, x) => s + x.pk.length, 0) }),
  );
  // voice
  {
    const V = C.filter((c) => c.rtp)
      .map((c) => ({ c, s: c.rtp.map((x) => (x && x.n >= 20 && x.seq > x.n * 0.5 ? x : null)) }))
      .filter((v) => v.s[0] || v.s[1]);
    if (V.length) feat.add('rtp');
    const lo = V.filter((v) => v.s.some((x) => x && x.lost / (x.n + x.lost) > 0.01 && x.lost >= 3));
    each(
      lo,
      (v) => v.c.b,
      (a) => {
        const re = a.reduce((s, v) => s + v.s.reduce((q, x) => q + (x ? x.lost : 0), 0), 0);
        const seg = a.reduce((s, v) => s + v.s.reduce((q, x) => q + (x ? x.n + x.lost : 0), 0), 0);
        a.forEach((v) => warn(v.c, 'w.voip'));
        F_(
          'voip-loss',
          a.map((v) => v.c),
          { sub: a[0].c.b, n: re, re, seg, pct: Math.round((re / seg) * 1000) / 10, ws: 'rtp && ' + wip(a[0].c.b) },
        );
      },
    );
    const ji = V.filter((v) => v.s.some((x) => x && (x.jm || 0) > 0.03));
    each(
      ji,
      (v) => v.c.b,
      (a) => {
        a.forEach((v) => warn(v.c, 'w.voip'));
        F_(
          'voip-jit',
          a.map((v) => v.c),
          {
            sub: a[0].c.b,
            max: most(a.flatMap((v) => v.s.map((x) => (x ? x.jm || 0 : 0)))),
            ws: 'rtp && ' + wip(a[0].c.b),
          },
        );
      },
    );
    const tot = (a, b) =>
      V.filter((v) => (v.c.a === a && v.c.b === b && v.s[0]) || (v.c.a === b && v.c.b === a && v.s[1])).length;
    const one = V.filter(
      (v) =>
        !oneway &&
        (v.s[0] ? v.s[0].n >= 100 && !v.s[1] && !tot(v.c.b, v.c.a) : v.s[1].n >= 100 && !tot(v.c.a, v.c.b)) &&
        !isMulti(v.c.b),
    );
    each(
      one,
      (v) => v.c.b,
      (a) => {
        a.forEach((v) => fail(v.c, 'w.voip'));
        F_(
          'voip-oneway',
          a.map((v) => v.c),
          { sub: a[0].c.b, n: a.reduce((s, v) => s + (v.s[0] || v.s[1]).n, 0), ws: 'rtp && ' + wip(a[0].c.b) },
        );
      },
    );
  }
  // slow or silent application
  const DBP = new Set([1433, 1521, 3306, 5432, 6379, 27017]);
  each(T.slow, byS, (a, c0) => {
    const c = a.reduce((m, x) => (x.maxTh > m.maxTh ? x : m));
    F_(DBP.has(c.port) ? 'db-slow' : 'app-slow', a, {
      sev: c.maxTh > 3 ? 'warn' : 'info',
      max: c.maxTh,
      rtt: med(a.map((x) => x.rtt).filter((x) => x != null)),
      url: (c.maxU || c.url || '').slice(0, 70),
      t: P.at(c.maxThI).t - c.maxTh,
      on: least(a.map((x) => P.at(x.maxThI).t - x.maxTh)),
      ws:
        wip(c.b) +
        (c.proto === 'UDP' ? ' && udp.port == ' + c.port : ' && tcp.port == ' + c.port + ' && tcp.time_delta > 1'),
    });
  });
  each(T.nores, byS, (a, c) =>
    F_('app-none', a, { show: a.map((x) => x.reqI), pend: c.pend, url: c.url, t: P.at(c.reqI).t }),
  );
  each(T.empty, byS, (a, c) =>
    F_('app-empty', a, {
      show: a.flatMap((x) => [x.reqI, x.pk.find((i) => P.at(i).dir === 1 && P.at(i).fl & F.FIN)]),
      url: (c.url || '').slice(0, 70),
      t: P.at(c.reqI).t,
      ws: wip(c.b) + ' && tcp.port == ' + c.port + ' && tcp.flags.fin == 1',
    }),
  );
  each(T.cut, byS, (a) => {
    const w = a.reduce((m, x) => (x.cut.left / x.due.cl > m.cut.left / m.due.cl ? x : m));
    F_('http-cut', a, {
      show: a.flatMap((x) => [x.due.i, x.pk.findLast((i) => P.at(i).dir === 1 && P.at(i).pl > 0)]),
      got: w.due.cl - w.cut.left,
      all: w.due.cl,
      url: w.due.url.slice(0, 70),
      by: w.cut.by,
      idle: w.cut.idle,
      t: P.at(w.due.i).t,
      on: least(a.map((x) => P.at(x.due.i).t)),
      ws: wip(w.b) + ' && tcp.port == ' + w.port + ' && http',
    });
  });
  each(T.greet, byS, (a) => {
    const w = a.reduce((m, x) => (x.greet.w > m.greet.w ? x : m));
    const no = a.filter((x) => x.greet.no).length;
    F_('greet-slow', a, {
      show: a.flatMap((x) => [
        x.pk.find((i) => (P.at(i).fl & 18) === 18),
        x.pk.find((i) => P.at(i).dir === 1 && P.at(i).pl > 0),
      ]),
      sev: no || w.greet.w >= 5 ? 'warn' : 'info',
      max: w.greet.w,
      no,
      rtt: med(a.map((x) => x.rtt).filter((x) => x != null)),
      t: w.saT,
      on: least(a.map((x) => x.saT)),
      ws: wip(w.b) + ' && tcp.port == ' + w.port + ' && tcp.time_delta > 1',
    });
  });
  // HTTP by reply
  const HS = (st) =>
    st === 502 || st === 504
      ? 'http-gw'
      : st === 503
        ? 'http-503'
        : st >= 500
          ? 'http-500'
          : st === 407
            ? 'proxy-deny'
            : st === 401 || st === 403
              ? 'http-auth'
              : st === 404
                ? 'http-404'
                : st === 429
                  ? 'http-429'
                  : [413, 414, 431].includes(st)
                    ? 'http-big'
                    : [405, 406, 415].includes(st)
                      ? 'http-method'
                      : st === 408
                        ? 'http-timeout'
                        : st >= 400
                          ? 'http-400'
                          : '';
  const won = new Map();
  for (const [c, i, st, q] of hev) if (st < 400 && q.url) won.set(c.a + '|' + c.b + '|' + q.url, i); // a 401 or 407 that ends in success is how signing in starts
  const hk = (x) => {
    const q = x[3];
    if ((x[2] === 401 || x[2] === 407) && won.get(x[0].a + '|' + x[0].b + '|' + q.url) > x[1]) return '';
    if (q.me === 'CONNECT' && x[2] >= 300) return 'proxy-deny';
    if (q.up && x[2] !== 101 && x[2] >= 200) return 'ws-fail';
    if (q.me === 'OPTIONS' && x[2] >= 400) return 'http-cors';
    return HS(x[2]);
  };
  each(
    hev.map((x) => [...x, hk(x)]).filter((x) => x[4]),
    (x) => x[4] + '|' + byS(x[0]) + '|' + x[2],
    (a) => {
      const [c, i, st, q, k] = a[0];
      if (k === 'http-404' && a.length < 3) return;
      F_(
        k,
        a.map((x) => x[0]),
        {
          show: a.map((x) => x[1]),
          sub: byS(c) + '|' + st,
          n: a.length,
          st,
          url: q.url ? (k === 'proxy-deny' ? q.url : q.me + ' ' + q.url).slice(0, 70) : '',
          t: P.at(i).t,
          ws: (c.proto === 'UDP' ? 'http3.headers.status == ' : 'http.response.code == ') + st + ' && ' + wip(c.b),
        },
      );
    },
  );
  each(
    C.filter((c) => c.rd),
    (c) => c.a + '|' + c.b,
    (a, c) => {
      const n = a.reduce((s, c) => s + c.rd, 0);
      if (n >= 5 && !a.some((c) => c.rd2) && !(landed.get(c.a + '|' + c.b) > most(a.map((c) => c.rdT)))) {
        F_('http-loop', a, {
          n,
          ws:
            c.proto === 'UDP'
              ? 'http3.headers.status >= 300 && http3.headers.status < 400 && ' + wip(c.b)
              : 'http.response.code >= 300 && http.response.code < 400 && ' + wip(c.b),
        });
      }
    },
  );
  each(
    tcp.filter((c) => c.httpq === 1 && c.closed && c.rtt != null && c.st !== 'fail'),
    (c) => c.a + '|' + byS(c),
    (a, c) => {
      if (a.length >= 20) F_('http-noka', a, { rtt: med(a.map((x) => x.rtt)), sub: c.a + '|' + byS(c) });
    },
  );
  each(
    tcp.filter((c) => c.mix),
    byS,
    (a) => F_('tls-mix', a),
  );
  // databases, identity, files, mail, queues
  const AP = (f, id, x = () => ({})) =>
    each(
      app.filter((q) => f(q[0])),
      (q) => byS(q[1]) + '|' + (q[0].code ?? q[0].err ?? ''),
      (a) => {
        const [q, c, i] = a[0];
        F_(
          typeof id === 'function' ? id(q) : id,
          a.map((x) => x[1]),
          {
            show: a.map((x) => x[2]),
            sub: byS(c) + '|' + (q.code ?? ''),
            n: a.length,
            code: q.code ?? '',
            err: q.err || '',
            st: q.st,
            t: P.at(i).t,
            ...x(q, c),
          },
        );
      },
    );
  AP(
    (q) => q.k === 'db',
    (q) => 'db-' + q.cl,
  );
  AP(
    (q) => q.k === 'ldap',
    'ldap-auth',
    () => ({ ws: 'ldap.resultCode != 0' }),
  );
  AP(
    (q) => q.k === 'krb',
    (q) => 'krb-' + q.cl,
    () => ({ ws: 'kerberos.error_code' }),
  );
  AP(
    (q) => q.k === 'radius',
    'radius-rej',
    () => ({ ws: 'radius.code == 3' }),
  );
  AP((q) => q.k === 'rdp', 'rdp-nego');
  AP((q) => q.k === 'iscsi', 'iscsi-login');
  AP(
    (q) => q.k === 'smb' && q.err,
    (q) => 'smb-' + q.cl,
    () => ({ ws: 'smb2.nt_status != 0' }),
  );
  AP(
    (q) => q.k === 'ftp',
    (q) => 'ftp-' + q.cl,
  );
  AP(
    (q) => q.k === 'mail',
    (q) => 'smtp-' + q.cl,
  );
  AP((q) => q.k === 'mbox', 'mail-login');
  AP((q) => q.k === 'amqp', 'amqp-close');
  AP((q) => q.k === 'mqtt', 'mqtt-ref');
  AP(
    (q) => q.k === 'sip',
    'sip-err',
    () => ({ ws: 'sip.Status-Code >= 400' }),
  );
  AP(
    (q) => q.k === 'bgp',
    'bgp',
    (q, c) => ({ sub: q.sub, ws: 'bgp.type == 3' }),
  );
  D.filter((d) => d.sig === 'bgp').forEach((d) => {
    d.p.sub = app.find((q) => q[0].k === 'bgp')[0].sub;
    d.sub = d.p.ip;
  });
  // TLS
  each(
    alerts,
    (x) => x[2].a + '|' + x[0].b,
    (a) => {
      const [c, i, z] = a[0];
      const p = P.at(i);
      const e = z.a;
      const srvSide = p.dir === 1;
      F_(
        e === 'no_application_protocol'
          ? 'tls-alpn'
          : e === 'unrecognized_name'
            ? 'tls-sni'
            : srvSide && /certificate|unknown_ca|access_denied/.test(e)
              ? 'tls-mtls'
              : /ca$|cert/.test(e)
                ? 'tls-cert'
                : 'tls-hs',
        a.map((x) => x[0]),
        {
          show: a.map((x) => x[1]),
          sub: c.nm || c.b,
          err: e,
          who: { k: srvSide ? 'server' : 'client' },
          names: c.al ? c.al.split(',') : [],
          t: p.t,
          ws: 'tls.alert_message.level == 2 && ' + wip(c.b),
        },
      );
    },
  );
  each(
    T.tls,
    (c) => c.b,
    (a, c) => F_('tls-mute', a, { show: a.map((c) => c.chI), sub: c.nm || c.b, ws: wip(c.b) + ' && tls.handshake' }),
  );
  each(
    T.tlsr,
    (c) => c.nm || c.b,
    (a, c) => F_('tls-reset', a, { show: a.map((c) => c.rstI), sub: c.nm || c.b, t: P.at(c.rstI).t }),
  );
  {
    const a = tcp.filter((c) => c.tlsv && c.tlsv < 0x0303);
    if (a.length) {
      F_('tls-old', a, { sub: '', names: uc(a.map((c) => c.nm || c.b)), ws: 'tls.handshake.version < 0x0303' });
    }
  }
  const WK = {
    1: 'NULL-MD5',
    2: 'NULL-SHA',
    4: 'RC4-MD5',
    5: 'RC4-SHA',
    10: '3DES',
    0x3b: 'NULL-SHA256',
    0xc007: 'RC4-SHA',
    0xc011: 'RC4-SHA',
    0xc008: '3DES',
    0xc012: '3DES',
    0x16: '3DES',
    3: 'EXPORT-RC4',
    8: 'EXPORT-DES',
    9: 'DES',
  };
  each(
    tcp.filter((c) => WK[c.cs]),
    (c) => c.nm || c.b,
    (a, c) => F_('tls-weak', a, { sub: c.nm || c.b, err: WK[c.cs], ws: 'tls.handshake.ciphersuite && ' + wip(c.b) }),
  );
  if (!cap.text && cap.t0 > 1e8) {
    each(
      certs,
      (x) => x[0].b + '|' + x[0].cert[1],
      (a) => {
        const [c, i] = a[0];
        const left = (c.cert[1] - cap.t0 - P.at(i).t) / 86400;
        if (left <= 30) {
          F_(
            left < 0 ? 'tls-exp' : 'tls-soon',
            a.map((x) => x[0]),
            {
              show: a.map((x) => x[1]),
              sub: c.nm || c.b,
              date: I18N.iso(c.cert[1]).slice(0, 10),
              dt: c.cert[1],
              days: left < 0 ? Math.ceil(-left) : Math.floor(left),
              t: P.at(i).t,
              ws: 'tls.handshake.certificate && ' + wip(c.b),
            },
          );
        }
      },
    );
  }
  each(
    certs.filter((x) => x[0].cert[2]),
    (x) => x[0].nm || x[0].b,
    (a) =>
      F_(
        'tls-self',
        a.map((x) => x[0]),
        {
          show: a.map((x) => x[1]),
          sub: a[0][0].nm || a[0][0].b,
          t: P.at(a[0][1]).t,
          ws: 'tls.handshake.certificate && ' + wip(a[0][0].b),
        },
      ),
  );
  // DNS
  const Q = (id, a, o = {}) => {
    const x = a[0];
    F_(
      id,
      a.map((y) => y.c),
      {
        proof: a.map((y) => y.i && y.i[0]),
        show: a.map((y) => y.ri ?? y.i[0]),
        sub: x.c.b,
        n: a.length,
        names: uc(a.map((y) => y.q)),
        name: x.q,
        t: x.t,
        ws: 'dns && ' + wip(x.c.b),
        ...o,
      },
    );
  };
  const sB = (x) => x.c.b;
  const speaks = new Set(dnsTx.filter((y) => y.r).map((y) => y.c.b));
  const overTcp = new Set(tcp.filter((c) => c.port === 53).map((c) => c.a + '|' + c.b));
  each(dnsNo, sB, (a, x) =>
    Q('dns-none', a, {
      show: a.flatMap((y) => y.i),
      some: speaks.has(x.c.b) ? 1 : 0,
      ws: 'dns && ' + wip(x.c.b) + ' && !dns.response_in',
    }),
  );
  each(dns6, sB, (a) => Q('dns-aaaa', a, { show: a.flatMap((y) => y.i), ws: 'dns.qry.type == 28' }));
  each(
    dnsBad,
    (x) => (x.rc === 3 || x.rc === 2 ? x.rc : 5) + '|' + x.c.b,
    (a, x) =>
      Q(x.rc === 3 ? 'dns-nx' : x.rc === 2 ? 'dns-fail' : 'dns-refused', a, { ws: 'dns.flags.rcode == ' + x.rc }),
  );
  each(dnsSlow, sB, (a) => {
    const w = a.reduce((m, x) => (x.rt > m.rt ? x : m));
    Q('dns-slow', a, {
      show: a.flatMap((y) => [y.i[0], y.ri]),
      max: w.rt,
      name: w.q,
      t: w.t,
      on: least(a.map((x) => x.t)),
      ws: 'dns.time > 0.5',
    });
  });
  each(
    dnsTx.filter((x) => x.r && !x.rc && x.an === 0 && x.ty === 'A'),
    sB,
    (a) => {
      if (a.length >= 3) Q('dns-empty', a, { ws: 'dns.flags.rcode == 0 && dns.count.answers == 0' });
    },
  );
  each(
    dnsTx.filter((x) => x.r && x.tc && !overTcp.has(x.c.a + '|' + x.c.b)),
    sB,
    (a) => Q('dns-trunc', a, { ws: 'dns.flags.truncated == 1' }),
  );
  {
    const q = new Map();
    for (const x of dnsTx) {
      if (x.r && x.q) {
        const m = q.get(x.q) || { ok: new Map(), nx: new Map() };
        if (x.rc === 3) m.nx.set(x.c.b, x);
        else if (!x.rc && x.an) m.ok.set(x.c.b, x);
        q.set(x.q, m);
      }
    }
    const e = [...q].filter(([, m]) => m.ok.size && [...m.nx.keys()].some((s) => !m.ok.has(s)));
    if (e.length) {
      const [n, m] = e[0];
      Q(
        'dns-split',
        e.flatMap(([, m]) => [...m.nx.values(), ...m.ok.values()]),
        {
          sub: n,
          n: e.length,
          name: n,
          a: [...m.ok.keys()],
          b: [...m.nx.keys()],
          ws: 'dns.qry.name == "' + n.replace(/[^\w.-]/g, '') + '"',
        },
      );
    }
  }
  {
    const okq = new Set(dnsTx.filter((x) => x.r && !x.rc && x.an).map((x) => x.c.a + '|' + x.q));
    const a = dnsBad.filter((x) => {
      if (x.rc !== 3) return false;
      const p = x.q.split('.');
      for (let k = p.length - 1; k >= 2; k--) if (okq.has(x.c.a + '|' + p.slice(0, k).join('.'))) return true;
      return false;
    });
    if (a.length >= 2) Q('dns-search', a, { sub: '', ws: 'dns.flags.rcode == 3' });
  }
  const PUB =
    /^(8\.8\.(8\.8|4\.4)|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9|208\.67\.22[02]\.22[02]|2001:4860:4860::88(88|44)|2606:4700:4700::1(111|001))$/;
  each(
    dnsTx.filter((x) => PUB.test(x.c.b) && priv(x.c.a)),
    sB,
    (a) => Q('dns-public', a, { show: a.map((y) => y.i[0]) }),
  );
  {
    const m = new Map();
    const g = new Map();
    for (const x of dnsTx) {
      const [base, sub] = splitName(x.q);
      if (sub.length >= 25) (m.get(base) || m.set(base, new Map()).get(base)).set(sub, x);
      if (x.rc === 3) {
        if (madeUp(base)) (g.get(x.c.a) || g.set(x.c.a, new Map()).get(x.c.a)).set(base, x);
      }
    }
    for (const [b, u] of m) {
      if (u.size >= 30 && coded([...u.keys()])) {
        Q('dns-tun', [...u.values()], {
          show: [...u.values()].map((y) => y.i[0]),
          sub: b,
          n: u.size,
          name: b,
          ws: 'dns.qry.name contains "' + b.replace(/[^\w.-]/g, '') + '"',
        });
      }
    }
    for (const [a, u] of g) {
      if (u.size >= 20) {
        Q('dns-dga', [...u.values()], {
          sub: a,
          n: u.size,
          names: [...u.keys()],
          ws: wip(a) + ' && dns.flags.rcode == 3',
        });
      }
    }
  }
  // local network
  each(
    arpNo,
    (r) => r.c.b,
    (a) =>
      F_(
        'arp-none',
        a.map((r) => r.c),
        {
          show: a.flatMap((r) => r.i),
          sub: a[0].c.b,
          n: a.reduce((s, x) => s + x.n, 0),
          t: a[0].t,
          ws: 'arp.dst.proto_ipv4 == ' + a[0].c.b,
        },
      ),
  );
  each(
    [...arpReq.values()].filter((r) => r.n && r.c.a !== r.c.b),
    (r) => r.c.a,
    (a) => {
      const no = a.filter((r) => !r.r);
      if (a.length < 20 || no.length < a.length / 2) return;
      for (let i = D.length - 1; i >= 0; i--) {
        if (D[i].sig === 'arp-none' && a.some((r) => r.c.b === D[i].sub)) D.splice(i, 1);
      }
      F_(
        'arp-scan',
        a.map((r) => r.c),
        {
          show: a.map((r) => r.i[0]),
          sub: a[0].c.a,
          n: a.length,
          re: no.length,
          t: a[0].t,
          ws: 'arp.src.proto_ipv4 == ' + a[0].c.a,
        },
      );
    },
  );
  for (const [ip, m] of macs) {
    if (m.set.size > 1 && ip !== '0.0.0.0') {
      const cs = look.arp(ip);
      F_('arp-dup', cs, {
        show: m.i,
        sub: ip,
        sev: m.seq.length > m.set.size ? 'crit' : 'warn',
        ip,
        n: m.set.size,
        macs: [...m.set],
        mac0: [...m.set][0],
        sw: m.seq.length - 1,
        t: P.at(m.i[1]).t,
        ws: 'arp.src.proto_ipv4 == ' + ip,
      });
      for (const c of cs) warn(c, 'w.macdup');
      m.i.slice(1).forEach((i) => (P.at(i).ev = P.at(i).ev || 'arpdup'));
    }
  }
  {
    const by = new Map();
    for (const [ip, m] of macs) {
      if (ip !== '0.0.0.0') for (const x of m.set) (by.get(x) || by.set(x, []).get(x)).push(ip);
    }
    for (const [m, ips] of by) {
      if (ips.length > 1) {
        F_('arp-multi', look.arpOfAll(ips), { sub: m, n: ips.length, mac0: m, ips, ws: 'arp.src.hw_mac == ' + m });
      }
    }
  }
  {
    let m = 0;
    let at = 0;
    for (const [s, n] of bcast) {
      if (n > m) {
        m = n;
        at = s;
      }
    }
    if (m > 500) F_('l2-storm', [], { sub: '', n: m, t: Math.max(0, at), ws: 'eth.dst.ig == 1' });
  }
  if (l2loops.size) {
    const v = [...l2loops.values()];
    F_(
      'l2-loop',
      v.map((x) => C[x.p.c]),
      {
        show: v.flatMap((x) => [x.i, x.p.n]),
        sub: v[0].p.src,
        n: v.length,
        clients: uc(v.map((x) => x.p.src)),
        t: v[0].p.t,
        ws: 'eth.dst.ig == 1',
      },
    );
  }
  {
    const tc = stp.filter((x) => x[0].tc);
    const rv = [...grp(stp, (x) => x[0].v || 0).values()].map((l) => uc(l.map((x) => x[0].root).filter(Boolean)));
    const ro = rv.find((r) => r.length > 1) || rv[0] || [];
    if (tc.length) {
      F_(
        'stp-tc',
        tc.map((x) => C[P.at(x[1]).c]),
        {
          show: tc.map((x) => x[1]),
          sub: '',
          n: tc.length,
          t: P.at(tc[0][1]).t,
          ws: 'stp.flags.tc == 1 || stp.type == 0x80',
        },
      );
    }
    if (ro.length > 1) {
      F_(
        'stp-root',
        stp.map((x) => C[P.at(x[1]).c]),
        {
          show: ro.map((r) => stp.find((x) => x[0].root === r)[1]),
          sub: '',
          n: ro.length,
          names: ro,
          t: P.at(stp.find((x) => x[0].root === ro[1])[1]).t,
          ws: 'stp.root.hw',
        },
      );
    }
  }
  for (const [k, m] of fhrp) {
    if (uc(m.s).length > 1) {
      F_(
        'fhrp',
        m.i.map((i) => C[P.at(i).c]),
        {
          show: m.i,
          sub: k,
          n: m.s.length - 1,
          name: k,
          names: uc(m.s),
          t: P.at(m.i[1]).t,
          ws: /VRRP/.test(k) ? 'vrrp' : 'hsrp',
        },
      );
    }
  }
  if (ras.size > 1) F_('ra-multi', [], { sub: '', n: ras.size, names: [...ras], ws: 'icmpv6.type == 134' });
  each(
    [...ospf],
    (x) => x[1][2],
    (a) => {
      const f = (x) => x[1][0].area + ' ' + x[1][0].hello + '/' + x[1][0].dead;
      if (uc(a.map(f)).length > 1) {
        F_(
          'ospf-mis',
          a.map((x) => C[P.at(x[1][1]).c]),
          {
            show: a.map((x) => x[1][1]),
            sub: '',
            n: a.length,
            names: a.map(
              (x) => x[0] + ': area ' + x[1][0].area + ', hello ' + x[1][0].hello + ' s, dead ' + x[1][0].dead + ' s',
            ),
            ws: 'ospf.msg == 1',
          },
        );
      }
    },
  );
  if (bfd.length) {
    each(
      bfd,
      (x) => x[0].b,
      (a) =>
        F_(
          'bfd-down',
          a.map((x) => x[0]),
          { show: a.map((x) => x[1]), sub: a[0][0].b, n: a.length, t: P.at(a[0][1]).t, ws: 'bfd.sta == 1' },
        ),
    );
  }
  // containers, tunnels and the protocols of proto.js
  {
    const asked = new Set(dnsTx.map((x) => x.c.a + '|' + x.q));
    const K = '.svc.cluster.local';
    const bad = [...dnsBad, ...dnsNo].filter((x) => {
      if (!x.q.endsWith(K)) return false;
      const s = x.q.slice(0, -K.length);
      return x.rc !== 3 || (s.split('.').length === 2 && !asked.has(x.c.a + '|' + s));
    }); // with ndots:5 every outside name is tried here first, and failing is normal
    each(bad, sB, (a, x) =>
      Q('k8s-dns', a, {
        rc: x.r ? RCODE[x.rc] || String(x.rc) : '',
        ws: 'dns.qry.name contains "svc.cluster.local" && (dns.flags.rcode != 0 || !dns.response_in)',
      }),
    );
  }
  const roads = new Set();
  for (const x of C) {
    if (x.vt) {
      roads.add(x.vt[0] + '|' + x.vt[1]);
      if (x.nrep > 0) roads.add('both|' + x.vt[0] + '|' + x.vt[1]);
    }
  }
  each(
    tmo.filter((c) => c.vni !== undefined),
    (c) => c.vni + '|' + c.vt[1],
    (a, c) => {
      const back = roads.has(c.vt[1] + '|' + c.vt[0]) || roads.has('both|' + c.vt[0] + '|' + c.vt[1]);
      F_('pod-none', a, {
        sub: c.vni + '|' + c.vt[1],
        vni: c.vni,
        vt0: c.vt[0],
        vt1: c.vt[1],
        names: uc(a.map((x) => sv(x.b, x.port))),
        back: back ? 1 : 0,
        ws: wip(c.vt[1]) + ' && (vxlan.vni == ' + c.vni + ' || geneve.vni == ' + c.vni + ') && tcp.flags.syn == 1',
      });
    },
  );
  each(
    C.filter((c) => c.vmix),
    (c) => c.vmix.slice(0, 2).sort().join(),
    (a, c) =>
      F_('vni-mix', a, {
        show: a.map((x) => x.vmix[2]),
        sub: c.vmix.slice(0, 2).sort().join(),
        v0: c.vmix[0],
        v1: c.vmix[1],
        t: P.at(c.vmix[2]).t,
        ws: wip(c.a) + ' && ' + wip(c.b) + ' && (vxlan || geneve)',
      }),
  );
  if (tfr >= 3) {
    const p = P.at(tfI);
    F_(
      'vxlan-mtu',
      uc(
        P.filter((x) => x.tf)
          .slice(0, 2000)
          .map((x) => C[x.c]),
      ),
      {
        sub: p.ts + '|' + p.td,
        n: tfr,
        vt0: p.ts,
        vt1: p.td,
        t: p.t,
        ws: 'ip.flags.mf == 1 && ip.proto == 17 && ' + wip(p.ts),
      },
    );
  }
  AP(
    (q) => q.k === 'grpc',
    (q) => 'grpc-' + q.cl,
    (q) => ({ url: q.url }),
  );
  AP(
    (q) => q.k === 'h2',
    (q) => 'h2-' + q.cl,
    (q) => ({ ws: q.m === 'GOAWAY' ? 'http2.goaway.error != 0' : 'http2.rst_stream.error != 0' }),
  );
  AP(
    (q) => q.k === 'kafka',
    (q) => 'kafka-' + q.cl,
    () => ({ ws: 'kafka.error > 0' }),
  );
  AP(
    (q) => q.k === 'nfs',
    (q) => 'nfs-' + q.cl,
    () => ({ ws: 'nfs.status != 0' }),
  );
  AP(
    (q) => q.k === 'ike',
    'ike-prop',
    () => ({ ws: 'isakmp.notify.msgtype' }),
  );
  AP(
    (q) => OT.has(q.k),
    (q) => 'ot-' + q.k,
    (q) => ({
      ws: {
        enip: 'enip.status != 0 || cip.genstat != 0',
        iec104: 'iec60870_asdu.causetx in {44, 45, 46, 47} || iec60870_asdu.nega == 1',
        opcua: 'opcua',
        modbus: 'modbus.exception_code',
        s7: 's7comm.param.errcod != 0 || s7comm.header.errcls != 0',
        dnp3: 'dnp3.al.iin != 0',
        bacnet: 'bacapp.type >= 5',
      }[q.k],
    }),
  );
  each(
    kthr,
    (x) => byS(x[1]),
    (a) => {
      const w = a.reduce((m, x) => (x[0].thr > m[0].thr ? x : m));
      F_(
        'kafka-throttle',
        a.map((x) => x[1]),
        {
          show: a.map((x) => x[2]),
          n: a.length,
          max: w[0].thr,
          t: P.at(w[2]).t,
          on: least(a.map((x) => P.at(x[2]).t)),
          ws: 'kafka.throttle_time > 0',
        },
      );
    },
  );
  each(
    nfsNo,
    (x) => byS(x.c),
    (a) =>
      F_(
        'nfs-none',
        a.map((x) => x.c),
        { show: a.map((x) => x.i), n: a.length, t: a[0].t, ws: 'rpc.msgtyp == 0 && !rpc.repframe && ' + wip(a[0].c.b) },
      ),
  );
  each(
    C.filter((c) => c.q && c.q.vn),
    byS,
    (a, c) =>
      F_('quic-ver', a, {
        show: a.map((x) => x.q.vi),
        sev: a.some((x) => x.q.sh) ? 'info' : 'warn',
        names: c.q.vn,
        ver: c.qv || '?',
        t: P.at(c.q.vi).t,
        ws: 'quic.version == 0',
      }),
  );
  each(
    C.filter((c) => c.q && c.q.retry >= 2),
    byS,
    (a, c) =>
      F_('quic-retry', a, {
        n: a.reduce((s, x) => s + x.q.retry, 0),
        t: P.at(c.q.ri).t,
        ws: 'quic.long.packet_type == 3',
      }),
  );
  each(quicNo, byS, (a) => F_('quic-fail', a, { n: a.reduce((s, x) => s + x.q.ini, 0), ws: 'quic && ' + wip(a[0].b) }));
  each(
    sniw,
    (x) => x[0].nm || x[0].b,
    (a) =>
      F_(
        'tls-sni',
        a.map((x) => x[0]),
        {
          show: a.map((x) => x[1]),
          sub: a[0][0].nm || a[0][0].b,
          sev: 'info',
          err: 'unrecognized_name',
          who: { k: P.at(a[0][1]).dir ? 'server' : 'client' },
          names: [],
          t: P.at(a[0][1]).t,
          ws: 'tls.alert_message.desc == 112',
        },
      ),
  );
  each(
    C.filter((c) => c.al && c.al1 && !c.al.split(',').includes(c.al1)),
    (c) => c.nm || c.b,
    (a, c) =>
      F_('tls-alpn', a, {
        sub: c.nm || c.b,
        err: 'ALPN ' + c.al1,
        who: { k: 'server' },
        names: c.al.split(','),
        ws: 'tls.handshake.extensions_alpn_str && ' + wip(c.b),
      }),
  );
  each(
    certs.filter(
      ([c]) =>
        c.sni &&
        c.cert[3] &&
        c.cert[3].length &&
        !/^[\d.:]+$/.test(c.sni) &&
        !c.cert[3].some((n) => nameFits(n, c.sni)),
    ),
    (x) => x[0].b + '|' + x[0].sni,
    (a) => {
      const [c, i] = a[0];
      a.forEach((x) => warn(x[0], 'w.cert'));
      F_(
        'tls-name',
        a.map((x) => x[0]),
        {
          show: a.map((x) => x[1]),
          sub: c.sni,
          name: c.sni,
          names: c.cert[3],
          t: P.at(i).t,
          ws: 'tls.handshake.certificate && ' + wip(c.b),
        },
      );
    },
  );
  {
    const no = [...nds].filter(([, x]) => x.n >= 3 && !x.na);
    for (const [, x] of no) for (const i of x.i) P.at(i).ev = 'drop';
    if (!oneway) {
      for (const [ip, x] of no) {
        F_(
          'nd-none',
          x.i.map((i) => C[P.at(i).c]),
          { show: x.i, sub: ip, ip, n: x.n, clients: [...x.from], t: x.t, ws: 'icmpv6.nd.ns.target_address == ' + ip },
        );
      }
    }
    for (const [ip, x] of nds) {
      if (x.macs.size > 1 || x.dup !== undefined) {
        F_(
          'nd-dup',
          [...x.macs.values()].map((i) => C[P.at(i).c]),
          {
            show: [...x.macs.values(), x.dup],
            sub: ip,
            ip,
            n: x.macs.size,
            macs: [...x.macs.keys()].concat(x.dad && x.dup !== undefined ? [x.dad.m] : []),
            t: P.at(x.dup ?? [...x.macs.values()][1]).t,
            ws: 'icmpv6.nd.na.target_address == ' + ip,
          },
        );
      }
    }
  }
  {
    const a = [...f6.values()].filter((x) => (x.end < 0 || x.got < x.end) && dur - x.t > 2);
    if (a.length >= 3 && !(capLost >= 5 && capLost > P.length * 0.002)) {
      F_('v6-frag', uc(a.map((x) => C[P.at(x.i).c])), {
        show: a.map((x) => x.i),
        sub: '',
        n: a.length,
        seg: f6.size,
        t: a[0].t,
        ws: 'ipv6.fraghdr',
      });
    }
  }
  each(
    C.filter((c) => c.bo && c.bo[0] && c.bo[1]),
    (c) => [c.a, c.b].sort().join('|'),
    (a) => {
      if (a.length >= 3) {
        F_('bgp-flap', a, { sub: a[0].b, dur: a[a.length - 1].t0 - a[0].t0, ws: 'bgp.type == 1 && ' + wip(a[0].b) });
      }
    },
  );
  {
    const w = [...routes].filter(([, r]) => r.wd);
    const fl = w.filter(([, r]) => r.wd >= 2 && r.up >= 2);
    const gone = w.filter(([, r]) => r.last === 1);
    const a = [...new Set([...fl, ...gone])];
    if (a.length) {
      F_('bgp-wd', uc(a.map((x) => x[1].c)), {
        show: a.map((x) => x[1].i),
        sub: a[0][1].c.b,
        sev: fl.length || gone.length >= 10 ? 'warn' : 'info',
        n: a.length,
        fl: fl.length,
        names: a.map((x) => x[0]),
        t: a[0][1].t,
        ws: 'bgp.update.withdrawn_routes.length > 0 || bgp.update.path_attribute.mp_unreach_nlri',
      });
    }
  }
  for (const r of ike.values()) {
    const s = [...r.init.values()].filter((x) => x.r).length;
    const k = [r.c[0].a, r.c[0].b].sort().join('|');
    if (app.some((q) => q[0].k === 'ike' && r.c.includes(q[1])) || r.authR || r.quick || esp.has(k) || oneway) continue;
    if (s && (r.auth >= 3 || s >= 3)) {
      F_('ike-auth', r.c, { sub: r.c[0].b, n: Math.max(s, r.auth), t: P.at(r.i).t, ws: 'isakmp && ' + wip(r.c[0].b) });
    }
  }
  for (const r of esp.values()) {
    const k = Object.entries(r.n);
    if (k.length === 1 && k[0][1] >= 20 && !oneway && !isMulti(r.c[0].b)) {
      const f = k[0][0];
      const c = r.c[0];
      const to = c.a === f ? c.b : c.a;
      r.c.forEach((c) => fail(c, 'w.onedir'));
      F_('esp-oneway', r.c, { sub: to, n: k[0][1], from: f, to, ws: 'esp && ' + wip(to) });
    }
  }
  each(
    snmp.filter((x) => x[0].cl === 'err'),
    (x) => byS(x[1]) + x[0].err,
    (a) =>
      F_(
        'snmp-err',
        a.map((x) => x[1]),
        { show: a.map((x) => x[2]), n: a.length, err: a[0][0].err, t: P.at(a[0][2]).t, ws: 'snmp.error_status != 0' },
      ),
  );
  each(
    snmp.filter((x) => x[0].cl === 'auth'),
    (x) => byS(x[1]) + x[0].err,
    (a) =>
      F_(
        'snmp-auth',
        a.map((x) => x[1]),
        {
          show: a.map((x) => x[2]),
          n: a.length,
          err: a[0][0].err,
          t: P.at(a[0][2]).t,
          ws: 'snmp.report_element || snmp.data == 8',
        },
      ),
  );
  // DHCP and time
  {
    const no = [...dhcp.values()].filter((x) => x.m.has('Discover') && !x.m.has('Offer') && dur - x.t > 2);
    if (no.length) {
      no.forEach((x) => {
        fail(x.c, 'w.dhcpno');
        x.i.forEach((i) => (P.at(i).ev = 'drop'));
      });
      F_(
        'dhcp-none',
        no.map((x) => x.c),
        { show: no.flatMap((x) => x.i), sub: '', n: no.length, t: no[0].t, ws: 'dhcp' },
      );
    }
    const ev = (m, id, o) => {
      const a = dhcpEv.filter((x) => x[0].m === m);
      if (a.length) {
        F_(
          id,
          a.map((x) => C[x[1].c]),
          {
            show: a.map((x) => x[2]),
            sub: '',
            n: a.length,
            names: uc(a.map((x) => x[0].sv || x[1].src)),
            t: a[0][1].t,
            ws: 'dhcp.option.dhcp == ' + o,
          },
        );
      }
    };
    ev('NAK', 'dhcp-nak', 6);
    ev('Decline', 'dhcp-dec', 4);
    const rg = [...dhcp.values()].filter((x) => x.of && x.of.size > 1);
    if (rg.length) {
      F_(
        'dhcp-rogue',
        rg.map((x) => x.c),
        {
          show: rg.flatMap((x) => x.i.filter((i) => P.at(i).app.m === 'Offer')),
          sub: '',
          n: rg.length,
          names: uc(rg.flatMap((x) => [...x.of])),
          t: rg[0].t,
          ws: 'dhcp.option.dhcp == 2',
        },
      );
    }
  }
  {
    const a = C.filter((c) => /^169\.254\./.test(c.a));
    if (a.length) F_('apipa', a, { sub: '', n: uc(a.map((c) => c.a)).length, ws: 'ip.src == 169.254.0.0/16' });
  }
  {
    const u = ntp.filter((x) => x[0].st === 0 || x[0].st >= 16 || x[0].li === 3);
    if (u.length) {
      F_(
        'ntp-bad',
        u.map((x) => C[x[1].c]),
        {
          show: u.map((x) => x[2]),
          sub: u[0][1].src,
          ip: u[0][1].src,
          n: u.length,
          st: u[0][0].st,
          t: u[0][1].t,
          ws: 'ntp.stratum == 0 || ntp.stratum == 16',
        },
      );
    }
    const o = ntp.filter(
      (x) => x[0].tx > 1e9 && x[0].st > 0 && x[0].st < 16 && Math.abs(x[0].tx - (cap.t0 + x[1].t)) > 2,
    );
    if (o.length && !cap.text) {
      F_(
        'ntp-off',
        o.map((x) => C[x[1].c]),
        {
          show: o.map((x) => x[2]),
          sub: o[0][1].src,
          ip: o[0][1].src,
          n: o.length,
          max: Math.abs(o[0][0].tx - (cap.t0 + o[0][1].t)),
          t: o[0][1].t,
          ws: 'ntp',
        },
      );
    }
  }
  // a company or a university may use public addresses inside. What shows it is ARP or neighbor discovery, or the TTL: this machine is next to the capture and the other one is some routers away
  const own = new Set();
  const net = (ip) => (v6(ip) ? ip.split(':').slice(0, 3).join(':') : ip.split('.').slice(0, 2).join('.'));
  for (const ip of macs.keys()) if (!priv(ip)) own.add(ip);
  for (const [ip, x] of nds) if (x.na && !priv(ip)) own.add(ip);
  for (const c of tcp) {
    const a = hop(c.ttl[0]);
    const b = hop(c.ttl[1]);
    if (
      a !== null &&
      b !== null &&
      !priv(c.a) &&
      !priv(c.b) &&
      a <= 3 &&
      b >= a + 3 &&
      b >= 4 &&
      net(c.a) !== net(c.b)
    ) {
      own.add(c.a);
    }
  }
  const inside = (ip) => priv(ip) || own.has(ip);
  const out = (c) => inside(c.a) && !inside(c.b) && !isMulti(c.b) && !(own.has(c.a) && net(c.a) === net(c.b));
  // security and forensics
  {
    const L = new Set([21, 22, 23, 3389, 5900]);
    each(
      tcp.filter(
        (c) => L.has(c.port) && c.saT !== undefined && c.t1 - c.t0 < 15 && c.bytes < 20000 && (c.closed || c.rst),
      ),
      (c) => c.a + '|' + byS(c),
      (l, c) => {
        // ten in half an hour. A task that opens one now and then, all day long, is not somebody guessing
        const on = new Set();
        l.sort((x, y) => x.t0 - y.t0);
        for (let i = 9; i < l.length; i++) {
          if (l[i].t0 - l[i - 9].t0 <= 1800) for (let k = i - 9; k <= i; k++) on.add(l[k]);
        }
        const a = [...on];
        if (a.length) {
          F_('brute', a, {
            sub: c.a + '|' + byS(c),
            dur: a[a.length - 1].t1 - a[0].t0,
            ws: wip(c.a) + ' && ' + wip(c.b) + ' && tcp.port == ' + c.port,
          });
        }
      },
    );
  }
  if (odd.length) {
    const [, i] = odd[0];
    F_(
      'scan-flag',
      odd.map((x) => x[0]),
      {
        proof: odd.map((x) => x[1]),
        sub: P.at(i).src,
        n: odd.length,
        cl0: P.at(i).src,
        t: P.at(i).t,
        ws: 'tcp.flags == 0 || (tcp.flags.syn == 1 && tcp.flags.fin == 1) || tcp.flags == 0x29',
      },
    );
  }
  each(
    tcp.filter((c) => out(c) && c.synT !== undefined && c.st !== 'fail'),
    (c) => c.a + '|' + byS(c),
    (a, c) => {
      if (a.length < 8) return;
      const t = a.map((x) => x.synT).sort((x, y) => x - y);
      const g = t.slice(1).map((x, i) => x - t[i]);
      const m = med(g);
      if (m < 4) return;
      const dev = med(g.map((x) => Math.abs(x - m)));
      if (dev / m < 0.08 && g.filter((x) => Math.abs(x - m) < m * 0.25).length >= g.length * 0.8) {
        F_('beacon', a, {
          sub: c.a + '|' + byS(c),
          gap: m,
          ws: wip(c.a) + ' && ' + wip(c.b) + ' && tcp.flags.syn == 1',
        });
      }
    },
  );
  // HTTP/3 goes in QUIC, over UDP, and counts the same. Uploads are added up by name, because one service answers at many addresses. What has no name, or was too little by name, is added up by address
  {
    const done = new Set();
    const vol = (c, d) => (c.s ? c.s[d].bytes : c.pb[d]);
    const onPort = (l) => {
      const k = uc(l.map((x) => x.proto.toLowerCase() + '.port == ' + x.port));
      return k.length > 1 ? '(' + k.join(' || ') + ')' : k[0];
    };
    const big = (a, c) => {
      const up = a.reduce((s, x) => s + vol(x, 0), 0);
      const dn = a.reduce((s, x) => s + vol(x, 1), 0);
      if (up < 1e7 || up < dn * 20) return;
      a.forEach((x) => done.add(x));
      const ips = uc(a.map((x) => x.b));
      const n = (c.sni || c.nm || '').toLowerCase();
      F_('exfil', a, {
        sub: c.a + '|' + (ips.length > 1 ? n + '|' + c.port : byS(c)),
        vol: up,
        rec: dn,
        ...(ips.length > 1
          ? {
              svc: n + ':' + c.port + ' (' + ips.join(', ') + ')',
              ws:
                wip(c.a) +
                ' && (' +
                ips
                  .slice(0, 8)
                  .map((i) => wip(i))
                  .join(' || ') +
                ') && ' +
                onPort(a),
            }
          : {}),
      });
    };
    const o = C.filter((c) => (c.proto === 'TCP' || (c.proto === 'UDP' && (c.q || c.port === 443))) && out(c));
    each(
      o.filter((c) => c.sni || c.nm),
      (c) => c.a + '|' + (c.sni || c.nm).toLowerCase() + '|' + c.port,
      big,
    );
    each(
      o.filter((c) => !done.has(c)),
      (c) => c.a + '|' + byS(c),
      big,
    );
    // the same in small pieces: many short uploads to one service for an hour or more, or an hour of uploads shared among several services. Each connection is told only once
    const up = (l) => l.reduce((s, x) => s + vol(x, 0), 0);
    const dn = (l) => l.reduce((s, x) => s + vol(x, 1), 0);
    const base = (c) => {
      const n = (c.sni || c.nm || '').toLowerCase();
      return n ? splitName(n)[0] : c.b;
    };
    const wsOf = (l) =>
      wip(l[0].a) +
      ' && (' +
      uc(l.map((x) => x.b))
        .slice(0, 8)
        .map((i) => wip(i))
        .join(' || ') +
      ')';
    each(
      o.filter((c) => !done.has(c)),
      (c) => c.a + '|' + (c.sni || c.nm || c.b).toLowerCase() + '|' + c.port,
      (a, c) => {
        if (a.length < 12) return;
        const l = a.filter((x) => vol(x, 0) >= 2e4 && vol(x, 0) < 2e6);
        const v = up(l);
        const d = dn(l);
        if (l.length < 12 || v < 1e7 || v < d * 5) return;
        const t = l.map((x) => x.t0).sort((p, q) => p - q);
        const span = t[t.length - 1] - t[0];
        if (span < 3600) return;
        l.forEach((x) => done.add(x));
        F_('exfil', l, {
          sub: c.a + '|' + (c.sni || c.nm || c.b) + '|' + c.port,
          svc: (c.sni || c.nm || c.b) + ':' + c.port,
          vol: v,
          rec: d,
          slow: l.length,
          span,
          sev: 'info',
          lo: 1,
          ws: wsOf(l),
        });
      },
    );
    each(
      o.filter((c) => !done.has(c) && vol(c, 0) >= 1e5 && vol(c, 0) >= vol(c, 1) * 5),
      (c) => c.a,
      (a) => {
        if (a.length < 5) return;
        a = [...a].sort((p, q) => p.t0 - q.t0);
        let i = 0;
        let w = null;
        const S = new Map();
        let all = 0;
        for (const x of a) {
          S.set(base(x), (S.get(base(x)) || 0) + vol(x, 0));
          all += vol(x, 0);
          while (x.t0 - a[i].t0 > 3600) {
            const y = a[i++];
            const n = S.get(base(y)) - vol(y, 0);
            if (n > 0) {
              S.set(base(y), n);
            } else {
              S.delete(base(y));
            }
            all -= vol(y, 0);
          }
          const v = [...S.values()];
          const n = v.filter((z) => z >= 1e6).length;
          if (n >= 5 && all >= 2e7 && Math.max(...v) <= all * 0.7 && (!w || all > w.all)) {
            w = { all, n, from: a[i].t0, to: x.t0 };
          }
        }
        if (!w) return;
        const l = a.filter((x) => x.t0 >= w.from && x.t0 <= w.to);
        const nm = new Map();
        for (const x of l) nm.set(base(x), (nm.get(base(x)) || 0) + vol(x, 0));
        const top = [...nm]
          .sort((p, q) => q[1] - p[1])
          .slice(0, 6)
          .map((z) => z[0]);
        F_('exfil', l, {
          sub: l[0].a + '|many',
          svc: top.join(', '),
          vol: w.all,
          rec: dn(l),
          many: w.n,
          sev: 'info',
          lo: 1,
          ws: wsOf(l),
        });
      },
    );
  }
  {
    const L = new Set([135, 139, 445, 3389, 5985, 5986]);
    each(
      tcp.filter((c) => L.has(c.port) && c.saT !== undefined && priv(c.b)),
      (c) => c.a,
      (a, c) => {
        const h = uc(a.map((x) => x.b));
        if (h.length >= 5) {
          F_('lateral', a, {
            sub: c.a,
            hosts: h.length,
            n: a.length,
            ports: uc(a.map((x) => x.port)),
            names: h,
            ws: wip(c.a, 'src') + ' && tcp.flags.syn == 1',
          });
        }
      },
    );
  }
  each(
    tree,
    (x) => x[1].a,
    (a) =>
      F_(
        'smb-admin',
        a.map((x) => x[1]),
        {
          proof: a.map((x) => x[2]),
          sub: a[0][1].a,
          srv: uc(a.map((x) => nm(x[1].b))),
          n: a.length,
          err: uc(a.map((x) => x[0].adm)),
          t: P.at(a[0][2]).t,
          ws: 'smb2.tree || smb2.filename || dcerpc',
        },
      ),
  );
  each(
    C.filter((c) => c.exe),
    (c) => c.b,
    (a, c) => {
      const q = asked(P.at(c.exe[0]), 'exe');
      F_('exe-http', a, {
        proof: a.flatMap((x) => x.exe),
        sub: c.b,
        n: a.reduce((s, x) => s + x.exe.length, 0),
        url: ((q && q.url) || c.url || '').slice(0, 80),
        t: P.at(c.exe[0]).t,
        ws: (c.proto === 'UDP' ? 'http3' : 'http') + ' && ' + wip(c.b),
      });
    },
  );
  each(
    C.filter((c) => c.atk),
    (c) => c.a + '|' + c.b,
    (a, c) => {
      const p = P.at(c.atk[0]);
      const q = asked(p, 'atk');
      F_('web-attack', a, {
        show: a.flatMap((x) => x.atk),
        sub: c.a + '|' + c.b,
        n: a.reduce((s, x) => s + x.atk.length, 0),
        url: (q.me + ' ' + q.url).slice(0, 90),
        t: p.t,
        ws: (c.proto === 'UDP' ? 'http3.headers.method' : 'http.request') + ' && ' + wip(c.a),
      });
    },
  );
  each(
    mine,
    (x) => x[0].a,
    (a) =>
      F_(
        'miner',
        a.map((x) => x[0]),
        { proof: a.map((x) => x[1]), sub: a[0][0].a, n: a.length, t: P.at(a[0][1]).t },
      ),
  );
  // a large ping repeats its filling, and the reply returns it. In a tunnel the content changes. Without the content, the size is all there is
  each(
    C.filter(
      (c) =>
        c.ec &&
        c.ec.length >= 20 &&
        c.pz > 200 &&
        !priv(c.b) &&
        (!c.en || c.eh.size >= Math.max(5, c.en * 0.2) || c.ed >= 5),
    ),
    (c) => c.b,
    (a, c) =>
      F_('icmp-tun', a, {
        sub: c.b,
        n: a.reduce((s, x) => s + x.ec.length, 0),
        size: most(a.map((x) => x.pz)),
        ws: v6(c.b) ? 'icmpv6.type in {128, 129} && ipv6.plen > 200' : 'icmp && data.len > 200',
      }),
  );
  {
    const a = tcp.filter((c) => c.basic !== undefined);
    if (a.length) {
      F_('clear-auth', a, {
        show: a.map((c) => c.basic),
        sub: '',
        names: uc(a.map((c) => c.nm || c.b)),
        t: P.at(a[0].basic).t,
        ws: 'http.authbasic',
      });
    }
  }
  // a token goes in every request, so one conversation is enough. The metadata of a cloud machine never leaves it
  {
    const a = tcp.filter((c) => c.tok && !/^(169\.254\.|127\.)|^::1$/.test(c.b) && c.a !== c.b);
    each(a, byS, (l) => {
      const k = uc(l.flatMap((c) => c.tok.map((x) => x[0])));
      const W = { Bearer: 'http.authorization' };
      F_('clear-token', l, {
        show: l.flatMap((c) => c.tok.map((x) => x[1])),
        how: k,
        n: l.reduce((s, c) => s + c.tok.length, 0),
        t: P.at(l[0].tok[0][1]).t,
        ws:
          wip(l[0].b) +
          ' && (' +
          k
            .map(
              (x) =>
                W[x] ||
                (x[1] === '-'
                  ? 'http.request.line matches "(?i)^' + x + ':"'
                  : 'http.request.uri matches "(?i)[?&]' + x + '="'),
            )
            .join(' || ') +
          ')',
      });
    });
  }
  {
    const a = tcp.filter((c) => c.form);
    if (a.length) {
      F_('clear-form', a, {
        show: a.flatMap((c) => c.form),
        sub: '',
        n: a.reduce((s, c) => s + c.form.length, 0),
        names: uc(a.map((c) => c.nm || c.b)),
        t: P.at(a[0].form[0]).t,
        ws: 'http.request.method == "POST"',
      });
    }
  }
  each(
    simple,
    (x) => x[0].b,
    (a) =>
      F_(
        'clear-ldap',
        a.map((x) => x[0]),
        { show: a.map((x) => x[1]), sub: a[0][0].b, n: a.length, t: P.at(a[0][1]).t, ws: 'ldap.simple' },
      ),
  );
  {
    const a = tcp.filter((c) => c.saT !== undefined && (c.port === 23 || c.port === 21));
    if (a.length) F_('clear-proto', a, { sub: '', names: uc(a.map((c) => sv(c.b, c.port))), ws: 'telnet || ftp' });
  }
  {
    const a = app.filter((x) => x[0].k === 'smb' && x[0].v === 1 && (!x[0].neg || P.at(x[2]).dir === 1));
    if (a.length) {
      F_(
        'smb1',
        a.map((x) => x[1]),
        {
          show: a.map((x) => x[2]),
          sub: '',
          n: a.length,
          names: uc(a.map((x) => x[1].b)),
          t: P.at(a[0][2]).t,
          ws: 'smb',
        },
      );
    }
  }
  each(
    ntlm,
    (x) => x[0].a,
    (a) =>
      F_(
        'ntlm',
        a.map((x) => x[0]),
        {
          show: a.map((x) => x[1]),
          sub: a[0][0].a,
          srv: uc(a.map((x) => nm(x[0].b))),
          n: a.length,
          t: P.at(a[0][1]).t,
          ws: 'ntlmssp',
        },
      ),
  );
  each(
    app.filter((x) => x[0].k === 'snmp'),
    (x) => x[1].b,
    (a) =>
      F_(
        'snmp-weak',
        a.map((x) => x[1]),
        {
          show: a.map((x) => x[2]),
          sub: a[0][1].b,
          n: a.length,
          err: a[0][0].weak,
          t: P.at(a[0][2]).t,
          ws: 'snmp.community',
        },
      ),
  );
  if (llm >= 3) {
    F_(
      'llmnr',
      C.filter((c) => c.port === 5355),
      { sub: '', n: llm, ws: 'llmnr' },
    );
  }
  {
    const weak = new Set(app.filter((x) => x[0].k === 'snmp').map((x) => x[1].b));
    const a = C.filter((c) => (c.snmp === '1' || c.snmp === '2c') && !weak.has(c.b));
    if (a.length) {
      F_('snmp-clear', a, { sub: '', names: uc(a.map((c) => c.b)), ver: a[0].snmp, ws: 'snmp.version < 3' });
    }
  }
  // Active Directory, answers of DNS and industrial networks
  each(
    roast,
    (x) => x[1].a,
    (a) => {
      const s = uc(a.map((x) => x[0].sn));
      if (s.length >= 5) {
        F_(
          'krb-roast',
          a.map((x) => x[1]),
          {
            proof: a.map((x) => x[2]),
            sub: a[0][1].a,
            n: s.length,
            names: s,
            user: a[0][0].cn || '?',
            t: P.at(a[0][2]).t,
            ws: 'kerberos.msg_type == 13 && kerberos.etype == 23 && ' + wip(a[0][1].a),
          },
        );
      }
    },
  );
  each(
    noPre,
    (x) => x[1].b,
    (a) =>
      F_(
        'krb-asrep',
        a.map((x) => x[1]),
        {
          proof: a.map((x) => x[2]),
          sub: a[0][1].b,
          n: uc(a.map((x) => x[0].cn)).length,
          names: uc(a.map((x) => x[1].asq.cn)),
          t: P.at(a[0][2]).t,
          ws: 'kerberos.msg_type == 11',
        },
      ),
  );
  each(
    app.filter((x) => x[0].k === 'krb' && [6, 18, 24].includes(x[0].code)),
    (x) => x[1].a,
    (a) => {
      const u = uc(a.map((x) => (x[1].asq && x[1].asq.cn) || '').filter(Boolean));
      if (u.length >= 8) {
        F_(
          'krb-spray',
          a.map((x) => x[1]),
          {
            proof: a.map((x) => x[2]),
            sub: a[0][1].a,
            n: a.length,
            users: u.length,
            names: u,
            t: P.at(a[0][2]).t,
            ws: 'kerberos.error_code in {6, 18, 24} && ' + wip(a[0][1].a),
          },
        );
      }
    },
  );
  each(
    app.filter((x) => x[0].k === 'smb' && x[0].cl === 'logon'),
    (x) => x[1].a,
    (a) => {
      const u = uc(a.flatMap((x) => [...(x[1].nf || [])]).filter(Boolean));
      if (a.length >= 10 || u.length >= 5) {
        F_(
          'ntlm-spray',
          a.map((x) => x[1]),
          {
            proof: a.map((x) => x[2]),
            sub: a[0][1].a,
            n: a.length,
            users: u.length,
            names: u,
            t: P.at(a[0][2]).t,
            ws: 'smb2.nt_status == 0xc000006d && ' + wip(a[0][1].a),
          },
        );
      }
    },
  );
  each(
    ntl,
    (x) => x[1].a,
    (a) =>
      F_(
        'ntlm-v1',
        a.map((x) => x[1]),
        {
          show: a.map((x) => x[2]),
          sub: a[0][1].a,
          n: a.length,
          user: a[0][0].user || '?',
          t: P.at(a[0][2]).t,
          ws: 'ntlmssp.ntlmclientchallenge || ntlmssp.auth.ntresponse',
        },
      ),
  );
  each(
    copies,
    (x) => x[2].b,
    (a) => {
      const [z, ans, c, i] = a[0];
      F_(
        'dns-poison',
        a.map((x) => x[2]),
        {
          show: a.flatMap((x) => [x[0].ri, x[3]]),
          sub: c.b,
          n: a.length,
          name: z.q,
          a: z.ans,
          b: ans,
          t: P.at(i).t,
          ws: 'dns.flags.response == 1 && dns.qry.name == "' + z.q.replace(/[^\w.-]/g, '') + '"',
        },
      );
    },
  );
  {
    const m = new Map();
    const none = (ip) => /^(0\.|127\.)|^::1?$/.test(ip);
    for (const x of dnsTx) {
      if (x.r && !x.rc && x.ans) {
        for (const ip of x.ans) {
          if (!none(ip)) {
            const y = m.get(x.q) || { in: new Set(), out: new Set(), x: [] };
            (priv(ip) ? y.in : y.out).add(ip);
            y.x.push(x);
            m.set(x.q, y);
          }
        }
      }
    }
    const a = [...m].filter(([, y]) => y.in.size && y.out.size);
    if (a.length) {
      Q(
        'dns-mixed',
        a.flatMap(([, y]) => y.x),
        {
          sub: a[0][0],
          n: a.length,
          name: a[0][0],
          a: [...a[0][1].in],
          b: [...a[0][1].out],
          ws: 'dns.qry.name == "' + a[0][0].replace(/[^\w.-]/g, '') + '"',
        },
      );
    }
  }
  each(
    otw,
    (x) => x[1].a + '|' + byS(x[1]),
    (a) =>
      F_(
        'ot-write',
        a.map((x) => x[1]),
        {
          show: a.map((x) => x[2]),
          sub: a[0][1].a + '|' + byS(a[0][1]),
          n: a.length,
          names: uc(a.map((x) => x[0].wr)),
          t: P.at(a[0][2]).t,
          ws:
            wip(a[0][1].a, 'src') +
            ' && ' +
            {
              modbus: 'modbus.func_code in {5, 6, 15, 16, 22, 23}',
              s7: 's7comm.param.func in {5, 26, 27, 40, 41}',
              dnp3: 'dnp3.al.func in {3, 4, 5, 6, 13, 14, 16, 18}',
              bacnet: 'bacapp.confirmed_service in {15, 16, 17, 20}',
              enip: 'cip.service in {2, 4, 5, 6, 7, 16, 77, 78, 83}',
              iec104: 'iec60870_asdu.typeid in {45, 46, 47, 48, 49, 50, 51, 58, 59, 60, 61, 62, 63, 64, 105}',
            }[a[0][0].k],
        },
      ),
  );
  {
    const net = (ip) => (ip.includes(':') ? ip.split(':').slice(0, 4).join(':') : ip.replace(/\.\d+$/, '')); // two public numbers of one local network do not cross the Internet
    each(
      C.filter((c) => c.ot && !isMulti(c.b) && (!priv(c.a) || !priv(c.b)) && net(c.a) !== net(c.b)),
      byS,
      (a, c) => F_('ot-public', a, { names: uc(a.map((x) => (priv(x.a) ? x.b : x.a))), proto: c.ot.toUpperCase() }),
    );
  }
  {
    const a = [];
    for (let i = 0; i < P.length; i++) {
      const q = P.at(i).app;
      if (q && q.k === 'dns' && !q.qr && /^wpad(\.|$)/i.test(q.q)) a.push(i);
    }
    if (a.length) {
      F_(
        'wpad',
        a.map((i) => C[P.at(i).c]),
        { show: a, sub: '', n: a.length, t: P.at(a[0]).t, ws: 'dns.qry.name contains "wpad"' },
      );
    }
  }
  each(
    ssh,
    (x) => byS(x[0]),
    (a) =>
      F_(
        'ssh-odd',
        a.map((x) => x[0]),
        { show: a.map((x) => x[1]), t: P.at(a[0][1]).t },
      ),
  );

  AP(
    (q) => q.k === 'rst',
    'rst-why',
    () => ({ ws: 'tcp.flags.reset == 1 && tcp.len > 0' }),
  );
  {
    const one = (id, ws, f) => {
      for (const l of grp(
        app.filter(f),
        (q) => P.at(q[2]).src + '|' + (q[0].file || q[0].path || '') + q[0].code,
      ).values()) {
        const [q, , i] = l[0];
        const p = P.at(i);
        F_(
          id,
          l.map((v) => v[1]),
          {
            show: l.map((v) => v[2]),
            sub: p.src + '|' + (q.file || q.path || '') + q.code,
            ip: p.src,
            srv: nm(p.src),
            cl0: p.dst,
            clients: uc(l.map((v) => P.at(v[2]).dst)),
            n: l.length,
            code: q.code,
            err: q.err,
            url: q.file || q.path || '',
            t: p.t,
            ws,
          },
        );
      }
    }; // the answer may leave from another port, so the server is who sent it
    one('tftp-err', 'tftp.opcode == 5', (q) => q[0].k === 'tftp');
    one('rpc-port', 'portmap', (q) => q[0].k === 'rpc' && q[0].cl === 'port');
    one('nfs-mount', 'mount', (q) => q[0].k === 'rpc' && q[0].cl === 'mount');
  }
  finds({
    P,
    C,
    D,
    B,
    tcp,
    cap,
    F_,
    feat,
    uc,
    wip,
    byS,
    nm,
    sv,
    priv,
    isMulti,
    dur,
    hev,
    dnsTx,
    names,
    macs,
    oneway,
    quiet,
    fail,
    fwd,
    otw,
    inScan,
    app,
    alerts,
    near,
    look,
    ntlm: new Set(ntlm.map((x) => x[0])),
  });
  signs({ tcp, accts, F_, priv, wip, uc, med, dur, D });
  explainKnown(D, C, known); // before the signs of each host are added up
  const risk = riskOf(D, C, inside);
  for (const h of risk) {
    if (h.steps.length >= 3) {
      F_(
        'host-risk',
        uc(h.s.flatMap((s) => [...s.d.convs].slice(0, 1000)))
          .slice(0, 5000)
          .map((i) => C[i])
          .filter((c) => c.a === h.ip || c.b === h.ip),
        {
          sub: h.ip,
          cl0: h.ip,
          n: h.s.length,
          steps: h.steps.length,
          sigs: uc(h.s.map((s) => s.d.sig)),
          t: h.s[0].t,
          ws: wip(h.ip),
        },
      );
    }
  }

  const SV = { crit: 0, warn: 1, info: 2 };
  const hot = new Set(
    risk
      .filter((h) => h.lv > 1)
      .flatMap((h) => [...h.s.map((s) => s.d), ...D.filter((d) => d.sig === 'host-risk' && d.sub === h.ip)]),
  );
  D.sort((a, b) => SV[a.sev] - SV[b.sev] || hot.has(b) - hot.has(a) || SIG[a.sig].step - SIG[b.sig].step || b.n - a.n);
  D.forEach((d, i) => (d.id = i));
  for (const h of risk) h.s = h.s.map(({ d, ...s }) => ({ ...s, d: d.id }));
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

  /* ---- how sure: starts at what the signature can prove, then the evidence of this capture moves it ---- */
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
  prove(D, C, P);

  /* ---- capture quality ---- */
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
