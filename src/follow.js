/* The first reading: every packet once, in order. What each message changes in what is known about its conversation and about the network. */

/** Reads every packet once, in order, and keeps what the detectors ask about: conversations, names, hosts and events. */
function follow(x) {
  const { cap, prog, P } = x;
  const C = [];
  const cur = new Map();
  const names = new Map();
  const macs = new Map();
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
  /** What every packet adds to the counts, and the copies of one that was already seen. */
  function countPacket(p, i) {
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
  }

  /** The messages of the local network, which belong to no conversation. */
  function linkPacket(p, i) {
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
  }

  /** A long time with nothing, and what happened after it. */
  function silence(p, c, d, quiet) {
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
  }

  /** The three packets that open a connection, and how long they took. */
  function opening(p, c, syn, d) {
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
  }

  /** The window: how much of it is in use, and whether it shrinks. */
  function room(p, i, c, d, S, O) {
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
      const w = O.w * (c.opt[0].ws !== undefined && c.opt[1].ws !== undefined ? 1 << Math.min(14, c.opt[1 - d].ws) : 1);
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
  }

  /** Data: new, repeated, out of order, or only to keep the connection alive. */
  function data(p, c, d, S, O, quiet) {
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
  }

  /** What each side confirmed, and what it asks for again. */
  function confirm(p, i, c, d, S, O, quiet, seg, end) {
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
  }

  /** The time with a full receiver, and the time until the reply. */
  function waits(p, i, c, d, S) {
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
  }

  /** Who ended the connection, and whether a question was left without an answer. */
  function closing(p, i, c, d, S, O) {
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
  }

  /** What the application said in this packet. */
  function messages(p, i, c, d) {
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
  }

  /** One TCP packet: the state of each side, what was confirmed, repeated, lost or late. */
  function tcpPacket(p, i) {
    let c;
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
      return null; // a copy says nothing new about the conversation
    }
    S.recent.push([sig, p.t]);
    if (S.recent.length > 12) S.recent.shift();
    feat.add('tcp');
    if (p.pl > 0) feat.add('tcpdata');
    const quiet = c.pk.length ? p.t - c.t1 : 0;
    silence(p, c, d, quiet);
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
    opening(p, c, syn, d);
    room(p, i, c, d, S, O);
    data(p, c, d, S, O, quiet);
    confirm(p, i, c, d, S, O, quiet, seg, end);
    waits(p, i, c, d, S);
    closing(p, i, c, d, S, O);
    messages(p, i, c, d);
    return c;
  }

  /** One UDP packet: the question, its answer, and what the protocol says. */
  function udpPacket(p, i) {
    let c;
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
    return c;
  }

  /** One ICMP packet: a ping, or the news about the packet of somebody else. */
  function icmpPacket(p, i) {
    let c;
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
    return c;
  }

  /** One ARP packet: who has this address, and who answers. */
  function arpPacket(p, i) {
    let c;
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
    return c;
  }

  /** What goes over IP or over the cable without ports. */
  function otherPacket(p, i) {
    let c;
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
    return c;
  }

  /** What the packet adds to its conversation, whatever the protocol. */
  function addPacket(p, i, c) {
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

  for (let i = 0; i < P.length; i++) {
    const p = P.at(i);
    p.ev = '';
    if (prog && i % 50000 === 0) prog(i / P.length);
    countPacket(p, i);
    linkPacket(p, i);
    if (p.v6) feat.add('v6');
    const c =
      p.proto === 'TCP'
        ? tcpPacket(p, i)
        : p.proto === 'UDP'
          ? udpPacket(p, i)
          : p.proto === 'ICMP'
            ? icmpPacket(p, i)
            : p.proto === 'ARP'
              ? arpPacket(p, i)
              : otherPacket(p, i);
    if (!c) continue;
    addPacket(p, i, c);
  }
  return {
    C,
    names,
    macs,
    dupCap,
    dataSeg,
    retxSeg,
    sealed,
    biggest,
    missed,
    jumped,
    tso,
    app,
    hev,
    ras,
    ospf,
    bfd,
    ssh,
    mine,
    tree,
    ntlm,
    simple,
    certs,
    stp,
    fhrp,
    ntp,
    redir,
    bcast,
    neigh,
    dhcpEv,
    rloops,
    l2loops,
    odd,
    feat,
    hostHops,
    hostMac,
    sumBy,
    ce,
    bad,
    frags,
    llm,
    snmp,
    kthr,
    otw,
    sniw,
    roast,
    noPre,
    ntl,
    rpc,
    nds,
    fwd,
    f6,
    ike,
    esp,
    routes,
    copies,
    tfr,
    tfI,
    landed,
    dnsTx,
    arpReq,
    dhcp,
    icmpErr,
    alerts,
    near,
    accts,
    B,
  };
}
