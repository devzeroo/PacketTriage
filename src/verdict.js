/* The verdict of each conversation: whether it worked, failed or was slow, and why. */

/** The TCP conversations, which sides of them were captured, and how many packets this capture does not have. */
function firstLook(x) {
  const { C, biggest, missed, fwd } = x;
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
  let capLost = 0;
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
  return { fail, warn, tcp, quiet, rich, oneway, capLost };
}

/** What happened to each TCP connection, and the lists of the ones that failed or were slow, by reason. */
function judgeTcp(x) {
  const { P, dur, alerts, fail, warn, tcp, oneway } = x;
  const T = {};
  for (const k of 'empty cut greet timeout refused reset loss zero slow rtt tls stuck idle half kad nores rstttl ooo synre tlsr'.split(
    ' ',
  )) {
    T[k] = [];
  }
  const ONEW = new Set([514, 601, 6514, 2055, 9092, 5044, 9100, 4317, 20]);
  const GREET = new Set([21, 22, 25, 110, 143, 587, 3306, 5900]);
  const judge = (c) => {
    const total = c.s[0].data + c.s[1].data;
    if (c.rttS !== undefined) c.rtt = c.rttS + (c.rttC || 0);
    if (c.ic && c.saT === undefined && c.ic.some((i) => P.at(i).app.m === 'unreach')) {
      fail(c, 'w.icmp', { x: { k: P.at(c.ic.find((i) => P.at(i).app.m === 'unreach')).app.txt } });
      c.kind = 'icmp';
      return;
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
      return;
    }
    if (c.rstEarly && c.rstBy === 1) {
      fail(c, 'w.refused');
      c.kind = 'refused';
      P.at(c.rstI).ev = 'rst';
      T.refused.push(c);
      return;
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
  };
  for (const c of tcp) judge(c);
  return { T };
}

/** The conversations that are not only TCP: questions without an answer, refusals of the application, DNS, QUIC, ARP and ping. */
function judgeTalks(x) {
  const { P, dur, C, app, hev, rpc, dnsTx, arpReq, alerts, fail, warn, quiet, oneway, T } = x;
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
  return { dnsNo, dnsBad, dnsSlow, dns6, udpNo, nfsNo, quicNo, pings, arpNo };
}
