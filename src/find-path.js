/* Detectors of the connection and of the path: what does not open, falls, loses packets or takes too long. */

/** Scans come first, because one explains many failures at once. */
function findScans(x) {
  const { tcp, T, uc, grp, byS, look, sv, F_, each } = x;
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
  return { scan, inScan, tmo };
}

/** IPv6 fails and IPv4 works for the same name, on the same machine and right after. The two addresses have nothing in common: the MAC joins them,
    when it belongs to one IPv4. */
function findFallback(x) {
  const { names, hostMac, tcp, F_, tmo } = x;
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
}

/** Connections that do not open, are refused, or fall. */
function findOpening(x) {
  const { P, tcp, T, uc, byS, look, F_, each, alive, scan, inScan, tmo } = x;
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
}

/** Loss, delay and full receivers. */
function findSlowPath(x) {
  const { P, tcp, T, byS, F_, each } = x;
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
}

/** Packet size, ICMP, routing loops and the health of the packets. */
function findPath(x) {
  const {
    P,
    C,
    redir,
    rloops,
    sumBy,
    ce,
    bad,
    frags,
    icmpErr,
    tcp,
    udpNo,
    pings,
    D,
    uc,
    grp,
    byS,
    nm,
    sv,
    F_,
    each,
    scan,
  } = x;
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
}

/** Calls and voice. */
function findVoice(x) {
  const { C, feat, fail, warn, oneway, F_, each } = x;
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
}
