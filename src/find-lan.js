/* Detectors of the local network and of the services that hold it: ARP, spanning tree, gateways, DHCP, time and tunnels. */

/** ARP, spanning tree, storms, gateways in pairs and routers that announce themselves. */
function findLan(x) {
  const { P, C, macs, ras, ospf, bfd, stp, fhrp, bcast, l2loops, arpReq, warn, arpNo, D, uc, grp, look, F_, each } = x;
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
}

/** QUIC, IPsec, IPv6 neighbors, SNMP and routes. */
function findTunnels(x) {
  const {
    P,
    dur,
    C,
    app,
    certs,
    snmp,
    sniw,
    nds,
    f6,
    ike,
    esp,
    routes,
    fail,
    warn,
    oneway,
    capLost,
    quicNo,
    uc,
    byS,
    F_,
    each,
  } = x;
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
}

/** DHCP, and clocks that disagree. */
function findDhcp(x) {
  const { cap, P, dur, C, ntp, dhcpEv, dhcp, fail, uc, F_ } = x;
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
}

/** 802.1X, by station. The switch speaks EAP requests, success and failure; the station answers. */
function find8021x(x) {
  const { B, at, group, last, seg, hit } = x;

  const M = group(
    B.eapol.filter((e) => e[0].m !== 'key'),
    (e) => {
      const p = at(e[2]);
      const st = /^(start|rsp|logoff)$/.test(e[0].m);
      return seg(e) + '|' + (st ? p.sm : p.dm.startsWith('01:80:c2') ? '?' : p.dm);
    },
  );
  for (const l of M.values()) {
    const f = l.filter((e) => e[0].m === 'fail');
    const ok = last(l.filter((e) => e[0].m === 'ok') || []);
    const who = at(l[0][2]);
    const u = l.find((e) => e[0].user);
    if (f.length && !(ok && ok[2] > last(f)[2])) {
      const mac = /^(start|rsp|logoff)$/.test(l[0][0].m) ? who.sm : who.dm;
      hit('dot1x-fail', f, { sub: mac, mac, user: u ? u[0].user : '', ws: 'eap.code == 4' });
      continue;
    }
    const ask = l.filter((e) => e[0].m === 'start');
    const rq = l.filter((e) => e[0].m === 'req' && e[0].ty === 1);
    const rs = l.filter((e) => e[0].m === 'rsp');
    if (
      ask.length >= 3 &&
      !l.some((e) => /^(req|ok)$/.test(e[0].m)) &&
      ![...M.values()].some((k) => k.some((e) => e[0].m === 'req'))
    ) {
      hit('dot1x-none', ask, { sub: at(ask[0][2]).sm, mac: at(ask[0][2]).sm, who: 0, ws: 'eapol.type == 1' });
    } else if (
      rq.length >= 3 &&
      !rs.length &&
      !ask.length &&
      !B.eapol.some((e) => e[0].m === 'rsp' || e[0].m === 'start')
    ) {
      hit('dot1x-none', rq, { sub: at(rq[0][2]).sm, mac: at(rq[0][2]).sm, who: 1, ws: 'eap.code == 1' });
    }
  }
}

/** LACP. State bits: 8 in sync, 16 collecting, 32 distributing, 64 using defaults, 128 expired. */
function findLacp(x) {
  const { B, uc, at, group, last, seg, hit } = x;
  for (const l of group(B.lacp, (e) => seg(e) + '|' + e[0].a.sys + '|' + e[0].a.port).values()) {
    const z = l.slice(-3);
    const a = last(l)[0];
    if (l.length < 3 || at(last(l)[2]).t - at(l[0][2]).t < 1) continue;
    if (z.every((e) => (e[0].a.st & 0x38) !== 0x38)) {
      hit('lacp-down', l, {
        sub: a.a.sys + '|' + a.a.port,
        sys: a.a.sys,
        pt: String(a.a.port),
        peer: a.p.sys === '00:00:00:00:00:00' ? '' : a.p.sys,
        alone: a.a.st & 0x40 || a.p.sys === '00:00:00:00:00:00' ? 1 : 0,
        ws: 'lacp.actor.sysid == ' + a.a.sys,
      });
    }
  }
  for (const l of group(
    B.lacp.filter((e) => e[0].p.sys !== '00:00:00:00:00:00'),
    (e) => e[0].a.sys + '|' + e[0].a.key,
  ).values()) {
    const s = uc(l.map((e) => e[0].p.sys));
    const pt = s.map((y) => last(l.filter((e) => e[0].p.sys === y))[0].a.port);
    if (s.length > 1 && uc(pt).length > 1) {
      hit('lacp-split', l, {
        sub: l[0][0].a.sys,
        sys: l[0][0].a.sys,
        macs: s,
        ports: uc(pt).map(String),
        ws: 'lacp.actor.sysid == ' + l[0][0].a.sys,
      });
    }
  }
}

/** IGMP: somebody has to ask, and only one. */
function findIgmp(x) {
  const { B, uc, dur, at, src, group, last, seg, hit } = x;
  for (const l of group(B.igmp, seg).values()) {
    const q = l.filter((e) => e[0].q);
    const g = l.filter(
      (e) =>
        !e[0].q &&
        !e[0].leave &&
        e[0].ty !== 0x17 &&
        /^2[23]\d\./.test(e[0].g) &&
        !/^(224\.0\.0\.|239\.255\.255\.250|224\.0\.1\.)/.test(e[0].g),
    );
    const gen = group(
      q.filter((e) => e[0].g === '0.0.0.0' && src(e) !== '0.0.0.0'),
      src,
    );
    if (!q.length && g.length >= 3 && dur >= 300 && at(last(g)[2]).t - at(g[0][2]).t >= 0) {
      hit('igmp-none', g, { sub: seg(g[0]), names: uc(g.map((e) => e[0].g)), dur, ws: 'igmp' });
    }
    if (gen.size > 1) {
      const s = [...gen.values()].filter((v) => v.length >= 2);
      const both = s.filter((v) =>
        s.some((w) => w !== v && at(w[0][2]).t < at(last(v)[2]).t - 1 && at(v[0][2]).t < at(last(w)[2]).t),
      );
      if (both.length > 1) {
        hit('igmp-multi', both.flat(), {
          sub: seg(q[0]),
          names: both.map((v) => src(v[0])),
          ws: 'igmp.type == 0x11 && igmp.maddr == 0.0.0.0',
        });
      }
    }
  }
}

/** VLANs and links between switches. */
function findSwitching(x) {
  const { P, C, B, F_, feat, uc, at, src, tag, group, last, seg, hit } = x;
  {
    const bad = B.stp.filter((e) => e[0].v && tag(e) && tag(e) !== e[0].v);
    const un = group(
      B.stp.filter((e) => e[0].v && !tag(e)),
      (e) => seg(e) + '|' + at(e[2]).sm,
    );
    const two = [...un.values()];
    const v = uc(two.map((l) => l[0][0].v));
    const cd = group(
      B.neigh.filter((e) => e[0].nv),
      (e) => seg(e) + '|' + at(e[2]).sm,
    );
    const cs = [...cd.values()];
    const cv = uc(cs.map((l) => last(l)[0].nv));
    const say = (l) => last(l)[0].nm + ' ' + last(l)[0].port;
    if (bad.length >= 2) {
      hit('vlan-native', bad, {
        names: uc(bad.map((e) => at(e[2]).sm)),
        v0: String(bad[0][0].v),
        v1: String(tag(bad[0])),
        ws: 'stp.pvst.origvlan',
      });
    } else if (cs.length === 2 && cv.length === 2) {
      hit('vlan-native', cs.flat(), {
        names: cs.map(say),
        v0: String(cv[0]),
        v1: String(cv[1]),
        ws: 'cdp.native_vlan',
      });
    } else if (two.length === 2 && v.length === 2) {
      hit('vlan-native', two.flat(), {
        names: two.map((l) => at(l[0][2]).sm),
        v0: String(v[0]),
        v1: String(v[1]),
        ws: 'stp.pvst.origvlan',
      });
    }
    const dx = group(
      B.neigh.filter((e) => e[0].dx !== undefined),
      (e) => seg(e) + '|' + at(e[2]).sm,
    );
    const ds = [...dx.values()];
    const half = ds.filter((l) => last(l)[0].dx === 0);
    if (half.length) {
      hit('link-duplex', half.flat(), {
        names: half.map(say),
        both: ds.length === 2 && half.length === 1 ? 1 : 0,
        sev: ds.length === 2 && half.length === 1 ? 'crit' : undefined,
        ws: 'cdp.duplex == 0',
      });
    }
    const dt = B.dtp.filter((e) => (e[0].st & 7) === 3 || (e[0].st & 7) === 4);
    if (dt.length) hit('dtp-on', dt, { names: uc(dt.map((e) => at(e[2]).sm)), ws: 'dtp' });
  }
  {
    const q = [];
    const other = new Set();
    const back = new Set();
    let any = 0;
    if (P.rare && P.rare.size) for (const [i, r] of P.rare) if (r.q2) q.push(i);
    if (q.length) {
      const from = group(q, (i) => at(i).sm);
      any = q.length;
      for (const p of P) {
        if (p.q2) back.add(p.dm);
        else if (p.sm && from.has(p.sm)) other.add(p.sm);
      }
      for (const [m, l] of from) {
        if (other.has(m) && !back.has(m) && any < P.length * 0.05) {
          const p = at(l[0]);
          F_('vlan-hop', uc(l.map((i) => C[at(i).c])), {
            show: l,
            sub: m,
            cl0: p.src,
            mac: m,
            n: l.length,
            v0: String(p.q2 - 1),
            v1: String(p.vlan),
            t: p.t,
            ws: 'vlan && eth.src == ' + m,
          });
        }
      }
    }
  }
  {
    const seen = new Map();
    const L = [];
    if (feat.has('arp')) {
      for (let i = 0; i < P.length; i++) {
        const p = P.at(i);
        if (p.proto !== 'ARP' || !p.vlan || p.app.op !== 1 || p.dm !== 'ff:ff:ff:ff:ff:ff' || p.src === p.dst) continue;
        const k = p.sm + '|' + p.src + '|' + p.dst;
        const o = seen.get(k);
        if (o && p.t - o[0] < 0.01 && o[1] !== p.vlan) L.push([o[1], p.vlan, i]);
        else seen.set(k, [p.t, p.vlan]);
      }
    }
    if (uc(L.map((v) => P.at(v[2]).src)).length >= 2 && L.length >= 3) {
      const v = uc(L.flatMap((y) => [y[0], y[1]])).sort((p, q) => p - q);
      F_('vlan-leak', uc(L.map((y) => C[at(y[2]).c])), {
        show: L.map((y) => y[2]),
        sub: v.join(),
        n: L.length,
        names: v.map(String),
        t: at(L[0][2]).t,
        ws: 'arp && vlan.id in {' + v.join(', ') + '}',
      });
    }
  }
  {
    const ask = group(
      B.capwap.filter((e) => e[0].m === 'ask'),
      src,
    );
    if (!B.capwap.some((e) => e[0].m === 'offer')) {
      for (const [ip, l] of ask) {
        if (l.length >= 3 && at(last(l)[2]).t - at(l[0][2]).t >= 2) {
          hit('capwap-none', l, {
            sub: ip,
            ip,
            names: uc(l.map((e) => at(e[2]).dst)),
            ws: 'capwap.control.header.message_type == 1',
          });
        }
      }
    }
  }
}

/** Gateways in pairs. */
function findPairs(x) {
  const { B, uc, src, group, last, seg, hit } = x;

  const M = group(
    B.fhrp.filter((e) => e[0].vip && e[0].vip.length),
    (e) => seg(e) + '|' + e[0].p + ' ' + e[0].g,
  );
  for (const l of M.values()) {
    const by = group(l, src);
    if (by.size < 2) continue;
    const v = [...by]
      .map(([ip, m]) => [
        ip,
        last(m)[0]
          .vip.filter((a) => a !== '0.0.0.0')
          .sort()
          .join('+'),
      ])
      .filter((y) => y[1]);
    if (uc(v.map((y) => y[0].split('.').slice(0, 3).join('.'))).length === 1 && uc(v.map((y) => y[1])).length > 1) {
      hit('fhrp-mis', l, {
        sub: l[0][0].p + ' ' + l[0][0].g,
        name: l[0][0].p + ' ' + l[0][0].g,
        names: v.map((y) => y[0] + ': ' + y[1]),
        ws: /VRRP/.test(l[0][0].p) ? 'vrrp' : 'hsrp',
      });
    }
  }
}
