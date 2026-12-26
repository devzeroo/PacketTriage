/* Detectors of what stands between the network and the applications: DNS, balancers, firewalls, the domain, Linux, updates and the plant floor. */

/** DNS. */
function findDnsAnswers(x) {
  const { C, B, F_, uc, dur, dnsTx, priv, group, sum, hit } = x;

  const direct = new Set(dnsTx.filter((z) => z.an > 1 && !z.a?.cn).map((z) => z.q));
  const d53 = dnsTx.filter((q) => q.r);
  const of = (l, k) => [...group(l, k).values()];
  const qn = (n) => 'dns.qry.name == "' + n.replace(/[^\w.-]/g, '') + '"';
  const T = (id, l, o) =>
    F_(id, uc(l.map((q) => q.c)), {
      show: l.map((q) => q.ri ?? q.i[0]),
      sub: l[0].c.b,
      n: l.length,
      name: l[0].q,
      names: uc(l.map((q) => q.q)),
      t: l[0].t,
      ...o,
    });
  for (const l of of(
    d53.filter((q) => q.a && q.a.cn && (q.rc === 3 || !q.rc) && /^A(AAA)?$/.test(q.ty) && !(!q.rc && direct.has(q.q))),
    (q) => q.q,
  )) {
    if (l[0].rc === 3 || l.some((q) => q.ty === 'A')) {
      T('dns-cname', l, { sub: l[0].q, to: l[0].a.cn, ws: qn(l[0].q) });
    }
  }
  for (const l of of(
    d53.filter((q) => q.a && q.a.t0 && /^A(AAA)?$/.test(q.ty) && !priv(q.c.a) === false),
    (q) => q.c.a + '|' + q.q + q.ty,
  )) {
    if (l.length >= 10) T('dns-ttl', l, { sub: l[0].q, cl0: l[0].c.a, ws: qn(l[0].q) + ' && dns.resp.ttl <= 1' });
  }
  {
    const bad = dnsTx.filter(
      (q) => q.ed && (q.r ? q.rc === 1 || q.rc === 4 || (q.a && q.a.xr >> 4 === 1) : dur - q.t > 2),
    );
    const key = (q) => q.c.b + '|' + q.q;
    const good = new Map();
    const fine = new Set();
    for (const q of dnsTx) {
      if (q.r && !q.rc) {
        if (q.ed) fine.add(q.c.b);
        else good.set(key(q), Math.max(q.t, good.get(key(q)) ?? q.t));
      }
    }
    const l = bad.filter((q) => good.get(key(q)) > q.t && !fine.has(q.c.b));
    for (const y of of(l, (q) => q.c.b)) {
      T('dns-edns', y, {
        show: y.flatMap((q) => [q.i[0], q.ri]),
        mute: y.some((q) => !q.r) ? 1 : 0,
        ws: 'dns.resp.type == 41 && ' + wip(y[0].c.b),
      });
    }
  }
  {
    const ok = new Set(d53.filter((q) => q.cd && !q.rc && q.an).map((q) => q.q));
    const l = d53.filter((q) => (q.a && q.a.ede && EDEN[q.a.ede[0]]) || (q.rc === 2 && !q.cd && ok.has(q.q)));
    for (const y of of(l, (q) => q.q)) {
      const e = y.find((q) => q.a && q.a.ede && EDEN[q.a.ede[0]]);
      T('dns-dnssec', y, {
        sub: y[0].q,
        err: e ? EDEN[e.a.ede[0]] + (e.a.ede[1] ? ': ' + e.a.ede[1] : '') : '',
        ws: qn(y[0].q),
      });
    }
  }
  {
    const l = d53.filter(
      (q) =>
        (q.a && q.a.ede && [4, 15, 16, 17, 18].includes(q.a.ede[0])) ||
        (!q.rc && /^A(AAA)?$/.test(q.ty) && q.ans && q.ans.length && q.ans.every((i) => i === '0.0.0.0' || i === '::')),
    );
    for (const y of of(l, (sb) => sb.c.b)) {
      const e = y.find((q) => q.a && q.a.ede);
      T('dns-block', y, {
        err: (e && e.a.ede[1]) || '',
        ws: 'dns.a == 0.0.0.0 || dns.aaaa == :: || dns.opt.ext_error.info_code in {4, 15, 16, 17, 18}',
      });
    }
  }
  {
    const l = C.filter(
      (c) =>
        (c.sni && DOH.test(c.sni) && priv(c.a)) ||
        (c.proto === 'TCP' && c.port === 853 && c.saT !== undefined && !priv(c.b) && priv(c.a)),
    );
    for (const y of of(l, (c) => c.a)) {
      F_('dns-doh', y, {
        show: y.map((c) => c.chI ?? c.pk[0]),
        sub: y[0].a,
        cl0: y[0].a,
        names: uc(y.map((c) => c.sni || c.b)),
        ws: wip(y[0].a) + ' && (tls.handshake.extensions_server_name || tcp.port == 853)',
      });
    }
  }
  {
    const l = B.dns.filter((e) => e[0].ty === 'AXFR' && e[0].qr && !e[0].rc && e[0].an > 1);
    for (const y of of(l, (e) => e[1].a + '|' + e[1].b)) {
      hit('dns-axfr', y, {
        sub: y[0][1].a + '|' + y[0][0].q,
        name: y[0][0].q,
        cl0: y[0][1].a,
        n: sum(y, (e) => e[0].an),
        ws: 'dns.qry.type == 252',
      });
    }
  }
  for (const y of of(
    d53.filter((q) => q.sz && q.sz[0] && q.sz[1] >= q.sz[0] * 10 && /^(ANY|TXT|DNSKEY|RRSIG)$/.test(q.ty)),
    (q) => q.c.a + '|' + q.c.b,
  )) {
    if (y.length >= 30 && uc(y.map((q) => q.q)).length <= 3) {
      T('dns-amp', y, {
        sub: y[0].c.a + '|' + y[0].c.b,
        cl0: y[0].c.a,
        ty: y[0].ty,
        x: Math.round(sum(y, (q) => q.sz[1]) / sum(y, (q) => q.sz[0])),
        ws: wip(y[0].c.a) + ' && dns.flags.response == 1 && udp.length > 512',
      });
    }
  }
  {
    const up = d53.filter((q) => q.op === 5);
    const ok = new Set(up.filter((q) => !q.rc).map((q) => q.c.a + '|' + q.q));
    for (const y of of(
      up.filter((q) => q.rc && !ok.has(q.c.a + '|' + q.q)),
      (q) => q.c.b + '|' + q.q,
    )) {
      T('dns-upd', y, {
        sub: y[0].c.b + '|' + y[0].q,
        err: RCODE[y[0].rc] || { 6: 'YXDOMAIN', 8: 'NXRRSET', 9: 'NOTAUTH', 10: 'NOTZONE' }[y[0].rc] || String(y[0].rc),
        ws: 'dns.flags.opcode == 5 && dns.flags.rcode != 0',
      });
    }
  }
  {
    const ask = new Map();
    const L = new Map();
    for (const q of dnsTx) {
      const k = q.c.b + '>' + q.c.a + '|' + q.q + q.ty;
      const o = ask.get(k);
      if (o !== undefined && q.t - o.t < 2) {
        const z = [q.c.a, q.c.b].sort().join('|') + '|' + q.q;
        (L.get(z) || L.set(z, new Set()).get(z)).add(o).add(q);
      }
      ask.set(q.c.a + '>' + q.c.b + '|' + q.q + q.ty, q);
    }
    for (const s of L.values()) {
      const l = [...s];
      if (l.length >= 6) {
        T('dns-loop', l, {
          show: l.map((q) => q.i[0]),
          sub: l[0].c.a + l[0].c.b,
          names: [l[0].c.a, l[0].c.b],
          ws: qn(l[0].q),
        });
      }
    }
  }
  for (const y of of(
    dnsTx.filter((q) => !priv(q.c.b) && !q.op),
    (q) => q.c.a,
  )) {
    const cs = uc(y.map((q) => q.c));
    if (
      y.length >= 40 &&
      uc(cs.map((c) => c.b)).length >= 3 &&
      uc(cs.map((c) => c.cp)).length === 1 &&
      uc(y.map((q) => q.q)).length >= 10
    ) {
      T('dns-port', y, {
        show: y.map((q) => q.i[0]),
        sub: y[0].c.a,
        cl0: y[0].c.a,
        pt: String(cs[0].cp),
        ws: wip(y[0].c.a, 'src') + ' && udp.srcport == ' + cs[0].cp,
      });
    }
  }
}

/** Balancers and firewalls of applications. */
function findBalancers(x) {
  const { B, uc, byS, look, group, hit } = x;
  for (const l of group(
    B.http.filter((e) => e[0].lb),
    (e) => byS(e[1]) + '|' + e[0].lb[2],
  ).values()) {
    hit('lb-cookie', l, {
      sub: byS(l[0][1]) + '|' + l[0][0].lb[2],
      names: uc(l.map((e) => e[0].lb[0] + ':' + e[0].lb[1])),
      err: l[0][0].lb[2],
      ws: 'http.set_cookie contains "BIGipServer"',
    });
  }
  for (const l of group(
    B.http.filter((e) => e[0].waf),
    (e) => byS(e[1]) + '|' + e[0].waf,
  ).values()) {
    const q = look.reply(l[0][1], l[0][2]);
    hit('waf-block', l, {
      sub: byS(l[0][1]) + '|' + l[0][0].waf,
      by: l[0][0].waf,
      st: String(l[0][0].st),
      ref: uc(l.map((e) => e[0].wid).filter(Boolean)).slice(0, 5),
      url: q && q[3].url ? (q[3].me + ' ' + q[3].url).slice(0, 80) : '',
      ws: 'http.response && ' + wip(l[0][1].b),
    });
  }
}

/** Firewalls: which one it is, what it says it blocked, whose certificate replaces the one of the site, and a pair that lost its half. */
function findFirewalls(x) {
  const { C, D, B, tcp, F_, uc, at, src, group, last, hit } = x;
  {
    const l = B.syslog.filter((e) => e[0].fw);
    const ends = new Map();
    for (const c of C) if (c.st === 'fail' || c.kind) ends.set(c.a + '|' + c.b + '|' + c.port, c);
    for (const y of group(l, (e) => src(e) + '|' + e[0].fw[4]).values()) {
      const f = y[0][0].fw;
      const got = uc(y.map((e) => ends.get(e[0].fw[1] + '|' + e[0].fw[2] + '|' + e[0].fw[3])).filter(Boolean));
      const k = got.length ? y.find((e) => e[0].fw[1] === got[0].a && e[0].fw[2] === got[0].b)[0].fw : f;
      F_('fw-log', [...got, ...y.map((e) => e[1])], {
        show: y.map((e) => e[2]),
        sub: src(y[0]) + f[4],
        ip: got.length ? got[0].b : k[2],
        cl0: k[1],
        who: src(y[0]),
        by: f[0],
        rule: f[4],
        n: y.length,
        seen: got.length,
        clients: uc(y.map((e) => e[0].fw[1])),
        names: uc(y.map((e) => e[0].fw[2] + (e[0].fw[3] ? ':' + e[0].fw[3] : ''))),
        sev: got.length ? 'crit' : undefined,
        t: at(y[0][2]).t,
        ws: 'syslog && ' + wip(src(y[0])),
      });
    }
  }
  {
    const l = tcp.filter(
      (c) =>
        c.cert &&
        c.cert[5] &&
        !c.cert[2] &&
        ((m) =>
          m &&
          !(c.sni || '').toLowerCase().includes(m[0].toLowerCase().replace(/ /g, '')) &&
          c.sni &&
          !/^[\d.:]+$/.test(c.sni))(INSP.exec(c.cert[5])),
    );
    for (const y of group(l, (c) => INSP.exec(c.cert[5])[0].toLowerCase()).values()) {
      F_('tls-inspect', y, {
        sub: INSP.exec(y[0].cert[5])[0],
        by: INSP.exec(y[0].cert[5])[0],
        err: y[0].cert[5].slice(0, 120),
        names: uc(y.map((c) => c.sni || c.b)),
        n: y.length,
        sev: /mitmproxy|PortSwigger|Charles|DO_NOT_TRUST/i.test(y[0].cert[5]) ? 'warn' : undefined,
        ws: 'tls.handshake.certificate && x509sat.uTF8String || tls.handshake.certificate && ' + wip(y[0].b),
      });
    }
  }
  {
    const id = new Map();
    const put = (k, how, e) => {
      const m = id.get(k) || id.set(k, { h: new Set(), e: [] }).get(k);
      m.h.add(how);
      if (m.e.length < 50) m.e.push(e);
    };
    for (const l of group(B.ha, (e) => e[0].by).values()) {
      const by = group(l, (e) => at(e[2]).sm || src(e));
      const span = at(last(l)[2]).t - at(l[0][2]).t;
      put(l[0][0].by, 'fw.ha', l[0]);
      if (by.size === 1 && l.length >= 10 && span >= 5) {
        hit('fw-ha', l, {
          sub: l[0][0].by,
          by: l[0][0].by,
          mac: [...by.keys()][0],
          dur: span,
          ws: {
            FortiGate: 'eth.type == 0x8890 || eth.type == 0x8891',
            'Check Point': 'cpha || udp.port == 8116',
            'Cisco ASA': 'ip.proto == 105',
          }[l[0][0].by],
        });
      }
    }
    for (const c of tcp) {
      if (c.cert && c.cert[5] && (!c.sni || /^[\d.:]+$/.test(c.sni))) {
        const m = /Fortinet|FortiGate|Palo Alto|Check Point|SonicWall|WatchGuard|Sophos/i.exec(c.cert[5]);
        if (m) put(m[0], 'fw.tls', [null, c, c.pk.find((i) => at(i).cert) ?? c.pk[0]]);
      }
    } // it answers for itself, with the certificate from the factory
    for (const e of B.syslog) if (e[0].fw && e[0].fw[0] !== 'iptables') put(e[0].fw[0], 'fw.log', e);
    for (const e of B.neigh) {
      const m =
        /FortiGate|Fortinet|Palo Alto|PAN-OS|Check Point|SonicWall|WatchGuard|Sophos|\bASA ?\d{4}|Firepower/i.exec(
          e[0].pf || '',
        );
      if (m) put(m[0], 'fw.neigh', e);
    }
    for (const d of D) {
      if (d.sig === 'waf-block' || d.sig === 'tls-inspect') {
        put(d.p.by, d.sig === 'waf-block' ? 'fw.page' : 'fw.tls', [null, C[[...d.convs][0]], C[[...d.convs][0]].pk[0]]);
      }
    }
    for (const [k, m] of id) {
      if (!/mitmproxy|PortSwigger|Charles|DO_NOT_TRUST/i.test(k)) {
        hit('fw-id', m.e, {
          sub: k,
          by: k,
          n: m.e.length,
          how: [...m.h].map((k) => ({ k })),
          where: uc(m.e.map((e) => (e[0] ? src(e) : e[1].b))).slice(0, 4),
          ws: 'frame',
        });
      }
    }
  }
}

/** The same small check, at an even pace, that always fails. */
function findHealthChecks(x) {
  const { tcp, F_, byS, hev, group } = x;

  const bad = (c) => (c.kind === 'timeout' || c.kind === 'refused' || c.kind === 'icmp' ? 1 : 0);
  const st = new Map();
  for (const h of hev) st.set(h[0].id, h[2]);
  for (const l of group(
    tcp.filter((c) => c.synT !== undefined),
    (c) => c.a + '|' + byS(c),
  ).values()) {
    if (l.length < 5) continue;
    const f = l.filter((c) => bad(c) || (st.get(c.id) || 0) >= 400);
    if (f.length < l.length * 0.9) continue;
    const g = l.slice(1).map((c, i) => c.t0 - l[i].t0);
    const m = [...g].sort((p, q) => p - q)[g.length >> 1];
    if (
      m < 1 ||
      m > 120 ||
      g.filter((v) => Math.abs(v - m) <= m * 0.1).length < g.length * 0.9 ||
      l.some((c) => c.bytes > 20000)
    ) {
      continue;
    }
    const c = l[0];
    const s = st.get(c.id);
    F_('lb-probe', l, {
      sub: c.a + '|' + byS(c),
      cl0: c.a,
      gap: m,
      st: s ? String(s) : '',
      why: {
        k: c.kind === 'timeout' ? 'lb.no' : c.kind === 'refused' ? 'lb.rst' : c.kind === 'icmp' ? 'lb.icmp' : 'lb.http',
      },
      url: c.url || '',
      ws: wip(c.a) + ' && ' + wip(c.b) + ' && tcp.port == ' + c.port,
    });
  }
}

/** Direct return: the reply does not come through the balancer. */
function findDirectReturn(x) {
  const { C, tcp, F_, uc, byS, nm, sv, macs, quiet, look, at, group, drop } = x;
  {
    const w = new Map();
    for (const c of tcp) if (c.synT !== undefined && !c.nrep) w.set(c.a + '|' + c.cp + '|' + c.port, c);
    const L = [];
    if (w.size) {
      for (const c of tcp) {
        if (c.synT === undefined && c.sas) {
          const o = w.get(c.a + '|' + c.cp + '|' + c.port);
          if (!o || o.b === c.b) continue;
          const i = c.pk.find((i) => (at(i).fl & 18) === 18);
          if (i !== undefined && at(i).ack === (o.synSeq + 1) >>> 0) L.push([o, c, i]);
        }
      }
    }
    const u = new Map();
    for (const c of C) {
      if (c.proto === 'UDP' && UDP_REPLY.has(c.port) && !c.n[1]) u.set(c.a + '|' + c.cp + '|' + c.port, c);
    }
    if (u.size) {
      for (const c of C) {
        if (c.proto === 'UDP' && c.n[1] && !c.n[0]) {
          const o = u.get(c.a + '|' + c.cp + '|' + c.port);
          if (o && o.b !== c.b && !isMulti(o.b) && c.port !== 69) L.push([o, c, c.pk[0]]);
        }
      }
    }
    for (const l of group(L, (e) => byS(e[0])).values()) {
      const v = l[0][0];
      const cs = l.flatMap((e) => [e[0], e[1]]);
      const was = new Set(cs.map((c) => c.id));
      F_('dsr-src', cs, {
        show: l.flatMap((e) => [e[0].pk[0], e[2]]),
        sub: byS(v),
        ip: v.b,
        srv: nm(v.b),
        svc: sv(v.b, v.port),
        clients: uc(l.map((e) => e[0].a)),
        n: l.length,
        names: uc(l.map((e) => e[1].b)),
        t: at(l[0][2]).t,
        ws: 'tcp.port == ' + v.port + ' && (' + wip(v.b) + ' || ' + wip(l[0][1].b) + ')',
      });
      for (const s of ['tcp-timeout', 'tcp-interm', 'tcp-host', 'tcp-half', 'dns-none', 'udp-none']) {
        drop(s, (d) => [...d.convs].every((i) => was.has(i)));
      }
    }
  }
  const alone = new Map();
  for (const e of macs) {
    if (e[1].set.size === 1) {
      const [v] = e[1].set;
      const l = alone.get(v);
      if (l) {
        l.push(e);
      } else {
        alone.set(v, [e]);
      }
    }
  }
  for (const [ip, m] of macs) {
    if (m.set.size > 1) {
      const f = x.fwd.get(ip);
      const M = [...m.set];
      const own = (v) => (alone.get(v) || []).find(([k]) => k !== ip);
      let lb = '';
      let sr = '';
      if (f && m.set.has(f.via) && [...f.to].some((v) => m.set.has(v))) {
        lb = f.via;
        sr = [...f.to].find((v) => m.set.has(v));
      } else if (m.seq.length >= 4 && M.length === 2) {
        const o = M.map(own);
        const k = o[0] && !o[1] ? 0 : o[1] && !o[0] ? 1 : -1;
        if (k >= 0 && look.toward(ip).some((c) => c.proto === 'TCP' || c.proto === 'UDP')) {
          sr = M[k];
          lb = M[1 - k];
        }
      }
      if (!sr) continue;
      const o = own(sr);
      const cs = look.arp(ip);
      F_('dsr-arp', cs, {
        show: m.i,
        sub: ip,
        ip,
        srv: o ? o[0] : '',
        mac: sr,
        lb,
        n: m.set.size,
        t: at(m.i[1]).t,
        ws: 'arp.src.proto_ipv4 == ' + ip,
      });
      drop('arp-dup', (d) => d.sub === ip);
      drop('arp-multi', (d) => d.sub === sr || d.sub === lb);
    }
  }
  for (const [ip, f] of quiet) {
    const m = macs.get(ip);
    if (!(f.to.size > 1 || f.same >= f.n * 0.9 || (m && m.set.has(f.via)))) continue;
    const cs = look.toward(ip);
    if (cs.length) {
      F_('dsr-on', cs, { sub: ip, ip, n: f.n, lb: f.via, macs: [...f.to], t: at(f.i).t, ws: wip(ip, 'dst') });
    }
  }
  // the port that was used a moment ago: the server still has the old connection and answers with a plain ACK
  for (const l of group(
    tcp.filter((c) => c.synT !== undefined && c.chal),
    byS,
  ).values()) {
    F_('tcp-reuse', l, { n: l.length, ws: wip(l[0].b) + ' && tcp.port == ' + l[0].port + ' && tcp.flags.syn == 1' });
  }
  // the answer to the opening comes again and again although the client confirmed it: the program does not take the connection
  for (const l of group(
    tcp.filter((c) => c.sas >= 2 && c.cliAck && c.synT !== undefined && !c.s[1].bytes && c.s[0].retx && !c.rst),
    byS,
  ).values()) {
    if (l.length >= 3) {
      F_('tcp-backlog', l, { n: l.length, ws: wip(l[0].b) + ' && tcp.flags == 0x012 && tcp.analysis.retransmission' });
    }
  }
}

/** Linux and the services around it. */
function findLinux(x) {
  const { B, tcp, F_, uc, byS, fail, look, priv, at, src, group, hit } = x;
  {
    const K = new Map();
    for (const e of B.ssh) {
      if (e[0].kex) {
        const k = K.get(e[1]) || [];
        k[at(e[2]).dir] = e;
        K.set(e[1], k);
      }
    }
    const pick = (p, q) => {
      const s = new Set(q.split(','));
      return p.split(',').find((v) => s.has(v) && !/^(ext-info|kex-strict)/.test(v));
    };
    const NM = ['key exchange', 'host key', 'cipher', 'cipher', 'MAC', 'MAC'];
    const bad = [];
    const weak = [];
    for (const [c, k] of K) {
      if (!k[0] || !k[1] || [...k[0][0].kex.slice(0, 4), ...k[1][0].kex.slice(0, 4)].some((l) => !l)) continue;
      /* an empty list is a greeting that was not read whole, or a test: nothing to compare */ const got = NM.map(
        (_, i) => pick(k[0][0].kex[i], k[1][0].kex[i]),
      );
      const aead = (v) => /gcm|poly1305/.test(v || '');
      const z = got.findIndex((v, i) => !v && !((i === 4 && aead(got[2])) || (i === 5 && aead(got[3]))));
      if (z >= 0) bad.push([c, k[1][2], NM[z], k[0][0].kex[z], k[1][0].kex[z], k[0][2]]);
      else {
        const w = uc(
          got.filter((v, i) => v && SSHW.test(v) && !((i === 4 && aead(got[2])) || (i === 5 && aead(got[3])))),
        );
        if (w.length) weak.push([c, k[1][2], w, k[0][2]]);
      }
    }
    for (const l of group(bad, (e) => byS(e[0]) + e[2]).values()) {
      l.forEach((e) => fail(e[0], 'w.app', { x: 'SSH' }));
      F_(
        'ssh-alg',
        l.map((e) => e[0]),
        {
          show: l.flatMap((e) => [e[5], e[1]]),
          sub: byS(l[0][0]) + l[0][2],
          what: l[0][2],
          a: l[0][3].split(',').slice(0, 6),
          b: l[0][4].split(',').slice(0, 6),
          t: at(l[0][1]).t,
          ws: 'ssh.message_code == 20 && ' + wip(l[0][0].b),
        },
      );
    }
    for (const l of group(weak, (e) => byS(e[0])).values()) {
      F_(
        'ssh-weak',
        l.map((e) => e[0]),
        {
          show: l.flatMap((e) => [e[3], e[1]]),
          names: uc(l.flatMap((e) => e[2])),
          t: at(l[0][1]).t,
          ws: 'ssh.message_code == 20 && ' + wip(l[0][0].b),
        },
      );
    }
    const dr = tcp.filter(
      (c) =>
        c.port === 22 &&
        c.synT !== undefined &&
        c.saT !== undefined &&
        c.cliAck &&
        !c.s[1].bytes &&
        !x.inScan(c) &&
        ((i) => i !== undefined && at(i).dir === 1)(c.pk.find((i) => at(i).fl & 5)),
    );
    for (const l of group(dr, byS).values()) {
      if (l.length >= 2) {
        F_('ssh-drop', l, {
          all: look.opened(byS(l[0])).length,
          ws: wip(l[0].b) + ' && tcp.port == 22 && (tcp.flags.fin == 1 || tcp.flags.reset == 1)',
        });
      }
    }
  }
  for (const l of group(
    B.syslog.filter((e) => e[0].txt),
    (e) => src(e),
  ).values()) {
    const w = l.reduce((m, e) => (e[0].sv < m[0].sv ? e : m));
    hit('syslog-err', l, {
      sub: src(l[0]),
      cl0: src(l[0]),
      who: src(l[0]),
      sev: w[0].sv <= 2 ? 'warn' : undefined,
      lv: ['emergency', 'alert', 'critical', 'error'][w[0].sv],
      names: uc([w, ...l].map((e) => e[0].txt)).slice(0, 5),
      t: at(w[2]).t,
      on: at(l[0][2]).t,
      ws: (l[0][1].proto === 'UDP' ? 'syslog.level <= 3' : 'tcp.port == ' + l[0][1].port) + ' && ' + wip(src(l[0])),
    });
  }
  {
    const l = [...B.mail, ...B.mbox].filter((e) => !e[0].dec);
    for (const y of group(l, (e) => byS(e[1])).values()) {
      hit('clear-mail', y, {
        sub: byS(y[0][1]),
        sev: priv(y[0][1].b) ? undefined : 'crit',
        out: priv(y[0][1].b) ? 0 : 1,
        ws:
          '(smtp.req.command == "AUTH" || pop.request.command == "PASS" || imap.request.command == "LOGIN") && ' +
          wip(y[0][1].b),
      });
    }
  }
}

/** The way to the domain: the list in the DNS, and then a controller that answers. */
function findDomain(x) {
  const { F_, uc, nm, dur, dnsTx, oneway, quiet, look, group, sum } = x;
  if (!oneway) {
    for (const l of group(
      dnsTx.filter((x) => x.ty === 'SRV' && /\._msdcs\./i.test(x.q)),
      (x) => x.c.a,
    ).values()) {
      const a = l[0].c.a;
      const dom = l[0].q.replace(/^.*\._msdcs\./i, '');
      const good = l.some((x) => x.r && !x.rc && x.an);
      const n = l.reduce((s, x) => s + 1 + x.re, 0);
      const base = { sub: a, cl0: a, dom };
      if (!good) {
        if (n >= 2 && l.every((x) => x.r || dur - x.t > 2)) {
          F_(
            'dc-none',
            l.map((x) => x.c),
            {
              show: l.flatMap((x) => [...x.i, x.ri]),
              ...base,
              n,
              how: 0,
              sev: 'warn',
              names: uc(l.map((x) => x.q)).slice(0, 3),
              t: l[0].t,
              ws: 'dns.qry.name contains "_msdcs" && ' + wip(a),
            },
          );
        }
        continue;
      }
      const g = look
        .from(a)
        .filter((c) => (c.port === 389 && (c.proto === 'UDP' || c.proto === 'TCP')) || c.port === 88);
      const z = g.filter((c) => (c.proto === 'UDP' ? !c.n[1] : c.kind === 'timeout' || c.kind === 'refused'));
      if (
        g.length &&
        z.length === g.length &&
        sum(z, (c) => c.pk.length) >= 2 &&
        g.every((c) => dur - c.t1 > 2) &&
        !quiet.has(g[0].b)
      ) {
        F_('dc-none', g, {
          show: z.flatMap((c) => c.pk),
          ...base,
          n: sum(z, (c) => c.pk.length),
          how: 1,
          names: uc(g.map((c) => nm(c.b))).slice(0, 5),
          t: g[0].t0,
          ws: wip(a) + ' && (udp.port == 389 || tcp.port in {88, 389})',
        });
      }
    }
  }
}

/** Updates of the system: name, path, certificate or an error page. */
function findUpdates(x) {
  const { tcp, F_, uc, dur, hev, dnsTx, names, oneway, at, group } = x;

  const UP =
    /(^|\.)((archive|security|ports|esm|changelogs)\.ubuntu\.com|(deb|security|ftp|snapshot)\.debian\.org|debian\.map\.fastly(dns)?\.net|(mirrorlist|mirror|vault)\.centos\.org|cdn(-ubi)?\.redhat\.com|subscription\.rhsm\.redhat\.com|(dl|mirrors)\.rockylinux\.org|repo\.almalinux\.org|mirrors\.almalinux\.org|(mirrors|dl)\.fedoraproject\.org|download\.opensuse\.org|updates\.suse\.com|yum\.oracle\.com|dl-cdn\.alpinelinux\.org|geo\.mirror\.pkgbuild\.com|packages\.microsoft\.com|windowsupdate\.com|update\.microsoft\.com|fe[23]\w*\.delivery\.mp\.microsoft\.com)$/i;
  const WS = /^\/(ClientWebService|SimpleAuthWebService|ReportingWebService|SelfUpdate)\//i;
  const host = (c) => (c.nm && c.nm !== 'ping' ? c.nm : names.get(c.b) || '');
  const is = (c) => UP.test(host(c)) || c.port === 8530 || c.port === 8531;
  const al = new Map(x.alerts.map((e) => [e[0], e[1]]));
  const W = [];
  const ok = [];
  for (const x of dnsTx) {
    if (UP.test(x.q) && x.ty !== 'AAAA') {
      if (x.rc || (!x.r && !oneway && dur - x.t > 2)) W.push([x.c, x.t, 'up.dns', x.q, x.ri ?? x.i[0]]);
    }
  }
  const web = new Map();
  for (const h of hev) {
    if (is(h[0]) || (h[3].url && WS.test(h[3].url))) {
      const l = web.get(h[0]);
      if (l) {
        l.push(h);
      } else {
        web.set(h[0], [h]);
      }
    }
  }
  for (const c of tcp) {
    if (is(c) || web.has(c)) {
      const h = web.get(c);
      const nmx = host(c) || c.b;
      if (['timeout', 'refused', 'icmp'].includes(c.kind)) W.push([c, c.t0, 'up.net', nmx, c.pk[0]]);
      else if (al.has(c)) W.push([c, c.t0, 'up.tls', nmx, al.get(c)]);
      else if (h) {
        for (const y of h) {
          if ((y[2] >= 400 && y[2] !== 401 && y[2] !== 407) || (y[2] === 407 && h[h.length - 1] === y)) {
            W.push([c, at(y[1]).t, 'HTTP ' + y[2], nmx, y[1]]);
          } else {
            if (y[2] < 400) {
              ok.push([c, at(y[1]).t]);
            }
          }
        }
      } else if (c.s[1].bytes > 3000 && !c.rst) ok.push([c, c.t1]);
    }
  }
  for (const l of group(W, (e) => e[0].a).values()) {
    const a = l[0][0].a;
    const t0 = Math.min(...l.map((e) => e[1]));
    if (l.length < 3 || ok.some((e) => e[0].a === a && e[1] >= t0)) continue;
    const y = uc(l.map((e) => e[2]));
    F_(
      'upd-fail',
      l.map((e) => e[0]),
      {
        show: l.map((e) => e[4]),
        sub: a,
        cl0: a,
        n: l.length,
        names: uc(l.map((e) => e[3])).slice(0, 4),
        how: y.map((k) => (/^HTTP/.test(k) ? k : { k })),
        t: t0,
        ws:
          wip(a) +
          ' && (' +
          (y.includes('up.dns') ? 'dns || ' : '') +
          'tcp.port in {' +
          (uc(l.filter((e) => e[0].proto === 'TCP').map((e) => e[0].port)).join(', ') || '80, 443') +
          '})',
      },
    );
  }
}

/** Plant floor. */
function findPlant(x) {
  const { B, uc, byS, at, group, seg, hit } = x;

  const l = B.opcua;
  for (const y of group(l, (e) => byS(e[1])).values()) {
    hit('opcua-none', y, { sub: byS(y[0][1]), ws: 'opcua.security.spu contains "None" && ' + wip(y[0][1].b) });
  }
  const nn = group(
    B.pn.filter((e) => e[0].rsp && e[0].sv === 5 && e[0].name),
    (e) => seg(e) + '|' + e[0].name,
  );
  for (const y of nn.values()) {
    const m = uc(y.map((e) => at(e[2]).sm));
    if (m.length > 1) {
      hit('pn-name', y, {
        sub: y[0][0].name,
        name: y[0][0].name,
        macs: m,
        n: m.length,
        ws: 'pn_dcp.suboption_device_nameofstation == "' + y[0][0].name.replace(/[^\w.-]/g, '') + '"',
      });
    }
  }
  const st = B.pn.filter((e) => e[0].st !== undefined && e[0].st & 1);
  for (const y of group(st, (e) => at(e[2]).sm).values()) {
    if (y.length >= 3) {
      hit('pn-stop', y, {
        sub: at(y[0][2]).sm,
        mac: at(y[0][2]).sm,
        to: at(y[0][2]).dm,
        stop: y.some((e) => !(e[0].st & 0x10)) ? 1 : 0,
        ws: 'pn_rt.ds_operate == 0 || pn_rt.ds_ok == 0',
      });
    }
  }
  const STOP = { s7: [0x29], dnp3: [13, 14, 18], bacnet: [17, 20], enip: [5, 7], iec104: [105] };
  const sp = x.otw.filter((e) => STOP[e[0].k] && STOP[e[0].k].includes(e[0].fc));
  for (const y of group(sp, (e) => e[1].a + '|' + byS(e[1])).values()) {
    hit('ot-stop', y, {
      sub: y[0][1].a + '|' + byS(y[0][1]),
      cl0: y[0][1].a,
      names: uc(y.map((e) => e[0].wr)),
      ws:
        wip(y[0][1].a, 'src') +
        ' && ' +
        {
          s7: 's7comm.param.func == 0x29',
          dnp3: 'dnp3.al.func in {13, 14, 18}',
          bacnet: 'bacapp.confirmed_service in {17, 20}',
          enip: 'cip.service in {5, 7}',
          iec104: 'iec60870_asdu.typeid == 105',
        }[y[0][0].k],
    });
  }
}
