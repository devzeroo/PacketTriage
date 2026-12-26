/* Detectors of what resembles an attack, and of what crosses the network without protection. */

/** What is inside and what is outside. A company may use public addresses inside. */
function sidesOf(x) {
  const { macs, nds, tcp, priv } = x;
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
  return { inside, out };
}

/** Packets that no normal system sends, and passwords tried many times. */
function findOdd(x) {
  const { P, odd, tcp, byS, F_, each, out } = x;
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
}

/** What leaves the network: large uploads, tunnels and calls at a fixed pace. HTTP/3 goes in QUIC, over UDP, and counts the same. Uploads are
    added up by name, because one service answers at many addresses. What has no name, or was too little by name, is added up by address. */
function findSent(x) {
  const { P, C, mine, tree, tcp, uc, byS, nm, F_, each, priv, out } = x;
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
}

/** Passwords, tokens and files that cross in the clear. */
function findClear(x) {
  const { P, C, app, ntlm, simple, llm, tcp, uc, byS, nm, sv, F_, each, priv } = x;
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
}

/** Active Directory, answers of DNS, SSH and industrial networks. */
function findDirectory(x) {
  const { P, C, app, ssh, otw, roast, noPre, ntl, copies, dnsTx, uc, byS, F_, each, priv, AP, Q } = x;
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
}

/** The signs of each host added up, and the finding of the hosts with several steps of an attack. */
function findRisk(x) {
  const { C, D, uc, F_, inside } = x;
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
  return { risk };
}
