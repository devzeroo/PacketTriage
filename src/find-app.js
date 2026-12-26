/* Detectors of the applications: HTTP, databases, identity, mail, files, TLS, DNS and containers. */

/** A server that is slow, silent, or hangs up in the middle. */
function findSlowServer(x) {
  const { P, T, byS, F_, each } = x;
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
}

/** Errors and refusals of HTTP. */
function findHttp(x) {
  const { P, C, hev, landed, tcp, byS, F_, each } = x;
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
}

/** What databases, identity, files, mail and queues refuse. */
function findRefusals(x) {
  const { P, app, D, byS, F_, each } = x;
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
  return { AP };
}

/** Certificates, versions, and greetings that do not finish. */
function findTls(x) {
  const { cap, P, certs, alerts, tcp, T, uc, F_, each } = x;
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
}

/** Names that do not resolve, resolve slowly or resolve to something odd. */
function findDns(x) {
  const { dnsTx, tcp, dnsNo, dnsBad, dnsSlow, dns6, uc, F_, each, priv } = x;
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
  return { Q, sB };
}

/** Containers, gRPC, and the protocols of proto.js that answer with a code. */
function findCloud(x) {
  const { P, C, kthr, tfr, tfI, dnsTx, dnsNo, dnsBad, nfsNo, uc, byS, sv, F_, each, tmo, AP, Q, sB } = x;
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
}

/** TFTP and NFS that refuse. The answer may come from another port, so the server is who sent it. */
function findFiles(x) {
  const { P, app, uc, grp, nm, F_ } = x;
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
}
