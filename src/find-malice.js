/* Detectors of what an attack does, and of what it leaves behind. */

/** An application that uses its own Redis inside the network is common. From outside, or changing the settings, it is not. */
function findOpenServices(x) {
  const { B, tcp, F_, feat, byS, hev, priv, group, hit, drop } = x;
  {
    const OP = { 2375: 'Docker API', 9200: 'Elasticsearch', 2379: 'etcd', 10250: 'kubelet', 10255: 'kubelet' };
    const l = hev
      .filter(
        (h) =>
          OP[h[0].port] &&
          h[2] >= 200 &&
          h[2] < 300 &&
          h[3].url &&
          !h[3].au &&
          !/^\/(_ping|health|healthz|livez|readyz|metrics)?(\?|$)/.test(h[3].url),
      )
      .map((h) => [h[3], h[0], h[1], OP[h[0].port]]);
    for (const v of group(
      B.db.filter((e) => e[1].port === 6379),
      (e) => e[1],
    ).values()) {
      if (!v.some((e) => e[0].au)) {
        const o = v.find((e) => e[0].ok);
        if (o && o[1].synT !== undefined && (!priv(o[1].a) || !priv(o[1].b) || v.some((e) => e[0].ad))) {
          l.push([o[0], o[1], o[2], 'Redis']);
        }
      }
    }
    for (const y of group(l, (e) => byS(e[1])).values()) {
      hit('svc-open', y, {
        sub: byS(y[0][1]),
        what: y[0][3],
        sev: y.some((e) => !priv(e[1].a) || !priv(e[1].b)) ? 'crit' : undefined,
        ws: wip(y[0][1].b) + ' && tcp.port == ' + y[0][1].port,
      });
    }
  }
  {
    const l = tcp.filter(
      (c) =>
        c.port === 49 &&
        c.saT !== undefined &&
        c.s[0].bytes > 0 &&
        !c.s[1].bytes &&
        (c.s[1].fin || (c.rst && c.rstBy === 1)),
    );
    if (tcp.some((c) => c.port === 49)) feat.add('tacacs');
    for (const y of group(l, (c) => c.b).values()) {
      if (y.length >= 2) {
        F_('tacacs-drop', y, { sub: y[0].b, ws: 'tacplus && ' + wip(y[0].b) });
        drop('tcp-reset', (d) => d.sub === byS(y[0]));
      }
    }
  }
}

/** Active Directory. A domain controller is who answers Kerberos or LDAP and does not ask it. */
function findControllers(x) {
  const { C, B, F_, uc, nm, hev, at, group, hit } = x;
  {
    const dc = new Set(
      C.filter((c) => (c.port === 88 || c.port === 389) && (c.nrep || (c.n && c.n[1]))).map((c) => c.b),
    );
    const R = [...B.dce, ...B.smb.filter((e) => e[0].rp)];
    const by = (f, k = (e) => e[1].a + '|' + e[1].b) =>
      group(
        R.filter((e) => f(e[0].rp[0], e[0].rp[1], e)),
        k,
      ).values();
    const S = (id, l, o = {}) => hit(id, l, { sub: l[0][1].a + '|' + l[0][1].b, cl0: l[0][1].a, ...o });
    for (const l of by((i, o, e) => i === 'drsuapi' && o === 3 && !dc.has(e[1].a))) {
      S('ad-dcsync', l, { ws: 'drsuapi && dcerpc.opnum == 3' });
    }
    for (const l of by(
      (i, o) => i === 'winreg' && (o === 20 || o === 31),
      (e) => e[1].a,
    )) {
      S('reg-save', l, {
        sub: l[0][1].a,
        names: uc(l.map((e) => nm(e[1].b))),
        ws: 'winreg && dcerpc.opnum in {20, 31}',
      });
    }
    // a computer that joins the domain also creates an account, and its name ends with $
    for (const l of by(
      (i, o, e) =>
        i === 'samr' &&
        ([22, 31, 52].includes(o) || ((o === 12 || o === 50) && e[0].rp[2] && !/[$?]/.test(e[0].rp[2]))),
    )) {
      const mk = l.filter((e) => e[0].rp[2]);
      S('acct-new', l, {
        names: uc(mk.map((e) => e[0].rp[2])),
        mk: mk.length ? 1 : 0,
        gr: mk.length < l.length ? 1 : 0,
        ws: 'samr && dcerpc.opnum in {12, 22, 31, 50, 52}',
      });
    }
    for (const l of by(
      (i, o) => i === 'IWbemServices' && (o === 24 || o === 25),
      (e) => e[1].a,
    )) {
      S('wmi-exec', l, {
        sub: l[0][1].a,
        names: uc(l.map((e) => nm(e[1].b))),
        ws: 'dcerpc.opnum in {24, 25} && ' + wip(l[0][1].a),
      });
    }
    for (const l of by(
      (i, o) => i === 'svcctl' && [12, 24, 44, 45, 60].includes(o),
      (e) => e[1].a,
    )) {
      S('win-svc', l, {
        sub: l[0][1].a,
        names: uc(l.map((e) => nm(e[1].b))),
        ws: 'svcctl && dcerpc.opnum in {12, 24, 44, 45, 60}',
      });
    }
    for (const l of by(
      (i, o) => (i === 'ITaskSchedulerService' && o === 1) || (i === 'atsvc' && o === 0),
      (e) => e[1].a,
    )) {
      S('win-task', l, { sub: l[0][1].a, names: uc(l.map((e) => nm(e[1].b))), ws: 'atsvc || taskschedulerservice' });
    }
    for (const l of by(
      (i, o, e) =>
        i === 'efsrpc' ||
        (i === 'netdfs' && (o === 12 || o === 13)) ||
        (i === 'fsrvp' && (o === 8 || o === 9)) ||
        (i === 'spoolss' && o === 65 && dc.has(e[1].b)),
    )) {
      S('win-coerce', l, {
        err: uc(
          l.map(
            (e) =>
              ({
                efsrpc: 'EFSRPC (PetitPotam)',
                netdfs: 'DFSNM (DFSCoerce)',
                fsrvp: 'FSRVP (ShadowCoerce)',
                spoolss: 'RPRN (PrinterBug)',
              })[e[0].rp[0]],
          ),
        ),
        ws: '(efs || netdfs || fsrvp || spoolss) && ' + wip(l[0][1].a),
      });
    }
    for (const l of by((i, o) => i === 'netlogon' && (o === 26 || o === 15 || o === 5))) {
      if (l.length >= 50) S('zerologon', l, { ws: 'rpc_netlogon && dcerpc.opnum in {4, 15, 26}' });
    }
  }
  {
    const l = hev.filter((h) => h[3].url && /^\/certsrv\//i.test(h[3].url) && !TLSP.has(h[0].port) && !h[0].ch);
    for (const y of group(l, (h) => h[0].b).values()) {
      F_(
        'adcs-web',
        y.map((h) => h[0]),
        {
          show: y.flatMap((h) => [h.rq, h[1]]),
          sub: y[0][0].b,
          n: y.length,
          got: y.some((h) => /certfnsh/i.test(h[3].url) && h[2] === 200) ? 1 : 0,
          t: at(y[0][1]).t,
          ws: 'http.request.uri contains "certsrv" && ' + wip(y[0][0].b),
        },
      );
    }
  }
  {
    const l = hev.filter((h) => h[3].me === 'POST' && /^\/wsman\?PSVersion=/i.test(h[3].url || '') && h[2] < 400);
    for (const y of group(l, (h) => h[0].a).values()) {
      F_(
        'winrm-ps',
        y.map((h) => h[0]),
        {
          show: y.flatMap((h) => [h.rq, h[1]]),
          sub: y[0][0].a,
          cl0: y[0][0].a,
          n: uc(y.map((h) => h[0])).length,
          names: uc(y.map((h) => nm(h[0].b))),
          t: at(y[0][1]).t,
          ws: 'http.request.uri contains "wsman" && ' + wip(y[0][0].a),
        },
      );
    }
  }
}

/**  */
function findCalls(x) {
  const { D, B, uc, byS, nm, at, group, hit } = x;

  const COMMON =
    /^(bak|old|tmp|temp|part|partial|crdownload|docx?|xlsx?|pptx?|pdf|txt|csv|jpe?g|png|gif|zip|gz|7z|log|xml|json|html?|js|css|exe|dll|msi|dat|db|sql|mp4|mp3|wav|bk|orig|new|ok|done|processed|filepart|download|rar|eml|msg|pst|dwg|psd|ai|ini|cfg|conf|md|rtf|odt|ods|svg|tiff?|bmp|heic|mov|avi|iso|vhdx?)$/i;
  for (const l of group(
    B.smb.filter((e) => e[0].ren),
    (e) => e[1].a,
  ).values()) {
    const g = group(l, (e) => {
      const m = /\.([^.\\]{3,20})$/.exec(e[0].ren);
      return m && !COMMON.test(m[1]) ? m[1].toLowerCase() : '';
    });
    for (const [k, y] of g) {
      if (k && uc(y.map((e) => e[0].ren)).length >= 20) {
        hit('smb-ransom', y, {
          sub: y[0][1].a,
          cl0: y[0][1].a,
          ext: '.' + k,
          names: uc(y.map((e) => nm(e[1].b))),
          n: y.length,
          ws: 'smb2.filename contains ".' + k.replace(/[^\w]/g, '') + '" || smb2.file_rename_info',
        });
      }
    }
  }
  const ransom = () => new Set(D.filter((d) => d.sig === 'smb-ransom').map((d) => d.sub));
  const noted = ransom();
  for (const l of group(
    B.smb.filter((e) => e[0].op),
    (e) => e[1].a,
  ).values()) {
    if (noted.has(l[0][1].a)) continue;
    const f = group(
      l.filter((e) => e[0].mk),
      (e) => e[0].op.split('\\').pop().toLowerCase(),
    );
    for (const [k, y] of f) {
      if (uc(y.map((e) => e[0].op.toLowerCase())).length >= 8) {
        hit('smb-ransom', y, {
          sub: y[0][1].a,
          cl0: y[0][1].a,
          ext: k,
          names: uc(y.map((e) => nm(e[1].b))),
          n: y.length,
          ws: 'smb2.cmd == 5 && smb2.filename contains "' + k.replace(/[^\w .-]/g, '') + '"',
        });
      }
    }
  }
  // many files that were already there, changed in a short time. Whoever renames them all has its own finding, with the same evidence
  const known = ransom();
  for (const l of group(
    B.smb.filter((e) => e[0].fc),
    (e) => e[1].a,
  ).values()) {
    const a = l[0][1].a;
    if (known.has(a)) continue;
    const v = l
      .flatMap((e) => e[0].fc.map((f) => ({ f: e[1].b + '\\' + f[0], k: f[1], rd: f[2], t: at(e[2]).t, e })))
      .sort((p, q) => p.t - q.t);
    const m = new Map();
    let i = 0;
    let w = null;
    for (let j = 0; j < v.length; j++) {
      m.set(v[j].f, (m.get(v[j].f) || 0) + 1);
      while (v[j].t - v[i].t > 300) {
        const n = m.get(v[i].f) - 1;
        if (n) {
          m.set(v[i].f, n);
        } else {
          m.delete(v[i].f);
        }
        i++;
      }
      if (m.size >= 100 && (!w || m.size > w.n)) w = { n: m.size, i, j };
    }
    if (!w) continue;
    const y = v.slice(w.i, w.j + 1);
    const dirs = uc(y.map((o) => o.f.slice(0, o.f.lastIndexOf('\\')))).length;
    if (dirs < 3) continue;
    const one = new Map(y.map((o) => [o.f, o]));
    const of = (k) => [...one.values()].filter((o) => o.k === k).length;
    const rw = [...one.values()].filter((o) => o.k === 9 && o.rd).length;
    hit(
      'smb-mass-write',
      y.map((o) => o.e),
      {
        sub: a,
        cl0: a,
        names: uc(y.map((o) => nm(o.e[1].b))),
        n: w.n,
        dirs,
        wr: of(9),
        mv: of(10),
        rm: of(13),
        rw,
        span: y.at(-1).t - y[0].t,
        cf: rw >= 100 ? 2 : undefined,
        t: y[0].t,
        ws: 'smb2.cmd in {9, 17} && ' + wip(a),
      },
    );
  }
  const gs = B.smb.filter((e) => e[0].gs);
  for (const y of group(gs, (e) => byS(e[1])).values()) hit('smb-guest', y, { ws: 'smb2.ses_flags.guest == 1' });
  const ns = B.smb.filter((e) => e[0].sg === 0 && (e[1].nu || x.ntlm.has(e[1])));
  if (ns.length) {
    hit('smb-nosign', ns, {
      names: uc(ns.map((e) => nm(e[1].b))),
      n: uc(ns.map((e) => e[1].b)).length,
      ws: 'smb2.sec_mode.sign_required == 0 && smb2.flags.response == 1',
    });
  }
}

/** Servers of Windows and Linux: what an attack leaves behind, and what stops their work an attack on a site, and then the server obeys: it calls the address of the attack, calls the attacker, or prints the output of a command. */
function findAftermath(x) {
  const { C, B, tcp, F_, uc, nm, dnsTx, names, look, priv, at, src, group } = x;
  {
    const put = new Map();
    const add = (c, o, p, i) => {
      const k = c.b + '|' + p.how;
      const m = put.get(k);
      if (m) {
        m.c.push(c, ...o);
      } else {
        put.set(k, { c: [c, ...o], p, i });
      }
    };
    const RANK = { out: 0, cb: 1, back: 2, fresh: 3 };
    for (const e of B.http) {
      if (e[0].out) {
        const q = look.reply(e[1], e[2]);
        const r = q ? q[3] : {};
        if (e[0].out[1] || r.atk) {
          add(e[1], [], { how: 'out', err: e[0].out[0], url: r.url ? (r.me + ' ' + r.url).slice(0, 80) : '' }, e[2]);
        }
      }
    }
    // the calls that each server makes, in order of time, and when it first called each address
    const from = group(
      tcp.filter((c) => c.synT !== undefined).sort((p, q) => p.synT - q.synT),
      (c) => c.a,
    );
    const asked = group(dnsTx, (x) => x.c.a);
    const first = new Map();
    const out1 = new Map();
    for (const [a, l] of from) {
      for (const o of l) {
        const k = a + '|' + o.b;
        if (!first.has(k)) first.set(k, o.synT);
        if (!out1.has(a) && !priv(o.b)) out1.set(a, o.synT);
      }
    }
    const after = (l, t, s) => {
      let lo = 0;
      let hi = l.length;
      while (lo < hi) {
        const m = (lo + hi) >> 1;
        if (l[m].synT < t) {
          lo = m + 1;
        } else {
          hi = m;
        }
      }
      const r = [];
      for (; lo < l.length && l[lo].synT <= t + s && r.length < 2000; lo++) r.push(l[lo]);
      return r;
    };
    for (const c of C) {
      if (c.atk) {
        for (const i of c.atk.slice(0, 50)) {
          const p = at(i);
          const q = [p.app, ...(p.more || [])].find((a) => a && a.atk);
          if (!q) continue;
          const S = c.b;
          const url = (q.me + ' ' + q.url).slice(0, 80);
          const nx = after(from.get(S) || [], p.t, 60);
          const old = (d) => first.get(S + '|' + d) < p.t;
          const base = { url, to: '' };
          if (q.cb && q.cb !== S) {
            const o = nx.filter((o) => o.b === q.cb || names.get(o.b) === q.cb);
            const dq = (asked.get(S) || []).filter((x) => x.t >= p.t && x.t <= p.t + 60 && x.q.toLowerCase() === q.cb);
            if (o.length || dq.length) {
              add(c, o.length ? o : dq.map((x) => x.c), { ...base, how: 'cb', to: q.cb }, i);
              continue;
            }
          }
          const b = nx.filter((o) => o.b === c.a && !old(c.a));
          if (b.length) {
            add(c, b, { ...base, how: 'back', to: nm(c.a) }, i);
            continue;
          }
          // a server that never calls anyone, and calls a stranger right after
          const f = nx.find((o) => o.synT <= p.t + 10 && !priv(o.b) && o.saT !== undefined);
          if (f && p.t >= 60 && !(out1.get(S) < p.t)) add(c, [f], { ...base, how: 'fresh', to: nm(f.b) }, i);
        }
      }
    }
    const by = group([...put.values()], (m) => m.c[0].b);
    for (const l of by.values()) {
      l.sort((p, q) => RANK[p.p.how] - RANK[q.p.how]);
      const m = l[0];
      const c = m.c[0];
      F_(
        'web-hit',
        l.flatMap((m) => m.c),
        {
          proof: [...l.map((m) => m.i), ...l.flatMap((m) => m.c.slice(1).map((o) => o.pk[0]))],
          sub: c.b,
          cl0: c.b,
          ip: c.b,
          srv: nm(c.b),
          by: nm(c.a),
          n: l.length,
          ...m.p,
          out: m.p.how === 'out' ? 1 : 0,
          cf: m.p.how === 'fresh' ? 1 : undefined,
          sev: m.p.how === 'fresh' ? 'warn' : undefined,
          t: at(m.i).t,
          ws:
            m.p.how === 'out'
              ? 'http && ' + wip(c.b)
              : '(' + wip(c.a) + ' && http) || ' + wip(c.b, 'src') + ' && tcp.flags == 0x002',
        },
      );
    }
  }
  // a terminal that travels in the clear, given by the side that called (or by an open port)
  for (const l of group(B.shell, (e) => src(e) + '|' + at(e[2]).dst).values()) {
    const e = l[0];
    const p = at(e[2]);
    const c = e[1];
    const rev = p.src === c.a && c.synT !== undefined ? 1 : 0;
    F_('rev-shell', uc(l.map((e) => e[1])), {
      proof: l.map((e) => e[2]),
      sub: p.src + '|' + p.dst,
      cl0: p.src,
      host: nm(p.src),
      peer: nm(p.dst),
      port: String(c.port),
      rev,
      err: e[0].sh,
      n: uc(l.map((e) => e[1])).length,
      sev: rev ? undefined : 'warn',
      t: p.t,
      ws: wip(p.src) + ' && ' + wip(p.dst) + ' && tcp.port == ' + c.port,
    });
  }
}

/** Many refusals, and then one that stays. */
function findGuessed(x) {
  const { B, tcp, F_, uc, byS, priv, at, group } = x;

  const L = new Set([22, 3389, 5900]);
  const md = (a) => a.sort((p, q) => p - q)[a.length >> 1];
  for (const l of group(
    tcp.filter((c) => L.has(c.port) && c.saT !== undefined),
    (c) => c.a + '|' + byS(c),
  ).values()) {
    if (l.length < 11) continue;
    const f = l.filter((c) => c.t1 - c.t0 < 15 && c.bytes < 9000 && (c.closed || c.rst));
    if (f.length < 10 || f[9].t0 - f[0].t0 > 900) continue;
    const w = l.find(
      (c) =>
        c.t0 > f[9].t0 &&
        !f.includes(c) &&
        c.bytes >= 3 * md(f.map((c) => c.bytes)) &&
        (c.t1 - c.t0 >= 30 || c.bytes >= 30000),
    );
    if (w) {
      F_('login-won', [w, ...f], {
        sub: w.a + '|' + byS(w),
        cl0: w.a,
        n: f.filter((c) => c.t0 < w.t0).length,
        dur: w.t1 - w.t0,
        vol: w.bytes,
        sure: 0,
        sev: priv(w.a) ? 'warn' : undefined,
        user: '',
        t: w.t0,
        on: f[0].t0,
        ws: wip(w.a) + ' && ' + wip(w.b) + ' && tcp.port == ' + w.port,
      });
    }
  }
  const no = group(
    x.app.filter((e) => e[0].k === 'smb' && e[0].cl === 'logon'),
    (e) => e[1].a + '|' + e[1].b,
  );
  for (const [k, l] of no) {
    if (l.length < 10) continue;
    const ok = B.smb.find((e) => e[0].in && !e[0].gs && e[1].a + '|' + e[1].b === k && e[2] > l[9][2]);
    if (ok) {
      F_('login-won', uc([ok[1], ...l.map((e) => e[1])]), {
        proof: [ok[2], ...l.map((e) => e[2])],
        sub: k,
        cl0: ok[1].a,
        n: l.filter((e) => e[2] < ok[2]).length,
        sure: 1,
        cf: 2,
        user: ok[1].nu || '',
        dur: 0,
        vol: 0,
        t: at(ok[2]).t,
        on: at(l[0][2]).t,
        ws: 'smb2.cmd == 1 && smb2.flags.response == 1 && ' + wip(ok[1].a) + ' && ' + wip(ok[1].b),
      });
    }
  }
}

/** The same challenge in two connections: who is in the middle passes the login on. */
function findRelay(x) {
  const { B, F_, uc, byS, nm, sv, at, group } = x;
  {
    const N = group(
      [...B.smb, ...B.http, ...B.ldap].filter((e) => e[0].nc),
      (e) => e[0].nc,
    );
    const L = [];
    for (const l of N.values()) {
      if (l.length < 2) continue;
      for (const p of l) {
        const q = l.find(
          (q) => q[1] !== p[1] && q[1].b === p[1].a && q[1].a !== p[1].b && !(p[0].k === 'http' && q[0].k === 'http'),
        );
        if (q) {
          L.push([p, q]);
          break;
        }
      }
    }
    for (const l of group(L, (e) => e[0][1].a).values()) {
      const [p, q] = l[0];
      const m = p[1].a;
      F_(
        'ntlm-relay',
        l.flatMap((e) => [e[0][1], e[1][1]]),
        {
          proof: l.flatMap((e) => [e[0][2], e[1][2]]),
          sub: m,
          cl0: m,
          ip: p[1].b,
          who: nm(q[1].a),
          to: nm(p[1].b),
          k0: q[0].k.toUpperCase(),
          k1: p[0].k.toUpperCase(),
          n: l.length,
          t: at(Math.min(p[2], q[2])).t,
          ws: 'ntlmssp.ntlmserverchallenge == ' + p[0].nc.replace(/..(?=.)/g, '$&:'),
        },
      );
    }
  }
  // the server that shows another identity
  for (const l of group(
    B.ssh.filter((e) => e[0].hk),
    (e) => byS(e[1]) + '|' + e[0].hk[0],
  ).values()) {
    const k = uc(l.map((e) => e[0].hk[1]));
    if (k.length < 2) continue;
    const j = l.findIndex((e) => e[0].hk[1] !== k[0]);
    const turns = l.filter((e, i) => i && e[0].hk[1] !== l[i - 1][0].hk[1]).length;
    const c = l[j][1];
    F_(
      'ssh-hostkey',
      l.map((e) => e[1]),
      {
        show: l.map((e) => e[2]),
        sub: byS(c) + '|' + l[0][0].hk[0],
        ip: c.b,
        svc: sv(c.b, c.port),
        what: l[0][0].hk[0],
        a: k[0],
        b: k[1],
        n: k.length,
        alt: turns > 1 ? 1 : 0,
        t: at(l[j][2]).t,
        on: at(l[0][2]).t,
        ws: 'ssh.message_code in {31, 33} && ' + wip(c.b),
      },
    );
  }
}

/** Names of the local network: two machines answer the same question, each with its own address, or one answers for every name. */
function findFakeNames(x) {
  const { F_, uc, near, at, group } = x;

  const mk = (e) => at(e[2]);
  const ok = near.filter((e) => !e[0].grp && !e[0].rc && e[0].ans.length && e[0].q);
  const W = (q) => ({ ws: '(llmnr || nbns) && ' + wip(mk(q).src) });
  const pr = (e) => (mk(e).sp === 137 ? 'NetBIOS' : 'LLMNR');
  const seen = new Set();
  for (const l of group(ok, (e) =>
    [mk(e).dst, mk(e).dp, pr(e), e[0].id, e[0].ty, e[0].q.toLowerCase()].join('|'),
  ).values()) {
    const p = l[0];
    const q = l.find(
      (q) =>
        mk(q).src !== mk(p).src &&
        mk(q).sm !== mk(p).sm &&
        mk(q).t - mk(p).t < 2 &&
        !q[0].ans.some((a) => p[0].ans.includes(a)),
    );
    if (!q || seen.has(mk(p).src + mk(q).src)) continue;
    seen.add(mk(p).src + mk(q).src);
    F_('name-conflict-local', [p[1], q[1]], {
      show: [p[2], q[2]],
      sub: mk(p).src + '|' + mk(q).src,
      cl0: mk(p).dst,
      name: p[0].q,
      proto: pr(p),
      a: p[0].ans,
      b: q[0].ans,
      who: mk(p).src,
      to: mk(q).src,
      many: 0,
      n: 2,
      t: mk(q).t,
      on: mk(p).t,
      ws: '(llmnr || nbns) && (' + wip(mk(p).src) + ' || ' + wip(mk(q).src) + ')',
    });
  }
  for (const l of group(
    ok.filter((e) => pr(e) === 'LLMNR'),
    (e) => mk(e).src,
  ).values()) {
    let j = 0;
    for (let i = 0; i < l.length; i++) {
      while (mk(l[i]).t - mk(l[j]).t > 60) j++;
      const n = uc(l.slice(j, i + 1).map((e) => e[0].q.toLowerCase()));
      if (n.length < 5) continue;
      const all = uc(l.map((e) => e[0].q.toLowerCase()));
      F_(
        'name-conflict-local',
        l.map((e) => e[1]),
        {
          show: l.map((e) => e[2]),
          sub: mk(l[0]).src,
          cl0: mk(l[0]).src,
          name: '',
          names: all,
          proto: 'LLMNR',
          who: mk(l[0]).src,
          many: all.length,
          n: all.length,
          t: mk(l[0]).t,
          ...W(l[0]),
        },
      );
      break;
    }
  }
}

/** The same bytes of the conversation, twice and different: somebody else wrote one of them. */
function findInjected(x) {
  const { P, C, B, cap, F_, byS, nm, priv, at, group, hit } = x;
  if (cap.clash) {
    const no = new Map(
      cap.clash.L.flatMap((e) => [
        [e[0], -1],
        [e[1], -1],
      ]),
    );
    for (let i = 0; i < P.length; i++) {
      const k = P.at(i).i;
      if (no.has(k)) no.set(k, i);
    }
    for (const l of group(
      cap.clash.L.map(([i, j, d]) => [at(no.get(i)), at(no.get(j)), d]).filter((e) => e[0] && e[1] && C[e[1].c]),
      (e) => byS(C[e[1].c]),
    ).values()) {
      const [p, q, d] = l[0];
      F_(
        'tcp-conflict',
        l.map((e) => C[e[1].c]),
        {
          show: l.flatMap((e) => [e[0].n, e[1].n]),
          n: l.length,
          bytes: d,
          i: String(p.i),
          j: String(q.i),
          who: nm(p.src),
          l0: (p.ttl !== q.ttl && p.ttl) || 0,
          l1: q.ttl || 0,
          more: l.length > 1 ? l.length : 0,
          t: q.t,
          on: p.t,
          ws:
            cap.files.length === 1
              ? 'frame.number in {' + [p.i, q.i].join(', ') + '}'
              : wip(C[q.c].b) + ' && tcp.port == ' + C[q.c].port + ' && tcp.analysis.retransmission',
        },
      );
    }
  }
  // the screen or the files of the server, for anyone who asks. A public mirror of files is open on purpose
  for (const l of group(
    B.desk.filter((e) => e[1].a !== e[1].b && (e[0].open !== 'rsync' || priv(e[1].b))),
    (e) => byS(e[1]),
  ).values()) {
    hit('desk-open', l, {
      sub: byS(l[0][1]),
      what: l[0][0].open,
      scr: l[0][0].open === 'rsync' ? 0 : 1,
      sev: l.some((e) => !priv(e[1].a) || !priv(e[1].b)) ? 'crit' : undefined,
      ws: wip(l[0][1].b) + ' && tcp.port == ' + l[0][1].port,
    });
  }
}

/** Web, in the clear or opened by Boss Mode. */
function findWeb(x) {
  const { B, F_, uc, byS, hev, look, at, group, hit, drop } = x;
  for (const l of group(
    hev.filter((h) => h[3].url),
    (h) => h[0].a + '|' + byS(h[0]),
  ).values()) {
    const c = l[0][0];
    const nf = l.filter((h) => h[2] === 404 || h[2] === 403 || h[2] === 400);
    const path = (h) => h[3].url.split('?')[0];
    if (uc(nf.map(path)).length >= 30 && nf.length >= l.length * 0.7) {
      F_('web-scan', uc(nf.map((h) => h[0])), {
        proof: nf.map((h) => h[1]),
        sub: c.a + '|' + byS(c),
        cl0: c.a,
        n: nf.length,
        all: l.length,
        url: nf.slice(0, 3).map((h) => path(h).slice(0, 40)),
        ok: l.filter((h) => h[2] === 200).length,
        t: at(nf[0][1]).t,
        ws: 'http.response.code == 404 && ' + wip(c.a),
      });
      drop('http-404', (d) => d.p.clients.length === 1 && d.p.clients[0] === c.a && d.sub === byS(c) + '|404');
    }
    for (const y of group(
      l.filter((h) => h[2] === 401 || (h[2] === 403 && h[3].me === 'POST')),
      path,
    ).values()) {
      const u = path(y[0]);
      const ok = l.find((h) => path(h) === u && h[2] < 400 && h[1] > y[0][1] && h[3].me === y[0][3].me);
      const pw = y.filter((h) => h[3].au === 1 || (h[3].me === 'POST' && h[3].au !== 2));
      if (pw.length >= 10) {
        F_('web-brute', uc(pw.map((h) => h[0])), {
          proof: pw.map((h) => h[1]),
          sub: c.a + '|' + byS(c) + u,
          cl0: c.a,
          n: pw.length,
          url: (y[0][3].me + ' ' + u).slice(0, 80),
          got: ok ? 1 : 0,
          sev: ok ? 'crit' : undefined,
          t: at(pw[0][1]).t,
          ws: 'http.response.code in {401, 403} && ' + wip(c.a),
        });
      }
    }
  }
  for (const l of group(
    B.http.filter((e) => e[0].leak),
    (e) => byS(e[1]),
  ).values()) {
    const q = look.reply(l[0][1], l[0][2]);
    hit('web-leak', l, {
      sub: byS(l[0][1]),
      err: uc(l.map((e) => e[0].leak)),
      url: q && q[3].url ? q[3].url.slice(0, 80) : '',
      ws: 'http.response.code == 200 && ' + wip(l[0][1].b),
    });
  }
}

/** Habits of malicious programs that open no doubt about the port, only about the destination. */
function findHabits(x) {
  const { B, tcp, F_, uc, byS, nm, hev, names, look, priv, at, group, sum, hit, drop } = x;

  const out = tcp.filter((c) => priv(c.a) && !priv(c.b) && !isMulti(c.b) && c.saT !== undefined);
  const ask = (c) => c.req || {};
  const said = (i, k) => {
    const p = at(i);
    return (p.app && p.app[k]) || (p.more || []).some((a) => a[k]);
  };
  for (const l of group(
    out.filter((c) => c.port === 445 || c.port === 139),
    (c) => c.a,
  ).values()) {
    F_('smb-out', l, {
      sub: l[0].a,
      cl0: l[0].a,
      names: uc(l.map((c) => nm(c.b))),
      rec: sum(l, (c) => c.s[1].bytes),
      vol: sum(l, (c) => c.s[0].bytes),
      ws: wip(l[0].a) + ' && ' + wip(l[0].b) + ' && tcp.port in {139, 445}',
    });
  }
  const EXT = /\.(png|jpe?g|gif|bmp|rar|zip|7z|pdf|txt|ico|css)(\?|$)/i;
  const od = B.http
    .map((e) => [...e, look.reply(e[1], e[2])])
    .filter((e) => e[0].odd && !priv(e[1].b) && (KIND2.test(e[0].odd) || (e[3] && EXT.test(e[3][3].url || ''))));
  for (const l of group(od, (e) => byS(e[1])).values()) {
    hit('odd-file', l, {
      sub: byS(l[0][1]),
      cl0: l[0][1].a,
      url: l[0][3] && l[0][3][3].url ? l[0][3][3].url.slice(0, 80) : '',
      ty: l[0][0].odd,
      ws: 'http.response && ' + wip(l[0][1].b),
    });
  }
  for (const c of out) {
    if (
      !PORTS[c.port] &&
      c.port > 1023 &&
      !c.ch &&
      !c.sni &&
      !c.nm &&
      !names.has(c.b) &&
      c.s[0].bytes >= 1e5 &&
      c.s[0].bytes >= c.s[1].bytes * 5 &&
      c.s[0].bytes < 1e7
    ) {
      F_('odd-up', [c], {
        sub: c.a + '|' + byS(c),
        cl0: c.a,
        vol: c.s[0].bytes,
        rec: c.s[1].bytes,
        ws: wip(c.b) + ' && tcp.port == ' + c.port,
      });
    }
  }
  const refusedBy = new Set(hev.filter((h) => h[2] >= 400).map((h) => h[0]));
  for (const l of group(
    out.filter((c) => ask(c).host === c.b && c.s[1].bytes >= 5e4 && !refusedBy.has(c)),
    (c) => c.a + '|' + c.b,
  ).values()) {
    F_('raw-ip', l, {
      proof: l.map((c) => c.pk.find((i) => said(i, 'me'))),
      sub: l[0].a + '|' + l[0].b,
      cl0: l[0].a,
      url: (l[0].url || '').slice(0, 80),
      rec: sum(l, (c) => c.s[1].bytes),
      ws: 'http && ' + wip(l[0].b),
    });
  }
  /* A public server that signs its own certificate, and a machine that goes on all the same. A browser stops there, and so does a program that checks.
         Equipment and VPNs do it too, so two more signs are asked for: called by its address or with a name that is not in the certificate, a port that
         is not one of TLS, a server that only this machine uses, or a machine that keeps coming back. A resumed session shows no certificate, and counts as coming back. */
  {
    const went = (c) => {
      let k = -1;
      let s0;
      for (const i of c.pk) {
        const p = at(i);
        if (p.cert) k = 0;
        else if (k < 0 || !(p.pl > 0) || p.ev === 'cdup') continue;
        else if (p.dir) k = k === 1 ? 2 : k;
        else if (k === 0) k = 1;
        else if (k === 2) {
          s0 = s0 ?? p.seq;
          if (((p.seq + p.pl - s0) | 0) >= 64) return true;
        }
      }
      return false;
    }; // the client spoke, the server closed the handshake, and the client sent data: more than a goodbye
    const refused = new Set(x.alerts.map((e) => e[0]));
    const by = new Map();
    for (const c of out) {
      const s = by.get(c.b);
      if (s) {
        s.add(c.a);
      } else {
        by.set(c.b, new Set([c.a]));
      }
    }
    const many = new Set(out.map((c) => c.a)).size;
    for (const all of group(
      out.filter((c) => c.ch && !refused.has(c)),
      (c) => c.a + '|' + byS(c),
    ).values()) {
      const own = all.filter((c) => c.cert && c.cert[2] && went(c));
      if (!own.length) continue;
      const c = own[0];
      const cn = c.cert[3] && c.cert[3].length ? c.cert[3] : c.cert[5] ? [c.cert[5]] : [];
      const span = most(all.map((y) => y.t0)) - least(all.map((y) => y.t0));
      const bare = own.every((y) => !y.sni) && !names.has(c.b) ? 1 : 0;
      const other =
        !bare && c.sni && cn.length && !/^[\d.:]+$/.test(c.sni) && !cn.some((n) => nameFits(n, c.sni)) ? 1 : 0;
      const odd = TLSP.has(c.port) ? 0 : 1;
      const only = many >= 5 && by.get(c.b).size === 1 ? 1 : 0;
      const back = all.length >= 3 && span >= 60 ? 1 : 0;
      if (bare + other + odd + only + back < 2) continue;
      F_('cert-out', all, {
        proof: own.map((y) => y.pk.find((i) => at(i).cert)),
        sub: c.a + '|' + byS(c),
        cl0: c.a,
        name: /[\p{L}\d]/u.test(cn[0] || '') ? cn[0].slice(0, 80) : '',
        bare,
        other: other ? c.sni : '',
        odd,
        only: only ? many - 1 : 0,
        back,
        span,
        t: at(c.pk.find((i) => at(i).cert)).t,
        ws: wip(c.a) + ' && ' + wip(c.b) + ' && tcp.port == ' + c.port + ' && tls',
      });
      const mine = new Set(all.map((y) => y.id));
      drop('tls-self', (d) => [...d.convs].every((i) => mine.has(i)));
    }
  }
  for (const l of group(
    out.filter((c) => /PowerShell|CertUtil URL Agent|mshta|cscript|wscript/i.test(ask(c).ua || '')),
    (c) => c.a + '|' + c.b,
  ).values()) {
    F_('agent-odd', l, {
      proof: l.map((c) => c.pk.find((i) => said(i, 'ua'))),
      sub: l[0].a + '|' + l[0].b,
      cl0: l[0].a,
      err: /CertUtil/i.test(ask(l[0]).ua)
        ? 'CertUtil'
        : /PowerShell/i.test(ask(l[0]).ua)
          ? 'PowerShell'
          : 'Windows Script Host',
      url: (l[0].url || '').slice(0, 80),
      ws: 'http.user_agent && ' + wip(l[0].b),
    });
  }
  const relay = new Set(tcp.filter((c) => c.port === 25 && c.saT !== undefined).map((c) => c.b));
  for (const l of group(
    out.filter((c) => c.port === 25 || c.port === 465 || c.port === 587),
    (c) => c.a,
  ).values()) {
    const h = uc(l.map((c) => c.b));
    if (h.length >= 8 && !relay.has(l[0].a)) {
      F_('mail-fan', l, {
        sub: l[0].a,
        cl0: l[0].a,
        n: h.length,
        names: h.map(nm),
        ws: wip(l[0].a, 'src') + ' && tcp.dstport in {25, 465, 587} && tcp.flags.syn == 1',
      });
    }
  }
}
