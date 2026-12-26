/* ---------- findings of the local network, the routers, the balancers, Windows, Linux and the plant floor ----------
     The main loop of analyze() keeps here the messages that matter, by protocol: [message, conversation, packet]. finds() reads them at the end.
     Rule of the house: each one needs a proof in the packets, and has a planted capture and a healthy look-alike in tests/plant.py. */
const KEEP = Object.fromEntries(
  Object.entries({
    eapol: 0,
    lacp: 0,
    igmp: 0,
    eigrp: 0,
    dtp: 0,
    capwap: 0,
    isis: 0,
    ospf: 0,
    fhrp: 0,
    neigh: (a) => a.cdp || a.pf,
    stp: (a) => a.v !== undefined,
    pn: (a) => !a.g,
    opcua: (a) => a.open,
    dce: (a) => a.rp,
    ssh: (a) => a.kex || a.hk,
    shell: 0,
    desk: 0,
    ldap: (a) => a.nc,
    syslog: (a) => a.txt || a.fw,
    ha: 0,
    smb: (a) => a.rp || a.ren || a.fc || a.op || a.in || a.nc || a.sg !== undefined,
    mail: (a) => a.pw,
    mbox: (a) => a.pw,
    http: (a) => a.lb || a.waf || a.leak || a.odd || a.nc || a.out,
    db: (a) => a.ok || a.au || a.ad,
    dns: (a) => a.ede || a.cn || a.t0 || a.op || a.ty === 'AXFR' || a.xr,
  }).map(([k, f]) => [k, f || (() => true)]),
);
const DOH =
  /^(dns\.google|(.+\.)?cloudflare-dns\.com|(.+\.)?dns\.quad9\.net|doh\.opendns\.com|(.+\.)?dns\.nextdns\.io|dns\.nextdns\.io|doh\.cleanbrowsing\.org|(.+\.)?dns\.adguard(-dns)?\.com|doh\.dns\.sb|dns\.alidns\.com|doh\.pub)$/i;
// algorithms of SSH that were broken or retired (RFC 8758, 9142)
const SSHW =
  /^(3des-cbc|arcfour|blowfish-cbc|cast128-cbc|des-cbc|aes\d+-cbc|rijndael|diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|hmac-md5|ssh-dss)/;
const EDEN = {
  6: 'DNSSEC Bogus',
  7: 'Signature Expired',
  8: 'Signature Not Yet Valid',
  9: 'DNSKEY Missing',
  10: 'RRSIGs Missing',
  11: 'No Zone Key Bit Set',
  12: 'NSEC Missing',
};

// the copies that a middle box sends on: same packet, now from the address where it had arrived. -> servers that never answer in this capture
function quietOnes(fwd, C) {
  const talk = new Set();
  for (const c of C) {
    if (c.proto === 'ARP') continue;
    if (c.nrep || (c.n && c.n[1])) talk.add(c.b);
    if (c.proto !== 'TCP' || c.pk.length > (c.nrep || 0)) talk.add(c.a);
  }
  return new Map([...fwd].filter(([ip, f]) => f.n >= 3 && !talk.has(ip)));
}

// wrong checksums that come almost all from one machine: the card of who captures calculates them later
function oneCard(m, n) {
  const e = [...m].sort((a, b) => b[1] - a[1])[0];
  return e && m.size && e[1] >= n * 0.8 ? { host: e[0], pct: Math.round((e[1] / n) * 100) } : { host: '', pct: 0 };
}

function finds(x) {
  const {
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
    isMulti,
    dur,
    hev,
    dnsTx,
    names,
    macs,
    oneway,
    quiet,
    fail,
    near,
    look,
  } = x;
  const priv = isPriv;
  const at = (i) => P.at(i);
  const src = (e) => at(e[2]).src;
  const tag = (e) => at(e[2]).vlan || 0;
  const group = (a, f) => {
    const m = new Map();
    for (const v of a) {
      const k = f(v);
      const l = m.get(k);
      if (l) {
        l.push(v);
      } else {
        m.set(k, [v]);
      }
    }
    return m;
  };
  const sum = (a, f) => a.reduce((s, v) => s + f(v), 0);
  const last = (a) => a[a.length - 1];
  // the same cable or the same VLAN: in a capture of several interfaces, each one is a segment
  const seg =
    cap.ifs && cap.ifs.length > 1 && cap.files.length
      ? (e) => tag(e) + '|' + ifOf(cap, at(e[2]).i)
      : (e) => tag(e) + '';
  // e: list of [message, conversation, packet]
  const hit = (id, e, o = {}) => {
    const c = uc(e.map((v) => v[1])).slice(0, 2000);
    F_(id, c, { sub: '', n: e.length, t: at(e[0][2]).t, proof: e.map((v) => v[2]), ...o });
    return c;
  };
  const drop = (sig, f = () => true) => {
    for (let i = D.length - 1; i >= 0; i--) if (D[i].sig === sig && f(D[i])) D.splice(i, 1);
  };
  const net = (ip, m) =>
    ip
      .split('.')
      .map((v, i) => v & m.split('.')[i])
      .join('.');

  /* 802.1X, by station. The switch speaks EAP requests, success and failure; the station answers */
  {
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

  /* LACP. State bits: 8 in sync, 16 collecting, 32 distributing, 64 using defaults, 128 expired */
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

  /* IGMP: somebody has to ask, and only one */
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

  /* VLANs and links between switches */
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

  /* gateways in pairs */
  {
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

  /* EIGRP: neighbors need the same autonomous system and the same K values. 255 in all of them is a farewell */
  for (const l of group(
    B.eigrp.filter((e) => e[0].op === 5 && !e[0].ack && e[0].kv && !e[0].bye),
    seg,
  ).values()) {
    const by = [...group(l, src)].map(([ip, m]) => [ip, last(m)[0], uc(m.map((e) => e[0].as))]);
    if (by.length < 2) continue;
    const as = by.filter((y) => !by.some((w) => w !== y && w[2].some((v) => y[2].includes(v))));
    const k = uc(by.map((y) => y[1].kv));
    if (k.length > 1 || as.length) {
      hit('eigrp-mis', l, {
        sub: seg(l[0]),
        names: by.map((y) => y[0] + ': AS ' + y[2].join('/') + ', K ' + y[1].kv),
        as: k.length > 1 ? 0 : 1,
        ws: 'eigrp.opcode == 5',
      });
    }
  }
  {
    const l = B.eigrp.filter((e) => e[0].op === 10);
    if (l.length) hit('eigrp-sia', l, { names: uc(l.map(src)), ws: 'eigrp.opcode == 10 || eigrp.opcode == 11' });
  }

  /* OSPF version 2, by segment */
  {
    const he = (e) => e[0].ty === 1 && e[0].mask !== undefined;
    const clash = new Set();
    for (const [sg, all] of group(B.ospf, seg)) {
      const H = group(all.filter(he), src);
      const R = [...H].map(([ip, l]) => ({ ip, l, a: last(l)[0], m: at(l[0][2]).sm }));
      const same = (p, q) => p.a.area === q.a.area && p.a.hello === q.a.hello && p.a.dead === q.a.dead;
      const near = (p, q) => net(p.ip, p.a.mask) === net(q.ip, p.a.mask);
      const au = group(all, src);
      const ty = [...au].map(([ip, l]) => [ip, last(l)[0].au, last(l)[0].pw || '']);
      const AU = ['none', 'password', 'MD5'];
      if (ty.length > 1 && uc(ty.map((y) => y[1] + y[2])).length > 1) {
        clash.add(sg);
        hit('ospf-auth', all, {
          sub: sg,
          names: ty.map((y) => y[0] + ': ' + (AU[y[1]] || 'type ' + y[1])),
          same: uc(ty.map((y) => y[1])).length === 1 ? 1 : 0,
          ws: 'ospf.auth.type',
        });
      }
      const mt = group(
        all.filter((e) => e[0].ty === 2 && e[0].mtu),
        src,
      );
      const ms = [...mt].map(([ip, l]) => [ip, last(l)[0].mtu]);
      if (uc(ms.map((y) => y[1])).length > 1) {
        hit('ospf-mtu', [...mt.values()].flat(), {
          sub: sg,
          names: ms.map((y) => y[0] + ': ' + y[1]),
          ws: 'ospf.msg == 2',
        });
      }
      for (let i = 0; i < R.length; i++) {
        for (let j = i + 1; j < R.length; j++) {
          const p = R[i];
          const q = R[j];
          if (!near(p, q) || p.ip === q.ip) continue;
          if (p.a.rid === q.a.rid && p.m !== q.m) {
            clash.add(sg);
            hit('ospf-rid', [...p.l, ...q.l], {
              sub: sg + p.a.rid,
              rid: p.a.rid,
              names: [p.ip, q.ip],
              ws: 'ospf.srcrouter == ' + p.a.rid,
            });
            continue;
          }
          if (clash.has(sg) || !same(p, q)) continue;
          const sees = (u, w) => last(u.l)[0].nb.includes(w.a.rid);
          const from = Math.max(at(p.l[0][2]).t, at(q.l[0][2]).t);
          const late = (l) => l.filter((e) => at(e[2]).t > from + 0.5).length;
          if (late(p.l) < 3 || late(q.l) < 3) continue;
          const s1 = sees(p, q);
          const s2 = sees(q, p);
          if (s1 && s2) continue;
          const deaf = s1 ? q : p;
          const by = s1 || s2 ? [deaf.ip] : [p.ip, q.ip];
          hit('ospf-oneway', [...p.l, ...q.l], {
            sub: sg + p.ip + q.ip,
            names: by,
            both: s1 || s2 ? 0 : 1,
            other: s1 ? p.ip : q.ip,
            ws: 'ospf.msg == 1',
          });
        }
      }
      for (const r of R) {
        let gone = 0;
        let had = new Set();
        let t0 = null;
        const lost = new Set();
        for (const e of r.l) {
          const nb = new Set(e[0].nb);
          for (const v of had) {
            if (!nb.has(v)) {
              gone++;
              t0 ??= e;
              lost.add(v);
            }
          }
          had = nb;
        }
        if (gone >= 2) {
          hit('ospf-flap', r.l, {
            sub: sg + r.ip,
            ip: r.ip,
            n: gone,
            names: [...lost],
            t: at(t0[2]).t,
            ws: 'ospf.msg == 1 && ' + wip(r.ip),
          });
        }
      }
    }
  }
  // passwords of routing that anyone on the segment reads
  {
    const l = [
      ...B.ospf.filter((e) => e[0].au === 1).map((e) => ['OSPF', e]),
      ...B.isis.filter((e) => e[0].au === 1).map((e) => ['IS-IS', e]),
      ...B.fhrp.filter((e) => e[0].pw).map((e) => [e[0].p, e]),
    ];
    if (l.length) {
      hit(
        'route-clear',
        l.map((y) => y[1]),
        {
          names: uc(l.map((y) => y[0] + ' ' + src(y[1]))).slice(0, 30),
          proto: uc(l.map((y) => y[0])),
          std: l.some((y) => y[1][0].pw === 2 && /HSRP/.test(y[0])) ? 1 : 0,
          sev: l.every((y) => y[1][0].pw === 2 && /HSRP/.test(y[0])) ? 'info' : undefined,
          ws: 'ospf.auth.type == 1 || isis.hello.clv.type == 10 || vrrp.auth_type == 1 || hsrp.auth_data',
        },
      );
    }
  }

  /* IS-IS: hellos of the same segment */
  {
    const lv = (t) => (t === 15 ? 1 : t === 16 ? 2 : 3);
    for (const [sg, all] of group(
      B.isis.filter((e) => e[0].nb && e[0].sys),
      seg,
    )) {
      const R = [...group(all, (e) => at(e[2]).sm)].map(([m, l]) => ({
        m,
        l,
        a: last(l)[0],
        lev: l.reduce((s, e) => s | (e[0].ty === 17 ? e[0].ct : lv(e[0].ty)), 0),
        area: uc(l.flatMap((e) => e[0].area)),
        nb: new Set(l.slice(-4).flatMap((e) => e[0].nb)),
      }));
      for (let i = 0; i < R.length; i++) {
        for (let j = i + 1; j < R.length; j++) {
          const p = R[i];
          const q = R[j];
          const o = { sub: sg + p.m + q.m, names: [p.a.ip || p.m, q.a.ip || q.m] };
          const e = [...p.l, ...q.l];
          if (p.a.sys === q.a.sys) {
            if (p.a.ip !== q.a.ip) hit('isis-dup', e, { ...o, rid: p.a.sys, ws: 'isis.hello.source_id == ' + p.a.sys });
            continue;
          }
          const com = p.lev & q.lev;
          const area = p.area.some((v) => q.area.includes(v));
          if (!com || (com === 1 && !area && p.area.length && q.area.length)) {
            hit('isis-mis', e, {
              ...o,
              names: [p, q].map(
                (r) => (r.a.ip || r.m) + ': L' + (r.lev === 3 ? '1/2' : r.lev) + ', area ' + r.area.join('+'),
              ),
              lev: com ? 1 : 0,
              ws: 'isis.hello',
            });
            continue;
          }
          if ((p.a.au || 0) !== (q.a.au || 0)) {
            const n = { 0: 'none', 1: 'password', 3: 'HMAC-SHA', 54: 'MD5' };
            hit('isis-auth', e, {
              ...o,
              names: [p, q].map((r) => (r.a.ip || r.m) + ': ' + (n[r.a.au || 0] || 'type ' + r.a.au)),
              ws: 'isis.hello',
            });
            continue;
          }
          if (p.a.pad && q.a.pad && Math.abs(p.a.len - q.a.len) > 8) {
            hit('isis-mtu', e, {
              ...o,
              names: [p, q].map((r) => (r.a.ip || r.m) + ': ' + (r.a.len + 3)),
              ws: 'isis.hello.pdu_length',
            });
          }
          const from = Math.max(at(p.l[0][2]).t, at(q.l[0][2]).t);
          const late = (l) => l.filter((v) => at(v[2]).t > from + 0.5).length;
          if (late(p.l) < 3 || late(q.l) < 3) continue;
          const lan = p.a.ty !== 17 && q.a.ty !== 17;
          const s1 = lan ? p.nb.has(q.m) : p.a.p3 === undefined || p.a.p3 < 2;
          const s2 = lan ? q.nb.has(p.m) : q.a.p3 === undefined || q.a.p3 < 2;
          if (s1 !== s2) {
            const f = s1 ? q : p;
            const g = s1 ? p : q;
            hit('isis-oneway', e, { ...o, names: [f.a.ip || f.m], other: g.a.ip || g.m, ws: 'isis.hello' });
          }
        }
      }
    }
    const ov = group(
      B.isis.filter((e) => e[0].over && !e[0].frag && !e[0].pn && e[0].life > 0),
      (e) => e[0].sys,
    );
    if (ov.size) {
      hit('isis-over', [...ov.values()].flat(), { names: [...ov.keys()], n: ov.size, ws: 'isis.lsp.overload == 1' });
    }
  }

  /* BGP */
  {
    const al = group(
      tcp.filter((c) => c.port === 179 && !isMulti(c.b) && (c.opt[0] || c.opt[1])),
      (c) => [c.a, c.b].sort().join('|'),
    );
    const md = (c, d) => {
      for (const i of c.pk) {
        const p = P.at(i);
        if (p.dir === d && p.fl & 2) return p.oo && /[DA]/.test(p.oo) ? 1 : 0;
      }
    };
    for (const l of al.values()) {
      const say = new Map();
      const open = l.some((c) => c.saT !== undefined && c.cliAck);
      for (const c of l) {
        for (const d of [0, 1]) {
          if (c.opt[d]) {
            const v = md(c, d);
            if (v !== undefined) say.set(d ? c.b : c.a, v);
          }
        }
      }
      if (open) continue;
      const v = [...say.values()];
      const one = v.length === 1 && v[0] === 1 && l.reduce((s, c) => s + (c.syns || 0), 0) >= 3;
      if (uc(v).length > 1 || one) {
        F_('bgp-md5', l, {
          sub: l[0].b,
          names: [...say].filter((y) => y[1]).map((y) => y[0]),
          one: one ? 1 : 0,
          ws: 'tcp.port == 179 && tcp.flags.syn == 1 && ' + wip(l[0].b),
        });
        for (const s of ['tcp-timeout', 'tcp-half']) drop(s, (d) => d.sub === byS(l[0]));
        drop('tcp-host', (d) => d.sub === l[0].b);
      }
    }
    const lp = B.loops;
    if (lp.length) {
      for (const l of group(lp, (e) => e[3] + '|' + e[1].b).values()) {
        hit('bgp-loop', l, {
          sub: l[0][3] + '|' + byS(l[0][1]),
          as: String(l[0][3]),
          n: uc(l.flatMap((e) => e[0].up)).length,
          names: uc(l.flatMap((e) => e[0].up)),
          ws:
            'bgp.type == 2 && bgp.update.path_attribute.as_path_segment.as4 == ' +
            l[0][3] +
            ' || bgp.update.path_attribute.as_path_segment.as2 == ' +
            (l[0][3] & 65535),
        });
      }
    }
    const mo = [...B.origin].filter(([, m]) => [...m.values()].filter((v) => v.on).length > 1);
    if (mo.length) {
      hit(
        'bgp-origin',
        mo.flatMap(([, m]) => [...m.values()].filter((v) => v.on).map((v) => v.e)),
        {
          n: mo.length,
          names: mo.map(
            ([k, m]) =>
              k +
              ': AS ' +
              [...m]
                .filter(([, v]) => v.on)
                .map(([a]) => a)
                .join(' / AS '),
          ),
          ws: 'bgp.type == 2',
        },
      );
    }
  }

  /* DNS */
  {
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
      d53.filter(
        (q) => q.a && q.a.cn && (q.rc === 3 || !q.rc) && /^A(AAA)?$/.test(q.ty) && !(!q.rc && direct.has(q.q)),
      ),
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
          (!q.rc &&
            /^A(AAA)?$/.test(q.ty) &&
            q.ans &&
            q.ans.length &&
            q.ans.every((i) => i === '0.0.0.0' || i === '::')),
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
          err:
            RCODE[y[0].rc] || { 6: 'YXDOMAIN', 8: 'NXRRSET', 9: 'NOTAUTH', 10: 'NOTZONE' }[y[0].rc] || String(y[0].rc),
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

  /* balancers and firewalls of applications */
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
  /* firewalls: which one it is, what it says it blocked, whose certificate replaces the one of the site, and a pair that lost its half */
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
  // the same small check, at an even pace, that always fails
  {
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
          k:
            c.kind === 'timeout'
              ? 'lb.no'
              : c.kind === 'refused'
                ? 'lb.rst'
                : c.kind === 'icmp'
                  ? 'lb.icmp'
                  : 'lb.http',
        },
        url: c.url || '',
        ws: wip(c.a) + ' && ' + wip(c.b) + ' && tcp.port == ' + c.port,
      });
    }
  }
  // direct return: the reply does not come through the balancer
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

  /* Linux and the services around it */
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
  // an application that uses its own Redis inside the network is common. From outside, or changing the settings, it is not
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

  /* Active Directory. A domain controller is who answers Kerberos or LDAP and does not ask it */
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
  {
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

  /* ---- servers of Windows and Linux: what an attack leaves behind, and what stops their work ---- */
  // an attack on a site, and then the server obeys: it calls the address of the attack, calls the attacker, or prints the output of a command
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
  // many refusals, and then one that stays
  {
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
  // the same challenge in two connections: who is in the middle passes the login on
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
  // names of the local network: two machines answer the same question, each with its own address, or one answers for every name
  {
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
  // the same bytes of the conversation, twice and different: somebody else wrote one of them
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
  // the way to the domain: the list in the DNS, and then a controller that answers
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
  // updates of the system: name, path, certificate or an error page
  {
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

  /* plant floor */
  {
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

  /* web, in the clear or opened by Boss Mode */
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

  /* habits of malicious programs that open no doubt about the port, only about the destination */
  {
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
}
