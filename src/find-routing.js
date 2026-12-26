/* Detectors of the conversation between routers: EIGRP, OSPF, IS-IS and BGP. */

/** EIGRP: neighbors need the same autonomous system and the same K values. 255 in all of them is a farewell. */
function findEigrp(x) {
  const { B, uc, src, group, last, seg, hit } = x;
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
}

/** OSPF version 2, by segment. */
function findOspf(x) {
  const { B, uc, at, src, group, last, seg, hit, net } = x;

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

/** Passwords of routing that anyone on the segment reads. */
function findRoutingKeys(x) {
  const { B, uc, src, hit } = x;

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

/** IS-IS: hellos of the same segment. */
function findIsis(x) {
  const { B, uc, at, group, last, seg, hit } = x;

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

/** BGP. */
function findBgp(x) {
  const { P, B, tcp, F_, uc, byS, group, hit, drop } = x;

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
