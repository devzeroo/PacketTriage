/* ================= global traffic: the screen ================= */
const Atlas = (() => {
  const LAND = Engine.land(WORLD);
  const PLACE = Engine.places(WORLD);
  const ARCS = 150;
  const HEAT = [0.34, 0.5, 0.66, 0.82, 1];
  const PATH = LAND.map((l) => {
    const p = new Path2D();
    for (const poly of l.polys) {
      for (const a of poly) {
        p.moveTo(a[0], -a[1]);
        for (let i = 2; i < a.length; i += 2) p.lineTo(a[i], -a[i + 1]);
        p.closePath();
      }
    }
    return p;
  });
  const strip = () => (A && A.view === 'heat' && !home ? 0 : 36); // room below for the local network, which has no place
  let A = null;
  let B = null;
  let X = null;
  let had = {};
  let colr = {};
  let rowsN = 60;
  let rankN = 10;
  let spots = [];
  let arcs = [];
  let steps = [];
  let nm = null;
  let protos = [];
  let home = '';
  let busy = ''; // A: choices for the open capture; B: what does not depend on them; X: the sums; home: country declared by the person
  const blank = () => ({
    view: A ? A.view : 'flow',
    by: A ? A.by : 'vol',
    rank: A ? A.rank : 'cc',
    proto: '',
    dir: '',
    sev: '',
    cc: '',
    net: '',
    q: '',
    sel: '',
  });
  const val = (o) => (A.by === 'n' ? o.n : o.out + o.in + o.unk);
  const show1 = (v) => (A.by === 'n' ? nf(v) : size(v));
  function base() {
    if (had.R !== R) {
      A = blank();
      $('gmq').value = '';
      rowsN = 60;
      rankN = 10;
    }
    if (had.R === R && had.D === R.D && had.n === R.D.length && had.r === RULES) return;
    had = { R, D: R.D, n: R.D.length, r: RULES };
    B = Engine.geoBase(R);
    nm = new Map(R.hunt.ext.map((e) => [e.ip, e.nm]));
    const m = new Map();
    for (const c of R.C) {
      if (B.side[c.id]) {
        const p = Engine.protoOf(c);
        m.set(p, (m.get(p) || 0) + 1);
      }
    }
    protos = [...m]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 60)
      .map((x) => x[0]);
  }
  const nameOf = (ip) => nm.get(ip) || R.names.get(ip) || hostName(ip);
  const ccName = (c) => (c === '?' ? tr('gm.c.u') : c === '-' ? tr('gm.c.n') : cName(c));
  const enName = (c) => {
    try {
      return new Intl.DisplayNames(['en'], { type: 'region' }).of(c);
    } catch {
      return c;
    }
  };
  const memoN = new Map();
  const both = (c) => {
    const k = I18N.lang + c;
    let v = memoN.get(k);
    if (!v) memoN.set(k, (v = (c + ' ' + cName(c) + ' ' + enName(c)).toLowerCase()));
    return v;
  };
  const plain = (s) =>
    s
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .toLowerCase();
  function sum() {
    const f = { proto: A.proto, dir: A.dir, sev: A.sev, cc: A.cc, net: A.net };
    const q = plain(A.q.trim());
    if (q) {
      f.hit = (ip, g) =>
        plain(
          [
            ip,
            nameOf(ip),
            g ? [/^[A-Z]{2}$/.test(g.cc) ? both(g.cc) : g.country, g.city, g.asn && 'as' + g.asn, g.org].join(' ') : '',
          ].join(' '),
        ).includes(q);
    }
    X = Engine.geoSum(R, B, geoOf, f);
    X.eps.sort((a, b) => val(b) - val(a) || (a.ip < b.ip ? -1 : 1));
    if (A.sel && !X.by.has(A.sel)) A.sel = '';
    const S = new Map();
    for (const e of X.eps) {
      if (!e.cc) continue;
      const pt = e.g.lat !== null ? [e.g.lon, e.g.lat] : PLACE.get(e.cc);
      if (!pt) continue;
      const ex = e.g.lat !== null;
      const k = ex ? pt.map((v) => v.toFixed(1)).join() : e.cc;
      let s = S.get(k);
      if (!s) {
        S.set(
          k,
          (s = {
            k,
            x: pt[0],
            y: -Math.max(-55.5, pt[1]),
            cc: e.cc,
            ex,
            city: ex ? e.g.city : '',
            ips: [],
            n: 0,
            out: 0,
            in: 0,
            unk: 0,
            sev: '',
          }),
        );
      }
      s.ips.push(e.ip);
      for (const f of ['n', 'out', 'in', 'unk']) s[f] += e[f];
      if (!s.sev || (e.sev && SO[e.sev] < SO[s.sev])) s.sev = e.sev;
      e.spot = s;
    }
    spots = [...S.values()].sort((a, b) => val(b) - val(a));
    const L = [];
    for (const s of spots) {
      if (s.out + s.in > 0 || A.by === 'n') {
        L.push({ a: null, b: s, v: val(s), out: s.out, in: s.in, sev: s.sev, ips: s.ips });
      }
    }
    for (const p of X.pairs) {
      const a = X.by.get(p.a);
      const b = X.by.get(p.b);
      if (a && b && a.spot && b.spot && a.spot !== b.spot) {
        L.push({ a: a.spot, b: b.spot, v: val(p), out: 0, in: 0, sev: p.sev });
      }
    }
    arcs = L.sort((a, b) => b.v - a.v);
    steps = heat();
  }
  // five classes on a logarithmic scale, from the smallest to the largest country on screen
  function heat() {
    const V = [...X.cc.values()]
      .filter((z) => z.key.length === 2)
      .map(val)
      .filter((v) => v > 0);
    if (!V.length) return [];
    const lo = Math.min(...V);
    const hi = Math.max(...V);
    if (hi / lo < 1.5) return [[lo, hi, 4]];
    const n = Math.min(5, V.length + 1);
    const r = Math.log(hi / lo) / n;
    return Array.from({ length: n }, (_, i) => [
      lo * Math.exp(r * i),
      i === n - 1 ? hi : lo * Math.exp(r * (i + 1)),
      n === 1 ? 4 : Math.round((i * 4) / (n - 1)),
    ]);
  }
  const classOf = (v) => {
    for (let i = steps.length - 1; i >= 0; i--) if (v >= steps[i][0] * 0.999999) return steps[i][2];
    return 0;
  };

  /* ---------- drawing ---------- */
  const at = (s, v) => [s.x * v.z + v.x, s.y * v.z + v.y];
  const size1 = (s) =>
    (4 + 7 * Math.sqrt(val(s) / ((spots[0] && val(spots[0])) || 1))) * Math.min(1, Math.max(0.6, P.w / 760));
  const hub = () => (home && PLACE.get(home) ? { x: PLACE.get(home)[0], y: -PLACE.get(home)[1] } : null);
  function curve(g, a, b, lift) {
    const dx = b[0] - a[0];
    const dy = b[1] - a[1];
    const d = Math.hypot(dx, dy);
    const c = lift
      ? [a[0] + dx * 0.28, Math.min(b[1] + 30, a[1] - Math.abs(dy) * 0.72)]
      : [(a[0] + b[0]) / 2 - dy * 0.12 * Math.sign(dx || 1), (a[1] + b[1]) / 2 - Math.abs(dx) * 0.24 - d * 0.05];
    g.beginPath();
    g.moveTo(...a);
    g.quadraticCurveTo(...c, ...b);
    g.stroke();
    return c;
  }
  // CP Theme: the land is made of points of light, with the same size at any zoom
  let dotc = null;
  function dots(g, s) {
    if (!dotc) {
      dotc = document.createElement('canvas');
      dotc.width = dotc.height = 12;
      const x = dotc.getContext('2d');
      x.fillStyle = '#1a1630';
      x.fillRect(0, 0, 12, 12);
      x.fillStyle = '#6a5fa8';
      x.beginPath();
      x.arc(6, 6, 2.7, 0, 7);
      x.fill();
    }
    const p = g.createPattern(dotc, 'repeat');
    p.setTransform(new DOMMatrix().scale(0.42 / s));
    return p;
  }
  function draw(g, w, h, v, dpr) {
    if (!X) return;
    const s = v.z;
    g.save();
    g.beginPath();
    g.rect(0, 0, w, h - strip());
    g.clip();
    g.setTransform(dpr * s, 0, 0, dpr * s, dpr * v.x, dpr * v.y);
    g.lineWidth = 0.6 / s;
    g.strokeStyle = colr.line;
    g.setLineDash([3 / s, 4 / s]);
    g.beginPath();
    for (let x = -180; x <= 180; x += 30) {
      g.moveTo(x, -84);
      g.lineTo(x, 58);
    }
    for (let y = -60; y <= 60; y += 30) {
      g.moveTo(-180, y);
      g.lineTo(180, y);
    }
    g.stroke();
    g.setLineDash([]);
    const land = CYB ? dots(g, s) : colr.chip;
    for (let i = 0; i < LAND.length; i++) {
      const p = PATH[i];
      const z = LAND[i].cc && X.cc.get(LAND[i].cc);
      const on = z && val(z) > 0;
      g.fillStyle = land;
      g.fill(p, 'evenodd');
      if (on) {
        g.fillStyle = A.view === 'heat' ? colr.tcp : z.sev === 'crit' ? colr.fail : colr.tcp;
        g.globalAlpha = A.view === 'heat' ? HEAT[classOf(val(z))] : 0.26;
        g.fill(p, 'evenodd');
        g.globalAlpha = 1;
      }
      g.strokeStyle = colr.stage;
      g.lineWidth = 0.7 / s;
      g.stroke(p);
    }
    if (A.cc.length === 2) {
      for (let i = 0; i < LAND.length; i++) {
        if (LAND[i].cc === A.cc) {
          g.strokeStyle = colr.ink;
          g.lineWidth = 1.6 / s;
          g.stroke(PATH[i]);
        }
      }
    }
    g.restore();
    const H = hub();
    const src = H ? at(H, v) : [w / 2, h - strip()];
    const T = labels(g);
    const sel = A.sel && X.by.get(A.sel) && X.by.get(A.sel).spot;
    g.fillStyle = colr.pan;
    g.fillRect(0, h - strip(), w, strip());
    g.fillStyle = colr.line;
    g.fillRect(0, h - strip(), w, 1);
    if (A.view === 'flow') {
      g.save();
      g.beginPath();
      g.rect(0, 0, w, h - strip() + 2);
      g.clip();
      const top = arcs[0] ? arcs[0].v : 1;
      for (const a of arcs.slice(0, ARCS).reverse()) {
        const p = a.a ? at(a.a, v) : src;
        const q = at(a.b, v);
        if (Math.hypot(p[0] - q[0], p[1] - q[1]) < 8) continue;
        const c = a.sev === 'crit' ? colr.fail : a.sev === 'warn' ? colr.warn : colr.tcp;
        const lw = 1 + 4 * Math.sqrt(a.v / top);
        g.globalAlpha = sel && a.b !== sel && a.a !== sel ? 0.15 : 0.75;
        g.strokeStyle = g.fillStyle = c;
        if (CYB) {
          const o = g.globalAlpha;
          g.globalAlpha = o * 0.2;
          g.lineWidth = lw + 8;
          curve(g, p, q, !a.a && !H);
          g.globalAlpha = o;
        }
        g.lineWidth = lw;
        g.setLineDash(a.sev === 'crit' ? [7, 5] : []);
        const k = curve(g, p, q, !a.a && !H);
        g.setLineDash([]);
        if (a.out || a.in) {
          const f = a.out >= a.in;
          const e = f ? q : p;
          const d = Math.hypot(e[0] - k[0], e[1] - k[1]) || 1;
          const ux = (e[0] - k[0]) / d;
          const uy = (e[1] - k[1]) / d;
          const r = f ? size1(a.b) + 3 : H ? 9 : 3;
          const z = 5 + lw;
          const tx = e[0] - ux * r;
          const ty = e[1] - uy * r;
          g.beginPath();
          g.moveTo(tx, ty);
          g.lineTo(tx - ux * z - uy * z * 0.55, ty - uy * z + ux * z * 0.55);
          g.lineTo(tx - ux * z + uy * z * 0.55, ty - uy * z - ux * z * 0.55);
          g.fill();
        }
      }
      g.restore();
    }
    g.save();
    g.beginPath();
    g.rect(0, 0, w, h - strip());
    g.clip();
    for (const p of [...spots].reverse()) {
      const [x, y] = at(p, v);
      const r = size1(p);
      const c = p.sev === 'crit' ? colr.fail : p.sev === 'warn' ? colr.warn : A.view === 'heat' ? colr.ink : colr.tcp;
      g.globalAlpha = sel && p !== sel ? 0.35 : 1;
      g.beginPath();
      g.arc(x, y, p.ex ? r : r + 1, 0, 7);
      if (p.ex) {
        g.fillStyle = c;
        g.fill();
        g.strokeStyle = colr.stage;
        g.lineWidth = 2;
        g.stroke();
      } else {
        g.fillStyle = colr.stage;
        g.globalAlpha *= 0.75;
        g.fill();
        g.globalAlpha = sel && p !== sel ? 0.35 : 1;
        g.strokeStyle = c;
        g.lineWidth = 2.4;
        g.stroke();
      }
      if (p === sel) {
        g.strokeStyle = colr.ink;
        g.lineWidth = 1.6;
        g.beginPath();
        g.arc(x, y, r + 5, 0, 7);
        g.stroke();
      }
      T.take(x - r, y - r, r * 2, r * 2);
    }
    g.globalAlpha = 1;
    g.textBaseline = 'middle';
    if (H) {
      const [x, y] = src;
      g.fillStyle = colr.ok;
      g.beginPath();
      g.moveTo(x, y - 8);
      g.lineTo(x + 8, y);
      g.lineTo(x, y + 8);
      g.lineTo(x - 8, y);
      g.fill();
      g.strokeStyle = colr.stage;
      g.lineWidth = 2;
      g.stroke();
      T.take(x - 8, y - 8, 16, 16);
    }
    const word = (t, x, y, c, force, r = 6) => {
      g.font = fontOf(600, 11);
      const tw = g.measureText(t).width;
      for (const [ox, oy, al] of [
        [r + 6, 0, 'left'],
        [-r - 6, 0, 'right'],
        [0, r + 11, 'center'],
        [0, -r - 11, 'center'],
      ]) {
        const x0 = al === 'left' ? x + ox : al === 'right' ? x + ox - tw : x - tw / 2;
        if (x0 < 2 || x0 + tw > w - 2 || !T.put(t, x0, y + oy - 7, tw, 14, force)) continue;
        g.textAlign = 'left';
        g.lineWidth = 3;
        g.lineJoin = 'round';
        g.strokeStyle = colr.stage;
        g.strokeText(t, x0, y + oy);
        g.fillStyle = c;
        g.fillText(t, x0, y + oy);
        return;
      }
    };
    if (H) word(tr('gm.homed', { x: tr('gm.local') }), ...src, colr.ok, true);
    if (sel) word(sel.city || cName(sel.cc), ...at(sel, v), colr.ink, true, size1(sel) + 4);
    for (const p of spots.slice(0, v.z > (w / 360) * 2.2 ? 60 : 9)) {
      if (p !== sel) word(p.city || cName(p.cc), ...at(p, v), colr.ink, false, size1(p));
    }
    g.restore();
    if (!H && A.view === 'flow') {
      const t = tr('gm.local') + ' (' + tr('gm.localn') + ')';
      g.font = fontOf(600, 11);
      g.textAlign = 'center';
      g.textBaseline = 'middle';
      g.fillStyle = colr.ok;
      const tw = g.measureText(t).width;
      g.beginPath();
      const x = w / 2 - tw / 2 - 9;
      const y = h - strip() / 2;
      g.moveTo(x, y - 5);
      g.lineTo(x + 5, y);
      g.lineTo(x, y + 5);
      g.lineTo(x - 5, y);
      g.fill();
      g.fillStyle = colr.ink;
      g.fillText(t, w / 2 + 2, y);
    }
  }
  const P = pane($('gmcv'), {
    draw,
    get pad() {
      return [8, 8, strip() + 4, 8];
    },
    lim: (w, h) => {
      const m = Math.min((w - 16) / 360, (h - strip() - 12) / 141);
      return [m * 0.95, m * 16];
    },
    fit: () => [-180, -84, 180, 57],
    keep(v, w, h) {
      const c = (a, lo, hi) => Math.min(hi, Math.max(lo, a));
      const hh = h - strip();
      v.x = c(v.x, w * 0.6 - 180 * v.z, w * 0.4 + 180 * v.z);
      v.y = c(v.y, hh * 0.6 - 57 * v.z, hh * 0.4 + 84 * v.z);
    },
    hit(x, y) {
      if (!X || y > P.h - strip()) return null;
      let b = null;
      let bd = 1e9;
      for (const s of spots) {
        const [a, c] = at(s, P.v);
        const d = Math.hypot(a - x, c - y);
        if (d < Math.max(11, size1(s) + 4) && d < bd) {
          bd = d;
          b = s;
        }
      }
      if (b) return { spot: b };
      const [lx, ly] = P.world(x, y);
      const l = Engine.landAt(LAND, lx, -ly);
      return l && l.cc && X.cc.has(l.cc) ? { cc: l.cc } : null;
    },
    tap(t) {
      if (!t) {
        if (A.sel) {
          A.sel = '';
          side();
          marks();
          P.draw();
        }
      } else if (t.spot && t.spot.ips.length === 1) choose(t.spot.ips[0]);
      else country(t.spot ? t.spot.cc : t.cc);
    },
    over(t, x, y) {
      const s = t && t.spot;
      const z = t && (s || X.cc.get(t.cc));
      tipAt(
        $('gmt'),
        P,
        z
          ? [
              s && s.city ? s.city + ', ' + cName(s.cc) : cName(s ? s.cc : t.cc),
              (s ? (s.ips.length === 1 ? s.ips[0] : tr('gm.eps', { n: s.ips.length })) : tr('gm.eps', { n: z.eps })) +
                ' · ' +
                size(z.out + z.in + z.unk) +
                ' · ' +
                tr('gm.cn', { n: z.n }),
              ...(z.sev === 'crit' || z.sev === 'warn' ? [tr('sv.' + z.sev)] : []),
            ]
          : null,
        x,
        y,
      );
    },
  });

  /* ---------- panels ---------- */
  const operator = (c) => {
    A.net = A.net === c ? '' : c;
    A.sel = '';
    rowsN = 60;
    show();
  };
  const country = (c) => {
    A.cc = A.cc === c ? '' : c;
    A.sel = '';
    rowsN = 60;
    show();
  };
  const sevB = (s) =>
    s ? `<span class="cnt ${s}">${esc(tr('sv.' + s))}</span>` : `<span class="mut">${esc(tr('gr.nosev'))}</span>`;
  const placeOf = (e) =>
    e.sc !== 'public'
      ? tr('gm.s.' + e.sc)
      : !GEO.length
        ? tr('gm.st.nodb')
        : e.cc
          ? [e.g.city, cName(e.cc)].filter(Boolean).join(', ')
          : (e.g && e.g.country) || tr(GEO.length ? 'gm.st.none' : 'gm.st.nodb');
  function choose(ip, scroll) {
    A.sel = A.sel === ip ? '' : ip;
    side();
    marks();
    P.draw();
    if (scroll && innerWidth <= 1100) {
      $('gmi').scrollIntoView({ behavior: calm() ? 'auto' : 'smooth', block: 'nearest' });
    }
  }
  const marks = () => {
    for (const r of $('gmx').querySelectorAll('[data-ip]')) r.classList.toggle('on2', r.dataset.ip === A.sel);
  };
  function side() {
    const el = $('gmi');
    const row = (k, v) => (v || v === 0 ? `<dt>${esc(tr(k))}</dt><dd>${v}</dd>` : '');
    const e = A.sel && X.by.get(A.sel);
    if (e) {
      const g = e.g;
      const fr = (i) => (i === undefined || !GEO[i] ? '' : GEO[i].nm);
      const ds = [...e.D].map((i) => R.D[i]).sort((a, b) => SO[a.sev] - SO[b.sev]);
      el.innerHTML = `<div class="ih"><div class="chips"><span>${esc(tr('gr.n.ext'))}</span>${e.sev ? sevB(e.sev) : ''}</div><h2 class="mono">${esc(e.ip)}</h2>${nameOf(e.ip) ? `<p class="mut">${esc(nameOf(e.ip))}</p>` : ''}</div>
<div class="acts"><button class="pri" data-gr="${esc(e.ip)}">${esc(tr('gm.graph'))}</button><button data-see>${esc(tr('x.see'))}</button>${R.hosts.list.some((h) => h.ip === e.ip) ? `<button data-host="${esc(e.ip)}">${esc(tr('gr.asset'))}</button>` : ''}</div>
<dl>${row('gm.where', esc(placeOf(e)))}${g ? row('gm.h.net', esc([g.asn && 'AS' + g.asn, g.org].filter(Boolean).join(' '))) + (e.cc ? row('gm.prec', esc(g.lat !== null ? tr('gm.p.city', { r: g.rad || '' }) : tr('gm.p.cc'))) : '') + row('gm.src', esc([...new Set([fr(g.from.cc), fr(g.from.city), fr(g.from.asn)].filter(Boolean))].join(', '))) + (g.diff.length ? row('gm.diff', g.diff.map((d) => esc(tr('gm.diffv', { f: tr(d[0] === 'asn' ? 'gm.h.net' : d[0] === 'cc' ? 'gm.h.cc' : 'gm.where'), v: d[0] === 'cc' && /^[A-Z]{2}$/.test(d[1]) ? cName(d[1]) : d[0] === 'asn' ? 'AS' + d[1] : d[1], x: fr(d[2]) }))).join('<br>')) : '') + (g.reg && g.reg !== e.cc && /^[A-Z]{2}$/.test(g.reg) ? row('gm.reg0', esc(tr('gm.reg', { x: cName(g.reg) }))) : '') : ''}
${row('gm.h.out', size(e.out))}${row('gm.h.in', size(e.in))}${e.unk ? row('gm.unk', size(e.unk)) : ''}${row('gm.h.n', nf(e.n) + (e.inn ? ' <small>' + esc(tr('gm.inn1', { n: nf(e.inn) })) + '</small>' : ''))}${row(
        'gm.h.pr',
        esc(
          [...e.pr]
            .sort((a, b) => b[1] - a[1])
            .slice(0, 10)
            .map((p) => p[0])
            .join(', '),
        ),
      )}${row('gr.first', esc(whenOf(e.t0)))}${row('gr.last', esc(whenOf(e.t1)))}</dl>
<h3>${esc(tr('gm.finds'))}</h3>${
        ds
          .slice(0, 12)
          .map(
            (d) => `<p class="fl ${d.sev}"><button class="lk" data-dx="${d.id}">${esc(Engine.txt(d).t)}</button></p>`,
          )
          .join('') || `<p class="mut">${esc(tr('gm.nofind'))}</p>`
      }<div class="acts bk"><button data-back>${esc(tr('gm.back'))}</button></div>`;
      return;
    }
    const net = A.rank === 'net';
    const nmO = (z) => (z.key === '?' ? tr('gm.o.u') : z.key === '-' ? tr('gm.c.n') : z.g.org || 'AS' + z.key);
    const on = net ? A.net : A.cc;
    const Z = [...(net ? X.net : X.cc).values()].sort(
      (a, b) =>
        ('?-'.includes(a.key) ? 1 : 0) - ('?-'.includes(b.key) ? 1 : 0) || val(b) - val(a) || (a.key < b.key ? -1 : 1),
    );
    const all = val(X.tot) || 1;
    const mx = Math.max(1, ...Z.map(val));
    el.innerHTML =
      `<div class="ih"><h2>${esc(tr(net ? 'gm.rankt' : 'gm.rank'))}</h2><p class="mut">${esc(tr(A.by === 'n' ? 'gm.rankn' : 'gm.rankv'))}</p><div class="acts"><div class="seg" role="group" aria-label="${esc(tr('gm.rankby'))}"><button data-rank="cc" aria-pressed="${!net}">${esc(tr('gm.r.cc'))}</button><button data-rank="net" aria-pressed="${net}">${esc(tr('gm.r.net'))}</button></div>${A.cc || A.net ? `<button data-all>${esc(tr('gm.allc'))}</button>` : ''}</div></div>` +
      Z.slice(0, rankN)
        .map(
          (z) =>
            `<button class="rk ${z.sev === 'crit' ? 'fail' : z.sev === 'warn' ? 'warn' : 'na2'}" data-${net ? 'net' : 'cc'}="${esc(z.key)}" aria-pressed="${on === z.key}"><span><b>${esc(net ? clip(nmO(z), 60) : ccName(z.key))}</b><strong>${show1(val(z))}</strong></span><i class="tk"><i style="width:${((val(z) / mx) * 100).toFixed(1)}%"></i></i><small>${esc((net && z.g && z.g.asn && z.g.org ? 'AS' + z.g.asn + ' · ' : '') + tr('gm.eps', { n: z.eps }) + ' · ' + pct(val(z) / all) + (z.sev === 'crit' || z.sev === 'warn' ? ' · ' + tr('sv.' + z.sev) : ''))}</small></button>`,
        )
        .join('') +
      (Z.length > rankN ? `<button data-rm>${esc(tr('x.more'))}</button>` : '') +
      (Z.length ? '' : `<p class="mut">${esc(tr(B.scope.size ? 'gm.none' : 'gm.empty'))}</p>`);
  }
  $('gmi').onclick = (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    const d = b.dataset;
    if (d.cc) country(d.cc);
    else if (d.net) operator(d.net);
    else if (d.rank) {
      A.rank = d.rank;
      rankN = 10;
      side();
      const f = $('gmi').querySelector(`[data-rank=${d.rank}]`);
      if (f) f.focus();
    } else if (d.all !== undefined) {
      A.cc = A.net = '';
      rowsN = 60;
      show();
    } else if (d.rm !== undefined) {
      rankN += 50;
      side();
    } else if (d.gr) Inv.open('h:' + d.gr, d.gr);
    else if (d.see !== undefined) {
      const ip = A.sel;
      focusOn((c) => c.a === ip || c.b === ip, ip);
    } else if (d.host) hostCard(d.host);
    else if (d.dx) {
      go('diagnosis');
      openCase(d.dx);
    } else if (d.back !== undefined) choose(A.sel);
  };
  const card = (k, v, sub, c = '') =>
    `<div class="pan ${c}"><span>${esc(tr(k))}</span><b>${esc(v)}</b><small>${esc(sub)}</small></div>`;
  REDO.gmx = () => table();
  function table() {
    $('gmn').textContent = tr('gm.cond', { n: X.eps.length });
    $('gmx').innerHTML =
      tabl(
        'gmx',
        [
          ['gm.h.ip', (e) => e.ip],
          ['gm.h.cc', (e) => (e.cc ? cName(e.cc) + ' ' + (e.g.city || '') : '')],
          ['gm.h.net', (e) => (e.g ? e.g.org || (e.g.asn && 'AS' + e.g.asn) : '')],
          [
            'gm.h.pr',
            (e) =>
              [...e.pr]
                .sort((a, b) => b[1] - a[1])
                .slice(0, 3)
                .map((p) => p[0])
                .join(', '),
          ],
          ['#gm.h.out', (e) => e.out],
          ['#gm.h.in', (e) => e.in],
          ...(X.tot.unk ? [['#gm.unk', (e) => e.unk || null]] : []),
          ['#gm.h.n', (e) => e.n],
          ['gm.h.sev', (e) => sevR(e.sev), -1],
        ],
        X.eps,
        (e) =>
          `<tr data-ip="${esc(e.ip)}" class="${e.ip === A.sel ? 'on2' : ''}"><td class="wrap"><button class="lk mono">${esc(e.ip)}</button><small>${esc(clip(nameOf(e.ip), 70))}</small><td class="wrap">${e.cc ? esc(cName(e.cc)) : `<span class="mut">${esc(placeOf(e))}</span>`}${e.cc && e.g.city ? `<small>${esc(clip(e.g.city, 60))}</small>` : ''}<td class="wrap">${e.g && (e.g.asn || e.g.org) ? `${esc(clip(e.g.org || 'AS' + e.g.asn, 60))}${e.g.org && e.g.asn ? `<small>AS${esc(e.g.asn)}</small>` : ''}` : '<span class="mut">–</span>'}<td>${esc(
            [...e.pr]
              .sort((a, b) => b[1] - a[1])
              .slice(0, 3)
              .map((p) => p[0])
              .join(', '),
          )}${e.pr.size > 3 ? ' +' + (e.pr.size - 3) : ''}<td class="num">${size(e.out)}<td class="num">${size(e.in)}${X.tot.unk ? `<td class="num">${e.unk ? size(e.unk) : '–'}` : ''}<td class="num">${nf(e.n)}<td>${sevB(e.sev)}</tr>`,
        B.scope.size && [...B.side].some(Boolean) ? 'gm.none' : 'gm.empty',
        rowsN,
      ) + more(X.eps.length, rowsN);
  }
  $('gmx').onclick = (e) => {
    if (e.target.closest('[data-more]')) {
      rowsN += 200;
      return table();
    }
    const r = e.target.closest('[data-ip]');
    if (r) choose(r.dataset.ip, true);
  };

  /* ---------- databases: what is open, how old it is, and whom to thank ---------- */
  const link = extLink;
  const age = (g) => {
    if (!g.built) return tr('gm.dbn');
    const d = R && R.cap.t0 > 1e8 ? Math.round((g.built - R.cap.t0) / 86400) : null;
    return (
      tr('gm.db1', { d: I18N.date(g.built) }) +
      (d === null ? '' : ', ' + (d ? tr(d > 0 ? 'gm.dba' : 'gm.dbb', { n: Math.abs(d) }) : tr('gm.dbs')))
    );
  };
  function dbs() {
    const el = $('gmdb');
    const n = GEO.length;
    const by = geoBy();
    const mine = GEO.some((g) => !g.own);
    el.hidden = !n && !geoBad && !busy;
    el.innerHTML = `<div class="sh"><div><h2>${esc(tr('gm.db'))}</h2><p class="mut">${esc(tr(n > 1 && mine ? 'gm.dbp' : 'gm.dbn2'))}</p></div><div class="acts">${noOwn() ? `<button data-own>${esc(tr('geo.own'))}</button>` : ''}<button data-open>${esc(tr('gm.g.open'))}</button></div></div>${busy ? `<p class="in2 mut" role="status">${esc(tr('gm.g.read', { x: busy }))}</p>` : ''}${geoBad ? `<p class="in2 fail errm" role="alert">${esc(tr('geo.bad', { x: geoBad }))}</p>` : ''}${GEO.map((g, i) => `<div class="hr"><p><b>${n > 1 && mine ? i + 1 + '. ' : ''}${esc(g.nm)}</b><span>${esc([g.own ? tr('gm.own') : g.type, age(g), g.n ? tr('gm.dbr', { n: g.n }) : '', g.over ? tr('gm.dbo', { n: g.over }) : '', g.six ? tr('gm.db6', { n: g.six }) : ''].filter(Boolean).join(' · '))}</span></p>${i && !g.own ? `<button data-up="${i}" aria-label="${esc(tr('gm.up', { x: g.nm }))}">↑</button>` : ''}<button data-rm="${i}" aria-label="${esc(tr('gm.rm', { x: g.nm }))}">${esc(tr('geo.off'))}</button></div>`).join('')}${by ? `<p class="in2 hint">${by}</p>` : ''}`;
  }
  $('gmdb').onclick = (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.open !== undefined) $('gef').click();
    else if (b.dataset.own !== undefined) geoOwn();
    else if (b.dataset.up) geoMove(+b.dataset.up);
    else if (b.dataset.rm) geoDrop(+b.dataset.rm);
  };
  function guide() {
    const g = $('gmg');
    const anyB = [...B.side].some(Boolean);
    const pub = [...B.scope.values()].filter((s) => s === 'public').length;
    const ext = [...B.scope.values()].filter(Boolean).length;
    let h = '';
    if (!anyB) h = `<p>${esc(tr('gm.empty'))}</p>`;
    else if (!pub) h = `<p>${esc(tr('gm.na', { n: ext }))}</p>`;
    else if (!GEO.length) {
      h = `<h3>${esc(tr('gm.g.t'))}</h3><p>${esc(tr('gm.g.d'))}</p><p>${esc(tr('gm.g.w'))} ${link('https://db-ip.com/db/lite.php', 'DB-IP Lite')}, ${link('https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/', 'MaxMind GeoLite2')}, ${link('https://ipinfo.io/lite', 'IPinfo Lite')}. ${esc(tr('gm.g.f'))}</p><div class="acts"><button class="pri" data-open>${esc(tr('gm.g.open'))}</button>${noOwn() ? `<button data-own>${esc(tr('geo.own'))}</button>` : ''}</div>`;
    } else if (!X.eps.length) h = `<p>${esc(tr('gm.none'))}</p>`;
    else if (!spots.length) h = `<p>${esc(tr('gm.unf'))}</p>`;
    g.hidden = !h;
    g.innerHTML = h;
  }
  $('gmg').onclick = (e) => {
    if (e.target.closest('[data-open]')) $('gef').click();
    else if (e.target.closest('[data-own]')) geoOwn();
  };
  function legend() {
    const L =
      A.view === 'heat'
        ? [
            ...steps.map(
              (s) =>
                `<span><i class="sw" style="opacity:${HEAT[s[2]]}"></i>${esc(s[0] === s[1] ? show1(Math.round(s[1])) : show1(Math.round(s[0])) + ' – ' + show1(Math.round(s[1])))}</span>`,
            ),
            `<span><i class="sw no"></i>${esc(tr('gm.l.no'))}</span>`,
          ]
        : [
            `<span><i class="gln c1"></i>${esc(tr('gm.l.seen'))}</span>`,
            `<span><i class="gln c2"></i>${esc(tr('gm.l.warn'))}</span>`,
            `<span><i class="gln da c3"></i>${esc(tr('gm.l.crit'))}</span>`,
            `<span>${esc(tr('gm.l.w'))}</span>`,
            `<span>${esc(tr('gm.l.arr'))}</span>`,
          ];
    if (spots.some((s) => !s.ex)) L.push(`<span><i class="ring c1"></i>${esc(tr('gm.l.cc'))}</span>`);
    if (spots.some((s) => s.ex)) L.push(`<span><i class="dt"></i>${esc(tr('gm.l.city'))}</span>`);
    L.push(`<span>${esc(tr('gm.ne', { v: WORLD.v }))}</span>`);
    $('gml').innerHTML = L.join('');
  }
  const opts = (id, L, v) => {
    $(id).innerHTML = L.map((x) => `<option value="${esc(x[0])}">${esc(x[1])}</option>`).join('');
    $(id).value = v;
    if ($(id).selectedIndex < 0) $(id).selectedIndex = 0;
  };
  const cover = () => {
    const V = X.cov;
    return (
      (GEO.length && V.pub
        ? tr('gm.cov', {
            a: nf(V.ok),
            n: V.pub,
            p: pct(V.ok / V.pub),
            b: pct(V.by ? V.byOk / V.by : 0),
            c: pct(V.n ? V.nOk / V.n : 0),
          })
        : '') +
      (V.na && V.pub ? ' ' + tr('gm.covn', { n: V.na }) : '') +
      (A.view === 'flow' && arcs.length > ARCS ? ' ' + tr('gm.arcs', { n: nf(ARCS), t: nf(arcs.length) }) : '')
    );
  };
  function show() {
    colr = Object.fromEntries('line stage pan ink mut chip tcp ok warn fail'.split(' ').map((k) => [k, col(k)]));
    sum();
    const T = X.tot;
    const cc = [...X.cc.keys()].filter((k) => k.length === 2).length;
    const ops = [...X.net.keys()].filter((k) => !'?-'.includes(k)).length;
    const hi = X.eps.filter((e) => e.sev === 'crit').length;
    $('gmk').innerHTML =
      card('gm.k1', nf(X.eps.length), tr('gm.k1d', { n: T.n })) +
      card(
        'gm.k2',
        GEO.length ? nf(cc) : '–',
        GEO.length ? (ops ? tr('gm.k2o', { n: ops }) : tr('gm.k2d')) : tr('gm.k2n'),
      ) +
      card('gm.k3', size(T.out + T.in + T.unk), tr('gm.k3d', { a: T.out, b: T.in, u: T.unk ? size(T.unk) : '' })) +
      card('gm.k4', nf(hi), tr('gm.k4d'), hi ? 'fail' : '');
    opts('gmp', [['', tr('gm.f.p')], ...protos.map((p) => [p, p])], A.proto);
    opts(
      'gmd',
      [
        ['', tr('gm.f.d')],
        ['out', tr('gm.out')],
        ['in', tr('gm.inn')],
        ['unk', tr('gm.unk')],
      ],
      A.dir,
    );
    opts(
      'gmv',
      [
        ['', tr('gr.anysev')],
        ['crit', tr('sv.crit')],
        ['warn', tr('sv.warn')],
        ['info', tr('sv.info')],
        ['none', tr('gr.nosev')],
      ],
      A.sev,
    );
    opts(
      'gmb',
      [
        ['vol', tr('gm.vol')],
        ['n', tr('gm.ses')],
      ],
      A.by,
    );
    if ($('gmo').dataset.l !== I18N.lang) {
      $('gmo').dataset.l = I18N.lang;
      const C = [...PLACE.keys()].map((c) => [c, cName(c)]).sort((a, b) => a[1].localeCompare(b[1], I18N.locale));
      opts('gmo', [['', tr('gm.home0')], ...C.map((c) => [c[0], tr('gm.homed', { x: c[1] })])], home);
    } else $('gmo').value = home;
    $('gmo').classList.toggle('ask', !home);
    for (const b of $('gmm').children) b.setAttribute('aria-pressed', b.dataset.v === A.view);
    $('gms').textContent = cover();
    $('gmcv').setAttribute('aria-label', tr('gm.cv', { n: nf(cc) }));
    $('gmj').disabled = $('gmc').disabled = !X.eps.length;
    legend();
    guide();
    side();
    table();
    dbs();
    if (P.size()) P.draw();
  }
  for (const [id, k] of [
    ['gmp', 'proto'],
    ['gmd', 'dir'],
    ['gmv', 'sev'],
    ['gmb', 'by'],
  ]) {
    $(id).onchange = () => {
      A[k] = $(id).value;
      rowsN = 60;
      show();
    };
  }
  $('gmo').onchange = () => {
    home = $('gmo').value;
    $('gmo').classList.toggle('ask', !home);
    P.draw();
  };
  $('gmm').onclick = (e) => {
    const b = e.target.closest('button');
    if (b) {
      A.view = b.dataset.v;
      show();
      if (!P.touched) P.fit();
    }
  };
  $('gmr').onclick = () => {
    A = { ...blank(), view: A.view, by: 'vol' };
    $('gmq').value = '';
    rowsN = 60;
    show();
    P.fit();
  };
  let qt3;
  $('gmq').oninput = () => {
    clearTimeout(qt3);
    qt3 = setTimeout(() => {
      A.q = $('gmq').value;
      rowsN = 60;
      show();
    }, 200);
  };
  $('gmzi').onclick = () => P.zoom(1.5);
  $('gmzo').onclick = () => P.zoom(1 / 1.5);
  $('gmzf').onclick = () => P.fit();

  /* ---------- files ---------- */
  const SEVX = { crit: 'broken', warn: 'attention', info: 'note' };
  const DIRX = { out: 'outbound', in: 'inbound', unk: 'unknown' };
  const base1 = (i) => (i === undefined || !GEO[i] ? null : GEO[i].nm);
  const facts = () => ({
    filters: {
      protocol: A.proto || null,
      direction: DIRX[A.dir] || null,
      severity: A.sev ? SEVX[A.sev] || 'none' : null,
      country: A.cc === '?' ? 'unknown' : A.cc === '-' ? 'special-use' : A.cc || null,
      operator: A.net === '?' ? 'unknown' : A.net === '-' ? 'special-use' : A.net || null,
      search: A.q.trim() || null,
    },
    local_network: home ? { country: home, origin: 'declared by the user' } : null,
  });
  function toJson() {
    const V = X.cov;
    const r = (a, b) => (b ? +(a / b).toFixed(6) : null);
    const t = (x) => ({ s: +x.toFixed(6), utc: iso(x) || null });
    const n = (o) => ({
      conversations: o.n,
      packets: o.pk,
      bytes_out: o.out,
      bytes_in: o.in,
      bytes_unknown_direction: o.unk,
      findings: o.D.size,
      severity: SEVX[o.sev] || null,
    });
    return (
      JSON.stringify(
        {
          schema: 'packettriage-global-traffic/1',
          derived: true,
          generated_utc: new Date().toISOString(),
          language: I18N.lang,
          tool: { name: 'PacketTriage', version: VERSION, source: REPO, engine_and_rules_sha256: VERS().sha },
          capture: captureId(),
          ...facts(),
          databases: GEO.map((g, i) => ({
            priority: i + 1,
            file: g.nm,
            built_in: !!g.own,
            edition: g.type,
            made_utc: g.built ? I18N.iso(g.built) : null,
            days_after_capture: g.built && R.cap.t0 > 1e8 ? Math.round((g.built - R.cap.t0) / 86400) : null,
            sha256: g.sha || null,
            ranges: g.n || null,
            ignored_ipv6_ranges: g.six || 0,
            attribution: credit(g) ? credit(g)[1] + ' (' + credit(g)[2] + ')' : null,
          })),
          coverage: {
            eligible: 'public addresses, with the filters above',
            addresses: { located: V.ok, eligible: V.pub, share: r(V.ok, V.pub) },
            bytes: { located: V.byOk, eligible: V.by, share: r(V.byOk, V.by) },
            conversations: { located: V.nOk, eligible: V.n, share: r(V.nOk, V.n) },
            special_use_addresses_not_eligible: V.na,
          },
          counting:
            'A conversation counts once in the totals and once in each country and operator it touches. outbound = bytes sent by the local side, seen in packets.',
          totals: { addresses: X.tot.eps, ...n(X.tot) },
          countries: [...X.cc.values()]
            .sort((a, b) => val(b) - val(a))
            .map((z) => ({
              country: z.key === '?' ? null : z.key === '-' ? null : z.key,
              status: z.key === '?' ? 'unknown' : z.key === '-' ? 'special-use' : 'estimated',
              addresses: z.eps,
              ...n(z),
            })),
          operators: [...X.net.values()]
            .sort((a, b) => val(b) - val(a))
            .map((z) => ({
              asn: '?-'.includes(z.key) ? null : z.g.asn || null,
              organization: '?-'.includes(z.key) ? null : z.g.org || null,
              status: z.key === '?' ? 'unknown' : z.key === '-' ? 'special-use' : 'estimated',
              addresses: z.eps,
              ...n(z),
            })),
          contacts: X.eps.map((e) => ({
            ip: e.ip,
            name: nameOf(e.ip) || null,
            scope: e.sc,
            match: { na: 'not-applicable', none: 'unmatched', part: 'partial', diff: 'conflict', ok: 'matched' }[
              Engine.geoState(e.sc, e.g)
            ],
            country: e.cc || null,
            city: (e.g && e.g.city) || null,
            latitude: e.g ? e.g.lat : null,
            longitude: e.g ? e.g.lon : null,
            accuracy_km: e.g ? e.g.rad : null,
            asn: (e.g && e.g.asn) || null,
            organization: (e.g && e.g.org) || null,
            source: e.g ? { country: base1(e.g.from.cc), city: base1(e.g.from.city), asn: base1(e.g.from.asn) } : null,
            conflicts: e.g
              ? e.g.diff.map((d) => ({
                  field: { cc: 'country', asn: 'asn', city: 'city' }[d[0]],
                  value: d[1],
                  source: base1(d[2]),
                }))
              : [],
            ...n(e),
            protocols: [...e.pr.keys()],
            finding_ids: [...e.D].map((i) => R.D[i].sig + '|' + R.D[i].sub),
            first_seen: t(e.t0),
            last_seen: t(e.t1),
          })),
          notice: I18N.D['gm.note'][0],
        },
        null,
        1,
      ) + '\n'
    );
  }
  const toCsv = () => {
    const c = captureId();
    const f = facts();
    return csv([
      [
        'ip',
        'name',
        'scope',
        'country',
        'city',
        'asn',
        'organization',
        'country_source',
        'asn_source',
        'match',
        'protocols',
        'bytes_out',
        'bytes_in',
        'bytes_unknown_direction',
        'conversations',
        'packets',
        'findings',
        'severity',
        'first_seen_utc',
        'last_seen_utc',
        'filters',
        'capture',
        'capture_sha256',
        'app_version',
      ],
      ...X.eps.map((e) => [
        e.ip,
        nameOf(e.ip),
        e.sc,
        e.cc,
        e.g ? e.g.city : '',
        e.g ? e.g.asn : '',
        e.g ? e.g.org : '',
        e.g ? base1(e.g.from.cc) || '' : '',
        e.g ? base1(e.g.from.asn) || '' : '',
        { na: 'not-applicable', none: 'unmatched', part: 'partial', diff: 'conflict', ok: 'matched' }[
          Engine.geoState(e.sc, e.g)
        ],
        [...e.pr.keys()].join(' '),
        e.out,
        e.in,
        e.unk,
        e.n,
        e.pk,
        e.D.size,
        SEVX[e.sev] || '',
        iso(e.t0),
        iso(e.t1),
        Object.entries(f.filters)
          .filter((x) => x[1])
          .map((x) => x.join('='))
          .join('; '),
        c.file,
        c.sha256 || '',
        VERSION,
      ]),
    ]);
  };
  $('gmj').onclick = (e) => giveFile('global-traffic.json', 'application/json', toJson(), e.target, 'gr.json');
  $('gmc').onclick = (e) => giveFile('global-traffic.csv', 'text/csv', toCsv(), e.target, 'gr.csv');

  return {
    refresh() {
      if (tab === 'global' && R) {
        base();
        show();
      }
    },
    paint() {
      if (tab === 'global' && X) show();
    },
    reading(x) {
      busy = x;
      if (tab === 'global' && R) dbs();
    },
    // an address that another view points to: no filter may hide it
    open(ip) {
      go('global');
      A = { ...blank() };
      $('gmq').value = '';
      rowsN = 60;
      A.sel = ip;
      show();
      const e = X.by.get(ip);
      if (e && e.spot && P.w) P.center(e.spot.x, e.spot.y, (P.w / 360) * 2.4);
      return !!e;
    },
    peek: () => ({
      A,
      B,
      X,
      P,
      spots,
      arcs,
      steps,
      LAND,
      PLACE,
      toJson,
      toCsv,
      set home(v) {
        home = v;
      },
    }),
  };
})();
