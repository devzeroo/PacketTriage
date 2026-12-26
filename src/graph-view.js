/* ================= investigation graph: the screen ================= */
const Inv = (() => {
  const KIND = ['host', 'ext', 'name', 'cert', 'find', 'ioc'];
  const MARK = { host: 'H', ext: 'IP', name: 'D', cert: 'C', find: '!', ioc: 'I' };
  const HUE = { host: 'icmp', ext: 'tcp', name: 'out', cert: 'ok', find: 'warn', ioc: 'fail' };
  const CAP = 250;
  const CAPL = 1000;
  const TOP = 1000;
  const TOPL = 5000;
  let S = null;
  let M = null;
  let V = null;
  let xy = new Map();
  let base = null;
  let colr = {};
  let rowsN = 60;
  let busyQ = 0; // S: choices of the person for the open capture; M: the model; V: what is on screen
  const blank = () => ({
    kinds: new Set(KIND),
    sev: '',
    q: '',
    around: false,
    roots: new Set(),
    more: new Set(),
    lay: 'zone',
    sel: '',
    edge: '',
    grp: '',
    flow: '',
    open: new Set(),
    view: 'talk',
    max: CAP,
  });
  const zoned = () => S.lay === 'zone' || S.view !== 'talk';
  // the model follows the capture, the findings (also of the person's rules) and the indicators
  let had = {};
  let want = '';
  let MB = null;
  let DF = null;
  function model() {
    base0();
    M = S.view === 'diff' && cmp ? diffM() : MB;
    if (S.sel && !M.N.has(S.sel)) S.sel = '';
    return M;
  }
  // two captures as one: the names and the roles come from both, what a server was before still counts
  function diffM() {
    if (!DF || DF.no !== cmpNo) {
      DF = Engine.graphDiff(cmp);
      DF.no = cmpNo;
      const L = (r) => (r && r.hosts && r.hosts.list) || [];
      DF.who = new Map(L(cA.R).map((h) => [h.ip, h]));
      for (const h of L(cB.R)) {
        const o = DF.who.get(h.ip);
        DF.who.set(h.ip, o ? { ...h, role: [...new Set([...o.role, ...h.role])] } : h);
      }
      DF.nm = new Map([...(cA.R.names || []), ...(cB.R.names || [])]);
      for (const x of cmp.rows) if (x.g.nm && !DF.nm.has(x.g.b)) DF.nm.set(x.g.b, x.g.nm);
    }
    return DF;
  }
  function base0() {
    if (had.R !== R) {
      S = blank();
      if (want) S.view = want;
      want = '';
      $('grq').value = '';
      rowsN = 60;
    }
    if (had.R === R && had.D === R.D && had.n === R.D.length && had.r === RULES && had.io === ioH) return;
    const same = had.R === R;
    had = { R, D: R.D, n: R.D.length, r: RULES, io: ioH };
    R.graph = R.graph || Engine.graph(R);
    MB = Engine.graphMore(R.graph, R, ioH);
    base = null;
    V = null;
    M = MB;
    M.who = new Map(R.hosts.list.map((h) => [h.ip, h]));
    if (same) {
      if (!M.N.has(S.sel)) S.sel = '';
      if (S.edge && !M.E.some((e) => e.id === S.edge)) S.edge = '';
      S.grp = S.flow = '';
      for (const s of [S.roots, S.more]) for (const id of s) if (!M.N.has(id)) s.delete(id);
    }
  }

  /* ---------- names ---------- */
  const nameOf = (ip) => {
    const h = M.who.get(ip);
    return (h && h.nm) || (M.nm || R.names).get(ip) || '';
  };
  const fpOf = (n) => (n.v ? n.v.slice(0, 12) + '…' : '');
  const label = (n) =>
    n.k === 'host' || n.k === 'ext'
      ? nameOf(n.v) || n.v
      : n.k === 'cert'
        ? n.nm[0] || fpOf(n) || tr('gr.n.cert')
        : n.k === 'find'
          ? Engine.txt(R.D[n.d]).t
          : n.v;
  const short = (n) => (n.k === 'find' ? I18N.sig(R.D[n.d].sig).n : label(n));
  const under = (n) =>
    n.k === 'host' || n.k === 'ext'
      ? nameOf(n.v)
        ? n.v
        : ''
      : n.k === 'cert'
        ? fpOf(n)
        : n.k === 'find'
          ? tr('sv.' + n.sev)
          : n.k === 'ioc'
            ? n.nm || ''
            : '';
  const words = (n) =>
    [
      n.v,
      label(n),
      n.k === 'cert' ? n.nm.join(' ') : '',
      n.k === 'find' ? I18N.sig(R.D[n.d].sig).n + ' ' + R.D[n.d].sig : '',
      n.nm && n.k === 'ioc' ? n.nm : '',
      n.k === 'host' && M.who.get(n.v)
        ? M.who
            .get(n.v)
            .role.map((r) => tr('ro.' + r))
            .join(' ')
        : '',
    ]
      .join(' ')
      .toLowerCase();
  const keyOf = (n) => (n.k === 'find' ? dKey(R.D[n.d]) : n.k === 'ioc' ? 'i:' + n.v : 'g:' + n.id);
  const starred = (n) => !!(K && mark(keyOf(n)).star);
  const other = (e, id) => (e.a === id ? e.b : e.a);
  const dot = (n) => `<i class="nk k-${n.k}" aria-hidden="true">${MARK[n.k]}</i>`;
  const top = (m, n = 3) =>
    [...m]
      .sort((a, b) => b[1] - a[1])
      .slice(0, n)
      .map((x) => x[0]);
  const why = (e) =>
    e.k === 'at'
      ? tr('gr.y.at', { v: [...e.via].map((v) => tr('gr.v.' + v)).join(', ') })
      : e.k === 'find'
        ? tr('gr.y.find', { n: e.n })
        : '';
  const stat = (e) => `<span class="cnt ${e.inf ? 'warn' : 'ok'}">${esc(tr(e.inf ? 'gr.inf' : 'gr.seen'))}</span>`;
  const evid = (e) =>
    e.k === 'talk'
      ? [top(e.pr).join(', ') + (e.pr.size > 3 ? '…' : ''), tr('gr.ev.talk', { n: e.n, b: e.by[0] + e.by[1] })].join(
          ' · ',
        )
      : e.k === 'find'
        ? why(e)
        : (e.k === 'ask' || e.k === 'at'
            ? [...e.via].map((v) => tr('gr.v.' + v)).join(', ') + ' · '
            : e.k === 'ioc'
              ? [...e.via].map((w) => tr('io.w.' + w)).join(', ')
              : '') + (e.k === 'ioc' ? '' : tr('gr.ev.n', { n: e.n }));

  /* ---------- what is on screen ---------- */
  function pick() {
    const zone = zoned();
    const f = {
      kinds: S.kinds.size < KIND.length ? S.kinds : null,
      sev: S.sev,
      max: S.max,
      links: S.max > CAP ? TOPL : CAPL,
      more: S.more,
      roots: S.around && S.roots.size ? S.roots : null,
    };
    const q = S.q.trim().toLowerCase();
    if (q) f.hit = (n) => words(n).includes(q);
    V = Engine.graphPick(M, f);
    if (zone) return pickZ(f);
    V.on = new Set(V.ids);
    const k = V.ids.join('\n') + '|' + S.lay;
    if (k !== V.key) {
      if (base && base.key === k) xy = base.xy;
      else {
        xy = Engine.graphPlace(M, V.ids, V.links, S.lay);
        base = { key: k, xy };
      }
      V.key = k;
      grid();
    }
  }
  // by zones: every address is in a block, so nothing is left out. A search or a severity does not move the blocks, it lights the ones that match
  function pickZ(f) {
    const isH = (id) => id[0] === 'h';
    const near = (id) => (M.adj.get(id) || []).map((i) => other(M.E[i], id)).filter(isH);
    const only = f.roots
      ? new Set([...V.scope].flatMap((id) => (isH(id) ? [id] : near(id))))
      : S.kinds.has('host') && S.kinds.has('ext')
        ? null
        : new Set([...M.N.values()].filter((n) => isH(n.id) && S.kinds.has(n.k)).map((n) => n.id));
    V.lit = null;
    if (S.sev || f.hit) {
      V.lit = new Set();
      for (const id of V.scope) if (V.role.get(id)) for (const h of isH(id) ? [id] : near(id)) V.lit.add(h);
    }
    const k =
      'zone|' +
      S.view +
      '|' +
      (M.diff ? cmpNo : '') +
      '|' +
      [...S.open].sort().join() +
      '|' +
      (only ? [...only].sort().join() : '');
    const what = (ip) => {
      const h = M.who.get(ip);
      const r = h ? h.role : [];
      return !r.length && M.diff && (M.adj.get('h:' + ip) || []).some((i) => M.E[i].b === 'h:' + ip) ? ['srv'] : r;
    };
    V.Z =
      (base && base.zk === k && base.Z) ||
      (S.view === 'path'
        ? Engine.graphPath(R, M, { what, open: S.open }) || NONE()
        : S.view === 'diff'
          ? M.diff
            ? diffZ(what, only)
            : NONE()
          : Engine.graphZones(M, { what, open: S.open, ids: only }));
    if (S.grp && !V.Z.units.has(S.grp)) S.grp = '';
    if (
      S.flow &&
      !V.Z.links.has(S.flow) &&
      !V.Z.trunks.has(S.flow) &&
      !(V.Z.lines || []).some((l) => l.id === S.flow)
    ) {
      S.flow = '';
    }
    V.ids = [...V.Z.of.keys()];
    V.on = new Set(V.ids);
    V.links = [...V.Z.links.values()].flatMap((l) => l.es);
    V.key = k;
    base = { zk: k, key: k, Z: V.Z };
    placeZ();
  }
  const NONE = () => ({
    none: true,
    zones: [],
    units: new Map(),
    of: new Map(),
    links: new Map(),
    trunks: new Map(),
    hot: [],
  });
  const CH = { broke: 5, newfail: 5, gone: 3, new: 3, moved: 3, worse: 3, better: 1, same: 0 };
  function diffZ(what, ids) {
    const Z = Engine.graphZones(M, {
      what,
      open: S.open,
      ids,
      weigh: (n) => (CH[n.st] || 0) + (M.adj.get(n.id) || []).reduce((s, i) => s + (M.E[i].st !== 'same' ? 0.4 : 0), 0),
      mark: (n) => n.st !== 'same',
    });
    Z.trunks = new Map();
    for (const l of Z.links.values()) {
      l.st = l.es.map((i) => M.E[i].st).reduce((a, b) => (Engine.FATE.indexOf(b) < Engine.FATE.indexOf(a) ? b : a));
    }
    Z.hot = [...Z.links.values()]
      .filter((l) => l.st !== 'same')
      .sort((a, b) => Engine.FATE.indexOf(a.st) - Engine.FATE.indexOf(b.st) || b.n - a.n || (a.id < b.id ? -1 : 1))
      .slice(0, 16);
    return Z;
  }
  let L = null;
  const boxH = (h) => {
    $('grw').style.height = h ? h + 'px' : '';
  }; // L: the places, for the width of the screen
  function placeZ() {
    const w = Math.round($('grw').clientWidth) || 0;
    if (!w) return;
    if (!L || L.of !== V.Z || L.w !== w) {
      L = Engine.zonePlace(V.Z, w);
      L.of = V.Z;
    }
    boxH(Math.max(L.slim ? 320 : 440, Math.round(L.h)));
  }
  // what is under the pointer: cells of 60 units, so that only the entities around it are measured
  let cells = new Map();
  const grid = () => {
    cells = new Map();
    for (const id of V.ids) {
      const [x, y] = xy.get(id);
      const k = Math.floor(x / 60) + ',' + Math.floor(y / 60);
      (cells.get(k) || cells.set(k, []).get(k)).push(id);
    }
  };
  const rad = (z) => Math.max(5, Math.min(19, 16 * Math.pow(z, 0.62)));
  function hit(x, y) {
    if (!V) return null;
    if (V.Z) return hitZ(x, y);
    const [wx, wy] = P.world(x, y);
    const z = P.v.z;
    const r = rad(z) + 4;
    const n = Math.ceil(r / z / 60);
    let best = null;
    let bd = r * r;
    const cx = Math.floor(wx / 60);
    const cy = Math.floor(wy / 60);
    for (let i = -n; i <= n; i++) {
      for (let j = -n; j <= n; j++) {
        for (const id of cells.get(cx + i + ',' + (cy + j)) || []) {
          const p = xy.get(id);
          const d = ((p[0] - wx) ** 2 + (p[1] - wy) ** 2) * z * z;
          if (d < bd) {
            bd = d;
            best = { id };
          }
        }
      }
    }
    if (best) return best;
    let be = null;
    let ed = 36;
    for (const i of V.links) {
      const e = M.E[i];
      const a = xy.get(e.a);
      const b = xy.get(e.b);
      const dx = b[0] - a[0];
      const dy = b[1] - a[1];
      const l = dx * dx + dy * dy;
      if (!l) continue;
      const t = ((wx - a[0]) * dx + (wy - a[1]) * dy) / l;
      if (t < 0 || t > 1) continue;
      const d = ((a[0] + dx * t - wx) ** 2 + (a[1] + dy * t - wy) ** 2) * z * z;
      if (d < ed) {
        ed = d;
        be = { edge: e.id };
      }
    }
    return be;
  }

  function draw(g, w, h, v) {
    if (!V) return;
    if (V.Z) return drawZ(g, w, h, v);
    const z = v.z;
    const X = (id) => {
      const p = xy.get(id);
      return [p[0] * z + v.x, p[1] * z + v.y];
    };
    const r = rad(z);
    const near = new Set();
    const foc = S.sel || S.edge;
    const T = labels(g);
    {
      g.fillStyle = colr.line;
      const st = Math.max(18, (28 * z) % 56 || 28);
      const ox = ((v.x % st) + st) % st;
      const oy = ((v.y % st) + st) % st;
      for (let x = ox; x < w; x += st) for (let y = oy; y < h; y += st) g.fillRect(x, y, 1, 1);
    }
    const L = V.links.map((i) => M.E[i]);
    if (S.sel && V.on.has(S.sel)) {
      near.add(S.sel);
      for (const e of L) if (e.a === S.sel || e.b === S.sel) near.add(other(e, S.sel));
    }
    const se = S.edge && L.find((e) => e.id === S.edge);
    if (se) {
      near.add(se.a);
      near.add(se.b);
    }
    const both = new Set(L.filter((e) => e.k === 'talk').map((e) => e.a + '>' + e.b));
    const lit = (e) => (S.sel ? e.a === S.sel || e.b === S.sel : S.edge ? e.id === S.edge : true);
    const tags = [];
    for (const e of [...L].sort((a, b) => lit(a) - lit(b))) {
      let [x1, y1] = X(e.a);
      let [x2, y2] = X(e.b);
      const on = lit(e);
      const dx = x2 - x1;
      const dy = y2 - y1;
      const d = Math.hypot(dx, dy);
      if (d < r * 2) continue;
      if (Math.max(x1, x2) < -20 || Math.min(x1, x2) > w + 20 || Math.max(y1, y2) < -20 || Math.min(y1, y2) > h + 20) {
        continue;
      }
      const ux = dx / d;
      const uy = dy / d;
      const o = e.k === 'talk' && both.has(e.b + '>' + e.a) ? 4 : 0;
      x1 += ux * (r + 2) - uy * o;
      y1 += uy * (r + 2) + ux * o;
      x2 -= ux * (r + 4) + uy * o;
      y2 -= uy * (r + 4) - ux * o;
      const c = e.sev === 'crit' ? colr.fail : e.sev === 'warn' ? colr.warn : e.k === 'talk' ? colr.tcp : colr.dim;
      const lw =
        (e.k === 'talk' ? 1 + Math.min(2.2, Math.log10(1 + (e.by[0] + e.by[1]) / 2000) * 0.7) : 1) *
        (S.edge === e.id ? 1.8 : 1);
      g.globalAlpha = foc ? (on ? 0.95 : 0.13) : e.k === 'talk' ? 0.62 : 0.5;
      g.strokeStyle = g.fillStyle = c;
      g.lineWidth = lw;
      g.setLineDash(e.inf ? [5, 4] : []);
      g.beginPath();
      g.moveTo(x1, y1);
      g.lineTo(x2, y2);
      g.stroke();
      g.setLineDash([]);
      const s = 5 + lw;
      g.beginPath();
      g.moveTo(x2 + ux * 3, y2 + uy * 3);
      g.lineTo(x2 - ux * s - uy * s * 0.55, y2 - uy * s + ux * s * 0.55);
      g.lineTo(x2 - ux * s + uy * s * 0.55, y2 - uy * s - ux * s * 0.55);
      g.fill();
      if (foc ? on : L.length <= 22 && z > 0.7) tags.push([e, (x1 + x2) / 2, (y1 + y2) / 2, d]);
    }
    const O = V.ids.map((id) => M.N.get(id));
    const pr = (n) =>
      (n.id === S.sel ? 1e9 : 0) +
      (near.has(n.id) ? 1e8 : 0) +
      ({ crit: 3e6, warn: 2e6, info: 1e6 }[n.sev] || 0) +
      (n.k === 'ioc' ? 4e6 : 0) +
      (M.adj.get(n.id) || []).length * 100;
    const Q = O.map((n) => [n, pr(n)])
      .sort((a, b) => b[1] - a[1])
      .map((x) => x[0]);
    g.textAlign = 'center';
    g.textBaseline = 'middle';
    for (const n of [...Q].reverse()) {
      const [x, y] = X(n.id);
      if (x < -60 || x > w + 60 || y < -60 || y > h + 60) continue;
      const c = colr[HUE[n.k]];
      const dim = foc ? !near.has(n.id) : !V.role.get(n.id);
      g.globalAlpha = dim ? 0.28 : 1;
      if (!dim) T.take(x - r, y - r, r * 2, r * 2);
      if (n.sev === 'crit' || (n.sev === 'warn' && n.k !== 'find')) {
        g.strokeStyle = n.sev === 'crit' ? colr.fail : colr.warn;
        g.lineWidth = 1.4;
        g.setLineDash(n.sev === 'crit' ? [] : [3, 3]);
        g.beginPath();
        g.arc(x, y, r + 4, 0, 7);
        g.stroke();
        g.setLineDash([]);
      }
      g.fillStyle = colr.pan;
      g.beginPath();
      g.arc(x, y, r, 0, 7);
      g.fill();
      g.globalAlpha *= 0.2;
      g.fillStyle = c;
      g.fill();
      g.globalAlpha = dim ? 0.28 : 1;
      g.strokeStyle = n.id === S.sel ? colr.ink : c;
      g.lineWidth = n.id === S.sel ? 3 : 1.8;
      g.stroke();
      if (r >= 8) {
        g.fillStyle = colr.ink;
        g.font = fontOf(700, Math.min(12, r * 0.72));
        g.fillText(MARK[n.k], x, y + 0.5);
      }
      if (starred(n)) {
        g.fillStyle = colr.udp;
        g.font = fontOf(700, 14);
        g.fillText('★', x + r * 0.85, y - r * 0.85);
      }
    }
    for (const n of Q) {
      const [x, y] = X(n.id);
      if (x < -60 || x > w + 60 || y < -40 || y > h + 30) continue;
      const dim = foc ? !near.has(n.id) : !V.role.get(n.id);
      if (dim && foc) continue;
      const a = clip(short(n), 24);
      const b = z > 0.75 || n.id === S.sel ? clip(under(n), 24) : '';
      g.font = fontOf(600, 11);
      let tw = g.measureText(a).width;
      if (b) {
        g.font = fontOf(400, 10);
        tw = Math.max(tw, g.measureText(b).width);
      }
      const o = n.sev === 'crit' || n.sev === 'warn' ? 6 : 3;
      const hh = b ? 26 : 14;
      const y0 = [y + r + o, y - r - o - hh].find((q, k) =>
        T.put(a, x - tw / 2 - 2, q, tw + 4, hh, n.id === S.sel && !k),
      );
      if (y0 === undefined) continue;
      g.globalAlpha = dim ? 0.5 : 1;
      g.lineWidth = 3;
      g.strokeStyle = colr.stage;
      g.lineJoin = 'round';
      g.font = fontOf(600, 11);
      g.strokeText(a, x, y0 + 7);
      g.fillStyle = colr.ink;
      g.fillText(a, x, y0 + 7);
      if (b) {
        g.font = fontOf(400, 10);
        g.strokeText(b, x, y0 + 19);
        g.fillStyle = colr.mut;
        g.fillText(b, x, y0 + 19);
      }
    }
    g.globalAlpha = 1;
    g.globalAlpha = 1;
    for (const [e, x, y, d] of tags) {
      const t = e.k === 'talk' ? top(e.pr, 1)[0] + (e.n > 1 ? ' · ' + nf(e.n) : '') : tr('gr.e.' + e.k);
      g.font = fontOf(500, 10);
      const tw = g.measureText(t).width + 8;
      if (tw > d - r * 2) continue;
      if (!T.put(t, x - tw / 2, y - 7, tw, 14)) continue;
      g.fillStyle = colr.stage;
      g.fillRect(x - tw / 2, y - 7, tw, 14);
      g.fillStyle = colr.mut;
      g.fillText(t, x, y + 0.5);
    }
  }
  const P = pane($('grcv'), {
    draw,
    hit,
    lim: [0.06, 4],
    top: () => (V && V.Z ? 1 : 1.35),
    pad: () => (V && V.Z ? [0, 0, 0, 0] : [42, 70, 58, 70]),
    fit() {
      if (!V || !V.ids.length) return [0, 0, 1, 1];
      if (V.Z) {
        placeZ();
        return L ? [0, 0, L.w, L.h] : [0, 0, 1, 1];
      }
      let a = 1e9;
      let b = 1e9;
      let c = -1e9;
      let d = -1e9;
      for (const id of V.ids) {
        const [x, y] = xy.get(id);
        if (x < a) a = x;
        if (x > c) c = x;
        if (y < b) b = y;
        if (y > d) d = y;
      }
      return [a, b, c, d];
    },
    tap(t) {
      if (V.Z) return tapZ(t);
      if (!t) choose('', '');
      else if (t.id) choose(t.id, '');
      else choose('', t.edge);
    },
    over(t, x, y) {
      if (V && V.Z) return overZ(t, x, y);
      const n = t && t.id && M.N.get(t.id);
      const e = t && t.edge && M.E.find((e) => e.id === t.edge);
      tipAt(
        $('grt'),
        P,
        n
          ? [label(n), [tr('gr.n.' + n.k), under(n)].filter(Boolean).join(' · ')]
          : e
            ? [tr('gr.e.' + e.k), label(M.N.get(e.a)) + ' → ' + label(M.N.get(e.b)), evid(e)]
            : null,
        x,
        y,
      );
    },
    grab(t) {
      if (!t.id || V.Z) return null;
      return (x, y) => {
        xy.set(t.id, [x, y]);
        clearTimeout(busyQ);
        busyQ = setTimeout(grid, 60);
      };
    },
  });

  /* ---------- by zones: networks as areas, blocks by what they do, and lines that run between them ---------- */
  const one = (u) => u.ids.length === 1 && u.t === undefined && !u.net;
  const isZ = (id) => L && L.box.has(id);
  const nodeOf = (u) => M.N.get(u.ids[0]);
  const hostsZ = (id) =>
    id[0] === 'h'
      ? [id]
      : (M.adj.get(id) || []).map((i) => other(M.E[i], id)).filter((x) => x[0] === 'h' && V.on.has(x));
  const zName = (z) =>
    ['link', 'gw', 'far'].includes(z.id)
      ? tr('gz.z.' + z.id)
      : z.id === 'out'
        ? tr('gz.out')
        : z.id === 'rest'
          ? tr('gz.rest')
          : tr('gz.net', { x: z.id });
  const zOf = (id) => V.Z.zones.find((z) => z.id === id);
  const jobN = (j, n) => tr('gz.g.' + j, { n });
  const netT = (u) =>
    u.net === 'out'
      ? u.ids.length === 1
        ? label(nodeOf(u))
        : tr('gz.out')
      : u.net === 'more'
        ? tr('gz.nets', { n: u.nets })
        : u.net;
  const uName = (u) =>
    u.net ? netT(u) : u.t !== undefined ? u.t || tr('t.router') : one(u) ? label(nodeOf(u)) : jobN(u.job, u.ids.length);
  const kindOf = (u) =>
    u.st === 'gone' || (M.diff && one(u) && nodeOf(u).st === 'gone')
      ? 'ghost'
      : u.net
        ? u.net === 'out'
          ? 'cloud'
          : u.ids.length === 1
            ? 'rack'
            : 'racks'
        : u.job === 'mute'
          ? 'ghost'
          : u.job === 'gw'
            ? 'router'
            : u.job === 'db' && one(u)
              ? 'db'
              : u.job === 'client'
                ? one(u)
                  ? 'laptop'
                  : 'laptops'
                : u.job === 'other'
                  ? 'box'
                  : u.k === 'ext' && !one(u)
                    ? 'cloud'
                    : one(u)
                      ? 'rack'
                      : 'racks';
  const bad = (s) => (s === 'crit' ? colr.fail : s === 'warn' ? colr.warn : null);
  const jobT = (u) =>
    u.job === 'mute'
      ? tr(nodeOf(u).only === 'dns' ? 'gz.only' : 'gz.mute')
      : u.job === 'other'
        ? tr('gr.n.' + u.k)
        : tr('ro.' + u.job);
  const FC = {
    broke: 'fail',
    newfail: 'fail',
    worse: 'warn',
    gone: 'out',
    new: 'ok',
    better: 'acc',
    moved: 'udp',
    same: 'mut',
  };
  const fate = (n) => (n.st === 'moved' ? tr('gz.old', { x: n.old }) : tr('r.' + n.st));
  const hopT = (l) =>
    l.lo == null ? '' : l.lo === l.hi ? tr('u.hop', { n: l.lo }) : tr('gz.hops', { a: l.lo, b: l.hi });
  const subZ = (u) => {
    if (S.view === 'path') {
      return [
        u.net
          ? u.net === 'out' && u.ids.length === 1
            ? tr('gz.out')
            : tr('gz.n', { n: u.ids.length })
          : u.mac
            ? u.t
              ? tr('gz.gw')
              : tr('t.noip')
            : u.icmp
              ? tr('t.onpath')
              : one(u)
                ? jobT(u)
                : tr('t.samelink'),
        colr.mut,
      ];
    }
    if (M.diff) {
      return one(u)
        ? nodeOf(u).st === 'same'
          ? [jobT(u), colr.mut]
          : [fate(nodeOf(u)), colr[FC[nodeOf(u).st]]]
        : u.hit
          ? [tr('gz.chg', { n: u.hit }), bad(u.sev) || colr.udp]
          : [tr('gz.nochg'), colr.mut];
    }
    const F = u.finds.filter((f) => f.sev === 'crit' || f.sev === 'warn');
    return one(u)
      ? F.length === 1
        ? [I18N.sig(R.D[F[0].d].sig).n, bad(F[0].sev)]
        : F.length
          ? [tr('gz.nf', { n: F.length }), bad(u.sev)]
          : [jobT(u), colr.mut]
      : u.hit
        ? [tr('gz.hit', { n: u.hit }), bad(u.sev)]
        : [tr('gz.clean'), colr.mut];
  };
  // the conversations and the addresses that the choice of the person is about. null: nothing chosen
  function setZ() {
    if (V.Z.lines) {
      const ks = new Set(
        S.grp
          ? [S.grp]
          : S.sel
            ? hostsZ(S.sel)
                .map((id) => V.Z.of.get(id))
                .filter(Boolean)
            : [],
      );
      const ls = V.Z.lines.filter((l) => (S.flow ? l.id === S.flow : ks.has(l.a) || ks.has(l.b)));
      if (!ks.size && !S.flow) return null;
      for (const l of ls) ks.add(l.a).add(l.b);
      return { es: [], ls, ks, hs: new Set([...ks].flatMap((k) => V.Z.units.get(k).ids)) };
    }
    if (S.flow) {
      const l = V.Z.links.get(S.flow) || V.Z.trunks.get(S.flow);
      return { es: l.es, hs: new Set(l.es.flatMap((i) => [M.E[i].a, M.E[i].b])) };
    }
    const talk = (f) => V.links.filter((i) => f(M.E[i]));
    const ends = (es, hs) => ({ es, hs: new Set([...hs, ...es.flatMap((i) => [M.E[i].a, M.E[i].b])]) });
    if (S.grp) {
      const s = new Set(V.Z.units.get(S.grp).ids);
      return ends(
        talk((e) => s.has(e.a) || s.has(e.b)),
        s,
      );
    }
    if (S.edge) {
      const e = M.E.find((e) => e.id === S.edge);
      return e.k === 'talk' ? ends([M.E.indexOf(e)], []) : { es: [], hs: new Set([...hostsZ(e.a), ...hostsZ(e.b)]) };
    }
    if (!S.sel) return null;
    const n = M.N.get(S.sel);
    const hs = hostsZ(S.sel);
    if (n.k === 'host' || n.k === 'ext') {
      return ends(
        talk((e) => e.a === S.sel || e.b === S.sel),
        hs,
      );
    }
    const s = new Set(hs);
    return ends(n.k === 'find' ? talk((e) => e.ds && e.ds.has(n.d)) : talk((e) => s.has(e.a) && s.has(e.b)), hs);
  }
  // the services of a relationship, with their ports: "https 443"
  const svT = (p, x) => (/^ICMP/.test(x) ? 'ping' : !p ? x : (Engine.svc(p) || x.toLowerCase()) + ' ' + p);
  function svOf(e, st) {
    if (e.rows) return new Map(e.rows.filter((x) => !st || x.st === st).map((x) => [svT(x.g.port, x.g.proto), x.g.n]));
    if (!M.sv) {
      M.sv = new Map();
      for (const c of R.C) {
        if (c.proto === 'ARP') continue;
        const k = 'talk h:' + c.a + ' > h:' + c.b;
        let m = M.sv.get(k);
        if (!m) M.sv.set(k, (m = new Map()));
        const t = svT(c.proto === 'UDP' && c.port >= 32768 && !Engine.svc(c.port) ? 0 : c.port, c.proto);
        m.set(t, (m.get(t) || 0) + 1);
      }
    }
    return M.sv.get(e.id) || e.pr;
  }
  // one line for each pair of blocks. The block with more lines is the root, so that they leave it as one tree
  let ways = [];
  function waysZ(sel) {
    const m = new Map();
    const P0 = V.Z.lines;
    if (P0) for (const l of sel ? sel.ls : P0) m.set(l.id, { ...l, by: 0, sev: '', plain: 1, lab: hopT(l) });
    else if (sel) {
      for (const i of sel.es) {
        const e = M.E[i];
        const a = V.Z.of.get(e.a);
        const b = V.Z.of.get(e.b);
        if (a === b) continue;
        const id = a + ' > ' + b;
        let w = m.get(id);
        if (!w) m.set(id, (w = { id, a, b, by: 0, sev: '', n: 0, fail: 0, sv: new Map() }));
        w.by += e.by[0] + e.by[1];
        w.n += e.n;
        w.fail += e.fail;
        if (M.diff) w.st = !w.st || Engine.FATE.indexOf(e.st) < Engine.FATE.indexOf(w.st) ? e.st : w.st;
        for (const [t, k] of svOf(e)) w.sv.set(t, (w.sv.get(t) || 0) + k);
        if (!w.sev || SO[e.sev] < SO[w.sev]) w.sev = e.sev;
      }
    } else {
      for (const l of V.Z.hot) {
        if (!V.lit || l.es.some((i) => V.lit.has(M.E[i].a) && V.lit.has(M.E[i].b))) {
          const w = { id: l.id, a: l.a, b: l.b, by: l.by, sev: l.sev, st: l.st };
          if (M.diff) {
            w.sv = new Map();
            for (const i of l.es) {
              if (M.E[i].st === l.st) for (const [t, k] of svOf(M.E[i], l.st)) w.sv.set(t, (w.sv.get(t) || 0) + k);
            }
          }
          m.set(l.id, w);
        }
      }
    }
    for (const w of m.values()) {
      if (w.sv) {
        w.lab =
          top(w.sv, 1)[0] +
            (w.sv.size > 1 ? ' +' + (w.sv.size - 1) : '') +
            (!M.diff && w.fail && w.fail === w.n ? ' ✕' : '') || '';
      }
    }
    const deg = {};
    for (const w of m.values()) for (const k of [w.a, w.b]) deg[k] = (deg[k] || 0) + 1;
    const root = S.grp || (S.sel && V.Z.of.get(S.sel));
    const rs = [];
    ways = [...m.values()].map((w) => {
      const r = w.a === root ? w.a : w.b === root ? w.b : deg[w.b] > deg[w.a] ? w.b : w.a;
      if (!rs.includes(r)) rs.push(r);
      return { ...w, r };
    });
    for (const w of ways) {
      const i = rs.indexOf(w.r);
      const k = [0, 4.5, 9, -4][Math.min(i, 3)];
      let p = L.way(w.r, w.r === w.a ? w.b : w.a);
      if (w.r !== w.a) p = [...p].reverse();
      const s = p.length > 1 && Math.abs(p[0][0] - p[1][0]) < 1;
      const e = p.length > 1 && Math.abs(p[p.length - 1][0] - p[p.length - 2][0]) < 1;
      w.p = Iso.trim(Iso.track(p, k), s ? 44 : 36, e ? 46 : 40);
      w.len = Iso.len(w.p);
    }
    ways.sort((a, b) => (SO[b.sev] ?? 3) - (SO[a.sev] ?? 3) || b.by - a.by);
    return ways;
  }
  const pill = (g, t, x, y, c, T) => {
    g.font = fontOf(600, 10.5);
    const tw = g.measureText(t).width + 14;
    if (T && !T.put(t, x - tw / 2, y - 9, tw, 18)) return;
    g.fillStyle = colr.pan;
    g.strokeStyle = c;
    g.lineWidth = 1;
    g.beginPath();
    g.roundRect(x - tw / 2, y - 9, tw, 18, 9);
    g.fill();
    g.stroke();
    g.fillStyle = colr.ink2;
    g.textAlign = 'center';
    g.textBaseline = 'middle';
    g.fillText(t, x, y + 0.5);
  };
  let chips = [];
  let pipes = [];
  const lineC = (l, sel) =>
    l.st ? (l.st === 'same' ? colr.dim : colr[FC[l.st]]) : bad(l.sev) || (sel || l.plain ? colr.acc : colr.dim);
  /**  */
  function drawBlocks({ g, lit, on }) {
    for (const u of V.Z.units.values()) {
      const p = L.at.get(u.key);
      const yes = on(u);
      const me = u.key === S.grp || (!!S.sel && u.ids.includes(S.sel));
      const ns = M.diff && one(u) ? nodeOf(u).st : '';
      const c =
        ns === 'gone'
          ? colr.out
          : ns === 'new'
            ? colr.ok
            : u.job === 'mute'
              ? colr.dim
              : u.k === 'ext'
                ? colr.tcp
                : colr.icmp;
      const calmU = S.view === 'path';
      const rim = me ? colr.ink : calmU ? null : bad(u.sev) || (ns && ns !== 'same' ? colr[FC[ns]] : null);
      const y = p.y + 6;
      g.globalAlpha = yes ? 1 : 0.22;
      Iso.floor(g, p.x, y, c, {
        rim,
        sel: me,
        big: !one(u),
        glow: yes && (me || (!calmU && u.sev === 'crit')),
        stage: colr.pan,
        shade: Iso.mix(colr.stage, '#000000', 0.25),
      });
      Iso.thing(g, kindOf(u), p.x, y, c);
      if (!one(u) && u.ids.length > 1) {
        g.font = '700 10.5px ' + css.getPropertyValue('--mono');
        const t = nf(u.ids.length);
        const tw = Math.max(18, g.measureText(t).width + 10);
        g.fillStyle = colr.pan;
        g.strokeStyle = (!calmU && bad(u.sev)) || c;
        g.lineWidth = 1.4;
        g.beginPath();
        g.roundRect(p.x + 17, y - 34, tw, 17, 8.5);
        g.fill();
        g.stroke();
        g.fillStyle = colr.ink;
        g.textAlign = 'center';
        g.fillText(t, p.x + 17 + tw / 2, y - 25);
      }
      if (u.ids.some((id) => starred(M.N.get(id)))) {
        g.fillStyle = colr.udp;
        g.font = fontOf(700, 14);
        g.textAlign = 'center';
        g.fillText('★', p.x - 28, y - 24);
      }
      // the chosen address inside a closed block takes its place in the text
      const inn =
        !one(u) &&
        !V.Z.lines &&
        (S.sel && u.ids.includes(S.sel) ? [S.sel] : lit ? u.ids.filter((id) => lit.has(id)) : []);
      const few = inn && inn.length && inn.length < u.ids.length;
      const [s2, c2] = subZ(u);
      const fit = (t, f) => {
        g.font = f;
        if (g.measureText(t).width <= p.w - 8) return t;
        while (t.length > 4 && g.measureText(t + '…').width > p.w - 8) t = t.slice(0, -1);
        return t + '…';
      };
      const rowsT =
        few && yes
          ? [
              [
                inn.length === 1 ? label(M.N.get(inn[0])) : tr('gz.of', { a: inn.length, n: u.ids.length }),
                colr.ink,
                fontOf(650, 11),
              ],
              [jobN(u.job, u.ids.length), colr.mut, fontOf(450, 10)],
            ]
          : [
              [one(u) || u.net || u.t !== undefined ? uName(u) : tr('gz.s.' + u.job), colr.ink, fontOf(650, 11)],
              [s2, c2, fontOf(550, 10)],
            ];
      g.textAlign = 'center';
      g.lineWidth = 3.5;
      g.strokeStyle = Iso.mix(u.k === 'ext' ? colr.tcp : colr.icmp, colr.pan, 0.94);
      rowsT.forEach(([t, c, f], i) => {
        t = fit(t, f);
        g.strokeText(t, p.x, y + 31 + i * 12.5);
        g.fillStyle = c;
        g.fillText(t, p.x, y + 31 + i * 12.5);
      });
    }
  }

  function drawZ(g, w, h, v) {
    if (!L || L.of !== V.Z) return;
    $('grcv').style.touchAction = P.touched ? '' : 'pan-y';
    const sel = setZ();
    const lit = sel ? sel.hs : V.lit;
    const on = (u) => !lit || (sel && sel.ks ? sel.ks.has(u.key) : u.ids.some((id) => lit.has(id)));
    const z = v.z;
    g.save();
    g.translate(v.x, v.y);
    g.scale(z, z);
    g.lineJoin = g.lineCap = 'round';
    chips = [];
    pipes = [];
    // areas
    for (const a of V.Z.zones) {
      const b = L.box.get(a.id);
      const c = a.id === 'out' ? colr.tcp : colr.icmp;
      g.beginPath();
      g.roundRect(b.x, b.y + 5, b.w, b.h, 12);
      g.fillStyle = Iso.mix(c, colr.stage, 0.8);
      g.fill();
      g.beginPath();
      g.roundRect(b.x, b.y, b.w, b.h, 12);
      g.fillStyle = Iso.mix(c, colr.pan, 0.94);
      g.fill();
      g.strokeStyle = Iso.mix(c, colr.stage, 0.62);
      g.lineWidth = 1;
      g.stroke();
      g.save();
      g.clip();
      g.strokeStyle = Iso.mix(c, colr.pan, 0.88);
      g.lineWidth = 0.8;
      g.beginPath();
      for (let x = b.x - b.h * 2; x < b.x + b.w + b.h * 2; x += 52) {
        g.moveTo(x, b.y);
        g.lineTo(x + b.h * 1.732, b.y + b.h);
        g.moveTo(x, b.y);
        g.lineTo(x - b.h * 1.732, b.y + b.h);
      }
      g.stroke();
      g.restore();
    }
    // ways between areas
    const big = Math.max(1, ...[...V.Z.trunks.values()].map((t) => t.by));
    for (const t of V.Z.trunks.values()) {
      const p = Iso.track(L.trunk(t.a, t.b), 0, 12);
      const lw = 4 + 7 * Math.sqrt(t.by / big);
      const c = S.flow === t.id ? colr.acc : Iso.mix(colr.tcp, colr.stage, 0.45);
      g.globalAlpha = sel && S.flow !== t.id ? 0.35 : 1;
      const path = () => {
        g.beginPath();
        p.forEach((q, i) => (i ? g.lineTo(...q) : g.moveTo(...q)));
      };
      g.strokeStyle = c;
      g.lineWidth = lw;
      path();
      g.stroke();
      g.strokeStyle = Iso.mix(colr.tcp, colr.stage, 0.12);
      g.lineWidth = 1.2;
      path();
      g.stroke();
      g.globalAlpha = 1;
      pipes.push([t, p]);
    }
    // lines between blocks
    waysZ(sel);
    for (const l of ways) {
      const c = lineC(l, sel);
      const p = l.p;
      const lw = 1.5 + Math.min(2, Math.log10(1 + l.by / 3000) * 0.6);
      if (p.length < 2) continue;
      for (const [s, k] of [
        [colr.stage, lw + 3.2],
        [c, lw],
      ]) {
        g.strokeStyle = s;
        g.lineWidth = k;
        g.globalAlpha = s === c ? 1 : 0.7;
        g.setLineDash(s === c && l.st === 'gone' ? [7, 6] : []);
        g.beginPath();
        p.forEach((q, i) => (i ? g.lineTo(...q) : g.moveTo(...q)));
        g.stroke();
      }
      g.setLineDash([]);
      g.globalAlpha = 1;
      if (l.plain) continue;
      const e = p[p.length - 1];
      const q = Iso.along(p, Math.max(0, l.len - 7));
      const d = Math.hypot(e[0] - q[0], e[1] - q[1]) || 1;
      const ux = (e[0] - q[0]) / d;
      const uy = (e[1] - q[1]) / d;
      g.fillStyle = c;
      g.beginPath();
      g.moveTo(e[0] + ux * 4, e[1] + uy * 4);
      g.lineTo(e[0] - ux * 4 - uy * 4.5, e[1] - uy * 4 + ux * 4.5);
      g.lineTo(e[0] - ux * 4 + uy * 4.5, e[1] - uy * 4 - ux * 4.5);
      g.fill();
      g.beginPath();
      g.arc(...p[0], 2.6, 0, 7);
      g.fill();
    }
    // titles of the areas, over the lines
    g.textBaseline = 'middle';
    for (const a of V.Z.zones) {
      const b = L.box.get(a.id);
      let x = b.x + 14;
      const y = b.y + 19;
      const put = (t, f, c) => {
        g.font = f;
        g.textAlign = 'left';
        g.lineWidth = 4;
        g.strokeStyle = Iso.mix(a.id === 'out' ? colr.tcp : colr.icmp, colr.pan, 0.94);
        g.strokeText(t, x, y);
        g.fillStyle = c;
        g.fillText(t, x, y);
        x += g.measureText(t).width + 9;
      };
      put(zName(a), fontOf(650, 12.5), colr.ink);
      if (b.w > 250 && a.id !== 'gw') put(tr('gz.n', { n: a.n }), fontOf(450, 11), colr.mut);
      for (const o of a.open) {
        const t = '− ' + jobN(o.job, o.n);
        g.font = fontOf(600, 10.5);
        const tw = g.measureText(t).width + 16;
        if (x + tw > b.x + b.w - 8) break;
        g.beginPath();
        g.roundRect(x, y - 10, tw, 20, 5);
        g.fillStyle = colr.pan;
        g.fill();
        g.strokeStyle = colr.l2;
        g.lineWidth = 1;
        g.stroke();
        g.fillStyle = colr.ink2;
        g.fillText(t, x + 8, y + 0.5);
        chips.push([x, y - 10, tw, 20, o.key]);
        x += tw + 8;
      }
    }
    // blocks
    drawBlocks({ g, lit, on });
    // what runs on each line, next to the end that is not shared with the others
    g.globalAlpha = 1;
    const at2 = new Map();
    if (sel || M.diff || V.Z.lines) {
      for (const l of ways) {
        if (l.lab) {
          const k = l.r === l.a ? l.b : l.a;
          const t = at2.get(k) || { all: new Set(), r: 99 };
          const r = l.st ? Engine.FATE.indexOf(l.st) : 9 - ({ crit: 3, warn: 2, info: 1 }[l.sev] || 0);
          t.all.add(l.lab);
          if (r < t.r) Object.assign(t, { t: l.lab, c: lineC(l, sel), r });
          at2.set(k, t);
        }
      }
    }
    for (const [k, t] of at2) {
      const p = L.at.get(k);
      let x =
        t.all.size > 1
          ? t.t.replace(/ \+\d+$/, '') + ' +' + (t.all.size - 1 + +(/ \+(\d+)$/.exec(t.t) || [0, 0])[1])
          : t.t;
      g.font = fontOf(600, 10.5);
      while (x.length > 5 && g.measureText(x).width > p.w - 14) x = x.slice(0, -2) + '…';
      pill(g, x, p.x, p.y - 44, t.c);
    }
    for (const [t, p] of pipes) {
      const n = Iso.len(p);
      const m = Iso.along(p, n / 2);
      const t1 = size(t.by);
      g.globalAlpha = sel && S.flow !== t.id ? 0.45 : 1;
      if (!L.slim || p.length < 3) {
        pill(
          g,
          t1,
          p.length > 2 ? L.w - 38 : m[0],
          p.length > 2 ? Math.max(...[t.a, t.b].map((k) => L.box.get(k).y)) - 26 : m[1],
          S.flow === t.id ? colr.acc : Iso.mix(colr.tcp, colr.stage, 0.3),
        );
      }
    }
    g.restore();
    g.globalAlpha = 1;
    beat();
  }
  // small lights that run along the lines, from who started: only while the graph is on screen, and never for who asked for less motion
  let bt = 0;
  function beat() {
    const cv = $('grfx');
    if (cv.width !== $('grcv').width || cv.height !== $('grcv').height) {
      cv.width = $('grcv').width;
      cv.height = $('grcv').height;
    }
    if (!bt) bt = requestAnimationFrame(lights);
  }
  let lastB = 0;
  function lights(t) {
    bt = 0;
    const cv = $('grfx');
    const g = cv.getContext('2d');
    if (t - lastB < 33 && V && V.Z && tab === 'graph') {
      bt = requestAnimationFrame(lights);
      return;
    }
    lastB = t;
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.clearRect(0, 0, cv.width, cv.height);
    if (!V || !V.Z || tab !== 'graph' || calm() || !P.w) return;
    const d = cv.width / P.w;
    g.setTransform(d * P.v.z, 0, 0, d * P.v.z, d * P.v.x, d * P.v.y);
    for (const l of ways) {
      if (l.len < 30 || l.plain || l.st === 'gone') continue;
      const c = lineC(l, 1);
      const n = Math.max(1, Math.round(l.len / 260));
      for (let i = 0; i < n; i++) {
        const [x, y] = Iso.along(l.p, (t * 0.055 + (i * l.len) / n) % l.len);
        g.fillStyle = c;
        g.globalAlpha = 0.28;
        g.beginPath();
        g.arc(x, y, 6, 0, 7);
        g.fill();
        g.globalAlpha = 1;
        g.fillStyle = colr.ink;
        g.beginPath();
        g.arc(x, y, 2, 0, 7);
        g.fill();
      }
    }
    g.globalAlpha = 1;
    if (ways.length) bt = requestAnimationFrame(lights);
  }
  const nearL = (p, x, y, m) => {
    for (let i = 1; i < p.length; i++) {
      const [a, b] = p[i - 1];
      const dx = p[i][0] - a;
      const dy = p[i][1] - b;
      const l = dx * dx + dy * dy;
      const t = l ? Math.max(0, Math.min(1, ((x - a) * dx + (y - b) * dy) / l)) : 0;
      if ((a + dx * t - x) ** 2 + (b + dy * t - y) ** 2 < m * m) return true;
    }
    return false;
  };
  function hitZ(sx, sy) {
    if (!L || L.of !== V.Z) return null;
    const [x, y] = P.world(sx, sy);
    for (const c of chips) {
      if (x >= c[0] && x <= c[0] + c[2] && y >= c[1] - 4 && y <= c[1] + c[3] + 4) return { close: c[4] };
    }
    for (const u of V.Z.units.values()) {
      const p = L.at.get(u.key);
      if (Math.abs(x - p.x) < Math.min(p.w / 2 - 6, 44) && y > p.y - 42 && y < p.y + 56) return { unit: u.key };
    }
    for (let i = ways.length - 1; i >= 0; i--) if (nearL(ways[i].p, x, y, 6)) return { flow: ways[i].id };
    for (const [t, p] of pipes) if (nearL(p, x, y, 11)) return { flow: t.id };
    return null;
  }
  const lineOf = (k) => V.Z.links.get(k) || V.Z.trunks.get(k) || (V.Z.lines || []).find((l) => l.id === k);
  const chooseZ = (k) => {
    const u = V.Z.units.get(k);
    if (!u) return;
    if (one(u)) return choose(u.ids[0], '');
    S.sel = S.edge = S.flow = '';
    S.grp = k;
    panel();
    table();
    P.draw();
    modeB();
  };
  const flowZ = (k) => {
    const l = lineOf(k);
    if (!l) return;
    if (l.es && l.es.length === 1) return choose('', M.E[l.es[0]].id);
    S.sel = S.edge = S.grp = '';
    S.flow = k;
    panel();
    table();
    P.draw();
    modeB();
  };
  const openZ = (k, yes) => {
    if (yes) S.open.add(k);
    else S.open.delete(k);
    S.grp = yes ? '' : k;
    tipAt($('grt'), P, null);
    show(true);
    P.fit();
  };
  const tapZ = (t) => {
    if (!t) choose('', '');
    else if (t.close) openZ(t.close, false);
    else if (t.unit) {
      if (t.unit === S.grp && /^g:.*[^+]$/.test(t.unit)) openZ(t.unit, true);
      else chooseZ(t.unit);
    } else flowZ(t.flow);
  };
  const endZ = (k) => (isZ(k) ? zName(zOf(k)) : uName(V.Z.units.get(k)));
  const flowT = (l) => I18N.trh('gr.ev.talk', { n: l.n, b: l.by }).replace(/<\/?b>/g, '');
  function overZ(t, x, y) {
    let r = null;
    if (t && t.unit) {
      const u = V.Z.units.get(t.unit);
      const s = subZ(u)[0];
      r = one(u)
        ? [
            label(nodeOf(u)),
            [nodeOf(u).v !== label(nodeOf(u)) ? nodeOf(u).v : '', jobT(u)].filter(Boolean).join(' · '),
            ...(s !== jobT(u) ? [s] : []),
          ]
        : [uName(u), s, /^g:.*[^+]$/.test(u.key) ? tr(t.unit === S.grp ? 'gz.again' : 'gz.click') : u.mac || ''];
      r = r.filter(Boolean);
    } else if (t && t.flow) {
      const l = lineOf(t.flow);
      if (l && V.Z.lines) r = [endZ(l.a) + ' – ' + endZ(l.b), hopT(l)].filter(Boolean);
      else if (l) {
        r = [
          endZ(l.a) + (isZ(l.a) ? ' ↔ ' : ' → ') + endZ(l.b),
          M.diff ? tr('r.' + l.st) : flowT(l),
          ...(isZ(l.a)
            ? []
            : [
                [
                  ...l.es.reduce((s, i) => {
                    for (const t of svOf(M.E[i]).keys()) s.add(t);
                    return s;
                  }, new Set()),
                ]
                  .slice(0, 5)
                  .join(', '),
              ]),
          ...findsOf(l)
            .slice(0, 3)
            .map((d) => I18N.sig(d.sig).n),
        ];
      }
    } else if (t && t.close) r = [tr('gz.close')];
    tipAt($('grt'), P, r, x, y);
  }
  const findsOf = (l) => [...l.ds].map((d) => R.D[d]).sort((a, b) => SO[a.sev] - SO[b.sev]);
  const findBtn = (f) => nodeBtn(f.id, esc(tr('gr.n.find') + ' · ' + tr('sv.' + f.sev)));
  // the path: routers, who is next to the capture, and how far each network is
  function panelP(el, head) {
    const u = S.grp && V.Z.units.get(S.grp);
    const l = S.flow && lineOf(S.flow);
    const btn = (k, sub) => {
      const x = V.Z.units.get(k);
      return `<button class="nb2" data-g="${esc(k)}">${dot({ k: x.k })}<span><b>${esc(uName(x))}</b><small>${esc(sub)}</small></span></button>`;
    };
    const near = (k) =>
      V.Z.lines
        .filter((l) => l.a === k || l.b === k)
        .map((l) => btn(l.a === k ? l.b : l.a, hopT(l) || subZ(V.Z.units.get(l.a === k ? l.b : l.a))[0]))
        .join('');
    if (V.Z.none) {
      el.innerHTML = `<div class="ih"><h2>${esc(tr('gz.v.path'))}</h2><p class="mut">${esc(tr('tp.nomac'))}</p></div>`;
      return;
    }
    if (l) {
      el.innerHTML =
        head(tr('gz.v.path'), '', endZ(l.a) + ' – ' + endZ(l.b)) +
        (hopT(l) ? `<dl>${row('gz.dist', esc(hopT(l)))}</dl>` : '') +
        `<h3>${esc(tr('gr.near'))}</h3>${btn(l.a, subZ(V.Z.units.get(l.a))[0])}${btn(l.b, subZ(V.Z.units.get(l.b))[0])}`;
      return;
    }
    if (u) {
      const N = u.ids
        .map((id) => M.N.get(id))
        .sort(
          (a, b) =>
            ((u.hops && u.hops.get(a.id)) ?? 99) - ((u.hops && u.hops.get(b.id)) ?? 99) || b.tx + b.rx - a.tx - a.rx,
        );
      const nb = u.mac && R.neigh.get(u.mac);
      el.innerHTML =
        head(u.net ? tr('gz.dest') : subZ(u)[0], '', uName(u), u.mac || '') +
        (/^g:.*[^+]$/.test(u.key)
          ? `<div class="acts"><button class="pri" data-op="${esc(u.key)}">${esc(tr('gz.open'))}</button></div>`
          : '') +
        `<dl>${u.mac ? row('gz.maker', esc(makers(u.mac) || '')) + (nb && nb.port ? row('gz.port', esc(nb.port)) : '') + row('gz.behind', nf(u.behind)) : ''}${u.net ? row('gz.dist', esc(hopT(u) || tr('gz.dist0'))) : ''}</dl>${u.net || u.ids.length > 1 ? '' : ''}${near(u.key) ? `<h3>${esc(tr('gr.near'))}</h3>${near(u.key)}` : ''}${
          N.length && !u.mac
            ? `<h3>${esc(tr('gz.in'))}</h3>${N.slice(0, 80)
                .map((n) =>
                  nodeBtn(
                    n.id,
                    esc(
                      [
                        nameOf(n.v) ? n.v : '',
                        u.hops
                          ? u.hops.get(n.id) === null
                            ? tr('gz.dist0')
                            : tr('u.hop', { n: u.hops.get(n.id) })
                          : '',
                      ]
                        .filter(Boolean)
                        .join(' · ') || tr('gr.n.' + n.k),
                    ),
                  ),
                )
                .join('')}`
            : ''
        }${u.mac && N[0] ? `<h3>${esc(tr('gr.addr'))}</h3>${nodeBtn(N[0].id, esc(tr('gr.n.' + N[0].k)))}` : ''}<p class="hint">${esc(tr('gz.how'))}</p>`;
      return;
    }
    el.innerHTML = `<div class="ih"><h2>${esc(tr('gz.v.path'))}</h2><p class="mut">${esc(tr('gz.path0'))}</p></div><h3>${esc(tr('gz.z.gw'))}</h3>${[
      ...V.Z.units.values(),
    ]
      .filter((x) => x.z === 'gw')
      .map((x) => btn(x.key, x.mac ? tr('gz.behindn', { n: x.behind }) : subZ(x)[0]))
      .join('')}<h3>${esc(tr('gz.z.far'))}</h3>${[...V.Z.units.values()]
      .filter((x) => x.z === 'far')
      .map((x) => btn(x.key, [hopT(x), tr('gz.n', { n: x.ids.length })].filter(Boolean).join(' · ')))
      .join(
        '',
      )}<p class="hint">${esc(tr('gz.how'))}${V.Z.blind ? ' ' + esc(tr('gz.blind', { n: V.Z.blind })) : ''}</p>`;
  }
  // the changes: what each integration was before and what it is after
  function panelD(el, head) {
    if (!M.diff) {
      el.innerHTML = `<div class="ih"><h2>${esc(tr('t.cmp'))}</h2><p class="mut">${esc(tr('gz.nocmp'))}</p></div><div class="acts"><button class="pri" data-cmp>${esc(tr('gz.gocmp'))}</button></div>`;
      return;
    }
    const st = setZ();
    const n = S.sel && M.N.get(S.sel);
    const u = S.grp && V.Z.units.get(S.grp);
    const l = S.flow && lineOf(S.flow);
    const ed = S.edge && M.E.find((e) => e.id === S.edge);
    const E = st ? st.es.map((i) => M.E[i]) : M.E.filter((e) => e.st !== 'same');
    const mid = (a) => (a.length ? [...a].sort((x, y) => x - y)[a.length >> 1] : null);
    const slow = (x, w) =>
      [
        ['rtt', mid(x.rtt), 'l0.net'],
        ['think', mid(x.think), 'l0.srv'],
        ['loss', x.seg ? x.re / x.seg : null, 'l0.loss'],
      ]
        .filter((q) => w.includes(q[0]) && q[1] !== null)
        .map((q) => ', ' + tr(q[2], { x: q[0] === 'loss' ? I18N.fix(q[1] * 100, 1) : q[1] }))
        .join('');
    const side = (x, w) =>
      !x
        ? tr('l0.none')
        : x.fail + x.soft
          ? tr('l0.bad', {
              b: x.fail + x.soft,
              n: x.ok + x.fail + x.soft,
              w: ((w) => (w ? tr(w.w[0], w.w[1]) : ''))(Object.values(x.why).sort((a, b) => b.n - a.n)[0]),
            })
          : tr('l0.ok', { ok: x.ok || x.n }) + slow(x, w);
    const rowsD = E.flatMap((e) => e.rows.map((x) => [e, x])).sort(
      (a, b) => Engine.FATE.indexOf(a[1].st) - Engine.FATE.indexOf(b[1].st) || (a[0].id < b[0].id ? -1 : 1),
    );
    const live = rowsD.some(([, x]) => x.b);
    const t = n
      ? label(n)
      : u
        ? uName(u)
        : l
          ? endZ(l.a) + ' → ' + endZ(l.b)
          : ed
            ? label(M.N.get(ed.a)) + ' → ' + label(M.N.get(ed.b))
            : '';
    el.innerHTML =
      (t
        ? `<div class="ih"><div class="chips"><span>${esc(tr(n ? 'gr.n.' + n.k : u ? 'gz.block' : 'gr.kind'))}</span>${n && n.st !== 'same' ? `<span class="fate" style="--c:var(--${FC[n.st]})">${esc(fate(n))}</span>` : ''}</div><h2>${esc(t)}</h2>${n && nameOf(n.v) ? `<p class="mono mut">${esc(n.v)}</p>` : ''}</div>`
        : `<div class="ih"><h2>${esc(tr('t.cmp'))}</h2><p class="mut">${esc(tr('gz.diff0'))}</p></div>`) +
      `<div class="acts">${t && live ? `<button class="pri" data-seeb>${esc(tr('gz.seeb'))}</button>` : ''}${u && /^g:.*[^+]$/.test(u.key) ? `<button data-op="${esc(u.key)}">${esc(tr('gz.open'))}</button>` : ''}<button data-cmp>${esc(tr('gz.gocmp'))}</button></div>` +
      (u && u.ids.length > 1
        ? `<h3>${esc(tr('gz.in'))}</h3>${u.ids
            .slice(0, 60)
            .map((id) => nodeBtn(id, esc(fate(M.N.get(id)))))
            .join('')}`
        : '') +
      `<h3>${esc(tr('gz.integ'))}</h3>` +
      (rowsD
        .slice(0, 80)
        .map(
          ([e, x]) =>
            `<button class="nb2 chg" data-ed="${esc(e.id)}" style="--c:var(--${FC[x.st]})"><span><small class="fate">${esc(tr('r.' + x.st))}</small><b>${esc(label(M.N.get(e.a)) + ' → ' + label(M.N.get(e.b)))}</b><small>${esc(svT(x.g.port, x.g.proto))}</small><small>${esc(tr('m.a') + ': ' + side(x.a, x.w))}</small><small>${esc(tr('m.b') + ': ' + side(x.b, x.w))}</small></span></button>`,
        )
        .join('') || `<p class="mut">${esc(tr('gz.nochg'))}</p>`);
  }
  function seeB() {
    const st = setZ();
    const K = new Set(st.es.flatMap((i) => M.E[i].rows.filter((x) => x.b).flatMap((x) => [...x.b.ids])));
    const t = S.sel
      ? label(M.N.get(S.sel))
      : S.grp
        ? uName(V.Z.units.get(S.grp))
        : $('gri').querySelector('h2').textContent;
    openB();
    if (K.size) setFocus(() => t, K, Engine.least([...K].map((i) => R.C[i].t0)));
  }
  function setView2(v) {
    if (S.view === v) return;
    S.view = v;
    S.sel = S.edge = S.grp = S.flow = '';
    S.around = false;
    S.roots.clear();
    S.open.clear();
    S.q = S.sev = '';
    $('grq').value = '';
    S.kinds = new Set(KIND);
    base = null;
    rowsN = 60;
    model();
    show();
    P.fit();
  }
  const panes = () => {
    for (const b of $('grvw').children) b.setAttribute('aria-pressed', b.dataset.w === S.view);
    const t = S.view === 'talk';
    $('grm').hidden = $('grl').hidden = $('grv').hidden = !t;
    $('grj').hidden = $('grc').hidden = S.view === 'diff';
    $('gtb').hidden = S.view === 'diff';
  };
  $('grvw').onclick = (e) => {
    const b = e.target.closest('button');
    if (b) setView2(b.dataset.w);
  };
  // the drawing as an image, whole, in the colors of the page
  $('grp').onclick = (e) => {
    const z = !!V.Z;
    const w = z ? L.w : P.w;
    const h = z ? L.h - 38 : P.h;
    const k = 2;
    const cv = document.createElement('canvas');
    const top0 = 34;
    cv.width = w * k;
    cv.height = (h + top0 + 26) * k;
    const g = cv.getContext('2d');
    g.scale(k, k);
    g.fillStyle = colr.stage;
    g.fillRect(0, 0, w, h + top0 + 26);
    g.textBaseline = 'middle';
    g.textAlign = 'left';
    g.fillStyle = colr.ink;
    g.font = fontOf(650, 13);
    g.fillText(
      clip(tr('gr.t') + ' · ' + tr('gz.v.' + S.view) + ' · ' + (M.diff ? cA.name + ' → ' + cB.name : name), 110),
      18,
      20,
    );
    g.save();
    g.translate(0, top0 - (z && !L.slim ? 20 : 0));
    draw(g, w, h, z ? { x: 0, y: 0, z: 1 } : P.v);
    g.restore();
    g.globalAlpha = 1;
    g.textAlign = 'left';
    g.textBaseline = 'middle';
    g.fillStyle = colr.mut;
    g.font = fontOf(500, 11);
    g.fillText('PacketTriage', 18, h + top0 + 12);
    const b = e.target;
    const f = fileBase() + '-graph.png';
    cv.toBlob((x) => {
      if (x) save(f, x, b, 'gr.png');
    });
  };
  function panelZ(el, head) {
    const list = (t, h) => (h ? `<h3>${esc(tr(t))}</h3>${h}` : '');
    if (S.grp) {
      const u = V.Z.units.get(S.grp);
      const N = u.ids
        .map((id) => M.N.get(id))
        .sort((a, b) => (SO[a.sev] ?? 3) - (SO[b.sev] ?? 3) || b.tx + b.rx - a.tx - a.rx);
      const sum = (k) => N.reduce((s, n) => s + n[k], 0);
      el.innerHTML =
        head(tr('gz.block'), u.sev, uName(u), zName(zOf(u.z))) +
        `<div class="acts">${S.grp.endsWith('+') ? '' : `<button class="pri" data-op="${esc(S.grp)}">${esc(tr('gz.open'))}</button>`}</div><dl>${row('gz.withf', nf(u.hit))}${row('gr.sent', size(sum('tx')))}${row('gr.recv', size(sum('rx')))}</dl>${list(
          'gz.in',
          N.slice(0, 60)
            .map((n) =>
              nodeBtn(
                n.id,
                esc([nameOf(n.v) ? n.v : '', n.sev ? tr('sv.' + n.sev) : tr('gr.nosev')].filter(Boolean).join(' · ')),
              ),
            )
            .join(''),
        )}${list('gm.finds', u.finds.slice(0, 12).map(findBtn).join(''))}`;
      return;
    }
    const l = V.Z.links.get(S.flow) || V.Z.trunks.get(S.flow);
    const F = findsOf(l);
    const E = l.es
      .map((i) => M.E[i])
      .sort((a, b) => (SO[a.sev] ?? 3) - (SO[b.sev] ?? 3) || b.by[0] + b.by[1] - a.by[0] - a.by[1]);
    const end = (k) =>
      isZ(k)
        ? `<p>${esc(zName(zOf(k)))}</p>`
        : one(V.Z.units.get(k))
          ? nodeBtn(V.Z.units.get(k).ids[0], esc(jobT(V.Z.units.get(k))))
          : `<button class="nb2" data-g="${esc(k)}">${dot({ k: V.Z.units.get(k).k })}<span><b>${esc(uName(V.Z.units.get(k)))}</b><small>${esc(tr('gz.block'))}</small></span></button>`;
    const z2 = isZ(l.a);
    el.innerHTML =
      head(tr('gr.kind'), l.sev, tr(z2 ? 'gz.way' : 'gr.e.talk')) +
      `<h3>${esc(tr(z2 ? 'gz.a' : 'gr.src'))}</h3>${end(l.a)}<h3>${esc(tr(z2 ? 'gz.b' : 'gr.dst'))}</h3>${end(l.b)}<dl>${
        z2
          ? ''
          : row(
              'gz.svc',
              esc(
                [
                  ...l.es.reduce((s, i) => {
                    for (const t of svOf(M.E[i]).keys()) s.add(t);
                    return s;
                  }, new Set()),
                ]
                  .slice(0, 14)
                  .join(', '),
              ),
            )
      }${row('gr.sess', nf(l.n))}${row('gm.k3', size(l.by))}</dl>${list(
        'gm.finds',
        F.slice(0, 12)
          .map((d) => {
            const f = [...M.N.values()].find((n) => n.k === 'find' && n.d === d.id);
            return f ? findBtn(f) : '';
          })
          .join(''),
      )}${list(
        'gz.pairs',
        E.slice(0, 30)
          .map(
            (e) =>
              `<button class="nb2" data-ed="${esc(e.id)}"><span><b>${esc(label(M.N.get(e.a)) + ' → ' + label(M.N.get(e.b)))}</b><small>${esc(flowT({ n: e.n, by: e.by[0] + e.by[1] }))}</small></span></button>`,
          )
          .join(''),
      )}`;
  }
  function legendZ() {
    if (S.view === 'path') {
      $('grg').innerHTML = `<span>${esc(tr('gz.how'))}</span>`;
      return;
    }
    if (S.view === 'diff') {
      $('grg').innerHTML = !M.diff
        ? ''
        : [
            ['fail', 'r.broke'],
            ['warn', 'r.worse'],
            ['out', 'r.gone'],
            ['ok', 'r.new'],
            ['udp', 'gz.moved'],
          ]
            .filter(([, k]) =>
              k === 'gz.moved'
                ? [...M.N.values()].some((n) => n.st === 'moved')
                : k === 'r.broke'
                  ? cmp.n.broke + cmp.n.newfail
                  : cmp.n[k.slice(2)],
            )
            .map(
              ([c, k]) =>
                `<span><i class="gln${c === 'out' ? ' da' : ''}" style="--k:var(--${c})"></i>${esc(tr(k))}</span>`,
            )
            .join('') + `<span>${esc(tr('gz.l.dot'))}</span>`;
      return;
    }
    const c = tally3([...M.N.values()].map((n) => n.k));
    $('grg').innerHTML =
      ['host', 'ext']
        .filter((k) => c[k])
        .map(
          (k) =>
            `<button data-k="${k}" aria-pressed="${S.kinds.has(k)}">${dot({ k })}${esc(tr('gr.n.' + k))} <b>${nf(c[k])}</b></button>`,
        )
        .join('') +
      `<span><i class="gln c3"></i>${esc(tr('gz.l.crit'))}</span><span><i class="gln c2"></i>${esc(tr('gz.l.warn'))}</span><span><i class="pipe"></i>${esc(tr('gz.l.pipe'))}</span><span>${esc(tr('gz.l.dot'))}</span>`;
  }
  /* ---------- panel beside it ---------- */
  const row = (k, v) => (v || v === 0 ? `<dt>${esc(tr(k))}</dt><dd>${v}</dd>` : '');
  const packs = (e) =>
    e.fr
      .slice(0, 8)
      .map(([f, c]) => `<button class="lk mono" data-pf="${f}" data-pc="${c}">#${f}</button>`)
      .join(' ') +
    (e.n > 8 && e.k !== 'talk'
      ? ' <small>' + esc(tr('gr.pkm', { n: nf(e.n - Math.min(8, e.fr.length)) })) + '</small>'
      : '');
  const placeRow = (ip) => {
    const sc = Engine.scope(ip);
    return sc !== 'public' && sc !== 'private'
      ? row('gm.where', esc(tr('gm.s.' + sc)))
      : GEO.length && geoOf(ip)
        ? row('geo.col', geoText(ip))
        : '';
  };
  const nodeBtn = (id, sub) => {
    const n = M.N.get(id);
    return `<button class="nb2" data-n="${esc(id)}">${dot(n)}<span><b>${esc(clip(label(n), 70))}</b><small>${sub}</small></span></button>`;
  };
  function panel() {
    const el = $('gri');
    const n = S.sel && M.N.get(S.sel);
    const e = S.edge && M.E.find((e) => e.id === S.edge);
    const nearN = el.dataset.n === S.sel ? +el.dataset.k || 20 : 20;
    el.dataset.n = S.sel;
    el.dataset.k = nearN;
    const head = (chip, sv, t, sub) =>
      `<div class="ih"><div class="chips"><span>${esc(chip)}</span>${sv ? `<span class="cnt ${sv}">${esc(tr('sv.' + sv))}</span>` : ''}</div><h2>${esc(t)}</h2>${sub ? `<p class="mono mut">${esc(sub)}</p>` : ''}</div>`;
    if (S.view === 'diff') return panelD(el, head);
    if (S.view === 'path' && !S.sel && !S.edge) return panelP(el, head);
    if (e) {
      const a = M.N.get(e.a);
      const b = M.N.get(e.b);
      el.innerHTML =
        head(tr('gr.kind'), e.sev, tr('gr.e.' + e.k)) +
        `<div class="acts">${e.fr.length ? `<button class="pri" data-see>${esc(tr('x.see'))}</button>` : e.d !== undefined ? `<button class="pri" data-dx="${e.d}">${esc(tr('gr.dx'))}</button>` : ''}</div><h3>${esc(tr('gr.src'))}</h3>${nodeBtn(e.a, esc(tr('gr.n.' + a.k)))}<h3>${esc(tr('gr.dst'))}</h3>${nodeBtn(e.b, esc(tr('gr.n.' + b.k)))}<dl>${row('gr.stat', stat(e))}${row('gr.why', esc(why(e)))}${e.k === 'talk' ? row('gr.syn', esc(e.syn === e.n ? tr('gr.syn1', { x: a.v }) : tr('gr.syn0'))) + row('gr.sess', esc(tr('gr.sessv', { n: nf(e.n), f: nf(e.fail) }))) + row('gz.svc', esc(top(svOf(e), 12).join(', '))) + row('gr.sent', size(e.by[0])) + row('gr.recv', size(e.by[1])) : e.k === 'find' ? '' : row('gr.reqs', nf(e.n))}${e.via && e.k !== 'at' ? row('gr.via', esc([...e.via].map((v) => tr((e.k === 'ioc' ? 'io.w.' : 'gr.v.') + v)).join(', '))) : ''}${row('gr.first', esc(whenOf(e.t0)))}${row('gr.last', esc(whenOf(e.t1)))}${e.fr.length ? row('gr.pks', packs(e)) : ''}</dl>${e.k === 'ioc' ? `<p class="hint">${esc(tr('gr.iocn'))}</p>` : ''}`;
      return;
    }
    if (S.view === 'path' && (S.grp || S.flow)) return panelP(el, head);
    if (V.Z && (S.grp || S.flow)) return panelZ(el, head);
    if (!n) {
      const T = [...M.N.values()]
        .filter((n) => n.sev === 'crit' || n.k === 'ioc' || n.sev === 'warn')
        .sort(
          (a, b) =>
            SO[a.sev] - SO[b.sev] ||
            (a.k === 'find' ? 0 : 1) - (b.k === 'find' ? 0 : 1) ||
            (M.adj.get(b.id) || []).length - (M.adj.get(a.id) || []).length,
        )
        .slice(0, 8);
      el.innerHTML = `<div class="ih"><h2>${esc(tr('gr.insp'))}</h2><p class="mut">${esc(tr('gr.pick'))}</p></div>${T.length ? `<h3>${esc(tr('gr.top'))}</h3>${T.map((n) => nodeBtn(n.id, esc(tr('gr.n.' + n.k) + (n.sev ? ' · ' + tr('sv.' + n.sev) : '')))).join('')}` : ''}`;
      return;
    }
    const ip = n.k === 'host' || n.k === 'ext';
    const w = ip && M.who.get(n.v);
    const d = n.k === 'find' ? R.D[n.d] : null;
    const x = d && Engine.txt(d);
    const A = (M.adj.get(n.id) || [])
      .map((i) => M.E[i])
      .sort(
        (a, b) =>
          SO[a.sev || 'info'] - SO[b.sev || 'info'] ||
          (b.by ? b.by[0] + b.by[1] : 0) - (a.by ? a.by[0] + a.by[1] : 0) ||
          (a.id < b.id ? -1 : 1),
      );
    const st = starred(n);
    const see = (ip && n.n) || n.k === 'name' || n.k === 'cert' || (d && d.convs.size) || n.k === 'ioc';
    el.innerHTML =
      head(tr('gr.n.' + n.k), n.sev, label(n), ip && nameOf(n.v) ? n.v : n.k === 'find' ? '' : '') +
      `<div class="acts">${see ? `<button class="pri" data-see>${esc(tr('x.see'))}</button>` : ''}${w ? `<button data-host="${esc(n.v)}">${esc(tr('gr.asset'))}</button>` : ''}${d ? `<button data-dx="${n.d}">${esc(tr('gr.dx'))}</button>` : ''}${n.k === 'ext' ? `<button data-map="${esc(n.v)}">${esc(tr('gr.map'))}</button>` : ''}<button data-exp title="${esc(tr('gr.expd'))}">${esc(tr('gr.exp'))}</button><button data-star aria-pressed="${st}">${st ? '★ ' : '☆ '}${esc(tr(st ? 'gr.unstar' : 'gr.star'))}</button></div>
<dl>${ip ? row('gr.role', w ? esc(w.role.map((r) => tr('ro.' + r)).join(', ')) : '') + placeRow(n.v) + row('gr.sess', n.n ? esc(tr('gr.sessv', { n: nf(n.n), f: nf(n.f) })) : '') + (n.n ? row('gr.sent', size(n.tx)) + row('gr.recv', size(n.rx)) : '') : n.k === 'name' ? row('gr.via', esc([...n.by].map((v) => tr('gr.v.' + v)).join(', '))) + row('gr.reqs', nf(n.n)) + row('gr.nx', n.nx ? nf(n.nx) : '') : n.k === 'cert' ? row('gr.fp', n.v ? `<span class="mono brk">${esc(n.v)}</span>` : esc(tr('gr.nofp'))) + row('gr.names', n.nm.length ? esc(I18N.list(n.nm, 8)) : '') + row('gr.valid', esc(tr('gr.validv', { a: I18N.date(n.from), b: I18N.date(n.to) })) + (n.self ? '<br>' + esc(tr('gr.self')) : '')) + row('gr.reqs', nf(n.n)) : d ? row('gr.evid', esc(x.w)) + row('gr.conf', esc(tr(d.conf || ''))) + row('rp.n', nf(d.n)) : row('gr.via', esc(n.where.map((w) => tr('io.w.' + w)).join(', '))) + row('gr.names', esc(n.nm || ''))}${n.sev && n.k !== 'find' && n.k !== 'ioc' ? row('gr.sevo', esc(tr('sv.' + n.sev))) : ''}${row('gr.first', esc(whenOf(n.t0)))}${row('gr.last', esc(whenOf(n.t1)))}${row('gr.nl', nf(A.length))}</dl>${n.only ? `<p class="hint">${esc(tr('gr.only.' + n.only))}</p>` : ''}${n.k === 'ioc' ? `<p class="hint">${esc(tr('gr.iocn'))}</p>` : ''}
${
  A.length
    ? `<h3>${esc(tr('gr.near'))}</h3>${A.slice(0, nearN)
        .map((e) =>
          nodeBtn(
            other(e, n.id),
            (e.a === n.id ? '→ ' : '← ') +
              esc(tr('gr.e.' + e.k)) +
              (e.k === 'talk' ? ' · ' + esc(top(e.pr, 2).join(', ')) : '') +
              (e.inf ? ' · ' + esc(tr('gr.inf').toLowerCase()) : ''),
          ),
        )
        .join('')}${A.length > nearN ? `<button data-nm>${esc(tr('x.more'))}</button>` : ''}`
    : ''
}`;
  }
  const convsOf = (n) => {
    if (n.k === 'host' || n.k === 'ext') return (c) => c.a === n.v || c.b === n.v;
    if (n.k === 'name') {
      return (c) => {
        const w = (s) => (s || '').toLowerCase().replace(/\.$/, '') === n.v;
        return w(c.nm) || w(c.sni) || (!!c.tx && c.tx.some((q) => w(q.q)));
      };
    }
    if (n.k === 'cert') return (c) => !!c.cert && 'c:' + Engine.certKey({ cert: c.cert, src: c.b }) === n.id;
    return null;
  };
  function see() {
    const n = S.sel && M.N.get(S.sel);
    const e = S.edge && M.E.find((e) => e.id === S.edge);
    if (e) {
      const a = M.N.get(e.a);
      const b = M.N.get(e.b);
      const t = label(a) + ' → ' + label(b);
      if (e.k === 'talk') focusOn((c) => c.a === a.v && c.b === b.v, t);
      else {
        const s = new Set(e.fr.map((f) => f[1]).filter((c) => c >= 0));
        if (s.size) setFocus(() => t, s, e.t0);
        else if (b.k === 'ioc') {
          S.edge = '';
          S.sel = b.id;
          see();
        }
      }
      return;
    }
    if (!n) return;
    if (n.k === 'find') seeCase(R.D[n.d]);
    else if (n.k === 'ioc') {
      const h = ioH.find((h) => h.v === n.v);
      if (h) setFocus(() => h.v, h.convs, h.t);
    } else {
      const f = convsOf(n);
      const t = label(n);
      if (!R.C.some(f) && n.k === 'name') {
        const s = new Set((M.adj.get(n.id) || []).flatMap((i) => M.E[i].fr.map((x) => x[1])));
        setFocus(() => t, s, n.t0);
      } else focusOn(f, t);
    }
  }
  $('gri').onclick = (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    const d = b.dataset;
    if (d.n) choose(d.n, '', true);
    else if (d.ed) choose('', d.ed);
    else if (d.g) chooseZ(d.g);
    else if (d.fl) flowZ(d.fl);
    else if (d.op) openZ(d.op, true);
    else if (d.cl) openZ(d.cl, false);
    else if (d.cmp !== undefined) go('compare');
    else if (d.seeb !== undefined) seeB();
    else if (d.see !== undefined) see();
    else if (d.host) hostCard(d.host);
    else if (d.dx) {
      go('diagnosis');
      openCase(d.dx);
    } else if (d.map) Atlas.open(d.map);
    else if (d.exp !== undefined) expand();
    else if (d.star !== undefined) star();
    else if (d.pf) {
      const i = packAt(+d.pf, +d.pc);
      if (i >= 0) packetCard(i);
    } else if (d.nm !== undefined) {
      $('gri').dataset.k = (+$('gri').dataset.k || 20) + 100;
      panel();
    }
  };
  function star() {
    const n = M.N.get(S.sel);
    if (!n || !K) return;
    const on = !starred(n);
    const t = n.k === 'find' ? label(n) : tr('gr.n.' + n.k) + ': ' + label(n) + (under(n) ? ' (' + under(n) + ')' : '');
    setMark(keyOf(n), { star: on ? 1 : 0 }, n.t0, t);
    log(on ? 'lg.star' : 'lg.unstar', { x: t });
    cards();
    panel();
    P.draw();
  }
  function expand() {
    const id = S.sel;
    S.roots.add(id);
    S.more.add(id);
    for (const i of M.adj.get(id) || []) S.more.add(other(M.E[i], id));
    if (S.max < TOP && S.more.size > S.max * 0.6) S.max = Math.min(TOP, S.max + CAP);
    show(true);
    P.fit();
  }
  function choose(id, edge, go2) {
    S.sel = id;
    S.edge = edge;
    S.grp = S.flow = '';
    if (V.Z) {
      if (S.around && id && go2 && id[0] === 'h' && !V.on.has(id)) {
        S.roots = new Set([id]);
        show(true);
      }
      panel();
      table();
      P.draw();
      return modeB();
    }
    if (S.around && id && go2 && !V.on.has(id)) S.roots = new Set([id]);
    if (id && !V.on.has(id)) {
      S.more.add(id);
      show(true);
      if (!V.on.has(id) && !S.around) {
        S.q = S.sev = '';
        $('grq').value = '';
        S.kinds = new Set(KIND);
        show(true);
      }
    } else {
      panel();
      table();
      P.draw();
    }
    if (id && go2 && V.on.has(id) && P.w) {
      const [x, y] = xy.get(id);
      const sx = x * P.v.z + P.v.x;
      const sy = y * P.v.z + P.v.y;
      if (sx < 30 || sy < 30 || sx > P.w - 30 || sy > P.h - 50) P.center(x, y);
    }
    modeB();
  }

  /* ---------- cards, legend, table ---------- */
  const card = (k, v, sub, c = '') =>
    `<div class="pan ${c}"><span>${esc(tr(k))}</span><b>${esc(v)}</b><small>${sub}</small></div>`;
  function cards() {
    if (M.diff) {
      const n = cmp.n;
      const k = (t, v, s, c = '') => card(t, nf(v), esc(tr(s)), c);
      $('grk').innerHTML =
        k('r.broke', n.broke + n.newfail, 'gz.c1', n.broke + n.newfail ? 'fail' : '') +
        k('r.worse', n.worse, 'gz.c2') +
        k('r.gone', n.gone, 'gz.c3') +
        k('r.new', n.new, 'gz.c4');
      return;
    }
    if (S.view === 'path' && !V.Z.none) {
      const U = [...V.Z.units.values()];
      const f = U.filter((u) => u.z === 'far');
      const h = f.map((u) => u.hi).filter((x) => x != null);
      const k = (t, v, s) => card(t, v, esc(tr(s)));
      $('grk').innerHTML =
        k('gz.z.gw', nf(U.filter((u) => u.z === 'gw').length), 'gz.p1') +
        k('gz.p2', nf(f.reduce((s, u) => s + (u.nets || 1), 0)), 'gz.p2s') +
        k('gz.p3', h.length ? tr('u.hop', { n: Math.max(...h) }) : '–', 'gz.p3s') +
        k('gz.p4', nf(V.Z.blind), 'gz.p4s');
      return;
    }
    const N = V.scope;
    const E = V.scopeE.map((i) => M.E[i]);
    const c = tally3([...N].map((id) => M.N.get(id).k));
    const hi = [...N].filter((id) => M.N.get(id).sev === 'crit').length;
    const st = [...N].filter((id) => starred(M.N.get(id))).length;
    $('grk').innerHTML =
      card('gr.k1', nf(N.size), esc(tr('gr.k1d', { h: (c.host || 0) + (c.ext || 0), d: c.name || 0 }))) +
      card(
        'gr.k2',
        nf(E.length),
        esc(tr('gr.k2d', { s: nf(E.filter((e) => !e.inf).length), i: nf(E.filter((e) => e.inf).length) })),
      ) +
      card('gr.k3', nf(hi), esc(tr('gr.k3d')), hi ? 'fail' : '') +
      card('gr.k4', nf(st), esc(tr('gr.k4d')));
  }
  function legend() {
    if (V.Z) return legendZ();
    const c = tally3([...M.N.values()].map((n) => n.k));
    $('grg').innerHTML =
      KIND.filter((k) => c[k])
        .map(
          (k) =>
            `<button data-k="${k}" aria-pressed="${S.kinds.has(k)}">${dot({ k })}${esc(tr('gr.n.' + k))} <b>${nf(c[k])}</b></button>`,
        )
        .join('') +
      `<span><i class="gln"></i>${esc(tr('gr.lseen'))}</span><span><i class="gln da"></i>${esc(tr('gr.linf'))}</span><span><i class="ring"></i>${esc(tr('gr.lring'))}</span>`;
  }
  let lastE = [];
  const ECOL = () => [
    ['gr.src', (e) => label(M.N.get(e.a))],
    ['gr.kind', (e) => tr('gr.e.' + e.k)],
    ['gr.dst', (e) => label(M.N.get(e.b))],
    [R.cap.t0 > 1e8 ? 'gr.when' : 'gr.first', (e) => e.t0],
    ['gr.evid', (e) => evid(e)],
    ['gr.stat', (e) => (e.inf ? 1 : 0)],
  ];
  REDO.grx = () => table();
  function table() {
    if (M.diff) return;
    const L = V.scopeE.map((i) => M.E[i]);
    const zs = V.Z && (S.grp || S.flow) ? new Set(setZ().es) : null;
    lastE = L.filter((e, i) => (zs ? zs.has(V.scopeE[i]) : S.sel ? e.a === S.sel || e.b === S.sel : true)).sort(
      (a, b) =>
        SO[a.sev || 'info'] + (a.sev ? 0 : 1) - SO[b.sev || 'info'] - (b.sev ? 0 : 1) ||
        a.t0 - b.t0 ||
        (a.id < b.id ? -1 : 1),
    );
    if (S.edge && !S.sel) {
      const P = order('grx', ECOL(), lastE);
      const j = lastE.findIndex((e) => e.id === S.edge);
      const i = P ? P.indexOf(j) : j;
      if (i >= rowsN) rowsN = i + 20;
    }
    const cellN = (id) => {
      const n = M.N.get(id);
      return `${dot(n)}<span>${esc(clip(label(n), 60))}${under(n) && n.k !== 'find' ? `<small class="mono">${esc(under(n))}</small>` : ''}</span>`;
    };
    $('grx').innerHTML =
      tabl(
        'grx',
        ECOL(),
        lastE,
        (e) =>
          `<tr data-e="${esc(e.id)}" class="${e.sev === 'crit' ? 'fail ' : ''}${e.id === S.edge ? 'on2' : ''}"><td class="wrap"><div class="nc">${cellN(e.a)}</div><td><button class="lk">${esc(tr('gr.e.' + e.k))}</button><td class="wrap"><div class="nc">${cellN(e.b)}</div><td class="mono">${esc((utc(e.t0) || sec(e.t0)).slice(0, 23))}<td class="wrap">${esc(evid(e))}<td>${stat(e)}</tr>`,
        'gr.none',
        rowsN,
      ) + more(lastE.length, rowsN);
  }
  $('grx').onclick = (e) => {
    if (e.target.closest('[data-more]')) {
      rowsN += 200;
      return table();
    }
    const r = e.target.closest('[data-e]');
    if (!r) return;
    const y = $('grx').scrollTop;
    choose('', r.dataset.e);
    $('grx').scrollTop = y;
    const b = [...$('grx').querySelectorAll('[data-e]')].find((t) => t.dataset.e === r.dataset.e);
    if (b) b.querySelector('button').focus({ preventScroll: true });
    if (innerWidth <= 1100) $('gri').scrollIntoView({ behavior: calm() ? 'auto' : 'smooth', block: 'nearest' });
  };
  const modeB = () => {
    for (const b of $('grm').children) {
      b.setAttribute('aria-pressed', (b.dataset.v === 'sel') === S.around);
      if (b.dataset.v === 'sel') {
        b.disabled = (!S.sel && !S.around) || !!(V && V.Z && !S.around && S.sel && !hostsZ(S.sel).length);
      }
    }
  };
  function show(keepView) {
    colr = Object.fromEntries(
      'line stage pan ink ink2 acc mut dim l2 tcp udp icmp out ok warn fail'.split(' ').map((k) => [k, col(k)]),
    );
    const old = V && V.key;
    pick();
    $('grv').innerHTML = [
      ['', 'gr.anysev'],
      ['crit', 'sv.crit'],
      ['warn', 'sv.warn'],
      ['info', 'sv.info'],
      ['none', 'gr.nosev'],
    ]
      .map((x) => `<option value="${x[0]}">${esc(tr(x[1]))}</option>`)
      .join('');
    $('grv').value = S.sev;
    $('grl').innerHTML = ['zone', 'link', 'kind']
      .map((k) => `<option value="${k}">${esc(tr('gr.l.' + k))}</option>`)
      .join('');
    $('grl').value = S.lay;
    const m = V.ids.filter((id) => V.role.get(id)).length;
    const hidN = V.all - V.ids.length;
    const hidE = V.allE - V.links.length;
    const cut = M.cut;
    panes();
    $('grs').textContent =
      V.Z && S.view === 'path'
        ? tr('tp.l3')
        : S.view === 'diff'
          ? M.diff
            ? tr('gz.diff', { a: cA.name, b: cB.name })
            : tr('gz.nocmp')
          : V.Z
            ? tr('gz.show', { n: V.ids.length, b: V.Z.units.size, z: V.Z.zones.length }) +
              (V.lit ? ' ' + tr('gz.lit', { m: V.lit.size }) : '')
            : tr('gr.show', { n: V.ids.length, e: V.links.length }) +
              ((S.q || S.sev) && V.ids.length ? ' ' + tr('gr.ctx', { m }) : '');
    if (!V.Z) {
      boxH(0);
      $('grcv').style.touchAction = '';
      beat();
    }
    $('grn').hidden = !((!V.Z && (hidN || hidE)) || cut.hosts || cut.names || cut.certs || cut.links);
    $('grn').innerHTML =
      (!V.Z && (hidN || hidE)
        ? esc(tr('gr.hid', { n: hidN, e: hidE })) +
          (S.max < TOP && hidN ? ` <button data-mo>${esc(tr('gr.more'))}</button>` : '')
        : '') +
      (cut.hosts || cut.names || cut.certs || cut.links
        ? ' ' + esc(tr('gr.cut', { h: cut.hosts, d: cut.names, c: cut.certs, l: cut.links }))
        : '');
    $('gre').hidden = !!V.ids.length;
    $('gre').textContent = tr(
      S.view === 'path' && V.Z.none
        ? 'tp.nomac'
        : S.view === 'diff' && !M.diff
          ? 'gz.nocmp'
          : M.N.size
            ? 'gr.none'
            : 'gr.empty',
    );
    $('grcv').setAttribute('aria-label', tr('gr.cv', { n: nf(V.ids.length), e: nf(V.links.length) }));
    $('grj').disabled = $('grc').disabled = !V.scope.size;
    cards();
    legend();
    panel();
    table();
    modeB();
    if (P.size()) {
      if ((!keepView && old !== V.key) || !P.touched) P.fit();
      else P.draw();
    }
  }
  $('grn').onclick = (e) => {
    if (e.target.closest('[data-mo]')) {
      S.max = Math.min(TOP, S.max + CAP);
      show();
      P.fit();
    }
  };
  $('grg').onclick = (e) => {
    const b = e.target.closest('[data-k]');
    if (!b) return;
    const k = b.dataset.k;
    if (S.kinds.has(k)) S.kinds.delete(k);
    else S.kinds.add(k);
    rowsN = 60;
    show();
    const f = $('grg').querySelector(`[data-k="${k}"]`);
    if (f) f.focus();
  };
  let qt2;
  $('grq').oninput = () => {
    clearTimeout(qt2);
    qt2 = setTimeout(() => {
      S.q = $('grq').value;
      rowsN = 60;
      show();
    }, 200);
  };
  $('grq').onkeydown = (e) => {
    if (e.key !== 'Enter') return;
    clearTimeout(qt2);
    S.q = $('grq').value;
    if (!S.q.trim()) return show();
    show();
    const q = S.q.trim().toLowerCase();
    const L = (V.Z ? [...V.scope] : V.ids).map((id) => M.N.get(id)).filter((n) => V.role.get(n.id));
    L.sort(
      (a, b) =>
        (b.v.toLowerCase() === q) - (a.v.toLowerCase() === q) ||
        (M.adj.get(b.id) || []).length - (M.adj.get(a.id) || []).length,
    );
    if (L[0]) choose(L[0].id, '', true);
  };
  $('grv').onchange = () => {
    S.sev = $('grv').value;
    rowsN = 60;
    show();
  };
  $('grl').onchange = () => {
    S.lay = $('grl').value;
    S.grp = S.flow = '';
    base = null;
    show();
    P.fit();
  };
  $('grr').onclick = () => {
    const v0 = S.view;
    S = blank();
    S.view = v0;
    $('grq').value = '';
    rowsN = 60;
    base = null;
    if (V) V.key = '';
    show();
    P.fit();
  };
  $('grm').onclick = (e) => {
    const b = e.target.closest('button');
    if (!b || b.disabled) return;
    S.around = b.dataset.v === 'sel';
    S.roots = new Set(S.around && S.sel ? [S.sel] : []);
    show();
    P.fit();
  };
  $('grzi').onclick = () => P.zoom(1.3);
  $('grzo').onclick = () => P.zoom(1 / 1.3);
  $('grzf').onclick = () => P.fit();

  /* ---------- files: exactly what the filters select, also what did not fit on the screen ---------- */
  const REL = {
    talk: 'communicates_with',
    ask: 'requested_domain',
    dns: 'resolves_to',
    cert: 'presented_certificate',
    at: 'probably_served_by',
    find: 'associated_finding',
    ioc: 'matched_ioc',
  };
  const TYPE = { host: 'host', ext: 'external_ip', name: 'domain', cert: 'certificate', find: 'finding', ioc: 'ioc' };
  const SEVX = { crit: 'broken', warn: 'attention', info: 'note' };
  const filters = () => ({
    types: KIND.filter((k) => S.kinds.has(k)).map((k) => TYPE[k]),
    severity: S.sev ? SEVX[S.sev] || 'none' : null,
    search: S.q.trim() || null,
    around: S.around ? [...S.roots] : null,
  });
  function toJson() {
    const on = new Set(V.links);
    const t = (x) => ({ s: +x.toFixed(6), utc: iso(x) || null });
    const ref = (e) => ({
      source:
        e.k === 'talk'
          ? 'conversations'
          : e.k === 'find'
            ? 'rule'
            : [...(e.via || [])].join(',') || (e.k === 'dns' ? 'dns_answer' : 'tls_certificate'),
      packets: e.fr.map((f) => f[0]),
      conversations: [...new Set(e.fr.map((f) => f[1]).filter((c) => c >= 0))],
      finding_id: e.d === undefined ? null : R.D[e.d].sig + '|' + R.D[e.d].sub,
      complete: e.k === 'find' ? null : e.fr.length >= e.n,
    });
    return (
      JSON.stringify(
        {
          schema: 'packettriage-graph/1',
          derived: true,
          generated_utc: new Date().toISOString(),
          language: I18N.lang,
          tool: { name: 'PacketTriage', version: VERSION, source: REPO, engine_and_rules_sha256: VERS().sha },
          capture: captureId(),
          filters: filters(),
          indicators: IO ? { source: IO.name, sha256: IO.sha } : null,
          limits: {
            entities_drawn: V.ids.length,
            relationships_drawn: V.links.length,
            left_out_of_the_model: M.cut,
            skipped: { arp_conversations: M.skip.arp, group_conversations: M.skip.group },
            packet_references_per_relationship: 20,
          },
          nodes: [...V.scope].map((id) => {
            const n = M.N.get(id);
            return {
              id,
              kind: TYPE[n.k],
              label: label(n),
              value: n.k === 'find' ? R.D[n.d].sig + '|' + R.D[n.d].sub : n.v || null,
              severity: SEVX[n.sev] || null,
              scope: n.k === 'host' || n.k === 'ext' ? Engine.scope(n.v) : undefined,
              ...(n.k === 'cert'
                ? { names: n.nm, valid_from: I18N.iso(n.from), valid_to: I18N.iso(n.to), self_signed: !!n.self }
                : {}),
              ...(n.tx !== undefined
                ? { bytes_sent: n.tx, bytes_received: n.rx, conversations: n.n, failed_conversations: n.f }
                : {}),
              count: n.tx === undefined ? n.n : undefined,
              matches_filter: !!V.role.get(id),
              drawn: V.on.has(id),
              bookmarked: starred(n),
              first_seen: t(n.t0),
              last_seen: t(n.t1),
            };
          }),
          edges: V.scopeE.map((i) => {
            const e = M.E[i];
            return {
              id: e.id,
              from: e.a,
              to: e.b,
              kind: REL[e.k],
              directed: e.k !== 'talk' || e.syn === e.n,
              status: e.inf ? 'inferred' : 'observed',
              reason: why(e) || undefined,
              count: e.n,
              ...(e.by
                ? { bytes_from_to: e.by[0], bytes_to_from: e.by[1], protocols: [...e.pr.keys()], failed: e.fail }
                : {}),
              severity: SEVX[e.sev] || null,
              drawn: on.has(i),
              first_seen: t(e.t0),
              last_seen: t(e.t1),
              evidence: ref(e),
            };
          }),
          notice: tr('b.foot'),
        },
        null,
        1,
      ) + '\n'
    );
  }
  const toCsv = () => {
    const c = captureId();
    return csv([
      [
        'source_type',
        'source',
        'relationship',
        'target_type',
        'target',
        'status',
        'reason',
        'severity',
        'count',
        'bytes_source_to_target',
        'bytes_target_to_source',
        'protocols',
        'first_seen_s',
        'last_seen_s',
        'first_seen_utc',
        'last_seen_utc',
        'packets',
        'capture',
        'capture_sha256',
        'app_version',
      ],
      ...V.scopeE.map((i) => {
        const e = M.E[i];
        const a = M.N.get(e.a);
        const b = M.N.get(e.b);
        const v = (n) =>
          n.k === 'find' ? R.D[n.d].sig + '|' + R.D[n.d].sub : n.k === 'cert' ? n.v || n.nm.join(' ') : n.v;
        return [
          TYPE[a.k],
          v(a),
          REL[e.k],
          TYPE[b.k],
          v(b),
          e.inf ? 'inferred' : 'observed',
          why(e),
          SEVX[e.sev] || '',
          e.n,
          e.by ? e.by[0] : '',
          e.by ? e.by[1] : '',
          e.pr ? [...e.pr.keys()].join(' ') : '',
          e.t0.toFixed(6),
          e.t1.toFixed(6),
          iso(e.t0),
          iso(e.t1),
          e.fr.map((f) => f[0]).join(' '),
          c.file,
          c.sha256 || '',
          VERSION,
        ];
      }),
    ]);
  };
  $('grj').onclick = (e) => giveFile('graph.json', 'application/json', toJson(), e.target, 'gr.json');
  $('grc').onclick = (e) => giveFile('graph.csv', 'text/csv', toCsv(), e.target, 'gr.csv');

  return {
    refresh() {
      if (tab === 'graph' && R) {
        model();
        show(true);
      } else if (had.R !== R) {
        had = {};
        M = V = null;
      }
    },
    paint() {
      if (tab === 'graph' && V) {
        show(true);
      }
    },
    view(v) {
      if (!R) want = v;
      go('graph');
      if (R) setView2(v);
    },
    // opens an entity that another view points to, keeping the capture and leaving no filter that would hide it
    open(id, x) {
      go('graph');
      if (!M.N.has(id)) {
        $('grs').textContent = tr('gr.gone', { x });
        return false;
      }
      if (S.view !== 'talk') setView2('talk');
      S.sev = S.q = '';
      $('grq').value = '';
      S.kinds = new Set(KIND);
      S.sel = id;
      S.edge = '';
      S.around = true;
      S.roots = new Set([id]);
      show();
      P.fit();
      return true;
    },
    peek: () => ({ S, M, V, xy, P, L, toJson, toCsv, choose, chooseZ, openZ, flowZ }),
  };
})();
