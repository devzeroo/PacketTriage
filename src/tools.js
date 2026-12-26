/* ================= packets, exports, very large files, validation, two points, rules, logs, countries, profiles and exercises ================= */
const plainName = () =>
  name
    .replace(/\.(pcapng|pcap|cap|gz)+$/gi, '')
    .replace(/[^\w.-]+/g, '_')
    .slice(0, 60) || 'capture';
const srcSize = (s) =>
  !s ? 0 : Array.isArray(s) ? s.reduce((n, f) => n + (f.src.size ?? f.src.length), 0) : (s.size ?? s.length);
async function hashAll(k, L) {
  // several files opened as one: one hash for each
  const out = [];
  for (let i = 0; i < L.length; i++) {
    const f = L[i];
    const j = (k.hash = Job.hash(f.src, (p) => {
      k.p = (i + p) / L.length;
    }));
    let v = '';
    try {
      v = await j.done;
    } catch (e) {
      console.warn(e);
    }
    if (v === null) {
      k.hash = null;
      return;
    }
    out.push({ name: f.name, size: srcSize(f.src), sha: v || tr('ev.nohash') });
  }
  k.hash = null;
  k.parts = out;
  k.sha = out.map((x) => x.sha).join(' + ');
  if (k === K) {
    for (const x of out) log('lg.sha', { h: x.name + ' ' + x.sha });
    if (tab === 'reports') reports();
  }
}

/* ---------- packets ---------- */
let cxV = 'conv';
let ldC = null;
let pkAt = -1;
let pkX = null;
let pkF = null;
let pkAll = false;
const ifHas = (c, k) => {
  if (!R.ifc) {
    R.ifc = R.C.map(() => new Set());
    for (const p of R.P) R.ifc[p.c].add(Engine.ifOf(R.cap, p.i));
  }
  return R.ifc[c.id].has(k);
};
function newCap() {
  // what depends on the file that was opened
  const c = R.cap;
  const U = c.ifu && c.ifu.size > 1 ? [...c.ifu].sort((a, b) => a - b) : [];
  $('iff').hidden = !U.length;
  $('iff').innerHTML =
    `<option value="">${esc(tr('px.anyif'))}</option>` +
    U.map((i) => `<option value="${i}">${esc(ifName(i))}</option>`).join('');
  $('xpb').disabled = !c.files.length;
  for (const l of LOGS) l.m = null;
  setMore();
}
const ifName = (i) => {
  const n = R.cap.ifs[i] || tr('px.if') + ' ' + i;
  return R.cap.files.length > 1 ? n + ' (' + (R.cap.files.filter((f) => f.ib <= i).pop() || {}).name + ')' : n;
};
const PCOL = [
  ['#px.no', (i) => R.P.at(i).i, 1],
  ['#px.time', (i) => R.P.at(i).t, 1],
  ['pk.src', (i) => R.P.at(i).src],
  ['pk.dst', (i) => R.P.at(i).dst],
  [
    'f.proto',
    (i) => {
      const p = R.P.at(i);
      return p.proto + ' ' + (svc(R.C[p.c].port) || '');
    },
  ],
  ['#pk.len', (i) => R.P.at(i).len],
  [
    'px.info',
    (i) => {
      const v = R.P.at(i).ev;
      const e = Engine.EV[v];
      return e && e !== 'mute' ? evC(v) : '';
    },
  ],
];
let seqS = null;
let seqK = null; // seq stays in the order of time, because the animation follows it
REDO.px = () => packets();
function packets() {
  {
    const o = ORD.px;
    const k = o && o.c + '|' + o.d + '|' + I18N.lang;
    if (!o) seqS = seqK = null;
    else if (!seqK || seqK.s !== seq || seqK.k !== k) {
      const P = order('px', PCOL, seq);
      seqS = P && Array.from(P, (i) => seq[i]);
      seqK = { s: seq, k };
    }
    $('pxh').innerHTML = thead(PCOL, 'px');
  }
  $('csub').textContent = tr('px.d', { n: seq.length });
  $('moreb').hidden = seq.length <= shown;
  $('pxb').innerHTML = (seqS || seq)
    .slice(0, shown)
    .map((i) => {
      const p = R.P.at(i);
      const c = R.C[p.c];
      const e = Engine.EV[p.ev];
      const sp = p.sp || 0;
      const dp = p.dp || 0;
      return `<tr data-pk="${i}"><td class="num mono"><button>${p.i}</button><td class="num mono">${I18N.fix(p.t, 6)}<td class="mono">${esc(ipt(p.src, sp))}<td class="mono">${esc(ipt(p.dst, dp))}<td>${p.proto === 'Other' ? esc(tr('f.other')) : p.proto}${svc(c.port) ? ` <span class="mut">${esc(svc(c.port))}</span>` : ''}<td class="num">${nf(p.len)}<td>${e && e !== 'mute' ? `<b class="${e}" style="color:var(--c)">${esc(evC(p.ev))}</b> · ` : ''}${esc(Engine.info(p))}</tr>`;
    })
    .join('');
}
function setCx(v) {
  cxV = v;
  shown = 60;
  for (const b of $('cxv').children) b.setAttribute('aria-pressed', b.dataset.v === v);
  $('ct').textContent = tr(v === 'pk' ? 'px.pk' : 'cv.t');
  $('pxw').hidden = $('pgo').hidden = v !== 'pk';
  $('cxw').hidden = v === 'pk';
  if (R) table();
}
$('cxv').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) setCx(b.dataset.v);
};
$('iff').onchange = () => apply();
$('pxb').onclick = (e) => {
  const r = e.target.closest('tr');
  if (r) packetCard(+r.dataset.pk);
};
$('pgo').onsubmit = (e) => {
  e.preventDefault();
  const n = +$('pgn').value;
  const k = seq.findIndex((i) => R.P.at(i).i === n);
  if (k < 0) {
    $('csub').textContent = tr('px.nogo', { n });
    return;
  }
  packetCard(seq[k]);
};
$('lad').addEventListener('click', (e) => {
  const b = e.target.closest('[data-pk]');
  if (b) packetCard(+b.dataset.pk);
});
async function packetCard(i) {
  const p = R.P.at(i);
  const r = R;
  pkAt = i;
  pkF = null;
  pkAll = false;
  $('pkh').textContent = tr('px.t', { n: p.i });
  $('pks').textContent = [p.src + ' → ' + p.dst, sec(p.t), utc(p.t)].filter(Boolean).join(' · ');
  if (!$('pkd').open) $('pkd').showModal();
  $('pkd').scrollTop = 0;
  const L = pkList();
  const k = L.indexOf(i);
  $('pkp').disabled = k <= 0;
  $('pkn').disabled = k < 0 || k >= L.length - 1;
  let x = null;
  let err = 'px.nofile';
  if (r.cap.files.length) {
    try {
      x = await Engine.packet(SRCS.get(r), r.cap, p.i);
      if (!x) err = 'px.fail';
    } catch (e) {
      console.warn(e);
      err = 'px.fail';
    }
  }
  if (pkAt !== i || r !== R) return;
  pkX = x && { ...x, b: x.b.slice(), L: Engine.dissect(x.b, x.lt, x.ol) };
  drawPk(err);
}
const pkList = () => ($('dlg').open && ldC ? ldC.pk : seqS && seqK.s === seq ? seqS : seq);
const quoteV = (v) =>
  /^"/.test(v) ||
  /^(0x[0-9a-f]+|-?\d+(\.\d+)*|([0-9a-f]{2}:){5}[0-9a-f]{2}|(?=[^:]*:[^:]*:)[0-9a-f:.]+|true|false)$/i.test(v)
    ? v
    : '"' + v.replace(/(["\\])/g, '\\$1') + '"';
function drawPk(err) {
  const p = R.P.at(pkAt);
  const x = pkX;
  const f = pkF && x && x.L[pkF[0]].f[pkF[1]];
  if (!x) {
    $('pkb').innerHTML = `<p>${esc(Engine.info(p))}</p><p class="mut">${esc(tr(err))}</p>`;
    return;
  }
  const M = [
    x.file && [tr('px.file'), x.file],
    x.iface && [tr('px.if'), x.iface],
    [tr('pk.orig'), tr('p.bytes', { n: x.ol })],
    x.note && [tr('px.note'), x.note],
  ].filter(Boolean);
  const n = pkAll
    ? x.b.length
    : Math.min(x.b.length, Math.max(256, f ? Math.min(x.b.length, (f[3] + f[4] + 32) & ~15) : 0));
  const row = (o) => {
    let h = '';
    let a = '';
    for (let k = o; k < o + 16; k++) {
      if (k >= n) {
        h += '   ';
        continue;
      }
      const on = f && k >= f[3] && k < f[3] + f[4];
      const b = x.b[k];
      const c = b > 31 && b < 127 ? esc(String.fromCharCode(b)) : '.';
      const t = b.toString(16).padStart(2, '0');
      h += (on ? `<mark>${t}</mark>` : t) + (k % 16 === 7 ? '  ' : ' ');
      a += on ? `<mark>${c}</mark>` : c;
    }
    return `<span class="mut">${o.toString(16).padStart(4, '0')}</span>  ${h} ${a}`;
  };
  $('pkb').innerHTML =
    `<p class="w">${esc(Engine.info(p))}</p><div class="acts"><button data-act="ws">${esc(tr('x.copy'))}: <code>frame.number == ${x.no}</code></button><button data-act="conv">${esc(tr('px.convo'))}</button></div><dl class="kv">${M.map((m) => `<dt>${esc(m[0])}</dt><dd>${esc(m[1])}</dd>`).join('')}</dl>
${x.L.map((l, a) => `<details class="lay" ${a >= x.L.length - 3 || (pkF && pkF[0] === a) ? 'open' : ''} data-l="${a}"><summary>${esc(l.n)}</summary><div>${l.f.map((v, b) => `<button class="fd" data-f="${a},${b}" aria-pressed="${!!(pkF && pkF[0] === a && pkF[1] === b)}"><span>${esc(tr(v[0]))}</span><span class="mono">${esc(v[1])}</span></button>`).join('')}</div></details>`).join('')}
<h3>${esc(tr('px.hex'))}</h3><p class="hint">${f ? (f[2] && f[5] ? `<button class="lk" data-act="filt">${esc(tr('px.filt'))}</button> <code>${esc(f[2] + ' == ' + quoteV(f[5]))}</code>` : esc(tr(f[0]))) : esc(tr('px.hexd'))}</p><pre class="hex">${Array.from({ length: Math.ceil(n / 16) }, (_, k) => row(k * 16)).join('\n')}</pre>${n < x.b.length ? `<button data-act="all">${esc(tr('px.more', { n: x.b.length }))}</button>` : ''}${x.b.length < x.ol ? `<p class="hint">${esc(tr('px.cut', { a: x.b.length, b: x.ol }))}</p>` : ''}`;
}
$('pkb').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b || !pkX) return;
  const a = b.dataset.act;
  const open = () => [...$('pkb').querySelectorAll('.lay')].map((d) => d.open);
  const keep = (o) =>
    $('pkb')
      .querySelectorAll('.lay')
      .forEach((d, i) => (d.open = o[i]));
  if (b.dataset.f) {
    const o = open();
    const t = $('pkd').scrollTop;
    pkF = b.dataset.f.split(',').map(Number);
    drawPk();
    keep(o);
    $('pkd').scrollTop = t;
    const s = $('pkb').querySelector('[aria-pressed=true]');
    if (s) s.focus({ preventScroll: true });
  } else if (a === 'all') {
    const o = open();
    pkAll = true;
    drawPk();
    keep(o);
  } else if (a === 'ws') copy('frame.number == ' + pkX.no, b);
  else if (a === 'filt') {
    const f = pkX.L[pkF[0]].f[pkF[1]];
    copy(f[2] + ' == ' + quoteV(f[5]), b);
  } else if (a === 'conv') {
    const c = R.C[R.P.at(pkAt).c];
    $('pkd').close();
    ladder(c);
  }
};
const stepPk = (d) => {
  const L = pkList();
  const k = L.indexOf(pkAt) + d;
  if (k >= 0 && k < L.length) packetCard(L[k]);
};
$('pkp').onclick = () => stepPk(-1);
$('pkn').onclick = () => stepPk(1);
$('pkc').onclick = () => $('pkd').close();
$('pkd').onclick = (e) => {
  if (e.target === $('pkd')) $('pkd').close();
};
$('pkd').onkeydown = (e) => {
  if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
    e.preventDefault();
    stepPk(e.key === 'ArrowLeft' ? -1 : 1);
  }
};

/* ---------- export ---------- */
let XP = null; // {t: name of the scope, convs, pk: only these packets, whole, anon, only, busy, out}
function exportBox(o) {
  if (!R || !R.cap.files.length) return;
  XP = { only: false, anon: false, ...o };
  drawXp();
  if (!$('xpd').open) $('xpd').showModal();
}
const xpWant = () => {
  if (XP.whole) return Uint32Array.from({ length: R.cap.no }, (_, i) => i + 1);
  if (XP.only && XP.pk) return Uint32Array.from(XP.pk, (i) => R.P.at(i).i).sort();
  const s = [];
  for (const p of R.P) if (XP.convs.has(p.c)) s.push(p.i);
  return Uint32Array.from(s).sort();
};
function drawXp() {
  const n = XP.whole ? R.cap.no : XP.only && XP.pk ? XP.pk.length : 0;
  let c = 0;
  let b = 0;
  let k = n;
  if (XP.whole) {
    c = R.C.length;
    b = R.stats.bytes;
  } else if (XP.only && XP.pk) {
    const s = new Set();
    for (const i of XP.pk) {
      s.add(R.P.at(i).c);
      b += R.P.at(i).len;
    }
    c = s.size;
  } else {
    for (const i of XP.convs) {
      const x = R.C[i];
      c++;
      b += x.bytes;
      k += x.pk.length;
    }
  }
  XP.n = k;
  const opt = (g, v, t, d, on) =>
    `<label class="op"><input type="radio" name="${g}" value="${v}" ${on ? 'checked' : ''} ${XP.busy ? 'disabled' : ''}><span><b>${esc(tr(t))}</b><small>${esc(tr(d))}</small></span></label>`;
  $('xpc').innerHTML =
    `<p class="mut">${esc(tr('xp.scope', { x: XP.t() }))}. ${esc(tr('xp.n', { n: k, c, b }))}</p>${XP.pk && !XP.whole ? `<h3>${esc(tr('xp.what'))}</h3>${opt('xw', 'conv', 'xp.conv', 'xp.convd', !XP.only)}${opt('xw', 'only', 'xp.only', 'xp.onlyd', XP.only)}` : ''}<h3>${esc(tr('xp.how'))}</h3>${opt('xh', 'real', 'xp.real', 'xp.reald', !XP.anon)}${opt('xh', 'anon', 'xp.anon', 'xp.anond', XP.anon)}
<p class="warnb ${XP.anon ? 'info' : 'warn'}">${esc(tr(XP.anon ? 'xp.anonw' : 'xp.warn'))}</p><p id="xps" role="status">${XP.out ? esc(tr('xp.done', { f: XP.out.f, b: XP.out.blob.size })) : k ? '' : esc(tr('xp.none'))}</p>${XP.res || ''}<div class="acts">${XP.out ? `<button data-x="save">${esc(tr('xp.save'))}</button>${XP.out.map ? `<button data-x="map">${esc(tr('xp.map'))}</button>` : ''}` : `<button class="pri" data-x="go" ${XP.busy || !k ? 'disabled' : ''}>${esc(tr('xp.go'))}</button>`}<button data-x="x">${esc(tr('x.close'))}</button></div>${XP.out && XP.out.map ? `<p class="hint">${esc(tr('xp.mapd'))}</p>` : ''}`;
}
$('xpc').onchange = (e) => {
  if (XP.busy) return;
  if (e.target.name === 'xw') XP.only = e.target.value === 'only';
  else XP.anon = e.target.value === 'anon';
  XP.out = XP.res = null;
  drawXp();
  const x = $('xpc').querySelector(`[name=${e.target.name}]:checked`);
  if (x) x.focus();
};
$('xpc').onclick = async (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  const a = b.dataset.x;
  const X = XP;
  const r = R;
  if (a === 'x') return $('xpd').close();
  if (a === 'save') return save(X.out.f, X.out.blob, b, 'xp.save');
  if (a === 'map') {
    return save(
      X.out.f.replace(/\.\w+$/, '') + '-map.csv',
      new Blob([csv([['original', 'replacement'], ...X.out.map])], { type: 'text/csv' }),
      b,
      'xp.map',
    );
  }
  X.busy = 1;
  drawXp();
  const say = (p) => {
    if (XP === X && $('xps')) $('xps').textContent = tr('xp.wait', { p: Math.round(p * 100) });
  };
  say(0);
  await new Promise((z) => setTimeout(z, 30));
  try {
    const want = xpWant();
    const src = SRCS.get(r);
    const blob = await (X.anon ? Engine.anonymize : Engine.cut)(src, r.cap, want, say);
    if (!blob) throw new Error('empty');
    const f =
      plainName() +
      (X.whole ? '' : '-' + tr('x.see').length && '-part') +
      (X.anon ? '-anonymized' : '') +
      (/pcapng/.test(blob.type) ? '.pcapng' : '.pcap');
    X.out = { f, blob, map: X.anon ? Engine.maskMap() : null };
    X.busy = 0;
    if (XP === X) drawXp();
    save(f, blob, b, 'xp.go');
    log(X.anon ? 'lg.anon' : 'lg.pcap', { n: want.length, x: f });
    if (X.anon && want.length <= 400000) {
      const j = await Job.start(blob, () => {}).done;
      const S = new Set(want);
      const W = r.D.filter(
        (d) => d.sev !== 'info' && !d.rule && (X.whole || [...d.convs].some((i) => S.has(r.P.at(r.C[i].pk[0]).i))),
      );
      const H = new Set(j.D.map((d) => d.sig));
      const lost = W.filter((d) => !H.has(d.sig));
      X.res = `<p>${esc(tr('xp.keep', { a: W.length - lost.length, b: W.length }))}</p>${lost.length ? `<p class="hint">${esc(tr('xp.lost', { x: [...new Set(lost.map((d) => I18N.sig(d.sig).n))].join('; ') }))}</p>` : ''}`;
      if (XP === X) drawXp();
    }
  } catch (x) {
    console.warn(x);
    X.busy = 0;
    if (XP === X) {
      drawXp();
      $('xps').textContent = tr('px.fail');
    }
  }
};
$('xpd').onclick = (e) => {
  if (e.target === $('xpd')) $('xpd').close();
};
const viewSet = () => {
  const s = new Set();
  vis.forEach((v, i) => v && s.add(i));
  return s;
};
$('xpb').onclick = () => {
  const s = viewSet();
  const whole = s.size === R.C.length && mode === 'all' && $('iff').value === '';
  exportBox({
    t: () => (whole ? tr('xp.whole') : focus ? focus.t() : tr('xp.view')),
    convs: s,
    pk: seq,
    whole,
    only: $('iff').value !== '' || mode !== 'all',
  });
};
$('dlx').onclick = (e) => {
  if (e.target.closest('button') && ldC) {
    const c = ldC;
    exportBox({ t: () => c.a + ' → ' + ipt(c.b, c.port), convs: new Set([c.id]) });
  }
};

/* ---------- the rest of a very large capture ---------- */
let moSel = null;
function setMore() {
  const m = R.cap.more;
  $('mor').hidden = !m;
  if (!m) return;
  moSel = [m.kept[0], m.kept[1]];
  if (m.kept[1] < m.dur * 0.999) {
    const w = Math.max(m.kept[1] - m.kept[0], m.dur / 100);
    moSel = [m.kept[1], Math.min(m.dur, m.kept[1] + w)];
  }
  drawMore();
}
function drawMore() {
  const m = R.cap.more;
  if (!m) return;
  $('mod').textContent = tr(m.kept[0] > 0.5 ? 'mo.dw' : 'mo.d', {
    n: m.n + R.cap.pkts.length,
    k: nf(R.cap.pkts.length),
    c: m.convs,
    b: m.bytes,
  });
  $('mof').value = +moSel[0].toFixed(3);
  $('mou').value = +moSel[1].toFixed(3);
  moCanvas();
  const T = (h, r) => tbl(h, r, 'mo.nobad');
  $('mob').innerHTML = `<h3 class="in2">${esc(tr('mo.bad'))}</h3>${T(
    ['cv.server', '#mo.noans', '#mo.rst', '#as.cl', 'cv.start'],
    m.bad
      .slice(0, 15)
      .map(
        (s) =>
          `<tr class="fail"><td class="mono">${esc(ipt(s.b, s.port))} <span class="mut">${esc(svc(s.port) || '')}</span><td class="num">${nf(s.noans)}<td class="num">${nf(s.rst)}<td class="num">${nf(s.cl)}<td>${esc(sec(s.t))}</tr>`,
      ),
  )}<h3 class="in2">${esc(tr('mo.top'))}</h3>${T(
    ['tr.cl', 'cv.server', 'f.proto', '#cv.pk', '#cv.vol', 'cv.start'],
    m.top
      .slice(0, 15)
      .map(
        (c) =>
          `<tr><td class="mono">${esc(c.a)}<td class="mono">${esc(ipt(c.b, c.port))}<td>${c.proto}<td class="num">${nf(c.n)}<td class="num">${size(c.bytes)}<td>${esc(sec(c.t0))}</tr>`,
      ),
  )}`;
}
function moCanvas() {
  const m = R && R.cap.more;
  const h = $('mov');
  if (!m || $('mor').hidden) return;
  const r = h.getBoundingClientRect();
  if (!r.width) return;
  const d = Math.min(2, devicePixelRatio || 1);
  const n = Math.min(m.bn.length, Math.ceil(m.dur / m.step) || 1);
  const x = h.getContext('2d');
  h.width = r.width * d;
  h.height = r.height * d;
  x.scale(d, d);
  let mx = 1;
  for (let i = 0; i < n; i++) mx = Math.max(mx, m.bn[i]);
  const w = r.width / n;
  for (let i = 0; i < n; i++) {
    const t = i * m.step;
    const y = Math.max(1, Math.sqrt(m.bn[i] / mx) * (r.height - 4));
    const kept = t + m.step > m.kept[0] && t <= m.kept[1];
    x.fillStyle = kept ? PC.TCP : SC.l2;
    if (m.bn[i]) x.fillRect(i * w, r.height - y, Math.max(1, w - 1), y);
    if (m.bf[i]) {
      const z = Math.max(3, y * Math.min(1, (m.bf[i] / m.bn[i]) * 4));
      x.fillStyle = SC.fail;
      x.fillRect(i * w, r.height - z, Math.max(1, w - 1), z);
    }
  }
  $('mos').style.left = (moSel[0] / m.dur) * 100 + '%';
  $('mos').style.width = Math.max(0.4, ((moSel[1] - moSel[0]) / m.dur) * 100) + '%';
}
new ResizeObserver(moCanvas).observe($('moc'));
{
  let a = null;
  const at = (e) => {
    const r = $('moc').getBoundingClientRect();
    return Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) * R.cap.more.dur;
  };
  $('moc').onpointerdown = (e) => {
    $('moc').setPointerCapture(e.pointerId);
    a = at(e);
  };
  $('moc').onpointermove = (e) => {
    if (a === null) return;
    const b = at(e);
    moSel = [Math.min(a, b), Math.max(a, b)];
    $('mof').value = +moSel[0].toFixed(3);
    $('mou').value = +moSel[1].toFixed(3);
    moCanvas();
  };
  $('moc').onpointerup = $('moc').onpointercancel = () => {
    a = null;
  };
}
$('mof').onchange = $('mou').onchange = () => {
  const D = R.cap.more.dur;
  const a = Math.min(D, Math.max(0, +$('mof').value || 0));
  const b = Math.min(D, Math.max(0, +$('mou').value || 0));
  moSel = [Math.min(a, b), Math.max(a, b)];
  moCanvas();
};
$('mog').onclick = () => {
  if (moSel[1] > moSel[0]) tryLoad(SRCS.get(R), name, exKey, { from: moSel[0], to: moSel[1] + 1e-6 });
};

/* ---------- validation of a change ---------- */
let CRIT = Engine.criteria({});
let valid = null;
let cMode = 'ba';
try {
  const c = localStorage.getItem('pt.crit');
  if (c) CRIT = Engine.criteria({ ...JSON.parse(c), need: [], map: [] });
} catch {} // limits are kept, addresses are not
const slotNames = () => {
  const p = cMode === 'pt';
  $('aT').textContent = tr(p ? 'pt.a' : 'm.a');
  $('bT').textContent = tr(p ? 'pt.b' : 'm.b');
  $('cmd').textContent =
    tr(p ? 'pt.d' : 'm.d') + (cA && cB && cA.demo && cB.demo ? ' ' + tr(p ? 'pt.demo' : 'm.demo') : '');
  pick('A');
  pick('B');
  $('ctip').hidden = p;
  for (const b of $('cmm').children) b.setAttribute('aria-pressed', b.dataset.m === cMode);
};
const slotKeep = () => {
  for (const [c, l] of [
    [cA, 'aL'],
    [cB, 'bL'],
  ]) {
    $(l).hidden = cMode === 'pt' || !c || !!c.R.base;
  }
  if (cA && cA.R.base) {
    $('aM').textContent =
      tr('bl.is', { t: (cA.R.base.first || cA.R.base.at).slice(0, 16).replace('T', ' ') }) + '. ' + $('aM').textContent;
  }
};
$('aL').onclick = (e) => keepBase(cA, e.target);
$('bL').onclick = (e) => keepBase(cB, e.target);
$('aL').title = $('bL').title = '';
function keepBase(c, b) {
  save(
    c.name
      .replace(/\.(pcapng|pcap|cap|gz)+$/gi, '')
      .replace(/[^\w.-]+/g, '_')
      .slice(0, 60) + '-baseline.json',
    new Blob(
      [
        Engine.baseline(c.R, {
          name: c.name,
          version: VERSION,
          at: new Date().toISOString(),
          sha: c.R === R && K ? K.sha : '',
        }),
      ],
      { type: 'application/json' },
    ),
    b,
    'bl.save',
  );
}
async function putBase(s, f, nm) {
  const M = $(s === 'A' ? 'aM' : 'bM');
  const no = (k) => {
    compareView();
    M.textContent = tr(k);
    return false;
  };
  if (s === 'B') return no('bl.b');
  if (cMode === 'pt') return no('pt.nobase');
  if (f.size > 6e7) return no('bl.bad');
  const r = Engine.readBaseline(await f.text());
  if (!r) return no('bl.bad');
  cA = { name: nm, R: r };
  compareView();
  return true;
}
REDO.va = () => changed();
let vS = ''; // fail, degr, pass or other: only the services with this result
let vI = ''; // the open service
const vKind = (r) => (['fail', 'degr', 'pass'].includes(r.st) ? r.st : 'other');
const vKey = (r) => r.proto + '|' + r.ip + '|' + r.port;
function validView() {
  if (!valid) {
    valid = Engine.validate(cA.R, cB.R, CRIT);
    vS = vI = '';
  }
  const v = valid;
  const L = { pass: 'va.pass', degr: 'va.degr', fail: 'va.fail', none: 'va.nov' }[v.st];
  const cl = { pass: 'ok', degr: '', fail: '', none: 'n' }[v.st];
  const more = [
    tr(v.why),
    v.miss.length && tr('va.miss', { x: v.miss.join(', ') }),
    v.unsure.length && tr('va.unsure', { x: v.unsure.join(', ') }),
    v.grave.length && tr('va.grave') + ': ' + v.grave.map((d) => Engine.txt(d).t).join('. ') + '.',
    cmp.shared && tr(cmp.shared.k, cmp.shared),
    !cmp.common ? tr('z.nocommond') : tr('z.cover') + (cmp.auto ? ' ' + tr('z.auto') : ''),
    ...v.notes.map((n) => tr(n[0], n[1])),
  ].filter(Boolean);
  const demo = cA.demo && cB.demo;
  $('vab').innerHTML =
    `<div class="bnt ${cl}"><p><b>${esc(tr('bd.m.v', { x: tr(L) }))}</b> ${esc(tr('bd.m.n', { f: v.n.fail, d: v.n.degr, p: v.n.pass, o: v.n.other }))}${demo ? ' ' + esc(tr('bd.m.demo')) : ''}</p><details><summary>${esc(tr('bd.m.why'))}</summary>${more.map((t) => `<p>${esc(t)}</p>`).join('')}</details></div>`;
  changed();
}
// what a service did on one side: its share of conversations that worked, and the measures that went out of the limit
function side(r, k) {
  const ok = r.ck.find((c) => c.k === 'ok');
  if (!ok) return `<span class="mut">${esc(tr((r.st === 'new') === (k === 'a') ? 'l0.none' : 'bd.m.was'))}</span>`;
  const bad = r.ck.filter((c) => c.k !== 'ok' && (c.st === 'fail' || c.st === 'degr'));
  // why it stopped, in the words of the diagnosis
  const c = k === 'b' && ok.st === 'fail' && valid.cmp.cards.find((c) => vKey(c) === vKey(r));
  const why = c && c.B && c.B.top ? `<small>${esc(tr(c.B.top[0], c.B.top[1]))}</small>` : '';
  const x = bad.map((c) => `<small>${esc(Report.label(c.k, valid.crit.q))}: ${esc(Report.show(c.k, c[k]))}</small>`);
  return (
    (ok[k] == null ? '–' : esc(tr('bd.m.ok', { x: Report.show('ok', ok[k]).replace(/[.,]0+%$/, '%') }))) +
    why +
    x.join('')
  );
}
// the measures of the whole capture, against the same limits
function measure(m) {
  const c = valid.crit[m.k];
  if (!c || m.a == null || m.b == null) return ['', Report.vary(m.k, m.a, m.b)];
  const up = m.b - m.a;
  if (Report.show(m.k, m.a) === Report.show(m.k, m.b)) return ['ok', tr('bd.m.same')];
  if (c.pp) {
    const worse = (m.k === 'ok' ? -up : up) * 100;
    return worse > c.pp ? ['warn', tr('bd.m.degr')] : worse < 0 ? ['ok', tr('r.better')] : ['', tr('bd.m.in')];
  }
  if (up < 0) return ['ok', tr('r.better')];
  return m.b > m.a * (1 + c.pct / 100) && up > c.abs ? ['warn', tr('bd.m.degr')] : ['', tr('bd.m.in')];
}
function changed() {
  const v = valid;
  const q = $('vaq').value.trim().toLowerCase();
  const all = v.n;
  redraw($('vak'), 'data-s', () => {
    $('vak').innerHTML = [
      ['fail', 'fail', all.fail],
      ['degr', 'warn', all.degr],
      ['pass', 'plain', all.pass],
      ['other', 'plain', all.other],
    ]
      .map(([k, c, n]) => kpi('data-s', k, c, n, tr('bd.m.' + k), tr('bd.m.' + k + 'd'), vS === k))
      .join('');
  });
  const nameOf = (r) => r.name || pn(r.port) || r.proto;
  const V = v.rows.filter(
    (r) =>
      (!vS || vKind(r) === vS) &&
      (!q || [nameOf(r), ipt(r.ip, r.port), pn(r.port), r.was, r.proto].join(' ').toLowerCase().includes(q)),
  );
  const M = vS || q ? [] : v.sum;
  $('van0').textContent =
    V.length < v.rows.length ? tr('bd.of', { k: V.length, n: v.rows.length }) : tr('bd.total', { n: v.rows.length });
  const cls = { fail: 'fail', degr: 'warn', pass: 'ok' };
  // the part that worked. A service that is new or gone was not measured on both sides
  const worked = (r, s) => ((r.ck || []).find((c) => c.k === 'ok') || {})[s];
  const cols = [
    ['va.serv', nameOf],
    ['va.bef', (r) => worked(r, 'a')],
    ['va.aft', (r) => worked(r, 'b')],
    ['va.res', (r) => tr('va.s.' + r.st)],
  ];
  const P = order('va', cols, V);
  const row = (r) => {
    const k = vKey(r);
    const on = k === vI;
    const cards = on ? cmp.cards.map((c, i) => [c, i]).filter(([c]) => vKey(c) === k) : [];
    return `<tr class="go${on ? ' on' : ''}"><td><button data-v="${esc(k)}" aria-expanded="${on}">${esc(nameOf(r))}</button>${r.need ? ` ${tag('', tr('va.req'))}` : ''}<small class="mono">${esc(ipt(r.ip, r.port))}${r.was ? ' (' + esc(tr('va.was', { x: r.was })) + ')' : ''}</small></td><td data-l="${esc(tr('va.bef'))}">${side(r, 'a')}</td><td data-l="${esc(tr('va.aft'))}">${side(r, 'b')}</td><td>${tag(cls[r.st] || '', Report.big(tr('va.s.' + r.st)))}</td></tr>${on ? `<tr class="open"><td colspan="4">${cards.map((x) => card(...x)).join('') || `<p class="mut">${esc(tr(...r.x))}</p>`}</td></tr>` : ''}`;
  };
  redraw($('val'), 'data-v', () => {
    $('val').innerHTML =
      V.length || M.length
        ? `<table><thead>${thead(cols, 'va')}</thead><tbody>${(P ? Array.from(P, (i) => V[i]) : V)
            .slice(0, 300)
            .map(row)
            .join('')}</tbody>${
            M.length
              ? `<tbody class="sum"><tr><th colspan="4">${esc(tr('bd.m.all'))}</th></tr>${M.map((m) => {
                  const [c, t] = measure(m);
                  return `<tr><td>${esc(Report.label(m.k, v.crit.q))}</td><td data-l="${esc(tr('va.bef'))}">${esc(Report.show(m.k, m.a))}</td><td data-l="${esc(tr('va.aft'))}">${esc(Report.show(m.k, m.b))}</td><td>${tag(c, t)}</td></tr>`;
                }).join('')}</tbody>`
              : ''
          }</table>`
        : `<p class="mut none">${esc(tr('bd.m.none'))}</p>`;
  });
}
$('vaq').oninput = () => changed();
$('vak').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  vS = vS === b.dataset.s ? '' : b.dataset.s;
  changed();
};
for (const [b, box] of [
  ['vax', 'vae'],
  ['vacb', 'vac'],
]) {
  $(b).onclick = () => {
    $(box).hidden = !$(box).hidden;
    $(b).setAttribute('aria-expanded', !$(box).hidden);
  };
}
function critForm() {
  const f = (id, t, v, st = 'any') =>
    `<label class="nb"><span>${esc(t)}</span><input type="number" min="0" step="${st}" data-c="${id}" value="${v}"></label>`;
  const q = CRIT.q;
  const l = (k) => Report.label(k, q);
  $('vaf').innerHTML =
    `<label class="nb"><span>${esc(tr('va.q'))}</span><select data-c="q">${[50, 90, 95, 99].map((x) => `<option ${x === q ? 'selected' : ''}>${x}</option>`).join('')}</select></label>` +
    f('min', tr('va.min'), CRIT.min, 1) +
    ['rtt', 'ttfb', 'dns']
      .map(
        (k) =>
          f(k + '.pct', tr('va.pct', { x: l(k) }), CRIT[k].pct) +
          f(k + '.abs', tr('va.abs'), +(CRIT[k].abs * 1000).toFixed(3)),
      )
      .join('') +
    ['loss', 'ok'].map((k) => f(k + '.pp', tr('va.pp', { x: l(k) }), CRIT[k].pp)).join('') +
    `<label class="nb ck"><input type="checkbox" data-c="strict" ${CRIT.strict ? 'checked' : ''}><span>${esc(tr('va.strict'))}</span></label>`;
  $('van').value = CRIT.need.join('\n');
  $('vam').value = CRIT.map.join('\n');
}
$('vag').onclick = () => {
  const o = {};
  for (const i of $('vaf').querySelectorAll('[data-c]')) {
    const [a, b] = i.dataset.c.split('.');
    const v = i.type === 'checkbox' ? i.checked : i.value === '' ? undefined : +i.value;
    if (b) {
      o[a] = o[a] || {};
      o[a][b] = b === 'abs' && v !== undefined ? v / 1000 : v;
    } else o[a] = v;
  }
  o.need = $('van').value.split('\n');
  o.map = $('vam').value.split('\n');
  setCrit(o);
};
$('var').onclick = () => setCrit({});
function setCrit(o) {
  CRIT = Engine.criteria(o);
  try {
    const { need, map, ...l } = CRIT;
    localStorage.setItem('pt.crit', JSON.stringify(l));
  } catch {}
  critForm();
  valid = null;
  compareView();
  $('va').scrollIntoView({ behavior: RM ? 'auto' : 'smooth', block: 'start' });
}
$('vae').onclick = (e) => {
  const b = e.target.closest('[data-f]');
  if (!b || !valid) return;
  const k = b.dataset.f;
  const o = {
    a: cA.name,
    b: cB.name,
    at: new Date().toISOString().slice(0, 19).replace('T', ' ') + ' UTC',
    version: VERSION,
    sign: 'PacketTriage ' + VERSION,
  };
  const h = Report.validation(valid, o);
  const [x, ty] =
    k === 'pdf'
      ? [Pdf.from(h, { title: tr('va.rep'), lang: document.documentElement.lang, foot: o.sign }), 'application/pdf']
      : k === 'json'
        ? [Report.json(valid, o), 'application/json']
        : [Report.page(tr('va.rep'), h), 'text/html'];
  save('validation-' + new Date().toISOString().slice(0, 10) + '.' + k, new Blob([x], { type: ty }), b, 'va.' + k);
};

/* ---------- two points of the network ---------- */
let pts = null;
$('cmm').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b || b.dataset.m === cMode) return;
  cMode = b.dataset.m;
  pts = null;
  const demo = (cA && cA.demo) || (cB && cB.demo);
  if (cMode === 'pt' && cA && cA.R.base) cA = null;
  if (demo || (!cA && !cB)) {
    cA = cB = null;
    demoCmp();
  } else compareView();
};
async function demoPts() {
  dc0 = true;
  cA = cB = null;
  pts = null;
  $('cexb').hidden = true;
  try {
    const z = await Twin.twin(await gunzip(raw('before')), {
      off: 1.8,
      go: 0.006,
      back: 0.004,
      loseGo: 0,
      loseBack: 55,
      hops: 2,
      nat: '203.0.113.200',
      mss: 1360,
    });
    if (cMode === 'pt') {
      if ((await put('A', z.a, 'point-a.pcap', true)) && cMode === 'pt') await put('B', z.b, 'point-b.pcap', true);
    }
  } finally {
    dc0 = false;
  }
  if (cMode !== 'pt' && onlyDemo()) demoCmp();
}
REDO.pt = () => pointView();
function pointView() {
  $('cres').hidden = true;
  $('bC').textContent = '';
  const O = $('ptr');
  O.hidden = !cA || !cB;
  if (O.hidden) {
    pts = null;
    return;
  }
  if (!pts || pts.ra !== cA.R || pts.rb !== cB.R) pts = { ra: cA.R, rb: cB.R, ...Engine.points(cA.R, cB.R) };
  const x = pts;
  const S = (t, d, b) =>
    `<section class="pan"><div class="sh"><div><h2>${esc(t)}</h2>${d ? `<p class="mut">${esc(d)}</p>` : ''}</div></div>${b}</section>`;
  if (!x.ok) {
    O.innerHTML = S(tr('pt.no').split('. ')[0] + '.', tr('pt.no').split('. ').slice(1).join('. '), '');
    return;
  }
  const lost = x.ab.lost + x.ba.lost;
  const t = (v) => (v == null ? '–' : ms(v));
  const dir = (l, d) =>
    `<tr class="${d.lost ? 'fail' : 'ok'}"><td><b>${l}</b><td class="num">${nf(d.n)}<td class="num hotv">${nf(d.lost)}${d.n ? ` (${pct(d.lost / d.n)})` : ''}<td class="num">${nf(d.odd)}<td class="num">${t(d.p50)}<td class="num">${t(d.p95)}<td class="num">${t(d.max)}</tr>`;
  const sg = x.seg;
  const tot = sg ? Math.max(1e-9, (sg.near || 0) + sg.mid + sg.far) : 1;
  const chT = (c) =>
    tr(c.k === 'ttl' && !(c.hops > 0) ? 'pt.c.ttl0' : 'pt.c.' + c.k, {
      n: c.hops,
      a: c.a === '' ? (c.from || []).slice(0, 3).join(', ') + ((c.from || []).length > 3 ? '…' : '') : c.a,
      b: c.b,
    });
  const bad = x.rows
    .map((r, i) => [r, i])
    .filter(([r]) => r.lost[0] + r.lost[1])
    .slice(0, 60);
  const show = bad.length ? bad : x.rows.map((r, i) => [r, i]).slice(0, 10);
  O.innerHTML = `<section class="pan" style="padding:20px 19px"><p class="vh ${lost ? 'fail' : 'ok'}">${esc(tr(lost ? 'pt.h.loss' : 'pt.h.ok', { n: lost }))}.</p><p class="mut">${esc(tr('pt.sum', { n: x.convs[0], x: nf(x.nat) }))} ${esc(Math.abs(x.off) < 0.0005 ? tr('pt.clock0') : tr(x.off > 0 ? 'pt.clock' : 'pt.clockn', { t: ms(Math.abs(x.off)) }))} ${x.drift ? esc(tr('pt.drift', { p: nf(Math.abs(x.drift.ppm)), e: nf(x.drift.err), n: nf(x.drift.n), t: ms(x.drift.span) })) + ' ' : ''}${esc(tr(x.two ? 'pt.half' : 'pt.one'))} ${esc(tr('pt.win', { a: ms(x.win[0]), b: ms(x.win[1]) }))}</p></section>
<section class="pan">${tbl(['pt.dir', '#pt.pk', '#pt.lost', '#pt.odd', '#pt.p50', '#pt.p95', '#pt.max'], [dir('A → B', x.ab), dir('B → A', x.ba)])}</section>
${
  sg
    ? S(
        tr('pt.seg'),
        '',
        `<div class="sgb">${[
          ['pt.near', sg.near, 'udp'],
          ['pt.mid', sg.mid, 'slow'],
          ['pt.far', sg.far, 'tcp'],
        ]
          .map(
            ([k, v, c]) =>
              `<div style="flex:${Math.max(0.12, (v || 0) / tot)} 1 0;--c:var(--${c})"><b>${t(v)}</b><small>${esc(tr(k))}</small></div>`,
          )
          .join('')}</div>`,
      )
    : ''
}
${S(
  tr('pt.ch'),
  '',
  x.ch.length
    ? `<ul class="chl">${x.ch
        .slice(0, 20)
        .map(
          (c) =>
            `<li>${esc(chT(c))} <span class="mut">${c.fw === undefined ? '' : c.fw ? 'A → B, ' : 'B → A, '}${esc(tr('pt.nconv', { n: c.n }))}</span></li>`,
        )
        .join('')}</ul>`
    : `<p class="in2 mut">${esc(tr('pt.noch'))}</p>`,
)}
${S(
  tr('pt.rows'),
  '',
  tabl(
    'pt',
    [
      [
        'cv.t',
        ([r]) => {
          const c = cA.R.C[r.a];
          return ipt(c.a, c.cp) + ' ' + ipt(c.b, c.port);
        },
      ],
      ['#pt.lost', ([r]) => r.lost[0] + r.lost[1]],
      ['A → B', ([r]) => r.d[0] && r.d[0].p50, -1],
      ['B → A', ([r]) => r.d[1] && r.d[1].p50, -1],
      [''],
    ],
    show,
    ([r]) => {
      const c = cA.R.C[r.a];
      const d = (z) => (z ? ms(z.p50) + ' / ' + ms(z.p95) : '–');
      return `<tr class="${r.lost[0] + r.lost[1] ? 'fail' : ''}"><td class="wrap mono">${esc(ipt(c.a, c.cp))} → ${esc(ipt(c.b, c.port))}<td class="num hotv">${nf(r.lost[0] + r.lost[1])} / ${nf(r.n[0] + r.n[1])}<td>${d(r.d[0])}<td>${d(r.d[1])}<td><button data-pa="${c.id}">A</button> <button data-pb="${r.b}">B</button></tr>`;
    },
  ),
)}
${
  x.onlyA.length + x.onlyB.length
    ? S(
        tr('pt.only'),
        tr('pt.onlyd'),
        `<div class="two" style="padding:0 17px 14px">${[
          ['pt.onlyA', x.onlyA, cA.R],
          ['pt.onlyB', x.onlyB, cB.R],
        ]
          .map(
            ([k, l, r]) =>
              `<div><h3>${esc(tr(k, { n: l.length }))}</h3>${l
                .slice(0, 12)
                .map((i) => r.C[i])
                .map((c) => `<p class="mono" style="font-size:11px">${esc(c.a)} → ${esc(ipt(c.b, c.port))}</p>`)
                .join('')}</div>`,
          )
          .join('')}</div>`,
      )
    : ''
}`;
}
$('ptr').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  const A = b.dataset.pa !== undefined;
  const c = A ? cA : cB;
  const id = +(A ? b.dataset.pa : b.dataset.pb);
  if (R !== c.R) setCap(c.R, c.name, '');
  setFocus(
    () => {
      const x = c.R.C[id];
      return (A ? 'A: ' : 'B: ') + x.a + ' → ' + ipt(x.b, x.port);
    },
    new Set([id]),
    c.R.C[id].t0,
  );
};

/* ---------- rules ---------- */
let RULES = [];
let ruText = '';
const RUX = `{ "rules": [
  { "name": "Database reached from a workstation",
    "about": "Only the application servers may talk to the databases",
    "severity": "broken",
    "when": { "all": [
      { "field": "port", "op": "in", "value": [5432, 3306, 1433] },
      { "field": "src", "op": "net", "value": "192.168.0.0/16" } ] },
    "check": ["Find who changed the firewall rule"],
    "mitre": ["T1021"] },
  { "name": "One client talks to many servers",
    "severity": "attention",
    "when": { "field": "proto", "value": "TCP" },
    "count": { "by": "src", "distinct": "dst", "min": 8 } }
] }`;
function ruleView() {
  const on = R ? RULES.filter((u) => R.D.some((d) => d.sig === u.id)).length : 0;
  $('rus').textContent = RULES.length ? tr('ru.on', { n: RULES.length, h: nf(on) }) : tr('ru.none');
  $('ruo').disabled = $('rud').disabled = !RULES.length;
  $('ruh').textContent = Engine.RFIELDS.join(', ') + '\n' + Engine.ROPS.join(', ');
  if (document.activeElement !== $('rux') && !$('rux').value) $('rux').value = ruText;
}
function useRules(text, say) {
  const r = text.trim() ? Engine.readRules(text) : { rules: [], bad: [] };
  $('rub').hidden = !r.bad.length;
  if (say) $('rudt').open = true;
  $('rub').innerHTML = r.bad
    .map(
      (b) =>
        `<li>${esc(b.i ? tr('ru.bad', { i: String(b.i), x: b.name || '?', e: tr(b.err[0], b.err[1]) }) : tr(b.err[0], b.err[1]))}</li>`,
    )
    .join('');
  if (!r.rules.length && r.bad.length) return;
  RULES = r.rules;
  ruText = RULES.length ? text : '';
  try {
    if (RULES.length) localStorage.setItem('pt.rules', text);
    else localStorage.removeItem('pt.rules');
  } catch {}
  if (R) {
    Engine.runRules(R, RULES);
    if (sel >= R.D.length) sel = R.priority.order[0] ?? 0;
    pageOfCase();
    findings();
    signatures();
    intel();
    badges();
  }
  ruleView();
  if (say && RULES.length) log('lg.rules', { n: RULES.length });
}
$('rug').onclick = () => useRules($('rux').value, 1);
$('ruf').onclick = () => $('rui').click();
$('rui').onchange = async (e) => {
  const f = e.target.files[0];
  e.target.value = '';
  if (!f || f.size > 2e6) return;
  $('rux').value = await f.text();
  useRules($('rux').value, 1);
};
$('rue').onclick = () => {
  $('rux').value = RUX;
  $('rux').focus();
};
$('ruo').onclick = () => {
  $('rux').value = '';
  useRules('');
};
$('rud').onclick = (e) =>
  save('packettriage-rules.json', new Blob([ruText], { type: 'application/json' }), e.target, 'ru.save');

/* ---------- logs of other tools, and flows seen in the capture ---------- */
let LOGS = [];
let loMsg = [];
let loAl = false;
const matched = (l) => {
  if (l.m && l.r === R) return l.m;
  l.r = R;
  return (l.m = Engine.matchLog(R, l.list));
};
function logEvents() {
  const o = [];
  for (const l of LOGS) {
    matched(l);
    for (const e of l.list) {
      if (e.sv && o.length < 500 && e.r > -86400 && e.r < R.stats.dur + 86400) {
        o.push({
          k: 'l:' + l.fmt + '|' + e.t + '|' + e.ti + '|' + e.src + '|' + e.dst,
          t: e.r,
          te: e.r,
          sev: ['', 'crit', 'warn', 'info'][e.sv],
          title: l.fmt.split(' ')[0] + ': ' + e.ti,
          why: [e.src + (e.sp ? ':' + e.sp : '') + ' → ' + e.dst + (e.dp ? ':' + e.dp : ''), e.d]
            .filter(Boolean)
            .join('. '),
          ws: '',
          log: e,
          att: '',
        });
      }
    }
  }
  return o;
}
function logsV() {
  const fl = R.cap.flows;
  $('lox').hidden = !LOGS.length;
  $('los').textContent =
    [
      ...LOGS.map((l) => {
        const m = matched(l);
        return (
          tr('lo.read', { f: l.name, n: l.list.length, k: l.fmt, m: nf(m.n) }) +
          (l.bad ? ' ' + tr('lo.bad', { n: l.bad }) : '') +
          (l.more ? ' ' + tr('lo.more', { n: l.more }) : '') +
          (l.list.length && !m.n && l.list.every((e) => e.r < -60 || e.r > R.stats.dur + 60) ? ' ' + tr('lo.off') : '')
        );
      }),
      ...loMsg.map((x) => tr(...x)),
    ].join(' ') || tr('lo.hint');
  const A = LOGS.flatMap((l) => l.list.map((e) => [l, e]))
    .filter((x) => !loAl || x[1].sv)
    .sort((a, b) => a[1].t - b[1].t);
  const has = LOGS.some((l) => l.list.some((e) => e.sv));
  if (!A.length && !loAl && !fl) return '';
  return (
    (LOGS.length
      ? `${has ? `<div class="acts"><div class="seg" role="group"><button data-lo="" aria-pressed="${!loAl}">${esc(tr('f.all'))}</button><button data-lo="1" aria-pressed="${loAl}">${esc(tr('lo.alert'))}</button></div></div>` : ''}${tabl('ld', [['ld.t', (x) => x[1].r], ['lo.src', (x) => x[0].fmt.split(' ')[0] + ' ' + x[1].k], ['lo.what', (x) => x[1].ti], ['lo.who', (x) => x[1].src + ' ' + x[1].dst], ['']], A, ([l, e]) => `<tr class="${['', 'fail', 'warn', 'info'][e.sv]}"><td>${esc(sec(e.r))}<small class="mono">${I18N.iso(e.t).slice(0, 19).replace('T', ' ')}</small><td>${esc(l.fmt.split(' ')[0])}<small>${esc(e.k)}</small><td class="wrap">${e.sv ? `<b class="hotv">${esc(e.ti)}</b>` : esc(e.ti)}<small>${esc(e.d)}</small><td class="wrap mono">${esc(e.src)}${e.sp ? ':' + e.sp : ''} → ${esc(e.dst)}${e.dp ? ':' + e.dp : ''}<td>${e.conv >= 0 ? `<button data-lad="${e.conv}">${esc(tr('px.convo'))}</button>` : `<small>${esc(tr('lo.nomatch'))}</small>`}</tr>`, 'lo.none', sN)}${more(A.length, sN)}`
      : '') +
    (fl
      ? `<h3 class="in2">${esc(tr('fw.t'))}</h3><p class="in2 mut">${esc(tr('fw.d', { n: fl.list.length + fl.more, x: [...new Set(fl.list.map((f) => f.x))].slice(0, 4).join(', ') || '?' }))}${fl.wait ? ' ' + esc(tr('fw.wait', { n: fl.wait })) : ''}</p>${tabl(
          'fw',
          [
            ['pk.src', (f) => ipt(f.src, f.sp)],
            ['pk.dst', (f) => ipt(f.dst, f.dp)],
            ['f.proto', (f) => f.pn],
            ['#cv.pk', (f) => f.n],
            ['#cv.vol', (f) => f.bytes],
            ['cv.start', (f) => (f.t0 > 1e6 ? f.t0 : null)],
            ['#cv.dur', (f) => Math.max(0, f.t1 - f.t0)],
            ['fw.exp', (f) => f.x],
          ],
          [...fl.list].sort((a, b) => b.bytes - a.bytes),
          (f) =>
            `<tr><td class="mono">${esc(ipt(f.src, f.sp))}<td class="mono">${esc(ipt(f.dst, f.dp))} <span class="mut">${esc(svc(f.dp) || '')}</span><td>${esc({ 1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 58: 'ICMPv6' }[f.pn] || String(f.pn))}<td class="num">${nf(f.n)}<td class="num">${size(f.bytes)}<td class="mono">${f.t0 > 1e6 ? I18N.iso(f.t0).slice(0, 19).replace('T', ' ') : '–'}<td class="num">${ms(Math.max(0, f.t1 - f.t0))}<td class="mono">${esc(f.x)} <small>v${f.v}</small></tr>`,
          'lo.none',
          sN,
        )}${more(fl.list.length, sN)}`
      : '')
  );
}
// the first example comes with a list of indicators and the alerts of a sensor, which leave with it. What the person loaded stays
function demoWith(key) {
  if (IO && IO.demo) IO = null;
  LOGS = LOGS.filter((l) => !l.demo);
  if (key !== 'company') return;
  const [a, b] = Object.keys(DEMO);
  if (!IO) IO = { ...Engine.readIoc(DEMO[a]), name: a, sha: Hash.text(DEMO[a]), demo: 1 };
  if (!LOGS.length) LOGS.push({ ...Engine.readLog(DEMO[b], b), name: b, demo: 1 });
}
$('loo').onclick = () => $('lof').click();
$('lox').onclick = () => {
  LOGS = [];
  loMsg = [];
  loAl = false;
  intel();
};
$('lof').onchange = async (e) => {
  const F = [...e.target.files];
  e.target.value = '';
  loMsg = [];
  for (const f of F) {
    if (f.size > 3e8) {
      loMsg.push(['lo.big', { f: f.name }]);
      continue;
    }
    let b = f;
    if (/\.gz$/i.test(f.name)) {
      try {
        b = await new Response(f.stream().pipeThrough(new DecompressionStream('gzip'))).blob();
      } catch {}
    }
    const l = Engine.readLog(await b.text(), f.name.replace(/\.gz$/i, ''));
    if (!l || !l.list.length) {
      loMsg.push(['lo.no', { f: f.name }]);
      continue;
    }
    LOGS.push({ ...l, name: f.name });
    log('lg.logs', { x: f.name, n: l.list.length });
  }
  sN = 100;
  intel();
};
$('scb').addEventListener('click', (e) => {
  const b = e.target.closest('[data-lo]');
  if (b) {
    loAl = !!b.dataset.lo;
    security();
  }
});

/* ---------- country and network of the external addresses ---------- */
// GEO is in order of priority. The database that comes with the page (own) stays last: it only fills what the opened ones leave empty
let GEO = [];
let geoF = null;
let geoBad = '';
let geoNo = 0;
const CREDIT = [
  [/dbip|db-ip/i, 'DB-IP', 'https://db-ip.com/'],
  [/geolite|geoip2|maxmind/i, 'MaxMind GeoLite2', 'https://www.maxmind.com/'],
  [/ipinfo/i, 'IPinfo', 'https://ipinfo.io/'],
];
const credit = (g) => CREDIT.find((c) => c[0].test(g.type + ' ' + g.nm));
const extLink = (u, t) => `<a href="${u}" target="_blank" rel="noopener noreferrer">${esc(t)}</a>`;
const geoBy = () =>
  [
    ...new Map(
      GEO.map(credit)
        .filter(Boolean)
        .map((c) => [c[1], c]),
    ).values(),
  ]
    .map((c) => tr('gm.by', { x: '\u0001' }).split('\u0001').map(esc).join(extLink(c[2], c[1])) + '.')
    .join(' ');
const geoOf = (ip) => (geoF && Engine.scope(ip) === 'public' ? geoF(ip) : null);
const cName = (() => {
  let d = null;
  let l = '';
  return (c) => {
    try {
      if (l !== I18N.locale) {
        d = new Intl.DisplayNames([I18N.locale], { type: 'region' });
        l = I18N.locale;
      }
      return d.of(c);
    } catch {
      return c;
    }
  };
})();
const geoText = (ip) => {
  const g = geoOf(ip);
  if (!g) return `<small>${esc(tr('geo.none'))}</small>`;
  const c = g.cc ? (/^[A-Z]{2}$/.test(g.cc) ? cName(g.cc) : g.cc) : g.country;
  return (
    esc([g.city, c].filter(Boolean).join(', ')) +
    (g.asn || g.org ? `<small>${esc([g.asn && 'AS' + g.asn, g.org].filter(Boolean).join(' '))}</small>` : '')
  );
};
function geoBar() {
  $('ges').innerHTML =
    esc(
      (geoBad ? tr('geo.bad', { x: geoBad }) + ' ' : '') +
        (GEO.length
          ? tr('geo.on', { x: GEO.map((g) => g.nm + (g.own ? ' (' + I18N.date(g.built) + ')' : '')).join(', ') }) + '. '
          : tr('geo.d')),
    ) + geoBy();
  $('gex').hidden = !GEO.length;
  $('geow').hidden = !noOwn();
}
// the answers are kept by address, so every change in the databases starts them again
function geoSet(L) {
  GEO = L;
  geoF = L.length ? Engine.mergeGeo(L) : null;
  security();
  Atlas.refresh();
  Inv.refresh();
}
const geoDrop = (i) => geoSet(GEO.filter((g, k) => k !== i));
const geoMove = (i) => {
  const L = [...GEO];
  L.splice(i - 1, 0, ...L.splice(i, 1));
  geoSet(L);
};
$('geo').onclick = () => $('gef').click();
$('gex').onclick = () => {
  geoNo++;
  geoBad = '';
  Atlas.reading('');
  geoSet([]);
};
$('geow').onclick = () => geoOwn();
const noOwn = () => !!GEODB[0] && !GEO.some((g) => g.own);
async function geoOwn() {
  if (!noOwn()) return;
  const me = geoNo;
  const L = [];
  for (const s of GEODB) {
    try {
      const z = Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
      const g = Engine.unpackGeo(await gunzip(z));
      g.nm = g.type;
      if (globalThis.crypto && crypto.subtle) {
        g.sha = [...new Uint8Array(await crypto.subtle.digest('SHA-256', z))]
          .map((x) => x.toString(16).padStart(2, '0'))
          .join('');
      }
      L.push(g);
    } catch (e) {
      console.warn(e);
    }
  }
  if (me === geoNo && noOwn()) geoSet([...GEO, ...L]);
}
async function geoAdd(F) {
  geoBad = '';
  const me = geoNo;
  for (const f of F) {
    Atlas.reading(f.name);
    let g = null;
    if (f.size < 1.5e9) {
      try {
        const u = new Uint8Array(await f.arrayBuffer());
        g = Engine.readMmdb(u) || Engine.geoTable(await Job.table(u));
        if (g && globalThis.crypto && crypto.subtle) {
          crypto.subtle.digest('SHA-256', u).then(
            (h) => {
              g.sha = [...new Uint8Array(h)].map((x) => x.toString(16).padStart(2, '0')).join('');
            },
            () => {},
          );
        }
      } catch (e) {
        console.warn(e);
      }
    }
    if (me !== geoNo) return; // removed while it was being read
    if (g) {
      g.nm = f.name;
      log('lg.geo', { x: f.name });
      geoSet([...GEO.filter((x) => x.nm !== f.name && !x.own), g, ...GEO.filter((x) => x.own)]);
    } else geoBad = f.name;
  }
  Atlas.reading('');
  security();
}
$('gef').onchange = (e) => {
  const F = [...e.target.files];
  e.target.value = '';
  geoAdd(F);
};

/* ---------- texts of these views ---------- */
function toolTexts() {
  critForm();
  knownView();
  slotNames();
  setCx(cxV);
  ruleView();
  if (R) {
    const v = $('iff').value;
    if (!$('iff').hidden) {
      $('iff').options[0].textContent = tr('px.anyif');
      $('iff').value = v;
    }
    drawMore();
  }
  if (XP && $('xpd').open) drawXp();
  $('aL').title = $('bL').title = tr('bl.d');
}
/* ---------- what the person knows about the network ----------
   The networks of the company and the known tools (src/known.js). They stay in this browser, and a change reads the capture again. */
function knownView() {
  const k = Engine.readKnown(KNOWN);
  const n = k.nets.length + k.tools.length;
  $('kns').textContent = n ? tr('kn.on', { n: k.nets.length, m: k.tools.length }) : tr('kn.none');
  $('kno').disabled = !KNOWN;
  if (document.activeElement !== $('knx') && !$('knx').value) $('knx').value = KNOWN;
}
async function useKnown(text) {
  const bad = Engine.readKnown(text).bad;
  $('knb').hidden = !bad.length;
  $('knb').innerHTML = bad.map((b) => `<li>${esc(tr('kn.bad', { n: String(b.line), x: b.text }))}</li>`).join('');
  if (bad.length) return;
  KNOWN = text.trim() ? text : '';
  try {
    if (KNOWN) localStorage.setItem('pt.known', KNOWN);
    else localStorage.removeItem('pt.known');
  } catch {}
  Engine.setHome(Engine.readKnown(KNOWN));
  knownView();
  const src = R && SRCS.get(R);
  if (src && (await tryLoad(src, name, exKey, bmCut(R.cap)))) log('lg.known', {});
}
// from a case or a machine: the line is started, and the person says what it is
const ROLE_OF_SIG = (sig) =>
  /^(scan|arp-scan|web-|brute)/.test(sig || '')
    ? 'scanner'
    : /^(exfil|odd-up|stage-out|smb-mass)/.test(sig || '')
      ? 'backup'
      : /^(beacon|far-calls|raw-ip|agent)/.test(sig || '')
        ? 'monitor'
        : 'admin';
function knownAdd(ip, sig) {
  go('assets');
  $('kndt').open = true;
  const x = $('knx');
  if (!x.value) x.value = KNOWN;
  if (ip && !Engine.readKnown(x.value).tools.some((t) => t.v === ip)) {
    x.value = (x.value.trim() ? x.value.trimEnd() + '\n' : '') + ROLE_OF_SIG(sig) + ' ' + ip + ' ';
  }
  $('kn').scrollIntoView({ block: 'start', behavior: RM ? 'auto' : 'smooth' });
  x.focus({ preventScroll: true });
  x.selectionStart = x.selectionEnd = x.value.length;
}
$('kng').onclick = () => useKnown($('knx').value);
$('kno').onclick = () => {
  $('knx').value = '';
  useKnown('');
};
function boot() {
  knownView();
  try {
    const t = localStorage.getItem('pt.rules');
    if (t) {
      $('rux').value = t;
      useRules(t);
    }
  } catch {}
}

/* ---------- installed as an app: only in a hosted copy that was built for it ---------- */
{
  const m = document.querySelector('link[rel=manifest]');
  let ask = null;
  if (m && /^https?:$/.test(location.protocol)) {
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker
        .register(new URL('sw.js', m.href))
        .catch((e) => console.info('offline use is not available:', e.message));
    }
    addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      ask = e;
      $('ins').hidden = false;
    });
    addEventListener('appinstalled', () => {
      ask = null;
      $('ins').hidden = true;
    });
    $('ins').onclick = async () => {
      if (!ask) return;
      ask.prompt();
      await ask.userChoice;
      ask = null;
      $('ins').hidden = true;
    };
    if ('launchQueue' in window) {
      launchQueue.setConsumer(async (p) => {
        if (p.files && p.files.length) fromFile(await Promise.all(p.files.map((f) => f.getFile())));
      });
    }
  }
} // a capture opened from the file manager
