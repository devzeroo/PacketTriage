/* ---------- Strings: every text of the capture, once each ----------
   It is the second half of Search: there the person knows what to look for, here the capture says what it has. The list comes from strings.js, in one
   reading of its own. What looks like a password, a key or a cookie is covered until the person asks, one line at a time, and it goes covered to the .csv.
   Nothing of this list goes to a report, to the case record or to Flima AI. */
const xsGot = new WeakMap();
const xsOpen = new Set();
const xsMore = new Set();
let xsOn = false;
let xsJob = null;
let xsSay = null;
let xsK = '';
let xsP = '';
let xsC = -1;
let xsN = 100;
const XSCLIP = 300;
const xsTidy = (s) =>
  s
    .replace(/\r\n|[\r\n]/g, '↵')
    .replace(/\t/g, ' ')
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2028\u2029\u2060-\u2069\ufeff\ufffd]+/g, '·');
// a text with the ranges of h covered
const xsCover = (s, h, dots = DOTS) => {
  let o = '';
  let at = 0;
  for (const [a, b] of h) {
    o += xsTidy(s.slice(at, a)) + dots;
    at = b;
  }
  return o + xsTidy(s.slice(at));
};
const xsHides = (g) => g.h.length || g.d.some((d) => d.h.length);
const xsProto = (c) => svc(c.bp) || svc(c.ap) || c.p;
// who said it, and to whom. k: as in g.c
const xsEnds = (x, k) => {
  const c = x.convs[k >> 1];
  const E = [endp(c.a, c.ap), endp(c.b, c.bp)];
  return c.a ? E[k & 1] + ' → ' + E[1 - (k & 1)] : c.p;
};
// what the filters need is made once: the rank of the kinds, the texts in small letters and the names of the conversations
function xsReady(x) {
  if (x.ready) return x;
  const rank = (g) => (g.k.length ? Engine.KINDS.indexOf(g.k[0]) : 99);
  for (const L of [x.L, x.Q]) {
    L.forEach((g) => {
      g.low = (g.s + (g.d.length ? '\n' + g.d.map((d) => d.t || d.f).join('\n') : '')).toLowerCase();
    });
  }
  x.L.sort((a, b) => rank(a) - rank(b) || a.i - b.i);
  x.Q.sort((a, b) => b.n - a.n || a.i - b.i);
  x.L.concat(x.Q).forEach((g, i) => (g.id = i));
  x.all = x.L.concat(x.Q);
  for (const c of x.convs) {
    c.pr = xsProto(c);
    c.low = [c.a, endp(c.a, c.ap), whoIs(c.a), c.b, endp(c.b, c.bp), whoIs(c.b), c.pr].join('\n').toLowerCase();
  }
  x.wide = x.all.some((g) => g.nc > g.c.length / 2);
  x.ready = 1;
  return x;
}
const xsHas = (g, C) => {
  for (let k = 0; k < g.c.length; k += 2) if (C.has(g.c[k] >> 1)) return true;
  return false;
};
// the conversations that the filters let pass, or null for all
function xsConvs(x) {
  if (xsC >= 0) return new Set([xsC >> 1]);
  const q = $('xsh').value.trim().toLowerCase();
  if (!q && !xsP) return null;
  const S = new Set();
  x.convs.forEach((c, i) => {
    if ((!xsP || c.pr === xsP) && (!q || c.low.includes(q))) S.add(i);
  });
  return S;
}
// before the choice of a kind, so that each kind can say how many it has
function xsPass(x) {
  const q = $('xsq').value.trim().toLowerCase();
  const m = +$('xsm').value;
  const C = xsConvs(x);
  const f = (g) => (g.len || g.s.length) >= m && (!q || g.low.includes(q)) && (!C || xsHas(g, C));
  return [x.L.filter(f), x.Q.filter(f)];
}
const xsPick = ([L, Q], k) =>
  k === 'noise' ? Q : k === 'rest' ? L.filter((g) => !g.k.length) : k ? L.filter((g) => g.k.includes(k)) : L;
async function xsScan() {
  const r = R;
  const src = SRCS.get(r);
  if (!src || xsJob) return;
  xsSay = null;
  const j = (xsJob = Job.strings({ src, opt: flOpt() }, (p) => {
    j.p = p;
    xsLine();
  }));
  stringTab();
  let x = null;
  let bad = 0;
  try {
    x = await j.done;
  } catch (e) {
    console.warn(e);
    bad = 1;
  }
  if (xsJob === j) xsJob = null;
  if (r !== R) return;
  if (x) {
    xsGot.set(r, x);
    log('lg.strings', { n: x.L.length });
  } else xsSay = [bad ? 'xs.bad' : 'xs.halt', {}, bad];
  stringTab();
}
function xsLine() {
  const p = xsJob ? Math.round((xsJob.p || 0) * 100) : 0;
  $('xsp').hidden = !xsJob;
  $('xspt').textContent = xsJob ? tr('xs.run', { p }) : '';
  $('xspb').firstElementChild.style.width = p + '%';
  $('xspb').setAttribute('aria-valuenow', p);
}
function xsReset() {
  xsOpen.clear();
  xsMore.clear();
  if (xsJob) xsJob.stop();
  xsJob = xsSay = null;
  xsK = xsP = '';
  xsC = -1;
  xsN = 100;
  $('xsq').value = $('xsh').value = '';
  $('xsm').value = '4';
}
function xsText(g) {
  const on = xsOpen.has(g.id);
  const all = xsMore.has(g.id);
  const t = on ? xsTidy(g.s) : xsCover(g.s, g.h);
  const cut = !all && t.length > XSCLIP;
  const v = Engine.VIAS.filter((n, i) => i && g.v & (1 << i));
  return `<span class="mono">${esc(cut ? t.slice(0, XSCLIP) + '…' : t)}</span>${cut ? ` <button class="lk" data-all>${esc(tr('xs.all'))}</button>` : ''}${g.len ? `<small>${esc(tr('xs.long', { n: g.len, m: g.s.length }))}</small>` : ''}${g.d
    .map(
      (d) =>
        `<span class="xsd"><b>${esc(tr('xs.dec'))}</b> ${d.f ? esc(tr('xs.file', { x: tr('fl.t.' + d.f) })) : `<span class="mono">${esc(clip(on ? xsTidy(d.t) : xsCover(d.t, d.h), all ? 1000 : XSCLIP))}</span>`}</span>`,
    )
    .join(
      '',
    )}${xsHides(g) ? ` <button class="lk" data-pw aria-pressed="${on}">${esc(tr(on ? 'cr.hide' : 'cr.show'))}</button>` : ''}${v.length ? `<small>${esc(v.map((n) => tr(n === 'utf16' ? 'sr.h.utf16' : 'sr.v.' + n)).join(' · '))}</small>` : ''}`;
}
function xsWhere(x, g) {
  if (g.nc === 1) {
    return `<span class="mono">${esc(xsEnds(x, g.c[0]))}</span><small>${esc(xsSub(x.convs[g.c[0] >> 1]))}</small>`;
  }
  const on = xsMore.has('c' + g.id);
  return `<button class="lk" data-cvs aria-expanded="${on}">${esc(tr('xs.convs', { n: g.nc }))}</button>${
    on
      ? `<ul class="xsc">${Array.from({ length: Math.min(20, g.c.length / 2) }, (_, k) => {
          return `<li><button class="lk mono" data-one="${g.c[k * 2]}" title="${esc(tr('xs.only'))}">${esc(xsEnds(x, g.c[k * 2]))}</button> <button class="lk" data-pk="${g.c[k * 2 + 1]}">${esc(tr('sr.pk', { n: g.c[k * 2 + 1] }))}</button></li>`;
        }).join(
          '',
        )}${g.nc > 20 ? `<li class="mut">${esc(tr('xs.morec', { n: g.nc - 20 }))}</li>` : ''}</ul><button class="lk" data-see>${esc(tr('sr.see'))}</button>`
      : `<small>${esc(xsEnds(x, g.c[0]))}…</small>`
  }`;
}
const xsSub = (c) => [c.pr, whoIs(c.b) || whoIs(c.a)].filter(Boolean).join(' · ');
function stringTab() {
  if (!R) return;
  $('srw')
    .querySelectorAll('button')
    .forEach((b) => b.setAttribute('aria-pressed', (b.dataset.v === 'strings') === xsOn));
  $('srb').hidden = xsOn;
  $('xs').hidden = !xsOn;
  if (!xsOn) return;
  const text = !R.cap.files.length;
  const src = SRCS.get(R);
  if (!xsGot.has(R) && !xsJob && !xsSay && !text && srcSize(src) <= FLAUTO) return void xsScan();
  const x = xsGot.get(R);
  xsLine();
  $('xsw').hidden = !!x || !!xsJob;
  $('xsw').innerHTML =
    x || xsJob
      ? ''
      : `<p class="${xsSay && xsSay[2] ? 'fail' : ''}">${esc(text ? tr('ct.text') : xsSay ? tr(...xsSay) : tr('xs.big', { b: srcSize(src) }))}</p>${text ? '' : `<button class="pri" data-xgo>${esc(tr('xs.go'))}</button>`}`;
  $('xsbd').hidden = !x;
  if (!x) return;
  xsReady(x);
  // the protocols of this capture
  const pr = new Map();
  for (const c of x.convs) pr.set(c.pr, (pr.get(c.pr) || 0) + 1);
  $('xspr').innerHTML =
    `<option value="">${esc(tr('f.anyproto'))}</option>` +
    [...pr]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 40)
      .map(([k]) => `<option>${esc(k)}</option>`)
      .join('');
  $('xspr').value = xsP;
  const A = xsPass(x);
  $('xsk').innerHTML = ['', ...Engine.KINDS, 'rest', 'noise']
    .map((k) => [k, xsPick(A, k).length])
    .filter(([k, n]) => !k || n || k === xsK)
    .map(
      ([k, n]) =>
        `<button data-k="${k}" aria-pressed="${k === xsK}">${esc(tr('xs.k.' + (k || 'all')))} <b>${nf(n)}</b></button>`,
    )
    .join('');
  const S = xsPick(A, xsK);
  $('xsn').textContent = [
    tr('xs.sum', { n: x.L.length, m: x.total }),
    S.length !== x.L.length ? tr('xs.shown', { n: S.length }) : '',
  ]
    .filter(Boolean)
    .join(' ');
  $('xscv').hidden = xsC < 0;
  if (xsC >= 0) $('xscvt').textContent = tr('xs.in', { x: xsEnds(x, xsC).replace('→', '↔') });
  $('xsnz').hidden = xsK !== 'noise';
  $('xscsv').disabled = !S.length;
  $('xstb').innerHTML = S.length
    ? tabl(
        'xs',
        [
          ['xs.h.s', (g) => g.s],
          ['xs.h.k', (g) => (g.k.length ? Engine.KINDS.indexOf(g.k[0]) : 99)],
          ['#xs.h.n', (g) => g.n],
          ['xs.h.c', (g) => g.nc, -1],
          ['xs.h.t', (g) => g.t],
          [''],
        ],
        S,
        (g) =>
          `<tr data-n="${g.id}"><td class="srx xsx">${xsText(g)}<td class="xsg">${g.k.map((k) => `<span class="tg${k === 'key' || k === 'cmd' ? ' warn' : ' n'}">${esc(tr('xs.g.' + k))}</span>`).join(' ') || '<span class="mut">–</span>'}<td class="num">${nf(g.n)}<td class="wrap">${xsWhere(x, g)}<td class="flac" title="${esc(utc(g.t))}">${I18N.fix(Math.max(0, g.t), 3)} s<td class="flac"><button data-pk="${g.i}">${esc(tr('sr.pk', { n: g.i }))}</button> <button class="lk" data-cv>${esc(tr('sr.cv'))}</button>${xsHides(g) ? '' : ` <button class="lk" data-find title="${esc(tr('xs.findt'))}">${esc(tr('xs.find'))}</button>`}</tr>`,
        'xs.no',
        xsN,
      ) + more(S.length, xsN)
    : `<p class="vtout">${esc(tr(x.L.length ? 'xs.no' : 'xs.none'))}</p>`;
  $('xsft').innerHTML = [
    x.over ? tr('xs.over', { n: x.over, k: nf(x.full[0]), m: nf(x.full[1]) }) : '',
    x.blind ? tr('sr.blind', { n: x.blind }) : '',
    x.wide && xsConvs(x) ? tr('xs.wide') : '',
  ]
    .filter(Boolean)
    .map((t) => `<p class="vtout mut">${esc(t)}</p>`)
    .join('');
  $('xstl').innerHTML = ctTls();
}
REDO.xs = () => stringTab();
const xsCsv = (x, S) =>
  csv([
    [
      'text',
      'kinds',
      'decoded_base64',
      'times',
      'conversations',
      'length',
      'covered',
      'found_in',
      'first_packet',
      'time_utc',
      'protocol',
      'source',
      'source_port',
      'destination',
      'destination_port',
    ],
    ...S.map((g) => {
      const c = x.convs[g.c[0] >> 1];
      const E = [
        [c.a, c.ap],
        [c.b, c.bp],
      ];
      return [
        xsCover(g.s, g.h, '***'),
        g.k.join(' '),
        g.d.map((d) => (d.f ? 'file: ' + d.f : xsCover(d.t, d.h, '***'))).join(' | '),
        g.n,
        g.nc,
        g.len || g.s.length,
        xsHides(g) ? 'yes' : 'no',
        Engine.VIAS.filter((n, i) => g.v & (1 << i)).join(' '),
        g.i,
        x.t0 > 1e8 ? I18N.iso(x.t0 + g.t) : '',
        c.p,
        ...E[g.c[0] & 1],
        ...E[1 - (g.c[0] & 1)],
      ];
    }),
  ]);
$('srw').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  xsOn = b.dataset.v === 'strings';
  searchTab();
};
$('xsk').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  xsK = b.dataset.k;
  xsN = 100;
  stringTab();
  const f = $('xsk').querySelector(`[data-k="${xsK}"]`);
  if (f) f.focus({ preventScroll: true });
};
{
  let t = 0;
  $('xsq').oninput = $('xsh').oninput = () => {
    clearTimeout(t);
    t = setTimeout(() => {
      xsN = 100;
      stringTab();
    }, 180);
  };
}
$('xspr').onchange = (e) => {
  xsP = e.target.value;
  xsN = 100;
  stringTab();
};
$('xsm').onchange = () => {
  xsN = 100;
  stringTab();
};
$('xscvx').onclick = () => {
  xsC = -1;
  stringTab();
};
$('xsx').onclick = () => {
  if (xsJob) xsJob.stop();
};
$('xsw').onclick = (e) => {
  if (e.target.closest('[data-xgo]')) xsScan();
};
$('xscsv').onclick = (e) => {
  const x = xsGot.get(R);
  save(
    plainName() + '-strings.csv',
    new Blob([xsCsv(x, xsPick(xsPass(x), xsK))], { type: 'text/csv' }),
    e.currentTarget,
    'sr.csv',
  );
};
$('xstb').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.more !== undefined) {
    xsN += 300;
    return stringTab();
  }
  const t = b.closest('tr[data-n]');
  const g = t && xsGot.get(R).all[t.dataset.n];
  if (!g) return;
  const D = b.dataset;
  const flip = (S, k) => {
    if (!S.delete(k)) S.add(k);
    // only this line changes: the list keeps its place, and the button its focus
    const at = [...t.querySelectorAll('button')].indexOf(b);
    if (k === g.id) t.querySelector('.xsx').innerHTML = xsText(g);
    else t.children[3].innerHTML = xsWhere(xsGot.get(R), g);
    const f = t.querySelectorAll('button')[at];
    if (f) f.focus({ preventScroll: true });
  };
  if (D.pk !== undefined) toPack(+D.pk);
  else if (D.cv !== undefined) toConv(g.i);
  else if (D.pw !== undefined) {
    if (!xsOpen.has(g.id)) log('lg.xsseen', { n: g.i });
    flip(xsOpen, g.id);
  } else if (D.all !== undefined) flip(xsMore, g.id);
  else if (D.cvs !== undefined) flip(xsMore, 'c' + g.id);
  else if (D.one !== undefined) {
    xsC = +D.one;
    xsN = 100;
    stringTab();
  } else if (D.see !== undefined) {
    const S = convsOf(g.c.filter((v, k) => k & 1));
    if (S.size) setFocus(() => tr('sr.foc'), S, Math.max(0, g.t));
  } else if (D.find !== undefined) {
    // every time it crossed, with what is around it: the other half of this screen. Lines of base64 were put together, so only the first is looked for
    xsOn = false;
    srMode = 'text';
    $('srq').value = /\s/.test(g.s) ? g.s.slice(0, 200) : g.s.slice(0, 60);
    $('srcs').checked = true;
    srRun();
    $('srq').focus();
  }
};
