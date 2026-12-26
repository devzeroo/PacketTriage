/* ---------- VirusTotal: this page cannot connect to anything, and goes on like that. A small page apart (src/vt.html), loaded only when the
   person asks for a check, receives the key and what was marked here, and nothing else. ---------- */
const VT = new Map();
const vtSel = new Set();
let vtL = [];
let vtFor = null;
let vtF = null;
let vtAt = null;
let vtJob = null;
let vtQ = null;
let vtSay = null;
function vtKey() {
  for (const s of ['localStorage', 'sessionStorage']) {
    try {
      const k = window[s].getItem('pt.vt');
      if (/^[0-9a-f]{64}$/.test(k || '')) return k;
    } catch {}
  }
  return vtKey.mem || '';
} // memory, when the browser does not let the page save
const VTIN =
  /(^|\.)(local|lan|internal|intranet|home|corp|private|localdomain|localhost|arpa|test|example|invalid|onion|example\.(com|net|org))$/;
const vtName = (s) => {
  s = String(s || '')
    .toLowerCase()
    .replace(/\.$/, '');
  return s.length < 254 &&
    /^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(s) &&
    !VTIN.test(s)
    ? s
    : '';
};
const vtIp = (ip) => (ip && Engine.scope(ip) === 'public' ? Engine.normIp(ip) : '');
const vtUrl = () => {
  const m = document.querySelector('link[rel=manifest]');
  return new URL('vt/', m && /^http/.test(location.protocol) ? m.href : 'https://packettriage.com/app/');
}; // a hosted copy has it beside; a file on the disk uses the one of the site
// what is worth asking first, and why. The points only put the list in order
function vtList() {
  const U = R.hunt;
  const L = new Map();
  const put = (k, v) => {
    if (!v) return null;
    let o = L.get(v);
    if (!o) L.set(v, (o = { k, v, s: 0, n: 0, why: new Map() }));
    return o;
  };
  const why = (o, s, w, p) => {
    if (o && !o.why.has(w)) {
      o.why.set(w, p || {});
      o.s += s;
    }
  };
  const COMMON = new Set([53, 80, 123, 443, 853, 5228]);
  for (const x of U.ext) {
    for (const o of [put('ip', vtIp(x.ip)), put('dom', vtName(x.nm))]) {
      if (o) {
        o.n += x.up + x.dn;
        if (x.up > 1e6 && x.up > 2 * x.dn) why(o, 20, 'up', { n: x.up });
        if (o.k === 'ip') {
          if (x.inn) why(o, 12, 'in');
          else {
            const p = x.p.find((p) => !COMMON.has(p));
            if (p) why(o, 8, 'port', { p: String(p) });
          }
        }
      }
    }
  }
  for (const x of U.names) {
    const o = put('dom', vtName(x.base));
    if (o && x.why.length) why(o, 35 + 5 * x.why.length, 'dn');
    if (o && x.nx && x.nx >= x.n) o.nx = 1;
  }
  for (const x of U.beacons) {
    if (x.out) for (const o of [put('ip', vtIp(x.b)), put('dom', vtName(x.nm))]) why(o, 40, 'be', { g: x.gap });
  }
  for (const d of R.D.filter((d) => isSec(d) && !/^(host-risk|peer-odd)$/.test(d.sig)).sort(
    (a, b) => a.convs.size - b.convs.size,
  )) {
    for (const i of d.convs) {
      const c = R.C[i];
      for (const o of [L.get(Engine.normIp(c.a)), L.get(Engine.normIp(c.b)), L.get(vtName(c.sni || c.nm))]) {
        why(o, d.sev === 'crit' ? 70 : 50, d.sev === 'crit' ? 'crit' : 'sec', { x: I18N.sig(d.sig).n });
      }
    }
  }
  for (const h of ioH) {
    why(h.k === 'ip' ? put('ip', vtIp(h.v)) : h.k === 'dom' ? put('dom', vtName(h.v)) : null, 100, 'ioc');
  }
  for (const o of L.values()) {
    if (o.nx && !o.why.has('ioc')) {
      o.s = Math.min(o.s, 30);
      o.why.set('nx', {});
    }
  } // nobody got there: the ones that answered come first
  const out = [...L.values()].sort((a, b) => b.s - a.s || b.n - a.n).slice(0, 500);
  for (const o of out) {
    o.p = o.s >= 40 ? 3 : o.s >= 12 ? 2 : 1;
    if (!o.why.size) o.why.set(...(o.n ? ['vol', { n: o.n }] : ['seen', {}]));
  }
  return out;
}
const vtSug = () => {
  const l = vtL.filter((o) => !VT.has(o.v));
  const a = l.filter((o) => o.p > 1).slice(0, 20);
  vtSel.clear();
  for (const o of a.length ? a : l.slice(0, 4)) vtSel.add(o.v);
};
const vtBad = (o) => o.mal + o.sus;
const vtText = (o) => (o.none ? tr('vt.unk') : vtBad(o) ? tr('vt.hit', { m: vtBad(o), n: o.all }) : tr('vt.none'));
const vtGui = (o) =>
  'https://www.virustotal.com/gui/' +
  (o.k === 'file' ? 'file/' : o.k === 'ip' ? 'ip-address/' : 'domain/') +
  encodeURIComponent(o.v);
const vtOne = (v) => {
  const o = VT.get(v);
  return o
    ? `<b class="vt ${o.mal > 2 ? 'fail' : vtBad(o) ? 'warn' : 'mut'}">${esc(vtText(o))}</b>`
    : '<span class="mut">–</span>';
};
const vtWhy = (o) => [...o.why].map(([w, p]) => tr('vt.w.' + w, p)).join('; ');
const VTCOL = () => [
  [''],
  ['vt.h.p', (o) => vtL.indexOf(o), 1],
  ['vt.h.v', (o) => o.v],
  ['vt.h.w', vtWhy],
  [
    'vt.h.r',
    (o) => {
      const a = VT.get(o.v);
      return a ? (a.none ? -1 : vtBad(a)) : null;
    },
    -1,
  ],
  ['vt.h.e', (o) => (VT.get(o.v) || { who: [] }).who.join(', ')],
  ['vt.h.a', (o) => (VT.get(o.v) || {}).at || null, -1],
  [''],
];
function vtTab() {
  if (tab === 'files') fileTab();
  {
    const t = $('t-vt');
    const on = !!vtKey();
    t.setAttribute('aria-disabled', !on);
    t.title = on ? '' : tr('vt.off');
    if (!on) {
      t.setAttribute('aria-selected', false);
      t.tabIndex = -1;
    }
  }
  $('vtk').textContent = tr(vtKey() ? 'vt.on' : 'vt.add');
  $('vtk').classList.toggle('on', !!vtKey());
  if (tab !== 'vt') return;
  if (!R) return;
  if (vtFor !== R || vtTab.io !== ioH) {
    vtL = vtList();
    if (vtFor !== R) vtSug();
    vtFor = R;
    vtTab.io = ioH;
  }
  const n = vtSel.size;
  const q = vtQ;
  $('vtc').textContent = tr('vt.go', { n });
  $('vtc').disabled = !n || !!vtJob;
  $('vts').hidden = !vtJob;
  $('vtbar').hidden = !vtL.length;
  $('vtq').textContent = [
    q ? (q.min === 4 ? tr('vt.q.free') : q.min ? tr('vt.q.min', { n: q.min }) : tr('vt.q.paid')) : '',
    q && q.day ? tr('vt.q.left', { u: q.used, a: q.day }) : '',
    !vtJob && n > 4 && (!q || q.min === 4) && $('vtp').value !== 'fast' ? tr('vt.eta', { m: Math.ceil(n / 4) }) : '',
  ]
    .filter(Boolean)
    .join(' ');
  $('vte').textContent = vtSay ? tr(vtSay[0], vtSay[1]) : '';
  $('vte').className = vtSay && /^vt\.e\./.test(vtSay[0]) ? 'errm fail' : 'mut';
  $('vtt').innerHTML = vtL.length
    ? tabl(
        'vt',
        VTCOL(),
        vtL,
        (o) => {
          const a = VT.get(o.v);
          const g = o.k === 'ip' && GEO.length ? geoText(o.v) : '';
          return `<tr class="${a && a.mal > 2 ? 'fail hotr' : ''}"><td><input type="checkbox" data-vt="${esc(o.v)}" aria-label="${esc(o.v)}" ${vtSel.has(o.v) ? 'checked' : ''} ${vtJob ? 'disabled' : ''}><td><span class="vtp p${o.p}">${esc(tr('vt.p.' + o.p))}</span><td class="wrap"><span class="mono">${esc(o.v)}</span>${g ? `<small>${g}</small>` : ''}<td class="wrap">${esc(vtWhy(o))}<td class="wrap">${vtOne(o.v)}<td class="wrap">${a ? esc(a.who.join(', ')) : ''}<td>${a && a.at ? esc(I18N.date(a.at)) : ''}<td><a href="${esc(vtGui(o))}" target="_blank" rel="noopener noreferrer">${esc(tr('vt.gui'))} ↗</a></tr>`;
        },
        'vt.nothing',
      )
    : `<p class="vtout">${esc(tr('vt.nothing'))}</p>`;
}
REDO.vt = () => vtTab();
$('vtt').onchange = (e) => {
  const v = e.target.dataset.vt;
  if (v === undefined) return;
  if (e.target.checked) vtSel.add(v);
  else vtSel.delete(v);
  vtTab();
  const x = $('vtt').querySelector(`[data-vt="${CSS.escape(v)}"]`);
  if (x) x.focus({ preventScroll: true });
};
$('vtsug').onclick = () => {
  vtSug();
  vtTab();
};
$('vtclr').onclick = () => {
  vtSel.clear();
  vtTab();
};
$('vtp').onchange = () => vtTab();
// the key
let vtBack = false; // the key was asked for in another tab, and the person goes back there
function vtKeyBox(back) {
  vtBack = back === true;
  const k = vtKey();
  $('vki').value = k;
  $('vke').hidden = true;
  $('vkd').hidden = !k;
  let kept = true;
  try {
    kept = !k || !!localStorage.getItem('pt.vt');
  } catch {}
  $('vkk').checked = kept;
  $('vkr').textContent = tr('vt.keyr', { h: vtUrl().host });
  if (!$('vkb').open) $('vkb').showModal();
  $('vki').focus();
}
const vtDrop = () => {
  vtKey.mem = '';
  for (const s of ['localStorage', 'sessionStorage']) {
    try {
      window[s].removeItem('pt.vt');
    } catch {}
  }
  vtQ = null;
};
$('vtk').onclick = vtKeyBox;
$('vkx').onclick = () => $('vkb').close();
$('vkd').onclick = () => {
  vtEnd('vt.halt');
  vtDrop();
  $('vki').value = '';
  $('vkb').close();
  const i = TABS.indexOf('vt');
  if (tab === 'vt') go('reports');
  if (i >= 0) TABS.splice(i, 1);
  vtTab();
};
$('vkf').onsubmit = (e) => {
  e.preventDefault();
  const k = $('vki').value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(k)) {
    $('vke').hidden = false;
    return;
  }
  vtDrop();
  try {
    window[$('vkk').checked ? 'localStorage' : 'sessionStorage'].setItem('pt.vt', k);
  } catch {
    vtKey.mem = k;
  }
  vtSay = null;
  if (!TABS.includes('vt')) TABS.push('vt');
  $('vkb').close();
  go(vtBack ? tab : 'vt');
};
$('vtlk').onclick = () => (vtKey() ? go('vt') : vtKeyBox());
// the check
function vtEnd(k, p) {
  if (!vtJob) return;
  const j = vtJob;
  vtJob = null;
  clearTimeout(j.dead);
  if (vtF) {
    vtF.remove();
    vtF = null;
  }
  vtSay = [k, p || { n: j.n, m: j.m }];
  vtSay.files = j.files;
  if (j.n) log('lg.vt', { n: j.n, m: j.m });
  vtTab();
}
$('vts').onclick = () => vtEnd('vt.halt');
$('vtc').onclick = () => vtRun(vtL.filter((o) => vtSel.has(o.v)).map((o) => ({ k: o.k, v: o.v })));
function vtRun(list, files) {
  if (vtJob || !vtKey() || !list.length) return;
  vtAt = vtUrl();
  vtJob = { list, files, n: 0, m: 0, dead: setTimeout(() => vtEnd('vt.e.net'), 15000) };
  vtSay = ['vt.first', {}];
  vtF = document.createElement('iframe');
  vtF.hidden = true;
  vtF.referrerPolicy = 'no-referrer';
  vtF.src = vtAt.href;
  document.body.append(vtF);
  vtTab();
}
addEventListener('message', (e) => {
  const d = e.data;
  const j = vtJob;
  if (!j || !vtF || e.source !== vtF.contentWindow || e.origin !== vtAt.origin || !d) return;
  const n = (x) => Math.max(0, Math.trunc(+x) || 0);
  if (d.k === 'ready') {
    clearTimeout(j.dead);
    vtF.contentWindow.postMessage({ k: 'ask', key: vtKey(), pace: $('vtp').value, list: j.list }, vtAt.origin);
  } else if (d.k === 'quota') vtQ = { min: n(d.min), day: n(d.day), used: n(d.used) };
  else if (d.k === 'now') vtSay = ['vt.ask', { v: String(d.v), n: j.n, t: j.list.length }];
  else if (d.k === 'wait') vtSay = ['vt.wait', { s: n(d.s), n: j.n, t: j.list.length }];
  else if (d.k === 'got') {
    const q = j.list.find((o) => o.v === d.v);
    if (!q) return;
    const o = {
      k: q.k,
      v: q.v,
      none: !!d.none,
      mal: n(d.mal),
      sus: n(d.sus),
      all: n(d.all),
      at: n(d.at),
      who: (Array.isArray(d.who) ? d.who : []).slice(0, 8).map((s) => String(s).slice(0, 80)),
      t: new Date().toISOString(),
    };
    VT.set(q.v, o);
    vtSel.delete(q.v);
    j.n++;
    if (vtBad(o)) j.m++;
    if (vtQ && vtQ.day) vtQ.used++;
  } else if (d.k === 'end' && !d.e && j.files && !j.n) return vtEnd('vt.e.old');
  else if (d.k === 'end') {
    return vtEnd(
      d.e ? 'vt.e.' + (/^(key|quota|net)$/.test(d.e) ? d.e : 'other') : 'vt.done',
      d.e ? { c: n(d.c), x: tr('vt.on') } : null,
    );
  }
  vtTab();
});
