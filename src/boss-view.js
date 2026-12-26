/* ---------- Boss Mode: the TLS keys of the person, the analysis made again with the traffic open, and what each conversation said.
   The keys live in bmK, in memory, and go only to the worker that reads the capture. Nothing here saves or sends them. ---------- */
let bmK = null;
let bmF = [];
let bmN = 25;
let bmSee = false;
let bmAt = 0;
let bmM = null;
let bmLd = null;
const bmBase = new WeakMap();
const BMMAX = 300000; // findings of the analysis from the outside, by file: what is new is what is not there
const bmCut = (o) => (o && o.to ? { from: o.from, to: o.to } : {});
const bmSig = (r) => new Set(r.D.map((d) => d.sig + '|' + d.sub));
function bmDone(at, src, r, opt) {
  if (at !== 'main' && at !== 'boss') return;
  if (!opt.boss) {
    bmBase.set(src, { f: opt.from, t: opt.to, S: bmSig(r) });
    return;
  }
  r.boss = opt.boss;
} // called by read()
const bmOld = () => {
  const b = bmBase.get(SRCS.get(R));
  return b && b.f === R.cap.from && b.t === R.cap.to ? b.S : null;
};
const bmTls = (r) => r.C.filter((c) => c.tk);
const bmOpen = (c) => !!(c.tk && c.tk.s === 'open' && bmK);
const bmVer = (v) => ({ 0x300: 'SSL 3.0', 0x301: '1.0', 0x302: '1.1', 0x303: '1.2', 0x304: '1.3' })[v] || '';
const bmHow = (o) =>
  [o.q ? (o.q === '?' ? 'QUIC' : 'QUIC ' + o.q) : '', o.cs ? Engine.suiteName(o.cs) : ''].filter(Boolean).join(' · ');

/* the keys */
const bmText = () =>
  bmF
    .map((f) => f.text)
    .concat($('bmi').value)
    .join('\n');
function bmCount() {
  // what was understood of the files and of the text
  const own = !$('bmow').hidden && $('bmo').checked;
  const k = Engine.readKeys(bmText() + (own ? '\n' + R.cap.dsb : ''));
  const n = k.log.size;
  const m = k.rsa.length;
  const any = bmF.length || $('bmi').value.trim();
  const bad = [...new Set(k.bad)];
  $('bmn').textContent =
    n || m ? [n ? tr('bm.n1', { n }) : '', m ? tr('bm.n2', { n: m }) : ''].filter(Boolean).join(' ') : tr('bm.n0');
  $('bmn').className = n || m ? 'okm' : 'mut';
  $('bme').textContent = bad.length
    ? bad.map((b) => tr('bm.e.' + b)).join(' ')
    : any && !n && !m
      ? tr('bm.e.none')
      : '';
  $('bme').hidden = !$('bme').textContent;
  $('bmgo').disabled = !n && !m;
  $('bmfl').innerHTML = bmF
    .map(
      (f, i) =>
        `<li><span class="mono">${esc(f.name)}</span> <button type="button" class="lk" data-i="${i}" aria-label="${esc(tr('bm.rm', { x: f.name }))}">×</button></li>`,
    )
    .join('');
  return n || m;
}
async function bmTake(L) {
  for (const f of L) if (f.size < 64 << 20) bmF.push({ name: f.name, text: await f.text() });
  bmCount();
}
function bmBox() {
  const own = R && R.cap.dsb;
  $('bmow').hidden = !own;
  $('bmo').checked = !!own && (!bmK || bmK.own);
  $('bmdel').hidden = !bmK;
  bmCount();
  if (!$('bmb').open) $('bmb').showModal();
  $('bmpk').focus();
}
async function bmAgain(k) {
  // the same capture, read again with or without the keys
  bmK = k;
  bmSee = false;
  const src = R && SRCS.get(R);
  bmTab();
  if (!src) return;
  if (!(await tryLoad(src, name, exKey, bmCut(R.cap)))) return;
  if (k) {
    const L = bmTls(R);
    log('lg.boss', { n: L.filter(bmOpen).length, m: L.length });
  } else log('lg.bossoff', {});
}
function bmForget() {
  bmF = [];
  $('bmi').value = '';
}
$('bmre').onclick = () => bmAgain(bmK);
$('bmk').onclick = bmBox;
$('bmch').onclick = bmBox;
$('bmx').onclick = () => $('bmb').close();
$('bmpk').onclick = () => $('bmfi').click();
$('bmfi').onchange = (e) => {
  const L = [...e.target.files];
  e.target.value = '';
  bmTake(L);
};
{
  let t = 0;
  $('bmi').oninput = () => {
    clearTimeout(t);
    t = setTimeout(bmCount, 200);
  };
}
$('bmo').onchange = () => bmCount();
$('bmfl').onclick = (e) => {
  const b = e.target.closest('[data-i]');
  if (b) {
    bmF.splice(+b.dataset.i, 1);
    bmCount();
  }
};
$('bmb').addEventListener('drop', (e) => {
  e.preventDefault();
  e.stopPropagation();
  unov();
  bmTake([...e.dataTransfer.files]);
});
$('bmf').onsubmit = (e) => {
  e.preventDefault();
  if (!bmCount()) return;
  const k = { text: bmText(), own: !$('bmow').hidden && $('bmo').checked };
  $('bmb').close();
  bmTabs(true);
  go('boss');
  bmAgain(k);
};
$('bmdel').onclick = () => {
  bmForget();
  $('bmb').close();
  bmTabs(false);
  bmAgain(null);
};
function bmTabs(on) {
  const i = TABS.indexOf('boss');
  if (on) {
    if (i < 0) TABS.push('boss');
  } else if (i >= 0) {
    if (tab === 'boss') go('traffic');
    TABS.splice(TABS.indexOf('boss'), 1);
  }
}
// keys chosen or dropped together with a capture, or alone. Answers the files that are not keys
async function bmSort(L) {
  const key = (f) => /\.(keys?|keylog|pem)$|keylog/i.test(f.name) && !/\.(pcapng|pcap|cap|gz)$/i.test(f.name);
  const K = L.filter(key);
  if (!K.length) return L;
  const rest = L.filter((f) => !key(f));
  $('od').close();
  await bmTake(K);
  if (!rest.length || !bmCount()) {
    bmBox();
    return [];
  }
  bmK = { text: bmText(), own: true };
  bmTabs(true);
  go('boss');
  return rest;
}

/* the page */
function bmTab() {
  {
    const t = $('t-boss');
    const on = !!bmK;
    t.setAttribute('aria-disabled', !on);
    t.title = on ? '' : tr('bm.off');
    if (!on) {
      t.setAttribute('aria-selected', false);
      t.tabIndex = -1;
    }
    $('bmk').textContent = tr(on ? 'bm.on' : 'bm.add');
    $('bmk').classList.toggle('on', on);
  }
  $('aibm').hidden = !(R && R.boss && bmK && bmTls(R).some(bmOpen));
  if (tab !== 'boss' || !R) return;
  const wait = !bmK || R.boss !== bmK;
  $('bmw').hidden = !wait;
  $('bmbd').hidden = wait;
  if (wait) {
    $('bmwt').textContent = tr(jobs.main ? 'x.load' : 'bm.yet');
    $('bmre').hidden = !!jobs.main;
    return;
  }
  const L = bmTls(R);
  const O1 = L.filter(bmOpen);
  const n = O1.length;
  const B = O1.reduce((s, c) => s + c.tk.up + c.tk.dn, 0);
  const old = n ? bmOld() : null;
  const D = old ? R.D.filter((d) => !old.has(d.sig + '|' + d.sub)) : [];
  if (n && !old && R.stats.n <= BMMAX && !bmTab.busy) {
    bmTab.busy = R;
    const r = R;
    read('boss', SRCS.get(R), () => {}, { ...bmCut(R.cap), shut: 1 })
      .catch((e) => console.warn(e))
      .then(() => {
        bmTab.busy = null;
        if (R === r) bmTab();
        else if (tab === 'boss') bmTab();
      });
  }
  $('bmde').textContent = tr(n ? 'bm.d' : L.length ? 'bm.d0' : 'bm.tls0');
  $('bmq').innerHTML = !L.length
    ? ''
    : `<div class="${n ? 'ok' : 'warn'}"><b>${esc(tr('bm.of', { n, m: L.length }))}</b><span>${esc(tr('bm.q1'))}</span></div>` +
      (n
        ? `<div class="${D.some((d) => d.sev === 'crit') ? 'fail' : D.length ? 'warn' : 'na'}"><b>${old ? D.length : '…'}</b><span>${esc(tr('bm.q2'))}</span></div><div class="na"><b>${esc(size(B))}</b><span>${esc(tr('bm.q3'))}</span></div>`
        : '');
  $('bmmi').hidden = !!n || !L.some((c) => c.tk.s === 'nokey') || L.some((c) => c.tk.s === 'pfs');
  $('bmnw').hidden = !n;
  $('bmnl').innerHTML = D.length
    ? D.map((d) => {
        const x = Engine.txt(d);
        return `<button type="button" class="bmr ${d.sev === 'crit' ? 'fail' : d.sev === 'warn' ? 'warn' : 'na'}" data-dx="${d.id}"><i></i><span><b>${esc(x.t)}</b><small>${esc(x.w)}</small></span><em aria-hidden="true">›</em></button>`;
      }).join('')
    : `<p class="sh mut">${esc(tr(old ? 'bm.new0' : R.stats.n > BMMAX ? 'bm.newx' : 'bm.newq'))}</p>`;
  const Y = new Map();
  for (const c of L) if (c.tk.s !== 'open') Y.set(c.tk.s, (Y.get(c.tk.s) || 0) + 1);
  $('bmy').hidden = !Y.size;
  $('bmyl').innerHTML = [...Y]
    .sort((a, b) => b[1] - a[1])
    .map(
      ([s, k]) =>
        `<div><b>${nf(k)}</b><span><strong>${esc(tr('bm.s.' + s))}</strong> ${esc(tr('bm.w.' + s))}</span></div>`,
    )
    .join('');
  $('bml').hidden = !L.length;
  const req = (c) => (c.req ? c.req.me + ' ' + c.req.url : '');
  const say = (c) => (bmOpen(c) ? c.url || req(c) || Engine.whyText(c) || svc(c.port) || '' : tr('bm.w.' + c.tk.s));
  const cols = [
    ['bm.h.s', (c) => tr('bm.s.' + c.tk.s)],
    ['bm.h.c', (c) => c.a],
    ['bm.h.n', (c) => c.sni || c.nm || c.b],
    ['bm.h.v', (c) => c.tk.v || null],
    ['bm.h.k', (c) => (c.tk.by ? tr('bm.by.' + c.tk.by) : '')],
    ['#bm.h.b', (c) => c.tk.up + c.tk.dn || null],
    ['bm.h.r', say],
  ];
  const S = [...L].sort((a, b) => bmOpen(b) - bmOpen(a) || O[a.st] - O[b.st] || a.t0 - b.t0);
  $('bmt').innerHTML =
    tabl(
      'boss',
      cols,
      S,
      (c) =>
        `<tr data-c="${c.id}"><td class="st ${bmOpen(c) ? 'ok' : 'na'}">${esc(tr('bm.s.' + c.tk.s))}<td class="mono">${esc(c.a)}<td class="wrap"><button class="lk">${esc(c.sni || c.nm || c.b)}</button> <small>${esc(c.b + ':' + c.port)}</small><td>${esc(bmVer(c.tk.v))}<small>${esc(bmHow(c.tk))}</small><td>${c.tk.by && bmOpen(c) ? esc(tr('bm.by.' + c.tk.by)) : ''}<td class="num">${bmOpen(c) ? size(c.tk.up + c.tk.dn) : ''}<td class="wrap">${esc(say(c).slice(0, 140))}</tr>`,
      'bm.tls0',
      bmN,
    ) + more(S.length, bmN);
}
REDO.boss = () => bmTab();
$('bmnl').onclick = (e) => {
  const b = e.target.closest('[data-dx]');
  if (b) {
    go('diagnosis');
    openCase(b.dataset.dx);
  }
};
$('bmt').onclick = (e) => {
  if (e.target.closest('[data-more]')) {
    bmN += 200;
    bmTab();
    return;
  }
  const r = e.target.closest('tr[data-c]');
  if (!r) return;
  const c = R.C[r.dataset.c];
  ladder(c);
  if (bmOpen(c)) bmShow(true);
};

/* one conversation: its packets or what was said */
function bmLine(c) {
  const o = R.boss && c.tk;
  bmLd = c;
  bmM = null;
  bmAt++;
  $('bmli').hidden = !o;
  $('bmc').hidden = true;
  $('lad').hidden = false;
  if (!o) return;
  const op = bmOpen(c);
  $('bmls').innerHTML =
    `<b class="${op ? 'ok' : 'na'}">${esc(o.v ? 'TLS ' + bmVer(o.v) : 'QUIC')} · ${esc(tr('bm.s.' + o.s))}</b> ${esc(op ? bmHow(o) : tr('bm.w.' + o.s))}`;
  $('bmlv').hidden = !op;
  bmPress(false);
}
const bmPress = (v) => {
  for (const b of $('bmlv').children) b.setAttribute('aria-pressed', (b.dataset.v === 'ct') === v);
};
async function bmShow(v) {
  // a QUIC connection can change address on the way: all its packets are needed to read it
  bmPress(v);
  $('bmc').hidden = !v;
  $('lad').hidden = v;
  if (!v || bmM) return;
  const me = ++bmAt;
  const c = bmLd;
  const r = R;
  const k = bmK;
  $('bmc').innerHTML = `<p class="sh mut" role="status">${esc(tr('bm.wait'))}</p>`;
  try {
    const pk = c.tk.cn
      ? r.C.filter((x) => x.tk && x.tk.cn === c.tk.cn)
          .flatMap((x) => x.pk)
          .sort((a, b) => a - b)
      : c.pk;
    const at = new Map(pk.map((i) => [r.P.at(i).i, i]));
    const L = await Engine.reveal(SRCS.get(r), r.cap, [...at.keys()], k);
    for (const m of L) {
      m.at = at.get(m.i);
      m.x = await Engine.bodyOf(m);
    }
    if (me !== bmAt || R !== r || bmK !== k) return;
    bmM = L;
    bmPaint(100);
  } catch (e) {
    console.warn(e);
    if (me === bmAt) $('bmc').innerHTML = `<p class="sh errm fail">${esc(tr('bm.fail'))}</p>`;
  }
}
const bmHide = (s, n) => (bmSee ? s : Engine.masked(s, n));
const bmNice = (m) => {
  const t = m.x.t;
  if (t.length < 60000 && /^\s*[[{]/.test(t)) {
    try {
      return JSON.stringify(JSON.parse(t), null, 2);
    } catch {}
  }
  return t;
};
function bmPaint(n) {
  const L = bmM;
  if (!L) return;
  if (!L.length) {
    $('bmc').innerHTML = `<p class="sh mut">${esc(tr('bm.none'))}</p>`;
    return;
  }
  $('bmc').innerHTML =
    `<div class="bmcb"><span class="mut">${esc(tr('bm.m', { n: L.length }))}</span><label><input type="checkbox" id="bmse" ${bmSee ? 'checked' : ''}> <span>${esc(tr('bm.see'))}</span></label></div>` +
    L.slice(0, n)
      .map((m) => {
        const st = m.d && +m.line.slice(0, 3);
        const t = bmNice(m);
        const cut = t.length > 20000;
        const body =
          m.x.k === 'bin'
            ? `<p>${m.at === undefined || m.line ? '' : esc(Engine.info(R.P.at(m.at)))} <span class="mut">${esc(tr('bm.bin', { b: m.size }))}</span></p>`
            : m.x.k
              ? `<p class="mut">${esc(tr('bm.z', { z: m.x.k }))}</p>`
              : t
                ? `<pre tabindex="0">${esc(bmHide(t.slice(0, 20000)))}</pre>${cut || m.size > m.body.length ? `<p class="mut">${esc(tr('bm.part', { b: m.size }))}</p>` : ''}`
                : '';
        return `<article class="bmm ${m.d ? 'b' : ''} ${st >= 500 ? 'fail' : st >= 400 ? 'warn' : ''}"><header><span aria-hidden="true">${m.d ? '←' : '→'}</span><b>${esc(m.line ? bmHide(m.line) : tr('bm.raw'))}</b><small>${m.at === undefined ? '' : I18N.fix(R.P.at(m.at).t, 3) + ' s <button class="lk" data-pk="' + m.at + '">#' + m.i + '</button>'}</small></header>${m.head.length ? `<details><summary>${esc(tr('bm.head', { n: m.head.length }))}</summary><dl>${m.head.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(bmHide(v, k))}</dd>`).join('')}</dl></details>` : ''}${body}</article>`;
      })
      .join('') +
    (L.length > n ? `<div class="sh"><button data-more>${esc(tr('x.more'))}</button></div>` : '');
  bmPaint.n = n;
}
$('bmlv').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) bmShow(b.dataset.v === 'ct');
};
$('bmc').onchange = (e) => {
  if (e.target.id === 'bmse') {
    bmSee = e.target.checked;
    bmPaint(bmPaint.n);
    $('bmse').focus();
  }
};
$('bmc').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.pk) packetCard(+b.dataset.pk);
  else if (b.dataset.more !== undefined) bmPaint(bmPaint.n + 200);
};
