/* Turns the page on: the clicks that belong to no screen, the language, and the first capture. The last file of the page. */
/* ================= language ================= */
function texts() {
  document.documentElement.lang = { en: 'en', pt: 'pt-BR', es: 'es' }[I18N.lang];
  for (const e of document.querySelectorAll('[data-t]')) e.textContent = tr(e.dataset.t);
  for (const e of document.querySelectorAll('[data-a]')) e.setAttribute('aria-label', tr(e.dataset.a));
  for (const e of document.querySelectorAll('[data-p]')) e.placeholder = tr(e.dataset.p);
  for (const e of document.querySelectorAll('[data-h]')) e.title = tr(e.dataset.h);
  for (const b of $('lgm').children) {
    const on = b.dataset.l === I18N.lang;
    b.setAttribute('aria-pressed', on);
    if (on) {
      const n = tr('x.lang') + ': ' + b.textContent;
      $('lgb').replaceChildren(b.firstChild.cloneNode(true), b.dataset.c);
      $('lgb').title = n;
      $('lgb').setAttribute('aria-label', n);
    }
  }
  $('ex').innerHTML =
    `<option value="">${esc(tr('x.examples'))}</option>` +
    [
      ['company', 'x.ex0'],
      ['office', 'x.ex1'],
      ['intrusion', 'x.ex2'],
      ['before', 'x.ex3'],
      ['after', 'x.ex4'],
    ]
      .map((x) => `<option value="${x[0]}">${esc(tr(x[1]))}</option>`)
      .join('');
  $('ex').value = exKey;
  modeBtn();
  $('play').textContent = tr(playing ? 'x.pause' : 'x.play');
}
function setLang(l) {
  I18N.lang = l;
  try {
    localStorage.setItem('pt.lang', l);
  } catch {}
  texts();
  setView(view);
  if (R) {
    headText();
    findings();
    services();
    signatures();
    intel();
    const s = shown;
    apply();
    shown = s;
    table();
  }
  compareView();
  toolTexts();
  vtTab();
  aiTabV();
  bmTab();
  $('crumb').textContent = $('t-' + tab).querySelector('span').textContent;
}
// the header shows only the language in use, and the others open from it
function langMenu(on, back) {
  $('lgm').hidden = !on;
  $('lgb').setAttribute('aria-expanded', on);
  if (on) $('lgm').querySelector('[aria-pressed=true]').focus({ preventScroll: true });
  else if (back) $('lgb').focus({ preventScroll: true });
}
$('lgb').onclick = () => langMenu($('lgm').hidden, true);
$('lgm').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) {
    setLang(b.dataset.l);
    langMenu(false, true);
  }
};
$('lang').onkeydown = (e) => {
  const L = [...$('lgm').children];
  const i = L.indexOf(document.activeElement);
  const d = { ArrowDown: 1, ArrowUp: -1 }[e.key];
  if (e.key === 'Escape' && !$('lgm').hidden) {
    e.stopPropagation();
    langMenu(false, true);
  } else if (d) {
    e.preventDefault();
    if ($('lgm').hidden) langMenu(true);
    else L[(i + d + L.length) % L.length].focus();
  }
};
$('lang').addEventListener('focusout', (e) => {
  if (e.relatedTarget && !$('lang').contains(e.relatedTarget)) langMenu(false);
});
document.addEventListener('pointerdown', (e) => {
  if (!$('lgm').hidden && !$('lang').contains(e.target)) langMenu(false);
});
const PL = document.documentElement.dataset.lang || 'en';
I18N.lang = PL;
if (PL === 'en') {
  try {
    const l = localStorage.getItem('pt.lang');
    if (l) I18N.lang = l;
  } catch {}
}
for (const e of document.querySelectorAll('[data-repo]')) e.href = REPO + e.dataset.repo;
$('ver').textContent = VERSION;
texts();
toolTexts();
setView(view);

let nr = NR();
addEventListener('resize', () => {
  if (NR() !== nr) {
    nr = NR();
    if (R) {
      buildRows();
      seek(T);
    }
  }
});
let hot = {};
boot();
const start = (d) => {
  hot = d || {};
  go(TABS.includes(hot.tab) ? hot.tab : location.hash.slice(1), false);
  tryLoad(raw('company'), FN.company, 'company');
  requestAnimationFrame(frame);
};
vtTab();
aiTabV();
bmTab();
start();
setTimeout(geoOwn, 60);
