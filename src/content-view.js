/* ---------- what crossed in the clear: the search, the messages and the logins ----------
   Messages and logins come from the same reading that makes the list of files (files-view.js). The search reads the capture again for each question.
   A password is only written on the screen for the line that the person opened. It does not go to a report, to the .csv, to the case record or to Flima AI. */
const ctFor = { r: null };
const crOpen = new Set();
const ctUrls = new Map();
let crN = 100;
let crF = '';
let mlN = 100;
let mlF = '';
let mlAt = '';
let mlPlain = false;
let srJob = null;
let srRes = null;
let srSay = null;
let srN = 100;
let srMode = 'text';
const PRN = {
  http: 'HTTP',
  h2: 'HTTP/2',
  h3: 'HTTP/3',
  ftp: 'FTP',
  telnet: 'Telnet',
  pop3: 'POP3',
  imap: 'IMAP',
  smtp: 'SMTP',
  ldap: 'LDAP',
  smb: 'SMB',
  tftp: 'TFTP',
};
const prn = (o) => PRN[o.p] + (o.tls && o.p !== 'h3' ? ' + TLS' : '');
const rel = (ts) => Math.max(0, ts - R.cap.t0);
const endp = (ip, port) => (ip.includes(':') ? '[' + ip + ']' : ip) + (port ? ':' + port : '');
const whoIs = (ip) => {
  const n = R.names.get(ip);
  return n && n !== ip ? n : '';
};
// the conversation of a packet, by its number in the file
const pkIx = (i) => R.P.i.subarray(0, R.P.length).indexOf(i);
const toConv = (i) => {
  const x = pkIx(i);
  const c = x < 0 ? undefined : R.P.at(x).c;
  if (c !== undefined) ladder(R.C[c]);
};
const toPack = (i) => {
  const x = pkIx(i);
  if (x >= 0) packetCard(x);
};
const convsOf = (L) => {
  const W = new Set(L);
  const S = new Set();
  for (let k = 0; k < R.P.length && W.size; k++) {
    if (W.delete(R.P.i[k])) {
      const c = R.P.at(k).c;
      if (c !== undefined) S.add(c);
    }
  }
  return S;
};
const ctClosed = () =>
  !R.cap.files.length
    ? 0
    : (R.boss
        ? bmTls(R).filter((c) => c.tk.s !== 'open')
        : R.C.filter((c) => c.sni || (c.proto === 'UDP' && c.port === 443))
      ).length;
const ctTls = () => {
  const n = ctClosed();
  return n
    ? `<div class="fbar ctln"><p>${esc(tr('ct.tls', { n }))}</p>${R.boss ? '' : `<button data-bm>${esc(tr('bm.add'))}</button>`}</div>`
    : '';
};
// while there is nothing to show: why, and what to do. Answers true when the content was read
function ctWait(id) {
  const x = flGot.get(R);
  const el = $(id);
  const src = SRCS.get(R);
  const text = !R.cap.files.length;
  if (x) {
    el.hidden = true;
    return true;
  }
  if (!flJob && !flSay && !text && srcSize(src) <= FLAUTO) {
    flScan();
    return false;
  }
  el.hidden = false;
  el.innerHTML = flJob
    ? `<div class="ctp"><p role="status"></p><div class="pg" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-label="${esc(tr('x.prog'))}"><i></i></div><button data-stop>${esc(tr('x.stop'))}</button></div>`
    : `<div class="fbar ctln"><p>${esc(text ? tr('ct.text') : flSay ? tr(...flSay) : tr('ct.big', { b: srcSize(src) }))}</p>${text ? '' : `<button class="pri" data-go>${esc(tr('ct.go'))}</button>`}</div>`;
  ctLine();
  return false;
}
function ctLine() {
  const p = flJob ? Math.round((flJob.p || 0) * 100) : 0;
  for (const e of document.querySelectorAll('.ctp')) {
    e.querySelector('p').textContent = tr('ct.run', { p });
    const g = e.querySelector('.pg');
    g.firstElementChild.style.width = p + '%';
    g.setAttribute('aria-valuenow', p);
  }
}
function ctDraw() {
  if (ctFor.r !== R) {
    ctFor.r = R;
    crOpen.clear();
    crN = mlN = srN = 100;
    crF = mlF = mlAt = '';
    mlPlain = false;
    $('crq').value = $('mlq').value = '';
    if (srJob) srJob.stop();
    srJob = srRes = srSay = null;
    xsReset();
    for (const u of ctUrls.values()) URL.revokeObjectURL(u);
    ctUrls.clear();
  }
  const x = flGot.get(R);
  $('bCr').textContent = (x && crRows(x).length) || '';
  $('bCr').className = x && x.logins.some((l) => l.yes) ? 'hot' : '';
  $('bMl').textContent = (x && x.mails.length) || '';
  if (tab === 'logins') loginTab();
  if (tab === 'mail') mailTab();
  if (tab === 'search') searchTab();
}

/* pictures */
const picUrl = (f) => {
  const x = flGot.get(R);
  const b = x && x.pics.get(f.key);
  if (!b) return '';
  if (!ctUrls.has(f.key)) ctUrls.set(f.key, URL.createObjectURL(b));
  return ctUrls.get(f.key);
};
const thumb = (f) => {
  const u = picUrl(f);
  return u
    ? `<button class="thb" data-th title="${esc(tr('ct.zoom'))}" aria-label="${esc(tr('ct.zoom') + ': ' + f.name)}"><img src="${esc(u)}" alt="" loading="lazy" decoding="async"></button>`
    : '';
};
function zoom(f) {
  $('thh').textContent = f.name;
  $('ths').textContent = [tr('fl.t.' + f.ty), size(f.size), f.host || f.b].join(' · ');
  $('thi').src = picUrl(f);
  $('thi').alt = f.name;
  $('thd').showModal();
}
$('thc').onclick = () => $('thd').close();
$('thd').onclick = (e) => {
  if (e.target === $('thd')) $('thd').close();
};

/* logins: one line for each user in each service, however many passwords were tried */
function crRows(x) {
  if (x.rows) return x.rows;
  const M = new Map();
  for (const l of x.logins) {
    const k = [l.p, l.a, l.b, l.port, l.host, l.tls, l.how, l.user].join('\x01');
    let g = M.get(k);
    if (!g) {
      M.set(
        k,
        (g = {
          k,
          p: l.p,
          how: l.how,
          a: l.a,
          b: l.b,
          port: l.port,
          host: l.host,
          tls: l.tls,
          user: l.user,
          i: l.i,
          ts: l.ts,
          L: [],
          n: 0,
          yes: 0,
          no: 0,
        }),
      );
    }
    g.L.push(l);
    g.n += l.n;
    g.yes += l.yes;
    g.no += l.no;
    if (l.yes) g.i = l.i;
  }
  return (x.rows = [...M.values()]);
}
const crHow = (g) =>
  /^(user|login|bind|plain)$/.test(g.how) && g.p !== 'http'
    ? prn(g)
    : prn(g) + ', ' + tr('cr.w.' + g.how.replace(/^p(?=basic|digest|ntlm)/, ''));
const crSt = (g) => (g.yes ? 'yes' : g.no ? 'no' : 'na');
const crSay = (g) =>
  g.yes ? tr(g.no ? 'cr.r.after' : 'cr.r.yes', { n: g.no }) : g.no ? tr('cr.r.no', { n: g.no }) : tr('cr.r.na');
const crPws = (g) => g.L.filter((l) => l.pw !== null);
const crShown = (x) => {
  const q = $('crq').value.trim().toLowerCase();
  return crRows(x).filter(
    (g) =>
      (!crF || crSt(g) === crF) &&
      (!q || [g.user, g.a, g.b, g.host, whoIs(g.a), whoIs(g.b), prn(g)].join(' ').toLowerCase().includes(q)),
  );
};
const DOTS = '••••••••';
const crPw = (v) => (v === '' ? `<span class="mut">${esc(tr('cr.pw0'))}</span>` : `<code>${esc(v)}</code>`);
function pwCell(g) {
  const P = crPws(g);
  if (!P.length) return `<span class="mut">${esc(tr('cr.nopw'))}</span>`;
  const on = crOpen.has(g.k);
  return (
    (on
      ? P.slice(0, 50)
          .map(
            (l) =>
              `<span class="pwl">${crPw(l.pw)}${P.length > 1 && l.yes ? ` <b class="warn st">${esc(tr('cr.r.yes'))}</b>` : ''}</span>`,
          )
          .join('') + (P.length > 50 ? `<small>${esc(tr('cr.more', { n: P.length - 50 }))}</small>` : '')
      : `<span class="pwl" aria-label="${esc(tr('cr.cov'))}">${DOTS}</span>` +
        (P.length > 1 ? `<small>${esc(tr('cr.pws', { n: P.length }))}</small>` : '')) +
    `<button class="lk" data-pw aria-pressed="${on}">${esc(tr(on ? 'cr.hide' : 'cr.show'))}</button>`
  );
}
function loginTab() {
  const ok = ctWait('crw');
  $('crbd').hidden = !ok;
  if (!ok) return;
  const x = flGot.get(R);
  const A = crRows(x);
  const S = crShown(x);
  const c = (k) => A.filter((g) => crSt(g) === k).length;
  $('crbar').hidden = !A.length;
  $('crcare').hidden = !A.length;
  $('crn').textContent = A.length ? tr('cr.sum', { n: A.length, m: c('yes') }) : '';
  $('crf').innerHTML = [
    ['', A.length],
    ['yes', c('yes')],
    ['no', c('no')],
    ['na', c('na')],
  ]
    .filter(([k, n]) => !k || n)
    .map(([k, n]) => `<option value="${k}">${esc(tr('cr.f.' + (k || 'all')))} (${nf(n)})</option>`)
    .join('');
  $('crf').value = crF;
  $('crtb').innerHTML = S.length
    ? tabl(
        'cr',
        [
          ['cr.h.u', (g) => g.user],
          ['cr.h.p'],
          ['cr.h.s', (g) => g.p],
          ['cr.h.b', (g) => g.host || g.b],
          ['cr.h.a', (g) => g.a],
          ['cr.h.r', (g) => ({ yes: 0, no: 1, na: 2 })[crSt(g)]],
          ['fl.h.t', (g) => g.ts],
          [''],
        ],
        S,
        (g) =>
          `<tr data-k="${esc(g.k)}"><td class="wrap"><b>${g.user ? esc(g.user) : `<span class="mut">${esc(tr('cr.nou'))}</span>`}</b><td class="wrap">${pwCell(g)}<td>${esc(crHow(g))}<td class="wrap"><span class="mono">${esc(g.host || endp(g.b, g.port))}</span>${g.host || whoIs(g.b) ? `<small>${esc(g.host ? endp(g.b, g.port) : whoIs(g.b))}</small>` : ''}<td class="wrap"><span class="mono">${esc(g.a)}</span>${whoIs(g.a) ? `<small>${esc(whoIs(g.a))}</small>` : ''}<td><b class="${g.yes ? 'warn st' : 'mut'}">${esc(crSay(g))}</b>${g.n > 1 ? `<small>${esc(tr('cr.times', { n: g.n }))}</small>` : ''}<td class="flac" title="${esc(utc(rel(g.ts)))}">${I18N.fix(rel(g.ts), 3)} s<td class="flac"><button class="lk" data-cv>${esc(tr('fl.conv'))}</button></tr>`,
        'cr.no',
        crN,
      ) + more(S.length, crN)
    : `<p class="vtout">${esc(tr(A.length ? 'cr.no' : 'cr.none'))}</p>`;
  if (x.lover) {
    $('crtb').insertAdjacentHTML('beforeend', `<p class="vtout mut">${esc(tr('cr.over', { n: x.logins.length }))}</p>`);
  }
  $('crtl').innerHTML = ctTls();
}
REDO.cr = () => loginTab();
// what may leave the screen: never the password
const crSafe = (g) => ({
  p: prn(g),
  how: crHow(g),
  user: g.user,
  a: g.a,
  b: g.b,
  port: g.port,
  host: g.host,
  ts: g.ts,
  n: g.n,
  st: crSt(g),
  say: crSay(g),
  pw: crPws(g).length ? DOTS : tr('cr.nopw'),
});
const crCsv = (S) =>
  csv([
    [
      'user',
      'password',
      'protocol',
      'method',
      'server',
      'port',
      'host',
      'client',
      'attempts',
      'accepted',
      'refused',
      'result',
      'first_packet',
      'time_utc',
    ],
    ...S.map((g) => [
      g.user,
      crPws(g).length ? 'covered' : 'did not cross',
      PRN[g.p],
      g.how + (g.tls ? ' inside TLS' : ''),
      g.b,
      g.port,
      g.host,
      g.a,
      g.n,
      g.yes,
      g.no,
      { yes: 'accepted', no: 'refused', na: 'not told' }[crSt(g)],
      g.i,
      g.ts > 1e8 ? I18N.iso(g.ts) : '',
    ]),
  ]);
const crHtml = (T) => {
  const x = R && flGot.get(R);
  const A = x ? crRows(x) : [];
  return A.length
    ? `<p>${esc(tr('cr.rep'))}</p>` +
        T(
          ['cr.h.u', 'cr.h.p', 'cr.h.s', 'cr.h.b', 'cr.h.a', 'cr.h.r', 'ld.t'],
          A.slice(0, 200)
            .map(crSafe)
            .map((g) => [
              esc(g.user || tr('cr.nou')),
              esc(g.pw.replace(/•/g, '*')),
              esc(g.how),
              esc((g.host ? g.host + ' ' : '') + endp(g.b, g.port)),
              esc(g.a),
              esc(g.say),
              esc(utc(rel(g.ts)) || sec(rel(g.ts))),
            ]),
        )
    : '';
};
const crMd = () => {
  const x = R && flGot.get(R);
  const A = x ? crRows(x) : [];
  return A.length
    ? '\n\n## ' +
        tr('cr.tab') +
        '\n\n' +
        tr('cr.rep') +
        '\n\n' +
        A.slice(0, 200)
          .map(crSafe)
          .map(
            (g) =>
              '- ' +
              Report.mdText(
                `${g.user || tr('cr.nou')}: ${g.how}, ${endp(g.b, g.port)}${g.host ? ' (' + g.host + ')' : ''}, ${tr('cr.h.a')} ${g.a}, ${g.say}`,
              ),
          )
          .join('\n')
    : '';
};
{
  let t = 0;
  $('crq').oninput = () => {
    clearTimeout(t);
    t = setTimeout(() => {
      crN = 100;
      loginTab();
    }, 180);
  };
}
$('crf').onchange = (e) => {
  crF = e.target.value;
  crN = 100;
  loginTab();
};
$('crcsv').onclick = (e) =>
  save(
    plainName() + '-logins.csv',
    new Blob([crCsv(crShown(flGot.get(R)))], { type: 'text/csv' }),
    e.currentTarget,
    'cr.csv',
  );
$('crtb').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.more !== undefined) {
    crN += 300;
    return loginTab();
  }
  const t = b.closest('tr[data-k]');
  const g = t && crRows(flGot.get(R)).find((g) => g.k === t.dataset.k);
  if (!g) return;
  if (b.dataset.cv !== undefined) return toConv(g.i);
  if (b.dataset.pw !== undefined) {
    if (crOpen.has(g.k)) crOpen.delete(g.k);
    else {
      crOpen.add(g.k);
      log('lg.pwseen', { p: prn(g), x: endp(g.b, g.port) });
    }
    loginTab();
    const r = [...$('crtb').querySelectorAll('tr[data-k]')].find((t) => t.dataset.k === g.k);
    if (r) r.querySelector('[data-pw]').focus({ preventScroll: true });
  }
};

/* messages */
const mlFiles = (m) => m.files || (m.files = flGot.get(R).list.filter((f) => f.ml === m.key));
const mlAuth = (m) => Object.entries(m.auth).filter(([k, v]) => /^(fail|softfail|permerror)$/.test(v));
// what deserves a second look
const mlWarn = (m) =>
  m.w ||
  (m.w = [
    m.links.some((l) => l.w === 'diff') && 'diff',
    m.links.some((l) => l.w === 'ip') && 'ip',
    m.links.some((l) => l.w === 'puny') && 'puny',
    m.rdiff && 'rto',
    mlAuth(m).length && 'auth',
    mlFiles(m).some((f) => f.fake || flDanger(f)) && 'file',
  ].filter(Boolean));
const mlShown = (x) => {
  const q = $('mlq').value.trim().toLowerCase();
  return x.mails.filter(
    (m) =>
      (!mlF || (mlF === 'w' ? mlWarn(m).length : mlFiles(m).length)) &&
      (!q ||
        [
          m.from,
          m.to,
          m.cc,
          m.subj,
          m.who,
          m.rcpt.join(' '),
          m.a,
          m.b,
          m.text,
          m.page,
          ...mlFiles(m).map((f) => f.name),
        ]
          .join('\n')
          .toLowerCase()
          .includes(q)),
  );
};
const mlWho = (m) => {
  const n = /^\s*"?([^"<]*?)"?\s*</.exec(m.from);
  return (n && n[1]) || m.from || m.who || tr('ml.nofrom');
};
function mailTab() {
  const ok = ctWait('mlw');
  $('mlbd').hidden = !ok;
  if (!ok) return;
  const x = flGot.get(R);
  const S = mlShown(x);
  const A = x.mails;
  $('mlbar').hidden = !A.length;
  $('mltl').innerHTML = ctTls();
  $('mlin').hidden = !A.length;
  $('mlno').hidden = !!A.length;
  if (!A.length) return;
  $('mlf').innerHTML = [
    ['', A.length],
    ['f', A.filter((m) => mlFiles(m).length).length],
    ['w', A.filter((m) => mlWarn(m).length).length],
  ]
    .map(([k, n]) => `<option value="${k}">${esc(tr('ml.f.' + (k || 'all')))} (${nf(n)})</option>`)
    .join('');
  $('mlf').value = mlF;
  if (!S.some((m) => m.key === mlAt)) mlAt = S.length && innerWidth > 850 ? S[0].key : '';
  $('mll').innerHTML = S.length
    ? S.slice(0, mlN)
        .map(
          (m) =>
            `<button class="mli" data-k="${esc(m.key)}" aria-pressed="${m.key === mlAt}"><span><b>${esc(clip(mlWho(m), 60))}</b><time>${I18N.fix(rel(m.ts), 1)} s</time></span><span class="mls">${esc(clip(m.subj || tr('ml.nosubj'), 90))}</span><small>${esc([prn(m), mlFiles(m).length ? tr('ml.att', { n: mlFiles(m).length }) : '', m.st === 'cut' ? tr('ml.cut0') : ''].filter(Boolean).join(' · '))}${mlWarn(m).length ? ` · <b class="warn st">${esc(tr('ml.look'))}</b>` : ''}</small></button>`,
        )
        .join('') + more(S.length, mlN)
    : `<p class="vtout">${esc(tr('ml.no'))}</p>`;
  if (x.mover) {
    $('mll').insertAdjacentHTML('beforeend', `<p class="vtout mut">${esc(tr('ml.over', { n: A.length }))}</p>`);
  }
  mailRead();
}
function mailRead() {
  const x = flGot.get(R);
  const m = x.mails.find((m) => m.key === mlAt);
  const el = $('mlr');
  $('mlin').classList.toggle('one', !!m);
  if (!m) {
    el.innerHTML = `<p class="mut mlx">${esc(tr('ml.pick'))}</p>`;
    return;
  }
  const F = mlFiles(m);
  const row = (k, v) => (v ? `<dt>${esc(tr(k))}</dt><dd>${v}</dd>` : '');
  const two = m.page && m.text;
  const body = two && mlPlain ? m.text : m.page || m.text;
  const W = mlWarn(m);
  const au = Object.entries(m.auth);
  el.innerHTML = `<div class="mlh"><button class="lk mlback" data-back>← ${esc(tr('ml.back'))}</button><h3>${esc(m.subj || tr('ml.nosubj'))}</h3><button data-cv>${esc(tr('fl.conv'))}</button></div>
${
  W.length
    ? `<ul class="mlw warn">${W.map(
        (k) =>
          `<li>${esc(
            tr('ml.w.' + k, {
              x: m.rto,
              a: mlAuth(m)
                .map(([k, v]) => k.toUpperCase() + ': ' + v)
                .join(', '),
            }),
          )}</li>`,
      ).join('')}</ul>`
    : ''
}
<dl class="kv">${row('ml.from', esc(m.from) || `<span class="mut">${esc(tr('ml.nofrom'))}</span>`)}${row('ml.to', esc(clip(m.to, 600)))}${row('ml.cc', esc(clip(m.cc, 600)))}${row('ml.rto', m.rdiff || (m.rto && m.rto !== m.from) ? esc(m.rto) : '')}${row(
    'ml.date',
    m.date
      ? esc(
          I18N.iso(m.date)
            .replace('T', ' ')
            .replace(/\.\d+Z|Z/, ' UTC'),
        )
      : '',
  )}${row('ml.seen', esc((utc(rel(m.ts)) || sec(rel(m.ts))) + ' · ' + prn(m) + ' · ' + endp(m.a, 0) + (m.up ? ' → ' : ' ← ') + endp(m.b, m.port) + (m.n > 1 ? ' · ' + tr('ml.again', { n: m.n }) : '')))}${row('ml.env', m.who || m.rcpt.length ? esc((m.who || '<>') + ' → ' + (I18N.list(m.rcpt, 8) || '?')) : '')}${row('ml.ans', m.code ? `<span class="${m.code < 400 ? '' : 'fail st'}">${esc(tr(m.code < 400 ? 'ml.ok' : 'ml.ref') + ' (' + m.code + (m.ans ? ' ' + m.ans : '') + ')')}</span>` : '')}${row('ml.auth', au.length ? esc(au.map(([k, v]) => k.toUpperCase() + ': ' + v).join(', ')) : '')}</dl>
${two ? `<div class="fbar"><div class="seg" role="group" aria-label="${esc(tr('ml.ver'))}"><button data-v="0" aria-pressed="${!mlPlain}">${esc(tr('ml.page'))}</button><button data-v="1" aria-pressed="${mlPlain}">${esc(tr('ml.plain'))}</button></div></div>` : ''}
${m.st === 'cut' ? `<p class="warn st mlx">${esc(tr('ml.cut'))}</p>` : ''}${body ? `<div class="mlb" tabindex="0">${esc(body)}</div>` : `<p class="mut mlx">${esc(tr(m.part ? 'ml.nopart' : 'ml.nobody'))}</p>`}${m.big ? `<p class="mut mlx">${esc(tr('ml.big'))}</p>` : ''}${m.imgs ? `<p class="mut mlx">${esc(tr('ml.imgs', { n: m.imgs }))}</p>` : ''}
${F.length ? `<section><h4>${esc(tr('ml.atts', { n: F.length }))}</h4>${F.map((f) => `<div class="mla" data-f="${esc(f.key)}">${thumb(f)}<div><b>${esc(f.name)}</b><small>${esc(tr('fl.t.' + f.ty))} · ${size(f.size)}</small>${f.fake ? `<small class="fail st">${esc(tr('fl.fake', { x: f.fake }))}</small>` : ''}${f.st === 'ok' ? `<small class="mono">SHA-256 ${esc(f.sha)}</small>` : `<small class="warn st">${esc(flNote(f))}</small>`}</div>${f.sha ? `<button data-dl ${flJob ? 'disabled' : ''}>${esc(tr('fl.one'))}</button>` : ''}</div>`).join('')}${flSay ? `<p class="${flSay[2] ? 'errm fail' : 'mut'}" role="status">${esc(tr(flSay[0], flSay[1]))}</p>` : ''}<p class="hint">${esc(tr('ml.care'))}</p></section>` : ''}
${
  m.links.length
    ? `<section><h4>${esc(tr('ml.links', { n: m.links.length }))}</h4><p class="hint">${esc(tr('ml.linkd'))}</p><ul class="mlk">${m.links
        .slice(0, 100)
        .map(
          (l) =>
            `<li>${l.say && l.say !== l.to ? `<span>${esc(l.say === '<form>' ? tr('ml.form') : clip(l.say, 140))}</span>` : ''}<code>${esc(clip(l.to, 400))}</code>${l.w ? `<small class="warn st">${esc(tr('ml.l.' + l.w))}</small>` : ''}</li>`,
        )
        .join('')}</ul></section>`
    : ''
}`;
}
const mlCsv = (S) =>
  csv([
    [
      'time_utc',
      'from',
      'to',
      'cc',
      'subject',
      'date',
      'envelope_from',
      'envelope_to',
      'protocol',
      'client',
      'server',
      'port',
      'server_code',
      'spf',
      'dkim',
      'dmarc',
      'links',
      'attachments',
      'warnings',
      'first_packet',
    ],
    ...S.map((m) => [
      m.ts > 1e8 ? I18N.iso(m.ts) : '',
      m.from,
      m.to,
      m.cc,
      m.subj,
      m.date ? I18N.iso(m.date) : '',
      m.who,
      m.rcpt.join(' '),
      PRN[m.p] + (m.tls ? ' inside TLS' : ''),
      m.a,
      m.b,
      m.port,
      m.code || '',
      m.auth.spf || '',
      m.auth.dkim || '',
      m.auth.dmarc || '',
      m.links.map((l) => l.to).join(' '),
      mlFiles(m)
        .map((f) => f.name + (f.sha ? ' ' + f.sha : ''))
        .join('; '),
      mlWarn(m).join(' '),
      m.i,
    ]),
  ]);
{
  let t = 0;
  $('mlq').oninput = () => {
    clearTimeout(t);
    t = setTimeout(() => {
      mlN = 100;
      mailTab();
    }, 180);
  };
}
$('mlf').onchange = (e) => {
  mlF = e.target.value;
  mlN = 100;
  mailTab();
};
$('mlcsv').onclick = (e) =>
  save(
    plainName() + '-mail.csv',
    new Blob([mlCsv(mlShown(flGot.get(R)))], { type: 'text/csv' }),
    e.currentTarget,
    'ml.csv',
  );
$('mll').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.more !== undefined) {
    mlN += 300;
    return mailTab();
  }
  mlAt = b.dataset.k;
  flSay = null;
  for (const y of $('mll').querySelectorAll('.mli')) y.setAttribute('aria-pressed', y === b);
  mailRead();
  $('mlr').scrollTop = 0;
  if (innerWidth <= 850) $('mlin').scrollIntoView({ block: 'start' });
};
$('mlr').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  const x = flGot.get(R);
  const m = x.mails.find((m) => m.key === mlAt);
  const t = b.closest('[data-f]');
  const f = t && x.list.find((f) => f.key === t.dataset.f);
  if (b.dataset.back !== undefined) {
    const k = mlAt;
    mlAt = '';
    $('mlin').classList.remove('one');
    const y = [...$('mll').querySelectorAll('.mli')].find((y) => y.dataset.k === k);
    if (y) y.focus();
  } else if (b.dataset.cv !== undefined) toConv(m.i);
  else if (b.dataset.v !== undefined) {
    mlPlain = b.dataset.v === '1';
    mailRead();
    $('mlr').querySelector(`[data-v="${b.dataset.v}"]`).focus({ preventScroll: true });
  } else if (f && b.dataset.th !== undefined) zoom(f);
  else if (f && b.dataset.dl !== undefined) flTake([f], false, b);
};

/* search */
const srQ = () => ({
  mode: srMode,
  s: srMode === 'text' ? $('srq').value.trim() : $('srq').value,
  cs: $('srcs').checked ? 1 : 0,
});
async function srRun() {
  const r = R;
  const src = SRCS.get(r);
  const q = srQ();
  if (!src || !R.cap.files.length) return;
  if (srJob) srJob.stop();
  srRes = null;
  srSay = null;
  srN = 100;
  try {
    Engine.needle(q);
  } catch (e) {
    srSay = [/^sr\.e/.test(e.message) ? e.message : 'sr.bad', {}, 1];
    return searchTab();
  }
  const res = (srRes = { q, L: [], n: 0, done: 0 });
  let t = 0;
  const j = (srJob = Job.search({ src, opt: flOpt(), q }, (m) => {
    if (srJob !== j) return;
    if (m.p !== undefined) j.p = m.p;
    if (m.n !== undefined) res.n = m.n;
    if (m.L) res.L.push(...m.L);
    if (!t) {
      t = setTimeout(() => {
        t = 0;
        if (srJob === j && tab === 'search') searchTab();
      }, 300);
    }
  }));
  searchTab();
  let x = null;
  let bad = 0;
  try {
    x = await j.done;
  } catch (e) {
    console.warn(e);
    bad = 1;
  }
  clearTimeout(t);
  if (srJob === j) srJob = null;
  else if (srRes !== res) return;
  if (r !== R) return;
  res.L.sort((a, b) => a.i - b.i);
  if (x) Object.assign(res, x, { done: 1 });
  else srSay = [bad ? 'sr.bad' : 'sr.halt', {}, bad];
  if (x) log('lg.search', { n: x.n });
  searchTab();
}
const srVia = (h) =>
  [
    h.tls ? tr('sr.v.tls') : '',
    h.via !== 'raw' && h.via !== 'body' ? tr('sr.v.' + h.via) : '',
    /^(utf16|pct|latin1)$/.test(h.how) ? tr('sr.h.' + h.how) : '',
  ]
    .filter(Boolean)
    .join(' · ');
function searchTab() {
  if (!R) return;
  stringTab();
  if (xsOn) return;
  const text = !R.cap.files.length;
  const j = srJob;
  const x = srRes;
  for (const b of $('srm').children) b.setAttribute('aria-pressed', b.dataset.m === srMode);
  $('srq').placeholder = tr('sr.ph.' + srMode);
  $('srcsl').hidden = srMode === 'hex';
  $('srhint').textContent = tr('sr.d.' + srMode);
  $('srgo').disabled = text;
  const p = j ? Math.round((j.p || 0) * 100) : 0;
  $('srp').hidden = !j;
  $('srpt').textContent = j ? tr('sr.run', { p }) : '';
  $('srpb').firstElementChild.style.width = p + '%';
  $('srpb').setAttribute('aria-valuenow', p);
  $('srs').className = srSay && srSay[2] ? 'errm fail' : '';
  $('srtl').innerHTML = text ? '' : ctTls();
  $('srs').textContent = text
    ? tr('ct.text')
    : [
        srSay && tr(srSay[0], srSay[1]),
        x && (x.n || x.done)
          ? x.n
            ? tr('sr.sum', { n: x.n, q: x.q.s }) + (x.done ? ' ' + tr('sr.in', { n: x.convs }) : '')
            : tr('sr.none', { q: x.q.s })
          : '',
        x && x.n > x.L.length && x.L.length ? tr('sr.cap', { n: x.L.length }) : '',
        x && x.blind ? tr('sr.blind', { n: x.blind }) : '',
      ]
        .filter(Boolean)
        .join(' ');
  const has = x && x.L.length;
  $('sract').hidden = !has;
  $('srsee').disabled = !!j;
  $('srtb').innerHTML = has
    ? tabl(
        'sr',
        [['sr.h.x'], ['fl.h.w', (h) => h.a + h.b], ['fl.h.t', (h) => h.t], ['']],
        x.L,
        (h, i) =>
          `<tr data-n="${i}"><td class="srx"><span class="mono">${esc(h.pre)}<mark>${esc(h.m)}</mark>${h.cut ? '…' : ''}${esc(h.post)}</span>${h.hx ? `<small class="mono">${esc(h.hx[0])} <mark>${esc(h.hx[1])}</mark> ${esc(h.hx[2])}</small>` : ''}${srVia(h) ? `<small>${esc(srVia(h))}</small>` : ''}<td class="wrap">${h.a ? `<span class="mono">${esc(endp(h.a, h.ap))} → ${esc(endp(h.b, h.bp))}</span>` : ''}<small>${esc([h.p, svc(h.bp) || svc(h.ap), whoIs(h.b) || whoIs(h.a)].filter(Boolean).join(' · '))}</small><td class="flac" title="${esc(utc(h.t))}">${I18N.fix(Math.max(0, h.t), 3)} s<td class="flac"><button data-pk>${esc(tr('sr.pk', { n: h.i }))}</button> <button class="lk" data-cv>${esc(tr('sr.cv'))}</button></tr>`,
        'fl.no',
        srN,
      ) + more(x.L.length, srN)
    : '';
}
REDO.sr = () => searchTab();
const srCsv = (x) =>
  csv([
    [
      'packet',
      'time_utc',
      'protocol',
      'source',
      'source_port',
      'destination',
      'destination_port',
      'inside_tls',
      'found_in',
      'written_as',
      'before',
      'match',
      'after',
    ],
    ...x.L.map((h) => [
      h.i,
      x.t0 > 1e8 ? I18N.iso(x.t0 + h.t) : '',
      h.p,
      h.a,
      h.ap,
      h.b,
      h.bp,
      h.tls ? 'yes' : 'no',
      {
        raw: 'packets',
        body: 'http body',
        zip: 'compressed http body',
        h2: 'http/2 or http/3 body',
        head: 'http/2 or http/3 headers',
        mail: 'e-mail part',
        dns: 'dns',
      }[h.via],
      h.how,
      h.pre,
      h.m,
      h.post,
    ]),
  ]);
$('srf').onsubmit = (e) => {
  e.preventDefault();
  srRun();
};
$('srx').onclick = () => {
  if (srJob) srJob.stop();
};
$('srm').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) {
    srMode = b.dataset.m;
    if (srSay && srSay[2]) srSay = null;
    searchTab();
    $('srq').focus();
  }
};
$('srcsv').onclick = (e) =>
  save(plainName() + '-search.csv', new Blob([srCsv(srRes)], { type: 'text/csv' }), e.currentTarget, 'sr.csv');
$('srsee').onclick = () => {
  const x = srRes;
  const S = x && convsOf(x.L.map((h) => h.i));
  if (S && S.size) {
    setFocus(
      () => tr('sr.foc'),
      S,
      Math.max(
        0,
        x.L.reduce((m, h) => Math.min(m, h.t), Infinity),
      ),
    );
  }
};
$('srtb').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.more !== undefined) {
    srN += 300;
    return searchTab();
  }
  const t = b.closest('tr[data-n]');
  const h = t && srRes.L[t.dataset.n];
  if (!h) return;
  if (b.dataset.pk !== undefined) toPack(h.i);
  else if (b.dataset.cv !== undefined) toConv(h.i);
};
for (const k of ['p-logins', 'p-mail', 'p-search']) {
  $(k).addEventListener('click', (e) => {
    const b = e.target.closest('button');
    if (!b) return;
    if (b.dataset.bm !== undefined) bmBox();
    else if (b.dataset.go !== undefined) flScan();
    else if (b.dataset.stop !== undefined && flJob) flJob.stop();
  });
}
