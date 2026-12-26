/* ---------- files that crossed the network: the list, the download and the question to VirusTotal ----------
   The list is made when the tab is opened, in one more reading of the capture (files.js). No content stays in this page: a download reads it again. */
const FLAUTO = 200 << 20;
const FLMAX = 2e9;
const flGot = new WeakMap();
const flSel = new Set();
let flF = 'top';
let flN = 100;
let flJob = null;
let flSay = null;
let flFor = null;
const FLK = ['exe', 'script', 'office', 'pdf', 'arc', 'bin', 'img', 'av', 'font', 'web', 'data', 'text'];
const flDanger = (f) => f.k === 'exe' || f.k === 'script' || f.ty === 'ooxmlm';
const flMail = (f) => f.p === 'smtp' || f.p === 'pop3' || f.p === 'imap';
const flOpt = () => ({ ...bmCut(R.cap), ...(R.boss && { boss: R.boss }) });
const flName = (f) => (flDanger(f) ? f.name + '.bin' : f.name);
const flGui = (f) => 'https://www.virustotal.com/gui/file/' + f.sha;
const flShown = (L) => {
  const q = $('flq').value.trim().toLowerCase();
  return L.filter(
    (f) =>
      (flF === 'all' || (flF === 'top' ? f.top : f.k === flF)) &&
      (!q || [f.name, f.host, f.url, f.a, f.b, f.sha, f.ct].join(' ').toLowerCase().includes(q)),
  );
};
const flWhole = (L) => L.filter((f) => f.sha);
const flSum = (L) => L.reduce((n, f) => n + f.size, 0);
const flNote = (f) => (f.st === 'ok' ? '' : tr('fl.st.' + f.st, { x: f.enc }));
async function flScan() {
  const r = R;
  const src = SRCS.get(r);
  if (!src || flJob) return;
  flSay = null;
  const j = (flJob = Job.files({ src, opt: flOpt() }, (p) => {
    j.p = p;
    flLine();
  }));
  fileTab();
  let x = null;
  let bad = 0;
  try {
    x = await j.done;
  } catch (e) {
    console.warn(e);
    bad = 1;
  }
  if (flJob === j) flJob = null;
  if (r !== R) return fileTab();
  if (x) {
    flGot.set(r, x);
    log('lg.files', { n: x.list.length, m: x.list.filter((f) => f.top).length });
  } else flSay = [bad ? 'fl.bad' : 'fl.halt', {}, bad];
  fileTab();
}
function flLine() {
  const j = flJob;
  const p = j ? Math.round((j.p || 0) * 100) : 0;
  $('flp').hidden = !j;
  $('flpt').textContent = j ? tr(j.dl ? 'fl.dl' : 'fl.run', { p }) : '';
  $('flpb').firstElementChild.style.width = p + '%';
  $('flpb').setAttribute('aria-valuenow', p);
  ctLine();
}
function fileTab() {
  if (!R) return;
  if (flFor !== R) {
    flFor = R;
    flSel.clear();
    flN = 100;
    flF = 'top';
    $('flq').value = '';
    flSay = null;
    if (flJob) flJob.stop();
  }
  const x = flGot.get(R);
  {
    const n = x ? x.list.filter((f) => f.top).length : 0;
    $('bF').textContent = n || '';
    $('bF').className = x && x.list.some((f) => f.fake) ? 'hot' : '';
  }
  ctDraw();
  if (tab !== 'files') return;
  const src = SRCS.get(R);
  const text = !R.cap.files.length;
  const sz = srcSize(src);
  if (!x && !flJob && !flSay && !text && sz <= FLAUTO) return void flScan();
  flLine();
  const C = R.boss
    ? bmTls(R).filter((c) => c.tk.s !== 'open')
    : R.C.filter((c) => c.sni || (c.proto === 'UDP' && c.port === 443));
  const n = text ? 0 : C.length;
  $('fln').hidden = !n || !x;
  $('flnt').textContent = n ? tr('fl.tls', { n }) : '';
  $('flb').hidden = !!R.boss;
  $('flsm').hidden = !x || !x.smb;
  $('flsm').textContent = x && x.smb ? tr('fl.smb', { n: x.smb }) : '';
  $('flw').hidden = !!x || !!flJob;
  $('flwt').textContent = text ? tr('fl.text') : flSay && !x ? tr(...flSay) : tr('fl.big', { b: sz });
  $('flgo').hidden = text;
  $('flbd').hidden = !x;
  if (!x) return;
  const L = x.list;
  const S = flShown(L);
  const W = flWhole(S);
  const M = flWhole(L).filter((f) => flSel.has(f.key));
  const has = !!L.length;
  $('flbar').hidden = !has;
  const cnt = (k) => L.filter((f) => k === 'all' || (k === 'top' ? f.top : f.k === k)).length;
  $('flf').innerHTML = ['top', 'all', ...FLK.filter((k) => cnt(k))]
    .map(
      (k) =>
        `<option value="${k}">${esc(tr(k === 'top' || k === 'all' ? 'fl.f.' + k : 'fl.k.' + k))} (${nf(cnt(k))})</option>`,
    )
    .join('');
  $('flf').value = flF;
  $('flz').textContent = M.length ? tr('fl.zip', { n: M.length, b: flSum(M) }) : tr('fl.zip0');
  $('flz').disabled = !M.length || !!flJob;
  const V = [...new Set(M.map((f) => f.sha))];
  $('flv').textContent = V.length ? tr('fl.vt', { n: V.length }) : tr('fl.vt0');
  $('flv').disabled = !V.length || !!vtJob;
  $('flall').disabled = !W.length;
  $('flclr').disabled = !M.length;
  $('flvs').hidden = !vtJob;
  {
    const s =
      flSay ||
      (vtSay && ((vtJob && vtJob.files) || vtSay.files) ? [vtSay[0], vtSay[1], /^vt\.e\./.test(vtSay[0])] : null);
    $('fls').textContent = s ? tr(s[0], s[1]) + (s[3] ? ' ' + tr(...s[3]) : '') : '';
    $('fls').className = s && s[2] ? 'errm fail' : 'mut';
  }
  const when = (f) => Math.max(0, f.ts - R.cap.t0);
  const at = (f) => `${esc(f.a)} ${f.up ? '→' : '←'} ${esc(f.host && !flMail(f) ? f.host : f.b)}`;
  const how = (f) =>
    [
      (flMail(f) ? tr('fl.mail') : tr(f.up ? 'fl.up' : 'fl.dn')) +
        ', ' +
        {
          http: 'HTTP',
          h2: 'HTTP/2',
          h3: 'HTTP/3',
          ftp: 'FTP',
          tftp: 'TFTP',
          smb: 'SMB',
          smtp: 'SMTP',
          pop3: 'POP3',
          imap: 'IMAP',
        }[f.p] +
        (f.s3 ? ' (S3)' : '') +
        (f.tls && f.p !== 'h3' ? ' + TLS' : ''),
    ].join('');
  $('fltb').innerHTML = S.length
    ? tabl(
        'fl',
        [
          [''],
          ['fl.h.n', (f) => f.name],
          ['fl.h.k', (f) => tr('fl.t.' + f.ty)],
          ['#fl.h.s', (f) => f.size],
          ['fl.h.w', (f) => f.host || f.b],
          ['fl.h.t', when],
          [
            'fl.h.h',
            (f) => {
              const o = VT.get(f.sha);
              return o ? (o.none ? -1 : vtBad(o)) : null;
            },
            -1,
          ],
          [''],
        ],
        S,
        (f) => {
          const vt = f.sha && VT.get(f.sha);
          const hot = f.fake || (vt && vt.mal > 2);
          return `<tr class="${hot ? 'fail hotr' : ''}" data-k="${esc(f.key)}"><td><input type="checkbox" data-fl aria-label="${esc(tr('fl.mark', { x: f.name }))}" ${flSel.has(f.key) ? 'checked' : ''} ${f.sha ? '' : 'disabled'}><td class="wrap">${thumb(f)}<b>${esc(f.name)}</b>${f.fake ? `<small class="fail st">${esc(tr('fl.fake', { x: f.fake }))}</small>` : ''}${f.st === 'ok' ? '' : `<small class="warn st">${esc(flNote(f))}</small>`}${f.url && f.url !== f.name ? `<small>${esc(clip(f.url, 90))}</small>` : ''}<td>${esc(tr('fl.t.' + f.ty))}${f.ct && f.ct !== 'application/octet-stream' ? `<small>${esc(clip(f.ct, 46))}</small>` : ''}<td class="num" title="${nf(f.size)} B">${size(f.size)}<td class="wrap"><span class="mono">${at(f)}</span><small>${esc(how(f))}</small><td class="flac" title="${esc(utc(when(f)))}">${I18N.fix(when(f), 3)} s<td>${f.sha ? `<button class="lk mono" data-cp title="${esc(tr('fl.cph'))}">${f.sha.slice(0, 16)}…</button>${vt ? `<small>${vt.none ? `<b class="vt mut">${esc(tr('vt.unkf'))}</b>` : vtOne(f.sha)}</small>` : ''}` : '<span class="mut">–</span>'}<td class="flac">${f.sha ? `<button data-one ${flJob ? 'disabled' : ''}>${esc(tr('fl.one'))}</button> <a href="${esc(flGui(f))}" target="_blank" rel="noopener noreferrer">${esc(tr('fl.gui'))} ↗</a> ` : ''}<button class="lk" data-cv>${esc(tr('fl.conv'))}</button>${f.ml ? ` <button class="lk" data-ml>${esc(tr('ml.see'))}</button>` : ''}</tr>`;
        },
        'fl.no',
        flN,
      ) + more(S.length, flN)
    : `<p class="vtout">${esc(!has ? tr('fl.none') : flF === 'top' && !$('flq').value ? tr('fl.no1', { n: L.length }) : tr('fl.no'))}</p>`;
  if (x.over) {
    $('fltb').insertAdjacentHTML('beforeend', `<p class="vtout mut">${esc(tr('fl.over', { n: L.length }))}</p>`);
  }
}
REDO.fl = () => fileTab();
const flCsv = (L) =>
  csv([
    [
      'name',
      'type',
      'declared_type',
      'bytes',
      'sha256',
      'state',
      'direction',
      'protocol',
      'inside_tls',
      'client',
      'server',
      'port',
      'host',
      'address',
      'first_packet',
      'time_utc',
      'virustotal_flagged',
      'virustotal_engines',
    ],
    ...L.map((f) => {
      const o = f.sha && VT.get(f.sha);
      return [
        f.name,
        I18N.D['fl.t.' + f.ty][0],
        f.ct,
        f.size,
        f.sha,
        { ok: 'whole', cut: 'incomplete', part: 'piece', enc: 'compressed', big: 'compressed' }[f.st],
        f.up ? 'sent' : 'received',
        f.p + (f.s3 ? ' s3' : ''),
        f.tls ? 'yes' : 'no',
        f.a,
        f.b,
        f.port,
        f.host,
        f.url,
        f.i,
        f.ts > 1e8 ? I18N.iso(f.ts) : '',
        o && !o.none ? vtBad(o) : '',
        o && !o.none ? o.all : '',
      ];
    }),
  ]);
// L: files of the list. zip: all in one .zip
async function flTake(L, zip, b) {
  const src = SRCS.get(R);
  const r = R;
  if (!src || flJob || !L.length) return;
  if (flSum(L) > FLMAX) {
    flSay = ['fl.dlbig', {}, 1];
    return fileTab();
  }
  const pass = zip && $('flpw').checked ? 'infected' : '';
  const want = L.map((f) => ({
    key: f.key,
    sha: f.sha,
    e: f.e,
    ts: f.ts,
    only: f.only,
    name: zip && pass ? f.name : flName(f),
  }));
  flSay = null;
  const j = (flJob = Job.files(
    {
      src,
      opt: flOpt(),
      want,
      zip: zip ? { pass, extra: [{ name: 'packettriage-files.csv', text: flCsv(L) }] } : null,
    },
    (p) => {
      j.p = p;
      flLine();
    },
  ));
  j.dl = 1;
  fileTab();
  let x = null;
  let bad = 0;
  try {
    x = await j.done;
  } catch (e) {
    console.warn(e);
    bad = 1;
  }
  if (flJob === j) flJob = null;
  if (r !== R) return fileTab();
  if (!x) flSay = bad ? ['fl.dlx', {}, 1] : null;
  else if (!x.blob) flSay = ['fl.dlx', {}, 1];
  else {
    const nm = zip ? plainName() + '-files.zip' : want[0].name;
    flSay = ['fl.dlok', { x: nm, b: x.blob.size }, 0, x.bad.length ? ['fl.dlbad', { n: x.bad.length }] : 0];
    save(nm, x.blob, b, zip ? 'fl.zip0' : 'fl.one');
    log('lg.filed', { n: L.length - x.bad.length, x: nm });
  }
  fileTab();
}
const flAt = (e) => {
  const t = e.target.closest('tr[data-k]');
  return t && flGot.get(R).list.find((f) => f.key === t.dataset.k);
};
$('flgo').onclick = () => flScan();
$('flx').onclick = () => {
  if (flJob) flJob.stop();
};
$('flb').onclick = () => bmBox();
$('flf').onchange = (e) => {
  flF = e.target.value;
  flN = 100;
  fileTab();
};
{
  let t = 0;
  $('flq').oninput = () => {
    clearTimeout(t);
    t = setTimeout(() => {
      flN = 100;
      fileTab();
    }, 180);
  };
}
$('flall').onclick = () => {
  for (const f of flWhole(flShown(flGot.get(R).list))) flSel.add(f.key);
  flSay = null;
  fileTab();
};
$('flclr').onclick = () => {
  flSel.clear();
  flSay = null;
  fileTab();
};
const flMarked = () => flWhole(flGot.get(R).list).filter((f) => flSel.has(f.key));
$('flz').onclick = (e) => flTake(flMarked(), true, e.currentTarget);
$('flcsv').onclick = (e) =>
  save(
    plainName() + '-files.csv',
    new Blob([flCsv(flShown(flGot.get(R).list))], { type: 'text/csv' }),
    e.currentTarget,
    'fl.csv',
  );
$('flv').onclick = () => {
  if (!vtKey()) return vtKeyBox(true);
  flSay = null;
  vtRun(
    [...new Set(flMarked().map((f) => f.sha))].slice(0, 500).map((v) => ({ k: 'file', v })),
    true,
  );
};
$('flvs').onclick = () => vtEnd('vt.halt');
$('fltb').onchange = (e) => {
  const f = e.target.dataset.fl !== undefined && flAt(e);
  if (!f) return;
  if (e.target.checked) flSel.add(f.key);
  else flSel.delete(f.key);
  flSay = null;
  const k = f.key;
  fileTab();
  const c = [...$('fltb').querySelectorAll('tr[data-k]')].find((t) => t.dataset.k === k);
  if (c) c.querySelector('input').focus({ preventScroll: true });
};
$('fltb').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.more !== undefined) {
    flN += 300;
    return fileTab();
  }
  const f = flAt(e);
  if (!f) return;
  if (b.dataset.th !== undefined) zoom(f);
  else if (b.dataset.cp !== undefined) copy(f.sha, b);
  else if (b.dataset.one !== undefined) flTake([f], false, b);
  else if (b.dataset.ml !== undefined) {
    mlF = '';
    $('mlq').value = '';
    mlAt = f.ml;
    mlN = Math.max(100, flGot.get(R).mails.findIndex((m) => m.key === f.ml) + 1);
    go('mail');
  } else if (b.dataset.cv !== undefined) {
    const i = R.P.i.subarray(0, R.P.length).indexOf(f.i);
    const c = i < 0 ? undefined : R.P.at(i).c;
    if (c !== undefined) ladder(R.C[c]);
  }
};
