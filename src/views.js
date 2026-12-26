/* ================= assets, root cause, performance, security and evidence =================
   Everything on these views comes from R (the analysis of the open capture) or was typed here by the analyst.
   Nothing is stored: case data and notes live in memory and leave only through the export buttons. */
const utc = (t) =>
  R && R.cap.t0 > 1e8
    ? I18N.iso(R.cap.t0 + t)
        .replace('T', ' ')
        .replace('Z', ' UTC')
    : '';
const dayOf = (t) => (utc(t) ? I18N.day(R.cap.t0 + t) : '');
const pct = (v) => I18N.fix(v * 100, v && v < 0.1 ? 2 : 1) + '%';
const rate = (b) =>
  b == null
    ? '–'
    : b < 1e6
      ? I18N.fix(b / 1e3, 1) + ' kbit/s'
      : b < 1e9
        ? I18N.fix(b / 1e6, 1) + ' Mbit/s'
        : I18N.fix(b / 1e9, 2) + ' Gbit/s';
const sevOf = (ids) => ids.map((i) => R.D[i].sev).sort((a, b) => SO[a] - SO[b])[0] || 'na';
const ttl = (i) => Engine.txt(R.D[i]).t;
const chips = (a, c = '') =>
  a.length ? `<span class="chips">${a.map((x) => `<span class="${c}">${esc(x)}</span>`).join('')}</span>` : '';
const tbl = (head, rows, none, id) =>
  rows.length
    ? `<div class="scroll"><table class="tb"><thead>${thead(head, id)}</thead><tbody>${rows.join('')}</tbody></table></div>`
    : `<p class="sh mut">${esc(tr(none))}</p>`;
/* Data tables sort by any column with a click on its title: first click, second click the other way, third click back to the order of the page.
   A column is [title, value of a row, first direction]; "#" in front of the title means a number, which starts from the largest. The whole list is
   sorted, not only the rows on screen, rows without a value stay at the end, and the choice of each table lasts while the page is open. */
const ORD = {};
const REDO = { cb: () => table() };
const thead = (head, id) =>
  '<tr>' +
  head
    .map((h, i) => {
      const [k, key] = Array.isArray(h) ? h : [h];
      const t = esc(tr(k.replace('#', '')));
      const o = ORD[id];
      const on = o && o.c === i;
      return `<th${/^#/.test(k) ? ' class="num"' : ''}${on ? ` aria-sort="${o.d > 0 ? 'ascending' : 'descending'}"` : ''}>${id && key ? `<button class="so" data-so="${id}|${i}|${h[2] || (/^#/.test(k) ? -1 : 1)}" title="${esc(tr('x.sort'))}">${t}<i aria-hidden="true">${on ? (o.d > 0 ? '▲' : '▼') : '↕'}</i></button>` : t}</th>`;
    })
    .join('') +
  '</tr>';
// -> positions of the list in the order chosen, or null when it is the order of the page
function order(id, cols, list) {
  const o = ORD[id];
  const key = o && cols[o.c] && cols[o.c][1];
  if (!key) return null;
  const n = list.length;
  const K = new Float64Array(n);
  const S = new Map();
  let text = null;
  for (let i = 0; i < n; i++) {
    const v = key(list[i]);
    if (v === null || v === undefined || v === '' || v !== v) K[i] = NaN;
    else if (typeof v === 'number') K[i] = v;
    else {
      text = text || [];
      let r = S.get(v);
      if (r === undefined) {
        S.set(v, (r = text.length));
        text.push(v);
      }
      K[i] = r;
    }
  }
  if (text) {
    const C = new Intl.Collator(I18N.locale, { numeric: true, sensitivity: 'base' });
    const R0 = new Float64Array(text.length);
    let r = 0;
    text
      .map((t, i) => i)
      .sort((a, b) => C.compare(text[a], text[b]))
      .forEach((x, i, A) => {
        if (i && C.compare(text[A[i - 1]], text[x])) r = i;
        R0[x] = r;
      });
    for (let i = 0; i < n; i++) if (K[i] === K[i]) K[i] = R0[K[i]];
  }
  return Uint32Array.from({ length: n }, (_, i) => i).sort((a, b) => {
    const x = K[a];
    const y = K[b];
    return x !== x || y !== y ? (x !== x) - (y !== y) || a - b : (x - y) * o.d || a - b;
  });
}
// a table that sorts: row(x, position in the list), and only the first n are drawn
const tabl = (id, cols, list, row, none, n = list.length) => {
  const P = order(id, cols, list);
  const L = [];
  for (let k = 0; k < Math.min(n, list.length); k++) {
    const i = P ? P[k] : k;
    L.push(row(list[i], i));
  }
  return tbl(cols, L, none, id);
};
document.addEventListener(
  'click',
  (e) => {
    const b = e.target.closest('[data-so]');
    if (!b) return;
    e.stopPropagation();
    const [id, c, d] = b.dataset.so.split('|');
    const o = ORD[id];
    if (!o || o.c !== +c) ORD[id] = { c: +c, d: +d };
    else if (o.d === +d) o.d = -d;
    else delete ORD[id];
    REDO[id]();
    const f = document.querySelector(`[data-so^="${id}|${c}|"]`);
    if (f) f.focus({ preventScroll: true });
  },
  true,
); // before the panels, whose buttons mean other things
const sevR = (s) => (s in SO ? 3 - SO[s] : 0);
// MITRE gives no color to a tactic: these are ours, and the name of the tactic is always written on the label too
const mitreOne = (t, n) =>
  `<a class="att" data-k="${t.tactics[0] || ''}" target="_blank" rel="noopener noreferrer" href="https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/">${t.tactics.length ? `<i>${esc(t.tactics.map((x) => tr('ta.' + x)).join(', '))}</i>` : ''}<span class="mono">${esc(t.id)}</span> ${esc(t.name)}${n > 1 ? ` <b>${n}</b>` : ''}</a>`;
// in the order of the ATT&CK matrix
const TACTICS =
  'initial-access persistence privilege-escalation evasion credential-access discovery lateral-movement collection command-and-control exfiltration impair-process-control impact'.split(
    ' ',
  );
const mitre = (sig) =>
  Engine.attack(sig)
    .map((t) => mitreOne(t))
    .join('');
const makers = (() => {
  let m = null;
  return (mac) => {
    if (!mac || mac.length < 8) return '';
    if (parseInt(mac.slice(0, 2), 16) & 2 && !mac.startsWith('52:54:00')) return tr('as.local');
    if (!m) {
      m = new Map();
      for (const l of OUI.trim().split('\n')) {
        const [n, p] = l.split('\t');
        let x = 0;
        for (const d of p.split(' ')) {
          x += parseInt(d, 36);
          m.set(x, n);
        }
      }
    }
    return m.get(parseInt(mac.slice(0, 8).replace(/:/g, ''), 16)) || '';
  };
})();
const hostName = (ip) => {
  const h = R.hosts.list.find((x) => x.ip === ip);
  return (h && h.nm) || R.names.get(ip) || '';
};
const ipl = (ip) => `<button class="lk mono" data-host="${esc(ip)}">${esc(ip)}</button>`;
const osName = (o) => (o ? o.d || tr('os.' + o.f) : tr('os.none'));
const more = (n, s) => (n > s ? `<div class="sh"><button data-more>${esc(tr('x.more'))}</button></div>` : '');

/* ---------- assets ---------- */
let aN = 60;
function assets() {
  if (!R) return;
  const H = R.hosts.list;
  const q = $('aq').value.trim().toLowerCase();
  const ro = $('ar').value;
  {
    const have = [...new Set(H.flatMap((h) => h.role))].sort();
    $('ar').innerHTML =
      `<option value="">${esc(tr('as.anyrole'))}</option>` +
      have.map((r) => `<option value="${r}">${esc(tr('ro.' + r))}</option>`).join('');
    $('ar').value = have.includes(ro) ? ro : '';
  }
  const L = H.filter(
    (h) =>
      (!$('ar').value || h.role.includes($('ar').value)) &&
      (!q ||
        [
          h.ip,
          h.nm,
          h.mac,
          makers(h.mac),
          osName(h.os),
          ...h.alt.map((a) => a[1]),
          ...h.role.map((r) => tr('ro.' + r)),
          ...h.sv.map((s) => s.port + ' ' + svc(s.port)),
          ...h.soft,
        ]
          .join(' ')
          .toLowerCase()
          .includes(q)),
  );
  $('asd').textContent =
    tr('as.d', { n: H.length + R.hosts.more }) +
    (R.hosts.more ? ' ' + tr('as.more', { n: H.length }) : '') +
    (R.hosts.silent ? ' ' + tr('as.silent', { n: R.hosts.silent }) : '');
  $('al').innerHTML =
    tabl(
      'al',
      [
        ['as.host', (h) => h.nm || h.ip],
        ['as.role', (h) => h.role.map((r) => tr('ro.' + r)).join(', ')],
        ['as.os', (h) => (h.os ? osName(h.os) : '')],
        ['as.mac', (h) => (h.mac ? makers(h.mac) || h.mac : '')],
        [
          'as.sv',
          (h) =>
            h.sv
              .slice(0, 4)
              .map((s) => (svc(s.port) || s.proto.toLowerCase()) + ' ' + s.port)
              .join(', '),
        ],
        ['#cv.vol', (h) => h.tx + h.rx],
        [
          '#si.col',
          (h) => {
            const [a, b] = Report.seenOf(h);
            return b ? a / b : 0;
          },
        ],
        [
          '#as.find',
          (h) => {
            const s = h.f.filter((i) => R.D[i].sev !== 'info');
            return s.length ? sevR(sevOf(s)) * 1e6 + s.length : null;
          },
        ],
      ],
      L,
      (h) => {
        const mk = makers(h.mac);
        const s = h.f.filter((i) => R.D[i].sev !== 'info');
        return `<tr data-host="${esc(h.ip)}"><td><button class="lk">${esc(h.nm || h.ip)}</button>${h.nm ? `<small class="mono">${esc(h.ip)}</small>` : ''}<td>${chips(h.role.map((r) => tr('ro.' + r)))}<td>${esc(osName(h.os))}${h.os ? `<small>${esc(tr('cf.' + h.os.c))}</small>` : ''}<td>${h.mac ? `${esc(mk || tr('as.nomaker'))}<small class="mono">${esc(h.mac)}</small>` : `<small>${esc(tr(h.via ? 'as.via' : 'as.nomac'))}</small>`}<td class="wrap">${esc(
          h.sv
            .slice(0, 4)
            .map((s) => (svc(s.port) || s.proto.toLowerCase()) + ' ' + s.port)
            .join(', '),
        )}${h.sv.length > 4 ? ' +' + (h.sv.length - 4) : ''}<td class="num">${size(h.tx + h.rx)}<td class="num">${(([a, b]) => `<span class="sgt" title="${esc(tr('si.colt', { a, b }))}">${a}/${b}</span>`)(Report.seenOf(h))}<td class="num">${s.length ? `<i class="cnt ${sevOf(s)}">${s.length}</i>` : ''}</tr>`;
      },
      'as.none',
      aN,
    ) + more(L.length, aN);
}
REDO.al = assets;
$('aq').oninput = () => {
  aN = 60;
  assets();
};
$('ar').onchange = () => {
  aN = 60;
  assets();
};
$('al').onclick = (e) => {
  if (e.target.closest('[data-more]')) {
    aN += 200;
    return assets();
  }
  const r = e.target.closest('[data-host]');
  if (r) hostCard(r.dataset.host);
};
const WHY = { ua: 'User-Agent', dhcp: 'DHCP', ssh: 'SSH', http: 'HTTP Server', syn: 'TCP SYN', ttl: 'TTL' };
const SRC = {
  dhcp: 'DHCP',
  mdns: 'mDNS',
  llmnr: 'LLMNR',
  nbns: 'NetBIOS',
  lldp: 'LLDP/CDP',
  dns: 'DNS',
  tls: 'TLS SNI',
  http: 'HTTP Host',
};
const setOf = (ip) => {
  const s = new Set();
  let t = dur;
  for (const c of R.C) {
    if (c.a === ip || c.b === ip) {
      s.add(c.id);
      if (c.t0 < t) t = c.t0;
    }
  }
  return [s, t];
};
let hNow = '';
function hostCard(ip) {
  const h = R.hosts.list.find((x) => x.ip === ip);
  hNow = ip;
  if (!h) {
    const [s, t] = setOf(ip);
    if (s.size) setFocus(() => tr('tp.host', { x: ip }), s, t);
    return;
  }
  const dom = new Map();
  const pe = new Map();
  for (const c of R.C) {
    if (c.a !== ip && c.b !== ip) continue;
    const o = c.a === ip ? c.b : c.a;
    pe.set(o, (pe.get(o) || 0) + c.bytes);
    if (c.a !== ip) continue;
    if (c.tx) {
      for (const q of c.tx) {
        if (q.q) {
          dom.set(q.q, (dom.get(q.q) || 0) + 1);
        }
      }
    } else if (c.sni || (c.nm && c.nm.includes('.'))) dom.set(c.sni || c.nm, (dom.get(c.sni || c.nm) || 0) + 1);
  }
  const top = (m, n) => [...m].sort((a, b) => b[1] - a[1]).slice(0, n);
  const row = (k, v) => (v ? `<dt>${esc(tr(k))}</dt><dd>${v}</dd>` : '');
  const S = h.f.filter((i) => Engine.SIG[R.D[i].sig].step === 6);
  const N = h.f.filter((i) => Engine.SIG[R.D[i].sig].step !== 6);
  const fl = (k, a, no) =>
    `<section><h3>${esc(tr(k))}</h3>${a.map((i) => `<p class="fl ${R.D[i].sev}"><button class="lk" data-dx="${i}">${esc(ttl(i))}</button></p>`).join('') || `<p class="mut">${esc(tr(no))}</p>`}</section>`;
  $('hdh').textContent = h.nm || h.ip;
  $('hds').textContent = h.nm ? h.ip : '';
  $('hdb').innerHTML =
    `<div class="acts"><button class="pri" data-see>${esc(tr('as.see'))}</button><button data-ws="${esc((ip.includes(':') ? 'ipv6.addr' : 'ip.addr') + ' == ' + ip)}">${esc(tr('as.ws'))}</button>${R.cap.files.length ? `<button data-xp>${esc(tr('xp.b'))}</button>` : ''}</div>
<section><h3>${esc(tr('as.id'))}</h3><dl>${row('as.name', h.nm && esc(h.nm) + ' <small>(' + SRC[h.src] + ')</small>' + h.alt.map((a) => '<br>' + esc(a[1]) + ' <small>(' + SRC[a[0]] + ')</small>').join(''))}${row('as.mac', h.mac ? `<span class="mono">${esc(h.mac)}</span> ${esc(makers(h.mac) || tr('as.nomaker'))}` : esc(tr(h.via ? 'as.viad' : 'as.nomac', { m: h.via })))}${row('as.role', chips(h.role.map((r) => tr('ro.' + r))))}${GEO.length && geoOf(ip) ? row('geo.col', geoText(ip)) : ''}${row('VLAN', h.vlan.join(', '))}${row('VNI', h.vni.join(', '))}</dl></section>
<section><h3>${esc(tr('as.os'))}: ${esc(osName(h.os))}</h3>${h.os ? `<p class="hint">${esc(tr('cf.' + h.os.c + 'd'))}${h.os.mix ? ' ' + esc(tr('as.mix')) : ''}</p><dl>${h.os.why.map((w) => `<dt>${esc(WHY[w[0]])}</dt><dd class="mono">${esc(w[1])}</dd>`).join('')}</dl>` : `<p class="mut">${esc(tr('as.osno'))}</p>`}</section>
<section><h3>${esc(tr('as.beh'))}</h3><dl>${row('as.seen', esc(tr('d.whend', { a: sec(h.t0), b: sec(h.t1) })) + (utc(h.t0) ? `<br><small class="mono">${utc(h.t0)}</small>` : ''))}${row('as.io', esc(tr('as.iov', { a: size(h.tx), b: size(h.rx) })))}${row('as.peers', esc(tr('as.peersv', { a: h.pi, b: h.pe })))}${row('as.conv', esc(tr('as.convv', { n: h.nc, f: h.nf })))}${row('as.soft', h.soft.map(esc).join('<br>'))}${row('User-Agent', h.ua.map(esc).join('<br>'))}</dl></section>
<section><h3>${esc(tr('as.sv'))}</h3>${
      h.sv.length
        ? tabl(
            'hsv',
            [
              ['f.proto', (s) => s.proto],
              ['cv.server', (s) => s.port],
              ['#as.conv', (s) => s.n],
              ['#as.cl', (s) => s.cl],
            ],
            h.sv,
            (s) =>
              `<tr><td>${s.proto}<td>${s.port} ${esc(svc(s.port) || '')}<td class="num">${nf(s.n)}<td class="num">${nf(s.cl)}</tr>`,
          )
        : `<p class="mut">${esc(tr('as.nosv'))}</p>`
    }</section>
${fl('as.sec', S, 'as.nosec')}${fl('as.dx', N, 'as.nodx')}
<section class="sig6"><h3>${esc(tr('si.t'))}</h3><p class="hint">${esc(tr('si.d'))}</p>${Report.sight(h)
      .map(
        (v) =>
          `<div class="ql ${v.s}"><i></i><h4>${esc(v.name)}<small>${esc(v.state)}</small></h4><div><p>${esc(v.why)}</p></div></div>`,
      )
      .join('')}</section>
<section class="two"><section><h3>${esc(tr('as.dom'))}</h3>${
      top(dom, 12)
        .map((d) => `<p class="ln2"><span>${esc(d[0])}</span><b>${nf(d[1])}</b></p>`)
        .join('') || `<p class="mut">${esc(tr('as.nodom'))}</p>`
    }</section><section><h3>${esc(tr('as.with'))}</h3>${top(pe, 12)
      .map(
        (d) => `<p class="ln2"><span>${ipl(d[0])} <small>${esc(hostName(d[0]))}</small></span><b>${size(d[1])}</b></p>`,
      )
      .join('')}</section></section>`;
  if (!$('hdl').open) $('hdl').showModal();
  $('hdl').scrollTop = 0;
}
REDO.hsv = () => {
  const y = $('hdl').scrollTop;
  hostCard(hNow);
  $('hdl').scrollTop = y;
};
$('hdc').onclick = () => $('hdl').close();
$('hdl').onclick = (e) => {
  if (e.target === $('hdl')) return $('hdl').close();
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.ws) copy(b.dataset.ws, b);
  else if (b.dataset.host) hostCard(b.dataset.host);
  else if (b.dataset.dx) {
    $('hdl').close();
    go('diagnosis');
    openCase(b.dataset.dx);
  } else if (b.dataset.xp !== undefined) {
    const x = hNow;
    exportBox({ t: () => x, convs: setOf(x)[0] });
  } else if (b.dataset.see !== undefined) {
    $('hdl').close();
    const [s, t] = setOf(hNow);
    const x = hNow;
    setFocus(() => tr('tp.host', { x }), s, t);
  }
};

/* ---------- root cause ---------- */
// one explanation: how far it goes, what supports it, what speaks against it, what is missing, and the other causes with the reason they lost
function whyCause(h) {
  const c = Report.cause(R, h);
  const L = (k, l, cl) =>
    l.length ? `<p><b>${esc(tr(k))}</b></p><ul class="${cl}">${l.map((t) => `<li>${esc(t)}</li>`).join('')}</ul>` : '';
  const A = (k, l) =>
    l.length
      ? `<p><b>${esc(tr(k))}</b></p><ul>${l.map((a) => `<li><button class="lk" data-d="${a.d}">${esc(a.t)}</button><br>${esc(a.why)}.${a.tell ? `<br>${esc(a.tell)}` : ''}</li>`).join('')}</ul>`
      : '';
  return `${c.state ? `<p class="hs ${h.st}">${esc(c.state)}</p>` : ''}${L('hy.up', c.up, 'ok')}${L('hy.dn', c.dn, 'warn')}${L('hy.miss', c.miss, 'warn')}${A(
    h.k === 'sequence' ? 'hy.alts' : 'hy.alt',
    c.alt.filter((a) => !a.out),
  )}${A(
    'hy.ruled',
    c.alt.filter((a) => a.out),
  )}${c.more ? `<p>${esc(c.more)}</p>` : ''}`;
}
function roots() {
  const X = R.rca;
  const n = X.trees.reduce((s, t) => s + t.ids.length, 0);
  const seq = X.trees.some((t) => X.links.some((l) => l.k === 's' && t.ids.includes(l.a)));
  $('rc').hidden = !X.trees.length;
  if (!X.trees.length) return;
  $('rcd').textContent =
    tr('rc.d', { n, c: X.trees.length }) +
    (X.alone.length ? ' ' + tr('rc.alone', { n: X.alone.length }) : '') +
    (X.weak ? ' ' + tr(X.weak, { n: X.lost }) : '') +
    ((n) => (n ? ' ' + tr('hy.open', { n }) : ''))(X.hypotheses.list.filter((h) => h.tie).length);
  const btn = (i) => `<button class="lk" data-d="${i}">${esc(ttl(i))}</button>`;
  $('rcl').innerHTML = X.trees
    .map((t) => {
      const kids = (i, k) =>
        X.links
          .filter((l) => l.a === i)
          .sort((p, q) => R.D[p.b].on - R.D[q.b].on)
          .map(
            (l) =>
              `<li class="${R.D[l.b].sev}"><div><time>${esc(sec(R.D[l.b].on))}</time>${btn(l.b)}<details class="hy"><summary>${esc(tr(Report.linkName(R, l)))}. ${esc(tr(l.k === 's' ? 'hy.step' : 'hy.why'))}</summary>${whyCause(Report.causeOf(R, l.b))}</details></div>${k < 6 ? ((s) => s && `<ol>${s}</ol>`)(kids(l.b, k + 1)) : ''}</li>`,
          )
          .join('');
      const d = R.D[t.root];
      const x = Engine.txt(d);
      const first = X.links.some((l) => l.k === 's' && l.a === t.root);
      const nx = Report.nextOf(
        R,
        X.hypotheses.roots.find((r) => r.root === t.root),
      );
      return `<article class="rt ${d.sev}" data-root="${t.root}"><div><h3>${esc(tr(first ? 'rc.first' : 'rc.cause'))}<time>${esc(sec(d.on))}</time></h3><p class="big">${btn(t.root)}</p><p class="mut">${esc(x.w)}</p><p class="mut">${esc(tr(d.conf))}</p>${x.x[0] ? `<div class="do"><h3>${esc(tr('rc.check'))}</h3><p>${rich(esc(x.x[0]))}</p></div>` : ''}<div class="cn"><h3>${esc(tr('cn.t'))}</h3><p>${esc(nx.text)}</p>${nx.cmd ? `<p>${rich('`' + esc(nx.cmd) + '`', 1)}</p>` : ''}</div><p class="mut">${esc(Report.impactOf(R, t, sec))} ${esc(
        t.steps
          .map((s) => tr('ri.' + s))
          .slice(0, 2)
          .join(' '),
      )}</p></div>
<div><h3>${esc(tr(first ? 'rc.then' : 'rc.effect'))}</h3><ol>${kids(t.root, 0)}</ol></div></article>`;
    })
    .join('');
  $('rcn').textContent = tr(seq ? 'rc.noteseq' : 'rc.note');
}
$('rc').onclick = (e) => {
  const cb = e.target.closest('[data-cmd]');
  if (cb) return copy(cb.dataset.cmd, cb);
  const b = e.target.closest('[data-d]');
  if (b) openCase(b.dataset.d);
};

/* ---------- performance ---------- */
REDO.pfv = REDO.pfb = perfV;
function perfV() {
  const p = R.perf;
  $('pf').hidden = !(p.rtt || p.ttfb || p.dns || p.serv.some((s) => s.bytes));
  if ($('pf').hidden) return;
  $('pfw').textContent = tr('pf.win', { d: p.dur, n: R.stats.n, s: p.seg, b: p.bytes }) + ' ' + tr('pf.pt.' + p.point);
  const line = (k, d) =>
    `<tr><td>${esc(tr(k))}<small>${esc(tr(k + 'd'))}</small>${d ? ['p50', 'p95', 'p99', 'max'].map((q) => `<td class="num">${(q === 'p95' && d.n < 20) || (q === 'p99' && d.n < 100) ? `<span class="mut" title="${esc(tr('pf.few'))}">–</span>` : ms(d[q])}`).join('') + `<td class="num">${nf(d.n)}` : `<td class="mut" colspan="5">${esc(tr('pf.none'))}`}</tr>`;
  $('pfm').innerHTML = tbl(
    ['pf.metric', '#pf.p50', '#pf.p95', '#pf.p99', '#pf.max', '#pf.sample'],
    [line('pf.rtt', p.rtt), line('pf.est', p.est), line('pf.ttfb', p.ttfb), line('pf.dns', p.dns)],
  );
  $('pfq').hidden = !p.bloat.length;
  $('pfq').innerHTML = p.bloat.length
    ? `<h3>${esc(tr('pf.bl'))}</h3><ul>${p.bloat.map((b) => `<li>${ipl(b.a)} → ${ipl(b.b)}: ${esc(tr('pf.bl1', { q: b.q, l: b.l, n: b.nq, m: b.nb }))}</li>`).join('')}</ul><p class="hint">${esc(tr('pf.bld'))}</p>`
    : '';
  $('pfk').innerHTML = [
    ['pf.thr', rate(p.dur ? (p.bytes * 8) / p.dur : null)],
    ['pf.re', p.seg ? pct(p.re / p.seg) : '–'],
    ['pf.zw', p.zw ? ms(p.zw) : '0 s'],
  ]
    .map((x) => `<div><span>${esc(tr(x[0]))}</span><b>${esc(x[1])}</b></div>`)
    .join('');
  const S = p.series;
  const chart = (k, a, f, cls) => {
    const mx = Math.max(...a.map((v) => v || 0));
    return `<figure class="${cls}"><figcaption><span>${esc(tr(k))}</span><b>${esc(tr('pf.peak', { x: f(mx) }))}</b></figcaption><div class="bars" role="img" aria-label="${esc(tr(k) + ': ' + tr('pf.peak', { x: f(mx) }))}">${a.map((v, i) => `<i title="${esc(sec(i * S.step) + ': ' + (v === null ? '–' : f(v)))}" style="height:${mx && v ? Math.max(4, (v / mx) * 100).toFixed(1) : 0}%"></i>`).join('')}</div></figure>`;
  };
  $('pfs').innerHTML =
    chart('pf.s.b', S.bytes, (v) => rate((v * 8) / Math.max(S.step, 1e-9)), 'na2') +
    chart('pf.s.t', S.ttfb, ms, 'slow') +
    chart('pf.s.r', S.re, nf, 'warn') +
    chart('pf.s.f', S.fail, nf, 'fail') +
    `<p class="ends mut"><span>${esc(sec(0))}</span><span>${esc(sec(p.dur))}</span></p>`;
  $('pfv').innerHTML = tabl(
    'pfv',
    [
      ['pf.service', (s) => s.k],
      ['#as.conv', (s) => s.n],
      ['#as.cl', (s) => s.cl],
      ['#pf.rtt5', (s) => s.rtt && s.rtt.p50],
      ['#pf.ttfb5', (s) => s.ttfb && s.ttfb.p50],
      ['#pf.reT', (s) => (s.data ? s.re / s.data : null)],
      ['#pf.zw', (s) => s.zw || null],
      ['#pf.fail', (s) => s.fail || null],
      ['#pf.wait', (s) => s.wait || null],
    ],
    p.serv,
    (s) =>
      `<tr><td>${esc(s.k)}${/\d/.test(s.k) ? '' : ` <small class="in">${s.port}</small>`}<td class="num">${nf(s.n)}<td class="num">${nf(s.cl)}<td class="num">${s.rtt ? ms(s.rtt.p50) + ' / ' + (s.rtt.n < 20 ? '–' : ms(s.rtt.p95)) : '–'}<td class="num">${s.ttfb ? ms(s.ttfb.p50) + ' / ' + (s.ttfb.n < 20 ? '–' : ms(s.ttfb.p95)) : '–'}<td class="num ${s.data && s.re / s.data > 0.01 ? 'warn hotv' : ''}">${s.data ? pct(s.re / s.data) : '–'}<td class="num">${s.zw ? ms(s.zw) : '–'}<td class="num ${s.fail ? 'fail hotv' : ''}">${s.fail ? nf(s.fail) : '–'}<td class="num">${s.wait ? ms(s.wait) : '–'}</tr>`,
    'pf.none',
    15,
  );
  $('pfb').innerHTML = tabl(
    'pfb',
    [
      [
        'pf.transfer',
        (b) => {
          const c = R.C[b.id];
          return b.d ? c.b + ' ' + c.a : c.a + ' ' + c.b;
        },
      ],
      ['#cv.vol', (b) => b.bytes],
      ['#pf.good', (b) => b.good],
      ['#pf.reT', (b) => b.re],
      ['#pf.rtt', (b) => b.rtt],
      ['#pf.need', (b) => b.need || null],
      ['#pf.window', (b) => b.win || null],
      ['pf.limit', (b) => tr('pf.l.' + b.lim)],
    ],
    p.big,
    (b) => {
      const c = R.C[b.id];
      return `<tr data-c="${b.id}"><td><button class="lk mono">${esc(b.d ? c.b : c.a)} → ${esc(b.d ? c.a : c.b)}</button><small>${esc(c.nm || svc(c.port) || String(c.port))}</small><td class="num">${size(b.bytes)}<td class="num">${rate(b.good)}<td class="num">${pct(b.re)}<td class="num">${ms(b.rtt)}<td class="num">${b.need ? size(Math.round(b.need)) : '–'}<td class="num">${b.win ? size(b.win) : '–'}${b.occ >= 0.01 ? `<small>${esc(tr('pf.occ', { p: pct(b.occ) }))}</small>` : ''}<td class="wrap">${esc(tr('pf.l.' + b.lim))}</tr>`;
    },
    'pf.nobig',
    10,
  );
  const T = R.hosts.list.slice(0, 8);
  const mx = T.length ? T[0].tx + T[0].rx : 1;
  $('pft').innerHTML = T.map(
    (h) =>
      `<button class="talk" data-host="${esc(h.ip)}"><span><b class="mono">${esc(h.ip)}</b> <small>${esc(h.nm)}</small></span><span class="tkb"><i class="na2" style="width:${((h.tx / mx) * 100).toFixed(1)}%"></i><i class="ok" style="width:${((h.rx / mx) * 100).toFixed(1)}%"></i></span><span class="num">${size(h.tx + h.rx)}</span></button>`,
  ).join('');
}
$('pf').onclick = (e) => {
  const h = e.target.closest('[data-host]');
  const c = e.target.closest('[data-c]');
  if (h) hostCard(h.dataset.host);
  else if (c) ladder(R.C[c.dataset.c]);
};

/* ---------- case: bookmarks, notes and activity, kept in memory for each file while the page is open ---------- */
const CASES = new Map();
const SRCS = new WeakMap();
let K = null;
let dirty = false;
let engSha = '';
const log = (k, p) => {
  if (K) K.log.push({ t: new Date().toISOString(), k, p });
  if (tab === 'reports') reports();
};
const dKey = (d) => 'd:' + d.sig + '|' + d.sub;
const mark = (k) => K.marks.get(k) || { star: 0, note: '' };
function setMark(k, x, t, title) {
  const o = { ...mark(k), ...x, t, title };
  if (o.star || o.note || o.st) K.marks.set(k, o);
  else K.marks.delete(k);
  dirty = [...CASES.values()].some((k) => k.marks.size || k.num || k.who || k.note);
  badgeR();
}
// what is being typed belongs to the capture on the screen: it is kept there before another one takes its place
function settle() {
  const x = document.activeElement;
  if (x && x.matches('#rn,#rw,#rt,[data-note],[data-rn]')) x.blur();
}
const badgeR = () => {
  $('bR').textContent = (K && K.marks.size) || '';
  starred();
};
const VERS = () => ({
  sigs: Engine.SIGS.length,
  sha: (engSha = engSha || Report.engineSha(document.getElementById('jE').textContent)),
});
async function evidence() {
  // runs after each analysis
  const src = SRCS.get(R);
  const nm = name;
  const sz = srcSize(src);
  const id = nm + '|' + sz + '|' + R.stats.n;
  const had = CASES.get(id);
  if (K && K.hash) K.hash.stop();
  if (had) {
    K = had;
    badgeR();
    if (!K.sha) hashIt(K, src);
    return;
  }
  K = {
    num: '',
    who: '',
    note: '',
    marks: new Map(),
    log: [],
    name: nm,
    size: sz,
    mod: src && src.lastModified ? new Date(src.lastModified).toISOString() : '',
    sha: '',
    p: 0,
    hash: null,
    demo: !!exKey,
  };
  if (CASES.size > 20) CASES.delete(CASES.keys().next().value);
  CASES.set(id, K);
  badgeR();
  log('lg.open', { x: nm });
  log('lg.run', { v: VERSION, n: R.stats.n, d: R.D.length });
  hashIt(K, src);
}
async function hashIt(k, src) {
  if (!src) return;
  if (Array.isArray(src)) return hashAll(k, src);
  const zip = k.demo && src instanceof Uint8Array && src[0] === 31 && src[1] === 139;
  if (zip) {
    try {
      src = await gunzip(src);
      k.size = src.length;
    } catch {}
  }
  const j = (k.hash = Job.hash(src, (p) => {
    k.p = p;
    if (tab === 'reports' && k === K) $('evs').textContent = tr('ev.hashing', { p: Math.round(p * 100) });
  }));
  let v = '';
  try {
    v = await j.done;
  } catch (e) {
    console.warn(e);
  }
  k.hash = null;
  if (!v) {
    if (v === null) return;
    k.bad = 1;
  } else {
    k.sha = v;
    if (k === K) log('lg.sha', { h: v });
  }
  if (k === K && tab === 'reports') reports();
}
addEventListener('beforeunload', (e) => {
  if (dirty) e.preventDefault();
});

/* ---------- security ---------- */
let sV = '';
let tAll = false;
let IO = null;
let ioH = [];
let sN = 100;
let noteAt = '';
const isSec = (d) => Engine.SIG[d.sig].step === 6 || Engine.attack(d.sig).length > 0;
function events(all) {
  const A = logEvents().concat(
    R.D.filter((d) => d.sig !== 'host-risk' && (all || isSec(d))).map((d) => ({
      k: dKey(d),
      t: d.on,
      te: d.te ?? d.on,
      sev: d.sev,
      title: Engine.txt(d).t,
      why: Engine.txt(d).w,
      ws: d.ws,
      d,
      att: mitre(d.sig),
    })),
  );
  for (const h of ioH) {
    A.push({
      k: 'i:' + h.v,
      t: h.t,
      te: h.t,
      sev: 'crit',
      title: tr('tl.ioc', { x: h.v }),
      why: tr('io.seen', { w: h.where.map((w) => tr('io.w.' + w)).join(', '), n: h.n }),
      ws: '',
      io: h,
      att: '',
    });
  }
  const bad = new Set(
    R.D.filter(isSec)
      .filter((d) => d.sev !== 'info')
      .flatMap((d) => (d.p.clients || []).slice(0, 20)),
  );
  let n = 0;
  for (const x of [...R.hunt.ext].sort((a, b) => a.t0 - b.t0)) {
    if (!x.inn && x.h.every((h) => bad.has(h)) && x.dn && n++ < 40) {
      A.push({
        k: 'x:' + x.ip,
        t: x.t0,
        te: x.t1,
        sev: 'na',
        title: tr('tl.ext', { x: x.nm ? x.nm + ' (' + x.ip + ')' : x.ip }),
        why: tr('tl.extd', { h: I18N.list(x.h), a: size(x.up), b: size(x.dn) }),
        ws: (x.ip.includes(':') ? 'ipv6' : 'ip') + '.addr == ' + x.ip,
        ext: x.ip,
        att: '',
      });
    }
  }
  return A.sort((a, b) => a.t - b.t || SO[a.sev] - SO[b.sev]);
}
/* What happened over time is drawn twice: a map with one axis, where a later sign is more to the right, and the steps below it on a line, with the
   time that passed between them. The numbers tie one to the other, and a click on the map goes to the step. */
const TICKS = [
  ...[1e-3, 1e-2, 0.1].flatMap((x) => [x, 2 * x, 5 * x]),
  ...[1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 14400, 21600, 43200, 86400],
];
// seconds -> "51 s", "4 min 19 s", "2 h 5 min"
const lag = (s) => {
  const x = Math.round(s);
  if (x < 1) return ms(s);
  const two = (n, a, b) =>
    nf(Math.floor(x / n)) +
    ' ' +
    a +
    (x < 100 * n && Math.floor((x % n) / (n / 60)) ? ' ' + Math.floor((x % n) / (n / 60)) + ' ' + b : '');
  return x < 60 ? x + ' s' : x < 3600 ? two(60, 'min', 's') : two(3600, 'h', 'min');
};
// from when to when: the day once, unless it changed
const when = (a, b) => {
  if (!utc(a)) return sec(a) + (b - a > 1 ? ' – ' + sec(b) : '');
  const h = (t) => utc(t).slice(11, 19);
  const A = dayOf(a) + ', ' + h(a);
  return h(a) === h(b) && dayOf(a) === dayOf(b)
    ? A + ' UTC'
    : tr('tm.range', { a: A, b: (dayOf(a) === dayOf(b) ? '' : dayOf(b) + ', ') + h(b) });
};
// L: [{ t, te, c: class, name }] in order. pack: many signs share a row, and only their numbers show
function timeMap(L, pack) {
  const a = Engine.least(L.map((x) => x.t));
  const b = Engine.most(L.map((x) => x.te));
  const span = b - a || 1;
  const t0 = a - span * 0.02;
  const w = span * 1.06;
  const at = (t) => ((t - t0) / w) * 100;
  const step = TICKS.find((s) => span / s <= 6) || Math.ceil(span / 6 / 86400) * 86400;
  const T = [];
  // with a date in the file the axis has the hour of the clock, and the day where it begins. Without it, the time since the capture started
  const c0 = utc(0) ? R.cap.t0 : 0;
  for (let k = Math.ceil((c0 + a) / step - 1e-6); k * step - c0 <= b + step * 1e-6; k++) T.push(k * step - c0);
  const label = (t, i) => {
    if (!c0) return [sec(t)];
    const h = utc(t + 1e-6).slice(11, step < 1 ? 23 : step < 60 ? 19 : 16);
    return !i || dayOf(t + 1e-6) !== dayOf(T[i - 1] + 1e-6) ? [h, dayOf(t + 1e-6)] : [h];
  };
  const said = (t, i) => {
    const left = ((100 - at(t)) / 100) * room;
    return label(t, i)
      .filter((x) => left > 7 * x.length + 8)
      .map(esc)
      .join('<br>');
  };
  const wide = $('scb').clientWidth - 60; // less the names, which only fit beside the map on a wide screen
  const room = wide - (pack || innerWidth <= 760 ? 0 : 232);
  const bar = (x) =>
    `left:min(${at(x.t).toFixed(2)}%, 100% - ${pack ? 18 : 10}px);width:${Math.max(0, at(x.te) - at(x.t)).toFixed(2)}%` +
    (pack ? `;top:${x.row * 24 + 3}px` : '');
  const tip = (x, i) => `${i + 1}. ${x.name}, ${when(x.t, x.te)}`;
  let rows = 0;
  if (pack) {
    // each sign takes the first row that is free at that time
    const need = (24 / Math.max(260, room)) * w;
    const end = [];
    for (const x of L) {
      let r = end.findIndex((e) => e <= x.t);
      if (r < 0) r = end.length < 12 ? end.length : end.indexOf(Engine.least(end));
      end[r] = Math.max(x.te, x.t + need);
      x.row = r;
    }
    rows = end.length;
  }
  return `<div class="tmap${pack ? ' pack' : ''}${c0 ? ' day' : ''}" role="group" aria-label="${esc(tr('tm.map'))}"><div class="tmx" aria-hidden="true">${T.map((t, i) => `<span style="left:${at(t).toFixed(2)}%">${said(t, i)}</span>`).join('')}</div>${
    pack
      ? `<div class="tmp" style="height:${rows * 24 + 2}px">${L.map((x, i) => `<button class="${x.c}" data-jump="${i}" style="${bar(x)}" title="${esc(tip(x, i))}" aria-label="${esc(tip(x, i))}"><b>${i + 1}</b></button>`).join('')}</div>`
      : L.map(
          (x, i) =>
            `<button class="tmr ${x.c}" data-jump="${i}" title="${esc(tip(x, i))}"><b>${i + 1}</b><span>${esc(x.name)}</span><i><u style="${bar(x)}"></u></i></button>`,
        ).join('')
  }</div>`;
}
// the time that passed since the sign before. A longer wait makes a longer line
const waited = (s, more = '') =>
  `<p class="tgap" style="--h:${Math.round(Math.min(46, 12 + 5 * Math.log2(1 + Math.max(0, s))))}px"><b>${esc(s < 0.001 ? tr('tm.same') : tr('tm.later', { x: lag(s) }))}</b>${more}</p>`;
const clock = (t, te, n = 19) =>
  `<time>${utc(t) ? `${utc(t).slice(11, n)}<small>${esc(dayOf(t))}</small><small>${esc(sec(t))}</small>` : esc(sec(t))}${te - t > 1 ? `<small class="for">${esc(tr('tm.for', { x: lag(te - t) }))}</small>` : ''}</time>`;
// one card for each host: the steps its signs suggest, and the signs in the order they happened
// one incident is open at a time. The others show only what is needed to choose
let iAt = 0;
let iFor = null;
const incKey = (e) => 'i:' + e.sc + '|' + e.ip + '|' + Math.round(e.t0 * 1000);
const incRev = (e) => {
  const m = mark(incKey(e));
  return m.st || m.note ? { st: m.st || '', note: m.note } : null;
};
function incOne(e) {
  const s = e.story;
  const on = e.id === iAt;
  const v = incRev(e);
  const sect = (k, b) => `<section><h4>${esc(tr(k))}</h4>${b}</section>`;
  const head = `<div class="hih"><h3>${esc(tr('ic.s.' + e.sc))} <small>${ipl(e.ip)} ${esc(hostName(e.ip))}</small></h3><b class="hil">${esc(tr(e.high ? 'ic.hi' : 'ic.lo'))}</b>${v && v.st ? `<b class="irv">${esc(tr('is.v.' + v.st))}</b>` : ''}<span class="mut">${esc(Report.incHead(e, sec))}. ${esc(tr(e.conf))}</span></div>
<p class="hip">${Engine.PHASES.map((k) => `<span${e.steps.includes(k) ? ' class="on"' : ''}>${esc(tr('ph.' + k))}</span>`).join('')}</p>`;
  if (!on) {
    return `<li class="${e.high ? 'fail' : 'warn'}" data-inc="${e.id}">${head}<div class="acts"><button data-iop="${e.id}">${esc(tr('is.open'))}</button></div></li>`;
  }
  const c = (d) => (R.D[d].sev === 'crit' ? 'fail' : R.D[d].sev);
  const map = timeMap(e.obs.map((o) => ({ t: o.t, te: o.last, c: c(o.d), name: sigName(R.D[o.d]) })));
  // the other steps are said by their number
  const no = (d) => e.obs.findIndex((o) => o.d === d) + 1;
  const ties = (i) => {
    const l = e.links[i - 1];
    const first = e.obs.findIndex((y) => y.g === e.obs[i].g);
    return [
      l && (l.k === 'rule' ? tr(no(l.a) === i ? 'tm.prev' : 'tm.rule', { t: lag(l.gap), n: no(l.a) }) : tr('tm.only')),
      first < i && tr('tm.dep', { n: first + 1 }),
    ].filter(Boolean);
  };
  const line = e.obs
    .map((o, i) => {
      const x = R.D[o.d];
      const k = i && s.order[i - 1];
      return `<li class="${c(o.d)}" data-at="${i}" tabindex="-1">${i ? waited(o.t - e.obs[i - 1].t, `<span class="ior ${k}">${esc(Report.orderOf(e, i))}</span>`) : ''}${clock(o.t, o.last)}<b class="no" aria-hidden="true">${i + 1}</b><div><button class="lk" data-dx="${o.d}">${esc(ttl(o.d))}</button><small><b>${esc(tr('ph.' + o.k))}.</b> ${esc(Engine.txt(x).w)}</small>${i && ties(i).length ? `<small>${esc(ties(i).join('. '))}.</small>` : ''}${Report.shows(
        e,
        o.d,
      )
        .map(
          (g) =>
            `<span class="icf">${esc(tr('ic.p.' + g.k))} ${g.l.map((r) => `<button class="lk" data-pk="${r.i}">${esc(Report.packetNo(R, r))}</button>`).join(' ')}${x.ws ? ` <button class="lk" data-cws="${o.d}" title="${esc(x.ws)}">${esc(tr('is.fl'))}</button>` : ''}</span>`,
        )
        .join('')}</div></li>`;
    })
    .join('');
  return `<li class="${e.high ? 'fail' : 'warn'} open" data-inc="${e.id}">${head}<section class="iov"><h4>${esc(tr('is.what'))} <small>${esc(utc(e.t0) ? when(e.t0, e.t1) : tr('tm.nodate'))}</small></h4>${map}</section><div class="isp"><section class="iln"><h4>${esc(tr('tm.steps'))}</h4><ol class="tline">${line}</ol></section><div class="isd">
${sect(
  'is.need',
  `<ul class="ind">${s.needs
    .map((n) => {
      const t = Report.needOf(n);
      return `<li class="${n.st}"><b>${esc(t.name)}</b><small>${esc(t.state)}${t.plus ? ' · ' + esc(t.plus) : ''}</small>${t.why.length ? `<small>${esc(t.why.join(' '))}</small>` : ''}</li>`;
    })
    .join('')}</ul>`,
)}
${sect(
  'is.first',
  `<ul class="ifs">${Report.firstOf(R, e)
    .map((f) => `<li>${rich(esc(f.x))}<small>${esc(f.t)}</small></li>`)
    .join('')}</ul>`,
)}
${e.also ? sect('is.also', `<ul>${e.also.map((a) => `<li>${esc(tr('ic.s.' + a.sc))}<small>${a.ids.map((d) => `<button class="lk" data-dx="${d}">${esc(ttl(d))}</button>`).join('; ')}</small></li>`).join('')}</ul><p class="mut">${esc(tr('is.alsod'))}</p>`) : ''}
${sect('ic.alt', `<ul>${e.alt.map((k) => `<li>${esc(Report.big(tr('ic.a.' + k)))}<small>${esc(tr('is.check'))} ${esc(tr('is.c.' + k))}</small></li>`).join('')}</ul>`)}
${sect('is.hosts', `<ul class="iho"><li>${ipl(e.ip)}<small>${esc(tr('is.r.me'))}</small></li>${s.hosts.map((h) => `<li>${ipl(h.ip)}${h.nm ? ` <span class="mut">${esc(h.nm)}</span>` : ''}<small>${esc(tr('is.r.' + h.r))}</small></li>`).join('')}</ul>${s.more ? `<p class="mut">${esc(tr('is.hmore', { n: s.more }))}</p>` : ''}`)}
${sect('ic.lim', `<p>${esc(Report.incLim(e))}.</p>`)}</div></div>
<div class="irw"><h4>${esc(tr('is.rev'))}</h4><div class="seg" role="group" aria-label="${esc(tr('is.rev'))}">${['', 'more', 'yes', 'no'].map((k) => `<button data-rv="${k}" aria-pressed="${((v && v.st) || '') === k}">${esc(tr('is.v.' + (k || 'none')))}</button>`).join('')}</div><textarea data-rn rows="2" aria-label="${esc(tr('is.note'))}" placeholder="${esc(tr('is.note'))}">${esc(v ? v.note : '')}</textarea><p class="hint">${esc(tr('is.revd'))}</p></div>
<div class="acts"><button data-ics="${e.id}">${esc(tr('x.see'))}</button><button data-igr="${esc(e.ip)}">${esc(tr('gm.graph'))}</button><button data-host="${esc(e.ip)}">${esc(tr('hi.card'))}</button></div></li>`;
}
const incV = () => {
  const I = R.incidents;
  if (iFor !== R) {
    iFor = R;
    iAt = 0;
  }
  if (!I || !I.list.length) return '';
  return `<h3 class="ich">${esc(tr('ic.t'))}</h3><p class="hint icd">${esc(tr('ic.d'))}</p><ol class="hiv inv0">${I.list.slice(0, sN).map(incOne).join('')}</ol>${I.more ? `<p class="hint icd">${esc(tr('ic.more', { n: I.more }))}</p>` : ''}<h3 class="ich">${esc(tr('ic.hosts'))}</h3>`;
};
const incMark = (e, x) => {
  setMark(incKey(e), x, e.t0, tr('ic.s.' + e.sc) + ': ' + e.ip);
  log('lg.rev', { x: tr('ic.s.' + e.sc) + ': ' + e.ip, s: { k: 'is.v.' + (mark(incKey(e)).st || 'none') } });
};
// the signs of a host in order. They stay folded when an incident above already tells them
function signsOf(h) {
  const L = h.s.slice(0, 30);
  const o = `<ol class="tline">${L.map((s, i) => `<li>${i ? waited(s.t - L[i - 1].t) : ''}${clock(s.t, s.t)}<b class="no dot" aria-hidden="true"></b><div><button class="lk" data-dx="${s.d}">${esc(ttl(s.d))}</button><small><b>${esc(tr('ph.' + s.k))}.</b> ${esc(Engine.txt(R.D[s.d]).w)}</small></div></li>`).join('')}</ol>`;
  return R.incidents && R.incidents.list.some((e) => e.ip === h.ip)
    ? `<details class="bmo"><summary>${esc(tr('tm.signs', { n: L.length }))}</summary>${o}</details>`
    : o;
}
const riskV = () =>
  R.risk.length
    ? `<ol class="hiv">${R.risk
        .slice(0, sN)
        .map(
          (
            h,
          ) => `<li class="${['', 'info', 'warn', 'fail'][h.lv]}"><div class="hih"><h3>${ipl(h.ip)} <small>${esc(hostName(h.ip))}</small></h3><b class="hil">${esc(tr('hi.lv' + h.lv))}</b><span class="mut">${esc(tr('hi.sum', { n: h.s.length, s: h.steps.length }))}</span></div>
<p class="hip">${Engine.PHASES.map((k) => `<span${h.steps.includes(k) ? ' class="on"' : ''}>${esc(tr('ph.' + k))}</span>`).join('')}</p>${signsOf(h)}
<div class="acts"><button data-ext="${esc(h.ip)}">${esc(tr('x.see'))}</button><button data-host="${esc(h.ip)}">${esc(tr('hi.card'))}</button></div></li>`,
        )
        .join('')}</ol>` + more(R.risk.length, sN)
    : `<p class="sh mut">${esc(tr('hi.none'))}</p>`;
let EVS = [];
let sFor = null;
const PNAME = {
  ssh: 'SSH',
  smtp: 'SMTP',
  dns: 'DNS',
  http: 'HTTP',
  kerberos: 'Kerberos',
  pop3: 'POP3',
  ntp: 'NTP',
  imap: 'IMAP',
  bgp: 'BGP',
  ldap: 'LDAP',
  tls: 'TLS',
  smb: 'SMB',
  mssql: 'SQL Server',
  oracle: 'Oracle',
  mysql: 'MySQL',
  rdp: 'RDP',
  postgres: 'PostgreSQL',
  redis: 'Redis',
  stratum: 'Stratum',
};
for (const k of ['ex', 'be', 'od', 'dn', 'fp', 'ld', 'fw', 'io']) REDO[k] = () => security();
let scW = 0; // the width that the maps of the time were drawn for. 0: the screen was hidden, so they are drawn again when it opens
function security() {
  if (!R) return;
  scW = $('scb').clientWidth;
  if (!sV || (sFor !== R && /^(hi|tl)$/.test(sV))) sV = R.risk.some((h) => h.lv > 1) ? 'hi' : 'tl';
  sFor = R;
  const U = R.hunt;
  const C0 = {
    hi: R.risk.filter((h) => h.lv > 1).length || '',
    tl: '',
    io: ioH.length || '',
    ex: U.next || '',
    be: U.beacons.length || '',
    od: U.odds.length || '',
    dn: U.names.filter((n) => n.why.length).length || '',
    fp: U.fp.length || '',
    lg: LOGS.reduce((n, l) => n + l.list.length, 0) + (R.cap.flows ? R.cap.flows.list.length : 0) || '',
  };
  $('scv').innerHTML = Object.keys(C0)
    .map(
      (k) =>
        `<button data-v="${k}" aria-pressed="${sV === k}">${esc(tr('sc.' + k))}${C0[k] ? ` <b>${C0[k]}</b>` : ''}</button>`,
    )
    .join('');
  $('scd').textContent = tr('sc.' + sV + 'd');
  $('bI').textContent = ioH.length || '';
  $('bI').className = ioH.length ? 'hot' : '';
  $('iop').hidden = sV !== 'io';
  $('geb').hidden = sV !== 'ex';
  $('vtl').hidden = sV !== 'ex' && sV !== 'dn';
  $('lob').hidden = sV !== 'lg';
  if (sV === 'lg') {
    $('scb').innerHTML = logsV();
    return;
  }
  if (sV === 'ex') geoBar();
  const see = (s) => `<button data-ext="${esc(s)}">${esc(tr('x.see'))}</button>`;
  let h = '';
  if (sV === 'tl') {
    EVS = events(tAll);
    const T = new Map();
    for (const e of EVS) {
      if (e.d) for (const t of Engine.attack(e.d.sig)) T.set(t.id, [t, (T.get(t.id) || [t, 0])[1] + 1]);
    }
    h = `<div class="acts"><div class="seg" role="group"><button data-all="" aria-pressed="${!tAll}">${esc(tr('tl.sec'))}</button><button data-all="1" aria-pressed="${tAll}">${esc(tr('tl.all'))}</button></div>${R.cap.t0 > 1e8 ? `<span class="mut">${esc(tr('tl.start', { t: utc(0) }))}</span>` : `<span class="mut">${esc(tr('tm.nodate'))}</span>`}</div>
${
  T.size
    ? `<details class="bmo mit"><summary>MITRE ATT&amp;CK: ${esc(tr('tm.tech', { n: T.size }))}</summary><div>${[
        ...T.values(),
      ]
        .sort((a, b) => TACTICS.indexOf(a[0].tactics[0]) - TACTICS.indexOf(b[0].tactics[0]))
        .map(([t, n]) => mitreOne(t, n))
        .join('')}</div><p class="hint">${esc(tr('tl.mitre'))}</p></details>`
    : ''
}${
      EVS.length
        ? timeMap(
            EVS.slice(0, sN).map((e) => ({ t: e.t, te: e.te, c: e.sev === 'crit' ? 'fail' : e.sev, name: e.title })),
            true,
          ) +
          `<ol class="tline all">${EVS.slice(0, sN)
            .map((e, i) => {
              const m = mark(e.k);
              return `<li class="${e.sev === 'crit' ? 'fail' : e.sev}" data-e="${i}" data-at="${i}" tabindex="-1">${i ? waited(e.t - EVS[i - 1].t) : ''}${clock(e.t, e.te, 23)}<b class="no" aria-hidden="true">${i + 1}</b><div><b>${esc(e.title)}</b><p>${esc(e.why)}</p>${e.att ? `<p class="atts">${e.att}</p>` : ''}${noteAt === e.k ? `<textarea data-note rows="2" aria-label="${esc(tr('tl.note'))}" placeholder="${esc(tr('tl.noteph'))}">${esc(m.note)}</textarea>` : m.note ? `<p class="nt">${esc(m.note)}</p>` : ''}<div class="acts">${(e.d && e.d.convs.size) || e.io || e.ext || (e.log && e.log.conv >= 0) ? `<button class="lk" data-a="see">${esc(tr('x.see'))}</button>` : ''}${e.d ? `<button class="lk" data-a="dx">${esc(tr('g1.dx'))}</button>` : ''}${e.ws ? `<button class="lk" data-a="ws" title="${esc(e.ws)}">${esc(tr('tl.ws'))}</button>` : ''}<button class="lk" data-a="star" aria-pressed="${!!m.star}">${m.star ? '★' : '☆'} ${esc(tr('tl.star'))}</button><button class="lk" data-a="note">${esc(tr(noteAt === e.k ? 'tl.done' : 'tl.note'))}</button></div></div></li>`;
            })
            .join('')}</ol>` +
          more(EVS.length, sN)
        : `<p class="sh mut">${esc(tr('tl.none'))}</p>`
    }`;
  } else if (sV === 'hi') h = incV() + riskV();
  else if (sV === 'io') {
    iocV();
  } else if (sV === 'ex') {
    h =
      tabl(
        'ex',
        [
          ['ex.dest', (x) => x.nm || x.ip],
          ...(GEO.length
            ? [
                [
                  'geo.col',
                  (x) => {
                    const g = geoOf(x.ip);
                    return g ? [g.cc ? cName(g.cc) : g.country, g.city, g.org].filter(Boolean).join(', ') : '';
                  },
                ],
              ]
            : []),
          ['ex.first', (x) => x.t0],
          ['ex.last', (x) => x.t1],
          ['ex.hosts', (x) => x.h[0]],
          ['ex.port', (x) => x.p[0]],
          ['#ex.up', (x) => x.up],
          ['#ex.dn', (x) => x.dn],
          [''],
        ],
        U.ext,
        (x) =>
          `<tr class="${ioH.some((i) => i.v === x.ip) ? 'fail hotr' : ''}"><td class="wrap">${esc(x.nm || x.ip)}<small class="mono">${x.nm ? esc(x.ip) : ''}</small>${x.inn ? `<small>${esc(tr('ex.in'))}</small>` : ''}${GEO.length ? `<td class="wrap">${geoText(x.ip)}` : ''}<td>${esc(sec(x.t0))}<small class="mono">${utc(x.t0).slice(0, 19)}</small><td>${esc(sec(x.t1))}<small class="mono">${utc(x.t1).slice(0, 19)}</small><td class="wrap">${x.h.slice(0, 3).map(ipl).join(', ')}${x.nh > 3 ? ' +' + (x.nh - 3) : ''}<td>${x.p.map((p) => esc(p + (svc(p) ? ' ' + svc(p) : ''))).join(', ')}<td class="num">${size(x.up)}<td class="num">${size(x.dn)}<td>${see(x.ip)}</tr>`,
        'ex.none',
        sN,
      ) + more(U.ext.length, sN);
  } else if (sV === 'be') {
    h = tabl(
      'be',
      [
        ['be.pair', (x) => x.a + ' ' + x.b],
        ['#be.gap', (x) => x.gap],
        ['#be.jit', (x) => x.dev],
        ['#be.same', (x) => x.same],
        ['#be.n', (x) => x.n],
        ['#be.score', (x) => x.score],
        [''],
      ],
      U.beacons,
      (x) =>
        `<tr><td class="wrap">${ipl(x.a)} → ${ipl(x.b)}:${x.port}<small>${esc(x.nm)}${x.out ? '' : ' ' + esc(tr('be.in'))}</small><td class="num">${ms(x.gap)}<td class="num">${pct(x.dev)}<td class="num">${pct(x.same)}<td class="num">${nf(x.n)}<td class="num"><b>${x.score}</b><td>${see(x.a + '|' + x.b + '|' + x.port)}</tr>`,
      'be.none',
      sN,
    );
  } else if (sV === 'od') {
    h =
      tabl(
        'od',
        [
          ['be.pair', (x) => x.a + ' ' + x.b],
          ['#od.port', (x) => x.port],
          ['od.want', (x) => x.want],
          ['od.got', (x) => x.got],
          ['#as.conv', (x) => x.n],
          ['#cv.vol', (x) => x.bytes],
          ['#od.pk', (x) => x.i],
          [''],
        ],
        U.odds,
        (x) =>
          `<tr><td class="wrap">${ipl(x.a)} → ${ipl(x.b)}<td class="num">${x.port}<td>${esc(PNAME[x.want] || x.want)}<td><b>${esc(PNAME[x.got] || x.got)}</b><td class="num">${nf(x.n)}<td class="num">${size(x.bytes)}<td class="num">${nf(x.i)}<td><button data-lad="${x.id}">${esc(tr('x.see'))}</button></tr>`,
        'od.none',
        sN,
      ) + more(U.odds.length, sN);
  } else if (sV === 'dn') {
    h =
      tabl(
        'dn',
        [
          ['dn.name', (x) => x.base],
          ['dn.why', (x) => x.why.map((w) => tr('dn.w.' + w)).join(', ')],
          ['#dn.n', (x) => x.n],
          ['#dn.u', (x) => x.u],
          ['#dn.ent', (x) => (x.u ? x.ent : null)],
          ['#dn.len', (x) => x.len || null],
          ['#dn.nx', (x) => x.nx || null],
          [''],
        ],
        U.names,
        (x) =>
          `<tr><td class="wrap"><b>${esc(x.base)}</b><small class="mono">${esc(x.ex)}</small><td class="wrap warn">${
            x.why.length
              ? chips(
                  x.why.map((w) => tr('dn.w.' + w)),
                  'hotc',
                )
              : `<span class="mut">${esc(tr('dn.ok'))}</span>`
          }<td class="num">${nf(x.n)}<td class="num">${nf(x.u)}<td class="num">${x.u ? I18N.fix(x.ent, 2) : '–'}<td class="num">${x.len || '–'}<td class="num">${x.nx || '–'}<td><button data-dom="${esc(x.base)}">${esc(tr('x.see'))}</button></tr>`,
        'dn.none',
        sN,
      ) + more(U.names.length, sN);
  } else {
    h =
      tabl(
        'fp',
        [
          ['JA4', (x) => x.ja4],
          ['JA3', (x) => x.ja3],
          ['fp.sni', (x) => x.sni.join(', ')],
          ['fp.hosts', (x) => x.h[0]],
          ['#as.conv', (x) => x.n],
          [''],
        ],
        U.fp,
        (x, i) =>
          `<tr class="${ioH.some((y) => y.v === x.ja4 || y.v === x.ja3) ? 'fail hotr' : ''}"><td class="mono">${esc(x.ja4)}<td class="mono">${esc(x.ja3)}<td class="wrap">${esc(x.sni.join(', '))}<td class="wrap">${x.h.slice(0, 3).map(ipl).join(', ')}${x.nh > 3 ? ' +' + (x.nh - 3) : ''}<td class="num">${nf(x.n)}<td><button data-ja="${i}">${esc(tr('x.see'))}</button></tr>`,
        'fp.none',
        sN,
      ) + more(U.fp.length, sN);
  }
  $('scb').innerHTML = h;
}
$('scv').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) {
    sV = b.dataset.v;
    sN = 100;
    security();
  }
};
const focusOn = (f, t) => {
  const s = new Set();
  let w = dur;
  for (const c of R.C) {
    if (f(c)) {
      s.add(c.id);
      if (c.t0 < w) w = c.t0;
    }
  }
  if (s.size) setFocus(() => t, s, w);
};
$('scb').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.more !== undefined) {
    sN += 200;
    return security();
  }
  if (b.dataset.jump) {
    const x = $('scb').querySelector(`[data-at="${b.dataset.jump}"]`);
    x.scrollIntoView({ block: 'center', behavior: RM ? 'auto' : 'smooth' });
    x.focus({ preventScroll: true });
    x.classList.add('flash');
    return setTimeout(() => x.classList.remove('flash'), 1800);
  }
  if (b.dataset.lad) return ladder(R.C[b.dataset.lad]);
  if (b.dataset.all !== undefined) {
    tAll = !!b.dataset.all;
    return security();
  }
  if (b.dataset.host) return hostCard(b.dataset.host);
  if (b.dataset.cws) return copy(R.D[b.dataset.cws].ws, b);
  if (b.dataset.pk) return packetCard(+b.dataset.pk);
  if (b.dataset.iop !== undefined) {
    iAt = +b.dataset.iop;
    security();
    const c = $('scb').querySelector('.open');
    c.scrollIntoView({ block: 'start' });
    return c.querySelector('button').focus({ preventScroll: true });
  }
  if (b.dataset.rv !== undefined) {
    const e = R.incidents.list[b.closest('[data-inc]').dataset.inc];
    if ((mark(incKey(e)).st || '') !== b.dataset.rv) {
      incMark(e, { st: b.dataset.rv });
      redraw($('scb'), 'data-rv', security);
    }
    return;
  }
  if (b.dataset.igr) return Inv.open('h:' + b.dataset.igr, b.dataset.igr);
  if (b.dataset.ics) {
    const e = R.incidents.list[b.dataset.ics];
    return setFocus(
      () => tr('ic.s.' + e.sc) + ': ' + e.ip,
      new Set(e.obs.flatMap((o) => [...R.D[o.d].convs].filter((i) => R.C[i].a === e.ip || R.C[i].b === e.ip))),
      e.t0,
    );
  }
  if (b.dataset.dx) {
    go('diagnosis');
    return openCase(b.dataset.dx);
  }
  if (b.dataset.ext) {
    const [x, y, p] = b.dataset.ext.split('|');
    return focusOn(
      y ? (c) => c.a === x && c.b === y && c.port === +p : (c) => c.a === x || c.b === x,
      y ? x + ' → ' + y : x,
    );
  }
  if (b.dataset.dom) {
    const z = b.dataset.dom;
    const w = (s) => {
      s = (s || '').toLowerCase();
      return s === z || s.endsWith('.' + z);
    };
    return focusOn((c) => w(c.nm) || w(c.sni) || (c.tx && c.tx.some((q) => w(q.q))), z);
  }
  if (b.dataset.ja) {
    const z = R.hunt.fp[b.dataset.ja];
    return focusOn((c) => c.ja4 === z.ja4, z.ja4);
  }
  const li = b.closest('[data-e]');
  const ev = li && EVS[li.dataset.e];
  if (!ev) return;
  const a = b.dataset.a;
  if (a === 'see') {
    if (ev.d) seeCase(ev.d);
    else if (ev.io) setFocus(() => ev.title, ev.io.convs, ev.t);
    else if (ev.log) setFocus(() => ev.title, new Set([ev.log.conv]), R.C[ev.log.conv].t0);
    else focusOn((c) => c.a === ev.ext || c.b === ev.ext, ev.ext);
  } else if (a === 'dx') {
    go('diagnosis');
    openCase(ev.d.id);
  } else if (a === 'ws') copy(ev.ws, b);
  else if (a === 'star') {
    const on = !mark(ev.k).star;
    setMark(ev.k, { star: on ? 1 : 0 }, ev.t, ev.title);
    log(on ? 'lg.star' : 'lg.unstar', { x: ev.title });
    security();
  } else if (a === 'note') {
    noteAt = noteAt === ev.k ? '' : ev.k;
    security();
    const x = $('scb').querySelector('[data-note]');
    if (x) x.focus();
  }
};
$('scb').addEventListener('change', (e) => {
  if (e.target.dataset.rn !== undefined) {
    const i = R.incidents.list[e.target.closest('[data-inc]').dataset.inc];
    const v = e.target.value.trim();
    if (v !== mark(incKey(i)).note) incMark(i, { note: v });
    return;
  }
  if (e.target.dataset.note === undefined) return;
  const ev = EVS[e.target.closest('[data-e]').dataset.e];
  const v = e.target.value.trim();
  if (v === mark(ev.k).note) return;
  setMark(ev.k, { note: v }, ev.t, ev.title);
  log(v ? 'lg.note' : 'lg.unnote', { x: ev.title });
});

/* ---------- indicators ---------- */
function iocV() {
  const has = !!IO;
  $('iox').hidden = !has;
  $('ios').textContent = has
    ? tr('io.read', { n: IO.list.length, f: IO.fmt, x: IO.name }) +
      (IO.other ? ' ' + tr('io.other', { n: IO.other }) : '') +
      (IO.old ? ' ' + tr('io.old', { n: IO.old }) : '') +
      (IO.and ? ' ' + tr('io.and', { n: IO.and }) : '')
    : '';
  $('ior').innerHTML = !has
    ? ''
    : ioH.length
      ? tabl(
          'io',
          [
            ['io.ind', (h) => h.v],
            ['io.where', (h) => h.where.map((w) => tr('io.w.' + w)).join(', ')],
            ['ex.hosts', (h) => h.hosts[0]],
            ['ex.first', (h) => h.t],
            ['#cv.pk', (h) => h.n],
            [''],
          ],
          ioH,
          (h, i) =>
            `<tr class="fail hotr"><td class="wrap"><b class="mono">${esc(h.v)}</b><small>${esc(h.nm)}${h.old ? ' ' + esc(tr('io.exp')) : ''}</small><td class="wrap">${esc(h.where.map((w) => tr('io.w.' + w)).join(', '))}<td class="wrap">${h.hosts.slice(0, 3).map(ipl).join(', ')}${h.hosts.length > 3 ? ' +' + (h.hosts.length - 3) : ''}<td>${esc(sec(h.t))}<small class="mono">${utc(h.t).slice(0, 19)}</small><td class="num">${nf(h.n)}<td><button data-io="${i}">${esc(tr('x.see'))}</button></tr>`,
        )
      : `<p class="sh okm">${esc(tr('io.clean'))}</p>`;
}
function findIo() {
  ioH = IO && R ? Engine.findIoc(R, IO.list) : [];
  Inv.refresh();
}
async function loadIoc(text, nm) {
  if (!text.trim()) return;
  if (text.length > 3e7) {
    $('ioe').textContent = tr('io.big');
    $('ioe').hidden = false;
    return;
  }
  const o = Engine.readIoc(text);
  $('ioe').hidden = !!o.list.length;
  if (!o.list.length) {
    $('ioe').textContent = tr('io.bad');
    return;
  }
  IO = { ...o, name: nm, sha: Hash.text(text) };
  findIo();
  log('lg.ioc', { x: nm, n: o.list.length, h: IO.sha, m: ioH.length });
  security();
}
$('iog').onclick = () => loadIoc($('iot').value, tr('io.pasted'));
$('iob').onclick = () => $('iof').click();
$('iof').onchange = async (e) => {
  const f = e.target.files[0];
  e.target.value = '';
  if (f) loadIoc(f.size > 3e7 ? 'x'.repeat(3e7 + 1) : await f.text(), f.name);
};
$('ioc').onclick = () => {
  IO = null;
  findIo();
  $('iot').value = '';
  log('lg.iocx', {});
  security();
};
$('ior').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.host) hostCard(b.dataset.host);
  else {
    const h = ioH[b.dataset.io];
    setFocus(() => h.v, h.convs, h.t);
  }
};

/* ---------- reports ---------- */
const lgT = (l) => tr(l.k, { ...l.p, h: (l.p && l.p.h) || '' });
function reports() {
  if (!R || !K) return;
  for (const [i, k] of [
    ['rn', 'num'],
    ['rw', 'who'],
    ['rt', 'note'],
  ]) {
    if (document.activeElement !== $(i)) $(i).value = K[k];
  }
  const V = VERS();
  const row = (k, v) => (v ? kv(k, v) : '');
  const t0 = utc(0);
  const t1 = utc(R.stats.dur);
  const hash = esc(K.sha || (K.bad ? tr('ev.nohash') : tr('ev.hashing', { p: Math.round(K.p * 100) })));
  $('evl').innerHTML =
    row('ev.file', esc(K.name)) +
    row('ev.size', K.size ? `${nf(K.size)} B` : '') +
    row('ev.engine', esc(VERSION + ' · ' + tr('ev.sigs', { n: V.sigs }))) +
    `<div><dt>SHA-256</dt><dd class="mono">${K.sha ? `${K.sha.slice(0, 16)}… <button class="lk" id="evc">${esc(tr('x.copy'))}</button>` : hash}</dd></div>` +
    kv('bd.r.frames', esc(nf(R.stats.n)));
  $('evo').innerHTML =
    `<div><dt>SHA-256</dt><dd class="mono" id="evs">${hash}</dd></div>` +
    (K.parts
      ? row(
          'ev.parts',
          K.parts
            .map((p) => `<p>${esc(p.name)} <small>${size(p.size)}</small><br><small class="mono">${p.sha}</small></p>`)
            .join(''),
        )
      : '') +
    row('ev.mod', K.mod ? esc(K.mod.replace('T', ' ').replace('Z', ' UTC')) : '') +
    row('ev.first', esc(t0)) +
    row('ev.last', t0 ? esc(t1) : '') +
    row('ev.rules', `<span class="mono">${V.sha}</span>`);
  {
    const m = R.sigs.filter((s) => s.part).length;
    const open = new Set([...$('evqb').querySelectorAll('details[open]')].map((x) => x.dataset.k));
    const cls = { supported: 'ok', limited: 'warn', inconsistent: 'fail' };
    $('evqb').innerHTML =
      Report.points7(R)
        .map(
          (d) =>
            `<details class="ql" data-k="${d.k}" ${open.has(d.k) ? 'open' : ''}><summary><span>${esc(d.name)}</span>${tag(cls[d.s] || '', d.state)}</summary><p>${esc(d.say)}</p>${d.why.length ? `<ul>${d.why.map((w) => `<li>${esc(nick(w))}</li>`).join('')}</ul>` : ''}${d.more.map((w) => `<p class="mut">${esc(nick(w))}</p>`).join('')}</details>`,
        )
        .join('') + `<div class="ql"><span>${esc(tr('bd.r.part'))}</span>${tag(m ? 'warn' : 'ok', nf(m))}</div>`;
  }
  exportForm();
  const M = [...K.marks].sort((a, b) => a[1].t - b[1].t);
  $('rm').innerHTML =
    M.map(
      ([k, m]) =>
        `<div class="hr"><p>${m.star ? '★ ' : ''}${esc(m.title)}<span>${esc(sec(m.t))}${utc(m.t) ? ' · ' + utc(m.t) : ''}</span>${m.st ? `<span>${esc(tr('is.v.' + m.st))}</span>` : ''}${m.note ? `<span class="nt">${esc(m.note)}</span>` : ''}</p><button data-un="${esc(k)}">${esc(tr('rp.un'))}</button></div>`,
    ).join('') || `<p class="sh mut">${esc(tr('rp.nomark'))}</p>`;
  $('rl').innerHTML = K.log
    .slice(-200)
    .reverse()
    .map(
      (l) =>
        `<li><time class="mono">${l.t.replace('T', ' ').replace('Z', ' UTC')}</time><span>${esc(lgT(l))}</span></li>`,
    )
    .join('');
}
$('evl').onclick = (e) => {
  if (e.target.id === 'evc') copy(K.sha, e.target);
};
$('evqs').onclick = () => {
  const some = R.sigs.some((s) => s.part);
  go('signatures');
  sgC = $('sgq').value = '';
  sgSet(some ? 'part' : '');
  $('sgt').scrollIntoView();
};
for (const [i, k] of [
  ['rn', 'num'],
  ['rw', 'who'],
  ['rt', 'note'],
]) {
  $(i).onchange = (e) => {
    if (!K) return;
    K[k] = e.target.value.trim();
    dirty = dirty || !!K[k];
    log('lg.case', { x: tr('rp.' + k) });
  };
}
$('rm').onclick = (e) => {
  const b = e.target.closest('[data-un]');
  if (b) {
    const m = K.marks.get(b.dataset.un);
    K.marks.delete(b.dataset.un);
    badgeR();
    log('lg.unstar', { x: m.title });
  }
};
const cell = (v) => {
  let s = v == null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s) && !/^-?\d+(\.\d+)?$/.test(s)) s = "'" + s;
  return /[",\n;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
};
const csv = (a) => '\ufeff' + a.map((r) => r.map(cell).join(',')).join('\r\n') + '\r\n';
const iso = (t) => (R.cap.t0 > 1e8 ? I18N.iso(R.cap.t0 + t) : '');
const conf = (c) => ({ c3: 'certain', cv: 'very likely', c2: 'likely', c1: 'possible' })[c] || c;
function manifest() {
  const V = VERS();
  const f = (d, i) => {
    const x = Engine.txt(d);
    return {
      id: i,
      priority: R.priority.rank[i],
      signature: d.sig,
      finding_type: Engine.TYPES[typeOf(d)],
      title: x.t,
      evidence: x.w,
      severity: { crit: 'broken', warn: 'attention', info: 'note' }[d.sev],
      confidence: conf(d.conf),
      occurrences: d.n,
      ...Report.evidenceJson(R, d),
      wireshark_filter: d.ws,
      mitre_attack: Engine.attack(d.sig).map((t) => ({ id: t.id, name: t.name, tactics: t.tactics })),
      ...Report.knownJson(d),
    };
  };
  const m = {
    schema: 'packettriage-manifest/1',
    generated_utc: new Date().toISOString(),
    language: I18N.lang,
    tool: {
      name: 'PacketTriage',
      version: VERSION,
      source: REPO,
      signatures: V.sigs,
      engine_and_rules_sha256: V.sha,
      mitre_attack: '20.1',
    },
    case: { number: K.num, examiner: K.who, notes: K.note },
    evidence: {
      file: K.name,
      bytes: K.size,
      sha256: K.sha || null,
      ...(K.parts ? { files: K.parts.map((p) => ({ file: p.name, bytes: p.size, sha256: p.sha })) } : {}),
      last_modified_utc: K.mod || undefined,
      packets_read: R.stats.n,
      duration_s: +R.stats.dur.toFixed(6),
      first_packet_utc: iso(0) || undefined,
      last_packet_utc: iso(R.stats.dur) || undefined,
      limits: R.notes.map((x) => tr(x[0], x[1])).concat(R.caps.map((x) => I18N.fmt(I18N.sig(x.sig).t, x.p))),
    },
    start_here: Report.startJson(R),
    findings: R.D.map(f),
    root_causes: R.rca.trees.map((t) => ({
      first: R.D[t.root].sig,
      title: ttl(t.root),
      clients: t.cl,
      services: t.sv,
      links: R.rca.links
        .filter((l) => t.ids.includes(l.a))
        .map((l) => ({
          from: R.D[l.a].sig,
          to: R.D[l.b].sig,
          kind: l.k === 's' ? 'possible next step' : 'possible effect',
          strength: l.c === 2 ? 'likely' : 'possible',
          why: l.ev.map((e) => tr(e[0], { ...e[1], t: e[1] && e[1].t !== undefined ? ms(e[1].t) : '' })),
        })),
    })),
    root_cause_hypotheses: Report.causesJson(R),
    incidents: Report.incidentsJson(R, incRev),
    evidence_quality: Report.qualityJson(R),
    verified_by_machine: Report.sightJson(R),
    declared_by_the_person: R.cap.known
      ? R.cap.known
          .split('\n')
          .map((l) => l.replace(/#.*/, '').trim())
          .filter(Boolean)
      : undefined,
    indicators: IO
      ? {
          source: IO.name,
          format: IO.fmt,
          sha256: IO.sha,
          compared: IO.list.length,
          not_comparable: IO.other,
          matches: ioH.map((h) => ({
            value: h.v,
            kind: h.k,
            label: h.nm || undefined,
            seen_in: h.where,
            hosts: h.hosts,
            first_s: +h.t.toFixed(6),
            first_utc: iso(h.t) || undefined,
            packets: h.n,
          })),
        }
      : null,
    marks: [...K.marks].map(([k, x]) => ({
      key: k,
      title: x.title,
      time_s: +x.t.toFixed(6),
      time_utc: iso(x.t) || undefined,
      bookmarked: !!x.star,
      note: x.note,
      ...(x.st ? { review: x.st } : {}),
    })),
    virustotal: VT.size
      ? [...VT.values()].map((o) => ({
          value: o.v,
          known: !o.none,
          malicious: o.mal,
          suspicious: o.sus,
          engines: o.all,
          flagged_by: o.who,
          last_analysis_utc: o.at ? I18N.iso(o.at) : undefined,
          asked_utc: o.t,
        }))
      : undefined,
    activity: K.log.map((l) => ({ utc: l.t, event: l.k.slice(3), text: lgT(l) })),
    notice: tr('ev.limit') + ' ' + tr('b.foot'),
  };
  // the file can prove by itself that it was not edited: hash of this same text without the last field
  const body = JSON.stringify(m, null, 2);
  return body.slice(0, -2) + ',\n  "manifest_sha256": "' + Hash.text(body) + '"\n}\n';
}
const mdReport = () =>
  '# ' +
  Report.mdText(tr('rp.t', { x: name })) +
  '\n\n' +
  Report.mdText($('meta').textContent) +
  '\n\n**' +
  Report.mdText(verdictText()) +
  '**\n\n' +
  (xOnly ? Report.mdText(scopeText()) + '\n' : Report.md(Report.startHere(R))) +
  '\n' +
  picked(Report.inOrder(R))
    .map((d, i) => {
      const x = Engine.txt(d);
      const T = (t) => Report.mdText(t, 1);
      return `## ${i + 1}. [${tr('sv.' + d.sev)}] ${T(x.t)}\n\n- ${tr('rp.n')}: ${nf(d.n)}, ${sec(d.t)}\n- ${tr('rp.e')}: ${T(x.w)}\n- ${tr('ty.t')}: ${tr('ty.' + typeOf(d))}\n- ${tr('rp.k')}: ${T([tr(d.conf), ...x.up, ...x.dn].join('. '))}\n- ${tr('bs.t')}: ${T(Report.basisText(R, d))}\n- ${tr('d.cause')}: ${T(x.c.join('; '))}\n- ${tr('d.next')}: ${T(x.x.join('; '))}\n- ${tr('d.ws')}: ${Report.mdCode(d.ws)}\n`;
    })
    .join('\n') +
  ((t) => (t ? '\n## ' + tr('rc.t') + '\n\n' + Report.md(t) : ''))(xOnly ? '' : Report.causes(R, sec)) +
  (!xOnly && R.incidents.list.length
    ? '\n## ' + tr('ic.t') + '\n\n' + Report.md(Report.incidents(R, sec, incRev))
    : '') +
  '\n## ' +
  tr('q.t') +
  '\n\n' +
  Report.md(Report.quality(R)) +
  (xOnly ? '' : crMd()) +
  SIGN();
const evidenceEvents = () => events(true).filter((e) => !xOnly || K.marks.has(e.k));
function htmlReport() {
  const T = (h, r) =>
    r.length
      ? `<table><thead><tr>${h.map((x) => `<th>${esc(tr(x))}</th>`).join('')}</tr></thead><tbody>${r.map((x) => `<tr>${x.map((v) => `<td>${v}</td>`).join('')}</tr>`).join('')}</tbody></table>`
      : '';
  const S = (k, b) => (b ? `<section><h2>${esc(tr(k))}</h2>${b}</section>` : '');
  const E = evidenceEvents();
  const dl = (a) =>
    '<dl>' +
    a
      .filter((x) => x[1])
      .map((x) => `<dt>${esc(x[0])}</dt><dd>${esc(x[1])}</dd>`)
      .join('') +
    '</dl>';
  const V = VERS();
  return `<!DOCTYPE html><html lang="${document.documentElement.lang}"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(tr('rp.t', { x: name }))}</title><style>body{font:14px/1.5 system-ui,sans-serif;color:#1a293c;max-width:1000px;margin:32px auto;padding:0 20px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 10px;border-bottom:1px solid #dce3ed;padding-bottom:6px}h3{font-size:15px;margin:18px 0 4px}p{margin:4px 0}dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 18px}dt{color:#5c7088}dd{margin:0;overflow-wrap:anywhere}table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{text-align:left;vertical-align:top;border-bottom:1px solid #dce3ed;padding:6px 8px;overflow-wrap:break-word}th{color:#5c7088}code{font:12px ui-monospace,monospace;overflow-wrap:anywhere}.crit{color:#c63840}.warn{color:#a56513}.mut{color:#5c7088}article{break-inside:avoid}@media print{body{margin:0;max-width:none}}</style></head><body>
<h1>${esc(tr('rp.t', { x: name }))}</h1><p class="mut">${esc($('meta').textContent)}</p><p><b>${esc(verdictText())}</b></p>
${S(
  'rp.case',
  dl([
    [tr('rp.num'), K.num],
    [tr('rp.who'), K.who],
    [tr('rp.note'), K.note],
    [tr('rp.when'), new Date().toISOString().replace('T', ' ').replace('Z', ' UTC')],
  ]),
)}
${S(
  'ev.t',
  dl([
    [tr('ev.file'), K.name],
    [tr('ev.size'), nf(K.size) + ' B'],
    ['SHA-256', K.sha || tr('ev.nohash')],
    [tr('ev.first'), utc(0)],
    [tr('ev.last'), utc(R.stats.dur)],
    [tr('ev.count'), nf(R.stats.n)],
    [tr('ev.engine'), 'PacketTriage ' + VERSION + ', ' + tr('ev.sigs', { n: V.sigs })],
    [tr('ev.rules'), V.sha],
  ]) + ($('notes').hidden ? '' : `<p>${esc($('notes').textContent.replaceAll('NSA Mode', 'Boss Mode'))}</p>`),
)}
${S('q.t', Report.quality(R, true))}
${xOnly ? `<p><b>${esc(scopeText())}</b></p>` : S('rc.t', Report.causes(R, sec)) + S('ic.t', Report.incidents(R, sec, incRev)) + Report.startHere(R)}
${S(
  'd.list',
  picked(Report.inOrder(R))
    .map((d, i) => {
      const x = Engine.txt(d);
      return `<article><h3><span class="${d.sev}">${esc(tr('sv.' + d.sev))}</span> ${i + 1}. ${esc(x.t)}</h3><p>${esc(x.w)}</p><p class="mut">${esc([tr('ty.t') + ': ' + tr('ty.' + typeOf(d)), tr(d.conf), ...x.up, ...x.dn].join('. '))}</p><p class="mut">${esc(Report.basisText(R, d))}</p><p>${esc(tr('d.next'))}: ${rich(esc(x.x.join('; ')))}</p>${
        Engine.attack(d.sig).length
          ? `<p class="mut">MITRE ATT&amp;CK: ${esc(
              Engine.attack(d.sig)
                .map((t) => t.id + ' ' + t.name)
                .join(', '),
            )}</p>`
          : ''
      }<p><code>${esc(d.ws)}</code></p></article>`;
    })
    .join(''),
)}
${S(
  'tl.t',
  T(
    ['ld.t', 'UTC', 'tl.event', 'tl.note'],
    E.slice(0, 500).map((e) => [
      esc(sec(e.t)),
      esc(utc(e.t)),
      (mark(e.k).star ? '★ ' : '') + esc(e.title),
      esc(mark(e.k).note),
    ]),
  ),
)}
${S(
  'sc.io',
  IO && !xOnly
    ? `<p>${esc(tr('io.read', { n: IO.list.length, f: IO.fmt, x: IO.name }))} <code>SHA-256 ${IO.sha}</code></p>` +
        (T(
          ['io.ind', 'io.where', 'ex.hosts', 'ex.first'],
          ioH.map((h) => [
            esc(h.v),
            esc(h.where.map((w) => tr('io.w.' + w)).join(', ')),
            esc(I18N.list(h.hosts, 5)),
            esc(utc(h.t) || sec(h.t)),
          ]),
        ) || `<p>${esc(tr('io.clean'))}</p>`)
    : '',
)}
${S(
  'as.t',
  T(
    ['as.host', 'as.name', 'as.role', 'as.os', 'as.mac', 'as.sv', 'cv.vol'],
    (xOnly ? [] : R.hosts.list).slice(0, 200).map((h) => [
      esc(h.ip),
      esc(h.nm),
      esc(h.role.map((r) => tr('ro.' + r)).join(', ')),
      esc(osName(h.os) + (h.os ? ' (' + tr('cf.' + h.os.c) + ')' : '')),
      esc([h.mac, makers(h.mac)].filter(Boolean).join(' ')),
      esc(
        h.sv
          .slice(0, 8)
          .map((s) => s.port)
          .join(', '),
      ),
      esc(size(h.tx + h.rx)),
    ]),
  ),
)}
${S(
  'sc.ex',
  T(
    ['ex.dest', 'as.name', 'ex.first', 'ex.last', 'ex.hosts', 'ex.up', 'ex.dn'],
    (xOnly ? [] : R.hunt.ext)
      .slice(0, 200)
      .map((x) => [
        esc(x.ip) +
          (GEO.length ? ' ' + geoText(x.ip) : '') +
          (VT.has(vtIp(x.ip)) ? '<br>VirusTotal: ' + vtOne(vtIp(x.ip)) : ''),
        esc(x.nm),
        esc(utc(x.t0) || sec(x.t0)),
        esc(utc(x.t1) || sec(x.t1)),
        esc(I18N.list(x.h, 3)),
        size(x.up),
        size(x.dn),
      ]),
  ) +
    (!xOnly && R.hunt.ext.length && GEO.length
      ? `<p class="mut">${esc(tr('geo.on', { x: GEO.map((g) => g.nm + (g.built ? ' (' + I18N.date(g.built) + ')' : '')).join(', ') }))}. ${geoBy()}</p>`
      : ''),
)}
${S('cr.tab', xOnly ? '' : crHtml(T))}
${S(
  'rp.log',
  T(
    ['UTC', 'tl.event'],
    K.log.map((l) => [esc(l.t), esc(lgT(l))]),
  ),
)}
<p class="mut">${esc(tr('ev.limit'))} ${esc(tr('b.foot'))}</p></body></html>`;
}
const FILES = {
  html: ['report.html', 'text/html', htmlReport],
  pdf: [
    'report.pdf',
    'application/pdf',
    () =>
      Pdf.from(htmlReport().replace(/→/g, '->'), {
        title: tr('rp.t', { x: name }),
        lang: document.documentElement.lang,
        foot: 'PacketTriage ' + VERSION + ' · ' + name,
      }),
  ],
  json: ['manifest.json', 'application/json', manifest],
  md: ['report.md', 'text/markdown', mdReport],
  hosts: [
    'assets.csv',
    'text/csv',
    () =>
      csv([
        [
          'ip',
          'name',
          'name_source',
          'mac',
          'vendor',
          'os',
          'os_confidence',
          'roles',
          'services',
          'vlan',
          'vni',
          'bytes_sent',
          'bytes_received',
          'first_seen_s',
          'last_seen_s',
          'first_seen_utc',
          'last_seen_utc',
          'internal_peers',
          'external_peers',
          'conversations',
          'failed_conversations',
          'findings',
        ],
        ...R.hosts.list.map((h) => [
          h.ip,
          h.nm,
          h.src,
          h.mac,
          h.mac ? makers(h.mac) : '',
          osName(h.os),
          h.os ? ['', 'weak', 'medium', 'strong'][h.os.c] : '',
          h.role.join(' '),
          h.sv.map((s) => s.proto.toLowerCase() + '/' + s.port).join(' '),
          h.vlan.join(' '),
          h.vni.join(' '),
          h.tx,
          h.rx,
          h.t0.toFixed(6),
          h.t1.toFixed(6),
          iso(h.t0),
          iso(h.t1),
          h.pi,
          h.pe,
          h.nc,
          h.nf,
          h.f.map((i) => R.D[i].sig).join(' '),
        ]),
      ]),
  ],
  time: [
    'timeline.csv',
    'text/csv',
    () =>
      csv([
        [
          'time_s',
          'time_utc',
          'severity',
          'event',
          'evidence',
          'wireshark_filter',
          'mitre_attack',
          'bookmarked',
          'note',
          'finding_type',
          'basis',
          'packets',
        ],
        ...evidenceEvents().map((e) => [
          e.t.toFixed(6),
          iso(e.t),
          e.sev,
          e.title,
          e.why,
          e.ws,
          e.d
            ? Engine.attack(e.d.sig)
                .map((t) => t.id)
                .join(' ')
            : '',
          mark(e.k).star ? 'yes' : '',
          mark(e.k).note,
          e.d ? Engine.TYPES[typeOf(e.d)] : '',
          e.d ? Report.BASIS[e.d.basis] : '',
          e.d
            ? Report.basis(R, e.d, 20)
                .refs.map((r) => r.no)
                .join(' ')
            : '',
        ]),
      ]),
  ],
  ext: [
    'external.csv',
    'text/csv',
    () =>
      csv([
        [
          'ip',
          'name',
          'country',
          'asn',
          'operator',
          'first_seen_s',
          'last_seen_s',
          'first_seen_utc',
          'last_seen_utc',
          'bytes_out',
          'bytes_in',
          'conversations',
          'failed',
          'started_outside',
          'internal_hosts',
          'ports',
        ],
        ...R.hunt.ext.map((x) => [
          x.ip,
          x.nm,
          ...((g) => [g.cc || '', g.asn || '', g.org || ''])(geoOf(x.ip) || {}),
          x.t0.toFixed(6),
          x.t1.toFixed(6),
          iso(x.t0),
          iso(x.t1),
          x.up,
          x.dn,
          x.n,
          x.f,
          x.inn,
          x.h.join(' ') + (x.nh > x.h.length ? ' +' + (x.nh - x.h.length) : ''),
          x.p.join(' '),
        ]),
      ]),
  ],
};
// what leaves this page is chosen, looked at and only then saved
const FORMATS = ['html', 'pdf', 'json', 'md', 'time', 'hosts', 'ext', 'anon'];
const SCOPED = new Set(['html', 'pdf', 'md', 'time']); // the ones that can carry only the marked evidence
let xOnly = false;
let ready = null; // the file under review
const marked = () => R.D.filter((d) => K.marks.has(dKey(d))).length;
// what goes in the report: every finding, or only the ones that the person marked
const picked = (L) => (xOnly ? L.filter((d) => K.marks.has(dKey(d))) : L);
const scopeText = () => (xOnly ? tr('bd.r.only', { n: marked() }) : tr('bd.r.all'));
function exportForm() {
  const f = $('rxf').value || 'json';
  const s = $('rxs').value;
  $('rxf').innerHTML = FORMATS.map(
    (k) =>
      `<option value="${k}" ${k === 'anon' && !R.cap.files.length ? 'disabled' : ''}>${esc(tr('rx.' + k))}</option>`,
  ).join('');
  $('rxf').value = f;
  const n = marked();
  const can = SCOPED.has(f) && n;
  $('rxs').innerHTML =
    `<option value="all">${esc(tr('bd.r.all'))}</option><option value="only" ${can ? '' : 'disabled'}>${esc(tr('bd.r.only', { n }))}</option>`;
  $('rxs').value = s === 'only' && can ? 'only' : 'all';
}
function closeReview() {
  ready = null;
  $('rxv').hidden = true;
}
$('rxf').onchange = $('rxs').onchange = () => {
  closeReview();
  exportForm();
};
$('rxg').onclick = () => {
  if (!R || !K) return;
  const k = $('rxf').value;
  if (k === 'anon') return exportBox({ t: () => tr('xp.whole'), convs: new Set(), whole: true, anon: true });
  const [fn, type, make] = FILES[k];
  xOnly = $('rxs').value === 'only';
  let text;
  const scope = scopeText();
  try {
    text = make();
  } finally {
    xOnly = false;
  }
  const file =
    name
      .replace(/\.(pcapng|pcap|cap|gz)+$/gi, '')
      .replace(/[^\w.-]+/g, '_')
      .slice(0, 60) +
    '-' +
    fn;
  const blob = new Blob([text], { type });
  const sha = typeof text === 'string' ? Hash.text(text) : Hash.bytes(text);
  ready = { k, file, blob, sha };
  $('rxv').innerHTML =
    `<h3>${esc(tr('bd.r.review'))}</h3><dl class="bkv">${kv('ev.file', esc(file))}${kv('ev.size', nf(blob.size) + ' B')}${kv('bd.r.scope', esc(scope))}${kv('bd.r.has', esc(tr('bd.r.h.' + k)))}<div><dt>SHA-256</dt><dd class="mono">${sha}</dd></div></dl><div class="acts"><button class="pri" data-save>${esc(tr('bd.r.save'))}</button><button data-no>${esc(tr('bd.r.no'))}</button></div>`;
  $('rxv').hidden = false;
  $('rxv').querySelector('[data-save]').focus({ preventScroll: true });
  $('rxv').scrollIntoView({ block: 'nearest', behavior: RM ? 'auto' : 'smooth' });
};
$('rxv').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b || !ready) return;
  if (b.dataset.no !== undefined) {
    closeReview();
    return $('rxg').focus();
  }
  save(ready.file, ready.blob, b, 'bd.r.save');
  if (ready.k === 'json') dirty = false;
  log('lg.exp', { x: ready.file, h: ready.sha });
};
// brings back notes and bookmarks from a manifest, only onto the same file
// The manifest has to be as it was exported. If it was edited, the person decides, and the log says so
const MFMAX = 32 * 1048576;
$('rib').onclick = () => $('rif').click();
$('rif').onchange = async (e) => {
  const f = e.target.files[0];
  e.target.value = '';
  if (!f || !K) return;
  const say = (k) => {
    $('rie').textContent = tr(k);
    $('rie').hidden = false;
  };
  if (f.size > MFMAX) return say('ri.big');
  const k0 = K;
  let m;
  try {
    m = JSON.parse(await f.text());
  } catch {
    return say('ri.bad');
  }
  if (K !== k0) return;
  if (!m || !/^packettriage-manifest\//.test(m.schema) || !Array.isArray(m.marks)) return say('ri.bad');
  if (!K.sha || !m.evidence || m.evidence.sha256 !== K.sha) return say('ri.other');
  const st = Hash.sealed(m);
  const s = (v) => (typeof v === 'string' ? v.slice(0, 5000) : '');
  const bring = () => {
    for (const x of m.marks) {
      if (x && s(x.key) && !K.marks.has(x.key)) {
        K.marks.set(s(x.key), {
          star: x.bookmarked ? 1 : 0,
          note: s(x.note),
          ...(/^(more|yes|no)$/.test(x.review) ? { st: x.review } : {}),
          t: Math.min(Math.max(+x.time_s || 0, 0), R.stats.dur),
          title: s(x.title),
        });
      }
    }
    const c = m.case || {};
    K.num = K.num || s(c.number);
    K.who = K.who || s(c.examiner);
    K.note = K.note || s(c.notes);
    badgeR();
    log(st === 'ok' ? 'lg.back' : 'lg.backx', { x: f.name });
    say(st === 'ok' ? 'ri.ok' : 'ri.okx');
  };
  if (st === 'ok') return bring();
  say('ri.' + st);
  const b = document.createElement('button');
  b.textContent = tr('ri.any');
  b.id = 'riy';
  b.onclick = () => {
    if (K === k0) bring();
  };
  $('rie').append(' ', b);
};

// everything that depends on the open capture, and its texts
function intel(fresh) {
  if (!R) return;
  if (fresh) {
    aN = 60;
    sN = 100;
    noteAt = '';
    tAll = !R.D.some(isSec);
    evidence();
    findIo();
    if (IO) log('lg.ioc', { x: IO.name, n: IO.list.length, h: IO.sha, m: ioH.length });
    if ($('hdl').open) $('hdl').close();
  }
  bmTab();
  vtTab();
  fileTab();
  aiTabV();
  assets();
  roots();
  perfV();
  security();
  reports();
  views();
  Inv.refresh();
  Atlas.refresh();
}
