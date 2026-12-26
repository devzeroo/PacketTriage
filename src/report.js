/* Reports built from results alone, so that the page and the command line write the same text.
   One HTML is the source of all formats: the PDF and the Markdown are made from it. */
const Report = (() => {
  const esc = I18N.esc;
  const tr = I18N.tr;
  const pc = (v) => (v == null ? '–' : I18N.fix(v * 100, v && v < 0.1 ? 2 : 1) + '%');
  const CSS =
    'body{font:14px/1.5 system-ui,sans-serif;color:#1a293c;max-width:1000px;margin:32px auto;padding:0 20px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 10px;border-bottom:1px solid #dce3ed;padding-bottom:6px}h3{font-size:15px;margin:18px 0 4px}p{margin:4px 0}table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{text-align:left;vertical-align:top;border-bottom:1px solid #dce3ed;padding:6px 8px;overflow-wrap:break-word}th{color:#5c7088}.mut{color:#5c7088}.v{font-size:20px;font-weight:700}.fail{color:#c63840}.degr{color:#a56513}.pass{color:#16845b}code{font:12px ui-monospace,monospace;overflow-wrap:anywhere}article{break-inside:avoid}@media print{body{margin:0;max-width:none}}';
  const page = (title, body) =>
    `<!DOCTYPE html><html lang="${{ en: 'en', pt: 'pt-BR', es: 'es' }[I18N.lang]}"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style></head><body>\n${body}\n</body></html>`;
  const table = (h, r) =>
    r.length
      ? `<table><thead><tr>${h.map((x) => `<th>${esc(x)}</th>`).join('')}</tr></thead><tbody>${r.map((x) => `<tr>${x.map((v) => `<td>${v}</td>`).join('')}</tr>`).join('')}</tbody></table>`
      : '';
  // what keeps this capture from saying that all is well: [text, values] of each reason. Empty when silence means something
  const limits = (R) => [
    ...(R.stats.oneway ? [['k.oneway']] : []),
    ...(R.stats.dur < 3 && !R.stats.oneway ? [['k.short']] : []),
    ...R.quality.dims
      .filter((d) => (d.k === 'file' || d.k === 'capture') && (d.s === 'limited' || d.s === 'inconsistent'))
      .flatMap((d) => d.why),
  ];
  const none = (R) => {
    const l = limits(R);
    return tr(l.length ? 'v.nonep' : 'v.none') + '.' + (l.length ? ' ' + l.map((w) => end(reason(w))).join(' ') : '');
  };
  // a measure of the validation, as text: value and variation
  const show = (k, v) =>
    v == null
      ? '–'
      : k === 'loss' || k === 'ok'
        ? pc(v)
        : k === 'cpm'
          ? I18N.fix(v, 1)
          : k === 'bpm'
            ? I18N.size(v)
            : I18N.ms(v);
  const vary = (k, a, b) => {
    if (a == null || b == null) return '–';
    const s = (x) => (x > 0 ? '+' : '') + x;
    if (k === 'loss' || k === 'ok') return s(I18N.fix((b - a) * 100, Math.abs(b - a) < 0.1 ? 2 : 1)) + ' pp';
    if (!a) return b ? '–' : '0%';
    const p = (b / a - 1) * 100;
    return s(I18N.fix(p, Math.abs(p) < 10 ? 1 : 0)) + '%';
  };
  const label = (k, q) => tr('va.k.' + k, { q });
  const bad = (x, q) =>
    x.ck
      .filter((c) => c.st === 'fail' || c.st === 'degr')
      .map((c) => label(c.k, q) + ': ' + show(c.k, c.a) + ' → ' + show(c.k, c.b) + ' (' + vary(c.k, c.a, c.b) + ')');
  const V = { pass: 'va.pass', degr: 'va.degr', fail: 'va.fail', none: 'va.nov' };
  // v: result of Engine.validate. o: {a, b: names of the captures, at: when}
  function validation(v, o) {
    const q = v.crit.q;
    const c = v.crit;
    const lim = ['rtt', 'ttfb', 'dns']
      .map((k) => [esc(label(k, q)), '+' + c[k].pct + '%, +' + I18N.ms(c[k].abs)])
      .concat(
        [
          ['loss', c.loss.pp],
          ['ok', c.ok.pp],
        ].map(([k, x]) => [esc(label(k, q)), x + ' pp']),
      );
    return `<h1>${esc(tr('va.rep'))}</h1><p class="v ${v.st}">${esc(tr(V[v.st]))}</p><p>${esc(tr(v.why))}</p>
${table([tr('m.a'), tr('m.b')], [[esc(o.a), esc(o.b)]])}<p>${esc(tr('va.cnt', { p: v.n.pass, d: v.n.degr, f: v.n.fail, o: v.n.other }))}.</p>${v.miss.length ? `<p class="fail">${esc(tr('va.miss', { x: v.miss.join(', ') }))}</p>` : ''}${v.unsure.length ? `<p>${esc(tr('va.unsure', { x: v.unsure.join(', ') }))}</p>` : ''}${v.grave.length ? `<p class="fail">${esc(tr('va.grave'))}: ${esc(v.grave.map((d) => Engine.txt(d).t).join('. '))}.</p>` : ''}
<h2>${esc(tr('va.met'))}</h2>${table(
      [tr('va.met'), tr('va.bef'), tr('va.aft'), tr('va.var')],
      v.sum.map((s) => [esc(label(s.k, q)), show(s.k, s.a), show(s.k, s.b), vary(s.k, s.a, s.b)]),
    )}
<h2>${esc(tr('va.serv'))}</h2>${table(
      [tr('va.serv'), tr('va.res'), tr('va.why')],
      v.rows
        .slice(0, 500)
        .map((r) => [
          esc(
            (r.name ? r.name + ' ' : '') +
              r.ip +
              (r.port ? ':' + r.port : '') +
              (r.need ? ' (' + tr('va.req') + ')' : '') +
              (r.was ? ' (' + tr('va.was', { x: r.was }) + ')' : ''),
          ),
          `<span class="${r.st}">${esc(tr('va.s.' + r.st))}</span>`,
          esc(bad(r, q).join('; ')),
        ]),
    )}
${v.newBad.length ? `<h2>${esc(tr('va.newbad'))}</h2><ul>${v.newBad.map((d) => `<li>${esc(Engine.txt(d).t)}</li>`).join('')}</ul>` : ''}
${v.notes.length ? v.notes.map((n) => `<p class="mut">${esc(tr(n[0], n[1]))}</p>`).join('') : ''}
<h2>${esc(tr('va.crit'))}</h2>${table([tr('va.met'), tr('va.var')], lim)}<p class="mut">${esc(tr('va.min'))}: ${c.min}. ${c.need.length ? esc(tr('va.req') + ': ' + c.need.join(', ')) + '. ' : ''}${c.map.length ? esc(c.map.join(', ')) + '.' : ''}</p>
<p class="mut">${esc(o.at || '')} ${esc(o.sign || '')}</p>`;
  }
  const json = (v, o) =>
    JSON.stringify(
      {
        schema: 'packettriage-validation/1',
        generated_utc: o.at || '',
        tool: { name: 'PacketTriage', version: o.version || '' },
        before: o.a,
        after: o.b,
        result: { pass: 'approved', degr: 'degraded', fail: 'failed', none: 'undecided' }[v.st],
        counts: { approved: v.n.pass, degraded: v.n.degr, failed: v.n.fail, undecided: v.n.other },
        criteria: v.crit,
        reason: v.notes.length || v.st !== 'pass' ? tr(v.why) : undefined,
        notes: v.notes.map((n) => tr(n[0], n[1])),
        required_missing: v.miss,
        required_undecided: v.unsure,
        metrics: v.sum.map((s) => ({ metric: s.k, before: s.a, after: s.b })),
        services: v.rows.map((r) => ({
          ip: r.ip,
          port: r.port,
          protocol: r.proto,
          name: r.name || '',
          required: r.need,
          previous_address: r.was || undefined,
          result: {
            pass: 'approved',
            degr: 'degraded',
            fail: 'failed',
            gone: 'not seen',
            new: 'new',
            none: 'not measured',
            dim: 'cannot tell',
          }[r.st],
          checks: r.ck.map((c) => ({
            metric: c.k,
            before: c.a,
            after: c.b,
            samples_before: c.na,
            samples_after: c.nb,
            result: { pass: 'ok', degr: 'degraded', fail: 'failed', few: 'few samples', none: 'not measured' }[c.st],
          })),
        })),
        new_findings: v.newBad.map((d) => ({ signature: d.sig, rejects: v.grave.includes(d), title: Engine.txt(d).t })),
      },
      null,
      2,
    ) + '\n';
  // the correlated incidents, as text and as data. ttl: the title of a finding. at: how a moment is written
  const linkOf = (R, e, i) => {
    const o = e.obs[i];
    const first = e.obs.findIndex((y) => y.g === o.g);
    const l = e.links[i - 1];
    const T = (d) => Engine.txt(R.D[d]).t;
    return [
      ...(l ? [tr(l.k === 'rule' ? 'ic.rule' : 'ic.time', { t: I18N.ms(l.gap), x: T(l.a) })] : []),
      ...(first < i ? [tr('ic.dep', { x: T(e.obs[first].d) })] : []),
    ];
  };
  const incHead = (e, at) => tr('ic.sum', { g: e.groups.length, s: e.steps.length, a: at(e.t0), b: at(e.t1) });
  const incAlt = (e) => e.alt.map((k) => tr('ic.a.' + k)).join('; ');
  const incLim = (e) => [...e.lim.map((k) => tr('ic.l.' + k)), ...(e.story.few ? [tr('is.few')] : [])].join('. ');
  // the packets of one sign of an incident, by what they are: the fact itself, one of the many that make a habit, or only the start of the conversation
  const shows = (e, d) => {
    const l = e.refs.filter((r) => r.d === d);
    return l.length ? [{ k: l[0].k, l }] : [];
  };
  const packetNo = (R, r) => I18N.num(r.no) + (R.cap.files.length > 1 ? ' (' + R.cap.files[r.file].name + ')' : '');
  // what a finding rests on, and the packets that show it. The first ones are written, and the rest is counted
  const BASIS = { seen: 'observed', deduced: 'inferred', open: 'cannot-tell' };
  const WORTH = { fact: 'the-fact', set: 'one-of-many', nothing: 'no-answer', start: 'context-only' };
  const basis = (R, d, max = 5) => {
    const e = d.proof;
    const refs = e.i.slice(0, max).map((i) => Engine.refOf(R.cap, R.P, i));
    const more = e.n - refs.length;
    return {
      name: tr('bs.' + d.basis),
      why: tr(d.basis === 'deduced' && e.k === 'nothing' ? 'bs.nothing.d' : 'bs.' + d.basis + '.d'),
      kind: tr({ fact: 'ic.p.fact', set: 'ic.p.many', nothing: 'prf.nothing', start: 'ic.p.context' }[e.k]),
      refs,
      more: more > 0 || e.cut ? tr(e.cut ? 'prf.cut' : 'prf.more', { n: more }) : '',
    };
  };
  const basisText = (R, d) => {
    const b = basis(R, d);
    return `${b.name}: ${b.why}. ${b.refs.length ? `${b.kind} ${b.refs.map((r) => packetNo(R, r)).join(', ')}${b.more ? ' ' + b.more : ''}.` : ''}`.trim();
  };
  // the same as data, with who took part and when. Lists stop at 50, and the totals do not
  const evidenceJson = (R, d) => {
    const e = d.proof;
    const S = (v) => +v.toFixed(6);
    const utc = (v) => (R.cap.t0 > 1e8 ? I18N.iso(R.cap.t0 + v) : undefined);
    const cs = [...d.convs].map((i) => R.C[i]);
    const ts = e.i.map((i) => R.P.at(i).t);
    const end = ts.length ? Math.max(d.on, Engine.most(ts)) : d.on;
    const sv = new Map(cs.map((c) => [c.b + '|' + c.port + '|' + c.proto, c]));
    const cl = [...new Set(cs.map((c) => c.a))];
    return {
      basis: BASIS[d.basis],
      basis_text: tr(d.basis === 'deduced' && e.k === 'nothing' ? 'bs.nothing.d' : 'bs.' + d.basis + '.d'),
      services: [...sv.values()]
        .slice(0, 50)
        .map((c) => ({
          address: c.b,
          ...(c.port ? { port: c.port } : {}),
          protocol: c.proto.toLowerCase(),
          ...(c.nm || R.names.get(c.b) ? { name: c.nm || R.names.get(c.b) } : {}),
        })),
      services_total: sv.size,
      clients: cl.slice(0, 50),
      clients_total: cl.length,
      first_s: S(d.on),
      first_utc: utc(d.on),
      last_s: S(end),
      last_utc: utc(end),
      packets: {
        shows: WORTH[e.k],
        total: e.n,
        ...(e.cut ? { at_least: true } : {}),
        list: e.i.slice(0, 50).map((i) => {
          const r = Engine.refOf(R.cap, R.P, i);
          const t = R.P.at(i).t;
          return { file: r.file, frame: r.no, time_s: S(t), ...(utc(t) ? { utc: utc(t) } : {}) };
        }),
      },
    };
  };
  // which engine wrote this: the code of the analysis and the texts of the signatures, the same in the browser and in the command line
  const engineSha = (code) =>
    Hash.text(
      code.replaceAll('<\\/script', '</script').trim() +
        ['en', 'pt', 'es'].map((l) => JSON.stringify(I18N.S[l])).join(''),
    );
  // what the story asks for, the order of its signs, and the first thing to do about each one
  const big = (t) => t.charAt(0).toUpperCase() + t.slice(1);
  const needOf = (n) => ({
    name: tr('is.n.' + n.k),
    state: tr('is.' + n.st),
    plus: n.must ? '' : tr(n.st === 'met' ? 'is.plusm' : 'is.plus'),
    why: (n.why || []).map((w) => end(reason(w))),
  });
  const orderOf = (e, i) => (i ? tr('is.o.' + e.story.order[i - 1]) : '');
  const firstOf = (R, e) =>
    e.story.first.map((d) => ({ d, t: Engine.txt(R.D[d]).t, x: Engine.txt(R.D[d]).x[0] || '' })).filter((f) => f.x);
  // rev: what the person decided about an incident, when there is a person
  const incidents = (R, at, rev) => {
    const I = R.incidents;
    if (!I || !I.list.length) return '';
    return (
      `<p class="mut">${esc(tr('ic.d'))}</p>` +
      I.list
        .map(
          (e) =>
            `<article><h3>${esc(tr('ic.s.' + e.sc))}: ${esc(e.ip)}</h3><p>${esc(incHead(e, at))}. ${esc(tr(e.conf))}.</p><ul>${e.obs
              .map(
                (o, i) =>
                  `<li>${esc(at(o.t))}. ${esc(tr('ph.' + o.k))}: ${esc(Engine.txt(R.D[o.d]).t)}${i ? ` <span class="mut">(${esc([...linkOf(R, e, i), orderOf(e, i)].join('; '))})</span>` : ''}${shows(
                    e,
                    o.d,
                  )
                    .map((g) => `. ${esc(tr('ic.p.' + g.k) + ' ' + g.l.map((r) => packetNo(R, r)).join(', '))}.`)
                    .join('')}</li>`,
              )
              .join('')}</ul><p><b>${esc(tr('is.need'))}</b></p><ul>${e.story.needs
              .map(needOf)
              .map(
                (n) =>
                  `<li>${esc(n.name)}: ${esc(n.state)}${n.plus ? ` <span class="mut">(${esc(n.plus)})</span>` : ''}${n.why.length ? ` <span class="mut">${esc(n.why.join(' '))}</span>` : ''}</li>`,
              )
              .join(
                '',
              )}</ul><p><b>${esc(tr('is.hosts'))}</b></p><ul><li>${esc(e.ip)}: ${esc(tr('is.r.me'))}</li>${e.story.hosts.map((h) => `<li>${esc(h.ip)}${h.nm ? ' (' + esc(h.nm) + ')' : ''}: ${esc(tr('is.r.' + h.r))}</li>`).join('')}${e.story.more ? `<li>${esc(tr('is.hmore', { n: e.story.more }))}</li>` : ''}</ul><p><b>${esc(tr('is.first'))}</b></p><ul>${firstOf(
              R,
              e,
            )
              .map((f) => `<li>${esc(f.t)}: ${esc(end(f.x.replace(/`/g, '')))}</li>`)
              .join(
                '',
              )}</ul>${e.also ? `<p><b>${esc(tr('is.also'))}</b></p><ul>${e.also.map((a) => `<li>${esc(tr('ic.s.' + a.sc))}: ${esc(a.ids.map((d) => Engine.txt(R.D[d]).t).join('; '))}</li>`).join('')}</ul><p class="mut">${esc(tr('is.alsod'))}</p>` : ''}<p><b>${esc(tr('ic.alt'))}</b></p><ul>${e.alt.map((k) => `<li>${esc(big(tr('ic.a.' + k)))}. ${esc(tr('is.check'))} ${esc(tr('is.c.' + k))}</li>`).join('')}</ul><p class="mut">${esc(tr('ic.lim'))}: ${esc(incLim(e))}.</p>${((v) => (v && (v.st || v.note) ? `<p><b>${esc(tr('is.by'))}: ${esc(tr('is.v.' + (v.st || 'none')))}.</b> ${esc(v.note)}</p>` : ''))(rev && rev(e))}</article>`,
        )
        .join('') +
      (I.more ? `<p>${esc(tr('ic.more', { n: I.more }))}</p>` : '')
    );
  };
  const SCEN = {
    wipe: 'possible-destruction-of-files',
    web: 'possible-web-compromise',
    take: 'possible-collection-and-sending',
    login: 'possible-credential-abuse',
    steps: 'several-attack-steps',
  };
  const incidentsJson = (R, rev) => {
    const I = R.incidents;
    if (!I || !I.list.length) return undefined;
    const S = (o) => +o.toFixed(6);
    const utc = (o) => (R.cap.t0 > 1e8 ? I18N.iso(R.cap.t0 + o) : undefined);
    return {
      rule: I.rule,
      window: { gap_s: I.gap, max_s: I.max },
      left_out: I.more,
      list: I.list.map((e) => ({
        scenario: SCEN[e.sc],
        ...(e.also
          ? { also_fits: e.also.map((a) => ({ scenario: SCEN[a.sc], title: tr('ic.s.' + a.sc), findings: a.ids })) }
          : {}),
        title: tr('ic.s.' + e.sc),
        host: e.ip,
        role: e.role === 'server' ? 'observed-server' : 'observed-client',
        first_s: S(e.t0),
        last_s: S(e.t1),
        first_utc: utc(e.t0),
        confidence: CONF[e.conf],
        priority: e.high ? 'high' : 'attention',
        steps: e.steps,
        evidence: e.obs.map((o) => ({ finding: o.d, signature: R.D[o.d].sig, step: o.k, group: o.g, first_s: S(o.t) })),
        groups: e.groups.map((g) => ({ kind: g.k, findings: g.ids })),
        links: e.links.map((l) => ({
          from: l.a,
          to: l.b,
          kind: l.k === 'rule' ? 'usual-next-step' : 'temporal-association',
          gap_s: S(l.gap),
        })),
        other_findings_in_the_window: e.rest,
        limitations: e.lim.map((k) => tr('ic.l.' + k)),
        alternatives: e.alt.map((k) => tr('ic.a.' + k)),
        packets: e.refs.map((r) => ({
          finding: r.d,
          file: r.file,
          frame: r.no,
          shows: { fact: 'the-fact', many: 'one-of-many', context: 'context-only' }[r.k],
        })),
        packets_left_out: e.omit,
        requirements: e.story.needs.map((n) => ({
          part: n.k,
          name: tr('is.n.' + n.k),
          essential: !!n.must,
          status: {
            met: 'met',
            missing: 'not-seen',
            partly: 'not-seen-in-part-of-the-traffic',
            unknown: 'cannot-tell',
          }[n.st],
          findings: n.d,
          ...(n.why ? { reasons: n.why.map((w) => ({ code: w[0], text: reason(w) })) } : {}),
        })),
        order: e.story.order.map((k, i) => ({
          from: e.obs[i].d,
          to: e.obs[i + 1].d,
          status: { after: 'proven', during: 'overlap', start: 'not-proven', clock: 'not-proven', files: 'not-proven' }[
            k
          ],
          reason: tr('is.o.' + k),
        })),
        hosts: [
          { address: e.ip, role: 'host-of-the-incident' },
          ...e.story.hosts.map((h) => ({
            address: h.ip,
            ...(h.nm ? { name: h.nm } : {}),
            role: { src: 'sent-the-attack', in: 'contacted-inside', out: 'contacted-outside' }[h.r],
            findings: [...new Set(h.obs.map((i) => e.obs[i].d))],
          })),
        ],
        hosts_left_out: e.story.more,
        check_first: firstOf(R, e).map((f) => ({ finding: f.d, text: f.x })),
        how_to_check_alternatives: e.alt.map((k) => tr('is.c.' + k)),
        ...((v) =>
          v
            ? {
                review: {
                  by: 'person',
                  status: { more: 'needs-evidence', yes: 'confirmed', no: 'dismissed' }[v.st] || 'not-reviewed',
                  note: v.note || '',
                },
              }
            : {})(rev && rev(e)),
      })),
    };
  };
  // the quality of the evidence, in words. A reason is a text or the explanation of a signature of the capture
  const reason = ([k, p]) => {
    if (!k.startsWith('cap-')) return tr(k, p);
    const x = I18N.sig(k);
    return I18N.fmt(x.w || x.t, p);
  };
  const end = (t) => (/[.!?]$/.test(t) ? t : t + '.');
  const points7 = (R) =>
    R.quality.dims.map((d) => ({
      k: d.k,
      s: d.s,
      name: tr('q.k.' + d.k),
      state: tr('q.s.' + d.s),
      say: tr('q.' + d.k + '.' + (d.say || d.s)),
      why: d.why.map((w) => end(reason(w))),
      more: d.more.map((w) => end(reason(w))),
    }));
  const quality = (R, all) => {
    const g = new Map();
    for (const s of R.sigs)
      for (const w of s.part || []) {
        const t = end(reason(w));
        g.set(t, (g.get(t) || []).concat(I18N.sig(s.id).n));
      }
    return (
      `<p class="mut">${esc(tr('q.d'))}</p>` +
      points7(R)
        .map(
          (d) =>
            `<article><h3>${esc(d.name)}: ${esc(d.state)}</h3><p>${esc(d.say)}</p>${d.why.length ? `<ul>${d.why.map((w) => `<li>${esc(w)}</li>`).join('')}</ul>` : ''}${d.more.map((w) => `<p class="mut">${esc(w)}</p>`).join('')}</article>`,
        )
        .join('') +
      (g.size
        ? `<p>${esc(tr('q.sigs', { n: R.sigs.filter((s) => s.part).length }))}</p><ul>${[...g].map(([t, l]) => `<li>${esc(t)} (${l.length}) <span class="mut">${esc(I18N.list(l, all ? 1e4 : 6))}</span></li>`).join('')}</ul>`
        : '')
    );
  };
  const qualityJson = (R) => ({
    schema: R.quality.v,
    points: R.quality.dims.map((d) => ({
      point: d.k,
      state: d.s,
      conclusion: tr('q.' + d.k + '.' + (d.say || d.s)),
      reasons: d.why.map((w) => ({ code: w[0], text: reason(w) })),
      also: d.more.map((w) => ({ code: w[0], text: reason(w) })),
    })),
    signatures_evaluated_in_part: Object.fromEntries(
      R.sigs.filter((s) => s.part).map((s) => [s.id, s.part.map((w) => ({ code: w[0], text: reason(w) }))]),
    ),
  });
  /* why each cause was chosen, as text and as data. A value {d} or {e} is the number of a finding, and becomes its title */
  const HY = {
    supported: 'supported',
    plausible: 'plausible',
    undetermined: 'undetermined',
    contradicted: 'contradicted',
  };
  const titleOf = (R, i) => Engine.txt(R.D[i]).t;
  const say = (R, [k, p]) =>
    tr(k, {
      ...p,
      ...(p && p.d !== undefined ? { x: titleOf(R, p.d) } : {}),
      ...(/^rc\./.test(k) && p && p.t !== undefined ? { t: I18N.ms(p.t) } : {}),
    });
  const causeOf = (R, b) => R.rca.hypotheses.list.find((h) => h.b === b);
  const cause = (R, h) => ({
    state: h.a === null ? '' : tr(h.tie ? 'hy.st.tie' : h.k === 'sequence' ? 'hy.st.seq' : 'hy.st.' + h.st),
    up: h.up.map((v) => say(R, v)),
    dn: h.dn.map((v) => say(R, v)),
    miss: h.miss.map((v) => say(R, v)),
    alt: h.alt.map((a) => ({
      d: a.a,
      t: titleOf(R, a.a),
      out: a.st === 'contradicted',
      why: say(R, a.why),
      tell: a.tell ? tr('hy.tell') + ' ' + say(R, a.tell) : '',
    })),
    more: h.more ? tr('hy.more', { n: h.more }) : '',
  });
  // with a tie, no cause is the likely one
  const linkName = (R, l) => (l.k === 's' ? 'rc.step' : 'rc.fx' + (causeOf(R, l.b).tie ? 1 : l.c));
  // the next capture: where, and the command when there is one. Not repeated when the finding already gives it
  const nextOf = (R, r) => {
    const [k, p] = r.next;
    const port = p.p ? ' and port ' + p.p : '';
    const cmd = Engine.txt(R.D[r.root]).x.some((t) => t.includes('tcpdump'))
      ? ''
      : {
          ...Object.fromEntries(
            ['cn.server', 'cn.rst'].map((k) => [k, p.y && 'tcpdump -ni any -w server.pcap host ' + p.y + port]),
          ),
          'cn.client': p.y && 'tcpdump -ni any -w client.pcap host ' + p.y + port,
          'cn.both': p.x && p.y && 'tcpdump -ni any -w point.pcap host ' + p.x + ' and host ' + p.y,
          'cn.back': 'tcpdump -ni any -w server.pcap',
          'cn.host': 'tcpdump -ni any -w host.pcap',
          'cn.attack': 'tcpdump -ni any -w host.pcap',
        }[k] || '';
    return { text: tr(k, p), cmd };
  };
  const impactOf = (R, t, at) => {
    const r = R.rca.hypotheses.roots.find((r) => r.root === t.root);
    return [
      tr('rc.imp', { c: t.cl, s: t.sv, f: t.f, n: t.n }),
      ...(r.by ? [tr('hy.span', { a: at(r.t0), b: at(r.t1), by: r.by })] : []),
    ].join(' ');
  };
  const causes = (R, at) => {
    const X = R.rca;
    const H = X.hypotheses;
    const li = (k, l) => l.map((t) => `<li>${k ? esc(tr(k)) + ': ' : ''}${esc(end(t))}</li>`).join('');
    const alts = (h, c) =>
      c.alt
        .map(
          (a) =>
            `<li>${esc(tr(a.out ? 'hy.st.contradicted' : h.k === 'sequence' ? 'hy.alts' : 'hy.alt'))}: ${esc(a.t)}. ${esc(end(a.why))}${a.tell ? ' ' + esc(a.tell) : ''}</li>`,
        )
        .join('');
    const none = H.list.filter((h) => h.a === null);
    if (!X.trees.length && !none.length) return '';
    return (
      X.trees
        .map((t) => {
          const n = nextOf(
            R,
            H.roots.find((r) => r.root === t.root),
          );
          return `<article><h3>${esc(titleOf(R, t.root))}</h3><p>${esc(impactOf(R, t, at))}</p>${X.links
            .filter((l) => t.ids.includes(l.a))
            .map((l) => {
              const h = causeOf(R, l.b);
              const c = cause(R, h);
              return `<p><b>${esc(titleOf(R, l.a))} → ${esc(titleOf(R, l.b))}</b> <span class="mut">(${esc(tr(linkName(R, l)))}. ${esc(c.state)})</span></p><ul>${li('hy.up', c.up)}${li('hy.dn', c.dn)}${li('hy.miss', c.miss)}${alts(h, c)}${li('', c.more ? [c.more] : [])}</ul>`;
            })
            .join('')}<p>${esc(tr('cn.t'))}: ${esc(n.text)}${n.cmd ? ` <code>${esc(n.cmd)}</code>` : ''}</p></article>`;
        })
        .join('') +
      (none.length
        ? `<h3>${esc(tr('hy.ruled'))}</h3><ul>${none
            .map((h) =>
              cause(R, h)
                .alt.map((a) => `<li>${esc(titleOf(R, h.b))}: ${esc(a.t)}. ${esc(end(a.why))}</li>`)
                .join(''),
            )
            .join('')}</ul>`
        : '') +
      (X.trees.length
        ? `<p class="mut">${esc(tr(X.links.some((l) => l.k === 's') ? 'rc.noteseq' : 'rc.note'))}</p>`
        : '')
    );
  };
  const causesJson = (R) => {
    const H = R.rca.hypotheses;
    const S = (v) => +v.toFixed(6);
    const W = (l) => l.map((v) => ({ code: v[0], text: say(R, v) }));
    const sig = (i) => R.D[i].sig;
    return {
      schema: H.v,
      compared_pairs: H.pairs,
      ruled_out: H.ruled,
      no_common_cause: R.rca.alone,
      first_causes: H.roots.map((r, i) => {
        const t = R.rca.trees[i];
        const n = nextOf(R, r);
        return {
          finding: r.root,
          signature: sig(r.root),
          clients: t.cl,
          services: t.sv,
          conversations: t.n,
          failed_conversations: t.f,
          first_s: S(r.t0),
          last_s: S(r.t1),
          bytes: r.by,
          capture_next: { code: r.next[0], text: n.text, ...(n.cmd ? { command: n.cmd } : {}) },
        };
      }),
      effects: H.list.map((h) => ({
        finding: h.b,
        signature: sig(h.b),
        cause: h.a,
        ...(h.a === null ? {} : { cause_signature: sig(h.a), kind: h.k, status: HY[h.st] }),
        support: W(h.up),
        counter: W(h.dn),
        missing: W(h.miss),
        alternatives: h.alt.map((a) => ({
          finding: a.a,
          signature: sig(a.a),
          status: HY[a.st],
          why_not_chosen: { code: a.why[0], text: say(R, a.why) },
          ...(a.tell ? { test: { code: a.tell[0], text: say(R, a.tell) } } : {}),
        })),
        alternatives_left_out: h.more,
      })),
    };
  };
  // the findings in the one order of the app, and where to start, as text and as data
  const inOrder = (R) => R.priority.order.map((i) => R.D[i]);
  const startTitle = (R, s) =>
    s.k === 'incident' ? tr('ic.s.' + R.incidents.list[s.i].sc) + ': ' + R.incidents.list[s.i].ip : titleOf(R, s.d);
  const startHere = (R) => {
    const l = R.priority.starts.slice(0, 3).map((s) => startTitle(R, s));
    return l.length ? `<h2>${esc(tr('dv.start'))}</h2><ol>${l.map((t) => `<li>${esc(t)}</li>`).join('')}</ol>` : '';
  };
  // what the capture let the app verify of one machine: the point, how it stands, and what follows from it
  const sight = (h) =>
    h.sight.map(([k, s, w, p]) => ({ k, s, name: tr('si.' + k), state: tr('q.s.' + s), why: tr(w, p) }));
  const seenOf = (h) => [
    h.sight.filter((v) => v[1] === 'supported').length,
    h.sight.filter((v) => v[1] !== 'not_applicable').length,
  ];
  const sightJson = (R, max = 200) => ({
    points: ['both_directions', 'start_of_connections', 'names', 'local_network', 'content', 'time'],
    machines_total: R.hosts.list.length + R.hosts.more,
    machines: R.hosts.list
      .slice(0, max)
      .map((h) => ({
        address: h.ip,
        ...(h.nm ? { name: h.nm } : {}),
        verified: h.sight.map(([, s, w, p]) => ({ state: s, text: tr(w, p) })),
      })),
  });
  // a finding that comes from a tool that the person declared
  const knownJson = (d) =>
    d.known
      ? {
          declared_tool: {
            role: d.known.role,
            name: d.known.name,
            address: d.known.ip,
            explains: d.known.all ? 'all' : 'part',
          },
        }
      : {};
  const startJson = (R) =>
    R.priority.starts
      .slice(0, 3)
      .map((s) => ({
        kind: { incident: 'incident', cause: 'first-cause', case: 'finding' }[s.k],
        title: startTitle(R, s),
        finding: s.d,
        ...(s.k === 'incident' ? { incident: s.i } : {}),
      }));
  // findings of one capture, for the command line
  function capture(R, o) {
    return `<h1>${esc(tr('rp.t', { x: o.name }))}</h1><p class="mut">${esc(tr('x.meta', { n: R.stats.n, c: R.C.length, b: R.stats.bytes, d: R.stats.dur }) + (R.cap.t0 > 1e8 ? tr('x.from', { t: I18N.time(R.cap.t0) }) : '.'))}</p>${R.notes.map((n) => `<p>${esc(tr(n[0], n[1]))}</p>`).join('')}
${startHere(R)}${causes(R, I18N.ms) ? `<h2>${esc(tr('rc.t'))}</h2>${causes(R, I18N.ms)}` : ''}${incidents(R, I18N.ms) ? `<h2>${esc(tr('ic.t'))}</h2>${incidents(R, I18N.ms)}` : ''}<h2>${esc(tr('d.list'))}</h2>${
      inOrder(R)
        .map((d, i) => {
          const x = Engine.txt(d);
          return `<article><h3>${i + 1}. [${esc(tr('sv.' + d.sev))}] ${esc(x.t)}</h3><p>${esc(x.w)}</p><p class="mut">${esc([tr('ty.t') + ': ' + tr('ty.' + Engine.SIG[d.sig].type), tr(d.conf), ...x.up, ...x.dn].join('. '))}</p><p class="mut">${esc(basisText(R, d))}</p><ul>${x.x.map((y) => `<li>${esc(y.replace(/`/g, ''))}</li>`).join('')}</ul><pre>${esc(d.ws)}</pre></article>`;
        })
        .join('') || `<p>${esc(none(R))}</p>`
    }
<h2>${esc(tr('q.t'))}</h2>${quality(R)}
<p class="mut">${esc(o.sign || '')}</p>`;
  }
  const change = (c) =>
    tr(c.k === 'ttl' && !(c.hops > 0) ? 'pt.c.ttl0' : 'pt.c.' + c.k, {
      n: c.hops,
      a: c.a === '' ? (c.from || []).slice(0, 3).join(', ') + ((c.from || []).length > 3 ? '…' : '') : c.a,
      b: c.b,
    });
  // x: result of Engine.points. o: {a, b: names of the captures, ra: analysis of A}
  function points(x, o) {
    const lost = x.ok ? x.ab.lost + x.ba.lost : 0;
    const t = (v) => (v == null ? '–' : I18N.ms(v));
    const top = `<h1>${esc(tr('pt.t'))}</h1>${table([tr('pt.a'), tr('pt.b')], [[esc(o.a), esc(o.b)]])}`;
    if (!x.ok) return top + `<p class="v fail">${esc(tr('pt.no'))}</p>`;
    const dir = (l, d) => [
      l,
      I18N.num(d.n),
      I18N.num(d.lost) + (d.n ? ' (' + pc(d.lost / d.n) + ')' : ''),
      I18N.num(d.odd),
      t(d.p50),
      t(d.p95),
      t(d.max),
    ];
    const bad = x.rows.filter((r) => r.lost[0] + r.lost[1]).slice(0, 200);
    return `${top}<p class="v ${lost ? 'fail' : 'pass'}">${esc(tr(lost ? 'pt.h.loss' : 'pt.h.ok', { n: lost }))}</p><p>${esc([tr('pt.sum', { n: x.convs[0], x: I18N.num(x.nat) }), Math.abs(x.off) < 0.0005 ? tr('pt.clock0') : tr(x.off > 0 ? 'pt.clock' : 'pt.clockn', { t: t(Math.abs(x.off)) }), ...(x.drift ? [tr('pt.drift', { p: I18N.num(Math.abs(x.drift.ppm)), e: I18N.num(x.drift.err), n: I18N.num(x.drift.n), t: t(x.drift.span) })] : []), tr(x.two ? 'pt.half' : 'pt.one'), tr('pt.win', { a: t(x.win[0]), b: t(x.win[1]) })].join(' '))}</p>
${table(
  ['pt.dir', 'pt.pk', 'pt.lost', 'pt.odd', 'pt.p50', 'pt.p95', 'pt.max'].map((k) => tr(k)),
  [dir('A → B', x.ab), dir('B → A', x.ba)],
)}
${x.seg ? `<h2>${esc(tr('pt.seg'))}</h2>${table([tr('pt.near'), tr('pt.mid'), tr('pt.far')], [[t(x.seg.near), t(x.seg.mid), t(x.seg.far)]])}` : ''}
<h2>${esc(tr('pt.ch'))}</h2>${
      x.ch.length
        ? `<ul>${x.ch
            .slice(0, 20)
            .map(
              (c) =>
                `<li>${esc(change(c) + ' ' + (c.fw === undefined ? '' : c.fw ? 'A → B, ' : 'B → A, ') + tr('pt.nconv', { n: c.n }))}</li>`,
            )
            .join('')}</ul>`
        : `<p>${esc(tr('pt.noch'))}</p>`
    }
${
  bad.length
    ? `<h2>${esc(tr('pt.rows'))}</h2>${table(
        [tr('cv.t'), tr('pt.lost'), 'A → B', 'B → A'],
        bad.map((r) => {
          const c = o.ra.C[r.a];
          const d = (z) => (z ? t(z.p50) + ' / ' + t(z.p95) : '–');
          const at = (i, p) => (p && i.includes(':') ? '[' + i + ']' : i) + (p ? ':' + p : '');
          return [
            esc(at(c.a, c.cp) + ' → ' + at(c.b, c.port)),
            I18N.num(r.lost[0] + r.lost[1]) + ' / ' + I18N.num(r.n[0] + r.n[1]),
            d(r.d[0]),
            d(r.d[1]),
          ];
        }),
      )}`
    : ''
}
<p>${esc(tr('pt.onlyA', { n: x.onlyA.length }))}. ${esc(tr('pt.onlyB', { n: x.onlyB.length }))}.</p><p class="mut">${esc(o.sign || '')}</p>`;
  }
  const pointsJson = (x, o) => {
    const d = (y) => ({
      packets: y.n,
      lost: y.lost,
      appeared: y.odd,
      delay_p50_s: y.p50,
      delay_p95_s: y.p95,
      delay_max_s: y.max,
    });
    return (
      JSON.stringify(
        {
          schema: 'packettriage-points/1',
          generated_utc: o.at || '',
          tool: { name: 'PacketTriage', version: o.version || '' },
          a: o.a,
          b: o.b,
          matched: x.ok,
          ...(x.ok
            ? {
                clock_offset_s: x.off,
                both_directions: x.two,
                a_to_b: d(x.ab),
                b_to_a: d(x.ba),
                connect_time_s: x.seg ? { before_a: x.seg.near, between: x.seg.mid, after_b: x.seg.far } : null,
                conversations: { both: x.convs[0], only_a: x.onlyA.length, only_b: x.onlyB.length, translated: x.nat },
                changes: x.ch.map((c) => ({
                  kind: c.k,
                  from: c.a || c.from || '',
                  to: c.b,
                  direction: c.fw === undefined ? undefined : c.fw ? 'a_to_b' : 'b_to_a',
                  conversations: c.n,
                })),
              }
            : {}),
        },
        null,
        2,
      ) + '\n'
    );
  };
  const captureJson = (R, o) =>
    JSON.stringify(
      {
        schema: 'packettriage-analysis/1',
        generated_utc: o.at || '',
        language: I18N.lang,
        tool: {
          name: 'PacketTriage',
          version: o.version || '',
          signatures: Engine.SIGS.length,
          engine_and_rules_sha256: o.engine,
        },
        files: o.files || [],
        packets: R.stats.n,
        packets_in_file: R.cap.no,
        conversations: R.C.length,
        bytes: R.stats.bytes,
        duration_s: +R.stats.dur.toFixed(6),
        first_packet_utc: R.cap.t0 > 1e8 ? I18N.iso(R.cap.t0) : null,
        limits: R.notes.map((n) => tr(n[0], n[1])),
        start_here: startJson(R),
        findings: R.D.map((d, i) => {
          const x = Engine.txt(d);
          return {
            id: i,
            priority: R.priority.rank[i],
            signature: d.sig,
            finding_type: Engine.TYPES[Engine.SIG[d.sig].type],
            severity: SEV[d.sev],
            confidence: CONF[d.conf] || d.conf,
            title: x.t,
            evidence: x.w,
            for: x.up,
            against: x.dn,
            causes: x.c,
            next_steps: x.x,
            occurrences: d.n,
            conversations: d.convs.size,
            ...evidenceJson(R, d),
            wireshark_filter: d.ws,
            mitre_attack: Engine.attack(d.sig).map((t) => t.id),
            ...knownJson(d),
          };
        }),
        root_cause_hypotheses: causesJson(R),
        incidents: incidentsJson(R),
        signatures: Object.fromEntries(
          [
            ['matched', 'hit'],
            ['checked_and_absent', 'clear'],
            ['not_evaluated', 'na'],
          ].map(([k, v]) => [k, R.sigs.filter((s) => s.state === v).map((s) => s.id)]),
        ),
        evidence_quality: qualityJson(R),
        verified_by_machine: sightJson(R),
        ...(o.logs ? { logs: o.logs } : {}),
      },
      null,
      2,
    ) + '\n';
  const SEV = { crit: 'broken', warn: 'attention', info: 'note' };
  const CONF = { c3: 'written in the packets', cv: 'more than one sign agrees', c2: 'fits the packets', c1: 'clue' };
  // Text of a capture inside Markdown: it stays text, and cannot become a link, a picture, a title or a table. With code, what the app wrote between backticks stays a command
  const mdText = (t, code) =>
    String(t)
      .replace(/\s+/g, ' ')
      .trim()
      .split(code ? /(`[^`]+`)/ : /(?!)/)
      .map((x, i) =>
        i % 2 ? x : x.replace(/[\\`*[\]<>~|]/g, '\\$&').replace(/(?<![\p{L}\p{N}])_|_(?![\p{L}\p{N}])/gu, '\\_'),
      )
      .join('')
      .replace(/^([#+=-]|\d+(?=[.)]))/, (m) => (/\d/.test(m) ? m + '\\' : '\\' + m));
  const mdCode = (t) => {
    t = String(t).replace(/\s+/g, ' ');
    const n = Math.max(0, ...(t.match(/`+/g) || []).map((x) => x.length));
    const q = '`'.repeat(n + 1);
    return n ? q + ' ' + t + ' ' + q : q + t + q;
  };
  const md = (html) =>
    Pdf.blocks(html)
      .map((b) => ({ ...b, x: b.t === undefined ? '' : mdText(b.t) }))
      .map((b) =>
        b.k === 'v'
          ? '**' + b.x + '**'
          : b.k === 'h1'
            ? '# ' + b.x
            : b.k === 'h2'
              ? '## ' + b.x
              : b.k === 'h3'
                ? '### ' + b.x
                : b.k === 'li'
                  ? (b.n ? b.n + '. ' : '- ') + b.x
                  : b.k === 'pre'
                    ? mdCode(b.t)
                    : b.k === 'table'
                      ? (() => {
                          const c = (v) => mdText(v);
                          const h = b.head || b.rows[0].map(() => '');
                          return (
                            `| ${h.map(c).join(' | ')} |\n|${h.map(() => '---').join('|')}|\n` +
                            b.rows.map((r) => `| ${r.map(c).join(' | ')} |`).join('\n')
                          );
                        })()
                      : b.x,
      )
      .join('\n\n')
      .replace(/^(- .*)\n\n(?=- )/gm, '$1\n') + '\n';
  return {
    sight,
    seenOf,
    sightJson,
    knownJson,
    inOrder,
    startHere,
    startJson,
    startTitle,
    basis,
    basisText,
    evidenceJson,
    engineSha,
    BASIS,
    limits,
    none,
    big,
    needOf,
    orderOf,
    firstOf,
    linkName,
    cause,
    causeOf,
    causes,
    causesJson,
    nextOf,
    impactOf,
    reason,
    points7,
    quality,
    qualityJson,
    page,
    validation,
    json,
    capture,
    incidents,
    incidentsJson,
    shows,
    packetNo,
    linkOf,
    incHead,
    incAlt,
    incLim,
    captureJson,
    points,
    pointsJson,
    change,
    md,
    mdText,
    mdCode,
    show,
    vary,
    label,
    bad,
  };
})();
