// node tests/incidents.js  (after python3 tests/plant.py)
// The correlated incidents: which signs make a story, which do not, and that they change nothing else.
// The captures are the planted ones, joined and moved in time.
const fs = require('fs');
const path = require('path');
const { I18N, Engine, Job, Hash, open, part } = require('./load.js');
const { packets, write } = require('./pcap.js');
let bad = 0;
let n = 0;
const ok = (c, m) => {
  n++;
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const S = path.join(__dirname, '..', 'src');
const Report = part('report.js', 'Report', { I18N, Engine, Pdf: { blocks: () => [] } });
const T0 = 1.79e9;
const cap = (f) => packets(fs.readFileSync(path.join(__dirname, 'captures', f + '.pcap')));
const ip = (s) => Buffer.from(s.split('.').map(Number));
// the same packets from another address, with the checksum of the header made again
const as = (l, from, to) =>
  l.map((p) => {
    const d = Buffer.from(p.d);
    for (let o = 0; (o = d.indexOf(ip(from), o)) >= 0; o += 4) ip(to).copy(d, o);
    if (d.readUInt16BE(12) === 0x800) {
      d.writeUInt16BE(0, 24);
      let c = 0;
      for (let i = 14; i < 34; i += 2) c += d.readUInt16BE(i);
      while (c > 65535) c = (c & 65535) + (c >>> 16);
      d.writeUInt16BE(~c & 65535, 24);
    }
    return { ...p, d };
  });
// [capture, second in which it starts, [address, another address]]
const port = (p) => {
  const d = Buffer.from(p.d);
  const o = d.readUInt16BE(34) > 40000 ? 34 : 36;
  d.writeUInt16BE(d.readUInt16BE(o) ^ 1, o);
  return { ...p, d };
};
const join = (...L) => {
  let h;
  const a = L.flatMap(([f, t, sw]) => {
    const x = cap(f);
    h = x.h;
    const l = x.a.map((p) => ({ ...p, t: p.t - x.a[0].t + t + T0 })).map(t > 3 * 3600 ? port : (p) => p); // later in the day, other connections
    return sw ? as(l, ...sw) : l;
  }).sort((p, q) => p.t - q.t);
  return write(h, a);
};
const run = async (b) =>
  Engine.analyze(
    await Engine.decode(
      Array.isArray(b) ? b.map((x, i) => ({ name: 'part' + i, src: new Uint8Array(x) })) : new Uint8Array(b),
      null,
      true,
    ),
  );
const of = (r) => r.incidents.list;
const say = (r) =>
  of(r)
    .map((e) => e.sc + ' ' + e.ip + ' ' + e.obs.map((o) => r.D[o.d].sig))
    .join('; ');
const C = '192.168.10.21';
const W = '10.20.0.80';

(async () => {
  // 1. the stories, and what each one needs
  const wipe = await run(join(['smb-admin', 0], ['smb-ransom', 100]));
  ok(
    of(wipe).length === 1 && of(wipe)[0].sc === 'wipe' && of(wipe)[0].ip === C,
    'administrator access and then the files: ' + say(wipe),
  );
  ok(
    !of(await open(path.join(__dirname, 'captures', 'smb-ransom.pcap'))).length,
    'many files renamed, and nothing before it, is only a finding',
  );
  const late = await run(join(['smb-ransom', 0], ['smb-admin', 100]));
  ok(!of(late).some((e) => e.sc === 'wipe'), 'the access after the files explains nothing: ' + say(late));
  const web = await run(join(['web-hit', 0], ['rev-shell', 60]));
  ok(
    of(web).length === 1 && of(web)[0].sc === 'web' && of(web)[0].ip === W && of(web)[0].role === 'server',
    'the server that was attacked calls outside, and it is the server that is named: ' + say(web),
  );
  const back = await run(join(['rev-shell', 0], ['web-hit', 600]));
  ok(!of(back).some((e) => e.sc === 'web'), 'a call before the attack is not a consequence of it: ' + say(back));
  ok(!of(await run(join(['web-attack', 0], ['web-scan', 60]))).length, 'an attack with no effect on the server');
  const log = await run(join(['login-won--smb', 0], ['smb-admin', 120]));
  ok(
    of(log).some((e) => e.sc === 'login' && e.ip === C),
    'the password that worked, and then the administrator share: ' + say(log),
  );
  const ssh = await run(join(['login-won', 0], ['smb-admin', 120]));
  const e1 = of(ssh).find((e) => e.sc === 'login');
  ok(
    e1 && e1.conf === 'c1' && e1.lim.includes('login'),
    'in SSH the login that worked is a deduction, and the incident says so: ' + say(ssh),
  );
  const other = await run(join(['login-won--smb', 0], ['smb-admin', 120, [W, '10.20.0.99']]));
  ok(!of(other).some((e) => e.sc === 'login'), 'the share of another server says nothing of this login: ' + say(other));

  // 2. never more than one host, nor signs far apart, nor the same event counted twice
  const two = await run(join(['smb-admin', 0, [C, '192.168.10.77']], ['smb-ransom', 100]));
  ok(!of(two).length, 'two hosts are not one story: ' + say(two));
  const far = await run(join(['smb-admin', 0], ['smb-ransom', 3 * 3600]));
  ok(!of(far).length, 'three hours of silence between the two: ' + say(far));
  const twice = await run(
    join(['smb-admin', 0], ['smb-ransom', 100], ['smb-admin', 6 * 3600], ['smb-ransom', 6 * 3600 + 100]),
  );
  ok(
    of(twice).length === 2 && of(twice).every((e) => e.sc === 'wipe' && e.t1 - e.t0 < 200),
    'the same story twice in a day is told twice: ' + JSON.stringify(of(twice).map((e) => [e.t0, e.t1])),
  );
  const hr = await open(path.join(__dirname, 'captures', 'host-risk.pcap'));
  const h = of(hr).find((e) => e.ip === '192.168.20.37');
  ok(h && h.sc === 'take', 'the intruder of the working day: ' + say(hr));
  ok(
    h &&
      h.groups.some(
        (g) =>
          g.ids.length === 2 &&
          g.ids
            .map((i) => hr.D[i].sig)
            .sort()
            .join() === 'exfil,stage-out',
      ),
    'reading and sending the same files is one piece of evidence',
  );
  ok(of(hr).length === 1 && h.lim.includes('on'), 'a story longer than four hours is told once: ' + say(hr));
  for (const f of ['host-risk', 'peer-odd']) {
    const r = await open(path.join(__dirname, 'captures', f + '.pcap'));
    ok(
      !of(r).some((e) => e.obs.some((o) => /^(host-risk|peer-odd)$/.test(r.D[o.d].sig))),
      f + ': a sum of signs is not one more sign',
    );
  }

  // 3. healthy captures have none
  const nd = path.join(__dirname, 'near');
  for (const f of fs.readdirSync(nd)) {
    const r = await open(path.join(nd, f));
    ok(!of(r).length, 'incident in a healthy capture, ' + f + ': ' + say(r));
  }
  for (const f of ['before-change', 'office-incident']) {
    const r = await open(path.join(__dirname, '..', 'examples', f + '.pcap'));
    ok(!of(r).length, f + ' has network faults, and no incident: ' + say(r));
  }

  // 4. every reference leads somewhere, nothing is said to be certain, and the text holds in three languages
  const all = [wipe, web, log, ssh, hr, await open(path.join(__dirname, '..', 'examples', 'intrusion-exercise.pcap'))];
  ok(of(all[5])[0] && of(all[5])[0].sc === 'steps' && of(all[5])[0].ip === '192.168.10.57', 'the exercise');
  for (const r of all) {
    for (const e of of(r)) {
      const ids = e.obs.map((o) => o.d);
      ok(
        ids.every((i) => r.D[i]) &&
          e.links.every((l) => ids.includes(l.a) && ids.includes(l.b) && l.a !== l.b) &&
          e.links.length === ids.length - 1,
        'findings and links',
      );
      ok(e.conf === 'c1' || e.conf === 'c2', 'never certain');
      ok(e.lim[0] === 'intent' && e.alt.length > 1, 'what weakens it, and what else it can be');
      ok(
        e.groups
          .flatMap((g) => g.ids)
          .sort()
          .join() === [...ids].sort().join() && e.groups.length > 1,
        'each sign in one group',
      );
      ok(
        e.obs.every((o, i) => !i || o.t >= e.obs[i - 1].t),
        'in order of time',
      );
      const at = new Map([...r.P].map((p) => [p.i, p.c]));
      ok(e.refs.length && e.refs.every((x) => r.D[x.d].convs.has(at.get(x.no))), 'the packets belong to the finding');
      for (const l of ['en', 'pt', 'es']) {
        I18N.lang = l;
        const t = Report.incidents(r, I18N.ms);
        ok(t && !/undefined|NaN|\[object|\bic\.|\bph\.|\bis\.[a-z]\.|\bqe\./.test(t), l + ': broken text');
      }
      I18N.lang = 'en';
    }
  }
  {
    const j = Report.incidentsJson(wipe);
    ok(
      j.list[0].evidence.every((x) => wipe.D[x.finding].sig === x.signature) &&
        j.list[0].priority &&
        !/undefined|NaN/.test(JSON.stringify(j)),
      'JSON',
    );
    ok(
      Report.incidentsJson(back) === undefined || of(back).length,
      'a capture without incidents keeps the JSON as it was',
    );
    const full = JSON.parse(Report.captureJson(wipe, { at: '', version: 'x' }));
    ok(
      full.schema === 'packettriage-analysis/1' &&
        full.incidents.list.length === 1 &&
        full.findings.length === wipe.D.length,
      'the report of the command line',
    );
  }

  // 5. what is not reliable lowers the confidence
  const ex = packets(fs.readFileSync(path.join(__dirname, '..', 'examples', 'intrusion-exercise.pcap')));
  const half = ex.a.length >> 1;
  const turned = await run(
    write(
      ex.h,
      ex.a.map((p, i) => (i >= half ? { ...p, t: p.t - 5 } : p)),
    ),
  );
  ok(
    of(turned).length && of(turned).every((e) => e.conf === 'c1' && e.lim.includes('time')),
    'a clock that went back: ' + JSON.stringify(of(turned).map((e) => [e.conf, e.lim])),
  );
  const cut = await Engine.analyze(
    await Engine.decode(new Uint8Array(write(ex.h, ex.a)), null, true, { max: Math.round(ex.a.length * 0.8) }),
  );
  ok(of(cut).length && of(cut).every((e) => e.conf === 'c1' && e.lim.includes('cut')), 'a capture read in part');
  const parts = await run([write(ex.h, ex.a.slice(0, half)), write(ex.h, ex.a.slice(half))]);
  const pe = of(parts)[0];
  ok(
    pe &&
      pe.lim.includes('files') &&
      pe.refs.some((x) => x.file === 1) &&
      pe.refs.every((x) => x.no >= 1 && x.no <= half + 1),
    'two files: each packet by its file and its number in it',
  );

  const damaged = Buffer.from(write(ex.h, ex.a));
  {
    let o = 24;
    for (let k = 0; k < half; k++) o += 16 + damaged.readUInt32LE(o + 8);
    damaged.writeUInt32LE(0xfffffff0, o + 8);
  }
  const dm = await run(damaged);
  ok(dm.cap.dmg && of(dm).length && of(dm).every((e) => e.conf === 'c1' && e.lim.includes('cut')), 'a damaged file');
  // another capture, whose clock jumps one minute, inside the exercise and before it
  const jp = cap('cap-clock-jump').a;
  const put = (at) =>
    write(
      ex.h,
      [...ex.a, ...jp.map((p) => ({ ...p, t: p.t - jp[0].t + ex.a[0].t + at }))].sort((p, q) => p.t - q.t),
    );
  const inside = await run(put(60));
  const before = await run(put(-300));
  ok(
    inside.caps.some((c) => c.sig === 'cap-clock-jump') &&
      of(inside).length &&
      of(inside).every((e) => e.conf === 'c1' && e.lim.includes('jump')),
    'a jump of the clock between the steps: ' + say(inside),
  );
  ok(
    before.caps.some((c) => c.sig === 'cap-clock-jump') &&
      of(before).length &&
      of(before).every((e) => e.conf === 'c2' && !e.lim.includes('jump')),
    'a jump before the first step changes nothing: ' + say(before),
  );

  // 5b. the packets that are shown are the ones that hold the fact, and the start of a conversation is never given as proof
  const saw = (r, sig) =>
    of(r).flatMap((e) => e.refs.filter((x) => r.D[x.d].sig === sig).map((x) => ({ k: x.k, p: r.P.at(x.i), x })));
  const exr = all[5];
  for (const [r, sig, f] of [
    [wipe, 'smb-admin', (p) => p.app && p.app.adm],
    [wipe, 'smb-ransom', (p) => p.app && p.app.ren],
    [web, 'web-hit', (p) => (p.app && p.app.atk) || p.fl === 2],
    [web, 'rev-shell', (p) => p.pl > 0],
    [log, 'login-won', (p) => p.app && p.app.k === 'smb'],
    [exr, 'exe-http', (p) => p.app && p.app.k === 'http'],
    [exr, 'dns-dga', (p) => p.app && p.app.k === 'dns'],
    [hr, 'acct-odd', (p) => (p.app && p.app.k === 'smb') || (p.app && p.app.k === 'krb')],
  ]) {
    const l = saw(r, sig);
    ok(
      l.length && l.every((y) => y.k === 'fact' && f(y.p)),
      sig + ': the packet that shows it: ' + JSON.stringify(l.map((y) => [y.k, y.p.fl, y.p.app])),
    );
  }
  for (const [r, sig] of [
    [exr, 'beacon'],
    [exr, 'lateral'],
    [exr, 'exfil'],
    [hr, 'stage-out'],
    [hr, 'far-calls'],
  ]) {
    const l = saw(r, sig);
    ok(l.length && l.every((y) => y.k === 'many'), sig + ' is in the whole, not in one packet');
  }
  ok(
    saw(exr, 'exfil').every((y) => y.p.pl > 1000),
    'an upload is shown by its data',
  );
  {
    const l = saw(ssh, 'login-won');
    ok(
      l.length && l.every((y) => y.k === 'context'),
      'what was deduced from the duration has no packet that proves it',
    );
  }
  for (const r of all) {
    for (const e of of(r)) {
      for (const x of e.refs) {
        const p = r.P.at(x.i);
        ok(
          p.i === x.no && (x.k !== 'fact' || !(p.fl === 2) || r.D[x.d].sig === 'web-hit'),
          'an opening is no proof: ' + r.D[x.d].sig,
        );
        ok(
          e.obs.some((o) => o.d === x.d && (x.k === 'context' || p.t >= o.t - 1e-6)),
          'nothing before the start of the sign: ' + r.D[x.d].sig,
        );
      }
    }
  }
  {
    const j = Report.incidentsJson(ssh).list[0].packets;
    ok(
      j.length &&
        j.every((x) => ['the-fact', 'one-of-many', 'context-only'].includes(x.shows)) &&
        j.some((x) => x.shows === 'context-only'),
      'JSON says what each packet shows',
    );
  }

  // 5c. the order is that of the facts, not that of the connections
  {
    const a = cap('smb-admin');
    const r0 = await run(write(a.h, a.a));
    const d = r0.D.find((d) => d.sig === 'smb-admin');
    const c = r0.C[[...d.convs][0]];
    const end = c.pk[c.pk.length - 1];
    const L = cap('login-won--smb').a;
    const open1 = (stay, again) =>
      write(
        a.h,
        [
          ...a.a.map((p, i) => port({ ...p, t: p.t - a.a[0].t + T0 + (stay && i === end ? 200 : 0) })),
          ...(again ? a.a.map((p) => ({ ...p, t: p.t - a.a[0].t + T0 + 120 })) : []),
          ...L.map((p) => ({ ...p, t: p.t - L[0].t + T0 + 50 })),
        ].sort((p, q) => p.t - q.t),
      );
    const early = await run(open1(true, false));
    ok(
      early.D.some((d) => d.sig === 'login-won') &&
        early.D.some((d) => d.sig === 'smb-admin') &&
        !of(early).some((e) => e.sc === 'login'),
      'the share was open before the password was found: ' + say(early),
    );
    const both = await run(open1(true, true));
    ok(
      of(both).some((e) => e.sc === 'login'),
      'open before, and used again after: ' + say(both),
    );
  }
  const made = (l, x = {}) => {
    const D = [];
    const C = [];
    l.forEach(([sig, k, t0, t1, conf = 'c2', p = {}], i) => {
      C.push({ id: i, a: '10.0.0.9', b: '203.0.113.' + i, t0, t1, pk: [i] });
      D.push({ id: i, sig, t: t0, on: t0, convs: new Set([i]), p, conf, ...x[sig] });
    });
    return Engine.episodesOf({
      P: { at: (i) => ({ i: i + 1 }) },
      C,
      D,
      cap: { files: [] },
      stats: {},
      risk: [
        { ip: '10.0.0.9', s: D.map((d) => ({ d: d.id, k: l[d.id][1], w: 2, t: d.on })).sort((p, q) => p.t - q.t) },
      ],
      rca: { links: [] },
      hosts: { list: [] },
      sigs: x.sigs || [],
    }).list;
  };
  ok(
    !made([
      ['exfil', 'out', 0, 900],
      ['brute', 'cred', 10, 20],
      ['stage-out', 'got', 800, 1200],
    ]).some((e) => e.sc === 'take'),
    'an upload that began before the files were read is not their exit',
  );
  ok(
    made([
      ['brute', 'cred', 10, 20],
      ['stage-out', 'got', 800, 1200],
      ['exfil', 'out', 900, 1200],
    ]).some((e) => e.sc === 'take'),
    'and one that began after is',
  );

  // 5e. the story explained: what it asks for, how sure the order is, the machines, and what the person decided
  {
    const N = (e) => Object.fromEntries(e.story.needs.map((n) => [n.k, n.st]));
    const w = of(wipe)[0];
    const g = of(log).find((e) => e.sc === 'login');
    const b = of(web)[0];
    const x = of(exr)[0];
    for (const r of all) {
      for (const e of of(r)) {
        const s = e.story;
        const ids = new Set([...e.obs.map((o) => o.d), ...e.rest]);
        ok(
          s.needs.filter((n) => n.must).length &&
            s.needs.filter((n) => n.must).every((n) => n.st === 'met' && n.d.length),
          'what the story cannot do without is there: ' + e.sc,
        );
        ok(
          s.needs.every((n) => (n.st === 'met') === n.d.length > 0 && n.d.every((i) => ids.has(i))),
          'and points to signs of this host',
        );
        ok(
          s.order.length === e.obs.length - 1 &&
            s.hosts.length <= 12 &&
            !s.hosts.some((h) => h.ip === e.ip) &&
            s.first.length > 1 &&
            s.first.every((i) => ids.has(i)),
          'order, machines and checks',
        );
        ok(
          s.order.every((k, i) => k !== 'after' || e.obs[i + 1].t > e.obs[i].last),
          'proven only when one ended before the other began',
        );
      }
    }
    ok(
      N(w).access === 'met' && N(w).bulk === 'met' && N(w).sent !== 'met',
      'access and files, nothing sent: ' + JSON.stringify(N(w)),
    );
    ok(
      b.story.hosts[0].r === 'src' && b.story.hosts.some((h) => h.r !== 'src'),
      'who attacked the server comes first, and then whom it called: ' + JSON.stringify(b.story.hosts),
    );
    ok(b.story.few === 1 && !x.story.few, 'two pieces of evidence are few');
    ok(N(g).won === 'met' && N(g).use === 'met', 'the login and its use');
    ok(
      x.story.needs.find((n) => n.k === 'run').st === 'partly' &&
        x.story.needs.find((n) => n.k === 'run').why[0][0] === 'qe.veil',
      'not seen is not the same as absent when the traffic is encrypted',
    );
    ok(
      x.story.more > 40 &&
        x.story.hosts.some((h) => h.ip === '203.0.113.120' && h.r === 'out') &&
        x.story.hosts.some((h) => h.r === 'in'),
      'the scanned machines are counted, not listed',
    );
    ok(
      of(turned).every((e) => e.story.order.every((k) => k === 'clock')),
      'a clock that went back proves no order',
    );
    ok(
      of(ssh)
        .find((e) => e.sc === 'login')
        .story.order.includes('start'),
      'the start of a conversation is not the time of the fact',
    );
    ok(pe.story.order.includes('files'), 'nor do two files share a clock: ' + pe.story.order);
    const S = (state, part) => ['exfil', 'odd-up'].map((id) => ({ id, state, ...(part ? { part } : {}) }));
    const W = [
      ['smb-admin', 'move', 0, 1],
      ['smb-ransom', 'impact', 60, 61],
    ];
    const sent = (x) => made(W, x)[0].story.needs.find((n) => n.k === 'sent');
    ok(
      sent({}).st === 'unknown' && sent({ sigs: S('na') }).st === 'unknown',
      'a capture without that traffic cannot answer',
    );
    ok(
      sent({ sigs: S('clear') }).st === 'missing' &&
        sent({ sigs: S('clear', [['qe.veil', { n: 2 }]]) }).st === 'partly',
      'looked for and not seen, in whole or in part',
    );
    ok(
      made([
        ['smb-admin', 'move', 0, 100],
        ['smb-ransom', 'impact', 60, 61],
      ])[0].story.order[0] !== 'clock',
      'times of a good clock',
    );
    const rev = () => ({ st: 'no', note: 'ticket 42' });
    const j = Report.incidentsJson(wipe, rev).list[0];
    const h = Report.incidents(wipe, I18N.ms, rev);
    ok(
      j.review.status === 'dismissed' &&
        j.review.by === 'person' &&
        j.confidence === Report.incidentsJson(wipe).list[0].confidence &&
        !Report.incidentsJson(wipe).list[0].review,
      'the decision of a person stands apart',
    );
    ok(
      /Review by a person: Dismissed/.test(h) &&
        /ticket 42/.test(h) &&
        /What this story asks for/.test(h) &&
        /Machines involved/.test(h) &&
        /How to check:/.test(h),
      'and the report has it all',
    );
    ok(
      j.requirements.filter((r) => r.essential).every((r) => r.status === 'met') &&
        j.order.length === j.evidence.length - 1 &&
        j.hosts[0].role === 'host-of-the-incident' &&
        j.check_first.length,
      'and the data',
    );
  }

  // 5d. many weak signs do not add up to a strong one
  {
    const three = (c) =>
      made([
        ['raw-ip', 'entry', 0, 1, c],
        ['arp-scan', 'recon', 60, 61, c],
        ['odd-up', 'out', 120, 121, c],
      ]);
    const w = three('c1')[0];
    const f = three('c2')[0];
    ok(w && w.conf === 'c1' && w.lim.includes('faint'), 'three clues are still clues');
    ok(f && f.conf === 'c2' && !f.lim.includes('faint'), 'three signs that fit are more');
    const v = made(
      [
        ['raw-ip', 'entry', 0, 1],
        ['arp-scan', 'recon', 60, 61],
        ['odd-up', 'out', 120, 121],
      ],
      { 'raw-ip': { dn: [['k.clash']] } },
    )[0];
    ok(v && v.conf === 'c1' && v.lim.includes('clash'), 'a conversation with two versions');
  }

  // 5e. the manifest tells an edit from a copy
  {
    const m = {
      schema: 'packettriage-manifest/1',
      case: { notes: 'ação "x"\n' },
      findings: [{ first_s: 0.000001, first_utc: undefined }],
      marks: [],
    };
    const body = JSON.stringify(m, null, 2);
    const t = body.slice(0, -2) + ',\n  "manifest_sha256": "' + Hash.text(body) + '"\n}\n';
    const st = (x) => Hash.sealed(JSON.parse(x));
    ok(st(t) === 'ok' && st(JSON.stringify(JSON.parse(t))) === 'ok', 'as exported, or only laid out in another way');
    ok(
      st(t.replace('ação', 'acao')) === 'edited' &&
        st(t.replace('"marks": []', '"marks": [{"key":"x"}]')) === 'edited' &&
        st(t.replace('"marks": []', '"marks": [],"marks": [1]')) === 'edited',
      'edited',
    );
    ok(st(body) === 'none', 'without a hash');
  }

  // 6. the same input gives the same answer, in any language, and it survives the trip between threads
  {
    const b = join(['web-hit', 0], ['rev-shell', 60]);
    const x = JSON.stringify((await run(b)).incidents);
    I18N.lang = 'es';
    const y = JSON.stringify((await run(b)).incidents);
    I18N.lang = 'en';
    ok(x === y, 'the language changes nothing');
    const r = await run(b);
    const take = Job.unpacker();
    let z = null;
    for (const m of Job.pack(r)) z = take(structuredClone(m));
    ok(JSON.stringify(z.incidents) === x, 'the trip between threads');
  }

  // 7. a crowd: the list has a limit, says how many were left out, and takes little time
  {
    const N = 3000;
    const D = [];
    const C = [];
    const sig = ['brute', 'smb-admin', 'exfil', 'beacon'];
    const risk = [];
    const P = { at: (i) => ({ i: i + 1 }) };
    for (let h = 0; h < N; h++) {
      const ip = '10.' + (h >> 8) + '.' + (h & 255) + '.9';
      const s = sig.map((g, k) => {
        const id = D.length;
        C.push({ id, a: ip, b: '203.0.113.' + k, t0: k * 60, t1: k * 60 + 5, pk: [id] });
        D.push({ id, sig: g, t: k * 60, on: k * 60, convs: new Set([id]), p: {}, conf: 'c2' });
        return { d: id, k: ['cred', 'move', 'out', 'c2'][k], w: 2, t: k * 60 };
      });
      risk.push({ ip, s });
    }
    const t = process.cpuUsage(); // the time of the processor, so that a busy machine does not fail the test
    const r = Engine.episodesOf({
      P,
      C,
      D,
      cap: { files: [] },
      stats: {},
      risk,
      rca: { links: [] },
      hosts: { list: [] },
    });
    const ms = process.cpuUsage(t).user / 1000;
    ok(
      r.list.length === 100 && r.more === N - 100,
      'one hundred, and the others counted: ' + r.list.length + ' ' + r.more,
    );
    ok(ms < 2000, 'time: ' + ms);
  }
  console.log(`${n} checks of correlated incidents: ${bad ? bad + ' failures' : 'all good'}`);
  process.exit(bad ? 1 : 0);
})();
