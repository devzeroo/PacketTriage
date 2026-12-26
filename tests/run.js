// node tests/run.js  (after python3 tests/plant.py)
const fs = require('fs');
const path = require('path');
const { I18N, Engine, open } = require('./load.js');
let bad = 0;
const ok = (c, m) => {
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const ids = Engine.SIGS.map((s) => s.id);
const par = (t) => [...new Set([...t.matchAll(/\{(\w+)/g)].map((m) => m[1]))].sort().join();
const BAD = /undefined|NaN|\[object|\{\w+[}:#?]/;
(async () => {
  // 1. the three catalogs describe the same signatures with the same parameters
  for (const l of ['en', 'pt', 'es']) {
    for (const id of ids) {
      const a = I18N.S.en[id];
      const b = I18N.S[l][id];
      ok(a && b, l + ' missing ' + id);
      if (a && b) {
        for (const k of ['t', 'w', 'c', 'x']) {
          ok(
            par([].concat(a[k]).join(' ')) === par([].concat(b[k]).join(' ')),
            `${l} ${id}.${k}: different parameters`,
          );
        }
      }
    }
  }
  for (const [k, v] of Object.entries(I18N.D)) {
    ok(v.length === 3 && v.every((x) => typeof x === 'string'), 'text ' + k + ' needs three languages');
  }
  ok(!I18N.twice.length, 'the same key names two texts: ' + I18N.twice);
  // the type of finding: one of the seven for each signature, with a name and an explanation, and in agreement with the stage
  for (const s of Engine.SIGS) {
    ok(
      Object.hasOwn(Engine.TYPES, s.type) && I18N.D['ty.' + s.type] && I18N.D['ty.' + s.type + '.d'],
      s.id + ': type of finding ' + s.type,
    );
    ok(
      (s.type === 'limit') === (s.step === 7),
      s.id + ': only what judges the capture is a limitation of the evidence',
    );
    ok(s.step !== 6 || !/^(fault|perf)$/.test(s.type), s.id + ': security is not a fault');
    ok(s.step === 6 || !/^(behave|hypo)$/.test(s.type), s.id + ': ' + s.type + ' outside security');
  }
  {
    const w = { when: { field: 'port', value: 80 }, name: 'x' };
    const t = (x) => Engine.readRules(JSON.stringify([{ ...w, ...x }]));
    const r = t({ finding_type: 'security_exposure' });
    ok(t({}).rules[0].type === 'event' && r.rules[0].type === 'expose', 'the type of a rule');
    ok(t({ finding_type: 'other' }).bad[0].err[0] === 'ru.e.type', 'a type that does not exist');
  }
  // 2. every signature fires on its planted capture, and the clean one stays clean
  const dir = path.join(__dirname, 'captures');
  const seen = new Set();
  let n = 0;
  for (const f of fs.readdirSync(dir)) {
    const id = f
      .replace(/\.pcap(ng)?$/, '')
      .replace(/--.*/, '')
      .replace('route-loop2', 'route-loop')
      .replace(/^db-auth-.*/, 'db-auth');
    const r = await open(path.join(dir, f));
    const hit = r.sigs.filter((s) => s.state === 'hit').map((s) => s.id);
    if (id === 'clean') {
      ok(
        hit.every((h) => h === 'cap-snap'),
        'false alarm on the clean capture: ' + hit,
      );
      continue;
    }
    n++;
    seen.add(id);
    ok(hit.includes(id), `${f}: expected ${id}, got ${hit}`);
    for (const l of ['en', 'pt', 'es']) {
      I18N.lang = l;
      for (const d of r.D) {
        const x = Engine.txt(d);
        ok(!BAD.test([x.t, x.w, ...x.c, ...x.x].join(' ')), `${l} ${d.sig}: broken text`);
      }
    }
    I18N.lang = 'en';
  }
  for (const id of ids) ok(seen.has(id), 'no planted capture for ' + id);
  // near misses: almost the fault, and yet healthy. The signature must stay quiet
  const nd = path.join(__dirname, 'near');
  const quiet = new Set();
  let m = 0;
  for (const f of fs.readdirSync(nd)) {
    m++;
    const r = await open(path.join(nd, f));
    for (const id of f.replace(/(--.*)?\.pcap(ng)?$/, '').split('+')) {
      ok(Engine.SIG[id], f + ': unknown signature ' + id);
      quiet.add(id);
      ok(!r.sigs.find((s) => s.id === id && s.state === 'hit'), `${f}: false alarm of ${id}`);
    }
  }
  // weak signs: in a working day full of innocent oddities nobody stands out, and with an intruder only that host does
  {
    const q = await open(path.join(nd, 'far-calls+acct-odd+admin-new+host-risk--working-day.pcap'));
    const x = await open(path.join(dir, 'host-risk.pcap'));
    ok(
      q.risk.length >= 4 && q.risk.every((h) => h.lv === 1),
      'the working day accuses somebody: ' + q.risk.map((h) => h.ip + ' ' + h.lv),
    );
    ok(
      x.risk[0].ip === '192.168.20.37' && x.risk[0].lv === 3 && x.risk.slice(1).every((h) => h.lv === 1),
      'the intruder is not the only one on top: ' + x.risk.map((h) => h.ip + ' ' + h.lv),
    );
    ok(x.risk[0].steps.join() === 'c2,cred,move,got,out', 'steps changed: ' + x.risk[0].steps);
    ok(
      x.risk[0].s.every((s) => x.D[s.d]),
      'a sign without its finding',
    );
    const e = x.D.find((d) => d.sig === 'exfil' && d.p.cl0 === '192.168.20.37');
    ok(
      e && new Set([...e.convs].map((i) => x.C[i].b)).size === 3,
      'an upload to three addresses of one name is one finding',
    );
  }
  // 3. the examples keep telling the same story
  const E = (f) => open(path.join(__dirname, '..', 'examples', f + '.pcap'));
  const has = (r, a) =>
    a.split(' ').forEach((s) =>
      ok(
        r.D.some((d) => d.sig === s),
        'example lost ' + s,
      ),
    );
  has(
    await E('office-incident'),
    'arp-dup dns-none tcp-loss tcp-timeout mtu-icmp tcp-refused db-full tls-exp krb-skew http-gw voip-loss rtt-high tcp-zero app-slow smtp-rej',
  );
  has(
    await E('company-incident'),
    'arp-dup dns-none tcp-loss tcp-timeout mtu-icmp tcp-refused tls-exp krb-skew http-gw voip-loss smtp-rej web-attack exe-http beacon dns-dga scan-host brute lateral smb-admin dns-tun exfil',
  );
  const it = await E('intrusion-exercise');
  has(it, 'exe-http beacon dns-dga scan-host brute lateral smb-admin dns-tun exfil');
  ok(Engine.graphPath(it, Engine.graphMore(Engine.graph(it), it, [])).units.size > 3, 'the path is empty');
  const a = await E('before-change');
  const c = Engine.compare(a, await E('after-change'));
  ok(!a.D.length, 'the "before" example should be healthy');
  ok(
    c.n.broke === 3 && c.n.worse === 2 && c.n.gone === 1 && c.n.new === 1,
    'comparison changed: ' + JSON.stringify(c.n),
  );
  console.log(
    `${ids.length} signatures, ${n} planted captures, ${m} near misses for ${quiet.size} signatures, 3 languages: ${bad ? bad + ' failures' : 'all good'}`,
  );
  process.exit(bad ? 1 : 0);
})();
