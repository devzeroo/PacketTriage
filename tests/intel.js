// node tests/intel.js  (after python3 tests/plant.py)
// Assets, performance, root cause and threat hunting: what is read from the examples and from lists of indicators.
const fs = require('fs');
const path = require('path');
const { I18N, Hash, Engine, open } = require('./load.js');
let bad = 0;
let n = 0;
const ok = (c, m) => {
  n++;
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const ex = (f) => open(path.join(__dirname, '..', 'examples', f + '.pcap'));
const cap = (f) => open(path.join(__dirname, 'captures', f + '.pcap'));
const near = (a, b, e) => Math.abs(a - b) <= e;
(async () => {
  const o = await ex('office-incident');
  const t = await ex('intrusion-exercise');
  const H = (r, ip) => r.hosts.list.find((h) => h.ip === ip) || { role: [], sv: [] };

  // 1. assets: name, system, role, services
  const w = H(o, '192.168.10.33');
  ok(w.nm === 'ws-33' && w.src === 'dhcp', 'the name comes from DHCP: ' + w.nm);
  ok(w.os && w.os.f === 'win' && w.os.c === 3, 'three signs of Windows agree: ' + JSON.stringify(w.os));
  ok(w.role.includes('client'), 'a workstation is a client: ' + w.role);
  ok(H(o, '10.20.0.10').role.includes('dc'), 'LDAP and Kerberos make a domain controller: ' + H(o, '10.20.0.10').role);
  ok(H(o, '192.168.10.2').role.includes('dns') && H(o, '192.168.10.2').role.includes('dhcp'), 'DNS and DHCP server');
  ok(
    H(o, '10.20.1.40').sv.some((s) => s.port === 80),
    'the service that answered is listed',
  );
  ok(
    !H(o, '10.20.0.10').mac || H(o, '10.20.0.10').via,
    'an address behind the router does not take the router MAC as its own',
  );
  ok(H(t, '192.168.10.57').role[0] === 'scan', 'the compromised host is scanning');
  ok(!H(t, '10.20.0.15').role.includes('scan'), 'its target is not');

  // 2. performance: percentiles in order, and the wait where it was planted
  for (const [m, r] of [
    ['office', o],
    ['intrusion', t],
  ]) {
    for (const k of ['rtt', 'est', 'ttfb', 'dns']) {
      const d = r.perf[k];
      ok(d && d.n > 0 && d.p50 <= d.p95 && d.p95 <= d.p99 && d.p99 <= d.max, `${m} ${k}: ${JSON.stringify(d)}`);
    }
  }
  ok(near(o.perf.ttfb.max, 6.3, 0.1), 'the slow report took 6.3 s: ' + o.perf.ttfb.max);
  ok(o.perf.re > 0 && o.perf.zw > 1, 'data sent again and a full receiver were planted');
  ok(t.perf.re === 0, 'nothing was sent again in the exercise');

  // 3. root cause: from the first step to the last, no loops, and nothing invented on a healthy capture
  const tree = (r) => r.rca.trees.map((x) => r.D[x.root].sig);
  const link = (r, a, b) => r.rca.links.some((l) => r.D[l.a].sig === a && r.D[l.b].sig === b);
  ok(tree(t).join() === 'exe-http', 'the exercise starts at the download: ' + tree(t));
  ok(link(t, 'beacon', 'lateral') && link(t, 'scan-host', 'brute'), 'the steps are linked');
  ok(link(o, 'tls-exp', 'tls-cert'), 'expired certificate explains the refusal');
  for (const r of [o, t]) {
    for (const l of r.rca.links) {
      ok(l.a !== l.b && l.ev.length > 0, 'every link shows why');
      ok(r.D[l.a].on <= r.D[l.b].on + 1, `cause after effect: ${r.D[l.a].sig} > ${r.D[l.b].sig}`);
    }
  }
  for (const r of [o, t]) {
    for (const x of r.rca.trees) {
      const s = new Set();
      const up = new Map(r.rca.links.map((l) => [l.b, l.a]));
      for (let i = x.ids[x.ids.length - 1]; i !== undefined && i !== x.root; i = up.get(i)) {
        ok(!s.has(i), 'loop in the root cause');
        if (s.has(i)) break;
        s.add(i);
      }
    }
  }
  ok(!(await ex('before-change')).rca.trees.length, 'a healthy capture has no root cause');

  // 4. hunting
  ok(
    t.hunt.beacons.length === 1 && t.hunt.beacons[0].b === '203.0.113.99' && near(t.hunt.beacons[0].gap, 20, 0.5),
    'one regular contact, every 20 s: ' + JSON.stringify(t.hunt.beacons[0]),
  );
  ok(!o.hunt.beacons.some((b) => b.out), 'the office has none to the outside');
  ok(t.hunt.names[0].base === 'status-cdn.example' && t.hunt.names[0].why.includes('ent'), 'the tunnel comes first');
  ok(t.hunt.names.filter((x) => x.why.includes('ent')).length > 30, 'made up names are marked');
  ok(!o.hunt.names.some((x) => x.why.includes('ent')), 'names of the office are not');
  ok(
    t.hunt.ext.every((x) => !Engine.isPriv(x.ip) && x.t0 <= x.t1),
    'only outside addresses, first before last',
  );
  for (const s of ['exe-http', 'beacon', 'dns-dga', 'dns-tun', 'scan-host', 'brute', 'lateral', 'smb-admin', 'exfil']) {
    ok(
      Engine.attack(s).length &&
        Engine.attack(s).every((x) => /^T\d{4}(\.\d{3})?$/.test(x.id) && x.name && x.tactics.length),
      s + ' has no technique',
    );
  }

  // 5. indicators: kinds, defanged text, CSV, JSON, STIX, and what a capture cannot show
  for (const [v, k] of [
    ['203.0.113.9', 'ip'],
    ['203[.]0[.]113[.]9', 'ip'],
    ['198.51.100.0/24', 'net'],
    ['2001:db8::1', 'ip'],
    ['2001:db8::/32', 'net'],
    ['evil[.]example', 'dom'],
    ['hxxps://evil[.]example/a', 'url'],
    ['349640b9e304f8ea23a8e0f71dde2248', 'md5'],
    ['t13d1516h2_8daaf6152771_b186095e22b6', 'ja4'],
  ]) {
    ok((Engine.readIoc(v).list[0] || {}).k === k, v + ' should be ' + k + ': ' + JSON.stringify(Engine.readIoc(v)));
  }
  for (const v of ['', 'hello world', '1.2.3', '{"a":', '{}', '[]', '999.1.1.1']) {
    ok(!Engine.readIoc(v).list.length, 'not an indicator: ' + v);
  }
  const F = (x) => Engine.findIoc(t, Engine.readIoc(x).list);
  const V = (x) =>
    F(x)
      .map((h) => h.v)
      .sort()
      .join();
  ok(V('203.0.113.99\n9.9.9.9') === '203.0.113.99', 'address');
  ok(V('203.0.113.96/28') !== '' && V('203.0.113.16/28') === '', 'range');
  ok(
    F('status-cdn.example').length === 1 && V('cdn.example') === '',
    'a domain covers its subdomains, not names that only end alike',
  );
  ok(
    F('hxxp://files.invoice-portal[.]example/2026/invoice-viewer.exe').length === 1 &&
      !F('http://files.invoice-portal.example/other').length,
    'URL',
  );
  ok(F(t.hunt.fp[0].ja4).length === 1 && F(t.hunt.fp[0].ja3)[0].hosts.length > 1, 'TLS fingerprints');
  const stix = {
    type: 'bundle',
    objects: [
      {
        type: 'indicator',
        name: 'C2',
        pattern_type: 'stix',
        pattern: "[ipv4-addr:value = '203.0.113.99' OR domain-name:value = 'upload.status-cdn.example']",
      },
      { type: 'indicator', pattern_type: 'stix', pattern: "[file:hashes.'SHA-256' = 'aa']" },
      {
        type: 'indicator',
        pattern_type: 'stix',
        valid_until: '2020-01-01T00:00:00Z',
        pattern: "[ipv4-addr:value = '203.0.113.50']",
      },
    ],
  };
  const S = Engine.readIoc(JSON.stringify(stix));
  ok(S.list.length === 3 && S.other === 1 && S.old === 1, 'STIX: ' + JSON.stringify(S));
  ok(
    Engine.findIoc(t, S.list).some((h) => h.nm === 'C2' && h.hosts.join() === '192.168.10.57'),
    'STIX match with its name',
  );
  ok(Engine.readIoc('type,value\nip,203.0.113.99\ndomain,status-cdn.example\n').list.length === 2, 'CSV');

  // the example the page opens with: every part has something to show, and nothing bad is said of an address that somebody owns
  {
    const r = await ex('company-incident');
    const txt = (f) => fs.readFileSync(path.join(__dirname, '..', 'examples', f), 'utf8');
    const hit = Engine.findIoc(r, Engine.readIoc(txt('example-indicators.csv')).list);
    const gz = (k) =>
      new Uint8Array(
        require('zlib').gunzipSync(fs.readFileSync(path.join(__dirname, '..', 'vendor', 'dbip-' + k + '.gz'))),
      );
    const geo = Engine.mergeGeo([Engine.unpackGeo(gz('country'))]);
    ok(tree(r).includes('exe-http'), 'the intrusion is told from the download: ' + tree(r));
    ok(hit.length === 6, 'six of the eight indicators are there: ' + hit.map((h) => h.v));
    ok(
      Engine.readLog(txt('example-alerts.json'), 'x').list.filter((e) =>
        r.C.some((c) => c.a === e.src && c.b === e.dst && c.port === e.dp),
      ).length === 6,
      'every alert has its conversation',
    );
    const pub = r.hunt.ext.filter((x) => Engine.scope(x.ip) === 'public').map((x) => x.ip);
    ok(new Set(pub.map((i) => (geo(i) || {}).cc)).size >= 25, '25 countries or more');
    const bad = r.D.filter(
      (d) => Engine.SIG[d.sig].step === 6 || Engine.attack(d.sig).length || d.sev === 'crit',
    ).flatMap((d) =>
      [...d.convs]
        .flatMap((i) => [r.C[i].a, r.C[i].b])
        .filter((i) => pub.includes(i))
        .map((i) => d.sig + ' ' + i),
    );
    ok(!bad.length, 'accused: ' + bad);
    ok(!hit.some((h) => pub.includes(h.v)), 'nor listed as an indicator');
  }

  // 6. everything travels between threads, on every planted capture, and SHA-256 matches a second implementation
  for (const f of fs.readdirSync(path.join(__dirname, 'captures'))) {
    const r = await open(path.join(__dirname, 'captures', f));
    let m = '';
    try {
      structuredClone({ h: r.hosts, p: r.perf, r: r.rca, u: r.hunt });
    } catch (e) {
      m = e.message;
    }
    ok(!m, f + ': ' + m);
    ok(
      r.rca.links.every((l) => r.D[l.a] && r.D[l.b]) && r.hosts.list.every((h) => h.f.every((i) => r.D[i])),
      f + ': points to a finding that does not exist',
    );
  }
  for (const k of [0, 1, 55, 56, 63, 64, 65, 1000, 100003]) {
    const s = 'x'.repeat(k);
    ok(Hash.text(s) === require('crypto').createHash('sha256').update(s).digest('hex'), 'SHA-256 of ' + k + ' bytes');
  }
  // 7. a token is reported by its kind, and its value is nowhere in what the analysis returns
  for (const f of ['clear-token', 'clear-token--api-key', 'clear-token--in-the-address']) {
    const r = await cap(f);
    const seen = new Set();
    const flat = (k, v) => {
      if (v instanceof Map) return [...v];
      if (v instanceof Set) return [...v];
      if (ArrayBuffer.isView(v)) return 0;
      if (v && typeof v === 'object') {
        if (seen.has(v)) return 0;
        seen.add(v);
      }
      return typeof v === 'bigint' ? String(v) : v;
    };
    const d = r.D.find((d) => d.sig === 'clear-token');
    ok(
      d &&
        !JSON.stringify([r, [...r.P].map((p) => [Engine.info(p), p.app]), Engine.txt(d)], flat).includes('Canary7Kq2'),
      f + ': the value of the token leaked',
    );
  }

  // 8. how full the receive window is. The same transfer, with the sender waiting for the window and with a sender that never fills it
  {
    const flow = (perAck, win) => {
      const a = [];
      const T0 = 1.79e9;
      let t = 0;
      const q = [100, 200];
      const put = (w, fl, L = 0) => {
        const S = fl & 2 ? 4 : 0;
        const d = Buffer.alloc(54 + S + L, 1);
        d.writeUInt16BE(0x800, 12);
        d[14] = 0x45;
        d[15] = 0;
        d.writeUInt16BE(40 + S + L, 16);
        d.writeUInt32BE(0, 18);
        d[22] = 64;
        d[23] = 6;
        d.writeUInt16BE(0, 24);
        d.writeUInt32BE(w ? 0x0a140050 : 0xc0a80a15, 26);
        d.writeUInt32BE(w ? 0xc0a80a15 : 0x0a140050, 30);
        d.writeUInt16BE(w ? 9000 : 50000, 34);
        d.writeUInt16BE(w ? 50000 : 9000, 36);
        d.writeUInt32BE(q[w], 38);
        d.writeUInt32BE(fl & 16 ? q[1 - w] : 0, 42);
        d[46] = 0x50 + S * 4;
        d[47] = fl;
        if (S) d.writeUInt32BE(0x020405b4, 54);
        d.writeUInt16BE(win, 48);
        d.writeUInt32BE(0, 50);
        a.push({ t: T0 + t, len: d.length, d });
        q[w] += L + (fl & 2 ? 1 : 0);
      };
      put(0, 2);
      t += 0.02;
      put(1, 18);
      t += 0.0002;
      put(0, 16);
      for (let i = 0; i < 60; i++) {
        for (let k = 0; k < perAck; k++) {
          t += 0.0001;
          put(1, 24, 1000);
        }
        t += 0.05;
        put(0, 16);
      }
      const h = Buffer.alloc(24);
      h.writeUInt32LE(0xa1b2c3d4);
      h.writeUInt16LE(2, 4);
      h.writeUInt16LE(4, 6);
      h.writeUInt32LE(65535, 16);
      h.writeUInt32LE(1, 20);
      return require('./pcap.js').write(h, a);
    };
    const b = async (...x) => Engine.analyze(await Engine.decode(new Uint8Array(flow(...x)))).perf.big[0];
    const full = await b(2, 2000);
    const free = await b(4, 60000);
    const blind = await b(20, 2000);
    ok(full.occ >= 0.5 && full.win === 2000 && full.lim === 'win', 'two packets fill it: ' + full.occ + ' ' + full.lim);
    ok(free.occ === 0 && free.lim === 'app', 'far from full: ' + free.occ + ' ' + free.lim);
    ok(blind.occ === null, 'more than the window accepts: the confirmations are not in the capture');
  }

  // 9. a long queue: the delay grows only while the network is busy
  {
    const run = (busy, think = 0.002) => {
      const a = [];
      const q = new Map();
      const T0 = 1.79e9;
      const put = (t, w, cp, fl, L = 0) => {
        const k = q.get(cp) || q.set(cp, [100, 200]).get(cp);
        const d = Buffer.alloc(54 + L, 1);
        d.writeUInt16BE(0x800, 12);
        d[14] = 0x45;
        d[15] = 0;
        d.writeUInt16BE(40 + L, 16);
        d.writeUInt32BE(0, 18);
        d[22] = 64;
        d[23] = 6;
        d.writeUInt16BE(0, 24);
        d.writeUInt32BE(w ? 0x0a140050 : 0xc0a80a15, 26);
        d.writeUInt32BE(w ? 0xc0a80a15 : 0x0a140050, 30);
        d.writeUInt16BE(w ? 9000 : cp, 34);
        d.writeUInt16BE(w ? cp : 9000, 36);
        d.writeUInt32BE(k[w], 38);
        d.writeUInt32BE(fl & 16 ? k[1 - w] : 0, 42);
        d[46] = 0x50;
        d[47] = fl;
        d.writeUInt16BE(60000, 48);
        d.writeUInt32BE(0, 50);
        a.push({ t: T0 + t, len: d.length, d });
        k[w] += L + (fl & 2 ? 1 : 0);
      };
      for (const cp of [50000, 50001]) {
        put(0, 0, cp, 2);
        put(0.02, 1, cp, 18);
        put(0.021, 0, cp, 16);
      }
      for (let t = 1; t < 60; t += 0.2) {
        const load = t >= 20 && t < 40;
        const r = load ? busy : 0.02;
        put(t, 0, 50000, 24, 100);
        put(t + r, 1, 50000, 16);
        put(t + r + think, 1, 50000, 24, 200);
        put(t + r + think + 0.0005, 0, 50000, 16);
        if (load) for (let k = 0; k < 40; k++) put(t + 0.0011 + k * 0.004, 1, 50001, 24, 1400);
      }
      a.sort((x, y) => x.t - y.t);
      const h = Buffer.alloc(24);
      h.writeUInt32LE(0xa1b2c3d4);
      h.writeUInt16LE(2, 4);
      h.writeUInt16LE(4, 6);
      h.writeUInt32LE(65535, 16);
      h.writeUInt32LE(1, 20);
      return require('./pcap.js').write(h, a);
    };
    const b = async (...x) => Engine.analyze(await Engine.decode(new Uint8Array(run(...x)))).perf.bloat;
    const full = await b(0.12);
    const same = await b(0.02);
    const slow = await b(0.02, 0.1);
    ok(
      full.length === 1 && full[0].b === '10.20.0.80' && near(full[0].q, 0.02, 0.005) && near(full[0].l, 0.12, 0.02),
      '20 ms in the quiet seconds and 120 ms in the busy ones: ' + JSON.stringify(full),
    );
    ok(!same.length, 'busy, with the same delay: ' + JSON.stringify(same));
    ok(!slow.length, 'a slow program is not a queue: ' + JSON.stringify(slow));
  }

  // 10. content of another protocol on a port of one use
  {
    const O = async (f) => (await cap(f)).hunt.odds;
    const { packets, write } = require('./pcap.js');
    const raw = packets(fs.readFileSync(path.join(__dirname, 'captures', 'ssh-odd.pcap')));
    const was = (await cap('ssh-odd')).C[0].port;
    const on = async (port) =>
      Engine.analyze(
        await Engine.decode(
          new Uint8Array(
            write(
              raw.h,
              raw.a.map((p) => {
                const d = Buffer.from(p.d);
                for (const k of [34, 36]) if (d.readUInt16BE(k) === was) d.writeUInt16BE(port, k);
                return { ...p, d };
              }),
            ),
          ),
        ),
      );
    const m = (await on(443)).hunt.odds;
    ok(
      m.length === 1 && m[0].want === 'tls' && m[0].got === 'ssh' && m[0].i > 0,
      'SSH on the port of HTTPS: ' + JSON.stringify(m),
    );
    ok(
      !(await O('ssh-odd')).length && !(await on(22)).hunt.odds.length,
      'SSH on its port, or on a port of its own, is a choice',
    );
    ok(
      !t.hunt.odds.length && !o.hunt.odds.length,
      'the examples speak what is expected: ' + JSON.stringify([...t.hunt.odds, ...o.hunt.odds]),
    );
  }

  console.log(`${n} checks of assets, performance, root cause and hunting: ${bad ? bad + ' failures' : 'all good'}`);
  process.exit(bad ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
