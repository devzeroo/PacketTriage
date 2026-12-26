// node tests/detections.js  (after python3 tests/plant.py)
// What the planted captures cannot say with yes or no: which connections belong to a scan, how long a packet took between two points when many look the same,
// how many packets the capture lost, how much of a reply arrived, and which other story the signs of an incident also fit.
const fs = require('fs');
const path = require('path');
const { I18N, Engine, open, part } = require('./load.js');
const { packets, write } = require('./pcap.js');
const { cap, line } = require('./content-case.js');
let bad = 0;
let n = 0;
const ok = (c, m) => {
  n++;
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const eq = (a, b, m) =>
  ok(JSON.stringify(a) === JSON.stringify(b), m + ': ' + JSON.stringify(a) + ', expected ' + JSON.stringify(b));
const Report = part('report.js', 'Report', { I18N, Engine, Pdf: { blocks: () => [] } });
const file = (d, f) => path.join(__dirname, d, f + '.pcap');
const all = (...L) => cap(L.flat().sort((p, q) => p.t - q.t));
const run = async (b) => Engine.analyze(await Engine.decode(b));
const has = (r, s) => r.D.find((d) => d.sig === s);
const un = async (b) => new Uint8Array(await b.arrayBuffer());

(async () => {
  // 1. a scan is what was tried in it: not what the same machine did before, after, or to another port meanwhile
  {
    const L = [];
    const X = '10.0.1.9';
    const syn = (ip, port, t) => {
      const c = line(X, ip, port, t, { to: L });
      for (const d of [0, 1, 3]) {
        c.t = t + d;
        c.put(0, 2, '', 5);
      }
    };
    const use = (ip, port, t) => {
      const c = line(X, ip, port, t, { to: L }).open();
      c.put(0, 24, 'hello');
      c.t += 0.01;
      c.put(1, 24, 'hello');
      c.close();
    };
    for (let i = 0; i < 20; i++) syn('10.0.5.' + (10 + i), 445, i * 0.1);
    use('10.0.5.40', 445, 1);
    use('93.184.216.34', 443, 1.2);
    use('93.184.216.35', 443, 600);
    syn('10.0.7.7', 8443, 7200);
    use('10.0.9.9', 80, 7300);
    const r = await run(all(L));
    const d = has(r, 'scan-host');
    ok(d && d.p.n === 20, 'twenty hosts tried');
    eq(d && d.p.names, ['10.0.5.40:445 (smb)'], 'what the scan reached');
    ok(
      has(r, 'tcp-timeout') && has(r, 'tcp-timeout').p.port === '8443',
      'a failure two hours later is a problem of its own: ' + r.D.map((d) => d.sig),
    );
  }

  // 2. two points of a path, IPv6: confirmations have no number, and one that is missing must not push the others
  {
    const make = (v6, lose) => {
      const a = v6 ? '2001:db8:1:0:0:0:0:5' : '10.0.0.5';
      const b = v6 ? '2001:db8:2:0:0:0:0:9' : '10.0.9.9';
      const c = line(a, b, 80, 0, { id: v6 ? 0 : 1 }).open();
      c.put(0, 24, 'GET / HTTP/1.1\r\nHost: a\r\n\r\n');
      for (let i = 0; i < 40; i++) {
        c.t += 0.03;
        c.put(1, 24, 'x'.repeat(1000));
        c.t += 0.03;
        c.put(0, 16);
        c.t += 0.03;
        c.put(0, 16);
      }
      c.close();
      const A = c.out;
      const B = A.map((p, i) => ({ ...p, t: p.t + 0.01 })).filter((p, i) => i !== lose);
      return [A, B];
    };
    for (const v6 of [0, 1])
      for (const [name, flip] of [
        ['the second point missed one', 0],
        ['the first point missed one', 1],
      ]) {
        let [A, B] = make(v6, 32);
        if (flip) [A, B] = [B.map((p) => ({ ...p, t: p.t - 0.02 })), A];
        const r = Engine.points(await run(cap(A)), await run(cap(B)));
        ok(
          r.ok && r.ab.max - r.ab.p50 < 0.002 && r.ba.max - r.ba.p50 < 0.002,
          `IPv${v6 ? 6 : 4}, ${name}: ${JSON.stringify([r.ab, r.ba])}`,
        );
        eq(r.ab.lost + r.ba.lost + r.ab.odd + r.ba.odd, 1, `IPv${v6 ? 6 : 4}, ${name}: one packet`);
      }
  }

  // 3. what the capture lost: each stretch that the other side confirmed counts by its size. What only arrived out of order, or was lost by the network and sent again, does not
  {
    const flow = (drop, move, resend) => {
      const c = line('10.0.0.5', '10.0.9.9', 80, 0).open();
      c.put(0, 24, 'GET / HTTP/1.1\r\nHost: a\r\n\r\n');
      const m = c.out.length;
      for (let i = 0; i < 400; i++) {
        c.t += 0.001;
        const s = c.q[1];
        c.put(1, 24, 'x'.repeat(1460));
        if (resend && i % 40 === 20) {
          c.out.pop();
          c.t += 0.2;
          c.put(1, 24, 'x'.repeat(1460), s);
        }
        if (i % 2) {
          c.t += 0.0002;
          c.put(0, 16);
        }
      }
      c.close();
      const o = c.out.filter((p, i) => !drop.some(([a, b]) => i - m >= a && i - m < b));
      if (move) for (let i = 30; i < 300; i += 30) [o[i].t, o[i + 1].t, o[i + 2].t] = [o[i + 2].t, o[i].t, o[i + 1].t];
      return cap(o.sort((p, q) => p.t - q.t));
    };
    const lost = (r) => (r.caps.find((c) => c.sig === 'cap-lost') || { p: { n: 0 } }).p.n;
    const r = await run(
      flow([
        [90, 120],
        [300, 330],
      ]),
    );
    const k = lost(r);
    ok(k === 40, 'two stretches of 30 packets, 40 of them with data: ' + k);
    eq(lost(await run(flow([], 1))), 0, 'out of order');
    eq(lost(await run(flow([], 0, 1))), 0, 'sent again by the server');
    eq(lost(await run(flow([]))), 0, 'a whole capture');
  }

  // 4. how much of a reply arrived, also when two come in the same connection
  {
    const c = line('10.0.0.5', '10.0.9.9', 80, 0).open();
    const get = (u) => `GET ${u} HTTP/1.1\r\nHost: a.test\r\n\r\n`;
    c.put(0, 24, get('/one'));
    c.t += 0.01;
    c.put(1, 24, 'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ngood');
    c.t += 0.01;
    c.put(0, 24, get('/two'));
    c.t += 0.01;
    c.put(1, 24, 'HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n' + 'x'.repeat(1000));
    c.t += 0.01;
    c.put(0, 16);
    c.t += 0.01;
    c.put(1, 17);
    c.t += 0.01;
    c.put(0, 17);
    c.t += 0.01;
    c.put(1, 16);
    const r = await run(cap(c.out));
    const d = has(r, 'http-cut');
    eq(d && [d.p.got, d.p.all, d.p.url, d.p.by], [1000, 5000, 'GET /two', 1], 'the second reply was cut');
    for (const l of ['en', 'pt', 'es']) {
      I18N.lang = l;
      const x = Engine.txt(d);
      ok(!/undefined|NaN|\{/.test(x.t + x.w), l + ': ' + x.w);
    }
    I18N.lang = 'en';
  }

  // 5. tunnels: the anonymized copy hides what goes inside, and keeps the problems. The packet view shows each layer
  for (const f of ['gre', 'gre-with-a-key', 'erspan', 'erspan-iii']) {
    const u = new Uint8Array(fs.readFileSync(file('captures', 'tcp-refused--inside-' + f)));
    const r = await run(u);
    const an = await un(
      await Engine.anonymize(
        u,
        r.cap,
        Uint32Array.from(r.P, (p) => p.i),
      ),
    );
    const z = await run(an);
    const raw = Buffer.from(an).toString('latin1');
    const sigs = (r) => r.D.map((d) => d.sig + ' ' + d.p.port).sort();
    eq(sigs(z), sigs(r), f + ': same problems in the anonymized copy');
    for (const ip of ['192.168.10.21', '10.20.0.80', '172.16.0.1'])
      ok(!raw.includes(String.fromCharCode(...ip.split('.').map(Number))), f + ': ' + ip + ' is still there');
    ok(!raw.includes('app.example'), f + ': a name is still there');
    const x = await Engine.packet(u, r.cap, r.P.at(0).i);
    const L = Engine.dissect(x.b, x.lt, x.ol).map((l) => l.n);
    ok(
      L.includes('GRE') &&
        L.at(-1) === 'TCP' &&
        L.filter((n) => n === 'IPv4').length === 2 &&
        L.includes('ERSPAN') === f.startsWith('erspan'),
      f + ': ' + L,
    );
  }
  {
    let b = Buffer.alloc(0);
    const h = (l) => {
      const x = Buffer.alloc(20);
      x[0] = 0x45;
      x.writeUInt16BE(20 + l, 2);
      x[8] = 64;
      x[9] = 4;
      x[12] = x[16] = 10;
      return x;
    };
    while (b.length < 60000) b = Buffer.concat([h(b.length), b]);
    const e = Buffer.alloc(14);
    e.writeUInt16BE(0x800, 12);
    const r = await run(cap([{ t: 1.79e9, len: b.length + 14, d: Buffer.concat([e, b]) }]));
    ok(r.stats.n === 1, 'three thousand headers one inside the other');
  }

  // 6. an incident that fits more than one story says so
  {
    const T0 = 1.79e9;
    const get = (f, t) => {
      const x = packets(fs.readFileSync(file('captures', f)));
      return { h: x.h, a: x.a.map((p) => ({ ...p, t: p.t - x.a[0].t + t + T0 })) };
    };
    const join = (...L) => {
      const x = L.map((a) => get(...a));
      return new Uint8Array(
        write(
          x[0].h,
          x.flatMap((y) => y.a).sort((p, q) => p.t - q.t),
        ),
      );
    };
    const r = await run(join(['login-won--smb', 0], ['smb-admin', 120], ['smb-ransom', 240]));
    const e = r.incidents.list.find((e) => e.sc === 'wipe');
    ok(
      e && e.also && e.also.some((a) => a.sc === 'login'),
      'files destroyed after a guessed password: ' + JSON.stringify(r.incidents.list.map((e) => [e.sc, e.also])),
    );
    if (e && e.also)
      for (const l of ['en', 'pt', 'es']) {
        I18N.lang = l;
        const h = Report.incidents(r, I18N.ms);
        const t = I18N.tr ? I18N.tr('is.also') : '';
        ok(
          h.includes(I18N.D['is.also'][['en', 'pt', 'es'].indexOf(l)]) &&
            h.includes(I18N.D['ic.s.login'][['en', 'pt', 'es'].indexOf(l)]),
          l + ': the report names the other story',
        );
      }
    I18N.lang = 'en';
    const j = Report.incidentsJson(r).list.find((x) => x.scenario === 'possible-destruction-of-files');
    ok(
      j.also_fits &&
        j.also_fits[0].scenario === 'possible-credential-abuse' &&
        j.also_fits[0].findings.every((i) => r.D[i]),
      'and so does the data',
    );
    const one = await run(join(['smb-admin', 0], ['smb-ransom', 100]));
    ok(one.incidents.list.length === 1 && !one.incidents.list[0].also, 'with a single story there is nothing to add');
  }

  console.log(`${n} checks: ${bad ? bad + ' failures' : 'all good'}`);
  process.exit(bad ? 1 : 0);
})().catch((e) => {
  console.error('FAIL', e);
  process.exit(1);
});
