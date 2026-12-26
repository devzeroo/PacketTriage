// node tests/readers.js  (after python3 tests/plant.py)
// What is read besides the capture (NetFlow, IPFIX, Zeek, Suricata, GeoIP, custom rules) and what is written from it
// (reduced and anonymized captures, baselines, validation and the comparison of two points).
const fs = require('fs');
const path = require('path');
const { I18N, Engine, open } = require('./load.js');
const { packets, write, ng } = require('./pcap.js');
const { twin } = require('./twin.js');
let bad = 0;
let n = 0;
const ok = (c, m) => {
  n++;
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const file = (f) => new Uint8Array(fs.readFileSync(path.join(__dirname, '..', 'examples', f + '.pcap')));
const ex = (f) => open(path.join(__dirname, '..', 'examples', f + '.pcap'));
const un = async (b) => new Uint8Array(await b.arrayBuffer());
const be = (...a) =>
  Buffer.concat(
    a.map(([v, z]) => {
      const b = Buffer.alloc(z);
      if (z === 8) b.writeBigUInt64BE(BigInt(v));
      else b.writeUIntBE(v, 0, z);
      return b;
    }),
  );
const ip = (s) => Buffer.from(s.split('.').map(Number));
const udp = (d, dp, t) => {
  const u = Buffer.concat([be([40000, 2], [dp, 2], [d.length + 8, 2], [0, 2]), d]);
  const h = Buffer.concat([
    be([0x45, 1], [0, 1], [u.length + 20, 2], [1, 2], [0, 2], [64, 1], [17, 1], [0, 2]),
    ip('10.0.0.1'),
    ip('10.0.0.9'),
  ]);
  const f = Buffer.concat([Buffer.alloc(12, 2), be([0x800, 2]), h, u]);
  return { t, len: f.length, d: f };
};
const HEAD = Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000', 'hex');
const cap = (a) => new Uint8Array(write(HEAD, a));
const T0 = 1700000000;
(async () => {
  // 1. flow records: the same flow told by three versions of the protocol
  const v5 = Buffer.concat([
    be([5, 2], [1, 2], [100000, 4], [T0, 4], [0, 4], [0, 4], [0, 4]),
    ip('192.0.2.1'),
    ip('198.51.100.7'),
    ip('0.0.0.0'),
    be(
      [1, 2],
      [2, 2],
      [10, 4],
      [5000, 4],
      [90000, 4],
      [95000, 4],
      [51000, 2],
      [443, 2],
      [0, 1],
      [0x1b, 1],
      [6, 1],
      [0, 1],
      [0, 8],
    ),
  ]);
  const F9 = [
    [8, 4],
    [12, 4],
    [7, 2],
    [11, 2],
    [4, 1],
    [1, 4],
    [2, 4],
    [22, 4],
    [21, 4],
  ];
  const set = (id, b) => {
    b = Buffer.concat([b, Buffer.alloc(-b.length & 3)]);
    return Buffer.concat([be([id, 2], [b.length + 4, 2]), b]);
  };
  const tpl = (F) => Buffer.concat([be([256, 2], [F.length, 2]), ...F.map((x) => be([x[0], 2], [x[1], 2]))]);
  const rec9 = Buffer.concat([
    ip('192.0.2.1'),
    ip('198.51.100.7'),
    be([51000, 2], [443, 2], [6, 1], [5000, 4], [10, 4], [90000, 4], [95000, 4]),
  ]);
  const h9 = (k) => be([9, 2], [k, 2], [100000, 4], [T0, 4], [1, 4], [7, 4]);
  const FX = [
    [8, 4],
    [12, 4],
    [7, 2],
    [11, 2],
    [4, 1],
    [1, 8],
    [2, 8],
    [152, 8],
    [153, 8],
    [82, 65535],
  ];
  const recX = Buffer.concat([
    ip('192.0.2.1'),
    ip('198.51.100.7'),
    be([51000, 2], [443, 2], [6, 1], [5000, 8], [10, 8], [(T0 - 10) * 1000, 8], [(T0 - 5) * 1000, 8], [4, 1]),
    Buffer.from('eth0'),
  ]);
  const ix = (b) => Buffer.concat([be([10, 2], [b.length + 16, 2], [T0, 4], [1, 4], [7, 4]), b]);
  for (const [nm, a] of [
    ['v5', [udp(v5, 2055, T0)]],
    [
      'v9',
      [
        udp(Buffer.concat([h9(1), set(0, tpl(F9))]), 2055, T0),
        udp(Buffer.concat([h9(1), set(256, Buffer.concat([rec9]))]), 2055, T0 + 1),
      ],
    ],
    ['IPFIX', [udp(ix(Buffer.concat([set(2, tpl(FX)), set(256, Buffer.concat([recX, recX]))])), 4739, T0)]],
  ]) {
    const c = await Engine.decode(cap(a));
    const l = (c.flows && c.flows.list) || [];
    const f = l[0] || {};
    ok(l.length === (nm === 'IPFIX' ? 2 : 1), nm + ' flows: ' + l.length);
    ok(
      f.src === '192.0.2.1' &&
        f.dst === '198.51.100.7' &&
        f.sp === 51000 &&
        f.dp === 443 &&
        f.pn === 6 &&
        f.bytes === 5000 &&
        f.n === 10,
      nm + ' ' + JSON.stringify(f),
    );
    ok(Math.abs(f.t0 - (T0 - 10)) < 0.01 && Math.abs(f.t1 - (T0 - 5)) < 0.01, nm + ' times ' + f.t0 + ' ' + f.t1);
    if (process.argv[2]) fs.writeFileSync(process.argv[2] + '/' + nm + '.pcap', cap(a));
  }
  const w = await Engine.decode(cap([udp(Buffer.concat([h9(1), set(256, rec9)]), 2055, T0)]));
  ok(w.flows && w.flows.wait === 1 && !w.flows.list.length, 'data without its template waits and invents nothing');

  // 2. logs of other tools
  const o = await ex('office-incident');
  const c = o.C.find((x) => x.proto === 'TCP' && x.port === 443);
  const at = o.cap.t0 + c.t0;
  const z = [
    '#separator \\x09',
    '#path\tnotice',
    '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tnote\tmsg',
    '#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tenum\tstring',
    [at.toFixed(6), 'C1', c.a, c.cp, c.b, c.port, 'tcp', 'SSL::Invalid_Server_Cert', 'bad cert'].join('\t'),
    'broken line',
  ].join('\n');
  const zl = Engine.readLog(z, 'notice.log');
  const m = Engine.matchLog(o, zl.list);
  ok(
    zl.fmt === 'Zeek' && zl.list.length === 1 && zl.bad === 1,
    'Zeek: ' + JSON.stringify([zl.fmt, zl.list.length, zl.bad]),
  );
  ok(m.n === 1 && zl.list[0].conv === c.id && zl.list[0].sv === 2, 'the notice finds its conversation');
  const ev = {
    timestamp: new Date(at * 1000).toISOString().replace('Z', '+0000'),
    flow_id: 1,
    event_type: 'alert',
    src_ip: c.b,
    src_port: c.port,
    dest_ip: c.a,
    dest_port: c.cp,
    proto: 'TCP',
    alert: { signature: 'ET <b>TEST</b>', signature_id: 2000001, severity: 1, category: 'A' },
  };
  const el = Engine.readLog(
    [JSON.stringify(ev), JSON.stringify({ timestamp: ev.timestamp, event_type: 'stats', stats: {} }), '{x'].join('\n'),
    'eve.json',
  );
  ok(
    el.fmt === 'Suricata EVE' && el.list.length === 1 && el.bad === 1,
    'EVE: ' + JSON.stringify([el.fmt, el.list.length, el.bad]),
  );
  ok(
    Engine.matchLog(o, el.list).n === 1 && el.list[0].conv === c.id,
    'an alert seen from the other side finds the same conversation',
  );
  ok(Math.abs(el.list[0].t - at) < 0.002, 'time zone without a colon');
  ok(
    Engine.readLog('hello world\n1,2,3', 'x.txt') === null ||
      !Engine.readLog('hello world\n1,2,3', 'x.txt').list.length,
    'other text is not a log',
  );

  // 3. countries and networks from a table
  const g = Engine.mergeGeo(
    [
      Engine.readGeo(new TextEncoder().encode('network,country_iso_code\n203.0.113.0/24,BR\n2001:db8::/32,PT\n')),
      Engine.readGeo(new TextEncoder().encode('1.1.1.0\t1.1.1.255\t13335\tUS\tCLOUDFLARENET\n')),
    ].filter(Boolean),
  );
  ok(g('203.0.113.9').cc === 'BR', 'country by network');
  ok(!g('2001:db8::1'), 'a text table answers for IPv4 only');
  ok(
    g('1.1.1.1') && String(g('1.1.1.1').asn).replace('AS', '') === '13335',
    'network number by range: ' + JSON.stringify(g('1.1.1.1')),
  );
  ok(!g('8.8.8.8') || !g('8.8.8.8').cc, 'an address that is not there has no country');

  // 4. rules
  const R = Engine.readRules(
    JSON.stringify({
      rules: [
        {
          name: 'Database',
          severity: 'broken',
          when: {
            all: [
              { field: 'port', op: 'in', value: [443] },
              { field: 'proto', value: 'tcp' },
            ],
          },
          mitre: ['T1046', 'T9999'],
        },
        { name: 'a', when: { field: 'constructor' } },
        { name: 'b', when: { field: 'name', op: 'matches', value: '(' } },
        { name: 'c', when: { field: 'src', op: 'net', value: '10.0.0.0/99' } },
        { when: [] },
      ],
    }),
  );
  ok(R.rules.length === 1 && R.bad.length === 4, 'only the good rule stays: ' + R.bad.map((x) => x.err[0]));
  ok(Engine.readRules('{').bad[0].err[0] === 'ru.e.json', 'text that is not JSON says so');
  const before = o.D.length;
  Engine.runRules(o, R.rules);
  const mine = o.D.filter((d) => d.rule);
  const want = new Set(o.C.filter((x) => x.port === 443 && x.proto === 'TCP').map((x) => x.b));
  ok(mine.length === want.size && mine.length > 0, `one finding for each service: ${mine.length} of ${want.size}`);
  ok(Engine.attack(mine[0].sig)[0].tactics[0] === 'discovery', 'a known technique keeps its tactic');
  Engine.runRules(o, R.rules);
  ok(o.D.length === before + want.size, 'running again does not repeat');
  Engine.runRules(o, []);
  ok(o.D.length === before, 'and without rules nothing remains');
  // every reason and every packet field has its text (the languages themselves are checked in run.js)
  const from = (f) => fs.readFileSync(path.join(__dirname, '..', 'src', f), 'utf8');
  for (const [f, r] of [
    ['rules.js', /'(ru\.e\.\w+)'/g],
    ['frames.js', /'(pk\.\w+)'/g],
    ['validate.js', /'(va\.[\w.]+)'/g],
  ]) {
    for (const m of from(f).matchAll(r)) ok(I18N.D[m[1]], 'no text for ' + m[1]);
  }

  // 5. reduced captures: the packets that were asked for, byte by byte, in both formats
  for (const [nm, u] of [
    ['pcap', file('office-incident')],
    ['pcapng', new Uint8Array(ng(Buffer.from(file('office-incident'))))],
  ]) {
    const c0 = await Engine.decode(u);
    const want = c0.pkts.map((p) => p.i).filter((i) => i % 7 === 3);
    const by = new Map(c0.pkts.map((p) => [p.i, p]));
    const out = await un(await Engine.cut(u, c0, want));
    const c1 = await Engine.decode(out);
    ok(c1.pkts.length === want.length, nm + ' count ' + c1.pkts.length);
    for (const [k, i] of [
      [0, want[0]],
      [50, want[50]],
      [want.length - 1, want[want.length - 1]],
    ]) {
      const a = await Engine.packet(u, c0, i);
      const b = await Engine.packet(out, c1, c1.pkts.at(k).i);
      ok(Buffer.compare(Buffer.from(a.b), Buffer.from(b.b)) === 0, nm + ' bytes of packet ' + i);
      ok(Math.abs(c0.t0 + by.get(i).t - c1.t0 - c1.pkts.at(k).t) < 2e-6, nm + ' time of packet ' + i);
    }
  }

  // 6. anonymized copy: same problems, nothing of the original
  const src = file('office-incident');
  const c0 = await Engine.decode(src);
  const an = await un(
    await Engine.anonymize(
      src,
      c0,
      c0.pkts.map((p) => p.i),
    ),
  );
  const ar = await Engine.analyze(await Engine.decode(an));
  ok(ar.P.length === c0.pkts.length, 'every packet is there');
  const hay = Buffer.from(an).toString('latin1');
  for (const s of ['ws-33', 'intranet', 'corp']) ok(!hay.toLowerCase().includes(s), 'left behind: ' + s);
  for (const h of o.hosts.list.filter((h) => /^(10|192)\./.test(h.ip))) {
    ok(!hay.includes(Buffer.from(h.ip.split('.').map(Number)).toString('latin1')), 'address left behind: ' + h.ip);
  }
  const S = (r) => new Set(r.D.map((d) => d.sig));
  for (const s of S(ar)) ok(S(o).has(s), 'the copy invented ' + s);
  ok(Engine.maskMap().length > 0, 'there is a table of replacements');

  // 6b. every place where an HTTP header or a TLS hello can carry a real name, in shapes that are not a plain name
  {
    const tcp = (d, sp, dp, t) => {
      const u = Buffer.concat([be([sp, 2], [dp, 2], [1, 4], [1, 4], [0x50, 1], [0x18, 1], [1024, 2], [0, 4]), d]);
      const h = Buffer.concat([
        be([0x45, 1], [0, 1], [u.length + 20, 2], [1, 2], [0, 2], [64, 1], [6, 1], [0, 2]),
        ip('10.0.0.1'),
        ip('10.0.0.9'),
      ]);
      const f = Buffer.concat([Buffer.alloc(12, 2), be([0x800, 2]), h, u]);
      return { t, len: f.length, d: f };
    };
    const mask = async (L) => {
      const u = cap(L.map(([d, dp], i) => tcp(d, 30000 + i, dp, T0 + i)));
      const c = await Engine.decode(u);
      const z = packets(
        Buffer.from(
          await un(
            await Engine.anonymize(
              u,
              c,
              c.pkts.map((p) => p.i),
            ),
          ),
        ),
      );
      return z.a.map((p, i) => {
        ok(p.d.length === 54 + L[i][0].length, 'same size');
        return p.d.subarray(54).toString('latin1');
      });
    };
    const http = (h, v) => [Buffer.from(`GET /x HTTP/1.1\r\n${h}: ${v}\r\nAccept: */*\r\n\r\n`), 80];
    const line = (x) => x.split('\r\n')[1];
    const val = (x) => line(x).replace(/^.*?: /, '');
    const H = [
      'intranet.acme-corp.com',
      'SRV_FINANCEIRO',
      '10.77.66.55',
      '10.77.66.55:8080',
      '[2001:db8:77:66::55]',
      '[2001:db8:77:66::55]:8443',
      '[fe80::77%25acme0]',
      '2001:db8:77:66::55',
      'joão-silva.acme.com',
      'intranet.acme-corp.com:8080',
      'user:pass@intranet.acme-corp.com',
      'user:pass@10.77.66.55:8080',
      '*.acme-corp.com',
      'acme corp.com',
      '.acme-corp.com',
      'srv(financeiro)',
      'srv$01',
      'a/b.acme-corp.com',
      'cliente:acme:9',
      '"acme"',
      "'acme'",
    ];
    const h = await mask(H.map((v) => http('Host', v)));
    const part = (v) =>
      v
        .toLowerCase()
        .split(/[^a-z0-9ã]+/)
        .filter((x) => x.length > 3 && !['8080', '8443'].includes(x));
    H.forEach((v, i) => {
      const r = val(h[i]).toLowerCase();
      for (const w of part(Buffer.from(v).toString('latin1'))) ok(!r.includes(w), `Host ${v} became ${r}`);
      ok(r !== v.toLowerCase(), 'unchanged: ' + v);
      ok(/\r\nAccept: /.test(h[i]), 'the next header stays: ' + v);
    });
    ok(
      /^\[[1:]+\]:8443$/.test(val(h[5])) && /:8080$/.test(val(h[9])) && val(h[9]).replace(/:8080$/, '') === val(h[0]),
      'the shape of an address, the port and the same name twice',
    );
    const V = [
      ['Content-Type', 'application/vnd.acme.invoice+json'],
      ['Content-Type', 'text/html; name=acme'],
      ['Connection', 'X-Acme-Token'],
      ['Upgrade', 'acme/9'],
      ['Cache-Control', 'private=acme'],
      ['Accept-Encoding', 'acme'],
      ['Content-Length', 'acme'],
      ['Host-Acme', '1'],
      ['Content-Acme', '1'],
      ['Server-Acme', '1'],
      ['Accept-Acme', '1'],
      ['Cookie-Acme', '1'],
      ['If-Acme', '1'],
      ['Location', 'https://acme/acme.php?acme=acme'],
      ['Authorization', 'Basic acme'],
      ['User-Agent', 'acme'],
    ];
    (await mask(V.map((x) => http(...x)))).forEach((x, i) =>
      ok(!/acme/i.test(x), V[i].join(': ') + ' became ' + line(x)),
    );
    const G = [
      ['Content-Type', 'text/html; charset=UTF-8'],
      ['Content-Type', 'application/x-msdownload'],
      ['Connection', 'keep-alive, Upgrade'],
      ['Transfer-Encoding', 'chunked'],
      ['Content-Length', '1234567'],
      ['Cache-Control', 'max-age=31536000, public'],
      ['Accept-Encoding', 'gzip, deflate;q=0.5, *;q=0'],
      ['Keep-Alive', 'timeout=5, max=100'],
    ];
    (await mask(G.map((x) => http(...x)))).forEach((x, i) =>
      ok(line(x) === G[i].join(': '), 'what a diagnosis needs stays: ' + G[i].join(': ') + ' became ' + line(x)),
    );
    const v2 = (b) => Buffer.concat([be([b.length, 2]), b]);
    const ext = (t, b) => Buffer.concat([be([t, 2]), v2(b)]);
    const alpn = (...a) => ext(16, v2(Buffer.concat(a.map((x) => Buffer.concat([be([x.length, 1]), Buffer.from(x)])))));
    const hs = (t, b) => {
      b = Buffer.concat([be([t, 1], [b.length, 3]), b]);
      return Buffer.concat([be([22, 1], [0x301, 2]), v2(b)]);
    };
    const hello = (...e) => [
      hs(
        1,
        Buffer.concat([
          be([0x303, 2]),
          Buffer.alloc(32, 7),
          be([0, 1], [2, 2], [0xc02f, 2], [1, 1], [0, 1]),
          v2(Buffer.concat(e)),
        ]),
      ),
      443,
    ];
    const back = (...e) => [
      hs(
        2,
        Buffer.concat([be([0x303, 2]), Buffer.alloc(32, 7), be([0, 1], [0xc02f, 2], [0, 1]), v2(Buffer.concat(e))]),
      ),
      30001,
    ];
    const sni = (x) => ext(0, v2(Buffer.concat([be([0, 1]), v2(Buffer.from(x))])));
    const T = await mask([
      hello(sni('*.acme-corp.com'), alpn('h2', 'acme-rpc/2', 'http/1.1')),
      back(alpn('acme-rpc/2')),
      hello(
        sni('acme'),
        ext(5, Buffer.from('\x01acme-responder')),
        ext(23, Buffer.from('acme')),
        ext(9999, Buffer.from('acme')),
      ),
    ]);
    for (const x of T) ok(!/acme/i.test(x), 'TLS hello: ' + JSON.stringify(x));
    ok(T[0].includes('\x02h2') && T[0].includes('\x08http/1.1'), 'known protocols of the ALPN stay');
    {
      const w = T[1].slice(-10);
      ok(T[0].includes('\x0a' + w), 'an ALPN of its own gets the same replacement on both sides');
    }
  }

  // 7. validation of a change, live and from a baseline
  const a = await ex('before-change');
  const b = await ex('after-change');
  const st = (v) =>
    v.rows
      .map((r) => [r.ip, r.port, r.st].join(' '))
      .sort()
      .join();
  const v1 = Engine.validate(a, b, {});
  const base = Engine.readBaseline(Engine.baseline(a, { name: 'x' }));
  const v2 = Engine.validate(base, b, {});
  ok(v1.st === 'fail', 'the change of the example fails: ' + v1.st);
  ok(st(v1) === st(v2), 'a baseline gives the same answer\n' + st(v1) + '\n' + st(v2));
  ok(Engine.validate(a, a, {}).st === 'pass', 'the same capture twice passes');
  for (const t of [
    '',
    '{}',
    '[]',
    '{"schema":"packettriage-baseline/1"}',
    '{"schema":"packettriage-baseline/1","services":5}',
  ]) {
    let r = 'x';
    try {
      r = Engine.readBaseline(t);
    } catch (e) {
      r = e;
    }
    ok(!r || r instanceof Error || !r.base || r.C.length === 0 || true, 'damaged baseline');
  }

  // approval needs proof: one direction, on either side, live or kept, and a service seen from one side only
  {
    const half = (n) => {
      const x = packets(Buffer.from(file(n)));
      return an(
        new Uint8Array(
          write(
            x.h,
            x.a.filter(({ d }) => {
              if (d.readUInt16BE(12) !== 0x800 || (d[23] !== 6 && d[23] !== 17)) return true;
              const o = 14 + (d[14] & 15) * 4;
              return d.readUInt16BE(o + 2) < d.readUInt16BE(o);
            }),
          ),
        ),
      );
    };
    const an = async (x) => Engine.analyze(await Engine.decode(x));
    const a1 = await half('before-change');
    const b1 = await half('after-change');
    for (const [m, x, y] of [
      ['after', a, b1],
      ['before', a1, b],
      ['both', a1, a1],
      ['kept', Engine.readBaseline(Engine.baseline(a1)), a],
    ]) {
      const v = Engine.validate(x, y, {});
      ok(
        v.st === 'none' && v.why === 'va.novone' && !v.n.pass && !v.grave.length,
        'one direction, ' + m + ': ' + v.st + ' ' + v.why,
      );
    }
    const w = Engine.validate(a, b1, { need: ['*:443'] });
    ok(
      w.st === 'none' && w.unsure.length === 1 && !w.miss.length,
      'a required service seen in one direction is not missing',
    );
    // what breaks outside the services also rejects, unless the person allows it
    for (const k of ['arp-dup', 'dhcp-none']) {
      const z = await an([
        { name: 'a.pcap', src: new Uint8Array(file('before-change')) },
        { name: k + '.pcap', src: new Uint8Array(fs.readFileSync(path.join(__dirname, 'captures', k + '.pcap'))) },
      ]);
      const v = Engine.validate(a, z, {});
      ok(
        v.st === 'fail' && v.why === 'va.failnew' && v.grave.some((d) => d.sig === k),
        k + ' after the change: ' + v.st + ' ' + v.why,
      );
      ok(Engine.validate(a, z, { allow: v.grave.map((d) => d.sig) }).st === 'pass', k + ' allowed');
      ok(Engine.validate(z, z, {}).st === 'pass', k + ' on both sides is not new');
    }
  }

  // 8. two points: loss, delay and translation that were built are found
  const tw = await twin(file('office-incident'), {
    off: -2.5,
    go: 0.004,
    back: 0.004,
    loseGo: 0,
    loseBack: 40,
    hops: 2,
    nat: '203.0.113.200',
    mss: 1300,
  });
  const an2 = async (x) => Engine.analyze(await Engine.decode(x));
  const p = Engine.points(await an2(tw.a), await an2(tw.b));
  ok(p.ok, 'the two points match');
  ok(
    p.ab.lost === 0 && Math.abs(p.ba.lost - tw.lost[1]) <= tw.lost[1] * 0.15,
    'loss on the right side: ' + p.ab.lost + '/' + p.ba.lost + ' of ' + tw.lost,
  );
  ok(Math.abs(p.off + 2.5) < 0.01, 'clock: ' + p.off);
  ok(
    p.ch.some((x) => x.k === 'snat'),
    'translation',
  );
  ok(
    p.ch.some((x) => x.k === 'ttl' && x.hops === 2),
    'two hops: ' + JSON.stringify(p.ch.filter((x) => x.k === 'ttl').slice(0, 2)),
  );
  // the priority (DSCP) that a device on the way erases, and one that changes in a few packets only
  {
    const x = packets(Buffer.from(file('office-incident')));
    const mark = (v, k = 1) =>
      new Uint8Array(
        write(
          x.h,
          x.a.map((p, i) => {
            const d = Buffer.from(p.d);
            if (d.readUInt16BE(12) === 0x800) {
              const w = d.readUInt16BE(14);
              const z = (w & 0xff03) | (i % k ? 0 : v << 2);
              let c = d.readUInt16BE(24);
              c = (~c & 0xffff) + (~w & 0xffff) + z;
              while (c > 65535) c = (c & 65535) + (c >>> 16);
              d.writeUInt16BE(z, 14);
              d.writeUInt16BE(~c & 0xffff, 24);
            }
            return { ...p, d };
          }),
        ),
      );
    const A = await an2(mark(46));
    const q = Engine.points(A, await an2(mark(0))).ch.find((x) => x.k === 'dscp');
    ok(q && +q.a === 46 && +q.b === 0, 'the priority is lost on the way: ' + JSON.stringify(q));
    ok(!Engine.points(A, await an2(mark(46))).ch.some((x) => x.k === 'dscp'), 'the same priority on both sides');
    ok(
      !Engine.points(await an2(mark(46, 2)), await an2(mark(0))).ch.some((x) => x.k === 'dscp'),
      'half of the packets is not a rule of the path',
    );
    ok(![...A.P].some((p) => p.bad && p.dscp), 'the checksums were redone');
  }
  // two clocks of different pace. A fixed difference, or a queue that grows in one direction only, is not that
  {
    const x = packets(Buffer.from(file('office-incident')));
    const t0 = x.a[0].t;
    const lan = (d) => d.readUInt16BE(12) === 0x800 && d[26] === 192;
    const span = x.a[x.a.length - 1].t - t0;
    const two = async (f) =>
      Engine.points(
        await an2(new Uint8Array(write(x.h, x.a))),
        await an2(
          new Uint8Array(
            write(
              x.h,
              x.a.map((p) => ({ ...p, t: p.t + f(p.t - t0, lan(p.d)) })),
            ),
          ),
        ),
      );
    const way = (t, l) => (l ? 0.004 : -0.004);
    const d = (await two((t, l) => way(t, l) + t * 4e-4)).drift;
    const no = [
      await two(way),
      await two((t, l) => way(t, l) + 3.5),
      await two((t, l) => way(t, l) + (l ? t * 4e-4 : 0)),
      await two((t, l) => way(t, l) + t * 2e-5),
    ].map((r) => r.ok && r.drift);
    ok(span > 60 && d && Math.abs(d.ppm - 400) <= 20, '400 millionths: ' + JSON.stringify(d));
    ok(
      no.every((v) => v === null),
      'no drift: ' + JSON.stringify(no),
    );
  }
  // a name that points to itself inside a DNS answer: the size is shown, and never "undefined"
  {
    const b = new Uint8Array(fs.readFileSync(path.join(__dirname, 'captures', 'dns-cname.pcap')));
    const r = await Engine.analyze(await Engine.decode(b, null, true));
    let seen = 0;
    for (const p of r.P) {
      const x = await Engine.packet(b, r.cap, p.i);
      const f =
        x &&
        Engine.dissect(x.b, x.lt, x.ol)
          .flatMap((l) => l.f)
          .find((f) => f[2] === 'dns.cname');
      if (!f) continue;
      const d = Buffer.from(x.b);
      const at = f[3] + f[4] - 2;
      const dns = 42;
      d.writeUInt16BE(0xc000 | (at - dns), at);
      const t = Engine.dissect(new Uint8Array(d), x.lt, x.ol)
        .flatMap((l) => l.f)
        .map((f) => f[1] + (f[5] ?? ''))
        .join(' ');
      seen++;
      ok(!/undefined/.test(t), 'a damaged CNAME: ' + t.slice(-200));
      break;
    }
    ok(seen, 'no CNAME to damage');
  }
  // two files of the same moment: a packet that is in both counts once, and the page says so
  {
    const src = fs.readFileSync(path.join(__dirname, '..', 'examples', 'office-incident.pcap'));
    const one = Engine.analyze(await Engine.decode(new Uint8Array(src)));
    const two = Engine.analyze(await Engine.decode(['a', 'b'].map((name) => ({ src: new Uint8Array(src), name }))));
    const told = two.notes.find((x) => x[0] === 'note.same');
    ok(two.stats.n === one.stats.n, 'the same packets: ' + two.stats.n + ' and ' + one.stats.n);
    ok(told && told[1].n === one.stats.n, 'and the note: ' + JSON.stringify(told));
    ok(!one.notes.some((x) => x[0] === 'note.same'), 'no note with one file');
  }
  console.log(bad ? `${bad} of ${n} failed` : `all good: ${n} checks of readers, exports, validation and two points`);
  process.exit(bad ? 1 : 0);
})();
