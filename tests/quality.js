// node tests/quality.js  (after python3 tests/plant.py)
// The quality of the evidence: each limit of a capture shows in the right place, only there, and changes no answer of the signatures.
const fs = require('fs');
const path = require('path');
const { I18N, Engine, Job, open, part: load } = require('./load.js');
const { packets, write, ng, block, le } = require('./pcap.js');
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
const Report = load('report.js', 'Report', { I18N, Engine, Pdf: { blocks: () => [] } });
const file = (f) => path.join(__dirname, 'captures', f);
const raw = (f) => fs.readFileSync(file(f));
const run = async (b, o) =>
  Engine.analyze(
    await Engine.decode(
      Array.isArray(b) ? b.map((x, i) => ({ name: 'part' + i, src: new Uint8Array(x) })) : new Uint8Array(b),
      null,
      true,
      o,
    ),
  );
const at = (r, k) => r.quality.dims.find((d) => d.k === k);
const st = (r, k) => at(r, k).s;
const why = (r, k) =>
  at(r, k)
    .why.map((w) => w[0])
    .join();
const sig = (r, id) => r.sigs.find((s) => s.id === id);
const part = (r, id) => (sig(r, id).part || []).map((w) => w[0]).join();
const val = (r, id, k) => (sig(r, id).part || []).find((w) => w[0] === k)?.[1];
// frames made by hand: a TCP conversation from its start, with what each side says
const be = (v, z) => {
  const b = Buffer.alloc(z);
  b.writeUIntBE(v, 0, z);
  return b;
};
const ip = (s) => Buffer.from(s.split('.').map(Number));
const HEAD = Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000', 'hex');
const T0 = 1.79e9;
const seg = (t, a, ap, b, bp, seq, ack, fl, d = Buffer.alloc(0)) => {
  const h = Buffer.concat([
    Buffer.from([0x45, 0]),
    be(40 + d.length, 2),
    be(0, 4),
    Buffer.from([64, 6, 0, 0]),
    ip(a),
    ip(b),
  ]);
  let c = 0;
  for (let i = 0; i < 20; i += 2) c += h.readUInt16BE(i);
  while (c > 65535) c = (c & 65535) + (c >>> 16);
  h.writeUInt16BE(~c & 65535, 10);
  const f = Buffer.concat([
    Buffer.alloc(12, 2),
    be(0x800, 2),
    h,
    be(ap, 2),
    be(bp, 2),
    be(seq, 4),
    be(ack, 4),
    Buffer.from([0x50, fl]),
    be(64000, 2),
    be(0, 4),
    d,
  ]);
  return { t: T0 + t, len: f.length, d: f };
};
let cp = 40000;
const talk = (t, port, L, start = true) => {
  const a = '10.0.0.5';
  const b = '10.0.0.9';
  const p = cp++;
  const o = [];
  let x = 1000;
  let y = 5000;
  if (start) {
    o.push(
      seg(t, a, p, b, port, x++, 0, 2),
      seg(t + 0.01, b, port, a, p, y++, x, 18),
      seg(t + 0.02, a, p, b, port, x, y, 16),
    );
  }
  t += 0.03;
  for (const [up, d] of L) {
    const D = Buffer.from(d);
    o.push(up ? seg(t, a, p, b, port, x, y, 24, D) : seg(t, b, port, a, p, y, x, 24, D));
    if (up) x += D.length;
    else y += D.length;
    t += 0.01;
  }
  o.push(seg(t, a, p, b, port, x, y, 16));
  return o;
};
const cap = (...L) =>
  write(
    HEAD,
    L.flat().sort((p, q) => p.t - q.t),
  );
const rec = (t, b) => Buffer.concat([Buffer.from([t, 3, 3]), be(b.length, 2), b]);
const hs = (t, b) => rec(22, Buffer.concat([Buffer.from([t]), be(b.length, 3), b]));
const CH = hs(
  1,
  Buffer.concat([
    be(0x303, 2),
    Buffer.alloc(32, 7),
    Buffer.from([0]),
    be(2, 2),
    be(0x1301, 2),
    Buffer.from([1, 0]),
    be(0, 2),
  ]),
);
const SH = hs(
  2,
  Buffer.concat([
    be(0x303, 2),
    Buffer.alloc(32, 9),
    Buffer.from([0]),
    be(0x1301, 2),
    Buffer.from([0]),
    be(6, 2),
    be(43, 2),
    be(2, 2),
    be(0x304, 2),
  ]),
);
const TLS = [
  [1, CH],
  [0, SH],
  [1, rec(23, Buffer.alloc(200, 1))],
  [0, rec(23, Buffer.alloc(300, 2))],
];
const WEB = [
  [1, 'GET / HTTP/1.1\r\nHost: a.example\r\n\r\n'],
  [0, 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok'],
];

(async () => {
  // 1. a capture with nothing wrong
  const good = await run(cap(talk(0, 80, WEB), talk(1, 80, WEB), talk(2, 80, WEB), talk(5, 80, WEB)));
  ok(good.quality.dims.map((d) => d.k).join() === 'file,capture,time,direction,content,tcp,origin', 'the seven points');
  ok(
    good.quality.dims.slice(0, 6).every((d) => d.s === 'supported' && !d.why.length),
    'nothing wrong: ' + JSON.stringify(good.quality.dims),
  );
  ok(st(good, 'origin') === 'not_measured', 'the origin is never proved');
  ok(!good.sigs.some((s) => s.part), 'and every signature saw everything');

  // 2. encrypted traffic: counts for the signatures of what may be inside it, and for no other
  const mix = await run(
    cap(talk(0, 80, WEB), talk(1, 443, TLS), talk(2, 443, TLS), talk(3, 993, TLS), talk(5, 80, WEB)),
  );
  ok(
    st(mix, 'content') === 'limited' && at(mix, 'content').why[0][1].n === 3 && at(mix, 'content').why[0][1].m === 5,
    'three of five are encrypted: ' + JSON.stringify(at(mix, 'content')),
  );
  ok(
    sig(mix, 'http-500').state === 'clear' && val(mix, 'http-500', 'qe.veil').n === 2,
    'HTTP 500 not found, but two conversations were closed. The mail is not web: ' + part(mix, 'http-500'),
  );
  ok(!part(mix, 'tcp-refused') && !part(mix, 'rtt-high'), 'the network signatures do not need the content');
  ok(
    sig(mix, 'mail-login').state === 'na' && !sig(mix, 'mail-login').part,
    'what was not evaluated is not evaluated in part',
  );
  const mid = await run(cap(talk(0, 80, WEB), talk(1, 443, TLS.slice(2), false), talk(5, 80, WEB)));
  ok(
    why(mid, 'content') === 'qe.unsure' && !part(mid, 'http-500'),
    'a port is not a proof of encryption: ' + why(mid, 'content'),
  );
  const smb = (p, x) => Buffer.concat([be(p.length + 4, 4), Buffer.from([x, 0x53, 0x4d, 0x42]), p]);
  const S2 = smb(Buffer.alloc(80), 0xfe);
  const S3 = smb(Buffer.alloc(120, 5), 0xfd);
  const s3 = await run(
    cap(
      talk(0, 445, [
        [1, S2],
        [0, S2],
        [1, S3],
        [0, S3],
      ]),
      talk(4, 80, WEB),
    ),
  );
  ok(val(s3, 'smb-ransom', 'qe.veil')?.n === 1, 'SMB 3 encrypted: ' + JSON.stringify(sig(s3, 'smb-ransom')));
  const only = await run(
    cap(
      talk(0, 445, [
        [1, S3],
        [0, S3],
      ]),
      talk(4, 80, WEB),
    ),
  );
  ok(sig(only, 'smb-ransom').state === 'na', 'and with nothing open there is no SMB to evaluate');
  const dot = await run(cap(talk(0, 853, TLS), talk(4, 80, WEB)));
  ok(sig(dot, 'dns-nx').state === 'na' && !part(dot, 'http-500'), 'DNS inside TLS is not web');

  // 3. one side only
  const half = (l) => l.filter((p) => p.d.readUInt16BE(36) === 80);
  const lone = await run(cap(talk(0, 80, WEB), talk(1, 80, WEB), half(talk(2, 80, WEB)), talk(5, 80, WEB)));
  ok(
    st(lone, 'direction') === 'limited' &&
      at(lone, 'direction').why[0][1].n === 1 &&
      at(lone, 'direction').why[0][1].m === 4,
    'one of four: ' + JSON.stringify(at(lone, 'direction')),
  );
  ok(
    sig(lone, 'tcp-half').state === 'clear' &&
      part(lone, 'tcp-half') === 'qe.lone' &&
      !part(lone, 'http-500') &&
      !part(lone, 'arp-none'),
    'only for a missing answer of TCP: ' + part(lone, 'tcp-half'),
  );
  const one = await open(file('cap-oneway.pcap'));
  ok(
    st(one, 'direction') === 'limited' && st(one, 'capture') === 'not_measured',
    'with one side only a loss cannot be measured: ' + st(one, 'capture'),
  );

  // 4. what is missing
  const big = raw('tcp-loss.pcap');
  const cut = await run(big, { max: 200 });
  ok(
    why(cut, 'capture').includes('qe.cut') &&
      at(cut, 'capture').why[0][1].n === 200 &&
      at(cut, 'capture').why[0][1].m === packets(big).a.length,
    'read in part: ' + JSON.stringify(at(cut, 'capture')),
  );
  ok(
    cut.sigs.every((s) => s.state === 'na' || s.step === 7 || (s.part || []).some((w) => w[0] === 'k.part')),
    'every signature says that it saw a part',
  );
  Engine.runRules(
    cut,
    Engine.readRules(
      JSON.stringify([{ id: 'x', name: 'x', severity: 'note', when: { field: 'port', op: 'is', value: 1 } }]),
    ).rules,
  );
  ok(cut.sigs.at(-1).rule && part(cut, cut.sigs.at(-1).id) === 'k.part', 'and so do the rules of the person');
  const lost = await open(file('cap-lost.pcap'));
  ok(
    st(lost, 'capture') === 'limited' && part(lost, 'app-none').includes('k.lost') && !part(lost, 'rtt-high'),
    'the capture lost packets: ' + part(lost, 'app-none'),
  );
  const isb = (i, d, o) =>
    block(
      5,
      Buffer.concat([
        le(i),
        le(0),
        le(0),
        le(4, 2),
        le(8, 2),
        le(1000),
        le(0),
        le(5, 2),
        le(8, 2),
        le(d),
        le(0),
        le(7, 2),
        le(8, 2),
        le(o),
        le(0),
        le(0),
      ]),
    );
  const W = ng(cap(talk(0, 80, WEB), talk(1, 80, WEB), talk(2, 80, WEB), talk(5, 80, WEB)));
  const dr = await run(Buffer.concat([W, isb(0, 1, 0), isb(0, 30, 4)]));
  ok(
    at(dr, 'capture').why[0][0] === 'qe.drops' && at(dr, 'capture').why[0][1].n === 34,
    'the last count of the device is the total: ' + JSON.stringify(at(dr, 'capture')),
  );
  ok(part(dr, 'tcp-half') === 'qe.drops', 'and an answer may be in what it dropped');
  const d0 = await run(Buffer.concat([W, isb(0, 0, 0)]));
  ok(st(d0, 'capture') === 'supported', 'none dropped');
  const two = await run([Buffer.concat([W, isb(0, 3, 0)]), Buffer.concat([W, isb(0, 2, 0)])]);
  ok(
    at(two, 'capture').why.find((w) => w[0] === 'qe.drops')?.[1].n === 5 && at(two, 'origin').more[0][1].n === 2,
    'two files, each with its count',
  );
  const odd = Buffer.concat([
    W,
    block(5, Buffer.concat([le(0), le(0), le(0), le(5, 2), le(8, 2), Buffer.alloc(8, 255), le(5, 2), le(400, 2)])),
    block(5, Buffer.alloc(4)),
  ]);
  ok(!why(await run(odd), 'capture').includes('qe.drops'), 'a count that makes no sense is not a count');

  // 5. cut packets, by the traffic they belong to
  const snap = (l) => l.map((p) => (p.d.length > 70 ? { ...p, d: p.d.subarray(0, 70) } : p));
  const sn = await run(
    cap(
      talk(0, 80, WEB),
      snap(
        talk(1, 3306, [
          [1, Buffer.alloc(300, 1)],
          [0, Buffer.alloc(300, 1)],
        ]),
      ),
      talk(5, 80, WEB),
    ),
  );
  ok(
    why(sn, 'content') === 'cap-snap' && !part(sn, 'http-500'),
    'cut in the database, whole in the web: ' + part(sn, 'http-500'),
  );
  const sw = await run(cap(talk(0, 80, WEB), snap(talk(1, 80, WEB)), talk(5, 80, WEB)));
  ok(part(sw, 'http-500') === 'qe.snap', 'cut in the web');

  // 6. the clock
  const jump = await open(file('cap-clock-jump.pcap'));
  ok(
    st(jump, 'time') === 'inconsistent' && part(jump, 'rtt-high') === 'qe.badclock' && !part(jump, 'tcp-refused'),
    'a clock that jumped: ' + part(jump, 'rtt-high'),
  );
  ok(st(await open(file('cap-time-back.pcap')), 'time') === 'inconsistent', 'a clock that went back');
  const old = packets(cap(talk(0, 80, WEB), talk(1, 80, WEB)));
  const rel = await run(
    write(
      old.h,
      old.a.map((p) => ({ ...p, t: p.t - T0 })),
    ),
  );
  ok(st(rel, 'time') === 'limited' && why(rel, 'time') === 'qe.nodate', 'time without a date');
  const spb = (b) => {
    const o = [];
    for (let q = 0; q < b.length;) {
      const l = b.readUInt32LE(q + 4);
      if (b.readUInt32LE(q) === 6) {
        const c = b.readUInt32LE(q + 20);
        o.push(block(3, Buffer.concat([le(b.readUInt32LE(q + 24)), b.subarray(q + 28, q + 28 + c)])));
      } else o.push(b.subarray(q, q + l));
      q += l;
    }
    return Buffer.concat(o);
  };
  const nt = await run(spb(W));
  ok(
    st(nt, 'time') === 'not_measured' && why(nt, 'time') === 'note.nots',
    'packets without time: ' + st(nt, 'time') + ' ' + why(nt, 'time'),
  );

  // 7. the file, the content of TCP and the text of tcpdump
  ok(
    st(await open(file('cap-cut.pcap')), 'file') === 'limited' &&
      st(await open(file('cap-ng-meta.pcapng')), 'file') === 'inconsistent',
    'a cut file and one that contradicts itself',
  );
  const cl = await open(file('tcp-conflict.pcap'));
  ok(st(cl, 'tcp') === 'inconsistent', 'two versions of the same bytes');
  const txt = await run(
    Buffer.from(
      '12:00:00.000000 IP 10.0.0.5.40000 > 10.0.0.9.80: Flags [S], seq 1, win 64000, length 0\n12:00:00.010000 IP 10.0.0.9.80 > 10.0.0.5.40000: Flags [S.], seq 9, ack 2, win 64000, length 0\n12:00:00.020000 IP 10.0.0.5.40000 > 10.0.0.9.80: Flags [P.], seq 2:12, ack 10, win 64000, length 10\n',
    ),
  );
  ok(
    st(txt, 'file') === 'limited' && why(txt, 'time') === 'qe.nodate' && st(txt, 'tcp') === 'not_measured',
    'text: ' + JSON.stringify(txt.quality.dims.map((d) => d.s)),
  );

  // 8. in every planted capture: valid states, texts in three languages, the same after a trip between threads, and nothing in part that was not evaluated
  const ST = new Set(['supported', 'limited', 'inconsistent', 'not_measured', 'not_applicable']);
  const seen = new Set();
  const BAD = /undefined|NaN|\[object|\{\w+[}:#?]|^q\.|^qe\.|^k\./;
  for (const d of ['captures', 'near']) {
    for (const f of fs.readdirSync(path.join(__dirname, d))) {
      const r = await open(path.join(__dirname, d, f));
      let e = '';
      if (
        !r.quality.dims.every(
          (d) =>
            (ST.has(d.s) && (d.s === 'supported' || d.s === 'not_applicable') === !d.why.length) ||
            d.k === 'origin' ||
            d.s === 'not_measured',
        )
      ) {
        e += ' states';
      }
      if (r.sigs.some((s) => s.part && (s.state === 'na' || s.step === 7 || !s.part.length))) e += ' part';
      for (const x of [r.quality, r.sigs.map((s) => s.part || 0)]) {
        if (JSON.stringify(structuredClone(x)) !== JSON.stringify(x)) e += ' clone';
      }
      for (const l of ['en', 'pt', 'es']) {
        I18N.lang = l;
        for (const p of Report.points7(r)) {
          seen.add(p.k + ' ' + p.s);
          if ([p.name, p.state, p.say, ...p.why, ...p.more].some((t) => !t || BAD.test(t))) {
            e += ' text ' + l + ' ' + p.k;
          }
        }
        if (BAD.test(Report.quality(r).replace(/<[^>]+>/g, '\n'))) e += ' report ' + l;
      }
      I18N.lang = 'en';
      if (e) ok(false, f + ':' + e);
    }
  }
  ok(seen.size >= 14, 'enough different states seen: ' + seen.size);
  {
    const D = I18N.D;
    const K = fs
      .readFileSync(path.join(S, 'quality.js'), 'utf8')
      .match(/'(qe\.\w+|note\.\w+|k\.\w+|bm\.note)'/g)
      .map((x) => x.slice(1, -1));
    ok(
      K.every((k) => D[k]),
      'every reason has a text: ' + K.filter((k) => !D[k]),
    );
  }

  // 9. the reports, which add and take nothing away
  const j = JSON.parse(Report.captureJson(mix, {}));
  ok(
    j.schema === 'packettriage-analysis/1' &&
      ['matched', 'checked_and_absent', 'not_evaluated'].every((k) => Array.isArray(j.signatures[k])) &&
      Object.values(j.signatures).flat().length === mix.sigs.length,
    'the three lists of before',
  );
  ok(
    j.evidence_quality.signatures_evaluated_in_part['http-500'][0].code === 'qe.veil' &&
      j.evidence_quality.points.length === 7 &&
      j.evidence_quality.points[4].reasons[0].code === 'qe.shut',
    'and the new blocks',
  );
  ok(!/grade|score|authentic"|%/.test(JSON.stringify(j.evidence_quality)), 'no grade and no percentage');
  const h = Report.capture(mix, { name: 'x' });
  ok(
    h.includes('Quality of the evidence') && h.includes('encrypted and were not opened'),
    'in the report of the command line',
  );
  {
    const secret = 'GET / HTTP/1.1\r\nHost: canary-7781.example\r\nAuthorization: Bearer canary-7781-token\r\n\r\n';
    const r = await run(
      cap(
        talk(0, 80, [
          [1, secret],
          [0, WEB[1][1]],
        ]),
        talk(5, 443, TLS),
      ),
    );
    ok(
      !/canary|10\.0\.0/.test(
        JSON.stringify(r.quality) + Report.quality(r, true) + JSON.stringify(r.sigs.map((s) => s.part)),
      ),
      'no address, name or token goes into the quality',
    );
  }
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})();
