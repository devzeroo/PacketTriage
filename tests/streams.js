// node tests/streams.js  (after python3 tests/plant.py)
// The network may cut, repeat and reorder a conversation at will. The diagnosis of the application must not change.
// Also: files damaged in known ways, and the trip of a result between threads.
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { Engine, Job } = require('./load.js');
const { le, block, ng, packets, write } = require('./pcap.js');
let bad = 0;
const ok = (c, m) => {
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const dir = path.join(__dirname, 'captures');
const read = (f) => fs.readFileSync(path.join(dir, f));
const run = async (b) => Engine.analyze(await Engine.decode(new Uint8Array(b), null, true));
const hits = (r) => r.sigs.filter((s) => s.state === 'hit').map((s) => s.id);
const fails = async (b, m) => {
  try {
    await run(b);
    return '';
  } catch (e) {
    return e.message;
  }
};

const sum = (d) => {
  d.writeUInt16BE(0, 24);
  let s = 0;
  for (let i = 14; i < 34; i += 2) s += d.readUInt16BE(i);
  while (s >>> 16) s = (s & 0xffff) + (s >>> 16);
  d.writeUInt16BE(~s & 0xffff, 24);
  return d;
};
// every TCP payload that the capture holds in full becomes pieces of n bytes
function pieces(p, n) {
  const d = p.d;
  if (d.length < 54 || d.readUInt16BE(12) !== 0x800 || d[14] !== 0x45 || d[23] !== 6) return [p];
  const at = 34 + (d[46] >> 4) * 4;
  const end = 14 + d.readUInt16BE(16);
  const L = end - at;
  if (L <= n || d.length < end || d[47] & 6) return [p]; // nor the text inside a reset
  const out = [];
  for (let o = 0; o < L; o += n) {
    const m = Math.min(n, L - o);
    const x = Buffer.concat([d.subarray(0, at), d.subarray(at + o, at + o + m)]);
    x.writeUInt16BE(at - 14 + m, 16);
    x.writeUInt16BE((d.readUInt16BE(18) + out.length) & 0xffff || 1, 18);
    x.writeUInt32BE((d.readUInt32BE(38) + o) >>> 0, 38);
    if (o + m < L) x[47] &= ~1;
    out.push({ t: p.t + out.length * 1e-6, len: x.length, d: sum(x) });
  }
  return out;
}
const cut = (b, n, f = (x) => x) => {
  const { h, a } = packets(b);
  return write(
    h,
    a.flatMap((p) => f(pieces(p, n))),
  );
};
const swap = (l) => {
  if (l.length < 3) return l;
  const t = l.map((p) => p.t);
  const o = [l[0]];
  for (let i = 1; i < l.length; i += 2) {
    if (i + 1 < l.length) {
      o.push(l[i + 1], l[i]);
    } else {
      o.push(l[i]);
    }
  }
  return o.map((p, i) => ({ ...p, t: t[i] }));
};
const twice = (l) => (l.length < 2 ? l : l.flatMap((p) => [p, { ...p, t: p.t + 4e-7 }]));

// these three sit next to a limit of bytes on the network. More pieces are more headers, so they really cross it
const SIZED = new Set([
  'lb-probe--just-above-a-small-answer.pcap',
  'login-won--just-above-30-kB.pcap',
  'login-won--tries-just-below-15-s.pcap',
]);
const plain = fs.readdirSync(dir).filter((f) => f.endsWith('.pcap') && !SIZED.has(f)); // the ways below rewrite the old format

(async () => {
  // 1. same conversation, cut, reordered and repeated: same diagnosis
  let n = 0;
  const WAYS = {
    'pieces of 37': (b) => cut(b, 37),
    'pieces of 5': (b) => cut(b, 5),
    'out of order': (b) => cut(b, 37, swap),
    'sent twice': (b) => cut(b, 37, twice),
  };
  const FREE = { 'cap-cut': 1, 'cap-snap': 1 };
  const NEW = { 'out of order': 'tcp-ooo', 'sent twice': 'cap-dup' };
  for (const f of plain) {
    const b = read(f);
    const h0 = hits(await run(b));
    for (const [w, x] of Object.entries(WAYS)) {
      n++;
      const h = hits(await run(x(b)));
      ok(!h0.some((s) => !h.includes(s) && !FREE[s]), `${f}, ${w}: lost ${h0.filter((s) => !h.includes(s))}`);
      ok(!h.some((s) => !h0.includes(s) && s !== NEW[w]), `${f}, ${w}: gained ${h.filter((s) => !h0.includes(s))}`);
    }
  }
  // a missing piece must not make the engine read the wrong bytes: nothing new may appear besides loss
  for (const f of plain) {
    const b = read(f);
    const h0 = hits(await run(b));
    const h = hits(await run(cut(b, 37, (l) => (l.length < 4 ? l : l.filter((p, i) => i !== 2)))));
    n++;
    const g = h.filter((s) => !h0.includes(s) && !/^(cap-lost|tcp-ooo)$/.test(s));
    ok(!g.length, `${f}, one piece missing: gained ${g}`);
  }

  // 2. files damaged in known ways
  const b = read('http-500.pcap');
  const { h, a } = packets(b);
  const N = a.length;
  const g = ng(b);
  const at = (k) => 24 + a.slice(0, k).reduce((s, p) => s + 16 + p.d.length, 0);
  let d = 0;
  const see = async (m, x, f) => {
    d++;
    try {
      const r = await run(x);
      ok(
        f(r),
        m + ': ' + JSON.stringify({ n: r.P.length, dmg: r.cap.dmg, cut: r.cap.cut, trunc: r.cap.trunc, hits: hits(r) }),
      );
    } catch (e) {
      ok(false, m + ': ' + e.message);
    }
  };
  const hurt = (x, o, v) => {
    x = Buffer.from(x);
    v.copy(x, o);
    return x;
  };
  const blocks = (x) => {
    const o = [];
    for (let q = 0; q < x.length; q += x.readUInt32LE(q + 4)) o.push(q);
    return o;
  };
  const B = blocks(g);
  await see(
    'pcap, impossible size in the middle',
    hurt(b, at(N >> 1) + 8, Buffer.alloc(8, 255)),
    (r) => r.P.length >= N - 2 && r.cap.dmg > 0,
  );
  await see(
    'pcap, 300 lost bytes written over',
    Buffer.concat([b.subarray(0, at(3)), Buffer.alloc(300, 0xee), b.subarray(at(4))]),
    (r) => r.P.length >= N - 3 && r.cap.dmg > 0,
  );
  await see(
    'pcapng, impossible size in the middle',
    hurt(g, B[B.length >> 1] + 4, le(0xfffffff0)),
    (r) => r.P.length >= N - 2 && r.cap.dmg > 0,
  );
  await see('pcapng, size zero', hurt(g, B[B.length >> 1] + 4, le(0)), (r) => r.P.length >= N - 2);
  await see(
    'pcapng, empty packet block at the end',
    Buffer.concat([g, block(6, Buffer.alloc(0))]),
    (r) => r.P.length === N,
  );
  await see(
    'pcapng, short interface block',
    Buffer.concat([g, block(1, Buffer.alloc(0)), block(5, Buffer.alloc(2))]),
    (r) => r.P.length === N,
  );
  await see(
    'pcapng, short time offset option',
    Buffer.concat([
      g.subarray(0, B[1]),
      block(
        1,
        Buffer.concat([
          le(h.readUInt32LE(20), 2),
          le(0, 2),
          le(0),
          le(14, 2),
          le(2, 2),
          le(1),
          le(9, 2),
          le(1, 2),
          Buffer.from([6, 0, 0, 0]),
          le(0),
        ]),
      ),
      g.subarray(B[2]),
    ]),
    (r) => r.P.length === N,
  );
  const pg = packets(read('ping-loss.pcap'));
  await see(
    'ping cut before its number',
    write(
      pg.h,
      pg.a.map((p) => ({ ...p, d: p.d.subarray(0, 38) })),
    ),
    (r) =>
      r.P.length === pg.a.length &&
      !r.P.some((p) => /undefined/.test(Engine.info(p))) &&
      !hits(r).some((s) => /^ping/.test(s)),
  );
  const z = zlib.gzipSync(Buffer.concat([h, ...Array(40).fill(b.subarray(24))]));
  await see('gzip cut in half', z.subarray(0, z.length >> 1), (r) => r.P.length > 0 && (r.cap.cut || r.cap.trunc));
  for (const [m, x] of [
    ['empty', Buffer.alloc(0)],
    ['only the header', h],
    ['noise', Buffer.alloc(4000, 0x5a)],
    ['image', Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), Buffer.alloc(500, 7)])],
  ]) {
    d++;
    const e = await fails(x);
    ok(/^err\./.test(e), m + ': expected a clear refusal, got "' + e + '"');
  }

  // 3. the result survives the trip between threads, in pieces
  const flat = (v, k) =>
    v instanceof Map ? { M: [...v] } : v instanceof Set ? { S: [...v] } : v === undefined ? null : v;
  for (const f of ['office-incident', 'intrusion-exercise']) {
    const x = fs.readFileSync(path.join(__dirname, '..', 'examples', f + '.pcap'));
    const want = JSON.stringify(await run(x), flat);
    const take = Job.unpacker();
    let r = null;
    for (const m of Job.pack(await run(x))) r = take(structuredClone(m));
    ok(r && JSON.stringify(r, flat) === want, f + ': changed on the way between threads');
  }

  // 4. packets kept in columns: the order of time, a limit on packets and a limit on the memory of conversations
  {
    const x = packets(fs.readFileSync(path.join(__dirname, '..', 'examples', 'office-incident.pcap')));
    const P = (await Engine.decode(write(x.h, x.a))).pkts;
    const mix = x.a.map((p, i) => x.a[(i * 7919) % x.a.length]);
    const Q = (await Engine.decode(write(x.h, mix))).pkts;
    let same = x.a.length === Q.length;
    let up = true;
    for (let i = 0; i < Q.length; i++) {
      const a = P.at(i);
      const b = Q.at(i);
      if (Math.abs(a.t - b.t) > 2e-6) same = false;
      if (i && (Q.at(i - 1).t > b.t || (Q.at(i - 1).t === b.t && Q.at(i - 1).i > b.i))) up = false;
      const m = mix[b.i - 1];
      if (m.len !== b.len) same = false;
    }
    ok(same && up, 'a shuffled file is put back in order');
    ok(
      P.at(-1) === undefined && P.at(P.length) === undefined && [...P].length === P.length,
      'nothing before the first or after the last',
    );
    const syn = (i) => {
      const d = Buffer.alloc(54);
      d.writeUInt16BE(0x800, 12);
      d[14] = 0x45;
      d.writeUInt16BE(40, 16);
      d[22] = 64;
      d[23] = 6;
      d.writeUInt32BE(0x0b000000 + i, 26);
      d.writeUInt32BE(0x0a000005, 30);
      d.writeUInt16BE(5000, 34);
      d.writeUInt16BE(443, 36);
      d.writeUInt32BE(i, 38);
      d[46] = 0x50;
      d[47] = 2;
      return { t: 1e9 + i / 1000, len: 54, d };
    };
    const flood = write(
      x.h,
      Array.from({ length: 5000 }, (_, i) => syn(i)),
    );
    const c = await Engine.decode(flood, null, false, { mem: 1600 * 2000 });
    ok(
      c.cut && c.pkts.length >= 2000 && c.pkts.length < 2100 && c.pkts.length + c.more.n === 5000,
      'an attack stops at the memory limit, and the rest is counted: ' + c.pkts.length,
    );
    const m = await Engine.decode(flood, null, false, { max: 1234 });
    ok(m.pkts.length === 1234 && m.more.n === 3766, 'the limit of packets');
    ok(!(await Engine.decode(flood)).cut && Engine.MAXPK === 6e6, 'no limit is reached by a small file');
  }
  console.log(
    `${n} rewritten conversations, ${d} damaged files, 2 trips between threads: ${bad ? bad + ' failures' : 'all good'}`,
  );
  process.exit(bad ? 1 : 0);
})();
