// node tests/quic.js  (needs Python with cryptography, scapy and aioquic)
// Boss Mode over UDP: real QUIC and HTTP/3, made by aioquic with new keys on each run, opened with the right keys, with the wrong ones, and with packets lost, late, repeated, cut and damaged.
const { Engine: E, I18N } = require('./load.js');
const C = require('./pcap.js');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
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
  ok(JSON.stringify(a) === JSON.stringify(b), m + ': ' + JSON.stringify(a) + ' instead of ' + JSON.stringify(b));
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-quic-'));
const HERE = path.join(__dirname, '..', 'examples');
execFileSync('python3', [path.join(__dirname, 'quic.py'), T], { stdio: ['ignore', 'ignore', 'inherit'] });
const rd = (f) => fs.readFileSync(path.join(T, f));
const cap = rd('http3-exercise.pcap');
const keys = rd('http3-exercise.keys').toString();
const run = async (b, text) => {
  const r = E.analyze(await E.decode(new Uint8Array(b), null, true, text === undefined ? {} : { boss: { text } }));
  r.src = b;
  return r;
};
const tls = (r) => r.C.filter((c) => c.tk);
const st = (r) => {
  const o = {};
  for (const c of tls(r)) o[c.tk.s] = (o[c.tk.s] || 0) + 1;
  return o;
};
const sigs = (r) => r.D.map((d) => d.sig).sort();
const badR = (r) => tls(r).reduce((s, c) => s + c.tk.bad, 0);
const msgs = (r) =>
  Array.from(r.P, (p) => (p.more || []).filter((a) => a.k === 'http'))
    .flat()
    .map((a) => (a.me ? a.me + ' ' + a.url : a.st + ''))
    .sort()
    .join('\n');
const say = (r, L, text) =>
  E.reveal(
    new Uint8Array(r.src),
    r.cap,
    L.flatMap((c) => c.pk)
      .map((i) => r.P.at(i).i)
      .sort((a, b) => a - b),
    { text },
  );
const ALL = ['app-slow', 'exe-http', 'http-503', 'http-auth', 'tls-exp', 'web-attack', 'web-brute'];
const FULL = { open: 40, nokey: 2 };
(async () => {
  // the exercise
  const out = await run(cap);
  eq([sigs(out), tls(out).length], [[], 0], 'from the outside, nothing is wrong');
  const r = await run(cap, keys);
  const all = msgs(r);
  eq([st(r), badR(r), r.notes[0]], [FULL, 0, ['bm.note', { n: 40, m: 42 }]], 'the key log opens what it has');
  eq(sigs(r), ALL, 'and the faults appear');
  ok(
    tls(r)
      .filter((c) => c.tk.s === 'nokey')
      .every((c) => c.sni === 'bank.example.com'),
    'the bank stays closed, but its name is read',
  );
  {
    const a = await run(
      fs.readFileSync(path.join(HERE, 'http3-exercise.pcap')),
      fs.readFileSync(path.join(HERE, 'http3-exercise.keys'), 'utf8'),
    );
    eq([st(a), sigs(a)], [FULL, ALL], 'the pair kept in examples');
    eq(
      st(await run(cap, fs.readFileSync(path.join(HERE, 'http3-exercise.keys'), 'utf8'))),
      { nokey: 41, mid: 1 },
      'keys of another moment',
    );
  }
  {
    const w = await run(
      cap,
      keys.replace(/^(\S+ \S+ )(..)/gm, (x, a, b) => a + (b === '00' ? '01' : '00')),
    );
    eq([st(w).bad >= 39, sigs(w)], [true, []], 'secrets that do not fit');
    eq(msgs(w), '', 'and no wrong text');
  }
  {
    const s = (D) => E.txt(r.D.find((d) => d.sig === D));
    ok(
      /5\.\d+ s \(GET \/reports/.test(s('app-slow').w) && / 10 ms/.test(s('app-slow').w),
      'the wait and the network: ' + s('app-slow').w,
    );
    ok(/updater\.exe/.test(s('exe-http').w), 'the program');
    ok(/^POST \/login|24/.test(s('http-auth').w), 'the denials');
  }
  // a client that changes its address: one connection, two conversations, and the second one needs the packets of the first
  {
    const L = tls(r).filter((c) => c.tk.cn && tls(r).some((x) => x !== c && x.tk.cn === c.tk.cn));
    eq(
      [L.length, L.map((c) => c.a.startsWith('10.40.9.')), L[1].req.url],
      [2, [false, true], '/orders/4412/note'],
      'change of address',
    );
    eq(
      (await say(r, L, keys)).filter((m) => !m.d).map((m) => m.line),
      ['GET /', 'GET /cart', 'GET /orders/4412', 'POST /orders/4412/note'],
      'read as one',
    );
  }
  // what was said
  {
    const c = tls(r).find((c) => (c.req && c.req.url === '/login') || c.a === '10.40.1.77');
    const L = await say(r, [c], keys);
    eq(
      [L.length, L[0].line, L[1].line, L[0].sid === L[1].sid],
      [54, 'POST /login', '401', true],
      'questions and answers',
    );
    const b = await E.bodyOf(L[0]);
    ok(/password=guess000/.test(b.t) && !/guess000/.test(E.masked(b.t)), 'the password can be covered');
  }
  // packets lost, late, repeated, and answers written before the question
  const { h, a } = C.packets(cap);
  const udp = a
    .map((p, i) => i)
    .filter((i) => a[i].d[23] === 17 && (a[i].d.readUInt16BE(34) === 443 || a[i].d.readUInt16BE(36) === 443));
  {
    const b = [...a];
    for (let k = 0; k + 1 < udp.length; k += 3) {
      const i = udp[k];
      const j = udp[k + 1];
      [b[i], b[j]] = [
        { ...b[j], t: b[i].t },
        { ...b[i], t: b[j].t },
      ];
    }
    const x = await run(C.write(h, b), keys);
    eq([st(x), badR(x), msgs(x) === all], [FULL, 0, true], 'out of order');
  }
  {
    const b = a.flatMap((p, i) => (i % 2 ? [p] : [p, p]));
    const x = await run(C.write(h, b), keys);
    eq([st(x), badR(x), msgs(x) === all], [FULL, 0, true], 'repeated');
  }
  {
    const big = r.P.filter ? r.C.find((c) => c.sni === 'get.update-tools.example') : 0;
    const L = big.pk.map((i) => r.P.at(i)).filter((p) => p.dir === 1 && p.pl > 1100);
    const gone = new Set([L[20].i, L[21].i, L[30].i]);
    const x = await run(
      C.write(
        h,
        a.filter((p, i) => !gone.has(i + 1)),
      ),
      keys,
    );
    const c = x.C.find((c) => c.sni === big.sni);
    ok(c.tk.s === 'open' && c.tk.dn < big.tk.dn && c.tk.dn > big.tk.dn * 0.8, 'pieces of a download lost');
    eq(sigs(x), ALL, 'and the findings stay');
    const m = (await say(x, [c], keys)).find((m) => m.d);
    ok(m.size === big.tk.dn || (m.size > 60000 && m.body.length < m.size), 'the message says how much of it is shown');
  }
  {
    const x = await run(
      C.write(
        h,
        a.filter((p, i) => !udp.includes(i) || i % 11),
      ),
      keys,
    );
    const s = st(x);
    const A = new Set(all.split('\n'));
    ok(s.open > 25 && badR(x) === 0, '1 in 11 lost: ' + JSON.stringify(s));
    ok(
      msgs(x)
        .split('\n')
        .every((m) => A.has(m)),
      'nothing is read that was not said',
    );
  }
  {
    const t = a[0].t + 60;
    const x = await run(
      C.write(
        h,
        a.filter((p) => p.t > t),
      ),
      keys,
    );
    ok(
      st(x).open > 15 && Object.keys(st(x)).every((k) => ['open', 'nokey', 'mid', 'half'].includes(k)),
      'capture that starts in the middle: ' + JSON.stringify(st(x)),
    );
  }
  {
    const c = r.C.find((c) => c.sni === 'get.update-tools.example');
    const F = new Set(c.pk.map((i) => r.P.at(i).i));
    const x = await run(C.write(h, a.filter((p, i) => F.has(i + 1)).slice(6)), keys);
    eq(st(x), { mid: 1 }, 'without its first packets, it says why');
  }
  {
    const x = await run(
      C.write(
        h,
        a.map((p) => ({ ...p, d: p.d.subarray(0, 200) })),
      ),
      keys,
    );
    eq(
      [Object.keys(st(x)).includes('bad'), sigs(x).filter((s) => s !== 'app-slow').length],
      [false, 0],
      'packets cut short: ' + JSON.stringify(st(x)),
    );
  }
  // each way of speaking QUIC
  {
    const b = rd('quic-kinds.pcap');
    const k = rd('quic-kinds.keys').toString();
    const x = await run(b, k);
    const L = tls(x);
    const by = (s) => L.find((c) => c.sni === s + '.example.com');
    eq([L.filter((c) => c.tk.s !== 'open').map((c) => c.sni), badR(x)], [[], 0], 'all of them open');
    for (const v of ['v1', 'v2']) {
      for (const [s, name] of [
        ['aes128', 'AES-128-GCM'],
        ['aes256', 'AES-256-GCM'],
        ['chacha', 'ChaCha20-Poly1305'],
      ]) {
        const c = by(s + '.' + v);
        eq([c.tk.q, E.suiteName(c.tk.cs)], [v, name], 'version and cipher');
      }
    }
    for (const c of L.filter((c) => /aes|chacha|port|agreed|retry/.test(c.sni))) {
      const M = await say(x, [c], k);
      eq(
        [M.map((m) => m.line), M.map((m) => m.size)],
        [
          ['GET /of/' + c.sni, '200', 'POST /up', '201'],
          [0, 36003 + c.sni.length, 42000, 8],
        ],
        c.sni,
      );
    }
    eq([by('port').port, by('agreed').tk.q], [4433, 'v2'], 'another port, and a version agreed on the way');
    eq(
      (await say(x, [by('raw')], k)).map((m) => [m.d, m.line, Buffer.from(m.body).toString()]),
      [
        [0, '', 'GET /raw\r\n'],
        [1, '', 'raw answer'],
      ],
      'not HTTP/3: shown as it came',
    );
    ok(
      by('closed').pk.some((i) => /H3_/.test(E.info(x.P.at(i)))),
      'the reason of the end',
    );
    ok(
      /GET \/first[\s\S]*GET \/k3[\s\S]*GET \/second/.test(msgs(x)),
      'the same addresses twice, and four changes of keys',
    );
    const { h: H, a: B } = C.packets(b);
    const g = [];
    for (let i = 0; i < B.length; i++) {
      g.push(B[i]);
      if (i % 4 === 0) g.push(B[i]);
    }
    const y = await run(C.write(H, g), k);
    eq([badR(y), msgs(y) === msgs(x)], [0, true], 'repeated, all of them');
  }
  eq(st(await run(rd('quic-other.pcap'), keys)), { qver: 1 }, 'an old draft');
  // the files that crossed, and each one downloaded
  {
    const b = new Uint8Array(rd('quic-files.pcap'));
    const o = { boss: { text: rd('quic-files.keys').toString() } };
    const H = JSON.parse(rd('quic-files.json'));
    const crypto = require('crypto');
    const sha = async (x) =>
      crypto
        .createHash('sha256')
        .update(Buffer.from(await x.arrayBuffer()))
        .digest('hex');
    const look = async (b) => (await E.filesOf(b, o)).list.filter((f) => f.top);
    const L = await look(b);
    const W = [
      ['setup.exe', 'ok', H.exe],
      ['packed.exe', 'ok', H.exe],
      ['pieces.exe', 'ok', H.exe],
      ['plan.pdf', 'ok', H.pdf],
      ['moved.pdf', 'ok', H.pdf],
      ['half.exe', 'cut', ''],
    ];
    eq(
      L.map((f) => [f.name, f.st, f.sha]),
      W,
      'files of HTTP/3',
    );
    eq(
      [(await E.filesOf(b, {})).list.length, L[0].p, L[0].tls, L[0].host, L[3].up, new Set(L.map((f) => f.key)).size],
      [0, 'h3', 1, 'files.example.com', 1, 6],
      'what is said of them',
    );
    for (const f of L.filter((f) => f.sha)) {
      const g = await E.takeFiles(b, o, [f], null);
      eq([g.bad, g.blob && (await sha(g.blob))], [[], f.sha], 'downloaded ' + f.name);
    }
    {
      const g = await E.takeFiles(
        b,
        o,
        L.filter((f) => f.sha),
        { pass: 'infected' },
      );
      eq([g.bad.length, g.blob.size > 200000], [0, true], 'all in one .zip');
    }
    const { h: H2, a: A } = C.packets(Buffer.from(b));
    const late = [...A];
    for (let i = 1; i + 2 < late.length; i += 3) {
      [late[i], late[i + 1]] = [
        { ...late[i + 1], t: late[i].t },
        { ...late[i], t: late[i + 1].t },
      ];
    }
    eq(
      (
        await look(
          new Uint8Array(
            C.write(
              H2,
              late.flatMap((p, i) => (i % 4 ? [p] : [p, p])),
            ),
          ),
        )
      )
        .map((f) => [f.name, f.st, f.sha])
        .sort(),
      [...W].sort(),
      'late and repeated',
    );
    const big = A.map((p, i) => i).filter((i) => A[i].d.length > 1200 && A[i].d.readUInt16BE(34) === 443);
    const lost = await look(
      new Uint8Array(
        C.write(
          H2,
          A.filter((p, i) => i !== big[12]),
        ),
      ),
    );
    eq(
      lost.slice(0, 2).map((f) => [f.name, f.st, f.sha]),
      [['setup.exe', 'cut', ''], W[1]],
      'a lost packet is said, and there is no hash',
    );
    const x = (await E.filesOf(new Uint8Array(cap), { boss: { text: keys } })).list;
    ok(
      x.length > 40 &&
        x.some((f) => f.name === 'updater.exe' && f.st === 'ok' && f.size === 63081) &&
        x.filter((f) => f.name === 'photo.jpg' && f.st === 'ok').length === 3,
      'the files of the exercise: ' +
        x.length +
        ' ' +
        JSON.stringify(x.filter((f) => f.top).map((f) => [f.name, f.size, f.st])),
    );
  }
  // damaged at random, with the keys: never an error
  {
    let s = 9;
    const rnd = (m) => (s = (s * 1103515245 + 12345) & 0x7fffffff) % m;
    const k = rd('quic-kinds.keys').toString() + keys;
    const two = [cap, rd('quic-kinds.pcap')];
    for (let q = 0; q < 30; q++) {
      const b = Buffer.from(two[q & 1]);
      for (let j = 0; j < 60; j++) b[24 + rnd(b.length - 24)] = rnd(256);
      try {
        await run(b, k);
        await E.filesOf(new Uint8Array(b), { boss: { text: k } });
      } catch (e) {
        if (!/^err\./.test(e.message)) {
          ok(false, 'damaged ' + q + ': ' + e.stack);
          break;
        }
      }
    }
    ok(true, 'damaged');
  }
  for (const l of ['en', 'pt', 'es']) {
    I18N.lang = l;
    ok(
      r.D.every((d) => {
        const x = E.txt(d);
        return x.t && !/[{}]/.test(x.t + x.w);
      }),
      'texts ' + l,
    );
  }
  fs.rmSync(T, { recursive: true, force: true });
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
