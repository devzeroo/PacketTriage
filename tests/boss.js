// node tests/boss.js  (needs Python with cryptography and scapy, as tests/plant.py)
// Boss Mode: real TLS, made by OpenSSL with new keys on each run, opened with the right keys, with the wrong ones, and with packets lost, late, repeated and damaged.
const { Engine: E, I18N, Job } = require('./load.js');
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
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-boss-'));
execFileSync('python3', [path.join(__dirname, '..', 'examples', 'boss.py'), T], { stdio: 'ignore' });
const rd = (f) => fs.readFileSync(path.join(T, f));
const cap = rd('boss-mode-exercise.pcap');
const keys = rd('boss-mode-exercise.keys').toString();
const pem = rd('payroll-private-key.pem').toString();
const HERE = path.join(__dirname, '..', 'examples');
const run = async (b, text, own) =>
  E.analyze(await E.decode(new Uint8Array(b), null, true, text === undefined ? {} : { boss: { text, own } }));
const tls = (r) => r.C.filter((c) => c.tk);
const st = (r) => {
  const o = {};
  for (const c of tls(r)) o[c.tk.s] = (o[c.tk.s] || 0) + 1;
  return o;
};
const sigs = (r) => r.D.map((d) => d.sig).sort();
const badR = (r) => tls(r).reduce((s, c) => s + c.tk.bad, 0);
const ALL = ['exe-http', 'http-500', 'http-503', 'http-auth', 'ldap-auth', 'tls-exp', 'web-attack', 'web-brute'];
const say = (r, c, text) =>
  E.reveal(
    new Uint8Array(r.src),
    r.cap,
    c.pk.map((i) => r.P.at(i).i),
    { text },
  );
(async () => {
  // the exercise
  const out = await run(cap);
  eq([sigs(out), tls(out).length, !!out.cap.boss], [[], 0, false], 'from the outside, nothing is wrong');
  const r = await run(cap, keys);
  r.src = cap;
  eq([st(r), badR(r)], [{ open: 76, nokey: 3 }, 0], 'the key log opens what it has');
  eq(sigs(r), ALL, 'and the faults appear');
  ok(
    tls(r)
      .filter((c) => c.tk.s === 'nokey')
      .every((c) => c.sni === 'bank.example.com'),
    'the bank stays closed',
  );
  eq(r.notes[0], ['bm.note', { n: 76, m: 79 }], 'the report says it');
  eq(
    [...new Set(tls(r).map((c) => E.suiteName(c.tk.cs)))].sort(),
    ['AES-128-CBC', 'AES-128-GCM', 'AES-256-GCM', 'ChaCha20-Poly1305'],
    'ciphers',
  );
  {
    const p = await run(cap, pem);
    eq(
      [
        st(p),
        tls(p)
          .filter((c) => c.tk.s === 'open')
          .every((c) => c.sni === 'payroll.example.local' && c.tk.by === 'rsa'),
      ],
      [{ pfs: 51, nokey: 24, open: 4 }, true],
      'the private key opens only its server, and never forward secrecy',
    );
  }
  {
    const a = await run(
      fs.readFileSync(path.join(HERE, 'boss-mode-exercise.pcap')),
      fs.readFileSync(path.join(HERE, 'boss-mode-exercise.keys'), 'utf8'),
    );
    eq([st(a), sigs(a)], [{ open: 76, nokey: 3 }, ALL], 'the pair kept in examples');
    eq(
      st(await run(cap, fs.readFileSync(path.join(HERE, 'boss-mode-exercise.keys'), 'utf8'))),
      { nokey: 79 },
      'keys of another capture open nothing',
    );
  }
  // wrong secrets: said, and never a wrong text
  {
    const w = await run(
      cap,
      keys.replace(/^(\S+ \S+ )(..)/gm, (x, a, b) => a + (b === '00' ? '01' : '00')),
    );
    eq([st(w), sigs(w)], [{ bad: 76, nokey: 3 }, []], 'secrets that do not fit');
  }
  // keys inside the file
  {
    const s = Buffer.from(keys);
    const g = C.ng(cap);
    const at = g.readUInt32LE(4);
    const d = Buffer.concat([
      g.subarray(0, at),
      C.block(10, Buffer.concat([C.le(0x544c534b), C.le(s.length), s])),
      g.subarray(at),
    ]);
    eq(st(await run(d, '', true)), { open: 76, nokey: 3 }, 'pcapng that carries its keys');
    eq(st(await run(d, '', false)), { nokey: 79 }, 'only when asked');
    ok((await run(d)).cap.dsb.includes('CLIENT_'), 'the page knows they are there');
  }
  // lost, late and repeated packets
  const { h, a } = C.packets(cap);
  const tcp = a.map((p, i) => i).filter((i) => a[i].d[23] === 6 && a[i].d.length > 500);
  {
    const b = [...a];
    for (let k = 0; k < tcp.length; k += 5) {
      const i = tcp[k];
      if (i + 1 < b.length && b[i + 1].d[23] === 6) {
        [b[i], b[i + 1]] = [
          { ...b[i + 1], t: b[i].t },
          { ...b[i], t: b[i + 1].t },
        ];
      }
    }
    const x = await run(C.write(h, b), keys);
    eq([st(x), badR(x)], [{ open: 76, nokey: 3 }, 0], 'out of order');
  }
  // a mirror port can write the answer before the question: each handshake message changes places with what the other side said before it
  {
    const pay = (d) => {
      const ip = 14;
      const l4 = ip + (d[ip] & 15) * 4;
      const o = l4 + (d[l4 + 12] >> 4) * 4;
      return d[23] === 6 ? d.subarray(o, ip + d.readUInt16BE(ip + 2)) : d.subarray(0, 0);
    };
    const side = (d) => d.subarray(26, 34).toString('hex') + d.subarray(34, 38).toString('hex');
    const back = (d) =>
      d.subarray(30, 34).toString('hex') +
      d.subarray(26, 30).toString('hex') +
      d.subarray(36, 38).toString('hex') +
      d.subarray(34, 36).toString('hex');
    for (const [say, text, want] of [
      ['with the key log', keys, { open: 76, nokey: 3 }],
      ['with the private key', pem, { pfs: 51, nokey: 24, open: 4 }],
    ]) {
      for (const first of [2, 16]) {
        const b = [...a];
        const last = new Map();
        let moved = 0;
        a.forEach((p, i) => {
          const x = pay(p.d);
          if (!x.length) return;
          const j = last.get(back(p.d));
          if (x[0] === 22 && x[1] === 3 && x[5] === first && j !== undefined) {
            [b[j], b[i]] = [
              { ...b[i], t: b[j].t },
              { ...b[j], t: b[i].t },
            ];
            moved++;
          }
          last.set(side(p.d), i);
        });
        const x = await run(C.write(h, b), text);
        ok(moved >= 4, 'handshakes out of order: ' + moved);
        eq(
          [st(x), badR(x)],
          [want, 0],
          (first === 2 ? 'the server answers first, ' : 'the client answers first, ') + say,
        );
      }
    }
  }
  {
    const b = [];
    a.forEach((p, i) => {
      b.push(p);
      if (tcp.includes(i) && i % 3 === 0) b.push(p);
    });
    const x = await run(C.write(h, b), keys);
    eq([st(x), badR(x)], [{ open: 76, nokey: 3 }, 0], 'repeated');
  }
  {
    const data = tcp.filter((i) => a[i].d.length > 1400);
    const drop = new Set(data.filter((i, k) => k % 9 === 4));
    const x = await run(
      C.write(
        h,
        a.filter((p, i) => !drop.has(i)),
      ),
      keys,
    );
    const s = st(x);
    ok(drop.size > 5 && s.open >= 60, 'lost packets do not close the rest: ' + JSON.stringify(s));
  }
  {
    const big = r.C.find((c) => c.sni === 'cdn.update-tools.example');
    const pk = big.pk.map((i) => r.P.at(i)).filter((p) => p.pl > 1400);
    const gone = pk[Math.floor(pk.length / 2)].i;
    const x = await run(
      C.write(
        h,
        a.filter((p, i) => i + 1 !== gone),
      ),
      keys,
    );
    const c = x.C.find((c) => c.sni === big.sni);
    ok(
      c.tk.s === 'open' && c.tk.dn > big.tk.dn * 0.6 && c.tk.dn < big.tk.dn,
      'reading goes on after a hole: ' + c.tk.dn + ' of ' + big.tk.dn,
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
      Object.keys(st(x)).every((k) => ['open', 'nokey', 'mid', 'half'].includes(k)),
      'capture that starts in the middle: ' + JSON.stringify(st(x)),
    );
  }
  // what was said
  {
    const c = r.C.find((c) => c.req && c.sni === 'erp.example.local' && c.req.url === '/login');
    const L = await say(r, c, keys);
    eq([L.length, L[0].line, L[1].line.slice(0, 3)], [48, 'POST /login', '401'], 'requests and answers, in pairs');
    const b = await E.bodyOf(L[0]);
    ok(/password=guess000/.test(b.t) && !/guess000/.test(E.masked(b.t)), 'the password is covered');
    eq(
      [E.masked('Bearer abc.def', 'authorization'), E.masked('a=1; sid=9', 'cookie'), E.masked('text/html', 'accept')],
      ['Bearer •••', '•••', 'text/html'],
      'headers',
    );
    ok(!/zzz/.test(E.masked('{"user":"a","access_token":"zzz"}')), 'token in JSON');
  }
  {
    const c = r.C.find((c) => c.sni === 'api.example.local' && c.tk.s === 'open');
    const L = await say(r, c, keys);
    ok(
      L.some((m) => /^GET \/v2\//.test(m.line) && m.sid === 1) && L.some((m) => m.d && /^(200|503)$/.test(m.line)),
      'HTTP/2',
    );
  }
  {
    const c = tls(r).find((c) => c.sni === 'bank.example.com');
    eq((await say(r, c, keys)).length, 0, 'a closed one says nothing');
  }
  // what is not a key
  const k = (s) => {
    const x = E.readKeys(s);
    return [x.log.size, x.rsa.length, x.bad];
  };
  eq(
    [k(''), k('hello\nCLIENT_RANDOM 12 34')],
    [
      [0, 0, []],
      [0, 0, []],
    ],
    'text that is not a key',
  );
  {
    const { generateKeyPairSync: g } = require('crypto');
    const P = (t, o = {}) =>
      g(t, t === 'rsa' ? { modulusLength: 2048 } : { namedCurve: 'P-256' }).privateKey.export({
        format: 'pem',
        type: 'pkcs8',
        ...o,
      });
    eq(
      [
        k(P('rsa')),
        k(P('rsa', { type: 'pkcs1' })),
        k(P('ec')),
        k(P('rsa', { cipher: 'aes-128-cbc', passphrase: 'x' })),
      ],
      [
        [0, 1, []],
        [0, 1, []],
        [0, 0, ['ec']],
        [0, 0, ['locked']],
      ],
      'kinds of private key',
    );
  }
  // damaged at random, with the keys: never an error
  {
    let s = 9;
    const rnd = (m) => (s = (s * 1103515245 + 12345) & 0x7fffffff) % m;
    for (let q = 0; q < 40; q++) {
      const b = Buffer.from(cap);
      for (let j = 0; j < 60; j++) b[24 + rnd(b.length - 24)] = rnd(256);
      try {
        await E.analyze(await E.decode(new Uint8Array(b), null, false, { boss: { text: keys + pem } }));
      } catch (e) {
        if (!/^err\./.test(e.message)) ok(false, 'damaged ' + q + ': ' + e.stack);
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
