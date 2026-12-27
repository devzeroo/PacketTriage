// node tests/strings.js
// Strings: every text of a capture. Conversations written here, with a known answer for each one.
const { Engine: E } = require('./load.js');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const { B, U, b64, L, talk, dgram, cap, exercise } = require('./content-case.js');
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
const all = (a) => E.stringsIn(cap(a), {});
const of = (r, s) => r.L.find((g) => g.s === s);
const shown = (s, h) => h.reduceRight((t, [a, b]) => t.slice(0, a) + '***' + t.slice(b), s);
const wide = (s) => Buffer.from(s, 'utf16le');
// bytes with a known seed, so that the noise is the same in every run
const noise = (n, k) =>
  crypto
    .createCipheriv('aes-128-ctr', crypto.createHash('md5').update(k).digest(), Buffer.alloc(16))
    .update(Buffer.alloc(n));

(async () => {
  // the same texts, however the packets were cut
  for (const cut of [1400, 1, 7]) {
    const m = ', packets of ' + cut;
    const r = await all([
      ...talk(
        9000,
        [
          L('first line of text'),
          L('maçã com açúcar', 0),
          [1, B(noise(40, 'a'), Buffer.from([0]), 'inside bytes', Buffer.from([0]), noise(40, 'b'))],
          [0, B(Buffer.from([0, 0]), wide('C:\\Users\\ana\\plan.xlsx'), Buffer.from([0, 0]))],
          L('first line of text'),
        ].map(([w, d]) => [w, Buffer.isBuffer(d) ? d : U(d)]),
        { cut },
      ),
    ]);
    const a = of(r, 'first line of text');
    eq(a && [a.n, a.nc, a.c.length], [2, 1, 2], 'one line for the same text' + m);
    ok(of(r, 'maçã com açúcar'), 'UTF-8' + m);
    ok(of(r, 'inside bytes'), 'between zeros' + m);
    const w = of(r, 'C:\\Users\\ana\\plan.xlsx');
    ok(w && w.v & 128 && w.k.includes('path'), 'UTF-16' + m);
  }
  // in several conversations, with the first packet of each one
  {
    const r = await all([
      ...talk(9000, [L('hello from here')], { c: '10.0.0.5' }),
      ...talk(9000, [L('hello from here')], { c: '10.0.0.6' }),
      dgram('10.0.0.7', 5000, '10.0.0.1', 9999, U('hello from here')),
    ]);
    const g = of(r, 'hello from here');
    eq([g.n, g.nc], [3, 3], 'three conversations');
    eq(
      g.c.filter((v, i) => !(i & 1)).map((i) => r.convs[i >> 1].a),
      ['10.0.0.5', '10.0.0.6', '10.0.0.7'],
      'who said it',
    );
    ok(g.c[1] === g.i && g.c[3] > g.c[1] && g.c[5] > g.c[3], 'the packet of each one');
  }
  // the kinds
  {
    const T = {
      'see https://portal.example.com/login now': ['url'],
      'GET /a.html HTTP/1.1': ['url'],
      'Write to ana.lima@example.com today': ['mail'],
      'the gateway is 10.1.2.3 for now': ['ip'],
      'Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36': [],
      'the server 2001:db8::15 answered': ['ip'],
      'it happened at 12:30:45 today': [],
      '\\\\files01\\finance\\payroll.xlsx': ['path'],
      'cat /etc/passwd': ['path'],
      'powershell -nop -w hidden': ['cmd'],
      'net user admin2 /add': ['cmd'],
      'id=1 UNION SELECT user, pass FROM users': ['cmd'],
      'the command of the ship': [],
      'portal.example.com': ['dom'],
      'jquery.min.js': [],
      'an ordinary sentence': [],
    };
    const r = await all(
      talk(
        9000,
        Object.keys(T).map((s) => L(s)),
      ),
    );
    for (const s in T) {
      const g = of(r, s);
      eq(g && g.k, T[s], 'the kind of ' + s);
    }
  }
  // base64: the text, the UTF-16 of PowerShell, a file, and what only looks like it
  {
    const ps = Buffer.from('IEX (New-Object Net.WebClient)', 'utf16le').toString('base64');
    const pic = b64(B(Buffer.from('89504e470d0a1a0a', 'hex'), noise(3000, 'png')).toString('latin1'));
    const lines = pic.match(/.{1,76}/g);
    const r = await all(
      talk(9000, [
        L('data=' + b64('a message inside, in base64')),
        L('powershell -enc ' + ps),
        ...lines.map((x) => L(x)),
        L('applicationconfigurationmanager'),
        L('da39a3ee5e6b4b0d3255bfef95601890afd80709'),
      ]),
    );
    eq(of(r, 'data=' + b64('a message inside, in base64')).d[0].t, 'a message inside, in base64', 'decoded');
    const g = of(r, 'powershell -enc ' + ps);
    eq([g.d[0].t, g.k], ['IEX (New-Object Net.WebClient)', ['cmd', 'b64']], 'what PowerShell runs');
    const f = r.L.filter((g) => g.d.some((d) => d.f === 'png'));
    eq([f.length, f[0].len, r.L.length], [1, pic.length, 5], 'the lines of a file are one text');
    ok(!of(r, 'applicationconfigurationmanager').d.length, 'a long word is not base64');
    ok(!of(r, 'da39a3ee5e6b4b0d3255bfef95601890afd80709').d.length, 'a hash is not base64');
  }
  // what has to be covered
  {
    const S = [
      'Ver4o#26',
      'tok-81723',
      'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbmEifQ.c2lnbmF0dXJl',
      'k33p-this',
      'MIIabcdef0123',
    ];
    const r = await all([
      ...talk(9000, [
        L('user=ana&senha=Ver4o#26&go=1'),
        L('{"access_token":"tok-81723","n":1}'),
        L('Authorization: Bearer ' + S[2]),
        L('Authorization: Basic ' + b64('ana:Ver4o#26')),
        L('Cookie: sid=k33p-this'),
        L('mysql://root:k33p-this@10.0.0.9/erp'),
        L('-----BEGIN RSA PRIVATE KEY-----'),
        L(S[4].repeat(5).slice(0, 64)),
        L('-----END RSA PRIVATE KEY-----'),
        L('Access denied (using password: YES)'),
      ]),
      // only the reading of the logins knows that this line is a password
      ...talk(110, [L('+OK hi', 1), L('USER ana'), L('+OK', 1), L('PASS lua cheia 7'), L('+OK in', 1)]),
      ...talk(9001, [L('lua cheia 7')]),
    ]);
    for (const g of r.L) {
      const t = shown(g.s, g.h) + g.d.map((d) => d.t && shown(d.t, d.h)).join(' ');
      for (const s of [...S, 'lua cheia 7']) ok(!t.includes(s), `covers ${s} in ${t}`);
      ok(!t.includes(S[4].slice(0, 9)), 'covers the private key');
    }
    eq(shown(r.L[0].s, r.L[0].h), 'user=ana&senha=***&go=1', 'only the password is covered');
    eq(of(r, 'Access denied (using password: YES)').h, [], 'this is not one');
    ok(of(r, 'lua cheia 7').k.includes('key'), 'the password alone in a line');
  }
  // compressed, in DNS, in pieces of HTTP, and in TLS that is closed
  {
    const page = zlib.gzipSync('<p>hidden in a compressed answer</p>'.repeat(3));
    const q = (s) =>
      B(
        Buffer.from('123401000001000000000000', 'hex'),
        ...s.split('.').map((x) => B(Buffer.from([x.length]), x)),
        Buffer.from([0, 0, 1, 0, 1]),
      );
    const rec = (ty, b) => B(Buffer.from([ty, 3, 3, b.length >> 8, b.length & 255]), b);
    const r = await all([
      ...talk(80, [
        L('GET /z HTTP/1.1\r\nHost: a.example.com\r\n'),
        [1, B(`HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ${page.length}\r\n\r\n`, page)],
        L('GET /c HTTP/1.1\r\nHost: a.example.com\r\n'),
        [
          1,
          B(
            'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n12\r\nthis was cut in th\r\n9\r\ne middle.\r\n0\r\n\r\n',
          ),
        ],
      ]),
      dgram('10.0.0.5', 5353, '10.0.0.1', 53, q('intranet.example.com')),
      ...talk(443, [
        [
          0,
          rec(
            22,
            B(Buffer.from([1, 0, 0, 40]), Buffer.from([0]), 'shop.example.com', Buffer.from([0]), noise(20, 'c')),
          ),
        ],
        [1, rec(23, B(Buffer.from([0]), 'text inside encrypted records', Buffer.from([0]), noise(60000 >> 2, 'd')))],
      ]),
    ]);
    const z = r.L.find((g) => /hidden in a compressed answer/.test(g.s));
    ok(z && z.v & 2, 'inside gzip');
    ok(of(r, 'this was cut in the middle.'), 'cut between two pieces of HTTP');
    ok(of(r, 'intranet.example.com').k.includes('dom'), 'a name in DNS');
    ok(of(r, 'shop.example.com'), 'the greeting of TLS');
    ok(!r.L.concat(r.Q).some((g) => /encrypted records/.test(g.s)), 'the encrypted records are not read');
  }
  // noise: bytes without meaning, the alphabet of ping and lines of filling
  {
    const r = await all([
      ...talk(9000, [[0, noise(3 << 20, 'random')], L(''), L('----------------------------')]),
      dgram(
        '10.0.0.5',
        0,
        '10.0.0.1',
        0,
        B(Buffer.from('0800123400010001', 'hex'), 'abcdefghijklmnopqrstuvwabcdefghi'),
        1,
      ),
    ]);
    ok(r.L.length < 80, 'few texts by chance in 3 MB: ' + r.L.length);
    ok(r.Q.length > 3000 && r.hush >= r.Q.length, 'and the others are not lost: ' + r.Q.length);
    ok(r.Q.some((g) => /ijklmnop/.test(g.s)) && r.Q.some((g) => /^-+$/.test(g.s)), 'filling is noise');
  }
  // long texts
  {
    const r = await all(
      talk(9000, [L('A1b2C3d4'.repeat(5000)), L('word, other '.repeat(800) + 'https://end.example.com/x'), L('after')]),
    );
    const g = r.L.find((g) => g.len);
    eq([g.s.length, g.len], [2048, 40000], 'only the start is kept, and its size is right');
    ok(
      r.L.some((g) => g.s.includes('https://end.example.com/x')),
      'a long sentence is not lost at the end',
    );
    ok(of(r, 'after'), 'and what comes next');
  }
  // TLS and HTTP/3, closed and opened with the keys
  for (const x of ['boss-mode-exercise', 'http3-exercise']) {
    const X = path.join(__dirname, '..', 'examples', x);
    const b = new Blob([fs.readFileSync(X + '.pcap')]);
    const shut = await E.stringsIn(b, {});
    const open = await E.stringsIn(b, { boss: { text: fs.readFileSync(X + '.keys', 'utf8') } });
    ok(!shut.L.some((g) => g.v & 64), 'nothing from inside TLS without the keys, ' + x);
    ok(open.L.filter((g) => g.v & 64).length > 10, 'and with them, ' + x);
  }
  // the exercise of the content, and an order that does not change
  {
    const f = cap(exercise());
    const r = await E.stringsIn(f, {});
    eq(
      (await E.stringsIn(f, {})).L.map((g) => g.s).join('\n') === r.L.map((g) => g.s).join('\n'),
      true,
      'the same twice',
    );
    ok(
      r.L.some((g) => g.d.some((d) => /529\.982\.247-25/.test(d.t || ''))),
      'the attachment, decoded',
    );
  }
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})();
