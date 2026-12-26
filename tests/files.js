// node tests/files.js  (needs Python, to open the .zip files with a program that is not ours)
// The files that crossed: written here as conversations, put together again, and compared byte by byte with what was sent.
const { Engine: E } = require('./load.js');
const C = require('./pcap.js');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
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
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const B = (...x) => Buffer.concat(x.map((y) => (Buffer.isBuffer(y) ? y : Buffer.from(y, 'latin1'))));
let seed = 7;
const rnd = (m) => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % m;
const junk = (k) => {
  const b = Buffer.alloc(k);
  for (let i = 0; i < k; i++) b[i] = rnd(65536) >> 4;
  return b;
};
// a conversation: talk(port, [who, bytes]...) with who 0 = client, 1 = server
let clock = 1797000000;
let cport = 40000;
function seg(a, sp, b, dp, sq, ack, fl, data) {
  const d = Buffer.alloc(54 + data.length);
  const ip = (s) => Buffer.from(s.split('.').map(Number));
  d.writeUInt16BE(0x800, 12);
  d[14] = 0x45;
  d.writeUInt16BE(40 + data.length, 16);
  d[22] = 64;
  d[23] = 6;
  ip(a).copy(d, 26);
  ip(b).copy(d, 30);
  d.writeUInt16BE(sp, 34);
  d.writeUInt16BE(dp, 36);
  d.writeUInt32BE(sq >>> 0, 38);
  d.writeUInt32BE(ack >>> 0, 42);
  d[46] = 0x50;
  d[47] = fl;
  d.writeUInt16BE(65000, 48);
  data.copy(d, 54);
  return { t: (clock += 0.001), len: d.length, d };
}
function talk(port, say, o = {}) {
  const c = '10.0.0.5';
  const s = o.s || '93.184.216.34';
  const cp = o.cp || ++cport;
  const q = [0xfffff000, 5000];
  const out = [];
  const put = (w, fl, d) => {
    out.push(w ? seg(s, port, c, cp, q[1], q[0], fl, d) : seg(c, cp, s, port, q[0], q[1], fl, d));
    q[w] += d.length + (fl & 3 ? 1 : 0);
  };
  const E0 = Buffer.alloc(0);
  put(0, 2, E0);
  put(1, 18, E0);
  put(0, 16, E0);
  for (const [w, x] of say) {
    const b = B(x);
    for (let i = 0; i < b.length; i += 1400) put(w, 24, b.subarray(i, i + 1400));
  }
  if (!o.open) {
    put(1, 17, E0);
    put(0, 17, E0);
    put(1, 16, E0);
  }
  return out;
}
const HEAD = (() => {
  const h = Buffer.alloc(24);
  h.writeUInt32LE(0xa1b2c3d4);
  h.writeUInt16LE(2, 4);
  h.writeUInt16LE(4, 6);
  h.writeUInt32LE(65535, 16);
  h.writeUInt32LE(1, 20);
  return h;
})();
const cap = (a) => new Uint8Array(C.write(HEAD, a));
const list = async (a) => (await E.filesOf(cap(a))).list;
const one = async (a, m) => {
  const L = await list(a);
  eq(L.length, 1, m + ', files');
  return L[0] || {};
};
const get = (u, h = '') => [0, `GET ${u} HTTP/1.1\r\nHost: files.example.com\r\n${h}\r\n`];
const ans = (b, h = '', c = '200 OK') => [1, B(`HTTP/1.1 ${c}\r\nContent-Length: ${b.length}\r\n${h}\r\n`, b)];
const EXE = B('MZ', junk(9000));
const PDF = B('%PDF-1.7\n', junk(5000));
const bytes = async (a, L, o) => {
  const r = await E.takeFiles(cap(a), {}, L, o);
  return r.blob && Buffer.from(await r.blob.arrayBuffer());
};
const same = async (a, want, m, x = {}) => {
  const f = await one(a, m);
  eq([f.st, f.size, f.sha], ['ok', want.length, sha(want)], m);
  for (const k in x) eq(f[k], x[k], m + ', ' + k);
  const got = await bytes(a, [f]);
  ok(got && got.equals(want), m + ', downloaded');
  return f;
};
const frame = (t, fl, sid, b) => {
  const h = Buffer.alloc(9);
  h.writeUIntBE(b.length, 0, 3);
  h[3] = t;
  h[4] = fl;
  h.writeUInt32BE(sid, 5);
  return B(h, b);
};
const lit = (k, v) => B(Buffer.from([0, k.length]), k, Buffer.from([v.length]), v);
const hs = (o) => B(...Object.entries(o).map(([k, v]) => lit(k, v)));
const FULL = [...talk(80, [get('/a/setup.exe'), ans(EXE)]), ...talk(80, [get('/doc.pdf'), ans(PDF)])];
const MORE = [];
(async () => {
  // HTTP/1
  await same(talk(80, [get('/a/setup.exe'), ans(EXE, 'Content-Type: application/octet-stream\r\n')]), EXE, 'a length', {
    name: 'setup.exe',
    k: 'exe',
    top: true,
    host: 'files.example.com',
    up: 0,
  });
  {
    const p = [];
    for (let i = 0; i < PDF.length; i += 777) p.push(PDF.subarray(i, i + 777));
    await same(
      talk(80, [
        get('/r'),
        [
          1,
          B(
            'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Disposition: attachment; filename="report.pdf"\r\n\r\n',
            ...p.flatMap((x) => [x.length.toString(16) + ';ext=1\r\n', x, '\r\n']),
            '0\r\nX-End: 1\r\n\r\n',
          ),
        ],
      ]),
      PDF,
      'in chunks',
      { name: 'report.pdf', ty: 'pdf' },
    );
  }
  await same(talk(80, [get('/x.exe'), [1, B('HTTP/1.0 200 OK\r\n\r\n', EXE)]]), EXE, 'until the connection ends');
  for (const [e, f] of [
    ['gzip', zlib.gzipSync],
    ['deflate', zlib.deflateSync],
  ]) {
    await same(talk(80, [get('/x.exe'), ans(f(EXE), `Content-Encoding: ${e}\r\n`)]), EXE, 'compressed with ' + e);
  }
  {
    const a = talk(80, [
      get('/1.exe'),
      ans(EXE),
      get('/2.pdf'),
      ans(PDF),
      get('/none', 'If-None-Match: "x"\r\n'),
      [1, 'HTTP/1.1 304 Not Modified\r\nContent-Length: 900\r\n\r\n'],
      [0, 'HEAD /3.exe HTTP/1.1\r\nHost: h.example\r\n\r\n'],
      [1, 'HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n'],
      get('/4.exe'),
      ans(EXE),
    ]);
    eq(
      (await list(a)).map((f) => [f.name, f.st, f.size]),
      [
        ['1.exe', 'ok', 9002],
        ['2.pdf', 'ok', 5009],
        ['4.exe', 'ok', 9002],
      ],
      'one connection, many requests',
    );
  }
  {
    const f = await one(talk(80, [get('/photo.jpg'), ans(EXE, 'Content-Type: image/jpeg\r\n')]), 'disguised');
    ok(f.fake && f.top && f.k === 'exe', 'a program that says it is a picture: ' + f.fake);
  }
  {
    const x = B(
      '--b0\r\nContent-Disposition: form-data; name="t"\r\n\r\nhello\r\n--b0\r\nContent-Disposition: form-data; name="f"; filename="plan.pdf"\r\nContent-Type: application/pdf\r\n\r\n',
      PDF,
      '\r\n--b0--\r\n',
    );
    await same(
      talk(80, [
        [
          0,
          B(
            `POST /up HTTP/1.1\r\nHost: h.example\r\nContent-Type: multipart/form-data; boundary=b0\r\nContent-Length: ${x.length}\r\n\r\n`,
            x,
          ),
        ],
        [1, 'HTTP/1.1 204 No Content\r\n\r\n'],
      ]),
      PDF,
      'sent in a form',
      { name: 'plan.pdf', up: 1 },
    );
  }
  {
    const f = await one(
      talk(80, [
        get('/v.exe', 'Range: bytes=100-599\r\n'),
        ans(EXE.subarray(100, 600), 'Content-Range: bytes 100-599/9002\r\n', '206 Partial Content'),
      ]),
      'a piece',
    );
    eq([f.st, f.sha], ['part', ''], 'a piece has no hash');
  }
  {
    const p = (a, b) => [
      get('/v.exe', `Range: bytes=${a}-${b - 1}\r\n`),
      ans(EXE.subarray(a, b), `Content-Range: bytes ${a}-${b - 1}/9002\r\n`, '206 Partial Content'),
    ];
    await same([...talk(80, p(0, 4000)), ...talk(80, p(4000, 9002))], EXE, 'pieces in sequence, in two connections');
  }
  {
    const L = await list(talk(80, [get('/../..%2f..%2fetc/..%5cevil%00<b>.exe'), ans(EXE)]));
    ok(
      L.length === 1 && !/[\\/<>:"|?*\x00-\x1f]|^\./.test(L[0].name),
      'a name that cannot leave the folder: ' + L[0].name,
    );
  }
  // HTTP/2, FTP, SMTP
  {
    const h = B(
      'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n',
      frame(4, 0, 0, Buffer.alloc(0)),
      frame(1, 5, 1, hs({ ':method': 'GET', ':path': '/two.exe', ':authority': 'h2.example' })),
      frame(1, 5, 3, hs({ ':method': 'GET', ':path': '/two.pdf', ':authority': 'h2.example' })),
    );
    const d = [
      frame(4, 0, 0, Buffer.alloc(0)),
      frame(1, 4, 1, hs({ ':status': '200' })),
      frame(1, 4, 3, hs({ ':status': '200' })),
    ];
    for (let i = 0; i < 9002; i += 3000) {
      const l = i + 3000 >= 9002;
      d.push(frame(0, l ? 1 : 0, 1, EXE.subarray(i, i + 3000)));
      if (i < 5009) d.push(frame(0, i + 3000 >= 5009 ? 1 : 0, 3, PDF.subarray(i, i + 3000)));
    }
    const a = talk(80, [
      [0, h],
      [1, B(...d)],
    ]);
    const L = await list(a);
    eq(
      L.map((f) => [f.p, f.name, f.st, f.sha]).sort(),
      [
        ['h2', 'two.exe', 'ok', sha(EXE)],
        ['h2', 'two.pdf', 'ok', sha(PDF)],
      ],
      'HTTP/2, two at the same time',
    );
    for (const f of L) eq(sha(await bytes(a, [f])), f.sha, 'HTTP/2, downloaded ' + f.name);
  }
  {
    const rq = (sid, a, b) =>
      frame(
        1,
        5,
        sid,
        hs({ ':method': 'GET', ':path': '/v.exe', ':authority': 'h2.example', range: `bytes=${a}-${b - 1}` }),
      );
    const an = (sid, a, b) =>
      B(
        frame(
          1,
          4,
          sid,
          hs({ ':status': '206', 'content-length': '' + (b - a), 'content-range': `bytes ${a}-${b - 1}/9002` }),
        ),
        frame(0, 1, sid, EXE.subarray(a, b)),
      );
    await same(
      talk(80, [
        [0, B('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n', frame(4, 0, 0, Buffer.alloc(0)), rq(1, 0, 4000))],
        [1, B(frame(4, 0, 0, Buffer.alloc(0)), an(1, 0, 4000))],
        [0, rq(3, 4000, 9002)],
        [1, an(3, 4000, 9002)],
      ]),
      EXE,
      'HTTP/2, pieces in sequence',
    );
  }
  {
    const c = talk(
      21,
      [
        [1, '220 hi\r\n'],
        [0, 'PASV\r\n'],
        [1, '227 Entering Passive Mode (93,184,216,34,200,10).\r\n'],
        [0, 'RETR pub/tool.exe\r\n'],
        [1, '150 ok\r\n'],
      ],
      { open: 1 },
    );
    await same([...c, ...talk(200 * 256 + 10, [[1, EXE]])], EXE, 'FTP', { p: 'ftp', name: 'tool.exe', top: true });
  }
  {
    const m = ['EHLO x\r\n', 'MAIL FROM:<ana@example.com>\r\n', 'RCPT TO:<rui@example.com>\r\n', 'DATA\r\n'];
    const body =
      'From: ana@example.com\r\nSubject: the plan\r\nContent-Type: multipart/mixed; boundary="q1"\r\n\r\n--q1\r\nContent-Type: text/plain\r\n\r\nhello\r\n..dot\r\n--q1\r\nContent-Type: application/pdf; name="plan.pdf"\r\nContent-Disposition: attachment; filename="=?utf-8?B?' +
      Buffer.from('plan ação.pdf').toString('base64') +
      '?="\r\nContent-Transfer-Encoding: base64\r\n\r\n' +
      PDF.toString('base64').replace(/.{76}/g, '$&\r\n') +
      '\r\n--q1--\r\n.\r\n';
    await same(
      talk(25, [
        [1, '220 mx\r\n'],
        ...m.slice(0, 3).flatMap((x) => [
          [0, x],
          [1, '250 ok\r\n'],
        ]),
        [0, m[3]],
        [1, '354 go\r\n'],
        [0, body],
        [1, '250 ok\r\n'],
        [0, 'QUIT\r\n'],
        [1, '221 bye\r\n'],
      ]),
      PDF,
      'e-mail',
      { p: 'smtp', name: 'plan ação.pdf', up: 1 },
    );
  }
  // Windows shares: SMB 2 and 3, blocks in any order, repeated, lost and written over, over two connections, a new name at the end
  const u16l = (b, v, o) => b.writeUInt16LE(v, o);
  const u32l = (b, v, o) => b.writeUInt32LE(v, o);
  const w16 = (s) => Buffer.from(s, 'utf16le');
  const nb = (...m) => {
    const b = B(...m);
    const h = Buffer.alloc(4);
    h.writeUInt32BE(b.length);
    return B(h, b);
  };
  const body = (n, f) => {
    const b = Buffer.alloc(n);
    if (f) {
      f(b);
    }
    return b;
  };
  const FID = (i) => Buffer.from([i, 0, 0, 0, 9, 9, 9, 9, 1, 0, 0, 0, 7, 7, 7, 7]);
  const SAME = Buffer.alloc(16, 255);
  const S2 = (c, mid, b, x = {}) => {
    const h = Buffer.alloc(64);
    h.write('\xfeSMB', 0, 'latin1');
    u16l(h, 64, 4);
    u32l(h, x.st || 0, 8);
    u16l(h, c, 12);
    u32l(h, (x.re ? 1 : 0) | (x.rel ? 4 : 0), 16);
    u32l(h, mid, 24);
    u32l(h, 5, 36);
    u32l(h, 77, 40);
    let r = B(h, b);
    if (x.next) {
      r = B(r, Buffer.alloc((8 - (r.length % 8)) % 8));
      u32l(r, r.length, 20);
    }
    return r;
  };
  const s2 = {
    tree: (m, p) => [
      [
        0,
        nb(
          S2(
            3,
            m,
            B(
              body(8, (b) => {
                u16l(b, 72, 4);
                u16l(b, w16(p).length, 6);
              }),
              w16(p),
            ),
          ),
        ),
      ],
      [
        1,
        nb(
          S2(
            3,
            m,
            body(16, (b) => {
              b[2] = /ipc\$$/i.test(p) ? 2 : 1;
            }),
            { re: 1 },
          ),
        ),
      ],
    ],
    create: (m, nm, x) =>
      S2(
        5,
        m,
        B(
          body(56, (b) => {
            u16l(b, 120, 44);
            u16l(b, w16(nm).length, 46);
          }),
          w16(nm),
        ),
        x,
      ),
    made: (m, fid, eof, x) =>
      S2(
        5,
        m,
        body(88, (b) => {
          u32l(b, x && x.made ? 2 : 1, 4);
          u32l(b, 1234, 24);
          u32l(b, eof, 48);
          FID(fid).copy(b, 64);
        }),
        { re: 1, ...x },
      ),
    read: (m, fid, at, n, x) =>
      S2(
        8,
        m,
        body(49, (b) => {
          u32l(b, n, 4);
          u32l(b, at, 8);
          (fid < 0 ? SAME : FID(fid)).copy(b, 16);
        }),
        x,
      ),
    data: (m, d, x) =>
      S2(
        8,
        m,
        B(
          body(16, (b) => {
            b[2] = 80;
            u32l(b, d.length, 4);
          }),
          d,
        ),
        { re: 1, ...x },
      ),
    eof: (m) => S2(8, m, body(9), { re: 1, st: 0xc0000011 }),
    write: (m, fid, at, d) =>
      S2(
        9,
        m,
        B(
          body(48, (b) => {
            u16l(b, 112, 2);
            u32l(b, d.length, 4);
            u32l(b, at, 8);
            FID(fid).copy(b, 16);
          }),
          d,
        ),
      ),
    wrote: (m) => S2(9, m, body(16), { re: 1 }),
    close: (m, fid) => [
      [
        0,
        nb(
          S2(
            6,
            m,
            body(24, (b) => FID(fid).copy(b, 8)),
          ),
        ),
      ],
      [1, nb(S2(6, m, body(60), { re: 1 }))],
    ],
    set: (m, fid, c, d) => [
      [
        0,
        nb(
          S2(
            17,
            m,
            B(
              body(32, (b) => {
                b[2] = 1;
                b[3] = c;
                u32l(b, d.length, 4);
                u16l(b, 96, 8);
                FID(fid).copy(b, 16);
              }),
              d,
            ),
          ),
        ),
      ],
      [1, nb(S2(17, m, body(2), { re: 1 }))],
    ],
  };
  const SHARE = '\\\\files.example.com\\team';
  const open2 = (nm, eof, x) => [...s2.tree(1, SHARE), [0, nb(s2.create(2, nm))], [1, nb(s2.made(2, 1, eof, x))]];
  const part = (b, a, z) => b.subarray(a, z);
  const SM = { p: 'smb', name: 'setup.exe', up: 0, top: true, k: 'exe', b: '10.0.0.9', port: 445 };
  const smb = (say, o) => talk(445, say, { s: '10.0.0.9', ...o });
  await same(
    smb([
      ...open2('apps\\setup.exe', 9002),
      [0, B(nb(s2.read(3, 1, 0, 4096)), nb(s2.read(4, 1, 4096, 4096)), nb(s2.read(5, 1, 8192, 4096)))],
      [
        1,
        B(nb(s2.data(4, part(EXE, 4096, 8192))), nb(s2.data(5, part(EXE, 8192))), nb(s2.data(3, part(EXE, 0, 4096)))),
      ],
      ...s2.close(6, 1),
    ]),
    EXE,
    'SMB, blocks out of order',
    { ...SM, url: SHARE + '\\apps\\setup.exe' },
  );
  await same(
    smb([
      ...s2.tree(1, SHARE),
      [0, nb(s2.create(2, 'setup.exe', { next: 1 }), s2.read(3, -1, 0, 65536, { rel: 1 }))],
      [1, nb(s2.made(2, 1, 9002, { next: 1 }), s2.data(3, EXE, { rel: 1 }))],
    ]),
    EXE,
    'SMB, opened and read in one message',
    SM,
  );
  {
    const a = smb([
      ...open2('~tmp1', 0, { made: 1 }),
      [0, B(nb(s2.write(3, 1, 4000, B(part(EXE, 4000), 'xx'))), nb(s2.write(4, 1, 0, Buffer.alloc(4500))))],
      [1, B(nb(s2.wrote(3)), nb(s2.wrote(4)))],
      [0, nb(s2.write(5, 1, 0, part(EXE, 0, 5000)))],
      [1, nb(s2.wrote(5))],
      ...s2.set(
        6,
        1,
        20,
        body(8, (b) => u32l(b, 9002, 0)),
      ),
      ...s2.set(
        7,
        1,
        10,
        B(
          body(20, (b) => u32l(b, 18, 16)),
          w16('setup.exe'),
        ),
      ),
      ...s2.close(8, 1),
    ]);
    await same(a, EXE, 'SMB, written, corrected, cut to its size and named at the end', { ...SM, up: 1 });
  }
  await same(
    [
      ...smb([...open2('setup.exe', 9002), [0, nb(s2.read(3, 1, 0, 4096))], [1, nb(s2.data(3, part(EXE, 0, 4096)))]], {
        open: 1,
      }),
      ...smb([...open2('setup.exe', 9002), [0, nb(s2.read(3, 1, 4096, 9000))], [1, nb(s2.data(3, part(EXE, 4096)))]]),
    ],
    EXE,
    'SMB, in two connections',
    SM,
  );
  {
    const f = await one(
      smb([
        ...open2('setup.exe', 9002),
        [0, nb(s2.read(3, 1, 1000, 512))],
        [1, nb(s2.data(3, part(EXE, 1000, 1512)))],
        ...s2.close(4, 1),
      ]),
      'SMB, a piece',
    );
    eq([f.st, f.sha], ['part', ''], 'SMB, a piece has no hash');
  }
  {
    const a = smb([
      ...open2('setup.exe', 9002),
      [0, B(nb(s2.read(3, 1, 0, 4096)), nb(s2.read(4, 1, 4096, 8000)))],
      [1, nb(s2.data(3, part(EXE, 0, 4096)))],
      [1, nb(s2.data(4, part(EXE, 4096)))],
      ...s2.close(5, 1),
    ]);
    const big = a.map((p, i) => (p.d.length > 1400 ? i : -1)).filter((i) => i >= 0);
    for (const i of [big[0], big[1], big[4]]) {
      const f = await one(
        a.filter((p, k) => k !== i),
        'SMB, lost',
      );
      eq([f.name, f.st, f.size, f.sha], ['setup.exe', 'cut', 9002, ''], 'SMB, a lost packet is said');
    }
    const f = await one(
      a.filter((p, k) => p.d.length < 1400 || k === big[0] || k === big[4]),
      'SMB, all lost',
    );
    eq([f.st, f.ty], ['cut', 'bin'], 'SMB, nothing of the content was seen');
  }
  {
    const r = await E.filesOf(
      cap(
        smb([
          [0, nb(B('\xfdSMB', Buffer.alloc(80, 3)))],
          [1, nb(B('\xfdSMB', Buffer.alloc(200, 4)))],
        ]),
      ),
    );
    eq([r.list.length, r.smb], [0, 1], 'SMB, encrypted');
    eq(
      (
        await list(
          smb([
            ...s2.tree(1, '\\\\x\\IPC$'),
            [0, nb(s2.create(2, 'srvsvc'))],
            [1, nb(s2.made(2, 1, 0))],
            [0, nb(s2.write(3, 1, 0, PDF))],
            [1, nb(s2.wrote(3))],
            ...s2.close(4, 1),
          ]),
        )
      ).length,
      0,
      'SMB, calls to the system are not files',
    );
  }
  {
    const S1 = (c, mid, w, d, x = {}) => {
      const h = Buffer.alloc(33);
      h.write('\xffSMB', 0, 'latin1');
      h[4] = c;
      h[9] = x.re ? 128 : 0;
      u16l(h, 5, 24);
      u16l(h, mid, 30);
      h[32] = w.length / 2;
      const n = Buffer.alloc(2);
      u16l(n, d.length, 0);
      return nb(B(h, w, n, d));
    };
    const AX = (n, f) =>
      body(n, (b) => {
        b[0] = 255;
        f(b);
      });
    const Z = (s) => Buffer.from(s + '\0', 'latin1');
    const o = (nm, eof) => [
      [
        0,
        S1(
          0x75,
          1,
          AX(8, (b) => u16l(b, 1, 6)),
          B('\0', Z('\\\\OLD\\DOCS'), Z('?????')),
        ),
      ],
      [
        1,
        S1(
          0x75,
          1,
          AX(14, () => {}),
          Z('A:'),
          { re: 1 },
        ),
      ],
      [
        0,
        S1(
          0xa2,
          2,
          AX(48, () => {}),
          Z(nm),
        ),
      ],
      [
        1,
        S1(
          0xa2,
          2,
          AX(68, (b) => {
            u16l(b, 0x4001, 5);
            u32l(b, eof ? 1 : 2, 7);
            u32l(b, eof, 55);
          }),
          B(''),
          { re: 1 },
        ),
      ],
    ];
    const end = [
      [
        0,
        S1(
          4,
          9,
          body(6, (b) => u16l(b, 0x4001, 0)),
          B(''),
        ),
      ],
      [1, S1(4, 9, B(''), B(''), { re: 1 })],
    ];
    const rd = (m, at, d) => [
      [
        0,
        S1(
          0x2e,
          m,
          AX(20, (b) => {
            u16l(b, 0x4001, 4);
            u32l(b, at, 6);
            u16l(b, 5000, 10);
          }),
          B(''),
        ),
      ],
      [
        1,
        S1(
          0x2e,
          m,
          AX(24, (b) => {
            u16l(b, d.length, 10);
            u16l(b, 59, 12);
          }),
          d,
          { re: 1 },
        ),
      ],
    ];
    const wr = (m, at, d) => [
      [
        0,
        S1(
          0x2f,
          m,
          AX(28, (b) => {
            u16l(b, 0x4001, 4);
            u32l(b, at, 6);
            u16l(b, d.length, 20);
            u16l(b, 63, 22);
          }),
          d,
        ),
      ],
      [
        1,
        S1(
          0x2f,
          m,
          AX(12, () => {}),
          B(''),
          { re: 1 },
        ),
      ],
    ];
    await same(
      smb([
        ...o('\\old\\plan.pdf', PDF.length),
        ...rd(3, 0, part(PDF, 0, 5000)),
        ...rd(4, 5000, part(PDF, 5000)),
        ...end,
      ]),
      PDF,
      'SMB 1, read',
      { p: 'smb', name: 'plan.pdf', up: 0 },
    );
    await same(
      smb([...o('\\plan.pdf', 0), ...wr(3, 3000, part(PDF, 3000)), ...wr(4, 0, part(PDF, 0, 3000)), ...end], {}),
      PDF,
      'SMB 1, written',
      { name: 'plan.pdf', up: 1 },
    );
  }
  // TFTP: the content comes from another port, in blocks that may be lost, repeated or late
  {
    let sp = 50000;
    const dg = (a, p, b, q, d) => {
      const u = Buffer.alloc(42 + d.length);
      const ip = (s) => Buffer.from(s.split('.').map(Number));
      u.writeUInt16BE(0x800, 12);
      u[14] = 0x45;
      u.writeUInt16BE(28 + d.length, 16);
      u[22] = 64;
      u[23] = 17;
      ip(a).copy(u, 26);
      ip(b).copy(u, 30);
      u.writeUInt16BE(p, 34);
      u.writeUInt16BE(q, 36);
      u.writeUInt16BE(8 + d.length, 38);
      d.copy(u, 42);
      const t = clock;
      clock += 0.001;
      return { ts: t, s: Math.floor(t), f: Math.round((t % 1) * 1e6), d: u, len: u.length };
    };
    const op = (o, ...x) => B(Buffer.from([0, o]), ...x);
    const no = (n) => Buffer.from([(n >> 8) & 255, n & 255]);
    const tf = (nm, d, bs, up) => {
      const c = ['10.0.0.5', ++sp];
      const s = ['10.0.0.9', sp + 5000];
      const P = (x, y, b) => dg(...x, ...y, b);
      const r = [P(c, ['10.0.0.9', 69], op(up ? 2 : 1, `${nm}\0octet\0${bs !== 512 ? `blksize\0${bs}\0` : ''}`))];
      const [from, to] = up ? [c, s] : [s, c];
      if (bs !== 512) r.push(P(s, c, op(6, `blksize\0${bs}\0`)));
      for (let i = 0, k = 1; i <= d.length; i += bs, k++) {
        r.push(P(from, to, op(3, no(k), d.subarray(i, i + bs))), P(to, from, op(4, no(k))));
      }
      return r;
    };
    await same(tf('boot/setup.exe', EXE, 512), EXE, 'TFTP', {
      p: 'tftp',
      name: 'setup.exe',
      up: 0,
      b: '10.0.0.9',
      top: true,
    });
    await same(tf('plan.pdf', PDF, 1400, 1), PDF, 'TFTP, sent, with larger blocks', { name: 'plan.pdf', up: 1 });
    {
      const x = junk(8 * 66000);
      await same(tf('big.bin', x, 8), x, 'TFTP, more than 65535 blocks');
    }
    await same(tf('even.exe', part(EXE, 0, 1024), 512), part(EXE, 0, 1024), 'TFTP, ends in an empty block');
    MORE.push(...tf('small.exe', part(EXE, 0, 2000), 512));
    const a = tf('setup.exe', EXE, 512);
    [a[5], a[7]] = [a[7], a[5]];
    a.splice(9, 0, a[7], a[3]);
    await same(a, EXE, 'TFTP, late and repeated');
    for (const x of [a.filter((p, i) => i !== 13), a.slice(0, -6)]) {
      eq(
        (await list(x)).map((f) => [f.name, f.st, f.sha]),
        [['setup.exe', 'cut', '']],
        'TFTP, a lost block is said',
      );
    }
  }
  // e-mail that is read: POP3 and IMAP
  {
    const b64 = (b) => b.toString('base64').replace(/.{76}/g, '$&\r\n');
    const mime = (b, nm) =>
      B(
        'From: ana@example.com\r\nTo: rui@example.com\r\nSubject: the plan\r\nContent-Type: multipart/mixed; boundary="q1"\r\n\r\n--q1\r\nContent-Type: text/plain\r\n\r\nhello\r\n..dots\r\n--q1\r\nContent-Type: application/pdf; name="' +
          nm +
          '"\r\nContent-Disposition: attachment; filename="' +
          nm +
          '"\r\nContent-Transfer-Encoding: base64\r\n\r\n',
        b64(b),
        '\r\n--q1--\r\n',
      );
    const M = mime(PDF, 'plan.pdf');
    const as = (p) => ({ p, name: 'plan.pdf', up: 0, top: true, url: 'the plan' });
    const pop = (...x) => talk(110, [[1, '+OK\r\n'], [0, 'USER rui\r\n'], [1, '+OK\r\n'], ...x]);
    await same(
      pop(
        [0, 'LIST\r\n'],
        [1, '+OK\r\n1 9000\r\n.\r\n'],
        [0, 'RETR 1\r\n'],
        [1, B('+OK\r\n', M, '.\r\n')],
        [0, 'QUIT\r\n'],
        [1, '+OK\r\n'],
      ),
      PDF,
      'POP3',
      as('pop3'),
    );
    {
      const two = await list(
        pop([0, 'RETR 1\r\nRETR 2\r\n'], [1, B('+OK\r\n', M, '.\r\n+OK\r\n', mime(EXE, 'tool.exe'), '.\r\n')]),
      );
      eq(
        two.map((f) => [f.name, f.sha]),
        [
          ['plan.pdf', sha(PDF)],
          ['tool.exe', sha(EXE)],
        ],
        'POP3, two asked at once',
      );
    }
    const lit = (b, x = '') => B(`{${b.length}}\r\n`, b, x);
    const im = (...x) =>
      talk(143, [
        [1, '* OK\r\n'],
        ...x.flatMap(([q, a], i) => [
          [0, `a${i} ${q}\r\n`],
          [1, B(a, `a${i} OK\r\n`)],
        ]),
      ]);
    await same(
      im(['UID FETCH 7 (FLAGS BODY.PEEK[])', B('* 1 FETCH (UID 7 FLAGS (\\Seen) BODY[] ', lit(M), ')\r\n')]),
      PDF,
      'IMAP',
      as('imap'),
    );
    const enc = Buffer.from(b64(PDF));
    const bs = `* 1 FETCH (UID 7 BODYSTRUCTURE (("TEXT" "PLAIN" NIL NIL NIL "7BIT" 5 1)("APPLICATION" "PDF" ("NAME" "plan.pdf") NIL NIL "BASE64" ${enc.length} NIL ("ATTACHMENT" ("FILENAME" "plan.pdf"))) "MIXED"))\r\n`;
    await same(
      im(
        ['UID FETCH 7 BODYSTRUCTURE', bs],
        ['UID FETCH 7 BODY.PEEK[2]', B('* 1 FETCH (UID 7 BODY[2] ', lit(enc), ')\r\n')],
      ),
      PDF,
      'IMAP, only the attachment',
      { p: 'imap', name: 'plan.pdf' },
    );
    await same(
      im(
        ['UID FETCH 7 BODYSTRUCTURE', bs],
        ...[0, 3000, 6000].map((o) => [
          `UID FETCH 7 BODY.PEEK[2]<${o}.3000>`,
          B(`* 1 FETCH (UID 7 BODY[2]<${o}> `, lit(enc.subarray(o, o + 3000)), ')\r\n'),
        ]),
      ),
      PDF,
      'IMAP, the attachment in pieces',
      { name: 'plan.pdf' },
    );
    await same(
      talk(143, [
        [1, '* OK\r\n'],
        [0, `a1 APPEND Sent {${M.length}}\r\n`],
        [1, '+ go\r\n'],
        [0, B(M, '\r\n')],
        [1, 'a1 OK\r\n'],
      ]),
      PDF,
      'IMAP, kept by the client',
      { up: 1 },
    );
    const a = im(['UID FETCH 7 BODY.PEEK[]', B('* 1 FETCH (UID 7 BODY[] ', lit(M), ')\r\n')]);
    const k = a.findIndex((p) => p.d.length > 1400);
    eq(
      (await list(a.filter((p, i) => i !== k + 1))).filter((f) => f.sha).length,
      0,
      'IMAP, no hash for a message with a lost packet',
    );
    {
      const two = B(
        'Subject: two\r\nContent-Type: multipart/mixed; boundary="q1"\r\n\r\n--q1\r\nContent-Type: application/pdf; name="plan.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\n',
        b64(PDF),
        '\r\n--q1\r\nContent-Type: application/octet-stream; name="tool.exe"\r\nContent-Transfer-Encoding: base64\r\n\r\n',
        b64(EXE),
        '\r\n--q1--\r\n',
      );
      const want = [
        ['plan.pdf', 'ok', sha(PDF)],
        ['tool.exe', 'cut', ''],
      ];
      const say = (L) => L.map((f) => [f.name, f.st, f.sha]);
      const w = {
        POP3: pop([0, 'RETR 1\r\n'], [1, B('+OK\r\n', two, '.\r\n')], [0, 'QUIT\r\n']),
        IMAP: im(['UID FETCH 7 BODY.PEEK[]', B('* 1 FETCH (UID 7 BODY[] ', lit(two), ')\r\n')]),
        SMTP: talk(25, [
          [1, '220 mx\r\n'],
          [0, 'MAIL FROM:<a@example.com>\r\n'],
          [1, '250 ok\r\n'],
          [0, 'DATA\r\n'],
          [1, '354 go\r\n'],
          [0, B(two, '.\r\n')],
          [1, '250 ok\r\n'],
          [0, 'QUIT\r\n'],
        ]),
      };
      for (const k in w) {
        const big = w[k].map((p, i) => (p.d.length > 700 ? i : -1)).filter((i) => i >= 0);
        for (const i of [big[8], big[big.length - 1]]) {
          eq(say(await list(w[k].filter((p, j) => j !== i))), want, k + ', a lost packet only touches its attachment');
        }
        eq(say(await list(w[k].slice(0, big[9]))), want, k + ', the capture ends first');
      }
    }
    MORE.push(
      ...smb([
        ...open2('a\\setup.exe', 9002),
        [0, nb(s2.read(3, 1, 0, 9002))],
        [1, nb(s2.data(3, EXE))],
        ...s2.close(4, 1),
      ]),
      ...pop([0, 'RETR 1\r\n'], [1, B('+OK\r\n', M, '.\r\n')]),
      ...a,
      ...im(
        ['UID FETCH 7 BODYSTRUCTURE', bs],
        ['UID FETCH 7 BODY.PEEK[2]', B('* 1 FETCH (UID 7 BODY[2] ', lit(enc), ')\r\n')],
      ),
    );
  }
  // S3: an object goes and comes in pieces, over several connections at the same time, and some clients put their own pieces inside the body
  {
    const S3 =
      'Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261226/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00\r\n';
    const K = '/team/2026/setup.exe';
    const OK = [1, 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'];
    const ask = (me, u, b, h = '') => [
      0,
      B(`${me} ${u} HTTP/1.1\r\nHost: s3.example.com\r\n${S3}${h}Content-Length: ${b.length}\r\n\r\n`, b),
    ];
    const cut3 = [part(EXE, 0, 4000), part(EXE, 4000, 8000), part(EXE, 8000)];
    const up = (i, b = cut3[i - 1], h) =>
      talk(80, [ask('PUT', `${K}?partNumber=${i}&uploadId=U1`, b, h), OK], { open: 1 });
    const end = (...n) =>
      talk(80, [
        ask(
          'POST',
          K + '?uploadId=U1',
          B(
            `<CompleteMultipartUpload>${n.map((i) => `<Part><ETag>"x"</ETag><PartNumber>${i}</PartNumber></Part>`).join('')}</CompleteMultipartUpload>`,
          ),
        ),
        OK,
      ]);
    const mix = (...L) => {
      const r = [];
      for (let i = 0; L.some((a) => i < a.length); i++) for (const a of L) if (i < a.length) r.push(a[i]);
      return r;
    };
    const W = { p: 'http', name: 'setup.exe', top: true, s3: 1 };
    const signed = (b, n) => {
      const r = [];
      for (let i = 0; i < b.length; i += n) {
        const x = b.subarray(i, i + n);
        r.push(x.length.toString(16) + ';chunk-signature=' + '0'.repeat(64) + '\r\n', x, '\r\n');
      }
      return B(...r, '0;chunk-signature=' + '0'.repeat(64) + '\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n');
    };
    const STR = (n) =>
      `Content-Encoding: aws-chunked\r\nx-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\r\nx-amz-decoded-content-length: ${n}\r\n`;
    await same(talk(80, [ask('PUT', K, EXE), OK]), EXE, 'S3', { ...W, up: 1 });
    await same(talk(80, [ask('PUT', K, signed(EXE, 1000), STR(EXE.length)), OK]), EXE, 'S3, signed as it goes', {
      ...W,
      up: 1,
    });
    await same([...mix(up(3), up(1), up(2)), ...end(1, 2, 3)], EXE, 'S3, pieces at the same time', {
      ...W,
      up: 1,
      url: K,
    });
    await same(
      [...up(3), ...up(2, signed(cut3[1], 900), STR(4000)), ...up(1), ...end(1, 2, 3)],
      EXE,
      'S3, pieces in reverse',
      W,
    );
    await same(
      [
        ...talk(80, [ask('PUT', `${K}?partNumber=1&uploadId=U1`, cut3[0])]).slice(0, 5),
        ...up(2),
        ...up(1),
        ...up(3),
        ...end(1, 2, 3),
      ],
      EXE,
      'S3, a piece sent again',
      W,
    );
    await same([...up(1), ...up(7, cut3[1]), ...up(9, cut3[2]), ...end(1, 7, 9)], EXE, 'S3, numbers that jump', W);
    for (const [a, st, m] of [
      [[...up(1), ...up(3), ...end(1, 2, 3)], 'cut', 'a piece that did not cross'],
      [[...up(1), ...up(2)], 'part', 'no end'],
      [[...up(1), ...up(2), ...up(3), ...end(1, 2)], 'cut', 'a piece left out'],
      [
        [...up(1), ...up(2), ...up(2, junk(4000)), ...up(3), ...end(1, 2, 3)].filter((p, i) => i !== 4),
        'cut',
        'a lost packet',
      ],
      [
        [...up(1), ...up(2), ...up(2, cut3[1].subarray(1)), ...up(3), ...end(1, 2, 3)],
        'cut',
        'the same number with other content',
      ],
    ]) {
      const f = await one(a, 'S3, ' + m);
      eq([f.name, f.st, f.sha], ['setup.exe', st, ''], 'S3, ' + m);
    }
    const rg = (a, b) =>
      talk(
        80,
        [
          get('/team/2026/setup.exe', S3 + `Range: bytes=${a}-${b - 1}\r\n`),
          ans(EXE.subarray(a, b), `Content-Range: bytes ${a}-${b - 1}/9002\r\nETag: "e"\r\n`, '206 Partial Content'),
        ],
        { open: 1 },
      );
    await same(mix(rg(6000, 9002), rg(0, 3000), rg(3000, 6000)), EXE, 'S3, downloaded in pieces at the same time', {
      ...W,
      up: 0,
    });
    await same([...rg(3000, 9002), ...rg(0, 5000)], EXE, 'pieces that overlap', W);
    {
      const f = await one([...rg(0, 3000), ...rg(6000, 9002)], 'a piece not asked for');
      eq([f.st, f.sha, f.size], ['part', '', 6002], 'a piece not asked for');
    }
    {
      const L = await list(
        talk(80, [
          get('/team?list-type=2', S3),
          ans(
            B(
              '<?xml version="1.0"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></ListBucketResult>',
            ),
            'Content-Type: application/xml\r\n',
          ),
          get('/team/list.csv', S3),
          ans(B('a,b\n1,2\n'), 'Content-Type: text/csv\r\n'),
        ]),
      );
      eq(
        L.map((f) => [f.name, f.top]),
        [
          ['s3-answer.xml', false],
          ['list.csv', true],
        ],
        'S3, a list of the bucket is not an object',
      );
    }
    MORE.push(
      ...mix(up(3), up(1), up(2)),
      ...end(1, 2, 3),
      ...talk(80, [ask('PUT', K, signed(EXE, 1000), STR(EXE.length)), OK]),
    );
  }
  // late, repeated, lost, cut
  {
    const a = [...FULL];
    for (let i = 5; i + 3 < a.length; i += 4) {
      const x = a[i].d;
      a[i] = { ...a[i], d: a[i + 2].d, len: a[i + 2].len };
      a[i + 2] = { ...a[i + 2], d: x, len: x.length };
    }
    const L = await list(a.flatMap((p, i) => (i % 3 ? [p] : [p, p])));
    eq(
      L.map((f) => [f.st, f.sha]).sort(),
      [
        ['ok', sha(EXE)],
        ['ok', sha(PDF)],
      ].sort(),
      'late and repeated',
    );
  }
  {
    const big = FULL.findIndex((p) => p.d.length > 1400);
    const L = await list(FULL.filter((p, i) => i !== big + 2));
    eq(
      L.map((f) => [f.name, f.st, f.sha]),
      [
        ['setup.exe', 'cut', ''],
        ['doc.pdf', 'ok', sha(PDF)],
      ],
      'a lost packet is said, and there is no hash',
    );
  }
  {
    const L = await list(FULL.slice(0, 8));
    eq(
      L.map((f) => [f.name, f.st, f.sha]),
      [['setup.exe', 'cut', '']],
      'the capture ends first',
    );
  }
  {
    const f = await one(
      talk(80, [get('/x.exe'), ans(B(zlib.gzipSync(EXE).subarray(0, 3000), junk(500)), 'Content-Encoding: gzip\r\n')]),
      'damaged gzip',
    );
    ok(f.st !== 'ok' && !f.sha, 'damaged compression has no hash: ' + f.st);
  }
  // the .zip, opened by Python
  {
    const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-files-'));
    const L = await list(FULL);
    const out = path.join(T, 'a.zip');
    const read = (pw) =>
      JSON.parse(
        execFileSync(
          'python3',
          [
            '-I',
            '-c',
            'import sys,json,zipfile,hashlib\nz=zipfile.ZipFile(sys.argv[1])\nprint(json.dumps([[i.filename,i.flag_bits&1,hashlib.sha256(z.read(i,sys.argv[2].encode())).hexdigest()] for i in z.infolist()]))',
            out,
            pw,
          ],
          { stdio: ['ignore', 'pipe', 'ignore'] },
        ),
      );
    for (const pass of ['', 'infected']) {
      fs.writeFileSync(
        out,
        await bytes(
          FULL,
          [...L, { ...L[1], name: 'setup.exe' }].map((f) => ({ ...f })),
          { pass, extra: [{ name: 'list.csv', text: 'olá' }] },
        ),
      );
      eq(
        read(pass),
        [
          ['setup.exe', +!!pass, sha(EXE)],
          ['doc.pdf', +!!pass, sha(PDF)],
          ['setup (2).exe', +!!pass, sha(PDF)],
          ['list.csv', +!!pass, sha(Buffer.from('olá'))],
        ],
        '.zip ' + (pass ? 'with' : 'without') + ' password',
      );
    }
    let no = 0;
    try {
      read('wrong');
    } catch {
      no = 1;
    }
    ok(no, 'another password does not open it');
    fs.rmSync(T, { recursive: true, force: true });
  }
  {
    const r = await E.takeFiles(cap(FULL), {}, [{ ...(await list(FULL))[0], sha: '0'.repeat(64) }], null);
    eq([r.blob, r.bad.length], [null, 1], 'what does not come out the same is not handed over');
  }
  // inside TLS, with the keys
  {
    const X = path.join(__dirname, '..', 'examples', 'boss-mode-exercise');
    const u = new Uint8Array(fs.readFileSync(X + '.pcap'));
    const o = { boss: { text: fs.readFileSync(X + '.keys', 'utf8') } };
    const L = (await E.filesOf(u, o)).list;
    const f = L.find((f) => f.name === 'updater.exe');
    eq(
      [(await E.filesOf(u, {})).list.length, L.filter((f) => f.top).length, f.tls, f.size, f.st],
      [0, 1, 1, 63081, 'ok'],
      'only with the keys',
    );
    const g = await E.takeFiles(u, o, [f], null);
    eq(sha(Buffer.from(await g.blob.arrayBuffer())), f.sha, 'and downloaded');
  }
  // damaged at random: never an error
  {
    const all = [
      ...FULL,
      ...MORE,
      ...talk(80, [
        get('/c'),
        [1, B('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n400\r\n', junk(1024), '\r\n0\r\n\r\n')],
      ]),
    ];
    const src = C.write(HEAD, all);
    for (let q = 0; q < 150; q++) {
      const b = Buffer.from(src);
      for (let j = 0; j < 80; j++) b[24 + rnd(b.length - 24)] = rnd(256);
      try {
        await E.filesOf(new Uint8Array(b));
      } catch (e) {
        if (!/^err\./.test(e.message)) ok(false, 'damaged ' + q + ': ' + e.stack);
      }
    }
    ok(true, 'damaged');
  }
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
