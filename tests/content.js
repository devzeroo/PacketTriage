// node tests/content.js
// Logins, messages and the search in the content: conversations written here, with a known answer for each one.
const { Engine: E } = require('./load.js');
const zlib = require('zlib');
const crypto = require('crypto');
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
const { B, U, b64, L, talk, dgram, cap, png } = require('./content-case.js');
const all = (a) => E.filesOf(cap(a));
const res = (l) => (l.yes ? 'yes' : l.no ? 'no' : '?');
const logins = async (a) => (await all(a)).logins.map((l) => [l.p, l.how, l.user, l.pw, res(l)]);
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
const ber = (t, ...x) => {
  const b = B(...x);
  return B(b.length < 128 ? Buffer.from([t, b.length]) : Buffer.from([t, 0x82, b.length >> 8, b.length & 255]), b);
};
const req = (me, u, h, b = '') => [
  0,
  `${me} ${u} HTTP/1.1\r\nHost: app.example.com\r\n${h}${b ? `Content-Length: ${B(b).length}\r\n` : ''}\r\n${b}`,
];
const ans = (c, b = '', h = '') => [1, B(`HTTP/1.1 ${c}\r\n${h}Content-Length: ${B(b).length}\r\n\r\n`, b)];

async function loginsT() {
  for (const cut of [1400, 1, 7]) {
    const o = { cut };
    const m = ', packets of ' + cut;
    eq(
      await logins([
        ...talk(
          21,
          [
            L('220 hi', 1),
            L('USER ana'),
            L('331 password', 1),
            L('PASS wrong'),
            L('530 no', 1),
            L('USER ana'),
            L('331 password', 1),
            L('PASS right one'),
            L('230-welcome', 1),
            L('230 in', 1),
            L('SYST'),
            L('215 UNIX', 1),
          ],
          o,
        ),
      ]),
      [
        ['ftp', 'user', 'ana', 'wrong', 'no'],
        ['ftp', 'user', 'ana', 'right one', 'yes'],
      ],
      'FTP' + m,
    );
    eq(
      await logins(
        talk(
          110,
          [
            L('+OK hi', 1),
            L('CAPA'),
            L('+OK', 1),
            L('USER', 1),
            L('.', 1),
            L('USER ana'),
            L('+OK', 1),
            L('PASS s3cret'),
            L('+OK in', 1),
            L('RETR 1'),
            L('+OK', 1),
            L('PASS not a login', 1),
            L('.', 1),
          ],
          o,
        ),
      ),
      [['pop3', 'user', 'ana', 's3cret', 'yes']],
      'POP3' + m,
    );
    eq(
      await logins(
        talk(
          110,
          [
            L('+OK <1.2@x>', 1),
            L('APOP ana c4c9334bac560ecc979e58001b3e22fb'),
            L('-ERR no', 1),
            L('AUTH PLAIN'),
            L('+ ', 1),
            L(b64('\0ana\0pw')),
            L('+OK', 1),
          ],
          o,
        ),
      ),
      [
        ['pop3', 'apop', 'ana', null, 'no'],
        ['pop3', 'plain', 'ana', 'pw', 'yes'],
      ],
      'POP3, other ways' + m,
    );
    eq(
      await logins(
        talk(
          143,
          [
            L('* OK hi', 1),
            L('a1 LOGIN "a\\"na" "p w"'),
            L('a1 NO bad', 1),
            L('a2 LOGIN {3}'),
            L('+ go', 1),
            [0, 'ana'],
            L(' {5+}'),
            L('s3c{1'),
          ],
          o,
        ),
      ).then((x) => x.slice(0, 1)),
      [['imap', 'login', 'a"na', 'p w', 'no']],
      'IMAP, in quotes' + m,
    );
    eq(
      await logins(
        talk(
          143,
          [
            L('* OK hi', 1),
            L('a2 LOGIN {3}'),
            L('+ go', 1),
            [0, 'ana {4}\r\n'],
            L('+ go', 1),
            [0, 's"3c\r\n'],
            L('a2 OK in', 1),
            L('a3 SELECT INBOX'),
          ],
          o,
        ),
      ),
      [['imap', 'login', 'ana', 's"3c', 'yes']],
      'IMAP, by size' + m,
    );
    eq(
      await logins(talk(143, [L('* OK hi', 1), L('a1 AUTHENTICATE PLAIN ' + b64('\0ana\0pw')), L('a1 OK in', 1)], o)),
      [['imap', 'plain', 'ana', 'pw', 'yes']],
      'IMAP, PLAIN' + m,
    );
    eq(
      await logins(
        talk(
          587,
          [
            L('220 mx', 1),
            L('EHLO x'),
            L('250-mx', 1),
            L('250 AUTH PLAIN LOGIN', 1),
            L('AUTH LOGIN'),
            L('334 VXNlcm5hbWU6', 1),
            L(b64('ana@example.com')),
            L('334 UGFzc3dvcmQ6', 1),
            L(b64('bad')),
            L('535 no', 1),
            L('AUTH PLAIN ' + b64('\0ana@example.com\0good')),
            L('235 in', 1),
            L('MAIL FROM:<a@b.c>'),
          ],
          o,
        ),
      ),
      [
        ['smtp', 'login', 'ana@example.com', 'bad', 'no'],
        ['smtp', 'plain', 'ana@example.com', 'good', 'yes'],
      ],
      'SMTP' + m,
    );
    eq(
      await logins(
        talk(
          25,
          [
            L('220 mx', 1),
            L('AUTH CRAM-MD5'),
            L('334 ' + b64('<1@mx>'), 1),
            L(b64('ana ' + 'a'.repeat(32))),
            L('235 in', 1),
          ],
          o,
        ),
      ),
      [['smtp', 'cram', 'ana', null, 'yes']],
      'SMTP, a challenge' + m,
    );
    const bind = (id, dn, pw) =>
      ber(0x30, ber(2, Buffer.from([id])), ber(0x60, ber(2, Buffer.from([3])), ber(4, dn), ber(0x80, pw)));
    const back = (id, c) =>
      ber(0x30, ber(2, Buffer.from([id])), ber(0x61, ber(10, Buffer.from([c])), ber(4, ''), ber(4, '')));
    eq(
      await logins(
        talk(
          389,
          [
            [0, bind(1, 'cn=app,dc=example', 'svc-pw')],
            [1, back(1, 49)],
            [0, bind(2, 'cn=app,dc=example', 'svc-pw2')],
            [1, back(2, 0)],
            [0, bind(3, '', '')],
            [1, back(3, 0)],
          ],
          o,
        ),
      ),
      [
        ['ldap', 'bind', 'cn=app,dc=example', 'svc-pw', 'no'],
        ['ldap', 'bind', 'cn=app,dc=example', 'svc-pw2', 'yes'],
      ],
      'LDAP' + m,
    );
  }
  const key = (s) =>
    [...s].flatMap((c) => [
      [0, c],
      [1, c],
    ]);
  const nek = (s) => [...s].map((c) => [0, c]);
  eq(
    await logins(
      talk(23, [
        [1, B('\xff\xfd\x18\xff\xfb\x01Ubuntu 22.04\r\nsrv login: ')],
        [0, '\xff\xfb\x18\xff\xfa\x18\0xterm\xff\xf0'],
        ...key('anx\x7fa'),
        [0, '\r\0'],
        [1, '\r\nPassword: '],
        ...nek('bad'),
        [0, '\r\0'],
        [1, '\r\nLogin incorrect\r\nsrv login: '],
        ...key('ana'),
        [0, '\r\0'],
        [1, '\r\nPassword: '],
        ...nek('g00d'),
        [0, '\r\0'],
        [1, '\r\nLast login: Mon\r\nana@srv:~$ '],
        ...key('ls'),
        [0, '\r\0'],
      ]),
    ),
    [
      ['telnet', 'user', 'ana', 'bad', 'no'],
      ['telnet', 'user', 'ana', 'g00d', 'yes'],
    ],
    'Telnet, one key at a time',
  );
  eq(
    await logins(
      talk(23, [
        [1, '\r\nUser Access Verification\r\n\r\nPassword: '],
        [0, 'cisco\r\n'],
        [1, '\r\nrouter>'],
        [0, 'enable\r\n'],
        [1, 'enable\r\nPassword: '],
        [0, 'secret\r\n'],
        [1, '\r\nrouter#'],
      ]),
    ),
    [
      ['telnet', 'user', '', 'cisco', 'yes'],
      ['telnet', 'user', '', 'secret', 'yes'],
    ],
    'Telnet of a router',
  );
  eq(
    await logins(
      talk(23, [
        [1, U('Usuário: ')],
        [0, 'joao\r\n'],
        [1, 'Senha: '],
        [0, 'abc\r\n'],
        [1, U('Senha inválida\r\nUsuário: ')],
      ]),
    ),
    [['telnet', 'user', 'joao', 'abc', 'no']],
    'Telnet in Portuguese',
  );
  // HTTP
  const basic = (u) => 'Authorization: Basic ' + b64(u) + '\r\n';
  eq(
    await logins(
      talk(80, [
        req('GET', '/', basic('ana:a:b')),
        ans('401 no', 'x'),
        req('GET', '/', basic('ana:good')),
        ans('200 OK', 'x'),
        req('GET', '/2', basic('ana:good')),
        ans('200 OK', 'x'),
        req('GET', '/3', 'Authorization: Digest username="rui", realm="x", nonce="1", uri="/3", response="0"\r\n'),
        ans('200 OK', 'x'),
      ]),
    ),
    [
      ['http', 'basic', 'ana', 'a:b', 'no'],
      ['http', 'basic', 'ana', 'good', 'yes'],
      ['http', 'digest', 'rui', null, 'yes'],
    ],
    'HTTP, in the headers',
  );
  {
    const r = (
      await all(
        talk(80, [
          req('GET', '/', basic('ana:good')),
          ans('200 OK', 'x'),
          req('GET', '/2', basic('ana:good')),
          ans('200 OK', 'x'),
        ]),
      )
    ).logins;
    eq([r.length, r[0].n, r[0].yes, r[0].host], [1, 2, 2, 'app.example.com'], 'the same login is one line');
  }
  const FU = 'Content-Type: application/x-www-form-urlencoded\r\n';
  const FJ = 'Content-Type: application/json\r\n';
  eq(
    await logins(
      talk(80, [
        req('POST', '/login', FU, 'csrf=1&log=ana%40example.com&pwd=p%26w+1&go=1'),
        ans('302 Found'),
        req('POST', '/login', FU, 'username=ana&password=no'),
        ans('401 no'),
        req('POST', '/api', FJ, '{"data":{"email":"ana@example.com","senha":"çedilha"}}'),
        ans('200 OK', '{}'),
        req('POST', '/api', FJ, '{"name":"ana","note":"password"}'),
        ans('200 OK', '{}'),
        req('GET', '/in?user=ana&senha=url1', ''),
        ans('200 OK', 'x'),
      ]),
    ).then((x) => x.map((y) => (y[1] === 'json' ? [...y.slice(0, 3), y[3].length, y[4]] : y))),
    [
      ['http', 'form', 'ana@example.com', 'p&w 1', '?'],
      ['http', 'form', 'ana', 'no', 'no'],
      ['http', 'json', 'ana@example.com', 7, '?'],
      ['http', 'url', 'ana', 'url1', '?'],
    ],
    'HTTP, in a form',
  );
  eq(
    await logins(
      talk(80, [
        [
          0,
          (() => {
            const b =
              '--b0\r\nContent-Disposition: form-data; name="user"\r\n\r\nana\r\n--b0\r\nContent-Disposition: form-data; name="pass"\r\n\r\nmp\r\n--b0--\r\n';
            return `POST /l HTTP/1.1\r\nHost: h\r\nContent-Type: multipart/form-data; boundary=b0\r\nContent-Length: ${b.length}\r\n\r\n${b}`;
          })(),
        ],
        ans('200 OK', 'x'),
      ]),
    ),
    [['http', 'form', 'ana', 'mp', '?']],
    'HTTP, in a form with parts',
  );
  const h2 = [
    [
      0,
      B(
        'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n',
        frame(4, 0, 0, Buffer.alloc(0)),
        frame(
          1,
          4,
          1,
          hs({
            ':method': 'POST',
            ':path': '/login',
            ':authority': 'h2.example',
            'content-type': 'application/x-www-form-urlencoded',
          }),
        ),
        frame(0, 0, 1, B('user=ana&pass')),
        frame(0, 1, 1, B('word=two&next=needle-in-h2')),
      ),
    ],
    [1, B(frame(4, 0, 0, Buffer.alloc(0)), frame(1, 5, 1, hs({ ':status': '403' })))],
    [
      0,
      frame(
        1,
        5,
        3,
        hs({ ':method': 'GET', ':path': '/', ':authority': 'h2.example', authorization: 'Basic ' + b64('rui:h2pw') }),
      ),
    ],
    [1, frame(1, 5, 3, hs({ ':status': '204', 'x-tag': 'head-needle' }))],
  ];
  eq(
    await logins(talk(80, h2)),
    [
      ['h2', 'form', 'ana', 'two', 'no'],
      ['h2', 'basic', 'rui', 'h2pw', 'yes'],
    ],
    'HTTP/2',
  );
  eq(
    await logins([
      ...talk(80, [req('POST', '/s', FU, 'q=password&user=ana'), ans('200 OK', 'x')]),
      ...talk(21, [L('220 hi', 1), L('USER ana'), L('530 no', 1)]),
      ...talk(25, [L('220 mx', 1), L('MAIL FROM:<a@b.c>'), L('250 ok', 1)]),
    ]),
    [],
    'nothing where no password crossed',
  );
  {
    const a = talk(21, [L('220 hi', 1), L('USER ana'), L('331 password', 1), L('PASS half'), L('530 no', 1)]).filter(
      (p, i) => i !== 7,
    );
    ok(!(await logins(a)).some((x) => x[4] === 'yes'), 'a lost packet does not turn into an accepted login');
  }
  return h2;
}

const PNG = png(40, 30);
async function mailT() {
  const plain =
    'From: =?utf-8?B?' +
    U('Ana Conceição').toString('base64') +
    '?= <ana@example.com>\r\nTo: rui@example.com, "Zé" <ze@example.com>\r\nCc: boss@example.com\r\nSubject: =?iso-8859-1?Q?Relat=F3rio_de_mar=E7o?=\r\nDate: Mon, 21 Dec 2026 10:00:00 -0300\r\nMessage-ID: <1@example.com>\r\n';
  const body =
    plain +
    'Content-Type: multipart/mixed; boundary="m"\r\n\r\n--m\r\nContent-Type: multipart/alternative; boundary="a"\r\n\r\n--a\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nOl=E1, segue o relat=\r\n=F3rio.\r\n..ponto\r\n--a\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n' +
    U(
      '<html><head><style>x{}</style><script>alert(1)</script></head><body><p>Ol&aacute;, <b>segue</b></p><a href="http://203.0.113.9/x?a=1&amp;b=2">https://bank.example.com/login</a><br><a href="https://www.example.com/a">example.com</a><img src="https://t.example/p.gif" alt="logo"></body></html>',
    )
      .toString('base64')
      .replace(/.{76}/g, '$&\r\n') +
    '\r\n--a--\r\n--m\r\nContent-Type: image/png; name="foto.png"\r\nContent-Disposition: attachment; filename="foto.png"\r\nContent-Transfer-Encoding: base64\r\n\r\n' +
    PNG.toString('base64').replace(/.{76}/g, '$&\r\n') +
    '\r\n--m--\r\n';
  const smtp = talk(25, [
    L('220 mx', 1),
    L('EHLO x'),
    L('250 ok', 1),
    L('MAIL FROM:<bounce@example.net>'),
    L('250 ok', 1),
    L('RCPT TO:<rui@example.com>'),
    L('250 ok', 1),
    L('RCPT TO:<ze@example.com>'),
    L('250 ok', 1),
    L('DATA'),
    L('354 go', 1),
    [0, body + '.\r\n'],
    L('250 2.0.0 queued as 77', 1),
    L('QUIT'),
    L('221 bye', 1),
  ]);
  const r = await all(smtp);
  const M = r.mails[0];
  eq(r.mails.length, 1, 'one message');
  eq(
    [M.from, M.to, M.cc, M.subj, M.date, M.who, M.rcpt, M.code, M.ans],
    [
      'Ana Conceição <ana@example.com>',
      'rui@example.com, "Zé" <ze@example.com>'.replace('Zé', Buffer.from('Zé', 'latin1').toString('utf8')),
      'boss@example.com',
      'Relatório de março',
      Date.parse('2026-12-21T13:00:00Z') / 1000,
      'bounce@example.net',
      ['rui@example.com', 'ze@example.com'],
      250,
      '2.0.0 queued as 77',
    ],
    'who, to whom and about what',
  );
  eq(M.text, 'Olá, segue o relatório.\n.ponto', 'the text, without the encoding');
  eq(M.page, 'Olá, segue\nhttps://bank.example.com/login\nexample.com[logo]', 'the page, as text');
  eq(
    [M.links.map((l) => [l.to, l.w]), M.imgs],
    [
      [
        ['http://203.0.113.9/x?a=1&b=2', 'diff'],
        ['https://www.example.com/a', ''],
      ],
      1,
    ],
    'links, and the one that lies',
  );
  const f = r.list.find((x) => x.name === 'foto.png');
  ok(f && f.ml === M.key, 'the attachment knows its message');
  ok(
    r.pics.get(f.key) && r.pics.get(f.key).size === PNG.length && r.pics.get(f.key).type === 'image/png',
    'a small picture is kept',
  );
  {
    const t = await E.takeFiles(cap(smtp), {}, [f]);
    ok(t.blob && Buffer.from(await t.blob.arrayBuffer()).equals(PNG), 'and can still be downloaded');
  }
  {
    const p = await all(
      talk(110, [
        L('+OK hi', 1),
        L('RETR 1'),
        L('+OK', 1),
        [
          1,
          body.replace(
            'Subject:',
            'Reply-To: x@evil.example\r\nAuthentication-Results: mx; spf=fail smtp.mailfrom=x; dkim=none; dmarc=fail (p=none)\r\nSubject:',
          ) + '.\r\n',
        ],
        L('RETR 1'),
        L('+OK', 1),
        [1, body + '.\r\n'],
      ]),
    );
    eq(
      [p.mails.length, p.mails[0].auth, p.mails[0].rdiff, p.mails[0].up],
      [2, { spf: 'fail', dkim: 'none', dmarc: 'fail' }, true, 0],
      'POP3, with the checks of the server',
    );
  }
  {
    const t = (no, s) => `* ${no} FETCH (${s})\r\n`;
    const lt = (k, s) => `${k} {${B(s).length}}\r\n${s}`;
    const im = await all(
      talk(143, [
        L('* OK', 1),
        L('a1 SELECT INBOX'),
        L('a1 OK', 1),
        L('a2 UID FETCH 7 (BODYSTRUCTURE BODY.PEEK[HEADER])'),
        [
          1,
          t(
            3,
            'UID 7 BODYSTRUCTURE (("TEXT" "HTML" ("CHARSET" "utf-8") NIL NIL "QUOTED-PRINTABLE" 40 2 NIL NIL NIL)("IMAGE" "PNG" ("NAME" "foto.png") NIL NIL "BASE64" 420 NIL ("attachment" ("FILENAME" "foto.png")) NIL) "MIXED") ' +
              lt('BODY[HEADER]', plain + '\r\n'),
          ),
        ],
        L('a2 OK', 1),
        L('a3 UID FETCH 7 (BODY.PEEK[1])'),
        [1, t(3, 'UID 7 ' + lt('BODY[1]', '<p>Ol=C3=A1 <a href=3D"http://x.example/">aqui</a></p>'))],
        L('a3 OK', 1),
        L('a4 UID FETCH 7 (BODY.PEEK[2])'),
        [1, t(3, 'UID 7 ' + lt('BODY[2]', PNG.toString('base64')))],
        L('a4 OK', 1),
        L('a5 UID FETCH 8 (BODY.PEEK[HEADER])'),
        [1, t(4, 'UID 8 ' + lt('BODY[HEADER]', 'Subject: only listed\r\n\r\n'))],
        L('a5 OK', 1),
      ]),
    );
    eq(
      [
        im.mails.length,
        im.mails[0].subj,
        im.mails[0].page,
        im.mails[0].links.map((l) => l.to),
        im.list.map((x) => [x.name, x.ml === im.mails[0].key]),
      ],
      [1, 'Relatório de março', 'Olá aqui', ['http://x.example/'], [['foto.png', true]]],
      'IMAP, a message read in parts',
    );
    const w = im.list[0];
    const g = await E.takeFiles(cap(talk(143, [])), {}, []).catch(() => 0);
    ok(w.sha === crypto.createHash('sha256').update(PNG).digest('hex') && g, 'its attachment is whole');
  }
  {
    const p = await all(smtp.filter((x, i) => !(x.d.length > 1000)));
    ok(!p.mails.length || p.mails[0].st === 'cut', 'a message with a lost packet says so');
  }
  {
    const evil = '<'.repeat(60000) + '<a "'.repeat(60000);
    const t0 = Date.now();
    await all(
      talk(25, [
        L('220', 1),
        L('DATA'),
        L('354', 1),
        [0, 'Content-Type: text/html\r\n\r\n' + evil + '\r\n.\r\n'],
        L('250 ok', 1),
      ]),
    );
    ok(Date.now() - t0 < 9000, 'a page made to be slow: ' + (Date.now() - t0) + ' ms');
  }
  return { smtp, body };
}

async function searchT(h2, smtp) {
  const look = async (a, s, x = {}) => {
    const H = [];
    const r = await E.searchIn(cap(a), {}, { mode: 'text', s, ...x }, null, (l) => {
      if (l) H.push(...l);
    });
    return { ...r, H };
  };
  const small = async (a, s, x) => {
    const r = await look(a, s, x);
    return [r.n, r.H.map((h) => [h.via, h.how, h.m])];
  };
  for (const cut of [1400, 1, 3, 64]) {
    const a = talk(
      9000,
      [
        [0, 'x'.repeat(100) + 'My CPF is 529.982.247-25, ok. ' + 'y'.repeat(200)],
        [1, 'cmd.exe /c CMD.EXE'],
      ],
      { cut },
    );
    const m = ', packets of ' + cut;
    {
      const r = await look(a, '529.982.247-25');
      eq([r.n, r.convs], [1, 1], 'a number' + m);
      const h = r.H[0];
      eq(
        [h.pre.slice(-10), h.m, h.post.slice(0, 5), h.a, h.bp],
        ['My CPF is ', '529.982.247-25', ', ok.', '10.0.0.5', 9000],
        'what is around it' + m,
      );
      eq(h.post.length, 64, 'as much after as it can' + m);
      ok(h.i === 4 + Math.floor(110 / cut), 'the packet where it starts' + m + ': ' + h.i);
    }
    eq((await look(a, 'cmd.exe')).n, 2, 'capitals do not matter' + m);
    eq((await look(a, 'cmd.exe', { cs: 1 })).n, 1, 'capitals matter' + m);
    eq((await look(a, '636D 64 2e', { mode: 'hex' })).n, 1, 'in hexadecimal' + m);
    eq(
      (await small(a, '\\d{3}\\.\\d{3}\\.\\d{3}-\\d{2}', { mode: 're' }))[1],
      [['raw', 're', '529.982.247-25']],
      'a pattern' + m,
    );
    eq(
      (await small(a, 'y{2,}', { mode: 're' }))[1].map((x) => x[2].length),
      [200],
      'the longest that matches' + m,
    );
  }
  eq(
    (
      await small(
        talk(9000, [
          [
            0,
            B(
              U('João Conceição '),
              Buffer.from('CONCEIÇÃO', 'latin1'),
              ' ',
              Buffer.from('Conceição', 'utf16le'),
              ' q=Concei%C3%A7%C3%A3o',
            ),
          ],
        ]),
        'conceição',
      )
    )[1].map((x) => x[1]),
    ['utf8', 'latin1', 'utf16', 'pct'],
    'the ways to write an accent',
  );
  eq((await small(talk(9000, [[0, U('Ação AÇÃO')]]), 'ação', { mode: 're' }))[0], 2, 'an accent in a pattern');
  const gz = zlib.gzipSync('secret '.padStart(9000, '.') + 'needle-in-gzip here');
  const ch = (s) => s.map((x) => x.length.toString(16) + '\r\n' + x + '\r\n').join('') + '0\r\n\r\n';
  eq(
    await small(talk(80, [req('GET', '/', ''), ans('200 OK', gz, 'Content-Encoding: gzip\r\n')]), 'needle-in-gzip'),
    [1, [['zip', 'utf8', 'needle-in-gzip']]],
    'inside a compressed answer',
  );
  eq(
    await small(
      talk(80, [
        req('GET', '/', ''),
        [1, 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n' + ch(['one nee', 'dle and a needle'])],
      ]),
      'needle',
    ),
    [
      2,
      [
        ['body', 'utf8', 'needle'],
        ['raw', 'utf8', 'needle'],
      ],
    ],
    'between two pieces of an answer, and nothing twice',
  );
  eq((await small(talk(80, h2), 'needle-in-h2'))[1], [['h2', 'utf8', 'needle-in-h2']], 'inside HTTP/2');
  eq((await small(talk(80, h2), 'password=two'))[1], [['h2', 'utf8', 'password=two']], 'between two frames of HTTP/2');
  eq((await small(talk(80, h2), 'head-needle'))[1], [['head', 'utf8', 'head-needle']], 'in a header of HTTP/2');
  eq(
    (await small(smtp, 'relatório.'))[1].map((x) => x[0]),
    ['mail'],
    'inside a message',
  );
  ok(
    (await small(smtp, 'Conceição'))[1].some((x) => x[0] === 'mail'),
    'in the name of who sent it',
  );
  {
    const q = B(
      Buffer.from([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3]),
      'www',
      Buffer.from([7]),
      'example',
      Buffer.from([3]),
      'com',
      Buffer.from([0, 0, 1, 0, 1]),
    );
    eq(
      (await small([dgram('10.0.0.5', 5000, '10.0.0.1', 53, q)], 'www.example.com'))[1],
      [['dns', 'utf8', 'www.example.com']],
      'a name in DNS',
    );
  }
  eq((await small([dgram('10.0.0.5', 5000, '10.0.0.1', 514, B('<13>user root'))], 'ROOT'))[0], 1, 'in UDP');
  eq(
    (await small([dgram('10.0.0.5', 0, '10.0.0.1', 0, B('\x08\0\0\0\0\0\0\0tunnel-data'), 1)], 'tunnel-data'))[0],
    1,
    'in ICMP',
  );
  {
    const a = talk(9000, [[0, 'abc'.repeat(4000)]]);
    const r = await look(a, 'abc');
    eq([r.n, r.H.length], [4000, 4000], 'many');
    const z = await look(talk(9000, [[0, 'ab'.repeat(8000)]]), 'ab');
    eq([z.n, z.H.length, z.max], [8000, 5000, 5000], 'the count goes on when the list is full');
  }
  {
    const a = talk(9000, [[0, 'aaaa' + 'b'.repeat(1396) + 'cccc']]);
    const r = await look(
      a.filter((x, i) => i !== 3),
      'cccc',
    );
    eq(r.n, 1, 'after a lost packet');
  }
  for (const [q, e] of [
    [{ mode: 'text', s: ' ' }, 'sr.e.empty'],
    [{ mode: 'text', s: 'a' }, 'sr.e.short'],
    [{ mode: 'hex', s: 'zz' }, 'sr.e.hex'],
    [{ mode: 'hex', s: '4d5' }, 'sr.e.hex'],
    [{ mode: 're', s: '(' }, 'sr.e.re'],
    [{ mode: 're', s: 'a*' }, 'sr.e.re0'],
  ]) {
    let g = '';
    try {
      E.needle(q);
    } catch (x) {
      g = x.message;
    }
    eq(g, e, 'a question that can not be answered: ' + q.s);
  }
}
(async () => {
  const h2 = await loginsT();
  const { smtp } = await mailT();
  await searchT(h2, smtp);
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})();
