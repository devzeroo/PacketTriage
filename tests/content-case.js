// Conversations written by hand, for the tests of the content, and an exercise with a known answer for each screen:
//   node tests/content-case.js out.pcap
// Everything here is invented: the names, the passwords and the messages.
const C = require('./pcap.js');
const zlib = require('zlib');
const B = (...x) => Buffer.concat(x.map((y) => (Buffer.isBuffer(y) ? y : Buffer.from(y, 'latin1'))));
const b64 = (s) => Buffer.from(s, 'latin1').toString('base64');
const U = (s) => Buffer.from(s, 'utf8');
let clock = 1797000000;
let cport = 40000;
const ip = (s) => Buffer.from(s.split('.').map(Number));
function seg(a, sp, b, dp, sq, ack, fl, data) {
  const d = Buffer.alloc(54 + data.length);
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
function dgram(a, sp, b, dp, data, pn = 17) {
  const h = pn === 17 ? 42 : 34;
  const d = Buffer.alloc(h + data.length);
  d.writeUInt16BE(0x800, 12);
  d[14] = 0x45;
  d.writeUInt16BE(h - 14 + data.length, 16);
  d[22] = 64;
  d[23] = pn;
  ip(a).copy(d, 26);
  ip(b).copy(d, 30);
  if (pn === 17) {
    d.writeUInt16BE(sp, 34);
    d.writeUInt16BE(dp, 36);
    d.writeUInt16BE(8 + data.length, 38);
  }
  data.copy(d, h);
  return { t: (clock += 0.001), len: d.length, d };
}
// say: [who, bytes] with who 0 = client, 1 = server. o.cut: size of the packets
function talk(port, say, o = {}) {
  const c = o.c || '10.0.0.5';
  const s = o.s || '93.184.216.34';
  const cp = ++cport;
  const q = [0xfffff000, 5000];
  const out = [];
  const put = (w, fl, d) => {
    out.push(w ? seg(s, port, c, cp, q[1], q[0], fl, d) : seg(c, cp, s, port, q[0], q[1], fl, d));
    q[w] += d.length + (fl & 3 ? 1 : 0);
  };
  const E0 = Buffer.alloc(0);
  const k = o.cut || 1400;
  put(0, 2, E0);
  put(1, 18, E0);
  put(0, 16, E0);
  for (const [w, x] of say) {
    const b = B(x);
    for (let i = 0; i < b.length; i += k) put(w, 24, b.subarray(i, i + k));
  }
  put(1, 17, E0);
  put(0, 17, E0);
  put(1, 16, E0);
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
const wait = (s) => {
  clock += s;
};
const addr = (s) =>
  s.includes(':')
    ? Buffer.from(
        s.split(':').flatMap((x) => {
          const v = parseInt(x, 16);
          return [v >> 8, v & 255];
        }),
      )
    : Buffer.from(s.split('.').map(Number));
// one conversation with the clock in the hands of the test. IPv6 when the addresses are. id: IP ID of the next packet, 0 for none
let lport = 20000;
function line(a, b, dp, t, o = {}) {
  const sp = ++lport;
  const q = [1000, 9000];
  const v6 = a.includes(':');
  const out = o.to || [];
  let id = o.id === 0 ? 0 : 1;
  const c = {
    t,
    out,
    q,
    put(w, fl, data = '', seq, ack) {
      const d = B(data);
      const h = v6 ? 40 : 20;
      const x = Buffer.alloc(14 + h + 20 + d.length);
      const [s, e] = w ? [b, a] : [a, b];
      x.writeUInt16BE(v6 ? 0x86dd : 0x800, 12);
      if (v6) {
        x[14] = 0x60;
        x.writeUInt16BE(20 + d.length, 18);
        x[20] = 6;
        x[21] = 64;
        addr(s).copy(x, 22);
        addr(e).copy(x, 38);
      } else {
        x[14] = 0x45;
        x.writeUInt16BE(40 + d.length, 16);
        x.writeUInt16BE(id ? id++ : 0, 18);
        x[22] = 64;
        x[23] = 6;
        addr(s).copy(x, 26);
        addr(e).copy(x, 30);
      }
      const p = 14 + h;
      x.writeUInt16BE(w ? dp : sp, p);
      x.writeUInt16BE(w ? sp : dp, p + 2);
      x.writeUInt32BE((seq ?? q[w]) >>> 0, p + 4);
      x.writeUInt32BE(fl & 16 ? (ack ?? q[1 - w]) >>> 0 : 0, p + 8);
      x[p + 12] = 0x50;
      x[p + 13] = fl;
      x.writeUInt16BE(65000, p + 14);
      d.copy(x, p + 20);
      if (seq === undefined) q[w] += d.length + (fl & 3 ? 1 : 0);
      const r = { t: 1797000000 + c.t, len: x.length, d: x };
      out.push(r);
      return r;
    },
    copy(dt = 0.0002) {
      const l = out[out.length - 1];
      out.push({ ...l, t: l.t + dt });
    },
    open() {
      c.put(0, 2);
      c.t += 0.01;
      c.put(1, 18);
      c.t += 0.01;
      c.put(0, 16);
      c.t += 0.01;
      return c;
    },
    close() {
      c.t += 0.01;
      c.put(0, 17);
      c.t += 0.01;
      c.put(1, 17);
      c.t += 0.01;
      c.put(0, 16);
      return c;
    },
  };
  return c;
}
const L = (s, w = 0) => [w, s + '\r\n'];
// a picture: a chart with bars
function png(w, h, rgb = [66, 107, 227]) {
  const row = [];
  for (let y = 0; y < h; y++) {
    const r = Buffer.alloc(1 + w * 3, 245);
    r[0] = 0;
    for (let x = 0; x < w; x++) {
      const k = Math.floor((x / w) * 8);
      const on = (x / w) * 8 - k < 0.7 && y > h - ((((k * 37) % 80) + 15) / 100) * h;
      if (on) for (let c = 0; c < 3; c++) r[1 + x * 3 + c] = rgb[c];
    }
    row.push(r);
  }
  const part = (t, d) => {
    const b = B(t, d);
    const o = Buffer.alloc(8);
    o.writeUInt32BE(d.length);
    o.writeUInt32BE(zlib.crc32(b), 4);
    return B(o.subarray(0, 4), b, o.subarray(4));
  };
  const d = Buffer.alloc(13);
  d.writeUInt32BE(w);
  d.writeUInt32BE(h, 4);
  d[8] = 8;
  d[9] = 2;
  return B(
    '\x89PNG\r\n\x1a\n',
    part('IHDR', d),
    part('IDAT', zlib.deflateSync(Buffer.concat(row))),
    part('IEND', Buffer.alloc(0)),
  );
}

function exercise() {
  clock = Date.UTC(2026, 11, 26, 13) / 1000;
  const A = [];
  const go = (gap, ...x) => {
    wait(gap);
    A.push(...talk(...x));
  };
  const http = (me, u, h, b = '', host = 'intranet.example.com') => [
    0,
    B(
      `${me} ${u} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: Mozilla/5.0\r\n${h}${b ? `Content-Length: ${B(b).length}\r\n` : ''}\r\n`,
      b,
    ),
  ];
  const ans = (c, b = '', h = '') => [1, B(`HTTP/1.1 ${c}\r\n${h}Content-Length: ${B(b).length}\r\n\r\n`, b)];
  const w76 = (b) => b.toString('base64').replace(/.{76}/g, '$&\r\n');
  const FILES = '10.20.0.30';
  const SW = '10.20.0.2';
  const MAIL = '198.51.100.25';
  const WEB = '10.20.0.71';
  const DC = '10.20.0.10';
  const PRN = '10.20.0.90';
  const pc = (n) => '10.20.10.' + n;
  const FU = 'Content-Type: application/x-www-form-urlencoded\r\n';
  const name = (q, a) => {
    const n = q.split('.').map((x) => B(Buffer.from([x.length]), x));
    const Q = B(...n, Buffer.from([0, 0, 1, 0, 1]));
    const id = Buffer.from([1, A.length & 255]);
    const c = pc(21);
    wait(0.4);
    A.push(
      dgram(c, 53000, DC, 53, B(id, Buffer.from([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]), Q)),
      dgram(
        DC,
        53,
        c,
        53000,
        B(
          id,
          Buffer.from([0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]),
          Q,
          Buffer.from([0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]),
          ip(a),
        ),
      ),
    );
  };
  for (const [q, a] of [
    ['intranet.example.com', WEB],
    ['mail.example.com', MAIL],
    ['files.example.com', FILES],
  ]) {
    name(q, a);
  }
  // FTP: three passwords, the last one is right
  go(
    1,
    21,
    [
      L('220 files.example.com FTP', 1),
      L('USER backup'),
      L('331 Password required', 1),
      L('PASS backup'),
      L('530 Login incorrect', 1),
      L('USER backup'),
      L('331 Password required', 1),
      L('PASS Backup2025'),
      L('530 Login incorrect', 1),
      L('USER backup'),
      L('331 Password required', 1),
      L('PASS Bkp#2026!noite'),
      L('230 Logged in', 1),
      L('QUIT'),
      L('221 Bye', 1),
    ],
    { c: pc(40), s: FILES },
  );
  // Telnet of a switch, one key at a time
  const key = (s) =>
    [...s].flatMap((c) => [
      [0, c],
      [1, c],
    ]);
  const dark = (s) => [...s].map((c) => [0, c]);
  go(
    2,
    23,
    [
      [1, '\xff\xfb\x01\xff\xfb\x03\r\nSW-CORE-01\r\n\r\nUsername: '],
      ...key('admin'),
      [0, '\r\0'],
      [1, '\r\nPassword: '],
      ...dark('Switch-Core-7'),
      [0, '\r\0'],
      [1, '\r\n\r\nSW-CORE-01#'],
      ...key('show running-config'),
      [0, '\r\0'],
      [1, '\r\nhostname SW-CORE-01\r\nsnmp-server community publica RO\r\nSW-CORE-01#'],
    ],
    { c: pc(12), s: SW },
  );
  // the pages of the company: a form, a printer, a page that came compressed and a picture
  go(
    2,
    80,
    [
      http('GET', '/login', ''),
      ans('200 OK', '<html><form method=post>matricula senha</form></html>', 'Content-Type: text/html\r\n'),
      http('POST', '/login', FU, 'matricula=joana.lima&senha=Verao%402026&entrar=1'),
      ans('302 Found', '', 'Location: /painel\r\n'),
      http('GET', '/painel', ''),
      ans(
        '200 OK',
        zlib.gzipSync(
          U(
            '<html><h1>Cadastro de clientes</h1><table><tr><td>Marina Duarte Conceição</td><td>CPF 529.982.247-25</td></tr></table></html>'.padEnd(
              3000,
              ' ',
            ),
          ),
        ),
        'Content-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\n',
      ),
      http('GET', '/img/vendas.png', ''),
      ans('200 OK', png(640, 360), 'Content-Type: image/png\r\n'),
      http('GET', '/img/logo.png', ''),
      ans('200 OK', png(160, 160, [55, 198, 144]), 'Content-Type: image/png\r\n'),
    ],
    { c: pc(21), s: WEB },
  );
  go(
    1,
    80,
    [
      http('GET', '/', `Authorization: Basic ${b64('admin:admin')}\r\n`, '', 'printer.example.com'),
      ans('200 OK', '<html>Printer</html>', 'Content-Type: text/html\r\n'),
    ],
    { c: pc(12), s: PRN },
  );
  go(
    1,
    80,
    [
      http(
        'POST',
        '/api/session',
        'Content-Type: application/json\r\n',
        U('{"email":"paulo.reis@example.com","password":"errada123"}'),
      ),
      ans('401 Unauthorized', '{"error":"invalid"}', 'Content-Type: application/json\r\n'),
    ],
    { c: pc(33), s: WEB },
  );
  // LDAP: a program that asks the directory with its password open
  const ber = (t, ...x) => {
    const b = B(...x);
    return B(Buffer.from([t, b.length]), b);
  };
  go(
    1,
    389,
    [
      [
        0,
        ber(
          0x30,
          ber(2, Buffer.from([1])),
          ber(
            0x60,
            ber(2, Buffer.from([3])),
            ber(4, 'cn=svc-erp,ou=services,dc=example,dc=com'),
            ber(0x80, 'Erp-Svc-2024'),
          ),
        ),
      ],
      [1, ber(0x30, ber(2, Buffer.from([1])), ber(0x61, ber(10, Buffer.from([0])), ber(4, ''), ber(4, '')))],
    ],
    { c: WEB, s: DC },
  );
  // a CPF cut between two packets, and a shell
  go(
    1,
    9000,
    [
      [0, 'EXPORT;Marina Duarte;529.98'],
      [0, '2.247-25;SP\r\n'],
      [1, 'OK\r\n'],
    ],
    { c: WEB, s: FILES },
  );
  go(
    2,
    4444,
    [
      [0, 'Microsoft Windows [Version 10.0.19045]\r\n\r\nC:\\Windows\\System32\\cmd.exe\r\nC:\\Users\\paulo>'],
      [1, 'whoami\n'],
      [0, 'whoami\r\nexample\\paulo.reis\r\n\r\nC:\\Users\\paulo>'],
    ],
    { c: pc(33), s: '203.0.113.66' },
  );
  // e-mail sent, with a spreadsheet
  const csvA = U(
    'nome;cpf;valor\r\nMarina Duarte Conceição;529.982.247-25;1250,00\r\nCarlos Prado;111.444.777-35;980,00\r\n',
  );
  const out =
    'From: Joana Lima <joana.lima@example.com>\r\nTo: Financeiro <financeiro@example.com>\r\nSubject: =?utf-8?B?' +
    U('Relatório de março').toString('base64') +
    '?=\r\nDate: Sat, 26 Dec 2026 10:15:00 -0300\r\nMessage-ID: <out-1@example.com>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="xx1"\r\n\r\n--xx1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n' +
    w76(
      U(
        'Olá, equipe.\n\nSegue a planilha do mês com o gráfico de vendas. O CPF da Marina foi corrigido.\n\nAbraços,\nJoana',
      ),
    ) +
    '\r\n--xx1\r\nContent-Type: text/csv; name="clientes.csv"\r\nContent-Disposition: attachment; filename="clientes.csv"\r\nContent-Transfer-Encoding: base64\r\n\r\n' +
    w76(csvA) +
    '\r\n--xx1\r\nContent-Type: image/png; name="vendas.png"\r\nContent-Disposition: attachment; filename="vendas.png"\r\nContent-Transfer-Encoding: base64\r\n\r\n' +
    w76(png(480, 300)) +
    '\r\n--xx1--\r\n';
  go(
    3,
    587,
    [
      L('220 mail.example.com ESMTP', 1),
      L('EHLO pc21'),
      L('250-mail.example.com', 1),
      L('250 AUTH LOGIN PLAIN', 1),
      L('AUTH LOGIN'),
      L('334 VXNlcm5hbWU6', 1),
      L(b64('joana.lima@example.com')),
      L('334 UGFzc3dvcmQ6', 1),
      L(b64('Verao@2026')),
      L('235 2.7.0 Authentication successful', 1),
      L('MAIL FROM:<joana.lima@example.com>'),
      L('250 2.1.0 Ok', 1),
      L('RCPT TO:<financeiro@example.com>'),
      L('250 2.1.5 Ok', 1),
      L('DATA'),
      L('354 End data with <CR><LF>.<CR><LF>', 1),
      [0, out + '.\r\n'],
      L('250 2.0.0 Ok: queued as 4F2A1', 1),
      L('QUIT'),
      L('221 2.0.0 Bye', 1),
    ],
    { c: pc(21), s: MAIL },
  );
  // e-mail read: one that is fine and one that is a trap
  const good =
    'From: "Carlos Prado" <carlos.prado@example.org>\r\nTo: paulo.reis@example.com\r\nSubject: Almoço na sexta?\r\nDate: Fri, 25 Dec 2026 18:02:00 -0300\r\nMessage-ID: <in-1@example.org>\r\nAuthentication-Results: mail.example.com; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nOi, Paulo.\r\n\r\nVamos ao restaurante novo na sexta? O cardápio está em https://restaurante.example/cardapio\r\n\r\nCarlos\r\n';
  const page =
    '<html><head><style>p{color:#333}</style></head><body><img src="https://track.example.net/open.gif?id=77" width=1 height=1><p>Prezado cliente,</p><p>Sua fatura vence <b>hoje</b>. Para n&atilde;o ter o acesso bloqueado, confirme os seus dados em:</p><p><a href="http://203.0.113.66/banco/entrar.php">https://www.banco.example/minha-conta</a></p><p>O boleto est&aacute; no anexo.</p><script>document.write("x")</script></body></html>';
  const trap =
    'Return-Path: <bounce@mailer.example.net>\r\nFrom: "Banco Exemplo" <atendimento@banco.example>\r\nReply-To: suporte@cobranca.example.net\r\nTo: paulo.reis@example.com\r\nSubject: =?utf-8?Q?Fatura_vencida:_evite_o_bloqueio?=\r\nDate: Sat, 26 Dec 2026 07:40:00 -0300\r\nMessage-ID: <in-2@mailer.example.net>\r\nAuthentication-Results: mail.example.com; spf=fail smtp.mailfrom=mailer.example.net; dkim=none; dmarc=fail header.from=banco.example\r\nContent-Type: multipart/mixed; boundary="yy2"\r\n\r\n--yy2\r\nContent-Type: multipart/alternative; boundary="zz3"\r\n\r\n--zz3\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSua fatura vence hoje. Veja o boleto no anexo.\r\n--zz3\r\nContent-Type: text/html; charset=utf-8\r\n\r\n' +
    page +
    '\r\n--zz3--\r\n--yy2\r\nContent-Type: application/pdf; name="boleto.pdf"\r\nContent-Disposition: attachment; filename="boleto.pdf"\r\nContent-Transfer-Encoding: base64\r\n\r\n' +
    w76(B('MZ', Buffer.alloc(2500, 0x41), 'This is not a real program. It is part of an exercise.')) +
    '\r\n--yy2--\r\n';
  const u8 = (s) => U(s).toString('latin1');
  go(
    3,
    110,
    [
      L('+OK POP3 ready', 1),
      L('USER paulo.reis'),
      L('+OK', 1),
      L('PASS paulo123'),
      L('-ERR [AUTH] invalid', 1),
      L('USER paulo.reis'),
      L('+OK', 1),
      L('PASS Paulo-1990'),
      L('+OK 2 messages', 1),
      L('LIST'),
      L('+OK', 1),
      [1, '1 700\r\n2 5200\r\n.\r\n'],
      L('RETR 1'),
      L('+OK 700 octets', 1),
      [1, u8(good) + '.\r\n'],
      L('RETR 2'),
      L('+OK 5200 octets', 1),
      [1, trap + '.\r\n'],
      L('QUIT'),
      L('+OK bye', 1),
    ],
    { c: pc(33), s: MAIL },
  );
  // IMAP: a phone that asks for the parts of a message one by one
  const f = (k, s) => `${k} {${B(s).length}}\r\n${s}`;
  const note =
    'From: RH <rh@example.com>\r\nTo: joana.lima@example.com\r\nSubject: Holerite de dezembro\r\nDate: Sat, 26 Dec 2026 09:00:00 -0300\r\nMessage-ID: <rh-9@example.com>\r\n\r\n';
  go(
    3,
    143,
    [
      L('* OK IMAP4rev1 ready', 1),
      L('a1 LOGIN "joana.lima" "Verao@2026"'),
      L('a1 OK LOGIN completed', 1),
      L('a2 SELECT INBOX'),
      L('a2 OK SELECT completed', 1),
      L('a3 UID FETCH 41 (BODYSTRUCTURE BODY.PEEK[HEADER])'),
      [
        1,
        `* 9 FETCH (UID 41 BODYSTRUCTURE ("TEXT" "PLAIN" ("CHARSET" "utf-8") NIL NIL "8BIT" 90 3 NIL NIL NIL) ${f('BODY[HEADER]', note)})\r\n`,
      ],
      L('a3 OK', 1),
      L('a4 UID FETCH 41 (BODY[1])'),
      [
        1,
        `* 9 FETCH (UID 41 ${f('BODY[1]', u8('Joana, o seu holerite já está no portal.\r\nA senha do arquivo são os 3 primeiros dígitos do seu CPF.\r\n'))})\r\n`,
      ],
      L('a4 OK', 1),
      L('a5 LOGOUT'),
      L('a5 OK', 1),
    ],
    { c: pc(22), s: MAIL },
  );
  return A;
}
module.exports = { B, U, b64, L, talk, line, dgram, cap, png, exercise };
if (require.main === module) {
  require('fs').writeFileSync(process.argv[2], cap(exercise()));
  console.log(process.argv[2]);
}
