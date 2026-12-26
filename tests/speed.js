// node tests/speed.js [shape]
// A capture four times larger may take about four times longer to analyze, not sixteen. Each shape below once had, or could
// have, a search inside another search. The comparison is between two sizes on the same machine, so a slow computer does not fail it.
const { Engine } = require('./load.js');
const { write } = require('./pcap.js');

const SMALL = 2500;
const TIMES = 4;
const LIMIT = 9;
const ENOUGH = 400; // below ENOUGH ms the larger one is fast, whatever the ratio
const NET = { h: Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000', 'hex') };

/* ---- packets ---- */
const u16 = (v) => [(v >> 8) & 255, v & 255];
const u32 = (v) => [v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
const ip4 = (s) => s.split('.').map(Number);
const nth = (net, i) => `${net}.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`; // nth('10',5) = 10.0.0.5
const mac = (i) => [2, 0, ...u32(i)];
let number = 0;
function frame(type, body, from = 1, to = 2) {
  return Buffer.from([...mac(to), ...mac(from), ...u16(type), ...body]);
}
function ipv4(a, b, proto, body) {
  number = (number % 65535) + 1;
  return frame(0x800, [
    0x45,
    0,
    ...u16(20 + body.length),
    ...u16(number),
    0,
    0,
    64,
    proto,
    0,
    0,
    ...ip4(a),
    ...ip4(b),
    ...body,
  ]);
}
const udp = (a, b, sp, dp, data) => ipv4(a, b, 17, [...u16(sp), ...u16(dp), ...u16(8 + data.length), 0, 0, ...data]);
const tcp = (a, b, sp, dp, seq, ack, flags, data = []) =>
  ipv4(a, b, 6, [...u16(sp), ...u16(dp), ...u32(seq), ...u32(ack), 0x50, flags, ...u16(64000), 0, 0, 0, 0, ...data]);
const text = (s) => [...Buffer.from(s, 'latin1')];
const [SYN, SYNACK, ACK, PSH, FIN, RST] = [2, 18, 16, 24, 17, 20];
const labels = (name) => [...name.split('.').flatMap((l) => [l.length, ...text(l)]), 0];
function dns(id, name, { reply = false, type = 1, code = 0, edns = false, answers = [] } = {}) {
  const extra = edns ? [0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0] : [];
  const list = answers.flatMap((ip) => [0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, ...ip4(ip)]);
  return [
    ...u16(id),
    reply ? 0x81 : 1,
    reply ? 0x80 | code : 0,
    0,
    1,
    ...u16(answers.length),
    0,
    0,
    0,
    edns ? 1 : 0,
    ...labels(name),
    ...u16(type),
    0,
    1,
    ...list,
    ...extra,
  ];
}
const arp = (op, sm, sip, tip, tm = 0) =>
  frame(
    0x806,
    [0, 1, 8, 0, 6, 4, 0, op, ...mac(sm), ...ip4(sip), ...(tm ? mac(tm) : [0, 0, 0, 0, 0, 0]), ...ip4(tip)],
    sm,
    tm || 0xffffffff,
  );
// one connection with its request and its reply
function talk(out, t, a, b, sp, dp, ask, answer) {
  out(t, tcp(a, b, sp, dp, 100, 0, SYN));
  out(t + 0.0002, tcp(b, a, dp, sp, 900, 101, SYNACK));
  out(t + 0.0004, tcp(a, b, sp, dp, 101, 901, ACK));
  if (ask) out(t + 0.0006, tcp(a, b, sp, dp, 101, 901, PSH, text(ask)));
  if (answer) out(t + 0.0016, tcp(b, a, dp, sp, 901, 101 + ask.length, PSH, text(answer)));
}

/* ---- shapes: what fills a capture of n events ---- */
const page = (code, more = '') => `HTTP/1.1 ${code}\r\n${more}Content-Length: 2\r\n\r\nok`;
const SHAPES = {
  'thousands of DNS questions from one port': (n, out) => {
    for (let i = 0; i < n; i++) {
      const t = i * 0.001;
      const q = 'h' + (i % 5000) + '.example.com';
      out(t, udp('10.0.0.5', '10.0.0.53', 5000, 53, dns(i & 65535, q)));
      out(
        t + 0.0004,
        udp('10.0.0.53', '10.0.0.5', 53, 5000, dns(i & 65535, q, { reply: true, answers: ['10.1.2.3'] })),
      );
    }
  },
  'DNS questions that nobody answers': (n, out) => {
    for (let i = 0; i < n; i++) {
      out(
        i * 0.001,
        udp('10.0.0.5', nth('10', (i % 2000) + 500), 2000 + (i % 60000), 53, dns(i & 65535, 'n' + i + '.example.com')),
      );
    }
  },
  'DNS servers that refuse the extension': (n, out) => {
    for (let i = 0; i < n; i++) {
      const t = i * 0.004;
      const q = 'e' + i + '.example.com';
      const s = nth('10', (i % 300) + 500);
      for (const [k, edns] of [
        [0, true],
        [1, false],
      ]) {
        const id = (i * 2 + k) & 65535;
        out(t + k * 0.002, udp('10.0.0.5', s, 3000 + (i % 60000), 53, dns(id, q, { edns })));
        out(
          t + k * 0.002 + 0.0005,
          udp(
            s,
            '10.0.0.5',
            53,
            3000 + (i % 60000),
            dns(id, q, { reply: true, code: edns ? 1 : 0, answers: edns ? [] : ['10.1.2.3'] }),
          ),
        );
      }
    }
  },
  'servers that do not answer': (n, out) => {
    for (let i = 0; i < n; i++) {
      for (let k = 0; k < 3; k++) {
        out(
          i * 0.9 + (k * (k + 1)) / 2,
          tcp(
            nth('10', (i % 900) + 10),
            nth('172.16', i).split('.').slice(0, 2).concat(nth('0', i).split('.').slice(2)).join('.'),
            2000 + (i % 60000),
            443,
            100 + i,
            0,
            SYN,
          ),
        );
      }
    }
  },
  'servers that refuse': (n, out) => {
    for (let i = 0; i < n; i++) {
      const a = nth('10', (i % 900) + 10);
      const b = nth('10', i + 70000);
      const p = 2000 + (i % 60000);
      out(i * 0.9, tcp(a, b, p, 8080, 100, 0, SYN));
      out(i * 0.9 + 0.001, tcp(b, a, 8080, p, 0, 101, RST));
    }
  },
  'accepted connections beside the ones that fail': (n, out) => {
    for (let i = 0; i < n; i++) {
      const a = nth('10', (i % 900) + 10);
      const b = nth('10', (i % 700) + 70000);
      if (i % 2) talk(out, i * 0.5, a, b, 2000 + (i % 60000), 443, '', '');
      else out(i * 0.5, tcp(a, b, 2000 + (i % 60000), 443, 100, 0, SYN));
    }
  },
  'a scan that finds doors open': (n, out) => {
    for (let i = 0; i < n; i++) {
      const a = nth('10', (i % 40) + 10);
      const b = nth('10', i + 70000);
      const p = 2000 + (i % 60000);
      if (i % 9) out(i * 0.01, tcp(a, b, p, 445, 100, 0, SYN));
      else talk(out, i * 0.01, a, b, p, 445, '', '');
    }
  },
  'pages with errors': (n, out) => {
    for (let i = 0; i < n; i++) {
      talk(
        out,
        i * 0.05,
        nth('10', (i % 200) + 10),
        nth('10', (i % 400) + 70000),
        2000 + (i % 60000),
        80,
        `GET /p${i} HTTP/1.1\r\nHost: s${i % 400}.example.com\r\n\r\n`,
        page(i % 3 ? '500 Internal Server Error' : '403 Forbidden', 'Server: cloudflare\r\ncf-ray: 1\r\n'),
      );
    }
  },
  'programs and odd files from many sites': (n, out) => {
    for (let i = 0; i < n; i++) {
      const s = nth('93', (i % 500) + 70000);
      talk(
        out,
        i * 0.05,
        nth('10', (i % 200) + 10),
        s,
        2000 + (i % 60000),
        80,
        `GET /a${i}.jpg HTTP/1.1\r\nHost: ${s}\r\nUser-Agent: curl\r\n\r\n`,
        'HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: 64\r\n\r\nMZ' + '\0'.repeat(62),
      );
    }
  },
  'one connection with thousands of requests': (n, out) => {
    const ask = 'GET /x HTTP/1.1\r\nHost: a.example.com\r\n\r\n';
    const say = page('200 OK');
    talk(out, 0, '10.0.0.5', '10.0.0.80', 5000, 80, '', '');
    for (let i = 0; i < n; i++) {
      out(
        0.01 + i * 0.01,
        tcp('10.0.0.5', '10.0.0.80', 5000, 80, 101 + i * ask.length, 901 + i * say.length, PSH, text(ask)),
      );
      out(
        0.014 + i * 0.01,
        tcp('10.0.0.80', '10.0.0.5', 80, 5000, 901 + i * say.length, 101 + (i + 1) * ask.length, PSH, text(say)),
      );
    }
  },
  'one download full of holes and repeats': (n, out) => {
    talk(out, 0, '10.0.0.5', '10.0.0.80', 5000, 8443, '', '');
    const d = new Array(60).fill(65);
    let k = 0;
    for (let i = 0; i < n; i++) {
      if (i % 5 === 2) continue;
      out(0.01 + k++ * 0.0004, tcp('10.0.0.80', '10.0.0.5', 8443, 5000, 901 + i * 60, 101, PSH, d));
      if (i % 11 === 0) {
        out(0.01 + k++ * 0.0004, tcp('10.0.0.80', '10.0.0.5', 8443, 5000, 901 + Math.max(0, i - 9) * 60, 101, PSH, d));
      }
      out(0.01 + k++ * 0.0004, tcp('10.0.0.5', '10.0.0.80', 5000, 8443, 101, 901 + i * 60, ACK));
    }
  },
  'a router that answers ARP for everyone': (n, out) => {
    for (let i = 0; i < n; i++) {
      out(i * 0.01, arp(1, 5, '10.0.0.5', nth('10', i + 300)));
      out(i * 0.01 + 0.001, arp(2, 7, nth('10', i + 300), '10.0.0.5', 5));
    }
  },
  'many addresses claimed by two machines': (n, out) => {
    for (let i = 0; i < n; i++) {
      for (let k = 0; k < 2; k++) out(i * 0.01 + k * 0.001, arp(2, 20 + k, nth('10', i + 300), '10.0.0.5', 5));
    }
  },
  'IPv6 that fails for thousands of names': (n, out) => {
    const six = (i) => [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, ...u32(i)];
    const ipv6 = (a, b, body) => frame(0x86dd, [0x60, 0, 0, 0, ...u16(body.length), 6, 64, ...a, ...b, ...body]);
    for (let i = 0; i < n; i++) {
      const t = i * 0.02;
      const q = 'w' + i + '.example.com';
      const b = nth('10', i + 70000);
      const p = 2000 + (i % 60000);
      const six6 = [
        ...u16(i & 65535),
        0x81,
        0x80,
        0,
        1,
        0,
        1,
        0,
        0,
        0,
        0,
        ...labels(q),
        0,
        28,
        0,
        1,
        0xc0,
        12,
        0,
        28,
        0,
        1,
        0,
        0,
        1,
        0,
        0,
        16,
        ...six(i + 70000),
      ];
      out(t, udp('10.0.0.5', '10.0.0.53', p, 53, dns(i & 65535, q, { type: 28 })));
      out(t + 0.001, udp('10.0.0.53', '10.0.0.5', 53, p, six6));
      out(t + 0.0012, udp('10.0.0.5', '10.0.0.53', p + 1, 53, dns(i & 65535, q)));
      out(t + 0.0014, udp('10.0.0.53', '10.0.0.5', 53, p + 1, dns(i & 65535, q, { reply: true, answers: [b] })));
      out(
        t + 0.002,
        ipv6(six(5), six(i + 70000), [
          ...u16(p),
          ...u16(443),
          ...u32(100),
          0,
          0,
          0,
          0,
          0x50,
          SYN,
          ...u16(64000),
          0,
          0,
          0,
          0,
        ]),
      );
      talk(out, t + 0.25, '10.0.0.5', b, p, 443, '', '');
    }
  },
};

/* ---- measure ---- */
function capture(shape, n) {
  const packets = [];
  number = 0;
  shape(n, (t, d) => packets.push({ t: t + 1, len: d.length, d }));
  packets.sort((x, y) => x.t - y.t);
  return new Uint8Array(write(NET.h, packets));
}
async function cost(bytes, tries) {
  let best = Infinity;
  let result;
  for (let i = 0; i < tries; i++) {
    const cap = await Engine.decode(bytes, null, true);
    const start = performance.now();
    result = Engine.analyze(cap);
    best = Math.min(best, performance.now() - start);
  }
  return { ms: best, found: [...new Set(result.D.map((d) => d.sig))], packets: result.P.length };
}
(async () => {
  const only = process.argv[2];
  let bad = 0;
  let n = 0;
  for (const [name, shape] of Object.entries(SHAPES)) {
    if (only && !name.includes(only)) continue;
    await cost(capture(shape, SMALL / 5), 1); // the first run also pays for the compiler
    const small = await cost(capture(shape, SMALL), 3);
    const large = await cost(capture(shape, SMALL * TIMES), 2);
    const fine = () => large.ms / small.ms < LIMIT || large.ms < ENOUGH;
    // a machine that was busy for a moment is not a slow detector: a real one is slow again
    if (!fine()) large.ms = Math.min(large.ms, (await cost(capture(shape, SMALL * TIMES), 4)).ms);
    const ok = fine();
    n++;
    if (!ok) bad++;
    console.log(
      `${ok ? 'ok  ' : 'FAIL'} ${small.ms.toFixed(0).padStart(5)} ms, then ${large.ms.toFixed(0).padStart(6)} ms with ${TIMES} times more (${large.packets} packets)  ${name}${only ? ': ' + large.found.join(', ') : ''}`,
    );
  }
  console.log(`speed: ${n} shapes, ${bad ? bad + ' grow too fast' : 'all good'}`);
  process.exit(bad ? 1 : 0);
})();
