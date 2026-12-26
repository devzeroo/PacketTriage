// Synthetic captures and GeoIP databases for the tests of the investigation graph and of the map.
//   node tests/world.js DIR   writes them, to be opened by hand
const fs = require('fs');
const path = require('path');
const u16 = (v) => [(v >> 8) & 255, v & 255];
const u32 = (v) => [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255];
const ip4 = (s) => s.split('.').map(Number);
const ip6 = (s) => {
  const h = s.split('::');
  const p = (x) => (x ? x.split(':') : []);
  const a = p(h[0]);
  const b = h.length > 1 ? p(h[1]) : [];
  return [...a, ...Array(h.length > 1 ? 8 - a.length - b.length : 0).fill('0'), ...b].flatMap((x) =>
    u16(parseInt(x, 16)),
  );
};
const sum = (b) => {
  let s = 0;
  for (let i = 0; i < b.length; i += 2) s += (b[i] << 8) | (b[i + 1] || 0);
  while (s >> 16) s = (s & 65535) + (s >> 16);
  return ~s & 65535;
};
function capture(t0 = 1786406400) {
  // 2026-08-11
  const out = [];
  let id = 1;
  let isn = 1000;
  const me = {
    ip(t, a, b, pn, pay) {
      const v6 = a.includes(':');
      const mac = (x) => [2, 0, ...(v6 ? ip6(x) : ip4(x)).slice(-4)];
      const src = v6 ? ip6(a) : ip4(a);
      const dst = v6 ? ip6(b) : ip4(b);
      const ck = pn === 6 ? 16 : pn === 17 ? 6 : 2;
      const ph = v6 ? [...src, ...dst, ...u32(pay.length), 0, 0, 0, pn] : [...src, ...dst, 0, pn, ...u16(pay.length)];
      const c = sum([...(pn === 1 ? [] : ph), ...pay]) || 65535;
      pay = [...pay];
      pay[ck] = c >> 8;
      pay[ck + 1] = c & 255;
      let h;
      if (v6) h = [0x60, 0, 0, 0, ...u16(pay.length), pn, 64, ...src, ...dst];
      else {
        h = [0x45, 0, ...u16(20 + pay.length), ...u16(id++ & 65535), 0x40, 0, 64, pn, 0, 0, ...src, ...dst];
        const k = sum(h);
        h[10] = k >> 8;
        h[11] = k & 255;
      }
      out.push([t0 + t, Uint8Array.from([...mac(b), ...mac(a), ...(v6 ? [0x86, 0xdd] : [8, 0]), ...h, ...pay])]);
      return me;
    },
    udp: (t, a, ap, b, bp, d) => me.ip(t, a, b, 17, [...u16(ap), ...u16(bp), ...u16(8 + d.length), 0, 0, ...d]),
    seg: (t, a, ap, b, bp, seq, ack, fl, d = [], opt = []) =>
      me.ip(t, a, b, 6, [
        ...u16(ap),
        ...u16(bp),
        ...u32(seq),
        ...u32(ack),
        (5 + opt.length / 4) << 4,
        fl,
        250,
        240,
        0,
        0,
        0,
        0,
        ...opt,
        ...d,
      ]),
    // a whole TCP conversation. parts: [[0 client | 1 server, bytes]…]
    tcp(t, a, ap, b, bp, parts, fin = true) {
      let c = (isn += 5000);
      let s = (isn += 5000);
      const mss = [2, 4, 5, 180, 1, 3, 3, 7];
      me.seg(t, a, ap, b, bp, c++, 0, 2, [], mss)
        .seg((t += 0.02), b, bp, a, ap, s++, c, 18, [], mss)
        .seg((t += 0.001), a, ap, b, bp, c, s, 16);
      for (const [w, d] of parts) {
        for (let o = 0; o < d.length; o += 1400) {
          const x = d.slice(o, o + 1400);
          t += 0.004;
          if (w) {
            me.seg(t, b, bp, a, ap, s, c, 24, x);
            s += x.length;
            me.seg(t + 0.001, a, ap, b, bp, c, s, 16);
          } else {
            me.seg(t, a, ap, b, bp, c, s, 24, x);
            c += x.length;
            me.seg(t + 0.001, b, bp, a, ap, s, c, 16);
          }
        }
      }
      if (fin) {
        me.seg((t += 0.01), a, ap, b, bp, c++, s, 17)
          .seg((t += 0.02), b, bp, a, ap, s++, c, 17)
          .seg((t += 0.001), a, ap, b, bp, c, s, 16);
      }
      return me;
    },
    refused: (t, a, ap, b, bp) =>
      me.seg(t, a, ap, b, bp, (isn += 5000), 0, 2).seg(t + 0.02, b, bp, a, ap, 0, isn + 1, 20),
    bytes() {
      const L = [...out].sort((x, y) => x[0] - y[0]);
      const b = [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 1, 0, 0, 0];
      const le = (v) => [v & 255, (v >> 8) & 255, (v >> 16) & 255, v >>> 24];
      const P = [Uint8Array.from(b)];
      for (const [t, d] of L) {
        const s = Math.floor(t + 1e-7);
        const u = Math.max(0, Math.min(999999, Math.round((t - s) * 1e6)));
        P.push(Uint8Array.from([...le(s), ...le(u), ...le(d.length), ...le(d.length)]), d);
      }
      return new Uint8Array(Buffer.concat(P));
    },
  };
  return me;
}
const txt = (s) => [...Buffer.from(s, 'latin1')];
const qn = (s) => [...s.split('.').flatMap((l) => [l.length, ...txt(l)]), 0];
const dns = (id, name, type, ans) => [
  ...u16(id),
  ...(ans ? [0x81, 0x80] : [1, 0]),
  0,
  1,
  ...u16(ans ? ans.length : 0),
  0,
  0,
  0,
  0,
  ...qn(name),
  ...u16(type),
  0,
  1,
  ...(ans || []).flatMap((a) => [
    0xc0,
    12,
    ...u16(type),
    0,
    1,
    0,
    0,
    0,
    60,
    ...(type === 28 ? [0, 16, ...ip6(a)] : [0, 4, ...ip4(a)]),
  ]),
];
const hs = (t, b) => [t, 0, ...u16(b.length), ...b];
const rec = (b) => [22, 3, 3, ...u16(b.length), ...b];
const hello = (sni) => {
  const n = txt(sni);
  const e = [0, 0, ...u16(n.length + 5), ...u16(n.length + 3), 0, ...u16(n.length), ...n, 0, 10, 0, 4, 0, 2, 0, 29];
  return rec(hs(1, [3, 3, ...Array(32).fill(7), 0, 0, 4, 0x13, 1, 0xc0, 0x2f, 1, 0, ...u16(e.length), ...e]));
};
const shello = () => rec(hs(2, [3, 3, ...Array(32).fill(9), 0, 0xc0, 0x2f, 0, 0, 0]));
const der = (t, b) => [t, ...(b.length < 128 ? [b.length] : [0x82, ...u16(b.length)]), ...b];
const day = (s) => txt(s + '000000Z');
// only what the engine reads from a certificate: dates, names and enough bytes to have a fingerprint
const cert = (names, from, to, salt) =>
  der(0x30, [
    ...der(0x02, Array(16).fill(salt)),
    ...der(0x30, [...der(0x31, txt('Test CA ' + salt))]),
    0x30,
    0x1e,
    0x17,
    0x0d,
    ...day(from),
    0x17,
    0x0d,
    ...day(to),
    ...der(0x30, der(0x31, txt('subject'))),
    ...der(0x04, Array(200).fill(salt)),
    ...der(0x30, [
      6,
      3,
      0x55,
      0x1d,
      0x11,
      ...der(
        4,
        der(
          0x30,
          names.flatMap((n) => der(0x82, txt(n))),
        ),
      ),
    ]),
  ]);
const certs = (c) => {
  const l = [0, ...u16(c.length), ...c];
  return rec(hs(11, [0, ...u16(l.length), ...l]));
};
const data = (n) => [23, 3, 3, ...u16(n), ...Array(n).fill(0x5a)];
const page = (host, p = '/') => txt(`GET ${p} HTTP/1.1\r\nHost: ${host}\r\n\r\n`);
const answer = (n) => txt(`HTTP/1.1 200 OK\r\nContent-Length: ${n}\r\n\r\n` + 'x'.repeat(n));

/** The writer of the MMDB format, as small as the tests need. entries: [[prefix, bits, object]…], IPv4 as a.b.c.d */
function mmdb(entries, type = 'Test-City', built = 1785542400, size = 24) {
  const enc = (v) => {
    const head = (t, n) => {
      const [c, x] = n < 29 ? [n, []] : n < 285 ? [29, [n - 29]] : [30, u16(n - 285)];
      return t < 8 ? [(t << 5) | c, ...x] : [c, t - 7, ...x];
    };
    if (typeof v === 'string') {
      const b = [...Buffer.from(v)];
      return [...head(2, b.length), ...b];
    }
    if (typeof v === 'boolean') return head(14, v ? 1 : 0);
    if (typeof v === 'number') {
      if (Number.isInteger(v) && v >= 0) {
        const b = u32(v);
        while (b.length && !b[0]) b.shift();
        return [...head(6, b.length), ...b];
      }
      const b = Buffer.alloc(8);
      b.writeDoubleBE(v);
      return [...head(3, 8), ...b];
    }
    if (v && v.f !== undefined && Object.keys(v).length === 1) {
      const b = Buffer.alloc(8);
      b.writeDoubleBE(v.f);
      return [...head(3, 8), ...b];
    }
    if (Array.isArray(v)) return [...head(11, v.length), ...v.flatMap(enc)];
    const k = Object.keys(v);
    return [...head(7, k.length), ...k.flatMap((x) => [...enc(x), ...enc(v[x])])];
  };
  const nodes = [[null, null]];
  const D = [];
  const at = [];
  for (const [p, n, o] of [...entries].sort((a, b) => a[1] - b[1])) {
    const v4 = !p.includes(':');
    const b = v4 ? [...Array(12).fill(0), ...ip4(p)] : ip6(p);
    const bits = v4 ? n + 96 : n;
    at.push(D.length);
    D.push(...enc(o));
    const leaf = { d: at[at.length - 1] };
    let k = 0;
    for (let i = 0; i < bits; i++) {
      const x = (b[i >> 3] >> (7 - (i & 7))) & 1;
      if (i === bits - 1) {
        nodes[k][x] = leaf;
        break;
      }
      let c = nodes[k][x];
      if (c === null || typeof c === 'object') {
        nodes.push([c, c]);
        c = nodes[k][x] = nodes.length - 1;
      }
      k = c;
    }
  }
  const N = nodes.length;
  const val = (c) => (c === null ? N : typeof c === 'object' ? N + 16 + c.d : c);
  const tree = nodes.flatMap(([l, r]) => {
    l = val(l);
    r = val(r);
    return size === 24
      ? [(l >> 16) & 255, (l >> 8) & 255, l & 255, (r >> 16) & 255, (r >> 8) & 255, r & 255]
      : size === 28
        ? [
            (l >> 16) & 255,
            (l >> 8) & 255,
            l & 255,
            (((l >> 24) & 15) << 4) | ((r >> 24) & 15),
            (r >> 16) & 255,
            (r >> 8) & 255,
            r & 255,
          ]
        : [...u32(l), ...u32(r)];
  });
  return Uint8Array.from([
    ...tree,
    ...Array(16).fill(0),
    ...D,
    0xab,
    0xcd,
    0xef,
    ...txt('MaxMind.com'),
    ...enc({
      node_count: N,
      record_size: size,
      ip_version: 6,
      database_type: type,
      languages: ['en'],
      binary_format_major_version: 2,
      binary_format_minor_version: 0,
      build_epoch: built,
      description: { en: 'Synthetic, for tests' },
    }),
  ]);
}

/* What the tests expect is written next to each conversation: these are the numbers of the oracle. */
const ME = '192.168.7.20';
const OTHER = '192.168.7.21';
const DNS = '192.168.7.1';
function graphCapture() {
  const c = capture();
  const A = cert(['shop.test'], '260101', '270101', 1);
  const B = cert(['shop.test'], '260101', '270101', 2);
  c.udp(0, ME, 5001, DNS, 53, dns(1, 'shop.test', 1)).udp(
    0.02,
    DNS,
    53,
    ME,
    5001,
    dns(1, 'shop.test', 1, ['198.18.0.5']),
  ); // answered
  c.udp(0.1, ME, 5002, DNS, 53, dns(2, 'v6.test', 28)).udp(
    0.12,
    DNS,
    53,
    ME,
    5002,
    dns(2, 'v6.test', 28, ['2001:db8::5']),
  );
  c.udp(0.2, ME, 5003, DNS, 53, dns(3, 'silent.test', 1)); // a question with no answer
  c.tcp(1, ME, 40001, '198.18.0.5', 443, [
    [0, hello('shop.test')],
    [1, [...shello(), ...certs(A)]],
    [0, data(300)],
    [1, data(900)],
  ]);
  c.tcp(2, OTHER, 40002, '198.18.0.6', 443, [
    [0, hello('shop.test')],
    [1, [...shello(), ...certs(B)]],
    [0, data(300)],
    [1, data(900)],
  ]); // same name, other certificate, and no DNS for this address
  c.tcp(3, ME, 40003, '2001:db8::5'.replace(/.*/, '198.18.0.7'), 80, [
    [0, page('plain.test')],
    [1, answer(500)],
  ]);
  return c.bytes();
}
function mapCapture() {
  const c = capture();
  c.udp(0, ME, 5001, DNS, 53, dns(1, 'brasil.test', 1)).udp(
    0.02,
    DNS,
    53,
    ME,
    5001,
    dns(1, 'brasil.test', 1, ['200.160.2.3']),
  );
  c.tcp(1, ME, 41001, '200.160.2.3', 443, [
    [0, hello('brasil.test')],
    [1, shello()],
    [0, data(2000)],
    [1, data(9000)],
  ]);
  c.tcp(2, OTHER, 41002, '200.160.2.3', 443, [
    [0, hello('brasil.test')],
    [1, shello()],
    [1, data(4000)],
  ]);
  c.tcp(3, ME, 41003, '193.0.6.139', 80, [
    [0, page('upload.test')],
    [0, data(6000)],
    [1, answer(100)],
  ]);
  c.refused(4, ME, 41004, '193.0.6.139', 8443);
  c.refused(5, ME, 41005, '193.0.6.139', 8443);
  c.refused(5.5, OTHER, 41005, '193.0.6.139', 8443);
  c.udp(6, ME, 5005, '202.12.29.175', 9999, Array(100).fill(1));
  c.udp(6.5, ME, 5005, '41.1.2.3', 9999, Array(50).fill(1)); // the last one is not in any database
  c.tcp(7, ME, 41007, '203.0.113.9', 443, [
    [0, hello('doc.test')],
    [1, shello()],
    [1, data(800)],
  ]); // documentation: never on the map
  c.udp(8, '200.160.2.3', 7000, '193.0.6.139', 7001, Array(200).fill(2)); // between two outside addresses
  c.tcp(9, 'fd00::20', 42000, '2001:4860:4860::8888', 443, [
    [0, hello('six.test')],
    [1, shello()],
    [1, data(1200)],
  ]);
  return c.bytes();
}
// texts that a file could use to attack the page or a spreadsheet
const EVIL = '<img src=x onerror=window.pwned=1>';
const SHEET = '=hyperlink("http://x.test","y")';
function evilCapture() {
  const c = capture();
  c.udp(0, ME, 5001, DNS, 53, dns(1, EVIL.replace(/\./g, ''), 1)).udp(
    0.02,
    DNS,
    53,
    ME,
    5001,
    dns(1, EVIL.replace(/\./g, ''), 1, ['200.160.2.3']),
  );
  c.tcp(1, ME, 41001, '200.160.2.3', 443, [
    [0, hello(EVIL)],
    [1, [...shello(), ...certs(cert([EVIL, '"><script>window.pwned=2</script>'], '260101', '270101', 3))]],
    [1, data(500)],
  ]);
  c.tcp(2, ME, 41002, '193.0.6.139', 80, [
    [0, page(SHEET)],
    [1, answer(50)],
  ]);
  c.udp(3, ME, 5002, DNS, 53, dns(2, '@sum(1+1)', 1));
  return c.bytes();
}
const f = (x) => ({ f: x });
const cityDb = () =>
  mmdb([
    [
      '200.160.0.0',
      16,
      {
        country: { iso_code: 'BR', names: { en: 'Brazil' } },
        city: { names: { en: 'São Paulo' } },
        location: { latitude: f(-23.55), longitude: f(-46.63), accuracy_radius: 20 },
      },
    ],
    [
      '193.0.0.0',
      21,
      { country: { iso_code: 'NL', names: { en: 'Netherlands' } }, registered_country: { iso_code: 'GB' } },
    ],
    [
      '202.12.28.0',
      22,
      { country: { iso_code: 'AU', names: { en: 'Australia' } }, location: { latitude: f(0), longitude: f(0) } },
    ],
    ['2001:4860::', 32, { country: { iso_code: 'US', names: { en: 'United States' } } }],
  ]);
const asnCsv = () =>
  new TextEncoder().encode(
    '200.160.0.0,200.160.255.255,22548,BR,NIC.BR\n193.0.0.0,193.0.7.255,3333,NL,"RIPE NCC, <b>test</b>"\n202.12.28.0,202.12.31.255,4608,NZ,APNIC\n2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,15169,US,GOOGLE\n',
  );
module.exports = {
  capture,
  dns,
  hello,
  shello,
  cert,
  certs,
  data,
  page,
  answer,
  mmdb,
  graphCapture,
  mapCapture,
  evilCapture,
  EVIL,
  SHEET,
  cityDb,
  asnCsv,
  f,
  ME,
  OTHER,
  DNS,
};
if (require.main === module && process.argv[2]) {
  const d = process.argv[2];
  fs.mkdirSync(d, { recursive: true });
  for (const [n, b] of [
    ['graph.pcap', graphCapture()],
    ['map.pcap', mapCapture()],
    ['evil.pcap', evilCapture()],
    ['test-city.mmdb', cityDb()],
    ['test-asn.csv', asnCsv()],
  ]) {
    fs.writeFileSync(path.join(d, n), b);
  }
}
