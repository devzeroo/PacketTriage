/* Engine: reads pcap / pcapng / .gz / tcpdump text. No dependencies. */
let SEG = 0; // the interface of the last packet read
let LD = 0;
let LE = 0; // start and end of the TCP payload of the last packet read (stream.js puts it together)
const PORTS = {
  20: 'ftp-data',
  21: 'ftp',
  22: 'ssh',
  23: 'telnet',
  25: 'smtp',
  49: 'tacacs',
  53: 'dns',
  67: 'dhcp',
  68: 'dhcp',
  69: 'tftp',
  80: 'http',
  88: 'kerberos',
  110: 'pop3',
  111: 'rpc',
  123: 'ntp',
  135: 'msrpc',
  137: 'netbios',
  138: 'netbios',
  139: 'netbios',
  143: 'imap',
  161: 'snmp',
  162: 'snmptrap',
  179: 'bgp',
  389: 'ldap',
  443: 'https',
  445: 'smb',
  465: 'smtps',
  500: 'ike',
  514: 'syslog',
  546: 'dhcpv6',
  547: 'dhcpv6',
  587: 'submission',
  623: 'ipmi',
  636: 'ldaps',
  853: 'dns-tls',
  902: 'vmware',
  993: 'imaps',
  995: 'pop3s',
  1194: 'openvpn',
  3333: 'stratum',
  1433: 'mssql',
  1521: 'oracle',
  1812: 'radius',
  1813: 'radius',
  1883: 'mqtt',
  1900: 'ssdp',
  2049: 'nfs',
  2055: 'netflow',
  2181: 'zookeeper',
  2323: 'telnet-alt',
  2375: 'docker',
  2376: 'docker',
  2379: 'etcd',
  3128: 'proxy',
  3260: 'iscsi',
  3306: 'mysql',
  3389: 'rdp',
  4500: 'ipsec',
  4789: 'vxlan',
  5060: 'sip',
  5353: 'mdns',
  5355: 'llmnr',
  5432: 'postgres',
  5672: 'amqp',
  5900: 'vnc',
  5985: 'winrm',
  5986: 'winrm',
  6379: 'redis',
  6443: 'k8s-api',
  3784: 'bfd',
  8000: 'http-alt',
  8080: 'http-alt',
  8443: 'https-alt',
  8728: 'mikrotik',
  9000: 'http-alt',
  9092: 'kafka',
  9200: 'elastic',
  10050: 'zabbix',
  10051: 'zabbix',
  10250: 'kubelet',
  11211: 'memcached',
  20000: 'dnp3',
  21050: 'impala',
  27017: 'mongodb',
  47808: 'bacnet',
  50051: 'grpc',
  6081: 'geneve',
  102: 's7comm',
  502: 'modbus',
  9094: 'kafka',
};
const RCODE = { 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED' };
const QTYPE = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  43: 'DS',
  46: 'RRSIG',
  48: 'DNSKEY',
  64: 'SVCB',
  65: 'HTTPS',
  251: 'IXFR',
  252: 'AXFR',
  255: 'ANY',
  257: 'CAA',
};
const ALERT = {
  0: 'close_notify',
  10: 'unexpected_message',
  20: 'bad_record_mac',
  40: 'handshake_failure',
  42: 'bad_certificate',
  43: 'unsupported_certificate',
  44: 'certificate_revoked',
  45: 'certificate_expired',
  46: 'certificate_unknown',
  47: 'illegal_parameter',
  48: 'unknown_ca',
  49: 'access_denied',
  50: 'decode_error',
  51: 'decrypt_error',
  70: 'protocol_version',
  71: 'insufficient_security',
  80: 'internal_error',
  86: 'inappropriate_fallback',
  90: 'user_canceled',
  112: 'unrecognized_name',
  116: 'certificate_required',
  120: 'no_application_protocol',
};
const UNREACH = {
  0: 'i.net',
  1: 'i.host',
  2: 'i.proto',
  3: 'i.port',
  4: 'i.frag',
  9: 'i.filter',
  10: 'i.filter',
  13: 'i.filter',
};
const F = { FIN: 1, SYN: 2, RST: 4, PSH: 8, ACK: 16, URG: 32 };
const MAXPK = 6000000; // packets kept in detail
const HEAP = 1.6e9; // and what their conversations and messages may take, about, of the 4 GB a browser gives a page (see weigh)
// UDP services that should reply; one-way traffic is normal on the others.
const TLSP = new Set([443, 465, 636, 853, 993, 995, 5986, 6443, 8443]);
const UDP_REPLY = new Set([53, 69, 123, 161, 443, 500, 1812, 1813, 4500, 5060]);
const svc = (p) => PORTS[p] || '';

const u16 = (b, o) => (b[o] << 8) | b[o + 1];
const u32 = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const hex2 = (n) => (n < 16 ? '0' : '') + n.toString(16);
// the same addresses come back in every packet: keep one copy of each text
const IPS = new Map();
const MACS = new Map();
const once = (m, k, f) => {
  let s = m.get(k);
  if (s === undefined) {
    if (m.size > 5e5) m.clear();
    m.set(k, (s = f()));
  }
  return s;
};
const ip4 = (b, o) => once(IPS, u32(b, o), () => b[o] + '.' + b[o + 1] + '.' + b[o + 2] + '.' + b[o + 3]);
const mac = (b, o) =>
  once(MACS, u16(b, o) * 4294967296 + u32(b, o + 2), () => {
    let s = '';
    for (let i = 0; i < 6; i++) s += (i ? ':' : '') + hex2(b[o + i]);
    return s;
  });
function ip6(b, o) {
  const g = [];
  for (let i = 0; i < 8; i++) g.push(u16(b, o + i * 2));
  let bs = -1;
  let bl = 0;
  for (let i = 0; i < 8;) {
    if (g[i]) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && !g[j]) j++;
    if (j - i > bl && j - i > 1) {
      bs = i;
      bl = j - i;
    }
    i = j;
  }
  if (bs < 0) return g.map((x) => x.toString(16)).join(':');
  return (
    g
      .slice(0, bs)
      .map((x) => x.toString(16))
      .join(':') +
    '::' +
    g
      .slice(bs + bl)
      .map((x) => x.toString(16))
      .join(':')
  );
}
const flagStr = (f) =>
  [
    [F.SYN, 'SYN'],
    [F.FIN, 'FIN'],
    [F.RST, 'RST'],
    [F.PSH, 'PSH'],
    [F.ACK, 'ACK'],
  ]
    .filter((x) => f & x[0])
    .map((x) => x[1])
    .join('+') || '—';

/* ---------- application layer ---------- */
function dnsName(b, o, end, base) {
  let s = '';
  let jump = -1;
  let n = 0;
  while (o < end && n++ < 64) {
    const l = b[o];
    if (l === 0) {
      o++;
      break;
    }
    if ((l & 0xc0) === 0xc0) {
      if (o + 1 >= end) return null;
      if (jump < 0) jump = o + 2;
      o = base + (((l & 0x3f) << 8) | b[o + 1]);
      continue;
    }
    if (o + 1 + l > end) return null;
    let p = '';
    for (let i = 0; i < l; i++) {
      const c = b[o + 1 + i];
      p += c > 32 && c < 127 ? String.fromCharCode(c) : '?';
    }
    s += (s ? '.' : '') + p;
    o += 1 + l;
  }
  return { s: s || '.', o: jump < 0 ? o : jump };
}
function parseDNS(b, o, end, mine) {
  if (o + 12 > end) return null;
  const fl = u16(b, o + 2);
  const qd = u16(b, o + 4);
  const an = u16(b, o + 6);
  if (qd > 8 || ((fl >> 11) & 15) > 5) return null;
  const d = { k: 'dns', id: u16(b, o), qr: fl >> 15, rc: fl & 15, tc: (fl >> 9) & 1, an, q: '', ty: '', ans: [] };
  const own = [];
  let p = o + 12;
  for (let i = 0; i < qd; i++) {
    const n = dnsName(b, p, end, o);
    if (!n || n.o + 4 > end) return d;
    if (!i) {
      d.q = n.s;
      d.ty = QTYPE[u16(b, n.o)] || 'type ' + u16(b, n.o);
    }
    p = n.o + 4;
  }
  for (let i = 0; i < an && i < 20; i++) {
    const n = dnsName(b, p, end, o);
    if (!n || n.o + 10 > end) break;
    const t = u16(b, n.o);
    const l = u16(b, n.o + 8);
    const r = n.o + 10;
    if (r + l > end) break;
    if (t === 1 && l === 4) {
      d.ans.push(ip4(b, r));
      if (mine) own.push([n.s, ip4(b, r)]);
    } else if (t === 28 && l === 16) {
      d.ans.push(ip6(b, r));
      if (mine) own.push([n.s, ip6(b, r)]);
    } else if (t === 12 && /^\d+(\.\d+){3}\.in-addr\.arpa$/i.test(n.s)) {
      const x = dnsName(b, r, end, o);
      if (x) own.push([x.s, n.s.split('.').slice(0, 4).reverse().join('.')]);
    }
    p = r + l;
  }
  if (own.length) d.own = own;
  dnsMore(d, b, o, end, fl, an);
  return d;
}
// what few answers have: an alias, a life of zero seconds, the extensions of EDNS and the reason of an error (RFC 8914)
function dnsMore(d, b, o, end, fl, an) {
  const op = (fl >> 11) & 15;
  if (op) d.op = op;
  if (fl & 16) d.cd = 1;
  let q = o + 12;
  let lo = Infinity;
  let cn = '';
  let ad = 0;
  for (let i = u16(b, o + 4); i > 0; i--) {
    const n = dnsName(b, q, end, o);
    if (!n) return;
    q = n.o + 4;
  }
  const tot = an + u16(b, o + 8) + u16(b, o + 10);
  for (let i = 0; i < tot && i < 60; i++) {
    const n = dnsName(b, q, end, o);
    if (!n || n.o + 10 > end) break;
    const t = u16(b, n.o);
    const l = u16(b, n.o + 8);
    const r = n.o + 10;
    if (t === 41) {
      d.ed = 1;
      const x = b[n.o + 4];
      if (x) d.xr = (x << 4) | d.rc;
      for (let z = r; z + 4 <= Math.min(end, r + l);) {
        const c = u16(b, z);
        const m = u16(b, z + 2);
        if (c === 15 && m >= 2) d.ede = [u16(b, z + 4), ascii(b, z + 6, Math.min(end, z + 4 + m), 80)];
        z += 4 + m;
      }
    } else if (i < an) {
      if (t === 5 && r + l <= end) {
        const x = dnsName(b, r, end, o);
        if (x) cn = x.s;
      } else if (t === 1 || t === 28) ad++;
      lo = Math.min(lo, u32(b, n.o + 4));
    }
    q = r + l;
  }
  if (d.qr && an) {
    if (cn && !ad) d.cn = cn;
    if (lo <= 1) d.t0 = 1;
  }
}
function ascii(b, o, end, max) {
  let s = '';
  for (let i = o; i < end && i < o + max; i++) {
    const c = b[i];
    if (c === 13 || c === 10) break;
    s += c >= 32 && c < 127 ? String.fromCharCode(c) : '.';
  }
  return s;
}
// JA3 and JA4: the way a program says hello over TLS. The same text comes back in every connection, so each one is computed once
const JAS = new Map();
const grease = (x) => (x & 0x0f0f) === 0x0a0a && x >> 8 === (x & 255);
const h4 = (x) => x.toString(16).padStart(4, '0');
function ja(v, cs, ex, gr, pf, sv, sni, al, sg, q) {
  const raw = [v, cs.join('-'), ex.join('-'), gr.join('-'), pf.join('-')].join();
  const key = raw + '|' + sv + '|' + al + '|' + sg.join('-') + q;
  let r = JAS.get(key);
  if (r) return r;
  const top = sv.length ? Math.max(...sv) : v;
  const ver = { 0x304: '13', 0x303: '12', 0x302: '11', 0x301: '10', 0x300: 's3', 2: 's2' }[top] || '00';
  const nn = (n) => String(Math.min(99, n)).padStart(2, '0');
  const cut12 = (a) => (a ? Hash.text(a).slice(0, 12) : '000000000000');
  const f = al.length ? al[0] : '';
  const ok = (c) => /[0-9a-z]/i.test(c);
  const hx = (s) =>
    s.charCodeAt(0).toString(16).padStart(2, '0') +
    s
      .charCodeAt(s.length - 1)
      .toString(16)
      .padStart(2, '0');
  const a2 = !f ? '00' : ok(f[0]) && ok(f[f.length - 1]) ? f[0] + f[f.length - 1] : hx(f)[0] + hx(f)[3];
  const e2 = ex
    .filter((x) => x !== 0 && x !== 16)
    .map(h4)
    .sort()
    .join();
  r = [
    Hash.md5(raw),
    (q || 't') +
      ver +
      (sni ? 'd' : 'i') +
      nn(cs.length) +
      nn(ex.length) +
      a2 +
      '_' +
      cut12(cs.map(h4).sort().join()) +
      '_' +
      cut12(e2 && (sg.length ? e2 + '_' + sg.map(h4).join() : e2)),
  ];
  if (JAS.size > 20000) JAS.clear();
  JAS.set(key, r);
  return r;
}
function parseTLS(b, o, end, cut, quic) {
  if (b[o + 1] !== 3 || b[o + 2] > 4) return null;
  const t = b[o];
  const rl = u16(b, o + 3);
  if (t === 21) {
    if (rl !== 2 || o + 7 > end) return null;
    return { k: 'tls', m: 'alert', lvl: b[o + 5], a: ALERT[b[o + 6]] || 'code ' + b[o + 6] };
  }
  if (t !== 22 || o + 11 > end) return null;
  const ht = b[o + 5];
  if (ht === 2) {
    let p = o + 43;
    let ver = u16(b, o + 9);
    let cs = 0;
    if (p < end && p + 1 + b[p] + 2 <= end) {
      p += 1 + b[p];
      cs = u16(b, p);
      p += 5;
    }
    let al = '';
    // TLS 1.3 says 1.2 here, and the truth in the supported_versions extension
    let seen = 0;
    {
      const v0 = ver;
      while (p + 4 <= end) {
        const et = u16(b, p);
        const el = u16(b, p + 2);
        if (et === 43 && el === 2 && p + 6 <= end && v0 === 0x303) {
          ver = u16(b, p + 4);
          seen = 1;
        }
        if (et === 16 && p + 7 <= end) al = ascii(b, p + 7, Math.min(end, p + 7 + b[p + 6]), 20);
        p += 4 + el;
      }
    }
    if (ver === 0x303) {
      if (!seen && (cut || cs >> 8 === 0x13)) ver = cs >> 8 === 0x13 ? 0x304 : 0x3ff;
    }
    return { k: 'tls', m: 'sh', ver, cs, al };
  }
  if (ht !== 1) return null;
  const r = { k: 'tls', m: 'ch', sni: '' };
  let p = o + 43;
  if (p >= end) return r;
  const list = (q, e, n = 2) => {
    const a = [];
    for (; q + n <= e && a.length < 300; q += n) {
      const x = n === 2 ? u16(b, q) : b[q];
      if (n === 1 || !grease(x)) a.push(x);
    }
    return a;
  };
  p += 1 + b[p];
  if (p + 2 > end) return r;
  const cs = list(p + 2, Math.min(end, p + 2 + u16(b, p)));
  p += 2 + u16(b, p);
  if (p + 1 > end) return r;
  p += 1 + b[p];
  let gr = [];
  let pf = [];
  let sv = [];
  let sg = [];
  const al = [];
  const ex = [];
  const last = p + 2 <= end ? p + 2 + u16(b, p) : p;
  p += 2;
  while (p + 4 <= Math.min(end, last)) {
    const et = u16(b, p);
    const el = u16(b, p + 2);
    const q = p + 4;
    const e = Math.min(end, q + el);
    if (!grease(et)) ex.push(et);
    if (et === 0 && p + 9 <= end) {
      const nl = u16(b, p + 7);
      if (p + 9 + nl <= end) r.sni = ascii(b, p + 9, p + 9 + nl, 255);
    } else if (et === 10) gr = list(q + 2, e);
    else if (et === 11) pf = list(q + 1, e, 1);
    else if (et === 13) sg = list(q + 2, e);
    else if (et === 43) sv = list(q + 1, e);
    else if (et === 16) {
      for (let i = q + 2; i < e && al.length < 20; i += 1 + b[i]) {
        al.push(ascii(b, i + 1, Math.min(e, i + 1 + b[i]), 20));
      }
    }
    p += 4 + el;
  }
  if (!cut && end >= last) {
    const j = ja(u16(b, o + 9), cs, ex, gr, pf, sv, ex.includes(0), al, sg, quic ? 'q' : '');
    r.ja3 = j[0];
    r.ja4 = j[1];
  }
  if (al.length) r.al = al.join();
  return r;
}
const AGENTS = new Map();
const keep1 = (s) => s && once(AGENTS, s, () => s);
// text or a picture where a program was asked: the name in the address is of the program that answers, as in /ad.dll?id=1
const notProgram = (t, url) =>
  /\.(exe|dll|msi|scr|jar)(\?|$)/i.test(url) &&
  /^(?:[\t\r\n\x20-\x7e]{4,}$|GIF8|\x89PNG|\xff\xd8\xff)/.test(t) &&
  !/^(MZ|PK|MSCF)/.test(t);
const ATTACK =
  /(union(\s|%20|\+)+(all(\s|%20|\+)+)?select|(\.\.(\/|%2f)){2,}|\$\{jndi:|%24%7bjndi|\/etc\/passwd|cmd\.exe|<script|%3cscript|xp_cmdshell|(\bor\b|%20or%20|\+or\+)['"%0-9 ]*1['"% ]*=['"% ]*1|\/\.env\b|\/\.git\/|wp-config\.php|\/actuator\/env|;wget |;curl )/i;
// the address that an attack tells the server to call: ${jndi:ldap://here}, ;curl http://here
function back(h) {
  if (!/jndi|wget|curl|\/dev\/tcp\//i.test(h)) return '';
  let s = h.slice(0, 8192);
  try {
    s = decodeURIComponent(s.replace(/%(?![0-9a-f]{2})/gi, '%25').replace(/\+/g, ' '));
  } catch {}
  const m =
    /\$\{jndi:\w{2,6}:\/\/([\w.-]+)|[;|&`(\s](?:wget|curl)\s[^\r\n]{0,80}?(?:https?|ftp):\/\/([\w.-]+)|\/dev\/tcp\/([\w.-]+)/i.exec(
      s,
    );
  return m ? (m[1] || m[2] || m[3]).toLowerCase() : '';
}
// a credential that whoever sees can use again: only its kind is kept, never the value. What is there to be filled in does not count
const BLANK = /^(x+|\*+|0+|null|undefined|none|redacted|changeme|your[-_].*|<.*|[$%]?\{.*)$/i;
const token = (h, u) => {
  let m = /\r\nAuthorization: *(?:Bearer|Token) +([^\s]{8,})\r\n/i.exec(h);
  if (m && !BLANK.test(m[1])) return 'Bearer';
  m = /\r\n(X-Auth-Token|X-Api-Key): *([^\s]{8,})\r\n/i.exec(h);
  if (m && !BLANK.test(m[2])) return m[1].toLowerCase();
  m = /[?&](access_token|auth_token|api_key|apikey)=([^&\s]{8,})/i.exec(u);
  return m && !BLANK.test(m[2]) ? m[1].toLowerCase() : '';
};
function parseHTTP(b, o, end) {
  const s = ascii(b, o, end, 400);
  let m = /^HTTP\/1\.[01] (\d{3}) ?(.*)/.exec(s);
  if (m) {
    const r = { k: 'http', st: +m[1], txt: m[2] };
    {
      const v = /\r\nServer: ([^\r\n]{1,80})/i.exec(latin(b, o, Math.min(end, o + 700)));
      if (v) r.sv = keep1(v[1]);
    }
    httpMore(r, b, o, end);
    if (r.st === 200) {
      for (let i = o; i + 5 < end && i < o + 900; i++) {
        if (b[i] === 13 && b[i + 1] === 10 && b[i + 2] === 13 && b[i + 3] === 10) {
          const p = i + 4;
          if (b[p] === 77 && b[p + 1] === 90) r.exe = 1;
          else if (!/\r\nTransfer-Encoding:/i.test(latin(b, o, p))) r.hd = latin(b, p, Math.min(end, p + 16));
          break;
        }
      }
    }
    return r;
  }
  m = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT) (\S+)/.exec(s);
  if (!m) return null;
  let h = '';
  for (let i = o; i < end && i < o + 8192; i++) h += String.fromCharCode(b[i]);
  const x = /\r\nHost: ((?:[^\r\n]*@)?[^\r\n:]+)/i.exec(h);
  return {
    k: 'http',
    me: m[1],
    url: shownUrl(m[1], m[2]),
    host: x ? x[1].trim().replace(/^.*@/, '') : '',
    ua: keep1((/\r\nUser-Agent: ([^\r\n]{1,160})/i.exec(h) || [])[1] || ''),
    au: /\r\nAuthorization: (NTLM|Negotiate) /i.test(h)
      ? 2
      : /\r\n(Authorization|X-Auth-Token|X-Api-Key):/i.test(h)
        ? 1
        : 0,
    basic: /\r\nAuthorization: Basic /i.test(h),
    ntlm: /\r\nAuthorization: (NTLM|Negotiate) TlRMTVNT/i.test(h),
    up: /\r\nUpgrade: websocket/i.test(h),
    cb: back(h),
    tk: token(h, m[2]),
    form: m[1] === 'POST' && /[?&\n](password|passwd|pwd|senha|clave|contrasena)=[^&\s]/i.test(h),
    atk: ATTACK.test(h.slice(0, 1200)),
  };
}
function parseDHCP(b, o, end) {
  if (o + 240 > end || u32(b, o + 236) !== 0x63825363) return null;
  const r = { k: 'dhcp', m: '?', x: u32(b, o + 4), yi: ip4(b, o + 16), sv: '', mac: mac(b, o + 28) };
  let p = o + 240;
  while (p + 2 < end && b[p] !== 255) {
    if (b[p] === 0) {
      p++;
      continue;
    }
    if (b[p] === 53) {
      r.m = ['', 'Discover', 'Offer', 'Request', 'Decline', 'ACK', 'NAK', 'Release', 'Inform'][b[p + 2]] || '?';
    }
    if (b[p] === 54 && p + 6 <= end) r.sv = ip4(b, p + 2);
    const e = Math.min(end, p + 2 + b[p + 1]);
    if (b[p] === 12) r.hn = ascii(b, p + 2, e, 60);
    if (b[p] === 60) r.vc = ascii(b, p + 2, e, 60);
    if (b[p] === 50 && p + 6 <= end) r.rq = ip4(b, p + 2);
    p += 2 + b[p + 1];
  }
  return r.m === '?' ? null : r;
}
const NTS = {
  0xc000006d: ['logon', 'STATUS_LOGON_FAILURE'],
  0xc0000022: ['denied', 'STATUS_ACCESS_DENIED'],
  0xc00000cc: ['path', 'STATUS_BAD_NETWORK_NAME'],
  0xc0000234: ['logon', 'STATUS_ACCOUNT_LOCKED_OUT'],
  0xc0000071: ['logon', 'STATUS_PASSWORD_EXPIRED'],
  0xc0000072: ['logon', 'STATUS_ACCOUNT_DISABLED'],
  0xc000006e: ['logon', 'STATUS_ACCOUNT_RESTRICTION'],
  0xc0000193: ['logon', 'STATUS_ACCOUNT_EXPIRED'],
  0xc0000064: ['logon', 'STATUS_NO_SUCH_USER'],
};
const KRB = {
  6: 'KDC_ERR_C_PRINCIPAL_UNKNOWN',
  7: 'KDC_ERR_S_PRINCIPAL_UNKNOWN',
  14: 'KDC_ERR_ETYPE_NOSUPP',
  18: 'KDC_ERR_CLIENT_REVOKED',
  23: 'KDC_ERR_KEY_EXPIRED',
  24: 'KDC_ERR_PREAUTH_FAILED',
  31: 'KRB_AP_ERR_BAD_INTEGRITY',
  32: 'KRB_AP_ERR_TKT_EXPIRED',
  37: 'KRB_AP_ERR_SKEW',
  41: 'KRB_AP_ERR_MODIFIED',
};
const LDAPD = {
  525: 'user not found',
  '52e': 'invalid credentials',
  530: 'logon time restriction',
  532: 'password expired',
  533: 'account disabled',
  701: 'account expired',
  773: 'must reset password',
  775: 'account locked',
};
// database error → signature family
const DBC = {
  my: {
    1044: 'auth',
    1045: 'auth',
    1130: 'auth',
    1040: 'full',
    1203: 'full',
    1226: 'full',
    1213: 'dead',
    1205: 'lock',
    3024: 'lock',
    1290: 'ro',
    1836: 'ro',
    1049: 'list',
  },
  ms: { 18456: 'auth', 18452: 'auth', 17809: 'full', 1205: 'dead', 1222: 'lock', 3906: 'ro', 4060: 'list' },
  ora: {
    1017: 'auth',
    28000: 'auth',
    28001: 'auth',
    12516: 'full',
    12519: 'full',
    12520: 'full',
    18: 'full',
    20: 'full',
    60: 'dead',
    54: 'lock',
    30006: 'lock',
    16000: 'ro',
    12514: 'list',
    12505: 'list',
    12541: 'list',
    1034: 'list',
    12528: 'list',
  },
};
const pgc = (c) =>
  /^28/.test(c)
    ? 'auth'
    : /^53/.test(c)
      ? 'full'
      : c === '40P01'
        ? 'dead'
        : c === '57014' || c === '55P03'
          ? 'lock'
          : c === '25006'
            ? 'ro'
            : c === '3D000'
              ? 'list'
              : 'err';
const find = (b, o, end, s, max = 1400) => {
  const n = s.length;
  const l = Math.min(end, o + max) - n;
  for (let i = o; i <= l; i++) {
    let k = 0;
    while (k < n && b[i + k] === s.charCodeAt(k)) k++;
    if (k === n) return i;
  }
  return -1;
};
const utf16 = (b, o, end, n) => {
  let s = '';
  for (let i = o; i + 1 < end && s.length < n; i += 2) {
    s += b[i + 1] === 0 && b[i] > 31 && b[i] < 127 ? String.fromCharCode(b[i]) : '?';
  }
  return s;
};
/** What a database says when it refuses, by its port. */
function parseDb(pk, b, d, end) {
  const n = end - d;
  const sp = pk.sp;
  const dp = pk.dp;
  if (sp === 5432 || dp === 5432) {
    if (sp === 5432 && b[d] === 69 && n > 12 && b[d + 5] === 83) {
      const f = {};
      let p = d + 5;
      while (p < end && b[p]) {
        const t = String.fromCharCode(b[p]);
        let q = p + 1;
        let s = '';
        while (q < end && b[q] && s.length < 90) {
          s += b[q] > 31 && b[q] < 127 ? String.fromCharCode(b[q]) : '?';
          q++;
        }
        f[t] = s;
        p = q + 1;
      }
      if (f.C) return { k: 'db', cl: pgc(f.C), code: f.C, err: (f.M || f.S || '') + ' (' + f.C + ')' };
    }
    return { k: 'db' };
  }
  if (sp === 3306 || dp === 3306) {
    if (sp === 3306 && n > 9 && b[d + 4] === 0xff) {
      const c = b[d + 5] | (b[d + 6] << 8);
      return {
        k: 'db',
        cl: DBC.my[c] || 'err',
        code: String(c),
        err: ascii(b, d + (b[d + 7] === 35 ? 13 : 7), end, 80) + ' (' + c + ')',
      };
    }
    return { k: 'db' };
  }
  if (sp === 1433 || dp === 1433) {
    if (sp === 1433 && b[d] === 4 && b[d + 8] === 0xaa && n > 24) {
      const c = b[d + 11] | (b[d + 12] << 8) | (b[d + 13] << 16);
      const l = b[d + 17] | (b[d + 18] << 8);
      return {
        k: 'db',
        cl: DBC.ms[c] || 'err',
        code: String(c),
        err: utf16(b, d + 19, end, Math.min(l, 80)) + ' (' + c + ')',
      };
    }
    return { k: 'db' };
  }
  if (sp === 1521 || dp === 1521) {
    if (sp === 1521) {
      let i = b[d + 4] === 4 ? find(b, d, end, '(ERR=') : -1;
      if (i >= 0) {
        const c = parseInt(ascii(b, i + 5, end, 6));
        if (c) return { k: 'db', cl: DBC.ora[c] || 'err', code: 'ORA-' + c, err: 'ORA-' + c };
      }
      i = find(b, d, end, 'ORA-', 900);
      if (i >= 0) {
        const t = ascii(b, i, end, 80);
        const c = parseInt(t.slice(4));
        if (c) return { k: 'db', cl: DBC.ora[c] || 'err', code: 'ORA-' + c, err: t.replace(/\.+$/, '') };
      }
    }
    return { k: 'db' };
  }
  if (sp === 6379 || dp === 6379) {
    if (sp === 6379 && b[d] === 45) {
      const t = ascii(b, d + 1, end, 80);
      return {
        k: 'db',
        cl: /^(NOAUTH|WRONGPASS|NOPERM)/.test(t)
          ? 'auth'
          : /max number of clients|^OOM/.test(t)
            ? 'full'
            : /^READONLY/.test(t)
              ? 'ro'
              : 'err',
        code: t.split(' ')[0],
        err: t,
      };
    }
    if (sp === 6379 && (b[d] === 43 || b[d] === 36 || b[d] === 42)) return { k: 'db', ok: 1 };
    if (
      dp === 6379 &&
      /\b(AUTH|HELLO)\b/i.test(ascii(b, d + 8, end, 20).replace(/\./g, ' ') + latin(b, d, Math.min(end, d + 24)))
    ) {
      return { k: 'db', au: 1 };
    }
    return dp === 6379 &&
      /^\*\d+\r\n\$\d+\r\n(CONFIG|MODULE|SLAVEOF|REPLICAOF|DEBUG|FLUSHALL|SHUTDOWN)\r/i.test(
        latin(b, d, Math.min(end, d + 24)),
      )
      ? { k: 'db', ad: 1 }
      : { k: 'db' };
  }
  if (sp === 27017 || dp === 27017) {
    if (sp === 27017) {
      const i = find(b, d, end, 'codeName');
      if (i >= 0) {
        const c = ascii(b, i + 13, Math.min(end, i + 60), 40).replace(/\.+.*$/, '');
        const j = find(b, d, end, 'errmsg');
        const e = j >= 0 ? ascii(b, j + 11, end, 80).replace(/\.{2,}.*$/, '') : c;
        return {
          k: 'db',
          cl: /Authentication|Unauthorized/.test(c)
            ? 'auth'
            : /NotWritable|NotPrimary|NotMaster/.test(c)
              ? 'ro'
              : /MaxTimeMS|LockTimeout/.test(c)
                ? 'lock'
                : 'err',
          code: c,
          err: e || c,
        };
      }
    }
    return { k: 'db' };
  }
  return null;
}
function parseMisc(pk, b, d, end) {
  const n = end - d;
  const sp = pk.sp;
  const dp = pk.dp;
  if (b[d] === 83 && b[d + 1] === 83 && b[d + 2] === 72 && b[d + 3] === 45) {
    return { k: 'ssh', ban: ascii(b, d, end, 50) };
  }
  if (
    b[d] === 123 &&
    (find(b, d, end, '"mining.subscribe"', 200) >= 0 ||
      find(b, d, end, '"mining.authorize"', 300) >= 0 ||
      find(b, d, end, '"mining.notify"', 200) >= 0)
  ) {
    return { k: 'mine' };
  }
  if (
    (sp === 445 || sp === 139 || dp === 445 || dp === 139) &&
    n >= 20 &&
    b[d + 5] === 0x53 &&
    b[d + 6] === 0x4d &&
    b[d + 7] === 0x42
  ) {
    if (b[d + 4] === 0xff) return { k: 'smb', v: 1, neg: b[d + 8] === 0x72 ? 1 : 0 };
    if (b[d + 4] === 0xfd) return { k: 'smb', v: 3, enc: 1 };
    if (b[d + 4] === 0xfe) {
      const cmd = b[d + 16] | (b[d + 17] << 8);
      const rsp = b[d + 20] & 1;
      const st = (b[d + 12] | (b[d + 13] << 8) | (b[d + 14] << 16) | (b[d + 15] << 24)) >>> 0;
      const r = { k: 'smb', v: 2, cmd };
      smbMore(pk, b, d + 4, end, cmd, rsp, st, r);
      smbFiles(pk, b, d + 4, end, r);
      if (rsp && NTS[st]) {
        r.cl = NTS[st][0];
        r.err = NTS[st][1];
      }
      if (!rsp && cmd === 1 && find(b, d + 68, end, 'NTLMSSP', 400) >= 0) {
        r.ntlm = 1;
        const z = ntlmssp(b, d + 68, end);
        if (z && !z.anon) {
          r.v1 = z.v1;
          r.user = z.user;
        }
      }
      if (!rsp && cmd === 3 && d + 76 < end) {
        const o2 = b[d + 4 + 64 + 4] | (b[d + 4 + 64 + 5] << 8);
        const l = b[d + 4 + 64 + 6] | (b[d + 4 + 64 + 7] << 8);
        const p = utf16(b, d + 4 + o2, Math.min(end, d + 4 + o2 + l), 120);
        if (p) r.path = p;
        if (/\\(ADMIN\$|[A-Z]\$)$/i.test(p)) r.adm = p.split('\\').pop();
      }
      if (!rsp && cmd === 5 && d + 124 < end) {
        const p = utf16(b, d + 4 + 64 + 56, end, 40);
        if (/svcctl|PSEXESVC|atsvc/i.test(p)) r.adm = /svcctl|PSEXESVC|atsvc/i.exec(p)[0];
      }
      return r;
    }
  }
  const db = parseDb(pk, b, d, end);
  if (db) return db;
  if ((dp === 25 || dp === 587) && /^AUTH (LOGIN|PLAIN)\b/i.test(ascii(b, d, end, 14))) return { k: 'mail', pw: 1 };
  if (
    (dp === 110 && /^PASS ./i.test(ascii(b, d, end, 8))) ||
    (dp === 143 && /^\S{1,20} (LOGIN .|AUTHENTICATE (PLAIN|LOGIN))/i.test(ascii(b, d, end, 50)))
  ) {
    return { k: 'mbox', pw: 1 };
  }
  if (sp === 25 || sp === 587 || dp === 25 || dp === 587) {
    const m = sp === 25 || sp === 587 ? /^([45]\d\d)[ -](.*)/.exec(ascii(b, d, end, 120)) : null;
    return m ? { k: 'mail', cl: m[1][0] === '4' ? 'temp' : 'rej', code: m[1], err: m[2] } : { k: 'mail' };
  }
  if (sp === 21 || dp === 21) {
    const m = sp === 21 ? /^([45]\d\d)[ -](.*)/.exec(ascii(b, d, end, 120)) : null;
    return m && (m[1] === '530' || m[1] === '425' || m[1] === '426')
      ? { k: 'ftp', cl: m[1] === '530' ? 'login' : 'data', code: m[1], err: m[2] }
      : { k: 'ftp' };
  }
  if (sp === 110 || sp === 143 || dp === 110 || dp === 143) {
    const t = sp === 110 || sp === 143 ? ascii(b, d, end, 120) : '';
    const m = /^(-ERR|\S+ NO) (.*(auth|login|password|credential|denied|disabled).*)/i.exec(t);
    return m ? { k: 'mbox', err: m[2], code: 'NO' } : { k: 'mbox' };
  }
  if ((sp === 389 || dp === 389) && b[d] === 0x30 && n >= 14) {
    let p = d + 1;
    p += b[p] & 128 ? 1 + (b[p] & 127) : 1;
    if (b[p] === 2) {
      p += 2 + b[p + 1];
      const op = b[p];
      p++;
      p += b[p] & 128 ? 1 + (b[p] & 127) : 1;
      if (op === 0x61 && b[p] === 10 && b[p + 1] === 1) {
        const c = b[p + 2];
        const t = ascii(b, p + 3, end, 200);
        const m = /data (\w{3})/.exec(t);
        const nc = c === 14 ? challenge(b, p, end) : '';
        if (nc) return { k: 'ldap', code: c, bad: false, nc };
        return { k: 'ldap', code: c, err: m ? LDAPD[m[1]] || 'data ' + m[1] : '', bad: c !== 0 && c !== 14 };
      }
      if (op === 0x60 && b[p] === 2) {
        p += 3;
        if (b[p] === 4) {
          const l = b[p + 1];
          p += 2 + l;
          if (b[p] === 0x80 && b[p + 1] > 0 && l > 0) return { k: 'ldap', simple: 1 };
        }
      }
    }
    return { k: 'ldap' };
  }
  if (sp === 88 || dp === 88) {
    return parseKRB(b, pk.proto === 'TCP' ? d + 4 : d, end) || { k: 'krb' };
  }
  if ((sp === 179 || dp === 179) && n >= 19 && b[d] === 255 && b[d + 15] === 255) return parseBGP(b, d, end);
  if (sp === 5060 || dp === 5060) {
    const m = /^SIP\/2\.0 (\d{3}) (.*)/.exec(ascii(b, d, end, 100));
    return m ? { k: 'sip', st: +m[1], err: m[2] } : { k: 'sip' };
  }
  if ((sp === 5672 || dp === 5672) && (b[d] === 1 || b[d] === 65)) {
    if (b[d] === 1 && n > 15 && ((b[d + 8] === 10 && b[d + 10] === 50) || (b[d + 8] === 20 && b[d + 10] === 40))) {
      const c = u16(b, d + 11);
      if (c >= 300) return { k: 'amqp', code: c, err: ascii(b, d + 14, Math.min(end, d + 14 + b[d + 13]), 90) };
    }
    return { k: 'amqp' };
  }
  if (sp === 1883 || dp === 1883) {
    return sp === 1883 && b[d] === 0x20 && b[d + 3]
      ? { k: 'mqtt', code: b[d + 3], err: 'code ' + b[d + 3] }
      : { k: 'mqtt' };
  }
  if (sp === 1812 || dp === 1812) return { k: 'radius', rej: sp === 1812 && b[d] === 3 };
  if (sp === 3389 || dp === 3389) {
    return b[d] === 3 && b[d + 5] === 0xd0 && n >= 19 && b[d + 11] === 3 ? { k: 'rdp', code: b[d + 15] } : { k: 'rdp' };
  }
  if (sp === 3260 || dp === 3260) {
    return (b[d] & 63) === 0x23 && n >= 48 && b[d + 36]
      ? { k: 'iscsi', code: b[d + 36] + '.' + b[d + 37] }
      : { k: 'iscsi' };
  }
  if (pk.proto === 'UDP' && NFP.has(dp)) {
    const x = netflow(pk, b, d, end);
    if (x) return x;
  }
  if ((sp === 161 || dp === 161) && b[d] === 0x30) return parseSNMP(b, d, end);
  if (dp === 3784 && n >= 24) return { k: 'bfd', st: b[d + 1] >> 6 };
  const x = proto(pk, b, d, end);
  if (x) return x;
  if (pk.proto === 'UDP' && sp >= 1024 && dp >= 1024 && (b[d] & 0xc0) === 0x80 && n >= 12) {
    const pt = b[d + 1] & 127;
    if ([0, 3, 8, 9, 18].includes(pt) || pt >= 96) {
      return { k: 'rtp', pt, sq: u16(b, d + 2), ts: u32(b, d + 4), ss: u32(b, d + 8) };
    }
  }
  return null;
}
// one segment on its own, for what stream.js cannot cut into messages
function segment(pk, b, d, end) {
  if (d + 4 > end) return pk.nx !== undefined ? shell(pk, b, d, end) : null;
  const c = b[d];
  return (
    (c === 22 || c === 21 ? parseTLS(b, d, end, 1) : c >= 65 && c <= 90 ? parseHTTP(b, d, end) : null) ||
    parseMisc(pk, b, d, end)
  );
}
// Validity of the first certificate (SEQUENCE with two UTCTime)
function certDates(b, o, end) {
  const rd = (p) => {
    const s = ascii(b, p, p + 13, 13);
    const m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s);
    return m ? Date.UTC((+m[1] < 50 ? 2000 : 1900) + +m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]) / 1000 : 0;
  };
  for (let i = o; i + 32 <= end; i++) {
    if (
      b[i] === 0x30 &&
      b[i + 1] === 0x1e &&
      b[i + 2] === 0x17 &&
      b[i + 3] === 0x0d &&
      b[i + 17] === 0x17 &&
      b[i + 18] === 0x0d
    ) {
      const x = rd(i + 4);
      const y = rd(i + 19);
      if (x && y && y > x) {
        let self = 0;
        const nn = certNames(b, o, end);
        const q = i + 32;
        if (b[q] === 0x30 && b[q + 1] < 128) {
          const L = 2 + b[q + 1];
          if (i - L >= o && q + L <= end) {
            self = 1;
            for (let k = 0; k < L; k++) {
              if (b[i - L + k] !== b[q + k]) {
                self = 0;
                break;
              }
            }
          }
        }
        return [x, y, self, nn];
      }
    }
  }
  return null;
}

/* ---------- link, network and transport ---------- */
// what travels inside VXLAN or Geneve, with the number of the virtual network and the two ends of the tunnel
function tunnel(x, pk, vni) {
  x.vni = vni;
  x.ts = pk.src;
  x.td = pk.dst;
  if (pk.frag) x.tf = 1;
  return x;
}
// GRE (with IP, a whole frame or MPLS inside), ERSPAN types I, II and III, IP inside IP and the header of AH. DEEP: how many are open, because each one can hold another
let DEEP = 0;
function opened(pk, b, o, end, proto, iplen) {
  if (proto === 51 && o + 12 <= end) {
    const h = (b[o + 1] + 2) * 4;
    if (o + h >= end) return null;
    return l4(pk, b, o + h, end, b[o], iplen - h);
  }
  const x = { i: pk.i, t: pk.t, len: pk.len, o0: pk.o0 };
  let p = o;
  let t = proto === 4 ? 0x800 : proto === 41 ? 0x86dd : 0;
  if (proto === 47) {
    if (o + 4 > end) return null;
    const f = b[o];
    if (b[o + 1] & 7 || f & 0x40) return null;
    t = u16(b, o + 2);
    p += 4 + (f & 0x80 ? 4 : 0) + (f & 0x20 ? 4 : 0) + (f & 0x10 ? 4 : 0);
    if (t === 0x88be && f & 0x10) p += 8;
    else if (t === 0x22eb && p + 12 <= end) p += b[p + 11] & 1 ? 20 : 12;
  }
  if (p + 14 >= end) return null;
  if (t === 0x6558 || t === 0x88be || t === 0x22eb) eth(x, b, p, end);
  else if (t === 0x800 || t === 0x86dd || t === 0x8847) etype(x, b, p, end, t);
  else return null;
  delete x.o0;
  if (!x.src) return null;
  if (pk.frag) x.tf = 1;
  x.ts = pk.src;
  x.td = pk.dst;
  return x;
}
function l4(pk, b, o, end, proto, iplen) {
  pk.pn = proto;
  if ((proto === 47 || proto === 4 || proto === 41 || proto === 51) && DEEP < 8) {
    DEEP++;
    const x = opened(pk, b, o, end, proto, iplen);
    DEEP--;
    if (x) return x;
  }
  if (proto === 6 && o + 20 <= end) {
    pk.proto = 'TCP';
    pk.sp = u16(b, o);
    pk.dp = u16(b, o + 2);
    pk.seq = u32(b, o + 4);
    pk.ack = u32(b, o + 8);
    pk.fl = b[o + 13] & 63;
    pk.win = u16(b, o + 14);
    // what should be empty: the three reserved bits, and the urgent pointer of a packet that is not urgent
    const hx = ((b[o + 12] & 14) << 15) | (pk.fl & 32 ? 0 : u16(b, o + 18));
    if (hx) pk.hx = hx;
    const h = (b[o + 12] >> 4) * 4;
    pk.pl = Math.max(0, iplen - h);
    if (pk.fl & 2) {
      let oo = '';
      for (let q = o + 20; q < o + h && q < end;) {
        const t = b[q];
        if (t === 0) {
          oo += 'E';
          break;
        }
        if (t === 1) {
          q++;
          oo += 'N';
          continue;
        }
        const l = b[q + 1];
        if (l < 2) break;
        oo += t === 2 ? 'M' : t === 3 ? 'W' : t === 4 ? 'S' : t === 8 ? 'T' : t === 19 ? 'D' : t === 29 ? 'A' : '?';
        if (t === 2 && l === 4) pk.mss = u16(b, q + 2);
        else if (t === 3 && l === 3) pk.ws = b[q + 2];
        else if (t === 4) pk.sack = 1;
        q += l;
      }
      pk.hopt = h > 20;
      pk.oo = oo;
    }
    TSV = -1;
    if (h >= 32 && o + h <= end) {
      if (b[o + 20] === 1 && b[o + 21] === 1 && b[o + 22] === 8) TSV = u32(b, o + 24);
      else {
        for (let q = o + 20; q + 10 <= o + h;) {
          const t = b[q];
          if (t === 1) {
            q++;
            continue;
          }
          if (t === 8) {
            TSV = u32(b, q + 2);
            break;
          }
          if (!t || b[q + 1] < 2) break;
          q += b[q + 1];
        }
      }
    }
    const d = o + h;
    LD = Math.min(d, end);
    LE = end;
    if (pk.fl & 4 && pk.pl > 0 && d < end) {
      LE = 0;
      const s = ascii(b, d, end, 120).replace(/\.+$/, '');
      if (s.length >= 6 && !/\.\.|[<>]/.test(s) && /[a-z]{3}/i.test(s)) pk.app = { k: 'rst', code: '', err: s };
      return pk;
    } // a reset may say why, in plain text (F5 and others)
    if (pk.pl > 0 && d + 2 <= end && b[d] === 21 && b[d + 1] === 3) pk.al = 1;
  } else if (proto === 17 && o + 8 <= end) {
    pk.proto = 'UDP';
    pk.sp = u16(b, o);
    pk.dp = u16(b, o + 2);
    pk.pl = Math.max(0, u16(b, o + 4) - 8);
    const d = o + 8;
    if (pk.dp === 4789 && d + 22 <= end && b[d] & 8) {
      const vni = (b[d + 4] << 16) | (b[d + 5] << 8) | b[d + 6];
      const inner = { i: pk.i, t: pk.t, len: pk.len };
      if (DEEP < 8) {
        DEEP++;
        eth(inner, b, d + 8, end);
        DEEP--;
      }
      if (inner.src) return tunnel(inner, pk, vni);
    }
    if (pk.dp === 6081 && d + 22 <= end && !(b[d] >> 6)) {
      const h = d + 8 + (b[d] & 63) * 4;
      const inner = { i: pk.i, t: pk.t, len: pk.len, o0: h };
      DEEP++;
      if (DEEP > 8);
      else if (u16(b, d + 2) === 0x6558) eth(inner, b, h, end);
      else if (h < end) etype(inner, b, h, end, u16(b, d + 2));
      DEEP--;
      delete inner.o0;
      if (inner.src) return tunnel(inner, pk, (b[d + 4] << 16) | (b[d + 5] << 8) | b[d + 6]);
    }
    LD = Math.min(d, end);
    LE = end;
    if (pk.sp === 53 || pk.dp === 53 || pk.sp === 5353 || pk.sp === 5355 || pk.dp === 5355) {
      pk.app = parseDNS(b, d, end, pk.sp === 5353 || pk.sp === 5355);
    } else if (pk.dp === 67 || pk.dp === 68) pk.app = parseDHCP(b, d, end);
    else if ((pk.sp === 123 || pk.dp === 123) && d + 48 <= end) {
      pk.app = {
        k: 'ntp',
        li: b[d] >> 6,
        mode: b[d] & 7,
        st: b[d + 1],
        ref: ascii(b, d + 12, d + 16, 4),
        tx: u32(b, d + 40) ? u32(b, d + 40) - 2208988800 + u32(b, d + 44) / 4294967296 : 0,
      };
    } else if (pk.dp === 1985) pk.app = parseHSRP(b, d, end);
    else if (pk.dp === 8116 && d + 4 <= end && u16(b, d) === 0x1a90) pk.app = HAC;
    else if ((pk.dp === 5246 || pk.sp === 5246) && d + 8 <= end) pk.app = parseCAPWAP(b, d, end);
    else if (pk.sp === 137 || pk.dp === 137) pk.app = parseNBNS(b, d, end);
    else if (d + 8 <= end) pk.app = parseMisc(pk, b, d, end);
  } else if ((proto === 1 || proto === 58) && o + 4 <= end) {
    pk.proto = 'ICMP';
    const v6 = proto === 58;
    const t = b[o];
    const c = b[o + 1];
    const ic = { k: 'icmp', ty: t, co: c, v6 };
    if (v6 ? t === 128 || t === 129 : t === 8 || t === 0) {
      if (o + 8 <= end) {
        ic.m = 'echo';
        ic.rep = v6 ? t === 129 : t === 0;
        ic.id = u16(b, o + 4);
        ic.sq = u16(b, o + 6);
        if (iplen > 208 && o + 56 <= end) {
          let h = 0;
          for (let q = o + 24; q < Math.min(end, o + 88); q++) h = (Math.imul(h ^ b[q], 16777619) + q - o) | 0;
          ic.ph = h >>> 0;
        }
      }
    } else if (v6 ? t <= 3 && t > 0 : t === 3 || t === 11) {
      ic.m = v6 ? (t === 1 ? 'unreach' : t === 2 ? 'big' : 'ttl') : t === 11 ? 'ttl' : c === 4 ? 'big' : 'unreach';
      ic.txt =
        ic.m === 'ttl'
          ? 'i.ttl'
          : ic.m === 'big'
            ? 'i.frag'
            : v6
              ? { 0: 'i.net', 1: 'i.filter', 3: 'i.host', 4: 'i.port' }[c] || 'i.other'
              : UNREACH[c] || 'i.other';
      ic.adm = v6 ? c === 1 : c === 9 || c === 10 || c === 13;
      if (ic.m === 'big' && o + 8 <= end) ic.mtu = v6 ? u32(b, o + 4) : u16(b, o + 6);
      const e = o + 8;
      if (e + 20 <= end) {
        if (v6) {
          if (e + 44 <= end) {
            ic.or = { src: ip6(b, e + 8), dst: ip6(b, e + 24), pn: b[e + 6], sp: u16(b, e + 40), dp: u16(b, e + 42) };
          }
        } else {
          const h = (b[e] & 15) * 4;
          if (e + h + 4 <= end) {
            ic.or = {
              src: ip4(b, e + 12),
              dst: ip4(b, e + 16),
              pn: b[e + 9],
              sp: u16(b, e + h),
              dp: u16(b, e + h + 2),
              ei: e + h + 8 <= end ? u16(b, e + h + 4) + '/' + u16(b, e + h + 6) : '',
            };
          }
        }
      }
    } else if (!v6 && t === 5 && o + 8 <= end) {
      ic.m = 'redir';
      ic.gw = ip4(b, o + 4);
      ic.txt = 'i.redir';
      const e = o + 8;
      if (e + 20 <= end) ic.or = { src: ip4(b, e + 12), dst: ip4(b, e + 16), pn: b[e + 9], sp: 0, dp: 0 };
    } else {
      ic.m = v6 && t === 134 ? 'ra' : v6 && t === 135 ? 'ns' : v6 && t === 136 ? 'na' : 'other';
      if ((t === 135 || t === 136) && v6 && o + 24 <= end) {
        ic.tg = ip6(b, o + 8);
        if (o + 32 <= end && b[o + 24] === (t === 135 ? 1 : 2)) ic.mac = mac(b, o + 26);
      }
    }
    pk.pl = iplen - 8;
    pk.app = ic;
  } else return routing(pk, b, o, end, proto, iplen);
  return pk;
}
const mark = (pk, v) => {
  if (v) pk.dscp = v;
  else if (pk.dscp) pk.dscp = undefined;
}; // the priority of the packet (DSCP). In a tunnel, the one of the inner packet
function ipany(pk, b, o, end) {
  const v = b[o] >> 4;
  if (v === 4 && o + 20 <= end) {
    const h = (b[o] & 15) * 4;
    let tl = u16(b, o + 2);
    if (tl === 0) tl = pk.len - (o - pk.o0);
    pk.src = ip4(b, o + 12);
    pk.dst = ip4(b, o + 16);
    pk.id = u16(b, o + 4);
    pk.ttl = b[o + 8];
    if ((b[o + 1] & 3) === 3) pk.ce = 1;
    mark(pk, b[o + 1] >> 2);
    if (u16(b, o + 10) && o + h <= end) {
      let c = 0;
      for (let q = o; q < o + h; q += 2) c += u16(b, q);
      while (c > 65535) c = (c & 65535) + (c >>> 16);
      if (c !== 65535) pk.bad = 1;
    }
    const fo = u16(b, o + 6) & 0x1fff;
    if (fo) {
      pk.proto = 'Other';
      pk.pn = b[o + 9];
      pk.frag = 1;
      pk.pl = tl - h;
      return pk;
    }
    if (u16(b, o + 6) & 0x2000) pk.frag = 1;
    return l4(pk, b, o + h, Math.min(end, o + tl), b[o + 9], tl - h);
  }
  if (v === 6 && o + 40 <= end) {
    pk.v6 = 1;
    mark(pk, (u16(b, o) >> 6) & 63);
    pk.src = ip6(b, o + 8);
    pk.dst = ip6(b, o + 24);
    pk.ttl = b[o + 7];
    let n = b[o + 6];
    let p = o + 40;
    let l = u16(b, o + 4);
    for (let k = 0; k < 6 && (n === 0 || n === 43 || n === 60 || n === 44) && p + 8 <= end; k++) {
      const el = n === 44 ? 8 : (b[p + 1] + 1) * 8;
      if (n === 44) pk.f6 = [u32(b, p + 4), u16(b, p + 2) & 0xfff8, b[p + 3] & 1, l - 8];
      if (n === 44 && u16(b, p + 2) >> 3) {
        pk.proto = 'Other';
        pk.pn = n;
        pk.frag = 1;
        return pk;
      }
      n = b[p];
      p += el;
      l -= el;
    }
    return l4(pk, b, p, end, n, l);
  }
  return pk;
}
function etype(pk, b, o, end, et) {
  for (let k = 0; k < 3 && (et === 0x8100 || et === 0x88a8 || et === 0x9100) && o + 4 <= end; k++) {
    const nx = u16(b, o + 2);
    if (!k && et === 0x8100 && nx === 0x8100) pk.q2 = (u16(b, o) & 0xfff) + 1;
    pk.vlan = u16(b, o) & 0xfff;
    et = nx;
    o += 4;
  }
  if (et === 0x8847 || et === 0x8848) {
    while (o + 4 <= end && !(b[o + 2] & 1)) o += 4;
    o += 4;
    if (o >= end) return pk;
    const v = b[o] >> 4;
    if (v === 0 && o + 18 <= end) return eth(pk, b, o + 4, end);
    et = v === 4 ? 0x800 : v === 6 ? 0x86dd : 0;
  }
  if (et === 0x8864 && o + 8 <= end) {
    const pp = u16(b, o + 6);
    o += 8;
    et = pp === 0x21 ? 0x800 : pp === 0x57 ? 0x86dd : 0;
  }
  if (et === 0x800 || et === 0x86dd) return ipany(pk, b, o, end);
  if (et === 0x806 && o + 28 <= end) {
    pk.proto = 'ARP';
    pk.src = ip4(b, o + 14);
    pk.dst = ip4(b, o + 24);
    pk.app = { k: 'arp', op: u16(b, o + 6), mac: mac(b, o + 8) };
    return pk;
  }
  pk.proto = 'Other';
  if (pk.sm) layer2(pk, b, o, end, et);
  return pk;
}
function eth(pk, b, o, end) {
  if (o + 14 > end) return pk;
  pk.dm = mac(b, o);
  pk.sm = mac(b, o + 6);
  const et = u16(b, o + 12);
  if (et < 0x600) {
    pk.proto = 'Other';
    pk.src = pk.sm;
    pk.dst = pk.dm;
    pk.l2 = 1;
    return layer2(pk, b, o + 14, end, et);
  }
  if (et === 0x88cc) {
    pk.proto = 'Other';
    pk.src = pk.sm;
    pk.dst = pk.dm;
    pk.l2 = 1;
    pk.et = et;
    const a = { k: 'neigh', nm: '', port: '' };
    let p = o + 14;
    while (p + 2 <= end) {
      const h = u16(b, p);
      const t = h >> 9;
      const l = h & 511;
      if (!t) break;
      if (t === 5) a.nm = ascii(b, p + 2, Math.min(end, p + 2 + l), 60);
      if (t === 2) a.port = ascii(b, p + 3, Math.min(end, p + 2 + l), 40);
      if (t === 6) a.pf = ascii(b, p + 2, Math.min(end, p + 2 + l), 80);
      p += 2 + l;
    }
    pk.app = a;
    return pk;
  }
  const r = etype(pk, b, o + 14, end, et);
  if (!r.src) {
    r.src = r.sm;
    r.dst = r.dm;
    r.l2 = 1;
    r.et = et;
  }
  return r;
}
function frame(pk, b, o, end, lt) {
  pk.o0 = o;
  let r;
  if (lt === 1) r = eth(pk, b, o, end);
  else if (lt === 101 || lt === 12 || lt === 14 || lt === 228 || lt === 229) r = ipany(pk, b, o, end);
  else if (lt === 113) r = o + 16 <= end ? etype(pk, b, o + 16, end, u16(b, o + 14)) : pk;
  else if (lt === 276) r = o + 20 <= end ? etype(pk, b, o + 20, end, u16(b, o)) : pk;
  else if (lt === 0 || lt === 108) r = ipany(pk, b, o + 4, end);
  else return null;
  delete r.o0;
  delete pk.o0;
  return r;
}

/* ---------- containers ---------- */
let STRICT = false;
const tick = () => new Promise((r) => setTimeout(r, 0));
// Reads a file in windows of a few MB, so its size on disk does not have to fit in memory.
// src is a File or Blob (streamed) or a Uint8Array.
async function reader(src) {
  const blob = src instanceof Uint8Array ? null : src;
  const head = blob ? new Uint8Array(await blob.slice(0, 2).arrayBuffer()) : src;
  const gz = head[0] === 0x1f && head[1] === 0x8b;
  const total = blob ? blob.size : src.length;
  const W = 8 << 20;
  let got = 0;
  let it = null;
  // base: place in the (uncompressed) file of the first byte at hand
  const r = {
    u8: new Uint8Array(0),
    dv: null,
    base: 0,
    part: () => Math.min(1, got / total),
    // drops what was consumed (up to o) and guarantees min bytes when the file still has them
    async fill(o, min) {
      r.base += o;
      const L = [r.u8.subarray(o)];
      let n = L[0].length;
      if (!it) {
        r.u8 = L[0];
        r.dv = new DataView(r.u8.buffer, r.u8.byteOffset, n);
        return n >= min;
      }
      const want = Math.max(min, W);
      while (n < want) {
        let x;
        try {
          x = await it.read();
        } catch (e) {
          if (!gz) throw e;
          r.cut = true;
          x = { done: true };
        }
        if (x.done) {
          it = null;
          break;
        }
        L.push(x.value);
        n += x.value.length;
        if (!gz) got += x.value.length;
      }
      const b = new Uint8Array(n);
      let p = 0;
      for (const c of L) {
        b.set(c, p);
        p += c.length;
      }
      r.u8 = b;
      r.dv = new DataView(b.buffer);
      return n >= min;
    },
  };
  if (!blob && !gz) {
    r.u8 = src;
    r.dv = new DataView(src.buffer, src.byteOffset, src.byteLength);
    got = total;
    return r;
  }
  let s = (blob || new Blob([src])).stream();
  if (gz) {
    s = s
      .pipeThrough(
        new TransformStream({
          transform(c, t) {
            got += c.length;
            t.enqueue(c);
          },
        }),
      )
      .pipeThrough(new DecompressionStream('gzip'));
  }
  it = s.getReader();
  r.stop = () => it && it.cancel().catch(() => {});
  await r.fill(0, 24);
  return r;
}
/* Reads one capture, or several as one. src: File, Blob or bytes, or a list of {src,name}.
     strict: a packet that breaks the reader stops everything (tests).
     opt: {max: packets kept in detail, from, to: seconds after the first packet to keep in detail}. What is not kept is summarized. */
async function decode(src, prog, strict, opt = {}) {
  STRICT = !!strict;
  NF = null;
  const { boss, ...rest0 } = opt;
  opt = rest0;
  BOSS = bossOf(boss);
  if (!Array.isArray(src)) return finish(await load(null, { src, name: '' }, prog, opt));
  const L = [];
  for (const f of src) {
    const c = await load(null, f, null, { max: 1, peek: 1 });
    if (c.text) throw new Error('err.mergetext');
    L.push({ ...f, t0: c.t0 ?? 0, size: f.src.size ?? f.src.length });
  } // in the order in which they were captured
  L.sort((a, b) => a.t0 - b.t0);
  const all = L.reduce((n, f) => n + f.size, 0) || 1;
  let cap = null;
  let done = 0;
  for (const f of L) {
    if (cap && cap.t1 !== undefined && f.t0 < cap.t1) {
      drain(cap);
      cap.fl = null;
      cap.over = true;
    }
    const at = done;
    cap = await load(cap, f, prog && ((p) => prog((at + p * f.size) / all)), opt);
    done += f.size;
  }
  if (cap.over) same(cap);
  return finish(cap);
}
async function load(cap, f, prog, opt) {
  const r = await reader(f.src);
  const { u8, dv } = r;
  if (u8.length < 24) throw new Error('err.empty');
  const m = dv.getUint32(0, false);
  const cfg = { 0xa1b2c3d4: [false, 1e6], 0xd4c3b2a1: [true, 1e6], 0xa1b23c4d: [false, 1e9], 0x4d3cb2a1: [true, 1e9] }[
    m
  ];
  const ng = m === 0x0a0d0d0a;
  if (ng || cfg) {
    cap = cap || Object.assign(newCap(ng ? 'pcapng' : 'pcap'), opt);
    if (BOSS) BOSS.cap = cap;
    cap.files.push({
      name: f.name,
      fmt: ng ? 'pcapng' : 'pcap',
      base: cap.no,
      ib: cap.ifs.length,
      i0: 0,
      at: new Float64Array(1024),
      ifp: new Uint16Array(1024),
      heads: [],
      n: 0,
    });
    return ng ? pcapng(cap, r, prog) : pcap(cap, r, cfg, prog);
  }
  let bin = 0;
  for (let i = 0; i < Math.min(2000, u8.length); i++) if (u8[i] < 9) bin++;
  if (bin > 2) throw new Error('err.type');
  if (f.src.size > 5e7) throw new Error('err.type');
  await r.fill(0, 6e7);
  return text(new TextDecoder().decode(r.u8));
}
// files: one entry for each file read, with the place of every packet, so that its bytes can be read again later
function newCap(fmt) {
  ASK.clear();
  OPENF.clear();
  return {
    fmt,
    pkts: new Packets(),
    t0: null,
    lts: new Set(),
    snap: 0,
    skip: 0,
    dmg: 0,
    cut: false,
    trunc: false,
    ifs: [],
    ifu: new Set(),
    files: [],
    no: 0,
    max: MAXPK,
    mem: HEAP,
  };
}
const grow = (a, n) => {
  if (n < a.length) return a;
  const b = new a.constructor(Math.max(n + 1, a.length * 2));
  b.set(a);
  return b;
};
/* An attack or a scan opens a conversation with each packet, and a conversation costs far more memory than a packet.
     Conversations are counted as they appear, with one bit for each in a table, which is close enough and takes 8 MB. */
function weigh(cap, pk) {
  const P = cap.pkts;
  const n = pk.n;
  const S = cap.seen || ((cap.heap = 0), (cap.seen = new Uint32Array(1 << 21)));
  const mix = (a, b) => {
    a = Math.imul(a ^ b ^ (a >>> 15), 0x9e3779b1);
    a = Math.imul(a ^ (a >>> 13), 0x85ebca6b);
    return a ^ (a >>> 16);
  };
  const first = (k) => {
    const w = k >>> 11;
    const b = 1 << ((k >>> 6) & 31);
    if (S[w] & b) return false;
    S[w] |= b;
    return true;
  };
  const k = mix((mix(P.src[n], P.sp[n]) + mix(P.dst[n], P.dp[n])) | 0, P.proto[n]);
  const a = pk.app;
  if ((pk.fl & 18) === 2) {
    first(k);
    if (first(mix(k, P.seq[n]))) cap.heap += 1600;
  } else if (first(k)) cap.heap += 1600;
  if (a && !a.g) cap.heap += a.k === 'dns' ? 350 : 150;
}
// the time written in each record, in the order of the file and by interface. A clock that goes back is noted before the packets are put in order of time
function clock(cap, ifx, ts, res) {
  if (cap.peek || cap.lean || cap.cut) return;
  const m = cap.tick || (cap.tick = new Map());
  const was = m.get(ifx);
  m.set(ifx, ts);
  const d = was - ts;
  if (!(d > Math.max(0.001, res * 10))) return;
  const b = cap.back || (cap.back = { n: 0, max: 0, i: 0 });
  b.n++;
  if (d > b.max) {
    b.max = d;
    b.i = cap.no;
  }
}
// what breaks the rules of pcapng, by kind, with the place in the file of the first ones
function rule(cap, k, pos) {
  if (cap.peek || cap.lean) return;
  const g = cap.ng;
  g.n++;
  g.k[k] = (g.k[k] || 0) + 1;
  if (g.at.length < 5) g.at.push(pos);
}
function add(cap, u8, o, cl, ol, ts, lt, pos, ifx) {
  const no = ++cap.no;
  SEG = ifx;
  if (!cap.pkts.fits() || cap.heap > cap.mem) cap.max = Math.min(cap.max, cap.pkts.length); // no memory left: the rest is summarized
  if (
    cap.pkts.length >= cap.max ||
    (cap.to !== undefined && ((cap.z0 ??= ts), ts - cap.z0 < cap.from || ts - cap.z0 >= cap.to))
  ) {
    return cap.peek ? false : cap.lean ? cap.no < (cap.until || Infinity) : rest(cap, no, u8, o, cl, ol, ts, lt);
  }
  if (cap.t0 === null) cap.t0 = ts;
  if (!(cap.t1 > ts)) cap.t1 = ts;
  if (cl < ol) cap.snap++;
  LD = LE = 0;
  let pk;
  const at = { i: no, t: ts - cap.t0, len: ol };
  try {
    pk = frame(at, u8, o, o + cl, lt);
  } catch (e) {
    if (STRICT) throw e;
    pk = at.src ? at : null;
    LE = 0;
  }
  cap.lts.add(lt);
  if (cap.lean) {
    cap.lean.at = no;
    if (cap.lean.raw && !(pk && pk.src && (pk.proto === 'TCP' || pk.proto === 'UDP'))) {
      cap.lean.raw(pk || at, u8, o, o + cl);
    }
    if (
      pk &&
      pk.src &&
      LE &&
      (pk.proto === 'TCP' || pk.proto === 'UDP') &&
      (!cap.only || cap.only.has(pk.src + ':' + pk.sp + '>' + pk.dst + ':' + pk.dp))
    ) {
      try {
        if (pk.proto === 'TCP') stream(cap, pk, u8, LD, LE);
        else if (!cap.lean.udp(pk, u8, LD, LE) && BOSS) quic(cap, pk, u8, LD, LE);
      } catch (e) {
        if (STRICT) throw e;
      }
    }
    return no < (cap.until || Infinity);
  } // only the files are wanted: nothing of the packets is kept
  if (!pk || !pk.src) {
    cap.skip++;
    return true;
  }
  if (cl < ol && (pk.proto === 'TCP' || pk.dp === 53 || pk.sp === 53)) {
    const k = PORTS[pk.dp] ? pk.dp : PORTS[pk.sp] ? pk.sp : Math.min(pk.sp, pk.dp);
    const m = cap.snaps || (cap.snaps = {});
    m[k] = (m[k] || 0) + 1;
  } // where the packets saved in part are
  pk = cap.pkts.push(pk);
  if (pk.proto === 'TCP' && LE) {
    try {
      stream(cap, pk, u8, LD, LE);
    } catch (e) {
      if (STRICT) throw e;
    }
  }
  if (BOSS && pk.proto === 'UDP' && LE) {
    try {
      quic(cap, pk, u8, LD, LE);
    } catch (e) {
      if (STRICT) throw e;
    }
  }
  weigh(cap, pk);
  {
    const f = cap.files[cap.files.length - 1];
    if (!f.n) f.i0 = no;
    const k = no - f.i0;
    f.n = k + 1;
    cap.ifu.add(ifx);
    f.at = grow(f.at, k);
    f.ifp = grow(f.ifp, k);
    f.at[k] = pos;
    f.ifp[k] = ifx;
  }
  if (cap.more) slot(cap.more, ts, ol, 0);
  return true;
}

/* ---------- beyond the packets kept in detail ----------
     A light count per conversation and per slice of time, so that nothing in the file goes unmentioned. */
const BINS = 240;
const MCONV = 200000;
function slot(m, ts, len, bad) {
  let k = Math.max(0, Math.floor((ts - m.t0) / m.step));
  while (k >= BINS) {
    for (const f of ['bn', 'bb', 'bf']) {
      for (let i = 0; i < BINS; i++) m[f][i] = i * 2 < BINS ? m[f][i * 2] + m[f][i * 2 + 1] : 0;
    }
    m.step *= 2;
    k = Math.floor((ts - m.t0) / m.step);
  }
  m.bn[k]++;
  m.bb[k] += len;
  m.bf[k] += bad;
  if (ts > m.t1) m.t1 = ts;
}
function rest(cap, no, u8, o, cl, ol, ts, lt) {
  let m = cap.more;
  const Z = () => new Array(BINS).fill(0);
  if (!m) {
    cap.cut = true;
    const z = cap.z0 ?? cap.t0;
    m = cap.more = {
      n: 0,
      bytes: 0,
      t0: z,
      t1: z,
      step: 0.01,
      bn: Z(),
      bb: Z(),
      bf: Z(),
      conv: new Map(),
      over: 0,
      dns: 0,
    };
    for (const p of cap.pkts) slot(m, cap.t0 + p.t, p.len, 0);
  }
  const pk = { i: no, t: 0, len: ol };
  let p = null;
  try {
    p = frame(pk, u8, o, o + cl, lt);
  } catch (e) {
    if (STRICT) throw e;
  }
  m.n++;
  m.bytes += ol;
  let bad = 0;
  if (p && p.src) {
    const tcp = p.proto === 'TCP';
    const x = p.src + ':' + (p.sp || 0);
    const y = p.dst + ':' + (p.dp || 0);
    const k = (x < y ? x + '>' + y : y + '>' + x) + p.proto;
    let c = m.conv.get(k);
    if (!c) {
      if (m.conv.size >= MCONV) m.over++;
      else {
        const back = tcp ? (p.fl & 18) === 18 || (!(p.fl & 2) && p.sp < p.dp) : p.sp && p.sp < p.dp;
        c = {
          a: back ? p.dst : p.src,
          b: back ? p.src : p.dst,
          port: (back ? p.sp : p.dp) || 0,
          proto: p.proto,
          n: 0,
          bytes: 0,
          t0: ts,
          t1: ts,
          syn: 0,
          sa: 0,
          rst: 0,
        };
        m.conv.set(k, c);
      }
    }
    if ((tcp && p.fl & 4) || (p.app && p.app.k === 'icmp' && p.app.txt)) bad = 1;
    if (p.app && p.app.k === 'dns' && p.app.qr && p.app.rc && p.app.rc !== 3) {
      m.dns++;
      bad = 1;
    }
    if (c) {
      c.n++;
      c.bytes += ol;
      if (ts > c.t1) c.t1 = ts;
      if (tcp) {
        if ((p.fl & 18) === 2) c.syn++;
        else if ((p.fl & 18) === 18) c.sa++;
        if (p.fl & 4) c.rst++;
      }
    }
  }
  slot(m, ts, ol, bad);
  return true;
}
function total(cap) {
  const m = cap.more;
  if (!m) return;
  const C = [...m.conv.values()];
  const S = new Map();
  m.convs = C.length;
  delete m.conv;
  for (const c of C) {
    if (c.proto !== 'TCP') continue;
    const no = c.syn && !c.sa;
    const r = (c.rst && c.sa && c.n < 12) || (c.rst && !c.sa);
    if (!no && !c.rst) continue;
    const k = c.b + ':' + c.port;
    const s = S.get(k) || { b: c.b, port: c.port, noans: 0, rst: 0, n: 0, cl: new Set(), t: c.t0 };
    s.n++;
    if (no && !c.rst) s.noans++;
    else if (r) s.rst++;
    if (s.cl.size < 1000) s.cl.add(c.a);
    if (c.t0 < s.t) s.t = c.t0;
    S.set(k, s);
  }
  const rel = (t) => t - m.t0;
  m.top = C.sort((a, b) => b.bytes - a.bytes)
    .slice(0, 50)
    .map((c) => ({ ...c, t0: rel(c.t0), t1: rel(c.t1) }));
  m.bad = [...S.values()]
    .filter((s) => s.noans + s.rst)
    .sort((a, b) => b.noans + b.rst - a.noans - a.rst)
    .slice(0, 50)
    .map((s) => ({ ...s, cl: s.cl.size, t: rel(s.t) }));
  m.kept = [cap.t0 - m.t0, cap.t1 - m.t0];
  m.dur = m.t1 - m.t0;
}

// The same packet seen by two of the files that were joined is kept once
function same(cap) {
  const F = cap.files;
  const of = (p) => {
    let k = F.length - 1;
    while (k && p.i <= F[k].base) k--;
    return k;
  };
  const P = cap.pkts;
  const L = [];
  let seen = new Map();
  let old = new Map();
  let from = -Infinity;
  P.order();
  cap.same = 0;
  for (let n = 0; n < P.length; n++) {
    const p = P.at(n);
    const a = p.app;
    const k = [
      p.src,
      p.dst,
      p.proto,
      p.sp,
      p.dp,
      p.id,
      p.seq,
      p.ack,
      p.fl,
      p.pl,
      p.len,
      a && a.k === 'icmp' ? a.id + '/' + a.sq : a && a.k === 'arp' ? a.op + a.mac : a && a.k === 'dns' ? a.id : '',
    ].join('|');
    const f = of(p);
    if (p.t - from > 1) {
      old = seen;
      seen = new Map();
      from = p.t;
    } // a copy comes within one second: nothing older has to be remembered
    const o = seen.get(k) || old.get(k);
    if (o && o[0] !== f && p.t - o[1] < 1) {
      cap.same++;
      seen.delete(k);
      old.delete(k);
    } else {
      seen.set(k, [f, p.t]);
      L.push(n);
    }
  }
  if (cap.same) P.pick(L);
}
const CLMAX = 0x100000;
const SCAN = 4 << 20; // largest packet accepted, and how far to look for the next good one after damage
// A size that makes no sense means damaged bytes: look ahead for the next record that is followed by another one.
// ok(o): size of a believable record at o, 0 when it is not one, -1 when the bytes at hand end before that is known.
async function resync(r, o, step, ok) {
  await r.fill(o, SCAN);
  const u = r.u8;
  let q = step;
  for (; q + 16 <= u.length; q += step) {
    const a = ok(q);
    if (a <= 0) continue;
    const z = q + a;
    if (z === u.length || ok(z) > 0) return q;
  }
  return -1;
}
async function pcap(cap, r, [le, div], prog) {
  let { u8, dv } = r;
  const more = async (o, n) => {
    const ok = await r.fill(o, n);
    u8 = r.u8;
    dv = r.dv;
    return ok;
  };
  const lt = dv.getUint32(20, le) & 0xffff;
  const ix = cap.ifs.push('') - 1;
  const n0 = cap.no;
  let o = 24;
  let sec0 = 0;
  Object.assign(cap.files[cap.files.length - 1], { le, div, lt });
  const good = (q) => {
    if (q + 16 > r.dv.byteLength) return -1;
    const s = r.dv.getUint32(q, le);
    const f = r.dv.getUint32(q + 4, le);
    const c = r.dv.getUint32(q + 8, le);
    const l = r.dv.getUint32(q + 12, le);
    return c > 0 && c <= CLMAX && l >= c && l <= CLMAX && f < div && Math.abs(s - sec0) < 864000 ? 16 + c : 0;
  };
  for (;;) {
    if (o + 16 > u8.length) {
      const ok = await more(o, 16);
      o = 0;
      if (!ok) {
        if (u8.length) cap.trunc = true;
        break;
      }
    }
    const cl = dv.getUint32(o + 8, le);
    const ol = dv.getUint32(o + 12, le);
    if (cl > CLMAX) {
      if (cap.no === n0) {
        cap.trunc = true;
        break;
      }
      const q = await resync(r, o, 1, good);
      u8 = r.u8;
      dv = r.dv;
      o = 0;
      if (q < 0) {
        cap.trunc = true;
        break;
      }
      cap.dmg++;
      o = q;
      continue;
    }
    if (o + 16 + cl > u8.length) {
      const ok = await more(o, 16 + cl);
      o = 0;
      if (!ok) {
        cap.trunc = true;
        break;
      }
    }
    sec0 = dv.getUint32(o, le);
    if (!add(cap, u8, o + 16, cl, Math.max(ol, cl), sec0 + dv.getUint32(o + 4, le) / div, lt, r.base + o, ix)) break;
    clock(cap, ix, sec0 + dv.getUint32(o + 4, le) / div, 1 / div);
    o += 16 + cl;
    if (prog && cap.no % 20000 === 0) {
      prog(r.part());
      await (cap.lean ? cap.lean.flush() : tick());
    }
  }
  if (r.cut) cap.trunc = true;
  if (r.stop) r.stop();
  return cap;
}
async function pcapng(cap, r, prog) {
  let { u8, dv } = r;
  const more = async (o, n) => {
    const ok = await r.fill(o, n);
    u8 = r.u8;
    dv = r.dv;
    return ok;
  };
  const F = cap.files[cap.files.length - 1];
  let o = 0;
  let le = true;
  let ifs = [];
  let n = 0;
  let ib = cap.ifs.length;
  if (!cap.ng) {
    cap.ng = { n: 0, k: {}, at: [] };
  }
  const KNOWN = new Set([1, 2, 3, 4, 5, 6, 10, 0x0a0d0d0a]);
  const good = (q) => {
    const d = r.dv;
    if (q + 12 > d.byteLength) return -1;
    const l = d.getUint32(q + 4, le);
    if (!KNOWN.has(d.getUint32(q, le)) || l < 12 || l % 4 || l > 0x4000000) return 0;
    return q + l > d.byteLength ? 0 : d.getUint32(q + l - 4, le) === l ? l : 0;
  };
  const record = (f, cl, ol, e, o) => {
    if (!f) rule(cap, 'ref', r.base + o);
    else if (o + 28 + cl > e) rule(cap, 'len', r.base + o);
    else if (cl > ol) rule(cap, 'orig', r.base + o);
  };
  for (;;) {
    if (o + 12 > u8.length) {
      const ok = await more(o, 12);
      o = 0;
      if (!ok) {
        if (u8.length) cap.trunc = true;
        break;
      }
    }
    const isS = dv.getUint32(o, false) === 0x0a0d0d0a;
    if (isS) {
      le = dv.getUint32(o + 8, true) === 0x1a2b3c4d;
      ifs = [];
      ib = cap.ifs.length;
    }
    const ty = dv.getUint32(o, le);
    const bl = dv.getUint32(o + 4, le);
    let bad = bl < 12 || bl % 4 || bl > 0x4000000;
    if (!bad && o + bl > u8.length) {
      const ok = await more(o, bl);
      o = 0;
      if (!ok) {
        if (good(0) === 0 && !KNOWN.has(ty)) bad = true;
        else {
          cap.trunc = true;
          break;
        }
      }
    }
    if (bad) {
      const q = await resync(r, o, 4, good);
      u8 = r.u8;
      dv = r.dv;
      o = 0;
      if (q < 0) {
        cap.trunc = true;
        break;
      }
      cap.dmg++;
      rule(cap, 'size', r.base);
      o = q;
      continue;
    }
    const e = o + bl - 4; // the block ends here, before its size is repeated
    if (isS) F.heads.push({ k: 0, o: r.base + o, l: bl, le });
    if (isS && !le && dv.getUint32(o + 8, false) !== 0x1a2b3c4d) rule(cap, 'magic', r.base + o);
    else if (dv.getUint32(e, le) !== bl) rule(cap, 'tail', r.base + o);
    else if ((ty === 1 && bl < 20) || ((ty === 6 || ty === 2) && bl < 32) || (ty === 3 && bl < 16)) {
      rule(cap, 'short', r.base + o);
    }
    if (ty === 1 && bl >= 20) {
      const f = { lt: dv.getUint16(o + 8, le), snap: dv.getUint32(o + 12, le), res: 1e6, off: 0, name: '' };
      let p = o + 16;
      while (p + 4 <= e) {
        const c = dv.getUint16(p, le);
        const l = dv.getUint16(p + 2, le);
        if (c === 0) break;
        if (p + 4 + l > e) {
          rule(cap, 'opt', r.base + o);
          break;
        }
        if (c === 9 && l >= 1) {
          const x = u8[p + 4];
          f.res = x & 128 ? 2 ** (x & 127) : 10 ** x;
        }
        if (c === 2) f.name = new TextDecoder().decode(u8.subarray(p + 4, p + 4 + Math.min(l, 200)));
        if (c === 14 && l >= 8) f.off = Number(dv.getBigInt64(p + 4, le));
        p += 4 + ((l + 3) & ~3);
      }
      F.heads.push({ k: 1, o: r.base + o, l: bl, le, ...f });
      ifs.push(f);
      cap.ifs.push(f.name);
    } else if (ty === 6 && bl >= 32) {
      const fi = dv.getUint32(o + 8, le);
      const f = ifs[fi];
      const cl = dv.getUint32(o + 20, le);
      record(f, cl, dv.getUint32(o + 24, le), e, o);
      if (f && o + 28 + cl <= e) {
        const ts = (dv.getUint32(o + 12, le) * 4294967296 + dv.getUint32(o + 16, le)) / f.res + f.off;
        if (!add(cap, u8, o + 28, cl, Math.max(cl, dv.getUint32(o + 24, le)), ts, f.lt, r.base + o, ib + fi)) break;
        clock(cap, ib + fi, ts, 1 / f.res);
      } else cap.dmg++;
    } else if (ty === 2 && bl >= 32) {
      // the old Packet Block
      const fi = dv.getUint16(o + 8, le);
      const f = ifs[fi];
      const cl = dv.getUint32(o + 20, le);
      record(f, cl, dv.getUint32(o + 24, le), e, o);
      if (f && o + 28 + cl <= e) {
        const ts = (dv.getUint32(o + 12, le) * 4294967296 + dv.getUint32(o + 16, le)) / f.res + f.off;
        if (!add(cap, u8, o + 28, cl, Math.max(cl, dv.getUint32(o + 24, le)), ts, f.lt, r.base + o, ib + fi)) break;
        clock(cap, ib + fi, ts, 1 / f.res);
      } else cap.dmg++;
    } else if (ty === 5 && bl >= 24 && !cap.lean && !cap.peek) {
      // what the device that captured counted: packets dropped by the interface and by the system. The last block of an interface is the total
      const fi = ib + dv.getUint32(o + 8, le);
      let p = o + 20;
      let n = 0;
      while (p + 4 <= e) {
        const c = dv.getUint16(p, le);
        const l = dv.getUint16(p + 2, le);
        if (c === 0 || p + 4 + l > e) break;
        if ((c === 5 || c === 7) && l === 8) {
          const v = Number(dv.getBigUint64(p + 4, le));
          if (v < 1e15) n += v;
        }
        p += 4 + ((l + 3) & ~3);
      }
      (cap.drops || (cap.drops = {}))[fi] = n;
    } else if (ty === 3 && bl >= 16 && ifs[0]) {
      const ol = dv.getUint32(o + 8, le);
      const cl = Math.min(ol, bl - 16, ifs[0].snap || 1e9);
      cap.nots = true;
      if (!add(cap, u8, o + 12, cl, ol, cap.no * 1e-3, ifs[0].lt, r.base + o, ib)) break;
    } else if (ty === 10 && bl >= 20 && dv.getUint32(o + 8, le) === 0x544c534b && !cap.peek) {
      const s = new TextDecoder().decode(u8.subarray(o + 16, Math.min(e, o + 16 + dv.getUint32(o + 12, le))));
      cap.dsb = (cap.dsb || '') + s + '\n';
      if (BOSS && BOSS.own) readKeys(s, BOSS);
    } // the keys of TLS, kept inside the file (Decryption Secrets Block)
    o += bl;
    if (prog && ++n % 20000 === 0) {
      prog(r.part());
      await (cap.lean ? cap.lean.flush() : tick());
    }
  }
  if (r.cut) cap.trunc = true;
  if (r.stop) r.stop();
  return cap;
}
// Text output: tcpdump -n [-tttt] [-e not supported]
function text(s) {
  const cap = newCap('text');
  cap.text = true;
  let day = 0;
  let last = -1;
  const isn = {};
  const split = (x) => {
    x = x.replace(/:$/, '');
    const p = x.split('.');
    if (p.length === 5) return [p.slice(0, 4).join('.'), +p[4] || portOf(p[4])];
    if (x.includes(':') && p.length === 2) return [p[0], +p[1] || portOf(p[1])];
    if (p.length === 4 && /^[\d.]+$/.test(x)) return [x, 0];
    if (x.includes(':')) return [x, 0];
    const k = p.pop();
    return [p.join('.') || k, p.length ? +k || portOf(k) : 0];
  };
  const portOf = (n) => {
    n = n === 'domain' ? 'dns' : n === 'bootps' || n === 'bootpc' ? 'dhcp' : n;
    for (const p in PORTS) if (PORTS[p] === n) return +p;
    return 0;
  };
  for (const ln of s.split(/\r?\n/)) {
    let m = /^(?:(\d{4})-(\d\d)-(\d\d) )?(\d\d):(\d\d):(\d\d(?:\.\d+)?) (.*)$/.exec(ln);
    let ts;
    let rest;
    if (m) {
      ts = (m[1] ? Date.UTC(+m[1], m[2] - 1, +m[3]) / 1000 : 0) + m[4] * 3600 + m[5] * 60 + +m[6];
      if (!m[1]) {
        if (last > ts + 43200) day += 86400;
        last = ts;
        ts += day;
      }
      rest = m[7];
    } else if ((m = /^(\d{9,}\.\d+) (.*)$/.exec(ln))) {
      ts = +m[1];
      rest = m[2];
    } else continue;
    if (cap.t0 === null) cap.t0 = ts;
    const pk = { i: (cap.no = (cap.no || 0) + 1), t: ts - cap.t0, len: 0 };
    if ((m = /ARP, Request who-has (\S+)(?: \([^)]*\))? tell ([^\s,]+)/.exec(rest))) {
      Object.assign(pk, { proto: 'ARP', src: m[2], dst: m[1], len: 42, app: { k: 'arp', op: 1, mac: '' } });
    } else if ((m = /ARP, Reply (\S+) is-at ([0-9a-f:]+)/i.exec(rest))) {
      Object.assign(pk, { proto: 'ARP', src: m[1], dst: '?', len: 42, app: { k: 'arp', op: 2, mac: m[2] } });
    } else if ((m = /\bIP6? (?:\([^)]*\) )?(\S+) > (\S+): (.*)$/.exec(rest))) {
      const a = split(m[1]);
      const b = split(m[2]);
      const r = m[3];
      const L = /length (\d+)/.exec(r);
      Object.assign(pk, { src: a[0], dst: b[0], sp: a[1], dp: b[1], pl: L ? +L[1] : 0 });
      pk.len = pk.pl + 54;
      let f = /Flags \[([^\]]*)\]/.exec(r);
      if (f) {
        pk.proto = 'TCP';
        pk.pn = 6;
        f = f[1];
        pk.fl =
          (f.includes('S') ? 2 : 0) |
          (f.includes('F') ? 1 : 0) |
          (f.includes('R') ? 4 : 0) |
          (f.includes('P') ? 8 : 0) |
          (f.includes('.') ? 16 : 0);
        const q = /seq (\d+)/.exec(r);
        const k = /ack (\d+)/.exec(r);
        const w = /win (\d+)/.exec(r);
        pk.noseq = !q;
        pk.seq = q ? +q[1] : 0;
        pk.ack = k ? +k[1] : 0;
        pk.win = w ? +w[1] : -1;
        if (pk.fl & 2) isn[m[1] + '>' + m[2].replace(/:$/, '')] = pk;
        else if (q) {
          const y = isn[m[1] + '>' + m[2].replace(/:$/, '')];
          if (y && !y.rel && (pk.seq - y.seq) >>> 0 > 2 ** 30 && pk.seq < 2 ** 30) {
            y.seq = y.at.seq = 0;
            y.rel = 1;
          }
        }
      } else if (/ICMP6?/.test(r)) {
        pk.proto = 'ICMP';
        pk.pn = 1;
        const ic = { k: 'icmp', m: 'other' };
        let e;
        if ((e = /echo (request|reply), id (\d+), seq (\d+)/.exec(r))) {
          Object.assign(ic, { m: 'echo', rep: e[1] === 'reply', id: +e[2], sq: +e[3] });
        } else if ((e = /ICMP (\S+) (tcp|udp) port (\S+) unreachable/.exec(r))) {
          Object.assign(ic, {
            m: 'unreach',
            txt: 'i.port',
            or: {
              src: b[0],
              dst: e[1],
              pn: e[2] === 'tcp' ? 6 : 17,
              sp: 0,
              dp: +e[3].replace(',', '') || portOf(e[3].replace(',', '')),
            },
          });
        } else if (/unreachable - need to frag/.test(r)) {
          Object.assign(ic, { m: 'big', txt: 'i.frag', mtu: +(/mtu (\d+)/.exec(r) || [])[1] || 0 });
        } else if (/unreachable/.test(r)) {
          Object.assign(ic, {
            m: 'unreach',
            txt: /prohibited/.test(r) ? 'i.filter' : /host/.test(r) ? 'i.host' : 'i.other',
            adm: /prohibited/.test(r),
          });
        } else if (/time exceeded/.test(r)) Object.assign(ic, { m: 'ttl', txt: 'i.ttl' });
        pk.app = ic;
      } else {
        pk.proto = 'UDP';
        pk.pn = 17;
        if (a[1] === 53 || b[1] === 53) {
          const d = /^(\d+)[*+$|%-]*\s*(?:\[[^\]]*\]\s*)?(.*)$/.exec(r);
          if (d) {
            const qy = /([A-Z]+)\? (\S+?)\.? /.exec(d[2] + ' ');
            const rc = /(NXDomain|ServFail|Refused)/i.exec(d[2]);
            pk.app = {
              k: 'dns',
              id: +d[1],
              qr: a[1] === 53 ? 1 : 0,
              rc: rc ? { nxdomain: 3, servfail: 2, refused: 5 }[rc[1].toLowerCase()] : 0,
              q: qy ? qy[2] : '',
              ty: qy ? qy[1] : '',
              ans: (d[2].match(/\bA (\d+\.\d+\.\d+\.\d+)/g) || []).map((x) => x.slice(2)),
            };
            const l2 = /\((\d+)\)\s*$/.exec(r);
            if (l2) {
              pk.pl = +l2[1];
              pk.len = pk.pl + 42;
            }
          }
        }
      }
    } else {
      cap.skip++;
      continue;
    }
    pk.at = cap.pkts.push(pk);
  }
  if (!cap.pkts.length) throw new Error('err.text');
  return cap;
}
function finish(cap) {
  if (cap.lean) {
    drain(cap);
    cap.fl = null;
    bossEnd(cap);
    return cap;
  }
  delete cap.tick;
  delete cap.ring;
  cap.flows = flowsOf();
  delete cap.seen;
  delete cap.heap;
  delete cap.mem;
  drain(cap);
  cap.fl = null;
  bossEnd(cap);
  for (const f of cap.files) {
    f.at = f.at.slice(0, f.n);
    f.ifp = cap.ifu.size > 1 ? f.ifp.slice(0, f.n) : null;
  }
  total(cap);
  if (!cap.pkts.length) {
    if (cap.more) throw new Error('err.window');
    const l = [...cap.lts];
    throw Object.assign(new Error(l.length ? 'err.link' : 'err.none'), { p: { l: l.join(', ') } });
  }
  const P = cap.pkts;
  P.order();
  const z = P.t[0];
  if (z < 0) {
    cap.t0 += z;
    P.shift(z);
  } // the first record can be the one with the wrong time
  cap.dur = P.t[P.length - 1];
  return cap;
}
