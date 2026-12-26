/* ---------- a copy of the capture without the real addresses, names and contents ----------
     The copy starts blank. Only what is known to be safe is written on it, and everything else stays as zeros, so a
     protocol this code does not understand cannot leak. Sizes, times, ports, flags and error codes are kept, because
     they are what a diagnosis needs. The replacements are random, made on this machine, and the same original always
     gets the same replacement while the page is open, so two files of the same case still match. */
function Mask() {
  const rnd = (() => {
    let p = 65536;
    const b = new Uint8Array(65536);
    return (n) => {
      if (p + 4 > b.length) {
        crypto.getRandomValues(b);
        p = 0;
      }
      const x = u32(b, p);
      p += 4;
      return x % n;
    };
  })();
  const bits = new Map();
  const nets = new Map();
  const low = new Map();
  const v4 = new Map();
  const v6 = new Map();
  const macs = new Map();
  const labels = new Map();
  const used = new Set();
  const names = new Map();
  const bit = (k) => {
    let x = bits.get(k);
    if (x === undefined) bits.set(k, (x = rnd(2)));
    return x;
  };
  // the class of an IPv4 network: a private address stays private, and a public one stays public
  const kind = (n) => {
    const a = n >>> 16;
    const b = (n >>> 8) & 255;
    return a === 10
      ? 1
      : a === 172 && b > 15 && b < 32
        ? 2
        : a === 192 && b === 168
          ? 3
          : a === 169 && b === 254
            ? 4
            : a === 100 && b > 63 && b < 128
              ? 5
              : a === 0 || a === 127 || a >= 224
                ? 9
                : 0;
  };
  const flip = (n) => {
    let o = 0;
    for (let i = 23; i >= 0; i--) o = o * 2 + (((n >>> i) & 1) ^ bit(23 - i + ':' + (n >>> (i + 1))));
    return o >>> 0;
  }; // networks that were close stay close
  function net4(n) {
    let x = nets.get(n);
    if (x !== undefined) return x;
    const c = kind(n);
    x = n;
    do x = flip(x);
    while (kind(x) !== c);
    nets.set(n, x);
    return x;
  }
  function ip4m(b, o) {
    const a = u32(b, o);
    const n = a >>> 8;
    const h = a & 255;
    if (kind(n) === 9 || a === 0xffffffff) return a;
    let x = v4.get(a);
    if (x !== undefined) return x;
    let t = low.get(n);
    if (!t) {
      t = Uint8Array.from({ length: 254 }, (_, i) => i + 1);
      for (let i = 253; i > 0; i--) {
        const j = rnd(i + 1);
        const y = t[i];
        t[i] = t[j];
        t[j] = y;
      }
      low.set(n, t);
    }
    x = (net4(n) * 256 + (h === 0 || h === 255 ? h : t[h - 1])) >>> 0;
    v4.set(a, x);
    names.set(
      b[o] + '.' + b[o + 1] + '.' + b[o + 2] + '.' + b[o + 3],
      [x >>> 24, (x >>> 16) & 255, (x >>> 8) & 255, x & 255].join('.'),
    );
    return x;
  }
  const part = (m, k, n) => {
    let x = m.get(k);
    if (!x) {
      x = new Uint8Array(n);
      crypto.getRandomValues(x);
      m.set(k, x);
    }
    return x;
  };
  const P64 = new Map();
  const I64 = new Map();
  function ip6m(b, o, out, q) {
    // writes 16 bytes
    const a = b[o];
    const c = b[o + 1];
    const hi = latin(b, o, o + 8);
    const k = latin(b, o, o + 16);
    out.set(b.subarray(o, o + 16), q);
    if (k === '\0'.repeat(16) || k === '\0'.repeat(15) + '\x01') return;
    if (a === 255) {
      if (b[o + 11] === 1 && b[o + 12] === 255) out.set(part(I64, 's' + latin(b, o + 13, o + 16), 3), q + 13);
      else if (b[o + 15] > 0 && b[o + 11] === 0 && b[o + 12] === 0) return;
      else if (!(b[o + 13] === 0 && b[o + 12] === 0)) out.fill(0, q + 2, q + 15);
      return;
    } // multicast: the group stays, the address inside it does not
    if (hi === '\0'.repeat(8) && b[o + 10] === 255 && b[o + 11] === 255) {
      const x = ip4m(b, o + 12);
      for (let i = 0; i < 4; i++) out[q + 12 + i] = (x >>> (24 - i * 8)) & 255;
      return;
    }
    let r = v6.get(k);
    if (!r) {
      r = new Uint8Array(16);
      const g = part(P64, hi, 8);
      const i = part(I64, latin(b, o + 8, o + 16), 8);
      if (a === 254 && (c & 0xc0) === 0x80) {
        r[0] = 254;
        r[1] = 128;
      } else {
        r.set(g);
        r[0] =
          (a & 0xfe) === 0xfc
            ? 0xfd
            : a === 0x20 && c === 1 && b[o + 2] === 0xd && b[o + 3] === 0xb8
              ? 0x20
              : 0x20 | (r[0] & 15);
        if (r[0] === 0x20 && r[1] === 2) r[1] = 3;
      }
      const small = !b.subarray(o + 8, o + 14).some((x) => x);
      if (small) {
        r[14] = i[6];
        r[15] = i[7] || 1;
      } else {
        r.set(i, 8);
        if (r[8] && r[11] === 255) r[11] = 1;
      }
      v6.set(k, r);
      names.set(ip6(b, o), ip6(r, 0));
    }
    out.set(r, q);
  }
  function macm(b, o, out, q) {
    const k = latin(b, o, o + 6);
    if (b[o] & 1 || k === '\0'.repeat(6) || k.startsWith('\0\0\x5e\0') || k.startsWith('\0\0\x0c\x07\xac')) {
      if (b[o] === 0x33 && b[o + 1] === 0x33 && b[o + 2] === 255) {
        out.set([0x33, 0x33, 255], q);
        out.set(part(I64, 's' + latin(b, o + 3, o + 6), 3), q + 3);
      } else out.set(b.subarray(o, o + 6), q);
      return;
    }
    let r = macs.get(k);
    if (!r) {
      r = new Uint8Array(6);
      crypto.getRandomValues(r);
      r[0] = 2;
      r[1] = 0;
      macs.set(k, r);
      names.set(mac(b, o), mac(r, 0));
    }
    out.set(r, q);
  }
  // labels of a name: same size, so every place in the packet stays valid
  const TOP = new Set(
    'com net org edu gov mil int br us uk de fr es pt io co info biz local lan home corp internal intranet arpa test example invalid localhost'.split(
      ' ',
    ),
  ); // kept only at the end of the name
  const KEEP = new Set(
    'in-addr ip6 arpa wpad isatap www _tcp _udp _ldap _kerberos _kpasswd _gc _sip _sips _msdcs _sites dc gc domains default-first-site-name _http _https _ipp _printer _smb _device-info _services _dns-sd _googlecast _airplay _raop _spotify-connect _companion-link _workstation'.split(
      ' ',
    ),
  );
  const VOW = 'aeiou';
  const CON = 'bcdfglmnprstv';
  function label(s, odd, last) {
    const l = s.toLowerCase();
    if (KEEP.has(l) || (last && TOP.has(l)) || !l) return s;
    let x = labels.get(l);
    if (x === undefined) {
      for (let t = 0; t < 60; t++) {
        x = '';
        let v = rnd(2);
        if (/^[0-9]+$/.test(l)) for (let i = 0; i < l.length; i++) x += i ? rnd(10) : 1 + rnd(9);
        else if (/^xn--/.test(l)) {
          x = 'xn--';
          for (let i = 4; i < l.length; i++) x += CON[rnd(13)];
        } else {
          for (let i = 0; i < l.length; i++) {
            x += odd ? (CON + VOW + '0123456789')[rnd(28)] : v ? VOW[rnd(5)] : CON[rnd(13)];
            v = !v;
          }
        }
        if (!used.has(x) && !KEEP.has(x) && x !== l) break;
      }
      used.add(x);
      labels.set(l, x);
      names.set(l, x);
    }
    return x;
  }
  const strange = (l) =>
    (l.length >= 12 && /[0-9]/.test(l) && /[a-z]/i.test(l)) || (l.length >= 10 && !/[aeiouy]{1}/i.test(l.slice(0, 6))); // a name that looks random keeps looking random
  const word = (s) =>
    /^\d+(\.\d+){3}$/.test(s)
      ? s.replace(/\d/g, '1')
      : s
          .split('.')
          .map((x, i, a) => label(x, strange(x), i > 0 && i === a.length - 1))
          .join('.');
  // the value of Host: a name, an address in brackets and a port keep their shape, and anything else is replaced from end to end
  const host = (s) => {
    const m = /^(?:(\[)([^\]]*)(\])|([^:]*))(:\d{1,5})?$/.exec(s);
    return !m ? word(s) : (m[1] ? '[' + m[2].replace(/[^:.]/g, '1') + ']' : word(m[4])) + (m[5] || '');
  };
  return { ip4m, ip6m, macm, label, strange, word, host, rnd, names };
}
const put = (o, q, s) => {
  for (let i = 0; i < s.length; i++) o[q + i] = s.charCodeAt(i);
};
const w16 = (o, q, v) => {
  o[q] = (v >> 8) & 255;
  o[q + 1] = v & 255;
};
const w32 = (o, q, v) => {
  o[q] = v >>> 24;
  o[q + 1] = (v >>> 16) & 255;
  o[q + 2] = (v >>> 8) & 255;
  o[q + 3] = v & 255;
};
// HTTP: what is kept is listed word by word, so a header, a type or a token of a company never passes for a known one
const set = (t) => new Set(t.trim().split(/\s+/));
const HOLDS = set(
  'content-length content-type connection transfer-encoding upgrade content-encoding accept-encoding keep-alive cache-control',
);
const NUMS = set('content-length keep-alive cache-control');
const HEADS =
  set(`host user-agent accept accept-charset accept-encoding accept-language accept-ranges server date location content-disposition content-encoding content-language content-length content-location content-md5 content-range content-security-policy content-type connection
    transfer-encoding upgrade upgrade-insecure-requests cookie set-cookie authorization www-authenticate proxy-authenticate proxy-authorization referer origin cache-control etag last-modified vary keep-alive retry-after if-match if-none-match if-modified-since if-unmodified-since if-range range x-forwarded-for`);
const WORDS =
  set(`* close keep-alive upgrade te trailers chunked gzip x-gzip deflate compress br zstd identity websocket h2c tls http http2-settings timeout max q charset utf-8 utf8 iso-8859-1 iso-8859-15 windows-1252 us-ascii boundary
    no-cache no-store no-transform only-if-cached must-revalidate proxy-revalidate must-understand private public immutable max-age s-maxage min-fresh max-stale stale-while-revalidate stale-if-error
    text image audio video font application multipart message plain html css csv xml calendar markdown javascript x-javascript ecmascript json x-ndjson ld+json problem+json manifest+json event-stream soap+xml xhtml+xml rss+xml atom+xml x-www-form-urlencoded form-data mixed alternative related byteranges
    png jpeg jpg gif webp svg+xml x-icon vnd.microsoft.icon avif bmp tiff mp4 mpeg ogg webm aac wav mp2t vnd.apple.mpegurl woff woff2 ttf otf sfnt wasm grpc grpc+proto grpc-web dns-message pdf zip x-zip-compressed x-tar x-7z-compressed x-rar-compressed vnd.rar octet-stream x-binary
    x-msdownload x-msdos-program x-dosexec x-executable x-msi x-ms-installer x-sh x-bat x-powershell hta java-archive x-java-archive x-shockwave-flash vnd.android.package-archive vnd.ms-cab-compressed msword vnd.ms-excel vnd.ms-powerpoint vnd.openxmlformats-officedocument.wordprocessingml.document vnd.openxmlformats-officedocument.spreadsheetml.sheet vnd.openxmlformats-officedocument.presentationml.presentation
    ocsp-request ocsp-response pkix-cert pkix-crl pkcs7-mime x-x509-ca-cert timestamp-query timestamp-reply`);
const ALPN = set(
  'h2 h2c h3 h3-29 http/0.9 http/1.0 http/1.1 spdy/1 spdy/2 spdy/3 spdy/3.1 acme-tls/1 dot doq imap pop3 smtp ftp managesieve xmpp-client xmpp-server stun.turn stun.nat-discovery mqtt webrtc c-webrtc coap irc nntp ntske/1 postgresql smb sunrpc sip/2',
);
const REASON =
  /^(OK|Created|Accepted|No Content|Partial Content|Moved Permanently|Found|Moved Temporarily|See Other|Not Modified|Temporary Redirect|Permanent Redirect|Bad Request|Unauthorized|Forbidden|Not Found|Method Not Allowed|Request Time-?out|Conflict|Gone|Too Many Requests|Internal Server Error|Not Implemented|Bad Gateway|Service (Temporarily )?Unavailable|Gateway Time-?out|Continue|Switching Protocols)$/i;
// b: original bytes; returns the clean copy, with the same size. st: what is left of the TLS records of each direction
function blank(b, lt, M, st) {
  const end = b.length;
  const z = new Uint8Array(end);
  const cp = (o, n) => {
    z.set(b.subarray(o, Math.min(end, o + n)), o);
  };
  const m4 = (o) => {
    if (o + 4 <= end) w32(z, o, M.ip4m(b, o));
  };
  const m6 = (o) => {
    if (o + 16 <= end) M.ip6m(b, o, z, o);
  };
  const mm = (o) => {
    if (o + 6 <= end) M.macm(b, o, z, o);
  };
  function ether(o) {
    if (o + 14 > end) return;
    mm(o);
    mm(o + 6);
    const t = u16(b, o + 12);
    cp(o + 12, 2);
    if (t < 0x600) {
      if (o + 17 <= end && b[o + 14] === 0x42 && b[o + 15] === 0x42) {
        cp(o + 14, 10);
        const q = o + 17;
        if (q + 35 <= end && b[q + 3] !== 0x80) {
          cp(q + 5, 2);
          mm(q + 7);
          cp(q + 13, 6);
          mm(q + 19);
          cp(q + 25, 10);
        }
      }
      return;
    }
    ety(o + 14, t);
  }
  function ety(o, t) {
    while ((t === 0x8100 || t === 0x88a8 || t === 0x9100) && o + 4 <= end) {
      cp(o, 4);
      t = u16(b, o + 2);
      o += 4;
    }
    if (t === 0x8847 || t === 0x8848) {
      let s = 0;
      while (!s && o + 4 <= end) {
        cp(o, 4);
        s = b[o + 2] & 1;
        o += 4;
      }
      if (o >= end) return;
      const v = b[o] >> 4;
      if (!v && o + 18 <= end) {
        cp(o, 4);
        return ether(o + 4);
      }
      t = v === 4 ? 0x800 : v === 6 ? 0x86dd : 0;
    }
    if (t === 0x8864 && o + 8 <= end) {
      cp(o, 8);
      const p = u16(b, o + 6);
      o += 8;
      t = p === 0x21 ? 0x800 : p === 0x57 ? 0x86dd : 0;
    }
    if (t === 0x800 || t === 0x86dd) ip(o);
    else if (t === 0x806 && o + 28 <= end) {
      cp(o, 8);
      mm(o + 8);
      m4(o + 14);
      mm(o + 18);
      m4(o + 24);
    }
  }
  function ip(o, inner) {
    const v = b[o] >> 4;
    if (v === 4 && o + 20 <= end) {
      const h = (b[o] & 15) * 4;
      const tl = u16(b, o + 2) || end - o;
      const e = inner ? end : Math.min(end, o + tl);
      if (h < 20) return;
      cp(o, 10);
      m4(o + 12);
      m4(o + 16);
      if (h > 20) z.fill(1, o + 20, Math.min(end, o + h));
      if (o + h <= end) {
        const good = !u16(b, o + 10) || sum(b, o, h) === 65535;
        const s = 65535 - sum(z, o, h);
        w16(z, o + 10, u16(b, o + 10) ? (good ? s : s ^ 0x5555) : 0);
      }
      if (u16(b, o + 6) & 8191) return;
      l4x(b[o + 9], o + h, e, o, 0, tl - h, inner ? 2 : u16(b, o + 6) & 0x2000 ? 1 : 0);
    } else if (v === 6 && o + 40 <= end) {
      cp(o, 8);
      m6(o + 8);
      m6(o + 24);
      const pl = u16(b, o + 4);
      const e = inner ? end : Math.min(end, o + 40 + (pl || end));
      let n = b[o + 6];
      let p = o + 40;
      let l = pl;
      for (let k = 0; k < 6 && (n === 0 || n === 43 || n === 60 || n === 44) && p + 8 <= e; k++) {
        const q = n === 44 ? 8 : (b[p + 1] + 1) * 8;
        if (n === 44) cp(p, 8);
        else {
          cp(p, 2);
          if (n !== 43) {
            for (let x = p + 2; x < Math.min(e, p + q);) {
              const r = Math.min(e, p + q) - x;
              if (r < 2) break;
              const c = Math.min(255, r - 2);
              z[x] = 1;
              z[x + 1] = c;
              x += 2 + c;
            }
          }
        }
        if (n === 44 && u16(b, p + 2) >> 3) return;
        const nn = b[p];
        p += q;
        l -= q;
        n = nn;
        if (k === 5) return;
      }
      l4x(n, p, e, o, 1, l, inner ? 2 : 0);
    }
  }
  function l4x(pn, o, e, io, v6, len, part) {
    const fix = (q) => {
      if (part || o + len > end || !u16(b, q)) {
        if (pn !== 17) w16(z, q, 0);
        return;
      }
      z[q] = z[q + 1] = 0;
      const s = 65535 - sum(z, o, len, pn === 1 ? 0 : pseudo(z, io, v6, pn, len));
      w16(z, q, s || (pn === 17 ? 65535 : 0));
    };
    if (pn === 6 && o + (part ? 8 : 20) <= e) {
      if (o + 20 > e) {
        cp(o, Math.min(8, e - o));
        return;
      }
      const h = (b[o + 12] >> 4) * 4;
      cp(o, 16);
      cp(o + 18, 2);
      for (let q = o + 20; q < Math.min(o + h, e);) {
        const t = b[q];
        if (t < 2) {
          z[q] = t;
          q++;
          if (!t) break;
          continue;
        }
        const l = b[q + 1];
        if (l < 2 || q + l > e) {
          break;
        }
        if ([2, 3, 4, 5, 8].includes(t)) cp(q, l);
        else z.fill(1, q, q + l);
        q += l;
      }
      if (part !== 2 && o + h < e) {
        const sp = u16(b, o);
        const dp = u16(b, o + 2);
        stream2(
          o + h,
          e,
          sp,
          dp,
          u32(b, o + 4),
          len - h,
          latin(b, io + (v6 ? 8 : 12), io + (v6 ? 40 : 20)) + sp + '>' + dp,
        );
      }
      fix(o + 16);
    } else if (pn === 17 && o + 8 <= e) {
      cp(o, 6);
      const sp = u16(b, o);
      const dp = u16(b, o + 2);
      const d = o + 8;
      if (part !== 2) {
        if (dp === 4789 && d + 22 <= e && b[d] & 8) {
          cp(d, 8);
          ether(d + 8);
        } else if (dp === 6081 && d + 22 <= e) {
          const h = d + 8 + (b[d] & 63) * 4;
          cp(d, 8);
          for (let q = d + 8; q + 4 <= h && q < e; q += 4 + (b[q + 3] & 31) * 4) z[q + 3] = b[q + 3] & 31;
          if (u16(b, d + 2) === 0x6558) {
            ether(h);
          } else {
            ety(h, u16(b, d + 2));
          }
        } else if (d < e) app(d, e, sp, dp);
      }
      fix(o + 6);
    } else if ((pn === 1 || pn === 58) && o + 4 <= e) {
      const v = pn === 58;
      const t = b[o];
      cp(o, 8);
      if (!v && t === 5) {
        m4(o + 4);
        if (o + 28 <= e) ip(o + 8, 1);
      } else if ((v ? t > 0 && t < 5 : t === 3 || t === 11 || t === 12) && o + 28 <= e) ip(o + 8, 1);
      else if (v && t >= 133 && t <= 137) {
        let p = o + 8;
        if (t === 134) {
          cp(o + 8, 8);
          p = o + 16;
        } else if (t !== 133) {
          m6(o + 8);
          p = o + 24;
          if (t === 137) {
            m6(o + 24);
            p = o + 40;
          }
        }
        while (p + 8 <= e) {
          const k = b[p];
          const l = b[p + 1] * 8;
          if (!l || p + l > e) break;
          z[p] = k;
          z[p + 1] = b[p + 1];
          if (k === 1 || k === 2) mm(p + 2);
          else if (k === 3) {
            cp(p + 2, 14);
            m6(p + 16);
            z.fill(0, p + 24, p + 32);
          } else if (k === 5) cp(p + 2, 6);
          p += l;
        }
      } else if (!v && ![0, 8].includes(t)) z.fill(0, o + 4, o + 8);
      fix(o + 2);
    } else if (pn === 89 && o + 24 <= e) {
      cp(o, 4);
      m4(o + 4);
      cp(o + 8, 4);
      if (b[o + 1] === 1 && o + 44 <= e) cp(o + 24, 16);
    } else if (pn === 112 && o + 8 <= e) {
      cp(o, o + 8 <= e ? 6 : 4);
      if (!v6) for (let i = 0; i < b[o + 3] && o + 12 + i * 4 <= e; i++) m4(o + 8 + i * 4);
    } else if (pn === 50 && o + 8 <= e) cp(o, 8);
    // tunnels: what goes inside is a packet like the others, and hides the same way. The checksum of GRE is made again
    else if (pn === 47 && o + 4 <= e && part !== 2 && !(b[o + 1] & 7) && !(b[o] & 0x40)) {
      const g = b[o];
      const t = u16(b, o + 2);
      let d = o + 4 + (g & 0x80 ? 4 : 0) + (g & 0x20 ? 4 : 0) + (g & 0x10 ? 4 : 0);
      if (t === 0x88be && g & 0x10) d += 8;
      else if (t === 0x22eb && d + 12 <= e) d += b[d + 11] & 1 ? 20 : 12;
      cp(o, Math.min(d, e) - o);
      if (d < e) {
        if (t === 0x6558 || t === 0x88be || t === 0x22eb) ether(d);
        else ety(d, t);
      }
      if (g & 0x80 && o + 8 <= e) {
        w16(z, o + 4, 0);
        if (!part && o + len <= end) w16(z, o + 4, 65535 - sum(z, o, len));
      }
    } else if ((pn === 4 || pn === 41) && o + 20 <= e && part !== 2) ip(o);
    else if (pn === 51 && o + 12 <= e) {
      const h = (b[o + 1] + 2) * 4;
      cp(o, 12);
      if (o + h < e) {
        z.fill(1, o + 12, o + h);
        l4x(b[o], o + h, e, io, v6, len - h, part);
      }
    }
  }
  // TLS records follow each other across packets: the place of the next one has to be known
  function stream2(o, e, sp, dp, seq, len, key) {
    const s = st.get(key);
    const one = (p) => {
      let left = 0;
      while (p < e) {
        if (p + 5 > e || b[p] < 20 || b[p] > 24 || b[p + 1] !== 3 || b[p + 2] > 4) return -1;
        const l = u16(b, p + 3);
        if (l > 18432) return -1;
        tls(p, Math.min(e, p + 5 + l), l);
        p += 5 + l;
        if (p > e) left = p - e;
      }
      return left;
    };
    if (st.size > 50000) st.clear();
    if (s && s.nx === seq && s.left > 0) {
      if (s.left >= e - o) {
        st.set(key, { nx: (seq + len) >>> 0, left: s.left - (e - o) });
        return;
      }
      const r = one(o + s.left);
      st.set(key, { nx: (seq + len) >>> 0, left: Math.max(0, r) });
      return;
    }
    if (b[o] >= 20 && b[o] <= 24 && b[o + 1] === 3 && b[o + 2] <= 4 && o + 5 <= e) {
      const r = one(o);
      st.set(key, { nx: (seq + len) >>> 0, left: Math.max(0, r) });
      return;
    }
    app(o, e, sp, dp, 1);
  }
  function app(o, e, sp, dp, tcp) {
    const on = (p) => sp === p || dp === p;
    if (on(53) || on(5353) || on(5355)) {
      if (tcp) {
        if (o + 2 > e) return;
        cp(o, 2);
        o += 2;
      }
      return dns(o, e);
    }
    if (!tcp && (on(67) || on(68))) return dhcp(o, e);
    if (!tcp && on(137)) return nbns(o, e);
    if (!tcp && on(123) && o + 48 <= e) {
      cp(o, 48);
      if (b[o + 1] > 1) m4(o + 12);
      return;
    }
    if (!tcp && dp === 1985 && o + 16 <= e) {
      cp(o, 8);
      return;
    }
    if (!tcp && dp === 3784 && o + 24 <= e) {
      cp(o, 4);
      return;
    }
    if (on(445) || on(139)) {
      if (o + 68 <= e && b[o + 4] === 0xfe && b[o + 5] === 83) {
        cp(o, 4 + 48);
      } else if (o + 36 <= e && b[o + 4] === 0xff && b[o + 5] === 83) cp(o, 4 + 13);
      return;
    } // the fixed header: command and status, without the signature
    if (b[o] === 83 && b[o + 1] === 83 && b[o + 2] === 72 && b[o + 3] === 45) {
      for (let i = o; i < e; i++) z[i] = i < o + 8 || b[i] === 13 || b[i] === 10 ? b[i] : 120;
      return;
    }
    if (tcp && (sp === 179 || dp === 179) && o + 19 <= e && b[o] === 255 && b[o + 15] === 255) {
      cp(o, 19);
      if (b[o + 18] === 3) cp(o + 19, 2);
      return;
    }
    if (tcp && (sp === 25 || sp === 587 || sp === 21) && /^\d{3}[ -]/.test(latin(b, o, o + 4))) {
      cp(o, 4);
      for (let i = o + 4; i < e; i++) z[i] = b[i] === 13 || b[i] === 10 ? b[i] : 120;
      return;
    }
    const s = latin(b, o, Math.min(e, o + 8));
    if (METH.some((m) => s.startsWith(m.slice(0, 8)))) return web(o, e);
    if (!tcp && sp >= 1024 && dp >= 1024 && (b[o] & 0xc0) === 0x80 && o + 12 <= e) {
      const pt = b[o + 1] & 127;
      if ([0, 3, 8, 9, 18].includes(pt) || pt >= 96) cp(o, 12);
    }
  }
  // names of DNS: each label is changed where it is, so the pointers inside the packet keep working
  function dname(o, e, base, seen) {
    let p = o;
    let stop = -1;
    for (let n = 0; n < 64 && p < e; n++) {
      const l = b[p];
      if (!l) {
        return stop < 0 ? p + 1 : stop;
      }
      if ((l & 0xc0) === 0xc0) {
        if (p + 1 >= e) return -1;
        cp(p, 2);
        if (stop < 0) stop = p + 2;
        p = base + (((l & 63) << 8) | b[p + 1]);
        if (p >= e || p < base) return stop;
        continue;
      }
      if (l > 63 || p + 1 + l > e) return -1;
      if (!seen.has(p)) {
        seen.add(p);
        z[p] = l;
        const s = latin(b, p + 1, p + 1 + l);
        const x = /^[\w-]+$/.test(s) ? M.label(s, M.strange(s), b[p + 1 + l] === 0 && n > 0) : 'x'.repeat(l);
        let y = '';
        for (let i = 0; i < l; i++) y += /[A-Z]/.test(s[i]) && /[A-Z]/.test(s) ? x[i].toUpperCase() : x[i];
        put(z, p + 1, y);
      }
      p += 1 + l;
    }
    return stop;
  }
  function dns(o, e) {
    if (o + 12 > e) return;
    cp(o, 12);
    const C = [4, 6, 8, 10].map((x) => u16(b, o + x));
    const S = new Set();
    if (((u16(b, o + 2) >> 11) & 15) > 5) {
      z.fill(0, o, o + 12);
      return;
    }
    let p = o + 12;
    for (let i = 0; i < C[0]; i++) {
      p = dname(p, e, o, S);
      if (p < 0 || p + 4 > e) return;
      cp(p, 4);
      p += 4;
    }
    for (let i = 0; i < C[1] + C[2] + C[3]; i++) {
      p = dname(p, e, o, S);
      if (p < 0 || p + 10 > e) return;
      const t = u16(b, p);
      const l = u16(b, p + 8);
      const r = p + 10;
      cp(p, 10);
      if (t === 41) z.fill(0, p + 4, p + 8);
      if (r + l > e) return;
      if (t === 1 && l === 4) m4(r);
      else if (t === 28 && l === 16) m6(r);
      else if (t === 2 || t === 5 || t === 12) dname(r, e, o, S);
      else if (t === 15 && l > 2) {
        cp(r, 2);
        dname(r + 2, e, o, S);
      } else if (t === 33 && l > 6) {
        cp(r, 6);
        dname(r + 6, e, o, S);
      } else if (t === 6) {
        const q = dname(r, e, o, S);
        const w = q > 0 ? dname(q, e, o, S) : -1;
        if (w > 0) cp(w, 20);
      } else if (t === 16) {
        for (let q = r; q < r + l; q += 1 + b[q]) {
          z[q] = b[q];
          z.fill(120, q + 1, Math.min(r + l, q + 1 + b[q]));
        }
      }
      p = r + l;
    }
  }
  function dhcp(o, e) {
    if (o + 240 > e || u32(b, o + 236) !== 0x63825363) return;
    cp(o, 12);
    for (const q of [12, 16, 20, 24]) if (u32(b, o + q)) m4(o + q);
    mm(o + 28);
    cp(o + 236, 4);
    for (let p = o + 240; p < e;) {
      const t = b[p];
      if (!t) {
        p++;
        continue;
      }
      z[p] = t;
      if (t === 255 || p + 1 >= e) break;
      const l = b[p + 1];
      const q = p + 2;
      z[p + 1] = l;
      if (q + l > e) break;
      if ([1, 2, 51, 53, 55, 57, 58, 59].includes(t)) cp(q, l);
      else if ([3, 6, 42, 44, 50, 54, 28].includes(t) && l % 4 === 0) for (let i = 0; i < l; i += 4) m4(q + i);
      else if (t === 12 || t === 15) {
        put(
          z,
          q,
          M.word(latin(b, q, q + l))
            .slice(0, l)
            .padEnd(l, 'x'),
        );
      } else if (t === 60) {
        const s = latin(b, q, q + l);
        put(
          z,
          q,
          /^(MSFT [\d.]+|PXEClient|udhcp|dhcpcd|android-dhcp-\d+)/.test(s)
            ? /^(MSFT [\d.]+|PXEClient|udhcp|dhcpcd|android-dhcp-\d+)/.exec(s)[0].padEnd(l, 'x').slice(0, l)
            : 'x'.repeat(l),
        );
      } else if (t === 61 && l === 7 && b[q] === 1) {
        z[q] = 1;
        mm(q + 1);
      }
      p = q + l;
    }
  }
  function nbns(o, e) {
    if (o + 12 > e) return;
    cp(o, 12);
    if (o + 46 <= e && b[o + 12] === 32) {
      z[o + 12] = 32;
      let s = '';
      for (let i = 0; i < 16; i++) {
        s += String.fromCharCode((((b[o + 13 + i * 2] - 65) & 15) << 4) | ((b[o + 14 + i * 2] - 65) & 15));
      }
      const n = s.slice(0, 15).trimEnd();
      const x = (/^[\w-]+$/.test(n) ? M.label(n, 0).toUpperCase() : '').padEnd(15, ' ') + s[15];
      for (let i = 0; i < 16; i++) {
        const c = x.charCodeAt(i);
        z[o + 13 + i * 2] = 65 + (c >> 4);
        z[o + 14 + i * 2] = 65 + (c & 15);
      }
      cp(o + 46, 4);
      const p = o + 50;
      if (p < e && b[o + 2] >> 7) {
        cp(p, Math.min(10, e - p));
        if (p + 16 <= e && u16(b, o + 46) === 32) {
          cp(p + 10, 2);
          m4(p + 12);
        }
      }
    }
  }
  function web(o, e) {
    let p = o;
    let first = 1;
    const X = (s) => s.replace(/[^\/?&=.:;,+ -]/g, 'x');
    const hold = (k, V) =>
      V.replace(/[^\s\/;=,]+/g, (w) =>
        WORDS.has(w.toLowerCase()) || /^\d{1,2}(\.\d{1,3})?$/.test(w) || (NUMS.has(k) && /^\d{1,12}$/.test(w))
          ? w
          : X(w),
      );
    while (p < e) {
      const q = nl(b, p, e);
      const t = q < 0 ? e : q;
      const l = latin(b, p, t);
      const eol = /\r?\n$/.exec(l);
      const s = eol ? l.slice(0, -eol[0].length) : l;
      let r;
      if (first) {
        first = 0;
        const a = /^(HTTP\/1\.[01] \d{3})( ?)(.*)$/.exec(s);
        const c = /^([A-Z]+) (\S*)(.*)$/.exec(s);
        r = a
          ? a[1] + a[2] + (REASON.test(a[3]) ? a[3] : X(a[3]))
          : c
            ? c[1] +
              ' ' +
              (
                /^(\S*?)(\.(?:php|exe|html?|js|css|png|jpe?g|gif|svg|json|xml|aspx?|zip|dll|txt|ico|pdf|woff2?))?(\?.*)?$/i.exec(
                  c[2],
                ) || [0, c[2]]
              )
                .slice(1)
                .map((v, i) => (v ? (i === 1 ? v : X(v)) : ''))
                .join('') +
              (/^ HTTP\/1\.[01]$/.test(c[3]) ? c[3] : X(c[3]))
            : X(s);
      } else if (!s) {
        put(z, p, l);
        p = t;
        break;
      } else {
        const h = /^([\w-]+)(: *)(.*)$/.exec(s);
        if (!h || q < 0) break;
        const k = h[1].toLowerCase();
        const V = h[3];
        r =
          (HEADS.has(k) ? h[1] : 'x'.repeat(h[1].length)) +
          h[2] +
          (HOLDS.has(k)
            ? hold(k, V)
            : k === 'host'
              ? M.host(V)
              : /auth/.test(k)
                ? V.replace(/^(Basic|Bearer|NTLM|Negotiate|Digest)?(.*)$/i, (_, x, y) => (x || '') + X(y))
                : X(V));
      }
      put(z, p, r);
      if (eol) put(z, t - eol[0].length, eol[0]);
      p = t;
      if (q < 0) break;
    }
  }
  function tls(o, e, l) {
    cp(o, 5);
    const t = b[o];
    const q = o + 5;
    if (t === 20) {
      cp(q, 1);
      return;
    }
    if (t === 21 && l === 2) {
      cp(q, 2);
      return;
    }
    if (t !== 22) return;
    for (let p = q; p + 4 <= e;) {
      const h = b[p];
      const n = u24(b, p + 1);
      if (!HSK[h] || n > 1 << 18 || h === 20) return;
      const x = Math.min(e, p + 4 + n);
      cp(p, 4);
      if (h === 1 && p + 40 <= x) {
        cp(p + 4, 2);
        fill(p + 6, 32);
        let c = p + 38;
        z[c] = b[c];
        fill(c + 1, Math.min(b[c], x - c - 1));
        c += 1 + b[c];
        if (c + 2 <= x) {
          const k = 2 + u16(b, c);
          cp(c, Math.min(k, x - c));
          c += k;
          if (c < x) {
            const y = 1 + b[c];
            cp(c, Math.min(y, x - c));
            c += y;
            exts(c, x, 1);
          }
        }
      } else if (h === 2 && p + 42 <= x) {
        cp(p + 4, 2);
        const hrr = u32(b, p + 6) === 0xcf21ad74;
        if (hrr) cp(p + 6, 32);
        else fill(p + 6, 32);
        let c = p + 38;
        z[c] = b[c];
        fill(c + 1, Math.min(b[c], Math.max(0, x - c - 1)));
        c += 1 + b[c];
        if (c + 3 <= x) {
          cp(c, 3);
          exts(c + 3, x, 0);
        }
      } else if (h === 11) dates(p + 4, x);
      p += 4 + n;
    }
  }
  function fill(o, n) {
    for (let i = 0; i < n && o + i < end; i++) z[o + i] = M.rnd(256);
  }
  function exts(c, x, ch) {
    if (c + 2 > x) return;
    cp(c, 2);
    c += 2;
    while (c + 4 <= x) {
      const t = u16(b, c);
      const l = u16(b, c + 2);
      const q = c + 4;
      const s = Math.min(x, q + l);
      cp(c, 4);
      if ([10, 11, 13, 27, 43, 45, 50, 65281].includes(t) || (t === 5 && l === 5)) cp(q, s - q);
      else if (t === 16 && q + 2 <= s) {
        cp(q, 2);
        for (let k = q + 2; k < s;) {
          const n = Math.min(b[k], s - k - 1);
          const w = latin(b, k + 1, k + 1 + n);
          z[k] = b[k];
          put(z, k + 1, ALPN.has(w) ? w : M.label(w));
          k += 1 + n;
        }
      } else if (t === 0 && ch && q + 5 <= s) {
        cp(q, 5);
        put(z, q + 5, M.word(latin(b, q + 5, s)));
      } else if (t === 51 && ch && q + 2 <= s) {
        cp(q, 2);
        for (let k = q + 2; k + 4 <= s; k += 4 + u16(b, k + 2)) cp(k, 4);
      }
      c = q + l;
    }
  }
  // certificate: only its dates
  function dates(o, e) {
    for (let i = o; i + 32 <= e; i++) {
      if (
        b[i] === 0x30 &&
        b[i + 1] === 0x1e &&
        b[i + 2] === 0x17 &&
        b[i + 3] === 0x0d &&
        b[i + 17] === 0x17 &&
        b[i + 18] === 0x0d &&
        /^\d{12}Z$/.test(latin(b, i + 4, i + 17)) &&
        /^\d{12}Z$/.test(latin(b, i + 19, i + 32))
      ) {
        return cp(i, 32);
      }
    }
  }
  if (lt === 1) ether(0);
  else if ([101, 12, 14, 228, 229].includes(lt)) ip(0);
  else if (lt === 0 || lt === 108) {
    cp(0, 4);
    ip(4);
  } else if (lt === 113 && end >= 16) {
    cp(0, 6);
    mm(6);
    cp(14, 2);
    ety(16, u16(b, 14));
  } else if (lt === 276 && end >= 20) {
    cp(0, 12);
    mm(12);
    ety(20, u16(b, 0));
  }
  return z;
}
let MASK = null; // kept while the page is open, so that two files of the same case still match
async function anonymize(src, cap, want, prog) {
  if (!cap.files.length || !want.length) return null;
  const M = (MASK = MASK || Mask());
  const st = new Map();
  const by = cap.files.map(() => []);
  for (const i of want) by[fileOf(cap, i)].push(i);
  const used = by.flatMap((a, k) => (a.length ? [k] : []));
  const out = sink();
  const ng = used.length > 1 || cap.files[used[0]].fmt === 'pcapng';
  let n = 0;
  for (const k of used) {
    const f = cap.files[k];
    const at = await bytes(srcOf(src, k), 4 << 20);
    const D = f.heads.filter((h) => h.k);
    if (ng) {
      out.put(shb());
      if (f.fmt === 'pcap') out.put(...idb(f.lt, 0, f.div));
      else for (const d of D) out.put(...idb(d.lt, d.snap, d.res, d.off));
    } else {
      const g = new Uint8Array(24);
      const v = new DataView(g.buffer);
      v.setUint32(0, f.div === 1e9 ? 0xa1b23c4d : 0xa1b2c3d4, true);
      v.setUint16(4, 2, true);
      v.setUint16(6, 4, true);
      v.setUint32(16, 262144, true);
      v.setUint32(20, f.lt, true);
      out.put(g);
    }
    for (const i of by[k]) {
      const r = await record(cap, f, i, at);
      const z = blank(r.b, r.lt, M, st);
      if (!ng) out.put(u32s([r.sec, r.frac, z.length, r.ol]), z);
      else if (f.fmt === 'pcap') {
        const t = BigInt(r.sec) * BigInt(f.div) + BigInt(r.frac);
        out.put(...epb(0, Number(t >> 32n), Number(t & 0xffffffffn), z, r.ol));
      } else out.put(...epb(r.ix - f.ib, r.hi, r.lo, z, r.ol));
      await pbar(prog, ++n, want.length);
    }
  }
  return out.end(ng ? NGT : PCAPT);
}
// what replaced what, for the person who has to translate the answer back
const maskMap = () => (MASK ? [...MASK.names] : []);
