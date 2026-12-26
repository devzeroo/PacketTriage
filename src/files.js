/* ---------- files that crossed the network ----------
     The capture is read a second time, only when the person asks, and every file is put together again: what a page sent or received over HTTP/1,
     HTTP/2 and HTTP/3, with the objects of S3, transfers of FTP and TFTP, files of a Windows share (SMB) and the attachments of e-mails (SMTP, POP3 and
     IMAP). With Boss Mode, what was inside TLS and QUIC too. Here stream.js hands over the bytes of each direction in order, and says when some are missing. A file is hashed as it goes by and nothing of it is kept, unless it was asked for.
     The hash is only given when the file is whole: the one of a damaged file would match nothing, and look like an answer. */
const FMAX = 20000;
const HEAD1 = 65536;
const KEEPZ = 64 << 20;
const HELD = 256 << 20;
const MAIL = 64 << 20;
const SNIFF = 4096;
const grown = (a, b, o, e) => {
  const r = new Uint8Array((a ? a.length : 0) + e - o);
  if (a) r.set(a);
  r.set(b.subarray(o, e), a ? a.length : 0);
  return r;
};
const seek = (b, o, e, s) => {
  const n = s.length;
  const c = s.charCodeAt(0);
  for (let i = o; i + n <= e; i++) {
    if (b[i] !== c) continue;
    let k = 1;
    while (k < n && b[i + k] === s.charCodeAt(k)) k++;
    if (k === n) return i;
  }
  return -1;
};
const u8text = (b, o, e) => new TextDecoder().decode(b.subarray(o, e));
const pairs = (t) => {
  const m = new Map();
  for (const l of t.replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/)) {
    const k = l.indexOf(':');
    if (k > 0 && !m.has(l.slice(0, k).toLowerCase())) m.set(l.slice(0, k).toLowerCase(), l.slice(k + 1).trim());
  }
  return m;
};

/* names */
const pct = (s, cs) => {
  const b = Uint8Array.from(
    s.replace(/%([0-9a-f]{2})/gi, (x, h) => String.fromCharCode(parseInt(h, 16))),
    (c) => c.charCodeAt(0) & 255,
  );
  try {
    return new TextDecoder(cs || 'utf-8').decode(b);
  } catch {
    return latin(b, 0, b.length);
  }
};
const words = (s) =>
  s
    .replace(/(=\?[^?]+\?[bq]\?[^?]*\?=)\s+(?==\?)/gi, '$1')
    .replace(/=\?([^?*]+)(?:\*[^?]*)?\?([bq])\?([^?]*)\?=/gi, (x, cs, k, t) => {
      try {
        return pct(
          /b/i.test(k)
            ? [...atob(t)].map((c) => '%' + hex2(c.charCodeAt(0))).join('')
            : t.replace(/_/g, ' ').replace(/=([0-9a-f]{2})/gi, '%$1'),
          cs,
        );
      } catch {
        return x;
      }
    }); // RFC 2047
// a parameter of a header, such as filename: plain, in quotes, or in the pieces of RFC 2231
function param(h, k) {
  const P = {};
  for (const m of (h || '').matchAll(/;\s*([\w!#$&+.^`|~*-]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^;]*)/g)) {
    P[m[1].toLowerCase()] = m[2][0] === '"' ? m[2].slice(1, -1).replace(/\\(["\\])/g, '$1') : m[2].trim();
  }
  const ext = (v) => {
    const m = /^([^']*)'[^']*'([\s\S]*)$/.exec(v);
    return m ? pct(m[2], m[1]) : pct(v);
  };
  if (P[k + '*'] !== undefined) return ext(P[k + '*']);
  if (P[k + '*0'] !== undefined || P[k + '*0*'] !== undefined) {
    let s = '';
    let enc = 0;
    for (let i = 0; i < 50; i++) {
      if (P[k + '*' + i + '*'] !== undefined) {
        s += P[k + '*' + i + '*'];
        enc = 1;
      } else if (P[k + '*' + i] !== undefined) s += P[k + '*' + i];
      else break;
    }
    return enc ? ext(s) : s;
  }
  return P[k] === undefined ? '' : words(P[k]);
}
// A name that any system can write: no folders, no control characters, none of those that turn the text around, no reserved word
function safeName(s) {
  s = String(s || '')
    .normalize('NFC')
    .replace(/^.*[\\/]/, '')
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '')
    .replace(/[<>:"|?*]/g, '_')
    .replace(/^[. ]+|[. ]+$/g, '');
  if (/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(s)) s = '_' + s;
  if (s.length > 120) {
    const x = /\.[^.]{1,10}$/.exec(s);
    s = x ? s.slice(0, 120 - x[0].length) + x[0] : s.slice(0, 120);
  }
  return s;
}
const extOf = (s) => (/\.([a-z0-9]{1,8})$/i.exec(s) || ['', ''])[1].toLowerCase();

/* What the file is, by its first bytes, and not by what its name or the server says. [family, kind]; the texts are in ui-files.js */
const MAGIC = [
  ['7f454c46', 'exe', 'elf'],
  ['feedface', 'exe', 'mach'],
  ['feedfacf', 'exe', 'mach'],
  ['cefaedfe', 'exe', 'mach'],
  ['cffaedfe', 'exe', 'mach'],
  ['6465780a', 'exe', 'dex'],
  ['0061736d', 'web', 'wasm'],
  ['4c0000000114020', 'exe', 'lnk'],
  ['25504446', 'pdf', 'pdf'],
  ['7b5c727466', 'office', 'rtf'],
  ['377abcaf271c', 'arc', '7z'],
  ['526172211a07', 'arc', 'rar'],
  ['1f8b', 'arc', 'gz'],
  ['425a68', 'arc', 'bz2'],
  ['fd377a585a00', 'arc', 'xz'],
  ['28b52ffd', 'arc', 'zst'],
  ['4d534346', 'arc', 'cab'],
  ['213c617263683e', 'arc', 'ar'],
  ['89504e470d0a1a0a', 'img', 'png'],
  ['ffd8ff', 'img', 'jpg'],
  ['47494638', 'img', 'gif'],
  ['00000100', 'img', 'ico'],
  ['49492a00', 'img', 'tif'],
  ['4d4d002a', 'img', 'tif'],
  ['774f4646', 'font', 'font'],
  ['774f4632', 'font', 'font'],
  ['4f54544f', 'font', 'font'],
  ['0001000000', 'font', 'font'],
  ['494433', 'av', 'mp3'],
  ['4f676753', 'av', 'ogg'],
  ['1a45dfa3', 'av', 'mkv'],
  ['d4c3b2a1', 'data', 'pcap'],
  ['a1b2c3d4', 'data', 'pcap'],
  ['0a0d0d0a', 'data', 'pcap'],
];
const SCRIPT = {
  ps1: 'ps',
  psm1: 'ps',
  vbs: 'vbs',
  vbe: 'vbs',
  wsf: 'vbs',
  bat: 'bat',
  cmd: 'bat',
  hta: 'hta',
  sh: 'sh',
  py: 'py',
  jse: 'js',
  js: 'js',
};
const EXEX =
  /^(exe|dll|sys|scr|com|ocx|cpl|msi|msix|drv|efi|elf|so|bin|run|out|apk|dex|dylib|o|ko|pyd|mui|ax|node|upd|tmp|dat|img|update|lnk|)$/;
function sniff(h, name, ct) {
  const x = extOf(name);
  const hx = hexs(h, 0, Math.min(16, h.length));
  const t = (ct || '').toLowerCase().split(';')[0].trim();
  const n = h.length;
  if (!n) return ['data', 'empty'];
  if (h[0] === 77 && h[1] === 90) {
    const p = n > 63 ? le32(h, 60) : 0;
    return [
      'exe',
      p > 63 && p + 24 < n && h[p] === 80 && h[p + 1] === 69 && !h[p + 2]
        ? (h[p + 22] | (h[p + 23] << 8)) & 0x2000
          ? 'dll'
          : 'pe'
        : 'mz',
    ];
  }
  if (hx.startsWith('cafebabe')) return ['exe', n > 7 && u16(h, 6) >= 45 ? 'class' : 'mach'];
  if (hx.startsWith('504b0304') || hx.startsWith('504b0506')) {
    const s = latin(h, 0, n);
    if (/word\/|xl\/|ppt\/|\[Content_Types\]\.xml/.test(s) || /^(doc|dot|xls|xlt|xla|ppt|pot|pps)[xmb]$/.test(x)) {
      return ['office', /vbaProject/.test(s) || /^(doc|dot|xls|xlt|ppt|pot|pps|xla)m$/.test(x) ? 'ooxmlm' : 'ooxml'];
    }
    if (/AndroidManifest\.xml/.test(s) || x === 'apk') return ['exe', 'apk'];
    if ((/META-INF\/|\.class/.test(s) && x !== 'zip') || x === 'jar') return ['exe', 'jar'];
    if (/mimetypeapplication\/vnd\.oasis/.test(s)) return ['office', 'odf'];
    if (/mimetypeapplication\/epub/.test(s)) return ['office', 'epub'];
    return ['arc', 'zip'];
  }
  if (hx.startsWith('d0cf11e0a1b11ae1')) {
    return x === 'msi' || x === 'msp' || /msi/.test(t)
      ? ['exe', 'msi']
      : x === 'msg'
        ? ['office', 'msg']
        : ['office', 'ole'];
  }
  if (hx.startsWith('52494646') && n > 11) {
    const k = latin(h, 8, 12);
    return k === 'WEBP' ? ['img', 'webp'] : ['av', k === 'WAVE' ? 'wav' : 'avi'];
  }
  if (n > 11 && latin(h, 4, 8) === 'ftyp') {
    return /avif|heic|mif1/.test(latin(h, 8, 12)) ? ['img', 'webp'] : ['av', 'mp4'];
  }
  if (h[0] === 66 && h[1] === 77 && n > 14 && !h[6] && !h[7] && !h[8] && !h[9]) return ['img', 'bmp'];
  if (n > 262 && latin(h, 257, 262) === 'ustar') return ['arc', 'tar'];
  for (const [m, a, b] of MAGIC) if (hx.startsWith(m)) return [a, b];
  let odd = 0;
  const z = Math.min(n, 2000);
  const wide = (h[0] === 255 && h[1] === 254) || (h[0] === 254 && h[1] === 255);
  for (let i = 0; i < z; i++) if (h[i] < 9 || (h[i] > 13 && h[i] < 32 && h[i] !== 27) || h[i] === 127) odd++;
  if (odd > z * 0.02 && !wide) {
    return /protobuf|grpc|ocsp|pkix|pkcs|dns-message|x-x509/.test(t) ? ['data', 'bin'] : ['bin', 'bin'];
  }
  const s = wide
    ? new TextDecoder(h[0] === 255 ? 'utf-16le' : 'utf-16be').decode(h.subarray(0, n & ~1))
    : latin(h, 0, n);
  const page = /javascript|ecmascript|css/.test(t);
  if (/^#!/.test(s)) return ['script', /python/.test(s.slice(0, 80)) ? 'py' : 'sh'];
  if (/<hta:application/i.test(s)) return ['script', 'hta'];
  if (SCRIPT[x] && (x !== 'js' || !page)) return ['script', SCRIPT[x]];
  if (/^\s*@echo off/i.test(s)) return ['script', 'bat'];
  if (!page && !/^\s*(<|\{|\[)/.test(s)) {
    if (
      /\b(Invoke-Expression|Invoke-WebRequest|IEX\s*\(|DownloadString|FromBase64String|New-Object\s+[\w.]*Net\.|Set-ExecutionPolicy)/i.test(
        s,
      )
    ) {
      return ['script', 'ps'];
    }
    if (/\b(CreateObject\s*\(|WScript\.|On Error Resume Next)/i.test(s)) return ['script', 'vbs'];
  }
  if (/^-----BEGIN /.test(s)) return ['data', 'pem'];
  if (/css/.test(t) || x === 'css') return ['web', 'css'];
  if (page || x === 'js' || x === 'mjs') return ['web', 'jsw'];
  if (/^\ufeff?\s*(<!doctype html|<html|<head|<body)/i.test(s) || /html/.test(t)) return ['web', 'html'];
  if (/svg/.test(t) || /^\s*(<\?xml[^>]*>\s*)?<svg/i.test(s)) return ['img', 'svg'];
  if (/json/.test(t) || /^\s*[[{]\s*["\]}{[\d]/.test(s)) return ['data', 'json'];
  if (/^\s*<\?xml|^\s*<[a-z][\w:.-]*[\s>]/i.test(s) || /xml/.test(t)) return ['data', 'xml'];
  if (x === 'csv' || /csv/.test(t)) return ['text', 'csv'];
  return ['text', 'txt'];
}
// what the name or the server said, when it is something harmless and the content is not
const TAME =
  /^(jpe?g|png|gif|bmp|webp|ico|svg|txt|log|csv|json|xml|html?|css|pdf|docx?|xlsx?|pptx?|mp[34]|avi|wav|ogg|woff2?|ttf)$/;
function pretends(k, name, ct) {
  if (k[0] !== 'exe' && k[0] !== 'script') return '';
  const x = extOf(name);
  const t = (ct || '').toLowerCase().split(';')[0].trim();
  if (TAME.test(x) && !EXEX.test(x)) return '.' + x;
  return (k[0] === 'exe' && /^(image|audio|video|font|text)\//.test(t)) || /^(image|audio|video|font)\//.test(t)
    ? t
    : '';
}
// programs, scripts, documents, compressed files and anything with a name of its own come first; the parts of a page and the answers of an API do not
const RISK = new Set(['exe', 'script', 'office', 'pdf', 'arc', 'bin']);

/* the attachments of a message, or the files of a form: MIME (RFC 2045) */
function unb64(b, o, e) {
  const T =
    unb64.t ||
    (unb64.t = Uint8Array.from({ length: 256 }, (_, i) => {
      const k = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'.indexOf(String.fromCharCode(i));
      return k < 0 ? 255 : k;
    }));
  const r = new Uint8Array(Math.ceil(((e - o) * 3) / 4) + 3);
  let n = 0;
  let v = 0;
  let k = 0;
  for (let i = o; i < e; i++) {
    if (b[i] === 61) break;
    const x = T[b[i]];
    if (x === 255) continue;
    v = (v << 6) | x;
    if (++k === 4) {
      r[n++] = v >> 16;
      r[n++] = v >> 8;
      r[n++] = v;
      v = k = 0;
    }
  }
  if (k === 2) r[n++] = v >> 4;
  else if (k === 3) {
    r[n++] = v >> 10;
    r[n++] = v >> 2;
  }
  return r.subarray(0, n);
}
function unqp(b, o, e) {
  const r = new Uint8Array(e - o);
  let n = 0;
  for (let i = o; i < e; i++) {
    if (b[i] !== 61) {
      r[n++] = b[i];
      continue;
    }
    if (b[i + 1] === 13 && b[i + 2] === 10) {
      i += 2;
      continue;
    }
    if (b[i + 1] === 10) {
      i++;
      continue;
    }
    const h = parseInt(latin(b, i + 1, Math.min(e, i + 3)), 16);
    if (h === h && i + 2 < e) {
      r[n++] = h;
      i += 2;
    } else r[n++] = 61;
  }
  return r.subarray(0, n);
}
function mime(b, s, e, see, depth = 0, head = null) {
  const at = s;
  if (!head) {
    if (b[s] === 13 && b[s + 1] === 10) {
      head = new Map();
      s += 2;
    } else {
      const h = seek(b, s, Math.min(e, s + HEAD1), '\r\n\r\n');
      if (h < 0) return;
      head = pairs(u8text(b, s, h));
      s = h + 4;
    }
  }
  const ct = head.get('content-type') || '';
  const cd = head.get('content-disposition') || '';
  const bnd = /^multipart\//i.test(ct) ? param(';' + ct.replace(/^[^;]*;?/, ''), 'boundary') : '';
  const enc = (head.get('content-transfer-encoding') || '').toLowerCase().trim();
  if (bnd && depth < 8) {
    const m = '--' + bnd;
    let p = s;
    const next = (q) => {
      for (;;) {
        const i = seek(b, q, e, m);
        if (i < 0 || i === s || b[i - 1] === 10) return i;
        q = i + 1;
      }
    };
    p = next(p);
    while (p >= 0) {
      let q = p + m.length;
      if (b[q] === 45 && b[q + 1] === 45) return;
      while (q < e && b[q] !== 10) q++;
      q++;
      const z = next(q);
      if (z < 0) {
        see.end = 1;
        return mime(b, q, e, see, depth + 1);
      }
      mime(b, q, z - (b[z - 2] === 13 ? 2 : 1), see, depth + 1);
      p = z;
    }
    return;
  }
  const name = param(cd, 'filename') || param(ct, 'name');
  if (/^message\/rfc822/i.test(ct) && depth < 8 && !name) return mime(b, s, e, see, depth + 1);
  if (e <= s) return;
  const inside = () =>
    enc === 'base64' ? unb64(b, s, e) : enc === 'quoted-printable' ? unqp(b, s, e) : b.subarray(s, e);
  if (see.leaf) see.leaf(inside(), enc);
  if (!name && see.text && (!ct || /^text\/(plain|html)/i.test(ct))) see.text(ct || 'text/plain', inside());
  if (!name && see.field && param(cd, 'name')) see.field(param(cd, 'name'), inside());
  if (name) see(name, ct.split(';')[0].trim(), inside(), at, e);
}

// want: null to list; or a set of keys, whose content is kept
function collector(want, EAR = null, HUNT = null) {
  // EAR: who listens for logins and messages (logins.js). HUNT: who looks for a text in the content (search.js), and then nothing is hashed
  const L = [];
  const FTP = new Map();
  const MANY = new Map();
  let held = 0;
  let jobs = [];
  let over = 0;
  let last = 0;
  let now = 0;
  const upto = (f, i) => {
    i = Math.max(i, now);
    if (i > f.e) f.e = i;
  }; // now: the packet being read. What TLS had inside comes with the packet where the record began
  // one file. up: 1 when the client sent it
  function open(st, pk, p, up, x) {
    const c = up ? [pk.src, pk.sp, pk.dst, pk.dp] : [pk.dst, pk.dp, pk.src, pk.sp];
    const id = pk.i + (st.dec ? 't' : '') + '/';
    if (id === last) open.n++;
    else {
      last = id;
      open.n = 0;
    }
    const key = st.key || id + open.n;
    return {
      key,
      i: pk.i,
      e: pk.i,
      t: pk.t,
      p,
      tls: st.dec ? 1 : 0,
      up,
      a: c[0],
      ap: c[1],
      b: c[2],
      port: c[3],
      size: 0,
      wire: 0,
      head: null,
      h: HUNT ? null : Hash.sha256(),
      crc: -1,
      out: want && want.has(key) ? sink() : null,
      cut: 0,
      enc: '',
      z: null,
      ct: '',
      cd: '',
      nm: '',
      url: '',
      host: '',
      ...x,
    };
  }
  function take(f, b, o, e) {
    // content, already without the compression of the way
    f.size += e - o;
    if (f.hx && f.enc) HUNT.body(f, b, o, e);
    if (!f.h) return;
    const u = b.subarray(o, e);
    if (EAR && f.pic !== 0) EAR.pic(f, f.head, u);
    if (!f.head || f.head.length < SNIFF) {
      f.head = grown(f.head, u, 0, Math.min(u.length, SNIFF - (f.head ? f.head.length : 0)));
    }
    f.h.add(u);
    if (f.out) {
      f.out.put(u);
      f.crc = crc(f.crc, u);
    }
  }
  function put(f, b, o, e, pk) {
    if (!f || e <= o) return;
    upto(f, pk.i);
    f.wire += e - o;
    if (f.cut) return;
    if (!f.enc) return take(f, b, o, e);
    if (f.wire > KEEPZ) {
      f.z = null;
      f.big = 1;
      return;
    }
    (f.z = f.z || []).push(b.slice(o, e));
  }
  const hole = (f) => {
    if (f && !f.cut) {
      f.cut = 1;
      f.h = null;
      f.z = null;
      f.out = null;
    }
  };
  function shut(f, whole) {
    if (!f || f.shut) return;
    f.shut = 1;
    if (!whole) hole(f);
    if (!f.wire) return;
    if (L.length >= FMAX) {
      over++;
      return;
    }
    L.push(f);
    if (f.enc && f.z) {
      const z = f.z;
      f.z = null;
      jobs.push(
        open_(z, f.enc)
          .then(async (r) => {
            if (!r) {
              f.shutz = 1;
              f.h = null;
              f.out = null;
              return;
            }
            for (;;) {
              const x = await r.read();
              if (x.done) break;
              if (f.size + x.value.length > 2e9) throw 0;
              take(f, x.value, 0, x.value.length);
            }
          })
          .catch(() => {
            f.shutz = 1;
            f.h = null;
            f.out = null;
            f.size = 0;
          })
          .then(() => seal(f)),
      );
    } else {
      if (f.enc && !f.cut) {
        f.shutz = 1;
        f.h = null;
      }
      seal(f);
    }
  }
  function seal(f) {
    f.sha = f.h && !f.cut ? f.h.end() : '';
    f.h = null;
    if (EAR) EAR.shown(f);
    if (f.hx && f.enc) HUNT.end(f);
  }
  async function open_(z, enc) {
    const list = enc === 'deflate' ? ['deflate', 'deflate-raw'] : [enc === 'br' ? 'brotli' : enc];
    const b = new Blob(z);
    for (const k of list) {
      let d;
      try {
        d = new DecompressionStream(k);
      } catch {
        continue;
      }
      if (k === 'deflate') {
        const h = z[0];
        if ((h[0] & 15) !== 8 || ((h[0] << 8) | h[1]) % 31) continue;
      }
      return b.stream().pipeThrough(d).getReader();
    }
    return null;
  }

  /* HTTP/1 */
  const H1 = 0;
  const BODY = 1;
  const SIZE = 2;
  const CEND = 3;
  const TRAIL = 4;
  const REST = 5;
  const LOST = 6;
  const OFF = 7;
  const isHttp = (b, o, e) => {
    if (b[o] < 65 || b[o] > 90) return false;
    const h = latin(b, o, Math.min(e, o + 8));
    return METH.some((m) => h.startsWith(m) || m.startsWith(h));
  };
  const room = (st) =>
    st.fc || (st.fc = st.peer && st.peer.fc) || (st.fc = { asks: [], n: 0, used: -1, loose: !st.sync, sid: new Map() }); // what both sides of a conversation have to know
  const ENC = (v) => {
    v = (v || '')
      .toLowerCase()
      .replace(/\baws-chunked\b[, ]*/, '')
      .replace(/[, ]+$/, '')
      .trim();
    return v === 'x-gzip' ? 'gzip' : v === 'identity' ? '' : v;
  };
  function from(st, pk, p, up, g, ref, code) {
    const f = from1(st, pk, p, up, g, ref, code);
    if (HUNT && f && (p !== 'http' || f.enc)) HUNT.begin(f, st, pk, up, p);
    return f;
  }
  function from1(st, pk, p, up, g, ref, code) {
    // a body, by its headers. null: not a file. note: not a file either, but its text matters
    const ct = g('content-type') || '';
    const cd = g('content-disposition') || '';
    const f = open(st, pk, p, up, { ct, cd, enc: ENC(g('content-encoding')), ref, code });
    if ((up && /^application\/x-www-form-urlencoded/i.test(ct)) || /^application\/grpc/i.test(ct)) {
      return HUNT || (EAR && up && !/grpc/i.test(ct))
        ? { ...f, h: null, enc: HUNT ? f.enc : '', zip: f.enc, note: [] }
        : null;
    }
    if (up && /^multipart\/form-data/i.test(ct)) {
      f.form = [];
      f.enc = '';
    }
    const q = asked(ref);
    const k = q ? /[?&]uploadId=([^&]+)/.exec(q.url) : null;
    const n = k && /[?&]partNumber=(\d+)/.exec(q.url);
    if (up && k && q.me === 'POST' && !n) {
      const U = MANY.get('up ' + k[1]);
      if (U) for (const x of link(f)) U.f.net.add(x);
      return U ? { fin: U, form: [], wire: 0 } : null;
    }
    if (up && /^STREAMING-/i.test(g('x-amz-content-sha256') || '')) {
      f.aws = {
        l: '',
        left: 0,
        s: 0,
        n: /^\d+$/.test(g('x-amz-decoded-content-length') || '') ? +g('x-amz-decoded-content-length') : -1,
      };
    }
    if (up && n && q.me === 'PUT') {
      f.enc = '';
      f.ref = { me: 'PUT', url: q.url.split('?')[0], host: q.host, s3: 2 };
      return some(
        'up ' + k[1],
        f,
        +n[1],
        0,
        -1,
        ['content-length', 'x-amz-content-sha256', 'content-md5'].map((x) => g(x) || '').join(' '),
      );
    }
    const r = /^bytes (\d+)-(\d+)\/(\d+|\*)/.exec(g('content-range') || '');
    if (code === 206) {
      if (!r) f.part = [];
      else if (+r[1] || +r[2] + 1 !== +r[3]) {
        f.part = [+r[1]];
        if (+r[3] && !f.enc && q) {
          f.part = null;
          return some(
            [f.a, q.host || f.b, q.url, r[3], g('etag') || g('last-modified') || ''].join(' '),
            f,
            0,
            +r[1],
            +r[3],
            '',
          );
        }
      }
    }
    return f;
  }
  // the question of an answer
  const asked = (ref) =>
    !ref || !ref.C ? ref : ref.C && (ref.sid !== undefined ? ref.C.sid.get(ref.sid) : ref.C.asks[ref.n]);
  // what is asked with the signature of S3. The answers about a bucket are not files. s3: 2 is a program of the person that speaks S3, and 1 a link to an object, as pages have
  function ask(g, me, url, host) {
    const h = g('authorization') || '';
    const q = url.split('?')[1] || '';
    const obj = q.split('&').every((x) => !x || /^(x-amz-|x-id=|versionId=|response-|partNumber=|uploadId=)/i.test(x));
    return {
      me,
      url,
      host,
      s3: /\/s3\/aws4_request|^AWS [\w.-]+:/.test(h)
        ? obj
          ? 2
          : 3
        : /x-amz-credential=[^&]*(%2F|\/)s3(%2F|\/)aws4_request/i.test(q)
          ? me === 'PUT'
            ? 2
            : 1
          : 0,
    };
  }
  /* A file in pieces: an upload to S3, whose pieces have a number, or a download in ranges, as a reader of PDF, an updater or a client of S3 does. They come
       in any order, many at a time, over several connections, and one may be sent again. U: the file. n, pos: the piece and the place in it that come next.
       What is ahead of that waits. A piece takes the place of f in the body of its message */
  function some(key, f, n, at, all, sig) {
    let U = MANY.get(key);
    if (!U) {
      if (MANY.size >= 5000) enough(MANY.values().next().value, 0);
      f.net = new Set();
      f.nets = [];
      MANY.set(
        key,
        (U = {
          key,
          f,
          all,
          n: all < 0 ? 1 : 0,
          pos: 0,
          W: new Set(),
          got: 0,
          head: 0,
          torn: 0,
          over: 0,
          end: 0,
          done: new Map(),
          did: new Set(),
          sig: new Map(),
          far: Infinity,
        }),
      );
    }
    for (const x of link(f)) U.f.net.add(x);
    if (all < 0) {
      if (U.sig.has(n) && U.sig.get(n) !== sig) hole(U.f);
      U.sig.set(n, sig);
    }
    if (n === (all < 0 ? 1 : 0) && !at) U.head = 1;
    return { U, n, at, q: [], wire: 0, cut: 0, aws: f.aws };
  }
  function gave(A, b, o, e, pk) {
    const U = A.U;
    const at = A.at;
    A.at += e - o;
    if (U.end) return;
    upto(U.f, pk.i);
    U.got += e - o;
    if (U.over || U.did.has(A.n)) return;
    if (A.n === U.n && at <= U.pos && !A.q.length) {
      if (A.at > U.pos) {
        put(U.f, b, o + U.pos - at, e, pk);
        U.pos = A.at;
        if (U.pos >= U.far) flowU(U);
      }
    } else {
      A.q.push([at, b.slice(o, e), pk]);
      held += e - o;
      U.W.add(A);
      if (A.n === U.n) U.far = Math.min(U.far, A.q[0][0]);
      if (held > HELD) {
        dry(U);
        U.over = U.torn = 1;
        hole(U.f);
      }
    }
  }
  function flowU(U) {
    for (let go = 1; go;) {
      go = 0;
      U.far = Infinity;
      for (const A of U.W) {
        if (A.n !== U.n) continue;
        let i = 0;
        for (; i < A.q.length && A.q[i][0] <= U.pos; i++) {
          const [at, b, pk] = A.q[i];
          const z = at + b.length;
          held -= b.length;
          if (z > U.pos) {
            put(U.f, b, U.pos - at, b.length, pk);
            U.pos = z;
            go = 1;
          }
        }
        A.q.splice(0, i);
        if (!A.q.length) U.W.delete(A);
        else U.far = Math.min(U.far, A.q[0][0]);
      }
    }
  }
  const dry = (U) => {
    for (const A of U.W) {
      for (const x of A.q) held -= x[1].length;
      A.q = [];
    }
    U.W.clear();
  };
  const nextU = (U) => {
    while (U.done.get(U.n) === U.pos) {
      U.did.add(U.n++);
      U.pos = 0;
      flowU(U);
    }
  };
  function pieceEnd(A, whole) {
    const U = A.U;
    if (U.end) return;
    if (!whole || A.cut) U.torn = 1;
    else if (U.all < 0) {
      U.done.set(A.n, A.at);
      nextU(U);
    }
    if (U.all >= 0 && U.pos >= U.all) enough(U, 1);
  }
  // the end of an upload says which pieces make the file
  function sealed(U, L) {
    if (U.end) return;
    let ok = L.length > 0;
    for (const n of L) {
      if (U.did.has(n)) continue;
      if (U.pos) {
        ok = 0;
        break;
      }
      U.n = n;
      flowU(U);
      if (U.done.get(n) !== U.pos) {
        ok = 0;
        break;
      }
      U.did.add(n);
      U.pos = 0;
    }
    if (L.length !== U.did.size) ok = 0;
    if (!ok) U.torn = 1;
    enough(U, ok);
  }
  function enough(U, whole) {
    U.end = 1;
    MANY.delete(U.key);
    dry(U);
    const f = U.f;
    if (whole && !f.cut) return shut(f, 1);
    f.size = U.all >= 0 ? (U.torn ? U.all : Math.min(U.got, U.all)) : U.got;
    if (!U.got) return;
    f.wire = f.wire || 1;
    if (U.torn || f.cut) return shut(f, 0);
    f.part = [U.head ? 0 : 1];
    shut(f, 1);
  }
  // the way S3 sends what is signed as it goes: pieces with their size, inside the body
  function unframe(f, b, o, e, pk) {
    const w = f.wire + e - o;
    const x = f.aws;
    while (o < e && x.s < 3) {
      if (x.s === 1) {
        const n = Math.min(x.left, e - o);
        body(f, b, o, o + n, pk);
        o += n;
        if (!(x.left -= n)) x.s = 2;
        continue;
      }
      const c = b[o++];
      if (c !== 10) {
        if (x.l.length < 2000) x.l += String.fromCharCode(c);
        continue;
      }
      const l = x.l.trim();
      x.l = '';
      if (x.s === 2) {
        x.s = l ? 4 : 0;
        continue;
      }
      const m = /^([0-9a-f]{1,8})(;.*)?$/i.exec(l);
      if (!m) {
        x.s = 4;
        break;
      }
      x.left = parseInt(m[1], 16);
      x.s = x.left ? 1 : 3;
    }
    f.wire = w;
  }
  const link = (f) => [f.a + ':' + f.ap + '>' + f.b + ':' + f.port, f.b + ':' + f.port + '>' + f.a + ':' + f.ap];
  function add(f, b, o, e, pk) {
    if (f) {
      if (f.aws) {
        unframe(f, b, o, e, pk);
      } else {
        body(f, b, o, e, pk);
      }
    }
  }
  function body(f, b, o, e, pk) {
    if (f.hx && !f.enc) HUNT.body(f, b, o, e, pk);
    if (f.note && !f.enc) {
      f.wire += e - o;
      if (EAR && f.wire <= HEAD1) f.note.push(b.slice(o, e));
      return;
    }
    if (f.U) {
      f.wire += e - o;
      if (!f.cut) gave(f, b, o, e, pk);
      return;
    }
    if (f.form) {
      f.wire += e - o;
      upto(f, pk.i);
      if (f.wire <= MAIL) f.form.push(b.slice(o, e));
      return;
    }
    put(f, b, o, e, pk);
  }
  // a form with files: each one is a file of its own
  function done(st, f, whole, pk) {
    if (!f) return;
    if (f.hx && !f.enc) HUNT.end(f);
    if (f.note && !f.enc) {
      if (EAR && whole && !f.cut && !f.zip && f.wire <= HEAD1) {
        EAR.form(f, query(latin(cat(...f.note), 0, f.wire)), 'form');
      }
      return;
    }
    if (f.aws && (f.aws.s !== 3 || (f.aws.n >= 0 && f.aws.n !== (f.U ? f.at : f.size || 0) && !f.enc))) whole = 0;
    if (pk) upto(f.U ? f.U.f : f.fin ? f.fin.f : f, pk.i);
    if (f.U) return pieceEnd(f, whole);
    if (f.fin) {
      const t = whole && f.wire <= MAIL ? latin(cat(...f.form), 0, f.wire) : '';
      return sealed(
        f.fin,
        [...t.matchAll(/<PartNumber>\s*(\d+)/g)].map((x) => +x[1]),
      );
    }
    if (!f.form) return shut(f, whole);
    if (f.wire > MAIL) return;
    const b = cat(...f.form);
    each(b, 0, b.length, new Map([['content-type', f.ct]]), f, whole);
  }
  // lost: where, in b, the capture lost something. Only the attachment that it touches is incomplete
  function each(b, s, e, head, f, whole, lost) {
    const see = (nm, ct, u, a, z) => {
      const x = {
        ...f,
        key: f.key + '.' + (f.k = (f.k || 0) + 1),
        form: null,
        nm,
        ct,
        cd: 'attachment',
        enc: '',
        size: 0,
        wire: 0,
        head: null,
        h: HUNT ? null : Hash.sha256(),
        crc: -1,
        cut: 0,
        shut: 0,
        out: null,
        pic: undefined,
        hx: null,
      };
      if (want && want.has(x.key)) x.out = sink();
      x.wire = u.length;
      take(x, u, 0, u.length);
      shut(x, whole && !see.end && !(lost && lost.some((i) => i >= a && i <= z)));
    };
    if (f.form && EAR) {
      const F = [];
      see.field = (k, u) => {
        if (u.length <= 500) F.push([k, charset(u, '')]);
      };
      mime(b, s, e, see, 0, head);
      if (whole) EAR.form(f, F, 'form');
      return;
    }
    mime(b, s, e, see, 0, head);
  }
  function http1(st, x, b, o, e, pk) {
    const C = room(st);
    while (o < e) {
      switch (x.s) {
        case OFF:
          return;
        case LOST:
          if (!isHttp(b, o, e)) return;
          x.s = H1;
          x.h = null;
          break;
        case H1: {
          if (!x.h) {
            while (o < e && (b[o] === 13 || b[o] === 10)) o++;
            if (o >= e) return;
            if (!isHttp(b, o, e)) {
              x.s = LOST;
              C.loose = 1;
              return;
            }
          }
          const was = x.h ? x.h.length : 0;
          x.h = grown(x.h, b, o, e);
          const z = seek(x.h, Math.max(0, was - 3), x.h.length, '\r\n\r\n');
          if (z < 0) {
            if (x.h.length > HEAD1) {
              x.s = LOST;
              x.h = null;
              C.loose = 1;
            }
            return;
          }
          const t = u8text(x.h, 0, z);
          const k = t.indexOf('\r\n');
          const line = k < 0 ? t : t.slice(0, k);
          const H = pairs(k < 0 ? '' : t.slice(k + 2));
          const g = (n) => H.get(n);
          const m = /^HTTP\/1\.\d (\d{3})/.exec(line);
          const q = /^([A-Z]+) (\S+)/.exec(line);
          o += z + 4 - was;
          x.h = null;
          x.f = null;
          if (!m && !q) {
            x.s = LOST;
            break;
          }
          const te = /chunked/i.test(g('transfer-encoding') || '');
          const cl = /^\d+$/.test(g('content-length') || '') ? +g('content-length') : -1;
          let none = 0;
          let code = 0;
          let ref;
          if (q) {
            ref = ask(g, q[1], q[2], g('host') || '');
            if (EAR) {
              EAR.ask(ref, g, pk, st, 'http');
              if (C.soon && C.soon.has(C.asks.length)) EAR.code(ref, C.soon.get(C.asks.length));
            }
            C.asks.push(ref);
            if (q[1] === 'CONNECT') {
              x.s = OFF;
              return;
            }
            none = !te && cl <= 0;
          } else {
            code = +m[1];
            if (code === 101) {
              x.s = OFF;
              return;
            }
            if (code < 200) break;
            ref = C.n++;
            if (C.loose) {
              ref = C.asks.length - 1;
              if (ref === C.used) ref = -1;
              else C.used = ref;
            }
            const a = C.asks[ref];
            if (EAR && ref >= 0) {
              if (a) EAR.code(a, code);
              else if (!C.loose) (C.soon = C.soon || new Map()).set(ref, code);
            }
            if (a && a.me === 'CONNECT' && code < 300) {
              x.s = OFF;
              return;
            }
            none = code === 204 || code === 304 || (cl === 0 && !te) || (a && a.me === 'HEAD');
          }
          if (none) break;
          x.f = from(st, pk, 'http', q ? 1 : 0, g, q ? ref : { C, n: ref }, code);
          if (te && HUNT && x.f && !x.f.hx) {
            HUNT.begin(x.f, st, pk, q ? 1 : 0, 'http');
            x.f.hx.seam = 1;
          }
          if (te) x.s = SIZE;
          else if (cl > 0) {
            x.s = BODY;
            x.left = cl;
          } else x.s = REST;
          x.l = '';
          break;
        }
        case BODY: {
          const n = Math.min(x.left, e - o);
          add(x.f, b, o, o + n, pk);
          o += n;
          if (!(x.left -= n)) {
            if (x.ch) {
              x.s = CEND;
              x.l = '';
            } else {
              done(st, x.f, 1, pk);
              x.f = null;
              x.s = H1;
            }
          }
          break;
        }
        case SIZE:
        case CEND:
        case TRAIL: {
          const c = b[o++];
          if (c !== 10) {
            if (x.l.length < HEAD1) x.l += String.fromCharCode(c);
            break;
          }
          const l = x.l.replace(/\r$/, '');
          x.l = '';
          if (x.s === CEND) {
            x.ch = 0;
            if (l) {
              hole(x.f);
              done(st, x.f, 0, pk);
              x.f = null;
              x.s = LOST;
              return;
            }
            x.s = SIZE;
          } else if (x.s === SIZE) {
            const n = /^\s*([0-9a-f]{1,8})\s*(;.*)?$/i.exec(l);
            if (!n) {
              done(st, x.f, 0, pk);
              x.f = null;
              x.s = LOST;
              return;
            }
            x.left = parseInt(n[1], 16);
            if (x.f && x.f.hx && x.f.hx.seam) HUNT.seam(x.f);
            if (x.left) {
              x.ch = 1;
              x.s = BODY;
            } else x.s = TRAIL;
          } else if (!l) {
            done(st, x.f, 1, pk);
            x.f = null;
            x.s = H1;
          }
          break;
        }
        case REST:
          add(x.f, b, o, e, pk);
          return;
      }
    }
  }
  function lost1(st, x, n) {
    if (x.s === OFF) return;
    if (x.s === BODY && (n < x.left || (n === x.left && !x.ch))) {
      hole(x.f);
      if (x.f && x.f.form) x.f.wire = MAIL + 1;
      x.left -= n;
      if (!x.left) {
        done(st, x.f, 0);
        x.f = null;
        x.s = H1;
      }
      return;
    }
    if (x.s === REST) {
      hole(x.f);
      return;
    }
    room(st).loose = 1;
    if (x.f) done(st, x.f, 0);
    x.f = null;
    x.ch = 0;
    x.h = null;
    x.s = LOST;
  }

  /* HTTP/2: every stream has its own body. x.s: bytes to skip of the greeting */
  function http2(st, x, b, o, e, pk) {
    const C = room(st);
    while (o < e && !x.off) {
      if (x.pre) {
        const n = Math.min(x.pre, e - o);
        x.pre -= n;
        o += n;
        continue;
      }
      if (!x.fr) {
        const n = Math.min(9 - (x.h ? x.h.length : 0), e - o);
        x.h = grown(x.h, b, o, o + n);
        o += n;
        if (x.h.length < 9) return;
        const h = x.h;
        const l = u24(h, 0);
        const t = h[3];
        x.h = null;
        if (t > 32 || l > 1 << 24 || (t !== 0 && l > 1 << 20)) {
          x.off = 1;
          return gone(st, x);
        }
        x.fr = { t, fl: h[4], sid: u32(h, 5) & 0x7fffffff, left: l, pad: 0, b: null };
        if (t === 0 && !(h[4] & 8)) x.fr.go = 1;
      }
      const F = x.fr;
      let n = Math.min(F.left, e - o);
      if (F.t === 0) {
        if (!F.go && n) {
          F.pad = b[o++];
          F.left--;
          n--;
          F.go = 1;
        }
        const m = Math.min(n, Math.max(0, F.left - F.pad));
        if (m) add(x.at.get(F.sid), b, o, o + m, pk);
        o += n;
        F.left -= n;
      } else if (F.t === 1 || F.t === 9 || F.t === 5 || F.t === 3) {
        if (n) F.b = grown(F.b, b, o, o + n);
        o += n;
        F.left -= n;
      } else {
        o += n;
        F.left -= n;
      }
      if (F.left) return;
      x.fr = null;
      const close = (whole) => {
        const f = x.at.get(F.sid);
        if (!f) return;
        x.at.delete(F.sid);
        done(st, f, whole && (f.cl < 0 || f.cl === undefined || f.wire === f.cl), pk);
      };
      if (F.t === 3) close(0);
      if (F.t === 0 && F.fl & 1) close(1);
      if (F.t === 1 || F.t === 9 || F.t === 5) {
        let p = 0;
        let z = F.b ? F.b.length : 0;
        if (F.t !== 9) {
          if (F.fl & 8) {
            z -= F.b[0];
            p++;
          }
          if (F.t === 1 && F.fl & 32) p += 5;
          if (F.t === 5) p += 4;
          x.hb = null;
          x.end = F.t === 1 && F.fl & 1;
          x.push = F.t === 5;
        }
        if (z > p) x.hb = grown(x.hb, F.b, p, z);
        if (!(F.fl & 4)) continue;
        const hb = x.hb || new Uint8Array(0);
        x.hb = null;
        const hs = hpack(x.hk, hb, 0, hb.length);
        if (x.hk.bad) {
          x.off = 1;
          return gone(st, x);
        }
        if (HUNT) HUNT.heads(st, hs, pk);
        if (x.push) continue;
        const g = (k) => (hs.find((y) => y[0] === k) || [])[1];
        const me = g(':method');
        const code = +g(':status') || 0;
        if (me) {
          const r = ask(g, me, g(':path') || '/', g(':authority') || g('host') || '');
          if (EAR) EAR.ask(r, g, pk, st, 'h2');
          C.sid.set(F.sid, r);
        } else if (EAR && code >= 200) EAR.code(C.sid.get(F.sid), code);
        if ((me || code >= 200) && !x.end) {
          const f = from(st, pk, 'h2', me ? 1 : 0, g, me ? C.sid.get(F.sid) : { C, sid: F.sid }, code);
          if (f) {
            const l = g('content-length');
            f.cl = /^\d+$/.test(l || '') ? f.wire + +l : -1;
            x.at.set(F.sid, f);
          }
        }
        if (x.end) close(1);
      }
    }
  }
  function gone(st, x) {
    for (const f of x.at.values()) done(st, f, 0);
    x.at.clear();
  }
  function lost2(st, x, n) {
    const F = x.fr;
    if (F && F.t === 0 && F.go && n <= F.left - F.pad && !x.pre) {
      const f = x.at.get(F.sid);
      hole(f);
      if (f && f.form) f.wire = MAIL + 1;
      F.left -= n;
      if (!F.left) {
        x.fr = null;
        if (F.fl & 1 && f) {
          x.at.delete(F.sid);
          done(st, f, 0);
        }
      }
      return;
    }
    x.off = 1;
    gone(st, x);
  }

  /* HTTP/3 (quic.js), where the headers can come after the body that they describe: until then the body waits. S: a stream, N: its connection */
  const h3at = (N, S, pk) => ({ dec: 1, key: pk.i + 'q' + S.id + (S.d ? 'b' : 'a') });
  const h3cut = (f) => {
    hole(f);
    if (f && f.form) f.wire = MAIL + 1;
  };
  function h3head(N, S, L, pk) {
    const C = N.fc || (N.fc = { sid: new Map() });
    const g = (k) => (L.find((y) => y[0] === k) || [])[1];
    const me = g(':method');
    const code = +g(':status') || 0;
    if (HUNT) HUNT.heads({ dec: 1 }, L, pk);
    if (me) {
      const r = ask(g, me, g(':path') || '/', g(':authority') || g('host') || '');
      if (EAR) {
        EAR.ask(r, g, pk, { dec: 1 }, 'h3');
        if (C.soon && C.soon.has(S.id)) EAR.code(r, C.soon.get(S.id));
      }
      C.sid.set(S.id, r);
    } else if (EAR && code >= 200) {
      const r = C.sid.get(S.id);
      if (r) EAR.code(r, code);
      else (C.soon = C.soon || new Map()).set(S.id, code);
    }
    if (!S.fl && ((me && me !== 'CONNECT') || code >= 200)) {
      const f = (S.fl = from(h3at(N, S, pk), pk, 'h3', me ? 1 : 0, g, me ? C.sid.get(S.id) : { C, sid: S.id }, code));
      if (f) {
        const l = g('content-length');
        f.cl = /^\d+$/.test(l || '') ? f.wire + +l : -1;
        if (f.U) f.U.f.nets.push(N.net);
        else f.net = N.net;
      } else S.fl = 0;
    }
    if (S.fl === undefined) return;
    const w = S.fw;
    S.fw = null;
    if (w) {
      for (const [x, q] of w) {
        if (x) add(S.fl, x, 0, x.length, q);
        else h3cut(S.fl);
      }
    }
    if (S.fe !== undefined) h3end(S, S.fe);
  }
  function h3body(S, x, pk) {
    if (S.fl !== undefined) {
      if (S.fl) add(S.fl, x, 0, x.length, pk);
      return;
    }
    S.fb = (S.fb || 0) + x.length;
    if (S.fb > POOL / 4) {
      if (S.fw) S.fw = [[null]];
      return;
    }
    (S.fw = S.fw || []).push([x.slice(), pk]);
  }
  function h3hole(S) {
    if (S.fl !== undefined) h3cut(S.fl);
    else (S.fw = S.fw || []).push([null]);
  }
  function h3end(S, whole) {
    if (S.fl === undefined) {
      S.fe = whole;
      return;
    }
    const f = S.fl;
    S.fl = 0;
    if (f) done(null, f, f.cl >= 0 ? f.wire === f.cl : whole);
  }

  /* FTP: the conversation says the name and the door, and each file has a connection of its own */
  function ftp(st, x, line, pk) {
    const C = room(st);
    const srv = st.sp === 21;
    const door = (ip, p, cl) => {
      const d = (C.d = {
        nm: '',
        up: 0,
        list: 0,
        cl,
        ctl: [pk.src + ':' + pk.sp + '>' + pk.dst + ':' + pk.dp, pk.dst + ':' + pk.dp + '>' + pk.src + ':' + pk.sp],
      });
      for (const a of new Set([ip, pk.src])) FTP.set(a + ':' + p, d);
    };
    let m;
    if (srv) {
      if ((m = /^227 .*?(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)/.exec(line))) {
        door(m.slice(1, 5).join('.'), +m[5] * 256 + +m[6], pk.dst);
      } else if ((m = /^229 .*\(\|\|\|(\d+)\|\)/.exec(line))) door(pk.src, +m[1], pk.dst);
      return;
    }
    if ((m = /^PORT (\d+),(\d+),(\d+),(\d+),(\d+),(\d+)/i.exec(line))) {
      door(m.slice(1, 5).join('.'), +m[5] * 256 + +m[6], pk.src);
    } else if ((m = /^EPRT \|\d\|([^|]+)\|(\d+)\|/i.exec(line))) door(m[1], +m[2], pk.src);
    else if (C.d && (m = /^(RETR|STOR|STOU|APPE)(?: (.*))?$/i.exec(line))) {
      C.d.nm = m[2] || '';
      C.d.up = /^RETR/i.test(m[1]) ? 0 : 1;
    } else if (C.d && /^(LIST|NLST|MLSD)\b/i.test(line)) C.d.list = 1;
  }
  /* SMTP: the message goes after DATA, or in pieces with their size (BDAT) */
  function mail(st, x, b, o, e, pk) {
    const C = room(st);
    const srv = st.sp === 25 || st.sp === 587;
    while (o < e) {
      if (x.left) {
        const n = Math.min(x.left, e - o);
        if (x.m) x.m.push(b.slice(o, o + n));
        x.n += n;
        if (x.n > MAIL) x.m = null;
        o += n;
        if (!(x.left -= n) && x.last) sent(st, x, pk);
        continue;
      }
      if (x.data && !srv) {
        if (C.no) {
          x.data = 0;
          continue;
        }
        if (x.lost && C.fin) {
          sent(st, x, pk);
          continue;
        }
        o = dotted(x, b, o, e);
        if (o < 0) return;
        sent(st, x, pk);
        continue;
      }
      const c = b[o++];
      if (c !== 10) {
        if (x.l.length < 2000) x.l += String.fromCharCode(c);
        if (x.l.length === 1 && c === 22) {
          x.off = 1;
          return;
        }
        continue;
      }
      const l = x.l.replace(/\r$/, '');
      x.l = '';
      if (srv) {
        const k = +l.slice(0, 3);
        C.fin = k !== 354;
        if (C.out && C.out.length && k !== 354 && k && l[3] !== '-') {
          const M = C.out.shift();
          M.code = k;
          M.ans = l.slice(4, 204);
        }
        if (k === 354) C.no = 0;
        else if (k >= 400 && C.ask) {
          C.no = 1;
        }
        if (l[3] !== '-') C.ask = 0;
        continue;
      }
      const m = /^BDAT (\d+)( LAST)?/i.exec(l);
      if (m) {
        if (!x.m || x.dots !== 0) {
          x.m = [];
          x.n = 0;
          x.dots = 0;
          x.lost = null;
        }
        x.left = +m[1];
        x.last = !!m[2];
        if (!x.left && x.last) sent(st, x, pk);
      } else if (/^DATA\s*$/i.test(l)) {
        x.data = 1;
        x.m = [];
        x.n = 0;
        x.tl = x.lost = null;
        C.no = C.fin = 0;
        x.dots = 1;
        C.ask = 1;
      } else if (/^MAIL FROM:\s*<([^>]*)>/i.test(l)) {
        x.who = /<([^>]*)>/.exec(l)[1];
        x.rc = [];
      } else if (/^RCPT TO:\s*<([^>]*)>/i.test(l)) {
        if (x.rc && x.rc.length < 200) x.rc.push(/<([^>]*)>/.exec(l)[1].slice(0, 200));
      } else if (/^RSET/i.test(l)) x.m = null;
    }
  }
  // text that ends in a line with only a dot. Answers where it ended, or -1 when it goes on
  function dotted(x, b, o, e) {
    const old = x.tl || new Uint8Array(0);
    const w = grown(old, b, o, e);
    if (!x.n && w[0] === 46 && (w.length < 3 || w[1] === 13)) {
      if (w.length < 3) {
        x.tl = w;
        return -1;
      }
      x.tl = null;
      x.dots = 1;
      return o + 3 - old.length;
    }
    const z = seek(w, 0, w.length, '\r\n.\r\n');
    if (z < 0) {
      const n = w.length - Math.min(4, w.length);
      if (x.m && n) x.m.push(w.slice(0, n));
      x.n += n;
      if (x.n > MAIL) x.m = null;
      x.tl = w.slice(n);
      return -1;
    }
    if (x.m) x.m.push(w.slice(0, z + 2));
    x.n += z + 2;
    x.tl = null;
    x.dots = 1;
    return o + z + 5 - old.length;
  }
  function sent(st, x, pk) {
    x.data = 0;
    x.last = 0;
    const m = x.m;
    const lost = x.lost;
    x.m = x.lost = null;
    if (!m || !m.length) return;
    const M = letter(st, pk, 'smtp', 1, x.dots ? undot(m, lost) : cat(...m), x.who, lost);
    const C = room(st);
    if (M) {
      if (!M.rcpt.length) M.rcpt = x.rc || [];
      if (M.n === 1) (C.out = C.out || []).push(M);
    }
  }
  function undot(m, lost) {
    const b = cat(...m);
    const r = new Uint8Array(b.length);
    let n = 0;
    let k = 0;
    for (let i = 0; i <= b.length; i++) {
      while (lost && lost[k] === i) lost[k++] = n;
      if (i === b.length) break;
      if (b[i] === 46 && (i === 0 || b[i - 1] === 10) && b[i + 1] === 46) continue;
      r[n++] = b[i];
    }
    return r.subarray(0, n);
  }
  // something of a message was lost: the place is kept, and the rest goes on. stop: nothing more of it is coming
  function rip(x) {
    if (!x.m) return;
    if (x.tl) {
      x.m.push(x.tl);
      x.n += x.tl.length;
      x.tl = null;
    }
    (x.lost = x.lost || []).push(x.n);
    if (!x.n) x.m = null;
  }
  function stop(st, x) {
    if (x.k === 'imap') {
      if (x.left && x.m && x.n) lit(st, x, 1);
      return;
    }
    if ((!x.data && !x.left) || !x.m || !x.pk) return;
    rip(x);
    if (x.k === 'pop') popped(st, x, x.pk);
    else sent(st, x, x.pk);
  }
  // the attachments of one message
  function letter(st, pk, p, up, b, who, lost) {
    const h = seek(b, 0, Math.min(b.length, HEAD1), '\r\n\r\n');
    const g = h > 0 ? pairs(u8text(b, 0, h)) : new Map();
    const from = g.get('from') || '';
    const f = open(st, pk, p, up, {
      ref: null,
      mail: 1,
      host: who || (/<([^>]*)>/.exec(from) || ['', from])[1].slice(0, 200),
      url: words(g.get('subject') || '').slice(0, 200),
    });
    const M = EAR ? EAR.letter(f, b, g, who, lost) : null;
    if (HUNT) HUNT.letter(b, g, pk, st);
    each(b, 0, b.length, null, f, 1, lost);
    return M;
  }

  /* POP3: after an answer that is not one line alone comes a list or a message, and only a message has headers */
  function pop(st, x, b, o, e, pk) {
    const C = room(st);
    while (o < e) {
      if (x.more) {
        if (b[o] === 43 || b[o] === 45) {
          x.more = 0;
          continue;
        }
        x.more = 0;
        x.data = 1;
        x.m = [];
        x.n = 0;
        x.tl = x.lost = null;
        x.top = C.cmd === 'TOP';
        x.no = C.said;
      }
      if (x.data) {
        if (x.lost && C.said !== x.no) {
          popped(st, x, pk);
          continue;
        }
        o = dotted(x, b, o, e);
        if (o < 0) return;
        popped(st, x, pk);
        continue;
      }
      const c = b[o++];
      if (c !== 10) {
        if (x.l.length < 2000) x.l += String.fromCharCode(c);
        if (x.l.length === 1 && c === 22) {
          x.off = 1;
          return;
        }
        continue;
      }
      const l = x.l;
      x.l = '';
      if (st.sp !== 110) {
        C.cmd = l.trim().split(' ')[0].toUpperCase();
        C.said = (C.said || 0) + 1;
      } else if (/^\+OK/.test(l)) x.more = 1;
    }
  }
  function popped(st, x, pk) {
    const m = x.m;
    const lost = x.lost;
    x.data = 0;
    x.m = x.lost = null;
    if (m && m.length && !x.top) letter(st, pk, 'pop3', 0, undot(m, lost), '', lost);
  }
  /* IMAP: whole messages, or only the part of the attachment, whose name is in the structure that was asked for before. Both can come in pieces */
  function imap(st, x, b, o, e, pk) {
    const C = room(st);
    if (!C.im) C.im = { at: new Map(), got: new Map() };
    while (o < e) {
      if (C.off) {
        x.off = 1;
        return;
      }
      if (x.left) {
        const n = Math.min(x.left, e - o);
        if (x.m) x.m.push(b.slice(o, o + n));
        x.n += n;
        o += n;
        if (!(x.left -= n)) lit(st, x);
        continue;
      }
      const c = b[o++];
      if (c !== 10) {
        if (x.l.length < HEAD1 * 8) x.l += String.fromCharCode(c);
        if (x.l.length === 1 && !x.t && c === 22) {
          x.off = 1;
          return;
        }
        continue;
      }
      const l = x.l.replace(/\r$/, '');
      const z = /[{](\d{1,10})\+?[}]$/.exec(l);
      x.l = '';
      if (z && x.lit.length < 500) {
        x.t += l.slice(0, z.index).replace(/[\x01\x02]/g, '');
        x.left = +z[1];
        x.m = x.left <= MAIL ? [] : null;
        x.n = 0;
        x.lost = null;
        if (!x.left) x.t += '""';
        continue;
      }
      said(st, x, x.t + l.replace(/[\x01\x02]/g, ''), pk);
    }
  }
  // the end of a literal. over: and of the answer, because the capture lost what came next
  function lit(st, x, over) {
    const y = x.m ? cat(...x.m) : null;
    if (y && (x.lost || over)) y.lost = [...(x.lost || []), ...(over ? [y.length] : [])];
    x.t += '\x01' + x.lit.length + '\x02';
    x.lit.push(y);
    x.m = x.lost = null;
    if (over) {
      x.left = 0;
      said(st, x, x.t + ')', x.pk);
    }
  }
  function said(st, x, t, pk) {
    const C = room(st);
    const lit = x.lit;
    x.t = '';
    x.lit = [];
    if (st.sp === 143) {
      if (C.z && /^\S+ OK/i.test(t) && t[0] !== '*') C.off = 1;
      if (/^\* \d+ FETCH /i.test(t)) fetched(st, C.im, t, lit, pk);
    } else if (/^\S+ COMPRESS /i.test(t)) C.z = 1;
    else if (/^\S+ (SELECT|EXAMINE) /i.test(t)) C.im.box = t.replace(/^\S+ \S+ /, '').slice(0, 200) + ' ';
    else if (/^\S+ APPEND /i.test(t) && lit.length && lit[lit.length - 1]) {
      letter(st, pk, 'imap', 1, lit[lit.length - 1], '', lit[lit.length - 1].lost);
    }
  }
  // the answer as lists inside lists. A literal is the bytes themselves
  function lists(s, lit) {
    let i = 0;
    const go = (d) => {
      const r = [];
      while (i < s.length && r.length < 5000) {
        const c = s[i];
        if (c === ' ') {
          i++;
          continue;
        }
        if (c === ')') {
          i++;
          return r;
        }
        if (c === '(') {
          i++;
          r.push(d < 40 ? go(d + 1) : []);
          continue;
        }
        if (c === '"') {
          let v = '';
          i++;
          while (i < s.length && s[i] !== '"') {
            if (s[i] === '\\') i++;
            v += s[i++] || '';
          }
          i++;
          r.push(v);
          continue;
        }
        if (c === '\x01') {
          const z = s.indexOf('\x02', i);
          r.push(lit[+s.slice(i + 1, z)] || null);
          i = z + 1;
          continue;
        }
        let v = '';
        let q = 0;
        while (i < s.length && (q || !' ()"\x01'.includes(s[i]))) {
          if (s[i] === '[') q = 1;
          else if (s[i] === ']') q = 0;
          v += s[i++];
        }
        if (!v) i++;
        r.push(v === 'NIL' ? '' : v);
      }
      return r;
    };
    return go(0);
  }
  const str = (v) => (typeof v === 'string' ? v : v instanceof Uint8Array ? u8text(v, 0, v.length) : '');
  const plist = (L) =>
    Array.isArray(L)
      ? L.reduce(
          (s, k, i) => (i & 1 ? s : s + ';' + str(k) + '="' + str(L[i + 1]).replace(/(["\\])/g, '\\$1') + '"'),
          '',
        )
      : '';
  function parts(n, at, M) {
    if (!Array.isArray(n) || at.length > 40) return;
    const p = at ? at + '.' : '';
    if (Array.isArray(n[0])) {
      for (let i = 0; Array.isArray(n[i]); i++) parts(n[i], p + (i + 1), M);
      return;
    }
    const d = n.find((v, i) => i > 6 && Array.isArray(v) && /^(attachment|inline)$/i.test(str(v[0])));
    const me = at || '1';
    const ct = (str(n[0]) + '/' + str(n[1])).toLowerCase();
    M.set(me, {
      nm: param(d ? plist(d[1]) : '', 'filename') || param(plist(n[2]), 'name'),
      ct,
      cs: param(plist(n[2]), 'charset'),
      enc: str(n[5]).toLowerCase(),
      n: +str(n[6]) || -1,
    });
    if (ct === 'message/rfc822' && Array.isArray(n[8])) parts(n[8], Array.isArray(n[8][0]) ? me : me + '.1', M);
  }
  function fetched(st, I, t, lit, pk) {
    const no = /^\* (\d+)/.exec(t)[1];
    const L = lists(t.slice(t.indexOf('(') + 1), lit);
    const kv = [];
    for (let i = 0; i + 1 < L.length; i += 2) kv.push([str(L[i]).toUpperCase(), L[i + 1]]);
    const u = kv.find((y) => y[0] === 'UID');
    const id = (I.box || '') + (u ? 'u' + str(u[1]) : 'n' + no);
    let A = I.at.get(id);
    if (!A) {
      if (I.at.size > 5000) I.at.clear();
      I.at.set(id, (A = { M: new Map(), n: -1 }));
    }
    for (const [k, v] of kv) {
      if ((k === 'BODYSTRUCTURE' || k === 'BODY') && Array.isArray(v) && (k === 'BODYSTRUCTURE' || !A.M.size)) {
        parts(v, '', A.M);
      } else if (k === 'RFC822.SIZE') A.n = +str(v);
      else if (EAR && /^(BODY\[HEADER|RFC822\.HEADER)/.test(k) && v) {
        const g = pairs(str(v));
        if (A.g) for (const [a, b] of A.g) if (!g.has(a)) g.set(a, b);
        A.g = g;
        if (A.ml) EAR.heads(A.ml, g);
      } else if (EAR && k === 'ENVELOPE' && Array.isArray(v) && !A.g) {
        const p = (L) =>
          Array.isArray(L)
            ? L.map((a) =>
                Array.isArray(a)
                  ? (str(a[0]) ? '"' + str(a[0]) + '" ' : '') + '<' + str(a[2]) + '@' + str(a[3]) + '>'
                  : '',
              ).join(', ')
            : '';
        A.g = new Map([
          ['date', str(v[0])],
          ['subject', str(v[1])],
          ['from', p(v[2])],
          ['reply-to', p(v[4])],
          ['to', p(v[5])],
          ['cc', p(v[6])],
          ['message-id', str(v[9])],
        ]);
        if (A.ml) EAR.heads(A.ml, A.g);
      }
      const h = /^BODY\[([\d.]+)\.MIME\]$/.exec(k);
      if (h && !(A.M.get(h[1]) || {}).nm) {
        const g = pairs(str(v));
        const ct = g.get('content-type') || '';
        A.M.set(h[1], {
          nm: param(g.get('content-disposition') || '', 'filename') || param(ct, 'name'),
          ct: ct.split(';')[0],
          enc: (g.get('content-transfer-encoding') || '').toLowerCase().trim(),
          n: -1,
        });
      }
    }
    for (const [k, v] of kv) {
      const m = /^(?:BODY\[([\d.]*)\]|(BINARY)\[([\d.]+)\]|RFC822)(?:<(\d+)>)?$/.exec(k);
      if (!m || !v || Array.isArray(v)) continue;
      const y = typeof v === 'string' ? Uint8Array.from(v, (c) => c.charCodeAt(0)) : v;
      const sec = m[1] || m[3] || '';
      const a = sec ? A.M.get(sec) : null;
      const read = sec && !(a && a.nm) && (HUNT || (EAR && (a ? /^text\/(plain|html)$/.test(a.ct) : sec === '1')));
      if (sec && !(a && a.nm) && !read) continue;
      const w = {
        st,
        pk,
        sec,
        A,
        read,
        a: a || { enc: '', ct: 'text/plain', nm: '', n: -1 },
        bin: !!m[2],
        all: sec ? (m[2] || !a ? -1 : a.n) : A.n,
      };
      if (m[4] === undefined) {
        taken(w, y);
        continue;
      }
      const key = id + ' ' + sec;
      const at = +m[4];
      let P = I.got.get(key);
      if (!at) {
        if (P) taken(P, cat(...P.l), 1);
        I.got.set(key, (P = { ...w, l: [], k: 0, lost: 0 }));
      }
      if (!P || P.k !== at || P.k + y.length > MAIL) continue;
      P.l.push(y);
      P.k += y.length;
      if (y.lost) P.lost = 1;
      P.pk = pk;
      if (P.all > 0 && P.k >= P.all) {
        I.got.delete(key);
        taken(P, cat(...P.l));
      }
    }
  }
  // A text of the message is not a file, and takes no number.
  // late: nothing says that it is whole. A message with parts says by itself where each one ends
  function taken(w, b, late) {
    const lost = b.lost || (w.lost && [0, b.length]);
    if (!w.sec) return void letter(w.st, w.pk, 'imap', 0, b, '', lost);
    const a = w.a;
    const u = w.bin
      ? b
      : a.enc === 'base64'
        ? unb64(b, 0, b.length)
        : a.enc === 'quoted-printable'
          ? unqp(b, 0, b.length)
          : b;
    if (HUNT && u !== b) HUNT.whole(u, w.pk, w.st, 'mail');
    if (w.read && !EAR) return;
    const was = [last, open.n];
    const f = open(w.st, w.pk, 'imap', 0, { ref: null, mail: 1, nm: a.nm, ct: a.ct });
    if (w.read) {
      [last, open.n] = was;
      f.key += '~' + w.sec;
    }
    if (EAR) {
      const M = EAR.partial(w.A, f);
      if (M) {
        f.ml = M;
        if (lost) M.st = 'cut';
        if (w.read) {
          if (!M.secs) M.secs = new Set();
          if (!M.secs.has(w.sec) && !(late && w.all !== b.length && w.all > 0 && !b.length)) {
            M.secs.add(w.sec);
            M.size += u.length;
            EAR.text(M, a.ct, u, a.cs);
          }
        }
      }
    }
    if (w.read) return;
    if (late && w.all !== b.length) f.part = [];
    put(f, u, 0, u.length, w.pk);
    if (lost) hole(f);
    shut(f, 1);
  }

  /* TFTP: the name goes to port 69, and the blocks come from another one. A block shorter than the others is the last */
  const TF = new Map();
  const tfEnd = (t, whole) => {
    if (t.f) {
      if (!whole) hole(t.f);
      shut(t.f, whole);
      t.f = null;
    }
    t.end = 1;
    t.h.clear();
  };
  function udp(pk, b, o, e) {
    const op = e - o < 4 || b[o] ? 0 : b[o + 1];
    const me = pk.src + ':' + pk.sp;
    const you = pk.dst + ':' + pk.dp;
    if (pk.dp === 69 && (op === 1 || op === 2)) {
      const s = latin(b, o + 2, e).split('\0');
      const was = TF.get(me);
      if (s.length < 3 || !/^(octet|netascii|binary|mail)$/i.test(s[1])) return;
      if (was && !was.end && was.nm === s[0] && !was.f) return;
      if (was && !was.end) tfEnd(was, 0);
      if (TF.size > 5000) TF.clear();
      TF.set(me, {
        nm: s[0],
        up: op === 2 ? 1 : 0,
        sv: pk.dst,
        bs: 512,
        nx: 1,
        h: new Map(),
        f: null,
        net: [me + '>' + you, you + '>' + me],
        end: 0,
      });
      return true;
    }
    const up = TF.get(me);
    const t = up || TF.get(you);
    if (!t || (up ? pk.dst : pk.src) !== t.sv) return;
    if (t.end) return true;
    if (op === 6) {
      const s = latin(b, o + 2, e).split('\0');
      const i = s.findIndex((k) => /^blksize$/i.test(k));
      if (i >= 0 && +s[i + 1] > 0) t.bs = +s[i + 1];
      return true;
    }
    if (op === 5) {
      tfEnd(t, 0);
      return true;
    }
    if (op !== 3 || !!up !== !!t.up) return true;
    const d = ((u16(b, o + 2) - t.nx) << 16) >> 16;
    const no = t.nx + d;
    const n = pk.pl - 4;
    if (d < 0 || t.h.has(no)) return true;
    if (!t.f) {
      t.f = open({}, pk, 'tftp', t.up, { ref: { url: t.nm } });
      t.f.net = [...t.net, ...link(t.f)];
    }
    t.h.set(no, [b.slice(o + 4, Math.min(e, o + 4 + n)), n, pk]);
    if (t.h.size > 2000) hole(t.f);
    for (let x; (x = t.h.get(t.nx));) {
      t.h.delete(t.nx++);
      put(t.f, x[0], 0, x[0].length, x[2]);
      if (x[0].length < x[1]) hole(t.f);
      if (x[1] < t.bs) {
        upto(t.f, pk.i);
        if (!t.f.wire) t.f = null;
        tfEnd(t, 1);
        break;
      }
    }
    return true;
  }

  /* SMB: a file is read or written in blocks, many at a time, over one connection or several, and sometimes opened more than once. The blocks are
       put in order here. HAND: what was opened, by its handle. SF: the files. SHUT: the conversations with encrypted messages. PAIR: how much was lost between two machines. H: the blocks that wait, in order and with nothing twice */
  const HAND = new Map();
  const TREE = new Map();
  const SF = new Map();
  const SHUT = new Set();
  const PAIR = new Map();
  const WMAX = 64 << 20;
  const le16 = (b, o) => b[o] | (b[o + 1] << 8);
  const le64 = (b, o) => le32(b, o) + le32(b, o + 4) * 4294967296;
  const wide = (b, o, n) => {
    let s = '';
    for (let i = o; i + 1 < o + n && i + 1 < b.length; i += 2) s += String.fromCharCode(le16(b, i));
    return s;
  };
  function smb(st, x, b, o, e, pk) {
    if (x.lost) {
      if (e - o < 8 || b[o] || latin(b, o + 5, o + 8) !== 'SMB') return;
      x.lost = 0;
    }
    x.pk = pk;
    while (o < e) {
      if (!x.left) {
        const n = Math.min(4 - (x.h ? x.h.length : 0), e - o);
        x.h = grown(x.h, b, o, o + n);
        o += n;
        if (x.h.length < 4) return;
        const h = x.h;
        const l = u24(h, 1);
        x.h = null;
        if (h[0] && (h[0] < 0x81 || h[0] > 0x85)) {
          x.lost = 1;
          room(st).two.n++;
          return;
        }
        x.left = l;
        x.m = h[0] ? null : [];
        x.torn = 0;
        if (!l) continue;
      }
      const n = Math.min(x.left, e - o);
      if (x.m && !x.torn) x.m.push(b.slice(o, o + n));
      o += n;
      if (!(x.left -= n)) smbMsg(st, x, pk);
    }
  }
  function lostS(st, x, n) {
    room(st).two.n++;
    if (x.left >= n) {
      x.torn = 1;
      if (!(x.left -= n)) smbMsg(st, x, x.pk);
    } else {
      if (x.left && x.m) {
        x.torn = 1;
        smbMsg(st, x, x.pk);
      }
      x.left = 0;
      x.m = x.h = null;
      x.lost = 1;
    }
  }
  function smbMsg(st, x, pk) {
    const m = x.m;
    const C = room(st);
    x.m = null;
    if (!m || !m.length || !pk) return;
    const b = m.length > 1 ? cat(...m) : m[0];
    if (b.length < 32 || latin(b, 1, 4) !== 'SMB') return;
    const K = {
      C,
      two: C.two,
      st,
      pk,
      q: C.sq || (C.sq = new Map()),
      base: C.two.base,
      net: [pk.src + ':' + pk.sp + '>' + pk.dst + ':' + pk.dp, pk.dst + ':' + pk.dp + '>' + pk.src + ':' + pk.sp],
      port: st.sp === 445 || st.sp === 139 ? st.dp : st.sp,
      torn: x.torn,
    };
    if (K.q.size > 20000) K.q.clear();
    if (b[0] === 0xfe) smb2(K, b);
    else if (b[0] === 0xff) smb1(K, b);
    else {
      C.two.n++;
      if (b[0] === 0xfd) SHUT.add(C);
    } // closed or compressed: the blocks inside are not seen
  }
  const handle = (K, id, q, x) => {
    const t = q.tree || {};
    if (HAND.size > 50000) HAND.clear();
    HAND.set(K.base + id, {
      ...x,
      g: K.two.n,
      nm: (q.nm || '').replace(/^\\+/, ''),
      share: t.path || '',
      pipe: t.pipe,
      net: new Set([...K.net, ...(t.net || [])]),
    });
  };
  function fileS(K, id, up) {
    // the file of a handle
    let h = HAND.get(K.base + id);
    if (!h) HAND.set(K.base + id, (h = { nm: '', share: '', eof: -1, mt: '', net: new Set(), old: 1, g: 0 }));
    if (h.pipe) return null;
    for (const n of K.net) h.net.add(n);
    const key = K.base + h.share + '\\' + (h.nm || id) + (up ? ' w' : ' r' + h.eof + ' ' + h.mt);
    let S = SF.get(key);
    if (!S) {
      if (SF.size > 50000) {
        for (const s of SF.values()) endS(s);
        SF.clear();
      }
      SF.set(
        key,
        (S = {
          key,
          up,
          h,
          eof: h.eof,
          pos: 0,
          H: [],
          hb: 0,
          got: 0,
          f: null,
          net: h.net,
          two: K.two,
          g: h.g,
          sure: 0,
          ref: { url: h.nm ? h.share + '\\' + h.nm : h.share },
        }),
      );
    } else if (S.net !== h.net) for (const n of h.net) S.net.add(n);
    h.S = S;
    return S;
  }
  function block(K, S, at, b, o, e) {
    if (!S || S.done || e <= o) return;
    const pk = K.pk;
    if (!S.f) S.f = open(K.st, pk, 'smb', S.up, { ref: S.ref, net: S.net });
    upto(S.f, pk.i);
    S.got += e - o;
    if (at < S.pos) {
      if (S.up) {
        hole(S.f);
        return;
      }
      o += S.pos - at;
      at = S.pos;
      if (o >= e) return;
    }
    const H = S.H;
    const z = at + e - o;
    let i = H.length;
    while (i && H[i - 1][0] >= at) i--;
    if (i && H[i - 1][0] + H[i - 1][1].length > at) {
      const [a, x] = H[i - 1];
      const end = a + x.length;
      H[i - 1][1] = x.subarray(0, at - a);
      if (end > z) H.splice(i, 0, [z, x.subarray(z - a)]);
      S.hb -= Math.min(end, z) - at;
    } // what is written later goes over what was there
    let k = i;
    while (k < H.length && H[k][0] < z) {
      const [a, x] = H[k];
      const end = a + x.length;
      if (end > z) {
        S.hb -= z - a;
        H[k] = [z, x.subarray(z - a)];
        break;
      }
      S.hb -= x.length;
      k++;
    }
    H.splice(i, k - i, [at, b.slice(o, e)]);
    S.hb += e - o;
    if (S.up && z > S.eof) {
      S.eof = z;
      S.sure = 0;
    }
    if (!S.up || S.hb > WMAX) flowS(S, pk);
    if (S.hb > POOL * 2) {
      hole(S.f);
      S.H = [];
      S.hb = 0;
      S.done = 1;
      shut(S.f, 0);
    }
    if (!S.up && S.eof >= 0 && S.pos >= S.eof) endS(S, pk);
  }
  // a block that the capture lost: the file is said to be incomplete, even when nothing else of it was seen
  function miss(K, S, n) {
    if (!K.torn || !S || S.done || n > 1 << 24) return;
    if (!S.f) S.f = open(K.st, K.pk, 'smb', S.up, { ref: S.ref, net: S.net });
    S.got += n;
    hole(S.f);
  }
  function flowS(S, pk) {
    const H = S.H;
    let i = 0;
    while (i < H.length && H[i][0] === S.pos) {
      const x = H[i++][1];
      put(S.f, x, 0, x.length, pk || { i: S.f.e });
      S.pos += x.length;
      S.hb -= x.length;
    }
    H.splice(0, i);
  }
  // nothing more is coming. The size of a file that is written is only known for sure when it is said, or when nothing was lost since it was opened
  function endS(S, pk) {
    if (S.done) return;
    S.done = 1;
    const f = S.f;
    if (!f) return;
    flowS(S, pk);
    if (pk) upto(f, pk.i);
    const gap = S.two.n > S.g;
    if (S.up && gap && !S.sure) hole(f);
    const whole = !S.H.length && S.eof >= 0 && S.pos === S.eof && !(S.up && S.h.old);
    S.H = [];
    S.f = null;
    if (whole && !f.cut) return shut(f, 1);
    if (gap || f.cut) {
      f.size = Math.max(S.eof, S.got);
      f.wire = f.wire || 1;
      return shut(f, 0);
    }
    f.part = [S.pos ? 0 : 1];
    f.wire = S.pos || S.got;
    shut(f, 1);
  }
  function sized(K, id, n) {
    const h = HAND.get(K.base + id);
    const S = h && SF.get(K.base + h.share + '\\' + h.nm + ' w');
    if (h) h.eof = n;
    if (!S || S.done) return;
    S.eof = n;
    S.sure = 1;
    if (S.pos > n) hole(S.f);
    while (S.H.length) {
      const y = S.H[S.H.length - 1];
      if (y[0] >= n) {
        S.hb -= y[1].length;
        S.H.pop();
      } else {
        if (y[0] + y[1].length > n) {
          S.hb -= y[0] + y[1].length - n;
          y[1] = y[1].subarray(0, n - y[0]);
        }
        break;
      }
    }
  }
  function closed(K, id) {
    const k = K.base + id;
    const h = HAND.get(k);
    if (!h) return;
    HAND.delete(k);
    if (h.S && h.S.up) {
      endS(h.S, K.pk);
      SF.delete(h.S.key);
    }
  }
  function smb2(K, b) {
    let prev = null;
    for (let p = 0, next = 1; next && p + 64 <= b.length; p += next) {
      next = le32(b, p + 20);
      const c = le16(b, p + 12);
      const fl = le32(b, p + 16);
      const ok = le32(b, p + 8);
      const mid = hexs(b, p + 24, 8);
      const sid = hexs(b, p + 40, 8);
      const tk = K.base + sid + le32(b, p + 36);
      const q = p + 64;
      const z = next ? Math.min(b.length, p + next) : b.length;
      if (next && (next < 64 || next & 7)) return;
      const fid = (o) => {
        const v = hexs(b, o, 16);
        return /^f+$/.test(v) ? '' : v;
      };
      const who = (r) => {
        for (let k = 0; r && k < 20; k++, r = r.rel) if (r.fid) return r.fid;
        return '';
      };
      if (!(fl & 1)) {
        const r = { c, rel: fl & 4 ? prev : null, fid: '', tree: TREE.get(tk) || (fl & 4 && prev ? prev.tree : null) };
        prev = r;
        if (c === 3 && q + 8 <= z) r.path = wide(b, p + le16(b, q + 4), le16(b, q + 6));
        else if (c === 5 && q + 56 <= z) r.nm = wide(b, p + le16(b, q + 44), le16(b, q + 46));
        else if (c === 6 && q + 24 <= z) r.fid = fid(q + 8);
        else if (c === 8 && q + 32 <= z) {
          r.n = le32(b, q + 4);
          r.at = le64(b, q + 8);
          r.fid = fid(q + 16);
        } else if (c === 9 && q + 32 <= z) {
          if (K.q.delete('late ' + mid)) K.two.n--;
          r.at = le64(b, q + 8);
          r.fid = fid(q + 16);
          const o = p + le16(b, q + 2);
          const n = le32(b, q + 4);
          if (o + n > b.length) {
            if (r.fid) miss(K, fileS(K, r.fid, 1), n);
            continue;
          }
          if (r.fid) block(K, fileS(K, r.fid, 1), r.at, b, o, o + n);
          else r.b = b.slice(o, o + n);
        } else if (c === 17 && q + 32 <= z && b[q + 2] === 1) {
          r.fid = fid(q + 16);
          const o = p + le16(b, q + 8);
          const n = le32(b, q + 4);
          if (o + n > b.length) continue;
          if (b[q + 3] === 20 && n >= 8) r.eof = le64(b, o);
          else if (b[q + 3] === 10 && n >= 20) r.to = wide(b, o + 20, le32(b, o + 16));
          else continue;
        } else if (c !== 5 && c !== 3) continue;
        K.q.set(mid, r);
        continue;
      }
      const r = K.q.get(mid);
      if (c === 9 && !r && !K.torn) {
        K.two.n++;
        K.q.set('late ' + mid, 1);
      }
      if (ok !== 0x103 && r && r.c === c) {
        K.q.delete(mid);
        const id = who(r);
        if (ok === 0) {
          if (c === 3 && q + 16 <= z) {
            TREE.set(tk, { path: r.path, pipe: b[q + 2] === 2 || /ipc\$$/i.test(r.path), net: K.net });
          } else if (c === 5 && q + 88 <= z) {
            r.fid = hexs(b, q + 64, 16);
            const made = le32(b, q + 4) !== 1;
            if (!r.tree) r.tree = TREE.get(tk);
            handle(K, r.fid, r, { eof: made ? 0 : le64(b, q + 48), mt: hexs(b, q + 24, 8) });
          } else if (c === 8 && q + 16 <= z && id) {
            const o = p + b[q + 2];
            const n = le32(b, q + 4);
            const S = fileS(K, id, 0);
            if (S && o + n <= b.length) {
              if (n < r.n && S.eof < 0) S.eof = r.at + n;
              block(K, S, r.at, b, o, o + n);
            } else miss(K, S, n);
          } else if (c === 9 && r.b && id) block(K, fileS(K, id, 1), r.at, r.b, 0, r.b.length);
          else if (c === 17 && id) {
            if (r.eof !== undefined) sized(K, id, r.eof);
            else if (r.to) renamed(K, id, r.to);
          } else if (c === 6 && id) {
            const n = q + 60 <= z && b[q + 2] & 1 ? le64(b, q + 48) : 0;
            const h = HAND.get(K.base + id);
            if (n && h && h.S && h.S.up) sized(K, id, n);
            closed(K, id);
          }
        } else if (c === 8 && ok === 0xc0000011 && id) {
          const S = fileS(K, id, 0);
          if (S && S.eof < 0 && S.pos === r.at && S.f) {
            S.eof = r.at;
            endS(S, K.pk);
          }
        }
      }
    }
  }
  const renamed = (K, id, to) => {
    const h = HAND.get(K.base + id);
    if (h && h.S && h.S.up) h.S.ref.url = h.share + '\\' + to.replace(/^\\+/, '');
  };
  // SMB 1, still found in old networks and in old attacks
  function smb1(K, b) {
    const re = b[9] & 128;
    const uni = le16(b, 10) & 0x8000;
    const tk = K.base + K.port + '/' + le16(b, 24);
    const ok = le32(b, 5);
    const mk = '1/' + le16(b, 26) + '/' + le16(b, 30);
    const id = (v) => '1/' + K.port + '/' + v;
    const text = (o, n) => {
      if (uni) {
        if (o & 1) o++;
        return wide(b, o, n === undefined ? b.length - o : n).split('\0')[0];
      }
      return latin(b, o, n === undefined ? b.length : o + n).split('\0')[0];
    };
    for (let c = b[4], p = 32, k = 0; k < 8 && p < b.length; k++) {
      const wc = b[p] * 2;
      const w = p + 1;
      const d = w + wc + 2;
      if (d > b.length) return;
      const key = mk + '/' + c;
      const tree = TREE.get(tk);
      if (!re) {
        const r = { tree };
        if (c === 0x75 && wc >= 8) r.path = text(d + le16(b, w + 6));
        else if (c === 0xa2 && wc >= 48) r.nm = text(d);
        else if (c === 0x2d && wc >= 30) r.nm = text(d);
        else if (c === 0x2e && wc >= 20) {
          r.fid = le16(b, w + 4);
          r.at = le32(b, w + 6) + (wc >= 24 ? le32(b, w + 20) * 4294967296 : 0);
          r.n = le16(b, w + 10);
        } else if (c === 0x2f && wc >= 24) {
          const o = le16(b, w + 22);
          const n = le16(b, w + 20) + le16(b, w + 18) * 65536;
          const at = le32(b, w + 6) + (wc >= 28 ? le32(b, w + 24) * 4294967296 : 0);
          const S = fileS(K, id(le16(b, w + 4)), 1);
          if (o + n <= b.length) block(K, S, at, b, o, o + n);
          else miss(K, S, n);
        } else if (c === 4 && wc >= 6) r.fid = le16(b, w);
        K.q.set(key, r);
      } else {
        const r = K.q.get(key);
        K.q.delete(key);
        if (r && !ok) {
          if (c === 0x75) TREE.set(tk, { path: r.path, pipe: /ipc\$$/i.test(r.path), net: K.net });
          else if (c === 0xa2 && wc >= 68) {
            handle(K, id(le16(b, w + 5)), r, {
              eof: le32(b, w + 7) !== 1 ? 0 : le64(b, w + 55),
              mt: hexs(b, w + 27, 8),
            });
          } else if (c === 0x2d && wc >= 16) {
            handle(K, id(le16(b, w + 4)), r, { eof: le32(b, w + 12), mt: hexs(b, w + 8, 4) });
          } else if (c === 0x2e && wc >= 24 && r.fid !== undefined) {
            const o = le16(b, w + 12);
            const n = le16(b, w + 10) + le16(b, w + 14) * 65536;
            const S = fileS(K, id(r.fid), 0);
            if (S && o + n <= b.length) {
              if (n < r.n && S.eof < 0) S.eof = r.at + n;
              if (n) block(K, S, r.at, b, o, o + n);
            } else miss(K, S, n);
          } else if (c === 4 && r.fid !== undefined) closed(K, id(r.fid));
        }
      }
      if (![0x75, 0xa2, 0x2d, 0x2e, 0x2f, 0x73].includes(c) || wc < 4 || b[w] === 255) return;
      c = b[w];
      const to = le16(b, w + 2);
      if (to <= p) return;
      p = to;
    }
  }

  /* which of them a direction is */
  function begin(st, b, o, e, pk) {
    const d = FTP.get(pk.dst + ':' + pk.dp) || FTP.get(pk.src + ':' + pk.sp);
    const pt = (p) => st.sp === p || st.dp === p;
    if (d && !pt(21)) {
      const up = pk.src === d.cl ? 1 : 0;
      const f = open(st, pk, 'ftp', up, { ref: d });
      f.ctl = d.ctl;
      return { k: 'raw', f };
    }
    if (HUNT && (pt(445) || pt(139))) return null;
    if (pt(445) || pt(139)) {
      const C = room(st);
      const base = st.sp === 445 || st.sp === 139 ? pk.dst + '>' + pk.src + ' ' : pk.src + '>' + pk.dst + ' ';
      if (!PAIR.has(base)) PAIR.set(base, { base, n: 0 });
      C.two = PAIR.get(base);
      return { k: 'smb', left: 0, m: null, h: null, lost: !st.sync };
    }
    if (pt(110)) return { k: 'pop', l: '', m: null, n: 0 };
    if (pt(143)) return { k: 'imap', l: '', t: '', lit: [], m: null, left: 0 };
    if (pt(21)) return { k: 'ftp', l: '' };
    if (pt(25) || pt(587)) return { k: 'smtp', l: '', m: null, n: 0, left: 0 };
    const p2 = st.peer && st.peer.fx;
    const two = { k: 'h2', hk: { t: [], z: 0, m: 65536, bad: 0 }, at: new Map(), h: null, fr: null, pre: 0 };
    if (e - o >= 14 && b[o] === 80 && latin(b, o, o + 14) === 'PRI * HTTP/2.0') return { ...two, pre: 24 };
    if (h2(st) || (p2 && p2.k === 'h2')) {
      return b[o] === 80 && b[o + 1] === 82
        ? { ...two, pre: 24 }
        : isHttp(b, o, e)
          ? { k: 'h1', s: H1, h: null, f: null, l: '', ch: 0 }
          : two;
    }
    return isHttp(b, o, e) ? { k: 'h1', s: H1, h: null, f: null, l: '', ch: 0 } : null;
  }
  return {
    set at(no) {
      now = no;
    },
    h3head,
    h3body,
    h3hole,
    h3end,
    udp,
    bytes(st, b, o, e, pk) {
      if (EAR) EAR.bytes(st, b, o, e, pk);
      let x = st.fx;
      if (!x) {
        x = st.fx = begin(st, b, o, e, pk);
        if (!x) return;
      }
      if (x.off) return;
      x.pk = pk;
      if (x.k === 'h1') http1(st, x, b, o, e, pk);
      else if (x.k === 'h2') http2(st, x, b, o, e, pk);
      else if (x.k === 'raw') put(x.f, b, o, e, pk);
      else if (x.k === 'smtp') mail(st, x, b, o, e, pk);
      else if (x.k === 'smb') smb(st, x, b, o, e, pk);
      else if (x.k === 'pop') pop(st, x, b, o, e, pk);
      else if (x.k === 'imap') imap(st, x, b, o, e, pk);
      else {
        for (; o < e; o++) {
          if (b[o] !== 10) {
            if (x.l.length < 2000) x.l += String.fromCharCode(b[o]);
            continue;
          }
          ftp(st, x, pct(x.l.replace(/\r$/, '').replace(/%/g, '%25')), pk);
          x.l = '';
        }
      }
    },
    gap(st, n) {
      if (EAR) EAR.gap(st);
      const x = st.fx;
      if (!x || x.off) return;
      if (x.k === 'h1') lost1(st, x, n);
      else if (x.k === 'h2') lost2(st, x, n);
      else if (x.k === 'raw') hole(x.f);
      else if (x.k === 'smb') lostS(st, x, n);
      else if (x.k === 'imap') {
        rip(x);
        if (x.left >= n) {
          if (!(x.left -= n)) lit(st, x);
        } else {
          if (x.m && x.left) lit(st, x, 1);
          x.left = 0;
          x.l = x.t = '';
          x.lit = [];
          x.m = null;
        }
      } else if (x.left) {
        rip(x);
        if (x.left >= n) {
          if (!(x.left -= n) && x.last) sent(st, x, x.pk);
        } else {
          x.left = 0;
          if (x.m) sent(st, x, x.pk);
        }
      } else if (x.data) rip(x);
      else {
        x.l = '';
        x.m = null;
        x.more = 0;
      }
    },
    // the end of a direction. whole: its last byte was seen
    close(st, whole, i) {
      if (EAR) EAR.close(st);
      const x = st.fx;
      st.fx = null;
      if (!x) return;
      if (x.f && i) upto(x.f, i);
      if (x.k === 'h1') {
        if (x.f) done(st, x.f, x.s === REST && whole);
      } else if (x.k === 'h2') gone(st, x);
      else if (x.k === 'raw') shut(x.f, whole);
      else if (x.k === 'smtp' || x.k === 'pop' || x.k === 'imap') stop(st, x);
      if (x.k === 'imap' && st.fc && st.fc.im) {
        for (const P of st.fc.im.got.values()) taken(P, cat(...P.l), 1);
        st.fc.im.got.clear();
      }
    },
    async flush() {
      const j = jobs;
      jobs = [];
      await Promise.all(j);
      await tick();
    },
    async end(cap) {
      for (const t of TF.values()) if (!t.end) tfEnd(t, 0);
      for (const S of SF.values()) endS(S);
      SF.clear();
      for (const U of [...MANY.values()]) enough(U, 0);
      await this.flush();
      const out = [];
      const got = new Map();
      for (const f of L) {
        if (f.p === 'ftp' && f.ref.list) continue;
        if (EAR && f.up && !f.cut && f.sha && f.size <= SNIFF && /json/i.test(f.ct) && /^(http|h2|h3)$/.test(f.p)) {
          EAR.json(f);
        }
        const r = f.ref;
        const q = !r
          ? {}
          : f.p === 'ftp'
            ? { url: r.nm }
            : r.C
              ? (r.sid !== undefined ? r.C.sid.get(r.sid) : r.C.asks[r.n]) || {}
              : r;
        const url = f.mail ? f.url : q.url || '';
        const host = (f.mail ? f.host : q.host || '').replace(/:\d+$/, '');
        let nm = f.nm || param(f.cd, 'filename') || '';
        const path = /^(ftp|tftp|smb)$/.test(f.p);
        if (!nm && path) nm = url;
        if (!nm && !f.mail) {
          nm = url
            .replace(/^[a-z]+:\/\/[^/]*/i, '')
            .split(/[?#]/)[0]
            .replace(/\/+$/, '');
          nm = pct(nm.slice(nm.lastIndexOf('/') + 1).replace(/[^\x00-\xff]/g, '_'));
        }
        nm = safeName(nm);
        const own = !!nm;
        const h = f.head || new Uint8Array(0);
        const k =
          f.shutz || f.big || (f.cut && !h.length)
            ? ['bin', 'bin']
            : f.part && f.part[0]
              ? ['bin', 'bin']
              : sniff(h, nm, f.ct);
        const s3 =
          q.s3 === 3 ||
          (q.s3 &&
            k[1] === 'xml' &&
            /\/doc\/2006-03-01|<(Error|ListBucketResult)\b/.test(latin(h, 0, Math.min(h.length, 600))))
            ? 3
            : q.s3 || 0;
        if (s3 === 3) nm = 's3-answer' + (k[1] === 'xml' ? '.xml' : '');
        if (!nm) nm = safeName((host || f.b).replace(/[^\w.-]/g, '_')) || 'file';
        if (
          f.up &&
          (f.p === 'http' || f.p === 'h2' || f.p === 'h3') &&
          f.cd !== 'attachment' &&
          q.me !== 'PUT' &&
          /^(data|web|text)$/.test(k[0])
        ) {
          continue;
        } // what a page sends to an API is not a file
        const st = f.cut ? 'cut' : f.big ? 'big' : f.shutz ? 'enc' : f.part ? 'part' : 'ok';
        const fake = pretends(k, own ? nm : '', f.ct);
        const x = {
          key: f.key,
          i: f.i,
          e: f.e,
          ts: (cap.t0 || 0) + f.t,
          p: f.p,
          tls: f.tls,
          up: f.up,
          a: f.a,
          ap: f.ap,
          b: f.b,
          port: f.port,
          host,
          url: f.mail ? url : clean(url),
          name: nm,
          ct: f.ct.split(';')[0].trim().slice(0, 100),
          size: f.size || f.wire,
          k: k[0],
          ty: k[1],
          fake,
          enc: st === 'enc' || st === 'big' ? f.enc : '',
          st,
          part: f.part && f.part.length ? f.part : undefined,
          sha: st === 'ok' ? f.sha : '',
          code: f.code || undefined,
          s3: s3 === 1 || s3 === 2 ? 1 : 0,
          ml: f.ml ? f.ml.key : undefined,
        };
        x.top = !!(
          fake ||
          (s3 === 2 && (!f.code || f.code < 300)) ||
          f.p === 'ftp' ||
          f.p === 'tftp' ||
          f.mail ||
          (f.p === 'smb' && st === 'ok') ||
          f.cd === 'attachment' ||
          /^\s*attachment/i.test(f.cd) ||
          (RISK.has(k[0]) && s3 !== 3 && (!f.code || f.code < 300))
        );
        x.only = [...link(f), ...(f.ctl || []), ...(f.net || []), ...(f.nets || []).flatMap((n) => [...n])];
        out.push(x);
        if (f.out && f.sha) got.set(f.key, { f: x, blob: f.out.end('application/octet-stream'), crc: ~f.crc >>> 0 });
      }
      out.sort((x, y) => x.ts - y.ts || x.i - y.i);
      return { list: out, over, got, smb: SHUT.size, ...(EAR && EAR.end(cap)) };
    },
  };
}

// Everything that crossed, with the logins, the messages and the small pictures. opt: {boss, from, to}, as in decode
async function filesOf(src, opt = {}, prog) {
  const F = collector(null, ear());
  const cap = await decode(src, (p) => prog && prog(p), false, { ...opt, lean: F });
  const r = await F.end(cap);
  delete r.got;
  return r;
}
/* The content of some of them, in one more reading that only follows their conversations and stops after the last one.
     zip: {pass, extra: [{name, text}]} for one .zip with all, or nothing for one file as it is. Answers {blob, bad: names that did not come out the same} */
async function takeFiles(src, opt, want, zip, prog) {
  const F = collector(new Set(want.map((f) => f.key)));
  const only = new Set(want.flatMap((f) => f.only));
  const until = want.reduce((n, f) => Math.max(n, f.e), 0);
  const cap = await decode(src, (p) => prog && prog(p), false, { ...opt, lean: F, only, until });
  const { got } = await F.end(cap);
  const ok = [];
  const bad = [];
  for (const f of want) {
    const g = got.get(f.key);
    if (g && g.f.sha === f.sha) ok.push({ name: f.name, blob: g.blob, crc: g.crc, ts: f.ts });
    else bad.push(f.name);
  }
  if (!ok.length) return { blob: null, bad };
  if (!zip) return { blob: ok[0].blob, bad };
  for (const x of zip.extra || []) {
    const u = txt8(x.text);
    ok.push({ name: x.name, blob: new Blob([u]), crc: ~crc(-1, u) >>> 0, ts: 0 });
  }
  return { blob: await zipOf(ok, zip.pass || ''), bad };
}

/* A .zip without compression. With a password it uses the classic cipher of the format: weak as a secret, but every system opens it, and it keeps a
     program from being opened by accident or taken away by the antivirus before someone looks at it. */
const CRCT = new Int32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1;
  CRCT[i] = c;
}
const crc = (c, b) => {
  for (let i = 0; i < b.length; i++) c = CRCT[(c ^ b[i]) & 255] ^ (c >>> 8);
  return c;
};
async function zipOf(L, pass) {
  const out = sink();
  const dir = [];
  const used = new Set();
  const pw = txt8(pass);
  let at = 0;
  let n = 0;
  const put = (b) => {
    out.put(b);
    at += b.length;
  };
  for (const f of L) {
    let nm = f.name;
    for (let k = 2; used.has(nm.toLowerCase()); k++) {
      const x = /\.[^.]{1,10}$/.exec(f.name);
      nm = x ? f.name.slice(0, -x[0].length) + ' (' + k + ')' + x[0] : f.name + ' (' + k + ')';
    }
    used.add(nm.toLowerCase());
    const name = txt8(nm);
    const D = new Date((f.ts > 315619200 ? f.ts : 315619200) * 1000);
    const dt = (D.getUTCHours() << 11) | (D.getUTCMinutes() << 5) | (D.getUTCSeconds() >> 1);
    const dd = ((D.getUTCFullYear() - 1980) << 9) | ((D.getUTCMonth() + 1) << 5) | D.getUTCDate();
    const size = f.blob.size;
    const fl = 0x800 | (pw.length ? 1 : 0);
    const h = new Uint8Array(30);
    const v = new DataView(h.buffer);
    const start = at;
    v.setUint32(0, 0x04034b50, true);
    v.setUint16(4, 20, true);
    v.setUint16(6, fl, true);
    v.setUint16(10, dt, true);
    v.setUint16(12, dd, true);
    v.setUint32(14, f.crc, true);
    v.setUint32(18, size + (pw.length ? 12 : 0), true);
    v.setUint32(22, size, true);
    v.setUint16(26, name.length, true);
    put(h);
    put(name);
    let k0 = 0x12345678;
    let k1 = 0x23456789;
    let k2 = 0x34567890 | 0;
    const mix = (c) => {
      k0 = CRCT[(k0 ^ c) & 255] ^ (k0 >>> 8);
      k1 = (Math.imul((k1 + (k0 & 255)) | 0, 134775813) + 1) | 0;
      k2 = CRCT[(k2 ^ (k1 >>> 24)) & 255] ^ (k2 >>> 8);
    };
    const hide = (b) => {
      for (let i = 0; i < b.length; i++) {
        const c = b[i];
        const t = (k2 | 2) & 0xffff;
        b[i] = c ^ ((Math.imul(t, t ^ 1) >>> 8) & 255);
        mix(c);
      }
      return b;
    };
    if (pw.length) {
      for (const c of pw) mix(c);
      const r = globalThis.crypto.getRandomValues(new Uint8Array(12));
      r[11] = f.crc >>> 24;
      put(hide(r));
    }
    for (let o = 0; o < size; o += 4 << 20) {
      const b = new Uint8Array(await f.blob.slice(o, o + (4 << 20)).arrayBuffer());
      put(pw.length ? hide(b) : b);
    }
    const c = new Uint8Array(46);
    const y = new DataView(c.buffer);
    y.setUint32(0, 0x02014b50, true);
    y.setUint16(4, 20, true);
    c.set(h.subarray(4, 30), 6);
    y.setUint32(42, start, true);
    dir.push(c, name);
    n++;
  }
  const z = at;
  for (const b of dir) put(b);
  const e = new Uint8Array(22);
  const v = new DataView(e.buffer);
  v.setUint32(0, 0x06054b50, true);
  v.setUint16(8, n, true);
  v.setUint16(10, n, true);
  v.setUint32(12, at - z, true);
  v.setUint32(16, z, true);
  put(e);
  return out.end('application/zip');
}
