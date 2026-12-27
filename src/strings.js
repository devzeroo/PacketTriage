/* ---------- every text that can be read ----------
     What the command strings does with a file, done with the capture, and in what files.js opens on the way: compressed answers, HTTP/2, HTTP/3, parts of
     e-mails and, with Boss Mode, TLS. A text is a run of letters, digits and signs, in ASCII, UTF-8 or the UTF-16 of Windows, also when it was cut between
     two packets. The same text is one line, with how many times and in which conversations it crossed.
     Encrypted and compressed bytes make thousands of short runs by chance: noise() tells them apart, and they are kept in a list of their own. */
const TMIN = 4;
// what is kept of a text
const TLONG = 2048;
// different texts of the kinds below, all the others, and noise
const TKIND = 50000;
const TREST = 100000;
const TNOISE = 20000;
// conversations written down for one text
const TCONV = 500;
const KINDS = ['key', 'cmd', 'b64', 'url', 'mail', 'path', 'ip', 'dom'];
const VIAS = ['raw', 'zip', 'h2', 'head', 'mail', 'dns', 'tls', 'utf16'];

/* what a text is. Each one is quick to refuse */
const LOOKS = {
  url: /\b(?:https?|hxxps?|ftps?|sftp|wss?|ldaps?|smb|file|ssh|rtsps?|tcp|mongodb(?:\+srv)?|rediss?|mysql|postgres(?:ql)?|amqps?):\/\/[^\s"'<>\\]{2,}|^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|CONNECT) \S+ HTTP\/\d/i,
  mail: /[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){0,6}\.[a-z]{2,24}\b/i,
  // not a version, as in Chrome/120.0.0.0, nor a piece of a longer number, nor the address backwards of DNS
  ip: /(?<![\w.-]|[^/\s]\/|\brv:)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w-]|\.\w)/,
  path: /(?<![A-Za-z])[A-Za-z]:\\[\w$%. ()-]{2,}|\\\\[\w.-]{2,}\\[\w$. -]{2,}|%(?:\w{4,})%\\|\bHK(?:LM|CU|CR|EY_[A-Z_]+)\\\w|(?:^|[\s"'=:;(>|,])\/(?:etc|home|usr|var|tmp|bin|sbin|opt|root|dev|proc|mnt|srv|Users|Applications)\/[\w.@+-]|^\\?(?:[\w$ .()-]+\\)+[\w$ .()-]+\.(?:docx?|xlsx?|pptx?|pdf|txt|csv|log|ini|xml|zip|rar|7z|dat|db|bak|pst|kdbx|vhdx?|inf|pol|jpe?g|png)$|[\w)-]\.(?:exe|dll|ps1|bat|vbs|hta|scr|lnk|docm|xlsm|msi|iso)\b/i,
  cmd: /\b(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|vssadmin|wevtutil|psexec\w*|mimikatz|wmic|nltest|procdump|whoami|ipconfig|ifconfig|systeminfo|tasklist|netstat)(?:\.exe)?(?=$|[\s"';|&/])|\bnet1?(?:\.exe)? +(?:user|use|group|localgroup|view|start|stop|share)\b|\breg(?:\.exe)? +(?:add|query|save|delete)\b|\b(?:bash|sh|zsh) -[ci]\b|\b(?:curl|wget) +(?:-|https?:)|\bchmod +(?:\+x|[0-7]{3})|\bnc(?:\.exe)? +-|\/dev\/tcp\/|\bInvoke-[A-Z]\w+|\bIEX\b *[($]|\bunion +(?:all +)?select\b|\bselect\b.{1,200}\bfrom +\w|\binsert +into +\w|\bdrop +table\b|\bxp_cmdshell\b/i,
};
const V6 = /(?<![\w:.])(?:[0-9a-f]{1,4}:|:(?=:)|(?<=:):){2,8}[0-9a-f]{0,4}(?![\w:.])/gi;
const DOM = /^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.){1,10}(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$/i;
const TLD =
  /\.(?:com|net|org|edu|gov|mil|int|info|biz|name|arpa|app|dev|cloud|online|site|xyz|top|shop|club|tech|store|live|link|click|icu|local|lan|home|internal|corp|example|test|invalid|localhost|synthetic|[a-z]{2})$/i;
const NODOM =
  /\.(?:html?|js|css|php|aspx?|jsp|json|xml|txt|log|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|exe|dll|sys|ps1|bat|vbs|cmd|docx?|docm|xlsx?|xlsm|pptx?|pdf|zip|rar|gz|7z|tar|csv|dat|bin|tmp|ini|cfg|conf|bak|db|sql|py|sh|so|java|class|jar|cpp|min|map|text|data|rdata|rsrc|reloc|length|name|value|prototype)$/i;
/* what has to be covered: the last group of each one */
const COVER = [
  /(?:^|[^a-z])(?:pass(?:word|wd|phrase|code)?|pwd|senha|contrase(?:n|ñ)a|clave|secret|client[_-]?secret|api[_-]?key|access[_-]?key|private[_-]?key|(?:[a-z]+[_-])?token|session[_-]?id|phpsessid|jsessionid|csrf\w*)["']? ?[=:] ?["']?(?!(?:yes|no|true|false|null|none|undefined|required)\b)([^\s"'&;,<>(){}]{3,})/gi,
  /^(?:proxy-)?authorization: *(?:[a-z]+ +)?(.+)$/gi,
  /^PASS +(.+)$/g,
  /^\S+ LOGIN +(?:"[^"]*"|\S+) +(.+)$/gi,
  /\b[a-z][a-z0-9+]+:\/\/[^\s:/@"'<>]*:([^\s/@"'<>]+)@/gi,
  /\b(eyJ[\w-]{10,}\.[\w-]+(?:\.[\w-]*)?|gh[pousr]_\w{20,}|github_pat_\w{20,}|xox[abeprs]-[\w-]{10,}|sk-[\w-]{20,}|AKIA[0-9A-Z]{16}|AIza[\w-]{35})/g,
];
const COOKIE = /^(?:set-)?cookie2?: *(.+)$/gi; // covered too, but not a kind: there is one in every other request
const spots = (s, L) => {
  const o = [];
  for (const re of L) {
    re.lastIndex = 0;
    for (let m; (m = re.exec(s));) {
      const v = m[m.length - 1];
      const a = m.index + m[0].lastIndexOf(v);
      o.push([a, a + v.length]);
      if (!m[0]) re.lastIndex++;
    }
  }
  return o;
};
const joined = (L) => {
  const o = [];
  for (const [a, b] of L.sort((x, y) => x[0] - y[0])) {
    const l = o[o.length - 1];
    if (l && a <= l[1]) l[1] = Math.max(l[1], b);
    else o.push([a, b]);
  }
  return o;
};

/* Is it a text, or bytes that look like one by chance? line: it had a line of its own, or a zero on each side, and this is almost never chance */
const WORD = /^(?:\p{Lu}?\p{Ll}{2,}|\p{Lu}{2,})+$/u;
const PLAINW = /^(?:[A-Z]?[a-zß-ÿ]+|[A-Z]+)$/;
const JOINT = /(?:[A-Z]?[a-z]+|[A-Z]+)\d*(?:[-_./ :](?:[A-Z]?[a-z]+\d*|[A-Z]+\d*|\d+))+/g; // ws-21, Gi1/0/24
const HARD = /[bcdfghjklmnpqrstvwxz]{5}/i;
function noise(s, line) {
  if (!line && s.length < 16) {
    // most of the runs end here: too many signs for a text of this size
    let k = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i) | 32;
      if ((c > 96 && c < 123) || (c > 47 && c < 58) || c > 191) k++;
    }
    if (k < s.length * 0.66) return true;
  }
  s = s.slice(0, 300).replace(/(.)\1{7,}/g, '$1$1$1');
  const n = s.length;
  let up = 0;
  for (let i = 1; i < n; i++) if (s.charCodeAt(i) - s.charCodeAt(i - 1) === 1) up++;
  if ((n > 7 && up > n * 0.6) || new Set(s).size < 3) return true; // the alphabet that ping sends, aaaaaaaa, --------
  if (!line && n < 28 && /[^\t -~À-ÿ]/.test(s)) return true;
  if (line) return !/[\p{L}\d][^\p{L}\d]*[\p{L}\d]/u.test(s) || (n < 6 && /[^\w .:/À-ÿ-]/.test(s));
  let good = 0;
  let mixed = 0;
  for (const [w] of s.matchAll(/[\p{L}\p{M}]+|\d+/gu)) {
    mixed += w.length;
    if (w.length < 3) continue;
    if (w.charCodeAt(0) < 58) good += w.length;
    else if (!HARD.test(w) && (n < 16 ? PLAINW : WORD).test(w) && (w.length < 4 || /[aeiouyà-ÿ]/i.test(w))) {
      good += w.length;
    }
  }
  if (n > 6 && n < 16 && mixed > 3) {
    let named = 0;
    for (const [w] of s.matchAll(JOINT)) if (w.length > 6) named += w.length;
    good = Math.max(good, named);
  }
  return n < 9 ? good < n * 0.8 : n < 16 ? good < n * 0.7 : n < 28 ? good < n * 0.4 : mixed < n * 0.3;
}

/* base64 that has a text or a known file inside. Up to three for each text */
const TOKEN = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
const legible = (t) => {
  let odd = 0;
  for (const c of t) {
    if (c === '\ufffd' || (c < ' ' && !/[\t\r\n\0]/.test(c)) || (c > '~' && !/[\p{L}\p{P}\p{S}\p{Zs}]/u.test(c))) odd++;
  }
  return !odd;
};
// is it UTF-8? It may be cut at the end. A decoder that throws is slow, and this is asked for each word of 16 letters
const sound = (b) => {
  for (let i = 0; i < b.length;) {
    const a = b[i++];
    if (a < 128) continue;
    if (a < 0xc2 || a > 0xf4) return false;
    for (let k = a < 0xe0 ? 1 : a < 0xf0 ? 2 : 3; k && i < b.length; k--) if ((b[i++] & 0xc0) !== 0x80) return false;
  }
  return true;
};
function undo(s, line) {
  const T = line && /^[A-Za-z0-9+/]{2,15}={1,2}$/.test(s) && s.length % 4 === 0 ? [s] : s.match(TOKEN) || [];
  const o = [];
  for (const t of T.slice(0, 8)) {
    if (/^[0-9a-f]+$/i.test(t) || /^[a-z/_-]+$/.test(t)) continue;
    let v = t.replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/');
    v = v.slice(0, v.length - (v.length % 4 === 1 ? 1 : 0));
    let b;
    try {
      b = u8of(atob(v));
    } catch {
      continue;
    }
    const at = s.indexOf(t);
    if (t.length > 40) {
      const k = sniff(b.subarray(0, SNIFF), '', '');
      if (
        /^(exe|pdf|img|office)$/.test(k[0]) ||
        k[1] === 'zip' ||
        k[1] === '7z' ||
        k[1] === 'rar' ||
        t.startsWith('H4sI')
      ) {
        o.push({ at, z: at + t.length, f: k[1] });
        continue;
      }
    }
    let x = '';
    let wide = 0;
    if (b.length > 7 && !(b.length & 1)) for (let i = 1; i < b.length; i += 2) if (!b[i]) wide++;
    if (wide > b.length * 0.4) x = new TextDecoder('utf-16le').decode(b);
    else {
      let i = 0;
      while (i < b.length && (b[i] > 31 || !b[i] || b[i] === 9 || b[i] === 10 || b[i] === 13)) i++;
      if (i < b.length) continue; // almost every word that is not base64 ends here
      if (!sound(b)) continue;
      x = new TextDecoder().decode(b, { stream: true });
    }
    if (x.trim().length > 3 && legible(x) && /[\p{L}\d]{2}/u.test(x)) o.push({ at, z: at + t.length, t: x });
    if (o.length > 2) break;
  }
  return o;
}
function kindsOf(s, via, line) {
  const k = new Set();
  for (const n in LOOKS) if (LOOKS[n].test(s)) k.add(n);
  if (!k.has('ip') && s.includes('::')) {
    for (const [m] of s.matchAll(V6)) if (m.length > 5 && /[0-9a-f]{2}/i.test(m) && normIp(m)) k.add('ip');
  }
  if (DOM.test(s) && !/^\d{3}-/.test(s) && !NODOM.test(s) && (via === 'dns' || (TLD.test(s) && !/^\d+\./.test(s)))) {
    k.add('dom');
  }
  if (/-----BEGIN [A-Z ]*PRIVATE KEY/.test(s) || spots(s, COVER).length) k.add('key');
  const d = undo(s, line);
  if (d.length) {
    k.add('b64');
    for (const x of d) {
      if (!x.t) continue;
      for (const n in LOOKS) if (LOOKS[n].test(x.t)) k.add(n);
      if (spots(x.t, COVER).length) k.add('key');
    }
  }
  return { k, d };
}

function gatherer() {
  const UTF8 = new TextDecoder();
  const UTF16 = new TextDecoder('utf-16le');
  // 1: can be read. 2: may begin a letter in UTF-8
  const CL = new Uint8Array(256);
  for (let i = 32; i < 127; i++) CL[i] = 1;
  CL[9] = 1;
  for (let i = 0xc2; i < 0xf5; i++) CL[i] = 2;
  const B64 = new Uint8Array(256);
  for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-') B64[c.charCodeAt(0)] = 1;
  const DER = new Set([4, 12, 19, 20, 22, 23, 24, 27, 0x82, 0x86]);
  const M = new Map();
  const Q = new Map();
  const CV = [];
  const CN = new Map();
  let W = new Uint8Array(1 << 17);
  let kinds = 0;
  let total = 0;
  let over = 0;
  let hush = 0;
  const conv = (I) => {
    let k = CN.get(I.key);
    if (k === undefined) {
      CN.set(I.key, (k = CV.length));
      CV.push({ p: I.x.p, a: I.x.a, ap: I.x.ap, b: I.x.b, bp: I.x.bp });
    }
    return k;
  };
  const chan = (info, via) => ({
    info,
    via: via === 'body' ? 'raw' : via,
    b: null,
    at: 0,
    pk: [],
    seams: null,
    prev: -1,
    long: null,
    blk: null,
    pem: 0,
  });
  const whose = (c, abs) => {
    let k = c.pk.length - 1;
    while (k > 0 && c.pk[k][0] > abs) k--;
    return c.pk[k] ? c.pk[k][1] : c.info.pk;
  };
  // one text that was found. x: {line, wide, cut, len}
  function put(c, s, pk, x) {
    s = s.trim();
    if (c.via === 'dns') s = s.replace(/^\.+/, '');
    // the size of the text, or of its first name, written in one byte before it, can look like a sign
    const f = s.charCodeAt(0);
    if (f < 48 || f === 64) {
      const w = /^[\w-]+(?=\.)/.exec(s.slice(1));
      const d = s.length - 1 - f;
      if ((w && w[0].length === f) || (d >= -5 && d <= 0 && /[\w\\]/.test(s[1]))) s = s.slice(1);
    }
    if (s.length < TMIN) return;
    let g = M.get(s);
    if (!g) {
      const maybe = !x.line && !x.wide && s.length < 28;
      // most of the noise ends here
      const bad =
        noise(s, x.line || x.wide) && (!maybe || !/@|\\|\/\/|\d\.\d+\./.test(s) || !kindsOf(s, c.via, 0).k.size);
      if (bad) {
        hush++;
        if (s.length < 6 && !x.line) return;
        g = Q.get(s);
        if (!g) {
          if (Q.size >= TNOISE) return;
          Q.set(s, (g = { s, n: 0, i: pk.i, t: pk.t, c: [], nc: 0, v: 0, k: [], d: [] }));
        }
      } else {
        const { k, d } = kindsOf(s, c.via, x.line);
        if (c.pem || x.pem) k.add('key');
        if (k.size ? kinds >= TKIND : M.size - kinds >= TREST) {
          over++;
          return;
        }
        if (k.size) kinds++;
        g = Q.get(s) || { s, n: 0, i: pk.i, t: pk.t, c: [], nc: 0, v: 0 };
        Q.delete(s);
        g.k = KINDS.filter((n) => k.has(n));
        g.d = d;
        if (x.pem) g.all = 1;
        M.set(s, g);
      }
    }
    total++;
    g.n++;
    if (x.cut) {
      g.cut = 1;
      g.len = Math.max(g.len || 0, x.len || 0);
    }
    if (pk.i < g.i) {
      g.i = pk.i;
      g.t = pk.t;
    }
    g.v |= 1 << VIAS.indexOf(c.via);
    if (c.info.x.tls) g.v |= 64;
    if (x.wide) g.v |= 128;
    const v = conv(c.info);
    if (g.last !== v) {
      g.last = v;
      if (!(g.set = g.set || new Set()).has(v) && g.nc < 100000) {
        g.set.add(v);
        g.nc++;
        if (g.c.length < TCONV * 2) {
          g.c.push(v * 2 + (CV[v].a === c.info.x.a && CV[v].ap === c.info.x.ap ? 0 : 1), pk.i);
        }
      }
    }
    return g;
  }
  // lines of base64, one after the other, are one text
  function block(c) {
    const B = c.blk;
    c.blk = null;
    if (B) put(c, B.s, B.pk, { line: 1, cut: B.n > B.s.length, len: B.n, pem: B.pem });
  }
  // sized: the bytes before it said how long it is
  function out(c, s, e, wide, z, last, cut, sized) {
    if (c.seams && !c.seams.some((x) => x > c.at + s && x < c.at + e)) return;
    // certificates, LDAP and SNMP write the kind and the size before each text, so what comes stuck after it is cut
    if (!wide && !cut && !sized && s > 1) {
      const k = DER.has(W[s - 2]) ? 0 : DER.has(W[s - 1]) ? 1 : -1;
      const l = k < 0 ? 0 : W[s - 1 + k];
      if (l >= TMIN && l <= e - s - k) {
        out(c, s + k, s + k + l, 0, z, last, 0, 1);
        if (e - s - k - l > 5) out(c, s + k + l, e, 0, z, last, 1);
        return;
      }
    }
    const n = wide ? (e - s) >> 1 : e - s;
    const p = s ? W[s - 1] : c.prev;
    const q = e < z ? W[e] : last ? -1 : 1;
    const edge = (x) => x < 1 || x === 10 || x === 13;
    const line = !!sized || (edge(p) && edge(q));
    if (n < TMIN && !c.blk) return;
    if (c.blk || (line && n > 59 && n < 101)) {
      let i = s;
      while (i < e && B64[W[i]]) i++;
      const all = !wide && i === e && q > 0 && !(W[s] === 45 && W[s + 1] === 45); // not the mark between two parts of an e-mail
      if (c.blk && all && n <= c.blk.w && line) {
        if (c.blk.s.length < TLONG) c.blk.s += latin(W, s, e);
        c.blk.n += n;
        if (n < c.blk.w) block(c);
        return;
      }
      block(c);
      if (all && n > 59 && n < 101) {
        c.blk = { s: latin(W, s, e), n, w: n, pk: whose(c, c.at + s), pem: c.pem };
        return;
      }
      if (n < TMIN) return;
    }
    if (n < 6 && !line && !wide) return;
    let hi = 0;
    let odd = 0;
    if (!wide) {
      for (let i = s; i < e; i++) {
        if (W[i] < 128) continue;
        hi++;
        if (W[i] > 0xc3) odd = 1;
      }
    }
    if (odd && !line && n < 28 && hi < n * 0.6) {
      // one letter of another alphabet among a few signs is chance, and not worth keeping
      hush++;
      return;
    }
    const t = wide ? UTF16.decode(W.subarray(s, e)) : hi ? UTF8.decode(W.subarray(s, e)) : latin(W, s, e);
    const pk = whose(c, c.at + s);
    const x = { line, wide, cut, len: n };
    // what a form sent has no end of line, and the next request comes stuck to it
    const h =
      line && !wide
        ? /(?<=\S)(?:(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) \/\S* HTTP\/1\.[01]|HTTP\/1\.[01] \d{3}\b.*)$/.exec(t)
        : null;
    if (h) put(c, t.slice(0, h.index), pk, x);
    const g = put(c, h ? h[0] : t, h ? whose(c, c.at + s + h.index) : pk, x);
    if (c.pem) c.pem = 0;
    if (t.includes('PRIVATE KEY-----') && t.includes('BEGIN')) c.pem = 1;
    return g;
  }
  // how many bytes the letter at i takes. 0: it is not one. -1: the rest did not come yet
  const letter = (i, z) => {
    const a = W[i];
    const n = a < 0xe0 ? 2 : a < 0xf0 ? 3 : 4;
    for (let k = 1; k < n; k++) {
      if (i + k >= z) return -1;
      if ((W[i + k] & 0xc0) !== 0x80) return 0;
    }
    if ((a === 0xe0 && W[i + 1] < 0xa0) || (a === 0xed && W[i + 1] > 0x9f) || (a === 0xf0 && W[i + 1] < 0x90)) return 0;
    return a === 0xc2 && W[i + 1] < 0xa0 ? 0 : n;
  };
  function feed(c, b, o, e, pk, last) {
    if (e - o > 1 << 16) {
      for (let p = o; p < e; p += 1 << 16) feed(c, b, p, Math.min(e, p + (1 << 16)), pk, last && p + (1 << 16) >= e);
      return;
    }
    const old = c.b ? c.b.length : 0;
    const z = old + e - o;
    if (z > W.length) W = new Uint8Array(z * 2);
    if (old) W.set(c.b);
    if (e > o) W.set(b.subarray(o, e), old);
    if (e > o && pk && (!c.pk.length || c.pk[c.pk.length - 1][1].i !== pk.i)) {
      c.pk.push([c.at + old, { i: pk.i, t: pk.t }]);
    }
    let i = 0;
    let s = -1;
    if (c.long) {
      // the rest of a long base64: only its size matters
      while (i < z && B64[W[i]]) i++;
      c.long.len += i;
      if (i < z || last) c.long = null;
    }
    let keep = z;
    while (i < z) {
      const k = CL[W[i]];
      if (k === 1) {
        if (s < 0) s = i;
        if (i - s >= TLONG * 2) {
          let j = s;
          while (j < i && B64[W[j]]) j++;
          if (j === i) {
            const g = out(c, s, s + TLONG, 0, z, 0, 1);
            const m = g || {};
            m.len = Math.max(m.len || 0, i - s);
            while (i < z && B64[W[i]]) {
              i++;
              m.len++;
            }
            if (i >= z && !last) c.long = m;
            s = -1;
          } else {
            j = s + TLONG;
            while (j > s + TLONG / 2 && !/[\s,;{}<>&|"]/.test(String.fromCharCode(W[j]))) j--;
            if (j === s + TLONG / 2) j = s + TLONG;
            out(c, s, j, 0, z, 0, 0);
            s = j;
          }
          continue;
        }
        i++;
        continue;
      }
      if (k === 2) {
        const n = letter(i, z);
        if (n < 0 && !last) {
          keep = s < 0 ? i : s;
          break;
        }
        if (n > 0) {
          if (s < 0) s = i;
          i += n;
          continue;
        }
      }
      if (s >= 0) {
        if (!W[i]) {
          // letter, zero, letter, zero: UTF-16
          let j = i - 1;
          while (j + 1 < z && !W[j + 1] && (CL[W[j]] === 1 || W[j] > 0xa0)) j += 2;
          if (j + 1 >= z && !last && j - i < TLONG * 2) {
            keep = s;
            break;
          }
          if (j - i + 1 >= TMIN * 2) {
            if (i - 1 > s) out(c, s, i - 1, 0, z, last, 0);
            out(c, i - 1, j, 1, z, last, 0);
            s = -1;
            i = j;
            continue;
          }
        }
        if (i - s >= TMIN || c.blk) out(c, s, i, 0, z, last, 0);
        s = -1;
      }
      i++;
    }
    if (last) {
      if (s >= 0) out(c, s, z, 0, z, 1, 0);
      block(c);
      c.b = null;
      return;
    }
    if (i >= z) keep = s < 0 ? z : s;
    if (keep) c.prev = W[keep - 1];
    c.b = keep < z ? W.slice(keep, z) : null;
    c.at += keep;
    while (c.pk.length > 1 && c.pk[1][0] <= c.at) c.pk.shift();
    if (c.seams) c.seams = c.seams.filter((x) => x > c.at);
  }
  const NONE = new Uint8Array(0);
  const finish = (c) => {
    feed(c, NONE, 0, 0, null, 1);
  };

  /* TLS that is closed: the records that are encrypted say nothing, and only the greeting and the certificates are read */
  function records(c, T, b, o, e, pk) {
    while (o < e && !T.off) {
      if (T.left) {
        const n = Math.min(T.left, e - o);
        if (T.show) feed(c, b, o, o + n, pk);
        T.left -= n;
        o += n;
        continue;
      }
      T.h.push(b[o++]);
      if (T.h.length < 5) continue;
      const [ty, v, m, x, y] = T.h;
      if (v !== 3 || m > 4 || ty < 20 || ty > 24) T.off = 1;
      if (ty === 20) T.dark = 1;
      T.left = (x << 8) | y;
      T.show = ty === 22 && !T.dark;
      T.h = [];
    }
  }
  const isTls = (b, o, e) => e - o > 2 && b[o] > 19 && b[o] < 24 && b[o + 1] === 3 && b[o + 2] < 5;
  const EAR = ear();
  const F2 = channels({ chan, feed, finish, dns: 1 }, EAR);
  const inBytes = F2.bytes;
  const inUdp = F2.udp;
  const inGap = F2.gap;
  // a stream is TLS or not from its first bytes
  F2.bytes = (st, b, o, e, pk) => {
    if (!st.dec && st.rcs === undefined) st.rcs = isTls(b, o, e) ? { h: [], left: 0 } : 0;
    if (st.rcs) {
      if (!st.hc) st.hc = F2.fresh(st, pk);
      records(st.hc, st.rcs, b, o, e, pk);
    } else inBytes(st, b, o, e, pk);
  };
  F2.gap = (st, n) => {
    if (st.rcs) st.rcs.off = 1;
    inGap(st, n);
  };
  F2.udp = (pk, b, o, e) => {
    if ((pk.sp === 443 || pk.dp === 443) && b[o] & 64) return F2.closed(pk, b, o, e); // QUIC: encrypted
    return inUdp(pk, b, o, e);
  };
  return Object.assign(F2, {
    async end(cap) {
      const { logins } = await F2.over(cap);
      return { ...rows(logins), convs: CV, total, over, hush, blind: F2.blind(), full: [TKIND, TREST, TNOISE] };
    },
  });
  // the passwords that the login screens know are covered wherever they are
  function rows(logins) {
    const P = [...new Set(logins.map((l) => l.pw).filter((p) => p && p.length > 2))];
    const whole = new Set(P);
    const users = new Set(logins.map((l) => l.user)); // a password that is also a name would cover the name everywhere
    const some = P.filter((p) => !users.has(p))
      .filter((p) => p.length > 5 || (p.length > 3 && /[^a-z]/i.test(p)))
      .slice(0, 2000);
    const esc = (p) => p.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&');
    const re = some.length
      ? new RegExp('(?<![\\p{L}\\d])(' + some.map(esc).join('|') + ')(?![\\p{L}\\d])', 'gu')
      : null;
    const hide = (s) =>
      whole.has(s) ? [[0, s.length]] : [...spots(s, COVER), ...spots(s, [COOKIE]), ...(re ? spots(s, [re]) : [])];
    const row = (g) => {
      let secret = whole.has(g.s);
      const h = g.all ? [[0, g.s.length]] : hide(g.s);
      const d = g.d.map((x) => {
        const covered = h.some(([a, b]) => x.at < b && x.z > a);
        const r = x.t ? (covered ? [[0, x.t.length]] : hide(x.t)) : [];
        if (r.length) {
          h.push([x.at, x.z]);
          secret = true;
        }
        return { f: x.f, t: x.t && x.t.slice(0, 1000), h: joined(r) };
      });
      const k = secret && !g.k.includes('key') ? ['key', ...g.k] : g.k;
      return { s: g.s, n: g.n, i: g.i, t: g.t, c: g.c, nc: g.nc, v: g.v, k, d, h: joined(h), len: g.cut ? g.len : 0 };
    };
    return { L: [...M.values()].map(row), Q: [...Q.values()].map(row) };
  }
}
// L: the texts, and Q: what looks like noise. [{s, n: times, i, t: the first packet, c: [conversation * 2 + (1 when b said it), its first packet, ...], nc, v: where (VIAS), k: kinds, d: what the base64 had, h: what to cover, len}]
async function stringsIn(src, opt, prog) {
  const H = gatherer();
  const cap = await decode(src, (p) => prog && prog(p), false, { ...opt, lean: H });
  return { ...(await H.end(cap)), t0: cap.t0 || 0 };
}
