/* ---------- logins and messages that crossed in the clear ----------
     It listens while files.js puts the files together, in the same reading of the capture. What it hears is a user, a password and what the server answered,
     and the messages of e-mail. A password only exists in the result, which the page keeps covered: it is never written in the analysis or in the case record. */
const LMAX = 5000;
const LTXT = 200000;
const LALL = 64 << 20;
const PICMAX = 3 << 20;
const PICALL = 96 << 20;
const u8of = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 255);
const utf = (s) => {
  if (!/[\x80-\xff]/.test(s)) return s;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(u8of(s));
  } catch {
    return s;
  }
};
const b64s = (s) => {
  const u = u8of(s.trim());
  const r = unb64(u, 0, u.length);
  return latin(r, 0, r.length);
};
// text of an unknown charset: what the message says, then UTF-8, then the one of Windows
const charset = (u, cs) => {
  for (const [c, f] of [
    [cs, false],
    ['utf-8', true],
    ['windows-1252', false],
  ]) {
    if (c) {
      try {
        return new TextDecoder(c, { fatal: f || /^utf-?8$/i.test(c) }).decode(u);
      } catch {}
    }
  }
  return latin(u, 0, u.length);
};
// the user of a signed answer of NTLM (type 3). The password does not cross, only a proof that the person has it
function ntlmUser(b64) {
  const s = b64s(b64);
  if (!s.startsWith('NTLMSSP\0\x03') || s.length < 64) return '';
  const n = (o) => s.charCodeAt(o) | (s.charCodeAt(o + 1) << 8);
  const uni = s.charCodeAt(60) & 1;
  const f = (o) => {
    const t = s.slice(n(o + 4), n(o + 4) + n(o));
    return uni
      ? t.replace(/([\s\S])([\s\S])/g, (x, a, b) => String.fromCharCode(a.charCodeAt(0) | (b.charCodeAt(0) << 8)))
      : t;
  };
  const d = f(28);
  const u = f(36);
  return u && (d ? d + '\\' : '') + u;
}
// names of the fields of a form, of a JSON or of an address, in the languages that are common in them
const fieldOf = (k) =>
  String(k)
    .toLowerCase()
    .replace(/[\]"']/g, '')
    .split(/[.[:$]/)
    .pop()
    .replace(/[_-]/g, '');
const F_PW =
  /^(j|user|login|my|new|current|input|txt|the|account|admin)?(pass|passw|passwd|password|passphrase|passcode|pwd|psw|pswd|senha|clave|contrasena|contraseña|clientsecret)\d?$/;
const F_US =
  /^(j|user|login|my|input|txt|the|account|admin|client)?(user|username|userid|usr|uid|login|loginid|loginname|log|name|email|mail|usuario|usuário|cpf|matricula|account|identifier|clientid|id)$/;
const F_BEST = /user|usr|login|mail|usu|cpf|clientid|identifier|^log$/;
function pick(L) {
  // L: [name, value]. Answers [user, password], or null when no password is there
  const p = L.find(([k, v]) => v && F_PW.test(fieldOf(k)));
  if (!p) return null;
  const c = L.filter(([k, v]) => v && v.length <= 200 && F_US.test(fieldOf(k)));
  const u = c.find(([k]) => F_BEST.test(fieldOf(k))) || c[0];
  return [u ? u[1] : '', p[1]];
}
const query = (s) =>
  s
    .split('&')
    .slice(0, 200)
    .map((x) => {
      const i = x.indexOf('=');
      const d = (t) => pct(t.replace(/\+/g, ' '));
      return i < 0 ? [d(x), ''] : [d(x.slice(0, i)), d(x.slice(i + 1))];
    });
const flatJ = (v, L = [], d = 0, k = '') => {
  if (L.length < 400 && d < 8) {
    if (v && typeof v === 'object') for (const [a, b] of Object.entries(v).slice(0, 200)) flatJ(b, L, d + 1, a);
    else if (typeof v === 'string' || typeof v === 'number') L.push([k, String(v)]);
  }
  return L;
};

/* HTML as plain text, without a browser: nothing is run, and nothing that it asks for is loaded. links: [what is shown, where it goes] */
const ENT = (() => {
  const M = {
    amp: '&',
    lt: '<',
    gt: '>',
    quot: '"',
    apos: "'",
    hellip: '…',
    mdash: '—',
    ndash: '–',
    bull: '•',
    rsquo: '’',
    lsquo: '‘',
    ldquo: '“',
    rdquo: '”',
    euro: '€',
    trade: '™',
    zwnj: '',
    zwj: '',
    ensp: ' ',
    emsp: ' ',
    thinsp: ' ',
  };
  'nbsp iexcl cent pound curren yen brvbar sect uml copy ordf laquo not shy reg macr deg plusmn sup2 sup3 acute micro para middot cedil sup1 ordm raquo frac14 frac12 frac34 iquest Agrave Aacute Acirc Atilde Auml Aring AElig Ccedil Egrave Eacute Ecirc Euml Igrave Iacute Icirc Iuml ETH Ntilde Ograve Oacute Ocirc Otilde Ouml times Oslash Ugrave Uacute Ucirc Uuml Yacute THORN szlig agrave aacute acirc atilde auml aring aelig ccedil egrave eacute ecirc euml igrave iacute icirc iuml eth ntilde ograve oacute ocirc otilde ouml divide oslash ugrave uacute ucirc uuml yacute thorn yuml'
    .split(' ')
    .forEach((k, i) => (M[k] = i === 0 ? ' ' : i === 13 ? '' : String.fromCharCode(160 + i)));
  return M;
})();
const ents = (s) =>
  s.replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|([a-z]\w{1,9}));?/gi, (x, d, h, n) => {
    if (n) return Object.hasOwn(ENT, n) ? ENT[n] : x;
    const c = d ? +d : parseInt(h, 16);
    return c > 0 && c < 0x110000 && (c < 0xd800 || c > 0xdfff) ? String.fromCodePoint(c) : '';
  });
const attr = (t, k) => {
  const m = new RegExp('[\\s"\'/]' + k + '\\s*=\\s*("[^"]*"|\'[^\']*\'|[^\\s>]+)', 'i').exec(t);
  return m ? ents(m[1].replace(/^["']|["']$/g, '')).trim() : '';
};
function pageText(h) {
  let out = '';
  let i = 0;
  let a = null;
  const links = [];
  const imgs = [];
  const BLOCK = /^(p|div|br|tr|li|h[1-6]|table|ul|ol|blockquote|hr|section|article|header|footer|pre|center)$/;
  while (i < h.length) {
    if (h[i] !== '<') {
      let z = h.indexOf('<', i);
      if (z < 0) z = h.length;
      out += ents(h.slice(i, z).replace(/\s+/g, ' '));
      i = z;
      continue;
    }
    if (h.startsWith('<!--', i)) {
      const z = h.indexOf('-->', i + 4);
      i = z < 0 ? h.length : z + 3;
      continue;
    }
    const m = /^<(\/?)([a-z][\w:-]*)|^<[!?]/i.exec(h.slice(i, i + 40));
    if (!m) {
      out += '<';
      i++;
      continue;
    }
    let z = i + 1;
    let q = '';
    const top = Math.min(h.length, i + 4000);
    for (; z < top; z++) {
      const c = h[z];
      if (q) {
        if (c === q) q = '';
      } else if (c === '"' || c === "'") q = c;
      else if (c === '>') break;
    }
    if (z >= top) {
      z = h.indexOf('>', i);
      if (z < 0) break;
    }
    const t = h.slice(i, z);
    const k = (m[2] || '').toLowerCase();
    const end = !!m[1];
    i = z + 1;
    if (!end && /^(script|style|title|template|svg)$/.test(k) && !t.endsWith('/')) {
      const e = h.slice(i).search(new RegExp('</' + k, 'i'));
      if (e < 0) break;
      i += e;
      continue;
    }
    if (k === 'a') {
      if (a) {
        if (links.length < 500) links.push([out.slice(a.at).replace(/\s+/g, ' ').trim().slice(0, 300), a.to]);
        a = null;
      }
      if (!end) {
        const to = attr(t, 'href');
        if (to && !/^(#|mailto:|tel:)/i.test(to)) a = { at: out.length, to: to.slice(0, 2000) };
      }
    } else if (k === 'form' && !end) {
      const to = attr(t, 'action');
      if (to && links.length < 500) links.push(['<form>', to.slice(0, 2000)]);
    } else if (k === 'img' && !end) {
      const s = attr(t, 'src');
      const alt = attr(t, 'alt');
      if (/^https?:/i.test(s) && imgs.length < 200) imgs.push(s.slice(0, 500));
      if (alt) out += '[' + alt + ']';
    } else if (k === 'td' || k === 'th') {
      if (!end) out += ' ';
    }
    if (BLOCK.test(k)) {
      out += '\n';
      if (k === 'li' && !end) out += '• ';
    }
  }
  if (a && links.length < 500) links.push([out.slice(a.at).trim().slice(0, 300), a.to]);
  return {
    text: out
      .replace(/[ \t]+/g, ' ')
      .replace(/ ?\n ?/g, '\n')
      .replace(/\n{3,}/g, '\n\n')
      .trim(),
    links,
    imgs,
  };
}
const hostIn = (s) => {
  const m = /^\s*(?:https?:)?\/\/(?:[^/?#@\s]*@)?(\[[^\]]+\]|[^/?#:\s]+)/i.exec(s);
  return m ? m[1].toLowerCase().replace(/^www\./, '') : '';
};
// where a link goes, and why to be careful: it shows one address and goes to another, or goes to an address without a name, or to a name that can look like another
function linkOf([say, to]) {
  const h = hostIn(to);
  const t = say.trim();
  const g = /^(https?:\/\/|www\.)\S+$/i.test(t)
    ? hostIn(/^http/i.test(t) ? t : '//' + t)
    : /^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,12}(\/\S*)?$/i.test(t)
      ? hostIn('//' + t)
      : '';
  return {
    say: t,
    to,
    w:
      g && h && g !== h && !h.endsWith('.' + g) && !g.endsWith('.' + h)
        ? 'diff'
        : /^(\d+\.\d+\.\d+\.\d+|\[.*\])$/.test(h)
          ? 'ip'
          : /(^|\.)xn--/.test(h)
            ? 'puny'
            : '',
  };
}
const tidyT = (s) =>
  s
    .replace(/\r\n?/g, '\n')
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, '');
const mbox = (s) =>
  (/<([^<>\s]+@[^<>\s]+)>/.exec(s) || /([^\s<>,;"]+@[^\s<>,;"]+)/.exec(s) || ['', ''])[1].toLowerCase();

// width times height, from the first bytes. A small file can ask for a picture that does not fit in memory, and then it is not shown
function pixels(h, k) {
  const be = (o) => u16(h, o);
  const le = (o) => h[o] | (h[o + 1] << 8);
  const n = h.length;
  if (k === 'png') return n > 24 ? u32(h, 16) * u32(h, 20) : 0;
  if (k === 'gif') return n > 10 ? le(6) * le(8) : 0;
  if (k === 'bmp') return n > 26 ? Math.abs(le32(h, 18) * (le32(h, 22) | 0)) : 0;
  if (k === 'webp') {
    const t = latin(h, 12, 16);
    return n < 31
      ? 0
      : t === 'VP8X'
        ? ((h[24] | (h[25] << 8) | (h[26] << 16)) + 1) * ((h[27] | (h[28] << 8) | (h[29] << 16)) + 1)
        : t === 'VP8L'
          ? ((h[21] | ((h[22] & 63) << 8)) + 1) * (((h[22] >> 6) | (h[23] << 2) | ((h[24] & 15) << 10)) + 1)
          : t === 'VP8 '
            ? (le(26) & 16383) * (le(28) & 16383)
            : 0;
  }
  for (let o = 2; o + 9 < n;) {
    if (h[o] !== 255) {
      o++;
      continue;
    }
    const c = h[o + 1];
    if (c >= 0xc0 && c <= 0xcf && c !== 0xc4 && c !== 0xc8 && c !== 0xcc) return be(o + 5) * be(o + 7);
    if (c === 255 || (c >= 0xd0 && c <= 0xd9) || c === 1) {
      o += c === 255 ? 1 : 2;
      continue;
    }
    o += 2 + be(o + 2);
  }
  return 0;
}

function ear() {
  const LG = new Map();
  const MS = [];
  const PIC = new Map();
  const TOLD = new Map();
  let over = 0;
  let more = 0;
  let kept = 0;
  const MH = ['from', 'to', 'subject', 'date', 'received', 'message-id', 'mime-version', 'return-path']; // a list of POP3 looks like a message, but has none of these
  /* logins. L.yes and L.no: how many times the server took it or refused it. The same user with the same password is one line, however many times it was sent */
  function login(p, how, user, pw, at, pk, host = '') {
    if (!user && !pw) return null;
    user = tidyT(utf(user)).slice(0, 300);
    if (pw !== null) pw = utf(pw).slice(0, 300);
    const { a, ap, b, port, tls } = at;
    const k = [p, how, a, b, port, host, tls, user, pw === null ? '\0' : pw].join('\x01');
    let L = LG.get(k);
    if (!L) {
      if (LG.size >= LMAX) {
        over++;
        return null;
      }
      LG.set(k, (L = { p, how, user, pw, a, ap, b, port, host, tls, i: pk.i, t: pk.t, t1: pk.t, n: 0, yes: 0, no: 0 }));
    }
    L.n++;
    L.t1 = pk.t;
    return L;
  }
  const told = (L, ok) => {
    if (L) {
      if (ok) L.yes++;
      else L.no++;
    }
  };
  const of = (st, pk, up) =>
    up
      ? { a: pk.src, ap: pk.sp, b: pk.dst, port: pk.dp, tls: st && st.dec ? 1 : 0 }
      : { a: pk.dst, ap: pk.dp, b: pk.src, port: pk.sp, tls: st && st.dec ? 1 : 0 };
  const KIND = {
    21: 'ftp',
    110: 'pop3',
    143: 'imap',
    25: 'smtp',
    587: 'smtp',
    389: 'ldap',
    3268: 'ldap',
    23: 'telnet',
    2323: 'telnet',
  };

  /* the answer to a challenge, in the ways that e-mail shares (SASL) */
  function sasl(C, p, line, st, pk) {
    const A = C.au;
    if (line === '*') {
      C.au = null;
      return;
    }
    const t = b64s(line);
    const at = of(st, pk, 1);
    let L;
    if (A.m === 'PLAIN') {
      const s = t.split('\0');
      if (s.length >= 3) L = login(p, 'plain', s[1] || s[0], s[2], at, pk);
    } else if (A.m === 'LOGIN') {
      if (A.user === undefined) {
        A.user = t;
        return;
      }
      L = login(p, 'login', A.user, t, at, pk);
    } else if (A.m === 'CRAM-MD5') L = login(p, 'cram', t.replace(/ [0-9a-f]{32}\s*$/i, ''), null, at, pk);
    else if (A.m === 'DIGEST-MD5') {
      const m = /username="([^"]*)"/.exec(t);
      if (m) L = login(p, 'digest', m[1], null, at, pk);
    } else if (/^(XOAUTH2|OAUTHBEARER)$/.test(A.m)) {
      const u = /(?:user=|,a=)([^\x01,]*)/.exec(t);
      const k = /auth=Bearer ([^\x01]*)/i.exec(t);
      if (k) L = login(p, 'token', u ? u[1] : '', k[1], at, pk);
    } else if (A.m === 'NTLM') {
      const u = ntlmUser(line);
      if (u) L = login(p, 'ntlm', u, null, at, pk);
      else return;
    }
    if (L) C.wait = L;
    A.done = 1;
  }
  const start = (C, m, ir, p, st, pk) => {
    C.au = { m: m.toUpperCase() };
    if (ir && ir !== '=') sasl(C, p, ir, st, pk);
  };
  const DO = {
    ftp(st, x, C, l, pk) {
      const Q = C.q;
      if (x.srv) {
        const m = /^(\d{3}) /.exec(l);
        if (!m || m[1] < '200' || !Q.length) return;
        const c = Q.shift();
        const k = +m[1];
        if (c.w === 'u') {
          if (k === 230) told(login('ftp', 'user', C.user, '', of(st, pk, 0), pk), 1);
          else if (k >= 500) C.user = '';
        } else if (c.w === 'p' && k !== 332) told(c.L, k < 400);
        if (k === 230) C.in = 1;
        return;
      }
      const m = /^(USER|PASS)(?: (.*))?$/i.exec(l);
      const c = { w: '' };
      Q.push(c);
      if (Q.length > 200) Q.shift();
      if (!m) return;
      if (/^U/i.test(m[1])) {
        C.user = m[2] || '';
        c.w = 'u';
      } else {
        c.w = 'p';
        c.L = login('ftp', 'user', C.user || '', m[2] || '', of(st, pk, 1), pk);
      }
    },
    pop3(st, x, C, l, pk) {
      if (x.srv) {
        const ok = /^\+OK/.test(l);
        const no = /^-ERR/.test(l);
        if (!ok && !no) return;
        if (C.au) {
          if (C.wait) told(C.wait, ok);
          C.au = C.wait = null;
          if (ok) C.over = 1;
          return;
        }
        const c = C.q.shift();
        if (c && c.L !== undefined) {
          told(c.L, ok);
          if (ok) C.over = 1;
        }
        return;
      }
      if (C.au && !C.au.done) return sasl(C, 'pop3', l, st, pk);
      const m = /^(\w+)(?: (.*))?$/.exec(l);
      const k = m ? m[1].toUpperCase() : '';
      const v = (m && m[2]) || '';
      const c = {};
      if (k === 'AUTH' && v) {
        const [w, ir] = v.split(' ');
        return start(C, w, ir, 'pop3', st, pk);
      }
      C.q.push(c);
      if (k === 'USER') C.user = v;
      else if (k === 'PASS') c.L = login('pop3', 'user', C.user || '', v, of(st, pk, 1), pk);
      else if (k === 'APOP') c.L = login('pop3', 'apop', v.split(' ')[0], null, of(st, pk, 1), pk);
    },
    smtp(st, x, C, l, pk) {
      if (x.srv) {
        const k = +l.slice(0, 3);
        if (!C.au || l[3] === '-' || !k || k === 334) return;
        if (C.wait) told(C.wait, k === 235);
        C.au = C.wait = null;
        if (k === 235) C.over = 1;
        return;
      }
      if (C.au && !C.au.done) return sasl(C, 'smtp', l, st, pk);
      const m = /^AUTH ([\w-]+)(?: (\S+))?/i.exec(l);
      if (m) start(C, m[1], m[2], 'smtp', st, pk);
      else if (/^(MAIL FROM|DATA|BDAT)/i.test(l)) C.over = 1;
    },
    imap(st, x, C, l, pk, lit) {
      if (x.srv) {
        const m = /^(\S+) (OK|NO|BAD)\b/i.exec(l);
        if (!m || m[1] === '*' || m[1] !== C.tag) return;
        const ok = /OK/i.test(m[2]);
        if (C.wait) told(C.wait, ok);
        C.au = C.wait = null;
        C.tag = '';
        if (ok) C.over = 1;
        return;
      }
      if (C.au && !C.au.done) return sasl(C, 'imap', l, st, pk);
      const m = /^(\S+) (LOGIN|AUTHENTICATE|SELECT|EXAMINE) ([\s\S]*)$/i.exec(l);
      if (!m) return;
      const k = m[2].toUpperCase();
      if (k === 'SELECT' || k === 'EXAMINE') {
        C.over = 1;
        return;
      }
      C.tag = m[1];
      if (k === 'AUTHENTICATE') {
        const [w, ir] = m[3].split(' ');
        return start(C, w, ir, 'imap', st, pk);
      }
      const A = [];
      for (const y of m[3].matchAll(/"((?:[^"\\]|\\.)*)"|\x01(\d+)\x02|(\S+)/g)) {
        A.push(y[1] !== undefined ? y[1].replace(/\\(.)/g, '$1') : y[2] !== undefined ? lit[+y[2]] || '' : y[3]);
      }
      C.wait = login('imap', 'login', A[0] || '', A[1] || '', of(st, pk, 1), pk);
    },
  };
  function lines(st, x, C, b, o, e, pk) {
    while (o < e && !C.over) {
      if (x.left) {
        const n = Math.min(x.left, e - o);
        x.v += latin(b, o, o + n);
        o += n;
        if (!(x.left -= n)) {
          x.t += '\x01' + x.lit.length + '\x02';
          x.lit.push(x.v);
          x.v = '';
        }
        continue;
      }
      const c = b[o++];
      if (c !== 10) {
        if (!x.l && !x.t && c === 22) {
          x.off = 1;
          return;
        }
        if (x.l.length < 8000) x.l += String.fromCharCode(c);
        continue;
      }
      const l = x.l.replace(/\r$/, '');
      const z = x.k === 'imap' && !x.srv && /[{](\d{1,4})\+?[}]$/.exec(l);
      x.l = '';
      if (z && x.lit.length < 10) {
        x.t += l.slice(0, z.index).replace(/[\x01\x02]/g, '');
        x.left = +z[1];
        continue;
      }
      const w = x.t + l.replace(/[\x01\x02]/g, '');
      const lit = x.lit;
      x.t = '';
      x.lit = [];
      DO[x.k](st, x, C, w, pk, lit);
    }
    if (C.over) x.off = 1;
  }
  /* LDAP: only the simple bind has a password in it */
  function ldap(st, x, C, b, o, e, pk) {
    while (o < e) {
      if (x.skip) {
        const n = Math.min(x.skip, e - o);
        x.skip -= n;
        o += n;
        continue;
      }
      x.h = grown(x.h, b, o, Math.min(e, o + 4096));
      o = Math.min(e, o + 4096);
      for (; x.h;) {
        const h = x.h;
        if (h.length < 2) return;
        if (h[0] !== 0x30) {
          x.off = 1;
          x.h = null;
          return;
        }
        let n = h[1];
        let p = 2;
        if (n & 128) {
          const k = n & 127;
          if (k > 4 || !k) {
            x.off = 1;
            return;
          }
          if (h.length < 2 + k) return;
          n = 0;
          for (let i = 0; i < k; i++) n = n * 256 + h[p++];
        }
        if (n > 4000) {
          x.skip = Math.max(0, p + n - h.length);
          x.h = h.length > p + n ? h.slice(p + n) : null;
          continue;
        }
        if (h.length < p + n) return;
        bind(st, x, C, h.subarray(p, p + n), pk);
        x.h = h.length > p + n ? h.slice(p + n) : null;
      }
    }
  }
  function bind(st, x, C, b, pk) {
    let p = 0;
    const tlv = () => {
      if (p + 2 > b.length) return null;
      const t = b[p++];
      let n = b[p++];
      if (n & 128) {
        let k = n & 127;
        n = 0;
        while (k--) n = n * 256 + (b[p++] || 0);
      }
      const s = p;
      p += n;
      return p > b.length ? null : { t, s, e: p };
    };
    const id = tlv();
    const op = tlv();
    if (!id || !op || id.t !== 2) return;
    const no = hexs(b, id.s, id.e - id.s);
    p = op.s;
    if (op.t === 0x60 && !x.srv) {
      tlv();
      const nm = tlv();
      const au = tlv();
      if (!nm || !au || au.t !== 0x80 || au.s === au.e) return;
      const L = login('ldap', 'bind', latin(b, nm.s, nm.e), latin(b, au.s, au.e), of(st, pk, 1), pk);
      if (L) C.ids.set(no, L);
    } else if (op.t === 0x61 && x.srv && C.ids.has(no)) {
      const r = tlv();
      if (r) told(C.ids.get(no), b[r.s] === 0);
      C.ids.delete(no);
    }
  }
  /* Telnet: what the server asks says what the person is typing */
  const ASK_U = /(log ?in|user ?name|user|user ?id|usu[aá]rio|account|conta|cuenta)\s*[:>]\s*$/i;
  const ASK_P = /(password|passwd|passcode|pass|pin|senha|contrase[nñ]a|clave)( for [^:\n]{1,60})?\s*[:>]\s*$/i;
  const T_NO =
    /incorrect|fail|denied|invalid|bad (password|login|user)|incorret|inv[aá]lid|falhou|negado|denegad|err[oó]ne/i;
  const T_OK = /last login|welcome|bem-?vindo|bienvenid|[$#>%]\s*$/i;
  function telnet(st, x, C, b, o, e, pk) {
    let s = '';
    for (; o < e; o++) {
      const c = b[o];
      if (x.i === 1) {
        x.i = c === 250 ? 3 : c >= 251 && c <= 254 ? 2 : 0;
        if (c === 255 && !x.srv) s += '\xff';
        continue;
      }
      if (x.i === 2) {
        x.i = 0;
        continue;
      }
      if (x.i === 3) {
        if (c === 255) x.i = 4;
        continue;
      }
      if (x.i === 4) {
        x.i = c === 240 ? 0 : 3;
        continue;
      }
      if (c === 255) {
        x.i = 1;
        continue;
      }
      s += String.fromCharCode(c);
    }
    if (!s) return;
    x.n = (x.n || 0) + s.length;
    if (x.srv) {
      x.l = (x.l + s.replace(/\x1b\[[\d;?]*[A-Za-z]/g, '').replace(/\0/g, '')).slice(-400);
      const t = utf(x.l);
      if (C.wait) {
        const z = t.slice(-Math.min(t.length, 300));
        if (T_NO.test(z) || ASK_U.test(z) || (ASK_P.test(z) && !C.u2)) {
          told(C.wait, 0);
          C.wait = null;
        } else if (T_OK.test(z)) {
          told(C.wait, 1);
          C.wait = null;
        }
      }
      if (ASK_P.test(t)) C.want = 'p';
      else if (ASK_U.test(t)) C.want = 'u';
      if (x.n > 1 << 20 && !C.wait) C.over = x.off = 1;
      return;
    }
    for (const c of s) {
      if (c === '\r' || c === '\n') {
        const l = x.l;
        x.l = '';
        if (!l && c === '\n') continue;
        const w = C.want;
        C.want = '';
        const S = st.peer && st.peer.ex;
        if (!l) continue;
        if (w === 'u') C.user = l;
        else if (w === 'p') {
          C.wait = login('telnet', 'user', C.user || '', l, of(st, pk, 1), pk);
          C.user = '';
          if (S) S.l = '';
        }
      } else if (c === '\b' || c === '\x7f') x.l = x.l.slice(0, -1);
      else if (c === '\x15') x.l = '';
      else if (c >= ' ' && x.l.length < 500) x.l += c;
    }
  }

  /* messages */
  function text(M, ct, u, cs) {
    // one part that can be read
    if (kept > LALL) {
      M.big = 1;
      return;
    }
    if (u.length > LTXT * 3) {
      M.big = 1;
      u = u.subarray(0, LTXT * 3);
    }
    const s = charset(u, cs || param(';' + ct.replace(/^[^;]*;?/, ''), 'charset'));
    let t = s;
    if (/html/i.test(ct)) {
      const p = pageText(s);
      t = tidyT(p.text);
      for (const l of p.links) if (M.links.length < 300) M.links.push(linkOf(l));
      M.imgs += p.imgs.length;
      if (M.page.length < LTXT) M.page += (M.page ? '\n\n' : '') + t.slice(0, LTXT);
    } else {
      t = tidyT(s);
      if (M.text.length < LTXT) M.text += (M.text ? '\n\n' : '') + t.slice(0, LTXT);
    }
    if (t.length > LTXT) M.big = 1;
    kept += Math.min(t.length, LTXT);
  }
  const one = (s) =>
    tidyT(words(s || ''))
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 1000);
  function heads(M, g) {
    const v = (k) => g.get(k) || '';
    for (const [a, b] of [
      ['from', 'from'],
      ['to', 'to'],
      ['cc', 'cc'],
      ['subj', 'subject'],
      ['rto', 'reply-to'],
      ['id', 'message-id'],
    ]) {
      if (v(b)) M[a] = one(v(b));
    }
    const d = Date.parse(v('date').replace(/\([^)]*\)/g, ''));
    if (d === d) M.date = d / 1000;
    const A = v('authentication-results');
    if (A) {
      for (const k of ['spf', 'dkim', 'dmarc']) {
        const m = new RegExp('\\b' + k + '\\s*=\\s*(\\w+)', 'i').exec(A);
        if (m) M.auth[k] = m[1].toLowerCase();
      }
    }
  }
  const blank = (f) => ({
    key: f.key,
    i: f.i,
    t: f.t,
    p: f.p,
    tls: f.tls,
    up: f.up,
    a: f.a,
    ap: f.ap,
    b: f.b,
    port: f.port,
    from: '',
    to: '',
    cc: '',
    subj: '',
    rto: '',
    id: '',
    date: 0,
    who: '',
    rcpt: [],
    code: 0,
    ans: '',
    auth: {},
    text: '',
    page: '',
    links: [],
    imgs: 0,
    size: 0,
    st: 'ok',
    n: 1,
    big: 0,
  });
  function letter(f, b, g, who, lost) {
    if (f.p !== 'smtp' && !MH.some((k) => g.has(k))) return null;
    if (MS.length >= LMAX) {
      more++;
      return null;
    }
    const M = blank(f);
    M.who = who || '';
    M.size = b.length;
    if (lost && lost.length) M.st = 'cut';
    heads(M, g);
    const k = [f.p, f.a, f.b, M.id || [M.from, M.subj, M.date].join('|'), b.length].join('\x01');
    const was = TOLD.get(k);
    if (was && M.id) {
      was.n++;
      f.ml = was;
      return was;
    }
    TOLD.set(k, M); // the same message, read again by the same person
    const see = () => {};
    see.text = (ct, u) => text(M, ct, u);
    mime(b, 0, b.length, see);
    MS.push(M);
    f.ml = M;
    return M;
  }
  // a message that was read in parts (IMAP). A: what is known of it; f gives the place
  function partial(A, f) {
    if (A.ml) return A.ml;
    if (MS.length >= LMAX) {
      more++;
      return null;
    }
    const M = (A.ml = blank(f));
    M.st = 'ok';
    M.part = 1;
    if (A.g) heads(M, A.g);
    MS.push(M);
    return M;
  }

  return {
    bytes(st, b, o, e, pk) {
      let x = st.ex;
      if (x === undefined) {
        const s = KIND[st.sp];
        const c = KIND[st.dp];
        const k = c || s;
        x = st.ex = k
          ? { k, srv: !c || (s && st.sp < st.dp) ? 1 : 0, l: '', t: '', v: '', lit: [], left: 0, i: 0, off: 0 }
          : 0;
      }
      if (!x || x.off) return;
      const C =
        st.ec ||
        (st.ec = st.peer && st.peer.ec) ||
        (st.ec = { q: [], user: '', au: null, wait: null, tag: '', ids: new Map(), want: '', over: 0 });
      if (C.over) {
        x.off = 1;
        return;
      }
      if (x.k === 'ldap') ldap(st, x, C, b, o, e, pk);
      else if (x.k === 'telnet') telnet(st, x, C, b, o, e, pk);
      else lines(st, x, C, b, o, e, pk);
    },
    gap(st) {
      const x = st.ex;
      if (!x) return;
      x.l = x.t = x.v = '';
      x.lit = [];
      x.left = x.i = 0;
      x.h = null;
      x.skip = 0;
      if (x.k === 'ldap') x.off = 1;
      const C = st.ec;
      if (C) {
        C.q = [];
        C.au = C.wait = null;
      }
    },
    close(st) {
      st.ex = undefined;
    },
    // the headers of a request
    ask(r, g, pk, st, p) {
      const at = of(st, pk, 1);
      r.lg = null;
      const put = (L, form) => {
        if (L) (r.lg = r.lg || []).push([L, form]);
      };
      for (const [h, x] of [
        ['authorization', ''],
        ['proxy-authorization', 'p'],
      ]) {
        const v = g(h);
        if (!v) continue;
        const m = /^\s*(\w+)\s+([\s\S]*)$/.exec(v);
        if (!m) continue;
        const k = m[1].toLowerCase();
        const host = x ? '' : r.host;
        if (k === 'basic') {
          const t = b64s(m[2]);
          const i = t.indexOf(':');
          if (i >= 0) put(login(p, x + 'basic', t.slice(0, i), t.slice(i + 1), at, pk, host));
        } else if (k === 'digest') {
          const u = /username="((?:[^"\\]|\\.)*)"/i.exec(m[2]);
          if (u) put(login(p, x + 'digest', u[1], null, at, pk, host));
        } else if (k === 'ntlm' || k === 'negotiate') {
          const u = ntlmUser(m[2]);
          if (u) put(login(p, x + 'ntlm', u, null, at, pk, host));
        }
      }
      const i = r.url.indexOf('?');
      if (i >= 0) {
        const u = pick(query(r.url.slice(i + 1).split('#')[0]));
        if (u) put(login(p, 'url', u[0], u[1], at, pk, r.host), 1);
      }
    },
    code(r, c) {
      if (!r) return;
      r.code = c;
      for (const [L, form] of r.lg || []) {
        if (c === 401 || c === 407 || (form && c === 403)) told(L, 0);
        else if (!form && c >= 200 && c < 400) told(L, 1);
      }
      r.lg = null;
    },
    // a form, or the text that a page sent
    form(f, L, how) {
      const u = pick(L);
      const r = f.ref;
      if (!u) return;
      const l = login(
        f.p,
        how,
        u[0],
        u[1],
        { a: f.a, ap: f.ap, b: f.b, port: f.port, tls: f.tls },
        f,
        (r && r.host) || '',
      );
      if (!l || !r) return;
      if (r.code) {
        if (r.code === 401 || r.code === 403) told(l, 0);
      } else (r.lg = r.lg || []).push([l, 1]);
    },
    json(f) {
      try {
        this.form(f, flatJ(JSON.parse(new TextDecoder().decode(f.head))), 'json');
      } catch {}
    },
    letter,
    partial,
    text,
    heads,
    // small pictures are kept, to be shown in the list
    pic(f, was, u) {
      if (f.pic === undefined) {
        const n = (was ? was.length : 0) + u.length;
        if (n < 12) return;
        const h = was ? grown(was, u, 0, u.length) : u;
        const k = sniff(h.subarray(0, 64), '', '');
        if (k[0] !== 'img' || !/^(png|jpg|gif|webp|bmp)$/.test(k[1])) {
          f.pic = 0;
          return;
        }
        f.pic = [h.slice()];
        f.pt = k[1];
        f.pn = n;
      } else {
        f.pic.push(u.slice());
        f.pn += u.length;
      }
      if (f.pn > PICMAX || kept + f.pn > LALL + PICALL) f.pic = 0;
    },
    shown(f) {
      if (
        f.pic &&
        f.pic.length &&
        f.sha &&
        this.pn < PICALL &&
        ((n) => n > 0 && n <= 5e7)(pixels(f.pic.length > 1 ? cat(...f.pic) : f.pic[0], f.pt))
      ) {
        this.pn += f.pn;
        PIC.set(f.key, new Blob(f.pic, { type: 'image/' + (f.pt === 'jpg' ? 'jpeg' : f.pt) }));
      }
      f.pic = 0;
    },
    pn: 0,
    end(cap) {
      const t0 = cap.t0 || 0;
      const ts = (x) => {
        x.ts = t0 + x.t;
        return x;
      };
      for (const M of MS) {
        M.rcpt = M.rcpt || [];
        const a = mbox(M.from);
        const r = mbox(M.rto);
        M.rdiff = !!(a && r && a.split('@')[1] !== r.split('@')[1]);
        if (!M.links.length && M.text) {
          for (const m of M.text.matchAll(/https?:\/\/[^\s<>"')\]]{4,500}/gi)) {
            if (M.links.length >= 300) break;
            if (!M.links.some((l) => l.to === m[0])) M.links.push(linkOf([m[0], m[0]]));
          }
        }
      }
      return {
        logins: [...LG.values()].map(ts).sort((a, b) => a.ts - b.ts || a.i - b.i),
        lover: over,
        mails: MS.map(ts).sort((a, b) => a.ts - b.ts || a.i - b.i),
        mover: more,
        pics: PIC,
      };
    },
  };
}
