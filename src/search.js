/* ---------- a word inside the packets ----------
     The capture is read once more, and what each side sent is searched in order, so a word that was cut between two packets is found too. It also looks
     inside what files.js opens on the way: compressed answers, HTTP/2 and HTTP/3, and the parts of e-mails in base64. With Boss Mode, inside TLS as well.
     q: {mode: 'text', 're' or 'hex', s, cs: 1 when capitals matter} */
const SMAX = 5000;
const BEF = 48;
const AFT = 64;
const RLONG = 1024;
const hexOf = (s) => {
  const t = s
    .replace(/0x|\\x/gi, ' ')
    .replace(/[\s:,;-]+/g, ' ')
    .trim();
  if (!t || !/^[0-9a-f ]+$/i.test(t)) return null;
  const o = [];
  for (const w of t.split(' ')) {
    if (w.length > 1 && w.length & 1) return null;
    if (w.length === 1) o.push(parseInt(w, 16));
    else for (let i = 0; i < w.length; i += 2) o.push(parseInt(w.slice(i, i + 2), 16));
  }
  return Uint8Array.from(o);
};
// what to look for. Throws the reason when it can not be done
function needle(q) {
  const no = (k) => {
    throw new Error(k);
  };
  const s = q.s;
  if (!s || !s.trim()) no('sr.e.empty');
  if (s.length > 1000) no('sr.e.long');
  if (q.mode === 'hex') {
    const b = hexOf(s);
    if (!b) no('sr.e.hex');
    if (b.length < 2) no('sr.e.short');
    return { P: [{ b, how: 'hex' }], fold: 0 };
  }
  if (q.mode === 're') {
    // the content is read as one character for each byte. A letter with an accent is looked for as one byte and as UTF-8
    let src = '';
    let inC = 0;
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === '\\') {
        src += c + (s[++i] || '');
        continue;
      }
      if (c === '[') inC = 1;
      else if (c === ']') inC = 0;
      if (c < '\x80' || inC) {
        src += c;
        continue;
      }
      const ch = String.fromCodePoint(s.codePointAt(i));
      if (ch.length > 1) i++;
      const v = new Set([ch.length > 1 ? null : ch]);
      for (const x of q.cs ? [ch] : [ch.toLowerCase(), ch.toUpperCase()]) v.add(W1252.decode(txt8(x)));
      v.delete(null);
      src += '(?:' + [...v].map((x) => x.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&')).join('|') + ')';
    }
    let re;
    try {
      re = new RegExp(src, 'gm' + (q.cs ? '' : 'i'));
    } catch {
      no('sr.e.re');
    }
    if (new RegExp(re.source, re.flags.replace('g', '')).test('')) no('sr.e.re0');
    return { re };
  }
  const P = [];
  const add = (b, how) => {
    if (b.length < 2) return;
    const k = hexs(b, 0, b.length);
    if (!P.some((p) => p.k === k)) P.push({ b, how, k });
  };
  const forms = q.cs ? [s] : [...new Set([s.toLowerCase(), s.toUpperCase(), s])];
  for (const f of forms) {
    add(txt8(f), 'utf8');
    if (/[\x80-\xff]/.test(f) && !/[^\x00-\xff]/.test(f)) add(u8of(f), 'latin1');
    const w = new Uint8Array(f.length * 2);
    for (let i = 0; i < f.length; i++) {
      const c = f.charCodeAt(i);
      w[i * 2] = c & 255;
      w[i * 2 + 1] = c >> 8;
    }
    add(w, 'utf16');
    const e = encodeURIComponent(f.toWellFormed ? f.toWellFormed() : f);
    if (e !== f) {
      add(txt8(e), 'pct');
      if (/%20/.test(e)) add(txt8(e.replace(/%20/g, '+')), 'pct');
    }
  }
  if (txt8(s).length < 2) no('sr.e.short');
  return { P, fold: q.cs ? 0 : 1 };
}
const W1252 = new TextDecoder('windows-1252');

/* Everything that can be read in a capture, one channel for each direction of a conversation or content that was opened on the way (files.js).
     H: {chan(info, via), feed(c, b, o, e, pk, last), finish(c), dns: 1 to write the names of DNS with dots}. EAR: who also listens for logins */
function channels(H, EAR = null) {
  const { chan, feed, finish } = H;
  let blind = 0;
  const info = (st, pk, x) => {
    const a = pk.src + (pk.sp ? ':' + pk.sp : '');
    const b = pk.dst + (pk.dp ? ':' + pk.dp : '');
    return {
      key: (a < b ? a + '>' + b : b + '>' + a) + pk.proto,
      pk: { i: pk.i, t: pk.t },
      x: {
        p: pk.proto || '',
        a: pk.src || '',
        ap: pk.sp || 0,
        b: pk.dst || '',
        bp: pk.dp || 0,
        tls: st && st.dec ? 1 : 0,
        ...x,
      },
    };
  };
  // names of DNS come with the size of each piece where the dots should be
  const dotted = (b, o, e) => {
    const r = b.slice(o, e);
    for (let i = 12; i < r.length;) {
      const l = r[i];
      let k = 1;
      if (l < 1 || l > 63 || i + l >= r.length) {
        i++;
        continue;
      }
      while (k <= l && r[i + k] > 32 && r[i + k] < 127) k++;
      if (k <= l) {
        i++;
        continue;
      }
      r[i] = 46;
      i += l + 1;
    }
    return r;
  };
  const F2 = collector(null, EAR, {
    begin(f, st, pk, up, p) {
      const x = up ? pk : { ...pk };
      f.hx = chan(info(p === 'h3' ? { dec: 1 } : st, x), f.enc ? 'zip' : p === 'http' ? 'body' : 'h2');
      if (f.enc) f.hx.from = { i: pk.i, t: pk.t };
    },
    body(f, b, o, e, pk) {
      feed(f.hx, b, o, e, pk || f.hx.from);
    },
    seam(f) {
      const c = f.hx;
      (c.seams = c.seams || []).push(c.at + (c.b ? c.b.length : 0));
    },
    end(f) {
      if (f.hx) {
        if (f.enc && (f.cut || f.shutz || f.big)) blind++;
        finish(f.hx);
        f.hx = null;
      }
    },
    heads(st, L, pk) {
      const u = txt8(L.map((x) => x[0] + ': ' + x[1]).join('\r\n') + '\r\n');
      feed(chan(info(st, pk), 'head'), u, 0, u.length, pk, 1);
    },
    whole(u, pk, st, via) {
      if (u.length) feed(chan(info(st, pk), via), u, 0, u.length, pk, 1);
    },
    letter(b, g, pk, st) {
      const s = [...g]
        .filter(([k, v]) => /=\?[^?]+\?[bq]\?/i.test(v))
        .map(([k, v]) => k + ': ' + words(v))
        .join('\r\n');
      if (s) this.whole(txt8(s), pk, st, 'mail');
      const see = () => {};
      see.leaf = (u, enc) => {
        if (enc === 'base64' || enc === 'quoted-printable') this.whole(u, pk, st, 'mail');
      };
      mime(b, 0, b.length, see);
    },
  });
  return {
    set at(v) {
      F2.at = v;
    },
    h3head: F2.h3head,
    h3body: F2.h3body,
    h3hole: F2.h3hole,
    h3end: F2.h3end,
    bytes(st, b, o, e, pk) {
      F2.bytes(st, b, o, e, pk);
      const x = st.fx;
      if (x && x.k === 'h2' && !x.off) return;
      if (!st.hc) st.hc = chan(info(st, pk), 'raw');
      feed(st.hc, b, o, e, pk);
    },
    gap(st, n) {
      F2.gap(st, n);
      if (st.hc) {
        finish(st.hc);
        st.hc = null;
      }
    },
    close(st, whole, i) {
      F2.close(st, whole, i);
      if (st.hc) {
        finish(st.hc);
        st.hc = null;
      }
    },
    udp(pk, b, o, e) {
      const dns = H.dns && [pk.sp, pk.dp].some((p) => p === 53 || p === 5353 || p === 5355);
      const u = dns ? dotted(b, o, e) : b;
      const s = dns ? 0 : o;
      feed(chan(info(null, pk), dns ? 'dns' : 'raw'), u, s, s + e - o, pk, 1);
      return F2.udp(pk, b, o, e);
    },
    // a packet that is not TCP or UDP: all of it
    raw(pk, b, o, e) {
      feed(chan(info(null, pk), 'raw'), b, o, e, pk, 1);
    },
    // for who reads only a part of the bytes (strings.js): the channel of a stream, and a packet that is encrypted
    fresh: (st, pk) => chan(info(st, pk), 'raw'),
    closed: F2.udp,
    wait: () => F2.flush(),
    flush: () => F2.flush(),
    over: (cap) => F2.end(cap),
    blind: () => blind,
  };
}

function looker(q, see) {
  const N = needle(q);
  const re = N.re;
  const F = new Uint8Array(256);
  for (let i = 0; i < 256; i++) F[i] = N.fold && i > 64 && i < 91 ? i + 32 : i;
  let max = 0;
  let min = 1e9;
  if (!re) {
    for (const p of N.P) {
      if (N.fold) p.b = p.b.map((x) => F[x]);
      max = Math.max(max, p.b.length);
      min = Math.min(min, p.b.length);
    }
  }
  // all the ways to write it are looked for at once, two bytes at a time, jumping over what can not be the start of any (Wu and Manber)
  const SK = re ? null : new Uint8Array(65536).fill(Math.min(255, min - 1));
  const AT = new Map();
  if (!re) {
    for (const p of N.P) {
      for (let i = 1; i < min; i++) {
        const k = (p.b[i - 1] << 8) | p.b[i];
        const d = min - 1 - i;
        if (d < SK[k]) SK[k] = d;
        if (!d) {
          if (!AT.has(k)) AT.set(k, []);
          AT.get(k).push(p);
        }
      }
    }
  }
  const CARRY = re ? RLONG : Math.max(BEF, max - 1);
  let W = new Uint8Array(1 << 17);
  let hits = [];
  let n = 0;
  const PAIRS = new Set();
  // c: one direction of a conversation, or one content. at: how many bytes came before what is kept in c.b. pk: which packet brought each piece
  const chan = (info, via) => ({ info, via, b: null, at: 0, pk: [], done: 0, open: null, seams: null });
  function hit(c, s, e, how, end) {
    const abs = c.at + s;
    if (c.seams) {
      if (!c.seams.some((x) => x > abs && x < c.at + e)) return;
    }
    let k = c.pk.length - 1;
    while (k && c.pk[k][0] > abs) k--;
    const pk = c.pk[k] ? c.pk[k][1] : c.info.pk;
    const I = c.info;
    n++;
    if (PAIRS.size < 100000) PAIRS.add(I.key);
    if (n > SMAX) return;
    const h = {
      i: pk.i,
      t: pk.t,
      ...I.x,
      via: c.via,
      how,
      pre: W.slice(Math.max(0, s - BEF), s),
      m: W.slice(s, Math.min(e, s + 300)),
      post: W.slice(e, Math.min(end, e + AFT)),
      cut: e - s > 300 ? 1 : 0,
    };
    if (h.post.length < AFT) (c.open = c.open || []).push(h);
    hits.push(h);
  }
  // last: nothing comes after it
  function feed(c, b, o, e, pk, last) {
    const old = c.b ? c.b.length : 0;
    if (c.open) {
      c.open = c.open.filter((h) => {
        h.post = grown(h.post, b, o, Math.min(e, o + AFT - h.post.length));
        return h.post.length < AFT;
      });
      if (!c.open.length) c.open = null;
    }
    if (e - o > 1 << 20) {
      for (let p = o; p < e; p += 1 << 20) feed(c, b, p, Math.min(e, p + (1 << 20)), pk, last && p + (1 << 20) >= e);
      return;
    }
    const z = old + e - o;
    if (z > W.length) W = new Uint8Array(z * 2);
    if (old) W.set(c.b);
    if (e > o) W.set(b.subarray(o, e), old);
    if (e > o && pk && (!c.pk.length || c.pk[c.pk.length - 1][1].i !== pk.i)) {
      c.pk.push([c.at + old, { i: pk.i, t: pk.t }]);
    }
    if (re) {
      c.wait = (c.wait || 0) + e - o;
      if (!last && c.wait < 6144) {
        c.b = grown(c.b, b, o, e);
        return;
      }
      c.wait = 0;
    } // a pattern is slow to start: it waits for a few packets
    if (re) {
      const s = W1252.decode(W.subarray(0, z));
      re.lastIndex = Math.max(c.at ? 1 : 0, c.done - c.at);
      for (let m; (m = re.exec(s));) {
        if (!m[0]) {
          re.lastIndex++;
          continue;
        }
        const y = m.index + m[0].length;
        if (y === z && !last && z - m.index < RLONG) break;
        hit(c, m.index, y, 're', z);
        c.done = c.at + y;
      }
    } else {
      for (let i = min - 1; i < z;) {
        const k = (F[W[i - 1]] << 8) | F[W[i]];
        const d = SK[k];
        if (d) {
          i += d;
          continue;
        }
        const s = i - min + 1;
        for (const p of AT.get(k) || []) {
          const L = p.b;
          const y = s + L.length;
          if (y > z || y <= old || c.at + s < c.done) continue;
          let j = 0;
          while (j < L.length && F[W[s + j]] === L[j]) j++;
          if (j === L.length) {
            hit(c, s, y, p.how, z);
            c.done = c.at + y;
            break;
          }
        }
        i++;
      }
    }
    if (last) return;
    const keep = Math.min(CARRY, z);
    c.b = W.slice(z - keep, z);
    c.at += z - keep;
    while (c.pk.length > 1 && c.pk[1][0] <= c.at) c.pk.shift();
    if (c.seams) c.seams = c.seams.filter((x) => x > c.at);
  }
  const NONE = new Uint8Array(0);
  const finish = (c) => {
    if (re && c.b) feed(c, NONE, 0, 0, null, 1);
    c.b = null;
  };
  const F2 = channels({ chan, feed, finish, dns: q.mode !== 'hex' });
  // the reading asks this object for each thing; what is written here comes before what channels does
  return Object.assign(F2, {
    async flush() {
      await F2.wait();
      if (see && hits.length) {
        const L = hits;
        hits = [];
        see(L.map(shown), n);
      } else if (see) see(null, n);
    },
    async end(cap) {
      await F2.over(cap);
      await this.flush();
      return { n, convs: PAIRS.size, blind: F2.blind(), max: SMAX };
    },
  });
  // bytes as something that can be read. In hex, also as numbers
  function shown(h) {
    const w = h.how === 'utf16';
    const dec = (u, at) => {
      if (w) {
        const r = at < 0 && u.length & 1 ? u.subarray(1) : u;
        return new TextDecoder('utf-16le').decode(r.subarray(0, r.length & ~1));
      }
      return u;
    };
    const all = w ? null : grown(grown(h.pre, h.m, 0, h.m.length), h.post, 0, h.post.length);
    const utf8 =
      !w &&
      (() => {
        try {
          new TextDecoder('utf-8', { fatal: true }).decode(all.subarray(0, all.length));
          return 1;
        } catch {
          return edge(all);
        }
      })();
    const say = (u) => (w ? dec(u, 0) : (utf8 ? new TextDecoder() : W1252).decode(u));
    const clean = (s) =>
      s
        .replace(/\r\n/g, '↵')
        .replace(/[\n\r]/g, '↵')
        .replace(/\t/g, ' ')
        .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2028\u2029\u2060-\u2069\ufeff]/g, '·')
        .replace(/\ufffd+/g, '·');
    const o = { ...h, pre: clean(w ? dec(h.pre, -1) : say(h.pre)), m: clean(say(h.m)), post: clean(say(h.post)) };
    if (h.how === 'hex') {
      o.hx = [h.pre.slice(-8), h.m.subarray(0, 64), h.post.subarray(0, 8)].map((u) => [...u].map(hex2).join(' '));
    }
    return o;
  }
  // UTF-8 that was cut at the ends is still UTF-8
  function edge(u) {
    let a = 0;
    let z = u.length;
    while (a < 3 && (u[a] & 0xc0) === 0x80) a++;
    for (let k = 1; k < 4 && k <= z; k++) {
      const c = u[z - k];
      if ((c & 0xc0) === 0x80) continue;
      if (c >= 0xc0) z -= k;
      break;
    }
    try {
      new TextDecoder('utf-8', { fatal: true }).decode(u.subarray(a, z));
      return 1;
    } catch {
      return 0;
    }
  }
}
// see(list or null, how many so far): what was found since the last time
async function searchIn(src, opt, q, prog, see) {
  const H = looker(q, see);
  const cap = await decode(src, (p) => prog && prog(p), false, { ...opt, lean: H });
  return { ...(await H.end(cap)), t0: cap.t0 || 0 };
}
