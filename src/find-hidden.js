/* Data hidden in the headers: letters in numbers that should mean nothing, and fields that should be empty. */

// bytes that a text uses: from the space to ~, and tab and the ends of a line
const LETTER = new Uint8Array(256).map((_, b) => (b > 31 && b < 127) || b === 9 || b === 10 || b === 13);
/** The number is made of letters, from the first byte. Zeros may fill the end: some programs send one letter at a time. */
function spelled(v, n) {
  let zero = !(v >>> (8 * n - 8));
  if (zero) return false;
  for (let k = n - 2; k >= 0; k--) {
    const b = (v >>> (8 * k)) & 255;
    if (!b) zero = true;
    else if (zero || !LETTER[b]) return false;
  }
  return LETTER[v >>> (8 * n - 8)] === 1;
}
const swap = (v) => ((v & 255) << 8) | (v >> 8);
/** A counter also goes by numbers that look like letters: most steps are small and forward, in one of the two orders of the bytes. */
const climbs = (L, near, size) => {
  let n = 0;
  for (let i = 1; i < L.length; i++) {
    const d = L[i] - L[i - 1];
    if ((d < 0 ? d + size : d) < near) n++;
  }
  return n >= 0.7 * (L.length - 1);
};
/** Several counters mixed, one for each connection: the numbers sit side by side, in few groups. */
const huddles = (L) => {
  const v = [...new Set(L)].sort((a, b) => a - b);
  let g = 1;
  for (let i = 1; i < v.length; i++) if (v[i] - v[i - 1] > 8) g++;
  return g <= Math.max(2, v.length / 4);
};
const counted = (L) => {
  const R = L.map(swap);
  return climbs(L, 2048, 65536) || climbs(R, 2048, 65536) || huddles(L) || (L.some((v) => v & 255) && huddles(R));
};
// a long text repeats numbers and would look like a group of them, so each stretch is judged alone
const STRETCH = 32;
const steady = (L, bad) => {
  for (let i = 0; i === 0 || i + STRETCH / 2 <= L.length; i += STRETCH) if (bad(L.slice(i, i + STRETCH))) return false;
  return true;
};
/** Conversations and numbers of one machine to another, in order. Only an unbroken line of letters is kept. */
class Lines {
  constructor(min, fits) {
    this.min = min;
    this.fits = fits;
    this.on = new Map();
    this.out = new Map();
  }
  add(k, i, v, text) {
    const l = this.on.get(k);
    if (text) {
      if (!l) this.on.set(k, { i: [i], v: [v] });
      else if (l.v[l.v.length - 1] !== v) {
        l.i.push(i); // the same number again is a copy, or the same packet sent twice
        l.v.push(v);
      }
    } else if (l) {
      this.end(k, l);
      this.on.delete(k);
    }
  }
  end(k, l) {
    if (l.v.length < this.min || !this.fits(l.v)) return;
    const o = this.out.get(k);
    if (o) {
      o.i.push(...l.i);
      o.v.push(...l.v);
    } else this.out.set(k, l);
  }
  done() {
    for (const [k, l] of this.on) this.end(k, l);
    return [...this.out.values()];
  }
}

/* ---------- what the letters say ---------- */
// how common each letter is in English, Portuguese and Spanish, taken together, in thousandths
const COMMON = [104, 12, 36, 45, 125, 13, 14, 22, 68, 3, 3, 40, 32, 64, 86, 25, 5, 66, 73, 67, 34, 11, 9, 3, 9, 3];
const likely = (s) => {
  let t = 0;
  let n = 0;
  for (const c of s.toLowerCase()) {
    const k = c.charCodeAt(0) - 97;
    if (k >= 0 && k < 26) {
      t += Math.log(COMMON[k]);
      n++;
    }
  }
  return n ? t / n : 0;
};
const turned = (s, by) =>
  s.replace(/[a-z]/gi, (c) => {
    const z = c < 'a' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - z + by) % 26) + z);
  });
const clearText = (s) => {
  if (s.length < 6) return false;
  for (let i = 0; i < s.length; i++) if (!LETTER[s.charCodeAt(i) & 255] || s.charCodeAt(i) > 255) return false;
  return true;
};
/** The most likely text, and how it was written: {s, how: ['Base64', 'ROT13']}. It is a guess, and the finding says so. */
function unveil(raw, deep = 0) {
  const s = raw.replace(/[\s=]+$/, '');
  const next = (t, how) => {
    const r = deep < 2 ? unveil(t, deep + 1) : { s: t, how: [] };
    return { s: r.s, how: [how, ...r.how] };
  };
  const one = s.replace(/[\r\n]/g, '');
  if (one.length >= 12 && /^[0-9a-f]+$/i.test(one)) {
    for (const from of [0, 1]) {
      const t = (one.slice(from).match(/../g) || []).map((x) => String.fromCharCode(parseInt(x, 16))).join('');
      if (clearText(t)) return next(t, 'hex');
    }
  }
  if (one.length >= 12 && /^[\w+/-]+$/.test(one)) {
    // the capture may start in the middle of a group of four
    for (let from = 0; from < 4; from++) {
      const u = one.slice(from).replace(/-/g, '+').replace(/_/g, '/');
      let t = '';
      for (let i = 0; i + 1 < u.length; i += 4) {
        const g = u.slice(i, i + 4);
        if (g.length > 1) t += atob(g.padEnd(4, '='));
      }
      if (clearText(t)) return next(t, 'Base64');
    }
    // capitals, small letters and numbers all mixed, and what comes out is not a text: it was probably encrypted first
    const turns = (one.match(/[a-z](?=[A-Z0-9])|[A-Z](?=[a-z0-9])|[0-9](?=[a-zA-Z])/g) || []).length;
    if (one.length >= 24 && turns > one.length * 0.45) return { s: raw, how: ['Base64'], shut: 1 };
  }
  const letters = (s.match(/[a-z]/gi) || []).length;
  if (letters >= 12 && letters >= s.length * 0.4) {
    let best = 0;
    let top = likely(s);
    const was = top;
    for (let by = 1; by < 26; by++) {
      const l = likely(turned(s, by));
      if (l > top) {
        top = l;
        best = by;
      }
    }
    if (best && top - was > 0.45) return { s: turned(s, best), how: ['ROT' + (26 - best)] };
  }
  return { s, how: [] };
}
const lettersOf = (L, n) => {
  let s = '';
  for (const v of L) {
    for (let k = n - 1; k >= 0; k--) {
      const b = (v >>> (8 * k)) & 255;
      if (b) s += String.fromCharCode(b);
    }
  }
  return s;
};

const KNOCK = 0xc123d; // SYNful Knock: how much the sequence of the SYN is ahead of the number that it confirms
/** Text in the first number of TCP or in the number of the IP packet, fields that should be empty, and the knock of SYNful Knock. */
function findHidden(x) {
  const { P, C, D, uc, F_ } = x;
  const tcp = PROTO.indexOf('TCP');
  const isn = new Lines(5, (L) => new Set(L.map((v) => v >>> 16)).size >= 3 && !climbs(L, 2 ** 24, 2 ** 32));
  const ids = new Lines(12, (L) => new Set(L).size >= 6 && steady(L, counted));
  const odd = new Map();
  const knock = new Map();
  for (let n = 0; n < P.length; n++) {
    const h = P.h[n];
    const k = P.src[n] * 2 ** 26 + P.dst[n];
    if (h & HAS.id && !(h & BIT.frag)) ids.add(k, n, P.id[n], spelled(P.id[n], 2));
    if (P.proto[n] !== tcp || h & BIT.noseq) continue;
    if (P.hx && P.hx[n] && !(h & BIT.bad)) (odd.get(k) || odd.set(k, []).get(k)).push(n);
    if ((P.fl[n] & 6) !== 2) continue;
    isn.add(k, n, P.seq[n], spelled(P.seq[n], 4));
    if (!(P.fl[n] & 16) && (P.seq[n] - P.ack[n]) >>> 0 === KNOCK) knock.set(P.at(n).c, n);
  }
  const talk = (L) => uc(L.map((n) => C[P.at(n).c]));
  const way = (L) => {
    const p = P.at(L[0]);
    return {
      cl0: p.src,
      ip: p.dst,
      sub: p.src + '|' + p.dst,
      t: p.t,
      ws: wip(p.src, 'src') + ' && ' + wip(p.dst, 'dst'),
    };
  };
  const text = (sig, l, size, more) => {
    const s = lettersOf(l.v, size);
    const g = unveil(s);
    const w = way(l.i);
    F_(sig, talk(l.i), {
      ...w,
      proof: l.i,
      n: l.i.length,
      len: s.length,
      how: g.how.join(' + '),
      shut: g.shut ? 1 : '',
      ws: w.ws + more,
    });
    D[D.length - 1].hid = { s: g.s.slice(0, 4000), raw: s.slice(0, 4000) }; // may be a password: the page covers it, and nothing else receives it
  };
  for (const l of isn.done()) text('isn-text', l, 4, ' && tcp.flags.syn == 1');
  for (const l of ids.done()) text('ipid-text', l, 2, '');
  for (const L of odd.values()) {
    const v = new Set(L.map((n) => P.hx[n]));
    if (L.length < 5 || v.size < 3) continue;
    const w = way(L);
    const rs = L.filter((n) => (P.hx[n] - 1) >>> 16).length;
    const up = L.filter((n) => (P.hx[n] - 1) & 65535).length;
    F_('tcp-rsvd', talk(L), {
      ...w,
      proof: L,
      n: L.length,
      vals: v.size,
      rs: rs || '',
      up: up || '',
      ws: w.ws + ' && ((tcp.flags.urg == 0 && tcp.urgent_pointer > 0) || tcp.flags & 0xe00)',
    });
  }
  const doors = new Map();
  for (const [id, n] of knock) {
    const c = C[id];
    if (c) (doors.get(c.b + '|' + c.port) || doors.set(c.b + '|' + c.port, []).get(c.b + '|' + c.port)).push([c, n]);
  }
  for (const L of doors.values()) {
    // the implant copies the number that came, so its reply keeps the same distance
    const back = L.flatMap(([c]) => {
      const i = c.pk.find((n) => (P.fl[n] & 18) === 18);
      return i !== undefined && (P.ack[i] - P.seq[i]) >>> 0 === KNOCK + 1 ? [i] : [];
    });
    F_(
      'synful',
      L.map((l) => l[0]),
      {
        proof: [...L.map((l) => l[1]), ...back].sort((a, b) => a - b),
        n: L.length,
        hit: back.length ? 1 : '',
        sev: back.length ? 'crit' : 'warn',
        t: P.at(L[0][1]).t,
      },
    );
  }
}
