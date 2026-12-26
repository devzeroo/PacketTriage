/* ---------- Boss Mode: TLS opened with the keys the person has ----------
     Two kinds of key. A key log (SSLKEYLOGFILE, RFC 9850) has the secrets of each session and opens TLS 1.2 and 1.3. The private
     RSA key of a server only opens TLS 1.2 without forward secrecy (TLS_RSA_*), because in every other case the session secret
     never crosses the network. The work is done here, on each packet as it is read, so it cannot wait for the browser's own
     cryptography, which only answers later. Nothing is accepted without its tag or MAC, so a wrong key never becomes a wrong text. */
let BOSS = null; // {log, rsa, sid, tick, at, tap}
const cat = (...a) => {
  let n = 0;
  for (const x of a) n += x.length;
  const r = new Uint8Array(n);
  n = 0;
  for (const x of a) {
    r.set(x, n);
    n += x.length;
  }
  return r;
};
const unhex = (s) => {
  const r = new Uint8Array(s.length >> 1);
  for (let i = 0; i < r.length; i++) r[i] = parseInt(s.substr(i * 2, 2), 16);
  return r;
};
const txt8 = (s) => new TextEncoder().encode(s);
const alike = (a, b) => {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return !d;
};

/* hashes: SHA-1 (only the MAC of old ciphers) and SHA-384. SHA-256 is in hash.js */
function sha1(m) {
  const n = m.length;
  const p = new Uint8Array(((n + 72) >> 6) * 64);
  const v = new DataView(p.buffer);
  const w = new Int32Array(80);
  const h = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476, 0xc3d2e1f0 | 0];
  p.set(m);
  p[n] = 128;
  v.setUint32(p.length - 4, n * 8);
  for (let o = 0; o < p.length; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = v.getInt32(o + i * 4);
    for (let i = 16; i < 80; i++) {
      const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = (x << 1) | (x >>> 31);
    }
    let [a, b, c, d, e] = h;
    for (let i = 0; i < 80; i++) {
      const f =
        i < 20
          ? ((b & c) | (~b & d)) + 0x5a827999
          : i < 40
            ? (b ^ c ^ d) + 0x6ed9eba1
            : i < 60
              ? ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdc
              : (b ^ c ^ d) + 0xca62c1d6;
      const t = (((a << 5) | (a >>> 27)) + f + e + w[i]) | 0;
      e = d;
      d = c;
      c = (b << 30) | (b >>> 2);
      b = a;
      a = t;
    }
    [a, b, c, d, e].forEach((x, i) => (h[i] = (h[i] + x) | 0));
  }
  const r = new Uint8Array(20);
  const z = new DataView(r.buffer);
  h.forEach((x, i) => z.setInt32(i * 4, x));
  return r;
}
let K5 = null;
let I5 = null;
function sha384(m) {
  if (!K5) {
    const root = (n, k) => {
      let x = 1n << BigInt(Math.ceil(n.toString(2).length / Number(k)));
      for (;;) {
        const y = ((k - 1n) * x + n / x ** (k - 1n)) / k;
        if (y >= x) return x;
        x = y;
      }
    };
    const L = [];
    const P = [];
    for (let c = 2; P.length < 80; c++) if (P.every((p) => c % p)) P.push(c);
    const two = (x) => [Number((x >> 32n) & 0xffffffffn) | 0, Number(x & 0xffffffffn) | 0];
    for (const p of P) L.push(...two(root(BigInt(p) << 192n, 3n)));
    K5 = Int32Array.from(L);
    I5 = Int32Array.from(P.slice(8, 16).flatMap((p) => two(root(BigInt(p) << 128n, 2n))));
  } // the fractional parts of the roots of the first primes
  const n = m.length;
  const p = new Uint8Array(((n + 144) >> 7) * 128);
  const v = new DataView(p.buffer);
  const h = I5.slice();
  const w = new Int32Array(160);
  p.set(m);
  p[n] = 128;
  v.setUint32(p.length - 4, n * 8);
  const s = new Int32Array(16);
  for (let o = 0; o < p.length; o += 128) {
    for (let i = 0; i < 32; i++) w[i] = v.getInt32(o + i * 4);
    for (let i = 32; i < 160; i += 2) {
      const ah = w[i - 30];
      const al = w[i - 29];
      const bh = w[i - 4];
      const bl = w[i - 3];
      const xh = ((ah >>> 1) | (al << 31)) ^ ((ah >>> 8) | (al << 24)) ^ (ah >>> 7);
      const xl = ((al >>> 1) | (ah << 31)) ^ ((al >>> 8) | (ah << 24)) ^ ((al >>> 7) | (ah << 25));
      const yh = ((bh >>> 19) | (bl << 13)) ^ ((bl >>> 29) | (bh << 3)) ^ (bh >>> 6);
      const yl = ((bl >>> 19) | (bh << 13)) ^ ((bh >>> 29) | (bl << 3)) ^ ((bl >>> 6) | (bh << 26));
      const lo = (xl >>> 0) + (yl >>> 0) + (w[i - 13] >>> 0) + (w[i - 31] >>> 0);
      w[i + 1] = lo | 0;
      w[i] = (xh + yh + w[i - 14] + w[i - 32] + Math.floor(lo / 4294967296)) | 0;
    }
    s.set(h);
    for (let i = 0; i < 160; i += 2) {
      const eh = s[8];
      const el = s[9];
      const ah = s[0];
      const al = s[1];
      const S1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
      const S1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));
      const S0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
      const S0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));
      const l1 =
        (s[15] >>> 0) + (S1l >>> 0) + (((el & s[11]) ^ (~el & s[13])) >>> 0) + (K5[i + 1] >>> 0) + (w[i + 1] >>> 0);
      const h1 = (s[14] + S1h + ((eh & s[10]) ^ (~eh & s[12])) + K5[i] + w[i] + Math.floor(l1 / 4294967296)) | 0;
      const l2 = (S0l >>> 0) + (((al & s[3]) ^ (al & s[5]) ^ (s[3] & s[5])) >>> 0);
      const h2 = (S0h + ((ah & s[2]) ^ (ah & s[4]) ^ (s[2] & s[4])) + Math.floor(l2 / 4294967296)) | 0;
      s.copyWithin(2, 0, 14);
      const l3 = (s[9] >>> 0) + (l1 >>> 0);
      s[9] = l3 | 0;
      s[8] = (s[8] + h1 + Math.floor(l3 / 4294967296)) | 0;
      const l4 = (l1 >>> 0) + (l2 >>> 0);
      s[1] = l4 | 0;
      s[0] = (h1 + h2 + Math.floor(l4 / 4294967296)) | 0;
    }
    for (let i = 0; i < 16; i += 2) {
      const l = (h[i + 1] >>> 0) + (s[i + 1] >>> 0);
      h[i + 1] = l | 0;
      h[i] = (h[i] + s[i] + Math.floor(l / 4294967296)) | 0;
    }
  }
  const r = new Uint8Array(48);
  const z = new DataView(r.buffer);
  for (let i = 0; i < 12; i++) z.setInt32(i * 4, h[i]);
  return r;
}
const HF = { sha1: [sha1, 64, 20], sha256: [(m) => unhex(Hash.bytes(m)), 64, 32], sha384: [sha384, 128, 48] };
function hmac(h, k, m) {
  const [f, z] = HF[h];
  if (k.length > z) k = f(k);
  const a = new Uint8Array(z).fill(0x36);
  const b = new Uint8Array(z).fill(0x5c);
  for (let i = 0; i < k.length; i++) {
    a[i] ^= k[i];
    b[i] ^= k[i];
  }
  return f(cat(b, f(cat(a, m))));
}
function prf(h, sec, label, seed, n) {
  const s = cat(txt8(label), seed);
  let a = s;
  let r = new Uint8Array(0);
  while (r.length < n) {
    a = hmac(h, sec, a);
    r = cat(r, hmac(h, sec, cat(a, s)));
  }
  return r.subarray(0, n);
} // RFC 5246
function expand(h, sec, label, n) {
  const l = txt8('tls13 ' + label);
  const i = cat([n >> 8, n & 255, l.length], l, [0]);
  let t = new Uint8Array(0);
  let r = t;
  for (let c = 1; r.length < n; c++) {
    t = hmac(h, sec, cat(t, i, [c]));
    r = cat(r, t);
  }
  return r.subarray(0, n);
} // RFC 8446

/* AES, with one table for each direction */
const SB = new Uint8Array(256);
const IS = new Uint8Array(256);
const TE = new Uint32Array(256);
const TD = new Uint32Array(256);
{
  let p = 1;
  let q = 1;
  const x2 = (a) => ((a << 1) ^ (a & 128 ? 0x11b : 0)) & 255;
  do {
    p = p ^ x2(p);
    q ^= q << 1;
    q ^= q << 2;
    q ^= q << 4;
    q &= 255;
    if (q & 128) q ^= 9;
    const x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4));
    SB[p] = (x ^ 0x63) & 255;
  } while (p !== 1);
  SB[0] = 0x63;
  for (let i = 0; i < 256; i++) IS[SB[i]] = i;
  for (let i = 0; i < 256; i++) {
    const s = SB[i];
    const a = x2(s);
    TE[i] = ((a << 24) | (s << 16) | (s << 8) | (a ^ s)) >>> 0;
    const v = IS[i];
    const v2 = x2(v);
    const v4 = x2(v2);
    const v8 = x2(v4);
    TD[i] = (((v8 ^ v4 ^ v2) << 24) | ((v8 ^ v) << 16) | ((v8 ^ v4 ^ v) << 8) | (v8 ^ v2 ^ v)) >>> 0;
  }
}
const ror = (x, n) => (x >>> n) | (x << (32 - n));
function aesKey(k, dec) {
  const n = k.length / 4;
  const R = n + 6;
  const w = new Int32Array(4 * (R + 1));
  for (let i = 0; i < n; i++) w[i] = u32(k, i * 4);
  const sub = (x) => (SB[x >>> 24] << 24) | (SB[(x >>> 16) & 255] << 16) | (SB[(x >>> 8) & 255] << 8) | SB[x & 255];
  for (let i = n, c = 1; i < w.length; i++) {
    let t = w[i - 1];
    if (i % n === 0) {
      t = sub((t << 8) | (t >>> 24)) ^ (c << 24);
      c = ((c << 1) ^ (c & 128 ? 0x11b : 0)) & 255;
    } else if (n > 6 && i % n === 4) t = sub(t);
    w[i] = w[i - n] ^ t;
  }
  if (!dec) return w;
  const d = new Int32Array(w.length);
  for (let r = 0; r <= R; r++) {
    for (let i = 0; i < 4; i++) {
      const x = w[(R - r) * 4 + i];
      d[r * 4 + i] =
        r && r < R
          ? TD[SB[x >>> 24]] ^
            ror(TD[SB[(x >>> 16) & 255]], 8) ^
            ror(TD[SB[(x >>> 8) & 255]], 16) ^
            ror(TD[SB[x & 255]], 24)
          : x;
    }
  }
  return d;
}
// one block: s holds 4 words, in and out
function aes(w, s, dec) {
  const T = dec ? TD : TE;
  const S = dec ? IS : SB;
  const L = w.length - 4;
  let a = s[0] ^ w[0];
  let b = s[1] ^ w[1];
  let c = s[2] ^ w[2];
  let d = s[3] ^ w[3];
  let i = 4;
  if (dec) {
    const t = b;
    b = d;
    d = t;
  }
  const f = (p, q, r, t, k) =>
    T[p >>> 24] ^ ror(T[(q >>> 16) & 255], 8) ^ ror(T[(r >>> 8) & 255], 16) ^ ror(T[t & 255], 24) ^ k;
  for (; i < L; i += 4) {
    const e = f(a, b, c, d, w[i]);
    const g = f(b, c, d, a, w[dec ? i + 3 : i + 1]);
    const h = f(c, d, a, b, w[i + 2]);
    const j = f(d, a, b, c, w[dec ? i + 1 : i + 3]);
    a = e;
    b = g;
    c = h;
    d = j;
  }
  const z = (p, q, r, t, k) =>
    ((S[p >>> 24] << 24) | (S[(q >>> 16) & 255] << 16) | (S[(r >>> 8) & 255] << 8) | S[t & 255]) ^ k;
  const e = z(a, b, c, d, w[L]);
  const g = z(b, c, d, a, w[L + (dec ? 3 : 1)]);
  const h = z(c, d, a, b, w[L + 2]);
  const j = z(d, a, b, c, w[L + (dec ? 1 : 3)]);
  s[0] = e;
  s[1] = dec ? j : g;
  s[2] = h;
  s[3] = dec ? g : j;
}
// GHASH, four bits at a time
const RED = new Uint32Array(16);
for (let i = 0; i < 16; i++) {
  let r = 0;
  for (let k = 0; k < 4; k++) if ((i >> k) & 1) r ^= 0xe1000000 >>> (3 - k);
  RED[i] = r;
}
function ghash(H, parts) {
  if (!H.m) {
    const m = (H.m = new Uint32Array(64));
    let v = [H[0] >>> 0, H[1] >>> 0, H[2] >>> 0, H[3] >>> 0];
    for (let i = 8; i; i >>= 1) {
      m.set(v, i * 4);
      const c = v[3] & 1;
      v = [
        (v[0] >>> 1) ^ (c ? 0xe1000000 : 0),
        (v[1] >>> 1) | (v[0] << 31),
        (v[2] >>> 1) | (v[1] << 31),
        (v[3] >>> 1) | (v[2] << 31),
      ].map((x) => x >>> 0);
    }
    for (let i = 2; i < 16; i <<= 1) {
      for (let j = 1; j < i; j++) for (let k = 0; k < 4; k++) m[(i + j) * 4 + k] = m[i * 4 + k] ^ m[j * 4 + k];
    }
  }
  const m = H.m;
  const y = new Uint8Array(16);
  let a = 0;
  let b = 0;
  let c = 0;
  let d = 0;
  const mul = () => {
    a = b = c = d = 0;
    for (let i = 15; i >= 0; i--) {
      for (let s = 0; s < 8; s += 4) {
        if (i < 15 || s) {
          const r = d & 15;
          d = (d >>> 4) | (c << 28);
          c = (c >>> 4) | (b << 28);
          b = (b >>> 4) | (a << 28);
          a = (a >>> 4) ^ RED[r];
        }
        const k = ((y[i] >> s) & 15) * 4;
        a ^= m[k];
        b ^= m[k + 1];
        c ^= m[k + 2];
        d ^= m[k + 3];
      }
    }
    for (let i = 0; i < 4; i++) {
      y[i] = a >>> (24 - 8 * i);
      y[4 + i] = b >>> (24 - 8 * i);
      y[8 + i] = c >>> (24 - 8 * i);
      y[12 + i] = d >>> (24 - 8 * i);
    }
  };
  for (const p of parts) {
    for (let o = 0; o < p.length; o += 16) {
      const n = Math.min(16, p.length - o);
      for (let i = 0; i < n; i++) y[i] ^= p[o + i];
      mul();
    }
  }
  return y;
}
function gcm(K, iv, aad, ct, tag) {
  // the text, or null when the tag does not agree
  if (!K.w) {
    K.w = aesKey(K.k);
    K.H = new Int32Array(4);
    aes(K.w, K.H);
  }
  const w = K.w;
  const s = new Int32Array(4);
  const i0 = u32(iv, 0);
  const i1 = u32(iv, 4);
  const i2 = u32(iv, 8);
  const l = new Uint8Array(16);
  const v = new DataView(l.buffer);
  v.setUint32(4, aad.length * 8);
  v.setUint32(12, ct.length * 8);
  const y = ghash(K.H, [aad, ct, l]);
  const z = (n) => {
    s[0] = i0;
    s[1] = i1;
    s[2] = i2;
    s[3] = n;
    aes(w, s);
  };
  z(1);
  let d = 0;
  for (let i = 0; i < 16; i++) d |= y[i] ^ ((s[i >> 2] >>> (24 - 8 * (i & 3))) & 255) ^ tag[i];
  if (d) return null;
  const out = new Uint8Array(ct.length);
  for (let o = 0, n = 2; o < ct.length; o += 16, n++) {
    z(n);
    for (let i = 0; i < 16 && o + i < ct.length; i++) {
      out[o + i] = ct[o + i] ^ ((s[i >> 2] >>> (24 - 8 * (i & 3))) & 255);
    }
  }
  return out;
}
/* ChaCha20-Poly1305 (RFC 8439) */
function chacha(k, iv, n, data) {
  const s = new Int32Array(16);
  const x = new Int32Array(16);
  const kb = new Uint8Array(64);
  const out = new Uint8Array(data.length);
  s.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  for (let i = 0; i < 8; i++) s[4 + i] = le32(k, i * 4);
  s[12] = n;
  for (let i = 0; i < 3; i++) s[13 + i] = le32(iv, i * 4);
  const q = (a, b, c, d) => {
    let t;
    x[a] += x[b];
    t = x[d] ^ x[a];
    x[d] = (t << 16) | (t >>> 16);
    x[c] += x[d];
    t = x[b] ^ x[c];
    x[b] = (t << 12) | (t >>> 20);
    x[a] += x[b];
    t = x[d] ^ x[a];
    x[d] = (t << 8) | (t >>> 24);
    x[c] += x[d];
    t = x[b] ^ x[c];
    x[b] = (t << 7) | (t >>> 25);
  };
  for (let o = 0; o < data.length; o += 64) {
    x.set(s);
    for (let i = 0; i < 10; i++) {
      q(0, 4, 8, 12);
      q(1, 5, 9, 13);
      q(2, 6, 10, 14);
      q(3, 7, 11, 15);
      q(0, 5, 10, 15);
      q(1, 6, 11, 12);
      q(2, 7, 8, 13);
      q(3, 4, 9, 14);
    }
    for (let i = 0; i < 16; i++) {
      const v = (x[i] + s[i]) | 0;
      kb[i * 4] = v;
      kb[i * 4 + 1] = v >>> 8;
      kb[i * 4 + 2] = v >>> 16;
      kb[i * 4 + 3] = v >>> 24;
    }
    for (let i = 0; i < 64 && o + i < data.length; i++) out[o + i] = data[o + i] ^ kb[i];
    s[12]++;
  }
  return out;
}
function chapoly(K, iv, aad, ct, tag) {
  const ok = chacha(K.k, iv, 0, new Uint8Array(32));
  const v = new DataView(ok.buffer);
  const L = (d, o) => d.getBigUint64(o, true);
  const r = (L(v, 0) | (L(v, 8) << 64n)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const p = (1n << 130n) - 5n;
  const pad = (n) => new Uint8Array((16 - (n % 16)) % 16);
  const z = new Uint8Array(16);
  const y = new DataView(z.buffer);
  y.setUint32(0, aad.length, true);
  y.setUint32(8, ct.length, true);
  const m = new DataView(cat(aad, pad(aad.length), ct, pad(ct.length), z).buffer);
  let a = 0n;
  for (let o = 0; o < m.byteLength; o += 16) a = ((a + (L(m, o) | (L(m, o + 8) << 64n) | (1n << 128n))) * r) % p;
  a += L(v, 16) | (L(v, 24) << 64n);
  y.setBigUint64(0, BigInt.asUintN(64, a), true);
  y.setBigUint64(8, BigInt.asUintN(64, a >> 64n), true);
  return alike(z, tag) ? chacha(K.k, iv, 1, ct) : null;
}
function uncbc(w, iv, ct) {
  const out = new Uint8Array(ct.length);
  const s = new Int32Array(4);
  let p = [0, 4, 8, 12].map((i) => u32(iv, i) | 0);
  for (let o = 0; o + 16 <= ct.length; o += 16) {
    const c = [0, 4, 8, 12].map((i) => u32(ct, o + i) | 0);
    s.set(c);
    aes(w, s, true);
    for (let i = 0; i < 4; i++) {
      const x = s[i] ^ p[i];
      out[o + i * 4] = x >>> 24;
      out[o + i * 4 + 1] = x >>> 16;
      out[o + i * 4 + 2] = x >>> 8;
      out[o + i * 4 + 3] = x;
    }
    p = c;
  }
  return out;
}

// cipher suites that can be opened: [key exchange, cipher, bytes of key, hash of the key derivation, hash of the MAC]
const SUITE = {
  0x1301: ['13', 'gcm', 16, 'sha256'],
  0x1302: ['13', 'gcm', 32, 'sha384'],
  0x1303: ['13', 'cha', 32, 'sha256'],
  0xcca8: ['dh', 'cha', 32, 'sha256'],
  0xcca9: ['dh', 'cha', 32, 'sha256'],
  0xccaa: ['dh', 'cha', 32, 'sha256'],
};
for (const c of [0x9c]) SUITE[c] = ['rsa', 'gcm', 16, 'sha256'];
for (const c of [0x9e, 0xc02b, 0xc02f]) SUITE[c] = ['dh', 'gcm', 16, 'sha256'];
SUITE[0x9d] = ['rsa', 'gcm', 32, 'sha384'];
for (const c of [0x9f, 0xc02c, 0xc030]) SUITE[c] = ['dh', 'gcm', 32, 'sha384'];
SUITE[0x2f] = ['rsa', 'cbc', 16, 'sha256', 'sha1'];
SUITE[0x35] = ['rsa', 'cbc', 32, 'sha256', 'sha1'];
SUITE[0x3c] = ['rsa', 'cbc', 16, 'sha256', 'sha256'];
SUITE[0x3d] = ['rsa', 'cbc', 32, 'sha256', 'sha256'];
for (const c of [0x33, 0xc009, 0xc013]) SUITE[c] = ['dh', 'cbc', 16, 'sha256', 'sha1'];
for (const c of [0x39, 0xc00a, 0xc014]) SUITE[c] = ['dh', 'cbc', 32, 'sha256', 'sha1'];
for (const c of [0x67, 0xc023, 0xc027]) SUITE[c] = ['dh', 'cbc', 16, 'sha256', 'sha256'];
SUITE[0x6b] = ['dh', 'cbc', 32, 'sha256', 'sha256'];
for (const c of [0xc024, 0xc028]) SUITE[c] = ['dh', 'cbc', 32, 'sha384', 'sha384'];

/* what the person gave. Text of a key log, or a private key in PEM. Answers {log: sessions, rsa: private keys, n, bad: what could not be used} */
const LAB = {
  CLIENT_RANDOM: 'ms',
  CLIENT_HANDSHAKE_TRAFFIC_SECRET: 'ch',
  SERVER_HANDSHAKE_TRAFFIC_SECRET: 'sh',
  CLIENT_TRAFFIC_SECRET_0: 'c0',
  SERVER_TRAFFIC_SECRET_0: 's0',
  CLIENT_EARLY_TRAFFIC_SECRET: 'ce',
};
const suiteName = (cs) => {
  const s = SUITE[cs];
  return s
    ? s[1] === 'cha'
      ? 'ChaCha20-Poly1305'
      : 'AES-' + s[2] * 8 + '-' + s[1].toUpperCase()
    : '0x' + cs.toString(16).padStart(4, '0');
};
function readKeys(s, K = { log: new Map(), rsa: [], bad: [] }) {
  const no = (x) => {
    if (!K.bad.includes(x)) K.bad.push(x);
  };
  for (const m of s.matchAll(/-----BEGIN ([A-Z0-9 ]+)-----([^-]*)-----END/g)) {
    const t = m[1];
    if (t.includes('ENCRYPTED') || m[2].includes('ENCRYPTED')) no('locked');
    else if (t === 'EC PRIVATE KEY') no('ec');
    else if (t.endsWith('PRIVATE KEY')) {
      try {
        const b = Uint8Array.from(atob(m[2].replace(/\s+/g, '')), (c) => c.charCodeAt(0));
        const k = rsaKey(b);
        if (!k) no('ec');
        else if (!K.rsa.some((x) => x.n === k.n)) K.rsa.push(k);
      } catch {
        no('pem');
      }
    } else no('cert');
  }
  if (/^Proc-Type:.*ENCRYPTED/m.test(s)) no('locked');
  for (const m of s.matchAll(/^[ \t]*([A-Z_0-9]+)[ \t]+([0-9a-fA-F]{64})[ \t]+([0-9a-fA-F]{64,128})[ \t]*\r?$/gm)) {
    const f = LAB[m[1]];
    if (!f) continue;
    const cr = m[2].toLowerCase();
    let k = K.log.get(cr);
    if (!k) K.log.set(cr, (k = {}));
    k[f] = unhex(m[3]);
  }
  return K;
}
function rsaKey(b) {
  const x = der(b, 0, b.length);
  if (!x || x.t !== 0x30) return null;
  const L = [];
  for (let p = x.s; p < x.e;) {
    const y = der(b, p, b.length);
    if (!y) break;
    L.push(y);
    p = y.n;
  }
  if (L.length > 2 && L[1].t === 0x30 && L[2].t === 4) {
    return find(b, L[1].s, L[1].e, '\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01') < 0 ? null : rsaKey(b.slice(L[2].s, L[2].e));
  } // PKCS#8 holds PKCS#1
  if (L.length < 9 || L.some((y) => y.t !== 2)) return null;
  const N = L.map((y) => BigInt('0x' + (hexs(b, y.s, y.e - y.s) || '0')));
  let m = L[1].s;
  while (!b[m]) m++;
  return { n: N[1], p: N[4], q: N[5], dp: N[6], dq: N[7], qi: N[8], mod: b.slice(m, L[1].e) };
}
const pow = (b, e, m) => {
  let r = 1n;
  b %= m;
  for (const c of e.toString(2)) {
    r = (r * r) % m;
    if (c === '1') r = (r * b) % m;
  }
  return r;
};
function rsaOpen(k, ct) {
  const c = BigInt('0x' + hexs(ct, 0, ct.length));
  if (c >= k.n) return null;
  const a = pow(c, k.dp, k.p);
  const d = pow(c, k.dq, k.q);
  const h = ((((a - d) * k.qi) % k.p) + k.p) % k.p;
  const z = unhex((d + h * k.q).toString(16).padStart(k.mod.length * 2, '0'));
  if (z[0] || z[1] !== 2) return null;
  const i = z.indexOf(0, 2);
  return i === z.length - 49 ? z.slice(i + 1) : null;
}
// what decode uses. boss: {text: what was typed or read from files, own: also the keys inside the capture}
const bossOf = (b) =>
  b ? { ...readKeys(b.text || ''), own: !!b.own, sid: new Map(), tick: new Map(), at: new Map(), tap: null } : null;

/* the handshake: what each message says about the session. b[q..e) is one whole message */
const HRR = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';
function exts(b, p, e) {
  const r = new Map();
  if (p + 2 > e) return r;
  for (p += 2; p + 4 <= e;) {
    const l = u16(b, p + 2);
    if (p + 4 + l > e) break;
    r.set(u16(b, p), b.slice(p + 4, p + 4 + l));
    p += 4 + l;
  }
  return r;
}
function hear(st, b, q, e, pk) {
  const t = b[q];
  let cx = st.cx;
  if (t === 1 && q + 40 < e) {
    const cr = hexs(b, q + 6, 32);
    const old = cx && cx.o;
    const p = q + 38;
    const sl = b[p];
    if (cx && cx.cr === cr) return; // the same hello again, after the server asked for another group
    let z = p + 1 + sl;
    z += 2 + u16(b, z);
    z += 1 + b[z];
    cx = st.cx = {
      cr,
      cl: st,
      v: 0,
      cs: 0,
      sid: sl ? hexs(b, p + 1, sl) : '',
      x: exts(b, z, e),
      hd: [b.slice(q, e)],
      sv: [],
      o: old || { s: 'half', v: 0, cs: 0, up: 0, dn: 0, ok: 0, bad: 0 },
      k: BOSS.log.get(cr),
    };
    if (!old && !BOSS.at.has(pk.i)) BOSS.at.set(pk.i, cx.o);
    return;
  }
  if (t === 2 && q + 40 < e) {
    const sr = b.slice(q + 6, q + 38);
    if (hexs(sr, 0, 32) === HRR) return;
    cx = st.peer && st.peer.cx;
    if (!cx) return;
    st.cx = cx;
    cx.sr = sr;
    const p = q + 38;
    const sl = b[p];
    const sid = sl ? hexs(b, p + 1, sl) : '';
    const z = p + 1 + sl;
    const cs = u16(b, z);
    const x = exts(b, z + 3, e);
    const sv = x.get(43);
    const al = x.get(16);
    const o = cx.o;
    cx.v = sv ? u16(sv, 0) : u16(b, q + 4);
    cx.cs = cs;
    cx.ems = x.has(23);
    cx.etm = x.has(22);
    cx.su = SUITE[cs];
    if (al) cx.al = ascii(al, 3, al.length, 20);
    o.v = cx.v;
    o.cs = cs;
    const k = cx.k || (cx.k = BOSS.log.get(cx.cr));
    if (cx.v < 0x303 || cx.v > 0x304) {
      o.s = 'old';
      return;
    }
    if (!cx.su) {
      o.s = 'suite';
      return;
    }
    o.s = 'nokey';
    if (cx.v === 0x304) {
      if (!k || !(k.s0 || k.c0)) {
        if (BOSS.rsa.length && !BOSS.log.size) o.s = 'pfs';
        return;
      }
      o.by = 'log';
      o.s = 'open';
      st.rd = k.sh ? rd13(cx, k.sh, k.s0) : rd13(cx, k.s0);
      cx.cl.rd = k.ch ? rd13(cx, k.ch, k.c0) : rd13(cx, k.c0);
      if (st.rd) {
        st.rd.hs = !!k.sh;
      }
      if (cx.cl.rd) {
        cx.cl.rd.hs = true;
      }
      return;
    }
    if (k && k.ms) {
      cx.ms = k.ms;
      o.by = 'log';
      o.s = 'open';
    } else if (BOSS.rsa.length) {
      cx.sv.push(b.slice(q, e));
      if (sid && sid === cx.sid && BOSS.sid.has(sid)) cx.ms = BOSS.sid.get(sid);
      else {
        const tk = cx.x.get(35);
        if (tk && tk.length) cx.ms = BOSS.tick.get(Hash.bytes(tk));
      }
      if (cx.ms) {
        o.by = 'rsa';
        o.s = 'open';
      }
      cx.nid = sid;
    }
    return;
  }
  if (!cx) return;
  const cl = st === cx.cl;
  if (cx.v === 0x304) {
    if (t === 8 && !cl) {
      const a = exts(b, q + 4, e).get(16);
      if (a) cx.al = ascii(a, 3, a.length, 20);
    } else if (t === 20 && st.rd && st.rd.nx) st.rd = rd13(cx, st.rd.nx);
    else if (t === 24 && st.rd) st.rd = rd13(cx, expand(cx.su[3], st.rd.sec, 'traffic upd', HF[cx.su[3]][2]));
    return;
  }
  if (!BOSS.rsa.length || cx.k || !cx.su || cx.v !== 0x303) return;
  if (t === 11 && !cl) {
    for (const k of BOSS.rsa) {
      for (let i = q, n = k.mod.length; i + n <= e; i++) {
        if (b[i] === k.mod[0] && b[i + 1] === k.mod[1] && alike(k.mod, b.subarray(i, i + n))) {
          cx.rk = k;
          if (cx.su[0] !== 'rsa') cx.o.s = 'pfs';
          break;
        }
      }
    }
  }
  if (t === 4 && !cl && cx.ms && q + 10 < e) BOSS.tick.set(Hash.bytes(b.slice(q + 10, q + 10 + u16(b, q + 8))), cx.ms);
  if (!cx.ms) (cl ? cx.hd : cx.sv).push(b.slice(q, e));
  if (t === 16 && cl && cx.rk && cx.su[0] === 'rsa' && !cx.ms) {
    const pm = rsaOpen(cx.rk, b.subarray(q + 6, e));
    const h = cx.su[3];
    if (!pm) {
      cx.o.s = 'bad';
      return;
    }
    cx.ms = cx.ems
      ? prf(h, pm, 'extended master secret', HF[h][0](cat(cx.hd[0], ...cx.sv, ...cx.hd.slice(1))), 48)
      : prf(h, pm, 'master secret', cat(unhex(cx.cr), cx.sr), 48);
    cx.o.by = 'rsa';
    cx.o.s = 'open';
    cx.hd = cx.sv = [];
    if (cx.nid) BOSS.sid.set(cx.nid, cx.ms);
  }
}
function rd13(cx, sec, nx) {
  if (!sec) return null;
  const s = cx.su;
  return {
    v: 13,
    c: s[1],
    sec,
    nx,
    K: { k: expand(s[3], sec, 'key', s[2]) },
    iv: expand(s[3], sec, 'iv', 12),
    seq: 0,
    ok: 0,
    miss: 0,
  };
}
function rd12(cx, cl) {
  const s = cx.su;
  const m = s[4] ? HF[s[4]][2] : 0;
  const k = s[2];
  const v = s[1] === 'gcm' ? 4 : s[1] === 'cha' ? 12 : 0;
  const b = cx.kb || (cx.kb = prf(s[3], cx.ms, 'key expansion', cat(cx.sr, unhex(cx.cr)), 2 * (m + k + v)));
  const at = (o, n) => b.slice(o + (cl ? 0 : n), o + (cl ? 0 : n) + n);
  return {
    v: 12,
    c: s[1],
    h: s[4],
    mk: at(0, m),
    K: { k: at(2 * m, k) },
    iv: at(2 * m + 2 * k, v),
    etm: cx.etm,
    seq: 0,
    ok: 0,
    miss: 0,
  };
}
// one record with the number n of the sequence: the text, or null
function unlock(r, b, o, e, n) {
  const L = e - o - 5;
  const sq = new Uint8Array(8);
  const v = new DataView(sq.buffer);
  v.setUint32(0, Math.floor(n / 4294967296));
  v.setUint32(4, n >>> 0);
  if (r.c === 'cbc') {
    if (L < 32) return null;
    const iv = b.subarray(o + 5, o + 21);
    const ml = r.mk.length;
    const head = (l) => cat(sq, b.subarray(o, o + 3), [l >> 8, l & 255]);
    r.w = r.w || aesKey(r.K.k, true);
    if (r.etm) {
      const c = b.subarray(o + 21, e - ml);
      if (c.length & 15 || !alike(hmac(r.h, r.mk, cat(head(L - ml), iv, c)), b.subarray(e - ml, e))) return null;
      const x = uncbc(r.w, iv, c);
      return x.slice(0, x.length - 1 - x[x.length - 1]);
    }
    if (L & 15) return null;
    const x = uncbc(r.w, iv, b.subarray(o + 21, e));
    const t = x.length - 1 - x[x.length - 1] - ml;
    return t >= 0 && alike(hmac(r.h, r.mk, cat(head(t), x.subarray(0, t))), x.subarray(t, t + ml))
      ? x.slice(0, t)
      : null;
  }
  const x8 = r.v === 12 && r.c === 'gcm' ? 8 : 0;
  const t = e - 16;
  const s = o + 5 + x8;
  if (t < s) return null;
  let iv;
  if (x8) iv = cat(r.iv, b.subarray(o + 5, s));
  else {
    iv = r.iv.slice();
    for (let i = 0; i < 8; i++) iv[4 + i] ^= sq[i];
  }
  const aad = r.v === 13 ? b.slice(o, o + 5) : cat(sq, b.subarray(o, o + 3), [(t - s) >> 8, (t - s) & 255]);
  return (r.c === 'gcm' ? gcm : chapoly)(r.K, iv, aad, b.slice(s, t), b.subarray(t, e));
}
const AHEAD13 = 64; // records that may be missing from the capture before the count is given up
// One record of TLS. True when there is nothing left to do with it as it came
function unseal(cap, st, b, o, e, pk, n) {
  const t = b[o];
  const cx = st.cx || (st.peer && st.peer.cx);
  if (!cx) {
    if (t === 23 && !st.mid && (TLSP.has(st.sp) || TLSP.has(st.dp))) {
      st.mid = 1;
      if (st.peer) st.peer.mid = 1;
      if (!BOSS.at.has(pk.i)) BOSS.at.set(pk.i, { s: 'mid', v: 0, cs: 0, up: 0, dn: 0, ok: 0, bad: 0 });
    }
    return t === 23;
  }
  const v13 = cx.v === 0x304;
  const cl = st === cx.cl;
  const O = cx.o;
  if (t === 20) {
    if (!v13) {
      st.enc = 1;
      st.rd = cx.ms && cx.su ? rd12(cx, cl) : null;
    }
    return true;
  }
  if (v13 ? t !== 23 : !st.enc) return t === 23;
  let r = st.rd;
  if (!r) return true;
  if (e - o < 5 + u16(b, o + 3)) {
    r.seq++;
    st.lost = 1;
    O.cut = 1;
    return true;
  } // the capture did not keep it whole
  let x = null;
  let gap = 0;
  const go = (k, far) => {
    for (let i = 0; i <= far && !x; i++) {
      if ((x = unlock(k, b, o, e, k.seq + i))) {
        gap = i;
        k.seq += i + 1;
        r = st.rd = k;
      }
    }
  };
  go(r, st.lost ? AHEAD13 : 0);
  if (!x && r.nx) go(rd13(cx, r.nx), st.lost ? AHEAD13 : 0);
  if (!x) {
    if (r.hs && !st.lost && r.miss++ < 4000) {
      O.miss = 1;
      return true;
    }
    O.bad++;
    r.seq++;
    st.lost = 1;
    if (++r.miss > 200) {
      st.rd = null;
    }
    return true;
  } // early data (0-RTT) has a key of its own, and is passed over
  if ((gap || st.lost) && st.in) jump(cap, st.in, 0);
  st.lost = 0;
  r.miss = 0;
  r.ok++;
  O.ok++;
  let ty = t;
  if (v13) {
    let z = x.length - 1;
    while (z >= 0 && !x[z]) z--;
    if (z < 0) return true;
    ty = x[z];
    x = x.subarray(0, z);
  }
  if (!x.length) return true;
  if (ty === 23) {
    O[cl ? 'up' : 'dn'] += x.length;
    let q = st.in;
    if (!q) {
      q = st.in = flow({ sp: PLAIN[st.sp] || st.sp, dp: PLAIN[st.dp] || st.dp, seq: 0 }, 1);
      q.dec = 1;
      const p = st.peer && st.peer.in;
      if (p) {
        q.peer = p;
        p.peer = q;
      }
      if (cx.al === 'h2' && !cl) q.h2 = 1;
    }
    if (BOSS.tap) BOSS.tap(cl ? 0 : 1, x, pk);
    feed(cap, q, x, 0, x.length, x.length, pk);
  } else if (ty === 22) hand(st, cat([22, 3, 3, x.length >> 8, x.length & 255], x), 0, 5 + x.length, pk, n);
  else if (ty === 21 && x.length === 2) {
    const a = parseTLS(cat([21, 3, 3, 0, 2], x), 0, 7);
    if (a) give(pk, a, n, st);
  }
  return true;
}
const PLAIN = { 636: 389, 3269: 389, 993: 143, 995: 110, 465: 25, 853: 53, 8883: 1883, 5671: 5672, 5061: 5060 }; // what is inside the port that only takes TLS
function bossEnd(cap) {
  if (!BOSS) return;
  quicEnd();
  const L = [...BOSS.at.values()];
  for (const o of L) {
    if (o.s === 'open' && !o.ok && (o.bad || o.miss)) o.s = 'bad';
    delete o.miss;
  }
  cap.boss = { at: BOSS.at, keys: BOSS.log.size, rsa: BOSS.rsa.length, bad: BOSS.bad };
  BOSS = null;
}

/* ---------- what was said in one conversation ----------
     Nothing opened is kept: when the person asks to read a conversation, its packets are read again from the file and opened again.
     want: numbers of the packets. Answers a list of {d: 0 client, 1 server; i: packet; line; head: [[name, value]]; body; size; sid} */
const SHOWN = 262144;
async function reveal(src, cap, want, boss) {
  const at = new Map();
  const L = [];
  for (const i of want.slice(0, 30000)) {
    const k = fileOf(cap, i);
    const f = cap.files[k];
    if (!f || !(i - f.i0 in f.at)) continue;
    if (!at.has(k)) at.set(k, await bytes(srcOf(src, k), 1 << 20));
    const r = await record(cap, f, i, at.get(k));
    L.push([i, r.b.slice(), r.lt, r.ol]);
  }
  const c = newCap('pcap');
  const S = [
    { p: [], n: 0 },
    { p: [], n: 0 },
  ];
  BOSS = bossOf({ ...boss, text: (boss.text || '') + (boss.own ? '\n' + (cap.dsb || '') : '') });
  BOSS.cap = c;
  BOSS.out = [];
  let more;
  BOSS.tap = (d, x, pk) => {
    if (S[d].n < 8 << 20) {
      S[d].p.push([S[d].n, pk.i, x]);
      S[d].n += x.length;
    } else S[d].cut = 1;
  };
  try {
    for (const [i, b, lt, ol] of L) {
      LD = LE = 0;
      const pk = frame({ i, t: 0, len: ol }, b, 0, b.length, lt);
      if (!pk || !pk.src) continue;
      const p = c.pkts.push(pk);
      if (p && p.proto === 'TCP' && LE) stream(c, p, b, LD, LE);
      else if (p && p.proto === 'UDP' && LE) quic(c, p, b, LD, LE);
    }
    drain(c);
    quicEnd();
    more = BOSS.out;
  } finally {
    BOSS = null;
  }
  if (more.length) {
    for (const m of more) {
      m.body = cat(...m.parts).slice(0, SHOWN);
      delete m.parts;
    }
    return more.filter((m) => m.line || m.size).sort((a, b) => a.i - b.i || a.d - b.d);
  }
  return talk(S.map((s) => ({ b: cat(...s.p.map((x) => x[2])), at: s.p, cut: s.cut })));
}
function talk(S) {
  const out = [];
  const whose = (s, o) => {
    let l = 0;
    let h = s.at.length - 1;
    while (l < h) {
      const m = (l + h + 1) >> 1;
      if (s.at[m][0] <= o) l = m;
      else h = m - 1;
    }
    return s.at.length ? s.at[l][1] : 0;
  };
  const H2 = latin(S[0].b, 0, Math.min(14, S[0].b.length)) === 'PRI * HTTP/2.0';
  const asks = [];
  S.forEach((s, d) => {
    const b = s.b;
    const E = b.length;
    let o = 0;
    if (H2) {
      const hk = { t: [], z: 0, m: 65536, bad: 0 };
      const M = new Map();
      if (!d) o = 24;
      let part = null;
      while (o + 9 <= E) {
        const l = u24(b, o);
        const t = b[o + 3];
        const fl = b[o + 4];
        const sid = u32(b, o + 5) & 0x7fffffff;
        let p = o + 9;
        let e = Math.min(E, p + l);
        const a = o;
        o = p + l;
        if (t === 1 || t === 9) {
          if (t === 1) {
            if (fl & 8) {
              e -= b[p];
              p++;
            }
            if (fl & 32) p += 5;
            part = [];
          }
          if (!part) continue;
          part.push(b.subarray(p, e));
          if (!(fl & 4) || hk.bad) continue;
          const x = cat(...part);
          const h = hpack(hk, x, 0, x.length);
          part = null;
          const f = (k) => (h.find((y) => y[0] === k) || [])[1];
          const m = M.get(sid);
          if (m && !f(':method') && !f(':status')) {
            m.head.push(...h);
            continue;
          } // trailers
          const n = {
            d,
            i: whose(s, a),
            sid,
            line: f(':method') ? f(':method') + ' ' + (f(':path') || '') : f(':status') || '',
            head: [...(f(':authority') ? [['host', f(':authority')]] : []), ...h.filter((y) => y[0][0] !== ':')],
            parts: [],
            size: 0,
          };
          M.set(sid, n);
          out.push(n);
        } else if (t === 0) {
          if (fl & 8) {
            e -= b[p];
            p++;
          }
          const m = M.get(sid);
          if (m && e > p) {
            if (m.size < SHOWN) m.parts.push(b.subarray(p, e));
            m.size += e - p;
          }
        }
      }
    } else {
      while (o < E) {
        const h8 = latin(b, o, Math.min(E, o + 8));
        const m = METH.find((x) => h8.startsWith(x));
        if (!m) {
          out.push({
            d,
            i: whose(s, o),
            line: '',
            head: [],
            parts: [b.subarray(o, Math.min(E, o + SHOWN))],
            size: E - o,
          });
          break;
        }
        let i = o;
        while (i + 3 < E && !(b[i] === 13 && b[i + 1] === 10 && b[i + 2] === 13 && b[i + 3] === 10)) i++;
        const L = new TextDecoder().decode(b.subarray(o, i)).split('\r\n');
        const head = L.slice(1).map((x) => {
          const k = x.indexOf(':');
          return [x.slice(0, k).toLowerCase(), x.slice(k + 1).trim()];
        });
        const g = (k) => (head.find((x) => x[0] === k) || [])[1];
        const n = {
          d,
          i: whose(s, o),
          line: L[0].replace(/^HTTP\/1\.\d |\sHTTP\/1\.\d$/, ''),
          head,
          parts: [],
          size: 0,
        };
        out.push(n);
        o = Math.min(E, i + 4);
        if (!d) asks.push(m);
        const ask = d ? asks.shift() : '';
        const st = d ? +n.line.slice(0, 3) : 0;
        if (d && (st === 204 || st === 304 || st < 200 || ask === 'HEAD ')) {
          if (st === 101) {
            if (o < E) n.up = 1;
          }
          if (st < 200 && st !== 101) asks.unshift(ask);
          if (st !== 101) continue;
        }
        const put = (p, e) => {
          if (n.size < SHOWN) n.parts.push(b.subarray(p, e));
          n.size += e - p;
        };
        if (/chunked/i.test(g('transfer-encoding') || '')) {
          for (;;) {
            const z = nl(b, o, Math.min(E, o + 200));
            if (z < 0) {
              o = E;
              break;
            }
            const l = parseInt(latin(b, o, z), 16);
            if (!(l > 0)) {
              const z2 = nl(b, z, E);
              o = z2 < 0 ? E : z2;
              break;
            }
            put(z, Math.min(E, z + l));
            o = z + l + 2;
            if (o >= E) break;
          }
        } else {
          const l = g('content-length') !== undefined ? +g('content-length') || 0 : d || n.up ? E - o : 0;
          if (l) put(o, Math.min(E, o + l));
          o += l;
        }
      }
    }
  });
  for (const m of out) {
    m.body = cat(...m.parts).slice(0, SHOWN);
    delete m.parts;
  }
  return out.sort((a, b) => a.i - b.i || a.d - b.d);
}
// the text of a body, when it is a text
async function bodyOf(m) {
  const g = (k) => (m.head.find((x) => x[0] === k) || [])[1] || '';
  const z = g('content-encoding').toLowerCase();
  let b = m.body;
  if (!b.length) return { t: '', k: '' };
  if (z === 'gzip' || z === 'deflate') {
    const r = new Blob([b]).stream().pipeThrough(new DecompressionStream(z)).getReader();
    const L = [];
    let n = 0;
    try {
      while (n < SHOWN) {
        const x = await r.read();
        if (x.done) break;
        L.push(x.value);
        n += x.value.length;
      }
    } catch {}
    b = cat(...L).slice(0, SHOWN);
  } else if (z && z !== 'identity') return { t: '', k: z };
  let odd = 0;
  const n = Math.min(b.length, 2000);
  for (let i = 0; i < n; i++) if (b[i] < 9 || (b[i] > 13 && b[i] < 32) || b[i] === 127) odd++;
  return !b.length || odd > n * 0.05 ? { t: '', k: 'bin' } : { t: new TextDecoder().decode(b), k: '' };
}
// passwords, cookies and tokens stay covered until the person asks to see them
const HIDE = /^(proxy-)?authorization$|cookie|token|secret|session|api-?key|password/i;
const JSECRET =
  /("[\w.-]*(?:pass(?:word|wd)?|pwd|senha|clave|token|secret|api[_-]?key|session(?:id)?|credential|assertion)"\s*:\s*)("(?:[^"\\]|\\.)*"|[\w.-]+)/gi;
const masked = (t, name) =>
  name !== undefined
    ? HIDE.test(name)
      ? t.replace(/^(\w+ )?[\s\S]*/, (x, a) => ((name.toLowerCase().includes('authorization') && a) || '') + '•••')
      : t
    : clean('?' + t)
        .slice(1)
        .replace(JSECRET, '$1"•••"');
