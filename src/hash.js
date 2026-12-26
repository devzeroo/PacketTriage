/* SHA-256 that takes the data in pieces (the browser's own needs the whole file in memory) and MD5 (JA3 is defined with it). */
const Hash = (() => {
  const H0 = new Int32Array(8);
  const K = new Int32Array(64);
  {
    let n = 0;
    const f = (x) => ((x - Math.floor(x)) * 4294967296) | 0;
    for (let c = 2; n < 64; c++) {
      let p = 1;
      for (let i = 2; i * i <= c; i++) {
        if (c % i === 0) {
          p = 0;
          break;
        }
      }
      if (p) {
        if (n < 8) H0[n] = f(Math.sqrt(c));
        K[n++] = f(Math.cbrt(c));
      }
    }
  }
  const hex = (a) => {
    let s = '';
    for (const x of a) s += (x >>> 0).toString(16).padStart(8, '0');
    return s;
  };
  const utf = (s) => new TextEncoder().encode(s);
  function sha256() {
    const h = H0.slice();
    const w = new Int32Array(64);
    const buf = new Uint8Array(64);
    let n = 0;
    let tot = 0;
    const block = (b, o) => {
      for (let i = 0; i < 16; i++, o += 4) w[i] = (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3];
      for (let i = 16; i < 64; i++) {
        const x = w[i - 15];
        const y = w[i - 2];
        w[i] =
          (w[i - 16] +
            w[i - 7] +
            (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) +
            (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) |
          0;
      }
      let a = h[0];
      let c = h[1];
      let d = h[2];
      let e = h[3];
      let f = h[4];
      let g = h[5];
      let j = h[6];
      let k = h[7];
      for (let i = 0; i < 64; i++) {
        const t =
          (k +
            (((f >>> 6) | (f << 26)) ^ ((f >>> 11) | (f << 21)) ^ ((f >>> 25) | (f << 7))) +
            ((f & g) ^ (~f & j)) +
            K[i] +
            w[i]) |
          0;
        const u =
          ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) +
            ((a & c) ^ (a & d) ^ (c & d))) |
          0;
        k = j;
        j = g;
        g = f;
        f = (e + t) | 0;
        e = d;
        d = c;
        c = a;
        a = (t + u) | 0;
      }
      h[0] += a;
      h[1] += c;
      h[2] += d;
      h[3] += e;
      h[4] += f;
      h[5] += g;
      h[6] += j;
      h[7] += k;
    };
    const me = {
      add(b) {
        let o = 0;
        const l = b.length;
        tot += l;
        if (n) {
          while (n < 64 && o < l) buf[n++] = b[o++];
          if (n < 64) return me;
          block(buf, 0);
          n = 0;
        }
        for (; o + 64 <= l; o += 64) block(b, o);
        while (o < l) buf[n++] = b[o++];
        return me;
      },
      end() {
        const z = tot;
        const p = new Uint8Array((n < 56 ? 56 : 120) - n + 8);
        const v = new DataView(p.buffer);
        p[0] = 128;
        v.setUint32(p.length - 8, Math.floor(z / 536870912));
        v.setUint32(p.length - 4, (z * 8) >>> 0);
        me.add(p);
        return hex(h);
      },
    };
    return me;
  }
  const S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
  const T = Int32Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0);
  function md5(s) {
    const b = utf(s);
    const l = b.length;
    const p = new Uint8Array(((l + 72) >> 6) * 64);
    const v = new DataView(p.buffer);
    p.set(b);
    p[l] = 128;
    v.setUint32(p.length - 8, l * 8, true);
    let a0 = 0x67452301;
    let b0 = 0xefcdab89 | 0;
    let c0 = 0x98badcfe | 0;
    let d0 = 0x10325476;
    for (let o = 0; o < p.length; o += 64) {
      let a = a0;
      let c = b0;
      let d = c0;
      let e = d0;
      for (let i = 0; i < 64; i++) {
        let f;
        let g;
        if (i < 16) {
          f = (c & d) | (~c & e);
          g = i;
        } else if (i < 32) {
          f = (e & c) | (~e & d);
          g = (5 * i + 1) & 15;
        } else if (i < 48) {
          f = c ^ d ^ e;
          g = (3 * i + 5) & 15;
        } else {
          f = d ^ (c | ~e);
          g = (7 * i) & 15;
        }
        f = (f + a + T[i] + v.getInt32(o + g * 4, true)) | 0;
        a = e;
        e = d;
        d = c;
        const r = S[(i >> 4) * 4 + (i & 3)];
        c = (c + ((f << r) | (f >>> (32 - r)))) | 0;
      }
      a0 = (a0 + a) | 0;
      b0 = (b0 + c) | 0;
      c0 = (c0 + d) | 0;
      d0 = (d0 + e) | 0;
    }
    const o = new DataView(new ArrayBuffer(16));
    [a0, b0, c0, d0].forEach((x, i) => o.setInt32(i * 4, x, true));
    return hex([0, 4, 8, 12].map((i) => o.getUint32(i)));
  }
  // SHA-256 of a File or Blob, read in parts, or of bytes and text
  async function file(src, say, over = () => false) {
    if (src instanceof Uint8Array) return sha256().add(src).end();
    const r = src.stream().getReader();
    const h = sha256();
    let n = 0;
    for (;;) {
      const x = await r.read();
      if (x.done) break;
      if (over()) {
        r.cancel().catch(() => {});
        return '';
      }
      h.add(x.value);
      n += x.value.length;
      if (say) {
        say(n / src.size);
      }
    }
    return h.end();
  }
  // a manifest carries the hash of its own text without the last field. -> ok, edited, or none when it has no hash. It tells an edit from a copy, and nothing about who wrote it
  function sealed(o) {
    const { manifest_sha256: h, ...m } = o;
    return h === undefined
      ? 'none'
      : sha256()
            .add(utf(JSON.stringify(m, null, 2)))
            .end() === h
        ? 'ok'
        : 'edited';
  }
  return { sha256, md5, sealed, file, text: (s) => sha256().add(utf(s)).end(), bytes: (b) => sha256().add(b).end() };
})();
