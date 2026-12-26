/* ---------- NetFlow v5, v9 and IPFIX ----------
     Flow records that a router or firewall exported and that were captured on the way to the collector. */
const NFP = new Set([2055, 2056, 4739, 9555, 9995, 9996]);
const NFMAX = 100000;
let NF = null; // templates and flows of the capture being read
function netflow(pk, b, o, end) {
  if (!NFP.has(pk.dp) || o + 16 > end) return null;
  const v = u16(b, o);
  if (v !== 5 && v !== 9 && v !== 10) return null;
  NF = NF || { tpl: new Map(), fl: [], more: 0, wait: 0 };
  const out = { k: 'netflow', v, n: 0 };
  const push = (f) => {
    out.n++;
    if (NF.fl.length < NFMAX) NF.fl.push(Object.assign(f, { x: pk.src, v }));
    else NF.more++;
  };
  if (v === 5) {
    const n = u16(b, o + 2);
    const up = u32(b, o + 4);
    const s = u32(b, o + 8) + u32(b, o + 12) / 1e9;
    if (n > 30 || o + 24 + n * 48 > end) return null;
    for (let i = 0, p = o + 24; i < n; i++, p += 48) {
      push({
        src: ip4(b, p),
        dst: ip4(b, p + 4),
        sp: u16(b, p + 32),
        dp: u16(b, p + 34),
        pn: b[p + 38],
        n: u32(b, p + 16),
        bytes: u32(b, p + 20),
        t0: s - (up - u32(b, p + 24)) / 1000,
        t1: s - (up - u32(b, p + 28)) / 1000,
        fl: b[p + 37],
        i: u16(b, p + 12),
        o: u16(b, p + 14),
      });
    }
    return out;
  }
  const ix = v === 10;
  const up = ix ? 0 : u32(b, o + 4);
  const s = u32(b, o + (ix ? 4 : 8));
  const dom = u32(b, o + (ix ? 12 : 16));
  let p = o + (ix ? 16 : 20);
  if (ix) end = Math.min(end, o + u16(b, o + 2));
  while (p + 4 <= end) {
    const id = u16(b, p);
    const l = u16(b, p + 2);
    const e = p + l;
    if (l < 4 || e > end) break;
    let q = p + 4;
    if (id === (ix ? 2 : 0)) {
      while (q + 4 <= e) {
        const t = u16(b, q);
        const n = u16(b, q + 2);
        q += 4;
        if (t < 256 || n > 200) break;
        const F = [];
        for (let i = 0; i < n && q + 4 <= e; i++) {
          let k = u16(b, q);
          const z = u16(b, q + 2);
          q += 4;
          if (ix && k & 0x8000) {
            k = -1;
            q += 4;
          }
          F.push([k, z]);
        }
        if (F.length === n && n && NF.tpl.size < 5000) NF.tpl.set(pk.src + '|' + dom + '|' + t, F);
      }
    } else if (id >= 256) {
      const F = NF.tpl.get(pk.src + '|' + dom + '|' + id);
      if (!F) {
        NF.wait++;
        out.wait = 1;
      } else {
        const least = F.reduce((a, x) => a + (x[1] === 65535 ? 1 : x[1]), 0);
        for (let g = 0; g < 2000 && least > 0 && q + least <= e; g++) {
          const f = { sp: 0, dp: 0, pn: 0, n: 0, bytes: 0, fl: 0 };
          let bad = false;
          for (const [k, z0] of F) {
            let z = z0;
            if (z === 65535) {
              z = b[q++];
              if (z === 255) {
                z = u16(b, q);
                q += 2;
              }
            }
            if (q + z > e) {
              bad = true;
              break;
            }
            const num = () => {
              let r = 0;
              for (let i = 0; i < Math.min(z, 8); i++) r = r * 256 + b[q + i];
              return r;
            };
            if (k === 8 && z === 4) f.src = ip4(b, q);
            else if (k === 12 && z === 4) f.dst = ip4(b, q);
            else if (k === 27 && z === 16) f.src = ip6(b, q);
            else if (k === 28 && z === 16) f.dst = ip6(b, q);
            else if (k === 7) f.sp = num();
            else if (k === 11) f.dp = num();
            else if (k === 4) f.pn = num();
            else if (k === 1 || k === 85) f.bytes = num();
            else if (k === 2 || k === 86) f.n = num();
            else if (k === 6) f.fl = num() & 255;
            else if (k === 10) f.i = num();
            else if (k === 14) f.o = num();
            else if (k === 22) f.t0 = s - (up - num()) / 1000;
            else if (k === 21) f.t1 = s - (up - num()) / 1000;
            else if (k === 150) f.t0 = num();
            else if (k === 151) f.t1 = num();
            else if (k === 152) f.t0 = num() / 1000;
            else if (k === 153) f.t1 = num() / 1000;
            else if (k === 136) f.end = num();
            else if (k === 225 && z === 4) f.xs = ip4(b, q);
            else if (k === 226 && z === 4) f.xd = ip4(b, q);
            q += z;
          }
          if (bad) break;
          if (f.src && f.dst) {
            if (!(f.t0 > 0)) f.t0 = s;
            if (!(f.t1 > 0)) f.t1 = f.t0;
            push(f);
          }
        }
      }
    }
    p = e;
  }
  return out;
}
const flowsOf = () => {
  const x = NF;
  NF = null;
  return x && (x.fl.length || x.wait) ? { list: x.fl, more: x.more, wait: x.wait } : null;
};
