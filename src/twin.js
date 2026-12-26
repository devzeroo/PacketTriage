/* The capture that a second point of the network would have made of the same traffic, with known loss, delay, clock and NAT.
   Used by the tests, and by the page to show an example of the comparison of two points. */
const Twin = (() => {
  const w16 = (b, o, v) => {
    b[o] = (v >> 8) & 255;
    b[o + 1] = v & 255;
  };
  const r16 = (b, o) => (b[o] << 8) | b[o + 1];
  const ip = (b, o, s) => s.split('.').forEach((x, i) => (b[o + i] = +x));
  function pcap(L) {
    const n = L.reduce((s, x) => s + 16 + x.b.length, 24);
    const u = new Uint8Array(n);
    const v = new DataView(u.buffer);
    v.setUint32(0, 0xa1b2c3d4, true);
    v.setUint16(4, 2, true);
    v.setUint16(6, 4, true);
    v.setUint32(16, 262144, true);
    v.setUint32(20, 1, true);
    let o = 24;
    for (const x of L) {
      const us = Math.round(x.t * 1e6);
      v.setUint32(o, Math.floor(us / 1e6), true);
      v.setUint32(o + 4, us % 1e6, true);
      v.setUint32(o + 8, x.b.length, true);
      v.setUint32(o + 12, x.ol, true);
      u.set(x.b, o + 16);
      o += 16 + x.b.length;
    }
    return u;
  }
  // o: {off, go, back: seconds; loseGo, loseBack: every nth packet; nat: address, hops, mss}
  async function twin(u, o) {
    const cap = await Engine.decode(u);
    const t0 = cap.t0;
    const r = await Engine.analyze(cap);
    const A = [];
    const B = [];
    const lost = [0, 0];
    let nf = 0;
    let nb = 0;
    for (const p of r.P) {
      const x = await Engine.packet(u, cap, p.i);
      const t = t0 + p.t;
      const a = x.b.slice();
      const b = x.b.slice();
      const v4 = r16(b, 12) === 0x800 && (p.proto === 'TCP' || p.proto === 'UDP');
      if (!v4) continue;
      const d = p.dir || 0;
      const h = (b[14] & 15) * 4;
      const l4 = 14 + h;
      if (d === 0) {
        b[22] -= o.hops;
      } else b[22] += o.hops;
      if (o.nat) {
        if (d === 0) {
          ip(b, 26, o.nat);
          w16(b, l4, r16(b, l4) ^ 0x0400);
        } else {
          ip(b, 30, o.nat);
          w16(b, l4 + 2, r16(b, l4 + 2) ^ 0x0400);
        }
      }
      w16(b, 24, 0);
      if (p.proto === 'TCP') {
        if (o.mss && p.fl & 2 && b[l4 + 20] === 2) w16(b, l4 + 22, o.mss);
      }
      let la = false;
      let lb = false;
      if (d === 0) {
        if (o.loseGo && ++nf % o.loseGo === 0) {
          lb = true;
          lost[0]++;
        }
      } else if (o.loseBack && ++nb % o.loseBack === 0) {
        la = true;
        lost[1]++;
      }
      if (!la) A.push({ t, b: a, ol: x.ol });
      if (!lb) B.push({ t: d === 0 ? t + o.go + o.off : t - o.back + o.off, b, ol: x.ol });
    }
    B.sort((x, y) => x.t - y.t);
    return { a: pcap(A), b: pcap(B), lost };
  }
  return { twin, pcap };
})();
