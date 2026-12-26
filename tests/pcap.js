// Helpers for tests that rewrite captures.
const le = (v, n = 4) => {
  const b = Buffer.alloc(n);
  if (n === 2) {
    b.writeUInt16LE(v);
  } else {
    b.writeUInt32LE(v >>> 0);
  }
  return b;
};
const pad = (b) => Buffer.concat([b, Buffer.alloc(-b.length & 3)]);
const block = (t, b) => {
  b = pad(b);
  return Buffer.concat([le(t), le(b.length + 12), b, le(b.length + 12)]);
};
// the same packets as pcapng, so that both readers are exercised
function ng(p) {
  const o = [
    block(0x0a0d0d0a, Buffer.concat([le(0x1a2b3c4d), le(1, 2), le(0, 2), Buffer.alloc(8, 255)])),
    block(
      1,
      Buffer.concat([
        le(p.readUInt32LE(20), 2),
        le(0, 2),
        le(p.readUInt32LE(16)),
        le(9, 2),
        le(1, 2),
        Buffer.from([6, 0, 0, 0]),
        le(14, 2),
        le(8, 2),
        Buffer.alloc(8),
        le(0),
      ]),
    ),
  ];
  for (let q = 24; q + 16 <= p.length;) {
    const l = p.readUInt32LE(q + 8);
    const t = p.readUInt32LE(q) * 1e6 + p.readUInt32LE(q + 4);
    if (q + 16 + l > p.length) break;
    o.push(
      block(
        6,
        Buffer.concat([
          le(0),
          le(Math.floor(t / 2 ** 32)),
          le(t % 2 ** 32),
          le(l),
          le(p.readUInt32LE(q + 12)),
          p.subarray(q + 16, q + 16 + l),
        ]),
      ),
    );
    q += 16 + l;
  }
  return Buffer.concat(o);
}
const packets = (b) => {
  const a = [];
  for (let q = 24; q + 16 <= b.length;) {
    const l = b.readUInt32LE(q + 8);
    a.push({
      t: b.readUInt32LE(q) + b.readUInt32LE(q + 4) / 1e6,
      len: b.readUInt32LE(q + 12),
      d: b.subarray(q + 16, q + 16 + l),
    });
    q += 16 + l;
  }
  return { h: b.subarray(0, 24), a };
};
const write = (h, a) =>
  Buffer.concat([
    h,
    ...a.flatMap((p) => {
      const r = Buffer.alloc(16);
      const u = Math.round(p.t * 1e6);
      r.writeUInt32LE(Math.floor(u / 1e6));
      r.writeUInt32LE(u % 1e6, 4);
      r.writeUInt32LE(p.d.length, 8);
      r.writeUInt32LE(p.len, 12);
      return [r, p.d];
    }),
  ]);
module.exports = { le, block, ng, packets, write };
