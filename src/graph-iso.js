/* ================= objects of the graph by zones, drawn in isometric view =================
   Everything is drawn from the colors of the page, so that it follows the light and the dark mode. x, y: center of the platform. */
const Iso = (() => {
  const rgb = (h) => {
    h = h.replace('#', '');
    if (h.length === 3) h = [...h].map((c) => c + c).join('');
    return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16));
  };
  const memo = new Map();
  const mix = (a, b, t) => {
    const k = a + b + t;
    let v = memo.get(k);
    if (!v) {
      const p = rgb(a);
      const q = rgb(b);
      memo.set(k, (v = 'rgb(' + p.map((x, i) => Math.round(x + (q[i] - x) * t)).join(',') + ')'));
    }
    return v;
  };
  const NIGHT = '#0a1430';
  const WHITE = '#ffffff';
  const DARK = '#05040a';
  const faces = (c) =>
    CYB
      ? {
          top: mix(c, DARK, 0.52),
          left: mix(c, DARK, 0.76),
          right: mix(c, DARK, 0.88),
          line: mix(c, WHITE, 0.35),
          deep: mix(c, DARK, 0.95),
          edge: c,
        }
      : {
          top: mix(c, WHITE, 0.32),
          left: mix(c, NIGHT, 0.3),
          right: mix(c, NIGHT, 0.55),
          line: mix(c, WHITE, 0.55),
          deep: mix(c, NIGHT, 0.78),
        };
  const at =
    (x, y) =>
    (a, b, z = 0) => [x + (a - b) * 0.866, y + (a + b) * 0.5 - z];
  const poly = (g, L, fill, stroke, lw = 1) => {
    g.beginPath();
    L.forEach((p, i) => (i ? g.lineTo(p[0], p[1]) : g.moveTo(p[0], p[1])));
    g.closePath();
    if (fill) {
      g.fillStyle = fill;
      g.fill();
    }
    if (stroke) {
      g.strokeStyle = stroke;
      g.lineWidth = lw;
      g.stroke();
    }
  };
  // a box: a, b: center on the floor; w, d: sides; z: where it starts; h: height
  function box(g, q, a, b, w, d, z, h, f) {
    const x0 = a - w / 2;
    const x1 = a + w / 2;
    const y0 = b - d / 2;
    const y1 = b + d / 2;
    const t = z + h;
    poly(g, [q(x0, y1, z), q(x1, y1, z), q(x1, y1, t), q(x0, y1, t)], f.left);
    poly(g, [q(x1, y0, z), q(x1, y1, z), q(x1, y1, t), q(x1, y0, t)], f.right);
    poly(g, [q(x0, y0, t), q(x1, y0, t), q(x1, y1, t), q(x0, y1, t)], f.top);
    if (f.edge && h > 6) {
      g.strokeStyle = f.edge;
      g.lineWidth = 1.1;
      g.beginPath();
      for (const L of [
        [q(x0, y1, z), q(x0, y1, t), q(x0, y0, t), q(x1, y0, t), q(x1, y0, z)],
        [q(x0, y1, t), q(x1, y1, t), q(x1, y0, t)],
        [q(x1, y1, t), q(x1, y1, z)],
      ])
        L.forEach((p, i) => (i ? g.lineTo(...p) : g.moveTo(...p)));
      g.stroke();
    }
  } // CP Theme: dark walls, edges of light
  function rack(g, q, a, b, w, h, f, slots) {
    box(g, q, a, b, w, w, 5, h, f);
    const y = b + w / 2;
    const x = a + w / 2;
    g.lineWidth = 1.1;
    for (let i = 0; i < slots; i++) {
      const z = 5 + h - 5 - i * 5.4;
      g.strokeStyle = f.line;
      g.globalAlpha *= 0.75;
      g.beginPath();
      g.moveTo(...q(a - w / 2 + 2, y, z));
      g.lineTo(...q(a + w / 2 - 5, y, z));
      g.stroke();
      g.globalAlpha /= 0.75;
      g.fillStyle = f.line;
      const p = q(x, b + w / 2 - 3.5, z);
      g.fillRect(p[0] - 0.7, p[1] - 0.7, 1.5, 1.5);
    }
  }
  function laptop(g, q, a, b, k, f) {
    const w = 22 * k;
    const d = 16 * k;
    const x0 = a - w / 2;
    const x1 = a + w / 2;
    const y0 = b - d / 2;
    const y1 = b + d / 2;
    box(g, q, a, b, w, d, 5, 2.2, f);
    poly(
      g,
      [
        q(x0 + 3 * k, y0 + 3 * k, 7.4),
        q(x1 - 3 * k, y0 + 3 * k, 7.4),
        q(x1 - 3 * k, y0 + 9 * k, 7.4),
        q(x0 + 3 * k, y0 + 9 * k, 7.4),
      ],
      f.deep,
    );
    poly(
      g,
      [q(x0, y0, 7), q(x1, y0, 7), q(x1, y0 - 4 * k, 7 + 17 * k), q(x0, y0 - 4 * k, 7 + 17 * k)],
      f.right,
      f.edge,
    );
    poly(
      g,
      [
        q(x0 + 1.6 * k, y0, 9),
        q(x1 - 1.6 * k, y0, 9),
        q(x1 - 1.6 * k, y0 - 3.6 * k, 5 + 17 * k),
        q(x0 + 1.6 * k, y0 - 3.6 * k, 5 + 17 * k),
      ],
      f.top,
    );
  }
  function disk(g, x, y, rx, ry, h, f) {
    g.fillStyle = f.left;
    g.beginPath();
    g.ellipse(x, y, rx, ry, 0, 0, Math.PI);
    g.lineTo(x - rx, y - h);
    g.ellipse(x, y - h, rx, ry, 0, Math.PI, 0, true);
    g.closePath();
    g.fill();
    g.fillStyle = f.top;
    g.beginPath();
    g.ellipse(x, y - h, rx, ry, 0, 0, 7);
    g.fill();
    if (f.edge) {
      g.strokeStyle = f.edge;
      g.lineWidth = 1.1;
      g.stroke();
    }
  }
  function cloud(g, x, y, f) {
    const P = (dy) => {
      g.beginPath();
      g.arc(x - 13, y + dy, 9, Math.PI * 0.5, Math.PI * 1.45);
      g.arc(x - 3, y - 8 + dy, 12, Math.PI * 1.1, Math.PI * 1.85);
      g.arc(x + 12, y - 2 + dy, 10, Math.PI * 1.5, Math.PI * 0.5);
      g.closePath();
    };
    P(5);
    g.fillStyle = f.right;
    g.fill();
    P(0);
    const G = g.createLinearGradient(x - 20, y - 20, x + 18, y + 10);
    G.addColorStop(0, f.top);
    G.addColorStop(1, f.left);
    g.fillStyle = G;
    g.fill();
    if (f.edge) {
      g.strokeStyle = f.edge;
      g.lineWidth = 1.3;
      g.stroke();
    }
  }
  // the floor under each block. rim: color of the worst finding
  function floor(g, x, y, c, o = {}) {
    const q = at(x, y);
    const s = o.big ? 46 : 40;
    const f = faces(c);
    poly(
      g,
      [q(-s / 2, -s / 2, 0), q(s / 2, -s / 2, 0), q(s / 2, s / 2, 0), q(-s / 2, s / 2, 0)].map((p) => [p[0], p[1] + 9]),
      o.shade,
    );
    if (o.glow) {
      g.save();
      g.shadowColor = o.rim;
      g.shadowBlur = 14;
    }
    box(g, q, 0, 0, s, s, 0, 5, { left: mix(c, NIGHT, 0.45), right: mix(c, NIGHT, 0.62), top: mix(c, o.stage, 0.72) });
    if (o.glow) g.restore();
    poly(
      g,
      [q(-s / 2, -s / 2, 5), q(s / 2, -s / 2, 5), q(s / 2, s / 2, 5), q(-s / 2, s / 2, 5)],
      null,
      o.rim || f.left,
      o.sel ? 2.6 : o.rim ? 1.7 : 1,
    );
  }
  function thing(g, kind, x, y, c) {
    const q = at(x, y);
    const f = faces(c);
    if (kind === 'racks') {
      for (const [a, b] of [
        [-9, -9],
        [9, -9],
        [-9, 9],
        [9, 9],
      ])
        rack(g, q, a, b, 14, 26, f, 4);
    } else if (kind === 'rack') rack(g, q, 0, 0, 20, 33, f, 5);
    else if (kind === 'laptop') laptop(g, q, 1, 3, 1.12, f);
    else if (kind === 'laptops') {
      laptop(g, q, -8, -9, 0.74, f);
      laptop(g, q, 10, -6, 0.74, f);
      laptop(g, q, -1, 12, 0.74, f);
    } else if (kind === 'router') {
      for (const a of [-9, 8]) {
        const p = q(a, -8, 11);
        const t = q(a, -8, 30);
        g.strokeStyle = f.right;
        g.lineWidth = 2;
        g.beginPath();
        g.moveTo(...p);
        g.lineTo(...t);
        g.stroke();
        g.fillStyle = f.line;
        g.beginPath();
        g.arc(t[0], t[1], 1.8, 0, 7);
        g.fill();
      }
      box(g, q, 0, 0, 28, 20, 5, 7, f);
      g.fillStyle = f.line;
      for (let i = 0; i < 4; i++) {
        const p = q(-8 + i * 5, 10, 8.5);
        g.fillRect(p[0] - 1, p[1] - 1, 2, 2);
      }
    } else if (kind === 'db') {
      for (let i = 0; i < 3; i++) disk(g, x, y - 5 - i * 10, 16, 8, 8, f);
    } else if (kind === 'cloud') cloud(g, x, y - 13, f);
    else if (kind === 'box') box(g, q, 0, 0, 18, 18, 5, 13, f);
    else {
      const s = 9;
      const h = 20;
      const L = [
        [q(-s, s, 5), q(s, s, 5), q(s, s, h), q(-s, s, h)],
        [q(s, -s, 5), q(s, s, 5), q(s, s, h), q(s, -s, h)],
        [q(-s, -s, h), q(s, -s, h), q(s, s, h), q(-s, s, h)],
      ];
      g.setLineDash([3, 2.5]);
      for (const p of L) poly(g, p, null, f.left, 1.1);
      g.setLineDash([]);
    }
  }
  // a line with cut corners, like the tracks of a circuit. L: points; k: how far from its lane, so that two trees do not hide each other
  function track(L, k = 0, r = 9) {
    const P = k ? L.map((p) => [p[0] + k, p[1] + k]) : L;
    const out = [P[0]];
    for (let i = 1; i < P.length - 1; i++) {
      const a = P[i - 1];
      const b = P[i];
      const c = P[i + 1];
      const u = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1;
      const v = Math.hypot(c[0] - b[0], c[1] - b[1]) || 1;
      const m = Math.min(r, u / 2, v / 2);
      out.push(
        [b[0] - ((b[0] - a[0]) / u) * m, b[1] - ((b[1] - a[1]) / u) * m],
        [b[0] + ((c[0] - b[0]) / v) * m, b[1] + ((c[1] - b[1]) / v) * m],
      );
    }
    if (P.length > 1) out.push(P[P.length - 1]);
    return out;
  }
  const len = (L) => L.reduce((s, p, i) => (i ? s + Math.hypot(p[0] - L[i - 1][0], p[1] - L[i - 1][1]) : 0), 0);
  const along = (L, d) => {
    for (let i = 1; i < L.length; i++) {
      const a = L[i - 1];
      const b = L[i];
      const s = Math.hypot(b[0] - a[0], b[1] - a[1]);
      if (d <= s || i === L.length - 1) {
        const t = s ? Math.min(1, d / s) : 0;
        return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t];
      }
      d -= s;
    }
    return L[0];
  };
  // the part of a line that is outside the platforms where it starts and ends
  const trim = (L, a, b) => {
    const cut = (P, m) => {
      let i = 1;
      let d = m;
      for (; i < P.length; i++) {
        const s = Math.hypot(P[i][0] - P[i - 1][0], P[i][1] - P[i - 1][1]);
        if (s > d) break;
        d -= s;
      }
      if (i >= P.length) return P;
      const s = Math.hypot(P[i][0] - P[i - 1][0], P[i][1] - P[i - 1][1]);
      const t = d / s;
      return [[P[i - 1][0] + (P[i][0] - P[i - 1][0]) * t, P[i - 1][1] + (P[i][1] - P[i - 1][1]) * t], ...P.slice(i)];
    };
    return cut(cut(L, a).reverse(), b).reverse();
  };
  return { floor, thing, track, trim, along, len, mix };
})();
