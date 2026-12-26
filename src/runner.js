/* ================= the run: what plays when the person turns on CP Theme =================
   The screens of the app are laid flat, side by side, and somebody runs over them: every panel is a platform, at the place where it really is.
   It starts and ends on the screen the person was looking at: a hero falls from above, breaks that copy of the screen and runs away from there. A click, a tap or any key skips it, and who asked for less motion never sees it.
   The screens are copies made at that moment. They stay in this page and are thrown away at the end. */
const Run = (() => {
  const FALL = 520;
  const HIT = 900;
  const A = 2450;
  const TIME = A + 8550;
  const YEL = '#fcee0a';
  const CYA = '#22dcff';
  const MAG = '#ff2a6d';
  const RED = '#ff3b5c';
  const INK = '#060509';
  const rnd = (a, b) => a + Math.random() * (b - a);
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const ease = (k) => (k < 0.5 ? 4 * k * k * k : 1 - (2 - 2 * k) ** 3 / 2);
  const lerp = (a, b, k) => a + (b - a) * k;
  let on = null;

  /* ---------- the person who runs. Angles: 0 is straight down, positive is forward. Lengths: percent of the height ---------- */
  const LEG = [
    [0, 0.5, 0.22],
    [0.12, 0.1, 0.42],
    [0.25, -0.38, 0.22],
    [0.37, -0.68, 0.4],
    [0.5, -0.4, 1.55],
    [0.62, 0.35, 2.15],
    [0.75, 1.16, 1.75],
    [0.88, 0.98, 0.7],
    [1, 0.5, 0.22],
  ];
  const leg = (p) => {
    p = ((p % 1) + 1) % 1;
    for (let i = 1; i < LEG.length; i++) {
      if (p <= LEG[i][0]) {
        const a = LEG[i - 1];
        const b = LEG[i];
        const k = (p - a[0]) / (b[0] - a[0]);
        const s = k * k * (3 - 2 * k);
        return [lerp(a[1], b[1], s), lerp(a[2], b[2], s)];
      }
    }
    return LEG[0].slice(1);
  };
  const arm = (p) => {
    const s = Math.sin(p * Math.PI * 2);
    return [s * 1.05 - 0.15, 1.45 + s * 0.35];
  };
  // a pose: lean of the body, near leg, far leg, near arm, far arm, head
  const POSE = {
    run: (p) => [0.3, ...leg(p), ...leg(p + 0.5), ...arm(p + 0.52), ...arm(p + 0.02), 0.05],
    jump: () => [0.22, 1.25, 1.05, -0.75, 0.55, -1.5, 0.9, 1.7, 0.7, -0.05],
    fall: () => [0.12, 0.75, 0.75, -0.2, 0.95, -2.1, 0.6, 2.2, 0.45, 0.12],
    tuck: () => [0.55, 1.9, 2.2, 1.65, 2.25, 1.1, 1.5, 0.8, 1.6, 0.5],
    slide: () => [-0.95, 1.38, 0.1, 1.05, 1.95, -1.25, 0.35, 1.15, 0.9, 0.75],
    skid: () => [-0.42, 0.95, 0.2, 0.15, 1.1, -1.2, 0.5, 1.35, 0.7, 0.35],
    dive: () => [0.18, 1.35, 1.75, -0.15, 0.75, -2.5, 0.35, 2.35, 0.5, 0.3],
    hero: (up) => [
      0.93 - up * 0.05,
      2.04,
      1.8,
      -1.05,
      0.45,
      -0.3 + up * 0.04,
      0,
      -2.35 - up * 0.15,
      0.12,
      up ? -0.55 : 0.42,
    ],
    spring: () => [0.8, 1.6, 1.9, -0.45, 0.9, -0.7, 0.7, -1.6, 0.5, -0.3],
    land: () => [0.62, 1.45, 1.9, -0.15, 1.75, 0.35, 0.2, -1.35, 0.35, -0.35],
  };
  const mixP = (a, b, k) => a.map((v, i) => lerp(v, b[i], k));
  const to = (p, a, l) => [p[0] + Math.sin(a) * l, p[1] + Math.cos(a) * l];
  function body(P) {
    const hip = [0, 0];
    const neck = to(hip, Math.PI - P[0], 31);
    const sh = to(hip, Math.PI - P[0], 28);
    const L = (o, a, k, l1, l2) => {
      const j = to(o, a, l1);
      return [o, j, to(j, a - k, l2), a - k];
    };
    const A = (o, a, k) => {
      const j = to(o, a, 15.5);
      const h = to(j, a + k, 15);
      return [o, j, h];
    };
    const n = L(hip, P[1], P[2], 24, 25);
    const f = L(hip, P[3], P[4], 24, 25);
    return {
      hip,
      neck,
      sh,
      n,
      f,
      an: A(sh, P[5], P[6]),
      af: A(sh, P[7], P[8]),
      head: to(neck, Math.PI - P[0] * 0.55 - P[9], 9.5),
      lean: P[0],
      look: P[9],
      low: Math.max(n[2][1], f[2][1]) + 3.5,
    };
  }
  function limb(g, a, b, ra, rb, c) {
    const d = Math.hypot(b[0] - a[0], b[1] - a[1]) || 1;
    const x = (b[1] - a[1]) / d;
    const y = -(b[0] - a[0]) / d;
    const t = Math.atan2(y, x);
    g.fillStyle = c;
    g.beginPath();
    g.arc(a[0], a[1], ra, t, t + Math.PI, true);
    g.arc(b[0], b[1], rb, t + Math.PI, t, true);
    g.closePath();
    g.fill();
  }
  const line = (g, a, b, c, w) => {
    g.strokeStyle = c;
    g.lineWidth = w;
    g.lineCap = 'round';
    g.beginPath();
    g.moveTo(...a);
    g.lineTo(...b);
    g.stroke();
  };
  function shoe(g, l, c, glow) {
    const p = l[2];
    const a = clamp(l[3], -1.2, 0.9);
    g.save();
    g.translate(...p);
    g.rotate(-a * 0.75);
    g.fillStyle = c;
    g.beginPath();
    g.moveTo(-3.6, -2.5);
    g.lineTo(2.5, -2.5);
    g.quadraticCurveTo(8.5, -0.5, 9, 3);
    g.lineTo(-4, 3);
    g.closePath();
    g.fill();
    g.fillStyle = glow;
    g.fillRect(-4, 2.6, 13, 1.5);
    g.restore();
  }
  // drawn with the hip at 0,0
  function figure(g, B, t) {
    const w = Math.sin(t * 0.03);
    // far side
    limb(g, B.af[0], B.af[1], 3.7, 3, '#2c2456');
    limb(g, B.af[1], B.af[2], 3, 2.3, '#2c2456');
    limb(g, B.f[0], B.f[1], 5.6, 4, '#191430');
    limb(g, B.f[1], B.f[2], 4, 2.7, '#191430');
    shoe(g, B.f, '#2a2350', MAG);
    // the tail of the jacket, moved by the wind
    const s = B.hip;
    const u = [Math.sin(Math.PI - B.lean), Math.cos(Math.PI - B.lean)];
    const q = [-u[1], u[0]];
    const at = (a, b) => [s[0] + u[0] * a + q[0] * b, s[1] + u[1] * a + q[1] * b]; // a: up along the back; b: to the front
    const F = q[0] > 0 ? 1 : -1;
    const X = (a, b) => at(a, b * F);
    g.fillStyle = '#3a2f6b';
    g.beginPath();
    g.moveTo(...X(9, -6));
    g.quadraticCurveTo(...X(-2, -11), -19, 3 + w * 4);
    g.lineTo(-13, 8 + w * 3);
    g.quadraticCurveTo(...X(-6, -4), ...X(-3, 3));
    g.closePath();
    g.fill();
    // near leg, trousers with a line of light
    limb(g, B.n[0], B.n[1], 6.4, 4.5, '#2b2452');
    limb(g, B.n[1], B.n[2], 4.5, 3, '#2b2452');
    line(g, to(B.n[0], 0, 1), B.n[1], CYA, 1);
    line(g, B.n[1], B.n[2], CYA, 1);
    shoe(g, B.n, '#e9e6ff', YEL);
    g.fillStyle = '#4b4185';
    g.beginPath();
    g.arc(...B.n[1], 3.7, 0, 7);
    g.fill();
    // jacket
    g.fillStyle = '#41357a';
    g.beginPath();
    g.moveTo(...X(-3, -5.4));
    g.quadraticCurveTo(...X(15, -8.6), ...X(28, -7.4));
    g.quadraticCurveTo(...X(33, 0), ...X(28, 6.8));
    g.quadraticCurveTo(...X(15, 7.6), ...X(-3, 5.4));
    g.closePath();
    g.fill();
    g.fillStyle = YEL;
    g.beginPath();
    g.moveTo(...X(17, -8));
    g.lineTo(...X(21.5, -8));
    g.lineTo(...X(18.5, 7.4));
    g.lineTo(...X(14, 7.3));
    g.closePath();
    g.fill();
    line(g, X(-2, -5), X(-2, 5), YEL, 1.6);
    // collar, head, visor
    g.fillStyle = '#5a4aa6';
    g.beginPath();
    g.moveTo(...X(27, -7.5));
    g.lineTo(...X(36, -6));
    g.lineTo(...X(32, 3));
    g.lineTo(...X(27, 7));
    g.closePath();
    g.fill();
    g.save();
    g.translate(...B.head);
    g.rotate(B.lean * 0.4 + B.look * 0.55);
    g.fillStyle = MAG;
    for (const [x, y, l, a] of [
      [-2, -6, 15, -0.55],
      [-5, -4, 17, -0.25],
      [-6, -1, 16, 0.05],
      [-6, 2, 12, 0.35],
    ]) {
      const r = a + w * 0.12;
      g.beginPath();
      g.moveTo(x + 2, y - 3);
      g.lineTo(x - Math.cos(r) * l, y + Math.sin(r) * l);
      g.lineTo(x + 2, y + 3.4);
      g.fill();
    }
    g.fillStyle = '#e7c3b1';
    g.beginPath();
    g.ellipse(0.6, 0.6, 6.6, 7.9, 0, 0, 7);
    g.fill();
    g.fillStyle = MAG;
    g.beginPath();
    g.moveTo(-7, 3);
    g.quadraticCurveTo(-9.5, -9, 1, -9.6);
    g.quadraticCurveTo(7.6, -9, 7.6, -3.4);
    g.quadraticCurveTo(1, -5.6, -1.6, -2.2);
    g.lineTo(-2.6, 4.6);
    g.closePath();
    g.fill();
    g.fillStyle = '#07060f';
    g.fillRect(-1.6, -3.2, 10, 4.8);
    g.fillStyle = CYA;
    g.fillRect(0, -2.2, 8.8, 2.7);
    g.fillStyle = '#fff';
    g.fillRect(5.4, -2, 2.6, 0.9);
    g.restore();
    // near arm: it is a machine
    limb(g, B.an[0], B.an[1], 4.6, 3.4, '#5a4aa6');
    limb(g, B.an[1], B.an[2], 3.2, 2.3, '#b9c4e6');
    line(g, B.an[1], B.an[2], CYA, 1.1);
    g.fillStyle = CYA;
    g.beginPath();
    g.arc(...B.an[1], 2.1, 0, 7);
    g.fill();
    g.fillStyle = '#dfe6ff';
    g.beginPath();
    g.arc(...B.an[2], 2.9, 0, 7);
    g.fill();
  }

  /* ---------- the city behind ---------- */
  function city(W, H, far) {
    const c = document.createElement('canvas');
    const w = (c.width = Math.max(900, Math.ceil(W * 0.9)));
    c.height = H;
    const g = c.getContext('2d');
    for (let x = 0; x < w;) {
      const b = Math.min(w - x, rnd(38, far ? 90 : 130));
      const h = rnd(0.22, far ? 0.72 : 0.5) * H;
      const y = H - h;
      g.fillStyle = far ? '#0d0a1b' : '#0a0814';
      g.fillRect(x, y, b, h);
      if (Math.random() < 0.4) g.fillRect(x + b / 2 - 1, y - rnd(12, 46), 2, 50);
      g.fillStyle = far ? '#2a2352' : '#241d49';
      g.fillRect(x, y, b, 1);
      for (let i = y + 10; i < H - 8; i += far ? 11 : 15) {
        for (let j = x + 6; j < x + b - 8; j += far ? 9 : 12) {
          if (Math.random() < 0.2) {
            g.fillStyle = [CYA, MAG, YEL, '#8f7bff'][(Math.random() * 4) | 0];
            g.globalAlpha = rnd(0.1, far ? 0.35 : 0.5);
            g.fillRect(j, i, far ? 3 : 5, far ? 4 : 6);
            g.globalAlpha = 1;
          }
        }
      }
      if (!far && Math.random() < 0.45 && b > 54) {
        const n = [CYA, MAG, YEL][(Math.random() * 3) | 0];
        g.strokeStyle = n;
        g.globalAlpha = 0.55;
        g.lineWidth = 2;
        g.strokeRect(x + 10, y + 16, 16, rnd(50, 110));
        g.globalAlpha = 1;
      }
      x += b + (far ? 0 : rnd(0, 26));
    }
    return c;
  }

  /* ---------- the screens, laid flat ---------- */
  const paint = (from, to) => {
    const a = from.querySelectorAll('canvas');
    const b = to.querySelectorAll('canvas');
    a.forEach((c, i) => {
      if (b[i] && c.width && c.height) {
        b[i].width = c.width;
        b[i].height = c.height;
        try {
          b[i].getContext('2d').drawImage(c, 0, 0);
        } catch {}
      }
    });
  };
  // a copy that does nothing: without names, so that a radio button of the page does not lose its mark
  function copy(el) {
    const c = el.cloneNode(true);
    for (const x of [c, ...c.querySelectorAll('[name]')]) x.removeAttribute('name');
    for (const x of c.querySelectorAll('iframe,audio,video')) x.remove();
    const a = el.querySelectorAll('select,input,textarea');
    const b = c.querySelectorAll('select,input,textarea');
    a.forEach((x, i) => {
      if (!b[i] || x.type === 'file') return;
      b[i].value = x.value;
      b[i].checked = x.checked;
    });
    paint(el, c);
    return c;
  }
  const view = (y = scrollY) => {
    const s = document.createElement('div');
    const i = document.createElement('div');
    s.className = 'cysec';
    i.style.cssText = `position:relative;top:${-y}px;width:${document.documentElement.clientWidth}px`;
    i.append(copy(document.querySelector('body>main')));
    s.append(i);
    return s;
  };
  // the top of everything that has an edge on the screen, where feet can go
  function ledges(sec, x0, H, tall) {
    const o = sec.getBoundingClientRect();
    const out = [];
    for (const e of sec.querySelectorAll('section,div,button,tr,li,summary,input,select,figure')) {
      const r = e.getBoundingClientRect();
      const y = r.top - o.top;
      const a = Math.max(0, r.left - o.left);
      const b = Math.min(o.width, r.right - o.left);
      if (b - a < 110 || r.height < 20 || y < Math.max(tall * 1.05, H * 0.16) || y > H * 0.88 || e.closest('#rail')) {
        continue;
      }
      const c = getComputedStyle(e);
      if (
        parseFloat(c.borderTopWidth) < 0.5 &&
        /, 0\)$|transparent/.test(c.backgroundColor) &&
        !e.classList.contains('cvw')
      ) {
        continue;
      }
      if (!out.some((p) => Math.abs(p.y - y) < 5 && p.a <= x0 + a + 3 && p.b >= x0 + b - 3)) {
        out.push({ a: x0 + a + 2, b: x0 + b - 2, y, e, h: r.height });
      }
    }
    return out;
  }

  /* ---------- the landing, and what it breaks. Only the first copy of the screen: the page itself is never touched ---------- */
  function crash(first, edges, W, H, tall) {
    const o = first.getBoundingClientRect();
    const fit = edges
      .filter((p) => p.b - p.a > Math.min(320, W * 0.6) && p.h > 90 && p.y > H * 0.38 && p.y < H * 0.74)
      .sort((p, q) => Math.abs(p.y - H * 0.56) - Math.abs(q.y - H * 0.56) - (p.b - p.a - q.b + q.a) * 0.12)[0];
    const x = fit ? clamp(W * 0.5, lerp(fit.a, fit.b, 0.3), lerp(fit.a, fit.b, 0.7)) : W * 0.5;
    const y = fit ? fit.y : H * 0.6;
    const drop = fit ? tall * 0.2 : tall * 0.08;
    const bits = [];
    const hurt = new Set();
    // what is near comes loose and falls, what is farther hangs from one corner
    const near = [];
    for (const e of first.querySelectorAll('section,div,button,tr,li,p,h2,h3,label,select,input,summary,a')) {
      const q = e.getBoundingClientRect();
      const w = q.width;
      const h = q.height;
      if (w < 44 || h < 13 || w > Math.min(440, W * 0.97) || h > 170) continue;
      const cx = q.left - o.left + w / 2;
      const cy = q.top - o.top + h / 2;
      const d = Math.hypot(cx - x, (cy - y) * 1.25);
      if (cy < 0 || cy > H || d > Math.max(W * 0.4, tall * 2.6) || [...hurt].some((p) => p.contains(e))) continue;
      const c = getComputedStyle(e);
      if (c.display === 'inline' || c.transform !== 'none' || c.visibility === 'hidden') continue;
      hurt.add(e);
      near.push({ e, d, cx, cy, w });
    }
    near.sort((a, b) => a.d - b.d);
    hurt.clear();
    for (const q of near.slice(0, 34)) hurt.add(q.e);
    // the panel under the feet breaks in two halves that lean to the hole
    let half = null;
    const E = fit && fit.e;
    if (E && E.tagName !== 'TR' && getComputedStyle(E).transform === 'none') {
      const q = E.getBoundingClientRect();
      const w = q.width;
      const h = q.height;
      const c = x - (q.left - o.left);
      const all = [...E.querySelectorAll('*')];
      const B = E.cloneNode(true);
      const twin = [...B.querySelectorAll('*')];
      const cut = [[c, -2]];
      for (let v = rnd(16, 34); v < h; v += rnd(16, 40)) cut.push([c + rnd(-20, 20), v]);
      cut.push([c + rnd(-20, 20), h + 2]);
      const P = (a) => a.map((p) => p.map((v) => v.toFixed(1) + 'px').join(' ')).join(',');
      Object.assign(B.style, {
        position: 'absolute',
        margin: 0,
        left: E.offsetLeft + 'px',
        top: E.offsetTop + 'px',
        width: w + 'px',
        height: h + 'px',
        boxSizing: 'border-box',
      });
      E.after(B);
      paint(E, B);
      const z = B.getBoundingClientRect();
      if (Math.abs(z.left - q.left) > 2 || Math.abs(z.top - q.top) > 2) {
        B.style.left = E.offsetLeft + q.left - z.left + 'px';
        B.style.top = E.offsetTop + q.top - z.top + 'px';
      }
      E.style.clipPath = `polygon(-9px -9px,${P(cut)},-9px ${h + 9}px)`;
      B.style.clipPath = `polygon(${w + 9}px -9px,${P(cut)},${w + 9}px ${h + 9}px)`;
      E.style.transformOrigin = '0 0';
      B.style.transformOrigin = '100% 0';
      half = [
        [E, Math.asin(clamp(drop / c, 0, 0.3))],
        [B, -Math.asin(clamp(drop / (w - c), 0, 0.3))],
      ];
      for (const n of near) {
        const i = all.indexOf(n.e);
        if (i >= 0 && n.cx > x) n.e = twin[i];
      }
    }
    for (const [i, n] of near.slice(0, 34).entries()) {
      const side = n.cx < x ? -1 : 1;
      const loose = i < 9 || (i < 20 && Math.random() < 0.4);
      bits.push({
        e: n.e,
        at: HIT + n.d / 2.6,
        loose,
        vx: side * rnd(0.06, 0.42),
        vy: -rnd(0.35, 1.05),
        w: side * rnd(0.0008, 0.0042),
        r: side * rnd(0.05, 0.2) * clamp(1.5 - n.d / (W * 0.4), 0.25, 1),
        dy: rnd(2, 16),
      });
      n.e.style.transformOrigin = loose ? '50% 50%' : side < 0 ? '0 0' : '100% 0';
      n.e.style.willChange = 'transform';
    }
    // the glass: cracks from the point of the impact, some branches, and rings between them
    const cracks = [];
    const main = [];
    const grow = (px, py, a, len, sub) => {
      const p = [[px, py]];
      let l = 0;
      while (l < len) {
        const s = rnd(26, 74);
        const b = a + rnd(-0.27, 0.27);
        px += Math.cos(b) * s;
        py += Math.sin(b) * s;
        l += s;
        p.push([px, py]);
        if (!sub && l > tall * 0.4 && Math.random() < 0.22) {
          grow(px, py, a + (Math.random() < 0.5 ? -1 : 1) * rnd(0.35, 0.7), rnd(0.3, 0.9) * tall, 1);
        }
      }
      cracks.push(p);
      return p;
    };
    for (let i = 0, n = 15; i < n; i++) {
      const a = (i / n) * Math.PI * 2 + rnd(-0.15, 0.15);
      main.push(grow(x, y, a, tall * rnd(1.1, 2.7) * (Math.sin(a) < -0.3 ? 0.7 : 1.15), 0));
    }
    for (const k of [0.5, 0.8, 1.25, 1.8]) {
      for (let i = 0; i < main.length; i++) {
        const on = (p) => p.find((q) => Math.hypot(q[0] - x, q[1] - y) > k * tall);
        const a = on(main[i]);
        const b = on(main[(i + 1) % main.length]);
        if (a && b && Math.hypot(a[0] - b[0], a[1] - b[1]) < k * tall * 0.9 && Math.random() < 0.8) cracks.push([a, b]);
      }
    }
    const hole = [];
    for (let i = 0; i <= 22; i++) {
      const a = (i / 22) * Math.PI;
      const w = tall * (0.66 + rnd(-0.09, 0.09));
      hole.push([x - Math.cos(a) * w, y + drop * 0.4 + Math.sin(a) * (drop * 0.6 + tall * 0.2) * rnd(0.8, 1.15)]);
    }
    for (let i = 9; i > 0; i--) {
      hole.push([x + ((i / 10) * 2 - 1) * tall * 0.6, y + drop * 0.4 * (1 - Math.abs(i / 5 - 1)) + rnd(-7, 5)]);
    }
    const shards = Array.from({ length: W <= 850 ? 22 : 36 }, () => {
      const z = rnd(5, tall * 0.15);
      const n = 3 + ((Math.random() * 3) | 0);
      const a = rnd(-2.75, -0.4);
      const f = rnd(0.35, 1.45);
      return {
        x: x + rnd(-0.5, 0.5) * tall,
        y,
        vx: Math.cos(a) * f,
        vy: Math.sin(a) * f,
        w: rnd(-0.012, 0.012),
        r: rnd(0, 6),
        p: Array.from({ length: n }, (_, i) => [
          Math.cos((i / n) * 6.28) * z * rnd(0.5, 1.1),
          Math.sin((i / n) * 6.28) * z * rnd(0.5, 1.1),
        ]),
        c: [CYA, MAG, YEL, '#8f7bff'][(Math.random() * 4) | 0],
      };
    });
    const puff = document.createElement('canvas');
    puff.width = puff.height = 96;
    {
      const q = puff.getContext('2d');
      const d = q.createRadialGradient(48, 48, 2, 48, 48, 48);
      d.addColorStop(0, '#8d7fc4');
      d.addColorStop(0.5, '#5a4c8866');
      d.addColorStop(1, '#2a214500');
      q.fillStyle = d;
      q.fillRect(0, 0, 96, 96);
    }
    const smoke = Array.from({ length: 18 }, (_, i) => ({
      s: i % 2 ? 1 : -1,
      v: rnd(0.5, 2.1),
      z: rnd(0.4, 1),
      u: rnd(0.05, 0.45),
      l: rnd(800, 1700),
    }));
    const web = (max) => {
      const w = new Path2D();
      for (const c of cracks) {
        let pen = false;
        for (const p of c) {
          if (Math.hypot(p[0] - x, p[1] - y) > max) break;
          if (pen) {
            w.lineTo(...p);
          } else {
            w.moveTo(...p);
          }
          pen = true;
        }
      }
      return w;
    };
    let whole = null;
    const pit = new Path2D();
    hole.forEach((p, i) => (i ? pit.lineTo(...p) : pit.moveTo(...p)));
    pit.closePath();
    return {
      x,
      y,
      drop,
      ok: (p) => !(E && E.contains(p.e)) && ![...hurt].some((h) => h.contains(p.e)),
      step(t) {
        const q = t - HIT;
        if (q < 0) return;
        if (half && q < 1500) {
          const k = 1 - Math.exp(-q / 70) * Math.cos(q * 0.021);
          for (const [e, a] of half) e.style.transform = `rotate(${a * k}rad)`;
        }
        for (const b of bits) {
          const a = t - b.at;
          if (a < 0 || b.end) continue;
          if (b.loose) {
            if (!b.off) {
              b.off = 1;
              Object.assign(b.e.style, { background: '#120e1f', outline: '1px solid #22dcff66', zIndex: 9 });
              if (getComputedStyle(b.e).position === 'static' && b.e.tagName !== 'TR') b.e.style.position = 'relative';
            }
            const dy = b.vy * a + 0.00135 * a * a;
            b.e.style.transform = `translate(${b.vx * a}px,${dy}px) rotate(${b.w * a}rad)`;
            if (dy > H * 1.2) {
              b.e.style.visibility = 'hidden';
              b.end = 1;
            }
          } else {
            const k = 1 - Math.exp(-a / 230) * Math.cos(a * 0.014);
            b.e.style.transform = `translateY(${b.dy * k}px) rotate(${b.r * k}rad)`;
            if (a > 1700) b.end = 1;
          }
        }
      },
      draw(g, t, cam, base) {
        const q = t - HIT;
        g.globalCompositeOperation = 'source-over';
        if (q < 0) {
          const k = clamp(t / HIT, 0, 1);
          const z = tall * (1.5 - k);
          cam();
          g.globalAlpha = 0.75 * k;
          g.strokeStyle = RED;
          g.lineWidth = 2;
          g.beginPath();
          g.ellipse(x, y, z, z * 0.2, 0, 0, 7);
          g.stroke();
          g.globalAlpha = 0.28 * k;
          g.fillStyle = RED;
          g.beginPath();
          g.ellipse(x, y, z * 0.8, z * 0.15, 0, 0, 7);
          g.fill();
          const l = g.createLinearGradient(0, y - H, 0, y);
          l.addColorStop(0, CYA + '00');
          l.addColorStop(1, CYA);
          g.fillStyle = l;
          g.globalAlpha = 0.32 * k;
          g.fillRect(x - tall * 0.16 * k, y - H, tall * 0.32 * k, H);
          base();
          return;
        }
        cam();
        const reach = q * 7;
        const w = reach < tall * 5 ? web(reach) : whole || (whole = web(1e9));
        const hot = Math.exp(-q / 800);
        g.lineJoin = 'miter';
        g.lineCap = 'butt';
        g.globalAlpha = 0.92;
        g.strokeStyle = '#000';
        g.lineWidth = 3.4;
        g.stroke(w);
        g.globalAlpha = 0.55;
        g.strokeStyle = '#dff1ff';
        g.lineWidth = 0.9;
        g.translate(1.6, 1.6);
        g.stroke(w);
        g.translate(-1.6, -1.6);
        g.globalCompositeOperation = 'lighter';
        g.strokeStyle = CYA;
        g.globalAlpha = 0.14 + 0.86 * hot;
        g.lineWidth = 1.1;
        g.stroke(w);
        if (hot > 0.06) {
          g.globalAlpha = 0.3 * hot;
          g.lineWidth = 8;
          g.stroke(w);
        }
        g.globalCompositeOperation = 'source-over';
        g.globalAlpha = 1;
        g.fillStyle = '#030207';
        g.fill(pit);
        const f = g.createRadialGradient(x, y + drop, 2, x, y + drop, tall * 0.75);
        f.addColorStop(0, '#ff9a3c');
        f.addColorStop(0.45, '#ff2a6d88');
        f.addColorStop(1, '#ff2a6d00');
        g.fillStyle = f;
        g.globalAlpha = 0.25 + 0.75 * hot;
        g.fill(pit);
        g.globalAlpha = 0.9;
        g.strokeStyle = YEL;
        g.lineWidth = 1.8;
        g.stroke(pit);
        // loose wires
        g.globalCompositeOperation = 'lighter';
        if (Math.random() < 0.75) {
          for (let i = 0; i < 3; i++) {
            let a = x + rnd(-0.65, 0.65) * tall;
            let b = y + drop * 0.5;
            g.globalAlpha = rnd(0.4, 1);
            g.strokeStyle = i ? CYA : '#fff';
            g.lineWidth = 1.5;
            g.beginPath();
            g.moveTo(a, b);
            for (let j = 0; j < 5; j++) g.lineTo((a += rnd(-17, 17)), (b -= rnd(-3, 15)));
            g.stroke();
          }
        }
        g.globalCompositeOperation = 'source-over';
        if (q < 2600) {
          for (const s of shards) {
            const px = s.x + s.vx * q;
            const py = s.y + s.vy * q + 0.0011 * q * q;
            if (py > H * 1.6) continue;
            const r = s.r + s.w * q;
            const c = Math.cos(r);
            const n = Math.sin(r);
            g.globalAlpha = 1;
            g.beginPath();
            s.p.forEach((p, i) => g[i ? 'lineTo' : 'moveTo'](px + p[0] * c - p[1] * n, py + p[0] * n + p[1] * c));
            g.closePath();
            g.fillStyle = '#171228';
            g.fill();
            g.strokeStyle = s.c;
            g.lineWidth = 1.3;
            g.stroke();
          }
        }
        for (const s of smoke) {
          const k = q / s.l;
          if (k >= 1) continue;
          const far = 1 - (1 - k) ** 3;
          const z = tall * s.z * (0.5 + far * 1.5);
          g.globalAlpha = 0.6 * (1 - k) ** 1.4;
          g.drawImage(puff, x + s.s * s.v * tall * far - z / 2, y + drop * 0.5 - s.u * tall * far - z * 0.6, z, z);
        }
        g.globalCompositeOperation = 'lighter';
        if (q < 650) {
          const k = q / 650;
          const e = 1 - (1 - k) ** 3;
          for (const [c, z, b] of [
            ['#fff', 1, 0.2],
            [CYA, 0.8, 0.8],
            [MAG, 0.6, 0.62],
          ]) {
            g.globalAlpha = (1 - k) * 0.9;
            g.strokeStyle = c;
            g.lineWidth = 12 * (1 - k) + 1;
            g.beginPath();
            g.ellipse(x, y, tall * 4.2 * z * e, tall * 4.2 * z * b * e, 0, 0, 7);
            g.stroke();
          }
        }
        base();
        if (q < 190) {
          g.globalCompositeOperation = 'source-over';
          g.globalAlpha = 0.6 * (1 - q / 190);
          g.fillStyle = '#eafcff';
          g.fillRect(0, 0, W, H);
        }
        g.globalAlpha = 1;
      },
    };
  }

  async function play(done) {
    if (on) return on.end();
    if (RM || !R || document.hidden) {
      done();
      return;
    }
    const W = innerWidth;
    const H = innerHeight;
    const tiny = W <= 850;
    const S = tiny ? 0.82 : 0.74;
    const tall = tiny ? clamp(W * 0.3, 96, 140) : clamp(H * 0.2, 140, 190);
    const GAP = tiny ? 54 : 110;
    const here = tab;
    const was = playing;
    const root = document.createElement('div');
    const DPR2 = Math.min(devicePixelRatio || 1, tiny ? 2 : 1.5);
    root.id = 'cyrun';
    root.setAttribute('aria-hidden', 'true');
    root.innerHTML = '<canvas></canvas><div class="cystrip" inert></div><canvas></canvas>';
    const [bg, strip, fx] = root.children;
    const skip = document.createElement('button');
    skip.id = 'cyskip';
    skip.type = 'button';
    skip.textContent = tr('cy.skip');
    let raf = 0;
    let over = false;
    const end = () => {
      if (over) return;
      over = true;
      cancelAnimationFrame(raf);
      root.remove();
      skip.remove();
      removeEventListener('keydown', key, true);
      removeEventListener('resize', end);
      on = null;
      if (tab !== here) go(here, false);
      if (was) setPlay(true);
      done();
    };
    const key = (e) => {
      if (['Shift', 'Control', 'Alt', 'Meta'].includes(e.key)) return;
      e.preventDefault();
      e.stopPropagation();
      end();
    };
    on = { end };
    root.onclick = skip.onclick = end;
    addEventListener('keydown', key, true);
    addEventListener('resize', end);
    try {
      setPlay(false);
      for (const c of [bg, fx]) {
        c.width = W * DPR2;
        c.height = H * DPR2;
      }
      const first = view();
      strip.append(first);
      document.body.append(root, skip);
      paint(document.querySelector('body>main'), first.firstChild.firstChild);
      tear();
      await new Promise(requestAnimationFrame);
      if (over) return;
      // the other screens are opened behind the first copy, one at each frame
      const L = [{ el: first, w: W, home: 1 }];
      const T = ['traffic', 'diagnosis', 'security', 'graph', 'global', 'signatures', 'assets']
        .filter((t) => t !== here)
        .slice(0, tiny ? 6 : 5);
      const box = document.querySelector('body>main');
      const pad = getComputedStyle(box);
      const wide = box.clientWidth - parseFloat(pad.paddingLeft) - parseFloat(pad.paddingRight);
      for (const t of T) {
        go(t, false);
        await new Promise(requestAnimationFrame);
        if (over) return;
        const s = document.createElement('div');
        const h = document.createElement('p');
        s.className = 'cysec';
        h.className = 'cyname';
        h.textContent = $('crumb').textContent;
        s.append(copy($('p-' + t)));
        L.push({ el: s, w: wide, name: h });
      }
      go(here, false);
      if (tiny) scrollTo(0, 0);
      await new Promise(requestAnimationFrame);
      if (over) return;
      L.push({ el: view(), w: W, home: 1 });
      let x = 0;
      for (const s of L) {
        s.x = x;
        s.el.style.cssText = `left:${x}px;width:${s.w}px;height:${H}px`;
        if (s.el !== first) strip.append(s.el);
        if (s.name) {
          s.name.style.left = x + 'px';
          strip.append(s.name);
        }
        x += s.w + GAP;
      }
      const last = L[L.length - 1];
      const edges = L.map((s) => ledges(s.el, s.x, H, tall));
      const hit = crash(first, edges[0], W, H, tall);
      const P = [...edges[0].filter(hit.ok), ...edges.slice(1).flat()];

      /* the way: known before the first step. X: where the person is at each moment; spans: running, jumping or sliding, one after the other */
      const x0 = hit.x;
      const y0 = hit.y + hit.drop;
      const x1 = last.x + W * (tiny ? 0.5 : 0.56);
      const B = TIME - 1750;
      const C = TIME - 1250;
      const D = x1 - x0;
      const v = D / (B - A + (C - B) * 0.5 - 250); // ms; v: units for each ms
      const X = (t) => {
        if (t < A) return x0;
        let q = t - A;
        if (q < 500) return x0 + (v * q * q) / 1000;
        let r = x0 + v * (q - 250);
        if (t > B) {
          r = x0 + v * (B - A - 250);
          q = Math.min(1, (t - B) / (C - B));
          r += v * (C - B) * (q - (q * q) / 2);
        }
        return r;
      };
      const spans = [];
      const holo = [];
      let t = A;
      let y = y0;
      let seen = null;
      const boomAt = lerp(A, B, 0.72);
      let boomed = false;
      const find = (px, late) => {
        const m = P.filter(
          (p) =>
            p.a <= px - 6 &&
            p.b >= px + v * (late ? 60 : 120) &&
            Math.abs(p.y - y) > (late ? 0 : 26) &&
            p.y > y - tall * 1.5 &&
            p.y < y + tall * 2.6,
        );
        if (!m.length) return null;
        const w = m.map((p) => 1 + Math.min(3, Math.abs(p.y - y) / (tall * 0.5)) + (p === seen ? -1 : 0));
        let k = Math.random() * w.reduce((a, b) => a + Math.max(0.1, b), 0);
        for (let i = 0; i < m.length; i++) if ((k -= Math.max(0.1, w[i])) <= 0) return m[i];
        return m[0];
      };
      const hop = (d, flip) => {
        let p = null;
        let px;
        for (const more of [0, 60, -60, 120, -120, 180, 240, 300]) {
          if (d + more < 380 || t + d + more > B) continue;
          if ((p = find(X(t + d + more), t + d + more > B - 200))) {
            d += more;
            break;
          }
        }
        px = X(t + d);
        if (!p) {
          const yy = clamp(y + rnd(-0.5, 0.7) * tall, H * 0.34, H * 0.82);
          p = { a: px - tall * 0.35, b: px + v * 420 + tall * 0.3, y: yy, holo: 1 };
          holo.push({ ...p, t: t + d });
        }
        spans.push({
          k: 'jump',
          t0: t,
          t1: t + d,
          y0: y,
          y1: p.y,
          up: tall * 0.42 + Math.max(0, y - p.y) * 0.12,
          flip,
        });
        t += d;
        y = p.y;
        seen = p;
      };
      hop(620, 1);
      while (t < B - 520) {
        const room = (t) => X(t) < seen.b - 4;
        const r = rnd(260, 620);
        const k = r > 430 && Math.random() < 0.4 ? 'slide' : 'run';
        const near = !boomed && t + r > boomAt - 420;
        let e = t + 140;
        while (e < t + r && e < B - 420 && room(e + 20)) e += 20;
        spans.push({ k, t0: t, t1: e, y0: y, y1: y, seg: seen });
        t = e;
        hop(near ? 700 : rnd(430, 560), near ? 1 : Math.random() < 0.18 ? 1 : 0);
        if (near) {
          boomed = true;
          spans.boom = t - 330;
        }
      }
      {
        const p = spans[spans.length - 1];
        if (p.t1 < B && X(B + 500) > seen.b) {
          spans.push({ k: 'run', t0: t, t1: t + 150, y0: y, y1: y, seg: seen });
          t += 150;
          const px = X(t + 480);
          const q = P.filter((p) => p.a <= px - 10 && p.b >= x1 + 20 && p.y > H * 0.25 && p.y < H * 0.88).sort(
            (a, b) => Math.abs(a.y - y) - Math.abs(b.y - y),
          )[0] || { a: px - 60, b: x1 + 140, y: clamp(y, H * 0.4, H * 0.8) };
          if (!P.includes(q)) holo.push({ ...q, t: t + 480 });
          spans.push({ k: 'jump', t0: t, t1: t + 480, y0: y, y1: q.y, up: tall * 0.5, flip: 0 });
          t += 480;
          y = q.y;
          seen = q;
        }
      }
      spans.push({ k: 'run', t0: t, t1: Math.max(t + 60, B + 120), y0: y, y1: y, seg: seen });
      t = Math.max(t + 60, B + 120);
      spans.push(
        { k: 'skid', t0: t, t1: C + 40, y0: y, y1: y, seg: seen },
        { k: 'land', t0: C + 40, t1: 1e9, y0: y, y1: y },
      );
      const spanAt = (t) => spans.find((s) => t < s.t1) || spans[spans.length - 1];

      /* one frame */
      const g = fx.getContext('2d');
      const b = bg.getContext('2d');
      const farC = city(W, H, true);
      const nearC = city(W, H, false);
      const sky = b.createLinearGradient(0, 0, 0, H);
      sky.addColorStop(0, '#090617');
      sky.addColorStop(0.55, '#1a0a2a');
      sky.addColorStop(0.8, '#3a0d33');
      sky.addColorStop(1, INK);
      const Z = Math.ceil(tall * 2.6 * S * DPR2);
      const mk = () => {
        const c = document.createElement('canvas');
        c.width = c.height = Z;
        return c;
      };
      const spr = mk();
      const sg = spr.getContext('2d');
      const tintC = mk();
      const tintM = mk();
      const ghosts = Array.from({ length: 6 }, () => ({ c: mk(), t: -1e9 }));
      const tint = (c, k) => {
        const q = c.getContext('2d');
        q.globalCompositeOperation = 'source-over';
        q.clearRect(0, 0, Z, Z);
        q.drawImage(spr, 0, 0);
        q.globalCompositeOperation = 'source-in';
        q.fillStyle = k;
        q.fillRect(0, 0, Z, Z);
      };
      let dust = [];
      let pose = POSE.dive();
      let foot = 0;
      let gi = 0;
      let gt = 0;
      let stepK = 0;
      let scarf = null;
      let drone = null;
      let bang = null;
      let shots = [];
      let prev = 0;
      let started = performance.now();
      let dead = 0;
      let landed = 0;
      const spark = (x, y, n, c, f = 1) => {
        for (let i = 0; i < n && dust.length < 260; i++) {
          dust.push({
            x,
            y,
            vx: rnd(-0.5, 0.12) * f,
            vy: rnd(-0.42, -0.02) * f,
            l: rnd(240, 620),
            a: 0,
            c: Array.isArray(c) ? c[i % c.length] : c,
            s: rnd(1.6, 4),
          });
        }
      };
      /** The drone that follows, until it meets the edge of a panel. */
      function drawDrone({ t, dt, rx, ry, u, sc, sx, sy, hx, hy }) {
        if (t > A + 850 && !bang && spans.boom) {
          if (!drone) drone = { x: rx - W / S, y: H * 0.1 };
          const rush = clamp((t - (spans.boom - 420)) / 420, 0, 1);
          const gx = rx - lerp(tall * 2.1, -0.1 * tall, rush * rush);
          const gy = lerp(clamp(ry - tall * 1.9, H * 0.02, H), ry - tall * 0.35, rush * rush) + Math.sin(t * 0.006) * 9;
          drone.x += (gx - drone.x) * (1 - Math.exp(-dt * 0.008)) + (X(t) - X(t - dt)) * 0.75;
          drone.y += (gy - drone.y) * (1 - Math.exp(-dt * 0.007));
          const dx = sx(drone.x);
          const dy = sy(drone.y);
          const z = u * S * 1.15;
          const an = Math.atan2(hy - dy, hx - dx);
          g.globalCompositeOperation = 'lighter';
          const q = g.createRadialGradient(dx, dy, 4, dx, dy, tall * 2.4 * sc);
          q.addColorStop(0, RED + '99');
          q.addColorStop(1, RED + '00');
          g.fillStyle = q;
          g.globalAlpha = 0.55;
          g.beginPath();
          g.moveTo(dx, dy);
          g.arc(dx, dy, tall * 2.4 * sc, an - 0.24, an + 0.24);
          g.fill();
          g.globalCompositeOperation = 'source-over';
          g.globalAlpha = 1;
          if (!rush && t > (drone.n || A + 1450)) {
            drone.n = t + rnd(420, 760);
            const f = { x: rx - rnd(0.15, 0.7) * tall, y: ry, t, ax: drone.x, ay: drone.y };
            shots.push(f);
            spark(f.x, f.y, 9, [RED, '#fff', YEL]);
          }
          g.save();
          g.translate(dx, dy);
          g.rotate(0.12 + Math.sin(t * 0.005) * 0.08);
          g.scale(z, z);
          g.fillStyle = '#1a1630';
          g.strokeStyle = '#7d72b8';
          g.lineWidth = 1;
          g.beginPath();
          g.moveTo(-17, -3);
          g.lineTo(-7, -9);
          g.lineTo(9, -9);
          g.lineTo(18, -1);
          g.lineTo(9, 7);
          g.lineTo(-10, 7);
          g.closePath();
          g.fill();
          g.stroke();
          g.fillStyle = '#0b0915';
          for (const i of [-18, 16]) {
            g.fillRect(i - 1, -15, 3, 9);
            g.fillStyle = '#9fb4ff66';
            g.fillRect(i - 11, -16, 23, 1.6);
            g.fillStyle = '#0b0915';
          }
          g.fillStyle = RED;
          g.shadowColor = RED;
          g.shadowBlur = 16;
          g.beginPath();
          g.arc(8, -1, 4.2, 0, 7);
          g.fill();
          g.restore();
          if (t >= spans.boom) {
            bang = { t, x: drone.x, y: drone.y };
            for (let i = 0; i < 4; i++) spark(bang.x, bang.y, 22, [RED, YEL, '#fff', CYA], 2.1);
          }
        }
      }

      /** The person: drawn apart, so that the outline and the trail come from the same drawing. */
      function drawRunner({ t, rx, spin, Bd, u, hipY, sc, sx, sy, hx, hy, gone }) {
        if (t >= FALL && gone < 1) {
          sg.setTransform(1, 0, 0, 1, 0, 0);
          sg.clearRect(0, 0, Z, Z);
          const px = u * sc * DPR2;
          sg.translate(Z / 2, Z / 2);
          if (spin) {
            const m = Bd.neck[1] * 0.45 * px;
            sg.translate(0, m);
            sg.rotate(spin);
            sg.translate(0, -m);
          }
          sg.scale(px, px);
          figure(sg, Bd, t);
          const w = Z / DPR2;
          const at = (c, x, y) => g.drawImage(c, x - w / 2, y - w / 2, w, w);
          const grow = clamp((t - FALL) / 60, 0, 1);
          tint(tintC, CYA);
          tint(tintM, MAG);
          if (t - gt > 38 && t < B + 300) {
            gt = t;
            const q = ghosts[gi++ % ghosts.length];
            q.t = t;
            q.x = rx;
            q.y = hipY;
            const c = q.c.getContext('2d');
            c.clearRect(0, 0, Z, Z);
            c.drawImage(gi % 2 ? tintC : tintM, 0, 0);
          }
          for (const q of ghosts) {
            const a = 1 - (t - q.t) / 230;
            if (a > 0) {
              g.globalAlpha = a * 0.34;
              at(q.c, sx(q.x), sy(q.y));
            }
          }
          // scarf of light
          if (!scarf) scarf = Array.from({ length: 11 }, (_, i) => [rx - i * 2, hipY]);
          const wx = rx + Bd.neck[0] * u;
          const wy = hipY + (Bd.neck[1] + 2) * u;
          scarf[0] = [wx, wy];
          for (let i = 1; i < scarf.length; i++) {
            const p = scarf[i];
            const q = scarf[i - 1];
            p[1] += Math.sin(t * 0.018 - i * 0.8) * 0.9 + 0.25;
            const dx = p[0] - q[0] - 0.6;
            const dy = p[1] - q[1];
            const d = Math.hypot(dx, dy) || 1;
            const m = tall * 0.075;
            p[0] = q[0] + (dx / d) * m;
            p[1] = q[1] + (dy / d) * m;
          }
          if (!gone) {
            for (const [c, z, o] of [
              [MAG, 12, 0.25],
              [MAG, 5.5, 0.9],
              ['#ffd1e0', 1.6, 0.9],
            ]) {
              g.strokeStyle = c;
              g.lineCap = g.lineJoin = 'round';
              for (let i = 1; i < scarf.length; i++) {
                g.globalAlpha = o * (1 - i / (scarf.length + 1));
                g.lineWidth = z * sc * (1 - i / 16);
                g.beginPath();
                g.moveTo(sx(scarf[i - 1][0]), sy(scarf[i - 1][1]));
                g.lineTo(sx(scarf[i][0]), sy(scarf[i][1]));
                g.stroke();
              }
            }
          }
          g.globalCompositeOperation = 'source-over';
          if (!gone) {
            g.globalAlpha = grow;
            g.save();
            g.shadowColor = CYA;
            g.shadowBlur = 20 * DPR2;
            at(tintC, hx - 1.6, hy);
            g.restore();
            at(tintM, hx + 1.6, hy + 0.4);
            at(spr, hx, hy);
          } else {
            // it breaks into strips of light
            const n = 26;
            const h = w / n;
            for (let i = 0; i < n; i++) {
              const o = (i % 2 ? 1 : -1) * gone * gone * W * 0.5 * ((((i * 7) % 5) + 2) / 6);
              g.globalAlpha = 1 - gone;
              const c = i % 3 === 0 ? tintC : i % 3 === 1 ? spr : tintM;
              g.drawImage(c, 0, (i * Z) / n, Z, Z / n, hx - w / 2 + o, hy - w / 2 + i * h, w, h + 0.5);
            }
            if (!dead) {
              dead = 1;
              spark(rx, hipY, 40, [CYA, MAG, YEL], 1.6);
            }
          }
        }
      }

      const draw = (now) => {
        if (over) return;
        const t = now - started;
        const dt = Math.min(50, t - prev || 16);
        prev = t;
        if (t >= TIME) return end();
        raf = requestAnimationFrame(draw);
        const s = spanAt(t);
        const k = clamp((t - s.t0) / (s.t1 - s.t0), 0, 1);
        const rx = X(t);
        let ry = lerp(s.y0, s.y1, k);
        let spin = 0;
        let goal;
        let soft = 0.02;
        if (t < A) {
          const q = clamp((t - FALL) / (HIT - FALL), 0, 1);
          ry = t < HIT ? lerp(-tall * 1.3, hit.y, q * q) : lerp(hit.y, y0, 1 - Math.exp(-(t - HIT) / 45));
          goal = t < HIT ? POSE.dive() : t < A - 260 ? POSE.hero(t > HIT + 780 ? 1 : 0) : POSE.spring();
          soft = 0.011;
          if (t >= HIT && !landed) {
            landed = 1;
            pose = goal;
            for (let i = 0; i < 4; i++) spark(rx, ry, 20, [YEL, '#fff', CYA, MAG], 2.4);
          }
        } else if (s.k === 'jump') {
          ry -= 4 * s.up * k * (1 - k) + (s.y1 < s.y0 ? (s.y0 - s.y1) * Math.sin(k * Math.PI) * 0.35 : 0);
          if (s.flip) {
            spin = ease(clamp((k - 0.08) / 0.8, 0, 1)) * Math.PI * 2;
            goal = k > 0.12 && k < 0.78 ? POSE.tuck() : POSE.fall();
          } else goal = k < 0.55 ? POSE.jump() : POSE.fall();
        } else if (s.k === 'run') {
          goal = POSE.run(rx / (tall * 3.5));
          soft = 0.035;
        } else goal = POSE[s.k]();
        pose = mixP(pose, goal, 1 - Math.exp(-dt * soft));
        const Bd = body(pose);
        const u = tall / 100;
        const hipY = ry - Bd.low * u;
        // the camera: from the screen of the person to the run, and back to it
        const inn = ease(clamp((t - (A - 400)) / 900, 0, 1));
        const out = ease(clamp((t - (C - 350)) / 900, 0, 1));
        const z = 1 + (tiny ? 0.16 : 0.3) * ease(clamp((t - HIT - 60) / 1000, 0, 1));
        const sc = out ? lerp(S, 1, out) : lerp(z, S, inn);
        const ty = lerp(hit.y * (1 - z) - (z - 1) * H * 0.02, (H - H * sc) * 0.62, inn);
        const run = W * (tiny ? 0.4 : 0.36) - rx * sc;
        const tx = out ? lerp(run, -last.x * sc, out) : lerp(hit.x * (1 - z), run, inn);
        const quake = t > HIT && t < HIT + 620 ? (1 - (t - HIT) / 620) ** 2 * (tiny ? 15 : 24) : 0;
        const shake = quake + (bang && t - bang.t < 320 ? (1 - (t - bang.t) / 320) * 7 : 0);
        const qx = rnd(-1, 1) * shake;
        const qy = rnd(-1, 1) * shake;
        strip.style.transform = `translate3d(${tx + qx}px,${ty + qy}px,0) scale(${sc})`;
        const sx = (x) => x * sc + tx + qx;
        const sy = (y) => y * sc + ty + qy;
        b.setTransform(DPR2, 0, 0, DPR2, 0, 0);
        b.fillStyle = sky;
        b.fillRect(0, 0, W, H);
        for (const [c, f] of [
          [farC, 0.12],
          [nearC, 0.3],
        ]) {
          let o = (tx * f) % c.width;
          if (o > 0) o -= c.width;
          for (; o < W; o += c.width) b.drawImage(c, o, 0);
        }
        g.setTransform(DPR2, 0, 0, DPR2, 0, 0);
        g.clearRect(0, 0, W, H);
        if (sx(W + GAP) > -W * 0.2) {
          hit.step(t);
          hit.draw(
            g,
            t,
            () => g.setTransform(DPR2 * sc, 0, 0, DPR2 * sc, DPR2 * (tx + qx), DPR2 * (ty + qy)),
            () => g.setTransform(DPR2, 0, 0, DPR2, 0, 0),
          );
        }
        g.globalCompositeOperation = 'lighter';
        // speed, at the edges of the screen
        if (t > A + 300 && t < B) {
          g.fillStyle = CYA;
          for (let i = 0; i < (tiny ? 5 : 9); i++) {
            g.globalAlpha = rnd(0.05, 0.22);
            const l = rnd(60, 260);
            g.fillRect(rnd(-60, W), Math.random() < 0.5 ? rnd(0, H * 0.2) : rnd(H * 0.82, H), l, 1.4);
          }
        }
        // panels light up under the feet, and platforms of light where there is no panel
        for (const p of spans) {
          if (p.seg && t > p.t0 && t < p.t1 + 1100) {
            const a = t < p.t1 ? 1 : 1 - (t - p.t1) / 1100;
            const xa = sx(X(p.t0));
            const xb = sx(Math.min(rx, X(p.t1)));
            const yy = sy(p.y0);
            const q = g.createLinearGradient(xa, 0, xb + 0.1, 0);
            q.addColorStop(0, YEL + '00');
            q.addColorStop(1, YEL);
            g.strokeStyle = q;
            for (const [w, o] of [
              [10, 0.18],
              [2.4, 1],
            ]) {
              g.globalAlpha = a * o;
              g.lineWidth = w;
              g.beginPath();
              g.moveTo(xa, yy);
              g.lineTo(xb, yy);
              g.stroke();
            }
          }
        }
        g.globalCompositeOperation = 'source-over';
        for (const h of holo) {
          const a =
            clamp(1 - (h.t - t - 500) / 250, 0, 1) * (t > h.t + 900 ? clamp(1 - (t - h.t - 900) / 400, 0, 1) : 1);
          if (a <= 0) continue;
          const xa = sx(h.a);
          const xb = sx(h.b);
          const yy = sy(h.y);
          g.globalAlpha = a;
          g.fillStyle = '#0a0900';
          g.fillRect(xa, yy, xb - xa, 9);
          g.fillStyle = YEL;
          g.save();
          g.beginPath();
          g.rect(xa, yy, xb - xa, 9);
          g.clip();
          for (let i = xa - 10; i < xb; i += 16) {
            g.beginPath();
            g.moveTo(i, yy + 9);
            g.lineTo(i + 9, yy);
            g.lineTo(i + 17, yy);
            g.lineTo(i + 8, yy + 9);
            g.fill();
          }
          g.restore();
          g.fillRect(xa, yy - 1, xb - xa, 1.5);
        }
        g.globalAlpha = 1;
        const hx = sx(rx);
        const hy = sy(hipY);
        const gone = t > TIME - 720 ? clamp((t - (TIME - 720)) / 520, 0, 1) : 0;
        drawDrone({ t, dt, rx, ry, u, sc, sx, sy, hx, hy });
        g.globalCompositeOperation = 'lighter';
        shots = shots.filter((f) => t - f.t < 170);
        for (const f of shots) {
          g.globalAlpha = 1 - (t - f.t) / 170;
          line(g, [sx(f.ax), sy(f.ay)], [sx(f.x), sy(f.y)], RED, 5);
          line(g, [sx(f.ax), sy(f.ay)], [sx(f.x), sy(f.y)], '#fff', 1.4);
        }
        if (bang && t - bang.t < 620) {
          const q = (t - bang.t) / 620;
          const r = (20 + 190 * Math.sqrt(q)) * sc;
          g.globalAlpha = 1 - q;
          g.lineWidth = 7 * (1 - q) + 1;
          g.strokeStyle = YEL;
          g.beginPath();
          g.arc(sx(bang.x), sy(bang.y), r, 0, 7);
          g.stroke();
          g.strokeStyle = MAG;
          g.beginPath();
          g.arc(sx(bang.x), sy(bang.y), r * 0.66, 0, 7);
          g.stroke();
        }
        // steps, slides and landings
        if (s.k === 'run') {
          const n = Math.floor(rx / (tall * 1.75));
          if (n !== stepK) {
            stepK = n;
            spark(rx, ry, 5, [YEL, CYA]);
          }
        } else if (s.k === 'slide' || s.k === 'skid') spark(rx + tall * 0.2, ry, 3, [YEL, '#fff', MAG]);
        if (s !== foot) {
          if (foot && foot.k === 'jump') spark(rx, ry, 12, [CYA, YEL]);
          if (s.k === 'jump') spark(rx, ry, 8, [CYA, MAG]);
          foot = s;
        }
        drawRunner({ t, rx, spin, Bd, u, hipY, sc, sx, sy, hx, hy, gone });
        g.globalCompositeOperation = 'lighter';
        dust = dust.filter((p) => (p.a += dt) < p.l);
        for (const p of dust) {
          p.x += p.vx * dt;
          p.y += p.vy * dt;
          p.vy += 0.0011 * dt;
          g.globalAlpha = 1 - p.a / p.l;
          g.fillStyle = p.c;
          g.fillRect(sx(p.x), sy(p.y), p.s, p.s);
        }
        g.globalAlpha = 1;
        g.globalCompositeOperation = 'source-over';
        root.classList.toggle('fin', t > TIME - 230);
      };
      started = performance.now();
      draw(started);
    } catch (e) {
      console.error(e);
      end();
    }
  }
  return {
    play,
    get on() {
      return !!on;
    },
  };
})();
