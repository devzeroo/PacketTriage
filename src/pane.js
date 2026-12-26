/* ================= a canvas that can be moved and zoomed: used by the graph and by the map =================
   o: {draw(g,w,h,v), hit(x,y) -> thing or null, tap(thing), over(thing,x,y), grab(thing) -> function that moves it or null, fit() -> [x0,y0,x1,y1] in world units, min, max, pad}
   The wheel zooms only after a click inside (or with Ctrl), so that the page can still be scrolled over it. */
const calm = () => matchMedia('(prefers-reduced-motion:reduce)').matches;
const fontOf = (w, s) =>
  w + ' ' + s + 'px ' + (CYB ? '"Chakra Petch",' : '') + '"Inter Variable",Inter,system-ui,sans-serif';
function pane(cv, o) {
  const g = cv.getContext('2d');
  const v = { x: 0, y: 0, z: 1 };
  const box = cv.parentElement;
  let w = 0;
  let h = 0;
  let dpr = 1;
  let raf = 0;
  let moved = false;
  let custom = false;
  const pts = new Map();
  let act = null;
  let pinch = 0;
  const P = {
    v,
    get w() {
      return w;
    },
    get h() {
      return h;
    },
    get touched() {
      return custom;
    },
    draw() {
      if (!raf) {
        raf = requestAnimationFrame(() => {
          raf = 0;
          if (!w || !cv.isConnected) return;
          g.setTransform(dpr, 0, 0, dpr, 0, 0);
          g.clearRect(0, 0, w, h);
          o.draw(g, w, h, v, dpr);
        });
      }
    },
    size() {
      const r = box.getBoundingClientRect();
      if (!r.width) return false;
      const d = Math.min(2, devicePixelRatio || 1);
      if (r.width === w && r.height === h && d === dpr) return true;
      const first = !w;
      w = r.width;
      h = r.height;
      dpr = d;
      cv.width = Math.round(w * dpr);
      cv.height = Math.round(h * dpr);
      if (first || !custom) P.fit();
      else {
        keep();
        P.draw();
      }
      return true;
    },
    fit() {
      custom = false;
      if (!w) return;
      const [a, b, c, d] = o.fit();
      const p = (typeof o.pad === 'function' ? o.pad() : o.pad) || [0, 0, 0, 0];
      const iw = Math.max(40, w - p[1] - p[3]);
      const ih = Math.max(40, h - p[0] - p[2]);
      v.z = Math.min(
        lim()[1],
        Math.max(
          lim()[0],
          Math.min(
            iw / Math.max(1e-6, c - a),
            ih / Math.max(1e-6, d - b),
            (typeof o.top === 'function' ? o.top() : o.top) || Infinity,
          ),
        ),
      );
      v.x = p[3] + iw / 2 - ((a + c) / 2) * v.z;
      v.y = p[0] + ih / 2 - ((b + d) / 2) * v.z;
      P.draw();
    },
    zoom(f, x = w / 2, y = h / 2) {
      custom = true;
      const z = Math.min(lim()[1], Math.max(lim()[0], v.z * f));
      v.x = x - ((x - v.x) * z) / v.z;
      v.y = y - ((y - v.y) * z) / v.z;
      v.z = z;
      keep();
      P.draw();
    },
    pan(x, y) {
      custom = true;
      v.x += x;
      v.y += y;
      keep();
      P.draw();
    },
    center(x, y, z) {
      custom = true;
      if (z) v.z = Math.min(lim()[1], Math.max(lim()[0], z));
      v.x = w / 2 - x * v.z;
      v.y = h / 2 - y * v.z;
      keep();
      P.draw();
    },
    world: (x, y) => [(x - v.x) / v.z, (y - v.y) / v.z],
  };
  const lim = () => (typeof o.lim === 'function' ? o.lim(w, h) : o.lim);
  const keep = () => {
    if (o.keep) o.keep(v, w, h);
  };
  const at = (e) => {
    const r = cv.getBoundingClientRect();
    return [e.clientX - r.left, e.clientY - r.top];
  };
  cv.addEventListener(
    'wheel',
    (e) => {
      if (!e.ctrlKey && !e.metaKey && document.activeElement !== cv) return;
      e.preventDefault();
      const [x, y] = at(e);
      P.zoom(Math.exp(-Math.max(-60, Math.min(60, e.deltaY * (e.deltaMode ? 18 : 1))) * 0.0042), x, y);
    },
    { passive: false },
  );
  cv.addEventListener('pointerdown', (e) => {
    if (e.button) return;
    const p = at(e);
    pts.set(e.pointerId, p);
    try {
      cv.setPointerCapture(e.pointerId);
    } catch {}
    moved = false;
    if (pts.size === 2) {
      const [a, b] = [...pts.values()];
      pinch = Math.hypot(a[0] - b[0], a[1] - b[1]);
      act = null;
      return;
    }
    const t = o.hit(...p);
    act = { p, t, move: t && o.grab ? o.grab(t) : null };
  });
  cv.addEventListener('pointermove', (e) => {
    const p = at(e);
    if (!pts.has(e.pointerId)) {
      const t = o.hit(...p);
      cv.style.cursor = t ? 'pointer' : 'grab';
      o.over(t, ...p);
      return;
    }
    const q = pts.get(e.pointerId);
    pts.set(e.pointerId, p);
    if (pts.size === 2) {
      const [a, b] = [...pts.values()];
      const d = Math.hypot(a[0] - b[0], a[1] - b[1]);
      moved = true;
      if (pinch > 0) P.zoom(d / pinch, (a[0] + b[0]) / 2, (a[1] + b[1]) / 2);
      pinch = d;
      return;
    }
    if (!act) return;
    if (!moved && Math.hypot(p[0] - act.p[0], p[1] - act.p[1]) < 4) return;
    if (!moved) {
      moved = true;
      o.over(null);
    }
    cv.style.cursor = 'grabbing';
    if (act.move) {
      custom = true;
      act.move(...P.world(...p));
      P.draw();
    } else P.pan(p[0] - q[0], p[1] - q[1]);
  });
  const up = (e) => {
    if (!pts.delete(e.pointerId)) return;
    cv.style.cursor = '';
    if (e.type === 'pointerup' && !moved && act) o.tap(act.t);
    act = null;
  };
  cv.addEventListener('pointerup', up);
  cv.addEventListener('pointercancel', up);
  cv.addEventListener('pointerleave', () => {
    if (!pts.size) o.over(null);
  });
  cv.addEventListener('keydown', (e) => {
    const k = { ArrowLeft: [50, 0], ArrowRight: [-50, 0], ArrowUp: [0, 50], ArrowDown: [0, -50] }[e.key];
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (k) P.pan(...k);
    else if (e.key === '+' || e.key === '=') P.zoom(1.3);
    else if (e.key === '-') P.zoom(1 / 1.3);
    else if (e.key === '0') P.fit();
    else return;
    e.preventDefault();
  });
  new ResizeObserver(() => P.size()).observe(box);
  return P;
}
// text that never covers another text: draws it only where there is room, the first ones win
function labels(g) {
  const S = [];
  const free = (x, y, w, h) => !S.some((b) => x < b[0] + b[2] && x + w > b[0] && y < b[1] + b[3] && y + h > b[1]);
  return {
    free,
    take: (x, y, w, h) => S.push([x, y, w, h]),
    put(t, x, y, w, h, force) {
      if (!force && !free(x, y, w, h)) return false;
      S.push([x, y, w, h]);
      return true;
    },
  };
}
const clip = (s, n) => {
  s = String(s);
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
};
function tipAt(el, box, rows, x, y) {
  if (!rows) {
    el.hidden = true;
    return;
  }
  el.replaceChildren(
    ...rows.map((r, i) => {
      const d = document.createElement(i ? 'span' : 'b');
      d.textContent = r;
      return d;
    }),
  );
  el.hidden = false;
  const w = el.offsetWidth;
  const h = el.offsetHeight;
  el.style.left = Math.max(6, Math.min(box.w - w - 6, x + 14)) + 'px';
  el.style.top = (y + h + 20 > box.h ? Math.max(6, y - h - 12) : y + 16) + 'px';
}
const fileBase = () =>
  name
    .replace(/\.(pcapng|pcap|cap|gz)+$/gi, '')
    .replace(/[^\w.-]+/g, '_')
    .slice(0, 60);
const giveFile = (suffix, type, text, b, k) => {
  const f = fileBase() + '-' + suffix;
  save(f, new Blob([text], { type }), b, k);
  log('lg.exp', { x: f, h: Hash.text(text) });
};
// what identifies the capture in an exported file
const captureId = () => ({
  file: K ? K.name : name,
  bytes: (K && K.size) || null,
  sha256: (K && K.sha) || null,
  ...(K && !K.sha
    ? { sha256_note: K.bad ? 'could not be calculated' : 'still being calculated when this file was made' }
    : {}),
  packets_read: R.stats.n,
  first_packet_utc: iso(0) || null,
  last_packet_utc: iso(R.stats.dur) || null,
  limits: R.notes.map((x) => tr(x[0], x[1])).concat(R.caps.map((x) => I18N.fmt(I18N.sig(x.sig).t, x.p))),
});
const packAt = (f, c) => {
  if (c >= 0) {
    const i = R.C[c].pk.find((i) => R.P.at(i).i === f);
    if (i !== undefined) return i;
  }
  let a = 0;
  let b = R.P.length - 1;
  while (a <= b) {
    const m = (a + b) >> 1;
    if (R.P.at(m).i < f) a = m + 1;
    else if (R.P.at(m).i > f) b = m - 1;
    else return m;
  }
  return -1;
};
const whenOf = (t) => utc(t) || sec(t);
const tally3 = (l) => {
  const n = {};
  for (const k of l) n[k] = (n[k] || 0) + 1;
  return n;
};
