const $ = (i) => document.getElementById(i);
const esc = I18N.esc;
const trh = I18N.trh;
const nf = (n) => I18N.num(n);
const ms = I18N.ms;
const size = I18N.size;
const svc = Engine.svc;
const REPO = 'https://github.com/devzeroo/PacketTriage';
const VERSION = '/*VERSION*/';
const SIGN = () => '\n---\nPacketTriage ' + VERSION + ' (' + REPO + '). ' + tr('b.foot') + '\n';
const RM = matchMedia('(prefers-reduced-motion:reduce)').matches;
// what the person knows about the network (src/known.js). It is needed before the first capture is read
let KNOWN = '';
try {
  KNOWN = localStorage.getItem('pt.known') || '';
} catch {}
let MODE = 'dark';
try {
  if (localStorage.getItem('pt.mode') === 'light') MODE = 'light';
} catch {}
let CYB = false;
try {
  CYB = localStorage.getItem('pt.skin') === 'cyber';
} catch {} // the CP Theme. It is always dark; MODE keeps the choice of the normal look
const nick = (t) => (CYB ? t.replaceAll('Boss Mode', 'NSA Mode') : t.replaceAll('NSA Mode', 'Boss Mode'));
const look = () => {
  const d = document.documentElement.dataset;
  d.mode = CYB ? 'dark' : MODE;
  if (CYB) d.skin = 'cyber';
  else delete d.skin;
  for (const k of ['bm.tab', 'bm.add', 'bm.on', 'bm.off', 'bm.aikd', 'bm.ai', 'a.a4']) I18N.D[k] = I18N.D[k].map(nick);
};
look(); // on screen only: the reports and the log of the case always say Boss Mode
const css = getComputedStyle(document.documentElement);
const col = (n) => css.getPropertyValue('--' + n).trim();
const PC = {};
const SC = {};
const pal = () => {
  Object.assign(PC, { TCP: col('tcp'), UDP: col('udp'), ICMP: col('icmp'), ARP: col('out'), Other: col('out') });
  for (const k of ['fail', 'warn', 'ok', 'slow', 'ink', 'mut', 'line', 'l2', 'l3', 'stage', 'row', 'dim']) {
    SC[k] = col(k);
  }
  SC.na = SC.dim;
};
pal();
const stn = (s) => tr('s.' + s);
const sec = (t) =>
  R && R.stats.dur < 2
    ? I18N.fix(t * 1000, 1) + ' ms'
    : R && R.stats.dur >= 180
      ? Math.floor(t / 60) + ':' + String(Math.floor(t % 60)).padStart(2, '0') + ' min'
      : I18N.fix(t, 1) + ' s';
let R = null;
let name = '';
let T = 0;
let dur = 1;
let playing = false;
let speed = 1;
let mode = 'all';
let focus = null;
let vis = null;
let seq = [];
let ptr = 0;
let shown = 60;
let holdEnd = 0;
let exKey = '';
let rowsL = [];
let rowsR = [];
let mapL = new Map();
let mapR = new Map();
let agg = {};
let slowT = [];
let tally = {};
let view = 'wall';
try {
  const x = localStorage.getItem('pt.view');
  if (x === 'flow' || x === 'trip') view = x;
} catch {}
const evs = (p) => {
  const e = Engine.EV[p.ev];
  return e && e !== 'mute' ? e : '';
};

/* ---------- filter ---------- */
const ipn = (s) => {
  const p = s.split('.');
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && x < 256)
    ? ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0
    : null;
};
function token(tk) {
  const neg = tk[0] === '-' && tk.length > 1;
  const s = (neg ? tk.slice(1) : tk).toLowerCase();
  let f;
  let m;
  if ((m = /^([\d.]+)\/(\d+)$/.exec(s)) && ipn(m[1]) !== null && m[2] <= 32) {
    const k = m[2] === '0' ? 0 : (~0 << (32 - m[2])) >>> 0;
    const n = (ipn(m[1]) & k) >>> 0;
    const t = (x) => {
      const v = ipn(x);
      return v !== null && (v & k) >>> 0 === n;
    };
    f = (c) => t(c.a) || t(c.b);
  } else if ((m = /^([\d.]+|\[?[0-9a-f:]+\]?)[:|](\d+)$/.exec(s)) && (ipn(m[1]) !== null || s.includes('['))) {
    const ip = m[1].replace(/[[\]]/g, '');
    f = (c) => (c.b === ip && c.port === +m[2]) || (c.a === ip && c.cp === +m[2]);
  } else if (/^\d+$/.test(s)) f = (c) => c.port === +s || c.cp === +s;
  else if (ipn(s) !== null) f = (c) => c.a === s || c.b === s;
  else {
    f = (c) =>
      c.a.startsWith(s) ||
      c.b.startsWith(s) ||
      svc(c.port) === s ||
      c.proto.toLowerCase() === s ||
      (c.nm || '').toLowerCase().includes(s) ||
      (R.names.get(c.b) || '').toLowerCase().includes(s) ||
      Engine.whyText(c).toLowerCase().includes(s) ||
      Engine.convName(c).toLowerCase().includes(s);
  }
  return neg ? (c) => !f(c) : f;
}
function apply(keepT) {
  if (!R) return;
  const ifx = $('iff').value === '' ? -1 : +$('iff').value;
  const fs = $('q').value.trim().split(/\s+/).filter(Boolean).map(token);
  const pr = $('pr').value;
  const si = $('sit').value;
  vis = new Uint8Array(R.C.length);
  tally = { fail: [], warn: [], ok: [], na: [] };
  for (const c of R.C) {
    const b =
      (!pr || c.proto === pr) && (!focus || focus.set.has(c.id)) && (ifx < 0 || ifHas(c, ifx)) && fs.every((f) => f(c));
    if (b) tally[c.st].push(c.ft);
    vis[c.id] = b && (!si || c.st === si) ? 1 : 0;
  }
  for (const k in tally) tally[k].sort((x, y) => x - y);
  seq = [];
  for (let i = 0; i < R.P.length; i++) {
    const p = R.P.at(i);
    if (vis[p.c] && (mode === 'all' || evs(p)) && (ifx < 0 || Engine.ifOf(R.cap, p.i) === ifx)) seq.push(i);
  }
  slowT = [];
  {
    let m = 0;
    for (const i of seq) {
      const p = R.P.at(i);
      const w = (p.dir === 1 && p.th) || 0;
      if (w > m) {
        m = w;
        slowT.push([p.t, w, p.c]);
      }
    }
  }
  $('foc').hidden = !focus;
  if (focus) $('foct').textContent = tr('tr.only', { t: focus.t() });
  buildRows();
  drawHist();
  shown = 60;
  table();
  seek(T);
}
const keyR = (c) => c.b + '|' + c.port;
const NR = () => (innerWidth <= 760 ? 9 : 14);
function buildRows() {
  const L = new Map();
  const Q = new Map();
  const n = NR() - 1;
  const bump = (m, k, w, c) => {
    const o = m.get(k) || { k, c, w: 0, f: 0 };
    o.w++;
    if (w) o.f++;
    m.set(k, o);
  };
  for (const i of seq) {
    const p = R.P.at(i);
    const c = R.C[p.c];
    const e = evs(p);
    bump(L, c.a, e, c);
    bump(Q, keyR(c), e, c);
  }
  const top = (m) => {
    const a = [...m.values()].sort(
      (x, y) => Math.sqrt(y.w) + 4 * Math.sqrt(y.f) - (Math.sqrt(x.w) + 4 * Math.sqrt(x.f)),
    );
    return a.length > n + 1 ? [a.slice(0, n), a.length - n] : [a, 0];
  };
  const mk = (el, m, right) => {
    const [a, rest] = top(m);
    const map = new Map();
    el.replaceChildren();
    const rows = [];
    a.forEach((o, ix) => {
      const c = o.c;
      const b = document.createElement('button');
      const ip = right ? c.b : c.a;
      b.className = 'rw';
      let nm = R.names.get(ip) || '';
      if (right) nm = c.port ? c.port + ' ' + (svc(c.port) || nm) : Engine.convName(c) || c.proto.toLowerCase();
      const B = document.createElement('b');
      const N = document.createElement('span');
      const q = document.createElement('span');
      B.textContent = ip;
      N.className = 'n';
      N.textContent = nm;
      q.className = 'q';
      b.append(B, N, q);
      b.title = ip + (right && c.port ? ':' + c.port : '') + (R.names.get(ip) ? ' · ' + R.names.get(ip) : '');
      b.onclick = () => {
        const t = right && c.port ? (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + c.port : ip;
        const v = $('q').value.split(/\s+/).filter(Boolean);
        $('q').value = (v.includes(t) ? v.filter((x) => x !== t) : [...v, t]).join(' ');
        apply();
      };
      el.append(b);
      rows.push({ el: b, q, n: 0, at: -1e9, hit: -1e9, s: '' });
      map.set(o.k, ix);
    });
    if (rest) {
      const b = document.createElement('div');
      b.className = 'rw';
      const B = document.createElement('b');
      const N = document.createElement('span');
      const q = document.createElement('span');
      B.textContent = '+ ' + nf(rest);
      N.className = 'n';
      N.textContent = tr(right ? 'tr.osv' : 'tr.ocl');
      q.className = 'q';
      b.append(B, N, q);
      el.append(b);
      rows.push({ el: b, q, n: 0, at: -1e9, hit: -1e9, s: '' });
    }
    return [rows, map];
  };
  [rowsL, mapL] = mk($('rL'), L, false);
  [rowsR, mapR] = mk($('rR'), Q, true);
  $('stage').dataset.v = view;
  const tp = view === 'trip';
  $('jh').hidden = $('legT').hidden = !tp;
  $('leg').hidden = tp;
  $('mid').style.minHeight = tp ? (innerWidth <= 760 ? 340 : 400) + 'px' : '';
  if (view === 'flow') buildPairs();
  if (tp) buildTrip();
  layout();
}
const iL = (c) => (mapL.has(c.a) ? mapL.get(c.a) : rowsL.length - 1);
const iR = (c) => {
  const k = keyR(c);
  return mapR.has(k) ? mapR.get(k) : rowsR.length - 1;
};

/* ---------- stage ---------- */
const ipt = (ip, port) => (port ? (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + port : ip);
const cv = $('cv');
const g = cv.getContext('2d');
let W = 0;
let H = 0;
let RH = 36;
let DPR = 1;
let dots = [];
let parts = [];
let tags = [];
let gates = [];
let gAt = 0;
function layout() {
  const m = $('mid');
  const r = m.getBoundingClientRect();
  W = r.width;
  const e = $('rL').children[0];
  RH = e ? e.offsetHeight + 5 : 36;
  H = r.height;
  DPR = Math.min(2, devicePixelRatio || 1);
  cv.width = W * DPR;
  cv.height = H * DPR;
  cv.style.height = H + 'px';
  const n = Math.max(3, Math.floor((H - 60) / 18));
  const top = 34 + Math.max(0, (H - 60 - n * 18) / 2);
  if (gates.length !== n) gates = Array.from({ length: n }, () => ({ v: 0, o: 0, c: '', shut: false }));
  gates.forEach((b, i) => (b.y = top + i * 18 + 7));
  if (view === 'flow') place();
  if (view === 'trip') jSize();
}
const yy = (i) => 34 + i * RH + (RH - 5) / 2;
const midO = new ResizeObserver(() => {
  layout();
  if (R) drawHist();
});
midO.observe($('mid'));
const stTag = (p) =>
  p.ev === 'drop'
    ? '× ' + (p.dp || p.proto)
    : p.ev === 'rst'
      ? 'RST ' + p.sp
      : p.ev === 'icmp'
        ? 'ICMP'
        : p.ev === 'dnserr' || p.ev === 'nxd'
          ? p.app && p.app.k === 'dns'
            ? Engine.RCODE[p.app.rc] || 'DNS'
            : 'NAK'
          : p.ev === 'http5'
            ? 'HTTP ' + p.app.st
            : p.ev === 'zero'
              ? tr('g0.zero')
              : p.ev === 'alert'
                ? 'TLS'
                : p.ev === 'arpdup'
                  ? 'MAC'
                  : p.ev === 'slow'
                    ? I18N.ms(p.th)
                    : '';
// flight time follows the wait: normal up to 20 ms, 3.5 times longer from 1 s on
const SF = [
  [0.02, 1],
  [0.1, 1.6],
  [0.3, 2.4],
  [1, 3.5],
];
const slowF = (w) => {
  if (w <= 0.02) return 1;
  for (let i = 1; i < SF.length; i++) {
    if (w <= SF[i][0]) {
      const [a, x] = SF[i - 1];
      const [b, y] = SF[i];
      return x + ((y - x) * Math.log(w / a)) / Math.log(b / a);
    }
  }
  return 3.5;
};
const slowC = (c) => c.rtt > 0.2;
function toss(p, now, late) {
  const c = R.C[p.c];
  const l = iL(c);
  const r = iR(c);
  const e = evs(p);
  const a = yy(l);
  const b = yy(r);
  const back = p.dir === 1;
  const d = {
    t: now - late,
    x0: back ? W : 0,
    y0: back ? b : a,
    x1: back ? 0 : W,
    y1: back ? a : b,
    c: slowC(c) && !e ? SC.slow : PC[p.proto] || PC.Other,
    e,
    ev: p.ev,
    L: l,
    R: r,
    back,
    tag: stTag(p),
    dur: 1150 * slowF(p.dir === 1 && p.th > 0.05 ? p.th : c.rtt || 0),
    wall: 0,
  };
  if (p.ev === 'drop') {
    d.x1 = W / 2;
    d.y1 = (a + b) / 2;
    d.dur = 650;
    d.end = 'boom';
  } else if (p.ev === 'icmp' && p.src !== c.b) {
    d.x0 = W / 2;
    d.y0 = (a + b) / 2;
    d.dur = 700;
    d.wall = 1;
  }
  // with few rows, spread the beam into arcs: one per conversation and direction
  const used = yy(Math.max(rowsL.length, rowsR.length) - 1);
  const room = H - used - 50;
  d.bow =
    rowsL.length <= 4 && rowsR.length <= 4 && room > 60
      ? ((((c.id * 37) % 100) / 100) * 0.65 + (back ? 0.3 : 0.02)) * room
      : 0;
  if (d.end === 'boom') d.yb = d.y1 + d.bow;
  else d.yb = d.y1;
  dots.push(d);
  const o = back ? rowsR[r] : rowsL[l];
  if (o) {
    o.at = now;
    if (e) {
      o.hit = now;
      o.s = e;
    } else if (now - o.hit > 900) o.s = 'ok';
  }
}
// a packet opens the gates at its height; a blocked one finds them shut
function knock(y, c, v, shut) {
  for (const b of gates) {
    const q = (y - b.y) / 11;
    const n = v * Math.exp(-q * q);
    if (n < (shut ? 0.25 : 0.06) || (!shut && b.shut && b.v > 0.3)) continue;
    if (shut || n > b.v) {
      b.v = n;
      b.c = c;
      b.shut = !!shut;
    }
  }
}
// CP Theme: a packet is a comet, with a tail that fades and a halo that adds light where packets meet
const halo = new Map();
function haloOf(c) {
  let h = halo.get(c);
  if (!h) {
    h = document.createElement('canvas');
    h.width = h.height = 64;
    const x = h.getContext('2d');
    const q = x.createRadialGradient(32, 32, 0, 32, 32, 32);
    q.addColorStop(0, c);
    q.addColorStop(0.25, c + '88');
    q.addColorStop(1, c + '00');
    x.fillStyle = q;
    x.fillRect(0, 0, 64, 64);
    halo.set(c, h);
  }
  return h;
}
function comet(ax, ay, x, y, c, z) {
  const q = g.createLinearGradient(ax, ay, x, y);
  const r = 13 * z;
  q.addColorStop(0, c + '00');
  q.addColorStop(1, c);
  g.globalCompositeOperation = 'lighter';
  g.strokeStyle = q;
  g.lineCap = 'round';
  g.globalAlpha = 0.8;
  g.lineWidth = 2.4 * z;
  g.beginPath();
  g.moveTo(ax, ay);
  g.lineTo(x, y);
  g.stroke();
  g.globalAlpha = 0.75;
  g.drawImage(haloOf(c), x - r, y - r, r * 2, r * 2);
  g.globalAlpha = 1;
  g.globalCompositeOperation = 'source-over';
}
function drawWall(now) {
  if (W < 20) return;
  g.setTransform(DPR, 0, 0, DPR, 0, 0);
  g.clearRect(0, 0, W, H);
  const mx = W / 2;
  g.font = fontOf(600, 13);
  g.textAlign = 'center';
  g.fillStyle = col('mut');
  g.fillText(tr('tr.net'), mx, 21);
  if (CYB) {
    for (const [w, a] of [
      [70, 0.1],
      [14, 0.22],
      [1.5, 0.7],
    ]) {
      const q = g.createLinearGradient(mx - w, 0, mx + w, 0);
      q.addColorStop(0, SC.fail + '00');
      q.addColorStop(0.5, SC.fail);
      q.addColorStop(1, SC.fail + '00');
      g.globalAlpha = a * (RM ? 1 : 0.86 + 0.14 * Math.sin(now * 0.004));
      g.fillStyle = q;
      g.fillRect(mx - w, 34, w * 2, H - 34);
    }
  }
  g.globalAlpha = 1; // CP Theme: a wall of light behind the gates
  // the network: a column of gates
  const dt = Math.min(100, Math.max(0, now - gAt));
  gAt = now;
  for (const b of gates) {
    b.v *= Math.exp(-dt / 330);
    if (b.v < 0.02) b.shut = false;
    b.o += ((b.shut ? 0 : Math.min(1, b.v * 1.5) * 8) - b.o) * Math.min(1, dt / 40);
    if (b.shut && b.v > 0.1) {
      const q = g.createRadialGradient(mx, b.y, 0, mx, b.y, 26);
      q.addColorStop(0, b.c);
      q.addColorStop(1, b.c + '00');
      g.globalAlpha = b.v * 0.35;
      g.fillStyle = q;
      g.fillRect(mx - 26, b.y - 26, 52, 52);
    }
    const sh = b.shut && !RM ? Math.sin(now * 0.046) * 2.6 * b.v : 0;
    g.beginPath();
    for (const s of [-1, 1]) g.roundRect(mx + s * (2.6 + b.o) - 2 + sh, b.y - 7, 4, 14, 2);
    g.globalAlpha = 1;
    g.fillStyle = SC.l2;
    g.fill();
    if (b.v > 0.04) {
      g.globalAlpha = Math.min(1, b.v);
      g.fillStyle = b.c;
      g.fill();
    }
  }
  g.globalAlpha = 1;
  // dots
  const keep = [];
  for (const d of dots) {
    const k = (now - d.t) / d.dur;
    if (k < 0) {
      keep.push(d);
      continue;
    }
    if (k >= 1) {
      if (d.end === 'boom') {
        knock(d.yb, SC.fail, 1, true);
        let ty = d.yb + 4;
        while (tags.some((t) => now - t.t < 800 && Math.abs(t.y - ty) < 13) && ty > 50) ty -= 14;
        tags.push({ x: mx + (W < 200 ? 11 : 16), y: ty, s: d.tag, t: now, c: SC.fail });
        for (let i = 0; i < 9 && parts.length < 400; i++) {
          parts.push({
            x: mx - 8,
            y: d.yb,
            vx: -(20 + Math.random() * 95),
            vy: (Math.random() - 0.5) * 110,
            t: now,
            l: 500 + Math.random() * 600,
            c: Math.random() < 0.6 ? SC.fail : d.c,
          });
        }
        const o = rowsR[d.R];
        if (o) {
          o.at = now;
          o.hit = now;
          o.s = 'fail';
        }
      } else {
        const o = d.back ? rowsL[d.L] : rowsR[d.R];
        if (o) {
          o.at = now;
          if (d.e) {
            o.hit = now;
            o.s = d.e;
          } else if (now - o.hit > 900) o.s = 'ok';
        }
      }
      continue;
    }
    keep.push(d);
    const bw = (X) => (d.bow ? d.bow * 4 * (X / W) * (1 - X / W) : 0);
    const x = d.x0 + (d.x1 - d.x0) * k;
    const y = d.y0 + (d.y1 - d.y0) * k + bw(x);
    const len = Math.hypot(d.x1 - d.x0, d.y1 - d.y0) || 1;
    const tl = Math.min(k, (CYB ? 120 : 60) / len);
    const bx = x - (d.x1 - d.x0) * tl;
    const by = d.y0 + (d.y1 - d.y0) * (k - tl) + bw(bx);
    if (!d.wall && d.end !== 'boom' && k >= 0.5 - 16 / W) {
      d.wall = 1;
      knock(y, d.e ? SC[d.e] : SC.ok, d.e ? 1 : 0.85);
    }
    const hot = d.e && d.end !== 'boom';
    const c = hot ? SC[d.e] : d.c;
    if (CYB) {
      comet(bx, by, x, y, c, d.e ? 1.5 : 1);
      if (d.ev !== 'retx' && d.ev !== 'synre' && !d.e) {
        g.fillStyle = '#fff';
        g.beginPath();
        g.arc(x, y, d.back ? 1.6 : 2.2, 0, 7);
        g.fill();
      }
    } else {
      g.strokeStyle = c;
      g.globalAlpha = 0.38;
      g.lineWidth = 1.6;
      g.beginPath();
      g.moveTo(bx, by);
      g.lineTo(x, y);
      g.stroke();
      g.globalAlpha = 1;
    }
    if (d.ev === 'retx' || d.ev === 'synre') {
      g.save();
      g.translate(x, y);
      g.rotate(Math.PI / 4);
      g.fillStyle = c;
      g.fillRect(-4, -4, 8, 8);
      g.restore();
    } else if (!CYB || d.e) {
      if (d.e) {
        g.fillStyle = SC[d.e];
        g.beginPath();
        g.arc(x, y, 6, 0, 7);
        g.fill();
      }
      g.fillStyle = d.c;
      g.beginPath();
      g.arc(x, y, d.back && !d.e ? 3 : 4, 0, 7);
      g.fill();
    }
    if (hot && d.tag && k > 0.08 && k < 0.92) {
      g.font = '600 12px "JetBrains Mono Variable",monospace';
      g.fillStyle = c;
      g.globalAlpha = Math.min(1, (1 - k) * 2.4);
      g.fillText(d.tag, Math.max(34, Math.min(W - 34, x)), y - 10);
      g.globalAlpha = 1;
    }
  }
  dots = keep;
  parts = parts.filter((p) => now - p.t < p.l);
  for (const p of parts) {
    const k = (now - p.t) / 1000;
    g.globalAlpha = 1 - (now - p.t) / p.l;
    g.fillStyle = p.c;
    g.fillRect(p.x + p.vx * k, p.y + p.vy * k + 40 * k * k, 2.4, 2.4);
  }
  g.textAlign = 'left';
  g.font = (W < 200 ? '600 11px' : '600 12.5px') + ' "JetBrains Mono Variable",monospace';
  tags = tags.filter((t) => now - t.t < 1100).slice(-24);
  for (const t of tags) {
    g.globalAlpha = 1 - (now - t.t) / 1100;
    g.fillStyle = t.c;
    g.fillText(W < 200 ? t.s.replace('× ', '') : t.s, t.x, t.y);
  }
  g.globalAlpha = 1;
}

/* ---------- flow view (optional): ribbons between clients and services ---------- */
let fdots = [];
let rings = [];
let pairs = [];
let pairOf = new Map();
function buildPairs() {
  const m = new Map();
  for (const i of seq) {
    const p = R.P.at(i);
    const c = R.C[p.c];
    const l = iL(c);
    const r = iR(c);
    const k = l + '|' + r;
    let o = m.get(k);
    if (!o) m.set(k, (o = { l, r, n: 0, seen: 0, back: 0, re: 0, cv: new Map(), pr: {} }));
    o.n++;
    if (p.dir === 1) o.back++;
    if (p.ev === 'retx') o.re++;
    o.cv.set(c.id, c);
    o.pr[c.proto] = (o.pr[c.proto] || 0) + 1;
  }
  pairs = [...m.values()];
  pairOf = m;
  for (const o of pairs) {
    const C = [...o.cv.values()];
    const f = C.filter((c) => c.st === 'fail').length;
    o.st =
      f > C.length / 2 ? 'fail' : C.filter(slowC).length > C.length * 0.3 ? 'slow' : o.re > o.n * 0.02 ? 'warn' : '';
    o.f = f;
    o.cut = o.st === 'fail' && o.back < o.n * 0.1;
    o.p = Object.entries(o.pr).sort((a, b) => b[1] - a[1])[0][0];
  }
  place();
}
function place() {
  // ribbon widths and where each one touches its row
  const w = (o) => Math.sqrt(o.n);
  const SL = {};
  const SR = {};
  for (const o of pairs) {
    SL[o.l] = (SL[o.l] || 0) + w(o);
    SR[o.r] = (SR[o.r] || 0) + w(o);
  }
  const mx = Math.max(1, ...Object.values(SL), ...Object.values(SR));
  const k = (RH - 13) / mx;
  for (const o of pairs) o.w = Math.max(1.2, w(o) * k);
  const side = (id, oth, key) => {
    const by = {};
    for (const o of pairs) (by[o[id]] = by[o[id]] || []).push(o);
    for (const i in by) {
      const a = by[i].sort((x, y) => x[oth] - y[oth]);
      const tot = a.reduce((s, o) => s + o.w, 0);
      let y = yy(+i) - tot / 2;
      for (const o of a) {
        o[key] = y + o.w / 2;
        y += o.w;
      }
    }
  };
  side('l', 'r', 'yl');
  side('r', 'l', 'yr');
}
const bz = (o, k) => {
  const u = 1 - k;
  const x = 3 * u * u * k * W * 0.42 + 3 * u * k * k * W * 0.58 + k * k * k * W;
  const a = u * u * u + 3 * u * u * k;
  return [x, o.yl * a + o.yr * (1 - a)];
};
function curve(o, a, b) {
  g.beginPath();
  const n = Math.max(2, Math.ceil(28 * (b - a)));
  for (let i = 0; i <= n; i++) {
    const q = bz(o, a + ((b - a) * i) / n);
    if (i) {
      g.lineTo(q[0], q[1]);
    } else {
      g.moveTo(q[0], q[1]);
    }
  }
}
function fly(p, now, late) {
  const c = R.C[p.c];
  const o = pairOf.get(iL(c) + '|' + iR(c));
  if (!o) return;
  const e = evs(p);
  fdots.push({
    o,
    t: now - late,
    back: p.dir === 1,
    e,
    tag: e && p.ev !== 'retx' ? stTag(p) : '',
    c: e ? SC[e] : slowC(c) ? SC.slow : PC[p.proto] || PC.Other,
    dur: 1250 * slowF(p.dir === 1 && p.th > 0.05 ? p.th : c.rtt || 0) * (p.ev === 'drop' ? 0.55 : 1),
    end: p.ev === 'drop' ? 0.5 : 1,
    off: (((c.id * 37) % 100) / 100 - 0.5) * Math.max(0, o.w - 3),
  });
}
function drawFlow(now) {
  for (const o of pairs) {
    const c = o.st ? SC[o.st] : PC[o.p] || PC.Other;
    const sn = Math.min(1, o.seen / o.n);
    g.strokeStyle = c;
    g.lineCap = 'butt';
    g.lineWidth = o.w;
    g.globalAlpha = 0.07 + 0.05 * (MODE === 'light' && !CYB);
    if (o.cut) {
      curve(o, 0, 0.47);
      g.stroke();
      if (sn) {
        g.globalAlpha = 0.25 + 0.4 * sn;
        curve(o, 0, 0.47);
        g.stroke();
      }
      g.globalAlpha = 0.5;
      g.lineWidth = 1.2;
      g.setLineDash([2, 6]);
      g.strokeStyle = SC.l2;
      curve(o, 0.53, 1);
      g.stroke();
      g.setLineDash([]);
    } else {
      curve(o, 0, 1);
      g.stroke();
      if (sn) {
        g.globalAlpha = (o.st ? 0.24 : 0.14) + 0.26 * sn;
        g.stroke();
      }
    }
  }
  g.globalAlpha = 1;
  for (const o of pairs) {
    if (o.cut && o.seen) {
      const [x, y] = bz(o, 0.5);
      g.fillStyle = SC.fail;
      g.beginPath();
      g.arc(x, y, 8, 0, 7);
      g.fill();
      g.strokeStyle = SC.stage;
      g.lineWidth = 2;
      g.beginPath();
      g.moveTo(x - 3, y - 3);
      g.lineTo(x + 3, y + 3);
      g.moveTo(x + 3, y - 3);
      g.lineTo(x - 3, y + 3);
      g.stroke();
    }
  }
  // each packet is a streak of light inside its ribbon
  g.lineCap = 'round';
  const keep = [];
  for (const d of fdots) {
    const k = (now - d.t) / d.dur;
    if (k < 0) {
      keep.push(d);
      continue;
    }
    const e = k * d.end;
    if (k >= 1) {
      if (d.end < 1) rings.push({ x: bz(d.o, 0.5)[0], y: bz(d.o, 0.5)[1], t: now, s: d.tag });
      continue;
    }
    keep.push(d);
    const at = (q) => {
      const z = bz(d.o, d.back ? 1 - q : q);
      z[1] += d.off;
      return z;
    };
    const tl = Math.max(0, e - 0.09);
    g.strokeStyle = d.c;
    for (let i = 0; i < 4; i++) {
      const a = at(tl + ((e - tl) * i) / 4);
      const b = at(tl + ((e - tl) * (i + 1)) / 4);
      g.globalAlpha = 0.15 + 0.28 * (i + 0.0);
      g.lineWidth = 1.4 + i * (d.e ? 1 : 0.7);
      g.beginPath();
      g.moveTo(...a);
      g.lineTo(...b);
      g.stroke();
    }
    if (d.tag && k > 0.1 && k < 0.9 && d.end === 1) {
      const h = at(e);
      g.globalAlpha = Math.min(1, (1 - k) * 3);
      g.font = '600 12.5px ' + css.getPropertyValue('--mono');
      g.textAlign = 'center';
      g.lineWidth = 4;
      g.strokeStyle = SC.stage;
      g.strokeText(d.tag, Math.max(34, Math.min(W - 34, h[0])), h[1] - 9);
      g.fillStyle = d.c;
      g.fillText(d.tag, Math.max(34, Math.min(W - 34, h[0])), h[1] - 9);
    }
  }
  fdots = keep;
  rings = rings.filter((f) => now - f.t < 700);
  for (const f of rings) {
    const k = (now - f.t) / 700;
    g.globalAlpha = 1 - k;
    g.strokeStyle = SC.fail;
    g.lineWidth = 2;
    g.beginPath();
    g.arc(f.x, f.y, 8 + 16 * k, 0, 7);
    g.stroke();
  }
  // ports: where the ribbons touch each row
  g.globalAlpha = 1;
  const bar = (rows, id, key, x) => {
    const m = {};
    for (const o of pairs) {
      const q = (m[o[id]] = m[o[id]] || [1e9, -1e9]);
      q[0] = Math.min(q[0], o[key] - o.w / 2);
      q[1] = Math.max(q[1], o[key] + o.w / 2);
    }
    for (const i in m) {
      const w = rows[i];
      const s = w && w.ew > w.n * 0.1 && w.es;
      g.fillStyle = s ? SC[s] : rows[i] && rows[i].n ? SC.ink : SC.l2;
      g.fillRect(x, m[i][0] - 1, 4, m[i][1] - m[i][0] + 2);
    }
  };
  bar(rowsL, 'l', 'yl', 0);
  bar(rowsR, 'r', 'yr', W - 4);
}

/* ---------- journey view (optional): one block per conversation, stacked where it stopped ---------- */
let tdots = [];
let J = [];
let jp = 0;
let heap = [[], [], [], [], [], []];
function buildTrip() {
  const st = new Map();
  const sus = new Set();
  for (const d of R.D) {
    const s = stepOf(d);
    if (d.sev === 'info') continue;
    for (const id of d.convs) {
      if (s < 6) {
        if (!st.has(id)) {
          st.set(id, s);
        }
      } else {
        sus.add(id);
      }
    }
  }
  J = R.C.filter((c) => vis[c.id])
    .map((c) => {
      let s = st.get(c.id) || 0;
      if (c.st === 'fail' && !s) s = c.kind === 'refused' ? 4 : c.port === 53 ? 2 : c.proto === 'ARP' ? 1 : 3;
      if (c.st === 'ok' || c.st === 'na') s = 0;
      const slow = c.st === 'warn' && c.why.some((w) => /slow|rtt/.test(w[0]));
      return { c, t: c.t0, g: s ? s - 1 : 5, k: c.st === 'ok' && sus.has(c.id) ? 'warn' : slow ? 'slow' : c.st };
    })
    .sort((a, b) => a.t - b.t);
  $('jh').innerHTML = [1, 2, 3, 4, 5, 6]
    .map(
      (i) =>
        `<button data-g="${i - 1}"><span>${esc(tr(i === 6 ? 'j.done' : 'st.' + i))}</span><b id="j${i - 1}">0</b></button>`,
    )
    .join('');
  jSize();
}
const JT = 112;
let jb = 10;
let ju = 1;
let jc = 8;
function jSize() {
  const cnt = [0, 0, 0, 0, 0, 0];
  for (const j of J) cnt[j.g]++;
  const m = Math.max(1, ...cnt);
  const cw = W / 6 - 18;
  const ch = H - JT - 26;
  ju = 1;
  jb = Math.min(24, Math.floor(Math.sqrt((cw * ch) / m)));
  while (jb < 5) {
    ju = ju < 10 ? ju + 1 : Math.ceil(ju * 1.4);
    jb = Math.min(24, Math.floor(Math.sqrt((cw * ch) / (m / ju))));
  }
  jc = Math.max(1, Math.floor(cw / jb));
  while (Math.ceil(m / ju / jc) * jb > ch && jb > 4) {
    jb--;
    jc = Math.max(1, Math.floor(cw / jb));
  }
  jSeek();
}
function jSeek() {
  heap = [[], [], [], [], [], []];
  jp = 0;
  while (jp < J.length && J[jp].t <= T) heap[J[jp].g].push(J[jp++].k);
  tdots = [];
}
const slot = (g0, i) => [(g0 * W) / 6 + 12 + (i % jc) * jb, JT + Math.floor(i / jc) * jb];
function drawTrip(now) {
  // new conversations enter on the left
  let fresh = 0;
  while (jp < J.length && J[jp].t <= T) {
    const j = J[jp++];
    if (playing && tdots.length < 70 && fresh++ < 4) {
      tdots.push({
        j,
        t: now + fresh * 30,
        y: 58 + ((j.c.id * 29) % 34),
        dur: 800 + ((1700 * (j.g + 1)) / 6) * (j.k === 'slow' ? 2.2 : 1),
      });
    } else heap[j.g].push(j.k);
  }
  g.strokeStyle = SC.line;
  g.lineWidth = 1;
  for (let i = 0; i < 6; i++) {
    const x = Math.round((i * W) / 6) + 0.5;
    g.beginPath();
    g.moveTo(x, 0);
    g.lineTo(x, H - 18);
    g.stroke();
  }
  const s = Math.max(3, jb - (jb > 7 ? 2 : 1));
  for (let k = 0; k < 6; k++) {
    const h = heap[k];
    const n = Math.ceil(h.length / ju);
    for (let i = 0; i < n; i++) {
      const [x, y] = slot(k, i);
      g.fillStyle = SC[h[Math.min(h.length - 1, i * ju)]];
      g.fillRect(x, y, s, s);
    }
  }
  const keep = [];
  for (const d of tdots) {
    const k = (now - d.t) / d.dur;
    if (k < 0) {
      keep.push(d);
      continue;
    }
    if (k >= 1) {
      heap[d.j.g].push(d.j.k);
      continue;
    }
    keep.push(d);
    const [tx, ty] = slot(d.j.g, Math.floor(heap[d.j.g].length / ju));
    const bad = d.j.g < 5;
    const A = 0.78;
    let x;
    let y;
    if (k < A) {
      const q = k / A;
      x = -8 + (tx + 8) * (bad ? 1 - (1 - q) ** 1.6 : q);
      y = d.y;
    } else {
      const q = (k - A) / (1 - A);
      x = tx;
      y = d.y + (ty - d.y) * q * q;
    }
    g.fillStyle = bad && k > A * 0.92 ? SC[d.j.k] : bad ? SC.ink : SC[d.j.k];
    if (k < A) {
      g.globalAlpha = 0.25;
      g.fillRect(Math.max(0, x - 26), y + s / 2 - 1, 26, 2);
      g.globalAlpha = 1;
    }
    g.fillRect(x, y, s, s);
  }
  tdots = keep;
  if (ju > 1) {
    g.fillStyle = SC.mut;
    g.font = '13px ' + css.getPropertyValue('font-family');
    g.textAlign = 'right';
    g.fillText(tr('j.unit', { n: ju }), W - 4, H - 3);
  }
  for (let k = 0; k < 6; k++) {
    const b = $('j' + k);
    if (b) {
      b.textContent = nf(heap[k].length);
      const w = ['fail', 'warn', 'slow'].find((q) => heap[k].includes(q));
      b.style.color = k < 5 && w ? SC[w] : '';
    }
  }
}
$('jh').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  const k = +b.dataset.g;
  if (focus && focus.j === k) {
    focus = null;
    apply();
    return;
  }
  const set = new Set(J.filter((j) => j.g === k).map((j) => j.c.id));
  if (set.size) {
    focus = { j: k, set, t: () => tr(k === 5 ? 'j.done' : 'st.' + (k + 1)) };
    apply();
  }
};

const VIEWS = { wall: 'tr.d', flow: 'vd.flow', trip: 'vd.trip' };
const launch = (p, now, late) => {
  if (view === 'wall') toss(p, now, late);
  else if (view === 'flow') fly(p, now, late);
};
function draw(now) {
  if (view === 'wall') return drawWall(now);
  if (W < 20) return;
  g.setTransform(DPR, 0, 0, DPR, 0, 0);
  g.clearRect(0, 0, W, H);
  (view === 'flow' ? drawFlow : drawTrip)(now);
  g.globalAlpha = 1;
}
function setView(x) {
  view = x;
  try {
    localStorage.setItem('pt.view', x);
  } catch {}
  for (const b of $('vw').children) b.setAttribute('aria-pressed', b.dataset.v === x);
  $('vd').textContent = tr(VIEWS[x]);
  if (R) {
    buildRows();
    seek(T);
  }
}
$('vw').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) setView(b.dataset.v);
};

/* ---------- clock ---------- */
function count(p) {
  const c = R.C[p.c];
  const l = rowsL[iL(c)];
  const r = rowsR[iR(c)];
  const e = evs(p);
  for (const o of [l, r]) {
    if (o) {
      o.n++;
      if (e) {
        o.ew = (o.ew || 0) + 1;
        if (e === 'fail' || !o.es) o.es = e;
      }
    }
  }
  if (view === 'flow') {
    const o = pairOf.get(iL(c) + '|' + iR(c));
    if (o) o.seen++;
  }
  if (p.proto === 'TCP' && p.pl > 0 && !(p.fl & 2) && p.ev !== 'cdup') {
    agg.seg++;
    if (p.ev === 'retx') agg.re++;
  }
}
function seek(t) {
  T = Math.max(0, Math.min(dur, t));
  dots = [];
  parts = [];
  tags = [];
  fdots = [];
  rings = [];
  for (const r of [...rowsL, ...rowsR]) {
    r.ew = 0;
    r.es = '';
  }
  for (const o of pairs) o.seen = 0;
  agg = { seg: 0, re: 0 };
  for (const r of rowsL) r.n = 0;
  for (const r of rowsR) r.n = 0;
  ptr = 0;
  while (ptr < seq.length && R.P.at(seq[ptr]).t <= T) count(R.P.at(seq[ptr++]));
  if (view === 'trip') jSeek();
  if (view !== 'wall') draw(performance.now());
  hud(performance.now(), true);
}
let bucket = 20;
let last = performance.now();
let hudAt = 0;
let ratio = 1;
let wn = 0;
let wk = 0;
function frame(now) {
  requestAnimationFrame(frame);
  const dt = Math.min(100, now - last);
  last = now;
  if (!R) return;
  if (playing) {
    if (holdEnd) {
      if (now > holdEnd) {
        holdEnd = 0;
        seek(0);
      }
    } else {
      T = Math.min(dur, T + (dt / 1000) * speed);
      const s = ptr;
      while (ptr < seq.length && R.P.at(seq[ptr]).t <= T) count(R.P.at(seq[ptr++]));
      bucket = Math.min(45, bucket + dt * 0.075);
      const n = ptr - s;
      if (n) {
        const hot = [];
        const cold = [];
        const sp = Math.max(1, Math.ceil(n / 400));
        for (let i = s; i < ptr; i++) {
          const p = R.P.at(seq[i]);
          if (evs(p)) hot.push(p);
          else if ((i - s) % sp === 0) cold.push(p);
        }
        const lim = Math.max(0, Math.min(Math.floor(bucket), 240 - dots.length));
        let k = 0;
        const go = (a, m) => {
          const st = Math.max(1, a.length / Math.max(1, m));
          for (let i = 0; i < a.length && k < lim && m > 0; i += st, k++) {
            const p = a[Math.floor(i)];
            launch(p, now, ((T - p.t) / speed) * 1000);
          }
        };
        go(hot, lim);
        go(cold, lim - k);
        bucket -= k;
        wn = wn * 0.96 + n;
        wk = wk * 0.96 + k;
        ratio = wn / Math.max(1, wk);
      }
      if (T >= dur) holdEnd = now + 4500;
    }
    draw(now);
  } else if (
    tdots.length ||
    fdots.length ||
    rings.length ||
    dots.length ||
    parts.length ||
    tags.length ||
    gates.some((b) => b.v > 0.04 || b.o > 0.1)
  ) {
    draw(now);
  }
  if (now - hudAt > 110) hud(now);
}
const upto = (a, t) => {
  let l = 0;
  let h = a.length;
  while (l < h) {
    const m = (l + h) >> 1;
    if (a[m] <= t) {
      l = m + 1;
    } else {
      h = m;
    }
  }
  return l;
};
const uptoK = (a, t) => {
  let i = 0;
  while (i < a.length && a[i][0] <= t) i++;
  return i;
};
let k4at = 0;
function hud(now, force) {
  hudAt = now;
  if (!R) return;
  let tot = 0;
  let on = 0;
  const cn = {};
  for (const k in tally) {
    tot += tally[k].length;
    on += cn[k] = upto(tally[k], T);
  }
  for (const k in cn) {
    $('q-' + k).textContent = nf(cn[k]);
    $('b-' + k).style.width = (cn[k] / Math.max(1, tot)) * 100 + '%';
    $('b-' + k).hidden = !cn[k];
  }
  if (force || now - k4at > 400) {
    k4at = now;
    $('kt').textContent = tr('q.far', { a: on, n: tot });
    for (const b of document.querySelectorAll('#kq button')) {
      b.setAttribute('aria-pressed', $('sit').value === b.dataset.s);
    }
    const w = slowT[uptoK(slowT, T) - 1];
    const c = w && R.C[w[2]];
    $('f2').innerHTML = w ? trh('q.wait', { t: w[1], w: c ? ipt(c.b, c.port) : '' }) : '';
    $('f3').innerHTML = agg.seg ? trh('q.re', { p: I18N.fix((agg.re / agg.seg) * 100, 1) + '%' }) : '';
    const m = new Map();
    let b = null;
    for (const c of R.C) {
      if (vis[c.id] && c.st === 'fail' && c.ft <= T && c.port) {
        const v = (m.get(c.port) || 0) + 1;
        m.set(c.port, v);
        if (!b || v > b[1]) b = [c.port, v];
      }
    }
    $('f1').innerHTML = b ? trh('q.port', { p: b[0] + (svc(b[0]) ? ' (' + svc(b[0]) + ')' : '') }) : '';
  }
  const upd = (r) => {
    r.q.textContent = r.n ? nf(r.n) : '';
    const on = playing ? now - r.at < 3500 : r.n > 0;
    const cl =
      view === 'flow'
        ? 'rw' + (r.ew > r.n * 0.1 ? ' ' + r.es : '')
        : 'rw' + (on ? ' on' : '') + (r.s ? ' ' + r.s : '') + (now - r.hit < 450 && playing ? ' hit' : '');
    if (r.el.className !== cl) r.el.className = cl;
  };
  rowsL.forEach(upd);
  rowsR.forEach(upd);
  $('ph').style.left = (T / dur) * 100 + '%';
  $('clock').textContent = sec(T) + ' / ' + sec(R.stats.dur);
  $('bar').setAttribute('aria-valuenow', Math.round((T / dur) * 100));
  $('bar').setAttribute('aria-valuetext', sec(T));
  const s = $('state');
  if (!jobs.main) {
    s.className = playing && !holdEnd ? '' : 'off';
    s.textContent = tr(!playing ? 'x.paused' : holdEnd ? 'x.end' : 'x.playing');
  }
  $('rate').textContent = !seq.length
    ? tr('tr.none')
    : view === 'wall' && ratio > 1.6 && playing
      ? tr('tr.ratio', { n: Math.round(ratio) })
      : '';
}
function setPlay(v) {
  playing = v;
  if (v && T >= dur && !holdEnd) seek(0);
  if (!v) holdEnd = 0;
  $('play').textContent = tr(v ? 'x.pause' : 'x.play');
  hud(performance.now(), true);
}

/* ---------- timeline ---------- */
function drawHist() {
  const h = $('hist');
  const r = h.getBoundingClientRect();
  if (!r.width || !R) return;
  const d = Math.min(2, devicePixelRatio || 1);
  h.width = r.width * d;
  h.height = r.height * d;
  const x = h.getContext('2d');
  x.scale(d, d);
  const n = Math.max(20, Math.floor(r.width / 5));
  const A = new Float64Array(n);
  const B = new Float64Array(n);
  const C = new Float64Array(n);
  const S = new Float64Array(n);
  for (const i of seq) {
    const p = R.P.at(i);
    const k = Math.min(n - 1, Math.floor((p.t / dur) * n));
    const e = evs(p);
    (e === 'fail' ? B : e === 'warn' ? C : e === 'slow' ? S : A)[k]++;
  }
  let m = 1;
  for (let i = 0; i < n; i++) m = Math.max(m, A[i] + B[i] + C[i] + S[i]);
  const w = r.width / n;
  const H2 = r.height - 4;
  const sc = (v) => (v ? Math.max(2.5, Math.sqrt(v / m) * H2) : 0);
  for (let i = 0; i < n; i++) {
    const t = A[i] + B[i] + C[i] + S[i];
    if (!t) continue;
    const h0 = sc(t);
    let y = r.height;
    const seg = (v, c, min) => {
      if (!v) return;
      const hh = Math.max(min, (h0 * v) / t);
      y -= hh;
      x.fillStyle = c;
      x.fillRect(i * w, y, w - 1, hh);
    };
    seg(B[i], SC.fail, 3);
    seg(C[i], SC.warn, 3);
    seg(S[i], SC.slow, 3);
    seg(A[i], SC.l2, 0);
  }
}
const bar = $('bar');
const at = (e) => {
  const r = bar.getBoundingClientRect();
  holdEnd = 0;
  seek(((e.clientX - r.left) / r.width) * dur);
};
bar.onpointerdown = (e) => {
  bar.setPointerCapture(e.pointerId);
  at(e);
  bar.onpointermove = at;
};
bar.onpointerup = bar.onpointercancel = () => {
  bar.onpointermove = null;
};
bar.onkeydown = (e) => {
  const k = { ArrowRight: 0.02, ArrowLeft: -0.02, PageUp: 0.1, PageDown: -0.1 }[e.key];
  if (k) {
    holdEnd = 0;
    seek(T + k * dur);
    e.preventDefault();
  }
  if (e.key === 'Home') {
    seek(0);
    e.preventDefault();
  }
  if (e.key === 'End') {
    seek(dur);
    e.preventDefault();
  }
};

/* ---------- diagnosis ---------- */
let sel = 0;
let dStep = 0;
let dGrp = '';
let dOrd = 'sev';
let dV = 'cases';
let dT = 'act';
const VC = { fail: '✕', warn: '!', ok: '✓', na: '–' };
async function copy(txt, b) {
  const o = b.textContent;
  try {
    await navigator.clipboard.writeText(txt);
    b.textContent = tr('x.copied');
  } catch {
    b.textContent = tr('x.nocopy');
  }
  setTimeout(() => (b.textContent = o), 1600);
}
// `command` becomes code with a copy button
const rich = (t, cp) =>
  t
    .split('`')
    .map((x, i) =>
      i % 2 ? `<code>${x}</code>${cp ? `<button class="cpb" data-cmd="${x}">${esc(tr('x.copy'))}</button>` : ''}` : x,
    )
    .join('');
const stepOf = (d) => Engine.SIG[d.sig].step;
const typeOf = (d) => Engine.SIG[d.sig].type;
function stepState(k) {
  const D = R.D.filter((d) => stepOf(d) === k);
  const n = D.filter((d) => d.sev !== 'info').length;
  if (D.some((d) => d.sev === 'crit')) return ['fail', tr('ss.bad', { n })];
  if (n) return ['warn', tr('ss.bad', { n })];
  // green says that it was looked at and is well. A capture that shows only a part cannot say that, and the absence of a sign of attack is not safety
  const part = k === 6 || Report.limits(R).length;
  if (D.length) return part ? ['na', tr('ss.notes', { n: D.length })] : ['ok', tr('ss.note', { n: D.length })];
  return !R.sigs.some((s) => s.step === k && s.state === 'clear')
    ? ['na', tr('ss.na')]
    : !part
      ? ['ok', tr('ss.ok')]
      : ['na', tr(k === 6 ? 'ss.sec' : 'ss.part')];
}
// the four groups of the list. They add up to the numbers at the top
const grpOf = Engine.groupOf;
const GRP = { crit: ['sv.crit', 'fail'], warn: ['sv.warn', 'warn'], sec: ['st.6', 'sec'], info: ['sv.info', 'info'] };
const inCut = (d) => (!dStep || stepOf(d) === dStep) && (!dGrp || grpOf(d) === dGrp);
// draws again and keeps the keyboard where it was
function redraw(box, at, f) {
  const a = document.activeElement;
  const v = a && box.contains(a) ? a.closest(`[${at}]`) : null;
  f();
  if (v) {
    const x = box.querySelector(`[${at}="${v.getAttribute(at)}"]`);
    if (x) x.focus({ preventScroll: true });
  }
}
const byGroup = () => {
  const N = Object.fromEntries(R.priority.groups.filter((k) => k !== 'info').map((k) => [k, 0]));
  for (const d of R.D) if (grpOf(d) in N) N[grpOf(d)]++;
  return N;
};
// the same verdict in one sentence, for the reports
const verdictText = () => {
  const N = byGroup();
  return (
    Object.keys(N)
      .filter((k) => N[k])
      .map((k) => tr('v.' + k, { n: N[k] }))
      .join(', ')
      .replace(/.$/, '$&.') || Report.none(R)
  );
};
// one place to start, in words: what it is, why it comes first, the first thing to check and what its button opens
function startText(s) {
  if (s.k === 'incident') {
    const e = R.incidents.list[s.i];
    return {
      title: Report.startTitle(R, s),
      why: Report.incHead(e, sec) + '.',
      check: Report.firstOf(R, e).map((f) => f.x)[0] || '',
      open: `data-ins="${s.i}"`,
      label: tr('is.open'),
    };
  }
  const x = Engine.txt(R.D[s.d]);
  const base = { title: x.t, why: '', check: x.x[0] || '', open: `data-d="${s.d}"`, label: tr('dv.open') };
  if (s.k !== 'cause') return base;
  const t = R.rca.trees[s.i];
  const after = R.rca.links.some((l) => l.k === 's' && l.a === t.root);
  return { ...base, why: tr(after ? 'dv.after' : 'dv.cause', { n: t.ids.length - 1 }) };
}
// opens an incident in the Security tab
function openIncident(i) {
  go('security');
  sV = 'hi';
  sFor = iFor = R;
  iAt = i;
  security();
  const x = $('scb').querySelector(`[data-inc="${i}"]`);
  if (x) x.scrollIntoView({ block: 'start', behavior: RM ? 'auto' : 'smooth' });
}
function verdict() {
  const N = byGroup();
  const any = N.crit + N.warn + N.sec;
  const say = (k, n) => {
    const t = tr('v.' + k, { n });
    const z = nf(n);
    return t.startsWith(z) ? t.slice(z.length).trim() : t;
  };
  redraw($('dvn'), 'data-g', () => {
    $('dvn').innerHTML = any
      ? Object.keys(N)
          .filter((k) => N[k])
          .map(
            (k) =>
              `<button class="${GRP[k][1]}" data-g="${k}" aria-pressed="${dGrp === k}"><b>${nf(N[k])}</b> <span>${esc(say(k, N[k]))}</span></button>`,
          )
          .join('')
      : `<p class="big">${esc(tr(Report.limits(R).length ? 'v.nonep' : 'v.none'))}.</p>`;
  });
  if (any) {
    const [s, ...rest] = R.priority.starts.slice(0, 3).map(startText);
    $('dvs').innerHTML =
      `<h3>${esc(tr('dv.start'))}</h3><p class="big">${esc(s.title)}</p>${s.why ? `<p>${esc(s.why)}</p>` : ''}${s.check ? `<p>${rich(esc(s.check))}</p>` : ''}<button class="pri" ${s.open}>${esc(s.label)}</button>${rest.length ? `<p class="then"><b>${esc(tr('dv.then'))}</b> ${rest.map((x) => `<button class="lk" ${x.open}>${esc(x.title)}</button>`).join(' ')}</p>` : ''}`;
  } else {
    $('dvs').innerHTML = `<p>${esc(
      [
        ...Report.limits(R)
          .map(Report.reason)
          .map((t) => t.replace(/\.$/, '')),
        tr('v.scope').replace(/\.$/, ''),
      ].join('. '),
    )}.</p>`;
  }
  redraw($('dsp'), 'data-k', () => {
    $('dsp').innerHTML = [1, 2, 3, 4, 5, 6]
      .map((k) => {
        const [c, t] = stepState(k);
        return `<button class="stp ${c}${k === 5 ? ' l' : k === 6 ? ' s' : ''}" data-k="${k}" aria-pressed="${dStep === k}"><u aria-hidden="true">${VC[c]}</u><span><b>${esc(tr('st.' + k))}</b> <em>${esc(t)}</em><small>${esc(tr('sq.' + k))}</small></span></button>`;
      })
      .join('');
  });
}
// the cases in the order they are shown: one order for the whole app (src/order.js), or by type or time when the person asks. A long list has pages
const PAGE = 200;
let dL = [];
let dPage = -1;
function caseOrder() {
  const D = R.priority.order.map((i) => R.D[i]).filter(inCut);
  if (dOrd === 'time') return D.sort((a, b) => a.t - b.t).map((d) => ({ d }));
  const [keys, of, head] =
    dOrd === 'type'
      ? [Object.keys(Engine.TYPES), typeOf, (k) => ['ty', 'ty.' + k, tr('ty.' + k + '.d')]]
      : [R.priority.groups, grpOf, (k) => [GRP[k][1], GRP[k][0], '']];
  return keys.flatMap((k) => {
    const L = D.filter((d) => of(d) === k);
    return L.map((d) => ({ d, head: head(k), n: L.length }));
  });
}
function caseList() {
  const L = caseOrder();
  dL = L.map((x) => x.d.id);
  const at = dL.indexOf(sel);
  const pages = Math.ceil(L.length / PAGE);
  if (dPage < 0 || dPage >= pages) dPage = at < 0 ? 0 : Math.floor(at / PAGE);
  for (const b of document.querySelectorAll('#dlh [data-o]')) b.setAttribute('aria-pressed', b.dataset.o === dOrd);
  const cut = dStep ? tr('st.' + dStep) : dGrp ? tr(GRP[dGrp][0]) : '';
  $('dfx').hidden = !cut;
  $('dfx').textContent = cut + ' ✕';
  $('dfx').title = tr('d.all');
  $('dfx').setAttribute('aria-label', cut + '. ' + tr('d.all'));
  $('rep').hidden = !R.D.length;
  $('dg').hidden = !R.D.length;
  const row = (d) =>
    `<button class="ci ${d.sev}" data-d="${d.id}" ${d.id === sel ? 'aria-current="true"' : ''}><i title="${esc(tr('sv.' + d.sev))}"></i><span><b>${esc(Engine.txt(d).t)}</b><small>${esc(tr('st.' + stepOf(d)) + (dOrd === 'type' ? '' : ' · ' + tr('ty.' + typeOf(d))))}</small></span><time>${esc(sec(d.t))}</time></button>`;
  const from = dPage * PAGE;
  const show = L.slice(from, from + PAGE);
  const title = (x, i) =>
    !x.head || (i && show[i - 1].head[1] === x.head[1])
      ? ''
      : `<h3 class="${x.head[0]}" ${x.head[2] ? `title="${esc(x.head[2])}"` : ''}>${esc(tr(x.head[1]))}<span>${nf(x.n)}</span></h3>`;
  const turn = (to, k) => `<button data-page="${to}">${esc(tr(k, { n: PAGE }))}</button>`;
  const where =
    pages > 1 ? `<p class="mut">${esc(tr('d.page', { a: from + 1, b: from + show.length, n: L.length }))}</p>` : '';
  redraw($('dl'), 'data-d', () => {
    $('dl').innerHTML =
      (dPage ? `<div class="sh">${where}${turn(dPage - 1, 'd.pagep')}</div>` : '') +
        show.map((x, i) => title(x, i) + row(x.d)).join('') +
        (dPage < pages - 1 ? `<div class="sh">${where}${turn(dPage + 1, 'd.pagen')}</div>` : '') ||
      `<p class="sh mut">${esc(tr('ss.ok'))}</p>`;
  });
}
// the page that has the open case
const pageOfCase = () => {
  dPage = -1;
};
// the cases in the order of the list, for the arrows of the case
const listed = () => dL;
// what each part of the diagnosis has to show
function views() {
  const V = [
    ['cases', R.D.filter((d) => d.sev !== 'info').length],
    ['root', R.rca.trees.length],
    ['perf', ''],
  ].filter((v) =>
    v[0] === 'cases' ? R.D.length : v[0] === 'root' ? !$('rc').hidden : !$('sv').hidden || !$('pf').hidden,
  );
  if (!V.some((v) => v[0] === dV)) dV = V.length ? V[0][0] : 'cases';
  redraw($('dtb'), 'data-v', () => {
    $('dtb').innerHTML = V.map(
      ([k, n]) =>
        `<button data-v="${k}" aria-pressed="${dV === k}">${esc(tr('dv.' + k))}${n ? ` <b>${nf(n)}</b>` : ''}</button>`,
    ).join('');
  });
  $('dtb').hidden = V.length < 2;
  $('dbar').className = dV;
  for (const k of ['cases', 'root', 'perf']) $('dv-' + k).hidden = k !== dV;
}
const evC = (e) => (e ? tr('e.' + e) : '');
function arrows(c, from, n) {
  const L = c.pk.slice(from, from + n);
  let pv = null;
  return L.map((i) => {
    const p = R.P.at(i);
    const k = Engine.EV[p.ev];
    const gap = pv === null ? 0 : p.t - pv;
    pv = p.t;
    return `<div class="ar ${p.dir ? 'b' : ''} ${p.ev === 'drop' ? 'drop' : ''} ${k || ''}">${k ? `<em>${esc(evC(p.ev))}</em> · ` : ''}${esc(Engine.info(p).slice(0, 72))}${gap > 0.2 ? ` <small>${esc(tr('d.after', { t: gap }))}</small>` : ''}</div>`;
  }).join('');
}
function seen(d) {
  // real excerpt of the capture that shows the case
  const cs = [...d.convs].slice(0, 400).map((i) => R.C[i]);
  const s = Engine.SIG[d.sig];
  if ((s.grp === 'recon' || s.grp === 'malw') && cs.length >= 6) {
    cs.sort((a, b) => a.t0 - b.t0);
    return `<h3>${esc(tr('d.first'))}</h3><div class="oc">${cs
      .slice(0, 7)
      .map(
        (c) =>
          `<span>${esc(sec(c.t0))}</span><span>${esc(c.a)} → ${esc(c.b)}${c.port ? ':' + c.port : ''} <b class="${c.st === 'ok' ? 'na' : c.st}" style="color:var(--c)">${esc((c.tx && c.tx[0] ? c.tx[0].q.slice(0, 56) : '') || Engine.whyText(c) || Engine.convName(c))}</b></span>`,
      )
      .join('')}</div>`;
  }
  let best = null;
  for (const c of cs) {
    const k = c.pk.findIndex((i) => evs(R.P.at(i)) && Math.abs(R.P.at(i).t - d.t) < 1e-6);
    const j = k >= 0 ? k : c.pk.findIndex((i) => evs(R.P.at(i)));
    if (j >= 0 && (!best || k >= 0)) {
      best = [c, j];
      if (k >= 0) break;
    }
  }
  if (!best && cs[0]) best = [cs[0], Math.min(1, cs[0].pk.length - 1)];
  if (!best) return '';
  const [c, j] = best;
  const from = j < 4 ? 0 : j - 2;
  const n = 6;
  const last = R.P.at(c.pk[Math.min(c.pk.length, from + n) - 1]);
  return `<h3>${esc(tr('d.seen'))}</h3><div class="hd"><span>${esc(c.a)}</span><span>${esc(c.b)}${c.port ? ':' + c.port : ''}</span></div>${arrows(c, from, n)}${last && last.ev === 'drop' ? `<div class="no">✕ ${esc(tr('d.noans'))}</div>` : ''}<button class="lk" data-lad="${c.id}">${esc(tr('d.convo'))}</button>`;
}
function times(D) {
  const T0 = new Set();
  for (const d of D) {
    let k = 0;
    for (const id of d.convs) {
      if (k > 300) break;
      const c = R.C[id];
      const k0 = k;
      for (const i of c.pk) if (evs(R.P.at(i)) && k++ < 300) T0.add(R.P.at(i).t);
      if (k === k0) {
        T0.add(c.ft);
        k++;
      }
    }
    if (!k) T0.add(d.t);
  }
  return [...T0];
}
const strip = (a) =>
  [...new Set(a.map((t) => Math.min(99.4, (t / dur) * 100).toFixed(1)))]
    .map((x) => `<i style="left:${x}%"></i>`)
    .join('');
const upLink = (d) => {
  const known = d.known
    ? `<p class="upl">${esc(Engine.txt(d).dn.at(-1))}. <button class="lk" data-kn="">${esc(tr('kn.see'))}</button></p>`
    : '';
  const l = R.rca.links.find((x) => x.b === d.id);
  const a = mitre(d.sig);
  const h = Report.causeOf(R, d.id);
  return (
    known +
    (l
      ? `<p class="upl">${esc(tr(l.k === 's' ? 'rc.aft' : l.c === 2 && !h.tie ? 'rc.of' : 'rc.may'))} <button class="lk" data-d="${l.a}">${esc(ttl(l.a))}</button></p>`
      : '') +
    (h
      ? `<details class="hy upl"><summary>${esc(tr(!l ? 'hy.ruled' : l.k === 's' ? 'hy.step' : 'hy.why'))}</summary>${whyCause(h)}</details>`
      : '') +
    (a ? `<p class="atts">${a}</p>` : '')
  );
};
function caseCard() {
  const d = R.D[sel];
  if (!d) {
    $('dc').innerHTML = '';
    return;
  }
  const s = Engine.SIG[d.sig];
  const x = Engine.txt(d, true);
  const h = Engine.txt(d).t;
  const L = LEARN[s.grp];
  const ln = I18N.lang === 'en' ? 0 : I18N.lang === 'pt' ? 1 : 2;
  const tt = times([d]);
  const sn = seen(d);
  const bs = Report.basis(R, d, 12);
  const exp = L.e
    .map((e) => {
      const l = e.slice(1);
      return `<div class="ar g ${e[0] === '<' ? 'b' : ''}">${esc(/^l\./.test(l) ? tr(l) : l)}</div>`;
    })
    .join('');
  const cl = (d.p.clients || []).filter(Boolean);
  const [sure, why] = ((t) => {
    const i = t.indexOf(':');
    return i < 0 ? [t, ''] : [t.slice(0, i), t.slice(i + 1).trim()];
  })(tr(d.conf));
  const a = Engine.least(tt);
  const b = Engine.most(tt);
  const L0 = listed();
  const at = L0.indexOf(sel);
  const fact = (k, v, sm) => `<div><dt>${esc(tr(k))}</dt><dd>${v}${sm ? `<small>${esc(sm)}</small>` : ''}</dd></div>`;
  const steps = (k, X, cp) =>
    `<h3>${esc(tr(k))}</h3><ol>${X.map((t) => `<li>${cp ? rich(esc(t), 1) : rich(t)}</li>`).join('')}</ol>`;
  $('dc').className = 'pan ' + d.sev;
  $('dc').innerHTML =
    `<button id="dbk">${esc(tr('d.back'))}</button><div id="dck"><b>${esc(tr('sv.' + d.sev))}</b><span>${esc(tr('st.' + s.step))}</span>${at >= 0 && L0.length > 1 ? `<span class="pn"><button data-go="${L0[at - 1] ?? ''}" ${at ? '' : 'disabled'} aria-label="${esc(tr('d.prev'))}" title="${esc(tr('d.prev'))}">←</button>${at + 1} / ${L0.length}<button data-go="${L0[at + 1] ?? ''}" ${at < L0.length - 1 ? '' : 'disabled'} aria-label="${esc(tr('d.nextc'))}" title="${esc(tr('d.nextc'))}">→</button></span>` : ''}</div>
<h2 class="h">${esc(h)}</h2><p class="w">${x.w}</p>${upLink(d)}
<dl class="facts">${cl.length ? fact('d.who', `<span class="mono">${esc(cl[0])}</span>`, cl.length > 1 ? tr('d.more', { n: cl.length - 1 }) : '') : ''}${fact('d.when', esc(sec(a)), b - a > 1 ? tr('d.until', { t: sec(b) }) : '')}${fact('d.sure', esc(sure), why)}${fact('ty.t', esc(tr('ty.' + s.type)), tr('ty.' + s.type + '.d'))}${fact('bs.t', esc(bs.name), Report.big(bs.why))}</dl>
<div class="dct"><div class="seg" role="group" data-ct>${['act', 'ev'].map((k) => `<button data-t2="${k}" aria-pressed="${dT === k}">${esc(tr('dc.' + k))}</button>`).join('')}</div>${d.convs.size ? `<button class="pri" data-see>${esc(tr('x.see'))}</button>` : ''}</div>
<div ${dT === 'act' ? '' : 'hidden'} data-part="act">${x.x.length ? `<section class="nx">${steps('d.next', x.x, 1)}</section>` : ''}
<section class="two"><section><h3>${esc(tr('d.plain'))}</h3><p>${esc(L.x[ln])}</p></section>${x.c.length ? `<section>${steps('d.cause', x.c)}${x.c.length > 1 && s.step < 6 ? `<p class="hint">${esc(tr('d.caused'))}</p>` : ''}</section>` : ''}</section>
${d.rel.length ? `<section><h3>${esc(tr('d.rel'))}</h3>${d.rel.map((i) => `<p><button class="lk" data-d="${i}">${esc(Engine.txt(R.D[i]).t)}</button></p>`).join('')}</section>` : ''}
${
  L.t.length
    ? `<section><h3>${esc(tr('d.words'))}</h3><dl class="words">${L.t
        .map((k) => {
          const [a, b] = tr('g.' + k).split('|');
          return `<dt>${esc(a)}</dt><dd>${esc(b)}</dd>`;
        })
        .join('')}</dl></section>`
    : ''
}</div>
<div ${dT === 'ev' ? '' : 'hidden'} data-part="ev">${sn ? `<section class="vs">${exp && !/oc"/.test(sn) ? `<div><h3>${esc(tr('d.exp'))}</h3><div class="hd"><span>${esc(tr('tr.cl'))}</span><span>${esc(tr('cv.server'))}</span></div>${exp}</div>` : ''}<div ${exp && !/oc"/.test(sn) ? '' : 'style="grid-column:1/-1"'}>${sn}</div></section>` : ''}
${bs.refs.length ? `<section><h3>${esc(tr('prf.t'))}</h3><p class="icf pf">${esc(bs.kind)} ${bs.refs.map((r) => `<button class="lk" data-pk="${r.i}">${esc(Report.packetNo(R, r))}</button>`).join(' ')} ${esc(bs.more)}</p>${R.cap.files.length > 1 ? '' : `<p><button data-pf>${esc(tr('prf.copy'))}</button></p>`}</section>` : ''}
<section><h3>${esc(tr('d.when'))}</h3><div class="strip">${strip(tt)}</div><p class="hint">${esc(tr('d.whend', { a: sec(a), b: sec(b) }))}</p></section>
${
  cl.length
    ? `<section><h3>${esc(tr('d.who'))}</h3><div class="chips">${cl
        .slice(0, 10)
        .map((c) => `<span>${esc(c)}</span>`)
        .join('')}${cl.length > 10 ? `<span>+${cl.length - 10}</span>` : ''}</div></section>`
    : ''
}
${x.up.length || x.dn.length ? `<section><h3>${esc(tr('d.sure'))}</h3><p>${esc(tr(d.conf))}</p><ul class="cf">${x.up.map((t) => `<li class="ok">${esc(t)}</li>`).join('')}${x.dn.map((t) => `<li class="warn">${esc(t)}</li>`).join('')}</ul></section>` : ''}
<section><h3>${esc(tr('d.ws'))}</h3><div class="wf"><code>${esc(d.ws)}</code><button data-ws>${esc(tr('x.copy'))}</button>${d.convs.size && R.cap.files.length ? `<button data-xp>${esc(tr('xp.case'))}</button>` : ''}</div></section></div>
<footer>${s.type === 'behave' && !d.known && d.p.cl0 ? `<button class="lk" data-kn="${esc(d.p.cl0)}" data-sig="${d.sig}">${esc(tr('kn.mine'))}</button>` : ''}<a class="lk" target="_blank" rel="noopener" href="${REPO}/issues/new?template=wrong-diagnosis.yml&signature=${d.sig}&version=${VERSION}&title=${encodeURIComponent('[' + d.sig + '] ')}">${esc(tr('b.wrong'))}</a><p class="hint">${esc(tr('b.wrongd'))}</p></footer>`;
}
function findings() {
  verdict();
  caseList();
  caseCard();
}
function openCase(i, scroll = true) {
  sel = +i;
  if (!inCut(R.D[sel])) {
    dStep = 0;
    dGrp = '';
  }
  dV = 'cases';
  pageOfCase();
  views();
  verdict();
  caseList();
  caseCard();
  const c = document.querySelector('.ci[aria-current]');
  const l = $('dlb');
  if (c && l.scrollHeight > l.clientHeight) {
    const y = c.getBoundingClientRect();
    const z = l.getBoundingClientRect();
    const top = z.top + $('dlh').offsetHeight + 34;
    if (y.top < top) l.scrollTop -= top - y.top;
    else if (y.bottom > z.bottom) l.scrollTop += y.bottom - z.bottom + 8;
  }
  if (scroll) $('dc').scrollIntoView({ block: 'start', behavior: RM ? 'auto' : 'smooth' });
}
// a number or a stage at the top: only its cases, starting from the first one
function cutTo(k, g) {
  dStep = k;
  dGrp = g;
  dV = 'cases';
  views();
  caseList();
  const L = listed();
  if (L.length && (k || g)) sel = L[0];
  pageOfCase();
  findings();
}
$('dsp').onclick = (e) => {
  const b = e.target.closest('.stp');
  if (b) cutTo(dStep === +b.dataset.k ? 0 : +b.dataset.k, '');
};
$('dvn').onclick = (e) => {
  const b = e.target.closest('[data-g]');
  if (b) cutTo(0, dGrp === b.dataset.g ? '' : b.dataset.g);
};
$('dfx').onclick = () => cutTo(0, '');
$('dtb').onclick = (e) => {
  const b = e.target.closest('[data-v]');
  if (b) {
    dV = b.dataset.v;
    views();
  }
};
$('dlh').onclick = (e) => {
  const b = e.target.closest('[data-o]');
  if (b) {
    dOrd = b.dataset.o;
    pageOfCase();
    caseList();
    caseCard();
  }
};
$('dl').onclick = $('dvs').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.page) {
    dPage = +b.dataset.page;
    caseList();
    const l = $('dlb');
    if (l.scrollHeight > l.clientHeight) l.scrollTop = 0;
    else l.scrollIntoView({ block: 'start' });
    const x = $('dl').querySelector('.ci');
    if (x) x.focus({ preventScroll: true });
  } else if (b.dataset.ins) openIncident(+b.dataset.ins);
  else if (b.dataset.d) openCase(b.dataset.d, innerWidth <= 1000 || e.currentTarget.id === 'dvs');
};
$('dc').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  const d = R.D[sel];
  if (b.id === 'dbk') $('dlb').scrollIntoView();
  else if (b.dataset.t2) {
    redraw($('dc'), 'data-t2', () => {
      dT = b.dataset.t2;
      caseCard();
    });
  } else if (b.dataset.go !== undefined) {
    const up = b === b.parentNode.firstChild;
    openCase(b.dataset.go, false);
    const B = $('dc').querySelectorAll('.pn button');
    const x = B[up ? 0 : 1];
    if (x) (x.disabled ? B[up ? 1 : 0] : x).focus({ preventScroll: true });
  } else if (b.dataset.cmd !== undefined) copy(b.dataset.cmd, b);
  else if (b.dataset.ws !== undefined) copy(d.ws, b);
  else if (b.dataset.pk) packetCard(+b.dataset.pk);
  else if (b.dataset.pf !== undefined) {
    copy('frame.number in {' + d.proof.i.map((i) => Engine.refOf(R.cap, R.P, i).no).join(', ') + '}', b);
  } else if (b.dataset.xp !== undefined) exportBox({ t: () => Engine.txt(d).t, convs: d.convs });
  else if (b.dataset.kn !== undefined) knownAdd(b.dataset.kn, b.dataset.sig);
  else if (b.dataset.lad) ladder(R.C[b.dataset.lad]);
  else if (b.dataset.d) openCase(b.dataset.d);
  else if (b.dataset.see !== undefined) seeCase(d);
};
const seeCase = (d) => setFocus(() => Engine.txt(d).t, d.convs, d.t);
function setFocus(t, set, when) {
  focus = { t, set };
  $('q').value = '';
  $('pr').value = '';
  $('sit').value = '';
  T = Math.max(0, when - dur * 0.01);
  holdEnd = 0;
  go('traffic');
  apply();
  if (!RM) setPlay(true);
  $('lt').scrollIntoView({ behavior: RM ? 'auto' : 'smooth', block: 'start' });
}
$('focx').onclick = () => {
  focus = null;
  apply();
};
$('rep').onclick = (e) => copy(mdReport(), e.target);

/* ---------- network or application ---------- */
function services() {
  const a = R.svcs.slice(0, 10);
  const pos = (v) => Math.max(0, Math.min(100, ((Math.log10(Math.max(v, 0.001)) + 3) / 4) * 100));
  $('sv').hidden = !a.length;
  if (!a.length) return;
  $('sl').innerHTML =
    '<div class="ax"><i></i><div>' +
    ['1 ms', '10 ms', '100 ms', '1 s', '10 s']
      .map(
        (x, i) =>
          `<span style="${i === 4 ? 'right:0' : `left:${i * 25}%;` + (i ? 'transform:translateX(-50%)' : '')}">${x}</span>`,
      )
      .join('') +
    '</div><i></i></div>' +
    a
      .map((s, i) => {
        const x = pos(s.rtt);
        const y = pos(s.worst);
        const v =
          s.worst > 1 && s.worst > s.rtt * 5 ? ['sl.app', 'warn'] : s.rtt > 0.2 ? ['sl.net', 'slow'] : ['sl.ok', 'ok'];
        return `<button class="r" data-i="${i}"><span><b>${esc(s.ip)}:${s.port}</b><small>${esc(s.nm || svc(s.port) || '')} · ${esc(tr('sl.c', { n: s.n }))}</small></span><span class="tr"><i style="left:${Math.min(x, y)}%;width:${Math.abs(y - x)}%"></i><u style="left:${x}%;--c:var(--tcp)"></u><u style="left:${y}%;--c:var(--warn)"></u></span><span><em class="${v[1]}" style="color:var(--c)">${esc(tr(v[0]))}</em><small>${esc(tr('sl.v', { a: s.rtt, b: s.worst }))}</small></span></button>`;
      })
      .join('');
}
$('sl').onclick = (e) => {
  const b = e.target.closest('.r');
  if (b) {
    const s = R.svcs[b.dataset.i];
    setFocus(() => s.ip + ':' + s.port, s.convs, Engine.least([...s.convs].map((i) => R.C[i].t0)));
  }
};

/* ---------- conversations ---------- */
const O = { fail: 0, warn: 1, na: 2, ok: 3 };
const CCOL = [
  ['f.sit', (c) => O[c.st]],
  ['tr.cl', (c) => c.a],
  ['cv.server', (c) => c.b + ' ' + (c.port || '')],
  ['f.proto', (c) => c.proto],
  ['#cv.start', (c) => c.t0, 1],
  ['#cv.pk', (c) => c.pk.length],
  ['#cv.vol', (c) => c.bytes],
  ['#RTT', (c) => c.rtt],
  ['cv.why', (c) => Engine.whyText(c) || Engine.convName(c)],
];
function table() {
  if (cxV === 'pk') return packets();
  const a = R.C.filter((c) => vis[c.id]).sort((x, y) => O[x.st] - O[y.st] || x.t0 - y.t0);
  const P = order('cb', CCOL, a);
  $('cbh').innerHTML = thead(CCOL, 'cb');
  $('csub').textContent = tr('cv.d', { n: a.length, of: a.length < R.C.length ? R.C.length : 0 });
  $('cb').innerHTML = (P ? Array.from(P.subarray(0, shown), (i) => a[i]) : a.slice(0, shown))
    .map(
      (c) =>
        `<tr data-c="${c.id}"><td class="st ${c.st}">${esc(stn(c.st))}<td class="mono hid">${esc(c.a)}${c.cp ? ':' + c.cp : ''}<td><button>${esc(c.b)}${c.port ? ':' + c.port : ''}</button> <span class="mut">${esc(svc(c.port) || '')}</span><td class="hid">${c.proto === 'Other' ? esc(tr('f.other')) : c.proto}<td class="num hid">${sec(c.t0)}<td class="num hid">${nf(c.pk.length)}<td class="num hid">${size(c.bytes)}<td class="num hid">${c.rtt != null ? ms(c.rtt) : ''}<td>${esc(Engine.whyText(c) || Engine.convName(c))}</tr>`,
    )
    .join('');
  $('moreb').hidden = a.length <= shown;
}
$('more').onclick = () => {
  shown += 200;
  table();
};
$('cb').onclick = (e) => {
  const r = e.target.closest('tr');
  if (r) ladder(R.C[r.dataset.c]);
};
function ladder(c) {
  ldC = c;
  $('dhh').textContent = c.a + (c.cp ? ':' + c.cp : '') + '  →  ' + c.b + (c.port ? ':' + c.port : '');
  $('dhs').innerHTML =
    `<span class="${c.st}" style="color:var(--c);font-weight:600">${esc(stn(c.st))}</span> ${esc([c.proto + (svc(c.port) ? ' ' + svc(c.port) : ''), Engine.convName(c), Engine.whyText(c)].filter(Boolean).join(' · '))}`;
  const M = [
    ['cv.pk', nf(c.pk.length)],
    ['cv.vol', size(c.bytes)],
    ['cv.dur', ms(c.t1 - c.t0)],
  ];
  if (c.rttS !== undefined) M.push(['cv.rs', ms(c.rttS)], ['cv.rc', ms(c.rttC)]);
  if (c.retx) M.push(['cv.re', nf(c.retx)]);
  if (c.maxTh !== undefined) M.push(['cv.wait', ms(c.maxTh)]);
  $('dm').innerHTML =
    M.map((x) => `<div><span>${esc(tr(x[0]))}</span><b>${esc(x[1])}</b></div>`).join('') +
    (c.vlan ? `<div><span>VLAN</span><b>${c.vlan}</b></div>` : '');
  const part = (n) => {
    let pv = null;
    $('lad').innerHTML =
      `<div class="ld mut"><span style="text-align:right">${esc(tr('ld.t'))}</span><span style="text-align:right">${esc(tr('ld.g'))}</span><span>${esc(tr('ld.p'))}</span></div>` +
      c.pk
        .slice(0, n)
        .map((i) => {
          const p = R.P.at(i);
          const e = Engine.EV[p.ev];
          const d = pv === null ? null : p.t - pv;
          pv = p.t;
          return `<div class="ld"><span class="mono">${I18N.fix(p.t, dur < 10 ? 6 : 3)}</span><span class="mono ${d > 1 ? 'big' : ''}">${d === null ? '' : '+' + ms(d)}</span><div class="ar ${p.dir ? 'b' : ''} ${p.ev === 'drop' ? 'drop' : ''} ${e || ''}">${e ? `<em>${esc(evC(p.ev))}</em> · ` : ''}${esc(Engine.info(p))} <button class="lk" data-pk="${i}">#${p.i}</button></div></div>`;
        })
        .join('') +
      (c.pk.length > n ? `<div class="sh"><button id="lm">${esc(tr('x.more'))}</button></div>` : '');
    const b = $('lm');
    if (b) b.onclick = () => part(n + 500);
  };
  part(200);
  bmLine(c);
  if (!$('dlg').open) $('dlg').showModal();
  $('dlg').scrollTop = 0;
}
$('dcl').onclick = () => $('dlg').close();
$('dlg').onclick = (e) => {
  if (e.target === $('dlg')) $('dlg').close();
};

/* ---------- open ---------- */
const FN = {
  company: 'company-incident.pcap',
  office: 'office-incident.pcap',
  intrusion: 'intrusion-exercise.pcap',
  before: 'before-change.pcap',
  after: 'after-change.pcap',
};
const raw = (k) => Uint8Array.from(atob(PCAPS[k]), (c) => c.charCodeAt(0));
const gunzip = async (u) =>
  new Uint8Array(await new Response(new Blob([u]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());
function prep(r) {
  for (const c of r.C) {
    c.ft = c.t0;
    if (c.st === 'fail') {
      const i = c.pk.find((i) => Engine.EV[R0(r, i).ev] === 'fail');
      if (i !== undefined) c.ft = r.P.at(i).t;
    }
    const v = r.P.at(c.pk[0]).vlan;
    if (v) c.vlan = v;
  }
  return r;
}
const R0 = (r, i) => r.P.at(i);
const SHARE = { read: [0, 0.45], run: [0.45, 0.35], send: [0.8, 0.2] };
const SAYS = { read: 'x.reading', run: 'x.analyzing', send: 'x.sending' }; // how much of the bar each stage takes
// one analysis at a time per place (the page, slot A, slot B): a new file cancels the previous one. null: canceled
const jobs = {};
async function read(at, src, say, opt) {
  stopJob(at);
  opt = { ...opt, known: KNOWN };
  if (bmK && !opt.shut) opt.boss = bmK;
  delete opt.shut;
  const j = (jobs[at] = Job.start(
    src,
    (s, p, n) => {
      if (j) {
        j.now = () => say(tr(SAYS[s], { p: Math.round(p * 100), n }), SHARE[s][0] + SHARE[s][1] * p);
        j.now();
      }
    },
    opt,
  ));
  try {
    const r = await j.done;
    if (r) {
      SRCS.set(r, src);
      bmDone(at, src, r, opt);
      if (RULES.length) Engine.runRules(r, RULES);
    }
    return r && prep(r);
  } finally {
    if (jobs[at] === j) delete jobs[at];
  }
}
const stopJob = (at) => {
  if (jobs[at]) jobs[at].stop();
};
function headText() {
  if (jobs.main && jobs.main.now) {
    $('state').textContent = tr('x.load');
    return jobs.main.now();
  }
  if (!R) return;
  const c = R.cap;
  $('fname').textContent = name;
  $('meta').textContent =
    tr('x.meta', { n: R.stats.n, c: R.C.length, b: R.stats.bytes, d: R.stats.dur }) +
    (c.t0 > 1e8 ? tr('x.from', { t: I18N.time(c.t0) }) : '') +
    (exKey ? tr('x.synth') : '.');
  const n = R.notes
    .map((x) => tr(x[0], x[1]))
    .concat(
      R.caps
        .filter((x) => x.sig !== 'cap-tcp-offload' && (x.sig !== 'cap-snap' || x.p.n > R.P.length * 0.5))
        .map((x) => I18N.fmt(I18N.sig(x.sig).t + (I18N.sig(x.sig).w ? '. ' + I18N.sig(x.sig).w : ''), x.p)),
    );
  $('notes').hidden = !n.length;
  $('notes').textContent = nick(n.join(' '));
  const auto = dur / 50;
  const ops = [0.001, 0.01, 0.1, 0.5, 1, 2, 5, 10, 60, 300];
  const lab = (v) => I18N.num(v >= 10 ? Math.round(v) : +v.toPrecision(2), { maximumFractionDigits: 5 }) + '×';
  $('spd').innerHTML =
    `<option value="${auto}">${esc(tr('tr.auto', { x: lab(auto) }))}</option>` +
    ops
      .filter((v) => dur / v > 2 && dur / v < 36000)
      .map((v) => `<option value="${v}">${lab(v)}</option>`)
      .join('');
  $('spd').value = String(speed);
  if ($('spd').selectedIndex < 0) $('spd').selectedIndex = 0;
}
function setCap(r, nm, key) {
  settle();
  R = r;
  name = nm;
  exKey = key || '';
  dur = Math.max(r.stats.dur, 0.001);
  focus = null;
  $('q').value = hot.q || '';
  $('pr').value = hot.pr || '';
  $('sit').value = '';
  hot = {};
  speed = dur / 50;
  dStep = 0;
  dGrp = '';
  dV = 'cases';
  dT = 'act';
  sgC = '';
  sgMore = new Map();
  sgS = r.sigs.some((s) => s.state === 'hit') ? 'hit' : 'all';
  dOrd = 'sev';
  pageOfCase();
  sel = r.priority.starts.length ? r.priority.starts[0].d : (r.priority.order[0] ?? 0);
  headText();
  $('ex').value = exKey;
  dlUI();
  newCap();
  T = RM ? dur : key === 'office' || key === 'company' ? dur * 0.3 : 0;
  holdEnd = 0;
  ratio = 1;
  wn = wk = 0;
  bucket = 45;
  if (tab === 'traffic') scrollTo(0, 0);
  findings();
  services();
  signatures();
  ruleView();
  demoWith(key);
  intel(true);
  apply();
  setPlay(!RM);
  badges();
}
function badges() {
  const b = R.D.filter((d) => d.sev !== 'info').length;
  const h = R.sigs.filter((s) => s.state === 'hit').length;
  $('bD').textContent = b || '';
  $('bD').className = R.D.some((d) => d.sev === 'crit') ? 'hot' : '';
  $('bS').textContent = h || '';
}
const nice = (e) => (/^err\./.test(e.message) ? tr(e.message, e.p) : tr('err.other'));
async function tryLoad(u8, nm, key, opt) {
  $('err').hidden = true;
  $('state').textContent = tr('x.load');
  $('state').className = 'off';
  $('od').close();
  const me = ++loadNo;
  const bar = (p, on) => {
    $('pg').hidden = $('stop').hidden = !on;
    $('pg').firstChild.style.width = p * 100 + '%';
    $('pg').setAttribute('aria-valuenow', Math.round(p * 100));
  };
  const back = () => {
    bar(0, false);
    $('ex').value = exKey;
    headText();
    if (R) hud(performance.now(), true);
    else $('meta').textContent = '';
    bmTab();
  };
  try {
    bar(0, true);
    $('meta').textContent = nm;
    const r = await read(
      'main',
      u8,
      (t, p) => {
        $('meta').textContent = nm + '. ' + t;
        bar(p, true);
      },
      opt,
    );
    if (me !== loadNo) return false;
    if (!r) {
      back();
      return false;
    }
    bar(0, false);
    setCap(r, nm, key);
    return true;
  } catch (e) {
    console.warn(e);
    if (me !== loadNo) return false;
    back();
    $('err').textContent = nice(e);
    $('err').hidden = false;
    if (!$('od').open) $('od').showModal();
    return false;
  }
}
let loadNo = 0;
$('stop').onclick = () => {
  $('open').focus();
  stopJob('main');
};
// a capture of the person opens in the Diagnosis, at the place to start. Who chose another screen, such as the graph, stays there
async function openHere(...a) {
  const ok = await tryLoad(...a);
  if (ok && tab === 'traffic') {
    go('diagnosis');
    scrollTo(0, 0);
  }
  return ok;
}
async function fromFile(L) {
  L = await bmSort([...(L || [])]);
  const f = L[0];
  if (
    L.length > 1
      ? await openHere(
          L.map((f) => ({ src: f, name: f.name })),
          tr('mf.n', { n: L.length }),
        )
      : f && (await openHere(f, f.name))
  ) {
    cB = { name, R };
    if (cA && cA.demo) cA = null;
    if (cA || cB) compareView();
  }
}
$('open').onclick = () => {
  $('err').hidden = true;
  $('od').showModal();
};
$('tocx').onclick = () => $('cx').scrollIntoView({ behavior: RM ? 'auto' : 'smooth', block: 'start' });
$('ocl').onclick = () => $('od').close();
$('pick').onclick = () => $('filei').click();
$('filei').onchange = (e) => {
  const L = [...e.target.files];
  e.target.value = '';
  fromFile(L);
};
$('txgo').onclick = () => openHere(new TextEncoder().encode($('tx').value.padEnd(24)), 'tcpdump');
$('ex').onchange = (e) => {
  const k = e.target.value;
  if (k) tryLoad(raw(k), FN[k], k);
};
$('exd').onclick = async (e) => {
  const b = e.target;
  save(FN[exKey], new Blob([await gunzip(raw(exKey))], { type: 'application/vnd.tcpdump.pcap' }), b, 'x.dl');
};
let dg = 0;
const unov = () => {
  dg = 0;
  document.body.classList.remove('ov');
  $('drop').classList.remove('ov');
};
addEventListener('dragenter', (e) => {
  e.preventDefault();
  dg++;
  document.body.classList.add('ov');
  $('drop').classList.add('ov');
});
addEventListener('dragleave', () => {
  if (--dg <= 0) unov();
});
addEventListener('dragover', (e) => e.preventDefault());
addEventListener('drop', (e) => {
  e.preventDefault();
  unov();
  fromFile(e.dataTransfer.files);
});

/* ---------- controls ---------- */
$('kq').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) {
    $('sit').value = $('sit').value === b.dataset.s ? '' : b.dataset.s;
    apply();
  }
};
const modeBtn = () => {
  const b = $('mode');
  const t = tr(MODE === 'light' ? 'x.dark' : 'x.light');
  b.title = t;
  b.setAttribute('aria-label', t);
  $('cyb').textContent = tr(CYB ? 'cy.off' : 'cy.on');
  $('cyb').title = tr(CYB ? 'cy.offd' : 'cy.ond');
};
const relook = () => {
  look();
  pal();
  $('notes').textContent = nick($('notes').textContent);
  dots = [];
  fdots = [];
  texts();
  bmTab();
  aiTabV();
  $('crumb').textContent = $('t-' + tab).querySelector('span').textContent;
  if (R) {
    drawHist();
    draw(performance.now());
  }
  Inv.paint();
  Atlas.paint();
};
$('mode').onclick = () => {
  MODE = MODE === 'light' ? 'dark' : 'light';
  try {
    localStorage.setItem('pt.mode', MODE);
  } catch {}
  relook();
};
$('cyb').onclick = () => {
  CYB = !CYB;
  try {
    if (CYB) localStorage.setItem('pt.skin', 'cyber');
    else localStorage.removeItem('pt.skin');
  } catch {}
  relook();
  if (!CYB) return tear();
  document.fonts.load('500 12px "Chakra Petch"').then(() => {
    Inv.paint();
    Atlas.paint();
    Run.play(tear);
  });
};
// on a phone there is no side menu: its buttons go to the end of the page, and the capture is closer to the top
const small = matchMedia('(max-width:850px)');
const keysBox = document.querySelector('.rail-keys');
const cybAt = () => {
  const end = document.querySelector('main>footer');
  if (small.matches) end.append(keysBox, $('cyb'));
  else {
    document.querySelector('.rail-links').append($('cyb'));
    document.querySelector('.rail-bottom').prepend(keysBox);
  }
};
small.onchange = cybAt;
cybAt();
// bands of color that cross the screen while the look changes
function tear() {
  if (RM) return;
  const d = document.createElement('div');
  d.className = 'cytear';
  for (let i = 0; i < 16; i++) {
    const b = document.createElement('i');
    b.style.cssText = `top:${Math.random() * 100}%;height:${2 + Math.random() ** 2 * 70}px;background:${['#fcee0a', '#22dcff', '#ff2a6d', '#060509'][i % 4]};animation-delay:${Math.random() * 0.12}s;opacity:.9`;
    d.append(b);
  }
  document.body.append(d);
  setTimeout(() => d.remove(), 600);
}
let qt;
$('q').oninput = () => {
  clearTimeout(qt);
  qt = setTimeout(apply, 180);
};
$('pr').onchange = $('sit').onchange = () => apply();
const setMode = (m) => {
  mode = m;
  $('mAll').setAttribute('aria-pressed', m === 'all');
  $('mBad').setAttribute('aria-pressed', m !== 'all');
  apply();
};
$('mAll').onclick = () => setMode('all');
$('mBad').onclick = () => setMode('bad');
$('play').onclick = () => setPlay(!playing);
$('spd').onchange = (e) => {
  speed = +e.target.value;
  ratio = 1;
  wn = wk = 0;
};
addEventListener('keydown', (e) => {
  if (
    e.code === 'Space' &&
    !/INPUT|TEXTAREA|SELECT|BUTTON|SUMMARY/.test(e.target.tagName) &&
    !document.querySelector('dialog[open]')
  ) {
    e.preventDefault();
    setPlay(!playing);
  }
});

/* ================= tabs ================= */
const TABS = [
  'traffic',
  'diagnosis',
  'signatures',
  'assets',
  'security',
  'search',
  'files',
  'mail',
  'logins',
  'graph',
  'global',
  'compare',
  'reports',
  ...(vtKey() ? ['vt'] : []),
];
let tab = 'traffic';
const PATHS = ['path', 'topology']; // addresses that open the network path; the second is of older versions
function go(t, push = true) {
  if (PATHS.includes(t)) return Inv.view('path');
  if (!TABS.includes(t)) t = 'traffic';
  tab = t;
  for (const x of TABS) {
    const s = x === t;
    $('t-' + x).setAttribute('aria-selected', s);
    $('t-' + x).tabIndex = s ? 0 : -1;
    $('p-' + x).hidden = !s;
  }
  $('crumb').textContent = $('t-' + t).querySelector('span').textContent;
  if (t === 'reports') reports();
  if (t === 'vt') vtTab();
  if (t === 'files' || t === 'mail' || t === 'logins') fileTab();
  if (t === 'search') searchTab();
  if (t === 'ai') aiTabV();
  if (t === 'boss') bmTab();
  if (push && location.hash.slice(1) !== t) {
    try {
      history.replaceState(null, '', '#' + t);
    } catch {
      location.hash = t;
    }
  }
  if (t === 'graph') Inv.refresh();
  if (t === 'global') Atlas.refresh();
  if (t === 'traffic' && R) {
    layout();
    drawHist();
  }
  if (t === 'compare' && !cA && !cB) demoCmp();
}
$('tabs').onclick = (e) => {
  const b = e.target.closest('[role=tab]');
  if (b && TABS.includes(b.id.slice(2))) go(b.id.slice(2));
};
$('tabs').onkeydown = (e) => {
  const d = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
  if (d) {
    const n = TABS[(TABS.indexOf(tab) + d + TABS.length) % TABS.length];
    e.preventDefault();
    go(n);
    $('t-' + n).focus();
  }
};
addEventListener('hashchange', () => {
  const h = location.hash.slice(1);
  if (PATHS.includes(h) || TABS.includes(h)) go(h, false);
});

/* ================= signatures ================= */
let sgS = 'hit';
let sgC = '';
const sigSev = (s) => s.hits.map((i) => R.D[i].sev).sort((a, b) => SO[a] - SO[b])[0] || 'info';
const needs = (s) =>
  s.state !== 'na' ? '' : s.why ? tr(s.why) : tr('n.' + s.need) ? tr('g1.needs', { x: tr('n.' + s.need) }) : '';
const partWhy = (s) => s.part.map((w) => Report.reason(w).replace(/\.$/, '')).join('. ') + '.';
function signatures() {
  if (!R) return;
  const S = R.sigs.map((s) => ({ ...s, x: I18N.sig(s.id) }));
  const q = $('sgq').value.trim().toLowerCase();
  const all = {};
  for (const s of S) {
    all[s.state] = (all[s.state] || 0) + 1;
    if (s.part) all.part = (all.part || 0) + 1;
  }
  if (sgC && !S.some((s) => s.cat === sgC)) sgC = '';
  // a search looks at every signature. The group and the state only cut what it found
  const F = q
    ? S.filter((s) =>
        (
          s.x.n +
          ' ' +
          s.x.look +
          ' ' +
          tr('c.' + s.cat) +
          ' ' +
          tr('ty.' + s.type) +
          ' ' +
          s.id +
          ' ' +
          s.x.c.join(' ') +
          ' ' +
          s.hits.map((i) => Engine.txt(R.D[i]).t).join(' ')
        )
          .toLowerCase()
          .includes(q),
      )
    : S;
  const G = sgC ? F.filter((s) => s.cat === sgC) : F;
  const is = (s, k) => (k === 'part' ? !!s.part : s.state === k);
  const n = (k) => G.filter((s) => is(s, k)).length;
  if (sgS === 'part' && !all.part) sgS = 'all';
  $('sgs').textContent =
    tr('g1.d', { n: S.length, f: name, h: all.hit || 0, c: all.clear || 0, x: all.na || 0 }) +
    (all.part ? ' ' + tr('g1.parts', { n: all.part }) : '');
  {
    const half = S.filter((s) => s.part && s.state === 'clear').length;
    $('sgm').innerHTML = [
      ['hit', all.hit],
      ['clear', (all.clear || 0) - half],
      ['clear part', half],
      ['na', all.na],
    ]
      .map(([k, n]) => (n ? `<i class="${k}" style="flex:${n}"></i>` : ''))
      .join('');
  }
  redraw($('sgb'), 'data-s', () => {
    $('sgb').innerHTML = [
      ['hit', n('hit')],
      ['clear', n('clear')],
      ...(all.part ? [['part', n('part')]] : []),
      ['na', n('na')],
      ['all', G.length],
    ]
      .map(
        (x) =>
          `<button class="${x[0]}" data-s="${x[0]}" aria-pressed="${sgS === x[0]}">${esc(tr('g1.' + x[0]))} <b>${x[1]}</b></button>`,
      )
      .join('');
  });
  const cats = [...new Set(S.map((s) => s.cat))]
    .map((c) => [c, S.filter((s) => s.cat === c)])
    .map(([c, l]) => [c, l, l.filter((s) => s.state === 'hit').length])
    .sort((a, b) => !!b[2] - !!a[2]);
  const left = (c) => F.some((s) => s.cat === c);
  redraw($('sgc'), 'data-c', () => {
    $('sgc').innerHTML =
      `<button data-c="" aria-pressed="${!sgC}"><span>${esc(tr('g1.anyc'))}</span><b>${all.hit || 0}</b></button>` +
      cats
        .map(
          ([c, l, h]) =>
            `<button data-c="${c}" aria-pressed="${sgC === c}" class="${left(c) ? '' : 'none'}" aria-label="${esc(tr('c.' + c) + '. ' + (h ? tr('g1.of', { k: h, n: l.length }) : tr('g1.zero', { n: l.length })))}"><span>${esc(tr('c.' + c))}</span>${h ? `<b>${h}</b>` : ''}<u aria-hidden="true">${[
              ...l,
            ]
              .sort((a, b) => 'hcn'.indexOf(a.state[0]) - 'hcn'.indexOf(b.state[0]))
              .map((s) => `<i class="${s.state === 'hit' ? sigSev(s) : s.state + (s.part ? ' part' : '')}"></i>`)
              .join('')}</u></button>`,
        )
        .join('');
  });
  const V = G.filter((s) => sgS === 'all' || is(s, sgS));
  const rest = (l) =>
    `<div class="sgo">${l.map((s) => `<div class="${s.state}${s.part ? ' part' : ''}"><i aria-label="${esc(tr('g1.' + s.state))}" role="img"></i><span><b>${esc(s.x.n)}</b><p>${esc(s.x.look)}${needs(s) ? '. ' + esc(needs(s)) : ''}</p>${s.part && sgS !== 'part' ? `<button class="lk" data-s="part">${esc(tr('g1.partl'))}</button>` : ''}</span></div>`).join('')}</div>`;
  const other = [
    ['clear', n('clear')],
    ['part', n('part')],
    ['na', n('na')],
  ].filter((x) => x[1]);
  $('sgl').innerHTML =
    (sgS === 'part'
      ? `<p class="sgp">${esc(tr('g1.partd'))} <button class="lk" data-evq>${esc(tr('q.go'))}</button></p>`
      : '') +
    (sgS === 'part' && V.length
      ? [
          ...V.reduce((m, s) => {
            const k = partWhy(s);
            return m.set(k, (m.get(k) || []).concat(s));
          }, new Map()),
        ]
          .sort((a, b) => b[1].length - a[1].length)
          .map(
            ([w, l]) =>
              `<section><h3>${esc(w)}<span>${l.length}</span></h3>${l
                .filter((s) => s.state === 'hit')
                .map((s) => hit(s, 1))
                .join('')}${rest(l.filter((s) => s.state !== 'hit'))}</section>`,
          )
          .join('')
      : !V.length
        ? `<div class="sgn"><p>${esc(tr('g1.none'))}</p>${G.length ? `<button data-s="all">${esc(tr('g1.see', { n: G.length }))}</button>` : ''}</div>`
        : sgS === 'hit'
          ? ['crit', 'warn', 'info']
              .map((v) => {
                const l = V.filter((s) => sigSev(s) === v);
                return l.length
                  ? `<h3 class="${v}">${esc(tr('sv.' + v))}<span>${l.length}</span></h3>${l.map((s) => hit(s, 1)).join('')}`
                  : '';
              })
              .join('') +
            (other.length
              ? `<p class="sgf2">${other.map((x) => `<button class="lk" data-s="${x[0]}">${esc(tr('g1.' + x[0] + 'n', { n: x[1] }))}</button>`).join('')}</p>`
              : '')
          : cats
              .map(([c, l, k]) => {
                const v = V.filter((s) => s.cat === c);
                const h = v.filter((s) => s.state === 'hit');
                const o = v.filter((s) => s.state !== 'hit');
                const a = o.filter((s) => s.state === 'clear').length;
                const b = o.length - a;
                return v.length
                  ? `<section><h3>${esc(tr('c.' + c))}<span>${esc(k ? tr('g1.of', { k, n: l.length }) : tr('g1.zero', { n: l.length }))}</span></h3>${h.map((s) => hit(s)).join('')}${!o.length ? '' : sgS !== 'all' ? rest(o) : `<details class="sgd" ${q || sgC ? 'open' : ''}><summary>${esc([a && tr('g1.clearn', { n: a }), b && tr('g1.nan', { n: b })].filter(Boolean).join(' · '))}</summary>${rest(o)}</details>`}</section>`
                  : '';
              })
              .join(''));
}
const SO = { crit: 0, warn: 1, info: 2 };
// how many findings of each signature are drawn. The person asks for more
let sgMore = new Map();
const SGN = 50;
function hit(s, cat) {
  const D = s.hits.map((i) => R.D[i]);
  const n = D.reduce((a, d) => a + d.n, 0);
  const sev = sigSev(s);
  const max = sgMore.get(s.id) || SGN;
  return `<details class="sgh ${sev}" ${max > SGN ? 'open' : ''}><summary><i title="${esc(tr('sv.' + sev))}"></i><span><b>${esc(s.x.n)}</b><small>${esc(s.x.look)}</small></span><span class="gc">${cat ? esc(tr('c.' + s.cat)) : ''}</span><span class="strip">${D.length ? strip(times(D)) : ''}</span><span class="q">${n ? nf(n) + '×' : ''}</span></summary>${D.slice(
    0,
    max,
  )
    .map((d) => {
      const x = Engine.txt(d);
      return `<div class="hr"><p>${esc(x.t)}<span>${esc(tr('ty.' + s.type))}. ${esc(x.w)}</span></p>${d.convs.size ? `<button data-see="${d.id}">${esc(tr('x.see'))}</button>` : ''}<button data-dx="${d.id}">${esc(tr('g1.dx'))}</button></div>`;
    })
    .join(
      '',
    )}${D.length > max ? `<div class="sh"><p class="mut">${esc(tr('d.page', { a: 1, b: max, n: D.length }))}</p><button data-sgn="${s.id}">${esc(tr('x.more'))}</button></div>` : ''}${s.caps.map((c) => `<div class="hr"><p>${esc(I18N.fmt(s.x.t, c.p))}<span>${esc(I18N.fmt(s.x.w, c.p))}</span></p></div>`).join('')}${s.part ? `<div class="hr"><p><span>${esc(tr('g1.partl') + '. ' + partWhy(s))}</span></p></div>` : ''}</details>`;
}
const sgSet = (k) => {
  sgS = k;
  signatures();
};
$('sgb').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) sgSet(b.dataset.s);
};
$('sgc').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) {
    sgC = b.dataset.c;
    if (sgC && sgS === 'hit' && !R.sigs.some((s) => s.cat === sgC && s.state === 'hit')) sgS = 'all';
    signatures();
  }
};
{
  let was = '';
  $('sgq').oninput = () => {
    const q = $('sgq').value.trim();
    if (q && !was) {
      was = sgS;
      sgS = 'all';
    } else if (!q && was) {
      sgS = was;
      was = '';
    }
    signatures();
  };
}
$('sgr').onclick = () => {
  $('rudt').open = true;
  $('ru').scrollIntoView({ behavior: RM ? 'auto' : 'smooth', block: 'start' });
  $('rux').focus({ preventScroll: true });
};
$('sgl').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if ('evq' in b.dataset) {
    go('reports');
    $('evq').scrollIntoView();
  } else if (b.dataset.s) sgSet(b.dataset.s);
  else if (b.dataset.sgn) {
    sgMore.set(b.dataset.sgn, (sgMore.get(b.dataset.sgn) || SGN) + 200);
    signatures();
  } else if (b.dataset.see) seeCase(R.D[b.dataset.see]);
  else {
    go('diagnosis');
    openCase(b.dataset.dx);
  }
};

const dl = null;
async function save(filename, blob, b, k) {
  if (dl) {
    try {
      await dl.save({ filename, data: blob });
    } catch {
      b.textContent = tr('x.nodl');
      setTimeout(() => (b.textContent = tr(k)), 1800);
    }
  } else {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  }
}
const dlUI = () => {
  $('exd').hidden = !exKey;
};

/* ================= compare ================= */
let cA = null;
let cB = null;
let cmp = null;
let cmpNo = 0;
let cLv = null;
const PCI =
  '<svg viewBox="0 0 34 34" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="5" y="7" width="24" height="16" rx="2"/><path d="M12 28h10M17 23v5"/></svg>';
const SVI =
  '<svg viewBox="0 0 34 34" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="7" y="5" width="20" height="10" rx="2"/><rect x="7" y="19" width="20" height="10" rx="2"/><path d="M12 10h.1M12 24h.1M18 10h5M18 24h5"/></svg>';
const openB = () => {
  if (R !== cB.R) setCap(cB.R, cB.name, cB.demo ? 'after' : '');
};
function lane(s, c, after) {
  if (!s) return ['none', `<div class="cap m">${esc(tr('l0.none'))}</div>`, 0];
  const n = s.ok + s.fail + s.soft;
  const bad = s.fail + s.soft;
  const w = after && c.st === 'worse' ? c.w : [];
  const tot = (s.mr || 0) + (s.mt || 0);
  const kind =
    bad > n / 2
      ? s.top && !/w\.(refused|http|app|tls|rst|dns$)/.test(s.top[0])
        ? 'drop'
        : 'back'
      : w.length || tot > 0.3
        ? 'slow'
        : 'ok';
  const m = [
    s.mr != null && [tr('l0.net', { x: s.mr }), w.includes('rtt')],
    s.mt != null && [tr('l0.srv', { x: s.mt }), w.includes('think')],
    w.includes('loss') && [tr('l0.loss', { x: I18N.fix(s.loss * 100, 1) }), 1],
  ].filter(Boolean);
  return [
    kind,
    `<div class="cap" style="--k:var(--${bad ? 'fail' : kind === 'slow' ? 'slow' : 'ok'})"><em>${esc(bad ? tr('l0.bad', { b: bad, n, w: s.top ? tr(s.top[0], s.top[1]) : '' }) : tr('l0.ok', { ok: n || s.n }))}</em>${m.length && !(bad === n && s.fail) ? `<div class="m">${m.map((x) => (x[1] ? `<u>${esc(x[0])}</u>` : esc(x[0]))).join(' · ')}</div>` : ''}</div>`,
    1.4 * (kind === 'slow' ? slowF(tot) : 1),
  ];
}
const laneH = ([k, cap, d], l) =>
  `<div><div class="ln ${k}" style="--d:${(d || 1.4).toFixed(1)}s">${PCI}<div class="trk">${k === 'none' ? '' : [0, 1, 2].map((n) => `<i style="--n:${n}"></i>`).join('')}${k === 'drop' ? '<b>✕</b>' : ''}</div>${SVI}</div>${cap}</div>`;
const pn = (p) => (svc(p) ? svc(p).toUpperCase() : '');
function card(c, i) {
  const ti = c.name || pn(c.port) || (c.proto === 'ICMP' ? 'ping' : c.proto + ' ' + c.port);
  const due = c.due
    ? tr(c.st === 'gone' ? 'h.dueg' : 'h.due', {
        x: c.due.ip + ':' + c.due.port + (svc(c.due.port) ? ' (' + svc(c.due.port) + ')' : ''),
      })
    : '';
  const un = (c.st === 'new' ? [] : c.under)
    .map(uT)
    .map((x) => x[0] + ': ' + x[1] + ' → ' + x[2])
    .join('; ');
  const say = [tr(c.x[0], c.x[1]), due].filter(Boolean).join(' ');
  return `<div class="cc r-${c.st}"><div class="tt"><span class="bdg">${esc(tr('r.' + c.st))}</span><div class="nm">${esc(ti)}</div><div class="ad"><code>${esc(c.ip)}${c.port ? ':' + c.port : ''}</code>${c.name && pn(c.port) ? ' ' + esc(pn(c.port)) : ''}<br>${esc(tr('m.from', { cl: c.cl }))}</div></div>${laneH(lane(c.A, c, 0))}${laneH(lane(c.B, c, 1))}${c.st === 'same' ? '' : `<div class="xp"><p>${esc(say)}${un ? `<span>${esc(un)}</span>` : ''}</p>${c.D && c.D.length ? `<button data-dx="${c.D[0]}">${esc(tr('m.dx'))}</button>` : ''}${c.B ? `<button data-c="${i}">${esc(tr('x.see'))}</button>` : ''}</div>`}</div>`;
}
function uT(u) {
  const p = { ...u };
  const v = (x) =>
    u.k === 'path'
      ? tr('u.hop', { n: x })
      : u.k === 'cert'
        ? I18N.date(x)
        : u.k === 'mss'
          ? tr('p.bytes', { n: x })
          : String(x);
  return [tr('u.' + u.k, p), v(u.a), v(u.b), tr('u.' + u.k + 'x')];
}
function compareView() {
  slotNames();
  if (cMode === 'pt') return pointView();
  $('ptr').hidden = true;
  const slot = (c, N, M, S) => {
    $(N).textContent = c ? c.name : tr('m.none');
    $(M).textContent = c ? tr('m.q', { n: c.R.stats.n, c: c.R.C.length, d: c.R.stats.dur }) : tr('m.drop');
    $(S).className = 'slot' + (c ? ' full' : '');
  };
  slot(cA, 'aN', 'aM', 'sA');
  slot(cB, 'bN', 'bM', 'sB');
  $('aP').className = cA ? '' : 'pri';
  $('bP').className = cB ? '' : 'pri';
  slotKeep();
  $('csw').disabled = !cA || !cB || !!cA.R.base;
  const demo = cA && cB && cA.demo && cB.demo;
  $('cdm').hidden = !demo;
  $('cexb').hidden = !!(cA && cB);
  if (!cA || !cB) {
    cmp = null;
    $('cres').hidden = true;
    $('bC').textContent = '';
    return;
  }
  if (!cmp || cmp.ra !== cA.R || cmp.rb !== cB.R || (cLv && cmp.level !== cLv) || cmp.map !== CRIT.map.join()) {
    cmp = Engine.compare(cA.R, cB.R, cLv, Engine.mapOf(CRIT.map));
    cmp.map = CRIT.map.join();
    cmpNo++;
    valid = null;
  }
  $('cres').hidden = false;
  for (const b of $('clv').children) b.setAttribute('aria-pressed', b.dataset.l === cmp.level);
  const n = cmp.n;
  const br = n.broke + n.newfail;
  const big = !cmp.common
    ? `<span>${esc(tr('z.nocommon'))}.</span>`
    : (br ? '' : esc(tr('z.fine')) + '. ') +
      ['broke', 'newfail', 'worse', 'gone', 'new', 'better', 'same']
        .filter((k) => n[k])
        .map((k) => `<em class="r-${k}">${esc(tr('z.' + k, { n: n[k] }))}</em>`)
        .join(', ') +
      '.';
  $('chx').innerHTML =
    `<p class="h">${big}</p>` +
    (cmp.shared ? `<p style="margin-top:10px;font-size:16px">${esc(tr(cmp.shared.k, cmp.shared))}</p>` : '') +
    `<p class="mut">${esc(!cmp.common ? tr('z.nocommond') : tr('z.cover'))}${cmp.auto ? ' ' + esc(tr('z.auto')) : ''}</p>`;
  validView();
  $('bC').textContent = demo ? '' : br || '';
  $('bC').className = br ? 'hot' : '';
  const ch = cmp.cards.map((c, i) => [c, i]);
  const a = ch.filter((x) => x[0].st !== 'same');
  const s = ch.filter((x) => x[0].st === 'same');
  $('cdl').innerHTML =
    `<div class="chd cc"><span></span><span><b>${esc(tr('m.a'))}</b> <small>${esc(cA.name)}</small></span><span><b>${esc(tr('m.b'))}</b> <small>${esc(cB.name)}</small></span></div>` +
    a.map((x) => card(...x)).join('') +
    (s.length
      ? `<details ${a.length ? '' : 'open'}><summary>${esc(tr('m.same', { n: s.length }))}</summary>${s.map((x) => card(...x)).join('')}</details>`
      : '');
  $('cul').innerHTML =
    cmp.U.map(uT)
      .map(
        (x) =>
          `<div class="ur"><div>${esc(x[0])}<small>${esc(x[3])}</small></div><code>${esc(x[1])}</code><span style="text-align:center">→</span><code class="to">${esc(x[2])}</code></div>`,
      )
      .join('') || `<p class="sh mut" style="padding-top:0">${esc(tr('u.none'))}</p>`;
  const F = (k, a) =>
    `<div><h3>${esc(tr(k))}</h3>${a.map((d) => `<p class="${d.sev}"><span style="color:var(--c)">●</span> ${esc(Engine.txt(d).t)}</p>`).join('') || `<p class="mut">${esc(tr('m.fnone'))}</p>`}</div>`;
  $('cfs').innerHTML = F('m.fn', cmp.fNew) + F('m.fg', cmp.fGone) + F('m.fs', cmp.fSame);
}
$('cdl').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  openB();
  if (b.dataset.dx !== undefined) {
    go('diagnosis');
    openCase(b.dataset.dx);
  } else {
    const c = cmp.cards[b.dataset.c];
    setFocus(
      () => (c.name || c.ip) + (c.port ? ':' + c.port : ''),
      c.B.ids,
      Engine.least([...c.B.ids].map((i) => R.C[i].t0)),
    );
  }
};
$('clv').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) {
    cLv = b.dataset.l;
    compareView();
  }
};
$('cto').onclick = () => Inv.view('diff');
$('crp').onclick = (e) => {
  const q = (c) => {
    const x = (s) =>
      !s
        ? tr('l0.none')
        : s.fail + s.soft
          ? tr('l0.bad', { b: s.fail + s.soft, n: s.ok + s.fail + s.soft, w: s.top ? tr(s.top[0], s.top[1]) : '' })
          : tr('l0.ok', { ok: s.ok || s.n }) +
            (s.mr != null ? ', ' + tr('l0.net', { x: s.mr }) : '') +
            (s.mt != null ? ', ' + tr('l0.srv', { x: s.mt }) : '');
    return `| ${tr('r.' + c.st)} | ${c.name || ''} ${c.ip}${c.port ? ':' + c.port : ''} | ${x(c.A)} | ${x(c.B)} | ${tr(c.x[0], c.x[1])} |`;
  };
  copy(
    '# ' +
      tr('rp.c') +
      '\n\n- ' +
      tr('m.a') +
      ': ' +
      cA.name +
      '\n- ' +
      tr('m.b') +
      ': ' +
      cB.name +
      '\n\n**' +
      $('chx').querySelector('.h').textContent +
      '**\n\n| ' +
      [tr('f.sit'), tr('cv.server'), tr('m.a'), tr('m.b'), tr('cv.why')].join(' | ') +
      ' |\n|---|---|---|---|---|\n' +
      cmp.cards.map(q).join('\n') +
      '\n\n## ' +
      tr('u.t') +
      '\n\n' +
      (cmp.U.map(uT)
        .map((x) => `- ${x[0]}: ${x[1]} → ${x[2]}`)
        .join('\n') || tr('u.none')) +
      '\n' +
      SIGN(),
    e.target,
  );
};
async function put(s, u8, nm, demo) {
  if (!demo && /\.json$/i.test(nm)) return putBase(s, u8, nm);
  const M = $(s === 'A' ? 'aM' : 'bM');
  const b = $(s === 'A' ? 'aP' : 'bP');
  const fin = () => {
    if (!jobs[s]) b.textContent = tr('m.pick');
  };
  try {
    const w = read(s, u8, (t) => {
      M.textContent = nm + '. ' + t;
      b.textContent = tr('x.stop');
    });
    b.textContent = tr('x.stop');
    const r = await w;
    fin();
    if (!r) {
      if (!jobs[s]) compareView();
      return false;
    }
    const c = { name: nm, R: r, demo };
    if (s === 'A') cA = c;
    else cB = c;
    cLv = null;
    compareView();
    return true;
  } catch (e) {
    console.warn(e);
    fin();
    compareView();
    M.textContent = nice(e);
    return false;
  }
}
let dc0 = false;
async function demoCmp() {
  if (dc0) return;
  if (cMode === 'pt') return demoPts();
  dc0 = true;
  cA = cB = null;
  valid = null;
  $('cexb').hidden = true;
  try {
    if ((await put('A', raw('before'), FN.before, true)) && cMode !== 'pt') {
      await put('B', raw('after'), FN.after, true);
    }
  } finally {
    dc0 = false;
  }
  if (cMode === 'pt' && onlyDemo()) demoPts();
}
const onlyDemo = () => (!cA || cA.demo) && (!cB || cB.demo) && !jobs.A && !jobs.B; // the kind of comparison can change while the example loads
async function mine(s, f) {
  if (!f) return;
  const o = s === 'A' ? cB : cA;
  if (o && o.demo) {
    if (s === 'A') cB = exKey || !R ? null : { name, R };
    else cA = null;
  }
  await put(s, f, f.name);
}
$('cex').onclick = demoCmp;
for (const s of ['A', 'B']) {
  $(s === 'A' ? 'aP' : 'bP').onclick = () => (jobs[s] ? stopJob(s) : $('file' + s).click());
  $('file' + s).onchange = (e) => {
    const f = e.target.files[0];
    e.target.value = '';
    mine(s, f);
  };
  const z = $('s' + s);
  z.addEventListener('dragover', () => z.classList.add('ov'));
  z.addEventListener('dragleave', () => z.classList.remove('ov'));
  z.addEventListener('drop', (e) => {
    e.preventDefault();
    e.stopPropagation();
    z.classList.remove('ov');
    unov();
    mine(s, e.dataTransfer.files[0]);
  });
}
$('csw').onclick = () => {
  [cA, cB] = [cB, cA];
  compareView();
};
