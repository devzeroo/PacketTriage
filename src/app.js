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
let dGrp = '';
let dQ = '';
let dNotes = false;
let dV = 'cases';
let bared = null; // the finding whose hidden text the person uncovered. Another one starts covered
let dOpen = new Set(); // parts of the case that the person opened, kept from one case to the next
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
const sigName = (d) => I18N.sig(d.sig).n;
// the address that a case is about: the machine that did it, or the server that failed
const hostOf = (d) => {
  const p = d.p;
  const did = p.cl0 || (p.clients || [])[0];
  const own = ['behave', 'hypo'].includes(typeOf(d)) && did;
  const x = [].concat(own || p.srv || p.svc || p.ip || did || p.name || '')[0];
  return typeof x === 'string' ? x.replace(/ \(.*\)$/, '') : '';
};
const typeOf = (d) => Engine.SIG[d.sig].type;
// the groups of the list. They add up to the numbers at the top
const grpOf = Engine.groupOf;
const GRP = { crit: 'fail', warn: 'warn', sec: 'sec', info: 'info' };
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
// a card at the top: a number, what it counts and how to read it. A click cuts the list below
const kpi = (at, k, cls, n, t, d, on) =>
  `<button class="${n ? cls : ''}" ${at}="${k}" aria-pressed="${on}" ${n ? '' : 'disabled'}><span>${esc(t)}</span><b>${nf(n)}</b><small>${esc(d)}</small></button>`;
const tag = (cls, t) => `<span class="tg ${cls}">${esc(t)}</span>`;
const kv = (k, v) => `<div><dt>${esc(tr(k))}</dt><dd>${v}</dd></div>`;
const asks = () => R.D.filter((d) => d.sev !== 'info').length;
function verdict() {
  const N = byGroup();
  const T = R.rca.trees.length;
  $('dvd').textContent = tr('bd.d', { n: asks() });
  redraw($('dvn'), 'data-g', () => {
    $('dvn').innerHTML =
      ['crit', 'warn', 'sec']
        .map((k) =>
          kpi('data-g', k, GRP[k], N[k] || 0, tr('bd.' + k), tr('bd.' + k + 'd'), dV === 'cases' && dGrp === k),
        )
        .join('') + kpi('data-g', 'rc', 'plain', T, tr('bd.rc'), tr('bd.rcd'), dV === 'root');
  });
  $('dvs').hidden = !!asks();
  if (!asks()) {
    const L = Report.limits(R);
    $('dvs').innerHTML = `<p class="big">${esc(tr(L.length ? 'v.nonep' : 'v.none'))}.</p><p>${esc(
      [...L.map(Report.reason), tr('v.scope')].map((t) => t.replace(/\.$/, '')).join('. '),
    )}.</p>`;
  }
}
// the cases in the order they are shown: one order for the whole app (src/order.js). A long list has pages
const PAGE = 200;
let dL = [];
let dPage = -1;
const inCut = (d) => {
  if (dGrp && grpOf(d) !== dGrp) return false;
  if (!dQ) return dNotes || d.sev !== 'info' || !asks();
  const x = Engine.txt(d);
  return [sigName(d), x.t, x.w, tr('ty.' + typeOf(d)), tr('st.' + stepOf(d)), CODES[d.sig], ...(d.p.clients || [])]
    .join(' ')
    .toLowerCase()
    .includes(dQ);
};
function caseList() {
  const L = R.priority.order.map((i) => R.D[i]).filter(inCut);
  dL = L.map((d) => d.id);
  const at = dL.indexOf(sel);
  const pages = Math.ceil(L.length / PAGE);
  if (dPage < 0 || dPage >= pages) dPage = at < 0 ? 0 : Math.floor(at / PAGE);
  const all = asks() || R.D.length;
  $('dln').textContent =
    L.length < all ? tr('bd.of', { k: nf(L.length), n: nf(all) }) : tr('bd.total', { n: nf(L.length) });
  for (const b of $('dlh').querySelectorAll('[data-f]')) b.setAttribute('aria-pressed', b.dataset.f === dGrp);
  // a cut that has no button of its own shows one that takes it off
  $('dfx').hidden = !dGrp || dGrp === 'sec';
  $('dfx').textContent = dGrp ? tr('bd.' + dGrp) + ' ✕' : '';
  $('dg').hidden = !R.D.length;
  const row = (d) =>
    `<button class="ci ${GRP[grpOf(d)]}" data-d="${d.id}" ${d.id === sel ? 'aria-current="true"' : ''}>${tag('', tr('ty.' + typeOf(d)))}<b>${esc(sigName(d))}</b><small>${esc([hostOf(d), sec(d.t)].filter(Boolean).join(' · '))}</small></button>`;
  const from = dPage * PAGE;
  const show = L.slice(from, from + PAGE);
  const turn = (to, k) => `<button data-page="${to}">${esc(tr(k, { n: PAGE }))}</button>`;
  const where =
    pages > 1 ? `<p class="mut">${esc(tr('d.page', { a: from + 1, b: from + show.length, n: L.length }))}</p>` : '';
  const quiet = R.D.length - asks();
  redraw($('dl'), 'data-d', () => {
    $('dl').innerHTML =
      (dPage ? `<div class="sh">${where}${turn(dPage - 1, 'd.pagep')}</div>` : '') +
      (show.map(row).join('') || `<p class="mut none">${esc(tr('bd.empty'))}</p>`) +
      (dPage < pages - 1 ? `<div class="sh">${where}${turn(dPage + 1, 'd.pagen')}</div>` : '') +
      (quiet && asks() && !dNotes && !dGrp && !dQ && dPage >= pages - 1
        ? `<button class="lk" data-notes>${esc(tr('bd.notes', { n: quiet }))}</button>`
        : '');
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
  const V = ['cases', 'root', 'perf'].filter((v) =>
    v === 'cases' ? R.D.length : v === 'root' ? !$('rc').hidden : !$('sv').hidden || !$('pf').hidden,
  );
  if (!V.includes(dV)) dV = V[0] || 'cases';
  const L = { cases: 'bd.cases', root: 'bd.root', perf: 'dv.perf' };
  $('dtb').innerHTML = V.filter((k) => k !== dV)
    .map((k) => `<button data-v="${k}">${esc(tr(L[k]))}</button>`)
    .join('');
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
  const l = R.rca.links.find((x) => x.b === d.id);
  const a = mitre(d.sig);
  const h = Report.causeOf(R, d.id);
  return (
    (l
      ? `<p class="upl">${esc(tr(l.k === 's' ? 'rc.aft' : l.c === 2 && !h.tie ? 'rc.of' : 'rc.may'))} <button class="lk" data-d="${l.a}">${esc(ttl(l.a))}</button></p>`
      : '') +
    (h
      ? `<details class="hy upl"><summary>${esc(tr(!l ? 'hy.ruled' : l.k === 's' ? 'hy.step' : 'hy.why'))}</summary>${whyCause(h)}</details>`
      : '') +
    (a ? `<p class="atts">${a}</p>` : '')
  );
};
/** The letters found in the headers, covered until a click: they may be a password. */
function hiddenText(d) {
  if (!d.hid) return '';
  const on = bared === d;
  const { s, raw } = d.hid;
  const line = (k, v) => `<p class="mut">${esc(tr(k))}</p><pre class="hdt">${esc(v)}</pre>`;
  return `<section class="hdn"><h3>${esc(tr('hd.t'))}</h3>${on ? line(d.p.how && !d.p.shut ? 'hd.s' : 'hd.raw', s) + (s === raw || d.p.shut ? '' : line('hd.raw', raw)) : `<span class="pwl" aria-label="${esc(tr('cr.cov'))}">${DOTS}</span>`} <button class="lk" data-hd aria-pressed="${on}">${esc(tr(on ? 'cr.hide' : 'cr.show'))}</button><p class="hint">${esc(tr('hd.care'))}</p></section>`;
}
function caseCard() {
  const d = R.D[sel];
  if (bared !== d) bared = null;
  if (!d) {
    $('dc').innerHTML = '';
    return;
  }
  const s = Engine.SIG[d.sig];
  const x = Engine.txt(d, true);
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
  const a = Engine.least(tt);
  const b = Engine.most(tt);
  const L0 = listed();
  const at = L0.indexOf(sel);
  const host = hostOf(d);
  const tree = R.rca.trees.find((t) => t.ids.includes(d.id));
  const inc = R.incidents.list.findIndex((e) => e.obs.some((o) => o.d === d.id));
  const part = Report.limits(R).length || R.sigs.some((z) => z.id === d.sig && z.part);
  const steps = (k, X) => `<h3>${esc(tr(k))}</h3><ol>${X.map((t) => `<li>${rich(t)}</li>`).join('')}</ol>`;
  const box = (k, t, h) =>
    `<details class="bmo" data-part="${k}" ${dOpen.has(k) ? 'open' : ''}><summary>${esc(tr(t))}</summary>${h}</details>`;
  const proof = [
    d.proof.k !== 'start' && d.proof.n && tr('bd.pk', { n: d.proof.n }),
    d.convs.size && tr('bd.cv', { n: d.convs.size }),
  ].filter(Boolean);
  $('dc').className = 'pan ' + GRP[grpOf(d)];
  $('dc').innerHTML =
    `<button id="dbk">${esc(tr('d.back'))}</button><div id="dck"><p class="bcr">${esc(tr('bd.sel'))}</p>${at >= 0 && L0.length > 1 ? `<span class="pn"><button data-go="${L0[at - 1] ?? ''}" ${at ? '' : 'disabled'} aria-label="${esc(tr('d.prev'))}" title="${esc(tr('d.prev'))}">←</button>${at + 1} / ${L0.length}<button data-go="${L0[at + 1] ?? ''}" ${at < L0.length - 1 ? '' : 'disabled'} aria-label="${esc(tr('d.nextc'))}" title="${esc(tr('d.nextc'))}">→</button></span>` : ''}</div>
<p class="tgs">${tag('c', tr('ty.' + s.type))}${tag(d.basis === 'deduced' ? 'n' : '', tr('bd.b.' + d.basis))}</p>
<h2 class="h">${esc(sigName(d))}</h2><p class="at">${esc([host, sec(a) + (b - a > 1 ? ' – ' + sec(b) : '')].filter(Boolean).join(' · '))}</p>
<div class="bnt note"><p><b>${esc(Engine.txt(d).t)}</b></p><p class="w">${x.w}</p><p>${esc(tr('ty.' + s.type + '.d'))}</p></div>
${d.known ? `<p class="bnt">${esc(x.dn.at(-1))}. <button class="lk" data-kn="">${esc(tr('kn.see'))}</button></p>` : ''}${hiddenText(d)}${x.x.length ? `<section class="nx"><h3>${esc(tr('bd.verify'))}</h3>${x.x.map((t) => `<p>${rich(esc(t), 1)}</p>`).join('')}</section>` : ''}
<dl class="bkv">${proof.length ? kv('bd.ev', `<button class="lk" data-open="ev">${esc(proof.join(' · '))}</button>`) : ''}${cl.length && !cl.includes(host) ? kv('d.who', esc(cl[0]) + (cl.length > 1 ? ` <small>${esc(tr('d.more', { n: cl.length - 1 }))}</small>` : '')) : ''}${inc < 0 ? '' : kv('bd.inc', `<button class="lk" data-ins="${inc}">${esc(Report.startTitle(R, { k: 'incident', i: inc }))}</button>`)}${kv('bd.in', esc(tr(d.conf).split(':')[0] + ', ' + tr('bd.i.' + d.basis)))}${kv('bd.cov', part ? `<button class="lk" data-evq>${esc(tr('bd.lim'))}</button>` : esc(tr('bd.nolim')))}</dl>
<div class="acts">${bs.refs.length ? `<button class="pri" data-pk="${bs.refs[0].i}">${esc(tr('bd.open'))}</button>` : ''}<button data-star></button>${tree ? `<button data-rc="${tree.root}">${esc(tr('dv.root'))}</button>` : ''}${d.convs.size ? `<button data-see>${esc(tr('x.see'))}</button>` : ''}</div>
${box(
  'more',
  'bd.more',
  `${upLink(d)}${x.c.length ? `<section>${steps('d.cause', x.c)}${x.c.length > 1 && s.step < 6 ? `<p class="hint">${esc(tr('d.caused'))}</p>` : ''}</section>` : ''}
<section><h3>${esc(tr('d.plain'))}</h3><p>${esc(L.x[ln])}</p></section>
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
}`,
)}
${box(
  'ev',
  'dc.ev',
  `${sn ? `<section class="vs">${exp && !/oc"/.test(sn) ? `<div><h3>${esc(tr('d.exp'))}</h3><div class="hd"><span>${esc(tr('tr.cl'))}</span><span>${esc(tr('cv.server'))}</span></div>${exp}</div>` : ''}<div ${exp && !/oc"/.test(sn) ? '' : 'style="grid-column:1/-1"'}>${sn}</div></section>` : ''}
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
<section><h3>${esc(tr('d.sure'))}</h3><p>${esc(tr(d.conf))}</p><p>${esc(bs.name)}. ${esc(Report.big(bs.why))}</p>${x.up.length || x.dn.length ? `<ul class="cf">${x.up.map((t) => `<li class="ok">${esc(t)}</li>`).join('')}${x.dn.map((t) => `<li class="warn">${esc(t)}</li>`).join('')}</ul>` : ''}</section>
<section><h3>${esc(tr('d.ws'))}</h3><div class="wf"><code>${esc(d.ws)}</code><button data-ws>${esc(tr('x.copy'))}</button>${d.convs.size && R.cap.files.length ? `<button data-xp>${esc(tr('xp.case'))}</button>` : ''}</div></section>`,
)}
<footer>${s.type === 'behave' && !d.known && d.p.cl0 ? `<button class="lk" data-kn="${esc(d.p.cl0)}" data-sig="${d.sig}">${esc(tr('kn.mine'))}</button>` : ''}<a class="lk" target="_blank" rel="noopener" href="${REPO}/issues/new?template=wrong-diagnosis.yml&signature=${d.sig}&version=${VERSION}&title=${encodeURIComponent('[' + d.sig + '] ')}">${esc(tr('b.wrong'))}</a><p class="hint">${esc(tr('b.wrongd'))}</p></footer>`;
  for (const x of $('dc').querySelectorAll('.bmo')) {
    x.ontoggle = () => dOpen[x.open ? 'add' : 'delete'](x.dataset.part);
  }
  starred();
}
// whether the open case is among the marked evidence, which also changes in the timeline and in the reports
function starred() {
  const b = $('dc').querySelector('[data-star]');
  if (!b) return;
  const on = !!K && !!mark(dKey(R.D[sel])).star;
  b.setAttribute('aria-pressed', on);
  b.textContent = tr(on ? 'bd.added' : 'bd.add');
}
function findings() {
  verdict();
  caseList();
  caseCard();
}
function openCase(i, scroll = true) {
  sel = +i;
  if (!inCut(R.D[sel])) {
    dGrp = '';
    dQ = $('dq').value = '';
    dNotes = dNotes || R.D[sel].sev === 'info';
  }
  dV = 'cases';
  pageOfCase();
  views();
  findings();
  const c = document.querySelector('.ci[aria-current]');
  const l = $('dl');
  if (c && l.scrollHeight > l.clientHeight) {
    const y = c.getBoundingClientRect();
    const z = l.getBoundingClientRect();
    if (y.top < z.top) l.scrollTop -= z.top - y.top + 8;
    else if (y.bottom > z.bottom) l.scrollTop += y.bottom - z.bottom + 8;
  }
  if (scroll) $('dc').scrollIntoView({ block: 'start', behavior: RM ? 'auto' : 'smooth' });
}
// a number at the top, a button of the list or a search: only its cases, starting from the first one
function cutTo(g) {
  dGrp = g;
  dV = 'cases';
  views();
  caseList();
  const L = listed();
  if (L.length && !L.includes(sel)) sel = L[0];
  pageOfCase();
  findings();
}
// the parts of the screen: the cases, the root causes and the performance
function part(v) {
  dV = v;
  views();
  verdict();
}
$('dvn').onclick = (e) => {
  const b = e.target.closest('[data-g]');
  if (!b) return;
  if (b.dataset.g === 'rc') part(dV === 'root' ? 'cases' : 'root');
  else cutTo(dV === 'cases' && dGrp === b.dataset.g ? '' : b.dataset.g);
};
$('dtb').onclick = (e) => {
  const b = e.target.closest('[data-v]');
  if (!b) return;
  part(b.dataset.v);
  const x = $('dtb').querySelector('button');
  if (x) x.focus({ preventScroll: true });
};
$('dlh').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) cutTo(b.id === 'dfx' ? '' : b.dataset.f);
};
$('dq').oninput = () => {
  dQ = $('dq').value.trim().toLowerCase();
  cutTo(dGrp);
};
$('dl').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  if (b.dataset.page) {
    dPage = +b.dataset.page;
    caseList();
    $('dl').scrollTop = 0;
    const x = $('dl').querySelector('.ci');
    if (x) x.focus({ preventScroll: innerWidth > 1000 });
  } else if (b.dataset.notes !== undefined) {
    dNotes = true;
    const n = $('dl').querySelectorAll('.ci').length;
    caseList();
    const x = $('dl').querySelectorAll('.ci')[n];
    if (x) x.focus();
  } else if (b.dataset.d) openCase(b.dataset.d, innerWidth <= 1000);
};
$('dc').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  const d = R.D[sel];
  if (b.id === 'dbk') $('dlb').scrollIntoView();
  else if (b.dataset.open) {
    const x = $('dc').querySelector(`[data-part="${b.dataset.open}"]`);
    x.open = true;
    x.scrollIntoView({ block: 'nearest', behavior: RM ? 'auto' : 'smooth' });
  } else if (b.dataset.go !== undefined) {
    const up = b === b.parentNode.firstChild;
    openCase(b.dataset.go, false);
    const B = $('dc').querySelectorAll('.pn button');
    const x = B[up ? 0 : 1];
    if (x) (x.disabled ? B[up ? 1 : 0] : x).focus({ preventScroll: true });
  } else if (b.dataset.star !== undefined) {
    const on = !mark(dKey(d)).star;
    const t = Engine.txt(d).t;
    setMark(dKey(d), { star: on ? 1 : 0 }, d.t, t);
    log(on ? 'lg.star' : 'lg.unstar', { x: t });
    security();
  } else if (b.dataset.hd !== undefined) {
    bared = bared === d ? null : d;
    if (bared) log('lg.hdseen', { x: Engine.txt(d).t });
    caseCard();
    $('dc').querySelector('[data-hd]').focus({ preventScroll: true });
  } else if (b.dataset.ins) openIncident(+b.dataset.ins);
  else if (b.dataset.rc) {
    part('root');
    const x = $('rcl').querySelector(`[data-root="${b.dataset.rc}"]`);
    if (x) x.scrollIntoView({ block: 'start', behavior: RM ? 'auto' : 'smooth' });
  } else if (b.dataset.evq !== undefined) {
    go('reports');
    $('evq').scrollIntoView();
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
  dGrp = '';
  dQ = $('dq').value = '';
  dNotes = false;
  dOpen = new Set();
  dV = 'cases';
  sgC = sgS = sgI = '';
  sgMore = new Map();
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
  if (t === 'security' && R && !scW) security();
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
let sgS = ''; // hit, clear, na or part: only these
let sgC = ''; // only this group
let sgI = ''; // the open rule
const SO = { crit: 0, warn: 1, info: 2 };
const sigSev = (s) => s.hits.map((i) => R.D[i].sev).sort((a, b) => SO[a] - SO[b])[0] || 'info';
const needs = (s) =>
  s.state !== 'na' ? '' : s.why ? tr(s.why) : tr('n.' + s.need) ? tr('g1.needs', { x: tr('n.' + s.need) }) : '';
const partWhy = (s) => s.part.map((w) => Report.reason(w).replace(/\.$/, '')).join('. ') + '.';
// how much of what the rule needs this capture shows. It is apart from the result
const cover = (s) => (s.state === 'na' ? 'na' : s.part ? 'part' : s.state === 'hit' ? 'review' : 'full');
const sigTag = (s) =>
  tag(s.state === 'hit' ? { crit: 'fail', warn: 'warn', info: 'n' }[sigSev(s)] : '', tr('bd.t.' + s.state));
const covTag = (s) => tag(cover(s) === 'part' ? 'warn' : '', tr('bd.c.' + cover(s)));
function signatures() {
  if (!R) return;
  const S = R.sigs.map((s) => ({ ...s, x: I18N.sig(s.id) }));
  const q = $('sgq').value.trim().toLowerCase();
  const is = (s, k) => (k === 'part' ? !!s.part : s.state === k);
  const n = (k) => S.filter((s) => is(s, k)).length;
  if (sgC && !S.some((s) => s.cat === sgC)) sgC = '';
  if (sgS && !n(sgS)) sgS = '';
  const text = (s) =>
    [s.x.n, s.x.look, tr('c.' + s.cat), tr('ty.' + s.type), s.id, CODES[s.id], ...s.x.c]
      .concat(s.hits.map((i) => Engine.txt(R.D[i]).t))
      .join(' ')
      .toLowerCase();
  $('sgs').textContent = tr('bd.s.d', { n: S.length });
  redraw($('sgb'), 'data-s', () => {
    $('sgb').innerHTML = [
      ['hit', 'warn', 'g1.hit'],
      ['clear', 'plain', 'g1.clear'],
      ['na', 'plain', 'g1.na'],
      ['part', 'warn', 'bd.s.partt'],
    ]
      .map(([k, c, t]) => kpi('data-s', k, c, n(k), tr(t), tr('bd.s.' + k), sgS === k))
      .join('');
  });
  $('sgp').hidden = !n('part');
  $('sgp').textContent = tr('bd.s.note', { n: n('part') });
  $('sgo').setAttribute('aria-pressed', sgS === 'part');
  $('sgo').disabled = !n('part');
  const rank = (s) => (s.state === 'hit' ? SO[sigSev(s)] : s.state === 'clear' ? 3 : 4);
  const V = S.filter((s) => (!sgS || is(s, sgS)) && (!sgC || s.cat === sgC) && (!q || text(s).includes(q))).sort(
    (a, b) => rank(a) - rank(b),
  );
  if (!V.some((s) => s.id === sgI)) sgI = V.length ? V[0].id : '';
  $('sgn').textContent =
    V.length < S.length ? tr('bd.of', { k: V.length, n: S.length }) : tr('bd.total', { n: S.length });
  $('sgx').disabled = !q && !sgS && !sgC;
  redraw($('sgl'), 'data-r', () => {
    $('sgl').innerHTML = V.length
      ? `<table><thead><tr><th>${esc(tr('bd.s.det'))}</th><th>${esc(tr('bd.s.st'))}</th><th>${esc(tr('bd.cov'))}</th></tr></thead><tbody>${V.map((s) => `<tr ${s.id === sgI ? 'class="on"' : ''}><td><button data-r="${s.id}" ${s.id === sgI ? 'aria-current="true"' : ''}>${esc(s.x.n)}</button></td><td>${sigTag(s)}</td><td>${covTag(s)}</td></tr>`).join('')}</tbody></table>`
      : `<p class="mut none">${esc(tr('g1.none'))}</p>`;
  });
  rule(S.find((s) => s.id === sgI));
}
// how many findings of each signature are drawn. The person asks for more
let sgMore = new Map();
const SGN = 50;
function rule(s) {
  $('sgd').hidden = !s;
  if (!s) return;
  const D = s.hits.map((i) => R.D[i]);
  const max = sgMore.get(s.id) || SGN;
  const cs = new Set(D.flatMap((d) => [...d.convs]));
  const frames = D.reduce((a, d) => a + (d.proof.k === 'start' ? 0 : d.proof.n), 0);
  const seenIn = [frames && tr('bd.pk', { n: frames }), cs.size && tr('bd.cv', { n: cs.size })].filter(Boolean);
  const say =
    s.state === 'na' ? needs(s) || tr('bd.s.na') : s.state === 'clear' ? tr('bd.s.clear') : tr('ty.' + s.type + '.d');
  $('sgd').innerHTML =
    `<button id="sgk">${esc(tr('bd.s.back'))}</button><p class="bcr">${esc(tr('bd.s.rule'))}</p><p class="tgs">${tag('', CODES[s.id] || s.id)}</p><h2 class="h">${esc(s.x.n)}</h2><p>${esc(s.x.look)}</p>
<dl class="bkv">${kv('bd.s.group', `<button class="lk" data-c="${s.cat}">${esc(tr('c.' + s.cat))}</button>`)}${kv('bd.s.out', sigTag(s))}${kv('bd.cov', covTag(s))}${seenIn.length ? kv('bd.ev', esc(seenIn.join(' · '))) : ''}${kv('bd.in', esc(say))}</dl>${s.part ? `<p class="bnt">${esc(partWhy(s))} <button class="lk" data-evq>${esc(tr('q.go'))}</button></p>` : ''}
${cs.size ? `<div class="acts"><button class="pri" data-see>${esc(tr('bd.s.see'))}</button></div>` : ''}
${
  D.length
    ? `<section><h3>${esc(tr('bd.s.where'))}</h3>${D.slice(0, max)
        .map((d) => `<p><button class="lk" data-dx="${d.id}">${esc(Engine.txt(d).t)}</button></p>`)
        .join(
          '',
        )}${D.length > max ? `<div class="sh"><p class="mut">${esc(tr('d.page', { a: 1, b: max, n: D.length }))}</p><button data-sgn="${s.id}">${esc(tr('x.more'))}</button></div>` : ''}</section>`
    : ''
}${s.caps.map((c) => `<section><p>${esc(I18N.fmt(s.x.t, c.p))}</p><p class="mut">${esc(I18N.fmt(s.x.w, c.p))}</p></section>`).join('')}`;
}
const sgSet = (k) => {
  sgS = k;
  signatures();
};
$('sgb').onclick = (e) => {
  const b = e.target.closest('button');
  if (b) sgSet(sgS === b.dataset.s ? '' : b.dataset.s);
};
$('sgo').onclick = () => sgSet(sgS === 'part' ? '' : 'part');
$('sgq').oninput = () => signatures();
$('sgx').onclick = () => {
  $('sgq').value = sgC = '';
  sgSet('');
  $('sgq').focus();
};
$('sgr').onclick = () => {
  $('rudt').open = true;
  $('ru').scrollIntoView({ behavior: RM ? 'auto' : 'smooth', block: 'start' });
  $('rux').focus({ preventScroll: true });
};
$('sgl').onclick = (e) => {
  const b = e.target.closest('tr') && e.target.closest('tr').querySelector('[data-r]');
  if (!b) return;
  sgI = b.dataset.r;
  redraw($('sgl'), 'data-r', () => {
    for (const x of $('sgl').querySelectorAll('[data-r]')) {
      const on = x === b;
      x.closest('tr').className = on ? 'on' : '';
      if (on) x.setAttribute('aria-current', 'true');
      else x.removeAttribute('aria-current');
    }
  });
  const s = R.sigs.find((s) => s.id === sgI);
  rule({ ...s, x: I18N.sig(s.id) });
  if (innerWidth <= 1000) $('sgd').scrollIntoView({ block: 'start', behavior: RM ? 'auto' : 'smooth' });
};
$('sgd').onclick = (e) => {
  const b = e.target.closest('button');
  if (!b) return;
  const D = R.sigs.find((s) => s.id === sgI).hits.map((i) => R.D[i]);
  if (b.id === 'sgk') $('sg').scrollIntoView();
  else if (b.dataset.evq !== undefined) {
    go('reports');
    $('evq').scrollIntoView();
  } else if (b.dataset.c) {
    sgC = b.dataset.c;
    sgS = $('sgq').value = '';
    signatures();
  } else if (b.dataset.sgn) {
    sgMore.set(b.dataset.sgn, (sgMore.get(b.dataset.sgn) || SGN) + 200);
    signatures();
  } else if (b.dataset.see !== undefined) {
    const n = I18N.sig(sgI).n;
    setFocus(() => n, new Set(D.flatMap((d) => [...d.convs])), Engine.least(D.map((d) => d.t)));
  } else {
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
// the two captures at the top, in both kinds of comparison
function slots() {
  slotNames();
  for (const [c, x] of [
    [cA, 'a'],
    [cB, 'b'],
  ]) {
    $(x + 'N').textContent = c ? c.name : tr('m.none');
    $(x + 'M').textContent = c ? tr('m.q', { n: c.R.stats.n, c: c.R.C.length, d: c.R.stats.dur }) : tr('m.drop');
    $('s' + x.toUpperCase()).className = 'slot pan' + (c ? ' full' : '');
    $(x + 'P').className = c ? '' : 'pri';
  }
  slotKeep();
  $('csw').disabled = !cA || !cB || !!cA.R.base;
  $('cexb').hidden = !!(cA && cB);
}
const pick = (s) => {
  if (jobs[s]) return;
  $(s === 'A' ? 'aP' : 'bP').textContent = tr((s === 'A' ? cA : cB) ? 'bd.m.rep' : 'm.pick', { x: s });
};
function compareView() {
  slots();
  if (cMode === 'pt') return pointView();
  $('ptr').hidden = true;
  const demo = cA && cB && cA.demo && cB.demo;
  if (!cA || !cB) {
    cmp = null;
    $('cres').hidden = true;
    $('bC').textContent = '';
    return;
  }
  if (!cmp || cmp.ra !== cA.R || cmp.rb !== cB.R || cmp.map !== CRIT.map.join()) {
    cmp = Engine.compare(cA.R, cB.R, null, Engine.mapOf(CRIT.map));
    cmp.map = CRIT.map.join();
    cmpNo++;
    valid = null;
  }
  $('cres').hidden = false;
  const br = cmp.n.broke + cmp.n.newfail;
  validView();
  $('bC').textContent = demo ? '' : br || '';
  $('bC').className = br ? 'hot' : '';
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
$('val').onclick = (e) => {
  const b = e.target.closest('button') || (e.target.closest('tr.go') || e.target).querySelector('[data-v]');
  if (!b) return;
  if (b.dataset.v) {
    vI = vI === b.dataset.v ? '' : b.dataset.v;
    return changed();
  }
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
      $('vab').querySelector('p').textContent +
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
    pick(s);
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
