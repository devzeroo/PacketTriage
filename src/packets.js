/* ---------- packets kept in detail ----------
     One object for each packet costs about 1 kB, and a browser gives a page about 4 GB for objects: 6 million packets would not fit.
     Here each field is a column of numbers, outside that limit, at about 80 bytes for each packet. Text is kept once and pointed at.
     at(n) returns a small object that reads and writes the columns, so the rest of the code sees a packet as before. */
const COL = {
  i: Uint32Array,
  t: Float64Array,
  len: Uint32Array,
  h: Uint32Array,
  src: Uint32Array,
  dst: Uint32Array,
  sm: Uint32Array,
  dm: Uint32Array,
  sp: Uint16Array,
  dp: Uint16Array,
  seq: Uint32Array,
  ack: Uint32Array,
  win: Int32Array,
  pl: Int32Array,
  id: Uint16Array,
  fl: Uint8Array,
  ttl: Uint8Array,
  pn: Uint8Array,
  proto: Uint8Array,
  ev: Uint8Array,
  dir: Uint8Array,
  c: Uint32Array,
  app: Uint32Array,
};
// columns that few captures need: made when the first value arrives. They hold the value plus one, and zero is "not there", except th, which has its bit
const LAZY = {
  vlan: Uint16Array,
  vni: Uint32Array,
  ts: Uint32Array,
  td: Uint32Array,
  et: Uint32Array,
  rs: Uint32Array,
  opt: Uint32Array,
  th: Float64Array,
  dscp: Uint8Array,
  hx: Uint32Array,
};
// bits of h: what is true of the packet, and which numbers it has (a zero is not the same as nothing)
const BIT = { ce: 1, bad: 2, frag: 4, al: 8, l2: 16, v6: 32, tf: 64, noseq: 128, fast: 256 };
const HAS = {
  sp: 1 << 12,
  dp: 1 << 13,
  seq: 1 << 14,
  ack: 1 << 15,
  win: 1 << 16,
  pl: 1 << 17,
  id: 1 << 18,
  fl: 1 << 19,
  ttl: 1 << 20,
  pn: 1 << 21,
  th: 1 << 22,
};
const PROTO = ['', 'TCP', 'UDP', 'ICMP', 'ARP', 'Other'];
const SYNOPT = ['mss', 'ws', 'sack', 'hopt', 'oo'];
const RARE = ['more', 'cert', 'f6', 'q2'];
const TEXT = ['src', 'dst', 'sm', 'dm'];
const TEXT2 = ['ts', 'td'];
const PLUS = ['vlan', 'vni', 'et', 'rs', 'dscp', 'hx'];
const PKEYS = [
  'i',
  't',
  'len',
  ...TEXT,
  'proto',
  ...Object.keys(HAS),
  ...Object.keys(BIT),
  ...PLUS,
  ...TEXT2,
  ...SYNOPT,
  ...RARE,
  'app',
  'ev',
  'dir',
  'c',
];

class Packet {
  constructor(s, n) {
    this.s = s;
    this.n = n;
  }
  get i() {
    return this.s.i[this.n];
  }
  get t() {
    return this.s.t[this.n];
  }
  get len() {
    return this.s.len[this.n];
  }
  get src() {
    return this.s.str[this.s.src[this.n]];
  }
  get dst() {
    return this.s.str[this.s.dst[this.n]];
  }
  get sm() {
    return this.s.str[this.s.sm[this.n]];
  }
  get dm() {
    return this.s.str[this.s.dm[this.n]];
  }
  get sp() {
    return this.s.h[this.n] & 4096 ? this.s.sp[this.n] : undefined;
  }
  get dp() {
    return this.s.h[this.n] & 8192 ? this.s.dp[this.n] : undefined;
  }
  get seq() {
    return this.s.h[this.n] & 16384 ? this.s.seq[this.n] : undefined;
  }
  get ack() {
    return this.s.h[this.n] & 32768 ? this.s.ack[this.n] : undefined;
  }
  get win() {
    return this.s.h[this.n] & 65536 ? this.s.win[this.n] : undefined;
  }
  get pl() {
    return this.s.h[this.n] & 131072 ? this.s.pl[this.n] : undefined;
  }
  get id() {
    return this.s.h[this.n] & 262144 ? this.s.id[this.n] : undefined;
  }
  get fl() {
    return this.s.h[this.n] & 524288 ? this.s.fl[this.n] : undefined;
  }
  get ttl() {
    return this.s.h[this.n] & 1048576 ? this.s.ttl[this.n] : undefined;
  }
  get pn() {
    return this.s.h[this.n] & 2097152 ? this.s.pn[this.n] : undefined;
  }
  get ce() {
    return this.s.h[this.n] & 1 ? 1 : undefined;
  }
  get bad() {
    return this.s.h[this.n] & 2 ? 1 : undefined;
  }
  get frag() {
    return this.s.h[this.n] & 4 ? 1 : undefined;
  }
  get al() {
    return this.s.h[this.n] & 8 ? 1 : undefined;
  }
  get l2() {
    return this.s.h[this.n] & 16 ? 1 : undefined;
  }
  get v6() {
    return this.s.h[this.n] & 32 ? 1 : undefined;
  }
  get tf() {
    return this.s.h[this.n] & 64 ? 1 : undefined;
  }
  get noseq() {
    return this.s.h[this.n] & 128 ? 1 : undefined;
  }
  get fast() {
    return this.s.h[this.n] & 256 ? 1 : undefined;
  }
  get vlan() {
    const a = this.s.vlan;
    return a && a[this.n] ? a[this.n] - 1 : undefined;
  }
  get vni() {
    const a = this.s.vni;
    return a && a[this.n] ? a[this.n] - 1 : undefined;
  }
  get dscp() {
    const a = this.s.dscp;
    return a && a[this.n] ? a[this.n] - 1 : undefined;
  }
  get hx() {
    const a = this.s.hx;
    return a && a[this.n] ? a[this.n] - 1 : undefined;
  }
  get et() {
    const a = this.s.et;
    return a && a[this.n] ? a[this.n] - 1 : undefined;
  }
  get rs() {
    const a = this.s.rs;
    return a && a[this.n] ? a[this.n] - 1 : undefined;
  }
  get ts() {
    const a = this.s.ts;
    return a && a[this.n] ? this.s.str[a[this.n] - 1] : undefined;
  }
  get td() {
    const a = this.s.td;
    return a && a[this.n] ? this.s.str[a[this.n] - 1] : undefined;
  }
  get mss() {
    const a = this.s.opt;
    return a && a[this.n] ? this.s.opts[a[this.n] - 1].mss : undefined;
  }
  get ws() {
    const a = this.s.opt;
    return a && a[this.n] ? this.s.opts[a[this.n] - 1].ws : undefined;
  }
  get sack() {
    const a = this.s.opt;
    return a && a[this.n] ? this.s.opts[a[this.n] - 1].sack : undefined;
  }
  get hopt() {
    const a = this.s.opt;
    return a && a[this.n] ? this.s.opts[a[this.n] - 1].hopt : undefined;
  }
  get oo() {
    const a = this.s.opt;
    return a && a[this.n] ? this.s.opts[a[this.n] - 1].oo : undefined;
  }
  get more() {
    const m = this.s.rare;
    if (!m.size) return undefined;
    const x = m.get(this.n);
    return x && x.more;
  }
  get cert() {
    const m = this.s.rare;
    if (!m.size) return undefined;
    const x = m.get(this.n);
    return x && x.cert;
  }
  get f6() {
    const m = this.s.rare;
    if (!m.size) return undefined;
    const x = m.get(this.n);
    return x && x.f6;
  }
  get q2() {
    const m = this.s.rare;
    if (!m.size) return undefined;
    const x = m.get(this.n);
    return x && x.q2;
  }
  get proto() {
    return PROTO[this.s.proto[this.n]] || undefined;
  }
  get app() {
    const k = this.s.app[this.n];
    return k ? this.s.apps[k] : undefined;
  }
  get ev() {
    const k = this.s.ev[this.n];
    return k ? this.s.evs[k] : undefined;
  }
  get dir() {
    const k = this.s.dir[this.n];
    return k ? k - 1 : undefined;
  }
  get c() {
    const k = this.s.c[this.n];
    return k ? k - 1 : undefined;
  }
  get th() {
    return this.s.h[this.n] & 4194304 ? this.s.th[this.n] : undefined;
  }
  // what the readers of streams and the analysis find out later
  set app(v) {
    const s = this.s;
    const k = s.app[this.n];
    if (k && !s.apps[k].g && !v.g) s.apps[k] = v;
    else s.app[this.n] = s.appOf(v);
  }
  set more(v) {
    this.s.less(this.n).more = v;
  }
  set cert(v) {
    this.s.less(this.n).cert = v;
  }
  set rs(v) {
    this.s.lazy('rs')[this.n] = v + 1;
  }
  set seq(v) {
    this.s.seq[this.n] = v;
  }
  set ev(v) {
    this.s.ev[this.n] = this.s.evOf(v);
  }
  set dir(v) {
    this.s.dir[this.n] = v + 1;
  }
  set c(v) {
    this.s.c[this.n] = v + 1;
  }
  set fast(v) {
    if (v) this.s.h[this.n] |= 256;
  }
  set th(v) {
    this.s.lazy('th')[this.n] = v;
    this.s.h[this.n] |= 4194304;
  }
  toJSON() {
    const o = {};
    for (const k of PKEYS) {
      const v = this[k];
      if (v !== undefined) o[k] = v;
    }
    return o;
  }
}

// The packets of a capture, used as a list: length, at(n), for...of, map, filter, some, slice and reduce
class Packets {
  // every column by its name: when a loop makes this many of them, V8 keeps the object as a dictionary, and reading a packet takes a third more time
  i = null;
  t = null;
  len = null;
  h = null;
  src = null;
  dst = null;
  sm = null;
  dm = null;
  sp = null;
  dp = null;
  seq = null;
  ack = null;
  win = null;
  pl = null;
  id = null;
  fl = null;
  ttl = null;
  pn = null;
  proto = null;
  ev = null;
  dir = null;
  c = null;
  app = null;
  vlan = null;
  vni = null;
  ts = null;
  td = null;
  et = null;
  rs = null;
  opt = null;
  th = null;
  dscp = null;
  hx = null;
  constructor() {
    this.length = 0;
    this.room = 0;
    this.str = [undefined];
    this.ids = new Map();
    this.apps = [undefined];
    this.kinds = new Map();
    this.evs = [undefined];
    this.opts = [];
    this.optIds = new Map();
    this.rare = new Map();
  }
  // makes room for one more; false when the browser has no memory left
  fits() {
    if (this.length < this.room) return true;
    const n = Math.max(1024, Math.ceil(this.room * 1.5));
    try {
      for (const k in COL) {
        const b = new COL[k](n);
        if (this[k]) b.set(this[k]);
        this[k] = b;
      }
      for (const k in LAZY) {
        if (this[k]) {
          const b = new LAZY[k](n);
          b.set(this[k]);
          this[k] = b;
        }
      }
    } catch (e) {
      if (e instanceof RangeError) return false;
      throw e;
    }
    this.room = n;
    return true;
  }
  lazy(k) {
    return this[k] || (this[k] = new LAZY[k](this.room));
  }
  less(n) {
    let x = this.rare.get(n);
    if (!x) this.rare.set(n, (x = {}));
    return x;
  }
  text(s) {
    if (s === undefined) return 0;
    let k = this.ids.get(s);
    if (k === undefined) {
      this.ids.set(s, (k = this.str.length));
      this.str.push(s);
    }
    return k;
  }
  appOf(a) {
    if (!a) return 0;
    if (!a.g) {
      this.apps.push(a);
      return this.apps.length - 1;
    }
    let k = this.kinds.get(a);
    if (!k) {
      this.kinds.set(a, (k = this.apps.length));
      this.apps.push(a);
    }
    return k;
  } // a.g: one object shared by every packet of that kind
  evOf(v) {
    let k = this.evs.indexOf(v, 1);
    if (k < 0) k = this.evs.push(v) - 1;
    return k;
  }
  push(p) {
    if (!this.fits()) return null;
    const n = this.length++;
    let h = 0;
    this.i[n] = p.i;
    this.t[n] = p.t;
    this.len[n] = p.len;
    this.src[n] = this.text(p.src);
    this.dst[n] = this.text(p.dst);
    this.sm[n] = this.text(p.sm);
    this.dm[n] = this.text(p.dm);
    this.proto[n] = Math.max(0, PROTO.indexOf(p.proto));
    if (p.pn !== undefined) {
      h |= HAS.pn;
      this.pn[n] = p.pn;
    }
    if (p.ttl !== undefined) {
      h |= HAS.ttl;
      this.ttl[n] = p.ttl;
    }
    if (p.id !== undefined) {
      h |= HAS.id;
      this.id[n] = p.id;
    }
    if (p.pl !== undefined) {
      h |= HAS.pl;
      this.pl[n] = p.pl;
    }
    if (p.sp !== undefined) {
      h |= HAS.sp | HAS.dp;
      this.sp[n] = p.sp;
      this.dp[n] = p.dp;
    }
    if (p.fl !== undefined) {
      h |= HAS.fl | HAS.seq | HAS.ack | HAS.win;
      this.fl[n] = p.fl;
      this.seq[n] = p.seq;
      this.ack[n] = p.ack;
      this.win[n] = p.win;
    }
    if (p.ce) h |= 1;
    if (p.bad) h |= 2;
    if (p.frag) h |= 4;
    if (p.al) h |= 8;
    if (p.l2) h |= 16;
    if (p.v6) h |= 32;
    if (p.tf) h |= 64;
    if (p.noseq) h |= 128;
    this.h[n] = h;
    if (p.app) this.app[n] = this.appOf(p.app);
    for (const k of PLUS) if (p[k] !== undefined) this.lazy(k)[n] = p[k] + 1;
    for (const k of TEXT2) if (p[k] !== undefined) this.lazy(k)[n] = this.text(p[k]) + 1;
    if (p.oo !== undefined) {
      const k = p.oo + '|' + p.mss + '|' + p.ws + '|' + p.sack + '|' + p.hopt;
      let x = this.optIds.get(k);
      if (x === undefined) {
        this.optIds.set(k, (x = this.opts.length));
        this.opts.push({ mss: p.mss, ws: p.ws, sack: p.sack, hopt: p.hopt, oo: p.oo });
      }
      this.lazy('opt')[n] = x + 1;
    }
    if (p.f6) this.less(n).f6 = p.f6;
    if (p.q2) this.less(n).q2 = p.q2;
    return new Packet(this, n);
  }
  at(n) {
    return n >= 0 && n < this.length ? new Packet(this, n) : undefined;
  }
  *[Symbol.iterator]() {
    for (let n = 0; n < this.length; n++) yield new Packet(this, n);
  }
  map(f) {
    const o = [];
    for (let n = 0; n < this.length; n++) o.push(f(new Packet(this, n), n));
    return o;
  }
  filter(f) {
    const o = [];
    for (let n = 0; n < this.length; n++) {
      const p = new Packet(this, n);
      if (f(p, n)) o.push(p);
    }
    return o;
  }
  some(f) {
    for (let n = 0; n < this.length; n++) if (f(new Packet(this, n), n)) return true;
    return false;
  }
  slice(a = 0, b = this.length) {
    const o = [];
    for (let n = a; n < Math.min(b, this.length); n++) o.push(new Packet(this, n));
    return o;
  }
  get bytes() {
    let s = 0;
    for (let n = 0; n < this.length; n++) s += this.len[n];
    return s;
  }
  // keeps the packets of this list of places, in this order
  pick(L) {
    for (const K of [COL, LAZY]) {
      for (const k in K) {
        const a = this[k];
        if (!a) continue;
        const b = new K[k](this.room);
        for (let n = 0; n < L.length; n++) b[n] = a[L[n]];
        this[k] = b;
      }
    }
    if (this.rare.size) {
      const m = new Map();
      for (let n = 0; n < L.length; n++) {
        const x = this.rare.get(L[n]);
        if (x) m.set(n, x);
      }
      this.rare = m;
    }
    this.length = L.length;
  }
  // in the order of time; packets of the same instant stay in the order of the file
  order() {
    const { t, i, length: N } = this;
    let n = 1;
    while (n < N && t[n] >= t[n - 1]) n++;
    if (n >= N) return;
    const L = new Array(N);
    for (n = 0; n < N; n++) L[n] = n;
    this.pick(L.sort((a, b) => t[a] - t[b] || i[a] - i[b]));
  }
  shift(z) {
    for (let n = 0; n < this.length; n++) this.t[n] -= z;
  }
}
// Between threads the columns change hands without being copied; what is left goes in pieces
const PSTEP = 20000;
function* sendPackets(P) {
  const cols = {};
  const tr = [];
  for (const K of [COL, LAZY]) {
    for (const k in K) {
      if (P[k]) {
        cols[k] = P[k];
        tr.push(P[k].buffer);
        P[k] = null;
      }
    }
  }
  yield {
    k: 'P',
    cols,
    tr,
    length: P.length,
    room: P.room,
    evs: P.evs,
    opts: P.opts,
    nS: P.str.length,
    nA: P.apps.length,
    nR: P.rare.size,
  };
  P.length = P.room = 0;
  P.ids = null;
  for (const f of ['str', 'apps']) {
    for (let o = 0; o < P[f].length; o += PSTEP) {
      const a = P[f].slice(o, o + PSTEP);
      P[f].fill(undefined, o, o + a.length);
      yield { k: 'P', of: f, a };
    }
  }
  if (P.rare.size) {
    let a = [];
    for (const x of P.rare) {
      a.push(x);
      if (a.length === PSTEP) {
        yield { k: 'P', of: 'rare', a };
        a = [];
      }
    }
    if (a.length) yield { k: 'P', of: 'rare', a };
    P.rare.clear();
  }
}
function takePackets(P, m) {
  if (m.cols) {
    P = new Packets();
    Object.assign(P, m.cols, {
      length: m.length,
      room: m.room,
      evs: m.evs,
      opts: m.opts,
      str: [],
      apps: [],
      want: [m.nS, m.nA, m.nR],
    });
    return P;
  }
  if (m.of === 'rare') for (const [n, x] of m.a) P.rare.set(n, x);
  else for (const x of m.a) P[m.of].push(x);
  return P;
}
const allPackets = (P) => P.str.length >= P.want[0] && P.apps.length >= P.want[1] && P.rare.size >= P.want[2];
