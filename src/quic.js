/* ---------- Boss Mode: QUIC and HTTP/3 ----------
     QUIC carries TLS 1.3 inside its own packets, over UDP. The first packets are closed with keys that come from the network itself, so
     both hellos can always be read; from there on only the key log opens it (RFC 9001). Inside come streams, and in them HTTP/3 (RFC 9114),
     with the headers compressed by QPACK (RFC 9204). As in the rest of Boss Mode, nothing is accepted without its tag. */
const V2 = 0x6b3343cf;
const SALT = (v) =>
  v === 1 || v === 0xff000021 || v === 0xff000022
    ? '38762cf7f55934b34d179ae6a4c80cadccbb7f0a'
    : v === V2
      ? '0dede3def700a6db819381be6e269dcbf9bd2ed9'
      : v >= 0xff00001d && v <= 0xff000020
        ? 'afbfec289993d24c9e9786f19c6111e04390a899'
        : '';
const QWAIT = 64;
const QHOLD = 4 << 20;
const QHOLDN = 4096;
const QHEAD = 262144; // packets that wait for a key, bytes and pieces that wait for a missing one in each stream, largest block of headers
// integer of 1, 2, 4 or 8 bytes at c.o, which moves on. Throws 0 when the bytes end first
function vint(b, c, e) {
  if (c.o >= e) throw 0;
  const n = 1 << (b[c.o] >> 6);
  if (c.o + n > e) throw 0;
  let v = b[c.o++] & 63;
  for (let i = 1; i < n; i++) v = v * 256 + b[c.o++];
  return v;
}

/* keys of one direction. su: cipher suite, sec: secret, v: version */
const qlab = (v, x) => (v === V2 ? 'quicv2 ' : 'quic ') + x;
function qkey(su, sec, v, hp) {
  return sec
    ? {
        su,
        sec,
        v,
        K: { k: expand(su[3], sec, qlab(v, 'key'), su[2]) },
        iv: expand(su[3], sec, qlab(v, 'iv'), 12),
        hp:
          hp ||
          (su[1] === 'cha' ? expand(su[3], sec, qlab(v, 'hp'), 32) : aesKey(expand(su[3], sec, qlab(v, 'hp'), su[2]))),
      }
    : null;
}
const qnext = (k) => qkey(k.su, expand(k.su[3], k.sec, qlab(k.v, 'ku'), HF[k.su[3]][2]), k.v, k.hp); // the key changes on the way, the one of the header does not
function qfirst(v, cid) {
  const s = hmac('sha256', unhex(SALT(v)), cid);
  return ['client in', 'server in'].map((l) => qkey(SUITE[0x1301], expand('sha256', s, l, 32), v));
}
// header of the packet b[s..e) with its number, at p, in the clear. top: largest number already seen
function qhead(k, b, s, p, e, top) {
  if (e - p < 20) return null;
  let m;
  if (k.su[1] === 'cha') m = chacha(k.hp, b.subarray(p + 8, p + 20), le32(b, p + 4), new Uint8Array(5));
  else {
    const x = Int32Array.of(u32(b, p + 4), u32(b, p + 8), u32(b, p + 12), u32(b, p + 16));
    aes(k.hp, x);
    m = [x[0] >>> 24, (x[0] >>> 16) & 255, (x[0] >>> 8) & 255, x[0] & 255, x[1] >>> 24];
  }
  const f = b[s] ^ (m[0] & (b[s] & 128 ? 15 : 31));
  const n = (f & 3) + 1;
  const h = b.slice(s, p + n);
  const w = 256 ** n;
  const want = top + 1;
  h[0] = f;
  let t = 0;
  for (let i = 0; i < n; i++) t = t * 256 + (h[p - s + i] ^= m[1 + i]);
  let no = want - (want % w) + t;
  if (no <= want - w / 2) no += w;
  else if (no > want + w / 2 && no >= w) no -= w;
  return { h, f, w, no, at: p + n };
}
function qopen(k, b, e, x, no) {
  const iv = k.iv.slice();
  for (let i = 11, z = no; i > 3; i--) {
    iv[i] ^= z % 256;
    z = Math.floor(z / 256);
  }
  return (k.su[1] === 'cha' ? chapoly : gcm)(k.K, iv, x.h, b.slice(x.at, e - 16), b.subarray(e - 16, e));
}

/* Q: the two addresses of a conversation. N: the connection, which can move from one pair of addresses to another.
     N.e: its two ends, client and server. Each has what stream.js expects of a flow, to read the handshake with the same code. */
const qpk = () => ({ t: [], b: 0, n: 0, z: 0, m: 0, max: null, wait: [] }); // table of QPACK: entries, how many left it, how many came in, size, capacity, largest capacity allowed, blocks that wait
function qnew(v, dc, pk, x) {
  const o = { s: 'half', v: 0x304, cs: 0, up: 0, dn: 0, ok: 0, bad: 0, q: qver(v), cn: ++BOSS.qn };
  const end = () => ({
    cx: null,
    peer: null,
    quic: 1,
    dec: 1,
    hs: 0,
    hm: null,
    hp: null,
    hn: 0,
    rd: null,
    cl: 0,
    top: [-1, -1, -1],
    seen: [new Set(), new Set(), new Set()],
    crypto: [0, 1, 2].map(() => ({ nx: 0, h: [], hb: 0 })),
    lv: 0,
    st: new Map(),
    done: new Set(),
    qp: qpk(),
    miss: 0,
  });
  const a = end();
  const b = end();
  a.peer = b;
  b.peer = a;
  a.cx = { o };
  a.sp = b.dp = pk.sp;
  a.dp = b.sp = pk.dp;
  BOSS.at.set(pk.i, o);
  return { o, v, dc, net: [], first: new Map(), e: [a, b], K: new Map(), ap: [null, null], rq: new Map(), step: 0 };
}
const qini = (N, v) => {
  let k = N.first.get(v);
  if (!k) N.first.set(v, (k = qfirst(v, unhex(N.dc))));
  return k;
};
const QSEC = [null, ['ce', 'ce'], ['ch', 'sh'], ['c0', 's0']]; // secrets of 0-RTT, handshake and data
function qkeyOf(N, ty, d, v) {
  const i = ty * 2 + d + '/' + v;
  let k = N.K.get(i);
  if (k === undefined) {
    const cx = N.e[0].cx;
    k = cx.k ? qkey(cx.su, cx.k[QSEC[ty][d]], v) : null;
    N.K.set(i, k);
  }
  return k;
}
const qwait = (Q, pk, b, s, e) => {
  if (Q.wait.length < QWAIT && (Q.cx || Q.n <= QWAIT) && BOSS.qw < POOL) {
    Q.wait.push([pk, b.slice(s, e)]);
    BOSS.qw += e - s;
  }
};
const qtake = (Q) => {
  const w = Q.wait;
  Q.wait = [];
  for (const x of w) BOSS.qw -= x[1].length;
  return w;
};

const qnet = (N, pk) => {
  const a = pk.src + ':' + pk.sp;
  const b = pk.dst + ':' + pk.dp;
  N.net.push(a + '>' + b, b + '>' + a);
};
const lean = () => BOSS.cap && BOSS.cap.lean; // lean: files.js is putting the files together
function quic(cap, pk, b, o, end) {
  if (end - o < 21 || !(b[o] & 0xc0)) return;
  const M =
    BOSS.qm ||
    ((BOSS.qn = BOSS.qb = BOSS.qw = 0), (BOSS.cid = new Map()), (BOSS.cidl = new Set()), (BOSS.qm = new Map()));
  const x = pk.src + ':' + pk.sp;
  const y = pk.dst + ':' + pk.dp;
  const k = x < y ? x + '>' + y : y + '>' + x;
  const long = b[o] & 128;
  const v = long ? u32(b, o + 1) : 0;
  let Q = M.get(k);
  if (!Q) {
    const web = pk.app && pk.app.k === 'quic';
    if (long ? !SALT(v) && !web : !web && !BOSS.cid.size) return; // on any port, when the version says that it is QUIC
    let to = null;
    if (!long) for (const l of BOSS.cidl) if (o + 1 + l <= end && (to = BOSS.cid.get(hexs(b, o + 1, l)))) break;
    if (!long && !to && !web) return;
    if (M.size >= FLOWS) {
      let i = 0;
      for (const [z, q] of M) {
        qdrop(q);
        M.delete(z);
        if (++i >= FLOWS / 4) break;
      }
    }
    Q = { a: null, cx: null, o: null, wait: [], n: 0, i: pk.i, no: 0 };
    M.set(k, Q);
    if (to) {
      const N = to[0];
      Q.a = to[1] ? x : y;
      Q.cx = N;
      Q.o = { ...N.o, up: 0, dn: 0, ok: 0, bad: 0 };
      BOSS.at.set(pk.i, Q.o);
      qnet(N, pk);
    }
  } // the client changed its address, and the connection goes on
  Q.n++;
  if (!pk.app && (Q.cx || (long && SALT(v)))) pk.app = parseQUIC(b, o, end);
  let p = o;
  while (p < end && b[p] & 0xc0) p = qpacket(cap, Q, pk, x, b, p, end);
  while (Q.cx && Q.wait.length && Q.at !== Q.cx.step + '/' + Q.cx.o.cn) {
    Q.at = Q.cx.step + '/' + Q.cx.o.cn;
    for (const [q, z] of qtake(Q)) qpacket(cap, Q, q, q.src + ':' + q.sp, z, 0, z.length);
  } // what came before its key
  if (!Q.cx && Q.n === QWAIT) qtake(Q); // the start is not in the capture
  if (BOSS.qb > (lean() ? POOL * 4 : POOL)) {
    for (const q of M.values()) if (q.cx) for (const E of q.cx.e) for (const S of E.st.values()) qsettle(q, q.cx, S);
  }
}
// One packet of the datagram, from s. Answers where the next one starts
function qpacket(cap, Q, pk, x, b, s, end) {
  const f = b[s];
  let N = Q.cx;
  if (!(f & 128)) {
    // data, in a packet with a short header
    if (!N) {
      qwait(Q, pk, b, s, end);
      return end;
    }
    const d = x === Q.a ? 0 : 1;
    const l = N.e[1 - d].cl;
    if (l) {
      const to = BOSS.cid.get(hexs(b, s + 1, l));
      if (to && to[0] !== N && to[1] === 1 - d) N = to[0];
    }
    if (!N.e[0].cx.su && N.o.s === 'half') {
      qwait(Q, pk, b, s, end);
      return end;
    }
    if (N.o.s !== 'open') return end;
    qdata(Q, N, d, pk, b, s, s + 1 + l, end);
    return end;
  }
  if (s + 7 > end) return end;
  const v = u32(b, s + 1);
  const dl = b[s + 5];
  const sa = s + 7 + dl;
  const sl = b[s + 6 + dl];
  if (!v) return end;
  if (!SALT(v)) {
    Q.no = 1;
    return end;
  }
  if (sa + sl > end) return end;
  let ty = (f >> 4) & 3;
  let e;
  const c = { o: sa + sl };
  if (v === V2) ty = (ty + 3) & 3;
  if (ty === 3) return end; // Retry: the client starts again, and its next packet brings the new keys
  try {
    if (!ty) {
      const l = vint(b, c, end);
      c.o += l;
    }
    e = vint(b, c, end);
    e += c.o;
  } catch {
    return end;
  }
  if (e > end) {
    if (Q.o || N) (Q.o || N.o).cut = 1;
    return end;
  }
  const p = c.o;
  const dc = hexs(b, s + 6, dl);
  let d = N && x !== Q.a ? 1 : 0;
  let k = null;
  let h = null;
  let t = null;
  const go = (K, top) => {
    k = K;
    h = k && qhead(k, b, s, p, e, top);
    return (t = h && qopen(k, b, e, h, h.no));
  };
  if (!ty) {
    if (N && d) {
      if (!N.e[0].cx.cr) {
        qwait(Q, pk, b, s, e);
        return e;
      }
      go(qini(N, v)[1], N.e[1].top[0]);
    } else {
      const mine = N && (N.dc === dc || (BOSS.cid.get(dc) || [])[0] === N);
      if (mine) go(qini(N, v)[0], N.e[0].top[0]);
      else {
        const K = qfirst(v, b.slice(s + 6, s + 6 + dl));
        if (go(K[0], -1)) {
          N = Q.cx = qnew(v, dc, pk);
          qnet(N, pk);
          N.first.set(v, K);
          Q.a = x;
          Q.o = N.o;
          Q.at = '';
        } else if (N) go(qini(N, v)[0], N.e[0].top[0]);
        else {
          qwait(Q, pk, b, s, e);
          return e;
        }
      }
    }
  } else {
    if (!N || (!N.e[0].cx.su && N.o.s === 'half')) {
      qwait(Q, pk, b, s, e);
      return e;
    }
    if (N.o.s !== 'open') return e;
    if (ty === 1) d = 0;
    const E = N.e[d];
    const K = qkeyOf(N, ty, d, v);
    if (!K) return e;
    if (go(K, E.top[ty === 1 ? 2 : 1])) Q.o.ok++;
    else Q.o.bad++;
  }
  if (!t) return e;
  const E = N.e[d];
  const sp = ty === 1 ? 2 : ty ? 1 : 0;
  if (d && N.v !== v) {
    N.v = v;
    N.o.q = Q.o.q = qver(v);
  }
  if (sl !== E.cl || !E.named) {
    E.cl = sl;
    E.named = 1;
    if (sl) qcid(N, d, hexs(b, sa, sl));
  }
  if (!sp) {
    if (!d) N.ct = pk.t;
    else if (N.o.rt === undefined && pk.t > N.ct) N.o.rt = pk.t - N.ct;
  }
  if (qnewer(E, sp, h.no)) qframes(cap, Q, N, d, sp, t, pk);
  return e; // rt: from the hello of the client to the one of the server
}
const qcid = (N, d, x) => {
  if (BOSS.cid.size > 1e6) BOSS.cid.clear();
  BOSS.cid.set(x, [N, d]);
  BOSS.cidl.add(x.length / 2);
};
function qnewer(E, sp, no) {
  let S = E.seen[sp];
  if (S.has(no)) return false;
  if (S.size > 4096) S = E.seen[sp] = new Set([...S].slice(-2048));
  S.add(no);
  if (no > E.top[sp]) E.top[sp] = no;
  return true;
} // the same packet can be in the capture twice
function qdata(Q, N, d, pk, b, s, p, e) {
  const E = N.e[d];
  let A = N.ap[d];
  if (!A) {
    const k = qkeyOf(N, 3, d, N.v);
    if (!k) return;
    A = N.ap[d] = { k, old: null, ph: 0 };
  }
  if (E.miss > 200) return;
  const h = qhead(A.k, b, s, p, e, E.top[2]);
  if (!h) return;
  // the key in use, the one before or the ones to come: a bit of the header says if it is even or odd
  let t = null;
  let k = null;
  let n = 0;
  const same = ((h.f >> 2) & 1) === A.ph;
  const go = (K, g) => {
    if (!K) return false;
    for (const no of g > 1 || E.miss > 20 ? [h.no] : [h.no, h.no + h.w, h.no + 2 * h.w]) {
      if ((t = qopen(K, b, e, h, no))) {
        h.no = no;
        k = K;
        n = g;
        return true;
      }
    }
    return false;
  };
  if (same) {
    if (!go(A.k, 0)) {
      go(qnext(qnext(A.k)), 2);
    }
  } else {
    if (!go(A.old, -1)) {
      go(qnext(A.k), 1);
    }
  }
  if (!t) {
    Q.o.bad++;
    E.miss++;
    return;
  }
  E.miss = 0;
  Q.o.ok++;
  if (n > 0) {
    A.old = n === 1 ? A.k : null;
    A.k = k;
    A.ph = (h.f >> 2) & 1;
  }
  if (qnewer(E, 2, h.no)) qframes(null, Q, N, d, 2, t, pk);
}

const QERR = [
  '',
  'INTERNAL_ERROR',
  'CONNECTION_REFUSED',
  'FLOW_CONTROL_ERROR',
  'STREAM_LIMIT_ERROR',
  'STREAM_STATE_ERROR',
  'FINAL_SIZE_ERROR',
  'FRAME_ENCODING_ERROR',
  'TRANSPORT_PARAMETER_ERROR',
  'CONNECTION_ID_LIMIT_ERROR',
  'PROTOCOL_VIOLATION',
  'INVALID_TOKEN',
  'APPLICATION_ERROR',
  'CRYPTO_BUFFER_EXCEEDED',
  'KEY_UPDATE_ERROR',
  'AEAD_LIMIT_REACHED',
  'NO_VIABLE_PATH',
];
const H3E = [
  '',
  'H3_GENERAL_PROTOCOL_ERROR',
  'H3_INTERNAL_ERROR',
  'H3_STREAM_CREATION_ERROR',
  'H3_CLOSED_CRITICAL_STREAM',
  'H3_FRAME_UNEXPECTED',
  'H3_FRAME_ERROR',
  'H3_EXCESSIVE_LOAD',
  'H3_ID_ERROR',
  'H3_SETTINGS_ERROR',
  'H3_MISSING_SETTINGS',
  'H3_REQUEST_REJECTED',
  '',
  'H3_REQUEST_INCOMPLETE',
  'H3_MESSAGE_ERROR',
  'H3_CONNECT_ERROR',
  'H3_VERSION_FALLBACK',
];
function qframes(cap, Q, N, d, sp, b, pk) {
  const c = { o: 0 };
  const e = b.length;
  const E = N.e[d];
  const n = () => vint(b, c, e);
  const take = (l) => {
    if (c.o + l > e) throw 0;
    c.o += l;
    return b.subarray(c.o - l, c.o);
  };
  try {
    while (c.o < e) {
      const t = n();
      if (t === 0 || t === 1 || t === 0x1e || t === 0x1f) continue;
      else if (t === 2 || t === 3) {
        n();
        n();
        let k = n();
        n();
        while (k--) {
          n();
          n();
        }
        if (t === 3) {
          n();
          n();
          n();
        }
      } else if (t === 6) {
        const at = n();
        const x = take(n());
        const lv = E.lv;
        if (sp > lv) {
          E.lv = sp;
          E.hm = null;
          E.hs = 0;
        }
        if (sp >= lv) qput(E.crypto[sp], at, x, pk, (z, q) => hand(E, cat([22, 3, 1, 0, 0], z), 0, 5 + z.length, q, 1));
        if (!sp) N.step++;
      } else if (t >= 8 && t <= 15) {
        const id = n();
        const at = t & 4 ? n() : 0;
        const x = t & 2 ? take(n()) : take(e - c.o);
        qstream(Q, N, d, id, at, x, t & 1, pk);
      } else if (t === 4) {
        const id = n();
        n();
        n();
        const S = E.st.get(id);
        if (S) qshut(Q, N, S);
      } else if (t === 5 || t === 0x11 || t === 0x15) {
        n();
        n();
      } else if (t === 7) take(n());
      else if (t === 0x10 || t === 0x12 || t === 0x13 || t === 0x14 || t === 0x16 || t === 0x17 || t === 0x19) n();
      else if (t === 0x18) {
        n();
        n();
        const l = take(1)[0];
        const x = take(l);
        if (l) qcid(N, d, hexs(x, 0, l));
        take(16);
      } else if (t === 0x1a || t === 0x1b) take(8);
      else if (t === 0x30) take(e - c.o);
      else if (t === 0x31) take(n());
      else if (t === 0xaf) {
        n();
        n();
        n();
        n();
      } else if (t === 0x1c || t === 0x1d) {
        const x = n();
        if (t === 0x1c) n();
        take(n());
        if (N.shut) continue;
        N.shut = 1; // why it ended. A refusal of TLS comes here, and not as an alert
        if (t === 0x1c && x >> 8 === 1) {
          give(pk, { k: 'tls', m: 'alert', lvl: x & 255 ? 2 : 1, a: ALERT[x & 255] || 'code ' + (x & 255) }, 1);
        } else {
          const m =
            t === 0x1c
              ? QERR[x] || (x ? '0x' + x.toString(16) : '')
              : x >> 8 === 1
                ? H3E[x & 255] || ''
                : x >= 0x200 && x <= 0x202
                  ? ['QPACK_DECOMPRESSION_FAILED', 'QPACK_ENCODER_STREAM_ERROR', 'QPACK_DECODER_STREAM_ERROR'][
                      x - 0x200
                    ]
                  : x
                    ? '0x' + x.toString(16)
                    : '';
          give(pk, m ? { k: 'quic', m: 'close', err: m } : { k: 'quic', m: 'close' }, 1);
        }
      } else return;
    }
  } catch (x) {
    if (x !== 0) throw x;
  } // a frame not known here has no size to jump over
}

/* pieces put back in order. fn gets the bytes that came in turn, and the packet that brought them */
function qput(R, at, x, pk, fn) {
  if (at + x.length <= R.nx) return;
  if (at > R.nx) {
    const h = R.h;
    let i = h.length;
    while (i && h[i - 1][0] > at) i--;
    if (i && h[i - 1][0] === at && h[i - 1][1].length >= x.length) return;
    h.splice(i, 0, [at, x.slice(), pk]);
    R.hb += x.length;
    BOSS.qb += x.length;
    return;
  }
  const z = x.subarray(R.nx - at);
  R.nx = at + x.length;
  fn(z, pk);
  while (R.h.length && R.h[0][0] <= R.nx) {
    const [a, y, q] = R.h.shift();
    R.hb -= y.length;
    BOSS.qb -= y.length;
    if (a + y.length > R.nx) {
      const w = y.subarray(R.nx - a);
      R.nx = a + y.length;
      fn(w, q);
    }
  }
}
function qstream(Q, N, d, id, at, x, fin, pk) {
  const E = N.e[d];
  if (E.done.has(id)) return;
  let S = E.st.get(id);
  if (!S) E.st.set(id, (S = { id, d, nx: 0, h: [], hb: 0, end: -1, left: 0, ft: -1, lt: 0 }));
  if (fin) S.end = at + x.length;
  const nx = S.nx;
  if (x.length) qput(S, at, x, pk, (z, q) => qread(Q, N, S, z, q));
  if (S.nx > nx) S.lt = pk.t;
  if (S.hb > QHOLD * (lean() ? 8 : 1) || S.h.length > QHOLDN * (lean() ? 8 : 1)) qsettle(Q, N, S, 1);
  if (S.end >= 0 && S.nx >= S.end) qshut(Q, N, S);
}
function qshut(Q, N, S) {
  qsettle(Q, N, S);
  const F = lean();
  if (F) F.h3end(S, S.end >= 0 && S.nx >= S.end && !S.dead && !S.left && !S.buf);
  const E = N.e[S.d];
  E.st.delete(S.id);
  E.done.add(S.id);
  if (S.d && !E.qp.wait.length) N.rq.delete(S.id);
}
// a piece is not coming: inside the body of a message it can be passed over, and anywhere else the stream can no longer be followed
function qsettle(Q, N, S, once) {
  while (S.h.length) {
    const g = S.h[0][0] - S.nx;
    if (!S.dead && S.left >= g && !S.buf) {
      S.left -= g;
      if (!S.ft) {
        if (S.m) {
          S.m.size += g;
          S.m.hole = 1;
        }
        const F = lean();
        if (F) F.h3hole(S);
      }
    } else S.dead = 1;
    S.nx += g;
    const [a, y, q] = S.h.shift();
    S.hb -= y.length;
    BOSS.qb -= y.length;
    qput(S, a, y, q, (z, w) => qread(Q, N, S, z, w));
    if (once) return;
  }
}

/* what a stream says. HTTP/3 in almost every case; anything else is only counted, and shown as it came */
const isH3 = (N) => {
  if (N.h3 === undefined) {
    const cx = N.e[0].cx;
    const a = cx.x && cx.x.get(16);
    const p = cx.al || (a ? ascii(a, 3, 3 + a[2], 20) : '');
    if (!cx.al) return !p || p.startsWith('h3');
    N.h3 = p.startsWith('h3');
  }
  return N.h3;
};
const qbody = (m, x) => {
  if (m.size < SHOWN && !m.hole) m.parts.push(x.slice());
  m.size += x.length;
};
const qmsg = (S, pk) => {
  const m = { d: S.d, i: pk.i, sid: S.id, line: '', head: [], parts: [], size: 0 };
  if (BOSS.out) BOSS.out.push(m);
  return m;
};
function qread(Q, N, S, x, pk) {
  Q.o[S.d ? 'dn' : 'up'] += x.length;
  if (S.dead) return;
  if (!isH3(N)) {
    if (BOSS.out) qbody(S.m || (S.m = qmsg(S, pk)), x);
    return;
  }
  if (S.buf) {
    x = cat(S.buf, x);
    S.buf = null;
  }
  const e = x.length;
  const c = { o: 0 };
  const uni = S.id & 2;
  const E = N.e[S.d];
  let o = 0;
  try {
    if (uni && S.ty === undefined) {
      const t = vint(x, c, e);
      if (t === 1) vint(x, c, e);
      S.ty = t;
      o = c.o;
    } // the first number says what a stream of one direction is for
    if (uni && S.ty === 2) {
      try {
        while (o < e) {
          c.o = o;
          qinsert(E.qp, x, c, e);
          o = c.o;
        }
      } finally {
        qretry(N, E.qp);
      }
      return;
    }
    if (uni && S.ty > 1) {
      S.dead = 1;
      return;
    }
    while (o < e) {
      if (S.left) {
        const n = Math.min(S.left, e - o);
        if (!S.ft) qpart(S, x.subarray(o, o + n), pk);
        S.left -= n;
        o += n;
        continue;
      }
      c.o = o;
      const t = vint(x, c, e);
      const l = vint(x, c, e);
      if (t === 0x41 && !uni) {
        S.dead = 1;
        return;
      } // WebTransport: no more frames
      if ((t !== 1 && t !== 4) || l > QHEAD) {
        S.ft = t;
        S.left = l;
        o = c.o;
        continue;
      }
      if (c.o + l > e) throw 0;
      const z = x.subarray(c.o, c.o + l);
      o = c.o + l;
      if (t === 4) {
        const s = { o: 0 };
        try {
          while (s.o < l) {
            const i = vint(z, s, l);
            const w = vint(z, s, l);
            if (i === 1) {
              const qp = N.e[1 - S.d].qp;
              qp.max = w;
              qretry(N, qp);
            }
          }
        } catch (y) {
          if (y !== 0) throw y;
        }
      } else {
        if (!S.m) S.m = qmsg(S, pk);
        const w = {};
        const h = qfields(E.qp, z, w);
        if (h) qheads(N, S, h, pk);
        else if (E.qp.wait.length < 1000) E.qp.wait.push([S, z.slice(), pk, w]);
      }
    }
  } catch (y) {
    if (y !== 0) throw y;
    S.buf = x.slice(o);
    if (S.buf.length > QHEAD + 16) {
      S.buf = null;
      S.dead = 1;
    }
  }
}
function qpart(S, x, pk) {
  const F = lean();
  if (F) return F.h3body(S, x, pk);
  if (S.a && S.ah) {
    bodyMore(S.a, x, 0, x.length, hct(S.ah), S.ah['content-encoding']);
    S.ah = null;
  }
  if (BOSS.out) qbody(S.m || (S.m = qmsg(S, pk)), x);
  if (S.d && !S.mz) {
    S.mz = (S.z || '') + latin(x, 0, Math.min(2, x.length));
    if (S.mz.length < 2) {
      S.z = S.mz;
      S.mz = '';
    } else if (S.mz.startsWith('MZ') && S.a && S.a.st === 200) S.a.exe = 1;
  }
}
const PROG = /\.(exe|dll|msi|scr|ps1|hta|vbs|bat|jar)(\?|$)/i;
function qheads(N, S, L, pk) {
  const F = lean();
  if (F) return F.h3head(N, S, L, pk);
  const h = Object.fromEntries([...L].reverse());
  const rq = N.rq.get(S.id);
  if (BOSS.out) {
    const first = h[':method'] ? h[':method'] + ' ' + (h[':path'] || '') : h[':status'];
    if (first && S.m.line) S.m = qmsg(S, pk);
    if (first) S.m.line = first;
    if (h[':authority']) S.m.head.push(['host', h[':authority']]);
    S.m.head.push(...L.filter((y) => y[0][0] !== ':'));
  }
  if (h[':method']) {
    const a = asks(h, { h3: 1 });
    if (N.rq.size > 5000) N.rq.clear();
    N.rq.set(S.id, { a, S });
    give(pk, a, 1, N.e[0]);
    return;
  }
  const a = answers(h, { h3: 1 }, rq && rq.a);
  if (!a) return;
  if (a.k === 'http') {
    S.a = a;
    S.ah = h;
    if (a.st === 200 && ((S.mz && S.mz.startsWith('MZ')) || (rq && PROG.test(rq.a.url)))) a.exe = 1;
  }
  if (rq && !rq.t && (a.k === 'grpc' || a.st >= 200)) {
    rq.t = 1;
    const w = pk.t - rq.S.lt;
    if (w > 0) a.th = w;
  }
  give(pk, a, 1, N.e[1]); // from the last byte of the question to the first of the answer
}

/* QPACK. The table is filled by a stream of its own, so a block of headers can come before the entries it points at, and then it waits */
const QST =
  ":authority|:path=/|age=0|content-disposition|content-length=0|cookie|date|etag|if-modified-since|if-none-match|last-modified|link|location|referer|set-cookie|:method=CONNECT|:method=DELETE|:method=GET|:method=HEAD|:method=OPTIONS|:method=POST|:method=PUT|:scheme=http|:scheme=https|:status=103|:status=200|:status=304|:status=404|:status=503|accept=*/*|accept=application/dns-message|accept-encoding=gzip, deflate, br|accept-ranges=bytes|access-control-allow-headers=cache-control|access-control-allow-headers=content-type|access-control-allow-origin=*|cache-control=max-age=0|cache-control=max-age=2592000|cache-control=max-age=604800|cache-control=no-cache|cache-control=no-store|cache-control=public, max-age=31536000|content-encoding=br|content-encoding=gzip|content-type=application/dns-message|content-type=application/javascript|content-type=application/json|content-type=application/x-www-form-urlencoded|content-type=image/gif|content-type=image/jpeg|content-type=image/png|content-type=text/css|content-type=text/html; charset=utf-8|content-type=text/plain|content-type=text/plain;charset=utf-8|range=bytes=0-|strict-transport-security=max-age=31536000|strict-transport-security=max-age=31536000; includesubdomains|strict-transport-security=max-age=31536000; includesubdomains; preload|vary=accept-encoding|vary=origin|x-content-type-options=nosniff|x-xss-protection=1; mode=block|:status=100|:status=204|:status=206|:status=302|:status=400|:status=403|:status=421|:status=425|:status=500|accept-language|access-control-allow-credentials=FALSE|access-control-allow-credentials=TRUE|access-control-allow-headers=*|access-control-allow-methods=get|access-control-allow-methods=get, post, options|access-control-allow-methods=options|access-control-expose-headers=content-length|access-control-request-headers=content-type|access-control-request-method=get|access-control-request-method=post|alt-svc=clear|authorization|content-security-policy=script-src 'none'; object-src 'none'; base-uri 'none'|early-data=1|expect-ct|forwarded|if-range|origin|purpose=prefetch|server|timing-allow-origin=*|upgrade-insecure-requests=1|user-agent|x-forwarded-for|x-frame-options=deny|x-frame-options=sameorigin"
    .split('|')
    .map((x) => {
      const i = x.indexOf('=', 1);
      return i < 0 ? [x, ''] : [x.slice(0, i), x.slice(i + 1)];
    });
// integer with a prefix of n bits, and text whose size has one, with the bit of Huffman just before
const qint = (b, c, e, n) => {
  if (c.o >= e) throw 0;
  const m = (1 << n) - 1;
  let v = b[c.o++] & m;
  if (v === m) {
    let s = 1;
    let y;
    do {
      if (c.o >= e) throw 0;
      y = b[c.o++];
      v += (y & 127) * s;
      s *= 128;
    } while (y & 128 && s < 2 ** 42);
  }
  return v;
};
const qstr = (b, c, e, n) => {
  if (c.o >= e) throw 0;
  const z = (b[c.o] >> n) & 1;
  const l = qint(b, c, e, n);
  if (c.o + l > e) throw 0;
  c.o += l;
  return z ? unhuff(b, c.o - l, c.o) : latin(b, c.o - l, c.o);
};
const qat = (T, i) => (i >= 0 && i < T.n ? T.t[i - T.b] : undefined);
function qadd(T, x) {
  T.t.push(x);
  T.n++;
  T.z += x[0].length + x[1].length + 32;
  while (T.z > T.m + 65536 && T.t.length) {
    const y = T.t.shift();
    T.b++;
    T.z -= y[0].length + y[1].length + 32;
  }
} // a little more than the capacity is kept, because the capture can bring a block late
function qinsert(T, b, c, e) {
  const f = c.o < e ? b[c.o] : 0;
  if (f & 128) {
    const i = qint(b, c, e, 6);
    const x = f & 64 ? QST[i] : qat(T, T.n - 1 - i);
    const v = qstr(b, c, e, 7);
    qadd(T, [x ? x[0] : '', v]);
  } else if (f & 64) {
    const k = qstr(b, c, e, 5);
    qadd(T, [k, qstr(b, c, e, 7)]);
  } else if (f & 32) T.m = qint(b, c, e, 5);
  else {
    const i = qint(b, c, e, 5);
    qadd(T, qat(T, T.n - 1 - i) || ['', '']);
  }
}
// the headers of one block, or null when it has to wait. w: how many entries it needs, once that is known. last: nothing more is coming, so what is known is used and the rest left out
function qfields(T, b, w, last) {
  const out = [];
  const e = b.length;
  const c = { o: 0 };
  const put = (x, v) => {
    if (x && x[0]) out.push(v === undefined ? x : [x[0], v]);
  };
  try {
    const r = qint(b, c, e, 8);
    let ric = w.n || 0;
    if (r && !ric) {
      const m = T.max === null ? 0 : T.max >> 5;
      ric = r - 1;
      if (m) {
        const top = T.n + m;
        ric += Math.floor(top / (2 * m)) * 2 * m;
        if (ric > top) ric -= 2 * m;
        w.n = ric;
      }
    }
    if (ric > T.n && !last) return null; // it comes cut to a cycle of twice the size of the table
    const neg = b[c.o] & 128;
    const dl = qint(b, c, e, 7);
    const base = neg ? ric - dl - 1 : ric + dl;
    while (c.o < e && out.length < 500) {
      const f = b[c.o];
      if (f & 128) {
        const i = qint(b, c, e, 6);
        put(f & 64 ? QST[i] : qat(T, base - i - 1));
      } else if (f & 64) {
        const i = qint(b, c, e, 4);
        put(f & 16 ? QST[i] : qat(T, base - i - 1), qstr(b, c, e, 7));
      } else if (f & 32) {
        const k = qstr(b, c, e, 3);
        put([k], qstr(b, c, e, 7));
      } else if (f & 16) put(qat(T, base + qint(b, c, e, 4)));
      else {
        const i = qint(b, c, e, 3);
        put(qat(T, base + i), qstr(b, c, e, 7));
      }
    }
  } catch (x) {
    if (x !== 0) throw x;
  }
  return out;
}
function qretry(N, T, last) {
  if (!T.wait.length) return;
  const L = T.wait;
  T.wait = [];
  for (const x of L) {
    const h = qfields(T, x[1], x[3], last);
    if (h) qheads(N, x[0], h, x[2]);
    else T.wait.push(x);
  }
}

function qdrop(Q) {
  const N = Q.cx;
  qtake(Q);
  if (!N) return;
  for (const E of N.e) {
    for (const S of E.st.values()) qsettle(Q, N, S);
  }
  for (const E of N.e) qretry(N, E.qp, 1);
  const F = lean();
  if (F) for (const E of N.e) for (const S of E.st.values()) F.h3end(S, 0);
}
// the capture ended
function quicEnd() {
  if (!BOSS || !BOSS.qm) return;
  for (const Q of BOSS.qm.values()) {
    qdrop(Q);
    if (!Q.cx && (Q.no || Q.n > 2)) {
      BOSS.at.set(Q.i, { s: Q.no ? 'qver' : 'mid', v: 0, cs: 0, up: 0, dn: 0, ok: 0, bad: 0, q: '?' });
    }
  }
  BOSS.qm = BOSS.cid = null;
}
