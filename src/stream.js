/* ---------- TCP streams ----------
     Puts the segments of each direction back in order and cuts them into messages, so that an error split between two
     packets, or sharing a packet with something else, is still read. The result goes to the packet where the message starts.
     Everything has a limit: a message, the segments waiting for a missing one, the open flows and the total memory. */
const MSG = 65536;
const HOLD = 262144;
const HOLDN = 64;
const FLOWS = 200000;
const POOL = 64 << 20;
const NEAR = 1 << 22;
const G = (k) => ({ k, g: 1 });
const KDB = G('db');
const KIND = {
  5432: KDB,
  3306: KDB,
  1433: KDB,
  1521: KDB,
  6379: KDB,
  27017: KDB,
  25: G('mail'),
  587: G('mail'),
  21: G('ftp'),
  110: G('mbox'),
  143: G('mbox'),
  389: G('ldap'),
  88: G('krb'),
  1883: G('mqtt'),
  3389: G('rdp'),
  3260: G('iscsi'),
  9092: G('kafka'),
  9094: G('kafka'),
  2049: G('nfs'),
  502: G('modbus'),
  20000: G('dnp3'),
  44818: G('enip'),
  2404: G('iec104'),
  4840: G('opcua'),
};
const u24 = (b, o) => (b[o] << 16) | (b[o + 1] << 8) | b[o + 2];
const le24 = (b, o) => b[o] | (b[o + 1] << 8) | (b[o + 2] << 16);
const le32 = (b, o) => (le24(b, o) | (b[o + 3] << 24)) >>> 0;
const nl = (b, o, end) => {
  for (let i = o; i < end; i++) if (b[i] === 10) return i + 1;
  return -1;
};
const METH = ['HTTP/1.', 'GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ', 'PATCH ', 'CONNECT '];
const latin = (b, o, end) => {
  let s = '';
  for (let i = o; i < end; i++) s += String.fromCharCode(b[i]);
  return s;
};

// Size of the message at o. N: total bytes, 0 when the format is unknown, -1 when more bytes are needed to tell. W: bytes worth reading.
let N = 0;
let W = 0;
// more bytes are needed to tell the size
const tooFew = () => {
  N = -1;
};
// t: the size, w: how much of it is worth reading
const sized = (t, w) => {
  N = t;
  W = Math.min(t, w);
};
function measure(st, b, o, end) {
  const n = end - o;
  const c = b[o];
  const sp = st.sp;
  const dp = st.dp;
  N = W = 0;
  if (st.chunk) {
    const e = nl(b, o, Math.min(end, o + 200));
    if (e < 0) {
      if (n < 200) return tooFew();
      st.chunk = 0;
    } else {
      const m = /^([0-9a-f]{1,8})\s*(;.*)?\r?\n$/i.exec(latin(b, o, e));
      if (m) {
        const l = parseInt(m[1], 16);
        if (!l) st.chunk = 0;
        return sized(e - o + l + 2, 0);
      }
      st.chunk = 0;
    }
  }
  if (h2(st) && st.sync && !(st.first && c === 80)) {
    if (n < 9) return tooFew();
    const l = u24(b, o);
    const t = b[o + 3];
    if (t > 32) return;
    return sized(9 + l, t === 1 || t === 5 || t === 9 ? 9 + l : t === 3 || t === 7 ? 9 + Math.min(l, 64) : 0);
  }
  if (c === 80 && b[o + 1] === 82) {
    if (n < 24) return tooFew();
    if (latin(b, o, o + 14) === 'PRI * HTTP/2.0') {
      st.h2 = 1;
      return sized(24, 0);
    }
  }
  // recognized by their first bytes, even when the capture starts in the middle
  if (c >= 20 && c <= 24) {
    if (n < 5) {
      if (n < 2 || b[o + 1] === 3) return tooFew();
    } else if (b[o + 1] === 3 && b[o + 2] <= 4) {
      const l = u16(b, o + 3);
      if (l <= 18432) return sized(5 + l, c === 22 || c === 21 || BOSS ? 5 + l : 0);
    }
  }
  if (c >= 65 && c <= 90) {
    const h = latin(b, o, Math.min(end, o + 8));
    const m = METH.find((x) => h.startsWith(x) || x.startsWith(h));
    if (m) {
      if (n < m.length) return tooFew();
      return http(st, b, o, end, m);
    }
  }
  if (c === 255 && (sp === 179 || dp === 179)) {
    if (n < 19) return tooFew();
    const l = u16(b, o + 16);
    return b[o + 15] === 255 && l >= 19 && l <= 4096 ? sized(l, l) : 0;
  }
  if (sp === 445 || dp === 445 || sp === 139 || dp === 139) {
    if (c === 0) {
      if (n < 8) return tooFew();
      if (b[o + 5] === 83 && b[o + 6] === 77 && b[o + 7] === 66) {
        sized(4 + u24(b, o + 1), b[o + 4] === 0xfd ? 24 : 1200);
      }
    } else if (c >= 0x81 && c <= 0x85) {
      if (n < 4) return tooFew();
      sized(4 + u24(b, o + 1), 0);
    }
    return;
  }
  if (c === 83 && n <= 4 && (sp === 22 || dp === 22) && 'SSH-'.startsWith(latin(b, o, end))) return tooFew();
  if (c === 83 && n > 4 && b[o + 1] === 83 && b[o + 2] === 72 && b[o + 3] === 45) {
    const e = nl(b, o, Math.min(end, o + 300));
    if (e < 0) return n < 300 ? tooFew() : 0;
    st.ssh = 1;
    return sized(e - o, e - o);
  }
  if (st.ssh && !st.kx) {
    if (n < 6) return tooFew();
    const l = u32(b, o);
    if (b[o + 5] === 20 && l < 35000) {
      if (n >= 4 + l) st.kx = 1;
      return sized(4 + l, 4 + l);
    }
  }
  if (st.ssh && st.kx && !st.hkd) {
    if (n < 6) return tooFew();
    const l = u32(b, o);
    const t = b[o + 5];
    if ((t === 31 || t === 33) && l < 35000) {
      if (n >= 4 + l && (t === 33 || isKey(b, o + 6))) st.hkd = 1;
      return sized(4 + l, 4 + l);
    }
    st.hkd = 1;
  } // the key of the server travels in the clear, once
  {
    const r = desk(st, b, o, end, n, c);
    if (r) return r < 0 ? tooFew() : sized(r, Math.min(r, n));
  } // it keeps where it is, so each message is measured once
  if (
    c === 5 &&
    n < 16 &&
    st.sync &&
    (n < 2 || !b[o + 1]) &&
    (n < 3 || b[o + 2] < 20) &&
    (n < 5 || b[o + 4] === 0x10)
  ) {
    return tooFew();
  } // DCE/RPC, on any port
  if (c === 5 && isDCE(b, o, end)) {
    const l = le16(b, o + 8);
    const t = b[o + 2];
    if (!t && n < 24 && l >= 24) return tooFew();
    return sized(l, t === 11 || t === 14 ? 600 : !t && (b[o + 22] === 12 || b[o + 22] === 50) ? 200 : 28);
  }
  if ((sp === 4840 || dp === 4840) && n < 8 && st.sync) return tooFew();
  if ((sp === 4840 || dp === 4840) && /^(HEL|ACK|ERR|OPN|MSG|CLO)[FCA]$/.test(latin(b, o, o + 4))) {
    const l = le32(b, o + 4);
    if (l >= 8 && l < 2 ** 26) return sized(l, 300);
  }
  if ((sp === 2404 || dp === 2404) && c === 0x68 && n < 2) return tooFew();
  if ((sp === 2404 || dp === 2404) && c === 0x68 && b[o + 1] >= 4) return sized(2 + b[o + 1], 2 + b[o + 1]);
  if ((sp === 44818 || dp === 44818) && n < 24 && st.sync) return tooFew();
  if ((sp === 44818 || dp === 44818) && n >= 24 && le16(b, o) < 0x200) return sized(24 + le16(b, o + 2), 200);
  // recognized by position: only while the stream has been followed since the start
  if (!st.sync) {
    if (fits(sp, dp, b, o, n)) st.sync = 1;
    else return;
  }
  measurePort(st, b, o, end);
}
/** The same for the protocols that are told by the port, in a stream followed since its start. */
function measurePort(st, b, o, end) {
  const n = end - o;
  const c = b[o];
  const sp = st.sp;
  const dp = st.dp;
  if (sp === 5432) {
    if (st.first && n === 1) return sized(1, 0);
    if (!/[A-Zc-v1-3]/.test(String.fromCharCode(c))) return;
    if (n < 5) return tooFew();
    const l = u32(b, o + 1);
    if (l >= 4 && l < 2 ** 30) sized(1 + l, c === 69 ? 1000 : 0);
  } else if (sp === 3306) {
    if (n < 5) return tooFew();
    sized(4 + le24(b, o), b[o + 4] === 255 ? 400 : 0);
  } else if (sp === 1433) {
    if (n < 8) return tooFew();
    const l = u16(b, o + 2);
    if ((c === 4 || c === 18) && l >= 8) sized(l, c === 4 ? 1000 : 0);
  } else if (sp === 1521) {
    if (n < 8) return tooFew();
    const l = u16(b, o) || u32(b, o);
    if (b[o + 4] > 0 && b[o + 4] < 20 && l >= 8 && l < 2 ** 24) sized(l, 1400);
  } else if (sp === 6379) {
    if (!/[+\-:*$]/.test(String.fromCharCode(c))) return;
    const e = nl(b, o, Math.min(end, o + 600));
    if (e < 0) return n < 600 ? tooFew() : 0;
    const l = c === 36 ? parseInt(latin(b, o + 1, e)) : -1;
    sized(e - o + (l >= 0 ? l + 2 : 0), c === 45 || (!st.ok1 && (st.ok1 = 1)) ? 600 : 0);
  } else if (sp === 27017) {
    if (n < 16) return tooFew();
    const l = le32(b, o);
    if (l >= 16 && l < 5e7) sized(l, 2000);
  } else if (sp === 88 || dp === 88) {
    if (n < 4) return tooFew();
    const l = u32(b, o);
    if (l > 0 && l < 1e6) sized(4 + l, 4096);
  } else if (sp === 389 || dp === 389) {
    if (c !== 0x30) return;
    if (n < 6) return tooFew();
    const x = b[o + 1];
    const k = x & 127;
    let l = x;
    if (x & 128) {
      if (k < 1 || k > 4) return;
      l = 0;
      for (let i = 0; i < k; i++) l = l * 256 + b[o + 2 + i];
    }
    if (l < 2 ** 28) sized(2 + (x & 128 ? k : 0) + l, 600);
  } else if (c === 123) {
    const e = nl(b, o, Math.min(end, o + 1000));
    if (e < 0) return n < 1000 ? tooFew() : 0;
    sized(e - o, 1000);
  } // JSON, one object per line
  else if (sp === 5672 || dp === 5672) {
    if (n < 8) return tooFew();
    if (c === 65) sized(8, 8);
    else if (c === 1 || c === 2 || c === 3 || c === 8) sized(8 + u32(b, o + 3), c === 1 ? 300 : 0);
  } else if (sp === 3260) {
    if (n < 48) return tooFew();
    const op = c & 63;
    if (op >= 32) sized(48 + b[o + 4] * 4 + ((u24(b, o + 5) + 3) & ~3), op === 0x23 ? 48 : 0);
  } else if (sp === 25 || sp === 587 || sp === 21) {
    let q = o;
    for (;;) {
      const e = nl(b, q, end);
      if (e < 0) return end - o < 8192 ? tooFew() : 0;
      if (!/^\d{3}[ -]?/.test(latin(b, q, Math.min(e, q + 4)))) return;
      if (b[q + 3] !== 45) return sized(e - o, 1000);
      q = e;
    }
  } else if (sp === 143 || sp === 110) {
    if (++st.ln > 40) return;
    const e = nl(b, o, end);
    if (e < 0) {
      st.ln--;
      return n < 2000 ? tooFew() : 0;
    }
    sized(e - o, 300);
  } // the sign-in is at the start; after that come the messages
  else if (dp === 25 || dp === 587 || dp === 110 || dp === 143) {
    if (++st.ln > 16) return;
    const e = nl(b, o, end);
    if (e < 0) {
      st.ln--;
      return n < 600 ? tooFew() : 0;
    }
    sized(e - o, 300);
  } // only the sign-in, never the messages
  else if (dp === 6379) {
    if (c !== 42 || ++st.ln > 40) return;
    let q = nl(b, o, Math.min(end, o + 20));
    let k = q < 0 ? -1 : parseInt(latin(b, o + 1, q));
    if (q < 0 || k < 1 || k > 16) {
      st.ln--;
      return q < 0 && n < 20 ? tooFew() : 0;
    }
    for (; k--;) {
      if (q >= end) {
        st.ln--;
        return tooFew();
      }
      const e = b[q] === 36 ? nl(b, q, Math.min(end, q + 20)) : 0;
      if (!e) return;
      if (e < 0) {
        st.ln--;
        return end - q < 20 ? tooFew() : 0;
      }
      q = e + parseInt(latin(b, q + 1, e)) + 2;
      if (!(q - o < 1200)) return;
    }
    sized(q - o, q - o);
  } else if (sp === 3389 || dp === 3389) {
    if (c !== 3) return;
    if (n < 4) return tooFew();
    const l = u16(b, o + 2);
    if (b[o + 1] === 0 && l >= 7) sized(l, 19);
  } else if (sp === 9092 || dp === 9092 || sp === 9094 || dp === 9094) {
    if (n < 4) return tooFew();
    const l = u32(b, o);
    if (l >= 4 && l < 2 ** 28) sized(4 + l, 1400);
  } else if (sp === 2049 || dp === 2049) {
    if (n < 4) return tooFew();
    const l = u32(b, o);
    const z = st.rm;
    st.rm = l >>> 31 ? 0 : 1;
    sized(4 + (l & 0x7fffffff), z ? 0 : 400);
  } else if (sp === 502 || dp === 502) {
    if (n < 6) return tooFew();
    const l = u16(b, o + 4);
    if (!u16(b, o + 2) && l > 1 && l < 261) sized(6 + l, 9);
  } else if (sp === 102 || dp === 102) {
    if (n < 4) return tooFew();
    const l = u16(b, o + 2);
    if (c === 3 && l >= 7) sized(l, 64);
  } else if (sp === 20000 || dp === 20000) {
    if (n < 10) return tooFew();
    const l = b[o + 2] - 5;
    if (c === 5 && b[o + 1] === 0x64 && l >= 0) sized(10 + l + 2 * Math.ceil(l / 16), 40);
  } else if (sp === 53 || dp === 53) {
    if (n < 2) return tooFew();
    if (c > 31 && c < 127 && b[o + 1] > 31 && b[o + 1] < 127) return; // text, not DNS
    const l = u16(b, o);
    if (l >= 12) sized(2 + l, 4096);
  }
}
const isKey = (b, p) => /^(ssh-|ecdsa|rsa-|sk-|x509)/.test(latin(b, p + 4, p + 9));
/* VNC, X11 and rsync: did the server let the person in without asking for a password? Followed from the first byte, until that is known.
     st.vo: what was opened, told by the message being measured. -> size of the message, -1 for more bytes, 0 when it is something else */
function desk(st, b, o, end, n, c) {
  const { sp, dp } = st;
  const p = st.peer || {};
  if (st.dk === 9) return 0;
  const done = (v) => {
    st.dk = 9;
    return v;
  };
  if (st.dk === undefined) {
    if (!st.first || !st.sync) return 0;
    if (
      c === 82 &&
      ((sp >= 5900 && sp < 6000) ||
        (dp >= 5900 && dp < 6000) ||
        (n >= 12 && b[o + 1] === 70 && b[o + 2] === 66 && b[o + 3] === 32))
    ) {
      if (n < 12) return -1;
      const m = /^RFB 003\.(\d{3})\n/.exec(latin(b, o, o + 12));
      if (!m) return done(0);
      st.dk = p.vv ? 1 : 0;
      st.vv = +m[1];
      st.vs = st.dk ? 0 : 1;
      return 12;
    }
    if (dp >= 6000 && dp < 6064 && (c === 0x6c || c === 0x42)) {
      if (n < 12) return -1;
      const le = c === 0x6c;
      const v = (q) => (le ? le16(b, o + q) : u16(b, o + q));
      const k = (x) => (x + 3) & ~3;
      if (b[o + 1] || v(2) !== 11) return done(0);
      st.xa = v(6) ? 1 : 2;
      st.xl = le;
      st.dk = 9;
      return 12 + k(v(6)) + k(v(8));
    }
    if (sp >= 6000 && sp < 6064 && p.xa) {
      if (n < 8) return -1;
      if (c === 1 && p.xa === 2) st.vo = 'X11';
      return done(8 + 4 * (p.xl ? le16(b, o + 6) : u16(b, o + 6)));
    }
    if (sp === 873 && c === 64) st.dk = 5;
    else return 0;
  }
  if (st.dk === 5) {
    if (++st.ln > 200) return done(0);
    const e = nl(b, o, Math.min(end, o + 1000));
    if (e < 0) {
      st.ln--;
      return n < 1000 ? -1 : done(0);
    }
    const s = latin(b, o, e);
    if (/^@RSYNCD: AUTHREQD/.test(s)) return done(e - o);
    if (/^@RSYNCD: OK/.test(s)) {
      st.vo = 'rsync';
      return done(e - o);
    }
    if (/^@(RSYNCD: EXIT|ERROR)/.test(s)) return done(e - o);
    return Math.max(1, e - o);
  }
  if (st.vs) {
    // the server: the list of ways in, then the result
    const v = Math.min(st.vv, p.vv || 3);
    if (st.dk === 0) {
      if (v < 7) {
        if (n < 4) return -1;
        st.dk = 2;
        st.v3 = u32(b, o) === 1;
        return 4;
      }
      if (n < 1 + c) return -1;
      if (!c) return done(0);
      st.dk = 2;
      return 1 + c;
    }
    const none = v < 7 ? st.v3 : p.pick === 1;
    if (!none) return done(0);
    if (v >= 8) {
      if (n < 4) return -1;
      if (!u32(b, o)) st.vo = 'VNC';
      return done(4);
    }
    if (n < 24) return -1;
    st.vo = 'VNC';
    return done(24);
  }
  st.pick = c;
  return done(1); // the client: its choice
}
// a capture that starts in the middle: a size that matches the packet exactly is as good as having seen the start
const fits = (sp, dp, b, o, n) => {
  const on = (p) => sp === p || dp === p;
  if (n < 12) return false;
  return on(9092) || on(9094)
    ? u32(b, o) + 4 === n
    : on(2049)
      ? (u32(b, o) & 0x7fffffff) + 4 === n
      : on(502)
        ? !u16(b, o + 2) && u16(b, o + 4) + 6 === n
        : on(102)
          ? b[o] === 3 && u16(b, o + 2) === n
          : on(20000)
            ? b[o] === 5 && b[o + 1] === 0x64
            : false;
};
function http(st, b, o, end, m) {
  let i = o;
  const lim = Math.min(end - 3, o + 32768);
  while (i < lim && !(b[i] === 13 && b[i + 1] === 10 && b[i + 2] === 13 && b[i + 3] === 10)) i++;
  if (i >= lim) {
    if (end - o < 32768) N = -1;
    else {
      N = W = end - o;
    }
    return;
  }
  const h = latin(b, o, i + 2);
  const hd = i + 4 - o;
  const cl = /\r\nContent-Length: *(\d{1,15})/i.exec(h);
  const rsp = m === 'HTTP/1.';
  const s = rsp ? +h.slice(9, 12) : 0;
  const ask = st.peer && st.peer.me;
  let body = cl ? +cl[1] : 0;
  if (!rsp) st.me = m;
  const none = rsp && (s < 200 || s === 204 || s === 304 || ask === 'HEAD ' || (ask === 'CONNECT ' && s < 300));
  if (none) body = 0;
  else if (/\r\nTransfer-Encoding: *[^\r\n]*chunked/i.test(h)) {
    st.chunk = 1;
    body = 0;
  } else if (rsp && s === 200 && !cl) body = 2; // no size: the body goes to the end of the connection
  N = hd + body;
  W = hd + Math.min(body, 1400);
  if (rsp && ask && cl && !none && !st.chunk && !st.dec) st.due = +cl[1];
}

// Reads one message. e: end of the message; lim: end of the bytes at hand.
function deliver(st, b, o, e, lim, pk, n) {
  if (st.vo) {
    give(pk, { k: 'desk', open: st.vo }, n);
    st.vo = '';
    return;
  }
  const c = b[o];
  const x = e - o;
  if (x < 4) return;
  let a = null;
  if (BOSS && c >= 20 && c <= 23 && b[o + 1] === 3 && unseal(BOSS.cap, st, b, o, e, pk, n)) return;
  if ((c === 22 || c === 21) && b[o + 1] === 3) {
    if (c === 21) a = parseTLS(b, o, e);
    else return hand(st, b, o, e, pk, n);
  } else if (c >= 65 && c <= 90) {
    a = parseHTTP(b, o, Math.min(lim, Math.max(e, o + 8192)));
    if (st.due && a && a.st) {
      a.cl = st.due;
      a.to = st.to;
    }
    st.due = 0;
  }
  if (!a && (st.sp === 53 || st.dp === 53) && st.sync) a = parseDNS(b, o + 2, e);
  give(pk, a || parseMisc(st, b, o, e), n, st);
}
// TLS handshake messages: several can share a record, and one can be spread over several records
function hand(st, b, o, e, pk, n) {
  let q = o + 5;
  if (st.hs) {
    const k = Math.min(st.hs, e - q);
    st.hs -= k;
    q += k;
  }
  if (st.hm) {
    const m = st.hm;
    const x = new Uint8Array(m.length + e - q);
    x.set(m);
    x.set(b.subarray(q, e), m.length);
    st.hm = null;
    pk = st.hp;
    b = x;
    q = 5;
    e = x.length;
  }
  while (q + 4 <= e) {
    const t = b[q];
    const l = u24(b, q + 1);
    if (t > 24 || l > (t === 11 ? 1 << 20 : 1 << 18)) break;
    if (q + 4 + l > e) {
      if ((t === 1 || t === 2 || t === 11) && l <= MSG) {
        st.hm = b.slice(q - 5, e);
        st.hp = pk;
        st.hn = n;
      } else {
        shake(b, q, e, pk, n, 1, st.quic);
        st.hs = q + 4 + l - e;
      }
      return;
    }
    shake(b, q, q + 4 + l, pk, n, 0, st.quic);
    if (BOSS) hear(st, b, q, q + 4 + l, pk);
    q += 4 + l;
  }
}
function shake(b, q, e, pk, n, cut, quic) {
  const t = b[q];
  if (t === 1 || t === 2) give(pk, parseTLS(b, q - 5, e, cut, quic), n);
  else if (t === 11 && !pk.cert) {
    const d = certDates(b, q, e);
    if (d) {
      pk.cert = d;
      const z = q + (b[q + 11] === 0x30 && b[q + 12] === 0x82 ? 11 : 10);
      const l = u24(b, z - 3);
      if (!cut && b[z] === 0x30 && l > 100 && z + l <= e) d.push(Hash.bytes(b.subarray(z, z + l)));
      if (b[z] === 0x30) {
        const s = issuerOf(b, z, e);
        if (s) d[5] = s;
      }
    }
  }
} // [from, to, signed by itself, names, SHA-256 of the whole certificate when it is all there]
function give(pk, a, n, st) {
  if (!a) return;
  if (st && st.dec && !a.g && Object.keys(a).length > 1) a.dec = 1;
  if (n > 1) pk.rs = n;
  if (!pk.app || pk.app.g) pk.app = a;
  else if (Object.keys(a).length > 1) {
    const m = (pk.more = pk.more || []);
    if (m.length < 32) m.push(a);
  }
}

let TSV = -1; // the clock that the sender wrote in the last TCP segment read (timestamps option), or -1
const flow = (pk, sync) => ({
  tv0: -1,
  tt0: 0,
  tv: 0,
  tt: 0,
  sp: pk.sp,
  dp: pk.dp,
  proto: 'TCP',
  nx: pk.seq,
  sync,
  first: 1,
  skip: 0,
  chunk: 0,
  ln: 0,
  rm: 0,
  hs: 0,
  hm: null,
  hp: null,
  hn: 0,
  me: '',
  peer: null,
  b: null,
  bl: 0,
  pk: null,
  n: 0,
  h: null,
  hb: 0,
});
function drop(cap, st) {
  if (st.b) {
    cap.sb -= st.b.length;
    st.b = null;
    st.bl = 0;
    st.pk = null;
  }
}
// the rest of the message is not coming: read what there is
function partial(cap, st) {
  if (st.b) {
    const b = st.b;
    const l = st.bl;
    const pk = st.pk;
    const n = st.n;
    drop(cap, st);
    deliver(st, b, 0, l, l, pk, n);
  }
  if (st.hm) {
    const m = st.hm;
    st.hm = null;
    shake(m, 5, m.length, st.hp, st.hn, 1);
  }
}
function keep(cap, st, b, o, end, pk) {
  const l = end - o;
  if (st.b === b) {
    if (o === 0) return;
    st.b.copyWithin(0, o, end);
    st.bl = l;
    st.pk = pk;
    st.n = 1;
    return;
  }
  st.b = new Uint8Array(Math.max(512, l * 2));
  cap.sb += st.b.length;
  st.b.set(b.subarray(o, end));
  st.bl = l;
  st.pk = pk;
  st.n = 1;
}
// in-order bytes b[o..end) of pk, out of len on the wire
function feed(cap, st, b, o, end, len, pk) {
  st.nx = (st.nx + len) >>> 0;
  const miss = len - (end - o);
  if (cap.lean) {
    if (o < end) cap.lean.bytes(st, b, o, end, pk);
    if (miss > 0) cap.lean.gap(st, miss);
  }
  if (st.skip) {
    const k = Math.min(st.skip, end - o);
    st.skip -= k;
    o += k;
  }
  if (o < end) {
    let own = pk;
    if (st.b) {
      const l = end - o;
      if (st.bl + l > st.b.length) {
        const x = new Uint8Array((st.bl + l) * 2);
        x.set(st.b.subarray(0, st.bl));
        cap.sb += x.length - st.b.length;
        st.b = x;
      }
      st.b.set(b.subarray(o, end), st.bl);
      st.bl += l;
      st.n++;
      b = st.b;
      o = 0;
      end = st.bl;
      own = st.pk;
    }
    while (o < end) {
      measure(st, b, o, end);
      if (N < 0 && end - o > MSG) N = 0;
      if (st.due) st.to = (st.nx - miss - (end - o) + N) >>> 0;
      if (N < 0 || (N > 0 && W > end - o)) {
        keep(cap, st, b, o, end, own);
        break;
      }
      const n = own === pk ? 1 : st.n;
      if (!N) {
        give(own, segment(st, b, o, end), n, st);
        st.sync = 0;
        o = end;
      } else {
        const all = N;
        if (W) deliver(st, b, o, Math.min(end, o + all), end, own, n);
        if (all > end - o) {
          st.skip = all - (end - o);
          o = end;
        } else o += all;
      } // what is inside a TLS record is measured too, and changes N
      st.first = 0;
      own = pk;
    }
    if (o >= end) drop(cap, st);
  }
  // bytes the capture did not keep (snaplen)
  if (miss > 0) {
    if (!st.b && st.skip >= miss) st.skip -= miss;
    else {
      partial(cap, st);
      st.skip = st.chunk = st.hs = 0;
      st.sync = 0;
      st.lost = 1;
    }
  }
}
// Boss Mode reads the handshake of both sides in the order they spoke: an answer that the capture wrote before its question waits for it
const AWAIT = 16;
function early(st, pk, b, d, end) {
  const p = st.peer;
  return (
    p &&
    !st.rd &&
    (b[d] === 22 || b[d] === 20) &&
    d + 2 < end &&
    b[d + 1] === 3 &&
    ((pk.ack - p.nx) | 0) > 0 &&
    ((pk.ack - p.nx) | 0) < NEAR
  );
}
function answer(cap, st) {
  if (st && st.wait != null && (!st.peer || ((st.peer.nx - st.wait) | 0) >= 0)) {
    st.wait = null;
    release(cap, st);
  }
}
function release(cap, st) {
  if (st.wait != null) return;
  while (st.h && st.h.length) {
    const x = st.h[0];
    const q = (x.s - st.nx) | 0;
    if (q > 0) return;
    st.h.shift();
    st.hb -= x.b.length;
    cap.sb -= x.b.length;
    if (q + x.len > 0) feed(cap, st, x.b, Math.min(-q, x.b.length), x.b.length, x.len + q, x.pk);
  }
}
// a segment never came: continue from the next one
function jump(cap, st, nx) {
  if (cap.lean) cap.lean.gap(st, st.dec ? Infinity : (nx - st.nx) >>> 0);
  partial(cap, st);
  st.skip = st.chunk = st.hs = 0;
  st.sync = 0;
  st.lost = 1;
  st.nx = nx;
  cap.holes++;
}
function settle(cap, st) {
  if (st.wait != null) {
    st.wait = null;
    release(cap, st);
  }
  while (st.h && st.h.length) {
    jump(cap, st, st.h[0].s);
    release(cap, st);
  }
  partial(cap, st);
  if (st.in) settle(cap, st.in);
}
// the files of the capture (files.js) also need to know where each direction ended, and if that was seen
function bye(cap, st) {
  settle(cap, st);
  if (!cap.lean) return;
  const whole = st.fin !== undefined && ((st.nx - st.fin) | 0) >= 0;
  if (st.in) cap.lean.close(st.in, whole, st.fi);
  cap.lean.close(st, whole, st.fi);
}
function drain(cap) {
  if (!cap.fl) return;
  for (const st of cap.fl.values()) bye(cap, st);
}

/* The same bytes of a conversation, sent twice with different content. stream() keeps the first copy it saw and drops the other, so this looks
     before that. The last bytes of the whole capture stay in a ring of fixed size, and the segments of each direction are a chain through it:
     what is repeated later than that is counted as not compared. Only what was really captured is compared, on the same interface and network. */
const RING = 16 << 20;
const SEGS = 1 << 16;
const CHAIN = 64;
function clash(cap, st, pk, b, d, end) {
  const L = end - d;
  if (L <= 0 || cap.lean) return;
  const g =
    cap.ring ||
    (cap.ring = {
      b: new Uint8Array(RING),
      w: 0,
      n: 0,
      seq: new Uint32Array(SEGS),
      len: new Uint32Array(SEGS),
      at: new Float64Array(SEGS),
      no: new Uint32Array(SEGS),
      sc: new Uint32Array(SEGS),
      up: new Float64Array(SEGS),
    });
  const M = RING - 1;
  const Z = SEGS - 1;
  const s0 = (pk.fl & 2 ? pk.seq + 1 : pk.seq) >>> 0;
  const sc = ((((SEG << 12) ^ (pk.vlan || 0)) * 31) ^ (pk.vni === undefined ? 0 : pk.vni + 1)) >>> 0;
  if (st.hi === undefined) {
    st.hi = s0;
    st.seg = -1;
  }
  const ov = (st.hi - s0) | 0;
  if (ov > 0 && !(L === 1 && ov === 1)) {
    // a keepalive repeats one byte, and it may be any byte
    let diff = 0;
    let was = 0;
    let j = st.seg;
    let gone = 0;
    let m = 0;
    for (; j >= 0; j = g.up[j & Z]) {
      if (j < g.n - SEGS || g.w - g.at[j & Z] > RING || ++m > CHAIN) {
        gone = 1;
        break;
      }
      const k = j & Z;
      if (g.sc[k] !== sc) continue;
      const off = (g.seq[k] - s0) | 0;
      const a = Math.max(0, off);
      const z = Math.min(L, off + g.len[k]);
      let x = 0;
      for (let i = a, q = g.at[k] + a - off; i < z; i++, q++) if (b[d + i] !== g.b[q & M]) x++;
      if (x > diff) {
        diff = x;
        was = g.no[k];
      }
      if (a === 0 && z === L && !x) break;
    }
    if (diff) {
      const X = cap.clash || (cap.clash = { n: 0, L: [] });
      X.n++;
      if (X.L.length < 1000) X.L.push([was, pk.i, diff]);
    } else if (gone && j >= 0) cap.late = (cap.late || 0) + 1;
  }
  if (L > RING) return;
  const p = g.w & M;
  const one = Math.min(L, RING - p);
  const k = g.n & Z;
  g.b.set(b.subarray(d, d + one), p);
  if (one < L) g.b.set(b.subarray(d + one, end), 0);
  g.seq[k] = s0;
  g.len[k] = L;
  g.at[k] = g.w;
  g.no[k] = pk.i;
  g.sc[k] = sc;
  g.up[k] = st.seg;
  st.seg = g.n;
  g.w += L;
  g.n++;
  const e = (s0 + L) >>> 0;
  if (((e - st.hi) | 0) > 0) st.hi = e;
}

/* Between two segments, the clock of the sender and the clock of the capture advance the same. When only the capture jumped, its clock was
     changed, or the machine that captures slept. Only the clocks that beat at a known pace count, after a second or more of agreement */
const PACE = [10, 100, 250, 300, 1000];
function ticks(cap, st, pk) {
  const t = pk.t;
  const d = t - st.tt;
  if (st.tv0 < 0 || d < 0) {
    st.tv0 = st.tv = TSV;
    st.tt0 = st.tt = t;
    return;
  }
  if (d >= 5) {
    const own = (TSV - st.tv) | 0;
    const span = st.tt - st.tt0;
    const r = ((st.tv - st.tv0) | 0) / span;
    const hz = span >= 1 && own >= 0 ? PACE.find((z) => Math.abs(r / z - 1) < 0.1) : 0;
    if (hz) {
      const g = d - own / hz;
      const L = cap.leap || (cap.leap = []);
      if (L.length < 2000) L.push([st.tt, t, g, pk.src, pk.i]);
      if (g > 1) {
        st.tv0 = TSV;
        st.tt0 = t;
      }
    }
  }
  st.tv = TSV;
  st.tt = t;
}

function stream(cap, pk, b, d, end) {
  const M = cap.fl || ((cap.sb = cap.holes = 0), (cap.fl = new Map()));
  const syn = pk.fl & 2;
  if (!syn && !(pk.pl > 0) && !(cap.lean && pk.fl & 1)) return;
  const k = pk.src + ':' + pk.sp + '>' + pk.dst + ':' + pk.dp;
  let st = M.get(k);
  if (cap.lean && pk.fl & 1 && !syn) {
    if (st && st.fin === undefined) {
      st.fin = (pk.seq + pk.pl) >>> 0;
      st.fi = pk.i;
    }
    if (!(pk.pl > 0)) return;
  }
  if (!st || syn) {
    if (st) bye(cap, st);
    else if (M.size >= FLOWS) {
      let i = 0;
      for (const [x, s] of M) {
        bye(cap, s);
        if (s.peer) s.peer.peer = null;
        M.delete(x);
        if (++i >= FLOWS / 4) break;
      }
    }
    st = flow(pk, syn ? 1 : 0);
    if (syn) st.nx = (pk.seq + 1) >>> 0;
    const p = M.get(pk.dst + ':' + pk.dp + '>' + pk.src + ':' + pk.sp);
    if (p) {
      st.peer = p;
      p.peer = st;
    }
    if (cap.lean && pk.fl & 1) {
      st.fin = (pk.seq + pk.pl) >>> 0;
      st.fi = pk.i;
    }
    M.set(k, st);
  }
  if (!(pk.pl > 0)) return;
  if (TSV >= 0 && !cap.lean) ticks(cap, st, pk);
  clash(cap, st, pk, b, d, end);
  let len = pk.pl;
  let q = syn ? 0 : (pk.seq - st.nx) | 0;
  d = Math.min(d, end);
  if (q < -NEAR || (q > NEAR && q > st.skip)) {
    settle(cap, st);
    jump(cap, st, pk.seq);
    q = 0;
  }
  if (q < 0) {
    if (q + len <= 0) len = 0;
    else {
      d = Math.min(end, d - q);
      len += q;
      q = 0;
    }
  } // already seen, whole or in part
  if (len && q > 0 && !cap.lean && st.skip >= q + len && !(st.h && st.h.length)) {
    st.skip -= q;
    st.nx = pk.seq;
    q = 0;
  } // hole in the middle of something not read
  if (BOSS && len && !q && st.wait == null && early(st, pk, b, d, end)) st.wait = pk.ack;
  if (len && !q && st.wait == null) {
    feed(cap, st, b, d, end, len, pk);
    release(cap, st);
    if (BOSS) answer(cap, st.peer);
  } else if (len) {
    const h = (st.h = st.h || []);
    let i = h.length;
    while (i && ((h[i - 1].s - pk.seq) | 0) > 0) i--;
    if (!(i && h[i - 1].s === pk.seq && h[i - 1].len >= len)) {
      const x = b.slice(d, end);
      h.splice(i, 0, { s: pk.seq, b: x, len, pk });
      st.hb += x.length;
      cap.sb += x.length;
    }
    if (st.wait != null) {
      if (h.length > AWAIT) {
        st.wait = null;
        release(cap, st);
      }
    } else if (cap.lean ? h.length > 16384 || st.hb > POOL / 2 : h.length > HOLDN || st.hb > HOLD) {
      jump(cap, st, h[0].s);
      release(cap, st);
    }
  }
  if (cap.sb > (cap.lean ? POOL * 4 : POOL)) for (const s of M.values()) settle(cap, s);
  if (!pk.app) {
    const g = KIND[pk.sp] || KIND[pk.dp];
    if (g && !(b[d] === 22 && b[d + 1] === 3)) pk.app = g;
  }
}
