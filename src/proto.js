/* ---------- more protocols ----------
     Kafka, HTTP/2 and gRPC, QUIC, NFS, Kerberos, NTLM, SNMP, IKE, BGP and the industrial ones. Each parser returns a small
     object {k: protocol, ...} with only what a signature needs. On an error it carries cl (family), code and err (text). */
const hexs = (b, o, n) => {
  let s = '';
  for (let i = o; i < o + n; i++) s += hex2(b[i] || 0);
  return s;
};
// secrets in an address never reach the screen or a report
const SECRET =
  /([?&;](?:[\w.-]*(?:pass(?:word|wd)?|pwd|senha|clave|token|secret|api[_-]?key|apikey|signature|sig|session(?:id)?|sid|auth|jwt|code|credential|assertion|key))=)[^&;#\s]+/gi;
// http://user:password@host, and what a proxy receives: CONNECT user:password@host
const LOGIN = /([a-z][\w+.-]*:\/\/|\bCONNECT )[^\s\/?#]+@/gi;
const clean = (u) => {
  if (u.includes('@')) u = u.replace(LOGIN, '$1***@');
  return u.includes('=') ? u.replace(SECRET, '$1***') : u;
};
const shownUrl = (me, u) => (me === 'CONNECT' ? clean('CONNECT ' + u).slice(8) : clean(u));

/* DER: t tag, s start and e end of the content, n next element */
function der(b, p, end) {
  if (p + 2 > end) return null;
  const t = b[p];
  let l = b[p + 1];
  let s = p + 2;
  if (l & 128) {
    const k = l & 127;
    if (k < 1 || k > 4 || s + k > end) return null;
    l = 0;
    for (let i = 0; i < k; i++) l = l * 256 + b[s + i];
    s += k;
  }
  return { t, s, e: Math.min(end, s + l), n: s + l };
}
const ders = (b, x, end) => {
  const r = {};
  if (x) {
    for (let p = x.s; p < x.e;) {
      const y = der(b, p, end);
      if (!y) break;
      if (r[y.t] === undefined) r[y.t] = y;
      p = y.n;
    }
  }
  return r;
};
const derInt = (b, x) => {
  let v = 0;
  if (!x) return undefined;
  for (let i = x.s; i < x.e && i < x.s + 6; i++) v = v * 256 + b[i];
  return v;
};
const inside = (b, x, end) => (x ? der(b, x.s, end) : null); // [n] EXPLICIT something

/* Kerberos (RFC 4120): who asks for what, and with which cipher the ticket came */
const kname = (b, x, end) => {
  const q = inside(b, x, end);
  const l = q && inside(b, ders(b, q, end)[0xa1], end);
  const a = [];
  if (l) {
    for (let p = l.s; p < l.e;) {
      const y = der(b, p, end);
      if (!y) break;
      a.push(ascii(b, y.s, y.e, 80));
      p = y.n;
    }
  }
  return a.join('/');
};
const ketype = (b, x, end) => {
  const q = inside(b, x, end);
  return q ? derInt(b, inside(b, ders(b, q, end)[0xa0], end)) : undefined;
};
function parseKRB(b, p, end) {
  const m = { 0x6a: 'asq', 0x6b: 'asp', 0x6c: 'tgq', 0x6d: 'tgp', 0x7e: 'err' }[b[p]];
  if (!m) return null;
  const x = der(b, p, end);
  const q = x && inside(b, x, end);
  if (!q || q.t !== 0x30) return null;
  const f = ders(b, q, end);
  const r = { k: 'krb', m };
  if (m === 'err') {
    const c = derInt(b, inside(b, f[0xa6], end));
    if (c === undefined) return r;
    r.code = c;
    r.err = KRB[c] || 'code ' + c;
    r.cl =
      c === 37
        ? 'skew'
        : c === 7
          ? 'spn'
          : c === 14
            ? 'enc'
            : [18, 23, 24].includes(c)
              ? 'pass'
              : c === 25
                ? ''
                : 'err';
    return r;
  }
  if (m === 'asq' || m === 'tgq') {
    const pa = inside(b, f[0xa3], end);
    if (pa) {
      for (let o = pa.s; o < pa.e;) {
        const y = der(b, o, end);
        if (!y) break;
        const t = derInt(b, inside(b, ders(b, y, end)[0xa1], end));
        if (t === 2 || t === 16 || t === 17 || t === 136 || t === 138) r.pa = 1;
        o = y.n;
      }
    }
    const y = inside(b, f[0xa4], end);
    const g = y && ders(b, y, end);
    if (g) {
      r.cn = kname(b, g[0xa1], end);
      r.sn = kname(b, g[0xa3], end);
    }
    return r;
  }
  r.cn = kname(b, f[0xa4], end);
  const t = inside(b, f[0xa5], end);
  const k = t && inside(b, t, end);
  const g = k && ders(b, k, end);
  if (g) {
    r.sn = kname(b, g[0xa2], end);
    r.et = ketype(b, g[0xa3], end);
  }
  return r;
}

/* NTLM sign-in inside SMB: message 3 carries the answer of the client. 24 bytes is the old, breakable format */
function ntlmssp(b, o, end) {
  const i = find(b, o, end, 'NTLMSSP', 700);
  if (i < 0 || i + 44 > end || b[i + 8] !== 3) return null;
  const l = b[i + 20] | (b[i + 21] << 8);
  const n = b[i + 36] | (b[i + 37] << 8);
  const p = i + le32(b, i + 40);
  return { v1: l === 24 ? 1 : 0, anon: l ? 0 : 1, user: n && p + n <= end ? utf16(b, p, p + n, 40) : '' };
}

/* Kafka: the answer only says which request it belongs to, so the client side is remembered */
const KFK = {
  2: 'CORRUPT_MESSAGE',
  3: 'UNKNOWN_TOPIC_OR_PARTITION',
  5: 'LEADER_NOT_AVAILABLE',
  6: 'NOT_LEADER_OR_FOLLOWER',
  7: 'REQUEST_TIMED_OUT',
  8: 'BROKER_NOT_AVAILABLE',
  9: 'REPLICA_NOT_AVAILABLE',
  10: 'MESSAGE_TOO_LARGE',
  13: 'NETWORK_EXCEPTION',
  14: 'COORDINATOR_LOAD_IN_PROGRESS',
  15: 'COORDINATOR_NOT_AVAILABLE',
  16: 'NOT_COORDINATOR',
  17: 'INVALID_TOPIC_EXCEPTION',
  19: 'NOT_ENOUGH_REPLICAS',
  20: 'NOT_ENOUGH_REPLICAS_AFTER_APPEND',
  29: 'TOPIC_AUTHORIZATION_FAILED',
  30: 'GROUP_AUTHORIZATION_FAILED',
  31: 'CLUSTER_AUTHORIZATION_FAILED',
  33: 'UNSUPPORTED_SASL_MECHANISM',
  34: 'ILLEGAL_SASL_STATE',
  35: 'UNSUPPORTED_VERSION',
  41: 'NOT_CONTROLLER',
  42: 'INVALID_REQUEST',
  53: 'TRANSACTIONAL_ID_AUTHORIZATION_FAILED',
  56: 'KAFKA_STORAGE_ERROR',
  58: 'SASL_AUTHENTICATION_FAILED',
  87: 'INVALID_RECORD',
};
const KFC = (c) =>
  [29, 30, 31, 33, 34, 53, 58].includes(c)
    ? 'auth'
    : [5, 6, 7, 8, 9, 13, 15, 19, 20, 56].includes(c)
      ? 'broker'
      : 'err';
const FLEX = { 0: 9, 1: 12, 3: 9, 10: 3, 11: 6, 17: 99, 18: 3, 36: 2 }; // first version of each request that uses the compact format
function kafkaErr(b, o, end, key, ver) {
  const fx = ver >= FLEX[key];
  let p = o;
  let thr = 0;
  let bad = 0;
  const need = (n) => {
    if (p + n > end) throw 0;
  };
  const i16 = () => {
    need(2);
    p += 2;
    return (((b[p - 2] << 8) | b[p - 1]) << 16) >> 16;
  };
  const i32 = () => {
    need(4);
    p += 4;
    return u32(b, p - 4) | 0;
  };
  const vi = () => {
    let v = 0;
    let s = 0;
    let c;
    do {
      need(1);
      c = b[p++];
      v |= (c & 127) << s;
      s += 7;
    } while (c & 128 && s < 35);
    return v >>> 0;
  };
  const len = () => (fx ? vi() - 1 : i32());
  const str = () => {
    const l = fx ? vi() - 1 : i16();
    if (l > 0) p += l;
  };
  const tag = () => {
    if (fx) {
      for (let n = vi(); n > 0; n--) {
        vi();
        p += vi();
      }
    }
  };
  const see = (c) => {
    if (c > 0 && !bad) bad = c;
  };
  try {
    if (fx && key !== 18) tag(); // header of the answer
    if (key === 17 || key === 18 || key === 36) see(i16());
    else if (key === 10) {
      if (ver >= 1) thr = i32();
      if (ver < 4) see(i16());
    } else if (key === 11) {
      if (ver >= 2) thr = i32();
      see(i16());
    } else if (key === 3) {
      if (ver >= 3) thr = i32();
      for (let n = len(); n > 0; n--) {
        i32();
        str();
        i32();
        if (ver >= 1) str();
        tag();
      }
      if (ver >= 2) str();
      if (ver >= 1) i32();
      for (let n = len(); n > 0 && !bad; n--) {
        see(i16());
        str();
        if (ver >= 10) p += 16;
        if (ver >= 1) p++;
        for (let m = len(); m > 0; m--) {
          see(i16());
          i32();
          i32();
          if (ver >= 7) i32();
          for (let z = 0; z < (ver >= 5 ? 3 : 2); z++) p += 4 * Math.max(0, len());
          tag();
        }
        if (ver >= 8) i32();
        tag();
      }
    } else if (key === 1) {
      if (ver >= 1) thr = i32();
      if (ver >= 7) {
        see(i16());
        i32();
      }
      if (!bad && ver <= 11) {
        for (let n = len(); n > 0 && !bad; n--) {
          str();
          if (len() > 0) {
            i32();
            see(i16());
          }
          break;
        }
      }
    } else if (key === 0) {
      for (let n = len(); n > 0; n--) {
        if (ver < 13) str();
        else p += 16;
        for (let m = len(); m > 0; m--) {
          i32();
          see(i16());
          p += 8;
          if (ver >= 2) p += 8;
          if (ver >= 5) p += 8;
          if (ver >= 8) {
            for (let z = len(); z > 0; z--) {
              i32();
              str();
              tag();
            }
            str();
          }
          tag();
        }
        tag();
      }
      if (ver >= 1) thr = i32();
    }
  } catch {}
  return { bad, thr: thr > 0 && thr < 36e5 ? thr : 0 };
}
function parseKafka(st, b, o, end, srv) {
  if (o + 12 > end) return { k: 'kafka' };
  if (!srv) {
    const key = u16(b, o + 4);
    const ver = u16(b, o + 6);
    if (key > 100 || ver > 25) return null;
    const m = (st.kf = st.kf || new Map());
    if (m.size > 2000) m.clear();
    m.set(u32(b, o + 8), [key, ver]);
    return { k: 'kafka' };
  }
  const m = st.peer && st.peer.kf;
  const q = m && m.get(u32(b, o + 4));
  if (!q) return { k: 'kafka' };
  m.delete(u32(b, o + 4));
  if (FLEX[q[0]] === undefined) return { k: 'kafka' };
  const r = kafkaErr(b, o + 8, end, q[0], q[1]);
  const a = { k: 'kafka' };
  if (r.thr) a.thr = r.thr / 1000;
  if (r.bad && !(r.bad === 35 && q[0] === 18)) {
    a.code = r.bad;
    a.err = KFK[r.bad] || 'code ' + r.bad;
    a.cl = KFC(r.bad);
  }
  return a; // 35 on key 18 is how versions are agreed
}

/* HTTP/2 without TLS: frames, and the headers of each stream (HPACK, RFC 7541) */
const HST =
  ':authority,:method=GET,:method=POST,:path=/,:path=/index.html,:scheme=http,:scheme=https,:status=200,:status=204,:status=206,:status=304,:status=400,:status=404,:status=500,accept-charset,accept-encoding=gzip; deflate,accept-language,accept-ranges,accept,access-control-allow-origin,age,allow,authorization,cache-control,content-disposition,content-encoding,content-language,content-length,content-location,content-range,content-type,cookie,date,etag,expect,expires,from,host,if-match,if-modified-since,if-none-match,if-range,if-unmodified-since,last-modified,link,location,max-forwards,proxy-authenticate,proxy-authorization,range,referer,refresh,retry-after,server,set-cookie,strict-transport-security,transfer-encoding,user-agent,vary,via,www-authenticate'
    .split(',')
    .map((x) => {
      const i = x.indexOf('=', 1);
      return i < 0 ? [x, ''] : [x.slice(0, i), x.slice(i + 1).replace(';', ',')];
    });
// lengths of the Huffman codes of the 256 byte values; the codes follow from them, because the table is canonical
const HL =
  '13,23,28*7,24,30,28*2,30,28*8,30,28*9,6,10*2,12,13,6,8,11,10*2,8,11,8,6*3,5*3,6*7,7,8,15,6,12,10,13,6,7*22,8,7,8,13,19,13,14,6,15,5,6,5,6,5,6*3,5,7*2,6*3,5,6,7,6,5*2,6,7*5,15,11,14,13,28,20,22,20*2,22*3,23,22,23*5,24,23,24*2,22,23,24,23*4,21,22,23,22,23*2,24,22,21,20,22*2,23*2,21,23,22*2,24,21,22,23*2,21*2,22,21,23,22,23*2,20,22*3,23,22*2,23,26*2,20,19,22,23,22,25,26*3,27*2,26,24,25,19,21,26,27*2,26,27,24,21*2,26*2,28,27*3,20,24,20,21,22,21*2,23,22*2,25*2,24*2,26,23,26,27,26*2,27*5,28,27*5,26'
    .split(',')
    .flatMap((x) => {
      const [l, n] = x.split('*');
      return Array(+(n || 1)).fill(+l);
    });
let HUF = null;
function unhuff(b, o, end) {
  if (!HUF) {
    HUF = new Map();
    let c = 0;
    let l = 0;
    HL.map((x, i) => [x, i])
      .sort((x, y) => x[0] - y[0] || x[1] - y[1])
      .forEach(([n, s]) => {
        c = l ? (c + 1) * 2 ** (n - l) : 0;
        l = n;
        HUF.set(n * 2 ** 30 + c, s);
      });
  }
  let s = '';
  let c = 0;
  let l = 0;
  for (let i = o; i < end; i++) {
    for (let k = 7; k >= 0; k--) {
      c = c * 2 + ((b[i] >> k) & 1);
      l++;
      const v = HUF.get(l * 2 ** 30 + c);
      if (v !== undefined) {
        s += String.fromCharCode(v);
        c = l = 0;
      } else if (l > 30) return s;
    }
  }
  return s;
}
function hpack(h, b, o, end) {
  const out = [];
  const int = (n) => {
    const m = (1 << n) - 1;
    let v = b[o++] & m;
    if (v === m) {
      let s = 0;
      let c;
      do {
        if (o >= end) throw 0;
        c = b[o++];
        v += (c & 127) * 2 ** s;
        s += 7;
      } while (c & 128 && s < 29);
    }
    return v;
  };
  const str = () => {
    const z = b[o] & 128;
    const l = int(7);
    if (o + l > end) throw 0;
    const s = z ? unhuff(b, o, o + l) : latin(b, o, o + l);
    o += l;
    return s;
  };
  const at = (i) => (i < 62 ? HST[i - 1] : h.t[i - 62]);
  const add = (x) => {
    h.t.unshift(x);
    h.z += x[0].length + x[1].length + 32;
    while (h.z > h.m && h.t.length) {
      const y = h.t.pop();
      h.z -= y[0].length + y[1].length + 32;
    }
  };
  try {
    while (o < end && out.length < 200) {
      const c = b[o];
      if (c & 128) {
        const x = at(int(7));
        if (!x) throw 0;
        out.push(x);
      } else if ((c & 0xe0) === 0x20) {
        h.m = Math.min(65536, int(5));
        while (h.z > h.m && h.t.length) {
          const y = h.t.pop();
          h.z -= y[0].length + y[1].length + 32;
        }
      } else {
        const inc = c & 64;
        const i = int(inc ? 6 : 4);
        const nm = i ? (at(i) || [''])[0] : str();
        const x = [nm, str()];
        if (inc) add(x);
        out.push(x);
      }
    }
  } catch {
    h.bad = 1;
  }
  return out;
}
const H2E = [
  'NO_ERROR',
  'PROTOCOL_ERROR',
  'INTERNAL_ERROR',
  'FLOW_CONTROL_ERROR',
  'SETTINGS_TIMEOUT',
  'STREAM_CLOSED',
  'FRAME_SIZE_ERROR',
  'REFUSED_STREAM',
  'CANCEL',
  'COMPRESSION_ERROR',
  'CONNECT_ERROR',
  'ENHANCE_YOUR_CALM',
  'INADEQUATE_SECURITY',
  'HTTP_1_1_REQUIRED',
];
const GRPC = [
  'OK',
  'CANCELLED',
  'UNKNOWN',
  'INVALID_ARGUMENT',
  'DEADLINE_EXCEEDED',
  'NOT_FOUND',
  'ALREADY_EXISTS',
  'PERMISSION_DENIED',
  'RESOURCE_EXHAUSTED',
  'FAILED_PRECONDITION',
  'ABORTED',
  'OUT_OF_RANGE',
  'UNIMPLEMENTED',
  'INTERNAL',
  'UNAVAILABLE',
  'DATA_LOSS',
  'UNAUTHENTICATED',
];
const h2 = (st) => st.h2 || (st.peer && st.peer.h2);
// the headers h of HTTP/2 or HTTP/3 as a request, and as the answer to the request q. n: which of the two
function asks(h, n) {
  const u = h[':path'] || '/';
  return {
    k: 'http',
    ...n,
    me: h[':method'],
    url: clean(u),
    host: (h[':authority'] || h.host || '').replace(/^.*@/, '').replace(/:\d+$/, ''),
    basic: /^Basic /i.test(h.authorization || ''),
    au: h.authorization || h['x-auth-token'] || h['x-api-key'] ? 1 : 0,
    tk: token(
      '\r\n' +
        ['authorization', 'x-auth-token', 'x-api-key'].map((k) => (h[k] ? k + ': ' + h[k] + '\r\n\r\n' : '')).join(''),
      u,
    ),
    atk: ATTACK.test(u),
    grpc: /^application\/grpc/.test(h['content-type'] || '') ? 1 : 0,
    ua: h['user-agent'] || '',
  };
}
function answers(h, n, q) {
  if (h['grpc-status'] !== undefined) {
    const c = +h['grpc-status'] || 0;
    return {
      k: 'grpc',
      st: c,
      url: q ? q.url : '',
      ...(c
        ? {
            code: c,
            err: GRPC[c] || 'code ' + c,
            cl: c === 16 || c === 7 ? 'auth' : c === 14 || c === 4 || c === 8 ? 'down' : 'err',
          }
        : {}),
    };
  }
  if (h[':status']) {
    const s = +h[':status'];
    if (q && q.grpc && s === 200) return { k: 'grpc', st: 0 };
    const r = { k: 'http', ...n, st: s, txt: '', q: q || {}, sv: h.server || '' };
    if (h['set-cookie']) lbCookie(r, h['set-cookie']);
    return r;
  }
  return null;
}
function parseH2(st, b, o, end) {
  const t = b[o + 3];
  const fl = b[o + 4];
  const sid = u32(b, o + 5) & 0x7fffffff;
  let p = o + 9;
  if (t === 7 && p + 8 <= end) {
    const c = u32(b, p + 4);
    return c
      ? {
          k: 'h2',
          m: 'GOAWAY',
          cl: [1, 3, 4, 5, 6, 9].includes(c) ? 'proto' : 'goaway',
          code: c,
          err: H2E[c] || 'code ' + c,
        }
      : { k: 'h2', m: 'GOAWAY' };
  }
  if (t === 3 && p + 4 <= end) {
    const c = u32(b, p);
    return c && c !== 8
      ? {
          k: 'h2',
          m: 'RST_STREAM',
          cl: [1, 3, 4, 5, 6, 9].includes(c) ? 'proto' : 'rst',
          code: c,
          err: H2E[c] || 'code ' + c,
        }
      : { k: 'h2', m: 'RST_STREAM' };
  }
  if (t === 0 && st.h2a) {
    const w = st.h2a.get(sid);
    if (w) {
      st.h2a.delete(sid);
      const q = fl & 8 ? p + 1 : p;
      const z = fl & 8 ? end - b[p] : end;
      if (z > q) bodyMore(w[0], b, q, z, hct(w[1]), w[1]['content-encoding']);
    }
  }
  if (t !== 1 && t !== 9 && t !== 5) return { k: 'h2' };
  let e = end;
  if (t !== 9 && fl & 8) {
    e -= b[p];
    p++;
  }
  if (t === 1 && fl & 32) p += 5;
  if (t === 5) p += 4;
  if (t === 9 && st.hf) {
    const x = new Uint8Array(st.hf.length + end - p);
    x.set(st.hf);
    x.set(b.subarray(p, end), st.hf.length);
    b = x;
    p = 0;
    e = x.length;
  }
  if (!(fl & 4)) {
    if (e - p < 65536) st.hf = b.slice(p, e);
    return { k: 'h2' };
  }
  st.hf = null;
  const hk = (st.hk = st.hk || { t: [], z: 0, m: 4096, bad: 0 });
  if (hk.bad) return { k: 'h2' };
  const h = Object.fromEntries(hpack(hk, b, p, e).reverse());
  const S = (st.h2s = st.h2s || new Map());
  if (t === 5) return { k: 'h2' };
  if (h[':method']) {
    const q = asks(h, { h2: 1 });
    if (S.size > 5000) S.clear();
    S.set(sid, q);
    return q;
  }
  const R = st.peer && st.peer.h2s;
  const q = R && R.get(sid);
  if (fl & 1 && R) R.delete(sid);
  const r = answers(h, { h2: 1 }, q);
  if (r && r.k === 'http' && !(fl & 1)) {
    const A = (st.h2a = st.h2a || new Map());
    if (A.size > 1000) A.clear();
    A.set(sid, [r, h]);
  }
  return r || { k: 'h2' };
}

/* NFS over RPC */
const NFSE = {
  1: 'PERM',
  5: 'IO',
  13: 'ACCES',
  19: 'NODEV',
  27: 'FBIG',
  28: 'NOSPC',
  30: 'ROFS',
  69: 'DQUOT',
  70: 'STALE',
  10001: 'BADHANDLE',
  10006: 'SERVERFAULT',
  10008: 'DELAY',
  10011: 'EXPIRED',
  10013: 'GRACE',
  10018: 'RESOURCE',
  10022: 'STALE_CLIENTID',
  10023: 'STALE_STATEID',
  10024: 'OLD_STATEID',
  10025: 'BAD_STATEID',
  10026: 'BAD_SEQID',
  10033: 'LEASE_MOVED',
  10052: 'BADSESSION',
  10053: 'BADSLOT',
  10055: 'CONN_NOT_BOUND_TO_SESSION',
  10063: 'SEQ_MISORDERED',
  10078: 'DEADSESSION',
};
function parseNFS(b, p, end) {
  if (p + 24 > end) return { k: 'nfs' };
  const x = u32(b, p);
  const t = u32(b, p + 4);
  if (t === 0) {
    if (u32(b, p + 8) !== 2 || u32(b, p + 12) !== 100003) return null;
    return { k: 'nfs', x, call: 1, proc: u32(b, p + 20) };
  }
  if (t !== 1) return null;
  const r = { k: 'nfs', x, rep: 1 };
  if (u32(b, p + 8) === 1) {
    return { ...r, cl: 'err', code: 'RPC', err: u32(b, p + 12) === 1 ? 'AUTH_ERROR' : 'RPC_MISMATCH' };
  }
  const q = p + 20 + ((u32(b, p + 16) + 3) & ~3);
  if (q + 4 > end) return r;
  const a = u32(b, q);
  if (a) {
    return a < 6
      ? {
          ...r,
          cl: 'err',
          code: 'RPC',
          err: ['', 'PROG_UNAVAIL', 'PROG_MISMATCH', 'PROC_UNAVAIL', 'GARBAGE_ARGS', 'SYSTEM_ERR'][a],
        }
      : r;
  }
  if (q + 8 > end) return r;
  const s = u32(b, q + 4);
  const e = NFSE[s];
  return e
    ? {
        ...r,
        cl: s >= 10011 && s !== 10018 ? 'sess' : s === 10008 ? '' : 'err',
        code: s,
        err: 'NFS4ERR_'.replace('4', s < 10000 ? '' : '4') + e,
      }
    : r;
}

/* QUIC: only what travels in the clear, version and packet type. What is inside takes the keys of the person: quic.js */
const QS = { k: 'quic', sh: 1 };
const QT = ['Initial', '0-RTT', 'Handshake', 'Retry'];
const qver = (v) =>
  v === 1
    ? 'v1'
    : v === 0x6b3343cf
      ? 'v2'
      : v >>> 8 === 0xff0000
        ? 'draft-' + (v & 255)
        : v >>> 24 === 0x51
          ? ascii([v >>> 24, (v >>> 16) & 255, (v >>> 8) & 255, v & 255], 0, 4, 4)
          : '0x' + v.toString(16);
function parseQUIC(b, o, end) {
  if (!(b[o] & 128)) return b[o] & 64 ? QS : null;
  if (o + 7 > end) return null;
  const v = u32(b, o + 1);
  if (v === 0) {
    const p = o + 6 + b[o + 5];
    const q = p + 1 + b[p];
    const a = [];
    for (let i = q; i + 4 <= end && a.length < 8; i += 4) a.push(qver(u32(b, i)));
    return a.length ? { k: 'quic', ty: 'Version Negotiation', vn: a } : null;
  }
  if (v !== 1 && v !== 0x6b3343cf && v >>> 8 !== 0xff0000) return v >>> 24 === 0x51 ? { k: 'quic', v: qver(v) } : null;
  const t = (b[o] >> 4) & 3;
  return { k: 'quic', v: qver(v), ty: QT[v === 0x6b3343cf ? (t + 3) & 3 : t] };
}

/* IKE: the first exchange travels in the clear, and so do its refusals */
const IKN = {
  1: 'UNSUPPORTED_CRITICAL_PAYLOAD',
  4: 'INVALID_IKE_SPI',
  5: 'INVALID_MAJOR_VERSION',
  7: 'INVALID_SYNTAX',
  9: 'INVALID_MESSAGE_ID',
  11: 'INVALID_SPI',
  14: 'NO_PROPOSAL_CHOSEN',
  17: 'INVALID_KE_PAYLOAD',
  18: 'INVALID_ID_INFORMATION',
  23: 'INVALID_HASH_INFORMATION',
  24: 'AUTHENTICATION_FAILED',
  29: 'UNSUPPORTED_EXCHANGE_TYPE',
};
function parseIKE(b, o, end) {
  if (o + 28 > end) return null;
  const v = b[o + 17] >> 4;
  if (v !== 1 && v !== 2) return null;
  const x = b[o + 18];
  const fl = b[o + 19];
  const r = {
    k: 'ike',
    v,
    x,
    spi: hexs(b, o, 8),
    rsp: v === 2 ? (fl >> 5) & 1 : hexs(b, o + 8, 8) !== '0000000000000000' ? 1 : 0,
    mid: u32(b, o + 20),
  };
  if (v === 1 && fl & 1) return r;
  let n = b[o + 16];
  let p = o + 28;
  for (let k = 0; k < 20 && n && p + 4 <= end && n !== 46 && n !== 53; k++) {
    const l = u16(b, p + 2);
    if (l < 4) break;
    if (n === (v === 2 ? 41 : 11)) {
      const q = p + (v === 2 ? 4 : 8);
      const t = u16(b, q + 2);
      if (q + 4 <= end && IKN[t] && !(v === 2 && t === 17)) {
        r.code = t;
        r.err = IKN[t];
      }
    }
    n = b[p];
    p += l;
  }
  return r;
}

/* BGP: routes announced and withdrawn, and the reason of a shutdown */
const BGPN = {
  1: ['Message Header Error'],
  2: [
    'OPEN Message Error',
    'Unsupported Version',
    'Bad Peer AS',
    'Bad BGP Identifier',
    'Unsupported Optional Parameter',
    '',
    'Unacceptable Hold Time',
    'Unsupported Capability',
  ],
  3: ['UPDATE Message Error'],
  4: ['Hold Timer Expired'],
  5: ['Finite State Machine Error'],
  6: [
    'Cease',
    'Maximum Number of Prefixes Reached',
    'Administrative Shutdown',
    'Peer De-configured',
    'Administrative Reset',
    'Connection Rejected',
    'Other Configuration Change',
    'Connection Collision Resolution',
    'Out of Resources',
    'Hard Reset',
    'BFD Down',
  ],
};
const pfx = (b, p, end, v6) => {
  const a = [];
  while (p < end && a.length < 200) {
    const l = b[p];
    const n = (l + 7) >> 3;
    if (l > (v6 ? 128 : 32) || p + 1 + n > end) break;
    const x = new Uint8Array(16);
    x.set(b.subarray(p + 1, p + 1 + n));
    a.push((v6 ? ip6(x, 0) : ip4(x, 0)) + '/' + l);
    p += 1 + n;
  }
  return a;
};
// are the numbers of the path 2 or 4 bytes long? Only one of the two sizes fits the attribute
const asw = (b, q, e) => {
  for (const w of [4, 2]) {
    let z = q;
    while (z + 2 <= e && (b[z] === 1 || b[z] === 2) && b[z + 1]) z += 2 + b[z + 1] * w;
    if (z === e) return w;
  }
  return 0;
};
function parseBGP(b, d, end) {
  const r = { k: 'bgp', ty: b[d + 18], code: b[d + 19], sub: b[d + 20] };
  if (r.ty === 3) {
    const t = BGPN[r.code] || [];
    r.err = (t[0] || 'code ' + r.code) + (t[r.sub] && r.sub ? ': ' + t[r.sub] : '');
  }
  if (r.ty === 1 && d + 29 <= end) {
    r.as = u16(b, d + 20);
    for (let p = d + 29; p + 2 <= end; p += 2 + b[p + 1]) {
      if (b[p] === 2) {
        for (let q = p + 2; q + 2 <= Math.min(end, p + 2 + b[p + 1]); q += 2 + b[q + 1]) {
          if (b[q] === 65 && b[q + 1] === 4 && q + 6 <= end) r.as = u32(b, q + 2);
        }
      }
    }
  }
  if (r.ty === 2) {
    let p = d + 19;
    const e = Math.min(end, d + u16(b, d + 16));
    const wl = u16(b, p);
    p += 2;
    const wd = pfx(b, p, Math.min(e, p + wl));
    p += wl;
    const al = u16(b, p);
    p += 2;
    const ae = Math.min(e, p + al);
    let up = [];
    while (p + 3 <= ae) {
      const x = b[p] & 16;
      const l = x ? u16(b, p + 2) : b[p + 2];
      const q = p + (x ? 4 : 3);
      const t = b[p + 1];
      if (t === 2 || t === 17) {
        const w = t === 17 ? 4 : asw(b, q, Math.min(ae, q + l));
        const o = [];
        for (let z = q; w && z + 2 <= Math.min(ae, q + l);) {
          const n = b[z + 1];
          for (let i = 0; i < n && z + 2 + (i + 1) * w <= ae; i++) {
            if (b[z] === 2 || b[z] === 1) o.push(w === 4 ? u32(b, z + 2 + i * 4) : u16(b, z + 2 + i * 2));
          }
          z += 2 + n * w;
        }
        if (o.length && (t === 17 || !r.path)) r.path = o;
      }
      if ((t === 14 || t === 15) && q + 3 <= ae && b[q + 2] === 1 && u16(b, q) <= 2) {
        const v = u16(b, q) === 2;
        if (t === 15) wd.push(...pfx(b, q + 3, Math.min(ae, q + l), v));
        else up.push(...pfx(b, q + 5 + b[q + 3], Math.min(ae, q + l), v));
      }
      p = q + l;
    }
    up = up.concat(pfx(b, ae, e));
    if (wd.length) r.wd = wd;
    if (up.length) r.up = up;
  }
  return r;
}

/* industrial networks */
const MBX = {
  1: 'ILLEGAL FUNCTION',
  2: 'ILLEGAL DATA ADDRESS',
  3: 'ILLEGAL DATA VALUE',
  4: 'SERVER DEVICE FAILURE',
  5: 'ACKNOWLEDGE',
  6: 'SERVER DEVICE BUSY',
  8: 'MEMORY PARITY ERROR',
  10: 'GATEWAY PATH UNAVAILABLE',
  11: 'GATEWAY TARGET DEVICE FAILED TO RESPOND',
};
const MBW = {
  5: 'Write Single Coil',
  6: 'Write Single Register',
  15: 'Write Multiple Coils',
  16: 'Write Multiple Registers',
  22: 'Mask Write Register',
  23: 'Read/Write Multiple Registers',
};
function parseModbus(b, d, end, srv) {
  if (d + 8 > end || u16(b, d + 2)) return null;
  const f = b[d + 7];
  if (srv) {
    return f & 128 && b[d + 8] !== 5
      ? { k: 'modbus', fc: f & 127, code: b[d + 8], err: MBX[b[d + 8]] || 'code ' + b[d + 8] }
      : { k: 'modbus', fc: f };
  }
  return MBW[f] ? { k: 'modbus', fc: f, wr: MBW[f] } : { k: 'modbus', fc: f };
}
const S7W = { 5: 'Write Var', 0x1a: 'Request Download', 0x1b: 'Download Block', 0x28: 'PLC Control', 0x29: 'PLC Stop' };
const S7E = {
  0x81: 'APPLICATION_RELATIONSHIP',
  0x82: 'OBJECT_DEFINITION',
  0x83: 'NO_RESOURCES_AVAILABLE',
  0x84: 'ERROR_ON_SERVICE_PROCESSING',
  0x85: 'ERROR_ON_SUPPLIES',
  0x87: 'ACCESS_ERROR',
};
function parseS7(b, d, end) {
  const p = d + 5 + b[d + 4];
  if (b[d] !== 3 || p + 12 > end || b[p] !== 0x32) return null;
  const t = b[p + 1];
  if (t === 1) {
    const f = b[p + 10];
    return S7W[f] ? { k: 's7', fc: f, wr: S7W[f] } : { k: 's7', fc: f };
  }
  if ((t === 2 || t === 3) && b[p + 10]) {
    return {
      k: 's7',
      code: b[p + 10].toString(16) + '.' + b[p + 11].toString(16),
      err: S7E[b[p + 10]] || 'class 0x' + b[p + 10].toString(16),
    };
  }
  return { k: 's7' };
}
const DNW = {
  3: 'Select',
  4: 'Operate',
  5: 'Direct Operate',
  6: 'Direct Operate No Ack',
  13: 'Cold Restart',
  14: 'Warm Restart',
  16: 'Initialize Application',
  18: 'Stop Application',
};
const crcDNP = (b, o, n) => {
  let c = 0;
  for (let i = o; i < o + n; i++) {
    c ^= b[i];
    for (let k = 0; k < 8; k++) c = c & 1 ? (c >> 1) ^ 0xa6bc : c >> 1;
  }
  return ~c & 0xffff;
};
function parseDNP3(b, d, end) {
  if (b[d] !== 5 || b[d + 1] !== 0x64 || d + 10 > end || (b[d + 8] | (b[d + 9] << 8)) !== crcDNP(b, d, 8)) return null;
  if (d + 13 > end || b[d + 2] < 8 || !(b[d + 10] & 0x40)) return { k: 'dnp3' };
  const f = b[d + 12];
  if (f === 129 || f === 130) {
    if (d + 15 > end || b[d + 2] < 10) return { k: 'dnp3' };
    const i1 = b[d + 13];
    const i2 = b[d + 14];
    const e = [
      i2 & 1 && 'FUNCTION NOT SUPPORTED',
      i2 & 2 && 'OBJECT UNKNOWN',
      i2 & 4 && 'PARAMETER ERROR',
      i2 & 8 && 'EVENT BUFFER OVERFLOW',
      i2 & 32 && 'CONFIGURATION CORRUPT',
      i1 & 64 && 'DEVICE TROUBLE',
    ].filter(Boolean);
    return e.length ? { k: 'dnp3', code: 'IIN ' + hex2(i1) + hex2(i2), err: e.join(', ') } : { k: 'dnp3' };
  }
  return DNW[f] ? { k: 'dnp3', fc: f, wr: DNW[f] } : { k: 'dnp3', fc: f };
}
const BNE = {
  0: 'device',
  1: 'object',
  2: 'property',
  3: 'resources',
  4: 'security',
  5: 'services',
  6: 'vt',
  7: 'communication',
};
const BNW = {
  15: 'WriteProperty',
  16: 'WritePropertyMultiple',
  17: 'DeviceCommunicationControl',
  20: 'ReinitializeDevice',
};
function parseBACnet(b, d, end) {
  if (b[d] !== 0x81 || d + 6 > end) return null;
  let p = d + (b[d + 1] === 4 ? 10 : 4);
  if (b[p] !== 1) return { k: 'bacnet' };
  const c = b[p + 1];
  p += 2;
  if (c & 0x80) return { k: 'bacnet' };
  if (c & 0x20) p += 3 + b[p + 2];
  if (c & 8) p += 3 + b[p + 2];
  if (c & 0x20) p++;
  if (p + 3 > end) return { k: 'bacnet' };
  const t = b[p] >> 4;
  if (t === 0) {
    const s = b[p + (b[p] & 8 ? 5 : 3)];
    return BNW[s] ? { k: 'bacnet', fc: s, wr: BNW[s] } : { k: 'bacnet', fc: s };
  }
  if (t === 5) {
    const s = b[p + 2];
    let q = p + 3;
    if (b[q] === 0x0e) q++;
    const cl = b[q] === 0x91 ? b[q + 1] : 99;
    const co = b[q + 2] === 0x91 ? b[q + 3] : 0;
    return {
      k: 'bacnet',
      code: cl + '.' + co,
      err: 'Error, class ' + (BNE[cl] || cl) + ', code ' + co + ' (service ' + s + ')',
    };
  }
  if (t === 6 || t === 7) {
    return {
      k: 'bacnet',
      code: (t === 6 ? 'reject.' : 'abort.') + b[p + 2],
      err: (t === 6 ? 'Reject' : 'Abort') + ', reason ' + b[p + 2],
    };
  }
  return { k: 'bacnet' };
}

/* SNMP: version, community and the errors that come back */
const SNE = [
  '',
  'tooBig',
  'noSuchName',
  'badValue',
  'readOnly',
  'genErr',
  'noAccess',
  'wrongType',
  'wrongLength',
  'wrongEncoding',
  'wrongValue',
  'noCreation',
  'inconsistentValue',
  'resourceUnavailable',
  'commitFailed',
  'undoFailed',
  'authorizationError',
  'notWritable',
  'inconsistentName',
];
function parseSNMP(b, d, end) {
  const x = der(b, d, end);
  const v = x && der(b, x.s, end);
  if (!v || v.t !== 2) return { k: 'snmp' };
  const n = derInt(b, v);
  const r = { k: 'snmp', v: n === 0 ? '1' : n === 1 ? '2c' : n === 3 ? '3' : '?' };
  if (n < 2) {
    const c = der(b, v.n, end);
    const q = c && der(b, c.n, end);
    if (!c || c.t !== 4) return r;
    const s = ascii(b, c.s, c.e, 30);
    r.weak = /^(public|private)$/.test(s) ? s : '';
    if (q && q.t === 0xa2) {
      const i = der(b, q.s, end);
      const e = i && der(b, i.n, end);
      const z = derInt(b, e);
      if (z > 0 && z < 19 && z !== 2) {
        r.code = z;
        r.err = SNE[z];
        r.cl = 'err';
      }
    }
    return r;
  }
  if (n === 3) {
    for (let i = x.s; i + 10 < x.e; i++) {
      if (
        b[i] === 0x2b &&
        b[i + 1] === 6 &&
        b[i + 2] === 1 &&
        b[i + 3] === 6 &&
        b[i + 4] === 3 &&
        b[i + 5] === 15 &&
        b[i + 6] === 1 &&
        b[i + 7] === 1
      ) {
        const c = b[i + 8];
        const t = {
          1: 'usmStatsUnsupportedSecLevels',
          3: 'usmStatsUnknownUserNames',
          5: 'usmStatsWrongDigests',
          6: 'usmStatsDecryptionErrors',
        }[c];
        if (t) {
          r.code = c;
          r.err = t;
          r.cl = 'auth';
        }
        break;
      }
    }
  }
  return r;
}

/* names that machines give to themselves: NetBIOS and mDNS */
function parseNBNS(b, o, end) {
  if (o + 12 > end) return null;
  const fl = u16(b, o + 2);
  const op = (fl >> 11) & 15;
  const dec = (p) => {
    if (b[p] !== 32 || p + 34 > end) return null;
    let s = '';
    for (let i = 0; i < 15; i++) s += String.fromCharCode(((b[p + 1 + i * 2] - 65) << 4) | (b[p + 2 + i * 2] - 65));
    return { n: s.trimEnd(), t: ((b[p + 31] - 65) << 4) | (b[p + 32] - 65) };
  };
  const x = dec(o + 12);
  if (!x || !/^[\x20-\x7e]*$/.test(x.n)) return null;
  return {
    k: 'nbns',
    q: x.n,
    ty: x.t,
    own: (fl >> 15 || op === 5 || op === 6 || op === 8) && (x.t === 0 || x.t === 0x20) ? 1 : 0,
    qr: fl >> 15,
    ...(fl >> 15 && !op && !(fl & 15) ? told(b, o, end) : {}),
  };
}
// the answer of a name query: the addresses, and if the name is of a group, which many machines answer for
function told(b, o, end) {
  const r = o + 12 + 34;
  if (r + 10 > end || u16(b, r) !== 32) return {};
  const e = Math.min(end, r + 10 + u16(b, r + 8));
  const a = { id: u16(b, o), ans: [] };
  for (let p = r + 10; p + 6 <= e && a.ans.length < 20; p += 6) {
    if (b[p] & 128) a.grp = 1;
    a.ans.push(ip4(b, p + 2));
  }
  return a;
}

/* names inside a certificate: subject alternative names, else the common name */
function certNames(b, o, end) {
  const a = [];
  let i = -1;
  for (let p = o; p + 5 < end; p++) {
    if (b[p] === 6 && b[p + 1] === 3 && b[p + 2] === 0x55 && b[p + 3] === 0x1d && b[p + 4] === 0x11) {
      i = p + 5;
      break;
    }
  }
  if (i < 0) return a;
  let y = der(b, i, end);
  if (y && y.t === 1) y = der(b, y.n, end);
  const s = y && y.t === 4 ? der(b, y.s, end) : null;
  if (s && s.n <= end) {
    for (let p = s.s; p < s.e && a.length < 5000;) {
      const z = der(b, p, end);
      if (!z) break;
      if (z.t === 0x82) a.push(ascii(b, z.s, z.e, 120).toLowerCase());
      p = z.n;
    }
  }
  return a;
}

// by port, for what is not recognized by its first bytes. x: the packet (UDP) or the flow (TCP)
function proto(x, b, d, end) {
  const sp = x.sp;
  const dp = x.dp;
  const on = (p) => sp === p || dp === p;
  const tcp = x.proto === 'TCP';
  if (tcp && h2(x) && x.sync) return parseH2(x, b, d, end);
  {
    const r = serv(x, b, d, end);
    if (r) return r;
  }
  if (tcp && (on(9092) || on(9094))) {
    return x.sync ? parseKafka(x, b, d, end, sp === 9092 || sp === 9094) : { k: 'kafka' };
  }
  if (on(2049)) return parseNFS(b, tcp ? d + 4 : d, end);
  if (on(502) && tcp) return parseModbus(b, d, end, sp === 502);
  if (on(102) && tcp) return parseS7(b, d, end);
  if (on(20000)) return parseDNP3(b, d, end);
  if (tcp) return null;
  if (on(47808)) return parseBACnet(b, d, end);
  if (on(500)) return parseIKE(b, d, end);
  if (on(4500)) return end - d < 9 ? null : u32(b, d) ? { k: 'esp' } : parseIKE(b, d + 4, end);
  if (on(443) || on(8443)) return parseQUIC(b, d, end);
  return null;
}
