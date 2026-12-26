/* ---------- what other tools saw: Zeek and Suricata ----------
     Everything becomes {t, src, sp, dst, dp, proto, k: kind, ti: title, sv: 1 to 3, d: detail}, and is matched to the
     conversations of the capture by addresses and ports. The files may come from anyone: only text and numbers get in. */
const LOGMAX = 200000;
const sx = (v, l = 200) =>
  v == null || (typeof v === 'object' && !Array.isArray(v))
    ? ''
    : String(Array.isArray(v) ? v.slice(0, 8).join(', ') : v).slice(0, l);
const nx = (v) => {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
};
const ZKEEP = new Set([
  'conn',
  'dns',
  'http',
  'ssl',
  'notice',
  'weird',
  'files',
  'ssh',
  'smtp',
  'ftp',
  'rdp',
  'smb_files',
  'smb_mapping',
  'kerberos',
  'ntlm',
  'dhcp',
  'intel',
  'x509',
  'software',
  'signatures',
  'tunnel',
]);
function zeek(o, path) {
  const g = (k) => (o[k] === undefined || o[k] === '-' || o[k] === '(empty)' ? '' : o[k]);
  const ts = typeof o.ts === 'string' && /T/.test(o.ts) ? Date.parse(o.ts) / 1000 : nx(g('ts'));
  const e = {
    t: ts,
    src: sx(g('id.orig_h') || g('src'), 60),
    sp: nx(g('id.orig_p')),
    dst: sx(g('id.resp_h') || g('dst'), 60),
    dp: nx(g('id.resp_p') || g('p')),
    proto: sx(g('proto'), 10).toUpperCase(),
    k: path,
    ti: '',
    sv: 0,
    d: '',
    id: sx(g('uid'), 40),
  };
  if (path === 'conn') {
    e.ti = sx(g('service')) || 'conn';
    e.st = sx(g('conn_state'), 10);
    e.bytes = nx(g('orig_ip_bytes')) + nx(g('resp_ip_bytes')) || nx(g('orig_bytes')) + nx(g('resp_bytes'));
    e.n = nx(g('orig_pkts')) + nx(g('resp_pkts'));
    e.dur = nx(g('duration'));
  } else if (path === 'dns') {
    e.ti = sx(g('query')) || 'DNS';
    e.d = [sx(g('qtype_name')), sx(g('rcode_name')), sx(g('answers'))].filter(Boolean).join(' · ');
  } else if (path === 'http') {
    e.ti = (sx(g('method')) + ' ' + sx(g('host')) + sx(g('uri'))).trim();
    e.d = [sx(g('status_code')), sx(g('user_agent'))].filter(Boolean).join(' · ');
  } else if (path === 'ssl') {
    e.ti = sx(g('server_name')) || 'TLS';
    e.d = [sx(g('version')), sx(g('validation_status')), sx(g('ja3'))].filter(Boolean).join(' · ');
  } else if (path === 'notice') {
    e.ti = sx(g('note'));
    e.d = sx(g('msg'), 400);
    e.sv = 2;
  } else if (path === 'intel') {
    e.ti = 'Intel: ' + sx(g('seen.indicator'));
    e.d = sx(g('sources'));
    e.sv = 1;
  } else if (path === 'signatures') {
    e.ti = sx(g('sig_id'));
    e.d = sx(g('event_msg'), 400);
    e.sv = 2;
  } else if (path === 'weird') {
    e.ti = sx(g('name'));
    e.d = sx(g('addl'));
    e.sv = 0;
  } else {
    e.ti = path;
    e.d = [
      'filename',
      'client',
      'server',
      'auth_success',
      'user',
      'username',
      'path',
      'name',
      'command',
      'error_msg',
      'mime_type',
    ]
      .map((k) => sx(g(k), 80))
      .filter(Boolean)
      .join(' · ');
  }
  return e;
}
function eve(o) {
  const k = sx(o.event_type, 20);
  const e = {
    t: Date.parse(sx(o.timestamp, 40).replace(/([+-]\d\d)(\d\d)$/, '$1:$2')) / 1000 || 0,
    src: sx(o.src_ip, 60),
    sp: nx(o.src_port),
    dst: sx(o.dest_ip, 60),
    dp: nx(o.dest_port),
    proto: sx(o.proto, 10).toUpperCase(),
    k,
    ti: k,
    sv: 0,
    d: '',
    id: sx(o.flow_id, 40),
  };
  const a = o[k] && typeof o[k] === 'object' ? o[k] : {};
  if (k === 'alert') {
    e.ti = sx(a.signature) || 'alert';
    e.sv = Math.min(3, Math.max(1, nx(a.severity) || 3));
    e.d = [sx(a.category), a.signature_id ? 'SID ' + sx(a.signature_id, 20) : '', sx(a.action, 20)]
      .filter(Boolean)
      .join(' · ');
    const m = a.metadata && (a.metadata.mitre_technique_id || a.metadata.mitre_technique);
    if (m) e.d += ' · ' + sx(m, 80);
  } else if (k === 'dns') {
    const q = (Array.isArray(a.queries) && a.queries[0]) || a;
    e.ti = sx(q.rrname || a.rrname) || 'DNS';
    e.d = [sx(q.rrtype || a.rrtype), sx(a.rcode)].filter(Boolean).join(' · ');
  } else if (k === 'http') {
    e.ti = (sx(a.http_method) + ' ' + sx(a.hostname) + sx(a.url)).trim();
    e.d = [sx(a.status), sx(a.http_user_agent)].filter(Boolean).join(' · ');
  } else if (k === 'tls') {
    e.ti = sx(a.sni) || 'TLS';
    e.d = [sx(a.version), sx(a.subject)].filter(Boolean).join(' · ');
  } else if (k === 'fileinfo') {
    e.ti = sx(a.filename);
    e.d = [sx(a.magic), sx(a.sha256, 64)].filter(Boolean).join(' · ');
  } else if (k === 'anomaly') {
    e.ti = sx(a.event || a.type);
    e.d = sx(a.type);
  } else if (k === 'flow') {
    e.ti = sx(o.app_proto) || 'flow';
    e.st = sx(a.state, 20);
    e.bytes = nx(a.bytes_toserver) + nx(a.bytes_toclient);
    e.n = nx(a.pkts_toserver) + nx(a.pkts_toclient);
    const s = Date.parse(sx(a.start, 40).replace(/([+-]\d\d)(\d\d)$/, '$1:$2')) / 1000;
    if (s) e.t = s;
  }
  return e;
}
// text of one log -> {fmt, list, bad, more}; null when it is not one of them
function readLog(text, name = '') {
  let i = 0;
  let fmt = '';
  let F = null;
  let sep = '\t';
  let path = (/(?:^|[\/\\])?([a-z0-9_]+)\.(?:\d[^\/\\]*\.)?log/i.exec(name) || [])[1] || '';
  let bad = 0;
  let more = 0;
  const L = [];
  const add = (e) => {
    if ((!e.src && !e.dst) || !(e.t > 0)) {
      bad++;
      return;
    }
    if (L.length < LOGMAX) L.push(e);
    else more++;
  };
  const arr = /^\s*\[/.test(text.slice(0, 100));
  if (arr) {
    let j;
    try {
      j = JSON.parse(text);
    } catch {
      return null;
    }
    if (!Array.isArray(j)) return null;
    for (const o of j)
      if (o && typeof o === 'object') {
        if (o.event_type && o.timestamp) {
          fmt = 'Suricata EVE';
          if (o.event_type !== 'stats') add(eve(o));
        } else if (o['id.orig_h'] || o._path) {
          fmt = 'Zeek JSON';
          add(zeek(o, sx(o._path, 20) || path));
        }
      }
    return fmt ? { fmt, list: L, bad, more } : null;
  }
  while (i < text.length) {
    let e = text.indexOf('\n', i);
    if (e < 0) e = text.length;
    const l = text.slice(i, e).replace(/\r$/, '');
    i = e + 1;
    if (!l) continue;
    if (l[0] === '#') {
      if (l.startsWith('#separator'))
        sep =
          l
            .slice(11)
            .trim()
            .replace(/\\x([0-9a-f]{2})/gi, (_, x) => String.fromCharCode(parseInt(x, 16))) || '\t';
      else if (l.startsWith('#path')) path = l.split(sep)[1] || path;
      else if (l.startsWith('#fields')) {
        F = l.split(sep).slice(1);
        fmt = 'Zeek';
      }
      continue;
    }
    if (l[0] === '{') {
      let o;
      try {
        o = JSON.parse(l);
      } catch {
        bad++;
        continue;
      }
      if (o.event_type && o.timestamp) {
        fmt = 'Suricata EVE';
        if (o.event_type !== 'stats') add(eve(o));
      } else if (o['id.orig_h'] || o._path || o.ts) {
        fmt = fmt || 'Zeek JSON';
        add(zeek(o, sx(o._path, 20) || path || 'log'));
      } else bad++;
      continue;
    }
    if (!F) {
      if (++bad > 50 && !L.length) return null;
      continue;
    }
    const v = l.split(sep);
    const o = {};
    F.forEach((k, j) => (o[k] = v[j]));
    add(zeek(o, path));
  }
  return fmt ? { fmt, list: L, bad, more } : null;
}
// matches to the capture: conv gets the id of the conversation, or -1
function matchLog(R, list) {
  const K = new Map();
  const key = (a, p, b, q) => {
    const x = a + ' ' + p;
    const y = b + ' ' + q;
    return x < y ? x + '|' + y : y + '|' + x;
  };
  const put = (k, c) => (K.get(k) || K.set(k, []).get(k)).push(c);
  const H = new Set();
  for (const c of R.C) {
    put(key(c.a, c.cp || 0, c.b, c.port || 0), c);
    H.add(c.a);
    H.add(c.b);
  }
  const t0 = R.cap.t0;
  const D = [];
  let n = 0;
  let host = 0;
  for (const e of list) {
    e.conv = -1;
    e.r = e.t - t0;
    const l = K.get(key(e.src, e.sp, e.dst, e.dp));
    if (l) {
      let b = null;
      let m = Infinity;
      for (const c of l) {
        const d = e.r < c.t0 ? c.t0 - e.r : e.r > c.t1 ? e.r - c.t1 : 0;
        if (d < m) {
          m = d;
          b = c;
        }
      }
      e.conv = b.id;
      n++;
      if (D.length < 5000) D.push(e.r < b.t0 ? e.r - b.t0 : e.r > b.t1 ? e.r - b.t1 : 0);
    } else if (H.has(e.src) && H.has(e.dst)) host++;
  }
  const off = D.length ? med(D) : 0;
  return { n, host, off: Math.abs(off) > 5 ? off : 0 };
}

/* ---------- country and network of an address, from a database that the person opens ----------
     MaxMind's MMDB format (GeoLite2, DB-IP Lite, IPinfo Lite) and lists of ranges (start, end, code…) in CSV or TSV. */
const ipNum = (s) => {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s);
  return m && m.slice(1).every((x) => +x < 256) ? ((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4] : -1;
};
function ipBytes(s) {
  if (!s.includes(':')) return null;
  const h = s.split('::');
  const p = (x) => (x ? x.split(':') : []);
  const a = p(h[0]);
  const b = h.length > 1 ? p(h[1]) : [];
  const g = [...a, ...Array(Math.max(0, h.length > 1 ? 8 - a.length - b.length : 0)).fill('0'), ...b];
  if (g.length !== 8) return null;
  const o = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const v = parseInt(g[i], 16);
    if (!(v >= 0 && v < 65536)) return null;
    o[i * 2] = v >> 8;
    o[i * 2 + 1] = v & 255;
  }
  return o;
}
function mmdb(b) {
  let m = -1;
  const M = [0xab, 0xcd, 0xef, 77, 97, 120, 77, 105, 110, 100, 46, 99, 111, 109];
  for (let i = b.length - 14; i >= Math.max(0, b.length - 131072); i--) {
    let k = 0;
    while (k < 14 && b[i + k] === M[k]) k++;
    if (k === 14) {
      m = i + 14;
      break;
    }
  }
  if (m < 0) return null;
  const V = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const T = new TextDecoder();
  function rd(o, base, dep = 0) {
    // -> [value, next]
    if (o >= b.length || dep > 12) throw new Error('mmdb');
    const c = b[o++];
    let t = c >> 5;
    if (t === 1) {
      const s = (c >> 3) & 3;
      const v = c & 7;
      let p;
      if (s === 0) {
        p = (v << 8) | b[o];
        o++;
      } else if (s === 1) {
        p = ((v << 16) | (b[o] << 8) | b[o + 1]) + 2048;
        o += 2;
      } else if (s === 2) {
        p = ((v << 24) | (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]) + 526336;
        o += 3;
      } else {
        p = V.getUint32(o);
        o += 4;
      }
      return [rd(base + p, base, dep + 1)[0], o];
    }
    if (!t) t = 7 + b[o++];
    let n = c & 31;
    if (t !== 14 && n > 28) {
      const k = n - 28;
      n =
        k === 1
          ? 29 + b[o]
          : k === 2
            ? 285 + ((b[o] << 8) | b[o + 1])
            : 65821 + ((b[o] << 16) | (b[o + 1] << 8) | b[o + 2]);
      o += k;
    }
    if (t === 2) return [T.decode(b.subarray(o, o + n)), o + n];
    if (t === 3) return [V.getFloat64(o), o + 8];
    if (t === 15) return [V.getFloat32(o), o + 4];
    if (t === 14) return [!!n, o];
    if (t === 4) return ['', o + n];
    if ([5, 6, 8, 9, 10].includes(t)) {
      let v = 0;
      for (let i = 0; i < n; i++) v = v * 256 + b[o + i];
      return [v, o + n];
    }
    if (t === 7) {
      const r = {};
      for (let i = 0; i < n; i++) {
        const [k, p] = rd(o, base, dep + 1);
        const [v, q] = rd(p, base, dep + 1);
        if (k !== '__proto__') r[k] = v;
        o = q;
      }
      return [r, o];
    }
    if (t === 11) {
      const r = [];
      for (let i = 0; i < n; i++) {
        const [v, q] = rd(o, base, dep + 1);
        r.push(v);
        o = q;
      }
      return [r, o];
    }
    return [null, o + n];
  }
  const meta = rd(m, m)[0];
  const nc = meta.node_count;
  const rs = meta.record_size;
  const six = meta.ip_version === 6;
  const sz = rs / 4;
  const ds = nc * sz + 16;
  if (!nc || ![24, 28, 32].includes(rs) || ds > b.length) return null;
  const node = (n, r) => {
    const o = n * sz;
    return rs === 24
      ? (b[o + r * 3] << 16) | (b[o + r * 3 + 1] << 8) | b[o + r * 3 + 2]
      : rs === 28
        ? r
          ? ((b[o + 3] & 15) << 24) | (b[o + 4] << 16) | (b[o + 5] << 8) | b[o + 6]
          : ((b[o + 3] >> 4) << 24) | (b[o] << 16) | (b[o + 1] << 8) | b[o + 2]
        : V.getUint32(o + r * 4);
  };
  let z = 0;
  if (six) for (let i = 0; i < 96 && z < nc; i++) z = node(z, 0);
  return {
    type: sx(meta.database_type),
    built: nx(meta.build_epoch),
    find(ip) {
      const n4 = ipNum(ip);
      const b6 = n4 < 0 ? ipBytes(ip) : null;
      if ((n4 < 0 && !b6) || (b6 && !six)) return null;
      let n = n4 >= 0 ? z : 0;
      const l = n4 >= 0 ? 32 : 128;
      for (let i = 0; i < l && n < nc; i++)
        n = node(n, n4 >= 0 ? Math.floor(n4 / 2 ** (31 - i)) & 1 : (b6[i >> 3] >> (7 - (i & 7))) & 1);
      if (n <= nc) return null;
      const r = rd(ds - 16 + n - nc, ds)[0];
      return r && typeof r === 'object' ? place(r) : null;
    },
  };
}
// a point only when both numbers are there and make sense; 0,0 is how some tables write "not known"
const point = (a, b, r) => {
  const lat = typeof a === 'number' ? a : parseFloat(a);
  const lon = typeof b === 'number' ? b : parseFloat(b);
  return lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180 && (lat || lon)
    ? { lat, lon, rad: nx(r) > 0 ? nx(r) : null }
    : { lat: null, lon: null, rad: null };
};
function place(r) {
  const nm = (x) =>
    x && typeof x === 'object'
      ? sx((x.names && (x.names[I18N.lang === 'pt' ? 'pt-BR' : I18N.lang] || x.names.en)) || x.iso_code)
      : '';
  const c = r.country && typeof r.country === 'object' ? r.country : null;
  const as = r.autonomous_system_number ?? r.asn;
  const l = r.location && typeof r.location === 'object' ? r.location : {};
  return {
    cc: sx(c ? c.iso_code : r.country_code || (typeof r.country === 'string' ? r.country : ''), 40),
    country: c ? nm(c) : sx(r.country_name || r.country, 80),
    city: sx(typeof r.city === 'string' ? r.city : nm(r.city), 80),
    asn: as ? String(as).replace(/^AS/i, '').slice(0, 12) : '',
    org: sx(r.autonomous_system_organization || r.as_name || r.name, 120),
    reg: sx(r.registered_country && r.registered_country.iso_code, 2),
    ...point(l.latitude ?? r.latitude ?? r.lat, l.longitude ?? r.longitude ?? r.lng, l.accuracy_radius),
  };
}
// ranges in order, with the texts kept once
function ranges(text) {
  const S = [];
  const E = [];
  const W = [];
  const ix = new Map();
  const vals = [];
  const CONT = /^(AF|AN|AS|EU|NA|OC|SA)$/;
  let bad = 0;
  let six = 0;
  const cell = (l) => {
    if (!l.includes('"')) return l.split(l.includes('\t') ? '\t' : ',');
    const o = [];
    let c = '';
    let q = false;
    for (const x of l) {
      if (x === '"') q = !q;
      else if (!q && (x === ',' || x === '\t')) {
        o.push(c);
        c = '';
      } else c += x;
    }
    o.push(c);
    return o;
  };
  let i = 0;
  while (i < text.length) {
    let e = text.indexOf('\n', i);
    if (e < 0) e = text.length;
    const l = text.slice(i, e).trim();
    i = e + 1;
    if (!l || l[0] === '#') continue;
    const f = cell(l).map((x) => x.trim());
    let a;
    let b;
    let k = 2;
    const cd = /^([\d.]+)\/(\d+)$/.exec(f[0]);
    if (cd) {
      a = ipNum(cd[1]);
      b = a + 2 ** (32 - cd[2]) - 1;
      k = 1;
    } else {
      a = /^\d+$/.test(f[0]) ? +f[0] : ipNum(f[0]);
      b = /^\d+$/.test(f[1]) ? +f[1] : ipNum(f[1] || '');
    }
    if (a < 0 || b < a || !f[k]) {
      if ((f[0] || '').includes(':')) {
        if (/^[0-9a-f:]+(\/\d+)?$/i.test(f[0])) six++;
      } else if (++bad > 1000 && !S.length) return null;
      continue;
    }
    const r = f.slice(k);
    let o;
    if (CONT.test(r[0]) && /^[A-Z]{2}$/.test(r[1] || '')) {
      const p = point(r[4], r[5]);
      o = { cc: r[1] === 'ZZ' ? '' : r[1], country: '', city: sx(r[3], 80), asn: '', org: '', reg: '', ...p };
    } // continent, country, region, city, latitude, longitude
    else {
      const num = r.findIndex((x) => /^(AS)?\d{1,10}$/i.test(x) && x !== '0');
      const cc = r.find((x) => /^[A-Z]{2}$/.test(x) && x !== 'ZZ') || '';
      o = {
        cc,
        country: '',
        city: '',
        asn: num >= 0 ? r[num].replace(/^AS/i, '') : '',
        org:
          num >= 0
            ? r
                .slice(num + 1)
                .filter((x) => !/^[A-Z]{2}$/.test(x))
                .join(' ')
                .slice(0, 120)
            : '',
        reg: '',
        lat: null,
        lon: null,
        rad: null,
      };
    }
    if (!o.cc && !o.asn) continue;
    const w = JSON.stringify(o);
    let n = ix.get(w);
    if (n === undefined) {
      ix.set(w, (n = vals.length));
      vals.push(o);
    }
    S.push(a);
    E.push(b);
    W.push(n);
    if (S.length > 4e6) break;
  }
  if (!S.length) return null;
  const ord = Uint32Array.from(S.keys()).sort((x, y) => S[x] - S[y] || E[y] - E[x] || x - y);
  let over = 0;
  for (let j = 1, m = E[ord[0]]; j < ord.length; j++) {
    if (S[ord[j]] <= m) over++;
    if (E[ord[j]] > m) m = E[ord[j]];
  }
  if (!over)
    return {
      type: 'CSV',
      built: 0,
      six,
      over,
      s: Float64Array.from(ord, (x) => S[x]),
      e: Float64Array.from(ord, (x) => E[x]),
      w: Uint32Array.from(ord, (x) => W[x]),
      vals,
    };
  // ranges inside other ranges: cut into pieces, and in each piece the range that starts last, the most specific one, answers
  const s = [];
  const en = [];
  const w = [];
  const st = [];
  let pos = 0;
  const put = (b, x) => {
    if (b < pos) return;
    if (s.length && w[w.length - 1] === W[x] && en[en.length - 1] === pos - 1) en[en.length - 1] = b;
    else {
      s.push(pos);
      en.push(b);
      w.push(W[x]);
    }
    pos = b + 1;
  };
  for (const x of ord) {
    while (st.length && E[st[st.length - 1]] < S[x]) put(E[st[st.length - 1]], st.pop());
    const t = st[st.length - 1];
    if (t !== undefined) {
      if (S[t] === S[x] && E[t] === E[x]) continue;
      put(S[x] - 1, t);
    }
    pos = S[x];
    st.push(x);
  }
  while (st.length) put(E[st[st.length - 1]], st.pop());
  return {
    type: 'CSV',
    built: 0,
    six,
    over,
    s: Float64Array.from(s),
    e: Float64Array.from(en),
    w: Uint32Array.from(w),
    vals,
  };
}
// a table that was read (here or in a worker) becomes something that answers
const geoTable = (t) =>
  t && {
    type: t.type,
    built: 0,
    n: t.s.length,
    six: t.six,
    over: t.over,
    find(ip) {
      const n = ipNum(ip);
      if (n < 0) return null;
      let a = 0;
      let b = t.s.length - 1;
      while (a <= b) {
        const m = (a + b) >> 1;
        if (t.s[m] <= n) a = m + 1;
        else b = m - 1;
      }
      return b >= 0 && t.e[b] >= n ? t.vals[t.w[b]] : null;
    },
  };
const readTable = (u8) => {
  try {
    return u8.subarray(0, 2000).some((x) => x === 0) ? null : ranges(new TextDecoder().decode(u8));
  } catch {
    return null;
  }
};
const readMmdb = (u8) => {
  try {
    return mmdb(u8);
  } catch {
    return null;
  }
};
const readGeo = (u8) => readMmdb(u8) || geoTable(readTable(u8));
/* The database that comes with the page, in the format of tools/geoip.py: for each range, where it starts and the line of its value.
     Starts are kept as bytes, so IPv4 and IPv6 are searched the same way. */
function unpackGeo(u) {
  const nl = u.indexOf(10);
  const H = JSON.parse(new TextDecoder().decode(u.subarray(0, nl)));
  if (H.v !== 1) return null;
  let o = nl + 1;
  const part = H.len.map((n) => u.subarray(o, (o += n)));
  const vals = new TextDecoder().decode(part[0]).split('\n');
  const nos = [];
  for (let p = 0, x = 0, c = part[1]; p < c.length;) {
    let f = 1;
    let b;
    do {
      b = c[p++];
      x += (b & 127) * f;
      f *= 128;
    } while (b & 128);
    nos.push(String(x));
  }
  const side = (w, z, m, v) => {
    const n = z.length;
    const S = new Uint8Array(n * w);
    const W = new Uint32Array(n);
    const a = new Uint8Array(w);
    const add = (bit, x) => {
      let i = w - 1 - (bit >> 3);
      x *= 1 << (bit & 7);
      while (x && i >= 0) {
        x += a[i];
        a[i--] = x & 255;
        x >>>= 8;
      }
    };
    let p = 0;
    let q = 0;
    for (let i = 0; i < n; i++) {
      let b;
      if (z[i] === 255) p++;
      else {
        add(z[i], 1);
        let k = z[i] + 1;
        do {
          b = m[p++];
          add(k, b & 127);
          k += 7;
        } while (b & 128);
      }
      S.set(a, i * w);
      let x = 0;
      let f = 1;
      do {
        b = v[q++];
        x += (b & 127) * f;
        f *= 128;
      } while (b & 128);
      W[i] = x;
    }
    return (b) => {
      let l = 0;
      let h = n - 1;
      while (l <= h) {
        const c = (l + h) >> 1;
        let i = 0;
        while (i < w && S[c * w + i] === b[i]) i++;
        if (i === w || S[c * w + i] < b[i]) l = c + 1;
        else h = c - 1;
      }
      return h < 0 ? 0 : W[h];
    };
  };
  const four = side(4, ...part.slice(2, 5));
  const six = side(16, ...part.slice(5, 8));
  const asn = H.kind === 'asn';
  const none = { cc: '', country: '', city: '', asn: '', org: '', reg: '', lat: null, lon: null, rad: null };
  return {
    type: asn ? 'DB-IP Lite ASN' : 'DB-IP Lite Country',
    built: H.made,
    n: part[2].length + part[5].length,
    own: true,
    find(ip) {
      const n = ipNum(ip);
      const b = n < 0 ? ipBytes(ip) : [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
      if (!b) return null;
      const k = (n < 0 ? six : four)(b);
      return k ? (asn ? { ...none, asn: nos[k - 1], org: vals[k - 1] } : { ...none, cc: vals[k - 1] }) : null;
    },
  };
}
/* Several databases: the first one that knows a field answers, and "from" says which one it was. What another one says differently
     stays in "diff", except for the database that comes with the page (own), which only fills what the others left empty. A city and a point are taken only from a database that agrees about the country, and the operator comes with its number. */
const mergeGeo = (L) => {
  const c = new Map();
  return (raw) => {
    const ip = normIp(raw);
    let r = c.get(ip);
    if (r !== undefined) return r;
    r = null;
    const X = L.map((g) => {
      try {
        return g.find(ip);
      } catch {
        return null;
      }
    });
    const up = (x) => x.cc.toUpperCase();
    if (X.some(Boolean)) {
      r = {
        cc: '',
        country: '',
        city: '',
        asn: '',
        org: '',
        reg: '',
        lat: null,
        lon: null,
        rad: null,
        from: {},
        diff: [],
      };
      X.forEach((x, i) => {
        if (!x) return;
        if (x.cc || x.country) {
          if (!r.cc && !r.country) {
            r.cc = up(x);
            r.country = x.country;
            r.from.cc = i;
          } else if (x.cc && r.cc && up(x) !== r.cc) {
            if (!L[i].own) r.diff.push(['cc', up(x), i]);
          } else if (x.cc === r.cc && !r.country) r.country = x.country;
        }
        if (x.reg && !r.reg) r.reg = x.reg;
        if (x.asn) {
          if (!r.asn) {
            r.asn = x.asn;
            r.org = x.org;
            r.from.asn = i;
          } else if (x.asn !== r.asn) {
            if (!L[i].own) r.diff.push(['asn', x.asn, i]);
          } else if (!r.org) r.org = x.org;
        } else if (x.org && !r.org) {
          r.org = x.org;
          r.from.asn = r.from.asn ?? i;
        }
      });
      X.forEach((x, i) => {
        if (!x || (x.cc && r.cc && up(x) !== r.cc)) return;
        if (x.city) {
          if (!r.city && r.lat === null) {
            r.city = x.city;
            r.from.city = i;
            if (x.lat !== null) {
              r.lat = x.lat;
              r.lon = x.lon;
              r.rad = x.rad;
            }
          } else if (r.city && x.city !== r.city) r.diff.push(['city', x.city, i]);
        } else if (x.lat !== null && r.lat === null && !r.city) {
          r.lat = x.lat;
          r.lon = x.lon;
          r.rad = x.rad;
          r.from.city = i;
        }
      });
    }
    c.set(ip, r);
    return r;
  };
};
