/* ---------- the bytes of each packet, read again from the file ----------
     Only the place of each packet is kept in memory. Its bytes are read when someone opens it, exports it or anonymizes it. */
// at(o,n): up to n bytes at place o of the uncompressed file. Going forward is cheap, even in a compressed file.
async function bytes(src, win = 1 << 16) {
  const u = src instanceof Uint8Array;
  const h = u ? src : new Uint8Array(await src.slice(0, 2).arrayBuffer());
  if (!(h[0] === 0x1f && h[1] === 0x8b)) {
    if (u) return async (o, n) => src.subarray(o, o + n);
    let w = new Uint8Array(0);
    let b = 0;
    return async (o, n) => {
      if (o < b || o + n > b + w.length) {
        w = new Uint8Array(await src.slice(o, o + Math.max(n, win)).arrayBuffer());
        b = o;
      }
      return w.subarray(o - b, o - b + n);
    };
  }
  let r = await reader(src);
  return async (o, n) => {
    if (o < r.base) {
      if (r.stop) {
        r.stop();
      }
      r = await reader(src);
    }
    while (o > r.base + r.u8.length) if (!(await r.fill(r.u8.length, 1))) return new Uint8Array(0);
    if (o - r.base + n > r.u8.length) await r.fill(o - r.base, n);
    return r.u8.subarray(o - r.base, o - r.base + n);
  };
}
const srcOf = (src, k) => (Array.isArray(src) ? src[k].src : src); // the list is in the order of cap.files
const fileOf = (cap, i) => {
  let k = cap.files.length - 1;
  while (k > 0 && i <= cap.files[k].base) k--;
  return k;
};
// interface of a packet: its place in cap.ifs
const ifOf = (cap, i) => {
  const f = cap.files[fileOf(cap, i)];
  return f ? (f.ifp ? f.ifp[i - f.i0] : [...cap.ifu][0]) : -1;
};
// the record of packet i as it is in the file: {b: bytes captured, lt, ts, ol, raw, ix, note}
async function record(cap, f, i, at) {
  const o = f.at[i - f.i0];
  const V = (u) => new DataView(u.buffer, u.byteOffset, u.byteLength);
  if (f.fmt === 'pcap') {
    const h = V(await at(o, 16));
    const cl = h.getUint32(8, f.le);
    const s = h.getUint32(0, f.le);
    const u = h.getUint32(4, f.le);
    const ol = h.getUint32(12, f.le);
    const raw = await at(o, 16 + cl);
    return { b: raw.subarray(16), lt: f.lt, sec: s, frac: u, res: f.div, ol: Math.max(ol, cl), raw, ix: 0 };
  }
  let le = true;
  for (const h of f.heads) {
    if (!h.k) {
      if (h.o > o) break;
      le = h.le;
    }
  }
  const bl = V(await at(o, 8)).getUint32(4, le);
  const raw = await at(o, bl);
  const v = V(raw);
  const ty = v.getUint32(0, le);
  const D = f.heads.filter((h) => h.k);
  const ix = ifOf(cap, i);
  const d = D[ix - f.ib];
  if (ty === 3) {
    const cl = Math.min(v.getUint32(8, le), bl - 16, d.snap || 1e9);
    return { b: raw.subarray(12, 12 + cl), lt: d.lt, hi: 0, lo: 0, ol: v.getUint32(8, le), raw, ix, le, d };
  }
  const cl = v.getUint32(20, le);
  const r = {
    b: raw.subarray(28, 28 + cl),
    lt: d.lt,
    hi: v.getUint32(12, le),
    lo: v.getUint32(16, le),
    ol: Math.max(cl, v.getUint32(24, le)),
    raw,
    ix,
    le,
    d,
  };
  for (let p = 28 + ((cl + 3) & ~3); p + 4 <= bl - 4;) {
    const c = v.getUint16(p, le);
    const l = v.getUint16(p + 2, le);
    if (!c || p + 4 + l > bl - 4) break;
    if (c === 1) r.note = new TextDecoder().decode(raw.subarray(p + 4, p + 4 + l));
    p += 4 + ((l + 3) & ~3);
  }
  return r;
}
async function packet(src, cap, i) {
  const k = fileOf(cap, i);
  const f = cap.files[k];
  if (!f || !(i - f.i0 in f.at)) return null;
  const r = await record(cap, f, i, await bytes(srcOf(src, k)));
  return { ...r, no: i - f.base, file: cap.files.length > 1 ? f.name : '', iface: cap.ifs[ifOf(cap, i)] || '' };
}

/* ---------- export of some packets ----------
     The records are copied as they are: same bytes, same times and, in pcapng, the same interfaces.
     Packets of several files that were joined go to one pcapng, with one section for each file. want: numbers of the packets, in order. */
const u32s = (a, le = true) => {
  const b = new Uint8Array(a.length * 4);
  const v = new DataView(b.buffer);
  a.forEach((x, i) => v.setUint32(i * 4, x >>> 0, le));
  return b;
};
const opt16 = (c, l) => new Uint8Array([c & 255, c >> 8, l & 255, l >> 8]);
const shb = () => u32s([0x0a0d0d0a, 28, 0x1a2b3c4d, 1, 0xffffffff, 0xffffffff, 28]);
// interface block: link type, snaplen, decimal or binary resolution, offset in seconds. No name and no comment.
function idb(lt, snap, res, off = 0) {
  const o = [];
  const bin = Math.log2(res);
  const r = Number.isInteger(bin) ? 128 | bin : Math.round(Math.log10(res));
  o.push(opt16(9, 1), new Uint8Array([r, 0, 0, 0]));
  if (off) {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigInt64(0, BigInt(off), true);
    o.push(opt16(14, 8), b);
  }
  o.push(u32s([0]));
  const n = 20 + o.reduce((s, x) => s + x.length, 0);
  return [u32s([1, n, lt, snap]), ...o, u32s([n])];
}
function epb(ix, hi, lo, b, ol) {
  const n = 32 + ((b.length + 3) & ~3);
  return [u32s([6, n, ix, hi, lo, b.length, ol]), b, new Uint8Array(n - 32 - b.length), u32s([n])];
}
const pbar = async (prog, n, all) => {
  if (prog && n % 5000 === 0) {
    prog(n / all);
    await tick();
  }
};
// The file being written, in pages: a Blob made of hundreds of thousands of small pieces takes seconds to read back. The browser may keep a Blob on disk
function sink() {
  const SIZE = 4 << 20;
  const done = [];
  let page = new Uint8Array(SIZE);
  let used = 0;
  const flush = () => {
    if (used) done.push(new Blob([page.subarray(0, used)]));
    used = 0;
  };
  return {
    put(...parts) {
      for (const x of parts) {
        if (used + x.length > SIZE) flush();
        if (x.length > SIZE) done.push(new Blob([x]));
        else {
          page.set(x, used);
          used += x.length;
        }
      }
    },
    end(type) {
      flush();
      page = null;
      return new Blob(done, { type });
    },
  };
}
const PCAPT = 'application/vnd.tcpdump.pcap';
const NGT = 'application/x-pcapng';
async function cut(src, cap, want, prog) {
  if (!cap.files.length || !want.length) return null;
  const by = cap.files.map(() => []);
  for (const i of want) by[fileOf(cap, i)].push(i);
  const used = by.flatMap((a, k) => (a.length ? [k] : []));
  const out = sink();
  let n = 0;
  for (const k of used) {
    const f = cap.files[k];
    const at = await bytes(srcOf(src, k), 4 << 20);
    if (f.fmt === 'pcap') {
      const ng = used.length > 1;
      let head = false;
      for (const i of by[k]) {
        const r = await record(cap, f, i, at);
        if (!head) {
          head = true;
          if (ng) out.put(shb(), ...idb(f.lt, 0, f.div));
          else {
            const g = new Uint8Array(24);
            const v = new DataView(g.buffer);
            const m = f.div === 1e9 ? 0xa1b23c4d : 0xa1b2c3d4;
            v.setUint32(0, m, f.le);
            v.setUint16(4, 2, f.le);
            v.setUint16(6, 4, f.le);
            v.setUint32(16, 262144, f.le);
            v.setUint32(20, f.lt, f.le);
            out.put(g);
          }
        }
        if (ng) {
          const t = BigInt(r.sec) * BigInt(f.div) + BigInt(r.frac);
          out.put(...epb(0, Number(t >> 32n), Number(t & 0xffffffffn), r.b, r.ol));
        } else out.put(r.raw);
        await pbar(prog, ++n, want.length);
      }
    } else {
      let s = -1;
      const S = f.heads.map((h, x) => (h.k ? -1 : x)).filter((x) => x >= 0);
      for (const i of by[k]) {
        const o = f.at[i - f.i0];
        let x = 0;
        while (x + 1 < S.length && f.heads[S[x + 1]].o < o) x++;
        if (x !== s) {
          s = x;
          for (let q = S[x]; q < (S[x + 1] ?? f.heads.length); q++) {
            const h = f.heads[q];
            const b = (await bytes(srcOf(src, k)).then((g) => g(h.o, h.l))).slice();
            if (!h.k) b.fill(255, 16, 24);
            out.put(b);
          }
        }
        out.put((await record(cap, f, i, at)).raw);
        await pbar(prog, ++n, want.length);
      }
    }
  }
  return out.end(used.length > 1 || cap.files[used[0]].fmt === 'pcapng' ? NGT : PCAPT);
}

/* ---------- fields of a packet ----------
     layers: [{n: name, f: [[label key, value, wireshark field, place, size, text to filter by]]}] */
function sum(b, o, l, c = 0) {
  for (let i = 0; i + 1 < l; i += 2) c += (b[o + i] << 8) | b[o + i + 1];
  if (l & 1) c += b[o + l - 1] << 8;
  while (c > 65535) c = (c & 65535) + Math.floor(c / 65536);
  return c;
}
// sum of the addresses, protocol and size that TCP, UDP and ICMPv6 add to theirs
const pseudo = (b, o, v6, pn, len) => (v6 ? sum(b, o + 8, 32, pn + len) : sum(b, o + 12, 8, pn + len));
const DOPT = {
  1: 'subnet',
  3: 'router',
  6: 'DNS',
  12: 'host name',
  15: 'domain',
  42: 'NTP',
  50: 'requested address',
  51: 'lease time',
  53: 'message type',
  54: 'server',
  55: 'parameter list',
  57: 'max size',
  58: 'renewal',
  59: 'rebinding',
  60: 'vendor class',
  61: 'client id',
  66: 'TFTP server',
  67: 'boot file',
  81: 'FQDN',
  82: 'relay agent',
  121: 'routes',
};
const IPN = {
  1: 'ICMP',
  2: 'IGMP',
  4: 'IPv4',
  6: 'TCP',
  17: 'UDP',
  41: 'IPv6',
  47: 'GRE',
  50: 'ESP',
  51: 'AH',
  58: 'ICMPv6',
  89: 'OSPF',
  112: 'VRRP',
  132: 'SCTP',
};
const ETN = {
  0x800: 'IPv4',
  0x806: 'ARP',
  0x86dd: 'IPv6',
  0x8100: '802.1Q',
  0x88a8: '802.1ad',
  0x8847: 'MPLS',
  0x8863: 'PPPoE discovery',
  0x8864: 'PPPoE',
  0x88cc: 'LLDP',
  0x888e: '802.1X',
};
const HSK = {
  0: 'hello_request',
  1: 'client_hello',
  2: 'server_hello',
  4: 'new_session_ticket',
  8: 'encrypted_extensions',
  11: 'certificate',
  12: 'server_key_exchange',
  13: 'certificate_request',
  14: 'server_hello_done',
  15: 'certificate_verify',
  16: 'client_key_exchange',
  20: 'finished',
};
const REC = { 20: 'change_cipher_spec', 21: 'alert', 22: 'handshake', 23: 'application_data', 24: 'heartbeat' };
const TV = { 0x300: 'SSL 3.0', 0x301: 'TLS 1.0', 0x302: 'TLS 1.1', 0x303: 'TLS 1.2', 0x304: 'TLS 1.3' };
const hx = (n, w = 4) => '0x' + n.toString(16).padStart(w, '0');
function dissect(b, lt, ol = b.length) {
  const L = [];
  const end = b.length;
  let cur = null;
  const lay = (n, o) => {
    cur = { n, o, f: [] };
    L.push(cur);
    return cur;
  };
  const f = (k, v, w = '', o = 0, l = 0, x) =>
    cur.f.push([k, String(v), w, o, l, x === undefined ? (w && /^[\w.:]+$/.test(String(v)) ? String(v) : '') : x]);
  const chk = (o, ok, w) =>
    f('pk.sum', hx(u16(b, o)) + ' · ' + tr(ok === null ? 'pk.sumq' : ok ? 'pk.sumok' : 'pk.sumno'), w, o, 2, '');
  const rest = (o) => {
    if (o < end) {
      lay('data', o);
      f('pk.len', tr('p.bytes', { n: end - o }), 'data.len', o, end - o, String(end - o));
    }
  };
  function ether(o) {
    if (o + 14 > end) return rest(o);
    lay('Ethernet', o);
    f('pk.dst', mac(b, o), 'eth.dst', o, 6);
    f('pk.src', mac(b, o + 6), 'eth.src', o + 6, 6);
    const t = u16(b, o + 12);
    if (t < 0x600) {
      f('pk.len', t, 'eth.len', o + 12, 2);
      return rest(o + 14);
    }
    f('pk.type', (ETN[t] || '') + ' ' + hx(t), 'eth.type', o + 12, 2, hx(t));
    ety(o + 14, t);
  }
  function ety(o, t) {
    while ((t === 0x8100 || t === 0x88a8 || t === 0x9100) && o + 4 <= end) {
      lay('VLAN', o);
      f('pk.id', u16(b, o) & 4095, 'vlan.id', o, 2);
      f('pk.prio', b[o] >> 5, 'vlan.priority', o, 1);
      t = u16(b, o + 2);
      o += 4;
    }
    if (t === 0x8847 || t === 0x8848) {
      let s = 0;
      while (!s && o + 4 <= end) {
        lay('MPLS', o);
        f('pk.label', u32(b, o) >>> 12, 'mpls.label', o, 3);
        f('pk.ttl', b[o + 3], 'mpls.ttl', o + 3, 1);
        s = b[o + 2] & 1;
        o += 4;
      }
      if (o >= end) return;
      const v = b[o] >> 4;
      if (!v && o + 18 <= end) return ether(o + 4);
      t = v === 4 ? 0x800 : 0x86dd;
    }
    if (t === 0x8864 && o + 8 <= end) {
      lay('PPPoE', o);
      f('pk.id', hx(u16(b, o + 2)), 'pppoe.session_id', o + 2, 2);
      const p = u16(b, o + 6);
      o += 8;
      t = p === 0x21 ? 0x800 : p === 0x57 ? 0x86dd : 0;
    }
    if (t === 0x800 || t === 0x86dd) return ip(o);
    if (t === 0x806 && o + 28 <= end) {
      lay('ARP', o);
      const op = u16(b, o + 6);
      f('pk.op', op === 1 ? 'request (1)' : op === 2 ? 'reply (2)' : op, 'arp.opcode', o + 6, 2, String(op));
      f('pk.smac', mac(b, o + 8), 'arp.src.hw_mac', o + 8, 6);
      f('pk.sip', ip4(b, o + 14), 'arp.src.proto_ipv4', o + 14, 4);
      f('pk.tmac', mac(b, o + 18), 'arp.dst.hw_mac', o + 18, 6);
      f('pk.tip', ip4(b, o + 24), 'arp.dst.proto_ipv4', o + 24, 4);
      return;
    }
    rest(o);
  }
  function ip(o, inner) {
    const v = b[o] >> 4;
    if (v === 4 && o + 20 <= end) {
      const h = (b[o] & 15) * 4;
      const tl = u16(b, o + 2) || ol - o;
      const fl = u16(b, o + 6);
      const e = inner ? end : Math.min(end, o + tl);
      lay(inner ? 'IPv4 (' + tr('pk.orig') + ')' : 'IPv4', o);
      f('pk.src', ip4(b, o + 12), 'ip.src', o + 12, 4);
      f('pk.dst', ip4(b, o + 16), 'ip.dst', o + 16, 4);
      f('pk.hl', tr('p.bytes', { n: h }), 'ip.hdr_len', o, 1, String(h));
      f('pk.tl', tr('p.bytes', { n: tl }), 'ip.len', o + 2, 2, String(tl));
      f('pk.dscp', (b[o + 1] >> 2) + ' · ECN ' + (b[o + 1] & 3), 'ip.dsfield.dscp', o + 1, 1, String(b[o + 1] >> 2));
      f('pk.id', hx(u16(b, o + 4)), 'ip.id', o + 4, 2);
      f(
        'pk.flags',
        [fl & 0x4000 && 'DF', fl & 0x2000 && 'MF'].filter(Boolean).join(', ') || '–',
        'ip.flags',
        o + 6,
        1,
        hx(fl >> 13, 1),
      );
      if (fl & 0x3fff && !(fl & 0x4000)) f('pk.frag', (fl & 8191) * 8, 'ip.frag_offset', o + 6, 2, String(fl & 8191));
      f('pk.ttl', b[o + 8], 'ip.ttl', o + 8, 1);
      f('pk.proto', (IPN[b[o + 9]] || '') + ' (' + b[o + 9] + ')', 'ip.proto', o + 9, 1, String(b[o + 9]));
      chk(o + 10, o + h <= end ? (u16(b, o + 10) ? sum(b, o, h) === 65535 : null) : null, 'ip.checksum');
      if (h > 20) f('pk.opts', tr('p.bytes', { n: h - 20 }), 'ip.options', o + 20, h - 20, '');
      if (fl & 8191) return rest(o + h);
      return l4x(b[o + 9], o + h, e, o, 0, tl - h, inner || fl & 0x2000);
    }
    if (v === 6 && o + 40 <= end) {
      const pl = u16(b, o + 4);
      const e = inner ? end : Math.min(end, o + 40 + (pl || end));
      lay(inner ? 'IPv6 (' + tr('pk.orig') + ')' : 'IPv6', o);
      f('pk.src', ip6(b, o + 8), 'ipv6.src', o + 8, 16);
      f('pk.dst', ip6(b, o + 24), 'ipv6.dst', o + 24, 16);
      f('pk.pl', tr('p.bytes', { n: pl }), 'ipv6.plen', o + 4, 2, String(pl));
      f(
        'pk.dscp',
        ((u16(b, o) >> 6) & 63) + ' · ECN ' + ((b[o + 1] >> 4) & 3),
        'ipv6.tclass.dscp',
        o,
        2,
        String((u16(b, o) >> 6) & 63),
      );
      f('pk.flow', hx(u32(b, o) & 0xfffff, 5), 'ipv6.flow', o + 1, 3);
      f('pk.hop', b[o + 7], 'ipv6.hlim', o + 7, 1);
      let n = b[o + 6];
      let p = o + 40;
      let l = pl;
      for (let k = 0; k < 6 && (n === 0 || n === 43 || n === 60 || n === 44) && p + 8 <= e; k++) {
        const q = n === 44 ? 8 : (b[p + 1] + 1) * 8;
        f(
          'pk.ext',
          { 0: 'Hop-by-Hop', 43: 'Routing', 60: 'Destination Options', 44: 'Fragment' }[n],
          '',
          p,
          Math.min(q, e - p),
        );
        if (n === 44) {
          f('pk.frag', u16(b, p + 2) & 0xfff8, 'ipv6.fraghdr.offset', p + 2, 2, '');
          if (u16(b, p + 2) >> 3) return rest(p + 8);
        }
        n = b[p];
        p += q;
        l -= q;
      }
      f('pk.proto', (IPN[n] || '') + ' (' + n + ')', 'ipv6.nxt', o + 6, 1, '');
      return l4x(n, p, e, o, 1, l, inner);
    }
    rest(o);
  }
  function l4x(pn, o, e, io, v6, len, part) {
    const full = !part && o + len <= e;
    const sm = () => (full ? sum(b, o, len, pseudo(b, io, v6, pn, len)) === 65535 : null);
    if (pn === 6 && o + 20 <= e) {
      const h = (b[o + 12] >> 4) * 4;
      const fl = b[o + 13] | ((b[o + 12] & 1) << 8);
      const sp = u16(b, o);
      const dp = u16(b, o + 2);
      lay('TCP', o);
      f('pk.sp', sp + (svc(sp) ? ' ' + svc(sp) : ''), 'tcp.srcport', o, 2, String(sp));
      f('pk.dp', dp + (svc(dp) ? ' ' + svc(dp) : ''), 'tcp.dstport', o + 2, 2, String(dp));
      f('pk.seq', u32(b, o + 4), 'tcp.seq_raw', o + 4, 4);
      f('pk.ack', u32(b, o + 8), 'tcp.ack_raw', o + 8, 4);
      f('pk.hl', tr('p.bytes', { n: h }), 'tcp.hdr_len', o + 12, 1, String(h));
      f(
        'pk.flags',
        [
          [2, 'SYN'],
          [16, 'ACK'],
          [1, 'FIN'],
          [4, 'RST'],
          [8, 'PSH'],
          [32, 'URG'],
          [64, 'ECE'],
          [128, 'CWR'],
        ]
          .filter((x) => fl & x[0])
          .map((x) => x[1])
          .join(', ') || '–',
        'tcp.flags',
        o + 13,
        1,
        hx(fl & 255, 2),
      );
      f('pk.win', u16(b, o + 14), 'tcp.window_size_value', o + 14, 2);
      if (b[o + 12] & 14) f('pk.rsv', (b[o + 12] >> 1) & 7, 'tcp.flags.res', o + 12, 1, '');
      chk(o + 16, sm(), 'tcp.checksum');
      if (u16(b, o + 18)) f('pk.urg', u16(b, o + 18), 'tcp.urgent_pointer', o + 18, 2);
      for (let q = o + 20; q < Math.min(o + h, e);) {
        const t = b[q];
        if (!t) break;
        if (t === 1) {
          q++;
          continue;
        }
        const l = b[q + 1];
        if (l < 2 || q + l > e) break;
        if (t === 2 && l === 4) f('pk.mss', u16(b, q + 2), 'tcp.options.mss_val', q, l);
        else if (t === 3 && l === 3) {
          f('pk.ws', '× ' + 2 ** b[q + 2], 'tcp.options.wscale.shift', q, l, String(b[q + 2]));
        } else if (t === 4) f('pk.sackp', '✓', 'tcp.options.sack_perm', q, l, '');
        else if (t === 5) {
          for (let i = 2; i + 8 <= l; i += 8) {
            f('SACK', u32(b, q + i) + ' – ' + u32(b, q + i + 4), 'tcp.options.sack', q + i, 8, '');
          }
        } else if (t === 8 && l === 10) {
          f('pk.ts', u32(b, q + 2) + ' / ' + u32(b, q + 6), 'tcp.options.timestamp.tsval', q, l, String(u32(b, q + 2)));
        } else f('pk.opt', t, '', q, l);
        q += l;
      }
      if (!part) {
        f(
          'pk.pl',
          tr('p.bytes', { n: Math.max(0, len - h) }),
          'tcp.len',
          o + h,
          Math.max(0, e - o - h),
          String(Math.max(0, len - h)),
        );
      }
      if (o + h < e && len > h) app(o + h, Math.min(e, o + len), sp, dp, 1);
      return;
    }
    if (pn === 17 && o + 8 <= e) {
      const sp = u16(b, o);
      const dp = u16(b, o + 2);
      const ul = u16(b, o + 4);
      lay('UDP', o);
      f('pk.sp', sp + (svc(sp) ? ' ' + svc(sp) : ''), 'udp.srcport', o, 2, String(sp));
      f('pk.dp', dp + (svc(dp) ? ' ' + svc(dp) : ''), 'udp.dstport', o + 2, 2, String(dp));
      f('pk.len', tr('p.bytes', { n: ul }), 'udp.length', o + 4, 2, String(ul));
      chk(o + 6, u16(b, o + 6) ? sm() : null, 'udp.checksum');
      const d = o + 8;
      if (dp === 4789 && d + 22 <= e && b[d] & 8) {
        lay('VXLAN', d);
        f('VNI', (b[d + 4] << 16) | (b[d + 5] << 8) | b[d + 6], 'vxlan.vni', d + 4, 3);
        return ether(d + 8);
      }
      if (dp === 6081 && d + 22 <= e) {
        lay('Geneve', d);
        f('VNI', (b[d + 4] << 16) | (b[d + 5] << 8) | b[d + 6], 'geneve.vni', d + 4, 3);
        const h = d + 8 + (b[d] & 63) * 4;
        return u16(b, d + 2) === 0x6558 ? ether(h) : ety(h, u16(b, d + 2));
      }
      if (d < e) app(d, e, sp, dp, 0);
      return;
    }
    if (pn === 47 && o + 4 <= e && !(b[o + 1] & 7) && !(b[o] & 0x40)) {
      const g = b[o];
      const t = u16(b, o + 2);
      lay('GRE', o);
      f(
        'pk.type',
        (ETN[t] || { 0x6558: 'Ethernet', 0x88be: 'ERSPAN', 0x22eb: 'ERSPAN III' }[t] || '') + ' ' + hx(t),
        'gre.proto',
        o + 2,
        2,
        hx(t),
      );
      let d = o + 4;
      if (g & 0x80) {
        f('pk.sum', hx(u16(b, d)), 'gre.checksum', d, 2, '');
        d += 4;
      }
      if (g & 0x20) {
        f('Key', u32(b, d), 'gre.key', d, 4);
        d += 4;
      }
      if (g & 0x10) {
        f('pk.seqn', u32(b, d), 'gre.sequence_number', d, 4);
        d += 4;
      }
      if (((t === 0x88be && g & 0x10) || t === 0x22eb) && d + 12 <= e) {
        lay('ERSPAN', d);
        f('pk.id', u16(b, d + 2) & 1023, 'erspan.spanid', d + 2, 2);
        f('VLAN', u16(b, d) & 4095, 'erspan.vlan', d, 2);
        d += t === 0x88be ? 8 : b[d + 11] & 1 ? 20 : 12;
      }
      if (d >= e) return;
      return t === 0x6558 || t === 0x88be || t === 0x22eb ? ether(d) : ety(d, t);
    }
    if ((pn === 4 || pn === 41) && o + 20 <= e) return ip(o);
    if (pn === 51 && o + 12 <= e) {
      const h = (b[o + 1] + 2) * 4;
      lay('AH', o);
      f('SPI', hx(u32(b, o + 4), 8), 'ah.spi', o + 4, 4);
      f('pk.seqn', u32(b, o + 8), 'ah.sequence', o + 8, 4);
      if (o + h < e) l4x(b[o], o + h, e, io, v6, len - h, part);
      return;
    }
    if ((pn === 1 || pn === 58) && o + 4 <= e) {
      const v = pn === 58;
      const w = v ? 'icmpv6' : 'icmp';
      const t = b[o];
      const c = b[o + 1];
      lay(v ? 'ICMPv6' : 'ICMP', o);
      f('pk.type', t, w + '.type', o, 1);
      f('pk.code', c, w + '.code', o + 1, 1);
      chk(o + 2, full ? (v ? sm() : sum(b, o, len) === 65535) : null, w + '.checksum');
      if ((v ? t === 128 || t === 129 : t === 8 || t === 0) && o + 8 <= e) {
        f('pk.id', hx(u16(b, o + 4)), v ? 'icmpv6.echo.identifier' : 'icmp.ident', o + 4, 2);
        f('pk.seqn', u16(b, o + 6), v ? 'icmpv6.echo.sequence_number' : 'icmp.seq', o + 6, 2);
      }
      if (!v && t === 3 && c === 4 && o + 8 <= e) f('pk.mtu', u16(b, o + 6), 'icmp.mtu', o + 6, 2);
      if (v && t === 2 && o + 8 <= e) f('pk.mtu', u32(b, o + 4), 'icmpv6.mtu', o + 4, 4);
      if (!v && t === 5 && o + 8 <= e) f('pk.gw', ip4(b, o + 4), 'icmp.redir_gw', o + 4, 4);
      if (v && (t === 135 || t === 136) && o + 24 <= e) {
        f(
          'pk.target',
          ip6(b, o + 8),
          t === 135 ? 'icmpv6.nd.ns.target_address' : 'icmpv6.nd.na.target_address',
          o + 8,
          16,
        );
      }
      if ((v ? t > 0 && t < 5 : t === 3 || t === 5 || t === 11 || t === 12) && o + 28 <= e) ip(o + 8, 1);
      return;
    }
    rest(o);
  }
  function app(o, e, sp, dp, tcp) {
    const on = (p) => sp === p || dp === p;
    if (b[o] >= 20 && b[o] <= 24 && b[o + 1] === 3 && b[o + 2] <= 4 && tcp) return tls(o, e);
    if (on(53) || on(5353) || on(5355)) return dns(tcp ? o + 2 : o, e);
    if ((on(67) || on(68)) && o + 240 <= e && u32(b, o + 236) === 0x63825363) return dhcp(o, e);
    const s = latin(b, o, Math.min(e, o + 8));
    if (tcp && METH.some((m) => s.startsWith(m.slice(0, 8)))) return web(o, e);
    if (on(123) && !tcp && o + 48 <= e) {
      lay('NTP', o);
      f('pk.mode', b[o] & 7, 'ntp.flags.mode', o, 1);
      f('stratum', b[o + 1], 'ntp.stratum', o + 1, 1);
      return;
    }
    if (!tcp && dp === 3784 && o + 24 <= e) {
      lay('BFD', o);
      f('pk.state', ['AdminDown', 'Down', 'Init', 'Up'][b[o + 1] >> 6], 'bfd.sta', o + 1, 1, hx(b[o + 1] >> 6, 2));
      return;
    }
    const nm = svc(sp) || svc(dp);
    if (nm) {
      lay(nm.toUpperCase(), o);
      f('pk.len', tr('p.bytes', { n: e - o }), '', o, e - o);
      const t = ascii(b, o, e, 160);
      if (/^[\x20-\x7e]{4,}$/.test(t) && !/\.{4}/.test(t)) f('pk.text', t, '', o, Math.min(e - o, t.length));
    } else rest(o);
  }
  function dns(o, e) {
    if (o + 12 > e) return rest(o);
    const fl = u16(b, o + 2);
    const C = [4, 6, 8, 10].map((x) => u16(b, o + x));
    if (C[0] > 50 || C[1] > 200) return rest(o);
    lay('DNS', o);
    f('pk.id', hx(u16(b, o)), 'dns.id', o, 2);
    f('pk.type', fl >> 15 ? tr('p.answer') : tr('p.query'), 'dns.flags.response', o + 2, 2, String(fl >> 15));
    if (fl >> 15) {
      f(
        'pk.rcode',
        (RCODE[fl & 15] || 'NOERROR') + ' (' + (fl & 15) + ')',
        'dns.flags.rcode',
        o + 3,
        1,
        String(fl & 15),
      );
    }
    if (fl & 0x200) f('pk.trunc', '✓', 'dns.flags.truncated', o + 2, 1, '1');
    let p = o + 12;
    for (let i = 0; i < C[0]; i++) {
      const n = dnsName(b, p, e, o);
      if (!n || n.o + 4 > e) return;
      const t = u16(b, n.o);
      f(
        'pk.ask',
        n.s + ' · ' + (QTYPE[t] || t),
        'dns.qry.name',
        p,
        n.o + 4 - p,
        /^[\w.-]+$/.test(n.s) ? '"' + n.s + '"' : '',
      );
      p = n.o + 4;
    }
    const sec = ['pk.ans', 'pk.auth', 'pk.add'];
    for (let s = 0; s < 3; s++) {
      for (let i = 0; i < C[s + 1] && i < 60; i++) {
        const n = dnsName(b, p, e, o);
        if (!n || n.o + 10 > e) return;
        const t = u16(b, n.o);
        const l = u16(b, n.o + 8);
        const r = n.o + 10;
        if (r + l > e) return;
        if (t !== 41) {
          const name = (q) => {
            const x = dnsName(b, q, e, o);
            return x ? x.s : tr('p.bytes', { n: l });
          };
          const v =
            t === 1 && l === 4
              ? ip4(b, r)
              : t === 28 && l === 16
                ? ip6(b, r)
                : t === 2 || t === 5 || t === 12
                  ? name(r)
                  : t === 15
                    ? u16(b, r) + ' ' + name(r + 2)
                    : t === 33
                      ? u16(b, r + 4) + ' ' + name(r + 6)
                      : t === 16
                        ? ascii(b, r + 1, r + l, 120)
                        : tr('p.bytes', { n: l });
          f(
            sec[s],
            n.s + ' · ' + (QTYPE[t] || t) + ' · ' + v + ' · TTL ' + u32(b, n.o + 4),
            t === 1 ? 'dns.a' : t === 28 ? 'dns.aaaa' : t === 5 ? 'dns.cname' : '',
            p,
            r + l - p,
            t === 1 || t === 28 ? v : t === 5 && /^[\w.-]+$/.test(v) ? '"' + v + '"' : '',
          );
        }
        p = r + l;
      }
    }
  }
  function dhcp(o, e) {
    lay('DHCP', o);
    f('pk.id', hx(u32(b, o + 4), 8), 'dhcp.id', o + 4, 4);
    for (const [k, q, w] of [
      ['pk.ciaddr', 12, 'dhcp.ip.client'],
      ['pk.yiaddr', 16, 'dhcp.ip.your'],
      ['pk.siaddr', 20, 'dhcp.ip.server'],
      ['pk.giaddr', 24, 'dhcp.ip.relay'],
    ]) {
      if (u32(b, o + q)) f(k, ip4(b, o + q), w, o + q, 4);
    }
    f('pk.cmac', mac(b, o + 28), 'dhcp.hw.mac_addr', o + 28, 6);
    for (let p = o + 240; p + 2 <= e && b[p] !== 255;) {
      if (!b[p]) {
        p++;
        continue;
      }
      const t = b[p];
      const l = b[p + 1];
      const q = p + 2;
      if (q + l > e) break;
      const v =
        t === 53
          ? ['', 'Discover', 'Offer', 'Request', 'Decline', 'ACK', 'NAK', 'Release', 'Inform'][b[q]] || b[q]
          : [1, 3, 6, 42, 50, 54].includes(t) && l % 4 === 0
            ? Array.from({ length: l / 4 }, (_, i) => ip4(b, q + i * 4)).join(', ')
            : [51, 58, 59].includes(t) && l === 4
              ? u32(b, q) + ' s'
              : [12, 15, 60, 66, 67].includes(t)
                ? ascii(b, q, q + l, 120)
                : Array.from(b.subarray(q, q + Math.min(l, 24)), hex2).join(' ');
      f(
        tr('pk.opt') + ' ' + t + (DOPT[t] ? ' (' + DOPT[t] + ')' : ''),
        v,
        t === 53 ? 'dhcp.option.dhcp' : '',
        p,
        l + 2,
        t === 53 ? String(b[q]) : '',
      );
      p = q + l;
    }
  }
  function web(o, e) {
    lay('HTTP', o);
    let p = o;
    for (let n = 0; n < 60; n++) {
      const q = nl(b, p, e);
      const z = q < 0 ? e : q;
      const s = latin(b, p, Math.min(z, p + 400))
        .replace(/\r?\n$/, '')
        .replace(/[^\x20-\xff]/g, '.');
      if (!s) {
        p = z;
        break;
      }
      const m = !n ? null : /^([\w-]+): *(.*)$/.exec(s);
      if (n && !m) break;
      const v = m ? m[2] : s;
      f(
        m ? m[1] : 'pk.line',
        v,
        n
          ? {
              host: 'http.host',
              'user-agent': 'http.user_agent',
              server: 'http.server',
              location: 'http.location',
              'content-type': 'http.content_type',
            }[m[1].toLowerCase()] || ''
          : '',
        p,
        z - p,
        m && !/["\\]/.test(v) ? '"' + v + '"' : '',
      );
      p = z;
      if (q < 0) break;
    }
    if (p < e) f('pk.body', tr('p.bytes', { n: e - p }), '', p, e - p);
  }
  function tls(o, e) {
    let p = o;
    for (let n = 0; n < 20 && p + 5 <= e && b[p] >= 20 && b[p] <= 24 && b[p + 1] === 3; n++) {
      const l = u16(b, p + 3);
      const t = b[p];
      lay('TLS', p);
      f('pk.rec', REC[t] + ' (' + t + ')', 'tls.record.content_type', p, 1, String(t));
      f('pk.ver', TV[u16(b, p + 1)] || hx(u16(b, p + 1)), 'tls.record.version', p + 1, 2, hx(u16(b, p + 1)));
      f('pk.len', tr('p.bytes', { n: l }), 'tls.record.length', p + 3, 2, String(l));
      const q = p + 5;
      if (t === 21 && l === 2 && q + 2 <= e) {
        f(
          'pk.alert',
          (ALERT[b[q + 1]] || '') + ' (' + b[q + 1] + ')',
          'tls.alert_message.desc',
          q,
          2,
          String(b[q + 1]),
        );
      } else if (t === 22 && q + 4 <= e && HSK[b[q]] && u24(b, q + 1) <= 1 << 18) {
        f('pk.type', HSK[b[q]] + ' (' + b[q] + ')', 'tls.handshake.type', q, 1, String(b[q]));
        const a = b[q] < 3 ? parseTLS(b, p, e, p + 5 + l > e ? 1 : 0) : null;
        if (a && a.sni) {
          f('SNI', a.sni, 'tls.handshake.extensions_server_name', q, Math.min(l, e - q), '"' + a.sni + '"');
        }
        if (a && a.ver) f('pk.nver', TV[a.ver] || 'TLS 1.2 / 1.3', '', q, Math.min(l, e - q));
        if (a && a.cs) f('pk.cipher', hx(a.cs), 'tls.handshake.ciphersuite', q, 2, hx(a.cs));
        if (a && a.al) f('ALPN', a.al, 'tls.handshake.extensions_alpn_str', q, 0, '"' + a.al.split(',')[0] + '"');
        if (a && a.ja4) {
          f('JA4', a.ja4, '', q, 0);
          f('JA3', a.ja3, 'tls.handshake.ja3', q, 0, '"' + a.ja3 + '"');
        }
        if (b[q] === 11) {
          const d = certDates(b, q, e);
          if (d) f('pk.cert', I18N.date(d[0]) + ' – ' + I18N.date(d[1]), '', q, Math.min(l, e - q));
        }
      }
      p = q + l;
    }
    if (!L.length || cur.n !== 'TLS') rest(o);
  }
  try {
    if (lt === 1) ether(0);
    else if ([101, 12, 14, 228, 229].includes(lt)) ip(0);
    else if (lt === 0 || lt === 108) ip(4);
    else if (lt === 113 || lt === 276) {
      const n = lt === 113 ? 16 : 20;
      if (end >= n) {
        lay('Linux cooked', 0);
        const t = u16(b, lt === 113 ? 14 : 0);
        f('pk.src', mac(b, lt === 113 ? 6 : 12), lt === 113 ? 'sll.src.eth' : 'sll.src.eth', lt === 113 ? 6 : 12, 6);
        f('pk.type', (ETN[t] || '') + ' ' + hx(t), 'sll.etype', lt === 113 ? 14 : 0, 2, hx(t));
        ety(n, t);
      } else rest(0);
    } else rest(0);
  } catch (x) {
    if (STRICT) throw x;
    lay('data', 0);
    f('pk.bad', '', '', 0, end);
  }
  for (const l of L) {
    for (const x of l.f) {
      x[3] = Math.max(0, Math.min(x[3], end));
      x[4] = Math.max(0, Math.min(x[4], end - x[3]));
    }
  } // a damaged size never points outside the packet
  return L;
}
