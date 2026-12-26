/* ---------- the local network and the routers ----------
     What switches and routers say to each other: 802.1X, LACP, CDP, DTP, PVST+, IGMP, HSRP, VRRP, EIGRP, OSPF, IS-IS, CAPWAP and PROFINET.
     Each parser fills pk.app with a small object {k: protocol, ...} that holds only what a signature needs. */
const HAF = { k: 'ha', g: 1, by: 'FortiGate' };
const HAC = { k: 'ha', g: 1, by: 'Check Point' };
const HAA = { k: 'ha', g: 1, by: 'Cisco ASA' }; // the two firewalls of a pair, telling each other that they are alive
const PNOK = { k: 'pn', g: 1 }; // the controller and the device exchange data and nobody complains
const le16 = (b, o) => b[o] | (b[o + 1] << 8);
// after the type of the frame, with or without VLAN tag. et below 0x600 is the length of an LLC frame
function layer2(pk, b, o, end, et) {
  if (et < 0x600) return llc(pk, b, o, Math.min(end, o + et), et <= end - o);
  if (et === 0x888e && o + 4 <= end) {
    // 802.1X
    const t = b[o + 1];
    const a = { k: 'eapol', m: t === 1 ? 'start' : t === 2 ? 'logoff' : 'key' };
    if (t === 0 && o + 8 <= end) {
      a.m = ['', 'req', 'rsp', 'ok', 'fail'][b[o + 4]] || 'eap';
      a.id = b[o + 5];
      a.ty = b[o + 8];
      if (a.m === 'rsp' && a.ty === 1) a.user = ascii(b, o + 9, Math.min(end, o + 4 + u16(b, o + 6)), 60);
    }
    pk.app = a;
  } else if (et === 0x8890 || et === 0x8891) pk.app = HAF;
  else if (et === 0x8809 && b[o] === 1 && o + 39 <= end) {
    const side = (p) => ({ sys: mac(b, p + 4), key: u16(b, p + 10), port: u16(b, p + 14), st: b[p + 16] });
    pk.app = { k: 'lacp', a: side(o + 2), p: side(o + 22) };
  } else if (et === 0x8892 && o + 4 <= end) {
    // PROFINET
    const id = u16(b, o);
    const a = { k: 'pn', id };
    if (id >= 0x8000 && id < 0xfc00) {
      if (end - pk.o0 >= pk.len && end - o >= 6) {
        a.st = b[end - 2];
        if ((a.st & 0x34) === 0x34) {
          pk.app = PNOK;
          return pk;
        }
      }
    } else if (id >= 0xfefc && id <= 0xfeff && o + 12 <= end) {
      const e = Math.min(end, o + 12 + u16(b, o + 10));
      a.sv = b[o + 2];
      a.rsp = b[o + 3] & 1;
      for (let p = o + 12; p + 4 <= e;) {
        const l = u16(b, p + 2);
        const z = p + 4 + l + (l & 1);
        if (b[p] === 2 && b[p + 1] === 2) {
          const q = p + 4 + (a.rsp || a.sv === 4 ? 2 : 0);
          if (!(a.sv === 5 && !a.rsp)) a.name = ascii(b, q, Math.min(e, p + 4 + l), 80);
        }
        if (b[p] === 1 && b[p + 1] === 2 && a.rsp && p + 10 <= e) a.ip = ip4(b, p + 6);
        p = z;
      }
    }
    pk.app = a;
  }
  return pk;
}
function llc(pk, b, q, end, whole) {
  if (q + 17 <= end && b[q] === 0x42 && b[q + 1] === 0x42) pk.app = stpOf(b, q + 3, end);
  else if (q + 12 <= end && b[q] === 0xaa && b[q + 1] === 0xaa) {
    const org = u24(b, q + 3);
    const id = u16(b, q + 6);
    if (org !== 12) return pk;
    const p0 = q + 8;
    if (id === 0x2000) {
      const a = { k: 'neigh', nm: '', port: '', cdp: 1 };
      for (let p = p0 + 4; p + 4 <= end;) {
        const t = u16(b, p);
        const l = u16(b, p + 2);
        const e = Math.min(end, p + l);
        if (l < 4) break;
        if (t === 1) a.nm = ascii(b, p + 4, e, 60);
        else if (t === 3) a.port = ascii(b, p + 4, e, 40);
        else if (t === 10 && l >= 6 && p + 6 <= end) a.nv = u16(b, p + 4);
        else if (t === 11 && l >= 5 && p + 5 <= end) a.dx = b[p + 4];
        else if (t === 6) a.pf = ascii(b, p + 4, e, 80);
        p += l;
      }
      pk.app = a;
    } else if (id === 0x2004) {
      const a = { k: 'dtp', st: 0 };
      for (let p = p0 + 1; p + 4 <= end;) {
        const t = u16(b, p);
        const l = u16(b, p + 2);
        if (l < 4) break;
        if (t === 2) a.st = b[p + 4];
        if (t === 1) a.dom = ascii(b, p + 4, Math.min(end, p + l), 32).replace(/\.+$/, '');
        p += l;
      }
      pk.app = a;
    } else if (id === 0x010b) {
      const a = stpOf(b, p0, end);
      if (a) {
        a.v = whole && u16(b, end - 4) === 2 ? u16(b, end - 2) : 0;
        pk.app = a;
      }
    }
  } // PVST+: one tree for each VLAN, whose number goes at the end
  else if (q + 11 <= end && b[q] === 0xfe && b[q + 1] === 0xfe && b[q + 3] === 0x83) {
    pk.app = parseISIS(b, q + 3, end, u16);
  }
  return pk;
}
function stpOf(b, p, end) {
  if (u16(b, p)) return null;
  const ty = b[p + 3];
  return {
    k: 'stp',
    ty,
    tc: ty === 0x80 || (b[p + 4] & 1) === 1,
    root: ty === 0x80 || p + 13 > end ? '' : u16(b, p + 5) + '/' + mac(b, p + 7),
  };
}

/* IS-IS: hellos say the area, the neighbors heard and the kind of password; the database says who asked to be avoided */
function parseISIS(b, p, end) {
  const ty = b[p + 4] & 31;
  const h = b[p + 1];
  const a = { k: 'isis', ty };
  const area = (q, l) => {
    let s = '';
    for (let i = 0; i < l; i++) s += (i === 1 || (i > 1 && i % 2) ? '.' : '') + hex2(b[q + i]);
    return s;
  };
  const sys = (q) => hexs(b, q, 2) + '.' + hexs(b, q + 2, 2) + '.' + hexs(b, q + 4, 2);
  if (b[p + 3] && b[p + 3] !== 6) return a;
  const hello = ty === 15 || ty === 16 || ty === 17;
  const lsp = ty === 18 || ty === 20;
  if ((!hello && !lsp) || p + h > end) return a;
  if (hello) {
    a.ct = b[p + 8] & 3;
    a.sys = sys(p + 9);
    a.len = u16(b, p + 17);
    a.nb = [];
  } else {
    a.len = u16(b, p + 8);
    a.life = u16(b, p + 10);
    a.sys = sys(p + 12);
    a.frag = b[p + 19];
    a.pn = b[p + 18];
    a.over = (b[p + 26] >> 2) & 1;
  }
  a.area = [];
  const e = Math.min(end, p + a.len);
  for (let q = p + h; q + 2 <= e;) {
    const t = b[q];
    const l = b[q + 1];
    const v = q + 2;
    if (v + l > e) break;
    if (t === 1) for (let i = v; i < v + l && b[i]; i += 1 + b[i]) a.area.push(area(i + 1, b[i]));
    else if (t === 6 && hello) for (let i = v; i + 6 <= v + l; i += 6) a.nb.push(mac(b, i));
    else if (t === 8) a.pad = 1;
    else if (t === 10 && l) a.au = b[v];
    else if (t === 132 && l >= 4) a.ip = ip4(b, v);
    else if (t === 240 && l) a.p3 = b[v];
    q = v + l;
  }
  return a;
}

// inside IP: what l4 does not read. e is the end of the packet
function routing(pk, b, o, end, proto, len) {
  pk.proto = 'Other';
  if (proto === 112 && o + 8 <= end) {
    const v = b[o] >> 4;
    const n = b[o + 3];
    const a = { k: 'fhrp', p: 'VRRP', act: b[o + 2] > 0, g: b[o + 1], pr: b[o + 2], v };
    if (n && !pk.v6 && o + 8 + 4 * n <= end) {
      a.vip = [];
      for (let i = 0; i < n && i < 20; i++) a.vip.push(ip4(b, o + 8 + 4 * i));
    }
    if (v === 2 && b[o + 4] === 1) a.pw = 1;
    pk.app = a;
  } else if (proto === 50 && o + 8 <= end) pk.app = { k: 'esp' };
  else if (proto === 105) pk.app = HAA;
  else if (proto === 89 && o + 24 <= end && b[o] === 2) {
    const ty = b[o + 1];
    const a = { k: 'ospf', ty, area: ip4(b, o + 8), rid: ip4(b, o + 4), au: u16(b, o + 14) };
    const e = Math.min(end, o + u16(b, o + 2));
    if (a.au === 1) a.pw = Hash.text(ascii(b, o + 16, o + 24, 8)).slice(0, 8);
    if (ty === 1 && o + 44 <= end) {
      a.mask = ip4(b, o + 24);
      a.hello = u16(b, o + 28);
      a.dead = u32(b, o + 32);
      a.nb = [];
      for (let p = o + 44; p + 4 <= e; p += 4) a.nb.push(ip4(b, p));
    } else if (ty === 2 && o + 32 <= end) a.mtu = u16(b, o + 24);
    else if (ty === 1) return pk;
    pk.app = a;
  } else if (proto === 2 && o + 8 <= end) {
    const t = b[o];
    const a = { k: 'igmp', ty: t };
    if (t === 0x11) {
      a.q = 1;
      a.g = ip4(b, o + 4);
    } else if (t === 0x22) {
      a.g = u16(b, o + 6) && o + 16 <= end ? ip4(b, o + 12) : '';
      a.leave = b[o + 8] === 3 && !u16(b, o + 10) ? 1 : 0;
    } else a.g = ip4(b, o + 4);
    pk.app = a;
  } else if (proto === 88 && o + 20 <= end && b[o] === 2) {
    const a = { k: 'eigrp', op: b[o + 1], as: u16(b, o + 18), ack: u32(b, o + 12) };
    if (a.op === 5 && !a.ack) {
      for (let p = o + 20; p + 4 <= end;) {
        const t = u16(b, p);
        const l = u16(b, p + 2);
        if (l < 4) break;
        if (t === 1 && p + 12 <= end) {
          a.kv = [...b.subarray(p + 4, p + 9)].join(' ');
          a.bye = b[p + 4] === 255;
          a.hold = u16(b, p + 10);
        }
        if (t === 2) a.au = u16(b, p + 4);
        p += l;
      }
    }
    pk.app = a;
  }
  return pk;
}
// HSRP, versions 1 and 2. The text of its password goes in the clear, and "cisco" is what comes from the factory
function parseHSRP(b, d, end) {
  if (d + 20 <= end && b[d] === 0) {
    if (b[d + 1] > 2) return null;
    const s = ascii(b, d + 8, d + 16, 8).replace(/\.+$/, '');
    return {
      k: 'fhrp',
      p: 'HSRP',
      act: b[d + 2] === 16,
      g: b[d + 6],
      pr: b[d + 5],
      ...(b[d + 1] === 0 ? { vip: [ip4(b, d + 16)] } : {}),
      ...(s ? { pw: s === 'cisco' ? 2 : 1 } : {}),
    };
  }
  if (d + 42 <= end && b[d] === 1 && b[d + 1] === 40 && b[d + 2] === 2) {
    const a = { k: 'fhrp', p: 'HSRPv2', act: b[d + 4] === 6, g: u16(b, d + 6), pr: u32(b, d + 14) };
    if (b[d + 5] === 4 && b[d + 3] === 0) a.vip = [ip4(b, d + 26)];
    const q = d + 42;
    if (q + 12 <= end && b[q] === 3) {
      const s = ascii(b, q + 2, q + 10, 8).replace(/\.+$/, '');
      if (s) a.pw = s === 'cisco' ? 2 : 1;
    }
    return a;
  }
  return null;
}
// CAPWAP: the access point looking for its controller
function parseCAPWAP(b, d, end) {
  if (b[d] & 15) return { k: 'capwap', m: 'dtls' };
  const h = (b[d + 1] >> 3) * 4;
  if (d + h + 4 > end || h < 8) return null;
  const t = u32(b, d + h);
  return { k: 'capwap', m: t === 1 ? 'ask' : t === 2 ? 'offer' : 'other' };
}
