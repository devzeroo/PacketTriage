/* ---------- services of Windows, of Linux and of the plant floor ----------
     DCE/RPC (remote administration of Windows), SunRPC, SSH, syslog, TFTP, EtherNet/IP, IEC 104 and OPC UA, and what an HTTP answer says
     about who sent it. Only names and codes are kept: never a password, and never the content of a file. */
const ASK = new Map(); // questions of UDP services that wait for the answer. Emptied at the start of each capture
const putAsk = (k, v) => {
  if (ASK.size > 5e4) ASK.clear();
  ASK.set(k, v);
};

/* DCE/RPC: the bind says the interface, and each request only the number of the function */
const DCEI = {
  'e3514235-4b06-11d1-ab04-00c04fc2dcd2': 'drsuapi',
  '9556dc99-828c-11cf-a37e-00aa003240c7': 'IWbemServices',
  '367abb81-9844-35f1-ad32-98f038001003': 'svcctl',
  '86d35949-83c9-4044-b424-db363231fd0c': 'ITaskSchedulerService',
  '1ff70682-0a51-30e8-076d-740be8cee98b': 'atsvc',
  'c681d488-d850-11d0-8c52-00c04fd90f7e': 'efsrpc',
  'df1941c5-fe89-4e79-bf10-463657acf44d': 'efsrpc',
  '4fc742e0-4a10-11cf-8273-00aa004ae673': 'netdfs',
  '12345678-1234-abcd-ef00-0123456789ab': 'spoolss',
  'a8e0653c-2744-4389-a61d-7373df8b2292': 'fsrvp',
  '12345678-1234-abcd-ef00-01234567cffb': 'netlogon',
  '338cd001-2244-31f1-aaaa-900038001003': 'winreg',
  '12345778-1234-abcd-ef00-0123456789ac': 'samr',
};
const guid = (b, o) => {
  const h = (...i) => i.map((k) => hex2(b[o + k])).join('');
  return h(3, 2, 1, 0) + '-' + h(5, 4) + '-' + h(7, 6) + '-' + h(8, 9) + '-' + h(10, 11, 12, 13, 14, 15);
};
const isDCE = (b, d, end) =>
  d + 16 <= end && b[d] === 5 && b[d + 1] === 0 && b[d + 2] < 20 && b[d + 4] === 0x10 && le16(b, d + 8) >= 16;
// the account to be created: after the handle, a string with its size twice, a pointer and the counts. '' when it is encrypted
const newName = (b, s, end) => {
  const l = s + 40 <= end ? le16(b, s + 20) : 0;
  const n = le32(b, s + 36);
  return l && n === l >> 1 && s + 40 + l <= end ? utf16(b, s + 40, s + 40 + l, 60) : '';
};
// M: interface of each context of this connection (or of this named pipe, whose number is id). -> [interface, function]
function dce(M, id, b, d, end) {
  if (!isDCE(b, d, end)) return null;
  const t = b[d + 2];
  if ((t === 11 || t === 14) && d + 28 <= end) {
    let p = d + 28;
    for (let n = b[d + 24]; n > 0 && p + 24 <= end; n--) {
      const i = DCEI[guid(b, p + 4)];
      const k = id + le16(b, p);
      if (M.size > 500) M.clear();
      if (i) {
        M.set(k, i);
      } else {
        M.delete(k);
      }
      p += 24 + 20 * b[p + 2];
    }
    return null;
  }
  if (t === 0 && d + 24 <= end) {
    const i = M.get(id + le16(b, d + 20));
    if (i) {
      const f = le16(b, d + 22);
      return i === 'samr' && (f === 12 || f === 50)
        ? [i, f, newName(b, d + 24 + (b[d + 3] & 128 ? 16 : 0), end)]
        : [i, f];
    }
  }
  return null;
}

/* SMB 2 and 3: what the reader in decode.js does not look at. h: start of the header */
function smbMore(st, b, h, end, cmd, rsp, status, r) {
  const q = h + 64;
  if (q + 8 > end) return;
  if (rsp) {
    if (cmd === 0 && !status) r.sg = b[q + 2] & 2 ? 1 : 0; // must messages be signed?
    if (cmd === 1 && !status) {
      const f = le16(b, q + 2);
      if (f & 1) r.gs = 1;
      r.in = 1;
    }
    if (cmd === 1 && status === 0xc0000016) {
      const n = challenge(b, q, end);
      if (n) r.nc = n;
    }
    if (cmd === 5 && !status && q + 80 <= end && st.peer) {
      const m = st.peer.sn;
      if (m) {
        const k = hexs(b, h + 24, 8);
        const n = m.get(k);
        if (n) {
          m.delete(k);
          r.op = n;
          r.mk = le32(b, q + 4) === 2 ? 1 : 0;
        }
      }
    }
    return;
  }
  const M = (st.dce = st.dce || new Map());
  let p = 0;
  let id = '';
  if (cmd === 9 && q + 48 <= end) {
    id = hexs(b, q + 16, 16);
    p = h + le16(b, q + 2);
  } else if (cmd === 11 && q + 56 <= end && le32(b, q + 4) === 0x11c017) {
    id = hexs(b, q + 8, 16);
    p = h + le32(b, q + 24);
  }
  if (p > h) {
    const x = dce(M, id, b, p, end);
    if (x) r.rp = x;
  }
  if (cmd === 17 && q + 32 <= end && b[q + 2] === 1 && b[q + 3] === 10) {
    const o = h + le16(b, q + 8);
    const l = le32(b, o + 16);
    if (o + 20 <= end) r.ren = utf16(b, o + 20, Math.min(end, o + 20 + l), 200);
  }
  if (cmd === 5 && q + 56 <= end) {
    const o = h + le16(b, q + 44);
    const l = le16(b, q + 46);
    const n = utf16(b, o, Math.min(end, o + l), 200);
    if (/(readme|recover|decrypt|restore|how[-_ ]?to|ransom|instru).*\.(txt|hta|html?|png|bmp)$/i.test(n)) {
      const m = (st.sn = st.sn || new Map());
      if (m.size > 500) m.clear();
      m.set(hexs(b, h + 24, 8), n);
    }
  }
}

/* SMB 2 and 3: which files, already on the server, the client changed. Each question is paired with its answer, and only what the server
     confirmed counts. OPENF: files open now, by session and handle, because one session can use more than one connection. A new file does
     not count: that is a copy. The name stays only to tell one file from another. */
const OPENF = new Map();
const REL = 'f'.repeat(32);
const wname = (b, o, e) => {
  let s = '';
  for (let i = o; i + 1 < e && s.length < 260; i += 2) s += String.fromCharCode(le16(b, i));
  return s;
};
function smbFiles(st, b, h, end, r) {
  let all = h;
  let lastFile = null;
  let own = ''; // several messages can come in one packet, and several commands in one message
  while (h + 66 <= end && b[h] === 0xfe && b[h + 1] === 0x53) {
    const cmd = le16(b, h + 12);
    const rsp = b[h + 16] & 1;
    const stt = le32(b, h + 8);
    const id = hexs(b, h + 40, 8);
    const sid = id === 'f'.repeat(16) ? own : (own = id);
    const mid = hexs(b, h + 24, 8);
    const q = h + 64;
    const fid = (o) => {
      const k = hexs(b, q + o, 16);
      return k === REL ? lastFile : OPENF.get(sid + k);
    };
    if (!rsp) {
      let w = null;
      if (cmd === 5 && q + 56 <= end) {
        const o = h + le16(b, q + 44);
        const n = wname(b, o, Math.min(end, o + le16(b, q + 46)));
        lastFile = { n, act: -1, rd: 0, done: 0, doc: b[q + 41] & 16 };
        w = [5, lastFile];
      } else if ((cmd === 8 || cmd === 9) && q + 32 <= end) {
        const f = fid(16);
        if (f && !f.done) w = [cmd, f];
      } else if (cmd === 17 && q + 33 <= end && b[q + 2] === 1) {
        const f = fid(16);
        const c = b[q + 3];
        const o = h + le16(b, q + 8);
        if (f && !f.done && (c === 10 || ((c === 13 || c === 64) && o < end && b[o] & 1))) w = [c === 10 ? 10 : 13, f];
      } else if (cmd === 6 && q + 24 <= end) {
        const k = hexs(b, q + 8, 16);
        const f = fid(8);
        if (f && f.doc && !f.done) w = [13, f];
        OPENF.delete(sid + k);
      }
      if (w) {
        const m = (st.sq = st.sq || new Map());
        if (m.size > 5000) m.clear();
        m.set(mid, w);
      }
    } else if (stt !== 0x103) {
      const m = st.peer && st.peer.sq;
      const w = m && m.get(mid);
      if (w) {
        m.delete(mid);
        const f = w[1];
        let c = 0;
        if (!stt) {
          if (w[0] === 5) {
            if (q + 80 <= end && !(b[q + 56] & 16)) {
              f.act = le32(b, q + 4);
              if (OPENF.size > 5e4) OPENF.clear();
              OPENF.set(sid + hexs(b, q + 64, 16), f);
              if (f.act === 0 || f.act === 3) c = 9;
            } else f.done = 1;
          } else if (w[0] === 8) f.rd = 1;
          else c = w[0];
        }
        if (c && !f.done && f.act >= 0 && f.act !== 2) {
          f.done = 1;
          (r.fc = r.fc || []).push([f.n.toLowerCase(), c, f.rd]);
        }
      }
    }
    const nx = le32(b, h + 20);
    if (nx) {
      h += nx;
      continue;
    }
    const len = (b[all - 3] << 16) | (b[all - 2] << 8) | b[all - 1];
    h = all = all + len + 4;
    lastFile = null;
    if (b[h - 4]) break;
  }
}

/* SunRPC: the port map and the mount service, the two places where NFS stops before it starts */
const RPCN = {
  100000: 'portmap',
  100003: 'nfs',
  100005: 'mountd',
  100021: 'nlockmgr',
  100024: 'status',
  100227: 'nfs_acl',
  100011: 'rquotad',
  100004: 'ypserv',
};
const MNTE = {
  1: 'MNT3ERR_PERM',
  2: 'MNT3ERR_NOENT',
  5: 'MNT3ERR_IO',
  13: 'MNT3ERR_ACCES',
  20: 'MNT3ERR_NOTDIR',
  22: 'MNT3ERR_INVAL',
  10004: 'MNT3ERR_NOTSUPP',
  10006: 'MNT3ERR_SERVERFAULT',
};
function parseSunRPC(x, b, p, end) {
  if (p + 24 > end) return null;
  const xid = u32(b, p);
  const t = u32(b, p + 4);
  if (t === 0) {
    if (u32(b, p + 8) !== 2) return null;
    const prog = u32(b, p + 12);
    const ver = u32(b, p + 16);
    const proc = u32(b, p + 20);
    if (prog !== 100000 && prog !== 100005) return null;
    let q = p + 24;
    for (let i = 0; i < 2; i++) {
      if (q + 8 > end) return { k: 'rpc' };
      q += 8 + ((u32(b, q + 4) + 3) & ~3);
    }
    const key = 'r' + x.sp + '/' + xid;
    if (prog === 100000 && proc === 3 && q + 4 <= end) putAsk(key, ['map', ver, u32(b, q)]);
    else if (prog === 100005 && proc === 1 && q + 4 <= end) {
      putAsk(key, ['mnt', ver, ascii(b, q + 4, Math.min(end, q + 4 + u32(b, q)), 120)]);
    }
    return { k: 'rpc' };
  }
  if (t !== 1) return null;
  const key = 'r' + x.dp + '/' + xid;
  const a = ASK.get(key);
  if (!a) return null;
  ASK.delete(key);
  if (u32(b, p + 8)) return { k: 'rpc' };
  const q = p + 20 + ((u32(b, p + 16) + 3) & ~3);
  if (q + 8 > end || u32(b, q)) return { k: 'rpc' };
  const v = u32(b, q + 4);
  if (a[0] === 'map') {
    return v ? { k: 'rpc' } : { k: 'rpc', cl: 'port', code: a[2], err: RPCN[a[2]] || 'program ' + a[2] };
  }
  return v ? { k: 'rpc', cl: 'mount', code: v, err: MNTE[v] || 'code ' + v, path: a[2] } : { k: 'rpc' };
}

/* SSH: the lists of algorithms of each side travel before the encryption starts */
function parseKEX(b, d, end) {
  if (d + 26 > end || b[d + 5] !== 20) return null;
  let p = d + 22;
  const L = [];
  for (let i = 0; i < 8; i++) {
    if (p + 4 > end) break;
    const l = u32(b, p);
    if (p + 4 + l > end) break;
    L.push(once(AGENTS, latin(b, p + 4, p + 4 + l), () => latin(b, p + 4, p + 4 + l)));
    p += 4 + l;
  }
  return L.length === 8 ? { k: 'ssh', kex: L } : null;
}

// the key that proves who the server is, as ssh-keygen -l writes it
function hostKey(b, d, end) {
  const p = d + 6;
  const l = u32(b, p);
  if (l < 16 || l > 16384 || p + 4 + l > end || !isKey(b, p + 4)) return null;
  const a = u32(b, p + 4);
  const h = Hash.bytes(b.subarray(p + 4, p + 4 + l));
  return {
    k: 'ssh',
    hk: [
      latin(b, p + 8, p + 8 + Math.min(a, 60)),
      'SHA256:' + btoa(h.replace(/../g, (x) => String.fromCharCode(parseInt(x, 16)))).replace(/=+$/, ''),
    ],
  };
}

/* A prompt or the banner of a command interpreter, in a connection that no protocol here explains. x: the flow, which keeps the end of the text */
const SHB =
  /Microsoft Windows \[[^\]\n]{3,60}\]|no job control in this shell|\buid=\d+\([\w.-]+\) gid=\d+\([\w.-]+\)|Windows PowerShell\r?\n.{0,40}Microsoft Corp/;
const SHP =
  /(?:^|\n|\r)(\[?[\w.-]+@[\w.-]+[: ][^\n\r]{0,80}[#$] ?|(?:ba|z|da|a)?sh-\d+\.\d+[#$] ?|PS [A-Z]:\\[^\r\n>]{0,120}> ?|[A-Z]:\\[^\r\n>|"<]{0,120}>)$/;
const TEXTY = new Set([22, 23, 513, 514, 601, 2323, 2049, 502, 102, 20000, 9092, 9094]); // terminals by design, and what other readers take
function shell(x, b, d, end) {
  if (x.sht === null || TEXTY.has(x.dp) || TEXTY.has(x.sp)) return null;
  x.shc = (x.shc || 0) + end - d;
  let s = '';
  for (let i = d; i < end && i < d + 3000; i++) {
    const c = b[i];
    if (c < 9 || (c > 126 && c < 160) || (c > 13 && c < 27)) {
      if (i < d + 16) {
        x.sht = null;
        return null;
      }
      s += '.';
    } else s += String.fromCharCode(c);
  }
  if (x.shc > 1 << 17) {
    x.sht = null;
    return null;
  }
  s = (x.sht || '') + s;
  const v = s.replace(/\x1b\][^\x07\x1b]{0,200}\x07?|\x1b\[[\d;?]*[A-Za-z]/g, '');
  const m = SHB.exec(v);
  const q = SHP.exec(v.slice(-240));
  x.sht = v.slice(-400);
  if (m) {
    x.sht = null;
    return { k: 'shell', sh: hush(m[0].replace(/\s+/g, ' ')).slice(0, 60) };
  }
  if (q) {
    if ((x.shp = (x.shp || 0) + 1) >= 2) {
      x.sht = null;
      return { k: 'shell', sh: hush(q[1]).slice(0, 60) };
    }
    x.sht = v.slice(-400) + ' ';
  }
  return null;
}

// NTLM: the number that the server asks the client to sign. Each login has its own
function challenge(b, o, end) {
  const i = find(b, o, end, 'NTLMSSP', 700);
  if (i < 0 || i + 32 > end || b[i + 8] !== 2) return '';
  const n = hexs(b, i + 24, 8);
  return /^(..)\1{7}$/.test(n) ? '' : n;
}

// passwords inside a log line never reach the screen
const hush = (s) =>
  clean(s).replace(/\b(pass(?:word|wd)?|pwd|secret|token|key)\b(\s*[:=]?\s+|\s*[:=]\s*)["']?[^\s"',;]+/gi, '$1$2***');
const SLOG = { k: 'syslog', g: 1 };
/* what a firewall writes when it blocks: who, from where, to where and by which rule. -> [brand, source, destination, port, rule] */
const FWL = [
  [
    /\bdevname="?[^" ]+/,
    (s) =>
      /\baction="?(deny|block|blocked|dropped|drop)\b/i.test(s) && [
        'FortiGate',
        v(s, 'srcip'),
        v(s, 'dstip'),
        v(s, 'dstport'),
        ((n) => (n ? 'policy ' + n : ''))(v(s, 'policyid')),
      ],
  ],
  [
    /%(?:ASA|FTD|PIX)-(?:[\w]+-)?\d-\d{6}/,
    (s) => {
      const m =
        /Deny (?:inbound )?\w+ src [^ :]*:([^ \/(]+)(?:\/\d+)?\S* dst [^ :]*:([^ \/(]+)(?:\/(\d+))?.*? by access-group "?([^" ]+)/i.exec(
          s,
        ) || /access-list (?<r>\S+) denied \w+ [^ \/]+\/([^ (]+)\(\d+\)\S* -> [^ \/]+\/([^ (]+)\((\d+)\)/.exec(s);
      if (!m) return null;
      return m.groups && m.groups.r
        ? ['Cisco ASA', m[2], m[3], m[4], 'access-list ' + m[1]]
        : ['Cisco ASA', m[1], m[2], m[3] || '', 'access-group ' + m[4]];
    },
  ],
  [
    /%SEC-6-IPACCESSLOG/,
    (s) => {
      const m = /list (\S+) denied \w+ ([\d.]+)(?:\(\d+\))?.*?-> ([\d.]+)(?:\((\d+)\))?/.exec(s);
      return m && ['Cisco IOS', m[2], m[3], m[4] || '', 'access-list ' + m[1]];
    },
  ],
  [
    /,TRAFFIC,(deny|drop)/,
    (s) => {
      const f = s.split(',');
      const k = f.indexOf('TRAFFIC');
      return f.length > k + 23 && ['Palo Alto', f[k + 4], f[k + 5], f[k + 22], 'rule ' + f[k + 8]];
    },
  ],
  [
    /\bfilterlog\b/,
    (s) => {
      const f = s.slice(s.indexOf('filterlog')).replace(/^\S+ /, '').split(',');
      return (
        f[6] === 'block' &&
        f[8] === '4' &&
        f.length > 19 && ['pfSense', f[18], f[19], f[21] || '', 'rule ' + (f[3] || f[0])]
      );
    },
  ],
  [
    /\bIN=\S* OUT=\S* .*\bSRC=/,
    (s) => {
      const m = /(\S*(?:drop|block|deny|reject)\S*)/i.exec(s);
      return m && ['iptables', v(s, 'SRC'), v(s, 'DST'), v(s, 'DPT'), m[1].replace(/[\[\]:]/g, '').slice(0, 40)];
    },
  ],
  [
    /product:"(?:VPN-1|Firewall|FireWall)/i,
    (s) => {
      const g = (k) => (new RegExp('\\b' + k + ':"([^"]*)"').exec(s) || [])[1] || '';
      return (
        /^(drop|reject)$/i.test(g('action')) && [
          'Check Point',
          g('src'),
          g('dst'),
          g('service'),
          'rule ' + (g('rule_name') || g('rule')),
        ]
      );
    },
  ],
];
const v = (s, k) => (new RegExp('(?:^|[\\s;,])' + k + '="?([^" ;,]*)').exec(s) || [])[1] || '';
function parseSyslog(b, d, end) {
  const m = /^<(\d{1,3})>/.exec(ascii(b, d, end, 5));
  if (!m || +m[1] > 191) return null;
  const sv = +m[1] & 7;
  const s = ascii(b, d + m[0].length, end, 1400);
  for (const [x, f] of FWL) {
    if (x.test(s)) {
      const r = f(s);
      return r && r[1] ? { k: 'syslog', sv, fw: r } : SLOG;
    }
  }
  if (sv > 3) return SLOG;
  const t = s
    .slice(0, 260)
    .replace(/^1 \S+ /, '')
    .replace(/^(\d+: )?([*.]?\w{3} +\d+ [\d:.]+( \w{3,4})?:? )/, '');
  return { k: 'syslog', sv, txt: hush(t).slice(0, 140) };
}

function parseTFTP(x, b, d, end) {
  const op = u16(b, d);
  if (x.dp === 69 && (op === 1 || op === 2)) {
    let s = '';
    for (let i = d + 2; i < end && b[i] && s.length < 100; i++) {
      s += b[i] > 31 && b[i] < 127 ? String.fromCharCode(b[i]) : '.';
    }
    putAsk('t' + x.src + ':' + x.sp, s);
    return { k: 'tftp', file: s };
  }
  const f = ASK.get('t' + x.dst + ':' + x.dp);
  if (f === undefined) return null;
  if (op === 5 && end - d < 600) {
    return { k: 'tftp', cl: 'err', code: u16(b, d + 2), err: ascii(b, d + 4, end, 80).replace(/\.+$/, ''), file: f };
  }
  return op > 2 && op < 7 ? { k: 'tftp', g: 1 } : null;
}

/* EtherNet/IP: the state of the encapsulation, and the state of the CIP service inside */
const CIPE = {
  1: 'Connection failure',
  2: 'Resource unavailable',
  3: 'Invalid parameter value',
  4: 'Path segment error',
  5: 'Path destination unknown',
  8: 'Service not supported',
  9: 'Invalid attribute value',
  10: 'Attribute list error',
  11: 'Already in requested mode',
  12: 'Object state conflict',
  14: 'Attribute not settable',
  15: 'Privilege violation',
  16: 'Device state conflict',
  19: 'Not enough data',
  20: 'Attribute not supported',
  21: 'Too much data',
  22: 'Object does not exist',
  30: 'Embedded service error',
  31: 'Vendor specific error',
};
const ENE = {
  1: 'Invalid or unsupported command',
  2: 'Insufficient memory',
  3: 'Incorrect data',
  0x64: 'Invalid session handle',
  0x65: 'Invalid length',
  0x69: 'Unsupported protocol version',
};
const CIPW = {
  2: 'Set Attributes All',
  4: 'Set Attribute List',
  5: 'Reset',
  6: 'Start',
  7: 'Stop',
  16: 'Set Attribute Single',
  0x4d: 'Write Tag',
  0x4e: 'Read Modify Write Tag',
  0x53: 'Write Tag Fragmented',
};
function parseENIP(b, d, end, srv) {
  if (d + 24 > end) return { k: 'enip' };
  const cmd = le16(b, d);
  const st = le32(b, d + 8);
  const a = { k: 'enip' };
  if (st) {
    a.code = '0x' + st.toString(16);
    a.err = ENE[st] || 'status 0x' + st.toString(16);
    return a;
  }
  if ((cmd !== 0x6f && cmd !== 0x70) || d + 32 > end) return a;
  let p = d + 32;
  for (let n = le16(b, d + 30); n > 0 && p + 4 <= end; n--) {
    const t = le16(b, p);
    const l = le16(b, p + 2);
    let q = p + 4;
    if (t === 0xb1) q += 2;
    if ((t === 0xb2 || t === 0xb1) && q + 4 <= end && (t === 0xb2 || l > 2)) {
      const sv = b[q];
      if (srv && sv & 128) {
        const g = b[q + 2];
        if (g && g !== 6) {
          a.code = '0x' + hex2(g);
          a.err = CIPE[g] || 'status 0x' + hex2(g);
        }
      } else if (
        (!srv && !(sv & 128) && t === 0xb2) ||
        (!srv && t === 0xb1 && !(sv & 128) && b[q + 1] > 0 && b[q + 1] < 20 && b[q + 2] === 0x20)
      ) {
        if (CIPW[sv]) {
          a.fc = sv;
          a.wr = CIPW[sv];
        }
      }
    }
    p += 4 + l;
  }
  return a;
}

const I4T = {
  45: 'Single command',
  46: 'Double command',
  47: 'Regulating step command',
  48: 'Set point, normalized',
  49: 'Set point, scaled',
  50: 'Set point, float',
  51: 'Bitstring command',
  58: 'Single command',
  59: 'Double command',
  60: 'Regulating step command',
  61: 'Set point, normalized',
  62: 'Set point, scaled',
  63: 'Set point, float',
  64: 'Bitstring command',
  105: 'Reset process',
};
const I4C = { 44: 'unknown type', 45: 'unknown cause', 46: 'unknown common address', 47: 'unknown object address' };
function parse104(b, d, end) {
  const a = { k: 'iec104' };
  if (b[d] !== 0x68 || d + 6 > end) return null;
  if (b[d + 2] & 1) {
    if (b[d + 2] === 7) a.st = 1;
    return a;
  }
  if (d + 12 > end) return a;
  const ty = b[d + 6];
  const ct = b[d + 8] & 63;
  const no = b[d + 8] & 64;
  if (ct >= 44 && ct <= 47) {
    a.code = ct;
    a.err = I4C[ct] + ' (type ' + ty + ')';
  } else if (no && (ct === 7 || ct === 10 || ct === 9)) {
    a.code = 'P/N ' + ct;
    a.err = 'negative confirmation of type ' + ty;
  } else if (ct === 6 && I4T[ty]) {
    a.fc = ty;
    a.wr = I4T[ty];
  }
  return a;
}

const UAE = {
  0x80020000: 'BadInternalError',
  0x80080000: 'BadEncodingLimitsExceeded',
  0x800a0000: 'BadTimeout',
  0x800b0000: 'BadServiceUnsupported',
  0x800c0000: 'BadShutdown',
  0x800e0000: 'BadServerHalted',
  0x80100000: 'BadTooManyOperations',
  0x80120000: 'BadCertificateInvalid',
  0x80130000: 'BadSecurityChecksFailed',
  0x80140000: 'BadCertificateTimeInvalid',
  0x80160000: 'BadCertificateHostNameInvalid',
  0x80170000: 'BadCertificateUriInvalid',
  0x80180000: 'BadCertificateUseNotAllowed',
  0x801a0000: 'BadCertificateUntrusted',
  0x801f0000: 'BadUserAccessDenied',
  0x80200000: 'BadIdentityTokenInvalid',
  0x80210000: 'BadIdentityTokenRejected',
  0x80220000: 'BadSecureChannelIdInvalid',
  0x80250000: 'BadSessionIdInvalid',
  0x80260000: 'BadSessionClosed',
  0x80270000: 'BadSessionNotActivated',
  0x80280000: 'BadSubscriptionIdInvalid',
  0x80540000: 'BadSecurityModeRejected',
  0x80550000: 'BadSecurityPolicyRejected',
  0x80560000: 'BadTooManySessions',
  0x80780000: 'BadTooManyPublishRequests',
  0x80790000: 'BadNoSubscription',
  0x807d0000: 'BadTcpServerTooBusy',
  0x807e0000: 'BadTcpMessageTypeInvalid',
  0x80800000: 'BadTcpMessageTooLarge',
  0x80810000: 'BadTcpNotEnoughResources',
  0x80820000: 'BadTcpInternalError',
  0x80830000: 'BadTcpEndpointUrlInvalid',
  0x80850000: 'BadRequestTimeout',
  0x80860000: 'BadSecureChannelClosed',
  0x810d0000: 'BadCertificateChainIncomplete',
};
function parseUA(st, b, d, end) {
  const t = ascii(b, d, end, 3);
  const a = { k: 'opcua' };
  if (d + 8 > end) return a;
  const bad = (c) => {
    if (c >>> 30 !== 2) return a;
    a.code = '0x' + c.toString(16);
    a.err = UAE[c] || 'status 0x' + c.toString(16);
    return a;
  };
  if (t === 'ERR' && d + 12 <= end) return bad(le32(b, d + 8));
  if (t === 'OPN' && d + 16 <= end) {
    const l = le32(b, d + 12);
    const s = l < 200 ? ascii(b, d + 16, Math.min(end, d + 16 + l), 200) : '';
    st.none = /#None$/.test(s) ? 1 : 0;
    return a;
  }
  if (t === 'MSG' && b[d + 3] === 70 && d + 28 <= end && b[d + 24] === 1 && b[d + 25] === 0) {
    const id = le16(b, d + 26);
    if (id === 397 && d + 44 <= end) return bad(le32(b, d + 40));
    if (id === 461 && st.none) a.open = 1;
  }
  return a;
} // readable only when the channel has no encryption

/* HTTP answers: the cookie of a balancer, the page of a firewall of applications, a file that is not what it says, a secret file handed over */
const WAFS = [
  [
    /The requested URL was rejected\. Please consult with your administrator/i,
    'F5 BIG-IP',
    /support ID is:? *(\d{6,25})/i,
  ],
  [
    /Attention Required! \| Cloudflare|Sorry, you have been blocked/i,
    'Cloudflare',
    /Ray ID: *(?:<[^>]*>)* *([0-9a-f]{10,20})/i,
  ],
  [/Incapsula incident ID/i, 'Imperva', /incident ID: *([\d-]{8,40})/i],
  [
    /Access Denied[\s\S]{0,400}Reference (?:&#32;)?&#35;|errors\.edgesuite\.net/i,
    'Akamai',
    /&#35;([0-9a-f]+(?:(?:&#46;|\.)[0-9a-f]+)+)/i,
  ],
  [
    /web page which is in violation of your Internet usage policy|FortiGuard Intrusion Prevention - Access Blocked/i,
    'FortiGate',
    null,
  ],
  [
    /(web page|application) you (were|are) trying to (visit|use) has been blocked in accordance with company policy/i,
    'Palo Alto',
    null,
  ],
  [/This error was generated by Mod_Security/i, 'ModSecurity', null],
];
// a refusal that also names its maker. In a normal page (200) the name proves nothing
const BRAND =
  /\b(Fortinet|FortiGate|FortiWeb|Palo Alto Networks|SonicWall|Sophos|Zscaler|WatchGuard|Check Point|Barracuda|Forcepoint|Blue Coat|Netskope|Cisco Umbrella)\b/i;
const LEAKS = [
  [/^root:[^:\n]*:0:0:/m, '/etc/passwd'],
  [/-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/, 'private key'],
  [/^\[core\][\s\S]{0,80}repositoryformatversion/m, '.git/config'],
  [/^(?:DB_PASSWORD|APP_KEY|AWS_SECRET_ACCESS_KEY|SECRET_KEY)=\S/m, '.env'],
  [/^aws_secret_access_key *= *\S/m, 'AWS credentials'],
  [/define\( *['"]DB_PASSWORD['"]/, 'wp-config.php'],
];
// what a command prints, where a page was expected
const CMDO =
  /\buid=\d+\([\w.-]+\) gid=\d+\([\w.-]+\)|\bnt authority\\(?:system|network service|local service)\b|\biis apppool\\[\w .-]{2,40}|Directory of [A-Z]:\\[^\r\n<]{0,60}|\bLinux [\w.-]+ \d+\.\d+\.\d+\S* #\d+[^\r\n<]{0,40}/i;
const KIND2 =
  /^(image\/(?:png|jpe?g|gif|bmp|webp)|application\/(?:zip|x-rar(?:-compressed)?|vnd\.rar|pdf|x-7z-compressed|gzip))$/i;
// first bytes of the formats that are common on the web. A server that calls a WebP a PNG is only careless
const known = (b, o, end) => {
  const h = hexs(b, o, Math.min(8, end - o));
  return (
    /^(89504e47|ffd8ff|47494638|424d|52494646|504b|52617221|25504446|377abcaf|1f8b|4d5a|00000100|3c|efbbbf|7b|5b|.{8}66747970)/.test(
      h,
    ) || [...b.subarray(o, Math.min(end, o + 16))].every((c) => c > 8 && c < 127)
  );
};
function httpMore(r, b, o, end) {
  const s = latin(b, o, Math.min(end, o + 2400));
  const i = s.indexOf('\r\n\r\n');
  if (i < 0) return;
  const hd = s.slice(0, i + 2);
  let at = o + i + 4;
  const ck = /\r\nSet-Cookie: *(BIGipServer[^\r\n]{0,120})/i.exec(hd);
  if (ck) lbCookie(r, ck[1]);
  {
    const m = /\r\nWWW-Authenticate: *(?:NTLM|Negotiate) (TlRMTVNTUAAC[\w+\/]{20,2000})/i.exec(hd);
    if (m) {
      const z = Uint8Array.from(atob(m[1].slice(0, 64)), (c) => c.charCodeAt(0));
      const n = challenge(z, 0, z.length);
      if (n) r.nc = n;
    }
  }
  if (/\r\nTransfer-Encoding: *[^\r\n]*chunked/i.test(hd)) {
    const m = /^[0-9a-f]{1,8}[^\r\n]*\r\n/i.exec(s.slice(i + 4));
    if (!m) return;
    at += m[0].length;
  }
  if (at < end) {
    bodyMore(r, b, at, end, (/\r\nContent-Type: *([\w.+\/-]+)/i.exec(hd) || [])[1], /\r\nContent-Encoding:/i.test(hd));
  }
}
function lbCookie(r, v) {
  const ck = /^(BIGipServer[^=;\s]{0,60})=(\d{6,10})\.(\d{1,5})\.0000/i.exec(v);
  if (ck) {
    const n = +ck[2];
    if (n < 4294967296) {
      r.lb = [
        (n & 255) + '.' + ((n >>> 8) & 255) + '.' + ((n >>> 16) & 255) + '.' + ((n >>> 24) & 255),
        ((+ck[3] & 255) << 8) | (+ck[3] >> 8),
        ck[1],
      ];
    }
  }
}
// the first bytes of what the server sent, in any version of HTTP. ct: content type, ce: compressed
function bodyMore(r, b, at, end, ct, ce) {
  if (ce) return;
  const body = latin(b, at, Math.min(end, at + 2000));
  {
    const m = CMDO.exec(body);
    if (m) {
      r.out = [
        m[0].trim().replace(/\s+/g, ' ').slice(0, 60),
        /^(\s|<pre>|<html>|<body>)*$/i.test(body.slice(0, m.index)) ? 1 : 0,
      ];
    }
  }
  if ([200, 403, 406, 501, 503].includes(r.st)) {
    for (const [x, n, y] of WAFS) {
      if (x.test(body)) {
        r.waf = n;
        const m = y && y.exec(body);
        if (m) r.wid = m[1].replace(/&#46;/g, '.');
        break;
      }
    }
    if (!r.waf && r.st !== 200 && /\b(blocked|denied|violat)/i.test(body)) {
      const m = BRAND.exec(body);
      if (m) r.waf = m[1];
    }
  }
  if (r.st !== 200) return;
  if (!(ct && /html|javascript/i.test(ct))) {
    for (const [x, n] of LEAKS) {
      if (x.test(body.slice(0, 1400))) {
        r.leak = n;
        break;
      }
    }
  }
  if (
    ct &&
    end - at >= 16 &&
    (KIND2.test(ct) || /octet-stream|x-msdownload|text\/plain/i.test(ct)) &&
    !known(b, at, end)
  ) {
    r.odd = ct.toLowerCase();
  }
}
// HTTP/2 and HTTP/3: h holds the headers of the answer, and the content comes later, in another piece
const hct = (h) => (/^[\w.+\/-]+/.exec(h['content-type'] || '') || [])[0];

/* Who signed a certificate. When it is a box of the network, that box opens the traffic: [brand, whole name] */
const INSP =
  /Fortinet|FortiGate|Zscaler|Palo Alto|Check Point|Sophos|Blue ?Coat|Netskope|goskope|Cisco Umbrella|OpenDNS|WatchGuard|SonicWall|Barracuda|Forcepoint|Websense|McAfee Web Gateway|Skyhigh|Cato Networks|Menlo Security|Untangle|Kaspersky|ESET SSL Filter|Avast|Bitdefender|mitmproxy|PortSwigger|Charles Proxy|DO_NOT_TRUST|Squid/i;
function issuerOf(b, z, end) {
  const x = der(b, z, end);
  const y = x && der(b, x.s, end);
  if (!y || y.t !== 0x30) return '';
  let q = der(b, y.s, end);
  if (q && q.t === 0xa0) q = der(b, q.n, end);
  q = q && der(b, q.n, end);
  const i = q && der(b, q.n, end);
  if (!i || i.t !== 0x30) return '';
  const o = [];
  for (let p = i.s; p < i.e;) {
    const s = der(b, p, end);
    const a = s && der(b, s.s, end);
    const k = a && der(b, a.s, end);
    const w = k && der(b, k.n, end);
    if (!w) break;
    if (k.e - k.s === 3 && b[k.s] === 0x55 && b[k.s + 1] === 4 && [3, 10, 11].includes(b[k.s + 2])) {
      o.push(ascii(b, w.s, w.e, 80));
    }
    p = s.n;
  }
  return o.join(', ');
}

// by port or by first bytes. x: the packet (UDP) or the flow (TCP)
function serv(x, b, d, end) {
  const sp = x.sp;
  const dp = x.dp;
  const on = (p) => sp === p || dp === p;
  const n = end - d;
  if (x.proto === 'TCP') {
    if (isDCE(b, d, end)) {
      const M = (x.dce = x.dce || new Map());
      const r = dce(M, '', b, d, end);
      return r ? { k: 'dce', rp: r } : { k: 'dce', g: 1 };
    }
    if (on(44818)) return parseENIP(b, d, end, sp === 44818);
    if (on(2404)) return parse104(b, d, end);
    if (on(4840)) return parseUA(x, b, d, end);
    if (on(514) || on(601)) return parseSyslog(b, d, end);
    if (x.ssh && n > 26 && b[d + 5] === 20) return parseKEX(b, d, end);
    if (x.ssh && n > 40 && (b[d + 5] === 31 || b[d + 5] === 33)) {
      const r = hostKey(b, d, end);
      if (r) return r;
    }
    if (
      n >= 28 &&
      b[d] & 128 &&
      (on(111) || (u32(b, d + 8) === 0 && u32(b, d + 12) === 2) || ASK.has('r' + dp + '/' + u32(b, d + 4)))
    ) {
      return parseSunRPC(x, b, d + 4, end);
    }
    return shell(x, b, d, end);
  }
  if (on(514)) return parseSyslog(b, d, end);
  if (n >= 4 && b[d] === 0 && (dp === 69 || (b[d + 1] > 2 && b[d + 1] < 7))) {
    const r = parseTFTP(x, b, d, end);
    if (r) return r;
  }
  if (
    n >= 24 &&
    ((u32(b, d + 4) === 0 && u32(b, d + 8) === 2) || (u32(b, d + 4) === 1 && ASK.has('r' + dp + '/' + u32(b, d)))) &&
    !on(2049)
  ) {
    return parseSunRPC(x, b, d, end);
  }
  return null;
}
