/* ---------- what the capture says beyond single findings: hosts, performance, root cause and hunting.
     Everything here is read from data the analysis already has. Nothing is looked up outside the file. ---------- */

// MITRE ATT&CK v20.2, only the techniques a signature can point to: id|name|tactics
const TECH = Object.fromEntries(
  `T0883|Internet Accessible Device|initial-access
T1018|Remote System Discovery|discovery
T1021|Remote Services|lateral-movement
T1021.002|Remote Services: SMB/Windows Admin Shares|lateral-movement
T1039|Data from Network Shared Drive|collection
T1040|Network Sniffing|credential-access,discovery
T1041|Exfiltration Over C2 Channel|exfiltration
T1046|Network Service Discovery|discovery
T1048|Exfiltration Over Alternative Protocol|exfiltration
T1071|Application Layer Protocol|command-and-control
T1573|Encrypted Channel|command-and-control
T1071.004|Application Layer Protocol: DNS|command-and-control
T1078|Valid Accounts|initial-access,evasion,persistence,privilege-escalation
T1095|Non-Application Layer Protocol|command-and-control
T1001|Data Obfuscation|command-and-control
T1205|Traffic Signaling|evasion,persistence,command-and-control
T1105|Ingress Tool Transfer|command-and-control
T1110|Brute Force|credential-access
T1110.003|Brute Force: Password Spraying|credential-access
T1190|Exploit Public-Facing Application|initial-access
T1496.001|Resource Hijacking: Compute Hijacking|impact
T1498.001|Network Denial of Service: Direct Network Flood|impact
T1557|Adversary-in-the-Middle|credential-access,collection
T1557.001|Adversary-in-the-Middle: Name Resolution Poisoning and SMB Relay|credential-access,collection
T1557.002|Adversary-in-the-Middle: ARP Cache Poisoning|credential-access,collection
T1557.003|Adversary-in-the-Middle: DHCP Spoofing|credential-access,collection
T1558.003|Steal or Forge Kerberos Tickets: Kerberoasting|credential-access
T1558.004|Steal or Forge Kerberos Tickets: AS-REP Roasting|credential-access
T1567|Exfiltration Over Web Service|exfiltration
T1568.002|Dynamic Resolution: Domain Generation Algorithms|command-and-control
T1571|Non-Standard Port|command-and-control
T1572|Protocol Tunneling|command-and-control
T1602.001|Data from Configuration Repository: SNMP (MIB Dump)|collection
T1692.001|Unauthorized Message: Command Message|evasion,impair-process-control
T0816|Device Restart/Shutdown|inhibit-response-function
T0858|Change Operating Mode|execution,evasion
T1003.006|OS Credential Dumping: DCSync|credential-access
T1021.006|Remote Services: Windows Remote Management|lateral-movement
T1047|Windows Management Instrumentation|execution
T1053.005|Scheduled Task/Job: Scheduled Task|execution,persistence,privilege-escalation
T1078.001|Valid Accounts: Default Accounts|initial-access,evasion,persistence,privilege-escalation
T1187|Forced Authentication|credential-access
T1210|Exploitation of Remote Services|lateral-movement
T1485|Data Destruction|impact
T1486|Data Encrypted for Impact|impact
T1498.002|Network Denial of Service: Reflection Amplification|impact
T1543.003|Create or Modify System Process: Windows Service|persistence,privilege-escalation
T1552.001|Unsecured Credentials: Credentials In Files|credential-access
T1569.002|System Services: Service Execution|execution
T1590.002|Gather Victim Network Information: DNS|reconnaissance
T1595.003|Active Scanning: Wordlist Scanning|reconnaissance
T1599|Network Boundary Bridging|defense-impairment
T1649|Steal or Forge Authentication Certificates|credential-access
T1003.002|OS Credential Dumping: Security Account Manager|credential-access
T1021.005|Remote Services: VNC|lateral-movement
T1059|Command and Scripting Interpreter|execution
T1098.007|Account Manipulation: Additional Local or Domain Groups|persistence,privilege-escalation
T1136|Create Account|persistence
T1505.003|Server Software Component: Web Shell|persistence`
    .split('\n')
    .map((l) => {
      const [id, name, t] = l.split('|');
      return [id, { id, name, tactics: t.split(',') }];
    }),
);
const ATTACKS = Object.fromEntries(
  'web-hit T1190 T1505.003|rev-shell T1059 T1095|login-won T1110 T1078|ntlm-relay T1557.001|reg-save T1003.002|acct-new T1136 T1098.007|ssh-hostkey T1557|desk-open T1021.005|arp-dup T1557.002|nd-dup T1557|ra-multi T1557|route-redir T1557|dhcp-rogue T1557.003|dns-poison T1557|arp-scan T1018|scan-port T1046|scan-host T1046|scan-flag T1046|syn-flood T1498.001|brute T1110|krb-spray T1110.003|ntlm-spray T1110.003|krb-roast T1558.003|krb-asrep T1558.004|llmnr T1557.001|wpad T1557.001|beacon T1071|dns-tun T1071.004 T1572|dns-dga T1568.002|icmp-tun T1095 T1572|isn-text T1095 T1001|ipid-text T1095 T1001|tcp-rsvd T1095 T1001|synful T1205|exfil T1041 T1048|lateral T1021|smb-admin T1021.002|exe-http T1105|far-calls T1071|cert-out T1573 T1071|acct-odd T1078|admin-new T1021|stage-out T1039 T1567|web-attack T1190|miner T1496.001|ssh-odd T1571|clear-token T1040|name-conflict-local T1557.001|clear-auth T1040|clear-form T1040|clear-ldap T1040|clear-proto T1040|snmp-clear T1040|snmp-weak T1602.001|ot-write T1692.001|ot-public T0883|ad-dcsync T1003.006|wmi-exec T1047|win-svc T1543.003 T1569.002|win-task T1053.005|win-coerce T1187|zerologon T1210|winrm-ps T1021.006|adcs-web T1649|smb-ransom T1486|smb-mass-write T1485|smb-guest T1078.001|smb-nosign T1557.001|smb-out T1105 T1187|web-scan T1595.003|web-brute T1110|web-leak T1552.001|clear-mail T1040|route-clear T1040|dns-amp T1498.002|dns-axfr T1590.002|ot-stop T0858 T0816|svc-open T1190|odd-up T1041 T1571|raw-ip T1105|agent-odd T1105|odd-file T1105|dns-doh T1071.004|vlan-hop T1599'
    .split('|')
    .map((l) => {
      const a = l.split(' ');
      return [a[0], a.slice(1).map((t) => TECH[t])];
    }),
);
const attack = (sig) => ATTACKS[sig] || [];

const isPriv = (ip) =>
  /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip) ||
  /^f[cde]/i.test(ip) ||
  ip === '::1' ||
  isHome(ip);
const isGroup = (ip) => /^(22[4-9]|23\d)\./.test(ip) || /\.255$/.test(ip) || (/^ff/i.test(ip) && ip.includes(':'));
const isHost = (ip) =>
  !!ip &&
  ip !== '?' &&
  ip !== '::' &&
  !ip.startsWith('0.') &&
  !isGroup(ip) &&
  (ip.includes('.') || (ip.includes(':') && !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(ip)));
// the part of a name that is registered, and what comes before it
// data written as names hardly repeats a piece. Names made by people or by a system do, such as the ones of machines, of services and of the reverse of an address
const coded = (l) => {
  const g = new Set();
  const n = Math.min(40, l.length);
  let all = 0;
  for (let i = 0; i < n; i++) {
    const s = l[Math.floor((i * l.length) / n)];
    for (let k = 0; k + 4 <= s.length; k++) {
      g.add(s.slice(k, k + 4));
      all++;
    }
  }
  return g.size >= all * 0.5;
};
const splitName = (q) => {
  const s = q.split('.');
  const k =
    /^(com|net|org|gov|edu|jus|leg|mil|co|ac|or|ne|go)$/.test(s[s.length - 2] || '') &&
    s.length > 2 &&
    s[s.length - 1].length === 2
      ? 3
      : 2;
  return [s.slice(-k).join('.'), s.slice(0, -k).join('.')];
};
/** a registered name that reads like the output of a generator: long, with few vowels or with digits */
const madeUp = (base) => {
  const l = base.split('.')[0];
  const v = (l.match(/[aeiou]/g) || []).length;
  return l.length >= 8 && (v / l.length < 0.3 || /\d/.test(l));
};
const entropy = (s) => {
  const m = {};
  for (const c of s) m[c] = (m[c] || 0) + 1;
  let h = 0;
  for (const c in m) {
    const p = m[c] / s.length;
    h -= p * Math.log2(p);
  }
  return h;
};
// nearest rank: always a value that was really measured
const dist = (a) => {
  if (!a.length) return null;
  const s = Float64Array.from(a).sort();
  const at = (p) => s[Math.max(0, Math.ceil(p * s.length) - 1)];
  return { n: s.length, p50: at(0.5), p95: at(0.95), p99: at(0.99), max: s[s.length - 1] };
};
const mid = (a) => {
  const s = [...a].sort((x, y) => x - y);
  return s[s.length >> 1];
};

/* ---------- operating system: each sign votes, and signs of different kinds that agree raise the confidence ---------- */
const OSTEXT = [
  [/Windows Phone/i, 'win', 'Windows Phone'],
  [/Windows NT 10\.0/i, 'win', 'Windows 10/11'],
  [/Windows NT 6\.3/i, 'win', 'Windows 8.1'],
  [/Windows NT 6\.2/i, 'win', 'Windows 8'],
  [/Windows NT 6\.1/i, 'win', 'Windows 7'],
  [/Windows NT 6\.0/i, 'win', 'Windows Vista'],
  [/Windows NT 5/i, 'win', 'Windows XP'],
  [
    /Microsoft-(IIS|HTTPAPI|CryptoAPI|WNS|Delivery)|MSFT \d|Windows-Update-Agent|OpenSSH_for_Windows|WindowsPowerShell|\bWin(64|32|dows)\b/i,
    'win',
    '',
  ],
  [/android-dhcp-(\d+)|Android (\d+)/i, 'android', 'Android'],
  [/\bAndroid\b|Dalvik/i, 'android', 'Android'],
  [/iPhone OS (\d+)|iPad; CPU OS (\d+)/i, 'apple', 'iOS'],
  [/Mac OS X (\d+[._]\d+)|macOS\/(\d+)/i, 'apple', 'macOS'],
  [/Darwin\/|CFNetwork|AirPlay/i, 'apple', ''],
  [/CrOS/, 'linux', 'ChromeOS'],
  [/Ubuntu/i, 'linux', 'Ubuntu'],
  [/Debian/i, 'linux', 'Debian'],
  [/CentOS/i, 'linux', 'CentOS'],
  [/Red ?Hat|RHEL/i, 'linux', 'Red Hat'],
  [/Fedora/i, 'linux', 'Fedora'],
  [/Alpine/i, 'linux', 'Alpine'],
  [/Raspbian/i, 'linux', 'Raspbian'],
  [/FreeBSD/i, 'bsd', 'FreeBSD'],
  [/OpenBSD/i, 'bsd', 'OpenBSD'],
  [/Cisco/i, 'net', 'Cisco'],
  [/ROSSSH|RouterOS|MikroTik/i, 'net', 'MikroTik RouterOS'],
  [/FortiSSH|FortiGate/i, 'net', 'FortiOS'],
  [/HUAWEI-|Comware/i, 'net', ''],
  [/udhcp|dropbear|lwIP|ESP32|BusyBox/i, 'embed', ''],
  [/dhcpcd|\bLinux\b|X11/i, 'linux', ''],
];
const osOfText = (s) => {
  for (const [r, f, d] of OSTEXT) {
    const m = r.exec(s);
    if (m) {
      const v = m.slice(1).find(Boolean);
      return [f, d && v && /^(Android|iOS|macOS)$/.test(d) ? d + ' ' + v.replace('_', '.') : d];
    }
  }
  return null;
};
const START = (t) => (t <= 64 ? 64 : t <= 128 ? 128 : 255);
// order of the TCP options in the first packet: M size, N filler, W window scale, S selective ACK, T timestamps, E end
const osOfSyn = (oo, win, ttl) => {
  const t = ttl == null ? 0 : START(ttl);
  if (/^MNWNNT(N{2})?SE*$/.test(oo)) return 'apple';
  if (/^MNW?N*S$|^MNWNNS|^MNNS$/.test(oo) && t !== 64 && t !== 255) return 'win';
  if (/^MSTNW$|^MST$/.test(oo)) return win === 65535 && t === 64 ? 'android' : 'linux';
  if (/^MNWST$/.test(oo)) return 'bsd';
  return null;
};
function guessOS(h) {
  const v = {};
  const why = [];
  const add = (f, k, w, t) => {
    const o = (v[f] = v[f] || { n: 0, k: new Set() });
    if (!o.k.has(k)) o.n += w;
    o.k.add(k);
    why.push([k, t, f]);
  };
  let name = '';
  for (const [k, s] of h.said) {
    const r = osOfText(s);
    if (r) {
      add(r[0], k, 3, s);
      if (r[1] && (!name || r[1].length > name.length)) name = r[1];
    }
  }
  if (h.oo) {
    const f = osOfSyn(h.oo, h.win, h.ttl);
    if (f) add(f, 'syn', 2, h.oo + ', win ' + h.win + (h.ttl == null ? '' : ', TTL ' + h.ttl));
  }
  if (h.ttl != null) {
    const t = START(h.ttl);
    if (t === 128) add('win', 'ttl', 1, 'TTL ' + h.ttl);
    else if (t === 255) add('net', 'ttl', 1, 'TTL ' + h.ttl);
    else {
      const u = ['linux', 'apple', 'android', 'bsd', 'embed'].filter((f) => v[f]);
      if (u.length) {
        for (const f of u) {
          v[f].n += 1;
          v[f].k.add('ttl');
        }
      } else add('unix', 'ttl', 1, 'TTL ' + h.ttl);
      why.push(['ttl', 'TTL ' + h.ttl, 'unix']);
    }
  }
  // Android and small devices are Linux underneath, so a Linux sign does not contradict them
  for (const f of ['android', 'embed']) {
    if (v[f] && v.linux) {
      v[f].n += v.linux.n;
      for (const k of v.linux.k) v[f].k.add(k);
      delete v.linux;
    }
  }
  const a = Object.entries(v).sort((x, y) => y[1].n - x[1].n);
  if (!a.length) return null;
  const [f, o] = a[0];
  const text = ['ua', 'dhcp', 'ssh', 'http'].filter((k) => o.k.has(k)).length;
  const mix = a.filter((x) => x[1].n >= 3).length > 1;
  let c = text >= 2 || (text && (o.k.has('syn') || o.k.has('ttl'))) ? 3 : text || o.k.has('syn') ? 2 : 1;
  if (mix) c = 1;
  else if (a[1] && a[1][1].n >= 2 && c > 1) c--;
  return {
    f,
    d: osOfText(name) && osOfText(name)[0] === f ? name : '',
    c,
    mix,
    why: why.filter((x, i) => why.findIndex((y) => y[0] === x[0] && y[1] === x[1]) === i).slice(0, 8),
  };
}

/* ---------- hosts ---------- */
const ROLES = [
  ['ot', [102, 502, 20000, 47808]],
  ['k8s', [6443, 10250, 2379]],
  ['db', [1433, 1521, 3306, 5432, 6379, 9042, 9200, 11211, 21050, 27017]],
  ['mail', [25, 110, 143, 465, 587, 993, 995]],
  ['file', [21, 139, 445, 2049, 3260]],
  ['print', [515, 631, 9100]],
  ['voip', [5060, 5061]],
  ['mq', [1883, 5672, 9092, 9094, 61616]],
  ['dns', [53]],
  ['ident', [389, 636, 1812]],
  ['web', [80, 443, 3000, 8000, 8080, 8443, 9000]],
  ['time', [123]],
  ['mon', [161, 10050]],
  ['remote', [22, 23, 3389, 5900, 5985, 5986]],
];
const NAMED = ['dhcp', 'mdns', 'llmnr', 'nbns', 'lldp', 'dns', 'tls', 'http'];
function hosts(x) {
  const { P, C, D, macs, hostMac, neigh } = x;
  const H = new Map();
  const MAX = 100000;
  let over = 0;
  const at = (ip) => {
    let h = H.get(ip);
    if (!h) {
      if (H.size >= MAX) {
        over++;
        return null;
      }
      H.set(
        ip,
        (h = {
          ip,
          tx: 0,
          rx: 0,
          n: 0,
          t0: Infinity,
          t1: 0,
          ttl: null,
          oo: '',
          win: 0,
          said: [],
          nm: new Map(),
          sv: new Map(),
          pi: new Set(),
          pe: new Set(),
          vl: new Set(),
          vn: new Set(),
          nc: 0,
          nf: 0,
          f: new Set(),
          dh: 0,
        }),
      );
    }
    return h;
  };
  const say = (h, k, s) => {
    if (h && s && h.said.length < 12 && !h.said.some((y) => y[1] === s)) h.said.push([k, s]);
  };
  const name = (h, k, s) => {
    s = s && String(s).replace(/\.$/, '').trim();
    if (h && s && !/^[\d.]+$/.test(s) && !h.nm.has(k)) h.nm.set(k, s);
  };
  const byMac = new Map();
  const lease = new Map();
  for (const p of P) {
    if (p.ev === 'cdup') continue;
    const s = isHost(p.src) && !p.l2 ? at(p.src) : null;
    const d = isHost(p.dst) && !p.l2 ? at(p.dst) : null;
    if (s) {
      s.tx += p.len;
      s.n++;
      if (p.t < s.t0) s.t0 = p.t;
      if (p.t > s.t1) s.t1 = p.t;
      if (s.ttl === null && p.ttl != null && !(p.fl & F.RST)) s.ttl = p.ttl;
      if (p.vlan) s.vl.add(p.vlan);
      if (p.vni !== undefined) s.vn.add(p.vni);
      if (p.oo && !s.oo && !(p.fl & F.ACK)) {
        s.oo = p.oo;
        s.win = p.win;
      }
    }
    if (d) d.rx += p.len;
    if (p.app) {
      for (let m = -1; m < (p.more ? p.more.length : 0); m++) {
        const a = m < 0 ? p.app : p.more[m];
        switch (a.k) {
          case 'http':
            if (a.me) {
              say(s, 'ua', a.ua);
              if (a.me !== 'CONNECT') name(d, 'http', a.host);
            } else say(s, 'http', a.sv);
            break;
          case 'tls':
            if (a.m === 'ch') name(d, 'tls', a.sni);
            break;
          case 'ssh':
            say(s, 'ssh', a.ban);
            break;
          case 'dhcp': {
            const m1 = a.mac;
            if (!m1) break;
            const l = lease.get(m1) || {};
            if (a.hn && p.sp === 68) l.hn = a.hn;
            if (a.vc && p.sp === 68) l.vc = a.vc;
            if (a.m === 'ACK' && a.yi && a.yi !== '0.0.0.0') l.ip = a.yi;
            else if (a.rq && !l.ip) l.rq = a.rq;
            lease.set(m1, l);
            if (s && (a.m === 'Offer' || a.m === 'ACK')) s.dh = 1;
            break;
          }
          case 'dns':
            if (a.own) {
              for (const [n, ip] of a.own) {
                if (isHost(ip) && H.has(ip)) {
                  name(at(ip), p.sp === 5355 || p.dp === 5355 ? 'llmnr' : p.sp === 5353 ? 'mdns' : 'dns', n);
                }
              }
            }
            if (a.qr && a.ans && p.sp !== 5353) {
              for (const ip of a.ans) if (H.has(ip) || isPriv(ip)) name(at(ip), p.sp === 5355 ? 'llmnr' : 'dns', a.q);
            }
            break;
          case 'nbns':
            if (a.own && !a.qr) name(s, 'nbns', a.q);
            break;
        }
      }
    }
  }
  for (const [m, l] of lease) {
    const ip = l.ip || l.rq;
    if (ip && isHost(ip)) {
      const h = at(ip);
      if (h) {
        name(h, 'dhcp', l.hn);
        say(h, 'dhcp', l.vc);
        h.mac = m;
      }
    }
  }
  // a MAC address belongs to the host when the host itself said so, or when nothing else is behind it; otherwise it is the router's
  for (const [ip, m] of hostMac) if (H.has(ip)) (byMac.get(m) || byMac.set(m, []).get(m)).push(ip);
  const owner = new Map();
  for (const [ip, m] of macs) {
    const k = m.seq[m.seq.length - 1];
    if (H.has(ip)) {
      H.get(ip).mac = k;
      owner.set(k, ip);
    }
  }
  const routed = (ip) => {
    const t = H.get(ip).ttl;
    return t != null && START(t) - t > 0;
  };
  for (const [m, ips] of byMac) {
    const v4 = ips.filter((i) => !i.includes(':'));
    const far = ips.some(routed) || v4.length > 3;
    for (const ip of ips) {
      const h = H.get(ip);
      if (h.mac) continue;
      if ((!far && (!owner.has(m) || ip.includes(':'))) || (far && ip.startsWith('fe80'))) h.mac = m;
      else h.via = m;
    }
    if (far && owner.has(m) && H.has(owner.get(m))) H.get(owner.get(m)).gw = 1;
  }
  for (const h of H.values()) {
    if (h.mac) {
      const n = neigh.get(h.mac);
      if (n) name(h, 'lldp', n.nm);
    }
  }
  // services answered, and who talked to whom
  for (const c of C) {
    const a = H.get(c.a);
    const b = H.get(c.b);
    const ok =
      c.proto === 'TCP'
        ? c.saT !== undefined || (c.nrep > 0 && c.kind !== 'refused')
        : c.proto === 'UDP'
          ? c.n[1] > 0
          : 0;
    if (a) {
      a.nc++;
      if (c.st === 'fail') a.nf++;
    }
    if (b) {
      b.nc++;
      if (c.st === 'fail') b.nf++;
    }
    if (a && b) {
      if ((isPriv(c.b) ? a.pi : a.pe).size < 5000) {
        (isPriv(c.b) ? a.pi : a.pe).add(c.b);
      }
      if ((isPriv(c.a) ? b.pi : b.pe).size < 5000) {
        (isPriv(c.a) ? b.pi : b.pe).add(c.a);
      }
    }
    if (ok && b && c.port && (c.proto === 'TCP' || svc(c.port) || c.port < 1024)) {
      const k = c.proto + '/' + c.port;
      const s = b.sv.get(k) || { port: c.port, proto: c.proto, n: 0, cl: new Set() };
      s.n++;
      if (s.cl.size < 5000) s.cl.add(c.a);
      if (b.sv.size < 400) b.sv.set(k, s);
    }
  }
  for (const d of D) {
    const A = new Set();
    const B = new Set();
    let k = 0;
    for (const i of d.convs) {
      if (k++ > 5000) break;
      A.add(C[i].a);
      B.add(C[i].b);
    }
    for (const s of [A, B]) if (s.size <= 50) for (const ip of s) if (H.has(ip)) H.get(ip).f.add(d.id);
    for (const ip of [d.p.ip, d.sub, d.p.cl0]) if (H.has(ip)) H.get(ip).f.add(d.id);
  }
  const scan = new Set(D.filter((d) => /^(scan-|arp-scan|syn-flood)/.test(d.sig)).map((d) => d.p.cl0));
  const list = [...H.values()].filter((h) => h.n);
  const silent = H.size - list.length;
  list.sort((a, b) => b.tx + b.rx - (a.tx + a.rx) || b.n - a.n);
  const keep = list.length > 3000 ? list.filter((h, i) => i < 2500 || h.f.size).slice(0, 3000) : list;
  return {
    more: list.length - keep.length + over,
    silent,
    list: keep.map((h) => {
      const ports = new Set([...h.sv.values()].map((s) => s.port));
      const role = [];
      if (h.gw) role.push('gw');
      if (ports.has(88) && (ports.has(389) || ports.has(445))) role.push('dc');
      if (h.dh) role.push('dhcp');
      for (const [r, l] of ROLES) {
        if (l.some((p) => ports.has(p)) && !(role.includes('dc') && /^(file|dns|ident|time|web|remote)$/.test(r))) {
          role.push(r);
        }
      }
      if (!role.length && !h.sv.size) role.push('client');
      if (!role.length) role.push('srv');
      if (scan.has(h.ip)) role.unshift('scan');
      const s = NAMED.find((k) => h.nm.has(k));
      return {
        ip: h.ip,
        mac: h.mac || '',
        via: h.mac ? '' : h.via || '',
        nm: s ? h.nm.get(s) : '',
        src: s || '',
        alt: NAMED.filter((k) => h.nm.has(k) && k !== s && h.nm.get(k) !== h.nm.get(s)).map((k) => [k, h.nm.get(k)]),
        os: guessOS(h),
        role: role.slice(0, 4),
        soft: h.said
          .filter((y) => y[0] === 'http' || y[0] === 'ssh')
          .map((y) => y[1])
          .slice(0, 4),
        ua: h.said
          .filter((y) => y[0] === 'ua')
          .map((y) => y[1])
          .slice(0, 4),
        sv: [...h.sv.values()]
          .sort((a, b) => b.n - a.n)
          .slice(0, 40)
          .map((s) => ({ port: s.port, proto: s.proto, n: s.n, cl: s.cl.size })),
        vlan: [...h.vl].slice(0, 8),
        vni: [...h.vn].slice(0, 8),
        tx: h.tx,
        rx: h.rx,
        n: h.n,
        t0: h.t0,
        t1: h.t1,
        pi: h.pi.size,
        pe: h.pe.size,
        nc: h.nc,
        nf: h.nf,
        f: [...h.f].sort((a, b) => a - b),
      };
    }),
  };
}

/* ---------- performance ---------- */
/* Does the delay grow when the network is busy? The time between each piece of data and its confirmation, for the same two machines, in the
     quiet seconds against the busy ones. The confirmation comes from the system and not from the program, so a slow server does not count. */
class Queue {
  constructor(dur) {
    this.step = Math.max(1, dur / 3600);
    this.B = new Float64Array(Math.min(3601, Math.ceil(dur / this.step) + 1));
    this.open = new Map();
    this.M = new Map();
  }
  at(t) {
    return Math.min(this.B.length - 1, Math.max(0, Math.floor(t / this.step)));
  }
  see(p) {
    this.B[this.at(p.t)] += p.len;
    if (p.proto !== 'TCP' || p.c === undefined || p.fl & 7) return;
    const k = p.c * 2 + (p.dir || 0);
    if (p.pl > 0) {
      const o = this.open.get(k);
      if (p.ev) this.open.delete(k);
      else if (!o) this.open.set(k, [(p.seq + p.pl) >>> 0, p.t]);
    } // one piece at a time in each direction, and never one that was sent again
    const o = this.open.get(k ^ 1);
    if (!o || !(p.fl & 16) || ((p.ack - o[0]) | 0) < 0) return;
    this.open.delete(k ^ 1);
    if (p.ev && p.ev !== 'slow') return;
    const g = p.src + '|' + p.dst;
    let l = this.M.get(g);
    if (!l) {
      if (this.M.size >= 5000) return;
      this.M.set(g, (l = []));
    }
    if (l.length < 20000) l.push(p.t, p.t - o[1]);
  }
  end() {
    const s = [...this.B].filter((v) => v > 0).sort((a, b) => a - b);
    const top = s.length ? s[Math.floor((s.length - 1) * 0.98)] : 0;
    const out = [];
    if (s.length < 10 || top < 5e4 * this.step) return out;
    for (const [g, l] of this.M) {
      if (l.length < 80) continue;
      const q = [];
      const b = [];
      const sq = new Set();
      const sb = new Set();
      for (let i = 0; i < l.length; i += 2) {
        const n = this.at(l[i]);
        const v = this.B[n];
        if (v <= top * 0.15) {
          q.push(l[i + 1]);
          sq.add(n);
        } else if (v >= top * 0.6) {
          b.push(l[i + 1]);
          sb.add(n);
        }
      }
      if (q.length < 20 || b.length < 20 || sq.size < 5 || sb.size < 5) continue;
      q.sort((x, y) => x - y);
      b.sort((x, y) => x - y);
      const a = mid(q);
      const z = mid(b);
      if (z < a * 3 || z - a < 0.02 || b[b.length >> 2] <= q[Math.floor(q.length * 0.75)]) continue;
      const [to, from] = g.split('|');
      out.push({ a: from, b: to, q: a, l: z, nq: q.length, nb: b.length });
    }
    return out.sort((x, y) => y.nb - x.nb).slice(0, 5);
  }
}
function perf(x) {
  const { P, C, stats } = x;
  const dur = Math.max(stats.dur, 1e-6);
  const N = 60;
  const rtt = [];
  const est = [];
  const ttfb = [];
  const dns = [];
  const G = new Map();
  const big = [];
  let near = 0;
  let far = 0;
  let both = 0;
  let zw = 0;
  const S = {
    step: dur / N,
    bytes: new Array(N).fill(0),
    re: new Array(N).fill(0),
    fail: new Array(N).fill(0),
    rtt: [],
    ttfb: [],
  };
  const bk = (t) => Math.max(0, Math.min(N - 1, Math.floor((t / dur) * N) || 0));
  const R = Array.from({ length: N }, () => []);
  const W = Array.from({ length: N }, () => []);
  const Q = new Queue(dur);
  for (const p of P) {
    if (p.ev === 'cdup') continue;
    const i = bk(p.t);
    Q.see(p);
    S.bytes[i] += p.len;
    if (p.ev === 'retx') S.re[i]++;
    if (p.dir === 1 && p.th !== undefined && p.proto === 'TCP') W[i].push(p.th);
  }
  for (const c of C) {
    if (c.st === 'fail') S.fail[bk(c.t0)]++;
    if (c.tx) for (const q of c.tx) if (q.r) dns.push(q.rt);
    if ((c.proto !== 'TCP' && c.proto !== 'UDP') || (c.proto === 'UDP' && !svc(c.port))) continue;
    const k = c.port === 443 && c.proto === 'UDP' ? 'quic' : svc(c.port) || c.proto.toLowerCase() + ' ' + c.port;
    let g = G.get(k);
    if (!g) {
      G.set(
        k,
        (g = {
          k,
          port: c.port,
          proto: c.proto,
          n: 0,
          fail: 0,
          bytes: 0,
          data: 0,
          re: 0,
          zw: 0,
          wait: 0,
          cl: new Set(),
          rtt: [],
          ttfb: [],
        }),
      );
    }
    g.n++;
    g.bytes += c.bytes;
    if (c.st === 'fail') g.fail++;
    if (g.cl.size < 5000) g.cl.add(c.a);
    if (c.tx) {
      for (const q of c.tx) {
        if (q.r) {
          g.ttfb.push(q.rt);
          g.wait += q.rt;
        }
      }
    }
    if (!c.s) {
      if (c.proto === 'UDP' && c.think) {
        for (const w of c.think) {
          ttfb.push(w);
          g.ttfb.push(w);
          g.wait += w;
        }
      }
      continue;
    }
    g.data += c.s[0].data + c.s[1].data;
    g.re += c.retx || 0;
    if (c.zwDur) {
      g.zw += c.zwDur;
      zw += c.zwDur;
    }
    if (c.rttS !== undefined && c.rttC !== undefined) {
      const r = c.rttS + c.rttC;
      rtt.push(r);
      g.rtt.push(r);
      est.push(c.saT - c.synT + c.rttC);
      R[bk(c.synT)].push(r);
      both++;
      if (c.rttC < c.rttS * 0.25) near++;
      else if (c.rttS < c.rttC * 0.25) far++;
    }
    for (const w of c.think) {
      ttfb.push(w);
      g.ttfb.push(w);
      g.wait += w;
    }
    const d = c.s[1].bytes >= c.s[0].bytes ? 1 : 0;
    const s = c.s[d];
    const o = c.opt[1 - d];
    const t = s.maxT - (s.t0 ?? s.maxT);
    if (s.bytes >= 1e5 && t > 0.05) {
      const good = (s.bytes * 8) / t;
      const all = ((s.bytes + s.reB) * 8) / t;
      const r = c.rttS !== undefined ? c.rttS + (c.rttC || 0) : null;
      const ws =
        c.opt[0] && c.opt[1] && c.opt[0].known && c.opt[1].known
          ? c.opt[0].ws !== undefined && c.opt[1].ws !== undefined
            ? o.ws
            : 0
          : null;
      const win = ws === null || !c.s[1 - d].mw ? null : c.s[1 - d].mw * 2 ** Math.min(14, ws);
      const need = r ? (good * r) / 8 : null;
      const occ = s.wn >= 20 && !(s.wx > s.wn * 0.1) ? (s.wf || 0) / s.wn : null;
      const why =
        win && need && need >= win * 0.7
          ? 'win'
          : s.retx / s.data > 0.005
            ? 'loss'
            : c.zw && c.zwBy === 1 - d
              ? 'recv'
              : r === null || !win
                ? 'unk'
                : 'app';
      big.push({
        id: c.id,
        d,
        all,
        good,
        bytes: s.bytes,
        t,
        rtt: r,
        re: s.data ? s.retx / s.data : 0,
        win,
        need,
        occ,
        lim: occ >= 0.5 && /^(app|unk)$/.test(why) ? 'win' : why,
      });
    }
  }
  for (let i = 0; i < N; i++) {
    S.rtt.push(R[i].length ? mid(R[i]) : null);
    S.ttfb.push(W[i].length ? dist(W[i]).p95 : null);
  }
  const serv = [...G.values()]
    .map((g) => ({
      k: g.k,
      port: g.port,
      proto: g.proto,
      n: g.n,
      fail: g.fail,
      bytes: g.bytes,
      data: g.data,
      re: g.re,
      zw: g.zw,
      wait: g.wait,
      cl: g.cl.size,
      rtt: dist(g.rtt),
      ttfb: dist(g.ttfb),
    }))
    .sort((a, b) => b.wait - a.wait || b.fail - a.fail || b.bytes - a.bytes);
  big.sort((a, b) => b.bytes - a.bytes);
  return {
    dur: stats.dur,
    bytes: stats.bytes,
    seg: stats.dataSeg,
    re: stats.retxSeg,
    zw,
    rtt: dist(rtt),
    est: dist(est),
    ttfb: dist(ttfb),
    dns: dist(dns),
    serv: serv.slice(0, 60),
    big: big.slice(0, 30),
    nbig: big.length,
    bloat: Q.end(C),
    series: S,
    point: both < 3 ? 'unk' : near / both > 0.6 ? 'client' : far / both > 0.6 ? 'server' : 'mid',
  };
}

/* ---------- root cause ----------
     A rule says that one problem can produce another. It only becomes a link when the capture shows how the two meet:
     same conversation, same server, the failing server being a client of the broken one, or the same client.
     "any" is for problems of the whole network segment, where time is the only evidence, so it never goes above possible. */
const LINKS =
  `icmp-filter icmp-unreach route-loop > tcp-timeout tcp-host tcp-interm udp-none dns-none ping-dead app-none quic-none quic-fail ike-none nfs-none : conv host
arp-none nd-none > tcp-timeout tcp-host ping-dead udp-none dns-none icmp-unreach v6-fallback : host
arp-dup nd-dup > tcp-reset tcp-loss tcp-stuck tcp-timeout tcp-interm tcp-idle ping-loss tcp-half tls-cert tls-name app-none : host client
l2-storm l2-loop > tcp-loss tcp-ooo tcp-stuck tcp-timeout rtt-jit rtt-high ping-loss dns-slow dns-none voip-loss voip-jit arp-none app-slow : any
l2-loop > l2-storm arp-dup : any
stp-root > stp-tc l2-storm tcp-loss ping-loss tcp-timeout arp-none : any
stp-tc > tcp-loss ping-loss tcp-timeout arp-none l2-storm : any
fhrp > tcp-loss ping-loss tcp-timeout route-change arp-dup route-redir : any
ra-multi > v6-fallback nd-none : any
dhcp-none > apipa : any
dhcp-rogue > dhcp-nak dns-none dns-refused tcp-timeout tcp-host arp-dup : client
bfd-down > bgp bgp-flap ospf-mis route-change : any
bgp ospf-mis bgp-flap > bgp-wd route-change route-loop icmp-unreach tcp-host tcp-timeout ping-dead : host any
bgp > bgp-flap : conv host
bgp-wd > icmp-unreach tcp-host tcp-timeout ping-dead : any
ike-prop ike-none ike-auth > esp-oneway : host any
ike-prop ike-none ike-auth esp-oneway > tcp-host tcp-timeout ping-dead : any
mtu-icmp mtu-hole > tcp-stuck tls-mute app-none tcp-loss tls-hs nfs-none http-timeout tls-reset : conv host
mtu-icmp > mtu-hole : conv host
vxlan-mtu > mtu-hole mtu-icmp ip-frag pod-none tls-mute tcp-stuck tcp-loss : any
vni-mix > pod-none : any
pod-none > tcp-timeout tcp-host udp-none dns-none k8s-dns grpc-down : conv host
v6-frag > dns-none udp-none dns-trunc : conv host
dns-none dns-fail dns-refused dns-slow k8s-dns > app-slow app-none app-empty greet-slow http-timeout http-gw http-503 http-500 grpc-down v6-fallback : dep
dns-search > dns-nx : conv client
tcp-refused tcp-timeout tcp-host tcp-interm tcp-synretry tcp-stuck > http-gw http-503 http-500 http-timeout grpc-down app-slow app-none app-empty http-cut kafka-broker : dep
icmp-filter icmp-unreach > http-gw http-503 http-500 http-timeout grpc-down app-slow app-none : dep
db-auth db-full db-dead db-lock db-ro db-list db-slow db-err > http-gw http-503 http-500 http-timeout app-slow app-none app-empty http-cut grpc-down grpc-err : dep
db-lock > db-slow app-slow : conv host
db-slow > app-slow : conv
ldap-auth krb-pass krb-err krb-skew krb-spn > http-auth http-500 http-gw smb-logon : dep client
krb-skew > ldap-auth smb-logon krb-err : client
ntp-off ntp-bad > krb-skew tls-cert tls-exp : client any
app-slow > http-timeout http-gw http-503 app-none grpc-down : conv dep
http-500 http-503 grpc-down > http-gw : dep
tcp-loss > app-slow tcp-stuck tcp-ooo tcp-spur rtt-jit http-timeout voip-loss voip-jit : conv host
rtt-high > app-slow http-noka tcp-nows tcp-dack : conv host
tcp-zero > app-slow tcp-stuck http-timeout : conv
tcp-win-shrink > tcp-loss tcp-stuck tcp-zero : conv
tcp-idle tcp-kadead > db-dead tcp-reset ws-fail app-none tcp-rst-ttl : conv
tls-exp tls-name tls-self tls-mtls tls-old tls-weak tls-alpn tls-sni > tls-cert tls-hs tls-reset tls-mute : conv host
quic-none > quic-fail : conv host
h2-goaway > grpc-down grpc-err h2-rst : conv host
kafka-broker kafka-auth > kafka-err kafka-throttle : host client
nfs-none tcp-stuck > nfs-sess : conv host
scan-port scan-host scan-flag arp-scan > tcp-timeout tcp-refused tcp-host tcp-half tcp-empty icmp-port icmp-unreach icmp-filter arp-none tcp-reset : client
syn-flood > tcp-half tcp-timeout tcp-interm tcp-synretry app-slow app-none http-503 tcp-refused : host
fw-log > tcp-timeout tcp-host tcp-refused tcp-interm udp-none dns-none ping-dead icmp-filter tls-mute app-none lb-probe : conv host
waf-block > http-auth http-500 http-503 http-400 : conv
tls-inspect > tls-cert tls-self tls-name tls-hs tls-reset : conv host
dsr-src dsr-arp > tcp-timeout tcp-interm tcp-half tcp-reset tcp-host : conv host
tcp-backlog > tcp-stuck app-none app-slow tcp-synretry tcp-timeout http-gw http-503 : conv host dep
tcp-refused tcp-timeout tcp-host http-500 http-503 http-gw http-auth http-404 icmp-filter > lb-probe : conv
rst-why > tcp-reset tls-reset tcp-rst-ttl : conv host
tcp-reuse > tcp-synretry tcp-timeout : conv host
tacacs-drop ssh-alg > tcp-reset : conv
rpc-port nfs-mount > nfs-none nfs-err : host
radius-rej > dot1x-fail : any
dot1x-fail dot1x-none > dhcp-none apipa : any
lacp-down lacp-split > tcp-loss ping-loss l2-loop l2-storm stp-tc tcp-timeout : any
link-duplex > tcp-loss tcp-ooo tcp-spur rtt-jit app-slow voip-loss voip-jit : any
vlan-native vlan-leak > dhcp-rogue arp-dup l2-storm l2-loop stp-root dhcp-none : any
igmp-none igmp-multi > voip-loss : any
dns-none > capwap-none : client
fhrp-mis > fhrp arp-dup tcp-timeout tcp-loss : any
bfd-down > ospf-flap : any
ospf-mtu ospf-rid ospf-auth ospf-oneway > ospf-flap : any
ospf-mtu ospf-rid ospf-auth ospf-oneway ospf-flap eigrp-mis eigrp-sia isis-mis isis-mtu isis-auth isis-oneway isis-dup bgp-loop > route-change route-loop icmp-unreach tcp-host tcp-timeout ping-dead : any
bgp-md5 > bgp bgp-flap : conv host
bgp-md5 > route-change icmp-unreach tcp-host tcp-timeout ping-dead : any
dns-cname dns-edns dns-dnssec dns-loop dns-block > dns-nx dns-fail dns-refused dns-none dns-slow : conv host
dns-dnssec dns-block dns-loop dns-edns > app-slow app-none http-gw http-500 : dep
web-scan web-brute > http-404 http-auth http-400 : client
dns-none dns-refused dns-fail dns-loop > dc-none upd-fail : conv client
tcp-timeout icmp-filter fw-log proxy-deny tls-inspect ntp-off tls-cert > upd-fail : conv client
icmp-filter fw-log > dc-none : conv client
dc-none > krb-err krb-spn ldap-auth smb-logon app-slow ntlm : client`.split('\n');
// one step of an attack that usually comes after another
const STEPS = `arp-scan > scan-host scan-port brute lateral smb-admin arp-dup : client
scan-host scan-port scan-flag > brute web-attack smb-admin lateral krb-spray ntlm-spray exe-http : client
web-attack > exe-http beacon : dep
arp-dup dhcp-rogue nd-dup llmnr wpad > ntlm dns-poison clear-auth : client host
brute krb-spray ntlm-spray krb-roast krb-asrep acct-odd > admin-new stage-out lateral smb-admin exfil : client
exe-http > far-calls cert-out acct-odd admin-new stage-out beacon dns-tun dns-dga miner exfil scan-host arp-scan smb-admin lateral : client
dns-dga > beacon exe-http : client
beacon far-calls cert-out dns-tun icmp-tun isn-text > acct-odd admin-new stage-out exe-http exfil lateral smb-admin scan-host arp-scan : client
lateral smb-admin admin-new > stage-out exfil : client
stage-out > exfil : client
web-scan > web-leak web-brute web-attack exe-http : client
scan-host scan-port > win-coerce zerologon : client
zerologon win-coerce > ad-dcsync : client host
win-coerce > adcs-web : client
brute krb-spray ntlm-spray lateral smb-admin admin-new > win-svc win-task wmi-exec winrm-ps ad-dcsync smb-ransom smb-mass-write : client
agent-odd > exe-http odd-file raw-ip : client
exe-http agent-odd odd-file raw-ip smb-out > beacon far-calls cert-out odd-up exfil clear-mail dns-tun scan-host arp-scan lateral win-svc win-task wmi-exec mail-fan smb-ransom smb-mass-write ad-dcsync : client
win-svc win-task wmi-exec > smb-ransom smb-mass-write stage-out exfil ad-dcsync : client
web-attack web-scan web-brute > web-hit : conv dep
web-hit > rev-shell beacon cert-out exe-http scan-host scan-port lateral miner exfil raw-ip : client host
rev-shell > scan-host scan-port arp-scan lateral smb-admin exfil exe-http reg-save acct-new miner stage-out : client
brute ntlm-spray > login-won : client conv
login-won > win-svc win-task wmi-exec winrm-ps reg-save acct-new lateral smb-admin stage-out exfil : client
llmnr wpad arp-dup win-coerce > ntlm-relay : client host
ntlm-relay > adcs-web win-svc reg-save acct-new ad-dcsync smb-admin : client
smb-admin win-svc wmi-exec > reg-save acct-new : client
arp-dup > ssh-hostkey : host`.split('\n');
const RULE = new Map();
for (const [k, l] of [
  ['c', LINKS],
  ['s', STEPS],
]) {
  for (const r of l) {
    const [a, b, w] = r.split(/ > | : /);
    for (const x of a.split(' ')) {
      for (const y of b.split(' ')) {
        if (x !== y && !RULE.has(x + '>' + y)) RULE.set(x + '>' + y, [k, new Set(w.split(' '))]);
      }
    }
  }
}

// the numbers have to agree as well: a long path only explains a slow answer if it takes a good part of the wait
const FITS = {
  'rtt-high>app-slow': (a, b) => a.p.rtt >= b.p.max * 0.4,
  'rtt-high>db-slow': (a, b) => a.p.rtt >= b.p.max * 0.4,
};

function rca(x) {
  const { C, D, stats } = x;
  const V = D.filter((d) => SIG[d.sig].step < 7 && d.sig !== 'host-risk' && d.sig !== 'peer-odd');
  const rest = V.splice(4000);
  const info = new Map(); // the most serious come first
  for (const d of V) {
    const A = new Set();
    const B = new Set();
    let t1 = d.t;
    let k = 0;
    for (const i of d.convs) {
      if (k++ > 5000) break;
      const c = C[i];
      A.add(c.a);
      B.add(c.b);
      if (c.t1 > t1) t1 = c.t1;
    }
    if (d.p.ip) B.add(d.p.ip);
    d.te = t1;
    info.set(d, { A, B });
  }
  const E = [];
  const no = [];
  const shares = (p, q) => {
    const [s, l] = p.size < q.size ? [p, q] : [q, p];
    const r = [];
    for (const v of s) {
      if (l.has(v)) {
        r.push(v);
        if (r.length >= 50) break;
      }
    }
    return r;
  };
  // only the pairs that have a rule are looked at, in the same order as always
  const at = new Map();
  V.forEach((d, i) => (at.get(d.sig) || at.set(d.sig, []).get(d.sig)).push(i));
  const goes = new Map();
  for (const s of at.keys()) {
    goes.set(
      s,
      [...at.keys()].filter((t) => RULE.has(s + '>' + t)),
    );
  }
  const nNo = new Map();
  // a cause that the numbers or the order rule out. It is kept, a few for each problem, because it answers a question that somebody would ask
  const out = (a, b, w, why) => {
    if ((nNo.get(b.id) || 0) >= 8) return;
    const ia = info.get(a);
    const ib = info.get(b);
    if (
      (w.has('conv') && shares(a.convs, b.convs).length) ||
      (w.has('dep') && shares(ia.A, ib.B).some((h) => !ia.B.has(h))) ||
      (w.has('host') && shares(ia.B, ib.B).length) ||
      (w.has('client') && shares(ia.A, ib.A).length)
    ) {
      nNo.set(b.id, (nNo.get(b.id) || 0) + 1);
      no.push({ a: a.id, b: b.id, why });
    }
  };
  // a server that depends on another one: was it asking the other one while it served the requests that went wrong? n of the m that went wrong, and
  // how many conversations with the same service went well during the whole time of the supposed cause
  const spans = new Map();
  const served = () => {
    const m = new Map();
    for (const c of C) {
      if (c.port && c.st === 'ok') {
        const k = c.b + '|' + c.port;
        (m.get(k) || m.set(k, []).get(k)).push(c);
      }
    }
    return m;
  };
  let good;
  const during = (a, b, hosts) => {
    const H = new Set(hosts);
    const key = a.id + '|' + hosts.join();
    let L = spans.get(key);
    if (!L) {
      let k = 0;
      L = [];
      for (const i of a.convs) {
        if (k++ > 5000) return null;
        const c = C[i];
        if (H.has(c.a)) L.push([c.t0, c.t1]);
      }
      L.sort((p, q) => p[0] - q[0]);
      let top = -Infinity;
      for (const s of L) top = s[1] = Math.max(top, s[1]);
      spans.set(key, L);
    }
    let m = 0;
    let n = 0;
    const sv = new Set();
    for (const i of b.convs) {
      const c = C[i];
      if (!H.has(c.b)) continue;
      if (++m > 5000) return null;
      sv.add(c.b + '|' + c.port);
      let lo = 0;
      let hi = L.length;
      while (lo < hi) {
        const z = (lo + hi) >> 1;
        if (L[z][0] <= c.t1 + 0.001) {
          lo = z + 1;
        } else {
          hi = z;
        }
      }
      if (lo && L[lo - 1][1] >= c.t0 - 0.05) n++;
    }
    let w = 0;
    if (!n && m >= 3) {
      good = good || served();
      for (const k of sv) for (const c of good.get(k) || []) if (c.t1 >= a.on && c.t0 <= a.te) w++;
    }
    return { n, m, w };
  };
  for (const a of V) {
    for (const j of goes
      .get(a.sig)
      .flatMap((t) => at.get(t))
      .sort((p, q) => p - q)) {
      const b = V[j];
      if (a === b) continue;
      const key = a.sig + '>' + b.sig;
      const [k, w] = RULE.get(key);
      const ia = info.get(a);
      const ib = info.get(b);
      if (FITS[key] && !FITS[key](a, b)) {
        out(a, b, w, ['ry.rtt', { a: a.p.rtt, b: b.p.max }]);
        continue;
      }
      if (a.on > b.te + 0.001) {
        if (k === 'c') out(a, b, w, ['ry.late', { a: a.on - b.te }]);
        continue;
      } // the cause cannot start after the effect ended
      const ev = [];
      let sc = 0;
      const cv = w.has('conv') ? shares(a.convs, b.convs).length : 0;
      if (cv) {
        ev.push(['rc.conv', { n: cv }]);
        sc = 3;
      }
      if (w.has('dep')) {
        const m = shares(ia.A, ib.B).filter((h) => !ia.B.has(h));
        if (m.length) {
          const s = k === 'c' && !cv ? during(a, b, m) : null;
          if (s && !s.n && s.m >= 3 && s.w >= s.m * 3) {
            out(a, b, w, ['ry.apart', { n: s.m, g: s.w }]);
            continue;
          }
          ev.push(['rc.dep', { x: m[0], y: a.p.svc || a.p.ip || '' }]);
          sc = Math.max(sc, 3);
          if (s && s.m && s.n < s.m / 2) {
            ev.push(['rc.apart', { n: s.m - s.n, m: s.m }]);
            sc = 2;
          }
        }
      }
      if (w.has('host')) {
        const m = shares(ia.B, ib.B);
        if (m.length) {
          ev.push(['rc.host', { x: m[0], n: m.length - 1 }]);
          sc = Math.max(sc, 2) + (sc ? 1 : 0);
        }
      }
      if (w.has('client')) {
        const m = shares(ia.A, ib.A);
        if (m.length) {
          ev.push(['rc.client', { x: m[0], n: m.length - 1 }]);
          sc = Math.max(sc, 2);
        }
      }
      if (!sc) {
        if (!w.has('any')) continue;
        ev.push(['rc.any']);
        sc = 1;
      }
      const dt = b.on - a.on;
      if (dt >= 0) {
        ev.push(['rc.before', { t: dt }]);
        sc += 1;
      } else {
        if (sc < 2) continue;
        ev.push(['rc.after', { t: -dt }]);
        sc -= 1;
      }
      if (!cv && b.on - a.te > 60) sc -= 1;
      if (sc < 1) continue; // the first problem was over long before
      E.push({ a: a.id, b: b.id, k, sc, c: sc >= 4 ? 2 : 1, ev });
    }
  }
  // each problem keeps its strongest explanation, and an explanation never goes in circles
  E.sort((p, q) => q.sc - p.sc || (p.k === 'c' ? 0 : 1) - (q.k === 'c' ? 0 : 1) || D[p.a].on - D[q.a].on || p.a - q.a);
  const up = new Map();
  const kids = new Map();
  for (const e of E) {
    if (up.has(e.b)) continue;
    let z = e.a;
    let bad = false;
    while (z !== undefined) {
      if (z === e.b) {
        bad = true;
        break;
      }
      z = up.has(z) ? up.get(z).a : undefined;
    }
    if (bad) continue;
    up.set(e.b, e);
    (kids.get(e.a) || kids.set(e.a, []).get(e.a)).push(e);
  }
  const other = new Map();
  for (const e of E) if (up.get(e.b) !== e && up.has(e.b)) (other.get(e.b) || other.set(e.b, []).get(e.b)).push(e.a);
  const trees = [];
  for (const d of V) {
    if (up.has(d.id) || !kids.has(d.id)) continue;
    const ids = [];
    const go = (i) => {
      ids.push(i);
      for (const e of kids.get(i) || []) go(e.b);
    };
    go(d.id);
    const cl = new Set();
    const sv = new Set();
    const cv = new Set();
    for (const i of ids) {
      for (const j of D[i].convs) {
        const c = C[j];
        cv.add(j);
        cl.add(c.a);
        if (c.port && sv.size < 2000) sv.add(c.b + '|' + c.port);
      }
    }
    let f = 0;
    for (const j of cv) if (C[j].st === 'fail') f++;
    trees.push({
      root: d.id,
      ids,
      cl: cl.size,
      sv: sv.size,
      n: cv.size,
      f,
      steps: [...new Set(ids.map((i) => SIG[D[i].sig].step))].sort(),
    });
  }
  const O = { crit: 0, warn: 1, info: 2 };
  const worst = (t) => Math.min(...t.ids.map((i) => O[D[i].sev]));
  trees.sort((p, q) => worst(p) - worst(q) || q.ids.length - p.ids.length || p.root - q.root);
  const inside = new Set(trees.flatMap((t) => t.ids));
  return {
    trees,
    links: [...up.values()].map((e) => ({
      a: e.a,
      b: e.b,
      k: e.k,
      c: e.c,
      ev: e.ev,
      alt: [...new Set(other.get(e.b) || [])].slice(0, 3),
    })),
    alone: V.concat(rest)
      .filter((d) => !inside.has(d.id) && d.sev !== 'info')
      .map((d) => d.id),
    weak: stats.oneway ? 'k.oneway' : x.lost ? 'k.lost' : '',
    lost: x.lost,
    hypotheses: explain({ ...x, E, up, no, trees }),
  };
}

/* ---------- hunting: outside addresses, regular contact, names and TLS fingerprints ---------- */
/* What the content says against what the port says. Only ports with one use, and only content that says its own name. Another port for a known service is a choice, and does not count */
const ONEUSE = {
  22: 'ssh',
  25: 'smtp',
  53: 'dns',
  80: 'http',
  88: 'kerberos',
  110: 'pop3',
  123: 'ntp',
  143: 'imap',
  179: 'bgp',
  389: 'ldap',
  443: 'tls',
  445: 'smb',
  1433: 'mssql',
  1521: 'oracle',
  3306: 'mysql',
  3389: 'rdp',
  5432: 'postgres',
  6379: 'redis',
  993: 'tls',
  995: 'tls',
  636: 'tls',
  853: 'tls',
  5986: 'tls',
};
const INTLS = new Set([25, 110, 143, 389, 3389, 1433, 1521, 3306, 5432, 6379]);
function odds({ C, P }) {
  const M = new Map();
  for (const c of C) {
    const want = c.proto === 'TCP' && ONEUSE[c.port];
    if (!want) continue;
    let got = '';
    let at = 0;
    for (const i of c.pk.slice(0, 12)) {
      const p = P.at(i);
      const a = p.app;
      if (!a || p.dec) continue;
      if (a.k === 'tls' && a.m === 'ch') {
        got = 'tls';
        at = i;
        break;
      }
      if (a.k === 'http' && (a.me || a.st)) {
        got = 'http';
        at = i;
        break;
      }
      if (a.k === 'ssh' && a.ban) {
        got = 'ssh';
        at = i;
        break;
      }
      if (a.k === 'mine') {
        got = 'stratum';
        at = i;
        break;
      }
    }
    if (!got || got === want || (got === 'tls' && INTLS.has(c.port))) continue;
    const k = c.a + '|' + c.b + '|' + c.port + '|' + got;
    const o = M.get(k);
    if (o) {
      o.n++;
      o.bytes += c.bytes;
    } else if (M.size < 5000) {
      M.set(k, { a: c.a, b: c.b, port: c.port, want, got, n: 1, bytes: c.bytes, t0: c.t0, i: P.at(at).i, id: c.id });
    }
  }
  return [...M.values()].sort((p, q) => p.t0 - q.t0);
}
function hunt(x) {
  const { C } = x;
  const E = new Map();
  const B = new Map();
  const N = new Map();
  const J = new Map();
  const QUIET = new Set([53, 67, 68, 123, 137, 138, 161, 546, 547, 1900, 5353, 5355, 3784, 2055, 514]);
  for (const c of C) {
    const pa = isPriv(c.a);
    const pb = isPriv(c.b);
    if (c.proto !== 'ARP' && c.proto !== 'Other' && isHost(c.a) && isHost(c.b) && !(pa && pb)) {
      const ip = pb ? c.a : c.b;
      const inn = pb ? 1 : 0;
      let e = E.get(ip);
      if (!e) {
        if (E.size >= 20000) continue;
        E.set(
          ip,
          (e = { ip, nm: '', t0: c.t0, t1: c.t1, up: 0, dn: 0, n: 0, f: 0, inn: 0, h: new Set(), p: new Map() }),
        );
      }
      e.n++;
      if (c.st === 'fail') e.f++;
      e.inn += inn;
      if (c.t0 < e.t0) e.t0 = c.t0;
      if (c.t1 > e.t1) e.t1 = c.t1;
      if (e.h.size < 200) e.h.add(inn ? c.b : c.a);
      if (c.port) e.p.set(c.port, (e.p.get(c.port) || 0) + 1);
      if (!e.nm && !inn && c.nm && c.nm !== 'ping') e.nm = c.sni || c.nm;
      if (c.s) {
        e.up += c.s[inn].bytes;
        e.dn += c.s[1 - inn].bytes;
      } else e.up += c.bytes;
    }
    if (
      (c.proto === 'TCP' || c.proto === 'UDP') &&
      !QUIET.has(c.port) &&
      isHost(c.b) &&
      (c.proto === 'UDP' || c.synT !== undefined)
    ) {
      const k = c.a + '|' + c.b + '|' + c.port;
      const l = B.get(k);
      if (l) l.push(c);
      else if (B.size < 2e5) B.set(k, [c]);
    }
    if (c.tx) {
      for (const q of c.tx) {
        if (!q.q) continue;
        const [base, sub] = splitName(q.q.toLowerCase());
        if (/\.(arpa|local|lan|internal)$|^[^.]*$/.test(base)) continue;
        const o = N.get(base) || {
          base,
          n: 0,
          nx: 0,
          txt: 0,
          sub: new Set(),
          len: 0,
          ent: 0,
          en: 0,
          cl: new Set(),
          t0: q.t,
          ex: '',
        };
        o.n++;
        if (q.rc === 3) o.nx++;
        if (q.ty === 'TXT' || q.ty === 'NULL') o.txt++;
        if (o.cl.size < 200) o.cl.add(c.a);
        if (sub && o.sub.size < 20000 && !o.sub.has(sub)) {
          o.sub.add(sub);
          const l = sub.replace(/\./g, '');
          o.ent += entropy(l);
          o.en++;
          if (sub.length > o.len) {
            o.len = sub.length;
            o.ex = q.q;
          }
        }
        if (N.size < 1e5) N.set(base, o);
      }
    }
    if (c.ja4) {
      const k = c.ja4;
      const o = J.get(k) || { ja4: c.ja4, ja3: c.ja3, n: 0, h: new Set(), sni: new Set(), al: c.al || '', t0: c.t0 };
      o.n++;
      if (o.h.size < 200) o.h.add(c.a);
      if (c.sni && o.sni.size < 5) o.sni.add(c.sni);
      J.set(k, o);
    }
  }
  const beacons = [];
  for (const l of B.values()) {
    if (l.length < 6) continue;
    const t = l.map((c) => c.t0).sort((p, q) => p - q);
    const g = t.slice(1).map((v, i) => v - t[i]);
    const m = mid(g);
    if (m < 2) continue;
    const dev = mid(g.map((v) => Math.abs(v - m))) / m;
    const near = g.filter((v) => Math.abs(v - m) < m * 0.25).length / g.length;
    const by = l.map((c) => c.bytes);
    const mb = mid(by);
    const same = by.filter((v) => Math.abs(v - mb) <= mb * 0.1).length / by.length;
    const score = Math.round(
      100 * (0.5 * Math.max(0, 1 - dev / 0.4) * near + 0.25 * same + 0.25 * Math.min(1, l.length / 20)),
    );
    if (score < 50 || near < 0.6) continue;
    const c = l[0];
    beacons.push({
      a: c.a,
      b: c.b,
      port: c.port,
      nm: c.sni || c.nm || '',
      n: l.length,
      gap: m,
      dev,
      same,
      bytes: mb,
      score,
      out: !isPriv(c.b) ? 1 : 0,
      t0: t[0],
      t1: t[t.length - 1],
    });
  }
  beacons.sort((p, q) => q.out - p.out || q.score - p.score);
  const names = [...N.values()]
    .map((o) => {
      const ent = o.en ? o.ent / o.en : 0;
      const u = o.sub.size;
      const why = [];
      if ((u >= 10 && ent >= 3.5) || (o.nx && madeUp(o.base))) why.push('ent');
      if (o.len >= 40) why.push('len');
      if (u >= 30) why.push('many');
      if (o.txt >= 5 && o.txt / o.n > 0.5) why.push('txt');
      if (o.nx >= 5 && o.nx / o.n > 0.5) why.push('nx');
      return { base: o.base, n: o.n, u, ent, len: o.len, nx: o.nx, txt: o.txt, cl: o.cl.size, t0: o.t0, ex: o.ex, why };
    })
    .sort((p, q) => q.why.length - p.why.length || q.u * q.ent - p.u * p.ent || q.n - p.n);
  const ext = [...E.values()].sort((p, q) => q.up + q.dn - p.up - p.dn);
  return {
    ext: ext.slice(0, 2000).map((e) => ({
      ip: e.ip,
      nm: e.nm || x.names.get(e.ip) || '',
      t0: e.t0,
      t1: e.t1,
      up: e.up,
      dn: e.dn,
      n: e.n,
      f: e.f,
      inn: e.inn,
      h: [...e.h].slice(0, 10),
      nh: e.h.size,
      p: [...e.p]
        .sort((p, q) => q[1] - p[1])
        .slice(0, 6)
        .map((p) => p[0]),
    })),
    next: ext.length,
    beacons: beacons.slice(0, 100),
    odds: odds(x).slice(0, 500),
    names: names.slice(0, 200),
    nnames: names.length,
    fp: [...J.values()]
      .sort((p, q) => q.n - p.n)
      .slice(0, 300)
      .map((o) => ({
        ja4: o.ja4,
        ja3: o.ja3,
        n: o.n,
        al: o.al,
        t0: o.t0,
        h: [...o.h].slice(0, 10),
        nh: o.h.size,
        sni: [...o.sni],
      })),
  };
}

/* ---------- indicators of compromise: text, CSV, JSON and STIX 2.1, compared inside the page ---------- */
const v4n = (s) => {
  const p = s.split('.');
  if (p.length !== 4 || !p.every((o) => /^\d{1,3}$/.test(o) && +o < 256)) return null;
  return ((+p[0] << 24) | (+p[1] << 16) | (+p[2] << 8) | +p[3]) >>> 0;
};
// eight groups of a version 6 address, or null
const v6g = (s) => {
  s = s.toLowerCase().split('%')[0];
  if (!/^[0-9a-f:.]+$/.test(s) || !s.includes(':')) return null;
  const q = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (q) {
    const n = v4n(q[2]);
    if (n === null) return null;
    s = q[1] + (n >>> 16).toString(16) + ':' + (n & 65535).toString(16);
  }
  const h = s.split('::');
  if (h.length > 2) return null;
  const g = (t) => (t ? t.split(':') : []);
  const a = g(h[0]);
  const b = h.length === 2 ? g(h[1]) : [];
  if ((h.length === 1 && a.length !== 8) || a.length + b.length > (h.length === 2 ? 7 : 8)) return null;
  const r = [...a, ...Array(8 - a.length - b.length).fill('0'), ...b];
  return r.every((o) => /^[0-9a-f]{1,4}$/.test(o)) ? r.map((o) => parseInt(o, 16)) : null;
};
const canon = (s) => {
  if (v4n(s) !== null) return s.split('.').map(Number).join('.');
  const g = v6g(s);
  return g ? g.map((o) => o.toString(16)).join(':') : null;
};
const NOTNAME =
  /\.(exe|dll|sys|bat|cmd|ps1|vbs|js|jar|zip|rar|7z|gz|tar|doc|docx|docm|xls|xlsx|xlsm|ppt|pptx|pdf|txt|csv|json|xml|png|jpg|jpeg|gif|php|html?|aspx?|jsp|lnk|iso|img|tmp|dat|bin|log|ini|cfg|py|sh|so|elf|apk|msi|scr|hta|pcapng?)$/i;
const refang = (s) =>
  s
    .replace(/^h(xx|\*\*|XX)p/i, 'http')
    .replace(/^fxp:/i, 'ftp:')
    .replace(/\[(\.|dot)\]|\((\.|dot)\)|\{(\.|dot)\}/gi, '.')
    .replace(/\\\./g, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[\/\]/g, '/')
    .replace(/\[:\/\/\]|\[:\/\/|:\/\/\]/g, '://')
    .replace(/\[(@|at)\]/gi, '@');
function kindOf(raw) {
  const s = refang(
    String(raw)
      .trim()
      .replace(/^["'<`]+|["'>`,;]+$/g, ''),
  );
  if (!s || s.length > 2048) return null;
  let m;
  if ((m = /^\[?([0-9a-f:.]+)\]?$/i.exec(s))) {
    const c = canon(m[1]);
    if (c) return ['ip', c];
  }
  if ((m = /^([0-9a-f:.]+)\/(\d{1,3})$/i.exec(s)) && canon(m[1])) {
    const v6 = m[1].includes(':');
    const k = +m[2];
    if (k === (v6 ? 128 : 32)) return ['ip', canon(m[1])];
    return k >= (v6 ? 16 : 8) && k < (v6 ? 128 : 32) ? ['net', canon(m[1]) + '/' + k] : ['other', s];
  }
  if ((m = /^(\d+\.\d+\.\d+\.\d+):(\d{1,5})$/.exec(s)) && canon(m[1])) return ['ip', canon(m[1])];
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      const h = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      if (!h) return ['other', s];
      return u.pathname === '/' && !u.search
        ? canon(h)
          ? ['ip', canon(h)]
          : ['dom', h]
        : ['url', (canon(h) || h) + u.pathname + (u.search ? clean(u.search) : '')];
    } catch {
      return ['other', s];
    }
  }
  if (/^[tq][0-9]{2}[a-z0-9]{7}_[0-9a-f]{12}_[0-9a-f]{12}$/i.test(s)) return ['ja4', s.toLowerCase()];
  if (/^[0-9a-f]{64}$|^[0-9a-f]{40}$|^[0-9a-f]{128}$/i.test(s)) return ['hash', s.toLowerCase()];
  if (/^[0-9a-f]{32}$/i.test(s)) return ['md5', s.toLowerCase()]; // a file hash or a JA3: compared as a JA3
  if (/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(s)) return ['mail', s.toLowerCase()];
  m = /^(\*\.)?((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62})\.?$/i.exec(s);
  if (m && !NOTNAME.test(m[2])) return ['dom', m[2].toLowerCase()];
  if ((m = /^((?:[a-z0-9-]+\.)+[a-z]{2,})(\/\S*)$/i.exec(s))) return ['url', m[1].toLowerCase() + clean(m[2])];
  return null;
}
const USABLE = new Set(['ip', 'net', 'dom', 'url', 'md5', 'ja3', 'ja4']);
function readIoc(text, now = Date.now()) {
  const L = new Map();
  const out = { fmt: 'text', list: [], other: 0, old: 0, and: 0 };
  const put = (k, v, x = {}) => {
    if (!USABLE.has(k)) {
      out.other++;
      return;
    }
    const id = k + ' ' + v;
    if (L.size < 500000 && !L.has(id)) L.set(id, { k, v, ...x });
  };
  const any = (s, x) => {
    const r = kindOf(s);
    if (r) put(r[0], r[1], x);
    return !!r;
  };
  const t = text.replace(/^\ufeff/, '').trim();
  let j = null;
  if (/^[[{]/.test(t)) {
    try {
      j = JSON.parse(t);
    } catch {}
  }
  if (j) {
    const objs = j.objects || (Array.isArray(j) ? j : [j]);
    const stix =
      j.type === 'bundle' ||
      objs.some(
        (o) =>
          o &&
          typeof o === 'object' &&
          /^(indicator|ipv[46]-addr|domain-name|url)$/.test(o.type) &&
          (o.id || o.pattern),
      );
    out.fmt = stix ? 'STIX ' + (objs.map((o) => o && o.spec_version).find(Boolean) || j.spec_version || '2.1') : 'JSON';
    if (stix) {
      for (const o of objs) {
        if (!o || typeof o !== 'object' || o.revoked) continue;
        const nm = String(o.name || '').slice(0, 120);
        if (o.type === 'indicator') {
          if (o.valid_until && Date.parse(o.valid_until) < now) {
            out.old++;
          }
          if (o.pattern_type && o.pattern_type !== 'stix') {
            out.other++;
            continue;
          }
          const old = o.valid_until && Date.parse(o.valid_until) < now ? 1 : 0;
          const p = String(o.pattern || '');
          if (/\bAND\b|\bFOLLOWEDBY\b/.test(p)) out.and++;
          const re =
            /([a-z0-9-]+):([\w.'"\[\]*-]+)\s*(=|IN|LIKE|MATCHES|ISSUBSET)\s*(\((?:[^()']|'(?:[^'\\]|\\.)*')*\)|'(?:[^'\\]|\\.)*')/g;
          let m;
          let got = 0;
          while ((m = re.exec(p))) {
            for (const q of m[4].match(/'(?:[^'\\]|\\.)*'/g) || []) {
              const v = q.slice(1, -1).replace(/\\(.)/g, '$1').replace(/^%\.?/, '');
              got++;
              if (/ja3/i.test(m[2])) put('ja3', v.toLowerCase(), { nm, old });
              else if (/ja4/i.test(m[2])) put('ja4', v.toLowerCase(), { nm, old });
              else if (
                m[1] === 'file' ||
                m[1] === 'process' ||
                m[1] === 'windows-registry-key' ||
                m[1] === 'email-message' ||
                m[1] === 'mutex'
              ) {
                out.other++;
              } else if (!any(v, { nm, old })) out.other++;
            }
          }
          if (!got) out.other++;
        } else if (/^(ipv4-addr|ipv6-addr|domain-name|url)$/.test(o.type) && o.value) any(o.value, { nm });
        else if (o.type === 'file') out.other++;
      }
    } else {
      const walk = (o, d) => {
        if (d > 12) return;
        if (typeof o === 'string') {
          if (o.length < 2048) any(o);
        } else if (Array.isArray(o)) for (const v of o) walk(v, d + 1);
        else if (o && typeof o === 'object') {
          for (const k in o) if (!/date|time|uuid|^id$|version/i.test(k)) walk(o[k], d + 1);
        }
      };
      walk(j, 0);
    }
  } else {
    const lines = t.split(/\r?\n/);
    const cut = (l) => {
      const r = [];
      let c = '';
      let q = false;
      for (const ch of l) {
        if (ch === '"') q = !q;
        else if (!q && /[,;\t|]/.test(ch)) {
          r.push(c);
          c = '';
        } else c += ch;
      }
      r.push(c);
      return r;
    };
    const head = cut(lines[0] || '').map((s) => s.trim().toLowerCase());
    const col = head.findIndex((h) => /^(value|indicator|ioc|ioc_value|observable|indicator_value)$/.test(h));
    const tag = head.findIndex((h) =>
      /^(comment|description|name|threat|malware|tag|tags|label|malware_printable)$/.test(h),
    );
    if (col >= 0) out.fmt = 'CSV';
    for (let i = col >= 0 ? 1 : 0; i < lines.length; i++) {
      const l = lines[i].trim();
      if (!l || /^(#|\/\/)/.test(l)) continue;
      if (col >= 0) {
        const f = cut(l);
        if (f[col] && !any(f[col], tag >= 0 && f[tag] ? { nm: f[tag].trim().slice(0, 120) } : {})) out.other++;
        continue;
      }
      if (any(l)) continue;
      const f = cut(l.replace(/\s+#.*$/, '')).flatMap((s) => (/^\s*"/.test(s) ? [s] : s.trim().split(/\s+/)));
      let g = 0;
      for (const s of f) if (any(s)) g++;
      if (g && f.length > 1 && out.fmt === 'text' && /[,;\t]/.test(l)) out.fmt = 'CSV';
      if (!g) out.other++;
    }
  }
  out.list = [...L.values()];
  return out;
}
const dn = (s) => s.toLowerCase().replace(/\.$/, '');
// which indicators appear in the capture, where, and in which conversations
function findIoc(r, list) {
  const ip = new Map();
  const n4 = [];
  const n6 = [];
  const dom = new Map();
  const url = new Map();
  const j3 = new Map();
  const j4 = new Map();
  const hit = new Map();
  list.forEach((o, i) => {
    if (o.k === 'ip') ip.set(o.v, i);
    else if (o.k === 'net') {
      const [a, k] = o.v.split('/');
      if (a.includes(':')) {
        n6.push([v6g(a), +k, i]);
      } else {
        n4.push([k === '0' ? 0 : (~0 << (32 - k)) >>> 0, v4n(a), i]);
      }
    } else if (o.k === 'dom') dom.set(o.v, i);
    else if (o.k === 'url') url.set(o.v, i);
    else if (o.k === 'ja4') j4.set(o.v, i);
    else j3.set(o.v, i);
  });
  const mark = (i, where, p, host, on) => {
    let h = hit.get(i);
    if (!h) hit.set(i, (h = { i, where: new Set(), convs: new Set(), hosts: new Set(), on: new Map(), t: p.t, n: 0 }));
    if (on && h.on.size < 200 && !h.on.has(on)) h.on.set(on, { t: p.t, f: p.i, w: where });
    h.where.add(where);
    h.n++;
    h.convs.add(p.c);
    if (host && h.hosts.size < 200) h.hosts.add(host);
    if (p.t < h.t) h.t = p.t;
  };
  const memo = new Map();
  const addr = (s) => {
    let a = memo.get(s);
    if (a) return a;
    a = [];
    const c = canon(s);
    if (c) {
      if (ip.has(c)) a.push(ip.get(c));
      if (c.includes(':')) {
        const g = v6g(c);
        for (const [w, k, i] of n6) {
          let ok = 1;
          for (let b = 0; b < 8 && ok; b++) {
            const left = k - b * 16;
            if (left <= 0) break;
            const mask = left >= 16 ? 65535 : (65535 << (16 - left)) & 65535;
            if ((g[b] & mask) !== (w[b] & mask)) ok = 0;
          }
          if (ok) a.push(i);
        }
      } else {
        const v = v4n(c);
        for (const [m, w, i] of n4) if ((v & m) >>> 0 === (w & m) >>> 0) a.push(i);
      }
    }
    memo.set(s, a);
    return a;
  };
  const nmemo = new Map();
  const byName = (s) => {
    s = s.toLowerCase().replace(/\.$/, '');
    let a = nmemo.get(s);
    if (a) return a;
    a = [];
    const p = s.split('.');
    for (let k = 0; k < p.length - 1; k++) {
      const q = p.slice(k).join('.');
      if (dom.has(q)) a.push(dom.get(q));
    }
    nmemo.set(s, a);
    return a;
  };
  for (const p of r.P) {
    if (p.c === undefined) continue;
    const c = r.C[p.c];
    const peer = c.a;
    if (!p.l2) {
      for (const i of addr(p.dst)) mark(i, 'addr', p, p.src, 'h:' + p.dst);
      for (const i of addr(p.src)) mark(i, 'addr', p, p.dst, 'h:' + p.src);
    }
    if (p.app) {
      for (let m = -1; m < (p.more ? p.more.length : 0); m++) {
        const a = m < 0 ? p.app : p.more[m];
        if (a.k === 'dns') {
          if (a.q) for (const i of byName(a.q)) mark(i, 'dns', p, peer, 'd:' + dn(a.q));
          if (a.qr && a.ans) for (const s of a.ans) for (const i of addr(s)) mark(i, 'ans', p, peer, 'h:' + s);
        } else if (a.k === 'tls' && a.m === 'ch') {
          if (a.sni) for (const i of byName(a.sni)) mark(i, 'tls', p, peer, 'd:' + dn(a.sni));
          if (j3.has(a.ja3)) mark(j3.get(a.ja3), 'ja3', p, peer, 'h:' + peer);
          if (j4.has(a.ja4)) mark(j4.get(a.ja4), 'ja4', p, peer, 'h:' + peer);
        } else if (a.k === 'http' && a.me) {
          const h = (a.host || '').toLowerCase();
          if (h) for (const i of byName(h)) mark(i, 'http', p, peer, 'd:' + h);
          if (url.size && h) {
            const u = h + a.url;
            const q = u.split('?')[0];
            for (const s of u === q ? [u] : [u, q]) if (url.has(s)) mark(url.get(s), 'url', p, peer, 'd:' + h);
          }
        }
        if (p.cert && m < 0) {
          for (const n of p.cert[3] || []) {
            for (const i of byName(n.replace(/^\*\./, ''))) mark(i, 'cert', p, peer, 'c:' + certKey(p));
          }
        }
      }
    }
  }
  return [...hit.values()]
    .map((h) => ({
      ...h,
      where: [...h.where],
      hosts: [...h.hosts],
      on: [...h.on],
      k: list[h.i].k,
      v: list[h.i].v,
      nm: list[h.i].nm || '',
      old: list[h.i].old || 0,
    }))
    .sort((a, b) => a.t - b.t);
}
