/* ---------- findings of the local network, the routers, the balancers, Windows, Linux and the plant floor ----------
     The main loop of analyze() keeps here the messages that matter, by protocol: [message, conversation, packet]. finds() reads them at the end.
     Rule of the house: each one needs a proof in the packets, and has a planted capture and a healthy look-alike in tests/plant.py. */
const KEEP = Object.fromEntries(
  Object.entries({
    eapol: 0,
    lacp: 0,
    igmp: 0,
    eigrp: 0,
    dtp: 0,
    capwap: 0,
    isis: 0,
    ospf: 0,
    fhrp: 0,
    neigh: (a) => a.cdp || a.pf,
    stp: (a) => a.v !== undefined,
    pn: (a) => !a.g,
    opcua: (a) => a.open,
    dce: (a) => a.rp,
    ssh: (a) => a.kex || a.hk,
    shell: 0,
    desk: 0,
    ldap: (a) => a.nc,
    syslog: (a) => a.txt || a.fw,
    ha: 0,
    smb: (a) => a.rp || a.ren || a.fc || a.op || a.in || a.nc || a.sg !== undefined,
    mail: (a) => a.pw,
    mbox: (a) => a.pw,
    http: (a) => a.lb || a.waf || a.leak || a.odd || a.nc || a.out,
    db: (a) => a.ok || a.au || a.ad,
    dns: (a) => a.ede || a.cn || a.t0 || a.op || a.ty === 'AXFR' || a.xr,
  }).map(([k, f]) => [k, f || (() => true)]),
);
const DOH =
  /^(dns\.google|(.+\.)?cloudflare-dns\.com|(.+\.)?dns\.quad9\.net|doh\.opendns\.com|(.+\.)?dns\.nextdns\.io|dns\.nextdns\.io|doh\.cleanbrowsing\.org|(.+\.)?dns\.adguard(-dns)?\.com|doh\.dns\.sb|dns\.alidns\.com|doh\.pub)$/i;
// algorithms of SSH that were broken or retired (RFC 8758, 9142)
const SSHW =
  /^(3des-cbc|arcfour|blowfish-cbc|cast128-cbc|des-cbc|aes\d+-cbc|rijndael|diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|hmac-md5|ssh-dss)/;
const EDEN = {
  6: 'DNSSEC Bogus',
  7: 'Signature Expired',
  8: 'Signature Not Yet Valid',
  9: 'DNSKEY Missing',
  10: 'RRSIGs Missing',
  11: 'No Zone Key Bit Set',
  12: 'NSEC Missing',
};

// the copies that a middle box sends on: same packet, now from the address where it had arrived. -> servers that never answer in this capture
function quietOnes(fwd, C) {
  const talk = new Set();
  for (const c of C) {
    if (c.proto === 'ARP') continue;
    if (c.nrep || (c.n && c.n[1])) talk.add(c.b);
    if (c.proto !== 'TCP' || c.pk.length > (c.nrep || 0)) talk.add(c.a);
  }
  return new Map([...fwd].filter(([ip, f]) => f.n >= 3 && !talk.has(ip)));
}

// wrong checksums that come almost all from one machine: the card of who captures calculates them later
function oneCard(m, n) {
  const e = [...m].sort((a, b) => b[1] - a[1])[0];
  return e && m.size && e[1] >= n * 0.8 ? { host: e[0], pct: Math.round((e[1] / n) * 100) } : { host: '', pct: 0 };
}

/** The questions that need the segment: in a capture of several interfaces or VLANs, each one is a network apart. */
function segments(x) {
  const { P, D, cap, F_, uc } = x;
  const at = (i) => P.at(i);
  const src = (e) => at(e[2]).src;
  const tag = (e) => at(e[2]).vlan || 0;
  const group = (a, f) => {
    const m = new Map();
    for (const v of a) {
      const k = f(v);
      const l = m.get(k);
      if (l) {
        l.push(v);
      } else {
        m.set(k, [v]);
      }
    }
    return m;
  };
  const sum = (a, f) => a.reduce((s, v) => s + f(v), 0);
  const last = (a) => a[a.length - 1];
  // the same cable or the same VLAN: in a capture of several interfaces, each one is a segment
  const seg =
    cap.ifs && cap.ifs.length > 1 && cap.files.length
      ? (e) => tag(e) + '|' + ifOf(cap, at(e[2]).i)
      : (e) => tag(e) + '';
  // e: list of [message, conversation, packet]
  const hit = (id, e, o = {}) => {
    const c = uc(e.map((v) => v[1])).slice(0, 2000);
    F_(id, c, { sub: '', n: e.length, t: at(e[0][2]).t, proof: e.map((v) => v[2]), ...o });
    return c;
  };
  const drop = (sig, f = () => true) => {
    for (let i = D.length - 1; i >= 0; i--) if (D[i].sig === sig && f(D[i])) D.splice(i, 1);
  };
  const net = (ip, m) =>
    ip
      .split('.')
      .map((v, i) => v & m.split('.')[i])
      .join('.');
  return { at, src, tag, group, sum, last, seg, hit, drop, net };
}

function finds(all) {
  const x = { ...all, ntlm: new Set(all.ntlm.map((e) => e[0])) };
  Object.assign(x, segments(x));
  find8021x(x);
  findLacp(x);
  findIgmp(x);
  findSwitching(x);
  findPairs(x);
  findEigrp(x);
  findOspf(x);
  findRoutingKeys(x);
  findIsis(x);
  findBgp(x);
  findDnsAnswers(x);
  findBalancers(x);
  findFirewalls(x);
  findHealthChecks(x);
  findDirectReturn(x);
  findLinux(x);
  findOpenServices(x);
  findControllers(x);
  findCalls(x);
  findAftermath(x);
  findGuessed(x);
  findRelay(x);
  findFakeNames(x);
  findInjected(x);
  findDomain(x);
  findUpdates(x);
  findPlant(x);
  findWeb(x);
  findHabits(x);
}
