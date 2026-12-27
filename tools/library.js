/* The library of detections: what each one is, how it decides, a sample and what to expect.
     node tools/library.js             writes library/ from library/detections.txt, the catalog of the app and the samples
     node tools/library.js --check     only says if a page is out of date (used by the tests)
     node tools/library.js --samples   first takes the samples from tests/captures, after python3 tests/plant.py. Needs tshark, to list the packets that the filter shows */
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const sh = require('util').promisify(require('child_process').execFile);
const R = path.join(__dirname, '..');
const L = path.join(R, 'library');
const S = path.join(L, 'samples');
const { Engine, I18N, tr } = require('../tests/load.js');
const rd = (f) => fs.readFileSync(path.join(R, f), 'utf8');
I18N.lang = 'en';
const TYPES = [
  // group in src/sigs.js, code, name, what it covers
  ['conn', 'TCP', 'TCP connection', 'Connections that do not open, are refused, or fall.'],
  ['perf', 'PRF', 'TCP performance', 'Connections that work, but slowly: loss, delay and full receivers.'],
  ['mtu', 'MTU', 'Packet size (MTU)', 'Packets that are larger than the path accepts.'],
  ['web', 'WEB', 'Web and API', 'HTTP/1.1, HTTP/2, HTTP/3, WebSocket and proxies: errors, delays and refusals.'],
  ['db', 'DBS', 'Databases', 'What the database answers when it cannot serve: login, limits, locks and slow queries.'],
  [
    'ident',
    'IDN',
    'Identity and login',
    'LDAP, Kerberos, RADIUS, TACACS+, 802.1X, RDP and SSH: who cannot get in, and why.',
  ],
  ['files', 'FIL', 'Files and storage', 'SMB, NFS, iSCSI, FTP and TFTP.'],
  ['msg', 'MSG', 'Mail and messaging', 'SMTP, IMAP, POP3, AMQP, MQTT and Kafka.'],
  ['voip', 'VOC', 'Voice', 'Calls that fail, and voice that arrives with holes.'],
  ['tls', 'TLS', 'TLS and certificates', 'Certificates, versions, ciphers and greetings that do not finish.'],
  ['dns', 'DNS', 'DNS', 'Names that do not resolve, resolve slowly or resolve differently.'],
  [
    'ip',
    'RTG',
    'Routing and IP',
    'ICMP, firewalls, and the conversation between routers: OSPF, IS-IS, EIGRP, BGP, HSRP and VRRP.',
  ],
  ['lan', 'LAN', 'Local network', 'ARP, IPv6 neighbors, spanning tree, VLAN, LACP and loops.'],
  [
    'netsvc',
    'SVC',
    'DHCP, time and SNMP',
    'The services that every network needs, and that nobody remembers until they fail.',
  ],
  ['cloud', 'CLD', 'Cloud and containers', 'Kubernetes, gRPC, VXLAN and Geneve.'],
  ['vpn', 'VPN', 'VPN', 'IKE and IPsec.'],
  ['ot', 'OTN', 'Industrial networks', 'Modbus, DNP3, S7comm, BACnet, EtherNet/IP, IEC 104, OPC UA and PROFINET.'],
  ['sec', 'SEC', 'Security and forensics', 'Behavior that resembles an attack, and doors left open.'],
  ['cap', 'CAP', 'Capture quality', 'What the capture itself cannot prove, because of how it was made.'],
];
const LEVEL = { crit: 'Broken', warn: 'Attention', info: 'Note' };
const SURE = { 3: 'Certain', 2: 'Likely', 1: 'Clue' };

/* How to capture: the filter of tcpdump for each kind of traffic. "" is no filter, for what needs everything */
const BPF = Object.fromEntries(
  `tcp host SERVER and tcp port PORT|tcpdata host SERVER and tcp port PORT|v6 host SERVER or icmp6|ip host SERVER or icmp or icmp6|http host SERVER and tcp port 80|db host SERVER and tcp|ldap host SERVER and port 389|krb host SERVER and port 88|radius udp port 1812 or udp port 1813|rdp host SERVER and tcp port 3389|smb host SERVER and tcp port 445|iscsi host SERVER and tcp port 3260|ftp host SERVER and tcp|mail host SERVER and (tcp port 25 or tcp port 587)|mbox host SERVER and (tcp port 110 or tcp port 143)|amqp host SERVER and tcp port 5672|mqtt host SERVER and tcp port 1883|sip port 5060|rtp host PHONE and udp|tls host SERVER and tcp port 443|cert host SERVER and tcp port 443|dns port 53|ping icmp or icmp6|udp host SERVER and udp|ospf ip proto 89|bfd udp port 3784|bgp tcp port 179|arp arp|l2 ether broadcast or ether multicast|stp stp or ether dst 01:00:0c:cc:cc:cd|fhrp ip proto 112 or udp port 1985|ra icmp6|nd icmp6|dhcp udp port 67 or udp port 68|ntp udp port 123|any |snmp udp port 161|tun udp port 4789 or udp port 6081|grpc host SERVER and tcp port PORT|h2 host SERVER and tcp port PORT|quic host SERVER and udp port 443|kafka host SERVER and tcp port 9092|nfs host SERVER and tcp port 2049|ike host PEER and (udp port 500 or udp port 4500)|esp host PEER and (ip proto 50 or udp port 500 or udp port 4500)|modbus host DEVICE and tcp port 502|dnp3 host DEVICE and port 20000|s7 host DEVICE and tcp port 102|bacnet udp port 47808|ot host DEVICE|syslog port 514 or tcp port 601|ha |ssh host SERVER and tcp port 22|tftp host SERVER and udp|rpc host SERVER|tacacs host SERVER and tcp port 49|dce host SERVER and tcp|eapol ether proto 0x888e|lacp ether proto 0x8809|igmp igmp|dtp ether dst 01:00:0c:cc:cc:cc|neigh ether dst 01:00:0c:cc:cc:cc|capwap udp port 5246|eigrp ip proto 88|isis isis|enip host DEVICE and tcp port 44818|iec104 host DEVICE and tcp port 2404|opcua host DEVICE and tcp port 4840|pn ether proto 0x8892`
    .split('|')
    .map((x) => {
      const i = x.indexOf(' ');
      return [x.slice(0, i), x.slice(i + 1)];
    }),
);
// where one detection needs something else than its kind of traffic
const OWN = Object.fromEntries(
  `tcp-host host SERVER|tcp-rst-ttl host SERVER|mtu-icmp icmp or icmp6|mtu-hole host SERVER or icmp|icmp-filter icmp or icmp6|icmp-unreach icmp or icmp6|icmp-port icmp or icmp6|route-trace icmp or icmp6|route-redir icmp|route-loop |ip-frag |ip-ecn |ip-sum |apipa net 169.254.0.0/16 or udp port 67 or udp port 68|upd-fail host SERVER|dc-none host CLIENT|krb-skew host SERVER and (port 88 or udp port 123)|dsr-src host CLIENT|dsr-arp arp or host VIRTUAL|dsr-on host CLIENT|vlan-leak arp or (vlan and arp)|voip-loss host PHONE|quic-none host SERVER and port 443|udp-none host SERVER|ot-public |llmnr udp port 5355|wpad port 53 or udp port 5355|scan-port host SUSPECT|scan-host host SUSPECT|scan-flag host SUSPECT|syn-flood host SERVER and tcp|brute host SERVER and tcp|login-won host SERVER and tcp|lateral host SUSPECT|exfil host SUSPECT|isn-text host SUSPECT and tcp|ipid-text host SUSPECT|tcp-rsvd host SUSPECT and tcp|synful host ROUTER and tcp|beacon host SUSPECT|dns-doh host SUSPECT|web-hit host SERVER|rev-shell host SERVER|odd-up host SUSPECT|smb-out tcp port 445 or tcp port 139|mail-fan tcp port 25 or tcp port 465 or tcp port 587|miner host SUSPECT|far-calls |acct-odd port 88 or tcp port 445|admin-new tcp port 3389 or tcp port 5985 or tcp port 5986|stage-out host SUSPECT|peer-odd |host-risk |ntlm-relay host SUSPECT|desk-open host SERVER and tcp|svc-open host SERVER and tcp|clear-proto tcp port 21 or tcp port 23|bgp-md5 tcp port 179|dns-trunc host SERVER and port 53|clear-ldap tcp port 389|ntlm tcp port 445 or tcp port 80|tls-mix host SERVER and tcp|lb-probe host SERVER and tcp|smb1 tcp port 445 or tcp port 139`
    .split('|')
    .map((x) => {
      const i = x.indexOf(' ');
      return [x.slice(0, i), x.slice(i + 1)];
    }),
);
const SEGMENT = new Set('ospf eigrp isis bgp bfd fhrp'.split(' '));
const where = (s) =>
  s.id === 'dsr-on'
    ? 'Next to the balancer, on the side of the servers.'
    : s.step === 7
      ? 'Anywhere. It judges the file, not the network.'
      : s.cat === 'ot'
        ? 'On a mirror port (SPAN) of the industrial switch, with nothing installed on the equipment.'
        : SEGMENT.has(s.need)
          ? 'On the segment between the two routers, or on one of them.'
          : s.cat === 'voip'
            ? 'On the telephony server, or on a mirror port (SPAN) next to it or to the phone.'
            : s.step === 1
              ? 'On the host that has the problem, or on a mirror port (SPAN) in the same VLAN.'
              : s.step === 2
                ? 'On the client, or next to the DNS server.'
                : s.step === 6
                  ? 'On the host involved, or on a mirror port (SPAN) that sees all of its traffic.'
                  : s.step === 3
                    ? 'On the client and, if you can, on the server at the same time. Comparing the two files shows where the packets stop.'
                    : 'On the server, or on a mirror port (SPAN) next to it.';
const LOOSE = new Set(
  'dns ping udp arp l2 stp ra nd dhcp ntp any snmp tun bacnet syslog ha tftp eapol lacp igmp dtp neigh capwap pn ip v6 radius krb'.split(
    ' ',
  ),
); // no connection that opens
const when = (s) =>
  s.id === 'dsr-on'
    ? 'A few connections are enough.'
    : s.step === 7
      ? 'Any length.'
      : s.step === 6
        ? 'Capture for as long as you can. Behavior only shows with time.'
        : s.step === 2
          ? 'Start the capture and resolve the name again.'
          : SEGMENT.has(s.need)
            ? 'Start before the two sides try to become neighbors, and keep going for a minute or more. Routers try again slowly.'
            : s.cat === 'voip'
              ? 'Start the capture and make a call.'
              : s.id === 'esp-oneway'
                ? 'Start the capture and send traffic through the tunnel, for a minute or more.'
                : s.need === 'ike'
                  ? 'Start the capture and bring the tunnel up again.'
                  : s.step === 1 || LOOSE.has(s.need)
                    ? 'Start the capture, repeat what fails, and wait a few seconds before you stop.'
                    : s.step === 5
                      ? 'Start before the connection opens and repeat what fails.'
                      : 'Start before the connection opens, repeat what fails, and wait a few seconds before you stop.';
const HIDDEN = (s) =>
  /^(clear-|adcs-web|tls-|web-hit|rev-shell|smb-(ransom|admin)|lb-)/.test(s.id) ||
  (s.need !== 'http' && !/^(db|ldap|mail|mbox|amqp|mqtt|sip|kafka|smb|dce|opcua|nfs)$/.test(s.need))
    ? ''
    : s.need === 'http'
      ? 'In HTTPS it only sees the content with Boss Mode.'
      : 'When this traffic is encrypted, there is nothing to read and it stays quiet.';

// what Wireshark needs to be told, because the port or a preference does not say it
const DECODE = Object.fromEntries(
  [
    [
      'h2-rst h2-goaway h2-proto',
      ['-d', 'tcp.port==50051,http2'],
      'In Wireshark, first use Decode As, with TCP port 50051 as HTTP2.',
    ],
    [
      'voip-loss voip-oneway voip-jit',
      ['-d', 'udp.port==16000,rtp'],
      'In Wireshark, first use Decode As, with UDP port 16000 as RTP. In a capture that also has the SIP of the call, it is automatic.',
    ],
    [
      'ip-sum',
      ['-o', 'ip.check_checksum:TRUE'],
      'In Wireshark, first turn on "Validate the IPv4 checksum if possible", in the preferences of the IPv4 protocol.',
    ],
  ].flatMap(([l, a, t]) => l.split(' ').map((i) => [i, [a, t]])),
);

function source() {
  const out = [];
  const txt = rd('library/detections.txt');
  for (const b of txt
    .replace(/^#.*\n/gm, '')
    .trim()
    .split(/\n{2,}/)) {
    const [h, ...l] = b.split('\n');
    const [code, id] = h.split(' ');
    const o = { code, id };
    for (const x of l) {
      const i = x.indexOf(': ');
      o[x.slice(0, i)] = x.slice(i + 2);
    }
    out.push(o);
  }
  return out;
}
// the rules of the codes: one for each detection, never two, and the type is the one of the app
function rules(all) {
  const bad = [];
  const seen = new Set();
  const live = all.filter((d) => !d.retired);
  const T = Object.fromEntries(TYPES.map((t) => [t[0], t[1]]));
  for (const d of all) {
    if (!/^PT-[A-Z]{3}-\d{3}$/.test(d.code)) bad.push('bad code ' + d.code);
    if (seen.has(d.code)) bad.push('code used twice: ' + d.code);
    seen.add(d.code);
  }
  for (const d of live) {
    const s = Engine.SIG[d.id];
    if (!s) bad.push(d.code + ': ' + d.id + ' is not in src/sigs.js. If it left the app, add "retired: reason"');
    else if (T[s.cat] !== d.code.slice(3, 6)) bad.push(d.code + ': the type of ' + d.id + ' is ' + T[s.cat]);
    if (!d.how) bad.push(d.code + ': "how" is missing');
  }
  const ids = live.map((d) => d.id);
  for (const i of ids) if (ids.indexOf(i) !== ids.lastIndexOf(i)) bad.push(i + ' has two codes');
  for (const s of Engine.SIGS) {
    if (!ids.includes(s.id)) bad.push(s.id + ' has no code: add it to library/detections.txt');
  }
  for (const [, c] of TYPES) {
    const n = all.filter((d) => d.code.slice(3, 6) === c).map((d) => +d.code.slice(7));
    if (n.length !== Math.max(0, ...n)) {
      bad.push('type ' + c + ': a number is missing. A detection that leaves stays in the file as retired');
    }
  }
  return bad;
}

const pick = (r, id) => {
  const d = r.D.find((d) => d.sig === id);
  if (d) {
    const x = Engine.txt(d);
    return {
      ws: d.ws,
      t: x.t,
      w: x.w,
      c: x.c,
      x: x.x,
      sev: d.sev,
      basis: d.basis,
      shows: d.proof ? d.proof.i.slice(0, 6).map((i) => r.P.at(i).i) : [],
    };
  }
  const c = r.sigs.find((s) => s.id === id).caps[0];
  if (!c) return null;
  const s = I18N.sig(id);
  const f = (t) => I18N.fmt(t, c.p);
  return { ws: '', t: f(s.t), w: f(s.w), c: s.c.map(f), x: s.x.map(f), sev: 'info' };
};
const analyze = async (f) => Engine.analyze(await Engine.decode(new Uint8Array(zlib.gunzipSync(fs.readFileSync(f)))));

// the sample is the capture that the tests plant. index.txt keeps which packets the filter shows, so that writing the pages does not need tshark
async function samples(all) {
  fs.rmSync(S, { recursive: true, force: true });
  fs.mkdirSync(S, { recursive: true });
  const ix = [];
  const todo = all.filter((d) => !d.retired);
  const one = async (d) => {
    const x = fs.existsSync(path.join(R, 'tests/captures', d.id + '.pcapng')) ? '.pcapng' : '.pcap';
    const f = path.join(R, 'tests/captures', d.id + x);
    const z = path.join(S, d.code + x + '.gz');
    fs.writeFileSync(z, zlib.gzipSync(fs.readFileSync(f), { level: 9 }));
    const p = pick(await analyze(z), d.id);
    if (!p) throw new Error(d.code + ': the sample does not show ' + d.id);
    const n = p.ws
      ? (
          await sh(
            'tshark',
            [...(DECODE[d.id] || [[]])[0], '-r', f, '-Y', p.ws, '-T', 'fields', '-e', 'frame.number'],
            { maxBuffer: 1 << 26 },
          )
        ).stdout
          .split('\n')
          .filter(Boolean)
          .map(Number)
      : [];
    if (p.ws && !n.length) throw new Error(d.code + ': the filter shows no packet: ' + p.ws);
    ix.push(d.code + ' ' + n.length + ' ' + n.slice(0, 6).join(','));
  };
  await Promise.all(
    [0, 1, 2, 3].map(async () => {
      while (todo.length) await one(todo.shift());
    }),
  );
  fs.writeFileSync(path.join(S, 'index.txt'), ix.sort().join('\n') + '\n');
}

const end = (ip, p) => (p ? (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + p : ip);
async function build(all) {
  const acc = fs.existsSync(path.join(L, 'accuracy.json')) ? JSON.parse(rd('library/accuracy.json')).detections : {}; // written by tools/accuracy.js
  const near = new Set(
    [
      ...(rd('tests/plant.py') + rd('tests/plant_net.py')).matchAll(
        /near\(\s*'([^']+?)(?:--[^']*)?'|NEAR \+ '([^']+?)--/g,
      ),
    ].flatMap((m) => (m[1] || m[2]).split('+')),
  );
  const ABSENT = new Set(/ABSENT = new Set\(\s*'([^']+)'/.exec(rd('src/analyze.js'))[1].split(' '));
  const IX = new Map(
    rd('library/samples/index.txt')
      .trim()
      .split('\n')
      .map((l) => {
        const [c, n, f] = l.split(' ');
        return [c, [+n, f ? f.split(',').map(Number) : []]];
      }),
  );
  const out = [];
  for (const d of all) {
    if (d.retired) continue;
    const s = Engine.SIG[d.id];
    const g = I18N.sig(d.id);
    const f = 'samples/' + d.code + (fs.existsSync(path.join(S, d.code + '.pcapng.gz')) ? '.pcapng.gz' : '.pcap.gz');
    const r = await analyze(path.join(L, f));
    const p = pick(r, d.id);
    if (!p) throw new Error(d.code + ': the sample does not show ' + d.id);
    const [n, frames] = IX.get(d.code);
    const P = [];
    for (let i = 0; i < r.P.length; i++) {
      const k = r.P.at(i);
      if (!frames.includes(k.i)) continue;
      P.push([
        k.i,
        k.t.toFixed(3),
        end(k.src, k.sp),
        end(k.dst, k.dp),
        Engine.info(k).replace(/\s+/g, ' ').slice(0, 90),
      ]);
    }
    const b = OWN[d.id] ?? (s.step === 7 ? '' : BPF[s.need]);
    if (b === undefined) throw new Error('no capture filter for ' + s.need);
    const quiet = [
      ABSENT.has(d.id) &&
        'It depends on something that did not come. With only one direction in the capture, it stays quiet.',
      HIDDEN(s),
    ].filter(Boolean);
    out.push({
      code: d.code,
      type: d.code.slice(3, 6),
      id: d.id,
      name: g.n,
      finding_type: Engine.TYPES[s.type],
      level: LEVEL[s.sev],
      certainty: SURE[s.conf],
      needs: tr('n.' + s.need) || 'any traffic',
      looks: g.look,
      how: d.how,
      mitre: Engine.attack(d.id).map((t) => ({ id: t.id, name: t.name })),
      capture: {
        where: where(s),
        when: d.when || when(s),
        command: 'tcpdump -ni IFACE -s 0 -w sample.pcap' + (b ? " '" + b + "'" : ''),
      },
      sample: { file: f, packets: r.P.length, bytes: fs.statSync(path.join(L, f)).size },
      expect: {
        level: LEVEL[p.sev],
        title: p.t,
        text: p.w,
        filter: p.ws === 'frame' ? '' : p.ws,
        shown: p.ws === 'frame' ? 0 : n,
        decode: (DECODE[d.id] || [])[1] || '',
        packets: P,
        also: d.also || '',
        quiet,
        tested: near.has(d.id),
        basis: p.basis ? tr('bs.' + p.basis) : '',
        shows: p.shows || [],
      },
      ...(acc[d.id]
        ? {
            measured: {
              found: acc[d.id].planted,
              quiet: acc[d.id].near,
              outside: [acc[d.id].outside[0] + acc[d.id].real[0], acc[d.id].outside[1] + acc[d.id].real[1]],
              false: [acc[d.id].false.length, acc[d.id].quiet[1]],
            },
          }
        : {}),
      causes: p.c,
      steps: p.x,
    });
  }
  return {
    about:
      'Library of detections of PacketTriage. Generated by tools/library.js from library/detections.txt, the catalog of the app and the samples.',
    types: TYPES.map(([, code, name, about]) => ({
      code,
      name,
      about,
      count: out.filter((d) => d.type === code).length,
    })),
    detections: out,
  };
}

/* ---- pages ---- */
const md = (s) =>
  s
    .split(/(`[^`]*`)/)
    .map((x, i) => (i % 2 ? x : x.replace(/([<>*_|[\]])/g, '\\$1')))
    .join('');
const size = (n) => (n < 1e3 ? n + ' B' : (n / 1e3).toFixed(n < 1e4 ? 1 : 0) + ' kB');
const nf = (n) => n.toLocaleString('en-US');
const many = (n, a, b = a + 's') => nf(n) + ' ' + (n === 1 ? a : b);
const KEY = Object.fromEntries(Object.entries(Engine.TYPES).map(([k, v]) => [v, k]));
const KIND = (v) => tr('ty.' + KEY[v]);
const CERT = {
  Certain: 'the fact is written in the packets',
  Likely: 'it fits what the packets show',
  Clue: 'it needs to be confirmed',
};
function entry(d) {
  const e = d.expect;
  const L = [
    `<a id="${d.code.toLowerCase()}"></a>`,
    '',
    `### ${d.code} · ${md(d.name)}`,
    '',
    `\`${d.id}\` · Type of finding: **${KIND(d.finding_type)}** · Severity: **${d.level}** · Confidence Level: **${d.certainty}** · Traffic needed: ${md(d.needs)}${d.mitre.map((t) => ` · [${t.id}](https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/) ${md(t.name)}`).join('')}`,
    '',
    `**Looks for.** ${md(d.looks)}.`,
    '',
    `**How it works.** ${md(d.how)}`,
    '',
    `**Sampling.** Download [${path.basename(d.sample.file)}](${d.sample.file}?raw=true) (${many(d.sample.packets, 'packet')}, ${size(d.sample.bytes)}) and open it in PacketTriage or Wireshark. To make your own: ${md(d.capture.where[0].toLowerCase() + d.capture.where.slice(1))} ${md(d.capture.when)}`,
    '',
    '```bash',
    d.capture.command,
    '```',
    '',
    '**What to expect.** With the sample, PacketTriage says:',
    '',
    `> **${md(e.title)}** ${md(e.text)}`,
    '',
  ];
  if (e.packets.length) {
    const w = (k) => Math.max(...e.packets.map((p) => String(p[k]).length));
    const W = [0, 1, 2, 3].map(w);
    if (e.decode) L.push(md(e.decode), '');
    L.push(
      `${e.decode ? 'Then' : 'In Wireshark'}, this filter shows ${many(e.shown, 'packet')}${e.shown > e.packets.length ? `. The first ${e.packets.length}` : ''}:`,
      '',
      '```text',
      e.filter,
      '',
      ...e.packets.map((p) =>
        `${String(p[0]).padStart(W[0])}  ${p[1].padStart(W[1])}  ${p[2].padEnd(W[2])}  >  ${p[3].padEnd(W[3])}  ${p[4]}`.trimEnd(),
      ),
      '```',
      '',
    );
  }
  const n = [];
  if (e.level !== d.level) n.push(`What this sample shows changes the severity from ${d.level} to **${e.level}**.`);
  if (e.also) n.push('**It can also be:** ' + md(e.also));
  for (const q of e.quiet) n.push(md(q));
  if (e.basis) {
    n.push(
      `It rests on something **${e.basis.toLowerCase()}**${e.shows.length ? `: packet${e.shows.length > 1 ? 's' : ''} ${e.shows.join(', ')}${e.shows.length === 6 ? ' and others' : ''} of the sample` : ''}.`,
    );
  }
  if (d.measured) {
    const m = d.measured;
    const of = (x) => x[0] + ' of ' + x[1];
    n.push(
      `Measured: found in ${of(m.found)} planted ${m.found[1] === 1 ? 'capture' : 'captures'}${m.quiet[1] ? `, quiet in ${of(m.quiet)} healthy look-alikes` : ''}${m.outside[1] ? `, found in ${of(m.outside)} independent or real captures that have it` : ', and never tried outside the captures made for it'}. False alarms: ${of(m.false)}. [What this means](ACCURACY.md).`,
    );
  }
  if (n.length) L.push(...n.map((x) => '- ' + x), '');
  L.push(
    '**Usual causes**',
    '',
    ...d.causes.map((x) => '- ' + md(x)),
    '',
    '**What to do**',
    '',
    ...d.steps.map((x, i) => i + 1 + '. ' + md(x)),
    '',
  );
  return L.join('\n');
}
const AUTO =
  '<!-- Generated by tools/library.js. Change library/detections.txt or the catalog of the app, not this page. -->\n\n';
function pages(J) {
  const F = {
    'library.json':
      '{"about":' +
      JSON.stringify(J.about) +
      ',\n"types":[\n' +
      J.types.map((t) => JSON.stringify(t)).join(',\n') +
      '\n],\n"detections":[\n' +
      J.detections.map((d) => JSON.stringify(d)).join(',\n') +
      '\n]}\n',
  };
  for (const t of J.types) {
    const l = J.detections.filter((d) => d.type === t.code);
    F[t.code + '.md'] =
      AUTO +
      `# ${t.code} · ${t.name}\n\n${t.about} ${many(l.length, 'detection')}. [Back to the library](README.md)\n\n| Code | Detection | Looks for | Type of finding | Severity | Confidence Level |\n|---|---|---|---|---|---|\n` +
      l
        .map(
          (d) =>
            `| [${d.code}](#${d.code.toLowerCase()}) | ${md(d.name)} | ${md(d.looks)} | ${KIND(d.finding_type)} | ${d.level} | ${d.certainty} |`,
        )
        .join('\n') +
      '\n\n---\n\n' +
      l.map(entry).join('\n---\n\n');
  }
  const x = J.detections[0];
  F['README.md'] =
    AUTO +
    `# Library of detections

Everything PacketTriage knows how to find: ${J.detections.length} detections of ${J.types.length} types. Each one has a permanent code, how it works, a sample to try and what to expect. The same library is on the site, with search: [packettriage.com/library.html](https://packettriage.com/library.html).

It follows the main branch, which is what runs on [the site](https://packettriage.com/app/). A release can have fewer detections.

## Types

| Type | Name | Detections | What it covers |
|---|---|---:|---|
${J.types.map((t) => `| [**${t.code}**](${t.code}.md) | [${t.name}](${t.code}.md) | ${t.count} | ${t.about} |`).join('\n')}

## How to read a code

\`${x.code}\` is PacketTriage, the type \`${x.type}\` (${J.types[0].name}) and the number \`${x.code.slice(7)}\` inside the type. **A code never changes and is never used again**, so you can write it in a ticket, in a report or in a runbook. The id beside it, such as \`${x.id}\`, is the name of the same detection in the source code, in the command line and in the JSON of the reports.

| Severity | What it says |
|---|---|
| **Broken** | Something does not work, or a serious sign of attack |
| **Attention** | It works badly, or deserves a look |
| **Note** | Good to know. Alone, it is not a problem |

| Type of finding | What it says | Detections |
|---|---|---:|
${Object.keys(KEY)
  .map(
    (v) =>
      `| **${KIND(v)}** | ${tr('ty.' + KEY[v] + '.d')} | ${J.detections.filter((d) => d.finding_type === v).length} |`,
  )
  .join('\n')}

The type does not depend on the severity. A suspicious behavior is not something broken, and a limitation of the evidence is not a fault of the network.

| Confidence Level | What it says |
|---|---|
${Object.entries(CERT)
  .map(([k, v]) => `| **${k}** | ${v[0].toUpperCase() + v.slice(1)} |`)
  .join('\n')}

These are the starting points. The evidence of each capture can raise or lower both, and the app shows why.

[How often it is right](ACCURACY.md) has what was measured for each detection: hits, misses and false alarms.

## How sampling works

**Try the sample.** Each detection has a small capture with the fault planted in it. All of them are synthetic: nothing was captured on a real network, and the addresses are private or reserved for documentation, except the public DNS 8.8.8.8 in one of them. Drop the \`.pcap.gz\` on [the app](https://packettriage.com/app/), or open it in Wireshark, and compare with *What to expect*.

**Make your own.** Each detection brings the command, the best place to capture and for how long. Change \`IFACE\` to your interface, and the words in capitals to your addresses.

1. **Capture at the right place.** A reply that did not pass there does not prove that it does not exist.
2. **Start before the problem.** The opening of the connection says a lot, and it only happens once.
3. **Save whole packets** (\`-s 0\`). Without the content, many detections have nothing to read.
4. **Filter only by address or port.** A narrow filter removes the ICMP and the DNS that would explain the fault. When in doubt, capture everything for a shorter time.
5. **On a port with VLAN tags**, use \`vlan and (…)\` around the filter.
6. **For long captures**, add \`-C 200 -W 20\`: twenty files of 200 MB, and the oldest is replaced.

A capture holds real content. Get permission first, and keep it as you would keep a password.

## General rules

- **Only what is in the packets.** What appears only in a log or inside the equipment does not become a detection.
- **One direction.** When most conversations show only one side, the detections that depend on a missing reply stay quiet.
- **The end of the file.** A request made in the last seconds is not counted as unanswered.
- **Copies.** Packets that the capture recorded twice are not counted as loss.
- **Encryption.** What is inside TLS or QUIC needs your keys, in [Boss Mode](../docs/boss-mode.md).
- **One fault, one finding.** Many failed connections of a scan are one scan, and not hundreds of closed ports.
- **Signs of attack are behaviors.** Backup, monitoring and administrators can look the same. Read *It can also be* before you accuse anybody.

## How the library is maintained

\`detections.txt\` is the source. The pages, \`library.json\` and the site come from it, from the texts of the app and from the samples. To add or change a detection, see [Add a signature](../CONTRIBUTING.md#add-a-signature). The tests fail when a detection has no code, when a code is repeated or changes type, when a sample stops showing its fault, or when a page is out of date.
`;
  return F;
}

async function main(a) {
  const all = source();
  const bad = rules(all);
  if (bad.length) {
    console.error(bad.join('\n'));
    return 1;
  }
  if (a === '--samples') await samples(all);
  const J = await build(all);
  const F = pages(J);
  let old = 0;
  for (const [f, t] of Object.entries(F)) {
    const p = path.join(L, f);
    if (a === '--check') {
      if (!fs.existsSync(p) || fs.readFileSync(p, 'utf8') !== t) {
        console.error('out of date: library/' + f + '. Run node tools/library.js');
        old++;
      }
    } else fs.writeFileSync(p, t);
  }
  // the table of the main page says the same numbers
  const readme = rd('docs/what-it-finds.md');
  for (const t of J.types) {
    if (!readme.includes(`| **[${t.name}](../library/${t.code}.md)** | ${t.count} |`)) {
      console.error(
        `docs/what-it-finds.md: the line of ${t.name} should start with | **[${t.name}](../library/${t.code}.md)** | ${t.count} |`,
      );
      old++;
    }
  }
  console.log(
    `library: ${J.detections.length} detections, ${J.types.length} types${a === '--check' ? (old ? '' : ', all up to date') : ', written'}`,
  );
  return old ? 1 : 0;
}
main(process.argv[2]).then(
  (c) => process.exit(c),
  (e) => {
    console.error(e);
    process.exit(1);
  },
);
