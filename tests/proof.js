// node tests/proof.js  (after python3 tests/plant.py)
// Every finding points at the packets that show it. Each planted fault is checked twice: here, and against the filter of the finding in tshark, when it is installed.
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const { Engine, open } = require('./load.js');
const { nameOf } = require('./edges.js');
let bad = 0;
let n = 0;
const ok = (c, m) => {
  n++;
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const dir = path.join(__dirname, 'captures');
const KIND = new Set(['fact', 'set', 'nothing', 'start']);
const BASIS = new Set(['seen', 'deduced', 'open']);
// what tshark needs to read a port that is not the usual one
const DECODE = Object.fromEntries(
  [
    ['h2-rst h2-goaway h2-proto', ['-d', 'tcp.port==50051,http2']],
    ['voip-loss voip-oneway voip-jit', ['-d', 'udp.port==16000,rtp']],
    ['ip-sum', ['-o', 'ip.check_checksum:TRUE']],
  ].flatMap(([l, a]) => l.split(' ').map((i) => [i, a])),
);
/* Here the packets say more than the filter: the question and the answer, the start and the end. The filter shows one of the two, or tshark marks the message at
   its last piece, and the app at the first. At least one packet has to be in both, unless it says "apart" */
const WIDER = new Set(
  'adcs-web winrm-ps app-empty dns-edns dns-slow greet-slow tacacs-drop tcp-backlog tcp-reuse tcp-synretry'.split(' '),
);
const APART = {
  'smb-ransom--just-above-eight-folders':
    'the filter shows the requests, and the proof is the answer that says the file was created',
  'greet-slow--it-never-comes':
    'the filter shows who got tired of waiting, and the proof is the connection that was open',
  'http-cut': 'tshark does not mark a reply that never ends',
  'opcua-none': 'the filter shows the opening, and the proof is the first message in the clear',
  'rtt-high': 'tshark writes the time on the packets after the opening',
  'tls-exp': 'the certificate ends in another packet',
  'tls-soon': 'the certificate ends in another packet',
};
const sh = (a) => new Promise((y, no) => execFile('tshark', a, { maxBuffer: 1 << 26 }, (e, o) => (e ? no(e) : y(o))));
(async () => {
  const all = fs.readdirSync(dir).sort();
  const shark = await sh(['--version']).then(
    () => 1,
    () => 0,
  );
  let compared = 0;
  const one = async (f) => {
    const id = nameOf(f.replace('.pcapng', '.pcap'));
    const r = await open(path.join(dir, f));
    for (const d of r.D) {
      const p = d.proof;
      ok(p && KIND.has(p.k) && BASIS.has(d.basis), `${f}: ${d.sig} says nothing about its evidence`);
      if (!p) continue;
      ok(
        p.i.length &&
          p.i.length <= 300 &&
          p.n >= p.i.length &&
          new Set(p.i).size === p.i.length &&
          p.i.every((i) => Number.isInteger(i) && i >= 0 && i < r.P.length),
        `${f}: ${d.sig} points at packets that do not exist`,
      );
      ok(p.k !== 'start', `${f}: ${d.sig} does not say which packets show it`);
      ok(
        !d.convs.size ||
          d.sig === 'host-risk' ||
          p.i.every((i) => d.convs.has(r.P.at(i).c)) ||
          /^(fw-id|tcp-conflict|route-loop|l2-loop|dhcp-rogue|nd-dup|bgp-wd)$/.test(d.sig),
        `${f}: ${d.sig} points at a conversation that is not of the finding`,
      );
      ok(
        d.basis !== 'seen' ||
          (Engine.SIG[d.sig].conf === 3 &&
            p.k !== 'nothing' &&
            !d.dn.some((x) => /^k\.(oneway|lost|dmg|clash)$/.test(x[0]))),
        `${f}: ${d.sig} is not something seen`,
      );
    }
    const d = r.D.find((d) => d.sig === id);
    if (!d || !shark) return;
    compared++;
    const got = new Set(
      (await sh([...(DECODE[id] || []), '-r', path.join(dir, f), '-Y', d.ws, '-T', 'fields', '-e', 'frame.number']))
        .split('\n')
        .filter(Boolean)
        .map(Number),
    );
    const e = d.proof.i.map((i) => r.P.at(i).i);
    const both = e.filter((i) => got.has(i)).length;
    ok(
      APART[id] || APART[f.replace(/\.pcap(ng)?$/, '')] || (WIDER.has(id) ? both > 0 : both === e.length),
      `${f}: the filter does not show the packets of the finding: ${e.filter((i) => !got.has(i)).slice(0, 8)} against ${[...got].slice(0, 8)}, with ${d.ws}`,
    );
  };
  const L = [...all];
  await Promise.all(
    [0, 1, 2, 3].map(async () => {
      let f;
      while ((f = L.shift())) await one(f);
    }),
  );
  // the same fault, in a capture that cannot tell: one direction only, or with pieces missing
  const pc = require('./pcap.js');
  const read = (f) => new Uint8Array(fs.readFileSync(path.join(dir, f)));
  const D = async (P, sig) => Engine.analyze(await Engine.decode(P)).D.find((d) => d.sig === sig);
  {
    const b = await D(read('udp-none.pcap'), 'udp-none');
    ok(b.basis === 'deduced' && b.proof.k === 'nothing', 'a question with no answer is deduced, in a good capture');
  }
  {
    // the same SYN with no answer, next to a mirror that loses packets
    const A = pc.packets(Buffer.from(read('tcp-timeout.pcap')));
    const B = pc.packets(Buffer.from(read('cap-lost.pcap')));
    const t0 = A.a[0].t - B.a[0].t;
    const b = await D(
      new Uint8Array(
        pc.write(
          A.h,
          [...A.a, ...B.a.map((x) => ({ ...x, t: x.t + t0 }))].sort((x, y) => x.t - y.t),
        ),
      ),
      'tcp-timeout',
    );
    ok(
      b && b.basis === 'open' && b.dn.some((x) => x[0] === 'k.lost'),
      'with lost packets, a missing answer cannot be told: ' + (b && b.basis),
    );
  }
  {
    // the packets of a finding, in a capture cut in two files, keep the number they have in their file
    const f = new Uint8Array(fs.readFileSync(path.join(dir, 'http-500.pcap')));
    const r = Engine.analyze(await Engine.decode(f));
    const d = r.D.find((d) => d.sig === 'http-500');
    ok(d.basis === 'seen' && Engine.refOf(r.cap, r.P, d.proof.i[0]).no === 5, 'the reply 500 is packet 5');
  }
  {
    // rules written by the person
    const r = await open(path.join(dir, 'http-500.pcap'));
    const R = Engine.readRules(JSON.stringify([{ name: 'x', when: { field: 'port', value: 80 } }]));
    Engine.runRules(r, R.rules);
    const d = r.D.find((d) => d.rule);
    ok(d && d.basis === 'seen' && d.proof.i.length === d.convs.size, 'a rule points at the conversations that match');
  }
  console.log(
    `${all.length} planted captures, ${shark ? compared + ' findings compared with tshark' : 'tshark is not installed, so the filters were not compared'}: ${n - bad} of ${n} checks passed`,
  );
  process.exit(bad ? 1 : 0);
})();
