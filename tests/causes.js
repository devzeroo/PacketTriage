// node tests/causes.js  (after python3 tests/plant.py)
// The root cause, explained: why one cause was chosen, what speaks against it, what is missing, and why the others lost. Nothing here may change which cause is chosen.
const fs = require('fs');
const path = require('path');
const { I18N, Engine, open, part } = require('./load.js');
let bad = 0;
let n = 0;
const ok = (c, m) => {
  n++;
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const Report = part('report.js', 'Report', { I18N, Engine, Pdf: { blocks: () => [] } });
// a case made by hand: conversations [client, server, more], and findings [signature, first moment, conversations, values, more]
const make = (cv, fs, o = {}) => {
  const C = cv.map(([a, b, m], id) => ({
    id,
    proto: 'TCP',
    a,
    b,
    port: 80,
    t0: 0,
    t1: 100,
    pk: { length: 9 },
    nrep: 4,
    st: 'ok',
    bytes: 100,
    ...m,
  }));
  const D = fs.map(([sig, on, l, p = {}, m], id) => ({
    id,
    sig,
    sev: 'warn',
    conf: 'c2',
    t: on,
    on,
    n: 1,
    convs: new Set(l),
    p: { ip: C[l[0]].b, clients: [C[l[0]].a], ...p },
    ...m,
  }));
  const r = Engine.rca({ C, D, stats: { n: 9 }, lost: 0, cap: {}, caps: [], rich: new Set(C), point: 'unk', ...o });
  return {
    D,
    rca: r,
    h: (b) => r.hypotheses.list.find((h) => h.b === b),
    codes: (b, k) => (r.hypotheses.list.find((h) => h.b === b)[k] || []).map((v) => v[0]).join(),
    alt: (b) =>
      r.hypotheses.list
        .find((h) => h.b === b)
        .alt.map((a) => a.a + ' ' + a.st + ' ' + a.why[0])
        .join(),
  };
};
const A = '10.0.0.5';
const A2 = '10.0.0.6';
const S = '10.1.0.9';
const DB = '10.2.0.3';
const one = [[A, S]];

(async () => {
  // 1. the network and the server: the numbers decide, and a number that is missing says nothing
  let r = make(one, [
    ['rtt-high', 1, [0], { rtt: 0.3 }],
    ['app-slow', 2, [0], { max: 5 }],
  ]);
  ok(
    !r.rca.links.length && r.h(1).a === null && r.alt(1) === '0 contradicted ry.rtt',
    'a round trip of 300 ms does not explain 5 s: ' + r.alt(1),
  );
  r = make(one, [
    ['rtt-high', 1, [0], { rtt: 0.6 }],
    ['app-slow', 2, [0], { max: 1.1 }],
  ]);
  ok(
    r.h(1).a === 0 && r.h(1).st === 'supported' && r.codes(1, 'up').includes('hy.rtt'),
    '600 ms of 1.1 s does: ' + r.codes(1, 'up'),
  );
  const held = (rto, zw = 0) => [[A, S, { maxTh: 6, inTh: { rto, zw } }]]; // what was measured inside the longest wait of the conversation
  r = make(held(0.05), [
    ['tcp-loss', 1, [0], { rtw: 9 }],
    ['app-slow', 2, [0], { max: 6 }],
  ]);
  ok(
    r.h(1).st === 'plausible' && r.codes(1, 'dn') === 'hy.rton',
    'a loss that held 50 ms weakens the link: ' + r.codes(1, 'dn'),
  );
  r = make(held(4), [
    ['tcp-loss', 1, [0], { rtw: 4 }],
    ['app-slow', 2, [0], { max: 6 }],
  ]);
  ok(r.h(1).st === 'supported' && r.codes(1, 'up').includes('hy.rto'), 'one that held 4 s supports it');
  r = make(one, [
    ['tcp-loss', 1, [0], { rtw: 0 }],
    ['app-slow', 2, [0], { max: 6 }],
  ]);
  ok(!/rto/.test(r.codes(1, 'up') + r.codes(1, 'dn')), 'a wait that was not measured is not a zero');
  r = make(held(0, 0.1), [
    ['tcp-zero', 1, [0], { dur: 9 }],
    ['app-slow', 2, [0], { max: 6 }],
  ]);
  ok(r.codes(1, 'dn') === 'hy.zwn', 'the full receiver as well');

  // 2. two causes with the same strength: the page says so, and says how to tell them apart
  r = make(
    [
      [S, DB],
      [S, '10.2.0.4'],
      [A, S],
    ],
    [
      ['tcp-timeout', 1, [0]],
      ['tcp-refused', 2, [1]],
      ['http-500', 5, [2]],
    ],
  );
  ok(
    r.h(2).a === 0 && r.h(2).tie === 1 && r.h(2).st === 'undetermined' && r.alt(2) === '1 undetermined ry.tie',
    'a tie: ' + JSON.stringify(r.h(2)),
  );
  ok(r.h(2).alt[0].tell[0] === 'dt.fix', 'with a test');
  r = make(
    [
      [S, DB],
      [S, '10.2.0.53'],
      [A, S],
    ],
    [
      ['tcp-timeout', 1, [0]],
      ['dns-none', 1, [1]],
      ['http-500', 5, [2]],
    ],
  );
  ok(
    r.h(2).alt[0].why[0] === 'ry.tie0' && r.h(2).alt[0].tell[0] === 'dt.dns',
    'DNS or the network: open it by the address',
  );
  r = make(one, [
    ['tcp-loss', 1, [0], { rtw: 4 }],
    ['tcp-backlog', 1.5, [0]],
    ['app-slow', 2, [0], { max: 6 }],
  ]);
  ok(r.h(2).alt[0].tell[0] === 'dt.net', 'the path or the server: ACK and reply');

  // 3. why the others lost
  r = make(
    [
      [A, S],
      [A2, S],
    ],
    [
      ['mtu-hole', 1, [0]],
      ['tls-hs', 3, [0]],
      ['tcp-loss', 4, [1]],
      ['app-slow', 6, [1], { max: 3 }],
    ],
  );
  ok(r.h(3).a === 2, 'two clients of the same server do not mix: ' + r.h(3).a);
  r = make(
    [
      [A, S],
      [A2, S],
    ],
    [
      ['tcp-loss', 1, [0], { rtw: 4 }],
      ['tcp-loss', 0.5, [1], { rtw: 4 }],
      ['app-slow', 6, [0], { max: 6 }],
    ],
  );
  ok(r.h(2).a === 0 && r.alt(2) === '1 plausible ry.conv', 'the same server, other conversations: ' + r.alt(2));
  r = make(one, [
    ['tcp-loss', 50, [0]],
    ['app-slow', 10, [0], { max: 6 }],
  ]);
  ok(r.codes(1, 'dn') === 'rc.after' && r.h(1).st === 'plausible', 'seen after the effect');
  r = make(
    [
      [A, S, { t1: 20 }],
      [A2, S, { t0: 60 }],
    ],
    [
      ['app-slow', 10, [0], { max: 6 }],
      ['tcp-loss', 60, [1]],
    ],
  );
  ok(
    !r.rca.links.length && r.alt(0) === '1 contradicted ry.late',
    'it started after the effect had ended: ' + r.alt(0),
  );
  r = make(one, [
    ['mtu-icmp', 1, [0]],
    ['mtu-hole', 2, [0]],
    ['tls-mute', 3, [0]],
  ]);
  ok(r.h(2).a === 0 && r.alt(2).endsWith('ry.same'), 'a middle step is not another explanation: ' + r.alt(2));
  r = make(one, [
    ['bgp-flap', 1, [0]],
    ['bgp', 2, [0]],
    ['route-change', 3, [0]],
  ]);
  ok(
    r.rca.hypotheses.list.every((h) => h.a !== h.b),
    'no problem explains itself',
  );
  r = make(one, [
    ['l2-storm', 1, [0]],
    ['app-slow', 2, [0], { max: 3 }],
  ]);
  ok(r.h(1).k === 'association' && r.h(1).st === 'undetermined', 'only the time in common decides nothing');
  r = make(one, [
    ['exe-http', 1, [0]],
    ['beacon', 5, [0]],
  ]);
  ok(r.h(1).k === 'sequence' && r.h(1).st === 'plausible', 'a step after another is never a supported cause');
  r = make(
    [
      [A, S],
      [A, S],
      [A, S],
      [A, S],
      [A, S],
    ],
    [
      ['tcp-loss', 1, [0]],
      ['app-slow', 2, [0, 1, 2, 3, 4], { max: 3 }],
    ],
  );
  ok(r.codes(1, 'dn') === 'hy.few' && r.h(1).dn[0][1].n === 4, 'four of five without the cause');
  r = make(
    [
      [A, S],
      [A, S],
    ],
    [
      ['tcp-loss', 1, [0, 1]],
      ['app-slow', 2, [0, 1], { max: 3 }],
    ],
  );
  ok(r.codes(1, 'up') === 'hy.all,rc.host,rc.before', 'the same fact is not counted twice: ' + r.codes(1, 'up'));

  // 4. what the capture could not show limits the conclusion, and refutes nothing
  const F = [
    ['tcp-loss', 1, [0], { rtw: 4 }],
    ['app-slow', 2, [0], { max: 6 }],
  ];
  for (const [o, k] of [
    [{ lost: 9 }, 'hy.lost'],
    [{ caps: [{ sig: 'cap-clock-jump', p: {} }] }, 'hy.clock'],
    [{ cap: { cut: 1 } }, 'hy.cut'],
  ]) {
    const x = make(one, F, o);
    ok(x.h(1).a === 0 && x.h(1).st === 'plausible' && x.codes(1, 'miss') === k, k + ': ' + x.codes(1, 'miss'));
    if (k === 'hy.clock') ok(!x.codes(1, 'up').includes('rc.before'), 'the order is no evidence with a bad clock');
  }
  r = make([[A, S, { nrep: 9 }]], F);
  ok(r.codes(1, 'miss') === 'hy.lone' && r.h(1).st === 'plausible', 'one side only');
  r = make(one, [['tcp-loss', 1, [0], { rtw: 4 }, { conf: 'c1' }], F[1]]);
  ok(r.codes(1, 'miss') === 'hy.weak', 'the cause is a clue');

  // 5. where to capture next, from where this capture seems to be
  const at = (s, o) =>
    make(
      one,
      [
        [s, 1, [0]],
        [
          {
            'tcp-timeout': 'lb-probe',
            'tcp-loss': 'tcp-ooo',
            'tls-exp': 'tls-cert',
            'app-slow': 'http-gw',
            'l2-storm': 'tcp-loss',
            'exe-http': 'beacon',
            'tcp-refused': 'lb-probe',
          }[s],
          2,
          [0],
        ],
      ],
      o,
    ).rca.hypotheses.roots[0].next;
  for (const [s, k, o] of [
    ['tcp-timeout', 'cn.both'],
    ['tcp-timeout', 'cn.server', { point: 'client' }],
    ['tcp-loss', 'cn.client', { point: 'server' }],
    ['tls-exp', 'cn.none'],
    ['app-slow', 'cn.back'],
    ['l2-storm', 'cn.seg'],
    ['exe-http', 'cn.attack'],
    ['tcp-refused', 'cn.rst'],
  ]) {
    ok(at(s, o)[0] === k, s + ': ' + at(s, o)[0]);
  }
  ok(
    at('tcp-loss', { point: 'server' })[1].x === A && at('exe-http')[1].x === A && at('app-slow')[1].x === S,
    'with the right machine',
  );
  const v6 = make(
    [['2001:db8::5', '2001:db8::9']],
    [
      ['app-slow', 1, [0], { max: 3 }],
      ['http-gw', 2, [0]],
    ],
  );
  ok(v6.rca.hypotheses.roots[0].next[1].x === '2001:db8::9', 'IPv6');

  // 6. thousands of findings: in time, with few alternatives each, and a count of the rest
  {
    let z = 7;
    const rnd = (k) => {
      z = (z * 1103515245 + 12345) & 0x7fffffff;
      return z % k;
    };
    const S6 = [
      'tcp-loss',
      'app-slow',
      'rtt-high',
      'tcp-timeout',
      'http-gw',
      'http-503',
      'dns-slow',
      'tcp-refused',
      'tcp-reset',
      'rst-why',
      'scan-host',
      'app-none',
    ];
    const cv = Array.from({ length: 8000 }, () => [A, '10.1.0.' + rnd(9)]);
    const fd = Array.from({ length: 4000 }, () => [
      S6[rnd(12)],
      rnd(100),
      [rnd(8000), rnd(8000)],
      { rtt: rnd(9) / 10, max: rnd(30) / 10 },
    ]);
    const t = performance.now();
    r = make(cv, fd);
    const ms = performance.now() - t;
    ok(ms < 6000, '4,000 findings in ' + Math.round(ms) + ' ms');
    ok(
      r.rca.links.length > 500 &&
        r.rca.hypotheses.list.every((h) => h.alt.length <= 5) &&
        r.rca.hypotheses.list.some((h) => h.more),
      'few alternatives and the count of the others',
    );
  }

  // 7. in every planted capture and example: one explanation for each link, about the same cause; nothing ruled out is chosen; texts in three languages; the same after a trip between threads
  const BAD = /undefined|NaN|\[object|\{\w+[}:#?]|(^|[ :(])(hy|ry|dt|cn|rc)\.[a-z]/;
  const ST = ['supported', 'plausible', 'undetermined'];
  const T = (r, l) => {
    I18N.lang = l;
    const h = Report.causes(r, I18N.ms);
    const j = JSON.stringify(Report.causesJson(r));
    I18N.lang = 'en';
    return [h, j];
  };
  const seen = new Set();
  for (const d of ['captures', 'near', '../examples']) {
    for (const f of fs.readdirSync(path.join(__dirname, d)).filter((f) => /\.pcap/.test(f))) {
      const r = await open(path.join(__dirname, d, f));
      const X = r.rca;
      const H = X.hypotheses;
      const L = H.list.filter((h) => h.a !== null);
      let e = '';
      if (L.length !== X.links.length || !X.links.every((l) => L.some((h) => h.b === l.b && h.a === l.a))) {
        e += ' links';
      }
      if (H.roots.map((r) => r.root).join() !== X.trees.map((t) => t.root).join()) e += ' roots';
      if (
        !L.every(
          (h) =>
            ST.includes(h.st) &&
            h.alt.every((a) => a.a !== h.a) &&
            (h.st !== 'supported' || (!h.dn.length && !h.miss.length)),
        )
      ) {
        e += ' state';
      }
      if (!H.list.every((h) => h.a !== null || h.alt.every((a) => a.st === 'contradicted'))) e += ' ruled';
      if (JSON.stringify(structuredClone(H)) !== JSON.stringify(H)) e += ' clone';
      for (const l of ['en', 'pt', 'es']) {
        const [h, j] = T(r, l);
        if (
          BAD.test(h.replace(/<[^>]+>/g, ' ')) ||
          BAD.test(j.replace(/"(code|schema)":"[^"]+"/g, '')) ||
          (X.links.length && !h)
        ) {
          e += ' text ' + l;
        }
      }
      for (const h of L) seen.add(h.st);
      if (e) ok(false, d + '/' + f + e);
    }
  }
  ok(seen.size === 3, 'the three states: ' + [...seen]);

  // 8. the example of a change that went wrong: the other candidate is in the report, with the reason and the test
  {
    const r = await open(path.join(__dirname, '..', 'examples', 'after-change.pcap'));
    const [h] = T(r, 'en');
    const j = Report.causesJson(r);
    ok(
      /were not open while the server used that service/.test(h) &&
        /fix the first one/.test(h) &&
        /Where to capture next/.test(h),
      'report',
    );
    ok(
      j.schema === 'packettriage-causes/1' &&
        j.effects.filter((e) => e.status === 'supported').length === 4 &&
        j.effects.every((e) => e.cause_signature),
      'data',
    );
    const c = JSON.parse(Report.captureJson(r, {}));
    ok(c.root_cause_hypotheses.effects.length === j.effects.length, 'and the command line has it');
  }
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})();
