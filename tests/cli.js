// node tests/cli.js  (after python3 build.py)
// The command line, run as a person would: what it prints, what it writes and how it ends.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { open, Engine } = require('./load.js');
let bad = 0;
let n = 0;
const ok = (c, m) => {
  n++;
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const CLI = path.join(__dirname, '..', 'dist', 'cli', 'packettriage.js');
const D = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-cli-'));
const out = (f) => path.join(D, f);
const ex = (f) => path.join(__dirname, '..', 'examples', f + '.pcap');
const run = (args, stdin) =>
  new Promise((r) => {
    const p = spawn(process.execPath, [CLI, ...args]);
    const o = [];
    let e = '';
    p.stdout.on('data', (c) => o.push(c));
    p.stderr.on('data', (c) => (e += c));
    p.on('close', (code) => r({ code, out: Buffer.concat(o).toString(), err: e }));
    if (stdin) p.stdin.write(stdin);
    p.stdin.on('error', () => {});
    p.stdin.end();
  });
const all = async (L) => {
  const q = [...L];
  const w = async () => {
    while (q.length) await q.shift()();
  };
  await Promise.all(Array.from({ length: Math.min(4, os.cpus().length) }, w));
};
(async () => {
  const O = ex('office-incident');
  const B = ex('before-change');
  const A = ex('after-change');
  const page = await open(O);
  await run(['baseline', B, '-o', out('b.json')]);
  fs.writeFileSync(out('crit.json'), (await run(['validate', '--print-criteria'])).out);
  fs.writeFileSync(
    out('rules.json'),
    JSON.stringify({
      rules: [
        {
          name: 'Many servers',
          severity: 'attention',
          when: { field: 'proto', value: 'TCP' },
          count: { by: 'src', distinct: 'dst', min: 8 },
        },
      ],
    }),
  );
  fs.writeFileSync(out('bad.json'), '{"rules":[{"name":"x","when":{"field":"nope","value":1}}]}');
  const usage = (args, has) => async () => {
    const r = await run(args);
    ok(
      r.code === 2 && r.err.includes(has) && !r.out && !/ at .*:\d+/.test(r.err),
      args.join(' ') + ' -> ' + r.code + ' ' + r.err.slice(0, 200),
    );
  };
  await all([
    async () => {
      const r = await run(['analyze', O, '-f', 'json']);
      const j = JSON.parse(r.out);
      ok(r.code === 0 && j.schema === 'packettriage-analysis/1', 'json');
      ok(
        JSON.stringify(j.findings.map((f) => f.signature)) === JSON.stringify(page.D.map((d) => d.sig)),
        'the same findings as the page',
      );
      ok(
        j.packets === page.stats.n &&
          /^[0-9a-f]{64}$/.test(j.files[0].sha256) &&
          j.findings.every((f) => f.title && f.wireshark_filter !== undefined && !/^c\d/.test(f.confidence)),
        'fields',
      );
      ok(!r.err, 'silence on the error output: ' + r.err);
    },
    async () => {
      const r = await run(['analyze', O]);
      ok(
        r.code === 0 &&
          page.D.every(
            (d) => r.out.includes('[') && r.out.replace(/\s+/g, ' ').includes(Engine.txt(d).t.replace(/\s+/g, ' ')),
          ),
        'text',
      );
      ok(
        Math.max(
          ...r.out
            .split('\n')
            .filter((l) => !/[|=&]/.test(l))
            .map((l) => l.length),
        ) <= 100,
        'lines fit',
      );
    },
    async () => {
      const r = await run(['analyze', O, '-l', 'pt', '-f', 'md']);
      ok(/^# Diagnóstico de rede/.test(r.out) && /Quebrado/.test(r.out), 'Portuguese, Markdown');
    },
    async () => {
      const I = ex('intrusion-exercise');
      const T = async (f, x) => {
        const r = await run(['analyze', f, '--fail-on', x]);
        return [r.code, r.err];
      };
      const a = await T(I, 'broken');
      const b = await T(I, 'attack');
      const c = await T(B, 'broken,attack');
      const d = await T(O, 'attack');
      const e = await T(B, 'nothing');
      ok(a[0] === 1 && /strong signs of an attack/.test(a[1]), 'an intrusion fails for broken: ' + a);
      ok(b[0] === 1 && /suspicious behavior/.test(b[1]), 'and for attack: ' + b);
      ok(c[0] === 0, 'a healthy capture passes: ' + c);
      ok(d[0] === 0, 'faults are not an attack: ' + d);
      ok(e[0] === 2, 'an unknown word is refused: ' + e);
    },
    async () => {
      const r = await run(['analyze', O, '--fail-on', 'broken']);
      const q = await run(['analyze', B, '--fail-on', 'broken']);
      ok(r.code === 1, 'fail-on');
      ok(q.code === (await open(B)).D.some((d) => d.sev === 'crit') ? 1 : 0 || q.code === 0, 'fail-on, healthy');
    },
    async () => {
      const r = await run(['analyze', '-', '-f', 'json'], fs.readFileSync(O));
      ok(r.code === 0 && JSON.parse(r.out).findings.length === page.D.length, 'from the standard input');
    },
    async () => {
      const r = await run(['analyze', O, '--rules', out('rules.json'), '-f', 'json']);
      ok(
        JSON.parse(r.out).findings.some((f) => f.signature === 'user:many-servers'),
        'rules',
      );
    },
    async () => {
      const r = await run(['analyze', O, '--from', '10', '--to', '20', '-f', 'json']);
      const j = JSON.parse(r.out);
      ok(j.packets < page.stats.n && j.packets > 0 && j.duration_s <= 10, 'a part of the capture');
    },
    async () => {
      const r = await run(['analyze', B, A, '-f', 'json']);
      const j = JSON.parse(r.out);
      ok(r.code === 0 && j.files.length === 2 && j.packets === 2146 + 1866, 'two files as one');
    },
    async () => {
      const f = out('r.pdf');
      const r = await run(['analyze', O, '-o', f]);
      const b = fs.readFileSync(f);
      ok(
        r.code === 0 && b.subarray(0, 5).toString() === '%PDF-' && /%%EOF\s*$/.test(b.toString('latin1')),
        'PDF by the name',
      );
    },
    async () => {
      const f = out('r.html');
      const r = await run(['analyze', O, '-o', f, '-q']);
      const b = fs.readFileSync(f, 'utf8');
      ok(r.code === 0 && !r.err && b.startsWith('<!DOCTYPE html>') && !/<script/i.test(b), 'HTML, quiet');
    },
    async () => {
      const f = out('eve.json');
      const c = page.C.find((x) => x.proto === 'TCP' && x.port === 443);
      fs.writeFileSync(
        f,
        JSON.stringify({
          timestamp: new Date((page.cap.t0 + c.t0) * 1000).toISOString(),
          event_type: 'alert',
          src_ip: c.a,
          src_port: c.cp,
          dest_ip: c.b,
          dest_port: c.port,
          proto: 'TCP',
          alert: { signature: 'ET \u001b[31mTEST', signature_id: 1, severity: 1 },
        }) + '\n',
      );
      const j = JSON.parse((await run(['analyze', O, '--logs', f, '-f', 'json'])).out);
      const t = (await run(['analyze', O, '--logs', f])).out;
      ok(j.logs && j.logs[0].matched === 1 && j.logs[0].alerts[0].in_capture, 'logs');
      ok(t.includes('TEST') && !t.includes('\u001b'), 'no control character reaches the terminal');
    },
    async () => {
      const r = await run(['validate', B, A]);
      ok(r.code === 1 && /Failed|Rejected/i.test(r.out), 'a change that broke things: ' + r.code);
    },
    async () => {
      const r = await run(['validate', B, B, '-f', 'json']);
      ok(r.code === 0 && JSON.parse(r.out).result === 'approved', 'the same capture is approved');
    },
    async () => {
      const live = JSON.parse((await run(['validate', B, A, '-f', 'json'])).out);
      const kept = JSON.parse((await run(['validate', out('b.json'), A, '-f', 'json'])).out);
      ok(
        JSON.stringify(live.services.map((s) => [s.ip, s.port, s.result])) ===
          JSON.stringify(kept.services.map((s) => [s.ip, s.port, s.result])),
        'a baseline gives the same verdict as its capture',
      );
    },
    async () => {
      const r = await run(['validate', B, B, '--require', '10.99.99.99:443', '-f', 'json']);
      ok(r.code === 1 && JSON.parse(r.out).required_missing.length === 1, 'a required service that is missing');
    },
    async () => {
      const c = JSON.parse(fs.readFileSync(out('crit.json')));
      c.ok.pp = 100;
      c.rtt.pct = c.ttfb.pct = c.dns.pct = 1e4;
      fs.writeFileSync(out('loose.json'), JSON.stringify(c));
      const r = JSON.parse((await run(['validate', B, A, '--criteria', out('loose.json'), '-f', 'json'])).out);
      ok(r.criteria.ok.pp === 100 && r.counts.failed === 0, 'own limits: ' + JSON.stringify(r.counts));
    },
    async () => {
      const r = await run(['points', B, A, '-f', 'json']);
      ok(r.code === 4 && JSON.parse(r.out).matched === false, 'captures of different moments do not match: ' + r.code);
      const s = await run(['points', B, B, '-f', 'json']);
      const j = JSON.parse(s.out);
      ok(
        s.code === 0 && j.matched && j.a_to_b.lost === 0 && j.b_to_a.lost === 0,
        'the same capture twice loses nothing',
      );
    },
    async () => {
      const d = page.D.find((x) => x.sig === 'tcp-refused') || page.D[0];
      const f = out('x.pcap');
      const r = await run(['export', O, '--finding', d.sig, '-o', f]);
      const z = await open(f);
      const w = [...page.D.filter((x) => x.sig === d.sig)].flatMap((x) => [...x.convs]);
      const k = new Set(w).size;
      ok(
        r.code === 0 && z.C.length === k && z.D.some((x) => x.sig === d.sig),
        'only the conversations of a finding: ' + z.C.length + ' of ' + k,
      );
      ok(/password/i.test(r.err), 'warns that the contents are real');
    },
    async () => {
      const f = out('h.pcap');
      const r = await run(['export', O, '--port', '443', '--host', '192.168.10.23', '-o', f]);
      const z = await open(f);
      ok(
        r.code === 0 &&
          z.C.length &&
          z.C.every((c) => c.port === 443 && (c.a === '192.168.10.23' || c.b === '192.168.10.23')),
        'by address and port',
      );
    },
    async () => {
      const f = out('w.pcap');
      await run(['export', O, '-o', f]);
      const x = fs.readFileSync(f);
      const y = fs.readFileSync(O);
      ok(
        x.subarray(24).equals(y.subarray(24)) && x.subarray(0, 16).equals(y.subarray(0, 16)),
        'a whole copy has the same packets, byte by byte',
      );
    },
    async () => {
      const f = out('a.pcap');
      const g = out('names.csv');
      const r = await run(['anonymize', O, '-o', f, '--names', g]);
      const z = await open(f);
      const t = fs.readFileSync(g, 'utf8');
      ok(
        r.code === 0 &&
          z.stats.n === page.stats.n &&
          !z.C.some((c) => /^(10|192\.168)\./.test(c.a) && page.C.some((x) => x.a === c.a && x.b === c.b)),
        'anonymized',
      );
      ok(t.includes('10.20.0.30') && (fs.statSync(g).mode & 63) === 0, 'the table of names is private');
      ok(!fs.readFileSync(f).includes('example.com'), 'no name is left');
    },
    async () => {
      const r = await run(['rules', out('rules.json')]);
      const q = await run(['rules', out('bad.json')]);
      ok(r.code === 0 && /many-servers/.test(r.out), 'good rules');
      ok(q.code === 1 && /nope/.test(q.err), 'bad rules: ' + q.err);
    },
    async () => {
      const r = await run(['signatures', '-f', 'json']);
      ok(JSON.parse(r.out).length === Engine.SIGS.length, 'signatures');
    },
    async () => {
      const r = await run(['--version']);
      ok(
        r.code === 0 && r.out.trim() === fs.readFileSync(path.join(__dirname, '..', 'VERSION'), 'utf8').trim(),
        'version',
      );
      const h = await run(['--help']);
      ok(h.code === 0 && /analyze/.test(h.out), 'help');
    },
    async () => {
      const f = out('same.pcap');
      fs.copyFileSync(O, f);
      const r = await run(['anonymize', f, '-o', f]);
      ok(r.code === 2 && fs.readFileSync(f).equals(fs.readFileSync(O)), 'never writes over what it reads');
      fs.symlinkSync(f, out('link.pcap'));
      const q = await run(['export', out('link.pcap'), '-o', f]);
      ok(q.code === 2, 'not even through a link');
    },
    usage(['nothing'], 'unknown command'),
    usage(['analyze'], 'at least one file'),
    usage(['analyze', out('missing.pcap')], 'file not found'),
    usage(['analyze', O, '--nope'], 'unknown option'),
    usage(['analyze', O, '--strict'], 'does not take'),
    usage(['analyze', O, '--from', 'x'], 'needs a number'),
    usage(['analyze', O, '--rules', out('bad.json')], 'nope'),
    usage(['analyze', out('rules.json')], 'rules.json'),
    usage(['analyze', O, '-f', 'pdf'], '--out'),
    usage(['analyze', O, '-f', 'docx'], '--format'),
    usage(['validate', B], '2 files'),
    usage(['validate', out('crit.json'), A], 'not a baseline'),
    usage(['validate', B, A, '--map', 'x'], '--map'),
    usage(['export', O], '--out'),
    usage(['export', O, '--finding', 'mtu-none', '-o', out('n.pcap')], 'was not found'),
    usage(['export', O, '--host', '1.2.3.4', '-o', out('n.pcap')], 'no packet matches'),
    usage(['analyze', D], 'not a file'),
    usage(['__proto__'], 'unknown command'),
  ]);
  const src = fs.readFileSync(CLI, 'utf8');
  ok(!/require\(['"](?!fs|path|buffer)/.test(src), 'nothing but the standard library');
  ok(!/require\(['"](net|http|https|tls|dgram|dns|child_process)|\bfetch\(/.test(src), 'no way to the network');
  fs.rmSync(D, { recursive: true });
  console.log(bad ? bad + ' of ' + n + ' checks failed' : 'command line: ' + n + ' checks, all good');
  process.exit(bad ? 1 : 0);
})();
