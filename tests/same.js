// node tests/same.js  (after python3 tests/plant.py and python3 build.py; needs Playwright)
// The browser and the command line give the same answer: the same data, letter by letter, for the same files. Each one runs its own copy of what build.py made.
const http = require('http');
const path = require('path');
const fs = require('fs');
const os = require('os');
const zlib = require('zlib');
const { execFile } = require('child_process');
let pw;
try {
  pw = require('playwright');
} catch {
  try {
    pw = require('/opt/node22/lib/node_modules/playwright');
  } catch {
    pw = require('/opt/node-tools/node_modules/playwright');
  }
}
let bad = 0;
let n = 0;
const ok = (c, m) => {
  n++;
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const DIST = path.join(__dirname, '..', 'dist');
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-same-'));
const X = (f) => path.join(__dirname, '..', 'examples', f);
const P = (d, f) => path.join(__dirname, d, f);
const cli = (a) =>
  new Promise((y, no) =>
    execFile('node', [path.join(DIST, 'cli', 'packettriage.js'), ...a], { maxBuffer: 1 << 28 }, (e, o) =>
      e ? no(e) : y(o),
    ),
  );
// where two texts begin to differ, to say it in a line
const apart = (a, b) => {
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  return `${JSON.stringify(a.slice(Math.max(0, i - 60), i + 60))} against ${JSON.stringify(b.slice(Math.max(0, i - 60), i + 60))}`;
};
// the page as it is, plus one line at its end that lets the test read the result. The engine and the reports are not touched
const END = 'setTimeout(geoOwn, 60);';
const seen = (t) => {
  if (t.split(END).length !== 2) throw new Error('the end of the page changed');
  return t
    .replace(END, () => END + ' window.result=()=>({R,Report,I18N,VERSION,VERS});')
    .replace(/<meta http-equiv="Content-Security-Policy"[^>]*>/, '');
};
(async () => {
  // one of each kind of signature, captures with nothing wrong, the examples, a compressed one, a pcapng, one in two files and one that is cut
  const planted = fs
    .readdirSync(P('captures', ''))
    .sort()
    .filter((f, i) => i % 7 === 0 || /\.pcapng$/.test(f));
  const near = fs
    .readdirSync(P('near', ''))
    .sort()
    .filter((f, i) => i % 15 === 0);
  const gz = path.join(T, 'office.pcap.gz');
  const cut = path.join(T, 'cut.pcap');
  const a = path.join(T, 'a.pcap');
  const b = path.join(T, 'b.pcap');
  {
    const w = fs.readFileSync(X('office-incident.pcap'));
    const { packets, write } = require('./pcap.js');
    const k = packets(w);
    const h = k.a.length >> 1;
    fs.writeFileSync(gz, zlib.gzipSync(w));
    fs.writeFileSync(cut, w.subarray(0, (w.length * 0.7) | 0));
    fs.writeFileSync(a, write(k.h, k.a.slice(0, h)));
    fs.writeFileSync(b, write(k.h, k.a.slice(h)));
  }
  const L = [
    ...['office-incident.pcap', 'company-incident.pcap', 'before-change.pcap', 'intrusion-exercise.pcap'].map((f) => [
      [X(f)],
      'en',
    ]),
    [[X('company-incident.pcap')], 'pt'],
    [[X('company-incident.pcap')], 'es'],
    [[gz], 'en'],
    [[cut], 'pt'],
    [[a, b], 'en'],
    ...planted.map((f, i) => [[P('captures', f)], ['en', 'pt', 'es'][i % 3]]),
    ...near.map((f) => [[P('near', f)], 'en']),
  ];
  const srv = http.createServer((q, r) => {
    let f = path.join(DIST, q.url.split('?')[0]);
    if (f.endsWith('/')) f += 'index.html';
    fs.readFile(f, (e, b) => {
      if (e) {
        r.statusCode = 404;
        r.end();
      } else r.end(/\.html$/.test(f) ? seen(b.toString('utf8')) : b);
    });
  });
  const port = await new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)));
  const br = await pw.chromium.launch();
  const err = [];
  const sha = new Set();
  const part = async () => {
    const x = await br.newContext({ reducedMotion: 'reduce', serviceWorkers: 'block' });
    const p = await x.newPage();
    p.setDefaultTimeout(20000);
    p.on('pageerror', (e) => err.push(e.message));
    await p.goto(`http://localhost:${port}/`);
    // the example that the page opens alone has to be there first: the progress of its reading also says "packets"
    await p.waitForFunction(() => document.readyState === 'complete' && window.result().R);
    let z;
    while ((z = L.shift())) {
      const [files, l] = z;
      const nm = files.map((f) => path.basename(f)).join(' and ') + ' in ' + l;
      try {
        const args = ['analyze', ...files, '--format', 'json', '--lang', l];
        const out = cli(args);
        await p.evaluate(() => {
          window.was = window.result().R;
        });
        await p.setInputFiles('#filei', files);
        await p.waitForFunction(() => window.result().R && window.result().R !== window.was);
        const web = await p.evaluate(
          ([l]) => {
            const { R, Report, I18N, VERSION, VERS } = window.result();
            const was = I18N.lang;
            I18N.lang = l;
            try {
              return Report.captureJson(R, { at: '', version: VERSION, engine: VERS().sha, files: [] });
            } finally {
              I18N.lang = was;
            }
          },
          [l],
        );
        const j = JSON.parse(await out);
        ok(
          j.files.length === files.length && j.files.every((f) => /^[0-9a-f]{64}$/.test(f.sha256)),
          nm + ': the files in the command line',
        );
        sha.add(j.tool.engine_and_rules_sha256);
        j.files = [];
        j.generated_utc = '';
        const text = JSON.stringify(j, null, 2) + '\n';
        ok(
          j.findings.length ||
            /^(before|cut|clean|cap-)|--/.test(path.basename(files[0])) ||
            j.signatures.matched.length ||
            /near/.test(files[0]),
          nm + ': nothing was found',
        );
        ok(web === text, nm + ': ' + apart(web, text));
      } catch (e) {
        ok(false, nm + ': ' + e.message.split('\n')[0]);
      }
    }
    await x.close();
  };
  const total = L.length;
  try {
    await Promise.all([part(), part(), part()]);
  } catch (e) {
    ok(false, e.stack);
  }
  ok(sha.size === 1, 'one engine in all of them');
  ok(!err.length, 'no errors in the page: ' + err);
  await br.close();
  srv.close();
  fs.rmSync(T, { recursive: true });
  console.log(
    `${total} captures in the browser and in the command line, engine ${[...sha][0]?.slice(0, 12)}: ${n - bad} of ${n} checks passed`,
  );
  process.exit(bad ? 1 : 0);
})();
