// node tests/app.js  (after python3 build.py --app; needs Playwright)
// A hosted copy: it installs, opens without internet, and the page still cannot connect to anything.
const http = require('http');
const fs = require('fs');
const path = require('path');
let pw;
try {
  pw = require('playwright');
} catch {
  pw = require('/opt/node22/lib/node_modules/playwright');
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
const D = path.join(__dirname, '..', 'dist');
const T = {
  '.html': 'text/html',
  '.js': 'text/javascript',
  '.png': 'image/png',
  '.webmanifest': 'application/manifest+json',
};
(async () => {
  const seen = [];
  const s = http.createServer((q, r) => {
    seen.push(q.url);
    let f = path.join(D, decodeURIComponent(q.url.split('?')[0]).replace(/^\/tool\//, '/'));
    if (f.endsWith('/')) f += 'index.html';
    if (!f.startsWith(D) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) {
      r.writeHead(404);
      return r.end();
    }
    r.writeHead(200, { 'content-type': T[path.extname(f)] || 'application/octet-stream' });
    fs.createReadStream(f).pipe(r);
  });
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  const at = `http://localhost:${s.address().port}/tool/`;
  const b = await pw.chromium.launch();
  const x = await b.newContext();
  const p = await x.newPage();
  const err = [];
  p.on('console', (m) => m.type() === 'error' && err.push(m.text()));
  p.on('pageerror', (e) => err.push(e.message));
  await p.goto(at);
  await p.waitForFunction(() => navigator.serviceWorker.ready.then((r) => !!r.active));
  await p.waitForFunction(() => /packets, /.test(document.querySelector('#meta').textContent));
  ok(!err.length, 'no errors: ' + err.join(' | '));
  const c = await x.newCDPSession(p);
  const m = await c.send('Page.getAppManifest');
  ok(!m.errors.length && /manifest\.webmanifest$/.test(m.url), 'manifest: ' + JSON.stringify(m.errors));
  const i = await c.send('Page.getInstallabilityErrors');
  ok(
    !i.installabilityErrors.filter((e) => e.errorId !== 'in-incognito').length,
    'can be installed: ' + JSON.stringify(i.installabilityErrors),
  );
  await p.goto(at + 'pt/');
  await p.waitForTimeout(500);
  s.closeAllConnections();
  await new Promise((r) => s.close(r));
  err.length = 0;
  for (const u of ['', 'pt/', '?x=1', 'es/']) {
    await p.goto(at + u);
    await p.waitForFunction(() => /packets|pacotes/.test(document.querySelector('#meta').textContent), null, {
      timeout: 20000,
    });
    ok(await p.title(), 'opens without internet: /' + u);
  }
  await p.setInputFiles('#filei', path.join(__dirname, '..', 'examples', 'before-change.pcap'));
  await p.waitForFunction(() => document.querySelector('#fname').textContent === 'before-change.pcap');
  ok(true, 'reads a capture without internet');
  const out = await p.evaluate(() =>
    fetch('/tool/').then(
      () => 'connected',
      () => 'refused',
    ),
  );
  ok(out === 'refused', 'the page itself cannot connect: ' + out);
  ok(
    seen.every((u) => /^\/tool\/(|pt\/|es\/|sw\.js|manifest\.webmanifest|icon-\d+\.png)$/.test(u)),
    'only its own files were asked for: ' + [...new Set(seen)].join(' '),
  );
  await b.close();
  console.log(bad ? bad + ' of ' + n + ' checks failed' : 'installed app: ' + n + ' checks, all good');
  process.exit(bad ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
