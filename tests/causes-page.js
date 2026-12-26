// node tests/causes-page.js [folder for pictures]  (after python3 build.py --app; needs Playwright)
// Why each root cause was chosen, in the browser: the explanation of a link, the way to another cause, the next capture, and the reports.
const http = require('http');
const path = require('path');
const fs = require('fs');
const os = require('os');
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
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-cp-'));
const { line, cap } = require('./content-case.js');
const save = require('./save.js');
const EX = path.join(__dirname, '..', 'examples', 'after-change.pcap');
const TIE = path.join(T, 'after-tie.pcap');
const shots = process.argv[2];
// a server that answers with errors while two services that it depends on refuse, both at the same moments
{
  const L = [];
  for (let i = 0; i < 8; i++) {
    const c = line('10.0.1.' + i, '10.0.0.20', 80, i * 3, { to: L }).open();
    c.put(0, 24, 'GET /x HTTP/1.1\r\nHost: app.test\r\n\r\n');
    for (const [k, s, d] of [
      [0.002, '10.0.0.90', 5432],
      [0.004, '10.0.0.91', 5672],
    ]) {
      const x = line('10.0.0.20', s, d, c.t + k, { to: L });
      x.put(0, 2);
      x.t += 0.001;
      x.put(1, 20);
    }
    c.t += 0.02;
    c.put(1, 24, 'HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n');
    c.close();
  }
  fs.writeFileSync(TIE, cap(L.sort((a, b) => a.t - b.t)));
}
(async () => {
  const srv = http.createServer((q, r) => {
    let f = path.join(DIST, q.url.split('?')[0]);
    if (f.endsWith('/')) f += 'index.html';
    fs.readFile(f, (e, b) => {
      if (e) {
        r.statusCode = 404;
        r.end();
      } else r.end(b);
    });
  });
  const port = await new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)));
  const b = await pw.chromium.launch();
  const err = [];
  const start = async (l, w, h, file = EX) => {
    const x = await b.newContext({
      viewport: { width: w, height: h },
      reducedMotion: 'reduce',
      serviceWorkers: 'block',
      acceptDownloads: true,
    });
    const p = await x.newPage();
    p.setDefaultTimeout(8000);
    p.on('pageerror', (e) => err.push(e.message));
    p.on('console', (m) => m.type() === 'error' && err.push(m.text()));
    await p.addInitScript((l) => localStorage.setItem('pt.lang', l), l);
    await p.goto(`http://localhost:${port}/`);
    await p.waitForFunction(() => /packets|pacotes|paquetes/.test(document.querySelector('#meta').textContent));
    const was = await p.innerText('#meta');
    await p.setInputFiles('#filei', file);
    await p.waitForFunction(
      (w) =>
        /^after/.test(document.querySelector('#fname').textContent) &&
        document.querySelector('#meta').textContent !== w,
      was,
    );
    await p.evaluate(() => document.querySelector('#t-diagnosis').click());
    await p.click('#dtb [data-v=root]');
    await p.locator('.rt').first().waitFor();
    return p;
  };
  try {
    const p = await start('en', 1440, 900);
    const D = p.locator('#rc details.hy');
    ok((await D.count()) === 4, 'one explanation for each effect: ' + (await D.count()));
    ok(
      !/fit equally well/.test(await p.innerText('#rcd')),
      'no tie here: the other service was not in use during the errors',
    );
    const x = p.locator('#rc li', { hasText: 'returns HTTP 500' }).locator('details').first();
    await x.locator('summary').focus();
    await p.keyboard.press('Enter');
    const t = await x.innerText();
    ok(
      /Why this cause/.test(t) && /were not open while the server used that service/.test(t),
      'opens with the keyboard, and says why the other one lost: ' + t.slice(0, 300),
    );
    ok(
      /In favor/.test(t) && /Other possible causes/.test(t) && /To tell them apart: fix the first one/.test(t),
      'in favor, the other cause and the test',
    );
    if (shots) await p.locator('#rc').screenshot({ path: path.join(shots, 'causes.png') });
    const nx = p.locator('.rt .cn');
    ok(
      (await nx.count()) === 2 && /On the server 10\.20\.0\.35/.test(await nx.nth(1).innerText()),
      'where to capture next',
    );
    ok(
      (await nx.nth(0).locator('code').count()) === 0 &&
        /tcpdump -ni any -w server\.pcap host 10\.20\.1\.40 and port 5672/.test(await nx.nth(1).innerText()),
      'one command, never twice',
    );
    await nx.nth(1).locator('.cpb').click();
    ok(await p.locator('#rc').isVisible(), 'copying does not leave the page');
    // from the other cause to its case, and the same explanation in the case of the effect
    await x.locator('ul .lk').first().click();
    await p.locator('#dc .h').waitFor();
    ok(/amqp/i.test(await p.innerText('#dc .note')), 'the other cause opens its case');
    await p.locator('#dl [data-d]', { hasText: 'HTTP 500' }).first().click();
    await p.click('#dc [data-part=more] summary');
    ok(
      /Probable effect of:/.test(await p.innerText('#dc')) && (await p.locator('#dc details.hy').count()) === 1,
      'the case explains itself too',
    );
    await p.evaluate(() => document.querySelector('#t-reports').click());
    for (const [f, re] of [
      ['html', /were not open while the server used that service/],
      ['md', /## Root cause[\s\S]+Where to capture next/],
      ['json', /"root_cause_hypotheses": \{\s+"schema": "packettriage-causes\/1"/],
    ]) {
      const d = await save(p, f);
      const F = path.join(T, 'r.' + f);
      await d.saveAs(F);
      ok(re.test(fs.readFileSync(F, 'utf8')), 'in the report: ' + f);
    }
    {
      const c = await start('en', 1440, 900, TIE);
      ok(/causes that fit equally well/.test(await c.innerText('#rcd')), 'a tie is counted at the top');
      await c.evaluate(() => document.querySelectorAll('#rc details').forEach((d) => (d.open = true)));
      const t = await c.innerText('#rc');
      ok(
        /Possible effect\. Why this cause/.test(t) && /A tie: this capture does not decide/.test(t),
        'and is not a likely cause',
      );
    }
    for (const [l, re] of [
      ['pt', /Empate: esta captura não decide/],
      ['es', /Empate: esta captura no decide/],
    ]) {
      const c = await start(l, 390, 844, TIE);
      await c.evaluate(() => document.querySelectorAll('#rc details').forEach((d) => (d.open = true)));
      ok(re.test(await c.innerText('#rc')), 'in ' + l);
      ok(await c.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'fits a phone in ' + l);
      if (shots) await c.locator('#rc').screenshot({ path: path.join(shots, 'causes-' + l + '.png') });
    }
    ok(!err.length, 'no errors in the page: ' + err);
  } catch (e) {
    ok(false, e.stack);
  }
  await b.close();
  srv.close();
  fs.rmSync(T, { recursive: true });
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})();
