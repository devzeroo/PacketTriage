// node tests/quality-page.js [folder for pictures]  (after python3 build.py --app; needs Playwright)
// The quality of the evidence in the browser: the panel, the signatures evaluated in part, and the way from one to the other.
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
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-qp-'));
const EX = path.join(__dirname, '..', 'examples', 'company-incident.pcap');
const shots = process.argv[2];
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
  const start = async (l, w, h) => {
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
    await p.setInputFiles('#filei', EX);
    await p.waitForFunction(
      (w) =>
        /^company/.test(document.querySelector('#fname').textContent) &&
        document.querySelector('#meta').textContent !== w,
      was,
    );
    await p.evaluate(() => document.querySelector('#t-reports').click());
    await p.locator('.ql').first().waitFor();
    return p;
  };
  try {
    const p = await start('en', 1440, 900);
    const q = p.locator('#evq');
    ok((await p.locator('.ql').count()) === 7, 'the seven points');
    ok(
      (await p.locator('.ql.limited', { hasText: 'encrypted and were not opened' }).count()) === 1,
      'what could not be read',
    );
    ok(/Origin\s+Cannot be measured/.test(await q.innerText()), 'the origin');
    if (shots) await q.screenshot({ path: path.join(shots, 'quality.png') });
    // to the signatures and back
    const m = +/(\d+) signatures were evaluated only in part/.exec(await q.innerText())[1];
    await p.click('#evqs');
    await p.waitForFunction(() => !document.querySelector('#p-signatures').hidden);
    const B = p.locator('#sgb [data-s=part]');
    ok(
      (await B.getAttribute('aria-pressed')) === 'true' && +/\d+/.exec(await B.innerText())[0] === m,
      'the filter shows as many as the panel said: ' + m,
    );
    ok((await p.locator('#sgl .sgo .part, #sgl .sgh').count()) === m, 'and lists them');
    ok(/\d+ conversations that may carry this are encrypted/.test(await p.innerText('#sgl')), 'with the reason');
    if (shots) await p.screenshot({ path: path.join(shots, 'signatures.png') });
    const sum = await p.evaluate(() =>
      ['hit', 'clear', 'na'].reduce(
        (a, k) => a + +document.querySelector(`#sgb [data-s=${k}]`).textContent.match(/\d+/)[0],
        0,
      ),
    );
    const all = +/\d+/.exec(await p.innerText('#sgb [data-s=all]'))[0];
    ok(sum === all, 'the three states still add up to all: ' + sum + ' of ' + all);
    await p.click('[data-evq]');
    await p.waitForFunction(() => !document.querySelector('#p-reports').hidden);
    ok(
      await p.evaluate(() => {
        const r = document.querySelector('#evq').getBoundingClientRect();
        return r.top < innerHeight && r.bottom > 0;
      }),
      'and back to the panel',
    );
    // the reports say the same
    for (const [f, re] of [
      ['html', /<h2>Quality of the evidence<\/h2>/],
      ['md', /## Quality of the evidence/],
    ]) {
      const [d] = await Promise.all([p.waitForEvent('download'), p.click(`#rx [data-f=${f}]`)]);
      const F = path.join(T, 'r.' + f);
      await d.saveAs(F);
      const t = fs.readFileSync(F, 'utf8');
      ok(
        re.test(t) && t.includes('encrypted and were not opened') && !/undefined|\[object/.test(t),
        'in the report ' + f,
      );
    }
    {
      const [d] = await Promise.all([p.waitForEvent('download'), p.click('#rx [data-f=json]')]);
      const F = path.join(T, 'm.json');
      await d.saveAs(F);
      const j = JSON.parse(fs.readFileSync(F, 'utf8'));
      ok(
        j.schema === 'packettriage-manifest/1' &&
          j.evidence_quality.points.length === 7 &&
          Object.keys(j.evidence_quality.signatures_evaluated_in_part).length === m,
        'in the manifest',
      );
    }
    await p.context().close();
    for (const [l, re] of [
      ['pt', /Não dá para dizer o que havia/],
      ['es', /No se puede decir qué había/],
    ]) {
      const c = await start(l, 390, 844);
      ok(re.test(await c.innerText('#evq')), 'in ' + l);
      ok(await c.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'it fits a phone in ' + l);
      if (shots && l === 'pt') {
        await c.locator('#evq').screenshot({ path: path.join(shots, 'quality-phone.png') });
      }
      await c.click('#evqs');
      await c.waitForFunction(() => !document.querySelector('#p-signatures').hidden);
      ok(await c.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'and the signatures too in ' + l);
      if (shots && l === 'pt') await c.screenshot({ path: path.join(shots, 'signatures-phone.png') });
      await c.context().close();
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
