// node tests/strings-page.js [folder for pictures]  (after python3 build.py --app; needs Playwright)
// Strings, the list of the texts of the capture, in a browser, with the exercise of content-case.js.
const http = require('http');
const path = require('path');
const fs = require('fs');
const os = require('os');
const C = require('./content-case.js');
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
const eq = (a, b, m) =>
  ok(JSON.stringify(a) === JSON.stringify(b), m + ': ' + JSON.stringify(a) + ' instead of ' + JSON.stringify(b));
const DIST = path.join(__dirname, '..', 'dist');
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-xs-'));
const EX = path.join(T, 'exercise.pcap');
const SECRET = ['Bkp#2026!noite', 'Switch-Core-7', 'Verao@2026', 'errada123', 'Erp-Svc-2024', 'Paulo-1990', 'paulo123'];
fs.writeFileSync(EX, C.cap(C.exercise()));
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
  const out = [];
  const shots = process.argv[2];
  const start = async (o = {}) => {
    const x = await b.newContext({
      viewport: { width: o.w || 1440, height: o.h || 900 },
      reducedMotion: 'reduce',
      serviceWorkers: 'block',
      acceptDownloads: true,
    });
    const p = await x.newPage();
    p.setDefaultTimeout(8000);
    p.on('pageerror', (e) => err.push(e.message));
    p.on('console', (m) => m.type() === 'error' && err.push(m.text()));
    x.on('request', (r) => out.push(r.url()));
    await p.addInitScript(
      ([l, m]) => {
        localStorage.setItem('pt.lang', l);
        localStorage.setItem('pt.mode', m);
      },
      [o.l || 'en', o.m || 'dark'],
    );
    await p.goto(`http://localhost:${port}/`);
    await p.waitForFunction(() => /packets|pacotes|paquetes/.test(document.querySelector('#meta').textContent));
    return p;
  };
  const open = async (p, f, re) => {
    await p.setInputFiles('#filei', f);
    await p.waitForFunction((re) => new RegExp(re).test(document.querySelector('#fname').textContent), re);
  };
  const list = async (p) => {
    await p.evaluate(() => document.querySelector('#t-search').click());
    await p.click('#srw [data-v=strings]');
    await p.locator('#xstb tr[data-n]').first().waitFor();
  };
  const shot = (p, x) => (shots ? p.screenshot({ path: path.join(shots, x + '.png') }) : null);
  const clean = (t, m) => {
    for (const s of SECRET) ok(!t.includes(s), m + ' has a password: ' + s);
  };
  const type = async (p, s, v, n) => {
    await p.fill(s, v);
    await p.waitForFunction((n) => document.querySelectorAll('#xstb tr[data-n]').length === n, n);
  };
  try {
    const p = await start();
    await open(p, EX, '^exercise');
    await list(p);
    const rows = p.locator('#xstb tr[data-n]');
    ok(/^\d+ different texts, which crossed \d+ times\.$/.test(await p.innerText('#xsn')), await p.innerText('#xsn'));
    ok(/Secret/.test(await rows.first().innerText()), 'what matters comes first');
    ok(/10\.20\.10\.40:40001 → 10\.20\.0\.30:21/.test(await rows.first().innerText()), 'who said it, to whom');
    clean(await p.innerText('#p-search'), 'the page before a click');
    clean(await p.locator('#p-search').innerHTML(), 'and its source');
    await shot(p, 'strings');
    // kinds, and how many each one says it has
    for (const k of ['key', 'cmd', 'b64', 'url', 'mail', 'path', 'dom', 'rest', 'noise']) {
      const c = p.locator(`#xsk [data-k=${k}]`);
      const m = +(await c.locator('b').innerText());
      await c.click();
      eq(await rows.count(), Math.min(m, 100), 'the kind ' + k);
    }
    ok(await p.locator('#xsnz').isVisible(), 'says what noise is');
    await p.click('#xsk [data-k=b64]');
    ok(/Decoded: joana\.lima@example\.com/.test(await p.innerText('#xstb')), 'decoded');
    ok(/a file \(PNG/i.test(await p.innerText('#xstb')), 'a file: ' + (await p.innerText('#xstb')).slice(0, 900));
    await shot(p, 'strings-base64');
    // one secret at a time
    await p.click('#xsk [data-k=key]');
    await type(p, '#xsq', 'matricula=', 1);
    ok(/senha=••••••••&entrar=1/.test(await rows.first().innerText()), 'only the password is covered');
    await rows.first().locator('[data-pw]').click();
    ok(/senha=Paulo-1990|senha=\S+&entrar=1/.test(await rows.first().innerText()), 'shown after a click');
    ok(!/••••/.test(await rows.first().innerText()), 'whole');
    await rows.first().locator('[data-pw]').click();
    clean(await p.innerText('#xstb'), 'covered again');
    ok(!(await rows.first().locator('[data-find]').count()), 'a secret does not go to the search box');
    await p.fill('#xsq', '');
    await p.click('#xsk [data-k=""]');
    // the .csv, with a password open on the screen
    await rows.first().locator('[data-pw]').click();
    {
      const [d] = await Promise.all([p.waitForEvent('download'), p.click('#xscsv')]);
      const f = path.join(T, 'list.csv');
      await d.saveAs(f);
      eq(d.suggestedFilename(), 'exercise-strings.csv', 'the list');
      const t = fs.readFileSync(f, 'utf8');
      clean(t, 'the .csv');
      ok(/^.?text,kinds,/.test(t) && /cmd\.exe/.test(t), 'and it has the texts');
    }
    // to the packet, the conversation and the search
    await type(p, '#xsq', 'System32', 1);
    await rows.first().locator('[data-pk]').click();
    ok(await p.locator('#pkd').isVisible(), 'the packet');
    await p.keyboard.press('Escape');
    await rows.first().locator('[data-cv]').click();
    ok(await p.locator('#dlg').isVisible(), 'the conversation');
    await p.click('#dcl');
    await rows.first().locator('[data-find]').click();
    await p.waitForFunction(() => /occurrence/.test(document.querySelector('#srs').textContent));
    ok(/^1 occurrence of/.test(await p.innerText('#srs')), 'every time it crossed: ' + (await p.innerText('#srs')));
    await p.click('#srw [data-v=strings]');
    eq(await rows.count(), 1, 'and back, with the same filter');
    await p.fill('#xsq', '');
    await p.waitForFunction(() => document.querySelectorAll('#xstb tr[data-n]').length > 50);
    // several conversations
    const many = p.locator('#xstb [data-cvs]').first();
    await p.fill('#xsq', 'text/html');
    await p.waitForFunction(() => document.querySelectorAll('#xstb tr[data-n]').length < 9);
    await many.click();
    ok((await p.locator('#xstb .xsc li').count()) > 1, 'one line for each conversation');
    await p.locator('#xstb .xsc [data-one]').first().click();
    ok(await p.locator('#xscv').isVisible(), 'only one conversation');
    await p.click('#xscvx');
    await p.fill('#xsq', '');
    // filters
    await p.selectOption('#xspr', { label: 'dns' });
    ok(/intranet\.example\.com/.test(await p.innerText('#xstb')) && (await rows.count()) < 9, 'the protocol');
    await p.selectOption('#xspr', '');
    await p.selectOption('#xsm', '80');
    ok((await rows.count()) < 20, 'the size');
    await p.selectOption('#xsm', '4');
    await p.fill('#xsh', ':23');
    await p.waitForFunction(
      () =>
        /Password:/.test(document.querySelector('#xstb').textContent) &&
        document.querySelectorAll('#xstb tr[data-n]').length < 40,
    );
    await p.fill('#xsh', '');
    await p.locator('#xstb [data-so^="xs|2|"]').click();
    {
      const v = (await p.locator('#xstb td.num').allInnerTexts()).map(Number);
      ok(v[0] > 2 && v.every((x, i) => !i || x <= v[i - 1]), 'by how many times: ' + v.slice(0, 5));
    }
    // another capture starts clean
    await open(p, path.join(__dirname, '..', 'examples', 'boss-mode-exercise.pcap'), '^boss');
    await p.waitForFunction(() => /erp\.example\.local/.test(document.querySelector('#xstb').textContent));
    ok(!/joana/.test(await p.innerText('#xstb')), 'nothing of the one before');
    eq(await p.locator('#xstl [data-bm]').count(), 1, 'says what is closed');
    // a phone, in the other languages
    for (const [l, m] of [
      ['pt', 'light'],
      ['es', 'dark'],
    ]) {
      const q = await start({ w: 390, h: 844, m, l });
      await open(q, EX, '^exercise');
      await list(q);
      await shot(q, 'strings-phone-' + l);
      ok(await q.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'fits a phone');
      const t = await q.innerText('#p-search');
      ok(
        !/\b(xs|sr|cr|ct|fl)\.[a-z]+\b(?!\.)|undefined/.test(t.replace(/\S+@\S+|\S+\.\S+\.\S+/g, '')),
        'texts in ' + l,
      );
    }
    ok(
      out.every((u) => u.startsWith(`http://localhost:${port}/`) || /^(blob|data):/.test(u)),
      'nothing leaves',
    );
    eq(err, [], 'no errors in the page');
  } catch (e) {
    ok(false, e.stack);
  }
  await b.close();
  srv.close();
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})();
