// node tests/proof-page.js [folder for pictures]  (after python3 build.py --app and python3 tests/plant.py; needs Playwright)
// The case in the browser: what the finding rests on, the packets that show it, the one that opens, and the filter that goes to Wireshark.
const http = require('http');
const path = require('path');
const fs = require('fs');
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
  const start = async (l, w, h, file, set = {}) => {
    const x = await b.newContext({
      viewport: { width: w, height: h },
      reducedMotion: 'reduce',
      serviceWorkers: 'block',
      permissions: ['clipboard-read', 'clipboard-write'],
    });
    const p = await x.newPage();
    p.setDefaultTimeout(8000);
    p.on('pageerror', (e) => err.push(e.message));
    p.on('console', (m) => m.type() === 'error' && err.push(m.text()));
    await p.addInitScript(
      (s) => {
        for (const k in s) localStorage.setItem(k, s[k]);
      },
      { 'pt.lang': l, ...set },
    );
    await p.goto(`http://localhost:${port}/`);
    await p.waitForFunction(() => /packets|pacotes|paquetes/.test(document.querySelector('#meta').textContent));
    await p.setInputFiles('#filei', path.join(__dirname, 'captures', file + '.pcap'));
    await p.waitForFunction((f) => document.querySelector('#fname').textContent.startsWith(f), file);
    await p.waitForTimeout(150);
    await p.evaluate(() => document.querySelector('#t-diagnosis').click());
    await p.locator('#dc .h').waitFor();
    return p;
  };
  const pic = (p, f) => (shots ? p.locator('#dc').screenshot({ path: path.join(shots, f + '.png') }) : 0);
  try {
    // a fact that is written in the packets
    const p = await start('en', 1440, 900, 'tcp-refused');
    ok(/Seen in the packets/i.test(await p.innerText('#dc .tgs')), 'observed: ' + (await p.innerText('#dc .tgs')));
    await p.click('#dc [data-open=ev]');
    const pk = p.locator('#dc .pf [data-pk]');
    ok(
      (await pk.count()) === 1 && /Packets that show it/.test(await p.innerText('#dc [data-part=ev]')),
      'one packet shows it: ' + (await pk.count()),
    );
    await pic(p, 'proof-seen');
    const no = await pk.first().innerText();
    await p.click('#dc [data-pf]');
    const f = await p.evaluate(() => navigator.clipboard.readText());
    ok(/^frame\.number (==|in) /.test(f), 'the filter goes to Wireshark: ' + f);
    await pk.first().click();
    ok(
      (await p.innerText('#pkh')).includes(no.replace(/\D/g, '')),
      'the button opens packet ' + no + ': ' + (await p.innerText('#pkh')),
    );
    await p.keyboard.press('Escape');
    await p.context().close();
    // a conclusion: something that did not come, and a habit that no single packet shows
    const q = await start('en', 1440, 900, 'tcp-timeout');
    ok(/Review evidence/i.test(await q.innerText('#dc .tgs')), 'a missing answer is inferred');
    await q.click('#dc [data-part=ev] summary');
    ok(/Inferred/.test(await q.innerText('#dc [data-part=ev]')), 'and the evidence says so');
    ok(
      /did not come|no answer|without/i.test(await q.innerText('#dc .pf')),
      'and the packets are the questions: ' + (await q.innerText('#dc .pf')),
    );
    await pic(q, 'proof-nothing');
    await q.context().close();
    const h = await start('en', 1440, 900, 'beacon');
    await h.click('#dc [data-part=ev] summary');
    ok(
      (await h.locator('#dc .pf [data-pk]').count()) <= 12 &&
        /in the whole, not in one packet/.test(await h.innerText('#dc .pf')),
      'a habit: ' + (await h.innerText('#dc .pf')),
    );
    await pic(h, 'proof-habit');
    await h.context().close();
    // three languages, a phone, and the other two looks
    for (const [l, re, w, set, name] of [
      ['pt', /Em que se baixa|Em que se apoia|Observado|Inferido/, 390, {}, 'phone-pt'],
      ['es', /Observado|Inferido/, 390, { 'pt.mode': 'light' }, 'phone-es'],
      ['pt', /Observado|Inferido/, 1440, { 'pt.skin': 'cyber' }, 'cp'],
      ['en', /Inferred/, 1440, { 'pt.mode': 'light' }, 'light'],
    ]) {
      const c = await start(l, w, 900, 'beacon', set);
      ok(await c.evaluate(() => document.documentElement.scrollWidth <= innerWidth), name + ' fits');
      await pic(c, 'proof-' + name);
      await c.click('#dc [data-part=ev] summary');
      ok(re.test(await c.innerText('#dc [data-part=ev]')), 'in ' + l);
      ok(!/undefined|\{\w+\}|\bpf\.|\bbs\./.test(await c.innerText('#dc')), 'texts in ' + l);
      await pic(c, 'proof-ev-' + name);
      await c.context().close();
    }
    ok(!err.length, 'no errors in the page: ' + err);
  } catch (e) {
    ok(false, e.stack);
  }
  await b.close();
  srv.close();
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})();
