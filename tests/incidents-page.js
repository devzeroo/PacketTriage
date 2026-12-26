// node tests/incidents-page.js [folder for pictures]  (after python3 build.py --app; needs Playwright)
// The screen of a correlated incident in the browser: its packets, what it asks for, the decision of the person, the other incidents, and a manifest that comes back as it left, edited, or without its hash.
const http = require('http');
const path = require('path');
const fs = require('fs');
const os = require('os');
const save = require('./save.js');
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
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-ip-'));
const EX = path.join(__dirname, '..', 'examples', 'intrusion-exercise.pcap');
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
  const start = async (l, w, h, file = EX) => {
    const x = await b.newContext({
      viewport: { width: w, height: h },
      reducedMotion: 'reduce',
      serviceWorkers: 'block',
      acceptDownloads: true,
    });
    const p = await x.newPage();
    p.setDefaultTimeout(15000);
    p.on('pageerror', (e) => err.push(e.message));
    p.on('console', (m) => m.type() === 'error' && err.push(m.text()));
    await p.addInitScript((l) => localStorage.setItem('pt.lang', l), l);
    await p.goto(`http://localhost:${port}/`);
    await p.waitForFunction(() => /packets|pacotes/.test(document.querySelector('#meta').textContent));
    await p.setInputFiles('#filei', file);
    await p.waitForFunction(() => /^intrusion-/.test(document.querySelector('#fname').textContent));
    await p.evaluate(() => document.querySelector('#t-security').click());
    await p.locator('[data-inc]').first().waitFor();
    return p;
  };
  try {
    const p = await start('en', 1440, 900);
    const inc = p.locator('[data-inc]').first();
    const text = await inc.innerText();
    ok(
      /Shown in packets/.test(text) && /not in one packet/.test(text),
      'what each packet shows: ' + text.slice(0, 400),
    );
    if (shots) await inc.screenshot({ path: path.join(shots, 'incident.png') });
    const pk = inc.locator('[data-pk]').first();
    const no = await pk.innerText();
    await pk.click();
    ok((await p.innerText('#pkh')).includes(no), 'the button opens packet ' + no + ': ' + (await p.innerText('#pkh')));
    await p.keyboard.press('Escape');
    // what it asks for, the order, and the decision of the person
    ok(
      /What this story asks for/.test(text) &&
        (await inc.locator('.ind .met').count()) >= 1 &&
        (await inc.locator('.ind .partly').count()) >= 1,
      'present and not seen are told apart',
    );
    ok(
      /Machines involved/.test(text) &&
        /Check first/.test(text) &&
        /How to check:/.test(text) &&
        /while the previous sign was still going on/.test(text),
      'machines, checks and order',
    );
    // the map of the time: one row for each step, each one not before the last, and a click goes to the step
    const rows = await inc.locator('.tmr u').evaluateAll((l) => l.map((e) => e.getBoundingClientRect().left));
    const steps = inc.locator('.tline > li');
    ok(
      rows.length > 2 && rows.length === (await steps.count()) && rows.every((x, i) => !i || x >= rows[i - 1] - 1),
      'the map goes from left to right: ' + rows.map(Math.round),
    );
    ok(
      /\d/.test(await inc.locator('.tmx').innerText()),
      'the axis has its hours, also when the file opened on another screen',
    );
    // the file has a date: it is over the map, on the axis and in every step, in UTC
    const day = /[A-Z][a-z]{2} \d{2}, 20\d{2}/;
    ok(
      day.test(await inc.locator('.iov h4').innerText()) &&
        /UTC/.test(await inc.locator('.iov h4').innerText()) &&
        day.test(await inc.locator('.tmx').innerText()) &&
        (await inc.locator('.tline time').allInnerTexts()).every((x) => day.test(x) && /^\d\d:\d\d:\d\d/.test(x)),
      'the date: ' + (await inc.locator('.iov h4').innerText()),
    );
    ok((await inc.locator('.tline .tgap').count()) === rows.length - 1, 'the time between one step and the next');
    await inc.locator('.tmr').last().click();
    ok(
      (await p.evaluate(() => document.activeElement.dataset.at)) === String(rows.length - 1),
      'the map opens the step',
    );
    await inc.locator('[data-rv=more]').click();
    ok(
      (await inc.locator('[data-rv=more]').getAttribute('aria-pressed')) === 'true' &&
        (await p.evaluate(() => document.activeElement.dataset.rv)) === 'more',
      'the decision is kept, and the keyboard stays there',
    );
    await inc.locator('[data-rn]').fill('waiting for the log of the server');
    await inc.locator('[data-rn]').press('Tab');
    ok(/Likely/.test(await inc.innerText()), 'and changes nothing of the analysis');
    await inc.locator('[data-igr]').click();
    await p.waitForFunction(() => !document.querySelector('#p-graph').hidden);
    await p.evaluate(() => document.querySelector('#t-security').click());
    // the manifest
    await p.evaluate(() => document.querySelector('#t-reports').click());
    await p.waitForFunction(() => /^[0-9a-f]{64}$/.test(document.querySelector('#evs').textContent));
    await p.fill('#rt', 'note of the case');
    await p.press('#rt', 'Tab');
    const d = await save(p, 'json');
    const F = path.join(T, 'm.json');
    await d.saveAs(F);
    const t = fs.readFileSync(F, 'utf8');
    ok(
      JSON.parse(t).incidents.list[0].packets.every((x) => x.shows),
      'the packets in the manifest',
    );
    ok(
      JSON.parse(t).incidents.list[0].review.status === 'needs-evidence' && JSON.parse(t).marks[0].review === 'more',
      'the decision in the manifest',
    );
    ok(/Needs evidence/.test(await p.innerText('#rm')), 'and in the list of notes');
    await p.click('#rm [data-un]');
    const back = async (s) => {
      await p.fill('#rt', '');
      await p.press('#rt', 'Tab');
      const f = path.join(T, 'x.json');
      fs.writeFileSync(f, s);
      await p.setInputFiles('#rif', f);
      await p.waitForFunction(
        () => !document.querySelector('#rie').hidden && document.querySelector('#rie').textContent,
      );
      await p.waitForTimeout(150);
      return [await p.innerText('#rie'), await p.inputValue('#rt')];
    };
    const good = await back(t);
    ok(/Notes brought back\./.test(good[0]) && good[1] === 'note of the case', 'as it left: ' + good);
    ok(/Needs evidence/.test(await p.innerText('#rm')), 'the decision came back');
    const ed = await back(t.replace('note of the case', 'another story'));
    ok(/changed after it was exported/.test(ed[0]) && ed[1] === '', 'edited: ' + ed);
    if (shots) await p.locator('#rie').screenshot({ path: path.join(shots, 'manifest.png') });
    await p.click('#riy');
    ok(
      (await p.inputValue('#rt')) === 'another story' && /not verified/.test(await p.innerText('#rie')),
      'only if the person says so',
    );
    ok(/could not be verified/.test(await p.innerText('#rl li >> nth=0')), 'and the log keeps it');
    const m = JSON.parse(t);
    delete m.manifest_sha256;
    const no2 = await back(JSON.stringify(m));
    ok(/no hash of its own/.test(no2[0]) && no2[1] === '', 'without a hash: ' + no2);
    await p.context().close();
    // two incidents: one open at a time
    {
      const { packets, write } = require('./pcap.js');
      const A = packets(fs.readFileSync(path.join(__dirname, 'captures', 'host-risk.pcap')));
      const B = packets(fs.readFileSync(EX));
      const F2 = path.join(T, 'intrusion-two.pcap');
      fs.writeFileSync(
        F2,
        write(
          A.h,
          [...A.a, ...B.a.map((x) => ({ ...x, t: x.t - B.a[0].t + A.a[0].t + 100 }))].sort((x, y) => x.t - y.t),
        ),
      );
      const c = await start('en', 1440, 900, F2);
      const L = c.locator('[data-inc]');
      ok(
        (await L.count()) === 2 && (await c.locator('[data-inc].open').count()) === 1,
        'two incidents, one open: ' + (await L.count()),
      );
      await c.locator('[data-iop]').click();
      ok(
        (await c.locator('[data-inc].open').getAttribute('data-inc')) === '1' &&
          (await c.locator('.isp').count()) === 1,
        'the other opens and the first one closes',
      );
      if (shots) await c.locator('.inv0').screenshot({ path: path.join(shots, 'incidents-two.png') });
      await c.context().close();
    }
    const q = await start('pt', 390, 844);
    const i2 = q.locator('[data-inc]').first();
    ok(/Aparece nos pacotes/.test(await i2.innerText()), 'in Portuguese');
    ok(await q.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'it fits a phone');
    if (shots) await i2.screenshot({ path: path.join(shots, 'incident-phone.png') });
    await q.context().close();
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
