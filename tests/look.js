// node tests/look.js  (after python3 build.py; needs Playwright)
// The CP Theme: the button turns it on and off, it is remembered, and the normal look comes back as it was.
let pw;
try {
  pw = require('playwright');
} catch {
  pw = require('/opt/node22/lib/node_modules/playwright');
}
const path = require('path');
const save = require('./save.js');
const X = path.join(__dirname, '..', 'examples', 'boss-mode-exercise');
const PAGE = 'file://' + path.join(__dirname, '..', 'dist', 'index.html');
let bad = 0;
let n = 0;
const eq = (a, b, m) => {
  n++;
  if (JSON.stringify(a) !== JSON.stringify(b)) {
    bad++;
    console.error('FAIL', m + ': ' + JSON.stringify(a) + ' instead of ' + JSON.stringify(b));
  }
};
(async () => {
  const b = await pw.chromium.launch();
  const err = [];
  const p = await (await b.newContext({ viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })).newPage();
  p.on('pageerror', (e) => err.push(e.message));
  p.on('console', (m) => m.type() === 'error' && err.push(m.text()));
  const ready = () => p.waitForFunction(() => document.querySelector('#bD').textContent);
  const now = () =>
    p.evaluate(() => {
      const d = document.documentElement.dataset;
      const t = (i) => document.querySelector(i).textContent;
      return [d.mode, d.skin || '', t('#cyb'), t('#t-boss span'), t('#bmk')];
    });
  const plain = ['light', '', 'CP Theme', 'Boss Mode', '+ Boss Mode'];
  const punk = ['dark', 'cyber', 'Boring Mode', 'NSA Mode', '+ NSA Mode'];
  await p.goto(PAGE);
  await ready();
  eq(
    await p.evaluate(() => ['href', 'target', 'rel'].map((k) => document.querySelector('#br').getAttribute(k))),
    ['https://packettriage.com/', '_blank', 'noopener'],
    'the logo opens the site in a new tab, and the capture stays',
  );
  await p.click('#mode');
  eq(await now(), plain, 'light, normal');
  await p.click('#cyb');
  eq(await now(), punk, 'CP Theme');
  eq(await p.locator('#mode').isVisible(), false, 'it is always dark');
  await p.reload();
  await ready();
  eq(await now(), punk, 'remembered');
  for (const t of [
    'diagnosis',
    'signatures',
    'assets',
    'security',
    'graph',
    'global',
    'compare',
    'reports',
    'traffic',
  ]) {
    await p.click('#t-' + t);
    eq(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, 'fits: ' + t);
  }
  // the nickname is for the screen: what is exported says Boss Mode
  await p.setInputFiles('#filei', [X + '.pcap', X + '.keys']);
  await p.waitForFunction(
    () => /✓/.test(document.querySelector('#bmk').textContent) && !document.querySelector('#notes').hidden,
  );
  eq(
    await p
      .locator('#notes')
      .innerText()
      .then((t) => /^NSA Mode/.test(t)),
    true,
    'the note on the screen',
  );
  await p.click('#t-reports');
  const f = save(p, 'html');
  const html = require('fs').readFileSync(await (await f).path(), 'utf8');
  eq([/Boss Mode/.test(html), /NSA Mode/.test(html)], [true, false], 'the report');
  await p.click('#cyb');
  eq((await now()).slice(0, 4), plain.slice(0, 4), 'back to light');
  eq(
    await p
      .locator('#notes')
      .innerText()
      .then((t) => /^Boss Mode/.test(t)),
    true,
    'and the note',
  );
  for (const w of [1000, 390]) {
    await p.setViewportSize({ width: w, height: 800 });
    await p.waitForFunction((w) => !!document.querySelector('main>footer #cyb') === w <= 850, w);
    eq(
      [await p.locator('#cyb').isVisible(), await p.evaluate(() => !!document.querySelector('main>footer #cyb'))],
      [true, w <= 850],
      'the button, in the menu or at the end of the page, at ' + w,
    );
    await p.click('#cyb');
    eq(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, 'fits at ' + w);
    if (w <= 850) {
      eq(
        await p.evaluate(
          () => document.querySelector('#cyb').offsetWidth === document.querySelector('#file').offsetWidth,
        ),
        true,
        'from side to side at ' + w,
      );
    }
  }
  // the run through the screens: it plays when the look is turned on, a key ends it, and the screen is the one it was
  await p.setViewportSize({ width: 1440, height: 900 });
  if ((await now())[1]) await p.click('#cyb');
  await p.click('#t-assets');
  const run = () => p.evaluate(() => !!document.querySelector('#cyrun'));
  const at = () =>
    p.evaluate(() => [
      document.querySelector('#tabs [aria-selected=true]').id,
      document.documentElement.dataset.skin || '',
    ]);
  await p.click('#cyb');
  await p.waitForTimeout(400);
  eq(await run(), false, 'no run with reduced motion');
  await p.click('#cyb');
  await p.emulateMedia({ reducedMotion: 'no-preference' });
  await p.reload();
  await ready();
  await p.click('#t-assets');
  await p.click('#cyb');
  await p.waitForSelector('#cyrun canvas', { state: 'attached' });
  await p.keyboard.press('Escape');
  await p.waitForSelector('#cyrun', { state: 'detached' });
  eq(await at(), ['t-assets', 'cyber'], 'a key ends the run');
  await p.click('#cyb');
  await p.waitForTimeout(400);
  eq([await run(), await at()], [false, ['t-assets', '']], 'no run on the way back');
  const t0 = Date.now();
  await p.click('#cyb');
  await p.waitForSelector('#cyrun canvas', { state: 'attached' });
  await p.waitForSelector('#cyrun', { state: 'detached' });
  const sec = (Date.now() - t0) / 1000;
  eq(sec > 10 && sec < 17, true, 'the run ends by itself, in ' + sec + ' s');
  eq(await at(), ['t-assets', 'cyber'], 'and the screen is the same');
  eq(err, [], 'no error');
  await b.close();
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
