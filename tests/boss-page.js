// node tests/boss-page.js  (after python3 build.py; needs Playwright)
// Boss Mode in a browser: the keys go in, the analysis is made again, a conversation is read, and nothing is kept or leaves the page.
let pw;
try {
  pw = require('playwright');
} catch {
  pw = require('/opt/node22/lib/node_modules/playwright');
}
const fs = require('fs');
const path = require('path');
const X = path.join(__dirname, '..', 'examples', 'boss-mode-exercise');
const PAGE = 'file://' + path.join(__dirname, '..', 'dist', 'index.html');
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
(async () => {
  const b = await pw.chromium.launch();
  const err = [];
  const net = [];
  const shots = process.argv[2];
  const start = async (o = {}) => {
    const x = await b.newContext({ viewport: { width: o.w || 1440, height: o.h || 1000 }, reducedMotion: 'reduce' });
    const p = await x.newPage();
    p.setDefaultTimeout(15000);
    p.on('pageerror', (e) => err.push(e.message));
    p.on('console', (m) => m.type() === 'error' && err.push(m.text()));
    p.on('request', (r) => {
      if (!/^(blob|data):/.test(r.url()) && r.url().split('#')[0] !== PAGE) net.push(r.url());
    });
    await p.addInitScript(
      ([l, m]) => {
        localStorage.setItem('pt.lang', l);
        localStorage.setItem('pt.mode', m);
      },
      [o.l || 'en', o.m || 'dark'],
    );
    await p.goto(PAGE);
    await p.waitForFunction(
      () => /company/.test(document.querySelector('#fname').textContent) && document.querySelector('#stop').hidden,
    );
    return p;
  };
  const text = (p, s) => p.locator(s).innerText();
  const open = async (p, f) => {
    await p.setInputFiles('#filei', f);
  };
  const shot = (p, x) => (shots ? p.screenshot({ path: path.join(shots, x + '.png') }) : null);
  const big = (p) =>
    p.waitForFunction(() => {
      const b = document.querySelectorAll('#bmq b');
      return b.length === 3 && /^\d/.test(b[1].textContent);
    });
  const p = await start();
  eq(
    [await p.getAttribute('#t-boss', 'aria-disabled'), await text(p, '#bmk')],
    ['true', '+ Boss Mode'],
    'off at first',
  );
  await p.click('#t-boss', { force: true });
  ok(await p.locator('#p-boss').isHidden(), 'and the tab does not open');
  await open(p, X + '.pcap');
  await p.waitForFunction(() => /boss/.test(document.querySelector('#fname').textContent));
  eq(await text(p, '#bD'), '', 'nothing wrong from the outside');
  // the box
  await p.click('#bmk');
  ok(await p.locator('#bmgo').isDisabled(), 'no key, no button');
  ok(
    /Flima AI/.test(await text(p, '#bmaw')) && (await p.locator('#bmaw').isVisible()),
    'the warning about Flima AI, before the button',
  );
  await p.fill('#bmi', 'hello');
  await p.waitForFunction(() => !document.querySelector('#bme').hidden);
  ok(/No TLS key/.test(await text(p, '#bme')), 'says that it is not a key');
  await p.fill('#bmi', '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----');
  await p.waitForFunction(() => /certificate/.test(document.querySelector('#bme').textContent));
  await p.fill('#bmi', '');
  await p.setInputFiles('#bmfi', X + '.keys');
  await p.waitForFunction(() => /76 sessions/.test(document.querySelector('#bmn').textContent));
  await shot(p, 'box');
  await p.click('#bmgo');
  await big(p);
  eq(
    await p
      .locator('#bmq b')
      .allInnerTexts()
      .then((a) => a.slice(0, 2)),
    ['76 of 79', '8'],
    'opened, and what was hidden',
  );
  eq(
    [await text(p, '#bD'), await text(p, '#bmk'), await p.locator('#bmnl button').count()],
    ['8', 'Boss Mode ✓', 8],
    'the rest of the page follows',
  );
  ok(/76 of 79/.test(await text(p, '#notes')), 'the note');
  await shot(p, 'page');
  // one conversation
  await p.click('#bmt [data-more]');
  await p.click('[data-so^="boss|2|"]');
  await p.locator('#bmt tr[data-c]', { hasText: '/login' }).first().click();
  await p.waitForSelector('.bmm');
  {
    const t = await text(p, '#bmc');
    ok(
      /POST \/login/.test(t) && !/guess000|Only-1/.test(t) && t.includes('password=***'),
      'what was said, with the password covered',
    );
  }
  await shot(p, 'talk');
  await p.check('#bmse');
  ok(/password=(guess000|Only-1|E)/.test(await text(p, '#bmc')), 'and shown when asked');
  await p.click('#bmlv [data-v=pk]');
  ok((await p.locator('#lad').isVisible()) && (await p.locator('#bmc').isHidden()), 'back to the packets');
  await p.click('#dcl');
  await p.locator('#bmnl button').first().click();
  ok(!(await p.locator('#p-diagnosis').isHidden()), 'a finding opens its case');
  await p.click('#t-traffic');
  await p.locator('#cb tr').first().click();
  ok(await p.locator('#bmlv').isVisible(), 'from the traffic too');
  await p.click('#dcl');
  // languages, another capture, off
  for (const l of ['pt', 'es']) {
    await p.click('#lgb');
    await p.click(`#lgm [data-l=${l}]`);
    await p.click('#t-boss');
    ok(!/bm\.|undefined|\{/.test(await text(p, '#p-boss')), 'texts ' + l);
  }
  eq(
    await p
      .evaluate(() => JSON.stringify(localStorage) + JSON.stringify(sessionStorage))
      .then((s) => /CLIENT_|boss/i.test(s)),
    false,
    'no key is kept',
  );
  await p.click('#bmk');
  await p.click('#bmdel');
  await p.waitForFunction(() => document.querySelector('#stop').hidden && !document.querySelector('#bD').textContent);
  eq(
    [
      await text(p, '#bmk'),
      await p.getAttribute('#t-boss', 'aria-disabled'),
      await p.locator('#notes').isHidden(),
      await p.inputValue('#bmi'),
    ],
    ['+ Boss Mode', 'true', true, ''],
    'off: as before',
  );
  // capture and keys chosen together, on a phone, in light colors
  const q = await start({ w: 390, h: 844, m: 'light', l: 'pt' });
  await open(q, [X + '.pcap', X + '.keys']);
  await big(q);
  eq(await text(q, '#fname'), 'boss-mode-exercise.pcap', 'both files at once');
  ok(await q.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'fits a phone');
  await q.click('#bmk');
  await q.locator('#bmaw').scrollIntoViewIfNeeded();
  await shot(q, 'phone-box');
  await q.click('#bmx');
  await q.evaluate(() => document.querySelector('#bmbd').scrollIntoView());
  await shot(q, 'phone');
  await q.locator('#bmt tr[data-c]').first().click();
  await q.waitForSelector('#bmc .bmm');
  await shot(q, 'phone-talk');
  await q.click('#dcl');
  await q.evaluate(() => (document.querySelector('#ex').value = 'company'));
  await q.selectOption('#ex', 'office');
  await q.waitForFunction(() => /office/.test(document.querySelector('#fname').textContent));
  ok(
    (await q.locator('#bmmi').isVisible()) || /TLS/.test(await text(q, '#bmde')),
    'keys of another capture: it says so',
  );
  await shot(q, 'phone-other');
  const w = await start({ m: 'light' });
  await open(w, [X + '.pcap', X + '.keys']);
  await big(w);
  await shot(w, 'light');
  // HTTP/3: a client that changes its address is read as one conversation
  const u = await start();
  const Z = X.replace('boss-mode', 'http3');
  await open(u, [Z + '.pcap', Z + '.keys']);
  await big(u);
  eq(
    await u
      .locator('#bmq b')
      .allInnerTexts()
      .then((a) => a.slice(0, 2)),
    ['40 of 42', '7'],
    'HTTP/3 opened, and what was hidden',
  );
  ok(/QUIC v1 · /.test(await text(u, '#bmt')) && !/bm\./.test(await text(u, '#p-boss')), 'says that it is QUIC');
  await shot(u, 'http3');
  await u.click('#bmt [data-more]');
  await u.locator('#bmt tr[data-c]', { hasText: '10.40.9.12' }).first().click();
  await u.waitForSelector('.bmm');
  {
    const t = await text(u, '#bmc');
    ok(
      /GET \/cart/.test(t) && /POST \/orders\/4412\/note/.test(t) && !/session=[0-9a-f]/.test(t),
      'all of the connection, with the cookies covered',
    );
    ok(/TLS 1\.3 · Open/.test(await text(u, '#bmls')), 'its line');
  }
  await shot(u, 'http3-talk');
  await u.locator('#bmc [data-pk]').last().click();
  ok(/HTTP\/3|POST|201/.test(await text(u, 'body')), 'its packet');
  eq([err, net], [[], []], 'no error, no connection');
  await b.close();
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
