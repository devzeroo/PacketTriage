// node tests/files-page.js  (after python3 build.py --app; needs Playwright and unzip)
// The Files tab in a browser: the list, one download, the .zip, and the question to a stand-in for VirusTotal, which only gets the SHA-256.
const http = require('http');
const path = require('path');
const fs = require('fs');
const os = require('os');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');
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
const ROOT = path.join(__dirname, '..');
const X = path.join(ROOT, 'examples', 'boss-mode-exercise');
const KEY = '0123456789abcdef'.repeat(4);
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-fp-'));
const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
const sha = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
(async () => {
  const seen = [];
  const out = [];
  const err = [];
  const shots = process.argv[2];
  const vt = http.createServer((q, r) => {
    const f = /^\/files\/([0-9a-f]{64})$/.exec(q.url);
    if (!/overall_quotas$/.test(q.url)) seen.push(q.url);
    r.writeHead(200, { 'Content-Type': 'application/json' });
    r.end(
      JSON.stringify(
        f
          ? {
              data: {
                attributes: {
                  last_analysis_stats: { malicious: 48, suspicious: 1, harmless: 0, undetected: 20 },
                  last_analysis_date: 1797000000,
                  last_analysis_results: { A: { category: 'malicious', engine_name: 'Engine A', result: 'trojan' } },
                },
              },
            }
          : {
              data: {
                api_requests_hourly: { user: { allowed: 240, used: 0 } },
                api_requests_daily: { user: { allowed: 500, used: 1 } },
              },
            },
      ),
    );
  });
  const base = `http://127.0.0.1:${await listen(vt)}/`;
  const probe = http.createServer(() => {});
  const port = await listen(probe);
  probe.close();
  const srv = spawn(
    process.execPath,
    [path.join(ROOT, 'tools', 'vt-relay.js'), path.join(ROOT, 'dist'), String(port)],
    { env: { ...process.env, VT_BASE: base } },
  );
  await new Promise((r) => srv.stdout.once('data', r));
  const b = await pw.chromium.launch();
  const home = `http://localhost:${port}/`;
  const start = async (o = {}) => {
    const x = await b.newContext({
      viewport: { width: o.w || 1440, height: o.h || 1000 },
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
        if (!localStorage.getItem('pt.lang')) {
          localStorage.setItem('pt.lang', l);
          localStorage.setItem('pt.mode', m);
        }
      },
      [o.l || 'en', o.m || 'dark'],
    );
    await p.goto(home);
    await p.waitForFunction(() => /packets|pacotes|paquetes/.test(document.querySelector('#meta').textContent));
    return p;
  };
  const rows = (p) => p.locator('#fltb tr[data-k]');
  const shot = (p, x) => (shots ? p.screenshot({ path: path.join(shots, x + '.png') }) : null);
  const down = async (p, s, to) => {
    const [d] = await Promise.all([p.waitForEvent('download'), (typeof s === 'string' ? p.locator(s) : s).click()]);
    await d.saveAs(path.join(T, to));
    await p.waitForFunction(() => document.querySelector('#flp').hidden);
    return d.suggestedFilename();
  };
  try {
    const p = await start();
    await p.click('#t-files');
    await rows(p).first().waitFor();
    ok(/invoice-viewer\.exe/.test(await p.innerText('#fltb')), 'the example has its program');
    await shot(p, 'company');
    ok(
      (await p.locator('#flz').isDisabled()) && (await p.locator('#flv').isDisabled()),
      'nothing marked, nothing to do',
    );
    await p.setInputFiles('#filei', [X + '.pcap', X + '.keys']);
    await p.waitForFunction(() => document.querySelectorAll('#bmq b').length > 1);
    await p.click('#t-files');
    await p.waitForFunction(() => /updater\.exe/.test(document.querySelector('#fltb').textContent));
    eq([await rows(p).count(), await p.innerText('#bF')], [1, '1'], 'another capture, another list');
    const row = rows(p).first();
    const t = await row.innerText();
    ok(/63\.1 kB/.test(t) && /cdn\.update-tools\.example/.test(t) && /HTTP \+ TLS/.test(t), 'name, size, origin: ' + t);
    const want = await row
      .locator('a')
      .getAttribute('href')
      .then((h) => h.split('/').pop());
    eq(await down(p, row.locator('[data-one]'), 'one'), 'updater.exe.bin', 'a program does not open by accident');
    eq(sha(path.join(T, 'one')), want, 'the content is the one of the hash');
    await p.selectOption('#flf', 'all');
    await p.fill('#flq', 'updater');
    await p.waitForFunction(() => document.querySelectorAll('#fltb tr[data-k]').length === 1);
    await p.fill('#flq', '');
    await p.waitForFunction(() => document.querySelectorAll('#fltb tr[data-k]').length === 100);
    await p.click('#fltb [data-more]');
    eq(await rows(p).count(), 147, 'everything');
    await p.locator('#fltb [data-so]').nth(2).click();
    ok(/sort/.test(await p.locator('#fltb thead,#fltb table').first().innerHTML()), 'sorted by size');
    await p.click('#flall');
    ok(
      /^Download 1\d\d files in a \.zip/.test(await p.innerText('#flz')),
      'all marked: ' + (await p.innerText('#flz')),
    );
    eq(await down(p, '#flz', 'a.zip'), 'boss-mode-exercise-files.zip', 'the .zip');
    execFileSync('unzip', ['-P', 'infected', '-tq', path.join(T, 'a.zip')]);
    ok(
      execFileSync('unzip', ['-Z1', path.join(T, 'a.zip')])
        .toString()
        .trim()
        .split('\n').length > 100,
      'with all of them',
    );
    await p.click('#flclr');
    await p.selectOption('#flf', 'top');
    await rows(p).locator('input').check();
    await p.uncheck('#flpw');
    await down(p, '#flz', 'b.zip');
    eq(
      execFileSync('unzip', ['-Z1', path.join(T, 'b.zip')])
        .toString()
        .trim()
        .split('\n'),
      ['updater.exe.bin', 'packettriage-files.csv'],
      'without the password',
    );
    await down(p, '#flcsv', 'l.csv');
    ok(fs.readFileSync(path.join(T, 'l.csv'), 'utf8').includes(want), 'the list');
    // VirusTotal
    ok(!out.some((u) => /\/vt\//.test(u)), 'nothing was asked yet');
    await p.click('#flv');
    await p.fill('#vki', KEY);
    await p.click('#vkf .pri');
    ok(await p.locator('#p-files').isVisible(), 'after the key, back to the files');
    await p.click('#flv');
    await p.waitForFunction(() => /^Done/.test(document.querySelector('#fls').textContent));
    eq(seen, ['/files/' + want], 'only the hash is asked');
    ok(/^Done/.test(await p.innerText('#fls')), 'said here: ' + (await p.innerText('#fls')));
    ok(!out.some((u) => u.includes(want)), 'and it is not in an address');
    await shot(p, 'virustotal');
    await row.locator('[data-cv]').click();
    ok(/203\.0\.113\.80/.test((await p.innerText('#lad')) + (await p.innerText('body'))), 'its packets');
    await p.click('#dcl');
    for (const l of ['pt', 'es']) {
      await p.click('#lgb');
      await p.click(`#lgm [data-l=${l}]`);
      await p.selectOption('#flf', 'all');
      ok(!/fl\.|undefined|[{}]/.test((await p.innerText('#p-files')).replace(/fl\.\w+@/g, '')), 'texts ' + l);
    }
    // a hosted lookup page from before
    await p.route('**/vt/', async (r) => {
      const x = await r.fetch();
      const t = (await x.text()).replace('ip|dom|file', 'ip|dom');
      const js = /<script>([\s\S]*?)<\/script>/.exec(t)[1];
      await r.fulfill({
        response: x,
        body: t.replace(
          /script-src 'sha256-[^']+'/,
          `script-src 'sha256-${crypto.createHash('sha256').update(js).digest('base64')}'`,
        ),
      });
    });
    await p.click('#lgb');
    await p.click('#lgm [data-l=en]');
    await p.selectOption('#flf', 'top');
    await p.click('#flv');
    await p.waitForFunction(() => /does not check files/.test(document.querySelector('#fls').textContent));
    ok(true, 'an old lookup page is said');
    // no keys, a phone, light colors
    const q = await start({ w: 390, h: 844, m: 'light', l: 'pt' });
    await q.setInputFiles('#filei', X + '.pcap');
    await q.waitForFunction(() => /boss/.test(document.querySelector('#fname').textContent));
    await q.evaluate(() => document.querySelector('#t-files').click());
    await q.waitForFunction(() => !document.querySelector('#flbd').hidden);
    ok(/79 conversas/.test(await q.innerText('#flnt')), 'closed TLS is said: ' + (await q.innerText('#flnt')));
    await shot(q, 'phone-closed');
    await q.click('#flb');
    ok(await q.locator('#bmi').isVisible(), 'and leads to Boss Mode');
    await q.keyboard.press('Escape');
    await q.setInputFiles('#filei', [X + '.pcap', X + '.keys']);
    await q.waitForFunction(() => document.querySelectorAll('#bmq b').length > 1);
    await q.evaluate(() => document.querySelector('#t-files').click());
    await q.waitForFunction(() => /updater/.test(document.querySelector('#fltb').textContent));
    ok(await q.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'fits a phone');
    await q.locator('#flbar').scrollIntoViewIfNeeded();
    await shot(q, 'phone');
    // HTTP/3: closed without the keys, and with them the files are there
    const h = await start();
    const Z = X.replace('boss-mode', 'http3');
    await h.setInputFiles('#filei', Z + '.pcap');
    await h.waitForFunction(() => /http3/.test(document.querySelector('#fname').textContent));
    await h.click('#t-files');
    await h.waitForFunction(() => !document.querySelector('#flbd').hidden);
    ok(/^\d+ encrypted/.test(await h.innerText('#flnt')), 'closed QUIC is said: ' + (await h.innerText('#flnt')));
    await h.setInputFiles('#filei', [Z + '.pcap', Z + '.keys']);
    await h.waitForFunction(() => document.querySelectorAll('#bmq b').length > 1);
    await h.click('#t-files');
    await h.waitForFunction(() => /updater\.exe/.test(document.querySelector('#fltb').textContent));
    ok(/HTTP\/3/.test(await rows(h).first().innerText()), 'says HTTP/3');
    await shot(h, 'http3');
    const w3 = await rows(h)
      .first()
      .locator('a')
      .getAttribute('href')
      .then((x) => x.split('/').pop());
    await down(h, rows(h).first().locator('[data-one]'), 'h3');
    eq(sha(path.join(T, 'h3')), w3, 'and it is downloaded whole');
    ok(out.filter((u) => !u.startsWith(home) && !/^(data|blob):/.test(u)).length === 0, 'only its own server');
    eq(err, [], 'no errors');
  } finally {
    await b.close();
    srv.kill();
    vt.close();
    vt.closeAllConnections();
    fs.rmSync(T, { recursive: true, force: true });
  }
  console.log(`${n - bad} of ${n} checks passed`);
  process.exit(bad ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
