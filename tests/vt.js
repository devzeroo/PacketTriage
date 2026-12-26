// node tests/vt.js  (after python3 build.py --app; needs Playwright)
// The lookup on VirusTotal, against a stand-in for its API: what leaves, in which order, at which pace, and what comes back. Nothing is asked of the real one.
const http = require('http');
const path = require('path');
const fs = require('fs');
const { spawn } = require('child_process');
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
const KEY = '0123456789abcdef'.repeat(4);
const relay = require('../tools/vt-relay.js');
const listen = (s) => new Promise((r) => s.listen(0, '127.0.0.1', () => r(s.address().port)));
(async () => {
  // the stand-in
  const seen = [];
  let day = 500;
  let hour = 240;
  let used = 12;
  let fail = 0;
  const eng = (m, s) => ({
    data: {
      attributes: {
        last_analysis_stats: { malicious: m, suspicious: s, harmless: 60, undetected: 30 - m - s, timeout: 2 },
        last_analysis_date: 1797000000,
        last_analysis_results: {
          A: { category: m ? 'malicious' : 'harmless', engine_name: 'Engine <b>A</b>', result: 'malware' },
          B: { category: s ? 'suspicious' : 'undetected', engine_name: 'Engine B', result: null },
        },
        whois: 'long text',
      },
    },
  });
  const vt = http.createServer((q, r) => {
    seen.push([q.url, q.headers['x-apikey']]);
    const say = (c, o) => {
      r.writeHead(c, { 'Content-Type': 'application/json' });
      r.end(JSON.stringify(o));
    };
    if (q.headers['x-apikey'] !== KEY) return say(401, { error: { code: 'WrongCredentialsError' } });
    if (/overall_quotas$/.test(q.url)) {
      return say(200, {
        data: {
          api_requests_hourly: { user: { allowed: hour, used: 0 } },
          api_requests_daily: { user: { allowed: day, used } },
          api_requests_monthly: { user: { allowed: 15500, used: 0 } },
        },
      });
    }
    if (fail) {
      fail--;
      return say(429, { error: { code: 'QuotaExceededError' } });
    }
    if (seen.length % 5 === 0) return say(404, { error: { code: 'NotFoundError' } });
    say(200, eng(seen.length % 3 === 0 ? 5 : 0, seen.length % 4 === 0 ? 1 : 0));
  });
  const base = `http://127.0.0.1:${await listen(vt)}/`;

  // the relay by itself
  {
    const s = http.createServer((q, r) => relay(q, r, q.url.slice(1), base));
    const at = `http://127.0.0.1:${await listen(s)}/`;
    const get = async (p, h = { 'x-apikey': KEY }, m = 'POST', to = 'ask') => {
      const r = await fetch(at + to, { headers: { ...h, 'x-ask': p }, method: m });
      return [r.status, await r.json()];
    };
    const r = await get('ip_addresses/8.8.8.8');
    eq([r[0], Object.keys(r[1])], [200, ['mal', 'sus', 'all', 'at', 'who']], 'only what the app shows');
    eq((await get('quotas'))[1], { hour: 240, day: 500, used: 12 }, 'the limits of the key');
    const k = seen.length;
    for (const [p, h, m, c] of [
      ['ip_addresses/8.8.8.8', {}, 'POST', 401],
      ['ip_addresses/8.8.8.8', { 'x-apikey': 'abc' }, 'POST', 401],
      ['ip_addresses/8.8.8.8', undefined, 'GET', 405],
      ['files/abc', undefined, 'POST', 400],
      ['ip_addresses/8.8.8', undefined, 'POST', 400],
      ['domains/a.b%2F..%2Fusers', undefined, 'POST', 400],
      ['domains/..%2F..', undefined, 'POST', 400],
      ['domains/nodot', undefined, 'POST', 400],
      ['users/x', undefined, 'POST', 400],
      ['domains/%E0%A4%A', undefined, 'POST', 400],
      ['ip_addresses/8.8.8.8', { 'x-apikey': KEY, 'sec-fetch-site': 'cross-site' }, 'POST', 403],
    ]) {
      eq((await get(p, h, m))[0], c, 'refused: ' + p + ' ' + (m || ''));
    }
    eq((await get('quotas', undefined, undefined, 'ip_addresses/8.8.8.8'))[0], 404, 'no question in the address');
    eq(seen.length, k, 'and nothing of that goes on');
    eq((await get('ip_addresses/2001%3A4860%3A4860%3A%3A8888'))[0], 200, 'version 6');
    eq((await get('quotas', { 'x-apikey': 'f'.repeat(64) }))[0], 401, 'a wrong key');
    ok(
      seen.every(([u]) => /^\/(ip_addresses|domains|users)\//.test(u)),
      'only questions of reading',
    );
    s.close();
    s.closeAllConnections();
  }

  // the app, in a hosted copy
  const probe = http.createServer(() => {});
  const port = await listen(probe);
  probe.close();
  const srv = spawn(
    process.execPath,
    [path.join(__dirname, '..', 'tools', 'vt-relay.js'), path.join(__dirname, '..', 'dist'), String(port)],
    { env: { ...process.env, VT_BASE: base } },
  );
  let said = '';
  srv.stdout.on('data', (d) => (said += d));
  srv.stderr.on('data', (d) => (said += d));
  await new Promise((r) => srv.stdout.once('data', r));
  const b = await pw.chromium.launch();
  const home = `http://localhost:${port}/`;
  const err = [];
  const out = [];
  try {
    const x = await b.newContext({ viewport: { width: 1280, height: 900 }, serviceWorkers: 'block' });
    const p = await x.newPage();
    p.setDefaultTimeout(6000);
    p.on('pageerror', (e) => err.push(e.message));
    p.on('console', (m) => m.type() === 'error' && err.push(m.text()));
    x.on('request', (r) => out.push(r.url()));
    await p.goto(home);
    await p.waitForFunction(() => /packets, /.test(document.querySelector('#meta').textContent));
    const off = () =>
      p.evaluate(() => {
        const t = document.querySelector('#t-vt');
        const was = location.hash;
        t.click();
        return (
          t.offsetWidth > 0 &&
          t.getAttribute('aria-disabled') === 'true' &&
          t.tabIndex === -1 &&
          /\+ VirusTotal/.test(t.title) &&
          document.querySelector('#p-vt').hidden &&
          location.hash === was
        );
      });
    ok(await off(), 'without a key the tab is there, off');
    if (process.env.SHOT) await p.screenshot({ path: process.env.SHOT + '-off.png' });
    await p.selectOption('#ex', 'intrusion');
    await p.waitForFunction(() => /intrusion/.test(document.querySelector('#fname').textContent));
    eq(await p.innerText('#vtk'), '+ VirusTotal', 'the link beside About');
    await p.click('#vtk');
    await p.fill('#vki', '123');
    await p.click('#vkf .pri');
    ok(await p.locator('#vke').isVisible(), 'what is not a key');
    await p.fill('#vki', ' ' + KEY.toUpperCase() + ' ');
    await p.click('#vkf .pri');
    ok(
      (await p.locator('#t-vt').getAttribute('aria-disabled')) === 'false' && (await p.locator('#p-vt').isVisible()),
      'with the key, the tab turns on',
    );
    eq(
      await p.$$eval('#tabs [role=tab]', (l) => l.slice(-4, -2).map((e) => e.id)),
      ['t-reports', 't-vt'],
      'below Reports',
    );
    ok(!out.some((u) => /\/vt\//.test(u)), 'nothing is loaded or asked yet');
    const col = (i) => p.$$eval('#vtt tbody tr', (L, i) => L.map((r) => r.cells[i].innerText.trim()), i);
    const pr = await col(1);
    const names = (await col(2)).map((s) => s.split('\n')[0]);
    const rank = (s) => ['High', 'Medium', 'Low'].indexOf(s);
    ok(
      pr.length > 1 && pr.every((s, i) => rank(s) >= 0 && (!i || rank(pr[i - 1]) <= rank(s))),
      'from the highest priority: ' + pr,
    );
    ok((await col(3)).every(Boolean), 'each with its reason');
    ok(
      names.every(
        (s) =>
          !/^(10|127|192\.168|169\.254)\.|^172\.(1[6-9]|2\d|3[01])\.|\.(local|lan|internal|corp|example|test)$/.test(s),
      ),
      'no private address, no internal name: ' + names,
    );
    await p.click('#vtclr');
    ok(await p.locator('#vtc').isDisabled(), 'nothing marked, nothing to do');
    const marks = p.locator('#vtt input');
    const want = names.slice(0, 2);
    await marks.nth(0).check();
    await marks.nth(1).check();
    eq(await p.innerText('#vtc'), 'Check 2 items', 'the button counts');
    const k = seen.length;
    await p.click('#vtc');
    await p.waitForFunction(() => /^Done/.test(document.querySelector('#vte').textContent));
    eq(
      seen.slice(k).map(([u]) => decodeURIComponent(u).replace(KEY, 'KEY')),
      ['/users/KEY/overall_quotas', ...want.map((v) => (/^[\d.]+$|:/.test(v) ? '/ip_addresses/' : '/domains/') + v)],
      'only what was marked is asked, in order',
    );
    const r = await col(4);
    ok(
      /engine|known/.test(r[0]) && /engine|known/.test(r[1]) && r.slice(2).every((s) => s === '–'),
      'the answers in the table: ' + r.slice(0, 3),
    );
    ok(
      /Free key: 4 per minute\. 14 of 500/.test(await p.innerText('#vtq')),
      'the limits: ' + (await p.innerText('#vtq')),
    );
    eq(await p.locator('iframe').count(), 0, 'the page apart is gone after that');
    eq(await p.locator('#vtt b b').count(), 0, 'texts of the answer are not markup');
    ok(
      out.filter((u) => !u.startsWith(home) && !/^(data|blob):/.test(u)).length === 0,
      'the browser only talks to its own server',
    );
    ok(
      !out.some((u) => u.includes(KEY) || want.some((v) => u.includes(v))),
      'neither the key nor the question is in an address, which servers write down',
    );
    if (names.length >= 7) {
      await p.click('#vtclr');
      for (let i = 2; i < 7; i++) await marks.nth(i).check();
      await p.selectOption('#vtp', 'slow');
      const k = seen.length;
      await p.click('#vtc');
      await p.waitForFunction(() => /^Waiting/.test(document.querySelector('#vte').textContent));
      eq(seen.length - k, 5, 'four per minute, after the limits');
      await p.click('#vts');
      ok(/^Stopped: 4/.test(await p.innerText('#vte')), 'stop');
      await p.waitForTimeout(300);
      eq(seen.length - k, 5, 'and it does stop');
    } else ok(false, 'too few addresses in the example: ' + names.length);
    // a key that allows more
    day = 30000;
    hour = 60000;
    await p.selectOption('#vtp', 'auto');
    await p.click('#vtclr');
    for (const i of [0, 1, 2, 3, 4, 5]) await marks.nth(i).check();
    await p.click('#vtc');
    await p.waitForFunction(() => /^Done: 6/.test(document.querySelector('#vte').textContent), null, { timeout: 8000 });
    ok(/higher limit/.test(await p.innerText('#vtq')), 'found by itself that the key allows more');
    fail = 1;
    await marks.nth(0).check();
    await p.click('#vtc');
    await p.waitForFunction(() => /^Waiting/.test(document.querySelector('#vte').textContent));
    ok(/4 per minute/.test(await p.innerText('#vtq')), 'slows down when VirusTotal says so');
    await p.click('#vts');
    used = 30000;
    await marks.nth(0).check();
    await p.click('#vtc');
    await p.waitForFunction(() => /limit of your key/.test(document.querySelector('#vte').textContent));
    ok(true, 'nothing left today');
    used = 12;
    // order, languages, report
    await p.locator('#vtt [data-so]').nth(3).click();
    eq(await p.locator('#vtt th').nth(4).getAttribute('aria-sort'), 'descending', 'sorts by answer');
    await p.click('#lgb');
    await p.click('#lang [data-l=pt]');
    ok(
      /Consultar/.test(await p.innerText('#vtc')) && /Análise VirusTotal/.test(await p.innerText('#t-vt')),
      'in Portuguese',
    );
    await p.click('#lgb');
    await p.click('#lang [data-l=en]');
    await p.setViewportSize({ width: 390, height: 844 });
    ok(await p.evaluate(() => document.documentElement.scrollWidth <= 390), 'fits a phone');
    await p.setViewportSize({ width: 1280, height: 900 });
    if (process.env.SHOT) await p.screenshot({ path: process.env.SHOT + '-vt.png' });
    // it stays, it can be deleted, and it can be only for now
    await p.reload();
    await p.waitForFunction(() => /packets, /.test(document.querySelector('#meta').textContent));
    ok((await p.locator('#t-vt').getAttribute('aria-disabled')) === 'false', 'the key is kept');
    await p.selectOption('#ex', 'office');
    await p.waitForFunction(() => /office/.test(document.querySelector('#fname').textContent));
    ok(
      (await p.locator('#vtbar').isHidden()) && /no public address/.test(await p.innerText('#vtt')),
      'a capture without public addresses',
    );
    await p.selectOption('#ex', 'intrusion');
    await p.waitForFunction(() => /intrusion/.test(document.querySelector('#fname').textContent));
    await p.click('#vtk');
    if (process.env.SHOT) await p.screenshot({ path: process.env.SHOT + '-key.png' });
    await p.click('#vkd');
    ok(
      (await off()) && (await p.evaluate(() => !localStorage.getItem('pt.vt') && !sessionStorage.getItem('pt.vt'))),
      'and deleted',
    );
    await p.click('#vtk');
    await p.fill('#vki', 'f'.repeat(64));
    await p.uncheck('#vkk');
    await p.click('#vkf .pri');
    ok(
      await p.evaluate(() => !localStorage.getItem('pt.vt') && !!sessionStorage.getItem('pt.vt')),
      'only for this tab',
    );
    err.length = 0;
    await p.click('#vtsug');
    await p.click('#vtc');
    await p.waitForFunction(() => /did not accept/.test(document.querySelector('#vte').textContent));
    ok(true, 'a wrong key is said');
    err.length = 0;
    ok(
      await p.evaluate(() =>
        fetch('vt/api/ask').then(
          () => false,
          () => true,
        ),
      ),
      'the app itself still cannot connect',
    );
    err.length = 0;
    eq(said.trim().split('\n').length, 1, 'the server writes nothing down');
    ok(!said.includes(KEY), 'nor the key');
    eq(err, [], 'no errors');
  } finally {
    await b.close();
    srv.kill();
    vt.close();
    vt.closeAllConnections();
  }
  console.log(bad ? `${bad} of ${n} checks failed` : `lookup on VirusTotal: ${n} checks, all good`);
  process.exitCode = bad ? 1 : 0;
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
