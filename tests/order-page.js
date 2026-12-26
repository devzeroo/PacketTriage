// node tests/order-page.js  (after python3 build.py --app; needs Playwright)
// In a browser: a capture opens in the Diagnosis, one card says where to start, and thousands of cases do not stop the page.
const http = require('http');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { packets, write } = require('./pcap.js');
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
const DIST = path.join(__dirname, '..', 'dist');
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-or-'));

// attempts without an answer, three servers for each client, so that it is not a scan: a case for each server
function mute(count) {
  const { h, a } = packets(fs.readFileSync(path.join(__dirname, 'captures', 'tcp-timeout.pcap')));
  const syn = a.find((p) => p.d[23] === 6 && p.d[47] === 2);
  const L = [];
  for (let i = 0; i < count; i++) {
    for (let k = 0; k < 3; k++) {
      const d = Buffer.from(syn.d);
      const c = Math.floor(i / 3);
      d.set([0, 0, 10, 1, c >> 8, c & 255, 45, 9, i >> 8, i & 255], 24);
      d.writeUInt16BE(20000 + i, 34);
      L.push({ ...syn, d, t: syn.t + i * 0.01 + k });
    }
  }
  return write(
    h,
    L.sort((a, b) => a.t - b.t),
  );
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
  try {
    const x = await b.newContext({
      viewport: { width: 1440, height: 900 },
      reducedMotion: 'reduce',
      serviceWorkers: 'block',
    });
    const p = await x.newPage();
    p.setDefaultTimeout(6000);
    p.on('pageerror', (e) => err.push(e.message));
    await p.addInitScript(() => localStorage.setItem('pt.lang', 'en'));
    await p.goto(`http://localhost:${port}/`);
    await p.waitForFunction(() => /packets, /.test(document.querySelector('#meta').textContent));
    const open = async (f) => {
      await p.setInputFiles('#filei', f);
      await p.waitForFunction((f) => document.querySelector('#fname').textContent === f, path.basename(f));
    };
    await open(path.join(__dirname, '../examples/intrusion-exercise.pcap'));
    ok((await p.evaluate(() => location.hash)) === '#diagnosis', 'a capture opens in the Diagnosis');
    const from = p.locator('#dc [data-ins]');
    ok(
      /Several steps that resemble an attack: 192\.168\.10\.57/.test(await from.innerText()),
      'the first case belongs to the incident: ' + (await from.innerText()),
    );
    ok(/\bsec\b/.test(await p.locator('.ci').first().getAttribute('class')), 'and its signs are the first cases');
    await from.click();
    ok(
      (await p.locator('[data-inc].open').count()) === 1 && (await p.evaluate(() => location.hash)) === '#security',
      'and opens it',
    );
    await open(path.join(__dirname, '../examples/office-incident.pcap'));
    ok((await p.evaluate(() => location.hash)) === '#security', 'who chose another screen stays there');
    await p.click('#t-diagnosis');
    const first = await p.locator('.ci b').first().innerText();
    ok(first === (await p.innerText('#dc h2')), 'the first of the list is the open case: ' + first);
    // the cards on top cut the list, and their numbers are the cases that it shows
    for (const k of ['crit', 'warn', 'sec']) {
      const c = p.locator(`#dvn [data-g=${k}]`);
      if (await c.isDisabled()) continue;
      const n = +(await c.locator('b').innerText());
      await c.click();
      ok((await p.locator('#dl .ci').count()) === n, `the card ${k} shows its ${n} cases`);
      await c.click();
    }
    await p.fill('#dq', 'zzzz');
    ok((await p.locator('#dl .ci').count()) === 0, 'a search with no result');
    await p.fill('#dq', '');
    fs.writeFileSync(path.join(T, 'mute.pcap'), mute(700));
    await open(path.join(T, 'mute.pcap'));
    ok((await p.locator('.ci').count()) === 200, '200 cases at a time');
    await p.click('#dl [data-page="1"]');
    ok(/201 to 400 of 7\d\d/.test(await p.innerText('#dl')), 'the next page');
    await p.locator('.ci').last().click();
    await p.click('#dc .pn button:last-child');
    ok(
      /401 to 600/.test(await p.innerText('#dl')) && (await p.locator('.ci[aria-current]').count()) === 1,
      'the arrows turn the page',
    );
    await p.click('#t-signatures');
    ok((await p.locator('#sgd [data-dx]').count()) < 200, 'a signature shows its first findings');
    await p.click('#sgd [data-sgn]');
    ok((await p.locator('#sgd [data-dx]').count()) > 200, 'and more when asked');
    // what the person declares about the network
    await open(path.join(__dirname, 'captures', 'scan-host.pcap'));
    await p.click('#t-diagnosis');
    await p.locator('.ci').first().click();
    await p.click('#dc [data-kn]');
    ok(/^scanner [\d.]+ $/.test(await p.inputValue('#knx')), 'a case starts the line: ' + (await p.inputValue('#knx')));
    await p.fill('#knx', 'scaner x');
    await p.click('#kng');
    ok((await p.locator('#knb li').count()) === 1, 'a line that is not understood is said');
    const ip = '203.0.113.66';
    await p.fill('#knx', 'scanner ' + ip + ' Nessus');
    await p.click('#kng');
    await p.waitForFunction(() => /you declared/.test(document.querySelector('#notes').textContent));
    await p.click('#t-diagnosis');
    await p.locator('.ci', { hasText: '203.0.113.66' }).first().click();
    ok(
      /You declared [\d.]+ as a scanner \(Nessus\)/.test(await p.innerText('#dc')),
      'the case says that it was declared',
    );
    await p.reload();
    await p.waitForFunction(() => /you declared/.test(document.querySelector('#notes').textContent));
    ok(/1 known machine/.test(await p.evaluate(() => document.querySelector('#kns').textContent)), 'and it is kept');
    await p.click('#t-assets');
    await p.click('#knt');
    await p.click('#kno');
    await p.waitForFunction(() => !/you declared/.test(document.querySelector('#notes').textContent));
    ok((await p.evaluate(() => localStorage.getItem('pt.known'))) === null, 'until it is removed');
    await p.locator('#al [data-host]').first().click();
    ok((await p.locator('#hdb .sig6 .ql').count()) === 6, 'the card of a machine says what could be verified');
    if (process.argv[2]) {
      await p.locator('#hdb .sig6').scrollIntoViewIfNeeded();
      await p.screenshot({ path: path.join(process.argv[2], 'sight.png') });
    }
    await p.click('#hdc');
    if (process.argv[2]) {
      await p.fill('#knx', 'scanner 10.0.0.9 Nessus');
      await p.screenshot({ path: path.join(process.argv[2], 'network.png') });
    }
    await p.setViewportSize({ width: 390, height: 844 });
    await p.click('#t-diagnosis');
    await p.evaluate(() => scrollTo(0, 0));
    const y = await p.evaluate(() => [
      document.querySelector('#dvn').getBoundingClientRect().bottom,
      document.documentElement.scrollWidth,
    ]);
    ok(y[0] < 844 && y[1] <= 390, 'on a phone the four numbers are on the first screen: ' + y);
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
