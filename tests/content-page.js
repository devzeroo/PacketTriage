// node tests/content-page.js [folder for pictures]  (after python3 build.py --app; needs Playwright)
// Search, e-mails, logins and small pictures in a browser, with the exercise of content-case.js. A password must not leave the screen by any way.
const http = require('http');
const path = require('path');
const fs = require('fs');
const os = require('os');
const C = require('./content-case.js');
const save = require('./save.js');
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
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-cp-'));
const EX = path.join(T, 'exercise.pcap');
const BOSS = path.join(__dirname, '..', 'examples', 'boss-mode-exercise');
const SECRET = [
  'Bkp#2026!noite',
  'Backup2025',
  'Switch-Core-7',
  'Verao@2026',
  'errada123',
  'Erp-Svc-2024',
  'Paulo-1990',
  'paulo123',
];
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
        if (!localStorage.getItem('pt.lang')) {
          localStorage.setItem('pt.lang', l);
          localStorage.setItem('pt.mode', m);
        }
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
  const tab = (p, t) => p.evaluate((t) => document.querySelector('#t-' + t).click(), t);
  const shot = (p, x) => (shots ? p.screenshot({ path: path.join(shots, x + '.png') }) : null);
  const keep = async (d) => {
    const f = path.join(T, 'd' + n);
    await d.saveAs(f);
    return [d.suggestedFilename(), fs.readFileSync(f)];
  };
  const down = async (p, s) => {
    const [d] = await Promise.all([p.waitForEvent('download'), p.locator(s).first().click()]);
    return keep(d);
  };
  const find = async (p, s, m) => {
    if (m) await p.click(`#srm [data-m=${m}]`);
    await p.fill('#srq', s);
    await p.press('#srq', 'Enter');
    await p.waitForFunction(() => document.querySelector('#srp').hidden && document.querySelector('#srs').textContent);
    return p.innerText('#srs');
  };
  const clean = (t, m) => {
    for (const s of SECRET) ok(!t.includes(s), m + ' has a password: ' + s);
  };
  try {
    const p = await start();
    await open(p, EX, '^exercise');
    // logins
    await tab(p, 'logins');
    const rows = p.locator('#crtb tr[data-k]');
    await rows.first().waitFor();
    eq(
      [await rows.count(), await p.innerText('#bCr'), await p.innerText('#crn')],
      [9, '9', '9 logins in the clear, 7 accepted by the server.'],
      'the logins',
    );
    clean(await p.content(), 'the page before a click');
    ok(/Accepted after 2 refusals/.test(await rows.first().innerText()), 'FTP: ' + (await rows.first().innerText()));
    await shot(p, 'logins');
    await rows.first().locator('[data-pw]').click();
    ok(/Bkp#2026!noite/.test(await rows.first().innerText()), 'shown after a click');
    {
      const t = await p.content();
      eq(
        SECRET.slice(2).filter((x) => t.includes(x)),
        [],
        'and only that line, with what was tried before in it',
      );
    }
    await rows.first().locator('[data-pw]').click();
    clean(await p.innerText('#crtb'), 'the table, covered again');
    await rows.first().locator('[data-pw]').click();
    {
      const [nm, f] = await down(p, '#crcsv');
      eq(nm, 'exercise-logins.csv', 'the list');
      clean(f.toString(), 'the .csv');
      ok(/backup,covered,FTP/.test(f.toString()), 'says it is covered');
    }
    await p.selectOption('#crf', 'no');
    eq(await rows.count(), 1, 'only the refused');
    await p.selectOption('#crf', '');
    await p.fill('#crq', 'telnet');
    await p.waitForFunction(() => document.querySelectorAll('#crtb tr[data-k]').length === 1);
    await rows.first().locator('[data-cv]').click();
    ok(/10\.20\.0\.2/.test(await p.innerText('#dlg')), 'its packets');
    await p.click('#dcl');
    await p.fill('#crq', '');
    // what leaves: the reports, the case, and what Flima AI gets, with a password open on the screen
    await tab(p, 'reports');
    {
      const L = {};
      for (const k of ['html', 'json', 'md', 'time', 'hosts']) {
        L[k] = (await keep(await save(p, k)))[1].toString();
      }
      for (const k in L) clean(L[k], 'the report ' + k);
      ok(
        /Credentials/.test(L.html) && /\*{6}|covered/i.test(L.html) && /svc-erp/.test(L.html),
        'the report has the logins, covered',
      );
      ok(/## Credentials/.test(L.md), 'and the one in text');
    }
    await p.click('#aik');
    await p.click('#akp [data-p=claude]');
    await p.fill('#aki', 'sk-ant-test-0123456789abcdefghij');
    await p.click('#akf .pri');
    await tab(p, 'ai');
    await p.evaluate(() => {
      document.querySelector('#aisee').open = true;
    });
    await p.waitForFunction(() => document.querySelector('#aipre').textContent.length > 500);
    {
      const t = await p.evaluate(() => document.querySelector('#aipre').textContent);
      ok(t.includes('<capture_data>'), 'what Flima AI gets');
      clean(t, 'Flima AI');
      ok(!/svc-erp|"logins"/.test(t), 'Flima AI does not get the logins');
    }
    // e-mails
    await tab(p, 'mail');
    const L = p.locator('.mli');
    eq([await L.count(), await p.innerText('#bMl')], [4, '4'], 'the messages');
    await L.nth(2).click();
    {
      const t = await p.innerText('#mlr');
      for (const s of [
        'Fatura vencida: evite o bloqueio',
        'suporte@cobranca.example.net',
        'SPF: fail',
        'http://203.0.113.66/banco/entrar.php',
        'Shows one address and goes to another',
        'It is a program, but it came as .pdf',
        '1 picture from the internet was not loaded',
        'Prezado cliente',
      ]) {
        ok(t.includes(s), 'the trap, ' + s);
      }
    }
    eq(
      await p.locator('#mlr a, #mlr iframe, #mlr script, #mlr img').count(),
      0,
      'nothing in it can be clicked or loaded',
    );
    await shot(p, 'mail');
    await p.click('#mlr [data-v="1"]');
    ok(/Veja o boleto no anexo/.test(await p.innerText('.mlb')), 'the plain version');
    {
      const [nm, f] = await down(p, '#mlr [data-dl]');
      eq(
        [nm, f.subarray(0, 2).toString()],
        ['boleto.pdf', 'MZ'].map((x, i) => (i ? x : nm)),
        'the attachment',
      );
      ok(/\.bin$/.test(nm), 'a program does not open by accident: ' + nm);
    }
    await L.nth(0).click();
    eq(await p.locator('#mlr .thb').count(), 1, 'a picture of an attachment');
    await p.click('#mlr .thb');
    ok(
      await p.evaluate(() => {
        const i = document.querySelector('#thi');
        return document.querySelector('#thd').open && i.decode().then(() => i.naturalWidth === 480);
      }),
      'enlarged',
    );
    await p.click('#thc');
    await p.selectOption('#mlf', 'w');
    eq(await L.count(), 1, 'to look at with care');
    await p.selectOption('#mlf', '');
    await p.fill('#mlq', 'holerite');
    await p.waitForFunction(() => document.querySelectorAll('.mli').length === 1);
    await p.fill('#mlq', '');
    {
      const [, f] = await down(p, '#mlcsv');
      ok(/in-2|boleto\.pdf/.test(f.toString()), 'the list of messages');
    }
    // files
    await tab(p, 'files');
    await p.selectOption('#flf', 'img');
    eq(await p.locator('#fltb .thb img').count(), 3, 'small pictures');
    ok(
      await p.evaluate(() =>
        Promise.all(
          [...document.querySelectorAll('#fltb .thb img')].map((i) => {
            i.loading = 'eager';
            return i.decode().then(() => i.naturalWidth > 0);
          }),
        ).then((a) => a.every(Boolean)),
      ),
      'and they open',
    );
    await shot(p, 'files');
    await p.locator('#fltb [data-ml]').first().click();
    ok(
      (await p.locator('#p-mail').isVisible()) && /Relat/.test(await p.innerText('#mlr h3')),
      'from the file to its message',
    );
    // search
    await tab(p, 'search');
    eq(await find(p, '529.982.247-25'), '3 occurrences of “529.982.247-25”. In 3 conversations.', 'a number');
    ok(
      /inside a compressed answer/.test(await p.innerText('#srtb')) &&
        /inside a part of an e-mail/.test(await p.innerText('#srtb')),
      'where it was',
    );
    await shot(p, 'search');
    await p.locator('#srtb [data-pk]').first().click();
    ok(await p.locator('#pkd').isVisible(), 'the packet');
    await p.keyboard.press('Escape');
    await p.locator('#srtb [data-cv]').first().click();
    ok(await p.locator('#dlg').isVisible(), 'the conversation');
    await p.click('#dcl');
    {
      const [, f] = await down(p, '#srcsv');
      eq(f.toString().trim().split('\n').length, 4, 'the results');
    }
    await p.click('#srsee');
    ok(
      (await p.locator('#p-traffic').isVisible()) && (await p.locator('#cb tr').count()) === 3,
      'the three in Traffic',
    );
    await tab(p, 'search');
    ok(/^\d+ occurrence/.test(await find(p, '63 6d 64 2e 65 78 65', 'hex')), 'in hex');
    eq(await find(p, 'zz'), 'These are not bytes in hexadecimal. Example: 4d 5a 90 00.', 'an error that explains');
    ok(
      /^4 occurrences/.test(await find(p, '\\d{3}\\.\\d{3}\\.\\d{3}-\\d{2}', 're')),
      'a pattern: ' + (await p.innerText('#srs')),
    );
    ok(/does not appear/.test(await find(p, 'nothing-like-this', 'text')), 'nothing');
    await tab(p, 'reports');
    {
      const t = (await keep(await save(p, 'json')))[1].toString();
      ok(!t.includes('529.982'), 'what was searched is not in the case record');
      clean(t, 'the case record');
    }
    for (const l of ['pt', 'es']) {
      await p.click('#lgb');
      await p.click(`#lgm [data-l=${l}]`);
      for (const t of ['search', 'files', 'mail', 'logins']) {
        await tab(p, t);
        const x = await p.innerText('#p-' + t);
        ok(
          !/\b(sr|cr|ml|ct|fl)\.[a-z]|undefined|[{}]/.test(x.replace(/\\d\{.*$/gm, '')),
          'texts ' +
            l +
            ' ' +
            t +
            ': ' +
            (/.{0,30}(\b(sr|cr|ml|ct|fl)\.[a-z]|undefined|[{}]).{0,30}/.exec(x) || [''])[0],
        );
      }
    }
    // the menu and the other tabs do not answer to the same names
    eq(
      await p.evaluate(() => {
        const n = {};
        document.querySelectorAll('[id]').forEach((e) => {
          n[e.id] = (n[e.id] || 0) + 1;
        });
        return Object.keys(n).filter((k) => n[k] > 1);
      }),
      [],
      'one element for each id',
    );
    await tab(p, 'compare');
    await p.waitForFunction(() => /\d/.test(document.querySelector('#cs #bM').textContent));
    eq([await p.innerText('#bMl'), await p.innerText('#bCr')], ['4', '9'], 'the counters after a comparison');
    // another capture starts clean, and Boss Mode opens what TLS had
    await open(p, BOSS + '.pcap', '^boss');
    await tab(p, 'logins');
    await p.waitForFunction(() => !document.querySelector('#crbd').hidden);
    eq([await rows.count(), await p.locator('#crtl [data-bm]').count()], [0, 1], 'closed');
    await tab(p, 'search');
    ok(!(await p.innerText('#srtb')), 'no old results');
    await find(p, 'erp.example.local/');
    await p.setInputFiles('#filei', [BOSS + '.pcap', BOSS + '.keys']);
    await p.waitForFunction(() => document.querySelectorAll('#bmq b').length > 1);
    await tab(p, 'search');
    ok(/^\d+ oc|^\d+ ap/.test(await find(p, 'HTTP/1.1 200')), 'inside TLS: ' + (await p.innerText('#srs')));
    ok(/TLS/.test(await p.innerText('#srtb')), 'and says so');
    // a phone, light colors
    const q = await start({ w: 390, h: 844, m: 'light', l: 'pt' });
    await open(q, EX, '^exercise');
    for (const t of ['logins', 'mail', 'search', 'files']) {
      await tab(q, t);
      if (t === 'logins') await q.locator('#crtb tr[data-k]').first().waitFor();
      if (t === 'mail') {
        await q.locator('.mli').nth(2).click();
        ok(!(await q.locator('#mll').isVisible()), 'one thing at a time');
      }
      if (t === 'search') await find(q, 'marina');
      await shot(q, 'phone-' + t);
      if (t === 'mail') {
        await q.click('.mlback');
        ok(await q.locator('.mli').first().isVisible(), 'back to the list');
      }
      ok(await q.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'fits a phone: ' + t);
    }
    // a text hidden in the headers: covered until a click, and in nothing that leaves the page
    {
      const h = await start({ h: 1000 });
      await open(h, path.join(__dirname, 'captures', 'isn-text--base64.pcap'), '^isn-text');
      const pick = async (q) => {
        await tab(h, 'diagnosis');
        await h.fill('#dq', q);
        await h.locator('#dl .ci').first().click();
      };
      await pick('PT-SEC-085');
      const box = h.locator('#dc .hdn');
      const says = /quick brown fox/;
      const raw = /ZXhlcmNpc2U6/;
      const quiet = (t, m) => ok(!says.test(t) && !raw.test(t), m + ' has the hidden text');
      quiet(await h.content(), 'the page before a click');
      await shot(h, 'hidden-covered');
      await box.locator('[data-hd]').click();
      ok(says.test(await box.innerText()) && raw.test(await box.innerText()), 'the text, and how it crossed');
      ok(/look like Base64/.test(await h.innerText('#dc')), 'how it was written');
      await shot(h, 'hidden-shown');
      await tab(h, 'reports');
      const L = {};
      for (const k of ['html', 'json', 'md', 'time', 'hosts']) L[k] = (await keep(await save(h, k)))[1].toString();
      ok(/Text hidden in the TCP|may be hiding text/.test(L.html), 'the report has the finding');
      await h.click('#aik');
      await h.click('#akp [data-p=claude]');
      await h.fill('#aki', 'sk-ant-test-0123456789abcdefghij');
      await h.click('#akf .pri');
      await tab(h, 'ai');
      await h.evaluate(() => (document.querySelector('#aisee').open = true));
      await h.waitForFunction(() => document.querySelector('#aipre').textContent.length > 500);
      L.ai = await h.evaluate(() => document.querySelector('#aipre').textContent);
      ok(/isn-text/.test(L.ai), 'and so does the summary for Flima AI');
      for (const k in L) quiet(L[k], k);
      await pick('PT-TCP');
      ok(!(await box.count()), 'another case has no such part');
      await pick('PT-SEC-085');
      quiet(await box.innerText(), 'the case, opened again');
      await h.context().close();
    }
    ok(
      out.every((u) => u.startsWith(`http://localhost:${port}/`) || /^(blob|data):/.test(u)),
      'nothing leaves: ' + out.filter((u) => !u.startsWith('http://localhost') && !/^(blob|data):/.test(u)).slice(0, 3),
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
