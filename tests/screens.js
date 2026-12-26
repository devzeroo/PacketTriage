// node tests/screens.js  (after python3 build.py; needs Playwright)
// The investigation graph and the map in a browser, from the file on disk: what a person does, what is exported, and that nothing leaves the page.
let pw;
try {
  pw = require('playwright');
} catch {
  pw = require('/opt/node22/lib/node_modules/playwright');
}
const W = require('./world.js');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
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
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-'));
const file = (x, b) => {
  const f = path.join(T, x);
  fs.writeFileSync(f, b);
  return f;
};
const F = {
  graph: file('graph.pcap', W.graphCapture()),
  map: file('map.pcap', W.mapCapture()),
  evil: file('evil.pcap', W.evilCapture()),
  city: file('test-city.mmdb', W.cityDb()),
  asn: file('test-asn.csv', W.asnCsv()),
  junk: file('junk.mmdb', Buffer.from('not a database')),
};
const PAGE = 'file://' + path.join(__dirname, '..', 'dist', 'index.html');
// a strict reader of CSV: quotes, commas and lines inside quotes
const csv = (s) => {
  const L = [[]];
  let c = '';
  let q = false;
  for (let i = 0; i < s.length; i++) {
    const h = s[i];
    if (q) {
      if (h === '"' && s[i + 1] === '"') {
        c += '"';
        i++;
      } else if (h === '"') q = false;
      else c += h;
    } else if (h === '"') q = true;
    else if (h === ',' || h === '\n') {
      L[L.length - 1].push(c.replace(/\r$/, ''));
      c = '';
      if (h === '\n') L.push([]);
    } else c += h;
  }
  if (c || L[L.length - 1].length) L[L.length - 1].push(c);
  else L.pop();
  return L;
};
(async () => {
  const b = await pw.chromium.launch();
  const err = [];
  const net = [];
  const start = async (o = {}) => {
    const x = await b.newContext({
      viewport: { width: o.w || 1440, height: 1000 },
      acceptDownloads: true,
      reducedMotion: 'reduce',
    });
    const p = await x.newPage();
    p.setDefaultTimeout(15000);
    p.on('pageerror', (e) => err.push(e.message));
    p.on('console', (m) => m.type() === 'error' && err.push(m.text()));
    p.on('request', (r) => {
      if (!/^(blob|data):/.test(r.url()) && r.url().split('#')[0] !== PAGE) net.push(r.url());
    });
    await p.addInitScript(
      ([l, m]) => {
        try {
          localStorage.setItem('pt.lang', l);
          localStorage.setItem('pt.mode', m);
        } catch {}
      },
      [o.lang || 'en', o.mode || 'dark'],
    );
    await p.goto(PAGE);
    await p.waitForFunction(() => /packets|pacotes|paquetes/.test(document.querySelector('#meta').textContent));
    await p.evaluate(() => document.querySelector('#t-global').click());
    await p.waitForFunction(() => document.querySelectorAll('#gmdb .hr').length === 2);
    if (!o.own) await p.evaluate(() => document.querySelector('#gex').click());
    await p.evaluate(() => document.querySelector('#t-traffic').click());
    return p;
  }; // most checks use small databases whose content is known, without the one that comes with the page
  const load = async (p, f) => {
    await p.setInputFiles('#filei', f);
    await p.waitForFunction((x) => document.querySelector('#fname').textContent === x, path.basename(f));
    await p.waitForTimeout(150);
  };
  const geo = async (p, ...f) => {
    const k = await p.locator('#gmdb .hr').count();
    await p.setInputFiles('#gef', f);
    await p.waitForFunction((k) => document.querySelectorAll('#gmdb .hr').length >= k, k + f.length);
  };
  const text = (p, s) => p.locator(s).innerText();
  const get = async (p, s) => {
    const [d] = await Promise.all([p.waitForEvent('download'), p.click(s)]);
    return { name: d.suggestedFilename(), s: fs.readFileSync(await d.path(), 'utf8') };
  };
  const tick = (p) => p.waitForTimeout(350);
  const p = await start();
  {
    const now = () => text(p, '#lgb');
    const open = () => p.locator('#lgm').isVisible();
    const lang = () => p.evaluate(() => document.documentElement.lang);
    ok((await now()) === 'EN' && !(await open()), 'only the language in use');
    await p.click('#lgb');
    ok(await open(), 'the others open');
    await p.keyboard.press('ArrowDown');
    await p.keyboard.press('Enter');
    eq(
      [await now(), await lang(), await open(), await p.getAttribute('#lgb', 'aria-label')],
      ['BR', 'pt-BR', false, 'Idioma: Português (Brasil)'],
      'chosen by keyboard',
    );
    await p.keyboard.press('Enter');
    await p.keyboard.press('Escape');
    ok(!(await open()) && (await p.evaluate(() => document.activeElement.id === 'lgb')), 'Escape closes');
    await p.click('#lgb');
    await p.mouse.click(700, 500);
    ok(!(await open()), 'a click outside closes');
    await p.click('#lgb');
    await p.click('#lgm [data-l=en]');
    eq(await now(), 'EN', 'back to English');
  }

  /* ---------- graph ---------- */
  await p.click('#t-graph');
  await load(p, F.graph);
  ok(!(await p.locator('#p-graph').isHidden()), 'the graph stays open when the capture changes');
  const j0 = JSON.parse((await get(p, '#grj')).s);
  eq([j0.schema, j0.derived], ['packettriage-graph/1', true], 'format of the JSON');
  ok(/^[0-9a-f]{64}$/.test(j0.capture.sha256) && j0.capture.file === 'graph.pcap', 'the capture is identified');
  eq(
    j0.edges.filter((e) => e.kind === 'resolves_to').map((e) => [e.from, e.to, e.status, e.evidence.packets]),
    [
      ['d:shop.test', 'h:198.18.0.5', 'observed', [2]],
      ['d:v6.test', 'h:2001:db8::5', 'observed', [4]],
    ],
    'DNS answers in the JSON',
  );
  ok(
    j0.edges.filter((e) => e.status === 'inferred').every((e) => e.reason),
    'each inferred link says why',
  );
  ok(!j0.edges.some((e) => e.from === 'd:silent.test'), 'a question alone resolves to nothing');
  {
    const id = new Set(j0.nodes.map((x) => x.id));
    ok(
      j0.edges.every((e) => id.has(e.from) && id.has(e.to)),
      'the JSON is closed',
    );
  }
  await p.fill('#grq', 'silent');
  await p.press('#grq', 'Enter');
  await tick(p);
  ok(/silent\.test/.test(await text(p, '#gri h2')), 'search and Enter select');
  {
    const j = JSON.parse((await get(p, '#grj')).s);
    eq(
      [j.nodes.map((x) => x.id).sort(), j.filters.search],
      [['d:silent.test', 'h:192.168.7.20'], 'silent'],
      'the file has what the filter shows',
    );
    const c = csv((await get(p, '#grc')).s);
    eq([c.length - 1, new Set(c.map((l) => l.length)).size], [j.edges.length, 1], 'and so does the CSV');
  }
  await p.click('#grr');
  await tick(p);
  eq(JSON.parse((await get(p, '#grj')).s).nodes.length, j0.nodes.length, 'reset brings all back');
  await p.fill('#grq', 'v6.test');
  await p.press('#grq', 'Enter');
  await p.click('#grm [data-v=sel]');
  await p.fill('#grq', '');
  await tick(p);
  eq(
    JSON.parse((await get(p, '#grj')).s)
      .nodes.map((x) => x.id)
      .sort(),
    ['d:v6.test', 'h:192.168.7.20', 'h:2001:db8::5'],
    'around the selection',
  );
  await p.click('#gri [data-exp]');
  await tick(p);
  await p.click('#gri [data-star]');
  ok((await p.locator('#gri [data-star]').getAttribute('aria-pressed')) === 'true', 'bookmark');
  await p.click('#t-reports');
  ok(/v6\.test/.test(await text(p, '#p-reports')), 'a bookmark appears in Reports');
  await p.click('#t-graph');
  await p.click('#grr');
  await p.locator('#grx tr[data-e^="dns d:shop.test"] button').click();
  ok(/#2/.test(await text(p, '#gri')), 'a link shows its packets');
  await p.locator('#gri [data-pf="2"]').click();
  await tick(p);
  ok(await p.evaluate(() => [...document.querySelectorAll('dialog')].some((d) => d.open)), 'and opens them');
  await p.keyboard.press('Escape');
  await p.locator('#gri [data-see]').click();
  await tick(p);
  ok(!(await p.locator('#p-traffic').isHidden()), 'see the conversations');
  await p.click('#t-graph');
  // canvas: click, drag, keys, wheel
  {
    const px = () => p.evaluate(() => document.querySelector('#grcv').toDataURL());
    const a = await px();
    await p.focus('#grcv');
    await p.keyboard.press('ArrowLeft');
    await tick(p);
    const c = await px();
    ok(a !== c, 'arrows move');
    await p.keyboard.press('+');
    await tick(p);
    const d = await px();
    ok(c !== d, '+ zooms');
    const r = await p.locator('#grcv').boundingBox();
    await p.mouse.move(r.x + r.width / 2, r.y + r.height / 2);
    await p.mouse.wheel(0, 300);
    await tick(p);
    ok(d !== (await px()), 'the wheel zooms after a click');
    await p.click('#grzf');
    await tick(p);
  }
  // indicators
  await p.click('#t-security');
  await p.evaluate(() => {
    for (let e = document.querySelector('#iot'); e; e = e.parentElement) if (e.tagName === 'DETAILS') e.open = true;
  });
  await p.evaluate(() => {
    document.querySelector('#iot').value = '198.18.0.5';
    document.querySelector('#iog').click();
  });
  await p.click('#t-graph');
  await tick(p);
  {
    const j = JSON.parse((await get(p, '#grj')).s);
    eq(
      j.edges.filter((e) => e.kind === 'matched_ioc').map((e) => [e.from, e.to]),
      [['h:198.18.0.5', 'i:198.18.0.5']],
      'indicator in the graph',
    );
  }

  // the other views: the path, the changes and the image
  {
    const eg = (f) => path.join(__dirname, '..', 'examples', f + '.pcap');
    const n = () => p.locator('#gri .nb2').count();
    const dead = () => p.locator('#gre').isVisible();
    await load(p, eg('company-incident'));
    await p.click('#grvw [data-w=path]');
    await tick(p);
    ok(
      !(await dead()) && (await n()) > 5 && /192\.168\.10\.1/.test(await text(p, '#gri')),
      'the path, with the gateway',
    );
    await p.locator('#gri [data-g]').first().click();
    await tick(p);
    ok(/00:1b:54/.test(await text(p, '#gri')), 'the router shows its MAC');
    ok(!(await p.locator('#grv').isVisible()), 'the path has no filter by severity');
    const [d] = await Promise.all([p.waitForEvent('download'), p.click('#grp')]);
    const f = await d.path();
    const h = fs.readFileSync(f);
    eq(
      [d.suggestedFilename(), h.toString('latin1', 1, 4)],
      ['company-incident-graph.png', 'PNG'],
      'the drawing as an image',
    );
    ok(h.readUInt32BE(16) > 1000 && h.length > 30000, 'and it is not empty');
    await p.click('#t-compare');
    await p.click('#cex');
    await p.waitForSelector('#cto:visible');
    await p.click('#cto');
    await tick(p);
    ok(
      !(await p.locator('#p-graph').isHidden()) && !(await dead()) && (await p.locator('#gri .chg').count()) > 5,
      'from the comparison to the drawing',
    );
    ok(
      !(await p.locator('#gtb').isVisible()) && !(await p.locator('#grj').isVisible()),
      'the table and the files are of one capture only',
    );
    await p.locator('#gri .chg').first().click();
    await tick(p);
    ok(
      (await p.locator('#gri .chg').count()) === 1 && (await p.locator('#gri [data-seeb]').count()) === 1,
      'one change',
    );
    await p.click('#gri [data-seeb]');
    await p.waitForFunction(() => /after-change/.test(document.querySelector('#fname').textContent));
    ok(!(await p.locator('#p-traffic').isHidden()), 'its traffic after the change');
    await p.evaluate(() => {
      location.hash = '#topology';
    });
    await tick(p);
    ok(
      !(await p.locator('#p-graph').isHidden()) &&
        (await p.locator('#grvw [data-w=path]').getAttribute('aria-pressed')) === 'true',
      'an old link to Topology opens the path',
    );
    {
      const q = await p.context().newPage();
      q.on('pageerror', (e) => err.push(e.message));
      await q.goto(PAGE + '#path');
      await q.waitForFunction(() => document.querySelectorAll('#gri [data-g]').length > 5);
      ok(
        (await q.locator('#grvw [data-w=path]').getAttribute('aria-pressed')) === 'true',
        'a link opens the page on the path',
      );
      await q.close();
    }
    await p.click('#grvw [data-w=talk]');
    await tick(p);
    ok((await p.locator('#grx tr').count()) > 3, 'and back to the conversations');
  }

  /* ---------- another capture: nothing stays from the one before ---------- */
  await p.fill('#grq', 'shop');
  await tick(p);
  await load(p, F.map);
  eq(await p.inputValue('#grq'), '', 'the search is cleared');
  {
    const j = JSON.parse((await get(p, '#grj')).s);
    ok(!j.nodes.some((x) => /shop|198\.18\.0\.5/.test(x.id)), 'no entity of the capture before');
    eq(j.capture.file, 'map.pcap', 'name of the new one');
  }

  /* ---------- map ---------- */
  await p.click('#t-global');
  await tick(p);
  ok(await p.locator('#gmg').isVisible(), 'without a database the page says how to get one');
  {
    const j = JSON.parse((await get(p, '#gmj')).s);
    ok(j.contacts.every((c) => c.country === null) && !j.databases.length, 'and gives no country');
  }
  await p.setInputFiles('#gef', F.junk);
  await p.waitForFunction(() => document.querySelector('#gmdb [role=alert]'));
  await geo(p, F.city, F.asn);
  await tick(p);
  ok(await p.locator('#gmg').isHidden(), 'the map opens');
  const jm = JSON.parse((await get(p, '#gmj')).s);
  const of = (ip) => jm.contacts.find((c) => c.ip === ip);
  eq(
    [of('200.160.2.3').country, of('200.160.2.3').city, of('200.160.2.3').asn, of('200.160.2.3').match],
    ['BR', 'São Paulo', '22548', 'matched'],
    'city, country and operator',
  );
  eq([of('193.0.6.139').country, of('193.0.6.139').latitude], ['NL', null], 'country only');
  eq(
    [of('202.12.29.175').match, of('202.12.29.175').conflicts[0].value, of('202.12.29.175').latitude],
    ['conflict', 'NZ', null],
    'databases that disagree',
  );
  eq(
    [of('41.1.2.3').match, of('203.0.113.9').match, of('203.0.113.9').country],
    ['unmatched', 'not-applicable', null],
    'unknown and documentation',
  );
  eq(jm.coverage.addresses, { located: 4, eligible: 5, share: 0.8 }, 'coverage');
  ok(
    jm.databases.every((d) => /^[0-9a-f]{64}$/.test(d.sha256)) && jm.databases.length === 2,
    'databases are identified',
  );
  eq(jm.local_network, null, 'no place for the local network');
  await p.click('#gmi [data-cc=BR]');
  await tick(p);
  {
    const j = JSON.parse((await get(p, '#gmj')).s);
    const c = csv((await get(p, '#gmc')).s);
    eq(
      [j.contacts.map((x) => x.ip), j.filters.country, c.length - 1],
      [['200.160.2.3'], 'BR', 1],
      'a click on a country filters the files too',
    );
  }
  await p.click('#gmi [data-all]');
  await p.click('#gmi [data-rank=net]');
  await p.click('#gmi [data-net="3333"]');
  await tick(p);
  {
    const j = JSON.parse((await get(p, '#gmj')).s);
    eq([j.contacts.map((x) => x.ip), j.filters.operator], [['193.0.6.139'], '3333'], 'and so does an operator');
  }
  await p.click('#gmi [data-all]');
  await p.click('#gmi [data-rank=cc]');
  await p.selectOption('#gmv', 'crit');
  eq(await p.locator('#gmx [data-ip]').count(), 1, 'severity');
  await p.selectOption('#gmv', '');
  await p.fill('#gmq', 'ripe');
  await tick(p);
  eq(await p.locator('#gmx [data-ip]').count(), 1, 'search by operator');
  await p.fill('#gmq', '');
  await tick(p);
  {
    const px = () => p.evaluate(() => document.querySelector('#gmcv').toDataURL());
    const a = await px();
    await p.click('#gmm [data-v=heat]');
    await tick(p);
    ok(a !== (await px()) && (await p.locator('#gml .sw').count()) > 1, 'heatmap, with its scale');
    await p.click('#gmm [data-v=flow]');
    const ask = () => p.evaluate(() => document.querySelector('#gmo').classList.contains('ask'));
    const was = await ask();
    await p.selectOption('#gmo', 'BR');
    await tick(p);
    ok(was && !(await ask()), 'the place of the network asks for a choice until there is one');
    ok(a !== (await px()), 'declared place of the local network');
    eq(
      JSON.parse((await get(p, '#gmj')).s).local_network,
      { country: 'BR', origin: 'declared by the user' },
      'and it is said in the file',
    );
    await p.selectOption('#gmo', '');
  }
  await p.locator('#gmx [data-ip="193.0.6.139"] button').click();
  await p.click('#gmi [data-gr]');
  await tick(p);
  ok(
    !(await p.locator('#p-graph').isHidden()) && /193\.0\.6\.139/.test(await text(p, '#gri')),
    'from the map to the graph',
  );
  await p.click('#gri [data-map]');
  await tick(p);
  ok(!(await p.locator('#p-global').isHidden()) && /193\.0\.6\.139/.test(await text(p, '#gmi')), 'and back');
  await p.click('#gmdb [data-up="1"]');
  await tick(p);
  eq(
    JSON.parse((await get(p, '#gmj')).s).contacts.find((c) => c.ip === '202.12.29.175').country,
    'NZ',
    'another order of databases, another answer',
  );
  await p.click('#gmdb [data-rm="0"]');
  await p.waitForFunction(() => document.querySelectorAll('#gmdb .hr').length === 1);
  eq(
    JSON.parse((await get(p, '#gmj')).s).contacts.find((c) => c.ip === '202.12.29.175').country,
    'AU',
    'and removing one',
  );
  await load(p, F.graph);
  await tick(p);
  {
    const t = await text(p, '#gmx');
    ok(!/200\.160/.test(t), 'the map follows the capture');
  }

  /* ---------- texts made to attack ---------- */
  await geo(p, F.asn);
  await load(p, F.evil);
  for (const t of ['#t-graph', '#t-global', '#t-assets']) {
    await p.click(t);
    await tick(p);
  }
  await p.click('#t-graph');
  await tick(p);
  const names = await p.locator('#grx').innerText();
  ok(names.includes('onerror'), 'the text of the capture is shown as text');
  {
    const c = csv((await get(p, '#grc')).s);
    ok(
      c.every((l) => l.every((v) => !/^[=+@\t\r]/.test(v))),
      'no cell of the CSV starts a formula',
    );
    eq(new Set(c.map((l) => l.length)).size, 1, 'and the columns stay');
    JSON.parse((await get(p, '#grj')).s);
  }
  for (const e of await p.locator('#grx tr[data-e]').elementHandles()) {
    await e.$eval('button', (x) => x.click()).catch(() => {});
  }
  await p.click('#t-global');
  for (const e of await p.locator('#gmx [data-ip] button').all()) await e.click();
  {
    const c = csv((await get(p, '#gmc')).s);
    ok(
      c.every((l) => l.every((v) => !/^[=+@]/.test(v))),
      'nor in the file of the map',
    );
    ok(/<b>test<\/b>/.test(JSON.stringify(c)), 'the name of the operator is kept as it is');
  }
  eq(
    await p.evaluate(() => [window.pwned, document.querySelectorAll('.tp img[src=x],.tp script').length]),
    [null, 0].map((x) => (x === null ? undefined : x)),
    'nothing of the capture ran',
  );
  ok(
    await p.evaluate(() =>
      fetch('https://example.com/').then(
        () => false,
        () => true,
      ),
    ),
    'the page cannot connect',
  );
  const own = err.filter((e) => /example\.com|Failed to fetch|Failed to load|Fetch API/.test(e));
  eq(
    err.filter((e) => !own.includes(e)),
    [],
    'no errors',
  );
  err.length = 0;
  net.length = 0;
  await p.context().close();

  /* ---------- the database that comes with the page ---------- */
  {
    const p = await start({ own: true });
    await load(p, F.map);
    await p.click('#t-global');
    await tick(p);
    ok(await p.locator('#gmg').isHidden(), 'the map works without opening any file');
    const j = JSON.parse((await get(p, '#gmj')).s);
    const of = (ip) => j.contacts.find((c) => c.ip === ip);
    eq(
      [of('200.160.2.3').country, of('200.160.2.3').asn, of('193.0.6.139').country],
      ['BR', '22548', 'NL'],
      'country and operator',
    );
    ok(
      j.databases.length === 2 &&
        j.databases.every(
          (d) =>
            d.built_in && /^[0-9a-f]{64}$/.test(d.sha256) && /^20\d\d-/.test(d.made_utc) && /DB-IP/.test(d.attribution),
        ),
      'the file says which database it was',
    );
    ok(await p.locator('#gmdb a[href="https://db-ip.com/"]').isVisible(), 'the credit has its link');
    await geo(p, F.city);
    await tick(p);
    const k = JSON.parse((await get(p, '#gmj')).s);
    const c = k.contacts.find((c) => c.ip === '200.160.2.3');
    eq(
      [k.databases[0].file, k.databases.length, c.city, c.source.country, c.source.asn],
      ['test-city.mmdb', 3, 'São Paulo', 'test-city.mmdb', 'DB-IP Lite ASN'],
      'an opened database comes first and the built-in one fills the rest',
    );
    ok(
      k.contacts.every((c) => c.conflicts.every((x) => !/DB-IP/.test(x.source))),
      'and does not argue with it',
    );
    await p.click('#t-security');
    await p.click('#scv [data-v=ex]');
    ok(
      /Brazil/.test(await text(p, '#scb')) && (await p.locator('#ges a[href="https://db-ip.com/"]').isVisible()),
      'the outside contacts have it too, with the credit',
    );
    await p.click('#gex');
    ok(!/Brazil/.test(await text(p, '#scb')), 'it can be removed');
    await p.click('#geow');
    await p.waitForFunction(() => /Brazil/.test(document.querySelector('#scb').innerText));
    ok(await p.locator('#geow').isHidden(), 'and used again');

    /* ---------- tables in order ---------- */
    const col = (s, i) => p.$$eval(s + ' tbody tr', (L, i) => L.map((r) => r.cells[i].innerText.split('\n')[0]), i);
    const bytes = (x) => parseFloat(x.replace(/,/g, '')) * { B: 1, kB: 1e3, MB: 1e6 }[x.split(' ')[1]];
    const sort = async (s, i) => {
      await p
        .locator(s + ' [data-so]')
        .nth(i)
        .click();
      return p.$eval(s + ' th:nth-child(' + (i + 1) + ')', (e) => e.getAttribute('aria-sort'));
    };
    const up = (L, f = (a, b) => a - b) => L.every((x, i) => !i || f(L[i - 1], x) <= 0);
    await p.click('#t-global');
    await tick(p);
    const first = await col('#gmx', 0);
    eq(await sort('#gmx', 4), 'descending', 'numbers start from the largest');
    ok(up((await col('#gmx', 4)).map(bytes).reverse()), 'sent out, largest first');
    eq(await sort('#gmx', 4), 'ascending', 'second click');
    ok(up((await col('#gmx', 4)).map(bytes)), 'smallest first');
    eq(await p.evaluate(() => /^gmx\|4/.test(document.activeElement.dataset.so)), true, 'the focus stays on the title');
    eq(await sort('#gmx', 4), null, 'third click');
    eq(await col('#gmx', 0), first, 'back to the order of the page');
    await sort('#gmx', 0);
    {
      const n = (x) => x.split('.').reduce((a, b) => a * 256 + +b, 0);
      ok(
        up((await col('#gmx', 0)).filter((x) => /^[\d.]+$/.test(x)).map(n)),
        'addresses in the order of their numbers',
      );
      await sort('#gmx', 0);
      eq(await sort('#gmx', 0), null, 'and back');
    }
    {
      const q = await start();
      await q.waitForFunction(
        () =>
          /company-incident/.test(document.querySelector('#fname').textContent) &&
          document.querySelector('#bI').textContent === '6',
      );
      await q.click('#t-security');
      await q.click('#scv [data-v=lg]');
      ok((await q.locator('#scb tbody tr').count()) === 6, 'opens with a capture, indicators and alerts');
      await q.selectOption('#ex', 'office');
      await q.waitForFunction(() => /office/.test(document.querySelector('#fname').textContent));
      ok((await q.innerText('#bI')) === '' && (await q.locator('#lox').isHidden()), 'which leave with it');
      await q.click('#scv [data-v=io]');
      ok(await q.locator('#iox').isHidden(), 'the list too');
      await q.fill('#iot', '10.20.0.50');
      await q.click('#iog');
      await q.selectOption('#ex', 'company');
      await q.waitForFunction(() => /company/.test(document.querySelector('#fname').textContent));
      ok(!/example-indicators/.test(await q.innerText('#ios')), 'the list of the person stays');
      await q.context().close();
    }
    await p.selectOption('#ex', 'office');
    await p.waitForFunction(() => /office/.test(document.querySelector('#fname').textContent));
    await p.click('#t-traffic');
    await sort('#cxw', 6);
    {
      const all = await p.evaluate(() => [...document.querySelectorAll('#cb tr')].length);
      const v = (await col('#cxw', 6)).map(bytes);
      ok(all === 60 && up([...v].reverse()), 'conversations by volume');
      await p.click('#more');
      ok(bytes((await col('#cxw', 6))[60]) <= v[59], 'the whole list is in order, not only what is on screen');
    }
    await p.click('#cxv [data-v=pk]');
    await sort('#pxw', 5);
    {
      const v = (await col('#pxw', 5)).map((x) => +x.replace(/,/g, ''));
      ok(up([...v].reverse()) && v[0] > 1000, 'packets by length');
      await p.locator('#pxb tr').first().click();
      await p.click('#pkn');
      ok(
        (await text(p, '#pkh')).replace(/,/g, '').endsWith(' ' + (await col('#pxw', 0))[1]),
        'the next packet is the one of the row below',
      );
      await p.keyboard.press('Escape');
    }
    // every title of every table answers, both ways, and no row is lost
    await p.selectOption('#ex', 'intrusion');
    await p.waitForFunction(() => /intrusion/.test(document.querySelector('#fname').textContent));
    let tables = 0;
    const every = async (s, p) => {
      for (const id of await p.$$eval(s + ' [data-so]', (L) => [
        ...new Set(L.filter((e) => e.getClientRects().length).map((e) => e.dataset.so.split('|')[0])),
      ])) {
        tables++;
        const r = await p.evaluate((id) => {
          const q = () => [...document.querySelectorAll(`[data-so^="${id}|"]`)];
          const rows = () => q()[0].closest('table').tBodies[0].rows.length;
          const n = rows();
          const bad = [];
          q().forEach((_, i) => {
            for (const want of [1, 1, 0]) {
              q()[i].click();
              if (!!q()[i].closest('th').getAttribute('aria-sort') !== !!want || rows() !== n) bad.push(id + ' ' + i);
            }
          });
          return bad;
        }, id);
        eq(r, [], 'columns of ' + id);
      }
    };
    for (const t of ['traffic', 'diagnosis', 'assets', 'graph', 'global']) {
      await p.click('#t-' + t);
      if (t === 'diagnosis') await p.click('#dtb [data-v=perf]');
      await tick(p);
      await every('#p-' + t, p);
    }
    await p.click('#t-security');
    for (const v of ['ex', 'be', 'od', 'dn', 'fp']) {
      await p.click(`#scv [data-v=${v}]`);
      await every('#scb', p);
    }
    await p.click('#scv [data-v=io]');
    await p.evaluate(() => {
      for (let e = document.querySelector('#iot'); e; e = e.parentElement) if (e.tagName === 'DETAILS') e.open = true;
      const h = [...new Set(document.querySelector('#al').textContent.match(/(?:\d{1,3}\.){3}\d{1,3}/g))].slice(0, 3);
      document.querySelector('#iot').value = h.join('\n');
      document.querySelector('#iog').click();
    });
    await p.waitForSelector('#ior [data-so]');
    await every('#ior', p);
    await p.click('#t-assets');
    await p.locator('#al tbody tr').first().click();
    await every('#hdb', p);
    await p.keyboard.press('Escape');
    const q = await start({ own: true });
    await q.click('#t-compare');
    await q.waitForSelector('#val [data-so]', { state: 'attached' });
    await q.evaluate(() => {
      for (const d of document.querySelectorAll('#p-compare details')) d.open = true;
    });
    await every('#p-compare', q);
    await q.click('#cmm [data-m=pt]');
    await q.waitForSelector('#ptr [data-so]');
    await every('#p-compare', q);
    await q.context().close();
    ok(tables >= 13, 'tables that sort: ' + tables);
    await p.context().close();
  }

  // the port says one protocol and the content says another
  {
    const p = await start();
    await p.setInputFiles('#filei', path.join(__dirname, 'captures', 'ssh-odd--on-the-port-of-https.pcap'));
    await p.waitForFunction(() => /port-of-https/.test(document.querySelector('#fname').textContent));
    await p.click('#t-security');
    await p.click('#scv [data-v=od]');
    ok(/443\s+TLS\s+SSH/.test(await text(p, '#scb')), 'SSH on the port of HTTPS: ' + (await text(p, '#scb')));
    await p.context().close();
  }

  /* ---------- languages, themes and sizes ---------- */
  await Promise.all(
    [
      ['en', 'light', 1440],
      ['pt', 'dark', 1024],
      ['es', 'light', 900],
      ['pt', 'light', 390],
      ['en', 'dark', 390],
    ].map(async ([lang, mode, w]) => {
      const p = await start({ lang, mode, w });
      const me = lang + ' ' + mode + ' ' + w + ': ';
      await load(p, F.map);
      const tab = async (t) => {
        await p.evaluate((t) => document.querySelector(t).click(), t);
        await tick(p);
      };
      await tab('#t-global');
      await geo(p, F.city, F.asn);
      await p.locator('#gmx [data-ip="193.0.6.139"] button').click();
      for (const [t, s] of [
        ['#t-global', '#p-global'],
        ['#t-graph', '#p-graph'],
      ]) {
        await tab(t);
        ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth), me + t + ' fits the width');
        const x = await p.locator(s).innerText();
        ok(
          !/\b(gr|gm|x|geo)\.[a-z]\w*/.test(x.replace(/\S+\.(pcap|mmdb|csv|test|example)\S*/g, '')) &&
            !/undefined|NaN|\{[a-z]/.test(x),
          me + t + ' has all its texts',
        );
        const low = await p.evaluate((s) => {
          const P = (c) => {
            const m = c.match(/[\d.]+/g).map(Number);
            return m.length < 4 ? [...m, 1] : m;
          };
          const lum = (c) => {
            const [r, g, b] = c.map((v) => ((v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
            return 0.2126 * r + 0.7152 * g + 0.0722 * b;
          };
          const L = [];
          for (const e of document.querySelector(s).querySelectorAll('*')) {
            if (
              ![...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim()) ||
              !e.getClientRects().length ||
              e.disabled ||
              e.tagName === 'OPTION'
            ) {
              continue;
            }
            const st = getComputedStyle(e);
            if (!/^rgb/.test(st.color)) continue;
            const B = [];
            for (let q = e; q; q = q.parentElement) {
              const c = getComputedStyle(q).backgroundColor;
              if (!/^rgb/.test(c)) continue;
              const v = P(c);
              if (v[3]) {
                B.push(v);
                if (v[3] === 1) break;
              }
            }
            let bg = [255, 255, 255];
            for (const v of B.reverse()) bg = bg.map((x, i) => v[i] * v[3] + x * (1 - v[3]));
            const f = P(st.color);
            const fg = bg.map((x, i) => f[i] * f[3] + x * (1 - f[3]));
            const [a, b] = [lum(fg), lum(bg)].sort((x, y) => y - x);
            const k = (a + 0.05) / (b + 0.05);
            if (k < 4.5) L.push(e.className + ' ' + e.textContent.trim().slice(0, 30) + ' ' + k.toFixed(2));
          }
          return [...new Set(L)];
        }, s);
        eq(low, [], me + t + ' contrast');
        const un = await p.evaluate(
          (s) =>
            [...document.querySelector(s).querySelectorAll('button,input,select,canvas,[role=region]')]
              .filter(
                (e) =>
                  e.getClientRects().length &&
                  !e.closest('[aria-hidden=true]') &&
                  !(e.getAttribute('aria-label') || e.getAttribute('aria-labelledby') || e.textContent.trim()),
              )
              .map((e) => e.id || e.className),
          s,
        );
        eq(un, [], me + t + ' all controls have names');
      }
      await p.context().close();
    }),
  );
  eq(err, [], 'no errors in any of them');
  eq(net, [], 'nothing was asked from the network');
  await b.close();
  fs.rmSync(T, { recursive: true });
  console.log(bad ? bad + ' of ' + n + ' checks failed' : 'graph and map in the browser: ' + n + ' checks, all good');
  process.exit(bad ? 1 : 0);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
