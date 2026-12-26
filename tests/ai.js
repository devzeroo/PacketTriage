// node tests/ai.js  (after python3 build.py --app; needs Playwright)
// Flima AI against stand-ins for the three providers: what leaves, where it goes, what a hostile answer can do, and what each failure says. No provider is ever called.
const http = require('http');
const path = require('path');
const fs = require('fs');
const os = require('os');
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
const ROOT = path.join(__dirname, '..', 'dist');
const KEYS = {
  claude: 'sk-ant-test-0123456789abcdefghij',
  openai: 'sk-proj-0123456789abcdefghijk',
  deepseek: 'sk-0123456789abcdefghijk',
};
const HOSTILE =
  '## Title\n\nHOST_1 [F1] [F999]\n\n<img src=x onerror="window.pwned=1"> [link](https://evil.test) ![i](https://evil.test/a.png) **bold**\n\n| a | b |\n|---|---|\n| 1 | <b>2</b> |';
const sse = (L) => L.map((x) => 'data: ' + (typeof x === 'string' ? x : JSON.stringify(x)) + '\n\n').join('');
const bits = (t) => t.match(/[\s\S]{1,9}/g);
const claude = (t, stop) =>
  sse([
    { type: 'message_start', message: { usage: { input_tokens: 20 } } },
    ...bits(t).map((x) => ({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: x } })),
    { type: 'message_delta', delta: { stop_reason: stop }, usage: { output_tokens: 500 } },
    { type: 'message_stop' },
  ]);
const others = (t) =>
  sse([
    ...bits(t).map((x) => ({ choices: [{ delta: { content: x } }] })),
    { choices: [{ delta: {}, finish_reason: 'stop' }] },
    { choices: [], usage: { prompt_tokens: 9000, completion_tokens: 300 } },
    '[DONE]',
  ]);
(async () => {
  const srv = http.createServer((q, r) => {
    let f = path.join(ROOT, q.url.split('?')[0]);
    if (f.endsWith('/')) f += 'index.html';
    if (!f.startsWith(ROOT) || !fs.existsSync(f)) {
      r.writeHead(404);
      return r.end();
    }
    r.writeHead(200, { 'Content-Type': f.endsWith('html') ? 'text/html' : 'text/javascript' });
    fs.createReadStream(f).pipe(r);
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const home = `http://localhost:${srv.address().port}/`;
  const b = await pw.chromium.launch();
  // the page downloaded alone has no manifest and may only frame the small page of the site
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pt-ai-'));
  const alone = path.join(tmp, 'packettriage.html');
  const src = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  const SITE = 'https://packettriage.com/app/ai/';
  const one = src.replace(/<link rel="manifest"[^>]*>/, '').replace("frame-src 'self'", 'frame-src ' + SITE);
  ok(
    one.includes('frame-src ' + SITE) &&
      !/<link rel="manifest"/.test(one) &&
      fs.readFileSync(path.join(__dirname, '..', 'build.py'), 'utf8').includes(SITE),
    'the page alone',
  );
  fs.writeFileSync(alone, one);
  try {
    for (const [where, at] of [
      ['hosted', home],
      ['from the disk', 'file://' + ROOT + '/index.html'],
      ['alone', 'file://' + alone],
    ]) {
      const x = await b.newContext({ viewport: { width: 1280, height: 900 }, serviceWorkers: 'block' });
      const p = await x.newPage();
      const seen = [];
      const out = [];
      const err = [];
      let mode = 'ok';
      p.setDefaultTimeout(8000);
      p.on('pageerror', (e) => err.push(e.message));
      await x.route(/^https:/, (r) => {
        const q = r.request();
        const h = {
          'access-control-allow-origin': '*',
          'access-control-allow-headers':
            'authorization,x-api-key,content-type,anthropic-version,anthropic-beta,anthropic-dangerous-direct-browser-access',
        };
        const u = new URL(q.url());
        if (where === 'alone' && q.url() === SITE + 'index.html') {
          return r.fulfill({
            status: 200,
            headers: { 'content-type': 'text/html' },
            body: fs.readFileSync(path.join(ROOT, 'ai', 'index.html')),
          });
        }
        if (!/^api\.(anthropic|openai|deepseek)\.com$/.test(u.hostname)) {
          out.push(q.url());
          return r.abort();
        }
        if (q.method() === 'OPTIONS') return r.fulfill({ status: 200, headers: h });
        seen.push({ host: u.hostname, url: q.url(), h: q.headers(), b: q.postDataJSON() });
        if (mode === 'key') return r.fulfill({ status: 401, headers: h, body: '{"error":{"message":"bad"}}' });
        if (mode === 'net') return r.abort();
        r.fulfill({
          status: 200,
          headers: { ...h, 'content-type': 'text/event-stream' },
          body: /anthropic/.test(u.hostname)
            ? claude(HOSTILE, mode === 'cut' ? 'max_tokens' : 'end_turn')
            : others(HOSTILE),
        });
      });
      const idle = () => p.waitForFunction(() => !document.querySelector('#aise').disabled);
      const ask = async (t) => {
        await p.fill('#aii', t);
        await p.press('#aii', 'Enter');
        await p.waitForTimeout(50);
        await idle();
      };
      const key = async (who, k) => {
        await p.click('#aik');
        await p.click(`#akp [data-p=${who}]`);
        await p.fill('#aki', k);
        await p.click('#akf .pri');
      };
      await p.goto(at);
      await p.waitForFunction(() => +document.querySelector('#bD').textContent > 0);
      eq(
        [
          await p.innerText('#aik'),
          await p.getAttribute('#t-ai', 'aria-disabled'),
          (await p.innerText('#t-ai')).trim(),
        ],
        ['+ Flima AI', 'true', 'Ask Flima AI'],
        where + ': gray without a key',
      );
      await key('claude', 'abc');
      ok(await p.locator('#ake').isVisible(), where + ': what is not a key');
      await p.fill('#aki', KEYS.claude);
      await p.click('#akf .pri');
      eq(
        [await p.innerText('#aik'), await p.getAttribute('#t-ai', 'aria-disabled')],
        ['Flima AI ✓', 'false'],
        where + ': on with a key',
      );
      ok(
        await p.evaluate(() => {
          const c = (i) => getComputedStyle(document.querySelector(i)).color;
          return c('#t-ai') !== c('#t-reports');
        }),
        where + ': stands out in the menu',
      );
      eq(seen.length, 0, where + ': saving the key asks nothing');
      await p.click('#aiv [data-v=rep]');
      await p.click('#aigo');
      await p.waitForSelector('#aix:not([hidden])');
      eq(
        [seen.length, seen[0].host, seen[0].h['x-api-key']],
        [1, 'api.anthropic.com', KEYS.claude],
        where + ': the report',
      );
      const sent = JSON.stringify(seen[0].b);
      ok(!sent.includes(KEYS.claude), where + ': the key stays out of the text');
      ok(
        !/\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)\b/.test(sent),
        where + ': no private address: ' + (sent.match(/\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)\b/) || [''])[0],
      );
      ok(/HOST_1\b/.test(sent), where + ': labels in their place');
      ok(sent.length < 2e5, where + ': a summary, not the capture');
      const html = await p.innerHTML('#air');
      ok(!/<img|<a |<b>2/.test(html) && /&lt;img/.test(html), where + ': the answer is only text');
      ok(!(await p.evaluate(() => window.pwned)), where + ': nothing in it runs');
      ok(!/HOST_1\b/.test(await p.innerText('#air')), where + ': the label is undone');
      eq(await p.locator('#air .aic').count(), 1, where + ': only a finding that exists is a link');
      if (where === 'hosted') {
        await p.click('#aiv [data-v=chat]');
        await ask('why does 10.20.0.30:5432 fail? <script>');
        eq(await p.locator('.aia').count(), 1, 'the chat answers');
        ok(
          !JSON.stringify(seen.at(-1).b.messages).includes('10.20.0.30'),
          'an address typed in the question also gets its label',
        );
        await ask('and then?');
        eq(await p.locator('.aia').count(), 2, 'the conversation goes on');
        ok(seen.at(-1).b.messages.length > seen[1].b.messages.length, 'with what was said before');
        for (const who of ['openai', 'deepseek']) {
          await key(who, KEYS[who]);
          await ask('again');
          const s = seen.at(-1);
          eq([s.host, s.h.authorization], [`api.${who}.com`, 'Bearer ' + KEYS[who]], who);
          ok(s.b.stream === true, who + ' streams');
        }
        await key('claude', KEYS.claude);
        const said = {};
        for (mode of ['key', 'net', 'cut']) {
          await ask('x ' + mode);
          said[mode] = await p.innerText('#ail .errm');
        }
        mode = 'ok';
        await p.click('#aiv [data-v=rep]');
        eq(new Set(Object.values(said)).size, 3, 'each failure has its own words');
        const [d] = await Promise.all([p.waitForEvent('download'), p.click('#aix [data-f=pdf]')]);
        ok(
          fs
            .readFileSync(await d.path())
            .subarray(0, 5)
            .toString() === '%PDF-',
          'the report in PDF',
        );
        ok(
          !JSON.stringify(await p.evaluate(() => ({ ...localStorage }))).includes('sk-'),
          'the key is not kept unless asked',
        );
        ok(
          await p.evaluate(() =>
            fetch('https://api.anthropic.com/').then(
              () => false,
              () => true,
            ),
          ),
          'the app itself still cannot connect',
        );
      }
      eq(out, [], where + ': no other address');
      eq(err, [], where + ': no errors');
      await x.close();
    }
  } finally {
    await b.close();
    srv.close();
    fs.rmSync(tmp, { recursive: true });
  }
  console.log(bad ? `${bad} of ${n} checks failed` : `Flima AI: ${n} checks, all good`);
  process.exitCode = bad ? 1 : 0;
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
