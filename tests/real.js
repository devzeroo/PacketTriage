// node tests/real.js : real captures from public test suites, pinned by commit and SHA-256 (see tests/real.txt).
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { Engine } = require('./load.js');
let bad = 0;
const ok = (c, m) => {
  if (!c) {
    bad++;
    console.error('FAIL', m);
  }
};
const keep = path.join(__dirname, 'real');
const repo = {};
const list = [];
for (const l of fs.readFileSync(path.join(__dirname, 'real.txt'), 'utf8').split('\n')) {
  if (l[0] === '@') {
    const [, k, r, c] = l.split(' ');
    repo[k] = `https://raw.githubusercontent.com/${r}/${c}/`;
  } else if (l && l[0] !== '#') {
    const [k, f, want, sha] = l.split(' | ');
    list.push({ k, f, want, sha });
  }
}
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
async function get({ k, f, sha: h }) {
  const p = path.join(keep, h.slice(0, 16));
  if (fs.existsSync(p)) {
    const b = fs.readFileSync(p);
    if (sha(b) === h) return b;
  }
  for (let i = 0; ; i++) {
    try {
      const r = await fetch(repo[k] + f);
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const b = Buffer.from(await r.arrayBuffer());
      if (sha(b) !== h) throw new Error('the file is not the expected one');
      fs.mkdirSync(keep, { recursive: true });
      fs.writeFileSync(p, b);
      return b;
    } catch (e) {
      if (i === 3) throw new Error(k + ' ' + f + ': ' + e.message);
      await new Promise((r) => setTimeout(r, 2000 * 2 ** i));
    }
  }
}
(async () => {
  let quiet = 0;
  const files = [];
  for (let i = 0; i < list.length; i += 8) files.push(...(await Promise.all(list.slice(i, i + 8).map(get))));
  for (const [i, x] of list.entries()) {
    const r = Engine.analyze(await Engine.decode(new Uint8Array(files[i]), null, true));
    const hit = r.D.map((d) => d.sig);
    const want = x.want.split(/ \+ | /).filter((s) => s !== '-');
    if (!want.length) quiet++;
    for (const s of want) ok(hit.includes(s), `${x.f}: expected ${s}, got ${hit}`);
    for (const s of new Set(hit)) ok(want.includes(s), `${x.f}: ${s} was not expected`);
  }
  console.log(
    `${list.length - quiet} real captures with a known fault, ${quiet} healthy: ${bad ? bad + ' failures' : 'all good'}`,
  );
  process.exit(bad ? 1 : 0);
})().catch((e) => {
  console.error('FAIL', e.message);
  process.exit(1);
});
