// node dataset/opened.js CAPTURE KEYS   what the app finds from outside, and what it finds with the keys
const { Engine: E } = require('../tests/load.js');
const fs = require('fs');
const [cap, key] = process.argv.slice(2);
const run = async (text) =>
  E.analyze(await E.decode(new Uint8Array(fs.readFileSync(cap)), null, true, text ? { boss: { text } } : {}));
(async () => {
  const sigs = (r) => [...new Set(r.D.map((d) => d.sig))].sort();
  const out = await run('');
  const r = await run(fs.readFileSync(key, 'utf8'));
  const t = r.C.filter((c) => c.tk);
  console.log(
    JSON.stringify({
      outside: sigs(out),
      inside: sigs(r),
      open: t.filter((c) => c.tk.s === 'open').length,
      all: t.length,
    }),
  );
})();
