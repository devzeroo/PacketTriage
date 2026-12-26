// node tests/second.js : the captures of an independent reviewer (see tests/second.txt). Everything the app says about them is labelled, right or wrong.
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { Engine } = require('./load.js');
const D = path.join(__dirname, 'second');
const ids = (s) => (s === '-' ? [] : s.split(' '));
const list = () =>
  fs
    .readFileSync(path.join(__dirname, 'second.txt'), 'utf8')
    .split('\n')
    .filter((l) => l && l[0] !== '#')
    .map((l) => {
      const [f, fault, also, missed, wrong, what] = l.split(' | ');
      return { f, fault: ids(fault), also: ids(also), missed: ids(missed), wrong: ids(wrong), what };
    });
const hits = async (x) => {
  const r = Engine.analyze(
    await Engine.decode(new Uint8Array(zlib.gunzipSync(fs.readFileSync(path.join(D, x.f + '.pcap.gz')))), null, true),
  );
  return r.sigs.filter((s) => s.state === 'hit').map((s) => s.id);
};
module.exports = { list, hits };
if (require.main === module) {
  (async () => {
    let bad = 0;
    const ok = (c, m) => {
      if (!c) {
        bad++;
        console.error('FAIL', m);
      }
    };
    const L = list();
    const n = (k) => L.reduce((s, x) => s + x[k].length, 0);
    ok(fs.readdirSync(D).length === L.length, 'files and lines do not match');
    for (const x of L) {
      const got = await hits(x);
      const say = [...x.fault, ...x.also].filter((i) => !x.missed.includes(i));
      for (const i of [...x.fault, ...x.also, ...x.missed, ...x.wrong]) {
        ok(Engine.SIG[i], x.f + ': unknown signature ' + i);
      }
      for (const i of x.missed) {
        ok(x.fault.includes(i), x.f + ': ' + i + ' is missed, but it is not in the list of faults');
      }
      for (const i of say) ok(got.includes(i), `${x.f}: expected ${i}, got ${got}`);
      for (const i of x.missed) ok(!got.includes(i), `${x.f}: ${i} is found now. Take it out of the misses`);
      for (const i of x.wrong) ok(got.includes(i), `${x.f}: the false alarm of ${i} is gone. Take it out`);
      for (const i of got) ok(say.includes(i) || x.wrong.includes(i), `${x.f}: ${i} was not expected`);
    }
    const H = L.filter((x) => !x.fault.length);
    console.log(
      `${L.length - H.length} captures with a fault, ${n('fault') - n('missed')} of ${n('fault')} found; ${H.length} healthy, ${H.filter((x) => x.wrong.length).length} with a false alarm: ${bad ? bad + ' failures' : 'as labelled'}`,
    );
    process.exit(bad ? 1 : 0);
  })();
}
