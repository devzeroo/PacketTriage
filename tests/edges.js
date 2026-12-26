/* Where each signature turns on and off. The planted captures are far from the limits; this one walks to them, on both sides:
     talks   the first n conversations of the finding are kept, and the others leave. With n it speaks, with n-1 it is quiet
     proof   the same, with the packets that prove it
     cut     the capture ends after n packets
     pace    the clock runs faster or slower, in steps of 1.41, from 64 times faster to 64 times slower: where it changes its mind
     warn c1 to warn c2: how serious and how certain it is with that much, and with the whole capture
   tests/edges.txt keeps the numbers. A limit that moves changes one of them, and the table has to be read and written again on purpose.
     node tests/edges.js            checks both sides of each number
     node tests/edges.js --write    measures again
   After python3 tests/plant.py. */
const fs = require('fs');
const path = require('path');
const L = require('./load.js');
const { packets, write } = require('./pcap.js');
const D = path.join(__dirname, 'captures');
const T = path.join(__dirname, 'edges.txt');
const STEP = Array.from({ length: 25 }, (_, i) => 2 ** ((i - 12) / 2));
const BIG = 4e5;
const nameOf = (f) =>
  f
    .replace(/\.pcap$/, '')
    .replace(/--.*/, '')
    .replace('route-loop2', 'route-loop')
    .replace(/^db-auth-.*/, 'db-auth');
// the four ways to change a capture. Each one gives back a file
async function shaper(f, E = L.Engine) {
  const id = nameOf(f);
  const b = fs.readFileSync(path.join(D, f));
  const { h, a } = packets(b);
  const cap = await E.decode(new Uint8Array(b), null, true);
  const r = E.analyze(cap);
  const d = r.D.find((d) => d.sig === id);
  const big = b.length > BIG;
  const no = (i) => E.refOf(cap, r.P, i).no - 1;
  const talks = d
    ? [...d.convs]
        .map((i) => r.C[i])
        .filter((c) => c && c.pk.length)
        .sort((x, y) => x.t0 - y.t0 || x.id - y.id)
        .map((c) => Array.from(c.pk, no))
    : [];
  const proof = d && d.proof ? d.proof.i.map((i) => [no(i)]) : [];
  const keep = (l, n) => {
    const out = new Set(l.slice(n).flat());
    return write(
      h,
      a.filter((_, i) => !out.has(i)),
    );
  };
  const base = a.length ? a[0].t : 0;
  return {
    id,
    size: { talks: talks.length, proof: proof.length, cut: a.length },
    big,
    make: (k, n) =>
      k === 'pace'
        ? write(
            h,
            a.map((p) => ({ ...p, t: base + (p.t - base) * STEP[n] })),
          )
        : k === 'cut'
          ? write(h, a.slice(0, n))
          : keep(k === 'talks' ? talks : proof, n),
  };
}
// what it says: '' when it is quiet, and otherwise how serious and how certain
const say = (r, id) => {
  if (!r.sigs.some((s) => s.id === id && s.state === 'hit')) return '';
  const d = r.D.find((d) => d.sig === id);
  return d ? d.sev + ' ' + d.conf : 'note';
};
const fires = async (E, id, buf) =>
  buf.length <= 24 ? '' : say(E.analyze(await E.decode(new Uint8Array(buf), null, true)), id);
const files = () =>
  fs
    .readdirSync(D)
    .filter((f) => f.endsWith('.pcap') && !f.startsWith('clean'))
    .sort();
const read = () =>
  fs
    .readFileSync(T, 'utf8')
    .split('\n')
    .filter((l) => l && l[0] !== '#')
    .map((l) => {
      const [f, ...x] = l.split(' | ');
      const o = { f: f.trim() };
      for (const y of x) {
        const [k, ...v] = y.trim().split(' ');
        if (k === 'pace') o.pace = v[0];
        else o[k] = [+v[0], +v[2].replace(':', ''), v.slice(3).join(' ')];
      }
      return o;
    });
// what has to be asked again to know that a line is still true: [way, n, does it speak?]
const asks = (o) => {
  const q = [];
  for (const k of ['talks', 'proof', 'cut']) {
    if (o[k]) {
      const [n, all, says] = o[k];
      const [first, last] = says.split(' to ');
      q.push([k, n, first], [k, n - 1, '']);
      if (k === 'cut' && all !== n) q.push([k, all, last || first]);
    }
  }
  if (o.pace) {
    for (let i = 0; i < o.pace.length; i++) {
      if ((o.pace[i] !== o.pace[i - 1] && i) || (o.pace[i] !== o.pace[i + 1] && i < o.pace.length - 1)) {
        q.push(['pace', i, o.pace[i] === '#' ? '#' : '']);
      }
    }
  }
  return q;
};
const same = (got, want) => (want === '#' ? !!got : got === want);
module.exports = { shaper, fires, say, same, files, read, asks, nameOf };
if (require.main === module) {
  (async () => {
    const E = L.Engine;
    if (process.argv[2] === '--write') {
      const out = [];
      for (const f of files()) {
        const s = await shaper(f);
        const one = async (k, n) => fires(E, s.id, s.make(k, n));
        const l = [f];
        if (!(await one('cut', s.size.cut))) {
          out.push(f);
          continue;
        } // the fault is in the file itself, and does not survive writing it again
        for (const k of ['talks', 'proof', 'cut']) {
          const N = s.size[k];
          if (!N || (k === 'proof' && s.size.talks === N && N > 1)) continue;
          let lo = -1;
          let hi = N;
          if (await one(k, 0)) {
            continue;
          }
          lo = 0;
          while (hi - lo > 1) {
            const m = (lo + hi) >> 1;
            if (await one(k, m)) hi = m;
            else lo = m;
          }
          const first = await one(k, hi);
          const last = await one(k, N);
          l.push(`${k} ${hi} of ${N}: ${first}${last === first ? '' : ' to ' + last}`);
        }
        if (!s.big) {
          let p = '';
          for (let i = 0; i < STEP.length; i++) p += (await one('pace', i)) ? '#' : '.';
          if (p.includes('.')) l.push('pace ' + p);
        }
        out.push(l.join(' | '));
      }
      fs.writeFileSync(
        T,
        `# Where each signature turns on. Written by node tests/edges.js --write, which says what each number is. Read the difference before you accept it.\n# pace: 25 speeds, from 64 times faster to 64 times slower, with the capture as it is in the middle. "#": it speaks. A capture with no pace speaks at all of them\n` +
          out.join('\n') +
          '\n',
      );
      console.log(out.length + ' lines');
      return;
    }
    let bad = 0;
    let n = 0;
    const lines = read();
    const have = new Set(lines.map((o) => o.f));
    for (const f of files()) {
      if (!have.has(f)) {
        bad++;
        console.error('FAIL', f + ' is not in tests/edges.txt. Run node tests/edges.js --write');
      }
    }
    for (const o of lines) {
      if (!fs.existsSync(path.join(D, o.f))) {
        bad++;
        console.error('FAIL', o.f + ' does not exist any more');
        continue;
      }
      const s = await shaper(o.f);
      for (const [k, i, want] of asks(o)) {
        n++;
        const got = await fires(E, s.id, s.make(k, i));
        if (!same(got, want)) {
          bad++;
          console.error(
            'FAIL',
            `${o.f}: ${k} ${k === 'pace' ? 'x' + STEP[i].toPrecision(3) : i} should ${want ? 'say ' + want : 'be quiet'}, and it says ${got || 'nothing'}`,
          );
        }
      }
    }
    console.log(`edges: ${lines.length} captures, ${n} sides, ${bad ? bad + ' failures' : 'all good'}`);
    process.exit(bad ? 1 : 0);
  })();
}
