/* Moves each limit of the detectors down and up, one at a time, and checks that a side of tests/edges.txt or a near miss notices.
   A limit that nothing notices has no test on that side.
     node tools/limits.js            the sides with no test
     node tools/limits.js --check    fails when there is one that is not in tests/limits.txt, or when that list has one too many
     node tools/limits.js --write    writes that list again
   After python3 tests/plant.py. A captured number is a limit when the code compares something with it. */
const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const ROOT = path.join(__dirname, '..');
const T = path.join(ROOT, 'tests');
const S = path.join(ROOT, 'src');
const KNOWN = path.join(T, 'limits.txt');
const { make, Engine, PARTS } = require(path.join(T, 'load.js'));
const edges = require(path.join(T, 'edges.js'));
const FILES = PARTS.engine.filter((f) => /^(follow|verdict|certainty|analyze|finds|find-\w+|signs)\.js$/.test(f));
const STEP = 1.5;
const text = Object.fromEntries(FILES.map((f) => [f, fs.readFileSync(path.join(S, f), 'utf8')]));
// not a limit of a detection: how much is kept in memory, the first digit of an HTTP status, bits, ports, and the size of what is shown
const SKIP = (lhs, v) =>
  (/(\.length|\.size|\blen)$/.test(lhs) && v >= 200) ||
  (/(^st|\.st|\]|status)$/.test(lhs) && v >= 100 && v < 600 && v % 100 < 10 && v % 10 === 0) ||
  /ttl$|\.step$|conf$|^t$|\.fl\)?$/.test(lhs) ||
  (v >= 32768 && /dp$/.test(lhs));
const blank = (l) =>
  l
    .replace(/'(?:\\.|[^'\\])*'/g, (s) => "'" + ' '.repeat(s.length - 2) + "'")
    .replace(/\/\*.*?\*\/|\/\/ .*$/g, (s) => ' '.repeat(s.length));
// where the left side of the comparison starts: back to what separates it from the rest
function from(c, at) {
  let d = 0;
  let i = at - 1;
  for (; i >= 0; i--) {
    const x = c[i];
    if (')]}'.includes(x)) d++;
    else if ('([{'.includes(x)) {
      if (!d) break;
      d--;
    } else if (!d && (',;?:=!<>'.includes(x) || ((x === '&' || x === '|') && c[i - 1] === x))) {
      if (x === '=' && c[i + 1] === '>') {
        i++;
        break;
      }
      break;
    }
  }
  const a = i + 1;
  const w = /^\s*(return\b|const\b|let\b)?\s*/.exec(c.slice(a, at));
  return a + w[0].length;
}
function limits() {
  const out = [];
  for (const f of FILES) {
    const lines = text[f].split('\n');
    const code = lines.map((l) => (/^\s*(\/\*|\*)/.test(l) ? ' '.repeat(l.length) : blank(l))).join('\n'); // same length, with no words
    let off = 0;
    let inside = '';
    lines.forEach((l, n) => {
      inside = /^(?:async )?function (\w+)/.exec(l)?.[1] || inside;
      const here = code.slice(off, off + l.length);
      for (const m of here.matchAll(/([\w.\])]+)\s*(>=|<=|>|<)\s*(\d*\.?\d+(?:e\d+)?)(?![\w.])/g)) {
        const v = +m[3];
        if (!v || (v === 1 && /length|size/.test(m[1])) || SKIP(m[1], v)) continue;
        const last = m.index + m[0].length;
        out.push({
          f,
          lhs: from(code, off + m.index + m[1].length),
          end: off + m.index + m[1].length,
          at: off + last - m[3].length,
          len: m[3].length,
          v,
          what: inside + ': ' + l.slice(Math.max(0, m.index - 50), last + 10).trim(),
          line: n + 1,
        });
      }
      off += l.length + 1;
    });
  }
  return out;
}
const put = (t, list) =>
  list.sort((a, b) => b[0] - a[0]).reduce((t, [at, len, s]) => t.slice(0, at) + s + t.slice(at + len), t);
async function questions() {
  const all = [];
  for (const o of edges.read()) {
    const s = await edges.shaper(o.f);
    for (const [way, n, want] of edges.asks(o)) {
      const b = s.make(way, n);
      if (b.length > 24) all.push({ f: `${o.f} ${way} ${n}`, b, want, ids: [s.id] });
    }
  }
  for (const f of fs.readdirSync(path.join(T, 'near')).sort()) {
    all.push({
      f,
      b: fs.readFileSync(path.join(T, 'near', f)),
      want: '',
      ids: f.replace(/(--.*)?\.pcap(ng)?$/, '').split('+'),
    });
  }
  return all;
}
async function work(k, N) {
  const L = limits();
  const all = (await questions()).filter((_, i) => i % N === k);
  const res = L.map(() => ({}));
  // the values that each comparison sees, in one run: only a capture with a value between the old limit and the new one can notice
  const to = (x, side) => {
    const whole = Number.isInteger(x.v) && x.v < 1000;
    return side === 'down'
      ? whole
        ? Math.min(x.v - 1, Math.round(x.v / STEP))
        : x.v / STEP
      : whole
        ? Math.max(x.v + 1, Math.round(x.v * STEP))
        : x.v * STEP;
  };
  let hot;
  globalThis.LIMIT = (i, v) => {
    const x = L[i];
    const n = +v;
    if (n >= to(x, 'down') && n <= x.v) hot.add(i + 'down');
    if (n >= x.v && n <= to(x, 'up')) hot.add(i + 'up');
    return v;
  };
  const E = make((f, t) =>
    text[f]
      ? put(
          text[f],
          L.map((x, i) => [x, i])
            .filter(([x]) => x.f === f)
            .flatMap(([x, i]) => [
              [x.end, 0, ')'],
              [x.lhs, 0, `LIMIT(${i},`],
            ]),
        )
      : t,
  ).Engine;
  const who = new Map();
  for (const c of all) {
    c.cap = await Engine.decode(new Uint8Array(c.b), null, true);
    c.b = null;
    hot = new Set();
    E.analyze(c.cap);
    for (const h of hot) (who.get(h) || who.set(h, []).get(h)).push(c);
  }
  L.forEach((x, i) => {
    for (const side of ['down', 'up']) {
      const W = who.get(i + side) || [];
      let by = '';
      if (W.length) {
        const M = make((f, t) =>
          f === x.f ? put(text[f], [[x.at, x.len, String(to(x, side))]]) : text[f] || t,
        ).Engine;
        for (const c of W.sort((a, b) => a.cap.pkts.length - b.cap.pkts.length)) {
          let r;
          try {
            r = M.analyze(c.cap);
          } catch {
            by = c.f;
            break;
          }
          if (c.ids.some((i) => !edges.same(edges.say(r, i), c.want))) {
            by = c.f;
            break;
          }
        }
      }
      res[i][side] = { by, near: W.length };
    }
  });
  return res;
}
module.exports = { limits, put, text };
if (require.main === module) {
  (async () => {
    if (process.argv[2] === '--part') {
      process.send(await work(+process.argv[3], +process.argv[4]));
      return;
    }
    const N = Math.max(1, Math.min(4, require('os').cpus().length));
    const parts = await Promise.all(
      Array.from(
        { length: N },
        (_, k) =>
          new Promise((y, n) => {
            const c = cp.fork(__filename, ['--part', k, N]);
            let got;
            c.on('message', (m) => {
              got = m;
            });
            c.on('exit', () => (got ? y(got) : n(new Error('part ' + k + ' failed'))));
          }),
      ),
    );
    const L = limits();
    const left = [];
    L.forEach((x, i) => {
      for (const side of ['down', 'up']) {
        if (!parts.some((p) => p[i][side].by)) {
          const n = parts.reduce((s, p) => s + p[i][side].near, 0);
          left.push({ key: `${x.f} | ${side} | ${x.what}`, line: x.line, n });
        }
      }
    });
    const sum = `${L.length} limits, ${2 * L.length} sides, ${2 * L.length - left.length} with a test that notices, ${left.length} without`;
    if (process.argv[2] === '--write') {
      fs.writeFileSync(
        KNOWN,
        `# Sides of a limit that no test notices when it moves by half. Written by node tools/limits.js --write. The shorter, the better: ${sum}.\n` +
          left.map((x) => x.key).join('\n') +
          '\n',
      );
      console.log(sum);
      return;
    }
    if (process.argv[2] === '--check') {
      const known = new Set(
        fs
          .readFileSync(KNOWN, 'utf8')
          .split('\n')
          .filter((l) => l && l[0] !== '#'),
      );
      const now = new Set(left.map((x) => x.key));
      const more = left.filter((x) => !known.has(x.key));
      const gone = [...known].filter((k) => !now.has(k));
      for (const x of more) console.error('no test notices:', x.key, '(line ' + x.line + ')');
      for (const k of gone) console.error('has a test now, or changed:', k);
      if (more.length || gone.length) console.error('Add the test, or run node tools/limits.js --write');
      console.log(sum);
      process.exit(more.length || gone.length ? 1 : 0);
    }
    for (const x of left) console.log(`${x.key.replace(' | ', ':' + x.line + ' ')}   [${x.n}]`);
    console.log(sum);
  })();
}
