/* PacketTriage on the command line. build.py puts the engine, the texts and this file into one script with no dependencies.
   It opens no network connection and writes only the files asked for. */
const fs = require('fs');
const path = require('path');
const { Blob } = require('buffer');
const HELP = `PacketTriage ${VERSION}: find what is wrong in a capture, from the terminal

  node packettriage.js analyze   FILE...        what is wrong, and what to do next
  node packettriage.js validate  BEFORE AFTER   approve or reject a change. BEFORE may be a baseline
  node packettriage.js points    A B            the same traffic captured in two places: loss, delay, what was changed
  node packettriage.js baseline  FILE...        keep how a capture behaves, without its packets
  node packettriage.js export    FILE...        write a smaller pcap
  node packettriage.js anonymize FILE...        write a pcap without addresses, names and contents
  node packettriage.js rules     RULES.json     check a rules file
  node packettriage.js signatures               list what is looked for

Several files are read as one capture. A single dash reads the capture from the standard input.

Output
  -f, --format text|json|md|html|pdf    default: from the name given in --out, or text
  -o, --out FILE                        default: the screen
  -l, --lang en|pt|es                   default: en
  -q, --quiet                           no progress on the screen

analyze, export, baseline, anonymize
  --rules FILE            also look for your own rules
  --known FILE            networks of the company and known tools, one for each line:
                            network 200.10.20.0/24 Headquarters
                            scanner|backup|monitor|admin 10.0.0.9 Name
  --from S, --to S        only this part, in seconds after the first packet
  --max N                 packets kept in detail (default ${Engine.MAXPK.toLocaleString('en')}). The rest is summarized
analyze
  --logs FILE             Zeek logs or Suricata EVE of the same period (repeat for more files)
  --fail-on LIST          exit with 1 when one of these is found, separated by commas:
                            broken      something broken, or a machine with strong signs of an attack
                            attention   the same, and what needs attention
                            attack      any suspicious behavior, even a single sign
validate
  --criteria FILE         JSON with the limits, as exported by "validate --print-criteria"
  --require HOST:PORT     a service that must work after the change (repeat for more)
  --map "OLD -> NEW"      a server that changed address (repeat for more)
  --strict                slower than the limits also rejects the change
export
  --finding ID, --host IP, --port N     conversations that match all of them (repeat a flag for more values)
  --anonymize             also anonymize what is written
anonymize, export --anonymize
  --names FILE            write the table with originals and replacements. Keep it to yourself

Exit code
  0  done; for validate, the change is approved     1  failed, or --fail-on matched
  2  wrong use, or a file that could not be read    3  validate: approved with degradation
  4  validate, points: the captures cannot be compared
`;
const FLAGS = {
  '--format': 'format',
  '-f': 'format',
  '--out': 'out',
  '-o': 'out',
  '--lang': 'lang',
  '-l': 'lang',
  '--rules': 'rules',
  '--known': 'known',
  '--from': 'from',
  '--to': 'to',
  '--max': 'max',
  '--fail-on': 'failOn',
  '--criteria': 'criteria',
  '--names': 'names',
};
const MANY = {
  '--logs': 'logs',
  '--require': 'require',
  '--map': 'map',
  '--finding': 'finding',
  '--host': 'host',
  '--port': 'port',
};
const ON = {
  '--quiet': 'quiet',
  '-q': 'quiet',
  '--strict': 'strict',
  '--anonymize': 'anonymize',
  '--print-criteria': 'printCriteria',
  '--help': 'help',
  '-h': 'help',
  '--version': 'version',
};
// which options mean something in each command: a mistyped or misplaced one must not pass in silence
const TAKES = {
  analyze: 'format out lang quiet rules known from to max logs failOn',
  validate: 'format out lang quiet criteria require map strict printCriteria known max',
  points: 'format out lang quiet known max',
  baseline: 'out quiet known from to max',
  export: 'out quiet rules known from to max finding host port anonymize names',
  anonymize: 'out quiet from to max names',
  rules: 'lang',
  signatures: 'format out lang',
};
class Stop extends Error {
  constructor(m, code = 2) {
    super(m);
    this.code = code;
  }
}
// Text of a capture can come from anyone: no control character reaches the terminal
const plain = (s) =>
  String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, '\ufffd');

function options(argv) {
  const o = { files: [], logs: [], require: [], map: [], finding: [], host: [], port: [] };
  const used = [];
  let raw = false;
  for (let i = 0; i < argv.length; i++) {
    let a = argv[i];
    let v = null;
    if (raw || a === '-' || a[0] !== '-') {
      o.files.push(a);
      continue;
    }
    if (a === '--') {
      raw = true;
      continue;
    }
    const e = a.startsWith('--') ? a.indexOf('=') : -1;
    if (e > 0) {
      v = a.slice(e + 1);
      a = a.slice(0, e);
    }
    if (Object.hasOwn(ON, a) && v === null) {
      o[ON[a]] = true;
      used.push([a, ON[a]]);
      continue;
    }
    const one = Object.hasOwn(FLAGS, a);
    const k = one ? FLAGS[a] : Object.hasOwn(MANY, a) ? MANY[a] : '';
    if (!k) throw new Stop(`unknown option ${a}. See --help`);
    if (v === null) v = argv[++i];
    if (v === undefined) throw new Stop(`${a} needs a value`);
    if (one) o[k] = v;
    else o[k].push(v);
    used.push([a, k]);
  }
  for (const k of ['from', 'to', 'max']) {
    if (o[k] !== undefined) {
      const n = Number(o[k]);
      if (o[k] === '' || !Number.isFinite(n) || n < 0) throw new Stop(`--${k} needs a number`);
      o[k] = n;
    }
  }
  if (o.lang && !['en', 'pt', 'es'].includes(o.lang)) throw new Stop('--lang is en, pt or es');
  if (o.failOn !== undefined) {
    o.failOn = o.failOn.split(',').map((x) => x.trim());
    if (!o.failOn.every((x) => ['broken', 'attention', 'attack'].includes(x))) {
      throw new Stop('--fail-on takes broken, attention and attack, separated by commas');
    }
  }
  if (o.max !== undefined && !(o.max >= 1)) throw new Stop('--max needs at least 1');
  if (o.from !== undefined && o.to !== undefined && o.to <= o.from) throw new Stop('--to must be after --from');
  o.used = used;
  return o;
}
const read = (f) => {
  try {
    return fs.readFileSync(f);
  } catch (e) {
    throw new Stop(`${f}: ${e.code === 'ENOENT' ? 'file not found' : e.message}`);
  }
};
async function input(f) {
  if (f === '-') {
    const L = [];
    for await (const c of process.stdin) L.push(c);
    return { name: 'stdin', src: new Uint8Array(Buffer.concat(L)) };
  }
  let s;
  try {
    s = fs.statSync(f);
  } catch (e) {
    throw new Stop(`${f}: ${e.code === 'ENOENT' ? 'file not found' : e.message}`);
  }
  if (!s.isFile()) throw new Stop(`${f} is not a file`);
  return { name: path.basename(f), path: f, src: fs.openAsBlob ? await fs.openAsBlob(f) : new Uint8Array(read(f)) };
}
let last = 0;
const show = (o, what, p, end) => {
  if (o.quiet || !process.stderr.isTTY) return;
  const now = Date.now();
  if (!end && now - last < 150) return;
  last = now;
  process.stderr.write(end ? '\r\x1b[K' : `\r\x1b[K${plain(what)} ${Math.round(p * 100)}%`);
};

async function capture(files, o) {
  const L = await Promise.all(files.map(input));
  const opt = { max: o.max ?? Engine.MAXPK };
  const name = L.length > 1 ? L.length + ' files' : L[0].name;
  if (o.from !== undefined || o.to !== undefined) {
    opt.from = o.from ?? 0;
    opt.to = o.to ?? Infinity;
  }
  const src = L.length > 1 ? L : L[0].src;
  let cap;
  try {
    cap = await Engine.decode(src, (p) => show(o, 'reading ' + name, p), false, opt);
  } catch (e) {
    show(o, '', 0, 1);
    throw new Stop(`${name}: ${/^err\./.test(e.message) ? tr(e.message) : e.message}`);
  }
  show(o, '', 0, 1);
  return { L, src, cap, name };
}
async function analysis(files, o) {
  const c = await capture(files, o);
  if (o.known) {
    c.cap.known = read(o.known).toString('utf8');
    const bad = Engine.readKnown(c.cap.known).bad;
    if (bad.length) {
      throw new Stop(bad.map((b) => `${o.known}: ${tr('kn.bad', { n: String(b.line), x: b.text })}`).join('\n'));
    }
  }
  if (!c.cap.pkts.length) throw new Stop(`${c.name}: ${tr('err.empty')}`);
  c.R = await Engine.analyze(c.cap, (p) => show(o, 'analyzing ' + c.name, p));
  show(o, '', 0, 1);
  if (o.rules) {
    const r = Engine.readRules(read(o.rules).toString('utf8'));
    if (r.bad.length) throw new Stop(ruleErrors(o.rules, r.bad));
    Engine.runRules(c.R, r.rules);
  }
  return c;
}
const ruleErrors = (f, bad) =>
  bad
    .map(
      (b) =>
        `${f}: ${b.i ? tr('ru.bad', { i: String(b.i), x: b.name || '?', e: tr(b.err[0], b.err[1]) }) : tr(b.err[0], b.err[1])}`,
    )
    .join('\n');

/* ---------- writing ---------- */
const FORMATS = ['text', 'json', 'md', 'html', 'pdf'];
function format(o) {
  const f =
    o.format ||
    { '.json': 'json', '.md': 'md', '.html': 'html', '.htm': 'html', '.pdf': 'pdf' }[
      path.extname(o.out || '').toLowerCase()
    ] ||
    'text';
  if (!FORMATS.includes(f)) throw new Stop('--format is ' + FORMATS.join(', '));
  if (f === 'pdf' && !o.out) throw new Stop('a PDF needs --out FILE');
  return f;
}
function write(o, data) {
  if (!o.out || o.out === '-') {
    process.stdout.write(data);
    return;
  }
  try {
    fs.writeFileSync(o.out, data);
  } catch (e) {
    throw new Stop(`${o.out}: ${e.message}`);
  }
  if (!o.quiet) process.stderr.write(`${o.out}: ${data.length} bytes\n`);
}
// the same report in columns, for the terminal
function text(html) {
  const W = Math.max(60, Math.min(140, process.stdout.columns || 100));
  const wrap = (t, ind = '', first = ind) => {
    const L = [];
    let l = first;
    for (const w of plain(t).split(/\s+/)) {
      if (l.trim() && l.length + w.length + 1 > W) {
        L.push(l);
        l = ind;
      }
      l += (l.trim() && !/\s$/.test(l) ? ' ' : '') + w;
    }
    L.push(l);
    return L.join('\n');
  };
  return (
    Pdf.blocks(html)
      .map((b) => {
        if (b.k === 'h1') {
          const t = plain(b.t);
          return t + '\n' + '='.repeat(Math.min(W, t.length));
        }
        if (b.k === 'h2') {
          const t = plain(b.t);
          return '\n' + t + '\n' + '-'.repeat(Math.min(W, t.length));
        }
        if (b.k === 'h3') return '\n' + wrap(b.t);
        if (b.k === 'li') return wrap(b.t, '    ', '  ' + (b.n ? b.n + '. ' : '- '));
        if (b.k === 'pre') return '  ' + plain(b.t);
        if (b.k !== 'table') return b.t ? wrap(b.t) : '';
        const all = [...(b.head ? [b.head] : []), ...b.rows].map((r) => r.map(plain));
        const n = Math.max(...all.map((r) => r.length));
        const w = Array.from({ length: n }, (_, i) => Math.max(...all.map((r) => (r[i] || '').length)));
        const T = w.reduce((a, v) => a + v + 2, 0);
        if (T > W) {
          const k = n - 1;
          const room = W - (T - w[k] - 2) - 2;
          if (room >= 24) w[k] = room;
        } // only the last column wraps
        const cut = (t, z) => {
          const L = [];
          let l = '';
          for (const x of t.split(' ')) {
            if (l && l.length + x.length + 1 > z) {
              L.push(l);
              l = '';
            }
            l += (l ? ' ' : '') + x;
          }
          L.push(l);
          return L;
        };
        return all
          .flatMap((r, i) => {
            const c = cut(r[n - 1] || '', w[n - 1]);
            const pre = r
              .slice(0, n - 1)
              .map((v, j) => v.padEnd(w[j]))
              .join('  ');
            const out = c.map((t, j) => ((j ? ' '.repeat(pre.length) : pre) + (n > 1 ? '  ' : '') + t).trimEnd());
            if (!i && b.head) out.push(w.map((z) => '-'.repeat(z)).join('  '));
            return out;
          })
          .join('\n');
      })
      .filter((x) => x !== '')
      .join('\n') + '\n'
  );
}
function report(o, html, json, title) {
  const f = format(o);
  const lang = { en: 'en', pt: 'pt-BR', es: 'es' }[I18N.lang];
  write(
    o,
    f === 'json'
      ? json()
      : f === 'html'
        ? Report.page(title, html)
        : f === 'md'
          ? plain(Report.md(html))
          : f === 'pdf'
            ? Buffer.from(Pdf.from(html.replace(/→/g, '->'), { title, lang, foot: SIGN }))
            : text(html),
  );
}
// the engine that is in this file, between its two marks
const ENGINE = () => {
  const s = fs.readFileSync(__filename, 'utf8');
  const a = s.indexOf('/*ENGINE-*/');
  const b = s.indexOf('/*-ENGINE*/');
  return Report.engineSha(s.slice(a + 11, b));
};
const SIGN = 'PacketTriage ' + VERSION;
const NOW = () => new Date().toISOString();

/* ---------- commands ---------- */
const RUN = {
  async analyze(o) {
    need(o, 1, 99);
    format(o);
    const c = await analysis(o.files, o);
    const R = c.R;
    const logs = [];
    for (const f of o.logs) {
      const l = Engine.readLog(read(f).toString('utf8'), path.basename(f));
      if (!l) throw new Stop(tr('lo.no', { f }));
      const m = Engine.matchLog(R, l.list);
      logs.push({
        file: path.basename(f),
        format: l.fmt,
        records: l.list.length,
        matched: m.n,
        left_out: l.bad,
        alerts: l.list
          .filter((e) => e.sv)
          .slice(0, 5000)
          .map((e) => ({
            time_utc: I18N.iso(e.t),
            severity: e.sv,
            title: e.ti,
            detail: e.d,
            source: e.src + (e.sp ? ':' + e.sp : ''),
            destination: e.dst + (e.dp ? ':' + e.dp : ''),
            in_capture: e.conv >= 0,
          })),
      });
    }
    const more = logs
      .map(
        (l) =>
          `<h2>${I18N.esc(l.file)}</h2><p>${I18N.esc(tr('lo.read', { f: l.file, n: l.records, k: l.format, m: I18N.num(l.matched) }))}</p><ul>${l.alerts
            .slice(0, 200)
            .map((a) => `<li>${I18N.esc(`${a.time_utc} ${a.title}: ${a.source} → ${a.destination}. ${a.detail}`)}</li>`)
            .join('')}</ul>`,
      )
      .join('');
    const files = [];
    if (format(o) === 'json') {
      for (const f of c.L) {
        files.push({ file: f.name, bytes: f.src.size ?? f.src.length, sha256: await Hash.file(f.src) });
      }
    }
    report(
      o,
      Report.capture(R, { name: c.name, sign: SIGN }) + more,
      () =>
        Report.captureJson(R, {
          at: NOW(),
          version: VERSION,
          engine: ENGINE(),
          files,
          logs: logs.length ? logs : undefined,
        }),
      tr('rp.t', { x: c.name }),
    );
    if (!o.failOn) return 0;
    const F = new Set(o.failOn);
    const why = [];
    const n = (l, x) => {
      if (l) why.push(l + ' ' + x);
    };
    if (F.has('broken') || F.has('attention')) {
      n(R.D.filter((d) => d.sev === 'crit').length, 'broken');
      n(R.incidents.list.filter((i) => i.high).length, 'with strong signs of an attack');
    }
    if (F.has('attention')) n(R.D.filter((d) => d.sev === 'warn').length, 'that need attention');
    if (F.has('attack')) n(R.D.filter((d) => Engine.SIG[d.sig].type === 'behave').length, 'of suspicious behavior');
    if (why.length && !o.quiet) process.stderr.write(`--fail-on ${o.failOn.join(',')}: ${why.join(', ')}\n`);
    return why.length ? 1 : 0;
  },
  async validate(o) {
    if (o.printCriteria) {
      write(o, JSON.stringify(Engine.criteria(), null, 2) + '\n');
      return 0;
    }
    need(o, 2, 2);
    format(o);
    let crit = {};
    if (o.criteria) {
      try {
        crit = JSON.parse(read(o.criteria).toString('utf8'));
      } catch (e) {
        if (e instanceof Stop) throw e;
        throw new Stop(`${o.criteria}: ${e.message}`);
      }
      if (!crit || typeof crit !== 'object' || Array.isArray(crit)) {
        throw new Stop(`${o.criteria}: not a criteria file`);
      }
    }
    if (o.map.some((m) => !Engine.mapOf([m]).size)) throw new Stop('--map is "OLD -> NEW", with two addresses');
    crit = {
      ...crit,
      need: [...(Array.isArray(crit.need) ? crit.need : []), ...o.require],
      map: [...(Array.isArray(crit.map) ? crit.map : []), ...o.map],
    };
    if (o.strict) crit.strict = true;
    const side = async (f) => {
      if (/\.json$/i.test(f)) {
        const b = Engine.readBaseline(read(f).toString('utf8'));
        if (!b) throw new Stop(`${f}: not a baseline`);
        return { R: b, name: b.base.name || path.basename(f) };
      }
      return analysis([f], o);
    };
    const a = await side(o.files[0]);
    const b = await side(o.files[1]);
    const v = Engine.validate(a.R, b.R, crit);
    const at = NOW();
    const x = { a: a.name, b: b.name, version: VERSION, sign: SIGN };
    report(
      o,
      Report.validation(v, { ...x, at: at.slice(0, 19).replace('T', ' ') + ' UTC' }),
      () => Report.json(v, { ...x, at }),
      tr('va.rep'),
    );
    return { pass: 0, fail: 1, degr: 3, none: 4 }[v.st];
  },
  async points(o) {
    need(o, 2, 2);
    format(o);
    const a = await analysis([o.files[0]], o);
    const b = await analysis([o.files[1]], o);
    const x = Engine.points(a.R, b.R);
    const y = { a: a.name, b: b.name, ra: a.R, version: VERSION, sign: SIGN, at: NOW() };
    report(o, Report.points(x, y), () => Report.pointsJson(x, y), tr('pt.t'));
    return x.ok ? 0 : 4;
  },
  async baseline(o) {
    need(o, 1, 99);
    const c = await analysis(o.files, o);
    write(
      o,
      Engine.baseline(c.R, {
        name: c.name,
        version: VERSION,
        at: NOW(),
        sha: c.L.length === 1 ? await Hash.file(c.L[0].src) : '',
      }) + '\n',
    );
    return 0;
  },
  async export(o) {
    need(o, 1, 99);
    if (!o.out || o.out === '-') throw new Stop('export needs --out FILE');
    same(o);
    const pick = o.finding.length || o.host.length || o.port.length;
    const c = pick ? await analysis(o.files, o) : await capture(o.files, o);
    const cap = c.cap;
    let want;
    if (pick) {
      const R = c.R;
      const F = new Set();
      if (o.finding.length) {
        const all = new Set(R.D.map((d) => d.sig));
        for (const f of o.finding) {
          if (!all.has(f) && !all.has('user:' + f)) {
            throw new Stop(`${f} was not found in this capture. Found: ${[...all].join(', ') || 'nothing'}`);
          }
        }
        for (const d of R.D) {
          if (o.finding.some((f) => d.sig === f || d.sig === 'user:' + f)) for (const i of d.convs) F.add(i);
        }
      }
      const H = new Set(o.host.map((h) => h.toLowerCase()));
      const P = new Set(o.port.map(Number));
      const ok = new Set(
        R.C.filter(
          (x) =>
            (!o.finding.length || F.has(x.id)) &&
            (!H.size || H.has(x.a) || H.has(x.b)) &&
            (!P.size || P.has(x.port) || P.has(x.cp)),
        ).map((x) => x.id),
      );
      want = Uint32Array.from(R.P.filter((p) => ok.has(p.c)).map((p) => p.i)).sort();
    } else {
      want =
        o.from !== undefined || o.to !== undefined || o.max !== undefined
          ? Uint32Array.from(cap.pkts, (p) => p.i).sort()
          : Uint32Array.from({ length: cap.no }, (_, i) => i + 1);
    }
    return out(o, c, want, o.anonymize);
  },
  async anonymize(o) {
    need(o, 1, 99);
    if (!o.out || o.out === '-') throw new Stop('anonymize needs --out FILE');
    same(o);
    const c = await capture(o.files, o);
    return out(
      o,
      c,
      o.from !== undefined || o.to !== undefined || o.max !== undefined
        ? Uint32Array.from(c.cap.pkts, (p) => p.i).sort()
        : Uint32Array.from({ length: c.cap.no }, (_, i) => i + 1),
      true,
    );
  },
  async rules(o) {
    need(o, 1, 1);
    const r = Engine.readRules(read(o.files[0]).toString('utf8'));
    if (r.bad.length) throw new Stop(ruleErrors(o.files[0], r.bad), 1);
    console.log(r.rules.map((x) => plain(`${x.id.slice(5)}: ${x.name}`)).join('\n'));
    return 0;
  },
  async signatures(o) {
    need(o, 0, 0);
    const f = format(o);
    const S = Engine.SIGS.filter((s) => !s.rule).map((s) => ({
      id: s.id,
      name: I18N.sig(s.id).n,
      finding_type: Engine.TYPES[s.type],
      severity: { crit: 'broken', warn: 'attention', info: 'note' }[s.sev],
      mitre_attack: Engine.attack(s.id).map((t) => t.id),
    }));
    if (!['text', 'json'].includes(f)) throw new Stop('signatures writes text or json');
    write(
      o,
      f === 'json'
        ? JSON.stringify(S, null, 2) + '\n'
        : S.map((s) => `${s.id.padEnd(20)} ${s.severity.padEnd(10)} ${s.name}`).join('\n') + '\n',
    );
    return 0;
  },
};
const need = (o, a, b) => {
  if (o.files.length < a || o.files.length > b) {
    throw new Stop(a === b ? `this command takes ${a} file${a === 1 ? '' : 's'}` : 'give at least one file');
  }
  if (o.files.filter((f) => f === '-').length > 1) throw new Stop('the standard input can be read only once');
};
// writing over the capture that is being read would destroy it
const same = (o) => {
  const id = (f) => {
    try {
      return fs.realpathSync(f);
    } catch {
      return path.resolve(f);
    }
  };
  for (const x of [o.out, o.names].filter(Boolean)) {
    if (o.files.some((f) => f !== '-' && id(f) === id(x))) throw new Stop(`${x} is one of the files being read`);
  }
  if (o.names && id(o.names) === id(o.out)) throw new Stop('--names and --out are the same file');
};
async function out(o, c, want, anon) {
  if (!c.cap.files.length) throw new Stop('the pasted text of tcpdump has no packets to write');
  if (!want.length) throw new Stop('no packet matches');
  const b = await (anon ? Engine.anonymize : Engine.cut)(c.src, c.cap, want, (p) => show(o, 'writing', p));
  show(o, '', 0, 1);
  if (!b) throw new Stop('nothing was written');
  try {
    await fs.promises.writeFile(o.out, b.stream());
  } catch (e) {
    throw new Stop(`${o.out}: ${e.message}`);
  }
  if (anon && o.names) {
    fs.writeFileSync(
      o.names,
      'original,replacement\n' +
        Engine.maskMap()
          .map((r) =>
            r
              .map(
                (v) =>
                  `"${String(v)
                    .replace(/^([=+\-@])/, "'$1")
                    .replace(/"/g, '""')}"`,
              )
              .join(','),
          )
          .join('\n') +
        '\n',
      { mode: 0o600 },
    );
  }
  if (!o.quiet) {
    process.stderr.write(`${o.out}: ${want.length} packets, ${b.size} bytes\n` + (anon ? '' : tr('xp.warn') + '\n'));
  }
  return 0;
}

async function main(argv) {
  const o = options(argv.slice(1));
  const cmd = argv[0];
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h' || o.help) {
    process.stdout.write(HELP);
    return cmd ? 0 : 2;
  }
  if (cmd === '--version' || o.version) {
    console.log(VERSION);
    return 0;
  }
  if (!Object.hasOwn(RUN, cmd)) throw new Stop(`unknown command ${plain(cmd)}. See --help`);
  const ok = new Set(TAKES[cmd].split(' '));
  const no = o.used.find((u) => !ok.has(u[1]));
  if (no) throw new Stop(`${cmd} does not take ${no[0]}. See --help`);
  if (o.names && cmd === 'export' && !o.anonymize) throw new Stop('--names goes with --anonymize');
  I18N.lang = o.lang || 'en';
  return RUN[cmd](o);
}
process.stdout.on('error', (e) => {
  if (e.code === 'EPIPE') process.exit(0);
  throw e;
}); // the reader closed, as in "| head"
main(process.argv.slice(2)).then(
  (c) => {
    process.exitCode = c;
  },
  (e) => {
    show({}, '', 0, 1);
    process.stderr.write(
      plain(e instanceof Stop ? e.message : 'PacketTriage failed: ' + ((e && e.stack) || e)).trimEnd() + '\n',
    );
    process.exitCode = e instanceof Stop ? e.code : 2;
  },
);
