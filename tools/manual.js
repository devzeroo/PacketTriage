/* The manual of PacketTriage: what each screen and each option does. The site shows it at packettriage.com/docs.
     node tools/manual.js                     writes manual/manual.json from manual/*.md, the texts of the app and the limits in the code
     node tools/manual.js --check             says what is missing, wrong or out of date (used by the tests)
     node tools/manual.js --reviewed PAGE...  says that a person read these pages again after a change in the app. "all" for every page
   Each page tells, in its first lines, which texts of the app and which files of the program it describes. When one of them changes, the
   check fails with the name of the page, until somebody reads it again. The format of a page is in CONTRIBUTING.md. */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { createHash } = require('crypto');
const { Engine, I18N, tr } = require('../tests/load.js');

const ROOT = path.join(__dirname, '..');
const MANUAL = path.join(ROOT, 'manual');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');
const exists = (f) => fs.existsSync(path.join(ROOT, f));
const sourceFiles = fs.readdirSync(path.join(ROOT, 'src')).filter((f) => f.endsWith('.js'));

I18N.lang = 'en';
const keys = Object.keys(I18N.D);
const english = (k) => I18N.D[k] && I18N.D[k][0];
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const unesc = (s) =>
  s
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&');
const num = (n) => n.toLocaleString('en');
const words = (s) => (s || '').split(/\s+/).filter(Boolean);

const problems = new Set();
const say = (where, what) => problems.add(`${where}: ${what}`);

/* ---------- the pages: manual/index.txt has the order, and each file starts with what it describes ---------- */
const groups = [];
const menu = {};
const apart = { apart: [], 'apart-code': [], 'apart-buttons': [] };

for (const line of read('manual/index.txt').split('\n')) {
  if (!line.trim() || line[0] === '#') continue;
  const group = /^== (.+)/.exec(line);
  const list = /^(apart[a-z-]*):(.*)/.exec(line);
  if (group) groups.push({ name: group[1], pages: [] });
  else if (list) apart[list[1]].push(...words(list[2]));
  else {
    const [slug, name] = line.split('|').map((x) => x.trim());
    groups.at(-1).pages.push(slug);
    menu[slug] = name;
  }
}

function readPage(slug) {
  const text = read(`manual/${slug}.md`).replace(/\r/g, '');
  const end = text.indexOf('\n\n');
  const head = {};
  for (const line of text.slice(0, end).split('\n')) {
    const colon = line.indexOf(':');
    head[line.slice(0, colon)] = line.slice(colon + 1).trim();
  }
  if (!head.title || !head.lead) say(slug + '.md', 'needs title and lead');
  return {
    title: head.title,
    lead: head.lead,
    open: head.open || '',
    texts: words(head.texts),
    code: words(head.code),
    body: text.slice(end + 2),
  };
}

const pages = {};
for (const slug of Object.keys(menu)) {
  if (exists(`manual/${slug}.md`)) pages[slug] = readPage(slug);
  else say('manual/index.txt', `there is no page ${slug}.md`);
}
const slugs = Object.keys(pages);
for (const f of fs.readdirSync(MANUAL)) {
  if (f.endsWith('.md') && !menu[f.slice(0, -3)]) say(f, 'is not in manual/index.txt');
}

/* ---------- values that come from the program, so that nobody types them ---------- */
const VERSION = read('VERSION').trim();
const library = JSON.parse(read('library/library.json'));

/** The value that a file gives to a constant, for the files that cannot run alone. */
function constant(file, name, end, needs = {}) {
  const found = new RegExp(`^const ${name} = ([^]*?${end});$`, 'm').exec(read(file));
  if (found) return vm.runInNewContext(`(${found[1]})`, needs);
  say(file, `the constant ${name} was not found`);
  return '';
}
const HELP = constant('src/cli.js', 'HELP', '`', { VERSION, Engine });
const PROVIDERS = constant('src/ai.js', 'AIP', '\\n}');
const limit = (file, name) => num(constant(file, name, '\\d'));

const criteria = Engine.criteria({});
const slower = (k) => `${criteria[k].pct}% and ${criteria[k].abs * 1000} ms`;
const geoip = /files came through (\S+) and are of ([\d-]+)/.exec(read('vendor/dbip-LICENSE.txt'));
const accuracy = read('library/ACCURACY.md');
const measured = (row, what) => new RegExp(`\\| ${row} \\|[^|]*\\| (\\d+ of \\d+) ${what}`).exec(accuracy)?.[1];
const captures = read('tests/real.txt').split('\n');
const types = [...read('src/sigs.js').matchAll(/'([a-z]+_[a-z]+)'/g)].map((m) => m[1]);

const FACTS = {
  version: VERSION,
  signatures: num(Object.values(Engine.SIG).filter((s) => !s.rule).length),
  groups: library.types.length,
  maxPackets: Engine.MAXPK / 1e6 + ' million',
  realCaptures: captures.filter((l) => /^[^#@\s]/.test(l)).length,
  'accuracy.found': measured('Independent, with a fault', 'found'),
  'accuracy.quiet': measured('Independent, healthy', 'with no false alarm'),
  'ex.company': tr('x.ex0'),
  'ex.office': tr('x.ex1'),
  'ex.intrusion': tr('x.ex2'),
  'ex.before': tr('x.ex3'),
  'ex.after': tr('x.ex4'),
  phases: Engine.PHASES.map((k) => tr('ph.' + k).toLowerCase()).join(', '),
  findingTypes: [...new Set(types)].map((x) => '`' + x + '`').join(', '),
  geoip: 'DB-IP Lite of ' + (geoip ? geoip[2] : ''),
  'limit.rtt': slower('rtt'),
  'limit.ttfb': slower('ttfb'),
  'limit.dns': slower('dns'),
  'limit.loss': criteria.loss.pp + ' percentage point' + (criteria.loss.pp === 1 ? '' : 's'),
  'limit.ok': criteria.ok.pp + ' percentage points',
  'limit.q': criteria.q,
  'limit.min': criteria.min,
  'lim.files': limit('src/files.js', 'FMAX'),
  'lim.search': limit('src/search.js', 'SMAX'),
  'lim.texts': limit('src/strings.js', 'TKIND'),
  'lim.others': limit('src/strings.js', 'TREST'),
  'lim.long': limit('src/strings.js', 'TLONG'),
  'lim.where': limit('src/strings.js', 'TCONV'),
  'lim.mail': limit('src/logins.js', 'LMAX'),
  'lim.known': limit('src/known.js', 'KNOWN_MAX'),
  'lim.logs': limit('src/sources.js', 'LOGMAX'),
};

function table(head, rows) {
  const row = (cells, tag) => `<tr>${cells.map((x) => `<${tag}>${x}</${tag}>`).join('')}</tr>`;
  const body = rows.map((r) => row(r, 'td')).join('');
  return `<div class="tw"><table><thead>${row(head, 'th')}</thead><tbody>${body}</tbody></table></div>`;
}

/** Whole blocks, for a line that has only {{name}}. */
const BLOCKS = {
  help: () => `<pre><code>${esc(HELP.trim())}</code></pre>`,

  groupsTable() {
    const link = (t) => `<a data-to="site:library/${t.code}.html">${esc(t.name)}</a>`;
    return table(
      ['Group', 'Signatures', 'What it covers'],
      library.types.map((t) => [link(t), t.count, esc(t.about)]),
    );
  },

  aiModels() {
    const model = ([, name, size]) => `${esc(name)} (${esc(tr('ai.m.' + size))})`;
    return table(
      ['Provider', 'Models', 'Where to get a key'],
      Object.values(PROVIDERS).map((p) => [
        esc(p.n),
        p.m.map(model).join(', '),
        `<a href="${esc(p.url)}">${esc(p.site)}</a>`,
      ]),
    );
  },

  glossary() {
    const entries = keys
      .filter((k) => /^g\.[a-z0-9]+$/i.test(k) && english(k).includes('|'))
      .map((k) => tr(k).split('|'));
    entries.sort((a, b) => a[0].localeCompare(b[0], 'en', { sensitivity: 'base' }));
    const entry = ([term, means]) =>
      `<div><dt>${esc(term)}</dt><dd>${esc(means[0].toUpperCase() + means.slice(1))}.</dd></div>`;
    return `<dl class="gl">${entries.map(entry).join('')}</dl>`;
  },

  cards() {
    const link = (slug) => `<li><a data-to="${slug}">${esc(menu[slug])}</a></li>`;
    const card = (g) => `<section><h3>${esc(g.name)}</h3><ul>${g.pages.map(link).join('')}</ul></section>`;
    return `<div class="cards">${groups.map(card).join('')}</div>`;
  },
};

/* ---------- Markdown, only what the pages use ---------- */
const anchorOf = (title) =>
  title
    .toLowerCase()
    .replace(/<[^>]+>|&\w+;/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
const shown = new Set(); // texts of the app that a page brings
const links = [];

/** A text of the app: a short one looks like the button it is, and a sentence is only a sentence. */
function textOfApp(key, page) {
  const text = english(key);
  if (!text) {
    say(page, `the app has no text "${key}"`);
    return '';
  }
  if (text.includes('{')) say(page, `the text "${key}" has values inside. Write it out`);
  shown.add(key);
  return text.length > 60 || text.endsWith('.') ? esc(text) : `<b class="ui">${esc(text)}</b>`;
}

function inline(source, page) {
  // what is ready is kept aside, so that the next replacements do not touch it
  const ready = [];
  const keep = (html) => `\0${ready.push(html) - 1}\0`;
  const link = (to) => {
    links.push({ page, to });
    return /^https?:/.test(to) ? `href="${to}"` : `data-to="${to}"`;
  };
  const image = (alt, to) => {
    links.push({ page, to, image: true });
    const quoted = alt.replace(/"/g, '&quot;');
    return `<figure><img data-img="${to}" alt="${quoted}" loading="lazy"><figcaption>${alt}</figcaption></figure>`;
  };
  const fact = (name) => {
    if (FACTS[name] === undefined || FACTS[name] === '') say(page, `there is no value for {{${name}}}`);
    return FACTS[name] ?? '';
  };

  const marked = source
    .replace(/\{\{([\w.]+)\}\}/g, (m, name) => fact(name))
    .replace(/`([^`]+)`/g, (m, code) => keep(`<code>${esc(code)}</code>`))
    .replace(/\[\[([\w.]+)\]\]/g, (m, key) => keep(textOfApp(key, page)));
  let html = esc(marked)
    .replace(/&quot;/g, '"')
    .replace(/!\[([^\]]*)\]\(([^)]+)\)/g, (m, alt, to) => keep(image(alt, to)))
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, (m, text, to) => `<a ${link(to)}>${text}</a>`)
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/\*([^*\s][^*]*)\*/g, '<em>$1</em>');
  while (/\0\d+\0/.test(html)) html = html.replace(/\0(\d+)\0/g, (m, i) => ready[i]);
  return html;
}

const BOXES = { BETA: 'Beta', TIP: 'Tip', WARNING: 'Careful', NOTE: 'Note' };
const STARTS_BLOCK = /^(#|\||>|```|- |\d+\. )/;

function render(source, page, titles) {
  const lines = source.split('\n');
  const out = [];
  let i = 0;
  const take = (test) => {
    const taken = [];
    while (i < lines.length && test(lines[i])) taken.push(lines[i++]);
    return taken;
  };

  const code = (language) => {
    i++;
    const text = esc(take((l) => !l.startsWith('```')).join('\n'));
    i++;
    return `<pre${language ? ` data-lang="${language}"` : ''}><code>${text}</code></pre>`;
  };
  const title = (level, text) => {
    i++;
    const html = inline(text, page);
    const id = anchorOf(html);
    if (titles.some((x) => x.id === id)) say(page, `two titles with the anchor #${id}`);
    titles.push({ id, t: html.replace(/<[^>]+>/g, ''), l: level });
    return `<h${level} id="${id}">${html}</h${level}>`;
  };
  const box = () => {
    const text = take((l) => l.startsWith('>')).map((l) => l.replace(/^> ?/, ''));
    const kind = /^\[!(\w+)\]$/.exec(text[0])?.[1];
    if (!BOXES[kind]) {
      say(page, 'a box needs one of ' + Object.keys(BOXES).join(', '));
      return '';
    }
    const inside = render(text.slice(1).join('\n'), page, []);
    return `<div class="box is-${kind.toLowerCase()}"><b class="bt">${BOXES[kind]}</b><div>${inside}</div></div>`;
  };
  // alone in a cell, a text of the app is an explanation, and not the name of a button
  const cells = (line) =>
    line
      .trim()
      .replace(/^\||\|$/g, '')
      .split('|')
      .map((cell, column) => {
        const html = inline(cell.trim(), page);
        const alone = /^<b class="ui">([^<]*)<\/b>$/.exec(html);
        return column && alone ? alone[1] : html;
      });
  const tableOf = () => {
    const [head, , ...rows] = take((l) => l.startsWith('|'));
    const names = cells(head);
    const read = rows.map((line) => {
      const row = cells(line);
      if (row.length !== names.length) {
        say(page, 'a line of a table has another number of columns: ' + line.slice(0, 60));
      }
      return row;
    });
    return table(names, read);
  };
  const list = (ordered) => {
    const from = ordered ? parseInt(lines[i]) : 1;
    const mark = ordered ? /^\d+\. / : /^- /;
    const items = take((l) => mark.test(l)).map((l) => `<li>${inline(l.replace(mark, ''), page)}</li>`);
    const tag = ordered ? 'ol' : 'ul';
    return `<${tag}${from > 1 ? ` start="${from}"` : ''}>${items.join('')}</${tag}>`;
  };
  const paragraph = () => {
    const html = inline(take((l) => l.trim() && !STARTS_BLOCK.test(l)).join(' '), page);
    return /^<figure>.*<\/figure>$/.test(html) ? html : `<p>${html}</p>`;
  };

  while (i < lines.length) {
    const line = lines[i];
    const heading = /^(#{2,3}) (.+)/.exec(line);
    const block = /^\{\{(\w+)\}\}$/.exec(line)?.[1];
    if (!line.trim()) i++;
    else if (line.startsWith('```')) out.push(code(line.slice(3)));
    else if (heading) out.push(title(heading[1].length, heading[2]));
    else if (BLOCKS[block]) {
      out.push(BLOCKS[block]());
      i++;
    } else if (line.startsWith('>')) out.push(box());
    else if (line.startsWith('|')) out.push(tableOf());
    else if (/^(-|\d+\.) /.test(line)) out.push(list(line[0] !== '-'));
    else if (STARTS_BLOCK.test(line)) {
      say(page, 'this line is not in the format of the manual: ' + line.slice(0, 60));
      i++;
    } else out.push(paragraph());
  }
  return out.join('\n');
}

/** The words of a page, for the search of the site. */
const plain = (html) =>
  unesc(html.replace(/<(pre|figure)[^]*?<\/\1>/g, ' ').replace(/<[^>]+>/g, ' '))
    .replace(/\s+/g, ' ')
    .trim();

const built = {};
for (const slug of slugs) {
  const { title, lead, open, body } = pages[slug];
  const toc = [];
  const html = render(body, slug + '.md', toc);
  if (/—|–/.test(body)) say(slug + '.md', 'has a long dash. Use a comma or a full stop');
  built[slug] = { title, menu: menu[slug], lead, open, toc, html, text: plain(html) };
}
const about =
  'The manual of PacketTriage. Generated by tools/manual.js from manual/*.md, the texts of the app and the limits in the code.';
const result = { about, version: VERSION, signatures: FACTS.signatures, groups, pages: built };
const json = JSON.stringify(result, null, 1) + '\n';

/* ---------- what each page describes, to know when to read it again ---------- */
const REVIEWED = path.join(MANUAL, 'reviewed.json');
const reviewed = fs.existsSync(REVIEWED) ? JSON.parse(fs.readFileSync(REVIEWED, 'utf8')) : {};
const hash = (x) => createHash('sha256').update(x).digest('hex').slice(0, 16);

/** A code of "texts" is the whole key of a text, or how the keys of a group start. */
const covers = (claim, key) => (I18N.D[claim] ? key === claim : key.startsWith(claim));

/** The files of "code", where a name that ends in / is a folder. */
function filesOf(name) {
  if (!name.endsWith('/')) return [name];
  const inside = fs.readdirSync(path.join(ROOT, name));
  return inside.filter((x) => /\.(js|html|css|py)$/.test(x)).map((x) => name + x);
}

function fingerprint(slug) {
  const { texts, code } = pages[slug];
  const mine = keys.filter((k) => texts.some((claim) => covers(claim, k))).sort();
  const print = { texts: hash(mine.map((k) => `${k}=${english(k)}`).join('\n')) };
  for (const f of code.flatMap(filesOf)) {
    if (exists(f)) print[f] = hash(read(f));
    else say(slug + '.md', `there is no file ${f}`);
  }
  return print;
}

/* ---------- the check ---------- */
const htmlOf = (slug) => built[slug]?.html || '';
const pageHtml = read('src/page.html');
const screens = [...pageHtml.matchAll(/id="t-(\w+)" aria-controls/g)].map((m) => m[1]);

function wrongLink({ page, to, image }) {
  if (/^https?:|^site:/.test(to)) return '';
  const [, kind, rest] = /^(\w+):(.*)/.exec(to) || [];
  if (image) {
    if (kind === 'media') return exists(`docs/media/${rest}.png`) ? '' : `there is no image ${to}`;
    return kind === 'tour' ? '' : `an image is media:name or tour:name, not ${to}`;
  }
  if (kind === 'app') return screens.includes(rest) ? '' : `the app has no screen ${rest}`;
  if (kind === 'repo') return exists(rest) ? '' : `the repository has no ${rest}`;
  const [slug, anchor] = to.split('#');
  const target = built[slug || page.slice(0, -3)];
  if (!target) return `there is no page ${to}`;
  return !anchor || target.toc.some((x) => x.id === anchor) ? '' : `the page ${slug} has no title #${anchor}`;
}

function checkScreens() {
  const opened = slugs.map((s) => pages[s].open).filter(Boolean);
  for (const x of screens) {
    if (!opened.includes(x)) say('src/page.html', `the screen "${x}" has no page. Write one with "open: ${x}"`);
  }
  for (const s of slugs) {
    const { open } = pages[s];
    if (open && !screens.includes(open)) say(s + '.md', `the app has no screen ${open}`);
  }
}

function checkTexts() {
  const claims = [...slugs.flatMap((s) => pages[s].texts), ...apart.apart];
  const loose = new Map();
  for (const k of keys) {
    if (claims.some((claim) => covers(claim, k))) continue;
    const group = k.replace(/\..*/, '.');
    loose.set(group, [...(loose.get(group) || []), k]);
  }
  for (const [group, list] of loose) {
    const more = list.length > 5 ? ` and ${list.length - 5} more` : '';
    const which = list.slice(0, 5).join(', ') + more;
    say('texts of the app', `no page describes ${which}. Write about it and add "${group}" to "texts" of the page`);
  }
  for (const claim of claims) {
    if (!keys.some((k) => covers(claim, k))) say('manual', `the app has no text that starts with ${claim}`);
  }
}

function checkFiles() {
  const followed = new Set([...slugs.flatMap((s) => pages[s].code.flatMap(filesOf)), ...apart['apart-code']]);
  for (const f of sourceFiles) {
    if (!followed.has('src/' + f)) {
      say('src/' + f, 'no page follows this file. Add it to "code" of the page that describes it');
    }
  }
  for (const f of apart['apart-code']) if (!exists(f)) say('manual/index.txt', `there is no file ${f}`);
}

function checkButtons() {
  const everything = slugs.map((s) => built[s].text).join(' ');
  for (const [, key] of pageHtml.matchAll(/<button[^>]*?data-t="([\w.]+)"/g)) {
    if (apart['apart-buttons'].includes(key) || shown.has(key) || everything.includes(tr(key))) continue;
    say('src/page.html', `the button "${tr(key)}" (${key}) is not in any page`);
  }
}

/** Commands, options and exit codes, the language of the rules, and what the browser keeps. */
function checkOptions() {
  const ask = (slug, what, names) => {
    const html = htmlOf(slug).replace(/<pre>[^]*?<\/pre>/g, '');
    const codes = [...html.matchAll(/<code>([^<]*)<\/code>/g)].map((m) => ` ${unesc(m[1])} `);
    for (const name of new Set(names)) {
      if (!codes.some((c) => c.includes(` ${name} `))) say(slug + '.md', `the ${what} ${name} is missing`);
    }
  };
  const all = (text, re) => [...text.matchAll(re)].map((m) => m[1] || m[2]);
  ask('command-line', 'command', all(HELP, /packettriage\.js (\w+)/g));
  ask('command-line', 'option', all(HELP, /(--[a-z][a-z-]+)/g));
  ask('command-line', 'exit code', all(HELP, /^ {2}(\d) {2}| {5}(\d) {2}/gm));
  ask('rules', 'field or comparison', [...Engine.RFIELDS, ...Engine.ROPS]);
  const kept = sourceFiles.flatMap((f) => all(read('src/' + f), /Item\(\s*'(pt\.\w+)'/g));
  ask('privacy', 'key of the browser', kept);
}

function checkReviewed() {
  for (const slug of slugs) {
    const now = fingerprint(slug);
    const before = reviewed[slug] || {};
    const changed = [...new Set([...Object.keys(now), ...Object.keys(before)])].filter((k) => now[k] !== before[k]);
    if (!changed.length) continue;
    const names = changed.map((x) => (x === 'texts' ? `the texts ${pages[slug].texts.join(' ')}` : x)).join(', ');
    const why = reviewed[slug] ? `changed in the app: ${names}` : 'never reviewed';
    const then = `Read the page, fix what is not true any more, then: node tools/manual.js --reviewed ${slug}`;
    say(slug + '.md', `${why}. ${then}`);
  }
}

function check() {
  for (const l of links) {
    const wrong = wrongLink(l);
    if (wrong) say(l.page, wrong);
  }
  checkScreens();
  checkTexts();
  checkFiles();
  checkButtons();
  checkOptions();
  checkReviewed();
  const f = path.join(MANUAL, 'manual.json');
  if (!fs.existsSync(f) || fs.readFileSync(f, 'utf8') !== json) {
    say('manual/manual.json', 'is out of date. Run node tools/manual.js');
  }
}

function markReviewed(names) {
  const list = names[0] === 'all' ? slugs : names;
  if (!list.length || list.some((s) => !pages[s])) {
    console.error('Which page? ' + slugs.join(' '));
    process.exit(2);
  }
  for (const s of list) reviewed[s] = fingerprint(s);
  const ordered = Object.fromEntries(slugs.filter((s) => reviewed[s]).map((s) => [s, reviewed[s]]));
  fs.writeFileSync(REVIEWED, JSON.stringify(ordered, null, 1) + '\n');
  console.log(`Reviewed: ${list.length} page${list.length > 1 ? 's' : ''}`);
}

const [mode, ...rest] = process.argv.slice(2);
if (mode === '--reviewed') markReviewed(rest);
else {
  if (mode === '--check') check();
  else fs.writeFileSync(path.join(MANUAL, 'manual.json'), json);
  if (problems.size) {
    console.error([...problems].map((x) => '  ' + x).join('\n'));
    console.error(`\nThe manual needs ${problems.size} fix${problems.size > 1 ? 'es' : ''}.`);
    process.exit(1);
  }
  console.log(`Manual: ${slugs.length} pages, ${keys.length} texts of the app covered. OK`);
}
