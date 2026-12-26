/* Finds texts that nobody shows, and codes that the source asks for and that have no text.
     node tools/texts.js
   A code can be built from pieces, as in tr('va.' + k). So a text counts as used when its whole code is in the source, or when the source
   has a piece that it starts with, such as 'va.', next to something that is added to it. */
const fs = require('fs');
const path = require('path');
const { I18N, PARTS } = require('../tests/load.js');

const SRC = path.join(__dirname, '..', 'src');
const TABLES = new Set([...PARTS.texts, ...PARTS.page_texts].filter((f) => f !== 'i18n.js'));
const files = fs.readdirSync(SRC).filter((f) => /\.(js|html)$/.test(f) && !TABLES.has(f) && f !== 'world.js');
const source = files.map((f) => fs.readFileSync(path.join(SRC, f), 'utf8')).join('\n');

const whole = new Set([...source.matchAll(/[\w$]+(?:\.[\w$-]+)+|[\w$-]+/g)].map((m) => m[0]));
const starts = new Set();
for (const [, a, b, c] of source.matchAll(
  /'([\w-]+\.[\w.-]*)'\s*\+|`([\w-]+\.[\w.-]*)\$\{|'([\w-]+\.[\w.-]*)',?\s*\?/g,
)) {
  starts.add(a || b || c);
}
// the explanation of a line has the code of the line and a d at the end
const about = (k) => /^(pf|sc|cf)\.\w+d$/.test(k) && (whole.has(k.slice(0, -1)) || built(k.slice(0, -1)));
const built = (k) => [...starts].some((s) => k.startsWith(s) && k !== s);

const unused = Object.keys(I18N.D).filter((k) => !whole.has(k) && !built(k) && !about(k));
for (const k of unused) console.error(`nobody shows the text ${k}: ${I18N.D[k][0].slice(0, 80)}`);
const asked = [...source.matchAll(/\btrh?\(\s*'([\w.-]+)'\s*[,)]/g), ...source.matchAll(/data-t="([\w.-]+)"/g)].map(
  (m) => m[1],
);
const missing = [...new Set(asked)].filter((k) => !I18N.D[k]);
for (const k of missing) console.error(`no text for ${k}`);
console.log(`texts: ${Object.keys(I18N.D).length}, ${unused.length} that nobody shows, ${missing.length} missing`);
process.exit(unused.length || missing.length ? 1 : 0);
