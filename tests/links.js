// Every link between the documents opens something: the file exists, and so does the title that it points to.
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');
const list = (d) =>
  fs
    .readdirSync(path.join(root, d))
    .filter((f) => f.endsWith('.md'))
    .map((f) => path.join(d, f));
const docs = [...list('.'), ...list('docs'), ...list('docs/releases'), ...list('library')];
const slug = (h) =>
  h
    .toLowerCase()
    .replace(/[^\p{L}\p{N}_\- ]/gu, '')
    .replace(/ /g, '-');
const titles = new Map();
const words = (f) => fs.readFileSync(path.join(root, f), 'utf8').replace(/```[^]*?```/g, '');
const anchors = (f) => {
  if (!titles.has(f)) {
    titles.set(
      f,
      new Set([
        ...[...words(f).matchAll(/^#{1,6} (.+)$/gm)].map((m) => slug(m[1])),
        ...[...words(f).matchAll(/ id="([^"]+)"/g)].map((m) => m[1]),
      ]),
    );
  }
  return titles.get(f);
};
let bad = 0;
let n = 0;
for (const f of docs) {
  const text = words(f);
  for (const [, a, b] of text.matchAll(/\]\(([^)\s]+)\)|(?:href|src)="([^"]+)"/g)) {
    const to = a || b;
    if (/^(https?:|mailto:)/.test(to)) continue;
    n++;
    const [p, h] = to.replace(/\?raw=true/, '').split('#');
    const file = p ? path.normalize(path.join(path.dirname(f), p)) : f;
    const there = fs.existsSync(path.join(root, file));
    if (!there || (h && file.endsWith('.md') && !anchors(file).has(h))) {
      bad++;
      console.error(`${f}: ${to} opens nothing`);
    }
  }
}
console.log(`links: ${n - bad} of ${n} open`);
process.exit(bad ? 1 : 0);
