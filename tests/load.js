// Loads the engine in Node exactly as the page does: the same files, in the order of src/parts.json.
const fs = require('fs');
const path = require('path');
const SRC = path.join(__dirname, '..', 'src');
const PARTS = JSON.parse(fs.readFileSync(path.join(SRC, 'parts.json'), 'utf8'));

const read = (f) => fs.readFileSync(path.join(SRC, f), 'utf8');

// edit: changes the text of a file before it runs, as tools/limits.js does
function make(edit = (f, t) => t) {
  const join = (files) => files.map((f) => edit(f, read(f)).trimEnd() + '\n').join('');
  const engine = `const Engine=(()=>{\n${join(PARTS.engine)}return {${PARTS.engine_gives}};\n})();\n`;
  const code = join([...PARTS.texts, ...PARTS.page_texts, 'hash.js']) + engine + join(['job.js', 'world.js']);
  const api = new Function(code + 'return {I18N,LEARN,tr,Hash,Engine,Job,WORLD};')();
  for (const l of ['en', 'pt', 'es']) api.I18N.load(l, read('catalog/' + l + '.txt'));
  return api;
}

const api = make();
const open = async (f) => api.Engine.analyze(await api.Engine.decode(new Uint8Array(fs.readFileSync(f))));

// a file of the page that stands alone, such as report.js, with what it needs from outside
const part = (f, name, needs = {}) =>
  new Function(...Object.keys(needs), read(f) + `\nreturn ${name};`)(...Object.values(needs));

module.exports = { ...api, make, open, part, read, PARTS };
