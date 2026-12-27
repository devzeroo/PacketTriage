/* The files of a group share their names, because the build puts them inside one function (src/parts.json).
   So the linter tells each file which names come from the others, and a name that nobody defines, or that two files define, is an error. */
import fs from 'node:fs';
import path from 'node:path';
import { Linter } from 'eslint';
import globals from 'globals';

const root = import.meta.dirname;
const parts = JSON.parse(fs.readFileSync(path.join(root, 'src', 'parts.json'), 'utf8'));
const language = { ecmaVersion: 2025, sourceType: 'script' };

/** What a file defines at its top level, and what it uses and does not define. */
function names(file) {
  const defines = new Map();
  const uses = new Map();
  const collect = {
    create: ({ sourceCode }) => ({
      Program(node) {
        const scope = sourceCode.getScope(node);
        for (const v of scope.variables) {
          const d = v.defs[0];
          if (d)
            defines.set(v.name, {
              line: d.name.loc.start.line,
              constant: d.parent?.kind === 'const' || d.type === 'FunctionName',
            });
        }
        for (const r of scope.through) {
          const u =
            uses.get(r.identifier.name) || uses.set(r.identifier.name, { writes: false }).get(r.identifier.name);
          u.writes ||= r.isWrite();
        }
      },
    }),
  };
  const text = fs.readFileSync(path.join(root, 'src', file), 'utf8');
  const config = [
    { languageOptions: language, plugins: { x: { rules: { collect } } }, rules: { 'x/collect': 'error' } },
  ];
  const [failed] = new Linter().verify(text, config);
  if (failed) throw new Error(`src/${file}:${failed.line} ${failed.message}`);
  return { file, defines, uses };
}

const texts = [...parts.texts, ...parts.page_texts].map(names);
const engine = parts.engine.map(names);
const page = [...parts.page, 'cli.js'].map(names);
const alone = ['hash.js', 'job.js'].map(names);

/** Rules between files, reported in the file that has to change. */
const shared = {
  create(context) {
    const me = path.basename(context.filename);
    const group = [texts, engine, page].find((g) => g.some((f) => f.file === me)) || [];
    const mine = group.find((f) => f.file === me);
    const others = group.filter((f) => f !== mine && !(me === 'cli.js' || f.file === 'cli.js'));
    return {
      Program(node) {
        if (!mine) return;
        for (const [name, { line }] of mine.defines) {
          const twice = others.find((f) => f.defines.has(name));
          if (twice) context.report({ loc: { line, column: 0 }, message: `${name} is defined in ${twice.file} too` });
          const v = context.sourceCode.getScope(node).variables.find((x) => x.name === name);
          const here = v.references.some((r) => r.isRead());
          const there = [...texts, ...engine, ...page, ...alone].some((f) => f !== mine && f.uses.has(name));
          const out = group === engine && parts.engine_gives.includes(name);
          if (!here && !there && !out) context.report({ loc: { line, column: 0 }, message: `nobody uses ${name}` });
        }
        for (const [name, { writes }] of mine.uses)
          if (writes && others.some((f) => f.defines.get(name)?.constant))
            context.report({
              loc: { line: 1, column: 0 },
              message: `${name} is a constant of another file, and is changed here`,
            });
      },
    };
  },
};

/** How long a function is, without the functions inside it: a group of small functions that share a state is not one long function. */
const length = {
  meta: { schema: [{ type: 'object', properties: { max: { type: 'integer' } } }] },
  create(context) {
    const { max } = context.options[0];
    const open = [];
    const enter = () => open.push(0);
    const leave = (node) => {
      const lines = node.loc.end.line - node.loc.start.line + 1;
      const own = lines - open.pop();
      if (open.length) open[open.length - 1] += lines > 3 ? lines : 0;
      if (own <= max) return;
      const name = node.id?.name || node.parent.id?.name || node.parent.key?.name || 'a function';
      context.report({ loc: node.loc.start, message: `${name} has ${own} lines of its own, and the limit is ${max}` });
    };
    return {
      'FunctionDeclaration, FunctionExpression, ArrowFunctionExpression': enter,
      'ArrowFunctionExpression:exit': leave,
      'FunctionDeclaration:exit': leave,
      'FunctionExpression:exit': leave,
    };
  },
};

const from = (group) => Object.fromEntries(group.flatMap((f) => [...f.defines.keys()].map((n) => [n, 'writable'])));
const packaged = { I18N: 'readonly', tr: 'readonly', LEARN: 'readonly', Hash: 'readonly' };

const rules = {
  'no-undef': 'error',
  'no-unused-vars': ['error', { args: 'none', caughtErrors: 'none', vars: 'local', ignoreRestSiblings: true }],
  'no-dupe-keys': 'error',
  'no-dupe-args': 'error',
  'no-dupe-else-if': 'error',
  'no-duplicate-case': 'error',
  'no-unreachable': 'error',
  'no-const-assign': 'error',
  'no-func-assign': 'error',
  'no-self-assign': 'error',
  'no-redeclare': ['error', { builtinGlobals: false }],
  'no-unsafe-negation': 'error',
  'no-unsafe-finally': 'error',
  'no-sparse-arrays': 'error',
  'no-loss-of-precision': 'error',
  'no-eval': 'error',
  'no-implied-eval': 'error',
  'no-new-func': 'error',
  'no-var': 'error',
  'no-unused-expressions': ['error', { allowShortCircuit: false, allowTernary: false }],
  'no-sequences': ['error', { allowInParentheses: true }],
  'one-var': ['error', 'never'],
  'object-shorthand': 'error',
  curly: ['error', 'multi-line'],
  eqeqeq: ['error', 'always', { null: 'ignore' }],
  'use-isnan': 'error',
  'valid-typeof': 'error',
};
const list = (group) => group.map((f) => 'src/' + f.file);

export default [
  { ignores: ['dist/**', 'release/**', 'src/world.js', 'tests/captures/**', 'tests/near/**'] },
  { files: ['**/*.js'], plugins: { packettriage: { rules: { shared, length } } }, languageOptions: language, rules },
  {
    files: ['src/**/*.js'],
    rules: { 'packettriage/shared': 'error', 'packettriage/length': ['error', { max: 200 }] },
  },
  { files: list(texts), languageOptions: { globals: { ...from(texts), document: 'readonly' } } },
  {
    files: list(engine),
    languageOptions: { globals: { ...globals['shared-node-browser'], ...packaged, ...from(engine) } },
  },
  {
    files: list(alone),
    languageOptions: { globals: { ...globals.browser, ...packaged, Engine: 'readonly', process: 'readonly' } },
  },
  {
    files: list(page),
    languageOptions: {
      globals: {
        ...globals.browser,
        ...packaged,
        ...from(page.filter((f) => f.file !== 'cli.js')),
        Engine: 'readonly',
        Job: 'readonly',
        WORLD: 'readonly',
        PCAPS: 'readonly',
        GEODB: 'readonly',
        DEMO: 'readonly',
        OUI: 'readonly',
        CODES: 'readonly',
        aiDemo: 'readonly',
      },
    },
  },
  { files: ['src/cli.js'], languageOptions: { globals: { ...globals.node, ...packaged, VERSION: 'readonly' } } },
  { files: ['src/app/*.js'], languageOptions: { globals: globals.serviceworker } },
  {
    files: ['tests/*.js', 'dataset/*.js', 'tools/*.js'],
    languageOptions: { globals: { ...globals.node, ...globals.browser } },
  },
  { files: ['tools/ai-demo.js'], languageOptions: { globals: packaged }, rules: { 'no-unused-vars': 'off' } },
  { files: ['tests/load.js'], rules: { 'no-new-func': 'off' } },
];
