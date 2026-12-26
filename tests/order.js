// The one order of priority: every screen, report and command starts from the same place.
//   node tests/order.js   after tests/plant.py
const fs = require('fs');
const path = require('path');
const { Engine, open } = require('./load.js');
const here = (f) => path.join(__dirname, f);
let bad = 0;
const ok = (x, t) => {
  if (!x) {
    bad++;
    console.log('FAILED ' + t);
  }
};
const sig = (R, i) => R.D[i].sig;
(async () => {
  const company = await open(here('../examples/company-incident.pcap'));
  const P = company.priority;
  const first = company.incidents.list[0];
  ok(first.high && P.starts[0].k === 'incident', 'a strong incident comes before common faults');
  ok(
    P.groups[0] === 'sec' && sig(company, P.order[0]) === sig(company, first.obs[0].d),
    'the list starts with the first sign of that incident',
  );
  ok(
    first.obs.every((o, i) => P.order[i] === o.d),
    'the signs of the incident come together, in the order they happened',
  );
  ok(
    P.starts[1].k === 'cause' && company.rca.trees[P.starts[1].i].root === P.starts[1].d,
    'then the first cause of what is broken',
  );
  const office = await open(here('../examples/office-incident.pcap'));
  ok(
    office.priority.groups[0] === 'crit' && office.priority.starts.every((s) => s.k !== 'incident'),
    'without an incident, what is broken comes first',
  );
  // for every planted capture: nothing is missing or repeated, notes come last, and a note never starts anything
  for (const f of fs.readdirSync(here('captures')).filter((f) => f.endsWith('.pcap'))) {
    const R = await open(here('captures/' + f));
    const p = R.priority;
    const at = p.order.map((i) => p.groups.indexOf(Engine.groupOf(R.D[i])));
    ok(p.order.length === R.D.length && new Set(p.order).size === R.D.length, f + ': every finding once');
    ok(
      at.every((g, i) => !i || g >= at[i - 1]) && (!at.length || p.groups[3] === 'info'),
      f + ': the groups in order, notes last',
    );
    ok(
      p.starts.every((s) => R.D[s.d].sev !== 'info') && !!p.starts.length === R.D.some((d) => d.sev !== 'info'),
      f + ': a note never starts anything',
    );
    ok(
      p.rank.every((n, i) => p.order[n - 1] === i),
      f + ': the rank and the order agree',
    );
  }
  // a rule of the person enters the same order, and leaves it
  const { rules } = Engine.readRules(
    JSON.stringify({
      rules: [{ name: 'Any TCP', severity: 'broken', when: { field: 'proto', value: 'TCP' }, count: { by: 'all' } }],
    }),
  );
  const n = office.D.length;
  Engine.runRules(office, rules);
  ok(office.D.length === n + 1 && office.priority.order.includes(n), 'a rule enters the order');
  Engine.runRules(office, []);
  ok(office.priority.order.length === n, 'and leaves it');
  console.log(bad ? bad + ' failed' : 'One order of priority: ok');
  process.exit(bad ? 1 : 0);
})();
