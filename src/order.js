/* ---------- where to start ----------
     One order for the whole app: the card at the top, the list of cases, the reports, the command line and the text for the AI all use it.
     1. an incident with strong signs, 2. the first cause of what is broken, 3. what is broken on its own, 4. an incident with weaker signs,
     5. the first cause of what needs attention, 6. what needs attention on its own. A note never starts anything. */
function startsOf(R) {
  const D = R.D;
  const first = (ids) => ids.find((i) => D[i].sev !== 'info') ?? ids[0];
  const incidents = R.incidents ? R.incidents.list : [];
  const trees = R.rca ? R.rca.trees : [];
  const taken = new Set();
  const starts = [];
  const add = (start, ids) => {
    if (ids.every((i) => taken.has(i))) return;
    for (const i of ids) taken.add(i);
    starts.push({ ...start, ids });
  };
  const incidentIds = (e) => [
    ...new Set([
      ...e.obs.map((o) => o.d),
      ...D.filter((d) => d.sig === 'host-risk' && d.sub === e.ip).map((d) => d.id),
    ]),
  ];
  const incidentsOf = (high) => {
    for (const e of incidents) {
      if (!!e.high === high) add({ k: 'incident', i: e.id, d: first(e.obs.map((o) => o.d)) }, incidentIds(e));
    }
  };
  const treesOf = (sev) => {
    trees.forEach((t, i) => {
      if (t.ids.some((x) => D[x].sev === sev)) add({ k: 'cause', i, d: first(t.ids) }, t.ids);
    });
  };
  const aloneOf = (sev) => {
    for (const d of D) if (d.sev === sev) add({ k: 'case', d: d.id }, [d.id]);
  };
  incidentsOf(true);
  treesOf('crit');
  aloneOf('crit');
  incidentsOf(false);
  treesOf('warn');
  aloneOf('warn');
  return starts;
}
// the group of a finding in the list. A security sign has a group of its own, whatever its severity
const groupOf = (d) => (d.sev === 'info' ? 'info' : SIG[d.sig].step === 6 ? 'sec' : d.sev);
// Security comes first when there is an incident with strong signs, and before what only needs attention when a sign of it is severe
function groupsOf(R, starts) {
  const strong = starts.some((s) => s.k === 'incident' && R.incidents.list[s.i].high);
  const severe = R.D.some((d) => groupOf(d) === 'sec' && d.sev === 'crit');
  return strong
    ? ['sec', 'crit', 'warn', 'info']
    : severe
      ? ['crit', 'sec', 'warn', 'info']
      : ['crit', 'warn', 'sec', 'info'];
}
// starts: where to start, the most important first. groups: the groups of the list. order: the number of every finding, in that same order. rank: the place of each finding, from 1
function priority(R) {
  const starts = startsOf(R);
  const groups = groupsOf(R, starts);
  const at = new Map();
  for (const s of starts) for (const i of s.ids) if (!at.has(i)) at.set(i, at.size);
  const place = (d) => (at.has(d.id) ? at.get(d.id) : at.size + d.id);
  const order = [...R.D]
    .sort((a, b) => groups.indexOf(groupOf(a)) - groups.indexOf(groupOf(b)) || place(a) - place(b))
    .map((d) => d.id);
  const rank = [];
  order.forEach((id, i) => {
    rank[id] = i + 1;
  });
  return { starts: starts.map(({ k, i, d }) => ({ k, ...(i === undefined ? {} : { i }), d })), groups, order, rank };
}
