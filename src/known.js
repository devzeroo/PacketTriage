/* ---------- what the person knows about the network ----------
     One line for each thing: a word, an address or a network, and a name if you want. "#" starts a comment.
       network 200.10.20.0/24 Headquarters      public addresses that belong to the company: they count as inside
       scanner 10.0.0.9 Nessus                  a machine that does what an attacker also does, because somebody asked it to
     A finding that comes only from a declared tool, and is what that kind of tool does, becomes a note that says why. Nothing is hidden. */
const TOOL_ROLES = {
  scanner: 'scan-host scan-port scan-flag arp-scan web-scan web-attack web-brute brute agent-odd far-calls peer-odd',
  backup: 'exfil odd-up stage-out smb-mass-write beacon far-calls peer-odd',
  monitor: 'scan-host scan-port arp-scan beacon far-calls agent-odd raw-ip peer-odd',
  admin: 'smb-admin admin-new lateral wmi-exec win-svc win-task peer-odd',
};
const ROLE_DOES = Object.fromEntries(Object.entries(TOOL_ROLES).map(([k, l]) => [k, new Set(l.split(' '))]));
const ROLE_WORDS = {
  network: 'network',
  net: 'network',
  rede: 'network',
  red: 'network',
  scanner: 'scanner',
  escáner: 'scanner',
  escaner: 'scanner',
  backup: 'backup',
  respaldo: 'backup',
  monitor: 'monitor',
  monitoring: 'monitor',
  monitoramento: 'monitor',
  monitoreo: 'monitor',
  admin: 'admin',
  administration: 'admin',
};
const KNOWN_MAX = 2000;

// text -> {nets, tools, bad}. A line that is not understood goes to bad, with its number, and the others still count
function readKnown(text) {
  const out = { nets: [], tools: [], bad: [] };
  const lines = String(text || '')
    .replace(/^\ufeff/, '')
    .split(/\r?\n/);
  lines.forEach((line, i) => {
    const [word, place, ...rest] = line
      .replace(/#.*/, '')
      .trim()
      .split(/[\s,;]+/);
    if (!word) return;
    const role = ROLE_WORDS[word.toLowerCase()];
    const net = role && place ? cidrOf(place) : null;
    if (!net || out.nets.length + out.tools.length >= KNOWN_MAX) {
      out.bad.push({ line: i + 1, text: line.trim().slice(0, 80) });
      return;
    }
    const x = { v: place, net, name: rest.join(' ').slice(0, 80) };
    if (role === 'network') out.nets.push(x);
    else out.tools.push({ ...x, role });
  });
  return out;
}
/* Whether an address is inside is asked all over the engine, so the networks of the person stay here. analyze() sets them from the capture
     it receives, and the page sets the same ones for what it computes after the analysis. */
let home = null;
const seenHome = new Map();
function setHome(known) {
  home = known && known.nets.length ? known.nets : null;
  seenHome.clear();
}
function isHome(ip) {
  if (!home) return false;
  let v = seenHome.get(ip);
  if (v === undefined) {
    v = home.some((n) => inNet(ip, n.net));
    if (seenHome.size < 100000) seenHome.set(ip, v);
  }
  return v;
}

// the tool that explains a finding. all: every conversation comes from it; a backup may also be who receives. Otherwise only part of the finding is explained
function toolOf(d, C, tools) {
  if (!d.convs.size) return null;
  const cs = [...d.convs].map((i) => C[i]);
  for (const t of tools) {
    if (!ROLE_DOES[t.role].has(d.sig)) continue;
    const from = (ip) => inNet(ip, t.net);
    const mine = cs.filter((c) => from(c.a) || (t.role === 'backup' && from(c.b)));
    if (mine.length) return { tool: t, all: mine.length === cs.length, ip: from(mine[0].a) ? mine[0].a : mine[0].b };
  }
  return null;
}
function explainKnown(D, C, known) {
  if (!known.tools.length) return;
  for (const d of D) {
    const x = toolOf(d, C, known.tools);
    if (!x) continue;
    d.known = { role: x.tool.role, name: x.tool.name, ip: x.ip, all: x.all };
    if (x.all) d.sev = 'info';
  }
}
const knownWhy = (d) => [
  d.known.all ? 'kn.all' : 'kn.some',
  { ip: d.known.ip, role: { k: 'kn.r.' + d.known.role }, nm: d.known.name },
];
