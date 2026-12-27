/* ---------- an incident, explained ----------
     episodesOf() puts the signs of one host together. This says what the story asks for and what the capture has of it, how sure the order is,
     which machines took part, and what to check first. It chooses no story and changes neither the confidence nor the priority. */
const CALLS = ['beacon', 'far-calls', 'cert-out', 'raw-ip', 'dns-tun', 'icmp-tun', 'isn-text', 'rev-shell'];
const RUNS = ['win-svc', 'win-task', 'wmi-exec', 'winrm-ps'];
const SENDS = ['exfil', 'odd-up'];
const ledTo = (e) => /^(cred|move|entry|c2)$/.test(e.k);
// what each story is made of: [part, 1 when there is no story without it, its signs]
const NEED = {
  wipe: [
    ['access', 1, ledTo],
    ['bulk', 1, ['smb-ransom', 'smb-mass-write']],
    ['call', 0, CALLS],
    ['sent', 0, SENDS],
  ],
  web: [
    ['hit', 1, ['web-hit']],
    ['back', 1, BACK],
    ['probe', 0, ['web-scan', 'web-brute']],
    ['spread', 0, ['scan-host', 'scan-port', 'lateral', 'smb-admin']],
    ['sent', 0, SENDS],
  ],
  take: [
    ['collect', 1, ['stage-out']],
    ['sent', 1, SENDS],
    ['access', 1, (e) => ledTo(e) || e.k === 'recon'],
    ['call', 0, CALLS],
  ],
  login: [
    ['won', 1, ['login-won']],
    ['use', 1, MOVE],
    ['guess', 0, GUESS],
    ['run', 0, RUNS],
    ['sent', 0, SENDS],
  ],
  steps: [
    ['many', 1, () => true],
    ['won', 0, ['login-won']],
    ['run', 0, RUNS],
    ['sent', 0, SENDS],
    ['bulk', 0, ['smb-ransom', 'smb-mass-write']],
  ],
};
const HOSTS = 12;

// sc, self: the story and its host. use: its signs, in order. l: every sign of the host in the window. lim: what weakens it
function storyOf(sc, self, use, l, lim, x) {
  const { sigs, hosts } = x;
  const S = x.sigOf || (x.sigOf = new Map((sigs || []).map((s) => [s.id, s])));
  const names = x.nameOf || (x.nameOf = new Map(hosts.list.map((h) => [h.ip, h.nm])));
  const bad = lim.includes('time') || lim.includes('jump');
  // a part that is not there: the capture had what is needed to see it, only a part of it, or nothing
  const gone = (w) => {
    const a = w.map((i) => S.get(i)).filter((s) => s && s.state !== 'na');
    if (!a.length) return ['unknown'];
    const why = a.flatMap((s) => s.part || []);
    return why.length ? ['partly', [...new Map(why.map((r) => [r[0], r])).values()].slice(0, 2)] : ['missing'];
  };
  const needs = NEED[sc].map(([k, must, w]) => {
    const f = typeof w === 'function' ? w : (e) => w.includes(e.sig);
    const d = [...new Set((must ? use : l).filter(f).map((e) => e.d))];
    if (d.length) return { k, must, st: 'met', d };
    const [st, why = []] = gone(typeof w === 'function' ? [] : w);
    return { k, must, st, d, ...(why.length ? { why } : {}) };
  });
  // the order of two signs that follow each other. A clock that is not reliable orders nothing, and a conversation says when it started, not when the fact happened
  const files = (e) => new Set(e.f || []);
  const order = use.slice(1).map((b, i) => {
    const a = use[i];
    const p = [...files(a)];
    const q = [...files(b)];
    return bad
      ? 'clock'
      : p.length && q.length && !p.some((f) => q.includes(f))
        ? 'files'
        : a.kind === 'context' || b.kind === 'context'
          ? 'start'
          : b.on > a.last
            ? 'after'
            : 'during';
  });
  // a machine that was only scanned is counted, not listed
  const who = new Map();
  const every = new Set();
  const scan = use.every((e) => e.k === 'recon');
  use.forEach((e, i) => {
    const web = e.sig === 'web-hit';
    for (const ip of web ? e.from : e.to) {
      if (!isHost(ip) || ip === self) continue;
      every.add(ip);
      if (e.k === 'recon' && !scan) continue;
      const r = web ? 'src' : isPriv(ip) ? 'in' : 'out';
      const o = who.get(ip) || who.set(ip, { ip, r, nm: names.get(ip) || '', obs: [] }).get(ip);
      if (web) o.r = 'src';
      o.obs.push(i);
    }
  });
  const all = [...who.values()].sort(
    (a, b) =>
      (b.r === 'src') - (a.r === 'src') ||
      b.obs.length - a.obs.length ||
      (b.r === 'out') - (a.r === 'out') ||
      a.obs[0] - b.obs[0] ||
      (a.ip < b.ip ? -1 : 1),
  );
  // one check for each independent piece of evidence, the most serious first
  const seen = new Set();
  const first = [...use]
    .sort((a, b) => b.w - a.w || a.on - b.on || a.d - b.d)
    .filter((e) => !seen.has(e.g) && seen.add(e.g))
    .slice(0, 4)
    .map((e) => e.d);
  return {
    needs,
    order,
    hosts: all.slice(0, HOSTS),
    more: every.size - Math.min(all.length, HOSTS),
    first,
    few: new Set(use.map((e) => e.g)).size < 3 ? 1 : 0,
  };
}
