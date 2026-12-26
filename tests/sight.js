// What the capture let the app verify, machine by machine, against captures made for it.
//   node tests/sight.js
const path = require('path');
const { Engine, open, tr } = require('./load.js');
const { line, cap } = require('./content-case.js');
let bad = 0;
const ok = (x, t) => {
  if (!x) {
    bad++;
    console.log('FAILED ' + t);
  }
};
const talks = (n, client = '10.0.0.5', port = 80, gap = 0.1) => {
  const L = [];
  for (let i = 0; i < n; i++) {
    const c = line(client, '93.184.216.34', port, i, { to: L }).open();
    c.t += i * gap;
    c.put(0, 24, 'GET /' + i + ' HTTP/1.1\r\nHost: app.test\r\n\r\n');
    c.t += 0.02;
    c.put(1, 24, 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok');
    c.close();
  }
  return L;
};
const of = async (L, ip) => {
  const R = await Engine.analyze(await Engine.decode(new Uint8Array(cap(L.sort((a, b) => a.t - b.t)))));
  const h = R.hosts.list.find((h) => h.ip === ip);
  return Object.fromEntries(h.sight.map((v) => [v[0], v]));
};
(async () => {
  const whole = await of(talks(10), '10.0.0.5');
  ok(
    whole.dir[1] === 'supported' && whole.start[1] === 'supported' && whole.content[1] === 'supported',
    'a whole capture: ' + JSON.stringify(whole),
  );
  ok(whole.names[1] === 'not_measured', 'no DNS of this machine');
  ok(whole.time[1] === 'limited', 'a second is not enough for what repeats');
  const both = [...talks(10), ...talks(10, '10.0.0.6').filter((p) => p.d.readUInt16BE(36) === 80)];
  const five = await of(both, '10.0.0.5');
  const six = await of(both, '10.0.0.6');
  ok(
    five.dir[1] === 'supported' && six.dir[1] === 'limited' && six.dir[3].n === 10,
    'in one file, one machine is seen whole and another by half: ' + JSON.stringify([five.dir, six.dir]),
  );
  const late = await of(
    talks(10).filter((p) => !(p.d[47] & 2)),
    '10.0.0.5',
  );
  ok(late.start[1] === 'not_measured' && late.start[3].n === 10, 'connections that were already open');
  const company = await open(path.join(__dirname, '../examples/company-incident.pcap'));
  const out = company.hosts.list.find((h) => h.ip === '203.0.113.120').sight;
  ok(
    ['names', 'lan'].every((k) => out.find((v) => v[0] === k)[1] === 'not_applicable'),
    'names and local network are not asked of an outside server',
  );
  ok((await of(talks(20, '10.0.0.5', 80, 40), '10.0.0.5')).time[1] === 'supported', 'more than ten minutes');
  for (const v of Object.values(whole)) ok(tr(v[2], v[3]) !== v[2], 'every reason has a text: ' + v[2]);
  console.log(bad ? bad + ' failed' : 'What could be verified by machine: ok');
  process.exit(bad ? 1 : 0);
})();
