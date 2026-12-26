// What the person declares about the network: company networks and known tools.
//   node tests/known.js   after tests/plant.py
const fs = require('fs');
const path = require('path');
const { Engine, I18N } = require('./load.js');
const here = (f) => path.join(__dirname, f);
let bad = 0;
const ok = (x, t) => {
  if (!x) {
    bad++;
    console.log('FAILED ' + t);
  }
};
const read = async (f, known) => {
  const cap = await Engine.decode(new Uint8Array(fs.readFileSync(here(f))));
  cap.known = known;
  return Engine.analyze(cap);
};
const get = (R, s) => R.D.find((d) => d.sig === s);
(async () => {
  const k = Engine.readKnown(
    '# mine\nnetwork 200.10.20.0/24 Head office\nrede 2001:db8::/32\r\nescáner 10.0.0.9 Nessus # weekly\nprinter 10.0.0.1\nscanner\nbackup 10.0.0.300\n',
  );
  ok(
    k.nets.length === 2 &&
      k.nets[0].name === 'Head office' &&
      k.tools.length === 1 &&
      k.tools[0].role === 'scanner' &&
      k.tools[0].name === 'Nessus',
    'lines in three languages, with names and comments',
  );
  ok(
    k.bad.map((b) => b.line).join() === '5,6,7',
    'what is not understood is said by its line: ' + k.bad.map((b) => b.line),
  );

  const scan = 'captures/scan-host.pcap';
  const plain = await read(scan, '');
  const who = get(plain, 'scan-host').p.cl0;
  const known = await read(scan, 'scanner ' + who + ' Nessus');
  const d = get(known, 'scan-host');
  ok(get(plain, 'scan-host').sev === 'warn' && d.sev === 'info', 'the scan of the declared scanner is a note');
  ok(/You declared .* as a scanner \(Nessus\)/.test(Engine.txt(d).dn.at(-1)), 'and says why');
  ok(!known.risk.some((h) => h.s.some((s) => s.d === d.id)), 'and is no sign of attack');
  ok(
    known.notes.some((n) => n[0] === 'kn.note'),
    'the capture says that it was read with declarations',
  );
  ok(get(await read(scan, 'backup ' + who), 'scan-host').sev === 'warn', 'a backup does not scan');
  ok(get(await read(scan, 'scanner 192.0.2.1'), 'scan-host').sev === 'warn', 'another machine does not count');
  ok(
    get(await read(scan, 'scanner ' + who.replace(/\d+$/, '0/24')), 'scan-host').sev === 'info',
    'a network of scanners',
  );

  // a declared scanner that also calls home, moves inside and sends data out is still an incident
  const intr = '../examples/intrusion-exercise.pcap';
  const R = await read(intr, 'scanner 192.168.10.57');
  ok(
    R.incidents.list[0] && R.incidents.list[0].high === 1,
    'a tool that does what tools do not do is still an incident',
  );
  ok(get(R, 'scan-host').sev === 'info' && get(R, 'beacon').sev === 'warn', 'only what a scanner does became a note');
  // the server that receives a backup
  const up = await read('captures/exfil.pcap', '');
  const e = get(up, 'exfil');
  const to = up.C[[...e.convs][0]].b;
  const b = await read('captures/exfil.pcap', 'backup ' + to + ' Cloud backup');
  ok(get(b, 'exfil').sev === 'info', 'a backup may be who receives');
  // a network of the company with public addresses
  const n = await read('captures/exfil.pcap', 'network ' + to.replace(/\d+$/, '0/24'));
  ok(!get(n, 'exfil'), 'what goes to a network of the company does not leave it');
  ok(!n.hunt.ext.some((x) => x.ip === to), 'and it is not listed as an outside address');
  const again = await read('captures/exfil.pcap', '');
  ok(!!get(again, 'exfil'), 'without the declaration, it is as before');
  I18N.lang = 'pt';
  ok(/Você declarou/.test(Engine.txt(d).dn.at(-1)), 'in Portuguese');
  console.log(bad ? bad + ' failed' : 'Declared networks and tools: ok');
  process.exit(bad ? 1 : 0);
})();
