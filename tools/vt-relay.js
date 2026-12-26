#!/usr/bin/env node
/* Hands questions about addresses, domains and file hashes to VirusTotal, which does not answer pages directly. No dependencies, Node.js 18 or newer.
     node tools/vt-relay.js [folder] [port]     serves the folder of python3 build.py --app (dist) at http://localhost:8787, with the lookup working
     const relay=require('./vt-relay.js')       in the server of a hosted copy: relay(req,res,path), with what comes after vt/api/
   There is one address, vt/api/ask. The key and the question come in the headers x-apikey and x-ask, because servers and hosting companies keep
   a record of the addresses. It only reads, only four kinds of question: quotas, ip_addresses/<address>, domains/<name> and files/<SHA-256>. It writes nothing down. */
const VT = 'https://www.virustotal.com/api/v3/';
const net = require('net');
const NAME = /^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
const num = (v) => (Number.isFinite(+v) ? Math.max(0, Math.trunc(+v)) : 0);
// the answer reduced to what the app shows
function verdict(j) {
  const a = j && j.data && j.data.attributes;
  const s = a && a.last_analysis_stats;
  if (!s) return { none: true };
  const mal = num(s.malicious);
  const sus = num(s.suspicious);
  return {
    mal,
    sus,
    all: mal + sus + num(s.harmless) + num(s.undetected),
    at: num(a.last_analysis_date),
    who: Object.values(a.last_analysis_results || {})
      .filter((x) => x && /^(malicious|suspicious)$/.test(x.category))
      .slice(0, 8)
      .map((x) => (x.engine_name + ': ' + (x.result || x.category)).slice(0, 80)),
  };
}
function quotas(j) {
  const d = (j && j.data) || {};
  const one = (k) => {
    const q = d[k] || {};
    const L = [q.user, q.group].filter((x) => x && x.allowed > 0).sort((a, b) => a.allowed - b.allowed);
    return L[0] || {};
  };
  const h = one('api_requests_hourly');
  const y = one('api_requests_daily');
  return { hour: num(h.allowed), day: num(y.allowed), used: num(y.used) };
}
async function relay(req, res, path, base = VT) {
  const say = (c, o) => {
    res.writeHead(c, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(JSON.stringify(o));
  };
  if (path !== 'ask') return say(404, { error: 'path' });
  if (req.method !== 'POST') return say(405, { error: 'method' });
  req.resume();
  const from = req.headers['sec-fetch-site'];
  if (from && from !== 'same-origin') return say(403, { error: 'origin' }); // only the page beside it
  const key = String(req.headers['x-apikey'] || '');
  if (!/^[0-9a-f]{64}$/.test(key)) return say(401, { error: 'key' });
  let p;
  const ask = String(req.headers['x-ask'] || '');
  try {
    p = decodeURIComponent(ask).split('/');
  } catch {
    return say(400, { error: 'address' });
  }
  const url =
    ask === 'quotas'
      ? 'users/' + key + '/overall_quotas'
      : p.length === 2 &&
          ((p[0] === 'ip_addresses' && net.isIP(p[1])) ||
            (p[0] === 'domains' && NAME.test(p[1])) ||
            (p[0] === 'files' && /^[0-9a-f]{64}$/.test(p[1])))
        ? p[0] + '/' + encodeURIComponent(p[1])
        : '';
  if (!url) return say(400, { error: 'address' });
  try {
    const r = await fetch(base + url, {
      headers: { 'x-apikey': key, accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(20000),
    });
    if ((r.status === 404 || r.status === 400) && ask !== 'quotas') return say(200, { none: true });
    if (!r.ok) return say(r.status >= 400 && r.status < 600 ? r.status : 502, { error: 'virustotal' });
    const j = await r.json();
    say(200, ask === 'quotas' ? quotas(j) : verdict(j));
  } catch {
    if (!res.headersSent) say(502, { error: 'virustotal' });
  }
}
module.exports = relay;
if (require.main === module) {
  const http = require('http');
  const fs = require('fs');
  const pt = require('path');
  const root = pt.resolve(process.argv[2] || pt.join(__dirname, '..', 'dist'));
  const port = +process.argv[3] || 8787;
  const T = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript',
    '.png': 'image/png',
    '.webmanifest': 'application/manifest+json',
    '.json': 'application/json',
  };
  http
    .createServer((q, r) => {
      const u = q.url.split('?')[0];
      const m = /^\/vt\/api\/(.+)$/.exec(u);
      if (!/^(localhost|127\.0\.0\.1)(:\d+)?$/.test(q.headers.host || '')) {
        r.writeHead(403);
        return r.end();
      }
      if (m) return relay(q, r, m[1], process.env.VT_BASE || VT);
      let f;
      try {
        f = pt.join(root, decodeURIComponent(u));
      } catch {
        r.writeHead(400);
        return r.end();
      }
      if (f.endsWith(pt.sep) || u.endsWith('/')) f = pt.join(f, 'index.html');
      if (!f.startsWith(root + pt.sep) || !fs.existsSync(f) || !fs.statSync(f).isFile()) {
        r.writeHead(404);
        return r.end('Not found');
      }
      r.writeHead(200, {
        'Content-Type': T[pt.extname(f)] || 'application/octet-stream',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Cache-Control': 'no-cache',
      });
      fs.createReadStream(f).pipe(r);
    })
    .listen(port, '127.0.0.1', () => console.log('PacketTriage: http://localhost:' + port + '/   (Ctrl+C to stop)'));
}
