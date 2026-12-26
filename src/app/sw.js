/* Keeps the page for use without internet, when PacketTriage is hosted. It only fetches the page itself, from its own address,
   and never sees a capture: there is no message channel between the page and this file. */
const CACHE = 'packettriage-/*BUILD*/';
const KEEP = [/*KEEP*/];
addEventListener('install', (e) =>
  e.waitUntil(
    caches
      .open(CACHE)
      .then((c) => c.addAll(KEEP))
      .then(() => skipWaiting()),
  ),
);
addEventListener('activate', (e) =>
  e.waitUntil(
    caches
      .keys()
      .then((L) =>
        Promise.all(L.filter((k) => k.startsWith('packettriage-') && k !== CACHE).map((k) => caches.delete(k))),
      )
      .then(() => clients.claim()),
  ),
);
addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (
    e.request.method !== 'GET' ||
    u.origin !== location.origin ||
    ['vt/', 'ai/'].some((p) => u.pathname.startsWith(new URL(p, location.href).pathname))
  ) {
    return;
  }
  u.search = '';
  u.hash = '';
  const page = e.request.mode === 'navigate';
  if (!page && !KEEP.some((k) => new URL(k, location.href).href === u.href)) return;
  // the network first, so that a new version is used as soon as it is out; the copy when there is no answer
  e.respondWith(
    (async () => {
      const c = await caches.open(CACHE);
      const stop = new AbortController();
      const t = setTimeout(() => stop.abort(), 6000);
      const kept = () =>
        c.match(u.href).then((r) => r || (page ? c.match(new URL('./', location.href).href) : undefined));
      try {
        const r = await fetch(e.request.url, { signal: stop.signal, credentials: 'same-origin' });
        if (r.ok && r.type === 'basic') {
          clearTimeout(t);
          await c.put(u.href, r.clone());
          return r;
        }
        return r.status >= 500 ? (await kept()) || r : r;
      } catch (x) {
        const r = await kept();
        if (r) return r;
        throw x;
      } finally {
        clearTimeout(t);
      }
    })(),
  );
});
