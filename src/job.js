/* Reads and analyzes a capture in a Web Worker, so the page keeps responding. No connection is made.
   A capture is far too large for one message: the columns of the packets change hands without a copy, and the rest comes back
   in pieces, each one freed as it goes. */
const Job = (() => {
  const STEP = 20000;
  const AHEAD = 4;

  // result -> messages. The result is consumed.
  function* pack(r) {
    const { P, C, ...rest } = r;
    const nC = C.length;
    rest.cap = { ...r.cap, pkts: null };
    yield { k: 'head', nC, rest };
    for (const m of Engine.sendPackets(P)) yield m;
    for (let o = 0; o < nC; o += STEP) {
      const a = C.slice(o, o + STEP);
      C.fill(null, o, o + a.length);
      yield { k: 'C', a, f: (o + a.length) / nC };
    }
  }
  function unpacker() {
    let r;
    let P = null;
    const C = [];
    return (m) => {
      if (m.k === 'head') r = m;
      else if (m.k === 'P') P = Engine.takePackets(P, m);
      else for (const c of m.a) C.push(c);
      if (!P || !Engine.allPackets(P) || C.length < r.nC) return null;
      r.rest.cap.pkts = P;
      return { ...r.rest, P, C };
    };
  }

  // stages: read (part of the file), run (packets analyzed), send (back to the page)
  async function run(src, say, opt) {
    const cap = await Engine.decode(src, (p) => say('read', p), false, opt || {});
    if (opt && opt.known !== undefined) cap.known = opt.known;
    say('run', 0, cap.pkts.length);
    const r = await Engine.analyze(cap, (p) => say('run', p, cap.pkts.length));
    r.graph = Engine.graph(r);
    return r;
  }

  // worker side
  function serve() {
    let go = null;
    const next = () => new Promise((r) => (go = r));
    let free = AHEAD;
    onmessage = async (e) => {
      if (e.data.files) {
        try {
          postMessage({ k: 'files', v: await files(e.data.files, (p) => postMessage({ k: 'say', p })) });
        } catch (x) {
          postMessage({ k: 'err', m: String((x && x.message) || x) });
        }
        return;
      }
      if (e.data.search) {
        try {
          postMessage({ k: 'found', v: await search(e.data.search, (p) => postMessage({ k: 'say', p })) });
        } catch (x) {
          postMessage({ k: 'err', m: String((x && x.message) || x) });
        }
        return;
      }
      if (e.data.strings) {
        try {
          postMessage({ k: 'strings', v: await strings(e.data.strings, (p) => postMessage({ k: 'say', p })) });
        } catch (x) {
          postMessage({ k: 'err', m: String((x && x.message) || x) });
        }
        return;
      }
      if (e.data.hash !== undefined) {
        try {
          postMessage({ k: 'sha', v: await Hash.file(e.data.hash, (p) => postMessage({ k: 'say', p })) });
        } catch (x) {
          postMessage({ k: 'err', m: String((x && x.message) || x) });
        }
        return;
      }
      if (e.data.table) {
        const t = Engine.readTable(e.data.table);
        postMessage({ k: 'table', t }, t ? [t.s.buffer, t.e.buffer, t.w.buffer] : []);
        return;
      }
      if (e.data.ack) {
        free++;
        if (go) {
          const g = go;
          go = null;
          g();
        }
        return;
      }
      try {
        const r = await run(e.data.src, (s, p, n) => postMessage({ k: 'say', s, p, n }), e.data.opt);
        for (const m of pack(r)) {
          if (!free) await next();
          free--;
          const { tr, ...x } = m;
          postMessage(x, tr || []);
        }
      } catch (x) {
        postMessage({ k: 'err', m: String((x && x.message) || x), p: x && x.p });
      }
    };
    postMessage({ k: 'up' });
  }

  // page side: {done: promise of the result, or of null when canceled; stop()}
  let url = '';
  const code = () =>
    (url =
      url ||
      URL.createObjectURL(
        new Blob(
          [['jU', 'jE', 'jJ'].map((i) => document.getElementById(i).textContent).join('\n') + '\nJob.serve();'],
          { type: 'text/javascript' },
        ),
      ));
  // SHA-256 of the file exactly as it was opened, in its own worker: {done: promise of the hash, or of null when canceled; stop()}
  const hash = (src, say) => ask({ hash: src }, 'sha', say, (p, over) => Hash.file(src, p, over));
  // the files that crossed (files.js): the list, or the content of the ones in want
  const files = (q, say) =>
    q.want ? Engine.takeFiles(q.src, q.opt, q.want, q.zip, say) : Engine.filesOf(q.src, q.opt, say);
  const start2 = (q, say) => ask({ files: q }, 'files', say, (p) => files(q, p));
  // a text in the content (search.js). It says how far it is, {p}, and what it found since the last time, {L, n}
  const search = (q, say) =>
    Engine.searchIn(
      q.src,
      q.opt,
      q.q,
      (p) => say({ p }),
      (L, n) => say({ L, n }),
    );
  const start3 = (q, say) => ask({ search: q }, 'found', say, (p) => search(q, p));
  // every text of the capture (strings.js)
  const strings = (q, say) => Engine.stringsIn(q.src, q.opt, say);
  const start4 = (q, say) => ask({ strings: q }, 'strings', say, (p) => strings(q, p));
  // one question to a worker. here: the same work in the page, when the browser refuses one
  function ask(q, k, say, inPage) {
    let w = null;
    let over = false;
    let end = null;
    const quit = () => {
      over = true;
      if (w) {
        w.terminate();
        w = null;
      }
    };
    const done = new Promise((ok, no) => {
      end = (v) => {
        quit();
        ok(v);
      };
      const here = () => {
        w = null;
        inPage(
          (p) => say && say(p),
          () => over,
        ).then(
          (v) => {
            if (!over) end(v);
          },
          (e) => {
            if (!over) {
              quit();
              no(e);
            }
          },
        );
      };
      try {
        w = new Worker(code());
        let up = false;
        w.onerror = (e) => {
          if (over) return;
          e.preventDefault();
          if (up) {
            quit();
            no(new Error('worker'));
          } else here();
        };
        w.onmessage = (e) => {
          const m = e.data;
          if (over) return;
          if (m.k === 'up') {
            up = true;
            w.postMessage(q);
          } else if (m.k === 'say') {
            if (say) {
              say(m.p);
            }
          } else if (m.k === k) end(m.v);
          else {
            quit();
            no(new Error(m.m));
          }
        };
      } catch {
        here();
      }
    });
    return {
      done,
      stop: () => {
        if (!over) end(null);
      },
    };
  }
  function start(src, say, opt) {
    let w = null;
    let end = null;
    let over = false;
    const quit = () => {
      over = true;
      if (w) {
        w.terminate();
        w = null;
      }
    };
    const done = new Promise((ok, no) => {
      end = (v) => {
        quit();
        ok(v);
      };
      const here = () => {
        w = null;
        const pause = () => new Promise((r) => setTimeout(r, 20));
        pause()
          .then(() =>
            run(
              src,
              (s, p, n) => {
                if (over) throw new Error('stopped');
                say(s, p, n);
              },
              opt,
            ),
          )
          .then(
            (r) => {
              if (!over) end(r);
            },
            (e) => {
              if (!over) {
                over = true;
                no(e);
              }
            },
          );
      };
      try {
        w = new Worker(code());
        const take = unpacker();
        let up = false;
        setTimeout(() => {
          if (!up && !over && w) {
            w.terminate();
            here();
          }
        }, 5000);
        w.onerror = (e) => {
          if (over) return;
          e.preventDefault();
          if (up) {
            quit();
            no(new Error(e.message || 'worker'));
          } else here();
        }; // a browser that refuses the worker still gets the analysis
        w.onmessage = (e) => {
          const m = e.data;
          if (over) return;
          if (m.k === 'up') {
            up = true;
            w.postMessage({ src, opt });
          } else if (m.k === 'say') say(m.s, m.p, m.n);
          else if (m.k === 'err') {
            quit();
            no(Object.assign(new Error(m.m), { p: m.p }));
          } else {
            const r = take(m);
            if (m.f) say('send', m.f);
            if (r) end(r);
            else w.postMessage({ ack: 1 });
          }
        };
      } catch {
        here();
      }
    });
    return {
      done,
      stop: () => {
        if (!over) end(null);
      },
    };
  }
  // a table of address ranges can have a million lines: it is read in a worker, and here only if the browser refuses one
  const table = (u8) =>
    new Promise((ok) => {
      let w = null;
      let up = false;
      const here = () => {
        if (w) w.terminate();
        w = null;
        ok(Engine.readTable(u8));
      };
      try {
        w = new Worker(code());
        w.onerror = (e) => {
          e.preventDefault();
          if (up) {
            w.terminate();
            ok(null);
          } else here();
        };
        w.onmessage = (e) => {
          if (e.data.k === 'up') {
            up = true;
            w.postMessage({ table: u8 });
          } else {
            w.terminate();
            ok(e.data.k === 'table' ? e.data.t : null);
          }
        };
      } catch {
        here();
      }
    });
  return { pack, unpacker, run, serve, start, hash, files: start2, search: start3, strings: start4, table };
})();
