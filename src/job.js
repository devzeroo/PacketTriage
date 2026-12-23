/* Reads and analyzes a capture in a Web Worker, so the page keeps responding. No connection is made.
   A capture is far too large for one message: packets and conversations come back in pieces, and each piece is freed as it goes. */
const Job=(()=>{
  const STEP=20000, AHEAD=4, STR=['src','dst','sm','dm','proto','ev'];

  // result -> messages. Text that repeats in every packet travels once. The result is consumed.
  function* pack(r){
    const {P,C,...rest}=r, seen=new Map(), nP=P.length, nC=C.length; rest.cap={...r.cap,pkts:null}; yield {k:'head',nP,nC,rest};
    for(let o=0;o<nP;o+=STEP){
      const add=[], a=P.slice(o,o+STEP); P.fill(null,o,o+a.length);
      for(const p of a) for(const f of STR){ const s=p[f]; if(typeof s!=='string') continue; let n=seen.get(s); if(n===undefined){ seen.set(s,n=seen.size); add.push(s); } p[f]=n; }
      yield {k:'P',a,add,f:(o+a.length)/(nP+nC)};
    }
    for(let o=0;o<nC;o+=STEP){ const a=C.slice(o,o+STEP); C.fill(null,o,o+a.length); yield {k:'C',a,f:(nP+o+a.length)/(nP+nC)}; }
  }
  function unpacker(){
    let r; const S=[], P=[], C=[];
    return m=>{
      if(m.k==='head') r=m;
      else if(m.k==='P'){ for(const s of m.add) S.push(s); for(const p of m.a){ for(const f of STR) if(typeof p[f]==='number') p[f]=S[p[f]]; P.push(p); } }
      else for(const c of m.a) C.push(c);
      if(P.length<r.nP||C.length<r.nC) return null;
      r.rest.cap.pkts=P; return {...r.rest,P,C};
    };
  }

  // stages: read (part of the file), run (packets analyzed), send (back to the page)
  async function run(src,say,opt){ const cap=await Engine.decode(src,p=>say('read',p),false,opt||{}); say('run',0,cap.pkts.length); const r=await Engine.analyze(cap,p=>say('run',p,cap.pkts.length)); r.graph=Engine.graph(r); return r; }

  // worker side
  function serve(){
    let go=null; const next=()=>new Promise(r=>go=r); let free=AHEAD;
    onmessage=async e=>{
      if(e.data.hash!==undefined){ try{ postMessage({k:'sha',v:await Hash.file(e.data.hash,p=>postMessage({k:'say',p}))}); }catch(x){ postMessage({k:'err',m:String(x&&x.message||x)}); } return; }
      if(e.data.table){ const t=Engine.readTable(e.data.table); postMessage({k:'table',t},t?[t.s.buffer,t.e.buffer,t.w.buffer]:[]); return; }
      if(e.data.ack){ free++; if(go){ const g=go; go=null; g(); } return; }
      try{ const r=await run(e.data.src,(s,p,n)=>postMessage({k:'say',s,p,n}),e.data.opt);
        for(const m of pack(r)){ if(!free) await next(); free--; postMessage(m); }
      }catch(x){ postMessage({k:'err',m:String(x&&x.message||x),p:x&&x.p}); }
    };
    postMessage({k:'up'});
  }

  // page side: {done: promise of the result, or of null when canceled; stop()}
  let url=''; const code=()=>url=url||URL.createObjectURL(new Blob([['jI','jU','jE','jJ'].map(i=>document.getElementById(i).textContent).join('\n')+'\nJob.serve();'],{type:'text/javascript'}));
  // SHA-256 of the file exactly as it was opened, in its own worker: {done: promise of the hash, or of null when canceled; stop()}
  function hash(src,say){
    let w=null, over=false, end=null; const quit=()=>{ over=true; if(w){ w.terminate(); w=null; } };
    const done=new Promise((ok,no)=>{ end=v=>{ quit(); ok(v); }; const here=()=>{ w=null; Hash.file(src,p=>say&&say(p),()=>over).then(v=>{ if(!over) end(v); },e=>{ if(!over){ quit(); no(e); } }); };
      try{ w=new Worker(code()); let up=false; w.onerror=e=>{ if(over) return; e.preventDefault(); if(up){ quit(); no(new Error('worker')); } else here(); }; w.onmessage=e=>{ const m=e.data; if(over) return; if(m.k==='up'){ up=true; w.postMessage({hash:src}); } else if(m.k==='say') say&&say(m.p); else if(m.k==='sha') end(m.v); else { quit(); no(new Error(m.m)); } }; }catch{ here(); } });
    return {done,stop:()=>{ if(!over) end(null); }};
  }
  function start(src,say,opt){
    let w=null, end=null, over=false; const quit=()=>{ over=true; if(w){ w.terminate(); w=null; } };
    const done=new Promise((ok,no)=>{
      end=v=>{ quit(); ok(v); };
      const here=()=>{ w=null; const pause=()=>new Promise(r=>setTimeout(r,20)); pause().then(()=>run(src,(s,p,n)=>{ if(over) throw new Error('stopped'); say(s,p,n); },opt)).then(r=>{ if(!over) end(r); },e=>{ if(!over){ over=true; no(e); } }); };
      try{
        w=new Worker(code()); const take=unpacker(); let up=false; setTimeout(()=>{ if(!up&&!over&&w){ w.terminate(); here(); } },5000);
        w.onerror=e=>{ if(over) return; e.preventDefault(); if(up){ quit(); no(new Error(e.message||'worker')); } else here(); }; // a browser that refuses the worker still gets the analysis
        w.onmessage=e=>{ const m=e.data; if(over) return;
          if(m.k==='up'){ up=true; w.postMessage({src,opt}); }
          else if(m.k==='say') say(m.s,m.p,m.n);
          else if(m.k==='err'){ quit(); no(Object.assign(new Error(m.m),{p:m.p})); }
          else { const r=take(m); if(m.f) say('send',m.f); if(r) end(r); else w.postMessage({ack:1}); } };
      }catch{ here(); }
    });
    return {done,stop:()=>{ if(!over) end(null); }};
  }
  // a table of address ranges can have a million lines: it is read in a worker, and here only if the browser refuses one
  const table=u8=>new Promise(ok=>{ let w=null, up=false; const here=()=>{ if(w) w.terminate(); w=null; ok(Engine.readTable(u8)); }; try{ w=new Worker(code()); w.onerror=e=>{ e.preventDefault(); if(up){ w.terminate(); ok(null); } else here(); }; w.onmessage=e=>{ if(e.data.k==='up'){ up=true; w.postMessage({table:u8}); } else { w.terminate(); ok(e.data.k==='table'?e.data.t:null); } }; }catch{ here(); } });
  return {pack,unpacker,run,serve,start,hash,table};
})();
