  /* ================= investigation graph: entities and what links them =================
     Built from the packets and conversations of one capture. A link is "seen" when the packets say it, and "inferred" when this program
     concluded it: then it carries the reason. Two addresses are never said to be one machine, and a certificate is the same only when its
     whole content is the same. Entities: h: address, d: name, c: certificate, f: finding, i: indicator. */
  const certKey=p=>p.cert[4]||'@'+p.src+'|'+p.cert[0]+'|'+p.cert[1]+'|'+(p.cert[3]||[]).slice(0,5).join(',');
  const GMAX={hosts:6000,names:4000,certs:1500,links:30000,frames:20};
  // the hosts of a finding, by the same rule as the inventory of assets: a finding that touches a crowd belongs to who caused it
  function whoOf(d,C){ const A=new Set(), B=new Set(), H=new Set(); let k=0; for(const i of d.convs){ if(k++>5000) break; A.add(C[i].a); B.add(C[i].b); } for(const s of [A,B]) if(s.size<=50) for(const ip of s) if(isHost(ip)) H.add(ip); for(const ip of [d.p.ip,d.sub,d.p.cl0]) if(typeof ip==='string'&&(ipNum(ip)>=0||ipBytes(ip))&&isHost(ip)) H.add(ip); return H; }
  function graph(r){
    const {P,C,D}=r, H=new Map(), cut={hosts:0,names:0,certs:0,links:0}, skip={group:0,arp:0};
    for(const c of C){ if(c.proto==='ARP'){ skip.arp++; continue; } if(!isHost(c.a)||!isHost(c.b)){ skip.group++; continue; }
      for(const [ip,d] of [[c.a,0],[c.b,1]]){ let h=H.get(ip); if(!h) H.set(ip,h={ip,tx:0,rx:0,n:0,f:0,t0:c.t0,t1:c.t1,w:0}); h.tx+=c.by[d]; h.rx+=c.by[1-d]; h.n++; if(c.st==='fail') h.f++; if(c.t0<h.t0) h.t0=c.t0; if(c.t1>h.t1) h.t1=c.t1; if(c.a===c.b) break; } }
    // too many addresses: the ones with findings stay first, then the ones that moved more data
    if(H.size>GMAX.hosts){ for(const d of D) for(const ip of whoOf(d,C)){ const h=H.get(ip); if(h) h.w=Math.max(h.w,{crit:3,warn:2,info:1}[d.sev]); } const L=[...H.values()].sort((x,y)=>y.w-x.w||y.tx+y.rx-x.tx-x.rx||(x.ip<y.ip?-1:1)); cut.hosts=L.length-GMAX.hosts; for(const h of L.slice(GMAX.hosts)) H.delete(h.ip); }
    const N=[], E=new Map(), names=new Map(), certs=new Map();
    for(const h of H.values()) N.push({id:'h:'+h.ip,k:isPriv(normIp(h.ip))?'host':'ext',v:h.ip,tx:h.tx,rx:h.rx,n:h.n,f:h.f,t0:h.t0,t1:h.t1});
    const link=(k,a,b,t)=>{ const id=k+' '+a+' > '+b; let e=E.get(id); if(!e){ if(E.size>=GMAX.links){ cut.links++; return null; } E.set(id,e={id,k,a,b,inf:0,n:0,t0:t,t1:t,fr:[]}); } if(t<e.t0) e.t0=t; if(t>e.t1) e.t1=t; return e; };
    const proof=(e,p)=>{ e.n++; if(e.fr.length<GMAX.frames) e.fr.push([p.i,p.c]); };
    // conversations: one link for each pair, from who started it. by: bytes in that direction and back
    for(const c of C){ if(c.proto==='ARP'||c.a===c.b||!H.has(c.a)||!H.has(c.b)) continue; const e=link('talk','h:'+c.a,'h:'+c.b,c.t0); if(!e) continue; if(!e.by){ e.by=[0,0]; e.pr=new Map(); e.fail=e.syn=0; } e.n++; e.by[0]+=c.by[0]; e.by[1]+=c.by[1]; if(c.t1>e.t1) e.t1=c.t1; if(c.st==='fail') e.fail++; if(c.proto!=='TCP'||c.synT!==undefined) e.syn++; const x=protoOf(c); if(e.pr.size<40||e.pr.has(x)) e.pr.set(x,(e.pr.get(x)||0)+1); if(e.fr.length<GMAX.frames) e.fr.push([P.at(c.pk[0]).i,c.id]); }
    const name=(q,p)=>{ q=String(q).toLowerCase().replace(/\.$/,''); if(!q||q.length>253||/\.arpa$/.test(q)||/^[\d.]+$/.test(q)||q.includes(':')) return null; let n=names.get(q); if(!n){ if(names.size>=GMAX.names){ cut.names++; return null; } names.set(q,n={id:'d:'+q,k:'name',v:q,n:0,nx:0,by:new Set(),t0:p.t,t1:p.t}); } n.n++; if(p.t<n.t0) n.t0=p.t; if(p.t>n.t1) n.t1=p.t; return n; };
    const used=[];
    for(const p of P){ if(p.c===undefined||!p.app&&!p.cert||p.ev==='cdup') continue; const c=C[p.c];
      if(p.app) for(let m=-1;m<(p.more?p.more.length:0);m++){ const a=m<0?p.app:p.more[m];
        if(a.k==='dns'&&a.q){ const n=name(a.q,p); if(!n) continue; n.by.add('dns'); if(!a.qr){ if(H.has(p.src)){ const e=link('ask','h:'+p.src,n.id,p.t); if(e){ (e.via=e.via||new Set()).add('dns'); proof(e,p); } } } else { if(a.rc===3) n.nx++; if(a.ans) for(const ip of a.ans) if(H.has(ip)||isHost(ip)){ if(!H.has(ip)){ if(H.size>=GMAX.hosts){ cut.hosts++; continue; } H.set(ip,1); N.push({id:'h:'+ip,k:isPriv(normIp(ip))?'host':'ext',v:ip,tx:0,rx:0,n:0,f:0,t0:p.t,t1:p.t,only:'dns'}); } const e=link('dns',n.id,'h:'+ip,p.t); if(e) proof(e,p); } } }
        else if(a.k==='tls'&&a.m==='ch'&&a.sni||a.k==='http'&&a.me&&a.host){ const v=a.k==='tls'?'tls':'http', n=name(v==='tls'?a.sni:a.host.replace(/:\d+$/,''),p); if(!n) continue; n.by.add(v); if(H.has(p.src)){ const e=link('ask','h:'+p.src,n.id,p.t); if(e){ (e.via=e.via||new Set()).add(v); proof(e,p); } } if(a.me!=='CONNECT'&&H.has(p.dst)) used.push([n.id,p,v]); } }
      if(p.cert&&H.has(p.src)){ const k=certKey(p); let n=certs.get(k); if(!n){ if(certs.size>=GMAX.certs){ cut.certs++; continue; } const [t0,t1,self,nm,fp]=p.cert; certs.set(k,n={id:'c:'+k,k:'cert',v:fp||'',nm:(nm||[]).slice(0,20),from:t0,to:t1,self:self?1:0,n:0,t0:p.t,t1:p.t}); } n.n++; if(p.t>n.t1) n.t1=p.t; const e=link('cert','h:'+p.src,n.id,p.t); if(e) proof(e,p); } }
    // a name that was asked of an address, with no DNS answer that says it: the address probably serves it, and nothing more
    for(const [n,p,v] of used){ if(E.has('dns '+n+' > h:'+p.dst)) continue; const e=link('at',n,'h:'+p.dst,p.t); if(e){ e.inf=1; (e.via=e.via||new Set()).add(v); proof(e,p); } }
    for(const n of [...names.values(),...certs.values()]) N.push(n);
    return {N,E:[...E.values()],cut,skip};
  }
  /** Adds what can change while a capture is open (findings, also of the person's rules, and indicators), and the indexes used to walk around */
  function graphMore(G,r,ioc=[]){
    const N=new Map(G.N.map(n=>[n.id,{...n,sev:''}])), E=G.E.map(e=>({...e,sev:''})), pair=new Map(E.map(e=>[e.id,e])), adj=new Map(), S=['','info','warn','crit'], up=(o,s)=>{ if(o&&S.indexOf(s)>S.indexOf(o.sev)) o.sev=s; };
    const put=(e)=>{ if(!pair.has(e.id)){ pair.set(e.id,e); E.push(e); } }, bare=(ip,t)=>{ const id='h:'+ip; if(!N.has(id)) N.set(id,{id,k:isPriv(normIp(ip))?'host':'ext',v:ip,tx:0,rx:0,n:0,f:0,t0:t,t1:t,sev:'',only:'find'}); return id; };
    for(const d of r.D){ const id='f:'+d.sig+'|'+d.sub; if(N.has(id)) continue; const te=d.te??d.on; N.set(id,{id,k:'find',v:d.sig,d:d.id,sev:d.sev,n:d.n,t0:d.on,t1:te});
      for(const ip of whoOf(d,r.C)){ const a=bare(ip,d.on); up(N.get(a),d.sev); put({id:'find '+a+' > '+id,k:'find',a,b:id,inf:1,n:d.convs.size,t0:d.on,t1:te,fr:[],d:d.id,sev:d.sev}); }
      const cs=new Set(); let k=0; for(const i of d.convs){ if(k++>5000) break; const c=r.C[i]; if(c.cert&&/^tls-/.test(d.sig)) cs.add('c:'+certKey({cert:c.cert,src:c.b})); if(c.proto!=='ARP') up(pair.get('talk h:'+c.a+' > h:'+c.b),d.sev); }
      if(/^tls-(exp|soon|self|name|cert)$/.test(d.sig)) for(const a of cs) if(N.has(a)&&cs.size<=20){ up(N.get(a),d.sev); put({id:'find '+a+' > '+id,k:'find',a,b:id,inf:1,n:d.convs.size,t0:d.on,t1:te,fr:[],d:d.id,sev:d.sev}); } }
    for(const h of ioc){ const id='i:'+h.v; N.set(id,{id,k:'ioc',v:h.v,nm:h.nm,ik:h.k,old:h.old,where:h.where,sev:'crit',n:h.n,t0:h.t,t1:h.t}); for(const [a,x] of h.on||[]) if(N.has(a)) put({id:'ioc '+a+' > '+id,k:'ioc',a,b:id,inf:0,n:1,t0:x.t,t1:x.t,fr:[[x.f,-1]],via:new Set([x.w]),sev:'crit'}); }
    E.forEach((e,i)=>{ for(const x of [e.a,e.b]){ const l=adj.get(x); if(l) l.push(i); else adj.set(x,[i]); } });
    return {N,E,adj,cut:G.cut,skip:G.skip};
  }
  const gRank={crit:3e6,warn:2e6,info:5e5,'':0};
  /** The part of the graph that is asked for. f: {kinds:Set, sev, hit(node), roots:Set (only these and their neighbors), more:Set (always in), max, links}.
      Entities that match come with their neighbors, marked as context, and the strongest ones are kept when there are too many. */
  function graphPick(M,f={}){
    const {N,E,adj}=M, okK=n=>!f.kinds||f.kinds.has(n.k), near=id=>(adj.get(id)||[]).map(i=>E[i].a===id?E[i].b:E[i].a), role=new Map();
    if(f.roots&&f.roots.size){ for(const id of f.roots) if(N.has(id)) role.set(id,1); for(const id of f.roots) for(const o of near(id)) if(!role.has(o)&&okK(N.get(o))) role.set(o,1); }
    else for(const n of N.values()) if(okK(n)) role.set(n.id,1);
    if(f.sev||f.hit){ const on=new Set(); for(const id of role.keys()){ const n=N.get(id); if((!f.sev||(f.sev==='none'?!n.sev:n.sev===f.sev))&&(!f.hit||f.hit(n))) on.add(id); } const all=new Set(role.keys()); role.clear(); for(const id of on) role.set(id,1); for(const id of on) for(const o of near(id)) if(all.has(o)&&!on.has(o)) role.set(o,0); }
    const score=id=>{ const n=N.get(id); return (role.get(id)?1e7:0)+gRank[n.sev]+(n.k==='ioc'?4e6:0)+Math.min(4e5,(adj.get(id)||[]).length*1000)+Math.min(9e4,Math.log2(1+(n.tx||0)+(n.rx||0))*2000); };
    const max=f.max||250, ml=f.links||1000; let ids=[...role.keys()]; const all=ids.length; let L=[]; for(let i=0;i<E.length;i++) if(role.has(E[i].a)&&role.has(E[i].b)&&(role.get(E[i].a)||role.get(E[i].b))) L.push(i); const allE=L.length, scope=new Set(ids), scopeE=L;
    if(ids.length>max){ const s=new Map(ids.map(id=>[id,score(id)+(f.more&&f.more.has(id)?1e9:0)])), O=ids.sort((a,b)=>s.get(b)-s.get(a)||(a<b?-1:1)), keep=new Set(); // strongest first, each one with its strongest neighbor, so that few stay alone
      for(const id of O){ if(keep.size>=max) break; keep.add(id); if(keep.size<max){ let b='',v=-1; for(const o of near(id)){ if(keep.has(o)){ b=''; break; } if(s.has(o)&&s.get(o)>v){ v=s.get(o); b=o; } } if(b) keep.add(b); } } ids=[...keep]; L=L.filter(i=>keep.has(E[i].a)&&keep.has(E[i].b)); }
    if(L.length>ml) L=L.map(i=>[i,gRank[E[i].sev]+(E[i].k==='talk'?0:4e5)+E[i].n]).sort((a,b)=>b[1]-a[1]||a[0]-b[0]).slice(0,ml).map(x=>x[0]);
    return {ids:ids.sort(),links:L.sort((a,b)=>a-b),role,scope,scopeE,all,allE};
  }
  /** Positions. The same entities always end in the same places: no random numbers. Repulsion looks only at the cells around, so the time grows
      with the number of entities and not with its square. by: 'link' (what is connected stays close) or 'kind' (one column for each kind). */
  const COLS={host:0,name:1,ext:2,cert:3,find:4,ioc:4};
  function graphPlace(M,ids,links,by='link'){
    const n=ids.length, X=new Float64Array(n), Y=new Float64Array(n), at=new Map(ids.map((id,i)=>[id,i])), K=ids.map(id=>M.N.get(id).k), L=links.map(i=>[at.get(M.E[i].a),at.get(M.E[i].b)]).filter(l=>l[0]!==undefined&&l[1]!==undefined), deg=new Uint32Array(n); for(const [a,b] of L){ deg[a]++; deg[b]++; }
    const pos=()=>new Map(ids.map((id,i)=>[id,[X[i],Y[i]]])); if(!n) return pos();
    if(by==='kind'){ // columns, and inside each one the order that keeps links short
      const col=[[],[],[],[],[]]; ids.forEach((id,i)=>col[COLS[K[i]]].push(i)); const nb=ids.map(()=>[]); for(const [a,b] of L){ nb[a].push(b); nb[b].push(a); }
      col.forEach(c=>c.sort((a,b)=>deg[b]-deg[a]||(ids[a]<ids[b]?-1:1))); const rank=()=>col.forEach(c=>c.forEach((i,k)=>{ Y[i]=(k-(c.length-1)/2)/Math.max(1,c.length); })); rank();
      for(let t=0;t<8;t++){ for(const c of t%2?[...col].reverse():col){ const m=new Map(c.map(i=>[i,nb[i].length?nb[i].reduce((s,j)=>s+Y[j],0)/nb[i].length:Y[i]])); c.sort((a,b)=>m.get(a)-m.get(b)||a-b); } rank(); }
      let x=0; for(const c of col){ if(!c.length) continue; const rows=Math.max(9,Math.ceil(Math.sqrt(c.length*2.2))), w=Math.ceil(c.length/rows); c.forEach((i,k)=>{ const q=Math.floor(k/rows), h=Math.min(rows,c.length-q*rows); X[i]=x+q*130+(k%2&&h>6?22:0); Y[i]=(k%rows-(h-1)/2)*62; }); x+=(w-1)*130+230; }
      return pos(); }
    const k=92*Math.min(1.5,Math.max(1,Math.sqrt(L.length/n/2))), wide=Math.sqrt(n)*k*.62, home=[-1,-.1,.55,1.05,1.15].map(v=>v*wide*.55);
    // start: a spiral, the most connected in the middle
    [...ids.keys()].sort((a,b)=>deg[b]-deg[a]||a-b).forEach((i,r)=>{ const a=r*2.399963, d=k*.6*Math.sqrt(r+.5); X[i]=Math.cos(a)*d*1.35+home[COLS[K[i]]]*.8; Y[i]=Math.sin(a)*d*.75; });
    const FX=new Float64Array(n), FY=new Float64Array(n), R=k*2.6, turns=n<=300?320:n<=1000?180:90;
    for(let t=0;t<turns;t++){ FX.fill(0); FY.fill(0); const cell=new Map(); for(let i=0;i<n;i++){ const q=Math.floor(X[i]/R)*65536+Math.floor(Y[i]/R); const c=cell.get(q); if(c) c.push(i); else cell.set(q,[i]); }
      for(const [q,c] of cell) for(const dq of [0,1,65535,65536,65537]){ const o=dq?cell.get(q+dq):c; if(!o) continue; for(let ii=0;ii<c.length;ii++){ const i=c[ii]; for(let jj=dq?0:ii+1,e=Math.min(o.length,jj+160);jj<e;jj++){ const j=o[jj]; let dx=X[i]-X[j], dy=(Y[i]-Y[j])*1.35, d=dx*dx+dy*dy; if(d>R*R) continue; if(d<1){ dx=(i%7-3)*.7+.1; dy=(j%5-2)*.7+.1; d=1; } const f=k*k/d*.9; FX[i]+=dx*f; FY[i]+=dy*f; FX[j]-=dx*f; FY[j]-=dy*f; } } }
      for(const [a,b] of L){ const dx=X[b]-X[a], dy=Y[b]-Y[a], d=Math.hypot(dx,dy)||1, f=(d-k*(deg[a]>1&&deg[b]>1?1.5:1))*.55/Math.sqrt(Math.min(deg[a],deg[b])||1); FX[a]+=dx/d*f; FY[a]+=dy/d*f; FX[b]-=dx/d*f; FY[b]-=dy/d*f; }
      const cool=k*.45*(1-t/turns)+1.5; for(let i=0;i<n;i++){ FX[i]+=(home[COLS[K[i]]]-X[i])*.035; FY[i]-=Y[i]*.06; const d=Math.hypot(FX[i],FY[i])||1, m=Math.min(d,cool)/d; X[i]+=FX[i]*m; Y[i]+=FY[i]*m; } }
    // room for the text under each one
    const W=106, G=58; for(let t=0;t<40;t++){ let moved=0; const cell=new Map(); for(let i=0;i<n;i++){ const q=Math.floor(X[i]/W)*65536+Math.floor(Y[i]/G); const c=cell.get(q); if(c) c.push(i); else cell.set(q,[i]); }
      for(const [q,c] of cell) for(const dq of [0,1,65535,65536,65537]){ const o=dq?cell.get(q+dq):c; if(!o) continue; for(let ii=0;ii<c.length;ii++) for(let jj=dq?0:ii+1;jj<o.length;jj++){ const i=c[ii], j=o[jj], dx=X[i]-X[j], dy=Y[i]-Y[j], ox=W-Math.abs(dx), oy=G-Math.abs(dy); if(ox<=0||oy<=0) continue; moved=1; if(ox/W<oy/G){ const s=(dx||i-j)>0?ox/2:-ox/2; X[i]+=s; X[j]-=s; } else { const s=(dy||i-j)>0?oy/2:-oy/2; Y[i]+=s; Y[j]-=s; } } } if(!moved) break; }
    return pos();
  }
