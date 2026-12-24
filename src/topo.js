/* Builds the diagram (Archify JSON) from the analysis of a capture. */
const Topo=(()=>{
  const svc=Engine.svc, priv=ip=>/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip)||/^f[cde]/i.test(ip);
  const net=ip=>ip.includes(':')?ip.split(':').slice(0,4).join(':')+'::/64':ip.split('.').slice(0,3).join('.')+'.0/24';
  const multi=ip=>/^(22[4-9]|23\d)\./.test(ip)||/\.255$/.test(ip)||/^ff/i.test(ip)||ip==='0.0.0.0'||ip==='?';
  const DB=new Set([445,139,2049,3260,1433,1521,3306,5432,6379,9042,9200,11211,21050,27017]), NETS=new Set([53,67,68,88,123,161,389,514,546,547,636,1812,1813,853]), MQ=new Set([5672,9092,1883,61616]);
  const role=ports=>{ const c={}; for(const [p,n] of ports){ const r=DB.has(p)?'database':NETS.has(p)?'cloud':MQ.has(p)?'messagebus':'backend'; c[r]=(c[r]||0)+n; } return (Object.entries(c).sort((a,b)=>b[1]-a[1])[0]||['backend'])[0]; };
  const cut=(s,n)=>s.length>n?s.slice(0,n-1)+'…':s, clean=s=>String(s).replace(/[^\x20-\x7e\u00a0-\u00ff…→·−]/g,'').trim();

  // integrations: {a,b,port,proto,n,fail,warn,ch}
  function links(r,cmp){
    const m=new Map();
    if(cmp){ for(const x of cmp.rows){ const g=x.g; if(!g.port&&g.proto!=='ICMP') continue; const cl=cmp.level==='svc'?[...g.cl]:[g.a]; for(const a of cl){ const ch=x.st==='new'||x.st==='newfail'?'added':x.st==='gone'?'removed':['broke','worse'].includes(x.st)?(x.a?'modified':'added'):null; m.set(a+'>'+g.b+':'+g.port,{a,b:g.b,port:g.port,proto:g.proto,n:g.n,fail:x.b&&x.b.fail&&!x.b.ok?x.b.fail:0,warn:x.st==='worse'||x.st==='broke'?1:0,ch,why:x.st,old:x.a&&x.a.from}); } } return [...m.values()]; }
    for(const c of r.C){ if(!['TCP','UDP','ICMP'].includes(c.proto)||multi(c.b)||multi(c.a)||c.ie||(c.proto==='UDP'&&c.port>=32768&&!svc(c.port))) continue;
      const k=c.a+'>'+c.b+':'+c.port; let g=m.get(k); if(!g) m.set(k,g={a:c.a,b:c.b,port:c.port,proto:c.proto,n:0,fail:0,warn:0,why:''}); g.n++; if(c.st==='fail'){g.fail++;g.why=1} else if(c.st==='warn') g.warn++; }
    for(const g of m.values()) if(g.fail<g.n) { g.warn+=g.fail; g.fail=0; }
    return [...m.values()];
  }
  const plab=(p,proto)=>proto==='ICMP'?'ping':svc(p)?svc(p)+' '+p:(proto==='UDP'?'udp ':'tcp ')+p;

  function flow(r,o){
    const cmp=o.cmp, L0=links(r,cmp), scanners=new Set(r.D.filter(d=>/^scan|syn-flood/.test(d.sig)).map(d=>d.sub)), names=ip=>r.names.get(ip)||(cmp&&cmp.nameOf&&cmp.nameOf(ip))||'';
    // a scan becomes a single edge per target
    const L=[]; const sc=new Map(); for(const l of L0){ if(scanners.has(l.a)){ const k=l.a+'>'+l.b; const g=sc.get(k); if(g){g.n+=l.n;g.ports++;g.fail+=l.fail} else {const x={...l,ports:1,scan:1};sc.set(k,x);L.push(x)} } else L.push(l); }
    const H=new Map(), h=ip=>H.get(ip)||H.set(ip,{ip,ports:new Map(),in:0,out:0,bad:0,okIn:0,w:0}).get(ip);
    for(const l of L){ const a=h(l.a),b=h(l.b); a.out+=l.n; b.in+=l.n; if(!l.scan) b.ports.set(l.port,(b.ports.get(l.port)||0)+l.n); if(l.fail){b.bad+=1;a.bad+=1} else b.okIn++; if(l.warn){b.w++} }
    // groups similar clients and trims the excess
    const G=new Map(); const only=[...H.values()].filter(x=>!x.in&&!scanners.has(x.ip));
    const failKeys=new Map(); for(const l of L) if(l.fail||l.ch) (failKeys.get(l.b+':'+l.port)||failKeys.set(l.b+':'+l.port,new Set()).get(l.b+':'+l.port)).add(l.a);
    const alone=new Set(), chA=new Set(), chB=new Set(); for(const l of L){ if((l.fail||l.ch)&&failKeys.get(l.b+':'+l.port).size===1) alone.add(l.a); if(l.ch){ chA.add(l.a); chB.add(l.b); } } const single=x=>alone.has(x.ip);
    const bn=new Map(); for(const x of only) if(!single(x)){ const k=priv(x.ip)?net(x.ip):'ext'; (bn.get(k)||bn.set(k,[]).get(k)).push(x.ip); }
    for(const [k,v] of bn) if(v.length>2) for(const ip of v) G.set(ip,'grp:'+k);
    const pubOk=[...H.values()].filter(x=>!G.has(x.ip)&&!priv(x.ip)&&x.in&&!x.bad&&!chB.has(x.ip)); if(pubOk.length>2&&!o.full) pubOk.forEach(x=>G.set(x.ip,'rest:ext'));
    const MAXS=o.max||(o.full?18:11), sv=[...H.values()].filter(x=>!G.has(x.ip)).map(x=>({x,s:(x.bad?40:x.w?18:0)+(chA.has(x.ip)||chB.has(x.ip)?60:0)+Math.log2(1+x.in+x.out)*4+(priv(x.ip)?6:0)})).sort((a,b)=>b.s-a.s);
    sv.slice(MAXS).forEach(({x})=>G.set(x.ip,'rest:'+(priv(x.ip)?'priv':'ext')));
    const N=new Map(), id=ip=>G.get(ip)||ip, comps=[], info={};
    for(const x of H.values()){ const k=id(x.ip); const n=N.get(k)||{k,ips:[],bad:0,okIn:0,in:0,ports:new Map()}; n.ips.push(x.ip); n.bad+=x.bad; n.okIn+=x.okIn; n.in+=x.in; for(const [p,c] of x.ports) n.ports.set(p,(n.ports.get(p)||0)+c); N.set(k,n); }
    const E=new Map(); for(const l of L){ const a=id(l.a),b=id(l.b); if(a===b) continue; const k=a+'>'+b,e=E.get(k)||{a,b,n:0,fail:0,ok:0,warn:0,p:new Map(),pf:new Set(),ch:[],scan:0,all:0}; e.n+=l.n; e.all++; l.fail?(e.fail++,e.pf.add(plab(l.port,l.proto))):e.ok++; e.warn+=l.warn?1:0; e.p.set(plab(l.port,l.proto),(e.p.get(plab(l.port,l.proto))||0)+l.n); if(l.ch) e.ch.push(l.ch); if(l.scan){e.scan=l.ports} E.set(k,e); }
    let i=0; const nodeCh=new Map(); if(cmp){ const A=new Set(),B=new Set(); for(const x of cmp.rows){ if(x.a) {A.add(x.a.from||x.a.b);x.a.cl.forEach(c=>A.add(c))} if(x.b){B.add(x.b.b);x.b.cl.forEach(c=>B.add(c))} } for(const n of N.values()) nodeCh.set(n.k,n.ips.every(p=>!A.has(p))?'added':n.ips.every(p=>!B.has(p))?'removed':null); }
    for(const n of N.values()){ n.id='n'+i++; const g=n.k.startsWith('grp:'),rest=n.k.startsWith('rest:'), ip=n.ips[0], nm=clean(names(ip)), pub=!priv(ip);
      const target=L.some(l=>l.scan&&l.b===ip&&n.in===L.filter(q=>q.b===ip).reduce((s,q)=>s+q.n,0)&&!n.ports.size);
      const down=!target&&!g&&!rest&&n.in&&!n.okIn&&n.bad&&!cmp; let type=rest||(!n.in&&pub)?'external':!n.in?'frontend':pub?'external':role(n.ports);
      const c={id:n.id,type:down?'security':type,label:g?tr('t.clients',{n:n.ips.length}):rest?'+'+tr('t.hosts',{n:n.ips.length}):nm?cut(nm,24):ip, sublabel:g?(n.k==='grp:ext'?'Internet':n.k.slice(4)):rest?(n.k==='rest:ext'?'Internet':tr('t.inner')):nm?ip:(n.in?[...n.ports].sort((a,b)=>b[1]-a[1]).slice(0,2).map(p=>svc(p[0])||p[0]).filter(Boolean).join(', ')||'ping':tr('t.client'))};
      if(target){ c.sublabel=tr('t.target'); } if(down){ c.icon=type; c.tag=tr('t.down'); } else if(scanners.has(ip)){ c.type='security'; c.icon='external'; c.tag=tr('t.scan'); }
      const ch=nodeCh.get(n.k); if(ch) c.change=ch;
      comps.push(c); info[n.id]={ips:n.ips,label:c.label}; }
    const conns=[...E.values()].map((e,j)=>{ const ps=[...e.p].sort((a,b)=>b[1]-a[1]).map(x=>x[0]), f=[...e.pf]; const allBad=e.fail&&!e.ok;
      const c={id:'e'+j,from:N.get(e.a).id,to:N.get(e.b).id,label:e.scan?tr('t.ports',{n:e.scan}):cut((f.length&&!allBad?f:ps).slice(0,2).join(', ')+(ps.length>2?' +'+(ps.length-2):''),30)};
      if(e.fail) c.variant='security'; else if(e.warn) c.variant='dashed';
      if(cmp){ delete c.variant; const s=new Set(e.ch); const ch=e.ch.length&&e.ch.length===e.all&&s.size===1?[...s][0]:e.ch.length?'modified':null; if(ch) c.change=ch; if(e.fail) c.emphasis=true; }
      return c; });
    const bd=new Map(); for(const n of N.values()){ if(n.k.startsWith('rest:priv')) continue; const p=n.ips.every(x=>!priv(x))?'Internet':net(n.ips[0]); (bd.get(p)||bd.set(p,[]).get(p)).push(n.id); }
    const bounds=[...bd].filter(([k,v])=>v.length>1||bd.size<=4).map(([k,v])=>({kind:'region',label:k==='Internet'?k:tr('t.net',{k}),wraps:v}));
    return {doc:doc(o.title||tr('t.flow'),comps,conns,bounds),info,hidden:G.size};
  }

  // layer 3 view: who shares the link, which router is the way out and how many hops away each network is
  function l3(r,o){
    const byMac=new Map(), used=new Set(), hops=ip=>{const t=r.hostHops.get(ip);return t==null?null:Engine.hop(t)};
    for(const c of r.C) if(!multi(c.a)&&c.proto!=='Other') { if(!multi(c.b)) used.add(c.b); used.add(c.a); }
    for(const [ip,m] of r.hostMac) if(!multi(ip)&&used.has(ip)&&!/^(ff|01|33):/.test(m)) (byMac.get(m)||byMac.set(m,[]).get(m)).push(ip);
    const arpIp=new Map(); for(const [ip,m] of r.macs) for(const x of m.set) if(!arpIp.has(x)) arpIp.set(x,ip);
    const comps=[],conns=[],bounds=[],info={},local=[],routers=[]; let i=0;
    const add=(c,ips)=>{c.id='n'+i++;for(const k in c)if(c[k]===undefined||c[k]==='')delete c[k];comps.push(c);info[c.id]={ips,label:c.label};return c.id};
    for(const [m,ips] of byMac){ const own=arpIp.get(m), nets=new Set(ips.map(net)); if(ips.length>1&&(nets.size>1||ips.some(x=>(hops(x)||0)>0))||(ips.length===1&&(hops(ips[0])||0)>0)) routers.push({m,ips:ips.filter(x=>x!==own),own}); else ips.forEach(x=>local.push(x)); }
    if(!byMac.size) return null;
    routers.sort((a,b)=>b.ips.length-a.ips.length);
    const ln=new Map(); for(const x of local) (ln.get(net(x))||ln.set(net(x),[]).get(net(x))).push(x);
    const rn=routers.slice(0,4).map(x=>{ const nb=r.neigh.get(x.m); return {x,id:add({type:'cloud',label:nb&&nb.nm?cut(clean(nb.nm),22):x.own||tr('t.router'),sublabel:x.own?'gateway':tr('t.noip'),tag:x.m},x.own?[x.own]:[])}; });
    for(const [n,v] of [...ln].sort((a,b)=>b[1].length-a[1].length).slice(0,5)){ const show=v.filter(x=>!rn.some(q=>q.x.own===x)); if(!show.length) continue; const ids=[]; const big=show.length>6; (big?show.slice(0,4):show).forEach(x=>ids.push(add({type:'frontend',label:cut(clean(r.names.get(x)||x),24),sublabel:r.names.get(x)?x:tr('t.samelink')},[x]))); if(big) ids.push(add({type:'frontend',label:'+'+tr('t.hosts',{n:show.length-4}),sublabel:n},show.slice(4)));
      bounds.push({kind:'region',label:tr('t.link',{k:n}),wraps:ids}); const q=rn.find(q=>q.x.own&&net(q.x.own)===n)||rn[0]; if(q) ids.forEach(d=>conns.push({id:'e'+conns.length,from:d,to:q.id})); }
    for(const q of rn){ const m=new Map(); for(const ip of q.x.ips){ const k=priv(ip)?net(ip):'Internet'; (m.get(k)||m.set(k,[]).get(k)).push(ip); }
      const all=[...m].sort((a,b)=>b[1].length-a[1].length); for(const [k,v] of all.slice(0,7)){ const hs=[...new Set(v.map(hops).filter(x=>x!=null))].sort((a,b)=>a-b); conns.push({id:'e'+conns.length,from:q.id,to:add({type:k==='Internet'?'external':'backend',label:k==='Internet'?k:k,sublabel:tr('t.hosts',{n:v.length})},v),label:hs.length?tr('t.hops',{x:hs[0]===hs[hs.length-1]?String(hs[0]):hs[0]+'–'+hs[hs.length-1],n:hs[hs.length-1]}):undefined}); }
      if(all.length>7) conns.push({id:'e'+conns.length,from:q.id,to:add({type:'external',label:'+'+(all.length-7)+' '+tr('t.nets')},all.slice(7).flatMap(x=>x[1]))}); }
    const hop=r.onPath.filter(x=>!info||!Object.values(info).some(v=>v.ips.length===1&&v.ips[0]===x)); let prev=rn[0]&&rn[0].id; for(const x of hop.slice(0,8)){ const d=add({type:'cloud',label:x,sublabel:tr('t.onpath')},[x]); if(prev) conns.push({id:'e'+conns.length,from:prev,to:d,variant:'dashed'}); prev=d; }
    conns.forEach(c=>{if(c.label===undefined)delete c.label});
    return comps.length?{doc:doc(o.title||tr('t.l3'),comps,conns,bounds),info,hidden:0}:null;
  }
  const doc=(title,components,connections,boundaries)=>({schema_version:1,diagram_type:'architecture',meta:{title,output:'topology.html',locale:{en:'en',pt:'pt-BR',es:'es'}[I18N.lang],quality_profile:'standard'},layout:{mode:'auto'},components,connections,boundaries});

  // Archify rejects drawings with collisions; each step simplifies until it fits
  function steps(t){ const J=JSON.stringify(t.doc), v=[t.doc], mk=f=>{const d=JSON.parse(J);f(d);v.push(d)};
    mk(d=>{d.boundaries=[]}); mk(d=>{d.boundaries=[];d.connections.forEach(c=>{if(c.label)c.label=c.label.split(',')[0].split(' +')[0]})}); mk(d=>{d.connections.forEach(c=>delete c.label)}); mk(d=>{d.boundaries=[];d.connections.forEach(c=>delete c.label)}); return v; }
  return {flow,l3,steps,links};
})();
if(typeof module!=='undefined') module.exports=Topo;
