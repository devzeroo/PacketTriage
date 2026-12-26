  /* ---------- correlated incidents ----------
     riskOf() adds up the signs of a host in the whole capture, and rca() links one finding to the next. This puts the signs of one host that
     are close in time together, says which known story they resemble, and what weakens that reading. It creates no finding and changes no
     level: it only points at findings that are already there. Nothing here proves an intrusion, so the confidence never goes above "Likely". */
  const EP={v:'packettriage-incident/1',gap:1800,max:14400,list:100,convs:1000,refs:200};
  // signs that usually describe the same event. They count as one piece of evidence, however many findings there are
  const KIN=new Map(Object.entries({contact:'beacon far-calls cert-out raw-ip agent-odd',upload:'exfil odd-up stage-out clear-mail',scan:'scan-host scan-port scan-flag arp-scan web-scan',login:'brute ntlm-spray krb-spray web-brute login-won acct-odd',ticket:'krb-roast krb-asrep',tunnel:'dns-tun icmp-tun',names:'dns-dga',file:'exe-http odd-file',spread:'lateral',remote:'smb-admin admin-new smb-out',run:'win-svc win-task wmi-exec reg-save acct-new',shell:'rev-shell',web:'web-hit',domain:'win-coerce zerologon ad-dcsync ntlm-relay',write:'smb-ransom smb-mass-write',mail:'mail-fan',mine:'miner'}).flatMap(([k,l])=>l.split(' ').map(s=>[s,k])));
  // the stories. Each one says what it needs, in which order, and what else honest could look like it. o: the signs of the host in the window, in order
  const has=(o,l)=>o.filter(e=>l.includes(e.sig)), MOVE='smb-admin win-svc win-task wmi-exec lateral reg-save acct-new admin-new'.split(' '), GUESS=['brute','ntlm-spray','krb-spray','web-brute'], BACK=['rev-shell','beacon','far-calls','cert-out','dns-tun','icmp-tun','exe-http','raw-ip'];
  const STORY=[
    ['wipe',o=>{ const w=has(o,['smb-ransom','smb-mass-write'])[0]; if(!w) return null; const p=o.filter(e=>e.on<=w.on&&e.g!==w.g&&/^(cred|move|entry|c2)$/.test(e.k)); return p.length?[...p,w]:null; },['batch','admin']],
    ['web',o=>{ const h=has(o,['web-hit'])[0]; if(!h) return null; const b=has(o,BACK).filter(e=>e.on>=h.on-1&&e.g!==h.g&&(e.sig==='rev-shell'||![...e.to].every(ip=>h.from.has(ip)))); return b.length?[h,...b]:null; },['update','scanner']],
    ['take',o=>{ const s=has(o,['stage-out'])[0], u=has(o,['exfil','odd-up'])[0]; if(!s||!u||s.on>u.te) return null; const p=o.filter(e=>e.g!==s.g&&e.g!==u.g&&/^(cred|move|entry|c2|recon)$/.test(e.k)); return p.length?[s,u,...p]:null; },['backup','sync']],
    ['login',o=>{ const w=has(o,['login-won'])[0]; if(!w) return null; const m=has(o,MOVE).filter(e=>e.te>=w.at&&[...e.to].some(ip=>w.to.has(ip))); return m.length?[...has(o,GUESS),w,...m]:null; },['typo','admin']],
    ['steps',o=>new Set(o.map(e=>e.k)).size>=3&&new Set(o.map(e=>e.g)).size>=3?o:null,['admin','scanner']]];

  function episodesOf(x){
    const {P,C,D,cap,stats,risk,rca,hosts}=x, all=[], H=new Map(hosts.list.map(h=>[h.ip,h])), next=new Map(); for(const l of rca.links) if(l.k==='s') next.set(l.a+'>'+l.b,l);
    // a time that was made up, or a clock that went back, puts nothing in order
    const time=cap.nots||cap.back&&cap.back.max>1, weak=[]; if(time) weak.push('time'); if(stats.oneway) weak.push('oneway'); if(x.lost) weak.push('lost'); if(cap.cut||cap.trunc) weak.push('cut');
    for(const h of risk){
      const o=h.s.filter(s=>KIN.has(D[s.d].sig)).flatMap(s=>pieces(s,h.ip,D,C)).sort((a,b)=>a.on-b.on||a.d-b.d);
      // windows: a pause of half an hour closes one, and none is longer than four hours. The pieces of one finding come together again inside each
      const W=[]; let w=null, end=0; for(const e of o){ if(!w||e.on-end>EP.gap||e.on-w[0].on>EP.max){ const on=w&&e.on-end<=EP.gap; W.push(w=[]); w.on=on; end=0; } end=Math.max(end,e.te); const z=w.find(y=>y.d===e.d); if(!z){ w.push(e); continue; } z.te=Math.max(z.te,e.te); z.at=Math.min(z.at,e.at); for(const k of ['cs','to','from']) for(const v of e[k]) z[k].add(v); }
      let prev=null; for(const l of W){ const was=l.on?prev:null; prev=null; if(l.length<2) continue; groups(l); let sc=null, use=null, alt=null; for(const [k,f,a] of STORY){ const r=f(l); if(r){ sc=k; use=[...new Set(r)].sort((a,b)=>a.on-b.on||a.d-b.d); alt=a; break; } } if(!sc) continue;
        const g=new Set(use.map(e=>e.g)), y=H.get(h.ip)||{role:[],vlan:[]}, lim=['intent',...weak]; if(g.size<2) continue; // two names for one event are not a story
        if(was&&use.every(e=>was.obs.some(o=>o.d===e.d))){ if(!was.lim.includes('on')) was.lim.push('on'); prev=was; continue; } // the same story, still going on
        const shared=y.role.includes('gw')||y.vlan&&y.vlan.length>1||D.some(d=>/^(arp|nd)-dup$/.test(d.sig)&&(d.p.ip===h.ip||d.sub===h.ip)); if(shared) lim.push('shared'); const sure=!use.some(e=>e.sig==='login-won'&&!D[e.d].p.sure); if(!sure) lim.push('login'); if(cap.files.length>1) lim.push('files');
        const conf=!weak.length&&!shared&&g.size>=3&&(sc!=='login'||sure)?'c2':'c1', links=[]; for(let i=1;i<use.length;i++){ const b=use[i]; let a=use[i-1], r=null; for(let j=i-1;j>=0&&!r;j--) if(r=next.get(use[j].d+'>'+b.d)) a=use[j]; links.push({a:a.d,b:b.d,k:r?'rule':'time',gap:Math.max(0,b.on-a.on),ev:r?r.ev:[]}); }
        const refs=[], seen=new Set(); let omit=0; for(const e of use){ let n=0; for(const i of e.cs){ const c=C[i], q=c.pk.length?P.at(c.pk[0]):null; if(!q||n>=3||refs.length>=EP.refs){ omit++; continue; } if(seen.has(q.i)) continue; seen.add(q.i); n++; const f=cap.files.length?fileOf(cap,q.i):0; refs.push({d:e.d,file:f,no:q.i-(cap.files[f]?cap.files[f].base:0)}); } }
        const names=[...g]; all.push({sc,ip:h.ip,role:sc==='web'?'server':'client',t0:use[0].on,t1:most(use.map(e=>e.te)),conf,high:conf==='c2'&&use.some(e=>e.w>=3)?1:0,steps:PHASES.filter(k=>use.some(e=>e.k===k)),groups:names.map(n=>({k:KIN.get(use.find(e=>e.g===n).sig),ids:use.filter(e=>e.g===n).map(e=>e.d)})),obs:use.map(e=>({d:e.d,k:e.k,t:e.on,te:e.te,g:names.indexOf(e.g)})),rest:l.filter(e=>!use.includes(e)).map(e=>e.d),links,lim,alt:[...alt,'test'],refs,omit}); prev=all[all.length-1]; }
    }
    all.sort((a,b)=>b.high-a.high||(a.conf<b.conf?1:a.conf>b.conf?-1:0)||b.groups.length-a.groups.length||a.t0-b.t0||(a.ip<b.ip?-1:1)); all.forEach((e,i)=>e.id=i);
    return {rule:EP.v,gap:EP.gap,max:EP.max,list:all.slice(0,EP.list),more:Math.max(0,all.length-EP.list)};
  }
  // a finding covers the whole capture. Here it is cut in pieces of half an hour, so that what happened in the morning does not explain the night
  function pieces(s,ip,D,C){
    const d=D[s.d], server=d.sig==='web-hit', cs=[...d.convs].slice(0,EP.convs).map(i=>C[i]).filter(c=>server?c.b===ip:c.a===ip).sort((a,b)=>a.t0-b.t0), L=[], add=(on,te)=>{ const e={d:s.d,sig:d.sig,k:s.k,w:s.w,on,at:on,te,cs:new Set(),to:new Set(),from:new Set()}; L.push(e); return e; };
    let e=null; for(const c of cs){ if(!e||c.t0-e.on>EP.gap) e=add(e?c.t0:Math.max(s.t,c.t0),c.t1); e.te=Math.max(e.te,c.t1); e.cs.add(c.id); e.to.add(server?c.a:c.b); e.from.add(c.a); }
    if(!e) add(s.t,s.t); for(const y of L) if(d.t>y.on&&d.t<=y.te) y.at=d.t; return L;
  }
  // one event seen by several signs is one group: signs of the same kind, a scan and the logins it tried, the administrator share and what ran through it,
  // or regular contact with the place that received the files. Other signs in the same conversation, such as a login and what came after it, are two events
  const SAME=new Set(['scan spread','remote run','contact upload']);
  function groups(l){
    l.forEach((e,i)=>e.g=i); const join=(a,b)=>{ const x=Math.min(a.g,b.g), y=Math.max(a.g,b.g); for(const e of l) if(e.g===y) e.g=x; };
    const half=(p,q)=>{ const [s,m]=p.size<q.size?[p,q]:[q,p]; let n=0; for(const v of s) if(m.has(v)) n++; return s.size>0&&n>=s.size/2; }, kin=e=>KIN.get(e.sig);
    for(let i=0;i<l.length;i++) for(let j=0;j<i;j++){ const a=l[j], b=l[i]; if(a.g===b.g) continue; const near=SAME.has(kin(a)+' '+kin(b))||SAME.has(kin(b)+' '+kin(a)); if(kin(a)===kin(b)||near&&(half(a.cs,b.cs)||/contact|upload/.test(kin(a))&&half(a.to,b.to))) join(a,b); }
  }
