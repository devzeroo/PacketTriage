// node tests/incidents.js  (after python3 tests/plant.py)
// The correlated incidents: which signs make a story, which do not, and that they change nothing else.
// The captures are the planted ones, joined and moved in time.
const fs=require('fs'),path=require('path'),{I18N,Engine,Job,open}=require('./load.js'),{packets,write}=require('./pcap.js'); let bad=0,n=0; const ok=(c,m)=>{ n++; if(!c){ bad++; console.error('FAIL',m); } };
const S=path.join(__dirname,'..','src'), Report=new Function('I18N','Engine','Pdf',fs.readFileSync(path.join(S,'report.js'),'utf8')+'\nreturn Report;')(I18N,Engine,{blocks:()=>[]});
const T0=1.79e9, cap=f=>packets(fs.readFileSync(path.join(__dirname,'captures',f+'.pcap'))), ip=s=>Buffer.from(s.split('.').map(Number));
// the same packets from another address, with the checksum of the header made again
const as=(l,from,to)=>l.map(p=>{ const d=Buffer.from(p.d); for(let o=0;(o=d.indexOf(ip(from),o))>=0;o+=4) ip(to).copy(d,o); if(d.readUInt16BE(12)===0x800){ d.writeUInt16BE(0,24); let c=0; for(let i=14;i<34;i+=2) c+=d.readUInt16BE(i); while(c>65535) c=(c&65535)+(c>>>16); d.writeUInt16BE(~c&65535,24); } return {...p,d}; });
// [capture, second in which it starts, [address, another address]]
const port=p=>{ const d=Buffer.from(p.d), o=d.readUInt16BE(34)>40000?34:36; d.writeUInt16BE(d.readUInt16BE(o)^1,o); return {...p,d}; };
const join=(...L)=>{ let h; const a=L.flatMap(([f,t,sw])=>{ const x=cap(f); h=x.h; const l=x.a.map(p=>({...p,t:p.t-x.a[0].t+t+T0})).map(t>3*3600?port:p=>p); // later in the day, other connections
  return sw?as(l,...sw):l; }).sort((p,q)=>p.t-q.t); return write(h,a); };
const run=async b=>Engine.analyze(await Engine.decode(Array.isArray(b)?b.map((x,i)=>({name:'part'+i,src:new Uint8Array(x)})):new Uint8Array(b),null,true)), of=r=>r.incidents.list, say=r=>of(r).map(e=>e.sc+' '+e.ip+' '+e.obs.map(o=>r.D[o.d].sig)).join('; ');
const C='192.168.10.21', W='10.20.0.80';

(async()=>{
  // 1. the stories, and what each one needs
  const wipe=await run(join(['smb-admin',0],['smb-ransom',100])); ok(of(wipe).length===1&&of(wipe)[0].sc==='wipe'&&of(wipe)[0].ip===C,'administrator access and then the files: '+say(wipe));
  ok(!of(await open(path.join(__dirname,'captures','smb-ransom.pcap'))).length,'many files renamed, and nothing before it, is only a finding');
  const late=await run(join(['smb-ransom',0],['smb-admin',100])); ok(!of(late).some(e=>e.sc==='wipe'),'the access after the files explains nothing: '+say(late));
  const web=await run(join(['web-hit',0],['rev-shell',60])); ok(of(web).length===1&&of(web)[0].sc==='web'&&of(web)[0].ip===W&&of(web)[0].role==='server','the server that was attacked calls outside, and it is the server that is named: '+say(web));
  const back=await run(join(['rev-shell',0],['web-hit',600])); ok(!of(back).some(e=>e.sc==='web'),'a call before the attack is not a consequence of it: '+say(back)); ok(!of(await run(join(['web-attack',0],['web-scan',60]))).length,'an attack with no effect on the server');
  const log=await run(join(['login-won--smb',0],['smb-admin',120])); ok(of(log).some(e=>e.sc==='login'&&e.ip===C),'the password that worked, and then the administrator share: '+say(log));
  const ssh=await run(join(['login-won',0],['smb-admin',120])), e1=of(ssh).find(e=>e.sc==='login'); ok(e1&&e1.conf==='c1'&&e1.lim.includes('login'),'in SSH the login that worked is a deduction, and the incident says so: '+say(ssh));
  const other=await run(join(['login-won--smb',0],['smb-admin',120,[W,'10.20.0.99']])); ok(!of(other).some(e=>e.sc==='login'),'the share of another server says nothing of this login: '+say(other));

  // 2. never more than one host, nor signs far apart, nor the same event counted twice
  const two=await run(join(['smb-admin',0,[C,'192.168.10.77']],['smb-ransom',100])); ok(!of(two).length,'two hosts are not one story: '+say(two));
  const far=await run(join(['smb-admin',0],['smb-ransom',3*3600])); ok(!of(far).length,'three hours of silence between the two: '+say(far));
  const twice=await run(join(['smb-admin',0],['smb-ransom',100],['smb-admin',6*3600],['smb-ransom',6*3600+100])); ok(of(twice).length===2&&of(twice).every(e=>e.sc==='wipe'&&e.t1-e.t0<200),'the same story twice in a day is told twice: '+JSON.stringify(of(twice).map(e=>[e.t0,e.t1])));
  const hr=await open(path.join(__dirname,'captures','host-risk.pcap')), h=of(hr).find(e=>e.ip==='192.168.20.37'); ok(h&&h.sc==='take','the intruder of the working day: '+say(hr)); ok(h&&h.groups.some(g=>g.ids.length===2&&g.ids.map(i=>hr.D[i].sig).sort().join()==='exfil,stage-out'),'reading and sending the same files is one piece of evidence'); ok(of(hr).length===1&&h.lim.includes('on'),'a story longer than four hours is told once: '+say(hr));
  for(const f of ['host-risk','peer-odd']){ const r=await open(path.join(__dirname,'captures',f+'.pcap')); ok(!of(r).some(e=>e.obs.some(o=>/^(host-risk|peer-odd)$/.test(r.D[o.d].sig))),f+': a sum of signs is not one more sign'); }

  // 3. healthy captures have none
  const nd=path.join(__dirname,'near'); for(const f of fs.readdirSync(nd)){ const r=await open(path.join(nd,f)); ok(!of(r).length,'incident in a healthy capture, '+f+': '+say(r)); }
  for(const f of ['before-change','office-incident']){ const r=await open(path.join(__dirname,'..','examples',f+'.pcap')); ok(!of(r).length,f+' has network faults, and no incident: '+say(r)); }

  // 4. every reference leads somewhere, nothing is said to be certain, and the text holds in three languages
  const all=[wipe,web,log,ssh,hr,await open(path.join(__dirname,'..','examples','intrusion-exercise.pcap'))]; ok(of(all[5])[0]&&of(all[5])[0].sc==='steps'&&of(all[5])[0].ip==='192.168.10.57','the exercise');
  for(const r of all) for(const e of of(r)){ const ids=e.obs.map(o=>o.d); ok(ids.every(i=>r.D[i])&&e.links.every(l=>ids.includes(l.a)&&ids.includes(l.b)&&l.a!==l.b)&&e.links.length===ids.length-1,'findings and links'); ok(e.conf==='c1'||e.conf==='c2','never certain'); ok(e.lim[0]==='intent'&&e.alt.length>1,'what weakens it, and what else it can be'); ok(e.groups.flatMap(g=>g.ids).sort().join()===[...ids].sort().join()&&e.groups.length>1,'each sign in one group'); ok(e.obs.every((o,i)=>!i||o.t>=e.obs[i-1].t),'in order of time');
    const at=new Map([...r.P].map(p=>[p.i,p.c])); ok(e.refs.length&&e.refs.every(x=>r.D[x.d].convs.has(at.get(x.no))),'the packets belong to the finding');
    for(const l of ['en','pt','es']){ I18N.lang=l; const t=Report.incidents(r,I18N.ms); ok(t&&!/undefined|NaN|\[object|\bic\.|\bph\./.test(t),l+': broken text'); } I18N.lang='en'; }
  { const j=Report.incidentsJson(wipe); ok(j.list[0].evidence.every(x=>wipe.D[x.finding].sig===x.signature)&&j.list[0].priority&&!/undefined|NaN/.test(JSON.stringify(j)),'JSON'); ok(Report.incidentsJson(back)===undefined||of(back).length,'a capture without incidents keeps the JSON as it was');
    const full=JSON.parse(Report.captureJson(wipe,{at:'',version:'x'})); ok(full.schema==='packettriage-analysis/1'&&full.incidents.list.length===1&&full.findings.length===wipe.D.length,'the report of the command line'); }

  // 5. what is not reliable lowers the confidence
  const ex=packets(fs.readFileSync(path.join(__dirname,'..','examples','intrusion-exercise.pcap'))), half=ex.a.length>>1, turned=await run(write(ex.h,ex.a.map((p,i)=>i>=half?{...p,t:p.t-5}:p))); ok(of(turned).length&&of(turned).every(e=>e.conf==='c1'&&e.lim.includes('time')),'a clock that went back: '+JSON.stringify(of(turned).map(e=>[e.conf,e.lim])));
  const cut=await Engine.analyze(await Engine.decode(new Uint8Array(write(ex.h,ex.a)),null,true,{max:Math.round(ex.a.length*.8)})); ok(of(cut).every(e=>e.conf==='c1'&&e.lim.includes('cut')),'a capture read in part');
  const parts=await run([write(ex.h,ex.a.slice(0,half)),write(ex.h,ex.a.slice(half))]), pe=of(parts)[0]; ok(pe&&pe.lim.includes('files')&&pe.refs.some(x=>x.file===1)&&pe.refs.every(x=>x.no>=1&&x.no<=half+1),'two files: each packet by its file and its number in it');

  // 6. the same input gives the same answer, in any language, and it survives the trip between threads
  { const b=join(['web-hit',0],['rev-shell',60]), x=JSON.stringify((await run(b)).incidents); I18N.lang='es'; const y=JSON.stringify((await run(b)).incidents); I18N.lang='en'; ok(x===y,'the language changes nothing'); const r=await run(b), take=Job.unpacker(); let z=null; for(const m of Job.pack(r)) z=take(structuredClone(m)); ok(JSON.stringify(z.incidents)===x,'the trip between threads'); }

  // 7. a crowd: the list has a limit, says how many were left out, and takes little time
  { const N=3000, D=[], C=[], sig=['brute','smb-admin','exfil','beacon'], risk=[], P={at:i=>({i:i+1})}; for(let h=0;h<N;h++){ const ip='10.'+(h>>8)+'.'+(h&255)+'.9', s=sig.map((g,k)=>{ const id=D.length; C.push({id,a:ip,b:'203.0.113.'+k,t0:k*60,t1:k*60+5,pk:[id]}); D.push({id,sig:g,t:k*60,on:k*60,convs:new Set([id]),p:{},conf:'c2'}); return {d:id,k:['cred','move','out','c2'][k],w:2,t:k*60}; }); risk.push({ip,s}); }
    const t=performance.now(), r=Engine.episodesOf({P,C,D,cap:{files:[]},stats:{},risk,rca:{links:[]},hosts:{list:[]}}), ms=performance.now()-t; ok(r.list.length===100&&r.more===N-100,'one hundred, and the others counted: '+r.list.length+' '+r.more); ok(ms<2000,'time: '+ms); }
  console.log(`${n} checks of correlated incidents: ${bad?bad+' failures':'all good'}`); process.exit(bad?1:0);
})();
