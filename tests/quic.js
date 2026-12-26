// node tests/quic.js  (needs Python with cryptography, scapy and aioquic)
// Boss Mode over UDP: real QUIC and HTTP/3, made by aioquic with new keys on each run, opened with the right keys, with the wrong ones, and with packets lost, late, repeated, cut and damaged.
const {Engine:E,I18N}=require('./load.js'), C=require('./pcap.js'), fs=require('fs'), os=require('os'), path=require('path'), {execFileSync}=require('child_process');
let bad=0,n=0; const ok=(c,m)=>{ n++; if(!c){ bad++; console.error('FAIL',m); } }, eq=(a,b,m)=>ok(JSON.stringify(a)===JSON.stringify(b),m+': '+JSON.stringify(a)+' instead of '+JSON.stringify(b));
const T=fs.mkdtempSync(path.join(os.tmpdir(),'pt-quic-')), HERE=path.join(__dirname,'..','examples'); execFileSync('python3',[path.join(__dirname,'quic.py'),T],{stdio:['ignore','ignore','inherit']});
const rd=f=>fs.readFileSync(path.join(T,f)), cap=rd('http3-exercise.pcap'), keys=rd('http3-exercise.keys').toString(), run=async(b,text)=>{ const r=E.analyze(await E.decode(new Uint8Array(b),null,true,text===undefined?{}:{boss:{text}})); r.src=b; return r; };
const tls=r=>r.C.filter(c=>c.tk), st=r=>{ const o={}; for(const c of tls(r)) o[c.tk.s]=(o[c.tk.s]||0)+1; return o; }, sigs=r=>r.D.map(d=>d.sig).sort(), badR=r=>tls(r).reduce((s,c)=>s+c.tk.bad,0), msgs=r=>Array.from(r.P,p=>(p.more||[]).filter(a=>a.k==='http')).flat().map(a=>a.me?a.me+' '+a.url:a.st+'').sort().join('\n');
const say=(r,L,text)=>E.reveal(new Uint8Array(r.src),r.cap,L.flatMap(c=>c.pk).map(i=>r.P.at(i).i).sort((a,b)=>a-b),{text}), ALL=['app-slow','exe-http','http-503','http-auth','tls-exp','web-attack'], FULL={open:40,nokey:2};
(async()=>{
  // the exercise
  const out=await run(cap); eq([sigs(out),tls(out).length],[[],0],'from the outside, nothing is wrong');
  const r=await run(cap,keys), all=msgs(r); eq([st(r),badR(r),r.notes[0]],[FULL,0,['bm.note',{n:40,m:42}]],'the key log opens what it has'); eq(sigs(r),ALL,'and the faults appear'); ok(tls(r).filter(c=>c.tk.s==='nokey').every(c=>c.sni==='bank.example.com'),'the bank stays closed, but its name is read');
  { const a=await run(fs.readFileSync(path.join(HERE,'http3-exercise.pcap')),fs.readFileSync(path.join(HERE,'http3-exercise.keys'),'utf8')); eq([st(a),sigs(a)],[FULL,ALL],'the pair kept in examples'); eq(st(await run(cap,fs.readFileSync(path.join(HERE,'http3-exercise.keys'),'utf8'))),{nokey:41,mid:1},'keys of another moment'); }
  { const w=await run(cap,keys.replace(/^(\S+ \S+ )(..)/gm,(x,a,b)=>a+(b==='00'?'01':'00'))); eq([st(w).bad>=39,sigs(w)],[true,[]],'secrets that do not fit'); eq(msgs(w),'','and no wrong text'); }
  { const s=D=>E.txt(r.D.find(d=>d.sig===D)); ok(/5\.\d+ s \(GET \/reports/.test(s('app-slow').w)&&/ 10 ms/.test(s('app-slow').w),'the wait and the network: '+s('app-slow').w); ok(/updater\.exe/.test(s('exe-http').w),'the program'); ok(/^POST \/login|24/.test(s('http-auth').w),'the denials'); }
  // a client that changes its address: one connection, two conversations, and the second one needs the packets of the first
  { const L=tls(r).filter(c=>c.tk.cn&&tls(r).some(x=>x!==c&&x.tk.cn===c.tk.cn)); eq([L.length,L.map(c=>c.a.startsWith('10.40.9.')),L[1].req.url],[2,[false,true],'/orders/4412/note'],'change of address'); eq((await say(r,L,keys)).filter(m=>!m.d).map(m=>m.line),['GET /','GET /cart','GET /orders/4412','POST /orders/4412/note'],'read as one'); }
  // what was said
  { const c=tls(r).find(c=>c.req&&c.req.url==='/login'||c.a==='10.40.1.77'), L=await say(r,[c],keys); eq([L.length,L[0].line,L[1].line,L[0].sid===L[1].sid],[54,'POST /login','401',true],'questions and answers'); const b=await E.bodyOf(L[0]); ok(/password=guess000/.test(b.t)&&!/guess000/.test(E.masked(b.t)),'the password can be covered'); }
  // packets lost, late, repeated, and answers written before the question
  const {h,a}=C.packets(cap), udp=a.map((p,i)=>i).filter(i=>a[i].d[23]===17&&(a[i].d.readUInt16BE(34)===443||a[i].d.readUInt16BE(36)===443));
  { const b=[...a]; for(let k=0;k+1<udp.length;k+=3){ const i=udp[k], j=udp[k+1]; [b[i],b[j]]=[{...b[j],t:b[i].t},{...b[i],t:b[j].t}]; } const x=await run(C.write(h,b),keys); eq([st(x),badR(x),msgs(x)===all],[FULL,0,true],'out of order'); }
  { const b=a.flatMap((p,i)=>i%2?[p]:[p,p]), x=await run(C.write(h,b),keys); eq([st(x),badR(x),msgs(x)===all],[FULL,0,true],'repeated'); }
  { const big=r.P.filter?r.C.find(c=>c.sni==='get.update-tools.example'):0, L=big.pk.map(i=>r.P.at(i)).filter(p=>p.dir===1&&p.pl>1100), gone=new Set([L[20].i,L[21].i,L[30].i]), x=await run(C.write(h,a.filter((p,i)=>!gone.has(i+1))),keys), c=x.C.find(c=>c.sni===big.sni); ok(c.tk.s==='open'&&c.tk.dn<big.tk.dn&&c.tk.dn>big.tk.dn*.8,'pieces of a download lost'); eq(sigs(x),ALL,'and the findings stay'); const m=(await say(x,[c],keys)).find(m=>m.d); ok(m.size===big.tk.dn||m.size>60000&&m.body.length<m.size,'the message says how much of it is shown'); }
  { const x=await run(C.write(h,a.filter((p,i)=>!udp.includes(i)||i%11)),keys), s=st(x), A=new Set(all.split('\n')); ok(s.open>25&&badR(x)===0,'1 in 11 lost: '+JSON.stringify(s)); ok(msgs(x).split('\n').every(m=>A.has(m)),'nothing is read that was not said'); }
  { const t=a[0].t+60, x=await run(C.write(h,a.filter(p=>p.t>t)),keys); ok(st(x).open>15&&Object.keys(st(x)).every(k=>['open','nokey','mid','half'].includes(k)),'capture that starts in the middle: '+JSON.stringify(st(x))); }
  { const c=r.C.find(c=>c.sni==='get.update-tools.example'), F=new Set(c.pk.map(i=>r.P.at(i).i)), x=await run(C.write(h,a.filter((p,i)=>F.has(i+1)).slice(6)),keys); eq(st(x),{mid:1},'without its first packets, it says why'); }
  { const x=await run(C.write(h,a.map(p=>({...p,d:p.d.subarray(0,200)}))),keys); eq([Object.keys(st(x)).includes('bad'),sigs(x).filter(s=>s!=='app-slow').length],[false,0],'packets cut short: '+JSON.stringify(st(x))); }
  // each way of speaking QUIC
  { const b=rd('quic-kinds.pcap'), k=rd('quic-kinds.keys').toString(), x=await run(b,k), L=tls(x), by=s=>L.find(c=>c.sni===s+'.example.com'); eq([L.filter(c=>c.tk.s!=='open').map(c=>c.sni),badR(x)],[[],0],'all of them open');
    for(const v of ['v1','v2']) for(const [s,name] of [['aes128','AES-128-GCM'],['aes256','AES-256-GCM'],['chacha','ChaCha20-Poly1305']]){ const c=by(s+'.'+v); eq([c.tk.q,E.suiteName(c.tk.cs)],[v,name],'version and cipher'); }
    for(const c of L.filter(c=>/aes|chacha|port|agreed|retry/.test(c.sni))){ const M=await say(x,[c],k); eq([M.map(m=>m.line),M.map(m=>m.size)],[['GET /of/'+c.sni,'200','POST /up','201'],[0,36003+c.sni.length,42000,8]],c.sni); }
    eq([by('port').port,by('agreed').tk.q],[4433,'v2'],'another port, and a version agreed on the way'); eq((await say(x,[by('raw')],k)).map(m=>[m.d,m.line,Buffer.from(m.body).toString()]),[[0,'','GET /raw\r\n'],[1,'','raw answer']],'not HTTP/3: shown as it came');
    ok(by('closed').pk.some(i=>/H3_/.test(E.info(x.P.at(i)))),'the reason of the end'); ok(/GET \/first[\s\S]*GET \/k3[\s\S]*GET \/second/.test(msgs(x)),'the same addresses twice, and four changes of keys');
    const {h:H,a:B}=C.packets(b), g=[]; for(let i=0;i<B.length;i++){ g.push(B[i]); if(i%4===0) g.push(B[i]); } const y=await run(C.write(H,g),k); eq([badR(y),msgs(y)===msgs(x)],[0,true],'repeated, all of them'); }
  eq(st(await run(rd('quic-other.pcap'),keys)),{qver:1},'an old draft');
  // damaged at random, with the keys: never an error
  { let s=9; const rnd=m=>(s=(s*1103515245+12345)&0x7fffffff)%m, k=rd('quic-kinds.keys').toString()+keys, two=[cap,rd('quic-kinds.pcap')]; for(let q=0;q<30;q++){ const b=Buffer.from(two[q&1]); for(let j=0;j<60;j++) b[24+rnd(b.length-24)]=rnd(256); try{ await run(b,k); }catch(e){ if(!/^err\./.test(e.message)){ ok(false,'damaged '+q+': '+e.stack); break; } } } ok(true,'damaged'); }
  for(const l of ['en','pt','es']){ I18N.lang=l; ok(r.D.every(d=>{ const x=E.txt(d); return x.t&&!/[{}]/.test(x.t+x.w); }),'texts '+l); }
  fs.rmSync(T,{recursive:true,force:true}); console.log(`${n-bad} of ${n} checks passed`); process.exit(bad?1:0);
})().catch(e=>{ console.error(e); process.exit(1); });
