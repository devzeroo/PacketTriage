/* Reports built from results alone, so that the page and the command line write the same text.
   One HTML is the source of all formats: the PDF and the Markdown are made from it. */
const Report=(()=>{
  const esc=I18N.esc, tr=I18N.tr, pc=v=>v==null?'–':I18N.fix(v*100,v&&v<.1?2:1)+'%';
  const CSS='body{font:14px/1.5 system-ui,sans-serif;color:#1a293c;max-width:1000px;margin:32px auto;padding:0 20px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 10px;border-bottom:1px solid #dce3ed;padding-bottom:6px}h3{font-size:15px;margin:18px 0 4px}p{margin:4px 0}table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{text-align:left;vertical-align:top;border-bottom:1px solid #dce3ed;padding:6px 8px;overflow-wrap:break-word}th{color:#5c7088}.mut{color:#5c7088}.v{font-size:20px;font-weight:700}.fail{color:#c63840}.degr{color:#a56513}.pass{color:#16845b}code{font:12px ui-monospace,monospace;overflow-wrap:anywhere}article{break-inside:avoid}@media print{body{margin:0;max-width:none}}';
  const page=(title,body)=>`<!DOCTYPE html><html lang="${{en:'en',pt:'pt-BR',es:'es'}[I18N.lang]}"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style></head><body>\n${body}\n</body></html>`;
  const table=(h,r)=>r.length?`<table><thead><tr>${h.map(x=>`<th>${esc(x)}</th>`).join('')}</tr></thead><tbody>${r.map(x=>`<tr>${x.map(v=>`<td>${v}</td>`).join('')}</tr>`).join('')}</tbody></table>`:'';
  // a measure of the validation, as text: value and variation
  const show=(k,v)=>v==null?'–':k==='loss'||k==='ok'?pc(v):k==='cpm'?I18N.fix(v,1):k==='bpm'?I18N.size(v):I18N.ms(v);
  const vary=(k,a,b)=>{ if(a==null||b==null) return '–'; const s=x=>(x>0?'+':'')+x; if(k==='loss'||k==='ok') return s(I18N.fix((b-a)*100,Math.abs(b-a)<.1?2:1))+' pp'; if(!a) return b?'–':'0%'; const p=(b/a-1)*100; return s(I18N.fix(p,Math.abs(p)<10?1:0))+'%'; };
  const label=(k,q)=>tr('va.k.'+k,{q}), bad=(x,q)=>x.ck.filter(c=>c.st==='fail'||c.st==='degr').map(c=>label(c.k,q)+': '+show(c.k,c.a)+' → '+show(c.k,c.b)+' ('+vary(c.k,c.a,c.b)+')');
  const V={pass:'va.pass',degr:'va.degr',fail:'va.fail',none:'va.nov'};
  // v: result of Engine.validate. o: {a, b: names of the captures, at: when}
  function validation(v,o){
    const q=v.crit.q, c=v.crit, lim=['rtt','ttfb','dns'].map(k=>[esc(label(k,q)),'+'+c[k].pct+'%, +'+I18N.ms(c[k].abs)]).concat([['loss',c.loss.pp],['ok',c.ok.pp]].map(([k,x])=>[esc(label(k,q)),x+' pp']));
    return `<h1>${esc(tr('va.rep'))}</h1><p class="v ${v.st}">${esc(tr(V[v.st]))}</p><p>${esc(tr(V[v.st]==='va.nov'?'va.novd':V[v.st]+'d'))}</p>
${table([tr('m.a'),tr('m.b')],[[esc(o.a),esc(o.b)]])}<p>${esc(tr('va.cnt',{p:v.n.pass,d:v.n.degr,f:v.n.fail,o:v.n.other}))}.</p>${v.miss.length?`<p class="fail">${esc(tr('va.miss',{x:v.miss.join(', ')}))}</p>`:''}
<h2>${esc(tr('va.met'))}</h2>${table([tr('va.met'),tr('va.bef'),tr('va.aft'),tr('va.var')],v.sum.map(s=>[esc(label(s.k,q)),show(s.k,s.a),show(s.k,s.b),vary(s.k,s.a,s.b)]))}
<h2>${esc(tr('va.serv'))}</h2>${table([tr('va.serv'),tr('va.res'),tr('va.why')],v.rows.slice(0,500).map(r=>[esc((r.name?r.name+' ':'')+r.ip+(r.port?':'+r.port:'')+(r.need?' ('+tr('va.req')+')':'')+(r.was?' ('+tr('va.was',{x:r.was})+')':'')),`<span class="${r.st}">${esc(tr('va.s.'+r.st))}</span>`,esc(bad(r,q).join('; '))]))}
${v.newBad.length?`<h2>${esc(tr('va.newbad'))}</h2><ul>${v.newBad.map(d=>`<li>${esc(Engine.txt(d).t)}</li>`).join('')}</ul>`:''}
${v.notes.length?v.notes.map(n=>`<p class="mut">${esc(tr(n[0],n[1]))}</p>`).join(''):''}
<h2>${esc(tr('va.crit'))}</h2>${table([tr('va.met'),tr('va.var')],lim)}<p class="mut">${esc(tr('va.min'))}: ${c.min}. ${c.need.length?esc(tr('va.req')+': '+c.need.join(', '))+'. ':''}${c.map.length?esc(c.map.join(', '))+'.':''}</p>
<p class="mut">${esc(o.at||'')} ${esc(o.sign||'')}</p>`;
  }
  const json=(v,o)=>JSON.stringify({schema:'packettriage-validation/1',generated_utc:o.at||'',tool:{name:'PacketTriage',version:o.version||''},before:o.a,after:o.b,result:{pass:'approved',degr:'degraded',fail:'failed',none:'undecided'}[v.st],counts:{approved:v.n.pass,degraded:v.n.degr,failed:v.n.fail,undecided:v.n.other},criteria:v.crit,required_missing:v.miss,metrics:v.sum.map(s=>({metric:s.k,before:s.a,after:s.b})),services:v.rows.map(r=>({ip:r.ip,port:r.port,protocol:r.proto,name:r.name||'',required:r.need,previous_address:r.was||undefined,result:{pass:'approved',degr:'degraded',fail:'failed',gone:'not seen',new:'new',none:'not measured'}[r.st],checks:r.ck.map(c=>({metric:c.k,before:c.a,after:c.b,samples_before:c.na,samples_after:c.nb,result:{pass:'ok',degr:'degraded',fail:'failed',few:'few samples',none:'not measured'}[c.st]}))})),new_findings:v.newBad.map(d=>({signature:d.sig,title:Engine.txt(d).t}))},null,2)+'\n';
  // findings of one capture, for the command line
  function capture(R,o){
    return `<h1>${esc(tr('rp.t',{x:o.name}))}</h1><p class="mut">${esc(tr('x.meta',{n:R.stats.n,c:R.C.length,b:R.stats.bytes,d:R.stats.dur})+(R.cap.t0>1e8?tr('x.from',{t:I18N.time(R.cap.t0)}):'.'))}</p>${R.notes.map(n=>`<p>${esc(tr(n[0],n[1]))}</p>`).join('')}
<h2>${esc(tr('d.list'))}</h2>${R.D.map((d,i)=>{ const x=Engine.txt(d); return `<article><h3>${i+1}. [${esc(tr('sv.'+d.sev))}] ${esc(x.t)}</h3><p>${esc(x.w)}</p><p class="mut">${esc([tr(d.conf),...x.up,...x.dn].join('. '))}</p><ul>${x.x.map(y=>`<li>${esc(y.replace(/`/g,''))}</li>`).join('')}</ul><pre>${esc(d.ws)}</pre></article>`; }).join('')||`<p>${esc(tr('v.none'))}.</p>`}
<p class="mut">${esc(o.sign||'')}</p>`;
  }
  const change=c=>tr(c.k==='ttl'&&!(c.hops>0)?'pt.c.ttl0':'pt.c.'+c.k,{n:c.hops,a:c.a===''?(c.from||[]).slice(0,3).join(', ')+((c.from||[]).length>3?'…':''):c.a,b:c.b});
  // x: result of Engine.points. o: {a, b: names of the captures, ra: analysis of A}
  function points(x,o){
    const lost=x.ok?x.ab.lost+x.ba.lost:0, t=v=>v==null?'–':I18N.ms(v), top=`<h1>${esc(tr('pt.t'))}</h1>${table([tr('pt.a'),tr('pt.b')],[[esc(o.a),esc(o.b)]])}`; if(!x.ok) return top+`<p class="v fail">${esc(tr('pt.no'))}</p>`;
    const dir=(l,d)=>[l,I18N.num(d.n),I18N.num(d.lost)+(d.n?' ('+pc(d.lost/d.n)+')':''),I18N.num(d.odd),t(d.p50),t(d.p95),t(d.max)], bad=x.rows.filter(r=>r.lost[0]+r.lost[1]).slice(0,200);
    return `${top}<p class="v ${lost?'fail':'pass'}">${esc(tr(lost?'pt.h.loss':'pt.h.ok',{n:lost}))}</p><p>${esc([tr('pt.sum',{n:x.convs[0],x:I18N.num(x.nat)}),Math.abs(x.off)<.0005?tr('pt.clock0'):tr(x.off>0?'pt.clock':'pt.clockn',{t:t(Math.abs(x.off))}),tr(x.two?'pt.half':'pt.one'),tr('pt.win',{a:t(x.win[0]),b:t(x.win[1])})].join(' '))}</p>
${table(['pt.dir','pt.pk','pt.lost','pt.odd','pt.p50','pt.p95','pt.max'].map(k=>tr(k)),[dir('A → B',x.ab),dir('B → A',x.ba)])}
${x.seg?`<h2>${esc(tr('pt.seg'))}</h2>${table([tr('pt.near'),tr('pt.mid'),tr('pt.far')],[[t(x.seg.near),t(x.seg.mid),t(x.seg.far)]])}`:''}
<h2>${esc(tr('pt.ch'))}</h2>${x.ch.length?`<ul>${x.ch.slice(0,20).map(c=>`<li>${esc(change(c)+' '+(c.fw===undefined?'':c.fw?'A → B, ':'B → A, ')+tr('pt.nconv',{n:c.n}))}</li>`).join('')}</ul>`:`<p>${esc(tr('pt.noch'))}</p>`}
${bad.length?`<h2>${esc(tr('pt.rows'))}</h2>${table([tr('cv.t'),tr('pt.lost'),'A → B','B → A'],bad.map(r=>{ const c=o.ra.C[r.a], d=z=>z?t(z.p50)+' / '+t(z.p95):'–', at=(i,p)=>(p&&i.includes(':')?'['+i+']':i)+(p?':'+p:''); return [esc(at(c.a,c.cp)+' → '+at(c.b,c.port)),I18N.num(r.lost[0]+r.lost[1])+' / '+I18N.num(r.n[0]+r.n[1]),d(r.d[0]),d(r.d[1])]; }))}`:''}
<p>${esc(tr('pt.onlyA',{n:x.onlyA.length}))}. ${esc(tr('pt.onlyB',{n:x.onlyB.length}))}.</p><p class="mut">${esc(o.sign||'')}</p>`;
  }
  const pointsJson=(x,o)=>{ const d=y=>({packets:y.n,lost:y.lost,appeared:y.odd,delay_p50_s:y.p50,delay_p95_s:y.p95,delay_max_s:y.max}); return JSON.stringify({schema:'packettriage-points/1',generated_utc:o.at||'',tool:{name:'PacketTriage',version:o.version||''},a:o.a,b:o.b,matched:x.ok,...(x.ok?{clock_offset_s:x.off,both_directions:x.two,a_to_b:d(x.ab),b_to_a:d(x.ba),connect_time_s:x.seg?{before_a:x.seg.near,between:x.seg.mid,after_b:x.seg.far}:null,conversations:{both:x.convs[0],only_a:x.onlyA.length,only_b:x.onlyB.length,translated:x.nat},changes:x.ch.map(c=>({kind:c.k,from:c.a||c.from||'',to:c.b,direction:c.fw===undefined?undefined:c.fw?'a_to_b':'b_to_a',conversations:c.n}))}:{})},null,2)+'\n'; };
  const captureJson=(R,o)=>JSON.stringify({schema:'packettriage-analysis/1',generated_utc:o.at||'',language:I18N.lang,tool:{name:'PacketTriage',version:o.version||''},files:o.files||[],packets:R.stats.n,packets_in_file:R.cap.no,conversations:R.C.length,bytes:R.stats.bytes,duration_s:+R.stats.dur.toFixed(6),first_packet_utc:R.cap.t0>1e8?I18N.iso(R.cap.t0):null,limits:R.notes.map(n=>tr(n[0],n[1])),
    findings:R.D.map(d=>{ const x=Engine.txt(d); return {signature:d.sig,severity:SEV[d.sev],confidence:CONF[d.conf]||d.conf,title:x.t,evidence:x.w,for:x.up,against:x.dn,causes:x.c,next_steps:x.x,occurrences:d.n,conversations:d.convs.size,first_s:+d.on.toFixed(6),wireshark_filter:d.ws,mitre_attack:Engine.attack(d.sig).map(t=>t.id)}; }),
    signatures:Object.fromEntries([['matched','hit'],['checked_and_absent','clear'],['not_evaluated','na']].map(([k,v])=>[k,R.sigs.filter(s=>s.state===v).map(s=>s.id)])),...(o.logs?{logs:o.logs}:{})},null,2)+'\n';
  const SEV={crit:'broken',warn:'attention',info:'note'}, CONF={c3:'written in the packets',cv:'more than one sign agrees',c2:'fits the packets',c1:'clue'};
  const md=html=>Pdf.blocks(html).map(b=>b.k==='v'?'**'+b.t+'**':b.k==='h1'?'# '+b.t:b.k==='h2'?'## '+b.t:b.k==='h3'?'### '+b.t:b.k==='li'?(b.n?b.n+'. ':'- ')+b.t:b.k==='pre'?'`'+b.t+'`':b.k==='table'?(()=>{ const c=v=>String(v).replace(/\|/g,'\\|'), h=b.head||b.rows[0].map(()=>''); return `| ${h.map(c).join(' | ')} |\n|${h.map(()=>'---').join('|')}|\n`+b.rows.map(r=>`| ${r.map(c).join(' | ')} |`).join('\n'); })():b.t).join('\n\n').replace(/^(- .*)\n\n(?=- )/gm,'$1\n')+'\n';
  return {page,validation,json,capture,captureJson,points,pointsJson,change,md,show,vary,label,bad};
})();
