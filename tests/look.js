// node tests/look.js  (after python3 build.py; needs Playwright)
// The Cyber Punk look: the button turns it on and off, it is remembered, and the normal look comes back as it was.
let pw; try{ pw=require('playwright'); }catch{ pw=require('/opt/node22/lib/node_modules/playwright'); }
const path=require('path'), X=path.join(__dirname,'..','examples','boss-mode-exercise'), PAGE='file://'+path.join(__dirname,'..','dist','index.html');
let bad=0,n=0; const eq=(a,b,m)=>{ n++; if(JSON.stringify(a)!==JSON.stringify(b)){ bad++; console.error('FAIL',m+': '+JSON.stringify(a)+' instead of '+JSON.stringify(b)); } };
(async()=>{
  const b=await pw.chromium.launch(), err=[], p=await (await b.newContext({viewport:{width:1440,height:900},reducedMotion:'reduce'})).newPage(); p.on('pageerror',e=>err.push(e.message)); p.on('console',m=>m.type()==='error'&&err.push(m.text()));
  const ready=()=>p.waitForFunction(()=>document.querySelector('#bD').textContent), now=()=>p.evaluate(()=>{ const d=document.documentElement.dataset, t=i=>document.querySelector(i).textContent; return [d.mode,d.skin||'',t('#cyb'),t('#t-boss span'),t('#bmk')]; });
  const plain=['light','','Cyber Punk','Boss Mode','+ Boss Mode'], punk=['dark','cyber','Boring Mode','NSA Mode','+ NSA Mode'];
  await p.goto(PAGE); await ready(); await p.click('#mode'); eq(await now(),plain,'light, normal');
  await p.click('#cyb'); eq(await now(),punk,'Cyber Punk'); eq(await p.locator('#mode').isVisible(),false,'it is always dark'); await p.reload(); await ready(); eq(await now(),punk,'remembered');
  for(const t of ['diagnosis','signatures','assets','security','graph','global','compare','reports','traffic']){ await p.click('#t-'+t); eq(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'fits: '+t); }
  // the nickname is for the screen: what is exported says Boss Mode
  await p.setInputFiles('#filei',[X+'.pcap',X+'.keys']); await p.waitForFunction(()=>/✓/.test(document.querySelector('#bmk').textContent)&&!document.querySelector('#notes').hidden); eq(await p.locator('#notes').innerText().then(t=>/^NSA Mode/.test(t)),true,'the note on the screen');
  await p.click('#t-reports'); const f=p.waitForEvent('download'); await p.locator('#p-reports button.pri').first().click(); const html=require('fs').readFileSync(await (await f).path(),'utf8'); eq([/Boss Mode/.test(html),/NSA Mode/.test(html)],[true,false],'the report');
  await p.click('#cyb'); eq((await now()).slice(0,4),plain.slice(0,4),'back to light'); eq(await p.locator('#notes').innerText().then(t=>/^Boss Mode/.test(t)),true,'and the note');
  for(const w of [1000,390]){ await p.setViewportSize({width:w,height:800}); eq([await p.locator('#cyb').isVisible(),await p.evaluate(()=>!!document.querySelector('main>footer #cyb'))],[true,w<=850],'the button, in the menu or at the end of the page, at '+w); await p.click('#cyb'); eq(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'fits at '+w); if(w<=850) eq(await p.evaluate(()=>document.querySelector('#cyb').offsetWidth===document.querySelector('#file').offsetWidth),true,'from side to side at '+w); }
  eq(err,[],'no error'); await b.close(); console.log(`${n-bad} of ${n} checks passed`); process.exit(bad?1:0);
})().catch(e=>{ console.error(e); process.exit(1); });
