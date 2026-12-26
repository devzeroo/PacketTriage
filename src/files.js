  /* ---------- files that crossed the network ----------
     The capture is read a second time, only when the person asks, and every file is put together again: what a page sent or received over HTTP/1,
     HTTP/2 and HTTP/3, FTP transfers and the attachments of e-mails sent over SMTP. With Boss Mode, what was inside TLS and QUIC too. Here stream.js hands over the bytes
     of each direction in order, and says when some are missing. A file is hashed as it goes by and nothing of it is kept, unless it was asked for.
     The hash is only given when the file is whole: the one of a damaged file would match nothing, and look like an answer. */
  const FMAX=20000, HEAD1=65536, KEEPZ=64<<20, MAIL=64<<20, SNIFF=4096;
  const grown=(a,b,o,e)=>{ const r=new Uint8Array((a?a.length:0)+e-o); if(a) r.set(a); r.set(b.subarray(o,e),a?a.length:0); return r; };
  const seek=(b,o,e,s)=>{ const n=s.length, c=s.charCodeAt(0); for(let i=o;i+n<=e;i++){ if(b[i]!==c) continue; let k=1; while(k<n&&b[i+k]===s.charCodeAt(k)) k++; if(k===n) return i; } return -1; };
  const u8text=(b,o,e)=>new TextDecoder().decode(b.subarray(o,e)), pairs=t=>{ const m=new Map(); for(const l of t.replace(/\r?\n[ \t]+/g,' ').split(/\r?\n/)){ const k=l.indexOf(':'); if(k>0&&!m.has(l.slice(0,k).toLowerCase())) m.set(l.slice(0,k).toLowerCase(),l.slice(k+1).trim()); } return m; };

  /* names */
  const pct=(s,cs)=>{ const b=Uint8Array.from(s.replace(/%([0-9a-f]{2})/gi,(x,h)=>String.fromCharCode(parseInt(h,16))),c=>c.charCodeAt(0)&255); try{ return new TextDecoder(cs||'utf-8').decode(b); }catch{ return latin(b,0,b.length); } };
  const words=s=>s.replace(/(=\?[^?]+\?[bq]\?[^?]*\?=)\s+(?==\?)/gi,'$1').replace(/=\?([^?*]+)(?:\*[^?]*)?\?([bq])\?([^?]*)\?=/gi,(x,cs,k,t)=>{ try{ return pct(/b/i.test(k)?[...atob(t)].map(c=>'%'+hex2(c.charCodeAt(0))).join(''):t.replace(/_/g,' ').replace(/=([0-9a-f]{2})/gi,'%$1'),cs); }catch{ return x; } }); // RFC 2047
  // a parameter of a header, such as filename: plain, in quotes, or in the pieces of RFC 2231
  function param(h,k){
    const P={}; for(const m of (h||'').matchAll(/;\s*([\w!#$&+.^`|~*-]+)\s*=\s*("(?:[^"\\]|\\.)*"|[^;]*)/g)) P[m[1].toLowerCase()]=m[2][0]==='"'?m[2].slice(1,-1).replace(/\\(["\\])/g,'$1'):m[2].trim();
    const ext=v=>{ const m=/^([^']*)'[^']*'([\s\S]*)$/.exec(v); return m?pct(m[2],m[1]):pct(v); };
    if(P[k+'*']!==undefined) return ext(P[k+'*']); if(P[k+'*0']!==undefined||P[k+'*0*']!==undefined){ let s='', enc=0; for(let i=0;i<50;i++){ if(P[k+'*'+i+'*']!==undefined){ s+=P[k+'*'+i+'*']; enc=1; } else if(P[k+'*'+i]!==undefined) s+=P[k+'*'+i]; else break; } return enc?ext(s):s; }
    return P[k]===undefined?'':words(P[k]);
  }
  // A name that any system can write: no folders, no control characters, none of those that turn the text around, no reserved word
  function safeName(s){ s=String(s||'').normalize('NFC').replace(/^.*[\\/]/,'').replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g,'').replace(/[<>:"|?*]/g,'_').replace(/^[. ]+|[. ]+$/g,''); if(/^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(s)) s='_'+s; if(s.length>120){ const x=/\.[^.]{1,10}$/.exec(s); s=x?s.slice(0,120-x[0].length)+x[0]:s.slice(0,120); } return s; }
  const extOf=s=>(/\.([a-z0-9]{1,8})$/i.exec(s)||['',''])[1].toLowerCase();

  /* What the file is, by its first bytes, and not by what its name or the server says. [family, kind]; the texts are in ui-files.js */
  const MAGIC=[['7f454c46','exe','elf'],['feedface','exe','mach'],['feedfacf','exe','mach'],['cefaedfe','exe','mach'],['cffaedfe','exe','mach'],['6465780a','exe','dex'],['0061736d','web','wasm'],['4c0000000114020','exe','lnk'],['25504446','pdf','pdf'],['7b5c727466','office','rtf'],['377abcaf271c','arc','7z'],['526172211a07','arc','rar'],['1f8b','arc','gz'],['425a68','arc','bz2'],['fd377a585a00','arc','xz'],['28b52ffd','arc','zst'],['4d534346','arc','cab'],['213c617263683e','arc','ar'],
    ['89504e470d0a1a0a','img','png'],['ffd8ff','img','jpg'],['47494638','img','gif'],['00000100','img','ico'],['49492a00','img','tif'],['4d4d002a','img','tif'],['774f4646','font','font'],['774f4632','font','font'],['4f54544f','font','font'],['0001000000','font','font'],['494433','av','mp3'],['4f676753','av','ogg'],['1a45dfa3','av','mkv'],['d4c3b2a1','data','pcap'],['a1b2c3d4','data','pcap'],['0a0d0d0a','data','pcap']];
  const SCRIPT={ps1:'ps',psm1:'ps',vbs:'vbs',vbe:'vbs',wsf:'vbs',bat:'bat',cmd:'bat',hta:'hta',sh:'sh',py:'py',jse:'js',js:'js'}, EXEX=/^(exe|dll|sys|scr|com|ocx|cpl|msi|msix|drv|efi|elf|so|bin|run|out|apk|dex|dylib|o|ko|pyd|mui|ax|node|upd|tmp|dat|img|update|lnk|)$/;
  function sniff(h,name,ct){
    const x=extOf(name), hx=hexs(h,0,Math.min(16,h.length)), t=(ct||'').toLowerCase().split(';')[0].trim(), n=h.length; if(!n) return ['data','empty'];
    if(h[0]===77&&h[1]===90) { const p=n>63?le32(h,60):0; return ['exe',p>63&&p+24<n&&h[p]===80&&h[p+1]===69&&!h[p+2]?(h[p+22]|h[p+23]<<8)&0x2000?'dll':'pe':'mz']; }
    if(hx.startsWith('cafebabe')) return ['exe',n>7&&u16(h,6)>=45?'class':'mach'];
    if(hx.startsWith('504b0304')||hx.startsWith('504b0506')){ const s=latin(h,0,n); if(/word\/|xl\/|ppt\/|\[Content_Types\]\.xml/.test(s)||/^(doc|dot|xls|xlt|xla|ppt|pot|pps)[xmb]$/.test(x)) return ['office',/vbaProject/.test(s)||/^(doc|dot|xls|xlt|ppt|pot|pps|xla)m$/.test(x)?'ooxmlm':'ooxml']; if(/AndroidManifest\.xml/.test(s)||x==='apk') return ['exe','apk']; if(/META-INF\/|\.class/.test(s)&&x!=='zip'||x==='jar') return ['exe','jar']; if(/mimetypeapplication\/vnd\.oasis/.test(s)) return ['office','odf']; if(/mimetypeapplication\/epub/.test(s)) return ['office','epub']; return ['arc','zip']; }
    if(hx.startsWith('d0cf11e0a1b11ae1')) return x==='msi'||x==='msp'||/msi/.test(t)?['exe','msi']:x==='msg'?['office','msg']:['office','ole'];
    if(hx.startsWith('52494646')&&n>11){ const k=latin(h,8,12); return k==='WEBP'?['img','webp']:['av',k==='WAVE'?'wav':'avi']; } if(n>11&&latin(h,4,8)==='ftyp') return /avif|heic|mif1/.test(latin(h,8,12))?['img','webp']:['av','mp4']; if(h[0]===66&&h[1]===77&&n>14&&!h[6]&&!h[7]&&!h[8]&&!h[9]) return ['img','bmp'];
    if(n>262&&latin(h,257,262)==='ustar') return ['arc','tar']; for(const [m,a,b] of MAGIC) if(hx.startsWith(m)) return [a,b];
    let odd=0; const z=Math.min(n,2000), wide=(h[0]===255&&h[1]===254)||(h[0]===254&&h[1]===255); for(let i=0;i<z;i++) if(h[i]<9||h[i]>13&&h[i]<32&&h[i]!==27||h[i]===127) odd++; if(odd>z*.02&&!wide) return /protobuf|grpc|ocsp|pkix|pkcs|dns-message|x-x509/.test(t)?['data','bin']:['bin','bin'];
    const s=wide?new TextDecoder(h[0]===255?'utf-16le':'utf-16be').decode(h.subarray(0,n&~1)):latin(h,0,n), page=/javascript|ecmascript|css/.test(t);
    if(/^#!/.test(s)) return ['script',/python/.test(s.slice(0,80))?'py':'sh']; if(/<hta:application/i.test(s)) return ['script','hta']; if(SCRIPT[x]&&(x!=='js'||!page)) return ['script',SCRIPT[x]]; if(/^\s*@echo off/i.test(s)) return ['script','bat'];
    if(!page&&!/^\s*(<|\{|\[)/.test(s)){ if(/\b(Invoke-Expression|Invoke-WebRequest|IEX\s*\(|DownloadString|FromBase64String|New-Object\s+[\w.]*Net\.|Set-ExecutionPolicy)/i.test(s)) return ['script','ps']; if(/\b(CreateObject\s*\(|WScript\.|On Error Resume Next)/i.test(s)) return ['script','vbs']; }
    if(/^-----BEGIN /.test(s)) return ['data','pem']; if(/css/.test(t)||x==='css') return ['web','css']; if(page||x==='js'||x==='mjs') return ['web','jsw']; if(/^\ufeff?\s*(<!doctype html|<html|<head|<body)/i.test(s)||/html/.test(t)) return ['web','html']; if(/svg/.test(t)||/^\s*(<\?xml[^>]*>\s*)?<svg/i.test(s)) return ['img','svg'];
    if(/json/.test(t)||/^\s*[[{]\s*["\]}{[\d]/.test(s)) return ['data','json']; if(/^\s*<\?xml|^\s*<[a-z][\w:.-]*[\s>]/i.test(s)||/xml/.test(t)) return ['data','xml']; if(x==='csv'||/csv/.test(t)) return ['text','csv']; return ['text','txt'];
  }
  // what the name or the server said, when it is something harmless and the content is not
  const TAME=/^(jpe?g|png|gif|bmp|webp|ico|svg|txt|log|csv|json|xml|html?|css|pdf|docx?|xlsx?|pptx?|mp[34]|avi|wav|ogg|woff2?|ttf)$/;
  function pretends(k,name,ct){ if(k[0]!=='exe'&&k[0]!=='script') return ''; const x=extOf(name), t=(ct||'').toLowerCase().split(';')[0].trim(); if(TAME.test(x)&&!EXEX.test(x)) return '.'+x; return k[0]==='exe'&&/^(image|audio|video|font|text)\//.test(t)||/^(image|audio|video|font)\//.test(t)?t:''; }
  // programs, scripts, documents, compressed files and anything with a name of its own come first; the parts of a page and the answers of an API do not
  const RISK=new Set(['exe','script','office','pdf','arc','bin']);

  /* the attachments of a message, or the files of a form: MIME (RFC 2045) */
  function unb64(b,o,e){ const T=unb64.t||(unb64.t=Uint8Array.from({length:256},(_,i)=>{ const k='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'.indexOf(String.fromCharCode(i)); return k<0?255:k; })), r=new Uint8Array(Math.ceil((e-o)*3/4)+3); let n=0,v=0,k=0; for(let i=o;i<e;i++){ if(b[i]===61) break; const x=T[b[i]]; if(x===255) continue; v=v<<6|x; if(++k===4){ r[n++]=v>>16; r[n++]=v>>8; r[n++]=v; v=k=0; } } if(k===2) r[n++]=v>>4; else if(k===3){ r[n++]=v>>10; r[n++]=v>>2; } return r.subarray(0,n); }
  function unqp(b,o,e){ const r=new Uint8Array(e-o); let n=0; for(let i=o;i<e;i++){ if(b[i]!==61){ r[n++]=b[i]; continue; } if(b[i+1]===13&&b[i+2]===10){ i+=2; continue; } if(b[i+1]===10){ i++; continue; } const h=parseInt(latin(b,i+1,Math.min(e,i+3)),16); if(h===h&&i+2<e){ r[n++]=h; i+=2; } else r[n++]=61; } return r.subarray(0,n); }
  function mime(b,s,e,see,depth=0,head=null){
    if(!head){ if(b[s]===13&&b[s+1]===10){ head=new Map(); s+=2; } else { let h=seek(b,s,Math.min(e,s+HEAD1),'\r\n\r\n'); if(h<0) return; head=pairs(u8text(b,s,h)); s=h+4; } }
    const ct=head.get('content-type')||'', cd=head.get('content-disposition')||'', bnd=/^multipart\//i.test(ct)?param(';'+ct.replace(/^[^;]*;?/,''),'boundary'):'', enc=(head.get('content-transfer-encoding')||'').toLowerCase().trim();
    if(bnd&&depth<8){ const m='--'+bnd; let p=s; const next=q=>{ for(;;){ const i=seek(b,q,e,m); if(i<0||i===s||b[i-1]===10) return i; q=i+1; } }; p=next(p); while(p>=0){ let q=p+m.length; if(b[q]===45&&b[q+1]===45) return; while(q<e&&b[q]!==10) q++; q++; const z=next(q); if(z<0) return see.torn&&see.torn(); mime(b,q,z-(b[z-2]===13?2:1),see,depth+1); p=z; } return; }
    const name=param(cd,'filename')||param(ct,'name'); if(/^message\/rfc822/i.test(ct)&&depth<8&&!name) return mime(b,s,e,see,depth+1);
    if(name&&e>s) see(name,ct.split(';')[0].trim(),enc==='base64'?unb64(b,s,e):enc==='quoted-printable'?unqp(b,s,e):b.subarray(s,e));
  }

  // want: null to list; or a set of keys, whose content is kept
  function collector(want){
    const L=[], FTP=new Map(), PART=new Map(); let jobs=[], over=0, last=0; let now=0; const upto=(f,i)=>{ i=Math.max(i,now); if(i>f.e) f.e=i; }; // now: the packet being read. What TLS had inside comes with the packet where the record began
    // one file. up: 1 when the client sent it
    function open(st,pk,p,up,x){
      const c=up?[pk.src,pk.sp,pk.dst,pk.dp]:[pk.dst,pk.dp,pk.src,pk.sp], id=pk.i+(st.dec?'t':'')+'/'; if(id===last) open.n++; else { last=id; open.n=0; } const key=st.key||id+open.n;
      return {key,i:pk.i,e:pk.i,t:pk.t,p,tls:st.dec?1:0,up,a:c[0],ap:c[1],b:c[2],port:c[3],size:0,wire:0,head:null,h:Hash.sha256(),crc:-1,out:want&&want.has(key)?sink():null,cut:0,enc:'',z:null,ct:'',cd:'',nm:'',url:'',host:'',...x};
    }
    function take(f,b,o,e){ // content, already without the compression of the way
      f.size+=e-o; if(!f.h) return; const u=b.subarray(o,e); if(!f.head||f.head.length<SNIFF) f.head=grown(f.head,u,0,Math.min(u.length,SNIFF-(f.head?f.head.length:0))); f.h.add(u); if(f.out){ f.out.put(u); f.crc=crc(f.crc,u); }
    }
    function put(f,b,o,e,pk){ if(!f||e<=o) return; upto(f,pk.i); f.wire+=e-o; if(f.cut) return; if(!f.enc) return take(f,b,o,e); if(f.wire>KEEPZ){ f.z=null; f.big=1; return; } (f.z=f.z||[]).push(b.slice(o,e)); }
    const hole=f=>{ if(f&&!f.cut){ f.cut=1; f.h=null; f.z=null; f.out=null; } };
    function shut(f,whole){
      if(!f||f.shut) return; if(whole&&f.pk&&f.part&&!f.cut&&f.wire-f.at0===f.due&&PART.size<5000){ const o=PART.get(f.pk); PART.set(f.pk,f); if(!o) return; f=o; f.pk=''; } f.shut=1; if(!whole) hole(f); if(!f.wire) return; if(L.length>=FMAX){ over++; return; } L.push(f);
      if(f.enc&&f.z){ const z=f.z; f.z=null; jobs.push(open_(z,f.enc).then(async r=>{ if(!r){ f.shutz=1; f.h=null; f.out=null; return; } for(;;){ const x=await r.read(); if(x.done) break; if(f.size+x.value.length>2e9) throw 0; take(f,x.value,0,x.value.length); } }).catch(()=>{ f.shutz=1; f.h=null; f.out=null; f.size=0; }).then(()=>seal(f))); } else { if(f.enc&&!f.cut){ f.shutz=1; f.h=null; } seal(f); }
    }
    function seal(f){ f.sha=f.h&&!f.cut?f.h.end():''; f.h=null; }
    async function open_(z,enc){ const list=enc==='deflate'?['deflate','deflate-raw']:[enc==='br'?'brotli':enc]; const b=new Blob(z); for(const k of list){ let d; try{ d=new DecompressionStream(k); }catch{ continue; } if(k==='deflate'){ const h=z[0]; if((h[0]&15)!==8||((h[0]<<8|h[1])%31)) continue; } return b.stream().pipeThrough(d).getReader(); } return null; }

    /* HTTP/1 */
    const H1=0, BODY=1, SIZE=2, CEND=3, TRAIL=4, REST=5, LOST=6, OFF=7;
    const isHttp=(b,o,e)=>{ if(b[o]<65||b[o]>90) return false; const h=latin(b,o,Math.min(e,o+8)); return METH.some(m=>h.startsWith(m)||m.startsWith(h)); };
    const room=st=>st.fc||(st.fc=st.peer&&st.peer.fc)||(st.fc={asks:[],n:0,used:-1,loose:!st.sync,sid:new Map()}); // what both sides of a conversation have to know
    const ENC=v=>{ v=(v||'').toLowerCase().trim(); return v==='x-gzip'?'gzip':v==='identity'?'':v; };
    function from(st,pk,p,up,g,ref,code){ // a body, by its headers. null: not a file
      const ct=g('content-type')||'', cd=g('content-disposition')||'', f=open(st,pk,p,up,{ct,cd,enc:ENC(g('content-encoding')),ref,code}); if(up&&/^application\/x-www-form-urlencoded/i.test(ct)||/^application\/grpc/i.test(ct)) return null; if(up&&/^multipart\/form-data/i.test(ct)){ f.form=[]; f.enc=''; }
      const r=/^bytes (\d+)-(\d+)\/(\d+|\*)/.exec(g('content-range')||''); if(code===206){ if(!r) f.part=[]; else if(+r[1]||+r[2]+1!==+r[3]) return piece(f,+r[1],+r[2],+r[3]||0,ref); } return f;
    }
    // A file asked for in pieces, as a reader of PDF or an updater does: a piece that starts where the one before it ended goes on in the same file
    function piece(f,a,z,all,ref){ f.part=[a,z,all]; if(!all||f.enc) return f; const q=ref.C?(ref.sid!==undefined?ref.C.sid.get(ref.sid):ref.C.asks[ref.n]):null; if(!q) return f; const k=(q.host||f.b)+' '+q.url+' '+all, was=PART.get(k); if(was&&was.part[1]+1===a){ PART.delete(k); was.part=z+1===all?null:[0,z,all]; was.due=z+1-a; was.at0=was.wire; was.link.push(...link(f)); was.pk=k; return was; } if(!a){ f.pk=k; f.due=z+1; f.at0=0; f.link=[]; } return f; }
    const link=f=>[f.a+':'+f.ap+'>'+f.b+':'+f.port,f.b+':'+f.port+'>'+f.a+':'+f.ap];
    function add(f,b,o,e,pk){ if(!f) return; if(f.form){ f.wire+=e-o; upto(f,pk.i); if(f.wire<=MAIL) f.form.push(b.slice(o,e)); return; } put(f,b,o,e,pk); }
    // a form with files: each one is a file of its own
    function done(st,f,whole,pk){ if(!f) return; if(pk) upto(f,pk.i); if(!f.form) return shut(f,whole); if(f.wire>MAIL) return; const b=cat(...f.form); each(b,0,b.length,new Map([['content-type',f.ct]]),f,whole); }
    function each(b,s,e,head,f,whole){ const see=(nm,ct,u)=>{ const x={...f,key:f.key+'.'+(f.k=(f.k||0)+1),form:null,nm,ct,cd:'attachment',enc:'',size:0,wire:0,head:null,h:Hash.sha256(),crc:-1,cut:0,shut:0,out:null}; if(want&&want.has(x.key)) x.out=sink(); x.wire=u.length; take(x,u,0,u.length); shut(x,whole); }; mime(b,s,e,see,0,head); }
    function http1(st,x,b,o,e,pk){
      const C=room(st);
      while(o<e) switch(x.s){
        case OFF: return;
        case LOST: if(!isHttp(b,o,e)) return; x.s=H1; x.h=null; break;
        case H1: {
          if(!x.h){ while(o<e&&(b[o]===13||b[o]===10)) o++; if(o>=e) return; if(!isHttp(b,o,e)){ x.s=LOST; C.loose=1; return; } }
          const was=x.h?x.h.length:0; x.h=grown(x.h,b,o,e); const z=seek(x.h,Math.max(0,was-3),x.h.length,'\r\n\r\n'); if(z<0){ if(x.h.length>HEAD1){ x.s=LOST; x.h=null; C.loose=1; } return; }
          const t=u8text(x.h,0,z), k=t.indexOf('\r\n'), line=k<0?t:t.slice(0,k), H=pairs(k<0?'':t.slice(k+2)), g=n=>H.get(n), m=/^HTTP\/1\.\d (\d{3})/.exec(line), q=/^([A-Z]+) (\S+)/.exec(line); o+=z+4-was; x.h=null; x.f=null; if(!m&&!q){ x.s=LOST; break; }
          const te=/chunked/i.test(g('transfer-encoding')||''), cl=/^\d+$/.test(g('content-length')||'')?+g('content-length'):-1; let none=0, code=0, ref;
          if(q){ ref={me:q[1],url:q[2],host:g('host')||''}; C.asks.push(ref); if(q[1]==='CONNECT'){ x.s=OFF; return; } none=!te&&cl<=0; } else { code=+m[1]; if(code===101){ x.s=OFF; return; } if(code<200) break; ref=C.n++; if(C.loose){ ref=C.asks.length-1; if(ref===C.used) ref=-1; else C.used=ref; } const a=C.asks[ref]; if(a&&a.me==='CONNECT'&&code<300){ x.s=OFF; return; } none=code===204||code===304||cl===0&&!te||a&&a.me==='HEAD'; }
          if(none) break; x.f=from(st,pk,'http',q?1:0,g,q?ref:{C,n:ref},code); if(te) x.s=SIZE; else if(cl>0){ x.s=BODY; x.left=cl; } else x.s=REST; x.l=''; break; }
        case BODY: { const n=Math.min(x.left,e-o); add(x.f,b,o,o+n,pk); o+=n; if(!(x.left-=n)){ if(x.ch){ x.s=CEND; x.l=''; } else { done(st,x.f,1,pk); x.f=null; x.s=H1; } } break; }
        case SIZE: case CEND: case TRAIL: { let c=b[o++]; if(c!==10){ if(x.l.length<HEAD1) x.l+=String.fromCharCode(c); break; } const l=x.l.replace(/\r$/,''); x.l='';
          if(x.s===CEND){ x.ch=0; if(l){ hole(x.f); done(st,x.f,0,pk); x.f=null; x.s=LOST; return; } x.s=SIZE; } else if(x.s===SIZE){ const n=/^\s*([0-9a-f]{1,8})\s*(;.*)?$/i.exec(l); if(!n){ done(st,x.f,0,pk); x.f=null; x.s=LOST; return; } x.left=parseInt(n[1],16); if(x.left){ x.ch=1; x.s=BODY; } else x.s=TRAIL; } else if(!l){ done(st,x.f,1,pk); x.f=null; x.s=H1; } break; }
        case REST: add(x.f,b,o,e,pk); return;
      }
    }
    function lost1(st,x,n){ if(x.s===OFF) return; if(x.s===BODY&&(n<x.left||n===x.left&&!x.ch)){ hole(x.f); if(x.f&&x.f.form) x.f.wire=MAIL+1; x.left-=n; if(!x.left){ done(st,x.f,0); x.f=null; x.s=H1; } return; } if(x.s===REST){ hole(x.f); return; } room(st).loose=1; if(x.f) done(st,x.f,0); x.f=null; x.ch=0; x.h=null; x.s=LOST; }

    /* HTTP/2: every stream has its own body. x.s: bytes to skip of the greeting */
    function http2(st,x,b,o,e,pk){
      const C=room(st);
      while(o<e&&!x.off){
        if(x.pre){ const n=Math.min(x.pre,e-o); x.pre-=n; o+=n; continue; }
        if(!x.fr){ const n=Math.min(9-(x.h?x.h.length:0),e-o); x.h=grown(x.h,b,o,o+n); o+=n; if(x.h.length<9) return; const h=x.h, l=u24(h,0), t=h[3]; x.h=null; if(t>32||l>1<<24||t!==0&&l>1<<20){ x.off=1; return gone(st,x); } x.fr={t,fl:h[4],sid:u32(h,5)&0x7fffffff,left:l,pad:0,b:null}; if(t===0&&!(h[4]&8)) x.fr.go=1; }
        const F=x.fr; let n=Math.min(F.left,e-o);
        if(F.t===0){ if(!F.go&&n){ F.pad=b[o++]; F.left--; n--; F.go=1; } const m=Math.min(n,Math.max(0,F.left-F.pad)); if(m) add(x.at.get(F.sid),b,o,o+m,pk); o+=n; F.left-=n; } else if(F.t===1||F.t===9||F.t===5||F.t===3){ if(n) F.b=grown(F.b,b,o,o+n); o+=n; F.left-=n; } else { o+=n; F.left-=n; }
        if(F.left) return; x.fr=null; const close=whole=>{ const f=x.at.get(F.sid); if(!f) return; x.at.delete(F.sid); done(st,f,whole&&(f.cl<0||f.cl===undefined||f.wire===f.cl),pk); };
        if(F.t===3) close(0); if(F.t===0&&F.fl&1) close(1);
        if(F.t===1||F.t===9||F.t===5){ let p=0, z=F.b?F.b.length:0; if(F.t!==9){ if(F.fl&8){ z-=F.b[0]; p++; } if(F.t===1&&F.fl&32) p+=5; if(F.t===5) p+=4; x.hb=null; x.end=F.t===1&&F.fl&1; x.push=F.t===5; } if(z>p) x.hb=grown(x.hb,F.b,p,z); if(!(F.fl&4)) continue; const hb=x.hb||new Uint8Array(0); x.hb=null;
          const hs=hpack(x.hk,hb,0,hb.length); if(x.hk.bad){ x.off=1; return gone(st,x); } if(x.push) continue; const g=k=>(hs.find(y=>y[0]===k)||[])[1], me=g(':method'), code=+g(':status')||0;
          if(me) C.sid.set(F.sid,{me,url:g(':path')||'/',host:g(':authority')||g('host')||''}); if((me||code>=200)&&!x.end){ const f=from(st,pk,'h2',me?1:0,g,me?C.sid.get(F.sid):{C,sid:F.sid},code); if(f){ const l=g('content-length'); f.cl=/^\d+$/.test(l||'')?f.wire+ +l:-1; x.at.set(F.sid,f); } } if(x.end) close(1); }
      }
    }
    function gone(st,x){ for(const f of x.at.values()) done(st,f,0); x.at.clear(); }
    function lost2(st,x,n){ const F=x.fr; if(F&&F.t===0&&F.go&&n<=F.left-F.pad&&!x.pre){ const f=x.at.get(F.sid); hole(f); if(f&&f.form) f.wire=MAIL+1; F.left-=n; if(!F.left){ x.fr=null; if(F.fl&1&&f){ x.at.delete(F.sid); done(st,f,0); } } return; } x.off=1; gone(st,x); }

    /* HTTP/3 (quic.js), where the headers can come after the body that they describe: until then the body waits. S: a stream, N: its connection */
    const h3at=(N,S,pk)=>({dec:1,key:pk.i+'q'+S.id+(S.d?'b':'a')}), h3cut=f=>{ hole(f); if(f&&f.form) f.wire=MAIL+1; };
    function h3head(N,S,L,pk){
      const C=N.fc||(N.fc={sid:new Map()}), g=k=>(L.find(y=>y[0]===k)||[])[1], me=g(':method'), code=+g(':status')||0; if(me) C.sid.set(S.id,{me,url:g(':path')||'/',host:g(':authority')||g('host')||''});
      if(!S.fl&&(me&&me!=='CONNECT'||code>=200)){ const f=S.fl=from(h3at(N,S,pk),pk,'h3',me?1:0,g,me?C.sid.get(S.id):{C,sid:S.id},code); if(f){ const l=g('content-length'); f.cl=/^\d+$/.test(l||'')?f.wire+ +l:-1; f.net=N.net; } else S.fl=0; }
      if(S.fl===undefined) return; const w=S.fw; S.fw=null; if(w) for(const [x,q] of w) if(x) add(S.fl,x,0,x.length,q); else h3cut(S.fl); if(S.fe!==undefined) h3end(S,S.fe);
    }
    function h3body(S,x,pk){ if(S.fl!==undefined){ if(S.fl) add(S.fl,x,0,x.length,pk); return; } S.fb=(S.fb||0)+x.length; if(S.fb>POOL/4){ if(S.fw) S.fw=[[null]]; return; } (S.fw=S.fw||[]).push([x.slice(),pk]); }
    function h3hole(S){ if(S.fl!==undefined) h3cut(S.fl); else (S.fw=S.fw||[]).push([null]); }
    function h3end(S,whole){ if(S.fl===undefined){ S.fe=whole; return; } const f=S.fl; S.fl=0; if(f) done(null,f,f.cl>=0?f.wire===f.cl:whole); }

    /* FTP: the conversation says the name and the door, and each file has a connection of its own */
    function ftp(st,x,line,pk){
      const C=room(st), srv=st.sp===21, door=(ip,p,cl)=>{ const d=C.d={nm:'',up:0,list:0,cl,ctl:[pk.src+':'+pk.sp+'>'+pk.dst+':'+pk.dp,pk.dst+':'+pk.dp+'>'+pk.src+':'+pk.sp]}; for(const a of new Set([ip,pk.src])) FTP.set(a+':'+p,d); }; let m;
      if(srv){ if(m=/^227 .*?(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)/.exec(line)) door(m.slice(1,5).join('.'),+m[5]*256+ +m[6],pk.dst); else if(m=/^229 .*\(\|\|\|(\d+)\|\)/.exec(line)) door(pk.src,+m[1],pk.dst); return; }
      if(m=/^PORT (\d+),(\d+),(\d+),(\d+),(\d+),(\d+)/i.exec(line)) door(m.slice(1,5).join('.'),+m[5]*256+ +m[6],pk.src); else if(m=/^EPRT \|\d\|([^|]+)\|(\d+)\|/i.exec(line)) door(m[1],+m[2],pk.src); else if(C.d&&(m=/^(RETR|STOR|STOU|APPE)(?: (.*))?$/i.exec(line))){ C.d.nm=m[2]||''; C.d.up=/^RETR/i.test(m[1])?0:1; } else if(C.d&&/^(LIST|NLST|MLSD)\b/i.test(line)) C.d.list=1;
    }
    /* SMTP: the message goes after DATA, or in pieces with their size (BDAT) */
    function mail(st,x,b,o,e,pk){
      const C=room(st), srv=st.sp===25||st.sp===587;
      while(o<e){
        if(x.left){ const n=Math.min(x.left,e-o); if(x.m) x.m.push(b.slice(o,o+n)); x.n+=n; if(x.n>MAIL) x.m=null; o+=n; if(!(x.left-=n)&&x.last) sent(st,x,pk); continue; }
        if(x.data&&!srv){ if(C.no){ x.data=0; continue; } const old=x.tl||new Uint8Array(0), w=grown(old,b,o,e), z=old.length||x.n?seek(w,0,w.length,'\r\n.\r\n'):w[0]===46&&w[1]===13?-2:seek(w,0,w.length,'\r\n.\r\n'); if(z===-2){ x.data=0; return; }
          if(z<0){ const keep=Math.min(4,w.length), n=w.length-keep; if(x.m&&n) x.m.push(w.slice(0,n)); x.n+=n; if(x.n>MAIL) x.m=null; x.tl=w.slice(n); return; } if(x.m) x.m.push(w.slice(0,z+2)); x.n+=z+2; o+=z+5-old.length; x.tl=null; x.dots=1; sent(st,x,pk); continue; }
        const c=b[o++]; if(c!==10){ if(x.l.length<2000) x.l+=String.fromCharCode(c); if(x.l.length===1&&c===22){ x.off=1; return; } continue; } const l=x.l.replace(/\r$/,''); x.l='';
        if(srv){ const k=+l.slice(0,3); if(k===354) C.no=0; else if(k>=400&&C.ask){ C.no=1; } if(l[3]!=='-') C.ask=0; continue; }
        const m=/^BDAT (\d+)( LAST)?/i.exec(l); if(m){ if(!x.m||x.dots!==0) { x.m=[]; x.n=0; x.dots=0; } x.left=+m[1]; x.last=!!m[2]; if(!x.left&&x.last) sent(st,x,pk); } else if(/^DATA\s*$/i.test(l)){ x.data=1; x.m=[]; x.n=0; x.tl=null; C.no=0; C.ask=1; } else if(/^MAIL FROM:\s*<([^>]*)>/i.test(l)) x.who=/<([^>]*)>/.exec(l)[1]; else if(/^RSET/i.test(l)) x.m=null;
      }
    }
    function sent(st,x,pk){
      x.data=0; x.last=0; const m=x.m; x.m=null; if(!m||!m.length||x.torn){ x.torn=0; return; } let b=cat(...m); if(x.dots){ const r=new Uint8Array(b.length); let n=0; for(let i=0;i<b.length;i++){ if(b[i]===46&&(i===0||b[i-1]===10)&&b[i+1]===46) continue; r[n++]=b[i]; } b=r.subarray(0,n); }
      const h=seek(b,0,Math.min(b.length,HEAD1),'\r\n\r\n'), g=h>0?pairs(u8text(b,0,h)):new Map(), f=open(st,pk,'smtp',1,{ref:null,host:x.who||'',url:words(g.get('subject')||'').slice(0,200)}); each(b,0,b.length,null,f,1);
    }

    /* which of them a direction is */
    function begin(st,b,o,e,pk){
      const d=FTP.get(pk.dst+':'+pk.dp)||FTP.get(pk.src+':'+pk.sp), pt=p=>st.sp===p||st.dp===p; if(d&&!pt(21)){ const up=pk.src===d.cl?1:0, f=open(st,pk,'ftp',up,{ref:d}); f.ctl=d.ctl; return {k:'raw',f}; }
      if(pt(21)) return {k:'ftp',l:''}; if(pt(25)||pt(587)) return {k:'smtp',l:'',m:null,n:0,left:0};
      const p2=st.peer&&st.peer.fx, two={k:'h2',hk:{t:[],z:0,m:65536,bad:0},at:new Map(),h:null,fr:null,pre:0}; if(e-o>=14&&b[o]===80&&latin(b,o,o+14)==='PRI * HTTP/2.0') return {...two,pre:24}; if(h2(st)||p2&&p2.k==='h2') return b[o]===80&&b[o+1]===82?{...two,pre:24}:isHttp(b,o,e)?{k:'h1',s:H1,h:null,f:null,l:'',ch:0}:two;
      return isHttp(b,o,e)?{k:'h1',s:H1,h:null,f:null,l:'',ch:0}:null;
    }
    return {
      set at(no){ now=no; }, h3head, h3body, h3hole, h3end,
      bytes(st,b,o,e,pk){ let x=st.fx; if(!x){ x=st.fx=begin(st,b,o,e,pk); if(!x) return; } if(x.off) return;
        if(x.k==='h1') http1(st,x,b,o,e,pk); else if(x.k==='h2') http2(st,x,b,o,e,pk); else if(x.k==='raw') put(x.f,b,o,e,pk); else if(x.k==='smtp') mail(st,x,b,o,e,pk);
        else for(;o<e;o++){ if(b[o]!==10){ if(x.l.length<2000) x.l+=String.fromCharCode(b[o]); continue; } ftp(st,x,pct(x.l.replace(/\r$/,'').replace(/%/g,'%25')),pk); x.l=''; } },
      gap(st,n){ const x=st.fx; if(!x||x.off) return; if(x.k==='h1') lost1(st,x,n); else if(x.k==='h2') lost2(st,x,n); else if(x.k==='raw') hole(x.f); else { x.l=''; if(x.m){ x.m=null; x.data=x.left=0; } } },
      // the end of a direction. whole: its last byte was seen
      close(st,whole,i){ const x=st.fx; st.fx=null; if(!x) return; if(x.f&&i) upto(x.f,i); if(x.k==='h1'){ if(x.f) done(st,x.f,x.s===REST&&whole); } else if(x.k==='h2') gone(st,x); else if(x.k==='raw') shut(x.f,whole); },
      async flush(){ const j=jobs; jobs=[]; await Promise.all(j); await tick(); },
      async end(cap){
        for(const f of PART.values()){ f.pk=''; shut(f,1); } PART.clear(); await this.flush(); const out=[], got=new Map();
        for(const f of L){ if(f.p==='ftp'&&f.ref.list) continue; const r=f.ref, q=!r?{}:f.p==='ftp'?{url:r.nm}:r.C?(r.sid!==undefined?r.C.sid.get(r.sid):r.C.asks[r.n])||{}:r, url=f.p==='smtp'?f.url:q.url||'', host=(f.p==='smtp'?f.host:q.host||'').replace(/:\d+$/,'');
          let nm=f.nm||param(f.cd,'filename')||''; if(!nm&&f.p==='ftp') nm=url; if(!nm&&f.p!=='smtp'){ nm=url.replace(/^[a-z]+:\/\/[^/]*/i,'').split(/[?#]/)[0].replace(/\/+$/,''); nm=pct(nm.slice(nm.lastIndexOf('/')+1).replace(/[^\x00-\xff]/g,'_')); } nm=safeName(nm);
          const own=!!nm, h=f.head||new Uint8Array(0), k=f.shutz||f.big?['bin','bin']:f.part&&f.part[0]?['bin','bin']:sniff(h,nm,f.ct); if(!nm) nm=safeName((host||f.b).replace(/[^\w.-]/g,'_'))||'file';
          if(f.up&&(f.p==='http'||f.p==='h2'||f.p==='h3')&&f.cd!=='attachment'&&q.me!=='PUT'&&/^(data|web|text)$/.test(k[0])) continue; // what a page sends to an API is not a file
          const st=f.cut?'cut':f.big?'big':f.shutz?'enc':f.part?'part':'ok', fake=pretends(k,own?nm:'',f.ct), x={key:f.key,i:f.i,e:f.e,ts:(cap.t0||0)+f.t,p:f.p,tls:f.tls,up:f.up,a:f.a,ap:f.ap,b:f.b,port:f.port,host,url:f.p==='smtp'?url:clean(url),name:nm,ct:f.ct.split(';')[0].trim().slice(0,100),size:f.size||f.wire,k:k[0],ty:k[1],fake,enc:st==='enc'||st==='big'?f.enc:'',st,part:f.part&&f.part.length?f.part:undefined,sha:st==='ok'?f.sha:'',code:f.code||undefined};
          x.top=!!(fake||f.p==='ftp'||f.p==='smtp'||f.cd==='attachment'||/^\s*attachment/i.test(f.cd)||RISK.has(k[0])&&(!f.code||f.code<300)); x.only=[...link(f),...(f.link||[]),...(f.ctl||[]),...(f.net||[])]; out.push(x); if(f.out&&f.sha) got.set(f.key,{f:x,blob:f.out.end('application/octet-stream'),crc:~f.crc>>>0}); }
        out.sort((x,y)=>x.ts-y.ts||x.i-y.i); return {list:out,over,got};
      }
    };
  }

  // Everything that crossed. opt: {boss, from, to}, as in decode
  async function filesOf(src,opt={},prog){ const F=collector(null), cap=await decode(src,p=>prog&&prog(p),false,{...opt,lean:F}), r=await F.end(cap); return {list:r.list,over:r.over}; }
  /* The content of some of them, in one more reading that only follows their conversations and stops after the last one.
     zip: {pass, extra: [{name, text}]} for one .zip with all, or nothing for one file as it is. Answers {blob, bad: names that did not come out the same} */
  async function takeFiles(src,opt,want,zip,prog){
    const F=collector(new Set(want.map(f=>f.key))), only=new Set(want.flatMap(f=>f.only)), until=want.reduce((n,f)=>Math.max(n,f.e),0), cap=await decode(src,p=>prog&&prog(p),false,{...opt,lean:F,only,until}), {got}=await F.end(cap), ok=[], bad=[];
    for(const f of want){ const g=got.get(f.key); if(g&&g.f.sha===f.sha) ok.push({name:f.name,blob:g.blob,crc:g.crc,ts:f.ts}); else bad.push(f.name); }
    if(!ok.length) return {blob:null,bad}; if(!zip) return {blob:ok[0].blob,bad}; for(const x of zip.extra||[]){ const u=txt8(x.text); ok.push({name:x.name,blob:new Blob([u]),crc:~crc(-1,u)>>>0,ts:0}); } return {blob:await zipOf(ok,zip.pass||''),bad};
  }

  /* A .zip without compression. With a password it uses the classic cipher of the format: weak as a secret, but every system opens it, and it keeps a
     program from being opened by accident or taken away by the antivirus before someone looks at it. */
  const CRCT=new Int32Array(256); for(let i=0;i<256;i++){ let c=i; for(let k=0;k<8;k++) c=c&1?c>>>1^0xedb88320:c>>>1; CRCT[i]=c; }
  const crc=(c,b)=>{ for(let i=0;i<b.length;i++) c=CRCT[(c^b[i])&255]^c>>>8; return c; };
  async function zipOf(L,pass){
    const out=sink(), dir=[], used=new Set(), pw=txt8(pass); let at=0, n=0; const put=b=>{ out.put(b); at+=b.length; };
    for(const f of L){
      let nm=f.name; for(let k=2;used.has(nm.toLowerCase());k++){ const x=/\.[^.]{1,10}$/.exec(f.name); nm=x?f.name.slice(0,-x[0].length)+' ('+k+')'+x[0]:f.name+' ('+k+')'; } used.add(nm.toLowerCase());
      const name=txt8(nm), D=new Date((f.ts>315619200?f.ts:315619200)*1000), dt=D.getUTCHours()<<11|D.getUTCMinutes()<<5|D.getUTCSeconds()>>1, dd=(D.getUTCFullYear()-1980)<<9|(D.getUTCMonth()+1)<<5|D.getUTCDate(), size=f.blob.size, fl=0x800|(pw.length?1:0), h=new Uint8Array(30), v=new DataView(h.buffer), start=at;
      v.setUint32(0,0x04034b50,true); v.setUint16(4,20,true); v.setUint16(6,fl,true); v.setUint16(10,dt,true); v.setUint16(12,dd,true); v.setUint32(14,f.crc,true); v.setUint32(18,size+(pw.length?12:0),true); v.setUint32(22,size,true); v.setUint16(26,name.length,true); put(h); put(name);
      let k0=0x12345678, k1=0x23456789, k2=0x34567890|0; const mix=c=>{ k0=CRCT[(k0^c)&255]^k0>>>8; k1=Math.imul(k1+(k0&255)|0,134775813)+1|0; k2=CRCT[(k2^k1>>>24)&255]^k2>>>8; }, hide=b=>{ for(let i=0;i<b.length;i++){ const c=b[i], t=(k2|2)&0xffff; b[i]=c^(Math.imul(t,t^1)>>>8&255); mix(c); } return b; };
      if(pw.length){ for(const c of pw) mix(c); const r=globalThis.crypto.getRandomValues(new Uint8Array(12)); r[11]=f.crc>>>24; put(hide(r)); }
      for(let o=0;o<size;o+=4<<20){ const b=new Uint8Array(await f.blob.slice(o,o+(4<<20)).arrayBuffer()); put(pw.length?hide(b):b); }
      const c=new Uint8Array(46), y=new DataView(c.buffer); y.setUint32(0,0x02014b50,true); y.setUint16(4,20,true); c.set(h.subarray(4,30),6); y.setUint32(42,start,true); dir.push(c,name); n++;
    }
    const z=at; for(const b of dir) put(b); const e=new Uint8Array(22), v=new DataView(e.buffer); v.setUint32(0,0x06054b50,true); v.setUint16(8,n,true); v.setUint16(10,n,true); v.setUint32(12,at-z,true); v.setUint32(16,z,true); put(e); return out.end('application/zip');
  }
