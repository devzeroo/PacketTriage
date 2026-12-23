// Rebuilds vendor/archify.js from an Archify 3.3.0 checkout: npm i esbuild && node tools/bundle-archify.mjs <archify-dir>
import esbuild from 'esbuild'; import fs from 'node:fs'; import path from 'node:path'; 
const A=path.resolve(process.argv[2]);
const en=JSON.parse(fs.readFileSync(A+'/locales/en.json')); const keys=Object.keys(en).filter(k=>/^legend\./.test(k));
if(process.argv[3]==='keys'){console.log(keys.filter(k=>/architecture|change/.test(k)).map(k=>k+' = '+en[k]).join('\n'));process.exit()}
const en0={...en}; Object.assign(en,{"legend.title": "Legend", "legend.architecture.frontend": "Client", "legend.architecture.backend": "Server", "legend.architecture.database": "Database or storage", "legend.architecture.cloud": "Network service", "legend.architecture.security": "Failing", "legend.architecture.messagebus": "Messaging", "legend.architecture.external": "External", "legend.change.added": "New", "legend.change.modified": "Changed", "legend.change.removed": "Gone", "legend.change.unchanged": "Same"}); const pt={...en,...{"legend.title": "Legenda", "legend.architecture.frontend": "Cliente", "legend.architecture.backend": "Servidor", "legend.architecture.database": "Banco ou storage", "legend.architecture.cloud": "Serviço de rede", "legend.architecture.security": "Com falha", "legend.architecture.messagebus": "Mensageria", "legend.architecture.external": "Externo", "legend.change.added": "Novo", "legend.change.modified": "Mudou", "legend.change.removed": "Sumiu", "legend.change.unchanged": "Igual"}}, es={...en0,...JSON.parse(fs.existsSync(A+'/locales/es.json')?fs.readFileSync(A+'/locales/es.json'):'{}'),...{"legend.title": "Leyenda", "legend.architecture.frontend": "Cliente", "legend.architecture.backend": "Servidor", "legend.architecture.database": "Base o almacenamiento", "legend.architecture.cloud": "Servicio de red", "legend.architecture.security": "Con fallo", "legend.architecture.messagebus": "Mensajería", "legend.architecture.external": "Externo", "legend.change.added": "Nuevo", "legend.change.modified": "Cambió", "legend.change.removed": "Desapareció", "legend.change.unchanged": "Igual"}};
const man={catalogs:[{locale:'en',file:'en.json'},{locale:'pt-BR',file:'pt.json'},{locale:'es',file:'es.json'}]};
const sub=(s,a,b)=>{ if(typeof a==='string'?!s.includes(a):!a.test(s)) throw new Error('anchor not found: '+a); return s.replace(a,b); };
const plugin={name:'arch',setup(b){
  b.onResolve({filter:/^node:/},a=>({path:a.path,namespace:'nd'}));
  b.onLoad({filter:/.*/,namespace:'nd'},()=>({contents:`const f=()=>'';module.exports=new Proxy({},{get:(t,k)=>k==='__esModule'?false:k==='posix'||k==='win32'?module.exports:f})`,loader:'js'}));
  b.onLoad({filter:/shared\/(validator|repository-evidence|atomic-output|output-path|software-notices|engineering-profiles|generated-brand-marks|owned-temp-directory|sidecar-path|path-semantics)\.mjs$/},a=>{ const src=fs.readFileSync(a.path,'utf8'),n=new Set(); for(const m of src.matchAll(/export (?:async )?(?:function|const|class|let) (\w+)/g)) n.add(m[1]); for(const m of src.matchAll(/export \{([^}]*)\}/g)) m[1].split(',').map(x=>x.trim().split(/\s+as\s+/).pop()).filter(Boolean).forEach(x=>n.add(x)); return {contents:[...n].map(x=>/BRAND_MARKS/.test(x)?`export const ${x}=[];`:`export function ${x}(){return undefined}`).join('\n'),loader:'js'}; });
  b.onLoad({filter:/shared\/cli\.mjs$/},a=>{ let s=fs.readFileSync(a.path,'utf8');
    s=sub(s,/export async function loadDiagramWithBrandMarks\(options\) \{[\s\S]*?\n\}/,`export function loadDiagramWithBrandMarks(){const d=globalThis.__archIn;registerLocale(d.meta.locale,d.meta.translations);return {diagram:d,template:'',outPath:'x',sourceEvidence:null}}`);
    s=sub(s,/export function writeDiagram\([\s\S]*?\n\}/,`export function writeDiagram({svg}){globalThis.__archOut=svg}`); return {contents:s,loader:'js'}; });
  b.onLoad({filter:/shared\/i18n\.mjs$/},a=>{ let s=fs.readFileSync(a.path,'utf8'); s=sub(s,/function readLocaleData\(file\) \{[\s\S]*?\n\}/,`function readLocaleData(file){return ({'manifest.json':${JSON.stringify(man)},'en.json':${JSON.stringify(Object.fromEntries(Object.entries(en).filter(([k])=>/^(legend|svg|diagram|a11y|node|semantic)/i.test(k)||true).map(([k,v])=>[k,v])))},'pt.json':${JSON.stringify(Object.fromEntries(Object.entries(pt).filter(([k,v])=>en[k]!==v)))},'es.json':${JSON.stringify(es)}})[file]}`); s=sub(s,/const LOCALES_DIR = .*;/,`const LOCALES_DIR='';`); return {contents:s,loader:'js'}; });
  b.onLoad({filter:/render-architecture\.mjs$/},a=>{ let s=fs.readFileSync(a.path,'utf8'); s=sub(s,'await loadDiagramWithBrandMarks','loadDiagramWithBrandMarks'); s=sub(s,/const __dirname = .*;/,`const __dirname='';`); s=s.replaceAll('process.argv','[]').replaceAll('process.exitCode','globalThis.__archExit'); return {contents:s,loader:'js'}; });
}};
const r=await esbuild.build({entryPoints:[A+'/renderers/architecture/render-architecture.mjs'],bundle:true,format:'iife',platform:'browser',target:'es2022',write:false,minifyWhitespace:true,minifySyntax:true,legalComments:'none',plugins:[plugin],define:{'process.env.NODE_ENV':'"production"'},logLevel:'warning'});
const code=r.outputFiles[0].text;
// viewer style, resolved for both themes
const bake=await import(A+'/renderers/shared/svg-bake.mjs'); const st=bake.loadViewerStyles(); const theme=t=>{ const v=bake.resolveThemeVariables(st.rules,{theme:t,preset:'classic'}); return bake.collectSvgRules(st.rules,{theme:t,preset:'classic',variables:v}).join('\n')+'\nsvg{'+[...v].map(([k,x])=>k+':'+x+';').join(' ')+'}'; }, css=theme('dark'), light=theme('light');
fs.writeFileSync('vendor/archify.js',`/* Archify 3.3.0 architecture renderer, adapted to run in the browser.
   Copyright (c) 2026 tt-a1i (Archify); Copyright (c) 2025 Cocoon AI. Apache License 2.0: http://www.apache.org/licenses/LICENSE-2.0
   Changes: file reading/writing, schema validation and third-party brand marks removed; legends in three languages. */
const ARCHIFY_CSS=${JSON.stringify(css)};
const ARCHIFY_CSS_LIGHT=${JSON.stringify(light)};
function archifyRender(diagram){
  const process=globalThis.process||{argv:[],env:{},cwd:()=>'',on(){},exit(){}};
  const SharedArrayBuffer=globalThis.SharedArrayBuffer||ArrayBuffer;
  globalThis.__archIn=diagram; globalThis.__archOut=null;
  ${code.trim()}
  return globalThis.__archOut;
}
if(typeof module!=='undefined') module.exports={archifyRender,ARCHIFY_CSS};
`);
console.log('archify.js',fs.statSync('vendor/archify.js').size,'css',css.length);
