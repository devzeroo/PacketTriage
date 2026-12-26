// Loads the engine in Node exactly as the page does.
const fs=require('fs'),path=require('path'),vm=require('vm'),S=path.join(__dirname,'..','src'),read=f=>fs.readFileSync(path.join(S,f),'utf8');
// edit: changes the text of a file before it runs, as tools/limits.js does
function make(edit=(f,t)=>t){ const rd=f=>edit(f,read(f));
const src=rd('i18n.js')+'\n'+rd('ui.js')+'\n'+rd('ui-intel.js')+'\n'+rd('ui-tools.js')+'\n'+rd('ui-map.js')+'\n'+rd('ui-vt.js')+'\n'+rd('ui-ai.js')+'\n'+rd('ui-boss.js')+'\n'+rd('ui-files.js')+'\n'+rd('ui-content.js')+'\n'+rd('hash.js')+rd('decode.js')+rd('packets.js')+rd('stream.js')+rd('boss.js')+rd('quic.js')+rd('files.js')+rd('logins.js')+rd('search.js')+rd('proto.js')+rd('lan.js')+rd('serv.js')+rd('netflow.js')+rd('frames.js')+rd('anon.js')+rd('sigs.js')+rd('intel.js')+rd('signs.js')+rd('episodes.js')+rd('proof.js')+rd('story.js')+rd('causes.js')+rd('sight.js')+rd('quality.js')+rd('known.js')+rd('order.js')+rd('lookup.js')+rd('finds.js')+rd('sources.js')+rd('geo.js')+rd('graph.js')+rd('rules.js')+rd('analyze.js').replace('/*COMPARE*/',()=>rd('compare.js')+rd('validate.js')+rd('points.js'))+'\n'+rd('job.js')+'\n'+rd('world.js')+'\nreturn {I18N,LEARN,tr,Hash,Engine,Job,WORLD};';
const api=new Function('module',src)(undefined); for(const l of ['en','pt','es']) api.I18N.load(l,rd('catalog/'+l+'.txt'));
return api; }
const api=make();
module.exports={...api,make,open:async f=>api.Engine.analyze(await api.Engine.decode(new Uint8Array(fs.readFileSync(f))))};
