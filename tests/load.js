// Loads the engine in Node exactly as the page does.
const fs=require('fs'),path=require('path'),vm=require('vm'),S=path.join(__dirname,'..','src'),rd=f=>fs.readFileSync(path.join(S,f),'utf8');
const src=rd('i18n.js')+'\n'+rd('ui.js')+'\n'+rd('ui-intel.js')+'\n'+rd('ui-tools.js')+'\n'+rd('ui-map.js')+'\n'+rd('ui-vt.js')+'\n'+rd('hash.js')+rd('decode.js')+rd('packets.js')+rd('stream.js')+rd('proto.js')+rd('netflow.js')+rd('frames.js')+rd('anon.js')+rd('sigs.js')+rd('intel.js')+rd('sources.js')+rd('geo.js')+rd('graph.js')+rd('rules.js')+rd('analyze.js').replace('/*COMPARE*/',()=>rd('compare.js')+rd('validate.js')+rd('points.js'))+'\n'+rd('job.js')+'\n'+rd('topo.js')+'\n'+rd('world.js')+'\nreturn {I18N,LEARN,tr,Hash,Engine,Job,Topo,WORLD};';
const api=new Function('module',src)(undefined); for(const l of ['en','pt','es']) api.I18N.load(l,rd('catalog/'+l+'.txt'));
module.exports={...api,open:async f=>api.Engine.analyze(await api.Engine.decode(new Uint8Array(fs.readFileSync(f))))};
