// The generator of second points, as the page has it.
const fs=require('fs'),path=require('path'),{Engine}=require('./load.js'); module.exports=new Function('Engine',fs.readFileSync(path.join(__dirname,'..','src','twin.js'),'utf8')+'\nreturn Twin;')(Engine);
