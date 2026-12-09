// Runs inside the upstream E2E container (--network none). The parent forwards
// exactly one IDP path over Docker stdio; there is no general IP route or DB DSN.
import http from 'node:http';
import net from 'node:net';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { writeFile, unlink } from 'node:fs/promises';

const send = object => process.stdout.write(JSON.stringify(object)+'\n');
const products=new Map();
let forwardReply, connected=true;
const path='/integration/v1/decisions';
const relay=http.createServer(async(req,res)=>{
  if(req.url!==path || req.method!=='POST' || !connected || forwardReply) return res.destroy();
  let raw='';
  for await(const part of req) raw+=part;
  const answer=new Promise(resolve=>{forwardReply=resolve;});
  send({forward:{service:req.headers.authorization,body:JSON.parse(raw)}});
  const r=await answer;
  res.writeHead(r.status,{'content-type':'application/json'});res.end(JSON.stringify(r.body));
});
relay.listen(0,'127.0.0.1'); await once(relay,'listening');

async function execute(msg) {
  if(msg.op==='start') {
    const file='/tmp/report-'+products.size;
    await writeFile(file,msg.secret,{mode:0o600,flag:'wx'});
    const child=spawn(process.execPath,['/app/server.mjs'],{env:{
      REPORT_CREDENTIAL_FILE:file,REPORT_DECISIONS_URL:'http://127.0.0.1:'+relay.address().port+path,
      REPORT_TENANT:'tenant-a',REPORT_TOKEN_PROFILE:'reports-web',REPORT_BUSINESS:'reports',REPORT_PORT:'0',REPORT_TIMEOUT_MS:'10000',
    },stdio:['ignore','pipe','ignore']});
    const line=readline.createInterface({input:child.stdout});
    const port=JSON.parse((await once(line,'line'))[0]).port;
    await unlink(file); line.close();products.set(msg.slot,{child,port});
    return {started:true};
  }
  if(msg.op==='read') {
    const p=products.get(msg.slot);
    const r=await fetch('http://127.0.0.1:'+p.port+msg.path,{headers:{authorization:'Bearer '+msg.token}});
    return {status:r.status,body:await r.json(),cache:r.headers.get('cache-control')};
  }
  if(msg.op==='link') {connected=msg.enabled;return {connected};}
  if(msg.op==='check-isolation') {
    const s=net.connect({host:msg.host,port:5432});
    const reachable=await new Promise(resolve=>{
      s.once('connect',()=>resolve(true));s.once('error',()=>resolve(false));
      s.setTimeout(1500,()=>resolve(null));
    });
    s.destroy();return {databaseReachable:reachable};
  }
  throw new Error('unknown fixture command');
}
const lines=readline.createInterface({input:process.stdin});
lines.on('line',async line=>{
  try {
    const msg=JSON.parse(line);
    if(msg.forwardResult) {
      if(!forwardReply) throw new Error('unexpected response');
      const done=forwardReply; forwardReply=undefined;done(msg.forwardResult);
    } else send({result:await execute(msg)});
  } catch {send({fixtureError:true});}
});
send({ready:true});
