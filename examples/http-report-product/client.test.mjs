import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { test } from 'node:test';
import { ReportDecisionClient } from './client.mjs';
import { reportServer } from './server.mjs';

const fixtures = [
  { tenant_id: 'b', report_id: 'one', body: 'other tenant' },
  { tenant_id: 'a', report_id: 'one', body: 'first' },
  { tenant_id: 'a', report_id: 'two', body: 'second' },
];

async function listen(t, server) {
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
  t.after(() => {server.closeAllConnections(); return new Promise(resolve=>server.close(resolve));});
  return 'http://127.0.0.1:'+server.address().port;
}

test('report routes send the service and subject separately, binding every result to its report', async t => {
  let respond, calls=0;
  const upstream=await listen(t,createServer(async (req,res)=>{
    calls++;
    assert.equal(req.method,'POST');
    assert.equal(req.url,'/integration/v1/decisions');
    assert.equal(req.headers.authorization,'Bearer example-service');
    let raw='';
    for await (const chunk of req) raw+=chunk;
    const data=JSON.parse(raw);
    assert.equal(data.subject_token,'example-user');
    assert.equal(data.token_profile,'profile');
    assert.equal(data.business_id,'reports');
    assert.ok(data.checks.every(c=>c.resource_type==='report'&&c.action==='read'));
    respond(data.checks,res);
  }));
  const client=new ReportDecisionClient({endpoint:upstream+'/integration/v1/decisions',credential:'example-service',
    tenant:'a',business:'reports',profile:'profile',timeoutMs:350});
  const base=await listen(t,reportServer(client,fixtures));
  const get=path=>fetch(base+'/api/reports'+path,{headers:{authorization:'Bearer example-user'}});
  function reply(status,body) {
    respond=(_,res)=>{res.writeHead(status,{'content-type':'application/json'});res.end(JSON.stringify(body));};
  }
  respond=(checks,res)=>res.end(JSON.stringify({tenant_id:'a',business_id:'reports',results:
    checks.map(({resource_id},index)=>({index,decision:resource_id==='two'?'deny':'allow'}))}));
  const list=await get('');
  assert.deepEqual((await list.json()).items,[fixtures[1]]);
  assert.equal((await (await get('/one')).json()).body,'first');
  assert.equal((await get('/two')).status,403);
  assert.equal((await get('/missing')).status,404);
  assert.equal(calls,4);
  for(const [status,body,expected] of [
    [401,{error:'invalid_subject_token'},401],[401,{error:'invalid_service_credential'},503],
    [403,{error:'service_scope_denied'},403],[503,{error:'decision_unavailable'},503],
    ...[{tenant_id:'b',business_id:'reports',results:[{index:0,decision:'allow'}]},
      {tenant_id:'a',business_id:'other',results:[{index:0,decision:'allow'}]},
      {tenant_id:'a',business_id:'reports',results:[]},
      {tenant_id:'a',business_id:'reports',results:[{index:1,decision:'allow'}]},
      {tenant_id:'a',business_id:'reports',results:[{index:0,decision:'unknown'}]}].map(v=>[200,v,503])
  ]) {
    reply(status,body);
    const r=await get('/one'); assert.equal(r.status,expected); assert.deepEqual(await r.json(),{});
  }
  respond=(_,res)=>{res.writeHead(307,{location:upstream+'/other'});res.end();};
  assert.equal((await get('/one')).status,503);
  respond=()=>{};
  assert.equal((await get('/one')).status,503);
  const before=calls;
  assert.equal((await fetch(base+'/api/reports/one')).status,401);
  assert.equal(calls,before);
});

test('OAuth retry replaces an invalid application token once and leaves user failures to the caller', async t => {
  let exchanges = 0;
  const upstream = await listen(t, createServer(async (req,res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    const reply = (status, value, headers = {}) => {res.writeHead(status, headers);res.end(JSON.stringify(value));};
    if (req.url === '/token') {
      assert.equal(req.headers.authorization, 'Basic ' + Buffer.from('app-id:example-secret').toString('base64'));
      assert.deepEqual(Object.fromEntries(new URLSearchParams(raw)), {grant_type:'client_credentials',scope:'decisions.check'});
      exchanges++;
      return reply(200,{access_token:'application-token-' + exchanges,token_type:'Bearer',expires_in:300,scope:'decisions.check'});
    }
    const {subject_token} = JSON.parse(raw);
    if (subject_token === 'expired-user') return reply(401,{error:'invalid_subject_token'});
    if (subject_token === 'scope-denied') return reply(403,{error:'service_scope_denied'},
      {'www-authenticate':'Bearer error="insufficient_scope"'});
    if (req.headers.authorization === 'Bearer application-token-1') {
      return reply(401,{error:'invalid_service_credential'},{'www-authenticate':'Bearer error="invalid_token"'});
    }
    assert.equal(req.headers.authorization, 'Bearer application-token-2');
    return reply(200,{tenant_id:'a',business_id:'reports',results:[{index:0,decision:'allow'}]});
  }));
  const client = new ReportDecisionClient({endpoint:upstream+'/decisions',tokenEndpoint:upstream+'/token',clientId:'app-id',
    credential:'example-secret',tenant:'a',business:'reports',profile:'profile'});
  assert.deepEqual(await client.decide('valid-user',['one']),{status:200,tenant:'a',allowed:[true]});
  assert.deepEqual(await client.decide('expired-user',['one']),{status:401});
  assert.deepEqual(await client.decide('scope-denied',['one']),{status:403});
  assert.equal(exchanges,2);
});
