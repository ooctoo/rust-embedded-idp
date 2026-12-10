import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {mkdtempSync, writeFileSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {resolve, join} from "node:path";
import {pathToFileURL, fileURLToPath} from "node:url";
import {test} from "node:test";
import {exportJWK, generateKeyPair, SignJWT} from "jose";

test("standalone installed redirect package validates the OIDC response before releasing a product identity", async t => {
  const dir = mkdtempSync(join(tmpdir(),"idp-redirect-"));
  t.after(() => rmSync(dir,{recursive:true,force:true}));
  const root = fileURLToPath(new URL(".", import.meta.url));
  const [artifact] = JSON.parse(execFileSync("npm",["pack",root,"--json","--offline"],{cwd:dir,encoding:"utf8"}));
  writeFileSync(join(dir,"package.json"),JSON.stringify({private:true, type:"module", dependencies:{"@embedded-idp/redirect":"file:" + artifact.filename}}));
  for (const args of [["install","--package-lock-only"],["ci"]]) execFileSync("npm",[...args,"--offline","--ignore-scripts","--no-audit"],{cwd:dir});
  writeFileSync(join(dir,"product.mjs"),'export {beginLogin, completeLogin} from "@embedded-idp/redirect";');
  const {beginLogin,completeLogin} = await import(pathToFileURL(resolve(dir,"product.mjs")).href);
  const config = {issuer:"https://identity.example",clientId:"report-spa",tenantId:"t1",redirectUri:"https://reports.example/cb",idTokenAlgorithm:"RS256"};
  const {publicKey,privateKey} = await generateKeyPair("RS256",{extractable:true});
  const jwk = {...await exportJWK(publicKey), kid:"public", alg:"RS256", use:"sig"};
  const dom = {}, store = new Map();
  Object.assign(globalThis, {window:{top:dom,self:dom,opener:null},location:{origin:"https://reports.example", assign(url){this.href=url;}},
    history:{replaceState(_state,_title,path){location.href = new URL(path,location.origin).href;}},
    sessionStorage:{setItem:(k,v)=>store.set(k,v),getItem:k=>store.get(k),removeItem:k=>store.delete(k)}});
  t.after(() => {for (const k of ["window","location","history","sessionStorage"]) delete globalThis[k];});
  let signed, calls = 0;
  t.mock.method(globalThis,"fetch", async (url,init) => {
    assert.equal(init.credentials,"omit");
    if (url.endsWith("/oidc/jwks")) return Response.json({keys:[jwk]});
    calls++;
    assert.equal(url,config.issuer + "/oidc/token");
    assert.match(init.body.get("code_verifier"),/^[\w-]{43}$/);
    return Response.json({access_token:"synthetic-access",id_token:signed,token_type:"Bearer",expires_in:60});
  });
  async function start() {
    await beginLogin(config);
    const target = new URL(location.href);
    assert.equal(target.origin,config.issuer); assert.equal(target.pathname,"/auth/hosted/authorize");
    assert.equal(target.searchParams.get("code_challenge_method"),"S256");
    const state = target.searchParams.get("state"), nonce = target.searchParams.get("nonce");
    location.href = config.redirectUri + "?code=fixture&state=" + state;
    return {state,nonce};
  }
  async function sign(nonce, tenant = "t1") {
    return new SignJWT({nonce,tenant_id:tenant,token_use:"id"}).setProtectedHeader({alg:"RS256",kid:"public"})
      .setIssuer(config.issuer).setSubject("user").setAudience(config.clientId).setIssuedAt().setExpirationTime("2m").sign(privateKey);
  }
  const {nonce,state} = await start();
  signed = await sign(nonce);
  assert.equal((await completeLogin(config)).subject,"user");
  assert.equal(location.href,config.redirectUri); assert.equal(store.size,0);
  location.href += "?code=fixture&state=" + state;
  await assert.rejects(completeLogin(config)); assert.equal(calls,1);
  await start(); location.href += "&state=second";
  await assert.rejects(completeLogin(config)); assert.equal(calls,1);
  await start(); signed = await sign("different");
  await assert.rejects(completeLogin(config));
  const wrongTenant = await start(); signed = await sign(wrongTenant.nonce,"other");
  await assert.rejects(completeLogin(config));
  const expired = await start();
  const [key, raw] = [...store.entries()][0];
  store.set(key, JSON.stringify({...JSON.parse(raw),expires:Date.now()-1}));
  const callsBeforeExpiry = calls;
  await assert.rejects(completeLogin(config));
  assert.equal(calls,callsBeforeExpiry);
  await start();
  store.clear();
  await assert.rejects(completeLogin(config));
  assert.equal(calls,callsBeforeExpiry);
  const fresh = await start();
  signed = await sign(fresh.nonce);
  location.href = config.redirectUri + "?state=" + expired.state + "&code=stale";
  await assert.rejects(completeLogin(config));
  assert.equal(calls,callsBeforeExpiry);
});
