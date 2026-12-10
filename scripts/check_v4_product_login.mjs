import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

export async function checkProductLogins(fixture, page, record) {
  const product = new URL(fixture.product).origin;
  const platform = new URL(fixture.platform).origin;
  const pw = readFileSync(fixture.password_file,'utf8');
  let credentialLeak = false;
  page.on('request', r => {
    if (new URL(r.url()).origin === product && (r.url().includes(pw) || r.postData()?.includes(pw))) credentialLeak = true;
  });
  const button = name => page.getByRole('button',{name,exact:true});
  for (const mode of ['spa','bff']) {
    await page.goto(product + (mode === 'spa' ? '/spa' : '/bff/start'));
    if (mode === 'spa') await button('前往身份服务登录').click();
    await page.locator('input[name="identifier"]').waitFor();
    assert.equal(new URL(page.url()).origin, platform);
    await page.locator('input[name="identifier"]').fill(fixture.product_owner);
    await page.locator('input[name="password"]').fill(pw);
    await page.locator('form').filter({has:page.locator('input[name="password"]')}).getByRole('button',{name:'登录',exact:true}).click();
    if (mode === 'spa') await page.getByText('已登录报告产品。当前租户为 reports。').waitFor();
    else await page.getByRole('heading',{name:'已登录报告产品'}).waitFor();
    assert.equal(new URL(page.url()).origin,product);
    assert.equal(new URL(page.url()).search,'');
    assert.equal(await page.evaluate(() => Object.keys(sessionStorage).filter(k=>k.startsWith('embedded-idp:oidc:')).length),0);
    record('hosted_' + mode);
  }
  const account = await page.request.post(platform + '/api/admin/auth/login',
    {data:{email:fixture.account,password:pw}});
  assert.equal(account.status(),200);
  const authorization = 'Bearer ' + (await account.json()).tokens.access_token;
  const admin = platform + '/api/admin';
  const headers = {Authorization:authorization,'x-embedded-idp-tenant-id':'reports','x-embedded-idp-business-id':'reports'};
  const owner = await page.request.get(admin + '/platform/accounts?email=' + encodeURIComponent(fixture.product_owner),
    {headers:{Authorization:authorization}});
  assert.equal(owner.status(),200);
  const subject = (await owner.json()).items.find(row => row.email === fixture.product_owner).account_id;
  const roles = await page.request.get(admin + '/access/roles',{headers});
  assert.equal(roles.status(),200);
  const role = (await roles.json()).items.find(row => row.key === 'report_reader');
  const read = id => page.evaluate(async id => {
    const response = await fetch('/reports/' + id,{cache:'no-store',redirect:'error'});
    return {status:response.status, report:response.ok ? await response.json() : undefined};
  },id);
  assert.equal((await read('sample-report')).status,403);
  const grant = await page.request.post(admin + '/access/subjects/' + subject + '/role-bindings',{headers,data:{
    role_id:role.role_id,resource_type:'report',scope:{kind:'instance',resource_id:'sample-report'}}});
  assert.ok([200,201].includes(grant.status()));
  const binding = (await grant.json()).binding.binding_id;
  const allowed = await read('sample-report');
  assert.equal(allowed.status,200);
  assert.equal(allowed.report.report_id,'sample-report');
  assert.equal((await read('other-report')).status,403);
  const remove = await page.request.delete(admin + '/access/role-bindings/' + binding,{headers});
  assert.ok([200,204].includes(remove.status()));
  assert.equal((await read('sample-report')).status,403);
  record('bff_same_session_report_403_200_403');
  await page.goto(product + '/spa');
  await button('前往身份服务登录').click();
  await button('取消').click();
  await page.getByRole('heading',{name:'已取消登录'}).waitFor();
  assert.equal(new URL(page.url()).origin,platform);
  assert.equal(credentialLeak,false);
  record('hosted_cancel');
  await checkHostedTabs(fixture,page.context());
  record('two_hosted_browser_tabs_complete_independently');
}

export async function checkHostedTabs(fixture,context) {
  const tabs = await Promise.all([context.newPage(),context.newPage()]);
  const password = readFileSync(fixture.password_file,'utf8').trim();
  try {
    const ids = await Promise.all(tabs.map(async tab=>{
      await tab.goto(fixture.product + '/spa');
      await tab.getByRole('button',{name:'前往身份服务登录'}).click();
      await tab.locator('input[name="identifier"]').waitFor();
      assert.equal(new URL(tab.url()).origin,new URL(fixture.platform).origin);
      return (await tab.locator('input[name="transaction_id"]').first().inputValue()).replaceAll('-','');
    }));
    assert.notEqual(ids[0],ids[1]);
    const cookies = async () => (await context.cookies(fixture.platform)).map(c=>c.name);
    for (const id of ids) assert.ok((await cookies()).some(name=>name.endsWith(id)));
    for (const [i,tab] of tabs.entries()) {
      await tab.locator('input[name="identifier"]').fill(fixture.product_owner);
      await tab.locator('input[name="password"]').fill(password);
      await tab.locator('form').filter({has:tab.locator('input[name="password"]')}).getByRole('button').click();
      await tab.getByText('已登录报告产品。当前租户为 reports。').waitFor();
      assert.equal(new URL(tab.url()).origin,new URL(fixture.product).origin);
      assert.equal(new URL(tab.url()).search,'');
      const pending = await cookies();
      assert.ok(!pending.some(name=>name.endsWith(ids[i])));
      if (i===0) assert.ok(pending.some(name=>name.endsWith(ids[1])));
    }
  } finally {
    await Promise.all(tabs.map(tab=>tab.close()));
  }
}
