import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {button,openManagementPage} from './check_v4_oidc_profiles.mjs';

const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAEElEQVR4nGNQigsEIgYIBQAWLgNF0ygEGwAAAABJRU5ErkJggg==','base64');
const titleA = '报告团队身份中心';
const titleB = '报告产品工作台';

// Runs against disposable reports in the experience fixture. Every write goes
// through the real management browser. Public reads use a separate context.
export async function checkBranding(fixture,browser) {
  const contexts = [];
  const errors = [];
  async function page() {
    const context = await browser.newContext();
    contexts.push(context);
    const tab = await context.newPage();
    tab.setDefaultTimeout(10000);
    tab.on('pageerror',()=>errors.push('browser_error'));
    return tab;
  }
  const isApi = url => new URL(url).pathname.includes('/admin/') && url.includes('branding');
  function mutation(tab,method,suffix) {
    return tab.waitForResponse(r=>r.request().method()===method && isApi(r.url()) && r.url().endsWith(suffix));
  }
  async function draft(tab, suffix, status=200) {
    const reply = mutation(tab,'PUT',suffix);
    await button(tab,'保存品牌草稿').click();
    assert.equal((await reply).status(),status);
    if (status===200) await tab.getByText('品牌草稿已保存。',{exact:true}).waitFor();
  }
  async function publish(tab, rollback=false) {
    const response = mutation(tab,'POST',rollback?'/rollback':'/publish');
    await button(tab,rollback?'回滚到上一版':'发布已保存草稿').click();
    await button(tab.getByRole('dialog'),rollback?'确认回滚':'确认发布').click();
    const result = await response;
    assert.equal(result.status(),200);
    const payload = await result.json();
    assert.ok(typeof payload.audit_id === 'string' && payload.audit_id.length > 0);
    return payload;
  }
  async function view(tab) {
    const target = new URL('/auth/hosted/authorize',fixture.platform);
    target.search = new URLSearchParams({response_type:'code',client_id:'report-spa',redirect_uri:fixture.product + '/spa/callback',
      scope:'openid',state:randomBytes(32).toString('base64url'),nonce:randomBytes(32).toString('base64url'),
      code_challenge:randomBytes(32).toString('base64url'),code_challenge_method:'S256'});
    assert.equal((await tab.goto(target.href)).status(),200);
  }
  try {
    const tenant = await page();
    const platform = await page();
    const visitor = await page();
    async function enter(tab, asPlatform, suffix, data=fixture, tenantId='reports', tenantName='示例报告团队') {
      const [response] = await Promise.all([
        tab.waitForResponse(r=>r.request().method()==='GET' && new URL(r.url()).pathname.endsWith(suffix),{timeout:60000}),
        openManagementPage(data,tab,asPlatform,'branding',tenantId,tenantName),
      ]);
      assert.equal(response.status(),200);
      await tab.getByLabel('显示名称').waitFor();
      return response;
    }
    const privateRead = await enter(tenant,false,'/admin/tenant-branding/self');
    const platformRead = await enter(platform,true,'/tenants/reports/branding');
    const auth = await privateRead.request().headerValue('authorization');
    assert.ok(auth);
    const platformOnly = new URL('/api/admin/tenants/reports/branding',fixture.management);
    const forbidden = await tenant.request.get(platformOnly.href,{headers:{Authorization:auth}});
    assert.equal(forbidden.status(),403);
    assert.equal((await visitor.request.get(privateRead.url())).status(),401);
    await tenant.getByLabel('显示名称').fill(titleA);
    await tenant.getByLabel('简短说明').fill('登录以查看自己的项目报告。');
    const language = tenant.getByRole('combobox', {name:'登录页语言'});
    await language.scrollIntoViewIfNeeded();
    await language.press('ArrowDown');
    await tenant.getByRole('option', {name:'English', exact:true}).click();
    await tenant.getByLabel('品牌主色').fill('#eeeeee');
    assert.equal(await button(tenant,'保存品牌草稿').isDisabled(),true);
    await tenant.getByLabel('品牌主色').fill('#225E51');
    const uploading = mutation(tenant,'PUT','/logo');
    await tenant.getByLabel('上传登录页 Logo').setInputFiles({name:'reports-logo.png',mimeType:'image/png',buffer:png});
    const uploaded = await uploading;
    assert.equal(uploaded.status(),200,'PNG upload returned HTTP ' + uploaded.status());
    const {logo_asset_id} = await uploaded.json();
    await tenant.getByRole('img',{name:'品牌 Logo 预览'}).waitFor();
    const privatePreview = new URL(privateRead.url()+'/logo-preview/'+encodeURIComponent(logo_asset_id));
    assert.equal((await visitor.request.get(privatePreview.href)).status(),401);

    // A different authenticated tenant must also be unable to retrieve a known private asset.
    const alternate = '..';
    const ownerEmail = 'private-brand-' + randomBytes(6).toString('hex') + '@example.test';
    const adminHeader = await platformRead.request().headerValue('authorization');
    assert.ok(adminHeader);
    const created = await platform.request.post(new URL('/api/admin/tenants',fixture.platform).href,{
      headers:{Authorization:adminHeader},
      data:{tenant_id:alternate,name:'独立品牌团队',allow_registration:false,
        administrator:{kind:'new',email:ownerEmail,password:readFileSync(fixture.password_file,'utf8').trim()}},
    });
    assert.ok(created.ok());
    const other = await page();
    const otherLogin = await enter(other,false,'/admin/tenant-branding/self',
      {...fixture,product_owner:ownerEmail},alternate,'独立品牌团队');
    const otherAuth = await otherLogin.request().headerValue('authorization');
    assert.ok(otherAuth);
    assert.equal((await other.request.get(privatePreview.href,{headers:{Authorization:otherAuth}})).status(),404);
    assert.equal((await other.request.get(otherLogin.url(),{headers:{Authorization:otherAuth,'X-Embedded-Idp-Tenant-Id':'reports'}})).status(),403);
    const foreignLogoDraft = await other.request.put(otherLogin.url(),{
      headers:{Authorization:otherAuth},
      data:{...(await otherLogin.json()).draft,logo_asset_id,expected_version:0,request_id:randomUUID()},
    });
    assert.equal(foreignLogoDraft.status(),404);
    const dotPlatform = await page();
    const dotResponse = await enter(dotPlatform,true,'/admin/tenant-branding/self',fixture,alternate);
    assert.equal(await dotResponse.request().headerValue('x-embedded-idp-tenant-id'),alternate);
    assert.equal((await dotResponse.json()).tenant_id,alternate);
    const publicOrigin = new URL(fixture.platform).origin;
    const publicUrl = id => new URL('/branding/assets/'+encodeURIComponent(id),publicOrigin).href;
    assert.equal((await visitor.request.get(publicUrl(logo_asset_id))).status(),404);
    await draft(tenant,'/tenant-branding/self');
    await view(visitor);
    assert.equal(await visitor.getByText(titleA,{exact:true}).count(),0);
    const first = await publish(tenant);
    await view(visitor);
    await visitor.getByText(titleA,{exact:true}).waitFor();
    await visitor.getByRole('heading',{name:'Sign in'}).waitFor();
    const uploadKey = await uploaded.request().headerValue('idempotency-key');
    assert.ok(uploadKey);
    const retry = await tenant.request.put(uploaded.url(),{
      headers:{Authorization:auth,'Content-Type':'image/png','If-Match':'"0"','Idempotency-Key':uploadKey},
      data:png,
    });
    assert.equal(retry.status(),200);
    assert.equal((await retry.json()).logo_asset_id,logo_asset_id);
    const publicAsset = first.published.asset_id;
    assert.notEqual(publicAsset, logo_asset_id);
    const image = await visitor.request.get(publicUrl(publicAsset));
    assert.equal(image.status(),200);
    assert.equal(image.headers()['content-type'],'image/png');
    assert.equal(new URL(await visitor.locator('main img').getAttribute('src'),publicOrigin).href,publicUrl(publicAsset));

    await platform.getByLabel('显示名称').fill(titleB);
    await draft(platform,'/tenants/reports/branding',409);
    platform.once('dialog',d=>d.accept());
    await button(platform,'重新读取品牌').click();
    await platform.getByText(titleA,{exact:true}).first().waitFor();
    await platform.getByLabel('显示名称').fill(titleB);
    await draft(platform,'/tenants/reports/branding');
    const second = await publish(platform);
    assert.notEqual(second.published.asset_id,publicAsset);
    assert.equal((await visitor.request.get(publicUrl(publicAsset))).status(),404);
    await view(visitor);
    await visitor.getByText(titleB,{exact:true}).waitFor();
    const restored = await publish(platform,true);
    assert.equal(restored.draft.display_name,titleB);
    assert.equal(restored.published.display_name,titleA);
    assert.equal((await visitor.request.get(publicUrl(second.published.asset_id))).status(),404);
    await view(visitor);
    await visitor.getByText(titleA,{exact:true}).waitFor();
    assert.deepEqual(errors,[]);
    return ['private_brand_draft_logo_preview','tenant_brand_publication_and_authorization',
      'platform_branding_conflict_republish_and_rollback_revokes_old_assets'];
  } finally {
    await Promise.all(contexts.map(c=>c.close()));
  }
}
