import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {button, openManagementPage} from './check_v4_oidc_profiles.mjs';

// Use only with the disposable V4 database. Secrets are checked in browser memory.
export async function checkApplicationCredentials(fixture, browser) {
  const context = await browser.newContext();
  const platformContext = await browser.newContext();
  const page = await context.newPage(), platform = await platformContext.newPage();
  page.setDefaultTimeout(12000);
  platform.setDefaultTimeout(12000);
  const errors = [];
  page.on('pageerror', () => errors.push('credential_page_error'));
  const root = '/admin/integration/services';
  const name = '产品凭证验收 ' + randomUUID().slice(0, 8);
  const checks = [];
  const responseFor = (tab, method, suffix) => tab.waitForResponse(r => r.request().method() === method &&
    new URL(r.url()).pathname.endsWith(suffix));
  const secretBox = page.getByRole('textbox', {name:'服务密钥'});
  const serviceDialog = page.getByRole('dialog', {name, exact:true});
  async function reveal() {
    await secretBox.waitFor();
    const value = await secretBox.inputValue();
    assert.ok(/^idps1\.[a-f0-9-]{36}\.[a-f0-9]{64}$/.test(value), 'unexpected credential format');
    const saved = await page.evaluate(key => [localStorage, sessionStorage].some(storage =>
      Object.values(storage).some(record => record.includes(key))), value);
    assert.equal(saved, false);
    return value;
  }
  async function acknowledge(value) {
    await button(page, '我已保存，关闭').click();
    await secretBox.waitFor({state:'detached'});
    assert.equal(await page.evaluate(key => document.body.innerText.includes(key) ||
      [...document.querySelectorAll('input,textarea')].some(input => input.value.includes(key)),value),false);
  }
  async function mutate(area, action, suffix, status) {
    await button(area, action).click();
    const dialog = page.getByRole('dialog', {name:action, exact:true});
    const submitted = responseFor(page, 'POST', suffix);
    await button(dialog, action).click();
    assert.equal((await submitted).status(),status);
    await dialog.waitFor({state:'hidden'});
  }
  try {
    await openManagementPage(fixture, page, false, 'application-credentials');
    assert.equal(await page.locator('meta[name="idp-integration-admin"][content="enabled"]').count(),1);
    await button(page, '登记应用服务').click();
    const form = page.getByRole('dialog', {name:'登记应用服务'});
    await form.getByLabel('服务名称').fill(name);
    await form.getByRole('combobox').click();
    await page.getByText('reports / report-bff',{exact:true}).last().click();
    await form.getByRole('combobox').press('Escape');
    const info = form.getByRole('checkbox', {name:'允许读取个人资料、角色和权限'});
    assert.equal(await info.isChecked(),false);
    await info.check();
    const registering = responseFor(page, 'POST', root);
    await button(form, '核对绑定').click();
    await form.getByText('登录客户端',{exact:true}).waitFor();
    await form.getByText('签发者',{exact:true}).waitFor();
    await form.getByText('受众',{exact:true}).waitFor();
    await button(form, '登记并签发').click();
    const registered = await registering;
    assert.equal(registered.status(),201);
    const {service_id, credential_id:firstId, service} = await registered.json();
    assert.equal(service.read_user_info,true);
    const first = await reveal();
    // Keep the one-time secret available if the user cancels navigation.
    const rejected = page.waitForEvent('dialog');
    page.once('dialog', d => d.dismiss());
    await page.evaluate(() => {location.hash = '#/tenants/reports/members';});
    await rejected;
    await page.waitForURL(/application-credentials$/);
    assert.ok((await secretBox.inputValue()) === first);
    await acknowledge(first);
    const base = root + '/' + service_id;
    const originalKey = serviceDialog.locator('.management-credential-key').filter({hasText:firstId});
    await mutate(originalKey, '轮换凭证', base + '/credentials/' + firstId + '/rotate', 201);
    const rotated = await reveal();
    assert.ok(rotated !== first);
    const rotatedId = rotated.split('.')[1];
    await acknowledge(rotated);
    await originalKey.getByText('轮换过渡期',{exact:true}).waitFor();
    await mutate(originalKey, '撤销凭证', base + '/credentials/' + firstId + '/revoke', 200);
    await originalKey.getByText('已撤销',{exact:true}).waitFor();
    const currentKey = serviceDialog.locator('.management-credential-key').filter({hasText:rotatedId});
    await mutate(currentKey, '撤销凭证', base + '/credentials/' + rotatedId + '/revoke', 200);
    await mutate(serviceDialog, '签发凭证', base + '/credentials', 201);
    await acknowledge(await reveal());
    await mutate(serviceDialog, '停用服务', base + '/disable', 200);
    await serviceDialog.getByText('已停用',{exact:true}).waitFor();
    await button(serviceDialog,'重新读取').click();
    await serviceDialog.getByText('已停用',{exact:true}).waitFor();
    assert.equal(await secretBox.count(),0);
    checks.push('tenant_application_credentials_lifecycle_and_one_time_secret');

    // A platform operator opening another tenant must get a fresh tenant-scoped list.
    const listing = responseFor(platform, 'GET', root);
    await openManagementPage(fixture, platform, true, 'application-credentials');
    const identity = await (await listing).request().headerValue('authorization');
    assert.ok(identity);
    await button(platform, name).click();
    const second = 'credential-scope-' + randomUUID().slice(0,8);
    const create = await platform.request.post(new URL('/api/admin/tenants',fixture.platform).href, {
      headers:{Authorization:identity},data:{tenant_id:second,name:'凭证隔离租户',allow_registration:false,
        administrator:{kind:'new',email:second+'@example.test',password:readFileSync(fixture.password_file,'utf8').trim()}},
    });
    assert.equal(create.status(),201);
    platform.once('dialog', d => d.accept());
    const fresh = responseFor(platform,'GET',root);
    await platform.evaluate(id => {location.hash = '#/tenants/' + id + '/application-credentials';},second);
    const other = await fresh;
    assert.equal(await other.request().headerValue('x-embedded-idp-tenant-id'),second);
    await platform.getByText('尚未登记应用服务',{exact:true}).waitFor();
    assert.equal(await button(platform,name).count(),0);
    assert.equal(await platform.getByRole('dialog',{name,exact:true}).count(),0);
    checks.push('application_credentials_tenant_switch_clears_details');
    assert.equal(errors.length,0);
    return checks;
  } finally {
    await Promise.all([context.close(),platformContext.close()]);
  }
}
