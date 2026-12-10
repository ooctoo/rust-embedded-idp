import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';

export const button = (p, name) => p.getByRole('button', { name: new RegExp('^' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/([\u3400-\u9fff])(?=[\u3400-\u9fff])/g, '$1\\s*') + '$') });

export async function openManagementPage(fixture, tab, platform, destination, tenant = "reports", tenantName = "示例报告团队") {
  const url = platform ? fixture.platform : fixture.management;
  const email = platform ? fixture.account : fixture.product_owner;
  await tab.goto(url);
  await tab.getByLabel('邮箱', {exact:true}).fill(email);
  await tab.getByLabel('密码', {exact:true}).fill(readFileSync(fixture.password_file, 'utf8').trim());
  await button(tab, '登录').click();
  const enter = button(tab, '进入 ' + tenantName);
  await Promise.race([enter.waitFor(), tab.locator('.management-shell').waitFor()]);
  if (await enter.isVisible()) {
    const selected = tab.waitForResponse(r => r.request().method() === 'POST' && r.url().endsWith('/tenant-selection/complete'));
    await enter.click();
    assert.equal((await selected).status(), 200, 'management tenant selection');
  }
  await tab.locator('.management-shell').waitFor();
  await tab.goto(url + '#/tenants/' + encodeURIComponent(tenant) + '/' + destination);
}

export async function checkProfiles(fixture, browser) {
  const contexts = [];
  const errors = [];
  async function page() {
    const context = await browser.newContext();
    contexts.push(context);
    const tab = await context.newPage();
    tab.setDefaultTimeout(10000);
    tab.on('pageerror', () => errors.push('browser_error'));
    return tab;
  }
  function callback(tab, group, uri) {
    return tab.locator('[aria-label="' + group + '"]').getByRole('checkbox', {name:uri, exact:true});
  }
  async function toggleCheckbox(tab, group, uri, wanted) {
    const box = callback(tab, group, uri);
    assert.equal(await box.isChecked(), !wanted);
    await box.click();
    await box.and(tab.locator(wanted ? 'input:checked' : 'input:not(:checked)')).waitFor();
  }
  async function save(tab, platform, conflict = false) {
    await button(tab, platform ? '核对并保存核准范围' : '核对并保存渠道').click();
    const result = tab.waitForResponse(r => {
      return r.request().method() === (platform ? 'PUT' : 'PATCH') &&
        (r.url().includes('/login-profile') || r.url().includes('/login-clients/'));
    });
    await button(tab.getByRole('dialog'), '确认保存').click();
    assert.equal((await result).status(), conflict ? 409 : 200);
    if (conflict) {
      await tab.getByText('渠道版本已变化。请重新读取当前配置，再核对改动。').waitFor();
      assert.equal(await button(tab,'核对并保存渠道').isDisabled(),true);
    } else {
      await tab.getByText(/^已保存版本/).waitFor();
    }
  }
  async function reload(tab) {
    await button(tab,'重新读取').click();
    await tab.getByRole('switch',{name:'允许通过此渠道登录'}).waitFor();
  }
  async function authorize(tab, uri, expected) {
    const url = new URL('/auth/hosted/authorize', fixture.platform);
    url.search = new URLSearchParams({response_type:'code',client_id:'report-spa',redirect_uri:uri,
      scope:'openid',state:randomBytes(32).toString('base64url'),nonce:randomBytes(32).toString('base64url'),
      code_challenge:randomBytes(32).toString('base64url'),code_challenge_method:'S256'});
    const response = await tab.goto(url.href);
    assert.equal(response.status(), expected);
    assert.equal(new URL(tab.url()).origin,new URL(fixture.platform).origin);
  }

  try {
    async function consoleProfile(platform) {
      const tab = await page();
      await openManagementPage(fixture,tab,platform,'login-profiles');
      await tab.getByLabel('专用客户端 ID').fill('report-spa');
      await button(tab, '读取渠道').click();
      await tab.getByRole('switch', {name:'允许通过此渠道登录'}).waitFor();
      return tab;
    }
    const platform = await consoleProfile(true);
    const tenant = await consoleProfile(false);
    const visitor = await page();
    const alt = new URL('/callback-alt', fixture.product).href;
    const primary = new URL('/spa/callback', fixture.product).href;
    await authorize(visitor, alt, 200);
    await toggleCheckbox(platform, '平台核准的回调', alt, false);
    await save(platform, true);
    await authorize(visitor, alt, 400);
    await authorize(visitor, primary, 200);
    await toggleCheckbox(tenant, '当前生效的回调', alt, false);
    await save(tenant, false, true);
    await reload(tenant);
    assert.equal(await callback(tenant,'当前生效的回调',alt).count(), 0);
    await toggleCheckbox(platform, '平台核准的回调', alt, true);
    await toggleCheckbox(platform, '当前生效的回调', alt, true);
    await save(platform, true);
    await reload(tenant);
    await toggleCheckbox(tenant, '当前生效的回调', alt, false);
    await save(tenant, false);
    await authorize(visitor, alt, 400);
    await authorize(visitor, primary, 200);
    await tenant.getByRole('switch', {name:'允许通过此渠道登录'}).uncheck();
    await save(tenant, false);
    await authorize(visitor, primary, 400);
    await tenant.getByRole('switch', {name:'允许通过此渠道登录'}).check();
    await toggleCheckbox(tenant, '当前生效的回调', alt, true);
    await save(tenant, false);
    await authorize(visitor, alt, 200);
    assert.deepEqual(errors, []);
    return ['platform_approval_and_immediate_callback_revocation','stale_tenant_edit_conflicts',
      'delegated_callback_narrowing_disable_and_restore'];
  } finally {
    await Promise.all(contexts.map(c => c.close()));
  }
}
