// Invoked by the opt-in live_reference_host fixture; never targets a live IDP.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dirname, join } from 'node:path';
import { checkEmbeddedMemberDirectory } from "./check_embedded_member_directory.mjs";
import { checkDualManagementBrowser } from "./check_dual_management_browser.mjs";

let input = '';
for await (const chunk of process.stdin.setEncoding('utf8')) input += chunk;
const fixture = JSON.parse(input);
const { origin, platformOrigin, platformCredentials, password, admins, products, member, memberId, roleName, roleId } = fixture;
assert.match(origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
assert.match(platformOrigin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
assert.deepEqual(products, ['product-a', 'product-b']);
assert.ok([...admins, member].every(email => email.endsWith('@example.test')));
const fixturePath = process.env.IDP_MULTI_TENANT_PLAYWRIGHT_PATH;
const packagePath = join(dirname(fixturePath), 'package.json');
const pinnedPath = fileURLToPath(new URL('./n2-ci/package.json', import.meta.url));
assert.equal(JSON.parse(await readFile(packagePath)).version,
  JSON.parse(await readFile(pinnedPath)).dependencies.playwright);
const { chromium } = await import(pathToFileURL(fixturePath).href);
const executablePath = process.env.IDP_MULTI_TENANT_CHROMIUM;
const browser = await chromium.launch({
  // Use the locked Chromium headless shell both locally and in the CI
  // integration lane. The separate E2E lane still uses full Chromium.
  headless: true, timeout: 15000, ...(executablePath ? { executablePath } : {}),
});
const exact = (scope, role, name) => scope.getByRole(role, { name, exact: true });
const button = (scope, name) => scope.getByRole('button', {
  name: new RegExp('^' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    .replace(/([\u3400-\u9fff])(?=[\u3400-\u9fff])/g, '$1\\s*') + '$'),
});
const errors = [];
try {
  // The ProCard is loaded only on the platform tenants page.
  for (const width of [1440, 390]) {
    const context = await browser.newContext({ viewport: { width, height: 900 }, reducedMotion: 'reduce' });
    const page = await context.newPage();
    page.setDefaultTimeout(12000);
    page.on('pageerror', () => errors.push('page_error'));
    await page.goto(platformOrigin + '/#/platform/tenants');
    await page.getByLabel('邮箱', { exact: true }).fill(platformCredentials.email);
    await page.getByLabel('密码', { exact: true }).fill(platformCredentials.password);
    await button(page, '登录').click();
    await exact(page, 'heading', '租户管理').waitFor();
    await page.locator(".ant-pro-card").waitFor();
    const productRow = id => page.getByRole('row').filter({ has: button(page, '管理 ' + id) });
    const a = productRow('product-a'), b = productRow('product-b');
    await exact(a, 'cell', '启用').waitFor();
    await exact(b, 'cell', '启用').waitFor();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
    if (width === 1440) {
      const filter = page.getByLabel('租户 ID', { exact: true });
      await filter.fill('not-a-tenant');
      await filter.press('Enter');
      await page.getByText('没有符合条件的租户', { exact: true }).waitFor();
      await filter.fill('product-a');
      await filter.press('Enter');
      await a.waitFor();
      assert.equal(await b.count(), 0);
      const settings = button(a, '设置租户 product-a');
      await settings.click();
      const editor = exact(page, 'dialog', '租户设置');
      await editor.getByLabel('租户名称', { exact: true }).waitFor();
      await page.keyboard.press('Escape');
      await editor.waitFor({ state: 'hidden' });
      await settings.waitFor();
      await page.waitForFunction(() => document.activeElement?.getAttribute('aria-label') === '设置租户 product-a');
      await button(a, '管理 product-a').click();
      await exact(page, 'heading', '成员管理').waitFor();
      assert.ok(page.url().endsWith('#/tenants/product-a/members'));
    }
    await context.close();
  }
  console.log('PASS platform tenant table, filter, editor focus and mobile layout');

  async function actor(index) {
    const tenant = products[index];
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' });
    const page = await context.newPage();
    page.setDefaultTimeout(12000);
    page.on('pageerror', () => errors.push('page_error'));
    let bearer;
    page.on('request', r => {
      const url = new URL(r.url());
      if (url.origin === origin && url.pathname.startsWith('/api/admin/')) bearer = r.headers().authorization ?? bearer;
    });
    let drawer;
    const memberView = async () => {
      if (drawer && await drawer.isVisible()) {
        await page.keyboard.press('Escape');
        await drawer.waitFor({ state: 'hidden' });
      }
      await page.evaluate(tenant => { location.hash = '#/tenants/' + tenant + '/members'; }, tenant);
      await exact(page, 'heading', '成员管理').waitFor();
      await button(page, '查看成员角色 ' + member).click();
      assert.equal(await button(page, '查看成员角色 ' + admins[1-index]).count(), 0);
      drawer = exact(page, 'dialog', '成员角色：' + member);
      await drawer.waitFor();
      return drawer;
    };

    await page.goto(origin + '/console/#/tenants/' + tenant + '/members');
    await page.getByLabel('邮箱', { exact: true }).fill(admins[index]);
    await page.getByLabel('密码', { exact: true }).fill(password);
    await page.getByRole('button', { name: /^登\s*录$/ }).click();
    await button(page, '进入 ' + tenant).click();
    await page.locator('.management-shell').waitFor();
    const roleDrawer = await memberView();
    const decision = async () => {
      assert.ok(bearer?.startsWith('Bearer '), 'management browser session missing');
      const response = await page.request.post(origin + '/api/admin/access/check', {
        headers: { Authorization: bearer, 'x-embedded-idp-business-id': 'runtime' },
        data: { subject_id: memberId, resource_type: 'report', action: 'read' },
      });
      assert.equal(response.status(), 200);
      return (await response.json()).decision;
    };
    return { page, tenant, roleDrawer, memberView, decision };
  }

  const [a, b] = [await actor(0), await actor(1)];
  const empty = drawer => drawer.getByText('此成员当前筛选下暂无角色分配。', { exact: true });
  await empty(a.roleDrawer).waitFor();
  await empty(b.roleDrawer).waitFor();
  assert.equal(await a.decision(), 'deny');
  assert.equal(await b.decision(), 'deny');

  await button(a.roleDrawer, '分配业务角色').click();
  await button(a.roleDrawer, '选择角色 ' + roleName).click();
  await button(a.roleDrawer, '预览业务管理员授权').click();
  const grant = exact(a.page, 'dialog', '确认业务管理员授权');
  await grant.getByText('目标租户：' + a.tenant, { exact: false }).waitFor();
  await button(grant, '确认授予业务权限').click();
  await grant.waitFor({ state: 'hidden' });
  const row = a.roleDrawer.getByRole('row').filter({ hasText: roleId });
  await row.waitFor();
  assert.equal(await a.decision(), 'allow');
  assert.equal(await b.decision(), 'deny');
  await empty(await b.memberView()).waitFor();

  await button(row, '撤销').click();
  const revoke = exact(a.page, 'dialog', '确认撤销角色分配');
  await revoke.getByText('租户：' + a.tenant, { exact: false }).waitFor();
  await button(revoke, '确认撤销').click();
  await revoke.waitFor({ state: 'hidden' });
  await empty(a.roleDrawer).waitFor();
  assert.equal(await a.decision(), 'deny');
  assert.equal(await b.decision(), 'deny');
  await empty(await b.memberView()).waitFor();
  assert.equal(errors.length, 0, 'browser page errors');
  console.log('PASS tenant role grant, authorization, revocation and isolation in Chromium');
  await checkEmbeddedMemberDirectory(browser, { origin, admins, products, password, member, memberId, roleName, roleId });
  await checkDualManagementBrowser(browser, fixture);
} finally {
  await browser.close();
}
