// Browser-only scope and lifecycle regressions retained from the retired N2 matrix.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

const hash = (page, value) => page.evaluate(value => { location.hash = value; }, value);
const heading = (page, name) => page.getByRole('heading', { name, exact: true }).waitFor();
const gate = () => {
  let release;
  const promise = new Promise(resolve => { release = resolve; });
  return { promise, release };
};
async function bounded(promise, name) {
  let timer;
  try {
    return await Promise.race([promise, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(name)), 15000);
    })]);
  } finally { clearTimeout(timer); }
}
async function observeDialog(page, action) {
  const received = page.waitForEvent('dialog');
  await action();
  return received;
}

export async function runNavigationChecks(h) {
  const { fixture, context, open, session, button, dialog, settle, checked } = h;
  await checked('E02.choose_cancel_complete', async () => {
    const t = await open(await context(), 'choose');
    const p = t.page;
    await heading(p, '工作台');
    await p.locator('.management-sidebar').getByRole('menuitem', { name: '成员管理' }).click();
    await heading(p, '成员管理');
    const source = await session(t);
    assert.equal(source.tenant_id, 'tenant-a');
    assert.equal(source.account_name, 'tenant-a@example.test');
    const accountMenu = p.getByRole('button', { name: '账号菜单，' + source.account_name, exact: true });
    await accountMenu.waitFor();
    assert.deepEqual(source.tenant_workspace, { tenant_name: 'UI B tenant-a', can_switch_tenant: true });
    const selector = p.locator('.management-sidebar .management-tenant-switch:not(.ant-select-disabled)').getByRole('combobox', { name: '切换登录租户' });
    await selector.press('ArrowDown');
    // A mounted option can still be off-screen if reduced motion interrupts popup placement.
    await p.getByRole('option', { name: 'UI B tenant-b', exact: true }).click({ trial: true });
    // The keyboard indicator belongs to the entire Select, never its inner search field.
    assert.equal(await selector.evaluate(input => getComputedStyle(input).outlineStyle), 'none');
    assert.ok(await selector.evaluate(input => {
      const frame = input.closest('.ant-select').querySelector('.ant-select-selector');
      return frame.contains(document.activeElement) && getComputedStyle(frame).boxShadow !== 'none';
    }));
    await p.emulateMedia({ forcedColors: 'active' });
    const keyboardFrame = p.locator('.management-sidebar .management-tenant-switch .ant-select-selector');
    assert.equal(await keyboardFrame.evaluate(frame => getComputedStyle(frame).outlineStyle), 'solid');
    await p.emulateMedia({ forcedColors: 'none' });
    await selector.press('Escape');
    await heading(p, '成员管理');
    assert.deepEqual(await session(t), source);
    await p.setViewportSize({ width: 390, height: 844 });
    await button(p, '菜单').click();
    const members = p.waitForResponse(response =>
      new URL(response.url()).pathname === t.host.mount + '/admin/accounts' &&
      response.request().headers()['x-embedded-idp-tenant-id'] === 'tenant-b');
    const openMenu = dialog(p, '管理任务').getByRole('combobox', { name: '切换登录租户' });
    await dialog(p, '管理任务').locator('.management-tenant-switch:not(.ant-select-disabled)').click();
    const listbox = dialog(p, '管理任务').getByRole('listbox');
    await listbox.getByRole('option', { name: 'UI B tenant-b', exact: true }).waitFor();
    assert.equal(await listbox.getByRole('option', { name: 'UI B tenant-c', exact: true }).count(), 0);
    await openMenu.fill('tenant-b');
    assert.equal(await openMenu.evaluate(input => getComputedStyle(input).outlineStyle), 'none');
    await listbox.getByRole('option', { name: 'UI B tenant-a', exact: true }).waitFor({ state: 'hidden' });
    await openMenu.press('Enter');
    assert.equal((await members).status(), 200);
    await heading(p, '成员管理'); await settle(p);
    const selected = await session(t);
    assert.equal(selected.tenant_id, 'tenant-b');
    assert.notEqual(selected.session_id, source.session_id);
    assert.equal(selected.account_id, source.account_id);
    assert.equal(selected.account_name, source.account_name);
    await accountMenu.waitFor();
    assert.equal(selected.client_id, source.client_id);
    assert.equal(new URL(p.url()).hash, '#/tenants/tenant-b/members');
    await p.reload();
    await heading(p, '成员管理');
    await p.locator('.management-mobile-context').filter({ hasText: /^UI B tenant-b$/ }).waitFor();
    assert.equal(await p.locator('main').getByText('UI B tenant-b', { exact: true }).count(), 0);
    await p.setViewportSize({ width: 1440, height: 900 });
    await p.locator('.management-sidebar .ant-select-selection-item').filter({ hasText: /^UI B tenant-b$/ }).waitFor();
    assert.equal(await p.locator('.management-mobile-context').isVisible(), false);
    assert.deepEqual(await session(t), selected);
  });

  await checked('E02.account_security_drawer_preserves_page', async () => {
    const t = await open(await context(), 'choose'), p = t.page;
    await hash(p, '#/tenants/tenant-a/members');
    await heading(p, '成员管理');
    const email = p.getByLabel('邮箱', { exact: true });
    const trigger = button(p, '我的安全');
    const security = dialog(p, '我的账号安全');
    await email.fill('pending-filter@example.test');
    const original = await session(t);
    for (const width of [1440, 390]) {
      await p.setViewportSize({ width, height: 844 });
      await trigger.click();
      await security.getByRole('heading', { name: '本人全域会话' }).waitFor();
      assert.equal(await email.inputValue(), 'pending-filter@example.test');
      const bounds = await security.boundingBox();
      assert.ok(bounds.x >= -1 && bounds.width <= width + 1);
      await p.keyboard.press('Escape');
      await security.waitFor({ state: 'hidden' });
      await p.waitForFunction(() => document.activeElement?.getAttribute('aria-label') === '我的安全');
      assert.equal(await email.inputValue(), 'pending-filter@example.test');
      assert.equal(new URL(p.url()).hash, '#/tenants/tenant-a/members');
    }
    assert.deepEqual(await session(t), original);
  });

  await checked('E02.single_manageable_tenant_name', async () => {
    const t = await open(await context(), 'choose', false);
    const p = t.page;
    await hash(p, '#/');
    await p.getByLabel('邮箱', { exact: true }).fill('tenant-b@example.test');
    await p.getByLabel('密码', { exact: true }).fill(fixture.password);
    await button(p, '登录').click();
    await button(p, '进入 UI B tenant-b').click();
    await heading(p, '工作台');
    const identity = await session(t);
    assert.deepEqual(identity.tenant_workspace, { tenant_name: 'UI B tenant-b', can_switch_tenant: false });
    await p.locator('.management-sidebar').getByText('UI B tenant-b', { exact: true }).waitFor();
    assert.equal(await p.getByRole('combobox', { name: '切换登录租户' }).count(), 0);
  });

  await checked('E02.old_target_response', async () => {
    const t = await open(await context()), p = t.page;
    const pattern = `${t.host.origin}${t.host.mount}/admin/accounts?*`;
    const held = gate(), seen = gate(), delivered = gate();
    let routeError;
    const targets = [];
    const handler = async route => {
      const target = route.request().headers()['x-embedded-idp-tenant-id'];
      targets.push(target);
      if (target !== 'tenant-a') return route.continue();
      try {
        const response = await route.fetch(); assert.equal(response.status(), 200);
        const body = await response.json(); assert.ok(body.items.length > 0);
        for (const row of body.items) row.display_name = 'CI delayed tenant A response';
        seen.release(); await held.promise;
        await route.fulfill({ response, json: body });
      } catch (error) { routeError = error; seen.release(); }
      finally { delivered.release(); }
    };
    await p.route(pattern, handler);
    try {
      await hash(p, '#/tenants/tenant-a/members');
      await bounded(seen.promise, 'old target read not observed');
      if (routeError) throw routeError;
      await hash(p, '#/tenants/tenant-b/members');
      await heading(p, '成员管理'); await settle(p);
      assert.ok(targets.includes('tenant-b'));
      held.release(); await bounded(delivered.promise, 'old target response not delivered');
      if (routeError) throw routeError;
      await p.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      assert.equal(await p.getByText('CI delayed tenant A response', { exact: true }).count(), 0);
      assert.ok((await p.locator('.management-sidebar .management-context-name').innerText()).includes('tenant-b'));
      assert.equal(new URL(p.url()).hash, '#/tenants/tenant-b/members');
      assert.equal((await session(t)).tenant_id, '0');
    } finally { held.release(); await p.unroute(pattern, handler); }
  });

  await checked('E02.draft_and_pending_navigation_guard', async () => {
    const t = await open(await context()), p = t.page;
    const endpoint = `${t.host.origin}${t.host.mount}/admin/access/roles`;
    const key = 'ci-guard-' + randomBytes(6).toString('hex');
    let writes = 0;
    p.on('request', request => {
      if (request.url() === endpoint && request.method() === 'POST') writes++;
    });
    await hash(p, '#/tenants/tenant-b/roles'); await heading(p, '角色与权限'); await settle(p);
    await button(p, '新建角色').click();
    const editor = dialog(p, '新建业务角色');
    await editor.getByPlaceholder('例如 biz_test', { exact: true }).fill('uib');
    await editor.getByLabel('角色标识', { exact: true }).fill(key);
    await editor.getByLabel('角色名称', { exact: true }).fill('CI navigation guard');
    const cancelled = await observeDialog(p, () => hash(p, '#/tenants/tenant-a/members'));
    assert.equal(cancelled.type(), 'confirm');
    await p.waitForURL('**/#/tenants/tenant-b/roles');
    assert.equal(await editor.getByLabel('角色名称', { exact: true }).inputValue(), 'CI navigation guard');
    assert.equal(writes, 0);

    const held = gate(), seen = gate(), delivered = gate();
    let routeError;
    const handler = async route => {
      if (route.request().method() !== 'POST') return route.continue();
      try {
        assert.equal(route.request().headers()['x-embedded-idp-tenant-id'], 'tenant-b');
        assert.equal(route.request().headers()['x-embedded-idp-business-id'], 'uib');
        seen.release(); await held.promise; await route.continue();
      } catch (error) { routeError = error; seen.release(); }
      finally { delivered.release(); }
    };
    await p.route(endpoint, handler);
    try {
      await button(editor, '创建角色').click();
      await button(dialog(p, '确认创建角色'), '确认创建').click();
      await bounded(seen.promise, 'pending role write not observed');
      if (routeError) throw routeError;
      const blocked = await observeDialog(p, () => hash(p, '#/tenants/tenant-a/members'));
      assert.equal(blocked.type(), 'alert');
      await p.waitForURL('**/#/tenants/tenant-b/roles');
      assert.equal(writes, 1);
      const done = p.waitForResponse(r => r.url() === endpoint && r.request().method() === 'POST');
      held.release(); assert.equal((await done).status(), 201);
      await bounded(delivered.promise, 'pending role write not released');
      if (routeError) throw routeError;
      await editor.waitFor({ state: 'hidden' }); await settle(p);
      assert.equal(writes, 1);
      assert.equal((await session(t)).tenant_id, '0');
    } finally { held.release(); await p.unroute(endpoint, handler); }
  });
}

export async function runLateLogoutCheck(h) {
  const { context, open, session, button, checked } = h;
  await checked('E06.late_response_after_logout', async () => {
    const c = await context(), first = await open(c), p = first.page;
    const second = await open(c, 'enabled', false);
    await second.page.locator('.management-shell').waitFor();
    const identity = await session(first);
    assert.equal((await session(second)).session_id, identity.session_id);
    const endpoint = `${first.host.origin}${first.host.mount}/admin/clients`;
    const pattern = url => url.href.split('?')[0] === endpoint;
    const held = gate(), seen = gate(), delivered = gate();
    let routeError, writes = 0;
    p.on('request', request => {
      if (request.method() === 'POST' && new URL(request.url()).pathname.endsWith('/clients/upsert')) writes++;
    });
    const handler = async route => {
      try {
        const response = await route.fetch(); assert.equal(response.status(), 200);
        seen.release(); await held.promise; await route.fulfill({ response });
      } catch (error) { routeError = error; seen.release(); }
      finally { delivered.release(); }
    };
    await p.route(pattern, handler);
    try {
      await button(p, '刷新客户端').click();
      await bounded(seen.promise, 'pre-logout client read not observed');
      if (routeError) throw routeError;
      await second.page.getByRole('button', { name: /^账号菜单，/ }).click();
      await second.page.getByRole('menuitem', { name: '退出登录', exact: true }).click();
      await second.page.getByLabel('邮箱', { exact: true }).waitFor();
      await p.locator('.management-shell').waitFor({ state: 'hidden' });
      const late = p.waitForResponse(response => pattern(new URL(response.url())));
      held.release(); await bounded(delivered.promise, 'post-logout response not delivered');
      if (routeError) throw routeError;
      assert.equal(await (await late).finished(), null);
      await p.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      assert.equal(await p.locator('.management-shell').count(), 0);
      assert.equal(await p.getByRole('dialog').count(), 0);
      assert.equal(writes, 0);
      const response = await p.request.get(`${first.host.origin}${first.host.mount}/admin/auth/session`, {
        headers: { authorization: first.bearer() },
      });
      assert.equal(response.status(), 401);
    } finally { held.release(); await p.unroute(pattern, handler); }
  });
}
