// Fixed upstream browser regression groups, including retained browser-only contracts.
// Credentials stay in memory; only fixed identifiers/statuses enter the result.
import assert from 'node:assert/strict';
import { readFile, mkdir, writeFile, realpath } from 'node:fs/promises';
import { dirname, basename, join } from 'node:path';
import { tmpdir } from 'node:os';
import { pathToFileURL } from 'node:url';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { runNavigationChecks, runLateLogoutCheck } from './ci_e2e_navigation.mjs';
import { createAuthorizationChecks } from './ci_e2e_authorization.mjs';

const groups = ['E01', 'E02', 'E03', 'E04', 'E05', 'E06'];
const results = groups.map(id => ({ id, status: 'not_run', checks: [] }));
const contexts = [], pageErrors = [];
const acceptedDialogs = new WeakSet();
async function accepting(page, action) {
  acceptedDialogs.add(page);
  try { return await action(); } finally { acceptedDialogs.delete(page); }
}
let failureDiagnostic;
let browser, browserVersion, playwrightVersion, current, stage = 'fixture', failed = false, browserClosed = false;
const output = process.env.IDP_UI_OUTPUT_DIR;
assert.ok(output, 'IDP_UI_OUTPUT_DIR is required');
await mkdir(output, { recursive: true });
const button = (p, name) => p.getByRole('button', { name: new RegExp('^' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/([\u3400-\u9fff])(?=[\u3400-\u9fff])/g, '$1\\s*') + '$') });
const dialog = (p, name) => p.getByRole('dialog', { name, exact: true });
const drawer = p => dialog(p, '客户端配置');
const confirmation = p => dialog(p, '确认保存客户端配置');
const settle = p => p.waitForFunction(() => !document.querySelector('.management-client-loading, .ant-spin-spinning, .ant-spin-blur'));
const checked = async (name, fn) => {
  stage = name;
  const result = { id: name, status: 'running' }; current.checks.push(result);
  try { await fn(); result.status = 'passed'; }
  catch (error) { result.status = 'failed'; throw error; }
};
async function group(id, fn) {
  current = results.find(result => result.id === id);
  current.status = 'running'; const start = Date.now();
  await fn(); assert.equal(pageErrors.length, 0);
  current.duration_ms = Date.now() - start; current.status = 'passed';
  console.log(`PASS ${id}`); current = undefined;
}
try {
  const statePath = await realpath(process.env.IDP_UI_TEST_FIXTURE);
  const fixture = JSON.parse(await readFile(statePath, 'utf8'));
  assert.equal(dirname(statePath), await realpath(fixture.dir));
  assert.equal(dirname(dirname(statePath)), await realpath(tmpdir()));
  assert.match(basename(fixture.dir), /^idp-ui-b-[a-zA-Z0-9_-]+$/);
  if (fixture.borrowed_database) {
    assert.equal(fixture.container, process.env.IDP_UI_PG_CONTAINER);
    assert.equal(fixture.db_uri === process.env.IDP_UI_FIXTURE_PG_URI, true, 'wrong test database');
    assert.match(new URL(fixture.db_uri).pathname, /^\/idp_e2e_[a-f0-9]{20}$/);
  } else {
    assert.match(fixture.container, /^idp-ui-b-[a-f0-9]+$/);
    assert.equal(execFileSync('docker', ['inspect', '--format', '{{index .Config.Labels "idp.ui-b.fixture"}}', fixture.container], { encoding: 'utf8', timeout: 15000 }).trim(), fixture.dir);
  }
  assert.deepEqual(Object.keys(fixture.schemas).sort(), ['disabled', 'enabled']);
  for (const [mode, schema] of Object.entries(fixture.schemas)) assert.match(schema, new RegExp(`^uib_${mode}_[a-f0-9]+$`));
  for (const key of ['enabled', 'disabled', 'fixed', 'choose']) {
    const host = fixture.hosts[key], url = new URL(host.origin);
    assert.equal(url.protocol, 'http:'); assert.equal(url.hostname, '127.0.0.1');
    assert.ok(host.mount.startsWith('/') && host.ui.startsWith('/'));
  }
  playwrightVersion = JSON.parse(await readFile(join(dirname(process.env.IDP_UI_PLAYWRIGHT_PATH), 'package.json'), 'utf8')).version;
  const pinned = JSON.parse(await readFile(new URL('./n2-ci/package.json', import.meta.url), 'utf8')).dependencies.playwright;
  assert.equal(playwrightVersion, pinned, 'paired Playwright package version');
  const { chromium } = await import(pathToFileURL(process.env.IDP_UI_PLAYWRIGHT_PATH).href);
  stage = 'launch'; browser = await chromium.launch({ channel: 'chromium', headless: true });
  browserVersion = browser.version();
  async function context() {
    const c = await browser.newContext({ viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' });
    contexts.push(c); return c;
  }
  async function open(c, key = 'enabled', login = true) {
    const host = fixture.hosts[key], page = await c.newPage(); let bearer;
    page.setDefaultTimeout(15000); page.setDefaultNavigationTimeout(30000);
    page.on('pageerror', () => pageErrors.push('pageerror'));
    page.on('dialog', d => acceptedDialogs.has(page) ? d.accept() : d.dismiss());
    page.on('request', r => {
      const token = r.headers().authorization;
      if (new URL(r.url()).pathname.startsWith(host.mount + '/admin/') && token?.startsWith('Bearer ')) bearer = token;
    });
    const hash = key === 'disabled' ? '#/system/clients' : ['fixed', 'choose'].includes(key) ? '#/tenants/tenant-a/home' : '#/platform/clients';
    await page.goto(host.origin + host.ui + '/' + hash);
    const t = { page, host, bearer: () => bearer };
    if (login) await signIn(t, ['fixed', 'choose'].includes(key) ? 'tenant-a@example.test' : 'admin@example.test', fixture.password);
    return t;
  }
  async function signIn(t, email, password) {
    await t.page.getByLabel('邮箱', { exact: true }).fill(email);
    await t.page.getByLabel('密码', { exact: true }).fill(password);
    await button(t.page, '登录').click();
    if (t.host.label === 'choose') await button(t.page, '进入 UI B tenant-a').click();
    await t.page.locator('.management-shell').waitFor(); await settle(t.page);
  }
  async function request(t, path, headers = {}) {
    assert.ok(t.bearer()?.startsWith('Bearer '));
    return t.page.request.get(t.host.origin + t.host.mount + '/admin' + path, { headers: { authorization: t.bearer(), ...headers } });
  }
  async function read(t, path, headers) { const response = await request(t, path, headers); assert.equal(response.status(), 200); return response.json(); }
  async function session(t) {
    await button(t.page, '当前会话').click(); await dialog(t.page, '当前管理会话').waitFor();
    const value = await read(t, '/auth/session');
    await t.page.keyboard.press('Escape'); await dialog(t.page, '当前管理会话').waitFor({ state: 'hidden' }); return value;
  }
  async function locate(p, id) {
    await button(p, '按 ID 登记 / 编辑').click(); const modal = dialog(p, '按 ID 登记 / 编辑');
    await modal.getByLabel('客户端 ID', { exact: true }).fill(id);
    await button(modal, '读取配置').click(); await modal.waitFor({ state: 'hidden' });
    await drawer(p).waitFor(); await button(drawer(p), '重新读取配置').waitFor(); await settle(p);
  }
  async function review(p) { await button(drawer(p), '核对并保存').click(); await confirmation(p).waitFor(); }
  async function close(p) { await accepting(p, () => button(drawer(p), '关闭配置').click()); await drawer(p).waitFor({ state: 'hidden' }); }
  const helpers = { fixture, context, open, signIn, session, request, read, button, dialog, settle, accepting, checked };
  const authorization = createAuthorizationChecks(helpers);
  async function noStoredSecret(page, secret) {
    assert.equal(page.url().includes(secret), false, 'secret in URL');
    assert.equal(await page.evaluate(secret => Object.values(localStorage).concat(Object.values(sessionStorage)).some(value => value.includes(secret)), secret), false, 'secret in browser storage');
  }
  async function noSecret(page, secret) {
    assert.equal((await confirmation(page).innerText()).includes(secret), false, 'secret in confirmation');
    await noStoredSecret(page, secret);
  }
  let operator;
  const clientId = 'ci-e2e-' + randomBytes(6).toString('hex');
  await group('E01', async () => {
    const t = await open(await context(), 'enabled', false);
    await checked('E01.invalid_credentials', async () => {
      await t.page.getByLabel('邮箱', { exact: true }).fill('admin@example.test');
      await t.page.getByLabel('密码', { exact: true }).fill('synthetic-wrong-password');
      const response = t.page.waitForResponse(r => r.url().endsWith('/admin/auth/browser/login'));
      await button(t.page, '登录').click(); assert.equal((await response).status(), 401);
      await t.page.getByRole('alert').waitFor(); assert.equal(await t.page.locator('.management-shell').count(), 0);
    });
    await checked('E01.coordination_failure_clears_password', async () => {
      const c = await context();
      await c.addInitScript(() => { Storage.prototype.setItem = () => {}; });
      const denied = await open(c, 'enabled', false); let logins = 0;
      denied.page.on('request', r => { if (r.method() === 'POST' && r.url().endsWith('/admin/auth/browser/login')) logins++; });
      await denied.page.getByLabel('邮箱', { exact: true }).fill('admin@example.test');
      await denied.page.getByLabel('密码', { exact: true }).fill(fixture.password);
      await button(denied.page, '登录').click(); await denied.page.getByRole('alert').waitFor();
      assert.equal(logins, 0); assert.equal(await denied.page.locator('.management-shell').count(), 0);
      assert.equal(await denied.page.getByLabel('密码', { exact: true }).inputValue(), '');
      assert.equal(await denied.page.getByLabel('邮箱', { exact: true }).inputValue(), 'admin@example.test');
    });
    await checked('E01.login_restore_logout', async () => {
      await signIn(t, 'admin@example.test', fixture.password); const before = await session(t);
      await t.page.reload(); await t.page.locator('.management-shell').waitFor(); assert.equal((await session(t)).session_id, before.session_id);
      assert.ok(before.account_name && before.account_name !== before.account_id);
      const accountMenu = t.page.getByRole('button', { name: '账号菜单，' + before.account_name, exact: true });
      await accountMenu.press('Enter');
      await t.page.getByRole('menuitem', { name: '退出登录', exact: true }).waitFor();
      await t.page.keyboard.press('Escape');
      await t.page.getByRole('menuitem', { name: '退出登录', exact: true }).waitFor({ state: 'hidden' });
      const old = t.bearer();
      assert.ok(old?.startsWith('Bearer '));
      const endpoint = t.host.origin + t.host.mount + '/admin/auth/browser/logout';
      // The client clears the page before the network operation completes.
      // Wait for the real revocation response before probing the old token.
      const logoutResponse = t.page.waitForResponse(r => r.url() === endpoint && r.request().method() === 'POST');
      await t.page.getByRole('button', { name: /^账号菜单，/ }).click();
      await t.page.getByRole('menuitem', { name: '退出登录', exact: true }).click();
      assert.equal((await logoutResponse).status(), 204);
      await t.page.getByLabel('邮箱', { exact: true }).waitFor();
      const response = await t.page.request.get(t.host.origin + t.host.mount + '/admin/auth/session', { headers: { authorization: old } });
      assert.equal(response.status(), 401);
    });
  });
  await group('E02', async () => {
    await checked('E02.modes_and_scope', async () => {
      operator = await open(await context());
      for (const t of [operator, await open(await context(), 'disabled')]) {
        await t.page.getByRole('heading', { name: '客户端管理', exact: true }).waitFor();
        await locate(t.page, 'management-ui-b'); await drawer(t.page).getByText('正在编辑已有配置', { exact: false }).waitFor(); await close(t.page);
      }
      const fixed = await open(await context(), 'fixed'); let calls = 0;
      assert.deepEqual((await session(fixed)).tenant_workspace, { tenant_name: 'UI B tenant-a', can_switch_tenant: false });
      await fixed.page.locator('.management-sidebar').getByText('UI B tenant-a', { exact: true }).waitFor();
      fixed.page.on('request', r => { if (new URL(r.url()).pathname.includes('/admin/clients')) calls++; });
      await fixed.page.evaluate(() => { location.hash = '#/platform/clients'; });
      await fixed.page.getByRole('heading', { name: '无权访问', exact: true }).waitFor(); assert.equal(calls, 0);
      assert.equal((await request(fixed, '/clients?limit=1', { 'x-embedded-idp-tenant-id': '0', 'x-embedded-idp-subject': 'synthetic-admin' })).status(), 403);
      const forged = await operator.page.request.get(operator.host.origin + operator.host.mount + '/admin/tenants', { headers: { 'x-embedded-idp-subject': 'synthetic-admin' } }); assert.equal(forged.status(), 401);
    });
    await runNavigationChecks(helpers);
    if (fixture.borrowed_database) {
      await checked('E02.v4_governance_owner_and_member_scope', async () => {
        const chooser = await open(await context(), 'choose', false);
        await chooser.page.getByLabel('邮箱', { exact: true }).fill('tenant-a@example.test');
        await chooser.page.getByLabel('密码', { exact: true }).fill(fixture.password);
        await button(chooser.page, '登录').click();
        await button(chooser.page, '进入 UI B tenant-b').waitFor();
        assert.equal(await button(chooser.page, '进入 UI B tenant-c').count(), 0);
        await button(chooser.page, '进入 UI B tenant-b').click();
        await chooser.page.locator('.management-shell').waitFor();
        assert.equal(await chooser.page.locator('meta[name="idp-tenant-governance"][content="enabled"]').count(), 1);
        await chooser.page.evaluate(() => { location.hash = '#/tenants/tenant-b/governance'; });
        const viewer = await read(chooser, '/tenant-governance/self');
        assert.equal(viewer.tenant_id, 'tenant-b');
        assert.equal(viewer.is_tenant_admin, true);
        await chooser.page.locator('.tenant-owner-summary').getByText('租户管理员', { exact: true }).waitFor();
        assert.equal(await button(chooser.page, '任命管理员').count(), 0);

        const owner = await open(await context(), 'fixed');
        const p = owner.page;
        await p.evaluate(() => { location.hash = '#/tenants/tenant-a/governance'; });
        await p.locator('.tenant-owner-summary').getByText('所有者', { exact: true }).waitFor();
        const initial = await read(owner, '/tenant-governance/self');
        for (const name of ['任命管理员', '移除管理员权限']) {
          await button(p, name).click();
          const row = p.getByRole('row').filter({ hasText: 'tenant-b@example.test' });
          await button(row, '选择此成员').click();
          await button(p, '核对并继续').click();
          const modal = dialog(p, '确认' + name);
          await modal.getByText('目标账号：', { exact: false }).waitFor();
          await button(modal, name).click();
          await modal.waitFor({ state: 'hidden' });
          await p.locator('.tenant-owner-summary').getByText('所有者', { exact: true }).waitFor();
          const now = await read(owner, '/tenant-governance/self');
          assert.equal(now.version, initial.version + (name === '任命管理员' ? 1 : 2));
        }
      });
    }
  });
  await group('E03', async () => {
    await checked('E03.create_and_readback', async () => {
      const p = operator.page; await locate(p, clientId); await drawer(p).getByText('此 ID 尚未登记', { exact: false }).waitFor();
      await drawer(p).getByLabel('名称', { exact: true }).fill('CI synthetic client');
      await drawer(p).getByLabel('客户端类型', { exact: true }).focus(); await p.keyboard.press('ArrowDown');
      await p.locator('.ant-select-dropdown:visible').getByText('机密 Web 客户端', { exact: true }).click();
      await drawer(p).getByLabel('允许的回调地址（每行一个）', { exact: true }).fill('https://example.test/callback');
      const secret = 'CI-synthetic-' + randomBytes(16).toString('hex');
      await drawer(p).getByLabel('客户端密钥', { exact: true }).fill(secret);
      await review(p); await noSecret(p, secret);
      await button(confirmation(p), '返回修改').click();
      assert.equal(await drawer(p).getByLabel('客户端密钥', { exact: true }).inputValue(), ''); await noStoredSecret(p, secret);
      await drawer(p).getByLabel('客户端密钥', { exact: true }).fill(secret);
      await review(p); await noSecret(p, secret); const posted = p.waitForResponse(r => r.url().endsWith('/clients/upsert') && r.request().method() === 'POST');
      await button(confirmation(p), '确认保存').click(); assert.equal((await posted).status(), 200);
      await p.getByText(/配置已保存/).first().waitFor(); await settle(p);
      assert.equal(await drawer(p).getByLabel('客户端密钥', { exact: true }).inputValue(), ''); await noStoredSecret(p, secret); await close(p);
      await locate(p, clientId); assert.equal(await drawer(p).getByLabel('名称', { exact: true }).inputValue(), 'CI synthetic client');
      const actual = (await read(operator, '/clients/-/lookup?client_id=' + clientId)).client;
      assert.equal(actual.client_name, 'CI synthetic client'); assert.equal(actual.client_type, 'confidential_web');
      assert.equal(actual.client_secret_configured, true); await noStoredSecret(p, secret); await close(p);
    });
    await checked('E03.cursor_reset', async () => {
      const p = operator.page, base = operator.host.origin + operator.host.mount + '/admin/clients';
      const actual = await read(operator, '/clients?limit=50'); assert.ok(actual.items.length >= 2);
      const cursors = [], pattern = url => url.href.split('?')[0] === base;
      const handler = route => {
        const cursor = new URL(route.request().url()).searchParams.get('cursor'); cursors.push(cursor);
        return route.fulfill({ json: { ...actual, items: [actual.items[cursor ? 1 : 0]], has_more: !cursor, next_cursor: cursor ? null : 'ci-next' } });
      };
      await p.route(pattern, handler);
      try {
        await button(p, '刷新客户端').click(); await p.getByText('第 1 页', { exact: true }).waitFor(); await settle(p);
        await button(p, '下一页').click(); await p.getByText('第 2 页', { exact: true }).waitFor(); await settle(p);
        await button(p, '重置筛选').click(); await p.getByText('第 1 页', { exact: true }).waitFor(); await settle(p);
        assert.deepEqual(cursors, [null, 'ci-next', null]);
      } finally { await p.unroute(pattern, handler); }
    });
    await authorization.writeAndReadback();
  });
  await group('E04', async () => {
    await checked('E04.revoke_cancel_confirm', async () => {
      stage = 'E04.open_first'; const first = await open(await context(), 'fixed');
      stage = 'E04.open_second'; const second = await open(await context(), 'fixed');
      stage = 'E04.read_sessions'; const a = await session(first), b = await session(second), p = operator.page;
      assert.notEqual(a.session_id, b.session_id);
      stage = 'E04.navigate';
      await accepting(p, async () => {
        await p.evaluate(() => { location.hash = '#/tenants/tenant-a/sessions'; });
        await p.getByRole('heading', { name: '会话管理', exact: true }).waitFor(); await settle(p);
      });
      stage = 'E04.query';
      await p.getByLabel('用户 ID', { exact: true }).fill(a.account_id); await button(p, '查询').click();
      stage = 'E04.open_detail';
      await button(p, `查看会话 ${a.session_id}`).click(); const detail = dialog(p, '会话详情');
      const endpoint = `/sessions/${a.session_id}/revoke`; let writes = 0;
      p.on('request', r => { if (r.method() === 'POST' && new URL(r.url()).pathname.endsWith(endpoint)) writes++; });
      stage = 'E04.cancel';
      await button(detail, '撤销会话').click(); await button(dialog(p, '确认撤销会话'), '取消').focus(); await p.keyboard.press('Enter');
      stage = 'E04.verify_cancel';
      assert.equal(writes, 0); assert.equal((await read(operator, `/sessions/${a.session_id}`, { 'x-embedded-idp-tenant-id': 'tenant-a' })).status, 'active');
      stage = 'E04.confirm';
      await button(detail, '撤销会话').click(); const response = p.waitForResponse(r => new URL(r.url()).pathname.endsWith(endpoint));
      await button(dialog(p, '确认撤销会话'), '确认撤销').click(); assert.ok((await response).ok()); assert.equal(writes, 1);
      stage = 'E04.verify_revoke';
      assert.equal((await read(operator, `/sessions/${a.session_id}`, { 'x-embedded-idp-tenant-id': 'tenant-a' })).status, 'revoked');
      assert.equal((await request(first, '/auth/session')).status(), 401); assert.equal((await read(second, '/auth/session')).session_id, b.session_id);
    });
  });
  await group('E05', async () => {
    const t = await open(await context()), p = t.page, base = t.host.origin + t.host.mount + '/admin/clients';
    const lookup = new URL(base + '/-/lookup');
    const exactLookup = url => url.origin === lookup.origin && url.pathname === lookup.pathname &&
      url.searchParams.size === 1 && url.searchParams.get('client_id') === clientId;
    async function reread(status, injected = false) {
      // Bind the assertion to the request started by this click, not a late
      // response from a previous lookup that happens to have the same URL.
      const pending = p.waitForRequest(r => r.method() === 'GET' && exactLookup(new URL(r.url())));
      await accepting(p, () => button(drawer(p), '重新读取配置').click());
      const response = await (await pending).response();
      assert.ok(response, 'client lookup did not return a response');
      assert.equal(response.status(), status);
      assert.equal(response.headers()['x-idp-ci-injected-lookup'], injected ? String(status) : undefined);
      // The UI consumes successful JSON but not error bodies. Check the
      // success payload here; the error cases assert their distinct UI states.
      if (status === 200) assert.equal((await response.json()).client_id, clientId);
      await settle(p);
    }
    await checked('E05.injected_read_errors', async () => {
      for (const status of [403, 500]) {
        const pattern = url => url.pathname.endsWith('/clients/-/lookup') && url.searchParams.get('client_id') === clientId;
        await p.route(pattern, route => route.fulfill({ status, json: {} })); await locate(p, clientId);
        assert.equal(await drawer(p).getByLabel('名称', { exact: true }).count(), 0); assert.equal(await button(drawer(p), '核对并保存').count(), 0);
        await close(p); await p.unroute(pattern);
      }
      const pattern = url => url.href.split('?')[0] === base;
      await p.route(pattern, route => route.fulfill({ status: 500, json: {} })); await button(p, '刷新客户端').click();
      await p.getByText('读取客户端配置失败', { exact: true }).waitFor(); assert.equal(await p.getByText('尚无客户端配置，可按 ID 登记接入应用。', { exact: true }).count(), 0);
      await p.unroute(pattern); await button(p, '刷新客户端').click(); await settle(p);
    });
    await checked('E05.saved_read_failure', async () => {
      await locate(p, clientId); await drawer(p).getByLabel('名称', { exact: true }).fill('CI confirmed write');
      let writes = 0;
      const mark = r => { if (r.method() === 'POST' && r.url() === base + '/upsert') writes++; };
      let injectFailure = true;
      const fail = route => writes && injectFailure
        ? route.fulfill({ status: 503, headers: { 'cache-control': 'no-store' }, json: {} })
        : route.continue();
      p.on('request', mark); await p.route(exactLookup, fail);
      try {
        await review(p); await button(confirmation(p), '确认保存').click();
        await drawer(p).getByText('配置已保存，重新读取失败', { exact: true }).waitFor(); assert.equal(writes, 1);
        injectFailure = false; await reread(200);
        assert.equal(await drawer(p).getByLabel('名称', { exact: true }).inputValue(), 'CI confirmed write');
        assert.equal(writes, 1); await close(p);
      } finally { p.off('request', mark); await p.unroute(exactLookup, fail); }
    });
    await checked('E05.real_write_lost_response', async () => {
      await locate(p, clientId); await drawer(p).getByLabel('名称', { exact: true }).fill('CI uncertain response');
      let writes = 0, verified = false, routeFailure = false, injectedStatus;
      const lookupAttempts = [];
      const mark = r => { if (r.method() === 'POST' && r.url() === base + '/upsert') writes++; };
      const loseWriteResponse = async route => {
        try {
          const response = await route.fetch(); assert.ok(response.ok());
          assert.equal((await read(t, '/clients/-/lookup?client_id=' + clientId)).client.client_name, 'CI uncertain response'); verified = true;
        } catch { routeFailure = true; }
        await route.abort('failed');
      };
      const recover = route => {
        if (route.request().method() !== 'GET') return route.continue();
        lookupAttempts.push(injectedStatus ?? 'origin');
        if (injectedStatus === undefined) return route.continue();
        return route.fulfill({
          status: injectedStatus,
          headers: { 'cache-control': 'no-store', 'x-idp-ci-injected-lookup': String(injectedStatus) },
          json: injectedStatus === 200 ? { client_id: clientId, client: null } : {},
        });
      };
      p.on('request', mark);
      try {
        await p.route(base + '/upsert', loseWriteResponse);
        await review(p); await button(confirmation(p), '确认保存').click();
        await drawer(p).getByText('保存结果未确认，请勿重复提交', { exact: true }).waitFor();
        assert.equal(routeFailure, false); assert.equal(verified, true); assert.equal(writes, 1); assert.equal(await button(drawer(p), '核对并保存').isDisabled(), true);
        await p.unroute(base + '/upsert', loseWriteResponse);
        // Keep one route installed through the final, real lookup. Each phase
        // waits for its own response before changing the next response.
        await p.route(exactLookup, recover);
        for (const status of [200, 404]) {
          stage = 'E05.recovery_injected_' + status;
          injectedStatus = status;
          await reread(status, true);
          await drawer(p).getByText('读取客户端配置失败', { exact: true }).waitFor();
          const expected = status === 200
            ? '当前未能确认原客户端配置。请重新读取核对；不会自动转为登记或重复保存。'
            : '客户端精确查询未确认，请核对服务版本与管理入口挂载。';
          await drawer(p).getByText(expected, { exact: true }).waitFor();
          assert.equal(await drawer(p).getByText('此 ID 尚未登记', { exact: false }).count(), 0);
          assert.equal(await button(drawer(p), '核对并保存').count(), 0); assert.equal(writes, 1);
        }
        stage = 'E05.recovery_origin_readback';
        injectedStatus = undefined;
        await reread(200);
        assert.deepEqual(lookupAttempts, [200, 404, 'origin']);
        assert.equal(await button(drawer(p), '核对并保存').isDisabled(), false);
        assert.equal(await drawer(p).getByLabel('名称', { exact: true }).inputValue(), 'CI uncertain response');
        assert.equal(writes, 1); await close(p);
      } finally {
        p.off('request', mark);
        await p.unroute(base + '/upsert', loseWriteResponse);
        await p.unroute(exactLookup, recover);
      }
    });
    await authorization.recoverOriginalScope();
    await authorization.tenantPartialSuccess();
    await checked('E05.injected_401_exits_session', async () => {
      await p.route(url => url.href.split('?')[0] === base, route => route.fulfill({ status: 401, json: {} }));
      await button(p, '刷新客户端').click(); await p.getByLabel('邮箱', { exact: true }).waitFor(); assert.equal(await p.locator('.management-shell').count(), 0);
    });
  });
  await group('E06', async () => {
    await checked('E06.real_two_tab_refresh', async () => {
      const c = await context(), host = fixture.hosts.enabled;
      for (const action of ['login', 'restore']) await c.route(host.origin + host.mount + '/admin/auth/browser/' + action, async route => {
        const response = await route.fetch(); if (response.status() !== 200) return route.fulfill({ response });
        const body = await response.json(); body.tokens.access_expires_at_unix_secs = Math.floor(Date.now() / 1000) + 300; await route.fulfill({ response, json: body });
      });
      const first = await open(c), second = await open(c, 'enabled', false); await second.page.locator('.management-shell').waitFor();
      const original = await session(first); assert.equal((await session(second)).session_id, original.session_id);
      let active = 0, maximum = 0; const statuses = [];
      await c.route(host.origin + host.mount + '/admin/auth/browser/refresh', async route => {
        active++; maximum = Math.max(maximum, active);
        try { await new Promise(resolve => setTimeout(resolve, 150)); const response = await route.fetch(); statuses.push(response.status()); await route.fulfill({ response }); } finally { active--; }
      });
      for (const t of [first, second]) await t.page.evaluate(() => { const now = Date.now.bind(Date); Date.now = () => now() + 280000; });
      await Promise.all([first, second].map(async t => {
        const response = t.page.waitForResponse(r => r.request().method() === 'GET' && new URL(r.url()).pathname === host.mount + '/admin/clients');
        await button(t.page, '刷新客户端').click(); assert.equal((await response).status(), 200);
      }));
      assert.equal(maximum, 1); assert.deepEqual(statuses, [200, 200]);
      for (const t of [first, second]) assert.equal((await session(t)).session_id, original.session_id);
      const other = await open(c, 'disabled'), otherSession = await session(other);
      await first.page.getByRole('button', { name: /^账号菜单，/ }).click();
      await first.page.getByRole('menuitem', { name: '退出登录', exact: true }).click(); await first.page.getByLabel('邮箱', { exact: true }).waitFor(); await second.page.getByLabel('邮箱', { exact: true }).waitFor();
      await other.page.reload(); await other.page.locator('.management-shell').waitFor(); assert.equal((await session(other)).session_id, otherSession.session_id);
    });
    await runLateLogoutCheck(helpers);
  });
} catch (error) {
  const allowed = ['AssertionError', 'TimeoutError', 'TypeError', 'SyntaxError', 'Error'];
  const frame = String(error.stack ?? '').match(/(check_ci_e2e|ci_e2e_navigation|ci_e2e_authorization)\.mjs:(\d+):\d+/);
  failureDiagnostic = { type: allowed.includes(error.name) ? error.name : 'Error', checker_file: frame ? frame[1] + '.mjs' : null, checker_line: frame ? Number(frame[2]) : null,
    actual_number: Number.isSafeInteger(error.actual) ? error.actual : null, expected_number: Number.isSafeInteger(error.expected) ? error.expected : null };
  failed = true;
  if (current) { current.status = 'failed'; current.failed_stage = stage; }
  console.error(`FAIL ${stage}`); // Never print Playwright errors, URLs, response bodies or tokens.
} finally {
  const cleanupErrors = [];
  for (const c of contexts) { try { await c.close(); } catch { cleanupErrors.push('context_close'); } }
  if (browser) { try { await browser.close(); browserClosed = true; } catch { cleanupErrors.push('browser_close'); } }
  const complete = !failed && cleanupErrors.length === 0 && results.every(r => r.status === 'passed') && pageErrors.length === 0;
  await writeFile(join(output, 'ci-e2e-results.json'), JSON.stringify({ schema_version: 1, suite: 'critical-e2e', status: complete ? 'passed' : 'failed', browser_version: browserVersion ?? null, playwright_version: playwrightVersion ?? null, groups: results,
    complete, failure_stage: failed ? stage : null, failure_diagnostic: failureDiagnostic ?? null, page_error_count: pageErrors.length, browser_closed: browserClosed, cleanup_errors: cleanupErrors,
    viewport: { width: 1440, height: 1000 }, injections: ['E01: coordination storage denial', 'E02/E06: held real responses across target/logout', 'E03: injected cursor pages from real client projections', 'E05: HTTP errors and lost response after real write/readback', 'E06: client expiry/clock and refresh response delay; real server rotations'],
  }, null, 2) + '\n');
  if (!complete) process.exitCode = 1;
}
