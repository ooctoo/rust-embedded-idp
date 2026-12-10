import assert from "node:assert/strict";
import { readFile, realpath } from "node:fs/promises";
import { join } from "node:path";

const mount = "/__idp-embedded-demo/";
const platformAuth = "/platform-api/admin/auth/browser";
const tenantAuth = "/api/admin/auth/browser";
const platformCookie = "fixture_platform_admin";
const tenantCookie = "idp_management_test";

export async function checkDualManagementBrowser(browser, fixture) {
  const { origin, dualPlatformOrigin, admins, products, password, member, memberId, platformCredentials } = fixture;
  if (!dualPlatformOrigin) return;
  assert.match(origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
  assert.match(dualPlatformOrigin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
  assert.notEqual(origin, dualPlatformOrigin);
  const root = await realpath(process.env.IDP_EMBEDDED_MEMBERS_DEMO_DIR);
  const context = await browser.newContext({ viewport: { width: 1280, height: 850 }, reducedMotion: "reduce" });
  try {
    const [platform, tenant] = [await context.newPage(), await context.newPage()];
    for (const page of [platform, tenant]) page.setDefaultTimeout(12000);
    // Serve only the locally built demo assets at the tenant origin. All
    // management session and data requests reach the real reference process.
    await tenant.route(origin + mount + "**", async route => {
      const name = new URL(route.request().url()).pathname.slice(mount.length);
      assert.ok(name === "" || /^assets\/[A-Za-z0-9_.-]+\.(?:js|css)$/.test(name), "unexpected demo asset");
      const body = await readFile(join(root, name || "index.html"));
      await route.fulfill({ body, contentType: name.endsWith(".js") ? "text/javascript" : name.endsWith(".css") ? "text/css" : "text/html" });
    });

    const button = (page, name) => page.getByRole("button", { name, exact: true });
    const reply = (page, base, path) => page.waitForResponse(r => r.url() === base + path && r.request().method() === "POST");
    const identity = async response => {
      assert.equal(response.status(), 200);
      const body = await response.json();
      assert.ok(body.session?.session_id);
      assert.ok(!("refresh_token" in body.tokens));
      const { tenant_id: id, client_id: client, session_id: session } = body.session;
      return { id, client, session };
    };
    const checkCookies = async (hasPlatform, hasTenant) => {
      // The origins deliberately share a hostname. Filter by full request path
      // and inspect cookie metadata only, not their confidential values.
      for (const [base, path, name, present] of [
        [dualPlatformOrigin, platformAuth, platformCookie, hasPlatform],
        [origin, tenantAuth, tenantCookie, hasTenant],
      ]) {
        const cookies = await context.cookies(base + path + "/restore");
        assert.deepEqual(cookies.map(({ name, path, httpOnly, sameSite }) => ({ name, path, httpOnly, sameSite })),
          present ? [{ name, path, httpOnly: true, sameSite: "Strict" }] : []);
      }
    };
    await platform.goto(dualPlatformOrigin + "/platform-console/#/platform/tenants");
    await platform.getByLabel("邮箱", { exact: true }).fill(platformCredentials.email);
    await platform.getByLabel("密码", { exact: true }).fill(platformCredentials.password);
    const platformLogin = reply(platform, dualPlatformOrigin, platformAuth + "/login");
    await platform.getByRole("button", { name: /^登\s*录$/ }).click();
    const platformOwner = await identity(await platformLogin);
    assert.equal(platformOwner.id, "0");
    assert.equal(platformOwner.client, "fixture-platform-console");
    await button(platform, "管理 " + products[0]).waitFor();

    const [a, b] = products;
    const target = tenant.locator('label:has-text("宿主目标租户") + div');
    const selectTarget = async name => {
      await target.click();
      await tenant.getByRole("option", { name, exact: true }).click();
    };
    const memberButton = button(tenant, "宿主详情 " + member);
    const tenantLogin = async () => {
      await tenant.getByLabel("管理邮箱").fill(admins[0]);
      await tenant.getByLabel("管理密码").fill(password);
      await button(tenant, "管理登录").click();
      const selected = reply(tenant, origin, tenantAuth + "/tenant-selection/complete");
      await button(tenant, "进入 " + a).click();
      const owner = await identity(await selected);
      assert.equal(owner.id, a);
      assert.equal(owner.client, "management-test");
      await memberButton.waitFor();
      return owner;
    };
    await tenant.goto(origin + mount + "?cookies=1");
    // Drain the initial no-cookie restore before starting the login.
    await tenant.getByText("请先完成当前租户的管理登录。", { exact: true }).waitFor();
    const tenantOwner = await tenantLogin();
    await checkCookies(true, true);
    assert.notEqual(platformOwner.session, tenantOwner.session);

    const restore = async (page, base, path, owner) => {
      const restored = reply(page, base, path + "/restore");
      await page.reload();
      assert.deepEqual(await identity(await restored), owner);
    };
    await restore(platform, dualPlatformOrigin, platformAuth, platformOwner);
    await restore(tenant, origin, tenantAuth, tenantOwner);
    await button(platform, "管理 " + a).waitFor();
    await memberButton.waitFor();
    await checkCookies(true, true);

    // Exercise host-owned detail, not the embedded directory's own list.
    const detailsPath = origin + "/api/admin/accounts/" + encodeURIComponent(memberId);
    const read = Promise.withResolvers();
    const release = Promise.withResolvers();
    const finished = Promise.withResolvers();
    const defer = async route => {
      try {
        const response = await route.fetch();
        assert.equal(response.status(), 200);
        const detail = await response.json();
        assert.equal(detail.account_id, memberId);
        assert.equal(detail.membership.tenant_id, a);
        read.resolve();
        await release.promise;
        await route.fulfill({ response });
      } finally { finished.resolve(); }
    };
    const detailView = tenant.getByRole("region", { name: "宿主成员详情" });
    await tenant.route(detailsPath, defer, { times: 1 });
    try {
      const sent = tenant.waitForRequest(r => r.url() === detailsPath);
      await memberButton.click();
      await sent;
      await Promise.race([read.promise, finished.promise.then(() => { throw new Error("member detail was not held"); })]);
      await detailView.getByText("正在读取宿主成员详情…").waitFor();
      await selectTarget(b);
      await detailView.waitFor({ state: "hidden" });
      const returned = tenant.waitForResponse(r => r.url() === detailsPath);
      release.resolve();
      await finished.promise;
      await (await returned).finished();
      assert.equal(await detailView.count(), 0);
      await selectTarget(a);
      await memberButton.waitFor();
      assert.equal(await detailView.count(), 0);
      await memberButton.click();
      await detailView.getByText("宿主详情：" + member, { exact: true }).waitFor();
    } finally { release.resolve(); await tenant.unroute(detailsPath, defer); }

    const tenantLogout = reply(tenant, origin, tenantAuth + "/logout");
    await tenant.getByRole("button", { name: /^账号菜单，/ }).click();
    await tenant.getByRole("menuitem", { name: "退出管理" }).click();
    assert.equal((await tenantLogout).status(), 204);
    await detailView.waitFor({ state: "hidden" });
    await memberButton.waitFor({ state: "hidden" });
    await checkCookies(true, false);
    await restore(platform, dualPlatformOrigin, platformAuth, platformOwner);

    const nextTenantOwner = await tenantLogin();
    const platformLogout = reply(platform, dualPlatformOrigin, platformAuth + "/logout");
    await platform.getByRole('button', { name: /^账号菜单，/ }).click();
    await platform.getByRole('menuitem', { name: '退出登录', exact: true }).click();
    assert.equal((await platformLogout).status(), 204);
    await checkCookies(false, true);
    await restore(tenant, origin, tenantAuth, nextTenantOwner);
    await memberButton.waitFor();
    await tenant.getByRole("region", { name: "宿主成员详情" }).waitFor({ state: "hidden" });
    console.log("PASS shared browser: independent platform/tenant login, restore and logout; host detail stays cleared");
  } finally { await context.close(); }
}
