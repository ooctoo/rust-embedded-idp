import assert from "node:assert/strict";
import { readFile, realpath } from "node:fs/promises";
import { join } from "node:path";

const mount = "/__idp-embedded-demo/";
export async function checkEmbeddedMemberDirectory(browser, { origin, admins, products, password, member, memberId, roleName, roleId }) {
  const dist = process.env.IDP_EMBEDDED_MEMBERS_DEMO_DIR;
  if (!dist) return; // The existing console test does not depend on a demo build.
  const root = await realpath(dist);
  const issues = [];
  for (const [i, tenant] of products.entries()) {
    const other = products[1 - i];
    const context = await browser.newContext({ viewport: { width: 390, height: 850 }, reducedMotion: "reduce" });
    try {
      const page = await context.newPage();
      page.setDefaultTimeout(12000);
      page.on("pageerror", () => issues.push("page error"));
      await page.route(origin + mount + "**", async route => {
        const path = new URL(route.request().url()).pathname.slice(mount.length);
        assert.ok(path === "" || /^assets\/[A-Za-z0-9_.-]+\.(?:js|css)$/.test(path), "unexpected demo asset");
        const file = join(root, path || "index.html");
        const body = await readFile(file);
        await route.fulfill({ body, contentType: path.endsWith(".js") ? "text/javascript" : path.endsWith(".css") ? "text/css" : "text/html" });
      });
      let reads = 0, writes = 0, bearer;
      page.on("request", req => {
        const url = new URL(req.url());
        if (url.origin === origin && url.pathname.startsWith("/api/admin/")) {
          bearer = req.headers().authorization ?? bearer;
          if (/\/members\/.+\/status$|\/access\/(?:subjects\/.+\/role-bindings|role-bindings\/)/.test(url.pathname) && req.method() !== "GET") writes++;
        }
        if (req.method() === "GET" && url.pathname === "/api/admin/accounts") {
          assert.equal(req.headers()["x-embedded-idp-tenant-id"], tenant);
          reads++;
        }
      });
      await page.goto(origin + mount);
      const target = page.locator('label:has-text("宿主目标租户") + div');
      const selectTarget = async name => {
        await target.click();
        await page.getByRole("option", { name, exact: true }).click();
      };
      await selectTarget(tenant);
      await page.getByText("请先完成当前租户的管理登录。", { exact: true }).waitFor();
      assert.equal(reads, 0);
      await page.getByLabel("管理邮箱").fill(admins[i]);
      await page.getByLabel("管理密码").fill(password);
      await page.getByRole("button", { name: "管理登录", exact: true }).click();
      await page.getByRole("button", { name: "进入 " + tenant, exact: true }).click();
      const select = page.getByRole("button", { name: "选择 " + member, exact: true });
      await select.waitFor();
      assert.equal(await page.getByRole("button", { name: "选择 " + admins[1-i], exact: true }).count(), 0);
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));
      await select.click();
      await page.getByText(/宿主选择：/).waitFor();

      const button = (scope, name) => scope.getByRole("button", { name, exact: true });
      const statusTrigger = button(page, "管理成员关系 " + member);
      const rolesTrigger = button(page, "查看成员角色 " + member);
      const row = page.getByRole("row").filter({ has: select });
      const statusDialog = page.getByRole("dialog", { name: "成员关系", exact: true });
      const rolesDialog = page.getByRole("dialog", { name: "成员角色：" + member, exact: true });
      const decide = async () => {
        assert.ok(bearer?.startsWith("Bearer "));
        const response = await page.request.post(origin + "/api/admin/access/check", {
          headers: { authorization: bearer, "x-embedded-idp-business-id": "runtime" },
          data: {subject_id: memberId, resource_type: "report", action: "read"},
        });
        assert.equal(response.status(), 200);
        return (await response.json()).decision;
      };
      assert.equal(await decide(), "deny");
      await row.getByText("有效", { exact: true }).waitFor();

      if (i === 0) {
        for (const [action, text] of [["暂停成员", "暂停"], ["恢复成员", "有效"]]) {
          await statusTrigger.click();
          await statusDialog.waitFor();
          assert.equal(await button(statusDialog, "移除成员").count(), 0);
          await button(statusDialog, action).click();
          const confirm = page.getByRole("dialog", { name: "确认" + action, exact: true });
          await confirm.waitFor();
          await button(confirm, "确认" + action).click();
          await statusDialog.getByText(new RegExp("已确认" + action)).waitFor();
          await confirm.waitFor({ state: "hidden" });
          // Confirmed writes close a nested modal. Use the drawer's explicit
          // close control instead of racing its focus restoration with Escape.
          await button(statusDialog, "Close").click();
          await statusDialog.waitFor({ state: "hidden" });
          await row.getByText(text, { exact: true }).waitFor();
        }

        await rolesTrigger.click();
        await rolesDialog.waitFor();
        await button(rolesDialog, "分配业务角色").click();
        await button(rolesDialog, "选择角色 " + roleName).click();
        await button(rolesDialog, "预览业务管理员授权").click();
        const grant = page.getByRole("dialog", { name: "确认业务管理员授权", exact: true });
        await button(grant, "确认授予业务权限").click();
        const binding = rolesDialog.getByRole("row").filter({ hasText: roleId });
        await binding.waitFor();
        assert.equal(await decide(), "allow");
        await binding.getByRole("button", { name: /^撤\s*销$/ }).click();
        const revoke = page.getByRole("dialog", { name: "确认撤销角色分配", exact: true });
        await button(revoke, "确认撤销").click();
        await revoke.waitFor({ state: "hidden" });
        await binding.waitFor({ state: "hidden" });
        assert.equal(await decide(), "deny");
        await button(rolesDialog, "Close").click();
        await rolesDialog.waitFor({ state: "hidden" });

        // A host can switch its target while a confirmation is open. Changing
        // scope must remove the stale editor without sending the draft write.
        await statusTrigger.click();
        await button(statusDialog, "暂停成员").click();
        const stale = page.getByRole("dialog", { name: "确认暂停成员", exact: true });
        await stale.waitFor();
        await page.waitForFunction(() => document.activeElement?.closest(".ant-modal-footer") !== null);
        const beforeSwitch = writes;
        await selectTarget(other);
        await stale.waitFor({ state: "hidden" });
        await page.getByText("当前管理会话与目标租户不匹配。", { exact: true }).waitFor();
        assert.equal(writes, beforeSwitch);
        assert.equal(await statusTrigger.count(), 0);
        await selectTarget(tenant);
        await row.getByText("有效", { exact: true }).waitFor();
      }

      const search = page.getByLabel("成员邮箱");
      const searchButton = page.getByRole("button", { name: "查询成员", exact: true });
      await search.fill("nobody@example.test");
      await searchButton.click();
      await page.getByText("没有符合条件的成员。", { exact: true }).waitFor();
      const delayed = Promise.withResolvers();
      const release = Promise.withResolvers();
      const finished = Promise.withResolvers();
      const filterURL = new RegExp("/api/admin/accounts\\?.*email=");
      const delay = async route => {
        try {
          const result = await route.fetch();
          assert.equal(result.status(), 200);
          assert.ok((await result.json()).items.some(row => row.email === member));
          delayed.resolve();
          await release.promise;
          await route.fulfill({ response: result });
        } finally { finished.resolve(); }
      };
      await page.route(filterURL, delay, { times: 1 });
      try {
        await search.fill(member);
        const sent = page.waitForRequest(req => filterURL.test(req.url()));
        await searchButton.click();
        await sent;
        await Promise.race([delayed.promise, finished.promise.then(() => { throw new Error("fixture did not delay the member result"); })]);
        const oldReads = reads;
        await selectTarget(other);
        await page.getByText("当前管理会话与目标租户不匹配。", { exact: true }).waitFor();
        assert.equal(await select.count(), 0);
        assert.equal(await page.getByText(/宿主选择：/).count(), 0);
        const returned = page.waitForResponse(res => filterURL.test(res.url()));
        release.resolve();
        await finished.promise;
        await (await returned).finished();
        assert.equal(await select.count(), 0);
        assert.equal(reads, oldReads);
      } finally { release.resolve(); await page.unroute(filterURL, delay); }

      await selectTarget(tenant);
      await select.waitFor();
      assert.equal(await page.getByLabel("成员邮箱").inputValue(), "");
      await page.getByRole("button", { name: /^账号菜单，/ }).click();
      await page.getByRole("menuitem", { name: "退出管理" }).click();
      await page.getByText("请先完成当前租户的管理登录。", { exact: true }).waitFor();
      assert.equal(await select.count(), 0);
    } finally { await context.close(); }
  }
  assert.deepEqual(issues, []);
  console.log("PASS embedded tenant member search, pause/restore, role grant/revoke and stale-scope isolation");
}
