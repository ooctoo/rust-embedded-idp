import assert from "node:assert/strict";
import { readFile, realpath } from "node:fs/promises";
import { join } from "node:path";

const mount = "/__idp-embedded-demo/";
export async function checkEmbeddedMemberDirectory(browser, { origin, admins, products, password, member }) {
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
      let reads = 0;
      page.on("request", req => {
        if (req.method() === "GET" && new URL(req.url()).pathname === "/api/admin/accounts") {
          assert.equal(req.headers()["x-embedded-idp-tenant-id"], tenant);
          reads++;
        }
      });
      await page.goto(origin + mount);
      const target = page.getByLabel("宿主目标租户");
      await target.selectOption(tenant);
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
        await target.selectOption(other);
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

      await target.selectOption(tenant);
      await select.waitFor();
      assert.equal(await page.getByLabel("成员邮箱").inputValue(), "");
      await page.getByRole("button", { name: "退出管理", exact: true }).click();
      await page.getByText("请先完成当前租户的管理登录。", { exact: true }).waitFor();
      assert.equal(await select.count(), 0);
    } finally { await context.close(); }
  }
  assert.deepEqual(issues, []);
  console.log("PASS embedded member directory on real tenant API, search and stale-scope isolation");
}
