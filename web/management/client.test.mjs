import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import ts from "typescript";

// Use the installed compiler so these checks also run on Node 22 without TS loaders.
const compilerOptions = {target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext};
const transpile = async path => ts.transpileModule(
  await readFile(new URL(path, import.meta.url), "utf8"), {compilerOptions},
).outputText;
const moduleURL = js => `data:text/javascript;base64,${Buffer.from(js).toString("base64")}`;
const [source, browser, profiles] = await Promise.all([
  transpile("./client.ts"), transpile("../embedded/browser-session.ts"), transpile("./oidc-profiles-client.ts"),
]);
const clientModule = source
  .replace('"../embedded/browser-session"', JSON.stringify(moduleURL(browser)))
  .replace('"./oidc-profiles-client"', JSON.stringify(moduleURL(profiles)));
const {ManagementClient} = await import(moduleURL(clientModule));
const fixed = { tenancy_enabled: false, login_tenant_policy: "fixed", fixed_tenant_id: "0" };
const choose = { tenancy_enabled: true, login_tenant_policy: "choose_after_authentication" };
const ticket = { status: "tenant_selection_required", selection_ticket: "synthetic-ticket", expires_in: 300 };
const identity = (tenant = "0") => ({ tenant_id: tenant, account_id: "synthetic-user", session_id: "synthetic-session", client_id: "management-app" });
const authenticated = (tenant = "0", ttl = 3600, suffix = "") => ({
  status: "authenticated", session: identity(tenant), tokens: {
    access_token: `synthetic-access${suffix}`, refresh_token: `synthetic-refresh${suffix}`,
    access_expires_at_unix_secs: Math.floor(Date.now() / 1000) + ttl,
    refresh_expires_at_unix_secs: Math.floor(Date.now() / 1000) + 86400,
  },
});
const json = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r; }); return { promise, resolve }; };

function setup(t, handler, options) {
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const adminPath = String(url).replace("/host/idp/admin", "");
    const path = adminPath.replace(/^\/auth/, "");
    calls.push({ path, ...init });
    assert.equal(init.credentials, "omit");
    assert.equal(init.redirect, "error");
    assert.equal(init.cache, "no-store");
    if (adminPath.startsWith("/auth/") || adminPath.startsWith("/tenants")) assert.equal(init.headers["X-Embedded-Idp-Tenant-Id"], undefined);
    assert.equal(init.headers["x-embedded-idp-admin-key"], undefined);
    return handler(path, init);
  });
  return { client: new ManagementClient("/host/idp", options), calls };
}

function cookieEnvironment(t) {
  const values = new Map(), listeners = new Set(), tails = new Map();
  const events = [];
  const storage = { getItem: key => values.get(key) ?? null, setItem: (key, value) => { values.set(key, value); events.push({ key, newValue: value }); }, removeItem: key => { values.delete(key); } };
  const oldStorage = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  const oldNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const oldWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  Object.defineProperty(globalThis, "localStorage", { configurable: true, value: storage });
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { locks: { request: async (key, _options, operation) => {
    const previous = tails.get(key) ?? Promise.resolve(); let release;
    const current = new Promise(resolve => { release = resolve; }); tails.set(key, current); await previous;
    try { return await operation(); } finally { release(); if (tails.get(key) === current) tails.delete(key); }
  } } } });
  Object.defineProperty(globalThis, "window", { configurable: true, value: { addEventListener: (_type, listener) => listeners.add(listener), removeEventListener: (_type, listener) => listeners.delete(listener) } });
  t.after(() => { for (const [key, descriptor] of [["localStorage", oldStorage], ["navigator", oldNavigator], ["window", oldWindow]]) descriptor ? Object.defineProperty(globalThis, key, descriptor) : delete globalThis[key]; });
  return { values, events, emitStorage() { while (events.length) { const event = events.shift(); listeners.forEach(listener => listener(event)); } } };
}

test("application credentials bind reads and writes to the management tenant and disclose the key only on issuance", async t => {
  const tenant = "reports", id = "724e3ec9-a738-42ff-8f2c-7dc45de5d404", kid = "a71689c7-c27f-4ef2-a76e-85188c870776";
  const secret = `idps1.${kid}.${"a".repeat(64)}`;
  const bindings = [{business_id:"reports", token_profile:"report-bff"}];
  const resolvedBindings = bindings.map(b => ({...b, client_id:"report-product", issuer:"https://idp.example.test", audience:"reports"}));
  const metadata = {credential_id:kid, status:"current", expires_at_unix_secs:2000000000, old_valid_until_unix_secs:null, usable:true};
  const service = {name:"报告服务", service_id:id, tenant_id:tenant, status:"active", bindings:resolvedBindings, credentials:[metadata]};
  let otherTenant = false;
  const {client,calls} = setup(t, (path,init) => {
    if (path === "/capabilities") return json({...fixed,tenancy_enabled:true,fixed_tenant_id:tenant});
    if (path === "/login") return json(authenticated(tenant));
    assert.equal(init.headers["X-Embedded-Idp-Tenant-Id"], undefined);
    const data = {...service, tenant_id:otherTenant ? "other" : tenant};
    if (path.includes("?")) return json({items:[data], has_more:false});
    if (init.method === "GET") return json(data);
    const payload = JSON.parse(init.body);
    assert.match(payload.request_id, /^[a-f0-9-]{36}$/i);
    if (path === "/integration/services") {
      assert.equal(payload.read_user_info,true);
      assert.deepEqual(payload.bindings,bindings);
    }
    if (path.endsWith("/disable") || path.endsWith("/revoke")) return json(data);
    return json({service:{...data,read_user_info:true},service_id:id,credential_id:kid,credential_secret:secret},201);
  }, {integrationAdminEnabled:true});
  await client.loadCapabilities(); await client.login("admin@example.test","synthetic-password");
  assert.equal((await client.listApplicationServices(tenant)).items[0].read_user_info,false);
  assert.equal((await client.getApplicationService(tenant,id)).read_user_info,false);
  const changes = [
    [{kind:"register",name:"报告服务",bindings,read_user_info:true},""],
    [{kind:"issue",service_id:id},`/${id}/credentials`],
    [{kind:"rotate",service_id:id,credential_id:kid},`/${id}/credentials/${kid}/rotate`],
    [{kind:"revoke",service_id:id,credential_id:kid},`/${id}/credentials/${kid}/revoke`],
    [{kind:"disable",service_id:id},`/${id}/disable`],
  ];
  for (const [change, suffix] of changes) {
    const result = await client.changeApplicationService(tenant, change);
    const issuing = ["register","issue","rotate"].includes(change.kind);
    assert.equal(Boolean(result.secret),issuing);
    assert.equal(result.service.read_user_info,issuing);
    assert.equal(calls.at(-1).path, "/integration/services" + suffix);
    assert.ok(!JSON.stringify(client.getSnapshot()).includes(secret));
    assert.ok(!JSON.stringify(result.service).includes(secret));
  }
  const before = calls.length;
  await assert.rejects(client.listApplicationServices("another"), {status:403});
  await assert.rejects(client.changeApplicationService(tenant,{kind:"issue",service_id:".."}), {status:400});
  assert.equal(calls.length,before);
  otherTenant = true;
  await assert.rejects(client.getApplicationService(tenant,id));
  await assert.rejects(client.changeApplicationService(tenant,{kind:"rotate",service_id:id,credential_id:kid}));
});

test("application services require an enabled host and a concrete platform management target", async t => {
  const {client: disabled, calls} = setup(t, (path,init) => {
    if (path === "/capabilities") return json({...fixed,tenancy_enabled:true});
    if (path === "/login") return json(authenticated("0"));
    assert.equal(init.headers["X-Embedded-Idp-Tenant-Id"],"reports");
    return json({items:[],has_more:false});
  });
  await disabled.loadCapabilities(); await disabled.login("admin@example.test","synthetic-password");
  const count = calls.length;
  await assert.rejects(disabled.listApplicationServices("reports"), {status:403});
  assert.equal(calls.length,count);
  const enabled = new ManagementClient("/host/idp", {integrationAdminEnabled:true});
  await enabled.loadCapabilities(); await enabled.login("admin@example.test","synthetic-password");
  assert.deepEqual((await enabled.listApplicationServices("reports")).items,[]);
  await assert.rejects(enabled.listApplicationServices("0"), {status:403});
});

test("tenant branding uses self scope, conditional raw PNG upload and private image previews", async t => {
  const tenant = "reports";
  const draft = {display_name:null, tagline:null, locale:null, primary_color:null, logo_asset_id:null};
  const snapshot = {tenant_id:tenant,version:0,draft,published:null,previous_published:null};
  const file = new File([new Uint8Array([137,80,78,71])], "synthetic.png",{type:"image/png"});
  const {client,calls} = setup(t,(path,init)=>{
    if (path === "/capabilities") return json({...fixed,tenancy_enabled:true,fixed_tenant_id:tenant});
    if (path === "/login") return json(authenticated(tenant));
    assert.equal(init.headers["X-Embedded-Idp-Tenant-Id"],undefined);
    if (path === "/tenant-branding/self/logo") {
      assert.equal(init.body,file);
      assert.equal(init.headers["Content-Type"],"image/png");
      assert.equal(init.headers["If-Match"],'"0"');
      assert.match(init.headers["Idempotency-Key"],/^[\da-f-]{36}$/i);
      return json({logo_asset_id:"synthetic-logo"});
    }
    if (path.endsWith("/logo-preview/synthetic-logo")) {
      assert.equal(init.headers.Accept,"image/png");
      return new Response(file,{headers:{"Content-Type":"image/png"}});
    }
    assert.equal(path,"/tenant-branding/self");
    return json(snapshot);
  });
  await client.loadCapabilities();
  await client.login("admin@example.test","synthetic-password");
  assert.deepEqual(await client.getBranding(tenant),snapshot);
  assert.equal(await client.uploadBrandingLogo(snapshot,file),"synthetic-logo");
  const image = await client.previewBrandingLogo(tenant,"synthetic-logo");
  assert.equal(image.type,"image/png");
  assert.equal(image.size,file.size);
  const count = calls.length;
  await assert.rejects(client.getBranding("other"));
  await assert.rejects(client.previewBrandingLogo(tenant,"../foreign"));
  assert.equal(calls.length,count);
});

test("platform branding preserves dot-only tenant IDs in the trusted management target", async t => {
  const {client} = setup(t,(path,init)=>{
    if (path === "/capabilities") return json({...fixed,tenancy_enabled:true});
    if (path === "/login") return json(authenticated("0"));
    assert.equal(path,"/tenant-branding/self");
    const target = init.headers["X-Embedded-Idp-Tenant-Id"];
    assert.ok([".",".."].includes(target));
    return json({tenant_id:target,version:0,draft:{display_name:null,tagline:null,locale:null,primary_color:null,logo_asset_id:null},
      published:null,previous_published:null});
  });
  await client.loadCapabilities();
  await client.login("admin@example.test","synthetic-password");
  for (const tenant of [".",".."]) assert.equal((await client.getBranding(tenant)).tenant_id,tenant);
});

test("management Cookie login refuses unreadable or silently discarded coordination storage before HTTP", async t => {
  const environment = cookieEnvironment(t);
  let logins = 0;
  t.mock.method(globalThis, "fetch", async url => {
    if (String(url).endsWith("/capabilities")) return json(fixed);
    logins++;
    const value = authenticated(); delete value.tokens.refresh_token; return json(value);
  });
  for (const read of [() => { throw new DOMException("Denied", "SecurityError"); }, () => null]) {
    const client = new ManagementClient("/host/idp", { mode: "cookie" });
    await client.loadCapabilities();
    globalThis.localStorage.getItem = read;
    await assert.rejects(client.login("admin@example.test", "synthetic-password"));
    assert.equal(logins, 0);
    assert.equal(client.getSnapshot().session, undefined);
    assert.equal(environment.values.size, 0);
  }
});

test("management cookie mode restores without refresh tokens and keeps path namespaces isolated", async t => {
  const environment = cookieEnvironment(t);
  const calls = [];
  const handler = async (url, init) => {
    const path = new URL(url, "https://host.test").pathname;
    calls.push({ path, init });
    if (path.endsWith("/auth/capabilities")) return json(fixed);
    if (path.endsWith("/admin/auth/browser/login") || path.endsWith("/admin/auth/browser/restore")) {
      const value = authenticated(); delete value.tokens.refresh_token; return json(value);
    }
    if (path.endsWith("/admin/auth/browser/logout")) return new Response(null, { status: 204 });
    throw new Error(path);
  };
  t.mock.method(globalThis, "fetch", handler);
  const first = new ManagementClient("/host/idp", { mode: "cookie" });
  const second = new ManagementClient("/host/idp", { mode: "cookie" });
  const otherPath = new ManagementClient("/other/idp", { mode: "cookie" });
  await first.loadCapabilities(); await first.login("admin@example.test", "password");
  assert.equal(environment.values.size, 1);
  await second.loadCapabilities(); await second.restore();
  assert.equal(second.getSnapshot().session.client_id, "management-app");
  assert.equal(calls.filter(call => call.path.endsWith("/admin/auth/browser/restore")).length, 1);
  await first.logout();
  assert.equal(first.getSnapshot().session, undefined);
  await otherPath.loadCapabilities(); await otherPath.login("admin@example.test", "password");
  assert.equal(environment.values.size, 2);
});

test("management queued refresh rechecks storage and recovers after a preflight failure", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  cookieEnvironment(t);
  let refreshes = 0;
  t.mock.method(globalThis, "fetch", async url => {
    if (String(url).endsWith("/capabilities")) return json(fixed);
    if (String(url).endsWith("/session")) return json(identity());
    if (String(url).endsWith("/refresh")) refreshes++;
    const value = authenticated("0", refreshes ? 3600 : 10); delete value.tokens.refresh_token; return json(value);
  });
  const client = new ManagementClient("/host/idp", { mode: "cookie" });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  t.mock.timers.tick(10_000);
  const queued = deferred(), release = deferred(), request = navigator.locks.request;
  t.mock.method(navigator.locks, "request", async (...args) => { queued.resolve(); await release.promise; return request(...args); });
  const pending = client.verifySession();
  await queued.promise;
  const read = localStorage.getItem;
  localStorage.getItem = () => { throw new DOMException("Denied while queued", "SecurityError"); };
  release.resolve();
  await assert.rejects(pending, /Denied while queued/);
  assert.equal(refreshes, 0);
  localStorage.getItem = read;
  await client.verifySession();
  assert.equal(refreshes, 1);
});

test("disabled and fixed login obey server capabilities, keep credentials out of snapshots", async t => {
  for (const capabilities of [fixed, { ...fixed, tenancy_enabled: true, fixed_tenant_id: "tenant-a" }, { ...fixed, tenancy_enabled: true }]) {
    const { client, calls } = setup(t, path => json(path === "/capabilities" ? capabilities : authenticated(capabilities.fixed_tenant_id)));
    await client.loadCapabilities();
    await client.login("admin@example.test", "synthetic-password");
    assert.equal(client.getSnapshot().session.tenant_id, capabilities.fixed_tenant_id);
    assert.equal(client.canChoose(), false);
    await assert.rejects(client.beginSwitch());
    assert.equal(calls.length, 2);
    assert.equal(calls[1].headers.Authorization, undefined);
    assert.equal(JSON.stringify(client.getSnapshot()).includes("synthetic-access"), false);
    assert.equal(new ManagementClient().getSnapshot().session, undefined);
  }
});

test("the account menu name belongs to the verified session and clears on logout", async t => {
  let profile = { ...identity(), account_name: "Ada Chen" };
  const {client} = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    if (path === "/session") return json(profile);
    if (path === "/logout") return new Response(null, { status: 204 });
    throw Error(path);
  });
  await client.loadCapabilities();
  await client.login("admin@example.test", "synthetic-password");
  assert.equal(client.getSnapshot().accountName, undefined);
  await client.verifySession();
  assert.equal(client.getSnapshot().accountName, "Ada Chen");
  profile = { ...identity(), account_name: "admin@example.test" };
  await client.verifySession();
  assert.equal(client.getSnapshot().accountName, "admin@example.test");
  await client.logout();
  assert.equal(client.getSnapshot().accountName, undefined);
  await client.login("admin@example.test", "synthetic-password");
  profile = { ...identity(), account_id: "other-account", account_name: "Other name" };
  await assert.rejects(client.verifySession());
  assert.equal(client.getSnapshot().accountName, undefined);
});

test("choose pagination uses selection ticket only; switch can cancel to source session", async t => {
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(choose);
    if (path === "/login" || path === "/me/tenant-selection") return json(ticket);
    if (path.startsWith("/tenant-selection/tenants")) return json({ tenants: [
      { tenant_id: "a", name: "A", status: "active", membership_status: "active" },
      { tenant_id: "b", name: "B", status: "suspended", membership_status: "active" },
    ], has_more: true, next_cursor: "cursor+/=" });
    if (path === "/tenant-selection/complete") return json(authenticated(JSON.parse(init.body).tenant_id));
    if (path === "/session") return json(identity("a"));
    throw new Error(path);
  });
  await client.loadCapabilities();
  await client.login("admin@example.test", "synthetic-password");
  assert.equal(client.getSnapshot().session, undefined);
  const page = await client.listTenants();
  await client.listTenants(page.next_cursor);
  assert.equal(calls[2].headers.Authorization, "TenantSelection synthetic-ticket");
  assert.ok(calls[3].path.endsWith("cursor=cursor%2B%2F%3D"));
  await client.selectTenant("a");
  await client.beginSwitch();
  assert.equal(calls.at(-1).headers.Authorization, "Bearer synthetic-access");
  client.cancelSelection();
  assert.equal(client.getSnapshot().session.tenant_id, "a");
  assert.equal(client.getSnapshot().selecting, false);
  await client.verifySession();
});

test("sidebar options follow all ticket pages and keep the workspace session active until selection", async t => {
  const tenant = id => ({ tenant_id: id, name: id, status: "active", membership_status: "active" });
  const { client } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(choose);
    if (path === "/login") return json(authenticated("a"));
    if (path === "/me/tenant-selection") return json(ticket);
    assert.equal(init.headers.Authorization, "TenantSelection synthetic-ticket");
    if (path.endsWith("cursor=next")) return json({ tenants: [tenant("b")], has_more: false });
    if (path.startsWith("/tenant-selection/tenants")) return json({
      tenants: [tenant("a"), { ...tenant("c"), membership_status: "removed" }], has_more: true, next_cursor: "next",
    });
    if (path === "/tenant-selection/complete") return json(authenticated(JSON.parse(init.body).tenant_id));
    throw new Error(path);
  });
  await client.loadCapabilities();
  await client.login("admin@example.test", "synthetic-password");
  client.subscribe(() => assert.equal(client.getSnapshot().selecting, false));
  assert.deepEqual((await client.listSwitchTenants()).map(t => t.tenant_id), ["a", "b"]);
  assert.equal(client.getSnapshot().session.tenant_id, "a");
  await client.switchToTenant("b");
  assert.equal(client.getSnapshot().session.tenant_id, "b");
});

test("concurrent session checks rotate refresh once and use only the new access token", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const refresh = deferred();
  const started = deferred();
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated("0", 10));
    if (path === "/refresh") { started.resolve(); return refresh.promise; }
    return json(identity());
  });
  await client.loadCapabilities();
  await client.login("admin@example.test", "synthetic-password");
  t.mock.timers.tick(10_000);
  const first = client.verifySession();
  const second = client.verifySession();
  await started.promise;
  refresh.resolve(json(authenticated("0", 3600, "-rotated")));
  await Promise.all([first, second]);
  assert.equal(calls.filter(c => c.path === "/refresh").length, 1);
  assert.equal(calls.find(c => c.path === "/refresh").headers.Authorization, undefined);
  assert.ok(calls.filter(c => c.path === "/session").every(c => c.headers.Authorization === "Bearer synthetic-access-rotated"));
});

test("lost refresh response clears credentials and is never retried", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated("0", 10));
    throw new Error("synthetic network failure with secret detail");
  });
  await client.loadCapabilities();
  await client.login("admin@example.test", "synthetic-password");
  t.mock.timers.tick(10_000);
  await assert.rejects(client.verifySession(), e => !e.message.includes("secret"));
  assert.equal(client.getSnapshot().session, undefined);
  await assert.rejects(client.verifySession());
  assert.equal(calls.filter(c => c.path === "/refresh").length, 1);
});

test("logout prevents a late refresh from restoring the session", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const refresh = deferred();
  const started = deferred();
  const { client } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated("0", 10));
    if (path === "/refresh") { started.resolve(); return refresh.promise; }
    return new Response(null, { status: 204 });
  });
  await client.loadCapabilities();
  await client.login("admin@example.test", "synthetic-password");
  t.mock.timers.tick(10_000);
  const pending = assert.rejects(client.verifySession());
  await started.promise;
  await client.logout();
  refresh.resolve(json(authenticated()));
  await pending;
  assert.equal(client.getSnapshot().session, undefined);
});

test("cancelled login and tenant completion cannot restore credentials", async t => {
  for (const step of ["/login", "/tenant-selection/complete"]) {
    const response = deferred();
    const { client } = setup(t, path => {
      if (path === "/capabilities") return json(choose);
      if (path === step) return response.promise;
      return json(ticket);
    });
    await client.loadCapabilities();
    if (step !== "/login") await client.login("admin@example.test", "synthetic-password");
    const pending = assert.rejects(step === "/login" ? client.login("admin@example.test", "synthetic-password") : client.selectTenant("a"));
    await client.logout();
    response.resolve(json(authenticated("a")));
    await pending;
    assert.equal(client.getSnapshot().session, undefined);
  }
});

test("401 ends a session without retry; failed logout still clears local credentials", async t => {
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    return new Response("private server detail", { status: 401 });
  });
  await client.loadCapabilities();
  await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.verifySession(), e => e.status === 401 && !e.message.includes("private"));
  assert.equal(client.getSnapshot().session, undefined);
  assert.equal(calls.filter(c => c.path === "/session").length, 1);
  await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.logout(), /未能确认服务端退出/);
  assert.equal(client.getSnapshot().session, undefined);
});

test("invalid capabilities, cross-domain identity and external API prefixes fail closed", async t => {
  for (const prefix of ["https://example.test", "//example.test", "/../other", "/api?redirect=x"]) assert.throws(() => new ManagementClient(prefix));
  const { client } = setup(t, path => json(path === "/capabilities" ? fixed : authenticated("other-tenant")));
  await client.loadCapabilities();
  await assert.rejects(client.login("admin@example.test", "synthetic-password"));
  assert.equal(client.getSnapshot().session, undefined);
  const invalid = setup(t, () => json({ ...choose, tenancy_enabled: false })).client;
  await assert.rejects(invalid.loadCapabilities());
  assert.equal(invalid.getSnapshot().capabilities, undefined);
});

test("selection expiry returns to login; an unexpected target cannot become the current tenant", async t => {
  const { client } = setup(t, path => {
    if (path === "/capabilities") return json(choose);
    if (path === "/login") return json(ticket);
    if (path === "/tenant-selection/complete") return json(authenticated("unexpected"));
    return json({}, 401);
  });
  await client.loadCapabilities();
  await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.listTenants(), e => e.status === 401);
  assert.equal(client.getSnapshot().selecting, false);
  await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.selectTenant("a"));
  assert.equal(client.getSnapshot().session, undefined);
  assert.equal(client.getSnapshot().selecting, false);
});

test("session revalidation must match all three identity fields", async t => {
  for (const field of ["tenant_id", "account_id", "session_id"]) {
    const { client } = setup(t, path => {
      if (path === "/capabilities") return json(fixed);
      if (path === "/login") return json(authenticated());
      return json({ ...identity(), [field]: "unexpected" });
    });
    await client.loadCapabilities();
    await client.login("admin@example.test", "synthetic-password");
    await assert.rejects(client.verifySession());
    assert.equal(client.getSnapshot().session, undefined);
  }
});

const role = (tenant = "0", overrides = {}) => ({ tenant_id: tenant, business_id: ["system_admin", "tenant_security_admin"].includes(overrides.kind) ? "idp" : "f_01", role_id: "reader-id", key: "reader", name: "Reader", version: 3,
  kind: "business", status: "active", permissions: [{ business_id: "f_01", resource_type: "report", action: "read" }], ...overrides });
const page = items => ({ items, has_more: false, next_cursor: null });

test("business administrator creation and assignment preserve the selected business", async t => {
  let administrator = role("0", { key: "business_admin", kind: "business_admin", name: "Business owner", permissions: [] });
  const assignment = { binding_id: "binding-1", tenant_id: "0", business_id: "f_01", subject_id: "member-1", role_id: "reader-id", scope: { kind: "business" } };
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    if (path === "/access/business-admin") return json(init.method === "POST" ? { role: administrator, audit_id: "audit-1" } : administrator);
    if (path === "/access/subjects/member-1/role-bindings") return json({ binding: assignment, audit_id: "audit-2" });
    throw new Error(path);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const created = await client.createBusinessAdmin("0", "f_01", "Business owner");
  assert.deepEqual(JSON.parse(calls.at(-1).body), { name: "Business owner" });
  assert.equal(calls.at(-1).headers["X-Embedded-IdP-Business-Id"], "f_01");
  assert.deepEqual(await client.getBusinessAdmin("0", "f_01"), created);
  assert.deepEqual(await client.grantRole("0", "f_01", "member-1", created, undefined, { kind: "business" }), assignment);
  assert.deepEqual(JSON.parse(calls.at(-1).body), { role_id: "reader-id", scope: { kind: "business" } });
  const count = calls.length;
  await assert.rejects(client.grantRole("0", "f_01", "member-1", created, "report", { kind: "type" }));
  await assert.rejects(client.replaceRolePermissions("0", "f_01", created, []));
  await assert.rejects(client.createBusinessAdmin("0", "idp"));
  assert.equal(calls.length, count);
  administrator = { ...administrator, business_id: "other" };
  await assert.rejects(client.getBusinessAdmin("0", "f_01"));
});

test("platform target selection sends a target only to scoped role APIs and preserves actor 0", async t => {
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: true });
    if (path === "/login") return json(authenticated());
    if (path.startsWith("/tenants?")) return json(page([{ tenant_id: "a", name: "A", status: "active" }]));
    if (path.startsWith("/access/roles?")) return json(page([role("a")]));
    if (path === "/access/roles/reader-id") return json(role("a"));
    return json(identity());
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.listRoles("0", "f_01"));
  await assert.rejects(client.listRoles("", "f_01"));
  await client.listManagedTenants({ name: "研发 & A" }, "cursor+/=");
  assert.ok(calls.at(-1).path.includes("name=%E7%A0%94%E5%8F%91+%26+A"));
  assert.ok(calls.at(-1).path.includes("cursor=cursor%2B%2F%3D"));
  await client.listRoles("a", "f_01");
  assert.equal(calls.filter(c => c.path === "/access/roles/reader-id").length, 0);
  await client.getRole("a", "f_01", "reader-id");
  assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], "a");
  assert.equal(calls.at(-1).headers.Authorization, "Bearer synthetic-access");
  assert.equal(client.getSnapshot().session.tenant_id, "0");
  await client.verifySession();
});

test("disabled and tenant sessions reject out-of-domain role requests and tenant discovery locally", async t => {
  for (const tenant of ["0", "a"]) {
    const { client, calls } = setup(t, path => {
      if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: tenant !== "0", fixed_tenant_id: tenant });
      if (path === "/login") return json(authenticated(tenant));
      return json(page([role(tenant)]));
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    await client.listRoles(tenant, "f_01");
    assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], tenant);
    const before = calls.length;
    await assert.rejects(client.listRoles("other", "f_01"));
    await assert.rejects(client.getRole("other", "f_01", "reader-id"));
    await assert.rejects(client.listManagedTenants({}));
    assert.equal(calls.length, before);
  }
});

test("role writes send exact versioned contracts, never protection kind or permissions", async t => {
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    if (init.method === "DELETE") return json({ role: null, audit_id: "synthetic-audit" });
    return json({ role: role(), audit_id: "synthetic-audit" });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await client.createRole("0", "f_01", "reader", "Reader");
  assert.deepEqual(JSON.parse(calls.at(-1).body), { key: "reader", name: "Reader" });
  await client.updateRole("0", "f_01", role(), "New Reader", "disabled");
  assert.deepEqual(JSON.parse(calls.at(-1).body), { name: "New Reader", status: "disabled", expected_version: 3 });
  await client.deleteRole("0", "f_01", role());
  assert.deepEqual(JSON.parse(calls.at(-1).body), { expected_version: 3 });
  const before = calls.length;
  await assert.rejects(client.updateRole("0", "f_01", role("0", { kind: "system_admin" }), "Name", "active"));
  await assert.rejects(client.deleteRole("0", "f_01", role("0", { kind: "tenant_security_admin" })));
  await assert.rejects(client.updateRole("0", "f_01", role("other"), "Name", "active"));
  assert.equal(calls.length, before);
});

test("conflicting, forbidden and uncertain writes are not replayed; 401 clears authentication", async t => {
  for (const status of [409, 403, 401, 0]) {
    const { client, calls } = setup(t, path => {
      if (path === "/capabilities") return json(fixed);
      if (path === "/login") return json(authenticated());
      if (!status) throw new Error("synthetic lost response");
      return json({ message: "private internal detail" }, status);
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    await assert.rejects(client.updateRole("0", "f_01", role(), "Name", "active"), e => e.status === status && !e.message.includes("private"));
    assert.equal(calls.filter(c => c.method === "PATCH").length, 1);
    assert.equal(!!client.getSnapshot().session, status !== 401);
  }
});

test("cross-domain role payloads and responses arriving after logout are rejected", async t => {
  const response = deferred();
  const started = deferred();
  const { client } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    if (path.startsWith("/access/roles?")) return json(page([role("other")]));
    if (path === "/access/roles/reader-id") { started.resolve(); return response.promise; }
    return new Response(null, { status: 204 });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.listRoles("0", "f_01"));
  const pending = assert.rejects(client.getRole("0", "f_01", "reader-id"));
  await started.promise;
  await client.logout();
  response.resolve(json(role()));
  await pending;
});

const member = (tenant = "0") => ({ account_id: "member-1", email: "member@example.test", display_name: null, status: "active",
  membership: { account_id: "member-1", tenant_id: tenant, status: "active", version: 1 } });
const binding = (scope = { kind: "type" }, tenant = "0") => ({ binding_id: "binding-1", tenant_id: tenant, business_id: "f_01", subject_id: "member-1", role_id: "reader-id", resource_type: "report", scope });
const directoryPermission = (overrides = {}) => ({ tenant_id: "0", business_id: "f_01", resource_type: "report", action: "read", description: "Read reports", category: "business", enabled: true, archived: false, version: 1, ...overrides });

test("permission catalog is scoped, business-only, enabled-only and cursor-paginated", async t => {
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    return json(page([directoryPermission()]));
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await client.listBusinessPermissions("0", "f_01", "report", "cursor+/=");
  assert.equal(calls.at(-1).path, "/access/permissions?limit=50&category=business&enabled=true&resource_type=report&cursor=cursor%2B%2F%3D&sort_order=desc");
  assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], "0");
});

test("permission directory reads stay inside the selected tenant", async t => {
  for (const tenancy_enabled of [false, true]) {
    const tenant = tenancy_enabled ? "tenant-a" : "0";
    const permission = directoryPermission({ tenant_id: tenant });
    const { client, calls } = setup(t, path => {
      if (path === "/capabilities") return json({ ...fixed, tenancy_enabled, fixed_tenant_id: tenant });
      if (path === "/login") return json(authenticated(tenant));
      return json(page([permission]));
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    const result = await client.listPermissionDirectory(tenant, "f_01", { resource_type: "report", category: "business", enabled: true }, "cursor+/=");
    const call = calls.at(-1); const url = new URL(call.path, "http://test");
    assert.equal(url.pathname, "/access/permissions");
    assert.equal(url.searchParams.get("cursor"), "cursor+/=");
    assert.equal(call.headers["X-Embedded-Idp-Tenant-Id"], tenant);
    assert.deepEqual(result.items, [permission]);
  }
});

test("permission directory rejects a different tenant's rows", async t => {
  const { client } = setup(t, path => {
    if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: true, fixed_tenant_id: "tenant-a" });
    if (path === "/login") return json(authenticated("tenant-a"));
    return json(page([directoryPermission({ tenant_id: "tenant-b" })]));
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.listPermissionDirectory("tenant-a", "f_01"));
});

test("tenant list reads can span businesses without sending a business header", async t => {
  const roles = page([role("0", { business_id: "f_01" }), role("0", { business_id: "f_02", role_id: "reader-2" })]);
  const bindings = page([binding(), { ...binding(), business_id: "f_02", binding_id: "binding-2" }]);
  const permissions = page([directoryPermission(), directoryPermission({ business_id: "f_02" })]);
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    if (path.startsWith("/access/roles?")) return json(roles);
    if (path.startsWith("/access/subjects/member-1/role-bindings?")) return json(bindings);
    if (path.startsWith("/access/permissions?")) return json(permissions);
    throw new Error(path);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  assert.equal((await client.listRoles("0")).items.length, 2);
  assert.equal(calls.at(-1).headers["X-Embedded-IdP-Business-Id"], undefined);
  assert.equal((await client.listRoleBindings("0", undefined, "member-1")).items.length, 2);
  assert.equal(calls.at(-1).headers["X-Embedded-IdP-Business-Id"], undefined);
  assert.equal((await client.listPermissionDirectory("0")).items.length, 2);
  assert.equal(calls.at(-1).headers["X-Embedded-IdP-Business-Id"], undefined);
});

test("optional business filters reject invalid values and mismatched rows", async t => {
  let payload = page([role("0", { business_id: "f_02" })]);
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    if (path.startsWith("/access/roles?")) return json(payload);
    if (path.startsWith("/access/subjects/member-1/role-bindings?")) return json(page([{ ...binding(), business_id: "f_02" }]));
    return json(page([directoryPermission({ business_id: "f_02" })]));
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.listRoles("0", "f_01"));
  await assert.rejects(client.listRoleBindings("0", "f_01", "member-1"));
  await assert.rejects(client.listPermissionDirectory("0", "f_01"));
  const before = calls.length;
  for (const business of ["", "idp.custom", "bad value"]) {
    await assert.rejects(client.listRoles("0", business));
    await assert.rejects(client.listRoleBindings("0", business, "member-1"));
    await assert.rejects(client.listPermissionDirectory("0", business));
  }
  assert.equal(calls.length, before);
  payload = page([{ ...role("0"), business_id: "idp.custom" }]);
  await assert.rejects(client.listRoles("0"));
});

test("permission definitions support manual create, read, edit, toggle and archive", async t => {
  const original = directoryPermission();
  const created = directoryPermission({ description: "Read reports" });
  const edited = directoryPermission({ description: "Open a report", version: 2 });
  const disabled = directoryPermission({ description: edited.description, enabled: false, version: 3 });
  const archived = directoryPermission({ ...disabled, archived: true, version: 4 });
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated("0"));
    if (init.method === "GET") return json(created);
    if (init.method === "POST" && path === "/access/permissions") return json({ audit_id: "audit", changes: [{ before: null, after: created }] });
    if (init.method === "PATCH") return json({ audit_id: "audit", changes: [{ before: created, after: edited }] });
    if (init.method === "POST") return json({ audit_id: "audit", changes: [{ before: edited, after: disabled }] });
    return json({ audit_id: "audit", changes: [{ before: disabled, after: archived }] });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  assert.deepEqual(await client.createPermission("0", "f_01", original, original.description), created);
  assert.deepEqual(await client.getPermission("0", "f_01", original), created);
  assert.deepEqual(await client.updatePermission("0", "f_01", created, edited.description), edited);
  assert.deepEqual(await client.setPermissionEnabled("0", "f_01", edited, false), disabled);
  assert.deepEqual(await client.archivePermission("0", "f_01", disabled), archived);
  assert.deepEqual(calls.slice(-5).map(c => [c.method, c.path]), [
    ["POST", "/access/permissions"], ["GET", "/access/permissions/report/read"],
    ["PATCH", "/access/permissions/report/read"], ["POST", "/access/permissions/report/read/enabled"],
    ["DELETE", "/access/permissions/report/read"],
  ]);
});

test("role permissions replace the complete versioned set, allow empty set, reject duplicate and excessive sets", async t => {
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    return json({ role: role("0", { permissions: JSON.parse(init.body).permissions.map(p => ({ business_id: "f_01", ...p })), version: 4 }), audit_id: "synthetic-audit" });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const permissions = [{ business_id: "f_01", resource_type: "report", action: "read" }, { business_id: "f_01", resource_type: "order", action: "read" }];
  await client.replaceRolePermissions("0", "f_01", role(), permissions);
  assert.equal(calls.at(-1).method, "PUT");
  assert.deepEqual(JSON.parse(calls.at(-1).body), { permissions: permissions.map(({ business_id, ...permission }) => permission), expected_version: 3 });
  assert.deepEqual((await client.replaceRolePermissions("0", "f_01", role(), [])).permissions, []);
  const before = calls.length;
  await assert.rejects(client.replaceRolePermissions("0", "f_01", role(), [permissions[0], permissions[0]]));
  await assert.rejects(client.replaceRolePermissions("0", "f_01", role(), [{ ...permissions[0], business_id: "other" }]));
  await assert.rejects(client.replaceRolePermissions("0", "f_01", role(), Array.from({ length: 201 }, (_, i) => ({ business_id: "f_01", resource_type: "report", action: `action${i}` }))));
  await assert.rejects(client.replaceRolePermissions("0", "f_01", role("0", { kind: "system_admin" }), permissions));
  await assert.rejects(client.replaceRolePermissions("0", "f_01", role("other"), permissions));
  assert.equal(calls.length, before);
});

test("member and binding reads retain tenant and subject identity without per-row role lookups", async t => {
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    if (path.startsWith("/accounts?")) return json(page([member()]));
    return json(page([binding(), binding({ kind: "instance", resource_id: "report-42" })]));
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await client.listMembers("0", "member+tag@example.test", "cursor+/=");
  assert.ok(calls.at(-1).path.includes("email=member%2Btag%40example.test"));
  const result = await client.listRoleBindings("0", "f_01", "member-1");
  assert.equal(result.items[1].scope.resource_id, "report-42");
  assert.equal(calls.filter(c => c.path.startsWith("/access/roles/")).length, 0);
});

test("grants require explicit type or nonempty instance scope and send the exact immutable assignment", async t => {
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    return json({ binding: binding(JSON.parse(init.body).scope), audit_id: "synthetic-audit" });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  for (const scope of [{ kind: "type" }, { kind: "instance", resource_id: "report-42" }]) {
    await client.grantRole("0", "f_01", "member-1", role(), "report", scope);
    assert.equal(calls.at(-1).path, "/access/subjects/member-1/role-bindings");
    assert.deepEqual(JSON.parse(calls.at(-1).body), { role_id: "reader-id", resource_type: "report", scope });
  }
  const before = calls.length;
  for (const scope of [undefined, {}, { kind: "instance", resource_id: "" }, { kind: "instance", resource_id: "../report/42" }, { kind: "type", resource_id: "report-42" }]) {
    await assert.rejects(client.grantRole("0", "f_01", "member-1", role(), "report", scope));
  }
  await assert.rejects(client.grantRole("0", "f_01", "member-1", role("0", { kind: "system_admin" }), "report", { kind: "type" }));
  await assert.rejects(client.grantRole("0", "f_01", "member-1", role("0", { status: "disabled" }), "report", { kind: "type" }));
  await assert.rejects(client.grantRole("0", "f_01", "member-1", role(), "order", { kind: "type" }));
  assert.equal(calls.length, before);
});

test("revocation uses only the binding ID, has no body, and excludes protected roles", async t => {
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    return json({ binding: null, audit_id: "synthetic-audit" });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await client.revokeRoleBinding("0", "f_01", binding(), role());
  assert.equal(calls.at(-1).path, "/access/role-bindings/binding-1");
  assert.equal(calls.at(-1).method, "DELETE"); assert.equal(calls.at(-1).body, undefined);
  const before = calls.length;
  await assert.rejects(client.revokeRoleBinding("0", "f_01", binding(), role("0", { kind: "tenant_security_admin" })));
  await assert.rejects(client.revokeRoleBinding("0", "f_01", binding(), role("0", { role_id: "different" })));
  assert.equal(calls.length, before);
});

test("unexpected member, permission and assignment projections fail closed", async t => {
  let payload;
  const { client } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    return json(payload);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  payload = page([member("other")]); await assert.rejects(client.listMembers("0"));
  payload = page([{ resource_type: "idp.platform", action: "access.manage", description: "admin", category: "platform", enabled: true }]);
  await assert.rejects(client.listBusinessPermissions("0", "f_01"));
  payload = page([{ ...binding(), subject_id: "other-user" }]); await assert.rejects(client.listRoleBindings("0", "f_01", "member-1"));
  payload = { binding: binding({ kind: "type" }), audit_id: "synthetic-audit" };
  await assert.rejects(client.grantRole("0", "f_01", "member-1", role(), "report", { kind: "instance", resource_id: "report-42" }));
});

test("permission and binding writes do not retry conflicts or unknown results", async t => {
  for (const status of [409, 0]) {
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    if (!status) throw new Error("synthetic lost response");
    return json({}, status);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.replaceRolePermissions("0", "f_01", role(), []), e => e.status === status);
  await assert.rejects(client.grantRole("0", "f_01", "member-1", role(), "report", { kind: "type" }), e => e.status === status);
  await assert.rejects(client.revokeRoleBinding("0", "f_01", binding(), role()), e => e.status === status);
  assert.equal(calls.length, 5);
  assert.ok(client.getSnapshot().session);
  }
});

test("all permission and membership operations reject another tenant before fetching", async t => {
  const { client, calls } = setup(t, path => json(path === "/capabilities" ? { ...fixed, tenancy_enabled: true, fixed_tenant_id: "a" } : authenticated("a")));
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.listBusinessPermissions("b", "f_01"));
  await assert.rejects(client.replaceRolePermissions("b", "f_01", role("b"), []));
  await assert.rejects(client.listMembers("b"));
  await assert.rejects(client.listRoleBindings("b", "f_01", "member-1"));
  await assert.rejects(client.grantRole("b", "f_01", "member-1", role("b"), "report", { kind: "type" }));
  await assert.rejects(client.revokeRoleBinding("b", "f_01", binding({ kind: "type" }, "b"), role("b")));
  assert.equal(calls.length, 2);
});

const managedTenant = (overrides = {}) => ({ tenant_id: "a", name: "A", status: "active", allow_registration: false, version: 4, ...overrides });
const platformCapabilities = { ...fixed, tenancy_enabled: true };

test("tenant creation and settings use platform scope, explicit initial admin and optimistic versions", async t => {
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated());
    if (init.method === "GET") return json(managedTenant());
    return json({ tenant: managedTenant({ name: "New A", status: "suspended", allow_registration: true, version: 5 }), audit_id: "audit" });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const tenant = await client.getManagedTenant("a");
  await client.createTenant("a", "A", false, { kind: "existing", subject_id: "member-1" });
  assert.deepEqual(JSON.parse(calls.at(-1).body), { tenant_id: "a", name: "A", allow_registration: false, administrator: { kind: "existing", subject_id: "member-1" } });
  await client.updateTenant(tenant, "New A", "suspended", true);
  assert.equal(calls.at(-1).method, "PATCH");
  assert.deepEqual(JSON.parse(calls.at(-1).body), { tenant_id: "a", name: "New A", status: "suspended", allow_registration: true, expected_version: 4 });
  assert.ok(calls.slice(2).every(c => c.headers["X-Embedded-Idp-Tenant-Id"] === undefined));
  const count = calls.length;
  for (const id of ["0", "", "../a", "a b", "a".repeat(129)]) await assert.rejects(client.createTenant(id, "A", false, { kind: "existing", subject_id: "member-1" }));
  await assert.rejects(client.createTenant("a", "A", false, { kind: "existing", subject_id: "" }));
  assert.equal(calls.length, count);
});

test("dot-only managed tenant IDs use an exact filtered page and require one visible match", async t => {
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated());
    const url = new URL(path, "https://management.test");
    assert.equal(url.pathname, "/tenants");
    assert.equal(url.searchParams.get("limit"), "2");
    const tenant = url.searchParams.get("tenant_id");
    assert.ok([".", ".."].includes(tenant));
    return json(page([managedTenant({ tenant_id: tenant })]));
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  for (const tenant of [".", ".."]) {
    const expected = managedTenant({ tenant_id: tenant });
    const result = await client.getManagedTenant(tenant);
    assert.deepEqual(result, expected);
    assert.equal(calls.at(-1).path.includes("/tenants/."), false);
    assert.equal(calls.at(-1).path.includes("/tenants/.."), false);
  }
  assert.equal(calls.filter(call => call.path === "/tenants/.").length, 0);
  assert.equal(calls.filter(call => call.path === "/tenants/..").length, 0);
});

test("dot-only managed tenant lookup rejects empty, ambiguous, different and malformed pages", async t => {
  let payload = page([]);
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated());
    return json(payload);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  for (const value of [
    page([]),
    page([managedTenant({ tenant_id: "other" })]),
    page([managedTenant({ tenant_id: "." }), managedTenant({ tenant_id: "." })]),
    { ...page([managedTenant({ tenant_id: "." })]), has_more: true },
    { items: "not-a-list", has_more: false },
  ]) {
    payload = value;
    await assert.rejects(client.getManagedTenant("."));
  }
  assert.equal(calls.every(call => !call.path.startsWith("/tenants/.")), true);
});

test("existing account discovery is platform-only, paginated and distinct from scoped membership", async t => {
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated());
    return json(page([{ ...member("a"), membership: null }]));
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const result = await client.listPlatformAccounts("m+a@example.test", "next+/=");
  const url = new URL(calls.at(-1).path, "http://test");
  assert.equal(url.pathname, "/platform/accounts");
  assert.equal(url.searchParams.get("email"), "m+a@example.test");
  assert.equal(url.searchParams.get("cursor"), "next+/=");
  assert.equal(url.searchParams.get("status"), "active");
  assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], undefined);
  assert.equal(result.items[0].membership, undefined);
});

test("bind uses an empty object; status uses current membership version and never shared credentials", async t => {
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated());
    if (path === "/accounts/member-1") return json(member("a"));
    const status = init.body ? JSON.parse(init.body).status ?? "active" : "active";
    return json({ membership: { ...member("a").membership, status, version: 2 }, audit_id: "audit" });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const current = await client.getMember("a", "member-1");
  await client.bindMember("a", "member-1");
  assert.equal(calls.at(-1).path, "/members/member-1/bind"); assert.equal(calls.at(-1).body, "{}");
  const updated = await client.setMemberStatus("a", current.membership, "suspended");
  assert.equal(updated.version, 2);
  assert.equal(calls.at(-1).path, "/members/member-1/status");
  assert.deepEqual(JSON.parse(calls.at(-1).body), { status: "suspended", expected_version: 1 });
  assert.ok(calls.slice(2).every(c => c.headers["X-Embedded-Idp-Tenant-Id"] === "a"));
  const count = calls.length;
  await assert.rejects(client.setMemberStatus("a", { ...current.membership, status: "removed" }, "active"));
  await assert.rejects(client.setMemberStatus("b", current.membership, "active"));
  assert.equal(calls.length, count);
});

test("disabled hides relationship mutations and tenant sessions cannot search or bind across tenants", async t => {
  for (const tenant of ["0", "a"]) {
    const { client, calls } = setup(t, path => {
      if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: tenant !== "0", fixed_tenant_id: tenant });
      if (path === "/login") return json(authenticated(tenant));
      return json({ membership: { ...member("a").membership, status: "suspended", version: 2 } });
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    const count = calls.length;
    if (tenant !== "0") await assert.rejects(client.listPlatformAccounts(""));
    await assert.rejects(client.createTenant("b", "B", false, { kind: "existing", subject_id: "member-1" }));
    await assert.rejects(client.getManagedTenant("a"));
    await assert.rejects(client.updateTenant(managedTenant(), "B", "active", false));
    await assert.rejects(client.bindMember(tenant, "member-1"));
    await assert.rejects(client.getMember("b", "member-1"));
    await assert.rejects(client.setMemberStatus("b", member("b").membership, "active"));
    if (tenant === "0") await assert.rejects(client.setMemberStatus("0", member().membership, "suspended"));
    assert.equal(calls.length, count);
    if (tenant === "a") await client.setMemberStatus("a", member("a").membership, "suspended");
  }
});

test("tenant and membership responses reject wrong domain, subject and missing version", async t => {
  let payload;
  const { client } = setup(t, path => json(path === "/capabilities" ? platformCapabilities : path === "/login" ? authenticated() : payload));
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  for (const value of [managedTenant({ tenant_id: "b" }), managedTenant({ version: undefined }), managedTenant({ allow_registration: undefined })]) {
    payload = value; await assert.rejects(client.getManagedTenant("a"));
  }
  for (const membership of [{ ...member("b").membership }, { ...member("a").membership, account_id: "other" }, { ...member("a").membership, version: undefined }]) {
    payload = { membership }; await assert.rejects(client.bindMember("a", "member-1"));
    payload = { ...member("a"), membership }; await assert.rejects(client.getMember("a", "member-1"));
  }
  payload = { ...member("a"), account_id: "other", membership: { ...member("a").membership, account_id: "other" } };
  await assert.rejects(client.getMember("a", "member-1"));
  payload = page([member("a")]); await assert.rejects(client.listPlatformAccounts(""));
});

test("tenant and member writes do not replay conflicts, last-member refusal or uncertain results", async t => {
  for (const status of [409, 403, 0]) {
    const { client, calls } = setup(t, path => {
      if (path === "/capabilities") return json(platformCapabilities);
      if (path === "/login") return json(authenticated());
      if (!status) throw new Error("lost response");
      return json({}, status);
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    const operations = [() => client.createTenant("a", "A", false, { kind: "existing", subject_id: "member-1" }), () => client.updateTenant(managedTenant(), "A", "archived", false),
      () => client.bindMember("a", "member-1"), () => client.setMemberStatus("a", member("a").membership, "removed")];
    for (const operation of operations) { const count = calls.length; await assert.rejects(operation()); assert.equal(calls.length, count + 1); }
  }
});

test("late member updates cannot resurrect a logged-out management session", async t => {
  const response = deferred();
  const { client } = setup(t, path => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated());
    if (path === "/logout") return new Response(null, { status: 204 });
    return response.promise;
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const pending = assert.rejects(client.bindMember("a", "member-1"));
  await Promise.resolve(); await client.logout();
  response.resolve(json({ membership: member("a").membership })); await pending;
  assert.equal(client.getSnapshot().session, undefined);
});

test("new tenant administrator sends explicit credentials only in its creation request", async t => {
  const { client, calls } = setup(t, path => json(path === "/capabilities" ? platformCapabilities : path === "/login" ? authenticated() : { tenant: managedTenant(), audit_id: "audit" }));
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await client.createTenant("a", "A", false, { kind: "new", email: "new@example.test", password: "Synthetic-admin-123", subject_id: "must-not-bind" });
  assert.deepEqual(JSON.parse(calls.at(-1).body), { tenant_id: "a", name: "A", allow_registration: false, administrator: { kind: "new", email: "new@example.test", password: "Synthetic-admin-123" } });
  assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], undefined);
  assert.equal(JSON.stringify(client.getSnapshot()).includes("Synthetic-admin-123"), false);
  const count = calls.length;
  for (const administrator of [{ kind: "new", email: "new@example.test", password: "" }, { kind: "new", email: "", password: "Synthetic-admin-123" }, { kind: "unknown" }]) await assert.rejects(client.createTenant("a", "A", false, administrator));
  assert.equal(calls.length, count);
});

const administratorSnapshot = (tenant = "a", appointed = false) => ({
  tenant_id: tenant, tenant_status: "active", account: member(tenant),
  role: role(tenant, { kind: tenant === "0" ? "system_admin" : "tenant_security_admin" }),
  binding: appointed ? { ...binding({ kind: "type" }, tenant), business_id: "idp", resource_type: tenant === "0" ? "idp.platform" : "idp.tenant" } : null,
});

test("administrator snapshots and bodyless writes use dedicated platform or explicit tenant targets", async t => {
  for (const enabled of [false, true]) {
    let snapshot;
    const { client, calls } = setup(t, (path, init) => {
      if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: enabled });
      if (path === "/login") return json(authenticated());
      if (init.method === "GET") return json(snapshot);
      return json({ binding: init.method === "POST" ? administratorSnapshot(snapshot.tenant_id, true).binding : null, audit_id: "audit" });
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    for (const tenant of enabled ? ["0", "a"] : ["0"]) {
      snapshot = administratorSnapshot(tenant);
      const current = await client.getSecurityAdministrator(tenant, "member-1");
      const assigned = await client.setSecurityAdministrator(current, true);
      await client.setSecurityAdministrator({ ...current, binding: assigned }, false);
      for (const call of calls.slice(-3)) {
        assert.equal(call.path, `/${tenant === "0" ? "platform" : "access"}/security-admins/member-1`);
        assert.equal(call.headers["X-Embedded-Idp-Tenant-Id"], tenant === "0" ? undefined : tenant);
        assert.equal(call.body, undefined); assert.equal(call.headers["Content-Type"], undefined);
      }
    }
  }
});

test("administrator snapshot decoder rejects wrong subject/domain/kind/scope and missing membership", async t => {
  let payload;
  const { client } = setup(t, path => json(path === "/capabilities" ? platformCapabilities : path === "/login" ? authenticated() : payload));
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const valid = administratorSnapshot();
  for (const bad of [
    { ...valid, tenant_id: "b" }, { ...valid, account: { ...valid.account, account_id: "other" } },
    { ...valid, account: { ...valid.account, membership: undefined } }, { ...valid, account: member("b") },
    { ...valid, role: role("a") }, { ...valid, binding: binding({ kind: "instance", resource_id: "report-1" }, "a") },
  ]) { payload = bad; await assert.rejects(client.getSecurityAdministrator("a", "member-1")); }
  payload = { ...administratorSnapshot("0"), account: { ...member("0"), membership: null } };
  assert.equal((await client.getSecurityAdministrator("0", "member-1")).account.membership, null);
});

test("administrator operations reject tenant actors, invalid target modes and ineligible appointments locally", async t => {
  for (const actor of ["0", "a"]) {
    const { client, calls } = setup(t, path => json(path === "/capabilities" ? { ...fixed, tenancy_enabled: actor !== "0", fixed_tenant_id: actor } : authenticated(actor)));
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    const before = calls.length;
    await assert.rejects(client.getSecurityAdministrator("b", "member-1"));
    await assert.rejects(client.setSecurityAdministrator(administratorSnapshot("b"), true));
    await assert.rejects(client.getSecurityAdministrator("../a", "member-1"));
    await assert.rejects(client.getSecurityAdministrator("0", "bad/id"));
    if (actor === "a") await assert.rejects(client.getSecurityAdministrator("a", "member-1"));
    else {
      const current = administratorSnapshot("0");
      for (const bad of [{ ...current, account: { ...current.account, membership: null } },
        { ...current, account: { ...current.account, status: "disabled" } },
        { ...current, tenant_status: "suspended" }, { ...current, role: { ...current.role, status: "disabled" } },
        administratorSnapshot("0", true)]) await assert.rejects(client.setSecurityAdministrator(bad, true));
      await assert.rejects(client.setSecurityAdministrator(current, false));
    }
    assert.equal(calls.length, before);
  }
});

test("administrator revocation permits inactive target cleanup and rejects incorrect write projections", async t => {
  let payload = { binding: null, audit_id: "audit" };
  const { client } = setup(t, path => json(path === "/capabilities" ? platformCapabilities : path === "/login" ? authenticated() : payload));
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await client.setSecurityAdministrator({ ...administratorSnapshot("a", true), tenant_status: "archived" }, false);
  for (const invalid of [{ binding: null }, { binding: binding({ kind: "type" }, "a"), audit_id: "audit" },
    { binding: administratorSnapshot("0", true).binding, audit_id: "audit" }]) {
    payload = invalid; await assert.rejects(client.setSecurityAdministrator(administratorSnapshot(), true));
  }
});

test("last-administrator conflicts, forbidden requests and lost responses never replay security writes", async t => {
  for (const status of [409, 403, 0]) {
    const { client, calls } = setup(t, path => {
      if (path === "/capabilities") return json(platformCapabilities);
      if (path === "/login") return json(authenticated());
      if (!status) throw new Error("lost response"); return json({}, status);
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    const count = calls.length;
    await assert.rejects(client.setSecurityAdministrator(administratorSnapshot("0", true), false));
    assert.equal(calls.length, count + 1);
  }
});

test("platform administrator search includes disabled accounts so existing authority can be revoked", async t => {
  const { client, calls } = setup(t, path => json(path === "/capabilities" ? platformCapabilities : path === "/login" ? authenticated() : page([{ ...member("0"), status: "disabled", membership: null }])));
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const result = await client.listPlatformAccounts("member", "next", false);
  assert.equal(result.items[0].status, "disabled");
  const url = new URL(calls.at(-1).path, "http://test"); assert.equal(url.searchParams.has("status"), false);
  assert.equal(url.searchParams.get("cursor"), "next");
});

const account = (id = "account-1", overrides = {}) => ({ account_id: id, email: `${id}@example.test`, display_name: "Account", status: "active", ...overrides });
const device = (tenant = "tenant-a", overrides = {}) => ({ tenant_id: tenant, device_id: "device-1", client_id: "client-1", device_name: "Scanner", proof_key_id: null, status: "active", version: 1, key_version: null, registered_at_unix_secs: 100, last_seen_at_unix_secs: 200, ...overrides });
const deviceBinding = (overrides = {}) => ({ tenant_id: "tenant-a", binding_id: "binding-1", device_id: "device-1", account_id: "account-1", status: "active", version: 1, bound_at_unix_secs: 100, unbound_at_unix_secs: null, last_authenticated_at_unix_secs: 150, ...overrides });
const managedSession = (tenant = "tenant-a", overrides = {}) => ({ tenant_id: tenant, session_id: "session-1", account_id: "account-1", client_id: "client-1", device_id: "device-1", status: "active", created_at_unix_secs: 100, expires_at_unix_secs: 300, authenticated_at_unix_secs: 110, scope: "openid", ...overrides });

test("platform account security reads and writes preserve projections, initial tenant, and platform scope", async t => {
  const created = { ...account(), membership: { tenant_id: "tenant-a", account_id: "account-1", status: "active", version: 1 } };
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated());
    if (path === "/platform/accounts/account-1") return json({ ...account(), membership: null });
    if (path === "/platform/accounts") return json({ account: created, audit_id: "audit" });
    if (path.endsWith("/status")) return json({ account: { ...account("account-1", { status: JSON.parse(init.body).status }), membership: null }, audit_id: "audit" });
    return json({ account: account(), audit_id: "audit" });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  assert.deepEqual(await client.getAccountSecurity("account-1"), account());
  const made = await client.createAccount("tenant-a", { email: "new@example.test", password: "Synthetic-password", display_name: "New" });
  assert.equal(made.membership.tenant_id, "tenant-a");
  assert.deepEqual(JSON.parse(calls.at(-1).body), { tenant_id: "tenant-a", email: "new@example.test", password: "Synthetic-password", display_name: "New" });
  assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], undefined);
  await client.setAccountStatus(account(), "disabled");
  assert.deepEqual(JSON.parse(calls.at(-1).body), { status: "disabled", expected_status: "active" });
  const before = calls.length;
  await assert.rejects(client.createAccount("0", { email: "x", password: "y" }));
  assert.equal(calls.length, before);
});

test("account listing allows platform actor in both modes, rejects tenant actors, and strips null membership", async t => {
  for (const tenancy_enabled of [false, true]) {
    const { client, calls } = setup(t, path => {
      if (path === "/capabilities") return json({ ...fixed, tenancy_enabled });
      if (path === "/login") return json(authenticated());
      return json(page([{ ...account(), membership: null }]));
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    const result = await client.listPlatformAccounts("account", undefined, false);
    assert.equal(result.items[0].membership, undefined);
    assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], undefined);
  }
  const { client } = setup(t, path => json(path === "/capabilities" ? { ...fixed, tenancy_enabled: true, fixed_tenant_id: "tenant-a" } : authenticated("tenant-a")));
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.listPlatformAccounts(""), e => e.status === 403);
});

test("device lifecycle sends target headers, exact filters and cursors, and rejects mismatched responses", async t => {
  let payload = page([device()]);
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: true, fixed_tenant_id: "tenant-a" });
    if (path === "/login") return json(authenticated("tenant-a"));
    if (path.endsWith("/disable")) { payload = device("tenant-a", { status: "disabled", version: 2 }); return json({ operation_id: JSON.parse(init.body).operation_id, device_id: "device-1", binding_id: null, result_status: "disabled", result_version: 2, audit_id: "audit" }); }
    return json(path.startsWith("/devices/device-1") ? payload : payload);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const result = await client.listDevices("tenant-a", { client_id: "client-1", status: "active", registered_after_unix_secs: 50, registered_before_unix_secs: 150 }, "cursor+/=");
  const url = new URL(calls.at(-1).path, "http://test");
  assert.equal(url.searchParams.get("client_id"), "client-1"); assert.equal(url.searchParams.get("registered_after_unix_secs"), "50");
  assert.equal(url.searchParams.get("cursor"), "cursor+/="); assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], "tenant-a");
  assert.equal(result.items[0].device_id, "device-1");
  await client.setDeviceStatus("tenant-a", device(), "disabled", "device retired");
  const statusBody = JSON.parse(calls.findLast(call => call.path.endsWith("/disable")).body);
  assert.equal(statusBody.expected_version, 1); assert.equal(statusBody.reason, "device retired"); assert.match(statusBody.operation_id, /^[0-9a-f-]{36}$/);
  payload = { ...device(), tenant_id: "other" }; await assert.rejects(client.getDevice("tenant-a", "device-1"));
  await assert.rejects(client.listDevices("tenant-a", { registered_after_unix_secs: 151, registered_before_unix_secs: 150 }));
});

test("device binding administration targets the exact binding and validates the result", async t => {
  let payload = { ...deviceBinding(), public_jwk: "must-not-escape" };
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: true, fixed_tenant_id: "tenant-a" });
    if (path === "/login") return json(authenticated("tenant-a"));
    if (path.endsWith("/unbind")) { payload = deviceBinding({ status: "unbound", version: 2, unbound_at_unix_secs: 200 }); return json({ operation_id: JSON.parse(init.body).operation_id, device_id: "device-1", binding_id: "binding-1", result_status: "unbound", result_version: 2, audit_id: "audit" }); }
    return json(path.includes("?") ? page([payload]) : payload);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const listed = await client.listDeviceBindings("tenant-a", "device-1", "next+/=");
  assert.equal(listed.items[0].binding_id, "binding-1");
  assert.equal("public_jwk" in listed.items[0], false);
  assert.equal(new URL(calls.at(-1).path, "http://test").searchParams.get("cursor"), "next+/=");
  assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], "tenant-a");
  const current = await client.getDeviceBinding("tenant-a", "device-1", "binding-1");
  assert.equal(current.account_id, "account-1");
  const unbound = await client.unbindDeviceBinding("tenant-a", current, "retired scanner");
  assert.equal(unbound.status, "unbound");
  const unbindBody = JSON.parse(calls.findLast(call => call.path.endsWith("/unbind")).body);
  assert.equal(unbindBody.expected_version, 1); assert.equal(unbindBody.reason, "retired scanner"); assert.match(unbindBody.operation_id, /^[0-9a-f-]{36}$/);
  payload = deviceBinding({ account_id: "other" });
  await assert.rejects(client.getDeviceBinding("tenant-a", "device-1", "binding-1").then(value => client.unbindDeviceBinding("tenant-a", value, "ok")), error => error.message.includes("管理服务响应无效"));
  payload = deviceBinding({ device_id: "other" });
  await assert.rejects(client.listDeviceBindings("tenant-a", "device-1"));
  const before = calls.length;
  await assert.rejects(client.unbindDeviceBinding("tenant-a", current, ""));
  assert.equal(calls.length, before);
});

test("device status recovers a committed operation after its response is lost", async t => {
  let current = device();
  let committedId;
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: true, fixed_tenant_id: "tenant-a" });
    if (path === "/login") return json(authenticated("tenant-a"));
    if (path.endsWith("/disable")) {
      committedId = JSON.parse(init.body).operation_id;
      current = device("tenant-a", { status: "disabled", version: 2 });
      throw new TypeError("response lost");
    }
    if (path.endsWith(`/operations/${committedId}`)) return json({ operation_id: committedId, device_id: "device-1", binding_id: null, result_status: "disabled", result_version: 2, audit_id: "audit" });
    return json(current);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const result = await client.setDeviceStatus("tenant-a", device(), "disabled", "retired");
  assert.equal(result.status, "disabled");
  assert.equal(calls.filter(call => call.path.endsWith("/disable")).length, 1);
  assert.equal(calls.filter(call => call.path.endsWith(`/operations/${committedId}`)).length, 1);
});

test("session lifecycle uses target filters and exact projections, including empty mutation bodies", async t => {
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: true, fixed_tenant_id: "tenant-a" });
    if (path === "/login") return json(authenticated("tenant-a"));
    if (path.startsWith("/accounts/")) return json({ tenant_id: "tenant-a", account_id: "account-1", revoked_session_count: 2, audit_id: "audit" });
    if (path.endsWith("/revoke")) return json({ session: managedSession("tenant-a", { status: "revoked" }), audit_id: "audit" });
    return json(page([managedSession()]));
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const listed = await client.listSessions("tenant-a", { account_id: "account-1", device_id: "device-1", status: "active", created_after_unix_secs: 50, created_before_unix_secs: 150 }, "next");
  const url = new URL(calls.at(-1).path, "http://test");
  assert.equal(url.searchParams.get("account_id"), "account-1"); assert.equal(url.searchParams.get("created_before_unix_secs"), "150"); assert.equal(url.searchParams.get("cursor"), "next");
  assert.equal(listed.items[0].scope, "openid");
  await client.revokeSession("tenant-a", managedSession()); assert.equal(calls.at(-1).body, "{}");
  await client.revokeSubjectSessions("tenant-a", "account-1"); assert.equal(calls.at(-1).body, "{}");
});

test("self account and session mutations clear auth, while stale responses cannot restore it", async t => {
  const response = deferred();
  const self = account("synthetic-user");
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated("0"));
    if (path.endsWith("/password")) return response.promise;
    if (path.endsWith("/status")) return json({ account: { ...account("synthetic-user", { status: "disabled" }), membership: null }, audit_id: "audit" });
    if (path.endsWith("/revoke")) return json({ session: managedSession("0", { status: "revoked", session_id: "synthetic-session" }), audit_id: "audit" });
    return json({ tenant_id: "0", account_id: "synthetic-user", revoked_session_count: 1, audit_id: "audit" });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await client.setAccountStatus(self, "disabled"); assert.equal(client.getSnapshot().session, undefined);
  await client.login("admin@example.test", "synthetic-password");
  const pending = client.setAccountPassword(self, "new-password"); await Promise.resolve();
  response.resolve(json({ account: { ...self, membership: null }, audit_id: "audit" })); await pending; assert.equal(client.getSnapshot().session, undefined);
  await client.login("admin@example.test", "synthetic-password");
  await client.revokeSession("0", managedSession("0", { session_id: "synthetic-session" })); assert.equal(client.getSnapshot().session, undefined);
  assert.ok(calls.some(c => c.path.endsWith("/password")));
});

test("account and session writes do not retry conflicts, forbidden responses, or lost responses", async t => {
  for (const status of [409, 403, 0]) {
    const { client, calls } = setup(t, (path, init) => {
      if (path === "/capabilities") return json(platformCapabilities);
      if (path === "/login") return json(authenticated());
      if (!status) throw new Error("lost response");
      return json({}, status);
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    const before = calls.length;
    await assert.rejects(client.setAccountPassword(account(), "new-password"));
    assert.equal(calls.length, before + 1); assert.ok(client.getSnapshot().session);
    await assert.rejects(client.revokeSubjectSessions("tenant-a", "account-1"));
    assert.equal(calls.length, before + 2); assert.ok(client.getSnapshot().session);
  }
});

test("session projection accepts absent OIDC scope and rejects malformed or cross-subject results", async t => {
  let payload = page([managedSession("tenant-a", { scope: null, device_id: null })]);
  const { client } = setup(t, path => json(path === "/capabilities" ? platformCapabilities : path === "/login" ? authenticated() : payload));
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  assert.equal((await client.listSessions("tenant-a", {})).items[0].scope, null);
  for (const overrides of [{ scope: [] }, { tenant_id: "other" }, { created_at_unix_secs: -1 }, { expires_at_unix_secs: Infinity }, { status: "unknown" }]) {
    payload = page([managedSession("tenant-a", overrides)]);
    await assert.rejects(client.listSessions("tenant-a", {}));
  }
  payload = { tenant_id: "tenant-a", account_id: "other", revoked_session_count: 1, audit_id: "audit" };
  await assert.rejects(client.revokeSubjectSessions("tenant-a", "account-1"));
});

test("lifecycle guards reject tenant account mutations and terminal devices before issuing a request", async t => {
  const { client, calls } = setup(t, path => json(path === "/capabilities" ? { ...fixed, tenancy_enabled: true, fixed_tenant_id: "tenant-a" } : authenticated("tenant-a")));
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const before = calls.length;
  await assert.rejects(client.getAccountSecurity("account-1"));
  await assert.rejects(client.createAccount("tenant-a", { email: "a@example.test", password: "Synthetic-password" }));
  await assert.rejects(client.setAccountPassword(account(), "Synthetic-password"));
  await assert.rejects(client.setAccountStatus(account(), "disabled"));
  await assert.rejects(client.listDevices("other", {}));
  await assert.rejects(client.listSessions("other", {}));
  await assert.rejects(client.setDeviceStatus("tenant-a", device("tenant-a", { status: "revoked" }), "disabled"));
  await assert.rejects(client.revokeSession("tenant-a", managedSession("tenant-a", { status: "revoked" })));
  assert.equal(calls.length, before);
});

test("self bulk revocation clears credentials and late lifecycle results cannot modify a new login", async t => {
  const pending = deferred();
  let delayed = false;
  const { client } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    if (path.endsWith("/logout")) return new Response(null, { status: 204 });
    if (path.endsWith("/password")) return pending.promise;
    if (path.endsWith("/sessions/revoke")) return json({ tenant_id: "0", account_id: "synthetic-user", revoked_session_count: 1, audit_id: "audit" });
    throw new Error(`Unexpected ${path}`);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await client.revokeSubjectSessions("0", "synthetic-user");
  assert.equal(client.getSnapshot().session, undefined);
  await client.login("admin@example.test", "synthetic-password");
  const stale = client.setAccountPassword(account("synthetic-user"), "Synthetic-new-password");
  const rejected = assert.rejects(stale, /取消/);
  await Promise.resolve(); await client.logout(); await client.login("admin@example.test", "synthetic-password");
  pending.resolve(json({ account: { ...account("synthetic-user"), membership: null }, audit_id: "audit" }));
  await rejected;
  assert.equal(client.getSnapshot().session.account_id, "synthetic-user");
});

const managedClient = (overrides = {}) => ({
  client_id: "desktop-client",
  client_name: "Desktop",
  redirect_uris: ["https://client.example/callback"],
  client_type: "public_desktop",
  pkce_required: true,
  client_secret_configured: false,
  ...overrides,
});

test("client reads use platform session 0 in both modes and encode filters and cursors", async t => {
  for (const enabled of [false, true]) {
    const { client, calls } = setup(t, path => {
      if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: enabled });
      if (path === "/login") return json(authenticated("0"));
      const confidential = managedClient({ client_type: "confidential_web", pkce_required: false, client_secret_configured: true });
      if (path.startsWith("/clients?")) return json(page([confidential]));
      return json(path.includes("/-/lookup") ? { client_id: "desktop-client", client: confidential } : confidential);
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    const result = await client.listClients({ client_type: "confidential_web", pkce_required: false }, "cursor+/=");
    assert.deepEqual(result.items[0], managedClient({ client_type: "confidential_web", pkce_required: false, client_secret_configured: true }));
    const url = new URL(calls.at(-1).path, "http://test");
    assert.equal(url.pathname, "/clients");
    assert.equal(url.searchParams.get("limit"), "50");
    assert.equal(url.searchParams.get("client_type"), "confidential_web");
    assert.equal(url.searchParams.get("pkce_required"), "false");
    assert.equal(url.searchParams.get("cursor"), "cursor+/=");
    assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], undefined);
    assert.deepEqual(await client.getClient("desktop-client"), managedClient({ client_type: "confidential_web", pkce_required: false, client_secret_configured: true }));
    assert.equal(calls.at(-1).path, "/clients/-/lookup?client_id=desktop-client");
  }
});

test("client lookup uses the fixed query address for every valid ID and distinguishes null from an unconfirmed route", async t => {
  let mode = "present";
  const seen = [];
  const { client } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0"));
    seen.push(path);
    if (mode === "missing") return json({ client_id: new URL(path, "http://test").searchParams.get("client_id"), client: null });
    if (mode === "route") return json({ error: "not mounted" }, 404);
    if (mode === "method") return json({ error: "method" }, 405);
    return json({ client_id: new URL(path, "http://test").searchParams.get("client_id"), client: managedClient({ client_id: new URL(path, "http://test").searchParams.get("client_id") }) });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  for (const id of [".", "..", "...", ".a", "a..", "-", "lookup", "upsert", "A".repeat(128)]) {
    const result = await client.lookupClient(id);
    assert.equal(result?.client_id, id);
    assert.match(seen.at(-1), /^\/clients\/-\/lookup\?client_id=/);
  }
  mode = "missing";
  assert.equal(await client.lookupClient("."), null);
  await assert.rejects(client.getClient("."), error => error.status === 404 && error.code === "client_not_found");
  mode = "route";
  await assert.rejects(client.lookupClient("."), error => error.status === 0 && error.code === "client_lookup_unconfirmed");
  await assert.rejects(client.getClient("."), error => error.status === 0 && error.code === "client_lookup_unconfirmed");
  mode = "method";
  await assert.rejects(client.lookupClient("."), error => error.status === 0 && error.code === "client_lookup_unconfirmed");
});

test("new lookup and tenant collection patch require confirmed 200 JSON projections", async t => {
  let mode = "ok", status = 200;
  const updated = { tenant: managedTenant({ name: "New", status: "suspended", allow_registration: true, version: 5 }), audit_id: "audit" };
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0"));
    if (mode === "read") return json(managedTenant());
    const body = path.includes("/-/lookup") ? { client_id: "desktop-client", client: managedClient() } : updated;
    if (mode === "status") return status === 204 ? new Response(null, { status }) : json(body, status);
    if (mode === "type") return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "text/plain" } });
    if (mode === "invalid") return new Response("{", { status: 200, headers: { "Content-Type": "application/json" } });
    return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json; charset=utf-8" } });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  mode = "read";
  const tenant = await client.getManagedTenant("a");
  for (const operation of [() => client.lookupClient("desktop-client"), () => client.updateTenant(tenant, "New", "suspended", true)]) {
    for (const invalidStatus of [201, 202, 206, 204]) {
      mode = "status"; status = invalidStatus;
      const before = calls.length;
      await assert.rejects(operation(), error => error.status === 0);
      assert.equal(calls.length, before + 1); // No retry of an unconfirmed write.
      assert.equal(client.getMutationSnapshot().pending, 0);
    }
    for (const invalid of ["type", "invalid"]) {
      mode = invalid; await assert.rejects(operation(), error => error.status === 0);
    }
    mode = "ok"; assert.ok(await operation());
  }
});

test("lookup rejects every non-200 or malformed success while accepting charset JSON", async t => {
  let response = new Response(JSON.stringify({ client_id: "desktop-client", client: managedClient() }), { status: 200, headers: { "Content-Type": "application/json; charset=utf-8" } });
  const { client } = setup(t, path => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0"));
    return response;
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  assert.equal((await client.lookupClient("desktop-client"))?.client_id, "desktop-client");
  for (const status of [201, 202, 206, 204]) {
    response = status === 204 ? new Response(null, { status }) : new Response(JSON.stringify({ client_id: "desktop-client", client: managedClient() }), { status, headers: { "Content-Type": "application/json" } });
    await assert.rejects(client.lookupClient("desktop-client"), error => error.status === 0);
  }
  for (const body of ["{", JSON.stringify({ client: managedClient() }), JSON.stringify({ client_id: "other-client", client: managedClient() })]) {
    response = new Response(body, { status: 200, headers: { "Content-Type": "application/json" } });
    await assert.rejects(client.lookupClient("desktop-client"), error => error.status === 0);
  }
  response = new Response(JSON.stringify({ client_id: "desktop-client", client: managedClient() }), { status: 200, headers: { "Content-Type": "text/plain" } });
  await assert.rejects(client.lookupClient("desktop-client"), error => error.status === 0);
});

test("lookup preserves authentication and maps transport failures without returning null", async t => {
  let mode = "forbidden";
  const { client } = setup(t, path => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0"));
    if (mode === "network") throw new Error("offline");
    return json({ error: mode }, mode === "unauthorized" ? 401 : mode === "forbidden" ? 403 : mode === "method" ? 405 : 500);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.lookupClient("desktop-client"), error => error.status === 403);
  assert.ok(client.getSnapshot().session);
  mode = "unauthorized";
  await assert.rejects(client.lookupClient("desktop-client"), error => error.status === 401);
  assert.equal(client.getSnapshot().session, undefined);
  await client.login("admin@example.test", "synthetic-password");
  for (const next of ["network", "server"]) {
    mode = next;
    await assert.rejects(client.lookupClient("desktop-client"), error => error.status === 0 || error.status === 500);
    assert.notEqual(client.getSnapshot().session, undefined);
  }
  mode = "method";
  await assert.rejects(client.getClient("desktop-client"), error => error.status === 0 && error.code === "client_lookup_unconfirmed");
});

test("tenant collection patch rejects unsafe versions and mismatched confirmed results", async t => {
  let mode = "ok";
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0"));
    if (init.method === "PATCH") {
      const tenant = managedTenant({ name: mode === "bad-name" ? "Other" : "New A", status: mode === "bad-status" ? "active" : "suspended", allow_registration: mode === "bad-registration" ? false : true, version: mode === "bad-version" ? 7 : 5 });
      return json({ tenant, ...(mode === "missing-audit" ? {} : { audit_id: "audit" }) });
    }
    return json(managedTenant());
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const tenant = await client.getManagedTenant("a");
  const before = calls.length;
  for (const version of [0, Number.MAX_SAFE_INTEGER + 1]) {
    await assert.rejects(client.updateTenant({ ...tenant, version }, "New A", "suspended", true), error => error.status === 400);
  }
  assert.equal(calls.length, before);
  for (const bad of ["bad-name", "bad-status", "bad-registration", "bad-version", "missing-audit"]) {
    mode = bad;
    await assert.rejects(client.updateTenant(tenant, "New A", "suspended", true), error => error.status === 0);
  }
});

test("client platform guard rejects tenant sessions before fetching in both modes", async t => {
  for (const enabled of [false, true]) {
    const { client, calls } = setup(t, path => {
      if (path === "/capabilities") return json(enabled ? { ...fixed, tenancy_enabled: true, fixed_tenant_id: "tenant-a" } : { ...fixed, tenancy_enabled: false, fixed_tenant_id: "0" });
      if (path === "/login") return json(authenticated(enabled ? "tenant-a" : "0"));
      return json(enabled ? page([]) : page([managedClient()]));
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    const before = calls.length;
    if (enabled) {
      await assert.rejects(client.listClients());
      await assert.rejects(client.getClient("desktop-client"));
      await assert.rejects(client.upsertClient({ client_id: "desktop-client", client_name: "Desktop", redirect_uris: [], client_type: "public_desktop", pkce_required: true }));
      assert.equal(calls.length, before);
    } else {
      await client.listClients();
      assert.equal(calls.length, before + 1);
    }
  }
});

test("client upsert sends only the versionless contract and preserves omitted secrets", async t => {
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0"));
    const input = JSON.parse(init.body);
    return json({ client: managedClient({ client_id: input.client_id, client_name: input.client_name, redirect_uris: input.redirect_uris, client_type: input.client_type, pkce_required: input.pkce_required, client_secret_configured: input.client_type === "confidential_web" }), audit_id: "audit" });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const existing = { client_id: "web-client", client_name: "Web", redirect_uris: ["https://web.example/callback"], client_type: "confidential_web", pkce_required: false };
  await client.upsertClient(existing);
  assert.deepEqual(JSON.parse(calls.at(-1).body), existing);
  await client.upsertClient({ ...existing, client_secret: "exact-secret-\u0000" });
  assert.deepEqual(JSON.parse(calls.at(-1).body), { ...existing, client_secret: "exact-secret-\u0000" });
  assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], undefined);
});

test("client projections strip metadata and never expose returned secrets or hashes", async t => {
  const payload = { ...managedClient({ client_type: "confidential_web", pkce_required: false, client_secret_configured: true }),
    client_secret: "server-secret", client_secret_hash: "server-hash", tenant_id: "0", status: "active", version: 9, unknown: true };
  const { client } = setup(t, path => json(path === "/capabilities" ? platformCapabilities : path === "/login" ? authenticated("0") : path.startsWith("/clients?") ? page([payload]) : { client_id: "desktop-client", client: payload }));
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  assert.deepEqual((await client.listClients()).items[0], managedClient({ client_type: "confidential_web", pkce_required: false, client_secret_configured: true }));
  assert.deepEqual(await client.getClient("desktop-client"), managedClient({ client_type: "confidential_web", pkce_required: false, client_secret_configured: true }));
});

test("client responses reject mismatched IDs, filters, metadata and write results", async t => {
  let mode = "wrong-id";
  const { client } = setup(t, path => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0"));
    if (mode === "wrong-id") return json({ client_id: "desktop-client", client: managedClient({ client_id: "other-client" }) });
    if (mode === "filter-mismatch") return json(page([managedClient({ client_type: "confidential_web", pkce_required: false, client_secret_configured: true })]));
    if (mode === "bad-metadata") return json(page([{ ...managedClient(), pkce_required: "true", redirect_uris: [null] }]));
    if (mode === "missing-audit") return json({ client: managedClient() });
    return json({ client: managedClient({ client_name: "Different" }), audit_id: "audit" });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  await assert.rejects(client.getClient("desktop-client"));
  mode = "filter-mismatch"; await assert.rejects(client.listClients({ client_type: "public_desktop", pkce_required: true }));
  mode = "bad-metadata"; await assert.rejects(client.listClients());
  mode = "missing-audit"; await assert.rejects(client.upsertClient({ client_id: "desktop-client", client_name: "Desktop", redirect_uris: ["https://client.example/callback"], client_type: "public_desktop", pkce_required: true }));
  mode = "different-config"; await assert.rejects(client.upsertClient({ client_id: "desktop-client", client_name: "Desktop", redirect_uris: ["https://client.example/callback"], client_type: "public_desktop", pkce_required: true }));
});

test("client upsert validates fields locally without fetching", async t => {
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0"));
    const input = JSON.parse(init.body);
    return json({ client: { ...input, client_secret_configured: input.client_type === "confidential_web" }, audit_id: "audit" });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const valid = { client_id: "web-client", client_name: "Web", redirect_uris: ["https://web.example/callback"], client_type: "confidential_web", pkce_required: false };
  await client.upsertClient({ ...valid, client_name: "界".repeat(85) });
  for (const input of [
    { ...valid, client_id: "" }, { ...valid, client_name: "\u0000" }, { ...valid, client_name: "x".repeat(257) },
    { ...valid, client_name: "界".repeat(86) }, { ...valid, redirect_uris: [] }, { ...valid, redirect_uris: ["x".repeat(2049)] },
    { ...valid, redirect_uris: Array.from({ length: 33 }, () => "https://client.example/callback") },
    { ...valid, client_type: "public_desktop", pkce_required: false }, { ...valid, client_type: "public_desktop", client_secret: "secret" },
    { ...valid, client_secret: "" }, { ...valid, client_secret: "x".repeat(4097) }, { ...valid, client_secret: "界".repeat(1366) },
  ]) await assert.rejects(client.upsertClient(input));
  await assert.rejects(client.upsertClient({ ...valid, client_name: "Valid", redirect_uris: Array.from({ length: 9 }, (_, i) => `https://client.example/${i}${"x".repeat(1980)}`) }));
  assert.equal(calls.length, 3);
});

test("client writes do not retry and late responses after logout are rejected", async t => {
  for (const status of [409, 0]) {
    const { client, calls } = setup(t, path => {
      if (path === "/capabilities") return json(platformCapabilities);
      if (path === "/login") return json(authenticated("0"));
      if (!status) throw new Error("lost response");
      return json({}, status);
    });
    await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
    await assert.rejects(client.upsertClient({ client_id: "web-client", client_name: "Web", redirect_uris: ["https://web.example/callback"], client_type: "confidential_web", pkce_required: false }), e => e.status === status);
    assert.equal(calls.filter(c => c.path === "/clients/upsert").length, 1);
  }
  const response = deferred(); const started = deferred();
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0"));
    if (path === "/clients/upsert") { started.resolve(); return response.promise; }
    return new Response(null, { status: 204 });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const pending = assert.rejects(client.upsertClient({ client_id: "web-client", client_name: "Web", redirect_uris: ["https://web.example/callback"], client_type: "confidential_web", pkce_required: false }));
  await started.promise; await client.logout();
  response.resolve(json({ client: managedClient({ client_id: "web-client" }), audit_id: "audit" }));
  await pending; assert.equal(client.getSnapshot().session, undefined); assert.equal(calls.filter(c => c.path === "/clients/upsert").length, 1);
});

test("permission write preflight rejects protected or cross-tenant definitions", async t => {
  const { client, calls } = setup(t, path => json(path === "/capabilities" ? { ...fixed, tenancy_enabled: true, fixed_tenant_id: "tenant-a" } : authenticated("tenant-a")));
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const permission = directoryPermission({ tenant_id: "tenant-a" }), before = calls.length;
  await assert.rejects(client.createPermission("tenant-a", "f_01", { business_id: "f_01", resource_type: "idp.custom", action: "read" }, "Protected"));
  await assert.rejects(client.updatePermission("tenant-b", "f_01", permission, "new"));
  await assert.rejects(client.archivePermission("tenant-b", "f_01", permission));
  await assert.rejects(client.setPermissionEnabled("tenant-a", "f_01", { ...permission, archived: true }, false));
  await assert.rejects(client.listPermissionDirectory("tenant-b", "f_01"));
  assert.equal(calls.length, before);
});

const auditRecord = (target_domain = "tenant-a", overrides = {}) => ({
  audit_id: "audit-1", occurred_at_unix_secs: 1_700_000_000, actor_id: "admin-1",
  actor_domain: "0", actor_session_id: null, authentication_source: "management",
  target_domain, target_business_id: null, operation: "access.check", request_id: "request-1", ...overrides,
});

test("audit reads keep platform and selected tenant separate and load detail only on demand", async t => {
  const record = auditRecord();
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: true });
    if (path === "/login") return json(authenticated("0"));
    if (path.startsWith("/access/audit-events?")) return json({ items: [record], has_more: true, next_cursor: "next+/=" });
    if (path === "/access/audit-events/audit-1") return json({ ...record, change: { kind: "permission_checked", allowed: false } });
    if (path.startsWith("/platform/audit-events?")) return json({ items: [auditRecord("0")], has_more: false, next_cursor: null });
    if (path === "/platform/audit-events/audit-1") return json({ ...auditRecord("0"), change: { kind: "platform_change" } });
    throw new Error(path);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const filter = { actor_id: "admin-1", operation: "access.check", occurred_after_unix_secs: 1_699_999_999, occurred_before_unix_secs: 1_700_000_001 };
  const first = await client.listAuditEvents("tenant-a", filter, "cursor+/=");
  assert.deepEqual(first.items, [record]);
  assert.equal(first.next_cursor, "next+/=");
  const tenantCall = calls.at(-1); const url = new URL(tenantCall.path, "http://test");
  assert.equal(url.pathname, "/access/audit-events");
  assert.equal(url.searchParams.get("cursor"), "cursor+/=");
  assert.equal(url.searchParams.get("actor_id"), "admin-1");
  assert.equal(url.searchParams.get("operation"), "access.check");
  assert.equal(tenantCall.headers["X-Embedded-IdP-Business-Id"], undefined);
  await assert.rejects(client.listAuditEvents("tenant-a", { business_id: "f_01" }));
  assert.equal(new URL(calls.at(-1).path, "http://test").searchParams.get("business_id"), "f_01");
  assert.equal(calls.at(-1).headers["X-Embedded-IdP-Business-Id"], undefined);
  assert.equal(url.searchParams.get("occurred_after_unix_secs"), "1699999999");
  assert.equal(tenantCall.headers["X-Embedded-Idp-Tenant-Id"], "tenant-a");
  assert.deepEqual((await client.getAuditEvent("tenant-a", "audit-1")).change, { kind: "permission_checked", allowed: false });
  assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], "tenant-a");
  assert.deepEqual((await client.listPlatformAuditEvents()).items, [auditRecord("0")]);
  assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], undefined);
  assert.deepEqual((await client.getPlatformAuditEvent("audit-1")).change, { kind: "platform_change" });
  assert.equal(calls.at(-1).headers["X-Embedded-Idp-Tenant-Id"], undefined);
  const count = calls.length;
  await assert.rejects(client.listAuditEvents("0"));
  await assert.rejects(client.listAuditEvents("tenant-b", { actor_id: "bad id" }));
  await assert.rejects(client.listAuditEvents("tenant-a", { occurred_after_unix_secs: 10, occurred_before_unix_secs: 9 }));
  assert.equal(calls.length, count);
});

test("audit projections reject cross-domain, mismatched filters and missing detail changes", async t => {
  let response = { items: [auditRecord()], has_more: false, next_cursor: null };
  const { client } = setup(t, path => {
    if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: true, fixed_tenant_id: "tenant-a" });
    if (path === "/login") return json(authenticated("tenant-a"));
    return json(response);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  for (const row of [auditRecord("tenant-b"), auditRecord("tenant-a", { actor_id: "other" }), auditRecord("tenant-a", { occurred_at_unix_secs: -1 })]) {
    response = { items: [row], has_more: false, next_cursor: null };
    await assert.rejects(client.listAuditEvents("tenant-a", { actor_id: "admin-1" }));
  }
  response = { ...auditRecord("tenant-a", { audit_id: "different" }), change: {} };
  await assert.rejects(client.getAuditEvent("tenant-a", "audit-1"));
  response = { ...auditRecord(), change: null };
  await assert.rejects(client.getAuditEvent("tenant-a", "audit-1"));
  await assert.rejects(client.listPlatformAuditEvents());
});

test("diagnosis sends only the selected query and rejects mismatched or uncertain results", async t => {
  let response = { audit_id: "audit-1", tenant_id: "tenant-a", business_id: "f_01", subject_id: "user-1", resource_type: "report", action: "read", resource_id: "report-42", decision: "deny" };
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json({ ...fixed, tenancy_enabled: true });
    if (path === "/login") return json(authenticated("0"));
    if (response === null) throw new Error("lost response");
    return json(response);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const input = { business_id: "f_01", subject_id: "user-1", resource_type: "report", action: "read", resource_id: "report-42" };
  assert.deepEqual(await client.diagnosePermission("tenant-a", "f_01", input), response);
  const call = calls.at(-1);
  assert.equal(call.path, "/access/check");
  assert.equal(call.headers["X-Embedded-Idp-Tenant-Id"], "tenant-a");
  assert.deepEqual(JSON.parse(call.body), (({ business_id, ...body }) => body)(input));
  const count = calls.length;
  await assert.rejects(client.diagnosePermission("0", "f_01", input));
  await assert.rejects(client.diagnosePermission("tenant-a", "f_01", { ...input, resource_id: "bad id" }));
  assert.equal(calls.length, count);
  for (const bad of [{ ...response, tenant_id: "tenant-b" }, { ...response, resource_id: null }, { ...response, decision: "allowish" }, { ...response, audit_id: undefined }]) {
    response = bad;
    await assert.rejects(client.diagnosePermission("tenant-a", "f_01", input));
  }
  response = null;
  await assert.rejects(client.diagnosePermission("tenant-a", "f_01", input), e => e.message.includes("勿重复提交"));
  assert.equal(calls.filter(c => c.path === "/access/check").length, 6);
});


test("management lists preserve server time order across opaque cursor pages", async t => {
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    const cursor = new URL(path, "http://test").searchParams.get("cursor");
    return json(cursor
      ? { items: [managedClient({ client_id: "m-old" })], has_more: false, next_cursor: null }
      : { items: [managedClient({ client_id: "z-new" }), managedClient({ client_id: "a-middle" })], has_more: true, next_cursor: "v2-time-cursor+/=" });
  });
  await client.loadCapabilities();
  await client.login("admin@example.test", "synthetic-password");
  const first = await client.listClients();
  assert.deepEqual(first.items.map(row => row.client_id), ["z-new", "a-middle"]);
  const next = await client.listClients({}, first.next_cursor);
  assert.deepEqual(next.items.map(row => row.client_id), ["m-old"]);
  assert.equal(new URL(calls.at(-1).path, "http://test").searchParams.get("cursor"), first.next_cursor);
});

test("management list sort order defaults to descending, forwards cursors, and rejects invalid values locally", async t => {
  const rows = [managedClient({ client_id: "z-new" }), managedClient({ client_id: "a-old" })];
  const { client, calls } = setup(t, path => {
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    return json({ items: rows, has_more: false, next_cursor: null });
  });
  await client.loadCapabilities();
  await client.login("admin@example.test", "synthetic-password");
  assert.deepEqual((await client.listClients({}, "cursor+/=")).items.map(row => row.client_id), ["z-new", "a-old"]);
  let query = new URL(calls.at(-1).path, "http://test").searchParams;
  assert.equal(query.get("sort_order"), "desc");
  assert.equal(query.get("cursor"), "cursor+/=");
  await client.listClients({}, undefined, "asc");
  query = new URL(calls.at(-1).path, "http://test").searchParams;
  assert.equal(query.get("sort_order"), "asc");
  await client.listClients({}, undefined, "desc");
  assert.equal(new URL(calls.at(-1).path, "http://test").searchParams.get("sort_order"), "desc");
  const count = calls.length;
  await assert.rejects(client.listClients({}, undefined, "sideways"));
  assert.equal(calls.length, count);
});

const developmentConfig = { mode: "development_login", session_ttl_secs: 900, restore: false, refresh: false };
function insecureEnvironment(t) {
  const originals = new Map(["location", "navigator", "crypto", "localStorage"].map(k => [k, Object.getOwnPropertyDescriptor(globalThis, k)]));
  const random = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
  for (const [key, value] of Object.entries({ location: { origin: "http://192.168.31.159:8080" }, navigator: {}, crypto: { getRandomValues: random }, localStorage: undefined }))
    Object.defineProperty(globalThis, key, { configurable: true, value });
  t.after(() => { for (const [key, descriptor] of originals) descriptor ? Object.defineProperty(globalThis, key, descriptor) : delete globalThis[key]; });
}
function developmentClient() { return new ManagementClient("/host/idp", { mode: "development_login", browserConfig: developmentConfig }); }

test("management development mode validates trusted configuration and private HTTP", t => {
  insecureEnvironment(t);
  assert.throws(() => new ManagementClient("/host/idp", { mode: "cookie" }));
  assert.throws(() => new ManagementClient("/host/idp", { mode: "development_login" }));
  assert.throws(() => new ManagementClient("/host/idp", { mode: "cookie", browserConfig: developmentConfig }));
  assert.equal(developmentClient().supportsRestore(), false);
});

test("management private HTTP login needs no secure-context APIs and expiry never rotates", async t => {
  insecureEnvironment(t);
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith("capabilities")) return json(fixed);
    if (url.endsWith("/login")) { const value = authenticated("0", 60); delete value.tokens.refresh_token; return json(value); }
    if (url.endsWith("/session")) return json(identity());
    throw new Error("unexpected request");
  });
  const client = developmentClient();
  await assert.rejects(client.restore(), error => error.code === "browser_restore_disabled");
  assert.equal(calls.length, 0);
  await client.loadCapabilities(); await client.login("user@example.test", "password"); await client.verifySession();
  const now = Date.now(); t.mock.method(Date, "now", () => now + 60_000);
  await assert.rejects(client.verifySession(), error => error.code === "browser_session_expired");
  assert.equal(client.getSnapshot().session, undefined);
  await client.logout();
  assert.equal(calls.length, 3);
});

test("management development logout asserts identity and mismatch clears page", async t => {
  insecureEnvironment(t);
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith("capabilities")) return json(fixed);
    if (url.endsWith("/login")) { const value = authenticated(); delete value.tokens.refresh_token; return json(value); }
    return json({ code: "browser_session_changed", message: "browser session changed" }, 409);
  });
  const client = developmentClient(); await client.loadCapabilities(); await client.login("user@example.test", "password");
  await assert.rejects(client.logout(), error => error.code === "browser_session_changed");
  assert.deepEqual(JSON.parse(calls.at(-1).init.body), { expected_session: identity() });
  assert.equal(client.getSnapshot().session, undefined);
  assert.equal(client.getSnapshot().sessionChanged, true);
});

test("management development late login cannot restore cleared identity", async t => {
  insecureEnvironment(t);
  const pending = deferred();
  t.mock.method(globalThis, "fetch", async url => url.endsWith("capabilities") ? json(fixed) : pending.promise);
  const client = developmentClient(); await client.loadCapabilities();
  const login = client.login("user@example.test", "password");
  await client.logout();
  const value = authenticated(); delete value.tokens.refresh_token; pending.resolve(json(value));
  await assert.rejects(login);
  assert.equal(client.getSnapshot().session, undefined);
});

test("management development tenant selection retains trusted ticket and uses Cookie endpoint", async t => {
  insecureEnvironment(t);
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith("capabilities")) return json(choose);
    if (url.endsWith("/login")) return json(ticket);
    if (url.endsWith("/tenant-selection/complete")) { const value = authenticated("tenant-1"); delete value.tokens.refresh_token; return json(value); }
    throw new Error("unexpected request");
  });
  const client = developmentClient(); await client.loadCapabilities(); await client.login("user@example.test", "password");
  await client.selectTenant("tenant-1");
  assert.equal(client.getSnapshot().session.tenant_id, "tenant-1");
  assert.deepEqual(JSON.parse(calls.at(-1).init.body), { tenant_id: "tenant-1" });
  assert.equal(calls.at(-1).init.headers.Authorization, "TenantSelection synthetic-ticket");
  assert.equal(calls.at(-1).init.credentials, "same-origin");
});

test("navigation activity observes overlapping writes without credentials or read/auth traffic", async t => {
  const first = deferred(), second = deferred(); let writes = 0;
  const { client } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0"));
    if (init.method === "GET") return json(page([]));
    return (++writes === 1 ? first : second).promise;
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password"); await client.listClients();
  assert.deepEqual(client.getMutationSnapshot(), { pending: 0, revision: 0 });
  const input = { client_id: "desktop-client", client_name: "Desktop", redirect_uris: ["http://127.0.0.1/callback"], client_type: "public_desktop", pkce_required: true };
  const a = client.upsertClient(input), b = client.upsertClient(input);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(client.getMutationSnapshot(), { pending: 2, revision: 2 });
  first.resolve(json({ audit_id: "audit", client: managedClient(input) })); await a;
  assert.deepEqual(client.getMutationSnapshot(), { pending: 1, revision: 2 });
  second.resolve(json({ audit_id: "audit", client: managedClient(input) })); await b;
  assert.deepEqual(client.getMutationSnapshot(), { pending: 0, revision: 2 });
  assert.deepEqual(Object.keys(client.getMutationSnapshot()).sort(), ["pending", "revision"]);
  await client.listClients(); assert.deepEqual(client.getMutationSnapshot(), { pending: 0, revision: 2 });
});

test("navigation write activity settles failed and invalid responses without retrying", async t => {
  let writes = 0;
  const { client } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0"));
    writes++;
    if (writes === 1) throw new Error("lost response");
    return new Response("invalid JSON", { status: 200 });
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  const input = { client_id: "desktop-client", client_name: "Desktop", redirect_uris: ["http://127.0.0.1/callback"], client_type: "public_desktop", pkce_required: true };
  for (let count = 1; count <= 2; count++) {
    await assert.rejects(client.upsertClient(input));
    assert.deepEqual(client.getMutationSnapshot(), { pending: 0, revision: count });
    assert.equal(writes, count);
  }
});

test("navigation write activity covers a shared token refresh and sends one request after it", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const refresh = deferred();
  const refreshStarted = deferred();
  const writeStarted = deferred();
  const { client, calls } = setup(t, (path, init) => {
    if (path === "/capabilities") return json(platformCapabilities);
    if (path === "/login") return json(authenticated("0", 1));
    if (path === "/refresh") { refreshStarted.resolve(); return refresh.promise; }
    if (path === "/clients/upsert") { writeStarted.resolve(); return json({ audit_id: "audit", client: managedClient(input) }); }
    throw new Error(path);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  t.mock.timers.tick(10_000);
  const input = { client_id: "desktop-client", client_name: "Desktop", redirect_uris: ["http://127.0.0.1/callback"], client_type: "public_desktop", pkce_required: true };
  const pending = client.upsertClient(input);
  await refreshStarted.promise;
  assert.deepEqual(client.getMutationSnapshot(), { pending: 1, revision: 1 });
  refresh.resolve(json(authenticated("0", 3600, "-rotated")));
  await writeStarted.promise;
  assert.deepEqual(client.getMutationSnapshot(), { pending: 1, revision: 1 });
  await pending;
  assert.deepEqual(client.getMutationSnapshot(), { pending: 0, revision: 1 });
  assert.equal(calls.filter(call => call.path === "/refresh").length, 1);
  assert.equal(calls.filter(call => call.path === "/clients/upsert").length, 1);
});

test("cookie write activity waits for refresh and suppresses stale writes after refresh failure", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const environment = cookieEnvironment(t);
  const refresh = deferred();
  const refreshStarted = deferred();
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url, "https://host.test").pathname;
    calls.push({ path, init });
    if (path.endsWith("/auth/capabilities")) return json(platformCapabilities);
    if (path.endsWith("/admin/auth/browser/login")) {
      const value = authenticated("0", 1); delete value.tokens.refresh_token; return json(value);
    }
    if (path.endsWith("/admin/auth/browser/refresh")) { refreshStarted.resolve(); return refresh.promise; }
    if (path.endsWith("/admin/clients/upsert")) throw new Error("stale write");
    throw new Error(path);
  });
  const client = new ManagementClient("/host/idp", { mode: "cookie" });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  t.mock.timers.tick(10_000);
  const input = { client_id: "desktop-client", client_name: "Desktop", redirect_uris: ["http://127.0.0.1/callback"], client_type: "public_desktop", pkce_required: true };
  const pending = client.upsertClient(input);
  await refreshStarted.promise;
  assert.deepEqual(client.getMutationSnapshot(), { pending: 1, revision: 1 });
  refresh.resolve(new Response(null, { status: 401 }));
  await assert.rejects(pending);
  assert.deepEqual(client.getMutationSnapshot(), { pending: 0, revision: 1 });
  assert.equal(calls.filter(call => call.path.endsWith("/admin/clients/upsert")).length, 0);
});

test("cookie write activity shares one refresh across writes and settles both requests", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  cookieEnvironment(t);
  const refresh = deferred();
  const refreshStarted = deferred();
  const calls = [];
  const input = { client_id: "desktop-client", client_name: "Desktop", redirect_uris: ["http://127.0.0.1/callback"], client_type: "public_desktop", pkce_required: true };
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url, "https://host.test").pathname;
    calls.push({ path, init });
    if (path.endsWith("/auth/capabilities")) return json(platformCapabilities);
    if (path.endsWith("/admin/auth/browser/login")) {
      const value = authenticated("0", 1); delete value.tokens.refresh_token; return json(value);
    }
    if (path.endsWith("/admin/auth/browser/refresh")) { refreshStarted.resolve(); return refresh.promise; }
    if (path.endsWith("/admin/clients/upsert")) return json({ audit_id: "audit", client: managedClient(input) });
    throw new Error(path);
  });
  const client = new ManagementClient("/host/idp", { mode: "cookie" });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  t.mock.timers.tick(10_000);
  const first = client.upsertClient(input), second = client.upsertClient(input);
  await refreshStarted.promise;
  assert.deepEqual(client.getMutationSnapshot(), { pending: 2, revision: 2 });
  const refreshed = authenticated("0", 3600, "-rotated"); delete refreshed.tokens.refresh_token;
  refresh.resolve(json(refreshed));
  await Promise.all([first, second]);
  assert.deepEqual(client.getMutationSnapshot(), { pending: 0, revision: 2 });
  assert.equal(calls.filter(call => call.path.endsWith("/admin/auth/browser/refresh")).length, 1);
  assert.equal(calls.filter(call => call.path.endsWith("/admin/clients/upsert")).length, 2);
});

test("cookie logout during refresh suppresses the old write and settles activity", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  cookieEnvironment(t);
  const refresh = deferred();
  const refreshStarted = deferred();
  const calls = [];
  const input = { client_id: "desktop-client", client_name: "Desktop", redirect_uris: ["http://127.0.0.1/callback"], client_type: "public_desktop", pkce_required: true };
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url, "https://host.test").pathname;
    calls.push({ path, init });
    if (path.endsWith("/auth/capabilities")) return json(platformCapabilities);
    if (path.endsWith("/admin/auth/browser/login")) {
      const value = authenticated("0", 1); delete value.tokens.refresh_token; return json(value);
    }
    if (path.endsWith("/admin/auth/browser/refresh")) { refreshStarted.resolve(); return refresh.promise; }
    if (path.endsWith("/admin/auth/browser/logout")) return new Response(null, { status: 204 });
    if (path.endsWith("/admin/clients/upsert")) throw new Error("stale write");
    throw new Error(path);
  });
  const client = new ManagementClient("/host/idp", { mode: "cookie" });
  await client.loadCapabilities(); await client.login("admin@example.test", "synthetic-password");
  t.mock.timers.tick(10_000);
  const pending = client.upsertClient(input);
  await refreshStarted.promise;
  assert.deepEqual(client.getMutationSnapshot(), { pending: 1, revision: 1 });
  const loggedOut = client.logout();
  const refreshed = authenticated("0", 3600, "-rotated"); delete refreshed.tokens.refresh_token;
  refresh.resolve(json(refreshed));
  await loggedOut;
  await assert.rejects(pending);
  assert.deepEqual(client.getMutationSnapshot(), { pending: 0, revision: 1 });
  assert.equal(calls.filter(call => call.path.endsWith("/admin/clients/upsert")).length, 0);
});

test("management account security bridge uses fixed routes and tracks only mutations", async t => {
  const calls = [];
  const { client } = setup(t, async (path, init) => {
    calls.push({ path, init });
    if (path === "/capabilities") return json(fixed);
    if (path === "/login") return json(authenticated());
    if (path === "/security/password") return json({ completed: true });
    if (path === "/password-recovery/start") return json({ handle: "h".repeat(64), expires_at_unix_secs: 100 });
    throw new Error(path);
  });
  await client.loadCapabilities(); await client.login("admin@example.test", "password");
  const owner = client.getSnapshot().session;
  assert.equal(client.accountSecurityScope, JSON.stringify({ purpose: "management", mode: "token", base: "/host/idp" }));
  await client.requestAccountSecurity("recovery-start", { email: "user@example.test" });
  assert.equal(calls.at(-1).path, "/password-recovery/start");
  assert.equal(calls.at(-1).init.headers.Authorization, undefined);
  assert.deepEqual(client.getMutationSnapshot(), { pending: 0, revision: 0 });
  await client.requestAccountSecurity("password", { current_password: "old", new_password: "new" }, owner);
  assert.equal(calls.at(-1).path, "/security/password");
  assert.equal(calls.at(-1).init.headers.Authorization, "Bearer synthetic-access");
  assert.deepEqual(client.getMutationSnapshot(), { pending: 0, revision: 1 });
  assert.deepEqual(client.getSnapshot().session, owner);
  client.forgetAccountSecuritySession({ ...owner, session_id: "new-session" });
  assert.deepEqual(client.getSnapshot().session, owner);
  client.forgetAccountSecuritySession(owner);
  assert.equal(client.getSnapshot().session, undefined);
});

test("management development Cookie recovery remains anonymous and carries nested error code", async t => {
  insecureEnvironment(t);
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url, "http://192.168.31.159:8080").pathname.replace("/host/idp", "");
    calls.push({ path, init });
    if (path.endsWith("/capabilities")) return json(fixed);
    if (path.endsWith("/login")) { const value = authenticated(); delete value.tokens.refresh_token; return json(value); }
    if (path.endsWith("/admin/auth/browser/password-recovery/result")) return json({ completed: false });
    if (path.endsWith("/admin/auth/browser/password-recovery/start")) return json({ error: { code: "invalid_recovery" } }, 401);
    throw new Error(path);
  });
  const client = developmentClient();
  await client.loadCapabilities(); await client.login("admin@example.test", "password");
  const owner = client.getSnapshot().session;
  await client.requestAccountSecurity("recovery-result", { operation_id: "op" });
  assert.equal(calls.at(-1).init.headers.Authorization, undefined);
  assert.equal(client.getSnapshot().session, owner);
  await assert.rejects(client.requestAccountSecurity("recovery-start", { email: "x@example.test" }), error => error.code === "invalid_recovery");
  assert.equal(calls.some(call => call.path.endsWith("/refresh")), false);
  assert.deepEqual(client.getMutationSnapshot(), { pending: 0, revision: 0 });
});

test("management account security bridge rejects inherited operation names before transport", async t => {
  let calls = 0;
  t.mock.method(globalThis, "fetch", async () => { calls++; return json({}); });
  const client = new ManagementClient("/host/idp");
  for (const operation of ["constructor", "toString"]) {
    await assert.rejects(client.requestAccountSecurity(operation, {}), error => error.status === 400);
  }
  assert.equal(calls, 0);
});

for (const mode of ["token", "cookie"]) {
  test(`management ${mode} refresh deadline is fixed at half a short token lifetime`, async t => {
    t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
    if (mode === "cookie") cookieEnvironment(t);
    let refreshes = 0;
    const handler = async url => {
      if (String(url).endsWith("/capabilities")) return json(fixed);
      if (String(url).endsWith("/session")) return json(identity());
      if (String(url).endsWith("/refresh")) refreshes++;
      const value = authenticated("0", 10, `-${refreshes}`);
      if (mode === "cookie") delete value.tokens.refresh_token;
      return json(value);
    };
    t.mock.method(globalThis, "fetch", handler);
    const instance = new ManagementClient("/host/idp", { mode });
    await instance.loadCapabilities();
    await instance.login("user@example.test", "synthetic-password");
    await instance.verifySession();
    t.mock.timers.tick(4_999);
    await instance.verifySession();
    assert.equal(refreshes, 0);
    t.mock.timers.tick(1);
    await instance.verifySession();
    assert.equal(refreshes, 1);
    await instance.verifySession();
    assert.equal(refreshes, 1);
    t.mock.timers.tick(5_000);
    await instance.verifySession();
    assert.equal(refreshes, 2);
  });

  test(`management ${mode} uses a terminal access token until the session deadline`, async t => {
    t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
    if (mode === "cookie") cookieEnvironment(t);
    let refreshes = 0;
    const handler = async url => {
      if (String(url).endsWith("/capabilities")) return json(fixed);
      if (String(url).endsWith("/session")) return json(identity());
      if (String(url).endsWith("/refresh")) { refreshes++; return json({ error: "invalid_session" }, 401); }
      const value = authenticated("0", 20);
      value.session.expires_at_unix_secs = value.tokens.access_expires_at_unix_secs;
      value.tokens.refresh_expires_at_unix_secs = value.session.expires_at_unix_secs;
      if (mode === "cookie") delete value.tokens.refresh_token;
      return json(value);
    };
    t.mock.method(globalThis, "fetch", handler);
    const instance = new ManagementClient("/host/idp", { mode });
    await instance.loadCapabilities();
    await instance.login("user@example.test", "synthetic-password");
    await instance.verifySession();
    t.mock.timers.tick(10_000);
    await instance.verifySession();
    t.mock.timers.tick(9_999);
    await instance.verifySession();
    await instance.verifySession();
    assert.equal(refreshes, 0);
    t.mock.timers.tick(1);
    await assert.rejects(instance.verifySession());
    assert.equal(refreshes, 1);
    assert.equal(instance.getSnapshot().session, undefined);
  });
}
