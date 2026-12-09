import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import ts from "typescript";

const source = await readFile(new URL("./client.ts", import.meta.url), "utf8");
const browserSource = await readFile(new URL("./browser-session.ts", import.meta.url), "utf8");
const browserModule = ts.transpileModule(browserSource, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
const { outputText } = ts.transpileModule(source.replace(/import \{[^\n]+\} from "\.\/browser-session";/, browserModule), { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } });
const { EmbeddedIdentityClient, secureRandomUuid, validateBrowserClientConfig } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString("base64")}`);
const json = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
const fixed = { tenancy_enabled: false, login_tenant_policy: "fixed", fixed_tenant_id: "0" };
const choose = { tenancy_enabled: true, login_tenant_policy: "choose_after_authentication" };
const ticket = { status: "tenant_selection_required", selection_ticket: "synthetic-ticket", expires_in: 300 };
const identity = (tenant = "0") => ({ tenant_id: tenant, account_id: "user-1", session_id: "session-1", client_id: "public-app" });
const authenticated = (tenant = "0", ttl = 3600, suffix = "") => ({
  status: "authenticated", session: identity(tenant), tokens: {
    access_token: `synthetic-access${suffix}`, refresh_token: `synthetic-refresh${suffix}`,
    access_expires_at_unix_secs: Math.floor(Date.now() / 1000) + ttl,
    refresh_expires_at_unix_secs: Math.floor(Date.now() / 1000) + 86400,
  },
});

function client(handler) {
  const calls = [];
  const instance = new EmbeddedIdentityClient("/idp", async (url, init) => {
    calls.push({ path: new URL(url, "https://host.test").pathname.replace("/idp", ""), url, ...init });
    assert.equal(init.credentials, "omit");
    assert.equal(init.cache, "no-store");
    assert.equal(init.redirect, "error");
    assert.equal(init.headers["X-Embedded-Idp-Tenant-Id"], undefined);
    return handler(calls.at(-1), calls);
  });
  return { instance, calls };
}

function cookieEnvironment(t) {
  const values = new Map();
  const listeners = new Set();
  const events = [];
  const tails = new Map();
  const storage = { getItem: key => values.get(key) ?? null, setItem: (key, value) => { values.set(key, value); events.push({ key, newValue: value }); }, removeItem: key => { values.delete(key); } };
  const oldStorage = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  const oldNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const oldWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  Object.defineProperty(globalThis, "localStorage", { configurable: true, value: storage });
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { locks: { request: async (key, _options, operation) => {
    const previous = tails.get(key) ?? Promise.resolve();
    let release;
    const current = new Promise(resolve => { release = resolve; });
    tails.set(key, current);
    await previous;
    try { return await operation(); } finally { release(); if (tails.get(key) === current) tails.delete(key); }
  } } } });
  Object.defineProperty(globalThis, "window", { configurable: true, value: { addEventListener: (_type, listener) => listeners.add(listener), removeEventListener: (_type, listener) => listeners.delete(listener) } });
  t.after(() => { for (const [key, descriptor] of [["localStorage", oldStorage], ["navigator", oldNavigator], ["window", oldWindow]]) descriptor ? Object.defineProperty(globalThis, key, descriptor) : delete globalThis[key]; });
  return { values, events, emitStorage() { while (events.length) { const event = events.shift(); listeners.forEach(listener => listener(event)); } } };
}

test("business Cookie login refuses unreadable or silently discarded coordination storage before HTTP", async t => {
  const environment = cookieEnvironment(t);
  let logins = 0;
  const transport = async url => {
    if (String(url).endsWith("/capabilities")) return json(fixed);
    logins++;
    const value = authenticated(); delete value.tokens.refresh_token; return json(value);
  };
  for (const read of [() => { throw new DOMException("Denied", "SecurityError"); }, () => null]) {
    const client = new EmbeddedIdentityClient("/idp", transport, { mode: "cookie" });
    await client.loadCapabilities();
    globalThis.localStorage.getItem = read;
    await assert.rejects(client.login("user@example.test", "synthetic-password"));
    assert.equal(logins, 0);
    assert.equal(client.getSnapshot().session, undefined);
    assert.equal(environment.values.size, 0);
  }
});

test("cookie mode restores without page refresh tokens and serializes shared session operations", async t => {
  const environment = cookieEnvironment(t);
  const calls = [];
  const handler = async (url, init) => {
    const path = new URL(url, "https://host.test").pathname.replace("/idp", "");
    calls.push({ path, init });
    if (path.startsWith("/auth/browser/")) {
      assert.equal(init.credentials, "same-origin");
      assert.equal(init.headers["X-Embedded-Idp-Browser"], "1");
    }
    if (path === "/auth/access/capabilities") return json(fixed);
    if (path === "/auth/browser/login" || path === "/auth/browser/restore" || path === "/auth/browser/refresh") {
      const value = authenticated("0", 3600, "-cookie");
      delete value.tokens.refresh_token;
      return json(value);
    }
    if (path === "/auth/browser/logout") return new Response(null, { status: 204 });
    if (path === "/auth/session") return json(identity());
    throw new Error(path);
  };
  const first = new EmbeddedIdentityClient("/idp", handler, { mode: "cookie" });
  const second = new EmbeddedIdentityClient("/idp", handler, { mode: "cookie" });
  await first.loadCapabilities();
  await first.login("user@example.test", "password");
  assert.equal(first.getSnapshot().session.tenant_id, "0");
  assert.equal(first.getSnapshot().loginName, "user@example.test");
  assert.ok([...environment.values.values()].every(value => !value.includes("user@example.test")));
  assert.equal(JSON.stringify(first.getSnapshot()).includes("refresh"), false);
  await second.loadCapabilities();
  await second.restore();
  assert.equal(second.getSnapshot().session.session_id, "session-1");
  assert.equal(second.getSnapshot().loginName, undefined);
  await Promise.all([first.accessToken(), second.accessToken()]);
  assert.equal(calls.filter(call => call.path === "/auth/browser/refresh").length, 0);
  await second.logout();
  assert.equal(second.getSnapshot().session, undefined);
});

test("business queued refresh rechecks storage and recovers after a preflight failure", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  cookieEnvironment(t);
  let refreshes = 0;
  const client = new EmbeddedIdentityClient("/idp", async url => {
    if (String(url).endsWith("/capabilities")) return json(fixed);
    if (String(url).endsWith("/refresh")) refreshes++;
    const value = authenticated("0", refreshes ? 3600 : 10); delete value.tokens.refresh_token; return json(value);
  }, { mode: "cookie" });
  await client.loadCapabilities(); await client.login("user@example.test", "synthetic-password");
  t.mock.timers.tick(10_000);
  let signalQueued, releaseQueue;
  const queued = new Promise(resolve => { signalQueued = resolve; });
  const gate = new Promise(resolve => { releaseQueue = resolve; });
  const request = navigator.locks.request;
  t.mock.method(navigator.locks, "request", async (...args) => { signalQueued(); await gate; return request(...args); });
  const pending = client.accessToken();
  await queued;
  const read = localStorage.getItem;
  localStorage.getItem = () => { throw new DOMException("Denied while queued", "SecurityError"); };
  releaseQueue();
  await assert.rejects(pending, /Denied while queued/);
  assert.equal(refreshes, 0);
  localStorage.getItem = read;
  assert.equal(await client.accessToken(), "synthetic-access");
  assert.equal(refreshes, 1);
});

test("expired Cookie access tokens refresh under one shared Web Lock", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  cookieEnvironment(t);
  let active = 0, maximum = 0, refreshCalls = 0, releaseRefresh, signalRefresh;
  const refreshGate = new Promise(resolve => { releaseRefresh = resolve; });
  const refreshStarted = new Promise(resolve => { signalRefresh = resolve; });
  const handler = async (url, init) => {
    const path = new URL(url, "https://host.test").pathname.replace("/idp", "");
    if (path === "/auth/access/capabilities") return json(fixed);
    if (path === "/auth/browser/login" || path === "/auth/browser/restore") { const value = authenticated("0", 1); delete value.tokens.refresh_token; return json(value); }
    if (path === "/auth/browser/refresh") {
      refreshCalls++; active++; maximum = Math.max(maximum, active);
      if (refreshCalls === 1) signalRefresh(); await refreshGate;
      active--; const value = authenticated("0", 3600, `-${refreshCalls}`); delete value.tokens.refresh_token; return json(value);
    }
    if (path === "/auth/session") return json(identity());
    throw new Error(path);
  };
  const first = new EmbeddedIdentityClient("/idp", handler, { mode: "cookie" });
  const second = new EmbeddedIdentityClient("/idp/.", handler, { mode: "cookie" });
  await first.loadCapabilities(); await second.loadCapabilities(); await first.login("user@example.test", "password"); await second.restore();
  t.mock.timers.tick(10_000);
  const pending = Promise.all([first.accessToken(), second.accessToken()]); await refreshStarted; releaseRefresh(); await pending;
  assert.equal(maximum, 1);
  assert.equal(refreshCalls, 2);
});

test("same-client restore is single-flight and sends expected identity when a session already exists", async t => {
  cookieEnvironment(t);
  let resolveRestore, restoreCalls = 0;
  const restoreGate = new Promise(resolve => { resolveRestore = resolve; });
  const calls = [];
  const handler = async (url, init) => {
    const path = new URL(url, "https://host.test").pathname.replace("/idp", ""); calls.push({ path, init });
    if (path === "/auth/access/capabilities") return json(fixed);
    if (path === "/auth/browser/login") { const value = authenticated("0", 3600, "-login"); delete value.tokens.refresh_token; return json(value); }
    if (path === "/auth/browser/restore") { restoreCalls++; await restoreGate; const value = authenticated("0", 3600, "-restore"); delete value.tokens.refresh_token; return json(value); }
    throw new Error(path);
  };
  const client = new EmbeddedIdentityClient("/idp", handler, { mode: "cookie" }); await client.loadCapabilities();
  await client.login("user@example.test", "password");
  const first = client.restore(); const second = client.restore();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(restoreCalls, 1); assert.deepEqual(JSON.parse(calls.at(-1).init.body).expected_session, identity());
  resolveRestore(); await Promise.all([first, second]); assert.equal(restoreCalls, 1);
});

test("stale 409 does not block a replacement Cookie login", async t => {
  cookieEnvironment(t);
  let restoreCalls = 0;
  const handler = async (url, init) => {
    const path = new URL(url, "https://host.test").pathname.replace("/idp", "");
    if (path === "/auth/access/capabilities") return json(fixed);
    if (path === "/auth/browser/login") { const value = authenticated("0", 3600, "-new"); delete value.tokens.refresh_token; return json(value); }
    if (path === "/auth/browser/restore") { restoreCalls++; return json({ code: "browser_session_changed", message: "browser session changed" }, 409); }
    throw new Error(path);
  };
  const client = new EmbeddedIdentityClient("/idp", handler, { mode: "cookie" }); await client.loadCapabilities();
  await client.login("user@example.test", "password"); await assert.rejects(client.restore(), error => error.status === 409);
  await client.login("user@example.test", "password"); assert.equal(client.getSnapshot().session.tenant_id, "0");
  assert.equal(restoreCalls, 1);
});

test("same-document clients detect marker replacement even when storage events are missed", async t => {
  cookieEnvironment(t);
  const response = tenant => { const value = authenticated(tenant, 3600, `-${tenant}`); delete value.tokens.refresh_token; return json(value); };
  const handler = async (url, init) => {
    const path = new URL(url, "https://host.test").pathname.replace("/idp", "");
    if (path === "/auth/access/capabilities") return json(fixed);
    if (path === "/auth/browser/login" || path === "/auth/browser/restore") return response("0");
    if (path === "/auth/session") return json(identity());
    throw new Error(path);
  };
  const first = new EmbeddedIdentityClient("/idp", handler, { mode: "cookie" }); const second = new EmbeddedIdentityClient("/idp", handler, { mode: "cookie" });
  await first.loadCapabilities(); await second.loadCapabilities(); await first.login("user@example.test", "password"); await second.restore();
  await first.login("user@example.test", "password");
  await assert.rejects(second.accessToken()); assert.equal(second.getSnapshot().session, undefined);
});

test("cookie coordination rejects stale tenant refreshes, keeps delayed events from clearing newer restore, and requires login after uncertain restore", async t => {
  const environment = cookieEnvironment(t);
  let restoreFailure = false;
  let tenant = "tenant-a";
  const handler = async (url, init) => {
    const path = new URL(url, "https://host.test").pathname.replace("/idp", "");
    if (path === "/auth/access/capabilities") return json(choose);
    if (path === "/auth/browser/login") return json(ticket);
    if (path === "/auth/browser/tenant-selection/complete") return json({ ...authenticated(tenant, 3600, `-${tenant}`), tokens: { access_token: `access-${tenant}`, access_expires_at_unix_secs: Math.floor(Date.now() / 1000) + 10, refresh_expires_at_unix_secs: Math.floor(Date.now() / 1000) + 86400 } });
    if (path === "/auth/browser/restore") {
      if (restoreFailure) throw new Error("network");
      const value = authenticated(tenant, 3600, `-${tenant}`); delete value.tokens.refresh_token; return json(value);
    }
    if (path === "/auth/browser/refresh") {
      const value = authenticated(tenant, 3600, `-${tenant}`); delete value.tokens.refresh_token; return json(value);
    }
    throw new Error(path);
  };
  const first = new EmbeddedIdentityClient("/idp", handler, { mode: "cookie" });
  const second = new EmbeddedIdentityClient("/idp", handler, { mode: "cookie" });
  await first.loadCapabilities(); await second.loadCapabilities();
  await first.login("user@example.test", "password");
  // A stale event from the first login must not clear the newer restored identity.
  await second.restore();
  environment.emitStorage();
  assert.equal(second.getSnapshot().session.tenant_id, "tenant-a");
  restoreFailure = true;
  await assert.rejects(first.restore());
  await assert.rejects(first.restore());
  assert.equal(first.getSnapshot().session, undefined);
  restoreFailure = false;
  tenant = "tenant-b";
  await first.login("user@example.test", "password");
  assert.equal(first.getSnapshot().session, undefined);
});

test("cookie logout clears local identity before an in-flight refresh completes", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  cookieEnvironment(t);
  let resolveRefresh;
  const refresh = new Promise(resolve => { resolveRefresh = resolve; });
  let refreshStarted;
  const started = new Promise(resolve => { refreshStarted = resolve; });
  const handler = async (url, init) => {
    const path = new URL(url, "https://host.test").pathname.replace("/idp", "");
    if (path === "/auth/access/capabilities") return json(fixed);
    if (path === "/auth/browser/login" || path === "/auth/browser/restore") { const value = authenticated("0", 10); delete value.tokens.refresh_token; return json(value); }
    if (path === "/auth/browser/refresh") { refreshStarted(); return refresh; }
    if (path === "/auth/browser/logout") return new Response(null, { status: 204 });
    throw new Error(path);
  };
  const client = new EmbeddedIdentityClient("/idp", handler, { mode: "cookie" });
  await client.loadCapabilities(); await client.login("user@example.test", "password");
  t.mock.timers.tick(10_000);
  const pending = client.accessToken(); await started;
  const logout = client.logout();
  assert.equal(client.getSnapshot().session, undefined);
  resolveRefresh(json({ ...authenticated("0", 3600), tokens: { access_token: "late", access_expires_at_unix_secs: Math.floor(Date.now() / 1000) + 3600, refresh_expires_at_unix_secs: Math.floor(Date.now() / 1000) + 86400 } }));
  await assert.rejects(pending); await logout;
});

test("disabled and fixed login use public routes and keep tokens out of snapshots", async () => {
  for (const capabilities of [fixed, { tenancy_enabled: true, login_tenant_policy: "fixed", fixed_tenant_id: "tenant-a" }]) {
    const { instance, calls } = client(call => json(call.path === "/auth/access/capabilities" ? capabilities : authenticated(capabilities.fixed_tenant_id)));
    await instance.loadCapabilities();
    await instance.login("user@example.test", "synthetic-password");
    assert.equal(instance.getSnapshot().session.tenant_id, capabilities.fixed_tenant_id);
    assert.equal(JSON.stringify(instance.getSnapshot()).includes("synthetic-access"), false);
    assert.equal(calls[1].path, "/auth/login");
    assert.deepEqual(JSON.parse(calls[1].body), { email: "user@example.test", password: "synthetic-password" });
    assert.equal(calls[1].headers.Authorization, undefined);
    await assert.rejects(instance.beginSwitch());
  }
});

test("choose login pages using ticket, enters selected tenant, then switches without changing subject", async () => {
  const { instance, calls } = client(call => {
    if (call.path === "/auth/access/capabilities") return json(choose);
    if (call.path === "/auth/login" || call.path === "/auth/me/tenant-selection") return json(ticket);
    if (call.path === "/auth/tenant-selection/tenants") return json({ tenants: [
      { tenant_id: "tenant-a", name: "A", status: "active", membership_status: "active" },
      { tenant_id: "tenant-b", name: "B", status: "suspended", membership_status: "active" },
    ], has_more: true, next_cursor: "next+/=" });
    if (call.path === "/auth/tenant-selection/complete") return json(authenticated(JSON.parse(call.body).tenant_id));
    if (call.path === "/auth/session") return json(identity("tenant-a"));
    throw new Error(call.path);
  });
  await instance.loadCapabilities();
  await instance.login("user@example.test", "password");
  assert.equal(instance.getSnapshot().session, undefined);
  const page = await instance.listTenants();
  assert.equal(page.tenants.length, 2);
  await instance.listTenants(page.next_cursor);
  assert.equal(calls[2].headers.Authorization, "TenantSelection synthetic-ticket");
  assert.ok(String(calls[3].url).includes("cursor=next%2B%2F%3D"));
  await instance.selectTenant("tenant-a");
  assert.equal(instance.getSnapshot().loginName, "user@example.test");
  assert.equal(instance.getSnapshot().session.tenant_id, "tenant-a");
  await instance.verifySession();
  await instance.beginSwitch();
  assert.equal(calls.at(-1).headers.Authorization, "Bearer synthetic-access");
  instance.cancelSelection();
  assert.equal(instance.getSnapshot().session.tenant_id, "tenant-a");
  assert.equal(instance.getSnapshot().selecting, false);
});

test("my roles use the business session and reject another tenant's roles", async () => {
  let wrongTenant = false;
  const { instance, calls } = client(call => {
    if (call.path === "/auth/access/capabilities") return json(fixed);
    if (call.path === "/auth/login") return json(authenticated());
    if (call.path === "/auth/me/roles") return json({ items: [{ tenant_id: wrongTenant ? "other" : "0", business_id: "f_01", role_id: "role-1",
      key: "reader", name: "Reader", status: "active", kind: "business" }], has_more: false, next_cursor: null });
    throw new Error(call.path);
  });
  await instance.loadCapabilities();
  await instance.login("user@example.test", "password");
  assert.equal((await instance.listMyRoles("f_01")).items[0].key, "reader");
  assert.equal(calls.at(-1).headers.Authorization, "Bearer synthetic-access");
  assert.equal(calls.at(-1).path, "/auth/me/roles");
  assert.ok(String(calls.at(-1).url).includes("business_id=f_01"));
  wrongTenant = true;
  await assert.rejects(instance.listMyRoles("f_01"));
});

test("one refresh serves concurrent checks and an uncertain refresh clears local credentials", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  let resolveRefresh;
  const pending = new Promise(resolve => { resolveRefresh = resolve; });
  const { instance, calls } = client(call => {
    if (call.path === "/auth/access/capabilities") return json(fixed);
    if (call.path === "/auth/login") return json(authenticated("0", 10));
    if (call.path === "/auth/refresh") return pending;
    if (call.path === "/auth/session") return json(identity());
    throw new Error(call.path);
  });
  await instance.loadCapabilities();
  await instance.login("user@example.test", "password");
  t.mock.timers.tick(10_000);
  const checks = [instance.verifySession(), instance.verifySession()];
  resolveRefresh(json(authenticated("0", 3600, "-new")));
  await Promise.all(checks);
  assert.equal(calls.filter(call => call.path === "/auth/refresh").length, 1);
  assert.ok(calls.filter(call => call.path === "/auth/session").every(call => call.headers.Authorization === "Bearer synthetic-access-new"));
  assert.equal(await instance.accessToken(), "synthetic-access-new");

  const bad = client(call => {
    if (call.path === "/auth/access/capabilities") return json(fixed);
    if (call.path === "/auth/login") return json(authenticated("0", 10));
    throw new Error("lost refresh response");
  });
  await bad.instance.loadCapabilities();
  await bad.instance.login("user@example.test", "password");
  t.mock.timers.tick(10_000);
  await assert.rejects(bad.instance.verifySession());
  assert.equal(bad.instance.getSnapshot().session, undefined);
  assert.equal(bad.calls.filter(call => call.path === "/auth/refresh").length, 1);
});

test("logout prevents a pending refresh from returning an access token", async t => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  let resolveRefresh;
  const pending = new Promise(resolve => { resolveRefresh = resolve; });
  const { instance } = client(call => {
    if (call.path === "/auth/access/capabilities") return json(fixed);
    if (call.path === "/auth/login") return json(authenticated("0", 10));
    if (call.path === "/auth/refresh") return pending;
    if (call.path === "/auth/logout") return new Response(null, { status: 200 });
    throw new Error(call.path);
  });
  await instance.loadCapabilities();
  await instance.login("user@example.test", "password");
  t.mock.timers.tick(10_000);
  const token = instance.accessToken();
  await instance.logout();
  resolveRefresh(json(authenticated("0", 3600, "-new")));
  await assert.rejects(token);
  assert.equal(instance.getSnapshot().session, undefined);
});

test("logout clears local state before sending the refresh-token form", async () => {
  const { instance, calls } = client(call => {
    if (call.path === "/auth/access/capabilities") return json(fixed);
    if (call.path === "/auth/login") return json(authenticated());
    if (call.path === "/auth/logout") {
      assert.equal(instance.getSnapshot().session, undefined);
      assert.equal(instance.getSnapshot().loginName, undefined);
      return new Response(null, { status: 200 });
    }
    throw new Error(call.path);
  });
  await instance.loadCapabilities();
  await instance.login("user@example.test", "password");
  await instance.logout();
  assert.equal(calls.at(-1).headers["Content-Type"], "application/x-www-form-urlencoded");
  assert.deepEqual(Object.fromEntries(new URLSearchParams(calls.at(-1).body)), { refresh_token: "synthetic-refresh", client_id: "public-app" });
  assert.equal(calls.at(-1).headers.Authorization, undefined);
});

test("invalid tenant or cross-domain session response is rejected", async () => {
  const { instance } = client(call => {
    if (call.path === "/auth/access/capabilities") return json(choose);
    if (call.path === "/auth/login") return json(ticket);
    if (call.path === "/auth/tenant-selection/complete") return json(authenticated("tenant-b"));
    throw new Error(call.path);
  });
  await instance.loadCapabilities();
  await instance.login("user@example.test", "password");
  await assert.rejects(instance.selectTenant("0"));
  await assert.rejects(instance.selectTenant("tenant-a"));
  assert.equal(instance.getSnapshot().session, undefined);
});

test("Cookie mode rejects cross-origin endpoints and leaked refresh credentials", async t => {
  cookieEnvironment(t);
  assert.throws(() => new EmbeddedIdentityClient("https://other.example/idp", undefined, { mode: "cookie" }), /同源/);
  const client = new EmbeddedIdentityClient("/idp", async url => json(url.endsWith("capabilities") ? fixed : authenticated()), { mode: "cookie" });
  await client.loadCapabilities();
  await assert.rejects(client.login("user@example.test", "password"));
  assert.equal(client.getSnapshot().session, undefined);
});

const developmentConfig = { mode: "development_login", session_ttl_secs: 900, restore: false, refresh: false };
function insecureEnvironment(t) {
  const originals = new Map(["location", "navigator", "crypto", "localStorage"].map(k => [k, Object.getOwnPropertyDescriptor(globalThis, k)]));
  const random = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
  for (const [key, value] of Object.entries({ location: { origin: "http://192.168.31.159:8080" }, navigator: {}, crypto: { getRandomValues: random }, localStorage: undefined }))
    Object.defineProperty(globalThis, key, { configurable: true, value });
  t.after(() => { for (const [key, descriptor] of originals) descriptor ? Object.defineProperty(globalThis, key, descriptor) : delete globalThis[key]; });
}
function developmentClient(handler) {
  return new EmbeddedIdentityClient("/idp", handler, { mode: "development_login", browserConfig: developmentConfig });
}

test("private HTTP requires explicit trusted descriptor; canonical address and mode validation fail closed", t => {
  insecureEnvironment(t);
  assert.throws(() => new EmbeddedIdentityClient("/idp", undefined, { mode: "cookie" }));
  assert.throws(() => new EmbeddedIdentityClient("/idp", undefined, { mode: "development_login" }));
  assert.throws(() => new EmbeddedIdentityClient("/idp", undefined, { mode: "cookie", browserConfig: developmentConfig }));
  for (const config of [{ ...developmentConfig, refresh: true }, { ...developmentConfig, session_ttl_secs: 59 }, { ...developmentConfig, session_ttl_secs: 3601 }]) assert.throws(() => validateBrowserClientConfig(config));
  const options = { mode: "development_login", browserConfig: developmentConfig };
  for (const origin of ["http://8.8.8.8", "http://host.local", "http://169.254.0.1", "http://192.168.031.159:8080", "http://0xc0a81f9f:8080"]) assert.throws(() => new EmbeddedIdentityClient(origin, undefined, options));
  assert.equal(new EmbeddedIdentityClient("http://192.168.31.159:8080/idp", undefined, options).isDevelopmentMode(), true);
  for (let n = 0; n < 50; n++) assert.match(secureRandomUuid(), /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
});

test("development login without locks or randomUUID expires locally and never restores or refreshes", async t => {
  insecureEnvironment(t);
  const calls = [];
  const client = developmentClient(async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith("capabilities")) return json(fixed);
    if (url.endsWith("/login")) { const value = authenticated("0", 60); delete value.tokens.refresh_token; return json(value); }
    if (url.endsWith("/session")) return json(identity());
    throw new Error("unexpected request");
  });
  assert.equal(client.supportsRestore(), false);
  await assert.rejects(client.restore(), error => error.code === "browser_restore_disabled");
  assert.equal(calls.length, 0);
  await client.loadCapabilities(); await client.login("user@example.test", "password");
  assert.equal(calls.at(-1).init.credentials, "same-origin");
  assert.equal(await client.accessToken(), "synthetic-access");
  const now = Date.now(); t.mock.method(Date, "now", () => now + 60_000);
  await assert.rejects(client.accessToken(), error => error.code === "browser_session_expired");
  assert.equal(client.getSnapshot().session, undefined);
  assert.equal(calls.filter(c => /restore|refresh/.test(c.url)).length, 0);
  await client.logout();
  assert.equal(calls.length, 2);
});

test("development logout sends exact identity and cannot adopt another tab's account", async t => {
  insecureEnvironment(t);
  const calls = [];
  const client = developmentClient(async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith("capabilities")) return json(fixed);
    if (url.endsWith("/login")) { const value = authenticated(); delete value.tokens.refresh_token; return json(value); }
    if (url.endsWith("/logout")) return json({ code: "browser_session_changed", message: "browser session changed" }, 409);
    throw new Error("unexpected request");
  });
  await client.loadCapabilities(); await client.login("user@example.test", "password");
  await assert.rejects(client.logout(), error => error.code === "browser_session_changed");
  assert.deepEqual(JSON.parse(calls.at(-1).init.body), { expected_session: identity() });
  assert.equal(client.getSnapshot().session, undefined);
  assert.equal(client.getSnapshot().sessionChanged, true);
});

test("development late login cannot replace a newer explicit login", async t => {
  insecureEnvironment(t);
  let resolveOld;
  const old = new Promise(resolve => { resolveOld = resolve; });
  const client = developmentClient(async (url, init) => {
    if (url.endsWith("capabilities")) return json(fixed);
    if (JSON.parse(init.body).email === "old@example.test") return old;
    const value = authenticated("0", 3600, "-new"); delete value.tokens.refresh_token; return json(value);
  });
  await client.loadCapabilities();
  const pending = client.login("old@example.test", "password");
  await client.login("new@example.test", "password");
  const value = authenticated("0", 3600, "-old"); delete value.tokens.refresh_token; resolveOld(json(value));
  await assert.rejects(pending);
  assert.equal(await client.accessToken(), "synthetic-access-new");
});

test("development tenant selection completes through Cookie endpoint without Web Locks", async t => {
  insecureEnvironment(t);
  const calls = [];
  const client = developmentClient(async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith("capabilities")) return json(choose);
    if (url.endsWith("/login")) return json(ticket);
    if (url.endsWith("/tenant-selection/complete")) { const value = authenticated("tenant-1"); delete value.tokens.refresh_token; return json(value); }
    throw new Error("unexpected request");
  });
  await client.loadCapabilities(); await client.login("user@example.test", "password");
  assert.equal(client.getSnapshot().selecting, true);
  await client.selectTenant("tenant-1");
  assert.equal(client.getSnapshot().session.tenant_id, "tenant-1");
  assert.deepEqual(JSON.parse(calls.at(-1).init.body), { tenant_id: "tenant-1" });
  assert.equal(calls.at(-1).init.headers.Authorization, "TenantSelection synthetic-ticket");
  assert.equal(calls.at(-1).init.credentials, "same-origin");
});

test("account security token bridge uses fixed routes and preserves anonymous requests", async t => {
  const calls = [];
  const client = new EmbeddedIdentityClient("/idp", async (url, init) => {
    const path = new URL(url, "https://host.test").pathname.replace("/idp", "");
    calls.push({ path, init });
    if (path === "/auth/access/capabilities") return json(fixed);
    if (path === "/auth/login") return json(authenticated());
    if (path === "/auth/security/sessions/revoke") return json({ completed: true });
    if (path === "/auth/password-recovery/result") return json({ completed: false });
    throw new Error(path);
  });
  await client.loadCapabilities(); await client.login("user@example.test", "password");
  const owner = client.getSnapshot().session;
  assert.equal(client.accountSecurityScope, JSON.stringify({ purpose: "business", mode: "token", base: "/idp" }));
  await client.requestAccountSecurity("recovery-result", { operation_id: "op" });
  assert.equal(calls.at(-1).init.headers.Authorization, undefined);
  assert.equal(client.getSnapshot().session, owner);
  await client.requestAccountSecurity("revoke", { target_tenant_id: owner.tenant_id, target_session_id: owner.session_id }, owner);
  assert.equal(calls.at(-1).path, "/auth/security/sessions/revoke");
  assert.equal(calls.at(-1).init.headers.Authorization, "Bearer synthetic-access");
  assert.deepEqual(client.getSnapshot().session, owner);
  client.forgetAccountSecuritySession({ ...owner, session_id: "new-session" });
  assert.deepEqual(client.getSnapshot().session, owner);
  client.forgetAccountSecuritySession(owner);
  assert.equal(client.getSnapshot().session, undefined);
});

test("account security development Cookie bridge does not refresh and binds trusted expected identity", async t => {
  insecureEnvironment(t);
  const calls = [];
  const client = developmentClient(async (url, init) => {
    const path = new URL(url, "http://192.168.31.159:8080").pathname.replace("/idp", "");
    calls.push({ path, init });
    if (path.endsWith("/capabilities")) return json(fixed);
    if (path.endsWith("/login")) { const value = authenticated(); delete value.tokens.refresh_token; return json(value); }
    if (path.endsWith("/auth/browser/security/sessions")) return json({ items: [], next_cursor: null });
    throw new Error(path);
  });
  await client.loadCapabilities(); await client.login("user@example.test", "password");
  const owner = client.getSnapshot().session;
  await client.requestAccountSecurity("sessions", { expected: { session_id: "attacker" }, limit: 50 }, owner);
  assert.equal(calls.at(-1).path, "/auth/browser/security/sessions");
  assert.equal(calls.at(-1).init.credentials, "same-origin");
  assert.deepEqual(JSON.parse(calls.at(-1).init.body), { expected: owner, limit: 50 });
  assert.equal(calls.some(call => call.path.endsWith("/refresh")), false);
});

test("ordinary account errors retain fixed text while exposing nested stable codes", async () => {
  const client = new EmbeddedIdentityClient("/idp", async url => {
    if (url.endsWith("/capabilities")) return json(fixed);
    if (url.endsWith("/login")) return json(authenticated());
    return json({ error: { code: "invalid_credentials", message: "secret backend detail" } }, 401);
  });
  await client.loadCapabilities(); await client.login("user@example.test", "password");
  const owner = client.getSnapshot().session;
  await assert.rejects(client.requestAccountSecurity("password", { current_password: "wrong", new_password: "next" }, owner), error => {
    assert.equal(error.code, "invalid_credentials");
    assert.equal(error.message, "凭证无效或已过期，请重新登录。");
    assert.equal(error.message.includes("secret backend detail"), false);
    return true;
  });
  assert.equal(client.getSnapshot().session, owner);
});

test("account security bridge rejects inherited operation names before transport", async () => {
  let calls = 0;
  const client = new EmbeddedIdentityClient("/idp", async () => { calls++; return json({}); });
  for (const operation of ["constructor", "toString"]) {
    await assert.rejects(client.requestAccountSecurity(operation, {}), error => error.status === 400);
  }
  assert.equal(calls, 0);
});

for (const mode of ["token", "cookie"]) {
  test(`embedded ${mode} refresh deadline is fixed at half a short token lifetime`, async t => {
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
    const instance = new EmbeddedIdentityClient("/idp", handler, { mode });
    await instance.loadCapabilities();
    await instance.login("user@example.test", "synthetic-password");
    await instance.accessToken();
    t.mock.timers.tick(4_999);
    await instance.accessToken();
    assert.equal(refreshes, 0);
    t.mock.timers.tick(1);
    await instance.accessToken();
    assert.equal(refreshes, 1);
    await instance.accessToken();
    assert.equal(refreshes, 1);
    t.mock.timers.tick(5_000);
    await instance.accessToken();
    assert.equal(refreshes, 2);
  });

  test(`embedded ${mode} uses a terminal access token until the session deadline`, async t => {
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
    const instance = new EmbeddedIdentityClient("/idp", handler, { mode });
    await instance.loadCapabilities();
    await instance.login("user@example.test", "synthetic-password");
    await instance.accessToken();
    t.mock.timers.tick(10_000);
    await instance.accessToken();
    t.mock.timers.tick(9_999);
    await instance.accessToken();
    await instance.accessToken();
    assert.equal(refreshes, 0);
    t.mock.timers.tick(1);
    await assert.rejects(instance.accessToken());
    assert.equal(refreshes, 1);
    assert.equal(instance.getSnapshot().session, undefined);
  });
}
