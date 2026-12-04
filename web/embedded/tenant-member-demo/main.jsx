import React, { useState, useSyncExternalStore } from "react";
import { createRoot } from "react-dom/client";
import { ManagementClient, TenantMemberDirectory, TenantMemberActions } from "../dist/admin.js";
import "../dist/admin.css";

const client = new ManagementClient("/api");
const products = ["product-a", "product-b"]; // The disposable demo fixture's tenant IDs.

function Example() {
  const state = useSyncExternalStore(client.subscribe, client.getSnapshot, client.getSnapshot);
  const [tenant, setTenant] = useState(products[0]);
  const [error, setError] = useState("");
  const [choice, setChoice] = useState();
  const [refreshKey, setRefreshKey] = useState(0);
  async function run(action) {
    setError("");
    try { await action(); } catch { setError("管理请求未成功，请重试。"); }
  }
  const session = state.session;
  const chosen = choice && session?.tenant_id === tenant && choice.session === session?.session_id &&
    choice.tenant === tenant ? choice.account : undefined;
  return <main style={{ maxWidth: 920, margin: "20px auto", padding: "0 12px" }}>
    <h1>宿主的租户成员页</h1>
    {error && <p role="alert">{error}</p>}
    {!session && !state.selecting && <form onSubmit={event => {
      event.preventDefault();
      const values = new FormData(event.currentTarget);
      const password = String(values.get("password"));
      event.currentTarget.elements.password.value = "";
      void run(async () => { await client.loadCapabilities(); await client.login(String(values.get("email")), password); });
    }}>
      <label htmlFor="demo-email">管理邮箱</label><input id="demo-email" name="email" type="email" required />
      <label htmlFor="demo-password">管理密码</label><input id="demo-password" name="password" type="password" required />
      <button>管理登录</button>
    </form>}
    {state.selecting && products.map(id => <button key={id} onClick={() => void run(() => client.selectTenant(id))}>进入 {id}</button>)}
    {session && <button onClick={() => void run(() => client.logout())}>退出管理</button>}
    <label htmlFor="demo-target">宿主目标租户</label>
    <select id="demo-target" value={tenant} onChange={event => { setChoice(undefined); setTenant(event.target.value); }}>
      {products.map(id => <option key={id}>{id}</option>)}
    </select>
    <TenantMemberDirectory client={client} tenant={tenant} refreshKey={refreshKey} renderMemberActions={member => <>
      <button aria-label={"选择 " + member.email} onClick={() => setChoice({
        tenant, session: session?.session_id, account: member.account_id,
      })}>选中</button>
      <TenantMemberActions client={client} tenant={tenant} member={member} status roles
        onStatusChanged={() => setRefreshKey(key => key + 1)} />
    </>} />
    {chosen && <p role="status">宿主选择：{chosen}</p>}
  </main>;
}

createRoot(document.getElementById("demo")).render(<Example />);
