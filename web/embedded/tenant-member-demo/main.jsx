import React, { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { Button, ConfigProvider, Dropdown, Select } from "antd";
import { createRoot } from "react-dom/client";
import { ManagementClient, TenantMemberDirectory, TenantMemberActions } from "@embedded-idp/react/admin";
import "@embedded-idp/react/admin/style.css";

const cookieDemo = location.hostname === "127.0.0.1" && new URLSearchParams(location.search).get("cookies") === "1";
const client = new ManagementClient("/api", { mode: cookieDemo ? "cookie" : "token" });
const products = ["product-a", "product-b"]; // The disposable demo fixture's tenant IDs.

function MemberDetail({ tenant, accountId }) {
  const [detail, setDetail] = useState();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let active = true;
    client.getMember(tenant, accountId).then(value => {
      if (active) setDetail(value);
    }).catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
  }, [tenant, accountId]);
  return <section aria-label="宿主成员详情">
    {detail ? <p>宿主详情：{detail.email}</p> : failed ? <p>读取成员详情失败。</p> : <p role="status">正在读取宿主成员详情…</p>}
  </section>;
}

function Example() {
  const state = useSyncExternalStore(client.subscribe, client.getSnapshot, client.getSnapshot);
  const [tenant, setTenant] = useState(products[0]);
  const [error, setError] = useState("");
  const [choice, setChoice] = useState();
  const [detail, setDetail] = useState();
  const [restoring, setRestoring] = useState(cookieDemo);
  const initial = useRef(false);
  useEffect(() => {
    if (!cookieDemo || initial.current) return;
    initial.current = true;
    void client.loadCapabilities().then(() => client.restore()).catch(error => {
      if (error?.status !== 401) setError("无法恢复管理会话。");
    }).finally(() => setRestoring(false));
  }, []);
  const [refreshKey, setRefreshKey] = useState(0);
  async function run(action) {
    setError("");
    try { await action(); } catch { setError("管理请求未成功，请重试。"); }
  }
  const session = state.session;
  useEffect(() => {
    if (session && !state.selecting) void run(() => client.verifySession());
  }, [session?.session_id, state.selecting]);
  const chosen = choice && session?.tenant_id === tenant && choice.session === session?.session_id &&
    choice.tenant === tenant ? choice.account : undefined;
  const activeDetail = detail && !state.selecting && !state.sessionChanged && session?.tenant_id === tenant &&
    detail.session === session?.session_id && detail.tenant === tenant ? detail.account : undefined;
  return <main style={{ maxWidth: 920, margin: "20px auto", padding: "0 12px" }}>
    <header style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 }}>
      <h1>租户成员</h1>
      {session && <Dropdown trigger={["click"]} menu={{items: [{key: "logout", label: "退出管理"}],
        onClick: () => {setChoice(undefined); setDetail(undefined); void run(() => client.logout());}}}>
        <Button aria-haspopup="menu" aria-label={`账号菜单，${state.accountName || "我的账号"}`}>{state.accountName || "我的账号"} <span aria-hidden="true">▾</span></Button>
      </Dropdown>}
    </header>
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
      <button disabled={restoring}>管理登录</button>
    </form>}
    {state.selecting && products.map(id => <button key={id} onClick={() => void run(() => client.selectTenant(id))}>进入 {id}</button>)}
    <div style={{ position: "sticky", top: 0, zIndex: 2000 }}>
      <label htmlFor="demo-target">宿主目标租户</label>
      <Select id="demo-target" virtual={false} value={tenant} options={products.map(value => ({value, label: value}))}
        getPopupContainer={trigger => trigger.parentElement}
        onChange={value => {setChoice(undefined); setDetail(undefined); setTenant(value);}} />
    </div>
    <TenantMemberDirectory client={client} tenant={tenant} refreshKey={refreshKey} renderMemberActions={member => <>
      <button aria-label={"选择 " + member.email} onClick={() => setChoice({
        tenant, session: session?.session_id, account: member.account_id,
      })}>选中</button>
      <button aria-label={"宿主详情 " + member.email} onClick={() => setDetail({
        tenant, session: session?.session_id, account: member.account_id,
      })}>查看宿主详情</button>
      <TenantMemberActions client={client} tenant={tenant} member={member} status roles
        onStatusChanged={() => setRefreshKey(key => key + 1)} />
    </>} />
    {chosen && <p role="status">宿主选择：{chosen}</p>}
    {activeDetail && <MemberDetail key={JSON.stringify([tenant, session.session_id, activeDetail])}
      tenant={tenant} accountId={activeDetail} />}
  </main>;
}

createRoot(document.getElementById("demo")).render(<ConfigProvider theme={{token: {colorPrimary: "#405b83", colorText: "#23344d", colorPrimaryBg: "#e8edf5"}}}><Example /></ConfigProvider>);
