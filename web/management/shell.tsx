import {
  ApartmentOutlined, AppstoreOutlined, AuditOutlined, BookOutlined, ClusterOutlined,
  ControlOutlined, DesktopOutlined, DownOutlined, IdcardOutlined, KeyOutlined, LockOutlined,
  LogoutOutlined, MenuOutlined, SafetyCertificateOutlined, SettingOutlined, TeamOutlined, UserOutlined,
} from "@ant-design/icons";
import { ManagementStatus } from "./management-status";
import { ProCard } from "@ant-design/pro-card";
import { useCallback, useEffect, useRef, useState } from "react";
import { Button, Descriptions, Drawer, Dropdown, Menu, Result, Select, Space, Spin } from "antd";
import { ManagementClient, ManagementError, type ManagedTenant, type Tenant } from "./client";
import { defaultRoute, pagesFor, resolveRoute, routeHash, type ConsoleRoute } from "./navigation";
import { useHashNavigation } from "./hash-navigation";
import { RoleTable } from "./roles";
import { MemberRoles } from "./members";
import { TenantGovernance } from "./tenant-governance";
import { ApplicationCredentials } from "./application-credentials";
import { TenantBranding } from "./tenant-branding";
import { TenantLoginProfiles } from "./tenant-login-profiles";
import { TenantManagement } from "./tenants";
import { PlatformAdministrators } from "./administrators";
import { AccountSecurityAccounts } from "./accounts";
import { DeviceManagement } from "./devices";
import { SessionManagement } from "./sessions";
import { ClientManagement } from "./clients";
import { PermissionDirectory } from "./permission-directory";
import { AuditManagement } from "./audit";
import { AccessDiagnostic } from "./diagnostic";

const pageIcons = {
  home: AppstoreOutlined, tenants: ApartmentOutlined, members: TeamOutlined, roles: KeyOutlined,
  directory: BookOutlined, diagnostic: ControlOutlined, devices: DesktopOutlined, sessions: IdcardOutlined,
  audit: AuditOutlined, governance: SafetyCertificateOutlined, "login-profiles": ClusterOutlined,
  "application-credentials": KeyOutlined, branding: SettingOutlined, administrators: LockOutlined, accounts: UserOutlined, clients: ClusterOutlined,
} satisfies Record<ConsoleRoute["page"], typeof AppstoreOutlined>;

// All page dialogs live under this React tree (including Ant portals). Navigation
// drawers and the read-only identity drawer do not contain page drafts.
function pageDialogOpen() {
  return [...document.querySelectorAll<HTMLElement>('[role="dialog"]')].some(element =>
    element.getClientRects().length > 0 && !element.closest(".management-navigation-drawer, .management-identity-dialog"));
}

export function ManagementShell({ client, busy, switching, verifiedAt, notices, verify, logout, switchTenant, openSecurity }: {
  client: ManagementClient; busy: boolean; switching: boolean; verifiedAt?: string; notices: React.ReactNode;
  verify: () => void; logout: () => void; switchTenant: (tenant: string) => void; openSecurity?: (trigger: HTMLElement) => void;
}) {
  const { capabilities, session, tenantWorkspace, accountName } = client.getSnapshot();
  const caps = capabilities!, identity = session!;
  const platform = caps.tenancy_enabled && identity.tenant_id === "0";
  const acknowledged = useRef(client.getMutationSnapshot().revision);
  const draft = useRef(false);
  const canLeave = useCallback((intent: "navigate" | "open-security" = "navigate") => {
    const activity = client.getMutationSnapshot();
    if (activity.pending) { window.alert("正在提交操作，请等待结果后再离开当前页面。"); return false; }
    const hasChanges = draft.current || !!document.querySelector('[data-management-unsaved="true"]') || pageDialogOpen() || activity.revision !== acknowledged.current;
    if (intent === "open-security") {
      return !hasChanges || window.confirm("当前页面有编辑内容或待核对的提交。修改密码或撤销当前会话会结束登录。继续打开我的安全？");
    }
    if (hasChanges && !window.confirm("本页有编辑内容或写入记录。离开前请核对原目标的提交结果；确认离开并放弃未保存内容？")) return false;
    acknowledged.current = activity.revision;
    draft.current = false;
    return true;
  }, [client]);
  const { hash, navigate } = useHashNavigation(canLeave);
  const result = resolveRoute(hash, caps, identity, client.governanceEnabled, client.integrationAdminEnabled);
  const route = result.route;
  const fallback = defaultRoute(caps, identity);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuNavigated = useRef(false);
  const [identityOpen, setIdentityOpen] = useState(false);
  const [accountMenuOpen, setAccountMenuOpen] = useState(false);
  const [target, setTarget] = useState<{ id: string; record?: ManagedTenant; error?: ManagementError }>();
  const [targetRevision, setTargetRevision] = useState(0);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (["", "#", "#/"].includes(hash)) navigate(routeHash(fallback), true);
  }, [hash, fallback.scope, fallback.tenant, navigate]);
  useEffect(() => {
    heading.current?.focus();
    if (menuOpen) menuNavigated.current = true;
    setMenuOpen(false);
  }, [hash]);
  useEffect(() => {
    const prevent = (event: BeforeUnloadEvent) => {
      const activity = client.getMutationSnapshot();
      if (draft.current || document.querySelector('[data-management-unsaved="true"]') || pageDialogOpen() || activity.pending || activity.revision !== acknowledged.current) {
        event.preventDefault(); event.returnValue = "";
      }
    };
    window.addEventListener("beforeunload", prevent);
    return () => window.removeEventListener("beforeunload", prevent);
  }, [client]);
  useEffect(() => {
    if (!platform || route?.scope !== "tenant") { setTarget(undefined); return; }
    let active = true;
    const id = route.tenant!;
    setTarget({ id });
    client.getManagedTenant(id).then(record => { if (active) setTarget({ id, record }); })
      .catch(error => { if (active) setTarget({ id, error: error instanceof ManagementError ? error : new ManagementError("读取目标租户失败，请重试。") }); });
    return () => { active = false; };
  }, [client, platform, route?.scope, route?.tenant, targetRevision]);

  const open = (next: ConsoleRoute) => navigate(routeHash(next));
  const scope = route?.scope ?? fallback.scope;
  const entries = pagesFor(scope, client.governanceEnabled, client.integrationAdminEnabled);
  const title = entries.find(([key]) => key === route?.page)?.[1] ?? (result.status === 403 ? "无权访问" : "页面不存在");
  const delegated = platform && scope === "tenant";
  const scopeLabel = !caps.tenancy_enabled ? "系统管理" : delegated ? "平台代管租户" : scope === "tenant" ? "租户管理" : "平台工作区";
  const tenantName = tenantWorkspace?.tenantName ?? "当前租户";
  const targetName = platform
    ? (target?.id === route?.tenant ? target?.record?.name : undefined) ?? "目标租户"
    : tenantName;
  const loginScope = !caps.tenancy_enabled ? "系统（0）" : platform ? "平台（0）" : `租户 ${tenantName}`;
  const canSwitchTenant = scope === "tenant" && client.canChoose() && tenantWorkspace?.canSwitchTenant;
  const [choices, setChoices] = useState<Tenant[]>();
  const [choicesError, setChoicesError] = useState("");
  const [reloadChoices, setReloadChoices] = useState(0);
  useEffect(() => {
    if (!canSwitchTenant) return;
    let active = true;
    setChoices(undefined);
    setChoicesError("");
    client.listSwitchTenants().then(rows => { if (active) setChoices(rows); })
      .catch(error => { if (active) setChoicesError(error instanceof ManagementError ? error.message : "读取可管理租户失败。"); });
    return () => { active = false; };
  }, [client, canSwitchTenant, reloadChoices]);
  const menuItem = ([key, label]: typeof entries[number]) => {
    const Icon = pageIcons[key];
    return { key, label, icon: <Icon aria-hidden="true" />, "aria-current": route?.page === key ? "page" as const : undefined };
  };
  const menus = <>
    <div className="management-workspace-name"><strong>{scopeLabel}</strong>
      {canSwitchTenant
        ? <>
          <Select className="management-tenant-switch" aria-label="切换登录租户" value={identity.tenant_id}
            showSearch optionFilterProp="label" virtual={false}
            getPopupContainer={trigger => trigger.parentElement!}
            loading={!choices && !choicesError} disabled={busy || !choices}
            options={[
              { value: identity.tenant_id, label: tenantName },
              ...(choices ?? []).filter(row => row.tenant_id !== identity.tenant_id)
                .map(row => ({ value: row.tenant_id, label: row.name })),
            ]}
            onChange={tenant => {
              if (tenant !== identity.tenant_id && canLeave()) {
                setMenuOpen(false);
                switchTenant(tenant);
              }
            }} />
          {choicesError && <div role="alert">{choicesError} <Button size="small" onClick={() => setReloadChoices(n => n + 1)}>重试</Button></div>}
        </>
        : scope === "tenant" && <div className="management-context-name">{targetName}</div>}
      {delegated && <div className="management-delegation">
        {target?.record && target.id === route?.tenant && target.record.status !== "active" && <ManagementStatus state={target.record.status}>{target.record.status === "suspended" ? "目标已暂停" : "目标已归档"}</ManagementStatus>}
        <Button size="small" type="link" onClick={() => open({ scope: "platform", page: "tenants" })}>更换管理目标</Button>
      </div>}
    </div>
    <Menu mode="inline" aria-label="管理任务" selectedKeys={route ? [route.page] : []}
      items={[
        ...entries.filter(([key]) => key === "home").map(menuItem),
        ...taskGroups.flatMap(group => {
          const children = entries.filter(([key]) => key !== "home" && taskDetails[key].group === group).map(menuItem);
          return children.length ? [{ type: "group" as const, key: group, label: group, children }] : [];
        }),
      ]}
      onClick={({ key }) => {
        if (menuOpen && key === route?.page) {
          menuNavigated.current = true;
          setMenuOpen(false);
        } else {
          open({ ...(route ?? fallback), page: key as ConsoleRoute["page"] });
        }
      }} />
    {platform && scope === "tenant" && <div className="management-navigation-extra"><Button onClick={() => open(fallback)}>返回平台工作区</Button></div>}
  </>;
  const targetLoading = platform && route?.scope === "tenant" && (target?.id !== route.tenant || !target?.record && !target?.error);
  return <div className="management-shell" inert={switching} aria-busy={switching}>
    <a href="#management-content" className="management-skip" onClick={event => { event.preventDefault(); heading.current?.focus(); }}>跳过导航</a>
    <header className="management-shell-header">
      <div className="management-shell-brand"><Button className="management-menu-toggle" aria-label="菜单" title="打开导航菜单" icon={<MenuOutlined aria-hidden="true" />} aria-haspopup="dialog" aria-expanded={menuOpen} aria-controls={menuOpen ? "management-mobile-navigation" : undefined} onClick={() => setMenuOpen(true)}><span className="management-mobile-context">{scope === "tenant" ? (delegated ? `平台代管 · ${targetName}` : targetName) : scopeLabel}</span></Button><strong className="management-wordmark" aria-label="身份管理"><b>idp</b><span>身份管理</span></strong></div>
      <div className="management-header-actions">
        <div className="management-session-actions">
          {openSecurity && <Button disabled={busy} icon={<SafetyCertificateOutlined aria-hidden="true" />}
            title="我的安全" aria-label="我的安全" aria-haspopup="dialog" onClick={event => { if (canLeave("open-security")) openSecurity(event.currentTarget); }}><span className="management-action-label">我的安全</span></Button>}
          <Button aria-haspopup="dialog" aria-expanded={identityOpen} icon={<IdcardOutlined aria-hidden="true" />}
            title="当前会话" aria-label="当前会话" onClick={() => setIdentityOpen(true)}><span className="management-action-label">当前会话</span></Button>
          <Dropdown disabled={busy} trigger={["click"]} placement="bottomRight" autoFocus
            open={accountMenuOpen} onOpenChange={setAccountMenuOpen}
            menu={{ items: [{ key: "logout", label: "退出登录", icon: <LogoutOutlined aria-hidden="true" /> }],
              onClick: () => { if (canLeave()) logout(); } }}>
            <Button className="management-account-menu" disabled={busy} icon={<UserOutlined aria-hidden="true" />}
              aria-haspopup="menu" aria-expanded={accountMenuOpen} aria-label={`账号菜单，${accountName ?? "我的账号"}`} title={accountName ?? "我的账号"}>
              <span className="management-account-name">{accountName ?? "我的账号"}</span><DownOutlined aria-hidden="true" />
            </Button>
          </Dropdown>
        </div>
      </div>
    </header>
    <div className="management-shell-body"><aside className="management-sidebar">{menus}</aside>
      <main id="management-content" className="management-content">
        {notices}
        <h1 ref={heading} tabIndex={-1}>{title}</h1>
        <div key={hash} className="management-page" onChangeCapture={event => {
          const input = event.target as HTMLElement;
          if (!input.closest("[data-management-unsaved]") && input.closest('[role="dialog"], [data-management-draft]')) draft.current = true;
        }}>
          {result.status ? <Result status={result.status} title={result.status === 403 ? "无权访问此管理范围" : "页面不存在"}
            subTitle="页面地址不授予权限。请返回当前会话的管理范围。" extra={<Button onClick={() => open(fallback)}>返回当前管理范围</Button>} />
          : targetLoading ? <div role="status"><Spin /> 正在读取管理目标…</div>
          : platform && route?.scope === "tenant" && target?.error ? <Result
            status={target.error.status === 403 ? "403" : target.error.status === 404 ? "404" : "error"}
            title={target.error.status === 403 ? "无权读取此管理目标" : target.error.status === 404 ? "目标不存在或不可见" : "读取管理目标失败"}
            subTitle={target.error.message} extra={<Space><Button onClick={() => setTargetRevision(v => v + 1)}>重新读取目标</Button><Button onClick={() => open(fallback)}>返回平台工作区</Button></Space>} />
          : route && <PageContent client={client} route={route} tenantName={targetName} open={open} />}
        </div>
      </main>
    </div>
    <Drawer rootClassName="management-navigation-drawer" title="管理任务" placement="left" open={menuOpen} onClose={() => setMenuOpen(false)} width={280}
      afterOpenChange={open => {
        if (!open && menuNavigated.current) {
          menuNavigated.current = false;
          // rc-drawer first restores its trigger; navigation then lands on the new page.
          requestAnimationFrame(() => heading.current?.focus());
        }
      }}><div id="management-mobile-navigation">{menus}</div></Drawer>
    <Drawer rootClassName="management-identity-dialog" title="当前管理会话" open={identityOpen} onClose={() => setIdentityOpen(false)} width={480}>
      <Descriptions column={1} items={[
        { key: "scope", label: "登录范围", children: loginScope }, { key: "account", label: "账号 ID", children: identity.account_id },
        { key: "session", label: "会话 ID", children: identity.session_id }, { key: "client", label: "客户端", children: identity.client_id ?? "未提供" },
        { key: "verified", label: "最近校验", children: verifiedAt ?? "已验证当前会话" },
      ]} /><Button loading={busy} onClick={verify}>校验当前会话</Button>
    </Drawer>
  </div>;
}

const taskGroups = ["组织与账号", "应用与权限", "设备与审计"] as const;
const taskDetails = {
  governance: { group: "组织与账号", hint: "管理租户所有者和管理员" },
  "application-credentials": { group: "应用与权限", hint: "登记产品后端服务和管理访问凭证" },
  branding: { group: "应用与权限", hint: "预览、发布和回滚产品登录页品牌" },
  "login-profiles": { group: "应用与权限", hint: "管理应用登录入口与回调" },
  tenants: { group: "组织与账号", hint: "选择管理目标，维护租户状态" },
  members: { group: "组织与账号", hint: "查看成员及其角色分配" },
  administrators: { group: "组织与账号", hint: "查看与维护管理员名单" },
  accounts: { group: "组织与账号", hint: "查找账号，处理账号安全问题" },
  clients: { group: "应用与权限", hint: "查看客户端及其登录配置" },
  roles: { group: "应用与权限", hint: "维护业务角色及关联权限" },
  directory: { group: "应用与权限", hint: "查询和维护权限定义" },
  diagnostic: { group: "应用与权限", hint: "核对指定用户的访问权限" },
  devices: { group: "设备与审计", hint: "查看设备状态和绑定关系" },
  sessions: { group: "设备与审计", hint: "查找并撤销用户会话" },
  audit: { group: "设备与审计", hint: "按条件查询操作记录" },
} satisfies Record<Exclude<ConsoleRoute["page"], "home">, { group: typeof taskGroups[number]; hint: string }>;

function PageContent({ client, route, tenantName, open }: { client: ManagementClient; route: ConsoleRoute; tenantName: string; open: (route: ConsoleRoute) => void }) {
  const tenant = route.scope === "system" ? "0" : route.tenant!;
  if (route.page === "home") {
    const entries = pagesFor(route.scope, client.governanceEnabled, client.integrationAdminEnabled).filter(entry => entry[0] !== "home");
    return <ProCard className="management-tasks" bodyStyle={{ padding: 0 }}>
      {taskGroups.map(group => {
        const tasks = entries.filter(([key]) => taskDetails[key].group === group);
        if (!tasks.length) return null;
        return <section className="management-task-group" key={group}>
          <h2>{group}</h2>
          <ul>{tasks.map(([key, label]) => {
            const Icon = pageIcons[key];
            return <li key={key}><button type="button" aria-labelledby={`task-${key}`} aria-describedby={`hint-${key}`}
              onClick={() => open({ ...route, page: key })}>
              <Icon aria-hidden="true" /><span><strong id={`task-${key}`}>{label}</strong><small id={`hint-${key}`}>{taskDetails[key].hint}</small></span>
            </button></li>;
          })}</ul>
        </section>;
      })}
    </ProCard>;
  }
  if (route.scope === "platform") {
    switch (route.page) {
      case "tenants": return <TenantManagement client={client} select={selected => open({ scope: "tenant", tenant: selected.tenant_id, page: "members" })} />;
      case "administrators": return <PlatformAdministrators client={client} />;
      case "accounts": return <AccountSecurityAccounts client={client} />;
      case "clients": return <ClientManagement client={client} />;
      case "directory": return <PermissionDirectory showTitle={false} client={client} tenant="0" />;
      case "audit": return <AuditManagement client={client} tenant="0" platformScope />;
    }
  }
  switch (route.page) {
    case "governance": return <TenantGovernance key={tenant} client={client} tenant={tenant} />;
    case "application-credentials": return <ApplicationCredentials key={tenant} client={client} tenant={tenant} />;
    case "branding": return <TenantBranding key={tenant} client={client} tenant={tenant} tenantName={tenantName} />;
    case "login-profiles": return <TenantLoginProfiles key={tenant} client={client} tenant={tenant}
      platform={client.getSnapshot().session?.tenant_id === "0"} />;
    case "roles": return <RoleTable client={client} tenant={tenant} />;
    case "members": return <MemberRoles client={client} tenant={tenant} />;
    case "directory": return <PermissionDirectory showTitle={false} client={client} tenant={tenant} />;
    case "diagnostic": return <AccessDiagnostic client={client} tenant={tenant} />;
    case "devices": return <DeviceManagement client={client} tenant={tenant} />;
    case "sessions": return <SessionManagement client={client} tenant={tenant} />;
    case "audit": return <AuditManagement client={client} tenant={tenant} />;
    case "accounts": return <AccountSecurityAccounts client={client} />;
    case "clients": return <ClientManagement client={client} />;
    case "administrators": return <PlatformAdministrators client={client} />;
  }
  return null;
}
