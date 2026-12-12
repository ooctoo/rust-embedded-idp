# React 管理后台与宿主嵌入组件

[English](react-ui-integration-design.md) | [简体中文](react-ui-integration-design.zh-CN.md)

> 业务客户端的 2.0 契约见[租户内业务标识与业务管理员设计](business-domain-authorization-design-v1.md)：租户内业务筛选、`business_admin`、业务级分配和游标隔离。
> 浏览器 Cookie 接入的新增契约见[浏览器会话设计](browser-session-design.md)。原显式令牌与设备证明接口继续适用；不支持跨标签页同时使用不同业务租户。

参考宿主内嵌独立管理后台。其他 React 应用可用 `pnpm add @embedded-idp/react` 从 npm 安装组件包，主入口和管理入口共用同一个包。当前设备扫码登录 UI 与客户端约束见[通用扫码登录设计](device-scan-login-design-v1.md)。

| 入口 | 内容 | 主要依赖 |
| --- | --- | --- |
| `web/management` | 管理登录、租户目标选择、租户/成员/角色/权限、账号、设备、会话、客户端、审计与权限诊断 | React 19、Ant Design 5 |
| `@embedded-idp/react` | 业务登录、固定/选择租户、当前身份、本人角色、设备自助与账号安全 | 宿主 React 19；局部 CSS，无 Ant Design |
| `@embedded-idp/react/admin` | 可嵌入的权限目录、租户成员目录与操作组件，以及管理客户端 | 宿主 React 19、Ant Design 5、React 19 兼容补丁 |

## 身份和安全边界

管理后台先读取 `/admin/auth/capabilities`，再使用独立管理登录与管理用途 JWT；业务组件只调用公开 `/auth` 和本人接口。两种凭证不能互换。当前管理客户端只接受同源绝对 API 前缀，默认显式令牌模式的凭证和选择票据保存在客户端实例内存。可选 Cookie 模式仅把访问令牌与选择票据留在内存，刷新凭证由 HttpOnly Cookie 保存；本地存储只保存跨标签页协调标记，不保存凭证。完整 Cookie 模式的参考管理页面启动时先读取 capabilities 再 restore()；局域网 HTTP 开发模式由服务端传入 `development_login` 配置，禁止自动 restore/refresh，页面重载或会话到期后重新登录。模式、身份断言和稳定错误码见[局域网 HTTP 开发接入](development-private-http.md)。业务组件的请求适配器可由宿主提供，以承载其设备证明；真实签名和业务资源授权始终由宿主服务端负责。

Disabled 模式固定域 `0`，不展示租户管理或切换。Enabled 模式的业务登录遵循服务端 Fixed/Choose 策略；管理平台 `0` 选择业务租户时，目标域通过专用管理 Header 传递，管理身份并不变成目标租户的业务身份。界面隐藏或显示操作只是交互提示，Core 与管理服务每次写入仍复查实时权限。管理写入遇到冲突或结果不确定时不自动重放，需重新读取核对。

设备管理页提供设备/绑定版本、启用、精确解绑和操作结果查询。`ManagementClient` 对设备写入生成一次 operation ID；响应丢失时先用原 ID 查询回执并重读详情，仍无法确定时阻止继续使用旧版本提交。设备注册与签名仍由宿主的可信准入及设备证明实现，不在 React 组件中保存私钥。

权限目录定义 `(tenant_id, business_id, resource_type, action)`。管理页面只选择租户；同一租户内角色、权限和绑定列表默认显示当前授权范围内的全部业务，并提供业务标识筛选。创建权限、角色和业务管理员时在表单填写业务标识；普通角色需显式关联权限，业务管理员自动覆盖同业务新增的有效权限。成员页面的角色绑定抽屉和角色选择器可按业务筛选，按类型或实例分配普通角色，按整个业务分配业务管理员。筛选变化后重置列表游标和选中项；账号、成员、设备、会话页面不增加业务筛选，审计使用可选业务筛选，留空查询目标租户全部记录。诊断表单必须填写业务标识；宿主仍须核对业务对象归属并调用权限检查。

## 构建与本地使用

`pnpm --dir web build` 生成管理应用 `web/dist/management`、业务组件 `web/embedded/dist/embedded-idp.*` 和管理组件 `web/embedded/dist/admin.*`。Rust 参考服务编译时嵌入管理应用；先构建 Web，再编译 Rust。`pnpm --dir web dev` 在 `127.0.0.1:4179` 预览管理源码，需要同源管理 API；真实本地体验使用[参考服务的两种模式](standalone-app-v1.md)。`web/embedded/demo.html` 仅用模拟响应验证组件交互；[无租户嵌入宿主](../examples/no-tenant-host/README.zh-CN.md)的页面源码和构建配置位于示例目录，通过 `./examples/no-tenant-host/run.sh build-web` 构建。

宿主安装组件包后，向客户端传入业务路由前缀。[无租户示例](../examples/no-tenant-host/README.zh-CN.md)的接口位于 `/auth/...`，传入 `/`。如果宿主挂载在 `/api/auth/...`，则传入 `/api`。

```tsx
import { EmbeddedAuth, EmbeddedIdentityClient } from "@embedded-idp/react";
import "@embedded-idp/react/style.css";

const identity = new EmbeddedIdentityClient("/");
export function Login() { return <EmbeddedAuth client={identity} language="zh-CN" />; }
```

`EmbeddedAuth` 可选传入 `businessId="f_01"` 显示该业务的本人角色；省略时仅显示身份与登录操作，不查询角色。自行调用客户端时使用 `listMyRoles("f_01", cursor?)`，业务 ID 不参与登录或选租户。

管理控制台如需嵌入权限目录，使用独立入口：

```tsx
import { PermissionDirectory, type PermissionDirectoryClient } from "@embedded-idp/react/admin";
import "@embedded-idp/react/admin/style.css";

export function PermissionSettings({ client, tenantId, businessId }: {
  client: PermissionDirectoryClient; tenantId: string; businessId: string;
}) {
  return <PermissionDirectory key={`${tenantId}:${businessId}`} client={client} tenant={tenantId} business={businessId} />;
}
```

`PermissionDirectoryClient` 可由导出的 `ManagementClient` 实现，也可由宿主实现同一组管理 API 方法。使用 `ManagementClient` 时，先调用 `loadCapabilities()` 并完成管理登录/选租户。组件不代办管理登录，不接受业务 access token；Enabled 平台 `0` 仅显示受保护权限，业务权限必须在真实目标租户创建。角色关联仍通过角色管理界面或 API。管理组件使用 Ant Design 默认弹层 portal，嵌入宿主需验证遮罩层级和焦点行为；CSS 不导入旧后台全局样式或 Tailwind。

## 验证边界

`pnpm --dir web test` 覆盖管理和业务客户端协议；`pnpm --dir web build` 检查类型与产物；`pnpm --dir web test:embedded-bundle` 验证组件包入口、样式边界和宿主 React 复用。参考服务和 PostgreSQL 的实际接口另由 Rust 集成测试覆盖。这些检查不替代真实业务宿主中的设备证明、报告资源授权或全部管理页面的浏览器验收；剩余工作见[当前交付与验收](tenant-access-execution-plan.md)。

## Cookie 模式接入

业务端使用 `new EmbeddedIdentityClient("/idp", undefined, { mode: "cookie" })`；管理端使用 `new ManagementClient("/api", { mode: "cookie" })`。默认不传选项时仍使用显式令牌模式。Cookie 模式只能连接同源端点，路径会规范化以避免同一接口使用不同跨标签页锁。宿主使用局域网 HTTP 开发模式时，应将服务端返回的 `client_config` 原样传给 Web 客户端并选择 `development_login`；页面不能通过 query 或 localStorage 自行启用该模式。

完整 Cookie 模式下，`EmbeddedAuth` 和管理 Console 在读取 capabilities 后调用一次 `restore()`。开发登录模式不调用 restore，也不调用 refresh；401 的 `browser_session_expired`、403 的 `browser_restore_disabled`/`browser_refresh_disabled` 和 409 的 `browser_session_changed` 按[稳定错误契约](development-private-http.md)处理，要求清理当前页面状态并重新登录。自行构建界面的宿主应先 `loadCapabilities()`，再依据服务端模式决定是否 restore。已登录实例调用 restore 会发送完整预期身份；并发 restore 在实例内合并。订阅快照的 `sessionChanged` 时停止旧操作、清除业务数据并提示重新加载；`selecting` 期间不得继续操作旧业务上下文。设备证明宿主继续使用原显式令牌模式及自定义 transport。

## A05 Enabled 示例增量

真实本地 Fixed/Choose 宿主见 [tenant-host](../examples/tenant-host/README.zh-CN.md)。`EmbeddedAuth.beforeSessionChange?: () => boolean | Promise<boolean>` 为可选宿主草稿确认钩子：切租户或退出前调用，返回 false 取消该操作，省略保持兼容；拒绝 Promise 按组件普通操作错误处理。它不阻止服务端撤销或其他标签引起的失效。宿主仍须清理业务 cache 并丢弃旧 scope 响应。示例 build-web 先构建本地包，显式载入主入口 CSS，管理目录仍使用独立 ManagementClient 和 admin CSS。

## 宿主嵌入租户成员目录

产品可以继续使用完整管理端，也可以在已有控制台中只挂载所需组件。成员目录采用独立的管理包入口；普通用户的登录、自助和设备功能仍使用主入口。两种集成都调用同一 IDP 服务，不在宿主复制权限数据库或权限判断。

```tsx
import { TenantMemberDirectory, type TenantMemberDirectoryClient } from "@embedded-idp/react/admin";
import "@embedded-idp/react/admin/style.css";

export function Members({ client, tenant, openAccount }: {
  client: TenantMemberDirectoryClient;
  tenant: string;
  openAccount: (id: string) => void;
}) {
  return <TenantMemberDirectory client={client} tenant={tenant}
    renderMemberActions={member =>
      <button onClick={() => openAccount(member.account_id)}>查看业务资料</button>} />;
}
```

- 宿主持有单一稳定的 `ManagementClient`，负责加载能力、登录或恢复并核验管理会话。只有匹配目标且非 `0` 的当前租户管理会话才会读取；候选或切换中的会话、平台账号、无租户模式和其他租户均不读取。组件不创建、保存或复制凭证。
- 只读列表含邮箱筛选、游标分页、账号状态与租户成员状态。租户、会话或客户端切换会重置列表和筛选，旧作用域的迟到响应不会重新显示。使用自定义 adapter 时依然拒绝返回的异域成员，宿主应遵守 `getSnapshot` 的稳定快照约定；授权以服务端为准。
- `renderMemberActions` 可加宿主链接或操作，不会给宿主授予额外权限。业务资料必须继续按当前租户与操作者校验；如果打开了宿主详情、缓存或抽屉，宿主在离开会话时也要清除这些数据。不要把组件挂到普通产品用户页面或传入平台管理会话。
- 组件沿用宿主的 React/Ant Design 和主题。管理样式独立，组件不依赖完整管理壳层、ProCard 及其导航；不改变业务登录、自助或设备包入口。成员目录本身始终只读；宿主可在行操作中另行选装下方组件。

使用 [宿主示例源码](../web/embedded/tenant-member-demo/main.jsx) 可验证独立页面组合。先 `pnpm --dir web build`，再执行：

```sh
scripts/build_react_package_host.sh /tmp/idp-embedded-members-demo
```

脚本将已构建的组件打成 tarball，在仓库外的临时项目安装，使用独立锁文件验证公开入口、声明与样式，用宿主 React 做渲染检查，并从同一安装构建成员页。无须 npm 发布，也不会读取仓库内的源码入口。使用一个尚未存在的输出目录；该目录包含浏览器验收所需的静态产物，供隔离测试，不代表已部署。浏览器验收时设置 `IDP_EMBEDDED_MEMBERS_DEMO_DIR` 为该产物绝对路径，并按[管理实库验收](multi-tenant-management-acceptance.md)启用 Playwright，复用双租户真实 API。

### 可选成员写操作

同一 `/admin` 入口可按需导入 `TenantMemberActions`，复用完整后台的成员关系和业务角色编辑器。默认不展示任何写操作；传 `status` 只提供暂停与恢复，传 `roles` 提供授予与撤销业务角色。移除成员、绑定已有账号、管理员任命和全局账号操作仍不通过此组件提供。

```tsx
import { TenantMemberActions, TenantMemberDirectory, type ManagementClient } from "@embedded-idp/react/admin";

function TenantAdminMembers({ client, tenant }: { client: ManagementClient; tenant: string }) {
  const [refreshKey, setRefreshKey] = useState(0);
  return <TenantMemberDirectory client={client} tenant={tenant} refreshKey={refreshKey}
    renderMemberActions={member =>
      <TenantMemberActions client={client} tenant={tenant} member={member} status roles
        onStatusChanged={() => setRefreshKey(key => key + 1)} />} />;
}
```

`onStatusChanged` 在同一会话内关闭已确认变更的抽屉后通知宿主；变更 `refreshKey` 会保留邮箱筛选并回到首个游标页。组件复用原有二次确认、成员版本校验及未知结果回读，提交前再次核对当前会话；换租户、换会话或换成员会卸下旧抽屉，不能继续提交旧草稿。已经发出的请求仍由服务端决定，不承诺切换能够撤销它。样式沿用宿主 Ant Design；服务端始终复核租户、成员、业务范围及当前授权，不要在宿主把界面上的按钮当作权限证明。
