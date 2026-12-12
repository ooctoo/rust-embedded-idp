# 只授权一份报告，再撤销权限

[English](product-tour.md) · **简体中文** · [文档导航](README.zh-CN.md)

租户所有者能直接读取所有报告吗？启动[完整 V4 体验](v4-local-experience.zh-CN.md)即可验证。它会准备好 `reports` 租户、两份报告、报告读者角色和独立的产品后端。只启动 [Docker 管理后台](docker-quickstart.zh-CN.md)不会创建这些示例数据。

使用终端打印的地址，在两个标签页分别打开 `management` 和 `product`。两处都使用 `reports-owner@example.test` 登录，密码在 `password_file` 指向的文件内。截图使用合成数据，额外添加了几名成员并定制了登录页，首次启动时界面会略有不同。

## 1. 先尝试读取报告

在 `product` 选择「服务端登录（BFF）」，跳转到 IdP 页面后再输入账号密码。下图展示了在租户管理台「登录页品牌」中发布的英文登录页。

![Northwind Reports 托管登录页，邮箱与密码为空](assets/screenshots/hosted-login.png)

点击「读取示例报告」，业务产品返回 **403**。租户所有者可以管理租户，读取具体报告还需要相应的业务权限。

![独立报告产品的两份报告入口](assets/screenshots/report-product.png)

## 2. 为成员授权一份报告

打开 `management`，如需选择租户，进入「示例报告团队」。在工作台选择「成员管理」。

![租户工作台，包含成员、权限、登录渠道、设备及审计入口](assets/screenshots/management-console.png)

找到 `reports-owner@example.test`。如需稍后运行权限诊断，可先复制该成员的用户 ID。点击「角色分配」，按业务标识 `reports` 查询，再点击「分配业务角色」，选择「报告读者」（`report_reader`）。

![示例报告团队的成员列表以及每个账号旁的角色分配操作](assets/screenshots/tenant-members.png)

资源类型选 `report`，授权范围选「仅一个具体资源」，资源 ID 填 `sample-report`。点击「预览授权」，核对后点击「确认分配」。

## 3. 用同一个会话对比两份报告

回到产品标签页，无需重新登录。分别打开两份报告，使用浏览器后退按钮返回列表。也可以在管理后台打开「权限诊断」，填写业务标识 `reports`、刚才复制的用户 ID、资源类型 `report`、动作 `read` 和资源 ID `sample-report`。确认查询会写入审计记录，已有授权保持不变。

![权限诊断显示允许读取 reports 业务中的 sample-report 实例](assets/screenshots/resource-authorization.png)

回到「角色分配」撤销刚才的绑定，再次打开报告。

| 产品请求 | 授权前 | 授权后 | 撤销后 |
| --- | --- | --- | --- |
| `sample-report` | 403 | 200 | 403 |
| `other-report` | 403 | 403 | 403 |

表中是**业务产品**预期返回的 HTTP 状态码。[IdP 联合鉴权接口](integration-decisions-design.zh-CN.md)可以在 HTTP 200 响应中给出 `deny`，由产品将拒绝决定转换成 403。返回报告前，产品还需在自己的数据中核实资源存在且属于该租户。

## 继续体验个人账号与租户治理

在 `personal` 使用新的测试邮箱注册，通过 `inbox` 收取验证邮件并创建团队。新团队与上面的 `reports` 是两个独立租户。

![Avery 的个人门户列出新创建的 Northwind Studio 租户](assets/screenshots/personal-portal.png)

以新团队所有者身份登录 `management`，在「租户治理」中配置注册入口、成员加入规则和管理员。

![示例报告团队的所有权操作与自主注册规则](assets/screenshots/tenant-governance.png)

体验结束后按 Ctrl+C，脚本会清理临时服务和数据库。要在自己的应用中接入，见[示例工程](../examples/README.zh-CN.md)。
