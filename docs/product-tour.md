# Grant access to one report, then revoke it

**English** · [简体中文](product-tour.zh-CN.md) · [Documentation](README.md)

Can the owner of a tenant read every report? Try it in the [full V4 environment](v4-local-experience.md).
It prepares the `reports` tenant, two reports, a reader role and a separate product backend.
The [Docker console](docker-quickstart.md) alone does not create this fixture.

Use the URLs printed at startup. For both `management` and `product`, sign in as
`reports-owner@example.test` with the generated password in `password_file`.
Keep the product and console open in separate tabs. These screenshots show synthetic data,
including extra members and optional branding. Your fresh environment will look slightly different.

## 1. Try to read a report

Open `product`, select **Server login (BFF)** (服务端登录), and enter your
credentials on the IdP page. This example shows an English sign-in page published
from **Login branding** (登录页品牌) in the tenant console.

![Northwind Reports hosted sign-in form with empty email and password fields](assets/screenshots/hosted-login.png)

Choose **Read sample report** (读取示例报告). The product returns **403**.
Owning a tenant lets you administer it. Reading a report requires a business permission.

![The separate product offers links to read the sample report and a second report](assets/screenshots/report-product.png)

## 2. Grant the reader role for one instance

Open `management` and enter **示例报告团队** if prompted. From the workspace,
choose **Members** (成员管理).

![Tenant workspace with shortcuts to members, roles, login channels, devices and auditing](assets/screenshots/management-console.png)

Find `reports-owner@example.test`. Copy its user ID if you want to run a diagnostic.
Choose **Role assignments** (角色分配), filter by business `reports`, and select
**Assign business role** (分配业务角色). Choose **报告读者** (`report_reader`).

![Members of the reports tenant with role assignment actions next to each account](assets/screenshots/tenant-members.png)

Set resource type to `report`, scope to **One specific resource** (仅一个具体资源)
and resource ID to `sample-report`. Preview the grant (预览授权) and confirm (确认分配).

## 3. Check both reports in the same session

Return to the product tab without signing in again. Try both links and use the browser's
Back button to return to the list. To inspect the decision, open **Permission diagnostics**
(权限诊断) in the console. Enter business `reports`, the copied user ID, resource type
`report`, action `read` and ID `sample-report`. Confirm the query. It writes an audit
record and leaves the grant unchanged.

![The diagnostic allows report::read for the sample-report instance in the reports business](assets/screenshots/resource-authorization.png)

Return to **Role assignments**, revoke that binding, and open the report again.

| Product request | Before grant | After grant | After revocation |
| --- | --- | --- | --- |
| `sample-report` | 403 | 200 | 403 |
| `other-report` | 403 | 403 | 403 |

These are expected **product** responses. A valid [IdP decision](integration-decisions-design.md)
can return HTTP 200 with `deny`. The product maps that decision to 403 and checks
the tenant and resource against its own data before returning any report.

## Explore personal accounts and governance

Open `personal` with a new synthetic email, verify it in `inbox`, and create a team.
This creates a different tenant from `reports`.

![Avery's personal portal lists the newly created Northwind Studio tenant](assets/screenshots/personal-portal.png)

Sign in to `management` as the new owner. **Tenant governance** (租户治理)
controls who can join, how they register and which members can administer the team.

![Owner actions and tenant registration settings for the sample reports team](assets/screenshots/tenant-governance.png)

Stop the walkthrough with Ctrl+C to clean up the temporary services and database.
See the [example applications](../examples/README.md) to build your own integration.
