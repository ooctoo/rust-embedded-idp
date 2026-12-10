import { ManagementStatus } from "./management-status";
import { useCallback, useId, useState, type ReactNode } from "react";
import { Alert, Button, Card, Form, Input, Table, Typography } from "antd";
import { ManagementError, type ManagementClient, type Member } from "./client";
import { useCursorPage } from "./pagination";
import { ReadState } from "./workflow";
import { useTenantMemberScope } from "./tenant-member-scope";

export type TenantMemberDirectoryClient = Pick<ManagementClient, "getSnapshot" | "subscribe" | "listMembers">;
export interface TenantMemberDirectoryProps {
  client: TenantMemberDirectoryClient;
  tenant: string;
  /** Change after a host write to reload this filter from the first page. */
  refreshKey?: string | number;
  /** Host-supplied row actions. The component never runs a management write. */
  renderMemberActions?: (member: Readonly<Member>) => ReactNode;
}

const accountStatus = { active: "启用", pending_verification: "待验证", disabled: "停用", closed: "已关闭" };
const memberStatus = { active: "有效", suspended: "暂停", removed: "已移除" };
function DirectoryPage({ client, tenant, email, renderMemberActions }: TenantMemberDirectoryProps & { email: string }) {
  const load = useCallback(async (cursor?: string) => {
    const page = await client.listMembers(tenant, email || undefined, cursor);
    // Also protect host-provided adapters: never display a row from another tenant.
    if (page.items.some(row => row.membership.tenant_id !== tenant || row.membership.account_id !== row.account_id)) {
      throw new ManagementError("成员响应与当前租户不匹配。", 502);
    }
    return page;
  }, [client, tenant, email]);
  const result = useCursorPage(load);
  const columns = [
    { title: "成员", render: (_: unknown, member: Member) => <>
      <div>{member.display_name || member.email}</div>
      {member.display_name && <Typography.Text type="secondary">{member.email}</Typography.Text>}
    </> },
    { title: "账号状态", render: (_: unknown, member: Member) => <ManagementStatus state={member.status}>{accountStatus[member.status]}</ManagementStatus> },
    { title: "成员状态", render: (_: unknown, member: Member) => <ManagementStatus state={member.membership.status}>{memberStatus[member.membership.status]}</ManagementStatus> },
    ...(renderMemberActions ? [{ title: "操作", render: (_: unknown, member: Member) => renderMemberActions(member) }] : []),
  ];
  return <ReadState loading={result.loading} error={result.error} status={result.errorStatus}
    empty={result.page?.items.length === 0 && !result.page.has_more} emptyText="没有符合条件的成员。" retry={result.reload}>
    <Table<Member> dataSource={result.page?.items ?? []} rowKey="account_id"
      pagination={false} scroll={{ x: 480 }} columns={columns} />
    {result.controls}
  </ReadState>;
}

export function MemberDirectorySearch(props: TenantMemberDirectoryProps) {
  const [search] = Form.useForm<{ email?: string }>();
  const [query, setQuery] = useState({ email: "", revision: 0 });
  const formName = "tenant-member-search-" + useId().replace(/[^a-z0-9_-]/gi, "");
  const apply = (email: string) => setQuery(value => ({ email, revision: value.revision + 1 }));
  return <>
    <Form form={search} name={formName} layout="inline" className="management-filter"
      onFinish={values => apply(values.email?.trim() ?? "")}>
      <Form.Item name="email" label="成员邮箱"><Input allowClear maxLength={320} /></Form.Item>
      <Button htmlType="submit">查询成员</Button>
      <Button onClick={() => { search.resetFields(); apply(""); }}>重置</Button>
    </Form>
    <DirectoryPage key={JSON.stringify([query.revision, props.refreshKey])} {...props} email={query.email} />
  </>;
}

/** Tenant-only administration, backed by the host's authenticated ManagementClient. */
export function TenantMemberDirectory(props: TenantMemberDirectoryProps) {
  const { client, tenant } = props;
  const { signedIn, key } = useTenantMemberScope(client, tenant);
  return <Card className="embedded-idp-tenant-member-directory" title="租户成员">
    {!signedIn ? <Alert type="info" message="请先完成当前租户的管理登录。" />
      : !key ? <Alert type="warning" message="当前管理会话与目标租户不匹配。" />
      : <MemberDirectorySearch
        key={key} {...props} />}
  </Card>;
}
