import { useCallback, useId, useState, useSyncExternalStore, type ReactNode } from "react";
import { Alert, Button, Card, Form, Input, Table, Tag, Typography } from "antd";
import { ManagementError, type ManagementClient, type Member } from "./client";
import { useCursorPage } from "./pagination";
import { ReadState } from "./workflow";

export type TenantMemberDirectoryClient = Pick<ManagementClient, "getSnapshot" | "subscribe" | "listMembers">;
export interface TenantMemberDirectoryProps {
  client: TenantMemberDirectoryClient;
  tenant: string;
  /** Host-supplied row actions. The component never runs a management write. */
  renderMemberActions?: (member: Readonly<Member>) => ReactNode;
}

const accountStatus = { active: "启用", pending_verification: "待验证", disabled: "停用", closed: "已关闭" };
const memberStatus = { active: "有效", suspended: "暂停", removed: "已移除" };
const clientKeys = new WeakMap<TenantMemberDirectoryClient, number>();
let nextClientKey = 0;
function clientKey(client: TenantMemberDirectoryClient) {
  const known = clientKeys.get(client);
  if (known !== undefined) return known;
  const key = ++nextClientKey;
  clientKeys.set(client, key);
  return key;
}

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
    { title: "账号状态", render: (_: unknown, member: Member) => accountStatus[member.status] },
    { title: "成员状态", render: (_: unknown, member: Member) => <Tag>{memberStatus[member.membership.status]}</Tag> },
    ...(renderMemberActions ? [{ title: "操作", render: (_: unknown, member: Member) => renderMemberActions(member) }] : []),
  ];
  return <ReadState loading={result.loading} error={result.error} status={result.errorStatus}
    empty={result.page?.items.length === 0 && !result.page.has_more} emptyText="没有符合条件的成员。" retry={result.reload}>
    <Table<Member> dataSource={result.page?.items ?? []} rowKey="account_id"
      pagination={false} scroll={{ x: 480 }} columns={columns} />
    {result.controls}
  </ReadState>;
}

function DirectoryScope(props: TenantMemberDirectoryProps) {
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
    <DirectoryPage key={query.revision} {...props} email={query.email} />
  </>;
}

/** Tenant-only administration, backed by the host's authenticated ManagementClient. */
export function TenantMemberDirectory(props: TenantMemberDirectoryProps) {
  const { client, tenant } = props;
  const state = useSyncExternalStore(
    useCallback(listener => client.subscribe(listener), [client]),
    useCallback(() => client.getSnapshot(), [client]),
    useCallback(() => client.getSnapshot(), [client]),
  );
  const session = state.session;
  const signedIn = !!session && !state.selecting && !state.sessionChanged;
  const allowed = signedIn && state.capabilities?.tenancy_enabled === true &&
    tenant !== "0" && /^[A-Za-z0-9_.-]{1,128}$/.test(tenant) && session?.tenant_id === tenant;
  return <Card className="embedded-idp-tenant-member-directory" title="租户成员">
    {!signedIn ? <Alert type="info" message="请先完成当前租户的管理登录。" />
      : !allowed || !session ? <Alert type="warning" message="当前管理会话与目标租户不匹配。" />
      : <DirectoryScope
        key={JSON.stringify([clientKey(client), tenant, session.session_id, session.account_id, session.client_id])} {...props} />}
  </Card>;
}
