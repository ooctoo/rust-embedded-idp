import { Button, Grid, Space, Table } from "antd";
import type { ManagedTenant } from "./client";
import { ManagementStatus } from "./management-status";

const statusLabel = { active: "启用", suspended: "暂停", archived: "已归档" };

export default function TenantListTable({ items, loading, select, edit }: {
  items: ManagedTenant[]; loading: boolean;
  select: (tenant: ManagedTenant) => void;
  edit: (tenant: ManagedTenant, trigger: HTMLElement) => void;
}) {
  const compact = Grid.useBreakpoint().md === false;
  const actions = (tenant: ManagedTenant) => <Space wrap size={8}>
    <Button type="link" size="small" onClick={() => select(tenant)} aria-label={`管理 ${tenant.name}`}>角色与成员</Button>
    <Button type="link" size="small" aria-label={`设置租户 ${tenant.name}`} onClick={event => edit(tenant, event.currentTarget)}>设置</Button>
  </Space>;

  // The server owns pagination and does not return totals.
  return <Table<ManagedTenant> rowKey="tenant_id" dataSource={items} loading={loading}
    pagination={false} tableLayout="fixed" locale={{ emptyText: "没有符合条件的租户" }}
    columns={[
      { title: "租户", render: (_, tenant) => <div className="management-member-identity">
        <strong>{tenant.name}</strong>
        <code>{tenant.tenant_id}</code>
        {compact && actions(tenant)}
      </div> },
      { title: "状态", width: compact ? 80 : "20%", render: (_, tenant) =>
        <ManagementStatus state={tenant.status}>{statusLabel[tenant.status]}</ManagementStatus> },
      ...(!compact ? [{ title: "操作", width: "30%", render: (_: unknown, tenant: ManagedTenant) => actions(tenant) }] : []),
    ]} />;
}
