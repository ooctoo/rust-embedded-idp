import { Button, Space, Table, Tag, Typography } from "antd";
import type { ManagedTenant } from "./client";

const state = {
  active: { label: "启用", color: "success" },
  suspended: { label: "暂停", color: "warning" },
  archived: { label: "已归档", color: "default" },
} as const;

export default function TenantListTable({ items, loading, select, edit }: {
  items: ManagedTenant[]; loading: boolean;
  select: (tenant: ManagedTenant) => void;
  edit: (tenant: ManagedTenant, trigger: HTMLElement) => void;
}) {
  // The server owns pagination and does not return totals.
  return <Table<ManagedTenant> rowKey="tenant_id" dataSource={items} loading={loading}
    pagination={false} scroll={{ x: 600 }} locale={{ emptyText: "没有符合条件的租户" }}
    columns={[
      { title: "租户", render: (_, t) => <>{t.name}<br /><Typography.Text type="secondary">{t.tenant_id}</Typography.Text></> },
      { title: "状态", dataIndex: "status", render: (_, t) => <Tag color={state[t.status].color}>{state[t.status].label}</Tag> },
      { title: "操作", render: (_, t) => <Space wrap>
        <Button onClick={() => select(t)} aria-label={`管理 ${t.name}`}>角色与成员</Button>
        <Button aria-label={`设置租户 ${t.name}`} onClick={event => edit(t, event.currentTarget)}>设置</Button>
      </Space> },
    ]} />;
}
