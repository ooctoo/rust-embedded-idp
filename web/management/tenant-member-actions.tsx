import { useCallback, useRef, useState } from "react";
import { Button, Space } from "antd";
import type { ManagementClient, Member } from "./client";
import { BindingDrawer, MembershipEditor } from "./member-editors";
import { readTenantMemberScope, useTenantMemberScope } from "./tenant-member-scope";

export interface TenantMemberActionsProps {
  client: ManagementClient;
  tenant: string;
  member: Readonly<Member>;
  /** Opt in to member pause/restore. Permanent removal is not exposed. */
  status?: boolean;
  /** Opt in to business role assignment/revocation, not privileged admin grants. */
  roles?: boolean;
  /** Called when the confirmed status change's drawer closes in the same session. */
  onStatusChanged?: () => void;
}

function Actions({ client, tenant, member, status, roles, onStatusChanged, scopeKey }: TenantMemberActionsProps & { scopeKey: string }) {
  const [drawer, setDrawer] = useState<"status" | "roles">();
  const trigger = useRef<HTMLElement | null>(null);
  const statusChanged = useRef(false);
  const canWrite = useCallback(() => readTenantMemberScope(client, tenant).key === scopeKey, [client, tenant, scopeKey]);
  const close = () => {
    setDrawer(undefined);
    if (statusChanged.current) {
      statusChanged.current = false;
      if (canWrite()) onStatusChanged?.();
    }
    requestAnimationFrame(() => { if (canWrite() && trigger.current?.isConnected) trigger.current.focus(); });
  };
  return <Space wrap className="embedded-idp-tenant-member-actions">
    {status && <Button aria-label={`管理成员关系 ${member.email}`} onClick={event => {
      if (canWrite()) { trigger.current = event.currentTarget; setDrawer("status"); }
    }}>成员关系</Button>}
    {roles && <Button aria-label={`查看成员角色 ${member.email}`} onClick={event => {
      if (canWrite()) { trigger.current = event.currentTarget; setDrawer("roles"); }
    }}>角色分配</Button>}
    {drawer === "status" && status && <MembershipEditor client={client} tenant={tenant} subject={member.account_id}
      close={close} embedded changed={() => { statusChanged.current = true; }} allowRemove={false} canWrite={canWrite} />}
    {drawer === "roles" && roles && <BindingDrawer client={client} tenant={tenant} subject={member} close={close} embedded canWrite={canWrite} />}
  </Space>;
}

/** Optional write UI for one tenant member. Service authorization remains authoritative. */
export function TenantMemberActions(props: TenantMemberActionsProps) {
  const { client, tenant, member, status, roles } = props;
  const { key } = useTenantMemberScope(client, tenant);
  if (!key || (!status && !roles) || !member.account_id ||
      member.membership.tenant_id !== tenant || member.membership.account_id !== member.account_id) return null;
  return <Actions key={JSON.stringify([key, member.account_id, !!status, !!roles])} {...props} scopeKey={key} />;
}
