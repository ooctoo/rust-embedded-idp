import { ManagementStatus } from "./management-status";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Alert, Button, Card, Drawer, Form, Grid, Input, Space, Table, Typography } from "antd";
import { ManagementClient, ManagementError, type Account, type Member } from "./client";
import { useCursorPage } from "./pagination";
import { accountStatus, memberStatus, BindingDrawer, MembershipEditor } from "./member-editors";
import { AccountPicker } from "./tenants";
import { AdministratorDrawer } from "./administrators";
import { AccountSecurityDrawer, CreateAccount } from "./accounts";
import { discardChanges, ReadState, SafeConfirm, useWriteFeedback, WriteFeedback } from "./workflow";

function BindMember({ client, tenant, close }: { client: ManagementClient; tenant: string; close: () => void }) {
  const [account, setAccount] = useState<Account>();
  const [confirming, setConfirming] = useState(false);
  const [readError, setReadError] = useState<unknown>();
  const [current, setCurrent] = useState("");
  const [reading, setReading] = useState(false);
  const alive = useRef(true), sequence = useRef(0), readPending = useRef(false);
  useEffect(() => { alive.current = true; return () => { alive.current = false; sequence.current++; }; }, []);
  const write = useWriteFeedback(client);
  const reread = async () => {
    if (!account || write.busy || readPending.current) return;
    readPending.current = true; setReading(true); setReadError(undefined); setCurrent("");
    const revision = ++sequence.current;
    try {
      let member: Member | undefined;
      try { member = await client.getMember(tenant, account.account_id); }
      catch (reason) { if (!(reason instanceof ManagementError && reason.status === 404)) throw reason; await client.listMembers(tenant, account.email); }
      if (!alive.current || revision !== sequence.current) return;
      setCurrent(member ? `当前成员关系：${memberStatus[member.membership.status]}，版本 ${member.membership.version}` : "原用户当前未读取到本租户成员关系；回读不能证明此前请求归因。"); write.recovered();
    } catch (reason) { if (alive.current && revision === sequence.current) setReadError(reason); }
    finally { if (alive.current && revision === sequence.current) { readPending.current = false; setReading(false); } }
  };
  return <Drawer rootClassName="management-overlay management-workflow-editor" open title="绑定已有用户" width={620} onClose={() => { if (!write.busy && discardChanges(!!account || write.outcome === "unknown")) close(); }} closable={!write.busy} keyboard={!write.busy && !confirming} maskClosable={false}>
    <Typography.Paragraph>目标租户：{tenant}。复用全局账号 ID 与凭证，只建立本域成员关系，不自动授予业务或管理员权限。</Typography.Paragraph>
    <WriteFeedback state={write} />
    {!account ? <AccountPicker client={client} select={setAccount} /> : <>
      <Typography.Paragraph>用户：{account.email}（{account.account_id}）</Typography.Paragraph>
      {current && <Typography.Paragraph role="status">{current}</Typography.Paragraph>}
      <Space wrap><Button disabled={write.busy || write.blocked || reading} onClick={() => setConfirming(true)}>核对并绑定</Button><Button disabled={write.busy || reading} onClick={() => void reread()}>重新读取原成员</Button></Space>
      <ReadState loading={reading} error={readError} retry={() => void reread()} saved={!!write.success} />
    </>}
    <SafeConfirm open={confirming} title="确认绑定成员" okText="确认绑定" cancelText="返回修改" confirmLoading={write.busy} okButtonProps={{ disabled: write.blocked || reading }} onCancel={() => setConfirming(false)} onOk={async () => {
      if (!account || readPending.current) return;
      sequence.current++; setCurrent(""); setReadError(undefined);
      const response = await write.run(() => client.bindMember(tenant, account.account_id), `已确认关联 ${tenant} / ${account.account_id}；原账号与密码未更改。`);
      if (alive.current) { setConfirming(false); if (response.ok) void reread(); }
    }}>
      <Typography.Paragraph>租户：{tenant}<br />用户：{account?.email}（{account?.account_id}）</Typography.Paragraph>
      <Alert type="info" message="只建立有效成员关系，不自动分配角色" description="已有效的关系不变；暂停成员须使用恢复。已移除成员重新加入也不恢复旧角色或设备绑定。" />
    </SafeConfirm>
  </Drawer>;
}

function MemberTable({ client, tenant, email }: { client: ManagementClient; tenant: string; email: string }) {
  const load = useCallback((cursor?: string) => client.listMembers(tenant, email, cursor), [client, tenant, email]);
  const result = useCursorPage(load);
  const [subject, setSubject] = useState<Member>();
  const [relationship, setRelationship] = useState<string>();
  const [administrator, setAdministrator] = useState<string>();
  const [binding, setBinding] = useState(false);
  const [security, setSecurity] = useState<string>();
  const [creating, setCreating] = useState(false);
  const [notice, setNotice] = useState("");
  const trigger = useRef<HTMLElement | null>(null), refreshButton = useRef<HTMLButtonElement>(null);
  const state = client.getSnapshot(), enabled = state.capabilities!.tenancy_enabled;
  const platform = enabled && state.session!.tenant_id === "0";
  const close = () => {
    setSubject(undefined); setRelationship(undefined); setAdministrator(undefined); setBinding(false); setSecurity(undefined); setCreating(false); result.reload();
    requestAnimationFrame(() => (trigger.current?.isConnected ? trigger.current : refreshButton.current)?.focus());
  };
  const compact = Grid.useBreakpoint().md === false;
  const identity = (member: Member) => <div className="management-member-identity">
    <strong>{member.display_name || member.email}</strong>
    {member.display_name && member.display_name !== member.email && <span>{member.email}</span>}
    <code>{member.account_id}</code>
  </div>;
  const actions = (member: Member) => <Space wrap>
    <Button type="link" size="small" onClick={event => { trigger.current = event.currentTarget; setSubject(member); }} aria-label={`查看成员角色 ${member.email}`}>角色分配</Button>
    {state.session!.tenant_id === "0" && <Button type="link" size="small" onClick={event => { trigger.current = event.currentTarget; setAdministrator(member.account_id); }} aria-label={`管理管理员授权 ${member.email}`}>管理员授权</Button>}
    {state.session!.tenant_id === "0" && <Button type="link" size="small" onClick={event => { trigger.current = event.currentTarget; setSecurity(member.account_id); }} aria-label={`管理账号安全 ${member.email}`}>账号安全</Button>}
    {enabled && <Button type="link" size="small" onClick={event => { trigger.current = event.currentTarget; setRelationship(member.account_id); }} aria-label={`管理成员关系 ${member.email}`}>成员关系</Button>}
  </Space>;
  return <>
    {notice && <Alert type="success" role="status" showIcon message={notice} />}
    <Space wrap className="management-filter"><Button ref={refreshButton} disabled={result.loading} onClick={result.reload}>刷新成员</Button>
      {state.session!.tenant_id === "0" && <Button type="primary" onClick={event => { trigger.current = event.currentTarget; setCreating(true); }}>新建用户</Button>}
      {platform && <Button onClick={event => { trigger.current = event.currentTarget; setBinding(true); }}>绑定已有用户</Button>}
    </Space>
    <ReadState loading={result.loading} error={result.error} status={result.errorStatus} retry={result.reload} saved={!!notice} empty={!result.page?.items.length} emptyText={email ? "没有匹配此邮箱筛选的成员。" : "此域暂无成员。"}>
      <Table<Member> rowKey="account_id" dataSource={result.page?.items} pagination={false}
        scroll={compact ? undefined : { x: 760 }} columns={compact ? [
          { title: "成员", render: (_, member) => <div className="management-member-summary">
            {identity(member)}
            <Space wrap size={[16, 4]}><span>账号：<ManagementStatus state={member.status}>{accountStatus[member.status]}</ManagementStatus></span>
              <span>成员关系：<ManagementStatus state={member.membership.status}>{memberStatus[member.membership.status]}</ManagementStatus></span></Space>
            {actions(member)}
          </div> },
        ] : [
          { title: "成员", render: (_, member) => identity(member) },
          { title: "全局账号状态", render: (_, member) => <ManagementStatus state={member.status}>{accountStatus[member.status]}</ManagementStatus> },
          { title: "本域成员关系", render: (_, member) => <ManagementStatus state={member.membership.status}>{memberStatus[member.membership.status]}</ManagementStatus> },
          { title: "操作", render: (_, member) => actions(member) },
      ]} />
    </ReadState>{result.controls}
    {subject && <BindingDrawer key={`${tenant}:${subject.account_id}`} client={client} tenant={tenant} subject={subject} close={close} />}
    {administrator && <AdministratorDrawer key={`${tenant}:${administrator}`} client={client} tenant={tenant} subject={administrator} close={close} />}
    {relationship && <MembershipEditor key={`${tenant}:${relationship}`} client={client} tenant={tenant} subject={relationship} close={close} changed={result.reload} />}
    {security && <AccountSecurityDrawer client={client} subject={security} close={close} />}
    {creating && <CreateAccount client={client} tenant={tenant} close={close} created={member => setNotice(`已确认创建账号及 ${tenant} 成员：${member.email}（${member.account_id}），尚未分配业务角色。`)} />}
    {binding && <BindMember key={tenant} client={client} tenant={tenant} close={close} />}
  </>;
}

export function MemberRoles({ client, tenant }: { client: ManagementClient; tenant: string }) {
  const [query, setQuery] = useState({ email: "", revision: 0 });
  const [form] = Form.useForm(); const id = useId();
  return <Card className="management-card management-workflow-page">
    <Form name={`member-search-${id}`} form={form} layout="inline" className="management-filter" onFinish={(values: { email?: string }) => setQuery(value => ({ email: values.email?.trim() ?? "", revision: value.revision + 1 }))}>
      <Form.Item name="email" label="邮箱"><Input allowClear maxLength={320} /></Form.Item><Space wrap><Button htmlType="submit">查询</Button><Button onClick={() => { form.resetFields(); setQuery(value => ({ email: "", revision: value.revision + 1 })); }}>重置筛选</Button></Space>
    </Form>
    <MemberTable key={`${tenant}:${JSON.stringify(query)}`} client={client} tenant={tenant} email={query.email} />
  </Card>;
}
