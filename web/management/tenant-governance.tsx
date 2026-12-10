import { useEffect, useId, useRef, useState } from "react";
import { Alert, Button, Card, Checkbox, Form, Input, Space, Spin, Typography } from "antd";
import { ManagementClient, type Account, type GovernanceAction, type GovernanceSummary } from "./client";
import { MemberDirectorySearch } from "./tenant-member-directory";
import { TenantRegistrationSettings } from "./tenant-registration-policy";
import { SafeConfirm, useWriteFeedback, WriteFeedback } from "./workflow";

const labels: Record<GovernanceAction, string> = {
  "claim-owner": "指定首任所有者", "transfer-owner": "转移所有权", appoint: "任命管理员",
  "remove-admin": "移除管理员权限", archive: "归档租户", recover: "恢复租户所有权",
};
const effects: Record<GovernanceAction, string> = {
  "claim-owner": "本租户管理员中首个成功提交的人决定首任所有者。提交后关闭首次指定入口。",
  "transfer-owner": "原所有者将成为普通成员，独立授予的业务权限保留。",
  appoint: "该成员将获得本租户的日常管理权限。",
  "remove-admin": "该账号保留成员身份与独立授予的业务权限。",
  archive: "归档后将停止本租户的登录、管理和报告访问，已有会话及注册链接失效。",
  recover: "平台将记录此次代办及原因。恢复所有权后，租户状态保持原值。",
};

export function TenantGovernance({ client, tenant }: { client: ManagementClient; tenant: string }) {
  const [summary, setSummary] = useState<GovernanceSummary>();
  const [revision, setRevision] = useState(0);
  const [reading, setReading] = useState(true);
  const [error, setError] = useState("");
  const [action, setAction] = useState<GovernanceAction>();
  const [target, setTarget] = useState<Account>();
  const [reason, setReason] = useState("");
  const [prepare, setPrepare] = useState(false);
  const [email, setEmail] = useState("");
  const [matches, setMatches] = useState<Account[]>([]);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [auditId, setAuditId] = useState("");
  const [accessChanged, setAccessChanged] = useState(false);
  const searchGeneration = useRef(0);
  const write = useWriteFeedback(client);
  const formId = useId();

  useEffect(() => {
    let current = true;
    setReading(true); setError(""); setAction(undefined);
    client.governanceSummary(tenant).then(value => {
      if (current) { setSummary(value); write.recovered(); }
    }).catch(reason => { if (current) setError(reason.message || "读取租户治理状态失败。"); })
      .finally(() => { if (current) setReading(false); });
    return () => { current = false; searchGeneration.current++; };
  }, [tenant, client, revision]);

  function choose(next: GovernanceAction) {
    searchGeneration.current++;
    setAction(next); setTarget(undefined); setReason(""); setPrepare(false); setMatches([]);
    setEmail(""); setSearchError(""); setSearching(false); setAuditId("");
  }
  async function search() {
    if (!email.trim()) return;
    const generation = ++searchGeneration.current;
    setSearching(true); setTarget(undefined); setMatches([]); setSearchError("");
    try {
      const page = await client.listPlatformAccounts(email.trim());
      if (generation !== searchGeneration.current) return;
      setMatches(page.items);
      if (!page.items.length) setSearchError("没有找到使用该邮箱的有效账号。");
    } catch (e) { if (generation === searchGeneration.current) setSearchError(e instanceof Error ? e.message : "查询失败。"); }
    finally { if (generation === searchGeneration.current) setSearching(false); }
  }
  async function submit() {
    if (!action || !summary || (action !== "archive" && !target)) return;
    const result = await write.run(() => client.changeGovernance(summary, action, target?.account_id ?? "", reason, prepare), "已提交治理变更。");
    setConfirm(false);
    if (!result.ok) return;
    setAuditId(result.value.audit_id);
    const changed = client.getSnapshot().session?.tenant_id === tenant && (action === "archive" || (action === "transfer-owner" && summary.is_owner));
    setAccessChanged(changed);
    // The completed transfer or archive can revoke this management session.
    // Keep the receipt visible instead of immediately issuing an unauthorized read.
    if (!changed) setRevision(value => value + 1);
  }
  const available = summary && ([
    [summary.can_claim, "claim-owner"], [summary.can_transfer, "transfer-owner"], [summary.can_manage_admins, "appoint"],
    [summary.can_manage_admins, "remove-admin"], [summary.can_recover, "recover"], [summary.can_archive, "archive"],
  ] as const).filter(([allowed]) => allowed);
  const requiresReason = action === "recover" || action === "archive";
  return <div className="tenant-governance-page">
    <WriteFeedback state={write} />
    {auditId && <Typography.Text>审计记录：<code>{auditId}</code></Typography.Text>}
    {accessChanged ? <Alert showIcon type="info" message="当前账号的租户管理权限已变更，请重新登录。" />
      : error ? <Alert showIcon role="alert" type="error" message={error} action={<Button onClick={() => setRevision(v => v + 1)}>重新读取</Button>} />
      : !summary ? <div role="status"><Spin /> 正在读取租户治理状态…</div> : <>
      <Card className="tenant-settings-card" title="所有权与管理员" extra={<Button type="link" disabled={write.busy} loading={reading} onClick={() => setRevision(v => v + 1)}>重新读取</Button>}>
        <dl className="tenant-owner-summary">
          <div><dt>我的身份</dt><dd>{summary.is_owner ? "所有者" : summary.is_tenant_admin ? "租户管理员" : "平台代办"}</dd></div>
          {!summary.is_owner && <div><dt>所有者账号</dt>
            <dd>{summary.state === "legacy_unclaimed" ? "尚未指定" : <code>{summary.owner_account_id}</code>}</dd></div>}
        </dl>
        <Space wrap>{available?.map(([, name]) => <Button key={name} type={name === action ? "primary" : "default"}
          danger={name === "archive"} disabled={reading || write.busy || write.blocked} onClick={() => choose(name)}>{labels[name]}</Button>)}</Space>
      </Card>
      {action && <Card title={labels[action]}>
        <Typography.Paragraph>{effects[action]}</Typography.Paragraph>
        {action === "recover" && !summary.can_archive && <Checkbox checked={prepare} disabled={write.busy} onChange={e => {
          choose("recover"); setPrepare(e.target.checked);
        }}>当前租户已暂停或归档且无合格成员，为其他有效账号建立成员关系</Checkbox>}
        {action !== "archive" && (!prepare ? <MemberDirectorySearch client={client} tenant={tenant} refreshKey={revision}
          renderMemberActions={member => member.account_id === summary.owner_account_id ? <Typography.Text type="secondary">所有者</Typography.Text> :
            <Button disabled={write.busy || member.status !== "active" || member.membership.status !== "active"} onClick={() => setTarget(member)}>
              {target?.account_id === member.account_id ? "已选择" : "选择此成员"}</Button>} />
          : <Form layout="vertical" onFinish={search}>
            <Form.Item label="平台账号邮箱" htmlFor={formId + "-email"}><Input id={formId + "-email"} type="email" value={email} onChange={e => { searchGeneration.current++; setSearching(false); setTarget(undefined); setMatches([]); setEmail(e.target.value); }} /></Form.Item>
            <Button htmlType="submit" loading={searching}>查找账号</Button>
            {searchError && <p role="status">{searchError}</p>}
            {matches.map(row => <Button key={row.account_id} onClick={() => setTarget(row)}>{row.email}</Button>)}
          </Form>)}
        {target && <p>已选择 <strong>{target.display_name || target.email}</strong>　<code>{target.account_id}</code></p>}
        {requiresReason && <Form.Item label="操作原因" htmlFor={formId + "-reason"}><Input.TextArea id={formId + "-reason"} maxLength={512} value={reason} onChange={e => setReason(e.target.value)} /></Form.Item>}
        <Button type="primary" danger={action === "archive" || action === "remove-admin"} disabled={write.busy || write.blocked || action !== "archive" && !target || requiresReason && !reason.trim()}
          onClick={() => setConfirm(true)}>核对并继续</Button>
      </Card>}
      {client.registrationPolicyEnabled && <TenantRegistrationSettings key={tenant} client={client} tenant={tenant}/>}
    </>}
    {action && <SafeConfirm open={confirm} title={"确认" + labels[action]} okText={labels[action]} cancelText="返回"
      confirmLoading={write.busy} onCancel={() => setConfirm(false)} onOk={submit}>
      <p>租户：<strong>{tenant}</strong></p>
      {target && <p>目标账号：{target.email}（{target.account_id}）</p>}
      {reason && <p>原因：{reason}</p>}
      <p>{effects[action]}</p>
    </SafeConfirm>}
  </div>;
}
