import { useEffect, useState } from "react";
import { Alert, Button, Checkbox, Form, Input, Typography } from "antd";
import { ManagementClient, ManagementError } from "./client";
import { SafeConfirm } from "./workflow";

export function AccountFreeze({ client, subject }: { client: ManagementClient; subject: string }) {
  const [state, setState] = useState<Awaited<ReturnType<ManagementClient["accountAuthentication"]>>>();
  const [revision, reload] = useState(0);
  const [error, setError] = useState(""), [lastAudit, setAudit] = useState("");
  const [open, setOpen] = useState(false), [writing, setWriting] = useState(false);
  const [reason, setReason] = useState(""), [secured, setSecured] = useState(false);
  useEffect(() => {
    let active = true;
    setState(undefined); setError("");
    client.accountAuthentication(subject).then(result => { if (active) setState(result); })
      .catch(e => { if (active) setError(e instanceof ManagementError ? e.message : "读取认证状态失败。"); });
    return () => { active = false; };
  }, [client, subject, revision]);
  async function submit() {
    if (!state || writing || !reason.trim() || (state.frozen && !secured)) return;
    setWriting(true);
    try {
      const updated = await client.accountAuthentication(subject, { frozen: !state.frozen, version: state.version, reason, secured });
      setState(updated); setAudit(updated.auditId ?? ""); setError("");
    } catch (e) {
      setError(e instanceof ManagementError ? e.message : "操作结果未确认，请重新读取认证状态。");
      setState(undefined);
    } finally { setOpen(false); setWriting(false); setReason(""); setSecured(false); }
  }
  const action = state?.frozen ? "解冻认证" : "冻结认证";
  return <section aria-label="账号认证冻结">
    <Typography.Title level={4}>账号认证</Typography.Title>
    {error && <Alert type="error" showIcon message={error} />}
    {state && <p role="status">{state.frozen ? "认证已冻结" : "认证正常"} · 版本 {state.version}</p>}
    {lastAudit && <p role="status">已记录审计 {lastAudit}</p>}
    <Button disabled={writing || open} onClick={() => reload(v => v + 1)}>重新读取认证状态</Button>{" "}
    {state && <Button danger={!state.frozen} onClick={() => setOpen(true)}>{action}</Button>}
    <SafeConfirm open={open} title={action} okText={action} cancelText="取消" confirmLoading={writing}
      okButtonProps={{danger: !state?.frozen, disabled: !reason.trim() || (state?.frozen && !secured)}}
      onCancel={() => { if (!writing) { setOpen(false); setReason(""); setSecured(false); } }} onOk={() => void submit()}>
      <p>{state?.frozen ? "解冻后，用户需要重新登录。" : "冻结将结束此账号的现有会话，并阻止它登录任何租户。租户所有权会保留。"} 请在管理登录后的五分钟内提交。</p>
      <Form.Item label="操作原因" htmlFor="authentication-change-reason" required><Input.TextArea id="authentication-change-reason" value={reason} maxLength={256} onChange={e => setReason(e.target.value)} /></Form.Item>
      {state?.frozen && <Checkbox checked={secured} onChange={e => setSecured(e.target.checked)}>已确认账号凭据安全</Checkbox>}
    </SafeConfirm>
  </section>;
}
