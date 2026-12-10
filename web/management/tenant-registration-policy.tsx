import {useEffect, useId, useState, type FormEvent} from "react";
import {Alert, Button, Card, Checkbox, Input, Select, Space, Switch} from "antd";
import {ManagementClient, type RegistrationPolicy} from "./client";
import {discardChanges, SafeConfirm, useWriteFeedback, WriteFeedback} from "./workflow";
import "./tenant-settings.css";

export function TenantRegistrationSettings({client, tenant}: {client: ManagementClient; tenant: string}) {
  const [saved, setSaved] = useState<RegistrationPolicy>();
  const [draft, setDraft] = useState<RegistrationPolicy>();
  const [generation, setGeneration] = useState(0);
  const [problem, setProblem] = useState("");
  const [rotate, setRotate] = useState(false);
  const [invitation, setInvitation] = useState<{value: string | null; expires: number}>();
  const write = useWriteFeedback(client);
  const id = useId();
  useEffect(() => {
    let current = true;
    setSaved(undefined); setDraft(undefined); setProblem(""); setInvitation(undefined);
    client.tenantRegistrationPolicy(tenant).then(value => {
      if (current) {setSaved(value); setDraft(value); write.recovered();}
    }).catch(e => {if (current) setProblem(e.message || "读取注册规则失败。");});
    return () => {current = false;};
  }, [client, tenant, generation]);
  const dirty = JSON.stringify(saved) !== JSON.stringify(draft);
  const locked = write.busy || write.blocked || !!problem;
  function change(patch: Partial<RegistrationPolicy>) {
    if (!draft || locked) return;
    write.edit();
    setDraft({...draft, ...patch});
  }
  async function save(e: FormEvent) {
    e.preventDefault(); if (!draft || !saved || !dirty) return;
    const result = await write.run(() => client.updateRegistrationPolicy(draft, saved), "注册规则已保存。");
    if (result.ok) {setSaved(result.value); setDraft(result.value); setInvitation(undefined);}
  }
  async function issue() {
    if (!saved) return;
    setInvitation(undefined);
    const key = crypto.randomUUID();
    const result = await write.run(() => client.rotateJoinLink(saved, key), "已生成新的邀请。");
    setRotate(false);
    if (result.ok) {
      setInvitation(result.value);
      // Rotation can also advance the policy version.
      try {const current = await client.tenantRegistrationPolicy(tenant); setSaved(current); setDraft(current);}
      catch {setProblem("邀请已生成。再次修改规则前，请重新读取最新版本。");}
    }
  }
  return <Card className="tenant-settings-card" title="自主注册规则" extra={<Button type="link" disabled={write.busy} onClick={() => {
    if (discardChanges(dirty, "重新读取会放弃未保存的注册规则。继续？")) setGeneration(n => n + 1);
  }}>重新读取规则</Button>}>
    <WriteFeedback state={write}/>
    {problem && <Alert type="error" role="alert" showIcon message={problem}/>}
    {!draft && !problem && <span role="status">正在读取注册规则…</span>}
    {draft && <form className="tenant-policy-form" data-management-unsaved={dirty} onSubmit={save}>
      <div className="tenant-policy-row">
        <label htmlFor={id + "-open"}>开放此租户注册</label>
        <div className="tenant-policy-toggle">
          <Switch id={id + "-open"} aria-label="开放此租户注册" checked={draft.allow_registration}
            disabled={locked} onChange={checked => change({allow_registration: checked})}/>
          {!draft.allow_registration && <span className="tenant-setting-help">关闭期间仍可配置下方规则。</span>}
        </div>
      </div>
      <div className="tenant-policy-row">
        <span className="tenant-setting-label" id={id + "-channels"}>注册入口</span>
        <div role="group" aria-labelledby={id + "-channels"} className="tenant-policy-channels">
          {["join_link", ...draft.allowed_fixed_entries.map(entry => `fixed_signup(${entry})`)].map(channel =>
            <Checkbox key={channel} checked={draft.channels.includes(channel)} disabled={locked} onChange={event => change({
              channels: event.target.checked ? [...draft.channels, channel] : draft.channels.filter(c => c !== channel),
            })}>{channel === "join_link" ? "专属邀请链接" : "固定产品入口 · " + channel.slice(13, -1)}</Checkbox>)}
        </div>
      </div>
      <div className="tenant-policy-row">
        <label htmlFor={id + "-proof"}>邮箱验证</label>
        <Select<RegistrationPolicy["email_proof"]> id={id + "-proof"} value={draft.email_proof} disabled={locked} virtual={false}
          onChange={email_proof => change({email_proof})} options={[
            {value: "verified_account", label: "使用已验证的账号邮箱"},
            {value: "fresh_challenge", label: "加入时重新验证邮箱"},
          ]}/>
      </div>
      <div className="tenant-policy-row">
        <label htmlFor={id + "-username"}>租户用户名</label>
        <Select<RegistrationPolicy["username_mode"]> id={id + "-username"} value={draft.username_mode}
          disabled={locked} virtual={false} onChange={username_mode => change({username_mode})} options={[
            {value: "off", label: "关闭"}, {value: "optional", label: "选填"}, {value: "required", label: "加入时必填"},
          ]}/>
      </div>
      <div className="tenant-policy-row">
        <span className="tenant-setting-label" id={id + "-domains"}>允许的邮箱域</span>
        <div className="tenant-policy-domains" role="group" aria-labelledby={id + "-domains"}>
          {!draft.email_domains.length && <span className="tenant-setting-help">未限定邮箱域，所有已验证邮箱均可申请。</span>}
          {draft.email_domains.map((rule, i) => <div className="tenant-policy-domain" key={i}>
            <Input aria-label={`邮箱域 ${i + 1}`} value={rule.domain} disabled={locked} required placeholder="school.example"
              onChange={event => change({email_domains: draft.email_domains.map((r, j) => j === i ? {...r, domain: event.target.value} : r)})}/>
            <Checkbox checked={rule.include_subdomains} disabled={locked} onChange={event => change({
              email_domains: draft.email_domains.map((r, j) => j === i ? {...r, include_subdomains: event.target.checked} : r),
            })}>包括子域</Checkbox>
            <Button type="link" disabled={locked} aria-label={`删除邮箱域 ${i + 1}`} onClick={() => change({
              email_domains: draft.email_domains.filter((_, j) => j !== i),
            })}>删除</Button>
          </div>)}
          <Button disabled={locked || draft.email_domains.length >= 64} onClick={() => change({
            email_domains: [...draft.email_domains, {domain: "", include_subdomains: false}],
          })}>添加邮箱域</Button>
        </div>
      </div>
      {draft.member_self_service !== undefined && <div className="tenant-policy-row">
        <label htmlFor={id + "-self-service"}>允许普通成员在账号中心查看本租户</label>
        <div className="tenant-policy-toggle">
          <Switch id={id + "-self-service"} aria-label="允许普通成员在账号中心查看本租户" checked={draft.member_self_service}
            disabled={locked} onChange={checked => change({member_self_service: checked})}/>
          <span className="tenant-setting-help">成员可查看自己在本租户的成员关系，并按租户规则设置用户名或退出。</span>
        </div>
      </div>}
      <div className="tenant-settings-actions">
        <Button htmlType="submit" type="primary" disabled={!dirty || locked}>保存注册规则</Button>
        <Button disabled={dirty || locked || !saved?.allow_registration || !saved.channels.includes("join_link")}
          onClick={() => setRotate(true)}>生成新邀请</Button>
      </div>
    </form>}
    {invitation && <Alert type="success" showIcon message="租户邀请" description={invitation.value ? <Space direction="vertical">
      <span>请将邀请发给需要加入的人。接收者可在个人门户输入。有效期至 {new Date(invitation.expires * 1000).toLocaleString()}。</span>
      <Input aria-label="租户邀请" readOnly autoComplete="off" value={invitation.value} onFocus={e => e.target.select()}/>
      <Button onClick={() => setInvitation(undefined)}>我已保存，隐藏邀请</Button>
    </Space> : "此邀请已签发，无法再次读取。需要分享时请生成新邀请。"}/>}
    <SafeConfirm open={rotate} title="生成新邀请" okText="生成邀请" cancelText="返回" confirmLoading={write.busy}
      onOk={issue} onCancel={() => setRotate(false)}>此操作立即使「{tenant}」此前的邀请失效。新邀请只在本次响应中显示。</SafeConfirm>
  </Card>;
}
