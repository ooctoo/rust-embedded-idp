import { ManagementStatus } from "./management-status";
import { useEffect, useRef, useState } from "react";
import { Alert, Button, Card, Checkbox, Form, Input, Select, Space, Switch, Typography } from "antd";
import { ManagementClient, ManagementError, type ManagedClient } from "./client";
import { channelNames, type LoginChannel, type LoginProfile } from "./oidc-profiles-client";
import { SafeConfirm } from "./workflow";

type Props = { client: ManagementClient; tenant: string; platform: boolean };
const nativeIdentity: Partial<Record<LoginChannel, string>> = {
  ios_https: "Apple Team ID 与 Bundle ID（如 ABCD123456.org.example.reports）",
  android_https: "应用包名@签名证书 SHA-256（64 位十六进制）",
  native_private: "应用反向域名（如 org.example.reports）",
};

function createProfile(base: ManagedClient, tenant: string): LoginProfile {
  return { client_id: base.client_id, tenant_id: tenant, login_entry: "", issuer: "", version: 0,
    channel: base.client_type === "profile_confidential" ? "web_bff" : "web_spa", application_identity: null, enabled: false,
    approved_redirect_uris: [...base.redirect_uris], redirect_uris: [...base.redirect_uris], approved_browser_origins: [], browser_origins: [] };
}

function parseOrigins(text: string) {
  return [...new Set(text.split(/\r?\n/).map(s => s.trim()).filter(Boolean))];
}

export function TenantLoginProfiles({client, tenant, platform}: Props) {
  const [id, setId] = useState("");
  const [draft, setDraft] = useState<LoginProfile>();
  const [base, setBase] = useState<ManagedClient>();
  const [originsText, setOriginsText] = useState("");
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [blocked, setBlocked] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [feedback, setFeedback] = useState<{type:"error"|"warning"|"success"; message:string}>();
  const generation = useRef(0);

  function clear() {
    generation.current++; setDraft(undefined); setBase(undefined); setOriginsText(""); setFeedback(undefined);
    setLoading(false); setSaving(false); setBlocked(false); setConfirm(false);
  }
  useEffect(() => { clear(); setId(""); return () => { generation.current++; }; }, [client, tenant, platform]);

  async function load() {
    clear(); const current = generation.current; const requested = id.trim(); setLoading(true);
    try {
      const [profile, registered] = await Promise.all([client.readLoginProfile(requested, tenant, platform),
        platform ? client.getClient(requested) : Promise.resolve(undefined)]);
      if (current !== generation.current) return;
      if (registered && !registered.client_type.startsWith("profile_")) throw new Error("该客户端使用原有登录配置。请在平台客户端管理中登记渠道专用客户端。");
      if (!profile && !registered) throw new Error("当前租户尚未获准使用该客户端。");
      const value = profile ?? createProfile(registered!, tenant);
      setDraft(value); setBase(registered); setOriginsText(value.approved_browser_origins.join("\n"));
    } catch (reason) {
      if (current !== generation.current) return;
      const message = reason instanceof ManagementError && reason.status === 404
        ? (platform ? "未找到专用客户端。请先在平台客户端管理中登记，并核对 ID。" : "此客户端尚未分配给当前租户。请核对 ID 或联系平台管理员。")
        : reason instanceof Error ? reason.message : "无法读取渠道配置。";
      setFeedback({type:"error", message});
    } finally { if (current === generation.current) setLoading(false); }
  }

  function edit(change: Partial<LoginProfile>) { setDraft(prev => prev && {...prev, ...change}); setFeedback(undefined); }
  function check() {
    if (!draft || blocked) return;
    let message: string | undefined;
    if (!draft.login_entry.trim() || !draft.issuer.trim()) message = "请填写已由宿主配置的入口 ID 和签发方地址。";
    else if (nativeIdentity[draft.channel] && !draft.application_identity?.trim()) message = "请填写并核实应用身份。";
    else if (!draft.approved_redirect_uris.length) message = "请至少核准一个客户端已登记的回调。";
    else if (draft.enabled && !draft.redirect_uris.length) message = "启用渠道时，请选择至少一个生效回调。";
    else if (draft.enabled && draft.channel === "web_spa" && !draft.browser_origins.length) message = "启用 SPA 渠道时，请选择至少一个生效的 HTTPS 来源。";
    else if (draft.approved_browser_origins.some(value => {
      try { const u = new URL(value); return u.protocol !== "https:" || u.origin !== value; } catch { return true; }
    })) message = "来源须为完整 HTTPS Origin，例如 https://reports.example，不能含路径或通配符。";
    if (message) { setFeedback({type:"error",message}); return; }
    setConfirm(true);
  }
  async function save() {
    if (!draft || saving || blocked) return;
    const current=generation.current;
    setSaving(true);
    try {
      const result = await client.writeLoginProfile(draft,platform);
      if (current !== generation.current) return;
      setDraft(result); setOriginsText(result.approved_browser_origins.join("\n"));
      setFeedback({type:"success",message:`已保存版本 ${result.version}。登录渠道当前${result.enabled ? "已启用" : "已停用"}。`});
    } catch(reason) {
      if (current !== generation.current) return;
      const stale = reason instanceof ManagementError && reason.status === 409;
      const unknown = !(reason instanceof ManagementError) || reason.status === 0 || reason.status >= 500;
      setBlocked(stale || unknown);
      setFeedback({type:stale || unknown ? "warning" : "error",message: stale ? "渠道版本已变化。请重新读取当前配置，再核对改动。" :
        unknown ? "保存结果待核实。请重新读取渠道后再操作。" : reason.message});
    } finally { if (current === generation.current) {setConfirm(false);setSaving(false);} }
  }
  const channels = Object.entries(channelNames).filter(([c]) => !base || (c === "web_bff") === (base.client_type === "profile_confidential"));
  return <Card>
    <Form layout="vertical" onFinish={load}><Form.Item label="专用客户端 ID" required>
      <Space.Compact style={{width:"100%"}}><Input aria-label="专用客户端 ID" autoComplete="off" maxLength={128} value={id} disabled={saving}
        onChange={e=>{clear();setId(e.target.value);}}/><Button htmlType="submit" disabled={!id.trim() || saving} loading={loading}>{draft || blocked ? "重新读取" : "读取渠道"}</Button></Space.Compact>
    </Form.Item></Form>
    {feedback && <Alert showIcon role={feedback.type==="success"?"status":"alert"} type={feedback.type} message={feedback.message}/>}
    {draft && <Form layout="vertical" onFinish={check} disabled={saving || blocked} style={{marginTop:16}}>
      <Typography.Paragraph>{draft.version ? <Typography.Text type="secondary">版本 {draft.version}</Typography.Text> : <ManagementStatus state="pending">待首次核准</ManagementStatus>}</Typography.Paragraph>
      {platform && !draft.version ? <>
        <Form.Item label="登录渠道" required><Select aria-label="登录渠道" value={draft.channel} options={channels.map(([value,label])=>({value,label}))}
          onChange={channel=>{edit({channel,application_identity:null,approved_browser_origins:[],browser_origins:[]});setOriginsText("");}}/></Form.Item>
        <Form.Item label="宿主登录入口 ID" required><Input aria-label="宿主登录入口 ID" value={draft.login_entry} maxLength={128} onChange={e=>edit({login_entry:e.target.value})}/></Form.Item>
        <Form.Item label="签发方地址" required><Input aria-label="签发方地址" value={draft.issuer} placeholder="https://idp.example" onChange={e=>edit({issuer:e.target.value})}/></Form.Item>
      </> : <Typography.Paragraph>{channelNames[draft.channel]} · {draft.login_entry}<br/><Typography.Text type="secondary">{draft.issuer}</Typography.Text></Typography.Paragraph>}
      {nativeIdentity[draft.channel] && <Form.Item label="核准的应用身份" extra={nativeIdentity[draft.channel]} required>
        <Input aria-label="核准的应用身份" readOnly={!platform} value={draft.application_identity ?? ""} onChange={e=>edit({application_identity:e.target.value})}/></Form.Item>}
      {platform && <Form.Item label="平台核准的回调" extra="从客户端登记的地址中选择。移出核准范围时，对应回调立即退出生效列表。">
        <Checkbox.Group aria-label="平台核准的回调" options={base?.redirect_uris ?? []} value={draft.approved_redirect_uris} onChange={v=>{
          const values=v.map(String);edit({approved_redirect_uris:values,redirect_uris:draft.redirect_uris.filter(r=>values.includes(r))});
        }}/></Form.Item>}
      {platform && draft.channel === "web_spa" && <Form.Item label="平台核准的 HTTPS Origin" extra="每行一个完整来源，含协议和必要的端口。">
        <Input.TextArea aria-label="平台核准的 HTTPS Origin" rows={2} spellCheck={false} value={originsText} onChange={e=>{
          const value=e.target.value;const origins=parseOrigins(value);setOriginsText(value);edit({approved_browser_origins:origins,browser_origins:draft.browser_origins.filter(v=>origins.includes(v))});
        }}/></Form.Item>}
      <Form.Item label="当前生效的回调" extra={!platform && "可在平台核准范围内启用或撤销地址。"}>
        <Checkbox.Group aria-label="当前生效的回调" options={draft.approved_redirect_uris} value={draft.redirect_uris} onChange={v=>edit({redirect_uris:v.map(String)})}/></Form.Item>
      {draft.channel === "web_spa" && <Form.Item label="当前生效的浏览器来源">
        <Checkbox.Group aria-label="当前生效的浏览器来源" options={draft.approved_browser_origins} value={draft.browser_origins} onChange={v=>edit({browser_origins:v.map(String)})}/></Form.Item>}
      <Form.Item label="允许通过此渠道登录"><Switch aria-label="允许通过此渠道登录" checked={draft.enabled} onChange={enabled=>edit({enabled})}/></Form.Item>
      <Button type="primary" htmlType="submit" disabled={blocked} loading={saving}>{platform ? "核对并保存核准范围" : "核对并保存渠道"}</Button>
    </Form>}
    {draft && <SafeConfirm open={confirm} title="确认变更登录渠道" okText="确认保存" cancelText="返回修改" confirmLoading={saving} onCancel={()=>setConfirm(false)} onOk={save}>
      <p>租户 <strong>{tenant}</strong> · 客户端 <strong>{draft.client_id}</strong></p>
      <p>{draft.enabled ? `将启用 ${draft.redirect_uris.length} 个回调。已移除的地址将立即停止接受新的授权和换码。` : "将停用此渠道。正在进行的授权和换码将无法完成。"}</p>
    </SafeConfirm>}
  </Card>;
}
