import {useEffect, useRef, useState} from "react";
import {Alert, Button, Card, Col, Form, Input, Row, Select, Space, Typography} from "antd";
import {ManagementClient, type BrandingFields, type BrandingSnapshot} from "./client";
import {ReadState, SafeConfirm, useWriteFeedback, WriteFeedback} from "./workflow";

function validation(theme: BrandingFields) {
  for (const [value, max, label] of [[theme.display_name,80,"显示名称"],[theme.tagline,160,"简短说明"]] as const) {
    if (value && ([...value].length > max || /[\u0000-\u001f\u007f-\u009f]/.test(value))) return label + "含有控制字符或超过 " + max + " 个字符。";
  }
  const color = theme.primary_color;
  if (color) {
    if (!/^#[a-f\d]{6}$/i.test(color)) return "主色请使用六位色值，例如 #405B83。";
    const [r,g,b] = [1,3,5].map(i => {
      const s = parseInt(color.slice(i,i+2),16)/255;
      return s <= 0.04045 ? s/12.92 : ((s+0.055)/1.055)**2.4;
    });
    if (1.05/(0.2126*r + 0.7152*g + 0.0722*b + 0.05) < 4.5) return "主色与白色的对比度须至少为 4.5:1，请选较深的颜色。";
  }
}

export function TenantBranding({client,tenant,tenantName}: {client:ManagementClient;tenant:string;tenantName:string}) {
  const [saved,setSaved] = useState<BrandingSnapshot>();
  const [draft,setDraft] = useState<BrandingFields>();
  const [reload,setReload] = useState(0);
  const [loading,setLoading] = useState(true);
  const [readError,setReadError] = useState<unknown>();
  const [logo,setLogo] = useState("");
  const [logoError,setLogoError] = useState(false);
  const [confirm,setConfirm] = useState<"publish"|"rollback">();
  const write = useWriteFeedback(client);
  const fileInput = useRef<HTMLInputElement>(null);
  useEffect(() => {
    let live = true;
    setLoading(true); setReadError(undefined);
    client.getBranding(tenant).then(result => {
      if (live) {setSaved(result); setDraft(result.draft); write.recovered();}
    }).catch(e=>{if (live) setReadError(e);}).finally(()=>{if (live) setLoading(false);});
    return () => {live = false;};
  },[client, tenant, reload]);
  const logoId = draft?.logo_asset_id;
  useEffect(() => {
    let live = true; let url = "";
    setLogo(""); setLogoError(false);
    if (logoId) client.previewBrandingLogo(tenant,logoId).then(blob=>{
      if (live) {url = URL.createObjectURL(blob); setLogo(url);}
    }).catch(()=>{if (live) setLogoError(true);});
    return () => {live=false; if (url) URL.revokeObjectURL(url);};
  },[client, tenant, logoId, reload]);

  function edit(patch: Partial<BrandingFields>) {
    setDraft(previous => previous && {...previous,...patch}); write.edit();
  }
  async function update(action: "draft"|"publish"|"rollback") {
    if (!saved || !draft) return;
    const messages = {draft:"品牌草稿已保存。",publish:"品牌已发布。",rollback:"已恢复上一版品牌。"};
    const result = await write.run(()=>client.updateBranding(saved,action,draft),messages[action]);
    setConfirm(undefined);
    if (result.ok) {setSaved(result.value); setDraft(result.value.draft);}
  }
  async function upload(file?: File) {
    if (!saved || !file) return;
    const result = await write.run(()=>client.uploadBrandingLogo(saved,file),"Logo 已上传，请保存草稿。");
    if (result.ok) setDraft(previous=>previous && {...previous,logo_asset_id:result.value});
  }

  const dirty = saved && draft && Object.keys(saved.draft).some(k=>
    saved.draft[k as keyof BrandingFields] !== draft[k as keyof BrandingFields]);
  const invalid = draft && validation(draft);
  const locked = write.busy || write.blocked || loading;
  const english = draft?.locale === "en";
  const accent = draft?.primary_color && /^#[a-f\d]{6}$/i.test(draft.primary_color) ? draft.primary_color : "#405b83";
  return <ReadState loading={loading} error={readError} retry={()=>setReload(n=>n+1)}>
    {saved && draft && <>
      <WriteFeedback state={write}/>
      <Row gutter={[16,16]}>
        <Col xs={24} lg={14}><Card title="品牌草稿" extra={<Button disabled={write.busy} onClick={()=>{
          if (!dirty || window.confirm("重新读取会放弃未保存的品牌修改。继续？")) setReload(n=>n+1);
        }}>重新读取品牌</Button>}>
          <Form layout="vertical" disabled={locked} onFinish={()=>update("draft")} data-management-unsaved={!!dirty}>
            <Form.Item label="显示名称"><Input aria-label="显示名称" value={draft.display_name ?? ""} placeholder="使用租户名称" aria-description="最多 80 个字符"
              onChange={e=>edit({display_name:e.target.value || null})}/></Form.Item>
            <Form.Item label="简短说明"><Input aria-label="简短说明" value={draft.tagline ?? ""} aria-description="最多 160 个字符"
              onChange={e=>edit({tagline:e.target.value || null})}/></Form.Item>
            <Form.Item label="登录页语言" htmlFor="branding-language">
              <Select<NonNullable<BrandingFields["locale"]> | ""> id="branding-language" virtual={false}
                value={draft.locale ?? ""} disabled={locked} onChange={locale => edit({locale: locale || null})}
                options={[{value: "", label: "平台默认"}, {value: "zh-CN", label: "简体中文"}, {value: "en", label: "English"}]}/>
            </Form.Item>
            <Form.Item label="品牌主色" extra="输入与白色对比清晰的六位色值，留空使用平台主题。">
              <Input aria-label="品牌主色" value={draft.primary_color ?? ""} placeholder="#405B83" maxLength={7}
                onChange={e=>edit({primary_color:e.target.value || null})}/></Form.Item>
            <Form.Item label="登录页 Logo" extra="单帧 PNG，最多 256 KiB、512 × 512 像素。">
              <Space wrap><Button disabled={locked} onClick={() => fileInput.current?.click()}>上传 Logo</Button>
                <input ref={fileInput} hidden aria-label="上传登录页 Logo" type="file" accept="image/png" disabled={locked}
                onChange={e=>{const file=e.target.files?.[0]; e.target.value=""; void upload(file);}}/>
                {draft.logo_asset_id && <Button onClick={()=>edit({logo_asset_id:null})}>移除 Logo</Button>}</Space></Form.Item>
            {invalid && <Alert role="alert" type="warning" message={invalid}/>}
            <Button style={{marginTop:12}} type="primary" htmlType="submit" disabled={locked || !!invalid || !dirty}>保存品牌草稿</Button>
          </Form>
        </Card></Col>
        <Col xs={24} lg={10}><Card title="草稿预览">
          <div role="region" aria-label="登录页外观预览" lang={english?"en":"zh-CN"}
            style={{borderTop:"5px solid "+accent,borderRadius:6,padding:"16px 8px",overflowWrap:"anywhere"}}>
            {logo && <img src={logo} alt="品牌 Logo 预览" style={{maxWidth:160,maxHeight:64}}/>}
            {logoError && <Alert role="alert" type="warning" message="无法读取本次 Logo 预览。"/>}
            <p><strong>{draft.display_name || tenantName}</strong></p><Typography.Title level={3}>{english?"Sign in":"登录"}</Typography.Title>
            {draft.tagline && <p>{draft.tagline}</p>}
            <div aria-hidden="true">
              {[english?"Email":"邮箱",english?"Password":"密码"].map(label=><div key={label} style={{margin:"12px 0"}}>
                <span>{label}</span><div style={{height:32,border:"1px solid var(--management-border, #9aa8ba)",borderRadius:4}}/></div>)}
              <div style={{color:"white",background:"var(--management-primary, #405b83)",textAlign:"center",borderRadius:4,padding:8}}>{english?"Sign in":"登录"}</div>
            </div>
          </div>

        </Card></Col>
      </Row>
      <Card title="发布状态" style={{marginTop:16}}>
        <p>{saved.published ? "当前发布版本 "+saved.published.version+(saved.published.display_name ? " · "+saved.published.display_name : "") : "当前使用平台主题。"}</p>
        {saved.previous_published && <p>上一发布版本 {saved.previous_published.version}{saved.previous_published.display_name && " · "+saved.previous_published.display_name}</p>}
        <Space wrap><Button type="primary" disabled={locked || !!dirty} onClick={()=>setConfirm("publish")}>发布已保存草稿</Button>
          <Button disabled={locked || !!dirty || !saved.previous_published} onClick={()=>setConfirm("rollback")}>回滚到上一版</Button>
        </Space>
      </Card>
      <SafeConfirm open={!!confirm} title={confirm==="rollback" ? "确认回滚品牌" : "确认发布品牌"} cancelText="返回"
        okText={confirm==="rollback" ? "确认回滚" : "确认发布"} confirmLoading={write.busy}
        onCancel={()=>setConfirm(undefined)} onOk={()=>confirm && update(confirm)}>
        {confirm==="rollback" ? "将恢复上一个已发布版本，已保存草稿仍可继续编辑。" : "已保存草稿将用于此租户之后打开的业务登录页。"}
      </SafeConfirm>
    </>}
  </ReadState>;
}
