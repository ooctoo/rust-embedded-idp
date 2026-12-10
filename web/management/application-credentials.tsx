import { useCallback, useEffect, useRef, useState } from "react";
import { Button, Card, Checkbox, Descriptions, Drawer, Form, Input, Modal, Select, Space, Table, Typography } from "antd";
import { ManagementClient, integrationScopes, type IntegrationScope, type ApplicationAuthMode, type ApplicationAuthMethod, type ApplicationAuthSettings, type ApplicationMaterial, type ApplicationKeyUsage, type ApplicationService, type CredentialChange, type ServiceBinding, type ServiceBindingInput } from "./client";
import { ManagementStatus } from "./management-status";
import { useCursorPage } from "./pagination";
import { failureMessage, ReadState, SafeConfirm, useWriteFeedback, WriteFeedback } from "./workflow";

const actionLabels = {register:"登记并签发", issue:"签发凭证", rotate:"轮换凭证", revoke:"撤销凭证", disable:"停用服务"} as const;
const keyStatuses = {current:"生效中", retiring:"轮换过渡期", expired:"已过期", revoked:"已撤销", retired:"已退役"} as const;
type Registration = {name: string; bindings: ServiceBindingInput[]; read_user_info?: boolean};
type ExistingChange = Exclude<CredentialChange, {kind:"register"}>;
const formatTime = (epoch: number) => new Date(epoch * 1000).toLocaleString();

const scopeLabels: Record<IntegrationScope, string> = {
  "decisions.check": "业务权限决策",
  "userinfo.profile": "姓名",
  "userinfo.email": "邮箱",
  "userinfo.entitlements": "角色与权限",
};

function ScopeChecks({value, onChange}: {value?: IntegrationScope[]; onChange?: (scopes: IntegrationScope[]) => void}) {
  return <Checkbox.Group value={value ?? []} onChange={onChange}
    options={integrationScopes.map(scope => ({value:scope,label:scopeLabels[scope]}))}/>;
}

function BindingDetails({binding}: {binding: ServiceBinding}) {
  return <Descriptions size="small" column={1} title={binding.business_id + " / " + binding.token_profile}
    items={[{key:"client",label:"登录客户端",children:<code>{binding.client_id}</code>},
      {key:"issuer",label:"签发者",children:<code>{binding.issuer}</code>},
      {key:"audience",label:"受众",children:<code>{binding.audience}</code>}]}/>;
}

function RegisterService({client, tenant, busy, cancel, register}: {
  client: ManagementClient; tenant: string; busy: boolean; cancel: () => void; register: (v: Registration) => void;
}) {
  const [form] = Form.useForm<Registration>();
  const [preview, setPreview] = useState<{values: Registration; bindings: ServiceBinding[]}>();
  const [checking, setChecking] = useState(false);
  const [directory, setDirectory] = useState<ServiceBinding[]>([]);
  const [directoryCursor, setDirectoryCursor] = useState<string | null>();
  const [grantsEnabled, setGrantsEnabled] = useState(false);
  const [selectedBindings, setSelectedBindings] = useState<ServiceBinding[]>([]);

  async function nextOptions(cursor?: string) {
    setChecking(true); setError("");
    try {
      const page = await client.applicationBindingOptions(tenant, cursor);
      setDirectory(previous => cursor ? [...previous, ...page.items] : page.items);
      setDirectoryCursor(page.next_cursor ?? null);
      setGrantsEnabled(page.grantsEnabled);
    } catch (reason) {
      setError(failureMessage(reason));
    } finally {setChecking(false);}
  }
  useEffect(() => {void nextOptions();}, [client, tenant]);

  const [error, setError] = useState("");
  async function review(values: Registration) {
    setChecking(true); setError("");
    try {
      const inputs = selectedBindings.map((binding,index) => ({business_id:binding.business_id,
        token_profile:binding.token_profile, scopes:grantsEnabled ? values.bindings?.[index]?.scopes ?? ["decisions.check"] as IntegrationScope[] : undefined}));
      const bindings = await Promise.all(inputs.map(b => client.previewApplicationBinding(tenant, b)));
      setPreview({values:{...values, bindings:inputs}, bindings});
    } catch (reason) {
      setError(failureMessage(reason));
    } finally {
      setChecking(false);
    }
  }
  return <Modal title="登记应用服务" open rootClassName="management-overlay" onCancel={cancel} maskClosable={false}
    keyboard={!busy} closable={!busy} footer={null}>
    {error && <p role="alert">{error}</p>}
    {preview ? <>
      {preview.bindings.map((binding, index) => <BindingDetails key={index} binding={binding}/>)}
      <Space><Button disabled={busy} onClick={() => setPreview(undefined)}>返回编辑</Button>
        <Button loading={busy} type="primary" onClick={() => register({...preview.values,
          bindings:preview.bindings.map(({business_id,token_profile,client_id,issuer,audience},index) => ({
            business_id,token_profile,scopes:preview.values.bindings[index].scopes, expected:{client_id,issuer,audience}
          }))
        })}>登记并签发</Button></Space>
    </> : <Form form={form} layout="vertical" disabled={busy || checking} initialValues={{bindings:[{}], read_user_info:false}}
      onFinish={review}>
      <Form.Item name="name" label="服务名称" rules={[{required:true, whitespace:true, message:"请输入服务名称"}]}>
        <Input maxLength={256} placeholder="例如：报告服务" autoComplete="off" />
      </Form.Item>
      <Form.Item label="业务与登录客户端" required>
        <Select mode="multiple" showSearch optionFilterProp="label" virtual={false} placeholder="选择获准的绑定"
          value={selectedBindings.map(binding => JSON.stringify([binding.business_id,binding.token_profile]))}
          options={directory.map(binding => ({value:JSON.stringify([binding.business_id,binding.token_profile]),
            label:binding.business_id + " / " + binding.token_profile}))}
          onChange={keys => {
            const next = keys.map(key => directory.find(binding => JSON.stringify([binding.business_id,binding.token_profile]) === key)!);
            const existing = form.getFieldValue("bindings") as ServiceBindingInput[] | undefined;
            form.setFieldValue("bindings",next.map(binding => {
              const index = selectedBindings.findIndex(item => item.business_id === binding.business_id && item.token_profile === binding.token_profile);
              return {scopes:index === -1 ? ["decisions.check"] : existing?.[index]?.scopes ?? ["decisions.check"]};
            }));
            setSelectedBindings(next);
          }}/>
        {directoryCursor && <Button type="link" onClick={() => void nextOptions(directoryCursor)}>读取更多绑定</Button>}
      </Form.Item>
      {grantsEnabled ? selectedBindings.map((binding,i) =>
        <Form.Item name={["bindings",i,"scopes"]} key={binding.business_id + "/" + binding.token_profile}
          label={binding.business_id + " / " + binding.token_profile}><ScopeChecks/></Form.Item>) :
        <Form.Item name="read_user_info" label="用户资料授权" valuePropName="checked"
          extra="仅限当前登录用户，角色与权限按绑定的业务范围返回。">
          <Checkbox>允许读取个人资料、角色和权限</Checkbox>
        </Form.Item>}
      <Space><Button onClick={cancel}>取消</Button><Button loading={checking} type="primary" htmlType="submit" disabled={!selectedBindings.length}>核对绑定</Button></Space>
    </Form>}
  </Modal>;
}

function GrantEditor({service, close, save, busy}: {
  service: ApplicationService; close: () => void; busy: boolean;
  save: (bindings: ServiceBindingInput[], additions: ServiceBindingInput[], reason?: string) => void;
}) {
  const initial = service.bindings.map(binding => binding.scopes ?? []);
  const [scopes,setScopes] = useState<IntegrationScope[][]>(initial);
  const [confirmed,setConfirmed] = useState(false);
  const [reason,setReason] = useState("");
  const bindings = service.bindings.map(({business_id,token_profile}, i) => ({business_id,token_profile,scopes:scopes[i]}));
  const added = bindings.map((binding,i) => ({...binding, scopes:binding.scopes.filter(scope => !initial[i].includes(scope))})).filter(b => b.scopes.length > 0);
  const removed = bindings.map((binding,i) => ({...binding, scopes:initial[i].filter(scope => !binding.scopes.includes(scope))})).filter(b => b.scopes.length > 0);
  return <Modal title="编辑应用授权" open onCancel={close} confirmLoading={busy} okText="保存授权"
    okButtonProps={{disabled:!(added.length || removed.length) || !!added.length && (!confirmed || !reason.trim())}}
    onOk={() => save(bindings,added,reason.trim() || undefined)}>
    {bindings.map((binding,i) => <Form.Item key={i} label={binding.business_id + " / " + binding.token_profile}>
      <ScopeChecks value={binding.scopes} onChange={next => {setScopes(scopes.map((current,index) => index === i ? next : current));setConfirmed(false);}}/>
    </Form.Item>)}
    {added.map(item => <p key={JSON.stringify(item)}>新增 {item.business_id} / {item.token_profile}：{item.scopes.map(scope => scopeLabels[scope]).join("、")}</p>)}
    {removed.map(item => <p key={JSON.stringify(item)}>收回 {item.business_id} / {item.token_profile}：{item.scopes.map(scope => scopeLabels[scope]).join("、")}</p>)}
    {!!added.length && <Space direction="vertical">
      <Input maxLength={512} value={reason} placeholder="填写扩权原因" onChange={e => setReason(e.target.value)}/>
      <Checkbox checked={confirmed} onChange={e => setConfirmed(e.target.checked)}>确认现有凭证可使用新增权限</Checkbox>
    </Space>}
  </Modal>;
}

function KeyUsage({client, tenant, service, credential}: {client: ManagementClient; tenant: string; service: string; credential: string}) {
  const [usage,setUsage] = useState<ApplicationKeyUsage>();
  const [error,setError] = useState("");
  useEffect(() => {
    let active = true;
    client.applicationKeyUsage(tenant,service,credential).then(result => {
      if (active) setUsage(result);
    }).catch(reason => {if (active) setError(reason.status === 404 ? "凭证诊断尚未启用。" : failureMessage(reason));});
    return () => {active = false;};
  }, [client,tenant,service,credential]);
  return <ReadState error={error} loading={!usage && !error}>
    {usage && <Space direction="vertical" size="small">
      <div>最近认证调用　{usage.last_authenticated_at === null ? "暂无记录" : formatTime(usage.last_authenticated_at)}</div>
      <div>最近成功响应　{usage.last_success_at === null ? "暂无记录" : formatTime(usage.last_success_at)}</div>
      <Typography.Text type="secondary">完整流量未知。下表仅列最近 24 个完整小时中已采集的调用。</Typography.Text>
      <Table size="small" pagination={{pageSize:6}} rowKey={row => JSON.stringify([row.hour,row.mode,row.endpoint,row.outcome])} dataSource={usage.buckets}
        columns={[{title:"小时",render:(_,row) => formatTime(row.hour)},
          {title:"接口",render:(_,row) => row.endpoint === "decisions" ? "权限决策" : row.endpoint === "token" ? "签发应用令牌" : "个人资料"},
          {title:"调用方式",render:(_,row) => row.mode === "direct" ? "密钥直连" : row.mode === "exchange" ? "令牌交换" : "OAuth"},
          {title:"结果",dataIndex:"outcome"},{title:"调用数",dataIndex:"count"}]}/>
    </Space>}
  </ReadState>;
}

const authenticationLabels: Record<ApplicationAuthMode,string> = {direct:"共享密钥直连",dual:"密钥与 OAuth 并行",oauth_only:"仅 OAuth"};

const authMethodLabels: Record<ApplicationAuthMethod,string> = {
  client_secret_basic:"共享密钥",private_key_jwt:"私钥 JWT",tls_client_auth:"mTLS 客户端证书",
};

function EnterpriseMaterials({client,tenant,id,methods,canManage}: {
  client:ManagementClient; tenant:string; id:string; methods:ApplicationAuthMethod[]; canManage:boolean;
}) {
  const [items,setItems] = useState<ApplicationMaterial[]>();
  const [error,setError] = useState("");
  const [usage,setUsage] = useState<string>();
  const [record,setRecord] = useState<{method:ApplicationAuthMethod; replacing?:string}>();
  const [publicMaterial,setPublicMaterial] = useState("");
  const [revoke,setRevoke] = useState<ApplicationMaterial>();
  const write = useWriteFeedback(client);
  const load = useCallback(async () => {
    try {setItems(await client.applicationMaterials(tenant,id));setError("");}
    catch (reason) {setError(failureMessage(reason));}
  },[client,tenant,id]);
  useEffect(() => {void load();},[load]);
  function save() {
    if (!record || !publicMaterial.trim()) return;
    void write.run(() => client.changeApplicationMaterial(tenant,id,{
      method:record.method, public_material:publicMaterial.trim(), expires_at:Math.floor(Date.now()/1000) + 30 * 86400,
      replacing:record.replacing, overlap_seconds:record.replacing ? 3600 : undefined,
    }),"已登记认证材料。").then(result => {
      if (result.ok) {setRecord(undefined);setPublicMaterial("");void load();}
    });
  }
  return <section>
    <Typography.Title level={4}>企业认证材料</Typography.Title>
    <WriteFeedback state={write}/>
    <ReadState loading={!items && !error} error={error} retry={() => void load()}>
      {items?.map(item => <Card size="small" key={item.material_id}>
        <div>{authMethodLabels[item.method]}　{item.revoked ? "已撤销" : item.expires_at * 1000 < Date.now() ? "已到期" : "有效"}</div>
        <div><code>{item.key_id}</code></div>
        <div>到期　{formatTime(item.expires_at)}</div>
        {item.retire_at !== null && <div>过渡截止　{formatTime(item.retire_at)}</div>}
        <Space>
          <Button type="link" onClick={() => setUsage(usage === item.material_id ? undefined : item.material_id)}>调用记录</Button>
          {canManage && !item.revoked && item.retire_at === null && <Button onClick={() => {
            setPublicMaterial("");setRecord({method:item.method,replacing:item.material_id});
          }}>轮换</Button>}
          {canManage && !item.revoked && <Button danger onClick={() => setRevoke(item)}>撤销</Button>}
        </Space>
        {usage === item.material_id && <KeyUsage client={client} tenant={tenant} service={id} credential={item.material_id}/>}
      </Card>)}
      {canManage && <Space wrap>{methods.filter(method => method !== "client_secret_basic").map(method =>
        <Button key={method} onClick={() => {setPublicMaterial("");setRecord({method});}}>登记{authMethodLabels[method]}</Button>)}</Space>}
    </ReadState>
    {record && <Modal title={record.replacing ? "轮换企业认证材料" : "登记企业认证材料"} open
      onCancel={() => setRecord(undefined)} onOk={save} confirmLoading={write.busy}
      okButtonProps={{disabled:!publicMaterial.trim() || write.blocked}}>
      <p>{record.method === "private_key_jwt" ? "粘贴 RSA 公钥 JWK。" : "填写叶证书 SHA-256 十六进制指纹和 DNS SAN，用一个空格分隔。"}</p>
      <Input.TextArea rows={5} value={publicMaterial} aria-label="公开认证材料" onChange={event => setPublicMaterial(event.target.value)}/>
      {record.replacing && <p>现有材料可继续使用 1 小时，原到期时间更早时以原到期为准。</p>}
    </Modal>}
    {revoke && <Modal title="撤销企业认证材料" open okText="撤销" okButtonProps={{danger:true}} confirmLoading={write.busy}
      onCancel={() => setRevoke(undefined)} onOk={() => void write.run(() => client.changeApplicationMaterial(tenant,id,
        {revoke:revoke.material_id}),"已撤销认证材料。").then(result => {
          if (result.ok) {setRevoke(undefined);void load();}
        })}>
      <p>以该材料签发的应用令牌会立即失效。</p>
    </Modal>}
  </section>;
}

function AuthenticationSettings({client, tenant, id, canManage}: {client: ManagementClient;tenant: string;id: string;canManage: boolean}) {
  const [current,setCurrent] = useState<ApplicationAuthSettings>();
  const [method,setMethod] = useState<ApplicationAuthMethod>("client_secret_basic");
  const [next,setNext] = useState<ApplicationAuthMode>();
  const [reason,setReason] = useState("");
  const [confirmed,setConfirmed] = useState(false);
  const write = useWriteFeedback(client);
  useEffect(() => {
    let active = true;
    client.applicationAuthentication(tenant,id).then(value => {if (active) setCurrent(value);}).catch(() => {});
    return () => {active = false;};
  }, [client,tenant,id]);
  if (!current) return null;
  return <>
    <p>认证方式　{authenticationLabels[current.mode]} · {authMethodLabels[current.method]}{canManage &&
      <Button type="link" onClick={() => {setNext(current.mode);setMethod(current.method);setReason("");setConfirmed(false);}}>修改</Button>}</p>
    {next && <Modal open title="修改应用认证方式" okText="保存" confirmLoading={write.busy}
      onCancel={() => setNext(undefined)} okButtonProps={{disabled:next === current.mode && method === current.method || !confirmed || !reason.trim() || write.blocked}}
      onOk={() => void write.run(() => client.applicationAuthentication(tenant,id,
        {mode:next,method,expected_version:current.version,reason:reason.trim()}),"认证方式已更新。").then(result => {
          if (result.ok) {setCurrent({...current,...result.value, methods:current.methods,issuer:current.issuer,tokenEndpoint:current.tokenEndpoint,mtlsTokenEndpoint:current.mtlsTokenEndpoint});setNext(undefined);}
        })}>
      <WriteFeedback state={write}/>
      <Space direction="vertical">
        <Select aria-label="认证方式" value={next} onChange={value => {setNext(value);if(value !== "oauth_only") setMethod("client_secret_basic");setConfirmed(false);}} options={
          Object.entries(authenticationLabels).filter(([mode]) => method === "client_secret_basic" || mode === "oauth_only").map(([value,label]) => ({value: value as ApplicationAuthMode,label}))}/>
        <Select aria-label="客户端认证" value={method} onChange={value => {
          setMethod(value); if(value !== "client_secret_basic") setNext("oauth_only"); setConfirmed(false);
        }} options={current.methods.map(value => ({value,label:authMethodLabels[value]}))}/>
        <Input value={reason} maxLength={512} placeholder="填写修改原因" onChange={event => setReason(event.target.value)}/>
        <Checkbox checked={confirmed} onChange={event => setConfirmed(event.target.checked)}>确认应用已准备好使用此认证方式</Checkbox>
      </Space>
    </Modal>}
  </>;
}

export function ApplicationCredentials({client, tenant}: {client: ManagementClient; tenant: string}) {
  const load = useCallback((cursor?: string) => client.listApplicationServices(tenant, cursor), [client, tenant]);
  const list = useCursorPage(load);
  const write = useWriteFeedback(client);
  const [usageKey,setUsageKey] = useState<string>();
  const [editGrants,setEditGrants] = useState(false);
  const [canEditGrants,setCanEditGrants] = useState(false);
  useEffect(() => {
    let active = true;
    client.applicationBindingOptions(tenant).then(options => {
      if (active) setCanEditGrants(options.grantsEnabled);
    }).catch(() => {if (active) setCanEditGrants(false);});
    return () => {active = false;};
  }, [tenant,client]);
  const [register, setRegister] = useState(false);
  const [selected, setSelected] = useState<string>();
  const [service, setService] = useState<ApplicationService>();
  const [readError, setReadError] = useState("");
  const [confirm, setConfirm] = useState<ExistingChange>();
  const [issued, setIssued] = useState<{name: string; secret: string}>();
  const request = useRef(0);
  useEffect(() => () => {request.current++;}, []);
  useEffect(() => {if (list.page) write.recovered();}, [list.page]);

  function closeDetail() {
    request.current++; setSelected(undefined); setService(undefined); setReadError(""); setUsageKey(undefined); setEditGrants(false);
  }
  async function read(id: string) {
    const current = ++request.current;
    setSelected(id); setService(undefined); setReadError("");
    try {
      const result = await client.getApplicationService(tenant, id);
      if (current === request.current) {setService(result); write.recovered();}
    } catch (e) {
      if (current === request.current) setReadError(failureMessage(e));
    }
  }
  async function submit(change: CredentialChange) {
    const result = await write.run(() => client.changeApplicationService(tenant, change), `${actionLabels[change.kind]}成功。`);
    setConfirm(undefined); setRegister(false);
    if (!result.ok) return;
    const {service: updated, secret} = result.value;
    setSelected(updated.service_id); setService(updated);
    if (secret) setIssued({name:updated.name, secret});
    list.reload();
  }
  const locked = write.busy || write.blocked;
  return <Card className="management-card">
    {!selected && <WriteFeedback state={write} />}
    <div className="management-client-list-actions"><Space wrap>
      <Button type="primary" disabled={list.loading || !!list.error || locked} onClick={() => setRegister(true)}>登记应用服务</Button>
      <Button disabled={list.loading || write.busy} onClick={list.reload}>刷新服务</Button>
    </Space></div>
    <ReadState loading={list.loading} error={list.error} status={list.errorStatus} retry={list.reload} empty={!list.page?.items.length} emptyText="尚未登记应用服务">
      <Table<ApplicationService> rowKey="service_id" dataSource={list.page?.items} pagination={false} scroll={{x:540}} columns={[
        {title:"应用服务", render:(_, s) => <Button type="link" onClick={() => void read(s.service_id)}>{s.name}</Button>},
        {title:"业务范围", render:(_, s) => [...new Set(s.bindings.map(b => b.business_id))].join("、")},
        {title:"用户资料", render:(_, s) => s.read_user_info ? "允许读取" : "未授权"},
        {title:"状态", render:(_, s) => <ManagementStatus state={s.status}>{s.status === "active" ? "启用" : "已停用"}</ManagementStatus>},
      ]} />
    </ReadState>
    {list.controls}
    {register && <RegisterService key={tenant} client={client} tenant={tenant} busy={write.busy} cancel={() => setRegister(false)} register={values => void submit({
      kind:"register", name:values.name, bindings:values.bindings,
      read_user_info:values.bindings.some(b => b.scopes !== undefined) ? undefined : values.read_user_info === true,
    })} />}
    {editGrants && service && <GrantEditor service={service} busy={write.busy} close={() => setEditGrants(false)}
      save={(bindings,additions,reason) => void write.run(() => client.updateApplicationGrants(tenant,service,bindings,additions,reason),"应用授权已保存。").then(result => {
        if (result.ok) {setService(result.value);setEditGrants(false);list.reload();}
      })}/>}
    <Drawer open={!!selected} title={service?.name ?? "应用服务"} width={560} rootClassName="management-overlay" onClose={closeDetail}
      maskClosable={!write.busy} closable={!write.busy} keyboard={!write.busy}
      extra={<Button disabled={write.busy || !selected} onClick={() => selected && void read(selected)}>重新读取</Button>}>
      <WriteFeedback state={write} />
      <ReadState loading={!service && !readError} error={readError} retry={() => selected && void read(selected)}>
        {service && <>
          <Descriptions column={1} items={[
            {key:"id",label:"服务 ID",children:<code>{service.service_id}</code>},
            {key:"bindings",label:"业务 / 令牌配置",children:<Space direction="vertical">{service.bindings.map(b =>
              <BindingDetails key={JSON.stringify([b.business_id,b.token_profile])} binding={b}/>) }</Space>},
            {key:"scope",label:"调用范围",children:service.bindings.some(b => b.scopes) ? service.bindings.map(b =>
              <div key={JSON.stringify([b.business_id,b.token_profile])}>{b.business_id} / {b.token_profile}　{b.scopes?.map(scope => scopeLabels[scope]).join("、") || "无授权"}</div>) :
              service.read_user_info ? "业务权限决策、当前用户资料及其角色与权限" : "业务权限决策"},
            {key:"status",label:"状态",children:service.status === "active" ? "启用" : "已停用"},
          ]} />
          <details>
            <summary>接入示例</summary>
            {service.bindings.map(binding => <div key={JSON.stringify([binding.business_id,binding.token_profile])}>
              <p>{binding.business_id} / {binding.token_profile}</p>
              <Typography.Paragraph copyable><pre>{[
                "curl -X POST " + JSON.stringify(new URL("/integration/v1/decisions", location.origin).href),
                '  -H "Authorization: Bearer ${IDP_APPLICATION_CREDENTIAL}"',
                "  -H 'Content-Type: application/json'",
                "  --data @decision.json",
              ].join(" " + String.fromCharCode(92) + "\n")}</pre></Typography.Paragraph>
              <Typography.Paragraph copyable><pre>{JSON.stringify({business_id:binding.business_id,token_profile:binding.token_profile,
                subject_token:"<用户业务 access token>",checks:[{resource_type:"report",action:"read",resource_id:"<资源 ID>"}]},null,2)}</pre></Typography.Paragraph>
            </div>)}
          </details>
          <AuthenticationSettings key={service.service_id} client={client} tenant={tenant} id={service.service_id}
            canManage={canEditGrants && service.status === "active"}/>
          <Space wrap>
            {canEditGrants && <Button disabled={locked || service.status !== "active"} onClick={() => setEditGrants(true)}>编辑授权</Button>}

            <Button disabled={locked || service.status === "disabled" || service.credentials.some(k => k.usable)}
              onClick={() => setConfirm({kind:"issue",service_id:service.service_id})}>签发凭证</Button>
            <Button danger disabled={locked || service.status === "disabled"} onClick={() => setConfirm({kind:"disable",service_id:service.service_id})}>停用服务</Button>
          </Space>
          <Typography.Title level={4}>服务凭证</Typography.Title>
          {service.credentials.map(k => <Card size="small" key={k.credential_id} className="management-credential-key">
            <strong>{keyStatuses[k.status]}</strong>
            <div><code>{k.credential_id}</code></div><div>到期时间　{formatTime(k.expires_at_unix_secs)}</div>
            {k.usable && k.expires_at_unix_secs * 1000 - Date.now() < 7 * 86400000 &&
              <Typography.Text type={k.expires_at_unix_secs * 1000 - Date.now() < 86400000 ? "danger" : "warning"}>
                {k.expires_at_unix_secs * 1000 - Date.now() < 86400000 ? "24 小时内到期" : "7 天内到期"}
              </Typography.Text>}
            {k.old_valid_until_unix_secs !== null && <div>过渡期截止　{formatTime(k.old_valid_until_unix_secs)}</div>}
            <Button type="link" onClick={() => setUsageKey(usageKey === k.credential_id ? undefined : k.credential_id)}>
              {usageKey === k.credential_id ? "收起调用记录" : "查看调用记录"}
            </Button>
            {usageKey === k.credential_id && <KeyUsage client={client} tenant={tenant} service={service.service_id} credential={k.credential_id}/>}
            {service.status === "active" && k.usable && <Space>
              {k.status === "current" && <Button size="small" disabled={locked || service.credentials.some(other => other.status === "retiring")}
                onClick={() => setConfirm({kind:"rotate",service_id:service.service_id,credential_id:k.credential_id})}>轮换凭证</Button>}
              <Button size="small" danger disabled={locked} onClick={() => setConfirm({kind:"revoke",service_id:service.service_id,credential_id:k.credential_id})}>撤销凭证</Button>
            </Space>}
          </Card>)}
        </>}
      </ReadState>
    </Drawer>
    {confirm && service && <SafeConfirm open title={actionLabels[confirm.kind]} okText={actionLabels[confirm.kind]} cancelText="取消"
      okType={confirm.kind === "revoke" || confirm.kind === "disable" ? "danger" : "primary"} confirmLoading={write.busy}
      zIndex={1100} onCancel={() => setConfirm(undefined)} onOk={() => void submit(confirm)}>
      <p>服务：{service.name}</p>
      {"credential_id" in confirm && <p>凭证 ID：<code>{confirm.credential_id}</code></p>}
      <p>{{issue:"将签发一枚新凭证，密钥仅在签发后显示一次。",rotate:"请在过渡期内将产品后端切换至新凭证。",revoke:"该凭证会立即失效。",disable:"该服务的全部凭证会立即失效。"}[confirm.kind]}</p>
    </SafeConfirm>}
    {issued && <Modal title="保存服务密钥" open zIndex={1100} rootClassName="management-overlay"
      maskClosable={false} keyboard={false} closable={false} footer={<Button type="primary" onClick={() => setIssued(undefined)}>我已保存，关闭</Button>}>
      <p>{issued.name} 的密钥仅显示一次。请将它保存到产品后端的密钥配置中。</p>
      <Input.TextArea readOnly aria-label="服务密钥" autoComplete="off" spellCheck={false} value={issued.secret}
        onFocus={event => event.target.select()} rows={3} />
    </Modal>}
  </Card>;
}
