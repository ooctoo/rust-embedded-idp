import {useEffect, useRef, useState, type FormEvent} from "react";
import {createRoot} from "react-dom/client";
import "./personal.css";

type Fields = { return_url: string; tenant_id: string; tenant_name: string; username_mode: "required" | "optional" | "off";
  theme: {name:string | null; tagline:string | null; language:string | null; color:string | null; logo:string | null} };
function Signup() {
  const [fields, setFields] = useState<Fields>();
  const [stage, setStage] = useState<"register" | "verify" | "done">("register");
  const [email,setEmail] = useState(""), [busy,setBusy] = useState(false);
  const [notice, setNotice] = useState<{role: "alert" | "status"; text: string}>();
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => { heading.current?.focus(); }, [stage]);
  const english = fields?.theme.language === "en";
  const text = (zh:string,en:string) => english ? en : zh;
  useEffect(() => {
    async function read() {
      const response = await fetch("fields",{credentials:"omit",cache:"no-store",redirect:"error"});
      if (!response.ok) {setNotice({role: "alert", text: response.status === 404 ? "此入口暂未开放注册。" : "注册服务暂时不可用，请稍后刷新。"}); return;}
      const result: Fields = await response.json();
      const destination = new URL(result.return_url);
      if (destination.username || destination.password || destination.search || destination.hash ||
          !(destination.protocol === "https:" || destination.protocol === "http:" &&
            ["localhost", "127.0.0.1", "[::1]"].includes(destination.hostname))) throw new Error("Invalid product URL");
      document.documentElement.lang = result.theme.language === "en" ? "en" : "zh-CN";
      document.title = result.theme.language === "en" ? "Create a tenant account" : "注册租户账号";
      setFields(result);
    }
    void read().catch(() => setNotice({role: "alert", text: "无法连接注册服务，请稍后刷新。"}));
  },[]);
  async function submit(e:FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!fields || busy) return;
    const form = e.currentTarget, values = new FormData(form);
    const input = (name:string) => String(values.get(name) ?? "");
    const action = (e.nativeEvent as SubmitEvent).submitter?.getAttribute("value") ??
      (stage === "register" ? "register" : "verify-email");
    setBusy(true); setNotice(undefined);
    const data = {tenant_id:fields.tenant_id,email,
      ...(action === "register" ? {password:input("password"),...(input("username") ? {username:input("username")} : {})} :
        action === "verify-email" ? {verification_code:input("code")} : {})};
    try {
      const response = await fetch("../" + action,{method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify(data),credentials:"omit",cache:"no-store",redirect:"error"});
      if (!response.ok) {
        setNotice({role: "alert", text: response.status === 429 ? text("请求过于频繁，请稍后再试。","Too many requests. Try again later.") : action === "verify-email" ?
          text("验证未完成，请核对最新验证码与注册状态。","Check the most recent code and try again.") :
          text("无法完成注册，请核对邮箱、用户名和当前注册规则。","Check your email, username and the current registration rules.")});
        return;
      }
      if (action === "verify-email") setStage("done");
      else {
        setStage("verify");
        const result = await response.json();
        setNotice(result.delivery_status === "failed"
          ? {role: "alert", text: text("验证码未能送达，请稍后重新发送。","Delivery failed. Try sending another code later.")}
          : {role: "status", text: text("请查看发往 " + email + " 的最新验证邮件。","Check the latest verification email sent to " + email + ".")});
      }
      form.reset();
    } catch {setNotice({role: "alert", text: text("无法确认请求结果。请查看邮件或稍后重新核对。","Check your inbox. The request could not be confirmed.")});}
    finally {setBusy(false);}
  }
  const color = fields?.theme.color;
  return <section className="personal-card signup-card" style={color && /^#[0-9a-f]{6}$/i.test(color) ? {borderTop:"5px solid " + color} : undefined}>
    {fields && <header className="signup-brand">
      {fields.theme.logo && /^\/branding\/assets\/[0-9a-f-]{36}$/.test(fields.theme.logo) && <img className="signup-logo" src={fields.theme.logo} alt=""/>}
      <div><strong>{fields.theme.name || fields.tenant_name}</strong>
        {fields.theme.tagline && <p>{fields.theme.tagline}</p>}
      </div>
    </header>}
    <h1 ref={heading} tabIndex={-1}>{stage === "done" ? text("邮箱验证完成","Email verified") : stage === "verify" ? text("验证注册邮箱","Verify your email") : text("注册租户账号","Create a tenant account")}</h1>
    {notice && <p className="notice" role={notice.role}>{notice.text}</p>}
    {!fields && !notice && <p role="status">正在读取注册规则…</p>}
    {stage === "done" ? <a href={fields?.return_url} rel="noreferrer" referrerPolicy="no-referrer">{text("返回产品登录","Return to product sign-in")}</a> : fields && <form key={stage} onSubmit={submit}>
      {stage === "register" ? <>
        <label>{text("邮箱","Email")}<input type="email" autoComplete="email" required maxLength={254} value={email} onChange={e => setEmail(e.target.value.trim())}/></label>
        {fields.username_mode !== "off" && <label>{fields.username_mode === "required" ? text("租户用户名（必填）","Tenant username (required)") : text("租户用户名（选填）","Tenant username (optional)")}
          <input name="username" autoComplete="off" required={fields.username_mode === "required"}/></label>}
        <label>{text("密码","Password")}<input name="password" type="password" autoComplete="new-password" required maxLength={128}/></label>
        <button type="submit" value="register" disabled={busy}>{text("注册并发送验证码","Register and send a code")}</button>
      </> : <>
        <label>{text("邮件验证码","Email code")}<input name="code" required autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6}/></label>
        <button type="submit" value="verify-email" disabled={busy}>{text("验证邮箱","Verify email")}</button>
        <button type="submit" formNoValidate value="resend-verification" disabled={busy}>{text("重新发送验证码","Resend code")}</button>
      </>}
    </form>}
  </section>;
}

createRoot(document.getElementById("root")!).render(<Signup/>);
