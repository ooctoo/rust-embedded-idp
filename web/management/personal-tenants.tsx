import { useEffect, useRef, useState, type FormEvent } from "react";

export type PersonalTenant = { tenant_id: string; name: string; can_set_username: boolean; can_leave: boolean };
type JoinPreview = {
  intent_id: string; tenant_display_name: string; expires_at: number;
  email_proof: "verified_account" | "fresh_challenge"; username_mode: "off" | "optional" | "required";
};
export class RequestFailure extends Error {
  constructor(readonly status: number, readonly code: string) { super(code); }
}
export async function personalRequest<T>(path: string, body?: object, signal?: AbortSignal, method = body === undefined ? "GET" : "POST"): Promise<T> {
  const response = await fetch("/auth/personal/" + path, {
    method, credentials: "same-origin", cache: "no-store", redirect: "error", signal,
    headers: { "Content-Type": "application/json", "X-Embedded-Idp-Browser": "1" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!response.ok) {
    const detail = await response.json().catch(() => ({}));
    throw new RequestFailure(response.status, detail.error ?? detail.code ?? "");
  }
  return response.status === 204 ? undefined as T : response.json();
}

function readLink(input: string): string {
  const value = input.trim();
  if (/^[A-Za-z0-9_-]{43}$/.test(value)) return value;
  try {
    const url = new URL(value);
    if (url.origin === location.origin && url.pathname === "/personal/") {
      const token = new URLSearchParams(url.hash.slice(1)).get("join") ?? "";
      if (/^[A-Za-z0-9_-]{43}$/.test(token)) return token;
    }
  } catch { /* Invalid links are explained in the form. */ }
  throw new RequestFailure(400, "invalid_link");
}

type Props = {
  tenants: PersonalTenant[]; busy: boolean; initialLink: string; more: boolean;
  loading: boolean; failed: boolean; previous: boolean;
  reloadPage: () => void; previousPage: () => void; nextPage: () => void; reload: () => Promise<void>; notice: (value: string) => void;
  run: (action: () => Promise<void>) => Promise<void>;
};
export function PersonalTenants({ tenants, busy, initialLink, more, previous, loading, failed, reloadPage, previousPage, nextPage, reload, notice, run }: Props) {
  const [action, setAction] = useState<"list" | "create" | "join" | "leave" | "alias">(initialLink ? "join" : "list");
  const [link, setLink] = useState(initialLink);
  const [intent, setIntent] = useState<JoinPreview>();
  const [selected, setSelected] = useState<PersonalTenant>();
  const [sent, setSent] = useState(false);
  const [verified, setVerified] = useState(false);
  const title = useRef<HTMLHeadingElement>(null);
  const lastCommand = useRef<{ signature: string; id: string } | undefined>(undefined);
  useEffect(() => {
    function openCreate() {
      if (location.hash !== "#create") return;
      history.replaceState(null, "", location.pathname + location.search);
      setAction("create");
    }
    openCreate();
    window.addEventListener("hashchange", openCreate);
    return () => window.removeEventListener("hashchange", openCreate);
  }, []);
  useEffect(() => {
    if (!loading && selected && !tenants.some(tenant => tenant.tenant_id === selected.tenant_id)) {
      setSelected(undefined);
      setAction("list");
    }
  }, [tenants, selected, loading]);
  useEffect(() => { title.current?.focus(); }, [action, intent]);
  function command(signature: string) {
    if (lastCommand.current?.signature !== signature) lastCommand.current = { signature, id: crypto.randomUUID() };
    return lastCommand.current.id;
  }
  function clear() {
    setIntent(undefined); setSent(false); setVerified(false); setSelected(undefined); setLink("");
    lastCommand.current = undefined; setAction("list");
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    void run(async () => {
      if (action === "create") {
        const name = String(fields.get("name") ?? "").trim();
        await personalRequest("tenants", { name, request_id: command("create:" + name) });
        await reload(); clear(); notice("已创建租户。你是这个租户的所有者。"); return;
      }
      if ((action === "leave" || action === "alias") && selected) {
        const id = selected.tenant_id;
        const byBody = id === "." || id === "..";
        const root = byBody ? "tenant-membership" : "tenants/" + encodeURIComponent(id);
        const target = byBody ? {tenant_id:id} : {};
        try {
          if (action === "leave") await personalRequest(root + "/leave", target);
          else await personalRequest(root + "/username", {...target, username:String(fields.get("username") ?? "").trim()}, undefined, "PUT");
        } catch (reason) {
          if (!(reason instanceof RequestFailure && reason.status === 404)) throw reason;
          clear(); await reload(); notice("此租户已无法在账号中心访问，列表已更新。"); return;
        }
        await reload(); clear(); notice(action === "leave" ? "已退出租户。" : "租户用户名已设置。"); return;
      }
      if (!intent) {
        const result = await personalRequest<JoinPreview>("tenant-join/preview", { link: readLink(link) });
        setIntent(result); setLink(""); return;
      }
      const root = "tenant-join/intents/" + encodeURIComponent(intent.intent_id);
      if (intent.email_proof === "fresh_challenge" && !verified) {
        if (!sent) {
          await personalRequest(root + "/challenge", { request_id: command(root + "/send") });
          setSent(true); notice("验证码已发送到你的账号邮箱。");
        } else {
          const code = String(fields.get("code") ?? "");
          await personalRequest(root + "/challenge/verify", { code, request_id: command(root + "/verify:" + code) });
          setVerified(true); notice("邮箱已验证，请确认加入。");
        }
        return;
      }
      const username = String(fields.get("username") ?? "").trim() || undefined;
      await personalRequest(root + "/confirm", { username, request_id: command(root + "/confirm:" + (username ?? "")) });
      await reload(); clear(); notice("已加入租户。");
    });
  }
  const needCode = Boolean(intent?.email_proof === "fresh_challenge" && !verified);
  return <section className="tenant-panel" aria-label="我的租户">
    <header className="tenant-panel-heading">
      <h1 ref={title} tabIndex={-1}>{action === "list" ? "我的租户" : action === "create" ? "创建租户" : action === "leave" ? "确认退出租户" : action === "alias" ? "设置租户用户名" : intent ? "加入 " + intent.tenant_display_name : "使用邀请链接加入"}</h1>
      {action === "list" && <div className="actions">
        <button className="primary" disabled={busy} onClick={() => setAction("create")}>创建租户</button>
        <button disabled={busy} onClick={() => setAction("join")}>使用邀请链接加入</button>
      </div>}
    </header>
    {action === "list" ? <>
      {loading ? <p role="status">正在读取租户…</p>
        : failed ? <p role="alert">无法读取租户。<button onClick={reloadPage}>重试</button></p>
        : tenants.length ? <ul className="tenant-list">{tenants.map(t => <li key={t.tenant_id}>
        <strong>{t.name}</strong>
        <div className="tenant-row-actions">
          {t.can_set_username && <button disabled={busy} onClick={() => {setSelected(t); setAction("alias");}}>设置用户名</button>}
          {t.can_leave && <button disabled={busy} aria-label={"退出 " + t.name} onClick={() => { setSelected(t); setAction("leave"); }}>退出</button>}
        </div>
      </li>)}</ul> : <p className="tenant-empty">暂无可在账号中心查看的租户。</p>}
      {!failed && (previous || more) && <nav className="actions" aria-label="租户分页">
        <button disabled={busy || !previous} onClick={previousPage}>上一页</button>
        <button disabled={busy || !more} onClick={nextPage}>下一页</button>
      </nav>}
    </> : <form key={action + (intent?.intent_id ?? "") + sent + verified} onSubmit={submit}>
      {action === "create" && <label>租户名称<input required name="name" maxLength={128} /></label>}
      {action === "alias" && <label>「{selected?.name}」的用户名<input required autoCapitalize="none" name="username" minLength={3} maxLength={32} />
        <small>设置后用于登录这个租户。3 至 32 个英文字母、数字、点、下划线或短横线，首尾使用字母或数字。</small></label>}
      {action === "leave" && <p>退出「{selected?.name}」将结束你在这个租户的会话并撤销已有权限。所有者需要先转移所有权，管理员需要先解除职务。</p>}
      {action === "join" && (!intent ? <label>租户邀请链接<input required value={link} autoComplete="off" spellCheck={false} onChange={e => setLink(e.target.value)} /></label>
        : needCode ? (sent ? <label>邮箱验证码<input required name="code" autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} /></label>
          : <p>该租户要求在加入前重新验证你的账号邮箱。</p>)
        : intent.username_mode !== "off" ? <label>租户用户名{intent.username_mode === "optional" ? "（选填）" : ""}
          <input required={intent.username_mode === "required"} name="username" minLength={3} maxLength={32} autoCapitalize="none" />
          <small>3 至 32 个英文字母、数字、点、下划线或短横线，首尾使用字母或数字。</small></label>
        : <p>确认后，你将成为这个租户的成员。</p>)}
      <div className="actions"><button className={action === "leave" ? "destructive" : undefined} type="submit" disabled={busy}>{action === "create" ? "确认创建" : action === "alias" ? "确认设置" : action === "leave" ? "退出此租户" : !intent ? "查看邀请" : needCode ? (sent ? "验证邮箱" : "发送验证码") : "确认加入"}</button>
        {needCode && sent && intent && <button type="button" disabled={busy} onClick={() => void run(async () => {
          await personalRequest("tenant-join/intents/" + intent.intent_id + "/challenge", {request_id: crypto.randomUUID()});
          notice("已申请新的验证码，请使用最新邮件。");
        })}>重新发送</button>}
        <button type="button" disabled={busy} onClick={clear}>取消</button></div>
    </form>}
  </section>;
}
