import { useEffect, useRef, useState, type FormEvent } from "react";
import { createPortal } from "react-dom";
import { createRoot } from "react-dom/client";
import { PersonalTenants, type PersonalTenant, personalRequest as request, RequestFailure } from "./personal-tenants";
import { AccountMenu } from "../embedded/account-menu";
import { PasswordRecovery } from "../embedded/account-security";
import type { AccountSecurityOperation } from "../embedded/account-security-client";
import "./personal.css";

type Screen = "loading" | "login" | "register" | "verify" | "sent" | "reverify-sent" | "home" | "recovery";
type Account = { account_id: string; email: string; display_name: string | null };
type TenantPage = { tenants: PersonalTenant[]; next_cursor: string | null };
const recoveryEnabled = document.querySelector('meta[name="personal-password-recovery"]')?.getAttribute("content") === "enabled";
const anonymous = Object.freeze({});
const recoveryIdentity = {
  accountSecurityScope: location.origin + "/auth/personal/recovery",
  subscribe: () => () => {}, getSnapshot: () => anonymous, forgetAccountSecuritySession: () => {},
  async requestAccountSecurity(operation: AccountSecurityOperation, body: Record<string, unknown>) {
    switch (operation) {
      case "recovery-start": return request("recovery/start", body);
      case "recovery-complete": return request("recovery/complete", body);
      case "recovery-result": return request("recovery/result", body);
      default: throw new Error("个人找回入口仅支持密码找回操作。");
    }
  },
};

function Portal() {
  const [invitation, setInvitation] = useState(() => new URLSearchParams(location.hash.slice(1)).get("join") ?? "");
  const [verification, setVerification] = useState(() => {
    const fragment = new URLSearchParams(location.hash.slice(1));
    return fragment.get("reverify") ?? fragment.get("verify");
  });
  const [reverification, setReverification] = useState(() => new URLSearchParams(location.hash.slice(1)).has("reverify"));
  const [screen, setScreen] = useState<Screen>(verification ? "verify" : "loading");
  const [email, setEmail] = useState("");
  const [account, setAccount] = useState<Account>();
  const [tenants, setTenants] = useState<PersonalTenant[]>([]);
  const [pageHistory, setPageHistory] = useState<(string | null)[]>([null]);
  const [pageLoading, setPageLoading] = useState(false);
  const [pageError, setPageError] = useState(false);
  const pageRequest = useRef<AbortController | undefined>(undefined);
  const [next, setNext] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const submitting = useRef(false);

  async function loadAccount(signal?: AbortSignal) {
    const me = await request<Account>("me", undefined, signal);
    const page = await request<TenantPage>("tenants", undefined, signal);
    if (signal?.aborted) return;
    if (pageRequest.current?.signal !== signal) pageRequest.current?.abort();
    setPageHistory([null]); setPageLoading(false); setPageError(false);
    setAccount(me); setTenants(page.tenants); setNext(page.next_cursor); setScreen("home");
  }

  useEffect(() => {
    if (invitation || verification) history.replaceState(null, "", location.pathname);
    if (verification) return;
    const controller = new AbortController();
    loadAccount(controller.signal).catch(reason => {
      if (controller.signal.aborted) return;
      setScreen("login");
      if (!(reason instanceof RequestFailure && reason.status === 401)) setError("暂时无法读取个人账号，请重试。");
    });
    return () => controller.abort();
  }, []);
  useEffect(() => {
    const readHash = () => {
      const params = new URLSearchParams(location.hash.slice(1));
      const verify = params.get("reverify") ?? params.get("verify"), join = params.get("join");
      if (!verify && !join) return;
      history.replaceState(null, "", location.pathname);
      if (verify) {setVerification(verify); setReverification(params.has("reverify")); go("verify");}
      if (join) setInvitation(join);
    };
    window.addEventListener("hashchange", readHash);
    return () => window.removeEventListener("hashchange", readHash);
  }, []);
  useEffect(() => { heading.current?.focus(); }, [screen]);

  async function loadPage(history: (string | null)[]) {
    pageRequest.current?.abort();
    const controller = new AbortController();
    pageRequest.current = controller;
    const cursor = history.at(-1);
    setPageLoading(true); setPageError(false);
    try {
      const current = await request<Account>("me", undefined, controller.signal);
      if (controller.signal.aborted) return;
      if (current.account_id !== account?.account_id) {
        setTenants([]); setNext(null); setInvitation("");
        await loadAccount(controller.signal);
        return;
      }
      setAccount(current);
      let page: TenantPage;
      try {
        page = await request<TenantPage>(cursor ? "tenants?cursor=" + encodeURIComponent(cursor) : "tenants", undefined, controller.signal);
      } catch (reason) {
        if (controller.signal.aborted) return;
        if (!cursor || !(reason instanceof RequestFailure) || (reason.status !== 400 && reason.status !== 409)) throw reason;
        await loadPage([null]);
        return;
      }
      if (controller.signal.aborted) return;
      if (cursor && !page.tenants.length) {await loadPage([null]); return;}
      setTenants(page.tenants); setNext(page.next_cursor); setPageHistory(history);
    } catch (reason) {
      if (controller.signal.aborted) return;
      setTenants([]); setNext(null);
      if (reason instanceof RequestFailure && reason.status === 401) {
        setAccount(undefined); setPageHistory([null]); setInvitation("");
        setScreen("login"); setError("登录已过期，请重新登录。");
      } else {
        setPageError(true);
      }
    } finally {
      if (pageRequest.current === controller) setPageLoading(false);
    }
  }

  useEffect(() => {
    if (screen !== "home") return;
    const refresh = () => {
      if (document.visibilityState === "visible" && !submitting.current) void loadPage(pageHistory);
    };
    window.addEventListener("focus", refresh);
    window.addEventListener("pageshow", refresh);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      window.removeEventListener("focus", refresh);
      window.removeEventListener("pageshow", refresh);
      document.removeEventListener("visibilitychange", refresh);
      pageRequest.current?.abort();
    };
  }, [screen, pageHistory, account?.account_id]);

  function go(to: Screen) { setError(""); setNotice(""); setScreen(to); }
  async function run(action: () => Promise<void>) {
    if (submitting.current) return;
    submitting.current = true; setBusy(true); setError(""); setNotice("");
    try { await action(); }
    catch (reason) {
      const status = reason instanceof RequestFailure ? reason.status : 0;
      const code = reason instanceof RequestFailure ? reason.code : "";
      if (screen === "home" && status === 401) {
        pageRequest.current?.abort(); setAccount(undefined); setTenants([]); setNext(null); setPageHistory([null]); setScreen("login"); setError("登录已过期，请重新登录。");
      } else if (status === 401 && screen === "verify") setError("验证未成功，请核对邮件和验证码，或重新申请验证邮件。");
      else if (status === 401) setError("登录未成功，请检查邮箱、密码及邮箱验证状态。");
      else if (code === "invalid_link" || status === 404) setError("邀请链接无效或已过期，请联系租户管理员获取新链接。");
      else if (code === "username_unavailable") setError("此用户名已被占用，请更换一个再确认。");
      else if (code === "code") setError("验证码无效，请使用最新邮件中的六位数字。");
      else if (status === 403) setError("当前账号无法执行此操作。请核对账号资格或联系租户管理员。");
      else if (status === 409) setError("租户状态或注册规则已改变，请取消并重新查看。");
      else if (status === 429) setError("操作过于频繁，请稍后重试。");
      else if (status === 400) setError("提交的信息无效，请检查后重试。");
      else setError("暂时无法完成操作，请稍后重试。");
    } finally { submitting.current = false; setBusy(false); }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const value = (key: string) => String(fields.get(key) ?? "");
    void run(async () => {
      if (screen === "register") {
        await request("registrations", { email, password: value("password"), display_name: value("display_name").trim() || undefined }); setScreen("sent");
      } else if (screen === "verify") {
        await request("registrations/verify", { email, code: value("code"), challenge_id: verification });
        setVerification(null);
        setScreen("login"); setNotice("邮箱已验证，可以登录了。");
      } else if (screen === "login") {
        const result = await request<{status: "authenticated" | "verification_required"}>(
          "login", { email, password: value("password") },
        );
        if (result.status === "verification_required") {
          go("reverify-sent");
          return;
        }
        await loadAccount();
      }
    });
  }

  if (screen === "recovery") return <PasswordRecovery identity={recoveryIdentity}
    features={{ enabled: true, recovery: true }} onClose={() => go("login")} />;
  const title = { loading: "个人账号", login: "登录个人账号", register: "注册个人账号", verify: "验证邮箱", sent: "查看验证邮件", "reverify-sent": "补验个人邮箱", home: "个人账号" }[screen];
  return <section className={screen === "home" ? "personal-card account-workspace" : "personal-card"} aria-busy={busy || screen === "loading"}>
    {screen !== "home" && <header className="personal-heading"><h1 ref={heading} tabIndex={-1}>{title}</h1></header>}
    {screen === "home" && account && createPortal(<AccountMenu name={account.display_name?.trim() || account.email.split("@")[0]} email={account.email} logoutLabel="退出登录" disabled={busy} onLogout={() => void run(async () => {
        await request("logout", {}); pageRequest.current?.abort(); setAccount(undefined); setTenants([]); setNext(null); setPageHistory([null]); setInvitation(""); go("login");
      })} />, document.getElementById("personal-account-menu")!)}
    {error && <p className="notice" role="alert">{error}</p>}
    {notice && <p className="notice" role="status">{notice}</p>}
    {screen === "loading" && <p role="status">正在读取个人账号…</p>}
    {(["login", "register", "verify"] as Screen[]).includes(screen) && <form key={screen} onSubmit={submit}>
      <label>邮箱<input type="email" autoComplete="email" required value={email} onChange={e => setEmail(e.target.value)} /></label>
      {screen === "register" && <label>显示名称（选填）<input name="display_name" autoComplete="nickname" maxLength={256} /></label>}
      {screen === "verify"
        ? <label>邮件验证码<input name="code" required autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} /></label>
        : <label>密码<input name="password" required type="password" autoComplete={screen === "register" ? "new-password" : "current-password"} /></label>}
      <button type="submit" disabled={busy}>{screen === "login" ? "登录" : screen === "register" ? "注册并验证邮箱" : "验证邮箱"}</button>
    </form>}
    {screen === "sent" && <p>如果这个邮箱可以注册，你会收到一封验证邮件。打开其中的链接完成验证。</p>}
    {screen === "reverify-sent" && <p>请打开验证邮件。完成邮箱验证后，用原密码登录。需要重新发送时，请返回登录页再次验证密码。</p>}
    {screen === "home" && account && <PersonalTenants key={account.account_id + ":" + invitation} tenants={tenants} busy={busy || pageLoading}
      initialLink={invitation} reload={loadAccount} run={run} notice={setNotice} more={Boolean(next)}
      previous={pageHistory.length > 1} loading={pageLoading} failed={pageError}
      reloadPage={() => void loadPage(pageHistory)}
      previousPage={() => void loadPage(pageHistory.slice(0, -1))}
      nextPage={() => next && void loadPage([...pageHistory, next])} />}
    <div className="actions account-links">
      {screen === "login" && <button disabled={busy} onClick={() => go("register")}>注册账号</button>}
      {screen === "login" && recoveryEnabled && <button disabled={busy} onClick={() => go("recovery")}>忘记密码</button>}
      {(screen === "register" || screen === "sent" || screen === "reverify-sent" || screen === "verify") && <button disabled={busy} onClick={() => go("login")}>返回登录</button>}
      {(screen === "sent" || (screen === "verify" && !reverification)) && <button disabled={busy || !email} onClick={() => void run(async () => {
        await request("registrations/resend", { email }); setScreen("sent"); setNotice("已受理重发请求，请查看最新邮件。");
      })}>重新发送验证邮件</button>}
    </div>
  </section>;
}

createRoot(document.getElementById("root")!).render(<Portal />);
