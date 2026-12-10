// Independent product. Configuration comes from the product deployment.
import {createServer} from "node:https";
import {randomBytes} from "node:crypto";
import {readFileSync} from "node:fs";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";
import {beginServerLogin, completeServerLogin} from "@embedded-idp/redirect/server";

const config = JSON.parse(readFileSync(process.argv[2], "utf8"));
const origin = new URL(config.origin);
if (origin.protocol !== "https:" || origin.origin !== config.origin) throw Error("An HTTPS product origin is required");
const sdk = dirname(fileURLToPath(import.meta.resolve("@embedded-idp/redirect")));
const product = dirname(fileURLToPath(import.meta.url));
const client = mode => ({issuer:config.issuer,tenantId:config.tenant,clientId:config[mode + "Client"],
  redirectUri:origin.origin + "/" + mode + "/callback",idTokenAlgorithm:config.algorithm});
const transactions = new Map(), sessions = new Map();
const nonce = () => randomBytes(32).toString("base64url");
const setCookie = (name,id,ttl) => `__Host-${name}=${id}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=${ttl}`;
const takeCookie = (req, name) => (req.headers.cookie ?? "").split(";").map(c => c.trim())
  .find(c => c.startsWith("__Host-" + name + "="))?.split("=")[1];
const page = (title, contents) => `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title><link rel="stylesheet" href="/style.css"></head><body><main><h1>${title}</h1>${contents}</main></body></html>`;
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' " + new URL(config.issuer).origin + "; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const server = createServer({key:readFileSync(config.tlsKey),cert:readFileSync(config.tlsCert)},async (req,res) => {
  res.setHeader("Cache-Control","no-store");
  res.setHeader("Referrer-Policy","no-referrer");
  res.setHeader("Content-Security-Policy",policy);
  res.setHeader("X-Content-Type-Options","nosniff");
  function send(status,content,type="text/html; charset=utf-8") {res.writeHead(status,{"Content-Type":type});res.end(content);}
  function redirect(location) {res.writeHead(303,{Location:location});res.end();}
  try {
    const url = new URL(req.url,origin);
    if (url.origin !== origin.origin || req.headers.host !== origin.host) return send(400,"请求地址无效。");
    if (req.method !== "GET") return send(405,"只支持 GET。");
    if (url.pathname === "/") return send(200,page("报告产品登录",
      '<p>选择登录方式以访问报告。</p><nav class="destinations" aria-label="登录方式"><a href="/spa">浏览器登录（SPA）</a><a href="/bff/start">服务端登录（BFF）</a></nav><footer><a href="/signup/start">注册租户账号</a></footer>'));
    if (url.pathname === "/signup/start") {
      const target = new URL(config.signupUrl);
      if (target.origin !== new URL(config.issuer).origin) return send(503,"注册入口暂不可用。");
      return redirect(target.href);
    }
    if (url.pathname === "/spa" || url.pathname === "/spa/callback") return send(200,page("报告产品",
      '<p id="status" role="status"></p><button id="login" hidden>前往身份服务登录</button><a href="/">返回产品首页</a><script type="module" src="/spa.js"></script>'));
    if (url.pathname === "/spa.js") return send(200,readFileSync(join(product,"spa.js")),"text/javascript");
    if (url.pathname === "/style.css") return send(200,readFileSync(join(product,"style.css")),"text/css");
    if (url.pathname === "/spa-config") return send(200,JSON.stringify(client("spa")),"application/json");
    if (/^\/sdk\/(?:index|protocol-[\w-]+)\.js$/.test(url.pathname)) {
      return send(200,readFileSync(join(sdk,url.pathname.slice(5))),"text/javascript");
    }
    if (url.pathname === "/bff/start") {
      for (const [id,tx] of transactions) if (tx.expires <= Date.now()) transactions.delete(id);
      const active = (req.headers.cookie ?? "").split(";").filter(c => c.trim().startsWith("__Host-oidc-pending-"));
      if (transactions.size >= 512 || active.length >= 8) return send(429,"请先完成一个已打开的登录，或稍后重试。");
      const {transaction,target} = await beginServerLogin(client("bff"));
      const id = nonce();
      transactions.set(id,transaction);
      res.setHeader("Set-Cookie",setCookie("oidc-pending-" + transaction.state,id,600));
      return redirect(target.href);
    }
    if (url.pathname === "/bff/callback") {
      const states = url.searchParams.getAll("state");
      if (states.length !== 1 || !/^[A-Za-z0-9_-]{43}$/.test(states[0])) return send(400,"登录状态无效。");
      const pending = "oidc-pending-" + states[0];
      const id = takeCookie(req,pending);
      const tx = transactions.get(id);
      transactions.delete(id);
      res.setHeader("Set-Cookie",setCookie(pending,"",0));
      if (!tx) return send(400,page("登录已结束",'<a href="/">重新登录</a>'));
      const login = await completeServerLogin(client("bff"),tx,url.href,config.bffSecret);
      for (const [key, entry] of sessions) if (entry.expires <= Date.now()) sessions.delete(key);
      if (sessions.size >= 512) return send(429,"请稍后重试。");
      const session = nonce(), seconds = Math.min(login.expiresIn,3600);
      sessions.set(session,{accessToken:login.accessToken,expires:Date.now() + seconds*1000});
      res.setHeader("Set-Cookie",[setCookie(pending,"",0),setCookie("report-session",session,seconds)]);
      return redirect("/bff/me");
    }
    if (["/bff/me","/reports/sample-report","/reports/other-report"].includes(url.pathname)) {
      const session = sessions.get(takeCookie(req,"report-session"));
      if (!session || session.expires <= Date.now()) return send(401,page("请登录报告产品",'<a href="/">返回登录</a>'));
      if (url.pathname === "/bff/me") return send(200,page("已登录报告产品",'<p>打开报告时，产品会核对你当前的权限。</p><nav class="destinations" aria-label="报告"><a href="/reports/sample-report">读取示例报告</a><a href="/reports/other-report">读取另一份报告</a></nav><footer><a href="/">返回首页</a></footer>'));
      let report;
      try {
        report = await fetch(new URL("/api" + url.pathname,config.reportOrigin),
          {headers:{Authorization:"Bearer " + session.accessToken},redirect:"error",signal:AbortSignal.timeout(4000)});
        if (report.ok) return send(200,await report.text(),"application/json; charset=utf-8");
      } catch { /* A report requires a confirmed authorization decision. */ }
      const status = [401,403,404].includes(report?.status) ? report.status : 503;
      return send(status,page(({401:"请重新登录",403:"当前无权读取这份报告",404:"报告不存在",503:"暂时无法核对权限"})[status],'<a href="/bff/me">返回报告列表</a>'));
    }
    send(404,"页面不存在。");
  } catch {send(400,page("登录未完成",'<a href="/">返回产品，重新登录</a>'));}
});
server.listen(Number(origin.port || 443),"127.0.0.1");
