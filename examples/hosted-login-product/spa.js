import {beginLogin, completeLogin} from "/sdk/index.js";

const config = await (await fetch("/spa-config",{cache:"no-store"})).json();
const status = document.querySelector("#status");
const button = document.querySelector("#login");
if (location.pathname === "/spa/callback") {
  try {
    const login = await completeLogin(config);
    status.textContent = "已登录报告产品。当前租户为 " + login.tenantId + "。";
  } catch {
    status.textContent = "登录未完成或已过期，请重新登录。";
    button.hidden = false;
  }
} else {
  status.textContent = "使用租户账号登录报告产品。";
  button.hidden = false;
}
button.addEventListener("click",async () => {
  button.disabled = true;
  try {await beginLogin(config);} catch {button.disabled = false;status.textContent = "无法开始登录，请重新尝试。";}
});
