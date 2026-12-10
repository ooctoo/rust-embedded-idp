import {callbackParameters, createTransaction, exchange, secureUrl, type LoginConfig, type ProductLogin, type Transaction} from "./protocol";
export type {LoginConfig, ProductLogin} from "./protocol";

function browserContext(config: LoginConfig) {
  const redirect = secureUrl(config.redirectUri);
  if (redirect.origin !== location.origin || window.top !== window.self || window.opener) throw Error("Invalid login context");
  return {redirect, key:"embedded-idp:oidc:" + JSON.stringify([config.issuer,config.clientId,config.tenantId])};
}

export async function beginLogin(config: LoginConfig): Promise<void> {
  const {key} = browserContext(config);
  const {target, transaction} = await createTransaction(config);
  sessionStorage.setItem(key, JSON.stringify(transaction));
  try { location.assign(target.href); } catch (error) { sessionStorage.removeItem(key); throw error; }
}

export async function completeLogin(config: LoginConfig): Promise<ProductLogin> {
  const {key, redirect} = browserContext(config);
  const params = callbackParameters(config, location.href);
  history.replaceState(null, "", redirect.pathname + redirect.search);
  const raw = sessionStorage.getItem(key);
  sessionStorage.removeItem(key);
  if (!raw) throw Error("No pending login in this tab");
  const transaction: Transaction = JSON.parse(raw);
  return exchange(config, transaction, params);
}
