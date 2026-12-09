import {callbackParameters, createTransaction, exchange, type LoginConfig, type Transaction} from "./protocol";
export type {LoginConfig, ProductLogin, Transaction} from "./protocol";

/** Store transaction on the product server and send only target to the browser. */
export const beginServerLogin = createTransaction;

/** The caller must take and remove the current browser's transaction before exchange. */
export async function completeServerLogin(config: LoginConfig, transaction: Transaction, callbackUrl: string, clientSecret: string) {
  if (!clientSecret) throw Error("Missing server credential");
  const formValue = (value: string) => new URLSearchParams({value}).toString().slice(6);
  const basic = "Basic " + btoa(formValue(config.clientId) + ":" + formValue(clientSecret));
  return exchange(config, transaction, callbackParameters(config, callbackUrl), basic);
}
