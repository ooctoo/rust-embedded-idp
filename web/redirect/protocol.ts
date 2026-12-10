import {createLocalJWKSet, jwtVerify} from "jose";

/** Product-owned configuration fixed at build/deployment time, never populated from the callback. */
export interface LoginConfig {
  issuer: string;
  clientId: string;
  tenantId: string;
  redirectUri: string;
  idTokenAlgorithm: "RS256" | "ML-DSA-44";
}
export interface Transaction {
  issuer: string; client: string; tenant: string; redirect: string; alg: string;
  state: string; nonce: string; verifier: string; expires: number;
}
export interface ProductLogin {
  accessToken: string; idToken: string; subject: string; tenantId: string; expiresIn: number;
}
const ttl = 600_000;
export function secureUrl(value: string): URL {
  const url = new URL(value);
  if (url.username || url.password || url.hash || !(url.protocol === "https:" ||
    url.protocol === "http:" && ["127.0.0.1", "[::1]"].includes(url.hostname))) throw Error("Invalid login URL");
  return url;
}
function base64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+","-").replaceAll("/","_").replace(/=+$/, "");
}
function random() { return base64(crypto.getRandomValues(new Uint8Array(32))); }

export async function createTransaction(config: LoginConfig) {
  const issuer = secureUrl(config.issuer), callback = secureUrl(config.redirectUri);
  if (issuer.search || !config.clientId || !config.tenantId || config.tenantId === "0" ||
    !["RS256","ML-DSA-44"].includes(config.idTokenAlgorithm) ||
    ["code","error","state","iss","error_description"].some(key => callback.searchParams.has(key))) throw Error("Invalid login configuration");
  const base = issuer.href.replace(/\/$/, "");
  const verifier = random(), nonce = random(), state = random();
  const challenge = base64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
  const target = new URL(base + "/auth/hosted/authorize");
  target.search = new URLSearchParams({response_type:"code", client_id:config.clientId, redirect_uri:config.redirectUri,
    scope:"openid", state, nonce, code_challenge:challenge, code_challenge_method:"S256"}).toString();
  const transaction: Transaction = {issuer:config.issuer, client:config.clientId, tenant:config.tenantId, redirect:config.redirectUri,
    alg:config.idTokenAlgorithm, state, nonce, verifier, expires:Date.now() + ttl};
  return {target, transaction};
}

export function callbackParameters(config: LoginConfig, url: string) {
  const redirect = secureUrl(config.redirectUri);
  const callback = new URL(url);
  if (callback.origin !== redirect.origin || callback.pathname !== redirect.pathname || callback.hash) throw Error("Wrong login callback");
  const params = new URLSearchParams(callback.search);
  for (const name of ["code","error","state","iss","error_description"]) callback.searchParams.delete(name);
  if (callback.href !== redirect.href) throw Error("Unexpected callback parameters");
  return params;
}

export async function exchange(config: LoginConfig, tx: Transaction, params: URLSearchParams, clientAuthentication?: string): Promise<ProductLogin> {
  const base = secureUrl(config.issuer).href.replace(/\/$/, "");
  if (tx.issuer !== config.issuer || tx.client !== config.clientId || tx.redirect !== config.redirectUri ||
    tx.tenant !== config.tenantId || tx.alg !== config.idTokenAlgorithm || !Number.isSafeInteger(tx.expires) ||
    tx.expires <= Date.now() || tx.expires > Date.now() + ttl ||
    ![tx.state,tx.nonce,tx.verifier].every(v => typeof v === "string" && /^[A-Za-z0-9_-]{43}$/.test(v)) ||
    params.getAll("state").length !== 1 || params.get("state") !== tx.state ||
    params.has("iss") && (params.getAll("iss").length !== 1 || params.get("iss") !== tx.issuer)) throw Error("Invalid or expired login transaction");
  const code = params.get("code");
  if (params.has("error") || !code || params.getAll("code").length !== 1) throw Error("Authorization was not completed");
  const form = new URLSearchParams({grant_type:"authorization_code", redirect_uri:tx.redirect, code, code_verifier:tx.verifier});
  if (!clientAuthentication) form.set("client_id",tx.client);
  const token = await fetch(base + "/oidc/token", {method:"POST", credentials:"omit", redirect:"error", cache:"no-store",
    headers:clientAuthentication ? {Authorization:clientAuthentication} : undefined,
    body:form});
  if (!token.ok) throw Error("Code exchange failed");
  const tokens = await token.json();
  if (typeof tokens.access_token !== "string" || !tokens.access_token || typeof tokens.id_token !== "string" ||
    String(tokens.token_type).toLowerCase() !== "bearer" || !Number.isSafeInteger(tokens.expires_in) ||
    tokens.expires_in <= 0 || !clientAuthentication && "refresh_token" in tokens) throw Error("Invalid product token response");
  const response = await fetch(base + "/oidc/jwks", {credentials:"omit", redirect:"error"});
  if (!response.ok) throw Error("Issuer keys unavailable");
  const keys = createLocalJWKSet(await response.json());
  const {payload} = await jwtVerify(tokens.id_token, keys, {algorithms:[config.idTokenAlgorithm],issuer:tx.issuer,audience:tx.client,
    requiredClaims:["exp","iat","sub","nonce","tenant_id","token_use"]});
  if (payload.token_use !== "id" || payload.aud !== tx.client || payload.tenant_id !== tx.tenant ||
    typeof payload.sub !== "string" || !payload.sub || payload.nonce !== tx.nonce ||
    typeof payload.iat !== "number" || payload.iat > Math.floor(Date.now()/1000) + 30) throw Error("Invalid ID token claims");
  return {accessToken:tokens.access_token,idToken:tokens.id_token,subject:payload.sub,tenantId:tx.tenant,expiresIn:tokens.expires_in};
}
