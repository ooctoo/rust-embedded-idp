export const channelNames = {
  web_bff: "服务端 Web（BFF）", web_spa: "浏览器单页应用（SPA）", ios_https: "iOS 通用链接",
  android_https: "Android 应用链接", native_private: "原生应用专用协议", desktop_loopback: "桌面本机回环",
} as const;
export type LoginChannel = keyof typeof channelNames;
export interface LoginProfile {
  client_id: string; tenant_id: string; login_entry: string; issuer: string; channel: LoginChannel;
  application_identity: string | null; approved_redirect_uris: string[]; approved_browser_origins: string[];
  redirect_uris: string[]; browser_origins: string[]; enabled: boolean; version: number;
}

export function loginProfileFrom(raw: unknown, client: string, tenant: string): LoginProfile {
  if (!raw || typeof raw !== "object") throw new Error("未收到有效的渠道配置，请重新读取。");
  const p = raw as Record<string, unknown>;
  if (p.client_id !== client || p.tenant_id !== tenant) throw new Error("该客户端不属于当前选定的租户。");
  if (typeof p.login_entry !== "string" || typeof p.issuer !== "string" || typeof p.channel !== "string" ||
      !Object.hasOwn(channelNames, p.channel) || typeof p.enabled !== "boolean" || !Number.isSafeInteger(p.version) || Number(p.version) < 1 ||
      !(p.application_identity === null || typeof p.application_identity === "string") ||
      ![p.redirect_uris, p.approved_redirect_uris, p.browser_origins, p.approved_browser_origins].every(v =>
        Array.isArray(v) && v.length <= 32 && v.every(item => typeof item === "string"))) {
    throw new Error("渠道配置格式无效，请重新读取。");
  }
  return raw as LoginProfile;
}
export function profilePath(id: string, platform: boolean): string {
  if (!/^[A-Za-z0-9_.-]{1,128}$/.test(id) || id === "." || id === "..") throw new Error("请填写有效的客户端 ID。");
  const part = encodeURIComponent(id);
  return platform ? `/clients/${part}/login-profile` : `/tenant-governance/self/login-clients/${part}`;
}

