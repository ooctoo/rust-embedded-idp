import { loginProfileFrom, profilePath, type LoginProfile } from "./oidc-profiles-client";
export interface Capabilities {
  tenancy_enabled: boolean;
  login_tenant_policy: "fixed" | "choose_after_authentication";
  fixed_tenant_id?: string;
}

import { BrowserSessionCoordinator, assertBrowserOrigin, developmentBrowserMode, secureRandomUuid, type BrowserClientConfig } from "../embedded/browser-session";
import type { AccountSecurityOperation, SecurityIdentity } from "../embedded/account-security-client";

export interface Session {
  tenant_id: string;
  account_id: string;
  session_id: string;
  client_id?: string;
}

function responseCode(value: unknown): string | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const item = value as Record<string, unknown>;
  const code = item.code ?? (typeof item.error === "string" ? item.error :
    item.error && typeof item.error === "object" && !Array.isArray(item.error) ? (item.error as Record<string, unknown>).code : undefined);
  return typeof code === "string" ? code : undefined;
}
function sameSecurityIdentity(session: Session, expected: Session) {
  return session.tenant_id === expected.tenant_id && session.account_id === expected.account_id &&
    session.session_id === expected.session_id && session.client_id === expected.client_id;
}

interface Credentials {
  refreshAt: number;
  session: Session;
  tokens: {
    access_token: string;
    refresh_token: string;
    access_expires_at_unix_secs: number;
    refresh_expires_at_unix_secs: number;
  };
}

export interface Tenant {
  tenant_id: string;
  name: string;
  status: "active" | "suspended" | "archived";
  membership_status: "active" | "suspended" | "removed";
}

export interface TenantPage {
  tenants: Tenant[];
  has_more: boolean;
  next_cursor?: string;
}

export interface AuthState {
  capabilities?: Capabilities;
  session?: Session;
  accountName?: string;
  tenantWorkspace?: { tenantName: string; canSwitchTenant: boolean };
  selecting: boolean;
  accessExpiresAt?: number;
  sessionChanged?: boolean;
}

export interface AdminPage<T> { items: T[]; has_more: boolean; next_cursor?: string | null }
export const integrationScopes = ["decisions.check","userinfo.profile","userinfo.email","userinfo.entitlements"] as const;
export type IntegrationScope = typeof integrationScopes[number];
export interface ServiceBindingInput { business_id: string; token_profile: string; scopes?: IntegrationScope[]; expected?: {client_id: string; issuer: string; audience: string} }
export interface ServiceBinding extends ServiceBindingInput { client_id: string; issuer: string; audience: string }
export interface ApplicationKey {
  credential_id: string; expires_at_unix_secs: number; old_valid_until_unix_secs: number | null;
  status: "current" | "retiring" | "retired" | "expired" | "revoked"; usable: boolean;
}
export type ApplicationAuthMode = "direct" | "dual" | "oauth_only";
export type ApplicationAuthMethod = "client_secret_basic" | "private_key_jwt" | "tls_client_auth";
const authMethods: readonly string[] = ["client_secret_basic","private_key_jwt","tls_client_auth"];
export type ApplicationAuthSettings = {mode:ApplicationAuthMode;version:number;method:ApplicationAuthMethod;methods: ApplicationAuthMethod[];issuer?: string;tokenEndpoint?: string;mtlsTokenEndpoint?: string};
export type ApplicationMaterial = {material_id:string;method:ApplicationAuthMethod;key_id:string;expires_at:number;retire_at:number|null;revoked:boolean};
export type ApplicationKeyUsage = {last_authenticated_at: number | null; last_success_at: number | null;
  buckets: {hour: number; endpoint: "decisions" | "userinfo" | "token"; mode: "direct" | "exchange" | "oauth"; outcome: string; count: number}[]};
export interface ApplicationService {
  service_id: string; tenant_id: string; name: string; status: "active" | "disabled";
  bindings: ServiceBinding[]; grant_version: number; read_user_info: boolean; credentials: ApplicationKey[];
}
export type CredentialChange =
  | { kind: "register"; name: string; bindings: ServiceBindingInput[]; read_user_info?: boolean }
  | { kind: "issue" | "disable"; service_id: string }
  | { kind: "revoke" | "rotate"; service_id: string; credential_id: string };
const serviceUuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
function applicationBindingFrom(item: unknown): ServiceBinding {
    const b = object(item);
    const {business_id, token_profile, client_id, issuer, audience} = b;
    if (typeof business_id !== "string" || !business_id || typeof token_profile !== "string" || !token_profile ||
        typeof client_id !== "string" || !client_id || typeof issuer !== "string" || !issuer ||
        typeof audience !== "string" || !audience) throw invalidResponse();
    const scopes = b.scopes;
  if (scopes !== undefined && (!Array.isArray(scopes) || new Set(scopes).size !== scopes.length ||
    scopes.some(scope => !integrationScopes.includes(scope)))) throw invalidResponse();
  return {business_id, token_profile, client_id, issuer, audience, scopes: scopes as IntegrationScope[] | undefined};
}
function applicationServiceFrom(input: unknown, tenant: string, id?: string): ApplicationService {
  const s = object(input);
  if (s.tenant_id !== tenant || typeof s.service_id !== "string" || !serviceUuid.test(s.service_id) ||
      (id !== undefined && s.service_id !== id) || typeof s.name !== "string" ||
      (s.status !== "active" && s.status !== "disabled") || !Array.isArray(s.bindings) || !Array.isArray(s.credentials) ||
      (s.read_user_info !== undefined && typeof s.read_user_info !== "boolean") ||
      (s.grant_version !== undefined && (!Number.isSafeInteger(s.grant_version) || Number(s.grant_version) < 1))) throw invalidResponse();
  const bindings = s.bindings.map(applicationBindingFrom);
  const credentials = s.credentials.map(item => {
    const k = object(item);
    if (typeof k.credential_id !== "string" || !serviceUuid.test(k.credential_id) ||
        !Number.isSafeInteger(k.expires_at_unix_secs) || !(k.old_valid_until_unix_secs === null || Number.isSafeInteger(k.old_valid_until_unix_secs)) ||
        !["current", "retiring", "retired", "expired", "revoked"].includes(String(k.status)) || typeof k.usable !== "boolean") throw invalidResponse();
    return {credential_id: k.credential_id, expires_at_unix_secs: Number(k.expires_at_unix_secs),
      old_valid_until_unix_secs: k.old_valid_until_unix_secs as number | null, status: k.status as ApplicationKey["status"], usable: k.usable};
  });
  return {service_id:s.service_id, tenant_id:tenant, name:s.name, status:s.status,
    read_user_info:s.read_user_info === true, grant_version:Number(s.grant_version ?? 1), bindings, credentials};
}
export interface GovernanceSummary {
  tenant_id: string; version: number; state: "legacy_unclaimed" | "owned"; owner_account_id: string | null;
  is_owner: boolean; is_tenant_admin: boolean; can_claim: boolean; can_transfer: boolean;
  can_manage_admins: boolean; can_archive: boolean; can_recover: boolean;
}
export type GovernanceAction = "claim-owner" | "transfer-owner" | "appoint" | "remove-admin" | "archive" | "recover";
type GovernanceHeaders = { "If-Match": string; "Idempotency-Key": string };
export interface BrandingFields {
  display_name: string | null; tagline: string | null; locale: "zh-CN" | "en" | null; primary_color: string | null; logo_asset_id: string | null;
}
export interface PublishedBranding extends BrandingFields {version: number; asset_id: string | null}
export interface BrandingSnapshot {
  tenant_id: string; version: number; draft: BrandingFields;
  published: PublishedBranding | null; previous_published: PublishedBranding | null;
}
function brandingSnapshot(value: unknown, tenant: string): BrandingSnapshot {
  const row = object(value);
  const isAssetId = (id: unknown) => id === null || typeof id === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(id);
  function fields(raw: unknown, published: boolean) {
    const v = object(raw);
    return [v.display_name, v.tagline].every(text => text === null || typeof text === "string") &&
      (v.locale === null || v.locale === "zh-CN" || v.locale === "en") &&
      (v.primary_color === null || typeof v.primary_color === "string" && /^#[0-9a-f]{6}$/i.test(v.primary_color)) &&
      isAssetId(v.logo_asset_id) && (!published || (Number.isSafeInteger(v.version) && Number(v.version) > 0 && isAssetId(v.asset_id)));
  }
  if (row.tenant_id !== tenant || !Number.isSafeInteger(row.version) || Number(row.version) < 0 ||
      !fields(row.draft, false) || [row.published, row.previous_published].some(v => v !== null && !fields(v,true))) throw invalidResponse();
  return row as unknown as BrandingSnapshot;
}
export type RegistrationPolicy = {
  version: number; tenant_id: string; allowed_fixed_entries: string[]; allow_registration: boolean; member_self_service?: boolean; channels: string[];
  email_proof: "verified_account" | "fresh_challenge"; username_mode: "off" | "optional" | "required";
  email_domains: {domain: string; include_subdomains: boolean}[];
};

function registrationPolicy(value: unknown, tenant: string): RegistrationPolicy {
  const r = object(value);
  if (r.tenant_id !== tenant || !Number.isSafeInteger(r.version) || Number(r.version) < 1
    || (r.member_self_service !== undefined && typeof r.member_self_service !== "boolean")
    || typeof r.allow_registration !== "boolean" || !["verified_account", "fresh_challenge"].includes(String(r.email_proof))
    || !["off", "optional", "required"].includes(String(r.username_mode))
    || ![r.channels, r.allowed_fixed_entries].every(v => Array.isArray(v) && v.every(s => typeof s === "string"))
    || !Array.isArray(r.email_domains) || !r.email_domains.every(v => v && typeof v.domain === "string" && typeof v.include_subdomains === "boolean")) throw invalidResponse();
  return r as unknown as RegistrationPolicy;
}
export type SortOrder = "asc" | "desc";
export interface ManagedTenant {
  tenant_id: string; name: string; status: "active" | "suspended" | "archived";
}
export type InitialAdministrator = { kind: "existing"; subject_id: string } | { kind: "new"; email: string; password: string; display_name?: string };
export interface TenantDetail extends ManagedTenant { allow_registration: boolean; version: number }
export interface Role {
  tenant_id: string; business_id: string; role_id: string; key: string; name: string; version: number;
  status: "active" | "disabled";
  kind: "business" | "business_admin" | "system_admin" | "tenant_security_admin";
}
export interface PermissionKey { business_id: string; resource_type: string; action: string }
export interface RoleDetail extends Role { permissions: PermissionKey[] }
export interface PermissionDefinition extends PermissionKey { tenant_id: string; description: string; category: "business"; enabled: boolean; archived: boolean; version: number }
export interface DirectoryPermission extends PermissionKey { tenant_id: string; description: string; category: "business" | "tenant" | "platform"; enabled: boolean; archived: boolean; version: number }
export interface PermissionDirectoryFilter { resource_type?: string; category?: DirectoryPermission["category"]; enabled?: boolean }
export interface PermissionChange { before: DirectoryPermission | null; after: DirectoryPermission }
export interface AuditRecord {
  audit_id: string; occurred_at_unix_secs: number; actor_id: string; actor_domain: string | null;
  actor_session_id: string | null; authentication_source: string; target_domain: string;
  target_business_id: string | null; operation: string; request_id: string;
}
export interface AuditDetail extends AuditRecord { change: Record<string, unknown> }
export interface AuditFilter {
  business_id?: string; actor_id?: string; operation?: string;
  occurred_after_unix_secs?: number; occurred_before_unix_secs?: number;
}
export interface DiagnosticInput extends PermissionKey { subject_id: string; resource_id?: string }
export interface DiagnosticResult extends Omit<DiagnosticInput, "resource_id"> { audit_id: string; tenant_id: string; resource_id: string | null; decision: "allow" | "deny" }
const permissionName = (value: unknown): value is string => typeof value === "string" && /^[a-z][a-z0-9_.-]{0,63}$/.test(value);
const permissionId = (key: PermissionKey) => `${key.business_id}::${key.resource_type}::${key.action}`;
function auditRecordFrom(value: unknown, target: string): AuditRecord {
  const r = object(value);
  if (!(r.target_business_id === null || permissionName(r.target_business_id)) || r.target_domain !== target || ![r.audit_id, r.actor_id, r.authentication_source, r.request_id].every(validId) ||
      !(r.actor_domain === null && r.authentication_source === "personal_session" || validId(r.actor_domain)) ||
      !(r.actor_session_id === null || validId(r.actor_session_id)) || !permissionName(r.operation) || !validTime(r.occurred_at_unix_secs)) throw invalidResponse();
  return { audit_id: r.audit_id as string, occurred_at_unix_secs: r.occurred_at_unix_secs as number,
    actor_id: r.actor_id as string, actor_domain: r.actor_domain as string | null, actor_session_id: r.actor_session_id as string | null,
    authentication_source: r.authentication_source as string, target_domain: target, target_business_id: r.target_business_id as string | null, operation: r.operation as string, request_id: r.request_id as string };
}
function auditFilterQuery(filter: AuditFilter, cursor?: string) {
  if (filter.business_id !== undefined && (!permissionName(filter.business_id) || filter.business_id.startsWith("idp.")) || filter.actor_id !== undefined && !validId(filter.actor_id) || filter.operation !== undefined && !permissionName(filter.operation) ||
      filter.occurred_after_unix_secs !== undefined && !validTime(filter.occurred_after_unix_secs) ||
      filter.occurred_before_unix_secs !== undefined && !validTime(filter.occurred_before_unix_secs) ||
      filter.occurred_after_unix_secs !== undefined && filter.occurred_before_unix_secs !== undefined &&
      filter.occurred_after_unix_secs > filter.occurred_before_unix_secs) throw new ManagementError("请核对审计筛选条件。", 400);
  const query = new URLSearchParams({ limit: "50", ...(cursor ? { cursor } : {}) });
  for (const key of ["business_id", "actor_id", "operation", "occurred_after_unix_secs", "occurred_before_unix_secs"] as const)
    if (filter[key] !== undefined) query.set(key, String(filter[key]));
  return query;
}
function sortOrderQuery(query: URLSearchParams, sortOrder: SortOrder) {
  if (sortOrder !== "asc" && sortOrder !== "desc") throw new ManagementError("请选择有效排序方式。", 400);
  query.set("sort_order", sortOrder);
  return query;
}
function directoryPermissionFrom(value: unknown): DirectoryPermission {
  const p = object(value);
  if (!validId(p.tenant_id) || !returnedBusiness(p.business_id) || !permissionName(p.resource_type) || !permissionName(p.action) || typeof p.description !== "string" ||
      !["business", "tenant", "platform"].includes(String(p.category)) || typeof p.enabled !== "boolean" ||
      typeof p.archived !== "boolean" || !Number.isSafeInteger(p.version) || (p.version as number) < 1) throw invalidResponse();
  return { tenant_id: p.tenant_id, business_id: p.business_id, resource_type: p.resource_type, action: p.action, description: p.description, category: p.category as DirectoryPermission["category"], enabled: p.enabled, archived: p.archived, version: p.version as number };
}
function permissionChangesFrom(value: unknown): PermissionChange[] {
  const result = auditResult(value);
  if (!Array.isArray(result.changes) || result.changes.length > 200) throw invalidResponse();
  const seen = new Set<string>();
  return result.changes.map(value => {
    const c = object(value), after = directoryPermissionFrom(c.after);
    const before = c.before === null ? null : directoryPermissionFrom(c.before);
    const key = permissionId(after);
    if (seen.has(key) || before && (permissionId(before) !== key || before.category !== after.category || before.tenant_id !== after.tenant_id)) throw invalidResponse();
    seen.add(key);
    return { before, after };
  });
}
export interface Account {
  account_id: string; email: string; display_name: string | null;
  status: "pending_verification" | "active" | "disabled" | "closed";
}
export interface Membership { tenant_id: string; account_id: string; status: "active" | "suspended" | "removed"; version: number }
export interface Member extends Account {
  membership: Membership;
}
export type ResourceScope = { kind: "type" } | { kind: "instance"; resource_id: string };
export type BusinessRoleBinding = { binding_id: string; tenant_id: string; business_id: string; subject_id: string; role_id: string; scope: { kind: "business" } };
export type ResourceRoleBinding = { binding_id: string; tenant_id: string; business_id: string; subject_id: string; role_id: string; resource_type: string; scope: ResourceScope };
export type RoleBinding = BusinessRoleBinding | ResourceRoleBinding;

export interface ManagedDevice {
  tenant_id: string; device_id: string; client_id: string; device_name: string;
  proof_key_id: string | null; status: "pending" | "active" | "disabled" | "revoked";
  version: number; key_version: number | null;
  registered_at_unix_secs: number; last_seen_at_unix_secs: number | null;
}
export interface ManagedDeviceBinding {
  tenant_id: string; binding_id: string; device_id: string; account_id: string;
  status: "active" | "suspended" | "unbound"; version: number;
  bound_at_unix_secs: number; unbound_at_unix_secs: number | null;
  last_authenticated_at_unix_secs: number | null;
}
export interface ManagedSession {
  tenant_id: string; session_id: string; account_id: string; client_id: string; device_id: string | null;
  status: "pending" | "active" | "revoked" | "expired";
  created_at_unix_secs: number; expires_at_unix_secs: number; authenticated_at_unix_secs: number; scope: string | null;
}
export interface DeviceFilter {
  account_id?: string; client_id?: string; status?: ManagedDevice["status"];
  registered_after_unix_secs?: number; registered_before_unix_secs?: number;
}
export interface SessionFilter {
  account_id?: string; client_id?: string; device_id?: string; status?: ManagedSession["status"];
  created_after_unix_secs?: number; created_before_unix_secs?: number;
}

export interface ManagedClient {
  client_id: string; client_name: string; redirect_uris: string[];
  client_type: "public_desktop" | "confidential_web" | "profile_public" | "profile_confidential";
  pkce_required: boolean; client_secret_configured: boolean;
}
export interface ClientFilter { client_type?: ManagedClient["client_type"]; pkce_required?: boolean }
export type ClientConfiguration = Omit<ManagedClient, "client_secret_configured"> & { client_secret?: string };

function clientFrom(value: unknown): ManagedClient {
  const c = object(value);
  if (!validId(c.client_id) || typeof c.client_name !== "string" || !c.client_name.trim() ||
      !Array.isArray(c.redirect_uris) || c.redirect_uris.length === 0 || c.redirect_uris.length > 32 ||
      !c.redirect_uris.every(u => typeof u === "string" && u.length > 0) ||
      !["public_desktop", "confidential_web", "profile_public", "profile_confidential"].includes(String(c.client_type)) ||
      typeof c.pkce_required !== "boolean" || typeof c.client_secret_configured !== "boolean" ||
      (c.client_type === "profile_confidential" && !c.pkce_required) ||
      (["public_desktop","profile_public"].includes(String(c.client_type)) && (!c.pkce_required || c.client_secret_configured)) ||
      (["confidential_web","profile_confidential"].includes(String(c.client_type)) && !c.client_secret_configured)) throw invalidResponse();
  return { client_id: c.client_id, client_name: c.client_name, redirect_uris: [...c.redirect_uris],
    client_type: c.client_type as ManagedClient["client_type"], pkce_required: c.pkce_required, client_secret_configured: c.client_secret_configured };
}

const validId = (value: unknown): value is string => typeof value === "string" && /^[A-Za-z0-9_.-]{1,128}$/.test(value);
const validTime = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= 8_640_000_000_000;
function requireId(value: string) {
  if (!validId(value)) throw new ManagementError("请输入有效 ID，最多 128 位字母、数字、点、下划线或连字符。", 400);
}
function deviceFrom(value: unknown, tenant: string): ManagedDevice {
  const d = object(value);
  if (d.tenant_id !== tenant || !validId(d.device_id) || !validId(d.client_id) || typeof d.device_name !== "string" ||
      !(d.proof_key_id === null || typeof d.proof_key_id === "string" && d.proof_key_id.length > 0) ||
      !(d.key_version === null || Number.isSafeInteger(d.key_version) && (d.key_version as number) > 0) ||
      !["pending", "active", "disabled", "revoked"].includes(String(d.status)) || !Number.isSafeInteger(d.version) || (d.version as number) <= 0 || !validTime(d.registered_at_unix_secs) ||
      !(d.last_seen_at_unix_secs === null || validTime(d.last_seen_at_unix_secs))) throw invalidResponse();
  return { tenant_id: tenant, device_id: d.device_id, client_id: d.client_id, device_name: d.device_name,
    proof_key_id: d.proof_key_id as string | null, status: d.status as ManagedDevice["status"],
    version: d.version as number, key_version: d.key_version as number | null,
    registered_at_unix_secs: d.registered_at_unix_secs, last_seen_at_unix_secs: d.last_seen_at_unix_secs as number | null };
}
function deviceBindingFrom(value: unknown, tenant: string, device: string): ManagedDeviceBinding {
  const b = object(value);
  if (b.tenant_id !== tenant || b.device_id !== device || !validId(b.binding_id) || !validId(b.account_id) ||
      !["active", "suspended", "unbound"].includes(String(b.status)) || !Number.isSafeInteger(b.version) || (b.version as number) < 1 ||
      !validTime(b.bound_at_unix_secs) || !(b.unbound_at_unix_secs === null || validTime(b.unbound_at_unix_secs)) ||
      !(b.last_authenticated_at_unix_secs === null || validTime(b.last_authenticated_at_unix_secs))) throw invalidResponse();
  return { tenant_id: tenant, binding_id: b.binding_id as string, device_id: device, account_id: b.account_id as string,
    status: b.status as ManagedDeviceBinding["status"], version: b.version as number,
    bound_at_unix_secs: b.bound_at_unix_secs as number, unbound_at_unix_secs: b.unbound_at_unix_secs as number | null,
    last_authenticated_at_unix_secs: b.last_authenticated_at_unix_secs as number | null };
}
function managedSessionFrom(value: unknown, tenant: string): ManagedSession {
  const s = object(value);
  if (s.tenant_id !== tenant || ![s.session_id, s.account_id, s.client_id].every(validId) ||
      !(s.device_id === null || validId(s.device_id)) || !(s.scope === null || typeof s.scope === "string") ||
      !["pending", "active", "revoked", "expired"].includes(String(s.status)) ||
      ![s.created_at_unix_secs, s.expires_at_unix_secs, s.authenticated_at_unix_secs].every(validTime)) throw invalidResponse();
  return { tenant_id: tenant, session_id: s.session_id as string, account_id: s.account_id as string, client_id: s.client_id as string,
    device_id: s.device_id as string | null, scope: s.scope as string | null, status: s.status as ManagedSession["status"],
    created_at_unix_secs: s.created_at_unix_secs as number, expires_at_unix_secs: s.expires_at_unix_secs as number, authenticated_at_unix_secs: s.authenticated_at_unix_secs as number };
}
function filterQuery(filter: DeviceFilter | SessionFilter, statuses: string[], after: string, before: string, cursor?: string) {
  const query = new URLSearchParams({ limit: "50", ...(cursor ? { cursor } : {}) });
  for (const key of ["account_id", "client_id", "device_id"] as const) {
    const value = (filter as SessionFilter)[key];
    if (value !== undefined) { requireId(value); query.set(key, value); }
  }
  if (filter.status !== undefined) {
    if (!statuses.includes(filter.status)) throw new ManagementError("请选择有效状态。", 400);
    query.set("status", filter.status);
  }
  const values = filter as Record<string, unknown>;
  for (const key of [after, before]) {
    if (values[key] !== undefined) {
      if (!validTime(values[key])) throw new ManagementError("请选择有效时间。", 400);
      query.set(key, String(values[key]));
    }
  }
  if (values[after] !== undefined && values[before] !== undefined && (values[after] as number) > (values[before] as number)) {
    throw new ManagementError("开始时间不能晚于结束时间。", 400);
  }
  return query;
}
function auditResult(value: unknown) {
  const result = object(value);
  if (typeof result.audit_id !== "string" || !result.audit_id) throw invalidResponse();
  return result;
}

export interface SecurityAdministrator {
  tenant_id: string; tenant_status: ManagedTenant["status"];
  account: Account & { membership: Membership | null };
  role: Role; binding: RoleBinding | null;
}

function tenantDetailFrom(value: unknown, tenant: string): TenantDetail {
  const t = object(value);
  if (t.tenant_id !== tenant || tenant === "0" || typeof t.name !== "string" ||
      !["active", "suspended", "archived"].includes(String(t.status)) || typeof t.allow_registration !== "boolean" ||
      !Number.isSafeInteger(t.version) || (t.version as number) < 1) throw invalidResponse();
  return t as unknown as TenantDetail;
}

function accountFrom(value: unknown): Account {
  const a = object(value);
  if (typeof a.account_id !== "string" || !a.account_id || typeof a.email !== "string" ||
      !(a.display_name === null || typeof a.display_name === "string") ||
      !["pending_verification", "active", "disabled", "closed"].includes(String(a.status))) throw invalidResponse();
  return { account_id: a.account_id, email: a.email, display_name: a.display_name as string | null, status: a.status as Account["status"] };
}

function membershipFrom(value: unknown, tenant: string, subject: string): Membership {
  const m = object(value);
  if (m.tenant_id !== tenant || m.account_id !== subject || !["active", "suspended", "removed"].includes(String(m.status)) ||
      !Number.isSafeInteger(m.version) || (m.version as number) < 1) throw invalidResponse();
  return m as unknown as Membership;
}

function memberFrom(value: unknown, tenant: string): Member {
  const account = accountFrom(value);
  return { ...account, membership: membershipFrom(object(value).membership, tenant, account.account_id) };
}

function returnedBusiness(value: unknown): value is string {
  return permissionName(value) && !value.startsWith("idp.");
}

function bindingFrom(value: unknown, tenant: string, business: string | undefined, subject: string): RoleBinding {
  const b = object(value);
  const scope = object(b.scope);
  if (b.tenant_id !== tenant || !returnedBusiness(b.business_id) || business !== undefined && b.business_id !== business || b.subject_id !== subject ||
      ![b.binding_id, b.role_id].every(v => typeof v === "string" && v.length)) throw invalidResponse();
  if (scope.kind === "business" && b.resource_type === undefined) return b as unknown as BusinessRoleBinding;
  if (typeof b.resource_type !== "string" || !b.resource_type ||
      !(scope.kind === "type" && scope.resource_id === undefined ||
        scope.kind === "instance" && typeof scope.resource_id === "string" && /^[A-Za-z0-9_.-]{1,256}$/.test(scope.resource_id))) throw invalidResponse();
  return b as unknown as ResourceRoleBinding;
}

function pageFrom<T>(value: unknown, decode: (item: unknown) => T): AdminPage<T> {
  const page = object(value);
  if (!Array.isArray(page.items) || page.items.length > 50 || typeof page.has_more !== "boolean" ||
      (page.has_more && (typeof page.next_cursor !== "string" || !page.next_cursor))) throw invalidResponse();
  return { items: page.items.map(decode), has_more: page.has_more, next_cursor: page.has_more ? page.next_cursor as string : undefined };
}

function roleFrom(value: unknown, tenant: string, business?: string): Role {
  const r = object(value);
  if (r.tenant_id !== tenant || !returnedBusiness(r.business_id) || business !== undefined && r.business_id !== business || ![r.role_id, r.key, r.name].every(v => typeof v === "string" && v.length) ||
      typeof r.version !== "number" || !Number.isSafeInteger(r.version) || r.version < 1 ||
      !["active", "disabled"].includes(String(r.status)) || !["business", "business_admin", "system_admin", "tenant_security_admin"].includes(String(r.kind))) throw invalidResponse();
  return r as unknown as Role;
}

function detailFrom(value: unknown, tenant: string, business: string): RoleDetail {
  const role = roleFrom(value, tenant, business);
  const permissions = object(value).permissions;
  if (!Array.isArray(permissions) || permissions.length > 200) throw invalidResponse();
  for (const entry of permissions) {
    const p = object(entry);
    if (p.business_id !== business || ![p.resource_type, p.action].every(v => typeof v === "string" && v.length)) throw invalidResponse();
  }
  return { ...role, permissions: permissions as RoleDetail["permissions"] };
}

export class ManagementError extends Error {
  status: number;
  constructor(message: string, status = 0, public readonly code?: string) {
    super(message);
    this.status = status;
  }
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw invalidResponse();
  return value as Record<string, unknown>;
}

function invalidResponse() {
  return new ManagementError("管理服务响应无效，请重新登录或联系管理员。");
}

function selectionTicketFrom(value: unknown) {
  const result = object(value);
  if (result.status !== "tenant_selection_required" || typeof result.selection_ticket !== "string" ||
      !/^[\w-]+$/.test(result.selection_ticket) || typeof result.expires_in !== "number" ||
      !Number.isSafeInteger(result.expires_in) || result.expires_in <= 0) throw invalidResponse();
  return { ticket: result.selection_ticket, expiresAt: Date.now() + result.expires_in * 1000 };
}

function sessionFrom(value: unknown): Session {
  const s = object(value);
  if (![s.tenant_id, s.account_id, s.session_id].every(v => typeof v === "string" && v.length)) {
    throw invalidResponse();
  }
  return { tenant_id: s.tenant_id as string, account_id: s.account_id as string, session_id: s.session_id as string,
    ...(typeof s.client_id === "string" && s.client_id.length ? { client_id: s.client_id } : {}) };
}

// Credentials never enter React state, browser storage or the legacy API-key client.
export class ManagementClient {
  readonly integrationAdminEnabled: boolean;
  readonly governanceEnabled: boolean;
  readonly registrationPolicyEnabled: boolean;
  private basePath: string;
  private credentials?: Credentials;
  private selection?: { ticket: string; expiresAt: number };
  private revision = 0;
  private refreshing?: Promise<Credentials>;
  private listeners = new Set<() => void>();
  private state: AuthState = { selecting: false };
  private sessionChanged = false;
  private readonly browser?: BrowserSessionCoordinator;
  private readonly development: boolean;
  private restoring?: Promise<Session | undefined>;
  private deviceIntents = new Map<string, string>();
  // Navigation observes the full authenticated write, including access/refresh
  // waits; no credentials, bodies or authentication decisions enter this state.
  private mutationSnapshot: Readonly<{ pending: number; revision: number }> = { pending: 0, revision: 0 };
  getMutationSnapshot = () => this.mutationSnapshot;
  private mutationActivity(delta: number) {
    this.mutationSnapshot = { pending: this.mutationSnapshot.pending + delta,
      revision: this.mutationSnapshot.revision + (delta > 0 ? 1 : 0) };
  }

  constructor(basePath = "/api", options: { integrationAdminEnabled?: boolean; governanceEnabled?: boolean; registrationPolicyEnabled?: boolean; mode?: "token" | "cookie" | "development_login"; browserConfig?: BrowserClientConfig } = {}) {
    this.integrationAdminEnabled = options.integrationAdminEnabled === true;
    this.governanceEnabled = options.governanceEnabled === true;
    this.registrationPolicyEnabled = this.governanceEnabled && options.registrationPolicyEnabled === true;
    this.development = developmentBrowserMode(options.mode, options.browserConfig);
    if (!/^\/(?!\/)[\w/.-]*$/.test(basePath) || basePath.split("/").includes("..")) {
      throw new Error("管理 API 前缀必须是同源绝对路径。");
    }
    this.basePath = basePath.replace(/\/$/, "");
    if (options.mode === "cookie" || this.development) {
      assertBrowserOrigin(typeof location === "undefined" ? "https://embedded-idp.invalid" : location.origin, this.development);
      this.basePath = new URL(this.basePath || "/", "https://embedded-idp.invalid").pathname.replace(/\/$/, "");
      if (!this.development) this.browser = new BrowserSessionCoordinator(`${this.basePath}/admin/auth/browser`, "management");
      this.browser?.subscribe(() => { this.sessionChanged = true; this.clear(); });
    }
  }

  getSnapshot = () => this.state;
  get accountSecurityScope() {
    return JSON.stringify({ purpose: "management", mode: this.development ? "development_login" : this.isCookieMode() ? "cookie" : "token", base: this.basePath || "/" });
  }
  forgetAccountSecuritySession(expected: SecurityIdentity) {
    if (this.credentials && sameSecurityIdentity(this.credentials.session, expected)) this.clear();
  }
  async requestAccountSecurity(operation: AccountSecurityOperation, body: Record<string, unknown>, expected?: SecurityIdentity): Promise<unknown> {
    const identityBound = operation === "sessions" || operation === "revoke" || operation === "password";
    const method = operation === "sessions" ? "GET" : "POST";
    const paths: Record<AccountSecurityOperation, string> = {
      sessions: "/auth/security/sessions", revoke: "/auth/security/sessions/revoke", password: "/auth/security/password",
      "revoke-result": "/auth/security/sessions/revoke/result", "password-result": "/auth/security/password/result",
      "recovery-start": "/auth/password-recovery/start", "recovery-complete": "/auth/password-recovery/complete",
      "recovery-result": "/auth/password-recovery/result",
    };
    const browserPaths: Record<AccountSecurityOperation, string> = {
      sessions: "/security/sessions", revoke: "/security/sessions/revoke", password: "/security/password",
      "revoke-result": "/security/sessions/revoke/result", "password-result": "/security/password/result",
      "recovery-start": "/password-recovery/start", "recovery-complete": "/password-recovery/complete",
      "recovery-result": "/password-recovery/result",
    };
    if (!Object.hasOwn(paths, operation)) throw new ManagementError("请求无效，请重新操作。", 400);
    const path = paths[operation];
    if (!identityBound) {
      return this.isCookieMode() ? this.browserRequest(browserPaths[operation], body) : this.request(path, "POST", body);
    }
    if (!expected || !this.credentials || !sameSecurityIdentity(this.credentials.session, expected)) {
      throw new ManagementError("操作已取消。", 0, "security_session_changed");
    }
    const revision = this.revision;
    const mutation = operation === "revoke" || operation === "password";
    if (mutation) this.mutationActivity(1);
    try {
      if (this.isCookieMode()) {
        return await this.browserOperation(async () => {
          this.browser?.check(); this.current(revision); this.assertSecurityIdentity(expected);
          try {
            const payload = { ...body, expected };
            const value = await this.browserRequest(browserPaths[operation], payload);
            this.current(revision); this.assertSecurityIdentity(expected);
            return value;
          } catch (error) { this.securityFailure(error, revision, expected); throw error; }
        });
      }
      const credentials = await this.access();
      this.current(revision); this.assertSecurityIdentity(expected);
      const url = operation === "sessions" ? `${path}?limit=50${typeof body.cursor === "string" ? `&cursor=${encodeURIComponent(body.cursor)}` : ""}` : path;
      try {
        const value = await this.request(url, method, method === "GET" ? undefined : body, `Bearer ${credentials.tokens.access_token}`);
        this.current(revision); this.assertSecurityIdentity(expected);
        return value;
      } catch (error) { this.securityFailure(error, revision, expected); throw error; }
    } finally { if (mutation) this.mutationActivity(-1); }
  }
  private assertSecurityIdentity(expected: SecurityIdentity) {
    if (!this.credentials || !sameSecurityIdentity(this.credentials.session, expected)) throw new ManagementError("操作已取消。", 0, "security_session_changed");
  }
  private securityFailure(error: unknown, revision: number, expected: SecurityIdentity) {
    if (revision === this.revision && error instanceof ManagementError && error.status === 401 && error.code === "invalid_session") this.forgetAccountSecuritySession(expected);
  }
  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  private publish() {
    const session = this.credentials?.session;
    const previous = this.state.session;
    this.state = {
      capabilities: this.state.capabilities,
      session,
      ...(session && previous && sameSecurityIdentity(session, previous)
        ? { tenantWorkspace: this.state.tenantWorkspace, accountName: this.state.accountName } : {}),
      ...(this.sessionChanged ? { sessionChanged: true } : {}),
      selecting: !!this.selection,
      accessExpiresAt: this.credentials?.tokens.access_expires_at_unix_secs,
    };
    this.listeners.forEach(listener => listener());
  }

  private current(revision: number) {
    if (revision !== this.revision) throw new ManagementError("操作已取消。");
  }

  private clear() {
    this.revision++;
    this.credentials = undefined;
    this.selection = undefined;
    this.refreshing = undefined;
    this.publish();
  }

  private async request(path: string, method = "GET", body?: unknown, authorization?: string, target?: string, business?: string,
    success?: { status: number; json: boolean; png?: boolean }, conditionalHeaders?: GovernanceHeaders): Promise<unknown> {
    let response: Response;
    try {
      const pngBody = body instanceof Blob && body.type === "image/png";
      response = await fetch(`${this.basePath}/admin${path}`, {
        method,
        headers: {
          Accept: success?.png ? "image/png" : "application/json",
          ...conditionalHeaders,
          ...(body === undefined ? {} : { "Content-Type": pngBody ? "image/png" : "application/json" }),
          ...(authorization ? { Authorization: authorization } : {}),
          ...(target === undefined ? {} : { "X-Embedded-Idp-Tenant-Id": target }),
          ...(business === undefined ? {} : { "X-Embedded-IdP-Business-Id": business }),
        },
        body: pngBody ? body : body === undefined ? undefined : JSON.stringify(body),
        credentials: "omit", cache: "no-store", redirect: "error",
        signal: AbortSignal.timeout(15_000),
      });
    } catch {
      throw new ManagementError(method === "GET" || path.startsWith("/auth/") ? "无法连接管理服务，请检查网络后重试。" : "操作结果未确认，请先重新加载数据核对，勿重复提交。");
    }
    if (!response.ok) {
      const messages: Record<number, string> = {
        400: "请求无效，请重新操作。", 401: "凭证无效或已过期，请重新登录。",
        403: "当前账号无权执行此操作。",
        404: path.startsWith("/auth/") ? "管理入口不可用，请检查宿主接入配置。" : "目标资源不存在或不可见，请重新加载。",
        409: "数据已变化或操作与当前状态冲突，请重新加载后核对。",
        413: "提交内容超过大小限制，请缩小后重试。",
        415: "文件格式不受支持，请更换文件后重试。",
        429: "操作过于频繁，请稍后重试。",
      };
      const failure = await response.json().catch(() => undefined);
      const code = responseCode(failure);
      if (path.startsWith("/integration/services") && code) {
        const reasons: Record<string,string> = {
          invalid_request: "请核对业务标识与宿主登记的令牌配置，同一绑定只能登记一次。",
          credential_in_use: "服务已有有效凭证，请使用轮换。",
          rotation_in_progress: "上次轮换仍在过渡期。请先完成产品切换，再退役旧凭证或等待过渡期结束。",
          credential_not_current: "所选凭证已不能轮换，请重新读取凭证状态。",
          secret_already_issued: "该凭证已签发，密钥只能显示一次。请核对凭证状态；密钥丢失时可撤销并重新签发。",
          service_disabled: "该服务已停用，无法签发凭证。",
          request_conflict: "请求编号已用于另一项操作，请重新读取服务后核对。",
        };
        if (Object.hasOwn(reasons, code)) throw new ManagementError(reasons[code],response.status,code);
      }
      throw new ManagementError(messages[response.status] ?? "管理服务暂时不可用，请稍后重试。", response.status, code);
    }
    if (success && response.status !== success.status) throw invalidResponse();
    if (response.status === 204) return undefined;
    if (success?.json || success?.png) {
      const contentType = response.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase();
      if (contentType !== (success.png ? "image/png" : "application/json")) throw invalidResponse();
      if (success.png) return response.blob();
    }
    try { return await response.json(); } catch { throw invalidResponse(); }
  }

  isCookieMode() { return !!this.browser || this.development; }
  isDevelopmentMode() { return this.development; }
  supportsRestore() { return !!this.browser; }
  // Development operations use identity assertions on the server; there is no substitute cross-tab lock.
  private browserOperation<T>(operation: () => Promise<T>) { return this.browser ? this.browser.run(operation) : operation(); }
  private expectedSession() {
    const session = this.credentials?.session;
    return session && { expected_session: session };
  }
  private async browserRequest(path: string, body: Record<string, unknown> = {}, authorization?: string): Promise<unknown> {
    if (!this.isCookieMode()) throw new ManagementError("当前客户端未启用 Cookie 会话。", 400);
    let response: Response;
    try {
      response = await fetch(`${this.basePath}/admin/auth/browser${path}`, { method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json", "X-Embedded-Idp-Browser": "1", ...(authorization ? { Authorization: authorization } : {}) },
        body: JSON.stringify(body), credentials: "same-origin", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(15_000) });
    } catch { throw new ManagementError("无法连接管理服务，请检查网络后重试。"); }
    if (!response.ok) {
      const messages: Record<number, string> = { 400: "请求无效，请重新操作。", 401: "凭证无效或已过期，请重新登录。", 403: "当前账号无权执行此操作。", 409: "浏览器会话已被其他页面替换，请重新加载。", 429: "操作过于频繁，请稍后重试。" };
      const failure = await response.json().catch(() => ({}));
      const code = responseCode(failure);
      if (path.startsWith("/integration/services") && code) {
        const reasons: Record<string,string> = {
          invalid_request: "请核对业务标识与宿主登记的令牌配置，同一绑定只能登记一次。",
          credential_in_use: "服务已有有效凭证，请使用轮换。",
          rotation_in_progress: "上次轮换仍在过渡期。请先完成产品切换，再退役旧凭证或等待过渡期结束。",
          credential_not_current: "所选凭证已不能轮换，请重新读取凭证状态。",
          secret_already_issued: "该凭证已签发，密钥只能显示一次。请核对凭证状态；密钥丢失时可撤销并重新签发。",
          service_disabled: "该服务已停用，无法签发凭证。",
          request_conflict: "请求编号已用于另一项操作，请重新读取服务后核对。",
        };
        if (Object.hasOwn(reasons, code)) throw new ManagementError(reasons[code],response.status,code);
      }
      throw new ManagementError(messages[response.status] ?? "管理服务暂时不可用，请稍后重试。", response.status, code);
    }
    if (response.status === 204) return undefined;
    try { return await response.json(); } catch { throw invalidResponse(); }
  }

  async loadCapabilities() {
    const c = object(await this.request("/auth/capabilities"));
    if (typeof c.tenancy_enabled !== "boolean" ||
        !(c.login_tenant_policy === "fixed" && typeof c.fixed_tenant_id === "string" && c.fixed_tenant_id.length ||
          c.login_tenant_policy === "choose_after_authentication" && c.tenancy_enabled) ||
        (!c.tenancy_enabled && c.fixed_tenant_id !== "0")) throw invalidResponse();
    this.state = { ...this.state, capabilities: c as unknown as Capabilities };
    this.publish();
  }

  private accept(value: unknown, allowSelection: boolean) {
    this.sessionChanged = false;
    const result = object(value);
    if (allowSelection && result.status === "tenant_selection_required" && this.canChoose()) {
      this.selection = selectionTicketFrom(result);
    } else {
      if (result.status !== "authenticated") throw invalidResponse();
      const session = sessionFrom(result.session);
      if (this.isCookieMode() && !session.client_id) throw invalidResponse();
      const tokens = object(result.tokens);
      if (this.isCookieMode() && (tokens.refresh_token !== undefined || !session.client_id)) throw invalidResponse();
      if (!(typeof tokens.access_token === "string" && tokens.access_token.length) || (!this.isCookieMode() && !(typeof tokens.refresh_token === "string" && tokens.refresh_token.length)) ||
          ![tokens.access_expires_at_unix_secs, tokens.refresh_expires_at_unix_secs].every(v => typeof v === "number" && Number.isSafeInteger(v) && v > Date.now() / 1000)) throw invalidResponse();
      const c = this.state.capabilities;
      if (!c || (c.login_tenant_policy === "fixed" && session.tenant_id !== c.fixed_tenant_id) ||
          (c.login_tenant_policy === "choose_after_authentication" && session.tenant_id === "0")) throw invalidResponse();
      const now = Date.now() / 1000;
      const accessExpiresAt = tokens.access_expires_at_unix_secs as number;
      const sessionExpiresAt = object(result.session).expires_at_unix_secs;
      if (sessionExpiresAt !== undefined && (typeof sessionExpiresAt !== "number" ||
          !Number.isSafeInteger(sessionExpiresAt) || sessionExpiresAt < accessExpiresAt)) throw invalidResponse();
      const refreshAt = sessionExpiresAt === accessExpiresAt
        ? accessExpiresAt
        : accessExpiresAt - Math.min(30, (accessExpiresAt - now) / 2);
      this.credentials = { session, tokens: tokens as unknown as Credentials["tokens"],
        refreshAt };
      this.selection = undefined;
    }
    this.publish();
  }

  canChoose() {
    return this.state.capabilities?.tenancy_enabled && this.state.capabilities.login_tenant_policy === "choose_after_authentication";
  }

  async login(email: string, password: string) {
    if (!this.state.capabilities) throw invalidResponse();
    this.clear();
    const revision = this.revision;
    if (this.isCookieMode()) {
      await this.browserOperation(async () => {
        this.current(revision);
        try {
          const result = await this.browserRequest("/login", { email, password });
          this.current(revision);
          this.browser?.mark("changed");
          this.accept(result, true);
        } catch (error) { this.browserFailure(error, revision, false); throw error; }
      });
      return;
    }
    const result = await this.request("/auth/login", "POST", { email, password });
    this.current(revision); this.accept(result, true);
  }

  private browserFailure(error: unknown, revision: number, readsCookie = true) {
    if (revision !== this.revision) return;
    if (error instanceof ManagementError && error.code === "browser_session_changed") this.sessionChanged = true;
    this.clear();
    const status = error instanceof ManagementError ? error.status : 0;
    if (status === 401 && readsCookie) this.browser?.mark("changed");
    else if (!status || status >= 500) this.browser?.mark("blocked");
  }

  async restore() {
    if (this.development) throw new ManagementError("开发登录模式不支持恢复，请重新登录。", 403, "browser_restore_disabled");
    if (!this.browser) throw new ManagementError("当前客户端未启用 Cookie 会话。", 400);
    if (this.restoring) return this.restoring;
    const revision = this.revision;
    const expected = this.expectedSession();
    const pending = this.browser.run(async () => {
      this.browser?.check();
      this.current(revision);
      try {
        const value = await this.browserRequest("/restore", expected);
        this.current(revision);
        const restored = sessionFrom(object(value).session);
        const original = expected?.expected_session;
        if (original && (restored.tenant_id !== original.tenant_id || restored.account_id !== original.account_id ||
            restored.session_id !== original.session_id || restored.client_id !== original.client_id)) throw invalidResponse();
        this.accept(value, false);
        return this.state.session;
      } catch (error) { this.browserFailure(error, revision); throw error; }
    });
    this.restoring = pending;
    try { return await pending; } finally { if (this.restoring === pending) this.restoring = undefined; }
  }

  private async access(): Promise<Credentials> {
    if (this.isCookieMode() && this.selection) throw new ManagementError("请先完成或取消租户切换。", 409);
    const credentials = this.credentials;
    if (!credentials) throw new ManagementError("请先登录。", 401);
    if (this.development) {
      if (credentials.tokens.access_expires_at_unix_secs > Date.now() / 1000) return credentials;
      this.clear();
      throw new ManagementError("开发会话已到期，请重新登录。", 401, "browser_session_expired");
    }
    if (this.browser) {
      this.browser.check();
      if (this.refreshing) return this.refreshing;
      if (credentials.refreshAt > Date.now() / 1000) return credentials;
      const revision = this.revision;
      const expected = this.expectedSession();
      const pending = this.browser.run(async () => {
        this.browser?.check();
        this.current(revision);
        try {
          const result = await this.browserRequest("/refresh", expected);
          this.current(revision);
          const s = sessionFrom(object(result).session);
          if (s.account_id !== credentials.session.account_id || s.tenant_id !== credentials.session.tenant_id || s.session_id !== credentials.session.session_id || s.client_id !== credentials.session.client_id) throw invalidResponse();
          this.accept(result, false);
          return this.credentials!;
        } catch (error) {
          this.browserFailure(error, revision);
          throw error;
        }
      });
      this.refreshing = pending;
      try { return await pending; }
      finally { if (this.refreshing === pending) this.refreshing = undefined; }
    }
    if (this.refreshing) return this.refreshing;
    if (credentials.refreshAt > Date.now() / 1000) return credentials;
    const revision = this.revision;
    const pending = (async () => {
      try {
        const result = await this.request("/auth/refresh", "POST", { refresh_token: credentials.tokens.refresh_token });
        this.current(revision);
        const s = sessionFrom(object(result).session);
        if (s.account_id !== credentials.session.account_id || s.tenant_id !== credentials.session.tenant_id || s.session_id !== credentials.session.session_id) throw invalidResponse();
        this.accept(result, false);
        return this.credentials!;
      } catch (error) {
        // A lost refresh response may already have rotated the token. Never replay it.
        if (revision === this.revision) this.clear();
        throw error;
      } finally {
        if (revision === this.revision) this.refreshing = undefined;
      }
    })();
    this.refreshing = pending;
    return pending;
  }

  private async authenticated(path: string, method = "GET", body?: unknown, target?: string, business?: string,
    success?: { status: number; json: boolean; png?: boolean }, conditionalHeaders?: GovernanceHeaders) {
    const revision = this.revision;
    const mutation = method !== "GET" && !path.startsWith("/auth/");
    if (mutation) this.mutationActivity(1);
    try {
      const c = await this.access();
      this.current(revision);
      const result = await this.request(path, method, body, `Bearer ${c.tokens.access_token}`, target, business, success, conditionalHeaders);
      this.current(revision);
      return result;
    } catch (error) {
      if (revision === this.revision && error instanceof ManagementError && error.status === 401) this.clear();
      throw error;
    } finally {
      if (mutation) this.mutationActivity(-1);
    }
  }

  private requireTarget(tenant: string) {
    const { session, capabilities } = this.state;
    if (!session || !capabilities || this.selection) throw new ManagementError("请先完成登录。", 401);
    if (!tenant || /[\s\x00-\x1f\x7f]/.test(tenant) ||
        (!capabilities.tenancy_enabled && tenant !== "0") ||
        (capabilities.tenancy_enabled && tenant === "0") ||
        (session.tenant_id !== "0" && session.tenant_id !== tenant)) {
      throw new ManagementError("请选择当前身份可管理的目标租户。", 403);
    }
  }

  private requireBusiness(business: string, allowIdp = false) {
    if (!permissionName(business) || business === "idp" && !allowIdp || business.startsWith("idp.")) {
      throw new ManagementError("请输入有效业务标识。", 400);
    }
  }

  private requireOptionalBusiness(business: string | undefined, allowIdp = false) {
    if (business !== undefined) this.requireBusiness(business, allowIdp);
  }

  private requirePlatform() {
    if (!this.state.capabilities || this.state.session?.tenant_id !== "0" || this.selection) {
      throw new ManagementError("此操作需要平台管理身份。", 403);
    }
  }

  private requireTenantPlatform() {
    this.requirePlatform();
    if (!this.state.capabilities?.tenancy_enabled) {
      throw new ManagementError("此操作需要已启用租户能力的平台管理身份。", 403);
    }
  }

  async getManagedTenant(tenant: string): Promise<TenantDetail> {
    this.requireTenantPlatform(); this.requireTarget(tenant);
    // Dot-only IDs are valid domain identifiers, but URL parsers normalize them
    // when used as HTTP path segments. Reuse the existing exact list filter.
    if (tenant === "." || tenant === "..") {
      const query = new URLSearchParams({ tenant_id: tenant, limit: "2" });
      const page = pageFrom(await this.authenticated(`/tenants?${query}`), value => tenantDetailFrom(value, tenant));
      if (page.has_more || page.items.length > 1) throw invalidResponse();
      if (!page.items.length) throw new ManagementError("目标资源不存在或不可见，请重新加载。", 404);
      return page.items[0];
    }
    return tenantDetailFrom(await this.authenticated(`/tenants/${encodeURIComponent(tenant)}`), tenant);
  }

  private applicationServicesTarget(tenant: string) {
    this.requireTarget(tenant);
    if (!this.integrationAdminEnabled || !this.state.capabilities?.tenancy_enabled) throw new ManagementError("应用凭证管理尚未启用。", 403);
    return this.state.session?.tenant_id === "0" ? tenant : undefined;
  }
  async previewApplicationBinding(tenant: string, input: ServiceBindingInput): Promise<ServiceBinding> {
    const target = this.applicationServicesTarget(tenant);
    const query = new URLSearchParams({business_id:input.business_id.trim(), token_profile:input.token_profile.trim()});
    const binding = applicationBindingFrom(await this.authenticated(`/integration/binding-options?${query}`, "GET", undefined, target));
    if (binding.business_id !== query.get("business_id") || binding.token_profile !== query.get("token_profile")) throw invalidResponse();
    return binding;
  }
  async applicationBindingOptions(tenant: string, cursor?: string) {
    const target = this.applicationServicesTarget(tenant);
    const query = new URLSearchParams({limit:"30"});
    if (cursor) query.set("cursor", cursor);
    const value = object(await this.authenticated(`/integration/binding-options?${query}`, "GET", undefined, target));
    if (typeof value.grants_enabled !== "boolean") throw invalidResponse();
    return {...pageFrom(value, applicationBindingFrom), grantsEnabled: value.grants_enabled};
  }

  async updateApplicationGrants(tenant: string, service: ApplicationService, bindings: ServiceBindingInput[],
    confirmed_additions: ServiceBindingInput[], reason?: string) {
    const target = this.applicationServicesTarget(tenant);
    if (service.tenant_id !== tenant || !serviceUuid.test(service.service_id)) throw invalidResponse();
    const receipt = object(await this.authenticated(`/integration/services/${service.service_id}/grants`, "PUT", {
      expected_version: service.grant_version, request_id: secureRandomUuid(), bindings, confirmed_additions, reason,
    }, target));
    if (receipt.service_id !== service.service_id || !Number.isSafeInteger(receipt.grant_version) ||
        Number(receipt.grant_version) < service.grant_version) throw invalidResponse();
    return this.getApplicationService(tenant, service.service_id);
  }
  async applicationKeyUsage(tenant: string, service: string, key: string): Promise<ApplicationKeyUsage> {
    const target = this.applicationServicesTarget(tenant);
    if (!serviceUuid.test(service) || !serviceUuid.test(key)) throw invalidResponse();
    const value = object(await this.authenticated(`/integration/services/${service}/credentials/${key}/usage`, "GET", undefined, target));
    for (const field of ["last_authenticated_at","last_success_at"]) {
      if (value[field] !== null && (!Number.isSafeInteger(value[field]) || Number(value[field]) < 0)) throw invalidResponse();
    }
    if (value.credential_id !== key || !Array.isArray(value.buckets)) throw invalidResponse();
    const buckets = value.buckets.map(bucket => {
      const entry = object(bucket);
      if (!Number.isSafeInteger(entry.hour) || Number(entry.hour) < 0 || !Number.isSafeInteger(entry.count) ||
        Number(entry.count) < 1 || (entry.endpoint !== "decisions" && entry.endpoint !== "userinfo" && entry.endpoint !== "token") ||
        (entry.mode !== "direct" && entry.mode !== "exchange" && entry.mode !== "oauth") ||
        typeof entry.outcome !== "string") throw invalidResponse();
      return {hour:Number(entry.hour), count:Number(entry.count), endpoint:entry.endpoint as "decisions" | "userinfo" | "token", mode:entry.mode as "direct" | "exchange" | "oauth", outcome:entry.outcome};
    });
    return {last_authenticated_at: value.last_authenticated_at as number | null,
      last_success_at:value.last_success_at as number | null,buckets};
  }

  async applicationAuthentication(tenant: string, service: string, update?: {mode: ApplicationAuthMode; method: ApplicationAuthMethod; expected_version: number; reason: string}): Promise<ApplicationAuthSettings> {
    const target = this.applicationServicesTarget(tenant);
    if (!serviceUuid.test(service)) throw invalidResponse();
    const value = object(await this.authenticated(`/integration/services/${service}/authentication`,
      update ? "PUT" : "GET", update && {...update,request_id:secureRandomUuid(),confirmed:true}, target));
    if ((value.mode !== "direct" && value.mode !== "dual" && value.mode !== "oauth_only") ||
        !Number.isSafeInteger(value.version) || Number(value.version) < 1) throw invalidResponse();
    if (!authMethods.includes(String(value.method)) || value.supported_methods !== undefined &&
      (!Array.isArray(value.supported_methods) || value.supported_methods.some(method => !authMethods.includes(method)))) throw invalidResponse();
    return {mode:value.mode as ApplicationAuthMode,version:Number(value.version),method:value.method as ApplicationAuthMethod,
      methods:(value.supported_methods ?? []) as ApplicationAuthMethod[],
      issuer:typeof value.issuer === "string" ? value.issuer : undefined,
      tokenEndpoint:typeof value.token_endpoint === "string" ? value.token_endpoint : undefined,
      mtlsTokenEndpoint:typeof value.mtls_token_endpoint === "string" ? value.mtls_token_endpoint : undefined};
  }

  async applicationMaterials(tenant: string, service: string): Promise<ApplicationMaterial[]> {
    const target = this.applicationServicesTarget(tenant);
    if (!serviceUuid.test(service)) throw invalidResponse();
    const value = object(await this.authenticated(`/integration/services/${service}/materials`, "GET", undefined, target));
    if (!Array.isArray(value.items)) throw invalidResponse();
    return value.items.map(item => {
      const row = object(item);
      if (typeof row.material_id !== "string" || !serviceUuid.test(row.material_id) ||
          !authMethods.includes(String(row.method)) || typeof row.key_id !== "string" || typeof row.revoked !== "boolean" ||
          !Number.isSafeInteger(row.expires_at) || (row.retire_at !== null && !Number.isSafeInteger(row.retire_at))) throw invalidResponse();
      return row as ApplicationMaterial;
    });
  }

  async changeApplicationMaterial(tenant: string, service: string, input:
    {method: ApplicationAuthMethod; public_material:string; expires_at:number; replacing?:string; overlap_seconds?:number} |
    {revoke:string}) {
    const target = this.applicationServicesTarget(tenant);
    if (!serviceUuid.test(service) || ("revoke" in input && !serviceUuid.test(input.revoke))) throw invalidResponse();
    const root = `/integration/services/${service}/materials`;
    return this.authenticated("revoke" in input ? `${root}/${input.revoke}/revoke` : root, "POST",
      "revoke" in input ? {request_id:secureRandomUuid()} : {...input,request_id:secureRandomUuid()}, target);

  }
  async listApplicationServices(tenant: string, cursor?: string) {
    const target = this.applicationServicesTarget(tenant);
    const query = new URLSearchParams({limit:"20"});
    if (cursor) query.set("cursor", cursor);
    return pageFrom(await this.authenticated(`/integration/services?${query}`, "GET", undefined, target), value => applicationServiceFrom(value, tenant));
  }
  async getApplicationService(tenant: string, id: string) {
    const target = this.applicationServicesTarget(tenant);
    if (!serviceUuid.test(id)) throw new ManagementError("无效的服务 ID。", 400);
    return applicationServiceFrom(await this.authenticated(`/integration/services/${id}`, "GET", undefined, target), tenant, id);
  }
  async changeApplicationService(tenant: string, change: CredentialChange): Promise<{service: ApplicationService; secret?: string}> {
    const target = this.applicationServicesTarget(tenant);
    const id = change.kind === "register" ? undefined : change.service_id;
    if ((id !== undefined && !serviceUuid.test(id)) || ("credential_id" in change && !serviceUuid.test(change.credential_id))) {
      throw new ManagementError("无效的服务或凭证 ID。", 400);
    }
    let path = "/integration/services";
    const body: Record<string, unknown> = {request_id:secureRandomUuid()};
    if (change.kind === "register") {
      body.name = change.name.trim(); body.bindings = change.bindings; body.read_user_info = change.read_user_info;
    } else {
      path += `/${id}`;
      if (change.kind === "disable") path += "/disable";
      else {
        path += "/credentials";
        if ("credential_id" in change) path += `/${change.credential_id}/${change.kind}`;
      }
    }
    const issuing = change.kind === "register" || change.kind === "issue" || change.kind === "rotate";
    const data = object(await this.authenticated(path, "POST", body, target, undefined, {status: issuing ? 201 : 200, json:true}));
    if (!issuing) return {service:applicationServiceFrom(data, tenant, id)};
    const service = applicationServiceFrom(data.service, tenant, id);
    const key = data.credential_secret;
    const parts = typeof key === "string" ? key.split(".") : [];
    if (typeof key !== "string" || parts.length !== 3 || parts[0] !== "idps1" || parts[1] !== data.credential_id ||
        !/^[a-f0-9]{64}$/i.test(parts[2]) || service.service_id !== data.service_id ||
        !service.credentials.some(k => k.credential_id === data.credential_id) ||
        (change.kind === "register" && change.read_user_info !== service.read_user_info)) throw invalidResponse();
    return {service, secret:key};
  }

  private brandingTarget(tenant: string): {path:string; header?:string} {
    this.requireTarget(tenant);
    if (this.state.session?.tenant_id !== "0") return {path:"/tenant-branding/self"};
    this.requireTenantPlatform();
    requireId(tenant);
    if (tenant === "." || tenant === "..") return {path:"/tenant-branding/self",header:tenant};
    return {path:`/tenants/${encodeURIComponent(tenant)}/branding`};
  }

  async getBranding(tenant: string) {
    const {path,header} = this.brandingTarget(tenant);
    return brandingSnapshot(await this.authenticated(path,"GET",undefined,header),tenant);
  }

  async updateBranding(current: BrandingSnapshot, action: "draft" | "publish" | "rollback", draft?: BrandingFields) {
    const {path,header} = this.brandingTarget(current.tenant_id);
    const body = { ...(action === "draft" ? draft : {}), expected_version: current.version, request_id: secureRandomUuid() };
    const reply = await this.authenticated(action === "draft" ? path : path + "/" + action, action === "draft" ? "PUT" : "POST", body, header);
    return brandingSnapshot(reply, current.tenant_id);
  }

  async uploadBrandingLogo(current: BrandingSnapshot, file: File) {
    if (file.type !== "image/png" || !file.size || file.size > 256 * 1024)
      throw new ManagementError("请选择不超过 256 KiB 的 PNG 图片。", 400);
    const {path,header} = this.brandingTarget(current.tenant_id);
    const result = object(await this.authenticated(path + "/logo", "PUT", file,
      header, undefined, undefined, {"If-Match": `"${current.version}"`, "Idempotency-Key": secureRandomUuid()}));
    if (typeof result.logo_asset_id !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(result.logo_asset_id)) throw invalidResponse();
    return result.logo_asset_id;
  }

  async previewBrandingLogo(tenant: string, id: string) {
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(id)) throw new ManagementError("Logo 标识无效。", 400);
    const {path,header} = this.brandingTarget(tenant);
    const result = await this.authenticated(path + "/logo-preview/" + encodeURIComponent(id), "GET",
      undefined, header, undefined, {status:200, json:false, png:true});
    if (!(result instanceof Blob) || !result.size) throw invalidResponse();
    return result;
  }
  async tenantRegistrationPolicy(tenant: string) {
    this.requireTarget(tenant);
    return registrationPolicy(await this.authenticated("/tenant-governance/self/registration", "GET", undefined, tenant), tenant);
  }

  async updateRegistrationPolicy(policy: RegistrationPolicy, saved?: RegistrationPolicy) {
    const { version, tenant_id, allowed_fixed_entries: _allowed, ...settings } = policy;
    if (saved && (saved.version !== version || saved.tenant_id !== tenant_id)) throw invalidResponse();
    const changed = Object.fromEntries(Object.entries(settings).filter(([key, value]) =>
      !saved || JSON.stringify(value) !== JSON.stringify(saved[key as keyof RegistrationPolicy])));
    this.requireTarget(tenant_id);
    return registrationPolicy(await this.authenticated("/tenant-governance/self/registration", "PATCH",
      {...changed, expected_version:version}, tenant_id), tenant_id);
  }

  async rotateJoinLink(policy: RegistrationPolicy, requestId: string) {
    this.requireTarget(policy.tenant_id);
    const data = object(await this.authenticated("/tenant-governance/self/registration/rotate-link", "POST",
      {expected_version:policy.version, request_id:requestId}, policy.tenant_id));
    if (!Number.isSafeInteger(data.expires_at) || (data.link !== null && (typeof data.link !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(data.link)))) throw invalidResponse();
    if (typeof data.personal_origin === "string" && data.link) {
      const url = new URL(data.personal_origin);
      if (url.origin !== data.personal_origin || !["http:", "https:"].includes(url.protocol)) throw invalidResponse();
      return {value: url.origin + "/personal/#join=" + data.link, expires: Number(data.expires_at)};
    }
    return {value: data.link as string | null, expires: Number(data.expires_at)};
  }

  async governanceSummary(tenant: string): Promise<GovernanceSummary> {
    this.requireTarget(tenant);
    const row = object(await this.authenticated("/tenant-governance/self", "GET", undefined, tenant));
    if (row.tenant_id !== tenant || !Number.isSafeInteger(row.version) || Number(row.version) < 1 ||
      !(row.state === "legacy_unclaimed" && row.owner_account_id === null || row.state === "owned" && validId(row.owner_account_id)) ||
      !["is_owner", "is_tenant_admin", "can_claim", "can_transfer", "can_manage_admins", "can_archive", "can_recover"].every(key => typeof row[key] === "boolean")) throw invalidResponse();
    return row as unknown as GovernanceSummary;
  }

  async changeGovernance(summary: GovernanceSummary, action: GovernanceAction, subject: string, reason: string, prepareMembership = false) {
    const tenant = summary.tenant_id;
    this.requireTarget(tenant);
    const allowed = { "claim-owner": summary.can_claim, "transfer-owner": summary.can_transfer,
      appoint: summary.can_manage_admins, "remove-admin": summary.can_manage_admins, archive: summary.can_archive, recover: summary.can_recover };
    if (!allowed[action]) throw new ManagementError("当前账号无权执行此操作。", 403);
    if (action !== "archive" && (!validId(subject) || subject === "." || subject === "..")) throw new ManagementError("请选择目标账号。", 400);
    if ((action === "archive" || action === "recover") && !reason.trim()) throw new ManagementError("请填写操作原因。", 400);
    const base = "/tenant-governance/self";
    const requestId = secureRandomUuid();
    const conditions = { expected_version: summary.version, request_id: requestId };
    let result: unknown;
    if (action === "appoint" || action === "remove-admin") {
      result = await this.authenticated(`${base}/admins/${encodeURIComponent(subject)}`, action === "appoint" ? "PUT" : "DELETE",
        undefined, tenant, undefined, undefined, { "If-Match": `"${summary.version}"`, "Idempotency-Key": requestId });
    } else if (action === "recover") {
      this.requireTenantPlatform();
      result = await this.authenticated(base + "/owner-recovery", "POST",
        { ...conditions, target_account_id: subject, reason: reason.trim(), prepare_membership: prepareMembership }, tenant);
    } else {
      result = await this.authenticated(base + "/" + action, "POST", action === "archive" ?
        { ...conditions, reason: reason.trim() } : { ...conditions, target_account_id: subject }, tenant);
    }
    const receipt = object(result);
    if (!Number.isSafeInteger(receipt.version) || Number(receipt.version) < summary.version || !validId(receipt.audit_id)) throw invalidResponse();
    return { version: Number(receipt.version), audit_id: String(receipt.audit_id) };
  }

  async createTenant(tenant: string, name: string, allowRegistration: boolean, administrator: InitialAdministrator): Promise<TenantDetail> {
    this.requireTenantPlatform(); this.requireTarget(tenant);
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(tenant) || !administrator || !(administrator.kind === "existing" && administrator.subject_id || administrator.kind === "new" && administrator.email && administrator.password)) throw new ManagementError("请填写有效租户 ID 及首位管理员信息。", 400);
    const result = object(await this.authenticated("/tenants", "POST", {
      tenant_id: tenant, name, allow_registration: allowRegistration, administrator: administrator.kind === "existing" ? { kind: "existing", subject_id: administrator.subject_id } : { kind: "new", email: administrator.email, password: administrator.password, ...(administrator.display_name ? { display_name: administrator.display_name } : {}) },
    }));
    return tenantDetailFrom(result.tenant, tenant);
  }

  async updateTenant(tenant: TenantDetail, name: string, status: ManagedTenant["status"], allowRegistration: boolean): Promise<TenantDetail> {
    this.requireTenantPlatform(); this.requireTarget(tenant.tenant_id); requireId(tenant.tenant_id);
    if (!Number.isSafeInteger(tenant.version) || tenant.version < 1) throw new ManagementError("租户版本无效，请重新加载。", 400);
    const result = object(await this.authenticated("/tenants", "PATCH", {
      tenant_id: tenant.tenant_id, name, status, allow_registration: allowRegistration, expected_version: tenant.version,
    }, undefined, undefined, { status: 200, json: true }));
    if (typeof result.audit_id !== "string" || !result.audit_id) throw invalidResponse();
    const updated = tenantDetailFrom(result.tenant, tenant.tenant_id);
    if (updated.version !== tenant.version + 1 || updated.name !== name || updated.status !== status || updated.allow_registration !== allowRegistration) throw invalidResponse();
    return updated;
  }

  async listPlatformAccounts(email: string, cursor?: string, activeOnly = true, sortOrder: SortOrder = "desc"): Promise<AdminPage<Account>> {
    this.requirePlatform();
    const query = sortOrderQuery(new URLSearchParams({ limit: "50", ...(activeOnly ? { status: "active" } : {}), ...(email ? { email } : {}), ...(cursor ? { cursor } : {}) }), sortOrder);
    return pageFrom(await this.authenticated(`/platform/accounts?${query}`), value => {
      const account = accountFrom(value);
      if (object(value).membership !== null || (activeOnly && account.status !== "active")) throw invalidResponse();
      return account;
    });
  }

  async getAccountSecurity(subject: string): Promise<Account> {
    this.requirePlatform(); requireId(subject);
    const result = await this.authenticated(`/platform/accounts/${encodeURIComponent(subject)}`);
    const account = accountFrom(result);
    if (account.account_id !== subject || object(result).membership !== null) throw invalidResponse();
    return account;
  }

  async accountAuthentication(subject: string, change?: { frozen: boolean; reason: string; version: number; secured: boolean }) {
    this.requirePlatform(); requireId(subject);
    const path = `/accounts/${encodeURIComponent(subject)}/authentication`;
    const result = object(change ? await this.authenticated(path + (change.frozen ? "-freeze" : "-unfreeze"), "POST", {
      reason: change.reason.trim(), expected_version: change.version, request_id: secureRandomUuid(),
      ...(change.frozen ? {} : { credentials_secured: change.secured }),
    }) : await this.authenticated(path));
    if (result.account_id !== subject || typeof result.frozen !== "boolean" ||
      !Number.isSafeInteger(result.version) || Number(result.version) < 0 ||
      (change && (result.frozen !== change.frozen || !validId(result.audit_id)))) throw invalidResponse();
    return { frozen: result.frozen, version: Number(result.version), auditId: typeof result.audit_id === "string" ? result.audit_id : undefined };
  }

  async readLoginProfile(clientId: string, tenant: string, platform: boolean): Promise<LoginProfile | null> {
    this.requireTarget(tenant);
    if (platform) this.requireTenantPlatform();
    else if (this.state.session?.tenant_id !== tenant) throw new ManagementError("请使用当前租户的管理入口。", 403);
    const reply = await this.authenticated(profilePath(clientId, platform));
    if (!platform) return loginProfileFrom(reply, clientId, tenant);
    const row = object(reply);
    if (row.client_id !== clientId) throw invalidResponse();
    return row.profile === null ? null : loginProfileFrom(row.profile, clientId, tenant);
  }

  async writeLoginProfile(profile: LoginProfile, platform: boolean) {
    this.requireTarget(profile.tenant_id);
    if (platform) this.requireTenantPlatform();
    else if (this.state.session?.tenant_id !== profile.tenant_id) throw new ManagementError("请使用当前租户的管理入口。", 403);
    const { client_id, version, ...approval } = profile;
    const { enabled, redirect_uris, browser_origins } = profile;
    const body = { ...(platform ? approval : { enabled, redirect_uris, browser_origins }), expected_version: version };
    const reply = await this.authenticated(profilePath(client_id, platform), platform ? "PUT" : "PATCH", body);
    return loginProfileFrom(reply, client_id, profile.tenant_id);
  }

  async listClients(filter: ClientFilter = {}, cursor?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<ManagedClient>> {
    this.requirePlatform();
    const query = new URLSearchParams({ limit: "50", ...(cursor ? { cursor } : {}) });
    if (filter.client_type !== undefined) {
      if (!["public_desktop", "confidential_web", "profile_public", "profile_confidential"].includes(filter.client_type)) throw new ManagementError("请选择有效客户端类型。", 400);
      query.set("client_type", filter.client_type);
    }
    if (filter.pkce_required !== undefined) {
      if (typeof filter.pkce_required !== "boolean") throw new ManagementError("请选择有效 PKCE 策略。", 400);
      query.set("pkce_required", String(filter.pkce_required));
    }
    sortOrderQuery(query, sortOrder);
    return pageFrom(await this.authenticated(`/clients?${query}`), value => {
      const c = clientFrom(value);
      if (filter.client_type !== undefined && c.client_type !== filter.client_type ||
          filter.pkce_required !== undefined && c.pkce_required !== filter.pkce_required) throw invalidResponse();
      return c;
    });
  }

  async getClient(id: string): Promise<ManagedClient> {
    const c = await this.lookupClient(id);
    if (c === null) throw new ManagementError("目标客户端不存在或不可见，请重新加载。", 404, "client_not_found");
    return c;
  }

  async lookupClient(id: string): Promise<ManagedClient | null> {
    this.requirePlatform(); requireId(id);
    try {
      const result = object(await this.authenticated(`/clients/-/lookup?client_id=${encodeURIComponent(id)}`, "GET", undefined, undefined, undefined, { status: 200, json: true }));
      if (result.client_id !== id || !(result.client === null || object(result.client).client_id === id)) throw invalidResponse();
      return result.client === null ? null : clientFrom(result.client);
    } catch (error) {
      if (error instanceof ManagementError && (error.status === 404 || error.status === 405)) {
        throw new ManagementError("客户端精确查询未确认，请核对服务版本与管理入口挂载。", 0, "client_lookup_unconfirmed");
      }
      throw error;
    }
  }

  async upsertClient(input: ClientConfiguration): Promise<ManagedClient> {
    this.requirePlatform(); requireId(input.client_id);
    const bytes = (s: string) => new TextEncoder().encode(s).length;
    if (typeof input.client_name !== "string" || !input.client_name.trim() || bytes(input.client_name) > 256 || /[\u0000-\u001f\u007f-\u009f]/.test(input.client_name) ||
        !Array.isArray(input.redirect_uris) || !input.redirect_uris.length || input.redirect_uris.length > 32 ||
        input.redirect_uris.some(u => typeof u !== "string" || !u.trim() || bytes(u) > 2048 || /[\u0000-\u001f\u007f-\u009f]/.test(u)) ||
        !["public_desktop", "confidential_web", "profile_public", "profile_confidential"].includes(input.client_type) || typeof input.pkce_required !== "boolean" ||
        (["public_desktop","profile_public"].includes(input.client_type) && (!input.pkce_required || input.client_secret !== undefined)) ||
        (input.client_type === "profile_confidential" && !input.pkce_required) ||
        (input.client_secret !== undefined && (typeof input.client_secret !== "string" || !input.client_secret.trim() || bytes(input.client_secret) > 4096))) {
      throw new ManagementError("请核对名称、回调地址、PKCE 和密钥；公开客户端必须启用 PKCE 且不能设置密钥。", 400);
    }
    const body = { client_id: input.client_id, client_name: input.client_name, redirect_uris: [...input.redirect_uris],
      client_type: input.client_type, pkce_required: input.pkce_required,
      ...(input.client_secret === undefined ? {} : { client_secret: input.client_secret }) };
    if (bytes(JSON.stringify(body)) > 16384) throw new ManagementError("客户端配置过长，请减少回调地址或字段内容（请求上限 16 KiB）。", 400);
    const result = auditResult(await this.authenticated("/clients/upsert", "POST", body));
    const c = clientFrom(result.client);
    if (c.client_id !== input.client_id || c.client_name !== input.client_name || c.client_type !== input.client_type ||
        c.pkce_required !== input.pkce_required || JSON.stringify(c.redirect_uris) !== JSON.stringify(input.redirect_uris)) throw invalidResponse();
    return c;
  }

  async createAccount(tenant: string, input: { email: string; password: string; display_name?: string }): Promise<Member> {
    this.requirePlatform(); this.requireTarget(tenant);
    if (!input.email || !input.password) throw new ManagementError("请填写邮箱和初始密码。", 400);
    const result = auditResult(await this.authenticated("/platform/accounts", "POST", {
      tenant_id: tenant, email: input.email, password: input.password, ...(input.display_name ? { display_name: input.display_name } : {}),
    }));
    const account = memberFrom(result.account, tenant);
    if (account.status !== "active" || account.membership.status !== "active") throw invalidResponse();
    return account;
  }

  async setAccountStatus(account: Account, status: "active" | "disabled"): Promise<Account> {
    this.requirePlatform(); requireId(account.account_id);
    if (!["active", "disabled"].includes(status) || account.status === "closed" || account.status === status) throw new ManagementError("当前账号状态不能执行此操作，请重新加载。", 409);
    const result = auditResult(await this.authenticated(`/platform/accounts/${encodeURIComponent(account.account_id)}/status`, "POST", { status, expected_status: account.status }));
    const updated = accountFrom(result.account);
    if (updated.account_id !== account.account_id || updated.status !== status || object(result.account).membership !== null) throw invalidResponse();
    if (this.state.session?.account_id === account.account_id) this.clear();
    return updated;
  }

  async setAccountPassword(account: Account, password: string): Promise<void> {
    this.requirePlatform(); requireId(account.account_id);
    if (account.status === "closed" || !password) throw new ManagementError("请核对账号状态并填写新密码。", 400);
    const result = auditResult(await this.authenticated(`/platform/accounts/${encodeURIComponent(account.account_id)}/password`, "POST", { new_password: password }));
    const updated = accountFrom(result.account);
    if (updated.account_id !== account.account_id || object(result.account).membership !== null) throw invalidResponse();
    if (this.state.session?.account_id === account.account_id) this.clear();
  }

  async listDevices(tenant: string, filter: DeviceFilter, cursor?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<ManagedDevice>> {
    this.requireTarget(tenant);
    const query = sortOrderQuery(filterQuery(filter, ["pending", "active", "disabled", "revoked"], "registered_after_unix_secs", "registered_before_unix_secs", cursor), sortOrder);
    return pageFrom(await this.authenticated(`/devices?${query}`, "GET", undefined, tenant), value => {
      const d = deviceFrom(value, tenant);
      if (filter.client_id !== undefined && d.client_id !== filter.client_id || filter.status !== undefined && d.status !== filter.status ||
          filter.registered_after_unix_secs !== undefined && d.registered_at_unix_secs < filter.registered_after_unix_secs ||
          filter.registered_before_unix_secs !== undefined && d.registered_at_unix_secs > filter.registered_before_unix_secs) throw invalidResponse();
      return d;
    });
  }

  async getDevice(tenant: string, id: string): Promise<ManagedDevice> {
    this.requireTarget(tenant); requireId(id);
    const d = deviceFrom(await this.authenticated(`/devices/${encodeURIComponent(id)}`, "GET", undefined, tenant), tenant);
    if (d.device_id !== id) throw invalidResponse();
    return d;
  }

  async setDeviceStatus(tenant: string, device: ManagedDevice, status: "active" | "disabled" | "revoked", reason: string): Promise<ManagedDevice> {
    this.requireTarget(tenant); requireId(device.device_id);
    const trimmed = reason.trim();
    if (!trimmed || new TextEncoder().encode(trimmed).length > 512 || /[\u0000-\u001f\u007f]/.test(trimmed)) throw new ManagementError("请输入有效操作原因。", 400);
    if (device.tenant_id !== tenant || device.status === "revoked" || device.status === status || status === "active" && device.status !== "disabled") throw new ManagementError("设备状态已变化，请重新加载核对。", 409);
    const path = `/devices/${encodeURIComponent(device.device_id)}`;
    const key = JSON.stringify([tenant, device.device_id, device.version, status, trimmed]);
    const operationId = this.deviceIntents.get(key) ?? secureRandomUuid();
    this.deviceIntents.set(key, operationId);
    const receipt = await this.deviceMutation(path, status === "active" ? "enable" : status === "disabled" ? "disable" : "revoke", tenant, operationId, device.version, status, trimmed);
    if (receipt.binding_id !== null) throw invalidResponse();
    const current = await this.getDevice(tenant, device.device_id);
    if (current.client_id !== device.client_id || current.version < receipt.result_version) throw invalidResponse();
    this.deviceIntents.delete(key);
    return current;
  }

  async listDeviceBindings(tenant: string, device: string, cursor?: string): Promise<AdminPage<ManagedDeviceBinding>> {
    this.requireTarget(tenant); requireId(device);
    const query = new URLSearchParams({ limit: "50", sort_order: "desc", ...(cursor ? { cursor } : {}) });
    return pageFrom(await this.authenticated(`/devices/${encodeURIComponent(device)}/bindings?${query}`, "GET", undefined, tenant), value => deviceBindingFrom(value, tenant, device));
  }

  async getDeviceBinding(tenant: string, device: string, binding: string): Promise<ManagedDeviceBinding> {
    this.requireTarget(tenant); requireId(device); requireId(binding);
    const result = deviceBindingFrom(await this.authenticated(`/devices/${encodeURIComponent(device)}/bindings/${encodeURIComponent(binding)}`, "GET", undefined, tenant), tenant, device);
    if (result.binding_id !== binding) throw invalidResponse();
    return result;
  }

  async unbindDeviceBinding(tenant: string, binding: ManagedDeviceBinding, reason: string): Promise<ManagedDeviceBinding> {
    this.requireTarget(tenant); requireId(binding.device_id); requireId(binding.binding_id);
    const trimmed = reason.trim();
    if (binding.tenant_id !== tenant || binding.status === "unbound" || !trimmed || new TextEncoder().encode(trimmed).length > 512 || /[\u0000-\u001f\u007f]/.test(trimmed))
      throw new ManagementError("绑定已变化或原因无效，请重新加载核对。", 400);
    const path = `/devices/${encodeURIComponent(binding.device_id)}`;
    const key = JSON.stringify([tenant, binding.device_id, binding.binding_id, binding.version, trimmed]);
    const operationId = this.deviceIntents.get(key) ?? secureRandomUuid();
    this.deviceIntents.set(key, operationId);
    const receipt = await this.deviceMutation(`${path}/bindings/${encodeURIComponent(binding.binding_id)}`, "unbind", tenant, operationId, binding.version, "unbound", trimmed, path);
    if (receipt.binding_id !== binding.binding_id) throw invalidResponse();
    const current = await this.getDeviceBinding(tenant, binding.device_id, binding.binding_id);
    if (current.account_id !== binding.account_id || current.version < receipt.result_version) throw invalidResponse();
    this.deviceIntents.delete(key);
    return current;
  }

  private async deviceMutation(path: string, action: string, tenant: string, operationId: string, version: number, status: string, reason: string, devicePath = path): Promise<{ binding_id: string | null; result_version: number }> {
    let value: unknown;
    try {
      value = await this.authenticated(`${path}/${action}`, "POST", { expected_version: version, operation_id: operationId, reason }, tenant);
    } catch (error) {
      if (error instanceof ManagementError && error.status && ![409, 500, 502, 503, 504].includes(error.status)) throw error;
      try { value = await this.authenticated(`${devicePath}/operations/${encodeURIComponent(operationId)}`, "GET", undefined, tenant); }
      catch { throw error; }
    }
    const receipt = auditResult(value);
    if (receipt.operation_id !== operationId || receipt.device_id !== decodeURIComponent(devicePath.split("/")[2]) || typeof receipt.result_version !== "number" || receipt.result_version !== version + 1 || receipt.result_status !== status ||
        receipt.binding_id !== null && typeof receipt.binding_id !== "string") throw invalidResponse();
    return receipt as { binding_id: string | null; result_version: number };
  }

  async listSessions(tenant: string, filter: SessionFilter, cursor?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<ManagedSession>> {
    this.requireTarget(tenant);
    const query = sortOrderQuery(filterQuery(filter, ["pending", "active", "revoked", "expired"], "created_after_unix_secs", "created_before_unix_secs", cursor), sortOrder);
    return pageFrom(await this.authenticated(`/sessions?${query}`, "GET", undefined, tenant), value => {
      const s = managedSessionFrom(value, tenant);
      if (["account_id", "client_id", "device_id", "status"].some(key => (filter as Record<string, unknown>)[key] !== undefined && (filter as Record<string, unknown>)[key] !== s[key as keyof ManagedSession]) ||
          filter.created_after_unix_secs !== undefined && s.created_at_unix_secs < filter.created_after_unix_secs ||
          filter.created_before_unix_secs !== undefined && s.created_at_unix_secs > filter.created_before_unix_secs) throw invalidResponse();
      return s;
    });
  }

  async getSession(tenant: string, id: string): Promise<ManagedSession> {
    this.requireTarget(tenant); requireId(id);
    const s = managedSessionFrom(await this.authenticated(`/sessions/${encodeURIComponent(id)}`, "GET", undefined, tenant), tenant);
    if (s.session_id !== id) throw invalidResponse();
    return s;
  }

  async revokeSession(tenant: string, session: ManagedSession): Promise<ManagedSession> {
    this.requireTarget(tenant); requireId(session.session_id);
    if (session.tenant_id !== tenant || !["pending", "active"].includes(session.status)) throw new ManagementError("此会话已结束，请重新加载核对。", 409);
    const result = auditResult(await this.authenticated(`/sessions/${encodeURIComponent(session.session_id)}/revoke`, "POST", {}, tenant));
    const updated = managedSessionFrom(result.session, tenant);
    if (updated.session_id !== session.session_id || updated.account_id !== session.account_id || updated.client_id !== session.client_id || updated.device_id !== session.device_id || updated.status !== "revoked") throw invalidResponse();
    if (this.state.session?.tenant_id === tenant && this.state.session.session_id === session.session_id) this.clear();
    return updated;
  }

  async revokeSubjectSessions(tenant: string, subject: string): Promise<number> {
    this.requireTarget(tenant); requireId(subject);
    const result = auditResult(await this.authenticated(`/accounts/${encodeURIComponent(subject)}/sessions/revoke`, "POST", {}, tenant));
    if (result.tenant_id !== tenant || result.account_id !== subject || !Number.isSafeInteger(result.revoked_session_count) || (result.revoked_session_count as number) < 0) throw invalidResponse();
    if (this.state.session?.tenant_id === tenant && this.state.session.account_id === subject) this.clear();
    return result.revoked_session_count as number;
  }

  async getMember(tenant: string, subject: string): Promise<Member> {
    this.requireTarget(tenant);
    const member = memberFrom(await this.authenticated(`/accounts/${encodeURIComponent(subject)}`, "GET", undefined, tenant), tenant);
    if (member.account_id !== subject) throw invalidResponse();
    return member;
  }

  async bindMember(tenant: string, subject: string): Promise<Membership> {
    this.requireTenantPlatform(); this.requireTarget(tenant);
    const result = object(await this.authenticated(`/members/${encodeURIComponent(subject)}/bind`, "POST", {}, tenant));
    const membership = membershipFrom(result.membership, tenant, subject);
    if (membership.status !== "active") throw invalidResponse();
    return membership;
  }

  async setMemberStatus(tenant: string, membership: Membership, status: Membership["status"]): Promise<Membership> {
    this.requireTarget(tenant);
    if (!this.state.capabilities?.tenancy_enabled || membership.tenant_id !== tenant || membership.status === "removed") {
      throw new ManagementError("此成员关系不能修改；已移除成员须由平台重新绑定。", 403);
    }
    const result = object(await this.authenticated(`/members/${encodeURIComponent(membership.account_id)}/status`, "POST", {
      status, expected_version: membership.version,
    }, tenant));
    const updated = membershipFrom(result.membership, tenant, membership.account_id);
    if (updated.status !== status) throw invalidResponse();
    return updated;
  }

  async listManagedTenants(filter: { tenant_id?: string; name?: string }, cursor?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<ManagedTenant>> {
    this.requireTenantPlatform();
    const query = sortOrderQuery(new URLSearchParams({ limit: "50", ...filter, ...(cursor ? { cursor } : {}) }), sortOrder);
    return pageFrom(await this.authenticated(`/tenants?${query}`), value => {
      const t = object(value);
      if (typeof t.tenant_id !== "string" || !t.tenant_id || t.tenant_id === "0" || typeof t.name !== "string" ||
          !["active", "suspended", "archived"].includes(String(t.status))) throw invalidResponse();
      return { tenant_id: t.tenant_id, name: t.name, status: t.status as ManagedTenant["status"] };
    });
  }

  async listRoles(tenant: string, business?: string, cursor?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<Role>> {
    this.requireTarget(tenant); this.requireOptionalBusiness(business, true);
    const query = sortOrderQuery(new URLSearchParams({ limit: "50", ...(cursor ? { cursor } : {}) }), sortOrder);
    return pageFrom(await this.authenticated(`/access/roles?${query}`, "GET", undefined, tenant, business), value => roleFrom(value, tenant, business));
  }

  async getRole(tenant: string, business: string, roleId: string): Promise<RoleDetail> {
    this.requireTarget(tenant); this.requireBusiness(business, true);
    const role = detailFrom(await this.authenticated(`/access/roles/${encodeURIComponent(roleId)}`, "GET", undefined, tenant, business), tenant, business);
    if (role.role_id !== roleId) throw invalidResponse();
    return role;
  }

  async createRole(tenant: string, business: string, key: string, name: string): Promise<RoleDetail> {
    this.requireTarget(tenant); this.requireBusiness(business);
    const result = object(await this.authenticated("/access/roles", "POST", { key, name }, tenant, business));
    const role = detailFrom(result.role, tenant, business);
    if (role.kind !== "business" || role.key !== key) throw invalidResponse();
    return role;
  }

  async createBusinessAdmin(tenant: string, business: string, name?: string): Promise<RoleDetail> {
    this.requireTarget(tenant); this.requireBusiness(business);
    const result = object(await this.authenticated("/access/business-admin", "POST", name?.trim() ? { name: name.trim() } : {}, tenant, business));
    const role = detailFrom(result.role, tenant, business);
    if (role.kind !== "business_admin" || role.key !== "business_admin") throw invalidResponse();
    return role;
  }

  async getBusinessAdmin(tenant: string, business: string): Promise<RoleDetail> {
    this.requireTarget(tenant); this.requireBusiness(business);
    const role = detailFrom(await this.authenticated("/access/business-admin", "GET", undefined, tenant, business), tenant, business);
    if (role.kind !== "business_admin" || role.key !== "business_admin") throw invalidResponse();
    return role;
  }

  async updateRole(tenant: string, business: string, role: RoleDetail, name: string, status: Role["status"]): Promise<RoleDetail> {
    this.requireTarget(tenant); this.requireBusiness(business);
    if (role.tenant_id !== tenant || role.business_id !== business || !["business", "business_admin"].includes(role.kind)) throw new ManagementError("保护角色不能通过业务角色页面修改。", 403);
    const result = object(await this.authenticated(`/access/roles/${encodeURIComponent(role.role_id)}`, "PATCH", {
      name, status, expected_version: role.version,
    }, tenant, business));
    const updated = detailFrom(result.role, tenant, business);
    if (updated.role_id !== role.role_id) throw invalidResponse();
    return updated;
  }

  async deleteRole(tenant: string, business: string, role: RoleDetail) {
    this.requireTarget(tenant); this.requireBusiness(business);
    if (role.tenant_id !== tenant || role.business_id !== business || !["business", "business_admin"].includes(role.kind)) throw new ManagementError("保护角色不能通过业务角色页面删除。", 403);
    const result = object(await this.authenticated(`/access/roles/${encodeURIComponent(role.role_id)}`, "DELETE", { expected_version: role.version }, tenant, business));
    if (result.role !== null || typeof result.audit_id !== "string" || !result.audit_id) throw invalidResponse();
  }

  async listBusinessPermissions(tenant: string, business: string, resourceType?: string, cursor?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<PermissionDefinition>> {
    this.requireTarget(tenant); this.requireBusiness(business);
    const query = sortOrderQuery(new URLSearchParams({ limit: "50", category: "business", enabled: "true",
      ...(resourceType ? { resource_type: resourceType } : {}), ...(cursor ? { cursor } : {}) }), sortOrder);
    return pageFrom(await this.authenticated(`/access/permissions?${query}`, "GET", undefined, tenant, business), value => {
      const p = object(value);
      if (![p.resource_type, p.action, p.description].every(v => typeof v === "string") ||
          !p.resource_type || !p.action || p.category !== "business" || p.enabled !== true || p.archived !== false || p.tenant_id !== tenant || p.business_id !== business) throw invalidResponse();
      return p as unknown as PermissionDefinition;
    });
  }

  async listPermissionDirectory(tenant: string, business?: string, filter: PermissionDirectoryFilter = {}, cursor?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<DirectoryPermission>> {
    this.requireOptionalBusiness(business, true);
    const platform = tenant === "0" && this.state.capabilities?.tenancy_enabled;
    if (platform) this.requirePlatform(); else this.requireTarget(tenant);
    if (filter.resource_type !== undefined && !permissionName(filter.resource_type) ||
        filter.category !== undefined && !["business", "tenant", "platform"].includes(filter.category) ||
        filter.enabled !== undefined && typeof filter.enabled !== "boolean") throw new ManagementError("请核对权限目录筛选条件。", 400);
    const query = new URLSearchParams({ limit: "50", ...(cursor ? { cursor } : {}) });
    for (const key of ["resource_type", "category", "enabled"] as const) if (filter[key] !== undefined) query.set(key, String(filter[key]));
    sortOrderQuery(query, sortOrder);
    return pageFrom(await this.authenticated(`${platform ? "/platform" : "/access"}/permissions?${query}`, "GET", undefined, platform ? undefined : tenant, platform ? undefined : business), value => {
      const p = directoryPermissionFrom(value);
      if (p.tenant_id !== tenant || platform && p.business_id !== "idp" || !platform && business !== undefined && p.business_id !== business || filter.resource_type !== undefined && p.resource_type !== filter.resource_type ||
          filter.category !== undefined && p.category !== filter.category || filter.enabled !== undefined && p.enabled !== filter.enabled) throw invalidResponse();
      return p;
    });
  }

  private permissionChange(value: unknown, tenant: string, business: string, key: PermissionKey, created: boolean): DirectoryPermission {
    const changes = permissionChangesFrom(value), change = changes[0];
    if (changes.length !== 1 || !change || (change.before === null) !== created ||
        change.after.tenant_id !== tenant || change.after.business_id !== business || permissionId(change.after) !== permissionId(key) || change.after.category !== "business") throw invalidResponse();
    return change.after;
  }

  async getPermission(tenant: string, business: string, key: PermissionKey): Promise<DirectoryPermission> {
    this.requireTarget(tenant); this.requireBusiness(business, true);
    if (key.business_id !== business || !permissionName(key.resource_type) || !permissionName(key.action)) throw new ManagementError("权限标识无效。", 400);
    const p = directoryPermissionFrom(await this.authenticated(`/access/permissions/${encodeURIComponent(key.resource_type)}/${encodeURIComponent(key.action)}`, "GET", undefined, tenant, business));
    if (p.tenant_id !== tenant || p.business_id !== business || permissionId(p) !== permissionId(key)) throw invalidResponse();
    return p;
  }

  async createPermission(tenant: string, business: string, key: PermissionKey, description: string): Promise<DirectoryPermission> {
    this.requireTarget(tenant); this.requireBusiness(business);
    if (key.business_id !== business || !permissionName(key.resource_type) || key.resource_type.startsWith("idp.") || !permissionName(key.action) || !description.trim() || description.length > 512) throw new ManagementError("请填写有效的权限标识和说明。", 400);
    return this.permissionChange(await this.authenticated("/access/permissions", "POST", { resource_type: key.resource_type, action: key.action, description: description.trim() }, tenant, business), tenant, business, key, true);
  }

  async updatePermission(tenant: string, business: string, permission: DirectoryPermission, description: string): Promise<DirectoryPermission> {
    this.requireTarget(tenant); this.requireBusiness(business);
    if (permission.tenant_id !== tenant || permission.business_id !== business || permission.category !== "business" || permission.archived || !description.trim() || description.length > 512) throw new ManagementError("权限不能修改。", 400);
    const path = `/access/permissions/${encodeURIComponent(permission.resource_type)}/${encodeURIComponent(permission.action)}`;
    return this.permissionChange(await this.authenticated(path, "PATCH", { description: description.trim(), expected_version: permission.version }, tenant, business), tenant, business, permission, false);
  }

  async archivePermission(tenant: string, business: string, permission: DirectoryPermission): Promise<DirectoryPermission> {
    this.requireTarget(tenant); this.requireBusiness(business);
    if (permission.tenant_id !== tenant || permission.business_id !== business || permission.category !== "business" || permission.archived) throw new ManagementError("权限不能归档。", 400);
    const path = `/access/permissions/${encodeURIComponent(permission.resource_type)}/${encodeURIComponent(permission.action)}`;
    return this.permissionChange(await this.authenticated(path, "DELETE", { expected_version: permission.version }, tenant, business), tenant, business, permission, false);
  }

  async setPermissionEnabled(tenant: string, business: string, permission: DirectoryPermission, enabled: boolean): Promise<DirectoryPermission> {
    this.requireTarget(tenant); this.requireBusiness(business);
    if (permission.tenant_id !== tenant || permission.business_id !== business || permission.category !== "business" || permission.archived || enabled === permission.enabled) throw new ManagementError("权限状态无效，请重新加载。", 400);
    const path = `/access/permissions/${encodeURIComponent(permission.resource_type)}/${encodeURIComponent(permission.action)}/enabled`;
    return this.permissionChange(await this.authenticated(path, "POST", { enabled, expected_enabled: permission.enabled }, tenant, business), tenant, business, permission, false);
  }

  private async auditPage(path: string, target: string, filter: AuditFilter, cursor?: string, header?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<AuditRecord>> {
    const query = sortOrderQuery(auditFilterQuery(filter, cursor), sortOrder);
    return pageFrom(await this.authenticated(`${path}?${query}`, "GET", undefined, header), value => {
      const record = auditRecordFrom(value, target);
      if (filter.business_id !== undefined && record.target_business_id !== filter.business_id || filter.actor_id !== undefined && record.actor_id !== filter.actor_id ||
          filter.operation !== undefined && record.operation !== filter.operation ||
          filter.occurred_after_unix_secs !== undefined && record.occurred_at_unix_secs < filter.occurred_after_unix_secs ||
          filter.occurred_before_unix_secs !== undefined && record.occurred_at_unix_secs > filter.occurred_before_unix_secs) throw invalidResponse();
      return record;
    });
  }

  private async auditDetail(path: string, target: string, id: string, header?: string): Promise<AuditDetail> {
    requireId(id);
    const raw = object(await this.authenticated(`${path}/${encodeURIComponent(id)}`, "GET", undefined, header));
    const record = auditRecordFrom(raw, target);
    if (record.audit_id !== id) throw invalidResponse();
    return { ...record, change: object(raw.change) };
  }

  async listAuditEvents(tenant: string, filter: AuditFilter = {}, cursor?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<AuditRecord>> {
    this.requireTarget(tenant);
    return this.auditPage("/access/audit-events", tenant, filter, cursor, tenant, sortOrder);
  }

  async getAuditEvent(tenant: string, id: string): Promise<AuditDetail> {
    this.requireTarget(tenant);
    return this.auditDetail("/access/audit-events", tenant, id, tenant);
  }

  async listPlatformAuditEvents(filter: AuditFilter = {}, cursor?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<AuditRecord>> {
    this.requirePlatform();
    return this.auditPage("/platform/audit-events", "0", filter, cursor, undefined, sortOrder);
  }

  async getPlatformAuditEvent(id: string): Promise<AuditDetail> {
    this.requirePlatform();
    return this.auditDetail("/platform/audit-events", "0", id);
  }

  async diagnosePermission(tenant: string, business: string, input: DiagnosticInput): Promise<DiagnosticResult> {
    this.requireTarget(tenant); this.requireBusiness(business);
    if (!input || input.business_id !== business || !validId(input.subject_id) || !permissionName(input.resource_type) || !permissionName(input.action) ||
        input.resource_id !== undefined && (typeof input.resource_id !== "string" || !/^[A-Za-z0-9_.-]{1,256}$/.test(input.resource_id)))
      throw new ManagementError("请核对目标用户与权限标识。", 400);
    const result = object(await this.authenticated("/access/check", "POST", {
      subject_id: input.subject_id, resource_type: input.resource_type, action: input.action,
      ...(input.resource_id === undefined ? {} : { resource_id: input.resource_id }),
    }, tenant, business));
    if (result.tenant_id !== tenant || result.business_id !== business || result.subject_id !== input.subject_id || result.resource_type !== input.resource_type ||
        result.action !== input.action || result.resource_id !== (input.resource_id ?? null) || !validId(result.audit_id) ||
        !["allow", "deny"].includes(String(result.decision))) throw invalidResponse();
    return { audit_id: result.audit_id as string, tenant_id: tenant, business_id: business, subject_id: input.subject_id,
      resource_type: input.resource_type, action: input.action, resource_id: input.resource_id ?? null,
      decision: result.decision as DiagnosticResult["decision"] };
  }

  async replaceRolePermissions(tenant: string, business: string, role: RoleDetail, permissions: PermissionKey[]): Promise<RoleDetail> {
    this.requireTarget(tenant); this.requireBusiness(business);
    if (role.tenant_id !== tenant || role.business_id !== business || role.kind !== "business") throw new ManagementError("保护角色的权限不能在此修改。", 403);
    if (permissions.length > 200 || new Set(permissions.map(p => `${p.resource_type}::${p.action}`)).size !== permissions.length ||
        permissions.some(p => p.business_id !== business || !/^[a-z][a-z0-9_.-]{0,63}$/.test(p.resource_type) || !/^[a-z][a-z0-9_.-]{0,63}$/.test(p.action))) {
      throw new ManagementError("权限集合无效，最多选择 200 项且不能重复。", 400);
    }
    const result = object(await this.authenticated(`/access/roles/${encodeURIComponent(role.role_id)}/permissions`, "PUT", {
      permissions: permissions.map(({ resource_type, action }) => ({ resource_type, action })), expected_version: role.version,
    }, tenant, business));
    const updated = detailFrom(result.role, tenant, business);
    if (updated.role_id !== role.role_id) throw invalidResponse();
    return updated;
  }

  async listMembers(tenant: string, email?: string, cursor?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<Member>> {
    this.requireTarget(tenant);
    const query = sortOrderQuery(new URLSearchParams({ limit: "50", ...(email ? { email } : {}), ...(cursor ? { cursor } : {}) }), sortOrder);
    return pageFrom(await this.authenticated(`/accounts?${query}`, "GET", undefined, tenant), value => memberFrom(value, tenant));
  }

  async listRoleBindings(tenant: string, business: string | undefined, subject: string, cursor?: string, sortOrder: SortOrder = "desc"): Promise<AdminPage<RoleBinding>> {
    this.requireTarget(tenant); this.requireOptionalBusiness(business, true);
    const query = sortOrderQuery(new URLSearchParams({ limit: "50", ...(cursor ? { cursor } : {}) }), sortOrder);
    return pageFrom(await this.authenticated(`/access/subjects/${encodeURIComponent(subject)}/role-bindings?${query}`, "GET", undefined, tenant, business), value => bindingFrom(value, tenant, business, subject));
  }

  async grantRole(tenant: string, business: string, subject: string, role: RoleDetail, resourceType?: string, scope: ResourceScope | { kind: "business" } = { kind: "business" }): Promise<RoleBinding> {
    this.requireTarget(tenant); this.requireBusiness(business);
    if (role.tenant_id !== tenant || role.business_id !== business || !["business", "business_admin"].includes(role.kind) || role.status !== "active" ||
        role.kind === "business" && (!resourceType || !role.permissions.some(p => p.resource_type === resourceType))) {
      throw new ManagementError("请选择当前域中启用的业务角色及其资源类型。", 403);
    }
    if (role.kind === "business_admin" && scope.kind !== "business") throw new ManagementError("业务管理员必须按业务范围分配。", 400);
    if (role.kind === "business" && (!scope || !(scope.kind === "type" && !("resource_id" in scope) ||
        scope.kind === "instance" && typeof scope.resource_id === "string" && /^[A-Za-z0-9_.-]{1,256}$/.test(scope.resource_id)))) {
      throw new ManagementError("必须明确选择全部资源或一个有效的资源 ID。", 400);
    }
    const result = object(await this.authenticated(`/access/subjects/${encodeURIComponent(subject)}/role-bindings`, "POST", {
      role_id: role.role_id, ...(role.kind === "business" ? { resource_type: resourceType, scope: scope.kind === "instance" ? { kind: "instance", resource_id: scope.resource_id } : { kind: "type" } } : { scope: { kind: "business" } }),
    }, tenant, business));
    const binding = bindingFrom(result.binding, tenant, business, subject);
    if (binding.role_id !== role.role_id || binding.scope.kind !== scope.kind ||
        role.kind === "business" && (!("resource_type" in binding) || binding.resource_type !== resourceType) ||
        (scope.kind === "instance" && binding.scope.kind === "instance" && binding.scope.resource_id !== scope.resource_id)) throw invalidResponse();
    return binding;
  }

  async revokeRoleBinding(tenant: string, business: string, binding: RoleBinding, role: RoleDetail) {
    this.requireTarget(tenant); this.requireBusiness(business);
    if (binding.tenant_id !== tenant || binding.business_id !== business || role.tenant_id !== tenant || role.business_id !== business || role.role_id !== binding.role_id || !["business", "business_admin"].includes(role.kind)) {
      throw new ManagementError("保护角色请通过专用管理员任命流程管理。", 403);
    }
    const result = object(await this.authenticated(`/access/role-bindings/${encodeURIComponent(binding.binding_id)}`, "DELETE", undefined, tenant, business));
    if (result.binding !== null || typeof result.audit_id !== "string" || !result.audit_id) throw invalidResponse();
  }

  private securityAdministratorTarget(tenant: string, subject: string) {
    this.requirePlatform();
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(tenant) || !/^[A-Za-z0-9_.-]{1,128}$/.test(subject) ||
        (!this.state.capabilities!.tenancy_enabled && tenant !== "0")) throw new ManagementError("管理员目标域或用户无效。", 403);
    return { path: `/${tenant === "0" ? "platform" : "access"}/security-admins/${encodeURIComponent(subject)}`, target: tenant === "0" ? undefined : tenant };
  }

  async getSecurityAdministrator(tenant: string, subject: string): Promise<SecurityAdministrator> {
    const { path, target } = this.securityAdministratorTarget(tenant, subject);
    const value = object(await this.authenticated(path, "GET", undefined, target));
    const account = accountFrom(value.account), role = roleFrom(value.role, tenant, "idp");
    const member = object(value.account).membership;
    const binding = value.binding === null ? null : bindingFrom(value.binding, tenant, "idp", subject);
    if (value.tenant_id !== tenant || !["active", "suspended", "archived"].includes(String(value.tenant_status)) || account.account_id !== subject ||
        role.kind !== (tenant === "0" ? "system_admin" : "tenant_security_admin") ||
        (binding && (!("resource_type" in binding) || binding.role_id !== role.role_id || binding.resource_type !== (tenant === "0" ? "idp.platform" : "idp.tenant") || binding.scope.kind !== "type"))) throw invalidResponse();
    return { tenant_id: tenant, tenant_status: value.tenant_status as ManagedTenant["status"],
      account: { ...account, membership: member === null ? null : membershipFrom(member, tenant, subject) }, role, binding };
  }

  async setSecurityAdministrator(snapshot: SecurityAdministrator, appointed: boolean): Promise<RoleBinding | null> {
    const tenant = snapshot.tenant_id, subject = snapshot.account.account_id;
    const { path, target } = this.securityAdministratorTarget(tenant, subject);
    const kind = tenant === "0" ? "system_admin" : "tenant_security_admin";
    if (snapshot.role.tenant_id !== tenant || snapshot.role.kind !== kind || appointed === !!snapshot.binding ||
        (appointed && (snapshot.tenant_status !== "active" || snapshot.role.status !== "active" || snapshot.account.status !== "active" ||
          snapshot.account.membership?.status !== "active" || snapshot.account.membership.tenant_id !== tenant || snapshot.account.membership.account_id !== subject))) {
      throw new ManagementError("管理员状态或成员关系不满足要求，请重新加载核对。", 409);
    }
    const result = object(await this.authenticated(path, appointed ? "POST" : "DELETE", undefined, target));
    if (typeof result.audit_id !== "string" || !result.audit_id) throw invalidResponse();
    if (!appointed) { if (result.binding !== null) throw invalidResponse(); return null; }
    const binding = bindingFrom(result.binding, tenant, "idp", subject);
    if (!("resource_type" in binding) || binding.role_id !== snapshot.role.role_id || binding.resource_type !== (tenant === "0" ? "idp.platform" : "idp.tenant") || binding.scope.kind !== "type") throw invalidResponse();
    return binding;
  }

  async verifySession() {
    const response = object(await this.authenticated("/auth/session"));
    const s = sessionFrom(response);
    const current = this.credentials?.session;
    if (!current || s.account_id !== current.account_id || s.tenant_id !== current.tenant_id || s.session_id !== current.session_id) {
      this.clear();
      throw invalidResponse();
    }
    if (response.account_name !== undefined && (typeof response.account_name !== "string" || !response.account_name.trim())) throw invalidResponse();
    const accountName = typeof response.account_name === "string" ? response.account_name.trim() : undefined;
    const workspace = response.tenant_workspace === undefined ? undefined : object(response.tenant_workspace);
    if (workspace && (typeof workspace.tenant_name !== "string" || !workspace.tenant_name.trim() ||
        typeof workspace.can_switch_tenant !== "boolean")) throw invalidResponse();
    const tenantWorkspace = workspace && {
      tenantName: workspace.tenant_name as string,
      canSwitchTenant: workspace.can_switch_tenant === true,
    };
    if (accountName !== this.state.accountName || tenantWorkspace?.tenantName !== this.state.tenantWorkspace?.tenantName ||
        tenantWorkspace?.canSwitchTenant !== this.state.tenantWorkspace?.canSwitchTenant) {
      this.state = { ...this.state, tenantWorkspace, accountName };
      this.publish();
    }
  }

  async beginSwitch() {
    if (!this.canChoose()) throw new ManagementError("此入口不支持切换租户。");
    this.accept(await this.authenticated("/auth/me/tenant-selection", "POST"), true);
  }

  cancelSelection() {
    // Discard an uncertain in-flight rotation rather than keep its old refresh token.
    if (this.refreshing) {
      this.clear();
      return;
    }
    this.revision++;
    this.selection = undefined;
    this.refreshing = undefined;
    this.publish();
  }

  private async withSelection(path: string, body?: unknown, selection = this.selection) {
    if (!selection) throw new ManagementError("请重新登录以选择租户。");
    if (selection.expiresAt <= Date.now()) {
      if (selection === this.selection) this.cancelSelection();
      throw new ManagementError("租户选择已过期，请重新操作。");
    }
    const revision = this.revision;
    try {
      const result = await this.request(`/auth${path}`, body === undefined ? "GET" : "POST", body, `TenantSelection ${selection.ticket}`);
      this.current(revision);
      return result;
    } catch (error) {
      if (selection === this.selection && revision === this.revision && error instanceof ManagementError && error.status === 401) this.cancelSelection();
      throw error;
    }
  }

  async listTenants(cursor?: string): Promise<TenantPage> {
    return this.readTenantPage(cursor, this.selection);
  }

  private async readTenantPage(cursor: string | undefined, selection: typeof this.selection): Promise<TenantPage> {
    const value = object(await this.withSelection(`/tenant-selection/tenants?${new URLSearchParams({ limit: "50", ...(cursor ? { cursor } : {}) })}`, undefined, selection));
    if (!Array.isArray(value.tenants) || typeof value.has_more !== "boolean" ||
        (value.has_more && (typeof value.next_cursor !== "string" || !value.next_cursor))) throw invalidResponse();
    for (const item of value.tenants) {
      const t = object(item);
      if (typeof t.tenant_id !== "string" || !t.tenant_id || t.tenant_id === "0" || typeof t.name !== "string" ||
          !["active", "suspended", "archived"].includes(String(t.status)) ||
          !["active", "suspended", "removed"].includes(String(t.membership_status))) throw invalidResponse();
    }
    return value as unknown as TenantPage;
  }

  async selectTenant(tenantId: string) {
    return this.completeSelection(tenantId, this.selection);
  }

  private async completeSelection(tenantId: string, selection: typeof this.selection) {
    if (this.isCookieMode()) {
      if (!selection || selection.expiresAt <= Date.now()) throw new ManagementError("请重新登录以选择租户。", 401);
      const revision = this.revision;
      const original = this.credentials?.session;
      await this.browserOperation(async () => {
        this.browser?.check(); this.current(revision);
        try {
          const result = await this.browserRequest("/tenant-selection/complete", { tenant_id: tenantId }, `TenantSelection ${selection.ticket}`);
          this.current(revision);
          const session = sessionFrom(object(result).session);
          if (session.tenant_id !== tenantId || original && session.account_id !== original.account_id) throw invalidResponse();
          this.browser?.mark("changed");
          this.accept(result, false); this.revision++; this.refreshing = undefined;
        } catch (error) { this.browserFailure(error, revision, false); throw error; }
      });
      return;
    }
    const result = await this.withSelection("/tenant-selection/complete", { tenant_id: tenantId }, selection);
    const session = sessionFrom(object(result).session);
    if (session.tenant_id !== tenantId || (this.credentials && session.account_id !== this.credentials.session.account_id)) {
      if (selection === this.selection) this.cancelSelection();
      throw invalidResponse();
    }
    this.accept(result, false);
    this.revision++;
    this.refreshing = undefined;
  }

  private async switchTicket() {
    if (!this.canChoose()) throw new ManagementError("此入口不支持切换租户。");
    return selectionTicketFrom(await this.authenticated("/auth/me/tenant-selection", "POST"));
  }

  async listSwitchTenants() {
    const revision = this.revision;
    const ticket = await this.switchTicket();
    const tenants: Tenant[] = [];
    const seen = new Set<string>();
    let cursor: string | undefined;
    do {
      this.current(revision);
      const page = await this.readTenantPage(cursor, ticket);
      tenants.push(...page.tenants.filter(row => row.status === "active" && row.membership_status === "active"));
      cursor = page.has_more ? page.next_cursor : undefined;
      if (cursor && seen.has(cursor)) throw invalidResponse();
      if (cursor) seen.add(cursor);
    } while (cursor);
    return tenants;
  }

  async switchToTenant(tenantId: string) {
    const revision = this.revision;
    const ticket = await this.switchTicket();
    this.current(revision);
    await this.completeSelection(tenantId, ticket);
  }

  async logout() {
    if (this.isCookieMode()) {
      const expected = this.expectedSession();
      this.clear();
      if (this.development && !expected) return;
      const revision = this.revision;
      await this.browserOperation(async () => {
        this.browser?.check(); this.current(revision);
        try {
          await this.browserRequest("/logout", expected);
          this.current(revision);
          this.browser?.mark("changed");
        } catch (error) { this.browserFailure(error, revision); throw error; }
      });
      return;
    }
    const token = this.credentials?.tokens.access_token;
    this.clear();
    if (token) {
      try { await this.request("/auth/logout", "POST", undefined, `Bearer ${token}`); }
      catch { throw new ManagementError("本页凭证已清除，但未能确认服务端退出。请重新登录后核查会话。"); }
    }
  }
}
