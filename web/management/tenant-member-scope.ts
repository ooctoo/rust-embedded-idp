import { useCallback, useSyncExternalStore } from "react";
import type { AuthState, ManagementClient } from "./client";

type SessionClient = Pick<ManagementClient, "getSnapshot" | "subscribe">;
const clientKeys = new WeakMap<SessionClient, number>();
let nextClient = 0;

export function readTenantMemberScope(client: SessionClient, tenant: string, state: AuthState = client.getSnapshot()) {
  const session = state.session;
  if (!session || state.selecting || state.sessionChanged) return { signedIn: false, key: undefined };
  if (state.capabilities?.tenancy_enabled !== true || tenant === "0" ||
      !/^[A-Za-z0-9_.-]{1,128}$/.test(tenant) || session.tenant_id !== tenant) {
    return { signedIn: true, key: undefined };
  }
  let id = clientKeys.get(client);
  if (id === undefined) { id = ++nextClient; clientKeys.set(client, id); }
  return { signedIn: true, key: JSON.stringify([id, tenant, session.session_id, session.account_id, session.client_id]) };
}

export function useTenantMemberScope(client: SessionClient, tenant: string) {
  const snapshot = useCallback(() => client.getSnapshot(), [client]);
  const state = useSyncExternalStore(useCallback(listener => client.subscribe(listener), [client]), snapshot, snapshot);
  return readTenantMemberScope(client, tenant, state);
}
