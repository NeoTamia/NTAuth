// Better Auth's client and resource management endpoints accept any session unless
// `clientPrivileges` says otherwise. NTAuth allows them only inside a call made by its own
// /api/v1/oauth-clients routes, after the platform administrator guard (SEC-26, SEC-34).
import { AsyncLocalStorage } from "node:async_hooks";

interface AdminClientCall {
  /** Client ID chosen by the administrator, used by `generateClientId`. */
  clientId?: string;
}

const storage = new AsyncLocalStorage<AdminClientCall>();

export const adminClientScope = {
  run<T>(call: AdminClientCall, work: () => Promise<T>): Promise<T> {
    return storage.run(call, work);
  },
  active(): boolean {
    return storage.getStore() !== undefined;
  },
  requestedClientId(): string | undefined {
    return storage.getStore()?.clientId;
  },
};
