import type { ServerConfig } from "./config.js";
import type { StorageAdapter } from "./storage/index.js";
import type { GateEventBus } from "./services/events.js";
import type { RevocationGuard } from "./services/revocation.js";
import type { SecretVaultService } from "./services/vault.js";
import type { NotificationDispatcher } from "./services/notifications.js";
import type { WebAuthnService } from "./auth/webauthn.js";
import type { AdminAuthService } from "./auth/admin.js";

export interface AppDeps {
  config: ServerConfig;
  storage: StorageAdapter;
  events: GateEventBus;
  revocation: RevocationGuard;
  vault: SecretVaultService;
  notifications: NotificationDispatcher;
  webauthn: WebAuthnService;
  adminAuth: AdminAuthService;
  /** Optional custom OIDC JWKS fetcher for tests */
  oidcFetchJwks?: (issuer: string) => Promise<Array<{ kid?: string; kty: string; [k: string]: unknown }>>;
}
