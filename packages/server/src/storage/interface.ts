import type {
  AuditLogRecord,
  GrantRecord,
  NotificationChannelRecord,
  OidcPolicyRecord,
  PasskeyRecord,
  SecretRecord,
} from "@hy-agent-gate/core";

export interface RevocationSnapshot {
  revokedGrantIds: Set<string>;
  revokedEnvironmentIds: Set<string>;
  fetchedAtMs: number;
}

export interface StorageAdapter {
  init(): Promise<void>;
  close(): Promise<void>;

  // Grants
  createGrant(grant: GrantRecord): Promise<void>;
  getGrant(grantId: string): Promise<GrantRecord | null>;
  getGrantByCheckCode(checkCode: string): Promise<GrantRecord | null>;
  listGrants(filter?: { status?: string; environmentId?: string; limit?: number }): Promise<GrantRecord[]>;
  updateGrant(grantId: string, patch: Partial<GrantRecord>): Promise<GrantRecord | null>;
  incrementGrantSpend(grantId: string, deltaUsd: number): Promise<{ spentUsd: number; requestCount: number }>;

  // Revocations
  revokeGrant(grantId: string, reason: string): Promise<void>;
  revokeEnvironment(environmentId: string, reason: string): Promise<void>;
  getRevocationSnapshot(): Promise<RevocationSnapshot>;

  // Secrets (encrypted values)
  upsertSecret(secret: SecretRecord): Promise<void>;
  getSecretByProvider(providerId: string): Promise<SecretRecord | null>;
  listSecrets(): Promise<SecretRecord[]>;
  deleteSecret(providerId: string): Promise<boolean>;

  // WebAuthn Passkeys
  savePasskey(passkey: PasskeyRecord): Promise<void>;
  getPasskeyByCredentialId(credentialId: string): Promise<PasskeyRecord | null>;
  listPasskeys(): Promise<PasskeyRecord[]>;
  updatePasskeyCounter(credentialId: string, counter: number, lastUsedAt: string): Promise<void>;
  deletePasskey(id: string): Promise<boolean>;

  // OIDC CI Policies
  upsertOidcPolicy(policy: OidcPolicyRecord): Promise<void>;
  listOidcPolicies(): Promise<OidcPolicyRecord[]>;
  deleteOidcPolicy(id: string): Promise<boolean>;

  // IM Notification Channels (encrypted webhooks + optional signing secrets)
  upsertNotificationChannel(channel: NotificationChannelRecord): Promise<void>;
  getNotificationChannel(id: string): Promise<NotificationChannelRecord | null>;
  listNotificationChannels(): Promise<NotificationChannelRecord[]>;
  deleteNotificationChannel(id: string): Promise<boolean>;

  // Audit logs
  appendAuditLog(entry: AuditLogRecord): Promise<void>;
  listAuditLogs(limit?: number): Promise<AuditLogRecord[]>;
}
