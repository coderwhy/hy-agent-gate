import {
  decryptSecret,
  encryptSecret,
  generateId,
  getProviderDefinition,
  maskSecret,
  type SecretRecord,
  type SecretSummary,
} from "@hy-agent-gate/core";
import type { StorageAdapter } from "../storage/index.js";

export interface ResolvedUpstreamSecret {
  providerId: string;
  apiKey: string;
  baseUrl: string;
  authHeaderName: string | null;
  authMode: ReturnType<typeof getProviderDefinition>["authMode"];
  extraHeaders: Record<string, string>;
  domestic: boolean;
}

export class SecretVaultService {
  constructor(
    private storage: StorageAdapter,
    private masterKey: string,
  ) {}

  async seedFromEnv(env: Record<string, string | undefined> = process.env): Promise<number> {
    let seeded = 0;
    for (const [key, value] of Object.entries(env)) {
      if (!key.startsWith("SEED_SECRET_") || !value || !value.trim()) continue;
      const providerId = key.slice("SEED_SECRET_".length).toLowerCase();
      const existing = await this.storage.getSecretByProvider(providerId);
      if (existing) continue;
      const baseUrlOverride = env[`SEED_BASE_URL_${providerId.toUpperCase()}`] || null;
      await this.setSecret({
        providerId,
        rawValue: value.trim(),
        label: `${getProviderDefinition(providerId).name} (seeded)`,
        baseUrlOverride,
      });
      seeded++;
    }
    return seeded;
  }

  async setSecret(input: {
    providerId: string;
    rawValue: string;
    label?: string;
    baseUrlOverride?: string | null;
    authHeaderNameOverride?: string | null;
    enabled?: boolean;
  }): Promise<SecretSummary> {
    const pid = input.providerId.trim().toLowerCase();
    const existing = await this.storage.getSecretByProvider(pid);
    const now = new Date().toISOString();
    const record: SecretRecord = {
      id: existing?.id ?? generateId("sec"),
      providerId: pid,
      label: input.label?.trim() || existing?.label || getProviderDefinition(pid).name,
      baseUrlOverride:
        input.baseUrlOverride !== undefined
          ? input.baseUrlOverride?.trim() || null
          : existing?.baseUrlOverride ?? null,
      authHeaderNameOverride:
        input.authHeaderNameOverride !== undefined
          ? input.authHeaderNameOverride?.trim() || null
          : existing?.authHeaderNameOverride ?? null,
      encryptedValue: encryptSecret(input.rawValue.trim(), this.masterKey),
      maskedValue: maskSecret(input.rawValue.trim()),
      enabled: input.enabled ?? existing?.enabled ?? true,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };
    await this.storage.upsertSecret(record);
    return this.toSummary(record);
  }

  async listSummaries(): Promise<SecretSummary[]> {
    const all = await this.storage.listSecrets();
    return all.map((r) => this.toSummary(r));
  }

  async deleteSecret(providerId: string): Promise<boolean> {
    return this.storage.deleteSecret(providerId.toLowerCase());
  }

  /**
   * Resolves decrypted secret ONLY inside the server proxy layer right before
   * dispatching the upstream request. Never exposed to HTTP clients.
   */
  async resolveForProxy(providerId: string): Promise<ResolvedUpstreamSecret | null> {
    const pid = providerId.toLowerCase();
    const record = await this.storage.getSecretByProvider(pid);
    if (!record || !record.enabled) return null;
    const def = getProviderDefinition(pid);
    const baseUrl = (record.baseUrlOverride || def.defaultBaseUrl).replace(/\/+$/, "");
    if (!baseUrl) return null;
    const apiKey = decryptSecret(record.encryptedValue, this.masterKey);
    return {
      providerId: pid,
      apiKey,
      baseUrl,
      authHeaderName: record.authHeaderNameOverride || def.authHeaderName || null,
      authMode: record.authHeaderNameOverride ? "custom" : def.authMode,
      extraHeaders: def.extraHeaders ?? {},
      domestic: Boolean(def.domestic),
    };
  }

  private toSummary(r: SecretRecord): SecretSummary {
    return {
      id: r.id,
      providerId: r.providerId,
      label: r.label,
      baseUrlOverride: r.baseUrlOverride,
      authHeaderNameOverride: r.authHeaderNameOverride,
      maskedValue: r.maskedValue,
      enabled: r.enabled,
      createdAt: r.createdAt,
      updatedAt: r.updatedAt,
    };
  }
}
