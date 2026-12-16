import { Pool } from "pg";
import type {
  AuditLogRecord,
  GrantRecord,
  NotificationChannelRecord,
  OidcPolicyRecord,
  PasskeyRecord,
  SecretRecord,
} from "@hy-agent-gate/core";
import type { RevocationSnapshot, StorageAdapter } from "./interface.js";

export class PostgresStorage implements StorageAdapter {
  private pool: Pool;

  constructor(connectionString: string) {
    this.pool = new Pool({ connectionString });
  }

  async init(): Promise<void> {
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS grants (
        grant_id TEXT PRIMARY KEY,
        check_code TEXT NOT NULL UNIQUE,
        agent_name TEXT NOT NULL,
        environment_id TEXT NOT NULL,
        mode TEXT NOT NULL,
        providers_json TEXT NOT NULL,
        scopes_json TEXT NOT NULL,
        reason TEXT NOT NULL,
        ttl_seconds INTEGER NOT NULL,
        max_usd DOUBLE PRECISION NOT NULL,
        status TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        risk_reasons_json TEXT NOT NULL,
        request_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        expires_at TEXT,
        approved_at TEXT,
        approved_by TEXT,
        approval_method TEXT,
        revoked_at TEXT,
        revoke_reason TEXT,
        spent_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
        request_count INTEGER NOT NULL DEFAULT 0,
        metadata_json TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_grants_status ON grants(status);
      CREATE INDEX IF NOT EXISTS idx_grants_env ON grants(environment_id);

      CREATE TABLE IF NOT EXISTS revoked_environments (
        environment_id TEXT PRIMARY KEY,
        reason TEXT NOT NULL,
        revoked_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS secrets (
        id TEXT PRIMARY KEY,
        provider_id TEXT NOT NULL UNIQUE,
        label TEXT NOT NULL,
        base_url_override TEXT,
        auth_header_name_override TEXT,
        encrypted_value TEXT NOT NULL,
        masked_value TEXT NOT NULL,
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS passkeys (
        id TEXT PRIMARY KEY,
        credential_id TEXT NOT NULL UNIQUE,
        public_key_b64 TEXT NOT NULL,
        counter INTEGER NOT NULL DEFAULT 0,
        transports_json TEXT NOT NULL,
        device_name TEXT NOT NULL,
        owner_name TEXT NOT NULL,
        created_at TEXT NOT NULL,
        last_used_at TEXT
      );

      CREATE TABLE IF NOT EXISTS oidc_policies (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        issuer TEXT NOT NULL,
        repository_pattern TEXT NOT NULL,
        ref_pattern TEXT NOT NULL,
        environment_pattern TEXT,
        allowed_providers_json TEXT NOT NULL,
        allowed_scopes_json TEXT NOT NULL,
        max_ttl_seconds INTEGER NOT NULL,
        max_usd DOUBLE PRECISION NOT NULL,
        require_human_approval BOOLEAN NOT NULL DEFAULT TRUE,
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS notification_channels (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        provider TEXT NOT NULL,
        encrypted_webhook_url TEXT NOT NULL,
        masked_webhook_url TEXT NOT NULL,
        encrypted_secret TEXT,
        has_secret BOOLEAN NOT NULL DEFAULT FALSE,
        events_json TEXT NOT NULL,
        min_risk_level TEXT NOT NULL DEFAULT 'low',
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL,
        grant_id TEXT,
        environment_id TEXT,
        provider_id TEXT,
        status_code INTEGER,
        cost_usd DOUBLE PRECISION,
        input_tokens INTEGER,
        output_tokens INTEGER,
        detail_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
    `);
  }

  async close(): Promise<void> {
    await this.pool.end();
  }

  private rowToGrant(row: Record<string, unknown>): GrantRecord {
    return {
      grantId: String(row.grant_id),
      checkCode: String(row.check_code),
      agentName: String(row.agent_name),
      environmentId: String(row.environment_id),
      mode: row.mode as GrantRecord["mode"],
      providers: JSON.parse(String(row.providers_json)),
      scopes: JSON.parse(String(row.scopes_json)),
      reason: String(row.reason),
      ttlSeconds: Number(row.ttl_seconds),
      maxUsd: Number(row.max_usd),
      status: row.status as GrantRecord["status"],
      riskLevel: row.risk_level as GrantRecord["riskLevel"],
      riskReasons: JSON.parse(String(row.risk_reasons_json)),
      requestHash: String(row.request_hash),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      expiresAt: row.expires_at ? String(row.expires_at) : null,
      approvedAt: row.approved_at ? String(row.approved_at) : null,
      approvedBy: row.approved_by ? String(row.approved_by) : null,
      approvalMethod: (row.approval_method as GrantRecord["approvalMethod"]) ?? null,
      revokedAt: row.revoked_at ? String(row.revoked_at) : null,
      revokeReason: row.revoke_reason ? String(row.revoke_reason) : null,
      spentUsd: Number(row.spent_usd ?? 0),
      requestCount: Number(row.request_count ?? 0),
      metadata: row.metadata_json ? JSON.parse(String(row.metadata_json)) : undefined,
    };
  }

  async createGrant(g: GrantRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO grants (
        grant_id, check_code, agent_name, environment_id, mode, providers_json, scopes_json,
        reason, ttl_seconds, max_usd, status, risk_level, risk_reasons_json, request_hash,
        created_at, updated_at, expires_at, approved_at, approved_by, approval_method,
        revoked_at, revoke_reason, spent_usd, request_count, metadata_json
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)`,
      [
        g.grantId, g.checkCode, g.agentName, g.environmentId, g.mode,
        JSON.stringify(g.providers), JSON.stringify(g.scopes), g.reason, g.ttlSeconds, g.maxUsd,
        g.status, g.riskLevel, JSON.stringify(g.riskReasons), g.requestHash,
        g.createdAt, g.updatedAt, g.expiresAt, g.approvedAt, g.approvedBy, g.approvalMethod,
        g.revokedAt, g.revokeReason, g.spentUsd, g.requestCount,
        g.metadata ? JSON.stringify(g.metadata) : null,
      ],
    );
  }

  async getGrant(grantId: string): Promise<GrantRecord | null> {
    const res = await this.pool.query("SELECT * FROM grants WHERE grant_id = $1", [grantId]);
    return res.rows[0] ? this.rowToGrant(res.rows[0]) : null;
  }

  async getGrantByCheckCode(checkCode: string): Promise<GrantRecord | null> {
    const res = await this.pool.query("SELECT * FROM grants WHERE check_code = $1", [checkCode.toUpperCase()]);
    return res.rows[0] ? this.rowToGrant(res.rows[0]) : null;
  }

  async listGrants(filter?: { status?: string; environmentId?: string; limit?: number }): Promise<GrantRecord[]> {
    const clauses: string[] = [];
    const params: unknown[] = [];
    if (filter?.status) {
      params.push(filter.status);
      clauses.push(`status = $${params.length}`);
    }
    if (filter?.environmentId) {
      params.push(filter.environmentId);
      clauses.push(`environment_id = $${params.length}`);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    params.push(filter?.limit ?? 100);
    const res = await this.pool.query(`SELECT * FROM grants ${where} ORDER BY created_at DESC LIMIT $${params.length}`, params);
    return res.rows.map((r) => this.rowToGrant(r));
  }

  async updateGrant(grantId: string, patch: Partial<GrantRecord>): Promise<GrantRecord | null> {
    const existing = await this.getGrant(grantId);
    if (!existing) return null;
    const merged: GrantRecord = { ...existing, ...patch, updatedAt: new Date().toISOString() };
    await this.pool.query(
      `UPDATE grants SET
        status=$1, expires_at=$2, approved_at=$3, approved_by=$4, approval_method=$5,
        revoked_at=$6, revoke_reason=$7, spent_usd=$8, request_count=$9, updated_at=$10,
        max_usd=$11, ttl_seconds=$12
       WHERE grant_id=$13`,
      [
        merged.status, merged.expiresAt, merged.approvedAt, merged.approvedBy, merged.approvalMethod,
        merged.revokedAt, merged.revokeReason, merged.spentUsd, merged.requestCount, merged.updatedAt,
        merged.maxUsd, merged.ttlSeconds, grantId,
      ],
    );
    return merged;
  }

  async incrementGrantSpend(grantId: string, deltaUsd: number): Promise<{ spentUsd: number; requestCount: number }> {
    const res = await this.pool.query(
      `UPDATE grants SET spent_usd = spent_usd + $1, request_count = request_count + 1, updated_at = $2
       WHERE grant_id = $3 RETURNING spent_usd, request_count`,
      [deltaUsd, new Date().toISOString(), grantId],
    );
    return {
      spentUsd: Number(res.rows[0]?.spent_usd ?? 0),
      requestCount: Number(res.rows[0]?.request_count ?? 0),
    };
  }

  async revokeGrant(grantId: string, reason: string): Promise<void> {
    const now = new Date().toISOString();
    await this.pool.query(
      "UPDATE grants SET status='revoked', revoked_at=$1, revoke_reason=$2, updated_at=$1 WHERE grant_id=$3",
      [now, reason, grantId],
    );
  }

  async revokeEnvironment(environmentId: string, reason: string): Promise<void> {
    const now = new Date().toISOString();
    await this.pool.query(
      `INSERT INTO revoked_environments (environment_id, reason, revoked_at) VALUES ($1,$2,$3)
       ON CONFLICT(environment_id) DO UPDATE SET reason=excluded.reason, revoked_at=excluded.revoked_at`,
      [environmentId, reason, now],
    );
    await this.pool.query(
      "UPDATE grants SET status='revoked', revoked_at=$1, revoke_reason=$2, updated_at=$1 WHERE environment_id=$3 AND status IN ('pending','approved')",
      [now, reason, environmentId],
    );
  }

  async getRevocationSnapshot(): Promise<RevocationSnapshot> {
    const [gRes, eRes] = await Promise.all([
      this.pool.query("SELECT grant_id FROM grants WHERE status = 'revoked'"),
      this.pool.query("SELECT environment_id FROM revoked_environments"),
    ]);
    return {
      revokedGrantIds: new Set(gRes.rows.map((r) => String(r.grant_id))),
      revokedEnvironmentIds: new Set(eRes.rows.map((r) => String(r.environment_id))),
      fetchedAtMs: Date.now(),
    };
  }

  async upsertSecret(s: SecretRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO secrets (
        id, provider_id, label, base_url_override, auth_header_name_override,
        encrypted_value, masked_value, enabled, created_at, updated_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
      ON CONFLICT(provider_id) DO UPDATE SET
        label=excluded.label, base_url_override=excluded.base_url_override,
        auth_header_name_override=excluded.auth_header_name_override,
        encrypted_value=excluded.encrypted_value, masked_value=excluded.masked_value,
        enabled=excluded.enabled, updated_at=excluded.updated_at`,
      [
        s.id, s.providerId.toLowerCase(), s.label, s.baseUrlOverride, s.authHeaderNameOverride,
        s.encryptedValue, s.maskedValue, s.enabled, s.createdAt, s.updatedAt,
      ],
    );
  }

  private rowToSecret(row: Record<string, unknown>): SecretRecord {
    return {
      id: String(row.id),
      providerId: String(row.provider_id),
      label: String(row.label),
      baseUrlOverride: row.base_url_override ? String(row.base_url_override) : null,
      authHeaderNameOverride: row.auth_header_name_override ? String(row.auth_header_name_override) : null,
      encryptedValue: String(row.encrypted_value),
      maskedValue: String(row.masked_value),
      enabled: Boolean(row.enabled),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  async getSecretByProvider(providerId: string): Promise<SecretRecord | null> {
    const res = await this.pool.query("SELECT * FROM secrets WHERE provider_id = $1", [providerId.toLowerCase()]);
    return res.rows[0] ? this.rowToSecret(res.rows[0]) : null;
  }

  async listSecrets(): Promise<SecretRecord[]> {
    const res = await this.pool.query("SELECT * FROM secrets ORDER BY provider_id ASC");
    return res.rows.map((r) => this.rowToSecret(r));
  }

  async deleteSecret(providerId: string): Promise<boolean> {
    const res = await this.pool.query("DELETE FROM secrets WHERE provider_id = $1", [providerId.toLowerCase()]);
    return (res.rowCount ?? 0) > 0;
  }

  async savePasskey(p: PasskeyRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO passkeys (id, credential_id, public_key_b64, counter, transports_json, device_name, owner_name, created_at, last_used_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
      [p.id, p.credentialId, p.publicKeyB64, p.counter, JSON.stringify(p.transports), p.deviceName, p.ownerName, p.createdAt, p.lastUsedAt],
    );
  }

  private rowToPasskey(row: Record<string, unknown>): PasskeyRecord {
    return {
      id: String(row.id),
      credentialId: String(row.credential_id),
      publicKeyB64: String(row.public_key_b64),
      counter: Number(row.counter),
      transports: JSON.parse(String(row.transports_json)),
      deviceName: String(row.device_name),
      ownerName: String(row.owner_name),
      createdAt: String(row.created_at),
      lastUsedAt: row.last_used_at ? String(row.last_used_at) : null,
    };
  }

  async getPasskeyByCredentialId(credentialId: string): Promise<PasskeyRecord | null> {
    const res = await this.pool.query("SELECT * FROM passkeys WHERE credential_id = $1", [credentialId]);
    return res.rows[0] ? this.rowToPasskey(res.rows[0]) : null;
  }

  async listPasskeys(): Promise<PasskeyRecord[]> {
    const res = await this.pool.query("SELECT * FROM passkeys ORDER BY created_at DESC");
    return res.rows.map((r) => this.rowToPasskey(r));
  }

  async updatePasskeyCounter(credentialId: string, counter: number, lastUsedAt: string): Promise<void> {
    await this.pool.query("UPDATE passkeys SET counter=$1, last_used_at=$2 WHERE credential_id=$3", [counter, lastUsedAt, credentialId]);
  }

  async deletePasskey(id: string): Promise<boolean> {
    const res = await this.pool.query("DELETE FROM passkeys WHERE id = $1", [id]);
    return (res.rowCount ?? 0) > 0;
  }

  async upsertOidcPolicy(p: OidcPolicyRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO oidc_policies (
        id, name, issuer, repository_pattern, ref_pattern, environment_pattern,
        allowed_providers_json, allowed_scopes_json, max_ttl_seconds, max_usd,
        require_human_approval, enabled, created_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
      ON CONFLICT(id) DO UPDATE SET
        name=excluded.name, issuer=excluded.issuer, repository_pattern=excluded.repository_pattern,
        ref_pattern=excluded.ref_pattern, environment_pattern=excluded.environment_pattern,
        allowed_providers_json=excluded.allowed_providers_json, allowed_scopes_json=excluded.allowed_scopes_json,
        max_ttl_seconds=excluded.max_ttl_seconds, max_usd=excluded.max_usd,
        require_human_approval=excluded.require_human_approval, enabled=excluded.enabled`,
      [
        p.id, p.name, p.issuer, p.repositoryPattern, p.refPattern, p.environmentPattern,
        JSON.stringify(p.allowedProviders), JSON.stringify(p.allowedScopes),
        p.maxTtlSeconds, p.maxUsd, p.requireHumanApproval, p.enabled, p.createdAt,
      ],
    );
  }

  async listOidcPolicies(): Promise<OidcPolicyRecord[]> {
    const res = await this.pool.query("SELECT * FROM oidc_policies ORDER BY created_at DESC");
    return res.rows.map((row) => ({
      id: String(row.id),
      name: String(row.name),
      issuer: String(row.issuer),
      repositoryPattern: String(row.repository_pattern),
      refPattern: String(row.ref_pattern),
      environmentPattern: row.environment_pattern ? String(row.environment_pattern) : null,
      allowedProviders: JSON.parse(String(row.allowed_providers_json)),
      allowedScopes: JSON.parse(String(row.allowed_scopes_json)),
      maxTtlSeconds: Number(row.max_ttl_seconds),
      maxUsd: Number(row.max_usd),
      requireHumanApproval: Boolean(row.require_human_approval),
      enabled: Boolean(row.enabled),
      createdAt: String(row.created_at),
    }));
  }

  async deleteOidcPolicy(id: string): Promise<boolean> {
    const res = await this.pool.query("DELETE FROM oidc_policies WHERE id = $1", [id]);
    return (res.rowCount ?? 0) > 0;
  }

  private rowToNotificationChannel(row: Record<string, unknown>): NotificationChannelRecord {
    return {
      id: String(row.id),
      name: String(row.name),
      provider: row.provider as NotificationChannelRecord["provider"],
      encryptedWebhookUrl: String(row.encrypted_webhook_url),
      maskedWebhookUrl: String(row.masked_webhook_url),
      encryptedSecret: row.encrypted_secret ? String(row.encrypted_secret) : null,
      hasSecret: Boolean(row.has_secret),
      events: JSON.parse(String(row.events_json)),
      minRiskLevel: row.min_risk_level as NotificationChannelRecord["minRiskLevel"],
      enabled: Boolean(row.enabled),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
    };
  }

  async upsertNotificationChannel(c: NotificationChannelRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO notification_channels (
        id, name, provider, encrypted_webhook_url, masked_webhook_url,
        encrypted_secret, has_secret, events_json, min_risk_level, enabled,
        created_at, updated_at
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
      ON CONFLICT(id) DO UPDATE SET
        name=excluded.name, provider=excluded.provider,
        encrypted_webhook_url=excluded.encrypted_webhook_url,
        masked_webhook_url=excluded.masked_webhook_url,
        encrypted_secret=excluded.encrypted_secret, has_secret=excluded.has_secret,
        events_json=excluded.events_json, min_risk_level=excluded.min_risk_level,
        enabled=excluded.enabled, updated_at=excluded.updated_at`,
      [
        c.id, c.name, c.provider, c.encryptedWebhookUrl, c.maskedWebhookUrl,
        c.encryptedSecret, c.hasSecret, JSON.stringify(c.events),
        c.minRiskLevel, c.enabled, c.createdAt, c.updatedAt,
      ],
    );
  }

  async getNotificationChannel(id: string): Promise<NotificationChannelRecord | null> {
    const res = await this.pool.query("SELECT * FROM notification_channels WHERE id = $1", [id]);
    return res.rows[0] ? this.rowToNotificationChannel(res.rows[0]) : null;
  }

  async listNotificationChannels(): Promise<NotificationChannelRecord[]> {
    const res = await this.pool.query("SELECT * FROM notification_channels ORDER BY created_at DESC");
    return res.rows.map((r) => this.rowToNotificationChannel(r));
  }

  async deleteNotificationChannel(id: string): Promise<boolean> {
    const res = await this.pool.query("DELETE FROM notification_channels WHERE id = $1", [id]);
    return (res.rowCount ?? 0) > 0;
  }

  async appendAuditLog(e: AuditLogRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO audit_logs (
        id, timestamp, event_type, actor, grant_id, environment_id, provider_id,
        status_code, cost_usd, input_tokens, output_tokens, detail_json
      ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
      [
        e.id, e.timestamp, e.eventType, e.actor, e.grantId, e.environmentId, e.providerId,
        e.statusCode, e.costUsd, e.inputTokens, e.outputTokens, JSON.stringify(e.detail),
      ],
    );
  }

  async listAuditLogs(limit = 100): Promise<AuditLogRecord[]> {
    const res = await this.pool.query("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT $1", [limit]);
    return res.rows.map((row) => ({
      id: String(row.id),
      timestamp: String(row.timestamp),
      eventType: String(row.event_type),
      actor: String(row.actor),
      grantId: row.grant_id ? String(row.grant_id) : null,
      environmentId: row.environment_id ? String(row.environment_id) : null,
      providerId: row.provider_id ? String(row.provider_id) : null,
      statusCode: row.status_code !== null && row.status_code !== undefined ? Number(row.status_code) : null,
      costUsd: row.cost_usd !== null && row.cost_usd !== undefined ? Number(row.cost_usd) : null,
      inputTokens: row.input_tokens !== null && row.input_tokens !== undefined ? Number(row.input_tokens) : null,
      outputTokens: row.output_tokens !== null && row.output_tokens !== undefined ? Number(row.output_tokens) : null,
      detail: JSON.parse(String(row.detail_json)),
    }));
  }
}
