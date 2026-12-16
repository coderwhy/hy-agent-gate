export type RiskLevel = "low" | "medium" | "high";

export type GrantStatus = "pending" | "approved" | "rejected" | "revoked" | "expired";

export type AuthHeaderMode = "bearer" | "x-api-key" | "google-api-key" | "custom";

export type ProviderCategory = "llm" | "cloud" | "git" | "custom";

export interface ProviderPricing {
  /** USD per 1M input tokens (fallback estimate when model-specific rate is absent) */
  inputPer1M: number;
  /** USD per 1M output tokens */
  outputPer1M: number;
}

export interface ProviderDefinition {
  id: string;
  name: string;
  category: ProviderCategory;
  defaultBaseUrl: string;
  authMode: AuthHeaderMode;
  authHeaderName?: string;
  authPrefix?: string;
  extraHeaders?: Record<string, string>;
  /** True for mainland-China direct endpoints (skip corporate overseas proxy by default) */
  domestic?: boolean;
  pricing?: ProviderPricing;
}

export interface GrantIntent {
  grantId: string;
  agentName: string;
  environmentId: string;
  mode: "cloud-first-party" | "sandbox" | "ci-oidc" | "local";
  providers: string[];
  scopes: string[];
  reason: string;
  ttlSeconds: number;
  maxUsd: number;
}

export interface GrantRecord extends GrantIntent {
  checkCode: string;
  status: GrantStatus;
  riskLevel: RiskLevel;
  riskReasons: string[];
  requestHash: string;
  createdAt: string;
  updatedAt: string;
  expiresAt: string | null;
  approvedAt: string | null;
  approvedBy: string | null;
  approvalMethod: "webauthn" | "admin-pin" | "oidc-auto" | null;
  revokedAt: string | null;
  revokeReason: string | null;
  spentUsd: number;
  requestCount: number;
  /** Optional CI metadata (repo, ref, workflow) */
  metadata?: Record<string, string>;
}

/**
 * WAG (Workload Authorization Grant) / OAuth jwt-bearer aligned JWT claims
 */
export interface GrantTokenPayload {
  iss: string;
  sub: string;
  aud: string;
  jti: string;
  iat: number;
  exp: number;
  env_id: string;
  agent_name: string;
  mode: string;
  providers: string[];
  scopes: string[];
  max_usd: number;
  req_hash: string;
  grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer:hy-agent-gate";
}

export interface SecretRecord {
  id: string;
  providerId: string;
  label: string;
  baseUrlOverride: string | null;
  authHeaderNameOverride: string | null;
  encryptedValue: string;
  maskedValue: string;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface SecretSummary {
  id: string;
  providerId: string;
  label: string;
  baseUrlOverride: string | null;
  authHeaderNameOverride: string | null;
  maskedValue: string;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface PasskeyRecord {
  id: string;
  credentialId: string;
  publicKeyB64: string;
  counter: number;
  transports: string[];
  deviceName: string;
  ownerName: string;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface OidcPolicyRecord {
  id: string;
  name: string;
  issuer: string;
  repositoryPattern: string;
  refPattern: string;
  environmentPattern: string | null;
  allowedProviders: string[];
  allowedScopes: string[];
  maxTtlSeconds: number;
  maxUsd: number;
  requireHumanApproval: boolean;
  enabled: boolean;
  createdAt: string;
}

export interface AuditLogRecord {
  id: string;
  timestamp: string;
  eventType: string;
  actor: string;
  grantId: string | null;
  environmentId: string | null;
  providerId: string | null;
  statusCode: number | null;
  costUsd: number | null;
  inputTokens: number | null;
  outputTokens: number | null;
  detail: Record<string, unknown>;
}

export type NotificationProvider = "feishu" | "wecom" | "dingtalk" | "slack" | "webhook";

export type NotificationEventType =
  | "grant.created"
  | "grant.approved"
  | "grant.rejected"
  | "grant.revoked"
  | "env.revoked"
  | "proxy.budget_exceeded"
  | "test";

export interface NotificationChannelRecord {
  id: string;
  name: string;
  provider: NotificationProvider;
  encryptedWebhookUrl: string;
  maskedWebhookUrl: string;
  encryptedSecret: string | null;
  hasSecret: boolean;
  events: NotificationEventType[];
  minRiskLevel: RiskLevel;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface NotificationChannelSummary {
  id: string;
  name: string;
  provider: NotificationProvider;
  maskedWebhookUrl: string;
  hasSecret: boolean;
  events: NotificationEventType[];
  minRiskLevel: RiskLevel;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

