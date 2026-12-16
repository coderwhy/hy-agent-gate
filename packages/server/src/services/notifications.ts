import { ProxyAgent, fetch as undiciFetch, type Dispatcher } from "undici";
import {
  buildNotificationRequest,
  decryptSecret,
  encryptSecret,
  generateId,
  maskWebhookUrl,
  meetsMinRiskLevel,
  type NotificationCardInput,
  type NotificationChannelRecord,
  type NotificationChannelSummary,
  type NotificationEventType,
  type NotificationProvider,
  type RiskLevel,
} from "@hy-agent-gate/core";
import type { ServerConfig } from "../config.js";
import type { StorageAdapter } from "../storage/index.js";
import type { GateEvent, GateEventBus } from "./events.js";

const DEFAULT_EVENTS: NotificationEventType[] = [
  "grant.created",
  "grant.approved",
  "grant.rejected",
  "grant.revoked",
  "env.revoked",
  "proxy.budget_exceeded",
];

export interface DeliveryResult {
  channelId: string;
  channelName: string;
  provider: NotificationProvider;
  ok: boolean;
  statusCode: number | null;
  error?: string;
}

export class NotificationDispatcher {
  private unsubscribe: (() => void) | null = null;
  private proxyDispatcher: Dispatcher | undefined;

  constructor(
    private config: ServerConfig,
    private storage: StorageAdapter,
    private events: GateEventBus,
  ) {
    this.proxyDispatcher = config.httpsProxy ? new ProxyAgent(config.httpsProxy) : undefined;
  }

  start(): void {
    if (this.unsubscribe) return;
    this.unsubscribe = this.events.subscribe((ev) => {
      void this.handleEvent(ev);
    });
  }

  stop(): void {
    if (this.unsubscribe) {
      this.unsubscribe();
      this.unsubscribe = null;
    }
  }

  async seedFromEnv(env: Record<string, string | undefined> = process.env): Promise<number> {
    const existing = await this.storage.listNotificationChannels();
    const existingProviders = new Set(existing.map((c) => `${c.provider}:${c.name}`));

    const specs: Array<{
      provider: NotificationProvider;
      urlVar: string;
      secretVar?: string;
      name: string;
    }> = [
      { provider: "feishu", urlVar: "SEED_NOTIFY_FEISHU_URL", secretVar: "SEED_NOTIFY_FEISHU_SECRET", name: "Feishu Bot (seeded)" },
      { provider: "wecom", urlVar: "SEED_NOTIFY_WECOM_URL", name: "WeCom Bot (seeded)" },
      { provider: "dingtalk", urlVar: "SEED_NOTIFY_DINGTALK_URL", secretVar: "SEED_NOTIFY_DINGTALK_SECRET", name: "DingTalk Bot (seeded)" },
      { provider: "slack", urlVar: "SEED_NOTIFY_SLACK_URL", name: "Slack Webhook (seeded)" },
      { provider: "webhook", urlVar: "SEED_NOTIFY_WEBHOOK_URL", secretVar: "SEED_NOTIFY_WEBHOOK_SECRET", name: "Custom Webhook (seeded)" },
    ];

    let count = 0;
    for (const spec of specs) {
      const url = env[spec.urlVar]?.trim();
      if (!url) continue;
      if (existingProviders.has(`${spec.provider}:${spec.name}`)) continue;
      const secret = spec.secretVar ? env[spec.secretVar]?.trim() || null : null;
      await this.upsertChannel({
        name: spec.name,
        provider: spec.provider,
        webhookUrl: url,
        secret,
        events: DEFAULT_EVENTS,
        minRiskLevel: "low",
        enabled: true,
      });
      count++;
    }
    return count;
  }

  async upsertChannel(input: {
    id?: string;
    name: string;
    provider: NotificationProvider;
    webhookUrl: string;
    secret?: string | null;
    events?: NotificationEventType[];
    minRiskLevel?: RiskLevel;
    enabled?: boolean;
  }): Promise<NotificationChannelSummary> {
    const now = new Date().toISOString();
    const existing = input.id ? await this.storage.getNotificationChannel(input.id) : null;
    const rawUrl = input.webhookUrl.trim();
    // Basic URL validation
    const parsed = new URL(rawUrl);
    if (!["http:", "https:"].includes(parsed.protocol)) {
      throw new Error("Webhook URL must use http:// or https://");
    }

    const secretTrimmed = input.secret?.trim() || null;
    const encryptedSecret = secretTrimmed
      ? encryptSecret(secretTrimmed, this.config.masterKey)
      : existing?.encryptedSecret ?? null;

    const record: NotificationChannelRecord = {
      id: existing?.id ?? generateId("ntf"),
      name: input.name.trim(),
      provider: input.provider,
      encryptedWebhookUrl: encryptSecret(rawUrl, this.config.masterKey),
      maskedWebhookUrl: maskWebhookUrl(rawUrl),
      encryptedSecret,
      hasSecret: Boolean(encryptedSecret),
      events: input.events?.length ? [...new Set(input.events)] : DEFAULT_EVENTS,
      minRiskLevel: input.minRiskLevel ?? "low",
      enabled: input.enabled ?? true,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };

    await this.storage.upsertNotificationChannel(record);
    return this.toSummary(record);
  }

  async listSummaries(): Promise<NotificationChannelSummary[]> {
    const channels = await this.storage.listNotificationChannels();
    return channels.map((c) => this.toSummary(c));
  }

  async deleteChannel(id: string): Promise<boolean> {
    return this.storage.deleteNotificationChannel(id);
  }

  async sendTest(channelId: string): Promise<DeliveryResult> {
    const channel = await this.storage.getNotificationChannel(channelId);
    if (!channel) {
      throw new Error("Notification channel not found");
    }
    const input: NotificationCardInput = {
      eventType: "test",
      publicUrl: this.config.publicUrl,
      timestamp: new Date().toISOString(),
      agentName: "hy-agent-gate-selftest",
      environmentId: "test-env",
      providers: ["deepseek", "openai"],
      scopes: ["llm:infer"],
      reason: "测试通知卡片连通性与 Touch ID 跳转链接",
      riskLevel: "low",
      ttlSeconds: 3600,
      maxUsd: 5.0,
    };
    return this.deliverToChannel(channel, input);
  }

  async handleEvent(ev: GateEvent): Promise<DeliveryResult[]> {
    const channels = await this.storage.listNotificationChannels();
    const active = channels.filter((c) => c.enabled && c.events.includes(ev.type));
    if (active.length === 0) return [];

    const grantId = typeof ev.data.grantId === "string" ? ev.data.grantId : undefined;
    const grant = grantId ? await this.storage.getGrant(grantId) : null;

    const riskLevel = (ev.data.riskLevel as RiskLevel | undefined) ?? grant?.riskLevel ?? (ev.type === "proxy.budget_exceeded" ? "high" : "low");

    const cardInput: NotificationCardInput = {
      eventType: ev.type,
      publicUrl: this.config.publicUrl,
      timestamp: ev.timestamp,
      grantId,
      checkCode: (ev.data.checkCode as string | undefined) ?? grant?.checkCode,
      agentName: (ev.data.agentName as string | undefined) ?? grant?.agentName,
      environmentId: (ev.data.environmentId as string | undefined) ?? grant?.environmentId,
      mode: (ev.data.mode as string | undefined) ?? grant?.mode,
      providers: (ev.data.providers as string[] | undefined) ?? grant?.providers,
      scopes: (ev.data.scopes as string[] | undefined) ?? grant?.scopes,
      reason: (ev.data.reason as string | undefined) ?? grant?.reason,
      riskLevel,
      riskReasons: (ev.data.riskReasons as string[] | undefined) ?? grant?.riskReasons,
      ttlSeconds: (ev.data.ttlSeconds as number | undefined) ?? grant?.ttlSeconds,
      maxUsd: (ev.data.maxUsd as number | undefined) ?? grant?.maxUsd,
      spentUsd: (ev.data.spentUsd as number | undefined) ?? grant?.spentUsd,
      requestHash: (ev.data.requestHash as string | undefined) ?? grant?.requestHash,
      actor: (ev.data.approvedBy as string | undefined) ?? (ev.data.actor as string | undefined),
      expiresAt: (ev.data.expiresAt as string | undefined) ?? grant?.expiresAt,
    };

    const eligible = active.filter((c) => {
      // Budget exceeded & revocations are always critical enough to deliver if subscribed
      if (ev.type === "proxy.budget_exceeded" || ev.type === "env.revoked") return true;
      return meetsMinRiskLevel(riskLevel, c.minRiskLevel);
    });

    return Promise.all(eligible.map((channel) => this.deliverToChannel(channel, cardInput)));
  }

  private async deliverToChannel(
    channel: NotificationChannelRecord,
    input: NotificationCardInput,
  ): Promise<DeliveryResult> {
    const webhookUrl = decryptSecret(channel.encryptedWebhookUrl, this.config.masterKey);
    const secret = channel.encryptedSecret
      ? decryptSecret(channel.encryptedSecret, this.config.masterKey)
      : null;

    const prepared = buildNotificationRequest(channel.provider, webhookUrl, input, { secret });
    const useProxy = Boolean(this.proxyDispatcher && !prepared.domestic);

    let ok = false;
    let statusCode: number | null = null;
    let errorMsg: string | undefined;

    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 10_000);
      const res = await undiciFetch(prepared.url, {
        method: "POST",
        headers: prepared.headers,
        body: JSON.stringify(prepared.body),
        dispatcher: useProxy ? this.proxyDispatcher : undefined,
        signal: ctrl.signal,
      });
      clearTimeout(timer);

      statusCode = res.status;
      const bodyText = await res.text().catch(() => "");
      ok = res.ok;

      // Domestic IM APIs (Feishu, WeCom, DingTalk) often return HTTP 200 with nonzero JSON errcode/code
      if (ok && bodyText.trim().startsWith("{")) {
        try {
          const parsed = JSON.parse(bodyText) as {
            code?: number;
            msg?: string;
            errcode?: number;
            errmsg?: string;
            StatusCode?: number;
            StatusMessage?: string;
          };
          if (typeof parsed.errcode === "number" && parsed.errcode !== 0) {
            ok = false;
            errorMsg = `errcode=${parsed.errcode}: ${parsed.errmsg || "webhook rejected"}`;
          } else if (typeof parsed.code === "number" && parsed.code !== 0) {
            ok = false;
            errorMsg = `code=${parsed.code}: ${parsed.msg || "webhook rejected"}`;
          } else if (typeof parsed.StatusCode === "number" && parsed.StatusCode !== 0) {
            ok = false;
            errorMsg = `StatusCode=${parsed.StatusCode}: ${parsed.StatusMessage || "webhook rejected"}`;
          }
        } catch {
          // Non-JSON 200 (e.g. Slack returns plain "ok")
        }
      } else if (!ok) {
        errorMsg = `HTTP ${res.status}: ${bodyText.slice(0, 200)}`;
      }
    } catch (err) {
      ok = false;
      errorMsg = err instanceof Error ? err.message : String(err);
    }

    try {
      await this.storage.appendAuditLog({
        id: generateId("aud"),
        timestamp: new Date().toISOString(),
        eventType: ok ? "notification.sent" : "notification.failed",
        actor: `notify:${channel.provider}`,
        grantId: input.grantId ?? null,
        environmentId: input.environmentId ?? null,
        providerId: channel.provider,
        statusCode,
        costUsd: null,
        inputTokens: null,
        outputTokens: null,
        detail: {
          channelId: channel.id,
          channelName: channel.name,
          triggerEvent: input.eventType,
          ...(errorMsg ? { error: errorMsg } : {}),
        },
      });
    } catch {
      // Never throw from audit logging inside async notification path
    }

    return {
      channelId: channel.id,
      channelName: channel.name,
      provider: channel.provider,
      ok,
      statusCode,
      ...(errorMsg ? { error: errorMsg } : {}),
    };
  }

  private toSummary(c: NotificationChannelRecord): NotificationChannelSummary {
    return {
      id: c.id,
      name: c.name,
      provider: c.provider,
      maskedWebhookUrl: c.maskedWebhookUrl,
      hasSecret: c.hasSecret,
      events: c.events,
      minRiskLevel: c.minRiskLevel,
      enabled: c.enabled,
      createdAt: c.createdAt,
      updatedAt: c.updatedAt,
    };
  }
}
