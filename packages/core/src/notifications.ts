import crypto from "node:crypto";
import type { NotificationEventType, NotificationProvider, RiskLevel } from "./types.js";

export interface NotificationCardInput {
  eventType: NotificationEventType;
  publicUrl: string;
  timestamp: string;
  grantId?: string;
  checkCode?: string;
  agentName?: string;
  environmentId?: string;
  mode?: string;
  providers?: string[];
  scopes?: string[];
  reason?: string;
  riskLevel?: RiskLevel;
  riskReasons?: string[];
  ttlSeconds?: number;
  maxUsd?: number;
  spentUsd?: number;
  requestHash?: string;
  actor?: string;
  expiresAt?: string | null;
}

export interface PreparedWebhookRequest {
  url: string;
  headers: Record<string, string>;
  body: Record<string, unknown>;
  /** Domestic CN IM endpoints bypass overseas corporate HTTPS_PROXY */
  domestic: boolean;
}

const RISK_RANK: Record<RiskLevel, number> = { low: 0, medium: 1, high: 2 };

export function meetsMinRiskLevel(eventRisk: RiskLevel | undefined, minRisk: RiskLevel): boolean {
  const actual = eventRisk ?? "low";
  return RISK_RANK[actual] >= RISK_RANK[minRisk];
}

export function maskWebhookUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl.trim());
    const pathTail = u.pathname.length > 6 ? u.pathname.slice(-4) : "";
    const queryTail = u.search.length > 6 ? u.search.slice(-4) : "";
    const tail = queryTail || pathTail || "••••";
    return `${u.protocol}//${u.host}/••••${tail}`;
  } catch {
    if (rawUrl.length <= 12) return "••••••••";
    return `${rawUrl.slice(0, 8)}••••${rawUrl.slice(-4)}`;
  }
}

/**
 * Feishu / Lark custom bot HMAC-SHA256 signature.
 * Spec: HMAC-SHA256(key = `${timestampSec}\n${secret}`, data = "") -> base64
 */
export function signFeishuWebhook(timestampSec: string, secret: string): string {
  const stringToSign = `${timestampSec}\n${secret}`;
  return crypto.createHmac("sha256", stringToSign).update("").digest("base64");
}

/**
 * DingTalk custom bot HMAC-SHA256 signature.
 * Spec: HMAC-SHA256(key = secret, data = `${timestampMs}\n${secret}`) -> base64 -> urlencoded
 */
export function signDingTalkWebhook(timestampMs: string, secret: string): string {
  const stringToSign = `${timestampMs}\n${secret}`;
  return crypto.createHmac("sha256", secret).update(stringToSign).digest("base64");
}

/**
 * Generic webhook HMAC-SHA256 signature over `${timestamp}.${rawBody}`
 */
export function signGenericWebhook(timestamp: string, rawBody: string, secret: string): string {
  return crypto.createHmac("sha256", secret).update(`${timestamp}.${rawBody}`).digest("hex");
}

function formatRiskZh(risk?: RiskLevel): { label: string; emoji: string; feishuColor: string; slackHex: string; wecomColor: number } {
  if (risk === "high") {
    return { label: "高风险 HIGH", emoji: "🔴", feishuColor: "red", slackHex: "#ef4444", wecomColor: 3 };
  }
  if (risk === "medium") {
    return { label: "中风险 MEDIUM", emoji: "🟡", feishuColor: "orange", slackHex: "#eab308", wecomColor: 2 };
  }
  return { label: "低风险 LOW", emoji: "🟢", feishuColor: "green", slackHex: "#22c55e", wecomColor: 1 };
}

function buildTitleAndAction(input: NotificationCardInput): {
  title: string;
  subtitle: string;
  actionUrl: string;
  actionLabel: string;
  isApproval: boolean;
} {
  const base = input.publicUrl.replace(/\/+$/, "");
  const riskInfo = formatRiskZh(input.riskLevel);

  if (input.eventType === "grant.created") {
    const approvalUrl = `${base}/?approve=${encodeURIComponent(input.grantId || "")}`;
    return {
      title: `${riskInfo.emoji} [${riskInfo.label}] hy-agent-gate 审批请求 · ${input.checkCode || ""}`,
      subtitle: `${input.agentName || "coding-agent"} (${input.mode || "sandbox"}) 申请云端临时权限`,
      actionUrl: approvalUrl,
      actionLabel: "🔑 前往桌面端 Touch ID / Passkey 签批",
      isApproval: true,
    };
  }
  if (input.eventType === "grant.approved") {
    return {
      title: `✅ hy-agent-gate 已批准授权 · ${input.grantId || ""}`,
      subtitle: `审批人：${input.actor || "Owner"}`,
      actionUrl: base,
      actionLabel: "打开桌面控制台查看",
      isApproval: false,
    };
  }
  if (input.eventType === "grant.rejected") {
    return {
      title: `⛔ hy-agent-gate 已拒绝请求 · ${input.grantId || ""}`,
      subtitle: `操作人：${input.actor || "Owner"}`,
      actionUrl: base,
      actionLabel: "打开桌面控制台查看",
      isApproval: false,
    };
  }
  if (input.eventType === "grant.revoked" || input.eventType === "env.revoked") {
    return {
      title: `🛑 hy-agent-gate 已立即吊销 · ${input.grantId || input.environmentId || ""}`,
      subtitle: `操作人：${input.actor || "Owner"} · ${input.reason || "Revoked"}`,
      actionUrl: base,
      actionLabel: "查看审计日志",
      isApproval: false,
    };
  }
  if (input.eventType === "proxy.budget_exceeded") {
    return {
      title: `💸 hy-agent-gate 预算熔断告警 (402) · ${input.grantId || ""}`,
      subtitle: `已消费 $${(input.spentUsd ?? 0).toFixed(4)} / 上限 $${(input.maxUsd ?? 0).toFixed(2)}`,
      actionUrl: base,
      actionLabel: "前往控制台处理",
      isApproval: false,
    };
  }
  return {
    title: `🔔 hy-agent-gate 通知渠道连通测试`,
    subtitle: `您的审批卡片通知已就绪，云端 Agent 发起权限申请时将即时推送至此群`,
    actionUrl: base,
    actionLabel: "打开 hy-agent-gate 桌面控制台",
    isApproval: false,
  };
}

export function buildNotificationRequest(
  provider: NotificationProvider,
  webhookUrl: string,
  input: NotificationCardInput,
  options?: { secret?: string | null; nowMs?: number },
): PreparedWebhookRequest {
  const nowMs = options?.nowMs ?? Date.now();
  const secret = options?.secret?.trim() || null;
  const riskInfo = formatRiskZh(input.riskLevel);
  const meta = buildTitleAndAction(input);

  const providersText = input.providers?.length ? input.providers.join(", ") : "—";
  const scopesText = input.scopes?.length ? input.scopes.join(", ") : "—";
  const ttlMin = input.ttlSeconds ? `${Math.round(input.ttlSeconds / 60)} 分钟` : "—";
  const capText = input.maxUsd !== undefined ? `$${input.maxUsd.toFixed(2)}` : "—";
  const hashShort = input.requestHash ? `${input.requestHash.slice(0, 16)}…` : "—";

  // 1. Feishu / Lark Interactive Card
  if (provider === "feishu") {
    const elements: unknown[] = [
      {
        tag: "markdown",
        content: [
          `**${meta.subtitle}**`,
          input.reason ? `> **申请理由**：${input.reason}` : null,
          input.providers?.length ? `- **Provider**：\`${providersText}\`` : null,
          input.scopes?.length ? `- **权限 Scope**：\`${scopesText}\`` : null,
          input.environmentId ? `- **环境 ID**：\`${input.environmentId}\`` : null,
          input.maxUsd !== undefined ? `- **预算上限 / 有效期**：\`${capText}\` · \`${ttlMin}\`` : null,
          input.checkCode ? `- **核验码**：\`${input.checkCode}\` · **SHA-256**：\`${hashShort}\`` : null,
          input.riskReasons?.length ? `- **风险提示**：${input.riskReasons.join("；")}` : null,
        ]
          .filter(Boolean)
          .join("\n"),
      },
      {
        tag: "action",
        actions: [
          {
            tag: "button",
            text: { tag: "plain_text", content: meta.actionLabel },
            type: meta.isApproval ? "primary" : "default",
            url: meta.actionUrl,
          },
        ],
      },
    ];

    const body: Record<string, unknown> = {
      msg_type: "interactive",
      card: {
        config: { wide_screen_mode: true },
        header: {
          template: meta.isApproval ? riskInfo.feishuColor : "blue",
          title: { tag: "plain_text", content: meta.title },
        },
        elements,
      },
    };

    if (secret) {
      const tsSec = String(Math.floor(nowMs / 1000));
      body.timestamp = tsSec;
      body.sign = signFeishuWebhook(tsSec, secret);
    }

    return {
      url: webhookUrl,
      headers: { "Content-Type": "application/json" },
      body,
      domestic: true,
    };
  }

  // 2. WeCom (企业微信) template_card text_notice
  if (provider === "wecom") {
    const horizontalList: Array<{ keyname: string; value: string }> = [];
    if (input.checkCode) horizontalList.push({ keyname: "核验码", value: input.checkCode });
    if (input.providers?.length) horizontalList.push({ keyname: "Provider", value: providersText });
    if (input.scopes?.length) horizontalList.push({ keyname: "权限", value: scopesText });
    if (input.environmentId) horizontalList.push({ keyname: "环境", value: input.environmentId });
    if (input.riskLevel) horizontalList.push({ keyname: "风险等级", value: riskInfo.label });

    const body: Record<string, unknown> = {
      msgtype: "template_card",
      template_card: {
        card_type: "text_notice",
        source: {
          desc: "hy-agent-gate 零信任网关",
          desc_color: meta.isApproval ? riskInfo.wecomColor : 0,
        },
        main_title: {
          title: meta.title,
          desc: meta.subtitle,
        },
        ...(input.maxUsd !== undefined
          ? {
              emphasis_content: {
                title: capText,
                desc: `预算上限 · 有效期 ${ttlMin}`,
              },
            }
          : {}),
        sub_title_text: input.reason || meta.subtitle,
        horizontal_content_list: horizontalList.slice(0, 6),
        jump_list: [
          {
            type: 1,
            url: meta.actionUrl,
            title: meta.actionLabel,
          },
        ],
        card_action: {
          type: 1,
          url: meta.actionUrl,
        },
      },
    };

    return {
      url: webhookUrl,
      headers: { "Content-Type": "application/json" },
      body,
      domestic: true,
    };
  }

  // 3. DingTalk (钉钉) ActionCard + optional HMAC-SHA256 query signature
  if (provider === "dingtalk") {
    let targetUrl = webhookUrl;
    if (secret) {
      const tsMs = String(nowMs);
      const sig = encodeURIComponent(signDingTalkWebhook(tsMs, secret));
      const sep = webhookUrl.includes("?") ? "&" : "?";
      targetUrl = `${webhookUrl}${sep}timestamp=${tsMs}&sign=${sig}`;
    }

    const mdLines = [
      `### ${meta.title}`,
      "",
      `**${meta.subtitle}**`,
      "",
      input.reason ? `> **申请理由**：${input.reason}\n` : null,
      input.checkCode ? `- **核验码**：\`${input.checkCode}\`` : null,
      input.providers?.length ? `- **Provider**：\`${providersText}\`` : null,
      input.scopes?.length ? `- **权限 Scope**：\`${scopesText}\`` : null,
      input.environmentId ? `- **环境 ID**：\`${input.environmentId}\`` : null,
      input.maxUsd !== undefined ? `- **预算上限 / 有效期**：\`${capText}\` · \`${ttlMin}\`` : null,
      input.requestHash ? `- **请求摘要**：\`${hashShort}\`` : null,
      input.riskReasons?.length ? `- **风险提示**：${input.riskReasons.join("；")}` : null,
    ].filter((l) => l !== null);

    return {
      url: targetUrl,
      headers: { "Content-Type": "application/json" },
      body: {
        msgtype: "actionCard",
        actionCard: {
          title: meta.title,
          text: mdLines.join("\n"),
          btnOrientation: "0",
          singleTitle: meta.actionLabel,
          singleURL: meta.actionUrl,
        },
      },
      domestic: true,
    };
  }

  // 4. Slack Block Kit Interactive Card
  if (provider === "slack") {
    const fields: Array<{ type: "mrkdwn"; text: string }> = [];
    if (input.agentName) fields.push({ type: "mrkdwn", text: `*Agent:*\n\`${input.agentName}\` (${input.mode || "sandbox"})` });
    if (input.checkCode) fields.push({ type: "mrkdwn", text: `*Check Code:*\n\`${input.checkCode}\`` });
    if (input.providers?.length) fields.push({ type: "mrkdwn", text: `*Providers:*\n\`${providersText}\`` });
    if (input.scopes?.length) fields.push({ type: "mrkdwn", text: `*Scopes:*\n\`${scopesText}\`` });
    if (input.maxUsd !== undefined) fields.push({ type: "mrkdwn", text: `*Budget / TTL:*\n\`${capText}\` · ${ttlMin}` });
    if (input.environmentId) fields.push({ type: "mrkdwn", text: `*Environment:*\n\`${input.environmentId}\`` });

    const blocks: unknown[] = [
      {
        type: "header",
        text: { type: "plain_text", text: meta.title.slice(0, 150) },
      },
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: input.reason ? `*Reason:* ${input.reason}` : meta.subtitle,
        },
      },
    ];
    if (fields.length > 0) {
      blocks.push({ type: "section", fields: fields.slice(0, 10) });
    }
    if (input.requestHash) {
      blocks.push({
        type: "context",
        elements: [{ type: "mrkdwn", text: `Intent SHA-256: \`${hashShort}\`` }],
      });
    }
    blocks.push({
      type: "actions",
      elements: [
        {
          type: "button",
          text: { type: "plain_text", text: meta.isApproval ? "Approve with Touch ID / Passkey" : "Open Console" },
          style: meta.isApproval ? "primary" : undefined,
          url: meta.actionUrl,
        },
      ],
    });

    return {
      url: webhookUrl,
      headers: { "Content-Type": "application/json" },
      body: {
        text: `${meta.title} — ${meta.actionUrl}`,
        attachments: [
          {
            color: meta.isApproval ? riskInfo.slackHex : "#38bdf8",
            blocks,
          },
        ],
      },
      domestic: false,
    };
  }

  // 5. Generic Webhook (signed JSON for custom enterprise OA / internal IM)
  const payload: Record<string, unknown> = {
    service: "hy-agent-gate",
    event: input.eventType,
    timestamp: input.timestamp,
    actionUrl: meta.actionUrl,
    data: input,
  };
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Hy-Agent-Gate-Event": input.eventType,
    "X-Hy-Agent-Gate-Timestamp": String(nowMs),
  };
  if (secret) {
    const raw = JSON.stringify(payload);
    headers["X-Hy-Agent-Gate-Signature"] = `sha256=${signGenericWebhook(String(nowMs), raw, secret)}`;
  }
  return {
    url: webhookUrl,
    headers,
    body: payload,
    domestic: false,
  };
}
