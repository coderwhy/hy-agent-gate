import { Hono } from "hono";
import {
  assessGrantRisk,
  generateCheckCode,
  generateId,
  hashGrantIntent,
  type GrantIntent,
  type GrantRecord,
} from "@hy-agent-gate/core";
import type { AppDeps } from "../deps.js";
import {
  buildSdkEnvForGrant,
  clearIssuedTokenFromMemory,
  getIssuedTokenFromMemory,
} from "./grants.js";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const MCP_TOOLS = [
  {
    name: "gate_list_providers",
    description: "List upstream providers currently configured in hy-agent-gate (metadata only; real API keys are never exposed).",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "gate_request_grant",
    description:
      "Request a short-lived, budget-capped grant token from hy-agent-gate. Returns an approvalUrl and checkCode for the human owner to approve on their desktop via Touch ID / Passkey.",
    inputSchema: {
      type: "object",
      required: ["providers", "reason"],
      properties: {
        agentName: { type: "string", description: "Name of this coding agent (e.g. claude-code, codex, openhands)" },
        environmentId: { type: "string", description: "Stable ID of this cloud workspace or sandbox" },
        mode: { type: "string", enum: ["cloud-first-party", "sandbox", "local"] },
        providers: { type: "array", items: { type: "string" }, description: "Provider IDs needed (e.g. ['openai', 'deepseek'])" },
        scopes: { type: "array", items: { type: "string" }, description: "Scopes requested (default ['llm:infer'])" },
        reason: { type: "string", description: "Clear explanation shown to the human approver" },
        ttlSeconds: { type: "number", description: "Grant lifetime in seconds (default 14400)" },
        maxUsd: { type: "number", description: "Hard USD spend ceiling for this grant (default 5)" },
      },
    },
  },
  {
    name: "gate_check_grant",
    description:
      "Check whether a grant has been approved. Once approved, returns the short-lived grant token and ready-to-export SDK environment variables (BASE_URL + API_KEY pointed at hy-agent-gate proxy).",
    inputSchema: {
      type: "object",
      required: ["grantId"],
      properties: {
        grantId: { type: "string", description: "Grant ID returned by gate_request_grant" },
      },
    },
  },
  {
    name: "gate_revoke_grant",
    description: "Immediately revoke a grant token once your coding task completes.",
    inputSchema: {
      type: "object",
      required: ["grantId", "token"],
      properties: {
        grantId: { type: "string" },
        token: { type: "string", description: "The active grant token authorizing self-revocation" },
      },
    },
  },
];

/**
 * Built-in Streamable HTTP MCP Server mounted at /mcp.
 * Compatible with Claude Code, Claude Projects, Codex, Cursor, Gemini CLI, and OpenHands.
 */
export function createMcpRouter(deps: AppDeps): Hono {
  const app = new Hono();

  app.post("/", async (c) => {
    const req = (await c.req.json().catch(() => null)) as JsonRpcRequest | null;
    if (!req || req.jsonrpc !== "2.0" || !req.method) {
      return c.json(
        { jsonrpc: "2.0", id: req?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC request" } },
        400,
      );
    }

    const id = req.id ?? null;

    if (req.method === "initialize") {
      return c.json({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "hy-agent-gate", version: "0.1.0" },
        },
      });
    }

    if (req.method === "notifications/initialized" || req.method === "ping") {
      return c.json({ jsonrpc: "2.0", id, result: {} });
    }

    if (req.method === "tools/list") {
      return c.json({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
    }

    if (req.method === "tools/call") {
      const name = String(req.params?.name ?? "");
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;

      try {
        const toolResult = await executeTool(deps, name, args);
        return c.json({
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(toolResult, null, 2) }],
            structuredContent: toolResult,
          },
        });
      } catch (err) {
        return c.json({
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }],
          },
        });
      }
    }

    return c.json({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${req.method}` },
    });
  });

  return app;
}

async function executeTool(deps: AppDeps, name: string, args: Record<string, unknown>) {
  if (name === "gate_list_providers") {
    const secrets = await deps.vault.listSummaries();
    return {
      gatewayUrl: deps.config.publicUrl,
      configuredProviders: secrets.filter((s) => s.enabled).map((s) => ({
        providerId: s.providerId,
        label: s.label,
        proxyBaseUrl: `${deps.config.publicUrl}/proxy/${s.providerId}`,
      })),
    };
  }

  if (name === "gate_request_grant") {
    const providers = Array.isArray(args.providers)
      ? [...new Set(args.providers.map((p) => String(p).trim().toLowerCase()).filter(Boolean))]
      : [];
    if (providers.length === 0) throw new Error("providers array is required");
    const reason = String(args.reason || "").trim();
    if (!reason) throw new Error("reason is required so the human owner knows why access is requested");

    const agentName = String(args.agentName || "mcp-agent").trim().slice(0, 64);
    const environmentId = String(args.environmentId || generateId("env", 6)).trim().slice(0, 80);
    const mode = (args.mode as GrantRecord["mode"]) || "cloud-first-party";
    const scopes = Array.isArray(args.scopes) && args.scopes.length > 0
      ? args.scopes.map((s) => String(s).trim())
      : ["llm:infer"];
    const ttlSeconds = Math.max(60, Math.min(Number(args.ttlSeconds ?? 4 * 3600), deps.config.maxGrantTtlSeconds));
    const maxUsd = Math.max(0.1, Math.min(Number(args.maxUsd ?? 5), 500));

    const grantId = generateId("gr");
    const checkCode = generateCheckCode();
    const intent: GrantIntent = { grantId, agentName, environmentId, mode, providers, scopes, reason, ttlSeconds, maxUsd };
    const { hex: requestHash } = hashGrantIntent(intent);
    const risk = assessGrantRisk({ providers, scopes, maxUsd, ttlSeconds, mode });
    const now = new Date().toISOString();

    const record: GrantRecord = {
      ...intent,
      checkCode,
      status: "pending",
      riskLevel: risk.level,
      riskReasons: risk.reasons,
      requestHash,
      createdAt: now,
      updatedAt: now,
      expiresAt: null,
      approvedAt: null,
      approvedBy: null,
      approvalMethod: null,
      revokedAt: null,
      revokeReason: null,
      spentUsd: 0,
      requestCount: 0,
    };

    await deps.storage.createGrant(record);
    deps.events.emit("grant.created", {
      grantId,
      checkCode,
      agentName,
      environmentId,
      providers,
      scopes,
      reason,
      riskLevel: risk.level,
      maxUsd,
      ttlSeconds,
    });

    return {
      grantId,
      checkCode,
      status: "pending",
      riskLevel: risk.level,
      approvalUrl: `${deps.config.publicUrl}/?approve=${encodeURIComponent(grantId)}`,
      instruction: `Ask the human owner to open ${deps.config.publicUrl}/?approve=${grantId} (check code: ${checkCode}) and approve with Touch ID / Passkey, then call gate_check_grant.`,
    };
  }

  if (name === "gate_check_grant") {
    const grantId = String(args.grantId || "");
    const grant = await deps.storage.getGrant(grantId);
    if (!grant) throw new Error(`Grant not found: ${grantId}`);
    const token = grant.status === "approved" ? getIssuedTokenFromMemory(grant.grantId) : null;
    return {
      grantId: grant.grantId,
      status: grant.status,
      expiresAt: grant.expiresAt,
      spentUsd: grant.spentUsd,
      maxUsd: grant.maxUsd,
      ...(token ? { token, env: buildSdkEnvForGrant(deps.config.publicUrl, token, grant.providers) } : {}),
    };
  }

  if (name === "gate_revoke_grant") {
    const grantId = String(args.grantId || "");
    const token = String(args.token || "");
    const cached = getIssuedTokenFromMemory(grantId);
    if (!cached || cached !== token) {
      throw new Error("Invalid grant token for self-revocation");
    }
    await deps.storage.revokeGrant(grantId, "Self-revoked via MCP");
    deps.revocation.markGrantRevokedLocally(grantId);
    clearIssuedTokenFromMemory(grantId);
    deps.events.emit("grant.revoked", { grantId, reason: "Self-revoked via MCP", actor: "mcp-agent" });
    return { revoked: true, grantId };
  }

  throw new Error(`Unknown tool: ${name}`);
}
