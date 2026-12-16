import { Hono } from "hono";
import {
  assessGrantRisk,
  generateCheckCode,
  generateId,
  hashGrantIntent,
  signEd25519Jwt,
  type GrantIntent,
  type GrantRecord,
  type GrantTokenPayload,
} from "@hy-agent-gate/core";
import type { AppDeps } from "../deps.js";

export function buildSdkEnvForGrant(publicUrl: string, token: string, providers: string[]): Record<string, string> {
  const base = publicUrl.replace(/\/+$/, "");
  const env: Record<string, string> = {
    HY_AGENT_GATE_URL: base,
    HY_AGENT_GATE_TOKEN: token,
  };
  for (const rawP of providers) {
    const p = rawP.toLowerCase();
    if (p === "openai") {
      env.OPENAI_BASE_URL = `${base}/proxy/openai`;
      env.OPENAI_API_KEY = token;
    } else if (p === "anthropic") {
      env.ANTHROPIC_BASE_URL = `${base}/proxy/anthropic`;
      env.ANTHROPIC_API_KEY = token;
      env.ANTHROPIC_AUTH_TOKEN = token;
    } else if (p === "gemini") {
      env.GEMINI_API_BASE = `${base}/proxy/gemini`;
      env.GEMINI_API_KEY = token;
    } else if (p === "deepseek") {
      env.DEEPSEEK_BASE_URL = `${base}/proxy/deepseek`;
      env.DEEPSEEK_API_KEY = token;
    } else if (p === "dashscope") {
      env.DASHSCOPE_BASE_URL = `${base}/proxy/dashscope`;
      env.DASHSCOPE_API_KEY = token;
    } else if (p === "ark") {
      env.ARK_BASE_URL = `${base}/proxy/ark`;
      env.ARK_API_KEY = token;
    } else if (p === "moonshot") {
      env.MOONSHOT_BASE_URL = `${base}/proxy/moonshot`;
      env.MOONSHOT_API_KEY = token;
    } else if (p === "zhipu") {
      env.ZHIPU_BASE_URL = `${base}/proxy/zhipu`;
      env.ZHIPU_API_KEY = token;
    } else if (p === "openrouter") {
      env.OPENROUTER_BASE_URL = `${base}/proxy/openrouter`;
      env.OPENROUTER_API_KEY = token;
    } else if (p === "cloudflare") {
      env.CLOUDFLARE_API_BASE_URL = `${base}/proxy/cloudflare`;
      env.CLOUDFLARE_API_TOKEN = token;
    } else if (p === "github") {
      env.GITHUB_API_URL = `${base}/proxy/github`;
      env.GH_TOKEN = token;
    } else {
      const upper = p.replace(/[^a-z0-9]/gi, "_").toUpperCase();
      env[`${upper}_BASE_URL`] = `${base}/proxy/${p}`;
      env[`${upper}_API_KEY`] = token;
    }
  }
  return env;
}

export function issueSignedGrantToken(deps: AppDeps, grant: GrantRecord): { token: string; expiresAt: string } {
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + grant.ttlSeconds;
  const payload: GrantTokenPayload = {
    iss: deps.config.publicUrl,
    sub: `agent:${grant.agentName}:${grant.environmentId}`,
    aud: "hy-agent-gate-proxy",
    jti: grant.grantId,
    iat: nowSec,
    exp: expSec,
    env_id: grant.environmentId,
    agent_name: grant.agentName,
    mode: grant.mode,
    providers: grant.providers,
    scopes: grant.scopes,
    max_usd: grant.maxUsd,
    req_hash: grant.requestHash,
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer:hy-agent-gate",
  };
  const token = signEd25519Jwt(
    payload,
    deps.config.signingKeyPair.privateKeyPem,
    deps.config.signingKeyPair.kid,
  );
  return { token, expiresAt: new Date(expSec * 1000).toISOString() };
}

// Ephemeral in-memory cache of issued tokens so polling agents can retrieve their token
// for a short window right after approval (never stored plaintext in DB).
const issuedTokenCache = new Map<string, { token: string; expiresAtMs: number }>();

export function storeIssuedTokenInMemory(grantId: string, token: string, ttlSeconds: number): void {
  issuedTokenCache.set(grantId, {
    token,
    expiresAtMs: Date.now() + Math.min(ttlSeconds, 3600) * 1000,
  });
}

export function getIssuedTokenFromMemory(grantId: string): string | null {
  const entry = issuedTokenCache.get(grantId);
  if (!entry) return null;
  if (entry.expiresAtMs <= Date.now()) {
    issuedTokenCache.delete(grantId);
    return null;
  }
  return entry.token;
}

export function clearIssuedTokenFromMemory(grantId: string): void {
  issuedTokenCache.delete(grantId);
}

export function createGrantsRouter(deps: AppDeps): Hono {
  const app = new Hono();

  // 1. Agent requests a new grant (public endpoint — does NOT hand out any secret!)
  app.post("/", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as Partial<{
      agentName: string;
      environmentId: string;
      mode: GrantRecord["mode"];
      providers: string[];
      scopes: string[];
      reason: string;
      ttlSeconds: number;
      maxUsd: number;
      metadata: Record<string, string>;
    }>;

    const agentName = (body.agentName || "coding-agent").trim().slice(0, 64);
    const environmentId = (body.environmentId || generateId("env", 6)).trim().slice(0, 80);
    const mode = body.mode || "sandbox";
    const providers = Array.isArray(body.providers)
      ? [...new Set(body.providers.map((p) => String(p).trim().toLowerCase()).filter(Boolean))]
      : [];
    if (providers.length === 0) {
      return c.json({ error: "At least one provider is required" }, 400);
    }

    const scopes = Array.isArray(body.scopes) && body.scopes.length > 0
      ? [...new Set(body.scopes.map((s) => String(s).trim()).filter(Boolean))]
      : ["llm:infer"];
    const reason = (body.reason || "Cloud coding task").trim().slice(0, 400);
    const ttlSeconds = Math.max(
      60,
      Math.min(Number(body.ttlSeconds ?? 4 * 3600), deps.config.maxGrantTtlSeconds),
    );
    const maxUsd = Math.max(0.1, Math.min(Number(body.maxUsd ?? 5.0), 500));

    const grantId = generateId("gr");
    const checkCode = generateCheckCode();
    const intent: GrantIntent = {
      grantId,
      agentName,
      environmentId,
      mode,
      providers,
      scopes,
      reason,
      ttlSeconds,
      maxUsd,
    };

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
      metadata: body.metadata,
    };

    await deps.storage.createGrant(record);
    await deps.storage.appendAuditLog({
      id: generateId("aud"),
      timestamp: now,
      eventType: "grant.requested",
      actor: `${agentName}@${environmentId}`,
      grantId,
      environmentId,
      providerId: providers.join(","),
      statusCode: 201,
      costUsd: null,
      inputTokens: null,
      outputTokens: null,
      detail: { checkCode, riskLevel: risk.level, scopes, maxUsd, ttlSeconds, reason },
    });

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

    return c.json(
      {
        grantId,
        checkCode,
        status: record.status,
        riskLevel: record.riskLevel,
        riskReasons: record.riskReasons,
        requestHash,
        approvalUrl: `${deps.config.publicUrl}/?approve=${encodeURIComponent(grantId)}`,
        pollUrl: `${deps.config.publicUrl}/v1/grants/${grantId}`,
      },
      201,
    );
  });

  // 2. List grants (admin authenticated)
  app.get("/", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const status = c.req.query("status") || undefined;
    const environmentId = c.req.query("environmentId") || undefined;
    const grants = await deps.storage.listGrants({ status, environmentId, limit: 150 });
    return c.json({ grants });
  });

  // 3. Poll a specific grant (used by agent waiting for approval & by approval page)
  app.get("/:id", async (c) => {
    const id = c.req.param("id");
    const grant = (await deps.storage.getGrant(id)) ?? (await deps.storage.getGrantByCheckCode(id));
    if (!grant) return c.json({ error: "grant_not_found" }, 404);

    // Check expiration
    if (grant.status === "approved" && grant.expiresAt && Date.parse(grant.expiresAt) <= Date.now()) {
      await deps.storage.updateGrant(grant.grantId, { status: "expired" });
      grant.status = "expired";
      clearIssuedTokenFromMemory(grant.grantId);
    }

    const token = grant.status === "approved" ? getIssuedTokenFromMemory(grant.grantId) : null;
    return c.json({
      grant,
      ...(token
        ? {
            token,
            env: buildSdkEnvForGrant(deps.config.publicUrl, token, grant.providers),
          }
        : {}),
    });
  });

  // 4. Begin WebAuthn Touch ID / Passkey approval for a specific pending grant
  app.post("/:id/approve/webauthn/options", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);

    const grant = await deps.storage.getGrant(c.req.param("id"));
    if (!grant) return c.json({ error: "grant_not_found" }, 404);
    if (grant.status !== "pending") {
      return c.json({ error: `grant_not_pending:${grant.status}` }, 409);
    }

    try {
      const challengeData = await deps.webauthn.beginGrantApproval(grant);
      return c.json(challengeData);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "webauthn_error" }, 400);
    }
  });

  // 5. Verify WebAuthn Passkey signature and issue short-lived Ed25519 token
  app.post("/:id/approve/webauthn/verify", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);

    const grant = await deps.storage.getGrant(c.req.param("id"));
    if (!grant) return c.json({ error: "grant_not_found" }, 404);
    if (grant.status !== "pending") {
      return c.json({ error: `grant_not_pending:${grant.status}` }, 409);
    }

    const body = (await c.req.json().catch(() => ({}))) as {
      challengeId?: string;
      response?: unknown;
    };
    if (!body.challengeId || !body.response) {
      return c.json({ error: "challengeId and response are required" }, 400);
    }

    try {
      const passkey = await deps.webauthn.finishGrantApproval(
        grant.grantId,
        body.challengeId,
        body.response as Parameters<typeof deps.webauthn.finishGrantApproval>[2],
      );
      return await finalizeApproval(c, deps, grant, `${passkey.ownerName} (${passkey.deviceName})`, "webauthn");
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "verification_failed" }, 403);
    }
  });

  // 6. Admin-session direct approval (enabled during bootstrap / headless testing; disable via ALLOW_ADMIN_TOKEN_APPROVAL=false in strict prod)
  app.post("/:id/approve", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);

    const passkeys = await deps.storage.listPasskeys();
    if (!deps.config.allowAdminTokenApproval && passkeys.length > 0) {
      return c.json(
        { error: "passkey_required", message: "Strict mode requires WebAuthn Passkey approval" },
        403,
      );
    }

    const grant = await deps.storage.getGrant(c.req.param("id"));
    if (!grant) return c.json({ error: "grant_not_found" }, 404);
    if (grant.status !== "pending") {
      return c.json({ error: `grant_not_pending:${grant.status}` }, 409);
    }

    // Optional owner override of budget/TTL before approving
    const body = (await c.req.json().catch(() => ({}))) as {
      maxUsd?: number;
      ttlSeconds?: number;
    };
    if (typeof body.maxUsd === "number" && body.maxUsd > 0) {
      grant.maxUsd = body.maxUsd;
    }
    if (typeof body.ttlSeconds === "number" && body.ttlSeconds >= 60) {
      grant.ttlSeconds = Math.min(body.ttlSeconds, deps.config.maxGrantTtlSeconds);
    }

    return await finalizeApproval(c, deps, grant, auth.owner, "admin-pin");
  });

  // 7. Reject a pending grant
  app.post("/:id/reject", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);

    const grant = await deps.storage.getGrant(c.req.param("id"));
    if (!grant) return c.json({ error: "grant_not_found" }, 404);
    const body = (await c.req.json().catch(() => ({}))) as { reason?: string };

    const updated = await deps.storage.updateGrant(grant.grantId, {
      status: "rejected",
      revokeReason: body.reason || "Rejected by owner",
    });

    await deps.storage.appendAuditLog({
      id: generateId("aud"),
      timestamp: new Date().toISOString(),
      eventType: "grant.rejected",
      actor: auth.owner,
      grantId: grant.grantId,
      environmentId: grant.environmentId,
      providerId: grant.providers.join(","),
      statusCode: 200,
      costUsd: null,
      inputTokens: null,
      outputTokens: null,
      detail: { reason: body.reason || "Rejected by owner" },
    });

    deps.events.emit("grant.rejected", { grantId: grant.grantId, actor: auth.owner });
    return c.json({ grant: updated });
  });

  // 8. Revoke an active grant immediately (admin OR self-revoke by the grant bearer!)
  app.post("/:id/revoke", async (c) => {
    const grant = await deps.storage.getGrant(c.req.param("id"));
    if (!grant) return c.json({ error: "grant_not_found" }, 404);

    const admin = deps.adminAuth.authenticateRequest(c);
    let actor = admin?.owner ?? "";

    // Also allow the agent holding the grant token to self-revoke on exit
    if (!admin) {
      const authHeader = c.req.header("authorization") || "";
      const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
      if (token && token === getIssuedTokenFromMemory(grant.grantId)) {
        actor = `self:${grant.agentName}`;
      } else {
        return c.json({ error: "unauthorized" }, 401);
      }
    }

    const body = (await c.req.json().catch(() => ({}))) as { reason?: string };
    const reason = body.reason || "Revoked";
    await deps.storage.revokeGrant(grant.grantId, reason);
    deps.revocation.markGrantRevokedLocally(grant.grantId);
    clearIssuedTokenFromMemory(grant.grantId);

    await deps.storage.appendAuditLog({
      id: generateId("aud"),
      timestamp: new Date().toISOString(),
      eventType: "grant.revoked",
      actor,
      grantId: grant.grantId,
      environmentId: grant.environmentId,
      providerId: grant.providers.join(","),
      statusCode: 200,
      costUsd: null,
      inputTokens: null,
      outputTokens: null,
      detail: { reason },
    });

    deps.events.emit("grant.revoked", { grantId: grant.grantId, reason, actor });
    return c.json({ revoked: true, grantId: grant.grantId });
  });

  // 9. Revoke an entire sandbox environment (kills ALL grants tied to env_id immediately)
  app.post("/environments/:envId/revoke", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);

    const envId = c.req.param("envId");
    const body = (await c.req.json().catch(() => ({}))) as { reason?: string };
    const reason = body.reason || "Environment revoked by owner";

    await deps.storage.revokeEnvironment(envId, reason);
    deps.revocation.markEnvironmentRevokedLocally(envId);

    const envGrants = await deps.storage.listGrants({ environmentId: envId });
    for (const g of envGrants) {
      clearIssuedTokenFromMemory(g.grantId);
    }

    await deps.storage.appendAuditLog({
      id: generateId("aud"),
      timestamp: new Date().toISOString(),
      eventType: "environment.revoked",
      actor: auth.owner,
      grantId: null,
      environmentId: envId,
      providerId: null,
      statusCode: 200,
      costUsd: null,
      inputTokens: null,
      outputTokens: null,
      detail: { reason, affectedGrants: envGrants.length },
    });

    deps.events.emit("env.revoked", { environmentId: envId, reason, actor: auth.owner });
    return c.json({ revoked: true, environmentId: envId, affectedGrants: envGrants.length });
  });

  return app;
}

async function finalizeApproval(
  c: import("hono").Context,
  deps: AppDeps,
  grant: GrantRecord,
  approvedBy: string,
  approvalMethod: "webauthn" | "admin-pin" | "oidc-auto",
) {
  const { token, expiresAt } = issueSignedGrantToken(deps, grant);
  const now = new Date().toISOString();
  const updated = await deps.storage.updateGrant(grant.grantId, {
    status: "approved",
    approvedAt: now,
    approvedBy,
    approvalMethod,
    expiresAt,
    maxUsd: grant.maxUsd,
    ttlSeconds: grant.ttlSeconds,
  });

  storeIssuedTokenInMemory(grant.grantId, token, grant.ttlSeconds);

  await deps.storage.appendAuditLog({
    id: generateId("aud"),
    timestamp: now,
    eventType: "grant.approved",
    actor: approvedBy,
    grantId: grant.grantId,
    environmentId: grant.environmentId,
    providerId: grant.providers.join(","),
    statusCode: 200,
    costUsd: null,
    inputTokens: null,
    outputTokens: null,
    detail: { approvalMethod, expiresAt, maxUsd: grant.maxUsd, ttlSeconds: grant.ttlSeconds },
  });

  deps.events.emit("grant.approved", {
    grantId: grant.grantId,
    approvedBy,
    approvalMethod,
    expiresAt,
  });

  return c.json({
    grant: updated,
    token,
    env: buildSdkEnvForGrant(deps.config.publicUrl, token, grant.providers),
  });
}
