import { Hono } from "hono";
import { BUILTIN_PROVIDERS, generateId } from "@hy-agent-gate/core";
import type { AppDeps } from "../deps.js";

export function createAdminRoutes(deps: AppDeps): Hono {
  const app = new Hono();

  // Auth status (publicly tells console whether passkeys exist and whether user is signed in)
  app.get("/auth/status", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    const passkeys = await deps.storage.listPasskeys();
    return c.json({
      authenticated: Boolean(auth),
      owner: auth?.owner ?? null,
      method: auth?.method ?? null,
      passkeyCount: passkeys.length,
      allowAdminTokenApproval: deps.config.allowAdminTokenApproval,
      rpId: deps.config.rpId,
      origin: deps.config.origin,
      publicUrl: deps.config.publicUrl,
    });
  });

  // Bootstrap login with ADMIN_BOOTSTRAP_TOKEN -> sets HttpOnly session cookie
  app.post("/auth/login/token", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as { token?: string };
    if (!body.token) return c.json({ error: "token required" }, 400);
    // Validate via fake header check or direct timing-safe check
    const req = new Request(c.req.url, { headers: { authorization: `Bearer ${body.token}` } });
    const fakeCtx = { req: { header: (h: string) => req.headers.get(h) } } as unknown as import("hono").Context;
    const ok = deps.adminAuth.authenticateRequest(fakeCtx);
    if (!ok) return c.json({ error: "invalid_bootstrap_token" }, 401);
    deps.adminAuth.setSessionCookie(c, "owner", "bootstrap");
    return c.json({ authenticated: true, owner: "owner", method: "bootstrap" });
  });

  // WebAuthn Login (no bootstrap token needed once a Passkey is registered!)
  app.post("/auth/webauthn/login/options", async (c) => {
    try {
      return c.json(await deps.webauthn.beginLogin());
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "login_options_failed" }, 400);
    }
  });

  app.post("/auth/webauthn/login/verify", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as { challengeId?: string; response?: unknown };
    if (!body.challengeId || !body.response) return c.json({ error: "challengeId and response required" }, 400);
    try {
      const pk = await deps.webauthn.finishLogin(
        body.challengeId,
        body.response as Parameters<typeof deps.webauthn.finishLogin>[1],
      );
      deps.adminAuth.setSessionCookie(c, pk.ownerName, "passkey");
      return c.json({ authenticated: true, owner: pk.ownerName, deviceName: pk.deviceName, method: "passkey" });
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "login_failed" }, 401);
    }
  });

  app.post("/auth/logout", (c) => {
    deps.adminAuth.clearSessionCookie(c);
    return c.json({ ok: true });
  });

  // WebAuthn Passkey Registration (requires existing admin session or bootstrap token)
  app.get("/passkeys", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const passkeys = await deps.storage.listPasskeys();
    return c.json({
      passkeys: passkeys.map((p) => ({
        id: p.id,
        deviceName: p.deviceName,
        ownerName: p.ownerName,
        createdAt: p.createdAt,
        lastUsedAt: p.lastUsedAt,
      })),
    });
  });

  app.post("/passkeys/register/options", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as { ownerName?: string; deviceName?: string };
    const result = await deps.webauthn.beginRegistration(
      body.ownerName?.trim() || "Owner",
      body.deviceName?.trim() || "Desktop Touch ID",
    );
    return c.json(result);
  });

  app.post("/passkeys/register/verify", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as { challengeId?: string; response?: unknown };
    if (!body.challengeId || !body.response) return c.json({ error: "challengeId and response required" }, 400);
    try {
      const pk = await deps.webauthn.finishRegistration(
        body.challengeId,
        body.response as Parameters<typeof deps.webauthn.finishRegistration>[1],
      );
      await deps.storage.appendAuditLog({
        id: generateId("aud"),
        timestamp: new Date().toISOString(),
        eventType: "passkey.registered",
        actor: auth.owner,
        grantId: null,
        environmentId: null,
        providerId: null,
        statusCode: 201,
        costUsd: null,
        inputTokens: null,
        outputTokens: null,
        detail: { passkeyId: pk.id, deviceName: pk.deviceName },
      });
      return c.json({ passkey: { id: pk.id, deviceName: pk.deviceName, ownerName: pk.ownerName } }, 201);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "register_failed" }, 400);
    }
  });

  app.delete("/passkeys/:id", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const deleted = await deps.storage.deletePasskey(c.req.param("id"));
    return c.json({ deleted });
  });

  // Encrypted Secrets Vault CRUD (NEVER returns plaintext values!)
  app.get("/secrets", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const secrets = await deps.vault.listSummaries();
    return c.json({ secrets, builtinProviders: Object.values(BUILTIN_PROVIDERS) });
  });

  app.post("/secrets", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as {
      providerId?: string;
      rawValue?: string;
      label?: string;
      baseUrlOverride?: string | null;
      authHeaderNameOverride?: string | null;
      enabled?: boolean;
    };
    if (!body.providerId || !body.rawValue) {
      return c.json({ error: "providerId and rawValue are required" }, 400);
    }
    const summary = await deps.vault.setSecret({
      providerId: body.providerId,
      rawValue: body.rawValue,
      label: body.label,
      baseUrlOverride: body.baseUrlOverride,
      authHeaderNameOverride: body.authHeaderNameOverride,
      enabled: body.enabled,
    });
    await deps.storage.appendAuditLog({
      id: generateId("aud"),
      timestamp: new Date().toISOString(),
      eventType: "secret.upserted",
      actor: auth.owner,
      grantId: null,
      environmentId: null,
      providerId: summary.providerId,
      statusCode: 200,
      costUsd: null,
      inputTokens: null,
      outputTokens: null,
      detail: { label: summary.label, maskedValue: summary.maskedValue },
    });
    return c.json({ secret: summary }, 201);
  });

  app.delete("/secrets/:providerId", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const deleted = await deps.vault.deleteSecret(c.req.param("providerId"));
    return c.json({ deleted });
  });

  // Enterprise IM Notification Channels (Feishu / WeCom / DingTalk / Slack / Generic Webhook)
  app.get("/notifications", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const channels = await deps.notifications.listSummaries();
    return c.json({ channels });
  });

  app.post("/notifications", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as {
      id?: string;
      name?: string;
      provider?: "feishu" | "wecom" | "dingtalk" | "slack" | "webhook";
      webhookUrl?: string;
      secret?: string | null;
      events?: Array<"grant.created" | "grant.approved" | "grant.rejected" | "grant.revoked" | "env.revoked" | "proxy.budget_exceeded">;
      minRiskLevel?: "low" | "medium" | "high";
      enabled?: boolean;
    };

    const allowedProviders = new Set(["feishu", "wecom", "dingtalk", "slack", "webhook"]);
    if (!body.name || !body.provider || !allowedProviders.has(body.provider) || !body.webhookUrl) {
      return c.json({ error: "name, valid provider (feishu|wecom|dingtalk|slack|webhook), and webhookUrl are required" }, 400);
    }

    try {
      const channel = await deps.notifications.upsertChannel({
        id: body.id,
        name: body.name,
        provider: body.provider,
        webhookUrl: body.webhookUrl,
        secret: body.secret,
        events: body.events,
        minRiskLevel: body.minRiskLevel,
        enabled: body.enabled,
      });
      await deps.storage.appendAuditLog({
        id: generateId("aud"),
        timestamp: new Date().toISOString(),
        eventType: "notification.channel_saved",
        actor: auth.owner,
        grantId: null,
        environmentId: null,
        providerId: channel.provider,
        statusCode: 201,
        costUsd: null,
        inputTokens: null,
        outputTokens: null,
        detail: { channelId: channel.id, name: channel.name, minRiskLevel: channel.minRiskLevel },
      });
      return c.json({ channel }, 201);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "invalid_channel" }, 400);
    }
  });

  app.post("/notifications/:id/test", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    try {
      const result = await deps.notifications.sendTest(c.req.param("id"));
      return c.json({ result }, result.ok ? 200 : 502);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "test_failed" }, 404);
    }
  });

  app.delete("/notifications/:id", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const deleted = await deps.notifications.deleteChannel(c.req.param("id"));
    return c.json({ deleted });
  });

  // Audit logs & spend overview
  app.get("/audit", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const limit = Math.min(Number(c.req.query("limit") ?? 100), 500);
    const logs = await deps.storage.listAuditLogs(limit);
    const grants = await deps.storage.listGrants({ limit: 200 });
    const totalSpentUsd = Number(grants.reduce((sum, g) => sum + g.spentUsd, 0).toFixed(6));
    const activeGrants = grants.filter((g) => g.status === "approved").length;
    const pendingGrants = grants.filter((g) => g.status === "pending").length;
    return c.json({
      logs,
      stats: { totalSpentUsd, activeGrants, pendingGrants, totalGrants: grants.length },
    });
  });

  // Real-time Server-Sent Events stream for Desktop Console notifications
  app.get("/events", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);

    const encoder = new TextEncoder();
    let unsubscribe: (() => void) | null = null;
    let heartbeat: NodeJS.Timeout | null = null;

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`));
        unsubscribe = deps.events.subscribe((ev) => {
          controller.enqueue(encoder.encode(`event: ${ev.type}\ndata: ${JSON.stringify(ev)}\n\n`));
        });
        heartbeat = setInterval(() => {
          try {
            controller.enqueue(encoder.encode(`: keepalive\n\n`));
          } catch {
            if (heartbeat) clearInterval(heartbeat);
          }
        }, 25_000);
      },
      cancel() {
        if (unsubscribe) unsubscribe();
        if (heartbeat) clearInterval(heartbeat);
      },
    });

    return new Response(stream, {
      headers: {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      },
    });
  });

  return app;
}
