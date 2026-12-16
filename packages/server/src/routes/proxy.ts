import { Hono } from "hono";
import { ProxyAgent, fetch as undiciFetch, type Dispatcher } from "undici";
import {
  estimateUsageCostUsd,
  extractTokenUsageFromText,
  generateId,
  isProxyRequestAuthorized,
  verifyEd25519Jwt,
} from "@hy-agent-gate/core";
import type { AppDeps } from "../deps.js";

const STRIPPED_REQUEST_HEADERS = new Set([
  "authorization",
  "x-api-key",
  "x-goog-api-key",
  "x-hy-agent-gate-token",
  "host",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "content-length",
  "cookie",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
]);

const STRIPPED_RESPONSE_HEADERS = new Set([
  "transfer-encoding",
  "connection",
  "keep-alive",
  "content-encoding",
  "content-length",
]);

function extractGrantToken(req: Request, url: URL): string | null {
  const explicit = req.headers.get("x-hy-agent-gate-token");
  if (explicit) return explicit.trim();

  const auth = req.headers.get("authorization");
  if (auth) {
    const match = auth.match(/^Bearer\s+(.+)$/i);
    if (match) return match[1].trim();
  }

  const xApiKey = req.headers.get("x-api-key");
  if (xApiKey) return xApiKey.trim();

  const xGoog = req.headers.get("x-goog-api-key");
  if (xGoog) return xGoog.trim();

  const queryKey = url.searchParams.get("key");
  if (queryKey) return queryKey.trim();

  return null;
}

export function createProxyRouter(deps: AppDeps): Hono {
  const app = new Hono();
  const proxyDispatcher: Dispatcher | undefined = deps.config.httpsProxy
    ? new ProxyAgent(deps.config.httpsProxy)
    : undefined;

  app.all("/:provider/*", async (c) => handleProxy(c, deps, proxyDispatcher));
  app.all("/:provider", async (c) => handleProxy(c, deps, proxyDispatcher));

  return app;
}

async function handleProxy(
  c: import("hono").Context,
  deps: AppDeps,
  proxyDispatcher: Dispatcher | undefined,
) {
  const providerId = (c.req.param("provider") ?? "").toLowerCase();
  if (!providerId) return c.json({ error: "missing_provider" }, 400);
  const incomingUrl = new URL(c.req.url);

  // 1. Extract & verify short-lived Ed25519 grant token offline
  const rawToken = extractGrantToken(c.req.raw, incomingUrl);
  if (!rawToken) {
    return c.json({ error: "missing_grant_token" }, 401);
  }

  const verified = verifyEd25519Jwt(rawToken, deps.config.signingKeyPair.publicKeyPem, {
    expectedIssuer: deps.config.publicUrl,
    expectedAudience: "hy-agent-gate-proxy",
  });
  if (!verified.valid) {
    return c.json({ error: "invalid_grant_token", reason: verified.reason }, 401);
  }
  const claims = verified.payload;

  // 2. Fail-closed revocation check
  const revCheck = deps.revocation.check(claims.jti, claims.env_id);
  if (!revCheck.allowed) {
    const status = revCheck.failClosed ? 503 : 401;
    return c.json({ error: revCheck.reason ?? "revoked" }, status);
  }

  // 3. Authorize provider + HTTP method against granted scopes
  const authz = isProxyRequestAuthorized({
    grantedProviders: claims.providers,
    grantedScopes: claims.scopes,
    targetProvider: providerId,
    method: c.req.method,
  });
  if (!authz.allowed) {
    await deps.storage.appendAuditLog({
      id: generateId("aud"),
      timestamp: new Date().toISOString(),
      eventType: "proxy.denied",
      actor: claims.sub,
      grantId: claims.jti,
      environmentId: claims.env_id,
      providerId,
      statusCode: 403,
      costUsd: 0,
      inputTokens: null,
      outputTokens: null,
      detail: { method: c.req.method, path: incomingUrl.pathname, reason: authz.reason },
    });
    return c.json({ error: "forbidden", reason: authz.reason }, 403);
  }

  // 4. Hard USD budget cutoff check
  const grantRecord = await deps.storage.getGrant(claims.jti);
  if (!grantRecord || grantRecord.status !== "approved") {
    return c.json({ error: "grant_inactive", status: grantRecord?.status ?? "missing" }, 401);
  }
  if (claims.max_usd > 0 && grantRecord.spentUsd >= claims.max_usd) {
    deps.events.emit("proxy.budget_exceeded", {
      grantId: claims.jti,
      environmentId: claims.env_id,
      providerId,
      spentUsd: grantRecord.spentUsd,
      maxUsd: claims.max_usd,
    });
    await deps.storage.appendAuditLog({
      id: generateId("aud"),
      timestamp: new Date().toISOString(),
      eventType: "proxy.budget_exceeded",
      actor: claims.sub,
      grantId: claims.jti,
      environmentId: claims.env_id,
      providerId,
      statusCode: 402,
      costUsd: 0,
      inputTokens: null,
      outputTokens: null,
      detail: { spentUsd: grantRecord.spentUsd, maxUsd: claims.max_usd },
    });
    return c.json(
      {
        error: "budget_exceeded",
        spentUsd: grantRecord.spentUsd,
        maxUsd: claims.max_usd,
      },
      402,
    );
  }

  // 5. Resolve encrypted real upstream secret (never leaves server memory)
  const secret = await deps.vault.resolveForProxy(providerId);
  if (!secret) {
    return c.json({ error: "provider_secret_not_configured", provider: providerId }, 502);
  }

  // 6. Build upstream URL & sanitized headers with real key injected
  const prefix = `/proxy/${providerId}`;
  const subPath = incomingUrl.pathname.startsWith(prefix)
    ? incomingUrl.pathname.slice(prefix.length)
    : "";
  const upstreamUrl = new URL(`${secret.baseUrl}${subPath}`);
  incomingUrl.searchParams.forEach((v, k) => {
    if (k.toLowerCase() !== "key") upstreamUrl.searchParams.append(k, v);
  });

  const outHeaders = new Headers();
  c.req.raw.headers.forEach((value, key) => {
    if (!STRIPPED_REQUEST_HEADERS.has(key.toLowerCase())) {
      outHeaders.set(key, value);
    }
  });

  // Apply provider defaults if client did not already specify them
  for (const [k, v] of Object.entries(secret.extraHeaders)) {
    if (!outHeaders.has(k)) outHeaders.set(k, v);
  }

  // Inject real API credential
  if (secret.authMode === "x-api-key") {
    outHeaders.set(secret.authHeaderName || "x-api-key", secret.apiKey);
  } else if (secret.authMode === "google-api-key") {
    outHeaders.set(secret.authHeaderName || "x-goog-api-key", secret.apiKey);
  } else if (secret.authMode === "custom" && secret.authHeaderName) {
    outHeaders.set(secret.authHeaderName, secret.apiKey);
  } else {
    outHeaders.set("authorization", `Bearer ${secret.apiKey}`);
  }

  // 7. Forward request (with smart corporate HTTPS_PROXY routing for overseas providers)
  const useProxy =
    proxyDispatcher &&
    !secret.domestic &&
    !deps.config.noProxyProviders.has(providerId);

  const hasBody = !["GET", "HEAD"].includes(c.req.method.toUpperCase());
  const bodyBuf = hasBody ? await c.req.arrayBuffer() : undefined;

  let upstreamRes: import("undici").Response;
  try {
    upstreamRes = await undiciFetch(upstreamUrl.toString(), {
      method: c.req.method,
      headers: Object.fromEntries(outHeaders.entries()),
      body: bodyBuf && bodyBuf.byteLength > 0 ? Buffer.from(bodyBuf) : undefined,
      dispatcher: useProxy ? proxyDispatcher : undefined,
    });
  } catch (err) {
    await deps.storage.appendAuditLog({
      id: generateId("aud"),
      timestamp: new Date().toISOString(),
      eventType: "proxy.upstream_error",
      actor: claims.sub,
      grantId: claims.jti,
      environmentId: claims.env_id,
      providerId,
      statusCode: 502,
      costUsd: 0,
      inputTokens: null,
      outputTokens: null,
      detail: { error: err instanceof Error ? err.message : String(err) },
    });
    return c.json({ error: "upstream_unreachable", provider: providerId }, 502);
  }

  // 8. Stream response through immediately while tapping tail buffer for usage/cost accounting
  const resHeaders = new Headers();
  upstreamRes.headers.forEach((value, key) => {
    if (!STRIPPED_RESPONSE_HEADERS.has(key.toLowerCase())) {
      resHeaders.set(key, value);
    }
  });
  resHeaders.set("x-hy-agent-gate-grant", claims.jti);

  const MAX_TAIL_CHARS = 16_384;
  let tailText = "";
  const decoder = new TextDecoder("utf-8", { fatal: false });

  const recordUsage = async () => {
    const usage = extractTokenUsageFromText(tailText);
    const costUsd = upstreamRes.ok ? estimateUsageCostUsd(providerId, usage) : 0;
    try {
      await deps.storage.incrementGrantSpend(claims.jti, costUsd);
      await deps.storage.appendAuditLog({
        id: generateId("aud"),
        timestamp: new Date().toISOString(),
        eventType: "proxy.request",
        actor: claims.sub,
        grantId: claims.jti,
        environmentId: claims.env_id,
        providerId,
        statusCode: upstreamRes.status,
        costUsd,
        inputTokens: usage?.inputTokens ?? null,
        outputTokens: usage?.outputTokens ?? null,
        detail: { method: c.req.method, path: subPath || "/" },
      });
    } catch {
      // Never crash client stream on accounting write errors
    }
  };

  if (!upstreamRes.body) {
    await recordUsage();
    return new Response(null, { status: upstreamRes.status, headers: resHeaders });
  }

  const upstreamWebStream = upstreamRes.body as unknown as ReadableStream<Uint8Array>;
  const tapStream = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      controller.enqueue(chunk);
      const text = decoder.decode(chunk, { stream: true });
      tailText = (tailText + text).slice(-MAX_TAIL_CHARS);
    },
    async flush() {
      tailText = (tailText + decoder.decode()).slice(-MAX_TAIL_CHARS);
      await recordUsage();
    },
  });

  const bodyStream = upstreamWebStream.pipeThrough(tapStream);
  return new Response(bodyStream, {
    status: upstreamRes.status,
    headers: resHeaders,
  });
}
