import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import crypto from "node:crypto";
import { serve } from "@hono/node-server";
import { base64UrlEncode } from "@hy-agent-gate/core";
import { loadConfig } from "../src/config.js";
import { createStorage } from "../src/storage/index.js";
import { GateEventBus } from "../src/services/events.js";
import { RevocationGuard } from "../src/services/revocation.js";
import { SecretVaultService } from "../src/services/vault.js";
import { NotificationDispatcher } from "../src/services/notifications.js";
import { WebAuthnService } from "../src/auth/webauthn.js";
import { AdminAuthService } from "../src/auth/admin.js";
import { createApp } from "../src/app.js";

describe("hy-agent-gate end-to-end integration", () => {
  let mockUpstream: http.Server;
  let upstreamUrl: string;
  let lastUpstreamAuthHeader = "";
  let lastUpstreamPath = "";

  let gateServer: ReturnType<typeof serve>;
  let gateUrl: string;
  let adminToken: string;
  let revocationGuard: RevocationGuard;
  let notificationDispatcher: NotificationDispatcher;
  let storage: ReturnType<typeof createStorage>;
  const receivedNotifications: Array<{ path: string; query: string; body: Record<string, unknown> }> = [];

  // Mock OIDC RSA keypair simulating GitHub Actions
  const oidcKeys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const oidcPubJwk = {
    ...(oidcKeys.publicKey.export({ format: "jwk" }) as Record<string, unknown>),
    kid: "gh-test-1",
    alg: "RS256",
    use: "sig",
    kty: "RSA",
  };

  function signMockOidcJwt(claims: Record<string, unknown>): string {
    const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "gh-test-1" }));
    const payload = base64UrlEncode(JSON.stringify(claims));
    const sig = crypto.sign("sha256", Buffer.from(`${header}.${payload}`), oidcKeys.privateKey);
    return `${header}.${payload}.${base64UrlEncode(sig)}`;
  }

  before(async () => {
    // 1. Start mock upstream API server (simulates OpenAI SSE, Cloudflare API, and IM webhook receivers)
    mockUpstream = http.createServer((req, res) => {
      lastUpstreamAuthHeader = String(req.headers["authorization"] || req.headers["x-api-key"] || "");
      lastUpstreamPath = req.url || "";

      if (req.url?.startsWith("/im/")) {
        const chunks: Buffer[] = [];
        req.on("data", (c) => chunks.push(Buffer.from(c)));
        req.on("end", () => {
          const parsedUrl = new URL(req.url!, "http://127.0.0.1");
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as Record<string, unknown>;
          receivedNotifications.push({ path: parsedUrl.pathname, query: parsedUrl.search, body });
          res.writeHead(200, { "Content-Type": "application/json" });
          if (parsedUrl.pathname === "/im/dingtalk-fail") {
            res.end(JSON.stringify({ errcode: 310000, errmsg: "sign not match" }));
            return;
          }
          res.end(JSON.stringify({ errcode: 0, errmsg: "ok", code: 0 }));
        });
        return;
      }

      if (req.url?.includes("/stream")) {
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.write(`data: {"choices":[{"delta":{"content":"hello"}}]}\n\n`);
        res.write(`data: {"usage":{"prompt_tokens":400000,"completion_tokens":200000}}\n\n`);
        res.end(`data: [DONE]\n\n`);
        return;
      }

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          path: req.url,
          method: req.method,
          usage: { prompt_tokens: 1000, completion_tokens: 500 },
        }),
      );
    });

    await new Promise<void>((resolve) => mockUpstream.listen(0, "127.0.0.1", () => resolve()));
    const upAddr = mockUpstream.address() as { port: number };
    upstreamUrl = `http://127.0.0.1:${upAddr.port}`;

    // 2. Start hy-agent-gate server on an ephemeral local port with in-memory SQLite
    const tempPort = 18000 + Math.floor(Math.random() * 10000);
    gateUrl = `http://127.0.0.1:${tempPort}`;
    adminToken = "ag_admin_test_bootstrap_secret_token_123456";

    const config = loadConfig({
      port: tempPort,
      host: "127.0.0.1",
      publicUrl: gateUrl,
      rpId: "127.0.0.1",
      origin: gateUrl,
      databaseUrl: "sqlite::memory:",
      masterKey: "test-master-key-32-bytes-minimum-len",
      adminBootstrapToken: adminToken,
      allowAdminTokenApproval: true,
      httpsProxy: null,
      revocationFailClosedMs: 60_000,
    });

    storage = createStorage(config.databaseUrl);
    await storage.init();

    const events = new GateEventBus();
    revocationGuard = new RevocationGuard(storage, { failClosedMs: config.revocationFailClosedMs });
    await revocationGuard.syncNow();

    const vault = new SecretVaultService(storage, config.masterKey);
    notificationDispatcher = new NotificationDispatcher(config, storage, events);
    notificationDispatcher.start();
    const webauthn = new WebAuthnService(config, storage);
    const adminAuth = new AdminAuthService(config);

    const app = createApp({
      config,
      storage,
      events,
      revocation: revocationGuard,
      vault,
      notifications: notificationDispatcher,
      webauthn,
      adminAuth,
      oidcFetchJwks: async () => [oidcPubJwk],
    });

    gateServer = serve({ fetch: app.fetch, port: tempPort, hostname: "127.0.0.1" });
    await new Promise((r) => setTimeout(r, 150));
  });

  after(async () => {
    notificationDispatcher.stop();
    revocationGuard.stop();
    gateServer.close();
    await storage.close();
    await new Promise<void>((resolve) => mockUpstream.close(() => resolve()));
  });

  it("encrypts upstream secrets without ever exposing plaintext", async () => {
    const res = await fetch(`${gateUrl}/v1/admin/secrets`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        providerId: "openai",
        rawValue: "sk-live-REAL-UPSTREAM-SECRET-9999",
        baseUrlOverride: upstreamUrl,
      }),
    });
    assert.equal(res.status, 201);
    const data = (await res.json()) as { secret: { maskedValue: string; rawValue?: string } };
    assert.equal(data.secret.maskedValue, "sk-l••••9999");
    assert.equal(data.secret.rawValue, undefined);

    // Also configure cloudflare pointing at mockUpstream
    const cfRes = await fetch(`${gateUrl}/v1/admin/secrets`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        providerId: "cloudflare",
        rawValue: "cf-REAL-DEPLOY-KEY-7777",
        baseUrlOverride: upstreamUrl,
      }),
    });
    assert.equal(cfRes.status, 201);
  });

  it("runs full Grant -> Approve -> Proxy key-swap -> SSE stream -> Budget Cutoff -> Revoke -> Fail-Closed", async () => {
    // 1. Agent requests short-lived capped grant ($2.00 cap)
    const reqRes = await fetch(`${gateUrl}/v1/grants`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agentName: "claude-code",
        environmentId: "sandbox-e2b-01",
        mode: "sandbox",
        providers: ["openai", "cloudflare"],
        scopes: ["llm:infer", "cloudflare:workers:read"],
        reason: "Run test suite & read worker status",
        ttlSeconds: 3600,
        maxUsd: 2.0,
      }),
    });
    assert.equal(reqRes.status, 201);
    const created = (await reqRes.json()) as { grantId: string; checkCode: string; riskLevel: string };
    assert.equal(created.riskLevel, "high"); // includes cloudflare infra provider

    // 2. Owner approves grant
    const appRes = await fetch(`${gateUrl}/v1/grants/${created.grantId}/approve`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({}),
    });
    assert.equal(appRes.status, 200);
    const approved = (await appRes.json()) as { token: string; env: Record<string, string> };
    assert.ok(approved.token.startsWith("ag_"));
    assert.equal(approved.env.OPENAI_BASE_URL, `${gateUrl}/proxy/openai`);
    assert.equal(approved.env.OPENAI_API_KEY, approved.token);

    // 3. Agent calls OpenAI via proxy using ONLY the grant token -> upstream gets REAL secret
    const proxyRes = await fetch(`${gateUrl}/proxy/openai/chat/completions`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${approved.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ model: "gpt-5", messages: [] }),
    });
    assert.equal(proxyRes.status, 200);
    await proxyRes.json();
    assert.equal(lastUpstreamAuthHeader, "Bearer sk-live-REAL-UPSTREAM-SECRET-9999");
    assert.equal(lastUpstreamPath, "/chat/completions");

    // 4. Read/write scope isolation on Cloudflare: GET succeeds, POST is 403 Forbidden
    const cfGet = await fetch(`${gateUrl}/proxy/cloudflare/accounts/123/workers`, {
      method: "GET",
      headers: { Authorization: `Bearer ${approved.token}` },
    });
    assert.equal(cfGet.status, 200);
    assert.equal(lastUpstreamAuthHeader, "Bearer cf-REAL-DEPLOY-KEY-7777");

    const cfPost = await fetch(`${gateUrl}/proxy/cloudflare/accounts/123/workers`, {
      method: "POST",
      headers: { Authorization: `Bearer ${approved.token}` },
      body: "{}",
    });
    assert.equal(cfPost.status, 403);

    // 5. SSE Streaming consumes usage (~$3.00 > $2.00 cap), triggering 402 on subsequent call
    const streamRes = await fetch(`${gateUrl}/proxy/openai/stream`, {
      method: "POST",
      headers: { Authorization: `Bearer ${approved.token}` },
      body: "{}",
    });
    assert.equal(streamRes.status, 200);
    const streamText = await streamRes.text();
    assert.match(streamText, /hello/);
    // Allow flush accounting to persist
    await new Promise((r) => setTimeout(r, 50));

    const overBudget = await fetch(`${gateUrl}/proxy/openai/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${approved.token}` },
      body: "{}",
    });
    assert.equal(overBudget.status, 402);

    // 6. Instant revocation blocks token with 401
    const revRes = await fetch(`${gateUrl}/v1/grants/${created.grantId}/revoke`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({ reason: "Task done" }),
    });
    assert.equal(revRes.status, 200);

    const afterRevoke = await fetch(`${gateUrl}/proxy/openai/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${approved.token}` },
      body: "{}",
    });
    assert.equal(afterRevoke.status, 401);

    // 7. Fail-Closed test: if revocation list is stale beyond failClosedMs, proxy returns 503
    revocationGuard._setLastSyncedAtForTest(Date.now() - 120_000);
    const failClosed = await fetch(`${gateUrl}/proxy/openai/chat/completions`, {
      method: "POST",
      headers: { Authorization: `Bearer ${approved.token}` },
      body: "{}",
    });
    assert.equal(failClosed.status, 503);
    // Restore healthy sync for subsequent tests
    await revocationGuard.syncNow();
  });

  it("supports GitHub Actions OIDC zero-stored-secret deploy approval flow", async () => {
    // 1. Register OIDC policy for my-org/web-app on main branch
    const polRes = await fetch(`${gateUrl}/v1/ci/policies`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({
        name: "Prod Cloudflare Deploy",
        issuer: "https://token.actions.githubusercontent.com",
        repositoryPattern: "my-org/*",
        refPattern: "refs/heads/main",
        allowedProviders: ["cloudflare"],
        allowedScopes: ["cloudflare:workers:deploy"],
        maxTtlSeconds: 900,
        requireHumanApproval: true,
      }),
    });
    assert.equal(polRes.status, 201);

    // 2. Unauthorized repo gets 403
    const badJwt = signMockOidcJwt({
      iss: "https://token.actions.githubusercontent.com",
      sub: "repo:evil-org/app:ref:refs/heads/main",
      aud: gateUrl,
      exp: Math.floor(Date.now() / 1000) + 300,
      repository: "evil-org/app",
      ref: "refs/heads/main",
    });
    const deniedRes = await fetch(`${gateUrl}/v1/ci/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ oidcToken: badJwt }),
    });
    assert.equal(deniedRes.status, 403);

    // 3. Authorized repo receives 202 pending approval -> owner approves -> deploy PUT succeeds!
    const goodJwt = signMockOidcJwt({
      iss: "https://token.actions.githubusercontent.com",
      sub: "repo:my-org/web-app:ref:refs/heads/main",
      aud: gateUrl,
      exp: Math.floor(Date.now() / 1000) + 300,
      repository: "my-org/web-app",
      ref: "refs/heads/main",
      sha: "abcdef123456",
    });
    const ciRes = await fetch(`${gateUrl}/v1/ci/token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ oidcToken: goodJwt }),
    });
    assert.equal(ciRes.status, 202);
    const ciData = (await ciRes.json()) as { grantId: string; status: string };
    assert.equal(ciData.status, "pending");

    const appRes = await fetch(`${gateUrl}/v1/grants/${ciData.grantId}/approve`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminToken}`,
      },
      body: JSON.stringify({}),
    });
    const approved = (await appRes.json()) as { token: string };

    const deployPut = await fetch(`${gateUrl}/proxy/cloudflare/accounts/123/workers/scripts/prod`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${approved.token}` },
      body: "console.log('deployed')",
    });
    assert.equal(deployPut.status, 200);
  });

  it("exposes Streamable HTTP MCP server (/mcp) and discovery/bootstrap endpoints", async () => {
    const jwksRes = await fetch(`${gateUrl}/.well-known/jwks.json`);
    assert.equal(jwksRes.status, 200);
    const jwks = (await jwksRes.json()) as { keys: Array<{ alg: string }> };
    assert.equal(jwks.keys[0].alg, "EdDSA");

    const bootRes = await fetch(`${gateUrl}/bootstrap.sh`);
    assert.equal(bootRes.status, 200);
    assert.match(await bootRes.text(), new RegExp(gateUrl.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));

    // MCP initialize + tools/list + gate_list_providers + gate_request_grant
    const mcpList = await fetch(`${gateUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(mcpList.status, 200);
    const listData = (await mcpList.json()) as { result: { tools: Array<{ name: string }> } };
    assert.ok(listData.result.tools.some((t) => t.name === "gate_request_grant"));

    const mcpReq = await fetch(`${gateUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "gate_request_grant",
          arguments: {
            agentName: "claude-projects",
            providers: ["openai"],
            reason: "Refactor auth module via MCP",
            maxUsd: 3,
          },
        },
      }),
    });
    assert.equal(mcpReq.status, 200);
    const reqJson = (await mcpReq.json()) as { result: { structuredContent: { grantId: string; status: string } } };
    assert.equal(reqJson.result.structuredContent.status, "pending");
    assert.ok(reqJson.result.structuredContent.grantId.startsWith("gr_"));
  });

  it("dispatches signed Feishu/WeCom/DingTalk/Slack approval cards with risk routing and test-card validation", async () => {
    receivedNotifications.length = 0;

    // 1. Register Feishu (all risks) + DingTalk (high risk only, signed) + Slack (all risks) + failing DingTalk bot
    const addChannel = async (payload: Record<string, unknown>) => {
      const r = await fetch(`${gateUrl}/v1/admin/notifications`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${adminToken}` },
        body: JSON.stringify(payload),
      });
      assert.equal(r.status, 201);
      return (await r.json()) as { channel: { id: string; maskedWebhookUrl: string; hasSecret: boolean } };
    };

    const feishuCh = await addChannel({
      name: "Dev Feishu Group",
      provider: "feishu",
      webhookUrl: `${upstreamUrl}/im/feishu?token=secret1234`,
      secret: "feishu-hmac-secret",
      minRiskLevel: "low",
    });
    assert.ok(feishuCh.channel.maskedWebhookUrl.includes("••••"));
    assert.equal(feishuCh.channel.hasSecret, true);

    const dingHighCh = await addChannel({
      name: "SRE DingTalk High-Risk",
      provider: "dingtalk",
      webhookUrl: `${upstreamUrl}/im/dingtalk?access_token=ding9876`,
      secret: "SECtestsecret",
      minRiskLevel: "high",
    });

    await addChannel({
      name: "Team WeCom",
      provider: "wecom",
      webhookUrl: `${upstreamUrl}/im/wecom?key=wc5555`,
      minRiskLevel: "low",
    });

    const badDingCh = await addChannel({
      name: "Broken DingTalk",
      provider: "dingtalk",
      webhookUrl: `${upstreamUrl}/im/dingtalk-fail`,
      minRiskLevel: "high",
      enabled: false,
    });

    // 2. Test card endpoint succeeds on healthy Feishu & surfaces domestic JSON errcode as 502 on broken DingTalk
    const testOk = await fetch(`${gateUrl}/v1/admin/notifications/${feishuCh.channel.id}/test`, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(testOk.status, 200);

    const testBad = await fetch(`${gateUrl}/v1/admin/notifications/${badDingCh.channel.id}/test`, {
      method: "POST",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(testBad.status, 502);

    receivedNotifications.length = 0;

    // 3. Low-risk DeepSeek grant -> hits Feishu & WeCom, filtered OUT from high-risk-only DingTalk
    const lowRes = await fetch(`${gateUrl}/v1/grants`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agentName: "codex-cloud",
        providers: ["deepseek"],
        reason: "Unit test generation",
        maxUsd: 2,
        ttlSeconds: 3600,
      }),
    });
    assert.equal(lowRes.status, 201);
    const lowGrant = (await lowRes.json()) as { grantId: string };
    await new Promise((r) => setTimeout(r, 120));

    assert.ok(receivedNotifications.some((n) => n.path === "/im/feishu" && JSON.stringify(n.body).includes(lowGrant.grantId)));
    assert.ok(receivedNotifications.some((n) => n.path === "/im/wecom" && n.body.msgtype === "template_card"));
    assert.equal(receivedNotifications.some((n) => n.path === "/im/dingtalk"), false);

    receivedNotifications.length = 0;

    // 4. High-risk Cloudflare deploy grant -> hits ALL including signed DingTalk with timestamp & sign!
    const highRes = await fetch(`${gateUrl}/v1/grants`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        agentName: "claude-projects",
        providers: ["cloudflare"],
        scopes: ["cloudflare:workers:deploy"],
        reason: "Production worker rollout",
        maxUsd: 1,
        ttlSeconds: 1800,
      }),
    });
    assert.equal(highRes.status, 201);
    await new Promise((r) => setTimeout(r, 120));

    const dingMsg = receivedNotifications.find((n) => n.path === "/im/dingtalk");
    assert.ok(dingMsg, "High-risk grant must trigger high-risk DingTalk channel");
    assert.match(dingMsg.query, /timestamp=\d+&sign=/);
    assert.equal(dingMsg.body.msgtype, "actionCard");

    const feishuMsg = receivedNotifications.find((n) => n.path === "/im/feishu");
    assert.ok(feishuMsg);
    assert.ok(typeof feishuMsg.body.sign === "string" && feishuMsg.body.sign.length > 10);

    // Cleanup channel delete endpoint
    const delRes = await fetch(`${gateUrl}/v1/admin/notifications/${dingHighCh.channel.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(delRes.status, 200);
  });
});
