import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  assessGrantRisk,
  decryptSecret,
  encryptSecret,
  estimateUsageCostUsd,
  extractTokenUsageFromText,
  generateCheckCode,
  generateEd25519KeyPair,
  hashGrantIntent,
  isProxyRequestAuthorized,
  maskSecret,
  signEd25519Jwt,
  verifyEd25519Jwt,
  type GrantIntent,
  type GrantTokenPayload,
} from "../src/index.js";

describe("@hy-agent-gate/core crypto & policy", () => {
  it("signs and verifies Ed25519 grant JWTs and rejects tampered/expired tokens", () => {
    const kp = generateEd25519KeyPair();
    const now = Math.floor(Date.now() / 1000);
    const payload: GrantTokenPayload = {
      iss: "https://gate.example.com",
      sub: "agent:claude-code:env_1",
      aud: "hy-agent-gate-proxy",
      jti: "gr_1234",
      iat: now,
      exp: now + 3600,
      env_id: "env_1",
      agent_name: "claude-code",
      mode: "sandbox",
      providers: ["openai", "deepseek"],
      scopes: ["llm:infer"],
      max_usd: 5,
      req_hash: "abc",
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer:hy-agent-gate",
    };

    const token = signEd25519Jwt(payload, kp.privateKeyPem, kp.kid);
    assert.ok(token.startsWith("ag_"));

    const ok = verifyEd25519Jwt(token, kp.publicKeyPem, {
      expectedIssuer: "https://gate.example.com",
      expectedAudience: "hy-agent-gate-proxy",
      nowEpochSeconds: now + 10,
    });
    assert.equal(ok.valid, true);
    if (ok.valid) {
      assert.equal(ok.payload.jti, "gr_1234");
    }

    // Tampered payload fails
    const tampered = `${token.slice(0, -4)}AAAA`;
    const badSig = verifyEd25519Jwt(tampered, kp.publicKeyPem);
    assert.equal(badSig.valid, false);

    // Expired fails
    const expired = verifyEd25519Jwt(token, kp.publicKeyPem, {
      nowEpochSeconds: now + 4000,
    });
    assert.equal(expired.valid, false);
    if (!expired.valid) {
      assert.equal(expired.reason, "token_expired");
    }
  });

  it("encrypts and decrypts secrets with AES-256-GCM envelope encryption", () => {
    const masterKey = "super-secret-enterprise-master-key-32bytes";
    const secret = "sk-ant-api03-very-sensitive-key-987654321";
    const envelope = encryptSecret(secret, masterKey);
    assert.ok(envelope.startsWith("v1:"));
    assert.notEqual(envelope, secret);
    assert.equal(decryptSecret(envelope, masterKey), secret);
    assert.throws(() => decryptSecret(envelope, "wrong-master-key-that-does-not-match"));
    assert.equal(maskSecret(secret), "sk-a••••4321");
  });

  it("produces deterministic canonical request hashes independent of array order", () => {
    const base: GrantIntent = {
      grantId: "gr_1",
      agentName: "codex",
      environmentId: "env_a",
      mode: "cloud-first-party",
      providers: ["anthropic", "openai"],
      scopes: ["openai:infer", "anthropic:infer"],
      reason: "Fix checkout bug",
      ttlSeconds: 7200,
      maxUsd: 5,
    };
    const reordered: GrantIntent = {
      ...base,
      providers: ["openai", "anthropic"],
      scopes: ["anthropic:infer", "openai:infer"],
      reason: "  Fix checkout bug  ",
    };
    assert.equal(hashGrantIntent(base).hex, hashGrantIntent(reordered).hex);
    assert.match(generateCheckCode(), /^[A-Z2-9]{3}-[A-Z2-9]{3}$/);
  });

  it("classifies risk levels and enforces read/write provider scopes", () => {
    const low = assessGrantRisk({
      providers: ["deepseek"],
      scopes: ["llm:infer"],
      maxUsd: 3,
      ttlSeconds: 3600,
    });
    assert.equal(low.level, "low");

    const high = assessGrantRisk({
      providers: ["cloudflare"],
      scopes: ["cloudflare:workers:deploy"],
      maxUsd: 1,
      ttlSeconds: 900,
      mode: "ci-oidc",
    });
    assert.equal(high.level, "high");

    assert.equal(
      isProxyRequestAuthorized({
        grantedProviders: ["cloudflare"],
        grantedScopes: ["cloudflare:workers:read"],
        targetProvider: "cloudflare",
        method: "GET",
      }).allowed,
      true,
    );
    assert.equal(
      isProxyRequestAuthorized({
        grantedProviders: ["cloudflare"],
        grantedScopes: ["cloudflare:workers:read"],
        targetProvider: "cloudflare",
        method: "POST",
      }).allowed,
      false,
    );
    assert.equal(
      isProxyRequestAuthorized({
        grantedProviders: ["cloudflare"],
        grantedScopes: ["cloudflare:workers:deploy"],
        targetProvider: "cloudflare",
        method: "PUT",
      }).allowed,
      true,
    );
  });

  it("extracts usage from OpenAI and Anthropic SSE/JSON responses and estimates USD cost", () => {
    const openaiSse = `data: {"choices":[]}\ndata: {"usage":{"prompt_tokens":1000,"completion_tokens":500}}\ndata: [DONE]`;
    const u1 = extractTokenUsageFromText(openaiSse);
    assert.deepEqual(u1, { inputTokens: 1000, outputTokens: 500 });
    assert.ok(estimateUsageCostUsd("openai", u1) > 0);

    const anthropicJson = JSON.stringify({ usage: { input_tokens: 2000, output_tokens: 1000 } });
    const u2 = extractTokenUsageFromText(anthropicJson);
    assert.deepEqual(u2, { inputTokens: 2000, outputTokens: 1000 });
    assert.ok(estimateUsageCostUsd("anthropic", u2) > 0);
  });
});
