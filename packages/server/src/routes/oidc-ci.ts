import { Hono } from "hono";
import {
  assessGrantRisk,
  generateCheckCode,
  generateId,
  hashGrantIntent,
  type GrantIntent,
  type GrantRecord,
  type OidcPolicyRecord,
} from "@hy-agent-gate/core";
import { findMatchingOidcPolicy, verifyOidcToken } from "../auth/oidc.js";
import type { AppDeps } from "../deps.js";
import {
  buildSdkEnvForGrant,
  issueSignedGrantToken,
  storeIssuedTokenInMemory,
} from "./grants.js";

export function createOidcCiRouter(deps: AppDeps): Hono {
  const app = new Hono();

  // Admin: manage OIDC policies
  app.get("/policies", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const policies = await deps.storage.listOidcPolicies();
    return c.json({ policies });
  });

  app.post("/policies", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const body = (await c.req.json().catch(() => ({}))) as Partial<OidcPolicyRecord>;
    if (!body.name || !body.repositoryPattern || !Array.isArray(body.allowedProviders) || body.allowedProviders.length === 0) {
      return c.json({ error: "name, repositoryPattern, and allowedProviders are required" }, 400);
    }
    const policy: OidcPolicyRecord = {
      id: body.id || generateId("oidc"),
      name: body.name.trim(),
      issuer: (body.issuer || "https://token.actions.githubusercontent.com").trim(),
      repositoryPattern: body.repositoryPattern.trim(),
      refPattern: (body.refPattern || "refs/heads/main").trim(),
      environmentPattern: body.environmentPattern?.trim() || null,
      allowedProviders: body.allowedProviders.map((p) => p.toLowerCase()),
      allowedScopes: body.allowedScopes?.length ? body.allowedScopes : ["cloudflare:workers:deploy"],
      maxTtlSeconds: Math.min(Number(body.maxTtlSeconds ?? 1800), 3600),
      maxUsd: Number(body.maxUsd ?? 2),
      requireHumanApproval: body.requireHumanApproval ?? true,
      enabled: body.enabled ?? true,
      createdAt: new Date().toISOString(),
    };
    await deps.storage.upsertOidcPolicy(policy);
    return c.json({ policy }, 201);
  });

  app.delete("/policies/:id", async (c) => {
    const auth = deps.adminAuth.authenticateRequest(c);
    if (!auth) return c.json({ error: "unauthorized" }, 401);
    const ok = await deps.storage.deleteOidcPolicy(c.req.param("id"));
    return c.json({ deleted: ok });
  });

  // CI workflow exchanges its GitHub/GitLab OIDC JWT for a short-lived deploy grant
  app.post("/token", async (c) => {
    const body = (await c.req.json().catch(() => ({}))) as {
      oidcToken?: string;
      providers?: string[];
      scopes?: string[];
      reason?: string;
      ttlSeconds?: number;
    };

    const headerAuth = c.req.header("authorization") || "";
    const oidcToken = body.oidcToken || (headerAuth.startsWith("Bearer ") ? headerAuth.slice(7).trim() : "");
    if (!oidcToken) {
      return c.json({ error: "missing_oidc_token" }, 401);
    }

    let claims;
    try {
      claims = await verifyOidcToken(oidcToken, deps.config.publicUrl, {
        fetchJwks: deps.oidcFetchJwks,
      });
    } catch (err) {
      return c.json({ error: "invalid_oidc_token", detail: err instanceof Error ? err.message : String(err) }, 401);
    }

    const policies = await deps.storage.listOidcPolicies();
    const policy = findMatchingOidcPolicy(claims, policies);
    if (!policy) {
      return c.json(
        {
          error: "no_matching_oidc_policy",
          repository: claims.repository || claims.project_path,
          ref: claims.ref || claims.ref_path,
        },
        403,
      );
    }

    const requestedProviders = (body.providers?.length ? body.providers : policy.allowedProviders).map((p) =>
      p.toLowerCase(),
    );
    const invalidProviders = requestedProviders.filter((p) => !policy.allowedProviders.includes(p));
    if (invalidProviders.length > 0) {
      return c.json({ error: "providers_not_permitted_by_policy", invalidProviders }, 403);
    }

    const requestedScopes = body.scopes?.length ? body.scopes : policy.allowedScopes;
    const ttlSeconds = Math.min(Number(body.ttlSeconds ?? policy.maxTtlSeconds), policy.maxTtlSeconds);
    const repo = claims.repository || claims.project_path || "unknown-repo";
    const ref = claims.ref || claims.ref_path || "unknown-ref";
    const sha = (claims.sha || "").slice(0, 8);
    const grantId = generateId("gr");
    const checkCode = generateCheckCode();

    const intent: GrantIntent = {
      grantId,
      agentName: `ci:${repo}`,
      environmentId: `ci:${repo}:${sha || "head"}`,
      mode: "ci-oidc",
      providers: requestedProviders,
      scopes: requestedScopes,
      reason: body.reason || `Deploy ${repo} (${ref} ${sha}) via OIDC policy "${policy.name}"`,
      ttlSeconds,
      maxUsd: policy.maxUsd,
    };

    const { hex: requestHash } = hashGrantIntent(intent);
    const risk = assessGrantRisk({
      providers: requestedProviders,
      scopes: requestedScopes,
      maxUsd: policy.maxUsd,
      ttlSeconds,
      mode: "ci-oidc",
    });
    const now = new Date().toISOString();

    const grant: GrantRecord = {
      ...intent,
      checkCode,
      status: policy.requireHumanApproval ? "pending" : "approved",
      riskLevel: risk.level,
      riskReasons: risk.reasons,
      requestHash,
      createdAt: now,
      updatedAt: now,
      expiresAt: null,
      approvedAt: policy.requireHumanApproval ? null : now,
      approvedBy: policy.requireHumanApproval ? null : `oidc:${policy.name}`,
      approvalMethod: policy.requireHumanApproval ? null : "oidc-auto",
      revokedAt: null,
      revokeReason: null,
      spentUsd: 0,
      requestCount: 0,
      metadata: {
        repository: repo,
        ref,
        sha: claims.sha || "",
        workflow: claims.workflow || "",
        policyId: policy.id,
      },
    };

    if (!policy.requireHumanApproval) {
      const { token, expiresAt } = issueSignedGrantToken(deps, grant);
      grant.expiresAt = expiresAt;
      await deps.storage.createGrant(grant);
      storeIssuedTokenInMemory(grant.grantId, token, ttlSeconds);
      await deps.storage.appendAuditLog({
        id: generateId("aud"),
        timestamp: now,
        eventType: "ci.oidc.issued",
        actor: `oidc:${repo}`,
        grantId,
        environmentId: grant.environmentId,
        providerId: requestedProviders.join(","),
        statusCode: 200,
        costUsd: null,
        inputTokens: null,
        outputTokens: null,
        detail: { policy: policy.name, ref, sha },
      });
      return c.json({
        status: "approved",
        grantId,
        token,
        expiresAt,
        env: buildSdkEnvForGrant(deps.config.publicUrl, token, requestedProviders),
      });
    }

    await deps.storage.createGrant(grant);
    await deps.storage.appendAuditLog({
      id: generateId("aud"),
      timestamp: now,
      eventType: "ci.oidc.pending_approval",
      actor: `oidc:${repo}`,
      grantId,
      environmentId: grant.environmentId,
      providerId: requestedProviders.join(","),
      statusCode: 202,
      costUsd: null,
      inputTokens: null,
      outputTokens: null,
      detail: { policy: policy.name, ref, sha, checkCode },
    });

    deps.events.emit("grant.created", {
      grantId,
      checkCode,
      agentName: grant.agentName,
      environmentId: grant.environmentId,
      providers: requestedProviders,
      scopes: requestedScopes,
      reason: grant.reason,
      riskLevel: grant.riskLevel,
      mode: "ci-oidc",
    });

    return c.json(
      {
        status: "pending",
        grantId,
        checkCode,
        approvalUrl: `${deps.config.publicUrl}/?approve=${encodeURIComponent(grantId)}`,
        pollUrl: `${deps.config.publicUrl}/v1/grants/${grantId}`,
      },
      202,
    );
  });

  return app;
}
