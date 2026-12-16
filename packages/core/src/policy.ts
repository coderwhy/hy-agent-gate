import { getProviderDefinition } from "./providers.js";
import type { RiskLevel } from "./types.js";

export interface RiskAssessment {
  level: RiskLevel;
  reasons: string[];
}

const HIGH_RISK_SCOPE_PATTERNS = [
  /:deploy$/i,
  /:admin$/i,
  /:delete$/i,
  /:write$/i,
  /^\*$/,
  /^prod:/i,
];

export function assessGrantRisk(input: {
  providers: string[];
  scopes: string[];
  maxUsd: number;
  ttlSeconds: number;
  mode?: string;
}): RiskAssessment {
  const reasons: string[] = [];
  let level: RiskLevel = "low";

  const elevate = (next: RiskLevel, reason: string) => {
    reasons.push(reason);
    if (next === "high") level = "high";
    else if (next === "medium" && level === "low") level = "medium";
  };

  if (input.mode === "ci-oidc") {
    elevate("high", "CI/CD deployment token request");
  }

  for (const pid of input.providers) {
    const def = getProviderDefinition(pid);
    if (def.category === "cloud" || def.category === "git" || def.category === "custom") {
      elevate("high", `Non-LLM infrastructure or custom provider: ${pid}`);
    }
  }

  for (const scope of input.scopes) {
    if (HIGH_RISK_SCOPE_PATTERNS.some((re) => re.test(scope))) {
      elevate("high", `Write/deploy/privileged scope requested: ${scope}`);
    }
  }

  if (input.maxUsd > 25) {
    elevate("high", `High budget cap ($${input.maxUsd.toFixed(2)})`);
  } else if (input.maxUsd > 5) {
    elevate("medium", `Elevated budget cap ($${input.maxUsd.toFixed(2)})`);
  }

  if (input.ttlSeconds > 24 * 3600) {
    elevate("high", `Long-lived token TTL (${Math.round(input.ttlSeconds / 3600)}h)`);
  } else if (input.ttlSeconds > 8 * 3600) {
    elevate("medium", `Extended token TTL (${Math.round(input.ttlSeconds / 3600)}h)`);
  }

  if (input.providers.length > 2) {
    elevate("medium", `Multiple providers requested (${input.providers.length})`);
  }

  if (reasons.length === 0) {
    reasons.push("Short-lived, budget-capped LLM inference grant");
  }

  return { level, reasons };
}

/**
 * Checks whether a grant permits accessing a target provider and HTTP method.
 * For non-LLM providers (cloudflare, github, custom), mutating HTTP methods
 * require an explicit write/deploy/admin/wildcard scope.
 */
export function isProxyRequestAuthorized(params: {
  grantedProviders: string[];
  grantedScopes: string[];
  targetProvider: string;
  method: string;
}): { allowed: boolean; reason?: string } {
  const target = params.targetProvider.toLowerCase();
  const hasProvider = params.grantedProviders.some(
    (p) => p.toLowerCase() === target || p === "*",
  );
  if (!hasProvider) {
    return { allowed: false, reason: `provider_not_granted:${target}` };
  }

  const def = getProviderDefinition(target);
  const upperMethod = params.method.toUpperCase();
  const isMutating = !["GET", "HEAD", "OPTIONS"].includes(upperMethod);

  // LLM inference uses POST for chat/messages; allow when llm:infer or provider:* or empty default LLM scope
  if (def.category === "llm") {
    const allowed =
      params.grantedScopes.length === 0 ||
      params.grantedScopes.some((s) =>
        ["*", "llm:infer", `${target}:*`, `${target}:infer`, `${target}:read`].includes(
          s.toLowerCase(),
        ),
      );
    return allowed ? { allowed: true } : { allowed: false, reason: "scope_denied" };
  }

  // Infrastructure / Git / Custom providers enforce read vs write separation
  if (isMutating) {
    const allowed = params.grantedScopes.some((s) => {
      const lower = s.toLowerCase();
      return (
        lower === "*" ||
        lower === `${target}:*` ||
        lower === `${target}:write` ||
        lower === `${target}:deploy` ||
        lower === `${target}:admin` ||
        lower.startsWith(`${target}:`) && (lower.endsWith(":write") || lower.endsWith(":deploy") || lower.endsWith(":admin"))
      );
    });
    return allowed
      ? { allowed: true }
      : { allowed: false, reason: `mutating_method_requires_write_scope:${upperMethod}` };
  }

  // Read-only method on infra provider
  const readAllowed =
    params.grantedScopes.length === 0 ||
    params.grantedScopes.some((s) => {
      const lower = s.toLowerCase();
      return lower === "*" || lower.startsWith(`${target}:`);
    });
  return readAllowed ? { allowed: true } : { allowed: false, reason: "scope_denied" };
}
