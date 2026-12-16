import crypto from "node:crypto";
import { base64UrlDecode, type OidcPolicyRecord } from "@hy-agent-gate/core";

export interface OidcClaims {
  iss: string;
  sub: string;
  aud?: string | string[];
  exp: number;
  iat?: number;
  repository?: string;
  ref?: string;
  sha?: string;
  workflow?: string;
  environment?: string;
  actor?: string;
  // GitLab CI equivalents
  project_path?: string;
  ref_path?: string;
}

interface JwkKey {
  kid?: string;
  kty: string;
  alg?: string;
  [k: string]: unknown;
}

type JwksFetcher = (issuer: string) => Promise<JwkKey[]>;

const jwksCache = new Map<string, { keys: JwkKey[]; expiresAtMs: number }>();

async function defaultFetchJwks(issuer: string): Promise<JwkKey[]> {
  const cached = jwksCache.get(issuer);
  if (cached && cached.expiresAtMs > Date.now()) {
    return cached.keys;
  }
  const wellKnownUrl = `${issuer.replace(/\/+$/, "")}/.well-known/openid-configuration`;
  const configRes = await fetch(wellKnownUrl);
  if (!configRes.ok) {
    throw new Error(`Failed to fetch OIDC discovery from ${wellKnownUrl}: ${configRes.status}`);
  }
  const config = (await configRes.json()) as { jwks_uri?: string };
  if (!config.jwks_uri) {
    throw new Error(`OIDC discovery missing jwks_uri for ${issuer}`);
  }
  const jwksRes = await fetch(config.jwks_uri);
  if (!jwksRes.ok) {
    throw new Error(`Failed to fetch JWKS from ${config.jwks_uri}: ${jwksRes.status}`);
  }
  const jwks = (await jwksRes.json()) as { keys?: JwkKey[] };
  const keys = jwks.keys ?? [];
  jwksCache.set(issuer, { keys, expiresAtMs: Date.now() + 10 * 60 * 1000 });
  return keys;
}

export function matchGlob(pattern: string, value: string): boolean {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`).test(value);
}

export async function verifyOidcToken(
  jwt: string,
  expectedAudience: string,
  options?: { fetchJwks?: JwksFetcher; nowEpochSeconds?: number },
): Promise<OidcClaims> {
  const parts = jwt.split(".");
  if (parts.length !== 3) throw new Error("Malformed OIDC JWT");
  const [hB64, pB64, sB64] = parts;
  const header = JSON.parse(base64UrlDecode(hB64).toString("utf8")) as { alg?: string; kid?: string };
  const claims = JSON.parse(base64UrlDecode(pB64).toString("utf8")) as OidcClaims;
  const sig = base64UrlDecode(sB64);

  if (!claims.iss) throw new Error("OIDC JWT missing iss");
  const now = options?.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== "number" || claims.exp <= now) {
    throw new Error("OIDC JWT expired");
  }

  const audList = Array.isArray(claims.aud) ? claims.aud : claims.aud ? [claims.aud] : [];
  if (!audList.includes(expectedAudience)) {
    throw new Error(`OIDC JWT audience mismatch (expected ${expectedAudience})`);
  }

  const fetcher = options?.fetchJwks ?? defaultFetchJwks;
  const keys = await fetcher(claims.iss);
  const matchingKey = keys.find((k) => !header.kid || k.kid === header.kid);
  if (!matchingKey) {
    throw new Error(`No matching JWKS key for kid=${header.kid ?? "(none)"}`);
  }

  const pubKey = crypto.createPublicKey({ key: matchingKey as crypto.JsonWebKey, format: "jwk" });
  const signingInput = Buffer.from(`${hB64}.${pB64}`, "utf8");

  let verified = false;
  if (header.alg === "RS256") {
    verified = crypto.verify("sha256", signingInput, pubKey, sig);
  } else if (header.alg === "ES256") {
    verified = crypto.verify("sha256", signingInput, { key: pubKey, dsaEncoding: "ieee-p1363" }, sig);
  } else if (header.alg === "EdDSA") {
    verified = crypto.verify(null, signingInput, pubKey, sig);
  } else {
    throw new Error(`Unsupported OIDC JWT alg: ${header.alg ?? "unknown"}`);
  }

  if (!verified) {
    throw new Error("Invalid OIDC JWT signature");
  }

  return claims;
}

export function findMatchingOidcPolicy(
  claims: OidcClaims,
  policies: OidcPolicyRecord[],
): OidcPolicyRecord | null {
  const repo = claims.repository || claims.project_path || "";
  const ref = claims.ref || claims.ref_path || "";
  const envName = claims.environment || "";

  for (const policy of policies) {
    if (!policy.enabled) continue;
    if (policy.issuer.replace(/\/+$/, "") !== claims.iss.replace(/\/+$/, "")) continue;
    if (!matchGlob(policy.repositoryPattern, repo)) continue;
    if (!matchGlob(policy.refPattern, ref)) continue;
    if (policy.environmentPattern && !matchGlob(policy.environmentPattern, envName)) continue;
    return policy;
  }
  return null;
}
