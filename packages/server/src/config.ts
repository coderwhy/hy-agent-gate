import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { deriveKeyPairFromPrivatePem, generateEd25519KeyPair, type Ed25519KeyPair } from "@hy-agent-gate/core";

export interface ServerConfig {
  port: number;
  host: string;
  publicUrl: string;
  rpId: string;
  rpName: string;
  origin: string;
  databaseUrl: string;
  masterKey: string;
  adminBootstrapToken: string;
  signingKeyPair: Ed25519KeyPair;
  /** Allow admin session / fallback approval without Passkey (recommended false once Passkeys are registered) */
  allowAdminTokenApproval: boolean;
  /** Optional corporate proxy for overseas upstream providers (e.g. http://127.0.0.1:7890) */
  httpsProxy: string | null;
  /** Comma-separated provider IDs that bypass httpsProxy (defaults to domestic China providers) */
  noProxyProviders: Set<string>;
  /** Fail-closed duration if revocation storage check fails (ms) */
  revocationFailClosedMs: number;
  /** Default max grant TTL (seconds) */
  maxGrantTtlSeconds: number;
  /** Path to compiled web console static files */
  webDistDir: string;
  /** Path to CLI standalone files for /bootstrap.sh and /cli/hy-agent-gate.mjs */
  cliDistDir: string;
}

function loadOrCreateSigningKey(envPem: string | undefined, dataDir: string): Ed25519KeyPair {
  if (envPem && envPem.trim().length > 0) {
    const normalized = envPem.replace(/\\n/g, "\n");
    return deriveKeyPairFromPrivatePem(normalized);
  }
  fs.mkdirSync(dataDir, { recursive: true });
  const keyFile = path.join(dataDir, "issuer-ed25519.pem");
  if (fs.existsSync(keyFile)) {
    const pem = fs.readFileSync(keyFile, "utf8");
    return deriveKeyPairFromPrivatePem(pem);
  }
  const kp = generateEd25519KeyPair();
  fs.writeFileSync(keyFile, kp.privateKeyPem, { mode: 0o600 });
  return kp;
}

export function loadConfig(overrides?: Partial<ServerConfig>): ServerConfig {
  const port = overrides?.port ?? Number(process.env.PORT ?? 8787);
  const host = overrides?.host ?? process.env.HOST ?? "0.0.0.0";
  const publicUrl = (overrides?.publicUrl ?? process.env.PUBLIC_URL ?? `http://localhost:${port}`).replace(/\/+$/, "");
  const parsed = new URL(publicUrl);
  const rpId = overrides?.rpId ?? process.env.WEBAUTHN_RP_ID ?? parsed.hostname;
  const origin = overrides?.origin ?? process.env.WEBAUTHN_ORIGIN ?? parsed.origin;
  const rpName = overrides?.rpName ?? process.env.WEBAUTHN_RP_NAME ?? "hy-agent-gate";
  const dataDir = process.env.DATA_DIR ?? path.resolve(process.cwd(), "data");
  const databaseUrl = overrides?.databaseUrl ?? process.env.DATABASE_URL ?? `sqlite:${path.join(dataDir, "hy-agent-gate.db")}`;

  const masterKey =
    overrides?.masterKey ??
    process.env.MASTER_KEY ??
    (() => {
      fs.mkdirSync(dataDir, { recursive: true });
      const file = path.join(dataDir, "master.key");
      if (fs.existsSync(file)) return fs.readFileSync(file, "utf8").trim();
      const generated = crypto.randomBytes(32).toString("hex");
      fs.writeFileSync(file, generated, { mode: 0o600 });
      return generated;
    })();

  const adminBootstrapToken =
    overrides?.adminBootstrapToken ??
    process.env.ADMIN_BOOTSTRAP_TOKEN ??
    (() => {
      fs.mkdirSync(dataDir, { recursive: true });
      const file = path.join(dataDir, "admin-bootstrap.token");
      if (fs.existsSync(file)) return fs.readFileSync(file, "utf8").trim();
      const generated = `ag_admin_${crypto.randomBytes(24).toString("hex")}`;
      fs.writeFileSync(file, generated, { mode: 0o600 });
      return generated;
    })();

  const signingKeyPair =
    overrides?.signingKeyPair ?? loadOrCreateSigningKey(process.env.GRANT_SIGNING_PRIVATE_KEY, dataDir);

  const httpsProxy = overrides?.httpsProxy !== undefined
    ? overrides.httpsProxy
    : (process.env.UPSTREAM_HTTPS_PROXY || process.env.HTTPS_PROXY || null);

  const noProxyRaw = process.env.NO_PROXY_PROVIDERS ?? "deepseek,dashscope,ark,moonshot,zhipu";
  const noProxyProviders = overrides?.noProxyProviders ?? new Set(
    noProxyRaw
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );

  const webDistDir = overrides?.webDistDir ?? path.resolve(import.meta.dirname, "../../web/dist");
  const cliDistDir = overrides?.cliDistDir ?? path.resolve(import.meta.dirname, "../../cli");

  return {
    port,
    host,
    publicUrl,
    rpId,
    rpName,
    origin,
    databaseUrl,
    masterKey,
    adminBootstrapToken,
    signingKeyPair,
    allowAdminTokenApproval: overrides?.allowAdminTokenApproval ?? (process.env.ALLOW_ADMIN_TOKEN_APPROVAL ?? "true") !== "false",
    httpsProxy,
    noProxyProviders,
    revocationFailClosedMs: overrides?.revocationFailClosedMs ?? Number(process.env.REVOCATION_FAIL_CLOSED_MS ?? 15 * 60 * 1000),
    maxGrantTtlSeconds: overrides?.maxGrantTtlSeconds ?? Number(process.env.MAX_GRANT_TTL_SECONDS ?? 72 * 3600),
    webDistDir,
    cliDistDir,
  };
}
