import crypto from "node:crypto";
import type { GrantIntent, GrantTokenPayload } from "./types.js";

const CHECK_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

export function base64UrlEncode(input: Buffer | Uint8Array | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input);
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(input: string): Buffer {
  let b64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = b64.length % 4;
  if (pad === 2) b64 += "==";
  else if (pad === 3) b64 += "=";
  else if (pad !== 0) throw new Error("Invalid base64url string");
  return Buffer.from(b64, "base64");
}

export function generateId(prefix: string, bytes = 12): string {
  return `${prefix}_${crypto.randomBytes(bytes).toString("hex")}`;
}

export function generateCheckCode(): string {
  const bytes = crypto.randomBytes(6);
  const chars: string[] = [];
  for (let i = 0; i < 6; i++) {
    chars.push(CHECK_ALPHABET[bytes[i] % CHECK_ALPHABET.length]);
  }
  return `${chars.slice(0, 3).join("")}-${chars.slice(3, 6).join("")}`;
}

export interface Ed25519KeyPair {
  privateKeyPem: string;
  publicKeyPem: string;
  kid: string;
  jwkPublic: {
    kty: "OKP";
    crv: "Ed25519";
    x: string;
    kid: string;
    use: "sig";
    alg: "EdDSA";
  };
}

export function deriveKeyPairFromPrivatePem(privateKeyPem: string): Ed25519KeyPair {
  const privateKey = crypto.createPrivateKey(privateKeyPem);
  const publicKey = crypto.createPublicKey(privateKey);
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const jwk = publicKey.export({ format: "jwk" }) as { x?: string };
  if (!jwk.x) throw new Error("Failed to export Ed25519 public JWK");
  const kid = base64UrlEncode(
    crypto.createHash("sha256").update(`{"crv":"Ed25519","kty":"OKP","x":"${jwk.x}"}`).digest(),
  ).slice(0, 16);
  return {
    privateKeyPem,
    publicKeyPem,
    kid,
    jwkPublic: {
      kty: "OKP",
      crv: "Ed25519",
      x: jwk.x,
      kid,
      use: "sig",
      alg: "EdDSA",
    },
  };
}

export function generateEd25519KeyPair(): Ed25519KeyPair {
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  return deriveKeyPairFromPrivatePem(privateKeyPem);
}

export function signEd25519Jwt(
  payload: GrantTokenPayload,
  privateKeyPem: string,
  kid: string,
): string {
  const header = { alg: "EdDSA", typ: "JWT", kid };
  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = crypto.sign(null, Buffer.from(signingInput, "utf8"), privateKeyPem);
  return `ag_${signingInput}.${base64UrlEncode(signature)}`;
}

export interface VerifyJwtResult {
  valid: true;
  payload: GrantTokenPayload;
}

export interface VerifyJwtFailure {
  valid: false;
  reason: string;
}

export function verifyEd25519Jwt(
  rawToken: string,
  publicKeyPem: string,
  options?: { expectedIssuer?: string; expectedAudience?: string; nowEpochSeconds?: number },
): VerifyJwtResult | VerifyJwtFailure {
  const token = rawToken.startsWith("ag_") ? rawToken.slice(3) : rawToken;
  const parts = token.split(".");
  if (parts.length !== 3) {
    return { valid: false, reason: "malformed_jwt" };
  }
  const [encodedHeader, encodedPayload, encodedSig] = parts;
  let header: { alg?: string; typ?: string };
  let payload: GrantTokenPayload;
  let sig: Buffer;
  try {
    header = JSON.parse(base64UrlDecode(encodedHeader).toString("utf8"));
    payload = JSON.parse(base64UrlDecode(encodedPayload).toString("utf8"));
    sig = base64UrlDecode(encodedSig);
  } catch {
    return { valid: false, reason: "invalid_encoding" };
  }

  if (header.alg !== "EdDSA") {
    return { valid: false, reason: "unsupported_alg" };
  }

  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const ok = crypto.verify(null, Buffer.from(signingInput, "utf8"), publicKeyPem, sig);
  if (!ok) {
    return { valid: false, reason: "invalid_signature" };
  }

  const now = options?.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp <= now) {
    return { valid: false, reason: "token_expired" };
  }
  if (typeof payload.iat === "number" && payload.iat > now + 60) {
    return { valid: false, reason: "token_not_yet_valid" };
  }
  if (options?.expectedIssuer && payload.iss !== options.expectedIssuer) {
    return { valid: false, reason: "issuer_mismatch" };
  }
  if (options?.expectedAudience && payload.aud !== options.expectedAudience) {
    return { valid: false, reason: "audience_mismatch" };
  }

  return { valid: true, payload };
}

/**
 * Produces a deterministic canonical representation of the exact grant intent
 * that the human approver reviews and cryptographically signs via WebAuthn.
 */
export function canonicalizeGrantIntent(intent: GrantIntent): string {
  const normalized = {
    agentName: intent.agentName,
    environmentId: intent.environmentId,
    grantId: intent.grantId,
    maxUsd: Number(intent.maxUsd.toFixed(4)),
    mode: intent.mode,
    providers: [...intent.providers].sort(),
    reason: intent.reason.trim(),
    scopes: [...intent.scopes].sort(),
    ttlSeconds: intent.ttlSeconds,
  };
  return JSON.stringify(normalized);
}

export function hashGrantIntent(intent: GrantIntent): { hex: string; base64url: string } {
  const digest = crypto.createHash("sha256").update(canonicalizeGrantIntent(intent), "utf8").digest();
  return {
    hex: digest.toString("hex"),
    base64url: base64UrlEncode(digest),
  };
}

function deriveVaultKey(masterKey: string): Buffer {
  return Buffer.from(
    crypto.hkdfSync("sha256", Buffer.from(masterKey, "utf8"), Buffer.from("hy-agent-gate-vault-v1"), Buffer.from("aes-256-gcm"), 32),
  );
}

export function encryptSecret(plaintext: string, masterKey: string): string {
  if (!masterKey || masterKey.length < 16) {
    throw new Error("MASTER_KEY must be at least 16 characters");
  }
  const key = deriveVaultKey(masterKey);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1:${base64UrlEncode(iv)}:${base64UrlEncode(tag)}:${base64UrlEncode(encrypted)}`;
}

export function decryptSecret(envelope: string, masterKey: string): string {
  const parts = envelope.split(":");
  if (parts.length !== 4 || parts[0] !== "v1") {
    throw new Error("Unsupported secret envelope format");
  }
  const key = deriveVaultKey(masterKey);
  const iv = base64UrlDecode(parts[1]);
  const tag = base64UrlDecode(parts[2]);
  const ciphertext = base64UrlDecode(parts[3]);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
}

export function maskSecret(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length <= 8) return "••••••••";
  const prefix = trimmed.slice(0, 4);
  const suffix = trimmed.slice(-4);
  return `${prefix}••••${suffix}`;
}

export function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}
